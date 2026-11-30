"""HEAVEN: Web misconfiguration & session-security scanner.

Deterministic, low-false-positive checks that need no out-of-band channel and no
third-party service, every verdict is read straight off the target's own
responses:

* **CORS misconfiguration**, a reflected ``Access-Control-Allow-Origin`` paired
  with ``Access-Control-Allow-Credentials: true`` (credentialed cross-origin
  data theft), or an allowed ``null`` origin.
* **Insecure session cookies**, session/JWT cookies missing ``HttpOnly`` /
  ``Secure`` / ``SameSite``.
* **JWT weaknesses**, ``alg:none`` acceptance and weak HMAC secrets (cracked
  in-house against a small wordlist; the recovered secret is the proof).
* **Open redirect**, a redirect parameter that sends a 30x ``Location`` to an
  attacker-controlled host (confirmed by an exact canary-host match, so it never
  fires on same-site redirects).
* **Missing security headers**, CSP / X-Frame-Options / X-Content-Type-Options
  absent on an HTML response.
* **XS-Leak oracle surface**, a stateful page (it sets a session cookie) that is
  embeddable cross-origin and ships no cross-origin isolation (COOP/CORP), the
  precondition for cross-site leak side channels.

All checks are confirmation-based: a finding is only emitted on observed,
attacker-favourable behaviour (the XS-Leak surface requires the page to be both
framable and session-setting), never on the mere absence of a "good" value alone.
"""

from __future__ import annotations
from heaven.net.egress import client_session as _egress_cs  # egress-routed aiohttp

import base64
import binascii
import hashlib
import hmac
import json
import re
from typing import Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

try:
    import aiohttp
    HAS_AIOHTTP = True
except ImportError:  # pragma: no cover - exercised only in minimal installs
    HAS_AIOHTTP = False

from heaven.utils.domains import same_site as _same_site
from heaven.utils.logger import get_logger

logger = get_logger("vulnscan.misconfig")

# Unique, non-resolvable canary hosts, an exact match in a reflected value is
# proof the target trusted our input, with zero chance of a coincidental hit.
_CORS_PROBE_ORIGIN = "https://heaven-cors-probe.invalid"
_REDIRECT_PROBE_HOST = "heaven-redirect-probe.invalid"
_REDIRECT_PROBE_URL = f"https://{_REDIRECT_PROBE_HOST}/oob"

# Parameter names that commonly drive a redirect. We test the ones already
# present on the URL plus this curated set; a finding still requires an actual
# 30x to the canary host, so probing extra names cannot cause a false positive.
_REDIRECT_PARAMS = (
    "url", "next", "redirect", "redirect_uri", "redirect_url", "return",
    "return_url", "returnurl", "returnto", "dest", "destination", "continue",
    "goto", "rurl", "target", "to", "out", "view", "forward", "callback",
)

# Cookie names that indicate a session/auth token worth flag-checking.
_SESSION_COOKIE_HINTS = (
    "session", "sess", "sid", "auth", "token", "jwt", "jsessionid",
    "phpsessid", "aspsessionid", "connect.sid", "csrftoken", "remember",
)

# Small in-house wordlist for HMAC-JWT secret recovery. These are the secrets
# that actually show up in tutorials, boilerplate and leaked configs, cracking
# one is definitive proof the token can be forged.
_JWT_WEAK_SECRETS = (
    "secret", "password", "123456", "changeme", "admin", "test", "key",
    "jwt", "token", "secretkey", "secret123", "supersecret", "your-256-bit-secret",
    "qwerty", "letmein", "root", "default", "private", "mysecret", "s3cr3t",
    "jwtsecret", "jwt_secret", "SECRET", "P@ssw0rd", "example_key",
)

_DEFAULT_TIMEOUT = 10.0


def _finding(target: str, vuln_type: str, severity: str, title: str,
             description: str, confidence: float, evidence: dict) -> dict:
    return {
        "target": target,
        "vuln_type": vuln_type,
        "severity": severity,
        "title": title,
        "description": description,
        "confidence": confidence,
        "cve_id": "",
        "evidence": evidence,
        "source": "misconfig_scanner",
    }


def _dedup(findings: list[dict]) -> list[dict]:
    seen: set[tuple[str, str]] = set()
    out: list[dict] = []
    for f in findings:
        key = (str(f.get("target", "")), str(f.get("vuln_type", "")))
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


# Content-derived checks whose finding is a property of the PAGE / login FORM, not
# of the individual URL. On a soft-404 / catch-all host (every path returns the
# same page) these would otherwise fire once per speculative probe URL (/graphql,
# /swagger, /api/v1 …), dozens of identical findings for one homepage form.
_PAGE_HYGIENE_TYPES = frozenset({"password_autocomplete_enabled",
                                 "sensitive_cache_control"})


def _origin_of(target: str) -> str:
    p = urlparse(str(target or ""))
    return f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""


async def _origin_is_catch_all(session: "aiohttp.ClientSession", origin: str) -> bool:
    """True when an origin answers 200 with an HTML page for a random, certainly
    nonexistent path, a shared-hosting catch-all / soft-404 that makes every
    speculative probe URL look like a real, distinct page. A correct server
    returns 404 (or a non-HTML error) for such a path."""
    import secrets
    probe = f"{origin}/heaven-ca-{secrets.token_hex(8)}"
    try:
        async with session.get(probe, allow_redirects=True) as resp:
            return resp.status == 200 and "html" in (resp.content_type or "")
    except Exception:  # noqa: BLE001 - a probe failure just means "not proven catch-all"
        logger.debug("catch-all probe failed for %s", origin, exc_info=True)
        return False


def _collapse_catch_all_hygiene(findings: list[dict],
                                catch_all_origins: set[str]) -> list[dict]:
    """Collapse page-hygiene findings on a catch-all origin to one per
    (origin, vuln_type).

    The representative keeps the most canonical (shortest) URL and records how many
    probe URLs returned the identical page, so the report states the real config
    issue once, honestly noting the catch-all, instead of dozens of duplicates.
    """
    if not catch_all_origins:
        return findings
    groups: dict[tuple[str, str], list[int]] = {}
    for i, f in enumerate(findings):
        if f.get("vuln_type") in _PAGE_HYGIENE_TYPES:
            origin = _origin_of(f.get("target", ""))
            if origin in catch_all_origins:
                groups.setdefault((origin, str(f.get("vuln_type"))), []).append(i)
    drop: set[int] = set()
    for idxs in groups.values():
        if len(idxs) < 2:
            continue
        rep = min(idxs, key=lambda i: len(str(findings[i].get("target", ""))))
        others = [i for i in idxs if i != rep]
        drop.update(others)
        ev = findings[rep].get("evidence")
        if not isinstance(ev, dict):
            ev = {}
            findings[rep]["evidence"] = ev
        ev["catch_all_host"] = True
        ev["duplicate_probe_urls"] = len(others)
        ev["note"] = ("host returns the same page for any path (catch-all / "
                      f"soft-404); the identical finding on {len(others)} other "
                      "probe URL(s) was collapsed into this one")
    if not drop:
        return findings
    return [f for i, f in enumerate(findings) if i not in drop]


# ── JWT helpers (in-house, stdlib only) ───────────────────────────────────────
_JWT_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}


def _b64url_decode(seg: str) -> bytes:
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def _parse_jwt(token: str) -> tuple[dict, str, str] | None:
    """Return (header, signing_input, signature_b64url) or None if not a JWT."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(_b64url_decode(parts[0]))
    except (binascii.Error, ValueError, json.JSONDecodeError):
        return None
    if not isinstance(header, dict) or "alg" not in header:
        return None
    return header, f"{parts[0]}.{parts[1]}", parts[2]


def _crack_jwt_secret(signing_input: str, sig_b64: str, alg: str) -> str | None:
    digest = _JWT_ALGS.get(alg.upper())
    if digest is None:
        return None
    try:
        want = _b64url_decode(sig_b64)
    except (binascii.Error, ValueError):
        return None
    for secret in _JWT_WEAK_SECRETS:
        got = hmac.new(secret.encode(), signing_input.encode(), digest).digest()
        if hmac.compare_digest(got, want):
            return secret
    return None


def _jwt_findings(target: str, token: str, source: str,
                  status: int = 0, proof_excerpt: str = "") -> list[dict]:
    parsed = _parse_jwt(token)
    if parsed is None:
        return []
    header, signing_input, sig = parsed
    alg = str(header.get("alg", "")).lower()
    # The response that handed back this token IS the proof of a JWT finding, so
    # record it on the finding itself (status + a short excerpt, e.g. the
    # Set-Cookie line). Without it the scan-scoped proof_capture pass would later
    # backfill status/body from the per-URL store, which can hold a DIFFERENT
    # request to the same URL (a POST method-probe that got a 405), leaving the
    # submission report's "Observed response" a 405 that never carried the token.
    proof: dict = {}
    if status > 0:
        proof["status"] = status
    if proof_excerpt:
        proof["response_excerpt"] = proof_excerpt[:400]
    out: list[dict] = []
    if alg == "none":
        out.append(_finding(
            target, "jwt_alg_none", "critical",
            "JWT accepts alg:none, tokens are forgeable",
            "A JWT using the 'none' algorithm carries no signature, so any client "
            "can forge a token with arbitrary claims (e.g. escalate to admin).",
            0.95, {"source": source, "jwt_header": header, **proof},
        ))
        return out
    secret = _crack_jwt_secret(signing_input, sig, header.get("alg", ""))
    if secret is not None:
        out.append(_finding(
            target, "jwt_weak_secret", "critical",
            f"JWT signed with a weak, guessable secret ({header.get('alg')})",
            "The HMAC signing key was recovered from a small wordlist, so an "
            "attacker can mint valid tokens with any claims they like.",
            0.98, {"source": source, "algorithm": header.get("alg"),
                   "recovered_secret": secret, "jwt_header": header, **proof},
        ))
    return out


def _extract_jwts(text: str) -> list[str]:
    import re
    # header.payload.signature where header/payload are base64url JSON
    return re.findall(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}", text or "")


# ── individual checks ─────────────────────────────────────────────────────────
async def _check_cors(session: "aiohttp.ClientSession", url: str) -> list[dict]:
    try:
        async with session.get(url, headers={"Origin": _CORS_PROBE_ORIGIN},
                               allow_redirects=False) as resp:
            acao = resp.headers.get("Access-Control-Allow-Origin", "")
            acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()
    except Exception as e:  # noqa: BLE001
        logger.debug("CORS check failed for %s: %s", url, e)
        return []
    reflects = acao == _CORS_PROBE_ORIGIN
    allows_null = acao == "null"
    creds = acac == "true"
    if (reflects or allows_null) and creds:
        return [_finding(
            url, "cors_misconfig", "high",
            "CORS reflects arbitrary Origin with credentials",
            "The server echoes an attacker-supplied Origin into "
            "Access-Control-Allow-Origin while allowing credentials, so a "
            "malicious site can read authenticated responses cross-origin.",
            0.9, {"reflected_origin": acao, "allow_credentials": True,
                  "probe_origin": _CORS_PROBE_ORIGIN})]
    if reflects and not creds:
        return [_finding(
            url, "cors_misconfig", "medium",
            "CORS reflects arbitrary Origin",
            "The server echoes any supplied Origin into "
            "Access-Control-Allow-Origin. Without credentials the impact is "
            "limited, but it still exposes non-cookie-gated data cross-origin.",
            0.7, {"reflected_origin": acao, "allow_credentials": False,
                  "probe_origin": _CORS_PROBE_ORIGIN})]
    return []


async def _check_cookies_and_jwt(session: "aiohttp.ClientSession", url: str) -> list[dict]:
    try:
        async with session.get(url, allow_redirects=False) as resp:
            status = resp.status
            set_cookies = resp.headers.getall("Set-Cookie", [])
            is_https = urlparse(url).scheme == "https"
            body = ""
            if resp.content_type and "json" in resp.content_type or (
                    resp.content_type and "html" in resp.content_type):
                body = await resp.text(errors="replace")
    except Exception as e:  # noqa: BLE001
        logger.debug("cookie/JWT check failed for %s: %s", url, e)
        return []

    out: list[dict] = []
    seen_jwts: set[str] = set()
    for raw in set_cookies:
        parts = raw.split(";")
        name, _, value = parts[0].partition("=")
        name, value = name.strip(), value.strip()
        attrs = [p.strip() for p in parts[1:]]
        # The flag checks must read the ATTRIBUTE section only. Testing the whole
        # header (``"secure" in raw.lower()``) let a cookie whose VALUE merely
        # contains "secure"/"httponly"/"samesite" (a base64 blob, a JWT) pass as
        # if the flag were set, silently dropping a genuine missing-flag finding.
        attr_names = {a.split("=", 1)[0].strip().lower() for a in attrs}
        # Skip a cookie the server is DELETING (logout): a sentinel value,
        # Max-Age<=0, or a 1970 Expires. A cleared cookie holds no secret, so
        # missing-flag warnings on it are noise, not a finding.
        max_age: int | None = None
        for a in attrs:
            if a.lower().startswith("max-age"):
                try:
                    max_age = int(a.split("=", 1)[1])
                except (ValueError, IndexError):
                    pass
        if (value.lower() in ("deleted", "expired")
                or (max_age is not None and max_age <= 0)
                or any(a.lower().startswith("expires") and "1970" in a.lower()
                       for a in attrs)):
            continue
        is_session = any(h in name.lower() for h in _SESSION_COOKIE_HINTS) or bool(
            _parse_jwt(value))
        if is_session:
            missing = []
            if "httponly" not in attr_names:
                missing.append("HttpOnly")
            if is_https and "secure" not in attr_names:
                missing.append("Secure")
            if "samesite" not in attr_names:
                missing.append("SameSite")
            if missing:
                sev = "medium" if "HttpOnly" in missing else "low"
                out.append(_finding(
                    url, "insecure_cookie", sev,
                    f"Session cookie '{name}' missing {', '.join(missing)}",
                    "A session/auth cookie lacks protective flags, exposing it to "
                    "theft via XSS (HttpOnly), plaintext transport (Secure) or "
                    "cross-site sending (SameSite).",
                    0.85, {"cookie_name": name, "missing_flags": missing}))
        # a JWT delivered in a cookie is worth cracking
        if _parse_jwt(value) and value not in seen_jwts:
            seen_jwts.add(value)
            out.extend(_jwt_findings(url, value, source=f"cookie:{name}",
                                     status=status, proof_excerpt=f"Set-Cookie: {raw}"))
    for tok in _extract_jwts(body):
        if tok not in seen_jwts:
            seen_jwts.add(tok)
            i = body.find(tok)
            window = body[max(0, i - 40):i + len(tok) + 40] if i >= 0 else tok
            out.extend(_jwt_findings(url, tok, source="response_body",
                                     status=status, proof_excerpt=window))
    return out


async def _check_security_headers(session: "aiohttp.ClientSession", url: str) -> list[dict]:
    try:
        async with session.get(url, allow_redirects=True) as resp:
            if resp.status >= 400 or "html" not in (resp.content_type or ""):
                return []
            # Off-site redirect (target → CDN / SSO / parking host): these headers
            # describe a DIFFERENT server, so a "missing CSP" anchored to the
            # target origin would be a wrong-target finding. Same guard the auth
            # scanner's header audit applies. (A response with no ``.url`` falls
            # back to the requested URL, i.e. treated as same-site.)
            if not _same_site(url, str(getattr(resp, "url", "") or url)):
                return []
            h = {k.lower() for k in resp.headers.keys()}
    except Exception as e:  # noqa: BLE001
        logger.debug("security-header check failed for %s: %s", url, e)
        return []
    missing = []
    if "content-security-policy" not in h:
        missing.append("Content-Security-Policy")
    if "x-frame-options" not in h and "content-security-policy" not in h:
        missing.append("X-Frame-Options")  # (CSP frame-ancestors also covers this)
    if "x-content-type-options" not in h:
        missing.append("X-Content-Type-Options")
    if not missing:
        return []
    # Header hardening is a host-level property, anchor the finding to the origin
    # so it collapses to one result instead of firing on every crawled page.
    p = urlparse(url)
    origin = f"{p.scheme}://{p.netloc}"
    return [_finding(
        origin, "missing_security_headers", "low",
        f"Missing security headers: {', '.join(missing)}",
        "The HTML response omits hardening headers that mitigate clickjacking, "
        "MIME sniffing and script injection.",
        0.75, {"missing_headers": missing, "observed_on": url})]


# Headers that leak a concrete software version. We flag only when a *version
# number* is present, a bare "nginx"/"Apache" product token is not actionable
# and would be noise, but "nginx/1.22.1" or "PHP/7.4.3" hands an attacker a CVE
# shortlist. Anchored to the origin so it collapses to one finding per host.
_VERSION_HEADER_RE = re.compile(r"/\s*\d+(?:\.\d+)+")
_BANNER_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version",
                   "X-AspNetMvc-Version", "X-Generator")


async def _check_server_banner(session: "aiohttp.ClientSession", url: str) -> list[dict]:
    try:
        async with session.get(url, allow_redirects=True) as resp:
            if resp.status >= 500:
                return []
            # A cross-site redirect means this Server/X-Powered-By banner is a
            # different host's, never attribute it to the in-scope target.
            if not _same_site(url, str(getattr(resp, "url", "") or url)):
                return []
            disclosed = {}
            for hdr in _BANNER_HEADERS:
                val = resp.headers.get(hdr, "")
                if not val:
                    continue
                # Server/X-Powered-By need a version to be worth flagging; the
                # ASP.NET version headers are a disclosed version by definition.
                if hdr in ("X-AspNet-Version", "X-AspNetMvc-Version") or \
                        _VERSION_HEADER_RE.search(val):
                    disclosed[hdr] = val.strip()
    except Exception as e:  # noqa: BLE001
        logger.debug("banner check failed for %s: %s", url, e)
        return []
    if not disclosed:
        return []
    p = urlparse(url)
    origin = f"{p.scheme}://{p.netloc}"
    primary = disclosed.get("Server") or next(iter(disclosed.values()))
    return [_finding(
        origin, "server_version_disclosure", "info",
        f"Server Software Version Disclosed ({primary})",
        "HTTP response headers reveal the exact server software and version. "
        "Publishing precise version details lets an attacker map the host "
        "directly to known vulnerabilities for that release and tailor exploits. "
        "Suppress version banners (e.g. nginx 'server_tokens off;', Apache "
        "'ServerTokens Prod', remove X-Powered-By / X-AspNet-Version).",
        0.9, {"disclosed_headers": disclosed, "observed_on": url})]


async def _check_open_redirect(session: "aiohttp.ClientSession", url: str) -> list[dict]:
    import asyncio
    parsed = urlparse(url)
    existing = parse_qsl(parsed.query, keep_blank_values=True)
    candidate_params = {k for k, _ in existing} | set(_REDIRECT_PARAMS)

    async def _probe(param: str) -> str | None:
        """Return the vulnerable param name if the redirect lands on our canary."""
        new_qs = [(k, v) for k, v in existing if k != param]
        new_qs.append((param, _REDIRECT_PROBE_URL))
        probe = urlunparse(parsed._replace(query=urlencode(new_qs)))
        try:
            async with session.get(probe, allow_redirects=False) as resp:
                if resp.status not in (301, 302, 303, 307, 308):
                    return None
                loc = resp.headers.get("Location", "")
        except Exception as e:  # noqa: BLE001
            logger.debug("open-redirect check failed for %s: %s", probe, e)
            return None
        loc_host = urlparse(loc).netloc or urlparse("http:" + loc).netloc
        return param if loc_host == _REDIRECT_PROBE_HOST else None

    # Probe every candidate concurrently, sequential probing multiplied a slow
    # target's latency by ~20x. One confirmed hit is enough.
    results = await asyncio.gather(*[_probe(p) for p in candidate_params])
    hit = next((p for p in results if p), None)
    if hit is None:
        return []
    return [_finding(
        url, "open_redirect", "medium",
        f"Open redirect via '{hit}' parameter",
        "The application issues an HTTP redirect to an unvalidated "
        "user-supplied URL, enabling phishing and OAuth token theft.",
        0.9, {"parameter": hit, "probe": _REDIRECT_PROBE_URL})]


# ── clickjacking (WSTG-CLNT-09) ────────────────────────────────────────────────
async def _check_clickjacking(session: "aiohttp.ClientSession", url: str) -> list[dict]:
    """A framable HTML page, no X-Frame-Options and no CSP frame-ancestors."""
    try:
        async with session.get(url, allow_redirects=True) as resp:
            if resp.status >= 400 or "html" not in (resp.content_type or ""):
                return []
            # Off-site redirect → these anti-framing headers belong to another
            # host; don't anchor a clickjacking finding to the target origin.
            if not _same_site(url, str(getattr(resp, "url", "") or url)):
                return []
            xfo = resp.headers.get("X-Frame-Options", "").strip().lower()
            csp = resp.headers.get("Content-Security-Policy", "").lower()
    except Exception as e:  # noqa: BLE001
        logger.debug("clickjacking check failed for %s: %s", url, e)
        return []
    framable = (not xfo or xfo not in ("deny", "sameorigin")) and \
        ("frame-ancestors" not in csp)
    if not framable:
        return []
    p = urlparse(url)
    origin = f"{p.scheme}://{p.netloc}"
    # Severity is medium, not low: this maps to the KB's canonical "clickjacking"
    # class (CWE-1021), whose curated CVSS vector
    # (AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N) scores 4.7, squarely in the medium
    # band, and it agrees with auth_scanner's granular clickjacking_no_xfo. A
    # hand-set "low" here disagreed with both, so the same root cause showed two
    # different severities before consolidation.
    return [_finding(
        origin, "clickjacking", "medium",
        "Page is framable, clickjacking possible",
        "The HTML response sets neither X-Frame-Options (DENY/SAMEORIGIN) nor a CSP "
        "frame-ancestors directive, so the page can be embedded in a hostile iframe "
        "and used for UI-redress (clickjacking) attacks.",
        0.8, {"x_frame_options": xfo or None, "csp_frame_ancestors": False,
              "observed_on": url})]


# ── XS-Leaks oracle surface (cross-origin isolation gap on a stateful page) ─────
# Well-known framework session cookies whose names do NOT begin with a generic
# "session"/"auth" token, so a start-anchored heuristic alone would miss them.
# PHPSESSID, JSESSIONID and ASP.NET_SessionId are the dominant real-world session
# cookies; missing them made the detector silent on most PHP/Java/ASP targets.
_KNOWN_SESSION_COOKIES = frozenset({
    "phpsessid", "jsessionid", "asp.net_sessionid", "sessionid",
    "connect.sid", "laravel_session", "_session_id", "ci_session", "sid",
})
# A cookie NAME (the token before "=") that STARTS with one of these is treated
# as a session/identity cookie. Anchored at the start so a name like "consider"
# or "theme" cannot match on an incidental "sid"/"sess" substring.
_SESSION_NAME_PREFIX_RE = re.compile(
    r"(?i)(?:session|sess|sid|auth|token|jwt|login|remember|user|aspsessionid)")


def _cookie_name(set_cookie: str) -> str:
    """The cookie name from a raw Set-Cookie header value (text before the first '=')."""
    return (set_cookie or "").split("=", 1)[0].strip().lower()


def _is_session_cookie(set_cookie: str) -> bool:
    """True when a Set-Cookie header sets a session/identity cookie.

    Recognizes the well-known framework names (PHPSESSID, JSESSIONID,
    ASP.NET_SessionId, ASPSESSIONID*, connect.sid, ...) in addition to the generic
    name-prefix heuristic, so a stateful PHP/Java/ASP page is not missed. FP-safe:
    a non-session cookie (theme, consider, a preference) does not match, because
    the only substrings accepted are the unambiguous "session"/"sessid" and every
    short token must appear at the START of the cookie name.
    """
    name = _cookie_name(set_cookie)
    if not name:
        return False
    if name in _KNOWN_SESSION_COOKIES:
        return True
    if "session" in name or "sessid" in name:
        return True
    return _SESSION_NAME_PREFIX_RE.match(name) is not None


async def _check_xsleak_isolation(session: "aiohttp.ClientSession", url: str) -> list[dict]:
    """An authenticated/stateful HTML page that is embeddable cross-origin (no
    frame protection) and lacks cross-origin isolation (no Cross-Origin-Opener-
    Policy and no Cross-Origin-Resource-Policy) is an XS-Leak oracle surface: a
    malicious site can frame it and read side channels (frame count, timing,
    cache) to infer the victim's state. Positive evidence only, the page IS
    framable AND DOES set a session cookie AND LACKS both isolation headers, so a
    static page without a session is never flagged."""
    try:
        async with session.get(url, allow_redirects=True) as resp:
            if resp.status >= 400 or "html" not in (resp.content_type or ""):
                return []
            if not _same_site(url, str(getattr(resp, "url", "") or url)):
                return []
            h = resp.headers
            xfo = h.get("X-Frame-Options", "").strip().lower()
            csp = h.get("Content-Security-Policy", "").lower()
            coop = h.get("Cross-Origin-Opener-Policy", "").strip()
            corp = h.get("Cross-Origin-Resource-Policy", "").strip()
            set_cookies = list(h.getall("Set-Cookie", []))
    except Exception as e:  # noqa: BLE001
        logger.debug("xsleak isolation check failed for %s: %s", url, e)
        return []
    framable = (not xfo or xfo not in ("deny", "sameorigin")) and \
        ("frame-ancestors" not in csp)
    stateful = any(_is_session_cookie(c) for c in set_cookies)
    isolated = bool(coop) or bool(corp)
    if not (framable and stateful and not isolated):
        return []
    p = urlparse(url)
    origin = f"{p.scheme}://{p.netloc}"
    return [_finding(
        origin, "xsleak_oracle", "low",
        "Cross-origin isolation gap (XS-Leak oracle surface)",
        "A stateful HTML response (it sets a session cookie) is embeddable "
        "cross-origin and sends neither Cross-Origin-Opener-Policy nor "
        "Cross-Origin-Resource-Policy, so a malicious site can frame it and use "
        "browser side channels (frame counting, timing, cache probing) to infer "
        "the logged-in victim's state (XS-Leaks).",
        0.45, {"framable": True, "coop": coop or None, "corp": corp or None,
               "observed_on": url})]


# ── login-form hygiene: password autocomplete + sensitive cache (ATHN-05/06) ───
_PASSWORD_INPUT_RE = re.compile(r"<input\b[^>]*type\s*=\s*['\"]password['\"][^>]*>", re.IGNORECASE)


async def _check_login_form(session: "aiohttp.ClientSession", url: str) -> list[dict]:
    """Password-field autocomplete + cacheability of a credential page."""
    try:
        async with session.get(url, allow_redirects=True) as resp:
            if resp.status >= 400 or "html" not in (resp.content_type or ""):
                return []
            # Off-site redirect guard: a target whose /login 30x-redirects to an
            # external IdP (Okta / Azure AD / Auth0) would otherwise get that
            # provider's autocomplete / cacheability posture attributed to the
            # in-scope target. Same guard the header / banner / clickjacking
            # checks use; a fake response with no .url falls back to the request.
            if not _same_site(url, str(getattr(resp, "url", "") or url)):
                return []
            body = await resp.text(errors="replace")
            cache_control = resp.headers.get("Cache-Control", "").lower()
            pragma = resp.headers.get("Pragma", "").lower()
    except Exception as e:  # noqa: BLE001
        logger.debug("login-form check failed for %s: %s", url, e)
        return []
    pw_inputs = _PASSWORD_INPUT_RE.findall(body)
    if not pw_inputs:
        return []   # not a credential page, nothing to assert
    out: list[dict] = []
    # Autocomplete: a password field without autocomplete off/new-password lets
    # the browser cache the secret.
    lax = [tag for tag in pw_inputs
           if not re.search(r"autocomplete\s*=\s*['\"](?:off|new-password)['\"]", tag, re.IGNORECASE)]
    if lax:
        out.append(_finding(
            url, "password_autocomplete_enabled", "low",
            "Password field allows browser autocomplete",
            "A password input does not set autocomplete=\"off\"/\"new-password\", so "
            "browsers may store the credential, a risk on shared/public machines "
            "(WSTG-ATHN-05).",
            0.8, {"password_inputs": len(pw_inputs), "without_autocomplete_off": len(lax)}))
    # Cache-control: a credential page must not be cacheable.
    cacheable = ("no-store" not in cache_control) and ("no-cache" not in cache_control) \
        and ("no-cache" not in pragma)
    if cacheable:
        out.append(_finding(
            url, "sensitive_cache_control", "low",
            "Credential page is cacheable",
            "A page containing a password field is served without Cache-Control: "
            "no-store/no-cache, so proxies or the browser may cache sensitive "
            "content (WSTG-ATHN-06).",
            0.75, {"cache_control": cache_control or None, "pragma": pragma or None}))
    return out


# ── session token exposed in URL (WSTG-SESS-04) ────────────────────────────────
_URL_SESSION_PARAMS = ("sid", "sessionid", "session_id", "jsessionid", "phpsessid",
                       "aspsessionid", "sessid", "auth", "token", "access_token",
                       "sessiontoken", "session")


async def _check_session_in_url(session: "aiohttp.ClientSession", url: str) -> list[dict]:
    """A session identifier carried in the query string or a redirect Location."""
    out: list[dict] = []
    parsed = urlparse(url)
    q = dict(parse_qsl(parsed.query, keep_blank_values=True))
    exposed = [k for k, v in q.items()
               if k.lower() in _URL_SESSION_PARAMS and len(v) >= 6]
    if exposed:
        out.append(_finding(
            url, "session_token_in_url", "medium",
            f"Session identifier in URL ({', '.join(exposed)})",
            "A session/auth token is passed in the URL query string, where it leaks "
            "via browser history, Referer headers, proxy and server logs "
            "(WSTG-SESS-04). Carry session state in a Secure/HttpOnly cookie.",
            0.85, {"parameters": exposed}))
        return out
    # Also catch a redirect that puts a session token in the Location URL.
    try:
        async with session.get(url, allow_redirects=False) as resp:
            if resp.status in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location", "")
                lq = dict(parse_qsl(urlparse(loc).query, keep_blank_values=True))
                le = [k for k, v in lq.items()
                      if k.lower() in _URL_SESSION_PARAMS and len(v) >= 6]
                if le:
                    out.append(_finding(
                        url, "session_token_in_url", "medium",
                        f"Redirect places session identifier in URL ({', '.join(le)})",
                        "The server redirects with a session/auth token in the "
                        "Location URL, exposing it via history/Referer/logs "
                        "(WSTG-SESS-04).",
                        0.8, {"parameters": le, "location": loc[:200]}))
    except Exception as e:  # noqa: BLE001
        logger.debug("session-in-url check failed for %s: %s", url, e)
    return out


# ── RIA cross-domain policy (WSTG-CONF-08) ─────────────────────────────────────
_CROSSDOMAIN_FILES = ("/crossdomain.xml", "/clientaccesspolicy.xml")


async def _check_crossdomain(session: "aiohttp.ClientSession", origin: str) -> list[dict]:
    """A permissive Flash/Silverlight cross-domain policy (wildcard allow)."""
    out: list[dict] = []
    for path in _CROSSDOMAIN_FILES:
        url = origin.rstrip("/") + path
        try:
            async with session.get(url, allow_redirects=False) as resp:
                if resp.status != 200 or "xml" not in (resp.content_type or "").lower():
                    # some servers omit the xml content-type; still parse 200 bodies
                    if resp.status != 200:
                        continue
                body = await resp.text(errors="replace")
        except Exception as e:  # noqa: BLE001
            logger.debug("crossdomain check failed for %s: %s", url, e)
            continue
        wildcard = bool(
            re.search(r"<allow-access-from\s+domain\s*=\s*['\"]\*['\"]", body, re.IGNORECASE)
            or re.search(r"<domain\s+uri\s*=\s*['\"]\*['\"]", body, re.IGNORECASE)
            or re.search(r"<allow-http-request-headers-from\s+domain\s*=\s*['\"]\*['\"]", body, re.IGNORECASE)
        )
        if wildcard:
            out.append(_finding(
                origin, "permissive_crossdomain_policy", "medium",
                f"Permissive cross-domain policy ({path})",
                "The Flash/Silverlight cross-domain policy allows access from any "
                "domain (domain=\"*\"), letting a hostile site make credentialed "
                "cross-domain requests through a victim's browser (WSTG-CONF-08).",
                0.9, {"policy_file": url, "wildcard": True}))
    return out


# ── padding-oracle probe (WSTG-CRYP-02, conservative) ──────────────────────────
_CBC_PARAM_HINTS = ("token", "data", "auth", "session", "id", "payload", "enc",
                    "cipher", "state", "sig", "value")


def _looks_like_cbc(value: str) -> bool:
    """base64url/base64 that decodes to a block-aligned (>=16B) ciphertext."""
    if len(value) < 22:
        return False
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError):
        try:
            raw = base64.b64decode(value + "=" * (-len(value) % 4))
        except (binascii.Error, ValueError):
            return False
    return len(raw) >= 16 and len(raw) % 8 == 0


async def _check_padding_oracle(session: "aiohttp.ClientSession", url: str) -> list[dict]:
    """Flip a byte of a ciphertext-looking parameter; a padding-specific error
    differential (valid vs corrupted decrypt) indicates a padding oracle."""
    parsed = urlparse(url)
    existing = parse_qsl(parsed.query, keep_blank_values=True)
    candidates = [(k, v) for k, v in existing
                  if any(h in k.lower() for h in _CBC_PARAM_HINTS) and _looks_like_cbc(v)]
    if not candidates:
        return []

    async def _status(qs: list[tuple[str, str]]) -> "tuple[int, int]":
        probe = urlunparse(parsed._replace(query=urlencode(qs)))
        async with session.get(probe, allow_redirects=False) as resp:
            body = await resp.text(errors="replace")
            return resp.status, len(body)

    for name, value in candidates[:2]:
        try:
            baseline = await _status(existing)
            # Corrupt the last byte of the (decoded) ciphertext → invalid padding.
            raw = bytearray(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
            raw[-1] ^= 0x01
            corrupted = base64.urlsafe_b64encode(bytes(raw)).decode().rstrip("=")
            mutated = [(k, corrupted if k == name else v) for k, v in existing]
            bad = await _status(mutated)
        except Exception as e:  # noqa: BLE001
            logger.debug("padding-oracle probe failed for %s: %s", url, e)
            continue
        # A distinct error class for a corrupted-padding request (that the valid
        # request did not produce) is the oracle signal. Require a real status
        # change into the 5xx/403 space to avoid noise.
        if baseline[0] < 400 and bad[0] >= 500:
            return [_finding(
                url, "padding_oracle", "high",
                f"Potential CBC padding oracle on '{name}'",
                "Corrupting one byte of a ciphertext-looking parameter produced a "
                "distinct decryption/padding error the valid value did not, the "
                "classic padding-oracle signal (WSTG-CRYP-02). Confirm before "
                "reporting as exploitable.",
                0.55, {"parameter": name, "baseline_status": baseline[0],
                       "corrupted_status": bad[0]})]
    return []


# ── orchestration ─────────────────────────────────────────────────────────────
# ── GraphQL introspection ─────────────────────────────────────────────────────
# Common mount points for a GraphQL endpoint. We only report when the endpoint
# actually answers an introspection query, so probing extra paths is safe.
_GRAPHQL_PATHS = (
    "/graphql", "/graphql/", "/api/graphql", "/v1/graphql", "/v2/graphql",
    "/query", "/gql", "/api/gql", "/graphiql", "/graphql/console",
    "/index.php?graphql",
)
# Minimal, universally-valid introspection query. A server with introspection
# disabled answers with an error and no ``__schema``, so a populated
# ``data.__schema`` is definitive proof, not a heuristic.
_GRAPHQL_INTROSPECTION = {"query": "{__schema{queryType{name} types{name}}}"}


async def _check_graphql(session: "aiohttp.ClientSession", origin: str) -> list[dict]:
    """Detect a GraphQL endpoint that answers introspection queries."""
    for path in _GRAPHQL_PATHS:
        url = origin.rstrip("/") + path
        try:
            async with session.post(
                url, json=_GRAPHQL_INTROSPECTION,
                headers={"Content-Type": "application/json"},
                allow_redirects=False,
            ) as resp:
                if resp.status not in (200, 400):  # 400 => endpoint exists, query rejected
                    continue
                ctype = resp.headers.get("Content-Type", "")
                if "json" not in ctype.lower():
                    continue
                try:
                    data = json.loads(await resp.text())
                except (ValueError, json.JSONDecodeError):
                    continue
        except Exception as e:  # noqa: BLE001 - network hiccup, try next path
            logger.debug("graphql probe error on %s: %s", url, e)
            continue

        schema = (data.get("data") or {}).get("__schema") if isinstance(data, dict) else None
        if isinstance(schema, dict) and schema.get("queryType"):
            type_count = len(schema.get("types") or [])
            return [_finding(
                target=url,
                vuln_type="graphql_introspection",
                severity="medium",
                title="GraphQL introspection enabled",
                description=(
                    "The GraphQL endpoint answered a full introspection query, "
                    "exposing its entire schema (types, fields, mutations). This "
                    "hands an attacker the complete API surface for targeting."
                ),
                confidence=0.95,   # the server returned a real, populated schema
                evidence={
                    "endpoint": url,
                    "query_type": schema.get("queryType", {}).get("name", ""),
                    "type_count": type_count,
                    "signals": ["introspection_schema_returned"],
                    "proof": (f"POST {path} returned a populated __schema with "
                              f"{type_count} types"),
                },
            )]
    return []


async def scan_url_misconfig(session: "aiohttp.ClientSession", url: str) -> list[dict]:
    import asyncio
    results = await asyncio.gather(
        _check_cors(session, url),
        _check_cookies_and_jwt(session, url),
        _check_security_headers(session, url),
        _check_server_banner(session, url),
        _check_open_redirect(session, url),
        _check_clickjacking(session, url),
        _check_login_form(session, url),
        _check_session_in_url(session, url),
        _check_padding_oracle(session, url),
        _check_xsleak_isolation(session, url),
        return_exceptions=True,
    )
    out: list[dict] = []
    for r in results:
        if isinstance(r, list):
            out.extend(r)
        elif isinstance(r, Exception):
            logger.debug("misconfig subtask error on %s: %s", url, r)
    return out


async def scan_misconfig(urls: list[str], timeout: float = _DEFAULT_TIMEOUT,
                         max_urls: int = 40,
                         time_budget: Optional[float] = None) -> dict:
    """Run all misconfiguration checks over a set of URLs.

    Host/response-level checks (CORS, cookies, headers, JWT) are collapsed to one
    probe per unique scheme+host+path; the open-redirect check keeps the query so
    it can spot redirect params.
    """
    if not HAS_AIOHTTP:
        return {"findings": [], "vulnerabilities": [], "total": 0,
                "error": "aiohttp not installed"}
    import asyncio

    # Under a shared auth session, never probe a logout / session-destroy URL:
    # the header/cookie/redirect checks fetch each URL (some with redirects), so
    # touching `/logout` would end the session for every scanner and silently
    # turn the rest of an authenticated scan unauthenticated. A dir-fuzz can
    # DISCOVER such a path even though the crawler skips it, so filter here too.
    try:
        from heaven.recon.auth_session import get_active_session
        from heaven.recon.web_crawler import _is_session_destroying
        if get_active_session():
            urls = [u for u in urls if not _is_session_destroying(u)]
    except Exception:  # noqa: BLE001 - guard must never break the scan
        logger.debug(
            "auth-session logout guard unavailable; skipping session-destroying "
            "URL filter for this misconfig batch", exc_info=True)

    seen: set[str] = set()
    unique: list[str] = []
    # Probe parameter-bearing URLs first. The per-URL checks that actually read a
    # query parameter, open redirect especially, can only fire on a URL that
    # carries one, so a large crawl of parameterless pages must not push the few
    # vulnerable param URLs past the cap. Stable sort keeps crawl order within
    # each group.
    prioritised = sorted(urls, key=lambda u: 0 if urlparse(u).query else 1)
    for u in prioritised:
        key = u.split("#", 1)[0]
        if key in seen:
            continue
        seen.add(key)
        unique.append(u)
        if len(unique) >= max_urls:
            break

    findings: list[dict] = []
    conn = aiohttp.TCPConnector(ssl=False, limit=15)
    client_timeout = aiohttp.ClientTimeout(total=timeout)
    headers = {"User-Agent": "Mozilla/5.0 (compatible; HEAVEN-Misconfig/1.0)"}
    async with _egress_cs(connector=conn, timeout=client_timeout,
                                     headers=headers) as session:
        sem = asyncio.Semaphore(8)

        async def _one(u: str) -> None:
            async with sem:
                findings.extend(await scan_url_misconfig(session, u))

        # Budget-aware per-URL fan-out, the one that scales with the crawl, so
        # the one that can outrun the task timeout and lose everything. Findings
        # are appended to the shared list as each URL completes, so the ones done
        # before the soft deadline survive.
        from heaven.utils.fanout import gather_budgeted
        _ures, _truncated = await gather_budgeted(
            [_one(u) for u in unique], time_budget=time_budget)
        _audited = len(_ures)

        # GraphQL introspection is a host-level check, probe each unique origin
        # once (not per URL) so a big crawl doesn't hammer /graphql repeatedly.
        origins: set[str] = set()
        for u in unique:
            p = urlparse(u)
            if p.scheme and p.netloc:
                origins.add(f"{p.scheme}://{p.netloc}")

        async def _gql(origin: str) -> None:
            async with sem:
                findings.extend(await _check_graphql(session, origin))

        # Skip the host-level follow-ons once the per-URL budget is spent, so the
        # task RETURNS its gathered findings instead of risking the hard-timeout
        # cancel (which would drop the per-URL findings too) while probing more.
        if not _truncated:
            await asyncio.gather(*[_gql(o) for o in origins], return_exceptions=True)

        # RIA cross-domain policy (crossdomain.xml / clientaccesspolicy.xml) is a
        # host-level file, probe each origin once.
        async def _xd(origin: str) -> None:
            async with sem:
                findings.extend(await _check_crossdomain(session, origin))

        if not _truncated:
            await asyncio.gather(*[_xd(o) for o in origins], return_exceptions=True)

        # Soft-404 / catch-all guard: only the origins that actually produced
        # multiple page-hygiene findings are worth a catch-all probe, and only a
        # confirmed catch-all collapses them (a site with genuinely distinct login
        # pages keeps one finding per page).
        #
        # Unlike the GraphQL / crossdomain follow-ons above (fresh per-origin
        # DISCOVERY, legitimately skipped under a spent budget and disclosed by the
        # coverage notes), this is a dedup QUALITY step over findings ALREADY
        # gathered: on a catch-all host the same page-hygiene issue fires once per
        # audited URL, so skipping the collapse makes a salvaged partial result
        # NOISIER, not just less complete. It is one bounded GET per hygiene origin
        # (usually a single origin), so it runs even when truncated, but then
        # under its own small budget so a slow host can never push it past the
        # task's drain margin (~10% of the effective timeout). If it cannot finish
        # in time the findings are simply left uncollapsed, no worse than before.
        hygiene_origins = {
            o for o in origins
            if sum(1 for f in findings
                   if f.get("vuln_type") in _PAGE_HYGIENE_TYPES
                   and _origin_of(f.get("target", "")) == o) > 1
        }
        catch_all_origins: set[str] = set()

        async def _ca(origin: str) -> None:
            async with sem:
                if await _origin_is_catch_all(session, origin):
                    catch_all_origins.add(origin)

        if hygiene_origins:
            await gather_budgeted(
                [_ca(o) for o in hygiene_origins],
                time_budget=(_DEFAULT_TIMEOUT if _truncated else None))
        findings = _collapse_catch_all_hygiene(findings, catch_all_origins)

    findings = _dedup(findings)
    logger.info("Misconfig scan → %d finding(s) across %d URL(s)", len(findings), len(unique))
    out: dict = {"findings": findings, "vulnerabilities": findings,
                 "total": len(findings),
                 "urls_requested": len(unique), "urls_audited": _audited}
    if _truncated:
        out["budget_exhausted"] = True
        logger.warning(
            "Misconfig scan: soft budget reached; audited %d of %d URL(s), "
            "returning partial results", _audited, len(unique))
    return out
