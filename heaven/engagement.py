"""
HEAVEN: Engagement Workflow.

A pentester runs many scans across many targets over the course of a single
engagement. They need:

  - One canonical "scope" file that all scans share
  - Findings dedup'd across scans (same SQLi shouldn't appear 5 times)
  - Resumable scans (network drops, machine reboots, finding mid-week)
  - A way to add notes, mark FPs, mark accepted-risk
  - Export the engagement state at the end for the report

This module is a SQLite-backed engagement store. Local-only, file-based, no
server. The intent is that one file = one engagement.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

from heaven.utils.logger import get_logger

logger = get_logger("engagement")


# Dedicated engagement slug for sample/demo data. The demo seeder writes here and
# switches the active pointer to it, so sample findings never contaminate a real
# engagement's DB (which previously left a stray "demo (sample data)" row behind).
DEMO_DB_NAME = "demo"


# ── Active-engagement pointer (single source of truth) ──────────────────
# One small pointer file records which engagement the app is currently viewing.
# The CLI, the web API and the demo seeder all read/write it through these
# helpers so they can never disagree about which store holds the live data.
def active_engagement_file() -> Path:
    from heaven.config import get_config
    return get_config().data_dir / ".active_engagement"


def get_active_engagement() -> Optional[str]:
    """The most-recently-selected engagement name, or None if never set."""
    try:
        p = active_engagement_file()
        if p.exists():
            name = p.read_text(encoding="utf-8").strip()
            return name or None
    except Exception:  # noqa: BLE001 - a missing/corrupt pointer just means "default"
        logger.debug("suppressed non-fatal exception", exc_info=True)
    return None


def set_active_engagement(name: Optional[str]) -> None:
    """Persist the active engagement so dashboard, findings and reports agree."""
    if not name:
        return
    try:
        p = active_engagement_file()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(str(name).strip(), encoding="utf-8")
    except Exception as e:  # noqa: BLE001
        logger.debug("Could not persist active engagement '%s': %s", name, e)


def clear_active_engagement() -> bool:
    """Remove the active-engagement pointer so the resolver falls back to
    'default'. Returns True if a pointer existed. Used after deleting the
    engagement the app was currently viewing."""
    try:
        p = active_engagement_file()
        if p.exists():
            p.unlink()
            return True
    except Exception as e:  # noqa: BLE001 - a missing pointer is already the goal
        logger.debug("Could not clear active engagement pointer: %s", e)
    return False


def best_populated_engagement() -> Optional[str]:
    """Name of the on-disk engagement richest in real data, most findings,
    then most scans, then most-recently modified.

    Used as a smarter fallback than a bare ``default`` when nothing is
    explicitly selected and no active pointer exists (e.g. right after the
    engagement the app was viewing got deleted): a page load then lands on the
    operator's actual work instead of an empty ``default`` that also silently
    absorbs new scans. Opens each DB read-only (never materialises one), skips
    the dedicated demo DB, and returns ``None`` when no engagement holds real
    data.
    """
    from heaven.config import get_config
    try:
        eng_dir = get_config().data_dir / "engagements"
        if not eng_dir.exists():
            return None
    except Exception:  # noqa: BLE001 - config problems just mean "no fallback"
        return None

    best: Optional[str] = None
    best_key: tuple = (0, 0, 0.0)
    for db in eng_dir.glob("*.db"):
        if db.stem == DEMO_DB_NAME:
            continue
        try:
            stats = EngagementStore(db, create=False).stats()
        except Exception:  # noqa: BLE001 - skip locked/unreadable DBs
            logger.debug("suppressed non-fatal exception", exc_info=True)
            continue
        findings = int(stats.get("total_findings", 0) or 0)
        scans = int(stats.get("scans_run", 0) or 0)
        if findings <= 0 and scans <= 0:
            continue  # empty, not a real fallback candidate
        try:
            mtime = db.stat().st_mtime
        except OSError:
            mtime = 0.0
        key = (findings, scans, mtime)
        if key > best_key:
            best_key = key
            best = db.stem
    return best


def delete_engagement_store(db_path: Path | str) -> bool:
    """Permanently delete an engagement's SQLite DB and its sidecar files.

    SQLite in WAL mode keeps ``<name>.db-wal`` and ``<name>.db-shm`` alongside the
    main file; a stray rollback journal (``-journal``) can also exist. Removing
    only ``<name>.db`` would let SQLite resurrect data from the leftover WAL the
    next time the name is opened, so every sidecar is unlinked too. Returns True
    when the main DB file was present and removed."""
    p = Path(db_path)
    removed_main = False
    for suffix in ("", "-wal", "-shm", "-journal"):
        sidecar = p if suffix == "" else p.with_name(p.name + suffix)
        try:
            if sidecar.exists():
                sidecar.unlink()
                if suffix == "":
                    removed_main = True
        except OSError as e:
            logger.warning("Could not delete %s: %s", sidecar, e)
    return removed_main


def rename_engagement_store(old_path: Path | str, new_path: Path | str) -> None:
    """Rename an engagement's SQLite DB (plus its WAL/SHM/journal sidecars) and
    rewrite the engagement's own name row so its label stays consistent.

    The engagement name is welded to the DB filename (``engagements/<name>.db``)
    and ``EngagementStore.get_engagement`` resolves the canonical row by that
    stem. A correct rename therefore has to (1) fold the WAL back into the main
    DB, (2) move every sidecar alongside the main file, moving only ``.db``
    would strand the WAL and let SQLite resurrect stale rows, and (3) update the
    in-DB ``engagement.name`` to the new filename stem, or the dashboard label
    falls back to a stale row.

    Handles a case-only rename on a case-insensitive filesystem (e.g. macOS:
    ``certified hacker`` → ``Certified Hacker``, which is the *same* inode) by
    hopping through a temp name so the stored case actually changes.

    Raises ``FileNotFoundError`` if the source is missing and ``FileExistsError``
    if the destination is a *different* existing engagement (never silently
    clobber another engagement's data).
    """
    old_p = Path(old_path)
    new_p = Path(new_path)
    if old_p == new_p:
        return
    if not old_p.exists():
        raise FileNotFoundError(old_p)
    # A case-insensitive filesystem reports the differently-cased target as
    # "existing" because it is the same file, that is an allowed case-only
    # rename, not a clobber. Only a genuinely distinct existing file is a clash.
    if new_p.exists() and not new_p.samefile(old_p):
        raise FileExistsError(new_p)

    # Fold the WAL back into the main DB so there is no live -wal to move.
    try:
        conn = sqlite3.connect(old_p, timeout=30.0)
        try:
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            conn.commit()
        finally:
            conn.close()
    except sqlite3.Error as e:  # checkpoint is best-effort, the move still works
        logger.debug("WAL checkpoint before rename failed (continuing): %s", e)

    def _move(src: Path, dst: Path) -> None:
        if src == dst or not src.exists():
            return
        if dst.exists() and dst.samefile(src):
            # Case-only rename on a case-insensitive fs: go via a temp name so
            # the on-disk case is actually updated rather than being a no-op.
            tmp = src.with_name(src.name + ".renaming.tmp")
            src.rename(tmp)
            tmp.rename(dst)
        else:
            src.rename(dst)

    new_p.parent.mkdir(parents=True, exist_ok=True)
    for suffix in ("", "-wal", "-shm", "-journal"):
        src = old_p if suffix == "" else old_p.with_name(old_p.name + suffix)
        dst = new_p if suffix == "" else new_p.with_name(new_p.name + suffix)
        _move(src, dst)

    # Keep the in-DB engagement name consistent with the new filename stem.
    EngagementStore(new_p).set_engagement_name(new_p.stem)


SCHEMA = """
CREATE TABLE IF NOT EXISTS engagement (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT NOT NULL UNIQUE,
    client          TEXT,
    statement_of_work TEXT,
    tester          TEXT,               -- who ran the assessment (shown on reports)
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    notes           TEXT
);

CREATE TABLE IF NOT EXISTS scope (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    target          TEXT NOT NULL UNIQUE,
    kind            TEXT NOT NULL,            -- 'ip', 'cidr', 'host', 'url', 'domain'
    in_scope        INTEGER NOT NULL DEFAULT 1,
    criticality     TEXT NOT NULL DEFAULT 'medium',  -- low | medium | high | crown_jewel
    notes           TEXT,
    added_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id              TEXT PRIMARY KEY,
    name            TEXT,
    mode            TEXT,
    started_at      TEXT NOT NULL,
    completed_at    TEXT,
    status          TEXT NOT NULL DEFAULT 'running',
    config_json     TEXT,
    summary_json    TEXT
);

-- list_scans() and the dashboard/header polls read scans newest-first; without
-- this index that ORDER BY is a full scan + filesort on every poll.
CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at);

CREATE TABLE IF NOT EXISTS scan_checkpoints (
    scan_id         TEXT NOT NULL,
    task_id         TEXT NOT NULL,
    task_name       TEXT,
    state           TEXT NOT NULL,        -- pending/running/completed/failed/skipped
    result_json     TEXT,
    updated_at      TEXT NOT NULL,
    PRIMARY KEY (scan_id, task_id)
);

CREATE INDEX IF NOT EXISTS idx_checkpoints_scan ON scan_checkpoints(scan_id);

CREATE TABLE IF NOT EXISTS findings (
    id              TEXT PRIMARY KEY,           -- deterministic hash, see _finding_hash
    scan_id         TEXT NOT NULL,
    target          TEXT NOT NULL,
    vuln_type       TEXT NOT NULL,
    title           TEXT NOT NULL,
    severity        TEXT NOT NULL,
    confidence      REAL NOT NULL DEFAULT 0.0,
    confidence_bucket TEXT,
    cve_id          TEXT,
    risk_score      REAL,
    first_seen_at   TEXT NOT NULL,
    last_seen_at    TEXT NOT NULL,
    seen_count      INTEGER NOT NULL DEFAULT 1,
    status          TEXT NOT NULL DEFAULT 'open',  -- open, verified, false_positive, accepted_risk, fixed
    operator_notes  TEXT,
    evidence_json   TEXT,                          -- full ValidationResult / probe data
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);

-- Operator-set device labels, keyed by bare host/IP. Lets an operator name a
-- host and set its device type when the scan couldn't observe them (no NetBIOS/
-- PTR name, no -O/MAC-vendor type). These are authoritative human input and win
-- over any inferred value in the inventory; they are never fabricated by a scan.
CREATE TABLE IF NOT EXISTS host_labels (
    host            TEXT PRIMARY KEY,          -- bare host/IP (inventory.host_key)
    device_name     TEXT,
    device_type     TEXT,
    notes           TEXT,
    updated_at      TEXT NOT NULL
);

-- Honest leads: sub-confirmation observations that had a REAL signal but could
-- not be reproduced/confirmed to the finding bar. They are deliberately kept in
-- their OWN table, never in `findings`, so a lead can never be miscounted as a
-- confirmed finding (zero-false-positive by construction). A lead has NO
-- severity column on purpose, it is a "needs a human" pointer, not a verdict,
-- only a calibrated confidence, an honest reason it did not confirm, and a
-- concrete manual next step. Distinct from the in-memory scan-routing leads in
-- heaven/feedback.py (those steer further probing and are never persisted).
CREATE TABLE IF NOT EXISTS leads (
    id              TEXT PRIMARY KEY,          -- deterministic hash (finding identity)
    scan_id         TEXT NOT NULL,
    target          TEXT NOT NULL,
    vuln_type       TEXT NOT NULL,
    title           TEXT NOT NULL,
    calibrated_confidence REAL NOT NULL DEFAULT 0.0,
    reason          TEXT,                      -- why it did not confirm (honest)
    next_step       TEXT,                      -- concrete manual verification step
    source          TEXT,                      -- which detector raised the lead
    first_seen_at   TEXT NOT NULL,
    last_seen_at    TEXT NOT NULL,
    seen_count      INTEGER NOT NULL DEFAULT 1,
    status          TEXT NOT NULL DEFAULT 'open',  -- open, promoted, dismissed
    evidence_json   TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(id)
);

CREATE INDEX IF NOT EXISTS idx_leads_target ON leads(target);
CREATE INDEX IF NOT EXISTS idx_leads_scan ON leads(scan_id);
CREATE INDEX IF NOT EXISTS idx_leads_status ON leads(status);
"""


# Vuln types that are a property of a whole host/domain, not a single URL
# path. A server sends (or fails to send) a security header the same way on
# every page; TLS config and request-smuggling behaviour belong to the
# host:port pair; SPF/DMARC belong to the domain. Reporting "CSP missing"
# once per crawled page is noise, a real pentester reports it once per host.
# These dedup on host, ignoring the path/param/endpoint.
HOST_LEVEL_VULN_TYPES = frozenset({
    # missing / weak HTTP security headers (server-wide)
    "csp_missing", "missing_csp", "clickjacking_no_xfo", "x_frame_options_missing",
    "hsts_missing", "missing_hsts", "x_content_type_missing", "missing_security_headers",
    "referrer_policy_missing", "permissions_policy_missing", "cors_misconfig",
    "cookie_security", "insecure_cookie",
    # session-cookie flags (the Set-Cookie is the same site-wide, so a missing
    # Secure/SameSite/HttpOnly flag is one host finding, not one per crawled URL)
    "cookie_no_secure", "cookie_no_samesite", "cookie_no_httponly",
    # server technology / version disclosure (a response header sent site-wide).
    # NOTE: not the broad "info_disclosure" category, a stack trace or a data
    # leak on ONE endpoint is genuinely per-URL and must not collapse here.
    "technology_disclosure", "server_version_disclosure",
    # TLS / certificate (property of host:port)
    "weak_cipher", "ssl_weak", "weak_tls", "tls_version", "ssl_expired",
    "ssl_self_signed", "sslv3_enabled", "heartbleed", "ssl_misconfiguration",
    # request smuggling (front-end/back-end pair, host level)
    "request_smuggling", "http_smuggling", "http_smuggling_indicator",
    # email / DNS posture (domain level)
    "spf_analysis", "spf_missing", "spf_weak", "dmarc_missing", "dmarc_weak",
    "dkim_missing", "dkim_weak", "dns_misconfig",
    # server-wide config disclosure
    "dangerous_http_method", "directory_listing", "server_banner",
    "version_disclosure",
    # password-policy fingerprint: a property of the site's registration, not of
    # one URL. The auth probe builds its register URLs from absolute paths
    # (urljoin(url, "/register" | "/signup" | ...)) and runs once per crawled URL,
    # so on a catch-all / soft-404 host (every path answers 200) the identical
    # observation lands on several register paths and used to persist as up to one
    # copy per crawled URL. Dedup per host (not the matched register path) so it
    # reports once. NOTE: the exact string only, ``cloud_iam_weak_password_policy``
    # is a distinct per-account finding and is intentionally left untouched.
    "weak_password_policy",
})

# Substring signals for host/domain-level posture findings. The exact vuln_type
# strings drift between scanners ("no_x_content_type" vs "x_content_type_missing"
# vs "missing_x_content_type"), so an exact-set match alone silently lets the
# same site-wide issue multiply once-per-URL. Matching these substrings collapses
# every spelling to one finding per host. Per-endpoint bug classes (xss, sqli,
# idor, csrf, lfi, ssrf, rce, open_redirect…) deliberately contain none of them.
_HOST_LEVEL_SUBSTRINGS = (
    "header", "hsts", "csp", "clickjacking", "x_frame", "x_content_type",
    "referrer_policy", "permissions_policy", "cors",
    "ssl", "_tls", "tls_", "cipher", "forward_secrecy", "heartbleed", "certificate",
    "smuggling", "spf", "dmarc", "dkim", "dnssec", "dns_",
    "version_disclosure", "server_version", "server_banner", "directory_listing",
    "xml_accepted", "rate_limit",
)


# Ports implied by an http/https scheme, normalised away so ``example.com``,
# ``https://example.com`` and ``https://example.com:443`` share one host key.
_DEFAULT_PORTS = frozenset({"80", "443"})


def _host_key(target: str) -> str:
    """
    Reduce a target to a canonical bare ``host`` (or ``host:port`` for a
    genuinely non-default port). Path + query are dropped.

    The **scheme is dropped** and the default web ports (80/443) are normalised
    away, so the same site-wide issue observed against ``example.com``,
    ``http://example.com``, ``https://example.com`` and
    ``https://example.com:443`` collapses to ONE finding per host instead of
    duplicating once per representation. That representation split is exactly
    what a domain scan produces, the DNS/email phase names the bare domain, the
    web phase probes both ``http://`` and ``https://``, so keeping the scheme in
    the key made site-wide findings (missing headers, TLS, SPF/DMARC) show up two
    or three times for the same host. A genuinely distinct service port
    (``:8080``, ``:8443``) is preserved so two real services never merge.
    """
    t = (target or "").strip()
    host, port = "", ""
    if "://" in t:
        try:
            from urllib.parse import urlparse
            p = urlparse(t)
            host = (p.hostname or "").lower()
            port = str(p.port) if p.port else ""
        except Exception:
            logger.debug("suppressed non-fatal exception", exc_info=True)
    if not host:
        # bare host / host:port / host/path (also the urlparse-failed fallback).
        hostport = t.split("/", 1)[0]
        # Only peel a trailing :port when unambiguous (a single colon) so a bare
        # IPv6 literal isn't mangled.
        if hostport.count(":") == 1:
            host, _, port = hostport.partition(":")
        else:
            host = hostport
    host = host.strip().rstrip(".").lower()
    port = port.strip()
    if port and port not in _DEFAULT_PORTS:
        return f"{host}:{port}"
    return host


def scan_display_name(targets, mode: str = "") -> str:
    """A human, target-based name for a scan, e.g. ``app.example.com`` or
    ``app.example.com +2`` for several targets.

    Used so the scan shows up identifiably by *what it assessed*, in the Scans
    list, the dashboard, and downloaded reports, instead of a bare id or a
    generic "HEAVEN Scan". ``targets`` is any iterable of raw target strings
    (URLs, IPs, hosts, CIDRs); ``mode`` is only used as a fallback label when no
    targets are given.
    """
    raw = [str(t).strip() for t in (targets or []) if str(t).strip()]

    def _host(t: str) -> str:
        # For a URL, drop scheme + path so we keep just the host. For a bare
        # host / IP / CIDR, keep it verbatim (don't strip a CIDR's "/24").
        if "://" in t:
            return t.split("://", 1)[-1].split("/", 1)[0] or t
        return t
    if not raw:
        return f"{mode} scan".strip() if mode else "scan"
    head = _host(raw[0])
    extra = len(raw) - 1
    return f"{head} +{extra}" if extra > 0 else head


def is_host_level(vuln_type: str) -> bool:
    """True when a vuln type dedups per host rather than per URL.

    Matches the explicit set OR any host-level substring signal, so spelling
    drift between scanners can't cause a site-wide finding to multiply per URL.
    """
    vt = (vuln_type or "").strip().lower()
    if vt in HOST_LEVEL_VULN_TYPES:
        return True
    return any(s in vt for s in _HOST_LEVEL_SUBSTRINGS)


def _strip_query(url: str) -> str:
    """Drop the query string + fragment so payload-varying URLs collapse to one
    canonical endpoint. Critical for injection findings: `?id=1`, `?id=1' OR 1=1`
    and `?id=1 AND sleep(5)` are the SAME vulnerability (one injectable param),
    not 188 separate findings, the differing payload lives in the query string."""
    return url.split("?", 1)[0].split("#", 1)[0]


def _canon_url_path(url: str) -> str:
    """Canonicalise a URL for finding identity: lower-case, collapse redundant
    path slashes and drop the trailing slash.

    The SAME endpoint reached from a base spelled ``http://h:5001`` vs
    ``http://h:5001/`` yields ``.../users/v1`` vs ``...//users/v1`` (a scanner
    that joins ``f"{base}/users/v1"``). Those are one endpoint, so a plain
    trailing-slash strip is not enough, the duplicate slash sits mid-path. Collapse
    all ``//`` runs in the netloc+path (never in the ``scheme://`` separator) so
    both spellings hash to one finding instead of duplicating per slash variant."""
    u = (url or "").strip().lower()
    if "://" in u:
        scheme, rest = u.split("://", 1)
        rest = re.sub(r"/{2,}", "/", rest)
        u = f"{scheme}://{rest}"
    else:
        u = re.sub(r"/{2,}", "/", u)
    return u.rstrip("/")


def _param_of(f: dict) -> str:
    """The distinguishing parameter of a finding, from the top level OR its
    evidence.

    Scanners often carry the parameter only in ``evidence['param']`` (the
    injection scanner does this for every XSS / SQLi / cmdi finding). Without
    this fallback, two findings that differ ONLY by parameter, reflected XSS on
    a form's ``txtName`` vs its ``mtxMessage``, or two injectable query params on
    one endpoint, hash to the same id and all but the first silently collapse,
    so a genuinely multi-parameter vulnerability is under-reported.
    """
    p = f.get("param", "")
    if p:
        return p
    ev = f.get("evidence")
    if isinstance(ev, dict):
        return ev.get("param", "") or ev.get("parameter", "") or ""
    return ""


def _finding_hash(target: str, vuln_type: str, param: str = "",
                  endpoint: str = "", cve: str = "", port: str = "") -> str:
    """
    Stable hash that identifies a finding across re-scans.

    Two scans of the same SQLi on the same parameter and endpoint produce
    identical hashes, they dedup, not duplicate. Host-level vuln types
    (missing headers, TLS, smuggling, SPF/DMARC) dedup per host, ignoring the
    URL path, so "CSP missing" reports once per host instead of once per
    crawled page. For path-level vulns the query string is stripped from the
    identity so the same injectable parameter probed with N payloads collapses
    to a single finding (the parameter, not the payload, is the vulnerability).

    CVE-bearing service/component findings are identified by ``(host, port,
    CVE)``. Without the CVE in the key every CVE on one host shares the same
    identity (``target=host``, ``vuln_type=vulnerable_service``, no
    endpoint/param), so N distinct CVEs collapse into a single finding and all
    but the first silently vanish, with a *non-deterministic* surviving
    ``cve_id`` that decoupled the persisted severity/title from the real
    finding. Only a real ``CVE-…`` id discriminates; ``HEAVEN-HEURISTIC`` and
    empty values fall through to the normal path.
    """
    vt = (vuln_type or "").strip().lower()
    cve_norm = (cve or "").strip().upper()
    if cve_norm.startswith("CVE-"):
        # ``_host_key`` may carry a non-default port on the host (``host:8080``);
        # peel it back out so the port lives in one place and an explicit ``port``
        # field wins. This unifies "port in the URL" and "port in the field" forms
        # of the same CVE so they collapse instead of duplicating.
        hk = _host_key(target)
        if hk.count(":") == 1:
            host, _, hk_port = hk.partition(":")
        else:
            host, hk_port = hk, ""
        p = str(port or "").strip() or hk_port
        key = f"{host}|{p}|{cve_norm}"
    elif is_host_level(vt):
        key = f"{_host_key(target)}|{vt}"
    else:
        # Canonicalise the path-level identity so the SAME endpoint reached from a
        # base spelled ``http://host:5001`` vs ``http://host:5001/`` collapses to
        # one finding instead of duplicating. This normalises BOTH the trailing
        # slash and the mid-path ``//`` a scanner produces when it joins
        # ``f"{base}/users/v1"`` onto a slash-terminated base. The query string is
        # already stripped above.
        base = _canon_url_path(_strip_query(target))
        ep = _canon_url_path(_strip_query(endpoint))
        key = f"{base}|{vt}|{ep}|{param.lower()}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def _finding_identity(f: dict) -> tuple[str, str, str, str, str, str]:
    """Pull (target, vuln_type, param, endpoint, cve, port) out of a finding.

    ``cve``/``port`` feed :func:`_finding_hash` so distinct CVEs on one host do
    not collapse into a single row. ``cve`` is normalised the same way it is
    persisted (via :func:`_cve_id_of`, which accepts either ``cve`` or
    ``cve_id``)."""
    target = f.get("target", "") or f.get("target_url", "") or f.get("host", "")
    vuln_type = f.get("vuln_type", "") or f.get("type", "") or "unknown"
    param = _param_of(f)
    endpoint = f.get("endpoint", "") or f.get("url", "") or ""
    cve = _cve_id_of(f)
    port = str(f.get("port", "") or "")
    # A version-undetermined product roll-up (``potential_vulnerable_service``)
    # carries no CVE/param/endpoint and is targeted at the bare host, so two
    # DIFFERENT products on one host (ProFTPD on 2121, UnrealIRCd on 6667) would
    # otherwise share the identity ``host|potential_vulnerable_service|`` and
    # collapse into one row, silently dropping a whole product's candidate-CVE
    # list. Fold the product into the identity so each product keeps its own
    # roll-up, while the SAME product seen on several ports still collapses.
    if vuln_type.strip().lower() == "potential_vulnerable_service":
        prod = str(f.get("product", "") or "").strip().lower()
        if prod:
            param = f"{param}|{prod}" if param else prod
    return str(target), str(vuln_type), str(param), str(endpoint), cve, port


def _risk_value(finding: dict) -> float:
    """Headline risk for the DB ``risk_score`` column.

    The ML scoring phase annotates findings with ``predicted_cvss_score`` /
    ``priority_score``, **not** ``risk_score``, so persisting only
    ``finding.get("risk_score")`` left the column at 0 for every finding and the
    web dashboard's risk display (avg + per-finding) was always zero even though
    the CLI/JSON report showed the real CVSS. Fall back through the ML fields.
    """
    for key in ("risk_score", "predicted_cvss_score", "priority_score"):
        v = finding.get(key)
        try:
            if v is not None and float(v) > 0:
                return round(float(v), 1)
        except (TypeError, ValueError):
            continue
    # No ML score present, fall back to the finding's genuinely per-finding
    # CONTEXTUAL CVSS (base adjusted for exploit maturity from EPSS/KEV/exploit
    # and the detector's confidence), so the risk/priority column is dynamic per
    # finding rather than a flat per-class constant. Degrades to the plain base
    # score when the finding carries no such signals.
    from heaven.utils.cvss import contextual_score, objective_base_score
    s = contextual_score(finding)
    if s <= 0:
        s = objective_base_score(finding)
    return round(s, 1) if s > 0 else 0.0


def _cve_id_of(finding: dict) -> str:
    """CVE id for the ``cve_id`` column.

    Detectors are inconsistent about the key: auth/ssl/web_fuzzer/misconfig/sast
    set ``cve_id`` while cve_mapper/anomaly_probe/exploitdb/nuclei set ``cve``.
    Reading only ``cve_id`` (the old behaviour) silently dropped the CVE for the
    latter group, leaving the report/UI "CVE" column blank. Prefer a real
    CVE-prefixed value from either key; ignore non-CVE sentinels like
    ``HEAVEN-HEURISTIC`` but keep any explicit ``cve_id`` for back-compat.
    """
    for key in ("cve_id", "cve"):
        v = finding.get(key)
        if isinstance(v, str) and v.strip().upper().startswith("CVE-"):
            return v.strip().upper()
    v = finding.get("cve_id")
    return v.strip() if isinstance(v, str) and v.strip() else ""


def _confidence_bucket(conf: float) -> str:
    """Human-readable confidence tier for a persisted finding.

    Mirrors the thresholds of :func:`heaven.vulnscan.fp_suppress._bucket_for`
    (so buckets are consistent whether or not a finding passed through FP
    review) but floors at ``tentative``, a *persisted* finding is never
    ``discarded``. Only the FP-review path sets ``confidence_bucket`` on the
    finding dict, so deriving it here keeps the web UI / reports from showing a
    blank bucket for everything else.
    """
    if conf >= 0.95:
        return "strong"
    if conf >= 0.80:
        return "high"
    if conf >= 0.60:
        return "medium"
    if conf >= 0.40:
        return "low"
    return "tentative"


# A bare MITRE ATT&CK technique id (``T1190``, ``T1059.001``). No real detector
# ever types a finding this way, descriptive types like ``csp_missing`` /
# ``sql_injection`` are used instead. The only thing that does is the AI
# attack-chain planner, whose *hypothetical* steps are converted for the
# kill-chain analyzer with ``vuln_type = technique_id`` (see
# ``attack_chain_planner.plan_to_killchain_findings``). When those steps leaked
# into the collected findings they persisted as pseudo-findings whose vuln_type
# misses every knowledge-base lookup, so CWE / OWASP / MITRE / CVSS-vector all
# rendered blank and confidence showed 0.00, exactly the "most findings are
# empty" symptom. They are plans, not observations, and must never be stored,
# reported or counted as findings.
_MITRE_TECHNIQUE_RE = re.compile(r"^t\d{3,}(?:\.\d{1,3})?$", re.IGNORECASE)

# SQL twin of :func:`is_attack_plan_artifact` for headline COUNT queries, so a
# leaked planner step (vuln_type = a bare MITRE technique id) never inflates the
# finding counts the dashboard chip, stats and scan cards show, keeping every
# count in sync with the filtered findings list. GLOB is case-sensitive, so both
# cases are covered; "T" + 3 digits mirrors the regex's ``\d{3,}``.
_NOT_ARTIFACT_SQL = (
    "vuln_type NOT GLOB 'T[0-9][0-9][0-9]*' "
    "AND vuln_type NOT GLOB 't[0-9][0-9][0-9]*'"
)


def is_attack_plan_artifact(f: dict) -> bool:
    """True when a finding dict is really a leaked attack-chain *planner step*.

    Detected either by its explicit marker (fresh, in-memory) or by a vuln_type
    that is a bare MITRE technique id (survives a DB round-trip that strips the
    underscore-prefixed marker). Such entries are hypotheses, not detections.
    """
    if f.get("_attack_plan_step"):
        return True
    vt = (f.get("vuln_type") or f.get("type") or "").strip()
    return bool(_MITRE_TECHNIQUE_RE.match(vt))


def _is_junk_finding(f: dict) -> bool:
    """True for reportless noise: a finding carrying no usable type, no
    evidence, and no confidence signal, e.g. a stray log line or docstring that
    leaked into a scanner's output (seen live: a Python ``http.cookies.Morsel``
    deprecation string surfacing as a finding). Deliberately conservative, a
    genuine finding always has at least one of the three, so it never drops a
    real result.
    """
    # An attack-chain planner step is a hypothesis, not an observation, never a
    # persistable finding, regardless of the evidence/confidence it carries.
    if is_attack_plan_artifact(f):
        return True
    vt = (f.get("vuln_type") or f.get("type") or "").strip().lower()
    target = (f.get("target") or f.get("target_url") or f.get("host") or "").strip()
    # A CVE finding that names no host/target points a vulnerability at nothing,
    # you can't say what to patch. Drop it even though it carries a CVE and a
    # confidence (seen live: a stray CVE-2020-29396 with an empty target and
    # vuln_type 'unknown', which otherwise persisted as a bogus high-severity row).
    if _cve_id_of(f) and not target:
        return True
    if vt and vt != "unknown":
        return False
    if f.get("evidence"):
        return False
    conf = f.get("confidence")
    try:
        return not (conf is not None and float(conf) > 0)
    except (TypeError, ValueError):
        return True


def _is_fp_reviewed(f: dict) -> bool:
    """True when a finding carries an FP-suppression verdict, it went through the
    validator / FP-review layer, so its confidence is the *adjudicated* value and
    should win over a raw candidate's un-reviewed (usually higher) number."""
    return bool(f.get("fp_check_reasons")) or "confidence_bucket" in f \
        or "signal_count" in f


_MERGE_SEV_RANK = {"info": 0, "none": 0, "low": 1, "medium": 2, "moderate": 2,
                   "high": 3, "critical": 4}


def _sev_rank(f: dict) -> int:
    """Severity ordering for the merge tiebreak (unknown labels sort lowest)."""
    return _MERGE_SEV_RANK.get(str(f.get("severity") or "").strip().lower(), 0)


def _richer_finding(a: dict, b: dict) -> dict:
    """
    When two findings dedup to the same identity, keep the one carrying more
    signal. The evidence hierarchy, strongest first:

      1. Active proof (the exploitation engine's captured live command output, or
         a validator's "confirmed") outranks everything. A finding proven present
         is never dropped for a weaker banner/version copy of the same identity,
         not even an FP-reviewed one. This is the fix for a confirmed critical RCE
         (e.g. Samba usermap on host:139:CVE-2007-2447) that deduped against the
         version-based ``vulnerable_service`` match and was silently persisted
         with the banner copy's lower severity AND its Potential status. Among two
         proven copies the worse impact wins (higher severity, then confidence),
         so a proven Critical never hides behind a version match's lower band.
      2. Otherwise an FP-reviewed verdict is authoritative and wins outright, so a
         suppressor's confidence *downgrade* of an unproven candidate is not
         silently reverted.
      3. Otherwise higher confidence wins; ties break toward the larger evidence
         blob (a validated/scored finding is richer than a raw candidate).
    """
    from heaven.utils.cvss import _is_actively_validated
    a_val, b_val = _is_actively_validated(a), _is_actively_validated(b)
    if a_val != b_val:
        # Proof beats non-proof, regardless of FP-review status or confidence.
        return a if a_val else b
    if a_val and b_val:
        # Both proven: the worse impact wins, then higher confidence, then richer
        # evidence, FP-review status must never drop a proven finding.
        ra, rb = _sev_rank(a), _sev_rank(b)
        if ra != rb:
            return a if ra > rb else b
        ca = float(a.get("confidence", 0.0) or 0.0)
        cb = float(b.get("confidence", 0.0) or 0.0)
        if ca != cb:
            return a if ca > cb else b
        return b if len(str(b.get("evidence", ""))) >= len(str(a.get("evidence", ""))) else a
    a_rev, b_rev = _is_fp_reviewed(a), _is_fp_reviewed(b)
    if a_rev != b_rev:
        # The adjudicated copy wins even if the raw candidate's number is higher,
        # so a suppressor's confidence *downgrade* is not silently reverted.
        return a if a_rev else b
    ca = float(a.get("confidence", 0.0) or 0.0)
    cb = float(b.get("confidence", 0.0) or 0.0)
    if cb > ca:
        return b
    if ca > cb:
        return a
    return b if len(str(b.get("evidence", ""))) >= len(str(a.get("evidence", ""))) else a


# ── security-header family consolidation ────────────────────────────────────
#
# Two scanners legitimately probe response headers. misconfig_scanner emits ONE
# ``missing_security_headers`` *bundle* (its evidence names the headers it found
# absent) plus a ``clickjacking`` finding. auth_scanner emits one *granular*
# finding per header (``csp_missing``, ``no_x_content_type``,
# ``no_referrer_policy``, ``no_permissions_policy``, ``clickjacking_no_xfo``). On
# a host where BOTH run, the same missing header is reported two or three times
# under different vuln_types, and the identity-based dedup cannot merge them,
# because different vuln_types are different identities by design (that
# separation is what keeps a per-endpoint XSS distinct from an SQLi).
#
# This post-pass drops the misconfig *redundancies* for a host ONLY when the
# auth granular equivalents are present for that same host, so a scan mode that
# runs only ONE of the two scanners never loses coverage. HSTS is deliberately
# out of scope here: the bundle never names it (it is emitted separately as
# ``no_hsts`` by ssl_scanner), so nothing about HSTS is dropped.

# The granular per-header vuln_types auth_scanner (and its aliases) emit.
_GRANULAR_HEADER_TYPES = frozenset({
    "csp_missing", "missing_csp",
    "no_x_content_type", "x_content_type_missing",
    "no_referrer_policy", "referrer_policy_missing",
    "no_permissions_policy", "permissions_policy_missing",
    "clickjacking_no_xfo", "x_frame_options_missing",
})

# Each header the bundle can name (lower-cased) → the granular vuln_types that,
# if present for the host, individually report that same missing header. The
# bundle is dropped only when EVERY header it names is covered here, so
# consolidation can never silently drop a header nothing else reports.
_HEADER_BUNDLE_COVERAGE = {
    "content-security-policy": ("csp_missing", "missing_csp"),
    "x-frame-options": ("clickjacking_no_xfo", "x_frame_options_missing",
                        "clickjacking"),
    "x-content-type-options": ("no_x_content_type", "x_content_type_missing"),
}


# dns_recon emits a per-qualifier SPF finding (spf_soft_fail / spf_neutral /
# spf_open_relay) while email_scanner emits one comprehensive ``spf_analysis``
# that assesses the SAME published record. On a full scan both run, so one
# domain's SPF ``all`` qualifier is reported twice under different vuln_types,
# which identity-based dedup cannot merge (different vuln_type = different
# identity by design). spf_analysis subsumes each per-qualifier case and is at
# least as severe for every qualifier (critical for +all, high for ?all, and
# email_scanner's deliberate low for the widely-accepted ~all), so the
# per-qualifier copy is the redundant one.
_SPF_QUALIFIER_TYPES = frozenset({"spf_soft_fail", "spf_neutral", "spf_open_relay"})


def _consolidate_spf_family(findings: list) -> list:
    """Drop dns_recon's per-qualifier SPF finding for a domain when
    email_scanner's comprehensive ``spf_analysis`` is present for it.

    Conservative by construction: the per-qualifier copy is removed only when
    ``spf_analysis`` covers the SAME host, so a DNS-only scan (where
    email_scanner never runs) keeps its SPF finding and loses no coverage."""
    analysed_hosts = {
        _host_key(str(f.get("target", "")))
        for f in findings
        if isinstance(f, dict) and str(f.get("vuln_type", "")) == "spf_analysis"
    }
    if not analysed_hosts:
        return findings
    out: list = []
    for f in findings:
        if (isinstance(f, dict)
                and str(f.get("vuln_type", "")) in _SPF_QUALIFIER_TYPES
                and _host_key(str(f.get("target", ""))) in analysed_hosts):
            continue
        out.append(f)
    return out


def _consolidate_header_family(findings: list) -> list:
    """Drop the misconfig header *bundle* / duplicate clickjacking for a host
    when auth_scanner's granular per-header findings already cover it.

    Conservative by construction: a redundant finding is removed only when its
    granular equivalent is present for the SAME host, so nothing is lost on a
    mode that runs a single scanner. Operates on the already-deduped list, where
    host-level targets are normalised to :func:`_host_key`."""
    granular_by_host: dict[str, set[str]] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        vt = str(f.get("vuln_type", ""))
        if vt in _GRANULAR_HEADER_TYPES:
            host = _host_key(str(f.get("target", "")))
            granular_by_host.setdefault(host, set()).add(vt)

    if not granular_by_host:
        return findings  # auth_scanner did not run here, keep everything

    out: list = []
    for f in findings:
        if not isinstance(f, dict):
            out.append(f)
            continue
        vt = str(f.get("vuln_type", ""))
        present: set[str] | frozenset[str] = granular_by_host.get(
            _host_key(str(f.get("target", ""))), frozenset())
        if vt == "missing_security_headers":
            ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
            named = [str(h).lower() for h in (ev.get("missing_headers") or [])]
            if not named:  # evidence lost the list → require the full set it can name
                named = list(_HEADER_BUNDLE_COVERAGE)
            if all(any(g in present for g in _HEADER_BUNDLE_COVERAGE.get(h, ()))
                   for h in named):
                continue  # every header it names is individually reported → drop
        elif vt == "clickjacking" and "clickjacking_no_xfo" in present:
            continue  # auth's granular clickjacking_no_xfo covers this host → drop
        out.append(f)
    return out


def dedup_findings(findings: list) -> list:
    """
    Collapse findings that refer to the same vulnerability.

    One vuln flows through the pipeline as a candidate, then a validated
    finding, then a scored finding, and a single scanner emits it under both
    the ``findings`` and ``vulnerabilities`` keys. Summing all of those
    double-counts. This collapses them to one entry per stable identity (the
    same key :func:`_finding_hash` uses), keeping the richest copy, and
    normalises host-level targets so the UI shows one row per host.
    """
    best: dict[str, dict] = {}
    order: list[str] = []
    suppressed_keys: set[str] = set()
    for f in findings:
        if not isinstance(f, dict):
            continue
        if _is_junk_finding(f):
            continue
        target, vuln_type, param, endpoint, cve, port = _finding_identity(f)
        key = _finding_hash(target, vuln_type, param, endpoint, cve, port)
        # A finding the FP layer adjudicated as a false positive taints its whole
        # identity: drop every copy, including any raw candidate for the same
        # vuln that slipped through unmarked, so a rejected finding never reaches
        # the report, engagement store or UI. This is what makes the suppression
        # layer's verdicts actually take effect on the user-facing output.
        if f.get("suppressed") is True or f.get("result") == "false_positive":
            suppressed_keys.add(key)
            continue
        if key not in best:
            best[key] = dict(f)
            order.append(key)
        else:
            best[key] = _richer_finding(best[key], dict(f))
        if is_host_level(vuln_type):
            best[key]["target"] = _host_key(target)
    deduped = [best[k] for k in order if k not in suppressed_keys]
    return _consolidate_header_family(_consolidate_spf_family(deduped))


# Human-readable phrasing for the suppressor's machine reason codes, so a lead's
# "why it did not confirm" reads like a note a tester would write, not a token.
_LEAD_REASON_PHRASING = {
    "no_proof_artifact_capped_to_review": "no reproducible proof artifact was captured",
    "capped_at_high_single_signal": "only a single oracle fired (no independent corroboration)",
    "above_baseline_noise": "the signal was within baseline response noise",
    "rate_limited": "the target rate-limited the confirmation probes",
    "waf_interference": "a WAF/CDN interfered with the confirmation probes",
    "dynamic_content": "the endpoint returns dynamic content that mimicked the signal",
    "not_reproducible": "the signal did not reproduce on retry",
    "network_jitter": "network timing jitter could explain the signal",
    "suppressor_error": "the confirmation probe errored before it could decide",
}


def _lead_has_substance(f: dict) -> bool:
    """True when a dropped candidate carried a REAL observation worth a human.

    Pure noise (no evidence, no payload/param/signal) is not a lead, it is
    dropped as before. This keeps the lead channel meaningful rather than a
    dumping ground for every rejected probe.
    """
    ev = f.get("evidence")
    if isinstance(ev, dict) and ev:
        return True
    return any(f.get(k) for k in
               ("payload", "param", "parameter", "canary", "request", "response",
                "signals", "fp_check_reasons", "cve", "cve_id"))


def _lead_reason_from(f: dict) -> str:
    """Compose an honest, readable 'why it did not confirm' from the suppressor's
    own recorded reason codes (``fp_check_reasons``)."""
    reasons = [str(r) for r in (f.get("fp_check_reasons") or [])]
    phrases: list[str] = []
    for r in reasons:
        key = r.split(":", 1)[0]  # strip a ":detail" suffix (e.g. suppressor_error:X)
        phrase = _LEAD_REASON_PHRASING.get(key) or _LEAD_REASON_PHRASING.get(r)
        if phrase and phrase not in phrases:
            phrases.append(phrase)
    if phrases:
        return ("A signal was observed but not confirmed to the finding bar: "
                + "; ".join(phrases) + ".")
    return ("A signal was observed but could not be reproduced to the "
            "confirmation bar (below the finding threshold).")


def extract_leads(findings: list) -> list[dict]:
    """Distil honest leads from a raw finding stream.

    A *lead* is a candidate the FP layer adjudicated below the finding bar
    (``suppressed`` / ``result == "false_positive"``) that still carried a real
    observation. dedup_findings drops these from the user-facing findings; this
    surfaces the substantiated ones separately so a weak-but-real signal is
    handed to a human instead of vanishing silently. Deduped by the same
    identity hash, richest copy kept, so one lead per distinct observation.
    """
    best: dict[str, dict] = {}
    order: list[str] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        is_dropped = f.get("suppressed") is True or f.get("result") == "false_positive"
        if not is_dropped:
            continue
        if _is_junk_finding(f) or not _lead_has_substance(f):
            continue
        target, vuln_type, param, endpoint, cve, port = _finding_identity(f)
        key = _finding_hash(target, vuln_type, param, endpoint, cve, port)
        lead = dict(f)
        lead.setdefault("reason", _lead_reason_from(f))
        if key not in best:
            best[key] = lead
            order.append(key)
        else:
            best[key] = _richer_finding(best[key], lead)
    return [best[k] for k in order]


@dataclass
class Engagement:
    name: str
    client: str = ""
    statement_of_work: str = ""
    tester: str = ""
    created_at: str = ""
    updated_at: str = ""
    notes: str = ""
    id: Optional[int] = None


@dataclass
class ScopeEntry:
    target: str
    kind: str = "host"
    in_scope: bool = True
    criticality: str = "medium"  # low / medium / high / crown_jewel
    notes: str = ""
    added_at: str = ""
    id: Optional[int] = None


# Risk-score multipliers per asset criticality. Used to bias scan
# prioritisation and report ordering, a critical SQLi on a "crown_jewel"
# asset outranks the same finding on a "low"-criticality dev box.
CRITICALITY_MULTIPLIER = {
    "low":          0.7,
    "medium":       1.0,
    "high":         1.3,
    "crown_jewel":  1.5,
}


def _scope_kind_of(target: str) -> str:
    """Classify a scope entry into a scope-table ``kind``.

    A ``*.example.com`` / ``.example.com`` entry is a subdomain-wide ``domain``;
    a scheme'd entry is a ``url``; a dotted/slashed all-numeric entry is a
    ``cidr``; an all-numeric dotted entry is an ``ip``; anything else is a bare
    ``host``.
    """
    t = (target or "").strip().lower()
    if t.startswith("*.") or t.startswith("."):
        return "domain"
    if t.startswith("http://") or t.startswith("https://"):
        return "url"
    body = t.replace(".", "").replace("/", "")
    if "/" in t and body.isdigit():
        return "cidr"
    if t and all(c.isdigit() or c == "." for c in t):
        return "ip"
    return "host"


def _iter_program_json(parsed: object):
    """Yield ``(target, in_scope)`` pairs from a parsed program-scope JSON.

    Accepts the common HackerOne / Bugcrowd shapes and simple
    ``{"in_scope": [...], "out_of_scope": [...]}`` objects. Unknown shapes
    yield nothing rather than raising, so a malformed export degrades to "no
    entries imported" instead of a traceback.
    """
    def _asset_id(d: dict) -> str:
        for key in ("asset_identifier", "target", "name", "host", "url",
                    "identifier", "value"):
            v = d.get(key)
            if isinstance(v, str) and v.strip():
                return v.strip()
        return ""

    def _is_in(d: dict) -> bool:
        for key in ("eligible_for_submission", "in_scope", "inScope",
                    "eligible"):
            if key in d:
                return bool(d[key])
        return True  # default: present means in-scope unless marked otherwise

    if isinstance(parsed, dict):
        # Wrapper keys that hold the actual list(s).
        for wrap in ("scopes", "targets", "assets", "data"):
            if isinstance(parsed.get(wrap), (list, dict)):
                yield from _iter_program_json(parsed[wrap])
        for key, in_scope in (("in_scope", True), ("inScope", True),
                              ("out_of_scope", False), ("outOfScope", False),
                              ("excluded", False)):
            for item in parsed.get(key, []) or []:
                if isinstance(item, str):
                    yield item, in_scope
                elif isinstance(item, dict):
                    yield _asset_id(item), _is_in(item)
        return
    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, str):
                yield item, True
            elif isinstance(item, dict):
                yield _asset_id(item), _is_in(item)


@dataclass
class Finding:
    id: str
    scan_id: str
    target: str
    vuln_type: str
    title: str
    severity: str
    confidence: float = 0.0
    confidence_bucket: str = ""
    cve_id: str = ""
    risk_score: float = 0.0
    first_seen_at: str = ""
    last_seen_at: str = ""
    seen_count: int = 1
    status: str = "open"
    operator_notes: str = ""
    evidence: dict = field(default_factory=dict)


class EngagementStore:
    """SQLite-backed engagement state. One DB file per engagement."""

    # One-time data migrations (not schema) are guarded by PRAGMA user_version so
    # they run once per DB. Bump when a new _migrate_data step is added.
    _SCHEMA_VERSION = 1
    # db paths already migrated in THIS process, so a read-heavy page doesn't
    # re-open a connection just to re-check user_version on every store build.
    _MIGRATED_PATHS: set[str] = set()

    def __init__(self, db_path: Path | str, *, create: bool = True):
        self.db_path = Path(db_path)
        self._create = create
        # create=True (the default) materialises the DB immediately so writers
        # can persist. create=False opens the store read-only: if the file does
        # not exist yet it is NOT created, reads are served from an ephemeral
        # in-memory schema instead (see _conn). This stops a page-load that only
        # *reads* the fallback "default" engagement from leaving an empty
        # default.db behind, which used to haunt the dashboard switcher as a
        # "default, empty" row the user could never get rid of.
        if create:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_schema()
            self._harden_permissions()
        elif self.db_path.exists():
            # An existing engagement opened read-only (the findings list uses this
            # path) still gets the one-time data migrations, so a legacy row's
            # stored severity is reconciled the first time it is *viewed*, not
            # only after the next re-scan. Guarded by user_version, so it runs once
            # and never blocks a read if anything goes wrong.
            with suppress(Exception):
                self._migrate_data()
            # Narrow a legacy world-readable DB (and lock the directory) the first
            # time it is viewed, not only after the next re-scan.
            self._harden_permissions()

    def _harden_permissions(self) -> None:
        """Keep the engagement store owner-only on disk (CWE-276).

        A per-engagement DB holds discovered findings, credentials, internal
        hostnames and evidence captured from the client network, so it must
        never be world-readable. SQLite creates the ``.db`` file and its
        ``-wal`` / ``-shm`` sidecars honouring the process umask, which on a
        shared host (a team jump box, a CI runner) leaves them 0644. Lock the
        containing directory to 0700, the durable backstop that also covers the
        short-lived WAL/SHM sidecars whatever their own mode, and narrow the DB
        file to 0600. Best-effort: a chmod failure (a non-POSIX filesystem, or a
        file owned by another user) must never break opening a store, and only
        an over-broad mode is tightened (this never widens permissions)."""
        with suppress(OSError):
            os.chmod(self.db_path.parent, 0o700)
        for name in (self.db_path.name,
                     self.db_path.name + "-wal",
                     self.db_path.name + "-shm"):
            p = self.db_path.with_name(name)
            with suppress(OSError):
                if p.exists() and (p.stat().st_mode & 0o077):
                    os.chmod(p, 0o600)

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        # Read-only view of a not-yet-scanned engagement: serve an ephemeral
        # in-memory schema so reads return empty results without materialising
        # an empty file on disk. Writers always use create=True, so this branch
        # is never taken for a write.
        if not self._create and not self.db_path.exists():
            mem = sqlite3.connect(":memory:")
            mem.row_factory = sqlite3.Row
            mem.executescript(SCHEMA)
            try:
                yield mem
            finally:
                mem.close()
            return
        # timeout=30 + WAL: the API flushes findings on every scan-progress
        # callback while record_scan_complete writes concurrently. Without
        # these, concurrent writers hit "database is locked" and findings
        # are lost. WAL allows a reader + writer without blocking.
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA busy_timeout = 30000")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._conn() as c:
            c.executescript(SCHEMA)
            # Additive migrations for DBs created by an earlier schema. SQLite's
            # CREATE TABLE IF NOT EXISTS never adds a column to an existing table,
            # so a store from before `tester` existed would break the moment the
            # column is written. Add it idempotently.
            cols = {r["name"] for r in c.execute("PRAGMA table_info(engagement)")}
            if "tester" not in cols:
                c.execute("ALTER TABLE engagement ADD COLUMN tester TEXT")
        self._migrate_data()

    def _migrate_data(self) -> None:
        """Run one-time, idempotent DATA migrations, guarded by PRAGMA
        user_version so they run once per DB no matter how often it is opened.
        Cheap after the first run: a single PRAGMA read, then a no-op."""
        key = str(self.db_path)
        if key in self._MIGRATED_PATHS:
            return
        with self._conn() as c:
            row = c.execute("PRAGMA user_version").fetchone()
            version = int((row[0] if row else 0) or 0)
            if version < self._SCHEMA_VERSION:
                if version < 1:
                    # v1: realign every stored severity to the CVSS-reconciled
                    # band so the findings list stops showing "Critical" for a
                    # finding whose detail page (which already reconciled on read)
                    # shows "High".
                    self._reconcile_stored_severities(c)
                # PRAGMA can't be parametrised; the value is a trusted constant.
                c.execute(f"PRAGMA user_version = {int(self._SCHEMA_VERSION)}")
        self._MIGRATED_PATHS.add(key)

    def _reconcile_stored_severities(self, c: sqlite3.Connection) -> None:
        """Realign every legacy row's stored ``severity`` to the authoritative,
        CVSS-reconciled band, so a DB written before write-time reconciliation
        stops disagreeing with its own detail page / report. Idempotent."""
        try:
            from heaven.devsecops.vuln_kb import canonical_severity
        except Exception:  # noqa: BLE001 - KB optional; leave rows untouched
            return
        rows = c.execute(
            "SELECT id, target, vuln_type, title, severity, cve_id, confidence, "
            "evidence_json FROM findings"
        ).fetchall()
        for r in rows:
            ev: dict = {}
            if r["evidence_json"]:
                try:
                    parsed = json.loads(r["evidence_json"])
                    # evidence_json is normally an object, but a scanner could have
                    # persisted a bare JSON string/number/list; keep it a dict so
                    # every reader (reports, Burp export) can rely on the shape.
                    ev = parsed if isinstance(parsed, dict) else {}
                except json.JSONDecodeError:
                    ev = {}
            canon = ""
            with suppress(Exception):
                canon = canonical_severity({
                    "target": r["target"], "vuln_type": r["vuln_type"],
                    "title": r["title"], "severity": r["severity"],
                    "cve_id": r["cve_id"] or "", "confidence": r["confidence"],
                    "evidence": ev,
                })
            if canon and canon != (r["severity"] or "").strip().lower():
                c.execute(
                    "UPDATE findings SET severity = ? WHERE id = ?", (canon, r["id"])
                )

    # ── Engagement metadata ────────────────────────────────────────────
    def create_engagement(self, name: str, client: str = "",
                          statement_of_work: str = "", tester: str = "") -> Engagement:
        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as c:
            cur = c.execute(
                "INSERT OR IGNORE INTO engagement "
                "(name, client, statement_of_work, tester, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (name, client, statement_of_work, tester, now, now),
            )
            if cur.rowcount == 0:
                # Already exists, return it
                row = c.execute("SELECT * FROM engagement WHERE name = ?", (name,)).fetchone()
                return Engagement(**dict(row))
        return Engagement(name=name, client=client, statement_of_work=statement_of_work,
                          tester=tester, created_at=now, updated_at=now)

    def get_engagement(self) -> Optional[Engagement]:
        """Return this store's engagement, deterministically.

        A single DB file can end up holding more than one ``engagement`` row,
        e.g. the demo seeder once wrote ``demo (sample data)`` into a real
        engagement's DB. A bare ``LIMIT 1`` with no ordering then returned an
        arbitrary row (often the stale demo one), so the dashboard label and the
        downloaded report filename showed "demo" for a genuine scan.

        Resolve it against the DB's own filename, which *is* the canonical
        engagement name (``engagements/<name>.db``): prefer the row whose name
        matches that stem, then the most-recently-updated row, then any row.
        """
        stem = self.db_path.stem
        with self._conn() as c:
            row = c.execute(
                "SELECT * FROM engagement WHERE name = ? LIMIT 1", (stem,)
            ).fetchone()
            if row is None:
                row = c.execute(
                    "SELECT * FROM engagement ORDER BY updated_at DESC, id DESC LIMIT 1"
                ).fetchone()
            return Engagement(**dict(row)) if row else None

    def set_engagement_name(self, new_name: str) -> None:
        """Rename this store's engagement row to ``new_name``.

        The canonical name is the DB filename stem and ``get_engagement``
        resolves the row by that stem, so after the DB file is renamed the in-DB
        ``engagement.name`` must be rewritten to match or the label falls back to
        a stale row. Updates the row ``get_engagement`` would pick (the
        most-recently-updated one), leaves any other rows untouched, and is
        constraint-safe if a row already carries the target name.
        """
        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as c:
            row = c.execute(
                "SELECT id FROM engagement ORDER BY updated_at DESC, id DESC LIMIT 1"
            ).fetchone()
            if row is None:
                c.execute(
                    "INSERT INTO engagement (name, client, statement_of_work, "
                    "created_at, updated_at) VALUES (?, '', '', ?, ?)",
                    (new_name, now, now),
                )
                return
            clash = c.execute(
                "SELECT id FROM engagement WHERE name = ? AND id != ?",
                (new_name, row["id"]),
            ).fetchone()
            if clash is not None:
                # Another row already holds the target name (the column is
                # UNIQUE). The rename target file did not exist, so this is an
                # internal duplicate, leave it rather than violate the constraint.
                return
            c.execute(
                "UPDATE engagement SET name = ?, updated_at = ? WHERE id = ?",
                (new_name, now, row["id"]),
            )

    def update_engagement_details(
        self,
        *,
        client: Optional[str] = None,
        statement_of_work: Optional[str] = None,
        tester: Optional[str] = None,
    ) -> Optional["Engagement"]:
        """Update the Client, Statement-of-work and/or Tester on this engagement.

        Only the fields explicitly passed (non-``None``) are written; the others
        are preserved, so the caller can PATCH one field at a time. Targets the
        very row ``get_engagement`` resolves (name == the DB filename stem first,
        else the most-recently-updated) so the dashboard label, findings and
        reports keep reading the same row. If the DB has no engagement row yet
        (a switched-to but never-scanned engagement) one is created under the
        canonical stem name. Returns the refreshed engagement.
        """
        now = datetime.now(timezone.utc).isoformat()
        stem = self.db_path.stem
        with self._conn() as c:
            row = c.execute(
                "SELECT * FROM engagement WHERE name = ? LIMIT 1", (stem,)
            ).fetchone()
            if row is None:
                row = c.execute(
                    "SELECT * FROM engagement ORDER BY updated_at DESC, id DESC LIMIT 1"
                ).fetchone()
            if row is None:
                c.execute(
                    "INSERT INTO engagement (name, client, statement_of_work, "
                    "tester, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (stem, client or "", statement_of_work or "", tester or "",
                     now, now),
                )
            else:
                new_client = row["client"] if client is None else client
                new_sow = (
                    row["statement_of_work"]
                    if statement_of_work is None
                    else statement_of_work
                )
                new_tester = row["tester"] if tester is None else tester
                c.execute(
                    "UPDATE engagement SET client = ?, statement_of_work = ?, "
                    "tester = ?, updated_at = ? WHERE id = ?",
                    (new_client, new_sow, new_tester, now, row["id"]),
                )
        return self.get_engagement()

    # ── Scope ──────────────────────────────────────────────────────────
    def add_scope(self, target: str, kind: str = "host", in_scope: bool = True,
                  notes: str = "", criticality: str = "medium") -> None:
        if criticality not in CRITICALITY_MULTIPLIER:
            raise ValueError(
                f"criticality must be one of {sorted(CRITICALITY_MULTIPLIER)}, "
                f"got {criticality!r}"
            )
        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as c:
            # Migration-safe insert: try the 6-column form; if criticality
            # doesn't exist (older engagement DB) add it and retry.
            try:
                c.execute(
                    "INSERT OR REPLACE INTO scope "
                    "(target, kind, in_scope, criticality, notes, added_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (target, kind, 1 if in_scope else 0, criticality, notes, now),
                )
            except sqlite3.OperationalError:
                c.execute(
                    "ALTER TABLE scope ADD COLUMN criticality TEXT NOT NULL "
                    "DEFAULT 'medium'"
                )
                c.execute(
                    "INSERT OR REPLACE INTO scope "
                    "(target, kind, in_scope, criticality, notes, added_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (target, kind, 1 if in_scope else 0, criticality, notes, now),
                )

    def purge_demo_artifacts(self) -> int:
        """Strip leftover sample-data rows from a *real* engagement DB.

        The demo seeder used to write into whatever engagement was active,
        leaving behind a ``demo (sample data)`` engagement row and scope targets
        in the reserved demo ranges. Even after the operator deleted the demo
        findings, those rows persisted and leaked "demo" into the dashboard
        label / report filename. This removes exactly those artifacts (and
        nothing else, real findings and scope are never touched). Returns the
        number of rows removed. Safe/no-op on a clean or demo DB.
        """
        demo_engagement_name = "demo (sample data)"
        demo_scope = (
            "https://demo.heaven.local", "demo.heaven.local",
            "10.10.10.10/32", "10.10.10.0/24",
        )
        removed = 0
        with self._conn() as c:
            removed += c.execute(
                "DELETE FROM engagement WHERE name = ?", (demo_engagement_name,)
            ).rowcount
            for t in demo_scope:
                removed += c.execute(
                    "DELETE FROM scope WHERE target = ?", (t,)
                ).rowcount
        if removed:
            logger.info("Purged %d leftover demo artifact(s) from %s",
                        removed, self.db_path.name)
        return removed

    def remove_scope(self, target: str) -> bool:
        with self._conn() as c:
            cur = c.execute("DELETE FROM scope WHERE target = ?", (target,))
            return cur.rowcount > 0

    def list_scope(self, in_scope_only: bool = True) -> list[ScopeEntry]:
        with self._conn() as c:
            if in_scope_only:
                rows = c.execute("SELECT * FROM scope WHERE in_scope = 1 ORDER BY target").fetchall()
            else:
                rows = c.execute("SELECT * FROM scope ORDER BY target").fetchall()
            entries: list[ScopeEntry] = []
            for r in rows:
                row_dict = dict(r)
                entries.append(ScopeEntry(
                    id=row_dict.get("id"),
                    target=row_dict["target"],
                    kind=row_dict["kind"],
                    in_scope=bool(row_dict.get("in_scope", 1)),
                    criticality=row_dict.get("criticality") or "medium",
                    notes=row_dict.get("notes") or "",
                    added_at=row_dict.get("added_at") or "",
                ))
            return entries

    def is_in_scope(self, target: str) -> bool:
        """Check if a target is explicitly authorized in this engagement.

        Matches exactly first (an identical URL / hostname / IP / CIDR entry),
        then by host, so a scope entry and a target that name the same host match
        across forms (``www.example.com`` in scope authorizes
        ``https://www.example.com`` and ``www.example.com:443``, and a scoped URL
        authorizes its bare host). Host matching is exact and never widens scope:
        a scoped ``example.com`` does not authorize ``sub.example.com``. An IP or
        CIDR target is authorized when it falls *inside* an in-scope CIDR, so
        adding ``192.168.1.0/24`` covers every host in it, but never when it is
        broader than what was authorized.

        Out-of-scope entries WIN: an explicit exclusion (an exact host, or a CIDR
        that contains the target) is subtracted from everything the in-scope
        entries would otherwise allow, so a target inside an in-scope ``10.0.0.0/8``
        but also inside an out-of-scope ``10.5.5.0/24`` is NOT authorized. This
        mirrors ``feedback.ScopeGuard``, which subtracts exclusions at runtime."""
        import ipaddress
        from urllib.parse import urlparse

        with self._conn() as c:
            row = c.execute(
                "SELECT in_scope FROM scope WHERE target = ?", (target,)
            ).fetchone()
            if row is not None:
                # An exact entry is the most specific statement about this target
                # and is authoritative (an explicit `10.5.5.5` in-scope stands
                # even under an out-of-scope `10.5.5.0/24`).
                return bool(row["in_scope"])

            # Host match, then range containment. A target is covered by an entry
            # when it names the SAME host (so `www.example.com` covers
            # `https://www.example.com`, `www.example.com:443` and
            # `www.example.com/path`, and a scoped URL covers its bare host), or
            # when it is an IP/CIDR contained by the entry's range. Host matching
            # is EXACT: `example.com` never pulls in `sub.example.com`, so scope
            # is matched here, never widened (the orchestrator's ScopeGuard
            # governs hosts discovered mid-scan).
            def _host_key(s: str) -> str:
                s = (s or "").strip().lower()
                if not s:
                    return ""
                # A bare IPv6 literal has >=2 colons and must be bracketed or
                # urlparse mis-splits it on a colon ("2001:db8::1" -> "2001"),
                # collapsing every IPv6 host to the same bogus key. Bracket the
                # host chunk so IPv6 host-equality is exact; an IPv6 CIDR then
                # yields its network address, which won't equal a host inside it,
                # so containment is correctly left to the CIDR logic below.
                body = s.split("://", 1)[-1].split("/", 1)[0]
                if "[" not in s and body.count(":") >= 2:
                    s = s.replace(body, f"[{body}]", 1)
                try:
                    return urlparse(s if "://" in s else "//" + s).hostname or ""
                except ValueError:
                    return ""

            t_host = _host_key(target)
            probe = target
            if "://" in probe:
                probe = urlparse(probe).hostname or ""
            try:
                t_net = ipaddress.ip_network(probe, strict=False)
            except ValueError:
                t_net = None

            def _covered_by(flag: int) -> bool:
                """True when the target is host-exact or CIDR-contained by any
                scope row with this ``in_scope`` flag."""
                for r in c.execute(
                    "SELECT target FROM scope WHERE in_scope = ?", (flag,)
                ).fetchall():
                    cand = r["target"]
                    if t_host and _host_key(cand) == t_host:
                        return True
                    if t_net is None:
                        continue
                    cand_net = cand
                    if "://" in cand_net:
                        cand_net = urlparse(cand_net).hostname or ""
                    try:
                        c_net = ipaddress.ip_network(cand_net, strict=False)
                    except ValueError:
                        continue
                    try:
                        # subnet_of raises TypeError across IPv4/IPv6, caught below.
                        if t_net.subnet_of(c_net):  # type: ignore[arg-type]
                            return True
                    except TypeError:
                        continue  # mixed IPv4 / IPv6, not comparable
                return False

            # Exclusions are subtracted first, then inclusions are honoured.
            if _covered_by(0):
                return False
            return _covered_by(1)

    def criticality_for_target(self, target: str) -> str:
        """Look up the criticality tag for a target. Returns 'medium' (the
        neutral multiplier) when the target isn't in scope or the column
        doesn't exist on older DBs.

        Matches exact target first, then prefix (so a finding at
        https://app.example.com/login inherits the 'crown_jewel' tag of
        https://app.example.com)."""
        with self._conn() as c:
            try:
                row = c.execute(
                    "SELECT criticality FROM scope "
                    "WHERE target = ? OR ? LIKE target || '%' "
                    "ORDER BY length(target) DESC LIMIT 1",
                    (target, target),
                ).fetchone()
                if row and row["criticality"]:
                    return str(row["criticality"])
            except sqlite3.OperationalError:
                pass
        return "medium"

    def criticality_multiplier(self, target: str) -> float:
        """Return the risk-score multiplier (0.7 / 1.0 / 1.3 / 1.5) for a target."""
        return CRITICALITY_MULTIPLIER.get(
            self.criticality_for_target(target), 1.0,
        )

    def import_scope_file(self, path: Path | str) -> int:
        """Import a scope file (one target per line, # for comments)."""
        path = Path(path)
        count = 0
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            self.add_scope(line, kind=_scope_kind_of(line))
            count += 1
        return count

    def import_program_scope(self, path: Path | str) -> dict[str, int]:
        """Import a bug-bounty program's scope, in-scope AND out-of-scope.

        Unlike :meth:`import_scope_file` (every line is in-scope), this
        understands the shapes programs actually publish, so a HackerOne /
        Bugcrowd scope can be loaded directly:

        * **JSON**, a list of asset dicts (``asset_identifier`` /
          ``eligible_for_submission`` as HackerOne emits, or ``target`` /
          ``in_scope`` as Bugcrowd does), or an object with ``in_scope`` /
          ``out_of_scope`` string lists, or one wrapping either under
          ``scopes`` / ``targets``.
        * **Text**, one target per line. A line beginning with ``!`` is
          out-of-scope; a comment line naming "out of scope" / "excluded"
          switches the following lines to out-of-scope (and "in scope" back).
          A ``*.example.com`` / ``.example.com`` entry is stored as a ``domain``
          (subdomain-wide) so recon and ScopeGuard treat it as a wildcard.

        Returns ``{"in_scope": n, "out_of_scope": m}``. Nothing here authorises
        a host; it only records what the program published.
        """
        import json

        path = Path(path)
        raw = path.read_text()
        added = {"in_scope": 0, "out_of_scope": 0}

        def _record(target: str, in_scope: bool) -> None:
            target = (target or "").strip()
            if not target:
                return
            self.add_scope(target, kind=_scope_kind_of(target), in_scope=in_scope)
            added["in_scope" if in_scope else "out_of_scope"] += 1

        stripped = raw.lstrip()
        is_json = path.suffix.lower() == ".json" or stripped[:1] in ("{", "[")
        parsed = None
        if is_json:
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = None  # fall through to text parsing

        if parsed is not None:
            for target, in_scope in _iter_program_json(parsed):
                _record(target, in_scope)
            return added

        # Text form, with section markers and the ``!`` out-of-scope prefix.
        current_in = True
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            if line.startswith("#"):
                low = line.lower()
                if "out of scope" in low or "out-of-scope" in low or "excluded" in low:
                    current_in = False
                elif "in scope" in low or "in-scope" in low:
                    current_in = True
                continue
            if line.startswith("!"):
                _record(line[1:].strip(), in_scope=False)
            else:
                _record(line, in_scope=current_in)
        return added

    # ── Scans ──────────────────────────────────────────────────────────
    def record_scan_start(self, scan_id: str, name: str = "", mode: str = "",
                          config: Optional[dict] = None) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as c:
            c.execute(
                "INSERT OR REPLACE INTO scans (id, name, mode, started_at, status, config_json) "
                "VALUES (?, ?, ?, ?, 'running', ?)",
                (scan_id, name, mode, now, json.dumps(config or {})),
            )

    def record_scan_complete(self, scan_id: str, summary: dict,
                             status: str = "completed") -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as c:
            c.execute(
                "UPDATE scans SET completed_at = ?, status = ?, summary_json = ? WHERE id = ?",
                (now, status, json.dumps(summary), scan_id),
            )

    def prune_scan_findings(self, scan_id: str, keep_ids) -> int:
        """Delete this scan's findings whose id is not in ``keep_ids``.

        Reconciles the store to a scan's FINAL authoritative finding set after a
        live progress flush persisted intermediate candidates that the final
        dedup / FP-suppression later dropped. Only rows whose ``scan_id`` matches
        are considered, so findings owned by other scans are never touched.
        Returns the number of rows removed.
        """
        keep = {str(k) for k in (keep_ids or ())}
        with self._conn() as c:
            rows = c.execute(
                "SELECT id FROM findings WHERE scan_id = ?", (scan_id,)
            ).fetchall()
            stale = [r[0] for r in rows if r[0] not in keep]
            for fid in stale:
                c.execute("DELETE FROM findings WHERE id = ?", (fid,))
            return len(stale)

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a scan and everything it produced (findings + checkpoints).

        Returns True if the scan row (or any of its findings) existed. Used by
        the API's "remove scan" action so an operator can prune runs from the
        engagement without hand-editing the SQLite file.
        """
        with self._conn() as c:
            existed = c.execute(
                "SELECT 1 FROM scans WHERE id = ? "
                "UNION SELECT 1 FROM findings WHERE scan_id = ? LIMIT 1",
                (scan_id, scan_id),
            ).fetchone()
            c.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
            c.execute("DELETE FROM scan_checkpoints WHERE scan_id = ?", (scan_id,))
            c.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            return existed is not None

    def get_scan(self, scan_id: str) -> Optional[dict]:
        """Fetch a single scan row (with its deduped finding count), or None."""
        with self._conn() as c:
            row = c.execute(
                "SELECT *, "
                "(SELECT COUNT(*) FROM findings WHERE findings.scan_id = scans.id "
                f"AND {_NOT_ARTIFACT_SQL}) "
                "AS findings_count "
                "FROM scans WHERE id = ?",
                (scan_id,),
            ).fetchone()
            return dict(row) if row else None

    def list_scans(self, limit: int = 50) -> list[dict]:
        """List scans, each annotated with its deduped finding count."""
        with self._conn() as c:
            rows = c.execute(
                "SELECT *, "
                "(SELECT COUNT(*) FROM findings WHERE findings.scan_id = scans.id "
                f"AND {_NOT_ARTIFACT_SQL}) "
                "AS findings_count "
                "FROM scans ORDER BY started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def iter_scan_modes(self) -> list[tuple[str, str]]:
        """``(scan_id, mode)`` for every scan, with ``mode`` lower-cased.

        A deliberately cheap companion to :meth:`list_scans` for callers that
        only need to classify scans by mode, e.g. the dashboard excluding
        SAST/SCA code-analysis scans from the host topology on every poll. It
        skips the ``config_json`` blob and the per-scan finding-count subquery
        that ``SELECT *`` carries, so it stays fast on a long-running engagement
        with hundreds of scans. ``mode`` matches what ``_scan_mode_of`` reads for
        a persisted row (the ``mode`` column), so the result is equivalent.
        """
        with self._conn() as c:
            rows = c.execute("SELECT id, mode FROM scans").fetchall()
            return [(r["id"], (r["mode"] or "").lower()) for r in rows]

    # ── Scan checkpoints (resumable scans) ─────────────────────────────
    def checkpoint_task(self, scan_id: str, task_id: str, task_name: str,
                         state: str, result: Optional[dict] = None) -> None:
        """Record a task's terminal state so the scan can resume after crash."""
        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as c:
            c.execute(
                "INSERT OR REPLACE INTO scan_checkpoints "
                "(scan_id, task_id, task_name, state, result_json, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (scan_id, task_id, task_name, state,
                 json.dumps(result, default=str) if result else None, now),
            )

    def load_checkpoints(self, scan_id: str) -> dict[str, dict]:
        """Return {task_id: {state, result, ...}} for resume logic."""
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM scan_checkpoints WHERE scan_id = ?", (scan_id,)
            ).fetchall()
            out = {}
            for r in rows:
                result = None
                if r["result_json"]:
                    try:
                        result = json.loads(r["result_json"])
                    except json.JSONDecodeError:
                        pass
                out[r["task_id"]] = {
                    "task_id": r["task_id"],
                    "task_name": r["task_name"],
                    "state": r["state"],
                    "result": result,
                    "updated_at": r["updated_at"],
                }
            return out

    def pause_scan(self, scan_id: str) -> bool:
        try:
            with self._conn() as conn:
                conn.execute(
                    "UPDATE scans SET status='paused' WHERE id=?",
                    (scan_id,)
                )
            return True
        except Exception:
            return False

    def get_scan_state(self, scan_id: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT id, name, status, config_json, started_at FROM scans WHERE id=?",
                (scan_id,)
            ).fetchone()
        if not row:
            return None
        return {"id": row[0], "name": row[1], "status": row[2],
                "config_json": row[3], "started_at": row[4]}

    def list_all_scans(self, limit: int = 50) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                f"""SELECT id, name, status, started_at, completed_at,
                          (SELECT COUNT(*) FROM findings WHERE scan_id=scans.id
                           AND {_NOT_ARTIFACT_SQL}) as n_findings
                   FROM scans ORDER BY started_at DESC LIMIT ?""",
                (limit,)
            ).fetchall()
        return [{"id": r[0], "name": r[1], "status": r[2],
                 "started_at": r[3], "completed_at": r[4],
                 "findings": r[5]} for r in rows]

    def find_resumable_scans(self) -> list[dict]:
        """Find scans that didn't finish (for resume command / web resume).

        Includes ``paused`` and ``interrupted`` as well as ``running``/``pending``
        so a scan that was paused, or orphaned by a killed process (see
        :meth:`mark_orphaned_scans_interrupted`), can be continued from its
        checkpoints, previously those two states were silently unresumable.
        """
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM scans "
                "WHERE status IN ('running', 'pending', 'paused', 'interrupted') "
                "ORDER BY started_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def resumable_scans_since(self, cutoff_iso: str) -> list[dict]:
        """Orphaned (``interrupted``) scans whose last activity is at/after ``cutoff_iso``.

        "Last activity" is the most recent checkpoint update for the scan, falling
        back to ``started_at`` when it has not checkpointed a task yet. The server's
        startup auto-resume uses this to continue scans that were running when the
        process last stopped (e.g. the app restarted) without resurrecting scans
        abandoned long ago. Timestamps are ISO-8601 UTC, so a plain string
        comparison orders them correctly. Newest activity first.

        Only ``interrupted`` is returned, not ``paused``: a scan is ``interrupted``
        when a stopped process orphaned it (see
        :meth:`mark_orphaned_scans_interrupted`), which is what auto-resume is meant
        to recover, whereas ``paused`` is a deliberate operator action and must stay
        paused until the operator themselves resumes it. The manual resume list
        (:meth:`find_resumable_scans`) still offers paused scans.
        """
        with self._conn() as c:
            rows = c.execute(
                "SELECT s.*, COALESCE("
                "  (SELECT MAX(cp.updated_at) FROM scan_checkpoints cp "
                "   WHERE cp.scan_id = s.id), s.started_at) AS last_activity "
                "FROM scans s "
                "WHERE s.status = 'interrupted' "
                "ORDER BY last_activity DESC"
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            if (d.get("last_activity") or "") >= cutoff_iso:
                out.append(d)
        return out

    def record_scan_resumed(self, scan_id: str) -> bool:
        """Mark a scan ``running`` again for a resume, keeping its config + row.

        Unlike :meth:`record_scan_start` (INSERT OR REPLACE, which would reset the
        row and wipe the stored config/summary), this only flips status back to
        ``running`` and clears ``completed_at``, the checkpoints and replayable
        config the resume needs are preserved.
        """
        try:
            with self._conn() as c:
                c.execute(
                    "UPDATE scans SET status='running', completed_at=NULL WHERE id=?",
                    (scan_id,),
                )
            return True
        except sqlite3.Error:
            return False

    def record_scan_interrupted(self, scan_id: str) -> bool:
        """Mark one scan ``interrupted`` (keeps checkpoints so it can resume)."""
        try:
            with self._conn() as c:
                c.execute(
                    "UPDATE scans SET status='interrupted' WHERE id=? "
                    "AND status IN ('running','pending')",
                    (scan_id,),
                )
            return True
        except sqlite3.Error:
            return False

    def mark_orphaned_scans_interrupted(self) -> int:
        """Reconcile scans left ``running``/``pending`` by a killed process.

        A scan persists ``running`` at start and only flips to a terminal state
        from inside the live process; if that process is killed (crash, ``Ctrl-C``,
        the app closed) the row is stranded ``running`` forever and the UI shows a
        perpetual, ticking "running" scan that nothing is driving. Called once at
        server startup, this flips every such row to ``interrupted``, checkpoints
        are preserved, so the scan becomes resumable. Returns the number reconciled.
        """
        with self._conn() as c:
            cur = c.execute(
                "UPDATE scans SET status='interrupted' "
                "WHERE status IN ('running','pending')"
            )
            return cur.rowcount or 0

    # ── Operator-set device labels (Assets manual override) ─────────────
    def set_host_label(self, host: str, *, device_name: Optional[str] = None,
                       device_type: Optional[str] = None,
                       notes: Optional[str] = None) -> None:
        """Upsert an operator-set device name/type for a host (bare host/IP key).

        Only the provided fields are changed; passing an empty string clears a
        field, ``None`` leaves it untouched. Authoritative human input, the
        inventory ranks these above any scan-inferred value.
        """
        host = (host or "").strip().lower()
        if not host:
            raise ValueError("host is required")
        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as c:
            row = c.execute(
                "SELECT device_name, device_type, notes FROM host_labels WHERE host=?",
                (host,),
            ).fetchone()
            cur_name = row["device_name"] if row else None
            cur_type = row["device_type"] if row else None
            cur_notes = row["notes"] if row else None
            new_name = cur_name if device_name is None else device_name.strip()
            new_type = cur_type if device_type is None else device_type.strip()
            new_notes = cur_notes if notes is None else notes.strip()
            c.execute(
                "INSERT INTO host_labels (host, device_name, device_type, notes, updated_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(host) DO UPDATE SET device_name=excluded.device_name, "
                "device_type=excluded.device_type, notes=excluded.notes, "
                "updated_at=excluded.updated_at",
                (host, new_name or None, new_type or None, new_notes or None, now),
            )

    def get_host_labels(self) -> dict[str, dict]:
        """Return ``{host: {device_name, device_type, notes}}`` for all labels."""
        out: dict[str, dict] = {}
        with self._conn() as c:
            for r in c.execute(
                "SELECT host, device_name, device_type, notes FROM host_labels"
            ).fetchall():
                out[r["host"]] = {
                    "device_name": r["device_name"] or "",
                    "device_type": r["device_type"] or "",
                    "notes": r["notes"] or "",
                }
        return out

    # ── Findings ───────────────────────────────────────────────────────
    def upsert_finding(self, scan_id: str, finding: dict) -> str:
        """
        Insert a finding or update an existing one (dedup on hash).

        Returns the finding ID. If the finding already exists, increments
        seen_count and updates last_seen_at, but preserves operator_notes
        and status.
        """
        # Derive identity from the SAME single source dedup_findings uses, so the
        # store can't drift from the in-memory dedup (they did: the per-product
        # discriminator for `potential_vulnerable_service` lived only in
        # _finding_identity, so two products' roll-ups deduped in memory but then
        # RE-collided here at persist and one product's candidate CVEs vanished).
        target, vuln_type, param, endpoint, cve, port = _finding_identity(finding)
        # Always derive the id from content. A scanner-supplied "id" is not a
        # stable cross-scan identifier and would defeat dedup, the content
        # hash IS the canonical id. The CVE + port are part of the identity so
        # distinct CVEs on the same host each get their own row instead of
        # collapsing into one (with a non-deterministic surviving cve_id).
        fid = _finding_hash(target, vuln_type, param, endpoint, cve, port)
        # Host-level findings (missing headers, TLS, smuggling, SPF/DMARC)
        # store the host as the target so the UI shows one row per host, not
        # one per crawled path.
        if is_host_level(vuln_type):
            target = _host_key(target)

        now = datetime.now(timezone.utc).isoformat()

        with self._conn() as c:
            # Auto-register scan if missing, keeps the API forgiving when callers
            # drop a finding without explicit record_scan_start
            scan_exists = c.execute(
                "SELECT 1 FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
            if not scan_exists:
                c.execute(
                    "INSERT INTO scans (id, started_at, status) VALUES (?, ?, 'completed')",
                    (scan_id, now),
                )

            existing = c.execute("SELECT * FROM findings WHERE id = ?", (fid,)).fetchone()
            # Enrich evidence with top-level fields so they survive DB round-trip
            evidence = dict(finding.get("evidence", {}))
            if "method" not in evidence and finding.get("method"):
                evidence["method"] = finding["method"]
            if "param" not in evidence and finding.get("param"):
                evidence["param"] = finding["param"]
            if "url" not in evidence and finding.get("request_url"):
                evidence["url"] = finding["request_url"]
            # Preserve the ML scoring detail so the web FindingDetail can show it
            # (the column only holds the headline score).
            for mlk in ("predicted_cvss_score", "priority_score", "risk_band",
                        "epss", "in_kev"):
                if mlk not in evidence and finding.get(mlk) is not None:
                    evidence[mlk] = finding[mlk]
            # Preserve the component-identity fields (product / version / CWE /
            # exploit availability) so per-CVE remediation and the finding detail
            # can be reconstructed after the DB round-trip, the columns don't
            # hold these, so without this they'd be lost.
            for ck in ("product", "version", "cwe", "exploit_available"):
                if ck not in evidence and finding.get(ck):
                    evidence[ck] = finding[ck]
            # Preserve the real, published per-finding CVSS base score + vector.
            # The findings table has no cvss column, so without this every CVE
            # finding loses its true score (8.1, 9.8, 5.9, …) and the report/UI
            # collapse them ALL onto the vulnerable_component class "typical"
            # constant (7.5), the "every Critical shows 7.5" bug. evidence is the
            # round-trip-safe channel objective_base_score already reads first.
            if "cvss_base" not in evidence:
                for sk in ("cvss_base", "cvss_score", "cvss"):
                    try:
                        fv = float(finding.get(sk))  # type: ignore[arg-type]
                    except (TypeError, ValueError):
                        continue
                    if 0.0 < fv <= 10.0:
                        evidence["cvss_base"] = round(fv, 1)
                        break
            if finding.get("cvss_vector") and "cvss_vector" not in evidence:
                evidence["cvss_vector"] = finding["cvss_vector"]
            # Calibrated confidence, the ONE place raw detector confidence is
            # turned into a probability via the source-weighted calibration curve
            # (heaven.ml.ai_brain.ConfidenceCalibrator, trained by `heaven
            # train-priors`). Additive: it stamps evidence.calibrated_confidence +
            # an audit block and never touches the adjudicated `confidence`, so the
            # zero-FP FP-suppression / active-confirmation adjudication is
            # preserved. Best-effort, a calibration failure never blocks a write.
            with suppress(Exception):
                from heaven.vulnscan.calibration import calibrated_confidence
                prob, audit = calibrated_confidence({**finding, "evidence": evidence})
                evidence["calibrated_confidence"] = prob
                evidence["calibration"] = audit
            # Persist the AUTHORITATIVE severity AND a CVSS base consistent with
            # it, both resolved in ONE reconciliation pass. The band is reconciled
            # against the finding's real CVSS base (a published CVE score drives
            # the label; an unconfirmed indicator is capped to its low band).
            # Storing the reconciled band is what keeps the findings list,
            # dashboard tally, severity filter/sort and the detail/report in
            # agreement, they used to disagree because only the detail/report
            # reconciled on read (an LFI at CVSS 8.1 showed as Critical in the list
            # but High on its detail page). Crucially, we also persist the
            # reconciled cvss_base: storing only the capped LABEL while leaving the
            # raw, higher base in evidence made the export surfaces drift, a
            # finding capped to Low still carried its class base of 7.5, so a SARIF
            # export's security-severity read 7.5 (GitHub code-scanning buckets
            # that as High) while HEAVEN's own badge said Low. The KB is optional,
            # so a failure here must never block persisting a finding: fall back to
            # the raw label/base.
            severity = finding.get("severity", "info")
            scored_finding = finding
            with suppress(Exception):
                from heaven.devsecops.vuln_kb import canonical_finding
                reconciled = canonical_finding({**finding, "evidence": evidence})
                canon = str(reconciled.get("severity") or "").strip().lower()
                if canon:
                    severity = canon
                rb = (reconciled.get("evidence") or {}).get("cvss_base")
                if rb is None:
                    rb = reconciled.get("cvss_base")
                if isinstance(rb, (int, float)) and 0.0 < float(rb) <= 10.0:
                    evidence["cvss_base"] = round(float(rb), 1)
                # Score the risk column off the reconciled finding too, so the
                # dashboard's per-finding risk matches the badge instead of the
                # pre-cap base.
                scored_finding = reconciled

            evidence_json = json.dumps(evidence)
            risk_score = _risk_value(scored_finding)
            confidence = float(finding.get("confidence", 0.0) or 0.0)
            confidence_bucket = (
                finding.get("confidence_bucket") or _confidence_bucket(confidence)
            )

            if existing:
                # Dedup, refresh last_seen_at + seen_count + the (re-computed) risk
                # score and reconciled severity (a re-scan may resolve a better
                # score), but preserve human-set fields (status, notes).
                #
                # Apply the SAME merge policy the in-memory dedup uses so the store
                # can't drift from it: a finding the store already holds as PROVEN
                # (its stored evidence carries live proof output) must not be
                # silently demoted by a later, weaker, unproven banner/version
                # match of the same identity, e.g. re-scanning without exploit
                # mode after an exploit scan must not turn a confirmed Critical RCE
                # back into a Medium. Only when the incoming copy is the stronger
                # evidence does it overwrite the stored severity/evidence.
                existing_ev: dict = {}
                with suppress(Exception):
                    existing_ev = json.loads(existing["evidence_json"] or "{}") or {}
                stored_finding = {
                    "target": existing["target"], "vuln_type": existing["vuln_type"],
                    "title": existing["title"], "severity": existing["severity"],
                    "confidence": existing["confidence"], "cve_id": existing["cve_id"],
                    "evidence": existing_ev,
                }
                incoming_finding = {**finding, "severity": severity,
                                    "confidence": confidence, "evidence": evidence}
                keep_stored = _richer_finding(stored_finding, incoming_finding) is stored_finding
                if keep_stored:
                    # Stored copy is the stronger evidence: keep its severity +
                    # evidence, only refresh recency and the seen counter.
                    c.execute(
                        "UPDATE findings SET last_seen_at = ?, "
                        "seen_count = seen_count + 1, scan_id = ? WHERE id = ?",
                        (now, scan_id, fid),
                    )
                else:
                    c.execute(
                        "UPDATE findings SET last_seen_at = ?, seen_count = seen_count + 1, "
                        "scan_id = ?, evidence_json = ?, risk_score = ?, severity = ? "
                        "WHERE id = ?",
                        (now, scan_id, evidence_json, risk_score, severity, fid),
                    )
            else:
                c.execute(
                    "INSERT INTO findings ("
                    "id, scan_id, target, vuln_type, title, severity, confidence, "
                    "confidence_bucket, cve_id, risk_score, first_seen_at, last_seen_at, "
                    "seen_count, status, evidence_json"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'open', ?)",
                    (
                        fid, scan_id, target, vuln_type,
                        finding.get("title", finding.get("type", "Unknown")),
                        severity,
                        confidence,
                        confidence_bucket,
                        _cve_id_of(finding),
                        risk_score,
                        now, now,
                        evidence_json,
                    ),
                )
        return fid

    # ── Honest leads ─────────────────────────────────────────────────────────
    #
    # A lead is a sub-confirmation observation: a real signal was seen but it
    # could not be reproduced/confirmed to the finding bar. Rather than dropping
    # it silently (a silent miss) or promoting it to a finding (a false
    # positive), we record it here, in its own table, honestly labelled. Leads
    # are NEVER returned by the finding queries and never enter a finding count.

    def record_lead(self, scan_id: str, lead: dict) -> str:
        """Insert or refresh an honest lead. Returns the lead id.

        ``lead`` is a finding-shaped dict. Identity + dedup reuse the same
        hash the findings table uses, so a re-scan bumps the seen counter
        instead of duplicating. ``calibrated_confidence`` / ``reason`` /
        ``next_step`` are filled from the observation when not supplied, so a
        caller can pass a bare candidate and still get an honest, actionable
        lead.
        """
        target, vuln_type, param, endpoint, cve, port = _finding_identity(lead)
        lid = _finding_hash(target, vuln_type, param, endpoint, cve, port)
        if is_host_level(vuln_type):
            target = _host_key(target)
        now = datetime.now(timezone.utc).isoformat()

        evidence = dict(lead.get("evidence", {}) or {})
        # Calibrated confidence: prefer an explicit value, else the stamped one,
        # else compute it from the observation. Best-effort, never blocks.
        calibrated = lead.get("calibrated_confidence")
        source = str(lead.get("source") or evidence.get("source") or "")
        if calibrated is None:
            calibrated = evidence.get("calibrated_confidence")
        if calibrated is None:
            with suppress(Exception):
                from heaven.vulnscan.calibration import calibrated_confidence
                calibrated, audit = calibrated_confidence(lead)
                evidence.setdefault("calibration", audit)
                source = source or str(audit.get("source") or "")
        try:
            calibrated = round(float(calibrated), 4)
        except (TypeError, ValueError):
            calibrated = 0.0

        reason = str(lead.get("reason") or evidence.get("lead_reason")
                     or _lead_reason_from(lead))
        next_step = str(lead.get("next_step") or evidence.get("manual_next_step") or "")
        if not next_step:
            with suppress(Exception):
                from heaven.vulnscan.confirm import _manual_hint
                next_step = _manual_hint(lead)
        title = str(lead.get("title") or lead.get("type") or vuln_type or "Lead")
        evidence.setdefault("lead_reason", reason)
        evidence.setdefault("manual_next_step", next_step)
        evidence_json = json.dumps(evidence)

        with self._conn() as c:
            scan_exists = c.execute(
                "SELECT 1 FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
            if not scan_exists:
                c.execute(
                    "INSERT INTO scans (id, started_at, status) VALUES (?, ?, 'completed')",
                    (scan_id, now),
                )
            existing = c.execute("SELECT 1 FROM leads WHERE id = ?", (lid,)).fetchone()
            if existing:
                # Refresh recency + counter, and take the HIGHER calibrated
                # confidence (a later scan may have seen a stronger signal).
                c.execute(
                    "UPDATE leads SET last_seen_at = ?, seen_count = seen_count + 1, "
                    "scan_id = ?, calibrated_confidence = MAX(calibrated_confidence, ?), "
                    "evidence_json = ? WHERE id = ?",
                    (now, scan_id, calibrated, evidence_json, lid),
                )
            else:
                c.execute(
                    "INSERT INTO leads ("
                    "id, scan_id, target, vuln_type, title, calibrated_confidence, "
                    "reason, next_step, source, first_seen_at, last_seen_at, "
                    "seen_count, status, evidence_json"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'open', ?)",
                    (lid, scan_id, target, vuln_type, title, calibrated,
                     reason, next_step, source, now, now, evidence_json),
                )
        return lid

    def get_leads(self, scan_id: Optional[str] = None, *,
                  status: Optional[str] = None, limit: int = 1000) -> list[dict]:
        """Return honest leads (dicts), highest calibrated confidence first."""
        sql = "SELECT * FROM leads"
        clauses: list[str] = []
        params: list[Any] = []
        if scan_id:
            clauses.append("scan_id = ?")
            params.append(scan_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY calibrated_confidence DESC, last_seen_at DESC LIMIT ?"
        params.append(int(limit))
        out: list[dict] = []
        with self._conn() as c:
            for row in c.execute(sql, params).fetchall():
                d = dict(row)
                with suppress(Exception):
                    d["evidence"] = json.loads(d.pop("evidence_json", "") or "{}")
                out.append(d)
        return out

    def count_leads(self, scan_id: Optional[str] = None, *,
                    status: Optional[str] = None) -> int:
        """Number of leads, optionally scoped to one scan / status."""
        sql = "SELECT COUNT(*) FROM leads"
        clauses: list[str] = []
        params: list[Any] = []
        if scan_id:
            clauses.append("scan_id = ?")
            params.append(scan_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        with self._conn() as c:
            row = c.execute(sql, params).fetchone()
            return int(row[0]) if row else 0

    def set_lead_status(self, lead_id: str, status: str) -> bool:
        """Set a lead's status (open / promoted / dismissed). Human action only."""
        if status not in ("open", "promoted", "dismissed"):
            raise ValueError(f"invalid lead status: {status!r}")
        with self._conn() as c:
            cur = c.execute(
                "UPDATE leads SET status = ? WHERE id = ?", (status, lead_id)
            )
            return cur.rowcount > 0

    def count_findings(self, scan_id: Optional[str] = None) -> int:
        """
        Number of distinct (deduped) findings in the store.

        Scoped to one scan when *scan_id* is given. This is the authoritative
        finding count, the scan list, kill chain and engagement view all read
        it so they never disagree.
        """
        with self._conn() as c:
            if scan_id:
                row = c.execute(
                    "SELECT COUNT(*) FROM findings WHERE scan_id = ?", (scan_id,)
                ).fetchone()
            else:
                row = c.execute("SELECT COUNT(*) FROM findings").fetchone()
            return int(row[0]) if row else 0

    def get_finding(self, finding_id: str) -> Optional[Finding]:
        with self._conn() as c:
            row = c.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if not row:
                return None
            return self._row_to_finding(row)

    def _row_to_finding(self, row) -> Finding:
        evidence = {}
        if row["evidence_json"]:
            try:
                parsed = json.loads(row["evidence_json"])
                # evidence_json is normally an object, but a scanner could have
                # persisted a bare JSON string/number/list; keep it a dict so
                # every reader (`show`, `repro`, reports, exports) can rely on
                # the shape instead of hitting `.get` on a list.
                evidence = parsed if isinstance(parsed, dict) else {}
            except json.JSONDecodeError:
                pass
        return Finding(
            id=row["id"], scan_id=row["scan_id"], target=row["target"],
            vuln_type=row["vuln_type"], title=row["title"], severity=row["severity"],
            confidence=row["confidence"], confidence_bucket=row["confidence_bucket"] or "",
            cve_id=row["cve_id"] or "", risk_score=row["risk_score"] or 0.0,
            first_seen_at=row["first_seen_at"], last_seen_at=row["last_seen_at"],
            seen_count=row["seen_count"], status=row["status"],
            operator_notes=row["operator_notes"] or "", evidence=evidence,
        )

    def list_findings(
        self, severity: Optional[str] = None, status: Optional[str] = None,
        target: Optional[str] = None, vuln_type: Optional[str] = None,
        min_confidence: float = 0.0, limit: int = 1000,
        scan_id: Optional[str] = None,
    ) -> list[Finding]:
        sql = "SELECT * FROM findings WHERE 1=1"
        args: list = []
        if scan_id:
            sql += " AND scan_id = ?"
            args.append(scan_id)
        if severity:
            sql += " AND severity = ?"
            args.append(severity)
        if status:
            sql += " AND status = ?"
            args.append(status)
        if target:
            sql += " AND target LIKE ?"
            args.append(f"%{target}%")
        if vuln_type:
            sql += " AND vuln_type = ?"
            args.append(vuln_type)
        if min_confidence > 0:
            sql += " AND confidence >= ?"
            args.append(min_confidence)
        sql += " ORDER BY CASE severity "
        sql += "WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
        sql += "WHEN 'low' THEN 3 ELSE 4 END, confidence DESC LIMIT ?"
        args.append(limit)

        with self._conn() as c:
            rows = c.execute(sql, args).fetchall()
            return [self._row_to_finding(r) for r in rows]

    def update_finding_status(self, finding_id: str, status: str,
                              notes: str = "") -> bool:
        valid = ("open", "verified", "false_positive", "accepted_risk", "fixed")
        if status not in valid:
            raise ValueError(f"status must be one of {valid}")
        with self._conn() as c:
            cur = c.execute(
                "UPDATE findings SET status = ?, operator_notes = COALESCE(?, operator_notes) "
                "WHERE id = ?",
                (status, notes if notes else None, finding_id),
            )
            return cur.rowcount > 0

    def set_finding_notes(self, finding_id: str, notes: str) -> bool:
        """Persist operator notes WITHOUT changing the finding's status.

        The triage UI used to save notes only as a side effect of a status
        change, so a note typed while leaving the status unchanged was silently
        lost. This is the dedicated save path. An empty string is written as-is
        (so a note can also be cleared), unlike the COALESCE in
        :meth:`update_finding_status` which preserves the old note on a bare
        status change.
        """
        with self._conn() as c:
            cur = c.execute(
                "UPDATE findings SET operator_notes = ? WHERE id = ?",
                (notes or "", finding_id),
            )
            return cur.rowcount > 0

    def stats(self) -> dict:
        with self._conn() as c:
            # Exclude leaked attack-plan artifacts so these headline counts match
            # the (already-filtered) findings list.
            total = c.execute(
                f"SELECT COUNT(*) FROM findings WHERE {_NOT_ARTIFACT_SQL}"
            ).fetchone()[0]
            by_sev = dict(c.execute(
                f"SELECT severity, COUNT(*) FROM findings WHERE {_NOT_ARTIFACT_SQL} "
                "GROUP BY severity"
            ).fetchall())
            by_status = dict(c.execute(
                f"SELECT status, COUNT(*) FROM findings WHERE {_NOT_ARTIFACT_SQL} "
                "GROUP BY status"
            ).fetchall())
            scans = c.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            scope = c.execute("SELECT COUNT(*) FROM scope WHERE in_scope = 1").fetchone()[0]
        return {
            "total_findings": total,
            "by_severity": by_sev,
            "by_status": by_status,
            "scans_run": scans,
            "scope_targets": scope,
        }
