"""Three HexBrain-gap detectors that live outside the injection scanner:

  * DOM clobbering (client_audit): an undeclared named-access global flows into a
    sink, so an attacker-named element can clobber it. Fires only on positive,
    declaration-aware evidence, never on a declared or standard global.
  * Google Web Toolkit (client_audit): a definitive .nocache.js bootstrap
    fingerprint; a plain page is not flagged.
  * XS-Leak oracle surface (misconfig): a stateful (session-cookie) HTML page
    that is framable and ships no cross-origin isolation. All three positive
    preconditions are required, so a static or isolated page is not flagged.
"""

from __future__ import annotations

import asyncio

from heaven.vulnscan import client_audit
from heaven.vulnscan import misconfig_scanner as mc


# ── DOM clobbering ──────────────────────────────────────────────────────────────
def test_dom_clobbering_undeclared_global_flagged():
    html = ("<html><body><script>"
            "var s=document.createElement('script');"
            "s.src=window.cfg.url;"            # cfg is never declared -> clobberable
            "document.body.appendChild(s);"
            "</script></body></html>")
    out = client_audit._check_dom_clobbering("http://app.test/", html)
    assert out and out[0]["vuln_type"] == "dom_clobbering"
    assert out[0]["evidence"]["gadgets"][0]["global"] == "cfg"


def test_dom_clobbering_declared_global_not_flagged():
    html = ("<html><body><script>"
            "var cfg={url:'/safe.js'};"        # declared -> not clobberable
            "var s=document.createElement('script');"
            "s.src=window.cfg.url;"
            "</script></body></html>")
    assert not client_audit._check_dom_clobbering("http://app.test/", html)


def test_dom_clobbering_standard_property_not_flagged():
    html = "<html><body><script>x.src=window.location.href;</script></body></html>"
    assert not client_audit._check_dom_clobbering("http://app.test/", html)


# ── Google Web Toolkit ──────────────────────────────────────────────────────────
def test_gwt_bootstrap_detected():
    html = ("<html><head>"
            "<script src='/app/app.nocache.js'></script>"
            "</head><body></body></html>")
    out = client_audit._check_gwt("http://app.test/", html)
    assert out and out[0]["vuln_type"] == "gwt_rpc_surface"
    assert "app.nocache.js" in out[0]["evidence"]["signals"]


def test_gwt_not_detected_on_plain_page():
    assert not client_audit._check_gwt("http://app.test/", "<html><body>hi</body></html>")


# ── XS-Leak oracle surface (misconfig) ──────────────────────────────────────────
class _CIHeaders:
    """Minimal case-insensitive multidict, like aiohttp's response headers."""

    def __init__(self, d: dict):
        self._items = list(d.items())

    def get(self, key, default=""):
        for k, v in self._items:
            if k.lower() == key.lower():
                return v[0] if isinstance(v, list) else v
        return default

    def getall(self, key, default=None):
        out = []
        for k, v in self._items:
            if k.lower() == key.lower():
                out.extend(v if isinstance(v, list) else [v])
        return out if out else (default if default is not None else [])


class _Resp:
    def __init__(self, headers, status=200, content_type="text/html",
                 url="http://app.test/account"):
        self.status = status
        self.content_type = content_type
        self.headers = _CIHeaders(headers)
        self.url = url

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class _Session:
    def __init__(self, resp):
        self._resp = resp

    def get(self, url, allow_redirects=True):
        return self._resp


def _xsleak(headers):
    return asyncio.run(
        mc._check_xsleak_isolation(_Session(_Resp(headers)), "http://app.test/account"))


def test_xsleak_surface_flagged_when_stateful_framable_unisolated():
    out = _xsleak({"Set-Cookie": "sessionid=abc; Path=/"})
    assert out and out[0]["vuln_type"] == "xsleak_oracle"


def test_xsleak_not_flagged_when_isolated():
    out = _xsleak({"Set-Cookie": "sessionid=abc",
                   "Cross-Origin-Opener-Policy": "same-origin"})
    assert not out


def test_xsleak_not_flagged_without_session_cookie():
    out = _xsleak({"Set-Cookie": "theme=dark"})
    assert not out


def test_xsleak_not_flagged_when_frame_denied():
    out = _xsleak({"Set-Cookie": "sessionid=abc", "X-Frame-Options": "DENY"})
    assert not out


# ── session-cookie recognition (the xsleak statefulness gate) ────────────────────
# A live scan of real PHP/Java/ASP apps showed the old start-anchored matcher
# missed PHPSESSID, JSESSIONID and ASP.NET_SessionId, so xsleak_oracle never fired
# on them. These pin the broadened recognizer AND its false-positive floor.
def test_is_session_cookie_recognizes_framework_cookies():
    for raw in (
        "PHPSESSID=abc123; path=/",
        "JSESSIONID=0A1B2C3D; Path=/; HttpOnly",
        "ASP.NET_SessionId=xyz; path=/",
        "ASPSESSIONIDQCARTST=HOADBDFK; path=/",
        "connect.sid=s%3Aabc; Path=/; HttpOnly",
        "laravel_session=eyJ; path=/",
        "sessionid=abc; Path=/",            # Django / the pre-existing case
    ):
        assert mc._is_session_cookie(raw), raw


def test_is_session_cookie_rejects_non_session_cookies():
    for raw in (
        "theme=dark",
        "consider=1",                       # contains 'sid' but is not a session cookie
        "lang=en-US; path=/",
        "cookie_consent=yes",
    ):
        assert not mc._is_session_cookie(raw), raw


def test_xsleak_surface_flagged_on_phpsessid():
    # The exact live case: a framable, unisolated page that sets PHPSESSID.
    out = _xsleak({"Set-Cookie": "PHPSESSID=44638568af844adf; path=/"})
    assert out and out[0]["vuln_type"] == "xsleak_oracle"


def test_xsleak_not_flagged_on_nonsession_cookie_even_when_framable():
    # Broadening the matcher must not turn a plain preference cookie into state.
    assert not _xsleak({"Set-Cookie": "consider=1; path=/"})
