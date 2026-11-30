"""Regression: UNION-based SQLi must not fire when the marker is an echoed
fragment of our input rather than a query result.

TWiki (flat RCS files, no SQL) tokenises the ``rev`` value and echoes a bare
fragment in an ``co: RCS/<marker>,v: No such file`` error. The marker then
survives the verbatim-payload strip and looked like UNION exfiltration. A live
scan of TWiki 4.1.2 on Metasploitable-2 produced exactly this false positive.

The fix sends a control request with the UNION keyword broken (``UNIOX``) so SQL
cannot execute while the payload stays byte-identical. A real UNION hit vanishes
in the control (the marker was a row); a reflected fragment still surfaces, so it
is suppressed. These tests pin both halves: the fragment echo is dropped, and a
genuine UNION injection is still reported.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import pytest

from heaven.vulnscan import injection_scanner
from heaven.vulnscan.injection_scanner import _UNION_MARK, scan_for_injections

pytestmark = pytest.mark.skipif(
    injection_scanner.aiohttp is None, reason="aiohttp not installed"
)


def _union_findings(res):
    return [f for f in res["findings"]
            if f["vuln_type"] == "sqli"
            and (f.get("evidence") or {}).get("technique") == "union"]


def test_union_reflected_fragment_is_not_sqli(monkeypatch):
    """A target that echoes the marker as a bare fragment, regardless of whether
    the UNION keyword is intact, must not be reported as UNION SQLi."""

    async def fake_get(session, url, headers=None, timeout=8.0):
        val = parse_qs(urlparse(url).query, keep_blank_values=True).get("rev", [""])[0]
        if _UNION_MARK in val:  # tokenised + echoed, with or without a real UNION
            return 200, (f"<html><body>co: RCS/{_UNION_MARK},v: "
                         f"No such file or directory</body></html>")
        return 200, "<html><body>benign</body></html>"

    async def fake_post(session, url, data, headers=None, timeout=8.0):
        return 200, "<html><body>benign</body></html>"

    monkeypatch.setattr(injection_scanner, "_get", fake_get)
    monkeypatch.setattr(injection_scanner, "_post", fake_post)

    res = _run(scan_for_injections(["http://twiki.test/bin/view/Main/WebHome?rev=1.20"]))
    assert not _union_findings(res), (
        f"reflected marker fragment false-positived as UNION SQLi: {res['findings']}"
    )


def test_union_real_injection_still_detected(monkeypatch):
    """A genuine UNION sink returns the marker only when the keyword executes; the
    broken-keyword control comes back clean, so the finding is kept (no FN)."""

    async def fake_get(session, url, headers=None, timeout=8.0):
        val = parse_qs(urlparse(url).query, keep_blank_values=True).get("id", [""])[0]
        # The marker is returned as a rendered row only when UNION SELECT runs.
        if "UNION SELECT" in val.upper() and _UNION_MARK in val:
            return 200, f"<html><body><table><tr><td>{_UNION_MARK}</td></tr></table></body></html>"
        return 200, "<html><body>no results</body></html>"

    async def fake_post(session, url, data, headers=None, timeout=8.0):
        return 200, "<html><body>no results</body></html>"

    monkeypatch.setattr(injection_scanner, "_get", fake_get)
    monkeypatch.setattr(injection_scanner, "_post", fake_post)

    res = _run(scan_for_injections(["http://app.test/item?id=1"]))
    union = _union_findings(res)
    assert union, f"genuine UNION injection was suppressed by the control: {res['findings']}"
    assert union[0]["evidence"]["param"] == "id"
    assert union[0]["cwe"] == "CWE-89"


def test_union_sql_error_echo_is_not_sqli(monkeypatch):
    """A verbose SQL error that echoes the payload keeps the marker wrapped in the
    quotes we injected (`near 'h3av3nun10n'`). That is not a UNION row (the query
    errored), so it must not be reported as UNION SQLi. This was the live
    Mutillidae user-info case: injectable, but error-based, not UNION."""

    async def fake_get(session, url, headers=None, timeout=8.0):
        val = parse_qs(urlparse(url).query, keep_blank_values=True).get("username", [""])[0]
        if _UNION_MARK in val:  # syntax error echoes our payload, marker QUOTED
            return 200, (f"<html><body>You have an error in your SQL syntax; check the "
                         f"manual for the right syntax to use near '{_UNION_MARK}' -- ' "
                         f"at line 1</body></html>")
        return 200, "<html><body>no results</body></html>"

    async def fake_post(session, url, data, headers=None, timeout=8.0):
        return 200, "<html><body>no results</body></html>"

    monkeypatch.setattr(injection_scanner, "_get", fake_get)
    monkeypatch.setattr(injection_scanner, "_post", fake_post)

    res = _run(scan_for_injections(["http://app.test/user?username=1"]))
    assert not _union_findings(res), (
        f"SQL-error echo of the quoted marker false-positived as UNION SQLi: {res['findings']}"
    )


def test_union_real_injection_kept_despite_verbose_errors(monkeypatch):
    """A genuine UNION on an app that ALSO shows verbose SQL errors must still be
    reported. The real hit returns the marker UNQUOTED as a row; the broken-keyword
    control errors and echoes the marker only in quoted form, which the quoted-strip
    removes, so the control reads clean and the finding is kept (no false negative)."""

    async def fake_get(session, url, headers=None, timeout=8.0):
        val = parse_qs(urlparse(url).query, keep_blank_values=True).get("id", [""])[0]
        if "UNION SELECT" in val.upper() and _UNION_MARK in val:
            return 200, f"<html><body><table><tr><td>{_UNION_MARK}</td></tr></table></body></html>"
        if _UNION_MARK in val:  # broken control: verbose error echoes marker QUOTED
            return 200, f"<html><body>SQL syntax error near '{_UNION_MARK}' -- '</body></html>"
        return 200, "<html><body>no results</body></html>"

    async def fake_post(session, url, data, headers=None, timeout=8.0):
        return 200, "<html><body>no results</body></html>"

    monkeypatch.setattr(injection_scanner, "_get", fake_get)
    monkeypatch.setattr(injection_scanner, "_post", fake_post)

    res = _run(scan_for_injections(["http://app.test/item?id=1"]))
    union = _union_findings(res)
    assert union, f"real UNION was suppressed on a verbose-error app (false negative): {res['findings']}"
    assert union[0]["evidence"]["param"] == "id"


def _run(coro):
    import asyncio

    return asyncio.run(coro)
