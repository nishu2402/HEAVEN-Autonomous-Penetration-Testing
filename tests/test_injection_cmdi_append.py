"""Regression: command injection into a parameter whose value must stay
well-formed to reach the shell must still be detected.

TWiki's ``rev`` parameter (CVE-2004-1037) runs ``rcs co -r<rev>`` as a single
quoted argument, so only a valid dotted revision prefix followed by command
substitution breaks out. A live check against TWiki 4.1.2 on Metasploitable-2
pinned this exactly: ``rev=1.20`id``` returned ``uid=33(www-data)`` 5/5, while
``rev=`id``` (the whole value replaced by a bare probe) returned 0/6 because
TWiki rejects it as an invalid revision before it reaches the shell.

The scanner originally only *replaced* a parameter's value with the bare probe,
so it sent the 0/6 shape and missed a reliably exploitable RCE. The fix adds an
append-form pass that keeps the parameter's own value and appends the chain, so
a validated prefix (a revision number, an IP, a filename) survives. These tests
pin that the append-form reaches the shell and that an endpoint which only
echoes the value does not false-positive.
"""

from __future__ import annotations

from urllib.parse import parse_qs, urlparse

import pytest

from heaven.vulnscan import injection_scanner
from heaven.vulnscan.injection_scanner import scan_for_injections

pytestmark = pytest.mark.skipif(
    injection_scanner.aiohttp is None, reason="aiohttp not installed"
)

VIEW_URL = "http://twiki.test/twiki/bin/view/Main/WebHome?rev=1.20"


def _rev_of(url: str) -> str:
    return parse_qs(urlparse(url).query, keep_blank_values=True).get("rev", [""])[0]


def _fake_twiki_rev_transport(monkeypatch) -> None:
    """Model TWiki's ``rev`` sink: ``co -r<rev>`` runs the command only when the
    value keeps a dotted N.M prefix and carries a backtick substitution, matching
    the measured 5/5 vs 0/6 behaviour."""

    async def fake_get(session, url, headers=None, timeout=8.0):
        rev = _rev_of(url)
        fires = rev[:1].isdigit() and "." in rev.split("`", 1)[0] and "`id`" in rev
        if fires:
            # TWiki word-splits the `id` output in the `co -r<rev>` argument, so
            # only the first field survives in the reflected error, matching the
            # live `uid=33(www-data)' is undefined`. This also pins the relaxed
            # uid= pattern (no adjacent gid= is present to key on).
            body = "<html><body>'uid=33(www-data)' is undefined.</body></html>"
        else:
            body = "<html><body>Revision 1.20 of WebHome</body></html>"
        return 200, body

    async def fake_post(session, url, data, headers=None, timeout=8.0):
        return 200, "<html><body>benign</body></html>"

    monkeypatch.setattr(injection_scanner, "_get", fake_get)
    monkeypatch.setattr(injection_scanner, "_post", fake_post)


def test_cmdi_append_form_breaks_validated_prefix_param(monkeypatch):
    """The scanner keeps the rev value and appends the chain, so the dotted
    prefix survives and the injection reaches the shell."""
    _fake_twiki_rev_transport(monkeypatch)

    res = _run(scan_for_injections([VIEW_URL]))

    cmdi = [f for f in res["findings"] if f["vuln_type"] == "cmdi"]
    assert cmdi, f"validated-prefix command injection was not detected: {res['findings']}"
    ev = cmdi[0]["evidence"]
    assert ev["param"] == "rev"
    assert ev["method"] == "GET"
    assert cmdi[0]["cwe"] == "CWE-78"
    # The firing payload kept the parameter's own dotted prefix (append-form),
    # it is not a bare probe that replaced the whole value.
    assert ev["payload"].startswith("1.20") and "`id`" in ev["payload"], (
        f"finding did not use the prefix-preserving append form: {ev['payload']!r}"
    )


def test_cmdi_validated_prefix_no_false_positive_on_echo(monkeypatch):
    """A rev endpoint that only echoes the value, never executing it, must not be
    flagged: the uid= output signal fires on genuine execution alone."""

    async def fake_get(session, url, headers=None, timeout=8.0):
        return 200, f"<html><body>You asked for revision {_rev_of(url)}</body></html>"

    async def fake_post(session, url, data, headers=None, timeout=8.0):
        return 200, "<html><body>benign</body></html>"

    monkeypatch.setattr(injection_scanner, "_get", fake_get)
    monkeypatch.setattr(injection_scanner, "_post", fake_post)

    res = _run(scan_for_injections([VIEW_URL]))
    assert not [f for f in res["findings"] if f["vuln_type"] == "cmdi"], (
        "benign rev echo false-positived as command injection"
    )


def _run(coro):
    import asyncio

    return asyncio.run(coro)
