"""Regression: the echo-marker command-injection probe must not fire when the
target merely reflects the marker rather than executing `echo`.

The probe sends `; echo <mark>` with a per-request random marker and looks for the
standalone marker as command output. It strips the reflected payload and any
`echo <mark>` text, but an app that reflects the value URL-encoded defeats the
literal-space strip: TWiki emits the `topic` value as `%20echo%20<mark>` in its
hrefs, so a live sweep of TWiki 4.1.2 flagged six bogus cmdi findings on `topic`.
A hand check confirmed no execution: the marker appeared with a bare value and
with a broken command too.

The fix re-sends the payload with the `echo` command broken (`ecZho`): real echo
output vanishes, a reflection still surfaces, so it is suppressed. These tests pin
both halves: a URL-encoded reflection is dropped, and a genuine echo sink is kept.
"""

from __future__ import annotations

from urllib.parse import parse_qs, quote, urlparse

import pytest

from heaven.vulnscan import injection_scanner
from heaven.vulnscan.injection_scanner import scan_for_injections

pytestmark = pytest.mark.skipif(
    injection_scanner.aiohttp is None, reason="aiohttp not installed"
)


def _cmdi(res):
    return [f for f in res["findings"] if f["vuln_type"] == "cmdi"]


def test_echo_marker_urlencoded_reflection_is_not_cmdi(monkeypatch):
    """A target that reflects the topic value URL-encoded in an href (so an
    injected `; echo <mark>` shows as `%20echo%20<mark>`) must not be flagged."""

    async def fake_get(session, url, headers=None, timeout=8.0):
        topic = parse_qs(urlparse(url).query, keep_blank_values=True).get("topic", [""])[0]
        # TWiki-style: reflect the value URL-encoded in a link. No command runs.
        return 200, f'<html><body><a href="/bin/edit/Main/{quote(topic)}">create</a></body></html>'

    async def fake_post(session, url, data, headers=None, timeout=8.0):
        return 200, "<html><body>benign</body></html>"

    monkeypatch.setattr(injection_scanner, "_get", fake_get)
    monkeypatch.setattr(injection_scanner, "_post", fake_post)

    res = _run(scan_for_injections(["http://twiki.test/bin/view/Main/WebHome?topic=WebHome"]))
    assert not _cmdi(res), (
        f"URL-encoded reflected marker false-positived as command injection: {res['findings']}"
    )


def test_echo_marker_real_sink_still_detected(monkeypatch):
    """A genuine `echo` sink prints the standalone marker; the broken-command
    control prints nothing, so the finding is kept (the control is FN-safe)."""
    import re

    async def fake_get(session, url, headers=None, timeout=8.0):
        cmd = parse_qs(urlparse(url).query, keep_blank_values=True).get("cmd", [""])[0]
        m = re.search(r";\s*echo\s+(\S+)", cmd)  # only a real `; echo X` executes
        if m:
            return 200, f"<html><body><pre>{m.group(1)}</pre></body></html>"
        return 200, "<html><body>no output</body></html>"

    async def fake_post(session, url, data, headers=None, timeout=8.0):
        return 200, "<html><body>no output</body></html>"

    monkeypatch.setattr(injection_scanner, "_get", fake_get)
    monkeypatch.setattr(injection_scanner, "_post", fake_post)

    res = _run(scan_for_injections(["http://app.test/run?cmd=ls"]))
    cmdi = _cmdi(res)
    assert cmdi, f"genuine echo command injection was suppressed by the control: {res['findings']}"
    assert cmdi[0]["evidence"]["param"] == "cmd"
    assert cmdi[0]["cwe"] == "CWE-78"


def _run(coro):
    import asyncio

    return asyncio.run(coro)
