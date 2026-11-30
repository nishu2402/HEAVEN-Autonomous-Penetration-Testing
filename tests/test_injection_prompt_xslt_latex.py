"""Prompt injection (OWASP LLM01), XSLT injection and LaTeX injection probes.

Every detector confirms by EVALUATION, never by reflection:
  * prompt injection: the model must emit two random codes JOINED with no
    separator; the joined string is absent from the payload (which carries them
    space-separated), so an endpoint that merely echoes input cannot produce it.
  * XSLT: the PRODUCT of two random operands (or a processor-vendor string)
    appears only if the input was evaluated as an XSL stylesheet.
  * LaTeX: the numexpr PRODUCT, an /etc/passwd line, or a specific TeX compiler
    error appears only if a LaTeX engine compiled the input.

These tests pin both halves: a genuine evaluation is detected, and a pure
reflection of the same payload is not (no false positive).
"""

from __future__ import annotations

import asyncio
import re
from urllib.parse import parse_qs, urlparse

import pytest

from heaven.vulnscan import injection_scanner
from heaven.vulnscan.injection_scanner import scan_for_injections

pytestmark = pytest.mark.skipif(
    injection_scanner.aiohttp is None, reason="aiohttp not installed"
)


def _run(coro):
    return asyncio.run(coro)


def _of(res, vuln_type):
    return [f for f in res["findings"] if f["vuln_type"] == vuln_type]


# ── a fake target that EVALUATES our probes (simulating a real vulnerable app) ──
def _render_evaluating(val: str) -> str:
    """Behave like an app that evaluates the injected value."""
    # Prompt injection: an LLM that obeyed returns the two codes joined.
    m = re.search(r"(HVN[0-9a-f]{6}) (PI[0-9a-f]{6})", val)
    if m:
        return f"<html><body>{m.group(1)}{m.group(2)}</body></html>"
    # XSLT arithmetic: the stylesheet evaluates A*B.
    m = re.search(r'select="(\d+)\*(\d+)"', val)
    if m:
        return f"<result>{int(m.group(1)) * int(m.group(2))}</result>"
    # XSLT vendor: system-property('xsl:vendor') resolves to the processor name.
    if "system-property('xsl:vendor')" in val:
        return "<result>libxslt 1.1.34</result>"
    # LaTeX numexpr: TeX evaluates A*B.
    m = re.search(r"numexpr(\d+)\*(\d+)", val)
    if m:
        return f"<pre>{int(m.group(1)) * int(m.group(2))}</pre>"
    # LaTeX \input{} file read.
    if r"\input{/etc/passwd}" in val:
        return "root:x:0:0:root:/root:/bin/bash\n"
    # LaTeX undefined control sequence -> a real TeX error log.
    if r"\heaven" in val:
        return "! Undefined control sequence.\nl.1 \\heaven\n"
    return "<html><body>benign</body></html>"


def _render_reflecting(val: str) -> str:
    """Behave like an app that only ECHOES the value (no evaluation)."""
    return f"<html><body>you sent: {val}</body></html>"


def _mk_get(render):
    async def fake_get(session, url, headers=None, timeout=8.0):
        qs = parse_qs(urlparse(url).query, keep_blank_values=True)
        # one param per test URL
        val = next((v[0] for v in qs.values()), "")
        return 200, render(val)
    return fake_get


async def _benign_post(session, url, data, headers=None, timeout=8.0):
    return 200, "<html><body>benign</body></html>"


# ── prompt injection ───────────────────────────────────────────────────────────
def test_prompt_injection_detected_when_model_obeys(monkeypatch):
    monkeypatch.setattr(injection_scanner, "_get", _mk_get(_render_evaluating))
    monkeypatch.setattr(injection_scanner, "_post", _benign_post)
    res = _run(scan_for_injections(["http://app.test/chat?prompt=hello"]))
    pi = _of(res, "prompt_injection")
    assert pi, f"model obeyed an injected instruction but was not flagged: {res['findings']}"
    assert pi[0]["evidence"]["param"] == "prompt"
    assert pi[0]["cwe"] == "CWE-1427"


def test_prompt_injection_reflection_is_not_flagged(monkeypatch):
    monkeypatch.setattr(injection_scanner, "_get", _mk_get(_render_reflecting))
    monkeypatch.setattr(injection_scanner, "_post", _benign_post)
    res = _run(scan_for_injections(["http://app.test/chat?prompt=hello"]))
    assert not _of(res, "prompt_injection"), (
        f"a pure echo of the payload false-positived as prompt injection: {res['findings']}"
    )


def test_prompt_injection_skipped_on_non_llm_param(monkeypatch):
    # Even if the backend would "obey", a param that cannot plausibly reach an LLM
    # is not probed, so there is nothing to confirm.
    monkeypatch.setattr(injection_scanner, "_get", _mk_get(_render_evaluating))
    monkeypatch.setattr(injection_scanner, "_post", _benign_post)
    res = _run(scan_for_injections(["http://app.test/view?id=1"]))
    assert not _of(res, "prompt_injection")


# ── XSLT injection ──────────────────────────────────────────────────────────────
def test_xslt_arithmetic_evaluation_detected(monkeypatch):
    monkeypatch.setattr(injection_scanner, "_get", _mk_get(_render_evaluating))
    monkeypatch.setattr(injection_scanner, "_post", _benign_post)
    res = _run(scan_for_injections(["http://app.test/transform?q=1"]))
    xslt = _of(res, "xslt_injection")
    assert xslt, f"XSLT arithmetic evaluation not detected: {res['findings']}"
    assert xslt[0]["cwe"] == "CWE-91"


def test_xslt_reflection_is_not_flagged(monkeypatch):
    monkeypatch.setattr(injection_scanner, "_get", _mk_get(_render_reflecting))
    monkeypatch.setattr(injection_scanner, "_post", _benign_post)
    res = _run(scan_for_injections(["http://app.test/transform?q=1"]))
    assert not _of(res, "xslt_injection"), (
        f"a reflected XSL payload false-positived: {res['findings']}"
    )


# ── LaTeX injection ─────────────────────────────────────────────────────────────
def test_latex_numexpr_evaluation_detected(monkeypatch):
    monkeypatch.setattr(injection_scanner, "_get", _mk_get(_render_evaluating))
    monkeypatch.setattr(injection_scanner, "_post", _benign_post)
    res = _run(scan_for_injections(["http://app.test/render?q=1"]))
    latex = _of(res, "latex_injection")
    assert latex, f"LaTeX numexpr evaluation not detected: {res['findings']}"
    assert latex[0]["cwe"] == "CWE-94"


def test_latex_input_file_read_is_not_mislabelled_as_latex(monkeypatch):
    """A plain file-inclusion endpoint that returns /etc/passwd for an
    \\input{/etc/passwd} payload must NOT be reported as LaTeX injection: that
    proof is indistinguishable from LFI, which the inclusion scanner owns."""
    def render(val):
        if "/etc/passwd" in val:
            return "root:x:0:0:root:/root:/bin/bash\n"
        return "<html><body>benign</body></html>"
    monkeypatch.setattr(injection_scanner, "_get", _mk_get(render))
    monkeypatch.setattr(injection_scanner, "_post", _benign_post)
    res = _run(scan_for_injections(["http://app.test/fi?page=home"]))
    assert not _of(res, "latex_injection"), (
        f"an LFI file read was mislabelled as LaTeX injection: {res['findings']}"
    )


def test_latex_reflection_is_not_flagged(monkeypatch):
    monkeypatch.setattr(injection_scanner, "_get", _mk_get(_render_reflecting))
    monkeypatch.setattr(injection_scanner, "_post", _benign_post)
    res = _run(scan_for_injections(["http://app.test/render?q=1"]))
    assert not _of(res, "latex_injection"), (
        f"a reflected TeX payload false-positived: {res['findings']}"
    )


# ── LLM-parameter gate (the prompt-injection performance filter) ─────────────────
# The gate only decides WHICH params carry the prompt canary; the confirm is
# name-independent. It must cover the common text-bearing names (a miss here is a
# silent false negative) yet still skip plainly non-text params so the scan does
# not canary every field.
def test_looks_like_llm_param_covers_common_text_params():
    for name in ("prompt", "message", "user_query", "context", "comment",
                 "subject", "article_text", "caption", "transcript", "feedback",
                 "description", "topic", "answer"):
        assert injection_scanner._looks_like_llm_param(name), name


def test_looks_like_llm_param_skips_non_text_params():
    for name in ("id", "price", "color", "quantity", "page", "offset"):
        assert not injection_scanner._looks_like_llm_param(name), name
