"""dir_fuzzer: ffuf delegation must never silently zero out discovery.

Live regression: on a host with an installed ffuf whose CLI dropped the
``-silent`` flag (ffuf 2.x), ``_run_ffuf`` aborted with "flag provided but not
defined", wrote no output, and returned zero, while the working native async
engine was skipped because ffuf was *present*. Net effect: directory brute-force
found nothing on a target that plainly had discoverable paths.

The fix: ``_run_ffuf`` returns ``None`` on any failure (missing binary, non-zero
exit, unparseable output), distinct from ``[]`` ("ran, found nothing"), and
``fuzz`` falls back to the native engine for exactly those targets. HIT_CODES
already spans the 200/300/403 bands the report cares about.
"""
from __future__ import annotations

import pytest

from heaven.vulnscan import dir_fuzzer as DF
from heaven.vulnscan.dir_fuzzer import DirectoryFuzzer


def test_hit_codes_span_200_300_403_bands():
    codes = set(DF.HIT_CODES)
    assert any(200 <= c < 300 for c in codes)     # 200 band
    assert any(300 <= c < 400 for c in codes)     # 300 band
    assert 403 in codes                           # 403 explicitly
    # honest 404/410 are misses, never reported as hits
    assert 404 not in codes and 410 not in codes


@pytest.mark.asyncio
async def test_ffuf_never_passes_the_removed_silent_flag(monkeypatch):
    """The exact live bug: ffuf 2.x has no -silent flag; passing it aborts ffuf."""
    captured = {}

    class _Proc:
        returncode = 0
        async def communicate(self):
            return (b"", b"")

    async def fake_exec(*cmd, **kwargs):
        captured["cmd"] = list(cmd)
        return _Proc()

    monkeypatch.setattr(DF.shutil, "which", lambda _b: "/usr/bin/ffuf")
    monkeypatch.setattr(DF.asyncio, "create_subprocess_exec", fake_exec)
    # ffuf "runs" but writes no results file → returns None (couldn't parse).
    fz = DirectoryFuzzer()
    await fz._run_ffuf("http://t/")
    assert "-silent" not in captured["cmd"], captured["cmd"]
    assert "-mc" in captured["cmd"] and "-ac" in captured["cmd"]


@pytest.mark.asyncio
async def test_ffuf_failure_falls_back_to_native(monkeypatch):
    """When ffuf can't run (returns None), fuzz must cover that target natively,
    not report zero."""
    monkeypatch.setattr(DF.shutil, "which", lambda _b: "/usr/bin/ffuf")

    fz = DirectoryFuzzer()

    async def broken_ffuf(url, timeout=300):
        return None  # simulate the -silent abort / non-zero exit

    native_hit = {
        "target": "http://t/admin", "vuln_type": "sensitive_file",
        "title": "admin", "severity": "high", "confidence": 0.9,
        "evidence": {"status_code": 403},
    }

    async def native(session, url):
        return [native_hit]

    monkeypatch.setattr(fz, "_run_ffuf", broken_ffuf)
    monkeypatch.setattr(fz, "_scan_target", native)

    result = await fz.fuzz(["http://t/"])
    assert result["error"] is None
    assert result["findings"] == [native_hit], "native fallback must cover ffuf failure"


@pytest.mark.asyncio
async def test_ffuf_success_is_trusted_no_double_scan(monkeypatch):
    """A target ffuf handled and simply found nothing on ([]) is NOT re-scanned."""
    monkeypatch.setattr(DF.shutil, "which", lambda _b: "/usr/bin/ffuf")
    fz = DirectoryFuzzer()

    async def empty_ffuf(url, timeout=300):
        return []  # ran fine, nothing found

    called = {"native": 0}

    async def native(session, url):
        called["native"] += 1
        return []

    monkeypatch.setattr(fz, "_run_ffuf", empty_ffuf)
    monkeypatch.setattr(fz, "_scan_target", native)

    result = await fz.fuzz(["http://t/"])
    assert result["error"] is None
    assert result["findings"] == []
    assert called["native"] == 0, "must not re-scan a target ffuf already covered"


def test_dedup_preserves_first_and_drops_repeat_targets():
    findings = [
        {"target": "http://t/a", "severity": "low"},
        {"target": "http://t/a", "severity": "high"},   # dup URL
        {"target": "http://t/b", "severity": "info"},
        {"target": "", "severity": "info"},              # empty dropped
    ]
    out = DirectoryFuzzer._dedup(findings)
    assert [f["target"] for f in out] == ["http://t/a", "http://t/b"]


def test_soft200_catchall_collapses_identical_200_bodies():
    """Regression (live www.certifiedhacker.com): /cpanel, /whm and the
    non-existent /controlpanel all returned the byte-identical 'cPanel Redirect'
    page, so three 'sensitive path discovered' findings triple-counted one
    catch-all resource. Identical 200 bodies on a host collapse to one
    representative with the siblings recorded under evidence.also_served."""
    cp = "<html><title>cPanel Redirect</title>...</html>"
    findings = [
        {"target": "https://h/whm",
         "evidence": {"status_code": 200, "path": "/whm", "response_body": cp}},
        {"target": "https://h/cpanel",
         "evidence": {"status_code": 200, "path": "/cpanel", "response_body": cp}},
        {"target": "https://h/controlpanel",
         "evidence": {"status_code": 200, "path": "/controlpanel", "response_body": cp}},
        # A DISTINCT 200 body is its own resource, never collapsed.
        {"target": "https://h/admin",
         "evidence": {"status_code": 200, "path": "/admin",
                      "response_body": "<html>Admin Login</html>"}},
        # Two protected files sharing the generic 403 page stay DISTINCT (403, not 200).
        {"target": "https://h/.htaccess",
         "evidence": {"status_code": 403, "path": "/.htaccess", "response_body": "403 Forbidden"}},
        {"target": "https://h/.htpasswd",
         "evidence": {"status_code": 403, "path": "/.htpasswd", "response_body": "403 Forbidden"}},
    ]
    out = DirectoryFuzzer._collapse_soft200_catchall(findings)
    paths = sorted((f.get("evidence") or {}).get("path") for f in out)
    assert paths == ["/.htaccess", "/.htpasswd", "/admin", "/whm"]
    rep = next(f for f in out if f["evidence"]["path"] == "/whm")
    assert rep["evidence"]["also_served"] == ["/controlpanel", "/cpanel"]


def test_soft200_catchall_leaves_single_hits_untouched():
    # No identical-body group → list returned unchanged (same objects, same order).
    findings = [
        {"target": "https://h/a",
         "evidence": {"status_code": 200, "path": "/a", "response_body": "AAA"}},
        {"target": "https://h/b",
         "evidence": {"status_code": 200, "path": "/b", "response_body": "BBB"}},
    ]
    assert DirectoryFuzzer._collapse_soft200_catchall(findings) is findings


def test_soft200_catchall_drops_sizeuniform_spa_run_without_bodies():
    """Regression (live www.certifiedhacker.com, a Vite SPA): the origin answered
    EVERY guessed path with the SAME 8499-byte index.html at HTTP 200. Those hits
    came off the native sweep with a response_size but NO captured body (proof
    capture is bounded to need[:80]), so the old body-keyed collapse found nothing
    to group and leaked 3360 'sensitive path discovered' findings. Grouping by size
    drops the whole identical-size run; a genuinely distinct-size 200 and the
    non-200s survive."""
    host = "https://spa.example"
    spa = [
        {"target": f"{host}/{name}",
         "evidence": {"status_code": 200, "response_size": 8499, "path": f"/{name}"}}
        for name in ("config.php", ".env", "admin", "backup.sql", "wp-login.php",
                     "credentials.json", "secret", "db.json", ".git/config",
                     "phpinfo.php", "shell.php", "setup")
    ]
    real = {"target": f"{host}/api/v1/users",
            "evidence": {"status_code": 200, "response_size": 2048,
                         "path": "/api/v1/users"}}
    redirect = {"target": f"{host}/assets",
                "evidence": {"status_code": 301, "response_size": 287,
                             "path": "/assets"}}
    out = DirectoryFuzzer._collapse_soft200_catchall(spa + [real, redirect])
    paths = sorted((f.get("evidence") or {}).get("path") for f in out)
    assert paths == ["/api/v1/users", "/assets"], (
        f"the identical-size SPA run must be dropped, distinct hits kept; got {paths}")


def test_soft200_small_sizeuniform_run_without_bodies_is_kept():
    """Below the catch-all threshold, same-size 200s with no captured body are not
    PROVEN to be one resource, so they are kept as distinct findings. A few real
    files that merely share a byte length must never be swept (no false negative)."""
    host = "https://h"
    findings = [
        {"target": f"{host}/{n}",
         "evidence": {"status_code": 200, "response_size": 512, "path": f"/{n}"}}
        for n in ("a.js", "b.js", "c.js")
    ]
    out = DirectoryFuzzer._collapse_soft200_catchall(findings)
    assert sorted((f.get("evidence") or {}).get("path") for f in out) == \
        ["/a.js", "/b.js", "/c.js"]


def test_confidence_is_status_aware():
    # A served resource (2xx) is a confident exposure; a redirect/access-controlled
    # path is weak discovery and must carry sub-0.5 confidence so the severity
    # pipeline caps it to the detector's honest band instead of inflating it.
    assert DF._confidence_for(200) == 0.90
    assert DF._confidence_for(403) < 0.5
    assert DF._confidence_for(401) < 0.5
    assert DF._confidence_for(301) < 0.5


def test_svn_301_redirect_not_inflated_to_medium():
    # Live regression (scanme.nmap.org): a bare /.svn that only 301-redirects (no
    # content served) was stored as MEDIUM because a flat 0.90 confidence stopped
    # the severity reconciler from capping the generic sensitive-file class CVSS.
    # With status-aware confidence it stays INFO, an honest "path exists" note.
    from heaven.devsecops.vuln_kb import canonical_severity
    finding = {
        "vuln_type": "sensitive_file",
        "severity": DF._severity_for("/.svn", 301),
        "confidence": DF._confidence_for(301),
        "evidence": {"predicted_cvss_score": 5.3, "status_code": 301, "cwe": "CWE-548"},
    }
    assert canonical_severity(finding) == "info"


def test_served_sensitive_file_keeps_full_confidence():
    # The fix must not weaken a genuine served exposure: a 200 hit still reports at
    # full confidence so a real backup/.git/.env exposure is never demoted.
    assert DF._confidence_for(200) == 0.90
