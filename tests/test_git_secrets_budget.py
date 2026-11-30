"""Time-budget regression tests for the git-secrets scanner.

The scanner is bounded so a very large repository (a deep history, tens of
thousands of files) returns inside the orchestrator's per-task budget instead of
being killed mid-file. The bound is preempt-only: it limits how much is read,
never which lines qualify as a secret, so a partial scan carries real findings
plus an honest "coverage incomplete" flag, not a false positive and not a silent
clean bill.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import heaven.recon.git_secrets as gs
from heaven.recon.git_secrets import (
    SecretFinding,
    _resolve_budget,
    scan_repositories,
    scan_repository,
)

def _make_repo(tmp_path: Path, n_files: int) -> Path:
    # Each file holds exactly one line that fires one AWS-key finding, so scanned
    # files are countable 1:1 with findings.
    for i in range(n_files):
        (tmp_path / f"svc_{i}.conf").write_text(f"token_{i} = AKIA{i:016d}\n")
    return tmp_path


class _FakeClock:
    """A monotonic clock whose value only advances when the test bumps it, so
    asyncio's own loop.time() reads never desync the sequence (they just read the
    current value) and can never exhaust it."""

    def __init__(self) -> None:
        self.t = 0.0

    def read(self) -> float:
        return self.t

    def bump(self, dt: float) -> None:
        self.t += dt


def test_time_budget_preempts_large_tree(tmp_path: Path, monkeypatch):
    # 30 one-secret files. The clock advances 10s per file actually scanned, so a
    # 25s budget is exhausted after the third file and the walk preempts.
    _make_repo(tmp_path, 30)
    clock = _FakeClock()
    monkeypatch.setattr(gs.time, "monotonic", clock.read)

    real_scan_file = gs.scan_file

    def timed_scan_file(fp, base=None):
        clock.bump(10.0)
        return real_scan_file(fp, base)

    monkeypatch.setattr(gs, "scan_file", timed_scan_file)

    findings, truncated = asyncio.run(
        scan_repository(str(tmp_path), include_history=False, time_budget=25.0)
    )
    assert truncated is True
    # It stopped on the budget, so it did NOT scan all 30 files, but it did get
    # real findings from the files it reached.
    assert 0 < len(findings) < 30


def test_generous_budget_scans_everything(tmp_path: Path):
    _make_repo(tmp_path, 12)
    findings, truncated = asyncio.run(
        scan_repository(str(tmp_path), include_history=False, time_budget=240.0)
    )
    assert truncated is False
    assert len(findings) == 12


def test_non_positive_budget_disables_bound(tmp_path: Path):
    # A 0 budget means "no deadline", not "scan nothing".
    _make_repo(tmp_path, 8)
    findings, truncated = asyncio.run(
        scan_repository(str(tmp_path), include_history=False, time_budget=0.0)
    )
    assert truncated is False
    assert len(findings) == 8


def test_scan_repositories_surfaces_partial_and_note(monkeypatch):
    # When a repo scan reports truncation, the task result must flag it honestly.
    async def _fake(repo, time_budget=0.0):
        return [SecretFinding(
            file_path="a.py", line_number=1, secret_type="aws_key",
            pattern_name="AWS Access Key", snippet="x", entropy=4.0,
        )], True

    monkeypatch.setattr(gs, "scan_repository", _fake)
    res = asyncio.run(scan_repositories(repos=["/tmp/huge"]))
    assert res["partial"] is True
    assert res["total"] == 1
    assert "coverage_note" in res
    assert "budget" in res["coverage_note"].lower()


def test_scan_repositories_clean_scan_not_flagged(monkeypatch):
    async def _fake(repo, time_budget=0.0):
        return [], False

    monkeypatch.setattr(gs, "scan_repository", _fake)
    res = asyncio.run(scan_repositories(repos=["/tmp/small"]))
    assert res["partial"] is False
    assert "coverage_note" not in res
    assert res["repos_scanned"] == 1


def test_no_repos_returns_not_partial():
    res = asyncio.run(scan_repositories(repos=[]))
    assert res["partial"] is False
    assert res["total"] == 0


def test_resolve_budget_clamped_and_env(monkeypatch):
    monkeypatch.delenv("HEAVEN_GITSECRETS_BUDGET", raising=False)
    assert _resolve_budget(None) == 240.0        # default
    assert _resolve_budget(1000.0) == 290.0      # clamped to the <300 task cap
    assert _resolve_budget(5.0) == 30.0          # clamped up off a useless floor
    assert _resolve_budget("bad") == 240.0       # junk falls back to default
    monkeypatch.setenv("HEAVEN_GITSECRETS_BUDGET", "120")
    assert _resolve_budget(None) == 120.0        # env honored
    assert _resolve_budget(90.0) == 90.0         # explicit kwarg still wins
