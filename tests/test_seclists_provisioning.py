"""SecLists provisioning: detection, the single-source-of-truth roots shared
with the directory fuzzer, and the bounded, non-fatal ``ensure`` installer.

Fully deterministic: no network and no real ``git`` ever runs. A clone is
simulated by monkeypatching the module's ``_run`` helper (the one place a
subprocess would spawn), exactly how the Playwright ``ensure_chromium`` tests
stub their installer. These lock the contract in so the one-command install can
never silently regress to leaving SecLists un-provisioned, and so ``ensure``
can never clobber a directory it did not create.
"""
from __future__ import annotations

from pathlib import Path

from heaven.utils import seclists


def _make_wordlist(root: Path) -> Path:
    """Create a minimal SecLists layout under *root*, return the medium list."""
    wc = root / "Discovery" / "Web-Content"
    wc.mkdir(parents=True, exist_ok=True)
    f = wc / "DirBuster-2007_directory-list-2.3-medium.txt"
    f.write_text("admin\nlogin\n")
    return f


# ── detection ─────────────────────────────────────────────────────────────────

def test_detect_finds_wordlist_under_root(monkeypatch, tmp_path):
    root = tmp_path / "seclists"
    f = _make_wordlist(root)
    monkeypatch.setattr(seclists, "SECLISTS_ROOTS", (str(root),))
    assert seclists.detect() == str(f)
    assert seclists.is_present() is True


def test_detect_absent_returns_none(monkeypatch, tmp_path):
    monkeypatch.setattr(seclists, "SECLISTS_ROOTS", (str(tmp_path / "nope"),))
    assert seclists.detect() is None
    assert seclists.is_present() is False


def test_status_and_capability_shape(monkeypatch, tmp_path):
    root = tmp_path / "seclists"
    _make_wordlist(root)
    monkeypatch.setattr(seclists, "SECLISTS_ROOTS", (str(root),))
    present, detail = seclists.status()
    assert present is True and "SecLists present" in detail
    cap = seclists.capability()
    assert cap["name"] == "seclists"
    assert cap["present"] is True and cap["hint"] == ""
    # Absent -> an actionable install hint, never present.
    monkeypatch.setattr(seclists, "SECLISTS_ROOTS", (str(tmp_path / "gone"),))
    cap2 = seclists.capability()
    assert cap2["present"] is False
    assert cap2["hint"] == "heaven install-tools seclists"


def test_repo_url_honours_mirror(monkeypatch):
    assert seclists.repo_url().endswith("SecLists.git")
    monkeypatch.setenv("HEAVEN_SECLISTS_REPO", "https://mirror.example/SecLists.git")
    assert seclists.repo_url() == "https://mirror.example/SecLists.git"


def test_dir_fuzzer_shares_the_same_roots():
    """Regression: the fuzzer's `auto` autodetect and this installer MUST probe
    the same paths, so they import one tuple. Drift here is what once made `auto`
    miss a fresh clone after SecLists renamed its directory-list."""
    from heaven.vulnscan import dir_fuzzer as DF

    # Compare against the fuzzer's OWN bound seclists module (``DF._seclists``),
    # not this file's module-level ``seclists``: an earlier test that purges and
    # re-imports heaven modules (``del sys.modules[...]`` in some API fixtures)
    # can leave this file's ``seclists`` a different module generation than the
    # fuzzer's, which is not the drift this regression guards against.
    assert DF._SECLISTS_ROOTS is DF._seclists.SECLISTS_ROOTS
    assert DF._SECLISTS_RELNAMES is DF._seclists.SECLISTS_RELNAMES


# ── ensure: idempotent, graceful, never-clobbering ─────────────────────────────

def _fake_run_factory(dest: Path, *, lean_ok=True, full_ok=True):
    """A `_run` stand-in that records calls and simulates a clone landing the
    Web-Content tree, without spawning git."""
    calls: list[list[str]] = []

    def _fake(cmd, timeout, on_output):
        calls.append(cmd)
        if callable(on_output):
            on_output(f"$ {' '.join(cmd[:3])}")
        is_clone = "clone" in cmd and "sparse-checkout" not in cmd
        if is_clone:
            is_lean = "--sparse" in cmd
            if (is_lean and not lean_ok) or (not is_lean and not full_ok):
                return 1
            _make_wordlist(dest)                 # the "download" landed
            (dest / ".git").mkdir(parents=True, exist_ok=True)
            return 0
        return 0                                  # sparse-checkout set

    return _fake, calls


def test_ensure_short_circuits_when_present(monkeypatch, tmp_path):
    root = tmp_path / "seclists"
    _make_wordlist(root)
    monkeypatch.setattr(seclists, "SECLISTS_ROOTS", (str(root),))

    def _boom(*a, **k):
        raise AssertionError("ensure must not clone when SecLists is present")

    monkeypatch.setattr(seclists, "_run", _boom)
    ok, detail = seclists.ensure()
    assert ok is True and "present" in detail


def test_ensure_without_git_is_graceful(monkeypatch, tmp_path):
    monkeypatch.setattr(seclists, "SECLISTS_ROOTS", (str(tmp_path / "none"),))
    monkeypatch.setattr(seclists.shutil, "which", lambda _b: None)
    ok, detail = seclists.ensure()
    assert ok is False and "git not found" in detail


def test_ensure_lean_sparse_clone_succeeds(monkeypatch, tmp_path):
    dest = tmp_path / ".seclists"
    monkeypatch.setattr(seclists, "SECLISTS_ROOTS", (str(dest),))
    monkeypatch.setattr(seclists, "default_install_dir", lambda: dest)
    monkeypatch.setattr(seclists.shutil, "which", lambda _b: "/usr/bin/git")
    fake, calls = _fake_run_factory(dest, lean_ok=True)
    monkeypatch.setattr(seclists, "_run", fake)

    ok, detail = seclists.ensure()
    assert ok is True and "sparse" in detail
    # First call is the lean partial + sparse clone into the install dir.
    assert calls[0][:2] == ["/usr/bin/git", "clone"]
    assert "--sparse" in calls[0] and "--filter=blob:none" in calls[0]
    assert calls[0][-1] == str(dest)
    # Then a sparse-checkout limited to just the Web-Content subtree.
    assert "sparse-checkout" in calls[1] and seclists.WEB_CONTENT_DIR in calls[1]


def test_ensure_falls_back_to_full_clone(monkeypatch, tmp_path):
    dest = tmp_path / ".seclists"
    monkeypatch.setattr(seclists, "SECLISTS_ROOTS", (str(dest),))
    monkeypatch.setattr(seclists, "default_install_dir", lambda: dest)
    monkeypatch.setattr(seclists.shutil, "which", lambda _b: "/usr/bin/git")
    fake, calls = _fake_run_factory(dest, lean_ok=False, full_ok=True)
    monkeypatch.setattr(seclists, "_run", fake)

    ok, _ = seclists.ensure()
    assert ok is True
    # The lean clone (with --sparse) was tried first, then a plain shallow clone.
    assert "--sparse" in calls[0]
    full = [c for c in calls if "clone" in c and "--sparse" not in c]
    assert full and full[0][:4] == ["/usr/bin/git", "clone", "--depth", "1"]


def test_ensure_existing_nonempty_dir_is_not_clobbered(monkeypatch, tmp_path):
    dest = tmp_path / ".seclists"
    dest.mkdir()
    (dest / "junk.txt").write_text("do not delete me")
    monkeypatch.setattr(seclists, "SECLISTS_ROOTS", (str(dest),))   # no Web-Content
    monkeypatch.setattr(seclists, "default_install_dir", lambda: dest)
    monkeypatch.setattr(seclists.shutil, "which", lambda _b: "/usr/bin/git")

    def _boom(*a, **k):
        raise AssertionError("ensure must not clone into a pre-existing dir")

    monkeypatch.setattr(seclists, "_run", _boom)
    ok, detail = seclists.ensure()
    assert ok is False and "exists" in detail
    assert (dest / "junk.txt").read_text() == "do not delete me"   # untouched


def test_ensure_reports_timeout(monkeypatch, tmp_path):
    dest = tmp_path / ".seclists"
    monkeypatch.setattr(seclists, "SECLISTS_ROOTS", (str(dest),))
    monkeypatch.setattr(seclists, "default_install_dir", lambda: dest)
    monkeypatch.setattr(seclists.shutil, "which", lambda _b: "/usr/bin/git")
    monkeypatch.setattr(seclists, "_run", lambda *a, **k: seclists._RC_TIMED_OUT)
    ok, detail = seclists.ensure()
    assert ok is False and "timed out" in detail


def test_ensure_streams_output(monkeypatch, tmp_path):
    dest = tmp_path / ".seclists"
    monkeypatch.setattr(seclists, "SECLISTS_ROOTS", (str(dest),))
    monkeypatch.setattr(seclists, "default_install_dir", lambda: dest)
    monkeypatch.setattr(seclists.shutil, "which", lambda _b: "/usr/bin/git")
    fake, _ = _fake_run_factory(dest, lean_ok=True)
    monkeypatch.setattr(seclists, "_run", fake)
    seen: list[str] = []
    seclists.ensure(on_output=seen.append)
    assert any("clone" in line for line in seen)


# ── runtime_capabilities surfaces SecLists for `heaven doctor` ─────────────────

def test_runtime_capabilities_includes_seclists(monkeypatch, tmp_path):
    import heaven.utils.runtime_capabilities as rc
    from heaven.utils import seclists as seclists_mod  # the module rc imports lazily

    rc._cache_ts = 0.0
    rc._cache_val = None
    monkeypatch.setattr(rc, "_chromium_status",
                        lambda: (True, "Chromium browser installed"))
    # Patch the SAME module object rc resolves at call time: a prior test that
    # purges and re-imports heaven modules can make this file's module-level
    # ``seclists`` a different generation than the one rc imports.
    monkeypatch.setattr(seclists_mod, "SECLISTS_ROOTS", (str(tmp_path / "x"),))  # absent
    caps = rc.runtime_capabilities(use_cache=False)
    sl = next(c for c in caps if c["name"] == "seclists")
    assert sl["present"] is False
    assert sl["hint"] == "heaven install-tools seclists"


# ── `heaven install-tools seclists` drives the provisioner ─────────────────────

def test_cli_seclists_dry_run_plans_when_absent(monkeypatch):
    import json

    from click.testing import CliRunner

    from heaven.main import cli
    from heaven.utils import seclists as sl

    monkeypatch.setattr(sl, "status", lambda: (False, "not installed"))
    r = CliRunner().invoke(cli, ["--json", "install-tools", "seclists", "--dry-run"])
    assert r.exit_code == 0, r.output
    payload = json.loads(r.output)
    assert payload["ok"] is True
    item = next(x for x in payload["results"] if x["name"] == "seclists")
    assert item["status"] == "planned"            # previewed, never cloned


def test_cli_seclists_reports_present_when_installed(monkeypatch):
    import json

    from click.testing import CliRunner

    from heaven.main import cli
    from heaven.utils import seclists as sl

    monkeypatch.setattr(sl, "status", lambda: (True, "SecLists present: /x"))
    r = CliRunner().invoke(cli, ["--json", "install-tools", "seclists"])
    assert r.exit_code == 0, r.output
    payload = json.loads(r.output)
    item = next(x for x in payload["results"] if x["name"] == "seclists")
    assert item["status"] == "present"


def test_cli_seclists_arm_invokes_provisioner(monkeypatch):
    """A real (non-dry) `install-tools seclists` on a host without it drives
    ``seclists.ensure`` and reports the outcome, no PATH tool is touched."""
    import json

    from click.testing import CliRunner

    from heaven.main import cli
    from heaven.utils import seclists as sl

    calls = {"ensure": False}

    def _fake_ensure(on_output=None):
        calls["ensure"] = True
        return True, "SecLists installed at ~/.seclists"

    monkeypatch.setattr(sl, "status", lambda: (False, "not installed"))
    monkeypatch.setattr(sl, "ensure", _fake_ensure)
    r = CliRunner().invoke(cli, ["--json", "install-tools", "seclists"])
    assert r.exit_code == 0, r.output
    assert calls["ensure"] is True
    payload = json.loads(r.output)
    item = next(x for x in payload["results"] if x["name"] == "seclists")
    assert item["status"] == "installed"
