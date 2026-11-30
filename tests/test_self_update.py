"""`heaven update` self-updater, code path is git-checkout aware and, above all,
never destroys uncommitted work.

The whole flow is exercised without a network or a real git repo by monkeypatching
the thin `_run_git` seam with a `FakeGit` that records every invocation and mutates
an on-disk `heaven/__init__.py` on a fast-forward merge (mirroring what a real
`git merge --ff-only` does to the working tree). That lets us assert the honest
contract:

  * up-to-date  → nothing changes;
  * behind + clean → fast-forwards and reports the real vX → vY bump;
  * behind + dirty → REFUSED, no mutating git command issued;
  * `--force` → stash → pull → stash-pop, non-destructive;
  * diverged (ff-only fails) → honest error, nothing applied;
  * pip reinstall only when a dependency file changed; UI rebuild only when the
    frontend changed;
  * a `reset --hard` is NEVER issued in any scenario.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from heaven.cli import update as U

# Captured before the autouse fixture stubs `_probe_tcp`, so the probe's own unit
# test can exercise the genuine implementation (its socket layer is patched).
_REAL_PROBE_TCP = U._probe_tcp


# ── fixtures / fakes ─────────────────────────────────────────────────────────

def _mk_repo(tmp_path: Path, version: str = "2.0.0") -> Path:
    """A minimal fake editable checkout: heaven/__init__.py + pyproject + .git."""
    (tmp_path / "heaven").mkdir(parents=True, exist_ok=True)
    (tmp_path / "heaven" / "__init__.py").write_text(f'__version__ = "{version}"\n')
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "heaven-pentest"\n')
    (tmp_path / ".git").mkdir(exist_ok=True)
    return tmp_path


class FakeGit:
    """A record-and-replay stand-in for :func:`heaven.cli.update._run_git`."""

    def __init__(self, *, dirty_files=None, behind=0, ahead=0, current="2.0.0",
                 latest="2.1.0", ff_ok=True, fetch_ok=True, changed=None,
                 upstream="origin/main", branch="main",
                 remote_url="https://github.com/o/r.git", http_proxy=""):
        self.calls: list[tuple[str, ...]] = []
        self.dirty_files = list(dirty_files or [])
        self.behind = behind
        self.ahead = ahead
        self.current = current
        self.latest = latest
        self.ff_ok = ff_ok
        self.fetch_ok = fetch_ok
        self.changed = list(changed) if changed is not None else []
        self.upstream = upstream
        self.branch = branch
        self.remote_url = remote_url
        self.http_proxy = http_proxy
        self.merged = False

    def __call__(self, root, *args, timeout=60):
        self.calls.append(tuple(args))
        a = list(args)

        if a[:2] == ["rev-parse", "--abbrev-ref"] and a[-1] == "HEAD":
            return 0, self.branch, ""
        if a[:2] == ["rev-parse", "--abbrev-ref"] and "@{u}" in a:
            return (0, self.upstream, "") if self.upstream else (1, "", "no upstream")
        if a[:1] == ["rev-parse"] and a[-1] == "HEAD":
            return 0, ("bbbbbbbbbbbbcccc" if self.merged else "aaaaaaaaaaaadddd"), ""
        if a[:1] == ["rev-parse"]:                      # rev-parse <upstream>
            return 0, "cccccccccccceeee", ""
        if a[:1] == ["status"]:
            return 0, "\n".join(f" M {f}" for f in self.dirty_files), ""
        if a[:2] == ["remote", "get-url"]:              # pre-flight URL lookup
            return (0, self.remote_url, "") if self.remote_url else (1, "", "no such remote")
        if a[:2] == ["config", "--get"]:                # http.proxy / remote.*.url probe
            return (0, self.http_proxy, "") if (a[-1] == "http.proxy" and self.http_proxy) \
                else (1, "", "")
        if a[:1] == ["fetch"]:
            return (0, "", "") if self.fetch_ok else (1, "", "Could not resolve host github.com")
        if a[:1] == ["rev-list"]:
            return 0, f"{self.behind}\t{self.ahead}", ""
        if a[:1] == ["show"]:                           # show upstream:heaven/__init__.py
            return 0, f'__version__ = "{self.latest}"\n', ""
        if a[:1] == ["merge"]:
            if self.ff_ok:
                self.merged = True
                # A real ff-only merge advances the working tree; mirror that so
                # the post-merge version read reflects the new release.
                (Path(root) / "heaven" / "__init__.py").write_text(
                    f'__version__ = "{self.latest}"\n')
                return 0, "", ""
            return 1, "", "fatal: Not possible to fast-forward, aborting."
        if a[:1] == ["checkout"]:                       # checkout -- <path> (reset artifact)
            return 0, "", ""
        if a[:2] == ["stash", "push"]:
            return 0, "Saved working directory", ""
        if a[:2] == ["stash", "pop"]:
            return 0, "Dropped stash", ""
        if a[:1] == ["diff"]:
            return 0, "\n".join(self.changed), ""
        return 0, "", ""

    # convenience assertions
    def issued(self, *prefix) -> bool:
        return any(c[:len(prefix)] == tuple(prefix) for c in self.calls)


@pytest.fixture(autouse=True)
def _no_real_subprocess(monkeypatch):
    """Guarantee no test ever shells out to a real pip/ui build, and that the
    pre-flight reachability probe never opens a real socket (default: reachable,
    so the faked `git fetch` still decides the outcome). Tests that exercise the
    probe override `_probe_tcp` / `_preflight_remote` explicitly."""
    monkeypatch.setattr(U, "_git_available", lambda: True)
    monkeypatch.setattr(U, "_pip_reinstall", lambda root: (True, "OK (stub)"))
    monkeypatch.setattr(U, "_ui_rebuild", lambda root: (True, "OK (stub)"))
    monkeypatch.setattr(U, "_probe_tcp", lambda host, port, timeout: (True, ""))
    # An ambient proxy (a sandbox's filtering HTTP(S)_PROXY, or a corporate one)
    # makes _preflight_remote fail OPEN before the TCP probe is ever consulted, so
    # the probe/host assertions would wrongly see reachable=True, host="". Scrub the
    # proxy keys for a clean baseline; the proxy-path tests re-set one explicitly.
    for _k in U._PROXY_ENV_KEYS:
        monkeypatch.delenv(_k, raising=False)


# ── pure helpers ─────────────────────────────────────────────────────────────

def test_parse_version_reads_dunder():
    assert U._parse_version('__version__ = "2.3.4"\nx = 1\n') == "2.3.4"
    assert U._parse_version("no version here") == ""


def test_root_from_pkg_file_requires_git_and_pyproject(tmp_path):
    (tmp_path / "heaven").mkdir()
    (tmp_path / "heaven" / "__init__.py").write_text("")
    pkg_file = str(tmp_path / "heaven" / "__init__.py")
    # No .git, no pyproject → not updatable.
    assert U._root_from_pkg_file(pkg_file) is None
    (tmp_path / ".git").mkdir()
    (tmp_path / "pyproject.toml").write_text("")
    assert U._root_from_pkg_file(pkg_file) == tmp_path.resolve()


def test_needs_pip_reinstall_only_on_dependency_files():
    assert U._needs_pip_reinstall(["pyproject.toml"])
    assert U._needs_pip_reinstall(["requirements-dev.txt"])
    assert U._needs_pip_reinstall(["heaven/x.py", "setup.cfg"])
    assert not U._needs_pip_reinstall(["heaven/foo.py", "README.md"])
    assert not U._needs_pip_reinstall([])


def test_needs_ui_rebuild_only_on_frontend_source():
    assert U._needs_ui_rebuild(["heaven-ui/src/App.jsx"])
    assert U._needs_ui_rebuild(["heaven/x.py", "heaven-ui/package.json"])
    # The built output is gitignored, never a trigger on its own.
    assert not U._needs_ui_rebuild(["heaven-ui/dist/index.html"])
    assert not U._needs_ui_rebuild(["heaven/api/server.py"])


def test_porcelain_path_tolerates_stripped_leading_space():
    """`_run_git` strips the whole status blob, so the FIRST porcelain entry can
    arrive without its leading space. The path parse must survive that (a fixed
    slice used to eat the first character, mis-reading the lockfile as an edit)."""
    assert U._porcelain_path(" M heaven-ui/package-lock.json") == "heaven-ui/package-lock.json"
    assert U._porcelain_path("M heaven-ui/package-lock.json") == "heaven-ui/package-lock.json"
    assert U._porcelain_path("?? notes.txt") == "notes.txt"
    assert U._porcelain_path("A  heaven/new.py") == "heaven/new.py"


def test_classify_dirty_splits_regenerable_from_edits():
    """The npm lockfile (which the build itself rewrites) is regenerable; real
    source edits block. This split is what stops a fresh install from being
    permanently un-updatable."""
    regen, blocking = U._classify_dirty(
        ["heaven-ui/package-lock.json", "heaven/x.py", "README.md"])
    assert regen == ["heaven-ui/package-lock.json"]
    assert blocking == ["heaven/x.py", "README.md"]
    assert U._classify_dirty([]) == ([], [])


# ── check_for_update ─────────────────────────────────────────────────────────

def test_check_reports_up_to_date(tmp_path, monkeypatch):
    root = _mk_repo(tmp_path, "2.1.0")
    monkeypatch.setattr(U, "_run_git", FakeGit(behind=0, current="2.1.0", latest="2.1.0"))
    c = U.check_for_update(root)
    assert c.is_git and c.remote_reachable
    assert c.behind == 0 and c.available is False
    assert c.current_version == "2.1.0"


def test_check_reports_available(tmp_path, monkeypatch):
    root = _mk_repo(tmp_path, "2.0.0")
    monkeypatch.setattr(U, "_run_git", FakeGit(behind=3, current="2.0.0", latest="2.2.0"))
    c = U.check_for_update(root)
    assert c.available is True and c.behind == 3
    assert c.current_version == "2.0.0" and c.latest_version == "2.2.0"


def test_check_offline_is_honest_not_a_crash(tmp_path, monkeypatch):
    root = _mk_repo(tmp_path, "2.0.0")
    monkeypatch.setattr(U, "_run_git", FakeGit(fetch_ok=False, behind=3))
    c = U.check_for_update(root)
    assert c.remote_reachable is False
    assert c.available is False        # we never claim an update when we couldn't fetch
    assert "resolve host" in c.error.lower() or c.error


def test_check_without_git_binary(tmp_path, monkeypatch):
    root = _mk_repo(tmp_path)
    monkeypatch.setattr(U, "_git_available", lambda: False)
    c = U.check_for_update(root)
    assert c.is_git is False and "git" in c.reason.lower()


# ── pre-flight remote reachability (fast-fail before the slow fetch) ──────────

def test_parse_remote_endpoint_handles_every_url_form():
    assert U._parse_remote_endpoint("https://github.com/o/r.git") == ("github.com", 443, "https")
    # embedded credentials are stripped off the host.
    assert U._parse_remote_endpoint(
        "https://user:tok@github.com/o/r.git") == ("github.com", 443, "https")
    assert U._parse_remote_endpoint("http://host:8080/o/r.git") == ("host", 8080, "http")
    assert U._parse_remote_endpoint("ssh://git@host:2222/o/r.git") == ("host", 2222, "ssh")
    assert U._parse_remote_endpoint("git://host/o/r.git") == ("host", 9418, "git")
    # scp-like shorthand → ssh/22.
    assert U._parse_remote_endpoint("git@github.com:o/r.git") == ("github.com", 22, "ssh")
    # local paths / drive letters / junk → None (probe is skipped, git just tries).
    assert U._parse_remote_endpoint("/srv/mirrors/heaven.git") is None
    assert U._parse_remote_endpoint("../other.git") is None
    assert U._parse_remote_endpoint("C:\\repos\\heaven") is None
    assert U._parse_remote_endpoint("") is None


def test_probe_tcp_classifies_each_failure(monkeypatch):
    import socket as _s

    def _raise(exc):
        def _cc(addr, timeout=None):
            raise exc
        return _cc

    monkeypatch.setattr(U.socket, "create_connection", _raise(_s.gaierror("no name")))
    ok, why = _REAL_PROBE_TCP("github.com", 443, 2.0)
    assert ok is False and "dns" in why.lower()

    monkeypatch.setattr(U.socket, "create_connection", _raise(TimeoutError()))
    ok, why = _REAL_PROBE_TCP("github.com", 443, 2.0)
    assert ok is False and "timed out" in why.lower()

    monkeypatch.setattr(U.socket, "create_connection", _raise(ConnectionRefusedError()))
    ok, why = _REAL_PROBE_TCP("github.com", 443, 2.0)
    assert ok is False and "refused" in why.lower()

    monkeypatch.setattr(U.socket, "create_connection", _raise(OSError("No route to host")))
    ok, why = _REAL_PROBE_TCP("github.com", 443, 2.0)
    assert ok is False and "unreachable" in why.lower()

    # a successful connect returns a context-manageable object.
    class _Sock:
        def __enter__(self): return self
        def __exit__(self, *a): return False
    monkeypatch.setattr(U.socket, "create_connection", lambda addr, timeout=None: _Sock())
    assert _REAL_PROBE_TCP("github.com", 443, 2.0) == (True, "")


def test_connect_timeout_env_override_and_clamp(monkeypatch):
    monkeypatch.delenv("HEAVEN_UPDATE_CONNECT_TIMEOUT", raising=False)
    assert U._connect_timeout_s() == U.DEFAULT_CONNECT_TIMEOUT_S
    monkeypatch.setenv("HEAVEN_UPDATE_CONNECT_TIMEOUT", "12")
    assert U._connect_timeout_s() == 12.0
    monkeypatch.setenv("HEAVEN_UPDATE_CONNECT_TIMEOUT", "0.1")   # clamped up to 1s
    assert U._connect_timeout_s() == 1.0
    monkeypatch.setenv("HEAVEN_UPDATE_CONNECT_TIMEOUT", "9999")  # clamped down to 30s
    assert U._connect_timeout_s() == 30.0
    monkeypatch.setenv("HEAVEN_UPDATE_CONNECT_TIMEOUT", "garbage")
    assert U._connect_timeout_s() == U.DEFAULT_CONNECT_TIMEOUT_S


def test_check_fast_fails_when_remote_unreachable_and_skips_fetch(tmp_path, monkeypatch):
    """The reported bug: a blocked GitHub made `git fetch` hang ~21s. The probe
    now fails in seconds with a classified, host-named reason, and the slow fetch
    is never attempted."""
    root = _mk_repo(tmp_path, "4.2.0")
    fake = FakeGit(behind=3, current="4.2.0", latest="4.3.0")
    monkeypatch.setattr(U, "_run_git", fake)
    monkeypatch.setattr(
        U, "_probe_tcp",
        lambda host, port, timeout: (False, f"connection to {host}:{port} timed out after 6s"))
    c = U.check_for_update(root)
    assert c.remote_reachable is False
    assert c.available is False               # never claim an update we couldn't verify
    assert c.remote_host == "github.com"      # named in the honest message
    assert "timed out" in c.error.lower()
    assert not fake.issued("fetch")           # the slow hop was skipped entirely


def test_check_proceeds_to_fetch_when_probe_reachable(tmp_path, monkeypatch):
    root = _mk_repo(tmp_path, "4.2.0")
    fake = FakeGit(behind=1, current="4.2.0", latest="4.3.0")
    monkeypatch.setattr(U, "_run_git", fake)
    monkeypatch.setattr(U, "_probe_tcp", lambda host, port, timeout: (True, ""))
    c = U.check_for_update(root)
    assert c.remote_reachable is True and c.available is True
    assert c.remote_host == "github.com"
    assert fake.issued("fetch")               # reachable → the real fetch still runs


def test_preflight_skipped_behind_a_proxy(tmp_path, monkeypatch):
    """A proxy routes git's traffic, so a direct TCP probe would wrongly fail.
    With a proxy configured the probe is skipped and the remote is treated as
    reachable (git then succeeds through the proxy)."""
    root = _mk_repo(tmp_path)
    monkeypatch.setattr(U, "_run_git", FakeGit())
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.local:3128")
    # Even a hard-failing probe must not be consulted when a proxy is set.
    monkeypatch.setattr(U, "_probe_tcp", lambda *a: (False, "should not be called"))
    reachable, reason, host = U._preflight_remote(root, "origin")
    assert reachable is True and reason == ""


def test_preflight_skipped_via_git_http_proxy_config(tmp_path, monkeypatch):
    root = _mk_repo(tmp_path)
    for k in U._PROXY_ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(U, "_run_git", FakeGit(http_proxy="http://corp-proxy:8080"))
    monkeypatch.setattr(U, "_probe_tcp", lambda *a: (False, "should not be called"))
    reachable, _reason, _host = U._preflight_remote(root, "origin")
    assert reachable is True


def test_preflight_fails_open_for_local_path_remote(tmp_path, monkeypatch):
    """A local-path remote has no host to probe → the probe is skipped (reachable)
    so a mirror/clone-from-path install is never blocked."""
    root = _mk_repo(tmp_path)
    for k in U._PROXY_ENV_KEYS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(U, "_run_git", FakeGit(remote_url="/srv/mirror/heaven.git"))
    monkeypatch.setattr(U, "_probe_tcp", lambda *a: (False, "should not be called"))
    reachable, reason, host = U._preflight_remote(root, "origin")
    assert reachable is True and host == ""


def test_remote_host_is_reported_in_to_dict(tmp_path, monkeypatch):
    root = _mk_repo(tmp_path)
    monkeypatch.setattr(U, "_run_git", FakeGit(behind=0, current="2.1.0", latest="2.1.0"))
    monkeypatch.setattr(U, "_probe_tcp", lambda *a: (True, ""))
    d = U.check_for_update(root).to_dict()
    assert "remote_host" in d and d["remote_host"] == "github.com"


# ── apply_code_update ────────────────────────────────────────────────────────

def test_apply_clean_fast_forwards_and_reports_version(tmp_path, monkeypatch):
    root = _mk_repo(tmp_path, "2.0.0")
    fake = FakeGit(behind=2, current="2.0.0", latest="2.1.0", changed=["heaven/foo.py"])
    monkeypatch.setattr(U, "_run_git", fake)
    c = U.check_for_update(root)
    res = U.apply_code_update(root, c)
    assert res.applied is True
    assert res.from_version == "2.0.0" and res.to_version == "2.1.0"
    assert res.pip_reinstalled is False and res.ui_rebuilt is False
    assert fake.issued("merge", "--ff-only")
    assert not fake.issued("stash", "push")   # clean tree → no stash needed


def test_apply_refuses_dirty_without_force_and_touches_nothing(tmp_path, monkeypatch):
    root = _mk_repo(tmp_path, "2.0.0")
    fake = FakeGit(behind=2, dirty_files=["heaven/orchestrator.py", "README.md"])
    monkeypatch.setattr(U, "_run_git", fake)
    c = U.check_for_update(root)
    assert c.dirty is True
    res = U.apply_code_update(root, c, force=False)
    assert res.applied is False
    assert "uncommitted" in res.error.lower()
    # The load-bearing guarantee: no mutating git command was ever issued.
    assert not fake.issued("merge", "--ff-only")
    assert not fake.issued("stash", "push")


def test_apply_regenerable_dirt_applies_without_force(tmp_path, monkeypatch):
    """The core 'every user is blocked' bug: a just-installed tree dirty ONLY on
    the npm lockfile (rewritten by the install's `npm install`) must update
    cleanly, the artifact is reset with `git checkout` and the fast-forward
    proceeds, with NO --force and NO stash needed."""
    root = _mk_repo(tmp_path, "2.0.0")
    fake = FakeGit(behind=2, current="2.0.0", latest="2.1.0",
                   dirty_files=["heaven-ui/package-lock.json"],
                   changed=["heaven-ui/package-lock.json"])
    monkeypatch.setattr(U, "_run_git", fake)
    c = U.check_for_update(root)
    assert c.dirty is True
    assert c.dirty_regenerable == ["heaven-ui/package-lock.json"]
    assert c.dirty_blocking == []
    res = U.apply_code_update(root, c, force=False)
    assert res.applied is True
    assert res.from_version == "2.0.0" and res.to_version == "2.1.0"
    assert fake.issued("checkout", "--", "heaven-ui/package-lock.json")
    assert fake.issued("merge", "--ff-only")
    assert not fake.issued("stash", "push")   # no genuine edits → nothing to stash


def test_apply_regenerable_plus_real_edit_still_refuses(tmp_path, monkeypatch):
    """Lockfile dirt is auto-handled, but a real source edit alongside it still
    blocks a non-force update, and nothing mutating (not even the artifact reset)
    is issued."""
    root = _mk_repo(tmp_path, "2.0.0")
    fake = FakeGit(behind=2, dirty_files=["heaven-ui/package-lock.json", "heaven/x.py"])
    monkeypatch.setattr(U, "_run_git", fake)
    c = U.check_for_update(root)
    assert c.dirty_regenerable == ["heaven-ui/package-lock.json"]
    assert c.dirty_blocking == ["heaven/x.py"]
    res = U.apply_code_update(root, c, force=False)
    assert res.applied is False and "uncommitted" in res.error.lower()
    assert not fake.issued("merge", "--ff-only")
    assert not fake.issued("checkout", "--", "heaven-ui/package-lock.json")
    assert not fake.issued("stash", "push")


def test_force_with_regenerable_resets_it_and_stashes_only_real_edits(tmp_path, monkeypatch):
    """--force with both lockfile dirt and a real edit: the lockfile is reset (so
    it can't conflict on stash-pop) and only the real edit is stashed → pulled →
    popped."""
    root = _mk_repo(tmp_path, "2.0.0")
    fake = FakeGit(behind=1, latest="2.1.0",
                   dirty_files=["heaven-ui/package-lock.json", "heaven/x.py"],
                   changed=["heaven/x.py"])
    monkeypatch.setattr(U, "_run_git", fake)
    c = U.check_for_update(root)
    res = U.apply_code_update(root, c, force=True)
    assert res.applied is True and res.stashed is True and res.stash_restored is True
    assert fake.issued("checkout", "--", "heaven-ui/package-lock.json")
    seq = [c0[0] for c0 in fake.calls]
    assert seq.index("stash") < seq.index("merge")
    assert fake.issued("stash", "pop")


def test_force_stashes_pulls_and_pops_nondestructively(tmp_path, monkeypatch):
    root = _mk_repo(tmp_path, "2.0.0")
    fake = FakeGit(behind=1, latest="2.1.0", dirty_files=["heaven/x.py"],
                   changed=["heaven/x.py"])
    monkeypatch.setattr(U, "_run_git", fake)
    c = U.check_for_update(root)
    res = U.apply_code_update(root, c, force=True)
    assert res.applied is True and res.stashed is True and res.stash_restored is True
    # order matters: stash BEFORE merge, pop AFTER.
    seq = [c0[0] for c0 in fake.calls]
    assert seq.index("stash") < seq.index("merge")
    assert fake.issued("stash", "pop")


def test_apply_diverged_ff_only_fails_is_honest(tmp_path, monkeypatch):
    root = _mk_repo(tmp_path, "2.0.0")
    fake = FakeGit(behind=2, ff_ok=False, changed=["heaven/x.py"])
    monkeypatch.setattr(U, "_run_git", fake)
    c = U.check_for_update(root)
    res = U.apply_code_update(root, c)
    assert res.applied is False
    assert "fast-forward" in res.error.lower()


def test_apply_reinstalls_only_when_dependencies_changed(tmp_path, monkeypatch):
    root = _mk_repo(tmp_path, "2.0.0")
    fake = FakeGit(behind=1, latest="2.1.0", changed=["pyproject.toml", "heaven/x.py"])
    monkeypatch.setattr(U, "_run_git", fake)
    spy = {"n": 0}
    monkeypatch.setattr(U, "_pip_reinstall", lambda r: (spy.__setitem__("n", spy["n"] + 1), (True, "OK"))[1])
    c = U.check_for_update(root)
    res = U.apply_code_update(root, c)
    assert res.applied is True and res.pip_reinstalled is True and spy["n"] == 1


def test_apply_rebuilds_ui_only_when_frontend_changed(tmp_path, monkeypatch):
    root = _mk_repo(tmp_path, "2.0.0")
    fake = FakeGit(behind=1, latest="2.1.0", changed=["heaven-ui/src/App.jsx"])
    monkeypatch.setattr(U, "_run_git", fake)
    spy = {"n": 0}
    monkeypatch.setattr(U, "_ui_rebuild", lambda r: (spy.__setitem__("n", spy["n"] + 1), (True, "OK"))[1])
    c = U.check_for_update(root)
    res = U.apply_code_update(root, c)
    assert res.ui_rebuilt is True and spy["n"] == 1
    # …but not when --skip-ui is passed.
    spy["n"] = 0
    fake2 = FakeGit(behind=1, latest="2.1.0", changed=["heaven-ui/src/App.jsx"])
    monkeypatch.setattr(U, "_run_git", fake2)
    c2 = U.check_for_update(_mk_repo(tmp_path, "2.0.0"))
    res2 = U.apply_code_update(root, c2, skip_ui=True)
    assert res2.ui_rebuilt is False and spy["n"] == 0


def test_up_to_date_apply_is_a_noop(tmp_path, monkeypatch):
    root = _mk_repo(tmp_path, "2.1.0")
    fake = FakeGit(behind=0, current="2.1.0", latest="2.1.0")
    monkeypatch.setattr(U, "_run_git", fake)
    c = U.check_for_update(root)
    res = U.apply_code_update(root, c)
    assert res.applied is False
    assert not fake.issued("merge", "--ff-only")


def test_never_issues_a_hard_reset(tmp_path, monkeypatch):
    """Across every scenario the updater must never `git reset --hard`."""
    scenarios = [
        FakeGit(behind=2, changed=["heaven/x.py"]),                       # clean apply
        FakeGit(behind=2, dirty_files=["a.py"]),                          # refused
        FakeGit(behind=1, dirty_files=["a.py"], changed=["heaven/x.py"]),  # forced
        FakeGit(behind=2, ff_ok=False, changed=["heaven/x.py"]),         # diverged
    ]
    forces = [False, False, True, False]
    for fake, force in zip(scenarios, forces):
        monkeypatch.setattr(U, "_run_git", fake)
        c = U.check_for_update(_mk_repo(tmp_path / str(id(fake)), "2.0.0"))
        U.apply_code_update(tmp_path / str(id(fake)), c, force=force)
        assert not any("reset" in " ".join(call) for call in fake.calls), fake.calls


# ── CLI wiring (smoke) ───────────────────────────────────────────────────────

def test_cli_check_is_readonly(tmp_path, monkeypatch):
    """`heaven update --check` must never issue a mutating git command."""
    from click.testing import CliRunner
    root = _mk_repo(tmp_path, "2.0.0")
    fake = FakeGit(behind=2, current="2.0.0", latest="2.1.0")
    monkeypatch.setattr(U, "find_repo_root", lambda: root)
    monkeypatch.setattr(U, "_run_git", fake)
    res = CliRunner().invoke(U.update_cmd, ["--check"])
    assert res.exit_code == 0, res.output
    assert not fake.issued("merge", "--ff-only")
    assert not fake.issued("stash", "push")


def test_cli_code_only_applies_without_touching_data(tmp_path, monkeypatch):
    from click.testing import CliRunner
    root = _mk_repo(tmp_path, "2.0.0")
    fake = FakeGit(behind=1, current="2.0.0", latest="2.1.0", changed=["heaven/x.py"])
    monkeypatch.setattr(U, "find_repo_root", lambda: root)
    monkeypatch.setattr(U, "_run_git", fake)
    # If the data path were reached it would try real network calls; assert it
    # isn't by making them explode.
    monkeypatch.setattr(U, "_refresh_detection_data",
                        lambda *a, **k: pytest.fail("data refresh ran under --code-only"))
    res = CliRunner().invoke(U.update_cmd, ["--code-only"])
    assert res.exit_code == 0, res.output
    assert fake.issued("merge", "--ff-only")
