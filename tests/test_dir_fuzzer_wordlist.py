"""dir_fuzzer / param_miner: the big curated wordlists and the layered loader.

The directory fuzzer's in-code ``WORDLIST`` is only the high-value *core* (admin
panels, .git/.env, backups). The real sweep is the large curated list shipped in
``heaven/vulnscan/wordlists/content_discovery.txt`` (4 000+ high-signal paths),
loaded by :func:`load_wordlist`, which:

* unions the core in FIRST so breach-signal names rank ahead of the big list and
  survive a time-budget truncation,
* honours an operator override (``HEAVEN_WORDLIST`` path, or ``auto`` to
  autodetect SecLists), and
* caps the result so a 220k SecLists file can't make one host's sweep unbounded.

These tests lock that contract in, plus the parallel parameter wordlist, so the
fuzzers can never silently regress to the old ~500-path state. They are fully
deterministic (no socket), except the ffuf test which monkeypatches subprocess.
"""
from __future__ import annotations

import os

import pytest

from heaven.vulnscan import dir_fuzzer as DF
from heaven.vulnscan.dir_fuzzer import DirectoryFuzzer, load_wordlist
from heaven.recon import param_miner as PM


# ── The shipped files exist and are clean, large, high-signal ─────────────────

def test_shipped_content_discovery_file_is_big_and_clean() -> None:
    assert DF._SHIPPED_WORDLIST.is_file(), "content_discovery.txt must ship in-package"
    lines = DF._SHIPPED_WORDLIST.read_text(encoding="utf-8").splitlines()
    # A genuine big list, not the old ~500 core masquerading as "3000+".
    assert len(lines) >= 4000, f"shipped list too small: {len(lines)}"
    # No blanks, no surrounding whitespace, no comments, no duplicates.
    assert all(ln == ln.strip() and ln for ln in lines), "blank/whitespace line"
    assert not any(ln.startswith("#") for ln in lines), "comment leaked into list"
    assert len(set(lines)) == len(lines), "duplicate entry in shipped list"
    # High-signal spot checks across families.
    s = set(lines)
    for must in (".git/config", ".env", "wp-config.php.bak", "actuator/env",
                 "api/v2/users", "computeMetadata/v1/", "phpmyadmin/"):
        assert must in s, f"expected high-signal path missing: {must}"


def test_shipped_parameter_file_is_present_and_clean() -> None:
    assert PM._SHIPPED_PARAM_WORDLIST.is_file()
    lines = PM._SHIPPED_PARAM_WORDLIST.read_text(encoding="utf-8").splitlines()
    assert len(lines) >= 300, f"param list too small: {len(lines)}"
    assert len(set(lines)) == len(lines)
    s = set(lines)
    for must in ("redirect", "file", "cmd", "template", "returnUrl", "debug"):
        assert must in s


# ── load_wordlist: union-core-first, dedup, no leading slash, large ───────────

def test_load_wordlist_default_is_big_and_core_first() -> None:
    wl = load_wordlist()
    # Much larger than the bare core (the whole point of the change).
    assert len(wl) > len(DF.WORDLIST) + 1000
    assert len(wl) == len(set(wl)), "effective list must be de-duplicated"
    assert all(not w.startswith("/") for w in wl), "entries join without leading /"
    # The core is unioned in FIRST: the first core name leads the list.
    first_core = DF.WORDLIST[0].strip().lstrip("/")
    assert wl[0] == first_core
    # Every core name is present (never lost behind the big list).
    core = {w.strip().lstrip("/") for w in DF.WORDLIST if w.strip()}
    assert core <= set(wl)
    # And big-list-only entries are present too.
    assert "computeMetadata/v1/" in wl and "actuator/beans" in wl


def test_load_wordlist_cap_keeps_core_first() -> None:
    capped = load_wordlist(max_entries=50)
    assert len(capped) == 50
    # Truncation keeps the highest-value core, not random tail entries.
    assert capped == load_wordlist()[:50]


def test_load_wordlist_explicit_path_overrides_and_still_unions_core(tmp_path) -> None:
    f = tmp_path / "ops.txt"
    # comments, blanks and leading slashes must be normalised away.
    f.write_text("# header\n/custom_secret_path\nmy/own/route\n\ncustom_secret_path\n")
    wl = load_wordlist(str(f))
    assert "custom_secret_path" in wl and "my/own/route" in wl
    assert wl.count("custom_secret_path") == 1, "dedup across comment/slash forms"
    # Core still unioned first even with an operator list supplied.
    assert wl[0] == DF.WORDLIST[0].strip().lstrip("/")


def test_load_wordlist_env_path_and_auto(monkeypatch, tmp_path) -> None:
    DF._read_wordlist_file.cache_clear()
    f = tmp_path / "env.txt"
    f.write_text("env_only_entry\n")
    monkeypatch.setenv("HEAVEN_WORDLIST", str(f))
    assert "env_only_entry" in load_wordlist()
    # 'auto' with no SecLists installed must fall back to the shipped list, not error.
    monkeypatch.setenv("HEAVEN_WORDLIST", "auto")
    monkeypatch.setattr(DF.Path, "is_file", lambda self: False)
    DF._read_wordlist_file.cache_clear()
    # is_file is now patched False for every path, so loader uses in-code core.
    wl = load_wordlist()
    assert wl, "auto with nothing installed must still yield a usable list"


def test_auto_detects_modern_seclists_layout(monkeypatch, tmp_path) -> None:
    """Regression: SecLists renamed its directory-list to a 'DirBuster-2007_'
    prefix, so `auto` must probe that name (and raft) under each root, not only
    the legacy bare name a fresh GitHub clone no longer ships."""
    root = tmp_path / "seclists"
    wc = root / "Discovery" / "Web-Content"
    wc.mkdir(parents=True)
    modern = wc / "DirBuster-2007_directory-list-2.3-medium.txt"
    modern.write_text("admin\nlogin\nmodern_only_route\n")
    monkeypatch.setattr(DF, "_SECLISTS_ROOTS", (str(root),))
    monkeypatch.setenv("HEAVEN_WORDLIST", "auto")
    DF._read_wordlist_file.cache_clear()
    assert DF._external_wordlist_path() == str(modern)
    assert "modern_only_route" in load_wordlist()


def test_load_wordlist_missing_file_returns_empty(tmp_path) -> None:
    missing = tmp_path / "nope.txt"
    assert DF._read_wordlist_file(str(missing)) == ()
    # Even with a bogus explicit path, the loader never returns empty: it falls
    # back to the shipped list, then the core.
    assert load_wordlist(str(missing))


def test_core_normalised_has_no_leading_slash_and_matches_core() -> None:
    assert len(DF._CORE_NORMALISED) == len(
        [w for w in DF.WORDLIST if w.strip()])
    assert all(not w.startswith("/") for w in DF._CORE_NORMALISED)


# ── The fuzzer caches the list and feeds it to BOTH backends ──────────────────

def test_effective_wordlist_is_cached_and_large() -> None:
    fz = DirectoryFuzzer()
    first = fz._effective_wordlist()
    assert first is fz._effective_wordlist(), "resolved once, then cached"
    assert len(first) > len(DF.WORDLIST) + 1000


@pytest.mark.asyncio
async def test_ffuf_is_fed_the_full_effective_list(monkeypatch) -> None:
    """ffuf must sweep the SAME big list as the native engine, not the bare core.

    Regression guard: the ffuf backend used to write the ~500-entry in-code
    WORDLIST to its wordlist file, so an installed ffuf silently under-fuzzed
    versus the native fallback. It must now receive the full effective list."""
    seen: dict[str, int] = {}

    class _Proc:
        returncode = 0

        async def communicate(self):
            return (b"", b"")

    async def fake_exec(*cmd, **kwargs):
        # Capture the line count of the file passed via ffuf's -w flag.
        argv = list(cmd)
        wpath = argv[argv.index("-w") + 1]
        with open(wpath, encoding="utf-8") as fh:
            seen["count"] = len(fh.read().splitlines())
        return _Proc()

    monkeypatch.setattr(DF.shutil, "which", lambda _b: "/usr/bin/ffuf")
    monkeypatch.setattr(DF.asyncio, "create_subprocess_exec", fake_exec)
    fz = DirectoryFuzzer()
    await fz._run_ffuf("http://t/")
    assert seen.get("count", 0) == len(fz._effective_wordlist())
    assert seen["count"] > len(DF.WORDLIST) + 1000


# ── Parameter loader mirrors the directory loader ─────────────────────────────

def test_load_param_wordlist_unions_core_first_and_caps() -> None:
    w = PM.load_param_wordlist()
    assert isinstance(w, tuple)
    assert len(w) > len(PM.DEFAULT_PARAM_WORDLIST)
    assert len(w) == len(set(w))
    assert w[0] == PM.DEFAULT_PARAM_WORDLIST[0]
    assert set(PM.DEFAULT_PARAM_WORDLIST) <= set(w)
    # Shipped-only names present; cap honoured.
    assert "returnUrl" in w
    assert len(PM.load_param_wordlist(max_entries=30)) == 30


def test_load_param_wordlist_env_override(monkeypatch, tmp_path) -> None:
    PM._read_param_file.cache_clear()
    f = tmp_path / "params.txt"
    f.write_text("my_hidden_param\n# c\n\n")
    monkeypatch.setenv("HEAVEN_PARAM_WORDLIST", str(f))
    w = PM.load_param_wordlist()
    assert "my_hidden_param" in w
    # Core still unioned in first.
    assert w[0] == PM.DEFAULT_PARAM_WORDLIST[0]


@pytest.fixture(autouse=True)
def _clear_caches():
    """Keep the module-level lru_caches from leaking file contents across tests."""
    DF._read_wordlist_file.cache_clear()
    PM._read_param_file.cache_clear()
    yield
    DF._read_wordlist_file.cache_clear()
    PM._read_param_file.cache_clear()
    os.environ.pop("HEAVEN_WORDLIST", None)
    os.environ.pop("HEAVEN_PARAM_WORDLIST", None)
