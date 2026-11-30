"""HEAVEN: SecLists wordlist corpus, detection + one-command provisioning.

SecLists (https://github.com/danielmiessler/SecLists) is the big community
wordlist corpus HEAVEN's directory fuzzer sweeps when the operator sets
``HEAVEN_WORDLIST=auto``. It is **not** a PATH binary and **not** a Homebrew
formula, so it never fit ``heaven.utils.tool_installer`` (which keys on
``shutil.which``). Like the Playwright browser bundle, it is a *runtime
capability*: a large optional download that unlocks full power, provisioned by
the same one command operators already run (``heaven install-tools``, and so
``scripts/install.sh`` / ``install.ps1``), with no extra step.

This module is the single source of truth for:

  * where SecLists lives            -> ``SECLISTS_ROOTS`` x ``SECLISTS_RELNAMES``
  * whether a usable copy is present -> ``detect`` / ``is_present`` / ``status``
  * provisioning a missing copy      -> ``ensure``

``heaven.vulnscan.dir_fuzzer`` imports the roots/relnames from here, so the
fuzzer's ``auto`` autodetect and this installer can never probe different paths
(the exact drift that once made ``auto`` miss a fresh clone after SecLists
renamed its directory-list).

Pure-stdlib (no third-party imports) so it is safe to import from the fuzzer,
the CLI and the API server alike. Provisioning is bounded by a watchdog, never
interactive, and never raises: any failure degrades to ``(False, reason)``.
"""
from __future__ import annotations

import logging
import os
import shutil
import signal
import subprocess  # nosec B404 # runs git with a fixed argv, no shell
import threading
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

# The canonical SecLists repository. Override with HEAVEN_SECLISTS_REPO (e.g. an
# internal mirror on an air-gapped network).
_DEFAULT_REPO_URL = "https://github.com/danielmiessler/SecLists.git"

# The Web-Content subtree is all the directory fuzzer needs, so a sparse checkout
# of just this path keeps the download small instead of pulling the whole tree.
WEB_CONTENT_DIR = "Discovery/Web-Content"

# Roots probed for an existing SecLists install, in order. A clone to ~/.seclists
# (no sudo) is the default install target below; the /usr/share and Homebrew
# prefixes catch a Kali apt package or a system-wide clone.
SECLISTS_ROOTS: tuple[str, ...] = (
    "/usr/share/seclists",                  # Kali / Debian apt package
    "/usr/share/wordlists/seclists",
    "/opt/homebrew/share/seclists",         # macOS clone (Apple Silicon prefix)
    "/usr/local/share/seclists",            # macOS clone (Intel prefix)
    str(Path.home() / ".seclists"),         # `heaven install-tools seclists` target
)
# Relative names tried under each root, in order. SecLists renames its
# directory-list over the years: a modern GitHub clone ships the "DirBuster-2007_"
# prefix, Kali's apt package keeps the bare name, and raft-large-directories is a
# stable, high-quality list present in every layout.
SECLISTS_RELNAMES: tuple[str, ...] = (
    WEB_CONTENT_DIR + "/directory-list-2.3-medium.txt",
    WEB_CONTENT_DIR + "/DirBuster-2007_directory-list-2.3-medium.txt",
    WEB_CONTENT_DIR + "/raft-large-directories.txt",
    WEB_CONTENT_DIR + "/common.txt",
)

_PURPOSE = ("Big community wordlists for deep directory/content fuzzing "
            "(HEAVEN_WORDLIST=auto)")
_INSTALL_HINT = "heaven install-tools seclists"


def repo_url() -> str:
    """The SecLists git URL to clone, honouring the HEAVEN_SECLISTS_REPO mirror."""
    return (os.environ.get("HEAVEN_SECLISTS_REPO") or "").strip() or _DEFAULT_REPO_URL


def default_install_dir() -> Path:
    """Where :func:`ensure` clones SecLists when none is already installed.

    ``~/.seclists`` needs no sudo and is one of the probed roots, so a scan's
    ``HEAVEN_WORDLIST=auto`` finds it immediately after install."""
    return Path.home() / ".seclists"


def detect() -> Optional[str]:
    """The first readable SecLists directory-list on this host, or ``None``.

    Probes ``SECLISTS_ROOTS`` x ``SECLISTS_RELNAMES``, the exact set the fuzzer's
    ``auto`` mode uses, so detection here and selection there can never diverge.
    Never raises: an unreadable path is skipped."""
    for root in SECLISTS_ROOTS:
        for rel in SECLISTS_RELNAMES:
            cand = Path(root) / rel
            try:
                if cand.is_file():
                    return str(cand)
            except OSError:
                continue
    return None


def is_present() -> bool:
    """True when a usable SecLists directory-list is already on disk."""
    return detect() is not None


def status() -> tuple[bool, str]:
    """``(present, human-readable detail)`` for doctor / health / installer."""
    found = detect()
    if found:
        return True, f"SecLists present: {found}"
    return False, (f"not installed: run `{_INSTALL_HINT}` "
                   "(or point HEAVEN_WORDLIST at a wordlist file)")


def capability() -> dict:
    """SecLists shaped like a runtime-capability entry (name / present / purpose /
    hint / detail) so ``heaven doctor`` and the web health panel render it right
    next to the Playwright browser bundle."""
    present, detail = status()
    return {
        "name": "seclists",
        "present": present,
        "purpose": _PURPOSE,
        "hint": "" if present else _INSTALL_HINT,
        "detail": detail,
    }


def _provision_timeout() -> int:
    """Hard cap (seconds) on the clone so it can never hang a caller. Shares the
    ``HEAVEN_TOOL_INSTALL_TIMEOUT`` knob with the external-tool installer and the
    browser provisioner, so every long download in HEAVEN honours one budget."""
    raw = os.environ.get("HEAVEN_TOOL_INSTALL_TIMEOUT", "900")
    try:
        val = int(raw)
    except ValueError:
        return 900
    return val if val > 0 else 900


# Sentinel return codes from :func:`_run` that are not real process exit codes.
_RC_LAUNCH_FAILED = -1
_RC_TIMED_OUT = -2


def _run(cmd: list[str], timeout: int, on_output: Optional[object]) -> int:
    """Run one git command with a hard timeout and a process-group kill.

    A stuck clone is killed rather than blocking the stdout read loop. Returns
    the child's exit code, ``_RC_LAUNCH_FAILED`` if it could not start, or
    ``_RC_TIMED_OUT`` if the watchdog fired. Never raises."""
    timed_out = threading.Event()
    popen_kwargs: dict[str, Any] = {}
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    elif os.name == "nt":
        popen_kwargs["creationflags"] = getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    try:
        proc = subprocess.Popen(  # nosec B603 # fixed argv, no shell
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,   # a child must never block reading stdin
            text=True,
            **popen_kwargs,
        )
    except Exception as e:  # noqa: BLE001
        logger.debug("git launch failed (%s): %s", cmd[:2], e, exc_info=True)
        return _RC_LAUNCH_FAILED

    def _kill() -> None:
        timed_out.set()
        try:
            if os.name == "posix":
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            else:
                proc.kill()
        except Exception:  # noqa: BLE001 - process may already be gone
            try:
                proc.kill()
            except Exception:  # noqa: BLE001
                logger.debug("suppressed non-fatal exception", exc_info=True)

    watchdog = threading.Timer(timeout, _kill)
    watchdog.start()
    try:
        if proc.stdout is not None:
            for line in proc.stdout:
                if callable(on_output):
                    on_output(line.rstrip("\n"))
        rc = proc.wait()
    finally:
        watchdog.cancel()
    if timed_out.is_set():
        return _RC_TIMED_OUT
    return rc


def _rmtree(path: Path) -> None:
    """Best-effort removal of a partial clone, never raises."""
    try:
        if path.exists():
            shutil.rmtree(path, ignore_errors=True)
    except Exception:  # noqa: BLE001
        logger.debug("cleanup of %s failed", path, exc_info=True)


def _timed_out_msg(timeout: int) -> str:
    return (f"clone timed out after {timeout}s "
            "(raise HEAVEN_TOOL_INSTALL_TIMEOUT for a slow link)")


def ensure(on_output: Optional[object] = None) -> tuple[bool, str]:
    """Provision SecLists so ``HEAVEN_WORDLIST=auto`` has a big list to sweep.

    Contract (mirrors :func:`heaven.utils.runtime_capabilities.ensure_chromium`):

      * **Idempotent**: returns immediately if any SecLists is already present
        (a Kali apt copy, a system clone, or ``~/.seclists``), downloading nothing.
      * **Lean**: a sparse, blob-filtered clone of just ``Discovery/Web-Content``
        keeps the download small; it falls back to a plain shallow clone when git
        is too old for a partial/sparse clone.
      * **Bounded**: the clone runs under ``HEAVEN_TOOL_INSTALL_TIMEOUT`` (default
        900 s); a stuck download is killed, never left hanging.
      * **Non-fabricating**: success is re-verified by a fresh :func:`detect`,
        never by trusting git's exit code alone.
      * **Never raises**: any failure degrades to ``(False, reason)`` so a scan or
        CLI keeps running on the shipped curated list.

    ``on_output`` (optional callable) receives each git line for live display.
    """
    present, detail = status()
    if present:
        return True, detail

    git = shutil.which("git")
    if not git:
        return False, ("git not found on PATH: install git, then "
                       f"`{_INSTALL_HINT}`")

    dest = default_install_dir()
    # Never clobber a directory we did not just create: if ~/.seclists already
    # exists but detect() found nothing, it is a broken/partial clone the operator
    # should resolve. Silently deleting what might be user data would be wrong.
    try:
        if dest.exists() and any(dest.iterdir()):
            return False, (f"{dest} exists but has no Web-Content wordlist; "
                           f"remove it and re-run `{_INSTALL_HINT}`")
    except OSError as e:
        return False, f"cannot inspect {dest}: {e}"

    timeout = _provision_timeout()
    url = repo_url()

    # Attempt 1, lean: a partial + sparse clone of just the Web-Content subtree.
    lean_clone = [git, "clone", "--depth", "1", "--filter=blob:none",
                  "--sparse", url, str(dest)]
    rc = _run(lean_clone, timeout, on_output)
    if rc == 0 and (dest / ".git").is_dir():
        _run([git, "-C", str(dest), "sparse-checkout", "set", WEB_CONTENT_DIR],
             timeout, on_output)
        found = detect()
        if found:
            return True, f"SecLists installed (sparse) at {dest}: {found}"
    # The lean attempt did not yield a usable tree; clear any partial dir first
    # (git clone refuses a non-empty destination) and try a full shallow clone.
    _rmtree(dest)
    if rc == _RC_TIMED_OUT:
        return False, _timed_out_msg(timeout)

    # Attempt 2, full shallow clone (older git, or a server without partial-clone).
    rc2 = _run([git, "clone", "--depth", "1", url, str(dest)], timeout, on_output)
    if rc2 == _RC_TIMED_OUT:
        _rmtree(dest)
        return False, _timed_out_msg(timeout)
    found = detect()
    if found:
        return True, f"SecLists installed at {dest}: {found}"
    _rmtree(dest)
    reason = ("git clone failed" if rc2 != 0
              else "clone completed but no Web-Content wordlist found")
    return False, f"{reason}: install manually with `git clone {url} {dest}`"
