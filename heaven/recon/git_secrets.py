"""
HEAVEN: Git Repository Secret Scanner
Scans repos for hardcoded secrets using regex patterns and Shannon entropy analysis.
"""

from __future__ import annotations

import asyncio
import math
import os
import re
import subprocess  # nosec B404 # runs vetted CLI tools, no shell
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from heaven.utils.logger import get_logger

logger = get_logger("recon.secrets")

# Secret detection patterns with high-confidence regexes
SECRET_PATTERNS: list[tuple[str, str, str]] = [
    # (name, pattern, secret_type)
    ("AWS Access Key", r"AKIA[0-9A-Z]{16}", "aws_key"),
    ("AWS Secret Key", r"""(?:aws_secret|secret_key|AWS_SECRET)['":\s=]+['"]*([A-Za-z0-9/+=]{40})['"]*""", "aws_key"),
    ("GitHub Token", r"gh[ps]_[0-9a-zA-Z]{36}", "github_token"),
    ("GitHub OAuth", r"gho_[0-9a-zA-Z]{36}", "github_token"),
    ("Google API Key", r"AIza[0-9A-Za-z\-_]{35}", "google_api"),
    ("Stripe Secret", r"sk_live_[0-9a-zA-Z]{24,}", "stripe_key"),
    ("Stripe Publishable", r"pk_live_[0-9a-zA-Z]{24,}", "stripe_key"),
    ("Slack Token", r"xox[baprs]-[0-9a-zA-Z\-]{10,}", "slack_token"),
    ("Slack Webhook", r"hooks\.slack\.com/services/T[0-9A-Z]{8}/B[0-9A-Z]{8}/[a-zA-Z0-9]{24}", "slack_token"),
    ("Private Key", r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----", "private_key"),
    ("JWT Secret", r"""(?:jwt[_-]?secret|JWT_SECRET)['":\s=]+['"]([^'"]{8,})['"]\s""", "jwt_secret"),
    # A connection string is a leaked secret only when it embeds a credential
    # (user:password@host). A credential-less URL, postgres://localhost:5432/db,
    # mongodb://mongo:27017/orders, is a plain host reference that litters
    # docker-compose / config files; requiring the `:pass@` component keeps real
    # embedded-credential URLs while dropping that furniture.
    ("Database URL", r"(?:mysql|postgres|postgresql|mongodb)://[^\s'\":/@]*:[^\s'\"@/]+@[^\s'\"]{3,}", "database_url"),
    ("Password Assignment", r"""(?:password|passwd|pwd)['":\s=]+['"]([^'"]{8,})['"]""", "password"),
    ("Twilio Key", r"SK[0-9a-fA-F]{32}", "generic_secret"),
    ("SendGrid Key", r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}", "generic_secret"),
    # Heroku API keys are UUIDs, but a bare UUID is a public identifier
    # (request/trace/resource IDs), matching it standalone flags every UUID in a
    # codebase. Require a heroku/api-key context on the line so real keys still
    # hit while ordinary UUIDs do not.
    ("Heroku API", r"(?:heroku|api[_-]?key)[^\n]{0,40}[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", "generic_secret"),
]

IGNORE_EXTENSIONS = {".jpg", ".png", ".gif", ".ico", ".svg", ".woff", ".ttf", ".eot", ".mp4", ".zip", ".tar", ".gz", ".pdf", ".exe", ".dll", ".so", ".pyc", ".class"}
IGNORE_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "vendor", "dist", "build"}


def shannon_entropy(data: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not data:
        return 0.0
    freq: dict[str, int] = {}
    for c in data:
        freq[c] = freq.get(c, 0) + 1
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def _is_template_placeholder(value: str) -> bool:
    """True when a captured credential value is template scaffolding rather than
    a live secret: ${VAR}, {{ token }}, <your-pass>, %(name)s. The whole-match
    word filter in scan_file already screens example/test/dummy/sample; this
    covers the interpolation delimiters that list misses, mirroring
    client_audit._is_placeholder_value so both secret surfaces agree. A bare '$'
    or '<' is NOT a signal (real values carry them, e.g. leetspeak P@$$w0rd)."""
    v = value.strip()
    low = v.lower()
    if "${" in v or "{{" in v or "}}" in v:
        return True
    if "<" in v and ">" in v:
        return True
    if "%(" in low or "%s" in low or "%d" in low:
        return True
    return low.startswith("your")


@dataclass
class SecretFinding:
    file_path: str
    line_number: int
    secret_type: str
    pattern_name: str
    snippet: str
    entropy: float
    commit_hash: str = ""
    commit_date: str = ""
    author: str = ""


def scan_file(file_path: Path, base_dir: Optional[Path] = None) -> list[SecretFinding]:
    """Scan a single file for secrets."""
    findings: list[SecretFinding] = []
    if file_path.suffix in IGNORE_EXTENSIONS:
        return findings
    try:
        content = file_path.read_text(errors="replace")
    except Exception:
        return findings

    rel_path = str(file_path.relative_to(base_dir)) if base_dir else str(file_path)

    for line_num, line in enumerate(content.splitlines(), 1):
        line_stripped = line.strip()
        if not line_stripped or line_stripped.startswith("#") or line_stripped.startswith("//"):
            continue

        for name, pattern, sec_type in SECRET_PATTERNS:
            matches = re.finditer(pattern, line, re.IGNORECASE)
            for match in matches:
                secret_text = match.group(0)
                entropy = shannon_entropy(secret_text)

                # Skip low-entropy matches for generic patterns
                if sec_type == "generic_secret" and entropy < 3.0:
                    continue
                # Skip common false positives
                if any(fp in secret_text.lower() for fp in ["example", "placeholder", "xxx", "test", "dummy", "sample"]):
                    continue
                # Value-bearing patterns (password / jwt_secret / aws_secret
                # capture the credential in group 1): skip template placeholders
                # like ${DB_PASSWORD} or <your-pass> that carry no live secret.
                if match.groups() and _is_template_placeholder(match.group(1)):
                    continue

                snippet = line_stripped[:200]
                findings.append(SecretFinding(
                    file_path=rel_path, line_number=line_num,
                    secret_type=sec_type, pattern_name=name,
                    snippet=snippet, entropy=round(entropy, 2),
                ))
    return findings


def scan_git_history(
    repo_path: Path,
    max_commits: int = 500,
    deadline: Optional[float] = None,
) -> tuple[list[SecretFinding], bool]:
    """Scan git history for secrets in past commits.

    `deadline` is an optional time.monotonic() cutoff. Once the clock passes it,
    the walk stops after the current file and returns truncated=True, so a very
    large history cannot push the whole scan past the orchestrator's per-task
    budget. The bound is preempt-only: it changes how many commits get read, never
    which lines qualify as a secret, so it introduces no false positive. Returns
    (findings, truncated)."""
    findings: list[SecretFinding] = []
    truncated = False
    try:
        result = subprocess.run(  # nosec B603 B607 # fixed argv on PATH, no shell
            ["git", "log", f"--max-count={max_commits}", "--diff-filter=A", "--name-only", "--pretty=format:%H|%aI|%an"],
            cwd=str(repo_path), capture_output=True, text=True, timeout=120,
        )
        if result.returncode != 0:
            return findings, truncated

        current_commit = ""
        current_date = ""
        current_author = ""

        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            if "|" in line and len(line.split("|")) == 3:
                parts = line.split("|")
                current_commit = parts[0]
                current_date = parts[1]
                current_author = parts[2]
            else:
                if deadline is not None and time.monotonic() >= deadline:
                    truncated = True
                    break
                file_path = repo_path / line
                if file_path.exists() and file_path.is_file():
                    file_findings = scan_file(file_path, repo_path)
                    for f in file_findings:
                        f.commit_hash = current_commit
                        f.commit_date = current_date
                        f.author = current_author
                    findings.extend(file_findings)

    except Exception as e:
        logger.debug(f"Git history scan error: {e}")

    return findings, truncated


async def scan_repository(
    repo_path: str,
    include_history: bool = True,
    time_budget: float = 240.0,
) -> tuple[list[SecretFinding], bool]:
    """Scan a local or remote repository for secrets.

    `time_budget` seconds bound the whole scan so a very large repository (a deep
    history, tens of thousands of working-tree files) returns inside the
    orchestrator's per-task budget instead of being killed mid-file. When the
    budget runs out the current-file walk and the history walk stop and the call
    returns truncated=True. The bound only limits how much is read, never what
    qualifies as a secret, so the findings already collected are real and a
    partial scan is honest rather than a false positive. A non-positive budget
    disables the bound. Returns (findings, truncated)."""
    import shutil as _shutil
    loop = asyncio.get_running_loop()
    path = Path(repo_path)
    temp_dir = None
    truncated = False
    deadline = time.monotonic() + time_budget if time_budget and time_budget > 0 else None

    is_remote = repo_path.startswith(("http://", "https://", "git@"))
    # 'git' is an external binary, without this guard a missing git raises an
    # uncaught FileNotFoundError on clone and aborts the whole scan pipeline.
    if (is_remote or include_history) and _shutil.which("git") is None:
        logger.warning("git binary not found on PATH: git-secrets scan skipped")
        return [], False

    try:
        # Clone remote repos
        if is_remote:
            temp_dir = tempfile.mkdtemp(prefix="heaven_repo_")
            path = Path(temp_dir)

            def _clone():
                return subprocess.run(  # nosec B603 B607 # fixed argv on PATH, no shell
                    ["git", "clone", "--depth=50", repo_path, str(path)],
                    capture_output=True, text=True, timeout=120,
                )

            result = await loop.run_in_executor(None, _clone)
            if result.returncode != 0:
                logger.error(f"Failed to clone {repo_path}: {result.stderr}")
                return [], False

        findings: list[SecretFinding] = []

        # Scan current files. The deadline is checked once per file (each file
        # scan is itself bounded), so the walk preempts gracefully on a huge tree.
        for root, dirs, files in os.walk(str(path)):
            dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
            for fname in files:
                if deadline is not None and time.monotonic() >= deadline:
                    truncated = True
                    break
                file_path = Path(root) / fname
                file_findings = await loop.run_in_executor(None, scan_file, file_path, path)
                findings.extend(file_findings)
            if truncated:
                break

        # Scan git history, only while budget remains.
        if include_history and (path / ".git").exists():
            if deadline is not None and time.monotonic() >= deadline:
                truncated = True
            else:
                history_findings, hist_truncated = await loop.run_in_executor(
                    None, scan_git_history, path, 500, deadline,
                )
                findings.extend(history_findings)
                truncated = truncated or hist_truncated

        return findings, truncated

    finally:
        # Cleanup temp clone even on exceptions
        if temp_dir:
            import shutil
            shutil.rmtree(temp_dir, ignore_errors=True)


_DEFAULT_GITSECRETS_BUDGET = 240.0


def _resolve_budget(explicit: Any) -> float:
    """Resolve the git-secrets time budget in seconds. An explicit value (the
    orchestrator kwarg) wins; otherwise the HEAVEN_GITSECRETS_BUDGET env var, else
    the 240s default. Clamped to [30, 290] so the whole task always returns under
    the orchestrator's 300s per-task budget and can never be set so low the scan
    does nothing useful."""
    val: Optional[float] = None
    if explicit is not None:
        try:
            val = float(explicit)
        except (TypeError, ValueError):
            val = None
    if val is None:
        raw = os.environ.get("HEAVEN_GITSECRETS_BUDGET", "").strip()
        if raw:
            try:
                val = float(raw)
            except ValueError:
                val = None
    if val is None:
        val = _DEFAULT_GITSECRETS_BUDGET
    return max(30.0, min(val, 290.0))


async def scan_repositories(repos: Optional[list[str]] = None, **kwargs) -> dict[str, Any]:
    """Main entry point (called by orchestrator)."""
    if not repos:
        logger.info("No repositories specified: skipping secret scan")
        return {"secrets": [], "total": 0, "partial": False}

    # One time budget for the whole task, shared across every repo, so the
    # DEVSECOPS git-secrets scan returns inside the orchestrator's per-task budget
    # (300s default) even against a very large repository.
    budget = _resolve_budget(kwargs.get("time_budget"))
    overall_deadline = time.monotonic() + budget

    all_findings: list[SecretFinding] = []
    truncated = False
    repos_scanned = 0
    for repo in repos:
        remaining = overall_deadline - time.monotonic()
        if remaining <= 0:
            truncated = True
            logger.info(f"  git-secrets budget reached; {len(repos) - repos_scanned} repo(s) not scanned")
            break
        findings, repo_truncated = await scan_repository(repo, time_budget=remaining)
        all_findings.extend(findings)
        repos_scanned += 1
        truncated = truncated or repo_truncated
        logger.info(f"  {repo}: {len(findings)} secrets found{' (partial, budget reached)' if repo_truncated else ''}")

    by_type: dict[str, int] = {}
    for f in all_findings:
        by_type[f.secret_type] = by_type.get(f.secret_type, 0) + 1

    logger.info(f"Secret scan: {len(all_findings)} total secrets in {repos_scanned}/{len(repos)} repos")

    result: dict[str, Any] = {
        "secrets": [
            {"file": f.file_path, "line": f.line_number, "type": f.secret_type,
             "pattern": f.pattern_name, "entropy": f.entropy,
             "snippet": f.snippet[:100], "commit": f.commit_hash[:8] if f.commit_hash else ""}
            for f in all_findings
        ],
        "total": len(all_findings),
        "by_type": by_type,
        "partial": truncated,
        "repos_scanned": repos_scanned,
        "repos_total": len(repos),
    }
    if truncated:
        # Honest coverage note: the scan stopped on time, not on completion, so the
        # report must say the picture is partial rather than read as a clean bill.
        result["coverage_note"] = (
            f"Secret scan stopped at its {int(budget)}s time budget; a very large "
            "repository was scanned only in part. The secrets listed are real, "
            "but history coverage is incomplete. Re-run DEVSECOPS mode against the "
            "specific repository, or raise HEAVEN_GITSECRETS_BUDGET, for a full scan."
        )
    return result
