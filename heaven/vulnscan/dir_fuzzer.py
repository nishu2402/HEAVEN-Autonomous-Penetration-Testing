"""
HEAVEN: Directory & File Fuzzer
Discovers hidden paths, admin panels, backup files, configuration files, and
API endpoints.  Uses ffuf when available; falls back to a high-speed pure-async
implementation that requires no external tools.

Key features
────────────
• Large curated high-signal wordlist (4 000+ real paths) shipped in
  heaven/vulnscan/wordlists/content_discovery.txt; the in-code high-value core
  is always unioned in first so a time-budget truncation keeps the best paths.
  Operators can point HEAVEN_WORDLIST at a bigger SecLists file, or set it to
  'auto' to autodetect a local SecLists install. Both backends (native + ffuf)
  sweep the same effective list.
• Technology-aware extensions: PHP, ASP, JSP, Ruby, Python, Node, ColdFusion
• Recursive scanning up to configurable depth
• Smart false-positive filtering: wildcard-response detection, size + hash
• Finds: admin panels, backup archives, .git repos, .env / config files,
  Swagger/OpenAPI docs, phpMyAdmin, Jenkins, log files, and more
• Stealth-level-aware concurrency and delays
"""

from __future__ import annotations

import asyncio
import os
import re
import time
import shutil
import tempfile
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

try:
    import aiohttp
except ImportError:
    aiohttp = None  # type: ignore[assignment]

from heaven.utils import seclists as _seclists
from heaven.utils.logger import get_logger
from heaven.vulnscan import proof_capture

logger = get_logger("vulnscan.dirfuzz")

# ─────────────────────────────────────────────────────────────────
# Wordlist
# ─────────────────────────────────────────────────────────────────

# High-value "core" path list (admin panels, backup archives, .git/.env, config
# and secret files from real-world breaches). This is NOT the full sweep: it is
# always unioned in FIRST by ``load_wordlist`` so the breach-signal names rank
# ahead of the big shipped list and survive a time-budget truncation. The large
# default list (4 000+ paths) ships in wordlists/content_discovery.txt.
WORDLIST: list[str] = [
    # ── Admin / Management panels ──────────────────────────────────
    "admin", "admin/", "admin/login", "administrator", "administrator/",
    "adminpanel", "admin-panel", "admin_panel", "admin.php", "admin.html",
    "admin.asp", "admin.aspx", "admin.jsp",
    "wp-admin", "wp-admin/", "wp-login.php",
    "phpmyadmin", "pma", "phpMyAdmin", "phpmyadmin/",
    "adminer", "adminer.php",
    "cpanel", "cPanel", "whm",
    "controlpanel", "control-panel", "control_panel",
    "manager", "manager/html", "manager/status",  # Tomcat
    "jenkins", "jenkins/", "hudson",
    "grafana", "kibana", "prometheus",
    "portainer", "rancher",
    "zabbix", "nagios", "cacti", "munin",
    "gitlab", "gogs", "gitea",
    "sonarqube", "nexus", "artifactory",
    "consul", "vault", "nomad",
    "minio", "minio/",
    "airflow", "jupyter", "notebook",
    "argo", "argocd", "tekton",
    "dashboard", "dashboard/", "panel", "panel/",
    "console", "console/", "webui", "webui/",
    "backend", "backend/", "backoffice",
    # ── Authentication ─────────────────────────────────────────────
    "login", "login.php", "login.asp", "login.aspx", "login.html",
    "signin", "sign-in", "sign_in", "logout", "logoff",
    "auth", "auth/", "oauth", "oauth2", "sso",
    "register", "signup", "sign-up",
    "forgot-password", "reset-password", "password-reset",
    "account", "accounts", "profile", "user", "users",
    # ── API ────────────────────────────────────────────────────────
    "api", "api/", "api/v1", "api/v2", "api/v3", "api/v4",
    "api/v1/", "api/v2/", "api/v3/",
    "v1", "v2", "v3", "v1/", "v2/", "v3/",
    "graphql", "graphiql", "graph",
    "rest", "rpc", "grpc",
    "swagger", "swagger.json", "swagger.yaml", "swagger-ui",
    "swagger-ui.html", "swagger-ui/index.html",
    "api-docs", "api/docs", "openapi.json", "openapi.yaml",
    "redoc", "redoc.html", "doc", "docs", "documentation",
    "postman", "api-explorer",
    # ── Configuration & Secrets ────────────────────────────────────
    ".env", ".env.local", ".env.dev", ".env.development",
    ".env.prod", ".env.production", ".env.staging",
    ".env.backup", ".env.bak", ".env.example", ".env.sample",
    "config", "config.php", "config.js", "config.json",
    "config.yaml", "config.yml", "config.xml", "config.ini",
    "configuration", "configuration.php", "configuration.yml",
    "settings", "settings.php", "settings.py", "settings.json",
    "local.json", "local.yml", "local.yaml",
    "application.properties", "application.yml",
    "appsettings.json", "web.config",
    "database.yml", "database.json", "db.json",
    "credentials.json", "credentials.xml",
    "secrets.json", "secrets.yaml", "secrets.yml",
    "private.key", "private.pem", "server.key",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    "aws.json", "aws-credentials", ".aws/credentials",
    "gcp.json", "service-account.json",
    ".htpasswd", ".htaccess",
    # ── Version Control ────────────────────────────────────────────
    ".git", ".git/HEAD", ".git/config", ".git/index",
    ".git/COMMIT_EDITMSG", ".git/packed-refs",
    ".gitignore", ".gitmodules", ".gitattributes",
    ".svn", ".svn/entries", ".svn/wc.db",
    ".hg", ".hg/store", ".hgignore",
    ".bzr", ".bzr/branch",
    # ── Backup Files ───────────────────────────────────────────────
    "backup", "backup/", "backups", "backups/",
    "backup.zip", "backup.tar", "backup.tar.gz", "backup.tgz",
    "backup.sql", "backup.sql.gz", "backup.db",
    "backup.bak", "backup.old",
    "db_backup", "database_backup", "site_backup",
    "www.zip", "www.tar.gz", "htdocs.zip",
    "dump.sql", "dump.sql.gz", "mysqldump.sql",
    # ── Source Code / Archives ─────────────────────────────────────
    "src.zip", "source.zip", "code.zip", "app.zip",
    "release.zip", "deploy.zip", "dist.zip",
    "app.tar.gz", "source.tar.gz",
    "app.war", "ROOT.war",  # Java
    # ── Log Files ──────────────────────────────────────────────────
    "logs", "logs/", "log", "log/",
    "access.log", "error.log", "debug.log", "app.log",
    "application.log", "server.log", "apache.log", "nginx.log",
    "audit.log", "security.log",
    "php_error.log", "php-error.log",
    "laravel.log", "storage/logs/laravel.log",
    # ── WordPress ──────────────────────────────────────────────────
    "wp-content", "wp-includes", "wp-json", "wp-cron.php",
    "wp-config.php", "wp-config.php.bak", "wp-config.php.old",
    "xmlrpc.php", "wp-trackback.php",
    "wp-content/uploads", "wp-content/plugins",
    # ── Common CMS / Frameworks ────────────────────────────────────
    "index.php", "index.html", "index.asp", "index.aspx",
    "home", "main", "default.asp", "default.aspx",
    "robots.txt", "sitemap.xml", "sitemap.xml.gz",
    "crossdomain.xml", "clientaccesspolicy.xml",
    "humans.txt", "security.txt", ".well-known/security.txt",
    ".well-known/", ".well-known/acme-challenge/",
    "health", "healthz", "health-check", "healthcheck",
    "ping", "alive", "ready", "readiness", "liveness",
    "status", "metrics", "actuator", "actuator/",  # Spring Boot
    "actuator/health", "actuator/env", "actuator/info",
    "actuator/metrics", "actuator/logfile", "actuator/dump",
    "actuator/trace", "actuator/mappings", "actuator/beans",
    # ── Development / Debug ────────────────────────────────────────
    "debug", "debug.php", "debug.asp", "test.php",
    "info.php", "phpinfo.php", "phpinfo",
    "server-status", "server-info",  # Apache
    "/nginx_status",  # nginx
    "debug/default/index", "debug/view",  # Yii framework
    "_profiler", "app_dev.php",  # Symfony
    "telescope", "telescope/",  # Laravel
    "debugbar", "clockwork",  # Laravel debug tools
    "trace", "strace",
    # ── Database / Storage ─────────────────────────────────────────
    "db", "database", "mysql", "pgsql", "sqlite",
    "redis", "memcached", "mongodb",
    "phpmyadmin/index.php", "pma/index.php",
    "db/index.php", "database/index.php",
    # ── DevOps / CI-CD ─────────────────────────────────────────────
    "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
    "Jenkinsfile", ".travis.yml", ".circleci/config.yml",
    ".github/workflows", "Makefile", "Gruntfile.js", "Gulpfile.js",
    "package.json", "package-lock.json", "yarn.lock",
    "composer.json", "composer.lock",
    "Gemfile", "Gemfile.lock",
    "requirements.txt", "Pipfile", "Pipfile.lock", "poetry.lock",
    "pom.xml", "build.gradle",
    # ── Upload / File Management ───────────────────────────────────
    "upload", "upload/", "uploads", "uploads/",
    "files", "files/", "media", "media/",
    "images", "images/", "img", "img/",
    "assets", "assets/", "static", "static/",
    "download", "download/", "downloads", "downloads/",
    "attachments", "temp", "tmp", "tmp/",
    # ── Monitoring / Observability ─────────────────────────────────
    "monitoring", "observability",
    "jaeger", "zipkin", "datadog",
    "elk", "logstash", "fluentd",
    "splunk", "splunkd",
    "newrelic", "dynatrace", "appdynamics",
    # ── Cloud / Container Metadata ─────────────────────────────────
    "metadata", "metadata/", "userdata", "userdata/",
    # ── Miscellaneous sensitive paths ──────────────────────────────
    "cgi-bin", "cgi-bin/", "cgi",
    "shell", "shell.php", "cmd.php", "exec.php", "eval.php",
    "c99.php", "r57.php", "webshell.php",
    "old", "old/", "bak", "bak/", "archive", "archive/",
    "include", "includes", "lib", "libs", "vendor",
    "node_modules", "node_modules/",
    ".DS_Store", "Thumbs.db", "desktop.ini",
    "server.xml", "web.xml", "struts.xml",  # Java app config
    "crossdomain.xml",
    "elmah.axd",  # ASP.NET error logging
    "trace.axd",  # ASP.NET trace
    "webresource.axd",
    "sitemap", "feed", "rss", "atom",
    "cron", "crons", "cron.php", "crontab",
    "error", "errors", "error.html", "404.html", "403.html",
    "500.html",
    "robots", "sitemap",
    "install", "install.php", "install/", "setup", "setup.php",
    "setup/", "installer", "wizard",
    "maintenance", "maintenance.php",
    "license", "license.txt", "LICENSE",
    "changelog", "CHANGELOG", "changelog.txt",
    "readme", "README", "readme.txt", "README.md", "readme.md",
    "todo", "TODO", "FIXME",
    # ── API tokens / keys endpoints ────────────────────────────────
    "token", "tokens", "access-token", "refresh-token",
    "api-key", "apikey", "api_key",
    "keys", "key", "oauth/token", "oauth/authorize",
    ".well-known/openid-configuration",
    ".well-known/jwks.json", "jwks.json",
    # ── Admin sub-paths (common follow-ups) ───────────────────────
    "admin/config", "admin/users", "admin/user",
    "admin/settings", "admin/dashboard", "admin/reports",
    "admin/logs", "admin/backup", "admin/database",
    "admin/plugins", "admin/themes", "admin/modules",
    "admin/api", "admin/api/v1", "admin/api/v2",
    "admin/console", "admin/shell",
]

# Technology-specific extensions to append
TECH_EXTENSIONS: dict[str, list[str]] = {
    "php": [".php", ".php.bak", ".php.old", ".php~", ".php.swp"],
    "asp": [".asp", ".aspx", ".asmx", ".ashx", ".ascx"],
    "jsp": [".jsp", ".jspx", ".do", ".action"],
    "python": [".py", ".pyc"],
    "ruby": [".rb", ".erb"],
    "cold_fusion": [".cfm", ".cfc"],
    "generic_backup": [".bak", ".old", ".orig", ".backup", ".copy", ".tmp", "~"],
}

# ─────────────────────────────────────────────────────────────────
# Wordlist loading (shipped big list + core union + operator override)
# ─────────────────────────────────────────────────────────────────

# The large curated default list, shipped inside the wheel (see package-data).
_SHIPPED_WORDLIST = Path(__file__).resolve().parent / "wordlists" / "content_discovery.txt"

# Safety ceiling so an operator-supplied 220k SecLists file cannot make a single
# host's sweep unbounded (the per-task time budget truncates too; this keeps the
# request count sane up front). Override with HEAVEN_WORDLIST_MAX.
_DEFAULT_WORDLIST_MAX = 20000

# SecLists roots/relnames probed ONLY when the operator sets HEAVEN_WORDLIST=auto.
# Never read unless explicitly opted in, so a default scan stays on the shipped
# curated list and is reproducible. The paths live in heaven.utils.seclists (the
# single source of truth shared with `heaven install-tools seclists`), so the
# autodetect below and the installer can never probe different locations. Imported
# under the module-local names the rest of this file (and its tests) already use.
_SECLISTS_ROOTS: tuple[str, ...] = _seclists.SECLISTS_ROOTS
_SECLISTS_RELNAMES: tuple[str, ...] = _seclists.SECLISTS_RELNAMES
# Standalone dirb / dirbuster wordlists that are not a full SecLists tree.
_WORDLIST_EXTRA_CANDIDATES: tuple[str, ...] = (
    "/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
    "/usr/share/wordlists/dirbuster/DirBuster-2007_directory-list-2.3-medium.txt",
    "/usr/share/wordlists/dirb/common.txt",
)


@lru_cache(maxsize=8)
def _read_wordlist_file(path: str) -> tuple[str, ...]:
    """Read a wordlist file → cleaned, de-duplicated entries (cached).

    Blank lines and ``#`` comments (SecLists files carry a comment header) are
    skipped and a leading ``/`` is stripped so each entry joins cleanly onto a
    base URL. Cached so a multi-target sweep reads each file once. Returns an
    empty tuple on any read error, never raises."""
    try:
        raw = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        logger.debug("wordlist read failed for %s", path, exc_info=True)
        return ()
    out: list[str] = []
    seen: set[str] = set()
    for line in raw:
        w = line.strip()
        if not w or w.startswith("#"):
            continue
        w = w.lstrip("/")
        if w and w not in seen:
            seen.add(w)
            out.append(w)
    return tuple(out)


def _external_wordlist_path() -> Optional[str]:
    """Resolve an operator-chosen wordlist from HEAVEN_WORDLIST, or None.

    The value may be an explicit file path, or the literal ``auto`` to probe the
    well-known SecLists install locations. An unreadable path or an ``auto`` with
    nothing installed returns None, so the caller falls back to the shipped
    curated list (never an error)."""
    val = (os.environ.get("HEAVEN_WORDLIST") or "").strip()
    if not val:
        return None
    if val.lower() == "auto":
        for root in _SECLISTS_ROOTS:
            for rel in _SECLISTS_RELNAMES:
                cand = str(Path(root) / rel)
                if Path(cand).is_file():
                    logger.info("DirFuzzer: using autodetected SecLists wordlist %s", cand)
                    return cand
        for cand in _WORDLIST_EXTRA_CANDIDATES:
            if Path(cand).is_file():
                logger.info("DirFuzzer: using autodetected wordlist %s", cand)
                return cand
        return None
    return val if Path(val).is_file() else None


def load_wordlist(path: Optional[str] = None, *,
                  max_entries: Optional[int] = None) -> list[str]:
    """Build the effective directory-fuzz wordlist.

    Precedence for the *base* list:
      1. the ``path`` argument (an explicit operator wordlist), else
      2. ``HEAVEN_WORDLIST`` (a file path, or ``auto`` → SecLists autodetect), else
      3. the shipped curated ``content_discovery.txt`` (4 000+ high-signal paths),
         else
      4. the in-code :data:`WORDLIST` core (only when the shipped file is missing,
         e.g. an incomplete source checkout).

    The high-value :data:`WORDLIST` core is ALWAYS unioned on top, FIRST, so the
    breach-signal names rank ahead of a dumb external list and a truncation keeps
    them. The result is de-duplicated (first/highest occurrence wins) and capped
    at ``max_entries`` (default ``HEAVEN_WORDLIST_MAX`` or
    :data:`_DEFAULT_WORDLIST_MAX`) so a huge SecLists file can't make one host's
    sweep unbounded. Paths are returned without a leading ``/`` for clean joining."""
    src = path or _external_wordlist_path()
    base: tuple[str, ...] = _read_wordlist_file(src) if src else ()
    if not base:
        base = _read_wordlist_file(str(_SHIPPED_WORDLIST))

    seen: set[str] = set()
    merged: list[str] = []
    for w in (*WORDLIST, *base):
        k = w.strip().lstrip("/")
        if not k or k in seen:
            continue
        seen.add(k)
        merged.append(k)
    if not merged:  # pathological: shipped file missing AND core somehow empty
        merged = [w.strip().lstrip("/") for w in WORDLIST if w.strip()]

    if max_entries is None:
        try:
            max_entries = int(os.environ.get("HEAVEN_WORDLIST_MAX",
                                             _DEFAULT_WORDLIST_MAX))
        except ValueError:
            max_entries = _DEFAULT_WORDLIST_MAX
    if max_entries and max_entries > 0:
        merged = merged[:max_entries]
    return merged


# The in-code core, normalised once (leading slash stripped) for recursion and
# the extension fan-out, so drilling into a discovered directory sweeps the
# bounded high-value core instead of the full big list times the breadth.
_CORE_NORMALISED: list[str] = [w.strip().lstrip("/") for w in WORDLIST if w.strip()]


# Status codes that indicate a real hit (not redirects to login, which often 302).
# A 200/201/204 is served, a 401/403 is "exists but protected", a 405 is "exists,
# wrong method", and a 3xx is a redirect worth triaging. A 500 is deliberately
# EXCLUDED: an Internal Server Error is a server fault, not a discovered sensitive
# resource, many SPAs / API gateways return a templated 500 ("Unexpected path:
# /api/v2") for every unmatched route, which is a 404-equivalent that used to
# flood the report with bogus "Sensitive path discovered (500)" findings. Genuine
# error/stack-trace disclosure is caught by the dedicated error-disclosure checks,
# not by treating every 500 as a discovered file.
HIT_CODES = {200, 201, 204, 301, 302, 307, 308, 401, 403, 405}
# Codes that definitely mean not found
MISS_CODES = {404, 410}

# ── Blanket-deny (soft-401/403) collapse thresholds ───────────────────────────
# A normal server returns 401/403 only for the few paths that genuinely exist but
# are protected. A server, WAF or CDN in block mode returns the SAME
# access-controlled response for EVERY path it is asked for, including the guessed
# wordlist names that do not exist, so each probe masquerades as a protected
# resource and floods the report with "sensitive file" findings for links that
# cannot be opened. The tell is scale plus uniformity: many access-controlled hits
# on one host whose responses collapse to a tiny set of sizes. _DENY_MIN keeps a
# handful of genuinely protected paths out of the collapse; the size bucket
# tolerates a deny page that varies by a few bytes (e.g. a per-request nonce).
_DENY_MIN = 10
_DENY_DISTINCT_MAX = 3
_DENY_SIZE_BUCKET = 128
# A shorter run of access-controlled hits that are byte-for-byte IDENTICAL in size
# is itself proof of a blanket policy: a server returning the SAME fixed-length
# 401/403 for several DIFFERENT guessed sensitive names carries no per-resource
# signal, even below _DENY_MIN. This catches a control-panel port (e.g. cPanel
# :2078) that yields only a handful of wordlist hits yet denies every path with an
# identical 36-byte 401, which the ffuf backend, lacking the native per-base
# wildcard probe, would otherwise leak as "sensitive file" findings.
_DENY_UNIFORM_MIN = 3

# ── Soft-200 catch-all collapse threshold ─────────────────────────────────────
# The 200 analogue of the blanket-deny tells above. A Single-Page-App or parked
# domain answers EVERY unmatched route with one fixed-length 200 (its index.html
# / landing page) so client-side routing works; a wordlist sweep then "discovers"
# the whole wordlist. When this many DISTINCT guessed paths on one host return a
# byte-identical 200 fingerprint (same size + word count, or the same captured
# body), the run carries no per-path signal: it is a catch-all, not a pile of
# findings. Kept conservative — real distinct sensitive files do not collide on
# one exact byte length in runs this long, so the drop cannot plausibly bury a
# true hit. (Live: www.certifiedhacker.com, a Vite SPA, served the SAME 8499-byte
# index.html with 200 for 3360 guessed paths, every one a bogus "sensitive path
# discovered"; the native wildcard model had not been built — a cold-start probe
# burst that timed out leaves it None — and the old body-keyed collapse saw only
# the 7 of 3360 hits whose proof body was captured, so the run leaked.)
_SOFT200_CATCHALL_MIN = 10

# A response whose <title> names a hosting control panel is that panel's OWN
# login/landing page, served for a probed path on a shared-hosting port, not a
# discovered sensitive resource. On a cPanel host the fuzzer otherwise reports the
# panel UI (e.g. /img → "cPanel Login", /whm → "cPanel Redirect") as a sensitive
# file. Matched on the <title> (always within the captured response head).
_PANEL_TITLE_RE = re.compile(
    r"<title[^>]*>[^<]*\b(?:cpanel|whm|webmail|plesk|directadmin|virtualmin|cyberpanel)\b",
    re.IGNORECASE)

WILDCARD_SAMPLE = "h3av3n_wildcard_probe_9z8x7"
# A second, deliberately LONGER non-existent path. Probing two random paths of
# different lengths reveals soft-404 pages that reflect the requested path
# ("The page /<path> was not found"), whose size scales with path length, a
# single fixed-length probe misses those and lets the catch-all leak as "hits".
WILDCARD_SAMPLE_LONG = ("h3av3n_wildcard_probe_9z8x7_"
                        "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8_notexist")


def _norm_target(base_url: str, location: str) -> tuple[str, str]:
    """Resolve ``location`` against ``base_url`` → ``(host, path)`` normalised:
    lowercase host, path with any trailing slash stripped (``/`` kept for root),
    query/fragment dropped. ``("", "")`` when there's nothing to resolve. Lets the
    soft-404 filter compare *where* a redirect lands regardless of scheme, an
    absolute-vs-relative Location, or a cosmetic trailing slash."""
    if not location:
        return ("", "")
    try:
        p = urlparse(urljoin(base_url, location))
    except ValueError:
        return ("", "")
    host = (p.hostname or "").lower()
    path = (p.path or "/").rstrip("/") or "/"
    return (host, path)


def _is_root(host_path: tuple[str, str]) -> bool:
    """True when a normalised ``(host, path)`` is a site root / homepage."""
    return host_path[1] in ("", "/")


def _session_destroying(url: str) -> bool:
    """True if fetching ``url`` would likely end the current auth session (logout
    / signout / session-kill). Reuses the crawler's single source of truth; lazy
    import keeps dir_fuzzer free of a static import cycle. Fails safe to False."""
    try:
        from heaven.recon.web_crawler import _is_session_destroying
        return _is_session_destroying(url)
    except Exception:
        return False


# ─────────────────────────────────────────────────────────────────
# Scanner
# ─────────────────────────────────────────────────────────────────

class DirectoryFuzzer:
    """
    High-speed async directory and file fuzzer.

    Probes for every path in WORDLIST plus technology-aware extensions.
    Filters wildcard responses automatically.  When ffuf is available it
    delegates to ffuf for even higher performance; otherwise runs natively.
    """

    def __init__(
        self,
        concurrency: int = 30,
        request_delay: float = 0.0,
        user_agent: str = "HEAVEN-DirFuzz/1.0",
        follow_redirects: bool = False,
        recursive: bool = True,
        max_depth: int = 2,
        extensions: Optional[list[str]] = None,
        time_budget: Optional[float] = None,
        wordlist_path: Optional[str] = None,
    ) -> None:
        self._concurrency = concurrency
        self._delay = request_delay
        self._ua = user_agent
        self._follow = follow_redirects
        self._recursive = recursive
        self._max_depth = max_depth
        self._extra_exts = extensions or []
        self._sem = asyncio.Semaphore(concurrency)
        self._findings: list[dict] = []
        self._seen_paths: set[str] = set()
        # Explicit operator wordlist (CLI/caller). None → HEAVEN_WORDLIST env →
        # shipped curated list. Resolved once per run in _effective_wordlist.
        self._wordlist_path = wordlist_path
        self._wordlist: Optional[list[str]] = None
        # Soft wall-clock deadline. The per-path fan-out below scales with the
        # wordlist (hundreds-thousands of probes per target), so on a slow host
        # it can outrun the orchestrator's hard task timeout and lose EVERY path
        # it found. With a budget, each _scan_target keeps the probes completed
        # before the deadline and stops launching more, and the ffuf per-target
        # loop breaks out, so the task returns partial results instead of zero.
        self._time_budget = time_budget
        self._deadline: Optional[float] = None
        self._truncated = False
        # Set True when the fuzz session carries an auth cookie jar. While
        # authenticated, the fuzzer must never GET a session-destroying path
        # (/logout, /signout, …): the app tears the shared session down
        # server-side, and every OTHER scanner reusing it then probes
        # UNAUTHENTICATED and finds nothing (this silently collapsed DVWA
        # authenticated recall, SQLi/XSS/cmdi → 0, because "logout" is in the
        # wordlist). The crawler already guards this; the fuzzer now does too.
        self._authed = False

    # ── Wordlist ──────────────────────────────────────────────────

    def _effective_wordlist(self) -> list[str]:
        """The full path list to sweep at the entry depth, resolved + cached once."""
        if self._wordlist is None:
            wl = list(load_wordlist(self._wordlist_path))
            # While authenticated, strip logout / session-kill paths from the
            # wordlist BEFORE either backend uses it. Both ffuf (an external
            # binary) and the native engine read this one list; an unfiltered
            # "logout.php" entry made ffuf GET /logout.php, which tears down the
            # shared auth session server-side and silently collapsed
            # authenticated recall for every other scanner (DVWA SQLi/XSS/cmdi
            # → 0). The native per-URL guard cannot reach ffuf, so the filter
            # lives here, at the one source both backends share.
            if self._authed:
                wl = [p for p in wl
                      if not _session_destroying("http://h/" + p.lstrip("/"))]
            self._wordlist = wl
        return self._wordlist

    # ── Wildcard detection ────────────────────────────────────────

    async def _detect_wildcard(self, session, base_url: str) -> Optional[dict]:
        """Detect a soft-404 / catch-all responder, including redirect-based ones.

        Probes several non-existent paths (two no-slash of different lengths, one
        with a trailing slash). For each it records both the *immediate* response
        (no redirects, how :meth:`_probe` requests) and, for a 3xx, where it
        *finally* lands after following redirects. From that it builds a catch-all
        model :meth:`_probe` uses to drop noise:

        * ``status`` / ``lo`` / ``hi``, an immediate body-size band (only when the
          random paths share one status; ``None`` otherwise);
        * ``finals``, the set of URLs a nonexistent path ultimately resolves to
          (e.g. ``{(host, "/")}`` for a "unknown path → homepage" catch-all);
        * ``final_lo`` / ``final_hi``, the *followed* body-size band (the homepage
          size), so a path that redirects to, or directly serves, the homepage is
          recognised whatever status it used.

        Returns ``None`` when the server 404s honestly (nothing to filter). Earlier
        this calibrated *with* redirects while ``_probe`` requested *without* them,
        so a server that 301/302-redirects every unknown path to its homepage was
        never recognised and leaked every probed path as a "hit".
        """
        async def _one(sample: str) -> Optional[tuple]:
            url = urljoin(base_url.rstrip("/") + "/", sample)
            try:
                async with session.get(
                    url, headers={"User-Agent": self._ua},
                    timeout=aiohttp.ClientTimeout(total=8),
                    allow_redirects=False, ssl=False,
                ) as resp:
                    istatus = resp.status
                    isize = len(await resp.text(errors="replace"))
                    iloc = ((resp.headers.get("Location") or "").strip()
                            if 300 <= istatus < 400 else "")
            except Exception:
                return None
            final, fsize = ("", ""), isize
            if 300 <= istatus < 400:
                try:
                    async with session.get(
                        url, headers={"User-Agent": self._ua},
                        timeout=aiohttp.ClientTimeout(total=8),
                        allow_redirects=True, ssl=False,
                    ) as fr:
                        fsize = len(await fr.text(errors="replace"))
                        final = ((fr.url.host or "").lower(),
                                 (fr.url.path or "/").rstrip("/") or "/")
                except Exception:
                    logger.debug("wildcard follow failed for %s", url, exc_info=True)
            return (istatus, isize, iloc, final, fsize)

        samples = [WILDCARD_SAMPLE, WILDCARD_SAMPLE_LONG, WILDCARD_SAMPLE + "/"]
        probes = [p for p in await asyncio.gather(*[_one(s) for s in samples]) if p]
        if len(probes) < 2:
            return None
        # An honest 404 for a random path means there is no catch-all to filter.
        if any(p[0] in MISS_CODES for p in probes):
            return None

        imm_sizes = [p[1] for p in probes]
        final_sizes = [p[4] for p in probes]
        locations = {_norm_target(base_url, p[2]) for p in probes if p[2]}
        finals = {p[3] for p in probes if p[3][0]}
        statuses = {p[0] for p in probes}
        span = max(imm_sizes) - min(imm_sizes)
        fspan = max(final_sizes) - min(final_sizes)
        return {
            # Immediate-size band only when the random paths share one status.
            "status": next(iter(statuses)) if len(statuses) == 1 else None,
            "lo": min(imm_sizes) - span - 64,
            "hi": max(imm_sizes) + span + 64,
            "locations": locations,
            "finals": finals,
            "final_lo": min(final_sizes) - fspan - 64,
            "final_hi": max(final_sizes) + fspan + 64,
        }

    async def _follow_final(self, session, url: str) -> Optional[tuple[str, str, int]]:
        """Follow ``url``'s redirects → ``(final_host, final_path, size)`` or None."""
        try:
            async with session.get(
                url, headers={"User-Agent": self._ua},
                timeout=aiohttp.ClientTimeout(total=8),
                allow_redirects=True, ssl=False,
            ) as fr:
                size = len(await fr.text(errors="replace"))
                return ((fr.url.host or "").lower(),
                        (fr.url.path or "/").rstrip("/") or "/", size)
        except Exception:
            return None

    # ── Single path probe ─────────────────────────────────────────

    async def _probe(self, session, url: str, wildcard: Optional[dict]) -> Optional[dict]:
        """Probe a single URL; return finding dict or None."""
        async with self._sem:
            if self._delay:
                await asyncio.sleep(self._delay)
            location = ""
            try:
                async with session.get(
                    url,
                    headers={"User-Agent": self._ua},
                    timeout=aiohttp.ClientTimeout(total=8),
                    allow_redirects=self._follow,
                    ssl=False,
                ) as resp:
                    status = resp.status
                    # Where a 3xx points, useful triage (an open redirect, or a
                    # login/redirect that reveals a real resource exists).
                    if 300 <= status < 400:
                        location = (resp.headers.get("Location") or "").strip()
                    body = await resp.text(errors="replace")
                    size = len(body)
                    proof_capture.record(url, status, body)
            except Exception:
                return None

        if status in MISS_CODES:
            return None
        if status not in HIT_CODES:
            return None

        # ── Soft-404 / catch-all filter ──────────────────────────────────────
        # A catch-all responder answers *every* path, a probed path is only a
        # real discovery when it behaves differently from a known-nonexistent one.
        req = _norm_target(url, url)
        if 300 <= status < 400:
            loc = _norm_target(url, location)
            # A redirect to the site root / homepage never *exposes* the probed
            # resource, it's the universal "unknown path → home" catch-all.
            if _is_root(loc):
                return None
            if wildcard:
                # Redirects to the same place a nonexistent path goes → catch-all.
                if loc in wildcard["finals"] or loc in wildcard["locations"]:
                    return None
                # A pure trailing-slash normalisation to the same path: follow it
                # once and drop the hit if it, too, lands on the catch-all target.
                if loc[0] == req[0] and loc[1] == req[1]:
                    final = await self._follow_final(session, url)
                    if final and (
                        (final[0], final[1]) in wildcard["finals"]
                        or _is_root((final[0], final[1]))
                        or wildcard["final_lo"] <= final[2] <= wildcard["final_hi"]
                    ):
                        return None
        elif wildcard:
            # A server that returned this SAME access-controlled status for the
            # known-nonexistent random probes denies every path: an identical
            # 401/403 here is the blanket policy, not a discovered protected
            # resource. Size is ignored on purpose, because a deny edge serves
            # varying stub/challenge pages and that variance must not resurrect a
            # non-finding (a blanket-403 CDN leaked dozens of "sensitive file"
            # hits this way, none of them openable).
            if _blanket_denies(wildcard, status):
                return None
            # Same status + size inside the observed catch-all band → noise.
            if wildcard["status"] == status and wildcard["lo"] <= size <= wildcard["hi"]:
                return None
            # Or the catch-all's homepage served directly (any status) at its size.
            if status == 200 and wildcard["final_lo"] <= size <= wildcard["final_hi"]:
                return None

        # Severity is status-aware (see _severity_for): the path-name ratings only
        # apply when the resource is actually served, a 401/403 or a surviving
        # 3xx is honest discovery, never an "Exposed .env (critical)".
        path = urlparse(url).path.lower()
        # The expected front door and standard public files are not findings.
        if _is_benign_public_path(path):
            return None
        served = _served(status)
        severity = _severity_for(path, status)
        title = _path_title(path, status, served=served)

        return {
            "target": url,
            "vuln_type": "directory_listing" if path.endswith("/") else "sensitive_file",
            "title": title,
            "severity": severity,
            "confidence": _confidence_for(status),
            "evidence": {
                "status_code": status,
                "response_size": size,
                "path": path,
                **({"location": location} if location else {}),
                "snippet": body[:300].strip() if severity in ("critical", "high") else "",
            },
            "remediation": _remediation(path, status),
            "cwe": "CWE-548",
        }

    # ── Per-target scan ───────────────────────────────────────────

    async def _scan_target(
        self, session, base_url: str, depth: int = 0
    ) -> list[dict]:
        """Scan one base URL at the given recursion depth."""
        base = base_url.rstrip("/")
        wildcard = await self._detect_wildcard(session, base)

        # Full big list at the entry depth; a bounded high-value core when
        # drilling into a discovered directory, so recursion can't multiply the
        # big list by the discovered-directory breadth.
        paths = list(self._effective_wordlist()) if depth == 0 else list(_CORE_NORMALISED)
        # Append technology-aware extensions to the top of the core (bounded),
        # using a set for O(1) de-dup against the already-large path list.
        if self._extra_exts:
            have = set(paths)
            for word in _CORE_NORMALISED[:200]:
                stem = word.rstrip("/")
                for ext in self._extra_exts:
                    candidate = stem + ext
                    if candidate not in have:
                        have.add(candidate)
                        paths.append(candidate)

        candidate_urls = [f"{base}/{p.lstrip('/')}" for p in paths]
        # While authenticated, drop logout/session-kill candidates BEFORE fetching
        # them, one GET to /logout with the shared session ends it for the whole
        # scan (see __init__).
        if self._authed:
            candidate_urls = [u for u in candidate_urls if not _session_destroying(u)]
        tasks = [
            self._probe(session, url, wildcard)
            for url in candidate_urls
            if url not in self._seen_paths
        ]
        self._seen_paths.update(candidate_urls)

        # Budget-aware per-path fan-out: this is the sweep that scales with the
        # wordlist, so on a slow host it is what outruns the task timeout. Keep
        # the probes that finished before the deadline; stop awaiting the rest.
        remaining: Optional[float] = None
        if self._deadline is not None:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                self._truncated = True
                # Close the coroutines we built but will not await, so no
                # "coroutine was never awaited" warning escapes.
                for _c in tasks:
                    _c.close()
                return []
        from heaven.utils.fanout import gather_budgeted
        results, _trunc = await gather_budgeted(tasks, time_budget=remaining)
        if _trunc:
            self._truncated = True
        findings: list[dict] = []
        dirs_found: list[str] = []

        for r in results:
            if isinstance(r, dict):
                findings.append(r)
                if r["evidence"]["path"].endswith("/"):
                    dirs_found.append(r["target"])

        # Recursive: drill into discovered directories
        if self._recursive and depth < self._max_depth and dirs_found:
            sub_tasks = [
                self._scan_target(session, d, depth + 1)
                for d in dirs_found[:5]  # cap recursion breadth
            ]
            sub_results = await asyncio.gather(*sub_tasks, return_exceptions=True)
            for sr in sub_results:
                if isinstance(sr, list):
                    findings.extend(sr)

        return findings

    # ── ffuf integration ──────────────────────────────────────────

    async def _run_ffuf(self, base_url: str, timeout: int = 300) -> Optional[list[dict]]:
        """Delegate to the ffuf binary if available.

        Returns the parsed findings on success (an empty list is a *valid* "ffuf
        ran and found nothing"), or ``None`` when ffuf could not be run to
        completion, a missing binary, an unsupported flag, a non-zero exit, or a
        missing/'unparseable output file. A ``None`` tells :meth:`fuzz` to fall
        back to the native async engine so a broken/mismatched ffuf never silently
        zeroes out directory discovery.
        """
        if not shutil.which("ffuf"):
            return None

        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as wf:
            # Feed ffuf the SAME effective list the native engine sweeps (shipped
            # big list + core union, or the operator's HEAVEN_WORDLIST), not the
            # bare core, so ffuf is not silently under-fuzzing versus the fallback.
            wf.write("\n".join(self._effective_wordlist()))
            wf_path = wf.name

        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
            out_file = tf.name
        # NB: no `-silent`, that flag was removed in modern ffuf (2.x), and
        # passing it makes ffuf abort with "flag provided but not defined",
        # producing zero output. stdout is already routed to DEVNULL below, so
        # the run stays quiet across every ffuf version.
        # Match codes stay in lock-step with HIT_CODES (the native engine's set)
        # so the two backends agree on what counts as a hit. 500 is deliberately
        # excluded, an Internal Server Error is a server fault, not a discovered
        # resource, and a templated 500 catch-all ("Unexpected path: …") that ffuf
        # -ac cannot calibrate away (it calibrates on a 200 SPA root) used to flood
        # the report with bogus "Sensitive path discovered (500)" findings.
        mc = ",".join(str(c) for c in sorted(HIT_CODES))
        cmd = [
            "ffuf", "-u", f"{base_url.rstrip('/')}/FUZZ",
            "-w", wf_path,
            "-o", out_file, "-of", "json",
            "-mc", mc,
            "-ac",          # auto-calibrate (wildcard filter)
            "-t", "40",
            "-timeout", "8",
        ]
        rc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.communicate(), timeout=timeout)
            rc = proc.returncode
        except Exception:
            Path(out_file).unlink(missing_ok=True)
            Path(wf_path).unlink(missing_ok=True)
            return None

        # ffuf exited non-zero (bad flag, connection error, …) → signal fallback.
        if rc not in (0, None):
            logger.debug("ffuf exited %s: falling back to native dir engine", rc)
            Path(out_file).unlink(missing_ok=True)
            Path(wf_path).unlink(missing_ok=True)
            return None

        findings: list[dict] = []
        parsed = False
        try:
            import json
            data = json.loads(Path(out_file).read_text())
            parsed = True
            for result in data.get("results", []):
                url = result.get("url", "")
                status = result.get("status", 0)
                path = urlparse(url).path
                # The expected front door and standard public files are not findings.
                if _is_benign_public_path(path):
                    continue
                findings.append({
                    "target": url,
                    # Match the native engine's classification (see _scan_target):
                    # a served directory (trailing slash) is a directory_listing,
                    # not a sensitive_file. The ffuf path used to hardcode
                    # "sensitive_file" for every hit, mislabelling a public
                    # /images/ autoindex as a sensitive-file exposure.
                    "vuln_type": "directory_listing" if path.endswith("/") else "sensitive_file",
                    "title": _path_title(path, status, served=_served(status)),
                    "severity": _severity_for(path, status),
                    "confidence": _confidence_for(status),
                    "evidence": {
                        "status_code": status,
                        "response_size": result.get("length", 0),
                        "path": path,
                        "words": result.get("words", 0),
                    },
                    "remediation": _remediation(path, status),
                    "cwe": "CWE-548",
                })
        except Exception:
            logger.debug("suppressed non-fatal exception", exc_info=True)

        Path(out_file).unlink(missing_ok=True)
        Path(wf_path).unlink(missing_ok=True)
        # Could not read/parse ffuf's output at all → fall back to native.
        if not parsed:
            return None
        return findings

    # ── Public API ────────────────────────────────────────────────

    async def fuzz(self, targets: list[str]) -> dict:
        """
        Fuzz all targets.  Returns {'findings': [...], 'urls_tested': int, 'error': None}.
        """
        if not targets:
            return {"findings": [], "urls_tested": 0, "error": "no targets"}

        # Arm the soft deadline for this sweep (see __init__). _scan_target and
        # the ffuf loop below both honour it so a slow host returns partial paths.
        self._deadline = (time.monotonic() + self._time_budget) \
            if (self._time_budget and self._time_budget > 0) else None
        self._truncated = False

        # Determine auth state ONCE, up front, BEFORE the ffuf backend runs.
        # ffuf builds its target list from _effective_wordlist() (below), and
        # when authenticated that list must already have logout/session-kill
        # paths stripped — otherwise ffuf GETs /logout.php and tears down the
        # shared auth session server-side, collapsing every other scanner's
        # recall. The native backend recomputes this later; setting it here is
        # what makes the wordlist filter apply to the ffuf backend too.
        try:
            from heaven.recon.auth_session import aiohttp_session_kwargs as _ask
            self._authed = bool(_ask().get("cookies"))
        except Exception:  # noqa: BLE001 - auth probe must never break a scan
            self._authed = False

        # Try ffuf first (per target); fall back to the native async engine for
        # any target where ffuf could not run, a missing binary, an unsupported
        # flag, a non-zero exit or an unparseable output file (``_run_ffuf``
        # returns None in those cases). A target ffuf handled and simply found
        # nothing on ([]) is trusted and not re-scanned.
        all_findings: list[dict] = []
        native_targets: list[str] = list(targets)
        if shutil.which("ffuf"):
            native_targets = []
            for _i, url in enumerate(targets):
                if self._deadline is not None and time.monotonic() >= self._deadline:
                    self._truncated = True
                    logger.warning(
                        "DirFuzzer (ffuf): soft budget reached; %d of %d target(s) "
                        "fuzzed, returning partial results", _i, len(targets))
                    break
                results = await self._run_ffuf(url)
                if results is None:
                    native_targets.append(url)   # ffuf failed → native fallback
                else:
                    all_findings.extend(results)
            if not native_targets:
                logger.info(f"DirFuzzer (ffuf): {len(all_findings)} paths across "
                            f"{len(targets)} targets")
                deduped_ffuf = self._dedup(all_findings)
                await self._capture_responses(deduped_ffuf)
                deduped_ffuf = self._collapse_soft200_catchall(deduped_ffuf)
                deduped_ffuf = self._collapse_blanket_deny(deduped_ffuf)
                deduped_ffuf = self._drop_control_panel_and_dotht(deduped_ffuf)
                _out = {"findings": deduped_ffuf,
                        "urls_tested": len(targets), "error": None}
                if self._truncated:
                    _out["budget_exhausted"] = True
                return _out
            logger.info("DirFuzzer: ffuf unavailable/failed for %d/%d target(s): "
                        "native engine covers them", len(native_targets), len(targets))

        logger.info(f"DirFuzzer: async engine: {len(native_targets)} targets, "
                    f"{len(self._effective_wordlist())} paths each")
        if aiohttp is None:
            if all_findings:
                return {"findings": self._dedup(all_findings),
                        "urls_tested": len(targets), "error": None}
            return {"findings": [], "urls_tested": 0, "error": "aiohttp not installed"}

        connector = aiohttp.TCPConnector(ssl=False, limit=80)
        from heaven.recon.auth_session import aiohttp_session_kwargs
        _auth_kw = aiohttp_session_kwargs()
        self._authed = bool(_auth_kw.get("cookies"))
        async with aiohttp.ClientSession(connector=connector, **_auth_kw) as session:
            tasks = [self._scan_target(session, url) for url in native_targets]
            raw: list[Any] = list(await asyncio.gather(*tasks, return_exceptions=True))

        # Merge native results ON TOP of any ffuf results already collected,
        # never overwrite them.
        for r in raw:
            if isinstance(r, list):
                all_findings.extend(r)

        deduped = self._dedup(all_findings)
        await self._capture_responses(deduped)
        deduped = self._collapse_soft200_catchall(deduped)
        deduped = self._collapse_blanket_deny(deduped)
        deduped = self._drop_control_panel_and_dotht(deduped)
        logger.info(f"DirFuzzer: {len(deduped)} unique paths found")
        _out = {"findings": deduped, "urls_tested": len(targets), "error": None}
        if self._truncated:
            _out["budget_exhausted"] = True
            logger.warning("DirFuzzer: soft budget reached; returning partial paths")
        return _out

    async def _capture_responses(self, findings: list[dict]) -> None:
        """Attach the real HTTP response to each discovered path (Proof of issue).

        ffuf reports only the path/status/size, so its findings carry no response
        body; the native ``_probe`` engine already records one. A single bounded
        GET per finding that still lacks a body fills the gap so the report shows
        the transaction that proved the exposure instead of "HTTP 0". Best-effort:
        a failed re-fetch simply leaves the finding as-is."""
        if aiohttp is None:
            return
        need = [f for f in findings
                if isinstance(f, dict) and f.get("target")
                and not (f.get("evidence") or {}).get("response_body")
                # Never re-fetch a session-destroying URL under an auth session:
                # it would log the whole scan out (defense in depth; the authed
                # wordlist filter already keeps these out of findings).
                and not (self._authed and _session_destroying(f["target"]))]
        if not need:
            return
        from heaven.recon.auth_session import aiohttp_session_kwargs
        connector = aiohttp.TCPConnector(ssl=False, limit=40)
        try:
            async with aiohttp.ClientSession(connector=connector,
                                             **aiohttp_session_kwargs()) as session:
                async def _cap(f: dict) -> None:
                    url = f["target"]
                    try:
                        async with self._sem:
                            async with session.get(
                                url, headers={"User-Agent": self._ua},
                                timeout=aiohttp.ClientTimeout(total=8),
                                allow_redirects=self._follow, ssl=False,
                            ) as resp:
                                body = await resp.text(errors="replace")
                    except Exception:
                        return
                    ev = f.setdefault("evidence", {})
                    ev.setdefault("status", resp.status)
                    if body:
                        ev.setdefault("response_body", body[:4000])
                    proof_capture.record(url, resp.status, body)
                await asyncio.gather(*[_cap(f) for f in need[:80]],
                                     return_exceptions=True)
        except Exception:  # noqa: BLE001 - capture is best-effort, never fatal
            logger.debug("dir_fuzzer response capture failed", exc_info=True)

    @staticmethod
    def _dedup(findings: list[dict]) -> list[dict]:
        """De-duplicate discovered paths by their target URL, order-preserving."""
        seen: set[str] = set()
        deduped: list[dict] = []
        for f in findings:
            key = f.get("target", "")
            if key and key not in seen:
                seen.add(key)
                deduped.append(f)
        return deduped

    @staticmethod
    def _collapse_soft200_catchall(findings: list[dict]) -> list[dict]:
        """Collapse / drop per-host status-200 hits that share one 200 fingerprint.

        A server answering many probed paths with the same 200 response is a
        catch-all for that path family, not a pile of discoveries. Two shapes:

        * **SPA / parked-domain catch-all.** The server returns one fixed-length
          index.html (200) for EVERY unmatched route so client-side routing works,
          and a wordlist sweep "discovers" the whole wordlist. When at least
          ``_SOFT200_CATCHALL_MIN`` distinct guessed paths on a host share one
          identical 200 fingerprint, none is a real resource, so the whole run is
          dropped (the 200 analogue of :meth:`_collapse_blanket_deny`). Live:
          www.certifiedhacker.com, a Vite SPA, served the SAME 8499-byte
          index.html with 200 for 3360 guessed paths.

        * **cPanel-alias catch-all.** A handful of aliases for one real resource
          (``/cpanel``, ``/whm`` AND a non-existent ``/controlpanel`` → one
          identical cPanel-redirect page). A short group keeps ONE representative
          (shortest path) and records the siblings under ``evidence.also_served``.

        Hits are grouped per host by ``(response_size, words)`` whenever a size is
        present — the size signal EVERY ``_probe``/ffuf finding carries even when
        no body was captured — and the body is used only to fold aliases WITHIN a
        short same-size group. A 200 finding with no size but WITH a captured body
        is grouped by body instead, so the original cPanel-alias contract still
        holds when size is unavailable. Keying on the body FIRST was the bug that
        let the SPA run leak: proof-capture is bounded (``need[:80]``) and ffuf
        hits carry no body, so only 7 of the 3360 hits had a body and grouping by
        body split those 7 off into their own sub-MIN group that survived as a
        representative while the other 3353 — in a separate bodiless group — were
        the only ones dropped. Grouping by size folds all 3360 into one run so the
        whole catch-all goes.

        Scoped to 200 on purpose: a shared 401/403/301 body is the server's
        generic auth/redirect page (handled by :meth:`_collapse_blanket_deny`),
        where each protected/redirected path is a real, distinct observation. A
        200 finding with neither a size nor a body is left as-is."""
        by_size: dict[tuple, list[dict]] = {}
        by_body: dict[tuple, list[dict]] = {}
        passthrough: list[dict] = []
        for f in findings:
            ev = f.get("evidence") if isinstance(f, dict) else None
            if not (isinstance(ev, dict) and ev.get("status_code") == 200):
                passthrough.append(f)
                continue
            host = urlparse(f.get("target", "")).netloc
            size = ev.get("response_size")
            if isinstance(size, int):
                by_size.setdefault((host, size, ev.get("words")), []).append(f)
            elif ev.get("response_body"):
                by_body.setdefault((host, ev["response_body"]), []).append(f)
            else:
                passthrough.append(f)  # no size, no body → nothing to compare
        if not any(len(g) > 1 for g in (*by_size.values(), *by_body.values())):
            return findings  # nothing to collapse, preserve original list/order
        out: list[dict] = list(passthrough)
        dropped = 0

        def _keep_one(members: list[dict]) -> None:
            """Keep the shortest-path member as representative, record the siblings."""
            rep = min(members, key=lambda g: len(
                (g.get("evidence") or {}).get("path") or g.get("target") or ""))
            rep.setdefault("evidence", {})["also_served"] = sorted({
                (g.get("evidence") or {}).get("path") or g.get("target", "")
                for g in members if g is not rep})
            out.append(rep)

        # Size groups: members share a length but not necessarily a body. A long run
        # at one length is an SPA / parked-domain catch-all (drop all); a short run
        # keeps same-size DISTINCT hits apart and folds only byte-identical
        # captured-body aliases (e.g. /cpanel + /whm → the same redirect page).
        for group in by_size.values():
            if len(group) == 1:
                out.append(group[0])
            elif len(group) >= _SOFT200_CATCHALL_MIN:
                dropped += len(group)
            else:
                sub: dict[str, list[dict]] = {}
                for g in group:
                    body = (g.get("evidence") or {}).get("response_body")
                    if body:
                        sub.setdefault(body, []).append(g)
                    else:
                        out.append(g)  # no body to prove sameness → keep distinct
                for sg in sub.values():
                    if len(sg) == 1:
                        out.append(sg[0])
                    else:
                        _keep_one(sg)
        # Body groups (no length available): the key already proves byte-identical,
        # so a long run is a catch-all (drop all) and a short run is one aliased
        # resource (keep a representative).
        for group in by_body.values():
            if len(group) >= _SOFT200_CATCHALL_MIN:
                dropped += len(group)
            elif len(group) == 1:
                out.append(group[0])
            else:
                _keep_one(group)
        if dropped:
            logger.info(
                "DirFuzzer: dropped %d soft-200 catch-all hit(s) (one fixed-length "
                "200 served for many distinct guessed paths on a host)", dropped)
        return out

    @staticmethod
    def _collapse_blanket_deny(findings: list[dict]) -> list[dict]:
        """Drop access-controlled (401/403) hits on a host that denies EVERY path.

        The fuzzer reads a 401/403 as "this path exists but is protected", which
        is true on a normal server. A server, WAF or CDN in block mode instead
        returns the SAME access-controlled response for every path it is asked
        for, including the guessed wordlist names that do not exist, so each probe
        masquerades as a protected resource and the report fills with 'sensitive
        file' findings for links that cannot be opened (observed live against
        www.ashirwadsweets.com: 96 paths, all 403, two distinct deny pages).

        The tell is scale plus uniformity, read off the scan's OWN captured
        responses so it holds even for a WAF that only starts blocking mid-scan (a
        state a later re-probe would miss): when a host produced at least
        ``_DENY_MIN`` access-controlled hits whose response sizes collapse to at
        most ``_DENY_DISTINCT_MAX`` buckets, none carries a per-resource signal
        and all are dropped. A few protected paths (< ``_DENY_MIN``), or many that
        each render distinctly, are left untouched, because that is honest
        discovery. Served resources (2xx) are never considered here, so a real
        exposed file keeps its finding.

        This runs on both backends' merged findings, so it also covers the ffuf
        path, whose own ``-ac`` calibration cannot model a deny edge that serves
        more than one page size."""
        by_host: dict[str, list[dict]] = {}
        for f in findings:
            if not isinstance(f, dict):
                continue
            ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
            status = ev.get("status_code") or ev.get("status")
            if status in (401, 403):
                host = urlparse(f.get("target", "")).netloc
                by_host.setdefault(host, []).append(f)
        drop: set[int] = set()
        denied_hosts = 0
        for group in by_host.values():
            sizes = [(f.get("evidence") or {}).get("response_size") for f in group]
            buckets = {int(s) // _DENY_SIZE_BUCKET if isinstance(s, int) else -1
                       for s in sizes}
            # Scale tell: many access-controlled hits collapsing to a few sizes.
            scale_blanket = (len(group) >= _DENY_MIN
                             and len(buckets) <= _DENY_DISTINCT_MAX)
            # Uniformity tell: a shorter run whose hits are ALL one identical, known
            # size. Keyed on the EXACT byte size (not the coarse bucket): a server
            # returning the byte-for-byte SAME 401/403 for several distinct guessed
            # names carries no per-resource signal, whereas a few genuinely protected
            # paths that merely fall in one 128-byte band each render their own
            # distinct body and must NOT be swept.
            uniform_blanket = (len(group) >= _DENY_UNIFORM_MIN
                               and all(isinstance(s, int) for s in sizes)
                               and len(set(sizes)) == 1)
            if scale_blanket or uniform_blanket:
                denied_hosts += 1
                for f in group:
                    drop.add(id(f))
        if not drop:
            return findings
        kept = [f for f in findings if id(f) not in drop]
        logger.info(
            "DirFuzzer: dropped %d blanket-deny 401/403 hit(s) on %d host(s) that "
            "answer every path with the same access-controlled response",
            len(findings) - len(kept), denied_hosts)
        return kept

    @staticmethod
    def _drop_control_panel_and_dotht(findings: list[dict]) -> list[dict]:
        """Drop two residual catch-all false positives that neither size model covers.

        1. A ``.ht*`` path answered with an access-controlled status. Apache's
           universal ``<Files ~ "^\\.ht">`` rule returns 403 for EVERY ``.ht*`` path
           whether or not it exists, so a 401/403 there is the global deny, never a
           disclosure, a real leak is a 200 carrying the file's bytes, which is kept.
        2. A response whose body is a hosting control-panel surface (cPanel / WHM /
           Webmail / Plesk …). On shared hosting these ports answer guessed paths with
           the panel's own login/landing page (``/img`` → "cPanel Login", ``/whm`` →
           "cPanel Redirect"), the panel UI, not a discovered sensitive resource.
           Matched on the <title>; a genuinely sensitive file (config, backup, source,
           a real listing) carries no control-panel title and is untouched.
        """
        kept: list[dict] = []
        dropped = 0
        for f in findings:
            if not isinstance(f, dict):
                kept.append(f)
                continue
            ev = f.get("evidence") if isinstance(f.get("evidence"), dict) else {}
            base = urlparse(f.get("target", "")).path.rstrip("/").rsplit("/", 1)[-1].lower()
            status = ev.get("status_code") or ev.get("status")
            if base.startswith(".ht") and status in (401, 403):
                dropped += 1
                continue
            if _PANEL_TITLE_RE.search((ev.get("response_body") or "")[:4000]):
                dropped += 1
                continue
            kept.append(f)
        if dropped:
            logger.info("DirFuzzer: dropped %d control-panel/.ht* non-finding(s)", dropped)
        return kept


# ─────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────

def _served(status: int) -> bool:
    """True when a status means the resource was actually served (a body returned),
    as opposed to access-controlled (401/403) or redirected (3xx)."""
    return status in (200, 201, 204, 405, 500)


def _blanket_denies(wildcard: Optional[dict], status: int) -> bool:
    """True when the catch-all model shows the server returns THIS same
    access-controlled status (401/403) for known-nonexistent random paths.

    ``_detect_wildcard`` records ``status`` only when every random nonexistent
    probe shared one status. When that status is a 401/403, the server denies
    every path it is asked for, so a probed path's identical 401/403 is the
    blanket policy and not a discovered protected resource. Returns False for a
    server that honestly 404s random paths (no catch-all) or whose catch-all is a
    served/redirect status handled elsewhere."""
    if not wildcard:
        return False
    return status in (401, 403) and wildcard.get("status") == status


def _is_git_vcs_path(p: str) -> bool:
    """True only for the .git VCS *directory* (/.git, /.git/, /.git/config …),
    NOT for a plain .gitignore / .gitattributes / .github file that merely shares
    the ".git" prefix. Matching the bare ".git" substring rated a harmless
    .gitignore as a critical "exposed .git directory" false positive."""
    p = p.lower()
    return p == "/.git" or p.endswith("/.git") or "/.git/" in p


# The normal front door and standard public artifacts. Discovering a login
# page, a home page, or robots.txt is not a security finding, every site has
# them, and reporting them as "sensitive" only inflates noise (and precision on
# any benchmark). Entry pages match on the full path so a genuinely sensitive
# subdir isn't skipped by its index.php; the public files match by name because
# robots.txt / security.txt are benign wherever they live. Genuinely sensitive
# paths (.git, .env, backups, admin panels, phpinfo) are unaffected.
_BENIGN_ENTRY_PATHS = frozenset({
    "/", "/index.php", "/index.html", "/index.htm", "/index.asp", "/index.aspx",
    "/login.php", "/login.html", "/login", "/home", "/home.php",
})
_BENIGN_PUBLIC_FILES = frozenset({
    "robots.txt", "security.txt", "sitemap.xml", "favicon.ico", "humans.txt",
})


def _is_benign_public_path(path: str) -> bool:
    """True for the expected front door / standard public files, which are never
    a 'sensitive' discovery no matter their status."""
    p = (path or "").lower()
    if p in _BENIGN_ENTRY_PATHS:
        return True
    # RFC 8615 "/.well-known/" URIs are standardized PUBLIC metadata (ACME
    # challenges, security.txt, OIDC discovery, MTA-STS …). A 200 on one is the
    # designed behaviour, not a sensitive-file exposure, flagging /.well-known/
    # or /.well-known/acme-challenge/ as "sensitive" was a false positive.
    if p == "/.well-known" or p.startswith("/.well-known/"):
        return True
    return p.rsplit("/", 1)[-1] in _BENIGN_PUBLIC_FILES


def _severity_for(path: str, status: int) -> str:
    """Status-aware severity. The path-name ratings (exposed .env → critical, an
    admin panel → high, …) apply ONLY when the resource is actually served. A
    401/403 (access-controlled, the secure state) or a surviving 3xx (a path that
    exists but redirects) is honest low/info discovery, never an "exposure"."""
    p = path.lower()
    if not _served(status):
        return "low" if status in (401, 403) else "info"
    # The VCS directory itself is source-code disclosure, critical. A .gitignore
    # / .gitattributes / .github file is not (see _is_git_vcs_path).
    if _is_git_vcs_path(p):
        return "critical"
    if any(x in p for x in [".env", "config", "backup", "credentials",
                               "secret", "private", "password", "db_backup",
                               ".sql", "dump", "phpinfo", "shell", "cmd.php",
                               "adminer", "phpmyadmin"]):
        return "critical"
    # "login" is intentionally NOT here: every app has a login page, so rating a
    # discovered /login.php as high inflated risk on a normal, expected surface.
    # Real admin panels are still caught by admin/administrator/wp-admin below.
    if any(x in p for x in ["admin", "administrator", "wp-admin",
                               "jenkins", "grafana", "kibana", "console",
                               "debug", "actuator", "trace"]):
        return "high"
    if any(x in p for x in ["api", "swagger", "openapi", "graphql",
                               "install", "setup", "readme", "changelog"]):
        return "medium"
    return "info"


def _confidence_for(status: int) -> float:
    """Status-aware confidence, mirroring :func:`_severity_for`.

    A resource actually SERVED (2xx) is a confident exposure. A path that only
    exists behind an access control (401/403, the secure state) or that
    redirects (3xx) is weak discovery, not a confirmed exposure, so it carries a
    deliberately low confidence (< 0.5, no CVE). That is exactly the signal
    ``cvss.is_unconfirmed_finding`` keys on to cap the severity to the detector's
    honest low/info band, instead of letting a generic class CVSS inflate a bare
    `/.svn` 301 redirect into a MEDIUM "sensitive file". A served hit is
    unaffected and still reports at full confidence."""
    return 0.90 if _served(status) else 0.40


def _path_title(path: str, status: int, served: bool = True) -> str:
    p = path.lower()
    # Access-controlled / redirecting paths exist but are NOT exposed, never
    # title them "Exposed …". Report them honestly as discovery instead.
    if not served:
        if status == 403:
            return f"Access-controlled resource (403): {path}"
        if status == 401:
            return f"Authentication-required resource (401): {path}"
        if 300 <= status < 400:
            return f"Path exists (redirects, {status}): {path}"
        return f"Path discovered: {path} ({status})"
    if _is_git_vcs_path(p):
        return f"Exposed .git directory ({status})"
    if ".env" in p:
        return f"Exposed .env file ({status})"
    if "phpmyadmin" in p or "pma" == p.strip("/"):
        return f"phpMyAdmin exposed ({status})"
    if "adminer" in p:
        return f"Adminer DB admin exposed ({status})"
    if "wp-admin" in p:
        return f"WordPress admin panel exposed ({status})"
    if "jenkins" in p:
        return f"Jenkins CI exposed ({status})"
    if "actuator" in p:
        return f"Spring Boot Actuator endpoint exposed ({status})"
    if "swagger" in p or "openapi" in p or "api-docs" in p:
        return f"API documentation exposed ({status})"
    if ".sql" in p or "backup" in p or "dump" in p:
        return f"Backup/dump file exposed ({status})"
    if "phpinfo" in p:
        return f"phpinfo() page exposed ({status})"
    return f"Sensitive path discovered: {path} ({status})"


def _remediation(path: str, status: int) -> str:
    p = path.lower()
    if ".git" in p:
        return "Remove .git directory from web root. Use .gitignore or web server rules to block access."
    if ".env" in p:
        return "Remove .env from web root. Store secrets in environment variables or a secrets manager."
    if "backup" in p or ".sql" in p or "dump" in p:
        return "Remove backup and dump files from web root. Store backups securely off-site."
    if "phpmyadmin" in p or "adminer" in p:
        return "Restrict database admin tools to internal networks only. Require strong authentication."
    if "actuator" in p:
        return "Disable or restrict Spring Boot Actuator endpoints. Enable security on management endpoints."
    if "phpinfo" in p:
        return "Remove phpinfo() pages from production. They expose sensitive server configuration."
    if "swagger" in p or "openapi" in p:
        return "Restrict API documentation to authenticated users in production environments."
    if "jenkins" in p or "grafana" in p or "kibana" in p:
        return "Restrict internal tools to VPN/internal network. Enable strong authentication."
    if status == 403:
        return "Verify this resource is intentionally restricted. Consider removing if not needed."
    return "Remove or restrict access to this resource. Implement authentication if required."


# ─────────────────────────────────────────────────────────────────
# Top-level entry used by orchestrator
# ─────────────────────────────────────────────────────────────────

async def fuzz_directories(
    targets: list[str],
    stealth_level: str = "normal",
    tech_hints: Optional[list[str]] = None,
    time_budget: Optional[float] = None,
    wordlist_path: Optional[str] = None,
) -> dict:
    """
    Entry point called from the orchestrator.

    stealth_level controls concurrency and delays:
      aggressive → concurrency=50, delay=0
      normal     → concurrency=30, delay=0
      stealth    → concurrency=15, delay=0.3
      paranoid   → concurrency=5,  delay=1.5

    wordlist_path overrides the shipped list for this run; when None the loader
    honours HEAVEN_WORDLIST (a path, or 'auto') and otherwise uses the shipped
    curated big list. See :func:`load_wordlist`.
    """
    level_map = {
        "aggressive": (50, 0.0),
        "normal": (30, 0.0),
        "stealth": (15, 0.3),
        "paranoid": (5, 1.5),
    }
    concurrency, delay = level_map.get(stealth_level, (30, 0.0))

    extra_exts: list[str] = []
    for hint in (tech_hints or []):
        h = hint.lower()
        for key, exts in TECH_EXTENSIONS.items():
            if key in h or any(k in h for k in key.split("_")):
                extra_exts.extend(exts)
    extra_exts = list(dict.fromkeys(extra_exts))

    fuzzer = DirectoryFuzzer(
        concurrency=concurrency,
        request_delay=delay,
        extensions=extra_exts,
        time_budget=time_budget,
        wordlist_path=wordlist_path,
    )
    return await fuzzer.fuzz(targets)
