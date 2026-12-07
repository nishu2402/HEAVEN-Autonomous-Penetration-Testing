"""
HEAVEN: Global Configuration Module
Configuration with environment variable overrides and cross-platform support.
"""

from __future__ import annotations

import os
import secrets
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from heaven.net.online import is_offline


class ScanMode(str, Enum):
    FULL = "full"
    NETWORK = "network"
    WEB = "web"
    CLOUD = "cloud"
    DEVSECOPS = "devsecops"
    AD = "ad"
    IOT = "iot"
    OT = "ot"
    API = "api"
    CONTAINER = "container"
    EMAIL = "email"
    CI = "ci"
    # Active exploitation of discovered services (recon → confirm RCE via the
    # real exploit path with a benign proof command). Authorization-gated and
    # never runs implicitly under FULL, the operator must select this mode or
    # pass the explicit --exploit flag. See heaven.vulnscan.exploit_engine.
    EXPLOIT = "exploit"
    # Network-reachable wireless-infrastructure configuration review (exposed
    # AP/router/WLAN-controller management interfaces). NOT RF/monitor-mode
    # scanning, that needs local radio hardware a remote scanner cannot have.
    WIRELESS = "wireless"
    # DoS/DDoS susceptibility: reflection/amplification reflector detection
    # (measured amplification factor) + slow-HTTP susceptibility. One benign
    # probe per vector, never a flood. See heaven.vulnscan.dos_probe.
    DOS = "dos"
    # Sniffing / internal MITM susceptibility: LLMNR/NBT-NS/mDNS/WPAD name-service
    # poisoning + IPv6 RA/DHCPv6 (mitm6) + cleartext-credential exposure. One
    # benign name query per protocol. See heaven.recon.mitm_probe.
    SNIFF = "sniff"
    # Malware / backdoor threat detection: known-backdoor listening ports and
    # service banners + webshell path/signature sweep on web targets. Read-only.
    # See heaven.vulnscan.malware_scan.
    MALWARE = "malware"
    # NOTE: mobile application security (APK/IPA) is an artifact-driven analysis,
    # not a network scan mode, it is served by `heaven mobile` / `heaven analyze`
    # and the Analyze UI page (heaven.forensics.mobile), so it deliberately has no
    # ScanMode entry.


class Profile(str, Enum):
    """Operating profile: a cross-cutting overlay on top of ``ScanMode``.

    A ``ScanMode`` chooses *which* scanners run; a ``Profile`` tunes *how* the
    whole run behaves regardless of mode. The two are orthogonal, so the same
    deep scanner core serves both a classic authorised engagement and a
    scope-constrained, internet-facing bug-bounty program.

    * ``PENTEST`` (default) keeps the historical behaviour: operator-defined
      targets, the standard request budget, OOB bound to loopback for lab use.
    * ``BUGBOUNTY`` tunes for a public program: strict program-scope enforcement
      (in-scope wildcards plus an out-of-scope exclusion list), breadth-first
      recon within that scope, a routable OOB collaborator for blind bugs, a
      politer request budget to respect program rules, and a submission-ready
      default report. The actual knob values live in heaven.profiles.
    """

    PENTEST = "pentest"
    BUGBOUNTY = "bugbounty"


class Platform(str, Enum):
    LINUX = "linux"
    MACOS = "macos"
    WINDOWS = "windows"


def detect_platform() -> Platform:
    """Detect the current operating system."""
    if sys.platform.startswith("linux"):
        return Platform.LINUX
    elif sys.platform == "darwin":
        return Platform.MACOS
    elif sys.platform in ("win32", "cygwin"):
        return Platform.WINDOWS
    return Platform.LINUX


def _env(key: str, default: Any = None, cast: type = str) -> Any:
    """Read environment variable with type casting."""
    val = os.environ.get(key)
    if val is None:
        return default
    try:
        if cast is bool:
            return val.lower() in ("1", "true", "yes")
        return cast(val)
    except (ValueError, TypeError):
        return default


# Track whether secrets were auto-generated so we can warn loudly
_GENERATED_SECRETS: list[str] = []


def _resolve_secret(env_key: str, label: str, fallback_generator=None) -> str:
    """
    Resolve a secret from env. If missing and a generator is provided, generate one
    and record that we did so (for logging at startup).
    """
    val = os.environ.get(env_key, "").strip()
    if val:
        return val
    if fallback_generator:
        generated = fallback_generator()
        _GENERATED_SECRETS.append(env_key)
        return generated
    return ""


@dataclass
class DatabaseConfig:
    """PostgreSQL connection configuration."""
    host: str = ""
    port: int = 5432
    name: str = "heaven"
    user: str = "heaven"
    password: str = ""
    # TLS to PostgreSQL, mirroring libpq's names so _build_ssl_context can honour
    # them: "disable" (no TLS) | "prefer" (default: TLS if offered, cert NOT
    # verified) | "verify-ca" | "verify-full" (verify the server cert, and the
    # hostname too). ssl_ca_cert is an optional CA-bundle path for the verify
    # modes. These exist so an operator on an untrusted network can actually set
    # HEAVEN_DB_SSL_MODE=verify-full (+ HEAVEN_DB_SSL_CA_CERT) and get a
    # MITM-resistant connection, instead of being stuck at CERT_NONE with no knob.
    ssl_mode: str = "prefer"
    ssl_ca_cert: str = ""

    def __post_init__(self):
        self.host = _env("HEAVEN_DB_HOST", self.host or "localhost")
        self.port = _env("HEAVEN_DB_PORT", self.port, int)
        self.name = _env("HEAVEN_DB_NAME", self.name)
        self.user = _env("HEAVEN_DB_USER", self.user)
        # No more hardcoded "heaven_secret" default, generate or require
        self.password = _resolve_secret(
            "HEAVEN_DB_PASSWORD", "DB password",
            fallback_generator=lambda: secrets.token_urlsafe(24),
        )
        self.ssl_mode = _env("HEAVEN_DB_SSL_MODE", self.ssl_mode)
        self.ssl_ca_cert = _env("HEAVEN_DB_SSL_CA_CERT", self.ssl_ca_cert)

    @property
    def dsn(self) -> str:
        return f"postgresql://{self.user}:{self.password}@{self.host}:{self.port}/{self.name}"

    @property
    def async_dsn(self) -> str:
        return f"postgresql+asyncpg://{self.user}:{self.password}@{self.host}:{self.port}/{self.name}"


@dataclass
class ScannerConfig:
    """Scanner concurrency and timeout configuration."""
    net_concurrency: int = 500
    net_timeout: float = 2.0
    net_port_range: str = "1-65535"
    web_concurrency: int = 100
    web_timeout: float = 10.0
    web_max_depth: int = 5
    web_max_pages: int = 500
    cloud_concurrency: int = 50
    cloud_timeout: float = 30.0

    def __post_init__(self):
        self.net_concurrency = _env("HEAVEN_NET_CONCURRENCY", self.net_concurrency, int)
        self.net_timeout = _env("HEAVEN_NET_TIMEOUT", self.net_timeout, float)
        self.net_port_range = _env("HEAVEN_NET_PORTS", self.net_port_range)
        self.web_concurrency = _env("HEAVEN_WEB_CONCURRENCY", self.web_concurrency, int)
        self.web_timeout = _env("HEAVEN_WEB_TIMEOUT", self.web_timeout, float)
        self.web_max_depth = _env("HEAVEN_WEB_DEPTH", self.web_max_depth, int)
        self.web_max_pages = _env("HEAVEN_WEB_MAX_PAGES", self.web_max_pages, int)
        self.cloud_concurrency = _env("HEAVEN_CLOUD_CONCURRENCY", self.cloud_concurrency, int)


@dataclass
class MLConfig:
    """ML risk model configuration."""
    model_path: Path = field(default_factory=lambda: Path("models/risk_model_v2.joblib"))
    retrain_threshold: int = 1000
    confidence_min: float = 0.6

    def __post_init__(self):
        mp = _env("HEAVEN_ML_MODEL", None)
        if mp:
            self.model_path = Path(mp)
        self.retrain_threshold = _env("HEAVEN_ML_RETRAIN_THRESHOLD", self.retrain_threshold, int)
        self.confidence_min = _env("HEAVEN_ML_CONFIDENCE_MIN", self.confidence_min, float)


@dataclass
class APIConfig:
    """API server and external service configuration."""
    host: str = "127.0.0.1"  # Was 0.0.0.0, secure default
    port: int = 8443
    nvd_api_key: Optional[str] = None
    nvd_rate_limit: float = 6.0
    epss_enabled: bool = True

    def __post_init__(self):
        self.host = _env("HEAVEN_API_HOST", self.host)
        self.port = _env("HEAVEN_API_PORT", self.port, int)
        # Canonical NVD_API_KEY (matches NVD's own docs + .env.example + the
        # train-model path); HEAVEN_NVD_API_KEY kept as a legacy alias.
        self.nvd_api_key = _env("NVD_API_KEY", _env("HEAVEN_NVD_API_KEY", self.nvd_api_key))
        self.nvd_rate_limit = _env("HEAVEN_NVD_RATE_LIMIT", self.nvd_rate_limit, float)
        # EPSS is a live FIRST.org lookup, so the global offline switch forces it
        # off regardless of HEAVEN_EPSS_ENABLED.
        self.epss_enabled = _env("HEAVEN_EPSS_ENABLED", self.epss_enabled, bool) and not is_offline()


@dataclass
class ADConfig:
    """Active Directory scanning configuration."""
    domain: str = ""
    dc_host: str = ""
    username: str = ""
    password: str = ""
    use_ssl: bool = False

    def __post_init__(self):
        self.domain = _env("HEAVEN_AD_DOMAIN", self.domain)
        self.dc_host = _env("HEAVEN_AD_DC", self.dc_host)
        self.username = _env("HEAVEN_AD_USER", self.username)
        self.password = _env("HEAVEN_AD_PASSWORD", self.password)
        self.use_ssl = _env("HEAVEN_AD_SSL", self.use_ssl, bool)


@dataclass
class MITREConfig:
    """MITRE ATT&CK integration configuration."""
    taxii_url: str = "https://attack-taxii.mitre.org"  # cti-taxii retired by MITRE in 2022
    cache_ttl_hours: int = 24
    offline_mode: bool = False
    navigator_export: bool = True
    cache_dir: Path = field(default_factory=lambda: Path("data/mitre_cache"))

    def __post_init__(self):
        self.taxii_url = _env("HEAVEN_MITRE_TAXII_URL", self.taxii_url)
        self.cache_ttl_hours = _env("HEAVEN_MITRE_CACHE_TTL", self.cache_ttl_hours, int)
        # The global offline switch (HEAVEN_OFFLINE) implies MITRE offline too, so
        # one flag air-gaps the ATT&CK TAXII pull with no second env var needed.
        self.offline_mode = _env("HEAVEN_MITRE_OFFLINE", self.offline_mode, bool) or is_offline()


@dataclass
class SecurityConfig:
    """Tool security hardening configuration."""
    vault_path: Path = field(default_factory=lambda: Path("data/vault.enc"))
    audit_log_dir: Path = field(default_factory=lambda: Path("data/audit"))
    rbac_enabled: bool = True
    rate_limit_rpm: int = 100
    allow_localhost_scan: bool = False
    allow_private_scan: bool = True
    auto_lock_seconds: int = 900
    # Newline/comma-separated allowlist of target IPs/hosts/URLs operator has authorized
    authorized_scope: str = ""

    def __post_init__(self):
        vp = _env("HEAVEN_VAULT_PATH", None)
        if vp:
            self.vault_path = Path(vp)
        self.rbac_enabled = _env("HEAVEN_RBAC_ENABLED", self.rbac_enabled, bool)
        self.rate_limit_rpm = _env("HEAVEN_RATE_LIMIT", self.rate_limit_rpm, int)
        self.allow_localhost_scan = _env("HEAVEN_ALLOW_LOCALHOST", self.allow_localhost_scan, bool)
        self.allow_private_scan = _env("HEAVEN_ALLOW_PRIVATE", self.allow_private_scan, bool)
        self.authorized_scope = _env("HEAVEN_AUTHORIZED_SCOPE", self.authorized_scope)


@dataclass
class ContainerConfig:
    """Container/Kubernetes scanning configuration."""
    docker_socket: str = "/var/run/docker.sock"
    kubeconfig_path: str = ""
    k8s_api_port: int = 6443

    def __post_init__(self):
        self.docker_socket = _env("HEAVEN_DOCKER_SOCKET", self.docker_socket)
        self.kubeconfig_path = _env("HEAVEN_KUBECONFIG", self.kubeconfig_path)
        self.k8s_api_port = _env("HEAVEN_K8S_PORT", self.k8s_api_port, int)


@dataclass
class HeavenConfig:
    """Master configuration aggregating all sub-configs."""
    platform: Platform = field(default_factory=detect_platform)
    debug: bool = False
    # Offline / air-gapped master switch (HEAVEN_OFFLINE); see heaven.net.online.
    # When on, every external enrichment and cloud-AI call is skipped with no
    # egress, and the sub-configs below derive their own offline defaults from it.
    offline: bool = False
    log_level: str = "INFO"
    data_dir: Path = field(default_factory=lambda: Path("data"))
    scan_mode: ScanMode = ScanMode.FULL
    # Operating profile (orthogonal to scan_mode). PENTEST is the historical
    # default; BUGBOUNTY tunes scope/recon/OOB/throttle/reporting for a public
    # program. See heaven.profiles.apply_profile for the concrete knobs.
    profile: Profile = Profile.PENTEST
    honeypot_threshold: float = 0.7
    # Timezone for the server-rendered human-facing timestamps: report footers
    # and the "Generated" line in the PDF/HTML/Markdown and forensics reports.
    # Empty means "follow the machine running HEAVEN", so a report generated in
    # India reads IST and one in the UK reads GMT/BST with no config at all. Set
    # HEAVEN_REPORT_TZ to an IANA name (e.g. "Asia/Kolkata", "Europe/London") to
    # pin a specific zone, or "UTC" to keep the old UTC behaviour. The web UI
    # clock is rendered per-viewer in the browser's own zone and ignores this
    # setting. Stored timestamps stay UTC regardless; this only changes display.
    report_timezone: str = ""

    db: DatabaseConfig = field(default_factory=DatabaseConfig)
    scanner: ScannerConfig = field(default_factory=ScannerConfig)
    ml: MLConfig = field(default_factory=MLConfig)
    api: APIConfig = field(default_factory=APIConfig)
    ad: ADConfig = field(default_factory=ADConfig)
    mitre: MITREConfig = field(default_factory=MITREConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    container: ContainerConfig = field(default_factory=ContainerConfig)

    def __post_init__(self):
        self.debug = _env("HEAVEN_DEBUG", self.debug, bool)
        self.offline = is_offline()
        self.log_level = _env("HEAVEN_LOG_LEVEL", self.log_level)
        dd = _env("HEAVEN_DATA_DIR", None)
        if dd:
            self.data_dir = Path(dd)
            # Keep the tamper-evident audit trail under the relocated data dir
            # too, unless the operator pinned an explicit audit location. Without
            # this, HEAVEN_DATA_DIR moved engagements/reports but left audit logs
            # writing to the CWD-relative default.
            if self.security.audit_log_dir == Path("data/audit"):
                self.security.audit_log_dir = self.data_dir / "audit"
        sm = _env("HEAVEN_SCAN_MODE", None)
        if sm:
            try:
                self.scan_mode = ScanMode(sm)
            except ValueError:
                pass
        pf = _env("HEAVEN_PROFILE", None)
        if pf:
            try:
                self.profile = Profile(pf.lower())
            except ValueError:
                pass
        self.honeypot_threshold = _env("HEAVEN_HONEYPOT_THRESHOLD", self.honeypot_threshold, float)
        self.report_timezone = _env("HEAVEN_REPORT_TZ", self.report_timezone).strip()
        self._apply_tools_dir()

    def _apply_tools_dir(self) -> None:
        """Prepend ``HEAVEN_TOOLS_DIR`` to ``PATH`` so the scanner binaries shipped
        in an offline bundle (nmap, nuclei, sqlmap, ffuf, ...) are found by the
        ``shutil.which`` lookups in :mod:`heaven.utils.tool_installer` without
        polluting the system PATH. Idempotent: a dir already on PATH is never added
        twice, so repeated config builds (``reload_config``) don't grow PATH. Best
        effort: a bad value is ignored rather than breaking startup."""
        tools_dir = (os.environ.get("HEAVEN_TOOLS_DIR") or "").strip()
        if not tools_dir:
            return
        try:
            resolved = str(Path(tools_dir).expanduser())
        except (ValueError, OSError):
            return
        current = os.environ.get("PATH", "")
        parts = current.split(os.pathsep) if current else []
        if not resolved or resolved in parts:
            return
        os.environ["PATH"] = resolved + (os.pathsep + current if current else "")

    def ensure_dirs(self) -> None:
        """Create required data directories.

        The data dir holds engagement DBs (with credentials discovered on the
        client network), scan reports and the tamper-evident audit trail, so its
        root is created owner-only (0700). On a shared host the default-umask
        0755 would let any other local user traverse in and read a client's
        findings (CWE-276); locking the top-level dir denies traversal into every
        sub-store at once. The audit dir is hardened directly too, in case an
        operator relocated it outside ``data_dir``. Best-effort: a chmod failure
        (a non-POSIX filesystem) must never block startup."""
        for d in (self.data_dir, self.data_dir / "scans", self.data_dir / "reports",
                  self.data_dir / "models", self.data_dir / "cache",
                  self.data_dir / ".trash",
                  self.security.audit_log_dir):
            try:
                d.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass
        # The Recycle Bin holds deleted engagement DBs and scan bundles (the same
        # client findings the engagement stores carry), so lock it owner-only too.
        for d in (self.data_dir, self.data_dir / ".trash", self.security.audit_log_dir):
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass


_config: Optional[HeavenConfig] = None


def get_config() -> HeavenConfig:
    """Get or create the global configuration singleton."""
    global _config
    if _config is None:
        _config = HeavenConfig()
        _config.ensure_dirs()
        _warn_about_generated_secrets()
    return _config


def reload_config() -> HeavenConfig:
    """Force reload configuration from environment."""
    global _config
    _GENERATED_SECRETS.clear()
    _config = HeavenConfig()
    _config.ensure_dirs()
    _warn_about_generated_secrets()
    return _config


def _warn_about_generated_secrets() -> None:
    # Logged at DEBUG, not WARNING: a fresh CLI invocation is a new process, so a
    # WARNING here printed on *every* command and read as noise/alarm. The
    # actionable nudge lives where it matters instead, `heaven serve` warns
    # loudly at startup if HEAVEN_ADMIN_PASSWORD is unset, and `heaven doctor`
    # suggests `heaven init`. Use --debug (or HEAVEN_DEBUG=1) to see this.
    if not _GENERATED_SECRETS:
        return
    try:
        from heaven.utils.logger import get_logger
        log = get_logger("config")
        for k in _GENERATED_SECRETS:
            log.debug(f"{k} not set: generated a random value for this run only. "
                      "Set it explicitly (or run `heaven init`) for persistent installs.")
    except Exception:
        if os.environ.get("HEAVEN_DEBUG"):
            for k in _GENERATED_SECRETS:
                print(f"[heaven config] {k} not set: random value generated for this run only.")
