"""Offline / air-gapped mode (``HEAVEN_OFFLINE``).

Proves the master switch does three things and nothing more:

  * every external-enrichment fetcher short-circuits with **zero egress** (a
    ``no_network`` guard turns any real socket connection into a test failure),
  * the AI gateway is forced onto a **local** provider and never a cloud one,
  * ``heaven doctor`` reports the offline posture.

And, just as importantly, that the DEFAULT (online) behaviour is unchanged: the
same calls reach out exactly as before when ``HEAVEN_OFFLINE`` is not set. The
switch is purely additive, online and offline both work.
"""

from __future__ import annotations

import os
import socket

import pytest

from heaven.net.online import ENV_VAR, is_offline, skip_if_offline


# ── guards / fixtures ────────────────────────────────────────────────────────
@pytest.fixture
def no_network(monkeypatch):
    """Make ANY real socket connection raise. Because every offline guard returns
    before a client is ever built, a test using this fixture proves the code path
    took no egress: if a connection were attempted, the test would fail loudly."""
    def _boom(*_a, **_k):
        raise AssertionError("offline mode attempted a network connection")

    monkeypatch.setattr(socket.socket, "connect", _boom, raising=False)
    monkeypatch.setattr(socket.socket, "connect_ex", _boom, raising=False)
    monkeypatch.setattr(socket, "create_connection", _boom, raising=False)
    monkeypatch.setattr(socket, "getaddrinfo", _boom, raising=False)


@pytest.fixture
def offline(monkeypatch):
    """Engage the air-gap master switch for one test."""
    monkeypatch.setenv(ENV_VAR, "1")


def _no_download(*_a, **_k):
    raise AssertionError("offline mode must not download anything")


# ── core switch ──────────────────────────────────────────────────────────────
def test_is_offline_default_false(monkeypatch):
    monkeypatch.delenv(ENV_VAR, raising=False)
    assert is_offline() is False


@pytest.mark.parametrize("val", ["1", "true", "TRUE", "Yes", "on", " on "])
def test_is_offline_truthy(monkeypatch, val):
    monkeypatch.setenv(ENV_VAR, val)
    assert is_offline() is True


@pytest.mark.parametrize("val", ["0", "false", "no", "off", "", "  ", "nope"])
def test_is_offline_falsy(monkeypatch, val):
    monkeypatch.setenv(ENV_VAR, val)
    assert is_offline() is False


def test_skip_if_offline(monkeypatch):
    monkeypatch.setenv(ENV_VAR, "1")
    assert skip_if_offline("feature") is True
    monkeypatch.setenv(ENV_VAR, "0")
    assert skip_if_offline("feature") is False


# ── config wiring ──────────────────────────────────────────────────────────────
def test_config_offline_derives_subconfigs(monkeypatch):
    monkeypatch.setenv(ENV_VAR, "1")
    from heaven.config import reload_config
    cfg = reload_config()
    assert cfg.offline is True
    assert cfg.mitre.offline_mode is True       # MITRE forced offline
    assert cfg.api.epss_enabled is False        # EPSS (FIRST.org) disabled


def test_config_online_default(monkeypatch):
    monkeypatch.delenv(ENV_VAR, raising=False)
    monkeypatch.delenv("HEAVEN_MITRE_OFFLINE", raising=False)
    monkeypatch.delenv("HEAVEN_EPSS_ENABLED", raising=False)
    from heaven.config import reload_config
    cfg = reload_config()
    assert cfg.offline is False
    assert cfg.mitre.offline_mode is False
    assert cfg.api.epss_enabled is True         # online default unchanged


def test_tools_dir_prepended_to_path(monkeypatch, tmp_path):
    # Let monkeypatch own PATH so its mutation by _apply_tools_dir is restored.
    monkeypatch.setenv("PATH", os.environ.get("PATH", ""))
    monkeypatch.setenv("HEAVEN_TOOLS_DIR", str(tmp_path))
    monkeypatch.setenv(ENV_VAR, "1")
    from heaven.config import reload_config
    reload_config()
    resolved = str(tmp_path)
    assert os.environ["PATH"].split(os.pathsep)[0] == resolved
    # Idempotent: a second build never duplicates the entry.
    reload_config()
    assert os.environ["PATH"].split(os.pathsep).count(resolved) == 1


# ── vulnscan fetchers (no egress offline) ────────────────────────────────────
async def test_nvd_offline_no_egress(offline, no_network):
    from heaven.vulnscan.nvd_client import NVDClient
    c = NVDClient()
    assert await c.load_kev_catalog() is None
    assert await c.search_by_cpe("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*") == []
    assert await c.enrich_epss(["CVE-2021-44228"]) == {}
    conn = await c.test_connectivity()
    assert conn["ok"] is False
    assert "offline" in conn["reason"].lower()


async def test_live_cve_feed_offline_no_egress(offline, no_network):
    from heaven.vulnscan.live_cve_feed import LiveCVEFeed
    assert await LiveCVEFeed().discover("nginx", "1.20.0") == []


async def test_osv_offline_no_egress(offline, no_network):
    from heaven.vulnscan.osv_client import OSVClient, Package
    pkgs = [Package(name="left-pad", version="1.0.0", ecosystem="npm")]
    assert await OSVClient().query(pkgs) == []


async def test_eol_endoflife_offline_no_egress(offline, no_network):
    # Only the dynamic endoflife.date call is gated; static EOL checks still run.
    from heaven.vulnscan.eol_scanner import _endoflife_lookup
    assert await _endoflife_lookup("nginx") == []


def test_dep_confusion_registry_disabled_offline(offline):
    from heaven.vulnscan.dep_confusion import RegistryClient
    assert RegistryClient().available is False


def test_dep_confusion_registry_enabled_online(monkeypatch):
    monkeypatch.delenv(ENV_VAR, raising=False)
    from heaven.vulnscan.dep_confusion import RegistryClient
    # httpx is a base dependency, so online the probe is available (guard is
    # conditional, not a blanket disable).
    assert RegistryClient().available is True


# ── MITRE fetchers ───────────────────────────────────────────────────────────
async def test_taxii_offline_uses_fallback(offline, no_network, tmp_path):
    from heaven.mitre.taxii_client import TAXIIClient
    data = await TAXIIClient(cache_dir=tmp_path).fetch_attack_data()
    assert data.get("offline") is True
    assert data.get("objects") == []


async def test_threat_intel_offline_keeps_snapshot(offline, no_network):
    from heaven.mitre.threat_intel import CISA_KEV_SNAPSHOT, ThreatIntelEngine
    eng = ThreatIntelEngine()
    await eng.fetch_kev_catalog()  # returns immediately, no CISA fetch
    # The bundled snapshot is retained (not wiped, not grown by a live pull).
    assert len(eng._kev_cache) == len(CISA_KEV_SNAPSHOT)


# ── passive OSINT / Shodan ───────────────────────────────────────────────────
def test_passive_intel_disabled_offline(offline):
    from heaven.recon.passive_intel import passive_intel_enabled
    assert passive_intel_enabled() is False


def test_passive_intel_enabled_online(monkeypatch):
    monkeypatch.delenv(ENV_VAR, raising=False)
    monkeypatch.delenv("HEAVEN_NO_PASSIVE_INTEL", raising=False)
    from heaven.recon.passive_intel import passive_intel_enabled
    assert passive_intel_enabled() is True


async def test_shodan_offline_no_egress(offline, no_network):
    from heaven.recon.shodan_recon import ShodanRecon
    s = ShodanRecon(api_key="dummy-key-present")
    assert s._has_key() is False           # key present but offline disables it
    assert await s.lookup_host("1.1.1.1") == {}
    assert await s.lookup_domain("example.com") == {}


# ── AI gateway: forced local offline, unchanged online ───────────────────────
def test_gateway_offline_defaults_to_ollama(offline, no_network):
    from heaven.ai.llm_gateway import LLMGateway
    gw = LLMGateway()
    assert gw.provider == "ollama"
    assert gw._is_local is True


def test_gateway_offline_overrides_cloud(offline, monkeypatch):
    monkeypatch.setenv("HEAVEN_LLM_PROVIDER", "anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    monkeypatch.setenv("HEAVEN_LLM_FALLBACK_PROVIDER", "openai")
    from heaven.ai.llm_gateway import LLMGateway
    gw = LLMGateway()
    assert gw.provider == "ollama"           # cloud choice overridden
    assert gw._is_local is True
    assert gw.fallback_provider == ""        # cloud fallback dropped
    assert gw._cloud_fallback_providers() == []


def test_gateway_offline_honors_local_endpoint(offline, monkeypatch):
    monkeypatch.setenv("HEAVEN_LLM_BASE_URL", "http://localhost:1234/v1")
    from heaven.ai.llm_gateway import LLMGateway
    gw = LLMGateway()
    assert gw.provider == "local"


def test_gateway_online_cloud_key_wins(monkeypatch):
    monkeypatch.delenv(ENV_VAR, raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "x")
    from heaven.ai.llm_gateway import LLMGateway
    gw = LLMGateway()
    assert gw.provider == "anthropic"        # online auto-detect unchanged


def test_gateway_fingerprint_tracks_offline():
    # The self-healing singleton must rebuild when HEAVEN_OFFLINE flips, or a
    # gateway built online would keep serving cloud after the switch is set.
    from heaven.ai import llm_gateway as gw
    assert "HEAVEN_OFFLINE" in gw._GATEWAY_ENV_KEYS


# ── CLI commands ─────────────────────────────────────────────────────────────
def test_update_cli_offline_skips(offline, monkeypatch):
    import heaven.cli.update as up
    # Offline must return before any remote work: boom if it reaches for one.
    monkeypatch.setattr(up, "find_repo_root", _no_download)
    monkeypatch.setattr(up, "check_for_update", _no_download)
    from click.testing import CliRunner
    res = CliRunner().invoke(up.update_cmd, [])
    assert res.exit_code == 0


def test_download_model_offline_uses_staged(offline, monkeypatch, tmp_path):
    import heaven.cli.train as tr
    monkeypatch.setattr(tr, "fetch_model", _no_download)
    model = tmp_path / "NVD_model.pkl"
    model.write_bytes(b"staged-model")
    from click.testing import CliRunner
    res = CliRunner().invoke(tr.download_model_cmd, ["--dest", str(model), "--no-verify"])
    assert res.exit_code == 0


def test_download_model_offline_missing_is_honest(offline, monkeypatch, tmp_path):
    import heaven.cli.train as tr
    monkeypatch.setattr(tr, "fetch_model", _no_download)
    dest = tmp_path / "absent" / "NVD_model.pkl"
    from click.testing import CliRunner
    res = CliRunner().invoke(tr.download_model_cmd, ["--dest", str(dest), "--no-verify"])
    assert res.exit_code == 0            # honest message, never a crash


# ── doctor posture ───────────────────────────────────────────────────────────
def test_doctor_reports_offline(offline, monkeypatch):
    import heaven.cli.status as st
    import heaven.utils.runtime_capabilities as rc
    # Skip the slow Playwright probe; the offline block is what we assert here.
    monkeypatch.setattr(rc, "runtime_capabilities", lambda *a, **k: [])
    monkeypatch.setattr(st, "resolve_engagement_name", lambda e: None)
    monkeypatch.setenv("HEAVEN_TOOLS_DIR", "/opt/heaven/tools")
    report = st._collect_status(None)
    assert report["offline"]["enabled"] is True
    assert report["offline"]["tools_dir"] == "/opt/heaven/tools"


def test_doctor_offline_off_by_default(monkeypatch):
    monkeypatch.delenv(ENV_VAR, raising=False)
    import heaven.cli.status as st
    import heaven.utils.runtime_capabilities as rc
    monkeypatch.setattr(rc, "runtime_capabilities", lambda *a, **k: [])
    monkeypatch.setattr(st, "resolve_engagement_name", lambda e: None)
    report = st._collect_status(None)
    assert report["offline"]["enabled"] is False


# ── AI gateway: a local Ollama primary starts its own server (offline UX) ─────
# conftest pins HEAVEN_OLLAMA_AUTOSTART off for hermeticity; these opt back in and
# stub local_llm so nothing real is ever spawned.
def _autostart_spy(monkeypatch, *, reachable, installed, started=True):
    """Stub local_llm so _ensure_local_primary_ready runs without a real daemon.
    Returns a list recording each start_ollama_server() wait_s."""
    from heaven.ai import local_llm
    calls: list[float] = []

    def _start(wait_s: float = 12.0) -> bool:
        calls.append(wait_s)
        return started

    monkeypatch.setattr(local_llm, "ollama_reachable", lambda timeout=2.0: reachable)
    monkeypatch.setattr(local_llm, "is_ollama_installed", lambda: installed)
    monkeypatch.setattr(local_llm, "start_ollama_server", _start)
    return calls


def test_ollama_autostart_enabled_default(monkeypatch):
    monkeypatch.delenv("HEAVEN_OLLAMA_AUTOSTART", raising=False)
    from heaven.ai.llm_gateway import _ollama_autostart_enabled
    assert _ollama_autostart_enabled() is True


def test_gateway_offline_autostarts_local_ollama(offline, monkeypatch):
    monkeypatch.setenv("HEAVEN_OLLAMA_AUTOSTART", "1")
    calls = _autostart_spy(monkeypatch, reachable=False, installed=True)
    from heaven.ai.llm_gateway import LLMGateway
    gw = LLMGateway()
    assert gw.provider == "ollama"
    gw._ensure_local_primary_ready()
    assert calls == [8.0]                # started once, bounded wait
    gw._ensure_local_primary_ready()     # one-shot guard: no second spawn
    assert calls == [8.0]


def test_gateway_autostart_disabled_switch(offline, monkeypatch):
    monkeypatch.setenv("HEAVEN_OLLAMA_AUTOSTART", "0")
    calls = _autostart_spy(monkeypatch, reachable=False, installed=True)
    from heaven.ai.llm_gateway import LLMGateway
    LLMGateway()._ensure_local_primary_ready()
    assert calls == []                   # switch off: never spawns


def test_gateway_autostart_skips_when_already_up(offline, monkeypatch):
    monkeypatch.setenv("HEAVEN_OLLAMA_AUTOSTART", "1")
    calls = _autostart_spy(monkeypatch, reachable=True, installed=True)
    from heaven.ai.llm_gateway import LLMGateway
    LLMGateway()._ensure_local_primary_ready()
    assert calls == []                   # already reachable: nothing to start


def test_gateway_autostart_not_for_local_endpoint(offline, monkeypatch):
    monkeypatch.setenv("HEAVEN_OLLAMA_AUTOSTART", "1")
    monkeypatch.setenv("HEAVEN_LLM_BASE_URL", "http://localhost:1234/v1")
    calls = _autostart_spy(monkeypatch, reachable=False, installed=True)
    from heaven.ai.llm_gateway import LLMGateway
    gw = LLMGateway()
    assert gw.provider == "local"        # operator-managed endpoint
    gw._ensure_local_primary_ready()
    assert calls == []                   # never spawn a server we do not own


# ── egress: no external IP-echo offline ───────────────────────────────────────
async def test_egress_confirm_offline(offline, no_network):
    from heaven.net import egress
    res = await egress.confirm_egress(timeout=1.0)
    assert res["via"] == "offline"
    assert res["ok"] is True             # nothing leaves, so nothing can leak
    assert res["public_ip"] is None


async def test_egress_baseline_ip_offline_none(offline, no_network, monkeypatch):
    from heaven.net import egress
    monkeypatch.setattr(egress, "_baseline_ip", None, raising=False)
    assert await egress.baseline_ip(timeout=1.0) is None


# ── cloud bucket enumeration is skipped offline (needs the internet) ──────────
async def test_cloud_scanner_offline_skips(offline, no_network):
    from heaven.vulnscan.cloud_scanner import CloudStorageScanner
    res = await CloudStorageScanner().scan("example.com")
    assert res.success is False
    assert "offline" in (res.error or "").lower()


# ── credentialed cloud IAM audits skip offline (public cloud needs network) ───
def test_cloud_iam_aws_skips_offline(offline):
    from heaven.recon.cloud_iam import audit_aws_iam
    res = audit_aws_iam()
    assert res["authenticated"] is False
    assert "offline" in (res.get("skipped_reason") or "").lower()


def test_cloud_iam_aws_honors_local_endpoint_offline(offline):
    # A LOCAL AWS-compatible endpoint (LocalStack) stays reachable offline, so the
    # audit must NOT short-circuit on the offline switch; it proceeds and fails only
    # on credentials/SDK, never with the offline skip reason.
    from heaven.recon.cloud_iam import audit_aws_iam
    res = audit_aws_iam(endpoint_url="http://127.0.0.1:4566")
    assert "offline" not in (res.get("skipped_reason") or "").lower()


@pytest.mark.parametrize("fn_name", ["audit_gcp_iam", "audit_azure_iam"])
def test_cloud_iam_gcp_azure_skip_offline(offline, fn_name):
    import heaven.recon.cloud_iam as ci
    res = getattr(ci, fn_name)()
    assert res["authenticated"] is False
    assert "offline" in (res.get("skipped_reason") or "").lower()


# ── doctor: a bundled Ollama model store is surfaced (zero-network AI ready) ──
def test_doctor_reports_bundled_ollama_model_store(offline, monkeypatch, capsys):
    """With OLLAMA_MODELS set (the installer wires it when a model store ships in
    the bundle), doctor records it and the Local AI line says a store is staged."""
    import heaven.cli.status as st
    import heaven.utils.runtime_capabilities as rc
    from heaven.ai import local_llm
    monkeypatch.setattr(rc, "runtime_capabilities", lambda *a, **k: [])
    monkeypatch.setattr(st, "resolve_engagement_name", lambda e: None)
    # The offline launcher sets HEAVEN_LLM_PROVIDER=ollama; match it so doctor takes
    # the Ollama status path (not the generic "local endpoint" one).
    monkeypatch.setenv("HEAVEN_LLM_PROVIDER", "ollama")
    # Ollama installed (bundled shim on PATH) but server not yet started.
    monkeypatch.setattr(local_llm, "is_ollama_installed", lambda: True)
    monkeypatch.setattr(local_llm, "ollama_reachable", lambda timeout=2.0: False)
    monkeypatch.setattr(local_llm, "list_models", lambda timeout=3.0: [])
    monkeypatch.setenv("OLLAMA_MODELS", "/opt/heaven/ollama-models")
    report = st._collect_status(None)
    assert report["offline"]["ollama_models"] == "/opt/heaven/ollama-models"
    st._render_pretty(report)
    captured = capsys.readouterr()
    # Collapse whitespace: rich may wrap the line across the console width.
    normalized = " ".join((captured.out + captured.err).split())
    assert "model store staged" in normalized


def test_doctor_no_bundled_model_store_by_default(offline, monkeypatch):
    import heaven.cli.status as st
    import heaven.utils.runtime_capabilities as rc
    monkeypatch.setattr(rc, "runtime_capabilities", lambda *a, **k: [])
    monkeypatch.setattr(st, "resolve_engagement_name", lambda e: None)
    monkeypatch.delenv("OLLAMA_MODELS", raising=False)
    report = st._collect_status(None)
    assert report["offline"]["ollama_models"] is None


# ── offline-bundle scripts: the "needs nothing pre-installed" contract ────────
# Cheap text guards so the zero-prerequisite install path (bundled portable Python
# + bundled Ollama runtime) can't silently regress out of the shell installers.
import pathlib  # noqa: E402

_SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "scripts"


def test_offline_installer_prefers_bundled_python():
    sh = (_SCRIPTS / "offline_install.sh").read_text()
    assert "python/bin/python3" in sh and "no system Python required" in sh
    ps1 = (_SCRIPTS / "offline_install.ps1").read_text()
    assert "python\\python.exe" in ps1


def test_offline_builder_stages_portable_python():
    for name in ("build_offline_bundle.sh", "build_offline_bundle.ps1"):
        text = (_SCRIPTS / name).read_text()
        assert "python-build-standalone" in text, name
    assert "install_only" in (_SCRIPTS / "build_offline_bundle.sh").read_text()


def test_offline_installer_clears_quarantine_and_motw():
    assert "com.apple.quarantine" in (_SCRIPTS / "offline_install.sh").read_text()
    assert "Unblock-File" in (_SCRIPTS / "offline_install.ps1").read_text()


def test_offline_scripts_wire_bundled_ollama():
    assert "ollama-runtime" in (_SCRIPTS / "build_offline_bundle.sh").read_text()
    assert "ollama-runtime" in (_SCRIPTS / "build_offline_bundle.ps1").read_text()
    assert "OLLAMA_MODELS=" in (_SCRIPTS / "offline_install.sh").read_text()
