"""Network service exposure analyzer, turns a router/switch/host inventory into
findings (the fix for "scan a Cisco device → No findings recorded"), without
false positives on a hardened host. SNMP default-community probing is disabled
in these tests so nothing touches the network."""
from __future__ import annotations

import asyncio
import struct

from heaven.recon import network_exposure as nx
from heaven.devsecops.vuln_kb import enrich_finding


def _run(coro):
    return asyncio.run(coro)


def test_cisco_like_device_produces_findings():
    net = {"hosts": [{"ip": "192.168.1.1", "open_ports": [
        {"port": 23, "service": "telnet"},
        {"port": 80, "service": "http"},
        {"port": 443, "service": "https"},
        {"port": 161, "service": "snmp"},
        {"port": 4786, "service": "cisco-smi"},
        {"port": 22, "service": "ssh"},
    ]}]}
    res = _run(nx.analyze_network_exposure(net, active_snmp=False))
    types = {f["vuln_type"] for f in res["findings"]}
    assert "cleartext_service" in types          # telnet
    assert "snmp_exposed" in types               # snmp (probe off → exposed, not proven)
    assert "cisco_smart_install" in types        # SMI
    # every finding carries taxonomy after enrichment
    for f in res["findings"]:
        e = enrich_finding(f)
        assert e.get("cwe") and e.get("cvss_vector")


def test_hardened_host_has_no_false_positives():
    # Only SSH + HTTPS, no cleartext, no SNMP, no SMI.
    net = {"hosts": [{"ip": "10.0.0.5", "open_ports": [
        {"port": 22, "service": "ssh"},
        {"port": 443, "service": "https"},
    ]}]}
    res = _run(nx.analyze_network_exposure(net, active_snmp=False))
    assert res["findings"] == []


def test_ambiguous_service_name_does_not_trigger_cleartext():
    # A random service literally named "shell"/"login" on an unrelated port must
    # NOT be flagged (exact-token match only, never substring).
    net = {"hosts": [{"ip": "10.0.0.9", "open_ports": [
        {"port": 9999, "service": "someshell-thing"},
        {"port": 8443, "service": "https-alt"},
    ]}]}
    res = _run(nx.analyze_network_exposure(net, active_snmp=False))
    assert res["findings"] == []


def test_telnet_on_nonstandard_port_matched_by_service_name():
    net = {"hosts": [{"ip": "10.0.0.7", "open_ports": [
        {"port": 2323, "service": "telnet"},
    ]}]}
    res = _run(nx.analyze_network_exposure(net, active_snmp=False))
    assert any(f["vuln_type"] == "cleartext_service" for f in res["findings"])


def test_ftps_banner_gets_precise_wording_not_bald_cleartext_claim():
    """Regression (live www.certifiedhacker.com): port 21 fingerprinted as
    'Pure-FTPd (with SSL/TLS)' still produced the absolute 'FTP authenticates
    and transfers data in cleartext' text, contradicting the banner. The finding
    stays (plaintext is still accepted unless TLS is enforced) but is worded
    precisely and flags that TLS is advertised."""
    net = {"hosts": [{"ip": "198.51.100.5", "open_ports": [
        {"port": 21, "service": "ftp", "product": "Pure-FTPd",
         "banner": "(with SSL/TLS)"},
    ]}]}
    res = _run(nx.analyze_network_exposure(net, active_snmp=False,
                                           active_probes=False))
    ct = [f for f in res["findings"] if f["vuln_type"] == "cleartext_service"]
    assert len(ct) == 1
    f = ct[0]
    assert f["evidence"].get("tls_advertised") is True
    assert "advertises AUTH TLS" in f["description"]
    assert "transfers data in cleartext" not in f["description"]


def test_plain_ftp_keeps_cleartext_wording():
    # A plain FTP (no SSL/TLS in the banner) keeps the original absolute wording
    # and carries no tls_advertised marker.
    net = {"hosts": [{"ip": "198.51.100.6", "open_ports": [
        {"port": 21, "service": "ftp", "product": "ProFTPD", "version": "1.3.5"},
    ]}]}
    res = _run(nx.analyze_network_exposure(net, active_snmp=False,
                                           active_probes=False))
    ct = [f for f in res["findings"] if f["vuln_type"] == "cleartext_service"]
    assert len(ct) == 1
    assert "tls_advertised" not in ct[0]["evidence"]
    assert "cleartext" in ct[0]["description"].lower()


def test_backdoor_bind_shell_flagged_critical():
    # Metasploitable's 1524 "root shell" bind shell: the banner/label advertises
    # an unauthenticated shell, an unambiguous critical backdoor.
    net = {"hosts": [{"ip": "192.168.0.162", "open_ports": [
        {"port": 1524, "service": "bindshell",
         "product": "Metasploitable root shell",
         "banner": "Metasploitable root shell"},
    ]}]}
    res = _run(nx.analyze_network_exposure(net, active_snmp=False, active_probes=False))
    bd = [f for f in res["findings"] if f["vuln_type"] == "backdoor_shell"]
    assert bd and bd[0]["severity"] == "critical"
    assert enrich_finding(bd[0]).get("cwe")


def test_druby_and_java_rmi_exposed():
    net = {"hosts": [{"ip": "192.168.0.162", "open_ports": [
        {"port": 8787, "service": "drb", "product": "Ruby DRb RMI",
         "banner": "Ruby DRb RMI Ruby 1.8; path /usr/lib/ruby"},
        {"port": 1099, "service": "java-rmi", "product": "GNU Classpath grmiregistry",
         "banner": "GNU Classpath grmiregistry"},
    ]}]}
    res = _run(nx.analyze_network_exposure(net, active_snmp=False, active_probes=False))
    titles = {f["title"] for f in res["findings"]
              if f["vuln_type"] == "dangerous_service_exposed"}
    assert any("dRuby" in t for t in titles)
    assert any("RMI" in t for t in titles)
    sev = {f["title"]: f["severity"] for f in res["findings"]}
    assert any(v == "critical" for k, v in sev.items() if "dRuby" in k)  # RCE by design


def test_benign_shell_named_service_is_not_a_backdoor():
    # rsh (service "shell") is cleartext, NOT a backdoor; a banner that merely
    # mentions a /bin/sh path must not be mistaken for a live root shell.
    net = {"hosts": [{"ip": "10.0.0.11", "open_ports": [
        {"port": 514, "service": "shell", "banner": "netkit-rsh rexecd"},
        {"port": 7000, "service": "custom",
         "banner": "MyApp helper; interpreter at /bin/sh available"},
    ]}]}
    res = _run(nx.analyze_network_exposure(net, active_snmp=False, active_probes=False))
    assert not any(f["vuln_type"] == "backdoor_shell" for f in res["findings"])


def test_snmp_packet_is_well_formed_ber():
    pkt = nx._snmp_get_packet("public", 0x3039, nx.SYS_DESCR_OID)
    assert pkt[0] == 0x30            # outer SEQUENCE
    assert b"public" in pkt          # community string
    assert 0xA0 in pkt               # GetRequest-PDU tag
    # sysDescr OID bytes present in the varbind
    assert nx.SYS_DESCR_OID in pkt


def test_extract_sysdescr_requires_getresponse():
    # A packet without a GetResponse (0xA2) PDU is not a valid SNMP answer.
    assert nx._extract_sysdescr(b"\x30\x05not-snmp", nx.SYS_DESCR_OID) is None


# ── Active default-/weak-credential + NFS export probes ──────────────────────
# These are hermetic: the probe helpers that touch the network are monkeypatched
# so the tests never open a socket. They verify the wiring, severity, taxonomy,
# and, critically, the false-positive and stealth-gating discipline.

def _net(ip, *ports):
    return {"hosts": [{"ip": ip, "open_ports": [
        (p if isinstance(p, dict) else {"port": p[0], "service": p[1]})
        for p in ports]}]}


def _one(res, vuln_type):
    hits = [f for f in res["findings"] if f["vuln_type"] == vuln_type]
    assert len(hits) == 1, f"expected exactly one {vuln_type}, got {len(hits)}"
    return hits[0]


def _no_write_probe(monkeypatch):
    """Neutralise the live NFSv3 ACCESS probe so a test never opens a socket;
    the finding then falls back to its honest "undetermined" access mode."""
    async def _undet(host, dirpath, timeout=5.0):
        return None
    monkeypatch.setattr(nx, "_nfs_world_write_check", _undet)


def test_nfs_world_root_export_is_critical(monkeypatch):
    async def _fake(host, port=111, timeout=5.0):
        return [("/", ["*"])]
    monkeypatch.setattr(nx, "_nfs_exports", _fake)
    _no_write_probe(monkeypatch)
    net = _net("192.168.0.162", (111, "rpcbind"), (2049, "nfs"))
    res = _run(nx.analyze_network_exposure(net, active_snmp=True))
    f = _one(res, "nfs_export_exposed")
    assert f["severity"] == "critical"          # root filesystem exported world-wide
    assert f["typical_cvss"] == 9.1
    assert f["evidence"]["access_mode"] == "undetermined"
    assert "/" in f["evidence"]["world_exports"]
    assert enrich_finding(f).get("cwe") == "CWE-552"


def test_nfs_nonsensitive_world_export_is_high(monkeypatch):
    async def _fake(host, port=111, timeout=5.0):
        return [("/pub", ["*"])]
    monkeypatch.setattr(nx, "_nfs_exports", _fake)
    _no_write_probe(monkeypatch)
    res = _run(nx.analyze_network_exposure(
        _net("10.0.0.5", (2049, "nfs")), active_snmp=True))
    f = _one(res, "nfs_export_exposed")
    assert f["severity"] == "high"              # undetermined + non-sensitive
    assert f["typical_cvss"] == 7.5


def test_nfs_confirmed_world_write_is_critical(monkeypatch):
    # A read-only NFSv3 ACCESS probe that confirms anonymous WRITE promotes even a
    # non-sensitive path to critical and records the proof in the evidence.
    async def _fake(host, port=111, timeout=5.0):
        return [("/pub", ["*"])]
    async def _rw(host, dirpath, timeout=5.0):
        return "read-write"
    monkeypatch.setattr(nx, "_nfs_exports", _fake)
    monkeypatch.setattr(nx, "_nfs_world_write_check", _rw)
    res = _run(nx.analyze_network_exposure(
        _net("10.0.0.5", (2049, "nfs")), active_snmp=True))
    f = _one(res, "nfs_export_exposed")
    assert f["severity"] == "critical" and f["typical_cvss"] == 9.1
    assert f["evidence"]["access_mode"] == "read-write"
    assert f["evidence"]["writable_exports"] == "/pub"
    assert "write access" in f["description"]


def test_nfs_confirmed_readonly_is_downgraded(monkeypatch):
    # When ACCESS proves anonymous clients only get read (root_squash), a
    # non-sensitive share is medium, not high, accuracy over alarm.
    async def _fake(host, port=111, timeout=5.0):
        return [("/pub", ["*"])]
    async def _ro(host, dirpath, timeout=5.0):
        return "read-only"
    monkeypatch.setattr(nx, "_nfs_exports", _fake)
    monkeypatch.setattr(nx, "_nfs_world_write_check", _ro)
    res = _run(nx.analyze_network_exposure(
        _net("10.0.0.5", (2049, "nfs")), active_snmp=True))
    f = _one(res, "nfs_export_exposed")
    assert f["severity"] == "medium" and f["typical_cvss"] == 5.3
    assert f["evidence"]["access_mode"] == "read-only"


def test_nfs_readonly_sensitive_stays_high(monkeypatch):
    async def _fake(host, port=111, timeout=5.0):
        return [("/home", ["*"])]
    async def _ro(host, dirpath, timeout=5.0):
        return "read-only"
    monkeypatch.setattr(nx, "_nfs_exports", _fake)
    monkeypatch.setattr(nx, "_nfs_world_write_check", _ro)
    res = _run(nx.analyze_network_exposure(
        _net("10.0.0.5", (2049, "nfs")), active_snmp=True))
    f = _one(res, "nfs_export_exposed")
    assert f["severity"] == "high" and f["typical_cvss"] == 7.5


def test_nfs_host_restricted_export_is_not_flagged(monkeypatch):
    # An export shared only with specific hosts is normal, not a finding.
    async def _fake(host, port=111, timeout=5.0):
        return [("/srv/data", ["10.0.0.5", "10.0.0.6"])]
    monkeypatch.setattr(nx, "_nfs_exports", _fake)
    res = _run(nx.analyze_network_exposure(
        _net("10.0.0.5", (2049, "nfs")), active_snmp=True))
    assert not any(f["vuln_type"] == "nfs_export_exposed" for f in res["findings"])


def test_tomcat_manager_default_creds_flagged(monkeypatch):
    async def _fake(host, port, timeout=6.0):
        return {"username": "tomcat", "password_used": "tomcat",
                "url": f"http://{host}:{port}/manager/html", "status": 200,
                "manager_ui_confirmed": True}
    monkeypatch.setattr(nx, "_tomcat_manager_default_creds", _fake)
    res = _run(nx.analyze_network_exposure(
        _net("192.168.0.162", (8180, "http")), active_snmp=True))
    f = _one(res, "tomcat_manager_default_creds")
    assert f["severity"] == "critical" and f["typical_cvss"] == 9.8
    assert f["evidence"]["username"] == "tomcat"
    assert enrich_finding(f).get("cwe") == "CWE-1392"


def test_tomcat_probe_retries_cold_start_then_authenticates(monkeypatch):
    """The probe's own HTTP logic: a cold-start JVM whose first response times
    out must be retried (not silently dropped), and a default pair that returns
    200 with the Manager UI is reported. This is the Metasploitable-2 failure
    mode (an emulated Tomcat 5.5 whose first request is slow) that previously
    lost the required default-credential finding."""
    import aiohttp

    state = {"noauth": 0}
    MANAGER_UI = ("<html><title>/manager</title>"
                  "Tomcat Web Application Manager — List of applications</html>")

    class _Ctx:
        def __init__(self, resp=None, exc=None):
            self._resp, self._exc = resp, exc
        async def __aenter__(self):
            if self._exc:
                raise self._exc
            return self._resp
        async def __aexit__(self, *a):
            return False

    class _Resp:
        def __init__(self, status, headers=None, body=""):
            self.status, self.headers, self._body = status, headers or {}, body
        async def text(self):
            return self._body

    class _Session:
        async def __aenter__(self):
            return self
        async def __aexit__(self, *a):
            return False
        def get(self, url, auth=None):
            if auth is None:                 # initial challenge probe
                state["noauth"] += 1
                if state["noauth"] == 1:      # cold-start JVM: first call stalls
                    return _Ctx(exc=asyncio.TimeoutError())
                return _Ctx(_Resp(401, {"WWW-Authenticate": 'Basic realm="Tomcat Manager Application"'}))
            if (auth.login, auth.password) == ("tomcat", "tomcat"):
                return _Ctx(_Resp(200, body=MANAGER_UI))
            return _Ctx(_Resp(401))           # wrong default → still 401

    monkeypatch.setattr(aiohttp, "ClientSession",
                         lambda *a, **k: _Session())
    hit = _run(nx._tomcat_manager_default_creds("192.168.0.162", 8180))
    assert hit is not None, "the retry must recover the cold-start challenge"
    assert hit["username"] == "tomcat" and hit["password_used"] == "tomcat"
    assert hit["manager_ui_confirmed"] is True
    assert state["noauth"] == 2               # proves the one retry happened


def test_postgres_default_creds_flagged(monkeypatch):
    async def _fake(host, port=5432, timeout=6.0):
        return {"username": "postgres", "password_used": "postgres",
                "database": "template1", "server_version": "8.3.1"}
    monkeypatch.setattr(nx, "_postgres_default_creds", _fake)
    res = _run(nx.analyze_network_exposure(
        _net("192.168.0.162", (5432, "postgresql")), active_snmp=True))
    f = _one(res, "weak_db_credentials")
    assert f["severity"] == "critical" and f["typical_cvss"] == 9.8
    assert "8.3.1" in f["evidence"]["server_version"]


def test_mysql_default_creds_flagged(monkeypatch):
    # The Metasploitable default (root / blank) is the high-value case: it was a
    # silent false negative before this probe existed (PostgreSQL next to it was
    # caught, MySQL was not).
    async def _fake(host, port=3306, timeout=6.0):
        return {"username": "root", "password_used": "",
                "server_version": "5.0.51a-3ubuntu5"}
    monkeypatch.setattr(nx, "_mysql_default_creds", _fake)
    res = _run(nx.analyze_network_exposure(
        _net("192.168.0.162", (3306, "mysql")), active_snmp=True))
    f = _one(res, "weak_db_credentials")
    assert f["severity"] == "critical" and f["typical_cvss"] == 9.8
    assert "MySQL" in f["title"]
    assert f["evidence"]["username"] == "root"
    assert f["evidence"]["password"] == ""          # blank password preserved
    assert "5.0.51a" in f["evidence"]["server_version"]
    assert enrich_finding(f).get("cwe")             # taxonomy filled via the slug


def test_mysql_password_protected_produces_no_finding(monkeypatch):
    # A reachable MySQL we could NOT authenticate to must never be reported: only
    # an OK packet yields a finding, so a password-protected server is silent.
    async def _fake(host, port=3306, timeout=6.0):
        return None
    monkeypatch.setattr(nx, "_mysql_default_creds", _fake)
    res = _run(nx.analyze_network_exposure(
        _net("192.168.0.162", (3306, "mysql")), active_snmp=True))
    assert not any(f["vuln_type"] == "weak_db_credentials" for f in res["findings"])


def test_mysql_native_scramble_blank_and_nonblank():
    # Blank password -> the server's no-password path (empty token). A real
    # password -> a deterministic 20-byte mysql_native_password token that
    # changes with the salt.
    assert nx._mysql_native_scramble("", b"S" * 20) == b""
    tok = nx._mysql_native_scramble("root", b"S" * 20)
    assert len(tok) == 20 and tok == nx._mysql_native_scramble("root", b"S" * 20)
    assert nx._mysql_native_scramble("root", b"T" * 20) != tok


def test_mysql_greeting_parse_and_rejects_non_mysql():
    greeting = (
        bytes([10]) + b"5.0.51a-3ubuntu5\x00" + struct.pack("<I", 12345)
        + b"ABCDEFGH" + b"\x00" + struct.pack("<H", 0xF7FF) + bytes([33])
        + struct.pack("<H", 2) + struct.pack("<H", 0x0000) + bytes([21])
        + b"\x00" * 10 + b"IJKLMNOPQRST\x00")
    parsed = nx._parse_mysql_greeting(greeting)
    assert parsed is not None
    proto, ver, salt = parsed
    assert proto == 10 and ver == "5.0.51a-3ubuntu5"
    assert salt == b"ABCDEFGHIJKLMNOPQRST"          # auth part1 + part2, nul-trimmed
    # Non-MySQL greetings never parse -> the probe can never false-positive.
    assert nx._parse_mysql_greeting(b"\xff\x15\x04Host blocked") is None  # ERR packet
    assert nx._parse_mysql_greeting(b"\x16\x03\x01\x00\x50") is None      # TLS record
    assert nx._parse_mysql_greeting(b"") is None


def test_mysql_handshake_response_is_wellformed():
    resp = nx._build_mysql_handshake_response("root", "", b"A" * 20, 1)
    body_len = resp[0] | (resp[1] << 8) | (resp[2] << 16)
    assert body_len == len(resp) - 4                # 3-byte length + 1-byte seq
    assert resp[3] == 1                             # sequence id
    assert b"root\x00" in resp
    assert resp[-1] == 0                            # blank password -> 0-length token
    resp2 = nx._build_mysql_handshake_response("root", "secret", b"A" * 20, 1)
    assert resp2[-21] == 20                         # token length byte precedes 20 bytes


def test_vnc_no_auth_flagged_critical(monkeypatch):
    async def _fake(host, port=5900, timeout=6.0):
        return {"auth": "none"}
    monkeypatch.setattr(nx, "_vnc_weak_auth", _fake)
    res = _run(nx.analyze_network_exposure(
        _net("192.168.0.162", (5900, "vnc")), active_snmp=True))
    f = _one(res, "vnc_no_auth")
    assert f["severity"] == "critical"
    assert enrich_finding(f).get("cwe") == "CWE-306"


def test_vnc_weak_password_flagged_critical(monkeypatch):
    async def _fake(host, port=5900, timeout=6.0):
        return {"auth": "weak", "password_used": "password"}
    monkeypatch.setattr(nx, "_vnc_weak_auth", _fake)
    res = _run(nx.analyze_network_exposure(
        _net("192.168.0.162", (5900, "vnc")), active_snmp=True))
    f = _one(res, "vnc_weak_credentials")
    assert f["severity"] == "critical"
    assert f["evidence"]["password"] == "password"


def test_vnc_strong_password_produces_no_finding(monkeypatch):
    # A reachable VNC that we could NOT authenticate to must never be reported.
    async def _fake(host, port=5900, timeout=6.0):
        return None
    monkeypatch.setattr(nx, "_vnc_weak_auth", _fake)
    res = _run(nx.analyze_network_exposure(
        _net("192.168.0.162", (5900, "vnc")), active_snmp=True))
    assert not any(f["vuln_type"] in ("vnc_no_auth", "vnc_weak_credentials")
                   for f in res["findings"])


def _smb_fake(**fields):
    """Build an _smb_posture monkeypatch returning canned facts."""
    async def _fake(host, ports, timeout=18.0):
        return {"port": 445, **fields}
    return _fake


def test_smb_null_session_signing_and_smbv1_flagged(monkeypatch):
    # The Metasploitable Samba case: anonymous bind accepted (and lists custom
    # shares), signing not required, legacy SMBv1 dialect. All three were silent
    # false negatives in NETWORK mode (the SMB posture checks only ran in AD
    # mode against a domain controller).
    monkeypatch.setattr(nx, "_smb_posture", _smb_fake(
        null_session=True, signing_required=False, smbv1=True,
        dialect="NT LM 0.12", server_os="Unix", server_name="METASPLOITABLE",
        shares=["print$", "tmp", "opt", "IPC$", "ADMIN$"]))
    res = _run(nx.analyze_network_exposure(
        _net("192.168.0.162", (445, "microsoft-ds")), active_snmp=True))
    nullf = _one(res, "smb_null_session")
    # Medium: anonymous bind + share enumeration proven (anonymous READ is not
    # attempted, so severity is not inflated past what the probe proves).
    assert nullf["severity"] == "medium"
    # Host-level target (no port), matching the AD scanner's SMB findings so the
    # two dedup cleanly in a full scan.
    assert nullf["target"] == "192.168.0.162"
    assert nullf["evidence"]["non_default_shares"] == ["tmp", "opt"]
    assert nullf["evidence"]["proven"] is True
    signf = _one(res, "smb_signing_not_required")
    assert signf["severity"] == "medium"
    smb1f = _one(res, "smbv1_enabled")
    assert smb1f["severity"] == "medium"
    # On a non-Windows host EternalBlue/MS17-010 must NOT be claimed (that is a
    # Windows SMB bug; citing it on Unix Samba would be a false claim).
    assert "EternalBlue" not in smb1f["description"]
    assert "MS17-010" not in smb1f["description"]
    for f in (nullf, signf, smb1f):
        assert enrich_finding(f).get("cwe")          # taxonomy never blank


def test_smb_null_session_default_shares_only_is_medium(monkeypatch):
    # Only administrative shares visible -> anonymous enumeration, but no custom
    # data share exposed, so the null session is medium rather than high.
    monkeypatch.setattr(nx, "_smb_posture", _smb_fake(
        null_session=True, signing_required=True, smbv1=False,
        server_os="Windows Server 2019", shares=["IPC$", "ADMIN$", "C$"]))
    res = _run(nx.analyze_network_exposure(
        _net("10.0.0.5", (445, "microsoft-ds")), active_snmp=True))
    nullf = _one(res, "smb_null_session")
    assert nullf["severity"] == "medium"
    assert nullf["evidence"]["non_default_shares"] is None
    # Signing required + not SMBv1 -> no signing/smbv1 findings.
    assert not any(f["vuln_type"] in ("smb_signing_not_required", "smbv1_enabled")
                   for f in res["findings"])


def test_smb_hardened_host_produces_no_smb_findings(monkeypatch):
    # Anonymous bind refused, signing required, modern dialect -> nothing proven,
    # so no SMB posture finding at all (FP-safety).
    monkeypatch.setattr(nx, "_smb_posture", _smb_fake(
        null_session=False, signing_required=True, smbv1=False,
        dialect=0x0311, server_os="Windows Server 2022"))
    res = _run(nx.analyze_network_exposure(
        _net("10.0.0.6", (445, "microsoft-ds")), active_snmp=True))
    assert not any(f["vuln_type"].startswith("smb") or f["vuln_type"] == "smbv1_enabled"
                   for f in res["findings"])


def test_smb_smbv1_on_windows_cites_eternalblue(monkeypatch):
    # The SAME SMBv1 fact on a Windows host DOES warrant the MS17-010 reference.
    monkeypatch.setattr(nx, "_smb_posture", _smb_fake(
        null_session=False, signing_required=True, smbv1=True,
        dialect="NT LM 0.12", server_os="Windows 7 Professional 7601"))
    res = _run(nx.analyze_network_exposure(
        _net("10.0.0.7", (445, "microsoft-ds")), active_snmp=True))
    smb1f = _one(res, "smbv1_enabled")
    assert "MS17-010" in smb1f["description"]


def test_smb_posture_none_produces_no_finding(monkeypatch):
    # impacket unavailable / no SMB port answered -> probe returns None -> silent.
    async def _none(host, ports, timeout=18.0):
        return None
    monkeypatch.setattr(nx, "_smb_posture", _none)
    res = _run(nx.analyze_network_exposure(
        _net("10.0.0.8", (445, "microsoft-ds")), active_snmp=True))
    assert not any(f["vuln_type"] in ("smb_null_session", "smb_signing_not_required",
                                      "smbv1_enabled") for f in res["findings"])


def test_credential_probes_never_run_in_passive_mode(monkeypatch):
    # With active_probes off (stealthy profile), NONE of the credential/NFS/SMB
    # probes may be invoked, they must not touch the network at all.
    def _boom(*a, **k):
        raise AssertionError("active probe called in passive mode")
    for name in ("_nfs_exports", "_nfs_world_write_check",
                 "_tomcat_manager_default_creds",
                 "_postgres_default_creds", "_mysql_default_creds",
                 "_vnc_weak_auth", "_smb_posture"):
        monkeypatch.setattr(nx, name, _boom)
    net = _net("192.168.0.162", (111, "rpcbind"), (2049, "nfs"),
               (5432, "postgresql"), (3306, "mysql"),
               (5900, "vnc"), (8180, "http"), (445, "microsoft-ds"))
    res = _run(nx.analyze_network_exposure(net, active_snmp=False))
    active = {"nfs_export_exposed", "tomcat_manager_default_creds",
              "weak_db_credentials", "vnc_no_auth", "vnc_weak_credentials",
              "smb_null_session", "smb_signing_not_required", "smbv1_enabled"}
    assert not any(f["vuln_type"] in active for f in res["findings"])


def test_vnc_des_response_is_stable_and_warning_free():
    # Regression lock on the RFB VNC-auth DES (bit-reversed key, K1=K2=K3 triple
    # DES = single DES). Live-verified against a VNC server that accepted the
    # 'password' response; this pins the transform so it can't silently drift.
    import warnings
    chal = bytes(range(16))
    with warnings.catch_warnings():
        warnings.simplefilter("error")          # no CryptographyDeprecationWarning
        assert (nx._vnc_des_response("password", chal).hex()
                == "b866924125c8eebb9debc1db61c538e2")
        assert (nx._vnc_des_response("", chal).hex()
                == "491e890de9ace932838a49792f2213f3")


def test_rpc_record_has_full_authnull_cred_and_verf():
    # Guard the ONC-RPC framing bug that produced GARBAGE_ARGS: cred AND verf are
    # each an 8-byte AUTH_NULL, so a 0-arg call body is 24 (call header) + 16.
    rec = nx._rpc_record(100005, 1, 5)          # MOUNTPROC_EXPORT, no args
    body = rec[4:]                              # strip the record-marking header
    assert len(body) == 24 + 16


def test_auth_unix_credential_is_well_formed():
    # AUTH_UNIX cred (flavor 1) + AUTH_NULL verf. Body is 4-byte aligned so the
    # opaque length is exact; uid/gid 0 is what a `mount` sends by default.
    import struct
    cred = nx._auth_unix(uid=0, gid=0, machine=b"heaven")
    flavor, ln = struct.unpack(">II", cred[:8])
    assert flavor == 1                          # AUTH_UNIX / AUTH_SYS
    assert ln % 4 == 0 and 8 + ln <= len(cred)
    verf = cred[8 + ln:]
    assert verf == struct.pack(">II", 0, 0)     # AUTH_NULL verifier


def _access_reply(granted, with_attrs=True):
    """Build a record-marked, accepted NFSv3 ACCESS3resok reply carrying the
    given granted-rights bitmask (optionally preceded by a post_op_attr fattr3)."""
    import struct
    body = struct.pack(">III", 0x1234, 1, 0)                 # xid, REPLY, MSG_ACCEPTED
    body += struct.pack(">II", 0, 0)                         # AUTH_NULL verifier
    body += struct.pack(">I", 0)                             # accept_stat = SUCCESS
    body += struct.pack(">I", 0)                             # nfsstat3 = NFS3_OK
    if with_attrs:
        body += struct.pack(">I", 1) + b"\x00" * 84         # attrs_follow + fattr3
    else:
        body += struct.pack(">I", 0)                         # attrs_follow = false
    body += struct.pack(">I", granted)                       # ACCESS3resok.access
    return struct.pack(">I", 0x80000000 | len(body)) + body


def test_nfs_access_mode_parses_write_and_read(monkeypatch):
    # Feed a synthetic ACCESS reply through the real parser (record-marking +
    # fattr3 skip). MODIFY(0x04)|EXTEND(0x08) => read-write, else read-only.
    class _FakeReader:
        def __init__(self, data): self.buf = data
        async def readexactly(self, n):
            chunk, self.buf = self.buf[:n], self.buf[n:]
            return chunk

    class _FakeWriter:
        def write(self, *_): pass
        async def drain(self): pass
        def close(self): pass

    async def _open(host, port, timeout):
        return _FakeReader(_open.reply), _FakeWriter()
    monkeypatch.setattr(nx, "_open_reserved", _open)

    _open.reply = _access_reply(0x1f, with_attrs=True)      # RWXLD
    assert _run(nx._nfs_access_mode("h", 2049, b"fh", 2.0)) == "read-write"
    _open.reply = _access_reply(0x03, with_attrs=False)     # READ|LOOKUP only
    assert _run(nx._nfs_access_mode("h", 2049, b"fh", 2.0)) == "read-only"
