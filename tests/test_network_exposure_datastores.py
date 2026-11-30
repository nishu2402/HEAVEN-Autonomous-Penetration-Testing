"""Active confirmation of no-auth datastores, JDWP and rsync in network exposure.

These detectors turn a port-presence inference (which both false-positives on an
auth-required instance and false-negatives on a non-standard port) into a
read-only protocol confirmation. The request builders and reply parsers are pure,
so correctness is proven on canned bytes with no socket, exactly how the
SNMP/IPMI/VNC byte helpers are tested; the decision logic is then exercised
through ``analyze_network_exposure`` with the thin socket wrappers monkeypatched
to canned outcomes (the sandbox blocks binding a local mock server).
"""
from __future__ import annotations

import asyncio
import struct

from heaven.recon import network_exposure as ne


def _run(coro):
    return asyncio.run(coro)


def _net(ip, ports):
    return {"hosts": [{"ip": ip, "host": ip,
                       "open_ports": [dict(p) for p in ports]}]}


def _dbf(res):
    fs = res.get("findings", []) if isinstance(res, dict) else res
    return [f for f in fs if f.get("vuln_type") == "database_exposed"]


# ── Pure builders / parsers ───────────────────────────────────────────────────

def test_redis_reply_classification():
    assert ne._parse_redis_reply(b"+PONG\r\n") == "unauth"
    assert ne._parse_redis_reply(
        b"+PONG\r\n$30\r\n# Server\r\nredis_version:7.2.0\r\n") == "unauth"
    assert ne._parse_redis_reply(b"-NOAUTH Authentication required.\r\n") == "auth"
    assert ne._parse_redis_reply(b"-ERR Client sent AUTH, but no password\r\n") == "auth"
    assert ne._parse_redis_reply(b"-WRONGPASS invalid username-password\r\n") == "auth"
    assert ne._parse_redis_reply(b"\x16\x03\x01\x00") == "unknown"   # a TLS hello
    assert ne._parse_redis_reply(b"") == "unknown"


def test_memcached_reply_is_version_or_none():
    assert ne._parse_memcached_reply(b"VERSION 1.6.21\r\n") == "1.6.21"
    assert ne._parse_memcached_reply(b"ERROR\r\n") is None
    assert ne._parse_memcached_reply(b"") is None


def test_mongo_listdatabases_message_is_wellformed_op_msg():
    msg = ne._mongo_listdatabases_msg()
    assert struct.unpack("<i", msg[:4])[0] == len(msg)          # messageLength
    assert struct.unpack("<i", msg[12:16])[0] == 2013           # OP_MSG opcode
    assert msg[16:20] == b"\x00\x00\x00\x00"                     # flagBits = 0
    assert msg[20:21] == b"\x00"                                 # section kind 0
    # int32 field listDatabases=1 and string field $db="admin" (len-prefixed BSON).
    assert b"\x10listDatabases\x00" + struct.pack("<i", 1) in msg
    assert b"\x02$db\x00" + struct.pack("<i", 6) + b"admin\x00" in msg


def test_mongo_reply_classification():
    assert ne._parse_mongo_reply(
        b'....."databases": [{"name":"admin"}], "totalSize": 32768....') == "unauth"
    ok_one = b"\x01ok\x00" + struct.pack("<d", 1.0)
    assert ne._parse_mongo_reply(b"hdr" + ok_one + b"tail") == "unauth"
    assert ne._parse_mongo_reply(
        b'... "errmsg": "command listDatabases requires authentication", '
        b'"code": 13, "codeName": "Unauthorized" ...') == "auth"
    assert ne._parse_mongo_reply(b"not a mongo frame") == "unknown"
    assert ne._parse_mongo_reply(b"") == "unknown"


def test_jdwp_handshake_echo():
    assert ne._jdwp_handshake_bytes() == b"JDWP-Handshake"
    assert ne._is_jdwp_handshake(b"JDWP-Handshake") is True
    assert ne._is_jdwp_handshake(b"JDWP-Handshake\x00\x00") is True
    assert ne._is_jdwp_handshake(b"HTTP/1.1 400 Bad Request") is False
    assert ne._is_jdwp_handshake(b"") is False


def test_rsync_greeting_and_module_parse():
    assert ne._parse_rsync_greeting(b"@RSYNCD: 31.0\n") == "31.0"
    assert ne._parse_rsync_greeting(b"@RSYNCD: 30\nmotd\n") == "30"
    assert ne._parse_rsync_greeting(b"SSH-2.0-OpenSSH_9.6\r\n") is None
    mods = ne._parse_rsync_modules(
        b"@RSYNCD: 31.0\nbackup\tNightly backups\nsrc\tSource tree\n@RSYNCD: EXIT\n")
    assert mods == ["backup", "src"]
    assert ne._parse_rsync_modules(b"@RSYNCD: 31.0\n@RSYNCD: EXIT\n") == []
    assert ne._rsync_hello_bytes("31.0") == b"@RSYNCD: 31.0\n"


def test_noauth_engine_matching():
    assert ne._noauth_engine_for(6379, "") == ("Redis", "redis")
    assert ne._noauth_engine_for(27017, "mongod") == ("MongoDB", "mongodb")
    # Non-standard port, matched by the exact nmap service token.
    assert ne._noauth_engine_for(7001, "redis") == ("Redis", "redis")
    # Cassandra is deliberately left to the passive inference.
    assert ne._noauth_engine_for(9042, "cassandra") is None
    assert ne._noauth_engine_for(80, "http") is None


# ── Decision logic through analyze_network_exposure (probes monkeypatched) ─────

def _patch_db(monkeypatch, mapping):
    async def fake(host, port, kind):
        return mapping.get(port)
    monkeypatch.setattr(ne, "_probe_datastore", fake)


def test_confirmed_unauth_is_proven_critical_any_network(monkeypatch):
    _patch_db(monkeypatch, {6379: "unauth"})
    # Internal host: a CONFIRMED unauthenticated datastore is still a finding.
    res = _run(ne.analyze_network_exposure(
        _net("10.0.0.5", [{"port": 6379, "service": "redis"}]),
        active_snmp=False, active_probes=True))
    db = _dbf(res)
    assert len(db) == 1 and db[0]["severity"] == "critical"
    assert db[0]["evidence"].get("unauth_confirmed") is True
    assert db[0]["evidence"].get("proven") is True
    assert db[0]["typical_cvss"] == 9.8
    assert "Unauthenticated Redis" in db[0]["title"]


def test_auth_required_downgrades_to_high_on_public_and_suppressed_internally(monkeypatch):
    _patch_db(monkeypatch, {27017: "auth"})
    pub = _dbf(_run(ne.analyze_network_exposure(
        _net("162.241.216.11", [{"port": 27017, "service": "mongodb"}]),
        active_snmp=False, active_probes=True)))
    assert len(pub) == 1 and pub[0]["severity"] == "high"        # the FP fix
    assert pub[0]["evidence"].get("auth_required") is True
    # Internal auth-required DB is expected reachability, not a finding.
    intern = _dbf(_run(ne.analyze_network_exposure(
        _net("10.1.2.3", [{"port": 27017, "service": "mongodb"}]),
        active_snmp=False, active_probes=True)))
    assert intern == []


def test_inconclusive_falls_back_to_inference_on_public_only(monkeypatch):
    _patch_db(monkeypatch, {6379: None})      # probe could not confirm the engine
    pub = _dbf(_run(ne.analyze_network_exposure(
        _net("162.241.216.11", [{"port": 6379, "service": "redis"}]),
        active_snmp=False, active_probes=True)))
    assert len(pub) == 1 and pub[0]["severity"] == "critical"
    assert pub[0]["confidence"] == 0.8 and "unauth_confirmed" not in pub[0]["evidence"]
    intern = _dbf(_run(ne.analyze_network_exposure(
        _net("10.0.0.9", [{"port": 6379, "service": "redis"}]),
        active_snmp=False, active_probes=True)))
    assert intern == []


def test_passive_path_still_infers_noauth_db_critical():
    # With active probes OFF the port-presence inference is unchanged (the
    # defer only applies when we can actively confirm).
    db = _dbf(_run(ne.analyze_network_exposure(
        _net("162.241.216.11", [{"port": 6379, "service": "redis"}]),
        active_snmp=False, active_probes=False)))
    assert len(db) == 1 and db[0]["severity"] == "critical"
    assert db[0]["evidence"].get("no_auth_by_default") is True


def test_jdwp_handshake_emits_rce_by_design(monkeypatch):
    async def fake_jdwp(host, port, timeout=4.0):
        return port == 8000
    monkeypatch.setattr(ne, "_probe_jdwp", fake_jdwp)
    res = _run(ne.analyze_network_exposure(
        _net("10.0.0.5", [{"port": 8000, "service": "http-alt"}]),
        active_snmp=False, active_probes=True))
    jd = [f for f in res["findings"]
          if f["vuln_type"] == "dangerous_service_exposed" and "JDWP" in f["title"]]
    assert len(jd) == 1 and jd[0]["severity"] == "critical"
    assert jd[0]["typical_cvss"] == 9.8 and jd[0]["evidence"].get("proven") is True


def test_jdwp_passive_label_match_without_active_probe():
    # nmap already named the service: flagged even with active probes off.
    out = ne._dangerous_service_findings(
        "10.0.0.5", {"open_ports": [{"port": 9001, "service": "jdwp"}]})
    jd = [f for f in out if "JDWP" in f["title"]]
    assert len(jd) == 1 and jd[0]["vuln_type"] == "dangerous_service_exposed"
    assert jd[0]["severity"] == "critical"


def test_rsync_anonymous_modules_emits_finding(monkeypatch):
    async def fake_rsync(host, port=873, timeout=5.0):
        return ["backup", "src"] if port == 873 else None
    monkeypatch.setattr(ne, "_probe_rsync", fake_rsync)
    res = _run(ne.analyze_network_exposure(
        _net("162.241.216.11", [{"port": 873, "service": "rsync"}]),
        active_snmp=False, active_probes=True))
    rs = [f for f in res["findings"] if f["vuln_type"] == "rsync_anonymous_access"]
    assert len(rs) == 1 and rs[0]["severity"] == "high"
    assert rs[0]["evidence"]["modules"] == ["backup", "src"]
    assert rs[0]["evidence"]["module_count"] == 2


def test_rsync_daemon_no_modules_is_medium(monkeypatch):
    async def fake_rsync(host, port=873, timeout=5.0):
        return []
    monkeypatch.setattr(ne, "_probe_rsync", fake_rsync)
    res = _run(ne.analyze_network_exposure(
        _net("10.0.0.5", [{"port": 873, "service": "rsync"}]),
        active_snmp=False, active_probes=True))
    rs = [f for f in res["findings"] if f["vuln_type"] == "rsync_anonymous_access"]
    assert len(rs) == 1 and rs[0]["severity"] == "medium"


def test_non_rsync_port_yields_nothing(monkeypatch):
    async def fake_rsync(host, port=873, timeout=5.0):
        return None
    monkeypatch.setattr(ne, "_probe_rsync", fake_rsync)
    res = _run(ne.analyze_network_exposure(
        _net("10.0.0.5", [{"port": 873, "service": "rsync"}]),
        active_snmp=False, active_probes=True))
    assert [f for f in res["findings"]
            if f["vuln_type"] == "rsync_anonymous_access"] == []


# ── ZooKeeper 4lw admin interface ─────────────────────────────────────────────

def _zkf(res):
    return [f for f in res["findings"] if f["vuln_type"] == "zookeeper_exposed"]


def test_zk_ruok_and_envi_parsers():
    assert ne._parse_zk_ruok(b"imok") is True
    assert ne._parse_zk_ruok(b"imok\n") is True
    assert ne._parse_zk_ruok(b"HTTP/1.1 400 Bad Request") is False
    assert ne._parse_zk_ruok(b"") is False
    envi = (b"Environment:\nzookeeper.version=3.8.0\nhost.name=zk1\n"
            b"java.version=17.0.1\nuser.name=zookeeper\n")
    parsed = ne._parse_zk_envi(envi)
    assert "zookeeper.version=3.8.0" in parsed and len(parsed) == 4
    # A non-ZooKeeper reply carries no Environment dump.
    assert ne._parse_zk_envi(b"random\nno=marker here") == []
    assert ne._parse_zk_envi(b"") == []


def test_zk_envi_dump_is_high(monkeypatch):
    async def fake_zk(host, port=2181, timeout=4.0):
        return {"ruok": True, "envi": ["zookeeper.version=3.8.0", "host.name=zk1"]}
    monkeypatch.setattr(ne, "_probe_zookeeper", fake_zk)
    res = _run(ne.analyze_network_exposure(
        _net("10.0.0.5", [{"port": 2181, "service": "zookeeper"}]),
        active_snmp=False, active_probes=True))
    zk = _zkf(res)
    assert len(zk) == 1 and zk[0]["severity"] == "high"
    assert zk[0]["typical_cvss"] == 7.5
    assert zk[0]["evidence"]["proven"] is True
    assert zk[0]["evidence"]["envi_count"] == 2


def test_zk_ruok_only_is_medium(monkeypatch):
    async def fake_zk(host, port=2181, timeout=4.0):
        return {"ruok": True, "envi": []}
    monkeypatch.setattr(ne, "_probe_zookeeper", fake_zk)
    res = _run(ne.analyze_network_exposure(
        _net("10.0.0.5", [{"port": 2181, "service": "zookeeper"}]),
        active_snmp=False, active_probes=True))
    zk = _zkf(res)
    assert len(zk) == 1 and zk[0]["severity"] == "medium"
    assert zk[0]["typical_cvss"] == 5.3


def test_zk_non_zookeeper_port_yields_nothing(monkeypatch):
    async def fake_zk(host, port=2181, timeout=4.0):
        return None            # ruok did not return imok
    monkeypatch.setattr(ne, "_probe_zookeeper", fake_zk)
    res = _run(ne.analyze_network_exposure(
        _net("10.0.0.5", [{"port": 2181, "service": "zookeeper"}]),
        active_snmp=False, active_probes=True))
    assert _zkf(res) == []


def test_zk_not_probed_in_passive_mode(monkeypatch):
    called = {"n": 0}

    async def fake_zk(host, port=2181, timeout=4.0):
        called["n"] += 1
        return {"ruok": True, "envi": ["x=y"]}
    monkeypatch.setattr(ne, "_probe_zookeeper", fake_zk)
    res = _run(ne.analyze_network_exposure(
        _net("10.0.0.5", [{"port": 2181, "service": "zookeeper"}]),
        active_snmp=False, active_probes=False))
    assert called["n"] == 0 and _zkf(res) == []
