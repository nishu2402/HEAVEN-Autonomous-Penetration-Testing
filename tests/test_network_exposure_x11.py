"""Active confirmation of an X11 display server with access control disabled.

An X11 server on ports 6000-6005 (displays :0-:5) whose host-based access
control is off ("xhost +", or an X server started with no authority file)
accepts an unauthenticated connection, so any client on the network can keylog,
screenshot and inject input. The connection-setup request builder and the reply
classifier are pure, so correctness is proven on canned bytes with no socket,
exactly how the SNMP/IPMI/VNC/ZooKeeper byte helpers are tested; the decision
logic is then exercised through ``analyze_network_exposure`` with the thin socket
wrapper monkeypatched (the sandbox blocks binding a local mock server).

See heaven/recon/network_exposure.py (_probe_x11 and the 2h-x11 finding block).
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


def _x11f(res):
    return [f for f in res["findings"]
            if f["vuln_type"] == "x11_access_control_disabled"]


def _reply(status: int, major: int = 11) -> bytes:
    """An 8-byte X11 setup reply header: status, unused, major, minor, len."""
    return bytes([status, 0]) + struct.pack("<HHH", major, 0, 0)


# ── Pure builder / parser ─────────────────────────────────────────────────────

def test_setup_request_is_wellformed():
    req = ne._x11_connection_setup_bytes()
    assert len(req) == 12
    assert req[0] == 0x6C                                  # byte-order 'l'
    assert struct.unpack("<H", req[2:4])[0] == 11          # protocol-major 11
    assert struct.unpack("<H", req[4:6])[0] == 0           # minor 0
    assert struct.unpack("<H", req[6:8])[0] == 0           # auth-name length 0
    assert struct.unpack("<H", req[8:10])[0] == 0          # auth-data length 0


def test_success_reply_is_granted():
    assert ne._parse_x11_setup_reply(_reply(1)) == "granted"


def test_failed_and_authenticate_require_auth():
    assert ne._parse_x11_setup_reply(_reply(0)) == "auth-required"   # Failed
    assert ne._parse_x11_setup_reply(_reply(2)) == "auth-required"   # Authenticate


def test_wrong_major_version_is_not_x11():
    # A random service that echoes a 0x01 first byte but is not X11: the
    # major-version field does not read back as 11, so it is rejected.
    assert ne._parse_x11_setup_reply(_reply(1, major=0)) is None
    assert ne._parse_x11_setup_reply(_reply(1, major=99)) is None
    assert ne._parse_x11_setup_reply(b"\x01\x00\x00\x00\x00\x00\x00\x00") is None


def test_short_or_empty_reply_is_none():
    assert ne._parse_x11_setup_reply(b"\x01\x00\x0b\x00") is None     # < 8 bytes
    assert ne._parse_x11_setup_reply(b"") is None


# ── Decision logic through analyze_network_exposure ───────────────────────────

def test_x11_granted_emits_high_finding(monkeypatch):
    async def fake_x11(host, port, timeout=4.0):
        return "granted" if port == 6000 else None
    monkeypatch.setattr(ne, "_probe_x11", fake_x11)
    res = _run(ne.analyze_network_exposure(
        _net("10.0.0.5", [{"port": 6000, "service": "x11"}]),
        active_snmp=False, active_probes=True))
    x = _x11f(res)
    assert len(x) == 1
    assert x[0]["severity"] == "high"
    assert x[0]["typical_cvss"] == 8.2
    assert x[0]["evidence"]["proven"] is True
    assert x[0]["evidence"]["display"] == ":0"
    assert x[0]["evidence"]["access"] == "granted"


def test_x11_display_number_tracks_port(monkeypatch):
    async def fake_x11(host, port, timeout=4.0):
        return "granted"
    monkeypatch.setattr(ne, "_probe_x11", fake_x11)
    res = _run(ne.analyze_network_exposure(
        _net("10.0.0.5", [{"port": 6003, "service": "x11"}]),
        active_snmp=False, active_probes=True))
    x = _x11f(res)
    assert len(x) == 1 and x[0]["evidence"]["display"] == ":3"
    assert x[0]["target"] == "10.0.0.5:6003"


def test_x11_auth_required_is_not_flagged(monkeypatch):
    # The server required authorization: no unauthenticated access, no finding.
    async def fake_x11(host, port, timeout=4.0):
        return "auth-required"
    monkeypatch.setattr(ne, "_probe_x11", fake_x11)
    res = _run(ne.analyze_network_exposure(
        _net("10.0.0.5", [{"port": 6000, "service": "x11"}]),
        active_snmp=False, active_probes=True))
    assert _x11f(res) == []


def test_x11_non_x11_port_yields_nothing(monkeypatch):
    # The candidate port is probed but does not speak X11: suppressed.
    async def fake_x11(host, port, timeout=4.0):
        return None
    monkeypatch.setattr(ne, "_probe_x11", fake_x11)
    res = _run(ne.analyze_network_exposure(
        _net("10.0.0.5", [{"port": 6000, "service": "x11"}]),
        active_snmp=False, active_probes=True))
    assert _x11f(res) == []


def test_x11_not_probed_in_passive_mode(monkeypatch):
    # Passive scan (active_probes=False) must never open the X11 handshake.
    async def boom(host, port, timeout=4.0):
        raise AssertionError("X11 probe must not run in passive mode")
    monkeypatch.setattr(ne, "_probe_x11", boom)
    res = _run(ne.analyze_network_exposure(
        _net("10.0.0.5", [{"port": 6000, "service": "x11"}]),
        active_snmp=False, active_probes=False))
    assert _x11f(res) == []
