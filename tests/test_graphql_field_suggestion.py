"""GraphQL field-suggestion schema recovery (the fallback when introspection is off).

Many GraphQL servers (graphql-js and the stacks that copy its validator) answer a
query for an unknown field with a "Did you mean" hint that names real schema
fields, for example::

    {"errors": [{"message": 'Cannot query field "xyz" on type "Query".
     Did you mean "user", "users", or "userById"?'}]}

An attacker walks the whole schema field by field off those hints even when
introspection is disabled (the "clairvoyance" technique). HEAVEN already reports
enabled introspection; this test covers the complementary gap: the schema leaking
through suggestions while introspection looks locked down.

The request builder and the reply parser are pure, so correctness is proven on
canned bytes with no socket, exactly how the other ``_gql_*`` helpers are tested.
The decision logic is then exercised through ``GraphQLScanner.test_field_suggestion``
with a fixed-payload session that mirrors a single GraphQL endpoint, the same mock
shape as ``test_api_introspection_fp.py``.

See heaven/vulnscan/api_scanner.py (GraphQLScanner.test_field_suggestion).
"""
from __future__ import annotations

import asyncio

from heaven.vulnscan import api_scanner as A
from heaven.vulnscan.api_scanner import GraphQLScanner


def _run(coro):
    return asyncio.run(coro)


class _Resp:
    def __init__(self, payload, status=200):
        self._payload = payload
        self.status = status
        self.headers = {"Content-Type": "application/json"}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def json(self, content_type=None):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload

    async def text(self):
        import json
        return json.dumps(self._payload)


class _Session:
    """Answers every POST with a fixed payload/status (models one endpoint)."""

    def __init__(self, payload, status=200):
        self._payload = payload
        self._status = status

    def post(self, endpoint, json=None, timeout=None):  # noqa: A002 - mirror aiohttp
        return _Resp(self._payload, self._status)


# ── Pure parser / builder ─────────────────────────────────────────────────────

def test_multi_suggestion_recovered_in_order():
    msg = ('Cannot query field "zzqlprobe9xq" on type "Query". '
           'Did you mean "user", "users", or "userById"?')
    assert A._parse_field_suggestions(
        {"errors": [{"message": msg}]}, "zzqlprobe9xq") == ["user", "users", "userById"]


def test_single_suggestion_recovered():
    assert A._parse_field_suggestions(
        {"errors": [{"message": 'Cannot query field "x" on type "Query". '
                                'Did you mean "me"?'}]}, "x") == ["me"]


def test_validation_error_without_hint_yields_nothing():
    # Suggestions disabled: the server confirms it is GraphQL but leaks no name.
    assert A._parse_field_suggestions(
        {"errors": [{"message": 'Cannot query field "x" on type "Query".'}]}, "x") == []


def test_non_graphql_bodies_yield_nothing():
    assert A._parse_field_suggestions({"error": "Not Found"}, "x") == []
    assert A._parse_field_suggestions("<html>404</html>", "x") == []
    assert A._parse_field_suggestions({"errors": []}, "x") == []
    assert A._parse_field_suggestions(None, "x") == []


def test_sentinel_is_never_reported_even_if_echoed():
    assert A._parse_field_suggestions(
        {"errors": [{"message": 'Did you mean "zzqlprobe9xq", "realField"?'}]},
        "zzqlprobe9xq") == ["realField"]


def test_suggestions_deduplicated_across_errors():
    body = {"errors": [
        {"message": 'Did you mean "node", "nodes"?'},
        {"message": 'Did you mean "node", "viewer"?'},
    ]}
    assert A._parse_field_suggestions(body, "x") == ["node", "nodes", "viewer"]


def test_probe_query_builders():
    assert A._field_probe_query("query", "SENT") == "query { SENT }"
    assert A._field_probe_query("mutation", "SENT") == "mutation { SENT }"
    # Any non-mutation root defaults to a query document.
    assert A._field_probe_query("whatever", "SENT") == "query { SENT }"


# ── Decision logic through test_field_suggestion ──────────────────────────────

def test_field_suggestion_leak_is_flagged():
    session = _Session({"errors": [{"message": (
        'Cannot query field "zzqlprobe9xq" on type "Query". '
        'Did you mean "user", "users", or "me"?')}]})
    findings = _run(GraphQLScanner.test_field_suggestion(session, "http://t"))
    assert len(findings) == 1, [f.to_dict() for f in findings]
    f = findings[0]
    assert f.vuln_type == "graphql_field_suggestion"
    assert f.severity == "medium"
    assert f.evidence["proven"] is True
    assert "user" in f.evidence["recovered_fields"]
    assert f.evidence["recovered_count"] >= 3
    assert f.cwe == "CWE-200"


def test_hardened_server_without_suggestions_is_not_flagged():
    # GraphQL confirmed (it names the type) but suggestions are stripped.
    session = _Session({"errors": [
        {"message": 'Cannot query field "zzqlprobe9xq" on type "Query".'}]})
    assert _run(GraphQLScanner.test_field_suggestion(session, "http://t")) == []


def test_non_graphql_endpoint_is_not_flagged():
    # A REST 404 that is not GraphQL: wrong status and no GraphQL error shape.
    session = _Session({"error": "Not Found"}, status=404)
    assert _run(GraphQLScanner.test_field_suggestion(session, "http://t")) == []


def test_non_json_reply_is_not_flagged():
    session = _Session(ValueError("not json"))
    assert _run(GraphQLScanner.test_field_suggestion(session, "http://t")) == []


# ── Wiring: the gap is closed (scan falls back when introspection is off) ──────

def test_scan_runs_field_suggestion_only_when_introspection_disabled(monkeypatch):
    monkeypatch.setattr(A, "HAS_AIOHTTP", True)

    class _CM:
        async def __aenter__(self):
            return object()

        async def __aexit__(self, *exc):
            return False

    monkeypatch.setattr(A, "_egress_cs", lambda: _CM())

    async def _none(*a, **k):
        return []

    # Introspection OFF -> the else branch must fire.
    monkeypatch.setattr(A.GraphQLScanner, "test_introspection", staticmethod(_none))
    for name in ("test_bola", "test_mass_assignment", "test_rate_limiting",
                 "test_api_key_leakage", "test_api_inventory",
                 "test_broken_authentication", "test_excessive_data_exposure",
                 "discover_spec_endpoints"):
        monkeypatch.setattr(A.RESTAPIScanner, name, staticmethod(_none))

    marker = {"called": 0}

    async def _fieldsug(session, url):
        marker["called"] += 1
        return [A.APIFinding(target=url, vuln_type="graphql_field_suggestion",
                             severity="medium", title="t", description="d")]

    monkeypatch.setattr(A.GraphQLScanner, "test_field_suggestion", staticmethod(_fieldsug))

    out = _run(A.APISecurityScanner().scan("http://t"))
    assert marker["called"] == 1
    assert any(f.vuln_type == "graphql_field_suggestion" for f in out)


def test_scan_skips_field_suggestion_when_introspection_enabled(monkeypatch):
    monkeypatch.setattr(A, "HAS_AIOHTTP", True)

    class _CM:
        async def __aenter__(self):
            return object()

        async def __aexit__(self, *exc):
            return False

    monkeypatch.setattr(A, "_egress_cs", lambda: _CM())

    async def _none(*a, **k):
        return []

    async def _intro(session, url):
        return [A.APIFinding(target=url, vuln_type="graphql_introspection",
                             severity="medium", title="i", description="i")]

    monkeypatch.setattr(A.GraphQLScanner, "test_introspection", staticmethod(_intro))
    monkeypatch.setattr(A.GraphQLScanner, "test_query_complexity", staticmethod(_none))
    monkeypatch.setattr(A.GraphQLScanner, "test_batching", staticmethod(_none))
    for name in ("test_bola", "test_mass_assignment", "test_rate_limiting",
                 "test_api_key_leakage", "test_api_inventory",
                 "test_broken_authentication", "test_excessive_data_exposure",
                 "discover_spec_endpoints"):
        monkeypatch.setattr(A.RESTAPIScanner, name, staticmethod(_none))

    marker = {"called": 0}

    async def _fieldsug(session, url):
        marker["called"] += 1
        return []

    monkeypatch.setattr(A.GraphQLScanner, "test_field_suggestion", staticmethod(_fieldsug))

    out = _run(A.APISecurityScanner().scan("http://t"))
    # Introspection already dumped the schema: suggestions would be noise.
    assert marker["called"] == 0
    assert any(f.vuln_type == "graphql_introspection" for f in out)
