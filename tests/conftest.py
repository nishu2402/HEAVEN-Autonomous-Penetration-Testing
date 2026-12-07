"""Shared pytest fixtures + suite-wide isolation.

HEAVEN's CLI entrypoint (``heaven/cli/__init__.py``) calls
``load_dotenv(..., override=True)`` so that a developer's ``.env`` takes effect
for real ``heaven`` commands. Inside the test process, though, any CliRunner /
CLI-invoking test triggers that load and **mutates ``os.environ`` for the rest
of the process**, leaking a real ``.env`` LLM key into later tests. That makes
"no key → static fallback" assertions pass on CI (no ``.env`` key) but fail
locally in an order-dependent way once a developer configures a provider key.

The autouse fixture below clears the LLM provider env vars before every test so
key-presence is deterministic. Tests that need a key present set it themselves
via ``monkeypatch.setenv`` (which runs after this fixture), so they are
unaffected.
"""
from __future__ import annotations

import pytest

# Every env var that flips an AI layer from "static fallback" to "live LLM".
_LLM_ENV_VARS = (
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    # A keyed cloud primary now auto-fails-over to any OTHER cloud provider with a
    # key, so DeepSeek's key must be cleared too or a developer's ambient key would
    # make a "no fallback available" assertion non-deterministic.
    "DEEPSEEK_API_KEY",
    "HEAVEN_LLM_PROVIDER",
    "HEAVEN_LLM_MODEL",
    # Local-runtime endpoints. ``_auto_detect_provider`` keys off these (they are
    # keyless, so it checks the endpoint config, not a secret): HEAVEN_OLLAMA_HOST
    # selects "ollama", HEAVEN_LLM_BASE_URL selects "local". A developer who runs a
    # local Ollama has HEAVEN_OLLAMA_HOST in their ``.env``, so without clearing it
    # the gateway auto-adopts a provider and the "no provider configured" baseline
    # (gateway unavailable, provider == "") breaks on their machine while passing in
    # clean CI. Clear both for a deterministic, host-independent baseline; tests
    # that want a local provider opt back in with ``monkeypatch.setenv``.
    "HEAVEN_OLLAMA_HOST",
    "HEAVEN_LLM_BASE_URL",
)


@pytest.fixture(autouse=True)
def _isolate_llm_env(monkeypatch):
    """Guarantee no ambient/leaked LLM provider key is visible to a test unless
    that test sets one explicitly. Restored automatically after each test.

    Also pins the auto cloud→local fallback OFF so the suite never reaches a
    developer's live local Ollama when a primary call fails (which would make a
    breaker/failure assertion non-deterministic depending on host state). The
    auto-fallback tests opt back in with ``monkeypatch.setenv(..., "1")`` and stub
    the model probe, so they stay deterministic AND offline."""
    for var in _LLM_ENV_VARS:
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("HEAVEN_LLM_AUTO_FALLBACK", "0")
    # Never let a test spawn a real `ollama serve`: the gateway auto-starts a local
    # Ollama primary that isn't running (offline UX), gated by this switch. Off here
    # so the suite stays hermetic on a developer box that has Ollama installed.
    monkeypatch.setenv("HEAVEN_OLLAMA_AUTOSTART", "0")
    yield


@pytest.fixture(autouse=True)
def _disable_passive_osint(monkeypatch):
    """Keep the whole suite OFFLINE for passive OSINT enrichment by default.

    Passive enrichment (Shodan InternetDB + the endoflife.date EOL feed) is ON in
    production, but a unit test must never make an accidental outbound call: it is
    slow and non-deterministic (a live feed's answer depends on today's date, e.g.
    endoflife.date correctly reporting nginx 1.24 EOL). The kill-switch is set here
    so no test reaches the network unless it opts back in. The passive-intel /
    dynamic-EOL feature tests re-enable it (``monkeypatch.setenv(..., "0")``) and
    mock the network, so they stay deterministic AND offline. Restored per test."""
    monkeypatch.setenv("HEAVEN_NO_PASSIVE_INTEL", "1")
    yield


@pytest.fixture(autouse=True)
def _isolate_data_dir(tmp_path, monkeypatch):
    """Point HEAVEN's data dir, engagements, generated reports and the audit
    trail, at a per-test temp directory so the suite never writes into the
    repository's real ``./data/``. Previously report/audit writers used a
    CWD-relative ``data/`` default, so running the tests appended test entries
    into a developer's real audit log and littered ``data/`` with report files.

    Tests that need a specific data dir still override ``HEAVEN_DATA_DIR``
    themselves (e.g. test_replay_stealth_persistence), this only isolates the
    default. The config and audit-logger singletons are reset so the relocated
    dir takes effect immediately and does not leak across tests."""
    import heaven.config as cfg
    import heaven.security.audit as auditmod

    monkeypatch.setenv("HEAVEN_DATA_DIR", str(tmp_path / "heaven-data"))
    cfg._config = None
    auditmod._audit_logger = None
    yield
    cfg._config = None
    auditmod._audit_logger = None


@pytest.fixture(autouse=True)
def _isolate_knowledge_db(tmp_path, monkeypatch):
    """Point the cross-engagement knowledge graph at a per-test temp DB.

    ``heaven.ai.knowledge_graph`` defaults to a host-global ``~/.heaven/knowledge.db``
    (one file shared across engagements, by design). Any test that hits the
    ``/api/knowledge/*`` endpoints or the planner builds the process-wide singleton
    against that real file: it pollutes the developer's actual cross-engagement
    memory, and under the sandbox ``~`` is not writable, so ``get_knowledge_graph()``
    raises "unable to open database file" and the endpoint 500s. In a full run this
    hides (the first successful build caches the singleton); run alone, the knowledge
    tests fail outright. Redirect the DB to a writable temp path and reset the
    singleton so the relocation takes effect and never leaks across tests. Tests that
    construct ``KnowledgeGraph(db_path=...)`` directly are unaffected; one that wants a
    specific shared DB overrides ``HEAVEN_KNOWLEDGE_DB`` itself."""
    import heaven.ai.knowledge_graph as kg

    monkeypatch.setenv("HEAVEN_KNOWLEDGE_DB",
                       str(tmp_path / "heaven-data" / "knowledge.db"))
    kg._kg = None
    yield
    kg._kg = None


@pytest.fixture(autouse=True)
def _reset_cli_json_output():
    """Pin the CLI's global ``--json`` flag to OFF around every test.

    ``heaven.cli._helpers`` keeps a module-level ``_JSON_OUTPUT`` that the root
    ``--json`` option flips on. In a real ``heaven`` process that is set once per
    invocation, but every in-process CliRunner test shares the one global, so a
    test that runs ``heaven --json ...`` leaves JSON mode ON for the next CLI
    test, which then emits JSON instead of the human text its assertion expects.
    That is an order-dependent failure (e.g. test_seclists_provisioning's
    ``--json install-tools`` runs before test_settings' ``config test-llm`` text
    checks and breaks them). Reset to the human-text default so each test starts
    clean; a test that wants JSON opts in with its own ``--json`` invocation."""
    import heaven.cli._helpers as helpers

    helpers.set_json_output(False)
    yield
    helpers.set_json_output(False)
