"""Regression tests for the local-LLM providers (ollama / local) + streaming +
hybrid fallback added to heaven/ai/llm_gateway.py.

All mocked, no real Ollama server or network call. Pins:
  * ollama/local providers select, resolve their base URL, and are keyless-available;
  * _call_local parses the OpenAI-compatible shape and raises a distinct
    'unreachable' error when the endpoint is down (so complete() fails fast);
  * the singleton fingerprint tracks the new env vars;
  * hybrid fallback kicks in only when configured and the primary result is bad;
  * stream() falls back to a single chunk when native streaming errors, and
    _stream_local parses SSE deltas.
"""
from __future__ import annotations

import pytest

from heaven.ai.llm_gateway import (
    LLMGateway,
    LLMProviderError,
    LLMRequest,
    LLMResponse,
    _JSON_REPAIR_NUDGE,
    _env_fingerprint,
    _local_base_url,
)


# ── fakes ──────────────────────────────────────────────────────────────────
class _Resp:
    def __init__(self, data):
        self._data = data

    def json(self):
        return self._data

    def raise_for_status(self):
        pass


class _Client:
    def __init__(self, resp=None, exc=None):
        self._resp, self._exc = resp, exc

    def post(self, url, json=None):
        if self._exc:
            raise self._exc
        return self._resp


def _bare(provider="ollama", model="qwen2.5:7b", base="http://localhost:11434/v1"):
    gw = LLMGateway.__new__(LLMGateway)
    gw.provider = provider
    gw.model = model
    gw._local_base = base
    gw._is_local = True
    return gw


# ── base-url resolution ─────────────────────────────────────────────────────
def test_ollama_base_url_default(monkeypatch):
    monkeypatch.delenv("HEAVEN_OLLAMA_HOST", raising=False)
    assert _local_base_url("ollama") == "http://localhost:11434/v1"


def test_ollama_base_url_env_and_trailing_slash(monkeypatch):
    monkeypatch.setenv("HEAVEN_OLLAMA_HOST", "http://box:11434/")
    assert _local_base_url("ollama") == "http://box:11434/v1"


def test_local_base_url_from_env(monkeypatch):
    monkeypatch.setenv("HEAVEN_LLM_BASE_URL", "http://host:1234/v1/")
    assert _local_base_url("local") == "http://host:1234/v1"


# ── keyless availability + config gates ─────────────────────────────────────
def test_ollama_is_keyless_available():
    gw = LLMGateway(provider="ollama", model="qwen2.5:7b")
    assert gw.available and gw._is_local
    assert gw._local_base.endswith("/v1")


def test_local_requires_base_url(monkeypatch):
    monkeypatch.delenv("HEAVEN_LLM_BASE_URL", raising=False)
    gw = LLMGateway(provider="local", model="m")
    assert not gw.available and "endpoint" in (gw._init_error or "")


def test_local_requires_model(monkeypatch):
    monkeypatch.setenv("HEAVEN_LLM_BASE_URL", "http://host/v1")
    gw = LLMGateway(provider="local", model="")
    assert not gw.available and "model" in (gw._init_error or "")


# ── _call_local: parse + unreachable ────────────────────────────────────────
def test_call_local_parses_openai_shape():
    gw = _bare()
    gw._client = _Client(resp=_Resp({
        "choices": [{"message": {"content": "hello world"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 7, "completion_tokens": 3},
    }))
    r = gw._call_local("hi", "sys", LLMRequest(prompt="hi"))
    assert r.text == "hello world"
    assert r.input_tokens == 7 and r.output_tokens == 3 and r.error is None


def test_call_local_unreachable_raises_clear_error():
    import httpx
    gw = _bare()
    gw._client = _Client(exc=httpx.ConnectError("Connection refused"))
    with pytest.raises(LLMProviderError) as ei:
        gw._call_local("hi", None, LLMRequest(prompt="hi"))
    assert "unreachable" in str(ei.value).lower()


@pytest.mark.parametrize("msg, expected", [
    ("Connection refused", True),
    ("connection reset by peer", True),
    ("read timeout", True),
    ("nodename nor servname provided", True),
    ("quota exceeded", False),
    ("bad request", False),
])
def test_is_local_unreachable_classifier(msg, expected):
    assert LLMGateway._is_local_unreachable(RuntimeError(msg)) is expected


# ── singleton fingerprint tracks the new env vars ───────────────────────────
def test_fingerprint_tracks_local_env_vars(monkeypatch):
    for k in ("HEAVEN_OLLAMA_HOST", "HEAVEN_LLM_BASE_URL", "HEAVEN_LLM_FALLBACK_PROVIDER"):
        monkeypatch.delenv(k, raising=False)
    base = _env_fingerprint()
    monkeypatch.setenv("HEAVEN_OLLAMA_HOST", "http://newhost:11434")
    f1 = _env_fingerprint()
    assert f1 != base
    monkeypatch.setenv("HEAVEN_LLM_FALLBACK_PROVIDER", "gemini")
    f2 = _env_fingerprint()
    assert f2 != f1
    monkeypatch.setenv("HEAVEN_LLM_BASE_URL", "http://host/v1")
    assert _env_fingerprint() != f2


# ── hybrid fallback ─────────────────────────────────────────────────────────
def _fallback_primary(fallback_provider):
    gw = LLMGateway.__new__(LLMGateway)
    gw.provider = "ollama"
    gw.model = "m"
    gw._allow_fallback = True
    gw.fallback_provider = fallback_provider
    gw._fallback_gw = None
    gw._complete_once = lambda req: LLMResponse(
        text="", provider="ollama", model="m", error="local LLM unreachable")
    return gw


def test_hybrid_fallback_used_when_primary_fails():
    gw = _fallback_primary("gemini")
    fb = LLMGateway.__new__(LLMGateway)
    fb.provider, fb.model, fb._client = "gemini", "g", object()
    fb.complete = lambda req: LLMResponse(text="from fallback", provider="gemini", model="g")
    gw._get_fallback_gateway = lambda: fb
    r = gw.complete(LLMRequest(prompt="x"))
    assert r.text == "from fallback" and r.provider == "gemini"


def test_no_fallback_when_unconfigured():
    gw = _fallback_primary("")   # no fallback provider set
    r = gw.complete(LLMRequest(prompt="x"))
    assert not r.ok() and "unreachable" in (r.error or "")


# ── auto cloud→local fallback (zero-config) ─────────────────────────────────────
def _cloud_primary(monkeypatch, *, models, allow=True, auto="1"):
    """A keyed cloud primary (gemini) that fails every call, with the local-model
    probe stubbed. ``models`` is what `local_llm.list_models` returns."""
    from heaven.ai import local_llm
    monkeypatch.setattr(local_llm, "list_models", lambda timeout=2.0: list(models))
    # Keep this path hermetic: the fallback starts a down Ollama daemon only when
    # one is installed, so default both probes to "not installed / never spawn".
    # A test that wants the auto-start branch overrides these itself.
    monkeypatch.setattr(local_llm, "is_ollama_installed", lambda: False)

    def _no_serve(wait_s: float = 8.0) -> bool:
        raise AssertionError("start_ollama_server must not run in this path")

    monkeypatch.setattr(local_llm, "start_ollama_server", _no_serve)
    monkeypatch.setenv("HEAVEN_LLM_AUTO_FALLBACK", auto)
    monkeypatch.delenv("HEAVEN_LLM_FALLBACK_PROVIDER", raising=False)
    gw = LLMGateway.__new__(LLMGateway)
    gw.provider, gw.model = "gemini", "gemini-2.0"
    gw._is_local = False
    gw._client = object()                 # a configured, initialized cloud client
    gw._allow_fallback = allow
    gw.fallback_provider = ""
    gw._fallback_gw = None
    gw._auto_fallback_resolved = False
    gw._auto_fallback_provider = ""
    gw._complete_once = lambda req: LLMResponse(
        text="", provider="gemini", model="gemini-2.0",
        error="provider cooling down: skipping LLM call (after: 429 quota)")
    return gw


def test_auto_local_fallback_when_cloud_quota_exhausted(monkeypatch):
    """A keyed cloud primary with no explicit fallback transparently uses a
    reachable local model when its own call fails (e.g. free-tier quota)."""
    gw = _cloud_primary(monkeypatch, models=["qwen2.5:7b"])
    fb = LLMGateway.__new__(LLMGateway)
    fb.provider, fb.model, fb._client = "ollama", "qwen2.5:7b", object()
    fb.complete = lambda req: LLMResponse(text="local answer", provider="ollama", model="qwen2.5:7b")
    monkeypatch.setattr(gw, "_get_fallback_gateway", lambda: fb)
    assert gw._auto_local_fallback() == "ollama"
    assert gw.has_usable_fallback() is True
    r = gw.complete(LLMRequest(prompt="x"))
    assert r.ok() and r.provider == "ollama" and r.text == "local answer"


def test_auto_local_fallback_noop_without_local_model(monkeypatch):
    """No reachable local model → no auto fallback, identical to today's degrade."""
    gw = _cloud_primary(monkeypatch, models=[])
    assert gw._auto_local_fallback() == ""
    assert gw.has_usable_fallback() is False
    r = gw.complete(LLMRequest(prompt="x"))
    assert not r.ok()


def test_auto_local_fallback_disabled_by_env(monkeypatch):
    """HEAVEN_LLM_AUTO_FALLBACK=0 keeps the gateway strictly single-provider even
    when a local model is reachable."""
    gw = _cloud_primary(monkeypatch, models=["qwen2.5:7b"], auto="0")
    assert gw._auto_local_fallback() == ""
    assert gw.has_usable_fallback() is False


def _cloud_primary_bare(monkeypatch):
    """A keyed cloud primary built for the auto-start cases: the caller stubs the
    local_llm probes itself, so this only wires the gateway fields."""
    monkeypatch.setenv("HEAVEN_LLM_AUTO_FALLBACK", "1")
    monkeypatch.delenv("HEAVEN_LLM_FALLBACK_PROVIDER", raising=False)
    gw = LLMGateway.__new__(LLMGateway)
    gw.provider, gw.model, gw._is_local, gw._client = "gemini", "g", False, object()
    gw._allow_fallback = True
    gw.fallback_provider = ""
    gw._fallback_gw = None
    gw._auto_fallback_resolved = False
    gw._auto_fallback_provider = ""
    gw._auto_fallback_model = ""
    return gw


def test_auto_local_fallback_starts_installed_but_down_ollama(monkeypatch):
    """Zero-headache: Ollama is installed with a model pulled but its daemon is
    down. The fallback must start the server once and then adopt the local model,
    instead of degrading to the non-LLM path with a capable model sitting idle."""
    from heaven.ai import local_llm
    state = {"up": False}
    calls = {"start": 0, "probes": 0}

    def _list_models(timeout=2.0):
        calls["probes"] += 1
        return ["qwen2.5:7b"] if state["up"] else []

    def _start(wait_s=8.0):
        calls["start"] += 1
        state["up"] = True            # the daemon comes up and now serves models
        return True

    monkeypatch.setattr(local_llm, "list_models", _list_models)
    monkeypatch.setattr(local_llm, "is_ollama_installed", lambda: True)
    monkeypatch.setattr(local_llm, "start_ollama_server", _start)

    gw = _cloud_primary_bare(monkeypatch)
    assert gw._auto_local_fallback() == "ollama"
    assert gw._auto_fallback_model == "qwen2.5:7b"
    assert calls["start"] == 1          # started exactly once
    assert calls["probes"] == 2         # one probe, then re-probe after start


def test_auto_local_fallback_graceful_when_server_wont_start(monkeypatch):
    """If the down daemon cannot be started, the fallback degrades cleanly to no
    local provider rather than raising or hanging."""
    from heaven.ai import local_llm
    monkeypatch.setattr(local_llm, "list_models", lambda timeout=2.0: [])
    monkeypatch.setattr(local_llm, "is_ollama_installed", lambda: True)
    monkeypatch.setattr(local_llm, "start_ollama_server", lambda wait_s=8.0: False)

    gw = _cloud_primary_bare(monkeypatch)
    assert gw._auto_local_fallback() == ""


def test_auto_local_fallback_no_start_when_ollama_absent(monkeypatch):
    """When Ollama is not installed, the fallback never attempts to spawn a
    server; it degrades exactly as before."""
    from heaven.ai import local_llm
    monkeypatch.setattr(local_llm, "list_models", lambda timeout=2.0: [])
    monkeypatch.setattr(local_llm, "is_ollama_installed", lambda: False)

    def _no_serve(wait_s=8.0):
        raise AssertionError("must not start a server when ollama is not installed")

    monkeypatch.setattr(local_llm, "start_ollama_server", _no_serve)
    gw = _cloud_primary_bare(monkeypatch)
    assert gw._auto_local_fallback() == ""


def test_auto_fallback_enabled_accepts_catalog_values(monkeypatch):
    """The on/off choices surfaced in the Settings catalog map to the parser."""
    from heaven.ai.llm_gateway import _auto_fallback_enabled
    for val, expected in (("off", False), ("0", False), ("no", False), ("false", False),
                          ("on", True), ("1", True), ("", True)):
        monkeypatch.setenv("HEAVEN_LLM_AUTO_FALLBACK", val)
        assert _auto_fallback_enabled() is expected, val
    monkeypatch.delenv("HEAVEN_LLM_AUTO_FALLBACK", raising=False)
    assert _auto_fallback_enabled() is True   # default on when unset


def test_explicit_fallback_wins_over_auto(monkeypatch):
    """An explicit HEAVEN_LLM_FALLBACK_PROVIDER is honoured without probing local."""
    from heaven.ai import local_llm

    def _boom(timeout=2.0):
        raise AssertionError("local probe must not run when an explicit fallback is set")

    monkeypatch.setattr(local_llm, "list_models", _boom)
    gw = LLMGateway.__new__(LLMGateway)
    gw.provider, gw.model, gw._is_local, gw._client = "gemini", "g", False, object()
    gw._allow_fallback = True
    gw.fallback_provider = "anthropic"
    gw._fallback_gw = None
    gw._auto_fallback_resolved = False
    gw._auto_fallback_provider = ""
    assert gw._fallback_target() == "anthropic"


def test_auto_local_fallback_not_for_local_primary(monkeypatch):
    """A local primary has no quota to dodge, so it never auto-falls-back."""
    from heaven.ai import local_llm
    monkeypatch.setattr(local_llm, "list_models", lambda timeout=2.0: ["qwen2.5:7b"])
    gw = LLMGateway.__new__(LLMGateway)
    gw.provider, gw.model, gw._is_local, gw._client = "ollama", "m", True, object()
    gw._allow_fallback = True
    gw.fallback_provider = ""
    gw._auto_fallback_resolved = False
    gw._auto_fallback_provider = ""
    assert gw._auto_local_fallback() == ""


def test_auto_local_fallback_pins_installed_model(monkeypatch):
    """The fallback pins a model that is actually installed, not the hard-coded
    default (which may not be pulled), the live 404 this prevents."""
    gw = _cloud_primary(monkeypatch, models=["llama3:latest"])  # default qwen2.5:7b absent
    assert gw._auto_local_fallback() == "ollama"
    assert gw._auto_fallback_model == "llama3:latest"


def test_auto_local_fallback_prefers_default_when_installed(monkeypatch):
    """When the curated default is installed it wins over an arbitrary tag."""
    gw = _cloud_primary(monkeypatch, models=["llama3:latest", "qwen2.5:7b"])
    assert gw._auto_local_fallback() == "ollama"
    assert gw._auto_fallback_model == "qwen2.5:7b"


def test_auto_fallback_gateway_uses_pinned_model_not_cloud_env(monkeypatch):
    """The built local fallback gateway uses the installed model, never inheriting
    a cloud model name from HEAVEN_LLM_MODEL."""
    monkeypatch.setenv("HEAVEN_LLM_MODEL", "gemini-flash-latest")
    monkeypatch.delenv("HEAVEN_OLLAMA_HOST", raising=False)
    gw = _cloud_primary(monkeypatch, models=["llama3:latest"])
    fb = gw._get_fallback_gateway()
    assert fb is not None and fb.provider == "ollama"
    assert fb.model == "llama3:latest"


def test_local_timeout_is_more_generous_than_cloud():
    """A local model gets a longer per-call ceiling so a cold-start on a real
    prompt does not time out and fall through to deterministic."""
    from heaven.ai.llm_gateway import (
        DEFAULT_LLM_TIMEOUT_S,
        DEFAULT_LOCAL_LLM_TIMEOUT_S,
        _llm_timeout_s,
    )
    assert _llm_timeout_s(is_local=False) == DEFAULT_LLM_TIMEOUT_S
    assert _llm_timeout_s(is_local=True) == DEFAULT_LOCAL_LLM_TIMEOUT_S
    assert DEFAULT_LOCAL_LLM_TIMEOUT_S > DEFAULT_LLM_TIMEOUT_S


def test_local_timeout_env_override(monkeypatch):
    """The cloud and local ceilings are independently overridable."""
    from heaven.ai.llm_gateway import _llm_timeout_s
    monkeypatch.setenv("HEAVEN_LLM_LOCAL_TIMEOUT", "240")
    monkeypatch.setenv("HEAVEN_LLM_TIMEOUT", "30")
    assert _llm_timeout_s(is_local=True) == 240.0
    assert _llm_timeout_s(is_local=False) == 30.0


def test_auto_local_fallback_probe_cached(monkeypatch):
    """The local-model probe runs once; the resolution is cached thereafter."""
    from heaven.ai import local_llm
    calls = {"n": 0}

    def _probe(timeout=2.0):
        calls["n"] += 1
        return ["qwen2.5:7b"]

    monkeypatch.setattr(local_llm, "list_models", _probe)
    gw = _cloud_primary(monkeypatch, models=["qwen2.5:7b"])
    monkeypatch.setattr(local_llm, "list_models", _probe)  # override the stub set above
    assert gw._auto_local_fallback() == "ollama"
    assert gw._auto_local_fallback() == "ollama"
    assert calls["n"] == 1


# ── multi-provider cloud failover (free tier exhausted → another keyed provider) ──
def test_cloud_sibling_failover_when_primary_rate_limited(monkeypatch):
    """A keyed cloud primary with no local hop fails over to another cloud provider
    the operator has a key for, so a rate-limited free tier keeps answering."""
    gw = _cloud_primary(monkeypatch, models=[])                 # no local fallback
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-not-real")  # a second available provider
    sib = LLMGateway.__new__(LLMGateway)
    sib.provider, sib.model, sib._client = "openai", "gpt-4o", object()
    sib.complete = lambda req: LLMResponse(text="openai answer", provider="openai", model="gpt-4o")
    monkeypatch.setattr(gw, "_cloud_fallback_gateways", lambda: [sib])
    assert gw._cloud_fallback_providers() == ["openai"]
    assert gw.has_usable_fallback() is True
    r = gw.complete(LLMRequest(prompt="x"))
    assert r.ok() and r.provider == "openai" and r.text == "openai answer"


def test_cloud_sibling_tries_each_until_one_answers(monkeypatch):
    """Each keyed cloud provider is tried in order until one returns a usable answer."""
    gw = _cloud_primary(monkeypatch, models=[])
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-not-real")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-anthropic-not-real")
    busy = LLMGateway.__new__(LLMGateway)
    busy.provider, busy.model, busy._client = "openai", "gpt-4o", object()
    busy.complete = lambda req: LLMResponse(
        text="", provider="openai", model="gpt-4o", error="exhausted retries: 429 quota")
    good = LLMGateway.__new__(LLMGateway)
    good.provider, good.model, good._client = "anthropic", "claude-sonnet-5", object()
    good.complete = lambda req: LLMResponse(
        text="claude answer", provider="anthropic", model="claude-sonnet-5")
    monkeypatch.setattr(gw, "_cloud_fallback_gateways", lambda: [busy, good])
    r = gw.complete(LLMRequest(prompt="x"))
    assert r.ok() and r.provider == "anthropic" and r.text == "claude answer"


def test_cloud_sibling_failover_disabled_by_env(monkeypatch):
    """HEAVEN_LLM_AUTO_FALLBACK=0 governs the cloud failover too, not just the local
    hop, so the gateway stays strictly single-provider when switched off."""
    gw = _cloud_primary(monkeypatch, models=[], auto="0")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-not-real")
    assert gw._cloud_fallback_providers() == []
    assert gw.has_usable_fallback() is False
    r = gw.complete(LLMRequest(prompt="x"))
    assert not r.ok()


def test_cloud_sibling_excludes_primary_and_first_hop(monkeypatch):
    """The sibling list never repeats the primary or the explicit first hop."""
    gw = _cloud_primary(monkeypatch, models=[])
    gw.fallback_provider = "openai"                             # explicit first hop
    monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-not-real")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-anthropic-not-real")
    monkeypatch.setenv("GEMINI_API_KEY", "sk-gemini-not-real")  # == primary, must be skipped
    assert gw._cloud_fallback_providers() == ["anthropic"]


def test_cloud_sibling_pins_own_default_model(monkeypatch):
    """A built sibling uses its provider default, never inheriting HEAVEN_LLM_MODEL
    (which holds a model id for the wrong provider)."""
    monkeypatch.setenv("HEAVEN_LLM_MODEL", "gemini-flash-latest")  # the primary's model
    gw = _cloud_primary(monkeypatch, models=[])
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-deepseek-not-real")  # SDK-free httpx path
    gw._cloud_fallback_gws = None
    gws = gw._cloud_fallback_gateways()
    assert [g.provider for g in gws] == ["deepseek"]
    assert gws[0].model == "deepseek-chat"


# ── streaming ───────────────────────────────────────────────────────────────
def test_stream_falls_back_to_single_chunk_on_native_error():
    gw = LLMGateway.__new__(LLMGateway)
    gw.provider, gw.model, gw._client = "ollama", "m", object()
    gw._ratelimited_until = 0.0

    def _boom(prompt, system, req):
        raise RuntimeError("no native stream")
    gw._dispatch_stream = _boom
    gw.complete = lambda req: LLMResponse(text="FULL ANSWER", provider="ollama", model="m")

    chunks = list(gw.stream(LLMRequest(prompt="hi", redact_secrets=False)))
    assert chunks == ["FULL ANSWER"]


# ── structured JSON parsing: local models wrap JSON in prose ────────────────
try:
    from pydantic import BaseModel

    class _V(BaseModel):
        keep: bool
        note: str = ""
    _HAS_PYD = True
except Exception:  # pragma: no cover
    _HAS_PYD = False


class _CapClient:
    """Captures each posted payload; returns a fixed content. An optional
    status sequence lets a call raise an HTTP error before succeeding."""

    def __init__(self, content, status_sequence=None):
        self.content = content
        self.payloads = []
        self._status = list(status_sequence or [])

    def post(self, url, json=None):
        # snapshot the payload, _call_local mutates it in place on retry
        self.payloads.append(dict(json) if json is not None else json)
        if self._status:
            code = self._status.pop(0)
            if code != 200:
                import httpx
                req = httpx.Request("POST", url)
                raise httpx.HTTPStatusError(
                    "boom", request=req, response=httpx.Response(code, request=req)
                )
        return _Resp({
            "choices": [{"message": {"content": self.content}, "finish_reason": "stop"}],
            "usage": {},
        })


@pytest.mark.skipif(not _HAS_PYD, reason="pydantic not installed")
@pytest.mark.parametrize("raw", [
    '{"keep": true, "note": "clean"}',
    '```json\n{"keep": true, "note": "fenced"}\n```',
    'Sure, here is the verdict: {"keep": true, "note": "prose"}. Hope it helps.',
    '{"keep": true, "note": "a } brace inside a string"}',
    'reasoning first...\n{"keep": true}\ntrailing commentary',
])
def test_parse_structured_recovers_wrapped_json(raw):
    v = LLMGateway._parse_structured(raw, _V)
    assert v.keep is True


def test_extract_json_object_none_when_absent():
    assert LLMGateway._extract_json_object("no object here at all") is None


@pytest.mark.skipif(not _HAS_PYD, reason="pydantic not installed")
def test_parse_structured_raises_when_no_json():
    with pytest.raises(LLMProviderError):
        LLMGateway._parse_structured("totally not json", _V)


@pytest.mark.skipif(not _HAS_PYD, reason="pydantic not installed")
def test_call_local_sends_json_mode_when_schema_set():
    gw = _bare()
    cap = _CapClient('{"keep": true}')
    gw._client = cap
    gw._call_local("hi", "sys", LLMRequest(prompt="hi", response_schema=_V))
    assert cap.payloads[-1].get("response_format") == {"type": "json_object"}


def test_call_local_no_json_mode_without_schema():
    gw = _bare()
    cap = _CapClient("plain text")
    gw._client = cap
    gw._call_local("hi", "sys", LLMRequest(prompt="hi"))
    assert "response_format" not in cap.payloads[-1]


@pytest.mark.skipif(not _HAS_PYD, reason="pydantic not installed")
def test_call_local_retries_without_json_mode_on_400():
    gw = _bare()
    cap = _CapClient('{"keep": true}', status_sequence=[400, 200])
    gw._client = cap
    r = gw._call_local("hi", "sys", LLMRequest(prompt="hi", response_schema=_V))
    assert r.error is None
    assert "response_format" in cap.payloads[0]        # first try asked for JSON mode
    assert "response_format" not in cap.payloads[1]    # retry dropped it


def test_stream_local_parses_sse_deltas():
    class _StreamResp:
        def __init__(self, lines):
            self._lines = lines

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def raise_for_status(self):
            pass

        def iter_lines(self):
            yield from self._lines

    class _StreamClient:
        def __init__(self, lines):
            self._lines = lines

        def stream(self, method, url, json=None):
            return _StreamResp(self._lines)

    gw = _bare()
    gw._client = _StreamClient([
        'data: {"choices":[{"delta":{"content":"He"}}]}',
        'data: {"choices":[{"delta":{"content":"llo"}}]}',
        "data: [DONE]",
    ])
    pieces = list(gw._stream_local("hi", None, LLMRequest(prompt="hi")))
    assert "".join(pieces) == "Hello"


# ── one-shot structured-output repair retry (local models wrap/omit JSON) ────
@pytest.mark.skipif(not _HAS_PYD, reason="pydantic not installed")
def test_structured_repair_retry_recovers_on_second_reply():
    """A first prose-only reply triggers exactly ONE nudged re-dispatch that
    returns clean JSON, the verdict is recovered instead of lost."""
    gw = _bare()
    calls = {"n": 0, "prompts": []}

    def fake_dispatch(prompt, system, req):
        calls["n"] += 1
        calls["prompts"].append(prompt)
        return LLMResponse(text='{"keep": true, "note": "ok"}',
                           provider="ollama", model="m")

    gw._dispatch = fake_dispatch
    gw._audit = lambda req, resp: None

    first = LLMResponse(text="I cannot answer in JSON, sorry.",
                        provider="ollama", model="m")
    req = LLMRequest(prompt="orig", response_schema=_V)
    out = gw._parse_structured_with_repair(first, "orig", "sys", req, 0.0, 0)

    assert out is not None
    assert out.structured.keep is True
    assert calls["n"] == 1                       # exactly one repair dispatch
    assert _JSON_REPAIR_NUDGE in calls["prompts"][0]  # nudge was appended


@pytest.mark.skipif(not _HAS_PYD, reason="pydantic not installed")
def test_structured_repair_retry_gives_up_after_one_try():
    """When even the nudged reply is unparseable, the repair returns None
    (a single attempt, no dispatch loop) so the caller emits a clear error."""
    gw = _bare()
    calls = {"n": 0}

    def fake_dispatch(prompt, system, req):
        calls["n"] += 1
        return LLMResponse(text="still not json at all",
                           provider="ollama", model="m")

    gw._dispatch = fake_dispatch
    gw._audit = lambda req, resp: None

    first = LLMResponse(text="prose only, no object", provider="ollama", model="m")
    req = LLMRequest(prompt="orig", response_schema=_V)
    out = gw._parse_structured_with_repair(first, "orig", "sys", req, 0.0, 0)

    assert out is None
    assert calls["n"] == 1                       # only ONE repair attempt, no loop
