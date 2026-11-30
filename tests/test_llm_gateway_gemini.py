"""Regression tests for the Gemini path of the provider-agnostic LLM gateway.

These lock in two production bugs that silently disabled every AI feature when
the operator used a Gemini key (the default "free tier" path):

1. Gemini 2.5 models ("gemini-flash-latest") run an internal *thinking* pass by
   default that spends the whole output-token budget on hidden reasoning, so
   `.text` comes back empty and callers fall back to their non-LLM path. The
   gateway must disable thinking (``ThinkingConfig(thinking_budget=0)``).

2. The gateway prepared the redacted, schema-carrying ``system`` prompt but the
   Gemini dispatcher ignored it and used the raw ``req.system``, so
   ``response_schema`` requests never received the JSON-schema instruction and
   produced empty/degenerate structured output. The prepared ``system`` must be
   the one sent to Gemini.

3. google-genai >= 3 defaults the Developer API client to API version ``v1``,
   where the rolling aliases HEAVEN runs on (``gemini-flash-latest`` /
   ``gemini-pro-latest``) and the whole 2.5 family are not served, so
   ``generateContent`` 404s ("not found for API version v1") and every AI
   feature silently degrades. The client must be pinned to ``v1beta``.
"""
from __future__ import annotations

from typing import Any, Optional

from google.genai import types  # available; SDK ships with the project

from heaven.ai.llm_gateway import LLMGateway, LLMRequest


class _FakeUsage:
    prompt_token_count = 5
    candidates_token_count = 7
    thoughts_token_count = None


class _FakeCandidate:
    def __init__(self, finish_reason: Any = None) -> None:
        self.finish_reason = finish_reason


class _FakeResult:
    def __init__(self, text: Optional[str], candidates: list[Any] | None = None) -> None:
        self.text = text
        self.usage_metadata = _FakeUsage()
        self.candidates = candidates if candidates is not None else [_FakeCandidate("STOP")]
        self.prompt_feedback = None


class _FakeModels:
    def __init__(self, result: _FakeResult) -> None:
        self._result = result
        self.captured: dict[str, Any] = {}

    def generate_content(self, model: str, contents: str, config: Any) -> _FakeResult:
        self.captured = {"model": model, "contents": contents, "config": config}
        return self._result


class _FakeGeminiClient:
    def __init__(self, result: _FakeResult) -> None:
        self.models = _FakeModels(result)


def _gateway_with(result: _FakeResult) -> LLMGateway:
    """Build a gateway wired to a fake Gemini 'new' SDK client."""
    gw = LLMGateway.__new__(LLMGateway)  # bypass __init__ / real key + SDK
    gw.provider = "gemini"
    gw.model = "gemini-flash-latest"
    gw.api_key = "test"
    gw._gemini_sdk = "new"
    gw._init_error = None
    gw._client = _FakeGeminiClient(result)
    return gw


def test_gemini_disables_thinking() -> None:
    """Thinking must be turned off so the token budget yields visible text."""
    gw = _gateway_with(_FakeResult("PONG"))
    resp = gw.complete(LLMRequest(prompt="ping", max_tokens=64))
    assert resp.ok()
    assert resp.text == "PONG"
    cfg = gw._client.models.captured["config"]
    assert isinstance(cfg, types.GenerateContentConfig)
    assert cfg.thinking_config is not None
    assert cfg.thinking_config.thinking_budget == 0


def test_gemini_receives_prepared_system_with_schema_hint() -> None:
    """A response_schema request must reach Gemini as a system_instruction that
    carries the JSON-schema instruction (otherwise structured output is empty)."""
    try:
        from pydantic import BaseModel
    except ImportError:  # pragma: no cover
        return

    class Shape(BaseModel):
        answer: str

    gw = _gateway_with(_FakeResult('{"answer": "yes"}'))
    resp = gw.complete(LLMRequest(
        prompt="q?", system="You are a bot.", response_schema=Shape, max_tokens=128,
    ))
    cfg = gw._client.models.captured["config"]
    sysinstr = cfg.system_instruction or ""
    assert "You are a bot." in sysinstr
    assert "JSON" in sysinstr  # schema hint appended by _prepare
    # And the structured object parsed cleanly.
    assert resp.structured is not None
    assert resp.structured.answer == "yes"


def test_gemini_uses_native_structured_output() -> None:
    """A response_schema request must reach Gemini as *native* structured output
    (response_mime_type=application/json + response_schema) so the model emits
    conforming JSON instead of prose the parser might reject, the fix for the
    'LLM did not return a usable verdict' FP-review failure."""
    try:
        from pydantic import BaseModel
    except ImportError:  # pragma: no cover
        return

    class Verdict(BaseModel):
        keep: bool
        reasoning: str = ""

    gw = _gateway_with(_FakeResult('{"keep": true, "reasoning": "clear"}'))
    resp = gw.complete(LLMRequest(
        prompt="review", system="analyst", response_schema=Verdict, max_tokens=256,
    ))
    cfg = gw._client.models.captured["config"]
    assert cfg.response_mime_type == "application/json"
    assert cfg.response_schema is Verdict
    # Thinking still disabled alongside the schema.
    assert cfg.thinking_config is not None and cfg.thinking_config.thinking_budget == 0
    assert resp.structured is not None and resp.structured.keep is True


class _FakeModelsRejectSchema:
    """Raises the Gemini Developer API's additionalProperties rejection on the
    first call (native schema), succeeds on the retry, capturing that retry's
    config so the test can assert the schema was dropped."""

    def __init__(self, result: _FakeResult) -> None:
        self._result = result
        self.calls = 0
        self.captured: dict[str, Any] = {}

    def generate_content(self, model: str, contents: str, config: Any) -> _FakeResult:
        self.calls += 1
        if self.calls == 1:
            raise RuntimeError(
                "400 INVALID_ARGUMENT: additionalProperties is only supported in "
                "Gemini Enterprise Agent Platform mode, not in Gemini Developer API mode.")
        self.captured = {"model": model, "contents": contents, "config": config}
        return self._result


def test_gemini_schema_rejection_falls_back_to_hint_path() -> None:
    """When the Developer API rejects the native response_schema
    (additionalProperties), the dispatcher must retry ONCE without the schema
    (JSON-hint path, the hint is already in system_instruction) and parse the
    object, instead of bubbling the error up to the outer 3x retry loop."""
    try:
        from pydantic import BaseModel
    except ImportError:  # pragma: no cover
        return

    class Verdict(BaseModel):
        keep: bool
        reasoning: str = ""

    gw = _gateway_with(_FakeResult('{"keep": true, "reasoning": "ok"}'))
    gw._client.models = _FakeModelsRejectSchema(gw._client.models._result)  # type: ignore[attr-defined]
    resp = gw.complete(LLMRequest(
        prompt="review", system="analyst", response_schema=Verdict, max_tokens=256,
    ))
    # Exactly one retry (2 dispatches), and the retry dropped native schema.
    assert gw._client.models.calls == 2
    cfg = gw._client.models.captured["config"]
    assert getattr(cfg, "response_schema", None) is None
    # The schema hint kept it parseable, so the verdict still comes back.
    assert resp.structured is not None and resp.structured.keep is True
    # And native schema is disabled for subsequent calls this session.
    assert gw._gemini_native_schema_ok is False


def test_gemini_empty_response_surfaces_reason() -> None:
    """An empty completion (MAX_TOKENS before any text) must report a reason,
    not a silent blank, so operators see *why* the AI produced nothing."""
    gw = _gateway_with(_FakeResult("", candidates=[_FakeCandidate("MAX_TOKENS")]))
    resp = gw.complete(LLMRequest(prompt="ping", max_tokens=8))
    assert not resp.ok()
    assert resp.error and "MAX_TOKENS" in resp.error


def test_gemini_secrets_redacted_in_prompt() -> None:
    """Redaction still applies on the Gemini path."""
    gw = _gateway_with(_FakeResult("ok"))
    gw.complete(LLMRequest(prompt="key is AKIAAAAAAAAAAAAAAAAA here"))
    sent = gw._client.models.captured["contents"]
    assert "AKIA" not in sent
    assert "[REDACTED:aws-access-key]" in sent


class _CapturingGenaiClient:
    """Stands in for ``google.genai.Client``, recording the kwargs the gateway
    passes at construction so a test can assert the pinned API version."""

    last_kwargs: dict[str, Any] = {}

    def __init__(self, **kwargs: Any) -> None:
        type(self).last_kwargs = kwargs
        self.models = None


def test_gemini_client_pinned_to_v1beta(monkeypatch) -> None:
    """Regression: the real client-construction path must pin the Gemini
    Developer API to v1beta. Without it, google-genai >= 3 calls v1, where
    gemini-flash-latest 404s and every AI feature silently falls back."""
    monkeypatch.delenv("GOOGLE_GENAI_API_VERSION", raising=False)
    _CapturingGenaiClient.last_kwargs = {}
    monkeypatch.setattr("google.genai.Client", _CapturingGenaiClient)

    gw = LLMGateway(provider="gemini", model="gemini-flash-latest", api_key="k")
    assert gw._gemini_sdk == "new"
    http_options = _CapturingGenaiClient.last_kwargs.get("http_options")
    assert http_options is not None, "gemini client built without http_options"
    assert http_options.api_version == "v1beta"


def test_gemini_api_version_env_override_wins(monkeypatch) -> None:
    """An explicit GOOGLE_GENAI_API_VERSION keeps operator control, so the
    v1beta default never overrides a deliberate choice."""
    _CapturingGenaiClient.last_kwargs = {}
    monkeypatch.setenv("GOOGLE_GENAI_API_VERSION", "v1")
    monkeypatch.setattr("google.genai.Client", _CapturingGenaiClient)

    gw = LLMGateway(provider="gemini", model="gemini-flash-latest", api_key="k")
    assert gw._gemini_sdk == "new"
    assert _CapturingGenaiClient.last_kwargs["http_options"].api_version == "v1"
