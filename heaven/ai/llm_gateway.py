"""
HEAVEN: Provider-agnostic LLM Gateway
Single interface over Anthropic Claude, OpenAI, and Google Gemini.

Why this module exists:
  Before this, ai_remediation.py called google-generativeai directly. That
  locked HEAVEN to one vendor, gave no caching, no retries, no secret
  redaction, and no audit trail, none of which is acceptable for a tool
  that ships its findings to a third-party LLM.

Design rules:
  - All provider SDKs are optional imports. Missing SDK => `available=False`,
    never an import error at module load.
  - Provider selected by HEAVEN_LLM_PROVIDER env var. Falls back to the first
    provider whose API key is present.
  - Secret redaction is ON by default. Disable per-request when the operator
    explicitly wants the LLM to see a finding's contents.
  - Every call is logged with provider, model, token counts, latency,
    redaction count, this lands in the audit log via the project logger.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, AsyncIterator, Iterator, Optional, Type

from heaven.net.online import is_offline
from heaven.utils.logger import get_logger

logger = get_logger("ai.gateway")


# ═══════════════════════════════════════════
# PROVIDER DEFAULTS, keep current with Claude 4.x / GPT-4.x / Gemini 1.5+
# ═══════════════════════════════════════════

# Current-generation defaults. Pin a different one any time with HEAVEN_LLM_MODEL
# (env or Web-UI Settings). Google retires pinned Gemini versions on a rolling
# basis (1.5 gone in 2025; 2.5-flash later gated to "no longer available to new
# users" → live calls 404 even with a valid key), so the Gemini default is the
# rolling **gemini-flash-latest** alias, which always resolves to the current
# fast Flash model and never 404s as versions churn.
PROVIDER_DEFAULT_MODELS = {
    "anthropic": "claude-sonnet-5",     # balanced default; Opus 4.8 / Haiku 4.5 also valid
    "openai": "gpt-4o",
    "gemini": "gemini-flash-latest",    # rolling alias → current Flash; gemini-pro-latest for deeper reasoning
    # DeepSeek: a remote OpenAI-compatible cloud API (https://api-docs.deepseek.com/).
    # deepseek-chat = DeepSeek-V3 (general); deepseek-reasoner = DeepSeek-R1 (deeper
    # reasoning). Reached over the shared httpx OpenAI-compatible path, no SDK.
    "deepseek": "deepseek-chat",
    # Local runtimes (no API key, no rate limits, see LOCAL_PROVIDERS below).
    # `ollama` defaults to a fast, accurate 7B: qwen2.5 follows instructions and
    # emits clean JSON, which is what HEAVEN's structured AI layers (FP review,
    # hypotheses, coverage) need. Override any time with HEAVEN_LLM_MODEL
    # (e.g. llama3.1:8b, qwen2.5:14b). `local` (a generic OpenAI-compatible
    # server: LM Studio / llama.cpp / vLLM / LocalAI) has no universal default,
    # the operator pins their served model id via HEAVEN_LLM_MODEL.
    "ollama": "qwen2.5:7b",
    "local": "",
}

# Curated model choices per provider, for the Settings model picker. Conservative
# and current, the operator can always type a custom id (HEAVEN_LLM_MODEL takes
# any value), so this never blocks a model, it just makes the common ones one
# click away. The default (PROVIDER_DEFAULT_MODELS) is flagged in the UI. Ollama's
# list is merged with the operator's actually-pulled models at request time.
KNOWN_MODELS: dict[str, tuple[dict[str, str], ...]] = {
    "anthropic": (
        {"id": "claude-opus-5", "label": "Claude Opus 5", "note": "Most capable"},
        {"id": "claude-sonnet-5", "label": "Claude Sonnet 5", "note": "Balanced, recommended"},
        {"id": "claude-haiku-4-5", "label": "Claude Haiku 4.5", "note": "Fast & economical"},
    ),
    "openai": (
        {"id": "gpt-4o", "label": "GPT-4o", "note": "Balanced, recommended"},
        {"id": "gpt-4o-mini", "label": "GPT-4o mini", "note": "Fast & economical"},
        {"id": "o3-mini", "label": "o3-mini", "note": "Reasoning, economical"},
    ),
    "gemini": (
        {"id": "gemini-flash-latest", "label": "Gemini Flash (latest)",
         "note": "Fast rolling alias, recommended"},
        {"id": "gemini-pro-latest", "label": "Gemini Pro (latest)", "note": "Deeper reasoning"},
    ),
    "deepseek": (
        {"id": "deepseek-chat", "label": "DeepSeek Chat (V3)", "note": "Balanced, recommended"},
        {"id": "deepseek-reasoner", "label": "DeepSeek Reasoner (R1)", "note": "Deeper reasoning"},
    ),
    "ollama": (
        {"id": "qwen2.5:7b", "label": "Qwen2.5 7B", "note": "Recommended, clean JSON"},
        {"id": "llama3.1:8b", "label": "Llama 3.1 8B", "note": "General purpose"},
        {"id": "qwen2.5:14b", "label": "Qwen2.5 14B", "note": "Higher quality, slower"},
        {"id": "mistral:7b", "label": "Mistral 7B", "note": "Compact"},
    ),
    "local": (),
}


def known_models(provider: str) -> list[dict[str, str]]:
    """Curated model choices for a provider (may be empty for 'local')."""
    return [dict(m) for m in KNOWN_MODELS.get((provider or "").lower(), ())]


# Broader "known roster" per cloud provider, the KEYLESS / offline fallback.
#
# Live discovery (below) needs a key: no cloud provider lets you list its models
# unauthenticated. So before a key is set the picker used to drop back to the tiny
# KNOWN_MODELS short-list, which is exactly the "it only shows a few basic models"
# complaint. This catalog is a broader set of real, current model ids per provider
# so the picker is comprehensive even with no key. It is a SUPERSET of KNOWN_MODELS
# (the recommended picks stay starred on top); once a key IS present, the live
# roster supersedes this entirely. The operator can always type any custom id, so a
# model missing here is never blocked, this only saves typing. Real ids only; not
# a capability claim, just the current families each provider serves.
CATALOG_MODELS: dict[str, tuple[dict[str, str], ...]] = {
    "anthropic": (
        {"id": "claude-opus-5", "label": "Claude Opus 5", "note": "Most capable"},
        {"id": "claude-sonnet-5", "label": "Claude Sonnet 5", "note": "Balanced, recommended"},
        {"id": "claude-haiku-4-5", "label": "Claude Haiku 4.5", "note": "Fast & economical"},
        {"id": "claude-opus-4-8", "label": "Claude Opus 4.8", "note": ""},
        {"id": "claude-opus-4-1", "label": "Claude Opus 4.1", "note": ""},
        {"id": "claude-sonnet-4-5", "label": "Claude Sonnet 4.5", "note": ""},
        {"id": "claude-3-7-sonnet-latest", "label": "Claude 3.7 Sonnet", "note": ""},
        {"id": "claude-3-5-sonnet-latest", "label": "Claude 3.5 Sonnet", "note": ""},
        {"id": "claude-3-5-haiku-latest", "label": "Claude 3.5 Haiku", "note": ""},
        {"id": "claude-3-opus-latest", "label": "Claude 3 Opus", "note": ""},
    ),
    "openai": (
        {"id": "gpt-4o", "label": "GPT-4o", "note": "Balanced, recommended"},
        {"id": "gpt-4o-mini", "label": "GPT-4o mini", "note": "Fast & economical"},
        {"id": "o3-mini", "label": "o3-mini", "note": "Reasoning, economical"},
        {"id": "gpt-4.1", "label": "GPT-4.1", "note": ""},
        {"id": "gpt-4.1-mini", "label": "GPT-4.1 mini", "note": ""},
        {"id": "gpt-4.1-nano", "label": "GPT-4.1 nano", "note": ""},
        {"id": "gpt-4-turbo", "label": "GPT-4 Turbo", "note": ""},
        {"id": "o3", "label": "o3", "note": "Reasoning"},
        {"id": "o4-mini", "label": "o4-mini", "note": "Reasoning"},
        {"id": "o1", "label": "o1", "note": ""},
        {"id": "o1-mini", "label": "o1-mini", "note": ""},
        {"id": "chatgpt-4o-latest", "label": "ChatGPT-4o (latest)", "note": ""},
    ),
    "gemini": (
        {"id": "gemini-flash-latest", "label": "Gemini Flash (latest)",
         "note": "Fast rolling alias, recommended"},
        {"id": "gemini-pro-latest", "label": "Gemini Pro (latest)", "note": "Deeper reasoning"},
        {"id": "gemini-2.5-pro", "label": "Gemini 2.5 Pro", "note": ""},
        {"id": "gemini-2.5-flash", "label": "Gemini 2.5 Flash", "note": ""},
        {"id": "gemini-2.5-flash-lite", "label": "Gemini 2.5 Flash-Lite", "note": ""},
        {"id": "gemini-2.0-flash", "label": "Gemini 2.0 Flash", "note": ""},
        {"id": "gemini-2.0-flash-lite", "label": "Gemini 2.0 Flash-Lite", "note": ""},
    ),
    # DeepSeek serves only these two, its catalog equals the curated set, so no
    # separate entry is needed (catalog_models falls back to KNOWN_MODELS).
}


def catalog_models(provider: str) -> list[dict[str, str]]:
    """Broader known roster for a provider, the keyless/offline picker fallback.

    A superset of :func:`known_models` for cloud providers with a published family
    (Anthropic / OpenAI / Gemini); for everything else it is the curated list
    itself. Used only when live discovery can't run (no key); the operator can
    still type any id.
    """
    p = (provider or "").lower()
    return [dict(m) for m in CATALOG_MODELS.get(p, KNOWN_MODELS.get(p, ()))]


PROVIDER_KEY_ENVS = {
    "anthropic": "ANTHROPIC_API_KEY",
    "openai": "OPENAI_API_KEY",
    "gemini": "GEMINI_API_KEY",
    # DeepSeek: a remote cloud provider, so it needs its own key.
    "deepseek": "DEEPSEEK_API_KEY",
    # Local runtimes: Ollama is keyless (""). A self-hosted OpenAI-compatible
    # endpoint may take an optional bearer token via HEAVEN_LLM_API_KEY.
    "ollama": "",
    "local": "HEAVEN_LLM_API_KEY",
}

# pip package name per provider, NOT always the provider name. In particular
# Gemini's SDK is `google-genai` (the current SDK; the older
# `google-generativeai` is deprecated but still accepted as a fallback), so
# "pip install gemini" is wrong. The local providers speak plain HTTP over
# `httpx` (already a base dependency), so no SDK is required for them.
PROVIDER_PIP_PACKAGES = {
    "anthropic": "anthropic",
    "openai": "openai",
    "gemini": "google-genai",
    # DeepSeek speaks plain OpenAI-compatible HTTP over httpx, no SDK required.
    "deepseek": "httpx",
    "ollama": "httpx",
    "local": "httpx",
}

# ═══════════════════════════════════════════
# LOCAL LLM PROVIDERS (Ollama + generic OpenAI-compatible)
# ═══════════════════════════════════════════
#
# Cloud keys rate-limit; a local model does not. These two providers let HEAVEN
# run its whole AI layer against a model on the operator's own machine, fast,
# private (findings never leave the host), and free of quotas, with ZERO new
# Python dependencies (the transport is `httpx`, already in the base install).
# Both speak the OpenAI-compatible `/v1/chat/completions` schema, so a single
# `_call_local` dispatch covers Ollama, LM Studio, llama.cpp, vLLM and LocalAI.
DEFAULT_OLLAMA_HOST = "http://localhost:11434"
DEFAULT_DEEPSEEK_BASE_URL = "https://api.deepseek.com"
LOCAL_PROVIDERS = frozenset({"ollama", "local"})
# Providers reached over the shared httpx OpenAI-compatible `/chat/completions`
# path (`_call_local` / `_stream_local`): the two local runtimes plus DeepSeek,
# a remote cloud API that is OpenAI-compatible. DeepSeek differs from the local
# pair only in that it needs an API key and has a public default base URL, it is
# NOT in LOCAL_PROVIDERS, so it keeps cloud semantics (key required, transient
# errors retried rather than fast-failed) and the rate-limit breaker applies.
OPENAI_HTTP_PROVIDERS = frozenset(LOCAL_PROVIDERS | {"deepseek"})


def _local_base_url(provider: str) -> str:
    """OpenAI-compatible base URL for an httpx provider (no trailing slash).

    ollama   → ``HEAVEN_OLLAMA_HOST`` (default localhost:11434) + ``/v1``.
    local    → ``HEAVEN_LLM_BASE_URL`` verbatim (operator supplies the full base,
               e.g. ``http://localhost:1234/v1``).
    deepseek → ``DEEPSEEK_BASE_URL`` when set, else ``https://api.deepseek.com``.
               The chat endpoint is ``{base}/chat/completions``, so no ``/v1``
               suffix is needed (DeepSeek accepts the bare host).
    """
    if provider == "ollama":
        host = (os.environ.get("HEAVEN_OLLAMA_HOST") or DEFAULT_OLLAMA_HOST).strip().rstrip("/")
        return f"{host}/v1"
    if provider == "local":
        return (os.environ.get("HEAVEN_LLM_BASE_URL") or "").strip().rstrip("/")
    if provider == "deepseek":
        return (os.environ.get("DEEPSEEK_BASE_URL")
                or DEFAULT_DEEPSEEK_BASE_URL).strip().rstrip("/")
    return ""

# Per-call network timeout (seconds) applied to every provider client. Without
# this a slow/hung provider call can run for minutes (observed 176s from a
# 3×-retried ~58s Gemini stall), a terrible experience and, before the async
# offload, one that froze the whole web server. Overridable via env for slow
# links or big-reasoning models. Clamped to a sane floor.
DEFAULT_LLM_TIMEOUT_S = 60.0
# A local model (Ollama / llama.cpp) is CPU-bound and pays a cold-start cost on its
# first inference, so a real prompt (an attack-chain plan over dozens of findings)
# can legitimately exceed the cloud ceiling. The ceiling is a cap, not the typical
# latency, a warm model answers in seconds, so a more generous local default lets
# a cold-start succeed instead of timing out and falling through to deterministic.
DEFAULT_LOCAL_LLM_TIMEOUT_S = 180.0


def _llm_timeout_s(is_local: bool = False) -> float:
    env = "HEAVEN_LLM_LOCAL_TIMEOUT" if is_local else "HEAVEN_LLM_TIMEOUT"
    default = DEFAULT_LOCAL_LLM_TIMEOUT_S if is_local else DEFAULT_LLM_TIMEOUT_S
    try:
        return max(5.0, float(os.environ.get(env, default)))
    except (TypeError, ValueError):
        return default


# ═══════════════════════════════════════════
# LIVE MODEL DISCOVERY
# ═══════════════════════════════════════════
#
# KNOWN_MODELS above is a small curated set (nice labels + the recommended flag).
# But operators asked to pick ANY model their key can actually reach, new
# Claude / GPT / Gemini / DeepSeek releases, fine-tuned ids, org-private models,
# every locally-pulled Ollama tag, not just the two or three we hand-picked.
# Every provider exposes a "list models" endpoint, so HEAVEN queries it LIVE and
# merges the result with the curated set. That turns the picker from a static
# short-list into the operator's real, current roster (dynamic, not static).
#
# Design guarantees:
#   • httpx-only, no provider SDK, so one code path covers every provider with
#     zero extra dependencies (httpx is already a base install dep).
#   • Every failure (no key, offline, blocked, rate-limited, bad JSON) degrades
#     to the curated list. The picker is NEVER empty and this NEVER raises.
#   • Results are cached briefly so opening Settings repeatedly doesn't hammer the
#     provider APIs; a `refresh` bypasses the cache on demand.
#   • The API key rides the provider's own auth header only, never a query
#     string, never logged.

# How long a provider's live roster stays cached (seconds). Model lists change on
# the order of days, so a few minutes keeps the UI instant without going stale.
_MODELS_LIST_TTL_S = 300.0
_MODELS_CACHE: dict[str, tuple[float, list[dict[str, str]]]] = {}
_MODELS_CACHE_LOCK = threading.Lock()

# Bound the discovery round-trip so one slow provider never hangs the picker.
_MODELS_FETCH_TIMEOUT_S = 8.0

# OpenAI-compatible providers (OpenAI, DeepSeek) list EVERYTHING a key can touch,
# embeddings, audio, image, moderation, legacy completion engines, none of which
# HEAVEN can drive through /chat/completions. Any id containing one of these
# tokens is not a chat model, so it's filtered out of the picker (selecting it
# would only ever error). The list stays inclusive: a real chat id like
# `gpt-4o` / `o3` / `chatgpt-4o-latest` survives.
_NONCHAT_MODEL_TOKENS = (
    "embedding", "embed", "whisper", "tts", "text-to-speech", "dall-e", "dalle",
    "image", "vision-instruct", "audio", "realtime", "moderation", "transcribe",
    "-search", "similarity", "-edit", "davinci", "babbage", "curie", "ada",
    "codex", "-instruct", "rerank", "guard", "omni-moderation",
)


def _looks_chat_model(model_id: str) -> bool:
    low = (model_id or "").lower()
    return bool(low) and not any(tok in low for tok in _NONCHAT_MODEL_TOKENS)


def _key_fingerprint(key: str) -> str:
    """Short, non-reversible tag so the cache separates distinct keys without
    ever storing the secret itself."""
    if not key:
        return "-"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]


def _http_get_json(url: str, headers: dict[str, str], timeout: float,
                   params: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    import httpx
    r = httpx.get(url, headers=headers or {}, params=params or None, timeout=timeout)
    r.raise_for_status()
    data = r.json()
    return data if isinstance(data, dict) else {"data": data}


def _live_anthropic(key: str, timeout: float) -> list[dict[str, str]]:
    """Anthropic /v1/models (paginated). Returns newest-first, as the API does."""
    out: list[dict[str, str]] = []
    after: Optional[str] = None
    headers = {"x-api-key": key, "anthropic-version": "2023-06-01"}
    for _ in range(10):  # page guard, 10 × 1000 covers any catalog
        params: dict[str, Any] = {"limit": 1000}
        if after:
            params["after_id"] = after
        data = _http_get_json("https://api.anthropic.com/v1/models", headers, timeout, params)
        for m in data.get("data", []) or []:
            mid = m.get("id")
            if mid:
                out.append({"id": str(mid), "label": str(m.get("display_name") or mid),
                            "note": ""})
        if not data.get("has_more"):
            break
        after = data.get("last_id")
        if not after:
            break
    return out


def _live_openai_compatible(base: str, key: str, timeout: float,
                            *, chat_only: bool) -> list[dict[str, str]]:
    """OpenAI-style GET {base}/models (also DeepSeek and generic local servers)."""
    base = (base or "").rstrip("/")
    if not base:
        return []
    headers = {"Authorization": f"Bearer {key}"} if key else {}
    data = _http_get_json(f"{base}/models", headers, timeout)
    out: list[dict[str, str]] = []
    for m in data.get("data", []) or []:
        mid = m.get("id") if isinstance(m, dict) else m
        if not mid:
            continue
        mid = str(mid)
        if chat_only and not _looks_chat_model(mid):
            continue
        out.append({"id": mid, "label": mid, "note": ""})
    return out


def _live_gemini(key: str, timeout: float) -> list[dict[str, str]]:
    """Gemini ListModels (paginated). Keeps only models that support
    generateContent. The key rides the x-goog-api-key HEADER, never the URL."""
    out: list[dict[str, str]] = []
    token: Optional[str] = None
    headers = {"x-goog-api-key": key}
    for _ in range(10):
        params: dict[str, Any] = {"pageSize": 1000}
        if token:
            params["pageToken"] = token
        data = _http_get_json("https://generativelanguage.googleapis.com/v1beta/models",
                              headers, timeout, params)
        for m in data.get("models", []) or []:
            methods = m.get("supportedGenerationMethods") or []
            if "generateContent" not in methods:
                continue
            name = str(m.get("name") or "")
            mid = name.split("/", 1)[1] if name.startswith("models/") else name
            if mid:
                out.append({"id": mid, "label": str(m.get("displayName") or mid), "note": ""})
        token = data.get("nextPageToken")
        if not token:
            break
    return out


def _fetch_live_uncached(provider: str, key: str, timeout: float) -> list[dict[str, str]]:
    if provider == "anthropic":
        return _live_anthropic(key, timeout) if key else []
    if provider == "openai":
        return _live_openai_compatible("https://api.openai.com/v1", key, timeout,
                                       chat_only=True) if key else []
    if provider == "deepseek":
        return _live_openai_compatible(_local_base_url("deepseek"), key, timeout,
                                       chat_only=True) if key else []
    if provider == "gemini":
        return _live_gemini(key, timeout) if key else []
    if provider == "ollama":
        from heaven.ai import local_llm
        names = local_llm.list_models(timeout=min(timeout, 4.0))
        return [{"id": n, "label": n, "note": "installed"} for n in names]
    if provider == "local":
        base = _local_base_url("local")
        return _live_openai_compatible(base, key, timeout, chat_only=False) if base else []
    return []


def fetch_live_models(provider: str, api_key: Optional[str] = None, *,
                      timeout: Optional[float] = None,
                      use_cache: bool = True) -> list[dict[str, str]]:
    """The models a provider will actually serve, discovered live from its API.

    Returns a list of ``{"id", "label", "note"}`` dicts (possibly empty). Offline-
    safe and keyless-safe: any error degrades to ``[]`` and is never raised, so
    callers can always fall back to :func:`known_models`. Successful lookups are
    cached for ``_MODELS_LIST_TTL_S``; pass ``use_cache=False`` to force a refresh.
    """
    provider = (provider or "").lower()
    key = api_key if api_key is not None else os.environ.get(
        PROVIDER_KEY_ENVS.get(provider, ""), "")
    cache_key = f"{provider}:{_key_fingerprint(key)}"
    now = time.monotonic()
    if use_cache:
        with _MODELS_CACHE_LOCK:
            hit = _MODELS_CACHE.get(cache_key)
            if hit and (now - hit[0]) < _MODELS_LIST_TTL_S:
                return [dict(m) for m in hit[1]]
    to = timeout if timeout is not None else min(_llm_timeout_s(), _MODELS_FETCH_TIMEOUT_S)
    try:
        models = _fetch_live_uncached(provider, key, to)
    except Exception:  # noqa: BLE001 - discovery is best-effort; fall back to curated
        logger.debug("live model discovery failed for provider %r", provider, exc_info=True)
        models = []
    # Cache only successful, non-empty results, never pin an empty list from a
    # transient blip (that would hide a working roster for the whole TTL).
    if models:
        with _MODELS_CACHE_LOCK:
            _MODELS_CACHE[cache_key] = (now, [dict(m) for m in models])
    return models


def merge_models(curated: list[dict[str, str]],
                 live: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Merge the curated short-list with the live roster into one picker list.

    Curated entries come first (their friendly labels/notes and the
    ``recommended`` flag are preserved, and a live marker like "installed" is
    folded into their note); every live model not already curated is appended in
    the provider's own order (Anthropic and Gemini already return newest-first).
    Deduplicated by id. Entries carry a str->str/bool payload (the ``recommended``
    flag is a bool), hence ``dict[str, Any]``.
    """
    live_by_id = {m["id"]: m for m in live if m.get("id")}
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for m in curated:
        d: dict[str, Any] = dict(m)
        d["recommended"] = True
        lv = live_by_id.get(d["id"])
        if lv and lv.get("note") and lv["note"] not in (d.get("note") or ""):
            d["note"] = (f'{d.get("note", "")} · {lv["note"]}').strip(" ·")
        out.append(d)
        seen.add(d["id"])
    for m in live:
        mid = m.get("id")
        if not mid or mid in seen:
            continue
        seen.add(mid)
        out.append(dict(m))
    return out


def resolve_picker_models(provider: str, api_key: Optional[str] = None, *,
                          use_cache: bool = True
                          ) -> tuple[list[dict[str, Any]], str, int]:
    """Resolve the Settings model list for a provider, with a graceful ladder.

    The single source of truth behind both the ``/api/ai/models`` endpoint and
    ``heaven ai models``, so the web picker and the CLI always agree.

    1. **live**, if the provider has a key (cloud) or is a local runtime, query
       its real current roster and merge it on top of the curated short-list.
    2. **catalog**, otherwise fall back to the broader offline :data:`CATALOG_MODELS`
       so the picker is comprehensive even before a key is set (still merged, so
       the recommended picks stay starred on top). This is the fix for "it only
       shows a few basic models" when no key is configured yet.
    3. **curated**, providers with no broader catalog (DeepSeek, local) just show
       the curated list.

    Returns ``(models, source, live_count)`` where ``source`` is
    ``'live' | 'catalog' | 'curated'``. Never raises; always non-empty for a
    provider that has any curated entry. The operator can still type any custom id.
    """
    p = (provider or "").lower()
    curated = known_models(p)
    key = api_key if api_key is not None else os.environ.get(
        PROVIDER_KEY_ENVS.get(p, ""), "")
    if key or p in LOCAL_PROVIDERS:
        live = fetch_live_models(p, key or None, use_cache=use_cache)
        if live:
            return merge_models(curated, live), "live", len(live)
    catalog = catalog_models(p)
    if len(catalog) > len(curated):
        return merge_models(curated, catalog), "catalog", 0
    return merge_models(curated, []), "curated", 0


# ═══════════════════════════════════════════
# RATE-LIMIT CIRCUIT BREAKER
# ═══════════════════════════════════════════
#
# A single scan fans a LOT of LLM calls out sequentially, per-finding FP review,
# vuln hypotheses, coverage grading, per-finding remediation. If the operator's
# key is rate-limited/out-of-quota, EVERY one of those calls 429s. Without a
# breaker each call still makes a full doomed round-trip (and, with provider-SDK
# internal retries, each stalls further honoring the 429's multi-second
# Retry-After), turning a scan into minutes of sequential rate-limit waits
# (the observed ~8-minute DVWA drag). Two bounds fix this:
#   1. provider-SDK internal retries are disabled at client init (see
#      _init_client) so the gateway is the SOLE retry controller;
#   2. on the FIRST quota/429 error the gateway enters a short cooldown; further
#      calls during that window short-circuit straight to their non-LLM fallback
#      instead of round-tripping. Cooldown is sized from the server's own
#      Retry-After hint when present, else a bounded default, and always clamped.
# The window self-clears; a new key (env change) rebuilds the gateway and resets
# it. Set HEAVEN_LLM_RATELIMIT_COOLDOWN=0 to disable the breaker entirely.
DEFAULT_RATELIMIT_COOLDOWN_S = 20.0
MAX_RATELIMIT_COOLDOWN_S = 120.0


def _ratelimit_cooldown_s() -> float:
    """Default cooldown floor after a rate-limit error. 0 disables the breaker."""
    try:
        v = float(os.environ.get("HEAVEN_LLM_RATELIMIT_COOLDOWN", DEFAULT_RATELIMIT_COOLDOWN_S))
    except (TypeError, ValueError):
        return DEFAULT_RATELIMIT_COOLDOWN_S
    return max(0.0, v)


# A server-overload / deadline (503/504/UNAVAILABLE/DEADLINE_EXCEEDED) is transient,
# but when it PERSISTS across a retry it means the provider is genuinely busy right
# now. That arms a SEPARATE, much shorter cooldown than a quota 429: overload clears
# in seconds, so short-circuiting a bulk pass for a few seconds is enough to stop
# hammering a provider that can't answer, without stalling interactive use.
# HEAVEN_LLM_OVERLOAD_COOLDOWN=0 disables this breaker.
DEFAULT_OVERLOAD_COOLDOWN_S = 8.0
MAX_OVERLOAD_COOLDOWN_S = 30.0
# How long after a 429 a following overload/deadline is treated as the SAME
# rate-limit (and so arms the long cooldown, not the short overload one). A
# rate-limited free tier commonly serves slow 504/DEADLINE_EXCEEDED for the
# concurrent calls in a bulk pass; without this a scan burns minutes round-
# tripping those timeouts (measured: 179s of AI-triage against a throttled key).
RATELIMIT_STICKY_WINDOW_S = 90.0


def _overload_cooldown_s() -> float:
    """Default cooldown after a persistent overload/deadline. 0 disables it."""
    try:
        v = float(os.environ.get("HEAVEN_LLM_OVERLOAD_COOLDOWN", DEFAULT_OVERLOAD_COOLDOWN_S))
    except (TypeError, ValueError):
        return DEFAULT_OVERLOAD_COOLDOWN_S
    return max(0.0, v)


def _auto_fallback_enabled() -> bool:
    """Whether a keyed cloud primary may auto-fall-back to a reachable local
    runtime when no explicit ``HEAVEN_LLM_FALLBACK_PROVIDER`` is set. Default on;
    ``HEAVEN_LLM_AUTO_FALLBACK=0`` keeps the gateway strictly single-provider."""
    return (os.environ.get("HEAVEN_LLM_AUTO_FALLBACK", "1").strip().lower()
            not in ("0", "false", "no", "off"))


def _ollama_autostart_enabled() -> bool:
    """Whether the gateway may start a local Ollama server when the PRIMARY provider
    is Ollama and its daemon isn't running yet. Default on; this is what makes an
    air-gapped scan "just work" after `offline_install.sh` (the primary is forced to
    Ollama), instead of failing the first AI call 'unreachable'. Set
    ``HEAVEN_OLLAMA_AUTOSTART=0`` for an operator who manages the daemon themselves
    (and the test suite, which pins it off so it never spawns a real server)."""
    return (os.environ.get("HEAVEN_OLLAMA_AUTOSTART", "1").strip().lower()
            not in ("0", "false", "no", "off"))


# Retry-After hints appear in provider error strings in several shapes:
#   Gemini:   "... retry in 39.2s"  /  "retryDelay: '40s'"
#   OpenAI:   "Please try again in 20s"  /  "retry-after: 30"
#   Anthropic:"... retry_after: 15"
# Best-effort parse of the first plausible seconds value; None if none found.
_RETRY_AFTER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"retry[_\- ]?after['\":=\s]+(\d+(?:\.\d+)?)", re.IGNORECASE),
    re.compile(r"retrydelay['\":=\s]+(\d+(?:\.\d+)?)\s*s", re.IGNORECASE),
    re.compile(r"retry(?:ing)?\s+in\s+(\d+(?:\.\d+)?)\s*(?:s|sec|seconds)", re.IGNORECASE),
    re.compile(r"try\s+again\s+in\s+(\d+(?:\.\d+)?)\s*(?:s|sec|seconds)", re.IGNORECASE),
)


def _parse_retry_after(text: str) -> Optional[float]:
    for pat in _RETRY_AFTER_PATTERNS:
        m = pat.search(text)
        if m:
            try:
                return float(m.group(1))
            except (TypeError, ValueError):
                continue
    return None


# Error-string tokens, split so the retry classifier and the rate-limit breaker
# share one source of truth and can't drift apart. Rate-limit/quota errors arm
# the cooldown; auth/bad-request errors are non-retryable but cheap (they fail
# instantly with no Retry-After backoff), so they don't arm the breaker.
_RATELIMIT_ERROR_TOKENS = (
    "resource_exhausted", "quota", "insufficient_quota",
    "rate limit", "rate_limit", "429", "too many requests",
)
_AUTH_ERROR_TOKENS = (
    "unauthorized", "401", "403", "permission denied",
    "api key not valid", "invalid api key", "invalid_api_key",
    "authentication", "invalid_request_error",
)
# Server-overload / deadline / gateway-timeout tokens. A subset of the RETRYABLE
# set (none of these appear in the rate-limit or auth lists), but distinguished so
# the loop can cap their retries and arm the short overload cooldown. Kept specific
# to avoid mislabelling unrelated messages (e.g. bare "500" would match token
# counts, so 500-class server errors are matched by phrase instead of the code).
_OVERLOAD_ERROR_TOKENS = (
    "deadline_exceeded", "deadline expired", "deadline exceeded",
    "overloaded", "overload", "high demand",
    "unavailable", "service unavailable", "temporarily unavailable",
    "bad gateway", "gateway timeout",
    "timed out", "read timeout", "request timed out",
    "server is overloaded", "server had an error", "server_error",
    "internal server error", "try again later",
    "503", "502", "504", "529",
)

# Appended to the prompt for the ONE structured-output repair retry. A small
# local model (Ollama qwen2.5 / llama3, LM Studio, vLLM) often answers a
# schema request with prose around the JSON, or omits it entirely. When the
# brace-extractor in `_parse_structured` still can't recover a schema-valid
# object, re-issuing once with an explicit "JSON only" instruction is by far
# the most effective single fix, far cheaper than losing the verdict.
_JSON_REPAIR_NUDGE = (
    "\n\nIMPORTANT: your previous reply could not be parsed as JSON. "
    "Respond again with ONLY one valid JSON object matching the requested "
    "fields. No prose, no explanation, no markdown code fences, nothing "
    "before or after the object."
)


# ═══════════════════════════════════════════
# SECRET REDACTION
# Strips operator-side secrets BEFORE prompts hit a third-party LLM.
# This protects the operator's own credentials, not the targets' findings.
# ═══════════════════════════════════════════

# (pattern, label), order matters; longer patterns first to avoid partial matches.
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"sk-ant-api03-[A-Za-z0-9_\-]{40,}"), "anthropic-key"),
    (re.compile(r"sk-proj-[A-Za-z0-9_\-]{20,}"), "openai-project-key"),
    (re.compile(r"sk-[A-Za-z0-9]{40,}"), "openai-key"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws-access-key"),
    (re.compile(r"ASIA[0-9A-Z]{16}"), "aws-session-key"),
    (re.compile(r"ghp_[A-Za-z0-9]{30,}"), "github-pat"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{50,}"), "github-fine-grained-pat"),
    (re.compile(r"glpat-[A-Za-z0-9_\-]{20,}"), "gitlab-pat"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{20,}"), "slack-token"),
    (re.compile(r"AIza[0-9A-Za-z_\-]{35}"), "google-api-key"),
    (re.compile(r"eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+"), "jwt"),
    # Generic Bearer / Authorization header values
    (re.compile(r"(?i)(?:authorization:\s*bearer\s+)([A-Za-z0-9_\-.=]{20,})"), "bearer-token"),
    # Passwords embedded in URLs: scheme://user:pass@host
    (re.compile(r"://([^/:\s]+):([^@/\s]+)@"), "url-credential"),
]


def redact_secrets(text: str) -> tuple[str, int]:
    """
    Replace known secret patterns with [REDACTED:label].
    Returns (redacted_text, count).
    """
    count = 0
    out = text
    for pattern, label in _SECRET_PATTERNS:
        def _replace(_match: re.Match[str], _label: str = label) -> str:
            nonlocal count
            count += 1
            return f"[REDACTED:{_label}]"
        out = pattern.sub(_replace, out)
    return out, count


# ═══════════════════════════════════════════
# REQUEST / RESPONSE TYPES
# ═══════════════════════════════════════════


class LLMProviderError(RuntimeError):
    """Raised when an LLM call fails after exhausting retries."""


@dataclass
class LLMRequest:
    prompt: str
    system: Optional[str] = None
    max_tokens: int = 2048
    temperature: float = 0.2

    # When set, the gateway appends a JSON-schema instruction to `system`,
    # parses the response as JSON, and validates it against this Pydantic model.
    # Returns the validated instance in LLMResponse.structured.
    response_schema: Optional[Type[Any]] = None

    # Anthropic prompt-caching hint. When True, the system prompt is marked
    # with cache_control so repeated calls with the same system block are
    # billed as cache reads. No-op on non-Anthropic providers.
    cache_static_prefix: bool = False

    # Per-request override of the default redaction policy.
    redact_secrets: bool = True


@dataclass
class LLMResponse:
    text: str
    structured: Any = None
    provider: str = ""
    model: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    cached_tokens: int = 0
    latency_ms: float = 0.0
    redactions_applied: int = 0
    error: Optional[str] = None

    def ok(self) -> bool:
        return self.error is None and bool(self.text)


# ═══════════════════════════════════════════
# GATEWAY
# ═══════════════════════════════════════════


class LLMGateway:
    """
    Single entry point for all LLM calls.

    Usage:
        gw = get_gateway()                       # auto-select provider
        if gw.available:
            resp = gw.complete(LLMRequest(prompt="..."))
    """

    MAX_RETRIES = 3
    BASE_BACKOFF_S = 1.0
    MAX_BACKOFF_S = 15.0

    def __init__(
        self,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        *,
        allow_fallback: bool = True,
    ):
        self.provider = (provider or os.environ.get("HEAVEN_LLM_PROVIDER") or "").lower()
        if not self.provider:
            self.provider = self._auto_detect_provider()

        # Offline mode: a cloud provider's calls need network, so force a local
        # runtime (Ollama, which the air-gapped host is expected to run, or a
        # configured OpenAI-compatible endpoint). An explicit local choice is
        # honored; a cloud one is overridden so AI degrades cleanly to local
        # instead of hanging on a doomed round-trip. Online behaviour is unchanged
        # (is_offline() is False unless the operator sets HEAVEN_OFFLINE).
        if is_offline() and self.provider not in LOCAL_PROVIDERS:
            forced = "local" if os.environ.get("HEAVEN_LLM_BASE_URL") else "ollama"
            if self.provider:
                logger.info(
                    "offline mode: LLM provider %r overridden to %r (cloud needs network)",
                    self.provider, forced,
                )
            self.provider = forced

        self.model = model or os.environ.get("HEAVEN_LLM_MODEL") or \
            PROVIDER_DEFAULT_MODELS.get(self.provider, "")
        self.api_key = api_key or os.environ.get(
            PROVIDER_KEY_ENVS.get(self.provider, ""), ""
        )
        self._client: Any = None
        self._init_error: Optional[str] = None
        self._gemini_sdk: Optional[str] = None  # "new" (google-genai) | "legacy"
        self._is_local = self.provider in LOCAL_PROVIDERS
        self._local_base: str = ""

        # Rate-limit circuit breaker state (see the module-level note). Monotonic
        # deadline until which calls short-circuit; guarded by a lock because the
        # threaded API server runs acomplete() concurrently on this singleton.
        self._ratelimited_until: float = 0.0
        self._ratelimit_reason: str = ""
        self._ratelimit_lock = threading.Lock()
        # Monotonic time of the last genuine 429/quota error. A free-tier provider
        # that is rate-limiting often ALSO returns slow 504/DEADLINE_EXCEEDED for
        # concurrent calls; those look like a transient overload (short 8s cooldown)
        # but are really the same rate-limit. If a deadline/overload lands soon
        # after a 429, it is escalated to the long rate-limit cooldown so a bulk
        # pass stops round-tripping slow timeouts (see _arm_overload_cooldown).
        self._last_ratelimit_at: float = 0.0

        # Hybrid fallback: if the PRIMARY provider is unavailable or returns
        # nothing, transparently retry once on HEAVEN_LLM_FALLBACK_PROVIDER
        # (which needs its own key/endpoint). This lets a local-first setup keep
        # a cloud safety net, or a cloud-first setup fall back to a
        # no-rate-limit local model. The secondary gateway is built with
        # allow_fallback=False so it can never recurse.
        self._allow_fallback = allow_fallback
        self.fallback_provider = (
            (os.environ.get("HEAVEN_LLM_FALLBACK_PROVIDER") or "").lower()
            if allow_fallback else ""
        )
        if self.fallback_provider == self.provider:
            self.fallback_provider = ""  # a provider can't fall back to itself
        # Offline: an explicit cloud fallback can never be reached, so drop it
        # (a local fallback is kept). The auto cloud/local fallbacks already
        # short-circuit because the primary is local here (see _is_local gates).
        if (is_offline() and self.fallback_provider
                and self.fallback_provider not in LOCAL_PROVIDERS):
            self.fallback_provider = ""
        self._fallback_gw: Optional["LLMGateway"] = None
        # Auto cloud→local fallback: when a keyed cloud primary has no explicit
        # fallback configured, a reachable local runtime (Ollama) transparently
        # takes over so a quota-exhausted free tier degrades to a keyless local
        # model instead of to the non-LLM path. Probed once, lazily, and cached
        # (see `_auto_local_fallback`); a no-op when no local model is present.
        self._auto_fallback_resolved = False
        self._auto_fallback_provider = ""
        self._auto_fallback_model = ""
        # One-shot guard for the local-primary autostart (see
        # `_ensure_local_primary_ready`): try at most once per gateway.
        self._local_autostart_tried = False
        # Multi-provider failover: after the first hop above (explicit fallback or
        # auto-detected local), a keyed cloud primary that is cooling down also
        # tries every OTHER cloud provider the operator has a key for, in order,
        # until one answers. So a rate-limited free tier transfers straight to
        # another available model instead of standing down. Built lazily, cached
        # here, and reset with the singleton on any key change; gated by the same
        # HEAVEN_LLM_AUTO_FALLBACK switch as the local hop.
        self._cloud_fallback_gws: Optional[list["LLMGateway"]] = None

        # Cloud providers need a key; local runtimes are keyless (Ollama) or take
        # an optional token, so they initialize on provider alone.
        if self.provider and (self.api_key or self._is_local):
            self._init_client()

    @property
    def available(self) -> bool:
        return self._client is not None

    @property
    def rate_limited(self) -> bool:
        """True while the provider rate-limit / overload breaker is armed, i.e.
        calls are currently short-circuited to the non-LLM fallback. Lets a caller
        surface an actionable operator notice ("switch to a paid key / local
        model") instead of silently degrading a whole scan's AI review."""
        return self._ratelimit_gate() is not None

    # ── client init per provider ──────────────────────────────────────────

    @staticmethod
    def _auto_detect_provider() -> str:
        # Offline: never auto-pick a cloud provider (its calls need network).
        # Prefer an explicitly configured local endpoint, else default to Ollama,
        # which the air-gapped host is expected to run.
        if is_offline():
            return "local" if os.environ.get("HEAVEN_LLM_BASE_URL") else "ollama"
        # Cloud keys win first (an explicit key = intent to use that provider).
        for name in ("anthropic", "openai", "gemini", "deepseek"):
            if os.environ.get(PROVIDER_KEY_ENVS[name]):
                return name
        # Then a configured local runtime. Keyless, so we key off the endpoint
        # config rather than a secret; reachability is verified at call time /
        # by `heaven ai test`, never probed here (keeps gateway init cheap).
        if os.environ.get("HEAVEN_OLLAMA_HOST"):
            return "ollama"
        if os.environ.get("HEAVEN_LLM_BASE_URL"):
            return "local"
        return ""

    def _init_client(self) -> None:
        timeout_s = _llm_timeout_s(is_local=self._is_local)
        try:
            if self.provider == "anthropic":
                import anthropic  # type: ignore[import-not-found]
                # max_retries=0: the gateway is the SOLE retry controller. The
                # SDK default (2) retries 429s internally, honoring multi-second
                # Retry-After headers BEFORE we ever see the error, exactly the
                # hidden per-call stall that dragged rate-limited scans out.
                self._client = anthropic.Anthropic(
                    api_key=self.api_key, timeout=timeout_s, max_retries=0,
                )
            elif self.provider == "openai":
                import openai  # type: ignore[import-not-found]
                # See the anthropic note, disable the SDK's own 429 retry loop.
                self._client = openai.OpenAI(
                    api_key=self.api_key, timeout=timeout_s, max_retries=0,
                )
            elif self.provider == "gemini":
                # Prefer the current SDK (`google-genai`, imported as
                # `from google import genai`); fall back to the deprecated
                # `google-generativeai` if that's what's installed.
                try:
                    from google import genai as google_genai  # type: ignore[import-not-found]
                    # HttpOptions.timeout is in MILLISECONDS. Guard for older
                    # SDKs that lack it so a missing field never breaks init.
                    client_kwargs: dict[str, Any] = {"api_key": self.api_key}
                    try:
                        from google.genai import types as _genai_types  # type: ignore[import-not-found]
                        http_kwargs: dict[str, Any] = {"timeout": int(timeout_s * 1000)}
                        # Pin the Gemini Developer API to v1beta. google-genai
                        # >= 3 defaults this client to v1, where the rolling
                        # aliases HEAVEN runs on (gemini-flash-latest and
                        # gemini-pro-latest) and the whole 2.5 family are NOT
                        # served, so generateContent 404s and every AI feature
                        # silently falls back to its non-LLM path. v1beta serves
                        # them, plus the thinking_config and response_schema used
                        # below. Verified live: v1 lists 26 generateContent
                        # models with no -latest Gemini alias, v1beta lists 49
                        # with them. An explicit GOOGLE_GENAI_API_VERSION still
                        # wins, so an operator can override this if Google ever
                        # promotes these to v1.
                        http_kwargs["api_version"] = (
                            os.environ.get("GOOGLE_GENAI_API_VERSION") or "v1beta"
                        )
                        # attempts=1 disables the SDK's own retry loop (which
                        # otherwise retries 429s honoring their Retry-After) so
                        # the gateway is the sole retry controller. Guarded: not
                        # all SDK versions ship HttpRetryOptions.
                        _retry_opts = getattr(_genai_types, "HttpRetryOptions", None)
                        if _retry_opts is not None:
                            http_kwargs["retry_options"] = _retry_opts(attempts=1)
                        client_kwargs["http_options"] = _genai_types.HttpOptions(**http_kwargs)
                    except Exception:  # noqa: BLE001 - no HttpOptions/timeout/retry support
                        logger.debug("suppressed non-fatal exception", exc_info=True)
                    self._client = google_genai.Client(**client_kwargs)
                    self._gemini_sdk = "new"
                except ImportError:
                    import google.generativeai as legacy_genai  # type: ignore[import-not-found]
                    legacy_genai.configure(api_key=self.api_key)
                    self._client = legacy_genai.GenerativeModel(self.model)
                    self._gemini_sdk = "legacy"
            elif self.provider in OPENAI_HTTP_PROVIDERS:
                # OpenAI-compatible HTTP providers (local runtimes + DeepSeek) speak
                # the same `/chat/completions` schema, no SDK, just httpx (a base
                # dependency). We keep the resolved base URL on the instance and POST
                # absolute URLs (avoids httpx base_url path-join surprises where
                # "/chat/completions" would drop "/v1").
                import httpx
                base = _local_base_url(self.provider)
                if not base:
                    self._init_error = (
                        "no local LLM endpoint configured, set HEAVEN_LLM_BASE_URL "
                        "for provider 'local' (e.g. http://localhost:1234/v1)"
                    )
                    return
                if self.provider == "local" and not self.model:
                    self._init_error = (
                        "no model set for provider 'local', set HEAVEN_LLM_MODEL "
                        "to your served model id"
                    )
                    return
                headers: dict[str, str] = {}
                # DeepSeek requires a bearer key; a secured local endpoint may take an
                # optional one. The key rides an Authorization header only, never in
                # the prompt body, and never logged (see _audit).
                if self.api_key:
                    headers["Authorization"] = f"Bearer {self.api_key}"
                self._local_base = base
                self._client = httpx.Client(timeout=timeout_s, headers=headers)
            else:
                self._init_error = f"unknown provider '{self.provider}'"
        except ImportError as e:
            pkg = PROVIDER_PIP_PACKAGES.get(self.provider, self.provider)
            self._init_error = (
                f"SDK not installed for {self.provider}: {e} "
                f"(install with: pip install {pkg})"
            )
            logger.warning(
                f"LLM provider '{self.provider}' selected but SDK not installed: "
                f"install with: pip install {pkg}"
            )
        except Exception as e:
            self._init_error = f"client init failed: {e}"
            logger.error(f"LLM gateway init failed for {self.provider}: {e}")

    # ── public completion API ─────────────────────────────────────────────

    def complete(self, req: LLMRequest) -> LLMResponse:
        """Synchronous completion with retries, redaction, audit logging, and
        (optional) hybrid fallback to HEAVEN_LLM_FALLBACK_PROVIDER.

        If the primary provider is unavailable or returns nothing and a fallback
        provider is configured & available, one retry is made on the fallback,
        so a local-first setup keeps a cloud safety net (and vice-versa)."""
        resp = self._complete_once(req)
        if resp.ok() or not self._should_fallback(resp):
            return resp
        fb = self._fallback_complete(req)
        return fb if (fb is not None and fb.ok()) else resp

    def _complete_once(self, req: LLMRequest) -> LLMResponse:
        """One completion against THIS gateway's own provider (no fallback)."""
        if not self.available:
            return LLMResponse(
                text="", provider=self.provider, model=self.model,
                error=self._init_error or "gateway not initialized",
            )

        # Circuit breaker: a recent 429 means the key is rate-limited, don't
        # round-trip a doomed call, fall back immediately (see module note).
        gate = self._ratelimit_gate()
        if gate is not None:
            logger.debug(f"LLM call short-circuited by rate-limit cooldown: {gate}")
            return LLMResponse(
                text="", provider=self.provider, model=self.model, error=gate,
            )

        # If the primary is a local Ollama whose daemon isn't up yet, start it once
        # now (offline/local UX) so this first call connects instead of failing
        # 'unreachable'. No-op when already running, not installed, or disabled.
        self._ensure_local_primary_ready()

        prompt, system, redactions = self._prepare(req)
        start = time.time()

        last_error: Optional[Exception] = None
        retried = False
        for attempt in range(self.MAX_RETRIES):
            try:
                resp = self._dispatch(prompt, system, req)
                resp.latency_ms = (time.time() - start) * 1000
                resp.redactions_applied = redactions
                self._audit(req, resp)
                if req.response_schema is not None and resp.text:
                    parsed = self._parse_structured_with_repair(
                        resp, prompt, system, req, start, redactions)
                    if parsed is None:
                        # Both the direct parse and the single nudged repair
                        # failed to yield schema-valid JSON. Re-dispatching the
                        # identical request will not help (the model just can't
                        # produce the schema right now), so return a clear error
                        # instead of burning the transient-retry budget.
                        return LLMResponse(
                            text=resp.text, provider=self.provider,
                            model=self.model,
                            latency_ms=(time.time() - start) * 1000,
                            redactions_applied=redactions,
                            error="provider returned no schema-valid JSON "
                                  "(after one repair retry)",
                        )
                    resp = parsed
                return resp
            except Exception as e:
                last_error = e
                # Quota-exhaustion, rate-limit, auth and bad-request errors will
                # NOT clear on our few-seconds backoff (a 429 often says "retry
                # in 39s"). Retrying just makes an interactive call wait out 3
                # attempts before failing, worse than failing fast and letting
                # the caller fall back (e.g. remediation → knowledge base). Only
                # retry genuinely transient server/network errors.
                # A local endpoint that isn't up won't come up on a 1s backoff,
                # fail fast so we fall back (to non-LLM, or the hybrid provider)
                # instead of burning the retry budget.
                if getattr(self, "_is_local", False) and self._is_local_unreachable(e):
                    logger.warning(f"local LLM unreachable, not retrying: {e}")
                    break
                if not self._is_retryable(e):
                    # Arm the cooldown on a rate-limit/quota error so the rest of
                    # the scan's LLM calls skip the network and fall back fast.
                    if self._is_ratelimit_error(e):
                        self._arm_ratelimit_cooldown(e)
                    logger.warning(f"LLM call failed (non-retryable, not retrying): {e}")
                    break
                # A server-overload / deadline (503/504/UNAVAILABLE/DEADLINE_EXCEEDED)
                # is transient, but re-sending the same request rarely clears it on a
                # short backoff and an interactive caller must not wait out 3x the
                # timeout. Give it a SINGLE quick retry: a genuine one-off blip
                # self-heals on that retry, while a provider that is really busy fails
                # twice, the signal to stop and arm the short cooldown below.
                max_attempts = 2 if self._is_overload_error(e) else self.MAX_RETRIES
                if attempt < max_attempts - 1:
                    retried = True
                    delay = min(
                        self.BASE_BACKOFF_S * (2 ** attempt) + random.uniform(0, 1),  # nosec B311
                        self.MAX_BACKOFF_S,
                    )
                    logger.warning(
                        f"LLM call failed (attempt {attempt + 1}/{max_attempts}): "
                        f"{e}. Retrying in {delay:.1f}s"
                    )
                    time.sleep(delay)
                else:
                    break

        # A persistent overload/deadline (retried and still failing) means the
        # provider is genuinely busy right now. Arm a SHORT, self-clearing cooldown
        # so the rest of a bulk pass (dozens of concurrent FP reviews) short-circuits
        # to its non-LLM fallback instead of each call burning the retry budget
        # against a provider that cannot answer. Distinct from the quota breaker: the
        # window is small, so interactive use resumes within seconds.
        if last_error is not None and self._is_overload_error(last_error):
            self._arm_overload_cooldown(last_error)

        latency_ms = (time.time() - start) * 1000
        prefix = "exhausted retries" if retried else "LLM call failed"
        err = LLMResponse(
            text="", provider=self.provider, model=self.model,
            latency_ms=latency_ms, redactions_applied=redactions,
            error=f"{prefix}: {last_error}",
        )
        self._audit(req, err)
        return err

    def _parse_structured_with_repair(
        self, resp: LLMResponse, prompt: str, system: Optional[str],
        req: LLMRequest, start: float, redactions: int,
    ) -> Optional[LLMResponse]:
        """Parse ``resp.text`` against the schema, with ONE nudged repair.

        Returns the response with ``.structured`` populated, or ``None`` when
        even the repaired reply is not schema-valid. The repair is a single
        extra dispatch that re-asks for JSON only (see ``_JSON_REPAIR_NUDGE``);
        it fires only for local/open models that wrap or malform their JSON
        past what the brace-extractor can recover. Cloud providers with native
        structured output almost never reach the repair branch.
        """
        try:
            resp.structured = self._parse_structured(resp.text, req.response_schema)
            return resp
        except LLMProviderError as first_err:
            logger.debug("structured parse failed, attempting one repair: %s", first_err)
        try:
            repaired = self._dispatch(prompt + _JSON_REPAIR_NUDGE, system, req)
            repaired.latency_ms = (time.time() - start) * 1000
            repaired.redactions_applied = redactions
            self._audit(req, repaired)
            if not repaired.text:
                return None
            repaired.structured = self._parse_structured(
                repaired.text, req.response_schema)
            logger.info("structured repair retry succeeded")
            return repaired
        except Exception as e:
            logger.warning("structured repair retry failed: %s", e)
            return None

    async def acomplete(self, req: LLMRequest) -> LLMResponse:
        """Async wrapper, runs the sync provider call in a thread."""
        import asyncio
        return await asyncio.to_thread(self.complete, req)

    # ── streaming (for the chat assistant) ────────────────────────────────

    def stream(self, req: LLMRequest) -> Iterator[str]:
        """Yield answer text incrementally.

        Every provider 'streams': native token streaming where supported, else a
        single chunk (the full completion). Honors the rate-limit breaker and the
        hybrid fallback exactly like `complete()` (both routed through it)."""
        if not self.available or self._ratelimit_gate() is not None:
            resp = self.complete(req)  # init-error / short-circuit / fallback path
            if resp.text:
                yield resp.text
            return
        prompt, system, _ = self._prepare(req)
        try:
            produced = False
            for piece in self._dispatch_stream(prompt, system, req):
                if piece:
                    produced = True
                    yield piece
            if produced:
                return
        except Exception as e:  # noqa: BLE001 - any streaming failure → non-stream fallback
            logger.warning(f"LLM streaming failed ({e}); falling back to non-streaming")
            if self._is_ratelimit_error(e):
                self._arm_ratelimit_cooldown(e)
        # Non-streaming fallback: covers an empty/failed stream AND the hybrid
        # cloud/local fallback (complete() applies it).
        resp = self.complete(req)
        if resp.text:
            yield resp.text

    async def astream(self, req: LLMRequest) -> AsyncIterator[str]:
        """Async token stream, bridges the sync generator to asyncio via a
        background thread + queue, so the WS chat endpoint streams without
        blocking the event loop."""
        import asyncio
        import threading as _threading
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue = asyncio.Queue()
        sentinel = object()

        def _produce() -> None:
            try:
                for piece in self.stream(req):
                    loop.call_soon_threadsafe(queue.put_nowait, piece)
            except Exception as e:  # noqa: BLE001 - surface, never hang the consumer
                loop.call_soon_threadsafe(queue.put_nowait, f"[stream error: {e}]")
            finally:
                loop.call_soon_threadsafe(queue.put_nowait, sentinel)

        _threading.Thread(target=_produce, name="llm-astream", daemon=True).start()
        while True:
            item = await queue.get()
            if item is sentinel:
                break
            yield item

    def _dispatch_stream(self, prompt: str, system: Optional[str],
                         req: LLMRequest) -> Iterator[str]:
        """Provider-native token stream. Raises for providers that can't stream
        (the caller catches and falls back to a single-chunk completion)."""
        if self.provider in OPENAI_HTTP_PROVIDERS:
            yield from self._stream_local(prompt, system, req)
            return
        if self.provider == "openai":
            messages: list[dict[str, str]] = []
            if system:
                messages.append({"role": "system", "content": system})
            messages.append({"role": "user", "content": prompt})
            stream = self._client.chat.completions.create(
                model=self.model, messages=messages, stream=True,
                max_tokens=req.max_tokens, temperature=req.temperature,
            )
            for chunk in stream:
                choice = chunk.choices[0] if chunk.choices else None
                delta = getattr(choice, "delta", None) if choice else None
                piece = getattr(delta, "content", None) if delta else None
                if piece:
                    yield piece
            return
        if self.provider == "anthropic":
            kwargs: dict[str, Any] = {
                "model": self.model, "max_tokens": req.max_tokens,
                "temperature": req.temperature,
                "messages": [{"role": "user", "content": prompt}],
            }
            if system:
                kwargs["system"] = system
            with self._client.messages.stream(**kwargs) as s:
                for piece in s.text_stream:
                    if piece:
                        yield piece
            return
        if self.provider == "gemini" and self._gemini_sdk == "new":
            from google.genai import types  # type: ignore[import-not-found]
            cfg_kwargs: dict[str, Any] = dict(
                max_output_tokens=req.max_tokens, temperature=req.temperature,
                system_instruction=system or None,
            )
            thinking = getattr(types, "ThinkingConfig", None)
            config = (
                types.GenerateContentConfig(thinking_config=thinking(thinking_budget=0), **cfg_kwargs)
                if thinking is not None else types.GenerateContentConfig(**cfg_kwargs)
            )
            for ev in self._client.models.generate_content_stream(
                model=self.model, contents=prompt, config=config,
            ):
                piece = getattr(ev, "text", "") or ""
                if piece:
                    yield piece
            return
        raise LLMProviderError(f"streaming not supported for provider '{self.provider}'")

    def _stream_local(self, prompt: str, system: Optional[str],
                      req: LLMRequest) -> Iterator[str]:
        """SSE token stream from an OpenAI-compatible local endpoint."""
        import json as _json
        import httpx
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        payload: dict[str, Any] = {
            "model": self.model, "messages": messages,
            "temperature": req.temperature, "max_tokens": req.max_tokens,
            "stream": True,
        }
        url = f"{self._local_base}/chat/completions"
        try:
            with self._client.stream("POST", url, json=payload) as r:
                r.raise_for_status()
                for line in r.iter_lines():
                    if not line:
                        continue
                    if line.startswith("data:"):   # strip the SSE prefix
                        line = line[5:].strip()
                    if not line or line == "[DONE]":
                        continue
                    try:
                        obj = _json.loads(line)
                    except ValueError:
                        continue
                    choices = obj.get("choices") or []
                    delta = (choices[0].get("delta") if choices else {}) or {}
                    piece = delta.get("content")
                    if piece:
                        yield piece
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout,
                httpx.PoolTimeout) as e:
            raise LLMProviderError(self._unreachable_msg(e)) from e

    def _unreachable_msg(self, exc: Exception) -> str:
        """Provider-appropriate 'unreachable' message for an httpx connect failure
        on the shared OpenAI-compatible path. Always contains the word
        'unreachable' so the connection-error classifier recognizes it."""
        if self.provider in LOCAL_PROVIDERS:
            return (f"local LLM unreachable at {self._local_base}: is the server "
                    f"running? (start Ollama, or run `heaven ai setup`): {exc}")
        return (f"{self.provider} endpoint unreachable at {self._local_base}: "
                f"check the network / DEEPSEEK_BASE_URL and the API key: {exc}")

    # ── internals ────────────────────────────────────────────────────────

    def _prepare(self, req: LLMRequest) -> tuple[str, Optional[str], int]:
        prompt = req.prompt
        system = req.system
        redactions = 0
        if req.redact_secrets:
            prompt, c1 = redact_secrets(prompt)
            redactions += c1
            if system:
                system, c2 = redact_secrets(system)
                redactions += c2
        if req.response_schema is not None:
            schema_hint = self._schema_hint(req.response_schema)
            system = (system or "") + "\n\n" + schema_hint
        return prompt, system, redactions

    @staticmethod
    def _schema_hint(schema: Type[Any]) -> str:
        # Pydantic v2 provides model_json_schema(); fall back to a generic
        # instruction if the type isn't a Pydantic model.
        try:
            schema_dict = schema.model_json_schema()  # type: ignore[attr-defined]
            return (
                "Respond ONLY with a single JSON object matching this schema. "
                "No prose, no markdown fences. Schema:\n"
                + json.dumps(schema_dict)
            )
        except AttributeError:
            return "Respond ONLY with a single JSON object. No prose, no markdown fences."

    @staticmethod
    def _extract_json_object(text: str) -> Optional[str]:
        """Return the first balanced top-level ``{...}`` object in ``text``.

        Small local models (Ollama's qwen2.5, LM Studio, etc.) routinely wrap
        the JSON in prose ("Sure, here is the verdict: {...} Hope that helps.")
        or add trailing commentary, which strict ``json.loads`` rejects. A
        brace-balanced scan that respects string literals recovers the object
        without needing a full parser. Returns ``None`` when no object is found.
        """
        start = text.find("{")
        if start == -1:
            return None
        depth = 0
        in_str = False
        esc = False
        for i in range(start, len(text)):
            ch = text[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[start:i + 1]
        return None

    @staticmethod
    def _parse_structured(text: str, schema: Type[Any]) -> Any:
        # Tolerate fenced output (```json ... ```) defensively.
        cleaned = text.strip()
        if cleaned.startswith("```"):
            cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
            cleaned = re.sub(r"\s*```\s*$", "", cleaned)
        try:
            data = json.loads(cleaned)
        except json.JSONDecodeError:
            # Local/open models often surround the object with prose. Recover
            # the first balanced {...} object rather than losing the verdict.
            snippet = LLMGateway._extract_json_object(cleaned)
            if snippet is None:
                raise LLMProviderError(
                    f"response not valid JSON and no JSON object found: "
                    f"{cleaned[:200]!r}"
                )
            try:
                data = json.loads(snippet)
            except json.JSONDecodeError as e:
                raise LLMProviderError(f"recovered JSON still invalid: {e}") from e
        try:
            return schema.model_validate(data)  # type: ignore[attr-defined]
        except AttributeError:
            return data  # Not a Pydantic model, return raw dict
        except Exception as e:
            raise LLMProviderError(f"response failed schema validation: {e}") from e

    def _dispatch(self, prompt: str, system: Optional[str], req: LLMRequest) -> LLMResponse:
        if self.provider == "anthropic":
            return self._call_anthropic(prompt, system, req)
        if self.provider == "openai":
            return self._call_openai(prompt, system, req)
        if self.provider == "gemini":
            return self._call_gemini(prompt, system, req)
        if self.provider in OPENAI_HTTP_PROVIDERS:
            return self._call_local(prompt, system, req)
        raise LLMProviderError(f"no dispatcher for provider '{self.provider}'")

    def _call_anthropic(self, prompt: str, system: Optional[str], req: LLMRequest) -> LLMResponse:
        kwargs: dict[str, Any] = {
            "model": self.model,
            "max_tokens": req.max_tokens,
            "temperature": req.temperature,
            "messages": [{"role": "user", "content": prompt}],
        }
        if system:
            if req.cache_static_prefix:
                kwargs["system"] = [{
                    "type": "text", "text": system,
                    "cache_control": {"type": "ephemeral"},
                }]
            else:
                kwargs["system"] = system

        result = self._client.messages.create(**kwargs)
        text = "".join(
            block.text for block in result.content if getattr(block, "type", "") == "text"
        )
        usage = getattr(result, "usage", None)
        err: Optional[str] = None
        if not text:
            stop = getattr(result, "stop_reason", None)
            err = (f"empty response (stop_reason={stop})" if stop
                   else "empty response from Anthropic")
        return LLMResponse(
            text=text, provider="anthropic", model=self.model,
            input_tokens=getattr(usage, "input_tokens", 0) if usage else 0,
            output_tokens=getattr(usage, "output_tokens", 0) if usage else 0,
            cached_tokens=getattr(usage, "cache_read_input_tokens", 0) if usage else 0,
            error=err,
        )

    def _call_openai(self, prompt: str, system: Optional[str], req: LLMRequest) -> LLMResponse:
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        base: dict[str, Any] = {"model": self.model, "messages": messages}
        try:
            result = self._client.chat.completions.create(
                **base, max_tokens=req.max_tokens, temperature=req.temperature,
            )
        except Exception as e:  # noqa: BLE001
            # Reasoning models (o1/o3/gpt-5 family) rename max_tokens →
            # max_completion_tokens and only accept the default temperature.
            # Detect that specific rejection and retry so a pinned newer model
            # works instead of silently failing every AI call.
            msg = str(e).lower()
            if "max_completion_tokens" in msg or ("temperature" in msg and "unsupported" in msg) \
                    or "max_tokens" in msg:
                result = self._client.chat.completions.create(
                    **base, max_completion_tokens=req.max_tokens,
                )
            else:
                raise
        choice = result.choices[0] if result.choices else None
        message = getattr(choice, "message", None) if choice else None
        text = (getattr(message, "content", None) or "") if message else ""
        usage = getattr(result, "usage", None)
        err: Optional[str] = None
        if not text:
            refusal = getattr(message, "refusal", None) if message else None
            finish = getattr(choice, "finish_reason", None) if choice else None
            if refusal:
                err = f"model refused: {refusal}"
            elif finish and finish != "stop":
                err = f"empty response (finish_reason={finish})"
            else:
                err = "empty response from OpenAI"
        return LLMResponse(
            text=text, provider="openai", model=self.model,
            input_tokens=getattr(usage, "prompt_tokens", 0) if usage else 0,
            output_tokens=getattr(usage, "completion_tokens", 0) if usage else 0,
            error=err,
        )

    def _call_gemini(self, prompt: str, system: Optional[str], req: LLMRequest) -> LLMResponse:
        # `system` is the PREPARED system prompt from _prepare(): redacted and,
        # for structured requests, carrying the JSON-schema instruction. Using
        # it (not the raw req.system) is what makes response_schema work on
        # Gemini, without the schema hint the model free-forms and structured
        # parsing yields empty/degenerate objects.
        if self._gemini_sdk == "new":
            # Current SDK (`google-genai`): client-based, supports a real
            # system_instruction rather than prepending it to the prompt.
            from google.genai import types  # type: ignore[import-not-found]

            # CRITICAL: Gemini 2.5 models (which "gemini-flash-latest" resolves
            # to) run an internal "thinking" pass by DEFAULT that spends the
            # output-token budget on hidden reasoning BEFORE emitting any visible
            # text. With HEAVEN's bounded max_output_tokens that regularly
            # consumes the *entire* budget, so `.text` comes back empty
            # (finish_reason=MAX_TOKENS) and every AI feature silently falls back
            # to its non-LLM path, the exact "AI does nothing / only generic
            # remediation" symptom. Disable thinking so the full budget produces
            # answer text: faster, cheaper, and never empty.
            base_kwargs: dict[str, Any] = dict(
                max_output_tokens=req.max_tokens,
                temperature=req.temperature,
                system_instruction=system or None,
            )
            # Native structured output: when a Pydantic schema is requested, ask
            # Gemini to emit JSON that conforms to it (response_mime_type +
            # response_schema) instead of relying on prose + regex recovery. This
            # is the robust path, the SDK returns clean JSON that `.text` yields
            # verbatim, and is what fixes the "LLM did not return a usable
            # verdict" FP-review failure when the model wraps the object in prose.
            # Guarded: a schema the SDK's converter can't represent degrades to
            # the hint-only path (the schema hint is already in `system`).
            schema = req.response_schema
            if (schema is not None and hasattr(schema, "model_json_schema")
                    and getattr(self, "_gemini_native_schema_ok", True)):
                try:
                    types.GenerateContentConfig(
                        response_mime_type="application/json",
                        response_schema=schema, **base_kwargs,
                    )
                    base_kwargs["response_mime_type"] = "application/json"
                    base_kwargs["response_schema"] = schema
                except Exception:  # noqa: BLE001 - schema not SDK-convertible
                    logger.debug("gemini native response_schema unsupported for "
                                 f"{getattr(schema, '__name__', schema)!r}; "
                                 "using JSON-hint path", exc_info=True)
            thinking_cfg = getattr(types, "ThinkingConfig", None)
            if thinking_cfg is not None:
                config = types.GenerateContentConfig(
                    thinking_config=thinking_cfg(thinking_budget=0), **base_kwargs,
                )
            else:  # older SDK without ThinkingConfig, nothing to disable
                config = types.GenerateContentConfig(**base_kwargs)
            try:
                result = self._client.models.generate_content(
                    model=self.model, contents=prompt, config=config,
                )
            except Exception as first_err:
                # Two distinct first-call failures are recoverable on one retry:
                #  1. A few models (e.g. gemini-2.5-pro) reject a zero thinking
                #     budget, retry with thinking on and a larger budget.
                #  2. The Gemini *Developer* API rejects a response_schema that
                #     carries `additionalProperties` (Pydantic v2 emits it for
                #     dict / model-with-extra fields): "additionalProperties is
                #     only supported in Gemini Enterprise Agent Platform mode".
                #     Retrying with the SAME schema just fails again, so drop to
                #     the JSON-hint path (the schema hint is already in `system`)
                #     and let `_parse_structured` recover the object.
                msg = str(first_err).lower()
                schema_rejected = ("additionalproperties" in msg
                                   or "response_schema" in msg
                                   or "response schema" in msg
                                   or "not supported in the schema" in msg)
                retry_kwargs: dict[str, Any] = dict(
                    max_output_tokens=max(req.max_tokens, 2048) + 1024,
                    temperature=req.temperature,
                    system_instruction=system or None,
                )
                if base_kwargs.get("response_schema") is not None and not schema_rejected:
                    retry_kwargs["response_mime_type"] = "application/json"
                    retry_kwargs["response_schema"] = base_kwargs["response_schema"]
                elif schema_rejected:
                    # This endpoint (Gemini Developer API) won't take our schema,
                    # stop attempting native structured output for the rest of the
                    # session so later calls go straight to the JSON-hint path.
                    self._gemini_native_schema_ok = False
                config = types.GenerateContentConfig(**retry_kwargs)
                result = self._client.models.generate_content(
                    model=self.model, contents=prompt, config=config,
                )
        else:
            # Legacy SDK (`google-generativeai`): no distinct system message in
            # the basic API, so prepend it to the user prompt instead.
            full_prompt = (system + "\n\n" + prompt) if system else prompt
            result = self._client.generate_content(
                full_prompt,
                generation_config={
                    "max_output_tokens": req.max_tokens,
                    "temperature": req.temperature,
                },
            )

        # `.text` is a property that can be None (or warn) when a response has no
        # text part, safety block, or MAX_TOKENS with nothing but thinking. Read
        # it defensively and, when empty, surface *why* so the caller sees a real
        # reason instead of a silent blank (which just looks like "AI is broken").
        try:
            text = getattr(result, "text", "") or ""
        except Exception:  # noqa: BLE001 - malformed candidate, treat as empty
            text = ""
        usage = getattr(result, "usage_metadata", None)
        err: Optional[str] = None
        if not text:
            err = self._gemini_empty_reason(result)
        return LLMResponse(
            text=text, provider="gemini", model=self.model,
            input_tokens=getattr(usage, "prompt_token_count", 0) if usage else 0,
            output_tokens=getattr(usage, "candidates_token_count", 0) if usage else 0,
            error=err,
        )

    def _call_local(self, prompt: str, system: Optional[str], req: LLMRequest) -> LLMResponse:
        """Call an OpenAI-compatible `/chat/completions` endpoint over plain HTTP.

        Serves the local runtimes (Ollama / LM Studio / llama.cpp / vLLM / LocalAI)
        and the remote DeepSeek cloud API, all share this one schema. Structured
        output asks for JSON mode when a schema is set and otherwise rides the
        schema-hint-in-system + JSON-parse path (see `_prepare`/`_parse_structured`).
        A dead local endpoint raises a distinct 'unreachable' error so `complete()`
        fails fast; a remote provider's transient errors are retried normally."""
        import httpx
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": req.temperature,
            "max_tokens": req.max_tokens,
            "stream": False,
        }
        # When we need structured output, ask the OpenAI-compatible local server
        # (Ollama, LM Studio, vLLM, LocalAI) for JSON mode. Small local models
        # otherwise pad the JSON with prose, which the strict parser rejected,
        # the exact cause of the "no usable verdict" FP-review failure. The
        # robust extractor in `_parse_structured` is the safety net if a server
        # ignores the hint.
        if req.response_schema is not None:
            payload["response_format"] = {"type": "json_object"}
        url = f"{self._local_base}/chat/completions"

        def _post(body: dict[str, Any]) -> "httpx.Response":
            resp = self._client.post(url, json=body)
            resp.raise_for_status()
            return resp

        try:
            try:
                r = _post(payload)
            except httpx.HTTPStatusError as e:
                # A few older local servers 400 on an unknown response_format.
                # Retry once without JSON mode; the extractor still recovers the
                # object from the model's prose-wrapped reply.
                if e.response.status_code == 400 and "response_format" in payload:
                    logger.debug(
                        "local server rejected response_format; retrying without "
                        "JSON mode"
                    )
                    payload.pop("response_format", None)
                    r = _post(payload)
                else:
                    raise
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout,
                httpx.PoolTimeout) as e:
            raise LLMProviderError(self._unreachable_msg(e)) from e
        except httpx.HTTPStatusError as e:
            body = ""
            try:
                body = e.response.text[:300]
            except Exception:  # noqa: BLE001 - best-effort error body
                logger.debug("suppressed non-fatal exception", exc_info=True)
            raise LLMProviderError(
                f"{self.provider} HTTP {e.response.status_code}: {body}") from e
        data = r.json()
        choices = data.get("choices") or []
        message = (choices[0].get("message") if choices else {}) or {}
        text = (message.get("content") or "").strip()
        usage = data.get("usage") or {}
        err: Optional[str] = None
        if not text:
            finish = choices[0].get("finish_reason") if choices else None
            err = (f"empty response from local model (finish_reason={finish})"
                   if finish else "empty response from local model")
        return LLMResponse(
            text=text, provider=self.provider, model=self.model,
            input_tokens=int(usage.get("prompt_tokens", 0) or 0),
            output_tokens=int(usage.get("completion_tokens", 0) or 0),
            error=err,
        )

    @staticmethod
    def _gemini_empty_reason(result: Any) -> str:
        """Best-effort explanation for an empty Gemini response."""
        feedback = getattr(result, "prompt_feedback", None)
        block = getattr(feedback, "block_reason", None) if feedback else None
        if block:
            return f"prompt blocked by safety filter ({block})"
        candidates = getattr(result, "candidates", None) or []
        if candidates:
            finish = getattr(candidates[0], "finish_reason", None)
            if finish is not None:
                name = getattr(finish, "name", str(finish))
                if name == "MAX_TOKENS":
                    return ("response truncated before any text (MAX_TOKENS), "
                            "raise max_tokens")
                if name not in ("STOP", "FINISH_REASON_UNSPECIFIED"):
                    return f"response stopped: {name}"
        return "empty response from Gemini"

    @staticmethod
    def _is_retryable(exc: Exception) -> bool:
        """Whether an LLM error is worth retrying on a short backoff.

        Retry genuinely transient conditions (500/502/503/504, model overloaded,
        deadline/timeout, connection reset). Do NOT retry quota-exhaustion, rate
        limits, auth failures or malformed requests, those won't recover in a
        few seconds, so retrying only delays an inevitable fallback. Errantly
        classifying is low-risk: worst case is one extra fallback vs. a few
        wasted retries.
        """
        msg = str(exc).lower()
        return not any(
            tok in msg for tok in (_RATELIMIT_ERROR_TOKENS + _AUTH_ERROR_TOKENS)
        )

    @staticmethod
    def _is_ratelimit_error(exc: Exception) -> bool:
        """Whether an error is a quota/rate-limit (429), the class that arms the
        cooldown breaker. A subset of the non-retryable set (auth errors are
        non-retryable too, but fail instantly, so they don't warrant a cooldown)."""
        msg = str(exc).lower()
        return any(tok in msg for tok in _RATELIMIT_ERROR_TOKENS)

    @staticmethod
    def _is_overload_error(exc: Exception) -> bool:
        """Whether an error is a server overload / deadline / gateway timeout,
        retryable, but capped to one quick retry, and arms the short overload
        cooldown when it persists. Distinct from a 429 (which never retries) and
        from an auth error (which fails instantly)."""
        msg = str(exc).lower()
        return any(tok in msg for tok in _OVERLOAD_ERROR_TOKENS)

    @staticmethod
    def _is_local_unreachable(exc: Exception) -> bool:
        """Whether an error means a LOCAL endpoint isn't answering (server down,
        connection refused, timed out). Used only on the local path to fail fast
        rather than retry a server that won't come up in a second."""
        msg = str(exc).lower()
        return any(tok in msg for tok in (
            "unreachable", "connection refused", "connecterror", "connecttimeout",
            "failed to establish", "no route to host", "connection reset",
            "timed out", "read timeout", "name or service not known",
            "nodename nor servname", "all connection attempts failed",
        ))

    # ── hybrid fallback ──────────────────────────────────────────────────────

    def _ensure_local_primary_ready(self) -> None:
        """Best-effort, at most once per gateway: when the PRIMARY provider is Ollama
        and its server isn't running, start it so the first completion doesn't fail
        'unreachable' and silently degrade a whole scan's AI layer to the non-LLM
        path. This is the local mirror of the cloud→local autostart in
        :func:`_auto_local_fallback`, and it is what makes an offline scan work
        hands-free: `offline_install.sh` forces the primary to Ollama, and the
        air-gapped box usually has Ollama installed with a model pulled but the
        daemon not yet running. A no-op when the server is already up, Ollama isn't
        installed, the primary isn't Ollama, or ``HEAVEN_OLLAMA_AUTOSTART=0``. Runs
        inside the sync ``complete`` path (which ``acomplete`` dispatches to a
        thread), so it never blocks the event loop. Never raises. Reads state
        defensively so a gateway built via ``__new__`` in tests never AttributeErrors
        (same pattern as :func:`_auto_local_fallback`)."""
        if getattr(self, "_local_autostart_tried", False):
            return
        self._local_autostart_tried = True
        # Only Ollama: a generic ``local`` endpoint is an operator-managed server we
        # must never spawn, and a cloud primary has its own path.
        if getattr(self, "provider", "") != "ollama" or not _ollama_autostart_enabled():
            return
        try:
            from heaven.ai import local_llm
            if local_llm.ollama_reachable(timeout=1.0):
                return  # already up, nothing to do
            if not local_llm.is_ollama_installed():
                return  # nothing to start; the call will degrade with a clear hint
            if local_llm.start_ollama_server(wait_s=8.0):
                logger.info(
                    "started the local Ollama server for the %s AI primary",
                    "offline" if is_offline() else "local",
                )
        except Exception:  # noqa: BLE001 - best effort; a live call still degrades cleanly
            logger.debug("local-primary Ollama autostart failed", exc_info=True)

    def _auto_local_fallback(self) -> str:
        """Resolve a keyless local runtime to fall back to when a keyed cloud
        primary is cooling down and no explicit fallback is configured.

        Probed once and cached: a reachable Ollama with at least one model wins,
        otherwise there is no auto fallback and the caller degrades to its non-LLM
        path exactly as before. Restricted to a configured cloud primary, a local
        primary has no quota to dodge and an unconfigured gateway stays
        deterministic by design. Never raises."""
        if getattr(self, "_auto_fallback_resolved", False):
            return getattr(self, "_auto_fallback_provider", "")
        self._auto_fallback_resolved = True
        self._auto_fallback_provider = ""
        # Only a configured, keyed cloud primary benefits (read defensively so a
        # gateway built via ``__new__`` in tests never AttributeErrors).
        if (getattr(self, "_is_local", False)
                or not getattr(self, "_allow_fallback", False)
                or getattr(self, "_client", None) is None
                or not _auto_fallback_enabled()):
            return ""
        try:
            from heaven.ai import local_llm
            models = local_llm.list_models(timeout=2.0)
            if not models and local_llm.is_ollama_installed():
                # Ollama is installed (often with models already pulled) but its
                # daemon is not running, so a cloud primary that stalls would
                # degrade to the non-LLM path with a capable local model sitting
                # idle. Start the server once, best-effort and bounded, then
                # re-probe so the fallback actually has a live endpoint. A no-op
                # when the server is already up, and gated by the same
                # HEAVEN_LLM_AUTO_FALLBACK switch checked above, so =0 keeps
                # HEAVEN from spawning it.
                if local_llm.start_ollama_server(wait_s=8.0):
                    models = local_llm.list_models(timeout=2.0)
            if models:
                self._auto_fallback_provider = "ollama"
                # Pin a model that is actually installed: prefer the configured
                # default when present, else the first available tag. This avoids a
                # 404 on the hard-coded default (e.g. qwen2.5:7b) when the operator
                # pulled a different model, and prevents the fallback from
                # inheriting a cloud model name from HEAVEN_LLM_MODEL.
                default = PROVIDER_DEFAULT_MODELS.get("ollama", "")
                self._auto_fallback_model = default if default in models else models[0]
        except Exception:  # noqa: BLE001 - probe is best-effort; no fallback on error
            logger.debug("auto local-fallback probe failed", exc_info=True)
        return self._auto_fallback_provider

    def _cloud_fallback_providers(self) -> list[str]:
        """Other cloud providers the operator has a key for, as an ordered failover
        list for a cooling-down cloud primary. Same gate as the local hop: only a
        configured, keyed CLOUD primary reaches out (an air-gapped local setup never
        auto-calls a cloud key), and only while HEAVEN_LLM_AUTO_FALLBACK is on. The
        primary and the first-hop provider are excluded so neither is tried twice.
        Read defensively so a gateway built via ``__new__`` in tests never raises."""
        if (getattr(self, "_is_local", False)
                or getattr(self, "_client", None) is None
                or not getattr(self, "_allow_fallback", False)
                or not _auto_fallback_enabled()):
            return []
        skip = {self.provider}
        try:
            first = self._fallback_target()   # explicit fallback or auto-local hop
        except Exception:  # noqa: BLE001 - a probe failure must never break failover
            first = ""
        if first:
            skip.add(first)
        return [
            name for name in ("anthropic", "openai", "gemini", "deepseek")
            if name not in skip and os.environ.get(PROVIDER_KEY_ENVS.get(name, ""))
        ]

    def _cloud_fallback_gateways(self) -> list["LLMGateway"]:
        """Lazily build (and cache) one secondary gateway per keyed cloud provider in
        the failover list. Each is pinned to its OWN default model (never inheriting
        the primary's HEAVEN_LLM_MODEL) and built with allow_fallback=False so it
        cannot recurse. Candidates that cannot initialize (missing SDK, bad key) are
        dropped, so the list only ever holds gateways ready to serve a call."""
        cached = getattr(self, "_cloud_fallback_gws", None)
        if cached is not None:
            return cached
        gws: list["LLMGateway"] = []
        for name in self._cloud_fallback_providers():
            try:
                gw = LLMGateway(
                    provider=name,
                    model=PROVIDER_DEFAULT_MODELS.get(name) or None,
                    allow_fallback=False,
                )
            except Exception:  # noqa: BLE001 - a broken candidate must never crash the primary
                logger.debug("cloud fallback gateway init failed", exc_info=True)
                continue
            if gw.available:
                gws.append(gw)
        self._cloud_fallback_gws = gws
        return gws

    def _fallback_target(self) -> str:
        """The effective fallback provider: an explicit one wins, else an
        auto-detected local runtime."""
        return getattr(self, "fallback_provider", "") or self._auto_local_fallback()

    def _should_fallback(self, resp: LLMResponse) -> bool:
        """Fall back only when this gateway allows it, at least one fallback is
        available (the first hop, explicit or auto-local, OR another keyed cloud
        provider), and the primary result is not usable."""
        if resp.ok():
            return False
        if not getattr(self, "_allow_fallback", False):
            return False
        return bool(self._fallback_target()) or bool(self._cloud_fallback_providers())

    def _get_fallback_gateway(self) -> Optional["LLMGateway"]:
        """Lazily build (and cache) the secondary gateway. Built with
        allow_fallback=False so it can never recurse into another fallback."""
        if getattr(self, "_fallback_gw", None) is not None:
            return self._fallback_gw
        prov = self._fallback_target()
        if not prov:
            return None
        # Pin the installed model only for the auto-detected local fallback, so it
        # never inherits HEAVEN_LLM_MODEL (a cloud model) or an uninstalled default.
        # An explicit fallback provider resolves its own model from env/defaults.
        model = ""
        if not getattr(self, "fallback_provider", "") and prov == getattr(
                self, "_auto_fallback_provider", ""):
            model = getattr(self, "_auto_fallback_model", "") or ""
        try:
            gw = LLMGateway(provider=prov, model=model or None, allow_fallback=False)
        except Exception:  # noqa: BLE001 - a broken fallback must never crash the primary
            logger.debug("fallback gateway init failed", exc_info=True)
            return None
        self._fallback_gw = gw
        return gw

    def has_usable_fallback(self) -> bool:
        """Whether a real fallback (the first hop, explicit or auto-local, or another
        keyed cloud provider) is ready to serve a call right now. The fleet brain
        uses this so a cooling-down cloud primary still reports 'available' when a
        keyless local model OR another configured provider can take over. Cheap after
        the first call (the probes + gateways are cached)."""
        if not getattr(self, "_allow_fallback", False):
            return False
        try:
            gw = self._get_fallback_gateway()
            if gw is not None and gw.available:
                return True
            return any(g.available for g in self._cloud_fallback_gateways())
        except Exception:  # noqa: BLE001 - availability must never raise
            logger.debug("fallback readiness check failed", exc_info=True)
            return False

    def _fallback_complete(self, req: LLMRequest) -> Optional[LLMResponse]:
        """Try each configured fallback in order until one returns a usable answer:
        the first hop (explicit fallback or auto-local), then every other keyed cloud
        provider. Returns the first ok response, else the last error seen, else None
        when no fallback is configured."""
        last: Optional[LLMResponse] = None
        gw = self._get_fallback_gateway()
        if gw is not None and gw.available:
            logger.info(f"LLM falling back to '{gw.provider}' ({gw.model})")
            resp = gw.complete(req)
            if resp.ok():
                return resp
            last = resp
        for sib in self._cloud_fallback_gateways():
            if not sib.available:
                continue
            logger.info(f"LLM failing over to '{sib.provider}' ({sib.model})")
            resp = sib.complete(req)
            if resp.ok():
                return resp
            last = resp
        return last

    # ── rate-limit circuit breaker ────────────────────────────────────────

    def _ratelimit_gate(self) -> Optional[str]:
        """If a cooldown is active (quota OR overload, both share this window),
        return the short-circuit message so the caller falls back immediately;
        otherwise None. The ``reason`` carries the actual cause. Read defensively
        so gateways built via ``__new__`` in tests never AttributeError."""
        until = getattr(self, "_ratelimited_until", 0.0)
        if until <= 0.0:
            return None
        remaining = until - time.monotonic()
        if remaining <= 0.0:
            return None
        reason = getattr(self, "_ratelimit_reason", "") or "provider busy"
        return (f"provider cooling down: skipping LLM call for {remaining:.0f}s "
                f"(after: {reason})")

    def _set_cooldown(self, exc: Exception, window: float, label: str) -> None:
        """Set the shared self-clearing cooldown window. Both breakers (quota and
        overload) route through here so they can't drift; the reason string carries
        the actual cause. Reads the lock defensively so a gateway built via
        ``__new__`` in tests never AttributeErrors."""
        deadline = time.monotonic() + window
        reason = str(exc)[:200]
        lock = getattr(self, "_ratelimit_lock", None)
        if lock is not None:
            with lock:
                self._ratelimited_until = deadline
                self._ratelimit_reason = reason
        else:  # __new__-built test double without a lock
            self._ratelimited_until = deadline
            self._ratelimit_reason = reason
        logger.warning(
            f"LLM {label}: pausing LLM calls for {window:.0f}s "
            f"(further calls fall back to non-LLM paths): {exc}"
        )

    def _arm_ratelimit_cooldown(self, exc: Exception) -> None:
        """Enter a cooldown after a rate-limit error so the rest of a scan's
        LLM calls short-circuit instead of each round-tripping a doomed 429.
        Window = server Retry-After hint when present, else the default floor,
        always clamped to MAX_RATELIMIT_COOLDOWN_S. HEAVEN_LLM_RATELIMIT_COOLDOWN=0
        disables the breaker."""
        cooldown = _ratelimit_cooldown_s()
        # Record the 429 timestamp even when the breaker is disabled, so a
        # following slow deadline is still recognised as continued rate-limiting.
        self._last_ratelimit_at = time.monotonic()
        if cooldown <= 0.0:
            return
        hint = _parse_retry_after(str(exc))
        window = max(1.0, min(hint if hint is not None else cooldown, MAX_RATELIMIT_COOLDOWN_S))
        self._set_cooldown(exc, window, "rate-limited")

    def _arm_overload_cooldown(self, exc: Exception) -> None:
        """Enter a SHORT cooldown after a persistent overload/deadline so a bulk
        pass stops hammering a busy provider and falls back to its non-LLM path.
        Window = Retry-After hint when present, else the short default, clamped to
        MAX_OVERLOAD_COOLDOWN_S. Never shortens a longer quota cooldown already in
        effect. HEAVEN_LLM_OVERLOAD_COOLDOWN=0 disables it."""
        cooldown = _overload_cooldown_s()
        if cooldown <= 0.0:
            return
        # A quota 429 cooldown is longer and more authoritative, don't stomp it.
        if self._ratelimit_gate() is not None:
            return
        # A deadline/overload landing soon after a real 429 is the same throttled
        # free tier serving slow 504s to the bulk pass, not a one-off blip. Escalate
        # to the long rate-limit cooldown so the rest of the pass short-circuits
        # instead of round-tripping ~14 more multi-second timeouts.
        last_429 = getattr(self, "_last_ratelimit_at", 0.0)
        if last_429 > 0.0 and (time.monotonic() - last_429) <= RATELIMIT_STICKY_WINDOW_S:
            self._arm_ratelimit_cooldown(exc)
            return
        hint = _parse_retry_after(str(exc))
        window = max(1.0, min(hint if hint is not None else cooldown, MAX_OVERLOAD_COOLDOWN_S))
        self._set_cooldown(exc, window, "provider overloaded")

    def _audit(self, req: LLMRequest, resp: LLMResponse) -> None:
        """Emit one structured log line per call, picked up by the audit handler."""
        logger.info(
            f"llm_call provider={resp.provider} model={resp.model} "
            f"in_tok={resp.input_tokens} out_tok={resp.output_tokens} "
            f"cached_tok={resp.cached_tokens} latency_ms={resp.latency_ms:.0f} "
            f"redactions={resp.redactions_applied} ok={resp.ok()}"
        )


# ═══════════════════════════════════════════
# SINGLETON
# ═══════════════════════════════════════════
#
# The gateway is a process-wide singleton, but a long-running `heaven serve`
# lets the operator add/replace an API key at runtime (Settings page,
# `heaven config set`). A naive cache-forever singleton would keep serving the
# stale (often empty) client until the next restart, the classic "I added my
# key but the AI still does nothing" bug. So the cache is keyed on a fingerprint
# of the env vars that DEFINE the gateway: whenever any of them changes, the
# next get_gateway() transparently rebuilds. That makes a saved key take effect
# on the very next AI call with no restart and without relying on any caller
# remembering to invoke reset_gateway(). A lock keeps it correct under the
# threaded API server (acomplete → asyncio.to_thread runs calls concurrently).

# Env vars whose value determines which client get_gateway() builds. If any of
# these changes, the cached gateway is stale and must be rebuilt.
_GATEWAY_ENV_KEYS = (
    "HEAVEN_OFFLINE",               # air-gap switch: forces a local provider
    "HEAVEN_LLM_PROVIDER",
    "HEAVEN_LLM_MODEL",
    "HEAVEN_OLLAMA_HOST",           # local: Ollama endpoint
    "HEAVEN_LLM_BASE_URL",          # local: generic OpenAI-compatible endpoint
    "DEEPSEEK_BASE_URL",            # deepseek: base-URL override
    "HEAVEN_LLM_FALLBACK_PROVIDER", # hybrid fallback target
    "HEAVEN_LLM_AUTO_FALLBACK",     # auto cloud→local fallback on/off
    # Cloud keys + HEAVEN_LLM_API_KEY (local bearer). The "" for keyless Ollama
    # is filtered out, it's not a real env var.
    *(e for e in PROVIDER_KEY_ENVS.values() if e),
)

_gateway: Optional[LLMGateway] = None
_gateway_fingerprint: Optional[str] = None
_gateway_lock = threading.Lock()


def _env_fingerprint() -> str:
    """Hash of the gateway-defining env vars. Hashed (not stored raw) so no key
    value lingers in a module global; only used to detect change, never logged."""
    h = hashlib.sha256()
    for key in _GATEWAY_ENV_KEYS:
        h.update(key.encode())
        h.update(b"=")
        h.update((os.environ.get(key) or "").encode())
        h.update(b"\x00")
    return h.hexdigest()


def get_gateway() -> LLMGateway:
    """Process-wide gateway that self-heals when its env changes.

    Rebuilds automatically whenever a provider/model/key env var differs from
    when the cached instance was built, so a key saved at runtime takes effect
    on the next call, no restart, no reliance on an explicit reset. Thread-safe.
    """
    global _gateway, _gateway_fingerprint
    fingerprint = _env_fingerprint()
    with _gateway_lock:
        if _gateway is None or _gateway_fingerprint != fingerprint:
            _gateway = LLMGateway()
            _gateway_fingerprint = fingerprint
        return _gateway


def reset_gateway() -> None:
    """Drop the cached gateway so the next get_gateway() rebuilds from scratch.

    Self-healing already covers env changes; this stays as an explicit, immediate
    invalidation (used by apply_settings and the test-LLM endpoint) and by tests.
    """
    global _gateway, _gateway_fingerprint
    with _gateway_lock:
        _gateway = None
        _gateway_fingerprint = None
