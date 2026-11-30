// HEAVEN: AI model picker (provider-aware, dynamic, availability + download).
//
// The model chooser on the Settings page. For a cloud provider it shows a
// dropdown of that provider's models (discovered live from its API when a key is
// set, a broad offline catalog otherwise) plus a "Custom…" escape hatch. For the
// local Ollama provider it becomes AVAILABILITY-AWARE: every model is tagged
// "installed" or "not installed", and a not-installed model can be DOWNLOADED
// right here, the pull streams over the same WebSocket the setup wizard uses. So
// an operator can pick a model that's ready, or grab one that isn't, without
// leaving the field. That closes the "the list is static, no way to get a model"
// gap.
//
// The list is DYNAMIC, not static: the backend discovers each provider's models
// live, and the Ollama view reflects what is actually pulled on this machine. It
// reacts to the provider chosen above it and writes the plain model string into
// the Settings draft/save pipeline (onChange), so nothing else in the save flow
// changes. Theme-aware via CSS variables; identical in light & dark.

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Settings as SettingsApi, openLocalPullStream } from "../api";
import { useToast } from "./Toast.jsx";

// Use backgroundColor (not the `background` shorthand): a bare <select> now gets
// appearance:none + a custom chevron via background-image from index.css, and a
// `background` shorthand here would reset that image and leave the arrow gone.
const inputStyle = {
  padding: "9px 12px", backgroundColor: "var(--bg-1)",
  border: "1px solid var(--border)", borderRadius: "var(--radius-md)",
  color: "var(--text-0)", fontSize: 13, fontFamily: "var(--font-ui)", outline: "none",
};

const linkBtnStyle = {
  background: "none", border: "none", color: "var(--brand)", cursor: "pointer",
  fontSize: 11.5, padding: 0, textDecoration: "underline",
};

const smallBtn = {
  padding: "6px 12px", borderRadius: "var(--radius-md)", fontSize: 12, cursor: "pointer",
  fontFamily: "var(--font-ui)", border: "1px solid var(--border)",
  background: "rgba(255,255,255,0.04)", color: "var(--text-0)",
};
const barTrack = {
  height: 8, borderRadius: 999, background: "rgba(255,255,255,0.08)",
  overflow: "hidden", border: "1px solid var(--border)", marginTop: 4,
};
const barFill = {
  height: "100%", background: "var(--brand-grad, var(--brand))", transition: "width 0.3s ease",
};

const CUSTOM = "__custom__";
const DEFAULT_OPT = "__default__";

// A recommended model is prefixed so the operator can spot the curated pick among
// a long live roster; the note is appended after a comma.
const optLabel = (m) =>
  `${m.recommended ? "★ " : ""}${m.label || m.id}${m.note ? `, ${m.note}` : ""}`;

// Ollama option label carries its availability so the dropdown itself shows what
// is ready vs. what would need a download.
const ollamaOptLabel = (m) =>
  `${m.recommended ? "★ " : ""}${m.label || m.id}` +
  `${m.installed ? " (installed ✓)" : " (not installed)"}` +
  `${m.note ? `, ${m.note}` : ""}`;

export default function AIModelPicker({ provider, value, onChange }) {
  const prov = (provider || "").toLowerCase();
  const toast = useToast();
  const [catalog, setCatalog] = useState(null);
  const [local, setLocal] = useState(null);           // aiLocalStatus() for Ollama
  const [refreshing, setRefreshing] = useState(false);
  const [customMode, setCustomMode] = useState(false);
  const [pull, setPull] = useState(null);             // { model, percent, status } while pulling
  const wsRef = useRef(null);
  const prevProvRef = useRef(prov);                   // detect a provider switch

  // Tear down a live pull socket if the field unmounts mid-download.
  useEffect(() => () => { try { wsRef.current?.close(); } catch { /* noop */ } }, []);

  const loadCatalog = useCallback((refresh) =>
    SettingsApi.aiModels(refresh)
      .then((d) => { if (d) setCatalog(d); })
      .catch(() => setCatalog((c) => c || { providers: {} })), []);
  const loadLocal = useCallback(() =>
    SettingsApi.aiLocalStatus().then(setLocal).catch(() => setLocal(null)), []);

  useEffect(() => { loadCatalog(false); }, [loadCatalog]);
  // The installed/not-installed tags come from the local runtime status; (re)load
  // it whenever the Ollama view is active so the badges reflect this machine.
  useEffect(() => { if (prov === "ollama") loadLocal(); }, [prov, loadLocal]);

  const providersMap = catalog?.providers || {};
  const pinfo = providersMap[prov] || null;
  const providerDefault = pinfo?.default || "";
  const activeModel = catalog?.model || "";

  const installedTags = useMemo(() => local?.models || [], [local]);
  const ollamaReachable = !!local?.reachable;

  // The Ollama roster: the catalog's curated/live list, plus any pulled tag the
  // catalog didn't mention, each flagged by whether it's installed here.
  const ollamaRoster = useMemo(() => {
    if (prov !== "ollama") return [];
    const base = (providersMap.ollama?.models || []).map((m) => ({ ...m }));
    const seen = new Set(base.map((m) => m.id));
    for (const tag of installedTags) {
      if (!seen.has(tag)) { base.push({ id: tag, label: tag, note: "" }); seen.add(tag); }
    }
    return base.map((m) => ({ ...m, installed: installedTags.includes(m.id) }));
  }, [prov, providersMap, installedTags]);

  // Provider order for the grouped view: curated order first, then any extra
  // provider the backend returned that we don't hard-code.
  const orderedProviders = useMemo(() => [
    ..._PROVIDER_ORDER,
    ...Object.keys(providersMap).filter((p) => !_PROVIDER_ORDER.includes(p)),
  ], [providersMap]);

  const grouped = !prov;
  const flatModels = useMemo(() => {
    if (grouped) {
      return orderedProviders.flatMap(
        (p) => (providersMap[p]?.models || []).map((m) => ({ ...m, _p: p })));
    }
    return (pinfo?.models || []).map((m) => ({ ...m, _p: prov }));
  }, [grouped, pinfo, providersMap, prov, orderedProviders]);

  // What ids are "known" in the current scope (so a custom id triggers the text
  // field). For Ollama, the roster is authoritative.
  const knownIds = useMemo(
    () => (prov === "ollama" ? ollamaRoster.map((m) => m.id) : flatModels.map((m) => m.id)),
    [prov, ollamaRoster, flatModels]);
  const isKnown = useMemo(() => !!value && knownIds.includes(value), [value, knownIds]);

  useEffect(() => {
    // Enter custom mode automatically if the saved value is a custom id.
    if (value && !isKnown && knownIds.length) setCustomMode(true);
  }, [value, isKnown, knownIds.length]);

  // When the operator switches provider, a model left over from the PREVIOUS
  // provider would otherwise be saved against the new one (e.g. gemini +
  // "claude-sonnet-5"), which that provider's API then rejects, the "AI stopped
  // working after I changed provider" trap. If the leftover value is a known model
  // of some OTHER provider (so clearly not valid here) we snap back to this
  // provider's default (blank = default, which always works). A custom/pinned id
  // that belongs to no provider's roster is left untouched, it may be a valid
  // custom model for the new endpoint, and we never silently discard what the
  // operator typed.
  useEffect(() => {
    const prev = prevProvRef.current;
    prevProvRef.current = prov;
    if (prev === prov || !prov || !value) return;   // no switch / auto / nothing to fix
    if (prov === "local") return;                   // free-text endpoint id, keep it
    const validHere = new Set(
      (prov === "ollama" ? ollamaRoster : (providersMap[prov]?.models || []))
        .map((m) => m.id));
    if (validHere.has(value)) return;               // already valid for the new provider
    const knownElsewhere = Object.entries(providersMap).some(
      ([p, info]) => p !== prov && (info?.models || []).some((m) => m.id === value));
    if (knownElsewhere) { setCustomMode(false); onChange(""); }
  }, [prov, value, providersMap, ollamaRoster, onChange]);

  function refresh() {
    setRefreshing(true);
    Promise.all([loadCatalog(true), prov === "ollama" ? loadLocal() : Promise.resolve()])
      .catch(() => { /* keep the last-good catalog on a failed refresh */ })
      .finally(() => setRefreshing(false));
  }

  function selectValue() {
    if (customMode || (value && !isKnown && knownIds.length)) return CUSTOM;
    if (!value) return DEFAULT_OPT;
    return value;
  }

  function onSelect(e) {
    const v = e.target.value;
    if (v === CUSTOM) { setCustomMode(true); return; }
    setCustomMode(false);
    onChange(v === DEFAULT_OPT ? "" : v);
  }

  // Stream an Ollama pull right from the picker (same WS as the setup wizard).
  function startPull(model) {
    const m = String(model || "").trim();
    if (!m) { toast?.error?.("Pick or enter a model to download"); return; }
    if (pull) return; // one at a time
    setPull({ model: m, percent: null, status: "starting…" });
    const ws = openLocalPullStream(m, (frame) => {
      if (frame.type === "progress") {
        setPull({ model: m, percent: frame.percent, status: frame.status || "downloading…" });
      } else if (frame.type === "error") {
        toast?.error?.(frame.error || "Download failed");
        setPull(null);
        try { wsRef.current?.close(); } catch { /* noop */ }
      } else if (frame.type === "done") {
        setPull(null);
        if (frame.ok) {
          toast?.success?.(`Downloaded ${m}`);
          setCustomMode(false);
          onChange(m);   // select the freshly-pulled model
          loadLocal();   // refresh installed tags → the badge flips to installed
        } else {
          toast?.error?.(`Could not download ${m}`);
          loadLocal();
        }
      }
    });
    if (!ws) { toast?.error?.("Not authenticated"); setPull(null); return; }
    wsRef.current = ws;
    ws.onerror = () => { toast?.error?.("Connection to server lost"); setPull(null); };
  }

  if (!catalog) {
    return <div className="dim" style={{ fontSize: 12 }}>Loading models…</div>;
  }

  // ── Ollama: availability-aware list with inline download ──────────────────
  if (prov === "ollama") {
    const effectiveId = value || providerDefault;
    const effInstalled = !!effectiveId && installedTags.includes(effectiveId);
    const showCustom = customMode || (value && !isKnown);
    return (
      <div style={{ display: "grid", gap: 8 }}>
        <select value={selectValue()} onChange={onSelect}
                style={{ ...inputStyle, paddingRight: 34, cursor: "pointer" }}>
          <option value={DEFAULT_OPT}>
            {`Provider default${providerDefault ? `, ${providerDefault}` : ""}`}
            {providerDefault
              ? (installedTags.includes(providerDefault) ? " (installed ✓)" : " (not installed)")
              : ""}
          </option>
          {ollamaRoster.map((m) => (
            <option key={m.id} value={m.id}>{ollamaOptLabel(m)}</option>
          ))}
          <option value={CUSTOM}>Custom model tag…</option>
        </select>

        {showCustom && (
          <input
            type="text"
            value={value || ""}
            placeholder="Any Ollama tag, e.g. llama3.1:8b / qwen2.5:14b"
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => onChange(e.target.value)}
            style={{ ...inputStyle, fontFamily: "var(--font-mono, monospace)" }}
          />
        )}

        {/* Availability + one-click download for the chosen model */}
        {!local ? (
          <div className="dim" style={{ fontSize: 11.5 }}>Checking local models…</div>
        ) : !ollamaReachable ? (
          <div className="dim" style={{ fontSize: 11.5, lineHeight: 1.6 }}>
            Ollama server isn't running, so models can't be downloaded or used yet.
            Start it with <code>ollama serve</code> (or open the Ollama app), then use
            the <b>Local AI</b> setup below. {local?.installed ? "" : "Ollama isn't installed. The setup card below has the one-line installer."}
          </div>
        ) : pull ? (
          <div>
            <div style={{ fontSize: 12, color: "var(--text-1)", marginBottom: 2 }}>
              Downloading <b>{pull.model}</b>, {pull.status}
              {pull.percent != null ? ` · ${pull.percent}%` : ""}
            </div>
            <div style={barTrack}>
              <div style={{ ...barFill, width: pull.percent != null ? `${pull.percent}%` : "40%",
                            opacity: pull.percent != null ? 1 : 0.6 }} />
            </div>
          </div>
        ) : effectiveId && !effInstalled ? (
          <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
            <span className="dim" style={{ fontSize: 11.5 }}>
              <code>{effectiveId}</code> isn't installed yet.
            </span>
            <button type="button" style={smallBtn} onClick={() => startPull(effectiveId)}>
              ↓ Download {effectiveId}
            </button>
          </div>
        ) : effectiveId && effInstalled ? (
          <div className="dim" style={{ fontSize: 11.5 }}>
            ✓ <code>{effectiveId}</code> is installed and ready.
          </div>
        ) : null}

        <div className="dim" style={{ fontSize: 11.5, display: "flex", gap: 10, flexWrap: "wrap",
                                      alignItems: "center" }}>
          <span>{installedTags.length} installed · {ollamaRoster.length} listed</span>
          {effectiveId ? <span>Will use: <code style={{ color: "var(--text-1)" }}>{effectiveId}</code></span> : null}
          {activeModel && activeModel !== value && (
            <span>· Active: <code>{activeModel}</code></span>
          )}
          <button type="button" onClick={refresh} disabled={refreshing} style={linkBtnStyle}>
            {refreshing ? "Refreshing…" : "Refresh"}
          </button>
        </div>
      </div>
    );
  }

  // ── Cloud providers + grouped/auto-detect view (unchanged behavior) ───────
  const freeTextOnly = prov === "local" || (!!catalog && !grouped && flatModels.length === 0);
  const effective = value || providerDefault || (prov ? "(provider default)" : "auto-detected");
  const groupsToShow = orderedProviders.filter((p) => (providersMap[p]?.models || []).length);
  const shownCount = grouped
    ? groupsToShow.reduce((n, p) => n + (providersMap[p]?.models?.length || 0), 0)
    : (pinfo?.models?.length || 0);
  const source = grouped ? null : pinfo?.source;
  const liveCount = grouped ? 0 : (pinfo?.live_count || 0);

  return (
    <div style={{ display: "grid", gap: 8 }}>
      {freeTextOnly ? (
        <input
          type="text"
          value={value || ""}
          placeholder={prov === "local"
            ? "Your served model id (required for a local endpoint)"
            : "Model id"}
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => onChange(e.target.value)}
          style={{ ...inputStyle, fontFamily: "var(--font-mono, monospace)" }}
        />
      ) : (
        <>
          <select value={selectValue()} onChange={onSelect} style={{ ...inputStyle, paddingRight: 34, cursor: "pointer" }}>
            <option value={DEFAULT_OPT}>
              {grouped
                ? "Provider default (auto-detect)"
                : `Provider default${providerDefault ? `, ${providerDefault}` : ""}`}
            </option>
            {grouped
              ? groupsToShow.map((p) => (
                  <optgroup key={p} label={_PROVIDER_LABELS[p] || p}>
                    {providersMap[p].models.map((m) => (
                      <option key={p + m.id} value={m.id}>{optLabel(m)}</option>
                    ))}
                  </optgroup>
                ))
              : flatModels.map((m) => (
                  <option key={m.id} value={m.id}>{optLabel(m)}</option>
                ))}
            <option value={CUSTOM}>Custom model id…</option>
          </select>
          {(customMode || (value && !isKnown)) && (
            <input
              type="text"
              value={value || ""}
              placeholder="Enter any model id (e.g. claude-opus-5 / gpt-4o / a pinned version)"
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => onChange(e.target.value)}
              style={{ ...inputStyle, fontFamily: "var(--font-mono, monospace)" }}
            />
          )}
        </>
      )}

      <div className="dim" style={{ fontSize: 11.5, display: "flex", gap: 10, flexWrap: "wrap",
                                    alignItems: "center" }}>
        {grouped && (
          <span>Tip: pick a provider above to narrow the list.</span>
        )}
        {!freeTextOnly && (
          <span>
            {shownCount} model{shownCount === 1 ? "" : "s"}
            {source === "live"
              ? ` · live (${liveCount})`
              : source === "catalog" ? " · catalog"
              : source === "curated" ? " · curated" : ""}
          </span>
        )}
        {source === "catalog" && !grouped && (
          <span>Add this provider's API key above for its live roster.</span>
        )}
        <span>Will use: <code style={{ color: "var(--text-1)" }}>{effective}</code></span>
        {activeModel && activeModel !== value && (
          <span>· Active: <code>{activeModel}</code></span>
        )}
        <button type="button" onClick={refresh} disabled={refreshing} style={linkBtnStyle}>
          {refreshing ? "Refreshing…" : "Refresh models"}
        </button>
        {!freeTextOnly && providerDefault && value && value !== providerDefault && (
          <button type="button" onClick={() => { setCustomMode(false); onChange(""); }}
            style={linkBtnStyle}>
            use recommended default
          </button>
        )}
      </div>
    </div>
  );
}

const _PROVIDER_ORDER = ["anthropic", "openai", "gemini", "deepseek", "ollama"];
const _PROVIDER_LABELS = {
  anthropic: "Anthropic (Claude)", openai: "OpenAI (GPT)",
  gemini: "Google Gemini", deepseek: "DeepSeek", ollama: "Ollama (local)",
  local: "Local (OpenAI-compatible)",
};
