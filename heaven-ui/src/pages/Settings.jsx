// HEAVEN: Settings page (API keys & integrations)
//
// The friendly home for every API key HEAVEN understands. Enter a key here and
// it's persisted to .env + the running server (GET/POST /api/settings), so it
// takes effect immediately, survives a restart, and the CLI sees it too, the
// exact same keys `heaven config` and `heaven init` manage. Secrets are never
// sent back to the browser in full; we only show a masked preview + "is it set".

import React, { useEffect, useMemo, useRef, useState } from "react";
import NavIcon from "../components/NavIcons.jsx";
import { Settings as SettingsApi, Egress as EgressApi, changePassword, getUser } from "../api";
import { safeHref } from "../safeHref";
import { useToast } from "../components/Toast.jsx";
import { SkeletonCard } from "../components/Skeleton.jsx";
import LocalAISetup from "../components/LocalAISetup.jsx";
import AIModelPicker from "../components/AIModelPicker.jsx";
import UpdatesPanel from "../components/UpdatesPanel.jsx";

export default function Settings() {
  const [status, setStatus] = useState(null);
  const [error, setError] = useState(null);
  const [draft, setDraft] = useState({});       // key -> new value (only touched keys)
  const [reveal, setReveal] = useState({});      // key -> bool (show secret input)
  const [saving, setSaving] = useState(false);
  const [llm, setLlm] = useState(null);          // test-llm result
  const [testing, setTesting] = useState(false);
  const [local, setLocal] = useState(null);      // aiLocalStatus(), local runtime
  const [nvd, setNvd] = useState(null);          // test-nvd result
  const [testingNvd, setTestingNvd] = useState(false);
  const nvdAutoTested = useRef(false);           // run the auto-check at most once
  // Egress / anonymity live actions (config itself is a normal settings group)
  const [egress, setEgress] = useState(null);        // GET /api/egress snapshot
  const [egressChk, setEgressChk] = useState(null);  // POST /api/egress/confirm result
  const [egressBusy, setEgressBusy] = useState(false);
  const [tunnelBusy, setTunnelBusy] = useState(false);
  // Voluntary password change (distinct from the forced-change-on-first-login flow)
  const [pwCurrent, setPwCurrent] = useState("");
  const [pwNext, setPwNext] = useState("");
  const [pwConfirm, setPwConfirm] = useState("");
  const [pwBusy, setPwBusy] = useState(false);
  const toast = useToast();
  const account = getUser();

  async function submitPasswordChange(e) {
    e.preventDefault();
    if (pwNext.length < 8) { toast.error("New password must be at least 8 characters"); return; }
    if (pwNext !== pwConfirm) { toast.error("New passwords do not match"); return; }
    setPwBusy(true);
    try {
      await changePassword(pwCurrent, pwNext);
      setPwCurrent(""); setPwNext(""); setPwConfirm("");
      toast.success("Password changed");
    } catch (err) {
      toast.error(err.message || "Password change failed");
    } finally {
      setPwBusy(false);
    }
  }

  function load() {
    SettingsApi.get().then(setStatus).catch((e) => setError(e.message));
  }
  useEffect(load, []);

  // Local-LLM runtime status for the "Local AI" card (installed / reachable /
  // models). Best-effort; the card only renders once this resolves. Exposed as a
  // function so the setup wizard can re-check after a pull / configure.
  const reloadLocal = React.useCallback(
    () => SettingsApi.aiLocalStatus().then(setLocal).catch(() => setLocal(null)),
    []);
  useEffect(() => { reloadLocal(); }, [reloadLocal]);

  const dirtyKeys = useMemo(() => Object.keys(draft), [draft]);

  // The LLM provider currently chosen (draft override wins over the saved value)
  //, drives which model list the AI model picker shows.
  const llmProvider = useMemo(() => {
    if ("HEAVEN_LLM_PROVIDER" in draft) return draft.HEAVEN_LLM_PROVIDER;
    if (!status) return "";
    for (const g of status.groups) {
      for (const s of g.settings) {
        if (s.key === "HEAVEN_LLM_PROVIDER") return s.value || "";
      }
    }
    return "";
  }, [draft, status]);

  // Is an NVD API key actually configured? (used to proactively validate it)
  const nvdKeySet = useMemo(() => {
    if (!status) return false;
    for (const g of status.groups) {
      for (const s of g.settings) {
        if (s.key === "NVD_API_KEY") return !!s.is_set;
      }
    }
    return false;
  }, [status]);

  // Is any AI provider configured? Drives the "AI is off" callout so a fresh
  // operator is pointed at the one-click local setup instead of a dead field.
  const aiConfigured = useMemo(() => {
    if (local && local.reachable && (local.models || []).length) return true;
    if (["ollama", "local"].includes((llmProvider || "").toLowerCase())) return true;
    if (!status) return false;
    const aiKeys = new Set([
      "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GEMINI_API_KEY",
      "DEEPSEEK_API_KEY", "HEAVEN_LLM_API_KEY",
    ]);
    for (const g of status.groups) {
      for (const s of g.settings) {
        if (aiKeys.has(s.key) && s.is_set) return true;
      }
    }
    return false;
  }, [status, local, llmProvider]);

  // A configured-but-invalid NVD key fails *silently* (NVD answers 404, which looks
  // identical to "no vulnerabilities"). So if a key is set, validate it on load and
  // surface the result without making the user know to click "Test".
  useEffect(() => {
    if (nvdKeySet && !nvdAutoTested.current) {
      nvdAutoTested.current = true;
      testNvd();
    }
  }, [nvdKeySet]); // eslint-disable-line react-hooks/exhaustive-deps

  const nvdKeyInvalid = !!(nvd && nvd.has_key && !nvd.ok);

  function setVal(key, value) {
    setDraft((d) => ({ ...d, [key]: value }));
  }
  function discardField(key) {
    setDraft((d) => { const n = { ...d }; delete n[key]; return n; });
  }

  async function save() {
    if (dirtyKeys.length === 0) return;
    setSaving(true);
    try {
      const res = await SettingsApi.update(draft);
      setStatus(res.status);
      setDraft({});
      setReveal({});
      const n = res.changed?.length || 0;
      toast.success(n ? `Saved ${n} setting${n > 1 ? "s" : ""}` : "No changes");
    } catch (e) {
      toast.error(e.message || "Save failed");
    } finally {
      setSaving(false);
    }
  }

  async function testLlm() {
    setTesting(true);
    setLlm(null);
    try {
      setLlm(await SettingsApi.testLlm());
    } catch (e) {
      setLlm({ available: false, reason: e.message });
    } finally {
      setTesting(false);
    }
  }

  async function testNvd() {
    setTestingNvd(true);
    setNvd(null);
    try {
      setNvd(await SettingsApi.testNvd());
    } catch (e) {
      setNvd({ ok: false, reason: e.message });
    } finally {
      setTestingNvd(false);
    }
  }

  async function loadEgress() {
    try {
      setEgress(await EgressApi.status());
    } catch {
      /* egress panel is best-effort, a load failure just hides live status */
    }
  }
  useEffect(() => { loadEgress(); }, []);

  async function confirmEgress() {
    setEgressBusy(true);
    setEgressChk(null);
    try {
      setEgressChk(await EgressApi.confirm());
    } catch (e) {
      setEgressChk({ ok: false, detail: e.message });
    } finally {
      setEgressBusy(false);
    }
  }

  async function tunnel(action) {
    setTunnelBusy(true);
    try {
      const res = await EgressApi.tunnel(action);
      if (res.ok) toast.success(`Tunnel ${action}`);
      else toast.error(`Tunnel ${action} failed`, res.error || "");
      await loadEgress();
    } catch (e) {
      toast.error(`Tunnel ${action} failed`, e.message);
    } finally {
      setTunnelBusy(false);
    }
  }

  if (error) {
    return (
      <div className="page">
        <div className="card error">Failed to load settings: {error}</div>
      </div>
    );
  }
  if (!status) {
    return <div className="page"><SkeletonCard lines={8} /></div>;
  }

  return (
    <div className="page">
      <div className="card">
        <h2 className="page-title" style={{ color: "var(--text-0)", marginTop: 0 }}><NavIcon name="settings" size={20} />Settings, API keys & integrations</h2>
        <p className="dim" style={{ fontSize: 12, lineHeight: 1.6 }}>
          Everything here is <strong style={{ color: "var(--text-0)" }}>optional</strong>, HEAVEN
          scans, reports and the ML risk scoring all work with no keys. Add a key to unlock its
          feature (an LLM key turns on autonomous mode &amp; AI attack plans). Saved values are
          written to <code>.env</code> and applied to the running server immediately, so they
          persist across restarts and the <code>heaven</code> CLI picks them up too.
        </p>
        <p className="dim" style={{ fontSize: 11 }}>
          Secrets are stored encrypted-at-rest server-side and only ever shown here as a masked
          preview. Source of truth: <code>{status.env_path}</code>
        </p>
      </div>

      {/* Account, change the signed-in operator's password anytime (not just on
          the forced first-login change). */}
      <div className="card" style={{ marginTop: 12 }}>
        <div style={{
          fontSize: 10.5, letterSpacing: "0.1em", textTransform: "uppercase",
          color: "var(--text-2)", fontWeight: 600, marginBottom: 12,
        }}>
          Account{account ? ` · ${account.username}` : ""}
        </div>
        <form onSubmit={submitPasswordChange} style={{ display: "grid", gap: 10, maxWidth: 420 }}>
          <input type="text" name="username" autoComplete="username"
                 value={account?.username || ""} readOnly hidden />
          <div style={{ display: "grid", gap: 4 }}>
            <label htmlFor="pw-current" style={{ fontSize: 12.5, fontWeight: 600, color: "var(--text-0)" }}>
              Current password
            </label>
            <input id="pw-current" type="password" autoComplete="current-password"
                   value={pwCurrent} onChange={(e) => setPwCurrent(e.target.value)}
                   style={{ ...inputStyle, fontFamily: "var(--font-mono, monospace)" }} />
          </div>
          <div style={{ display: "grid", gap: 4 }}>
            <label htmlFor="pw-next" style={{ fontSize: 12.5, fontWeight: 600, color: "var(--text-0)" }}>
              New password <span className="dim" style={{ fontWeight: 400 }}>(min 8 characters)</span>
            </label>
            <input id="pw-next" type="password" autoComplete="new-password"
                   value={pwNext} onChange={(e) => setPwNext(e.target.value)}
                   style={{ ...inputStyle, fontFamily: "var(--font-mono, monospace)" }} />
          </div>
          <div style={{ display: "grid", gap: 4 }}>
            <label htmlFor="pw-confirm" style={{ fontSize: 12.5, fontWeight: 600, color: "var(--text-0)" }}>
              Confirm new password
            </label>
            <input id="pw-confirm" type="password" autoComplete="new-password"
                   value={pwConfirm} onChange={(e) => setPwConfirm(e.target.value)}
                   style={{ ...inputStyle, fontFamily: "var(--font-mono, monospace)" }} />
          </div>
          <button type="submit"
                  disabled={pwBusy || !pwCurrent || !pwNext || !pwConfirm}
                  style={{ ...primaryBtn, justifySelf: "start",
                           opacity: (pwBusy || !pwCurrent || !pwNext || !pwConfirm) ? 0.5 : 1 }}>
            {pwBusy ? "Changing…" : "Change password"}
          </button>
        </form>
      </div>

      {/* Prominent, proactive warning, a bad NVD key fails silently (404 looks like
          "no CVEs"), so we hoist it to the top where it can't be missed. */}
      {nvdKeyInvalid ? (
        <div className="card" style={{
          marginTop: 12, borderColor: "var(--crit)",
          background: "color-mix(in srgb, var(--crit) 10%, transparent)",
          display: "flex", gap: 12, alignItems: "flex-start",
        }}>
          <span style={{ fontSize: 20, lineHeight: 1 }}>⚠️</span>
          <div style={{ display: "grid", gap: 4 }}>
            <strong style={{ color: "var(--crit)", fontSize: 14 }}>
              Your NVD API key appears invalid
            </strong>
            <span className="dim" style={{ fontSize: 12, lineHeight: 1.6 }}>
              NVD answered <code>HTTP {nvd.status_code || "404"}</code> for this key, which it
              returns for a malformed or rejected key. Because that looks identical to
              "no vulnerabilities found," CVE enrichment is <strong style={{ color: "var(--text-0)" }}>
              silently degraded</strong>, scans may under-report. Replace it below with a valid
              key, or clear it (NVD still works without a key, just rate-limited).{" "}
              <a href="https://nvd.nist.gov/developers/request-an-api-key" target="_blank"
                 rel="noopener noreferrer" style={{ color: "var(--brand)" }}>
                Request a new key →
              </a>
            </span>
          </div>
        </div>
      ) : null}

      {status.groups.map((group) => (
        <div className="card" key={group.name} style={{ marginTop: 12 }}>
          <div style={{
            fontSize: 10.5, letterSpacing: "0.1em", textTransform: "uppercase",
            color: "var(--text-2)", fontWeight: 600, marginBottom: 12,
          }}>
            {group.name}
          </div>

          {group.name === "AI / LLM" && !aiConfigured ? (
            <div style={aiCalloutStyle}>
              <strong style={{ color: "var(--text-0)" }}>AI is optional, and it's off right now.</strong>{" "}
              The easiest way to turn it on is a free local model, no API key and no rate
              limits. Use the <b>Local AI</b> setup just below (detect, download, use), or add a
              provider key in this section. Everything else in HEAVEN works without it.
            </div>
          ) : null}

          <div style={{ display: "grid", gap: 16 }}>
            {group.settings.map((s) => {
              const touched = s.key in draft;
              const showInput = !s.secret || reveal[s.key] || touched;
              return (
                <div key={s.key} style={{ display: "grid", gap: 5 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <label htmlFor={s.key} style={{ fontSize: 13.5, fontWeight: 600, color: "var(--text-0)" }}>
                      {s.label}
                    </label>
                    {s.is_set ? (
                      <span style={{
                        fontSize: 10, fontWeight: 600, color: "var(--ok, #46d39a)",
                        border: "1px solid var(--border)", borderRadius: 99, padding: "1px 8px",
                      }}>
                        ✓ set{s.secret && s.masked ? ` · ${s.masked}` : ""}
                      </span>
                    ) : (
                      <span style={{ fontSize: 10, color: "var(--text-2)" }}>not set</span>
                    )}
                    <code style={{ fontSize: 10.5, color: "var(--text-2)", marginLeft: "auto" }}>{s.key}</code>
                  </div>

                  <div className="dim" style={{ fontSize: 11.5 }}>
                    {s.help}
                    {s.url ? (
                      <> {" "}
                        <a href={safeHref(s.url)} target="_blank" rel="noopener noreferrer"
                           style={{ color: "var(--brand)" }}>
                          How to get it →
                        </a>
                      </>
                    ) : null}
                  </div>

                  {/* AI model → provider-aware picker (not a free-text box) */}
                  {s.key === "HEAVEN_LLM_MODEL" ? (
                    <AIModelPicker
                      provider={llmProvider}
                      value={touched ? draft[s.key] : (s.value || "")}
                      onChange={(v) => setVal(s.key, v)}
                    />
                  ) : s.choices && s.choices.length ? (
                    <select
                      id={s.key}
                      value={touched ? draft[s.key] : (s.value || "")}
                      onChange={(e) => setVal(s.key, e.target.value)}
                      style={selectStyle}
                    >
                      {s.choices.map((c) => (
                        <option key={c} value={c}>{c === "" ? "(auto-detect)" : c}</option>
                      ))}
                    </select>
                  ) : showInput ? (
                    <div style={{ display: "flex", gap: 8 }}>
                      <input
                        id={s.key}
                        type={s.secret && !reveal[s.key] ? "password" : "text"}
                        value={touched ? draft[s.key] : (s.secret ? "" : (s.value || ""))}
                        placeholder={s.secret && s.is_set ? "Enter a new value to replace the current one" : s.placeholder}
                        autoComplete="off"
                        spellCheck={false}
                        onChange={(e) => setVal(s.key, e.target.value)}
                        style={{ ...inputStyle, flex: 1, fontFamily: "var(--font-mono, monospace)" }}
                      />
                      {s.secret ? (
                        <button type="button" className="btn-ghost" onClick={() =>
                          setReveal((r) => ({ ...r, [s.key]: !r[s.key] }))} style={smallBtn}>
                          {reveal[s.key] ? "Hide" : "Show"}
                        </button>
                      ) : null}
                      {s.is_set ? (
                        <button type="button" className="btn-ghost" onClick={() => setVal(s.key, "")}
                                style={smallBtn} title="Clear this key on save">
                          Clear
                        </button>
                      ) : null}
                    </div>
                  ) : (
                    <button type="button" onClick={() => setReveal((r) => ({ ...r, [s.key]: true }))}
                            style={{ ...smallBtn, alignSelf: "flex-start" }}>
                      {s.is_set ? "Replace" : "Add"} {s.label.toLowerCase()}
                    </button>
                  )}

                  {touched ? (
                    <button type="button" onClick={() => discardField(s.key)}
                            style={{ ...linkBtn, alignSelf: "flex-start" }}>
                      ↺ discard change
                    </button>
                  ) : null}
                </div>
              );
            })}
          </div>

          {/* LLM connection test lives in the AI group */}
          {group.name === "AI / LLM" ? (
            <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid var(--border)" }}>
              <button type="button" onClick={testLlm} disabled={testing} style={smallBtn}>
                {testing ? "Testing…" : "Test LLM connection"}
              </button>
              {llm ? (
                <span style={{ marginLeft: 10, fontSize: 12,
                               color: llm.available ? "var(--ok, #46d39a)" : "var(--crit)" }}>
                  {llm.available ? "✓" : "✗"} {llm.provider ? `${llm.provider}` : "no provider"}
                  {llm.model ? ` (${llm.model})` : ""}, {llm.reason}
                </span>
              ) : null}

              {/* Local AI (Ollama / OpenAI-compatible), no API key, no rate
                  limits. Full point-and-click setup: detect → pull → use. */}
              <LocalAISetup status={local} onChanged={reloadLocal} toast={toast} />
            </div>
          ) : null}

          {/* NVD connectivity / key test lives in the Recon group */}
          {group.name === "Recon enrichment" ? (
            <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid var(--border)" }}>
              <button type="button" onClick={testNvd} disabled={testingNvd} style={smallBtn}>
                {testingNvd ? "Testing…" : "Test NVD connection"}
              </button>
              {testingNvd && !nvd ? (
                <span className="dim" style={{ marginLeft: 10, fontSize: 12 }}>
                  Checking NVD{nvdKeySet ? " key" : ""}…
                </span>
              ) : nvd ? (
                <span style={{ marginLeft: 10, fontSize: 12,
                               color: nvd.ok ? "var(--ok, #46d39a)" : "var(--crit)" }}>
                  {nvd.ok ? "✓" : "✗"} {nvd.reason}
                  {nvd.sample_results != null ? ` (${nvd.sample_results} sample CVEs)` : ""}
                  {nvd.ok && nvd.rate_limit_s != null ? (
                    <span className="dim"> · {nvd.rate_limit_s}s between requests
                      {nvd.has_key ? "" : ", add a key to go ~10× faster"}</span>
                  ) : null}
                </span>
              ) : (
                <span className="dim" style={{ marginLeft: 10, fontSize: 11 }}>
                  Confirms CVE enrichment will return real results, and whether your key is valid.
                </span>
              )}
            </div>
          ) : null}

          {/* Updates, version status, check-now, and admin apply */}
          {group.name === "Updates" ? (
            <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid var(--border)" }}>
              <UpdatesPanel />
            </div>
          ) : null}

          {/* Egress / anonymity, live actions (leak check + WireGuard tunnel) */}
          {group.name === "Egress / anonymity" ? (
            <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid var(--border)" }}>
              <div className="dim" style={{ fontSize: 11.5, lineHeight: 1.6, marginBottom: 10 }}>
                The dashboard stays on <code>localhost</code>; only outbound <b>scan</b> traffic is
                routed. Save your changes above first, then verify the exit path here.
                {egress && ["socks5", "tor"].includes(egress.mode) ? (
                  <div style={{ marginTop: 6, color: "var(--text-2)" }}>
                    SOCKS/Tor routes nuclei, nmap (via proxychains) and in-process HTTP checks
                    (built-in SOCKS5, no extra install). Raw SYN/UDP scans and authenticated
                    SOCKS proxies need <b>WireGuard</b>.
                  </div>
                ) : null}
              </div>

              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center" }}>
                <button type="button" onClick={confirmEgress} disabled={egressBusy} style={smallBtn}>
                  {egressBusy ? "Checking…" : "Confirm egress (leak check)"}
                </button>
                {egress && egress.mode === "wireguard" ? (
                  <>
                    <button type="button" onClick={() => tunnel("up")} disabled={tunnelBusy} style={smallBtn}>
                      {tunnelBusy ? "…" : "Tunnel up"}
                    </button>
                    <button type="button" onClick={() => tunnel("down")} disabled={tunnelBusy} style={smallBtn}>
                      {tunnelBusy ? "…" : "Tunnel down"}
                    </button>
                  </>
                ) : null}
                <button type="button" onClick={loadEgress} style={linkBtn}>Refresh status</button>
              </div>

              {egressChk ? (
                <div style={{ marginTop: 10, fontSize: 12,
                              color: egressChk.ok ? "var(--ok, #46d39a)" : "var(--crit)" }}>
                  {egressChk.ok ? "✓" : "✗"} {egressChk.detail}
                  <div className="dim" style={{ marginTop: 4, fontSize: 11.5, lineHeight: 1.7 }}>
                    Apparent public IP: <b>{egressChk.public_ip || "unknown"}</b>
                    {"  ·  "}Direct baseline: {egressChk.baseline_ip || "unknown"}
                    {"  ·  "}via {egressChk.via}
                    {egressChk.mode && egressChk.mode !== "off" && !egressChk.changed ? (
                      <div style={{ color: "var(--warn, #e0b341)", marginTop: 4 }}>
                        ⚠ exit IP did not change vs the baseline, traffic may not be anonymised.
                      </div>
                    ) : null}
                  </div>
                </div>
              ) : null}

              {egress && egress.tunnel ? (
                <div className="dim" style={{ marginTop: 8, fontSize: 11.5 }}>
                  Tunnel: {egress.tunnel.up
                    ? <span style={{ color: "var(--ok, #46d39a)" }}>up
                        {egress.tunnel.interface ? ` (${egress.tunnel.interface})` : ""}</span>
                    : "down"}
                </div>
              ) : null}

              {egress && egress.tools ? (
                <div className="dim" style={{ marginTop: 8, fontSize: 11 }}>
                  Tools: {["wg", "wg-quick", "proxychains", "curl", "tor"].map((t) => (
                    <span key={t} style={{ marginRight: 10,
                      color: egress.tools[t] ? "var(--text-1)" : "var(--text-3, #6b7280)" }}>
                      {egress.tools[t] ? "✓" : "✕"} {t}
                    </span>
                  ))}
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
      ))}

      {/* Sticky save bar */}
      <div style={{
        position: "sticky", bottom: 0, marginTop: 14, padding: "12px 16px",
        background: "var(--surface-1, rgba(20,22,30,0.92))",
        border: "1px solid var(--border)", borderRadius: "var(--radius-md)",
        display: "flex", alignItems: "center", justifyContent: "space-between",
        backdropFilter: "blur(8px)",
      }}>
        <span className="dim" style={{ fontSize: 12 }}>
          {dirtyKeys.length === 0
            ? "No unsaved changes"
            : `${dirtyKeys.length} unsaved change${dirtyKeys.length > 1 ? "s" : ""}`}
        </span>
        <div style={{ display: "flex", gap: 8 }}>
          {dirtyKeys.length > 0 ? (
            <button type="button" className="btn-ghost" onClick={() => { setDraft({}); setReveal({}); }}
                    style={smallBtn}>
              Discard all
            </button>
          ) : null}
          <button type="button" onClick={save} disabled={saving || dirtyKeys.length === 0}
                  style={{ ...primaryBtn, opacity: (saving || dirtyKeys.length === 0) ? 0.5 : 1 }}>
            {saving ? "Saving…" : "Save changes"}
          </button>
        </div>
      </div>
    </div>
  );
}

// backgroundColor (not the `background` shorthand): selectStyle relies on the
// custom-chevron background-image from index.css, and a `background` shorthand
// would reset it. var(--bg-1) matches every other field in the app.
const inputStyle = {
  padding: "9px 12px", backgroundColor: "var(--bg-1)",
  border: "1px solid var(--border)", borderRadius: "var(--radius-md)",
  color: "var(--text-0)", fontSize: 13, fontFamily: "var(--font-ui)", outline: "none",
};
// Selects reserve room on the right so the painted chevron never overlaps the
// option text (the inline padding above would otherwise beat the stylesheet's
// padding-right:36px, since inline styles win).
const selectStyle = { ...inputStyle, paddingRight: 34, cursor: "pointer" };
const smallBtn = {
  padding: "8px 12px", background: "rgba(255,255,255,0.03)",
  border: "1px solid var(--border)", borderRadius: "var(--radius-md)",
  color: "var(--text-0)", fontSize: 12, cursor: "pointer", fontFamily: "var(--font-ui)",
};
const primaryBtn = {
  ...smallBtn, background: "var(--brand)", borderColor: "var(--brand)", color: "#0b0b12",
  fontWeight: 600,
};
const linkBtn = {
  background: "none", border: "none", color: "var(--text-2)", fontSize: 11,
  cursor: "pointer", padding: 0, textDecoration: "underline",
};
const aiCalloutStyle = {
  marginBottom: 14, padding: "10px 12px", borderRadius: "var(--radius-md)",
  border: "1px solid var(--border)",
  background: "color-mix(in srgb, var(--accent) 8%, transparent)",
  fontSize: 12, lineHeight: 1.6, color: "var(--text-1)",
};
