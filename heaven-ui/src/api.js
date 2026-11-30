// HEAVEN: API client.
//
// Auth token is persisted in sessionStorage so a page refresh keeps you signed
// in; it clears automatically when the browser tab closes. Tradeoff:
// sessionStorage is readable by any XSS while the tab is open, acceptable for
// an operator console that already sits behind login, and far better UX than
// logging out on every refresh. For maximum hardening, switch to an httpOnly
// refresh cookie (a server-side change).
// On 401 the token is cleared, a "session expired" event fires (toast), and
// ProtectedRoute redirects to /login.

const SS_KEY = "heaven.auth";

let authToken = null;
let currentUser = null;
let mustChangePassword = false;
// Set when the server recognised us without a token: only possible with
// HEAVEN_DISABLE_AUTH (dev/CI), where /api/auth/me returns a synthesised admin.
// Lets the console treat us as signed in with no bearer token to store.
let authBypass = false;
const listeners = new Set();
const sessionExpiredListeners = new Set();

const API_BASE = "/api";

function persistAuth() {
  try {
    if (authToken && currentUser) {
      sessionStorage.setItem(
        SS_KEY,
        JSON.stringify({ token: authToken, user: currentUser, mustChangePassword }),
      );
    } else {
      sessionStorage.removeItem(SS_KEY);
    }
  } catch { /* sessionStorage unavailable (private mode / disabled) */ }
}

function hydrateAuth() {
  try {
    const raw = sessionStorage.getItem(SS_KEY);
    if (!raw) return;
    const d = JSON.parse(raw);
    authToken = d.token || null;
    currentUser = d.user || null;
    mustChangePassword = Boolean(d.mustChangePassword);
  } catch { /* corrupt/blocked storage, start logged out */ }
}

// Restore any existing session before the app first renders.
hydrateAuth();

export function getToken() {
  return authToken;
}

export function getUser() {
  return currentUser;
}

export function isAuthenticated() {
  return Boolean((authToken || authBypass) && currentUser);
}

// Boot-time probe for the no-stored-session case. With HEAVEN_DISABLE_AUTH set
// (dev/CI) the backend answers /api/auth/me with a synthesised admin and no
// token is needed, so the console opens straight to the dashboard instead of
// trapping the operator at a login wall the server isn't even enforcing. In
// normal mode the endpoint returns 401 and we stay logged out, so
// ProtectedRoute still redirects to /login. Returns true when adopted.
export async function bootstrapAuth() {
  if (authToken && currentUser) return true; // real session already hydrated
  try {
    const r = await fetch(`${API_BASE}/auth/me`);
    if (!r.ok) return false;
    currentUser = await r.json();
    authBypass = true;
    notify();
    return true;
  } catch {
    return false; // network/offline, stay on the login screen
  }
}

export function onAuthChange(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function notify() {
  for (const l of listeners) {
    try { l({ token: authToken, user: currentUser }); } catch { /* swallow */ }
  }
}

// Fired when the server rejects our token (401). The app shows a toast; the
// redirect to /login is handled by ProtectedRoute reacting to onAuthChange.
export function onSessionExpired(fn) {
  sessionExpiredListeners.add(fn);
  return () => sessionExpiredListeners.delete(fn);
}

function emitSessionExpired(message) {
  for (const fn of sessionExpiredListeners) {
    try { fn(message); } catch { /* swallow */ }
  }
}

export async function login(username, password) {
  const r = await fetch(`${API_BASE}/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
  if (r.status === 429) {
    const err = new Error("Too many login attempts. Try again in a minute.");
    err.code = "rate_limited";
    throw err;
  }
  if (!r.ok) {
    const err = new Error("Invalid username or password");
    err.code = "auth_failed";
    throw err;
  }
  const data = await r.json();
  authToken = data.token;
  currentUser = data.user;
  mustChangePassword = Boolean(data.must_change_password);
  persistAuth();
  notify();
  return data.user;
}

// True when the server flagged the account as still on the default password.
export function needsPasswordChange() {
  return mustChangePassword;
}

export async function changePassword(currentPassword, newPassword) {
  const r = await fetch(`${API_BASE}/auth/change-password`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}),
    },
    body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
  });
  if (!r.ok) {
    let detail;
    try { detail = (await r.json()).detail; } catch { detail = "Password change failed"; }
    throw new Error(detail);
  }
  mustChangePassword = false;
  persistAuth();
  notify();
  return true;
}

// Fetch a report as a blob and trigger a browser download. A plain <a download>
// can't be used because the export endpoint requires the bearer auth header.
export async function downloadReport(format, opts = {}) {
  const q = new URLSearchParams({ format });
  if (opts.engagement) q.append("engagement", opts.engagement);
  if (opts.framework) q.append("framework", opts.framework);
  if (opts.platform) q.append("platform", opts.platform);
  const r = await fetch(`${API_BASE}/report/export?${q.toString()}`, {
    headers: authToken ? { Authorization: `Bearer ${authToken}` } : {},
  });
  if (!r.ok) {
    let detail;
    try { detail = (await r.json()).detail; } catch { detail = r.statusText; }
    throw new Error(detail || `Export failed (${r.status})`);
  }
  const blob = await r.blob();
  const cd = r.headers.get("content-disposition") || "";
  const m = /filename="?([^"]+)"?/.exec(cd);
  const filename = m ? m[1] : `heaven-report.${format}`;
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  return filename;
}

// Open the professional HTML report in a new browser tab (respects auth by
// fetching with the bearer token, then opening a blob URL). The report has a
// built-in "Print / Save as PDF" button for a one-click PDF.
export async function previewReport(opts = {}) {
  const q = new URLSearchParams({ format: "html" });
  if (opts.engagement) q.append("engagement", opts.engagement);
  const r = await fetch(`${API_BASE}/report/export?${q.toString()}`, {
    headers: authToken ? { Authorization: `Bearer ${authToken}` } : {},
  });
  if (!r.ok) {
    let detail;
    try { detail = (await r.json()).detail; } catch { detail = r.statusText; }
    throw new Error(detail || `Preview failed (${r.status})`);
  }
  const blob = await r.blob();
  const url = URL.createObjectURL(blob);
  const w = window.open(url, "_blank", "noopener");
  setTimeout(() => URL.revokeObjectURL(url), 60000);
  if (!w) throw new Error("Popup blocked: allow popups to preview the report");
  return true;
}

// Download the CycloneDX SBOM (discovered services + CVE findings) for the
// active engagement. Same auth-header constraint as report export, so it goes
// through fetch + blob rather than a bare <a download>.
export async function downloadSbom(opts = {}) {
  const q = new URLSearchParams({ download: "true" });
  if (opts.engagement) q.append("engagement", opts.engagement);
  const r = await fetch(`${API_BASE}/sbom?${q.toString()}`, {
    headers: authToken ? { Authorization: `Bearer ${authToken}` } : {},
  });
  if (!r.ok) {
    let detail;
    try { detail = (await r.json()).detail; } catch { detail = r.statusText; }
    throw new Error(detail || `SBOM export failed (${r.status})`);
  }
  const blob = await r.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "heaven-sbom.json";
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  return "heaven-sbom.json";
}

export async function logout() {
  if (authToken) {
    try {
      await fetch(`${API_BASE}/auth/logout`, {
        method: "POST",
        headers: { "Authorization": `Bearer ${authToken}` },
      });
    } catch { /* network issues during logout are fine */ }
  }
  authToken = null;
  currentUser = null;
  authBypass = false;
  persistAuth();
  notify();
}

async function api(path, opts = {}) {
  // For a FormData body the browser must set Content-Type itself (it carries the
  // multipart boundary), so we do not force application/json in that case.
  const isForm = typeof FormData !== "undefined" && opts.body instanceof FormData;
  const headers = {
    ...(isForm ? {} : { "Content-Type": "application/json" }),
    ...(opts.headers || {}),
  };
  if (authToken) headers["Authorization"] = `Bearer ${authToken}`;
  const r = await fetch(`${API_BASE}${path}`, { ...opts, headers });
  if (r.status === 401) {
    authToken = null;
    currentUser = null;
    persistAuth();
    notify();
    emitSessionExpired("Your session expired: please sign in again.");
    throw new Error("Authentication expired");
  }
  if (r.status === 429) {
    throw new Error("Rate limited: slow down");
  }
  if (!r.ok) {
    let detail;
    try { detail = (await r.json()).detail; } catch { detail = r.statusText; }
    throw new Error(`API ${path} failed: ${detail}`);
  }
  // No-content endpoints
  if (r.status === 204) return null;
  return r.json();
}

// ── Endpoint helpers ──

export const Engagement = {
  summary: () => api("/engagement"),
  findings: (filters = {}) => {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(filters)) {
      if (v !== undefined && v !== null && v !== "") q.append(k, v);
    }
    return api(`/engagement/findings?${q.toString()}`);
  },
  evidence: (id) => api(`/engagement/findings/${id}/evidence`),
  // AI-assisted remediation for one finding. Falls back to the knowledge-base
  // remediation server-side when no LLM key is set (response.ai_generated says
  // which path produced the text).
  remediate: (id) =>
    api(`/findings/${encodeURIComponent(id)}/remediation`, { method: "POST" }),
  topFindings: (limit = 5) => api(`/engagement/top-findings?limit=${limit}`),
  setStatus: (id, status, notes = "") =>
    api(`/engagement/findings/${id}/status`, {
      method: "PUT",
      body: JSON.stringify({ status, notes }),
    }),
  // Save operator notes WITHOUT changing status (the explicit "Save note"
  // action). Notes typed without a status change used to be discarded.
  saveNotes: (id, notes = "") =>
    api(`/engagement/findings/${id}/notes`, {
      method: "PUT",
      body: JSON.stringify({ notes }),
    }),
  // Edit the active engagement's Client / Statement-of-work. Send either or
  // both; omitted fields are left unchanged. → { ok, engagement }.
  updateDetails: (fields) =>
    api(`/engagement`, { method: "PATCH", body: JSON.stringify(fields) }),
  // Honest leads: substantiated signals that did NOT reach the finding bar.
  // They are never findings and never counted as findings. Default: open leads.
  leads: (status = "open", limit = 200) => {
    const q = new URLSearchParams();
    if (status) q.append("status", status);
    q.append("limit", limit);
    return api(`/engagement/leads?${q.toString()}`);
  },
  // Human adjudication: "promoted" (a human confirmed it) / "dismissed" (ruled
  // out). Promoting does NOT auto-create a finding, that still needs evidence.
  setLeadStatus: (id, status) =>
    api(`/engagement/leads/${encodeURIComponent(id)}/status?status=${encodeURIComponent(status)}`,
      { method: "PUT" }),
};

export const Scans = {
  create: (req) =>
    api("/scans", { method: "POST", body: JSON.stringify(req) }),
  // kind: "pentest" (default, active scans, no SAST/SCA), "sast", "sca", "all".
  list: (limit = 20, kind = "pentest") =>
    api(`/scans?limit=${limit}&kind=${encodeURIComponent(kind)}`),
  get: (id, includeFindings = false) =>
    api(`/scans/${encodeURIComponent(id)}${includeFindings ? "?include_findings=true" : ""}`),
  // Findings produced by one scan (deduped rows from the engagement store).
  findings: (id) =>
    api(`/engagement/findings?scan_id=${encodeURIComponent(id)}&limit=1000`),
  // Cancel a running scan, or permanently remove a finished one.
  cancel: (id) => api(`/scans/${encodeURIComponent(id)}`, { method: "DELETE" }),
  remove: (id) => api(`/scans/${encodeURIComponent(id)}`, { method: "DELETE" }),
  // Resume an interrupted / paused scan from its last checkpoints.
  resume: (id) => api(`/scans/${encodeURIComponent(id)}/resume`, { method: "POST" }),
  // Count of currently-running scans, cheap in-memory count for the header
  // badge, instead of pulling a full scan page just to count locally.
  runningCount: () => api("/scans/running-count"),
};

// Host & service inventory, open ports, service versions and OS per host, as
// observed by the network scanner. `scanId` narrows to one scan; otherwise the
// whole engagement is aggregated. An OS flagged heuristic is a TTL guess.
export const Assets = {
  // scanId → a single scan's inventory (default: the backend's most recent).
  // { all: true } → the engagement-wide union of every scan (pivot-host lists).
  list: (scanId, { all = false } = {}) =>
    api(`/assets?limit=500${all ? "&all=1" : ""}` +
        `${scanId ? `&scan_id=${encodeURIComponent(scanId)}` : ""}`),
  // Operator-set device name/type for a host (manual override, synced to report).
  // Send host + any of { device_name, device_type }; "" clears a field.
  setLabel: (host, { device_name, device_type } = {}) =>
    api("/assets/label", {
      method: "PATCH",
      body: JSON.stringify({
        host,
        ...(device_name !== undefined && { device_name }),
        ...(device_type !== undefined && { device_type }),
      }),
    }),
};

// Engagements, list all scanned engagements and switch which one the whole
// app (dashboard, findings, reports) is currently viewing.
// Notify in-app listeners (the header engagement chip) that the active
// engagement changed without a route change, so they can re-fetch immediately.
function notifyEngagementChanged() {
  try { window.dispatchEvent(new Event("heaven:engagement-changed")); }
  catch { /* non-browser / SSR, no-op */ }
}

export const Engagements = {
  list: () => api("/engagements"),
  // Create a brand-new, empty engagement and (unless activate:false) switch the
  // whole app to it. Backs the "New engagement" action. Optional client / sow /
  // tester seed the cover-page metadata, same as `heaven engage init`.
  // → { ok, name, active, engagement }.
  create: ({ name, client, sow, tester, activate = true } = {}) =>
    api("/engagements", {
      method: "POST",
      body: JSON.stringify({ name, client, statement_of_work: sow, tester, activate }),
    }).then((r) => { notifyEngagementChanged(); return r; }),
  setActive: (name) =>
    api("/engagements/active", { method: "POST", body: JSON.stringify({ name }) })
      .then((r) => { notifyEngagementChanged(); return r; }),
  // Permanently delete an engagement (its scans, findings and scope). The server
  // repoints the active engagement if you delete the one you're viewing and
  // returns the new active name.
  remove: (name) =>
    api(`/engagements/${encodeURIComponent(name)}`, { method: "DELETE" })
      .then((r) => { notifyEngagementChanged(); return r; }),
  // Rename an engagement (moves its DB + sidecars and rewrites the stored name).
  // The active pointer follows it if you rename the one you're viewing.
  rename: (name, newName) =>
    api(`/engagements/${encodeURIComponent(name)}/rename`,
        { method: "POST", body: JSON.stringify({ new_name: newName }) })
      .then((r) => { notifyEngagementChanged(); return r; }),
};

// Recycle Bin, deleted scans and engagements land here first (see the Scans
// "Remove" action and the Dashboard engagement delete) so an operator can review
// and restore them before they are removed permanently. Items auto-purge after
// the server's retention window. Backs the Bin page.
export const Trash = {
  // Items currently in the Bin, newest first, plus { retention_days }.
  list: () => api("/trash"),
  // Restore a trashed scan/engagement to its original place and drop it from the
  // Bin. Restoring an engagement can change the active selection, so refresh the
  // header chip. A scan whose owning engagement is gone returns 409.
  restore: (id) =>
    api(`/trash/${encodeURIComponent(id)}/restore`, { method: "POST" })
      .then((r) => { notifyEngagementChanged(); return r; }),
  // Permanently delete ONE item (cannot be undone).
  remove: (id) => api(`/trash/${encodeURIComponent(id)}`, { method: "DELETE" }),
  // Permanently delete EVERY item (cannot be undone).
  empty: () => api("/trash/empty", { method: "POST" }),
};

export const Vulns = {
  list: (filters = {}) => {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(filters)) {
      if (v !== undefined && v !== null && v !== "") q.append(k, v);
    }
    return api(`/vulnerabilities?${q.toString()}`);
  },
};

export const KillChain = {
  get: (scanId = "latest") => api(`/kill-chain/${scanId}`),
};

export const Correlate = {
  // GET /api/correlations/{scanId}, combinations from the engagement's findings.
  get: (scanId = "latest") => api(`/correlations/${scanId}`),
  // POST /api/correlate, correlate an operator-supplied findings list.
  run: (findings) =>
    api(`/correlate`, { method: "POST", body: JSON.stringify({ findings }) }),
};

export const Dashboard = {
  get: () => api("/dashboard"),
};

// System health, GET /api/system/health mirrors `heaven doctor`. Shape:
// { version, python, tools:[{name,present,purpose,hint}], tools_missing,
//   install_command:"heaven install-tools", settings, modules, next_steps, … }.
// `install_command` powers the "install missing tools" CTA on the Health page.
export const System = {
  health: () => api("/system/health"),
};

// Agent Fleet, GET /api/fleet/status reports the default-on multi-agent engine's
// state for the Health card: { tier, label, provider, model, available, enabled,
// local_enabled, local_can_enable, concurrency, rate_limited, fallback_active,
// modes:[…] }. fallback_active is true when the primary is cooling down but a
// keyless local model is carrying the AI work. The fleet runs at full strength
// with no brain, so this is always an honest "AI optional" picture, never an
// error. Read-only.
export const Fleet = {
  status: () => api("/fleet/status"),
  // POST /api/fleet/run → { job_id, status } (read-only; runs in the background).
  run: (body) => api(`/fleet/run`, { method: "POST", body: JSON.stringify(body) }),
  // GET /api/fleet/jobs/{id} → { status, result, error, progress, ... }
  job: (jobId) => api(`/fleet/jobs/${encodeURIComponent(jobId)}`),
  // GET /api/fleet/jobs → { jobs: [...] }
  jobs: () => api(`/fleet/jobs`),
};

// Demo / sample data, POST /api/demo/seed populates the active engagement with
// realistic example findings so a fresh install shows a full dashboard.
export const Demo = {
  seed: () => api("/demo/seed", { method: "POST" }),
  scan: () => api("/demo/scan", { method: "POST" }),
};

// Settings, API keys & integrations. Backed by GET/POST /api/settings, which
// persist to .env + the running process (shared with `heaven config` + the
// wizard). Secrets come back masked only; sending an empty value clears a key.
export const Settings = {
  get: () => api("/settings"),
  update: (settings) =>
    api("/settings", { method: "POST", body: JSON.stringify({ settings }) }),
  testLlm: () => api("/settings/test-llm", { method: "POST" }),
  testNvd: () => api("/settings/test-nvd", { method: "POST" }),
  // Local-LLM runtime status for the "Local AI" card (installed / reachable /
  // models / recommended default).
  aiLocalStatus: () => api("/ai/local/status"),
  // Model catalog for the provider-aware model picker. → { provider, model,
  // provider_default, providers: { <p>: { models:[{id,label,note,recommended}],
  //   default, keyless, source:'live'|'curated', live_count } } }. Each provider's
  // list is discovered LIVE from its API (every current model + pulled Ollama
  // tag), merged with a curated recommended short-list. refresh=true bypasses the
  // server's short cache to re-query the providers.
  aiModels: (refresh) => api("/ai/models" + (refresh ? "?refresh=1" : "")),
  // One-click: point HEAVEN at a local model + live-test it.
  // payload: { provider:'ollama'|'local', model?, host?, base_url? }
  // → { ok, provider, model, test:{available,reason}, status }
  aiLocalConfigure: (payload) =>
    api("/ai/local/configure", { method: "POST", body: JSON.stringify(payload || {}) }),
  // One-click start of the local Ollama server (Settings wizard). → { started, status }
  aiLocalStart: () => api("/ai/local/start", { method: "POST" }),
};

// Egress / anonymity, route scan traffic through TOR / VPN / WireGuard while
// the dashboard stays local. Config lives in Settings (the catalog above); these
// are the live actions.
export const Egress = {
  status: () => api("/egress"),
  confirm: () => api("/egress/confirm", { method: "POST" }),
  tunnel: (action) =>
    api("/egress/tunnel", { method: "POST", body: JSON.stringify({ action }) }),
};

// AI security assistant (chatbot). `reply` is the non-streaming fallback;
// `openChatStream` streams tokens over a WebSocket for a live typing effect.
export const Chat = {
  // POST /api/chat → { reply, provider, model, grounded } | { skipped }
  reply: (messages, opts = {}) =>
    api("/chat", {
      method: "POST",
      body: JSON.stringify({
        messages,
        engagement: opts.engagement,
        grounded: opts.grounded !== false,
        max_tokens: opts.maxTokens,
      }),
    }),
};

// Stream a chat reply. Sends one JSON frame {messages, engagement?, grounded?},
// then invokes onMessage with parsed frames: {type:'start'|'delta'|'done'|
// 'skipped'|'error', ...}. Returns the WebSocket (or null if unauthenticated).
export function openChatStream(payload, onMessage) {
  if (!authToken) return null;
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(
    `${proto}//${window.location.host}/api/chat/stream?token=${encodeURIComponent(authToken)}`
  );
  ws.onopen = () => {
    try { ws.send(JSON.stringify(payload)); } catch { /* socket closed early */ }
  };
  ws.onmessage = (ev) => {
    try { onMessage(JSON.parse(ev.data)); } catch { /* ignore malformed frame */ }
  };
  return ws;
}

// Stream an Ollama model pull (Settings → Local AI wizard). Sends {model}, then
// invokes onMessage with parsed frames: {type:'progress', status, percent,
// completed, total} … then {type:'done', ok, models} | {type:'error', error}.
// Returns the WebSocket (or null if unauthenticated).
export function openLocalPullStream(model, onMessage) {
  if (!authToken) return null;
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(
    `${proto}//${window.location.host}/api/ai/local/pull?token=${encodeURIComponent(authToken)}`
  );
  ws.onopen = () => {
    try { ws.send(JSON.stringify({ model })); } catch { /* socket closed early */ }
  };
  ws.onmessage = (ev) => {
    try { onMessage(JSON.parse(ev.data)); } catch { /* ignore malformed frame */ }
  };
  return ws;
}

// ── New API surface (publication-gap features) ──
// Mirrors the FastAPI endpoints added in heaven/api/server.py.
// Each helper degrades gracefully when the backend isn't running new code yet:
// callers should check for "skipped" / "available: false" in the response.

export const Replay = {
  // POST /api/scans/{scan_id}/replay
  scan: (scanId, body = {}) =>
    api(`/scans/${encodeURIComponent(scanId)}/replay`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
};

export const ExploitProof = {
  // POST /api/findings/{finding_id}/prove
  prove: (findingId, opts = {}) => {
    const q = new URLSearchParams();
    if (opts.engagement) q.append("engagement", opts.engagement);
    if (opts.external_callback_url)
      q.append("external_callback_url", opts.external_callback_url);
    const tail = q.toString() ? `?${q.toString()}` : "";
    return api(`/findings/${encodeURIComponent(findingId)}/prove${tail}`, {
      method: "POST",
    });
  },
};

export const AI = {
  // POST /api/ai/{kind}/run, kind ∈ {recon-parse, plan, fp-review}
  reconParse: (recon) =>
    api(`/ai/recon-parse/run`, { method: "POST", body: JSON.stringify({ recon }) }),
  plan: (findings, assets = [], objective_hint = "") =>
    api(`/ai/plan/run`, {
      method: "POST",
      body: JSON.stringify({ findings, assets, objective_hint }),
    }),
  fpReview: (finding) =>
    api(`/ai/fp-review/run`, { method: "POST", body: JSON.stringify({ finding }) }),
};

export const Postex = {
  // Advanced, self-contained post-exploitation (SSH-based, secrets redacted).
  enum: (body) =>
    api(`/postex/enum/run`, { method: "POST", body: JSON.stringify(body) }),
  winEnum: (body) =>
    api(`/postex/win-enum/run`, { method: "POST", body: JSON.stringify(body) }),
  loot: (body) =>
    api(`/postex/loot/run`, { method: "POST", body: JSON.stringify(body) }),
  full: (body) =>
    api(`/postex/full/run`, { method: "POST", body: JSON.stringify(body) }),
  linpeas: (body) =>
    api(`/postex/linpeas/run`, { method: "POST", body: JSON.stringify(body) }),
  bloodhound: (body) =>
    api(`/postex/bloodhound/run`, { method: "POST", body: JSON.stringify(body) }),
  credReuse: (body) =>
    api(`/postex/cred-reuse/run`, { method: "POST", body: JSON.stringify(body) }),
};

export const Exploit = {
  // Registered exploit metadata (id, ports, signatures).
  list: () => api(`/exploit/list`),
  // Active exploitation, confirms real RCE with a benign proof command.
  run: (body) =>
    api(`/exploit/run`, { method: "POST", body: JSON.stringify(body) }),
};

export const Analyze = {
  // Decode a base64/hex/base32/rot13 string (no file).
  decode: (text) =>
    api(`/analyze/decode`, { method: "POST", body: JSON.stringify({ text }) }),
  // Analyze an offline artifact. `content_b64` is the base64 of the file bytes.
  // Kept for scripts; the UI uploads via runUpload (streamed multipart).
  run: (body) =>
    api(`/analyze/run`, { method: "POST", body: JSON.stringify(body) }),
  // Analyze an artifact by streaming the raw file as multipart/form-data, no
  // base64 in memory, so large real-world captures/firmware upload cleanly.
  runUpload: (file, kind) => {
    const fd = new FormData();
    fd.append("file", file, file.name);
    if (kind) fd.append("kind", kind);
    // No explicit Content-Type: the browser sets the multipart boundary itself.
    return api(`/analyze/run`, { method: "POST", body: fd, headers: {} });
  },
  // Render an analysis result to a downloadable report (md/html/json/pdf).
  report: (result, format) =>
    api(`/analyze/report`, { method: "POST", body: JSON.stringify({ result, format }) }),
};

export const Pivot = {
  // Establish an SSH pivot chain and scan hosts behind it.
  run: (body) =>
    api(`/pivot/run`, { method: "POST", body: JSON.stringify(body) }),
};

export const Cloud = {
  // Credential-free cloud misconfiguration checks.
  storage: (body) =>
    api(`/cloud/storage`, { method: "POST", body: JSON.stringify(body) }),
};

export const Cve = {
  // Dynamic live CVE lookup (NVD + CIRCL) for products not in the local DB.
  lookup: (body) =>
    api(`/cve/lookup`, { method: "POST", body: JSON.stringify(body) }),
};

export const Priors = {
  train: () => api(`/priors/train`, { method: "POST" }),
};

export const SIEM = {
  status: () => api(`/siem/status`),
};

export const Methodology = {
  // Returns { standards: [{name, meta_title, subtitle, summary, categories:[
  //   {code, title, rows:[{id, item, description, coverage, status, exercised,
  //   exercised_count, findings:[{id,title,severity,target,vuln_type}]}]}]}],
  //   engagement: {name, findings_total, vuln_types, owasp_categories,
  //   modules_active}, docs:[...] }.  The `standards` matrices are computed from
  //   the mapping docs; each row's `exercised` flag reflects whether the detector
  //   it names produced a finding in the active engagement, and `findings` lists
  //   the concrete findings that exercised it.
  list: () => api(`/methodology`),
};

// Download ONE standard's live coverage matrix as a report (html/markdown/json).
// Auth-aware blob download, same pattern as downloadReport.
export async function downloadMethodology(standard, format = "html", opts = {}) {
  const q = new URLSearchParams({ standard, format });
  if (opts.engagement) q.append("engagement", opts.engagement);
  const r = await fetch(`${API_BASE}/methodology/export?${q.toString()}`, {
    headers: authToken ? { Authorization: `Bearer ${authToken}` } : {},
  });
  if (!r.ok) {
    let detail;
    try { detail = (await r.json()).detail; } catch { detail = r.statusText; }
    throw new Error(detail || `Coverage export failed (${r.status})`);
  }
  const blob = await r.blob();
  const cd = r.headers.get("content-disposition") || "";
  const m = /filename="?([^"]+)"?/.exec(cd);
  const filename = m ? m[1] : `heaven-methodology-${standard}.${format}`;
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  return filename;
}

// Compliance frameworks, the finding-mapped report catalog (HIPAA, UK/EU GDPR,
// PCI DSS, ISO 27001, SOC 2, NIST CSF). Returns { frameworks: [{id, title,
// subtitle, reference, controls_total}] }. Download a mapped report via
// downloadReport(fmt, { engagement, framework: id }).
export const Compliance = {
  frameworks: () => api(`/compliance/frameworks`),
  // Live control-coverage overlay for ONE framework (the interactive Compliance
  // page). Returns { id, title, subtitle, reference, controls_total,
  // controls_covered, findings_total, controls:[{id,name,status,count,
  // findings:[{id,title,severity,target,vuln_type}]}] }.
  coverage: (framework, opts = {}) => {
    const q = new URLSearchParams({ framework });
    if (opts.engagement) q.append("engagement", opts.engagement);
    return api(`/compliance/coverage?${q.toString()}`);
  },
};

// Download ONE framework's live control-coverage matrix (html/markdown/json/pdf).
// Auth-aware blob download, same pattern as downloadMethodology.
export async function downloadCompliance(framework, format = "html", opts = {}) {
  const q = new URLSearchParams({ framework, format });
  if (opts.engagement) q.append("engagement", opts.engagement);
  const r = await fetch(`${API_BASE}/compliance/export?${q.toString()}`, {
    headers: authToken ? { Authorization: `Bearer ${authToken}` } : {},
  });
  if (!r.ok) {
    let detail;
    try { detail = (await r.json()).detail; } catch { detail = r.statusText; }
    throw new Error(detail || `Compliance export failed (${r.status})`);
  }
  const blob = await r.blob();
  const cd = r.headers.get("content-disposition") || "";
  const m = /filename="?([^"]+)"?/.exec(cd);
  const filename = m ? m[1] : `heaven-compliance-${framework}.${format}`;
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  return filename;
}

// HEAVEN self-update from the web app. status() checks the remote (network), so
// it can take a few seconds; pass { fetch:false } for a cheap local re-check.
// apply() launches the code update in the background (admin only); poll
// applyStatus() for the live log.
export const Update = {
  status: (opts = {}) =>
    api(`/update/status${opts.fetch === false ? "?fetch=false" : ""}`),
  apply: (body = {}) =>
    api(`/update/apply`, { method: "POST", body: JSON.stringify(body) }),
  applyStatus: () => api(`/update/apply/status`),
};

export const Benchmark = {
  // Latest scanner benchmark. Prefers a valid live-DVWA aggregate, else the
  // always-fresh native controlled run (`heaven benchmark`); washouts are skipped.
  // → { available, source: "native-controlled"|"live-dvwa", label, target,
  //     markdown, metrics: { precision, recall, f1 }, generated_at, size_bytes }
  // or { available: false, note } when nothing has been generated yet.
  latest: () => api(`/benchmark/results`),
  // Regenerate the native, Docker-free benchmark on the server and return the
  // fresh report (same shape as latest()). Takes ~1-20 s; needs the benchmark
  // extras server-side (503 with a clear message otherwise).
  run: () => api(`/benchmark/run`, { method: "POST" }),
};

// ── Sync round 2: autonomous loop, coverage, lateral, knowledge, ExploitDB ──

export const Autonomous = {
  // POST /api/autonomous/run → { job_id, status: "running" }
  // The run executes in the background on the server; poll job() for progress.
  run: (body) =>
    api(`/autonomous/run`, { method: "POST", body: JSON.stringify(body) }),
  // GET /api/autonomous/jobs/{id} → { status, result, error, ... }
  job: (jobId) => api(`/autonomous/jobs/${encodeURIComponent(jobId)}`),
  // GET /api/autonomous/jobs → { jobs: [...] }
  jobs: () => api(`/autonomous/jobs`),
};

export const Watch = {
  // POST /api/watch/start → { job_id, status: "running" }. Runs a bounded
  // continuous-monitoring loop in the background (scan → diff → alert-on-change).
  start: (body) =>
    api(`/watch/start`, { method: "POST", body: JSON.stringify(body) }),
  // GET /api/watch/jobs/{id} → { status, progress, result, ... }
  job: (jobId) => api(`/watch/jobs/${encodeURIComponent(jobId)}`),
  // GET /api/watch/jobs → { jobs: [...] }
  jobs: () => api(`/watch/jobs`),
  // POST /api/watch/jobs/{id}/stop → { ok, status }
  stop: (jobId) =>
    api(`/watch/jobs/${encodeURIComponent(jobId)}/stop`, { method: "POST" }),
  // GET /api/watch/channels → honest per-channel configured state
  channels: () => api(`/watch/channels`),
};

export const Coverage = {
  // GET /api/coverage?engagement=...&use_llm=true|false
  get: (opts = {}) => {
    const q = new URLSearchParams();
    if (opts.engagement) q.append("engagement", opts.engagement);
    if (opts.use_llm === false) q.append("use_llm", "false");
    const tail = q.toString() ? `?${q.toString()}` : "";
    return api(`/coverage${tail}`);
  },
};

export const Lateral = {
  // POST /api/lateral/run
  run: (body) =>
    api(`/lateral/run`, { method: "POST", body: JSON.stringify(body) }),
};

export const Knowledge = {
  // GET /api/knowledge/stats
  stats: () => api(`/knowledge/stats`),
  // GET /api/knowledge/rank?os=...&web_tech=...&ports=22,80
  rank: (profile = {}) => {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(profile)) {
      if (v !== undefined && v !== null && v !== "") q.append(k, v);
    }
    return api(`/knowledge/rank?${q.toString()}`);
  },
};

export const ExploitDB = {
  // GET /api/exploitdb/{cve}
  lookup: (cve) => api(`/exploitdb/${encodeURIComponent(cve)}`),
};

// ── Sync round 3: differential scanning + ticketing ──

export const Diff = {
  // GET /api/scans/{id}/diff?baseline=...&engagement=...
  compute: (currentScanId, baselineScanId, opts = {}) => {
    const q = new URLSearchParams();
    q.append("baseline", baselineScanId);
    if (opts.engagement) q.append("engagement", opts.engagement);
    if (opts.include_unchanged) q.append("include_unchanged", "true");
    return api(`/scans/${encodeURIComponent(currentScanId)}/diff?${q.toString()}`);
  },
};

export const Retest = {
  // GET /api/scans/{id}/retest?baseline=... → { posture, diff }
  posture: (currentScanId, baselineScanId, opts = {}) => {
    const q = new URLSearchParams();
    q.append("baseline", baselineScanId);
    if (opts.engagement) q.append("engagement", opts.engagement);
    return api(`/scans/${encodeURIComponent(currentScanId)}/retest?${q.toString()}`);
  },
};

// Open the rendered HTML remediation-retest report in a new tab (auth-aware
// blob fetch, same pattern as previewReport).
export async function previewRetestReport(currentScanId, baselineScanId, opts = {}) {
  const q = new URLSearchParams();
  q.append("baseline", baselineScanId);
  if (opts.engagement) q.append("engagement", opts.engagement);
  const r = await fetch(
    `${API_BASE}/scans/${encodeURIComponent(currentScanId)}/retest.html?${q.toString()}`,
    { headers: authToken ? { Authorization: `Bearer ${authToken}` } : {} },
  );
  if (!r.ok) {
    let detail;
    try { detail = (await r.json()).detail; } catch { detail = r.statusText; }
    throw new Error(detail || `Retest report failed (${r.status})`);
  }
  const blob = await r.blob();
  const url = URL.createObjectURL(blob);
  const w = window.open(url, "_blank", "noopener");
  setTimeout(() => URL.revokeObjectURL(url), 60000);
  if (!w) throw new Error("Popup blocked: allow popups to open the report");
  return true;
}

export const Tickets = {
  // GET /api/tickets/status
  status: () => api(`/tickets/status`),
  // POST /api/tickets/push/{finding_id}?engagement=...
  push: (findingId, engagement) => {
    const q = engagement ? `?engagement=${encodeURIComponent(engagement)}` : "";
    return api(`/tickets/push/${encodeURIComponent(findingId)}${q}`,
               { method: "POST" });
  },
};

// ── Sync round 4: SAST scanner ──

export const SAST = {
  // POST /api/sast/scan
  scan: (body) =>
    api(`/sast/scan`, { method: "POST", body: JSON.stringify(body) }),
  // GET /api/sast/rules
  rules: () => api(`/sast/rules`),
};

// ── Software Composition Analysis (OSV.dev) ──

export const SCA = {
  // POST /api/sca, audit dependency manifests against OSV.dev
  scan: (body) =>
    api(`/sca`, { method: "POST", body: JSON.stringify(body) }),
};

// WebSocket helper, token via query string (browsers can't set headers on WS open)
export function openLogStream(onMessage) {
  if (!authToken) return null;
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(
    `${proto}//${window.location.host}/api/ws/logs?token=${encodeURIComponent(authToken)}`
  );
  ws.onmessage = (ev) => onMessage(ev.data);
  return ws;
}

// Live progress for an autonomous job. `onMessage` receives parsed JSON
// ({type:"snapshot"|"iteration"|"done", ...}). Returns the WebSocket (or null
// if not authenticated) so the caller can close it. Polling remains a fallback.
export function openAutonomousStream(jobId, onMessage) {
  if (!authToken) return null;
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(
    `${proto}//${window.location.host}/api/autonomous/jobs/${encodeURIComponent(jobId)}` +
    `/stream?token=${encodeURIComponent(authToken)}`
  );
  ws.onmessage = (ev) => {
    try { onMessage(JSON.parse(ev.data)); } catch { /* ignore malformed frame */ }
  };
  return ws;
}

// Live per-iteration stream for an Agent Fleet job (mirrors openAutonomousStream).
export function openFleetStream(jobId, onMessage) {
  if (!authToken) return null;
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(
    `${proto}//${window.location.host}/api/fleet/jobs/${encodeURIComponent(jobId)}` +
    `/stream?token=${encodeURIComponent(authToken)}`
  );
  ws.onmessage = (ev) => {
    try { onMessage(JSON.parse(ev.data)); } catch { /* ignore malformed frame */ }
  };
  return ws;
}

// Live progress for a watch job. `onMessage` receives parsed JSON
// ({type:"snapshot"|"iteration"|"done", ...}). Returns the WebSocket (or null
// if not authenticated). Polling GET /api/watch/jobs/{id} remains a fallback.
export function openWatchStream(jobId, onMessage) {
  if (!authToken) return null;
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(
    `${proto}//${window.location.host}/api/watch/jobs/${encodeURIComponent(jobId)}` +
    `/stream?token=${encodeURIComponent(authToken)}`
  );
  ws.onmessage = (ev) => {
    try { onMessage(JSON.parse(ev.data)); } catch { /* ignore malformed frame */ }
  };
  return ws;
}
