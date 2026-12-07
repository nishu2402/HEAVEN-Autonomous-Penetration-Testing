#!/usr/bin/env bash
# =============================================================================
# HEAVEN offline installer (Linux / macOS) -- runs with ZERO network.
#
# Installs HEAVEN from the pre-staged bundle produced by build_offline_bundle.sh
# on an air-gapped host: a venv from the local wheelhouse, the web UI, the CVSS
# model, the scanner toolchain, the Playwright browser and SecLists, then writes
# a .env + a `heaven` launcher that turns offline mode on and wires every bundled
# asset in. Finishes with `heaven --version` and `heaven doctor` as a smoke test.
#
# It never reaches the network: pip runs --no-index, and nothing is downloaded.
#
# Prerequisites on the target: NONE for the core tool. The bundle ships its own
# portable Python, so the target needs nothing pre-installed (not even Python).
# For the optional AI layers:
#   * Ollama: bundled when the builder included it (the MANIFEST says so); else
#     install it, plus a model pulled once WHILE ONLINE (it then runs offline).
#     HEAVEN runs fully without it; only AI review/chat/planning stay off.
#   * nmap is optional: install it from your OS's own offline package media for
#     full port/service detection; otherwise HEAVEN uses its TCP connect fallback.
#
# Usage:  ./offline_install.sh [--venv DIR] [--no-seclists] [--no-smoke]
# =============================================================================
set -euo pipefail

BUNDLE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

VENV="$BUNDLE/venv"
COPY_SECLISTS=1
SMOKE=1
while [ $# -gt 0 ]; do
  case "$1" in
    --venv) VENV="$2"; shift 2 ;;
    --no-seclists) COPY_SECLISTS=0; shift ;;
    --no-smoke) SMOKE=0; shift ;;
    -h|--help) grep -E '^#( |$)' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

log()  { printf '\033[36m[install]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[install] WARN:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31m[install] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ -d "$BUNDLE/wheelhouse" ] || die "no wheelhouse/ next to this script: run this from inside the extracted bundle"

# On macOS a bundle delivered by download or USB stick is flagged
# com.apple.quarantine, which Gatekeeper uses to block the vendored
# Python/Ollama/scanner binaries on first run. Clearing it on the bundle dir makes
# them runnable with no network and no per-binary prompts. A no-op off macOS.
if [ "$(uname -s)" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
  xattr -dr com.apple.quarantine "$BUNDLE" >/dev/null 2>&1 || true
fi

# Never let pip reach the network, not even for its own version self-check, so the
# install is provably zero-egress on an air-gapped host.
export PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1

# ── python: prefer the bundled portable runtime so the target needs NO system
# Python (not even installed). Fall back to a system Python only when this bundle
# was built without one (older builder, or an unsupported platform triple).
BUNDLED_PY="$BUNDLE/python/bin/python3"
if [ -x "$BUNDLED_PY" ]; then
  PY="$BUNDLED_PY"
  log "using the bundled portable Python ($("$PY" -V 2>&1)); no system Python required"
else
  PY="${PY:-python3.12}"
  command -v "$PY" >/dev/null 2>&1 || PY="python3"
  command -v "$PY" >/dev/null 2>&1 || die "this bundle shipped no portable Python and none is on PATH; rebuild it on a connected host (it stages a portable Python), or install the Python the MANIFEST names"
  log "using system $("$PY" -V 2>&1) (this bundle shipped without a portable Python)"
fi

# ── 1. venv + pip install (offline) ───────────────────────────────────────────
log "1/6 creating venv at $VENV"
"$PY" -m venv "$VENV"
VPY="$VENV/bin/python"
"$VPY" -m pip install --no-index --find-links "$BUNDLE/wheelhouse" --upgrade pip setuptools wheel >/dev/null 2>&1 || true
log "2/6 installing HEAVEN + all extras from the local wheelhouse (no network)"
"$VPY" -m pip install --no-index --find-links "$BUNDLE/wheelhouse" "heaven-pentest[all]" \
  || die "offline pip install failed (wheelhouse incomplete for this Python/arch?)"
# pip-installable scanners, best effort (present only if the builder fetched them)
"$VPY" -m pip install --no-index --find-links "$BUNDLE/wheelhouse" sqlmap  >/dev/null 2>&1 || true
"$VPY" -m pip install --no-index --find-links "$BUNDLE/wheelhouse" semgrep >/dev/null 2>&1 || true

# ── 2. wire the bundled assets (only those actually present) ──────────────────
log "3/6 wiring bundled assets"
declare -a ENVLINES=( "HEAVEN_OFFLINE=1" "HEAVEN_LLM_PROVIDER=ollama" )

if [ -f "$BUNDLE/heaven-ui-dist/index.html" ]; then
  ENVLINES+=( "HEAVEN_UI_DIST=$BUNDLE/heaven-ui-dist" )
else
  warn "no web UI in the bundle; the API serves a placeholder at '/'"
fi

if [ -f "$BUNDLE/models/NVD_model.pkl" ]; then
  ENVLINES+=( "HEAVEN_MODEL_PATH=$BUNDLE/models/NVD_model.pkl" )
else
  warn "no CVSS model in the bundle; CVSS falls back to each finding's base score"
fi

if [ -d "$BUNDLE/tools" ] && [ -n "$(ls -A "$BUNDLE/tools" 2>/dev/null)" ]; then
  chmod +x "$BUNDLE/tools/nuclei" "$BUNDLE/tools/ffuf" "$BUNDLE/tools/searchsploit" "$BUNDLE/tools/ollama" 2>/dev/null || true
  [ -f "$BUNDLE/tools/exploitdb/searchsploit" ] && chmod +x "$BUNDLE/tools/exploitdb/searchsploit" 2>/dev/null || true
  # The bundled Ollama binary lives under tools/ollama-runtime/ with its own lib/;
  # the tools/ollama shim (on PATH via HEAVEN_TOOLS_DIR) is what resolves it.
  [ -f "$BUNDLE/tools/ollama-runtime/bin/ollama" ] && chmod +x "$BUNDLE/tools/ollama-runtime/bin/ollama" 2>/dev/null || true
  [ -f "$BUNDLE/tools/ollama-runtime/ollama" ] && chmod +x "$BUNDLE/tools/ollama-runtime/ollama" 2>/dev/null || true
  ENVLINES+=( "HEAVEN_TOOLS_DIR=$BUNDLE/tools" )
fi
command -v nmap >/dev/null 2>&1 || warn "nmap not on PATH; install it from your offline package media for full scans (TCP connect fallback used otherwise)"

# A bundled Ollama model store (opt-in at build time) means the first AI call has a
# model with zero network: point Ollama at it so `ollama serve` finds it.
if [ -d "$BUNDLE/ollama-models" ] && [ -n "$(ls -A "$BUNDLE/ollama-models" 2>/dev/null)" ]; then
  ENVLINES+=( "OLLAMA_MODELS=$BUNDLE/ollama-models" )
fi

if [ -d "$BUNDLE/ms-playwright" ]; then
  ENVLINES+=( "PLAYWRIGHT_BROWSERS_PATH=$BUNDLE/ms-playwright" )
else
  warn "no Playwright browser in the bundle; the headless-browser XSS proof is unavailable"
fi

# SecLists -> ~/.seclists (a probed root), so HEAVEN_WORDLIST=auto finds it. HEAVEN
# ships its own 4.3k wordlist regardless, so this is an enhancement, not required.
if [ "$COPY_SECLISTS" = "1" ] && [ -d "$BUNDLE/seclists/Discovery" ]; then
  if [ ! -d "$HOME/.seclists/Discovery" ]; then
    mkdir -p "$HOME/.seclists"
    cp -R "$BUNDLE/seclists/." "$HOME/.seclists/" && log "    SecLists installed to ~/.seclists"
  else
    log "    SecLists already present at ~/.seclists; leaving it"
  fi
fi

# ── 3. .env (source of truth) + launcher ──────────────────────────────────────
log "4/6 writing .env and the heaven launcher"
: > "$BUNDLE/.env"
for line in "${ENVLINES[@]}"; do printf '%s\n' "$line" >> "$BUNDLE/.env"; done

LAUNCH="$BUNDLE/heaven"
{
  printf '#!/usr/bin/env bash\n'
  printf '# HEAVEN offline launcher: sets the air-gap env, then runs the venv CLI.\n'
  printf 'set -a\n'
  for line in "${ENVLINES[@]}"; do
    key="${line%%=*}"; val="${line#*=}"
    printf 'export %s=%q\n' "$key" "$val"
  done
  printf 'set +a\n'
  printf 'exec %q "$@"\n' "$VENV/bin/heaven"
} > "$LAUNCH"
chmod +x "$LAUNCH"

# ── 4. local AI runtime (Ollama) readiness, honest + actionable ───────────────
# The Ollama runtime may be bundled (tools/ollama) or installed on the target; the
# model weights ship only when the builder opted in, else are pulled once online.
# Reuse HEAVEN's own tested local_status() so this never drifts from what `heaven
# doctor` reports. All outcomes are non-fatal: HEAVEN runs without local AI.
log "5/6 checking the local AI runtime (Ollama)"
[ -x "$BUNDLE/tools/ollama" ] && log "    using the bundled Ollama runtime (tools/ollama)"
# Run the probe with the tools dir on PATH (so the bundled ollama shim resolves)
# and OLLAMA_MODELS pointed at any bundled store, exactly as the launcher will.
check_env=( "PATH=$BUNDLE/tools${PATH:+:$PATH}" )
[ -d "$BUNDLE/ollama-models" ] && check_env+=( "OLLAMA_MODELS=$BUNDLE/ollama-models" )
ai_line="$(env "${check_env[@]}" "$VPY" - <<'PYEOF' 2>/dev/null || true
try:
    from heaven.ai import local_llm as l
    s = l.local_status()
    if not s["installed"]:
        print("WARN|Ollama is not installed and this bundle did not include it. HEAVEN runs "
              "fully without it (AI review and chat stay off). To add local AI, rebuild with "
              "--with-ollama, or install Ollama and pull a model WHILE ONLINE.")
    elif not s["reachable"]:
        print("INFO|Ollama is installed but not running. HEAVEN starts it automatically on the "
              "first AI call (or run: ollama serve).")
    elif not s["models"]:
        print("WARN|Ollama is running but no model is pulled. Pull one WHILE ONLINE (e.g. "
              "ollama pull %s); it then works offline. AI review/chat stays off until then." % l.DEFAULT_OLLAMA_MODEL)
    else:
        print("OK|Ollama ready with models: %s" % ", ".join(s["models"]))
except Exception as e:  # pragma: no cover - informational only
    print("SKIP|could not determine Ollama status (%s); run `heaven doctor`." % e)
PYEOF
)"
case "$ai_line" in
  OK\|*)   log  "    ${ai_line#OK|}" ;;
  INFO\|*) log  "    ${ai_line#INFO|}" ;;
  WARN\|*) warn "${ai_line#WARN|}" ;;
  *)       log  "    ${ai_line#*|}" ;;
esac
if [ -d "$BUNDLE/ollama-models" ] && [ -n "$(ls -A "$BUNDLE/ollama-models" 2>/dev/null)" ]; then
  log "    a local model store is bundled (OLLAMA_MODELS); it is used the moment Ollama starts"
fi

# ── 5. smoke test ──────────────────────────────────────────────────────────────
if [ "$SMOKE" = "1" ]; then
  log "6/6 smoke test: heaven --version + doctor"
  "$LAUNCH" --version || warn "heaven --version failed"
  "$LAUNCH" doctor || warn "heaven doctor reported issues (see above)"
else
  log "6/6 smoke test skipped (--no-smoke)"
fi

cat <<EOF

[install] HEAVEN is installed, offline.
  Run it with the launcher (sets offline mode + every bundled asset):
      $LAUNCH scan -u http://TARGET --i-have-authorization
      $LAUNCH serve            # web dashboard at http://127.0.0.1:8443
      $LAUNCH doctor           # confirm the offline posture

  The launcher exports HEAVEN_OFFLINE=1 and HEAVEN_LLM_PROVIDER=ollama; point
  HEAVEN_OLLAMA_HOST at your Ollama if it is not on http://localhost:11434.
EOF
