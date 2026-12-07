#!/usr/bin/env bash
# =============================================================================
# HEAVEN offline bundle builder (Linux / macOS)
#
# Runs on an INTERNET-CONNECTED build host of the SAME OS and architecture as
# the air-gapped target (or in CI). It stages everything HEAVEN needs to install
# and run with ZERO network: Python wheels, the built web UI, the CVSS model,
# the scanner toolchain, the Playwright browser and SecLists. The matching
# target-side installer is scripts/offline_install.sh (copied into the bundle).
#
# A portable Python runtime is bundled too, so the air-gapped target needs NOTHING
# pre-installed: not even Python. The target just extracts the bundle and runs the
# installer. Ollama's runtime (for the local AI layers) is bundled on macOS by
# default and is opt-in on Linux/Windows (its runtime is ~1.6 GB there because it
# carries the GPU stacks); either way the model weights come from a one-time online
# pull or an opt-in copy of your local model store.
#
# Honest boundaries (no pretending):
#   * Python wheels and the Go scanner binaries are per OS + per arch + per
#     Python version, so ONE universal bundle is impossible. This builds the
#     bundle for THIS host only; run it on each target platform (or in the CI
#     matrix) to cover Linux x64/arm64, macOS arm64 and Windows (the .ps1).
#   * The bundled portable CPython comes from the python-build-standalone project
#     and is relocatable, so the target runs it straight from the bundle with no
#     system Python. Linux builds target glibc; on a musl distro (Alpine) use the
#     Docker image or a system Python instead.
#   * nmap has no clean portable build, so it is NOT bundled here. The target
#     installs it from its own offline package media (apt/dnf/brew cache); until
#     then HEAVEN's built-in TCP connect scanner is the fallback. The installer
#     and `heaven doctor` say so honestly.
#   * Ollama model weights are large and owned by Ollama, so they are only bundled
#     when you ask (--with-ollama-model); otherwise pull one once while online (it
#     then lives in Ollama's store and travels with the box). HEAVEN detects and
#     uses whatever is present for every AI layer, and runs fully without it.
#
# Usage:
#   scripts/build_offline_bundle.sh [--out DIR] [--skip-browser] [--skip-seclists]
#                                   [--with-ollama|--no-ollama] [--with-ollama-model REF]
#
# Env overrides: NUCLEI_VERSION, FFUF_VERSION, OLLAMA_VERSION, PY (python
# interpreter, needs 3.12), PYSTANDALONE_TAG + PYSTANDALONE_PYVER (pin the portable
# Python, e.g. 20261201 + 3.12.16), HEAVEN_BUNDLE_OLLAMA=1/0,
# HEAVEN_BUNDLE_OLLAMA_MODEL=1 (copy the whole local Ollama model store),
# GITHUB_TOKEN/GH_TOKEN (raise the GitHub API rate limit when resolving versions).
# =============================================================================
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# ── options ──────────────────────────────────────────────────────────────────
OUT=""
SKIP_BROWSER=0
SKIP_SECLISTS=0
# Ollama runtime: -1 = auto (on for macOS, off for Linux because its runtime is
# ~1.6 GB), or forced on/off by flag / HEAVEN_BUNDLE_OLLAMA. The model store copy
# is always opt-in (it can be many GB).
WITH_OLLAMA="${HEAVEN_BUNDLE_OLLAMA:--1}"
case "$WITH_OLLAMA" in 1|true|yes|on) WITH_OLLAMA=1 ;; 0|false|no|off) WITH_OLLAMA=0 ;; *) WITH_OLLAMA=-1 ;; esac
WITH_OLLAMA_MODEL=0
case "${HEAVEN_BUNDLE_OLLAMA_MODEL:-0}" in 1|true|yes|on) WITH_OLLAMA_MODEL=1 ;; esac
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --skip-browser) SKIP_BROWSER=1; shift ;;
    --skip-seclists) SKIP_SECLISTS=1; shift ;;
    --with-ollama) WITH_OLLAMA=1; shift ;;
    --no-ollama) WITH_OLLAMA=0; shift ;;
    --with-ollama-model) WITH_OLLAMA=1; WITH_OLLAMA_MODEL=1; shift ;;
    -h|--help) grep -E '^#( |$)' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

log()  { printf '\033[36m[bundle]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[bundle] WARN:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31m[bundle] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

# ── platform detection ───────────────────────────────────────────────────────
OS_RAW="$(uname -s)"
ARCH_RAW="$(uname -m)"
case "$OS_RAW" in
  Linux)  OS="linux" ;;
  Darwin) OS="macos" ;;
  *) die "unsupported OS '$OS_RAW' (use build_offline_bundle.ps1 on Windows)" ;;
esac
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="x86_64"; GOARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64"; GOARCH="arm64" ;;
  *) die "unsupported arch '$ARCH_RAW'" ;;
esac

# Resolve the Ollama-runtime default now that the OS is known: on by default for
# macOS (182 MB, Metal only), off by default for Linux (its runtime is ~1.6 GB
# because it carries the CUDA/ROCm stacks). Either default is overridable.
if [ "$WITH_OLLAMA" = "-1" ]; then
  [ "$OS" = "macos" ] && WITH_OLLAMA=1 || WITH_OLLAMA=0
fi

PY="${PY:-python3.12}"
command -v "$PY" >/dev/null 2>&1 || PY="python3"
command -v "$PY" >/dev/null 2>&1 || die "no python3 on PATH"
PYVER="$("$PY" -c 'import sys;print("%d.%d"%sys.version_info[:2])')"
[ "$PYVER" = "3.12" ] || warn "building with Python $PYVER, not 3.12: the bundle's wheels will target $PYVER, so the target must also run $PYVER"

OUT="${OUT:-$REPO_ROOT/dist/heaven-offline-${OS}-${ARCH}-py${PYVER/./}}"
log "building offline bundle for ${OS}/${ARCH} (Python ${PYVER})"
log "output: $OUT"
rm -rf "$OUT"
mkdir -p "$OUT"/{wheelhouse,heaven-ui-dist,models,tools,seclists}

# ── 1. Python wheelhouse (base[all] + the pip-installable scanners) ───────────
log "1/8 building the Python wheelhouse -> wheelhouse/"
# pip wheel builds a COMPLETE wheelhouse from the LOCAL project + its [all] extras
# (the heaven-pentest wheel plus every dependency), which the target then installs
# with --no-index. This is more robust than `pip download --only-binary` for a
# local project (that can refuse to build the project wheel). pip/setuptools/wheel
# are included so the target venv can upgrade them offline too. The bundle is
# platform-specific, so building a rare sdist-only dep for THIS platform is fine.
"$PY" -m pip wheel --wheel-dir "$OUT/wheelhouse" pip setuptools wheel ".[all]" \
  || die "building the wheelhouse for heaven-pentest[all] failed (missing a build dep for ${OS}/${ARCH}/py${PYVER}?)"
# sqlmap is pure-python (sdist is fine offline); semgrep ships binary wheels on
# Linux/macOS (no Windows wheel). Download both into the same wheelhouse; a miss
# is non-fatal (HEAVEN degrades to its in-house SQLi/SAST engines).
"$PY" -m pip download --dest "$OUT/wheelhouse" sqlmap \
  || warn "sqlmap wheel/sdist not fetched (HEAVEN uses its in-house SQLi engine)"
"$PY" -m pip download --dest "$OUT/wheelhouse" semgrep \
  || warn "semgrep not fetched for ${OS}/${ARCH} (HEAVEN uses its in-house SAST)"

# ── 2. Web UI (built on this host; the target needs no Node) ──────────────────
log "2/8 building the web UI -> heaven-ui-dist/"
if command -v npm >/dev/null 2>&1; then
  ( cd heaven-ui && (npm ci --legacy-peer-deps || npm install --legacy-peer-deps) && npm run build )
  if [ -f heaven-ui/dist/index.html ]; then
    cp -R heaven-ui/dist/. "$OUT/heaven-ui-dist/"
  else
    warn "npm build produced no dist/index.html; UI will serve the built-in placeholder"
  fi
elif [ -f heaven-ui/dist/index.html ]; then
  warn "npm not on PATH; shipping the prebuilt heaven-ui/dist from the repo"
  cp -R heaven-ui/dist/. "$OUT/heaven-ui-dist/"
else
  warn "npm not on PATH and no prebuilt heaven-ui/dist; the API serves a placeholder at '/'"
fi

# ── 3. CVSS model(s) ──────────────────────────────────────────────────────────
log "3/8 staging the CVSS model(s) -> models/"
if [ -f data/models/NVD_model.pkl ]; then
  cp data/models/NVD_model.pkl "$OUT/models/"
  for extra in cvss_text_model.joblib cvss_text_model.meta.json; do
    [ -f "data/models/$extra" ] && cp "data/models/$extra" "$OUT/models/"
  done
else
  warn "data/models/NVD_model.pkl not present; run 'heaven download-model' or 'heaven train-model' first. HEAVEN still scores via each finding's base CVSS."
fi

# ── 4. Scanner toolchain ──────────────────────────────────────────────────────
log "4/8 fetching the scanner toolchain -> tools/"
TOOLS="$OUT/tools"

# resolve a GitHub release tag by following the /releases/latest redirect, so we
# never hard-depend on a pinned version that may be yanked. Falls back to a pin.
latest_tag() { # repo fallback
  local tag
  tag="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$1/releases/latest" 2>/dev/null | sed -E 's#.*/tag/##')"
  [ -n "$tag" ] && printf '%s' "$tag" || printf '%s' "$2"
}

# nuclei (asset: nuclei_<ver>_<os>_<goarch>.zip; os is 'linux' or 'macOS')
NU_TAG="${NUCLEI_VERSION:-$(latest_tag projectdiscovery/nuclei v3.3.9)}"
NU_VER="${NU_TAG#v}"
NU_OS="linux"; [ "$OS" = "macos" ] && NU_OS="macOS"
NU_URL="https://github.com/projectdiscovery/nuclei/releases/download/${NU_TAG}/nuclei_${NU_VER}_${NU_OS}_${GOARCH}.zip"
if curl -fsSL "$NU_URL" -o "$TOOLS/nuclei.zip" 2>/dev/null; then
  ( cd "$TOOLS" && unzip -oq nuclei.zip nuclei && rm -f nuclei.zip README.md LICENSE.md 2>/dev/null; chmod +x nuclei 2>/dev/null || true )
  log "    nuclei ${NU_VER} staged"
else
  warn "could not fetch nuclei from $NU_URL (HEAVEN's own detectors still run)"
fi

# ffuf (asset: ffuf_<ver>_<os>_<goarch>.tar.gz; os is 'linux' or 'macos')
FF_TAG="${FFUF_VERSION:-$(latest_tag ffuf/ffuf v2.1.0)}"
FF_VER="${FF_TAG#v}"
FF_OS="linux"; [ "$OS" = "macos" ] && FF_OS="macos"
FF_URL="https://github.com/ffuf/ffuf/releases/download/${FF_TAG}/ffuf_${FF_VER}_${FF_OS}_${GOARCH}.tar.gz"
if curl -fsSL "$FF_URL" -o "$TOOLS/ffuf.tgz" 2>/dev/null; then
  ( cd "$TOOLS" && tar xzf ffuf.tgz ffuf && rm -f ffuf.tgz; chmod +x ffuf 2>/dev/null || true )
  log "    ffuf ${FF_VER} staged"
else
  warn "could not fetch ffuf from $FF_URL (HEAVEN's own dir-fuzzer still runs)"
fi

# searchsploit (ExploitDB git snapshot). It is a bash tool; its wrapper is staged
# under tools/ with a shim so shutil.which('searchsploit') resolves it.
if git clone --depth 1 https://gitlab.com/exploit-database/exploitdb.git "$TOOLS/exploitdb" >/dev/null 2>&1; then
  rm -rf "$TOOLS/exploitdb/.git"
  cat > "$TOOLS/searchsploit" <<'SHIM'
#!/usr/bin/env bash
exec "$(cd "$(dirname "$0")" && pwd)/exploitdb/searchsploit" "$@"
SHIM
  chmod +x "$TOOLS/searchsploit" "$TOOLS/exploitdb/searchsploit" 2>/dev/null || true
  log "    searchsploit (exploitdb snapshot) staged"
else
  warn "could not clone exploitdb (HEAVEN's live CVE/exploit mapping still runs)"
fi

# ollama runtime (optional) so the local AI layers need no separate install. The
# runtime is EXTRACTED here so the target needs no zstd/tar, and runs via the
# tools/ollama shim that shutil.which('ollama') resolves (its sibling lib/ intact).
if [ "$WITH_OLLAMA" = "1" ]; then
  log "    fetching the Ollama runtime -> tools/ollama-runtime/"
  OL_TAG="${OLLAMA_VERSION:-$(latest_tag ollama/ollama v0.40.21)}"
  OL_RUNTIME="$TOOLS/ollama-runtime"
  mkdir -p "$OL_RUNTIME"
  ol_ok=0; OL_URL=""
  if [ "$OS" = "macos" ]; then
    OL_URL="https://github.com/ollama/ollama/releases/download/${OL_TAG}/ollama-darwin.tgz"
    if curl -fsSL "$OL_URL" -o "$TOOLS/ollama.tgz" 2>/dev/null; then
      tar xzf "$TOOLS/ollama.tgz" -C "$OL_RUNTIME" && ol_ok=1
      rm -f "$TOOLS/ollama.tgz"
    fi
  else
    OL_URL="https://github.com/ollama/ollama/releases/download/${OL_TAG}/ollama-linux-${GOARCH}.tar.zst"
    if curl -fsSL "$OL_URL" -o "$TOOLS/ollama.tar.zst" 2>/dev/null; then
      if tar --zstd -xf "$TOOLS/ollama.tar.zst" -C "$OL_RUNTIME" 2>/dev/null \
         || ( command -v unzstd >/dev/null 2>&1 && unzstd -c "$TOOLS/ollama.tar.zst" | tar -x -C "$OL_RUNTIME" ) \
         || ( command -v zstd   >/dev/null 2>&1 && zstd -dc "$TOOLS/ollama.tar.zst" | tar -x -C "$OL_RUNTIME" ); then
        ol_ok=1
      fi
      rm -f "$TOOLS/ollama.tar.zst"
    fi
  fi
  if [ "$ol_ok" = "1" ]; then
    OL_BIN=""
    [ -x "$OL_RUNTIME/bin/ollama" ] && OL_BIN="bin/ollama"
    [ -z "$OL_BIN" ] && [ -x "$OL_RUNTIME/ollama" ] && OL_BIN="ollama"
    if [ -n "$OL_BIN" ]; then
      cat > "$TOOLS/ollama" <<SHIM
#!/usr/bin/env bash
# HEAVEN bundled-Ollama shim: run the vendored runtime with its own lib/ alongside.
exec "\$(cd "\$(dirname "\$0")" && pwd)/ollama-runtime/${OL_BIN}" "\$@"
SHIM
      chmod +x "$TOOLS/ollama" "$OL_RUNTIME/$OL_BIN" 2>/dev/null || true
      log "    Ollama ${OL_TAG#v} runtime staged (tools/ollama)"
    else
      warn "Ollama runtime extracted but no ollama binary inside; skipping"
      rm -rf "$OL_RUNTIME"
    fi
  else
    warn "could not fetch/extract the Ollama runtime (${OL_URL:-release}); install Ollama on the target instead"
    rmdir "$OL_RUNTIME" 2>/dev/null || true
  fi
  # Optional: copy the local Ollama model store so a model is present with zero
  # network. This can be many GB; off unless HEAVEN_BUNDLE_OLLAMA_MODEL / --with-ollama-model.
  if [ "$WITH_OLLAMA_MODEL" = "1" ]; then
    OL_SRC="${OLLAMA_MODELS:-$HOME/.ollama/models}"
    if [ -d "$OL_SRC" ] && [ -n "$(ls -A "$OL_SRC" 2>/dev/null)" ]; then
      log "    copying the local Ollama model store from $OL_SRC (may be large)"
      mkdir -p "$OUT/ollama-models"
      cp -R "$OL_SRC/." "$OUT/ollama-models/" && log "    Ollama model store staged -> ollama-models/" \
        || warn "could not copy the Ollama model store"
    else
      warn "HEAVEN_BUNDLE_OLLAMA_MODEL set but no model store at $OL_SRC (pull one first: ollama pull ...)"
    fi
  fi
else
  if [ "$OS" = "macos" ]; then log "    Ollama runtime not bundled (--no-ollama)"
  else log "    Ollama runtime not bundled (default off on Linux: its runtime is ~1.6 GB; --with-ollama to include it)"; fi
fi

# ── 5. portable Python runtime (so the air-gapped target needs NO system Python)
log "5/8 staging a portable Python runtime -> python/ (target needs no system Python)"
PBS_TRIPLE=""
case "${OS}-${ARCH}" in
  macos-arm64)  PBS_TRIPLE="aarch64-apple-darwin" ;;
  macos-x86_64) PBS_TRIPLE="x86_64-apple-darwin" ;;
  linux-x86_64) PBS_TRIPLE="x86_64-unknown-linux-gnu" ;;
  linux-arm64)  PBS_TRIPLE="aarch64-unknown-linux-gnu" ;;
esac
if [ -z "$PBS_TRIPLE" ]; then
  warn "no portable-Python triple for ${OS}/${ARCH}; the target must have Python ${PYVER} installed"
else
  PBS_WANT="${PYSTANDALONE_PYVER:-$PYVER}"   # x.y (match any patch) or x.y.z (pin)
  pbs_json="$(mktemp)"
  PBS_API="https://api.github.com/repos/astral-sh/python-build-standalone/releases/latest"
  # A token raises the API rate limit. Branch instead of an array arg so this stays
  # safe under macOS bash 3.2 + `set -u` (empty-array expansion is an error there).
  _tok="${GITHUB_TOKEN:-${GH_TOKEN:-}}"
  if [ -n "$_tok" ]; then
    curl -fsSL -H "Authorization: Bearer $_tok" "$PBS_API" -o "$pbs_json" 2>/dev/null || true
  else
    curl -fsSL "$PBS_API" -o "$pbs_json" 2>/dev/null || true
  fi
  PBS_URL="$(PBS_TRIPLE="$PBS_TRIPLE" PBS_WANT="$PBS_WANT" "$PY" - "$pbs_json" <<'PYEOF'
import json, os, re, sys
triple = os.environ["PBS_TRIPLE"]; want = os.environ["PBS_WANT"]
try:
    assets = json.load(open(sys.argv[1])).get("assets", [])
except Exception:
    assets = []
pat = re.compile(r"^cpython-(\d+)\.(\d+)\.(\d+)\+\d+-" + re.escape(triple) + r"-install_only\.tar\.gz$")
best = None; bestv = ()
for a in assets:
    m = pat.match(a.get("name", ""))
    if not m:
        continue
    v = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if not ("%d.%d.%d" % v == want or "%d.%d" % v[:2] == want):
        continue
    if v > bestv:
        bestv = v; best = a.get("browser_download_url", "")
print(best or "")
PYEOF
)"
  rm -f "$pbs_json"
  if [ -z "$PBS_URL" ]; then
    # Fallback pin (used when the GitHub API is unreachable/rate-limited at build).
    PBS_TAG="${PYSTANDALONE_TAG:-20261201}"
    PBS_FULL="${PYSTANDALONE_PYVER:-3.12.16}"; case "$PBS_FULL" in *.*.*) : ;; *) PBS_FULL="3.12.16" ;; esac
    PBS_URL="https://github.com/astral-sh/python-build-standalone/releases/download/${PBS_TAG}/cpython-${PBS_FULL}+${PBS_TAG}-${PBS_TRIPLE}-install_only.tar.gz"
    warn "GitHub API gave no portable-Python asset; falling back to the pin ${PBS_FULL}+${PBS_TAG}"
  fi
  if curl -fsSL "$PBS_URL" -o "$OUT/python.tar.gz" 2>/dev/null; then
    ( cd "$OUT" && tar xzf python.tar.gz && rm -f python.tar.gz )
    if [ -x "$OUT/python/bin/python3" ]; then
      log "    portable CPython $("$OUT/python/bin/python3" -V 2>&1 | awk '{print $2}') staged"
    else
      warn "portable Python extracted but bin/python3 is missing; the target will need system Python ${PYVER}"
      rm -rf "$OUT/python"
    fi
  else
    warn "could not fetch a portable Python ($PBS_URL); the target must have Python ${PYVER} (pin via PYSTANDALONE_TAG + PYSTANDALONE_PYVER)"
  fi
fi

# ── 6. Playwright browser bundle (arms the headless-browser DAST) ─────────────
if [ "$SKIP_BROWSER" = "1" ]; then
  log "6/8 skipping Playwright browser (--skip-browser)"
else
  log "6/8 staging the Playwright Chromium bundle -> ms-playwright/"
  # Use a throwaway venv built from the wheelhouse so the browser matches the
  # exact playwright version the target will install, with no network.
  BVENV="$(mktemp -d)/bvenv"
  "$PY" -m venv "$BVENV"
  if "$BVENV/bin/pip" install --no-index --find-links "$OUT/wheelhouse" playwright >/dev/null 2>&1; then
    PLAYWRIGHT_BROWSERS_PATH="$OUT/ms-playwright" "$BVENV/bin/python" -m playwright install chromium \
      && log "    Chromium staged" \
      || warn "playwright install chromium failed; the headless-browser XSS proof will be unavailable offline"
  else
    warn "playwright not in the wheelhouse; skipping the browser bundle"
  fi
  rm -rf "$(dirname "$BVENV")"
fi

# ── 6. SecLists (sparse Discovery/Web-Content) ────────────────────────────────
if [ "$SKIP_SECLISTS" = "1" ]; then
  log "7/8 skipping SecLists (--skip-seclists)"
else
  log "7/8 staging SecLists (sparse Discovery/Web-Content) -> seclists/"
  SL_TMP="$(mktemp -d)/SecLists"
  if git clone --depth 1 --filter=blob:none --sparse https://github.com/danielmiessler/SecLists.git "$SL_TMP" >/dev/null 2>&1 \
     && ( cd "$SL_TMP" && git sparse-checkout set Discovery/Web-Content >/dev/null 2>&1 ); then
    rm -rf "$SL_TMP/.git"
    cp -R "$SL_TMP/." "$OUT/seclists/"
    log "    SecLists Discovery/Web-Content staged"
  else
    warn "could not fetch SecLists (HEAVEN ships its own 4.3k content_discovery wordlist regardless)"
  fi
  rm -rf "$(dirname "$SL_TMP")"
fi

# ── 7. installer + manifest + checksums ───────────────────────────────────────
log "8/8 writing installer, manifest and checksums"
cp "$REPO_ROOT/scripts/offline_install.sh" "$OUT/offline_install.sh"
[ -f "$REPO_ROOT/scripts/offline_install.ps1" ] && cp "$REPO_ROOT/scripts/offline_install.ps1" "$OUT/offline_install.ps1"
chmod +x "$OUT/offline_install.sh" 2>/dev/null || true

HEAVEN_VERSION="$("$PY" -c 'import re,pathlib;print(re.search(r"__version__\s*=\s*[\x27\"]([^\x27\"]+)",pathlib.Path("heaven/__init__.py").read_text()).group(1))' 2>/dev/null || echo unknown)"
PY_RUNTIME="absent"
[ -x "$OUT/python/bin/python3" ] && PY_RUNTIME="present ($("$OUT/python/bin/python3" -V 2>&1 | awk '{print $2}'))"
cat > "$OUT/MANIFEST" <<EOF
HEAVEN offline bundle
version:        ${HEAVEN_VERSION}
platform:       ${OS}/${ARCH}
wheel-abi:      CPython ${PYVER}
python-runtime: ${PY_RUNTIME}
built:          $(date -u +%Y-%m-%dT%H:%M:%SZ)
wheels:         $(ls -1 "$OUT/wheelhouse" 2>/dev/null | wc -l | tr -d ' ')
ui:             $([ -f "$OUT/heaven-ui-dist/index.html" ] && echo present || echo absent)
model:          $([ -f "$OUT/models/NVD_model.pkl" ] && echo present || echo absent)
nuclei:         $([ -x "$OUT/tools/nuclei" ] && echo present || echo absent)
ffuf:           $([ -x "$OUT/tools/ffuf" ] && echo present || echo absent)
searchsploit:   $([ -x "$OUT/tools/searchsploit" ] && echo present || echo absent)
ollama:         $([ -x "$OUT/tools/ollama" ] && echo present || echo absent)
ollama-model:   $([ -d "$OUT/ollama-models" ] && echo present || echo absent)
browser:        $([ -d "$OUT/ms-playwright" ] && echo present || echo absent)
seclists:       $([ -d "$OUT/seclists/Discovery" ] && echo present || echo absent)

Install on the air-gapped target:  ./offline_install.sh
The bundled portable Python means the target needs NOTHING pre-installed. For the
AI layers: a bundled Ollama runtime (present above) or one installed on the target,
plus a model pulled once while online (or bundled via --with-ollama-model). nmap is
optional (install from the OS's offline media; TCP connect fallback otherwise).
EOF

( cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 shasum -a 256 > SHA256SUMS 2>/dev/null ) || warn "could not write SHA256SUMS"

log "done. bundle at: $OUT"
cat "$OUT/MANIFEST"
