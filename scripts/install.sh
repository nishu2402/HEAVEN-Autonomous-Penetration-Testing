#!/usr/bin/env bash
# ==============================================================================
#  HEAVEN: Autonomous Penetration Testing Framework
#  Installer v4.5.0
# ==============================================================================

set -euo pipefail

# ── Colors ────────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[0;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; NC='\033[0m'

ok()   { echo -e "${GREEN}[+]${NC} $*"; }
info() { echo -e "${CYAN}[*]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
fail() { echo -e "${RED}[✗]${NC} $*"; exit 1; }
step() { echo -e "${BOLD}${CYAN}[→]${NC}${BOLD} $*${NC}"; }

# ── Banner ────────────────────────────────────────────────────────────────────
echo -e ""
echo -e "${CYAN}${BOLD}╔══════════════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}${BOLD}║   ██╗  ██╗███████╗ █████╗ ██╗   ██╗███████╗███╗   ██╗    ║${NC}"
echo -e "${CYAN}${BOLD}║   ██║  ██║██╔════╝██╔══██╗██║   ██║██╔════╝████╗  ██║    ║${NC}"
echo -e "${CYAN}${BOLD}║   ███████║█████╗  ███████║██║   ██║█████╗  ██╔██╗ ██║    ║${NC}"
echo -e "${CYAN}${BOLD}║   ██╔══██║██╔══╝  ██╔══██║╚██╗ ██╔╝██╔══╝  ██║╚██╗██║    ║${NC}"
echo -e "${CYAN}${BOLD}║   ██║  ██║███████╗██║  ██║ ╚████╔╝ ███████╗██║ ╚████║    ║${NC}"
echo -e "${CYAN}${BOLD}║   ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝╚═╝  ╚═══╝    ║${NC}"
echo -e "${CYAN}${BOLD}║        Autonomous Penetration Testing Framework          ║${NC}"
echo -e "${CYAN}${BOLD}╚══════════════════════════════════════════════════════════╝${NC}"
echo -e ""

# ── Self-bootstrap, enables a true one-command install via `curl | bash` ─────
# `curl -fsSL <raw>/scripts/install.sh | bash` has no script file on disk, so the
# repo-root resolution below can't work. When that (or any run from outside a
# HEAVEN checkout) is detected, clone the repo first and re-exec this installer
# from inside it. A normal `git clone … && ./scripts/install.sh` skips this block
# entirely (the checkout is already present). Override the clone target with
# HEAVEN_DIR and the source repo with HEAVEN_REPO_URL.
HEAVEN_REPO_URL="${HEAVEN_REPO_URL:-https://github.com/nishu2402/HEAVEN-Autonomous-Penetration-Testing.git}"
_self="${BASH_SOURCE[0]:-}"
if [ -n "$_self" ] && [ -f "$_self" ] \
   && [ -f "$(cd "$(dirname "$_self")/.." 2>/dev/null && pwd)/pyproject.toml" ]; then
    :   # running from a real checkout, continue normally
else
    command -v git >/dev/null 2>&1 \
        || fail "git is required for the one-command install. Install git and re-run (or clone the repo and run scripts/install.sh)."
    CLONE_DIR="${HEAVEN_DIR:-$PWD/HEAVEN-Autonomous-Penetration-Testing}"
    if [ -d "$CLONE_DIR/.git" ]; then
        info "Using existing checkout at ${BOLD}$CLONE_DIR${NC}"
        git -C "$CLONE_DIR" pull --ff-only >/dev/null 2>&1 \
            || warn "Could not fast-forward the existing checkout, installing it as-is"
    else
        info "Cloning HEAVEN into ${BOLD}$CLONE_DIR${NC} ..."
        git clone --depth 1 "$HEAVEN_REPO_URL" "$CLONE_DIR" \
            || fail "git clone failed, check your network and the repo URL."
    fi
    ok "Source ready, handing off to the in-repo installer"
    exec bash "$CLONE_DIR/scripts/install.sh" "$@"
fi

# ── Resolve install directory (repo root, this script lives in scripts/) ──
INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
info "Install directory: ${BOLD}$INSTALL_DIR${NC}"

# ── Detect target user (handle sudo correctly) ────────────────────────────────
# Guard against $USER/$HOME being UNSET (set -u would otherwise abort here):
# minimal environments, Docker `RUN`, systemd units, cron, `env -i`, often
# don't export them. Fall back to id/getent so the installer still runs.
TARGET_USER="${SUDO_USER:-${USER:-$(id -un 2>/dev/null || echo heaven)}}"
if [ -n "${SUDO_USER:-}" ] && command -v getent >/dev/null 2>&1; then
    TARGET_HOME="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6 || eval echo "~${SUDO_USER}")"
else
    TARGET_HOME="${HOME:-$(eval echo "~${TARGET_USER}" 2>/dev/null || echo "")}"
fi
[ -d "$TARGET_HOME" ] || fail "Cannot determine home directory (TARGET_HOME='$TARGET_HOME')"

# ── 1. Python check ───────────────────────────────────────────────────────────
step "Step 1/9, Checking Python..."

# Prefer a stable, well-tested interpreter. HEAVEN's native security deps
# (asyncssh↔Nettle, cryptography, numpy/scikit-learn) are only ABI-stable on
# released Python lines; a brand-new major (e.g. 3.14 in its first months) can
# segfault those C extensions. So pick the newest *known-good* python we can find
# (3.13 → 3.12 → 3.11) before falling back to whatever `python3`/`python` is.
PYTHON_CMD=""
for _py in python3.13 python3.12 python3.11; do
    if command -v "$_py" >/dev/null 2>&1; then PYTHON_CMD="$_py"; break; fi
done
if [ -z "$PYTHON_CMD" ]; then
    if command -v python3 >/dev/null 2>&1; then
        PYTHON_CMD="python3"
    elif command -v python >/dev/null 2>&1; then
        PYTHON_CMD="python"
    else
        fail "Python 3 is not installed. Install Python 3.11-3.13 and re-run."
    fi
fi

PY_OK=$($PYTHON_CMD -c 'import sys; print(1 if sys.version_info >= (3, 11) else 0)')
PY_VER=$($PYTHON_CMD -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')
# 1 when the interpreter is newer than the newest line we test (3.13): usable,
# but not yet vetted against our native security deps.
PY_NEW=$($PYTHON_CMD -c 'import sys; print(1 if sys.version_info >= (3, 14) else 0)')

if [ "$PY_OK" != "1" ]; then
    fail "Python 3.11+ required. Found: $PY_VER. Please upgrade Python."
fi
if [ "$PY_NEW" = "1" ]; then
    warn "Python $PY_VER is newer than HEAVEN's tested range (3.11-3.13)."
    warn "It should work, but native security libraries may not be ABI-stable"
    warn "on it yet. If you hit a native crash, install Python 3.12 or 3.13 and"
    warn "re-run this installer (delete '$INSTALL_DIR/venv' first to rebuild it)."
fi
ok "Python $PY_VER"

# ── 2. Virtual environment ────────────────────────────────────────────────────
step "Step 2/9, Setting up virtual environment..."
if [ ! -d "$INSTALL_DIR/venv" ]; then
    $PYTHON_CMD -m venv "$INSTALL_DIR/venv"
    ok "Created venv at $INSTALL_DIR/venv"
else
    ok "Reusing existing venv at $INSTALL_DIR/venv"
fi

VENV_PYTHON="$INSTALL_DIR/venv/bin/python"
VENV_PIP="$INSTALL_DIR/venv/bin/pip"

# Verify venv python works
"$VENV_PYTHON" -c "import sys; assert sys.version_info >= (3,11)" 2>/dev/null \
    || fail "venv Python is broken. Delete '$INSTALL_DIR/venv' and re-run."

# ── 3. Pip toolchain ──────────────────────────────────────────────────────────
step "Step 3/9, Upgrading pip toolchain..."
"$VENV_PIP" install --upgrade pip setuptools wheel -q
ok "pip / setuptools / wheel up to date"

# ── 4. Install HEAVEN ─────────────────────────────────────────────────────────
step "Step 4/9, Installing HEAVEN..."

# Lean core first, small, fast, reliable. This alone gives you the CLI, API,
# web UI, scanning, the zero-config SQLite store, auth, and ML risk scoring.
"$VENV_PIP" install -e "$INSTALL_DIR" -q || fail "Core install failed, see errors above."
ok "HEAVEN core installed (editable mode)"

# Optional feature packs, attempted INDEPENDENTLY so one extra that needs system
# libraries (impacket, scapy, …) can't abort the whole install. Every
# feature degrades gracefully when its extra is absent. (PDF reporting uses
# reportlab, pure Python, so the `reports` extra installs without system libs.)
#   • Set HEAVEN_CORE_ONLY=1 for the leanest footprint (skip all extras).
#   • LLM SDKs stay opt-in, add a key later in the web UI → Settings.
if [ "${HEAVEN_CORE_ONLY:-0}" = "1" ]; then
    info "HEAVEN_CORE_ONLY=1, skipping optional feature packs"
else
    info "Installing optional feature packs (failures here are non-fatal)..."
    # NOTE: MITRE ATT&CK mapping ships a bundled dataset + talks plain HTTP, so it
    # has no pip extra, don't add `mitre` here or every install prints a phantom
    # "skipped" warning for a pack that doesn't exist (see pyproject.toml).
    for extra in recon reports scheduling lateral deploy; do
        if "$VENV_PIP" install -e "${INSTALL_DIR}[$extra]" -q 2>/dev/null; then
            ok "  + $extra"
        else
            warn "  - $extra skipped  (add later: pip install -e \".[$extra]\")"
        fi
    done
fi

# The `playwright` wheel ships in the core install; the Chromium bundle it drives
# (DOM/stored-XSS execution proof + JS-rendered crawl) is a separate ~150 MB
# download. Fetch it here so full power is on by default. Non-fatal, the browser
# degrades gracefully when absent, and HEAVEN_CORE_ONLY / HEAVEN_SKIP_BROWSER=1
# skip the download for a lean footprint.
if [ "${HEAVEN_CORE_ONLY:-0}" = "1" ] || [ "${HEAVEN_SKIP_BROWSER:-0}" = "1" ]; then
    info "Skipping Playwright browser download (lean footprint)"
elif "$INSTALL_DIR/venv/bin/python" -m playwright install chromium >/dev/null 2>&1; then
    ok "Playwright Chromium installed (headless DAST proof enabled)"
else
    warn "Playwright browser skipped  (enable later: playwright install chromium)"
fi

# ── Optional: local AI (Ollama), no API key, no rate limits ──────────────────
# OPT-IN only (HEAVEN_WITH_OLLAMA=1): Ollama + a 7B model is a big download, so
# the installer never pulls it unprompted. Without the flag we just point users
# at the one-command setup. HEAVEN's AI layer works the moment a model is present
# (or a cloud key is added), the code degrades gracefully until then.
if [ "${HEAVEN_WITH_OLLAMA:-0}" = "1" ]; then
    if ! command -v ollama >/dev/null 2>&1; then
        info "Installing Ollama (HEAVEN_WITH_OLLAMA=1)…"
        if [ "$(uname -s)" = "Darwin" ] && command -v brew >/dev/null 2>&1; then
            brew install ollama >/dev/null 2>&1 && ok "Ollama installed (brew)" \
                || warn "Ollama install failed, see https://ollama.com/download"
        elif [ "$(uname -s)" = "Linux" ]; then
            curl -fsSL https://ollama.com/install.sh | sh >/dev/null 2>&1 \
                && ok "Ollama installed" || warn "Ollama install failed, https://ollama.com/download"
        else
            warn "Auto-install unsupported here, install Ollama: https://ollama.com/download"
        fi
    fi
    if command -v ollama >/dev/null 2>&1; then
        MODEL="${HEAVEN_OLLAMA_MODEL:-qwen2.5:7b}"
        info "Pulling local model $MODEL (this can take a while)…"
        ollama pull "$MODEL" >/dev/null 2>&1 && ok "Local model $MODEL ready" \
            || warn "Model pull failed, run later: ollama pull $MODEL"
    fi
else
    info "Local AI: run 'heaven ai setup' for a private, rate-limit-free model"
    info "  (no API key needed), or set HEAVEN_WITH_OLLAMA=1 to install it now."
fi

# ── 5. Install global 'heaven' command + Tab-completion ───────────────────────
step "Step 5/9, Installing global 'heaven' command..."

# After 'pip install -e .' the venv already has a working heaven script.
VENV_HEAVEN="$INSTALL_DIR/venv/bin/heaven"
WRAPPER_PATH=""
ADDED_RC=""

if [ ! -f "$VENV_HEAVEN" ]; then
    fail "venv/bin/heaven not found, did step 4 succeed? Check errors above."
fi

# ── Try 1: direct write to /usr/local/bin (already writable = running as root) ─
if [ -d "/usr/local/bin" ] && [ -w "/usr/local/bin" ]; then
    if ln -sf "$VENV_HEAVEN" /usr/local/bin/heaven 2>/dev/null; then
        WRAPPER_PATH="/usr/local/bin/heaven"
        ok "Installed: /usr/local/bin/heaven"
    fi
fi

# ── Try 2: sudo ln -sf (two plain commands, no heredoc, no escaping issues) ────
if [ -z "$WRAPPER_PATH" ] && command -v sudo >/dev/null 2>&1; then
    info "sudo needed to install system-wide (you may be asked for your password):"
    if sudo mkdir -p /usr/local/bin 2>/dev/null \
    && sudo ln -sf "$VENV_HEAVEN" /usr/local/bin/heaven 2>/dev/null; then
        WRAPPER_PATH="/usr/local/bin/heaven"
        ok "Installed: /usr/local/bin/heaven"
    else
        warn "sudo failed, using PATH fallback instead"
    fi
fi

# ── Try 3: add venv/bin to PATH in shell RC (no root needed) ──────────────────
# heaven already exists at venv/bin/heaven, just make PATH include it.
if [ -z "$WRAPPER_PATH" ]; then
    VENV_BIN="$INSTALL_DIR/venv/bin"
    WRAPPER_PATH="$VENV_HEAVEN"

    # Pick the shell RC file
    case "${SHELL:-/bin/bash}" in
        */zsh)  RC_FILE="$TARGET_HOME/.zshrc"   ;;
        */fish) RC_FILE="$TARGET_HOME/.config/fish/config.fish"
                mkdir -p "$(dirname "$RC_FILE")" 2>/dev/null || true ;;
        *)      RC_FILE="$TARGET_HOME/.bashrc"  ;;
    esac
    # Create RC file if it doesn't exist
    touch "$RC_FILE" 2>/dev/null || RC_FILE="$TARGET_HOME/.profile"
    touch "$RC_FILE" 2>/dev/null || true

    # Inject PATH line (idempotent, skip if already present)
    if ! grep -q "HEAVEN_BIN" "$RC_FILE" 2>/dev/null; then
        printf '\n# HEAVEN_BIN\nexport PATH="%s:$PATH"\n' "$VENV_BIN" >> "$RC_FILE"
        ok "Added $VENV_BIN to PATH in $RC_FILE"
    else
        ok "$VENV_BIN already in $RC_FILE"
    fi
    ADDED_RC="$RC_FILE"
fi

ok "heaven command: $WRAPPER_PATH"

# ── Tab-completion, so pressing <Tab> completes commands, options and values ──
# This is the exact "Tab does nothing" pain point new users hit. `heaven
# completion --install` writes the completion script and wires the shell rc
# safely (idempotent, backed up, and, for zsh, compinit-ordering-aware so it
# actually loads). Best-effort: a failure here never aborts the install. Opt out
# with HEAVEN_SKIP_COMPLETION=1. Runs with HOME=$TARGET_HOME so a sudo'd install
# still wires the invoking user's shell, not root's.
case "$(basename "${SHELL:-}")" in
    bash) HEAVEN_SHELL="bash" ;;
    zsh)  HEAVEN_SHELL="zsh"  ;;
    fish) HEAVEN_SHELL="fish" ;;
    *)    HEAVEN_SHELL=""     ;;
esac
if [ "${HEAVEN_SKIP_COMPLETION:-0}" = "1" ]; then
    info "HEAVEN_SKIP_COMPLETION=1, skipping Tab-completion setup"
    info "  Enable later:  heaven completion --install"
elif [ -z "$HEAVEN_SHELL" ]; then
    info "Tab-completion: run  ${BOLD}heaven completion --install${NC}  to enable it for your shell"
else
    info "Enabling Tab-completion for $HEAVEN_SHELL (commands, options and values)..."
    if HOME="$TARGET_HOME" "$VENV_PYTHON" -m heaven.main --quiet \
           completion --install "$HEAVEN_SHELL" >/dev/null 2>&1; then
        ok "Tab-completion installed, open a new terminal, then press Tab after 'heaven '"
    else
        warn "Tab-completion setup skipped (enable later: heaven completion --install)"
    fi
fi

# ── 6. External tools, install for full power ────────────────────────────────
echo ""
step "Step 6/9, Installing external scanner tools..."
echo ""

# HEAVEN shells out to nmap / nuclei / sqlmap / ffuf / searchsploit / semgrep /
# docker for full-power scanning (each has an in-house fallback, so this is
# non-fatal). `heaven install-tools` uses this host's package manager and is
# idempotent, so already-present tools are skipped. It also provisions the two
# non-PATH capabilities, the Playwright browser bundle and the SecLists
# wordlists, so the whole toolchain lands in this one step with no separate
# clone or `playwright install` to remember. Every download is bounded by a
# timeout (HEAVEN_TOOL_INSTALL_TIMEOUT, default 900s) and never blocks on a
# password prompt, so this step can't hang. Set HEAVEN_SKIP_TOOLS=1 to opt out
# of the binaries, or HEAVEN_SKIP_SECLISTS=1 to skip just the SecLists download.
if [ "${HEAVEN_SKIP_TOOLS:-0}" = "1" ]; then
    info "HEAVEN_SKIP_TOOLS=1, skipping external tool install"
    info "Run later with:  heaven install-tools"
else
    # A lean / core-only install skips the big SecLists download (the curated
    # shipped wordlist is always present either way); a normal install fetches it
    # so a scan with HEAVEN_WORDLIST=auto works with no extra step.
    if [ "${HEAVEN_CORE_ONLY:-0}" = "1" ]; then
        export HEAVEN_SKIP_SECLISTS=1
    fi
    # Pre-authorize sudo ONCE, up front. Linux package managers (apt/dnf/pacman)
    # need root; caching the credential here means the per-tool installs below
    # never each stop to ask, and never stall waiting for a password mid-run.
    # brew / pip / go and the Windows managers need no sudo, so this is skipped
    # there. If sudo is declined/unavailable, tools needing it are simply skipped.
    if command -v sudo >/dev/null 2>&1 && {
           command -v apt-get >/dev/null 2>&1 \
        || command -v dnf     >/dev/null 2>&1 \
        || command -v pacman  >/dev/null 2>&1 \
        || command -v zypper  >/dev/null 2>&1 \
        || command -v apk     >/dev/null 2>&1; }; then
        info "Your package manager needs sudo, authorizing once now:"
        sudo -v 2>/dev/null || warn "sudo unavailable, tools needing it will be skipped (add later: heaven install-tools)"
    fi
    info "Installing nmap · nuclei · sqlmap · ffuf · searchsploit · semgrep · docker"
    if [ "${HEAVEN_SKIP_SECLISTS:-0}" = "1" ]; then
        info "plus the Playwright browser (SecLists skipped: lean install)"
    else
        info "plus the Playwright browser and the SecLists wordlists (full power)"
    fi
    info "${DIM}This downloads real binaries and can take a few minutes, progress prints below.${NC}"
    if "$VENV_PYTHON" -m heaven.main --quiet install-tools --yes; then
        ok "External tools ready (or already present)"
    else
        warn "Some external tools couldn't be installed automatically (non-fatal, each has a fallback)"
        echo -e "  ${DIM}Re-run any time:  heaven install-tools   ·   see what's missing:  heaven doctor${NC}"
    fi
fi

# ── 7. Frontend build ─────────────────────────────────────────────────────────
echo ""
step "Step 7/9, Building web UI..."

# Attempt to install Node.js via the system package manager when it is missing.
# Without a built UI, 'heaven serve' only exposes the API + a placeholder page.
install_nodejs() {
    if command -v apt-get >/dev/null 2>&1; then
        info "Installing Node.js via apt-get..."
        sudo apt-get update -qq && sudo apt-get install -y nodejs npm >/dev/null 2>&1
    elif command -v dnf >/dev/null 2>&1; then
        info "Installing Node.js via dnf..."
        sudo dnf install -y nodejs npm >/dev/null 2>&1
    elif command -v pacman >/dev/null 2>&1; then
        info "Installing Node.js via pacman..."
        sudo pacman -Sy --noconfirm nodejs npm >/dev/null 2>&1
    elif command -v zypper >/dev/null 2>&1; then
        info "Installing Node.js via zypper..."
        sudo zypper --non-interactive install nodejs npm >/dev/null 2>&1
    elif command -v apk >/dev/null 2>&1; then
        info "Installing Node.js via apk..."
        sudo apk add nodejs npm >/dev/null 2>&1
    elif command -v brew >/dev/null 2>&1; then
        info "Installing Node.js via Homebrew..."
        brew install node >/dev/null 2>&1
    else
        return 1
    fi
}

if [ ! -d "$INSTALL_DIR/heaven-ui" ]; then
    warn "heaven-ui directory not found, skipping frontend build"
else
    # Ensure npm is available, try to auto-install if not.
    if ! command -v npm >/dev/null 2>&1; then
        warn "npm not found, attempting to install Node.js automatically..."
        if install_nodejs && command -v npm >/dev/null 2>&1; then
            ok "Node.js installed"
        else
            warn "Could not auto-install Node.js, skipping frontend build"
            echo -e "  ${DIM}Install Node.js 22.22+ manually, then:${NC}"
            echo -e "  ${DIM}cd heaven-ui && npm install --legacy-peer-deps && npm run build${NC}"
            echo -e "  ${DIM}The CLI works fully without the UI; 'heaven serve' shows a${NC}"
            echo -e "  ${DIM}placeholder page until the UI is built.${NC}"
        fi
    fi

    if command -v npm >/dev/null 2>&1; then
        NODE_VER=$(node --version 2>/dev/null || echo "?")
        NODE_MAJOR=$(echo "$NODE_VER" | sed 's/[^0-9.]//g' | cut -d. -f1)
        NODE_MINOR=$(echo "$NODE_VER" | sed 's/[^0-9.]//g' | cut -d. -f2)
        info "Node $NODE_VER detected"
        # react-router 8 requires Node >=22.22.0; anything older will fail the build.
        NODE_TOO_OLD=0
        if [ -n "$NODE_MAJOR" ]; then
            if [ "$NODE_MAJOR" -lt 22 ] 2>/dev/null; then
                NODE_TOO_OLD=1
            elif [ "$NODE_MAJOR" -eq 22 ] 2>/dev/null && [ "${NODE_MINOR:-0}" -lt 22 ] 2>/dev/null; then
                NODE_TOO_OLD=1
            fi
        fi
        if [ "$NODE_TOO_OLD" = "1" ]; then
            warn "Node.js $NODE_VER is too old, the web UI needs Node 22.22+ (react-router 8). Build may fail."
        fi
        # Build with errors visible in a log so a failure is diagnosable
        # (the old version hid every error behind 2>/dev/null).
        BUILD_LOG="$INSTALL_DIR/heaven-ui/build.log"
        # Prefer `npm ci`: it installs strictly from package-lock.json and NEVER
        # rewrites it, so a fresh install leaves the git tree clean. `npm install`
        # used to re-pin the tracked lockfile here, which left every new checkout
        # "dirty" and made `heaven update` / the web "Update now" refuse forever.
        # Fall back to `npm install` only when there is no lockfile or the lock
        # has drifted (npm ci refuses that) so the install still succeeds.
        if ( cd "$INSTALL_DIR/heaven-ui" \
             && { { [ -f package-lock.json ] && npm ci --legacy-peer-deps >"$BUILD_LOG" 2>&1; } \
                  || npm install --legacy-peer-deps >"$BUILD_LOG" 2>&1; } \
             && npm run build >>"$BUILD_LOG" 2>&1 ) \
           && [ -f "$INSTALL_DIR/heaven-ui/dist/index.html" ]; then
            ok "Frontend built → heaven-ui/dist/"
            rm -f "$BUILD_LOG"
        else
            warn "Frontend build failed, see $BUILD_LOG"
            echo -e "  ${DIM}UI unavailable but the CLI and API work fine.${NC}"
            echo -e "  ${DIM}Retry: cd heaven-ui && npm ci --legacy-peer-deps && npm run build${NC}"
        fi
    fi
fi

# ── 8. First-run configuration (.env) ──────────────────────────────────────────
echo ""
step "Step 8/9, First-run configuration..."

if [ -f "$INSTALL_DIR/.env" ]; then
    ok ".env already present, leaving your configuration untouched"
else
    # Generate strong admin + DB passwords and write .env so the web UI and API
    # work out of the box, no manual exports. The generated admin password is
    # printed once below; copy it (or change it later in the web UI → Settings).
    if ( cd "$INSTALL_DIR" && "$VENV_PYTHON" -m heaven.main init --non-interactive ); then
        ok "Created .env with generated credentials (admin password shown above)"
        info "Change it anytime:  web UI → Settings  ·  or  heaven config set HEAVEN_ADMIN_PASSWORD"
        info "Add API keys (LLM / Shodan / NVD / Jira …) the same way, in the Settings page."
    else
        warn "Could not auto-create .env, run 'heaven init' after install"
    fi
fi

# ── 9. Smoke test ─────────────────────────────────────────────────────────────
echo ""
step "Step 9/9, Smoke test..."

if "$VENV_PYTHON" -m heaven.main --version >/dev/null 2>&1; then
    HEAVEN_VER=$("$VENV_PYTHON" -m heaven.main --version 2>&1 | head -1)
    ok "CLI smoke test passed: $HEAVEN_VER"
else
    warn "CLI smoke test failed, check errors above"
fi

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo -e "${CYAN}${BOLD}╔══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}${BOLD}║                    INSTALLATION COMPLETE                     ║${NC}"
echo -e "${CYAN}${BOLD}╚══════════════════════════════════════════════════════════════╝${NC}"
echo ""

# ── Activation notice (only when venv/bin fallback was used) ─────────────────
if [ -n "${ADDED_RC:-}" ]; then
    echo -e "${YELLOW}${BOLD}Run this ONE command to activate 'heaven' right now:${NC}"
    echo -e "  ${CYAN}source ${ADDED_RC}${NC}"
    echo -e "${DIM}  (New terminals will have 'heaven' automatically, this is a one-time step.)${NC}"
    echo ""
fi

# ── Configuration pointer ───────────────────────────────────────────────────
echo -e "${BOLD}Configuration:${NC}"
echo -e "  ${DIM}Your admin login + a generated password are saved in ${NC}${CYAN}.env${NC}${DIM} (above).${NC}"
echo -e "  ${DIM}Add API keys (LLM / Shodan / NVD / Jira / Slack …) the easy way:${NC}"
echo -e "    ${CYAN}heaven serve${NC}  ${DIM}→ open the web UI → ${NC}${CYAN}Settings${NC}  ${DIM}(paste keys, click Save)${NC}"
echo -e "    ${CYAN}heaven config list${NC}   ${DIM}/${NC}   ${CYAN}heaven config set GEMINI_API_KEY${NC}   ${DIM}(same keys, from the CLI)${NC}"
echo -e "  ${DIM}All three (wizard, CLI, web UI) write the same ${NC}${CYAN}.env${NC}${DIM}, set once, works everywhere.${NC}"
echo ""

# ── Quick start ───────────────────────────────────────────────────────────────
echo -e "${BOLD}Quick start:${NC}"
echo -e "  ${CYAN}heaven --version${NC}                                   # confirm install"
echo -e "  ${CYAN}heaven engage init my-engagement${NC}                   # create engagement"
echo -e "  ${CYAN}heaven scan -u https://target --i-have-authorization${NC}"
echo -e "  ${CYAN}heaven serve${NC}                                       # web UI → http://localhost:8443"
echo ""
