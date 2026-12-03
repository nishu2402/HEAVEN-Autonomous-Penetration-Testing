#!/usr/bin/env bash
# ==============================================================================
#  HEAVEN: Autonomous Penetration Testing Framework
#  Uninstaller v5.0.0
#
#  Removes: venv, CLI symlinks, shell RC PATH entries, egg-info, __pycache__
#  Keeps:   source code, scan data (unless empty), engagement DBs, config
#
#  Usage: ./uninstall.sh
#         sudo ./uninstall.sh   (if heaven was installed to /usr/local/bin)
# ==============================================================================

set -uo pipefail   # -u: catch undefined vars; no -e so all cleanup steps run

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[0;33m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

ok()   { echo -e "${GREEN}[+]${NC} $*"; }
info() { echo -e "${CYAN}[*]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
fail() { echo -e "${RED}[✗]${NC} $*"; }

# Repo root, this script lives in scripts/, so resolve one level up.
INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo ""
echo -e "${CYAN}${BOLD}╔══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}${BOLD}║                    HEAVEN Uninstaller v5.0.0                   ║${NC}"
echo -e "${CYAN}${BOLD}╚══════════════════════════════════════════════════════════════╝${NC}"
echo ""
info "Project directory: ${BOLD}${INSTALL_DIR}${NC}"
echo ""

# ── Resolve target user home (handle sudo correctly) ──────────────────────────
TARGET_USER="${SUDO_USER:-${USER:-$(whoami)}}"
TARGET_HOME="${HOME:-$(eval echo "~${TARGET_USER}" 2>/dev/null || echo "")}"
if [ -n "${SUDO_USER:-}" ]; then
    if command -v getent >/dev/null 2>&1; then
        _gh="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)" || true
        [ -d "${_gh:-}" ] && TARGET_HOME="$_gh"
    fi
    if [ ! -d "$TARGET_HOME" ] || [ "$TARGET_HOME" = "/root" ]; then
        _gh="$(eval echo "~${SUDO_USER}" 2>/dev/null)" || true
        [ -d "${_gh:-}" ] && TARGET_HOME="$_gh"
    fi
fi
[ -d "$TARGET_HOME" ] || { fail "Cannot resolve home dir, aborting"; exit 1; }

# ── Portable sed in-place ─────────────────────────────────────────────────────
# GNU sed (Linux): sed -i 'expr' file
# BSD sed (macOS): sed -i '' 'expr' file
_sed_i() {
    local pattern="$1"; local file="$2"
    if sed --version >/dev/null 2>&1; then
        sed -i "$pattern" "$file" 2>/dev/null || true     # GNU / Linux
    else
        sed -i "" "$pattern" "$file" 2>/dev/null || true  # BSD / macOS
    fi
}

# ── Step 1: Remove CLI symlinks / wrapper files ───────────────────────────────
echo ""
info "Step 1/5, Removing CLI wrappers..."

_removed_wrapper=0
for wrapper_path in \
    "$TARGET_HOME/.local/bin/heaven" \
    "/usr/local/bin/heaven" \
    "/usr/bin/heaven"
do
    if [ -L "$wrapper_path" ] || [ -f "$wrapper_path" ]; then
        link_target="$(readlink "$wrapper_path" 2>/dev/null || true)"
        # Only remove if it was installed by THIS repo (or is unlinked / dangling)
        if [ -z "$link_target" ] || echo "$link_target" | grep -qF "$INSTALL_DIR"; then
            if rm -f "$wrapper_path" 2>/dev/null; then
                ok "Removed: $wrapper_path"
            else
                warn "Permission denied: $wrapper_path  (re-run with sudo to remove)"
            fi
            _removed_wrapper=1
        else
            warn "Skipping: $wrapper_path  →  $link_target  (different install)"
        fi
    fi
done

[ "$_removed_wrapper" -eq 0 ] && warn "No CLI wrapper found (already removed or never installed)"

# ── Step 2: Remove PATH export + Tab-completion from shell RC files ────────────
echo ""
info "Step 2/5, Removing PATH entries + Tab-completion from shell configs..."

# install.sh writes two things:
#   1. a PATH block (# HEAVEN_BIN marker + export), only in the PATH-fallback case
#   2. a Tab-completion block delimited by
#        # >>> heaven completion >>>  …  # <<< heaven completion <<<
#      (added by `heaven completion --install`; may exist even when the PATH
#      block does not, e.g. a symlink install).
# Earlier installer versions used: # HEAVEN: added by install.sh

_cleaned_rc=0
for rc in \
    "$TARGET_HOME/.zshrc" \
    "$TARGET_HOME/.bashrc" \
    "$TARGET_HOME/.bash_profile" \
    "$TARGET_HOME/.profile" \
    "$TARGET_HOME/.config/fish/config.fish" \
    "$TARGET_HOME/.config/powershell/profile.ps1"
do
    [ -f "$rc" ] || continue
    _touched=0

    # (a) Tab-completion block, handled independently of the PATH block.
    if grep -q "^# >>> heaven completion >>>" "$rc" 2>/dev/null; then
        _sed_i '/^# >>> heaven completion >>>/,/^# <<< heaven completion <<</d' "$rc"
        _touched=1
    fi

    # (b) PATH export block placed by install.sh.
    _hit=0
    grep -q "HEAVEN_BIN"             "$rc" 2>/dev/null && _hit=1
    grep -q "HEAVEN.*added by"       "$rc" 2>/dev/null && _hit=1
    grep -q "venv/bin.*HEAVEN"       "$rc" 2>/dev/null && _hit=1
    echo "$rc" | grep -qF "$INSTALL_DIR" && _hit=1
    if [ "$_hit" -eq 1 ]; then
        _sed_i '/^# HEAVEN_BIN$/d' "$rc"
        _sed_i "\|export PATH=\"${INSTALL_DIR}/venv/bin:\\\$PATH\"|d" "$rc"
        _sed_i '/export PATH="\$HOME\/\.local\/bin:\$PATH"/d' "$rc"
        _sed_i '/# HEAVEN.*added by install\.sh/d' "$rc"
        _touched=1
    fi

    if [ "$_touched" -eq 1 ]; then
        # Drop the backup `heaven completion --install` left next to this rc.
        rm -f "${rc}.heaven.bak" 2>/dev/null || true
        ok "Cleaned: $rc"
        _cleaned_rc=1
    fi
done

# Remove the installed completion scripts (safe when absent).
for _cf in \
    "$TARGET_HOME/.config/heaven/completion.zsh" \
    "$TARGET_HOME/.config/heaven/completion.bash" \
    "$TARGET_HOME/.config/heaven/completion.ps1" \
    "$TARGET_HOME/.config/fish/completions/heaven.fish"
do
    [ -f "$_cf" ] && rm -f "$_cf" && ok "Removed: $_cf"
done
# Prune the completion dir if it's now empty.
rmdir "$TARGET_HOME/.config/heaven" 2>/dev/null || true

[ "$_cleaned_rc" -eq 0 ] && warn "No HEAVEN PATH / completion entries found in shell configs"

# ── Step 3: Remove virtual environment ───────────────────────────────────────
echo ""
info "Step 3/5, Removing virtual environment..."

if [ -d "$INSTALL_DIR/venv" ]; then
    rm -rf "$INSTALL_DIR/venv"
    ok "Removed: $INSTALL_DIR/venv"
else
    warn "venv not found (already removed)"
fi

# ── Step 4: Remove Python build artifacts ────────────────────────────────────
echo ""
info "Step 4/5, Removing Python build artifacts..."

# egg-info (created by pip install -e .)
for ei in "$INSTALL_DIR"/heaven.egg-info "$INSTALL_DIR"/heaven_pentest.egg-info; do
    if [ -d "$ei" ]; then
        rm -rf "$ei" && ok "Removed: $(basename "$ei")"
    fi
done

# __pycache__ directories (anywhere in the project, skip .git)
_cache_count=0
while IFS= read -r -d '' cache_dir; do
    rm -rf "$cache_dir" 2>/dev/null && _cache_count=$((_cache_count + 1))
done < <(find "$INSTALL_DIR" \
            -not -path "*/.git/*" \
            -not -path "*/venv/*" \
            -name "__pycache__" -type d \
            -print0 2>/dev/null)
[ "$_cache_count" -gt 0 ] && ok "Removed ${_cache_count} __pycache__ dir(s)"

# Stray .pyc files
find "$INSTALL_DIR" \
    -not -path "*/.git/*" \
    -not -path "*/venv/*" \
    -name "*.pyc" -delete 2>/dev/null || true

# Any .bak files left by previous uninstaller runs
find "$INSTALL_DIR" \
    -not -path "*/.git/*" \
    -maxdepth 2 \
    -name "*.bak" -delete 2>/dev/null || true

ok "Build artifacts cleaned"

# ── Step 5: Report on scan / engagement data ─────────────────────────────────
echo ""
info "Step 5/5, Checking runtime data directories..."

_has_data=0
for dir in \
    "$INSTALL_DIR/data/scans" \
    "$INSTALL_DIR/data/reports" \
    "$INSTALL_DIR/data/cache" \
    "$INSTALL_DIR/data/audit" \
    "$INSTALL_DIR/data/engagements" \
    "$INSTALL_DIR/engagements"
do
    [ -d "$dir" ] || continue
    if [ -z "$(ls -A "$dir" 2>/dev/null)" ]; then
        rmdir "$dir" 2>/dev/null && ok "Removed empty: $dir" || true
    else
        warn "Keeping non-empty: $dir"
        warn "  → Remove manually with: rm -rf \"$dir\""
        _has_data=1
    fi
done

[ "$_has_data" -eq 0 ] && ok "No residual scan data found"

# SecLists wordlists land in ~/.seclists when `heaven install-tools` provisioned
# them, a large download outside the repo. Report it so it is not left behind
# silently, but never auto-delete it (it may be shared with other tools); a
# system/apt SecLists under /usr/share is left strictly alone.
if [ -d "$TARGET_HOME/.seclists" ]; then
    warn "Keeping SecLists wordlists: $TARGET_HOME/.seclists"
    warn "  → Remove manually with: rm -rf \"$TARGET_HOME/.seclists\""
fi

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo -e "${GREEN}${BOLD}╔══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${GREEN}${BOLD}║              HEAVEN uninstalled successfully                 ║${NC}"
echo -e "${GREEN}${BOLD}╚══════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  Source code kept at: ${CYAN}${INSTALL_DIR}${NC}"
echo -e "  To delete entirely:  ${CYAN}rm -rf \"${INSTALL_DIR}\"${NC}"
echo ""

if [ "$_cleaned_rc" -eq 1 ]; then
    echo -e "  ${YELLOW}${BOLD}Open a new terminal (or run: source ~/.zshrc) to clear PATH changes.${NC}"
    echo ""
fi

echo -e "  Re-install any time:  ${CYAN}cd \"${INSTALL_DIR}\" && ./scripts/install.sh${NC}"
echo ""
