#!/bin/bash -p
# SPDX-License-Identifier: GPL-2.0-only
# HearthAV One-Command Source Installer, Updater & Uninstaller
#
# Build HearthAV from this checkout with a responsive terminal menu.
# Re-exec via /usr/bin/env -i /bin/bash -p BEFORE any builtin (umask/set/export); fail closed if ! -o privileged (RC-48).
if [[ ! -o privileged ]]; then
    if [[ -z ${_HEARTH_REEXEC_P:-} && -x /bin/bash && -x /usr/bin/env && -f ${BASH_SOURCE[0]:-} ]]; then
        _h_src=${BASH_SOURCE[0]}
        _h_env=("PATH=/usr/sbin:/usr/bin:/sbin:/bin" "_HEARTH_REEXEC_P=1")
        for _h_k in HOME USER LOGNAME TERM COLORTERM NO_COLOR LANG LC_ALL LC_CTYPE TZ DISPLAY WAYLAND_DISPLAY \
                    XDG_RUNTIME_DIR XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME XDG_SESSION_TYPE \
                    XDG_CURRENT_DESKTOP DBUS_SESSION_BUS_ADDRESS HEARTH_OWNER_AUTH_TOKEN TUI_ALT_SCREEN HEARTH_TRUSTED_RUSTUP_SHA256; do
            [[ -n ${!_h_k+x} ]] && _h_env+=("${_h_k}=${!_h_k}")
        done
        /usr/bin/env -i "${_h_env[@]}" /bin/bash -p -- "$_h_src" "$@"
        _h_rc=$?; exit "$_h_rc"; /bin/kill -KILL "$$" 2>/dev/null || /usr/bin/kill -KILL "$$" 2>/dev/null
    fi
    exit 1; /bin/kill -KILL "$$" 2>/dev/null || /usr/bin/kill -KILL "$$" 2>/dev/null
fi
set -euo pipefail; umask 022; PATH="/usr/sbin:/usr/bin:/sbin:/bin"; export PATH

# P0 Bootstrap Quarantine: #!/bin/bash -p ignores BASH_ENV/ENV/SHELLOPTS/BASH_FUNC_*
# before line 1; command/builtin unset defensively strip any inherited hijack vectors.
sanitize_installer_env() {
    IFS=$' \t\n'
    PATH="/usr/sbin:/usr/bin:/sbin:/bin"
    export PATH
    command unset -f builtin 2>/dev/null || true
    builtin unset -f command compgen unset 2>/dev/null || true
    local _fn _var _fns _vars
    _fns=$(builtin compgen -A function 2>/dev/null || true)
    while IFS= read -r _fn; do
        [[ -n $_fn && $_fn != "sanitize_installer_env" ]] && builtin unset -f "$_fn" 2>/dev/null || true
    done <<< "$_fns"
    _vars=$(builtin compgen -v 2>/dev/null || true)
    while IFS= read -r _var; do
        case "$_var" in
            BASH_FUNC_*|LD_*|PYTHON*|RUST*|CARGO_*|CURL_*|SSL_*|PERL*|RUBY*|NODE_*|GCC_*|*_PROXY|*_proxy)
                builtin unset "$_var" 2>/dev/null || true
                ;;
        esac
    done <<< "$_vars"
    builtin unset BASH_ENV ENV PROMPT_COMMAND CDPATH SUDO_ASKPASS SSH_ASKPASS \
          GCONV_PATH LOCPATH HOSTALIASES RESOLV_HOST_CONF ZDOTDIR \
          SHELLOPTS BASHOPTS PS4 CC CXX CPP CFLAGS CXXFLAGS LDFLAGS \
          CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH LIBRARY_PATH MAKEFLAGS \
          REQUESTS_CA_BUNDLE GLIBC_TUNABLES TMPDIR TEMP TMP 2>/dev/null || true
}
sanitize_installer_env

_xdg_abs_dir() {
    local raw=${1:-} fallback=$2
    if [[ $raw == /* ]]; then
        while [[ $raw == */ ]]; do
            raw=${raw%/}
        done
        if [[ -z $raw || $raw == */.. || $raw == */../* ]]; then
            printf '%s' "$fallback"
        else
            printf '%s' "$raw"
        fi
    else
        printf '%s' "$fallback"
    fi
}

REPO_ROOT=$(CDPATH="" cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null && pwd)
HEARTH_DIR="$REPO_ROOT/HearthAV"
INSTALLER_LIB_DIR="$HEARTH_DIR/packaging/installer"
TUI_PY="$HEARTH_DIR/src/desktop_ui/installer_tui.py"
XDG_CACHE_SAFE=$(_xdg_abs_dir "${XDG_CACHE_HOME:-}" "$HOME/.cache")
XDG_DATA_SAFE=$(_xdg_abs_dir "${XDG_DATA_HOME:-}" "$HOME/.local/share")
XDG_STATE_SAFE=$(_xdg_abs_dir "${XDG_STATE_HOME:-}" "$HOME/.local/state")
XDG_CONFIG_SAFE=$(_xdg_abs_dir "${XDG_CONFIG_HOME:-}" "$HOME/.config")
CACHE_DIR="$XDG_CACHE_SAFE/hearthav-installer"
SEAL_DIR="/var/lib/hearthav-installer-seal"
SEAL_FILE="$SEAL_DIR/uid-$(id -u).sha256"
LOG_DIR="$XDG_STATE_SAFE/hearthav-desktop"
LOG_FILE="$LOG_DIR/install.log"
APP_DIR="$HOME/.local/share/hearthav-desktop"

# ── Fallback formatting (used only for early errors / tty prompts) ───────────
_term_supports_color() {
    local t=${TERM:-}
    [[ -t 1 && -z ${NO_COLOR:-} && -n $t ]] || return 1
    case "${t,,}" in
        dumb|unknown|network|dialup|vt52*|vt100*|vt102*|vt220*|vt320*|vt420*|adm*|sun*|*-mono|ansi-m)
            return 1 ;;
        xterm*|screen*|tmux*|rxvt*|urxvt*|linux|kitty*|alacritty*|wezterm*|foot*|ghostty*|konsole*|gnome*|vte*|st|st-*|ansi*|putty*|fbterm*|*color*|*256*)
            return 0 ;;
        *)
            return 1 ;;
    esac
}
if _term_supports_color; then
    C_BOLD=$'\033[1m'
    C_GREEN=$'\033[1;32m'
    C_YELLOW=$'\033[1;33m'
    C_RED=$'\033[1;31m'
    C_RESET=$'\033[0m'
else
    C_BOLD="" C_GREEN="" C_YELLOW="" C_RED="" C_RESET=""
fi

TUI_ACTIVE=0
TUI_ERROR_RENDERED=0
fail() {
    local msg="$*"
    if [[ ${TUI_ACTIVE:-0} -eq 1 && ${VERBOSE:-0} -eq 0 && -t 1 && ${TERM:-} != dumb && -f ${TUI_STATE:-} && ! -L ${TUI_STATE:-} ]]; then
        printf '%s\n' "ERROR: $msg" >>"${LOG_FILE:-/dev/null}" 2>/dev/null || true
        local callout_json=""
        callout_json=$("${PY_BIN:-python3}" -IB -c '
import json, sys
print(json.dumps({"title": "Installation stopped", "tone": "fail", "lines": [sys.argv[1], "Full log: " + sys.argv[2]]}))
' "$msg" "${LOG_FILE:-}" 2>/dev/null || true)
        if [[ -n $callout_json ]] && tui_update --headline "Installation stopped" --callout-json "$callout_json" --draw --in-place 2>/dev/null; then
            TUI_ERROR_RENDERED=1
            exit 1
        fi
    fi
    printf '%s✗ %s%s\n' "$C_RED" "$msg" "$C_RESET" >&2
    exit 1
}
warn() { printf '%s! %s%s\n' "$C_YELLOW" "$*" "$C_RESET" >&2; }

usage() {
    cat <<'EOF'
HearthAV One-Command Source Installer, Updater & Uninstaller

Usage:
  ./install-hearthav.sh [OPTIONS]

Run as your regular desktop user (do NOT use sudo). Opening with no flags
shows all HearthAV protection options (calm recommended defaults pre-selected,
with Debian Live Offline Recovery mandatory on supported UEFI systemd-boot
systems), plus Uninstall and Full Uninstall (Purge All Records).

Actions:
  (default)          Open interactive options menu (press Enter to install).
  --install-rescue   Build and install the Debian Live Rescue graphical offline
                     scanner and companion. All Rescue installs automatically
                     save a verified USB ISO and checksum in ~/HearthAV-Rescue/.
  --uninstall        Uninstall HearthAV app, services, core, and companions
                     (keeps your scan history & quarantine safe).
  --purge,           Full Uninstall: remove HearthAV AND permanently purge all
  --full-uninstall   history, quarantine, logs, cache, core state, and revert
                     HearthAV's BPF LSM boot setting.
  --check            Preview the installation plan without changing your computer.

Options:
  -y, --yes          Skip interactive menu/prompts and proceed immediately.
  --gui              After building, open the graphical GTK 3 HearthAV setup window
                     with all chosen options pre-checked.
  --enhanced         Opt into Enhanced monitoring (sensitive mode; balanced is default).
  --no-enhanced      Keep calm Quiet Shield balanced monitoring (default).
  --immune-heal      Enable HearthImmune graduated healing (enabled by default in Quiet Shield).
  --no-immune-heal   Opt out of HearthImmune active healing.
  --no-wall          Disable HearthWall network protection (Autonomous is default with BPF LSM).
  --no-gate          Disable HearthGate direct-launch checks on ~/Downloads (Enforce is default).
  --no-sysctl        Skip installing /etc/sysctl.d/90-hearthav-quiet-shield.conf hardening.
  --no-rescue        Skip offline recovery completely (barebones recovery is disabled).
  --with-rescue      Explicitly enable Debian Live Offline Recovery (enabled by default
                     on supported UEFI systemd-boot Debian/Ubuntu/Pop!_OS systems).
  --rescue-deb PATH  Use an explicitly provided local HearthAV-Rescue-amd64.deb
                     (verified strictly as a script-free package before use).
  --no-bpf-lsm       Do not update bootloader settings (kernelstub / GRUB) for BPF LSM.
  --skip-core        Skip compiling the Rust/eBPF Unified Core.
  --rebuild          Ignore ~/.cache/hearthav-installer (and local Rescue .deb) and
                     rebuild everything fresh (passes --refresh to build-rescue.py).
  --verbose          Stream full raw build/package output instead of the compact box.
  --ascii            Use plain ASCII characters instead of Unicode block art.
  --theme MODE       Terminal theme: xp (default Luna XP) or classic.
  --auto-size-terminal
                     Opt in to safe terminal resize (disabled inside tmux/screen/SSH/VTE).
  --no-launch        Do not offer to open HearthAV after installation finishes.
  -h, --help         Show this help message and exit.
EOF
}

# ── Parse arguments (before checking checkout/libs so standalone --check fails fast) ──
ACTION="menu"
AUTO_YES=0
CHECK_ONLY=0
USE_GUI=0
WANT_RESCUE=1
EXPLICIT_RESCUE_DEB=""
WANT_ENHANCED=0
WANT_IMMUNE=1
WANT_WALL=1
WANT_GATE=1
WANT_SYSCTL=1
ENABLE_BPF_LSM=1
SKIP_CORE=0
FORCE_REBUILD=0
VERBOSE=0
ASCII_ONLY=0
TUI_THEME="xp"
AUTO_SIZE_TERMINAL=0
NO_LAUNCH=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        -y|--yes)                 AUTO_YES=1 ;;
        --check)                  CHECK_ONLY=1 ;;
        --install-rescue)         ACTION="install-rescue" ;;
        --uninstall|--remove)     ACTION="uninstall" ;;
        --purge|--full-uninstall) ACTION="purge" ;;
        --gui)                    USE_GUI=1 ;;
        --enhanced)               WANT_ENHANCED=1 ;;
        --no-enhanced)            WANT_ENHANCED=0 ;;
        --immune-heal)            WANT_IMMUNE=1 ;;
        --no-immune-heal)         WANT_IMMUNE=0 ;;
        --no-wall)                WANT_WALL=0 ;;
        --no-gate)                WANT_GATE=0 ;;
        --no-sysctl)              WANT_SYSCTL=0 ;;
        --with-rescue)            WANT_RESCUE=1 ;;
        --no-rescue)              WANT_RESCUE=0 ;;
        --rescue-deb)
            [[ $# -ge 2 && -n $2 ]] || { warn "--rescue-deb requires a file path."; exit 2; }
            EXPLICIT_RESCUE_DEB=$2
            shift
            ;;
        --rescue-deb=*)
            EXPLICIT_RESCUE_DEB=${1#*=}
            [[ -n $EXPLICIT_RESCUE_DEB ]] || { warn "--rescue-deb requires a file path."; exit 2; }
            ;;
        --no-bpf-lsm)             ENABLE_BPF_LSM=0 ;;
        --skip-core)              SKIP_CORE=1 ;;
        --rebuild)                FORCE_REBUILD=1 ;;
        --verbose)                VERBOSE=1 ;;
        --ascii)                  ASCII_ONLY=1 ;;
        --theme)
            [[ $# -ge 2 && ( $2 == xp || $2 == classic ) ]] || { warn "--theme must be xp or classic."; exit 2; }
            TUI_THEME=$2
            shift
            ;;
        --theme=*)
            TUI_THEME=${1#*=}
            [[ $TUI_THEME == xp || $TUI_THEME == classic ]] || { warn "--theme must be xp or classic."; exit 2; }
            ;;
        --auto-size-terminal)     AUTO_SIZE_TERMINAL=1 ;;
        --no-launch)              NO_LAUNCH=1 ;;
        -h|--help)                usage; exit 0 ;;
        *)
            warn "Unknown option: $1"
            usage >&2
            exit 2
            ;;
    esac
    shift
done

# ── Sanity checks ────────────────────────────────────────────────────────────
if [[ $CHECK_ONLY -eq 1 && $ACTION != menu ]]; then
    warn "--check previews installation only. It cannot be combined with --$ACTION."
    exit 2
fi
if [[ $ACTION == install-rescue && $WANT_RESCUE -eq 0 ]]; then
    warn "--install-rescue cannot be combined with --no-rescue."
    exit 2
fi
if [[ -n $EXPLICIT_RESCUE_DEB && $WANT_RESCUE -eq 0 ]]; then
    warn "--rescue-deb cannot be combined with --no-rescue."
    exit 2
fi

if [[ $EUID -eq 0 ]]; then
    fail "Please run ./install-hearthav.sh as your regular user (without sudo). It will ask for your password only when needed."
fi

if [[ ! -d "$INSTALLER_LIB_DIR" || -L "$INSTALLER_LIB_DIR" ||
      ! -f "$HEARTH_DIR/src/audit_policy/shipping_manifest.json" || ! -f "$HEARTH_DIR/src/audit_policy/state_fs.py" ||
      ! -f "$HEARTH_DIR/src/setup/setup_stage.py" ||
      ! -f "$HEARTH_DIR/src/setup/setup_desktop.py" || ! -f "$HEARTH_DIR/src/setup/setup_apt.py" || ! -f "$HEARTH_DIR/src/setup/setup_rollback.py" ||
      ! -f "$HEARTH_DIR/src/setup/gate_eligibility.py" || ! -f "$HEARTH_DIR/packaging/build-setup.py" || ! -f "$HEARTH_DIR/src/offline_rescue/rescue_iso.py" ||
      ! -f "$HEARTH_DIR/src/desktop_ui/installer_tui_term.py" || ! -f "$HEARTH_DIR/src/desktop_ui/installer_tui_luna.py" ||
      ! -f "$HEARTH_DIR/src/desktop_ui/installer_tui_compositor.py" || ! -f "$HEARTH_DIR/src/desktop_ui/installer_tui_wm.py" ||
      ! -f "$HEARTH_DIR/src/desktop_ui/installer_tui_session.py" || ! -f "$TUI_PY" ]]; then
    fail "Could not find HearthAV source files under $HEARTH_DIR. Run this script from the cloned HearthAV repository."
fi

if [[ ! -r /etc/os-release ]]; then
    fail "Could not detect your Linux distribution (/etc/os-release is missing)."
fi

# ── Load modular installer libraries (refuse symlinks & world-writable perms) ─
_source_installer_lib() {
    local dir=$INSTALLER_LIB_DIR dir_mode lib lib_path lib_mode
    [[ -d $dir && ! -L $dir ]] || fail "Unsafe or missing installer library directory: $dir"
    dir_mode=$(stat -c '%a' -- "$dir" 2>/dev/null || true)
    [[ $dir_mode =~ ^[0-7]+$ && ! $dir_mode =~ [2367]$ ]] || fail "World-writable installer library directory refused: $dir"
    for lib in \
        lib_lifecycle.sh \
        lib_priv.sh \
        lib_platform.sh \
        lib_tui.sh \
        lib_cache.sh \
        lib_seal_lease.sh \
        lib_plan.sh \
        lib_boot.sh \
        lib_uninstall.sh \
        lib_actions.sh \
        lib_flows.sh; do
        lib_path="$dir/$lib"
        [[ -f $lib_path && ! -L $lib_path && -r $lib_path ]] || fail "Missing or symlinked installer library: $lib_path"
        lib_mode=$(stat -c '%a' -- "$lib_path" 2>/dev/null || true)
        [[ $lib_mode =~ ^[0-7]+$ && ! $lib_mode =~ [2367]$ ]] || fail "World-writable installer library refused: $lib_path"
        builtin source "$lib_path"
    done
}
_source_installer_lib

# ── Main execution flow ──────────────────────────────────────────────────────
register_cleanup_traps
detect_os_release

# Delegate SteamOS before creating $WORK_DIR so exec never leaks a temporary directory.
if [[ $ACTION == "menu" ]]; then
    if [[ $PKG_FAMILY == "steam" ]]; then
        if [[ $CHECK_ONLY -eq 1 ]]; then
            exec /bin/sh "$HEARTH_DIR/install.sh" --terminal --check
        fi
        exec /bin/sh "$HEARTH_DIR/install.sh" --terminal --yes
    fi
fi

# Handle immutable/atomic/declarative images (except SteamOS) and EOL RHEL < 9 gracefully.
if [[ $PKG_FAMILY != "steam" && $ACTION != "uninstall" && $ACTION != "purge" ]]; then
    if [[ $PKG_FAMILY == "atomic" || -e /run/ostree-booted || $OS_VARIANT_ID == *-atomic || $OS_VARIANT_ID =~ ^(silverblue|kinoite|sericea|onyx|coreos|bazzite|bluefin|aurora|microos|kalpa|aeon)$ ]]; then
        if [[ $CHECK_ONLY -eq 1 ]]; then
            printf 'Read-only/atomic Linux (%s) detected.\n' "$OS_PRETTY"
            printf 'No system files modified. Use HearthAV Portable userland scanner (HearthAV/docs/guides/PORTABLE.md) or layer via rpm-ostree / transactional-update / Nix.\n'
            exit 0
        fi
        fail "Read-only ostree/atomic Linux ($OS_PRETTY) is not mutated by ./install-hearthav.sh. Use HearthAV Portable mode (HearthAV/docs/guides/PORTABLE.md)."
    fi
    if [[ $IS_RHEL_FAMILY -eq 1 ]] && { [[ ! $OS_MAJOR =~ ^[0-9]+$ ]] || [[ $OS_MAJOR -lt 9 ]]; }; then
        fail "RHEL/Enterprise Linux ${OS_VERSION_ID:-unknown} is unsupported or too old (requires EL 9 or newer)."
    fi
    if [[ -e /usr/lib/hearthav || -L /usr/lib/hearthav || -e /usr/bin/hearthav || -L /usr/bin/hearthav ||
          -e "$HOME/.local/lib/hearthav" || -L "$HOME/.local/lib/hearthav" ]]; then
        fail "A system-packaged or legacy HearthAV installation already exists. Remove it first (or run ./install-hearthav.sh --uninstall)."
    fi
    if [[ $CHECK_ONLY -eq 0 && ! -d /run/systemd/system ]]; then
        fail "Automatic installation requires a booted systemd Linux desktop (/run/systemd/system is missing). See HearthAV/docs/guides/PORTABLE.md."
    fi
fi

PY_BIN=$(find_python_bin || true)
if [[ -z $PY_BIN && $CHECK_ONLY -eq 0 && $ACTION != "uninstall" && $ACTION != "purge" ]]; then
    bootstrap_python_bin
    PY_BIN=$(find_python_bin || true)
    [[ -n $PY_BIN ]] || _priv_revoke_now
fi
if [[ -z $PY_BIN ]]; then
    if [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "9" ]]; then
        fail "HearthAV requires Python 3.10 or newer. On $OS_PRETTY, run: sudo dnf install -y python3.12 python3.12-devel && ./install-hearthav.sh"
    fi
    fail "HearthAV requires Python 3.10 or newer under /usr/bin."
fi

if [[ $PKG_FAMILY != "steam" && $ACTION != "uninstall" && $ACTION != "purge" ]]; then
    if "$PY_BIN" -IB -c 'import sys; sys.path.insert(0, sys.argv[1] + "/src/audit_policy"); sys.path.insert(0, sys.argv[1]); import guard; raise SystemExit(0 if guard.managed_generation() else 1)' "$HEARTH_DIR" >/dev/null 2>&1; then
        fail "A managed HearthAV generation is enrolled on this computer. Use the managed workflow or ask its administrator."
    fi
fi

detect_capabilities

WORK_DIR=$(make_private_workdir)
TUI_STATE="$WORK_DIR/tui-state.json"
TUI_SOCK="$WORK_DIR/tui.sock"
TUI_SESSION_PID=""

TUI_FLAGS=(--theme "$TUI_THEME")
[[ $ASCII_ONLY -eq 1 ]] && TUI_FLAGS+=(--ascii)
[[ $AUTO_SIZE_TERMINAL -eq 1 ]] && TUI_FLAGS+=(--auto-size-terminal)
TUI_RUN_FLAGS=("${TUI_FLAGS[@]}")
[[ $VERBOSE -eq 1 ]] && TUI_RUN_FLAGS+=(--verbose)

# ── Direct CLI Action Routing ────────────────────────────────────────────────
if [[ $ACTION == "uninstall" ]]; then
    run_uninstall 0
elif [[ $ACTION == "purge" ]]; then
    run_uninstall 1
elif [[ $ACTION == "install-rescue" ]]; then
    run_install_rescue_only
fi

if [[ $CHECK_ONLY -eq 1 ]]; then
    run_preview_check
    exit 0
fi

write_tui_state "install"
if [[ $AUTO_YES -eq 0 ]]; then
    run_interactive_menu
fi

run_main_install
