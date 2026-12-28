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
                    XDG_CURRENT_DESKTOP DBUS_SESSION_BUS_ADDRESS HEARTH_OWNER_AUTH_TOKEN; do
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
    for _fn in $_fns; do
        [[ $_fn != "sanitize_installer_env" ]] && builtin unset -f "$_fn" 2>/dev/null || true
    done
    _vars=$(builtin compgen -v 2>/dev/null || true)
    for _var in $_vars; do
        case "$_var" in
            BASH_FUNC_*|LD_*|PYTHON*|RUST*|CARGO_*|CURL_*|SSL_*|PERL*|RUBY*|NODE_*|GCC_*|*_PROXY|*_proxy)
                builtin unset "$_var" 2>/dev/null || true
                ;;
        esac
    done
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
        raw=${raw%/}
        [[ -n $raw ]] || raw="/"
        printf '%s' "$raw"
    else
        printf '%s' "$fallback"
    fi
}

REPO_ROOT=$(CDPATH="" cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null && pwd)
HEARTH_DIR="$REPO_ROOT/HearthAV"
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

# ── Parse arguments ──────────────────────────────────────────────────────────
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

if [[ ! -f "$HEARTH_DIR/src/setup/setup_desktop.py" || ! -f "$HEARTH_DIR/src/setup/setup_apt.py" || ! -f "$HEARTH_DIR/src/setup/setup_rollback.py" ||
      ! -f "$HEARTH_DIR/src/setup/gate_eligibility.py" || ! -f "$HEARTH_DIR/packaging/build-setup.py" || ! -f "$HEARTH_DIR/src/offline_rescue/rescue_iso.py" ||
      ! -f "$HEARTH_DIR/src/desktop_ui/installer_tui_term.py" || ! -f "$HEARTH_DIR/src/desktop_ui/installer_tui_luna.py" ||
      ! -f "$HEARTH_DIR/src/desktop_ui/installer_tui_compositor.py" || ! -f "$HEARTH_DIR/src/desktop_ui/installer_tui_wm.py" ||
      ! -f "$HEARTH_DIR/src/desktop_ui/installer_tui_session.py" || ! -f "$TUI_PY" ]]; then
    fail "Could not find HearthAV source files under $HEARTH_DIR. Run this script from the cloned HearthAV repository."
fi

if [[ ! -r /etc/os-release ]]; then
    fail "Could not detect your Linux distribution (/etc/os-release is missing)."
fi

# ── Cleanup trap (temporary builds, system services, sudo and cursor) ─────────
WORK_DIR=""
BUILD_WORK_DIR=""
SUDO_KEEPALIVE_PID=""
SUDO_AUTHED=0
LOCK_COPROC_PID=""
LOCK_COPROC_WFD=""
INSTALL_STARTED=0
INSTALL_COMMITTED=0
INSTALL_CHILD=""
SERVICE_SNAPSHOT=""
DOWNLOADS_CREATED=""
CACHE_CREATED=""
NEW_RESCUE=""
PACKAGES_ATTEMPTED=0

cleanup() {
    local rc=$?
    trap - EXIT
    trap '' INT TERM HUP
    set +e
    if [[ -t 1 && ${TERM:-} != dumb ]]; then
        printf '\033[?25h' 2>/dev/null
    fi
    if [[ $INSTALL_STARTED == 1 && $INSTALL_COMMITTED == 0 && $rc != 0 ]]; then
        if [[ -s "$WORK_DIR/installed" ]]; then
            warn "HearthAV was installed before the interruption. Check $LOG_FILE for details."
        else
            local has_tui_error=0
            if [[ ${TUI_ERROR_RENDERED:-0} -eq 1 ]]; then
                has_tui_error=1
            elif [[ ${TUI_ACTIVE:-0} -eq 1 && -f ${TUI_STATE:-} && ! -L ${TUI_STATE:-} ]] &&
                 grep -q '"tone": "fail"' -- "$TUI_STATE" 2>/dev/null; then
                has_tui_error=1
            fi
            if [[ $has_tui_error -eq 1 ]]; then
                printf '%s\n' "Installation stopped (exit $rc). Cleaning up this attempt. Log: $LOG_FILE" >>"$LOG_FILE" 2>/dev/null || true
                warn "Cleaned up this attempt (exit $rc). Full log: $LOG_FILE"
            else
                warn "Installation stopped (exit $rc). Cleaning up this attempt. Log: $LOG_FILE"
            fi
            if [[ -n $SERVICE_SNAPSHOT ]]; then
                "$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_rollback.py" restore <<<"$SERVICE_SNAPSHOT" >>"$LOG_FILE" 2>&1 ||
                    { printf '%s\n' "Warning: could not restore every service." >>"$LOG_FILE" 2>/dev/null || true
                      [[ $has_tui_error -eq 0 ]] && warn "Could not restore every service. Check $LOG_FILE."; }
            fi
            if [[ -n $DOWNLOADS_CREATED && ! -L $HOME/Downloads &&
                  $(stat -c '%d:%i' -- "$HOME/Downloads" 2>/dev/null) == "$DOWNLOADS_CREATED" ]]; then
                rmdir -- "$HOME/Downloads" 2>/dev/null ||
                    { printf '%s\n' "Warning: kept ~/Downloads because it is in use or no longer empty." >>"$LOG_FILE" 2>/dev/null || true
                      [[ $has_tui_error -eq 0 ]] && warn "Kept ~/Downloads because it is in use or no longer empty."; }
            fi
            if [[ $PACKAGES_ATTEMPTED == 1 ]]; then
                printf '%s\n' "Note: shared system packages, threat databases and build caches may have been updated." >>"$LOG_FILE" 2>/dev/null || true
                [[ $has_tui_error -eq 0 ]] && warn "Shared system packages, threat databases and build caches may have been updated."
            fi
        fi
    fi
    if [[ -n $SUDO_KEEPALIVE_PID ]]; then
        kill "$SUDO_KEEPALIVE_PID" 2>/dev/null
        wait "$SUDO_KEEPALIVE_PID" 2>/dev/null
    fi
    revoke_priv_ticket
    stop_tui_session 2>/dev/null || true
    if [[ -n $LOCK_COPROC_WFD ]]; then
        exec {LOCK_COPROC_WFD}>&- 2>/dev/null || true
        LOCK_COPROC_WFD=""
    fi
    if [[ -n $LOCK_COPROC_PID ]]; then
        wait "$LOCK_COPROC_PID" 2>/dev/null || true
        LOCK_COPROC_PID=""
    fi
    local dir
    for dir in "$BUILD_WORK_DIR" "$WORK_DIR"; do
        if [[ -n $dir && -d $dir ]]; then
            rm -rf -- "$dir" || warn "Could not remove installer workspace $dir."
        fi
    done
    if [[ -n $CACHE_CREATED && ! -L $CACHE_DIR &&
          $(stat -c '%d:%i' -- "$CACHE_DIR" 2>/dev/null) == "$CACHE_CREATED" ]]; then
        rmdir -- "$CACHE_DIR" 2>/dev/null || true
    fi
    exit "$rc"
}

cancel_install() {
    trap '' INT TERM HUP
    if [[ -n $INSTALL_CHILD ]]; then
        kill -TERM "$INSTALL_CHILD" 2>/dev/null || true
        wait "$INSTALL_CHILD" 2>/dev/null || true
    fi
    exit "$1"
}

# A signal sent only to the shell must reach the active step. Wait for its
# rollback before removing the bundle, temporary files or sudo credentials.
run_install_step() {
    local rc=0
    "$@" <&0 &
    INSTALL_CHILD=$!
    wait "$INSTALL_CHILD" || rc=$?
    INSTALL_CHILD=""
    return "$rc"
}

trap cleanup EXIT
trap 'cancel_install 130' INT
trap 'cancel_install 143' TERM
trap 'cancel_install 129' HUP

# ── Detect Linux distribution, active Python >= 3.10 & system capabilities ───
OS_ID=""
OS_ID_LIKE=""
OS_PRETTY="Linux"
OS_VERSION_ID=""
OS_VARIANT_ID=""
while IFS='=' read -r k v || [[ -n ${k:-} ]]; do
    k=${k#"${k%%[![:space:]]*}"}
    [[ -z $k || $k == \#* ]] && continue
    v=${v%$'\r'}
    v=${v#"${v%%[![:space:]]*}"}
    if [[ $v == \"* ]]; then
        v=${v#\"}; v=${v%%\"*}
    elif [[ $v == \'* ]]; then
        v=${v#\'}; v=${v%%\'*}
    else
        v=${v%%#*}
        v=${v%"${v##*[![:space:]]}"}
    fi
    case "$k" in
        ID)          OS_ID=${v,,} ;;
        ID_LIKE)     OS_ID_LIKE=${v,,} ;;
        PRETTY_NAME) OS_PRETTY=$v ;;
        VERSION_ID)  OS_VERSION_ID=$v ;;
        VARIANT_ID)  OS_VARIANT_ID=${v,,} ;;
    esac
done < /etc/os-release

PKG_FAMILY=""
case "$OS_ID" in
    pop|ubuntu|debian|linuxmint|elementary|zorin|kali|mx)
        PKG_FAMILY="apt" ;;
    fedora|rhel|rocky|almalinux|centos|ol)
        PKG_FAMILY="dnf" ;;
    arch|endeavouros|cachyos|manjaro|garuda|artix)
        PKG_FAMILY="pacman" ;;
    opensuse-tumbleweed|opensuse-leap|opensuse-slowroll|opensuse|sles)
        PKG_FAMILY="zypper" ;;
    steamos)
        PKG_FAMILY="steam" ;;
    nixos|guix|vanillaos|opensuse-microos|opensuse-aeon|opensuse-kalpa|bazzite|bluefin|aurora|ubuntu-core|endless|blendos)
        PKG_FAMILY="atomic" ;;
    *)
        _like_apt=0 _like_dnf=0 _like_pac=0 _like_zyp=0
        for _w in $OS_ID_LIKE; do
            case "$_w" in
                pop|ubuntu|debian|linuxmint) _like_apt=1 ;;
                fedora|rhel) _like_dnf=1 ;;
                arch) _like_pac=1 ;;
                opensuse|suse) _like_zyp=1 ;;
            esac
        done
        _like_sum=$((_like_apt + _like_dnf + _like_pac + _like_zyp))
        if [[ $_like_sum -eq 1 ]]; then
            [[ $_like_apt -eq 1 ]] && PKG_FAMILY="apt"
            [[ $_like_dnf -eq 1 ]] && PKG_FAMILY="dnf"
            [[ $_like_pac -eq 1 ]] && PKG_FAMILY="pacman"
            [[ $_like_zyp -eq 1 ]] && PKG_FAMILY="zypper"
        else
            fail "Automatic installation supports Debian/Ubuntu/Pop!_OS/Mint, Fedora/RHEL, Arch/EndeavourOS/CachyOS, openSUSE, and SteamOS (detected: $OS_PRETTY). See HearthAV/docs/guides/PORTABLE.md for other distributions."
        fi
        ;;
esac

# Delegate SteamOS before creating $WORK_DIR so exec never leaks a temporary directory.
if [[ $ACTION == "menu" ]]; then
    if [[ $PKG_FAMILY == "steam" ]]; then
        if [[ $CHECK_ONLY -eq 1 ]]; then
            exec /bin/sh "$HEARTH_DIR/install.sh" --terminal --check
        fi
        exec /bin/sh "$HEARTH_DIR/install.sh" --terminal --yes
    fi
fi

OS_MAJOR=${OS_VERSION_ID%%.*}
IS_RHEL_FAMILY=0
if [[ $OS_ID =~ ^(rhel|rocky|almalinux|centos|ol)$ ]] || [[ $PKG_FAMILY == "dnf" && $OS_ID != "fedora" && " $OS_ID_LIKE " == *" rhel "* ]]; then
    IS_RHEL_FAMILY=1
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

_is_trusted_priv_bin() {
    local bin=$1 allow_run0_link=${2:-0} target="" st_info="" uid="" mode=""
    if [[ -L $bin ]]; then
        [[ $allow_run0_link -eq 1 && $bin == "/usr/bin/run0" ]] || return 1
        target=$(readlink -f -- "$bin" 2>/dev/null || true)
        [[ $target == "/usr/bin/systemd-run" || $target == /usr/lib/systemd/* ]] || return 1
    else
        target=$bin
    fi
    [[ -f $target && -x $target && ! -L $target ]] || return 1
    st_info=$(stat -c '%u:%a' -- "$target" 2>/dev/null || true)
    uid=${st_info%%:*}; mode=${st_info#*:}
    [[ $uid == "0" && $mode =~ ^[0-7]*[0145][0145]$ ]]
}
PRIV_TOOL=""
PRIV_PREFIX=()
PRIV_OPT=""
detect_priv_tool() {
    PRIV_TOOL=""; PRIV_PREFIX=(); PRIV_OPT=""
    if _is_trusted_priv_bin /usr/bin/sudo; then
        PRIV_TOOL="/usr/bin/sudo"; PRIV_PREFIX=(/usr/bin/sudo -n --); PRIV_OPT="-n"
    elif _is_trusted_priv_bin /usr/bin/run0 1; then
        PRIV_TOOL="/usr/bin/run0"; PRIV_PREFIX=(/usr/bin/run0 "--setenv=HEARTH_RUN0_UID=$(id -u)" --)
    elif _is_trusted_priv_bin /usr/bin/doas; then
        PRIV_TOOL="/usr/bin/doas"; PRIV_PREFIX=(/usr/bin/doas --)
    elif _is_trusted_priv_bin /usr/sbin/doas; then
        PRIV_TOOL="/usr/sbin/doas"; PRIV_PREFIX=(/usr/sbin/doas --)
    fi
}
_priv_is_sudo() { [[ $PRIV_TOOL == "/usr/bin/sudo" ]]; }
_priv_exec_interactive() { if _priv_is_sudo; then /usr/bin/sudo -- "$@"; else "${PRIV_PREFIX[@]}" "$@"; fi; }
_priv_revoke_now() { if _priv_is_sudo; then /usr/bin/sudo -k 2>/dev/null || true; fi; }
_priv_sudo_check_n() { /usr/bin/sudo -n /usr/bin/true 2>/dev/null; }
_priv_sudo_v() { if [[ -t 0 ]]; then /usr/bin/sudo -v; else /usr/bin/sudo -v </dev/tty; fi; }
_priv_sudo_keepalive_tick() { /usr/bin/sudo -n -v 2>/dev/null; }
run_as_root() {
    [[ -n $PRIV_TOOL && ${#PRIV_PREFIX[@]} -gt 0 ]] || detect_priv_tool
    [[ ${#PRIV_PREFIX[@]} -gt 0 ]] || fail "Administrator permission requires '/usr/bin/sudo', '/usr/bin/run0', or 'doas', none of which are installed."
    "${PRIV_PREFIX[@]}" "$@"
}
revoke_priv_ticket() {
    [[ $SUDO_AUTHED == 1 ]] && _priv_revoke_now
}
refresh_priv_ticket() {
    [[ ${SUDO_AUTHED:-0} -eq 1 && -n ${PRIV_TOOL:-} ]] || return 0
    if _priv_is_sudo; then
        _priv_sudo_check_n && return 0
    else
        "${PRIV_PREFIX[@]}" /usr/bin/true 2>/dev/null && return 0
    fi
    if [[ -t 0 ]] || { : </dev/tty; } 2>/dev/null; then
        tui_sock_call '{"cmd":"suspend_tty","banner":"Approve administrator permission to continue installation."}' || true
        printf '\n  %sApprove administrator permission to continue.%s\n' "$C_BOLD" "$C_RESET"
        if _priv_is_sudo; then
            _priv_sudo_v || { tui_sock_call '{"cmd":"resume_tty"}' || true; fail "Administrator permission is required to finish installation."; }
        elif [[ -t 0 ]]; then
            "${PRIV_PREFIX[@]}" /usr/bin/true || { tui_sock_call '{"cmd":"resume_tty"}' || true; fail "Administrator permission via ${PRIV_TOOL##*/} is required to finish installation."; }
        else
            "${PRIV_PREFIX[@]}" /usr/bin/true </dev/tty || { tui_sock_call '{"cmd":"resume_tty"}' || true; fail "Administrator permission via ${PRIV_TOOL##*/} is required to finish installation."; }
        fi
        tui_sock_call '{"cmd":"resume_tty"}' || true
    else
        fail "Administrator session expired or cannot be refreshed in non-interactive mode. Re-run ./install-hearthav.sh in a terminal."
    fi
}
start_sudo_keepalive() {
    detect_priv_tool
    [[ -n $PRIV_TOOL ]] || fail "Administrator permission is required (no trusted privilege tool installed)."
    printf '\n  %sApprove system packages and services if prompted.%s\n' "$C_BOLD" "$C_RESET"
    tui_sock_call '{"cmd":"suspend_tty","banner":"Approve system packages and services if prompted."}' || true
    if _priv_is_sudo; then
        _priv_sudo_v || { tui_sock_call '{"cmd":"resume_tty"}' || true; fail "Administrator permission is required."; }
        SUDO_AUTHED=1
        (
            sp=""
            trap '[[ -n $sp ]] && kill "$sp" 2>/dev/null || true; exit 0' TERM INT HUP EXIT
            while kill -0 "$$" 2>/dev/null; do
                _priv_sudo_keepalive_tick || exit 0
                sleep 50 & sp=$!; wait "$sp" 2>/dev/null || true; sp=""
            done
        ) </dev/null >/dev/null 2>&1 &
        SUDO_KEEPALIVE_PID=$!
    else
        "${PRIV_PREFIX[@]}" /usr/bin/true || { tui_sock_call '{"cmd":"resume_tty"}' || true; fail "Administrator permission via ${PRIV_TOOL##*/} is required."; }
        SUDO_AUTHED=1
    fi
    tui_sock_call '{"cmd":"resume_tty"}' || true
}

# Probe active root-owned Python >= 3.10 (handles EL9 python3.12 alongside system 3.9).
find_python_bin() {
    local root_uid cand uid mode
    root_uid=$(stat -L -c '%u' -- /usr/bin 2>/dev/null || printf '0')
    case "$root_uid" in
        0|65534) ;;
        *) root_uid=0 ;;
    esac
    for cand in /usr/bin/python3 /usr/bin/python3.14 /usr/bin/python3.13 /usr/bin/python3.12 /usr/bin/python3.11 /usr/bin/python3.10; do
        [[ -x $cand ]] || continue
        uid=$(stat -L -c '%u' -- "$cand" 2>/dev/null || printf '')
        mode=$(stat -L -c '%a' -- "$cand" 2>/dev/null || printf '')
        [[ ( $uid == "0" || $uid == "$root_uid" ) && $mode =~ ^[0-7][0145][0145]$ ]] || continue
        if "$cand" -I -B -S -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
            printf '%s' "$cand"
            return 0
        fi
    done
    return 1
}
bootstrap_python_bin() {
    detect_priv_tool
    if [[ -z $PRIV_TOOL ]]; then
        if [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "9" ]]; then
            fail "HearthAV requires Python 3.10 or newer, and no trusted privilege tool is available to install it. On $OS_PRETTY, run: sudo dnf install -y python3.12 python3.12-devel && ./install-hearthav.sh"
        fi
        fail "HearthAV requires Python 3.10 or newer under /usr/bin, and no trusted privilege tool is available to install it."
    fi
    if [[ ! -t 0 ]] && ! { : </dev/tty; } 2>/dev/null; then
        if [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "9" ]]; then
            fail "HearthAV requires Python 3.10 or newer (non-interactive session cannot bootstrap it). On $OS_PRETTY, run: sudo dnf install -y python3.12 python3.12-devel && ./install-hearthav.sh"
        fi
        fail "HearthAV requires Python 3.10 or newer under /usr/bin (non-interactive session cannot bootstrap it)."
    fi
    local _boot_ok=0
    printf '  %sPython 3.10+ not found; attempting to install it via %s…%s\n' "$C_YELLOW" "$PKG_FAMILY" "$C_RESET" >&2
    if [[ $PKG_FAMILY == "dnf" ]]; then
        if [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "9" ]]; then
            _priv_exec_interactive /usr/bin/dnf install -y python3.12 python3.12-devel && _boot_ok=1 || true
        else
            _priv_exec_interactive /usr/bin/dnf install -y python3 python3-devel && _boot_ok=1 || true
        fi
    elif [[ $PKG_FAMILY == "apt" ]]; then
        local _apt_cmd=() _apt_out="" _apt_c _apt_src="" _apt_matches=() _st _u _m
        if _is_trusted_priv_bin /usr/bin/python3 && [[ -f "$HEARTH_DIR/src/setup/setup_apt.py" && ! -L "$HEARTH_DIR/src/setup/setup_apt.py" ]]; then
            if _apt_out=$(/usr/bin/python3 -IB "$HEARTH_DIR/src/setup/setup_apt.py" 2>/dev/null); then
                mapfile -t _apt_cmd <<< "$_apt_out"
                if [[ ${#_apt_cmd[@]} -lt 3 || ${_apt_cmd[0]} != "/usr/bin/apt-get" || ${_apt_cmd[2]:-} != Dir::Etc::sourcelist=/etc/apt/* ]]; then
                    _apt_cmd=()
                fi
            fi
        fi
        if [[ ${#_apt_cmd[@]} -eq 0 ]]; then
            for _apt_c in "/etc/apt/sources.list.d/${OS_ID}.sources" "/etc/apt/sources.list.d/${OS_ID}.list" \
                          "/etc/apt/sources.list.d/ubuntu.sources" "/etc/apt/sources.list.d/debian.sources" \
                          "/etc/apt/sources.list.d/system.sources" "/etc/apt/sources.list"; do
                if [[ -f $_apt_c && ! -L $_apt_c && -s $_apt_c ]]; then
                    _st=$(stat -c '%u:%a' -- "$_apt_c" 2>/dev/null || true)
                    _u=${_st%%:*}; _m=${_st#*:}
                    if [[ $_u == "0" && $_m =~ ^[0-7]*[0145][0145]$ ]]; then
                        _apt_matches+=("$_apt_c")
                    fi
                fi
            done
            if [[ ${#_apt_matches[@]} -eq 1 ]]; then
                _apt_src=${_apt_matches[0]}
                _apt_cmd=(/usr/bin/apt-get -o "Dir::Etc::sourcelist=$_apt_src" -o "Dir::Etc::sourceparts=-")
            else
                fail "HearthAV requires Python 3.10 or newer under /usr/bin, and could not isolate a single verified distribution APT source for automatic bootstrap. Install python3 (>= 3.10) and python3-dev manually, then re-run ./install-hearthav.sh."
            fi
        fi
        if _priv_exec_interactive "${_apt_cmd[@]}" update &&
           _priv_exec_interactive /usr/bin/env DEBIAN_FRONTEND=noninteractive "${_apt_cmd[@]}" -y --no-remove install -- python3 python3-dev; then
            _boot_ok=1
        fi
    elif [[ $PKG_FAMILY == "pacman" ]]; then
        _priv_exec_interactive /usr/bin/pacman -Sy --needed --noconfirm python && _boot_ok=1 || true
    elif [[ $PKG_FAMILY == "zypper" ]]; then
        _priv_exec_interactive /usr/bin/zypper --non-interactive install --no-recommends python3 python3-devel && _boot_ok=1 || true
    fi
    if [[ $_boot_ok -eq 0 ]]; then
        _priv_revoke_now
    fi
}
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

ARCH=$(uname -m)
RUST_TARGET="${ARCH}-unknown-linux-gnu"
KREL=$(uname -r)
HOST_NAME=$(hostname -s 2>/dev/null || uname -n 2>/dev/null || echo "linux")
VERSION=$(sed -n 's/^RELEASE = "\([^"]*\)"$/\1/p' "$HEARTH_DIR/src/audit_policy/guard.py" | head -n 1)
VERSION=${VERSION:-4.1}

IS_INSTALLED=0
if [[ -d "$APP_DIR" || -f /usr/lib/hearthav-core/hearthd || -f /usr/lib/hearthav-offline/host.py ]]; then
    IS_INSTALLED=1
fi

CAN_UNIFIED=0
UNIFIED_REASON=""
if [[ $SKIP_CORE -eq 1 ]]; then
    UNIFIED_REASON="skipped by --skip-core"
elif [[ $PKG_FAMILY == "steam" ]]; then
    UNIFIED_REASON="not available on SteamOS"
elif [[ $ARCH != "x86_64" && $ARCH != "aarch64" ]]; then
    UNIFIED_REASON="requires 64-bit x86_64 or aarch64 (detected $ARCH)"
elif [[ ! -e /sys/kernel/btf/vmlinux ]]; then
    UNIFIED_REASON="kernel BTF (/sys/kernel/btf/vmlinux) unavailable"
elif [[ ! -e /sys/fs/cgroup/cgroup.controllers ]]; then
    UNIFIED_REASON="cgroup v2 not mounted"
elif ! "$PY_BIN" -IB -c 'import os, sys; sys.path.insert(0, sys.argv[1] + "/src/setup"); sys.path.insert(0, sys.argv[1]); import setup_core; raise SystemExit(0 if setup_core.desktop_account(os.getuid()) else 1)' "$HEARTH_DIR" >/dev/null 2>&1; then
    UNIFIED_REASON="requires a regular /home/<user> account (UID 1000-65533)"
else
    CAN_UNIFIED=1
fi

# ── Detect BPF LSM state & bootloader ────────────────────────────────────────
LIVE_LSMS=""
BPF_LSM_STATE="unknown"
TARGET_LSM=""
BOOTLOADER="none"
KERNEL_HAS_BPF_LSM=1

if [[ -r /sys/kernel/security/lsm ]]; then
    LIVE_LSMS=$(tr -d '\n' < /sys/kernel/security/lsm)
    if [[ ",$LIVE_LSMS," == *",bpf,"* ]]; then
        BPF_LSM_STATE="active"
        if [[ $LIVE_LSMS =~ ^[a-z0-9_]+(,[a-z0-9_]+)*$ ]]; then
            TARGET_LSM="$LIVE_LSMS"
        fi
    elif [[ $LIVE_LSMS =~ ^[a-z0-9_]+(,[a-z0-9_]+)*$ ]]; then
        BPF_LSM_STATE="inactive"
        TARGET_LSM="${LIVE_LSMS},bpf"
    fi
fi

if [[ -r "/boot/config-$KREL" ]]; then
    if ! grep -qx 'CONFIG_BPF_LSM=y' "/boot/config-$KREL"; then
        KERNEL_HAS_BPF_LSM=0
    fi
elif [[ -r /proc/config.gz ]] && command -v zgrep >/dev/null 2>&1; then
    if ! zgrep -qx 'CONFIG_BPF_LSM=y' /proc/config.gz 2>/dev/null; then
        KERNEL_HAS_BPF_LSM=0
    fi
fi

kernelstub_is_active_efi() {
    [[ -d /sys/firmware/efi/efivars ]] || return 1
    command -v kernelstub >/dev/null 2>&1 || return 1
    [[ -f /etc/kernelstub/configuration ]] || return 1
    "$PY_BIN" -IB -c '
import json, pathlib
try:
    data = json.loads(pathlib.Path("/etc/kernelstub/configuration").read_text(encoding="utf-8"))
except (OSError, ValueError):
    raise SystemExit(1)
user = data.get("user") if isinstance(data, dict) else None
raise SystemExit(0 if isinstance(user, dict) and user.get("setup_loader") is True else 1)
' >/dev/null 2>&1
}

has_bls_entries() {
    local d
    for d in /boot/loader/entries /efi/loader/entries; do
        if [[ -d $d ]] && builtin compgen -G "$d/*.conf" >/dev/null 2>&1; then
            return 0
        fi
    done
    return 1
}

if kernelstub_is_active_efi; then
    BOOTLOADER="kernelstub"
elif [[ -f /etc/kernel/cmdline && -x /usr/bin/bootctl && -e /sys/firmware/efi/efivars/LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f ]]; then
    BOOTLOADER="systemd-boot"
elif [[ -x /usr/bin/bootctl && -e /sys/firmware/efi/efivars/LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f ]] && has_bls_entries; then
    BOOTLOADER="systemd-boot-bls"
elif [[ -f /etc/default/grub ]] && (command -v update-grub >/dev/null 2>&1 || command -v grub2-mkconfig >/dev/null 2>&1); then
    BOOTLOADER="grub"
elif [[ -f /etc/kernel/cmdline && -x /usr/bin/bootctl ]] && /usr/bin/bootctl is-installed >/dev/null 2>&1; then
    BOOTLOADER="systemd-boot"
elif [[ -x /usr/bin/bootctl ]] && /usr/bin/bootctl is-installed >/dev/null 2>&1 && has_bls_entries; then
    BOOTLOADER="systemd-boot-bls"
fi

SELINUX_ENFORCING=0
if [[ -r /sys/fs/selinux/enforce ]] && [[ $(tr -d '\n' < /sys/fs/selinux/enforce) == "1" ]]; then
    SELINUX_ENFORCING=1
fi

CAN_OFFLINE=0
OFFLINE_REASON=""
if [[ $PKG_FAMILY != "apt" ]]; then
    OFFLINE_REASON="requires APT (Debian/Ubuntu/Pop!_OS)"
elif [[ $ARCH != "x86_64" ]]; then
    OFFLINE_REASON="requires x86_64 (detected $ARCH)"
elif [[ ! -d /sys/firmware/efi/efivars ]]; then
    OFFLINE_REASON="requires UEFI boot"
elif [[ ! -x /usr/bin/bootctl ]]; then
    OFFLINE_REASON="systemd-boot (bootctl) not installed"
elif [[ -e /sys/firmware/efi/efivars/LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f ]] \
     || /usr/bin/bootctl is-installed >/dev/null 2>&1; then
    CAN_OFFLINE=1
else
    OFFLINE_REASON="systemd-boot is not active on this system"
fi

CAN_DESKTOP_ICON=0
[[ -d "$HOME/Desktop" && ! -L "$HOME/Desktop" ]] && CAN_DESKTOP_ICON=1

# ── Default option selections (calm defaults + mandatory Debian Live Rescue) ──
OPT_UNIFIED=$CAN_UNIFIED
OPT_BPF_LSM=0
if [[ $CAN_UNIFIED -eq 1 ]]; then
    if [[ $BPF_LSM_STATE == "active" ]]; then
        OPT_BPF_LSM=1
    elif [[ $ENABLE_BPF_LSM -eq 1 && $BPF_LSM_STATE == "inactive" && $KERNEL_HAS_BPF_LSM -eq 1 && $BOOTLOADER != "none" ]]; then
        OPT_BPF_LSM=1
    fi
fi
OPT_GATE=0
[[ $CAN_UNIFIED -eq 1 && $WANT_GATE -eq 1 ]] && OPT_GATE=1
OPT_WATCH=1
[[ $PKG_FAMILY == "steam" ]] && OPT_WATCH=0
OPT_ENHANCED=0
[[ $OPT_WATCH -eq 1 && $WANT_ENHANCED -eq 1 ]] && OPT_ENHANCED=1
OPT_INSPECTOR=0
[[ $ARCH == "x86_64" && $PKG_FAMILY != "steam" ]] && OPT_INSPECTOR=1
OPT_QUARANTINE=$OPT_WATCH
OPT_PAUSE=$OPT_WATCH
OPT_IMMUNE=0
[[ $OPT_WATCH -eq 1 && $WANT_IMMUNE -eq 1 ]] && OPT_IMMUNE=1
OPT_RESCUE=0
[[ $CAN_OFFLINE -eq 1 && $WANT_RESCUE -eq 1 ]] && OPT_RESCUE=1
OPT_OFFLINE=$OPT_RESCUE
OPT_DESKTOP=$CAN_DESKTOP_ICON

# ── Private mode-0700 workspace (never run shims/scripts from /tmp) ──────────
make_private_workdir() {
    local base="" cache_parent="${CACHE_DIR%/*}"
    # The ISO, Rescue package and bundle can exhaust a laptop's runtime tmpfs.
    # Keep purge work outside the cache that it removes.
    if [[ $CHECK_ONLY -eq 0 && $cache_parent == /* && -d $cache_parent && ! -L $cache_parent &&
            -O $cache_parent && -w $cache_parent ]]; then
        base="$cache_parent"
    elif [[ -n ${XDG_RUNTIME_DIR:-} && -d ${XDG_RUNTIME_DIR} && ! -L ${XDG_RUNTIME_DIR} && -O ${XDG_RUNTIME_DIR} && -w ${XDG_RUNTIME_DIR} ]]; then
        base="$XDG_RUNTIME_DIR"
    else
        base="${TMPDIR:-/tmp}"
    fi
    local dir
    dir=$(mktemp -d "$base/hearthav-work.XXXXXXXX") || return 1
    chmod 0700 "$dir"
    printf '%s' "$dir"
}

make_private_build_workdir() {
    # Stage large build artifacts (core-stage, rescue-out, HearthAV-Setup.run) on disk under
    # $CACHE_DIR ($HOME) instead of $XDG_RUNTIME_DIR tmpfs, preventing ENOSPC on 4-16 GiB RAM
    # hosts and enabling Ubuntu Snap Docker bind mounts.
    if [[ ! -e $CACHE_DIR && ! -L $CACHE_DIR ]]; then
        mkdir -p -- "${CACHE_DIR%/*}"
        if mkdir -m 0700 -- "$CACHE_DIR"; then
            CACHE_CREATED=$(stat -c '%d:%i' -- "$CACHE_DIR")
        fi
    fi
    # Older caches may be readable by other users. A private build subfolder
    # is safe in an owner-controlled parent, but never reuse or seal a public cache.
    local mode
    mode=$(stat -c '%a' -- "$CACHE_DIR" 2>/dev/null || true)
    [[ -d $CACHE_DIR && ! -L $CACHE_DIR && -O $CACHE_DIR && -w $CACHE_DIR &&
       $mode =~ ^7[0145][0145]$ ]] || fail "Unsafe installer cache directory: $CACHE_DIR."
    BUILD_WORK_DIR=$(mktemp -d "$CACHE_DIR/build.XXXXXXXX")
}

check_free_space_mib() {
    local target_dir=$1 min_mib=$2 label=${3:-build workspace}
    local avail_mib=""
    avail_mib=$(LC_ALL=C df -B1 --output=avail -- "$target_dir" 2>/dev/null | awk 'NR==2 && $1 ~ /^[0-9]+$/ {print int($1 / 1048576); exit}' || true)
    if [[ ! $avail_mib =~ ^[0-9]+$ ]]; then
        avail_mib=$(LC_ALL=C df -Pm -- "$target_dir" 2>/dev/null | awk 'NR==2 {for (i=5; i<=NF; i++) if ($i ~ /^[0-9]+%$/ && $(i-1) ~ /^[0-9]+$/ && $(i-2) ~ /^[0-9]+$/ && $(i-3) ~ /^[0-9]+$/) {print $(i-1); exit}}' || true)
    fi
    if [[ ! $avail_mib =~ ^[0-9]+$ ]]; then
        avail_mib=$(LC_ALL=C df -Pm -- "$target_dir" 2>/dev/null | awk 'NR==2 {print $(NF-2)}' || true)
    fi
    if [[ $avail_mib =~ ^[0-9]+$ ]] && (( 10#$avail_mib < 10#$min_mib )); then
        fail "Not enough free disk space in $target_dir for $label (need at least ${min_mib} MiB, only ${avail_mib} MiB available)."
    fi
}

WORK_DIR=$(make_private_workdir)
TUI_STATE="$WORK_DIR/tui-state.json"
TUI_SOCK="$WORK_DIR/tui.sock"
TUI_SESSION_PID=""

TUI_FLAGS=(--theme "$TUI_THEME")
[[ $ASCII_ONLY -eq 1 ]] && TUI_FLAGS+=(--ascii)
[[ $AUTO_SIZE_TERMINAL -eq 1 ]] && TUI_FLAGS+=(--auto-size-terminal)
TUI_RUN_FLAGS=("${TUI_FLAGS[@]}")
[[ $VERBOSE -eq 1 ]] && TUI_RUN_FLAGS+=(--verbose)

tui_sock_call() {
    local payload=$1
    [[ -n $TUI_SESSION_PID && -S $TUI_SOCK && ! -L $TUI_SOCK ]] || return 1
    kill -0 "$TUI_SESSION_PID" 2>/dev/null || return 1
    "$PY_BIN" -IB -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2.0)
try:
    s.connect(sys.argv[1])
    s.sendall(sys.argv[2].encode("utf-8") + b"\n")
    buf = bytearray()
    while len(buf) < 65536:
        chunk = s.recv(min(4096, 65536 - len(buf)))
        if not chunk:
            break
        nl = chunk.find(b"\n")
        if nl >= 0:
            buf.extend(chunk[:nl])
            break
        buf.extend(chunk)
    obj = json.loads(buf.decode("utf-8"))
    raise SystemExit(0 if isinstance(obj, dict) and obj.get("ok") is True else 1)
except (OSError, UnicodeDecodeError, ValueError, RecursionError):
    raise SystemExit(1)
finally:
    s.close()
' "$TUI_SOCK" "$payload" >/dev/null 2>&1
}

start_tui_session() {
    [[ -z $TUI_SESSION_PID && -t 0 && -t 1 && ${TERM:-} != dumb && $VERBOSE -eq 0 && $ASCII_ONLY -eq 0 && $TUI_THEME == "xp" ]] || return 0
    [[ -f $TUI_STATE && ! -L $TUI_STATE ]] || return 0
    "$PY_BIN" -IB "$TUI_PY" session --sock "$TUI_SOCK" --state "$TUI_STATE" "${TUI_FLAGS[@]}" </dev/null >/dev/null 2>&1 &
    TUI_SESSION_PID=$!
    local _i
    for _i in 1 2 3 4 5 6 7 8 9 10; do
        [[ -S $TUI_SOCK && ! -L $TUI_SOCK ]] && return 0
        kill -0 "$TUI_SESSION_PID" 2>/dev/null || { TUI_SESSION_PID=""; return 1; }
        sleep 0.05
    done
    return 0
}

stop_tui_session() {
    [[ -n $TUI_SESSION_PID ]] || return 0
    tui_sock_call '{"cmd":"shutdown"}' || true
    kill -TERM "$TUI_SESSION_PID" 2>/dev/null || true
    wait "$TUI_SESSION_PID" 2>/dev/null || true
    TUI_SESSION_PID=""
}

tui_update() {
    "$PY_BIN" -IB "$TUI_PY" update --state "$TUI_STATE" "${TUI_RUN_FLAGS[@]}" "$@"
}

tui_render() {
    "$PY_BIN" -IB "$TUI_PY" render --state "$TUI_STATE" "${TUI_FLAGS[@]}" "$@"
}

tui_confirm() {
    "$PY_BIN" -IB "$TUI_PY" confirm --state "$TUI_STATE" "${TUI_RUN_FLAGS[@]}" "$@"
}

tui_run() {
    run_install_step "$PY_BIN" -IB "$TUI_PY" run --state "$TUI_STATE" "${TUI_RUN_FLAGS[@]}" "$@"
}

APT_GET=()
select_apt_sources() {
    local args
    args=$("$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_apt.py") || fail "Could not select distribution APT sources."
    mapfile -t APT_GET <<< "$args"
    [[ ${APT_GET[0]} == /usr/bin/apt-get && ${APT_GET[2]:-} == Dir::Etc::sourcelist=/etc/apt/* ]] ||
        fail "Invalid APT package plan."
}

install_apt_prerequisites() {
    [[ ${#APT_GET[@]} -gt 0 ]] || select_apt_sources
    PACKAGES_ATTEMPTED=1
    tui_run --step 0 --pct-start 5 --pct-end 9 \
        --headline "Refreshing distribution package lists…" \
        -- "${PRIV_PREFIX[@]}" "${APT_GET[@]}" update
    tui_run --step 0 --pct-start 9 --pct-end 18 \
        --headline "Installing $# Linux build and security packages…" \
        -- "${PRIV_PREFIX[@]}" /usr/bin/env DEBIAN_FRONTEND=noninteractive "${APT_GET[@]}" -y --no-remove install -- "$@"
}

prepare_log() {
    local new_log mode
    mkdir -p -m 0700 "$LOG_DIR"
    mode=$(stat -c '%a' -- "$LOG_DIR" 2>/dev/null || true)
    [[ -d $LOG_DIR && ! -L $LOG_DIR && -O $LOG_DIR && $mode =~ ^7[0145][0145]$ ]] ||
        fail "Unsafe installer log directory: $LOG_DIR."
    # Replace the directory entry without truncating an existing link target.
    new_log=$(mktemp "$LOG_DIR/.install.XXXXXXXX")
    mv -fT -- "$new_log" "$LOG_FILE"
}

_existing_parent_dir() {
    local d
    for d in "$@"; do
        if [[ -d $d ]]; then
            printf '%s' "$d"
            return 0
        fi
    done
    printf '/'
}

# ── Hardened cache & companion .deb verification helpers (V2-001) ────────────
ensure_private_cache_dir() {
    # A cache lookup (including --check) must not create or chmod anything.
    [[ -d $CACHE_DIR && ! -L $CACHE_DIR && -O $CACHE_DIR && -w $CACHE_DIR ]] || return 1
    local mode
    mode=$(stat -c '%a' "$CACHE_DIR" 2>/dev/null || true)
    [[ $mode == "700" ]]
}

verify_companion_deb() {
    local deb_path=$1 expected_pkg=$2
    [[ -n $deb_path && -f $deb_path && ! -L $deb_path && -s $deb_path ]] || return 1
    "$PY_BIN" -IB -c '
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1] + "/src/setup")
sys.path.insert(0, sys.argv[1])
import setup_desktop
raise SystemExit(0 if setup_desktop._verified_deb(Path(sys.argv[2]), sys.argv[3]) else 1)
' "$HEARTH_DIR" "$deb_path" "$expected_pkg" >/dev/null 2>&1
}

tighten_committed_cache_dir() {
    # Only tighten a legacy owner-controlled 0755 cache after installation commits,
    # keeping failed/cancelled pre-commit runs non-mutating.
    [[ $INSTALL_COMMITTED -eq 1 ]] || return 1
    local mode
    mode=$(stat -c '%a' -- "$CACHE_DIR" 2>/dev/null || true)
    [[ -d $CACHE_DIR && ! -L $CACHE_DIR && -O $CACHE_DIR && -w $CACHE_DIR && $mode =~ ^7[0145][0145]$ ]] || return 1
    [[ $mode == "700" ]] || chmod 0700 -- "$CACHE_DIR"
}

stage_cached_artifact() {
    local src=$1 dst=$2 mode=$3 out_tmp_var=$4 out_sha_var=$5
    ensure_private_cache_dir || return 1
    local res tmp_file digest
    res=$("$PY_BIN" -IB - "$src" "$dst" "$mode" <<'PYEOF'
import hashlib, os, pathlib, stat, sys, tempfile

src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
mode = int(sys.argv[3], 8)
h = hashlib.sha256()
fd_in = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
st = os.fstat(fd_in)
if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
    os.close(fd_in)
    raise SystemExit(1)
with os.fdopen(fd_in, "rb") as fin:
    fd_tmp, tmp_name = tempfile.mkstemp(dir=str(dst.parent), prefix="." + dst.name + ".tmp.")
    try:
        with os.fdopen(fd_tmp, "wb") as fout:
            while chunk := fin.read(1024 * 1024):
                fout.write(chunk)
                h.update(chunk)
            fout.flush()
            os.fsync(fout.fileno())
        os.chmod(tmp_name, mode)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
print(f"{tmp_name}\t{h.hexdigest()}")
PYEOF
    ) || return 1
    IFS=$'\t' read -r tmp_file digest <<< "$res"
    [[ -n $tmp_file && -f $tmp_file && $digest =~ ^[0-9a-f]{64}$ ]] || {
        [[ -n $tmp_file ]] && rm -f -- "$tmp_file"
        return 1
    }
    printf -v "$out_tmp_var" '%s' "$tmp_file"
    printf -v "$out_sha_var" '%s' "$digest"
}

commit_staged_artifact() {
    local tmp_file=$1 dst=$2 digest=$3
    local sha_tmp
    sha_tmp=$(mktemp "$CACHE_DIR/.sha.XXXXXXXX") || { rm -f -- "$tmp_file"; return 1; }
    if printf '%s\n' "$digest" > "$sha_tmp" && chmod 0600 "$sha_tmp" &&
       mv -fT -- "$tmp_file" "$dst" && mv -fT -- "$sha_tmp" "${dst}.sha256"; then
        return 0
    fi
    rm -f -- "$tmp_file" "$sha_tmp"
    return 1
}

record_cached_artifact() {
    local src=$1 dst=$2 mode=$3
    local staged="" digest=""
    stage_cached_artifact "$src" "$dst" "$mode" staged digest || return 1
    commit_staged_artifact "$staged" "$dst" "$digest"
}

verify_cached_artifact() {
    local target=$1 sha_override=${2:-}
    ensure_private_cache_dir || return 1
    "$PY_BIN" -IB - "$target" "$sha_override" <<'PYEOF'
import hashlib, os, pathlib, re, stat, sys

target = pathlib.Path(sys.argv[1])
sha_file = pathlib.Path(sys.argv[2]) if sys.argv[2] else pathlib.Path(str(target) + ".sha256")
uid = os.getuid()

def open_private(p):
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    st = os.fstat(fd)
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_nlink != 1
            or (st.st_mode & 0o077) != 0 or st.st_size <= 0):
        os.close(fd)
        raise SystemExit(1)
    return fd

try:
    fd_sha = open_private(sha_file)
    with os.fdopen(fd_sha, "rb") as f:
        expected = f.read(128).decode("ascii", errors="strict").strip()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise SystemExit(1)
    fd_t = open_private(target)
    h = hashlib.sha256()
    with os.fdopen(fd_t, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    if h.hexdigest() != expected:
        raise SystemExit(1)
except (OSError, UnicodeError):
    raise SystemExit(1)
PYEOF
}

# ── Root-owned cache seal helpers (RV-A-01) ──────────────────────────────────
# Exit codes for verify_root_seal:
#   0 = valid root-owned seal exists and matches target SHA-256
#   2 = unsealed (seal directory, file, or artifact key absent)
#   1 = mismatch, tampering, unsafe permissions, or I/O error
verify_root_seal() {
    local kind=$1 target=$2
    "$PY_BIN" -IB - "$SEAL_DIR" "$SEAL_FILE" "$kind" "$target" <<'PYEOF'
import errno, hashlib, os, pathlib, re, stat, sys

seal_dir = pathlib.Path(sys.argv[1])
seal_file = pathlib.Path(sys.argv[2])
kind = sys.argv[3]
target = pathlib.Path(sys.argv[4])
uid = os.getuid()

if kind not in ("setup_bundle", "rescue_deb", "activator_script", "desktop_manifest", "generation_receipt", "owner_auth_token"):
    raise SystemExit(1)

try:
    dst = os.lstat(seal_dir)
except FileNotFoundError:
    raise SystemExit(2)
except OSError:
    raise SystemExit(1)
if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != 0 or (dst.st_mode & 0o022) != 0:
    raise SystemExit(1)

try:
    fd_s = os.open(seal_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
except FileNotFoundError:
    raise SystemExit(2)
except OSError:
    raise SystemExit(1)

try:
    st_s = os.fstat(fd_s)
    if (not stat.S_ISREG(st_s.st_mode) or st_s.st_uid != 0 or st_s.st_nlink != 1
            or (st_s.st_mode & 0o022) != 0 or not (0 < st_s.st_size <= 4096)):
        os.close(fd_s)
        raise SystemExit(1)
    with os.fdopen(fd_s, "rb") as f:
        raw = f.read(4097).decode("ascii", errors="strict")
except (OSError, UnicodeError):
    raise SystemExit(1)

expected = None
for line in raw.splitlines():
    line = line.strip()
    if not line:
        continue
    parts = line.split()
    if len(parts) != 2 or parts[0] not in ("setup_bundle", "rescue_deb", "activator_script", "desktop_manifest", "generation_receipt", "owner_auth_token") or not re.fullmatch(r"[0-9a-f]{64}", parts[1]):
        raise SystemExit(1)
    if parts[0] == kind:
        if expected is not None:
            raise SystemExit(1)
        expected = parts[1]

if expected is None:
    raise SystemExit(2)

try:
    fd_t = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    st_t = os.fstat(fd_t)
    if (not stat.S_ISREG(st_t.st_mode) or st_t.st_uid != uid or st_t.st_nlink != 1
            or (st_t.st_mode & 0o077) != 0 or st_t.st_size <= 0):
        os.close(fd_t)
        raise SystemExit(1)
    h = hashlib.sha256()
    with os.fdopen(fd_t, "rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    if h.hexdigest() != expected:
        raise SystemExit(1)
except OSError:
    raise SystemExit(1)
PYEOF
}

write_root_seal() {
    local kind=$1 target=$2 digest=${3:-}
    [[ $SUDO_AUTHED -eq 1 ]] || return 1
    if [[ -z $digest ]]; then
        digest=$("$PY_BIN" -IB - "$target" <<'PYEOF'
import hashlib, os, stat, sys

fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
st = os.fstat(fd)
if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1
        or (st.st_mode & 0o077) != 0 or st.st_size <= 0):
    os.close(fd)
    raise SystemExit(1)
h = hashlib.sha256()
with os.fdopen(fd, "rb") as f:
    while chunk := f.read(1024 * 1024):
        h.update(chunk)
print(h.hexdigest())
PYEOF
        ) || return 1
    fi
    [[ $digest =~ ^[0-9a-f]{64}$ ]] || return 1
    run_as_root "$PY_BIN" -IBS - "$SEAL_DIR" "$SEAL_FILE" "$kind" "$digest" <<'PYEOF'
import os, pathlib, re, stat, sys, tempfile

seal_dir = pathlib.Path(sys.argv[1])
seal_file = pathlib.Path(sys.argv[2])
kind = sys.argv[3]
digest = sys.argv[4]

if os.geteuid() != 0 or kind not in ("setup_bundle", "rescue_deb", "activator_script", "desktop_manifest", "generation_receipt", "owner_auth_token") or not re.fullmatch(r"[0-9a-f]{64}", digest):
    raise SystemExit(1)

parent_st = os.lstat(seal_dir.parent)
if not stat.S_ISDIR(parent_st.st_mode) or parent_st.st_uid != 0 or (parent_st.st_mode & 0o022) != 0:
    raise SystemExit(1)

try:
    os.mkdir(seal_dir, 0o755)
except FileExistsError:
    pass
dst = os.lstat(seal_dir)
if not stat.S_ISDIR(dst.st_mode) or dst.st_uid != 0:
    raise SystemExit(1)
os.chmod(seal_dir, 0o755)

entries = {}
try:
    fd_old = os.open(seal_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st_old = os.fstat(fd_old)
        if stat.S_ISREG(st_old.st_mode) and st_old.st_uid == 0 and st_old.st_nlink == 1 and st_old.st_size <= 4096:
            with os.fdopen(fd_old, "rb") as f:
                for line in f.read(4096).decode("ascii", errors="strict").splitlines():
                    parts = line.strip().split()
                    if len(parts) == 2 and parts[0] in ("setup_bundle", "rescue_deb", "activator_script", "desktop_manifest", "generation_receipt", "owner_auth_token") and re.fullmatch(r"[0-9a-f]{64}", parts[1]):
                        entries[parts[0]] = parts[1]
        else:
            os.close(fd_old)
    except (OSError, UnicodeError):
        pass
except FileNotFoundError:
    pass

entries[kind] = digest
payload = "".join(f"{k} {entries[k]}\n" for k in sorted(entries)).encode("ascii")
fd_tmp, tmp_path = tempfile.mkstemp(dir=str(seal_dir), prefix="." + seal_file.name + ".tmp.")
try:
    with os.fdopen(fd_tmp, "wb") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp_path, 0o644)
    os.chown(tmp_path, 0, 0)
    os.replace(tmp_path, seal_file)
    dir_fd = os.open(seal_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_CLOEXEC)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PYEOF
}

# Install root-owned immutable copy of setup_selfprotect.py under $SEAL_DIR (pinned by
# protected_disk in anchors.rs; never placed in user-writable $APP_DIR).
install_root_selfprotect_helper() {
    [[ $SUDO_AUTHED -eq 1 ]] || return 1
    local src="$HEARTH_DIR/src/setup/setup_selfprotect.py"
    [[ -f $src && ! -L $src ]] || return 1
    run_as_root "$PY_BIN" -IBS - "$SEAL_DIR" "$src" <<'PYEOF'
import os, pathlib, stat, sys, tempfile

seal_dir = pathlib.Path(sys.argv[1])
src = pathlib.Path(sys.argv[2])
if os.geteuid() != 0:
    raise SystemExit(1)
parent_st = os.lstat(seal_dir.parent)
if not stat.S_ISDIR(parent_st.st_mode) or parent_st.st_uid != 0 or (parent_st.st_mode & 0o022) != 0:
    raise SystemExit(1)
try:
    os.mkdir(seal_dir, 0o755)
except FileExistsError:
    pass
dst_st = os.lstat(seal_dir)
if not stat.S_ISDIR(dst_st.st_mode) or dst_st.st_uid != 0 or (dst_st.st_mode & 0o022) != 0:
    raise SystemExit(1)
fd_in = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
try:
    st_in = os.fstat(fd_in)
    if not stat.S_ISREG(st_in.st_mode) or st_in.st_size <= 0 or st_in.st_size > 2 * 1024 * 1024:
        raise SystemExit(1)
    data = os.read(fd_in, st_in.st_size + 1)
finally:
    os.close(fd_in)
if len(data) != st_in.st_size:
    raise SystemExit(1)
target = seal_dir / "setup_selfprotect.py"
fd_tmp, tmp_path = tempfile.mkstemp(dir=str(seal_dir), prefix=".setup_selfprotect.tmp.")
try:
    with os.fdopen(fd_tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp_path, 0o644)
    os.chown(tmp_path, 0, 0)
    os.replace(tmp_path, target)
    dfd = os.open(seal_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PYEOF
}

ensure_root_lease_key() {
    [[ $SUDO_AUTHED -eq 1 ]] || return 1
    run_as_root "$PY_BIN" -IBS - "$SEAL_DIR" <<'PYEOF'
import os, pathlib, secrets, stat, sys, tempfile

seal_dir = pathlib.Path(sys.argv[1])
if os.geteuid() != 0:
    raise SystemExit(1)
parent_st = os.lstat(seal_dir.parent)
if not stat.S_ISDIR(parent_st.st_mode) or parent_st.st_uid != 0 or (parent_st.st_mode & 0o022) != 0:
    raise SystemExit(1)
try:
    os.mkdir(seal_dir, 0o755)
except FileExistsError:
    pass
dst_st = os.lstat(seal_dir)
if not stat.S_ISDIR(dst_st.st_mode) or dst_st.st_uid != 0 or (dst_st.st_mode & 0o022) != 0:
    raise SystemExit(1)
key_path = seal_dir / "lease.key"
if os.path.lexists(key_path):
    kst = os.lstat(key_path)
    if stat.S_ISREG(kst.st_mode) and not stat.S_ISLNK(kst.st_mode) and kst.st_uid == 0 and (kst.st_mode & 0o077) == 0 and 16 <= kst.st_size <= 4096:
        raise SystemExit(0)
    raise SystemExit(1)
fd_tmp, tmp_path = tempfile.mkstemp(dir=str(seal_dir), prefix=".lease.key.tmp.")
try:
    with os.fdopen(fd_tmp, "wb") as f:
        f.write(secrets.token_bytes(32))
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp_path, 0o600)
    os.chown(tmp_path, 0, 0)
    os.replace(tmp_path, key_path)
    dfd = os.open(seal_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_CLOEXEC)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PYEOF
}

# P1/P3 Generation Integrity & Lifecycle Helpers (runtime manifest, generation receipt,
# and short-lived CLOCK_BOOTTIME maintenance leases).
seal_desktop_generation() {
    [[ -d $APP_DIR && ! -L $APP_DIR ]] || return 0
    mkdir -p -m 0700 -- "$CACHE_DIR" 2>/dev/null || return 1
    local tier manifest_out receipt_out m_sha r_sha
    tier=$(detect_armed_protection_tier)
    manifest_out="$CACHE_DIR/desktop-manifest.json"
    receipt_out="$CACHE_DIR/generation-receipt.json"
    m_sha=$("$PY_BIN" -IB - "$HEARTH_DIR" "$APP_DIR" "$manifest_out" <<'PYEOF'
import json, os, pathlib, stat, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
app = pathlib.Path(sys.argv[2]).resolve()
uid = os.getuid()
dir_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_DIRECTORY", 0) | os.O_CLOEXEC

def _purge_pycache_fd(pc_fd, depth=0):
    if depth > 8:
        raise OSError("Nested __pycache__ depth limit exceeded")
    for entry in sorted(os.listdir(pc_fd)):
        st = os.lstat(entry, dir_fd=pc_fd)
        if stat.S_ISLNK(st.st_mode):
            os.unlink(entry, dir_fd=pc_fd)
        elif stat.S_ISDIR(st.st_mode):
            if st.st_uid != uid:
                raise PermissionError("Foreign-owned subdir inside __pycache__")
            sub = os.open(entry, dir_flags, dir_fd=pc_fd)
            try:
                _purge_pycache_fd(sub, depth + 1)
            finally:
                os.close(sub)
            os.rmdir(entry, dir_fd=pc_fd)
        elif stat.S_ISREG(st.st_mode):
            if st.st_uid != uid:
                raise PermissionError("Foreign-owned file inside __pycache__")
            # Unlink even when st_nlink > 1: unlinkat strictly detaches our directory entry
            # without touching any external hardlink target, eliminating Tier 4 hardlink .pyc aliases (RC-47).
            os.unlink(entry, dir_fd=pc_fd)
        else:
            raise PermissionError("Unexpected special file inside __pycache__")

def _clean_all_pycache(dir_fd, depth=0):
    if depth > 16:
        return
    for entry in sorted(os.listdir(dir_fd)):
        st = os.lstat(entry, dir_fd=dir_fd)
        if entry == "__pycache__":
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
                raise SystemExit(1)
            pc_fd = os.open(entry, dir_flags, dir_fd=dir_fd)
            try:
                _purge_pycache_fd(pc_fd)
            finally:
                os.close(pc_fd)
            os.rmdir(entry, dir_fd=dir_fd)
        elif stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode) and st.st_uid == uid:
            sub = os.open(entry, dir_flags, dir_fd=dir_fd)
            try:
                _clean_all_pycache(sub, depth + 1)
            finally:
                os.close(sub)

# Recursively remove ALL user-owned __pycache__ trees under APP_DIR via dir_fd O_NOFOLLOW
# so the sealed runtime tree is strictly bytecode-free at every depth (RC-37, RC-47).
try:
    root_fd = os.open(app, dir_flags)
    try:
        _clean_all_pycache(root_fd)
    finally:
        os.close(root_fd)
except (OSError, PermissionError):
    raise SystemExit(1)

files = []
for dp, dns, fns in os.walk(app, topdown=True, followlinks=False):
    dns[:] = sorted(dns)
    if "__pycache__" in dns:
        raise SystemExit(1)
    for fn in sorted(fns):
        if fn.endswith((".pyc", ".pyo")):
            raise SystemExit(1)
        fp = pathlib.Path(dp) / fn
        if not fp.is_symlink() and fp.is_file():
            files.append(fp)
manifest = sp.build_protected_runtime_manifest(app, files)
sp.atomic_write_durable(pathlib.Path(sys.argv[3]), (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
print(manifest["manifest_sha256"])
PYEOF
    ) || return 1
    r_sha=$("$PY_BIN" -IB - "$HEARTH_DIR" "$APP_DIR" "$receipt_out" "$tier" "$XDG_STATE_SAFE" "$CACHE_DIR" <<'PYEOF'
import json, os, pathlib, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
app = pathlib.Path(sys.argv[2]).resolve()
files = []
for dp, dns, fns in os.walk(app, topdown=True, followlinks=False):
    dns[:] = sorted(dns)
    for fn in sorted(fns):
        fp = pathlib.Path(dp) / fn
        if not fp.is_symlink():
            files.append(fp)
rcpt = sp.build_generation_receipt(
    generation=1,
    uid=os.getuid(),
    protection_tier=int(sys.argv[4]),
    app_files=files,
    state_paths=[pathlib.Path(sys.argv[5]) / "hearthav-desktop"],
    purge_only_paths=[pathlib.Path(sys.argv[6])],
)
sp.atomic_write_durable(pathlib.Path(sys.argv[3]), (json.dumps(rcpt, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
print(rcpt["receipt_sha256"])
PYEOF
    ) || return 1
    if [[ $SUDO_AUTHED -eq 1 ]]; then
        ensure_root_lease_key || true
        write_root_seal "desktop_manifest" "$manifest_out" "$m_sha" || true
        write_root_seal "generation_receipt" "$receipt_out" "$r_sha" || true
    fi
}

verify_desktop_manifest() {
    local manifest_in="$CACHE_DIR/desktop-manifest.json"
    # Symlinked APP_DIR is NEVER trusted (RC-48): fail closed immediately.
    if [[ -L $APP_DIR ]]; then
        return 1
    fi
    if [[ ! -d $APP_DIR ]]; then
        if [[ -e $SEAL_FILE || -L $SEAL_FILE ]]; then
            "$PY_BIN" -IB - "$HEARTH_DIR" "$SEAL_FILE" <<'PYEOF'
import pathlib, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
entries = sp._read_seal_entries(pathlib.Path(sys.argv[2]), expect_root=True)
if entries is None or "desktop_manifest" in entries:
    raise SystemExit(1)
raise SystemExit(0)
PYEOF
            return $?
        fi
        return 0
    fi
    if [[ ! -e $SEAL_FILE && ! -L $SEAL_FILE && ! -e $manifest_in && ! -L $manifest_in ]]; then
        return 0
    fi
    "$PY_BIN" -IB - "$HEARTH_DIR" "$APP_DIR" "$manifest_in" "$SEAL_FILE" <<'PYEOF'
import json, os, pathlib, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
app = pathlib.Path(sys.argv[2])
mpath = pathlib.Path(sys.argv[3])
seal = pathlib.Path(sys.argv[4])
exp_sha = None
if os.path.lexists(seal):
    entries = sp._read_seal_entries(seal, expect_root=True)
    # Fail closed on unreadable, non-root, symlinked, or tampered root seal (RC-38).
    if entries is None:
        raise SystemExit(1)
    if "desktop_manifest" in entries:
        exp_sha = entries["desktop_manifest"]
    elif not os.path.lexists(mpath):
        raise SystemExit(0)
try:
    fd = os.open(mpath, sp._OPEN_RO)
    try:
        raw = sp._read_regular_fd_bounded(fd, expected_uid=os.getuid(), allow_group_read=True, max_bytes=4 * 1024 * 1024)
    finally:
        os.close(fd)
    if raw is None:
        raise SystemExit(1)
    manifest = json.loads(raw.decode("utf-8"))
except (OSError, ValueError):
    raise SystemExit(1)
ok = sp.verify_runtime_manifest(app, manifest, expected_manifest_sha256=exp_sha)
raise SystemExit(0 if ok else 1)
PYEOF
}

issue_installer_maintenance_lease() {
    local action=$1
    local out_lease=${2:-"$WORK_DIR/maintenance.lease"}
    [[ -n $WORK_DIR && -d $WORK_DIR && ! -L $WORK_DIR ]] || return 1
    if [[ ${SUDO_AUTHED:-0} -eq 1 ]] && ensure_root_lease_key 2>/dev/null; then
        # Pure-stdlib root signing emitting JSON on stdout: ZERO root writes in user-owned $WORK_DIR
        # and ZERO root sys.path imports from user-writable $HEARTH_DIR (RC-51).
        local lease_json
        lease_json=$(run_as_root "$PY_BIN" -IBS - "$action" "$(id -u)" "$SEAL_DIR/lease.key" <<'PYEOF'
import hashlib, hmac, json, os, pathlib, re, secrets, stat, sys, time
action = sys.argv[1]
target_uid = int(sys.argv[2])
key_path = pathlib.Path(sys.argv[3])
open_ro = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
if os.geteuid() != 0 or action not in ("update", "uninstall", "purge") or not (0 <= target_uid <= 65534):
    raise SystemExit(1)
bfd = os.open("/proc/sys/kernel/random/boot_id", open_ro)
try:
    boot_id = os.read(bfd, 64).decode("ascii", errors="strict").strip().lower()
finally:
    os.close(bfd)
if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", boot_id):
    raise SystemExit(1)
kfd = os.open(key_path, open_ro)
try:
    kst = os.fstat(kfd)
    if not stat.S_ISREG(kst.st_mode) or kst.st_uid != 0 or (kst.st_mode & 0o077) != 0 or not (16 <= kst.st_size <= 4096):
        raise SystemExit(1)
    key = os.read(kfd, kst.st_size + 1)
finally:
    os.close(kfd)
if len(key) != kst.st_size:
    raise SystemExit(1)
now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
body = {
    "uid": target_uid,
    "action": action,
    "boot_id": boot_id,
    "issued_boot_ns": now_ns,
    "expires_boot_ns": now_ns + 120 * 1_000_000_000,
    "nonce": secrets.token_hex(16),
}
canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii")
body["mac"] = hmac.new(key, canonical, hashlib.sha256).hexdigest()
print(json.dumps(body, sort_keys=True))
PYEOF
        ) || return 1
        printf '%s\n' "$lease_json" | "$PY_BIN" -IB - "$HEARTH_DIR" "$out_lease" <<'PYEOF'
import json, pathlib, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
raw = sys.stdin.read().strip()
try:
    if not isinstance(json.loads(raw), dict):
        raise SystemExit(1)
except ValueError:
    raise SystemExit(1)
sp.atomic_write_durable(pathlib.Path(sys.argv[2]), (raw + "\n").encode("utf-8"), mode=0o600)
PYEOF
        return $?
    fi
    "$PY_BIN" -IB - "$HEARTH_DIR" "$action" "$WORK_DIR/lease.key" "$out_lease" <<'PYEOF'
import json, os, pathlib, secrets, sys, time
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
action = sys.argv[2]
key_path = pathlib.Path(sys.argv[3])
lease_path = pathlib.Path(sys.argv[4])
key = secrets.token_bytes(32)
sp.atomic_write_durable(key_path, key, mode=0o600)
now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
lease = sp.issue_maintenance_lease(uid=os.getuid(), action=action, now_boot_ns=now_ns, ttl_s=120, secret_key=key)
sp.atomic_write_durable(lease_path, (json.dumps(lease, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
PYEOF
}

verify_installer_maintenance_lease() {
    local action=$1
    local lease_file=${2:-"$WORK_DIR/maintenance.lease"}
    [[ -n $WORK_DIR && -f "$lease_file" ]] || return 1
    if [[ ${SUDO_AUTHED:-0} -eq 1 && -e "$SEAL_DIR/lease.key" ]]; then
        # Pure-stdlib root verifier with flock + expiry-only pruning: ZERO root $HEARTH_DIR imports (RC-51).
        run_as_root "$PY_BIN" -IBS - "$action" "$(id -u)" "$SEAL_DIR/lease.key" "$lease_file" "/run/hearthav-lease-nonces" <<'PYEOF'
import fcntl, hashlib, hmac, json, os, pathlib, re, stat, sys, tempfile, time
action = sys.argv[1]
target_uid = int(sys.argv[2])
key_path = pathlib.Path(sys.argv[3])
lease_path = pathlib.Path(sys.argv[4])
store = pathlib.Path(sys.argv[5])
open_ro = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
max_ttl = 120 * 1_000_000_000
if os.geteuid() != 0:
    raise SystemExit(1)
try:
    bfd = os.open("/proc/sys/kernel/random/boot_id", open_ro)
    try:
        current_boot_id = os.read(bfd, 64).decode("ascii", errors="strict").strip().lower()
    finally:
        os.close(bfd)
    if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", current_boot_id):
        raise SystemExit(1)
    kfd = os.open(key_path, open_ro)
    try:
        kst = os.fstat(kfd)
        if not stat.S_ISREG(kst.st_mode) or kst.st_uid != 0 or (kst.st_mode & 0o077) != 0 or not (16 <= kst.st_size <= 4096):
            raise SystemExit(1)
        key = os.read(kfd, kst.st_size + 1)
    finally:
        os.close(kfd)
    lfd = os.open(lease_path, open_ro)
    try:
        lst = os.fstat(lfd)
        if not stat.S_ISREG(lst.st_mode) or lst.st_uid not in (0, target_uid) or (lst.st_mode & 0o077) != 0 or not (0 < lst.st_size <= 8192):
            raise SystemExit(1)
        raw = os.read(lfd, lst.st_size + 1)
    finally:
        os.close(lfd)
    lease = json.loads(raw.decode("utf-8"))
except (OSError, ValueError):
    raise SystemExit(1)
if not isinstance(lease, dict):
    raise SystemExit(1)
l_uid = lease.get("uid")
l_act = lease.get("action")
l_bid = lease.get("boot_id")
issued = lease.get("issued_boot_ns")
expires = lease.get("expires_boot_ns")
nonce = lease.get("nonce")
mac = lease.get("mac")
if (
    type(l_uid) is not int or l_uid != target_uid or l_act != action
    or not isinstance(l_bid, str) or not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", l_bid)
    or not hmac.compare_digest(l_bid.encode("ascii"), current_boot_id.encode("ascii"))
    or type(issued) is not int or type(expires) is not int
    or not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{32}", nonce)
    or not isinstance(mac, str) or not re.fullmatch(r"[0-9a-f]{64}", mac)
    or issued < 0 or expires <= issued or expires - issued > max_ttl
):
    raise SystemExit(1)
now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
if now_ns < issued or now_ns >= expires:
    raise SystemExit(1)
canonical = json.dumps(
    {"uid": l_uid, "action": l_act, "boot_id": l_bid, "issued_boot_ns": issued, "expires_boot_ns": expires, "nonce": nonce},
    sort_keys=True, separators=(",", ":"),
).encode("ascii")
expected = hmac.new(key, canonical, hashlib.sha256).hexdigest()
if not hmac.compare_digest(mac.encode("ascii"), expected.encode("ascii")):
    raise SystemExit(1)
lock_path = store.with_name(store.name + ".lock")
lock_fd = os.open(lock_path, os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR | os.O_CLOEXEC, 0o600)
try:
    lkst = os.fstat(lock_fd)
    if not stat.S_ISREG(lkst.st_mode) or lkst.st_uid != 0 or (lkst.st_mode & 0o077) != 0:
        raise SystemExit(1)
    fcntl.flock(lock_fd, fcntl.LOCK_EX)
    active = {}
    try:
        nfd = os.open(store, open_ro)
        try:
            nst = os.fstat(nfd)
            if not stat.S_ISREG(nst.st_mode) or nst.st_uid != 0 or (nst.st_mode & 0o077) != 0 or nst.st_size > 512 * 1024:
                raise SystemExit(1)
            for ln in os.read(nfd, nst.st_size + 1).decode("ascii", errors="strict").splitlines():
                tok = ln.strip()
                if not tok:
                    continue
                parts = tok.split()
                if len(parts) == 2 and parts[0].isascii() and parts[0].isdigit() and re.fullmatch(r"[0-9a-f]{32}", parts[1]):
                    exp_ns = int(parts[0])
                    if exp_ns > now_ns:
                        active[parts[1]] = max(active.get(parts[1], 0), exp_ns)
                elif len(parts) == 1 and re.fullmatch(r"[0-9a-f]{32}", parts[0]):
                    active[parts[0]] = max(active.get(parts[0], 0), now_ns + max_ttl)
        finally:
            os.close(nfd)
    except FileNotFoundError:
        pass
    except (OSError, UnicodeError):
        raise SystemExit(1)
    if nonce in active or len(active) >= 4096:
        raise SystemExit(1)
    active[nonce] = expires
    ordered = sorted(active.items(), key=lambda kv: (kv[1], kv[0]))
    payload = "".join(f"{exp} {nc}\n" for nc, exp in ordered).encode("ascii")
    fd_tmp, tmp_name = tempfile.mkstemp(dir=str(store.parent), prefix=".hearthav-nonces.")
    try:
        with os.fdopen(fd_tmp, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fchmod(fh.fileno(), 0o600)
            os.fsync(fh.fileno())
        os.replace(tmp_name, store)
    except OSError:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise SystemExit(1)
finally:
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
    except OSError:
        pass
    os.close(lock_fd)
raise SystemExit(0)
PYEOF
        return $?
    fi
    [[ -f "$WORK_DIR/lease.key" ]] || return 1
    "$PY_BIN" -IB - "$HEARTH_DIR" "$action" "$WORK_DIR/lease.key" "$lease_file" "$WORK_DIR/consumed-nonces.txt" <<'PYEOF'
import json, os, pathlib, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
action = sys.argv[2]
key_path = pathlib.Path(sys.argv[3])
lease_path = pathlib.Path(sys.argv[4])
nonce_path = pathlib.Path(sys.argv[5])
try:
    kfd = os.open(key_path, sp._OPEN_RO)
    try:
        key = sp._read_regular_fd_bounded(kfd, expected_uid=os.getuid(), allow_group_read=False, min_bytes=16, max_bytes=4096)
    finally:
        os.close(kfd)
    lfd = os.open(lease_path, sp._OPEN_RO)
    try:
        raw = sp._read_regular_fd_bounded(lfd, expected_uid=os.getuid(), allow_group_read=False, max_bytes=8192)
    finally:
        os.close(lfd)
    if key is None or raw is None:
        raise SystemExit(1)
    lease = json.loads(raw.decode("utf-8"))
except (OSError, ValueError):
    raise SystemExit(1)
ok = sp.consume_maintenance_lease_locked(
    lease,
    uid=os.getuid(),
    action=action,
    secret_key=key,
    nonce_store_path=nonce_path,
    expected_store_uid=os.getuid(),
)
raise SystemExit(0 if ok else 1)
PYEOF
}

gate_dir_eligible() {
    local allow_missing=0
    [[ ${1:-} == --allow-missing-downloads ]] && allow_missing=1
    "$PY_BIN" -IB - "$HEARTH_DIR" "$allow_missing" <<'PYEOF' 2>/dev/null
import sys

sys.path.insert(0, sys.argv[1] + "/src/setup")
sys.path.insert(0, sys.argv[1] + "/src/audit_policy")
sys.path.insert(0, sys.argv[1])
import gate_eligibility

ok = gate_eligibility.gate_dir_eligible(allow_missing_downloads=sys.argv[2] == "1")
raise SystemExit(0 if ok else 1)
PYEOF
}

_trusted_docker_bin() {
    "$PY_BIN" -IB -c '
import os, stat
for cand in ("/usr/bin/docker", "/usr/local/bin/docker", "/snap/bin/docker"):
    try:
        st = os.stat(cand)
    except OSError:
        continue
    if stat.S_ISREG(st.st_mode) and st.st_uid == 0 and (st.st_mode & 0o022) == 0 and os.access(cand, os.X_OK):
        print(cand)
        raise SystemExit(0)
raise SystemExit(1)
'
}

# ── Compute dynamic summary fields from current OPT_* toggles ────────────────
BEST_WALL="off"
WALL_SUMMARY=""
WALL_TONE="ok"
WILL_ACTIVATE_BPF_LSM=0
ENSURE_BPF_LSM_PERSISTED=0
GATE_DIR_OK=1
MISSING_PKGS=()
LOCAL_RESCUE_DEB=""
USE_CACHED_BUNDLE=0
BUNDLE_CACHE_SEAL_STATUS="none"
RESCUE_CACHE_SEAL_STATUS="none"

recompute_plan() {
    local plan_mode=${1:-install}
    # Enforce option dependencies
    if [[ $OPT_UNIFIED -eq 0 ]]; then
        OPT_BPF_LSM=0
        OPT_GATE=0
    fi
    if [[ $OPT_WATCH -eq 0 ]]; then
        OPT_ENHANCED=0
        OPT_QUARANTINE=0
        OPT_PAUSE=0
        OPT_IMMUNE=0
    fi
    # Barebones-only offline recovery is disallowed: offline companion and Debian Live Rescue are unified.
    if [[ $CAN_OFFLINE -eq 0 ]]; then
        OPT_RESCUE=0
    fi
    OPT_OFFLINE=$OPT_RESCUE

    BEST_WALL="off"
    WALL_SUMMARY="Off"
    WALL_TONE="dim"
    WILL_ACTIVATE_BPF_LSM=0
    ENSURE_BPF_LSM_PERSISTED=0
    if [[ $OPT_UNIFIED -eq 1 && $OPT_BPF_LSM -eq 1 && $WANT_WALL -eq 1 ]]; then
        if [[ $BPF_LSM_STATE == "inactive" ]]; then
            BEST_WALL="off"
            if [[ $ENABLE_BPF_LSM -eq 1 && $KERNEL_HAS_BPF_LSM -eq 1 && $BOOTLOADER != "none" ]]; then
                WILL_ACTIVATE_BPF_LSM=1
                WALL_SUMMARY="BPF LSM ($BOOTLOADER) -> autonomous on reboot"
                WALL_TONE="warn"
            else
                WALL_SUMMARY="Off (BPF LSM inactive on this boot)"
                WALL_TONE="warn"
            fi
        elif [[ $BPF_LSM_STATE != "active" ]]; then
            BEST_WALL="off"
            WALL_SUMMARY="Off (BPF LSM state unavailable)"
            WALL_TONE="warn"
        elif [[ $SELINUX_ENFORCING -eq 1 ]]; then
            BEST_WALL="shadow"
            WALL_SUMMARY="Observe mode (shadow · SELinux enforcing)"
            WALL_TONE="ok"
            if [[ $ENABLE_BPF_LSM -eq 1 && $KERNEL_HAS_BPF_LSM -eq 1 && $BOOTLOADER != "none" && -n $TARGET_LSM ]]; then
                ENSURE_BPF_LSM_PERSISTED=1
            fi
        else
            BEST_WALL="autonomous"
            WALL_SUMMARY="Autonomous (BPF LSM active)"
            WALL_TONE="ok"
            if [[ $ENABLE_BPF_LSM -eq 1 && $KERNEL_HAS_BPF_LSM -eq 1 && $BOOTLOADER != "none" && -n $TARGET_LSM ]]; then
                ENSURE_BPF_LSM_PERSISTED=1
            fi
        fi
    elif [[ $OPT_UNIFIED -eq 0 ]]; then
        WALL_SUMMARY="Off (Unified Core unselected)"
    fi

    GATE_DIR_OK=1
    if [[ $OPT_UNIFIED -eq 1 && $OPT_GATE -eq 1 ]]; then
        if ! gate_dir_eligible --allow-missing-downloads; then
            GATE_DIR_OK=0
        fi
    fi

    # Skip package and multi-hundred-MiB cache hashing probes during uninstall/purge.
    if [[ $plan_mode == "uninstall" || $plan_mode == "purge" ]]; then
        LOCAL_RESCUE_DEB=""
        MISSING_PKGS=()
        USE_CACHED_BUNDLE=0
        return 0
    fi

    LOCAL_RESCUE_DEB=""
    RESCUE_CACHE_SEAL_STATUS="none"
    if [[ $OPT_RESCUE -eq 1 ]]; then
        if [[ -n $EXPLICIT_RESCUE_DEB ]]; then
            if [[ ! -f $EXPLICIT_RESCUE_DEB || -L $EXPLICIT_RESCUE_DEB || ! -s $EXPLICIT_RESCUE_DEB ]] ||
               ! verify_companion_deb "$EXPLICIT_RESCUE_DEB" "hearthav-rescue" ||
               [[ ! $(/usr/bin/dpkg-deb -f "$EXPLICIT_RESCUE_DEB" HearthAV-ISO-SHA256 2>/dev/null) =~ ^[0-9a-f]{64}$ ]]; then
                fail "Explicit --rescue-deb failed strict script-free Rescue .deb verification: $EXPLICIT_RESCUE_DEB"
            fi
            LOCAL_RESCUE_DEB=$EXPLICIT_RESCUE_DEB
        elif [[ $FORCE_REBUILD -eq 0 ]]; then
            local candidate="$CACHE_DIR/HearthAV-Rescue-amd64.deb"
            # Reuse ONLY a root-sealed, fresh cached Rescue package. Never auto-discover unsealed dist-all-in-one/.deb files.
            if [[ -f $candidate && ! -L $candidate && -s $candidate ]] && verify_cached_artifact "$candidate"; then
                local rseal_rc=0
                verify_root_seal "rescue_deb" "$candidate" || rseal_rc=$?
                if [[ $rseal_rc -eq 2 ]]; then
                    RESCUE_CACHE_SEAL_STATUS="unsealed"
                elif [[ $rseal_rc -ne 0 ]]; then
                    RESCUE_CACHE_SEAL_STATUS="mismatch"
                else
                    RESCUE_CACHE_SEAL_STATUS="sealed"
                    if cached_rescue_is_fresh &&
                       verify_companion_deb "$candidate" "hearthav-rescue" &&
                       [[ $(/usr/bin/dpkg-deb -f "$candidate" HearthAV-ISO-SHA256 2>/dev/null) =~ ^[0-9a-f]{64}$ ]]; then
                        LOCAL_RESCUE_DEB=$candidate
                    fi
                fi
            fi
        fi
    fi

    USE_CACHED_BUNDLE=0
    if [[ -z $EXPLICIT_RESCUE_DEB ]] && cached_bundle_is_valid; then
        USE_CACHED_BUNDLE=1
    fi

    if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
        APT_PKGS=(
            clamav-freshclam
            python3 python3-gi gir1.2-gtk-3.0 gir1.2-gtklayershell-0.1
            librsvg2-common libnotify-bin nftables
            curl ca-certificates
        )

        DNF_PKGS=(
            clamav-freshclam
            python3-gobject gtk3 librsvg2 libnotify nftables
            curl ca-certificates
        )
        if [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "9" ]]; then
            DNF_PKGS+=(python3.12)
        else
            DNF_PKGS+=(python3)
        fi
        if ! [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "10" ]]; then
            DNF_PKGS+=(gtk-layer-shell)
        fi
        [[ $OPT_UNIFIED -eq 1 ]] && DNF_PKGS+=(elfutils-libelf)

        PACMAN_PKGS=(
            clamav openssl
            python python-gobject gtk3 gtk-layer-shell
            librsvg libnotify nftables
            curl ca-certificates
        )
        [[ $OPT_UNIFIED -eq 1 ]] && PACMAN_PKGS+=(libelf)

        ZYPPER_PKGS=(
            clamav
            python3 python3-gobject gtk3 libgtk-layer-shell0
            librsvg-2-2 libnotify-tools nftables
            curl ca-certificates
        )
    else
        APT_PKGS=(
            gcc g++ libc6-dev linux-libc-dev
            libclamav-dev libssl-dev clamav-freshclam
            python3 python3-dev python3-gi gir1.2-gtk-3.0 gir1.2-gtklayershell-0.1
            librsvg2-common libnotify-bin nftables
            curl ca-certificates dpkg-dev make pkg-config
        )
        [[ $OPT_UNIFIED -eq 1 ]] && APT_PKGS+=(clang cmake libelf-dev zlib1g-dev libnftables-dev)
        if [[ $OPT_RESCUE -eq 1 && -z $LOCAL_RESCUE_DEB ]] && ! _trusted_docker_bin >/dev/null 2>&1; then
            APT_PKGS+=(docker.io)
        fi

        DNF_PKGS=(
            gcc gcc-c++ glibc-devel kernel-headers
            clamav-devel openssl-devel clamav-freshclam
            python3-gobject gtk3 librsvg2 libnotify nftables
            curl ca-certificates make pkgconf-pkg-config
        )
        if [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "9" ]]; then
            DNF_PKGS+=(python3.12 python3.12-devel)
        else
            DNF_PKGS+=(python3 python3-devel)
        fi
        if ! [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "10" ]]; then
            DNF_PKGS+=(gtk-layer-shell)
        fi
        [[ $OPT_UNIFIED -eq 1 ]] && DNF_PKGS+=(clang cmake elfutils-libelf elfutils-libelf-devel zlib-devel nftables-devel)

        PACMAN_PKGS=(
            gcc binutils glibc linux-api-headers
            clamav openssl
            python python-gobject gtk3 gtk-layer-shell
            librsvg libnotify nftables
            curl ca-certificates make pkgconf
        )
        [[ $OPT_UNIFIED -eq 1 ]] && PACMAN_PKGS+=(clang cmake libelf zlib)

        ZYPPER_PKGS=(
            gcc gcc-c++ glibc-devel linux-glibc-devel
            clamav-devel libopenssl-devel clamav
            python3 python3-devel python3-gobject gtk3 libgtk-layer-shell0
            librsvg-2-2 libnotify-tools nftables
            curl ca-certificates make pkg-config
        )
        [[ $OPT_UNIFIED -eq 1 ]] && ZYPPER_PKGS+=(clang cmake libelf-devel zlib-devel nftables-devel)
    fi

    MISSING_PKGS=()
    local pkg
    if [[ $PKG_FAMILY == "apt" ]]; then
        for pkg in "${APT_PKGS[@]}"; do
            if ! /usr/bin/dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -qx "install ok installed"; then
                MISSING_PKGS+=("$pkg")
            fi
        done
    elif [[ $PKG_FAMILY == "dnf" ]]; then
        for pkg in "${DNF_PKGS[@]}"; do
            if [[ $pkg == "curl" ]]; then
                if command -v curl >/dev/null 2>&1 || rpm -q --whatprovides curl >/dev/null 2>&1; then
                    continue
                fi
            fi
            if ! rpm -q "$pkg" >/dev/null 2>&1 && ! rpm -q --whatprovides "$pkg" >/dev/null 2>&1; then
                MISSING_PKGS+=("$pkg")
            fi
        done
    elif [[ $PKG_FAMILY == "pacman" ]]; then
        for pkg in "${PACMAN_PKGS[@]}"; do
            if ! /usr/bin/pacman -Q "$pkg" >/dev/null 2>&1; then
                MISSING_PKGS+=("$pkg")
            fi
        done
    elif [[ $PKG_FAMILY == "zypper" ]]; then
        for pkg in "${ZYPPER_PKGS[@]}"; do
            if ! rpm -q "$pkg" >/dev/null 2>&1 && ! rpm -q --whatprovides "$pkg" >/dev/null 2>&1; then
                MISSING_PKGS+=("$pkg")
            fi
        done
    fi
}

# P0 Trust Boundary: NEVER prepend user-writable $HOME/.cargo/bin to PATH.
# Only accept root-owned system /usr/bin/cargo & /usr/bin/rustc; otherwise use isolated build bootstrap.
cargo_is_modern() {
    local cargo_bin rustc_bin ver major minor
    cargo_bin=$(command -v cargo 2>/dev/null || true)
    rustc_bin=$(command -v rustc 2>/dev/null || true)
    [[ -n $cargo_bin && -n $rustc_bin && -x $cargo_bin && -x $rustc_bin ]] || return 1
    ver=$("$rustc_bin" --version 2>/dev/null | awk '{print $2}')
    major=${ver%%.*}
    minor=${ver#*.}; minor=${minor%%.*}
    [[ $major =~ ^[0-9]+$ && $minor =~ ^[0-9]+$ ]] || return 1
    (( major > 1 || (major == 1 && minor >= 85) ))
}

CACHED_CORE_TREE_HASH=""
CACHED_RESCUE_TREE_HASH=""

core_tree_hash() {
    if [[ -n ${CACHED_CORE_TREE_HASH:-} ]]; then
        printf '%s\n' "$CACHED_CORE_TREE_HASH"
        return 0
    fi
    # Pruned os.walk hashing ONLY Core & setup sources + host ABI fingerprint (excludes
    # Cargo target/ & ClamAV DBs so daily FreshClam updates never recompile Rust Core).
    CACHED_CORE_TREE_HASH=$("$PY_BIN" -IB -c '
import hashlib, os, pathlib, sys
root = pathlib.Path(sys.argv[1])
arch, os_id, os_ver = sys.argv[2], sys.argv[3], sys.argv[4]
h = hashlib.sha256()
h.update(f"env:{arch}:{os_id}:{os_ver}:{sys.version_info[0]}.{sys.version_info[1]}\0".encode())
PRUNE = {"target", "__pycache__", ".git", "node_modules"}
for script_name in ("packaging/build-offline.py", "packaging/build-setup.py", "packaging/build-core.py", "src/setup/gate_eligibility.py", "src/setup/setup_apt.py", "src/setup/setup_rollback.py", "src/setup/setup_platform.py", "src/setup/setup_selfprotect.py", "src/offline_rescue/rescue_iso.py", "src/offline_rescue/crossview_snap.py", "src/offline_rescue/tpm2_lsk.py", "src/offline_rescue/rescue_power_therm.py", "src/offline_rescue/rescue_provenance.py", "src/offline_rescue/rescue_pipeline.py", "src/scanning/hearthprobe_deep_rules.py", "src/scanning/hearthprobe_deep_stream.py", "src/scanning/hearthprobe_deep.py", "src/monitoring/hearth_mesh_rules.py", "src/monitoring/hearth_mesh_bridge.py", "src/monitoring/hearth_mesh.py", "src/desktop_ui/installer_tui_term.py", "src/desktop_ui/installer_tui_luna.py", "src/desktop_ui/installer_tui_compositor.py", "src/desktop_ui/installer_tui_wm.py", "src/desktop_ui/installer_tui_session.py", "src/desktop_ui/installer_tui.py"):
    p = root / script_name
    if p.is_file() and not p.is_symlink():
        h.update(script_name.encode() + b"\0" + p.read_bytes() + b"\0")
for sub in ("core", "confinement/lsm", "confinement/sandbox", "confinement/sensor", "boot_rescue/offline_boot"):
    base = root / sub
    if not base.is_dir():
        continue
    for dirpath, dirnames, filenames in os.walk(base, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in PRUNE)
        for fname in sorted(filenames):
            p = pathlib.Path(dirpath) / fname
            if p.is_symlink() or not p.is_file():
                continue
            rel = str(p.relative_to(root)).encode()
            h.update(rel + b"\0" + p.read_bytes() + b"\0")
print(h.hexdigest())
' "$HEARTH_DIR" "$ARCH" "$OS_ID" "$OS_VERSION_ID")
    printf '%s\n' "$CACHED_CORE_TREE_HASH"
}

rescue_tree_hash() {
    if [[ -n ${CACHED_RESCUE_TREE_HASH:-} ]]; then
        printf '%s\n' "$CACHED_RESCUE_TREE_HASH"
        return 0
    fi
    # Pruned hash covering ALL Rescue runtime/scanner sources, assets, cert & ClamAV DB metadata
    # (invalidates cached Rescue .deb whenever Rescue/scanner code or FreshClam DBs update).
    CACHED_RESCUE_TREE_HASH=$("$PY_BIN" -IB -c '
import hashlib, os, pathlib, stat, sys
root = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root))
if (root / "packaging").is_dir():
    sys.path.insert(0, str(root / "packaging"))
if (root / "src").is_dir():
    for sub in sorted((root / "src").iterdir()):
        if sub.is_dir():
            sys.path.insert(0, str(sub))
import portable, recovery
h = hashlib.sha256()
PRUNE = {"target", "__pycache__", ".git", "node_modules"}
names = {
    "build-rescue.py", "rescue_iso.py", "build-offline.py", "offline_report.py",
    "crossview_snap.py", "tpm2_lsk.py", "desktop_choices.py",
    "alloy.py", "voices.py", "native/scanner/engine.c", "build.sh",
    "system/hearthav.svg", "system/alloy.svg", "system/voices.zip",
    *recovery.RUNTIME, *portable.sources(),
}
for name in sorted(names):
    p = portable.source_path(name) if hasattr(portable, "source_path") else (root / name)
    if p.is_file() and not p.is_symlink():
        h.update(name.encode() + b"\0" + p.read_bytes() + b"\0")
for sub in ("boot_rescue/rescue", "boot_rescue/offline_boot"):
    base = root / sub
    if not base.is_dir():
        continue
    for dirpath, dirnames, filenames in os.walk(base, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in PRUNE)
        for fname in sorted(filenames):
            p = pathlib.Path(dirpath) / fname
            if p.is_symlink() or not p.is_file():
                continue
            rel = str(p.relative_to(root)).encode()
            h.update(rel + b"\0" + p.read_bytes() + b"\0")
clam_dir = pathlib.Path("/var/lib/clamav")
for stem in ("main", "daily", "bytecode"):
    for ext in (".cld", ".cvd"):
        db = clam_dir / (stem + ext)
        try:
            st = db.lstat()
            if stat.S_ISREG(st.st_mode) and st.st_size > 0:
                h.update(f"clamdb:{db.name}:{st.st_size}:{st.st_mtime_ns}\0".encode())
        except OSError:
            pass
cert = pathlib.Path("/etc/clamav/certs/clamav.crt")
try:
    cst = cert.lstat()
    if stat.S_ISREG(cst.st_mode) and cst.st_size > 0:
        h.update(f"clamcert:{cst.st_size}:{cst.st_mtime_ns}\0".encode())
except OSError:
    pass
print(h.hexdigest())
' "$HEARTH_DIR")
    printf '%s\n' "$CACHED_RESCUE_TREE_HASH"
}

cached_rescue_is_fresh() {
    local rstamp="$CACHE_DIR/rescue-tree.sha256"
    [[ -f $rstamp && ! -L $rstamp && -O $rstamp ]] || return 1
    local cur prev
    cur=$(rescue_tree_hash)
    prev=$(cat "$rstamp" 2>/dev/null || true)
    [[ -n $cur && $cur == "$prev" ]]
}

cached_bundle_is_valid() {
    BUNDLE_CACHE_SEAL_STATUS="none"
    [[ $FORCE_REBUILD -eq 0 ]] || return 1
    local bundle="$CACHE_DIR/HearthAV-Setup.run"
    local cstamp="$CACHE_DIR/core-tree.sha256"
    ensure_private_cache_dir || return 1
    verify_cached_artifact "$bundle" || return 1
    local seal_rc=0
    verify_root_seal "setup_bundle" "$bundle" || seal_rc=$?
    if [[ $seal_rc -eq 2 ]]; then
        BUNDLE_CACHE_SEAL_STATUS="unsealed"
        return 1
    elif [[ $seal_rc -ne 0 ]]; then
        BUNDLE_CACHE_SEAL_STATUS="mismatch"
        return 1
    fi
    BUNDLE_CACHE_SEAL_STATUS="sealed"
    [[ -f $cstamp && ! -L $cstamp && -O $cstamp ]] || return 1
    local current_hash cached_hash
    current_hash=$(core_tree_hash)
    cached_hash=$(cat "$cstamp" 2>/dev/null || true)
    [[ -n $current_hash && $current_hash == "$cached_hash" ]] || return 1
    if [[ $OPT_RESCUE -eq 1 ]]; then
        cached_rescue_is_fresh || return 1
    fi
    "$PY_BIN" -IB "$HEARTH_DIR/packaging/build-setup.py" --check-source "$bundle" >/dev/null 2>&1 || return 1
    "$PY_BIN" -IB -c '
import sys, zipfile
bundle, want_core, want_off, want_rescue = sys.argv[1], sys.argv[2] == "1", sys.argv[3] == "1", sys.argv[4] == "1"
with zipfile.ZipFile(bundle) as zf:
    names = set(zf.namelist())
if want_core != ("core.bin" in names):
    raise SystemExit(1)
if want_off and "offline.deb" not in names:
    raise SystemExit(1)
if want_rescue and "rescue.deb" not in names:
    raise SystemExit(1)
' "$bundle" "$OPT_UNIFIED" "$OPT_OFFLINE" "$OPT_RESCUE" 2>/dev/null
}

write_tui_state() {
    local mode=${1:-install}
    recompute_plan "$mode"

    local rust_status="not required"
    if [[ $OPT_UNIFIED -eq 1 ]]; then
        if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
            rust_status="cached build (skipping recompile)"
        elif cargo_is_modern; then
            rust_status="$(rustc --version 2>/dev/null | awk '{print "rustc "$2}') (ready)"
        else
            rust_status="temporary stable toolchain via rustup"
        fi
    fi

    local offline_spec="Off" offline_tone="dim"
    if [[ $CAN_OFFLINE -eq 0 ]]; then
        offline_spec="Unavailable (${OFFLINE_REASON:-requires UEFI systemd-boot})"
    elif [[ $OPT_RESCUE -eq 1 ]]; then
        offline_spec="Debian Live Offline Recovery (HearthAV Rescue)"
        offline_tone="ok"
    else
        offline_spec="Skipped (--no-rescue; barebones disabled)"
        offline_tone="warn"
    fi

    local kernel_spec="$KREL" kernel_tone="text"
    if [[ $BPF_LSM_STATE == "active" ]]; then
        kernel_spec="$KREL · BPF LSM active"
        kernel_tone="ok"
    elif [[ $WILL_ACTIVATE_BPF_LSM -eq 1 ]]; then
        kernel_spec="$KREL · BPF LSM -> $BOOTLOADER"
        kernel_tone="warn"
    elif [[ $BPF_LSM_STATE == "inactive" ]]; then
        kernel_spec="$KREL · BPF LSM inactive"
        kernel_tone="warn"
    fi

    local core_spec="Off (File scanner only)" core_tone="text"
    if [[ $OPT_UNIFIED -eq 1 ]]; then
        core_spec="Unified eBPF/Rust (hearthd + hearth-ctl)"
        core_tone="ok"
    elif [[ $CAN_UNIFIED -eq 0 ]]; then
        core_spec="Unavailable ($UNIFIED_REASON)"
        core_tone="warn"
    fi

    local gate_spec="Off" gate_tone="dim"
    if [[ $OPT_UNIFIED -eq 1 && $OPT_GATE -eq 1 ]]; then
        if [[ $GATE_DIR_OK -eq 1 ]]; then
            gate_spec="Enforce on ~/Downloads"
            gate_tone="ok"
        else
            gate_spec="Off (check ~ / ~/Downloads links or shared write permissions)"
            gate_tone="warn"
        fi
    fi

    local pkg_spec="All dependencies installed"
    [[ ${#MISSING_PKGS[@]} -gt 0 ]] && pkg_spec="${#MISSING_PKGS[@]} package(s) to install ($PKG_FAMILY)"

    local build_spec="Fresh build from cloned repo" build_tone="text"
    if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
        build_spec="Verified root-sealed cached build (fast)"
        build_tone="ok"
    elif [[ $BUNDLE_CACHE_SEAL_STATUS == "unsealed" ]]; then
        build_spec="Fresh build from source (unsealed cache ignored)"
        build_tone="warn"
    elif [[ $BUNDLE_CACHE_SEAL_STATUS == "mismatch" ]]; then
        build_spec="Fresh build from source (cache seal mismatch — rejected)"
        build_tone="warn"
    fi

    local wall_opt_lbl="HearthWall + BPF LSM ($BOOTLOADER)"
    [[ $BPF_LSM_STATE == "active" ]] && wall_opt_lbl="HearthWall network limits (autonomous)"

    local can_bpf_opt=0
    [[ $CAN_UNIFIED -eq 1 && ($BPF_LSM_STATE == "active" || ($BPF_LSM_STATE == "inactive" && $KERNEL_HAS_BPF_LSM -eq 1 && $BOOTLOADER != "none")) ]] && can_bpf_opt=1

    "$PY_BIN" -IB - "$TUI_STATE" "$mode" \
        "$HOST_NAME" "$LOG_FILE" "$VERSION" "$OS_PRETTY ($ARCH)" \
        "$kernel_spec" "$kernel_tone" "$core_spec" "$core_tone" \
        "$WALL_SUMMARY" "$WALL_TONE" "$gate_spec" "$gate_tone" \
        "$offline_spec" "$offline_tone" "$pkg_spec" "$build_spec" "$build_tone" \
        "$rust_status" "$IS_INSTALLED" "$wall_opt_lbl" \
        "$CAN_UNIFIED" "$OPT_UNIFIED" "$can_bpf_opt" "$OPT_BPF_LSM" \
        "$OPT_GATE" "$OPT_WATCH" "$OPT_ENHANCED" "$OPT_INSPECTOR" \
        "$OPT_QUARANTINE" "$OPT_PAUSE" "$OPT_IMMUNE" "$CAN_OFFLINE" \
        "$OPT_OFFLINE" "$OPT_RESCUE" "$CAN_DESKTOP_ICON" "$OPT_DESKTOP" \
        "$PKG_FAMILY" "$ARCH" <<'PYEOF'
import json, pathlib, sys, time

(out_path, mode, host, log_file, version, os_str,
 kernel_spec, kernel_tone, core_spec, core_tone,
 wall_spec, wall_tone, gate_spec, gate_tone,
 offline_spec, offline_tone, pkg_spec, build_spec, build_tone,
 rust_status, is_installed, wall_opt_lbl,
 can_uni, opt_uni, can_bpf, opt_bpf,
 opt_gate, opt_watch, opt_enh, opt_insp,
 opt_quar, opt_pause, opt_imm, can_off,
 opt_off, opt_resc, can_desk, opt_desk,
 pkg_fam, arch) = sys.argv[1:]

b = lambda v: v == "1"
installed = b(is_installed)

mon_parts = []
if b(opt_watch):
    mon_parts.append("Enhanced" if b(opt_enh) else "Standard")
if b(opt_insp):
    mon_parts.append("Bash Inspector")
if b(opt_quar):
    mon_parts.append("Quarantine")
if b(opt_pause):
    mon_parts.append("Pause")
mon_spec = " · ".join(mon_parts) if mon_parts else "Manual scans only"
mon_tone = "ok" if mon_parts else "dim"

imm_spec = "HearthImmune baseline & recovery" if b(opt_imm) else "Off"
imm_tone = "ok" if b(opt_imm) else "dim"

specs = [
    {"label": "Release",  "value": f"HearthAV {version} (Ar Lorg Dóchais)", "tone": "bright"},
    {"label": "Status",   "value": "Installed (update / uninstall ready)" if installed else "Not installed yet", "tone": "ok" if installed else "text"},
    {"label": "OS",       "value": os_str, "tone": "text"},
    {"label": "Kernel",   "value": kernel_spec, "tone": kernel_tone},
    {"label": "Core",     "value": core_spec, "tone": core_tone},
    {"label": "Wall",     "value": wall_spec, "tone": wall_tone},
    {"label": "Gate",     "value": gate_spec, "tone": gate_tone},
    {"label": "Monitor",  "value": mon_spec, "tone": mon_tone},
    {"label": "Immune",   "value": imm_spec, "tone": imm_tone},
    {"label": "Offline",  "value": offline_spec, "tone": offline_tone},
    {"label": "Build",    "value": build_spec, "tone": build_tone},
]

if mode == "uninstall":
    steps = [
        {"title": "Stop HearthAV user monitor & apps",      "detail": "hearthav-desktop.service & UI", "status": "pending"},
        {"title": "Remove Unified Core & firewall rules",   "detail": "hearthd, hearth-gate, avfw table", "status": "pending"},
        {"title": "Remove Offline Boot Scanner & Rescue",   "detail": "hearthav-offline & hearthav-rescue", "status": "pending"},
        {"title": "Clean desktop app, shortcuts & decoys",  "detail": "keeps history & quarantine safe", "status": "pending"},
    ]
    headline = "Uninstalling HearthAV (preserving history & quarantine)…"
elif mode == "purge":
    steps = [
        {"title": "Stop HearthAV user monitor & apps",      "detail": "hearthav-desktop.service & UI", "status": "pending"},
        {"title": "Remove Unified Core & firewall rules",   "detail": "hearthd, hearth-gate, avfw table", "status": "pending"},
        {"title": "Remove Offline Boot Scanner & Rescue",   "detail": "hearthav-offline & hearthav-rescue", "status": "pending"},
        {"title": "Clean desktop app, shortcuts & decoys",  "detail": "app, autostart & GNOME extension", "status": "pending"},
        {"title": "Purge ALL records, state & boot option", "detail": "history, quarantine, cache, /etc/hearthd", "status": "pending"},
    ]
    headline = "Full Uninstall — purging HearthAV and all saved records…"
elif mode == "install-rescue":
    steps = [
        {"title": "Docker & ClamAV threat databases",      "detail": "docker.io & FreshClam (3/3)", "status": "pending"},
        {"title": "Ensure Offline Boot Scanner companion", "detail": "hearthav-offline prerequisite", "status": "pending"},
        {"title": "Build Debian Live Rescue image",        "detail": "isolated Docker build (~5 min)", "status": "pending"},
        {"title": "Install Rescue and create USB ISO",     "detail": "~/HearthAV-Rescue/", "status": "pending"},
    ]
    headline = "Building and installing HearthAV Debian Live Rescue…"
else:
    steps = [
        {"title": "System packages & kernel security", "detail": pkg_spec, "status": "pending"},
        {"title": "Rust compiler toolchain",           "detail": rust_status, "status": "pending"},
        {"title": "Unified eBPF/Rust Defense Core",    "detail": core_spec, "status": "pending"},
        {"title": "Debian Live Offline Recovery",      "detail": offline_spec, "status": "pending"},
        {"title": "Install HearthAV & Protections",    "detail": "Desktop + Services + Preferences", "status": "pending"},
        {"title": "Verify & finalize protection",      "detail": "Self-test, Rescue image & services", "status": "pending"},
    ]
    headline = "Recommended Protection Plan Ready — press Enter to install"

options = [
    {"id": "unified", "label": "Unified protection · Recommended", "enabled": b(opt_uni), "available": b(can_uni),
     "help": "Turn off to scan files without the core."},
    {"id": "bpf_lsm", "label": wall_opt_lbl, "enabled": b(opt_bpf), "available": b(can_bpf)},
    {"id": "gate", "label": "HearthGate blocking in ~/Downloads", "enabled": b(opt_gate), "available": b(can_uni),
     "help": "Checks direct launches from this folder. Subfolders are excluded."},
    {"id": "watch", "label": "Check files in the background at sign-in", "enabled": b(opt_watch), "available": pkg_fam != "steam"},
    {"id": "enhanced", "label": "Enhanced monitoring", "enabled": b(opt_enh), "available": pkg_fam != "steam",
     "help": "Checks more frequently at higher sensitivity and uses more power."},
    {"id": "inspector", "label": "Bash clipboard inspector", "enabled": b(opt_insp), "available": arch == "x86_64" and pkg_fam != "steam",
     "help": "Reviews copied commands locally and clears them during review."},
    {"id": "quarantine", "label": "Quarantine confirmed downloads", "enabled": b(opt_quar), "available": pkg_fam != "steam",
     "help": "Automatic actions require two matching scans. False positives are possible."},
    {"id": "pause", "label": "Pause matching apps for five seconds", "enabled": b(opt_pause), "available": pkg_fam != "steam"},
    {"id": "immune", "label": "HearthImmune behavioral containment & recovery", "enabled": b(opt_imm), "available": pkg_fam != "steam",
     "help": "Live behavioral containment (M1/M2), pre-write shadow recovery, and 'hearthav immune' thaw/verify/undo."},
    {"id": "rescue", "label": "HearthAV Rescue (Debian Live)", "enabled": b(opt_resc), "available": b(can_off),
     "mandatory": b(can_off) and b(opt_resc), "help": "Saves a verified bootable ISO in ~/HearthAV-Rescue/."},
    {"id": "desktop", "label": "Add a shortcut in ~/Desktop", "enabled": b(opt_desk), "available": b(can_desk)},
]

state = {
    "mode": mode,
    "version": version,
    "user": "hearthav",
    "host": host,
    "log_path": log_file,
    "started_at": time.time(),
    "percent": 0,
    "headline": headline,
    "installed": installed,
    "specs": specs,
    "steps": steps,
    "options": options,
    "activity": [],
    "callout": None,
}
pathlib.Path(out_path).write_text(json.dumps(state, indent=2), encoding="utf-8")
PYEOF
}

# ── Helper: safely activate or revert BPF LSM in kernelstub / GRUB / systemd-boot ──
BPF_LSM_CONFIGURED_NOW=0
BPF_LSM_UNDO_CMD=""

_change_bpf_lsm_boot() {
    # Keep the edit, regeneration and any recovery in one authorization.
    [[ $BOOTLOADER != none ]] || return 0
    local grub_cfg=""
    if [[ $BOOTLOADER == "grub" ]]; then
        if run_as_root test -f /boot/grub2/grub.cfg; then
            grub_cfg=/boot/grub2/grub.cfg
        elif run_as_root test -f /boot/grub/grub.cfg; then
            grub_cfg=/boot/grub/grub.cfg
        fi
    fi
    run_as_root "$PY_BIN" -IBS - "$HEARTH_DIR" "$BOOTLOADER" "$TARGET_LSM" "$KREL" "$grub_cfg" "$1" 2>>"$LOG_FILE" <<'PYEOF'
import errno, json, os, re, shutil, signal, stat, subprocess, sys, tempfile
from pathlib import Path

source, loader, target_lsm, kernel, grub_cfg, action = sys.argv[1:]
enable = action == "enable"
os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
for sig in (signal.SIGHUP, signal.SIGTERM):
    signal.signal(sig, signal.default_int_handler)

def run(*args):
    subprocess.run(args, check=True, stdout=sys.stderr, stdin=subprocess.DEVNULL)

def _fsync_dir(folder):
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_DIRECTORY", 0)
    try:
        dfd = os.open(folder, flags)
    except OSError:
        return
    try:
        os.fsync(dfd)
    except OSError:
        pass
    finally:
        os.close(dfd)

def read(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022 or st.st_nlink != 1:
            raise ValueError(f"Unsafe boot configuration: {path}")
        return stream.read().decode("utf-8")

def stage(path, text, original=None):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".hearthav-")
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(text.encode("utf-8"))
            stream.flush()
            if original:
                st = original.lstat()
                try:
                    os.fchown(fd, st.st_uid, st.st_gid)
                except OSError as exc:
                    if exc.errno not in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL):
                        raise
                try:
                    shutil.copystat(original, tmp)
                except OSError as exc:
                    if exc.errno not in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL):
                        raise
            else:
                try:
                    os.fchmod(fd, 0o644)
                except OSError as exc:
                    if exc.errno not in (errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL):
                        raise
            os.fsync(fd)
        return tmp
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise

def record(path, text):
    # Never replace an earlier install's undo record, even a dangling symlink.
    # Allow an exact idempotent match so re-running after an interrupted edit succeeds safely.
    if os.path.lexists(path):
        if read(path) == text:
            return False
        raise FileExistsError(f"Refusing to overwrite existing boot state record: {path}")
    tmp = stage(path, text)
    try:
        os.link(tmp, path)
    finally:
        tmp.unlink()
    return True

def _read_esp_entry(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1 or st.st_size > 65536:
            raise ValueError(f"Unsafe ESP boot entry: {path}")
        return stream.read().decode("utf-8", errors="strict")

def _kernelstub_esp_has_bpf(cfg_data):
    """Verify managed systemd-boot *-current.conf entries on the ESP effectively enable bpf."""
    user = cfg_data.get("user") if isinstance(cfg_data, dict) else None
    if not isinstance(user, dict) or not user.get("setup_loader"):
        return True
    esp_raw = user.get("esp_path")
    if not isinstance(esp_raw, str) or not esp_raw.startswith("/") or ".." in Path(esp_raw).parts:
        return True
    entries_dir = Path(esp_raw) / "loader" / "entries"
    if not entries_dir.is_dir():
        return True
    current_entries = sorted(entries_dir.glob("*-current.conf"))
    if not current_entries:
        return True
    for entry in current_entries:
        try:
            text = _read_esp_entry(entry)
        except (OSError, ValueError):
            return False
        lsm_tokens = []
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split()
            if parts[0] == "options" and len(parts) > 1:
                for token in parts[1:]:
                    if token.startswith("lsm="):
                        lsm_tokens.append(token)
        # Linux honors the last lsm= parameter across all options lines in a BLS entry.
        if not lsm_tokens or "bpf" not in lsm_tokens[-1][4:].split(","):
            return False
    return True

def kernelstub():
    cfg = Path("/etc/kernelstub/configuration")
    marker = Path("/etc/kernelstub/hearthav-lsm.prev")
    def load_cfg():
        return json.loads(read(cfg))
    def option(data=None):
        opts = (load_cfg() if data is None else data)["user"]["kernel_options"]
        if not isinstance(opts, list) or not all(isinstance(s, str) for s in opts):
            raise ValueError("Invalid kernelstub options")
        options = [s for s in opts if s.startswith("lsm=")]
        if len(options) > 1 or (options and not re.fullmatch(r"lsm=[a-z0-9_]+(,[a-z0-9_]+)*", options[0])):
            raise ValueError("Ambiguous kernelstub LSM options")
        return options[0] if options else ""

    if not enable and not marker.exists():
        return
    cfg_data = load_cfg()
    old = option(cfg_data)
    created_marker = False
    if enable:
        if "bpf" in old[4:].split(","):
            if _kernelstub_esp_has_bpf(cfg_data):
                return print("ALREADY")
            # Configuration already includes bpf, but the ESP loader entry is stale.
            run("kernelstub")
            os.sync()
            if not _kernelstub_esp_has_bpf(load_cfg()):
                raise ValueError("kernelstub did not sync BPF LSM to the EFI boot entry")
            return print("UPDATED", old, old, sep="\t")
        new = old + ",bpf" if old else "lsm=" + target_lsm
        created_marker = record(marker, (old or "ADD") + "\n" + new + "\n")
    else:
        previous, *expected = read(marker).splitlines()
        if previous == "PREEXISTING":
            marker.unlink()
            return
        if previous != "ADD" and not re.fullmatch(r"lsm=[a-z0-9_]+(,[a-z0-9_]+)*", previous):
            raise ValueError("Unknown kernelstub recovery record")
        new = "" if previous == "ADD" else previous
        if "bpf" not in old[4:].split(",") or (expected and expected != [old]) or (new and old != new + ",bpf"):
            raise ValueError("Kernelstub options changed since installation")
        if not expected and previous == "ADD":
            # Legacy markers didn't bind the option. Keep any other modules.
            keep = [module for module in old[4:].split(",") if module != "bpf"]
            new = "lsm=" + ",".join(keep) if keep else ""
    try:
        if old:
            run("kernelstub", "-d", old)
        if new:
            run("kernelstub", "-a", new)
        os.sync()
        if enable:
            after = load_cfg()
            if option(after) != new or not _kernelstub_esp_has_bpf(after):
                raise ValueError("kernelstub did not persist BPF LSM to configuration and EFI boot entry")
    except BaseException:
        # kernelstub may have changed its JSON even when an EFI update failed.
        if new and option() == new:
            run("kernelstub", "-d", new)
        if old and not option():
            run("kernelstub", "-a", old)
        os.sync()
        if enable and created_marker and option() == old:
            marker.unlink(missing_ok=True)
        raise
    if enable:
        print("UPDATED", new, old, sep="\t")
    else:
        marker.unlink()

def regenerate(operation, token):
    if loader == "systemd-boot":
        if shutil.which("reinstall-kernels"):
            return run("reinstall-kernels")
        if shutil.which("kernel-install"):
            for image in (Path("/lib/modules") / kernel / "vmlinuz", Path("/boot") / f"vmlinuz-{kernel}"):
                if image.is_file() and not image.is_symlink():
                    return run("kernel-install", "add", kernel, str(image))
        if shutil.which("dracut"):
            return run("dracut", "--regenerate-all", "--force")
        raise ValueError("No systemd-boot kernel regeneration tool (reinstall-kernels, kernel-install + vmlinuz, or dracut) is available")
    if shutil.which("update-grub"):
        return run("update-grub")
    if not grub_cfg:
        raise ValueError("Missing GRUB configuration")
    args = []
    if grub_cfg == "/boot/grub2/grub.cfg":
        help_text = subprocess.run(["grub2-mkconfig", "--help"], capture_output=True)
        if b"--update-bls-cmdline" in help_text.stdout + help_text.stderr:
            args.append("--update-bls-cmdline")
    run("grub2-mkconfig", *args, "-o", grub_cfg)
    if grub_cfg == "/boot/grub2/grub.cfg" and shutil.which("grubby") and Path("/boot/loader/entries").is_dir() and operation and token:
        arg = "--args=" if operation == "replace" else "--remove-args="
        run("grubby", "--update-kernel=ALL", arg + token)

def boot_file():
    sys.path.insert(0, source + "/src/setup")
    sys.path.insert(0, source)
    import setup_desktop as setup
    grub = loader == "grub"
    config = Path("/etc/default/grub" if grub else "/etc/kernel/cmdline")
    marker = Path("/etc/default/grub.hearthav.state" if grub else "/etc/kernel/hearthav-lsm.state")
    backup = Path("/etc/default/grub.hearthav.bak")
    if not enable and not marker.exists():
        return
    original = read(config)
    if enable:
        edit = setup._edit_grub_bpf_lsm if grub else setup._edit_cmdline_bpf_lsm
        status, updated, state, token = edit(original, target_lsm)
        if status == "ALREADY":
            return print(status)
        change = ("replace", token)
        restore = ("replace", state["previous_token"]) if "previous_token" in state else ("remove", token)
    else:
        state = json.loads(read(marker))
        if grub:
            changed, updated, change = setup._revert_grub_bpf_lsm(original, state)
        else:
            changed, updated = setup._revert_cmdline_bpf_lsm(original, state)
            change = ("", "")
        if not changed:
            if state.get("action") == "preexisting":
                marker.unlink()
            return
        tok = state.get("new_token") or state.get("added_token")
        restore = ("replace", tok) if tok else ("", "")
    # Stage the replacement first, preserving the original mode, owner and metadata.
    # A same-directory link keeps the exact old inode available even on ENOSPC.
    tmp = stage(config, updated, config)
    created_marker = False
    try:
        if enable:
            created_marker = record(marker, json.dumps(state, sort_keys=True) + "\n")
        keep_backup = grub and enable and created_marker
        previous = backup if keep_backup else config.with_name(config.name + ".hearthav.restore")
        linked = False
        try:
            if read(config) != original:
                raise ValueError(f"Boot configuration changed during setup: {config}")
            os.link(config, previous, follow_symlinks=False)
            linked = True
            try:
                tmp.replace(config)
                regenerate(*change)
                os.sync()
            except BaseException:
                if previous.samefile(config):
                    previous.unlink()
                elif read(config) == updated:
                    previous.replace(config)
                    regenerate(*restore)
                    os.sync()
                else:
                    raise ValueError(f"Boot configuration changed; original kept at {previous}")
                raise
        except BaseException:
            if enable and created_marker and (not linked or not os.path.lexists(previous)):
                marker.unlink(missing_ok=True)
            raise
        if not keep_backup:
            previous.unlink()
        if enable:
            print("UPDATED", token, sep="\t")
        else:
            marker.unlink()
            if grub:
                backup.unlink(missing_ok=True)
    finally:
        tmp.unlink(missing_ok=True)

def bls_entries():
    sys.path.insert(0, source + "/src/setup")
    sys.path.insert(0, source)
    import setup_bootloader as bl
    entries_dir = None
    for cand in (Path("/boot/loader/entries"), Path("/efi/loader/entries")):
        if cand.is_dir() and list(cand.glob("*.conf")):
            entries_dir = cand
            break
    if entries_dir is None:
        return
    marker = Path("/etc/kernel/hearthav-bls-lsm.state")
    if not enable and not marker.exists():
        return
    if enable:
        planned = []
        states = {}
        last_tok = ""
        for conf in sorted(entries_dir.glob("*.conf")):
            if conf.is_symlink() or not conf.is_file():
                continue
            original = read(conf)
            try:
                status, updated, st, token = bl._edit_bls_entry_bpf_lsm(original, target_lsm)
            except ValueError:
                continue
            if status == "ALREADY":
                last_tok = token
                continue
            planned.append((conf, original, updated))
            states[conf.name] = st
            last_tok = token
        if planned:
            marker.parent.mkdir(parents=True, exist_ok=True)
            staged = []
            replaced = []
            created_marker = False
            try:
                for conf, original, updated in planned:
                    staged.append((conf, original, stage(conf, updated, conf)))
                created_marker = record(marker, json.dumps(states, sort_keys=True) + "\n")
                _fsync_dir(marker.parent)
                for conf, original, tmp in staged:
                    tmp.replace(conf)
                    replaced.append((conf, original))
                _fsync_dir(entries_dir)
                os.sync()
                print("UPDATED", last_tok, sep="\t")
            except BaseException:
                for conf, original in reversed(replaced):
                    try:
                        restore_tmp = stage(conf, original, conf)
                        restore_tmp.replace(conf)
                    except BaseException:
                        pass
                _fsync_dir(entries_dir)
                if created_marker:
                    marker.unlink(missing_ok=True)
                    _fsync_dir(marker.parent)
                raise
            finally:
                for _, _, tmp in staged:
                    tmp.unlink(missing_ok=True)
        elif last_tok:
            print("ALREADY")
    else:
        states = json.loads(read(marker))
        for name, st in states.items():
            conf = entries_dir / name
            if conf.is_symlink() or not conf.is_file():
                continue
            original = read(conf)
            changed, updated = bl._revert_bls_entry_bpf_lsm(original, st)
            if changed:
                tmp = stage(conf, updated, conf)
                try:
                    tmp.replace(conf)
                finally:
                    tmp.unlink(missing_ok=True)
        _fsync_dir(entries_dir)
        os.sync()
        marker.unlink(missing_ok=True)
        _fsync_dir(marker.parent)

if loader == "kernelstub":
    kernelstub()
elif loader in ("grub", "systemd-boot"):
    boot_file()
elif loader == "systemd-boot-bls":
    bls_entries()
PYEOF
}

enable_bpf_lsm_boot() {
    BPF_LSM_CONFIGURED_NOW=0
    BPF_LSM_UPDATED_NOW=0
    BPF_LSM_UNDO_CMD=""
    [[ ( $WILL_ACTIVATE_BPF_LSM -eq 1 || $ENSURE_BPF_LSM_PERSISTED -eq 1 ) && -n $TARGET_LSM ]] || return 0
    local result status option previous
    if ! result=$(_change_bpf_lsm_boot enable); then
        tui_update --activity "Warning: could not configure BPF LSM in $BOOTLOADER. Check $LOG_FILE before rebooting."
        return 0
    fi
    IFS=$'\t' read -r status option previous <<< "$result"
    if [[ $status == ALREADY ]]; then
        BPF_LSM_CONFIGURED_NOW=1
        tui_update --activity "BPF LSM already configured in $BOOTLOADER (persists across reboots)."
    elif [[ $status == UPDATED ]]; then
        BPF_LSM_CONFIGURED_NOW=1
        BPF_LSM_UPDATED_NOW=1
        if [[ $BOOTLOADER == kernelstub ]]; then
            BPF_LSM_UNDO_CMD="sudo kernelstub -d \"$option\""
            if [[ -n $previous && $previous != "$option" ]]; then
                BPF_LSM_UNDO_CMD+=" && sudo kernelstub -a \"$previous\""
            fi
        else
            BPF_LSM_UNDO_CMD="./install-hearthav.sh --purge (also removes HearthAV and its data)"
        fi
        tui_update --activity "Configured $BOOTLOADER with $option (all existing LSMs preserved)."
    fi
}

revert_bpf_lsm_boot() {
    _change_bpf_lsm_boot revert || {
        tui_update --activity "Warning: could not revert BPF LSM in $BOOTLOADER. Check $LOG_FILE before rebooting."
        return 1
    }
}

# ── Helper: one-shot post-reboot HearthWall activation prompt ────────────────
AUTOSTART_FINISH="$XDG_CONFIG_SAFE/autostart/hearthav-activate-bpf-lsm.desktop"
AUTOSTART_SCRIPT="$CACHE_DIR/activate-bpf-lsm.sh"

clear_post_reboot_helper() {
    rm -f -- "$AUTOSTART_FINISH" "$AUTOSTART_SCRIPT"
}

schedule_post_reboot_hearthwall() {
    local cached_bundle="$CACHE_DIR/HearthAV-Setup.run"
    ensure_private_cache_dir || return 1
    verify_cached_artifact "$cached_bundle" || return 1
    verify_root_seal "setup_bundle" "$cached_bundle" || return 1
    local autostart_dir="${AUTOSTART_FINISH%/*}"
    mkdir -p -m 0700 -- "$autostart_dir" || return 1
    local ad_mode
    ad_mode=$(stat -c '%a' -- "$autostart_dir" 2>/dev/null || true)
    [[ -d $autostart_dir && ! -L $autostart_dir && -O $autostart_dir && $ad_mode =~ ^7[0145][0145]$ ]] || return 1
    local bundle_sha
    bundle_sha=$(tr -d '[:space:]' < "${cached_bundle}.sha256" 2>/dev/null || true)
    [[ $bundle_sha =~ ^[0-9a-f]{64}$ ]] || return 1
    # Validate Desktop Entry safety for Exec= / Icon= paths (reject single/double quotes,
    # control chars, shell metachars, and Desktop Entry % expansions across ALL interpolated paths).
    local py_exec_path=$PY_BIN
    local installed_sp="$SEAL_DIR/setup_selfprotect.py"
    "$PY_BIN" -IB -c '
import re, sys
for s in sys.argv[1:]:
    if not s or not s.startswith("/") or re.search(r"[%\x00-\x1f\x27\"\x60$\\;|&<>()]", s):
        raise SystemExit(1)
' "$AUTOSTART_SCRIPT" "$APP_DIR" "$py_exec_path" "$SEAL_FILE" "$installed_sp" || return 1
    local extra_args=()
    extra_args+=(--gate "${EFFECTIVE_GATE:-off}")
    [[ $OPT_WATCH -eq 1 ]]      && extra_args+=(--autostart)        || extra_args+=(--no-autostart)
    [[ $OPT_ENHANCED -eq 1 ]]   && extra_args+=(--enhanced)         || extra_args+=(--no-enhanced)
    [[ $OPT_INSPECTOR -eq 1 ]]  && extra_args+=(--inspector)        || extra_args+=(--no-inspector)
    [[ $OPT_QUARANTINE -eq 1 ]] && extra_args+=(--auto-quarantine)  || extra_args+=(--no-auto-quarantine)
    [[ $OPT_PAUSE -eq 1 ]]      && extra_args+=(--pause-process)    || extra_args+=(--no-pause-process)
    [[ $OPT_IMMUNE -eq 1 ]]     && extra_args+=(--immune-heal)      || extra_args+=(--no-immune-heal)
    # Skip 448 MiB Rescue reinstall on post-reboot HearthWall activation; Rescue is already installed.
    extra_args+=(--no-offline --no-rescue)
    [[ $OPT_DESKTOP -eq 1 ]]    && extra_args+=(--desktop-shortcut) || extra_args+=(--no-desktop-shortcut)
    local quoted_args=""
    local arg
    for arg in "${extra_args[@]}"; do
        quoted_args+=" $(printf '%q' "$arg")"
    done
    local q_finish q_script q_bundle q_app q_py q_seal
    q_finish=$(printf '%q' "$AUTOSTART_FINISH")
    q_script=$(printf '%q' "$AUTOSTART_SCRIPT")
    q_bundle=$(printf '%q' "$cached_bundle")
    q_app=$(printf '%q' "$APP_DIR")
    q_py=$(printf '%q' "$PY_BIN")
    q_seal=$(printf '%q' "$SEAL_FILE")
    local script_tmp finish_tmp
    script_tmp=$(mktemp "$CACHE_DIR/.activate.XXXXXXXX") || return 1
    cat > "$script_tmp" <<EOF || { rm -f -- "$script_tmp"; return 1; }
#!/bin/bash
set -euo pipefail
lsms=\$(tr -d '\n' < /sys/kernel/security/lsm 2>/dev/null || true)
if [[ ",\$lsms," != *",bpf,"* ]]; then
    exit 0
fi
FINISH=$q_finish
SELF=$q_script
BUNDLE=$q_bundle
APP_DIR=$q_app
PY_BIN=$q_py
SEAL_FILE=$q_seal
DESKTOP_JSON=/etc/hearthd/desktop.json
EXPECTED_SHA="$bundle_sha"
OPT_IMMUNE=$OPT_IMMUNE
EXTRA_ARGS=($quoted_args)
if [[ ! -d "\$APP_DIR" || ! -f "\$DESKTOP_JSON" ]]; then
    rm -f -- "\$FINISH" "\$SELF"
    exit 0
fi
RUN_DIR=\$(umask 077 && mktemp -d "\${TMPDIR:-/tmp}/hearthav-activate.XXXXXXXXXX")
trap 'rm -rf -- "\$RUN_DIR"' EXIT
RUN_BUNDLE="\$RUN_DIR/HearthAV-Setup.run"
# Verify the root-owned seal and atomically copy & hash \$BUNDLE into a private 0700 path (eliminates TOCTOU).
"\$PY_BIN" -IB - "\$SEAL_FILE" "\$BUNDLE" "\$RUN_BUNDLE" "\$EXPECTED_SHA" <<'SEALPY'
import hashlib, os, pathlib, re, stat, sys

seal = pathlib.Path(sys.argv[1])
src = pathlib.Path(sys.argv[2])
dst = pathlib.Path(sys.argv[3])
expected = sys.argv[4]
uid = os.getuid()

try:
    dst_st = os.lstat(seal.parent)
    if not stat.S_ISDIR(dst_st.st_mode) or dst_st.st_uid != 0 or (dst_st.st_mode & 0o022) != 0:
        raise SystemExit(1)
    fd_s = os.open(seal, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    st_s = os.fstat(fd_s)
    if (not stat.S_ISREG(st_s.st_mode) or st_s.st_uid != 0 or st_s.st_nlink != 1
            or (st_s.st_mode & 0o022) != 0 or not (0 < st_s.st_size <= 4096)):
        os.close(fd_s)
        raise SystemExit(1)
    with os.fdopen(fd_s, "rb") as f:
        raw = f.read(4097).decode("ascii", errors="strict")
except (OSError, UnicodeError):
    raise SystemExit(1)

found = None
for line in raw.splitlines():
    parts = line.strip().split()
    if not parts:
        continue
    if len(parts) != 2 or parts[0] not in ("setup_bundle", "rescue_deb", "activator_script", "desktop_manifest", "generation_receipt", "owner_auth_token") or not re.fullmatch(r"[0-9a-f]{64}", parts[1]):
        raise SystemExit(1)
    if parts[0] == "setup_bundle":
        if found is not None:
            raise SystemExit(1)
        found = parts[1]
if found != expected:
    raise SystemExit(1)

try:
    fd_in = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    st_in = os.fstat(fd_in)
    if (not stat.S_ISREG(st_in.st_mode) or st_in.st_uid != uid or st_in.st_nlink != 1
            or (st_in.st_mode & 0o077) != 0 or st_in.st_size <= 0):
        os.close(fd_in)
        raise SystemExit(1)
    h = hashlib.sha256()
    fd_out = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o700)
    with os.fdopen(fd_in, "rb") as fin, os.fdopen(fd_out, "wb") as fout:
        while chunk := fin.read(1024 * 1024):
            fout.write(chunk)
            h.update(chunk)
        fout.flush()
        os.fsync(fout.fileno())
    if h.hexdigest() != expected:
        raise SystemExit(1)
except OSError:
    raise SystemExit(1)
SEALPY
wall_mode="autonomous"
if [[ -r /sys/fs/selinux/enforce ]] && [[ \$(tr -d '\n' < /sys/fs/selinux/enforce) == "1" ]]; then
    wall_mode="shadow"
fi
if [[ -t 0 && -t 1 && -z "\${DISPLAY:-}" && -z "\${WAYLAND_DISPLAY:-}" ]]; then
    /bin/sh "\$RUN_BUNDLE" --terminal --finish-activation --unified --wall "\$wall_mode" "\${EXTRA_ARGS[@]}"
else
    /bin/sh "\$RUN_BUNDLE" --finish-activation --unified --wall "\$wall_mode" "\${EXTRA_ARGS[@]}"
fi
if [[ \$OPT_IMMUNE -eq 1 && -f "\$APP_DIR/hearth_immune.py" ]]; then
    "\$PY_BIN" -IB -c 'import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); import hearth_immune; hearth_immune.initialize_baseline(home=Path.home(), state_dir=Path.home() / ".local/state/hearthav-desktop/immune")' "\$APP_DIR" 2>/dev/null || true
fi
# Remove the one-shot trigger ONLY after activation succeeds cleanly.
rm -f -- "\$FINISH" "\$SELF"
EOF
    chmod 0700 "$script_tmp" && mv -fT -- "$script_tmp" "$AUTOSTART_SCRIPT" ||
        { rm -f -- "$script_tmp"; return 1; }
    # Root-seal the post-reboot activator script AND install setup_selfprotect.py under
    # root-owned $SEAL_DIR (0644 root:root, pinned by protected_disk; NEVER in $APP_DIR!).
    write_root_seal "activator_script" "$AUTOSTART_SCRIPT" ||
        { rm -f -- "$AUTOSTART_SCRIPT"; return 1; }
    install_root_selfprotect_helper ||
        { rm -f -- "$AUTOSTART_SCRIPT"; return 1; }
    finish_tmp=$(mktemp "$autostart_dir/.hearthav.XXXXXXXX") || return 1
    cat > "$finish_tmp" <<EOF || { rm -f -- "$finish_tmp"; return 1; }
[Desktop Entry]
Type=Application
Name=Finish HearthAV BPF LSM Protection
Comment=Activate HearthWall and full kernel LSM enforcement after reboot
Exec="$PY_BIN" -IB "$installed_sp" exec-verified-activator --script "$AUTOSTART_SCRIPT" --seal "$SEAL_FILE"
Icon=$APP_DIR/system/hearthav.svg
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
    chmod 0644 "$finish_tmp" && mv -fT -- "$finish_tmp" "$AUTOSTART_FINISH" ||
        { rm -f -- "$finish_tmp"; return 1; }
}

# ── Foolproof Uninstall & Full Uninstall (Purge All Records) ─────────────────
has_root_hearthav_components() {
    local p
    for p in /etc/hearthd /usr/lib/hearthav-core /usr/lib/hearthav-offline \
             /usr/lib/hearthav-rescue-image /usr/lib/hearthav /usr/bin/hearth-ctl \
             /usr/bin/hearth-sandbox /var/lib/hearthd /var/lib/hearthav-offline \
             /var/lib/hearthav-rescue /var/lib/hearthav-guard /var/lib/private/hearthav-guard \
             /var/lib/hearthav-installer-seal \
             /run/hearthd /run/hearthav-offline /etc/kernelstub/hearthav-lsm.prev \
             /etc/default/grub.hearthav.state /etc/default/grub.hearthav.bak \
             /etc/kernel/hearthav-lsm.state /etc/kernel/hearthav-bls-lsm.state; do
        [[ -e $p || -L $p ]] && return 0
    done
    compgen -G "/var/lib/hearthav-removed-*" >/dev/null 2>&1 && return 0
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl list-unit-files --no-legend --no-pager 'hearthd.*' 'hearth-*' 'hearthav-*' 2>/dev/null | grep -q .; then
            return 0
        fi
    fi
    if [[ -x /usr/bin/dpkg-query ]]; then
        for p in hearthav-rescue hearthav-offline hearthav; do
            /usr/bin/dpkg-query -W -f='${Status}\n' "$p" 2>/dev/null | grep -qE "installed|config-files" && return 0
        done
    fi
    return 1
}

MENU_CHALLENGE_VERIFIED=0

detect_armed_protection_tier() {
    local tier=0
    if [[ -n ${SEAL_FILE:-} && -f "$SEAL_FILE" ]] || [[ -n ${XDG_CONFIG_SAFE:-} && -f "$XDG_CONFIG_SAFE/systemd/user/hearthav-desktop.service" ]]; then
        tier=2
    fi
    if [[ -f /etc/hearthd/desktop.json || -f /usr/lib/hearthav-core/hearthd ]]; then
        tier=2
        if [[ -r /etc/hearthd/kernel ]] && grep -qxE 'guarded|lsm' /etc/hearthd/kernel 2>/dev/null; then
            tier=3
        fi
    fi
    printf '%s' "$tier"
}

acquire_outer_lock() {
    local lock_base=""
    if [[ -n ${XDG_RUNTIME_DIR:-} && ${XDG_RUNTIME_DIR} == /* && -d ${XDG_RUNTIME_DIR} && ! -L ${XDG_RUNTIME_DIR} && -O ${XDG_RUNTIME_DIR} && -w ${XDG_RUNTIME_DIR} ]]; then
        lock_base="${XDG_RUNTIME_DIR%/}"
    else
        mkdir -p -m 0700 "$CACHE_DIR" 2>/dev/null || true
        if [[ -d $CACHE_DIR && ! -L $CACHE_DIR && -O $CACHE_DIR && -w $CACHE_DIR ]]; then
            lock_base="$CACHE_DIR"
        fi
    fi
    [[ -n $lock_base ]] || fail "Cannot establish a private owner-only installer lock directory."
    local lock_file="$lock_base/hearthav-installer.lock"
    # Zero-TOCTOU coprocess lock: setup_selfprotect.py opens via O_NOFOLLOW|O_NONBLOCK,
    # verifies regular owner-only inode, acquires LOCK_EX|LOCK_NB, prints OK, and holds
    # the exact locked descriptor until stdin EOF on exit/SIGKILL (no flock CLI needed).
    coproc HEARTH_LOCK_COPROC { "$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_selfprotect.py" hold-lock --lock "$lock_file"; }
    LOCK_COPROC_PID=$HEARTH_LOCK_COPROC_PID
    LOCK_COPROC_WFD=${HEARTH_LOCK_COPROC[1]}
    local lock_status=""
    IFS= read -r -t 10 lock_status <&"${HEARTH_LOCK_COPROC[0]}" || true
    exec {HEARTH_LOCK_COPROC[0]}<&- 2>/dev/null || true
    if [[ $lock_status == "BUSY" ]]; then
        fail "Another HearthAV install, update, or uninstall is already running ($lock_file)."
    elif [[ $lock_status != "OK" ]]; then
        fail "Unsafe installer lockfile detected (refused symlink/FIFO/foreign file): $lock_file"
    fi
}

run_uninstall() {
    local purge=$1
    local mode="uninstall"
    [[ $purge -eq 1 ]] && mode="purge"

    acquire_outer_lock
    write_tui_state "$mode"

    local armed_tier
    armed_tier=$(detect_armed_protection_tier)
    local min_block_tier=2
    [[ $purge -eq 1 ]] && min_block_tier=1
    if [[ $MENU_CHALLENGE_VERIFIED -eq 1 ]]; then
        # Already verified interactively inside menu with a live ephemeral challenge.
        :
    elif [[ $AUTO_YES -eq 1 && $armed_tier -ge $min_block_tier ]]; then
        # Dual-Gate Anti-APT Disarm Guard: block blind non-interactive --purge -y (>=P1) / --uninstall -y (>=P2)
        # unless a verified HEARTH_OWNER_AUTH_TOKEN is supplied.
        if ! "$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_selfprotect.py" authorize-destructive \
                --action "$mode" --auto-yes --tier "$armed_tier" --seal-file "$SEAL_FILE" >/dev/null 2>&1; then
            fail "Blocked non-interactive --$mode -y while P$armed_tier self-protection is armed. Run interactively in a terminal or set a verified HEARTH_OWNER_AUTH_TOKEN."
        fi
    elif [[ $AUTO_YES -eq 0 ]]; then
        local confirm_args=()
        if [[ $armed_tier -ge $min_block_tier ]]; then
            local challenge
            challenge=$("$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_selfprotect.py" challenge) || \
                fail "Could not generate ephemeral confirmation challenge; refusing unsafe $mode."
            [[ $challenge =~ ^HEARTH-[A-Z0-9]{4,}$ ]] || fail "Invalid confirmation challenge; refusing $mode."
            confirm_args+=(--challenge "$challenge")
        fi
        tui_confirm "$mode" "${confirm_args[@]}" || { printf '  Cancelled.\n'; exit 0; }
    fi

    # Keep uninstall log in a private mktemp(0600) file if purging ~/.local/state/hearthav-desktop
    if [[ $purge -eq 1 ]]; then
        LOG_FILE=$(umask 077 && mktemp /tmp/hearthav-purge.XXXXXXXXXX.log)
        chmod 0600 "$LOG_FILE"
        write_tui_state "$mode"
    else
        prepare_log
    fi
    local need_sudo=0
    if has_root_hearthav_components; then
        need_sudo=1
        start_sudo_keepalive
    fi
    if [[ $armed_tier -ge 1 ]]; then
        issue_installer_maintenance_lease "$mode" && verify_installer_maintenance_lease "$mode" ||
            fail "Could not establish verified CLOCK_BOOTTIME maintenance lease for $mode."
    fi

    TUI_ACTIVE=1
    if [[ -t 1 && ${TERM:-} != dumb && $VERBOSE -eq 0 ]]; then
        printf '\033[2J\033[H'
    fi
    tui_update --percent 5 --draw --in-place

    # Step 1: Stop user monitor & HearthAV desktop processes
    tui_run --step 0 --pct-start 5 --pct-end 25 --allow-warn \
        --headline "Stopping HearthAV monitor, Bash Inspector & desktop app…" \
        -- /bin/bash -c '
            for unit in hearthav-desktop.service hearthav-notify.service hearthav-bash-inspector.service hearthav-relay.service; do
                systemctl --user disable --now "$unit" 2>/dev/null || true
                systemctl --user reset-failed "$unit" 2>/dev/null || true
            done
            pkill -u "$(id -u)" -f "hearthav-desktop/(hearthav|bash_inspector\.py|hearth-engine)" 2>/dev/null || true
            sleep 0.5
            echo "Stopped user services and desktop processes."
        '

    # Step 2: Remove Unified Core system services, nftables table, /etc/hearthd & archive /var/lib/hearthd
    if [[ $need_sudo -eq 1 ]]; then
        local core_lease=""
        if [[ -e "$SEAL_DIR/lease.key" ]]; then
            core_lease="$WORK_DIR/core-maintenance.lease"
            issue_installer_maintenance_lease "$mode" "$core_lease" ||
                fail "Could not issue privileged maintenance lease for Unified Core removal."
        fi
        tui_run --step 1 --pct-start 25 --pct-end 55 --allow-warn \
            --headline "Removing Unified Core services, firewall table & core binaries…" \
            -- "${PRIV_PREFIX[@]}" /bin/bash -c '
                export PATH=/usr/sbin:/usr/bin:/sbin:/bin
                hearth_dir="$1"
                user_uid="$2"
                purge_mode="$3"
                py_bin="$4"
                core_lease="$5"
                core_removed=0
                if [ -f /etc/hearthd/desktop.json ]; then
                    owner_uid=$("$py_bin" -IBS -c "import json, sys; d = json.load(open(sys.argv[1])); print(d.get(\"desktop_uid\", \"\"))" /etc/hearthd/desktop.json 2>/dev/null || true)
                    if [ -n "$owner_uid" ] && [ "$owner_uid" != "$user_uid" ]; then
                        echo "Warning: /etc/hearthd/desktop.json was owned by UID $owner_uid (current UID $user_uid); continuing uninstall."
                    fi
                    if [ -f "$hearth_dir/src/setup/setup_core.py" ]; then
                        lease_args=()
                        if [ -n "$core_lease" ]; then
                            lease_args=(--lease "$core_lease")
                        fi
                        if "$py_bin" -IBS "$hearth_dir/src/setup/setup_core.py" remove "$user_uid" "${lease_args[@]}"; then
                            core_removed=1
                        fi
                    fi
                fi
                for unit in hearthd.service hearth-gate.service hearth-recovery.service \
                            hearth-feedd.timer hearth-feedd.service hearthav-offline.service \
                            hearth-journal.socket hearthav-guard.service hearthav-exec-gate.service \
                            hearth-managed.service hearth-managed-early.service; do
                    systemctl disable --now "$unit" 2>/dev/null || true
                    systemctl reset-failed "$unit" 2>/dev/null || true
                done
                while IFS= read -r munit; do
                    [ -n "$munit" ] || continue
                    systemctl disable --now "$munit" 2>/dev/null || true
                    systemctl reset-failed "$munit" 2>/dev/null || true
                done < <(
                    systemctl --no-pager --no-legend --full --plain list-units --all \
                        "hearthd.*" "hearth-*.service" "hearth-*.timer" "hearth-*.socket" \
                        "hearthav-*.service" "hearthav-*.timer" "hearthav-*.socket" 2>/dev/null | awk "{print \$1}"
                    systemctl --no-pager --no-legend list-unit-files \
                        "hearthd.*" "hearth-*" "hearthav-*" 2>/dev/null | awk "{print \$1}"
                )
                if command -v nft >/dev/null 2>&1; then
                    if nft list table inet avfw 2>/dev/null | grep -q "HearthAV unified firewall"; then
                        nft delete table inet avfw 2>/dev/null || true
                        echo "Removed HearthAV nftables table (inet avfw)."
                    fi
                fi
                if [ "$core_removed" = "0" ] && [ -d /sys/fs/selinux ] && command -v semanage >/dev/null 2>&1; then
                    semanage fcontext -d "/usr/lib/hearthav-core(/.*)?" 2>/dev/null || true
                fi
                rm -rf /usr/lib/hearthav-core
                rm -f /usr/bin/hearth-ctl /usr/bin/hearth-sandbox \
                      /usr/share/polkit-1/actions/org.hearthav.control.policy \
                      /usr/share/polkit-1/actions/org.hearthav.authority.policy
                rm -f /usr/lib/systemd/system/hearthd.service \
                      /usr/lib/systemd/system/hearth-gate.service \
                      /usr/lib/systemd/system/hearth-recovery.service \
                      /usr/lib/systemd/system/hearth-feedd.service \
                      /usr/lib/systemd/system/hearth-feedd.timer \
                      /usr/lib/systemd/system/hearth-agent.slice \
                      /usr/lib/systemd/system/hearth-journal.socket \
                      /usr/lib/systemd/system/hearth-journal@.service \
                      /usr/lib/systemd/system/hearth-online@.service \
                      /usr/lib/systemd/system/hearth-managed.service \
                      /usr/lib/systemd/system/hearth-managed-early.service \
                      /usr/lib/systemd/system/hearthav-job@.service \
                      /usr/lib/systemd/system/hearthav-monitor@.service \
                      /usr/lib/systemd/system/hearthav-lsm@.service \
                      /usr/lib/systemd/system/hearthav-shield@.service \
                      /usr/lib/systemd/system/hearthav-input@.service \
                      /usr/lib/systemd/system/hearthav-protect@.service \
                      /usr/lib/systemd/system/hearthav-sensor@.service \
                      /usr/lib/systemd/system/hearthav-verify@.service \
                      /usr/lib/systemd/system/hearthav-guard.service \
                      /usr/lib/systemd/system/hearthav-exec-gate.service \
                      /usr/lib/sysusers.d/hearthd.conf
                rm -f /etc/hearthd/kernel /etc/hearthd/enroll /etc/hearthd/firewall \
                      /etc/hearthd/wall /etc/hearthd/gate /etc/hearthd/package.index \
                      /etc/hearthd/desktop.json \
                      /etc/sysctl.d/90-hearthav-quiet-shield.conf
                rmdir /etc/hearthd 2>/dev/null || true
                # Keep /var/lib/hearthav-installer-seal intact until Step 4 completes root-sealed
                # generation-receipt verification (cleaned immediately after Step 4, RC-36).
                rm -rf /run/hearthd
                if [ -e /var/lib/hearthd ]; then
                    if [ "$purge_mode" = "1" ]; then
                        rm -rf /var/lib/hearthd
                    else
                        backup=$(mktemp -d /var/lib/hearthav-removed-XXXXXXXX)
                        mv /var/lib/hearthd "$backup/hearthd"
                        echo "Archived previous core state to $backup/hearthd."
                    fi
                fi
                systemctl daemon-reload 2>/dev/null || true
                echo "Removed Unified Core files and system units."
            ' _ "$HEARTH_DIR" "$(id -u)" "$purge" "$PY_BIN" "$core_lease"

        # Step 3: Clean staged ESP Rescue artifacts FIRST, stop .deb units, then purge packages
        tui_run --step 2 --pct-start 55 --pct-end 75 --allow-warn \
            --headline "Cleaning staged UEFI Rescue files & removing Offline/Rescue packages…" \
            -- /bin/bash -c '
                hearth_dir="$1"
                py_bin="$2"
                purge_mode="$3"
                dpkg_fmt="$4"
                priv_bin="$5"
                priv_opt="$6"
                _run_priv() {
                    if [ "$priv_bin" = "/usr/bin/run0" ]; then
                        "$priv_bin" "--setenv=HEARTH_RUN0_UID=$(id -u)" -- "$@"
                    elif [ -n "$priv_opt" ]; then
                        "$priv_bin" "$priv_opt" -- "$@"
                    else
                        "$priv_bin" -- "$@"
                    fi
                }
                if [ -f "$hearth_dir/src/setup/setup_desktop.py" ]; then
                    esp_script=$("$py_bin" -IB -c "import ast, pathlib, sys
tree = ast.parse(pathlib.Path(sys.argv[1]).read_text(encoding=\"utf-8\"))
for node in tree.body:
    if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == \"_CLEANUP_ESP_PY\" for t in node.targets):
        val = ast.literal_eval(node.value)
        if isinstance(val, str):
            sys.stdout.write(val)
            raise SystemExit(0)
raise SystemExit(1)" "$hearth_dir/src/setup/setup_desktop.py") || esp_script=""
                    if [ -n "$esp_script" ]; then
                        printf "%s" "$esp_script" | _run_priv "$py_bin" -IBS - || echo "Warning: staged ESP Rescue cleanup reported an error."
                    fi
                fi
                pkgs=()
                if [ -x /usr/bin/apt-get ] && [ -x /usr/bin/dpkg-query ]; then
                    for p in hearthav-rescue hearthav-offline hearthav; do
                        st=$(/usr/bin/dpkg-query -W -f="$dpkg_fmt" "$p" 2>/dev/null || true)
                        if printf "%s\n" "$st" | grep -q "installed"; then
                            pkgs+=("$p")
                        elif [ "$purge_mode" = "1" ] && printf "%s\n" "$st" | grep -q "config-files"; then
                            pkgs+=("$p")
                        fi
                    done
                fi
                if [ "${#pkgs[@]}" -gt 0 ]; then
                    _run_priv /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get --no-download -y purge "${pkgs[@]}" || true
                    echo "Removed system packages: ${pkgs[*]}"
                else
                    echo "No system HearthAV packages installed."
                fi
                _run_priv /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin rm -rf /usr/lib/hearthav-offline /usr/lib/hearthav-rescue-image /run/hearthav-offline
                _run_priv /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin systemctl daemon-reload 2>/dev/null || true
                echo "Offline companion & staged ESP cleanup complete."
            ' _ "$HEARTH_DIR" "$PY_BIN" "$purge" '${Status}\n' "$PRIV_TOOL" "$PRIV_OPT"
    else
        tui_update --step 1 --status skip --detail "no root core components found" --percent 55
        tui_update --step 2 --status skip --detail "no system packages found" --percent 75 --draw --in-place
    fi

    # Step 4: Clean user app folder, shortcuts, CLI launcher, autostart, GNOME extension & decoys
    tui_run --step 3 --pct-start 75 --pct-end "$([[ $purge -eq 1 ]] && echo 85 || echo 100)" --allow-warn \
        --headline "Cleaning desktop app, shortcuts, GNOME extension & decoy files…" \
        -- /bin/bash -c '
            hearth_dir="$1"
            cache_dir="$2"
            py_bin="$3"
            xdg_cfg="$4"
            xdg_data="$5"
            xdg_state="$6"
            purge_mode="$7"
            seal_file="$8"
            if [ -f "$cache_dir/generation-receipt.json" ] && [ ! -L "$cache_dir/generation-receipt.json" ] && [ -f "$seal_file" ] && [ ! -L "$seal_file" ]; then
                "$py_bin" -IB - "$hearth_dir" "$cache_dir/generation-receipt.json" "$HOME" "$purge_mode" "$seal_file" "$xdg_data" "$xdg_state" "$cache_dir" <<'"'"'RCPTEOF'"'"' 2>/dev/null || true
import json, os, pathlib, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
import setup_selfprotect as sp
try:
    if len(sys.argv) < 9:
        raise SystemExit(1)
    seal_path = pathlib.Path(sys.argv[5])
    entries = sp._read_seal_entries(seal_path, expect_root=True)
    if not entries or "generation_receipt" not in entries:
        raise SystemExit(1)
    fd = os.open(sys.argv[2], sp._OPEN_RO)
    try:
        raw = sp._read_regular_fd_bounded(fd, expected_uid=os.getuid(), allow_group_read=True, max_bytes=4 * 1024 * 1024)
    finally:
        os.close(fd)
    if raw is None:
        raise SystemExit(1)
    rcpt = json.loads(raw.decode("utf-8"))
    home = pathlib.Path(sys.argv[3])
    allowed = [
        home / ".local/share/hearthav-desktop",
        pathlib.Path(sys.argv[6]) / "hearthav-desktop",
        pathlib.Path(sys.argv[7]) / "hearthav-desktop",
        pathlib.Path(sys.argv[8]),
    ]
    sp.execute_receipt_removal(
        rcpt,
        purge=(sys.argv[4] == "1"),
        root_boundary=home,
        expected_receipt_sha256=entries["generation_receipt"],
        allowed_prefixes=allowed,
    )
except (OSError, ValueError):
    pass
RCPTEOF
            fi
            seen_states=""
            for st_dir in "$xdg_state/hearthav-desktop" "$HOME/.local/state/hearthav-desktop" \
                          "$xdg_state/hearthav" "$HOME/.local/state/hearthav"; do
                case ":$seen_states:" in *":$st_dir:"*) continue ;; esac
                seen_states="${seen_states:+$seen_states:}$st_dir"
                if [ -f "$hearth_dir/src/monitoring/deception.py" ] && [ -d "$st_dir" ]; then
                    "$py_bin" -IB -c "import pathlib, sys; r = pathlib.Path(sys.argv[1]); sys.path[:0] = [str(p) for p in sorted((r / 'src').iterdir()) if p.is_dir()] + [str(r)]; import deception; deception.cleanup(pathlib.Path(sys.argv[2]))" "$hearth_dir" "$st_dir" 2>/dev/null || true
                fi
            done
            if command -v gnome-extensions >/dev/null 2>&1; then
                gnome-extensions disable bash-inspector@hearthav.local 2>/dev/null || true
            fi
            for data_base in "$xdg_data" "$HOME/.local/share"; do
                rm -rf "$data_base/hearthav-desktop"
                rm -rf "$data_base/.hearthav-"*
                rm -f  "$data_base/applications/hearthav-desktop.desktop"
                rm -rf "$data_base/gnome-shell/extensions/bash-inspector@hearthav.local"
                rm -rf "$data_base/gnome-shell/extensions/hearthav-bash"*
            done
            if [ -L "$HOME/.local/bin/hearthav" ]; then
                target=$(readlink "$HOME/.local/bin/hearthav" 2>/dev/null || true)
                case "$target" in
                    "$HOME/.local/share/hearthav-desktop/"*|"$xdg_data/hearthav-desktop/"*)
                        rm -f "$HOME/.local/bin/hearthav"
                        ;;
                    /usr/bin/hearthav)
                        [ -e /usr/bin/hearthav ] || rm -f "$HOME/.local/bin/hearthav"
                        ;;
                esac
            fi
            rm -f  "$HOME/Desktop/HearthAV.desktop"
            for cfg_base in "$xdg_cfg" "$HOME/.config"; do
                rm -f "$cfg_base/systemd/user/hearthav-desktop.service"
                rm -f "$cfg_base/systemd/user/default.target.wants/hearthav-desktop.service"
                rm -f "$cfg_base/autostart/hearthav-bash-inspector.desktop"
                rm -f "$cfg_base/autostart/hearthav-activate-bpf-lsm.desktop"
            done
            rm -f "$cache_dir/activate-bpf-lsm.sh" "$HOME/.cache/hearthav-installer/activate-bpf-lsm.sh"
            systemctl --user daemon-reload 2>/dev/null || true
            echo "Removed desktop app, shortcuts, CLI launcher, autostart entries, GNOME extension, and decoys."
        ' _ "$HEARTH_DIR" "$CACHE_DIR" "$PY_BIN" "$XDG_CONFIG_SAFE" "$XDG_DATA_SAFE" "$XDG_STATE_SAFE" "$purge" "$SEAL_FILE"

    # Now that Step 4 has completed root-sealed receipt verification, remove this user's root seal.
    if [[ $need_sudo -eq 1 && $purge -eq 0 ]]; then
        run_as_root /bin/bash -c 'shopt -s nullglob
            rm -f "/var/lib/hearthav-installer-seal/uid-$1.sha256"
            rem_seals=(/var/lib/hearthav-installer-seal/uid-*.sha256)
            if [ "${#rem_seals[@]}" -eq 0 ]; then
                rm -f /var/lib/hearthav-installer-seal/setup_selfprotect.py \
                      /var/lib/hearthav-installer-seal/lease.key \
                      /run/hearthav-lease-nonces /run/hearthav-lease-nonces.lock
            fi
            rmdir /var/lib/hearthav-installer-seal 2>/dev/null || true' _ "$(id -u)" 2>/dev/null || true
    fi

    # Step 5 (Purge only): Remove ALL records, state, quarantine, cache, /etc/hearthd, BPF LSM boot opt
    if [[ $purge -eq 1 ]]; then
        tui_run --step 4 --pct-start 85 --pct-end 100 --allow-warn \
            --headline "Purging all history, quarantine, cache, /etc/hearthd & boot entry…" \
            -- /bin/bash -c '
                need_sudo="$1"
                cache_dir="$2"
                xdg_cfg="$3"
                xdg_cache="$4"
                xdg_state="$5"
                user_uid="$6"
                priv_bin="$7"
                priv_opt="$8"
                _run_priv() {
                    if [ "$priv_bin" = "/usr/bin/run0" ]; then
                        "$priv_bin" "--setenv=HEARTH_RUN0_UID=$(id -u)" -- "$@"
                    elif [ -n "$priv_opt" ]; then
                        "$priv_bin" "$priv_opt" -- "$@"
                    else
                        "$priv_bin" -- "$@"
                    fi
                }
                for st_base in "$xdg_state" "$HOME/.local/state"; do
                    rm -rf "$st_base/hearthav-desktop" "$st_base/hearthav"
                done
                rm -rf "$cache_dir" "$HOME/.cache/hearthav-installer" \
                       "$xdg_cache/hearthav-rescue-build" "$HOME/.cache/hearthav-rescue-build"
                for cfg_base in "$xdg_cfg"; do
                    rm -rf "$cfg_base/hearthav-desktop" "$cfg_base/hearthav"
                done
                rm -rf "$HOME/.config/hearthav-desktop" "$HOME/.config/hearthav"
                if [ "$need_sudo" = "1" ]; then
                    _run_priv /bin/bash -c "shopt -s nullglob
                        rm -rf /etc/hearthd /var/lib/hearthd /var/lib/hearthav-offline \
                               /var/lib/hearthav-rescue /var/lib/hearthav-guard \
                               /var/lib/private/hearthav-guard \
                               /var/lib/hearthav-removed-* /run/hearthd /run/hearthav-offline
                        if [ -f /etc/sysctl.d/90-hearthav-quiet-shield.conf ] && [ ! -L /etc/sysctl.d/90-hearthav-quiet-shield.conf ] &&
                           grep -q -e \"^# Managed by HearthAV Quiet Shield\" -e \"^# HearthAV Quiet Shield (Phase 1)\" /etc/sysctl.d/90-hearthav-quiet-shield.conf 2>/dev/null; then
                            rm -f -- /etc/sysctl.d/90-hearthav-quiet-shield.conf
                        fi
                        if [ -f /usr/share/polkit-1/actions/org.hearthav.authority.policy ] && [ ! -L /usr/share/polkit-1/actions/org.hearthav.authority.policy ] &&
                           grep -q \"org.hearthav.authority.\" /usr/share/polkit-1/actions/org.hearthav.authority.policy 2>/dev/null; then
                            rm -f -- /usr/share/polkit-1/actions/org.hearthav.authority.policy
                        fi
                        rm -f \"/var/lib/hearthav-installer-seal/uid-\$1.sha256\"
                        rem_seals=(/var/lib/hearthav-installer-seal/uid-*.sha256)
                        if [ \"\${#rem_seals[@]}\" -eq 0 ]; then
                            rm -f /var/lib/hearthav-installer-seal/setup_selfprotect.py \
                                  /var/lib/hearthav-installer-seal/lease.key \
                                  /run/hearthav-lease-nonces /run/hearthav-lease-nonces.lock
                        fi
                        rmdir /var/lib/hearthav-installer-seal 2>/dev/null || true" _ "$user_uid" 2>/dev/null || true
                fi
                echo "Purged all user and system HearthAV records, quarantine, and caches."
            ' _ "$need_sudo" "$CACHE_DIR" "$XDG_CONFIG_SAFE" "$XDG_CACHE_SAFE" "$XDG_STATE_SAFE" "$(id -u)" "$PRIV_TOOL" "$PRIV_OPT"
        local purge_tone="ok"
        local purge_title="Full Uninstall Complete (All Records Purged)"
        local purge_lines=(
            "Removed HearthAV app, Unified Core, firewall rules, Offline Scanner, Rescue, and decoys."
            "Purged all scan history, quarantine, logs, caches, /etc/hearthd, and HearthAV boot options."
            "Your computer is back to a clean slate. Re-run ./install-hearthav.sh anytime to reinstall."
        )
        if [[ $need_sudo -eq 1 ]]; then
            if ! revert_bpf_lsm_boot; then
                purge_tone="warn"
                purge_title="Full Uninstall Complete (Boot Revert Warning)"
                purge_lines=(
                    "Removed HearthAV app, Unified Core, firewall rules, Offline Scanner, Rescue, and decoys."
                    "Purged scan history, quarantine, logs, caches, and /etc/hearthd."
                    "Warning: could not revert BPF LSM in $BOOTLOADER. Check $LOG_FILE before rebooting."
                )
            fi
        fi
        DONE_JSON=$("$PY_BIN" -IB -c '
import json, sys
print(json.dumps({"title": sys.argv[1], "tone": sys.argv[2], "lines": sys.argv[3:]}))
' "$purge_title" "$purge_tone" "${purge_lines[@]}")
    else
        DONE_JSON=$("$PY_BIN" -IB -c '
import json
print(json.dumps({
    "title": "HearthAV Uninstalled",
    "tone": "ok",
    "lines": [
        "Removed HearthAV app, Unified Core, firewall rules, Offline Scanner, Rescue, and decoys.",
        "Preserved your history & quarantine in ~/.local/state/hearthav-desktop/.",
        "To wipe all saved records too, run: ./install-hearthav.sh --purge",
    ]
}))
')
    fi

    tui_update --percent 100 --headline "Removal complete." --callout-json "$DONE_JSON" --draw --in-place
    exit 0
}

# ── Helper: wait for Docker readiness and build Debian Live Rescue reliably ──
prepare_docker_path() {
    # Wait up to 20s for dockerd socket to become ready after installing/starting docker.io.
    # Only trust root-owned system docker binaries before passing to privilege tool.
    local docker_bin i
    docker_bin=$(_trusted_docker_bin 2>/dev/null || true)
    [[ -n $docker_bin && -x $docker_bin ]] || return 1
    for i in $(seq 1 20); do
        if "$docker_bin" info >/dev/null 2>&1; then
            printf '%s' "$PATH"
            return 0
        fi
        if run_as_root "$docker_bin" info >/dev/null 2>&1; then
            mkdir -p -m 0700 "$WORK_DIR/bin"
            local q_docker q_priv_cmd="" _p
            q_docker="'${docker_bin//\'/\'\\\'\'}'"
            for _p in "${PRIV_PREFIX[@]}"; do
                q_priv_cmd+=" '${_p//\'/\'\\\'\'}'"
            done
            cat > "$WORK_DIR/bin/docker" <<SHIM
#!/bin/sh
exec$q_priv_cmd $q_docker "\$@"
SHIM
            chmod 0700 "$WORK_DIR/bin/docker"
            printf '%s' "$WORK_DIR/bin:$PATH"
            return 0
        fi
        sleep 1
    done
    return 1
}

start_freshclam_updater() {
    command -v systemctl >/dev/null 2>&1 || return 0
    if systemctl list-unit-files clamav-freshclam-once.timer 2>/dev/null | grep -q 'clamav-freshclam-once\.timer' &&
       systemctl is-enabled clamav-freshclam-once.timer >/dev/null 2>&1; then
        if ! systemctl is-active --quiet clamav-freshclam-once.service 2>/dev/null; then
            run_as_root /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin systemctl start --no-block clamav-freshclam-once.service >>"$LOG_FILE" 2>&1 || true
        fi
    elif systemctl list-unit-files clamav-freshclam.service 2>/dev/null | grep -q 'clamav-freshclam\.service'; then
        run_as_root /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin systemctl enable --now clamav-freshclam.service >>"$LOG_FILE" 2>&1 || true
    fi
}

RESCUE_PATH=""
verify_all_requirements_ready() {
    # Verify compilers, BPF clang target, Docker daemon, and FreshClam readiness
    # immediately after Step 1 and before starting Step 2/Step 3 builds.
    local missing_reqs=() _c _pycfg clang_bin="" probe_out=""
    start_freshclam_updater

    if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
        return 0
    fi

    command -v cc >/dev/null 2>&1 || missing_reqs+=("cc (C compiler)")
    command -v make >/dev/null 2>&1 || missing_reqs+=("make")
    if ! command -v pkg-config >/dev/null 2>&1 && ! command -v pkgconf >/dev/null 2>&1; then
        missing_reqs+=("pkg-config (or pkgconf)")
    fi

    if [[ $OPT_UNIFIED -eq 1 ]]; then
        if ! command -v g++ >/dev/null 2>&1 && ! command -v c++ >/dev/null 2>&1; then
            missing_reqs+=("g++ (or c++ compiler)")
        fi
        command -v cmake >/dev/null 2>&1 || missing_reqs+=("cmake")

        _pycfg=""
        for _c in "${PY_BIN}-config" python3-config python3.14-config python3.13-config python3.12-config python3.11-config python3.10-config; do
            if [[ $_c == /* ]]; then
                [[ -x $_c ]] && { _pycfg=$_c; break; }
            elif command -v "$_c" >/dev/null 2>&1; then
                _pycfg=$_c
                break
            fi
        done
        [[ -n $_pycfg ]] || missing_reqs+=("python3-config / python3-dev headers")

        for _c in clang clang-20 clang-19 clang-18 clang-17 clang-16 clang-15 clang-14; do
            if command -v "$_c" >/dev/null 2>&1; then
                clang_bin=$_c
                break
            fi
        done
        if [[ -z $clang_bin ]]; then
            missing_reqs+=("clang (14+ with -target bpf)")
        else
            probe_out="$BUILD_WORK_DIR/.bpf-probe.o"
            rm -f -- "$probe_out"
            if ! printf 'int hearth_bpf_probe(void) { return 0; }\n' | "$clang_bin" -O2 -target bpf -x c -c - -o "$probe_out" >>"$LOG_FILE" 2>&1; then
                missing_reqs+=("$clang_bin (-target bpf compile probe failed)")
            fi
            rm -f -- "$probe_out"
        fi
    fi

    if [[ $OPT_RESCUE -eq 1 && -z $STAGED_RESCUE_DEB ]]; then
        if systemctl list-unit-files docker.service >/dev/null 2>&1; then
            run_as_root /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin systemctl enable --now docker.socket docker.service >>"$LOG_FILE" 2>&1 || true
        fi
        if ! _trusted_docker_bin >/dev/null 2>&1; then
            fail "Debian Live Offline Recovery requires Docker (docker.io), but a trusted docker binary is not available. Install docker.io and re-run ./install-hearthav.sh. Full log: $LOG_FILE"
        fi
        if ! RESCUE_PATH=$(prepare_docker_path); then
            fail "Docker daemon did not become ready for Debian Live Rescue. Check 'sudo systemctl status docker' and $LOG_FILE."
        fi
        local _db_ready=0 _s _e
        for _s in main daily bytecode; do
            for _e in .cld .cvd; do
                if [[ -f "/var/lib/clamav/${_s}${_e}" && -s "/var/lib/clamav/${_s}${_e}" && ! -L "/var/lib/clamav/${_s}${_e}" ]]; then
                    _db_ready=$((_db_ready + 1))
                    break
                fi
            done
        done
        if [[ $_db_ready -lt 3 ]] &&
           ! command -v freshclam >/dev/null 2>&1 &&
           ! systemctl list-unit-files clamav-freshclam.service 2>/dev/null | grep -q 'clamav-freshclam\.service' &&
           ! systemctl list-unit-files clamav-freshclam-once.timer 2>/dev/null | grep -q 'clamav-freshclam-once\.timer'; then
            missing_reqs+=("clamav-freshclam (needed to fetch 3/3 ClamAV threat databases for Rescue)")
        fi
    fi

    if [[ ${#missing_reqs[@]} -gt 0 ]]; then
        local _joined="" _r
        for _r in "${missing_reqs[@]}"; do
            _joined="${_joined:+$_joined, }$_r"
        done
        fail "Missing required build prerequisites after Step 1: ${_joined}. Check $LOG_FILE."
    fi
}

wait_clamav_dbs_cmd='
    priv_bin="$1"
    priv_opt="$2"
    _run_priv() {
        if [ "$priv_bin" = "/usr/bin/run0" ]; then
            "$priv_bin" "--setenv=HEARTH_RUN0_UID=$(id -u)" -- "$@"
        elif [ -n "$priv_opt" ]; then
            "$priv_bin" "$priv_opt" -- "$@"
        else
            "$priv_bin" -- "$@"
        fi
    }
    db_dir=/var/lib/clamav
    start=$(date +%s)
    ran_manual=0
    while true; do
        ready=0
        for s in main daily bytecode; do
            for e in .cld .cvd; do
                if [ -f "$db_dir/${s}${e}" ] && [ -s "$db_dir/${s}${e}" ] && [ ! -L "$db_dir/${s}${e}" ]; then
                    ready=$((ready + 1)); break
                fi
            done
        done
        echo "ClamAV databases ready: $ready/3"
        [ "$ready" -eq 3 ] && exit 0
        elapsed=$(( $(date +%s) - start ))
        if [ "$elapsed" -ge 20 ] && [ "$ran_manual" -eq 0 ]; then
            ran_manual=1
            if ! systemctl is-active --quiet clamav-freshclam.service 2>/dev/null &&
               ! systemctl is-active --quiet clamav-freshclam-once.service 2>/dev/null; then
                if systemctl is-enabled clamav-freshclam-once.timer >/dev/null 2>&1; then
                    echo "Triggering clamav-freshclam-once.service to fetch threat databases..."
                    _run_priv /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin systemctl start clamav-freshclam-once.service || true
                else
                    echo "Running freshclam to fetch threat databases..."
                    _run_priv /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin freshclam || true
                fi
            fi
        fi
        [ "$elapsed" -ge 300 ] && exit 1
        sleep 5
    done
'

begin_install() {
    acquire_outer_lock
    if [[ $IS_INSTALLED -eq 1 ]] && ! verify_desktop_manifest; then
        warn "Existing desktop runtime manifest drift or __pycache__ tampering detected; refreshing cleanly from verified source."
    fi
    INSTALL_STARTED=1
    start_sudo_keepalive
    SERVICE_SNAPSHOT=$("$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_rollback.py" snapshot "$@") ||
        fail "Could not record service settings. Check systemd before retrying."
}

# Publish only after setup has verified the replacement, and seal BEFORE atomic
# replacement so a seal failure leaves the previous sealed cache intact.
cache_rescue() {
    [[ -n $NEW_RESCUE ]] || return 0
    mkdir -p -m 0700 -- "$CACHE_DIR" || return 1
    tighten_committed_cache_dir || return 1
    local staged="" digest=""
    stage_cached_artifact "$NEW_RESCUE" "$CACHE_DIR/HearthAV-Rescue-amd64.deb" 0600 staged digest || return 1
    if ! write_root_seal "rescue_deb" "$staged" "$digest"; then
        rm -f -- "$staged"
        return 1
    fi
    commit_staged_artifact "$staged" "$CACHE_DIR/HearthAV-Rescue-amd64.deb" "$digest" &&
        save_tree_hash rescue_tree_hash rescue-tree.sha256
}

save_tree_hash() {
    local tmp
    tmp=$(mktemp "$BUILD_WORK_DIR/tree.XXXXXXXX") || return 1
    "$1" > "$tmp" && mv -fT -- "$tmp" "$CACHE_DIR/$2"
}

cache_bundle() {
    [[ $USE_CACHED_BUNDLE -eq 0 ]] || return 0
    mkdir -p -m 0700 -- "$CACHE_DIR" || return 1
    tighten_committed_cache_dir || return 1
    local staged="" digest=""
    stage_cached_artifact "$SETUP_BUNDLE" "$CACHE_DIR/HearthAV-Setup.run" 0700 staged digest || return 1
    if ! write_root_seal "setup_bundle" "$staged" "$digest"; then
        rm -f -- "$staged"
        return 1
    fi
    commit_staged_artifact "$staged" "$CACHE_DIR/HearthAV-Setup.run" "$digest" || return 1
    save_tree_hash core_tree_hash core-tree.sha256 || return 1
    if [[ $OPT_RESCUE -eq 1 && -z $EXPLICIT_RESCUE_DEB ]]; then
        save_tree_hash rescue_tree_hash rescue-tree.sha256 || return 1
    fi
}

STAGED_RESCUE_DEB=""
stage_verified_rescue_deb() {
    # Copy and verify any reusable Rescue .deb into private $BUILD_WORK_DIR BEFORE
    # deciding Docker packages or service snapshots so a failed check cleanly falls back.
    STAGED_RESCUE_DEB=""
    [[ $FORCE_REBUILD -eq 0 && -n $LOCAL_RESCUE_DEB ]] || return 0
    local dst="$BUILD_WORK_DIR/HearthAV-Rescue-amd64.deb"
    if ! cp -- "$LOCAL_RESCUE_DEB" "$dst" || ! chmod 0600 -- "$dst"; then
        rm -f -- "$dst"
        [[ -n $EXPLICIT_RESCUE_DEB ]] && fail "Could not stage --rescue-deb into build workspace: $EXPLICIT_RESCUE_DEB"
        LOCAL_RESCUE_DEB=""
        return 0
    fi
    if [[ $LOCAL_RESCUE_DEB == "$CACHE_DIR/HearthAV-Rescue-amd64.deb" ]]; then
        if verify_root_seal "rescue_deb" "$dst" && verify_companion_deb "$dst" "hearthav-rescue"; then
            STAGED_RESCUE_DEB="$dst"
        else
            rm -f -- "$dst"
            LOCAL_RESCUE_DEB=""
        fi
    else
        if verify_companion_deb "$dst" "hearthav-rescue" &&
           [[ $(/usr/bin/dpkg-deb -f "$dst" HearthAV-ISO-SHA256 2>/dev/null) =~ ^[0-9a-f]{64}$ ]]; then
            STAGED_RESCUE_DEB="$dst"
        else
            rm -f -- "$dst"
            fail "Explicit --rescue-deb failed strict verification after copy: $EXPLICIT_RESCUE_DEB"
        fi
    fi
}

run_install_rescue_only() {
    if [[ $CAN_OFFLINE -eq 0 ]]; then
        fail "Debian Live Rescue requires an x86_64 Debian/Ubuntu/Pop!_OS UEFI systemd-boot system (${OFFLINE_REASON:-unsupported})."
    fi
    prepare_log
    write_tui_state "install-rescue"

    make_private_build_workdir
    stage_verified_rescue_deb
    check_free_space_mib "$BUILD_WORK_DIR" 1500 "Debian Live Rescue build"
    if [[ -z $STAGED_RESCUE_DEB ]]; then
        begin_install --docker
    else
        begin_install
    fi

    TUI_ACTIVE=1
    if [[ -t 1 && ${TERM:-} != dumb && $VERBOSE -eq 0 ]]; then
        printf '\033[2J\033[H'
    fi
    tui_update --percent 5 --draw --in-place

    # Step 1: Ensure Docker (when building), build tools, libclamav-dev, and ClamAV threat databases are ready
    local need_pkgs=()
    for p in gcc libc6-dev libclamav-dev libssl-dev clamav-freshclam dpkg-dev make pkg-config python3-dev docker.io; do
        if [[ $p == docker.io ]] && { [[ -n $STAGED_RESCUE_DEB ]] || _trusted_docker_bin >/dev/null 2>&1; }; then
            continue
        fi
        if ! /usr/bin/dpkg-query -W -f='${Status}\n' "$p" 2>/dev/null | grep -qx "install ok installed"; then
            need_pkgs+=("$p")
        fi
    done
    if [[ ${#need_pkgs[@]} -gt 0 ]]; then
        check_free_space_mib "$(_existing_parent_dir /var/cache /)" 500 "system package downloads"
        install_apt_prerequisites "${need_pkgs[@]}"
    fi
    local rescue_path=""
    if [[ -z $STAGED_RESCUE_DEB ]]; then
        check_free_space_mib "$(_existing_parent_dir /var/lib/docker /var/lib /)" 2000 "Debian Live Rescue Docker image"
        run_as_root /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin systemctl enable --now docker.socket docker.service >>"$LOG_FILE" 2>&1 || true
        if ! _trusted_docker_bin >/dev/null 2>&1; then
            fail "Debian Live Rescue requires Docker (docker.io), but a trusted docker binary is not available. Install docker.io and re-run ./install-hearthav.sh --install-rescue."
        fi
        if ! rescue_path=$(prepare_docker_path); then
            fail "Docker daemon did not become ready. Check 'sudo systemctl status docker' and $LOG_FILE."
        fi
    fi
    start_freshclam_updater
    if [[ -z $STAGED_RESCUE_DEB ]]; then
        tui_run --step 0 --pct-start 18 --pct-end 25 \
            --headline "Waiting for FreshClam threat databases (3/3)…" \
            -- /bin/bash -c "$wait_clamav_dbs_cmd" _ "$PRIV_TOOL" "$PRIV_OPT"
    else
        tui_update --step 0 --status ok --detail "using verified local Rescue package" --percent 25 --draw --in-place
    fi

    # Step 2: Build host-matched hearthav-offline companion (Rescue depends on hearthav-offline)
    local existing_core_stage=""
    for cand_core in "$CACHE_DIR/core-stage" "$REPO_ROOT/core-stage"; do
        if [[ -d $cand_core && ! -L $cand_core ]] && "$PY_BIN" -IB -c '
import os, pathlib, sys
sys.path.insert(0, sys.argv[1] + "/src/audit_policy")
sys.path.insert(0, sys.argv[1])
import guard
rep = guard.verify_core(pathlib.Path(sys.argv[2]), os.getuid())
raise SystemExit(0 if rep.get("unified") and not rep.get("failures") else 1)
' "$HEARTH_DIR" "$cand_core" >/dev/null 2>&1; then
            existing_core_stage=$cand_core
            break
        fi
    done
    local off_deb="$BUILD_WORK_DIR/HearthAV-Offline-amd64.deb"
    local off_args=()
    [[ -n $existing_core_stage ]] && off_args+=(--core "$existing_core_stage")
    tui_run --step 1 --pct-start 25 --pct-end 35 \
        --headline "Building host-matched Offline Boot Scanner companion…" \
        -- /usr/bin/env HEARTH_VERBOSE=1 "$PY_BIN" -IB "$HEARTH_DIR/packaging/build-offline.py" "${off_args[@]}" "$off_deb"

    # Step 3: Build (or reuse verified staged) HearthAV-Rescue-amd64.deb
    local rescue_deb="$STAGED_RESCUE_DEB"
    if [[ -n $rescue_deb ]]; then
        tui_update --step 2 --status ok --detail "using verified $(basename "$rescue_deb")" --percent 80 --draw --in-place
    else
        if [[ -z $rescue_path ]]; then
            if ! rescue_path=$(prepare_docker_path); then
                fail "Docker daemon did not become ready. Check 'sudo systemctl status docker' and $LOG_FILE."
            fi
        fi
        local rescue_out="$BUILD_WORK_DIR/rescue-out"
        local rescue_args=(--deb-only)
        [[ -n $existing_core_stage ]] && rescue_args+=(--core "$existing_core_stage")
        [[ $FORCE_REBUILD -eq 1 ]] && rescue_args+=(--refresh)
        tui_run --step 2 --pct-start 35 --pct-end 82 \
            --headline "Building Debian Live Rescue image in Docker (~5 min on first run)…" \
            -- /usr/bin/env PATH="$rescue_path" "$PY_BIN" -IB "$HEARTH_DIR/packaging/build-rescue.py" "${rescue_args[@]}" "$rescue_out"
        rescue_deb="$rescue_out/HearthAV-Rescue-amd64.deb"
        verify_companion_deb "$rescue_deb" "hearthav-rescue" || \
            fail "build-rescue.py output failed strict script-free .deb verification. See $LOG_FILE."
        NEW_RESCUE="$rescue_deb"
    fi

    verify_companion_deb "$off_deb" "hearthav-offline" || \
        fail "HearthAV-Offline-amd64.deb failed strict script-free .deb verification. See $LOG_FILE."
    verify_companion_deb "$rescue_deb" "hearthav-rescue" || \
        fail "HearthAV-Rescue-amd64.deb failed strict script-free .deb verification. See $LOG_FILE."

    # The bundled and source-only paths share one APT + ISO transaction.
    refresh_priv_ticket
    PACKAGES_ATTEMPTED=1
    tui_run --step 3 --pct-start 82 --pct-end 99 \
        --headline "Installing HearthAV Rescue and verifying the bootable ISO…" \
        -- /usr/bin/env HEARTH_NONINTERACTIVE_SUDO=1 HEARTH_VERBOSE=1 "$PY_BIN" -IB -c '
import subprocess, sys
sys.path.insert(0, sys.argv[1] + "/src/setup")
sys.path.insert(0, sys.argv[1])
import setup_desktop
try:
    setup_desktop.install_rescue_only(*sys.argv[2:])
except (OSError, ValueError, subprocess.SubprocessError) as exc:
    sys.exit(str(exc))
' "$HEARTH_DIR" "$off_deb" "$rescue_deb"

    INSTALL_COMMITTED=1
    cache_rescue >>"$LOG_FILE" 2>&1 || warn "Rescue installed, but could not cache the verified package."
    DONE_JSON=$("$PY_BIN" -IB -c '
import json
print(json.dumps({
    "title": "Debian Live Rescue Installed & Verified",
    "tone": "ok",
    "lines": [
        "Verified USB image saved to ~/HearthAV-Rescue/HearthAV-Rescue-amd64.iso with its SHA-256 checksum.",
        "Open HearthAV -> Offline scan and click Refresh to select Debian Live Graphical Scan.",
        "Note: Disable Secure Boot in UEFI firmware if your laptop has Secure Boot enabled.",
    ]
}))
') || DONE_JSON='{"title":"Debian Live Rescue Installed","tone":"ok","lines":[]}'
    tui_update --step 3 --status ok --detail "verified vmlinuz, initrd.img & host.py" \
        --percent 100 --headline "Debian Live Rescue is ready!" --callout-json "$DONE_JSON" --draw --in-place ||
        warn "Rescue installed. Could not display the final summary."
    exit 0
}

# ── Direct CLI Action Routing ────────────────────────────────────────────────
if [[ $ACTION == "uninstall" ]]; then
    run_uninstall 0
elif [[ $ACTION == "purge" ]]; then
    run_uninstall 1
elif [[ $ACTION == "install-rescue" ]]; then
    run_install_rescue_only
fi

# ── Preview-only (--check) ───────────────────────────────────────────────────
if [[ $CHECK_ONLY -eq 1 ]]; then
    write_tui_state "preview"
    CHECK_LINES=()
    if [[ ! -d /run/systemd/system ]]; then
        CHECK_LINES+=("Warning: systemd is not active on this host/container; live installation requires systemd.")
    fi
    if [[ $PKG_FAMILY == apt && ${#MISSING_PKGS[@]} -gt 0 ]]; then
        select_apt_sources
        CHECK_LINES+=("APT distribution archives only (${APT_GET[2]#*=}).")
    fi
    if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
        CHECK_LINES+=("Packages to install (${#MISSING_PKGS[@]}): ${MISSING_PKGS[*]}")
    else
        CHECK_LINES+=("System packages: all required build and runtime packages are installed.")
    fi
    if [[ $OPT_UNIFIED -eq 1 ]]; then
        CHECK_LINES+=("Rust toolchain: $(if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then echo 'cached (root-sealed)'; elif cargo_is_modern; then rustc --version; else echo 'will use a temporary stable toolchain via rustup'; fi)")
    fi
    if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
        CHECK_LINES+=("Installer cache: root-sealed bundle in $CACHE_DIR verified against $SEAL_FILE.")
    elif [[ $BUNDLE_CACHE_SEAL_STATUS == "unsealed" ]]; then
        CHECK_LINES+=("Installer cache: unsealed bundle in $CACHE_DIR (no root seal at $SEAL_FILE) — will ignore and rebuild fresh from source.")
    elif [[ $BUNDLE_CACHE_SEAL_STATUS == "mismatch" ]]; then
        CHECK_LINES+=("Installer cache: root seal mismatch at $SEAL_FILE — rejecting cache and rebuilding fresh from source.")
    fi
    if [[ $RESCUE_CACHE_SEAL_STATUS == "unsealed" ]]; then
        CHECK_LINES+=("Rescue cache: unsealed Rescue .deb in $CACHE_DIR — will rebuild fresh from source.")
    elif [[ $RESCUE_CACHE_SEAL_STATUS == "mismatch" ]]; then
        CHECK_LINES+=("Rescue cache: root seal mismatch for cached Rescue .deb — rejecting and rebuilding fresh.")
    fi
    if [[ $WILL_ACTIVATE_BPF_LSM -eq 1 ]]; then
        CHECK_LINES+=("BPF LSM boot change ($BOOTLOADER): lsm=$TARGET_LSM")
    elif [[ $ENSURE_BPF_LSM_PERSISTED -eq 1 ]]; then
        CHECK_LINES+=("BPF LSM boot check ($BOOTLOADER): will verify lsm=$TARGET_LSM persists across reboots.")
    fi
    if [[ $OPT_UNIFIED -eq 1 && $OPT_GATE -eq 1 && $GATE_DIR_OK -eq 0 ]]; then
        CHECK_LINES+=("HearthGate: will stay off because ~ or ~/Downloads is a symlink or writable by others/a shared group (try: chmod go-w ~/Downloads).")
    fi
    if [[ $OPT_RESCUE -eq 0 && $CAN_OFFLINE -eq 1 ]]; then
        CHECK_LINES+=("Debian Live Offline Recovery: skipped by --no-rescue (barebones recovery is disabled)")
    elif [[ $OPT_RESCUE -eq 1 ]]; then
        CHECK_LINES+=("HearthAV Rescue will be installed and a bootable ISO saved in ~/HearthAV-Rescue/.")
    fi
    CHECK_LINES+=("Preview complete (--check). No changes were made to your computer.")
    CALLOUT_JSON=$("$PY_BIN" -IB -c '
import json, sys
print(json.dumps({"title": "Preview Only (--check)", "tone": "ok", "lines": sys.argv[1:]}))
' "${CHECK_LINES[@]}")
    tui_update --headline "Recommended protection preview — no changes made" --callout-json "$CALLOUT_JSON"
    tui_render --no-activity
    exit 0
fi

# ── Interactive GUI-Options Menu (default when opening without -y) ───────────
write_tui_state "install"
if [[ $AUTO_YES -eq 0 ]]; then
    if [[ ! -t 0 ]] && ! { : </dev/tty; } 2>/dev/null; then
        fail "Standard input is not interactive. Re-run with --yes (-y) to install without prompting."
    fi
    CHOICE_JSON="$WORK_DIR/menu-choice.json"
    MENU_EXTRA_ARGS=()
    MENU_ARMED_TIER=$(detect_armed_protection_tier)
    if [[ $MENU_ARMED_TIER -ge 1 ]]; then
        MENU_CHALLENGE=$("$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_selfprotect.py" challenge) || \
            fail "Could not generate ephemeral confirmation challenge for interactive menu."
        [[ $MENU_CHALLENGE =~ ^HEARTH-[A-Z0-9]{4,}$ ]] || fail "Invalid ephemeral menu challenge."
        MENU_EXTRA_ARGS+=(--challenge "$MENU_CHALLENGE")
    fi
    "$PY_BIN" -IB "$TUI_PY" menu --state "$TUI_STATE" --out "$CHOICE_JSON" "${TUI_FLAGS[@]}" "${MENU_EXTRA_ARGS[@]}"
    CHOSEN_ACTION=$("$PY_BIN" -IB -c 'import json, sys; print(json.load(open(sys.argv[1])).get("action", "quit"))' "$CHOICE_JSON")
    case "$CHOSEN_ACTION" in
        quit)
            printf '\n  No changes were made.\n'
            exit 0
            ;;
        uninstall)
            MENU_CHALLENGE_VERIFIED=1
            run_uninstall 0
            ;;
        purge)
            MENU_CHALLENGE_VERIFIED=1
            run_uninstall 1
            ;;
        install)
            IFS=' ' read -r OPT_UNIFIED OPT_BPF_LSM OPT_GATE OPT_WATCH OPT_ENHANCED \
                OPT_INSPECTOR OPT_QUARANTINE OPT_PAUSE OPT_IMMUNE OPT_RESCUE OPT_DESKTOP < <(
                "$PY_BIN" -IB -c '
import json, sys
opts = json.load(open(sys.argv[1])).get("options", {})
keys = ("unified", "bpf_lsm", "gate", "watch", "enhanced", "inspector", "quarantine", "pause", "immune", "rescue", "desktop")
defaults = [int(x) for x in sys.argv[2:]]
print(" ".join("1" if opts.get(k, bool(d)) else "0" for k, d in zip(keys, defaults)))
' "$CHOICE_JSON" "$OPT_UNIFIED" "$OPT_BPF_LSM" "$OPT_GATE" "$OPT_WATCH" "$OPT_ENHANCED" \
  "$OPT_INSPECTOR" "$OPT_QUARANTINE" "$OPT_PAUSE" "$OPT_IMMUNE" "$OPT_RESCUE" "$OPT_DESKTOP"
            )
            OPT_OFFLINE=$OPT_RESCUE
            write_tui_state "install"
            ;;
        *)
            fail "Unexpected menu action: $CHOSEN_ACTION"
            ;;
    esac
fi

prepare_log

make_private_build_workdir
if [[ $OPT_RESCUE -eq 1 && $USE_CACHED_BUNDLE -eq 0 ]]; then
    stage_verified_rescue_deb
    if [[ -z $STAGED_RESCUE_DEB && $PKG_FAMILY == "apt" ]] && ! _trusted_docker_bin >/dev/null 2>&1; then
        if ! /usr/bin/dpkg-query -W -f='${Status}\n' docker.io 2>/dev/null | grep -qx "install ok installed"; then
            local_has_docker=0
            for _mp in "${MISSING_PKGS[@]}"; do
                [[ $_mp == "docker.io" ]] && local_has_docker=1
            done
            [[ $local_has_docker -eq 0 ]] && MISSING_PKGS+=(docker.io)
        fi
    fi
fi

if [[ $USE_CACHED_BUNDLE -eq 0 ]]; then
    local_need_mib=600
    [[ $OPT_UNIFIED -eq 1 ]] && local_need_mib=$((local_need_mib + 2000))
    [[ $OPT_RESCUE -eq 1 ]]  && local_need_mib=$((local_need_mib + 1200))
    check_free_space_mib "$BUILD_WORK_DIR" "$local_need_mib" "HearthAV local build & staging"
else
    check_free_space_mib "$BUILD_WORK_DIR" 600 "cached HearthAV bundle copy"
fi
if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
    check_free_space_mib "$(_existing_parent_dir /var/cache /)" 500 "system package downloads"
fi
if [[ $OPT_RESCUE -eq 1 && $USE_CACHED_BUNDLE -eq 0 && -z $STAGED_RESCUE_DEB ]]; then
    check_free_space_mib "$(_existing_parent_dir /var/lib/docker /var/lib /)" 2000 "Debian Live Rescue Docker image"
fi

if [[ $OPT_RESCUE -eq 1 && $USE_CACHED_BUNDLE -eq 0 && -z $STAGED_RESCUE_DEB ]]; then
    begin_install --docker
else
    begin_install
fi

# Switch into the live dashboard
TUI_ACTIVE=1
if [[ ${TUI_ALT_SCREEN:-0} -eq 1 ]]; then
    start_tui_session || true
fi
if [[ -t 1 && ${TERM:-} != dumb && $VERBOSE -eq 0 ]]; then
    printf '\033[2J\033[H'
fi
tui_update --percent 4 --headline "Starting HearthAV installation…" --draw --in-place

# Keep existing protection running during builds. The desktop and core
# transactions suspend their own services only after capturing their state.
if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
    if [[ $PKG_FAMILY == "apt" ]]; then
        install_apt_prerequisites "${MISSING_PKGS[@]}"
    elif [[ $PKG_FAMILY == "pacman" ]]; then
        PACKAGES_ATTEMPTED=1
        tui_run --step 0 --pct-start 5 --pct-end 18 \
            --headline "Installing ${#MISSING_PKGS[@]} Linux build & security packages (pacman)…" \
            -- "${PRIV_PREFIX[@]}" /usr/bin/pacman -Sy --needed --noconfirm "${MISSING_PKGS[@]}"
    elif [[ $PKG_FAMILY == "zypper" ]]; then
        PACKAGES_ATTEMPTED=1
        tui_run --step 0 --pct-start 5 --pct-end 18 \
            --headline "Installing ${#MISSING_PKGS[@]} Linux build & security packages (zypper)…" \
            -- "${PRIV_PREFIX[@]}" /usr/bin/zypper --non-interactive install --no-recommends "${MISSING_PKGS[@]}"
    else
        PACKAGES_ATTEMPTED=1
        tui_run --step 0 --pct-start 5 --pct-end 18 \
            --headline "Installing ${#MISSING_PKGS[@]} Linux build & security packages…" \
            -- "${PRIV_PREFIX[@]}" /usr/bin/dnf install -y "${MISSING_PKGS[@]}"
    fi
else
    tui_update --step 0 --status ok --detail "all packages already installed" --percent 18 \
        --activity "All required Linux build and runtime packages are already installed." --draw --in-place
fi

verify_all_requirements_ready

# ── Steps 2–4: Build or reuse verified cache ───────────────────────────────
CORE_BUILT=0
OFFLINE_DEB=""
RESCUE_DEB="$STAGED_RESCUE_DEB"
SETUP_BUNDLE="$BUILD_WORK_DIR/HearthAV-Setup.run"

if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
    cp -- "$CACHE_DIR/HearthAV-Setup.run" "$SETUP_BUNDLE"
    chmod 0700 "$SETUP_BUNDLE"
    if ! verify_cached_artifact "$SETUP_BUNDLE" "$CACHE_DIR/HearthAV-Setup.run.sha256" \
         || ! verify_root_seal "setup_bundle" "$SETUP_BUNDLE" \
         || ! "$PY_BIN" -IB "$HEARTH_DIR/packaging/build-setup.py" --check-source "$SETUP_BUNDLE" >/dev/null 2>&1; then
        rm -f -- "$SETUP_BUNDLE"
        fail "Cached HearthAV-Setup.run failed root-seal or source integrity verification after copy. Re-run with --rebuild."
    fi
    [[ $OPT_UNIFIED -eq 1 ]] && CORE_BUILT=1
    [[ $OPT_OFFLINE -eq 1 ]] && OFFLINE_DEB="embedded"
    [[ $OPT_RESCUE -eq 1 ]]  && RESCUE_DEB="embedded"
    tui_update --step 1 --status skip --detail "reused root-sealed cache"
    if [[ $CORE_BUILT -eq 1 ]]; then
        tui_update --step 2 --status ok --detail "reused verified local core"
    else
        tui_update --step 2 --status skip --detail "unselected"
    fi
    if [[ $OPT_RESCUE -eq 1 ]]; then
        tui_update --step 3 --status ok --detail "reused verified offline & Rescue"
    else
        tui_update --step 3 --status skip --detail "offline recovery disabled"
    fi
    tui_update \
        --percent 68 --headline "Reusing root-sealed local build — ready to install…" \
        --activity "Verified cached bundle in $CACHE_DIR matches root seal ($SEAL_FILE) and repository sources." --draw --in-place
else
    # ── Step 2: Ensure modern Rust toolchain ─────────────────────────────────
    if [[ $OPT_UNIFIED -eq 1 ]]; then
        if cargo_is_modern; then
            tui_update --step 1 --status ok --detail "$(rustc --version | awk '{print $1" "$2}') ready" \
                --percent 28 --activity "Using existing Rust toolchain: $(rustc --version)" --draw --in-place
        else
            # Keep bootstrap downloads and the default compiler selection out of
            # ~/.cargo, shell profiles, or global rustup defaults. Reuse a private
            # 0700 cache under $CACHE_DIR/rust-toolchain only when no Cargo config
            # files exist and all directories pass symlink/ownership/mode checks.
            use_persistent_rust=0
            rust_cache_root="$CACHE_DIR/rust-toolchain"
            rust_cache_up="$rust_cache_root/rustup"
            rust_cache_cargo="$rust_cache_root/cargo"
            if [[ $FORCE_REBUILD -eq 0 ]] && ensure_private_cache_dir; then
                _safe_rust_cache=1
                for _rc_d in "$rust_cache_root" "$rust_cache_up" "$rust_cache_cargo"; do
                    if [[ -e $_rc_d || -L $_rc_d ]]; then
                        _rc_m=$(stat -c '%a' -- "$_rc_d" 2>/dev/null || true)
                        if [[ ! -d $_rc_d || -L $_rc_d || ! -O $_rc_d || $_rc_m != "700" ]]; then
                            _safe_rust_cache=0
                            break
                        fi
                    fi
                done
                if [[ $_safe_rust_cache -eq 1 ]] &&
                   [[ ! -e "$rust_cache_cargo/config" && ! -L "$rust_cache_cargo/config" &&
                      ! -e "$rust_cache_cargo/config.toml" && ! -L "$rust_cache_cargo/config.toml" ]]; then
                    if mkdir -p -m 0700 -- "$rust_cache_root" "$rust_cache_up" "$rust_cache_cargo" 2>/dev/null; then
                        _post_ok=1
                        for _rc_d in "$rust_cache_root" "$rust_cache_up" "$rust_cache_cargo"; do
                            _rc_m=$(stat -c '%a' -- "$_rc_d" 2>/dev/null || true)
                            if [[ ! -d $_rc_d || -L $_rc_d || ! -O $_rc_d || $_rc_m != "700" ]]; then
                                _post_ok=0
                                break
                            fi
                        done
                        if [[ $_post_ok -eq 1 ]]; then
                            export RUSTUP_HOME="$rust_cache_up" CARGO_HOME="$rust_cache_cargo"
                            use_persistent_rust=1
                        fi
                    fi
                fi
            fi
            if [[ $use_persistent_rust -eq 0 ]]; then
                mkdir -p -m 0700 -- "$BUILD_WORK_DIR/rustup" "$BUILD_WORK_DIR/cargo"
                export RUSTUP_HOME="$BUILD_WORK_DIR/rustup" CARGO_HOME="$BUILD_WORK_DIR/cargo"
            fi
            export RUSTUP_TOOLCHAIN=stable
            if command -v rustup >/dev/null 2>&1; then
                tui_run --step 1 --pct-start 21 --pct-end 28 \
                    --headline "Preparing a temporary Rust toolchain…" \
                    -- rustup toolchain install stable --profile minimal --no-self-update
                _rustc_path=$(rustup which rustc 2>/dev/null || true)
                rust_bin_dir=""
                if [[ -n $_rustc_path && $_rustc_path == /* ]]; then
                    rust_bin_dir=$(dirname -- "$_rustc_path")
                fi
                if [[ -n $rust_bin_dir && $rust_bin_dir == /* && -d $rust_bin_dir && ! -L $rust_bin_dir ]]; then
                    export PATH="$rust_bin_dir:$PATH"
                else
                    export PATH="$RUSTUP_HOME/toolchains/stable-$RUST_TARGET/bin:$PATH"
                fi
            else
                RUSTUP_INIT_SH="$BUILD_WORK_DIR/rustup-init.sh"
                tui_run --step 1 --pct-start 21 --pct-end 28 \
                    --headline "Preparing a temporary Rust toolchain…" \
                    -- /bin/bash -c '
                        set -euo pipefail
                        out="$1"
                        py_bin="$2"
                        hearth_dir="$3"
                        CURL_HOME=/nonexistent curl -q --proto "=https" --tlsv1.3 -fsSL -o "$out" https://sh.rustup.rs || \
                            CURL_HOME=/nonexistent curl -q --proto "=https" --tlsv1.2 -fsSL -o "$out" https://sh.rustup.rs
                        "$py_bin" -IB "$hearth_dir/src/setup/setup_selfprotect.py" verify-bootstrap --script "$out"
                        /bin/sh "$out" -y --profile minimal --default-toolchain stable --no-modify-path
                    ' _ "$RUSTUP_INIT_SH" "$PY_BIN" "$HEARTH_DIR"
                export PATH="$CARGO_HOME/bin:$PATH"
            fi
            cargo_is_modern || fail "The Unified Core needs Rust 1.85 or newer. Check $LOG_FILE."
        fi
    else
        tui_update --step 1 --status skip --detail "not required" --percent 28 --draw --in-place
    fi

    # ── Step 3: Build Unified eBPF/Rust Core (battery-governed + incremental cache) ─
    CORE_STAGE="$BUILD_WORK_DIR/core-stage"
    BUILD_TMP="$BUILD_WORK_DIR/tmp"
    mkdir -p -m 0700 -- "$BUILD_TMP"
    if [[ $OPT_UNIFIED -eq 1 ]]; then
        BAT_JOBS=4
        BAT_NICE=0
        read -r BAT_JOBS BAT_NICE < <(
            "$PY_BIN" -IB "$HEARTH_DIR/src/setup/setup_platform.py" battery 2>/dev/null | \
            "$PY_BIN" -IB -c 'import json, sys; d = json.load(sys.stdin); print(d.get("cargo_jobs", 4), d.get("nice", 0))' 2>/dev/null || echo "4 0"
        )
        [[ $BAT_JOBS =~ ^[0-9]+$ ]] && (( 10#$BAT_JOBS >= 1 )) || BAT_JOBS=4
        [[ $BAT_NICE =~ ^[0-9]+$ ]] || BAT_NICE=0
        INC_CARGO_CACHE=""
        if [[ $FORCE_REBUILD -eq 0 && -d $CACHE_DIR && ! -L $CACHE_DIR && -O $CACHE_DIR ]]; then
            mkdir -p -m 0700 -- "$CACHE_DIR/cargo-target" 2>/dev/null && INC_CARGO_CACHE="$CACHE_DIR/cargo-target"
        fi
        # Failing a requested build must not silently replace a working core
        # with a scanner-only installation. Keep Cargo's temp target on disk via TMPDIR.
        tui_run --step 2 --pct-start 29 --pct-end 52 \
            --headline "Compiling Unified eBPF/Rust Defense Core (battery-paced, -j$BAT_JOBS)…" \
            -- /usr/bin/env TMPDIR="$BUILD_TMP" CARGO_BUILD_JOBS="$BAT_JOBS" HEARTH_CARGO_CACHE="$INC_CARGO_CACHE" \
               /usr/bin/nice -n "$BAT_NICE" /bin/bash -c '"$4" -IB "$1/packaging/build-core.py" --fetch-only --target "$3" && "$4" -IB "$1/packaging/build-core.py" --unified "$2"' _ "$HEARTH_DIR" "$CORE_STAGE" "$RUST_TARGET" "$PY_BIN"
        CORE_BUILT=1
        tui_update --step 2 --status ok --detail "hearthd + hearth-ctl + scan worker" --percent 52 --draw --in-place
    else
        tui_update --step 2 --status skip --detail "unselected" --percent 52 --draw --in-place
    fi

    # ── Step 4: Build Debian Live Offline Recovery (Companion + Rescue) & Setup Bundle
    if [[ $OPT_RESCUE -eq 1 ]]; then
        OFFLINE_TARGET="$BUILD_WORK_DIR/HearthAV-Offline-amd64.deb"
        OFFLINE_ARGS=()
        [[ $CORE_BUILT -eq 1 ]] && OFFLINE_ARGS+=(--core "$CORE_STAGE")
        tui_run --step 3 --pct-start 53 --pct-end 58 \
            --headline "Building host-matched Offline Boot Scanner companion…" \
            -- /usr/bin/env HEARTH_VERBOSE=1 "$PY_BIN" -IB "$HEARTH_DIR/packaging/build-offline.py" "${OFFLINE_ARGS[@]}" "$OFFLINE_TARGET"
        OFFLINE_DEB=$OFFLINE_TARGET
        verify_companion_deb "$OFFLINE_DEB" "hearthav-offline" || \
            fail "HearthAV-Offline-amd64.deb failed strict script-free .deb verification. Check $LOG_FILE."

        if [[ -n $RESCUE_DEB ]]; then
            tui_update --activity "Reusing verified local Debian Live Rescue image: $(basename "$RESCUE_DEB")" --percent 64 --draw --in-place
        else
            if ! _trusted_docker_bin >/dev/null 2>&1; then
                fail "Debian Live Offline Recovery requires Docker (docker.io), but a trusted docker binary is not available. Install docker.io and re-run ./install-hearthav.sh. Full log: $LOG_FILE"
            fi
            tui_run --step 3 --pct-start 58 --pct-end 60 \
                --headline "Waiting for FreshClam threat databases before building Debian Live Rescue…" \
                -- /bin/bash -c "$wait_clamav_dbs_cmd" _ "$PRIV_TOOL" "$PRIV_OPT"
            RESCUE_OUT="$BUILD_WORK_DIR/rescue-out"
            RESCUE_ARGS=(--deb-only)
            [[ $CORE_BUILT -eq 1 ]] && RESCUE_ARGS+=(--core "$CORE_STAGE")
            [[ $FORCE_REBUILD -eq 1 ]] && RESCUE_ARGS+=(--refresh)
            if [[ -z $RESCUE_PATH ]]; then
                RESCUE_PATH=$(prepare_docker_path) || \
                    fail "Docker daemon did not become ready for Debian Live Rescue. Check 'sudo systemctl status docker' and $LOG_FILE."
            fi
            tui_run --step 3 --pct-start 60 --pct-end 68 \
                --headline "Building Debian Live Rescue image in Docker (~5 min on first run)…" \
                -- /usr/bin/env PATH="$RESCUE_PATH" "$PY_BIN" -IB "$HEARTH_DIR/packaging/build-rescue.py" "${RESCUE_ARGS[@]}" "$RESCUE_OUT"
            [[ -f "$RESCUE_OUT/HearthAV-Rescue-amd64.deb" ]] || \
                fail "build-rescue.py finished without producing HearthAV-Rescue-amd64.deb. Check $LOG_FILE."
            RESCUE_DEB="$RESCUE_OUT/HearthAV-Rescue-amd64.deb"
            verify_companion_deb "$RESCUE_DEB" "hearthav-rescue" || \
                fail "build-rescue.py output failed strict script-free .deb verification. Check $LOG_FILE."
            NEW_RESCUE="$RESCUE_DEB"
        fi
    else
        OFFLINE_DEB=""
        RESCUE_DEB=""
    fi

    BUILD_SETUP_ARGS=()
    [[ $CORE_BUILT -eq 1 ]] && BUILD_SETUP_ARGS+=(--core "$CORE_STAGE")
    [[ -n $OFFLINE_DEB ]]   && BUILD_SETUP_ARGS+=(--offline "$OFFLINE_DEB")
    [[ -n $RESCUE_DEB ]]    && BUILD_SETUP_ARGS+=(--rescue "$RESCUE_DEB")

    tui_run --step 3 --pct-start 68 --pct-end 72 \
        --headline "Packaging verified local HearthAV installer bundle…" \
        -- "$PY_BIN" -IB "$HEARTH_DIR/packaging/build-setup.py" "${BUILD_SETUP_ARGS[@]}" "$SETUP_BUNDLE"

    if [[ $OPT_RESCUE -eq 1 ]]; then
        tui_update --step 3 --status ok --detail "Debian Live Rescue bundled" --percent 72 --draw --in-place
    else
        tui_update --step 3 --status skip --detail "offline recovery disabled" --percent 72 --draw --in-place
    fi
fi

# ── Step 5: Install and verify while the previous installation is recoverable.
if [[ ! -e "$HOME/Downloads" && ! -L "$HOME/Downloads" ]]; then
    mkdir -m 0755 -- "$HOME/Downloads"
    DOWNLOADS_CREATED=$(stat -c '%d:%i' -- "$HOME/Downloads")
    tui_update --activity "Created ~/Downloads for download scanning and HearthGate." --draw --in-place
fi

SETUP_ARGS=()
[[ $OPT_ENHANCED -eq 1 ]]   && SETUP_ARGS+=(--enhanced)         || SETUP_ARGS+=(--no-enhanced)
[[ $OPT_INSPECTOR -eq 1 ]]  && SETUP_ARGS+=(--inspector)        || SETUP_ARGS+=(--no-inspector)
[[ $OPT_QUARANTINE -eq 1 ]] && SETUP_ARGS+=(--auto-quarantine)  || SETUP_ARGS+=(--no-auto-quarantine)
[[ $OPT_PAUSE -eq 1 ]]      && SETUP_ARGS+=(--pause-process)    || SETUP_ARGS+=(--no-pause-process)
[[ $OPT_IMMUNE -eq 1 ]]     && SETUP_ARGS+=(--immune-heal)      || SETUP_ARGS+=(--no-immune-heal)
[[ $OPT_DESKTOP -eq 1 ]]    && SETUP_ARGS+=(--desktop-shortcut) || SETUP_ARGS+=(--no-desktop-shortcut)
[[ $OPT_WATCH -eq 1 ]]      && SETUP_ARGS+=(--autostart)        || SETUP_ARGS+=(--no-autostart)
SETUP_ARGS+=(--desktop-theme "$TUI_THEME")

EFFECTIVE_GATE="off"
GATE_SKIPPED_WARNING=""
if [[ $CORE_BUILT -eq 1 ]]; then
    SETUP_ARGS+=(--unified --wall "$BEST_WALL")
    if [[ $OPT_GATE -eq 1 ]]; then
        if gate_dir_eligible; then
            EFFECTIVE_GATE="enforce"
        else
            GATE_SKIPPED_WARNING="HearthGate was left off because ~ or ~/Downloads is a symlink or writable by others/a shared group. Fix permissions (for example: chmod go-w ~/Downloads) and re-run ./install-hearthav.sh."
            printf 'Warning: %s\n' "$GATE_SKIPPED_WARNING" >>"$LOG_FILE" 2>/dev/null || true
            tui_update --activity "Warning: $GATE_SKIPPED_WARNING" --draw --in-place || true
        fi
    fi
    SETUP_ARGS+=(--gate "$EFFECTIVE_GATE")
elif [[ $OPT_WATCH -eq 1 ]]; then
    SETUP_ARGS+=(--no-unified)
else
    SETUP_ARGS+=(--scanner-only)
fi

if [[ $OPT_RESCUE -eq 1 && -n $RESCUE_DEB ]]; then
    SETUP_ARGS+=(--offline --rescue)
else
    SETUP_ARGS+=(--no-offline --no-rescue)
fi

PACKAGES_ATTEMPTED=1
SETUP_ENV=(HEARTH_VERBOSE=1 HEARTH_SOURCE_INSTALL=1 "HEARTH_RESULT=$WORK_DIR/installed")
if [[ $IS_INSTALLED -eq 1 ]]; then
    issue_installer_maintenance_lease "update" && verify_installer_maintenance_lease "update" ||
        fail "Could not establish verified CLOCK_BOOTTIME maintenance lease for update."
fi
# In GUI mode (when an active display exists), do NOT pre-issue a 120s lease before opening the
# interactive window (Polkit pkexec enforces fresh interactive auth when the user clicks Install).
# In terminal mode — including headless `--gui` fallback (RC-56) — issue a fresh root-signed lease
# right before setup_core runs.
if [[ $USE_GUI -eq 1 && ( -n ${DISPLAY:-} || -n ${WAYLAND_DISPLAY:-} ) ]]; then
    tui_update --step 4 --status running --headline "Opening graphical HearthAV setup window…" --percent 75 --draw --in-place
    run_install_step /usr/bin/env "${SETUP_ENV[@]}" /bin/sh "$SETUP_BUNDLE" "${SETUP_ARGS[@]}" >>"$LOG_FILE" 2>&1
else
    refresh_priv_ticket
    if [[ $SUDO_AUTHED -eq 1 && -e "$SEAL_DIR/lease.key" ]] &&
       [[ $IS_INSTALLED -eq 1 || -e /etc/hearthd/desktop.json ]]; then
        CORE_UPDATE_LEASE="$WORK_DIR/core-maintenance.lease"
        issue_installer_maintenance_lease "update" "$CORE_UPDATE_LEASE" ||
            fail "Could not issue privileged maintenance lease for Unified Core update."
        SETUP_ENV+=("HEARTH_MAINTENANCE_LEASE=$CORE_UPDATE_LEASE")
    fi
    tui_run --step 4 --pct-start 72 --pct-end 94 \
        --headline "Installing and verifying HearthAV, services and selected protections…" \
        -- /usr/bin/env "${SETUP_ENV[@]}" HEARTH_NONINTERACTIVE_SUDO=1 "HEARTH_CHIME_FILE=$WORK_DIR/chime" /bin/sh "$SETUP_BUNDLE" --terminal --yes "${SETUP_ARGS[@]}"
fi

# ── Step 6: The bundle verifies the selected services and files before it
# releases its backups. Never declare an already committed install failed
# because an optional cache, boot helper or final screen could not be saved.
INSTALL_COMMITTED=1
if [[ ! -f "$WORK_DIR/installed" || -L "$WORK_DIR/installed" ]] ||
   ! grep -qxE '[01]( [01]){8} [012]' "$WORK_DIR/installed"; then
    warn "Setup finished without reporting the final options. Skipping cache and boot changes. See $LOG_FILE."
    exit 0
fi
read -r CORE_BUILT OPT_WATCH OPT_RESCUE OPT_DESKTOP OPT_ENHANCED OPT_INSPECTOR OPT_QUARANTINE OPT_PAUSE OPT_IMMUNE GATE_MODE < "$WORK_DIR/installed"
case "$GATE_MODE" in
    1) EFFECTIVE_GATE=enforce ;;
    2) EFFECTIVE_GATE=shadow ;;
    *) EFFECTIVE_GATE=off ;;
esac
tui_update --step 4 --status ok --percent 94 --detail "installation verified" || true
DONE_LINES=()
STEP6_STATUS="ok"
STEP6_DETAIL="post-install checks passed"
DONE_TITLE="HearthAV $VERSION installed"
DONE_TONE="ok"

post_install_warning() {
    warn "$1"
    STEP6_STATUS="warn"
    DONE_TONE="warn"
    STEP6_DETAIL="installed with warnings"
    DONE_LINES+=("$1")
}

if [[ -n $GATE_SKIPPED_WARNING && $CORE_BUILT -eq 1 && $EFFECTIVE_GATE == "off" ]]; then
    post_install_warning "$GATE_SKIPPED_WARNING"
fi

cache_rescue >>"$LOG_FILE" 2>&1 || post_install_warning "Could not cache the verified Rescue package."
CACHE_READY=1
if ! cache_bundle >>"$LOG_FILE" 2>&1; then
    CACHE_READY=0
    post_install_warning "Could not cache the verified setup bundle."
fi
seal_desktop_generation >>"$LOG_FILE" 2>&1 || post_install_warning "Could not seal desktop runtime manifest and generation receipt."
if [[ $CORE_BUILT -eq 1 && $WANT_SYSCTL -eq 1 && -f "$HEARTH_DIR/system/90-hearthav-quiet-shield.conf" && -d /etc/sysctl.d ]]; then
    if [[ ! -e /etc/sysctl.d/90-hearthav-quiet-shield.conf ]] || (
        [[ -f /etc/sysctl.d/90-hearthav-quiet-shield.conf && ! -L /etc/sysctl.d/90-hearthav-quiet-shield.conf ]] &&
        grep -qE '^# (Managed by HearthAV Quiet Shield|HearthAV Quiet Shield \(Phase 1\))' /etc/sysctl.d/90-hearthav-quiet-shield.conf 2>/dev/null
    ); then
        run_as_root /bin/bash -c '
            src=$1 dst=/etc/sysctl.d/90-hearthav-quiet-shield.conf
            [ -f "$src" ] && [ ! -L "$src" ] && [ -d /etc/sysctl.d ] && [ ! -L /etc/sysctl.d ] || exit 1
            [ ! -L "$dst" ] || exit 1
            if [ -f "$dst" ] && cmp -s -- "$src" "$dst"; then exit 0; fi
            install -o 0 -g 0 -m 0644 -- "$src" "$dst" || exit 1
            if command -v sysctl >/dev/null 2>&1; then
                sysctl -p "$dst" >/dev/null 2>&1 || true
            fi
        ' _ "$HEARTH_DIR/system/90-hearthav-quiet-shield.conf" >>"$LOG_FILE" 2>&1 ||
            post_install_warning "Could not install Quiet Shield sysctl drop-in (/etc/sysctl.d/90-hearthav-quiet-shield.conf)."
    fi
elif [[ $CORE_BUILT -eq 1 && $WANT_SYSCTL -eq 0 && -f /etc/sysctl.d/90-hearthav-quiet-shield.conf && ! -L /etc/sysctl.d/90-hearthav-quiet-shield.conf ]] &&
    grep -qE '^# (Managed by HearthAV Quiet Shield|HearthAV Quiet Shield \(Phase 1\))' /etc/sysctl.d/90-hearthav-quiet-shield.conf 2>/dev/null; then
    run_as_root rm -f -- /etc/sysctl.d/90-hearthav-quiet-shield.conf >>"$LOG_FILE" 2>&1 || true
fi
if [[ -f "$HEARTH_DIR/system/org.hearthav.authority.policy" && ! -L "$HEARTH_DIR/system/org.hearthav.authority.policy" && -d /usr/share/polkit-1/actions ]]; then
    run_as_root /bin/bash -c '
        src=$1 dst=/usr/share/polkit-1/actions/org.hearthav.authority.policy
        [ -f "$src" ] && [ ! -L "$src" ] && [ -d /usr/share/polkit-1/actions ] && [ ! -L /usr/share/polkit-1/actions ] || exit 1
        [ ! -L "$dst" ] || exit 1
        if [ -f "$dst" ] && cmp -s -- "$src" "$dst"; then exit 0; fi
        install -o 0 -g 0 -m 0644 -- "$src" "$dst" || exit 1
    ' _ "$HEARTH_DIR/system/org.hearthav.authority.policy" >>"$LOG_FILE" 2>&1 ||
        post_install_warning "Could not install Silent Silicon Polkit authority policy (/usr/share/polkit-1/actions/org.hearthav.authority.policy)."
fi
clear_post_reboot_helper || post_install_warning "Could not remove the earlier activation helper."
if [[ $WILL_ACTIVATE_BPF_LSM -eq 1 && $CORE_BUILT -eq 1 ]]; then
    enable_bpf_lsm_boot || true
    if [[ $BPF_LSM_CONFIGURED_NOW -eq 1 ]]; then
        DONE_TITLE="Reboot Once to Activate BPF LSM & HearthWall"
        DONE_TONE="warn"
        DONE_LINES+=("BPF LSM is configured in $BOOTLOADER.")
        if [[ $CACHE_READY == 1 ]] && schedule_post_reboot_hearthwall; then
            DONE_LINES+=(
                "Restart and sign in to finish enabling HearthWall."
                "Manual activation after reboot: bash \"$AUTOSTART_SCRIPT\""
            )
        else
            post_install_warning "Could not schedule activation. Re-run ./install-hearthav.sh after reboot."
        fi
        [[ -n $BPF_LSM_UNDO_CMD ]] && DONE_LINES+=("Revert boot setting anytime: $BPF_LSM_UNDO_CMD")
    else
        post_install_warning "BPF LSM activation did not finish. Check $LOG_FILE before retrying."
    fi
elif [[ $ENSURE_BPF_LSM_PERSISTED -eq 1 && $CORE_BUILT -eq 1 ]]; then
    enable_bpf_lsm_boot || true
    if [[ $BPF_LSM_CONFIGURED_NOW -ne 1 ]]; then
        post_install_warning "BPF LSM is active now, but could not be verified in $BOOTLOADER for future reboots. Check $LOG_FILE before rebooting."
    elif [[ $BPF_LSM_UPDATED_NOW -eq 1 ]]; then
        DONE_LINES+=("Re-persisted BPF LSM in $BOOTLOADER so protection survives reboots.")
        [[ -n $BPF_LSM_UNDO_CMD ]] && DONE_LINES+=("Revert boot setting anytime: $BPF_LSM_UNDO_CMD")
    fi
    DONE_LINES+=("Open HearthAV from Applications or run 'hearthav gui'.")
else
    DONE_LINES+=("Open HearthAV from Applications or run 'hearthav gui'.")
fi
if [[ $OPT_WATCH -eq 0 ]]; then
    DONE_LINES+=("Background checks are off. Start scans manually in HearthAV.")
fi
if [[ $OPT_RESCUE -eq 1 ]]; then
    DONE_LINES+=("Verified Rescue ISO and checksum saved in ~/HearthAV-Rescue/ (HearthAV-Rescue-amd64.iso).")
fi
DONE_LINES+=("Uninstall with ./install-hearthav.sh --uninstall")
if [[ $OPT_INSPECTOR -eq 1 && ${XDG_SESSION_TYPE:-} == "wayland" && ${XDG_CURRENT_DESKTOP:-} == *GNOME* ]]; then
    DONE_LINES+=("GNOME Wayland: sign out and back in once to activate Bash Inspector.")
fi

CALLOUT_JSON=$("$PY_BIN" -IB -c '
import json, sys
print(json.dumps({"title": sys.argv[1], "tone": sys.argv[2], "lines": sys.argv[3:]}))
' "$DONE_TITLE" "$DONE_TONE" "${DONE_LINES[@]}") || CALLOUT_JSON='{"title":"HearthAV installed","tone":"ok","lines":[]}'

CHIME_FLAGS=()
if [[ $STEP6_STATUS == "ok" && -f "$WORK_DIR/chime" && ! -L "$WORK_DIR/chime" && -O "$WORK_DIR/chime" ]] &&
   grep -qx "install-ready" "$WORK_DIR/chime" 2>/dev/null; then
    CHIME_FLAGS=(--play-chime)
fi

APP_BIN="$APP_DIR/hearthav"
FINISH_DRAW=(--draw --in-place)
CONFIRM_CHIME=()
if [[ $USE_GUI -eq 0 && $NO_LAUNCH -eq 0 && $AUTO_YES -eq 0 && -x $APP_BIN &&
      ( -n ${DISPLAY:-} || -n ${WAYLAND_DISPLAY:-} ) ]] && { [[ -t 0 ]] || { : </dev/tty; } 2>/dev/null; }; then
    # The interactive question keeps the final result on screen through resizes.
    FINISH_DRAW=()
    CONFIRM_CHIME=("${CHIME_FLAGS[@]}")
else
    FINISH_DRAW+=("${CHIME_FLAGS[@]}")
fi
print_support_callout() {
    local osc8=0 b="${C_BOLD:-}" r="${C_RESET:-}"
    if [[ -t 1 && -n ${TERM:-} && ${TERM:-} != dumb && ${TERM:-} != linux && -z ${NO_COLOR:-} && ${ASCII_ONLY:-0} -eq 0 ]]; then
        osc8=1
    fi
    _osc8_pair() {
        local label=$1 url=$2
        if [[ $osc8 -eq 1 ]]; then
            printf '      \033]8;;%s\033\\%s\033]8;;\033\\: \033]8;;%s\033\\%s\033]8;;\033\\\n' "$url" "$label" "$url" "$url"
        else
            printf '      %s: %s\n' "$label" "$url"
        fi
    }
    printf '\n%sWays to give%s\n' "$b" "$r"
    printf '%s\n' 'HearthAV is free, open-source Linux security built for everyone. If it helps protect your computer, please consider giving back:'
    printf '%s\n' '  - Support HearthAV development:'
    _osc8_pair 'GitHub Sponsors' 'https://github.com/sponsors/Adri6336'
    _osc8_pair 'Buy Me a Coffee' 'https://buymeacoffee.com/spacecowgoesmoo'
    _osc8_pair 'Cash App ($TechPriest49)' 'https://cash.app/$TechPriest49'
    printf '%s\n' '  - Support victims of abuse and violation:'
    _osc8_pair 'Donate directly to RAINN' 'https://give.rainn.org/donate'
    printf '\n'
}

tui_update --step 5 --status "$STEP6_STATUS" --detail "$STEP6_DETAIL" --percent 100 \
    --headline "HearthAV installation complete" \
    --callout-json "$CALLOUT_JSON" "${FINISH_DRAW[@]}" || warn "HearthAV installed. Could not display the final summary."

if [[ ${#FINISH_DRAW[@]} -eq 0 ]] && tui_confirm open "${CONFIRM_CHIME[@]}"; then
    nohup "$PY_BIN" -IB "$APP_BIN" gui </dev/null >/dev/null 2>&1 &
    printf '  %s✓ HearthAV is opening!%s\n' "$C_GREEN" "$C_RESET"
fi
print_support_callout
