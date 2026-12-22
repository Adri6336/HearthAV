#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# HearthAV One-Command Source Installer, Updater & Uninstaller
#
# Build HearthAV from this checkout with a responsive terminal menu.
set -euo pipefail
umask 022

# Ensure sbin directories are on PATH for Debian/minimal RHEL unprivileged users
# so update-grub, grub2-mkconfig, grubby, kernelstub, and nft are always discovered.
case ":${PATH:-}:" in
    *:/usr/sbin:*) ;;
    *) PATH="${PATH:+$PATH:}/usr/sbin" ;;
esac
case ":${PATH:-}:" in
    *:/sbin:*) ;;
    *) PATH="${PATH:+$PATH:}/sbin" ;;
esac
export PATH

REPO_ROOT=$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
HEARTH_DIR="$REPO_ROOT/HearthAV"
TUI_PY="$HEARTH_DIR/installer_tui.py"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/hearthav-installer"
SEAL_DIR="/var/lib/hearthav-installer-seal"
SEAL_FILE="$SEAL_DIR/uid-$(id -u).sha256"
LOG_DIR="${XDG_STATE_HOME:-$HOME/.local/state}/hearthav-desktop"
LOG_FILE="$LOG_DIR/install.log"
APP_DIR="$HOME/.local/share/hearthav-desktop"

# ── Fallback formatting (used only for early errors / tty prompts) ───────────
if [[ -t 1 && ${TERM:-} != dumb && -z ${NO_COLOR:-} ]]; then
    C_BOLD=$'\033[1m'
    C_DIM=$'\033[2m'
    C_CYAN=$'\033[1;36m'
    C_GREEN=$'\033[1;32m'
    C_YELLOW=$'\033[1;33m'
    C_RED=$'\033[1;31m'
    C_RESET=$'\033[0m'
else
    C_BOLD="" C_DIM="" C_CYAN="" C_GREEN="" C_YELLOW="" C_RED="" C_RESET=""
fi

fail() { printf '%s✗ %s%s\n' "$C_RED" "$*" "$C_RESET" >&2; exit 1; }
warn() { printf '%s! %s%s\n' "$C_YELLOW" "$*" "$C_RESET" >&2; }

# Reliable TTY prompt helper — prefers interactive stdin, falls back to /dev/tty so y/n never hangs.
read_tty() {
    local prompt=$1 reply=""
    # Callers capture stdout for the reply. Keep the prompt visible.
    printf '%s' "$prompt" >&2
    if [[ -t 0 ]]; then
        IFS= read -r reply || reply=""
    elif [[ -r /dev/tty ]]; then
        IFS= read -r reply < /dev/tty || reply=""
    fi
    printf '%s' "$reply"
}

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
  --immune-heal      Opt into HearthImmune baseline & recovery (opt-in by default).
  --no-rescue        Skip offline recovery completely (barebones recovery is disabled).
  --with-rescue      Explicitly enable Debian Live Offline Recovery (enabled by default
                     on supported UEFI systemd-boot Debian/Ubuntu/Pop!_OS systems).
  --no-bpf-lsm       Do not update bootloader settings (kernelstub / GRUB) for BPF LSM.
  --skip-core        Skip compiling the Rust/eBPF Unified Core.
  --rebuild          Ignore ~/.cache/hearthav-installer (and local Rescue .deb) and
                     rebuild everything fresh (passes --refresh to build-rescue.py).
  --verbose          Stream full raw build/package output instead of the compact box.
  --ascii            Use plain ASCII characters instead of Unicode block art.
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
WANT_ENHANCED=0
WANT_IMMUNE=0
ENABLE_BPF_LSM=1
SKIP_CORE=0
FORCE_REBUILD=0
VERBOSE=0
ASCII_ONLY=0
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
        --immune-heal)            WANT_IMMUNE=1 ;;
        --with-rescue)            WANT_RESCUE=1 ;;
        --no-rescue)              WANT_RESCUE=0 ;;
        --no-bpf-lsm)             ENABLE_BPF_LSM=0 ;;
        --skip-core)              SKIP_CORE=1 ;;
        --rebuild)                FORCE_REBUILD=1 ;;
        --verbose)                VERBOSE=1 ;;
        --ascii)                  ASCII_ONLY=1 ;;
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

if [[ $EUID -eq 0 ]]; then
    fail "Please run ./install-hearthav.sh as your regular user (without sudo). It will ask for your password only when needed."
fi

if [[ ! -f "$HEARTH_DIR/setup_desktop.py" || ! -f "$HEARTH_DIR/setup_apt.py" ||
      ! -f "$HEARTH_DIR/build-setup.py" || ! -f "$HEARTH_DIR/rescue_iso.py" || ! -f "$TUI_PY" ]]; then
    fail "Could not find HearthAV source files under $HEARTH_DIR. Run this script from the cloned HearthAV repository."
fi

if [[ ! -r /etc/os-release ]]; then
    fail "Could not detect your Linux distribution (/etc/os-release is missing)."
fi

# ── Cleanup trap (temp build folder + apt stage + sudo keep-alive + cursor) ──
WORK_DIR=""
BUILD_WORK_DIR=""
APT_DEB_STAGE=""
SUDO_KEEPALIVE_PID=""
SUDO_AUTHED=0
QUIESCED_SERVICES=0
INSTALL_COMMITTED=0
WAS_ACTIVE_DESKTOP=0
WAS_ACTIVE_HEARTHD=0
WAS_ACTIVE_GATE=0

cleanup() {
    local rc=$?
    if [[ -t 1 && ${TERM:-} != dumb ]]; then
        printf '\033[?25h' 2>/dev/null || true
    fi
    if [[ $QUIESCED_SERVICES -eq 1 && $INSTALL_COMMITTED -eq 0 && $rc -ne 0 ]]; then
        warn "Installation stopped after pausing previously running HearthAV services (desktop=$WAS_ACTIVE_DESKTOP, hearthd=$WAS_ACTIVE_HEARTHD, hearth-gate=$WAS_ACTIVE_GATE). See $LOG_FILE."
        # If no destructive changes were committed and the previous units are intact, leave clear guidance.
        if [[ $WAS_ACTIVE_HEARTHD -eq 1 ]] && systemctl list-unit-files hearthd.service >/dev/null 2>&1; then
            sudo -n systemctl start hearthd.service >>"$LOG_FILE" 2>&1 || true
        fi
        if [[ $WAS_ACTIVE_GATE -eq 1 ]] && systemctl list-unit-files hearth-gate.service >/dev/null 2>&1; then
            sudo -n systemctl start hearth-gate.service >>"$LOG_FILE" 2>&1 || true
        fi
        if [[ $WAS_ACTIVE_DESKTOP -eq 1 ]] && [[ -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/hearthav-desktop.service" || -f "$HOME/.config/systemd/user/hearthav-desktop.service" ]]; then
            systemctl --user start hearthav-desktop.service >>"$LOG_FILE" 2>&1 || true
        fi
    fi
    if [[ -n $SUDO_KEEPALIVE_PID ]]; then
        kill "$SUDO_KEEPALIVE_PID" 2>/dev/null || true
    fi
    if [[ $SUDO_AUTHED -eq 1 ]] && command -v sudo >/dev/null 2>&1; then
        sudo -k 2>/dev/null || true
    fi
    if [[ -n $APT_DEB_STAGE && -d $APT_DEB_STAGE ]]; then
        rm -rf -- "$APT_DEB_STAGE"
    fi
    if [[ -n $BUILD_WORK_DIR && -d $BUILD_WORK_DIR ]]; then
        rm -rf -- "$BUILD_WORK_DIR"
    fi
    if [[ -n $WORK_DIR && -d $WORK_DIR ]]; then
        rm -rf -- "$WORK_DIR"
    fi
}
trap cleanup EXIT

# ── Detect Linux distribution, active Python >= 3.10 & system capabilities ───
OS_ID=""
OS_ID_LIKE=""
OS_PRETTY="Linux"
OS_VERSION_ID=""
OS_VARIANT_ID=""
while IFS='=' read -r k v; do
    v=${v#\"}; v=${v%\"}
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
    pop|ubuntu|debian|linuxmint|elementary|zorin|kali|neon)
        PKG_FAMILY="apt" ;;
    fedora|rhel|rocky|almalinux|centos)
        PKG_FAMILY="dnf" ;;
    steamos)
        PKG_FAMILY="steam" ;;
    *)
        if [[ " $OS_ID_LIKE " == *" debian "* || " $OS_ID_LIKE " == *" ubuntu "* ]]; then
            PKG_FAMILY="apt"
        elif [[ " $OS_ID_LIKE " == *" fedora "* || " $OS_ID_LIKE " == *" rhel "* ]]; then
            PKG_FAMILY="dnf"
        else
            fail "Automatic installation supports Pop!_OS, Ubuntu, Debian, Linux Mint, Fedora, and RHEL-family desktops (detected: $OS_PRETTY). See HearthAV/PORTABLE.md for other distributions."
        fi
        ;;
esac

OS_MAJOR=${OS_VERSION_ID%%.*}
IS_RHEL_FAMILY=0
if [[ $OS_ID =~ ^(rhel|rocky|almalinux|centos)$ ]] || [[ " $OS_ID_LIKE " == *" rhel "* ]]; then
    IS_RHEL_FAMILY=1
fi

# Fail fast on unsupported immutable ostree images (except SteamOS) and EOL RHEL < 9.
if [[ $PKG_FAMILY != "steam" && $ACTION != "uninstall" && $ACTION != "purge" ]]; then
    if [[ -e /run/ostree-booted || $OS_VARIANT_ID == *-atomic || $OS_VARIANT_ID =~ ^(silverblue|kinoite|sericea|onyx|coreos)$ ]]; then
        fail "Read-only ostree/atomic Linux ($OS_PRETTY) is not supported by ./install-hearthav.sh. See HearthAV/PORTABLE.md."
    fi
    if [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR =~ ^[0-9]+$ && $OS_MAJOR -lt 9 ]]; then
        fail "RHEL/Enterprise Linux $OS_VERSION_ID is too old (requires EL 9 or newer)."
    fi
    if [[ -e /usr/lib/hearthav ]]; then
        fail "A system-packaged HearthAV installation already exists at /usr/lib/hearthav. Remove it first (or run ./install-hearthav.sh --uninstall)."
    fi
fi

# Probe active root-owned Python >= 3.10 (handles EL9 python3.12 alongside system 3.9).
find_python_bin() {
    local cand uid
    for cand in /usr/bin/python3 /usr/bin/python3.14 /usr/bin/python3.13 /usr/bin/python3.12 /usr/bin/python3.11 /usr/bin/python3.10; do
        [[ -x $cand ]] || continue
        uid=$(stat -L -c '%u' -- "$cand" 2>/dev/null || printf '')
        [[ $uid == "0" ]] || continue
        if "$cand" -I -B -S -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
            printf '%s' "$cand"
            return 0
        fi
    done
    return 1
}
PY_BIN=$(find_python_bin || true)
if [[ -z $PY_BIN ]]; then
    if [[ $IS_RHEL_FAMILY -eq 1 && $OS_MAJOR == "9" ]]; then
        fail "HearthAV requires Python 3.10 or newer. On $OS_PRETTY, run: sudo dnf install -y python3.12 python3.12-devel && ./install-hearthav.sh"
    fi
    fail "HearthAV requires Python 3.10 or newer under /usr/bin."
fi

ARCH=$(uname -m)
RUST_TARGET="${ARCH}-unknown-linux-gnu"
KREL=$(uname -r)
HOST_NAME=$(hostname -s 2>/dev/null || uname -n 2>/dev/null || echo "linux")
VERSION=$(sed -n 's/^RELEASE = "\([^"]*\)"$/\1/p' "$HEARTH_DIR/guard.py" | head -n 1)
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
    elif [[ $LIVE_LSMS =~ ^[a-z0-9_]+(,[a-z0-9_]+)*$ ]]; then
        BPF_LSM_STATE="inactive"
        TARGET_LSM="${LIVE_LSMS},bpf"
    fi
fi

if [[ -r "/boot/config-$KREL" ]]; then
    if grep -qE '^# CONFIG_BPF_LSM is not set$|^CONFIG_BPF_LSM=n$' "/boot/config-$KREL"; then
        KERNEL_HAS_BPF_LSM=0
    fi
elif [[ -r /proc/config.gz ]] && command -v zgrep >/dev/null 2>&1; then
    if zgrep -qE '^# CONFIG_BPF_LSM is not set$|^CONFIG_BPF_LSM=n$' /proc/config.gz 2>/dev/null; then
        KERNEL_HAS_BPF_LSM=0
    fi
fi

if command -v kernelstub >/dev/null 2>&1 && [[ -f /etc/kernelstub/configuration ]]; then
    BOOTLOADER="kernelstub"
elif [[ -f /etc/default/grub ]] && (command -v update-grub >/dev/null 2>&1 || command -v grub2-mkconfig >/dev/null 2>&1); then
    BOOTLOADER="grub"
elif [[ -f /etc/kernel/cmdline ]] && command -v bootctl >/dev/null 2>&1 && (
    [[ -e /sys/firmware/efi/efivars/LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f ]] \
    || /usr/bin/bootctl is-installed >/dev/null 2>&1
); then
    BOOTLOADER="systemd-boot"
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
if [[ $CAN_UNIFIED -eq 1 && $ENABLE_BPF_LSM -eq 1 ]]; then
    if [[ $BPF_LSM_STATE == "active" || ($KERNEL_HAS_BPF_LSM -eq 1 && $BOOTLOADER != "none") || $BPF_LSM_STATE == "unknown" ]]; then
        OPT_BPF_LSM=1
    fi
fi
OPT_GATE=$CAN_UNIFIED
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
    ensure_private_cache_dir || fail "Cache directory $CACHE_DIR is unsafe (must be a private mode-0700 directory owned by you)."
    local dir
    dir=$(mktemp -d "$CACHE_DIR/build.XXXXXXXX")
    chmod 0700 "$dir"
    printf '%s' "$dir"
}

check_free_space_mib() {
    local target_dir=$1 min_mib=$2 label=${3:-build workspace}
    local avail_mib
    avail_mib=$(df -Pm -- "$target_dir" 2>/dev/null | awk 'NR==2 {print $4}')
    if [[ $avail_mib =~ ^[0-9]+$ && $avail_mib -lt $min_mib ]]; then
        fail "Not enough free disk space in $target_dir for $label (need at least ${min_mib} MiB, only ${avail_mib} MiB available)."
    fi
}

WORK_DIR=$(make_private_workdir)
TUI_STATE="$WORK_DIR/tui-state.json"

TUI_FLAGS=()
[[ $ASCII_ONLY -eq 1 ]] && TUI_FLAGS+=(--ascii)
TUI_RUN_FLAGS=("${TUI_FLAGS[@]}")
[[ $VERBOSE -eq 1 ]] && TUI_RUN_FLAGS+=(--verbose)

tui_update() {
    "$PY_BIN" -IB "$TUI_PY" update --state "$TUI_STATE" "${TUI_RUN_FLAGS[@]}" "$@"
}

tui_render() {
    "$PY_BIN" -IB "$TUI_PY" render --state "$TUI_STATE" "${TUI_FLAGS[@]}" "$@"
}

tui_run() {
    "$PY_BIN" -IB "$TUI_PY" run --state "$TUI_STATE" "${TUI_RUN_FLAGS[@]}" "$@"
}

APT_GET=()
select_apt_sources() {
    local args
    args=$("$PY_BIN" -IB "$HEARTH_DIR/setup_apt.py") || fail "Could not select distribution APT sources."
    mapfile -t APT_GET <<< "$args"
    [[ ${APT_GET[0]} == /usr/bin/apt-get && ${APT_GET[2]:-} == Dir::Etc::sourcelist=/etc/apt/* ]] ||
        fail "Invalid APT package plan."
}

install_apt_prerequisites() {
    tui_run --step 0 --pct-start 5 --pct-end 9 \
        --headline "Refreshing distribution package lists…" \
        -- /usr/bin/sudo -n -- "${APT_GET[@]}" update
    tui_run --step 0 --pct-start 9 --pct-end 18 \
        --headline "Installing $# Linux build and security packages…" \
        -- /usr/bin/sudo -n -- /usr/bin/env DEBIAN_FRONTEND=noninteractive "${APT_GET[@]}" -y --no-remove install "$@"
}

prepare_log() {
    local new_log
    mkdir -p -m 0700 "$LOG_DIR"
    [[ -d $LOG_DIR && ! -L $LOG_DIR && -O $LOG_DIR ]] || fail "Unsafe installer log directory."
    # Replace the directory entry without truncating an existing link target.
    new_log=$(mktemp "$LOG_DIR/.install.XXXXXXXX")
    mv -fT -- "$new_log" "$LOG_FILE"
}

start_sudo_keepalive() {
    if ! command -v sudo >/dev/null 2>&1; then
        fail "Administrator permission requires 'sudo', which is not installed. Install sudo or run setup as your administrator."
    fi
    printf '\n  %sAdministrator password needed once for system packages and services:%s\n' "$C_CYAN" "$C_RESET"
    sudo -v || fail "Administrator permission is required."
    SUDO_AUTHED=1
    (
        while kill -0 "$$" 2>/dev/null; do
            sudo -n true 2>/dev/null || exit 0
            sleep 50
        done
    ) &
    SUDO_KEEPALIVE_PID=$!
}

# ── Hardened cache & companion .deb verification helpers (V2-001) ────────────
ensure_private_cache_dir() {
    if [[ -L $CACHE_DIR ]]; then
        return 1
    fi
    if [[ -e $CACHE_DIR && ( ! -d $CACHE_DIR || ! -O $CACHE_DIR ) ]]; then
        return 1
    fi
    mkdir -p -m 0700 "$CACHE_DIR" 2>/dev/null || return 1
    chmod 0700 "$CACHE_DIR" 2>/dev/null || return 1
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
sys.path.insert(0, sys.argv[1])
import setup_desktop
raise SystemExit(0 if setup_desktop._verified_deb(Path(sys.argv[2]), sys.argv[3]) else 1)
' "$HEARTH_DIR" "$deb_path" "$expected_pkg" >/dev/null 2>&1
}

record_cached_artifact() {
    local src=$1 dst=$2 mode=$3
    ensure_private_cache_dir || return 1
    "$PY_BIN" -IB - "$src" "$dst" "$mode" <<'PYEOF'
import hashlib, os, pathlib, stat, sys, tempfile

src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
mode = int(sys.argv[3], 8)
sha_dst = pathlib.Path(str(dst) + ".sha256")
h = hashlib.sha256()
fd_in = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    st = os.fstat(fd_in)
    if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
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
            os.replace(tmp_name, dst)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
except BaseException:
    raise
digest = h.hexdigest() + "\n"
fd_s, tmp_s = tempfile.mkstemp(dir=str(sha_dst.parent), prefix="." + sha_dst.name + ".tmp.")
try:
    with os.fdopen(fd_s, "wb") as fout:
        fout.write(digest.encode("ascii"))
        fout.flush()
        os.fsync(fout.fileno())
    os.chmod(tmp_s, 0o600)
    os.replace(tmp_s, sha_dst)
except Exception:
    try:
        os.unlink(tmp_s)
    except OSError:
        pass
    raise
PYEOF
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

if kind not in ("setup_bundle", "rescue_deb"):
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
    fd_s = os.open(seal_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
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
    if len(parts) != 2 or parts[0] not in ("setup_bundle", "rescue_deb") or not re.fullmatch(r"[0-9a-f]{64}", parts[1]):
        raise SystemExit(1)
    if parts[0] == kind:
        if expected is not None:
            raise SystemExit(1)
        expected = parts[1]

if expected is None:
    raise SystemExit(2)

try:
    fd_t = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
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
    local kind=$1 target=$2
    [[ $SUDO_AUTHED -eq 1 ]] || return 1
    local digest
    digest=$("$PY_BIN" -IB - "$target" <<'PYEOF'
import hashlib, os, stat, sys

fd = os.open(sys.argv[1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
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
    [[ $digest =~ ^[0-9a-f]{64}$ ]] || return 1
    sudo -n "$PY_BIN" -IB - "$SEAL_DIR" "$SEAL_FILE" "$kind" "$digest" <<'PYEOF'
import os, pathlib, re, stat, sys, tempfile

seal_dir = pathlib.Path(sys.argv[1])
seal_file = pathlib.Path(sys.argv[2])
kind = sys.argv[3]
digest = sys.argv[4]

if os.geteuid() != 0 or kind not in ("setup_bundle", "rescue_deb") or not re.fullmatch(r"[0-9a-f]{64}", digest):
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
                    if len(parts) == 2 and parts[0] in ("setup_bundle", "rescue_deb") and re.fullmatch(r"[0-9a-f]{64}", parts[1]):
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
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise
PYEOF
}

# ── Compute dynamic summary fields from current OPT_* toggles ────────────────
BEST_WALL="off"
WALL_SUMMARY=""
WALL_TONE="ok"
WILL_ACTIVATE_BPF_LSM=0
MISSING_PKGS=()
LOCAL_RESCUE_DEB=""
USE_CACHED_BUNDLE=0
BUNDLE_CACHE_SEAL_STATUS="none"
RESCUE_CACHE_SEAL_STATUS="none"

recompute_plan() {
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
    if [[ $OPT_UNIFIED -eq 1 && $OPT_BPF_LSM -eq 1 ]]; then
        if [[ $BPF_LSM_STATE == "inactive" ]]; then
            BEST_WALL="off"
            if [[ $KERNEL_HAS_BPF_LSM -eq 1 && $BOOTLOADER != "none" ]]; then
                WILL_ACTIVATE_BPF_LSM=1
                WALL_SUMMARY="BPF LSM ($BOOTLOADER) -> autonomous on reboot"
                WALL_TONE="warn"
            else
                WALL_SUMMARY="Off (BPF LSM inactive on this boot)"
                WALL_TONE="warn"
            fi
        elif [[ $SELINUX_ENFORCING -eq 1 ]]; then
            BEST_WALL="shadow"
            WALL_SUMMARY="Observe mode (shadow · SELinux enforcing)"
            WALL_TONE="ok"
        else
            BEST_WALL="autonomous"
            WALL_SUMMARY="Autonomous (BPF LSM active)"
            WALL_TONE="ok"
        fi
    elif [[ $OPT_UNIFIED -eq 0 ]]; then
        WALL_SUMMARY="Off (Unified Core unselected)"
    fi

    LOCAL_RESCUE_DEB=""
    RESCUE_CACHE_SEAL_STATUS="none"
    if [[ $FORCE_REBUILD -eq 0 && $OPT_RESCUE -eq 1 ]]; then
        for candidate in \
            "$REPO_ROOT/dist-all-in-one/auto-iso/HearthAV-Rescue-amd64.deb" \
            "$REPO_ROOT/dist-all-in-one/HearthAV-Rescue-amd64.deb" \
            "$REPO_ROOT/HearthAV-Rescue-amd64.deb" \
            "$CACHE_DIR/HearthAV-Rescue-amd64.deb"; do
            # Older cached packages lack the boot layout. Rebuild those automatically.
            if [[ -f $candidate && ! -L $candidate && -s $candidate ]] &&
                [[ $(/usr/bin/dpkg-deb -f "$candidate" HearthAV-ISO-SHA256 2>/dev/null) =~ ^[0-9a-f]{64}$ ]]; then
                if [[ $candidate == "$CACHE_DIR/HearthAV-Rescue-amd64.deb" ]]; then
                    verify_cached_artifact "$candidate" || continue
                    local rseal_rc=0
                    verify_root_seal "rescue_deb" "$candidate" || rseal_rc=$?
                    if [[ $rseal_rc -eq 2 ]]; then
                        RESCUE_CACHE_SEAL_STATUS="unsealed"
                        continue
                    elif [[ $rseal_rc -ne 0 ]]; then
                        RESCUE_CACHE_SEAL_STATUS="mismatch"
                        continue
                    fi
                    RESCUE_CACHE_SEAL_STATUS="sealed"
                    cached_rescue_is_fresh || continue
                fi
                if verify_companion_deb "$candidate" "hearthav-rescue"; then
                    LOCAL_RESCUE_DEB=$candidate
                    break
                fi
            fi
        done
    fi

    APT_PKGS=(
        gcc g++ libc6-dev linux-libc-dev
        libclamav-dev libssl-dev clamav-freshclam
        python3 python3-dev python3-gi gir1.2-gtk-3.0 gir1.2-gtklayershell-0.1
        librsvg2-common libnotify-bin nftables
        curl ca-certificates dpkg-dev make pkg-config
    )
    [[ $OPT_UNIFIED -eq 1 ]] && APT_PKGS+=(clang cmake libelf-dev zlib1g-dev libnftables-dev)
    if [[ $OPT_RESCUE -eq 1 && -z $LOCAL_RESCUE_DEB ]] && ! command -v docker >/dev/null 2>&1; then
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

    MISSING_PKGS=()
    local pkg
    if [[ $PKG_FAMILY == "apt" ]]; then
        for pkg in "${APT_PKGS[@]}"; do
            if ! dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -qx "install ok installed"; then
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
            if ! rpm -q "$pkg" >/dev/null 2>&1; then
                MISSING_PKGS+=("$pkg")
            fi
        done
    fi

    USE_CACHED_BUNDLE=0
    if cached_bundle_is_valid; then
        USE_CACHED_BUNDLE=1
    fi
}

if [[ -d "$HOME/.cargo/bin" ]]; then
    export PATH="$HOME/.cargo/bin:$PATH"
fi

cargo_is_modern() {
    command -v cargo >/dev/null 2>&1 || return 1
    command -v rustc >/dev/null 2>&1 || return 1
    local ver major minor
    ver=$(rustc --version 2>/dev/null | awk '{print $2}')
    major=${ver%%.*}
    minor=${ver#*.}; minor=${minor%%.*}
    [[ $major =~ ^[0-9]+$ && $minor =~ ^[0-9]+$ ]] || return 1
    (( major > 1 || (major == 1 && minor >= 85) ))
}

core_tree_hash() {
    # Pruned os.walk hashing ONLY Core & setup sources (excludes Cargo target/ & ClamAV DBs
    # so daily FreshClam updates never trigger redundant Rust Core recompilation).
    "$PY_BIN" -IB -c '
import hashlib, os, pathlib, sys
root = pathlib.Path(sys.argv[1])
h = hashlib.sha256()
PRUNE = {"target", "__pycache__", ".git", "node_modules"}
for script_name in ("build-offline.py", "build-setup.py", "build-core.py", "setup_apt.py", "rescue_iso.py"):
    p = root / script_name
    if p.is_file() and not p.is_symlink():
        h.update(script_name.encode() + b"\0" + p.read_bytes() + b"\0")
for sub in ("core", "lsm", "sandbox", "offline_boot"):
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
' "$HEARTH_DIR"
}

rescue_tree_hash() {
    # Pruned hash covering Rescue sources + ClamAV DB metadata (invalidates cached Rescue
    # .deb whenever Rescue code or FreshClam threat databases update).
    "$PY_BIN" -IB -c '
import hashlib, os, pathlib, sys
root = pathlib.Path(sys.argv[1])
h = hashlib.sha256()
PRUNE = {"target", "__pycache__", ".git", "node_modules"}
for name in ("build-rescue.py", "rescue_iso.py", "build-offline.py", "recovery.py", "offline_report.py",
             "alloy.py", "voices.py", "engine.c", "build.sh"):
    p = root / name
    if p.is_file() and not p.is_symlink():
        h.update(name.encode() + b"\0" + p.read_bytes() + b"\0")
for sub in ("rescue", "offline_boot"):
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
            if st.st_size > 0:
                h.update(f"clamdb:{db.name}:{st.st_size}:{st.st_mtime_ns}\0".encode())
        except OSError:
            pass
print(h.hexdigest())
' "$HEARTH_DIR"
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
    "$PY_BIN" -IB "$HEARTH_DIR/build-setup.py" --check-source "$bundle" >/dev/null 2>&1 || return 1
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
    recompute_plan

    local rust_status="not required"
    if [[ $OPT_UNIFIED -eq 1 ]]; then
        if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
            rust_status="cached build (skipping recompile)"
        elif cargo_is_modern; then
            rust_status="$(rustc --version 2>/dev/null | awk '{print "rustc "$2}') (ready)"
        else
            rust_status="install stable via rustup (~/.cargo/bin)"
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
        gate_spec="Enforce on ~/Downloads"
        gate_tone="ok"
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
    [[ $CAN_UNIFIED -eq 1 && ($BPF_LSM_STATE == "active" || ($KERNEL_HAS_BPF_LSM -eq 1 && $BOOTLOADER != "none") || $BPF_LSM_STATE == "unknown") ]] && can_bpf_opt=1

    "$PY_BIN" - "$TUI_STATE" "$mode" \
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
    {"id": "unified",    "label": "Unified eBPF/Rust Core (hearthd)",              "enabled": b(opt_uni),   "available": b(can_uni)},
    {"id": "bpf_lsm",    "label": wall_opt_lbl,                                    "enabled": b(opt_bpf),   "available": b(can_bpf)},
    {"id": "gate",       "label": "HearthGate enforce (~/Downloads)",              "enabled": b(opt_gate),  "available": b(can_uni)},
    {"id": "watch",      "label": "Background monitor at sign-in",                 "enabled": b(opt_watch), "available": pkg_fam != "steam"},
    {"id": "enhanced",   "label": "Enhanced monitoring (sensitive, opt-in)",       "enabled": b(opt_enh),   "available": pkg_fam != "steam"},
    {"id": "inspector",  "label": "Bash command clipboard inspector",              "enabled": b(opt_insp),  "available": arch == "x86_64" and pkg_fam != "steam"},
    {"id": "quarantine", "label": "Auto-quarantine confirmed downloads",           "enabled": b(opt_quar),  "available": pkg_fam != "steam"},
    {"id": "pause",      "label": "Pause matching apps (5s containment)",          "enabled": b(opt_pause), "available": pkg_fam != "steam"},
    {"id": "immune",     "label": "HearthImmune baseline & recovery (opt-in)",     "enabled": b(opt_imm),   "available": pkg_fam != "steam"},
    {"id": "rescue",     "label": "Debian Live Offline Recovery (HearthAV Rescue)","enabled": b(opt_resc),  "available": b(can_off), "mandatory": b(can_off) and b(opt_resc)},
    {"id": "desktop",    "label": "Desktop shortcut (~/Desktop)",                  "enabled": b(opt_desk),  "available": b(can_desk)},
]

state = {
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

_regenerate_grub_config() {
    local lsm_action=${1:-} lsm_arg=${2:-}
    local regenerated=0
    if command -v update-grub >/dev/null 2>&1; then
        sudo -n update-grub >>"$LOG_FILE" 2>&1 || return 1
        regenerated=1
    elif sudo -n test -f /boot/grub2/grub.cfg; then
        local mk_args=()
        if grub2-mkconfig --help 2>&1 | grep -q -- '--update-bls-cmdline'; then
            mk_args+=(--update-bls-cmdline)
        fi
        sudo -n grub2-mkconfig "${mk_args[@]}" -o /boot/grub2/grub.cfg >>"$LOG_FILE" 2>&1 || return 1
        if command -v grubby >/dev/null 2>&1 && sudo -n test -d /boot/loader/entries; then
            if [[ $lsm_action == "set" && -n $lsm_arg ]]; then
                sudo -n grubby --update-kernel=ALL --args="$lsm_arg" >>"$LOG_FILE" 2>&1 || return 1
            elif [[ $lsm_action == "remove" && -n $lsm_arg ]]; then
                sudo -n grubby --update-kernel=ALL --remove-args="$lsm_arg" >>"$LOG_FILE" 2>&1 || return 1
            fi
        fi
        regenerated=1
    elif sudo -n test -f /boot/grub/grub.cfg; then
        sudo -n grub2-mkconfig -o /boot/grub/grub.cfg >>"$LOG_FILE" 2>&1 || return 1
        regenerated=1
    fi
    [[ $regenerated -eq 1 ]]
}

_regenerate_systemd_boot_entries() {
    if command -v reinstall-kernels >/dev/null 2>&1; then
        sudo -n reinstall-kernels >>"$LOG_FILE" 2>&1 && return 0
    fi
    if command -v kernel-install >/dev/null 2>&1 && [[ -e "/lib/modules/$KREL/vmlinuz" ]]; then
        sudo -n kernel-install add "$KREL" "/lib/modules/$KREL/vmlinuz" >>"$LOG_FILE" 2>&1 && return 0
    fi
    if command -v dracut >/dev/null 2>&1; then
        sudo -n dracut --regenerate-all --force >>"$LOG_FILE" 2>&1 && return 0
    fi
    return 1
}

enable_bpf_lsm_boot() {
    [[ $WILL_ACTIVATE_BPF_LSM -eq 1 && -n $TARGET_LSM ]] || return 0
    if [[ $BOOTLOADER == "kernelstub" ]]; then
        local status_and_old
        status_and_old=$("$PY_BIN" -IB -c '
import json, pathlib
cfg = json.loads(pathlib.Path("/etc/kernelstub/configuration").read_text())
opts = cfg.get("user", {}).get("kernel_options", [])
existing = [o for o in opts if isinstance(o, str) and o.startswith("lsm=")]
if any("bpf" in o[4:].split(",") for o in existing):
    print("ALREADY")
elif existing:
    print("REPLACE:" + existing[-1])
else:
    print("ADD")
' 2>/dev/null || echo "ADD")
        if [[ $status_and_old == "ALREADY" ]]; then
            if ! sudo -n test -f /etc/kernelstub/hearthav-lsm.prev; then
                printf 'PREEXISTING\n' | sudo -n tee /etc/kernelstub/hearthav-lsm.prev >/dev/null 2>&1 || true
                sudo -n chmod 0644 /etc/kernelstub/hearthav-lsm.prev >/dev/null 2>&1 || true
            fi
            BPF_LSM_CONFIGURED_NOW=1
            tui_update --activity "BPF LSM already configured in kernelstub (activates on reboot)."
            return 0
        fi
        local target_opt="lsm=$TARGET_LSM"
        local prev_marker="ADD"
        if [[ $status_and_old == REPLACE:* ]]; then
            local old_opt=${status_and_old#REPLACE:}
            local old_list=${old_opt#lsm=}
            if [[ $old_list =~ ^[a-z0-9_]+(,[a-z0-9_]+)*$ ]]; then
                target_opt="lsm=${old_list},bpf"
                prev_marker="$old_opt"
                sudo -n kernelstub -d "$old_opt" >>"$LOG_FILE" 2>&1 || true
            fi
        fi
        if sudo -n kernelstub -a "$target_opt" >>"$LOG_FILE" 2>&1; then
            printf '%s\n' "$prev_marker" | sudo -n tee /etc/kernelstub/hearthav-lsm.prev >/dev/null 2>&1 || true
            sudo -n chmod 0644 /etc/kernelstub/hearthav-lsm.prev >/dev/null 2>&1 || true
            BPF_LSM_CONFIGURED_NOW=1
            if [[ $prev_marker == lsm=* ]]; then
                BPF_LSM_UNDO_CMD="sudo kernelstub -d \"$target_opt\" && sudo kernelstub -a \"$prev_marker\""
            else
                BPF_LSM_UNDO_CMD="sudo kernelstub -d \"$target_opt\""
            fi
            tui_update --activity "Configured kernelstub: $target_opt (all existing LSMs preserved)."
        else
            tui_update --activity "Warning: kernelstub could not add $target_opt; continuing."
        fi
    elif [[ $BOOTLOADER == "grub" ]]; then
        local py_result status_word eff_lsm
        py_result=$(sudo -n "$PY_BIN" -IB - "$HEARTH_DIR" "$TARGET_LSM" <<'PYEOF'
import json, os, pathlib, shutil, sys, tempfile

sys.path.insert(0, sys.argv[1])
import setup_desktop

target_lsm = sys.argv[2]
grub = pathlib.Path("/etc/default/grub")
backup = pathlib.Path("/etc/default/grub.hearthav.bak")
state_path = pathlib.Path("/etc/default/grub.hearthav.state")
text = grub.read_text(encoding="utf-8")
status, new_text, state, eff_lsm = setup_desktop._edit_grub_bpf_lsm(text, target_lsm)

def write_atomic(dest, data_bytes):
    fd, tmp = tempfile.mkstemp(dir=str(dest.parent), prefix="." + dest.name + ".tmp.")
    try:
        os.write(fd, data_bytes)
        os.fchmod(fd, 0o644)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp, dest)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

if status == "ALREADY":
    if not state_path.exists():
        write_atomic(state_path, (json.dumps(state, sort_keys=True) + "\n").encode("utf-8"))
    print(f"ALREADY\t{eff_lsm}")
    sys.exit(0)

if not backup.exists():
    shutil.copy2(grub, backup)
write_atomic(grub, new_text.encode("utf-8"))
write_atomic(state_path, (json.dumps(state, sort_keys=True) + "\n").encode("utf-8"))
print(f"UPDATED\t{eff_lsm}")
PYEOF
) || {
            tui_update --activity "Warning: could not update /etc/default/grub; continuing."
            return 0
        }
        IFS=$'\t' read -r status_word eff_lsm <<< "$py_result"
        if [[ $status_word == "ALREADY" ]]; then
            BPF_LSM_CONFIGURED_NOW=1
            tui_update --activity "BPF LSM already configured in /etc/default/grub (activates on reboot)."
            return 0
        fi
        if _regenerate_grub_config "set" "$eff_lsm"; then
            BPF_LSM_CONFIGURED_NOW=1
            BPF_LSM_UNDO_CMD="./install-hearthav.sh --purge (or edit /etc/default/grub to remove bpf and regenerate GRUB)"
            tui_update --activity "Configured GRUB with $eff_lsm (surgical revert state saved)."
        else
            tui_update --activity "Warning: GRUB config regeneration failed — reverting /etc/default/grub edit."
            revert_bpf_lsm_boot
        fi
    elif [[ $BOOTLOADER == "systemd-boot" ]]; then
        local py_result status_word eff_lsm
        py_result=$(sudo -n "$PY_BIN" -IB - "$HEARTH_DIR" "$TARGET_LSM" <<'PYEOF'
import json, os, pathlib, sys, tempfile

sys.path.insert(0, sys.argv[1])
import setup_desktop

target_lsm = sys.argv[2]
cmdline = pathlib.Path("/etc/kernel/cmdline")
state_path = pathlib.Path("/etc/kernel/hearthav-lsm.state")
text = cmdline.read_text(encoding="utf-8")
status, new_text, state, eff_lsm = setup_desktop._edit_cmdline_bpf_lsm(text, target_lsm)

def write_atomic(dest, data_bytes):
    fd, tmp = tempfile.mkstemp(dir=str(dest.parent), prefix="." + dest.name + ".tmp.")
    try:
        os.write(fd, data_bytes)
        os.fchmod(fd, 0o644)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp, dest)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

if status == "ALREADY":
    if not state_path.exists():
        write_atomic(state_path, (json.dumps(state, sort_keys=True) + "\n").encode("utf-8"))
    print(f"ALREADY\t{eff_lsm}")
    sys.exit(0)

write_atomic(cmdline, new_text.encode("utf-8"))
write_atomic(state_path, (json.dumps(state, sort_keys=True) + "\n").encode("utf-8"))
print(f"UPDATED\t{eff_lsm}")
PYEOF
) || {
            tui_update --activity "Warning: could not update /etc/kernel/cmdline; continuing."
            return 0
        }
        IFS=$'\t' read -r status_word eff_lsm <<< "$py_result"
        if [[ $status_word == "ALREADY" ]]; then
            BPF_LSM_CONFIGURED_NOW=1
            tui_update --activity "BPF LSM already configured in /etc/kernel/cmdline (activates on reboot)."
            return 0
        fi
        if _regenerate_systemd_boot_entries; then
            BPF_LSM_CONFIGURED_NOW=1
            BPF_LSM_UNDO_CMD="./install-hearthav.sh --purge (reverts /etc/kernel/cmdline surgically)"
            tui_update --activity "Configured systemd-boot /etc/kernel/cmdline with $eff_lsm."
        else
            tui_update --activity "Updated /etc/kernel/cmdline with $eff_lsm (rebuild your boot entries if needed)."
            BPF_LSM_CONFIGURED_NOW=1
            BPF_LSM_UNDO_CMD="./install-hearthav.sh --purge (reverts /etc/kernel/cmdline surgically)"
        fi
    fi
}

revert_bpf_lsm_boot() {
    if [[ $BOOTLOADER == "kernelstub" ]]; then
        local existing prev_marker=""
        if [[ -f /etc/kernelstub/hearthav-lsm.prev && ! -L /etc/kernelstub/hearthav-lsm.prev ]]; then
            prev_marker=$(head -n 1 /etc/kernelstub/hearthav-lsm.prev 2>/dev/null || true)
        fi
        # Only revert if HearthAV recorded an explicit ADD or previous lsm= value.
        # Never strip a user's PREEXISTING bpf option!
        if [[ $prev_marker == "ADD" || $prev_marker == lsm=* ]]; then
            existing=$("$PY_BIN" -IB -c '
import json, pathlib
cfg = json.loads(pathlib.Path("/etc/kernelstub/configuration").read_text())
for o in cfg.get("user", {}).get("kernel_options", []):
    if isinstance(o, str) and o.startswith("lsm=") and "bpf" in o[4:].split(","):
        print(o)
' 2>/dev/null || true)
            if [[ -n $existing ]]; then
                while IFS= read -r opt; do
                    [[ -n $opt ]] || continue
                    sudo -n kernelstub -d "$opt" >>"$LOG_FILE" 2>&1 || true
                    if [[ $prev_marker == lsm=* ]]; then
                        sudo -n kernelstub -a "$prev_marker" >>"$LOG_FILE" 2>&1 || true
                    fi
                done <<< "$existing"
            fi
        fi
        sudo -n rm -f /etc/kernelstub/hearthav-lsm.prev >>"$LOG_FILE" 2>&1 || true
    elif [[ $BOOTLOADER == "grub" ]] && (sudo -n test -f /etc/default/grub.hearthav.state || sudo -n test -f /etc/default/grub.hearthav.bak); then
        local py_rev="" rev_action="" rev_arg=""
        py_rev=$(sudo -n "$PY_BIN" -IB - "$HEARTH_DIR" <<'PYEOF'
import json, os, pathlib, sys, tempfile

sys.path.insert(0, sys.argv[1])
import setup_desktop

grub = pathlib.Path("/etc/default/grub")
state_path = pathlib.Path("/etc/default/grub.hearthav.state")
backup = pathlib.Path("/etc/default/grub.hearthav.bak")
if not state_path.is_file() or state_path.is_symlink():
    # Refuse destructive full-file overwrite from legacy .bak; leave user edits intact.
    backup.unlink(missing_ok=True)
    print("NOOP\t")
    sys.exit(0)
try:
    state = json.loads(state_path.read_text(encoding="utf-8"))
except (OSError, ValueError):
    state_path.unlink(missing_ok=True)
    backup.unlink(missing_ok=True)
    print("NOOP\t")
    sys.exit(0)
text = grub.read_text(encoding="utf-8")
changed, new_text, info = setup_desktop._revert_grub_bpf_lsm(text, state)
if changed:
    fd, tmp = tempfile.mkstemp(dir=str(grub.parent), prefix=".grub-hearthav-")
    try:
        os.write(fd, new_text.encode("utf-8"))
        os.fchmod(fd, 0o644)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp, grub)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
state_path.unlink(missing_ok=True)
backup.unlink(missing_ok=True)
if changed and info:
    kind, tok = info
    print(f"{'set' if kind == 'replace' else 'remove'}\t{tok}")
elif changed:
    print("CHANGED\t")
else:
    print("NOOP\t")
PYEOF
) || py_rev="NOOP	"
        IFS=$'\t' read -r rev_action rev_arg <<< "$py_rev"
        if [[ $rev_action != "NOOP" && -n $rev_action ]]; then
            _regenerate_grub_config "$rev_action" "$rev_arg" || true
        fi
    elif [[ $BOOTLOADER == "systemd-boot" ]] && sudo -n test -f /etc/kernel/hearthav-lsm.state; then
        local sb_changed=""
        sb_changed=$(sudo -n "$PY_BIN" -IB - "$HEARTH_DIR" <<'PYEOF'
import json, os, pathlib, sys, tempfile

sys.path.insert(0, sys.argv[1])
import setup_desktop

cmdline = pathlib.Path("/etc/kernel/cmdline")
state_path = pathlib.Path("/etc/kernel/hearthav-lsm.state")
try:
    state = json.loads(state_path.read_text(encoding="utf-8"))
except (OSError, ValueError):
    state_path.unlink(missing_ok=True)
    print("NOOP")
    sys.exit(0)
text = cmdline.read_text(encoding="utf-8")
changed, new_text = setup_desktop._revert_cmdline_bpf_lsm(text, state)
if changed:
    fd, tmp = tempfile.mkstemp(dir=str(cmdline.parent), prefix=".cmdline-hearthav-")
    try:
        os.write(fd, new_text.encode("utf-8"))
        os.fchmod(fd, 0o644)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp, cmdline)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
state_path.unlink(missing_ok=True)
print("CHANGED" if changed else "NOOP")
PYEOF
) || sb_changed="NOOP"
        if [[ $sb_changed == "CHANGED" ]]; then
            _regenerate_systemd_boot_entries || true
        fi
    fi
}

# ── Helper: one-shot post-reboot HearthWall activation prompt ────────────────
AUTOSTART_FINISH="${XDG_CONFIG_HOME:-$HOME/.config}/autostart/hearthav-activate-bpf-lsm.desktop"
AUTOSTART_SCRIPT="$CACHE_DIR/activate-bpf-lsm.sh"

clear_post_reboot_helper() {
    rm -f -- "$AUTOSTART_FINISH" "$AUTOSTART_SCRIPT"
}

schedule_post_reboot_hearthwall() {
    local cached_bundle="$CACHE_DIR/HearthAV-Setup.run"
    ensure_private_cache_dir || return 0
    verify_cached_artifact "$cached_bundle" || return 0
    verify_root_seal "setup_bundle" "$cached_bundle" || return 0
    mkdir -p "$(dirname -- "$AUTOSTART_FINISH")"
    local bundle_sha
    bundle_sha=$(sha256sum "$cached_bundle" | awk '{print $1}')
    [[ $bundle_sha =~ ^[0-9a-f]{64}$ ]] || return 0
    local extra_args=()
    extra_args+=(--gate "${EFFECTIVE_GATE:-off}")
    [[ $OPT_WATCH -eq 0 ]]      && extra_args+=(--no-autostart)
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
    local q_finish q_script q_bundle q_app q_py
    q_finish=$(printf '%q' "$AUTOSTART_FINISH")
    q_script=$(printf '%q' "$AUTOSTART_SCRIPT")
    q_bundle=$(printf '%q' "$cached_bundle")
    q_app=$(printf '%q' "$APP_DIR")
    q_py=$(printf '%q' "$PY_BIN")
    cat > "$AUTOSTART_SCRIPT" <<EOF
#!/usr/bin/env bash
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
EXPECTED_SHA="$bundle_sha"
OPT_IMMUNE=$OPT_IMMUNE
EXTRA_ARGS=($quoted_args)
if [[ ! -f "\$BUNDLE" || -L "\$BUNDLE" || ! -O "\$BUNDLE" ]]; then
    exit 1
fi
ACTUAL_SHA=\$(sha256sum "\$BUNDLE" | awk '{print \$1}')
if [[ "\$ACTUAL_SHA" != "\$EXPECTED_SHA" ]]; then
    exit 1
fi
wall_mode="autonomous"
if [[ -r /sys/fs/selinux/enforce ]] && [[ \$(tr -d '\n' < /sys/fs/selinux/enforce) == "1" ]]; then
    wall_mode="shadow"
fi
if [[ -t 0 && -t 1 && -z "\${DISPLAY:-}" && -z "\${WAYLAND_DISPLAY:-}" ]]; then
    /bin/sh "\$BUNDLE" --terminal --unified --wall "\$wall_mode" "\${EXTRA_ARGS[@]}"
else
    /bin/sh "\$BUNDLE" --unified --wall "\$wall_mode" "\${EXTRA_ARGS[@]}"
fi
if [[ \$OPT_IMMUNE -eq 1 && -f "\$APP_DIR/hearth_immune.py" ]]; then
    "\$PY_BIN" -IB -c 'import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); import hearth_immune; hearth_immune.initialize_baseline(home=Path.home(), state_dir=Path.home() / ".local/state/hearthav-desktop/immune")' "\$APP_DIR" 2>/dev/null || true
fi
# Remove the one-shot trigger ONLY after activation succeeds cleanly.
rm -f -- "\$FINISH" "\$SELF"
EOF
    chmod 0700 "$AUTOSTART_SCRIPT"
    cat > "$AUTOSTART_FINISH" <<EOF
[Desktop Entry]
Type=Application
Name=Finish HearthAV BPF LSM Protection
Comment=Activate HearthWall and full kernel LSM enforcement after reboot
Exec=/usr/bin/env bash "$AUTOSTART_SCRIPT"
Icon=$APP_DIR/system/hearthav.svg
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
    chmod 0644 "$AUTOSTART_FINISH"
}

# ── Foolproof Uninstall & Full Uninstall (Purge All Records) ─────────────────
has_root_hearthav_components() {
    local p
    for p in /etc/hearthd /usr/lib/hearthav-core /usr/lib/hearthav-offline \
             /usr/lib/hearthav-rescue-image /usr/lib/hearthav /usr/bin/hearth-ctl \
             /usr/bin/hearth-sandbox /var/lib/hearthd /var/lib/hearthav-offline \
             /var/lib/hearthav-rescue /var/lib/hearthav-guard /var/lib/hearthav-installer-seal \
             /run/hearthd /run/hearthav-offline /etc/kernelstub/hearthav-lsm.prev \
             /etc/default/grub.hearthav.state /etc/default/grub.hearthav.bak \
             /etc/kernel/hearthav-lsm.state; do
        [[ -e $p || -L $p ]] && return 0
    done
    compgen -G "/var/lib/hearthav-removed-*" >/dev/null 2>&1 && return 0
    for p in hearthd.service hearth-gate.service hearthav-offline.service \
             hearthav-guard.service hearthav-exec-gate.service hearth-managed-early.service; do
        systemctl list-unit-files "$p" 2>/dev/null | grep -q "$p" && return 0
    done
    if command -v dpkg-query >/dev/null 2>&1; then
        for p in hearthav-rescue hearthav-offline hearthav; do
            dpkg-query -W -f='${Status}\n' "$p" 2>/dev/null | grep -q "installed" && return 0
        done
    fi
    return 1
}

run_uninstall() {
    local purge=$1
    local mode="uninstall"
    [[ $purge -eq 1 ]] && mode="purge"

    write_tui_state "$mode"

    if [[ $AUTO_YES -eq 0 && $ACTION != "menu" ]]; then
        tui_render --clear --no-activity
        if [[ $purge -eq 1 ]]; then
            local ans
            ans=$(read_tty $'\n  '"${C_RED}Type PURGE to permanently delete HearthAV + ALL history, quarantine & records (Enter cancels): ${C_RESET}")
            [[ ${ans^^} == "PURGE" ]] || { printf '  Cancelled.\n'; exit 0; }
        else
            local ans
            ans=$(read_tty $'\n  '"${C_YELLOW}Uninstall HearthAV (keeps history & quarantine)? [y/N]: ${C_RESET}")
            [[ ${ans,,} == "y" || ${ans,,} == "yes" ]] || { printf '  Cancelled.\n'; exit 0; }
        fi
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

    if [[ -t 1 && ${TERM:-} != dumb && $VERBOSE -eq 0 ]]; then
        printf '\033[2J\033[H'
    fi
    tui_update --percent 5 --draw --in-place

    # Step 1: Stop user monitor & HearthAV desktop processes
    tui_run --step 0 --pct-start 5 --pct-end 25 --allow-warn \
        --headline "Stopping HearthAV monitor, Bash Inspector & desktop app…" \
        -- bash -c '
            for unit in hearthav-desktop.service hearthav-relay.service hearthav-bash-inspector.service; do
                systemctl --user disable --now "$unit" 2>/dev/null || true
                systemctl --user reset-failed "$unit" 2>/dev/null || true
            done
            pkill -u "$(id -u)" -f "hearthav-desktop/(hearthav|bash_inspector\.py|hearth-engine)" 2>/dev/null || true
            sleep 0.5
            echo "Stopped user services and desktop processes."
        '

    # Step 2: Remove Unified Core system services, nftables table, /etc/hearthd & archive /var/lib/hearthd
    if [[ $need_sudo -eq 1 ]]; then
        tui_run --step 1 --pct-start 25 --pct-end 55 --allow-warn \
            --headline "Removing Unified Core services, firewall table & core binaries…" \
            -- sudo -n bash -c '
                hearth_dir="$1"
                user_uid="$2"
                purge_mode="$3"
                py_bin="$4"
                if [ -f /etc/hearthd/desktop.json ] && [ -f "$hearth_dir/setup_core.py" ]; then
                    "$py_bin" -IBS "$hearth_dir/setup_core.py" remove "$user_uid" 2>/dev/null || true
                fi
                for unit in hearthd.service hearth-gate.service hearth-recovery.service \
                            hearth-feedd.timer hearth-feedd.service hearthav-offline.service \
                            hearth-journal.socket hearthav-guard.service hearthav-exec-gate.service \
                            hearth-managed-early.service; do
                    systemctl disable --now "$unit" 2>/dev/null || true
                    systemctl reset-failed "$unit" 2>/dev/null || true
                done
                for munit in $(systemctl list-units --all --no-legend "hearthav-monitor@*.service" 2>/dev/null | awk "{print \$1}"); do
                    systemctl disable --now "$munit" 2>/dev/null || true
                    systemctl reset-failed "$munit" 2>/dev/null || true
                done
                if command -v nft >/dev/null 2>&1; then
                    if nft list table inet avfw 2>/dev/null | grep -q "HearthAV unified firewall"; then
                        nft delete table inet avfw 2>/dev/null || true
                        echo "Removed HearthAV nftables table (inet avfw)."
                    fi
                fi
                rm -rf /usr/lib/hearthav-core
                rm -f /usr/bin/hearth-ctl /usr/bin/hearth-sandbox
                rm -f /usr/lib/systemd/system/hearthd.service \
                      /usr/lib/systemd/system/hearth-gate.service \
                      /usr/lib/systemd/system/hearth-recovery.service \
                      /usr/lib/systemd/system/hearth-feedd.service \
                      /usr/lib/systemd/system/hearth-feedd.timer \
                      /usr/lib/systemd/system/hearth-agent.slice \
                      /usr/lib/systemd/system/hearth-journal.socket \
                      /usr/lib/systemd/system/hearth-journal@.service \
                      /usr/lib/systemd/system/hearth-online@.service \
                      /usr/lib/systemd/system/hearthav-job@.service \
                      /usr/lib/sysusers.d/hearthd.conf
                rm -f /etc/hearthd/kernel /etc/hearthd/enroll /etc/hearthd/firewall \
                      /etc/hearthd/wall /etc/hearthd/gate /etc/hearthd/package.index \
                      /etc/hearthd/desktop.json
                rmdir /etc/hearthd 2>/dev/null || true
                rm -f "/var/lib/hearthav-installer-seal/uid-${user_uid}.sha256"
                rmdir /var/lib/hearthav-installer-seal 2>/dev/null || true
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
            ' _ "$HEARTH_DIR" "$(id -u)" "$purge" "$PY_BIN"

        # Step 3: Clean staged ESP Rescue artifacts FIRST, stop .deb units, then purge packages
        tui_run --step 2 --pct-start 55 --pct-end 75 --allow-warn \
            --headline "Cleaning staged UEFI Rescue files & removing Offline/Rescue packages…" \
            -- sudo -n bash -c '
                hearth_dir="$1"
                py_bin="$2"
                if [ -f "$hearth_dir/setup_desktop.py" ]; then
                    "$py_bin" -IB -c "import sys; sys.path.insert(0, sys.argv[1]); import setup_desktop; exec(setup_desktop._CLEANUP_ESP_PY, {})" "$hearth_dir" 2>/dev/null || true
                fi
                if command -v apt-get >/dev/null 2>&1; then
                    pkgs=()
                    for p in hearthav-rescue hearthav-offline hearthav; do
                        if dpkg-query -W -f="${Status}\n" "$p" 2>/dev/null | grep -q "installed"; then
                            pkgs+=("$p")
                        fi
                    done
                    if [ "${#pkgs[@]}" -gt 0 ]; then
                        DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get --no-download -y purge "${pkgs[@]}" || true
                        echo "Removed system packages: ${pkgs[*]}"
                    else
                        echo "No system HearthAV packages installed."
                    fi
                fi
                rm -rf /usr/lib/hearthav-offline /usr/lib/hearthav-rescue-image /run/hearthav-offline
                systemctl daemon-reload 2>/dev/null || true
                echo "Offline companion & staged ESP cleanup complete."
            ' _ "$HEARTH_DIR" "$PY_BIN"
    else
        tui_update --step 1 --status skip --detail "no root core components found" --percent 55
        tui_update --step 2 --status skip --detail "no system packages found" --percent 75 --draw --in-place
    fi

    # Step 4: Clean user app folder, shortcuts, CLI launcher, autostart, GNOME extension & decoys
    tui_run --step 3 --pct-start 75 --pct-end "$([[ $purge -eq 1 ]] && echo 85 || echo 100)" --allow-warn \
        --headline "Cleaning desktop app, shortcuts, GNOME extension & decoy files…" \
        -- bash -c '
            hearth_dir="$1"
            cache_dir="$2"
            py_bin="$3"
            xdg_cfg="${XDG_CONFIG_HOME:-$HOME/.config}"
            xdg_data="${XDG_DATA_HOME:-$HOME/.local/share}"
            xdg_state="${XDG_STATE_HOME:-$HOME/.local/state}"
            for st_dir in "$xdg_state/hearthav-desktop" "$HOME/.local/state/hearthav-desktop"; do
                if [ -f "$hearth_dir/deception.py" ] && [ -d "$st_dir" ]; then
                    "$py_bin" -IB -c "import sys; sys.path.insert(0, sys.argv[1]); import deception; from pathlib import Path; deception.cleanup(Path(sys.argv[2]))" "$hearth_dir" "$st_dir" 2>/dev/null || true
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
                esac
            fi
            rm -f  "$HOME/Desktop/HearthAV.desktop"
            for cfg_base in "$xdg_cfg" "$HOME/.config"; do
                rm -f "$cfg_base/systemd/user/hearthav-desktop.service"
                rm -f "$cfg_base/autostart/hearthav-bash-inspector.desktop"
                rm -f "$cfg_base/autostart/hearthav-activate-bpf-lsm.desktop"
            done
            rm -f "$cache_dir/activate-bpf-lsm.sh" "$HOME/.cache/hearthav-installer/activate-bpf-lsm.sh"
            systemctl --user daemon-reload 2>/dev/null || true
            echo "Removed desktop app, shortcuts, CLI launcher, autostart entries, GNOME extension, and decoys."
        ' _ "$HEARTH_DIR" "$CACHE_DIR" "$PY_BIN"

    # Step 5 (Purge only): Remove ALL records, state, quarantine, cache, /etc/hearthd, BPF LSM boot opt
    if [[ $purge -eq 1 ]]; then
        tui_run --step 4 --pct-start 85 --pct-end 100 --allow-warn \
            --headline "Purging all history, quarantine, cache, /etc/hearthd & boot entry…" \
            -- bash -c '
                need_sudo="$1"
                cache_dir="$2"
                xdg_cfg="${XDG_CONFIG_HOME:-$HOME/.config}"
                xdg_cache="${XDG_CACHE_HOME:-$HOME/.cache}"
                xdg_state="${XDG_STATE_HOME:-$HOME/.local/state}"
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
                    sudo -n rm -rf /etc/hearthd /var/lib/hearthd /var/lib/hearthav-offline \
                                   /var/lib/hearthav-rescue /var/lib/hearthav-guard \
                                   /var/lib/hearthav-removed-* /run/hearthd /run/hearthav-offline 2>/dev/null || true
                    sudo -n rm -f "/var/lib/hearthav-installer-seal/uid-$(id -u).sha256" 2>/dev/null || true
                    sudo -n rmdir /var/lib/hearthav-installer-seal 2>/dev/null || true
                fi
                echo "Purged all user and system HearthAV records, quarantine, and caches."
            ' _ "$need_sudo" "$CACHE_DIR"
        if [[ $need_sudo -eq 1 ]]; then
            revert_bpf_lsm_boot
        fi
        DONE_JSON=$("$PY_BIN" -c '
import json
print(json.dumps({
    "title": "Full Uninstall Complete (All Records Purged)",
    "tone": "ok",
    "lines": [
        "Removed HearthAV app, Unified Core, firewall rules, Offline Scanner, Rescue, and decoys.",
        "Purged all scan history, quarantine, logs, caches, /etc/hearthd, and HearthAV boot options.",
        "Your computer is back to a clean slate. Re-run ./install-hearthav.sh anytime to reinstall.",
    ]
}))
')
    else
        DONE_JSON=$("$PY_BIN" -c '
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
    local docker_bin i
    docker_bin=$(command -v docker 2>/dev/null || true)
    [[ -n $docker_bin && -x $docker_bin ]] || return 1
    for i in $(seq 1 20); do
        if "$docker_bin" info >/dev/null 2>&1; then
            printf '%s' "$PATH"
            return 0
        fi
        if sudo -n "$docker_bin" info >/dev/null 2>&1; then
            mkdir -p -m 0700 "$WORK_DIR/bin"
            local q_docker
            q_docker=$(printf '%q' "$docker_bin")
            cat > "$WORK_DIR/bin/docker" <<SHIM
#!/bin/sh
exec /usr/bin/sudo -n $q_docker "\$@"
SHIM
            chmod 0700 "$WORK_DIR/bin/docker"
            printf '%s' "$WORK_DIR/bin:$PATH"
            return 0
        fi
        sleep 1
    done
    return 1
}

wait_clamav_dbs_cmd='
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
            if ! systemctl is-active --quiet clamav-freshclam.service 2>/dev/null; then
                echo "Running freshclam to fetch threat databases..."
                sudo -n freshclam || true
            fi
        fi
        [ "$elapsed" -ge 300 ] && exit 1
        sleep 5
    done
'

quiesce_existing_services() {
    # Stop already-running HearthAV monitors & core services BEFORE modifying packages/building,
    # eliminating mid-installation self-alerts and freeing ~1.5 GiB RAM for builds & self-tests.
    [[ $IS_INSTALLED -eq 1 ]] || return 0
    if systemctl --user is-active --quiet hearthav-desktop.service 2>/dev/null; then
        WAS_ACTIVE_DESKTOP=1
    fi
    if systemctl is-active --quiet hearthd.service 2>/dev/null; then
        WAS_ACTIVE_HEARTHD=1
    fi
    if systemctl is-active --quiet hearth-gate.service 2>/dev/null; then
        WAS_ACTIVE_GATE=1
    fi
    QUIESCED_SERVICES=1
    printf '[quiesce] Stopping existing HearthAV services before upgrade (desktop=%d hearthd=%d gate=%d)\n' \
        "$WAS_ACTIVE_DESKTOP" "$WAS_ACTIVE_HEARTHD" "$WAS_ACTIVE_GATE" >>"$LOG_FILE"
    tui_update --activity "Pausing running HearthAV services before updating (no mid-install alerts)…" --draw --in-place
    systemctl --user stop hearthav-desktop.service >>"$LOG_FILE" 2>&1 || true
    pkill -u "$(id -u)" -f "hearthav-desktop/bash_inspector\.py" 2>/dev/null || true
    sudo -n systemctl stop hearth-gate.service hearthd.service >>"$LOG_FILE" 2>&1 || true
}

run_install_rescue_only() {
    if [[ $CAN_OFFLINE -eq 0 ]]; then
        fail "Debian Live Rescue requires an x86_64 Debian/Ubuntu/Pop!_OS UEFI systemd-boot system (${OFFLINE_REASON:-unsupported})."
    fi
    select_apt_sources
    prepare_log
    write_tui_state "install-rescue"

    start_sudo_keepalive
    quiesce_existing_services

    if [[ -t 1 && ${TERM:-} != dumb && $VERBOSE -eq 0 ]]; then
        printf '\033[2J\033[H'
    fi
    tui_update --percent 5 --draw --in-place

    # Step 1: Ensure Docker, libclamav-dev, and ClamAV threat databases are ready
    local need_pkgs=()
    for p in gcc libc6-dev libclamav-dev libssl-dev clamav-freshclam dpkg-dev docker.io; do
        if [[ $p == docker.io ]] && { [[ -n $LOCAL_RESCUE_DEB ]] || command -v docker >/dev/null 2>&1; }; then
            continue
        fi
        if ! dpkg-query -W -f='${Status}\n' "$p" 2>/dev/null | grep -qx "install ok installed"; then
            need_pkgs+=("$p")
        fi
    done
    if [[ ${#need_pkgs[@]} -gt 0 ]]; then
        install_apt_prerequisites "${need_pkgs[@]}"
    fi
    if [[ -z $LOCAL_RESCUE_DEB ]]; then
        sudo -n systemctl enable --now docker.socket docker.service >>"$LOG_FILE" 2>&1 || true
    fi
    if systemctl list-unit-files clamav-freshclam.service >/dev/null 2>&1; then
        if ! systemctl is-enabled clamav-freshclam-once.timer >/dev/null 2>&1; then
            sudo -n systemctl enable --now clamav-freshclam.service >>"$LOG_FILE" 2>&1 || true
        fi
    fi
    tui_run --step 0 --pct-start 18 --pct-end 25 \
        --headline "Waiting for FreshClam threat databases (3/3)…" \
        -- bash -c "$wait_clamav_dbs_cmd"

    # Step 2: Build host-matched hearthav-offline companion (Rescue depends on hearthav-offline)
    BUILD_WORK_DIR=$(make_private_build_workdir)
    check_free_space_mib "$BUILD_WORK_DIR" 1500 "Debian Live Rescue build"
    local existing_core_stage=""
    for cand_core in "$CACHE_DIR/core-stage" "$REPO_ROOT/core-stage"; do
        if [[ -d $cand_core && ! -L $cand_core ]] && "$PY_BIN" -IB -c '
import os, pathlib, sys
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
        -- env HEARTH_VERBOSE=1 "$PY_BIN" -IB "$HEARTH_DIR/build-offline.py" "${off_args[@]}" "$off_deb"

    # Step 3: Build (or reuse verified local) HearthAV-Rescue-amd64.deb
    local rescue_deb=""
    if [[ $FORCE_REBUILD -eq 0 && -n $LOCAL_RESCUE_DEB ]]; then
        if [[ $LOCAL_RESCUE_DEB == "$CACHE_DIR/HearthAV-Rescue-amd64.deb" ]]; then
            cp -- "$LOCAL_RESCUE_DEB" "$BUILD_WORK_DIR/HearthAV-Rescue-amd64.deb"
            chmod 0600 "$BUILD_WORK_DIR/HearthAV-Rescue-amd64.deb"
            if verify_root_seal "rescue_deb" "$BUILD_WORK_DIR/HearthAV-Rescue-amd64.deb" \
               && verify_companion_deb "$BUILD_WORK_DIR/HearthAV-Rescue-amd64.deb" "hearthav-rescue"; then
                rescue_deb="$BUILD_WORK_DIR/HearthAV-Rescue-amd64.deb"
            else
                rm -f -- "$BUILD_WORK_DIR/HearthAV-Rescue-amd64.deb"
            fi
        elif verify_companion_deb "$LOCAL_RESCUE_DEB" "hearthav-rescue"; then
            rescue_deb="$LOCAL_RESCUE_DEB"
        fi
    fi
    if [[ -n $rescue_deb ]]; then
        tui_update --step 2 --status ok --detail "using verified $(basename "$rescue_deb")" --percent 80 --draw --in-place
    else
        local rescue_path
        if ! rescue_path=$(prepare_docker_path); then
            fail "Docker daemon did not become ready. Check 'sudo systemctl status docker' and $LOG_FILE."
        fi
        local rescue_out="$BUILD_WORK_DIR/rescue-out"
        local rescue_args=(--deb-only)
        [[ -n $existing_core_stage ]] && rescue_args+=(--core "$existing_core_stage")
        [[ $FORCE_REBUILD -eq 1 ]] && rescue_args+=(--refresh)
        tui_run --step 2 --pct-start 35 --pct-end 82 \
            --headline "Building Debian Live Rescue image in Docker (~5 min on first run)…" \
            -- env PATH="$rescue_path" "$PY_BIN" -IB "$HEARTH_DIR/build-rescue.py" "${rescue_args[@]}" "$rescue_out"
        rescue_deb="$rescue_out/HearthAV-Rescue-amd64.deb"
        verify_companion_deb "$rescue_deb" "hearthav-rescue" || \
            fail "build-rescue.py output failed strict script-free .deb verification. See $LOG_FILE."
        if record_cached_artifact "$rescue_deb" "$CACHE_DIR/HearthAV-Rescue-amd64.deb" 0600; then
            rescue_tree_hash > "$CACHE_DIR/rescue-tree.sha256"
            chmod 0600 "$CACHE_DIR/rescue-tree.sha256"
            write_root_seal "rescue_deb" "$CACHE_DIR/HearthAV-Rescue-amd64.deb" || true
        fi
    fi

    verify_companion_deb "$off_deb" "hearthav-offline" || \
        fail "HearthAV-Offline-amd64.deb failed strict script-free .deb verification. See $LOG_FILE."
    verify_companion_deb "$rescue_deb" "hearthav-rescue" || \
        fail "HearthAV-Rescue-amd64.deb failed strict script-free .deb verification. See $LOG_FILE."

    # Step 4: Install HearthAV-Rescue-amd64.deb + offline companion via public /tmp stage with --reinstall
    if [[ -z $APT_DEB_STAGE || ! -d $APT_DEB_STAGE ]]; then
        APT_DEB_STAGE=$(mktemp -d /tmp/hearthav-apt-debs.XXXXXXXX)
        chmod 0755 "$APT_DEB_STAGE"
    fi
    install -m 0644 -- "$off_deb" "$APT_DEB_STAGE/HearthAV-Offline-amd64.deb"
    install -m 0644 -- "$rescue_deb" "$APT_DEB_STAGE/HearthAV-Rescue-amd64.deb"
    verify_companion_deb "$APT_DEB_STAGE/HearthAV-Offline-amd64.deb" "hearthav-offline" || \
        fail "Staged HearthAV-Offline-amd64.deb failed verification."
    verify_companion_deb "$APT_DEB_STAGE/HearthAV-Rescue-amd64.deb" "hearthav-rescue" || \
        fail "Staged HearthAV-Rescue-amd64.deb failed verification."
    local expected_sha
    expected_sha=$(/usr/bin/dpkg-deb -f "$APT_DEB_STAGE/HearthAV-Rescue-amd64.deb" HearthAV-ISO-SHA256)
    [[ $expected_sha =~ ^[0-9a-f]{64}$ ]] || fail "Missing Rescue ISO layout. Retry with --install-rescue --rebuild."
    tui_run --step 3 --pct-start 82 --pct-end 94 \
        --headline "Installing HearthAV Rescue (Debian Live) package…" \
        -- /usr/bin/sudo -n -- /usr/bin/env DEBIAN_FRONTEND=noninteractive "${APT_GET[@]}" \
            -y --no-remove --reinstall install \
            "$APT_DEB_STAGE/HearthAV-Offline-amd64.deb" "$APT_DEB_STAGE/HearthAV-Rescue-amd64.deb"

    if [[ -f /usr/lib/hearthav-rescue-image/vmlinuz && -f /usr/lib/hearthav-rescue-image/initrd.img && -f /usr/lib/hearthav-offline/host.py ]]; then
        tui_run --step 3 --pct-start 94 --pct-end 99 \
            --headline "Creating and verifying the bootable Rescue ISO…" \
            -- "$PY_BIN" -IB "$HEARTH_DIR/rescue_iso.py" --expect "$expected_sha"
        if [[ $WAS_ACTIVE_HEARTHD -eq 1 ]]; then
            sudo -n systemctl start hearthd.service >>"$LOG_FILE" 2>&1 || true
        fi
        if [[ $WAS_ACTIVE_GATE -eq 1 ]]; then
            sudo -n systemctl start hearth-gate.service >>"$LOG_FILE" 2>&1 || true
        fi
        if [[ $WAS_ACTIVE_DESKTOP -eq 1 ]]; then
            systemctl --user start hearthav-desktop.service >>"$LOG_FILE" 2>&1 || true
        fi
        INSTALL_COMMITTED=1
        DONE_JSON=$("$PY_BIN" -c '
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
')
        tui_update --step 3 --status ok --detail "verified vmlinuz, initrd.img & host.py" \
            --percent 100 --headline "Debian Live Rescue is ready!" --callout-json "$DONE_JSON" --draw --in-place
        exit 0
    else
        fail "HearthAV Rescue package did not install required files (/usr/lib/hearthav-rescue-image/{vmlinuz,initrd.img} and /usr/lib/hearthav-offline/host.py). Check $LOG_FILE."
    fi
}

# ── Direct CLI Action Routing ────────────────────────────────────────────────
if [[ $ACTION == "uninstall" ]]; then
    run_uninstall 0
elif [[ $ACTION == "purge" ]]; then
    run_uninstall 1
elif [[ $ACTION == "install-rescue" ]]; then
    run_install_rescue_only
fi

# Delegate SteamOS before preview (--check) or Linux-native core/BPF/Rescue options menu.
if [[ $PKG_FAMILY == "steam" ]]; then
    if [[ $CHECK_ONLY -eq 1 ]]; then
        exec /bin/sh "$HEARTH_DIR/install.sh" --terminal --check
    fi
    exec /bin/sh "$HEARTH_DIR/install.sh" --terminal --yes
fi

# ── Preview-only (--check) ───────────────────────────────────────────────────
write_tui_state "install"

if [[ $CHECK_ONLY -eq 1 ]]; then
    CHECK_LINES=()
    if [[ $PKG_FAMILY == apt ]]; then
        select_apt_sources
        CHECK_LINES+=("APT distribution archives only (${APT_GET[2]#*=}).")
    fi
    if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
        CHECK_LINES+=("Packages to install (${#MISSING_PKGS[@]}): ${MISSING_PKGS[*]}")
    else
        CHECK_LINES+=("System packages: all required build and runtime packages are installed.")
    fi
    if [[ $OPT_UNIFIED -eq 1 ]]; then
        CHECK_LINES+=("Rust toolchain: $(if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then echo 'cached (root-sealed)'; elif cargo_is_modern; then rustc --version; else echo 'will install stable via rustup'; fi)")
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
    fi
    if [[ $OPT_RESCUE -eq 0 && $CAN_OFFLINE -eq 1 ]]; then
        CHECK_LINES+=("Debian Live Offline Recovery: skipped by --no-rescue (barebones recovery is disabled)")
    elif [[ $OPT_RESCUE -eq 1 ]]; then
        CHECK_LINES+=("HearthAV Rescue will be installed and a bootable ISO saved in ~/HearthAV-Rescue/.")
    fi
    CHECK_LINES+=("Preview complete (--check). No changes were made to your computer.")
    CALLOUT_JSON=$("$PY_BIN" -c '
import json, sys
print(json.dumps({"title": "Preview Only (--check)", "tone": "ok", "lines": sys.argv[1:]}))
' "${CHECK_LINES[@]}")
    tui_update --headline "Recommended protection preview — no changes made" --callout-json "$CALLOUT_JSON"
    tui_render --no-activity
    exit 0
fi

# ── Interactive GUI-Options Menu (default when opening without -y) ───────────
if [[ $AUTO_YES -eq 0 ]]; then
    if [[ ! -t 0 ]] && ! { : </dev/tty; } 2>/dev/null; then
        fail "Standard input is not interactive. Re-run with --yes (-y) to install without prompting."
    fi
    CHOICE_JSON="$WORK_DIR/menu-choice.json"
    "$PY_BIN" -IB "$TUI_PY" menu --state "$TUI_STATE" --out "$CHOICE_JSON" "${TUI_FLAGS[@]}"
    CHOSEN_ACTION=$("$PY_BIN" -IB -c 'import json, sys; print(json.load(open(sys.argv[1])).get("action", "quit"))' "$CHOICE_JSON")
    case "$CHOSEN_ACTION" in
        quit)
            printf '\n  No changes were made.\n'
            exit 0
            ;;
        uninstall)
            AUTO_YES=1
            run_uninstall 0
            ;;
        purge)
            AUTO_YES=1
            run_uninstall 1
            ;;
        install)
            eval "$("$PY_BIN" -IB -c '
import json, sys
opts = json.load(open(sys.argv[1])).get("options", {})
mapping = {
    "unified": "OPT_UNIFIED", "bpf_lsm": "OPT_BPF_LSM", "gate": "OPT_GATE",
    "watch": "OPT_WATCH", "enhanced": "OPT_ENHANCED", "inspector": "OPT_INSPECTOR",
    "quarantine": "OPT_QUARANTINE", "pause": "OPT_PAUSE", "immune": "OPT_IMMUNE",
    "rescue": "OPT_RESCUE", "desktop": "OPT_DESKTOP",
}
for k, var in mapping.items():
    if k in opts:
        print(f"{var}={1 if opts[k] else 0}")
' "$CHOICE_JSON")"
            OPT_OFFLINE=$OPT_RESCUE
            write_tui_state "install"
            ;;
    esac
fi

if [[ $PKG_FAMILY == apt ]]; then
    select_apt_sources
fi

prepare_log

# Request sudo ONCE cleanly before entering the live in-place dashboard
start_sudo_keepalive

# Switch into the live dashboard
if [[ -t 1 && ${TERM:-} != dumb && $VERBOSE -eq 0 ]]; then
    printf '\033[2J\033[H'
fi
tui_update --percent 4 --headline "Starting HearthAV installation…" --draw --in-place

# Quiesce running HearthAV services BEFORE Step 1 so no mid-install alerts fire.
quiesce_existing_services

# ── Step 1: System packages, FreshClam, Docker & BPF LSM boot activation ─────
if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
    if [[ $PKG_FAMILY == "apt" ]]; then
        install_apt_prerequisites "${MISSING_PKGS[@]}"
    else
        tui_run --step 0 --pct-start 5 --pct-end 18 \
            --headline "Installing ${#MISSING_PKGS[@]} Linux build & security packages…" \
            -- sudo -n dnf install -y "${MISSING_PKGS[@]}"
    fi
else
    tui_update --step 0 --status ok --detail "all packages already installed" --percent 18 \
        --activity "All required Linux build and runtime packages are already installed." --draw --in-place
fi

if systemctl list-unit-files clamav-freshclam.service >/dev/null 2>&1; then
    if ! systemctl is-enabled clamav-freshclam-once.timer >/dev/null 2>&1; then
        sudo -n systemctl enable --now clamav-freshclam.service >>"$LOG_FILE" 2>&1 || true
    fi
fi

if [[ $OPT_RESCUE -eq 1 && -z $LOCAL_RESCUE_DEB && $USE_CACHED_BUNDLE -eq 0 ]]; then
    if systemctl list-unit-files docker.service >/dev/null 2>&1; then
        sudo -n systemctl enable --now docker.socket docker.service >>"$LOG_FILE" 2>&1 || true
    fi
fi

if [[ ! -e "$HOME/Downloads" ]]; then
    mkdir -p -m 0755 "$HOME/Downloads"
    tui_update --activity "Created ~/Downloads for download scanning and HearthGate." --draw --in-place
fi

# ── Steps 2–4: Build (or reuse verified cached local bundle) ─────────────────
BUILD_WORK_DIR=$(make_private_build_workdir)
if [[ $USE_CACHED_BUNDLE -eq 0 ]]; then
    local_need_mib=600
    [[ $OPT_UNIFIED -eq 1 ]] && local_need_mib=$((local_need_mib + 600))
    [[ $OPT_RESCUE -eq 1 ]]  && local_need_mib=$((local_need_mib + 1200))
    check_free_space_mib "$BUILD_WORK_DIR" "$local_need_mib" "HearthAV local build & staging"
else
    check_free_space_mib "$BUILD_WORK_DIR" 600 "cached HearthAV bundle copy"
fi
CORE_BUILT=0
CORE_REQUESTED=$OPT_UNIFIED
OFFLINE_DEB=""
RESCUE_DEB="$LOCAL_RESCUE_DEB"
SETUP_BUNDLE="$BUILD_WORK_DIR/HearthAV-Setup.run"

if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
    cp -- "$CACHE_DIR/HearthAV-Setup.run" "$SETUP_BUNDLE"
    chmod 0700 "$SETUP_BUNDLE"
    if ! verify_cached_artifact "$SETUP_BUNDLE" "$CACHE_DIR/HearthAV-Setup.run.sha256" \
         || ! verify_root_seal "setup_bundle" "$SETUP_BUNDLE" \
         || ! "$PY_BIN" -IB "$HEARTH_DIR/build-setup.py" --check-source "$SETUP_BUNDLE" >/dev/null 2>&1; then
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
        elif command -v rustup >/dev/null 2>&1; then
            if tui_run --step 1 --pct-start 21 --pct-end 28 --allow-warn \
                --headline "Updating user-local Rust toolchain via rustup…" \
                -- bash -c 'rustup toolchain install stable --profile minimal && rustup default stable'; then
                export PATH="$HOME/.cargo/bin:$PATH"
            fi
            cargo_is_modern || OPT_UNIFIED=0
        else
            if tui_run --step 1 --pct-start 21 --pct-end 28 --allow-warn \
                --headline "Installing user-local stable Rust compiler (~/.cargo/bin)…" \
                -- bash -c 'curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable --no-modify-path'; then
                export PATH="$HOME/.cargo/bin:$PATH"
            fi
            cargo_is_modern || OPT_UNIFIED=0
        fi
    else
        tui_update --step 1 --status skip --detail "not required" --percent 28 --draw --in-place
    fi

    # ── Step 3: Build Unified eBPF/Rust Core ─────────────────────────────────
    CORE_STAGE="$BUILD_WORK_DIR/core-stage"
    if [[ $OPT_UNIFIED -eq 1 ]]; then
        if tui_run --step 2 --pct-start 29 --pct-end 52 --allow-warn \
            --headline "Compiling Unified eBPF/Rust Defense Core (first build takes ~3–5 min)…" \
            -- bash -c 'cd "$1/core" && cargo fetch --locked --target "$3" && "$4" -IB "$1/build-core.py" --unified "$2"' _ "$HEARTH_DIR" "$CORE_STAGE" "$RUST_TARGET" "$PY_BIN"; then
            CORE_BUILT=1
            tui_update --step 2 --status ok --detail "hearthd + hearth-ctl + scan worker" --percent 52 --draw --in-place
        else
            rm -rf -- "$CORE_STAGE"
            CORE_BUILT=0
            tui_update --step 2 --status warn --detail "fallback to Desktop + Offline scanner" --percent 52 --draw --in-place
        fi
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
            -- env HEARTH_VERBOSE=1 "$PY_BIN" -IB "$HEARTH_DIR/build-offline.py" "${OFFLINE_ARGS[@]}" "$OFFLINE_TARGET"
        OFFLINE_DEB=$OFFLINE_TARGET
        verify_companion_deb "$OFFLINE_DEB" "hearthav-offline" || \
            fail "HearthAV-Offline-amd64.deb failed strict script-free .deb verification. Check $LOG_FILE."

        if [[ $FORCE_REBUILD -eq 0 && -n $RESCUE_DEB ]]; then
            if [[ $RESCUE_DEB == "$CACHE_DIR/HearthAV-Rescue-amd64.deb" ]]; then
                cp -- "$RESCUE_DEB" "$BUILD_WORK_DIR/HearthAV-Rescue-amd64.deb"
                chmod 0600 "$BUILD_WORK_DIR/HearthAV-Rescue-amd64.deb"
                if verify_root_seal "rescue_deb" "$BUILD_WORK_DIR/HearthAV-Rescue-amd64.deb" \
                   && verify_companion_deb "$BUILD_WORK_DIR/HearthAV-Rescue-amd64.deb" "hearthav-rescue"; then
                    RESCUE_DEB="$BUILD_WORK_DIR/HearthAV-Rescue-amd64.deb"
                else
                    rm -f -- "$BUILD_WORK_DIR/HearthAV-Rescue-amd64.deb"
                    RESCUE_DEB=""
                fi
            elif ! verify_companion_deb "$RESCUE_DEB" "hearthav-rescue"; then
                RESCUE_DEB=""
            fi
        else
            RESCUE_DEB=""
        fi
        if [[ -n $RESCUE_DEB ]]; then
            tui_update --activity "Reusing verified local Debian Live Rescue image: $(basename "$RESCUE_DEB")" --percent 64 --draw --in-place
        else
            if ! command -v docker >/dev/null 2>&1; then
                fail "Debian Live Offline Recovery requires Docker (docker.io), but docker is not available. Install docker.io and re-run ./install-hearthav.sh. Full log: $LOG_FILE"
            fi
            tui_run --step 3 --pct-start 58 --pct-end 60 \
                --headline "Waiting for FreshClam threat databases before building Debian Live Rescue…" \
                -- bash -c "$wait_clamav_dbs_cmd"
            RESCUE_OUT="$BUILD_WORK_DIR/rescue-out"
            RESCUE_ARGS=(--deb-only)
            [[ $CORE_BUILT -eq 1 ]] && RESCUE_ARGS+=(--core "$CORE_STAGE")
            [[ $FORCE_REBUILD -eq 1 ]] && RESCUE_ARGS+=(--refresh)
            RESCUE_PATH=$(prepare_docker_path) || \
                fail "Docker daemon did not become ready for Debian Live Rescue. Check 'sudo systemctl status docker' and $LOG_FILE."
            tui_run --step 3 --pct-start 60 --pct-end 68 \
                --headline "Building Debian Live Rescue image in Docker (~5 min on first run)…" \
                -- env PATH="$RESCUE_PATH" "$PY_BIN" -IB "$HEARTH_DIR/build-rescue.py" "${RESCUE_ARGS[@]}" "$RESCUE_OUT"
            [[ -f "$RESCUE_OUT/HearthAV-Rescue-amd64.deb" ]] || \
                fail "build-rescue.py finished without producing HearthAV-Rescue-amd64.deb. Check $LOG_FILE."
            RESCUE_DEB="$RESCUE_OUT/HearthAV-Rescue-amd64.deb"
            verify_companion_deb "$RESCUE_DEB" "hearthav-rescue" || \
                fail "build-rescue.py output failed strict script-free .deb verification. Check $LOG_FILE."
            if record_cached_artifact "$RESCUE_DEB" "$CACHE_DIR/HearthAV-Rescue-amd64.deb" 0600; then
                rescue_tree_hash > "$CACHE_DIR/rescue-tree.sha256"
                chmod 0600 "$CACHE_DIR/rescue-tree.sha256"
                write_root_seal "rescue_deb" "$CACHE_DIR/HearthAV-Rescue-amd64.deb" || true
            fi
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
        -- "$PY_BIN" -IB "$HEARTH_DIR/build-setup.py" "${BUILD_SETUP_ARGS[@]}" "$SETUP_BUNDLE"

    if record_cached_artifact "$SETUP_BUNDLE" "$CACHE_DIR/HearthAV-Setup.run" 0700; then
        core_tree_hash > "$CACHE_DIR/core-tree.sha256"
        chmod 0600 "$CACHE_DIR/core-tree.sha256"
        if [[ $OPT_RESCUE -eq 1 ]]; then
            rescue_tree_hash > "$CACHE_DIR/rescue-tree.sha256"
            chmod 0600 "$CACHE_DIR/rescue-tree.sha256"
        fi
        write_root_seal "setup_bundle" "$CACHE_DIR/HearthAV-Setup.run" || true
    fi
    if [[ $OPT_RESCUE -eq 1 ]]; then
        tui_update --step 3 --status ok --detail "Debian Live Rescue bundled & cached" --percent 72 --draw --in-place
    else
        tui_update --step 3 --status skip --detail "offline recovery disabled" --percent 72 --draw --in-place
    fi
fi

# ── Step 5: Configure BPF LSM (only if Core built) & run installer ───────────
if [[ $WILL_ACTIVATE_BPF_LSM -eq 1 && $CORE_BUILT -eq 1 ]]; then
    enable_bpf_lsm_boot
    if [[ $BPF_LSM_CONFIGURED_NOW -eq 1 ]]; then
        tui_update --step 0 --detail "packages ready · BPF LSM enabled ($BOOTLOADER)" --draw --in-place
    fi
fi

SETUP_ARGS=()
[[ $OPT_ENHANCED -eq 1 ]]   && SETUP_ARGS+=(--enhanced)         || SETUP_ARGS+=(--no-enhanced)
[[ $OPT_INSPECTOR -eq 1 ]]  && SETUP_ARGS+=(--inspector)        || SETUP_ARGS+=(--no-inspector)
[[ $OPT_QUARANTINE -eq 1 ]] && SETUP_ARGS+=(--auto-quarantine)  || SETUP_ARGS+=(--no-auto-quarantine)
[[ $OPT_PAUSE -eq 1 ]]      && SETUP_ARGS+=(--pause-process)    || SETUP_ARGS+=(--no-pause-process)
[[ $OPT_IMMUNE -eq 1 ]]     && SETUP_ARGS+=(--immune-heal)      || SETUP_ARGS+=(--no-immune-heal)
[[ $OPT_DESKTOP -eq 1 ]]    && SETUP_ARGS+=(--desktop-shortcut) || SETUP_ARGS+=(--no-desktop-shortcut)
[[ $OPT_WATCH -eq 0 ]]      && SETUP_ARGS+=(--no-autostart)

EFFECTIVE_GATE="off"
if [[ $CORE_BUILT -eq 1 ]]; then
    SETUP_ARGS+=(--unified --wall "$BEST_WALL")
    if [[ $OPT_GATE -eq 1 ]] && "$PY_BIN" -IB -c '
import os, stat
from pathlib import Path
home, dl = Path.home(), Path.home() / "Downloads"
ok = all(stat.S_ISDIR((m := p.lstat()).st_mode) and m.st_uid == os.getuid() and not (m.st_mode & 0o022) for p in (home, dl))
raise SystemExit(0 if ok else 1)
' 2>/dev/null; then
        EFFECTIVE_GATE="enforce"
    fi
    SETUP_ARGS+=(--gate "$EFFECTIVE_GATE")
elif [[ $OPT_WATCH -eq 0 ]]; then
    SETUP_ARGS+=(--scanner-only)
fi

if [[ $OPT_RESCUE -eq 1 && -n $RESCUE_DEB ]]; then
    SETUP_ARGS+=(--offline --rescue)
else
    SETUP_ARGS+=(--no-offline --no-rescue)
fi

clear_post_reboot_helper

if [[ $USE_GUI -eq 1 && ( -n ${DISPLAY:-} || -n ${WAYLAND_DISPLAY:-} ) ]]; then
    tui_update --step 4 --status running --headline "Opening graphical HearthAV setup window…" --percent 75 --draw --in-place
    HEARTH_VERBOSE=1 /bin/sh "$SETUP_BUNDLE" "${SETUP_ARGS[@]}"
    tui_update --step 4 --status ok --detail "graphical setup complete" --percent 94 --draw --in-place
else
    tui_run --step 4 --pct-start 72 --pct-end 94 \
        --headline "Installing HearthAV, services, ClamAV test & selected protections…" \
        -- env HEARTH_VERBOSE=1 HEARTH_NONINTERACTIVE_SUDO=1 /bin/sh "$SETUP_BUNDLE" --terminal --yes "${SETUP_ARGS[@]}"
fi

# ── Step 6: Verify actual on-disk state & active services ────────────────────
if [[ $BPF_LSM_CONFIGURED_NOW -eq 1 && $CORE_BUILT -eq 1 ]]; then
    schedule_post_reboot_hearthwall
fi

VERIFY_FAILURES=()
if [[ $OPT_RESCUE -eq 1 ]]; then
    [[ -f /usr/lib/hearthav-rescue-image/vmlinuz ]] || VERIFY_FAILURES+=("missing /usr/lib/hearthav-rescue-image/vmlinuz")
    [[ -f /usr/lib/hearthav-rescue-image/initrd.img ]] || VERIFY_FAILURES+=("missing /usr/lib/hearthav-rescue-image/initrd.img")
    [[ -f /usr/lib/hearthav-offline/host.py ]] || VERIFY_FAILURES+=("missing /usr/lib/hearthav-offline/host.py")
    "$PY_BIN" -IB "$HEARTH_DIR/rescue_iso.py" --verify >>"$LOG_FILE" 2>&1 || \
        VERIFY_FAILURES+=("missing or mismatched ISO or checksum in ~/HearthAV-Rescue/")
    systemctl cat hearthav-offline.service >/dev/null 2>&1 || VERIFY_FAILURES+=("missing hearthav-offline.service unit")
fi
if [[ $OPT_WATCH -eq 1 ]]; then
    systemctl --user is-active --quiet hearthav-desktop.service || VERIFY_FAILURES+=("hearthav-desktop.service is not active")
fi
if [[ $CORE_BUILT -eq 1 ]]; then
    systemctl is-active --quiet hearthd.service || VERIFY_FAILURES+=("hearthd.service is not active")
fi

if [[ ${#VERIFY_FAILURES[@]} -gt 0 ]]; then
    FAIL_LINES=(
        "Post-install verification failed — HearthAV will NOT claim full protection:"
        "${VERIFY_FAILURES[@]}"
        "Inspect $LOG_FILE and retry ./install-hearthav.sh (or --install-rescue)."
    )
    CALLOUT_JSON=$("$PY_BIN" -c '
import json, sys
print(json.dumps({"title": "Installation Verification Failed", "tone": "fail", "lines": sys.argv[1:]}))
' "${FAIL_LINES[@]}")
    tui_update --step 5 --status fail --detail "verification failed (${#VERIFY_FAILURES[@]} issue(s))" --percent 100 \
        --headline "Installation incomplete — action required!" --callout-json "$CALLOUT_JSON" --draw --in-place
    exit 1
fi

INSTALL_COMMITTED=1
DONE_LINES=()
STEP6_STATUS="ok"
STEP6_DETAIL="post-install checks passed"
if [[ $BPF_LSM_CONFIGURED_NOW -eq 1 && $CORE_BUILT -eq 1 ]]; then
    DONE_TITLE="Reboot Once to Activate BPF LSM & HearthWall"
    DONE_TONE="warn"
    DONE_LINES+=(
        "BPF LSM has been enabled in $BOOTLOADER (all existing security modules preserved)."
        "After you restart and sign in, HearthAV will pop up once to finish enabling"
        "HearthWall + full kernel LSM enforcement (or re-run ./install-hearthav.sh in ~10s)."
        "Headless / Sway / Hyprland / i3 manual step after reboot: bash \"$AUTOSTART_SCRIPT\""
    )
    [[ -n $BPF_LSM_UNDO_CMD ]] && DONE_LINES+=("Revert boot setting anytime: $BPF_LSM_UNDO_CMD")
else
    DONE_TITLE="HearthAV $VERSION installed"
    DONE_TONE="ok"
    DONE_LINES+=(
        "Open HearthAV from Applications or run 'hearthav gui'."
    )
fi

if [[ $CORE_REQUESTED -eq 1 && $CORE_BUILT -eq 0 ]]; then
    STEP6_STATUS="warn"
    STEP6_DETAIL="file scanner only"
    DONE_TONE="warn"
    DONE_LINES+=("The Unified Core build failed. Check $LOG_FILE before retrying.")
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

CALLOUT_JSON=$("$PY_BIN" -c '
import json, sys
print(json.dumps({"title": sys.argv[1], "tone": sys.argv[2], "lines": sys.argv[3:]}))
' "$DONE_TITLE" "$DONE_TONE" "${DONE_LINES[@]}")

tui_update --step 5 --status "$STEP6_STATUS" --detail "$STEP6_DETAIL" --percent 100 \
    --headline "HearthAV installation complete" \
    --callout-json "$CALLOUT_JSON" --draw --in-place

# Reliable /dev/tty prompt to launch HearthAV immediately
APP_BIN="$APP_DIR/hearthav"
if [[ $USE_GUI -eq 0 && $NO_LAUNCH -eq 0 && -x $APP_BIN && ( -n ${DISPLAY:-} || -n ${WAYLAND_DISPLAY:-} ) ]]; then
    if [[ $AUTO_YES -eq 0 && ( -r /dev/tty || -t 0 ) ]]; then
        reply=$(read_tty $'\n  '"${C_BOLD}Open HearthAV now? [Y/n]: ${C_RESET}")
        if [[ -z $reply || ${reply,,} == y || ${reply,,} == yes ]]; then
            nohup "$APP_BIN" gui >/dev/null 2>&1 &
            printf '  %s✓ HearthAV is opening!%s\n' "$C_GREEN" "$C_RESET"
        fi
    fi
fi
