#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# HearthAV One-Command Source Installer (Maximum Protection)
#
# Builds HearthAV directly from this cloned repository and installs it with the
# highest supported protection settings enabled — no large GitHub binary
# download required.
set -euo pipefail
umask 022

REPO_ROOT=$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
HEARTH_DIR="$REPO_ROOT/HearthAV"

# ── Terminal formatting (plain text if not a TTY or NO_COLOR is set) ─────────
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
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

info()  { printf '%s\n' "$*"; }
ok()    { printf '%s✓ %s%s\n' "$C_GREEN" "$*" "$C_RESET"; }
warn()  { printf '%s! %s%s\n' "$C_YELLOW" "$*" "$C_RESET" >&2; }
fail()  { printf '%s✗ %s%s\n' "$C_RED" "$*" "$C_RESET" >&2; exit 1; }
step()  {
    local pct=$1 title=$2
    printf '\n%s[%3d%%] %s%s\n' "$C_CYAN" "$pct" "$title" "$C_RESET"
    printf '%s────────────────────────────────────────────────────────────%s\n' "$C_DIM" "$C_RESET"
}

usage() {
    cat <<'EOF'
HearthAV One-Command Source Installer (Maximum Protection)

Usage:
  ./install-hearthav.sh [OPTIONS]

Run this as your regular desktop user (do NOT use sudo). It builds HearthAV
directly from this cloned repository and installs it with maximum supported
protection enabled.

Options:
  -y, --yes          Skip the initial confirmation prompt and launch prompt.
  --check            Preview what would be built and enabled without changing
                     your computer.
  --gui              After building, open the graphical HearthAV setup window
                     with all maximum-protection options pre-checked so you can
                     review or adjust them before installing.
  --with-rescue      Also build and install the Debian Live Rescue offline
                     scanner image (requires Docker, takes several extra minutes).
  --skip-core        Skip compiling the Rust/eBPF Unified Core (installs full
                     Desktop, Enhanced Monitoring, Bash Inspector, Auto-Quarantine,
                     Process Pause, HearthImmune, and Offline Boot Scanner).
  --no-launch        Do not offer to open HearthAV after installation finishes.
  -h, --help         Show this help message and exit.
EOF
}

# ── Parse arguments ──────────────────────────────────────────────────────────
AUTO_YES=0
CHECK_ONLY=0
USE_GUI=0
WITH_RESCUE=0
SKIP_CORE=0
NO_LAUNCH=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        -y|--yes)        AUTO_YES=1 ;;
        --check)         CHECK_ONLY=1 ;;
        --gui)           USE_GUI=1 ;;
        --with-rescue)   WITH_RESCUE=1 ;;
        --skip-core)     SKIP_CORE=1 ;;
        --no-launch)     NO_LAUNCH=1 ;;
        -h|--help)       usage; exit 0 ;;
        *)
            warn "Unknown option: $1"
            usage >&2
            exit 2
            ;;
    esac
    shift
done

# ── Sanity checks ────────────────────────────────────────────────────────────
if [[ $EUID -eq 0 ]]; then
    fail "Please run ./install-hearthav.sh as your regular user (without sudo). It will ask for your password only when needed."
fi

if [[ ! -f "$HEARTH_DIR/setup_desktop.py" || ! -f "$HEARTH_DIR/build-setup.py" ]]; then
    fail "Could not find HearthAV source files under $HEARTH_DIR. Run this script from the cloned HearthAV repository."
fi

if [[ ! -r /etc/os-release ]]; then
    fail "Could not detect your Linux distribution (/etc/os-release is missing)."
fi

# ── Cleanup trap (temp build folder + sudo keep-alive) ───────────────────────
WORK_DIR=""
SUDO_KEEPALIVE_PID=""

cleanup() {
    if [[ -n $SUDO_KEEPALIVE_PID ]]; then
        kill "$SUDO_KEEPALIVE_PID" 2>/dev/null || true
    fi
    if [[ -n $WORK_DIR && -d $WORK_DIR ]]; then
        rm -rf -- "$WORK_DIR"
    fi
}
trap cleanup EXIT

# ── Detect Linux distribution & system capabilities ──────────────────────────
OS_ID=""
OS_ID_LIKE=""
OS_PRETTY="Linux"
OS_VERSION_ID=""
while IFS='=' read -r k v; do
    v=${v#\"}; v=${v%\"}
    case "$k" in
        ID)          OS_ID=${v,,} ;;
        ID_LIKE)     OS_ID_LIKE=${v,,} ;;
        PRETTY_NAME) OS_PRETTY=$v ;;
        VERSION_ID)  OS_VERSION_ID=$v ;;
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

ARCH=$(uname -m)
VERSION=$(sed -n 's/^RELEASE = "\([^"]*\)"$/\1/p' "$HEARTH_DIR/guard.py" | head -n 1)
VERSION=${VERSION:-4.1}

CAN_UNIFIED=0
UNIFIED_REASON=""
if [[ $SKIP_CORE -eq 1 ]]; then
    UNIFIED_REASON="skipped by --skip-core"
elif [[ $PKG_FAMILY == "steam" ]]; then
    UNIFIED_REASON="not available on SteamOS"
elif [[ $ARCH != "x86_64" ]]; then
    UNIFIED_REASON="requires 64-bit x86_64 (detected $ARCH)"
elif [[ ! -e /sys/kernel/btf/vmlinux ]]; then
    UNIFIED_REASON="kernel BTF (/sys/kernel/btf/vmlinux) is not available"
elif [[ ! -e /sys/fs/cgroup/cgroup.controllers ]]; then
    UNIFIED_REASON="cgroup v2 is not mounted"
else
    CAN_UNIFIED=1
fi

BEST_WALL="off"
WALL_NOTE=""
if [[ $CAN_UNIFIED -eq 1 ]]; then
    LSMS=""
    [[ -r /sys/kernel/security/lsm ]] && LSMS=$(tr -d '\n' < /sys/kernel/security/lsm)
    SELINUX_ENFORCING=0
    if [[ -r /sys/fs/selinux/enforce ]] && [[ $(tr -d '\n' < /sys/fs/selinux/enforce) == "1" ]]; then
        SELINUX_ENFORCING=1
    fi
    if [[ -n $LSMS && ",$LSMS," != *",bpf,"* ]]; then
        BEST_WALL="off"
        WALL_NOTE="BPF LSM is not enabled on this boot's kernel (HearthGate & all other layers stay at maximum)"
    elif [[ $SELINUX_ENFORCING -eq 1 ]]; then
        BEST_WALL="shadow"
        WALL_NOTE="SELinux is enforcing, so HearthWall uses Observe mode (shadow)"
    else
        BEST_WALL="autonomous"
        WALL_NOTE="Automatic limits (autonomous) — confirm a firewall profile in Network to activate blocking"
    fi
fi

CAN_OFFLINE=0
if [[ $PKG_FAMILY == "apt" && $ARCH == "x86_64" && -d /sys/firmware/efi/efivars && -f /usr/sbin/mkinitramfs && -f /usr/bin/bootctl ]]; then
    CAN_OFFLINE=1
fi

LOCAL_RESCUE_DEB=""
for candidate in \
    "$REPO_ROOT/dist-all-in-one/HearthAV-Rescue-amd64.deb" \
    "$REPO_ROOT/HearthAV-Rescue-amd64.deb"; do
    if [[ -f $candidate && ! -L $candidate ]]; then
        LOCAL_RESCUE_DEB=$candidate
        break
    fi
done

# ── Compute required system packages ─────────────────────────────────────────
APT_PKGS=(
    gcc g++ libc6-dev linux-libc-dev
    libclamav-dev libssl-dev clamav-freshclam
    python3 python3-dev python3-gi gir1.2-gtk-3.0 gir1.2-gtklayershell-0.1
    librsvg2-common libnotify-bin nftables
    curl ca-certificates dpkg-dev make pkg-config
)
if [[ $CAN_UNIFIED -eq 1 ]]; then
    APT_PKGS+=(clang cmake libelf-dev zlib1g-dev libnftables-dev)
fi

DNF_PKGS=(
    gcc gcc-c++ glibc-devel kernel-headers
    clamav-devel openssl-devel clamav-freshclam
    python3 python3-devel python3-gobject gtk3 librsvg2 libnotify nftables
    curl ca-certificates make pkgconf-pkg-config
)
if [[ $OS_ID != "rhel" || ${OS_VERSION_ID%%.*} != "10" ]]; then
    DNF_PKGS+=(gtk-layer-shell)
fi
if [[ $CAN_UNIFIED -eq 1 ]]; then
    DNF_PKGS+=(clang cmake elfutils-libelf elfutils-libelf-devel zlib-devel nftables-devel)
fi

missing_packages() {
    local pkg
    if [[ $PKG_FAMILY == "apt" ]]; then
        for pkg in "${APT_PKGS[@]}"; do
            if ! dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -qx "install ok installed"; then
                printf '%s\n' "$pkg"
            fi
        done
    elif [[ $PKG_FAMILY == "dnf" ]]; then
        for pkg in "${DNF_PKGS[@]}"; do
            if ! rpm -q "$pkg" >/dev/null 2>&1; then
                printf '%s\n' "$pkg"
            fi
        done
    fi
}

# Prefer user-local rustup toolchain over older distro cargo packages.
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

# ── Friendly summary banner ──────────────────────────────────────────────────
printf '\n%s============================================================%s\n' "$C_CYAN" "$C_RESET"
printf '%s  HearthAV %s — One-Command Installer (Max Protection)%s\n' "$C_BOLD" "$VERSION" "$C_RESET"
printf '%s============================================================%s\n\n' "$C_CYAN" "$C_RESET"

info "System detected : $OS_PRETTY ($ARCH, $PKG_FAMILY)"
info "Source folder   : $REPO_ROOT"
info ""
info "${C_BOLD}Maximum protection features that will be built and enabled:${C_RESET}"
if [[ $CAN_UNIFIED -eq 1 ]]; then
    ok "Unified eBPF/Rust Defense Core (hearthd + hearth-ctl + scan worker)"
    ok "HearthGate: Check and block direct launches from ~/Downloads (enforce)"
    if [[ $BEST_WALL == "off" ]]; then
        warn "HearthWall: Off — $WALL_NOTE"
    else
        ok "HearthWall: $WALL_NOTE"
    fi
else
    warn "Unified eBPF/Rust Defense Core: Unavailable ($UNIFIED_REASON)"
fi
ok "Real-time background file & process monitoring at sign-in"
ok "Enhanced monitoring (high sensitivity, deep review, 5-min sweeps, 2s process monitor)"
ok "Bash command clipboard inspector (with GNOME Wayland extension if applicable)"
ok "Automatic quarantine & 5-second process pause for twice-confirmed downloads"
ok "HearthImmune persistence baseline & surgical recovery"
if [[ $CAN_OFFLINE -eq 1 ]]; then
    ok "Offline Boot Scanner (pre-OS systemd-boot scanner built natively for your system)"
fi
if [[ -n $LOCAL_RESCUE_DEB ]]; then
    ok "HearthAV Rescue (Debian Live graphical scanner — using local package)"
elif [[ $WITH_RESCUE -eq 1 ]]; then
    ok "HearthAV Rescue (Debian Live graphical scanner — will build via Docker)"
else
    info "  ${C_DIM}• Optional Debian Live Rescue image: skipped for fast setup (re-run with --with-rescue to add)${C_RESET}"
fi
if [[ -d "$HOME/Desktop" ]]; then
    ok "Desktop shortcut (~/Desktop/HearthAV.desktop) + Applications menu entry"
else
    ok "Applications menu entry"
fi

mapfile -t MISSING_PKGS < <(missing_packages)

if [[ $CHECK_ONLY -eq 1 ]]; then
    info ""
    if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
        info "System packages that would be installed: ${MISSING_PKGS[*]}"
    else
        info "System packages: all required build & runtime packages are already installed."
    fi
    if [[ $CAN_UNIFIED -eq 1 ]]; then
        if cargo_is_modern; then
            info "Rust toolchain: $(rustc --version) (ready)"
        else
            info "Rust toolchain: would install user-local stable Rust via rustup into ~/.cargo/bin"
        fi
    fi
    info ""
    ok "Preview complete (--check). No changes were made to your computer."
    exit 0
fi

# ── Single confirmation prompt ───────────────────────────────────────────────
info ""
if [[ $CAN_UNIFIED -eq 1 ]]; then
    info "This builds HearthAV directly on your computer (typically 3–8 minutes on the first build)."
else
    info "This builds HearthAV directly on your computer (typically 1–3 minutes)."
fi
info "You will be asked for your password once to install system packages and start services."

if [[ $AUTO_YES -eq 0 ]]; then
    if [[ -t 0 ]]; then
        printf '\n%sPress Enter to begin installing HearthAV, or Ctrl+C to cancel...%s ' "$C_BOLD" "$C_RESET"
        read -r _
    else
        fail "Standard input is not interactive. Re-run with --yes (-y) to install without prompting."
    fi
fi

# ── Step 1: Install missing build & runtime dependencies ─────────────────────
step 10 "Step 1 of 6 — Installing required Linux build & security packages"

if [[ $PKG_FAMILY == "steam" ]]; then
    info "SteamOS detected — delegating directly to HearthAV's SteamOS guided setup..."
    exec /bin/sh "$HEARTH_DIR/install.sh" --terminal --yes
fi

# Ask for sudo password once up front and keep it alive during compilation.
if command -v sudo >/dev/null 2>&1; then
    info "Requesting administrator permission (sudo) for package setup and services..."
    sudo -v || fail "Administrator permission is required to install HearthAV."
    (
        while kill -0 "$$" 2>/dev/null; do
            sudo -n true 2>/dev/null || exit 0
            sleep 50
        done
    ) &
    SUDO_KEEPALIVE_PID=$!
fi

if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
    info "Installing ${#MISSING_PKGS[@]} package(s): ${MISSING_PKGS[*]}"
    if [[ $PKG_FAMILY == "apt" ]]; then
        sudo apt-get update
        sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove "${MISSING_PKGS[@]}"
    else
        sudo dnf install -y "${MISSING_PKGS[@]}"
    fi
    ok "System packages installed."
else
    ok "All required Linux build and runtime packages are already installed."
fi

# Ensure ~/Downloads exists with safe ownership/mode so HearthGate & Auto-Quarantine work.
if [[ ! -e "$HOME/Downloads" ]]; then
    mkdir -p -m 0755 "$HOME/Downloads"
    info "Created ~/Downloads for download scanning and HearthGate protection."
fi

# ── Step 2: Ensure modern Rust toolchain (when building Unified Core) ────────
CORE_BUILT=0
WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/hearthav-src-install.XXXXXXXX")
chmod 0755 "$WORK_DIR"

if [[ $CAN_UNIFIED -eq 1 ]]; then
    step 25 "Step 2 of 6 — Checking Rust compiler for the Unified eBPF/Rust Core"
    if cargo_is_modern; then
        ok "Using existing Rust toolchain: $(rustc --version)"
    elif command -v rustup >/dev/null 2>&1; then
        info "Updating your user-local Rust toolchain via rustup..."
        rustup toolchain install stable --profile minimal
        rustup default stable
        export PATH="$HOME/.cargo/bin:$PATH"
        if ! cargo_is_modern; then
            warn "Rust toolchain update did not provide rustc >= 1.85; continuing without Unified Core."
            CAN_UNIFIED=0
        else
            ok "Updated Rust toolchain: $(rustc --version)"
        fi
    else
        info "Installing user-local stable Rust compiler via rustup (~/.cargo/bin)..."
        info "This stays inside your home folder and does not alter system packages."
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
            | sh -s -- -y --profile minimal --default-toolchain stable --no-modify-path
        export PATH="$HOME/.cargo/bin:$PATH"
        if ! cargo_is_modern; then
            warn "Rust toolchain installation did not provide rustc >= 1.85; continuing without Unified Core."
            CAN_UNIFIED=0
        else
            ok "Installed Rust toolchain: $(rustc --version)"
        fi
    fi
else
    step 25 "Step 2 of 6 — Skipping Rust compiler check (Unified Core not enabled)"
fi

# ── Step 3: Build Unified eBPF/Rust Core ─────────────────────────────────────
CORE_STAGE="$WORK_DIR/core-stage"
if [[ $CAN_UNIFIED -eq 1 ]]; then
    step 40 "Step 3 of 6 — Building the Unified eBPF/Rust Defense Core (this takes a few minutes)"
    info "Downloading verified Rust crate dependencies (locked to Cargo.lock)..."
    if (cd "$HEARTH_DIR/core" && cargo fetch --locked --target x86_64-unknown-linux-gnu) && \
       /usr/bin/python3 -IB "$HEARTH_DIR/build-core.py" --unified "$CORE_STAGE"; then
        CORE_BUILT=1
        ok "Unified eBPF/Rust Defense Core built and verified."
    else
        warn "Could not compile the Unified eBPF/Rust Core on this machine."
        warn "Continuing with full Desktop protection, Enhanced Monitoring, Bash Inspector, Auto-Quarantine, Process Pause, HearthImmune, and Offline Boot Scanner."
        rm -rf -- "$CORE_STAGE"
        CORE_BUILT=0
    fi
else
    step 40 "Step 3 of 6 — Skipping Unified Core build"
fi

# ── Step 4: Build Offline Boot Scanner & single local setup bundle ───────────
step 60 "Step 4 of 6 — Building Offline Boot Scanner & local HearthAV installer bundle"

OFFLINE_DEB=""
if [[ $CAN_OFFLINE -eq 1 ]]; then
    OFFLINE_TARGET="$WORK_DIR/HearthAV-Offline-amd64.deb"
    OFFLINE_ARGS=()
    if [[ $CORE_BUILT -eq 1 ]]; then
        OFFLINE_ARGS+=(--core "$CORE_STAGE")
    fi
    info "Building host-matched Offline Boot Scanner package..."
    if HEARTH_VERBOSE=1 /usr/bin/python3 -IB "$HEARTH_DIR/build-offline.py" "${OFFLINE_ARGS[@]}" "$OFFLINE_TARGET"; then
        OFFLINE_DEB=$OFFLINE_TARGET
        ok "Built Offline Boot Scanner package (matched to your system's libclamav)."
    else
        warn "Could not build the Offline Boot Scanner package; desktop installation will continue."
    fi
else
    info "Offline Boot Scanner is for UEFI systemd-boot Debian/Ubuntu/Pop!_OS systems; skipping."
fi

RESCUE_DEB="$LOCAL_RESCUE_DEB"
if [[ -z $RESCUE_DEB && $WITH_RESCUE -eq 1 ]]; then
    if command -v docker >/dev/null 2>&1; then
        info "Building HearthAV Rescue (Debian Live) image via Docker (this takes several minutes)..."
        RESCUE_OUT="$WORK_DIR/rescue-out"
        RESCUE_ARGS=()
        [[ $CORE_BUILT -eq 1 ]] && RESCUE_ARGS+=(--core "$CORE_STAGE")
        if /usr/bin/python3 -IB "$HEARTH_DIR/build-rescue.py" "${RESCUE_ARGS[@]}" "$RESCUE_OUT" && \
           [[ -f "$RESCUE_OUT/HearthAV-Rescue-amd64.deb" ]]; then
            RESCUE_DEB="$RESCUE_OUT/HearthAV-Rescue-amd64.deb"
            ok "Built HearthAV Rescue (Debian Live) image."
        else
            warn "Could not build the Debian Live Rescue image; continuing without Rescue."
        fi
    else
        warn "--with-rescue requested, but Docker is not installed. Skipping Rescue image build."
    fi
fi

SETUP_BUNDLE="$WORK_DIR/HearthAV-Setup.run"
BUILD_SETUP_ARGS=()
[[ $CORE_BUILT -eq 1 ]] && BUILD_SETUP_ARGS+=(--core "$CORE_STAGE")
[[ -n $OFFLINE_DEB ]]   && BUILD_SETUP_ARGS+=(--offline "$OFFLINE_DEB")
[[ -n $RESCUE_DEB ]]    && BUILD_SETUP_ARGS+=(--rescue "$RESCUE_DEB")

info "Packaging verified local installer bundle..."
/usr/bin/python3 -IB "$HEARTH_DIR/build-setup.py" "${BUILD_SETUP_ARGS[@]}" "$SETUP_BUNDLE"
ok "Local installer bundle ready."

# ── Step 5: Run installer with maximum supported AV settings ─────────────────
step 75 "Step 5 of 6 — Installing HearthAV with Maximum Protection settings"

SETUP_ARGS=(
    --enhanced
    --inspector
    --auto-quarantine
    --pause-process
    --immune-heal
)

if [[ -d "$HOME/Desktop" ]]; then
    SETUP_ARGS+=(--desktop-shortcut)
fi

if [[ $CORE_BUILT -eq 1 ]]; then
    SETUP_ARGS+=(--unified --wall "$BEST_WALL")
    # Check ~/Downloads safety before enabling HearthGate enforce
    if /usr/bin/python3 -c '
import os, stat
from pathlib import Path
home, dl = Path.home(), Path.home() / "Downloads"
ok = all(stat.S_ISDIR((m := p.lstat()).st_mode) and m.st_uid == os.getuid() and not (m.st_mode & 0o022) for p in (home, dl))
raise SystemExit(0 if ok else 1)
' 2>/dev/null; then
        SETUP_ARGS+=(--gate enforce)
    else
        warn "~/Downloads permissions do not allow HearthGate; keeping HearthGate off."
        SETUP_ARGS+=(--gate off)
    fi
fi

if [[ -n $OFFLINE_DEB ]]; then
    SETUP_ARGS+=(--offline)
fi

if [[ $USE_GUI -eq 1 && ( -n ${DISPLAY:-} || -n ${WAYLAND_DISPLAY:-} ) ]]; then
    info "Opening the graphical HearthAV installer with all maximum-protection options pre-checked..."
    HEARTH_VERBOSE=1 /bin/sh "$SETUP_BUNDLE" "${SETUP_ARGS[@]}"
else
    info "Running HearthAV setup with full live progress output..."
    HEARTH_VERBOSE=1 /bin/sh "$SETUP_BUNDLE" --terminal --yes "${SETUP_ARGS[@]}"
fi

# ── Step 6: Friendly completion summary ──────────────────────────────────────
step 100 "Step 6 of 6 — HearthAV is installed and protecting your computer!"

ok "HearthAV $VERSION installation finished successfully."
info ""
info "${C_BOLD}What is enabled right now:${C_RESET}"
if [[ $CORE_BUILT -eq 1 ]]; then
    ok "Unified eBPF/Rust Defense Core (hearthd)"
    ok "HearthGate (enforce on ~/Downloads)"
    if [[ $BEST_WALL != "off" ]]; then
        ok "HearthWall ($BEST_WALL)"
    fi
fi
ok "Real-time background file & process monitor (starts automatically when you sign in)"
ok "Enhanced monitoring (high sensitivity, deep inspection, fast sweep cadence)"
ok "Bash command clipboard inspector"
ok "Automatic quarantine & process pause (after two independent confirmations)"
ok "HearthImmune persistence baseline & recovery"
if [[ -n $OFFLINE_DEB ]]; then
    ok "Offline Boot Scanner (open HearthAV → Offline scan to prepare a pre-OS scan)"
fi
if [[ -n $RESCUE_DEB ]]; then
    ok "HearthAV Rescue (Debian Live graphical offline scanner)"
fi

info ""
info "${C_BOLD}How to open HearthAV:${C_RESET}"
info "  • Open ${C_BOLD}HearthAV${C_RESET} from your Applications menu (or Desktop shortcut)"
info "  • Or run: $HOME/.local/share/hearthav-desktop/hearthav gui"
if [[ $CORE_BUILT -eq 1 ]]; then
    info ""
    info "${C_DIM}Tip: Open HearthAV → Network to try and confirm a blocking firewall profile${C_RESET}"
    info "${C_DIM}     (it includes an automatic 30-second safety rollback so you cannot lock yourself out).${C_RESET}"
fi
if [[ ${XDG_SESSION_TYPE:-} == "wayland" && ${XDG_CURRENT_DESKTOP:-} == *GNOME* ]]; then
    info "${C_DIM}Tip: On GNOME Wayland, sign out and back in once to activate the Bash Inspector extension.${C_RESET}"
fi

# Offer to launch HearthAV immediately for desktop users
APP_BIN="$HOME/.local/share/hearthav-desktop/hearthav"
if [[ $USE_GUI -eq 0 && $NO_LAUNCH -eq 0 && -x $APP_BIN && ( -n ${DISPLAY:-} || -n ${WAYLAND_DISPLAY:-} ) ]]; then
    if [[ $AUTO_YES -eq 0 && -t 0 ]]; then
        printf '\n%sOpen HearthAV now? [Y/n]:%s ' "$C_BOLD" "$C_RESET"
        read -r reply
        if [[ -z $reply || ${reply,,} == y || ${reply,,} == yes ]]; then
            nohup "$APP_BIN" gui >/dev/null 2>&1 &
            ok "HearthAV is opening!"
        fi
    fi
fi
