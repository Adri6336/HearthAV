#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# HearthAV One-Command Source Installer (Maximum Protection + Debian Live Rescue + BPF LSM)
#
# Builds HearthAV directly from this cloned repository and installs it with the
# highest supported protection settings enabled — including the Unified eBPF/Rust
# Core, Offline Boot Scanner, Debian Live Rescue image, and automatic BPF LSM
# bootloader activation on Pop!_OS (kernelstub) and GRUB systems.
set -euo pipefail
umask 022

REPO_ROOT=$(cd "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
HEARTH_DIR="$REPO_ROOT/HearthAV"
CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/hearthav-installer"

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
protection enabled — including Unified Core, Offline Boot Scanner, Debian Live
Rescue (on supported UEFI systemd-boot systems), and BPF LSM activation.

Options:
  -y, --yes          Skip the initial confirmation prompt and launch prompt.
  --check            Preview what would be built, configured, and enabled
                     without changing your computer.
  --gui              After building, open the graphical HearthAV setup window
                     with all maximum-protection options pre-checked so you can
                     review or adjust them before installing.
  --no-rescue        Skip building/installing the Debian Live Rescue offline
                     scanner image (faster install, does not require Docker).
  --with-rescue      Explicitly enable Debian Live Rescue (enabled by default
                     on supported UEFI systemd-boot Debian/Ubuntu/Pop!_OS systems).
  --no-bpf-lsm       Do not update bootloader settings (kernelstub / GRUB) to
                     activate BPF LSM for HearthWall & kernel file enforcement.
  --skip-core        Skip compiling the Rust/eBPF Unified Core (installs full
                     Desktop, Enhanced Monitoring, Bash Inspector, Auto-Quarantine,
                     Process Pause, HearthImmune, and Offline Boot Scanner).
  --rebuild          Ignore any cached local build in ~/.cache/hearthav-installer
                     and compile everything fresh.
  --no-launch        Do not offer to open HearthAV after installation finishes.
  -h, --help         Show this help message and exit.
EOF
}

# ── Parse arguments ──────────────────────────────────────────────────────────
AUTO_YES=0
CHECK_ONLY=0
USE_GUI=0
WANT_RESCUE=1
ENABLE_BPF_LSM=1
SKIP_CORE=0
FORCE_REBUILD=0
NO_LAUNCH=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        -y|--yes)        AUTO_YES=1 ;;
        --check)         CHECK_ONLY=1 ;;
        --gui)           USE_GUI=1 ;;
        --with-rescue)   WANT_RESCUE=1 ;;
        --no-rescue)     WANT_RESCUE=0 ;;
        --no-bpf-lsm)    ENABLE_BPF_LSM=0 ;;
        --skip-core)     SKIP_CORE=1 ;;
        --rebuild)       FORCE_REBUILD=1 ;;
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

# Check kernel config for CONFIG_BPF_LSM when readable.
KREL=$(uname -r)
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
fi

BEST_WALL="off"
WALL_NOTE=""
WILL_ACTIVATE_BPF_LSM=0
if [[ $CAN_UNIFIED -eq 1 ]]; then
    SELINUX_ENFORCING=0
    if [[ -r /sys/fs/selinux/enforce ]] && [[ $(tr -d '\n' < /sys/fs/selinux/enforce) == "1" ]]; then
        SELINUX_ENFORCING=1
    fi
    if [[ $BPF_LSM_STATE == "inactive" ]]; then
        BEST_WALL="off"
        if [[ $ENABLE_BPF_LSM -eq 1 && $KERNEL_HAS_BPF_LSM -eq 1 && $BOOTLOADER != "none" ]]; then
            WILL_ACTIVATE_BPF_LSM=1
            WALL_NOTE="BPF LSM will be enabled via $BOOTLOADER now; HearthWall activates automatically after one reboot"
        elif [[ $KERNEL_HAS_BPF_LSM -eq 0 ]]; then
            WALL_NOTE="This kernel was built without CONFIG_BPF_LSM (HearthGate & all other layers stay at maximum)"
        else
            WALL_NOTE="BPF LSM is inactive on this boot (HearthGate & all other layers stay at maximum)"
        fi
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

DO_RESCUE=0
if [[ $WANT_RESCUE -eq 1 && $CAN_OFFLINE -eq 1 ]]; then
    DO_RESCUE=1
fi

LOCAL_RESCUE_DEB=""
for candidate in \
    "$REPO_ROOT/dist-all-in-one/HearthAV-Rescue-amd64.deb" \
    "$REPO_ROOT/HearthAV-Rescue-amd64.deb" \
    "$CACHE_DIR/HearthAV-Rescue-amd64.deb"; do
    if [[ -f $candidate && ! -L $candidate ]]; then
        LOCAL_RESCUE_DEB=$candidate
        break
    fi
done

# ── Helper: fingerprint source tree for safe local build caching ─────────────
core_tree_hash() {
    /usr/bin/python3 -c '
import hashlib, pathlib, sys
root = pathlib.Path(sys.argv[1])
h = hashlib.sha256()
for sub in ("core", "lsm", "sandbox", "rescue", "offline_boot"):
    base = root / sub
    if not base.is_dir():
        continue
    for p in sorted(base.rglob("*")):
        if not p.is_file() or p.is_symlink() or "target" in p.parts or "__pycache__" in p.parts:
            continue
        rel = str(p.relative_to(root)).encode()
        h.update(rel + b"\0" + p.read_bytes() + b"\0")
print(h.hexdigest())
' "$HEARTH_DIR"
}

cached_bundle_is_valid() {
    [[ $FORCE_REBUILD -eq 0 ]] || return 1
    local bundle="$CACHE_DIR/HearthAV-Setup.run"
    local stamp="$CACHE_DIR/source-tree.sha256"
    [[ -f $bundle && ! -L $bundle && -f $stamp ]] || return 1
    local current_hash cached_hash
    current_hash=$(core_tree_hash)
    cached_hash=$(cat "$stamp" 2>/dev/null || true)
    [[ -n $current_hash && $current_hash == "$cached_hash" ]] || return 1
    /usr/bin/python3 -IB "$HEARTH_DIR/build-setup.py" --check-source "$bundle" >/dev/null 2>&1 || return 1
    # Verify expected embedded components match current install plan.
    /usr/bin/python3 -c '
import sys, zipfile
bundle, want_core, want_off, want_rescue = sys.argv[1], sys.argv[2] == "1", sys.argv[3] == "1", sys.argv[4] == "1"
with zipfile.ZipFile(bundle) as zf:
    names = set(zf.namelist())
if want_core and "core.bin" not in names:
    raise SystemExit(1)
if want_off and "offline.deb" not in names:
    raise SystemExit(1)
if want_rescue and "rescue.deb" not in names:
    raise SystemExit(1)
' "$bundle" "$CAN_UNIFIED" "$CAN_OFFLINE" "$DO_RESCUE" 2>/dev/null
}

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
if [[ $DO_RESCUE -eq 1 && -z $LOCAL_RESCUE_DEB ]] && ! command -v docker >/dev/null 2>&1; then
    APT_PKGS+=(docker.io)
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

# ── Helper: safely activate BPF LSM in kernelstub or GRUB ────────────────────
BPF_LSM_CONFIGURED_NOW=0
BPF_LSM_UNDO_CMD=""

enable_bpf_lsm_boot() {
    [[ $WILL_ACTIVATE_BPF_LSM -eq 1 && -n $TARGET_LSM ]] || return 0
    if [[ $BOOTLOADER == "kernelstub" ]]; then
        local status_and_old
        status_and_old=$(/usr/bin/python3 -c '
import json, pathlib
cfg = json.loads(pathlib.Path("/etc/kernelstub/configuration").read_text())
opts = cfg.get("user", {}).get("kernel_options", [])
existing = [o for o in opts if isinstance(o, str) and o.startswith("lsm=")]
if any("bpf" in o[4:].split(",") for o in existing):
    print("ALREADY")
elif existing:
    print("REPLACE:" + existing[0])
else:
    print("ADD")
' 2>/dev/null || echo "ADD")
        if [[ $status_and_old == "ALREADY" ]]; then
            ok "BPF LSM is already configured in kernelstub — a reboot will activate it."
            BPF_LSM_CONFIGURED_NOW=1
            return 0
        fi
        local target_opt="lsm=$TARGET_LSM"
        if [[ $status_and_old == REPLACE:* ]]; then
            local old_opt=${status_and_old#REPLACE:}
            local old_list=${old_opt#lsm=}
            if [[ $old_list =~ ^[a-z0-9_]+(,[a-z0-9_]+)*$ ]]; then
                target_opt="lsm=${old_list},bpf"
                info "Updating existing kernelstub boot option ($old_opt -> $target_opt)..."
                sudo kernelstub -d "$old_opt"
            fi
        fi
        info "Adding '$target_opt' to Pop!_OS boot options via kernelstub..."
        if sudo kernelstub -a "$target_opt"; then
            BPF_LSM_CONFIGURED_NOW=1
            BPF_LSM_UNDO_CMD="sudo kernelstub -d \"$target_opt\""
            ok "BPF LSM enabled in kernelstub (all existing security modules preserved)."
            info "  ${C_DIM}To revert anytime: $BPF_LSM_UNDO_CMD${C_RESET}"
        else
            warn "kernelstub could not add '$target_opt'; continuing without BPF LSM boot change."
        fi
    elif [[ $BOOTLOADER == "grub" ]]; then
        info "Adding 'lsm=$TARGET_LSM' to /etc/default/grub..."
        local py_result
        py_result=$(sudo /usr/bin/python3 -I - "$TARGET_LSM" <<'PYEOF'
import os, pathlib, re, shutil, sys, tempfile

target_lsm = sys.argv[1]
if not re.fullmatch(r"[a-z0-9_]+(,[a-z0-9_]+)*", target_lsm):
    sys.exit("Invalid LSM list")
grub = pathlib.Path("/etc/default/grub")
backup = pathlib.Path("/etc/default/grub.hearthav.bak")
text = grub.read_text(encoding="utf-8")
lines = text.splitlines(keepends=True)

key_idx = None
for preferred in ("GRUB_CMDLINE_LINUX_DEFAULT", "GRUB_CMDLINE_LINUX"):
    for idx, line in enumerate(lines):
        if re.match(rf"^\s*{preferred}=", line):
            key_idx = idx
            break
    if key_idx is not None:
        break

if key_idx is None:
    lines.append(f'GRUB_CMDLINE_LINUX_DEFAULT="lsm={target_lsm}"\n')
    changed = True
else:
    line = lines[key_idx]
    m = re.match(r'^(\s*GRUB_CMDLINE_LINUX(?:_DEFAULT)?=)(["\'])(.*)\2(\s*)$', line.rstrip("\n"))
    if not m:
        sys.exit("Unsupported GRUB_CMDLINE_LINUX syntax; please add lsm=" + target_lsm + " manually.")
    prefix, quote, val, suffix = m.groups()
    tokens = val.split()
    lsm_indices = [i for i, t in enumerate(tokens) if t.startswith("lsm=")]
    if any("bpf" in tokens[i][4:].split(",") for i in lsm_indices):
        print("ALREADY")
        sys.exit(0)
    if lsm_indices:
        i = lsm_indices[-1]
        cur = tokens[i][4:]
        tokens[i] = f"lsm={cur},bpf" if cur else f"lsm={target_lsm}"
    else:
        tokens.append(f"lsm={target_lsm}")
    new_val = " ".join(tokens)
    lines[key_idx] = f"{prefix}{quote}{new_val}{quote}{suffix}\n"
    changed = True

if changed:
    if not backup.exists():
        shutil.copy2(grub, backup)
    fd, tmp = tempfile.mkstemp(dir=str(grub.parent), prefix=".grub-hearthav-")
    try:
        os.write(fd, "".join(lines).encode("utf-8"))
        os.fchmod(fd, 0o644)
        os.fsync(fd)
        os.close(fd)
        os.replace(tmp, grub)
    except Exception:
        with open(os.devnull, "w"):
            pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    print("UPDATED")
PYEOF
) || {
            warn "Could not update /etc/default/grub automatically; continuing without BPF LSM boot change."
            return 0
        }
        if [[ $py_result == "ALREADY" ]]; then
            ok "BPF LSM is already configured in /etc/default/grub — a reboot will activate it."
            BPF_LSM_CONFIGURED_NOW=1
            return 0
        fi
        info "Regenerating GRUB boot menu..."
        if command -v update-grub >/dev/null 2>&1; then
            sudo update-grub
        elif [[ -f /boot/grub2/grub.cfg ]]; then
            sudo grub2-mkconfig -o /boot/grub2/grub.cfg
        elif [[ -f /boot/grub/grub.cfg ]]; then
            sudo grub2-mkconfig -o /boot/grub/grub.cfg
        fi
        BPF_LSM_CONFIGURED_NOW=1
        BPF_LSM_UNDO_CMD="sudo cp /etc/default/grub.hearthav.bak /etc/default/grub && sudo update-grub"
        ok "BPF LSM enabled in GRUB (backup saved to /etc/default/grub.hearthav.bak)."
    fi
}

# ── Helper: install/clean one-shot post-reboot HearthWall activation prompt ──
AUTOSTART_FINISH="$HOME/.config/autostart/hearthav-activate-bpf-lsm.desktop"
AUTOSTART_SCRIPT="$CACHE_DIR/activate-bpf-lsm.sh"

clear_post_reboot_helper() {
    rm -f -- "$AUTOSTART_FINISH" "$AUTOSTART_SCRIPT"
}

schedule_post_reboot_hearthwall() {
    local cached_bundle="$CACHE_DIR/HearthAV-Setup.run"
    [[ -f $cached_bundle ]] || return 0
    mkdir -p "$HOME/.config/autostart" "$CACHE_DIR"
    local extra_flags=""
    [[ $CAN_OFFLINE -eq 1 ]] && extra_flags+=" --offline"
    [[ -d "$HOME/Desktop" ]] && extra_flags+=" --desktop-shortcut"
    cat > "$AUTOSTART_SCRIPT" <<EOF
#!/usr/bin/env bash
set -euo pipefail
# Runs once after reboot when BPF LSM is live to finish enabling HearthWall.
lsms=\$(tr -d '\n' < /sys/kernel/security/lsm 2>/dev/null || true)
if [[ ",\$lsms," != *",bpf,"* ]]; then
    exit 0
fi
rm -f -- "$AUTOSTART_FINISH" "$AUTOSTART_SCRIPT"
wall_mode="autonomous"
if [[ -r /sys/fs/selinux/enforce ]] && [[ \$(tr -d '\n' < /sys/fs/selinux/enforce) == "1" ]]; then
    wall_mode="shadow"
fi
if [[ -f "$cached_bundle" ]]; then
    exec /bin/sh "$cached_bundle" --unified --wall "\$wall_mode" --gate enforce \\
        --enhanced --inspector --auto-quarantine --pause-process --immune-heal$extra_flags
fi
EOF
    chmod 0700 "$AUTOSTART_SCRIPT"
    cat > "$AUTOSTART_FINISH" <<EOF
[Desktop Entry]
Type=Application
Name=Finish HearthAV BPF LSM Protection
Comment=Activate HearthWall and full kernel LSM enforcement after reboot
Exec=/usr/bin/env bash "$AUTOSTART_SCRIPT"
Icon=$HOME/.local/share/hearthav-desktop/system/hearthav.svg
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
    chmod 0644 "$AUTOSTART_FINISH"
}

# ── Helper: wait for FreshClam databases before building Debian Live Rescue ──
wait_for_clamav_databases() {
    local db_dir="/var/lib/clamav"
    local started elapsed ready stem found
    started=$(date +%s)
    while true; do
        ready=0
        for stem in main daily bytecode; do
            found=0
            for ext in .cvd .cld; do
                if [[ -f "$db_dir/${stem}${ext}" && -s "$db_dir/${stem}${ext}" && ! -L "$db_dir/${stem}${ext}" ]]; then
                    found=1
                    break
                fi
            done
            (( ready += found )) || true
        done
        if [[ $ready -eq 3 ]]; then
            ok "ClamAV threat databases are ready (3/3) for the Debian Live Rescue image."
            return 0
        fi
        elapsed=$(( $(date +%s) - started ))
        if [[ $elapsed -ge 300 ]]; then
            warn "Timed out waiting for ClamAV databases in $db_dir ($ready/3 ready)."
            return 1
        fi
        info "  Waiting for ClamAV databases ($ready/3 ready, ${elapsed}s elapsed)..."
        sleep 10
    done
}

# ── Check if we already have a verified matching local build cached ──────────
USE_CACHED_BUNDLE=0
if cached_bundle_is_valid; then
    USE_CACHED_BUNDLE=1
fi

# ── Friendly summary banner ──────────────────────────────────────────────────
printf '\n%s============================================================%s\n' "$C_CYAN" "$C_RESET"
printf '%s  HearthAV %s — One-Command Installer (Max Protection)%s\n' "$C_BOLD" "$VERSION" "$C_RESET"
printf '%s============================================================%s\n\n' "$C_CYAN" "$C_RESET"

info "System detected : $OS_PRETTY ($ARCH, $PKG_FAMILY)"
info "Source folder   : $REPO_ROOT"
if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
    ok "Cached build    : Verified local build matches this repo (fast install!)"
fi
info ""
info "${C_BOLD}Maximum protection features that will be built and enabled:${C_RESET}"
if [[ $CAN_UNIFIED -eq 1 ]]; then
    ok "Unified eBPF/Rust Defense Core (hearthd + hearth-ctl + scan worker)"
    ok "HearthGate: Check and block direct launches from ~/Downloads (enforce)"
    if [[ $WILL_ACTIVATE_BPF_LSM -eq 1 ]]; then
        ok "BPF LSM boot activation: $WALL_NOTE"
    elif [[ $BEST_WALL == "off" ]]; then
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
if [[ $DO_RESCUE -eq 1 ]]; then
    if [[ -n $LOCAL_RESCUE_DEB ]]; then
        ok "HearthAV Rescue (Debian Live graphical scanner — using local package)"
    else
        ok "HearthAV Rescue (Debian Live graphical scanner — will build locally via Docker)"
    fi
elif [[ $WANT_RESCUE -eq 0 ]]; then
    info "  ${C_DIM}• Debian Live Rescue image: skipped by --no-rescue${C_RESET}"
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
    if [[ $CAN_UNIFIED -eq 1 && $USE_CACHED_BUNDLE -eq 0 ]]; then
        if cargo_is_modern; then
            info "Rust toolchain: $(rustc --version) (ready)"
        else
            info "Rust toolchain: would install user-local stable Rust via rustup into ~/.cargo/bin"
        fi
    fi
    if [[ $WILL_ACTIVATE_BPF_LSM -eq 1 ]]; then
        info "BPF LSM boot change: would configure 'lsm=$TARGET_LSM' via $BOOTLOADER (takes effect on next reboot)"
    fi
    info ""
    ok "Preview complete (--check). No changes were made to your computer."
    exit 0
fi

# ── Single confirmation prompt ───────────────────────────────────────────────
info ""
if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
    info "Using your verified local cached build — this will finish in under a minute."
elif [[ $DO_RESCUE -eq 1 && -z $LOCAL_RESCUE_DEB ]]; then
    info "First build compiles HearthAV + the Debian Live Rescue image locally (typically 6–12 minutes)."
elif [[ $CAN_UNIFIED -eq 1 ]]; then
    info "First build compiles HearthAV directly on your computer (typically 3–8 minutes)."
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

# ── Step 1: Install missing build & runtime packages + enable BPF LSM ────────
step 10 "Step 1 of 6 — Installing Linux packages & configuring kernel security"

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

# Start FreshClam early so threat databases download in parallel with compilation.
if systemctl list-unit-files clamav-freshclam.service >/dev/null 2>&1; then
    if ! systemctl is-enabled clamav-freshclam-once.timer >/dev/null 2>&1; then
        sudo systemctl enable --now clamav-freshclam.service >/dev/null 2>&1 || true
    fi
fi

# Start Docker daemon early if we need to build Debian Live Rescue.
if [[ $DO_RESCUE -eq 1 && -z $LOCAL_RESCUE_DEB && $USE_CACHED_BUNDLE -eq 0 ]]; then
    if systemctl list-unit-files docker.service >/dev/null 2>&1; then
        sudo systemctl enable --now docker.service >/dev/null 2>&1 || true
    fi
fi

# Safely activate BPF LSM in bootloader if inactive and supported.
if [[ $WILL_ACTIVATE_BPF_LSM -eq 1 ]]; then
    enable_bpf_lsm_boot
fi

# Ensure ~/Downloads exists with safe ownership/mode so HearthGate & Auto-Quarantine work.
if [[ ! -e "$HOME/Downloads" ]]; then
    mkdir -p -m 0755 "$HOME/Downloads"
    info "Created ~/Downloads for download scanning and HearthGate protection."
fi

# ── Steps 2–4: Build (or reuse verified cached bundle) ───────────────────────
CORE_BUILT=0
OFFLINE_DEB=""
RESCUE_DEB="$LOCAL_RESCUE_DEB"
WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/hearthav-src-install.XXXXXXXX")
chmod 0755 "$WORK_DIR"
SETUP_BUNDLE="$WORK_DIR/HearthAV-Setup.run"

if [[ $USE_CACHED_BUNDLE -eq 1 ]]; then
    step 60 "Steps 2–4 of 6 — Reusing verified local HearthAV build (skipping recompile)"
    cp -p "$CACHE_DIR/HearthAV-Setup.run" "$SETUP_BUNDLE"
    [[ $CAN_UNIFIED -eq 1 ]] && CORE_BUILT=1
    [[ $CAN_OFFLINE -eq 1 ]] && OFFLINE_DEB="embedded"
    [[ $DO_RESCUE -eq 1 ]]   && RESCUE_DEB="embedded"
    ok "Verified cached installer bundle is ready."
else
    # ── Step 2: Ensure modern Rust toolchain ─────────────────────────────────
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

    # ── Step 3: Build Unified eBPF/Rust Core ─────────────────────────────────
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

    # ── Step 4: Build Offline Boot Scanner, Debian Live Rescue & Setup Bundle
    step 60 "Step 4 of 6 — Building Offline Boot Scanner, Debian Live Rescue & installer bundle"

    if [[ $CAN_OFFLINE -eq 1 ]]; then
        OFFLINE_TARGET="$WORK_DIR/HearthAV-Offline-amd64.deb"
        OFFLINE_ARGS=()
        [[ $CORE_BUILT -eq 1 ]] && OFFLINE_ARGS+=(--core "$CORE_STAGE")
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

    if [[ $DO_RESCUE -eq 1 ]]; then
        if [[ -n $RESCUE_DEB ]]; then
            ok "Using existing local HearthAV Rescue (Debian Live) package: $RESCUE_DEB"
        elif command -v docker >/dev/null 2>&1; then
            info "Preparing HearthAV Rescue (Debian Live graphical offline scanner)..."
            if wait_for_clamav_databases; then
                RESCUE_OUT="$WORK_DIR/rescue-out"
                RESCUE_ARGS=()
                [[ $CORE_BUILT -eq 1 ]] && RESCUE_ARGS+=(--core "$CORE_STAGE")
                RESCUE_PATH="$PATH"
                # If the user doesn't have direct docker socket access yet, use a temporary
                # sudo docker shim inside $WORK_DIR while keeping build-rescue.py unprivileged.
                if ! docker info >/dev/null 2>&1 && sudo -n docker info >/dev/null 2>&1; then
                    mkdir -p "$WORK_DIR/bin"
                    cat > "$WORK_DIR/bin/docker" <<'SHIM'
#!/bin/sh
exec /usr/bin/sudo -n /usr/bin/docker "$@"
SHIM
                    chmod 0755 "$WORK_DIR/bin/docker"
                    RESCUE_PATH="$WORK_DIR/bin:$PATH"
                fi
                info "Building Debian Live Rescue image in an isolated Docker container (first build takes ~5 minutes)..."
                if PATH="$RESCUE_PATH" /usr/bin/python3 -IB "$HEARTH_DIR/build-rescue.py" "${RESCUE_ARGS[@]}" "$RESCUE_OUT" && \
                   [[ -f "$RESCUE_OUT/HearthAV-Rescue-amd64.deb" ]]; then
                    RESCUE_DEB="$RESCUE_OUT/HearthAV-Rescue-amd64.deb"
                    mkdir -p "$CACHE_DIR"
                    cp -f "$RESCUE_DEB" "$CACHE_DIR/HearthAV-Rescue-amd64.deb"
                    ok "Built HearthAV Rescue (Debian Live) image."
                else
                    warn "Could not build the Debian Live Rescue image; Desktop and Offline Boot Scanner will still be installed."
                fi
            else
                warn "ClamAV databases were not ready in time for Debian Live Rescue; continuing without Rescue."
            fi
        else
            warn "Docker is not available to build Debian Live Rescue; continuing with Desktop and Offline Boot Scanner."
        fi
    fi

    BUILD_SETUP_ARGS=()
    [[ $CORE_BUILT -eq 1 ]] && BUILD_SETUP_ARGS+=(--core "$CORE_STAGE")
    [[ -n $OFFLINE_DEB ]]   && BUILD_SETUP_ARGS+=(--offline "$OFFLINE_DEB")
    [[ -n $RESCUE_DEB ]]    && BUILD_SETUP_ARGS+=(--rescue "$RESCUE_DEB")

    info "Packaging verified local installer bundle..."
    /usr/bin/python3 -IB "$HEARTH_DIR/build-setup.py" "${BUILD_SETUP_ARGS[@]}" "$SETUP_BUNDLE"

    # Cache the verified bundle so post-reboot BPF LSM activation takes ~10 seconds.
    mkdir -p "$CACHE_DIR"
    cp -f "$SETUP_BUNDLE" "$CACHE_DIR/HearthAV-Setup.run"
    chmod 0755 "$CACHE_DIR/HearthAV-Setup.run"
    core_tree_hash > "$CACHE_DIR/source-tree.sha256"
    ok "Local installer bundle ready (cached in $CACHE_DIR)."
fi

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

# Clear any previous post-reboot autostart helper before running setup.
clear_post_reboot_helper

if [[ $USE_GUI -eq 1 && ( -n ${DISPLAY:-} || -n ${WAYLAND_DISPLAY:-} ) ]]; then
    info "Opening the graphical HearthAV installer with all maximum-protection options pre-checked..."
    HEARTH_VERBOSE=1 /bin/sh "$SETUP_BUNDLE" "${SETUP_ARGS[@]}"
else
    info "Running HearthAV setup with full live progress output..."
    HEARTH_VERBOSE=1 /bin/sh "$SETUP_BUNDLE" --terminal --yes "${SETUP_ARGS[@]}"
fi

# If BPF LSM was enabled for the next boot, schedule the one-shot post-reboot helper.
if [[ $BPF_LSM_CONFIGURED_NOW -eq 1 && $CORE_BUILT -eq 1 ]]; then
    schedule_post_reboot_hearthwall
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
    ok "HearthAV Rescue (Debian Live graphical offline scanner with HearthAV disk unlock)"
fi

if [[ $BPF_LSM_CONFIGURED_NOW -eq 1 && $CORE_BUILT -eq 1 ]]; then
    printf '\n%s============================================================%s\n' "$C_YELLOW" "$C_RESET"
    printf '%s  ONE MORE STEP: Reboot to activate BPF LSM & HearthWall%s\n' "$C_BOLD" "$C_RESET"
    printf '%s============================================================%s\n' "$C_YELLOW" "$C_RESET"
    info "BPF LSM has been added to your boot configuration ($BOOTLOADER)."
    info "When you restart and sign back in:"
    info "  • HearthAV will automatically pop up once to finish enabling HearthWall"
    info "    and full kernel LSM file enforcement (just click 'Update HearthAV'), OR"
    info "  • You can re-run ./install-hearthav.sh — it uses your cached build and takes ~10 seconds."
    if [[ -n $BPF_LSM_UNDO_CMD ]]; then
        info "  ${C_DIM}To revert the boot setting anytime: $BPF_LSM_UNDO_CMD${C_RESET}"
    fi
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
