# SPDX-License-Identifier: GPL-2.0-only
# HearthAV Installer Library: OS detection, capability probing & default option selection.

OS_ID=""
OS_ID_LIKE=""
OS_PRETTY="Linux"
OS_VERSION_ID=""
OS_VARIANT_ID=""
PKG_FAMILY=""
OS_MAJOR=""
IS_RHEL_FAMILY=0

ARCH=""
RUST_TARGET=""
KREL=""
HOST_NAME=""
VERSION="4.1"
IS_INSTALLED=0
CAN_UNIFIED=0
UNIFIED_REASON=""
LIVE_LSMS=""
BPF_LSM_STATE="unknown"
TARGET_LSM=""
BOOTLOADER="none"
KERNEL_HAS_BPF_LSM=1
SELINUX_ENFORCING=0
CAN_OFFLINE=0
OFFLINE_REASON=""
CAN_DESKTOP_ICON=0

OPT_UNIFIED=0
OPT_BPF_LSM=0
OPT_GATE=0
OPT_WATCH=1
OPT_ENHANCED=0
OPT_INSPECTOR=0
OPT_QUARANTINE=1
OPT_PAUSE=1
OPT_IMMUNE=0
OPT_RESCUE=0
OPT_OFFLINE=0
OPT_DESKTOP=0

detect_os_release() {
    local k v _like_apt _like_dnf _like_pac _like_zyp _like_sum _w
    local -a _like_words=()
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
            read -ra _like_words <<< "$OS_ID_LIKE"
            for _w in "${_like_words[@]}"; do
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

    OS_MAJOR=${OS_VERSION_ID%%.*}
    IS_RHEL_FAMILY=0
    if [[ $OS_ID =~ ^(rhel|rocky|almalinux|centos|ol)$ ]] || [[ $PKG_FAMILY == "dnf" && $OS_ID != "fedora" && " $OS_ID_LIKE " == *" rhel "* ]]; then
        IS_RHEL_FAMILY=1
    fi
}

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

detect_capabilities() {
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
