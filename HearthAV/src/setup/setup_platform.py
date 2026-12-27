# SPDX-License-Identifier: GPL-2.0-only
"""Universal Linux distro/bootloader/privilege matrix and battery-aware build governor."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any

_SAFE_TOKEN_RE = re.compile(r"^[a-z0-9._+-]{1,48}$")
_ATOMIC_VARIANTS = frozenset({
    "silverblue", "kinoite", "sericea", "onyx", "sway-atomic", "budgie-atomic",
    "coreos", "bazzite", "bluefin", "aurora", "iot", "microos", "kalpa", "aeon",
})

PACKAGES_BY_FAMILY: dict[str, tuple[str, ...]] = {
    "apt": (
        "gcc", "g++", "libc6-dev", "linux-libc-dev",
        "libclamav-dev", "libssl-dev", "clamav-freshclam",
        "python3", "python3-dev", "python3-gi", "gir1.2-gtk-3.0", "gir1.2-gtklayershell-0.1",
        "librsvg2-common", "libnotify-bin", "nftables",
        "curl", "ca-certificates", "dpkg-dev", "make", "pkg-config",
    ),
    "dnf": (
        "gcc", "gcc-c++", "glibc-devel", "kernel-headers",
        "clamav-devel", "openssl-devel", "clamav-freshclam",
        "python3", "python3-devel", "python3-gobject", "gtk3", "gtk-layer-shell",
        "librsvg2", "libnotify", "nftables",
        "curl", "ca-certificates", "make", "pkgconf-pkg-config",
    ),
    "dnf-el9": (
        "gcc", "gcc-c++", "glibc-devel", "kernel-headers",
        "clamav-devel", "openssl-devel", "clamav-freshclam",
        "python3.12", "python3.12-devel", "python3-gobject", "gtk3", "gtk-layer-shell",
        "librsvg2", "libnotify", "nftables",
        "curl", "ca-certificates", "make", "pkgconf-pkg-config",
    ),
    "dnf-el10": (
        "gcc", "gcc-c++", "glibc-devel", "kernel-headers",
        "clamav-devel", "openssl-devel", "clamav-freshclam",
        "python3", "python3-devel", "python3-gobject", "gtk3",
        "librsvg2", "libnotify", "nftables",
        "curl", "ca-certificates", "make", "pkgconf-pkg-config",
    ),
    "pacman": (
        "gcc", "glibc", "linux-api-headers",
        "clamav", "openssl",
        "python", "python-gobject", "gtk3", "gtk-layer-shell",
        "librsvg", "libnotify", "nftables",
        "curl", "ca-certificates", "make", "pkgconf",
    ),
    "zypper": (
        "gcc", "gcc-c++", "glibc-devel", "linux-glibc-devel",
        "clamav-devel", "libopenssl-devel", "clamav",
        "python3", "python3-devel", "python3-gobject", "gtk3", "libgtk-layer-shell0",
        "librsvg-2-2", "libnotify-tools", "nftables",
        "curl", "ca-certificates", "make", "pkg-config",
    ),
    "steam": (),
    "atomic": (),
}

UNIFIED_PACKAGES_BY_FAMILY: dict[str, tuple[str, ...]] = {
    "apt": ("clang", "cmake", "libelf-dev", "zlib1g-dev", "libnftables-dev"),
    "dnf": ("clang", "cmake", "elfutils-libelf", "elfutils-libelf-devel", "zlib-devel", "nftables-devel"),
    "dnf-el9": ("clang", "cmake", "elfutils-libelf", "elfutils-libelf-devel", "zlib-devel", "nftables-devel"),
    "dnf-el10": ("clang", "cmake", "elfutils-libelf", "elfutils-libelf-devel", "zlib-devel", "nftables-devel"),
    "pacman": ("clang", "cmake", "libelf", "zlib", "nftables"),
    "zypper": ("clang", "cmake", "libelf-devel", "zlib-devel", "nftables-devel"),
    "steam": (),
    "atomic": (),
}

TRUSTED_PRIV_BINS: dict[str, tuple[str, ...]] = {
    "run0": ("/usr/bin/run0",),
    "sudo": ("/usr/bin/sudo",),
    "pkexec": ("/usr/bin/pkexec",),
    "doas": ("/usr/bin/doas", "/usr/sbin/doas"),
}


@dataclass(frozen=True)
class PlatformProfile:
    """Normalized Linux platform, package family, privilege adapter, and capability plan."""

    os_id: str
    pretty_name: str
    package_family: str     # apt | dnf | dnf-el9 | dnf-el10 | pacman | zypper | steam | atomic | unsupported
    supported: bool
    graceful_mode: str      # native | steam-podman | portable-readonly | unsupported
    selinux_enforcing: bool
    privilege_tool: str     # sudo | run0 | pkexec | doas | none
    packages_base: tuple[str, ...]
    packages_unified: tuple[str, ...]
    guidance: str


def _clean_token(raw: object) -> str:
    text = str(raw or "").strip().lower()
    text = re.sub(r"[^a-z0-9._+-]", "", text)[:48]
    return text


def parse_os_release_text(raw: str) -> dict[str, str]:
    """Parse /etc/os-release content safely with strict bounds."""
    out: dict[str, str] = {}
    for line in raw[:16384].splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k = k.strip()
        if not re.fullmatch(r"[A-Z0-9_]{1,32}", k):
            continue
        v = v.strip().rstrip("\r")
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ('"', "'"):
            v = v[1:-1]
        out[k] = v[:256]
    return out


def select_privilege_tool(
    available_tools: list[str] | tuple[str, ...] | None = None,
    *,
    prefer_graphical: bool = False,
) -> str:
    """Select safest root-owned privilege elevation binary (supports run0, sudo, pkexec, doas)."""
    if available_tools is not None:
        avail = {str(t).strip().lower() for t in available_tools}
    else:
        avail = set()
        for name, paths in TRUSTED_PRIV_BINS.items():
            for cand in paths:
                try:
                    st = os.stat(cand)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_uid == 0 and (st.st_mode & 0o022) == 0 and os.access(cand, os.X_OK):
                    avail.add(name)
                    break
    order = ("pkexec", "run0", "sudo", "doas") if prefer_graphical else ("sudo", "run0", "doas", "pkexec")
    for cand in order:
        if cand in avail:
            return cand
    return "none"


def detect_platform(
    os_release: dict[str, Any],
    *,
    ostree_booted: bool = False,
    selinux_enforcing: bool = False,
    available_priv_tools: list[str] | tuple[str, ...] | None = None,
    arch: str = "x86_64",
) -> PlatformProfile:
    """Classify Linux distribution across apt/dnf/pacman/zypper/steam/atomic cleanly."""
    if not isinstance(os_release, dict):
        os_release = {}
    os_id = _clean_token(os_release.get("ID", ""))
    pretty = str(os_release.get("PRETTY_NAME") or os_id or "Linux")[:160]
    pretty = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", pretty).strip() or "Linux"
    variant = _clean_token(os_release.get("VARIANT_ID", ""))
    version_id = str(os_release.get("VERSION_ID", "") or "").strip()
    major = version_id.partition(".")[0]
    likes_raw = str(os_release.get("ID_LIKE", "") or "").lower().split()
    likes = [_clean_token(tok) for tok in likes_raw if _clean_token(tok)]
    priv = select_privilege_tool(available_priv_tools)

    # 1. SteamOS (Arch-based immutable): never invoke host pacman.
    if os_id == "steamos":
        return PlatformProfile(
            os_id=os_id, pretty_name=pretty, package_family="steam",
            supported=True, graceful_mode="steam-podman",
            selinux_enforcing=False, privilege_tool=priv,
            packages_base=(), packages_unified=(),
            guidance="SteamOS detected: using read-only-safe Podman offline scanner mode.",
        )

    # 2. Immutable / Atomic / Declarative Linux (Silverblue, Kinoite, Bazzite, NixOS, MicroOS)
    if (
        ostree_booted
        or os_id in ("nixos", "guix", "vanillaos")
        or variant.endswith("-atomic")
        or variant in _ATOMIC_VARIANTS
    ):
        return PlatformProfile(
            os_id=os_id or "atomic", pretty_name=pretty, package_family="atomic",
            supported=True, graceful_mode="portable-readonly",
            selinux_enforcing=selinux_enforcing, privilege_tool=priv,
            packages_base=(), packages_unified=(),
            guidance=(
                f"Immutable/declarative Linux ({pretty}) detected: leaving read-only system image untouched. "
                "Use HearthAV Portable userland scanner + Landlock confinement (see HearthAV/docs/guides/PORTABLE.md) "
                "or layer the script-free HearthAV package via rpm-ostree / Nix flake."
            ),
        )

    # 3. Direct distro ID mapping
    direct_map = {
        "ubuntu": "apt", "debian": "apt", "pop": "apt", "linuxmint": "apt",
        "elementary": "apt", "zorin": "apt", "kali": "apt", "mx": "apt",
        "fedora": "dnf",
        "arch": "pacman", "endeavouros": "pacman", "cachyos": "pacman",
        "manjaro": "pacman", "garuda": "pacman", "artix": "pacman",
        "opensuse-tumbleweed": "zypper", "opensuse-leap": "zypper",
        "opensuse": "zypper", "sles": "zypper",
    }
    fam = direct_map.get(os_id, "")

    # 4. RHEL / Enterprise Linux family (EL9 / EL10)
    if not fam and (os_id in ("rhel", "rocky", "almalinux", "centos", "ol") or ("rhel" in likes and "ubuntu" not in likes and "debian" not in likes)):
        if major.isdigit() and int(major) < 9:
            return PlatformProfile(
                os_id=os_id, pretty_name=pretty, package_family="unsupported",
                supported=False, graceful_mode="unsupported",
                selinux_enforcing=selinux_enforcing, privilege_tool=priv,
                packages_base=(), packages_unified=(),
                guidance=f"Enterprise Linux {version_id} is below the minimum EL 9 baseline.",
            )
        fam = "dnf-el10" if major == "10" else ("dnf-el9" if major == "9" else "dnf")

    # 5. Unambiguous ID_LIKE fallback (never guess when two incompatible families collide)
    if not fam:
        like_families = {direct_map[k] for k in likes if k in direct_map}
        if "suse" in likes:
            like_families.add("zypper")
        if len(like_families) == 1:
            fam = like_families.pop()

    if not fam:
        return PlatformProfile(
            os_id=os_id or "unknown", pretty_name=pretty, package_family="unsupported",
            supported=False, graceful_mode="unsupported",
            selinux_enforcing=selinux_enforcing, privilege_tool=priv,
            packages_base=(), packages_unified=(),
            guidance=f"Unrecognized distribution ({pretty}). See HearthAV/docs/guides/PORTABLE.md.",
        )

    guidance = ""
    if selinux_enforcing:
        guidance = "SELinux enforcing detected: HearthWall defaults to Observe (shadow) mode with persistent bin_t fcontext."
    elif fam == "pacman":
        guidance = "Arch-family system detected: using pacman package plan and systemd-boot / GRUB / sdboot-manage compatibility."
    elif fam == "zypper":
        guidance = "openSUSE system detected: using zypper package plan and GRUB2/BLS compatibility."
    elif arch not in ("x86_64", "aarch64"):
        guidance = f"Architecture {arch}: desktop scanner supported; Unified eBPF Core requires x86_64 or aarch64."

    return PlatformProfile(
        os_id=os_id,
        pretty_name=pretty,
        package_family=fam,
        supported=True,
        graceful_mode="native",
        selinux_enforcing=selinux_enforcing,
        privilege_tool=priv,
        packages_base=PACKAGES_BY_FAMILY[fam],
        packages_unified=UNIFIED_PACKAGES_BY_FAMILY[fam],
        guidance=guidance,
    )


def _read_sysfs_small(path: Path, limit: int = 64) -> str | None:
    """Read a tiny sysfs attribute safely without following symlinks or blocking."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        return os.read(fd, limit).decode("ascii", errors="ignore").strip()
    except OSError:
        return None
    finally:
        os.close(fd)


def read_power_supply_state(sysfs_root: Path = Path("/sys/class/power_supply")) -> dict[str, Any]:
    """Detect AC vs DC battery power and lowest charge percentage without blocking."""
    on_ac = True
    capacities: list[int] = []
    found_battery = False
    try:
        if not sysfs_root.is_dir():
            return {"on_ac": True, "capacity_pct": 100, "has_battery": False}
        entries = sorted(sysfs_root.iterdir(), key=lambda p: p.name)[:16]
    except OSError:
        return {"on_ac": True, "capacity_pct": 100, "has_battery": False}

    mains_online: list[bool] = []
    for dev in entries:
        # /sys/class/power_supply/* entries are standard kernel class symlinks to /sys/devices/...
        # Read only regular leaf attribute files via O_NOFOLLOW.
        ptype = _read_sysfs_small(dev / "type")
        if ptype == "Mains":
            val = _read_sysfs_small(dev / "online")
            if val in ("0", "1"):
                mains_online.append(val == "1")
        elif ptype == "Battery":
            found_battery = True
            cap = _read_sysfs_small(dev / "capacity")
            if cap and cap.isdigit():
                capacities.append(max(0, min(100, int(cap))))
            status = _read_sysfs_small(dev / "status")
            if status == "Discharging":
                on_ac = False

    if mains_online:
        on_ac = any(mains_online)
    cap_pct = min(capacities) if capacities else 100
    return {"on_ac": on_ac, "capacity_pct": cap_pct, "has_battery": found_battery}


def battery_build_policy(*, on_ac: bool, capacity_pct: int, nproc: int) -> dict[str, Any]:
    """Le Sueur & Heiser (USENIX ATC 2011) energy-optimal concurrency & TUI cadence policy."""
    cores = max(1, int(nproc))
    cap = max(0, min(100, int(capacity_pct)))
    if on_ac:
        return {
            "mode": "ac-race-to-idle",
            "cargo_jobs": min(cores, 8),
            "nice": 0,
            "ionice_class": 2,
            "ionice_prio": 4,
            "spinner_hz": 4.0,
            "abort": False,
            "advisory": "",
        }
    if cap < 25:
        return {
            "mode": "dc-low-battery",
            "cargo_jobs": max(1, min(2, cores // 4 or 1)),
            "nice": 15,
            "ionice_class": 3,
            "ionice_prio": 0,
            "spinner_hz": 0.5,
            "abort": False,
            "advisory": f"Low battery ({cap}%): capping build concurrency to preserve battery and avoid thermal throttling.",
        }
    return {
        "mode": "dc-battery-eco",
        "cargo_jobs": max(1, min(4, cores // 2 or 1)),
        "nice": 10,
        "ionice_class": 2,
        "ionice_prio": 7,
        "spinner_hz": 1.0,
        "abort": False,
        "advisory": f"On battery ({cap}%): using energy-optimal build pacing.",
    }


def select_build_plan(
    *,
    core_hash: str,
    cached_core_hash: str,
    has_valid_seal: bool,
    force_rebuild: bool = False,
) -> dict[str, Any]:
    """Decide whether to reuse root-sealed incremental core build or recompile cleanly."""
    valid_hex = bool(re.fullmatch(r"[0-9a-f]{64}", core_hash or ""))
    can_reuse = (
        not force_rebuild
        and has_valid_seal
        and valid_hex
        and bool(cached_core_hash)
        and core_hash == cached_core_hash
    )
    return {
        "skip_rust_compile": can_reuse,
        "reason": "verified-root-sealed-cache-hit" if can_reuse else "fresh-or-incremental-build-required",
    }


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect Linux platform & battery build policy.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("detect")
    sub.add_parser("battery")
    args = parser.parse_args(argv)
    if args.cmd == "detect":
        os_rel = parse_os_release_text(Path("/etc/os-release").read_text(encoding="utf-8", errors="replace")) if Path("/etc/os-release").is_file() else {}
        ostree = Path("/run/ostree-booted").exists()
        selinux = False
        try:
            selinux = Path("/sys/fs/selinux/enforce").read_text(encoding="ascii").strip() == "1"
        except OSError:
            pass
        prof = detect_platform(os_rel, ostree_booted=ostree, selinux_enforcing=selinux)
        print(json.dumps({
            "os_id": prof.os_id,
            "pretty_name": prof.pretty_name,
            "package_family": prof.package_family,
            "supported": prof.supported,
            "graceful_mode": prof.graceful_mode,
            "selinux_enforcing": prof.selinux_enforcing,
            "privilege_tool": prof.privilege_tool,
            "packages_base": list(prof.packages_base),
            "packages_unified": list(prof.packages_unified),
            "guidance": prof.guidance,
        }))
        return 0
    if args.cmd == "battery":
        pwr = read_power_supply_state()
        pol = battery_build_policy(on_ac=pwr["on_ac"], capacity_pct=pwr["capacity_pct"], nproc=os.cpu_count() or 2)
        print(json.dumps({**pwr, **pol}))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(_main())
