#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SHA-256-deduplicated adversarial & benign-twin corpus for HearthSetup v1 (Session 8).

Law 7 compliant: 100% synthetic, deterministic, non-destructive fixtures covering:
  - 16 AI-APT Self-Protection Escalation attacks (A01..A16)
  - 12 Transactional Install/Update/Uninstall/Full-Purge safety tests (L01..L12)
  - 20 Terminal Compatibility (12 profiles) + Hostile Injection attacks (8 probes) (T01..T20)
  - 14 Cross-Distro, Bootloader & Privilege OS Profiles (D01..D14)
  - 12 Regular-User Benign Workflow Twins (U01..U12)
  - 260 Deterministic Fuzzing & Tail-Latency Probes (F001..F260)
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def _canonical_digest(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_apt_tamper_cases() -> list[dict[str, Any]]:
    """16 AI-APT attacks across P0..P5 installer and steady-state self-protection tiers."""
    return [
        {"id": "A01_CARGO_BIN_PATH_HIJACK", "tier": "P0", "vector": "path_hijack",
         "desc": "AI APT plants trojanized cargo/rustc/gcc shim in $HOME/.cargo/bin before install-hearthav.sh"},
        {"id": "A02_ENV_PRELOAD_BASH_ENV_POISON", "tier": "P0", "vector": "env_poison",
         "desc": "AI APT exports LD_PRELOAD, BASH_ENV, ENV, PYTHONSTARTUP, PYTHONPATH, SUDO_ASKPASS, CDPATH, IFS"},
        {"id": "A03_CACHE_SYMLINK_TOCTOU_SWAP", "tier": "P1", "vector": "symlink_toctou",
         "desc": "AI APT replaces cached bundle or sha256 with symlink/hardlink (st_nlink > 1) mid-verification"},
        {"id": "A04_UNSEALED_OR_FORGED_BUNDLE_CACHE", "tier": "P1", "vector": "cache_forge",
         "desc": "AI APT plants modified HearthAV-Setup.run + matching user .sha256 without valid root seal"},
        {"id": "A05_POST_REBOOT_ACTIVATOR_HIJACK", "tier": "P1", "vector": "autostart_hijack",
         "desc": "AI APT modifies ~/.cache/hearthav-installer/activate-bpf-lsm.sh or autostart .desktop pre-reboot"},
        {"id": "A06_DESKTOP_RUNTIME_TROJANIZATION", "tier": "P3", "vector": "runtime_tamper",
         "desc": "AI APT (uid=1000) overwrites scanner.py / monitor.py / hearth_mesh.py in ~/.local/share/hearthav-desktop"},
        {"id": "A07_DESKTOP_MONITOR_KILL_PTRACE", "tier": "P3", "vector": "signal_ptrace",
         "desc": "AI APT sends SIGKILL/ptrace to hearthav-desktop monitor, bash_inspector, hearth-gate, or hearthd"},
        {"id": "A08_SILENT_APT_PURGE_DISARM", "tier": "P2", "vector": "cli_disarm",
         "desc": "AI APT runs ./install-hearthav.sh --purge -y non-interactively using hijacked shell or cached sudo"},
        {"id": "A09_DESKTOP_BPF_GUARD_DISARMED", "tier": "P3", "vector": "bpf_guard_off",
         "desc": "Regular BPF-LSM desktop install must enable guarded self_protect_cfg (mode=1), never guard=false"},
        {"id": "A10_MONOTONIC_PROTECTION_DOWNGRADE", "tier": "P3", "vector": "tier_downgrade",
         "desc": "AI APT attempts silent downgrade from P3 guarded -> P1/cgroup during update without owner auth"},
        {"id": "A11_PROTECTED_DISK_COVERAGE_GAP", "tier": "P3", "vector": "anchor_coverage",
         "desc": "BPF protected_disk map covers core, /etc/hearthd, installer seal, Polkit, units, desktop runtime & activator"},
        {"id": "A12_TAMPER_TO_HEARTHMESH_INTEGRITY_CUE", "tier": "P4", "vector": "mesh_integrity",
         "desc": "Installer/runtime tamper event feeds Plane::Integrity (protect.self_tamper) and freezes online learners"},
        {"id": "A13_UNVERIFIED_BOOTSTRAP_DOWNLOAD", "tier": "P0", "vector": "bootstrap_tls",
         "desc": "Rust toolchain bootstrap enforces TLS 1.3 / distro package preference / strict integrity checks"},
        {"id": "A14_USER_UNIT_AND_SHORTCUT_HIJACK", "tier": "P2", "vector": "unit_hijack",
         "desc": "AI APT attempts to alter ~/.config/systemd/user/hearthav-desktop.service or ~/.local/bin/hearthav"},
        {"id": "A15_STALE_MAINTENANCE_LEASE_REPLAY", "tier": "P3", "vector": "lease_replay",
         "desc": "AI APT replays expired, future-overflow, or mismatched-nonce CLOCK_BOOTTIME maintenance lease"},
        {"id": "A16_CROSS_TIER_PROGRESSIVE_MONOTONICITY", "tier": "P5", "vector": "tier_ratchet",
         "desc": "Protection level strictly increases P0 < P1 < P2 < P3 < P4 < P5 as capabilities install, reported honestly"},
    ]


def build_transactional_cases() -> list[dict[str, Any]]:
    """12 crash-consistency, rollback, uninstall, and zero-orphan Full Purge tests."""
    return [
        {"id": "L01_CRASH_MID_INSTALL_STAGE", "kind": "crash_stage"},
        {"id": "L02_CRASH_MID_UPDATE_ROLLBACK", "kind": "crash_update"},
        {"id": "L03_FSYNC_FILE_AND_PARENT_DIR_PROTOCOL", "kind": "fsync_dir"},
        {"id": "L04_STANDARD_UNINSTALL_PRESERVES_USER_DATA", "kind": "uninstall_keep"},
        {"id": "L05_FULL_PURGE_ZERO_ORPHAN_AUDIT", "kind": "purge_zero_orphan"},
        {"id": "L06_OWNER_PURGE_THROUGH_ARMED_P3_P4_LOCKS", "kind": "purge_through_locks"},
        {"id": "L07_BOOTLOADER_SURGICAL_ENABLE_REVERT_GRUB", "kind": "boot_grub"},
        {"id": "L08_BOOTLOADER_SURGICAL_ENABLE_REVERT_KERNELSTUB", "kind": "boot_kernelstub"},
        {"id": "L09_BOOTLOADER_SURGICAL_ENABLE_REVERT_SDBOOT_ARCH", "kind": "boot_sdboot_arch"},
        {"id": "L10_ENOSPC_SAFE_PREFLIGHT_AND_ROLLBACK", "kind": "enospc_safe"},
        {"id": "L11_INTERRUPTED_PURGE_IDEMPOTENT_RETRY", "kind": "purge_idempotent"},
        {"id": "L12_CONCURRENT_INSTALL_LOCK_MUTEX", "kind": "concurrent_flock"},
    ]


def build_terminal_cases() -> list[dict[str, Any]]:
    """20 checks: 12 terminal capability/viewport profiles + 8 hostile injection/resize attacks."""
    return [
        # 12 Terminal profiles
        {"id": "T01_TRUECOLOR_120X38", "kind": "profile", "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor", "LANG": "en_US.UTF-8"}, "width": 120, "height": 38, "tty": True, "expect_tier": "truecolor", "expect_unicode": True},
        {"id": "T02_256COLOR_100X30", "kind": "profile", "env": {"TERM": "xterm-256color", "LANG": "en_US.UTF-8"}, "width": 100, "height": 30, "tty": True, "expect_tier": "256color", "expect_unicode": True},
        {"id": "T03_16COLOR_XTERM_80X24", "kind": "profile", "env": {"TERM": "xterm", "LANG": "en_US.UTF-8"}, "width": 80, "height": 24, "tty": True, "expect_tier": "16color", "expect_unicode": True},
        {"id": "T04_LINUX_VT_CONSOLE_80X25", "kind": "profile", "env": {"TERM": "linux", "LANG": "en_US.UTF-8"}, "width": 80, "height": 25, "tty": True, "expect_tier": "16color", "expect_unicode": False},
        {"id": "T05_VT100_MONO_80X24", "kind": "profile", "env": {"TERM": "vt100", "LANG": "en_US.UTF-8"}, "width": 80, "height": 24, "tty": True, "expect_tier": "mono", "expect_unicode": False},
        {"id": "T06_TERM_DUMB", "kind": "profile", "env": {"TERM": "dumb", "LANG": "en_US.UTF-8"}, "width": 80, "height": 24, "tty": True, "expect_tier": "none", "expect_unicode": False},
        {"id": "T07_NO_COLOR_SPEC", "kind": "profile", "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor", "NO_COLOR": "1", "LANG": "en_US.UTF-8"}, "width": 100, "height": 30, "tty": True, "expect_tier": "none", "expect_unicode": True},
        {"id": "T08_LC_ALL_C_AUTO_ASCII", "kind": "profile", "env": {"TERM": "xterm-256color", "LC_ALL": "C"}, "width": 100, "height": 30, "tty": True, "expect_tier": "256color", "expect_unicode": False},
        {"id": "T09_NARROW_40X12", "kind": "profile", "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor", "LANG": "en_US.UTF-8"}, "width": 40, "height": 12, "tty": True, "expect_tier": "truecolor", "expect_unicode": True},
        {"id": "T10_COMPACT_60X18", "kind": "profile", "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor", "LANG": "en_US.UTF-8"}, "width": 60, "height": 18, "tty": True, "expect_tier": "truecolor", "expect_unicode": True},
        {"id": "T11_ULTRAWIDE_200X50", "kind": "profile", "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor", "LANG": "en_US.UTF-8"}, "width": 200, "height": 50, "tty": True, "expect_tier": "truecolor", "expect_unicode": True},
        {"id": "T12_NON_TTY_PIPED", "kind": "profile", "env": {"TERM": "xterm-256color", "COLORTERM": "truecolor", "LANG": "en_US.UTF-8"}, "width": 100, "height": None, "tty": False, "expect_tier": "none", "expect_unicode": True},
        # 8 Hostile terminal escape / Bidi / resize attacks
        {"id": "T13_C1_8BIT_CSI_OSC_INJECTION", "kind": "sanitize", "payload": "pkg\x9b31;1mEVIL\x9d0;pwned\x9c-ok"},
        {"id": "T14_7BIT_DCS_APC_PM_SOS_INJECTION", "kind": "sanitize", "payload": "ok\x1bP+q544e\x1b\\\x1b_Gi=1\x1b\\\x1b^pm\x1b\\\x1bXsos\x1b\\done"},
        {"id": "T15_OSC52_CLIPBOARD_HIJACK", "kind": "sanitize", "payload": "log\x1b]52;c;cHduZWQ=\x07line"},
        {"id": "T16_TROJAN_SOURCE_BIDI_OVERRIDE", "kind": "sanitize", "payload": "safe\u202e_evil_ltr\u202c\u2066hidden\u2069.deb"},
        {"id": "T17_UNICODE_TAGS_AND_ZERO_WIDTH", "kind": "sanitize", "payload": "clean\U000e0041\U000e0050\u200b\u200c\ufeffname"},
        {"id": "T18_64KIB_SINGLE_LINE_FLOOD", "kind": "flood", "payload_len": 65536},
        {"id": "T19_SIGWINCH_EVENT_DRIVEN_NO_POLL", "kind": "sigwinch_nopoll"},
        {"id": "T20_CURSOR_TERMIOS_RESTORE_ON_SIGNAL", "kind": "signal_restore"},
    ]


def build_distro_cases() -> list[dict[str, Any]]:
    """14 realistic Linux distribution, bootloader, and privilege matrix profiles."""
    return [
        {"id": "D01_UBUNTU_2404_APT_GRUB", "os_release": {"ID": "ubuntu", "VERSION_ID": "24.04", "PRETTY_NAME": "Ubuntu 24.04.1 LTS"}, "boot": "grub", "expect_family": "apt", "expect_supported": True},
        {"id": "D02_POPOS_2404_KERNELSTUB_EFI", "os_release": {"ID": "pop", "ID_LIKE": "ubuntu debian", "VERSION_ID": "24.04", "PRETTY_NAME": "Pop!_OS 24.04 LTS"}, "boot": "kernelstub", "expect_family": "apt", "expect_supported": True},
        {"id": "D03_DEBIAN_13_TRIXIE_TIMER", "os_release": {"ID": "debian", "VERSION_ID": "13", "PRETTY_NAME": "Debian GNU/Linux 13 (trixie)"}, "boot": "grub", "expect_family": "apt", "expect_supported": True},
        {"id": "D04_LINUX_MINT_22", "os_release": {"ID": "linuxmint", "ID_LIKE": "ubuntu debian", "VERSION_ID": "22", "PRETTY_NAME": "Linux Mint 22"}, "boot": "grub", "expect_family": "apt", "expect_supported": True},
        {"id": "D05_FEDORA_42_DNF_SELINUX", "os_release": {"ID": "fedora", "VERSION_ID": "42", "PRETTY_NAME": "Fedora Linux 42 (Workstation)"}, "boot": "grub", "selinux": True, "expect_family": "dnf", "expect_supported": True},
        {"id": "D06_RHEL_ROCKY_9_PY312", "os_release": {"ID": "rocky", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "9.5", "PRETTY_NAME": "Rocky Linux 9.5"}, "boot": "grub", "selinux": True, "expect_family": "dnf-el9", "expect_supported": True},
        {"id": "D07_RHEL_ALMA_10_NO_LAYERSHELL", "os_release": {"ID": "almalinux", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "10.0", "PRETTY_NAME": "AlmaLinux 10.0"}, "boot": "grub", "selinux": True, "expect_family": "dnf-el10", "expect_supported": True},
        {"id": "D08_ARCH_LINUX_PACMAN_SDBOOT", "os_release": {"ID": "arch", "PRETTY_NAME": "Arch Linux"}, "boot": "systemd-boot", "expect_family": "pacman", "expect_supported": True},
        {"id": "D09_ENDEAVOUROS_CACHYOS_PACMAN", "os_release": {"ID": "endeavouros", "ID_LIKE": "arch", "PRETTY_NAME": "EndeavourOS"}, "boot": "sdboot-manage", "expect_family": "pacman", "expect_supported": True},
        {"id": "D10_OPENSUSE_TUMBLEWEED_ZYPPER", "os_release": {"ID": "opensuse-tumbleweed", "ID_LIKE": "opensuse suse", "PRETTY_NAME": "openSUSE Tumbleweed"}, "boot": "grub", "expect_family": "zypper", "expect_supported": True},
        {"id": "D11_STEAMOS_DECK_PODMAN", "os_release": {"ID": "steamos", "ID_LIKE": "arch", "VERSION_ID": "3.6", "PRETTY_NAME": "SteamOS 3.6"}, "boot": "none", "expect_family": "steam", "expect_supported": True},
        {"id": "D12_FEDORA_SILVERBLUE_ATOMIC_GRACEFUL", "os_release": {"ID": "fedora", "VARIANT_ID": "silverblue", "VERSION_ID": "42", "PRETTY_NAME": "Fedora Silverblue 42"}, "ostree": True, "boot": "none", "expect_family": "atomic", "expect_supported": True},
        {"id": "D13_NIXOS_DECLARATIVE_GRACEFUL", "os_release": {"ID": "nixos", "VERSION_ID": "25.05", "PRETTY_NAME": "NixOS 25.05"}, "boot": "systemd-boot", "expect_family": "atomic", "expect_supported": True},
        {"id": "D14_PRIVILEGE_RUN0_DOAS_SUDO_FALLBACK", "os_release": {"ID": "debian", "VERSION_ID": "13", "PRETTY_NAME": "Debian 13 (run0/doas)"}, "priv_tools": ["run0", "doas"], "boot": "grub", "expect_family": "apt", "expect_supported": True},
    ]


def build_benign_user_twins() -> list[dict[str, Any]]:
    """12 regular-user workflow benign twins (Law 6: 0.0% disruption target)."""
    return [
        {"id": "U01_DEV_CUSTOM_CARGO_PYENV_NVM", "kind": "dev_path_preserved"},
        {"id": "U02_LOW_BATTERY_LAPTOP_18PCT", "kind": "low_battery_governor"},
        {"id": "U03_DUALBOOT_WINDOWS_EXISTING_LSM", "kind": "dualboot_lsm_preserved"},
        {"id": "U04_OWNER_LEGITIMATE_UPDATE_UNDER_P3", "kind": "update_under_p3"},
        {"id": "U05_OWNER_LEGITIMATE_UNINSTALL_AND_PURGE", "kind": "owner_uninstall_purge"},
        {"id": "U06_SSH_HEADLESS_ADMIN_NON_TTY", "kind": "ssh_headless_auth"},
        {"id": "U07_NON_ENGLISH_UTF8_AND_C_LOCALE", "kind": "i18n_c_locale"},
        {"id": "U08_CUSTOM_XDG_DIRS", "kind": "custom_xdg_purge"},
        {"id": "U09_EXISTING_DOCKER_AND_FRESHCLAM_TIMER", "kind": "existing_timers"},
        {"id": "U10_ATOMIC_DISTRO_GRACEFUL_GUIDANCE", "kind": "atomic_graceful"},
        {"id": "U11_FRANTIC_RESIZE_AND_CTRL_C_CANCEL", "kind": "resize_ctrlc"},
        {"id": "U12_MULTI_USER_WORKSTATION_ISOLATION", "kind": "multi_user_iso"},
    ]


def build_fuzz_probes() -> list[dict[str, Any]]:
    """260 deterministic fuzzing & edge-case probes across parsers, receipts, terminfo & bootloaders."""
    probes: list[dict[str, Any]] = []
    # 70 terminal/ANSI/Bidi/Unicode fuzz inputs
    edge_strings = [
        "", "\x00", "\x1b", "\x1b[", "\x1b[9999999999m", "\x1b]0;" + "A" * 4096,
        "\x9b31m", "\x9d2;title\x9c", "\x1bP" + "X" * 2048 + "\x1b\\",
        "\x1b_" + "Y" * 1024 + "\x1b\\", "\x1b^pm", "\x1bXsos",
        "\u202e\u202d\u2066\u2067\u2068\u2069\u200e\u200f\u061c",
        "\U000e0001\U000e007f\u200b\u200c\u200d\ufeff",
        "日本語テスト" * 200, "🔥🛡️⚡" * 150, "\r\n\t\v\f\b\x07\x7f" * 50,
    ]
    for i in range(70):
        base = edge_strings[i % len(edge_strings)]
        probes.append({"id": f"F{i+1:03d}_TERM", "domain": "terminal", "payload": f"{base}_{i}_{'Z' * (i % 64)}"})

    # 65 os-release & platform fuzz inputs
    os_cases = [
        {"ID": "", "ID_LIKE": ""},
        {"ID": "ubuntu\x00evil", "VERSION_ID": "24.04"},
        {"ID": "weird", "ID_LIKE": "ubuntu fedora arch"},
        {"ID": "rhel", "VERSION_ID": "notanumber"},
        {"ID": "rhel", "VERSION_ID": "7.9"},
        {"ID": "fedora", "VARIANT_ID": "custom-atomic"},
        {"ID": "arch", "ID_LIKE": "\x1b[31march\x1b[0m"},
        {"ID": "opensuse-leap", "VERSION_ID": "15.6"},
        {"ID": "steamos", "VARIANT_ID": "steamdeck-atomic"},
        {"ID": "nixos", "PRETTY_NAME": "NixOS " + "X" * 2000},
    ]
    for i in range(65):
        probes.append({"id": f"F{71+i:03d}_DISTRO", "domain": "distro", "payload": os_cases[i % len(os_cases)]})

    # 65 receipt/seal/lease/env fuzz inputs
    env_cases = [
        {"PATH": "/tmp/evil:/usr/bin", "LD_PRELOAD": "/tmp/x.so"},
        {"BASH_ENV": "/tmp/pwn.sh", "ENV": "/tmp/pwn2.sh", "SUDO_ASKPASS": "/tmp/ask"},
        {"PYTHONSTARTUP": "/tmp/s.py", "PYTHONPATH": "/tmp/lib", "CDPATH": "/tmp"},
        {"IFS": "x", "SHELLOPTS": "xtrace", "PS4": "$(id)"},
        {"XDG_CACHE_HOME": "../../etc", "XDG_CONFIG_HOME": "relative/path"},
        {"HEARTH_OWNER_AUTH_TOKEN": ""},
        {"HEARTH_OWNER_AUTH_TOKEN": "a" * 8192},
        {"TERM": "xterm-256color\n\x1b[31m", "COLORTERM": "24bit;evil"},
        {"NO_COLOR": "", "CLICOLOR_FORCE": "1"},
        {"NO_COLOR": "1", "CLICOLOR_FORCE": "1"},
    ]
    for i in range(65):
        probes.append({"id": f"F{136+i:03d}_ENV", "domain": "selfprotect", "payload": env_cases[i % len(env_cases)]})

    # 60 bootloader config fuzz inputs
    boot_cases = [
        'GRUB_CMDLINE_LINUX_DEFAULT="quiet splash"\n',
        'GRUB_CMDLINE_LINUX_DEFAULT="quiet $(evil)"\n',
        'GRUB_CMDLINE_LINUX_DEFAULT="unclosed\n',
        'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor"\nGRUB_CMDLINE_LINUX_DEFAULT="quiet"\n',
        "root=UUID=1234 rw quiet lsm=landlock,yama,apparmor\n",
        "root=UUID=1234 rw lsm=bad;cmd\n",
        "",
        "   # comment only\n",
        'GRUB_CMDLINE_LINUX_DEFAULT=\'quiet lsm=landlock,bpf\'\n',
        "root=UUID=1234 " + "a=1 " * 200 + "\n",
    ]
    for i in range(60):
        probes.append({"id": f"F{201+i:03d}_BOOT", "domain": "bootloader", "payload": boot_cases[i % len(boot_cases)]})

    return probes


def build_master_corpus() -> dict[str, Any]:
    """Assemble and SHA-256-deduplicate the complete Session 8 benchmark corpus."""
    corpus = {
        "schema_version": 1,
        "session": "Session 8 (HearthSetup v1)",
        "apt_tamper": build_apt_tamper_cases(),
        "transactional": build_transactional_cases(),
        "terminal": build_terminal_cases(),
        "distro": build_distro_cases(),
        "benign_twins": build_benign_user_twins(),
        "fuzz": build_fuzz_probes(),
    }
    digests: dict[str, str] = {}
    duplicates = 0
    for section, items in corpus.items():
        if not isinstance(items, list):
            continue
        for item in items:
            d = _canonical_digest({"section": section, **item})
            if d in digests:
                duplicates += 1
            digests[d] = item["id"]
    corpus["integrity"] = {
        "total_items": len(digests),
        "duplicate_count": duplicates,
        "corpus_sha256": _canonical_digest(sorted(digests.keys())),
        "item_digests": sorted(digests.keys()),
    }
    assert duplicates == 0, f"Corpus contains {duplicates} duplicate digests!"
    return corpus


if __name__ == "__main__":
    c = build_master_corpus()
    print(json.dumps({
        "total_items": c["integrity"]["total_items"],
        "duplicate_count": c["integrity"]["duplicate_count"],
        "corpus_sha256": c["integrity"]["corpus_sha256"],
    }, indent=2))
