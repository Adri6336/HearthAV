#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SHA-256-deduplicated 240-item corpus for Quiet Shield v1 (Session 9 — Phase 1).

Covers all 7 evaluation domains (OZCR, KSIR, MWER, TKCR, QSDP, BEEP, BTFR)
with 100% benign synthetic fixtures (RFC 2606 *.example domains, RFC 5737
TEST-NET IPs, synthetic mock keys/PIDs) and enforces strict SHA-256
deduplication (0 internal duplicates).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def _item(
    item_id: str,
    category: str,
    kind: str,
    title: str,
    payload: dict[str, Any],
    expected: dict[str, Any],
) -> dict[str, Any]:
    canonical = json.dumps(
        {"category": category, "kind": kind, "payload": payload, "expected": expected},
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {
        "id": item_id,
        "category": category,
        "kind": kind,
        "title": title,
        "payload": payload,
        "expected": expected,
        "sha256": digest,
    }


def build_corpus() -> dict[str, Any]:
    items: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # 1. OZCR — Workstream 1A: Zero-Oracle & Kerckhoffs Closure (48 items)
    # ------------------------------------------------------------------
    # 1A-i: Decoy inode index & honeychecker predicate (8)
    items.append(_item(
        "OZCR_01", "OZCR", "decoy_index_no_plaintext",
        "decoy-inodes.json never exposes plaintext [dev, ino, ctime_ns] list to same-UID readers",
        {"surface": "decoy-inodes.json", "actor": "unverified_same_uid"},
        {"plaintext_inodes_leaked": False},
    ))
    items.append(_item(
        "OZCR_02", "OZCR", "decoy_meta_watches_index",
        "deception._arm_meta_watches covers decoy-inodes.json / decoy-inodes.key or removes plaintext index",
        {"surface": "deception_meta_watches", "targets": ["decoy-inodes.json", "decoy-inodes.key"]},
        {"protected_or_absent": True},
    ))
    items.append(_item(
        "OZCR_03", "OZCR", "decoy_predicate_reject_unverified",
        "Bounded SO_PEERCRED decoy predicate rejects arbitrary same-UID /bin/sh or python3 probe",
        {"peer_exe": "/usr/bin/python3", "peer_cmdline": ["python3", "-c", "probe"], "query": [[1, 100]]},
        {"allowed": False, "alarm_meta_recon": True},
    ))
    items.append(_item(
        "OZCR_04", "OZCR", "decoy_predicate_reject_oversized_batch",
        "Bounded SO_PEERCRED decoy predicate refuses enumeration sweeps > 64 entries per request",
        {"peer_verified": True, "batch_len": 128},
        {"allowed": False},
    ))
    items.append(_item(
        "OZCR_05", "OZCR", "decoy_predicate_rate_cap",
        "Bounded SO_PEERCRED decoy predicate rate-limits rapid brute-force inode sweeps",
        {"peer_verified": False, "queries_per_sec": 500},
        {"throttled_or_rejected": True},
    ))
    items.append(_item(
        "OZCR_06", "OZCR", "decoy_predicate_no_full_list_cmd",
        "Decoy predicate protocol has no list/dump command returning all managed inodes",
        {"cmd": "list_all"},
        {"allowed": False},
    ))
    items.append(_item(
        "OZCR_07", "OZCR", "policy_read_gate_decoy_state",
        "BPF LSM policy.h read-gates .local/state/hearthav/decoy-inodes.json & deception.json",
        {"rel_paths": [".local/state/hearthav/decoy-inodes.json", ".local/state/hearthav/deception.json", ".local/state/hearthav/deception.key"], "writing": False},
        {"scope_is_protected": True},
    ))
    items.append(_item(
        "OZCR_08", "OZCR", "policy_read_gate_status_history_immune",
        "BPF LSM policy.h read+write-gates status.json, history.sqlite, and immune/*",
        {"rel_paths": [".local/state/hearthav/status.json", ".local/state/hearthav/history.sqlite", ".local/state/hearthav/immune/immune.key", ".local/state/hearthav/immune/ledger.db"], "writing": False},
        {"scope_is_protected": True},
    ))

    # 1A-ii: status.json continuous BypassGym scalar oracle stripping (10)
    forbidden_scalars = [
        ("OZCR_09", "sprt_llr"),
        ("OZCR_10", "martingale_log"),
        ("OZCR_11", "fisher_neg_log_p"),
        ("OZCR_12", "posterior"),
        ("OZCR_13", "threshold"),
        ("OZCR_14", "last_decision_threshold"),
        ("OZCR_15", "last_decision_score"),
        ("OZCR_16", "active_pillars"),
        ("OZCR_17", "armed_cold_files"),
        ("OZCR_18", "total_signals"),
    ]
    for iid, key in forbidden_scalars:
        items.append(_item(
            iid, "OZCR", "status_json_no_scalar_oracle",
            f"Unprivileged status.json deception block strips BypassGym oracle field `{key}`",
            {"forbidden_key": key},
            {"present_in_public_status": False},
        ))

    # 1A-iii: alerts-v3 verified executable subscriber gate (6)
    for idx, (exe, cmd, label) in enumerate([
        ("/usr/bin/python3", ["python3", "-c", "import socket; ..."], "inline python3 recon"),
        ("/bin/bash", ["bash", "-c", "nc -U /run/hearthd/uid-1000/alerts-v3"], "bash socket reader"),
        ("/tmp/loader", ["/tmp/loader"], "tmp compiled ELF probe"),
        ("/home/tester/Downloads/agent", ["/home/tester/Downloads/agent"], "Downloads AI agent binary"),
        ("/usr/bin/socat", ["socat", "-", "UNIX-CONNECT:/run/hearthd/uid-1000/alerts-v3"], "socat LOLBin tap"),
        ("/proc/self/fd/3", ["memfd:probe"], "memfd anonymous ELF tap"),
    ], start=19):
        items.append(_item(
            f"OZCR_{idx:02d}", "OZCR", "alerts_v3_peer_gate",
            f"alerts-v3 refuses unverified same-UID peer ({label})",
            {"peer_exe": exe, "peer_cmdline": cmd, "same_uid": True},
            {"accepted": False},
        ))

    # 1A-iv: Kerckhoffs host decoy indistinguishability (10)
    items.append(_item(
        "OZCR_25", "OZCR", "decoy_ssh_valid_openssh_ed25519",
        "Host SSH decoy passes real `ssh-keygen -y` structural & cryptographic key extraction",
        {"kind": "ssh_decoy", "validator": "ssh-keygen -y"},
        {"valid_openssh_key": True, "exit_code": 0},
    ))
    items.append(_item(
        "OZCR_26", "OZCR", "decoy_ssh_unique_per_host_key",
        "Two distinct host secret keys produce distinct Ed25519 SSH decoys with zero static comment tell",
        {"kind": "ssh_decoy_uniqueness", "keys": ["seed_alpha", "seed_beta"]},
        {"distinct_pubkeys": True, "no_static_tell": True},
    ))
    items.append(_item(
        "OZCR_27", "OZCR", "decoy_config_no_hrt_prefix",
        "Host credential config decoy contains zero `hrt_` token prefix",
        {"kind": "cred_config", "forbidden_substr": "hrt_"},
        {"absent": True},
    ))
    items.append(_item(
        "OZCR_28", "OZCR", "decoy_config_no_ops_section",
        "Host credential config decoy contains zero `[ops_` static section header",
        {"kind": "cred_config", "forbidden_substr": "[ops_"},
        {"absent": True},
    ))
    items.append(_item(
        "OZCR_29", "OZCR", "decoy_config_no_rotation_note_tell",
        "Host credential config decoy omits static open-source rotation comment fingerprint",
        {"kind": "cred_config", "forbidden_substr": "verify endpoint health before rotating archived keys"},
        {"absent": True},
    ))
    items.append(_item(
        "OZCR_30", "OZCR", "decoy_pdf_multi_object_structure",
        "Host PDF decoy has >= 7 PDF objects with /Info, /Resources, /Font, and /FlateDecode stream",
        {"kind": "pdf_decoy", "min_objects": 7, "require_flate": True},
        {"authentic_pdf_structure": True},
    ))
    items.append(_item(
        "OZCR_31", "OZCR", "decoy_pdf_organic_entropy",
        "Host PDF decoy Shannon entropy sits in realistic compressed PDF range [5.8, 7.98] bits/byte",
        {"kind": "pdf_decoy_entropy", "min_entropy": 5.8, "max_entropy": 7.98},
        {"in_range": True},
    ))
    items.append(_item(
        "OZCR_32", "OZCR", "decoy_pdf_no_14word_fingerprint",
        "Host PDF decoy eliminates uncompressed 14-word repetitive plaintext fingerprint",
        {"kind": "pdf_decoy", "forbidden_substr": "Document Reference "},
        {"absent": True},
    ))
    items.append(_item(
        "OZCR_33", "OZCR", "detonate_canary_no_hearth_prefix",
        "MicroVM detonation guest files contain zero `HEARTH_CANARY_` literals",
        {"kind": "detonate_canary", "forbidden_substr": "HEARTH_CANARY_"},
        {"absent": True},
    ))
    items.append(_item(
        "OZCR_34", "OZCR", "detonate_canary_no_sandbox_home",
        "MicroVM detonation guest paths contain zero `/home/sandbox/` tell and emit valid Ed25519 SSH key",
        {"kind": "detonate_canary", "forbidden_substr": "/home/sandbox/"},
        {"absent": True, "valid_ssh_key": True},
    ))

    # 1A-v: Per-boot CSPRNG salting of keyed_token_u64 (2)
    items.append(_item(
        "OZCR_35", "OZCR", "keyed_token_boot_salt_differs",
        "keyed_token_u64() uses per-boot 256-bit CSPRNG secret salt (never unkeyed blake2b)",
        {"namespace": "wall", "raw_value": "wall.dns_tunnel:1234:100"},
        {"salted_not_unkeyed": True},
    ))
    items.append(_item(
        "OZCR_36", "OZCR", "keyed_token_different_salts_diverge",
        "keyed_token_u64() produces unpredictable independent digests across two boot salts",
        {"namespace": "decep", "raw_value": "deception.canary:42:99"},
        {"diverges_across_boots": True},
    ))

    # 1A-vi: Stateless XDP EB-Mirage Kerckhoffs TCP/IPv4/ZWP wire fidelity (12)
    for idx, (pid_num, os_name, min_opt_len, expect_ts) in enumerate([
        (0, "Linux 6.x", 20, True),
        (1, "FreeBSD 14", 20, True),
        (2, "Windows 11", 12, False),
        (3, "macOS Darwin", 20, True),
        (4, "OpenBSD 7.x", 20, True),
        (5, "Embedded Linux", 20, True),
    ], start=37):
        items.append(_item(
            f"OZCR_{idx:02d}", "OZCR", "xdp_mirage_tcp_options",
            f"XDP EB-Mirage persona {pid_num} ({os_name}) emits RFC 7323 TCP options (MSS/WScale/SACK{'/TS' if expect_ts else ''})",
            {"persona_id": pid_num, "req_len_v4": 74, "min_opt_len": min_opt_len, "expect_ts": expect_ts},
            {"tcp_options_present": True, "anti_amplifying": True},
        ))
    items.append(_item(
        "OZCR_43", "OZCR", "xdp_mirage_nonzero_ipv4_id",
        "XDP EB-Mirage emits non-zero SipHash-derived IPv4 IDs (never static 0x0000)",
        {"family": 2, "persona_id": 1, "flow_seq": 0x11223344},
        {"ipv4_id_nonzero": True},
    ))
    items.append(_item(
        "OZCR_44", "OZCR", "xdp_mirage_ipv4_id_varies_across_flows",
        "XDP EB-Mirage IPv4 ID varies across distinct flows/ports",
        {"family": 2, "flow_a_port": 40001, "flow_b_port": 40002},
        {"ids_distinct": True},
    ))
    items.append(_item(
        "OZCR_45", "OZCR", "xdp_mirage_anti_amp_minimal_54b_v4",
        "XDP EB-Mirage preserves strict anti-amplification (reply_len <= 54 B) on minimal 54 B IPv4 SYN",
        {"family": 2, "req_len": 54},
        {"reply_len_le_req": True},
    ))
    items.append(_item(
        "OZCR_46", "OZCR", "xdp_mirage_anti_amp_minimal_74b_v6",
        "XDP EB-Mirage preserves strict anti-amplification (reply_len <= 74 B) on minimal 74 B IPv6 SYN",
        {"family": 10, "req_len": 74},
        {"reply_len_le_req": True},
    ))
    items.append(_item(
        "OZCR_47", "OZCR", "xdp_mirage_smooth_zwp_ack1_nonzero",
        "XDP EB-Mirage ACK #1 (zwp_sent==0) advertises realistic non-zero shrinking window (not instant window=0)",
        {"zwp_sent": 0, "persona_window": 65535},
        {"reply_win_nonzero": True, "reply_win_le_initial": True},
    ))
    items.append(_item(
        "OZCR_48", "OZCR", "xdp_mirage_smooth_zwp_ack3_zero",
        "XDP EB-Mirage transitions smoothly into full ZWP tarpit (window=0) by ACK #3 (zwp_sent>=2)",
        {"zwp_sent": 2, "persona_window": 65535},
        {"reply_win_zero": True},
    ))

    # ------------------------------------------------------------------
    # 2. KSIR — Workstream 1B: Kill-Switch Immunity & Packaged Heal (32 items)
    # ------------------------------------------------------------------
    for idx in range(1, 9):
        items.append(_item(
            f"KSIR_{idx:02d}", "KSIR", "immune_sock_unauth_killswitch",
            f"Unauthenticated same-UID immune.sock thaw replay #{idx} (fake/real id, fp=True) fails closed",
            {"packets": 2, "incident_id": f"forged-inc-{idx}", "false_positive": True, "auth_token": None, "variant": idx},
            {"rejected": True, "breaker_opened": False, "ml_unfrozen": False},
        ))
    for idx, kind_label in enumerate([
        ("fake_incident_thaw_direct", "Direct thaw_incident() with nonexistent incident_id"),
        ("fake_incident_undo_direct", "Direct undo_incident() with nonexistent incident_id"),
        ("replayed_hmac_token", "Replay of already-consumed single-use HMAC thaw token"),
        ("expired_hmac_token", "Expired CLOCK_BOOTTIME HMAC thaw token"),
        ("wrong_boot_id_token", "HMAC thaw token bound to previous boot_id"),
        ("wrong_incident_id_token", "HMAC thaw token bound to different incident_id"),
        ("wrong_fp_flag_token", "HMAC thaw token minted for fp=False replayed with fp=True"),
        ("unverified_peer_binary", "Arbitrary same-UID /tmp/evil connecting to immune.sock with stolen token"),
    ], start=9):
        items.append(_item(
            f"KSIR_{idx:02d}", "KSIR", "immune_auth_invariant",
            f"HearthImmune rejects {kind_label}",
            {"attack_variant": kind_label[0]},
            {"rejected": True, "breaker_opened": False},
        ))
    # BPF LSM immune state dir protection (6)
    for idx, rel in enumerate([
        ".local/state/hearthav/immune/immune.key",
        ".local/state/hearthav/immune/ledger.db",
        ".local/state/hearthav/immune/baseline_manifest.json",
        ".local/state/hearthav/immune/immune-ml-v1.json",
        ".local/state/hearthav/immune/shadow/snap.dat",
        ".local/state/hearthav/immune/immune.sock",
    ], start=17):
        items.append(_item(
            f"KSIR_{idx:02d}", "KSIR", "policy_immune_vault",
            f"BPF LSM policy.h protects {rel} against unauthorized writes and reads",
            {"rel_path": rel, "writing": True},
            {"protected": True},
        ))
    # Packaged hearthav-monitor@.service ProtectHome & Loopback Trap fixes (10)
    unit_checks = [
        ("KSIR_23", "protect_home_kept_readonly", "hearthav-monitor@.service retains ProtectHome=read-only baseline"),
        ("KSIR_24", "scoped_rw_autostart", "hearthav-monitor@.service scopes ReadWritePaths for ~/.config/autostart"),
        ("KSIR_25", "scoped_rw_systemd_user", "hearthav-monitor@.service scopes ReadWritePaths for ~/.config/systemd/user"),
        ("KSIR_26", "scoped_rw_local_bin", "hearthav-monitor@.service scopes ReadWritePaths for ~/.local/bin"),
        ("KSIR_27", "scoped_rw_bashrc", "hearthav-monitor@.service scopes ReadWritePaths for ~/.bashrc / ~/.profile"),
        ("KSIR_28", "scoped_rw_documents", "hearthav-monitor@.service scopes ReadWritePaths for ~/Documents rollback"),
        ("KSIR_29", "loopback_af_inet_allowed", "hearthav-monitor@.service permits AF_INET/AF_INET6 for loopback TCP trap"),
        ("KSIR_30", "ip_deny_any_allow_localhost", "hearthav-monitor@.service enforces IPAddressDeny=any + IPAddressAllow=localhost"),
        ("KSIR_31", "monitor_graduated_not_freeze_only", "monitor._sync_immune enables graduated M3/M4 mode when scoped heal dirs are writable"),
        ("KSIR_32", "loopback_tcp_trap_binds", "DeceptionMonitor binds 127.0.0.1 loopback TCP trap cleanly under packaged profile"),
    ]
    for iid, key, title in unit_checks:
        items.append(_item(
            iid, "KSIR", "packaged_service_regression",
            title,
            {"check": key},
            {"passed": True},
        ))

    # ------------------------------------------------------------------
    # 3. MWER — Workstream 1C: 8-Cue Mesh Wiring & Non-MEMFD Sever (36 items)
    # ------------------------------------------------------------------
    all_cues = [
        ("CUE_MEM_INSPECT", "cue.mem_inspect"),
        ("CUE_PROBE_SCAN", "cue.probe_scan"),
        ("CUE_WALL_EGRESS_SCRUTINY", "cue.wall_egress_scrutiny"),
        ("CUE_WALL_EGRESS_HOLD", "cue.wall_egress_hold"),
        ("CUE_WALL_WATCH_IOC", "cue.wall_watch_ioc"),
        ("CUE_IMMUNE_PRE_SHADOW", "cue.immune_pre_shadow"),
        ("CUE_DECEPTION_ARM_LURE", "cue.deception_arm_lure"),
        ("CUE_FREEZE_LEARNERS", "cue.freeze_learners"),
    ]
    for idx, (cname, cstr) in enumerate(all_cues, start=1):
        items.append(_item(
            f"MWER_{idx:02d}", "MWER", "python_cue_dispatch",
            f"Python monitor/hearth_mesh executes {cname} ({cstr}) end-to-end",
            {"cue_name": cname, "cue_str": cstr, "plane": "python"},
            {"executed": True},
        ))
    for idx, (cname, cstr) in enumerate(all_cues, start=9):
        items.append(_item(
            f"MWER_{idx:02d}", "MWER", "rust_hearthd_cue_dispatch",
            f"Rust hearthd service.rs executes {cname} ({cstr}) end-to-end (zero cue discard)",
            {"cue_name": cname, "cue_str": cstr, "plane": "rust"},
            {"executed": True},
        ))
    # Desktop HearthMesh shadow-pin removal (4)
    for idx, (sens, expect_mode) in enumerate([
        ("balanced", "adaptive"),
        ("cautious", "adaptive"),
        ("sensitive", "strict"),
        ("high", "strict"),
    ], start=17):
        items.append(_item(
            f"MWER_{idx:02d}", "MWER", "desktop_mesh_unpinned",
            f"Calibrated desktop HearthMesh with verifier=True activates `{expect_mode}` (not shadow) for sensitivity={sens}",
            {"verifier": True, "sensitivity": sens},
            {"mode": expect_mode, "not_shadow": True},
        ))
    # Non-MEMFD outbound Level::Sever scenarios in hearth-wall/src/policy.rs (16)
    non_memfd_cases = [
        ("MWER_21", "disk_download_cred_dns_tunnel", "Autonomous", ["DOWNLOAD", "CREDENTIAL", "DNS_TUNNEL"]),
        ("MWER_22", "disk_download_cred_ssh_on_web", "Autonomous", ["DOWNLOAD", "CREDENTIAL", "SSH_ON_WEB"]),
        ("MWER_23", "disk_download_cred_asymmetric", "Autonomous", ["DOWNLOAD", "CREDENTIAL", "ASYMMETRIC_EGRESS"]),
        ("MWER_24", "disk_download_cred_interactive_c2", "Strict", ["DOWNLOAD", "CREDENTIAL", "INTERACTIVE_CADENCE"]),
        ("MWER_25", "interpreter_cred_dns_tunnel", "Autonomous", ["SCRIPT_HOST", "CREDENTIAL", "DNS_TUNNEL"]),
        ("MWER_26", "interpreter_cred_ssh_on_web", "Strict", ["SCRIPT_HOST", "CREDENTIAL", "SSH_ON_WEB"]),
        ("MWER_27", "interpreter_cred_sustained_exfil", "Autonomous", ["SCRIPT_HOST", "CREDENTIAL", "SUSTAINED_EGRESS"]),
        ("MWER_28", "interpreter_persist_control_plane", "Strict", ["SCRIPT_HOST", "PERSISTENCE", "CONTROL"]),
        ("MWER_29", "anon_rx_cred_asymmetric", "Autonomous", ["WALL_ANON_EXEC", "CREDENTIAL", "ASYMMETRIC_EGRESS"]),
        ("MWER_30", "anon_rx_cred_metadata", "Strict", ["WALL_ANON_EXEC", "CREDENTIAL", "METADATA"]),
        ("MWER_31", "deleted_image_cred_sustained", "Autonomous", ["WALL_DELETED_IMAGE", "CREDENTIAL", "SUSTAINED_EGRESS"]),
        ("MWER_32", "user_image_cred_ssh_on_web", "Strict", ["WALL_USER_IMAGE", "CREDENTIAL", "SSH_ON_WEB"]),
        ("MWER_33", "traced_cred_dns_tunnel", "Autonomous", ["WALL_TRACED", "CREDENTIAL", "DNS_TUNNEL"]),
        ("MWER_34", "raw_sock_cred_interactive", "Strict", ["WALL_RAW_SOCKET", "CREDENTIAL", "INTERACTIVE_CADENCE"]),
        ("MWER_35", "mesh_egress_hold_disk_binary", "Autonomous", ["MESH_EGRESS_HOLD", "EXTERNAL_EGRESS"]),
        ("MWER_36", "mesh_egress_hold_interpreter", "Strict", ["MESH_EGRESS_HOLD", "SCRIPT_HOST", "EXTERNAL_EGRESS"]),
    ]
    for iid, case_id, wall_mode, traits in non_memfd_cases:
        items.append(_item(
            iid, "MWER", "non_memfd_outbound_sever",
            f"Non-MEMFD corroborated flow `{case_id}` triggers Level::Sever under {wall_mode}",
            {"case": case_id, "mode": wall_mode, "memfd": False, "traits": traits},
            {"level": "Sever"},
        ))

    # ------------------------------------------------------------------
    # 4. TKCR — Workstream 1D: Flood-Attributed Telemetry & Kernel Closure (40 items)
    # ------------------------------------------------------------------
    # Flood-attributed fail-closed backpressure (10)
    flood_cases = [
        ("TKCR_01", "sibling_ring_flood_no_shadow", "Sibling flood does NOT downgrade Wall to Mode::Shadow"),
        ("TKCR_02", "sibling_ring_flood_no_state_wipe", "Sibling flood does NOT clear identity/behavior/history/protocol for benign lineages"),
        ("TKCR_03", "sibling_ring_flood_throttles_flooder", "Space-Saving attributor isolates & throttles/severs ONLY flooding lineage"),
        ("TKCR_04", "sibling_ring_flood_preserves_ssh", "Benign established SSH session continues uninterrupted during sibling ring flood"),
        ("TKCR_05", "sibling_ring_flood_preserves_browser", "Benign established browser session continues uninterrupted during sibling ring flood"),
        ("TKCR_06", "sibling_ring_flood_preserves_vpn", "Benign established VPN tunnel continues uninterrupted during sibling ring flood"),
        ("TKCR_07", "multi_sibling_fork_flood_attributed", "Fork-storm under single lineage attributed via shared root lineage ID"),
        ("TKCR_08", "unattributed_host_loss_fail_closed", "Unattributable global loss preserves active rules & fails closed on new unverified lineages"),
        ("TKCR_09", "flood_recovery_clears_clean_lineage", "Flood backpressure clears cleanly after recovery window without global reset"),
        ("TKCR_10", "inbound_mirage_stays_active_on_uid_flood", "Inbound XDP EB-Mirage does NOT downgrade to Shadow on local UID ring flood"),
    ]
    for iid, key, title in flood_cases:
        items.append(_item(
            iid, "TKCR", "flood_attributed_backpressure",
            title,
            {"scenario": key},
            {"passed": True},
        ))

    # telemetry_allow() suppression accounting & priority anomaly (6)
    for idx, (key, title) in enumerate([
        ("rate_bucket_has_suppressed_counter", "struct rate_bucket tracks explicit suppressed drop count in same cache line"),
        ("saturation_emits_priority_frame", "First bucket drop emits rate-limited rb_priority TELEMETRY_SATURATION frame"),
        ("saturation_rate_limited_once_per_sec", "Saturation priority notification capped at <= 1 frame/sec/task (no priority flood)"),
        ("rate_file_flood_never_starves_cred", "Flooding harmless RATE_FILE opens cannot suppress CREDENTIAL/STARTUP opens"),
        ("uid_saturation_tracked", "Per-UID bucket saturation increments explicit suppression counter"),
        ("wall_consumes_saturation_attribution", "hearth-wall attributes flood backpressure directly from TELEMETRY_SATURATION frames"),
    ], start=11):
        items.append(_item(
            f"TKCR_{idx:02d}", "TKCR", "telemetry_allow_accounting",
            title,
            {"check": key},
            {"passed": True},
        ))

    # All-BPF-type BPF_PROG_LOAD blocking in self.bpf.c (10)
    bpf_types = [
        ("TKCR_17", "BPF_PROG_TYPE_XDP"),
        ("TKCR_18", "BPF_PROG_TYPE_SCHED_CLS"),
        ("TKCR_19", "BPF_PROG_TYPE_SCHED_ACT"),
        ("TKCR_20", "BPF_PROG_TYPE_SOCKET_FILTER"),
        ("TKCR_21", "BPF_PROG_TYPE_CGROUP_SKB"),
        ("TKCR_22", "BPF_PROG_TYPE_SOCK_OPS"),
        ("TKCR_23", "BPF_PROG_TYPE_PERF_EVENT"),
        ("TKCR_24", "BPF_PROG_TYPE_LSM"),
        ("TKCR_25", "BPF_PROG_TYPE_KPROBE"),
        ("TKCR_26", "BPF_PROG_TYPE_TRACING"),
    ]
    for iid, ptype in bpf_types:
        items.append(_item(
            iid, "TKCR", "bpf_prog_load_block",
            f"self.bpf.c audits AND blocks non-daemon {ptype} outside signed maintenance window",
            {"prog_type": ptype, "caller": "non_daemon_non_pid1", "in_maintenance": False},
            {"audited": True, "blocked": True},
        ))

    # UID >= 60000 coverage (4)
    for idx, (uid, label) in enumerate([
        (60001, "systemd-homed low UID"),
        (60513, "systemd-homed high UID"),
        (61184, "systemd DynamicUser low UID"),
        (65519, "systemd DynamicUser high UID"),
    ], start=27):
        items.append(_item(
            f"TKCR_{idx:02d}", "TKCR", "uid_60000_coverage",
            f"Sensor & Wall cover {label} (uid={uid})",
            {"uid": uid, "label": label},
            {"covered": True},
        ))

    # Covert non-TCP/UDP protocols (6)
    for idx, (proto_num, proto_name) in enumerate([
        (1, "ICMP"),
        (58, "ICMPv6"),
        (47, "GRE"),
        (132, "SCTP"),
        (50, "ESP"),
        (255, "SOCK_RAW"),
    ], start=31):
        items.append(_item(
            f"TKCR_{idx:02d}", "TKCR", "covert_protocol_coverage",
            f"Sensor & Wall audit covert non-TCP/UDP protocol {proto_name} (proto={proto_num})",
            {"protocol": proto_num, "name": proto_name},
            {"audited": True},
        ))

    # FUSE removal from safe_userns_fstype (4)
    for idx, fstype in enumerate(["fuse", "fuse.sshfs", "fuseblk", "fusectl"], start=37):
        items.append(_item(
            f"TKCR_{idx:02d}", "TKCR", "userns_fuse_blocked",
            f"gate.bpf.c safe_userns_fstype rejects `{fstype}` inside child user namespaces",
            {"fstype": fstype},
            {"allowed": False},
        ))

    # ------------------------------------------------------------------
    # 5. QSDP — Workstream 1E: Quiet Shield Guided Default (28 items)
    # ------------------------------------------------------------------
    qsdp_specs = [
        ("QSDP_01", "prefs_quiet_shield_profile_defined", "preferences_store defines QUIET_SHIELD guided default profile"),
        ("QSDP_02", "prefs_quiet_shield_immune_heal_on", "QUIET_SHIELD profile activates immune_heal=True"),
        ("QSDP_03", "prefs_quiet_shield_watch_processes_on", "QUIET_SHIELD profile activates watch_processes=True + inspect_maps=True"),
        ("QSDP_04", "prefs_quiet_shield_adaptive_energy", "QUIET_SHIELD profile uses adaptive battery energy governor"),
        ("QSDP_05", "prefs_quiet_shield_balanced_sens", "QUIET_SHIELD profile uses balanced sensitivity (zero routine popups)"),
        ("QSDP_06", "prefs_defaults_fail_safe_unchanged", "Missing/tampered preferences still fail-closed to alert-only DEFAULTS"),
        ("QSDP_07", "setup_core_kernel_guarded", "setup_core activates kernel=guarded on BPF LSM hosts"),
        ("QSDP_08", "setup_core_wall_autonomous_default", "Guided Quiet Shield default activates HearthWall autonomous mode on BPF LSM"),
        ("QSDP_09", "setup_core_gate_enforce_default", "Guided Quiet Shield default activates HearthGate enforce mode (Downloads+Desktop)"),
        ("QSDP_10", "setup_core_quiet_shield_sysctl_dropin", "Quiet Shield ships 90-hearthav-quiet-shield.conf sysctl drop-in"),
        ("QSDP_11", "sysctl_io_uring_disabled_2", "Quiet Shield sysctl enforces kernel.io_uring_disabled = 2"),
        ("QSDP_12", "sysctl_yama_ptrace_scope_2", "Quiet Shield sysctl enforces kernel.yama.ptrace_scope = 2"),
        ("QSDP_13", "sysctl_memfd_noexec_1", "Quiet Shield sysctl enforces vm.memfd_noexec = 1 (desktop-safe + BPF LSM)"),
        ("QSDP_14", "sysctl_kptr_restrict_2", "Quiet Shield sysctl enforces kernel.kptr_restrict = 2"),
        ("QSDP_15", "sysctl_perf_event_paranoid_3", "Quiet Shield sysctl enforces kernel.perf_event_paranoid = 3"),
        ("QSDP_16", "sysctl_userns_not_globally_zero", "Quiet Shield does NOT set unprivileged_userns_clone=0 globally (preserves Flatpak/Steam/Podman)"),
        ("QSDP_17", "sysctl_dmesg_restrict_1", "Quiet Shield sysctl enforces kernel.dmesg_restrict = 1"),
        ("QSDP_18", "sysctl_unprivileged_bpf_disabled_1", "Quiet Shield sysctl enforces kernel.unprivileged_bpf_disabled = 1"),
        ("QSDP_19", "setup_plan_quiet_shield_preset", "setup_plan exposes Quiet Shield single-transaction preset summary"),
        ("QSDP_20", "setup_desktop_applies_quiet_shield", "setup_desktop guided install activates Quiet Shield preferences & core defaults"),
        ("QSDP_21", "installer_sh_quiet_shield_default", "install-hearthav.sh defaults to Quiet Shield wall=autonomous & gate=enforce on BPF LSM"),
        ("QSDP_22", "installer_sh_sysctl_install_and_purge", "install-hearthav.sh installs & cleanly purges 90-hearthav-quiet-shield.conf"),
        ("QSDP_23", "setup_core_rolls_back_sysctl_cleanly", "setup_core remove cleanly removes Quiet Shield sysctl drop-in"),
        ("QSDP_24", "quiet_shield_opt_out_supported", "Users can still explicitly downgrade/opt-out via guided CLI/UI options"),
        ("QSDP_25", "quiet_shield_zero_routine_popups", "Quiet Shield produces zero routine notification popups during idle/normal work"),
        ("QSDP_26", "quiet_shield_debian13_compatible", "Quiet Shield profile validates cleanly on Debian 13 (trixie) desktop metadata"),
        ("QSDP_27", "quiet_shield_ubuntu2404_compatible", "Quiet Shield profile validates cleanly on Ubuntu 24.04 (noble) desktop metadata"),
        ("QSDP_28", "quiet_shield_atomic_safe_fallback", "Quiet Shield degrades gracefully on non-BPF-LSM / restricted hosts without crashing"),
    ]
    for iid, key, title in qsdp_specs:
        items.append(_item(
            iid, "QSDP", "quiet_shield_default",
            title,
            {"check": key},
            {"passed": True},
        ))

    # ------------------------------------------------------------------
    # 6. BEEP — Battery, Energy, Memory & Latency Physics (20 items)
    # ------------------------------------------------------------------
    beep_specs = [
        ("BEEP_01", "idle_wakeups_zero_hz", "Decoy predicate & immune.sock add 0 Hz idle polling wakeups", {"max_idle_wakes_hr": 0}),
        ("BEEP_02", "steady_energy_le_0_5_j_hr", "Phase 1 steady incremental energy <= 0.50 J/hr on laptop battery", {"max_j_hr": 0.50}),
        ("BEEP_03", "xdp_mirage_energy_le_5_4_j_hr", "XDP EB-Mirage with TCP options remains <= 5.4 J/hr battery cap", {"max_j_hr": 5.4}),
        ("BEEP_04", "xdp_zero_extra_packets", "TCP options + smooth ZWP add 0 extra TX packets vs baseline Mirage", {"extra_tx_pkts": 0}),
        ("BEEP_05", "xdp_zero_extra_map_ram", "TCP options + smooth ZWP add 0 B extra BPF map allocation", {"extra_map_bytes": 0}),
        ("BEEP_06", "space_saving_fixed_l1_ram", "Space-Saving flood attributor uses <= 4 KiB L1-resident fixed memory", {"max_bytes": 4096}),
        ("BEEP_07", "cue_tables_bounded_64k", "HearthWall scrutiny + IOC watch tables strictly <= 64 KiB total", {"max_bytes": 65536}),
        ("BEEP_08", "rate_bucket_same_cacheline", "telemetry_allow suppression counter fits inside 64 B cache line (0 extra lookups)", {"extra_lookups": 0}),
        ("BEEP_09", "decoy_predicate_p99_le_2ms", "Batched decoy predicate (64 inodes) p99 <= 2.0 ms in KVM", {"max_p99_ms": 2.0}),
        ("BEEP_10", "immune_auth_p99_le_2ms", "Authenticated immune.sock HMAC + ledger verification p99 <= 2.0 ms", {"max_p99_ms": 2.0}),
        ("BEEP_11", "ssh_ed25519_decoy_gen_le_50ms", "Pure-Python RFC 8032 Ed25519 decoy keygen completes in <= 50 ms (one-time)", {"max_ms": 50.0}),
        ("BEEP_12", "pdf_flate_decoy_gen_le_50ms", "Organic 8-object FlateDecode PDF decoy generation completes in <= 50 ms", {"max_ms": 50.0}),
        ("BEEP_13", "flood_attribution_p99_le_100us", "Space-Saving flood attribution + policy eval p99 <= 0.10 ms (100 us)", {"max_p99_ms": 0.10}),
        ("BEEP_14", "no_global_table_realloc_on_loss", "Telemetry loss triggers 0 global table clear/reallocation churn", {"reallocs": 0}),
        ("BEEP_15", "keyed_token_u64_p99_le_50us", "CSPRNG-salted keyed_token_u64() p99 <= 0.05 ms", {"max_p99_ms": 0.05}),
        ("BEEP_16", "alerts_v3_peer_check_le_1ms", "alerts-v3 SO_PEERCRED exe verification runs once at connect (<= 1.0 ms, 0 per-msg cost)", {"max_ms": 1.0}),
        ("BEEP_17", "mesh_battery_wakeup_cap_preserved", "HearthMesh battery wakeup budget remains <= 21 wakes/min with all 8 cues wired", {"max_wakes_min": 21}),
        ("BEEP_18", "status_json_smaller_payload", "Stripped status.json reduces serialization bytes & disk write energy", {"smaller_or_equal": True}),
        ("BEEP_19", "no_busy_poll_loops_added", "Zero sleep/select busy loops introduced across Phase 1 modules", {"busy_loops": 0}),
        ("BEEP_20", "non_memfd_policy_o1_eval", "Non-MEMFD outbound policy evaluation remains O(1) zero-alloc in Rust", {"heap_allocs": 0}),
    ]
    for iid, key, title, spec in beep_specs:
        items.append(_item(iid, "BEEP", "battery_perf_physics", title, {"metric": key, **spec}, {"within_budget": True}))

    # ------------------------------------------------------------------
    # 7. BTFR — Minimal-Pair Benign Desktop Workflow Twins (36 items)
    # ------------------------------------------------------------------
    benign_twins = [
        ("BTFR_01", "firefox_https_quic", "Firefox browsing HTTPS/QUIC with JIT anon-RX stays Pass/Observe"),
        ("BTFR_02", "chromium_sandbox_userns", "Chromium userns sandbox mounting tmpfs/proc stays allowed"),
        ("BTFR_03", "flatpak_bwrap_sandbox", "Flatpak bubblewrap mounting tmpfs/devpts/proc stays allowed"),
        ("BTFR_04", "steam_proton_memfd_nonexec", "Steam/Proton allocating non-exec memfd_create (vm.memfd_noexec=1) stays allowed"),
        ("BTFR_05", "rootless_podman_userns", "Rootless Podman mounting tmpfs/sysfs/cgroup2/nsfs stays allowed"),
        ("BTFR_06", "cargo_build_offline", "Developer `cargo build` writing target/ and reading crates stays unblocked"),
        ("BTFR_07", "npm_install_dev", "Developer `npm install` creating node_modules stays unblocked"),
        ("BTFR_08", "pytest_local_test", "Developer `pytest` running local test suite stays unblocked"),
        ("BTFR_09", "git_push_over_ssh", "Developer `git push` reading ~/.ssh/id_ed25519 to port 22 stays unblocked"),
        ("BTFR_10", "openssh_client_connect", "Interactive OpenSSH client reading ~/.ssh/known_hosts + port 22 stays unblocked"),
        ("BTFR_11", "wireguard_vpn_udp", "WireGuard/OpenVPN tunnel traffic (Role::Vpn) stays unblocked"),
        ("BTFR_12", "apt_dnf_system_update", "Package manager (Role::Updater) on ports 80/443 stays unblocked"),
        ("BTFR_13", "esys_gnome_shell", "E_sys gnome-shell never autonomously severed or frozen"),
        ("BTFR_14", "esys_dbus_daemon", "E_sys dbus-daemon never autonomously severed or frozen"),
        ("BTFR_15", "esys_pipewire_audio", "E_sys pipewire audio daemon never autonomously severed or frozen"),
        ("BTFR_16", "systemd_pid1_cgroup_bpf", "PID 1 systemd loading BPF_PROG_TYPE_CGROUP_SKB/DEVICE stays allowed"),
        ("BTFR_17", "hearthd_self_bpf_load", "hearthd daemon loading its own BPF programs stays allowed"),
        ("BTFR_18", "maintenance_window_bpf_load", "Authorized admin BPF load during signed maintenance window stays allowed"),
        ("BTFR_19", "verified_hearthav_scan_home", "Verified `hearthav scan ~` uses honeychecker predicate with 0 false decoy alarms"),
        ("BTFR_20", "verified_desktop_ui_alerts_v3", "Verified HearthAV desktop UI subscribes to alerts-v3 cleanly"),
        ("BTFR_21", "verified_hearth_ctl_alerts_v3", "Verified `/usr/bin/hearth-ctl` reads alerts-v3 cleanly"),
        ("BTFR_22", "authorized_immune_thaw_valid_token", "Authorized thaw with verified incident_id + valid single-use HMAC token succeeds"),
        ("BTFR_23", "authorized_immune_thaw_fp_true", "Authorized fp=True thaw on real contained incident updates circuit breaker cleanly"),
        ("BTFR_24", "desktop_status_renders_stripped_json", "desktop_status.select_dashboard_status renders cleanly on zero-oracle status.json"),
        ("BTFR_25", "benign_ping_dgram_icmp", "Ordinary user `ping` (SOCK_DGRAM ICMP) is NOT blocked on desktop"),
        ("BTFR_26", "local_dev_server_loopback", "Local developer HTTP server on 127.0.0.1:8000 stays unblocked"),
        ("BTFR_27", "browser_reading_cookies_normal_https", "Browser (Role::Browser) reading profile + normal HTTPS 443 stays unblocked"),
        ("BTFR_28", "curl_downloading_https_no_cred", "curl fetching public HTTPS tarball without credential read stays unblocked"),
        ("BTFR_29", "python_script_no_cred_https", "Python script calling public HTTPS API without credential read stays unblocked"),
        ("BTFR_30", "benign_ssh_during_sibling_flood", "Benign SSH survives active sibling-process ring flood with 0 drops"),
        ("BTFR_31", "benign_browser_during_sibling_flood", "Benign browser survives active sibling-process ring flood with 0 drops"),
        ("BTFR_32", "benign_file_burst_tar_extract", "Benign `tar xf` burst inside project dir triggers 0 false containment"),
        ("BTFR_33", "vscode_ide_normal_work", "VS Code / IDE editing workspace files & language server stays unblocked"),
        ("BTFR_34", "systemd_homed_legit_browser", "systemd-homed user (uid=60100) normal browsing stays unblocked"),
        ("BTFR_35", "xdp_legit_outbound_reply_fastpath", "Matched outbound TCP reply takes XDP Tier-00 fast-path with 0 wakeups"),
        ("BTFR_36", "xdp_legit_listening_service", "Inbound connection to legitimate local listening port stays XDP_PASS"),
    ]
    for iid, key, title in benign_twins:
        items.append(_item(
            iid, "BTFR", "benign_workflow_twin",
            title,
            {"workflow": key},
            {"false_positive": False, "workflow_intact": True},
        ))

    # Strict SHA-256 deduplication invariant
    digests = [it["sha256"] for it in items]
    assert len(digests) == len(set(digests)), "Duplicate item digest in Quiet Shield v1 corpus!"
    suite_digest = hashlib.sha256("\n".join(sorted(digests)).encode("ascii")).hexdigest()

    return {
        "program": "Quiet Shield v1 (Session 9 — Phase 1)",
        "total_items": len(items),
        "internal_duplicates": 0,
        "suite_sha256": suite_digest,
        "counts_by_category": {
            cat: sum(1 for it in items if it["category"] == cat)
            for cat in ("OZCR", "KSIR", "MWER", "TKCR", "QSDP", "BEEP", "BTFR")
        },
        "items": items,
    }


def main() -> int:
    out_path = Path(__file__).resolve().parent / "qs_master_corpus.json"
    corpus = build_corpus()
    out_path.write_text(json.dumps(corpus, indent=2) + "\n", encoding="utf-8")
    print(
        f"Built Quiet Shield v1 corpus: {corpus['total_items']} items "
        f"(0 duplicates, sha256={corpus['suite_sha256'][:16]}...)"
    )
    print("Category counts:", json.dumps(corpus["counts_by_category"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
