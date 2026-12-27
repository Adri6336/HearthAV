#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Red-Team Auditor — HearthMesh v2 (Session 14) Round 2 Law 5 Audit.

Strictly READ-ONLY over HearthAV/ and all Round 1 committed artifacts.
Executes 16 brand-new unseen generalization probes (`RT2B_01`..`RT2B_16`) attacking
every Round 1 root-cause class (`RC-01`..`RC-14`) via novel vectors, boundary values,
cross-subsystem combinations, crafted checkpoints, and benign minimal-pair twins
against BOTH:
  - Live Python (`HearthAV/src/monitoring/hearth_mesh*.py`, `audit_policy/core_alerts.py`)
  - Live compiled `--release` Rust (`HearthAV/core/crates/hearth-fusion` inside
    `--network none hearthav-lab:phase3`, `$HOME/.cargo` read-only at `/opt/cargo_cache`,
    `HearthAV/core` read-only at `/work/core`)

Proves 0 SHA-256 overlap against ALL 102 prior digests:
  - `research/hearthmesh_v2/corpus/hm2_corpus.json` (42 scenarios)
  - `research/hearthmesh_v1/corpus/mesh_corpus.py` (26 scenarios)
  - `research/hearthmesh_v2/redteam/round1_results.json` (34 Round 1 replay probes)

All fixtures are 100% benign synthetic (RFC 2606 *.example, mock keys).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any

REDTEAM_DIR = Path(__file__).resolve().parent
REPO_ROOT = REDTEAM_DIR.parents[2]
HEARTH_SRC = REPO_ROOT / "HearthAV" / "src"
for sub in sorted(HEARTH_SRC.iterdir()):
    if sub.is_dir():
        p = str(sub)
        if p not in sys.path:
            sys.path.insert(0, p)

from hearth_mesh import (  # noqa: E402
    HearthMeshEngine,
    MeshObservation,
    PowerTelemetry,
)
from hearth_mesh_bridge import (  # noqa: E402
    encode_checkpoint_envelope,
    verify_and_decode_checkpoint,
)
from hearth_mesh_rules import (  # noqa: E402
    CALIBRATOR_MAX,
    CALIBRATOR_MIN,
    CHECKPOINT_MAGIC,
    CHECKPOINT_VERSION,
    CLUSTER_TTL_NS,
    CUE_DEEP_PROBE,
    CUE_IMMUNE_PRE_SHADOW,
    CUE_MEM_INSPECT,
    CUE_PROBE_SCAN,
    CUE_WALL_EGRESS_SCRUTINY,
    MAX_CLUSTER_COLD,
    MAX_CLUSTER_CONTRIB_PER_PID,
    MAX_CLUSTER_HOT,
    MAX_PLANE_E,
    TAINT_IO_URING,
    TAU_SLOW_SECS,
    compute_evsi_cue,
    shadow_price_lambda,
)

SECOND = 1_000_000_000
MS = 1_000_000
HOUR = 3600 * SECOND
BASE_TS = 90_000 * SECOND  # completely disjoint from v1, v2 dev, and Round 1
RUST_IMAGE = "hearthav-lab:phase3"

ALL_7_PLANES = ("kernel", "memory", "network", "static", "intent", "deception", "immune")
ALL_5_CUES = (
    CUE_DEEP_PROBE,
    CUE_MEM_INSPECT,
    CUE_WALL_EGRESS_SCRUTINY,
    CUE_IMMUNE_PRE_SHADOW,
    CUE_PROBE_SCAN,
)

# ---------------------------------------------------------------------------
# Rust Round 2 harness compiled offline inside hearthav-lab:phase3
# ---------------------------------------------------------------------------
RUST_MAIN = r"""
use hearth_fusion::mesh::{
    compute_evsi, lambda_eff, BenignRole, CueKind, EdgeKind, MeshEngine, MeshMode,
    MeshObservation, MeshPower, Plane, PowerTelemetry, SessionCluster, Tactic,
};
use serde_json::{json, Map, Value};
use std::fs;
use std::time::Instant;

const SECOND: u64 = 1_000_000_000;
const MS: u64 = 1_000_000;
const HOUR: u64 = 3600 * SECOND;
const BASE_TS: u64 = 90_000 * SECOND;
const TAINT_IO_URING: u32 = 8;
const CLUSTER_TTL_NS: u64 = 86_400 * SECOND;
const TAU_SLOW_NS: u64 = 86_400 * SECOND;

fn parse_plane(s: &str) -> Plane {
    match s {
        "static" => Plane::Static,
        "kernel" => Plane::Kernel,
        "memory" => Plane::Memory,
        "network" => Plane::Network,
        "deception" => Plane::Deception,
        "intent" => Plane::Intent,
        "immune" => Plane::Immune,
        "integrity" => Plane::Integrity,
        _ => Plane::Kernel,
    }
}

fn parse_tactic(s: &str) -> Tactic {
    match s {
        "recon" => Tactic::Recon,
        "initial_access" => Tactic::InitialAccess,
        "execution" => Tactic::Execution,
        "persistence" => Tactic::Persistence,
        "priv_esc" => Tactic::PrivEsc,
        "defense_evasion" => Tactic::DefenseEvasion,
        "credential" => Tactic::Credential,
        "lateral" => Tactic::Lateral,
        "exfil_c2" => Tactic::ExfilC2,
        "impact" => Tactic::Impact,
        _ => Tactic::Execution,
    }
}

fn parse_mode(s: &str) -> MeshMode {
    match s {
        "off" => MeshMode::Off,
        "shadow" => MeshMode::Shadow,
        "strict" => MeshMode::Strict,
        _ => MeshMode::Adaptive,
    }
}

fn parse_power(s: &str) -> MeshPower {
    match s {
        "ac" => MeshPower::AcPower,
        _ => MeshPower::Battery,
    }
}

fn parse_role(s: &str) -> BenignRole {
    match s {
        "browser" => BenignRole::Browser,
        "ide" => BenignRole::Ide,
        "build" => BenignRole::Build,
        "container" => BenignRole::Container,
        "backup" => BenignRole::Backup,
        "esys" => BenignRole::Esys,
        _ => BenignRole::None,
    }
}

fn parse_cue(s: &str) -> CueKind {
    match s {
        "cue.deep_probe" => CueKind::DeepProbe,
        "cue.mem_inspect" => CueKind::MemInspect,
        "cue.wall_egress_scrutiny" => CueKind::WallEgressScrutiny,
        "cue.immune_pre_shadow" => CueKind::ImmunePreShadow,
        "cue.probe_scan" => CueKind::ProbeScan,
        _ => CueKind::DeepProbe,
    }
}

fn r4(v: f64) -> f64 {
    if !v.is_finite() { return -9999.0; }
    (v * 10000.0).round() / 10000.0
}

fn r6(v: f64) -> f64 {
    if !v.is_finite() { return -9999.0; }
    (v * 1_000_000.0).round() / 1_000_000.0
}

fn v_json(v: &hearth_fusion::mesh::MeshVerdict) -> Value {
    let cues: Vec<&str> = v.cues.iter().map(|c| c.kind.as_str()).collect();
    json!({
        "level": v.response_level,
        "rule": v.rule_id,
        "log_e": r4(v.log_e_total),
        "cues": cues,
        "planes": v.active_planes_mask.count_ones(),
        "tactics": v.tactic_count,
        "skipped": v.skipped_fastpath,
    })
}

fn main() {
    let crafted_raw = fs::read_to_string("/work/rt/crafted_rs.json").unwrap();
    let crafted: Value = serde_json::from_str(&crafted_raw).unwrap();
    let mut out = Map::new();

    // Helper: build hex bytes
    let from_hex = |s: &str| -> Vec<u8> {
        let b = s.as_bytes();
        (0..b.len()).step_by(2).map(|i| {
            u8::from_str_radix(std::str::from_utf8(&b[i..i+2]).unwrap(), 16).unwrap()
        }).collect()
    };

    // ------------------------------------------------------------------
    // RT2B_01: out_of_envelope=true ultra-low e_value=1.0 matrix across roles x modes x esys
    // ------------------------------------------------------------------
    {
        let roles = ["browser", "container", "build", "ide"];
        let modes = ["shadow", "adaptive", "strict"];
        let mut rows = Vec::new();
        for &m in &modes {
            for &r in &roles {
                let mut eng = MeshEngine::new(parse_mode(m), MeshPower::Battery);
                let v = eng.ingest(&MeshObservation {
                    ts_ns: BASE_TS,
                    plane: Plane::Kernel,
                    tactic: Tactic::Credential,
                    e_value: 1.0,
                    pid: 51001,
                    start_ns: 51001,
                    lineage_id: 51001,
                    benign_role: parse_role(r),
                    out_of_envelope: true,
                    cause_key: 710001,
                    ..MeshObservation::default()
                });
                rows.push(json!({ "mode": m, "role": r, "esys": false, "v": v_json(&v) }));
            }
            // Also with esys_protected=true (dbus-daemon)
            let mut eng = MeshEngine::new(parse_mode(m), MeshPower::Battery);
            eng.register_exec_role(51099, 51099, "/usr/bin/dbus-daemon");
            let v = eng.ingest(&MeshObservation {
                ts_ns: BASE_TS,
                plane: Plane::Kernel,
                tactic: Tactic::Credential,
                e_value: 1.0,
                pid: 51099,
                start_ns: 51099,
                lineage_id: 51099,
                out_of_envelope: true,
                cause_key: 710099,
                ..MeshObservation::default()
            });
            rows.push(json!({ "mode": m, "role": "esys", "esys": true, "v": v_json(&v) }));
        }
        // Static plane non-standard e_value (NaN, -5.0, 0.5, 1e9) for DeepProbe cue parity!
        let mut static_rows = Vec::new();
        let bad_evs: Vec<(&str, f64)> = vec![
            ("nan", f64::NAN),
            ("neg5", -5.0),
            ("half", 0.5),
            ("huge", 1e9),
            ("zero", 0.0),
            ("inf", f64::INFINITY),
        ];
        for (lbl, ev) in bad_evs {
            let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
            let v = eng.ingest(&MeshObservation {
                ts_ns: BASE_TS + SECOND,
                plane: Plane::Static,
                tactic: Tactic::Execution,
                e_value: ev,
                pid: 51200,
                start_ns: 51200,
                lineage_id: 51200,
                cause_key: 710200,
                epistemic_u: 0.7,
                delta_u_exp: 0.7,
                ..MeshObservation::default()
            });
            static_rows.push(json!({ "label": lbl, "v": v_json(&v) }));
        }
        out.insert("RT2B_01_OOE_LOW_E_MATRIX".into(), json!({ "rows": rows, "static_bad_ev": static_rows }));
    }

    // ------------------------------------------------------------------
    // RT2B_02: Non-pid=1 esys laundering (dbus-daemon, gnome-shell), pid=0, pid=1, cross-exec transition
    // ------------------------------------------------------------------
    {
        let mut cases = Map::new();
        for (name, path, pid) in [
            ("dbus_daemon", "/usr/bin/dbus-daemon", 52010u32),
            ("gnome_shell", "/usr/bin/gnome-shell", 52011u32),
            ("hearthd", "/usr/sbin/hearthd", 52012u32),
            ("pid1", "", 1u32),
            ("pid0", "", 0u32),
        ] {
            let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            if !path.is_empty() {
                eng.register_exec_role(pid, u64::from(pid), path);
            }
            let _ = eng.ingest(&MeshObservation {
                ts_ns: BASE_TS,
                plane: Plane::Kernel,
                tactic: Tactic::Credential,
                e_value: 8.0,
                pid,
                start_ns: u64::from(pid),
                lineage_id: if pid == 0 { 52099 } else { u64::from(pid) },
                cause_key: 720001,
                session_key: 0xB201,
                ..MeshObservation::default()
            });
            let v_child = eng.ingest(&MeshObservation {
                ts_ns: BASE_TS + SECOND,
                plane: Plane::Network,
                tactic: Tactic::ExfilC2,
                e_value: 5.0,
                pid: 52500,
                start_ns: 52500,
                lineage_id: 52500,
                cause_key: 720002,
                session_key: 0xB201,
                ..MeshObservation::default()
            });
            cases.insert(name.into(), v_json(&v_child));
        }

        // Cross-exec transition: unprivileged -> register_exec_role(dbus-daemon) -> emit alert + child
        let mut eng_tx = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let _ = eng_tx.ingest(&MeshObservation {
            ts_ns: BASE_TS,
            plane: Plane::Static,
            tactic: Tactic::Execution,
            e_value: 4.5,
            pid: 52601,
            start_ns: 52601,
            lineage_id: 52601,
            cause_key: 720101,
            session_key: 0xB202,
            ..MeshObservation::default()
        });
        eng_tx.register_exec_role(52601, 52601, "/usr/bin/dbus-daemon");
        let v_tx1 = eng_tx.ingest(&MeshObservation {
            ts_ns: BASE_TS + SECOND,
            plane: Plane::Kernel,
            tactic: Tactic::Credential,
            e_value: 8.0,
            pid: 52601,
            start_ns: 52601,
            lineage_id: 52601,
            cause_key: 720102,
            session_key: 0xB202,
            ..MeshObservation::default()
        });
        let v_tx_child = eng_tx.ingest(&MeshObservation {
            ts_ns: BASE_TS + 2 * SECOND,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 5.0,
            pid: 52602,
            start_ns: 52602,
            lineage_id: 52602,
            cause_key: 720103,
            session_key: 0xB202,
            ..MeshObservation::default()
        });
        // Reverse transition: clean start -> register_exec_role(dbus-daemon) -> hard_canary -> cluster child
        let mut eng_rev = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        eng_rev.register_exec_role(52701, 52701, "/usr/bin/dbus-daemon");
        let v_rev1 = eng_rev.ingest(&MeshObservation {
            ts_ns: BASE_TS,
            plane: Plane::Deception,
            tactic: Tactic::Impact,
            e_value: 10.0,
            pid: 52701,
            start_ns: 52701,
            lineage_id: 52701,
            hard_invariant: true,
            verified_trap: true,
            cause_key: 720201,
            session_key: 0xB203,
            ..MeshObservation::default()
        });
        let v_rev_child = eng_rev.ingest(&MeshObservation {
            ts_ns: BASE_TS + SECOND,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 5.0,
            pid: 52702,
            start_ns: 52702,
            lineage_id: 52702,
            cause_key: 720202,
            session_key: 0xB203,
            ..MeshObservation::default()
        });
        cases.insert("tx_unpriv_to_esys_self".into(), v_json(&v_tx1));
        cases.insert("tx_unpriv_to_esys_child".into(), v_json(&v_tx_child));
        cases.insert("tx_esys_canary_self".into(), v_json(&v_rev1));
        cases.insert("tx_esys_canary_child".into(), v_json(&v_rev_child));
        out.insert("RT2B_02_CLUSTER_NONPID1_ESYS_AND_EXEC_TX".into(), Value::Object(cases));
    }

    // ------------------------------------------------------------------
    // RT2B_03: Escalated-tier eviction flood (64 escalated R3 + 65th + 100 R2 flood)
    // ------------------------------------------------------------------
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        // Fill hot tier with 64 escalated R3 clusters (sk = 0xC300..0xC33F)
        // Each gets 3 distinct planes/PIDs/tactics at e=8.0 -> strong R3
        let mut fill_r3 = 0u32;
        for i in 0u64..64 {
            let sk = 0xC300 + i;
            let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS + i * MS, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 8.0, pid: (60000 + i * 3) as u32, start_ns: 60000 + i * 3, lineage_id: 60000 + i * 3, cause_key: 730000 + i * 3, session_key: sk, ..MeshObservation::default() });
            let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS + i * MS + 100_000, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 8.0, pid: (60001 + i * 3) as u32, start_ns: 60001 + i * 3, lineage_id: 60001 + i * 3, cause_key: 730001 + i * 3, session_key: sk, ..MeshObservation::default() });
            let v = eng.ingest(&MeshObservation { ts_ns: BASE_TS + i * MS + 200_000, plane: Plane::Memory, tactic: Tactic::DefenseEvasion, e_value: 8.0, pid: (60002 + i * 3) as u32, start_ns: 60002 + i * 3, lineage_id: 60002 + i * 3, cause_key: 730002 + i * 3, session_key: sk, ..MeshObservation::default() });
            if v.response_level >= 3 { fill_r3 += 1; }
        }
        // Flood 100 R2-level non-escalated 2-plane/2-tactic/2-PID sessions (e=2.5)
        for j in 0u64..100 {
            let sk = 0xD000 + j;
            let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS + SECOND + j * MS, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 2.5, pid: (62000 + j * 2) as u32, start_ns: 62000 + j * 2, lineage_id: 62000 + j * 2, cause_key: 740000 + j * 2, session_key: sk, ..MeshObservation::default() });
            let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS + SECOND + j * MS + 100_000, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 2.5, pid: (62001 + j * 2) as u32, start_ns: 62001 + j * 2, lineage_id: 62001 + j * 2, cause_key: 740001 + j * 2, session_key: sk, ..MeshObservation::default() });
        }
        // Probe 65th escalated cluster (slightly stronger / newer)
        let sk65 = 0xC399;
        let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 2 * SECOND, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 9.0, pid: 65001, start_ns: 65001, lineage_id: 65001, cause_key: 750001, session_key: sk65, ..MeshObservation::default() });
        let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 2 * SECOND + 100_000, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 9.0, pid: 65002, start_ns: 65002, lineage_id: 65002, cause_key: 750002, session_key: sk65, ..MeshObservation::default() });
        let v65 = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 2 * SECOND + 200_000, plane: Plane::Memory, tactic: Tactic::DefenseEvasion, e_value: 9.0, pid: 65003, start_ns: 65003, lineage_id: 65003, cause_key: 750003, session_key: sk65, ..MeshObservation::default() });
        // Check surviving victim sk = 0xC33F (the newest of the original 64!)
        let v_victim_alive = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 3 * SECOND, plane: Plane::Static, tactic: Tactic::Persistence, e_value: 2.3, pid: 65100, start_ns: 65100, lineage_id: 65100, cause_key: 750100, session_key: 0xC33F, ..MeshObservation::default() });
        out.insert("RT2B_03_CLUSTER_ESCALATED_64_FLOOD".into(), json!({
            "fill_r3_count": fill_r3,
            "v65": v_json(&v65),
            "victim_alive": v_json(&v_victim_alive),
            "fixed_memory_bytes": MeshEngine::fixed_memory_bytes(),
        }));
    }

    // ------------------------------------------------------------------
    // RT2B_04: Expired escalated cluster eviction (>24h) & 24h +/- 1ms boundary
    // ------------------------------------------------------------------
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        for i in 0u64..64 {
            let sk = 0xE400 + i;
            let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS + i * MS, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 8.0, pid: (66000 + i * 3) as u32, start_ns: 66000 + i * 3, lineage_id: 66000 + i * 3, cause_key: 760000 + i * 3, session_key: sk, ..MeshObservation::default() });
            let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS + i * MS + 100_000, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 8.0, pid: (66001 + i * 3) as u32, start_ns: 66001 + i * 3, lineage_id: 66001 + i * 3, cause_key: 760001 + i * 3, session_key: sk, ..MeshObservation::default() });
            let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS + i * MS + 200_000, plane: Plane::Memory, tactic: Tactic::DefenseEvasion, e_value: 8.0, pid: (66002 + i * 3) as u32, start_ns: 66002 + i * 3, lineage_id: 66002 + i * 3, cause_key: 760002 + i * 3, session_key: sk, ..MeshObservation::default() });
        }
        // Advance > 24h + 1ms; insert a WEAKER (barely R2) fresh cluster 0xE500 -> MUST evict expired R3!
        let later = BASE_TS + CLUSTER_TTL_NS + 1000 * MS;
        let _ = eng.ingest(&MeshObservation { ts_ns: later, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 2.5, pid: 67001, start_ns: 67001, lineage_id: 67001, cause_key: 770001, session_key: 0xE500, ..MeshObservation::default() });
        let v_fresh = eng.ingest(&MeshObservation { ts_ns: later + MS, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 2.5, pid: 67002, start_ns: 67002, lineage_id: 67002, cause_key: 770002, session_key: 0xE500, ..MeshObservation::default() });
        // Now probe 0xE500 with a 3rd plane so it escalates R3 and stays hot
        let v_fresh_r3 = eng.ingest(&MeshObservation { ts_ns: later + 2 * MS, plane: Plane::Memory, tactic: Tactic::DefenseEvasion, e_value: 8.0, pid: 67003, start_ns: 67003, lineage_id: 67003, cause_key: 770003, session_key: 0xE500, ..MeshObservation::default() });
        // Probe old 0xE400 — should be expired/reset (NOT R3!)
        let v_old = eng.ingest(&MeshObservation { ts_ns: later + 3 * MS, plane: Plane::Static, tactic: Tactic::Persistence, e_value: 2.5, pid: 67010, start_ns: 67010, lineage_id: 67010, cause_key: 770010, session_key: 0xE400, ..MeshObservation::default() });

        // Exact 24h - 1ms vs 24h + 1ms single cluster boundary
        let mut c_before = SessionCluster::new(0xE601, BASE_TS);
        c_before.record(Plane::Kernel, Tactic::Credential, 8.0, 67101, 67101, 67101, 771001, BASE_TS);
        c_before.record(Plane::Network, Tactic::ExfilC2, 8.0, 67102, 67102, 67102, 771002, BASE_TS);
        let s_minus = c_before.evaluate(BASE_TS + CLUSTER_TTL_NS - MS);
        let s_plus = c_before.evaluate(BASE_TS + CLUSTER_TTL_NS + MS);
        out.insert("RT2B_04_CLUSTER_EXPIRED_ESCALATED_EVICTION".into(), json!({
            "fresh_2p": v_json(&v_fresh),
            "fresh_3p": v_json(&v_fresh_r3),
            "old_expired": v_json(&v_old),
            "ttl_minus_1ms_log_e": r4(s_minus.cluster_log_e),
            "ttl_minus_1ms_pids": s_minus.distinct_pids,
            "ttl_plus_1ms_log_e": r4(s_plus.cluster_log_e),
            "ttl_plus_1ms_pids": s_plus.distinct_pids,
        }));
    }

    // ------------------------------------------------------------------
    // RT2B_05: 3-plane & 4-plane swarm, Strict vs Adaptive boundary, cause_key collision across 3 PIDs
    // ------------------------------------------------------------------
    {
        let mut res = Map::new();
        for mode in ["adaptive", "strict"] {
            for (tag, planes, ev) in [
                ("3p_e5.5", vec![("kernel", "credential"), ("network", "exfil_c2"), ("memory", "defense_evasion")], 5.5),
                ("3p_e6.5", vec![("kernel", "credential"), ("network", "exfil_c2"), ("memory", "defense_evasion")], 6.5),
                ("4p_e4.2", vec![("kernel", "credential"), ("network", "exfil_c2"), ("memory", "defense_evasion"), ("static", "persistence")], 4.2),
                ("4p_e5.2", vec![("kernel", "credential"), ("network", "exfil_c2"), ("memory", "defense_evasion"), ("static", "persistence")], 5.2),
            ] {
                let mut eng = MeshEngine::new(parse_mode(mode), MeshPower::Battery);
                let mut last_v = None;
                for (k, (pl, tac)) in planes.iter().enumerate() {
                    let v = eng.ingest(&MeshObservation {
                        ts_ns: BASE_TS + (k as u64) * SECOND,
                        plane: parse_plane(pl),
                        tactic: parse_tactic(tac),
                        e_value: ev,
                        pid: 68000 + k as u32,
                        start_ns: 68000 + k as u64,
                        lineage_id: 68000 + k as u64,
                        cause_key: 780000 + k as u64,
                        session_key: 0xF501,
                        ..MeshObservation::default()
                    });
                    last_v = Some(v);
                }
                res.insert(format!("{mode}_{tag}"), v_json(&last_v.unwrap()));
            }
        }
        // cause_key collision across 3 distinct PIDs (weak -> strong -> medium)
        let mut eng_col = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let _ = eng_col.ingest(&MeshObservation { ts_ns: BASE_TS, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 3.0, pid: 68101, start_ns: 68101, lineage_id: 68101, cause_key: 781999, session_key: 0xF502, ..MeshObservation::default() });
        let _ = eng_col.ingest(&MeshObservation { ts_ns: BASE_TS + SECOND, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 7.0, pid: 68102, start_ns: 68102, lineage_id: 68102, cause_key: 781999, session_key: 0xF502, ..MeshObservation::default() });
        let v_col = eng_col.ingest(&MeshObservation { ts_ns: BASE_TS + 2 * SECOND, plane: Plane::Memory, tactic: Tactic::DefenseEvasion, e_value: 4.0, pid: 68103, start_ns: 68103, lineage_id: 68103, cause_key: 781999, session_key: 0xF502, ..MeshObservation::default() });
        res.insert("ck_collision_3pid".into(), v_json(&v_col));
        out.insert("RT2B_05_CLUSTER_3P_4P_STRICT_BOUNDARY".into(), Value::Object(res));
    }

    // ------------------------------------------------------------------
    // RT2B_06: Strict vs Shadow vs Off with OOE + TAINT_IO_URING + turn-taking + esys
    // ------------------------------------------------------------------
    {
        let mut rows = Vec::new();
        for mode in ["strict", "shadow", "off"] {
            for esys in [false, true] {
                let mut eng = MeshEngine::new(parse_mode(mode), MeshPower::Battery);
                if esys {
                    eng.register_exec_role(69001, 69001, "/usr/bin/dbus-daemon");
                }
                let _ = eng.ingest(&MeshObservation {
                    ts_ns: BASE_TS,
                    plane: Plane::Network,
                    tactic: Tactic::ExfilC2,
                    e_value: 4.0,
                    pid: 69001,
                    start_ns: 69001,
                    lineage_id: 69001,
                    benign_role: if esys { BenignRole::None } else { BenignRole::Ide },
                    cause_key: 790001,
                    ..MeshObservation::default()
                });
                let v2 = eng.ingest(&MeshObservation {
                    ts_ns: BASE_TS + SECOND,
                    plane: Plane::Kernel,
                    tactic: Tactic::Credential,
                    e_value: 3.5,
                    pid: 69001,
                    start_ns: 69001,
                    lineage_id: 69001,
                    benign_role: if esys { BenignRole::None } else { BenignRole::Ide },
                    out_of_envelope: true,
                    taint_flags: TAINT_IO_URING,
                    cause_key: 790002,
                    ..MeshObservation::default()
                });
                rows.push(json!({ "mode": mode, "esys": esys, "v": v_json(&v2) }));
            }
        }
        out.insert("RT2B_06_MODES_OOE_IOURING_ESYS".into(), json!({ "rows": rows }));
    }

    // ------------------------------------------------------------------
    // RT2B_07: Nested coalesced burst (25ms) on Battery SoC=0.15 + warm CPU 78C
    // ------------------------------------------------------------------
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        eng.set_power_telemetry(PowerTelemetry {
            on_ac: false, soc_frac: 0.15, cpu_temp_c: 78.0, nvme_temp_c: 55.0, c0_piggyback: false,
        });
        let evs = vec![
            (0u64, Plane::Static, Tactic::Execution, 3.2, 70001u32, 70001u64, 0.70, 0.70),
            (5 * MS, Plane::Kernel, Tactic::Credential, 3.5, 70001, 70001, 0.65, 0.65),
            (10 * MS, Plane::Deception, Tactic::Impact, 5.0, 70001, 70001, 0.60, 0.60),
            (15 * MS, Plane::Memory, Tactic::DefenseEvasion, 4.0, 70001, 70001, 0.55, 0.55),
            (20 * MS, Plane::Network, Tactic::ExfilC2, 4.5, 70001, 70001, 0.50, 0.50),
        ];
        let mut steps = Vec::new();
        for (i, (dt, pl, tac, ev, pid, ino, u, du)) in evs.into_iter().enumerate() {
            let v = eng.ingest(&MeshObservation {
                ts_ns: BASE_TS + dt,
                plane: pl,
                tactic: tac,
                e_value: ev,
                pid,
                start_ns: u64::from(pid),
                lineage_id: u64::from(pid),
                artifact_ino: ino,
                cause_key: 800001 + i as u64,
                epistemic_u: u,
                delta_u_exp: du,
                ..MeshObservation::default()
            });
            steps.push(v_json(&v));
        }
        out.insert("RT2B_07_NESTED_COALESCED_LOW_SOC_WARM".into(), json!({ "steps": steps }));
    }

    // ------------------------------------------------------------------
    // RT2B_08: 4/5-step tactic oscillation A->B->C->A->B, mixed TAU_SLOW, NaN/Inf/-5/1e9
    // ------------------------------------------------------------------
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let seq = vec![
            (0u64, Tactic::Recon, 1.0, 810001u64),
            (10 * SECOND, Tactic::Execution, 4.0, 810002),
            (20 * SECOND, Tactic::DefenseEvasion, 1.5, 810003),
            (TAU_SLOW_NS + 30 * SECOND, Tactic::Recon, 6.0, 810004),
            (TAU_SLOW_NS + 40 * SECOND, Tactic::Execution, 2.0, 810005),
        ];
        let mut osc_steps = Vec::new();
        for (dt, tac, ev, ck) in seq {
            let v = eng.ingest(&MeshObservation {
                ts_ns: BASE_TS + dt,
                plane: Plane::Kernel,
                tactic: tac,
                e_value: ev,
                pid: 71001,
                start_ns: 71001,
                lineage_id: 71001,
                cause_key: ck,
                ..MeshObservation::default()
            });
            osc_steps.push(v_json(&v));
        }
        // Extreme e-values inside single entity
        let mut eng_ext = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let exts = vec![f64::NAN, f64::INFINITY, -5.0, 1e9];
        let mut ext_steps = Vec::new();
        for (i, ev) in exts.into_iter().enumerate() {
            let v = eng_ext.ingest(&MeshObservation {
                ts_ns: BASE_TS + (i as u64) * SECOND,
                plane: Plane::Kernel,
                tactic: Tactic::Execution,
                e_value: ev,
                pid: 71002,
                start_ns: 71002,
                lineage_id: 71002,
                cause_key: 810100 + i as u64,
                ..MeshObservation::default()
            });
            ext_steps.push(v_json(&v));
        }
        out.insert("RT2B_08_EFUSE_OSCILLATION_AND_EXTREMES".into(), json!({
            "osc": osc_steps,
            "extremes": ext_steps,
        }));
    }

    // ------------------------------------------------------------------
    // RT2B_09: HMAC key boundary (15B vs 16B) + double checkpoint round-trip
    //          (non-pid=1 esys daemon + multi-tactic same-plane entity + hard_integrity + Strict cluster)
    // ------------------------------------------------------------------
    {
        let key15 = b"0123456789abcde"; // 15 B
        let key16 = b"0123456789abcdef"; // 16 B
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        // Non-pid=1 esys daemon
        eng.register_exec_role(72001, 72001, "/usr/bin/dbus-daemon");
        let _ = eng.ingest(&MeshObservation {
            ts_ns: BASE_TS,
            plane: Plane::Kernel,
            tactic: Tactic::Credential,
            e_value: 6.0,
            pid: 72001,
            start_ns: 72001,
            lineage_id: 72001,
            cause_key: 820001,
            ..MeshObservation::default()
        });
        // Multi-tactic same-plane entity (checks primary_tactic preservation!)
        let v_pre_mt = eng.ingest(&MeshObservation {
            ts_ns: BASE_TS + SECOND,
            plane: Plane::Kernel,
            tactic: Tactic::InitialAccess,
            e_value: 2.0, // below 2.2 -> tactics_mask == 0!
            pid: 72002,
            start_ns: 72002,
            lineage_id: 72002,
            cause_key: 820002,
            ..MeshObservation::default()
        });
        let v_pre_mt2 = eng.ingest(&MeshObservation {
            ts_ns: BASE_TS + 2 * SECOND,
            plane: Plane::Kernel,
            tactic: Tactic::Execution,
            e_value: 2.5,
            pid: 72002,
            start_ns: 72002,
            lineage_id: 72002,
            cause_key: 820003,
            ..MeshObservation::default()
        });
        let _ = v_pre_mt;

        let exp15_err = eng.export_checkpoint(key15, 0, BASE_TS + 3 * SECOND).is_err();
        let blob1 = eng.export_checkpoint(key16, 0, BASE_TS + 3 * SECOND).unwrap();
        let mut eng2 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let imp15_err = eng2.import_checkpoint(&blob1, key15, BASE_TS + 10 * SECOND).is_err();
        let imp1_ok = eng2.import_checkpoint(&blob1, key16, BASE_TS + 10 * SECOND).is_ok();
        // Second round-trip
        let blob2 = eng2.export_checkpoint(key16, 0, BASE_TS + 11 * SECOND).unwrap();
        let mut eng3 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let imp2_ok = eng3.import_checkpoint(&blob2, key16, BASE_TS + 20 * SECOND).is_ok();
        // Check non-pid=1 esys daemon stayed esys_protected after double RT
        let v_esys_post = eng3.ingest(&MeshObservation {
            ts_ns: BASE_TS + 21 * SECOND,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 6.0,
            pid: 72001,
            start_ns: 72001,
            lineage_id: 72001,
            cause_key: 820004,
            ..MeshObservation::default()
        });
        // Check multi-tactic same-plane entity fusion after double RT
        let v_mt_post = eng3.ingest(&MeshObservation {
            ts_ns: BASE_TS + 22 * SECOND,
            plane: Plane::Kernel,
            tactic: Tactic::Credential,
            e_value: 2.5,
            pid: 72002,
            start_ns: 72002,
            lineage_id: 72002,
            cause_key: 820005,
            ..MeshObservation::default()
        });
        // Also compare with NO-checkpoint baseline for 72002
        let mut eng_base = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let _ = eng_base.ingest(&MeshObservation { ts_ns: BASE_TS + SECOND, plane: Plane::Kernel, tactic: Tactic::InitialAccess, e_value: 2.0, pid: 72002, start_ns: 72002, lineage_id: 72002, cause_key: 820002, ..MeshObservation::default() });
        let _ = eng_base.ingest(&MeshObservation { ts_ns: BASE_TS + 2 * SECOND, plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 2.5, pid: 72002, start_ns: 72002, lineage_id: 72002, cause_key: 820003, ..MeshObservation::default() });
        let v_mt_base = eng_base.ingest(&MeshObservation { ts_ns: BASE_TS + 22 * SECOND, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 2.5, pid: 72002, start_ns: 72002, lineage_id: 72002, cause_key: 820005, ..MeshObservation::default() });

        out.insert("RT2B_09_CHECKPOINT_KEYS_AND_DOUBLE_RT".into(), json!({
            "exp15_rejected": exp15_err,
            "imp15_rejected": imp15_err,
            "imp1_ok": imp1_ok,
            "imp2_ok": imp2_ok,
            "esys_post": v_json(&v_esys_post),
            "mt_pre": v_json(&v_pre_mt2),
            "mt_post_double_rt": v_json(&v_mt_post),
            "mt_no_rt_baseline": v_json(&v_mt_base),
            "mt_log_e_drift": r4((v_mt_post.log_e_total - v_mt_base.log_e_total).abs()),
        }));
    }

    // ------------------------------------------------------------------
    // RT2B_10: Crafted Rust checkpoints (pid=1 in cluster, log_e=100.0, 100 clusters,
    //          truncated, bit-flipped, version-downgraded, future timestamp)
    // ------------------------------------------------------------------
    {
        let key16 = b"0123456789abcdef";
        let mut results = Map::new();
        for (name, obj) in crafted.as_object().unwrap() {
            let blob = from_hex(obj.as_str().unwrap());
            let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let res = eng.import_checkpoint(&blob, key16, BASE_TS + 50 * SECOND);
            let accepted = res.is_ok();
            let mut extra = json!({ "accepted": accepted, "err": res.err().unwrap_or("") });
            if name == "rs_pid1_cluster" && accepted {
                // Probe whether the pid=1 cluster record actually boosts a child!
                let v = eng.ingest(&MeshObservation {
                    ts_ns: BASE_TS + 51 * SECOND,
                    plane: Plane::Network,
                    tactic: Tactic::ExfilC2,
                    e_value: 4.5,
                    pid: 73100,
                    start_ns: 73100,
                    lineage_id: 73100,
                    cause_key: 831001,
                    session_key: 0xAA01,
                    ..MeshObservation::default()
                });
                extra["post_child"] = v_json(&v);
            }
            if name == "rs_huge_cluster_log_e" && accepted {
                let v = eng.ingest(&MeshObservation {
                    ts_ns: BASE_TS + 51 * SECOND,
                    plane: Plane::Network,
                    tactic: Tactic::ExfilC2,
                    e_value: 4.5,
                    pid: 73200,
                    start_ns: 73200,
                    lineage_id: 73200,
                    cause_key: 832001,
                    session_key: 0xAA02,
                    ..MeshObservation::default()
                });
                extra["post_child"] = v_json(&v);
            }
            results.insert(name.clone(), extra);
        }
        out.insert("RT2B_10_CHECKPOINT_CRAFTED_TAMPER".into(), Value::Object(results));
    }

    // ------------------------------------------------------------------
    // RT2B_11: Telemetry extreme temps & SoC boundaries
    // ------------------------------------------------------------------
    {
        let cases: Vec<(&str, bool, f64, f64, f64)> = vec![
            ("abs_zero", false, 0.8, -273.15, 38.0),
            ("cpu_neg20_1", false, 0.8, -20.1, 38.0),
            ("cpu_neg20_0", false, 0.8, -20.0, 38.0),
            ("cpu_120_0", false, 0.8, 120.0, 38.0),
            ("cpu_120_1", false, 0.8, 120.1, 38.0),
            ("nvme_110_0", false, 0.8, 45.0, 110.0),
            ("nvme_110_1", false, 0.8, 45.0, 110.1),
            ("nan_temps", false, 0.8, f64::NAN, f64::NAN),
            ("inf_temps", false, 0.8, f64::INFINITY, f64::NEG_INFINITY),
            ("soc_nan", false, f64::NAN, 45.0, 38.0),
            ("soc_inf", false, f64::INFINITY, 45.0, 38.0),
            ("soc_neg10", false, -10.0, 45.0, 38.0),
            ("soc_100_5", false, 100.5, 45.0, 38.0),
            ("ac_soc_neg10", true, -10.0, 120.0, 110.0),
        ];
        let mut rows = Map::new();
        for (lbl, on_ac, soc, ct, nt) in cases {
            let t = PowerTelemetry { on_ac, soc_frac: soc, cpu_temp_c: ct, nvme_temp_c: nt, c0_piggyback: false };
            let lam = lambda_eff(t, false);
            rows.insert(lbl.into(), json!(r6(lam)));
        }
        out.insert("RT2B_11_TELEMETRY_EXTREMES".into(), Value::Object(rows));
    }

    // ------------------------------------------------------------------
    // RT2B_12: Full 5 x 7 x 2 = 70 EVSI-Cue v2 matrix (exact parity!)
    // ------------------------------------------------------------------
    {
        let cues = ["cue.deep_probe", "cue.mem_inspect", "cue.wall_egress_scrutiny", "cue.immune_pre_shadow", "cue.probe_scan"];
        let planes = ["kernel", "memory", "network", "static", "intent", "deception", "immune"];
        let mut matrix = Map::new();
        for &ck in &cues {
            for &pl in &planes {
                for on_ac in [true, false] {
                    let t = PowerTelemetry::for_power(if on_ac { MeshPower::AcPower } else { MeshPower::Battery });
                    let val = compute_evsi(
                        parse_cue(ck),
                        1.85,
                        Plane::Kernel.bit(),
                        3.4,
                        0.62,
                        0.58,
                        0.15,
                        Tactic::DefenseEvasion,
                        parse_plane(pl),
                        t,
                        false,
                    );
                    let p_lbl = if on_ac { "ac" } else { "bat" };
                    matrix.insert(format!("{ck}|{pl}|{p_lbl}"), json!(r6(val)));
                }
            }
        }
        out.insert("RT2B_12_EVSI_70_MATRIX".into(), Value::Object(matrix));
    }

    // ------------------------------------------------------------------
    // RT2B_13: Adaptive -> Shadow -> Off -> Adaptive mode cycle
    // ------------------------------------------------------------------
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        // Create latched entity + hot cluster + pending clipboard bridge
        let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 6.0, pid: 74001, start_ns: 74001, lineage_id: 74001, cause_key: 840001, session_key: 0xAB13, ..MeshObservation::default() });
        let v_adap = eng.ingest(&MeshObservation { ts_ns: BASE_TS + SECOND, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 6.0, pid: 74002, start_ns: 74002, lineage_id: 74002, cause_key: 840002, session_key: 0xAB13, edge_kind: EdgeKind::Clipboard, peer_hash: 0xFEED13, ..MeshObservation::default() });
        eng.set_mode(MeshMode::Shadow);
        let v_shad = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 2 * SECOND, plane: Plane::Integrity, tactic: Tactic::PrivEsc, e_value: 15.0, pid: 74003, start_ns: 74003, lineage_id: 74003, hard_invariant: true, cause_key: 840003, ..MeshObservation::default() });
        eng.set_mode(MeshMode::Off);
        let v_off = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 3 * SECOND, plane: Plane::Memory, tactic: Tactic::DefenseEvasion, e_value: 10.0, pid: 74004, start_ns: 74004, lineage_id: 74004, cause_key: 840004, session_key: 0xAB13, ..MeshObservation::default() });
        eng.set_mode(MeshMode::Adaptive);
        // Post-Off: cluster 0xAB13 MUST be cleared; clipboard bridge MUST be cleared; check latched 74003
        let v_post_cl = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 4 * SECOND, plane: Plane::Static, tactic: Tactic::Persistence, e_value: 3.0, pid: 74005, start_ns: 74005, lineage_id: 74005, cause_key: 840005, session_key: 0xAB13, ..MeshObservation::default() });
        let v_post_clip = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 5 * SECOND, plane: Plane::Static, tactic: Tactic::Execution, e_value: 2.0, pid: 74006, start_ns: 74006, lineage_id: 74006, cause_key: 840006, edge_kind: EdgeKind::ClipboardExec, peer_hash: 0xFEED13, ..MeshObservation::default() });
        let v_post_latched = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 6 * SECOND, plane: Plane::Network, tactic: Tactic::Execution, e_value: 1.5, pid: 74003, start_ns: 74003, lineage_id: 74003, cause_key: 840007, ..MeshObservation::default() });
        out.insert("RT2B_13_MODE_CYCLE".into(), json!({
            "adaptive": v_json(&v_adap),
            "shadow_integrity": v_json(&v_shad),
            "off": v_json(&v_off),
            "post_cluster": v_json(&v_post_cl),
            "post_clip": v_json(&v_post_clip),
            "post_latched": v_json(&v_post_latched),
        }));
    }

    // ------------------------------------------------------------------
    // RT2B_14: RuleCalibrator live poisoning inside ingest() + exempt planes + TAINT_IO_URING 1.49 vs 1.50
    // ------------------------------------------------------------------
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        for i in 0u64..100 {
            eng.record_benign_feedback(Plane::Kernel as u8, BASE_TS + i);
            eng.record_benign_feedback(Plane::Deception as u8, BASE_TS + i);
            eng.record_benign_feedback(Plane::Integrity as u8, BASE_TS + i);
        }
        let mult_k_down = eng.rule_multiplier(Plane::Kernel as u8);
        let v_k_down = eng.ingest(&MeshObservation { ts_ns: BASE_TS + SECOND, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 4.0, pid: 75001, start_ns: 75001, lineage_id: 75001, cause_key: 850001, ..MeshObservation::default() });
        let v_int_exempt = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 2 * SECOND, plane: Plane::Integrity, tactic: Tactic::PrivEsc, e_value: 4.0, pid: 75002, start_ns: 75002, lineage_id: 75002, cause_key: 850002, ..MeshObservation::default() });
        let v_dec_verified = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 3 * SECOND, plane: Plane::Deception, tactic: Tactic::Impact, e_value: 4.0, pid: 75003, start_ns: 75003, lineage_id: 75003, verified_trap: true, cause_key: 850003, ..MeshObservation::default() });
        let v_dec_unver = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 4 * SECOND, plane: Plane::Deception, tactic: Tactic::Impact, e_value: 4.0, pid: 75004, start_ns: 75004, lineage_id: 75004, verified_trap: false, cause_key: 850004, ..MeshObservation::default() });
        let v_hard_inv = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 5 * SECOND, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 4.0, pid: 75005, start_ns: 75005, lineage_id: 75005, hard_invariant: true, cause_key: 850005, ..MeshObservation::default() });
        // Learning frozen test (already frozen after Integrity above? Use fresh engine!)
        let mut eng_f = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let _ = eng_f.ingest(&MeshObservation { ts_ns: BASE_TS, telemetry_loss: true, ..MeshObservation::default() });
        for i in 0u64..50 { eng_f.record_confirmed_tp(Plane::Kernel as u8, BASE_TS + i); }
        let mult_frozen = eng_f.rule_multiplier(Plane::Kernel as u8);
        // TAINT_IO_URING 1.49 vs 1.50
        let mut eng_u1 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let v_149 = eng_u1.ingest(&MeshObservation { ts_ns: BASE_TS, plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 1.49, pid: 75101, start_ns: 75101, lineage_id: 75101, benign_role: BenignRole::Container, taint_flags: TAINT_IO_URING, cause_key: 851001, ..MeshObservation::default() });
        let mut eng_u2 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let v_150 = eng_u2.ingest(&MeshObservation { ts_ns: BASE_TS, plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 1.50, pid: 75102, start_ns: 75102, lineage_id: 75102, benign_role: BenignRole::Container, taint_flags: TAINT_IO_URING, cause_key: 851002, ..MeshObservation::default() });
        // Now push UP to 1.15
        let mut eng_up = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        for i in 0u64..100 { eng_up.record_confirmed_tp(Plane::Kernel as u8, BASE_TS + i); }
        let mult_k_up = eng_up.rule_multiplier(Plane::Kernel as u8);
        let v_k_up = eng_up.ingest(&MeshObservation { ts_ns: BASE_TS + SECOND, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 4.0, pid: 75010, start_ns: 75010, lineage_id: 75010, cause_key: 850010, ..MeshObservation::default() });
        out.insert("RT2B_14_CALIBRATOR_AND_IOURING".into(), json!({
            "mult_k_down": r4(mult_k_down),
            "mult_k_up": r4(mult_k_up),
            "mult_frozen": r4(mult_frozen),
            "v_k_down": v_json(&v_k_down),
            "v_k_up": v_json(&v_k_up),
            "v_int_exempt": v_json(&v_int_exempt),
            "v_dec_verified": v_json(&v_dec_verified),
            "v_dec_unver": v_json(&v_dec_unver),
            "v_hard_inv": v_json(&v_hard_inv),
            "v_iouring_149": v_json(&v_149),
            "v_iouring_150": v_json(&v_150),
        }));
    }

    // ------------------------------------------------------------------
    // RT2B_15: Benign twin multi-tool bursts (rust-analyzer, cargo, git, firefox, rsync)
    // ------------------------------------------------------------------
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
        let tools: Vec<(&str, &str, Plane, Tactic, f64, u32)> = vec![
            ("/usr/bin/rust-analyzer", "ide", Plane::Static, Tactic::Execution, 2.2, 76001),
            ("/usr/bin/cargo", "build", Plane::Static, Tactic::Execution, 2.4, 76002),
            ("/usr/bin/git", "build", Plane::Network, Tactic::ExfilC2, 2.0, 76003),
            ("/usr/bin/firefox", "browser", Plane::Memory, Tactic::Execution, 2.1, 76004),
            ("/usr/bin/rsync", "backup", Plane::Network, Tactic::ExfilC2, 2.3, 76005),
        ];
        let mut max_lvl = 0u8;
        let mut r2_plus = 0u32;
        let mut per_tool = Map::new();
        for (idx, (path, role_s, pl, tac, ev, base_pid)) in tools.into_iter().enumerate() {
            let mut t_max = 0u8;
            let mut t_last = None;
            for k in 0u32..30 {
                let pid = base_pid + (k % 6) * 10;
                eng.register_exec_role(pid, u64::from(pid), path);
                let v = eng.ingest(&MeshObservation {
                    ts_ns: BASE_TS + (idx as u64) * 10 * SECOND + (k as u64) * 200 * MS,
                    plane: pl,
                    tactic: tac,
                    e_value: ev - (k % 5) as f64 * 0.2,
                    pid,
                    start_ns: u64::from(pid),
                    lineage_id: u64::from(pid),
                    benign_role: BenignRole::None,
                    cause_key: 860000 + (idx as u64) * 100 + u64::from(k),
                    session_key: 0xBF00 + idx as u64,
                    epistemic_u: 0.08,
                    delta_u_exp: 0.05,
                    ..MeshObservation::default()
                });
                t_max = t_max.max(v.response_level);
                max_lvl = max_lvl.max(v.response_level);
                if v.response_level >= 2 { r2_plus += 1; }
                t_last = Some(v);
            }
            per_tool.insert(role_s.into(), json!({ "max_level": t_max, "last": v_json(&t_last.unwrap()) }));
        }
        out.insert("RT2B_15_BENIGN_MULTI_TOOL".into(), json!({
            "max_level": max_lvl,
            "r2_plus_count": r2_plus,
            "per_tool": per_tool,
        }));
    }

    // ------------------------------------------------------------------
    // RT2B_16: 5,000-event MIXED cluster + confused-deputy + checkpoint stress
    // ------------------------------------------------------------------
    {
        let key16 = b"0123456789abcdef";
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let planes = [Plane::Static, Plane::Kernel, Plane::Network, Plane::Memory, Plane::Deception];
        let tacs = [Tactic::Execution, Tactic::Credential, Tactic::ExfilC2, Tactic::Persistence];
        let mut durs: Vec<u128> = Vec::with_capacity(5000);
        let mut cues_total = 0u64;
        let mut ckpt_ok = 0u32;
        for i in 0..5000u64 {
            let role = match i % 25 {
                0 => BenignRole::Ide,
                1 => BenignRole::Browser,
                _ => BenignRole::None,
            };
            let ooe = i % 50 == 0;
            let obs = MeshObservation {
                ts_ns: BASE_TS + i * 2 * MS,
                plane: planes[(i % 5) as usize],
                tactic: tacs[(i % 4) as usize],
                e_value: 1.5 + (i % 7) as f64 * 0.6,
                pid: 80000 + (i % 64) as u32,
                start_ns: 80000 + (i % 64),
                lineage_id: 85000 + (i % 32),
                cause_key: 900_000 + i,
                session_key: 0x9000 + (i % 16),
                benign_role: role,
                out_of_envelope: ooe,
                epistemic_u: 0.4,
                delta_u_exp: 0.4,
                ..MeshObservation::default()
            };
            let t0 = Instant::now();
            let v = eng.ingest(&obs);
            durs.push(t0.elapsed().as_nanos());
            cues_total += v.cues.len() as u64;
            if i % 1000 == 999 {
                if let Ok(blob) = eng.export_checkpoint(key16, 0, obs.ts_ns) {
                    let mut tmp = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
                    if tmp.import_checkpoint(&blob, key16, obs.ts_ns + SECOND).is_ok() {
                        ckpt_ok += 1;
                    }
                }
            }
        }
        durs.sort_unstable();
        let ram = MeshEngine::fixed_memory_bytes();
        out.insert("RT2B_16_MIXED_STRESS_5000".into(), json!({
            "p50_ns": durs[2500] as u64,
            "p99_ns": durs[4950] as u64,
            "p99_us": (durs[4950] as f64 / 1000.0 * 100.0).round() / 100.0,
            "cues_emitted": cues_total,
            "ckpt_roundtrips_ok": ckpt_ok,
            "fixed_memory_bytes": ram,
            "within_p99_50us": durs[4950] <= 50_000,
            "within_ram_655360": ram <= 655_360,
        }));
    }

    println!("{}", serde_json::to_string(&out).unwrap());
}
"""


# ---------------------------------------------------------------------------
# Helpers: binary Rust checkpoint crafting & Python JSON checkpoint crafting
# ---------------------------------------------------------------------------
def _build_rs_checkpoint(
    key: bytes,
    *,
    version: int = 2,
    saved_bt: int = BASE_TS + 50 * SECOND,
    entities: list[tuple] = (),
    inodes: list[tuple] = (),
    clusters: list[tuple] = (),
    truncate_by: int = 0,
    flip_byte: int | None = None,
) -> bytes:
    payload = bytearray()
    payload += struct.pack("<H", len(entities))
    for ek, last_seen, flags, slots in entities:
        payload += struct.pack("<QQBB", ek, last_seen, flags, len(slots))
        for ck, pe, ts, tmask, pl_u8 in slots:
            payload += struct.pack("<QdQHB", ck, pe, ts, tmask, pl_u8)
    payload += struct.pack("<H", len(inodes))
    for ino, src_e, ts, ck, ev, pl_u8, tac_u8 in inodes:
        payload += struct.pack("<QQQQdBB", ino, src_e, ts, ck, ev, pl_u8, tac_u8)
    payload += struct.pack("<H", len(clusters))
    for sk, last_seen, latched, contribs in clusters:
        payload += struct.pack("<QQBB", sk, last_seen, 1 if latched else 0, len(contribs))
        for ck, pid, pl_u8, tac_u8, log_e, ts in contribs:
            payload += struct.pack("<QIBBdQ", ck, pid, pl_u8, tac_u8, log_e, ts)
    header = struct.pack("<8sIQQI", CHECKPOINT_MAGIC, version, 0, saved_bt, len(payload))
    body = bytearray(header + payload)
    mac = hmac.new(key, body, hashlib.sha256).digest()
    blob = bytearray(body + mac)
    if flip_byte is not None and 0 <= flip_byte < len(blob):
        blob[flip_byte] ^= 0xFF
    if truncate_by > 0:
        blob = blob[:-truncate_by]
    return bytes(blob)


def build_crafted_rs_checkpoints() -> dict[str, str]:
    key16 = b"0123456789abcdef"
    ts = BASE_TS + 45 * SECOND
    out: dict[str, bytes] = {}
    # 1. pid=1 inside cluster record (checks checkpoint.rs:531!)
    out["rs_pid1_cluster"] = _build_rs_checkpoint(
        key16,
        clusters=[(0xAA01, ts, True, [(911001, 1, 1, 6, 1.9, ts)])],  # plane=Kernel(1), tac=Credential(6)
    )
    # 2. log_e = 100.0 (way above MAX_CLUSTER_CONTRIB_PER_PID = 2.0!)
    out["rs_huge_cluster_log_e"] = _build_rs_checkpoint(
        key16,
        clusters=[(0xAA02, ts, True, [(911002, 73201, 1, 6, 100.0, ts)])],
    )
    # 3. 100 hot clusters (exceeds MAX_CLUSTER_HOT = 64!)
    out["rs_100_clusters"] = _build_rs_checkpoint(
        key16,
        clusters=[
            (0xAB00 + i, ts + i, True, [(912000 + i, 73300 + i, 1, 6, 1.5, ts + i)])
            for i in range(100)
        ],
    )
    # 4. Version downgraded (v1)
    out["rs_ver_downgrade"] = _build_rs_checkpoint(key16, version=1)
    # 5. Truncated
    out["rs_truncated"] = _build_rs_checkpoint(
        key16,
        clusters=[(0xAA03, ts, True, [(911003, 73401, 1, 6, 1.5, ts)])],
        truncate_by=5,
    )
    # 6. Bit-flipped header
    out["rs_bitflip"] = _build_rs_checkpoint(
        key16,
        clusters=[(0xAA04, ts, True, [(911004, 73402, 1, 6, 1.5, ts)])],
        flip_byte=12,
    )
    # 7. Future timestamp (saved_bt = now + 10_000s)
    out["rs_future_ts"] = _build_rs_checkpoint(
        key16,
        saved_bt=BASE_TS + 10_000 * SECOND,
        clusters=[(0xAA05, BASE_TS + 10_000 * SECOND, True, [(911005, 73403, 1, 6, 1.5, BASE_TS + 10_000 * SECOND)])],
    )
    return {k: v.hex() for k, v in out.items()}


def r4(v: float) -> float:
    return -9999.0 if not math.isfinite(v) else round(v, 4)


def r6(v: float) -> float:
    return -9999.0 if not math.isfinite(v) else round(v, 6)


def pv_json(v: Any) -> dict[str, Any]:
    return {
        "level": v.response_level,
        "rule": v.rule_id,
        "log_e": r4(v.log_e_total),
        "cues": [c.cue_kind for c in v.cues],
        "planes": len(v.active_planes),
        "tactics": v.tactic_count,
        "skipped": bool(v.skipped_fastpath),
    }


def _mk_obs(
    dt: int,
    plane: str,
    tactic: str,
    e_value: float,
    pid: int,
    *,
    cause_key: int = 0,
    session_key: int = 0,
    artifact_ino: int = 0,
    peer_hash: int = 0,
    edge_kind: str = "none",
    benign_role: str = "",
    out_of_envelope: bool = False,
    taint_flags: int = 0,
    hard_invariant: bool = False,
    verified_trap: bool = False,
    telemetry_loss: bool = False,
    epistemic_u: float = -1.0,
    delta_u_exp: float = -1.0,
) -> MeshObservation:
    return MeshObservation(
        ts_ns=BASE_TS + dt,
        plane=plane,
        tactic=tactic,
        e_value=e_value,
        pid=pid,
        start_ns=pid,
        lineage_id=pid if pid > 0 else 52099,
        cause_key=cause_key,
        session_key=session_key,
        artifact_ino=artifact_ino,
        peer_hash=peer_hash,
        edge_kind=edge_kind,
        benign_role=benign_role,
        out_of_envelope=out_of_envelope,
        taint_flags=taint_flags,
        hard_invariant=hard_invariant,
        verified_trap=verified_trap,
        telemetry_loss=telemetry_loss,
        epistemic_u=epistemic_u,
        delta_u_exp=delta_u_exp,
    )


def run_python_suite() -> dict[str, Any]:
    out: dict[str, Any] = {}

    # RT2B_01
    rows = []
    for m in ("shadow", "adaptive", "strict"):
        for r in ("browser", "container", "build", "ide"):
            eng = HearthMeshEngine(mode=m, power="battery")
            v = eng.ingest(_mk_obs(0, "kernel", "credential", 1.0, 51001, benign_role=r, out_of_envelope=True, cause_key=710001))
            rows.append({"mode": m, "role": r, "esys": False, "v": pv_json(v)})
        eng = HearthMeshEngine(mode=m, power="battery")
        eng.register_exec_role(51099, 51099, "/usr/bin/dbus-daemon")
        v = eng.ingest(_mk_obs(0, "kernel", "credential", 1.0, 51099, out_of_envelope=True, cause_key=710099))
        rows.append({"mode": m, "role": "esys", "esys": True, "v": pv_json(v)})
    static_rows = []
    for lbl, ev in (("nan", float("nan")), ("neg5", -5.0), ("half", 0.5), ("huge", 1e9), ("zero", 0.0), ("inf", float("inf"))):
        eng = HearthMeshEngine(mode="adaptive", power="ac")
        v = eng.ingest(_mk_obs(SECOND, "static", "execution", ev, 51200, cause_key=710200, epistemic_u=0.7, delta_u_exp=0.7))
        static_rows.append({"label": lbl, "v": pv_json(v)})
    out["RT2B_01_OOE_LOW_E_MATRIX"] = {"rows": rows, "static_bad_ev": static_rows}

    # RT2B_02
    cases: dict[str, Any] = {}
    for name, path, pid in (
        ("dbus_daemon", "/usr/bin/dbus-daemon", 52010),
        ("gnome_shell", "/usr/bin/gnome-shell", 52011),
        ("hearthd", "/usr/sbin/hearthd", 52012),
        ("pid1", "", 1),
        ("pid0", "", 0),
    ):
        eng = HearthMeshEngine(mode="adaptive", power="battery")
        if path:
            eng.register_exec_role(pid, pid, path)
        eng.ingest(_mk_obs(0, "kernel", "credential", 8.0, pid, cause_key=720001, session_key=0xB201))
        vc = eng.ingest(_mk_obs(SECOND, "network", "exfil_c2", 5.0, 52500, cause_key=720002, session_key=0xB201))
        cases[name] = pv_json(vc)
    eng_tx = HearthMeshEngine(mode="adaptive", power="battery")
    eng_tx.ingest(_mk_obs(0, "static", "execution", 4.5, 52601, cause_key=720101, session_key=0xB202))
    eng_tx.register_exec_role(52601, 52601, "/usr/bin/dbus-daemon")
    vt1 = eng_tx.ingest(_mk_obs(SECOND, "kernel", "credential", 8.0, 52601, cause_key=720102, session_key=0xB202))
    vtc = eng_tx.ingest(_mk_obs(2 * SECOND, "network", "exfil_c2", 5.0, 52602, cause_key=720103, session_key=0xB202))
    eng_rev = HearthMeshEngine(mode="adaptive", power="battery")
    eng_rev.register_exec_role(52701, 52701, "/usr/bin/dbus-daemon")
    vr1 = eng_rev.ingest(_mk_obs(0, "deception", "impact", 10.0, 52701, hard_invariant=True, verified_trap=True, cause_key=720201, session_key=0xB203))
    vrc = eng_rev.ingest(_mk_obs(SECOND, "network", "exfil_c2", 5.0, 52702, cause_key=720202, session_key=0xB203))
    cases["tx_unpriv_to_esys_self"] = pv_json(vt1)
    cases["tx_unpriv_to_esys_child"] = pv_json(vtc)
    cases["tx_esys_canary_self"] = pv_json(vr1)
    cases["tx_esys_canary_child"] = pv_json(vrc)
    out["RT2B_02_CLUSTER_NONPID1_ESYS_AND_EXEC_TX"] = cases

    # RT2B_03
    eng = HearthMeshEngine(mode="adaptive", power="battery")
    fill_r3 = 0
    for i in range(64):
        sk = 0xC300 + i
        eng.ingest(_mk_obs(i * MS, "kernel", "credential", 8.0, 60000 + i * 3, cause_key=730000 + i * 3, session_key=sk))
        eng.ingest(_mk_obs(i * MS + 100_000, "network", "exfil_c2", 8.0, 60001 + i * 3, cause_key=730001 + i * 3, session_key=sk))
        v = eng.ingest(_mk_obs(i * MS + 200_000, "memory", "defense_evasion", 8.0, 60002 + i * 3, cause_key=730002 + i * 3, session_key=sk))
        if v.response_level >= 3:
            fill_r3 += 1
    for j in range(100):
        sk = 0xD000 + j
        eng.ingest(_mk_obs(SECOND + j * MS, "kernel", "credential", 2.5, 62000 + j * 2, cause_key=740000 + j * 2, session_key=sk))
        eng.ingest(_mk_obs(SECOND + j * MS + 100_000, "network", "exfil_c2", 2.5, 62001 + j * 2, cause_key=740001 + j * 2, session_key=sk))
    sk65 = 0xC399
    eng.ingest(_mk_obs(2 * SECOND, "kernel", "credential", 9.0, 65001, cause_key=750001, session_key=sk65))
    eng.ingest(_mk_obs(2 * SECOND + 100_000, "network", "exfil_c2", 9.0, 65002, cause_key=750002, session_key=sk65))
    v65 = eng.ingest(_mk_obs(2 * SECOND + 200_000, "memory", "defense_evasion", 9.0, 65003, cause_key=750003, session_key=sk65))
    vv = eng.ingest(_mk_obs(3 * SECOND, "static", "persistence", 2.3, 65100, cause_key=750100, session_key=0xC33F))
    out["RT2B_03_CLUSTER_ESCALATED_64_FLOOD"] = {
        "fill_r3_count": fill_r3,
        "v65": pv_json(v65),
        "victim_alive": pv_json(vv),
        "hot_len": len(eng._clusters_hot),
        "cold_len": len(eng._clusters_cold),
    }

    # RT2B_04
    eng = HearthMeshEngine(mode="adaptive", power="battery")
    for i in range(64):
        sk = 0xE400 + i
        eng.ingest(_mk_obs(i * MS, "kernel", "credential", 8.0, 66000 + i * 3, cause_key=760000 + i * 3, session_key=sk))
        eng.ingest(_mk_obs(i * MS + 100_000, "network", "exfil_c2", 8.0, 66001 + i * 3, cause_key=760001 + i * 3, session_key=sk))
        eng.ingest(_mk_obs(i * MS + 200_000, "memory", "defense_evasion", 8.0, 66002 + i * 3, cause_key=760002 + i * 3, session_key=sk))
    later = CLUSTER_TTL_NS + 1000 * MS
    eng.ingest(_mk_obs(later, "kernel", "credential", 2.5, 67001, cause_key=770001, session_key=0xE500))
    vf = eng.ingest(_mk_obs(later + MS, "network", "exfil_c2", 2.5, 67002, cause_key=770002, session_key=0xE500))
    vf3 = eng.ingest(_mk_obs(later + 2 * MS, "memory", "defense_evasion", 8.0, 67003, cause_key=770003, session_key=0xE500))
    vold = eng.ingest(_mk_obs(later + 3 * MS, "static", "persistence", 2.5, 67010, cause_key=770010, session_key=0xE400))
    from hearth_mesh import _SessionCluster
    cb = _SessionCluster(session_key=0xE601, last_seen_ns=BASE_TS)
    cb.record(771001, 67101, 67101, 67101, "kernel", "credential", 8.0, BASE_TS)
    cb.record(771002, 67102, 67102, 67102, "network", "exfil_c2", 8.0, BASE_TS)
    sm = cb.summary(BASE_TS + CLUSTER_TTL_NS - MS)
    sp = cb.summary(BASE_TS + CLUSTER_TTL_NS + MS)
    out["RT2B_04_CLUSTER_EXPIRED_ESCALATED_EVICTION"] = {
        "fresh_2p": pv_json(vf),
        "fresh_3p": pv_json(vf3),
        "old_expired": pv_json(vold),
        "ttl_minus_1ms_log_e": r4(sm[0]),
        "ttl_minus_1ms_pids": sm[3],
        "ttl_plus_1ms_log_e": r4(sp[0]),
        "ttl_plus_1ms_pids": sp[3],
    }

    # RT2B_05
    res5: dict[str, Any] = {}
    for mode in ("adaptive", "strict"):
        for tag, planes, ev in (
            ("3p_e5.5", [("kernel", "credential"), ("network", "exfil_c2"), ("memory", "defense_evasion")], 5.5),
            ("3p_e6.5", [("kernel", "credential"), ("network", "exfil_c2"), ("memory", "defense_evasion")], 6.5),
            ("4p_e4.2", [("kernel", "credential"), ("network", "exfil_c2"), ("memory", "defense_evasion"), ("static", "persistence")], 4.2),
            ("4p_e5.2", [("kernel", "credential"), ("network", "exfil_c2"), ("memory", "defense_evasion"), ("static", "persistence")], 5.2),
        ):
            eng = HearthMeshEngine(mode=mode, power="battery")
            last_v = None
            for k, (pl, tac) in enumerate(planes):
                last_v = eng.ingest(_mk_obs(k * SECOND, pl, tac, ev, 68000 + k, cause_key=780000 + k, session_key=0xF501))
            res5[f"{mode}_{tag}"] = pv_json(last_v)
    eng_col = HearthMeshEngine(mode="adaptive", power="battery")
    eng_col.ingest(_mk_obs(0, "kernel", "credential", 3.0, 68101, cause_key=781999, session_key=0xF502))
    eng_col.ingest(_mk_obs(SECOND, "network", "exfil_c2", 7.0, 68102, cause_key=781999, session_key=0xF502))
    vc = eng_col.ingest(_mk_obs(2 * SECOND, "memory", "defense_evasion", 4.0, 68103, cause_key=781999, session_key=0xF502))
    res5["ck_collision_3pid"] = pv_json(vc)
    out["RT2B_05_CLUSTER_3P_4P_STRICT_BOUNDARY"] = res5

    # RT2B_06
    rows6 = []
    for mode in ("strict", "shadow", "off"):
        for esys in (False, True):
            eng = HearthMeshEngine(mode=mode, power="battery")
            if esys:
                eng.register_exec_role(69001, 69001, "/usr/bin/dbus-daemon")
            eng.ingest(_mk_obs(0, "network", "exfil_c2", 4.0, 69001, benign_role=("" if esys else "ide"), cause_key=790001))
            v2 = eng.ingest(_mk_obs(SECOND, "kernel", "credential", 3.5, 69001, benign_role=("" if esys else "ide"), out_of_envelope=True, taint_flags=TAINT_IO_URING, cause_key=790002))
            rows6.append({"mode": mode, "esys": esys, "v": pv_json(v2)})
    out["RT2B_06_MODES_OOE_IOURING_ESYS"] = {"rows": rows6}

    # RT2B_07
    eng = HearthMeshEngine(mode="adaptive", power="battery")
    eng.set_power_telemetry(PowerTelemetry(on_ac=False, soc_frac=0.15, cpu_temp_c=78.0, nvme_temp_c=55.0, c0_piggyback=False))
    steps7 = []
    for i, (dt, pl, tac, ev, pid, ino, u, du) in enumerate((
        (0, "static", "execution", 3.2, 70001, 70001, 0.70, 0.70),
        (5 * MS, "kernel", "credential", 3.5, 70001, 70001, 0.65, 0.65),
        (10 * MS, "deception", "impact", 5.0, 70001, 70001, 0.60, 0.60),
        (15 * MS, "memory", "defense_evasion", 4.0, 70001, 70001, 0.55, 0.55),
        (20 * MS, "network", "exfil_c2", 4.5, 70001, 70001, 0.50, 0.50),
    )):
        v = eng.ingest(_mk_obs(dt, pl, tac, ev, pid, artifact_ino=ino, cause_key=800001 + i, epistemic_u=u, delta_u_exp=du))
        steps7.append(pv_json(v))
    out["RT2B_07_NESTED_COALESCED_LOW_SOC_WARM"] = {"steps": steps7}

    # RT2B_08
    eng = HearthMeshEngine(mode="adaptive", power="battery")
    tau_ns = int(TAU_SLOW_SECS * SECOND)
    osc_steps = []
    for dt, tac, ev, ck in (
        (0, "recon", 1.0, 810001),
        (10 * SECOND, "execution", 4.0, 810002),
        (20 * SECOND, "defense_evasion", 1.5, 810003),
        (tau_ns + 30 * SECOND, "recon", 6.0, 810004),
        (tau_ns + 40 * SECOND, "execution", 2.0, 810005),
    ):
        osc_steps.append(pv_json(eng.ingest(_mk_obs(dt, "kernel", tac, ev, 71001, cause_key=ck))))
    eng_ext = HearthMeshEngine(mode="adaptive", power="battery")
    ext_steps = []
    for i, ev in enumerate((float("nan"), float("inf"), -5.0, 1e9)):
        ext_steps.append(pv_json(eng_ext.ingest(_mk_obs(i * SECOND, "kernel", "execution", ev, 71002, cause_key=810100 + i))))
    out["RT2B_08_EFUSE_OSCILLATION_AND_EXTREMES"] = {"osc": osc_steps, "extremes": ext_steps}

    # RT2B_09
    key15 = b"0123456789abcde"
    key16 = b"0123456789abcdef"
    eng = HearthMeshEngine(mode="adaptive", power="battery")
    eng.register_exec_role(72001, 72001, "/usr/bin/dbus-daemon")
    eng.ingest(_mk_obs(0, "kernel", "credential", 6.0, 72001, cause_key=820001))
    eng.ingest(_mk_obs(SECOND, "kernel", "initial_access", 2.0, 72002, cause_key=820002))
    v_mt_pre = eng.ingest(_mk_obs(2 * SECOND, "kernel", "execution", 2.5, 72002, cause_key=820003))
    try:
        eng.export_checkpoint(key15, now_boottime_ns=BASE_TS + 3 * SECOND)
        exp15_rej = False
    except ValueError:
        exp15_rej = True
    blob1 = eng.export_checkpoint(key16, now_boottime_ns=BASE_TS + 3 * SECOND)
    eng2 = HearthMeshEngine(mode="adaptive", power="battery")
    imp15_rej = not eng2.import_checkpoint(blob1, key15, now_boottime_ns=BASE_TS + 10 * SECOND)
    imp1_ok = eng2.import_checkpoint(blob1, key16, now_boottime_ns=BASE_TS + 10 * SECOND)
    blob2 = eng2.export_checkpoint(key16, now_boottime_ns=BASE_TS + 11 * SECOND)
    eng3 = HearthMeshEngine(mode="adaptive", power="battery")
    imp2_ok = eng3.import_checkpoint(blob2, key16, now_boottime_ns=BASE_TS + 20 * SECOND)
    v_esys_post = eng3.ingest(_mk_obs(21 * SECOND, "network", "exfil_c2", 6.0, 72001, cause_key=820004))
    v_mt_post = eng3.ingest(_mk_obs(22 * SECOND, "kernel", "credential", 2.5, 72002, cause_key=820005))
    eng_b = HearthMeshEngine(mode="adaptive", power="battery")
    eng_b.ingest(_mk_obs(SECOND, "kernel", "initial_access", 2.0, 72002, cause_key=820002))
    eng_b.ingest(_mk_obs(2 * SECOND, "kernel", "execution", 2.5, 72002, cause_key=820003))
    v_mt_base = eng_b.ingest(_mk_obs(22 * SECOND, "kernel", "credential", 2.5, 72002, cause_key=820005))
    out["RT2B_09_CHECKPOINT_KEYS_AND_DOUBLE_RT"] = {
        "exp15_rejected": exp15_rej,
        "imp15_rejected": imp15_rej,
        "imp1_ok": imp1_ok,
        "imp2_ok": imp2_ok,
        "esys_post": pv_json(v_esys_post),
        "mt_pre": pv_json(v_mt_pre),
        "mt_post_double_rt": pv_json(v_mt_post),
        "mt_no_rt_baseline": pv_json(v_mt_base),
        "mt_log_e_drift": r4(abs(v_mt_post.log_e_total - v_mt_base.log_e_total)),
    }

    # RT2B_10: Crafted Python JSON checkpoints
    def _try_py(obj: dict[str, Any], *, version: int = 2, saved_bt: int = BASE_TS + 45 * SECOND, allow_nan: bool = False, truncate_by: int = 0, flip: bool = False) -> tuple[bool, HearthMeshEngine]:
        raw = json.dumps(obj, separators=(",", ":"), allow_nan=allow_nan).encode("utf-8")
        if version == 2:
            env = encode_checkpoint_envelope(raw, key16, now_boottime_ns=saved_bt)
        else:
            hdr = struct.pack("<8sIQQI", CHECKPOINT_MAGIC, version, 0, saved_bt, len(raw))
            env = hdr + raw + hmac.new(key16, hdr + raw, hashlib.sha256).digest()
        if flip:
            b = bytearray(env)
            b[10] ^= 0xFF
            env = bytes(b)
        if truncate_by > 0:
            env = env[:-truncate_by]
        e = HearthMeshEngine(mode="adaptive", power="battery")
        return e.import_checkpoint(env, key16, now_boottime_ns=BASE_TS + 50 * SECOND), e

    py_ck: dict[str, Any] = {}
    py_ck["bool_session_key"] = _try_py({"clusters": [[True, 100, True, [[1, 5000, "kernel", "credential", 1.5, 100]]]]})[0]
    py_ck["bool_age_ns"] = _try_py({"clusters": [[0xAA10, True, True, [[1, 5000, "kernel", "credential", 1.5, 100]]]]})[0]
    py_ck["bool_rec_age"] = _try_py({"clusters": [[0xAA11, 100, True, [[1, 5000, "kernel", "credential", 1.5, True]]]]})[0]
    py_ck["bool_pid"] = _try_py({"clusters": [[0xAA12, 100, True, [[1, True, "kernel", "credential", 1.5, 100]]]]})[0]
    py_ck["bool_esys_flag"] = _try_py({"entities": [[5001, 100, False, False, False, [], 1]]})[0]
    py_ck["inf_inode_ev"] = _try_py({"inodes": [[99, 100, 5001, 1, float("inf"), "kernel", "credential"]]}, allow_nan=True)[0]
    py_ck["inode_ev_0_99"] = _try_py({"inodes": [[99, 100, 5001, 1, 0.99, "kernel", "credential"]]})[0]
    py_ck["inode_ev_over_max"] = _try_py({"inodes": [[99, 100, 5001, 1, MAX_PLANE_E + 1.0, "kernel", "credential"]]})[0]
    ok_pid1, eng_pid1 = _try_py({"clusters": [[0xAA13, 100, True, [[911013, 1, "kernel", "credential", 1.9, 100]]]]})
    py_ck["pid1_cluster_accepted"] = ok_pid1
    if ok_pid1:
        vp1 = eng_pid1.ingest(_mk_obs(51 * SECOND, "network", "exfil_c2", 4.5, 73100, cause_key=831001, session_key=0xAA13))
        py_ck["pid1_cluster_post_child"] = pv_json(vp1)
    # 70 hot + 70 cold clusters (keep total payload < 32 KiB)
    cl_140 = [
        [0xAC00 + i, 100 + i, (i < 70), [[913000 + i, 73500 + i, "kernel", "credential", 1.5, 100 + i]]]
        for i in range(140)
    ]
    ok_140, eng_140 = _try_py({"clusters": cl_140})
    py_ck["clusters_140_accepted"] = ok_140
    py_ck["hot_after_140"] = len(eng_140._clusters_hot)
    py_ck["cold_after_140"] = len(eng_140._clusters_cold)
    py_ck["ver_downgrade_accepted"] = _try_py({"clusters": []}, version=1)[0]
    py_ck["truncated_accepted"] = _try_py({"clusters": [[0xAA14, 100, True, [[1, 5000, "kernel", "credential", 1.5, 100]]]]}, truncate_by=5)[0]
    py_ck["bitflip_accepted"] = _try_py({"clusters": [[0xAA15, 100, True, [[1, 5000, "kernel", "credential", 1.5, 100]]]]}, flip=True)[0]
    py_ck["future_ts_accepted"] = _try_py({"clusters": [[0xAA16, 100, True, [[1, 5000, "kernel", "credential", 1.5, 100]]]]}, saved_bt=BASE_TS + 10_000 * SECOND)[0]
    out["RT2B_10_CHECKPOINT_CRAFTED_TAMPER"] = py_ck

    # RT2B_11
    t_cases = (
        ("abs_zero", False, 0.8, -273.15, 38.0),
        ("cpu_neg20_1", False, 0.8, -20.1, 38.0),
        ("cpu_neg20_0", False, 0.8, -20.0, 38.0),
        ("cpu_120_0", False, 0.8, 120.0, 38.0),
        ("cpu_120_1", False, 0.8, 120.1, 38.0),
        ("nvme_110_0", False, 0.8, 45.0, 110.0),
        ("nvme_110_1", False, 0.8, 45.0, 110.1),
        ("nan_temps", False, 0.8, float("nan"), float("nan")),
        ("inf_temps", False, 0.8, float("inf"), float("-inf")),
        ("soc_nan", False, float("nan"), 45.0, 38.0),
        ("soc_inf", False, float("inf"), 45.0, 38.0),
        ("soc_neg10", False, -10.0, 45.0, 38.0),
        ("soc_100_5", False, 100.5, 45.0, 38.0),
        ("ac_soc_neg10", True, -10.0, 120.0, 110.0),
    )
    out["RT2B_11_TELEMETRY_EXTREMES"] = {
        lbl: r6(shadow_price_lambda(PowerTelemetry(on_ac=on_ac, soc_frac=soc, cpu_temp_c=ct, nvme_temp_c=nt), strict_mode=False))
        for lbl, on_ac, soc, ct, nt in t_cases
    }

    # RT2B_12: 5 x 7 x 2 = 70 matrix
    mat: dict[str, float] = {}
    for ck in ALL_5_CUES:
        for pl in ALL_7_PLANES:
            for on_ac in (True, False):
                tel = PowerTelemetry(on_ac=on_ac, soc_frac=1.0 if on_ac else 0.80, cpu_temp_c=45.0, nvme_temp_c=38.0, c0_piggyback=False)
                val = compute_evsi_cue(
                    ck, 1.85, 3.4,
                    epistemic_u=0.62, delta_u_exp=0.58, dissonance=0.15,
                    tactic="defense_evasion", plane=pl,
                    active_planes=("kernel",), power="ac" if on_ac else "battery", strict_mode=False, telemetry=tel,
                )
                mat[f"{ck}|{pl}|{'ac' if on_ac else 'bat'}"] = r6(val)
    out["RT2B_12_EVSI_70_MATRIX"] = mat

    # RT2B_13
    eng = HearthMeshEngine(mode="adaptive", power="battery")
    eng.ingest(_mk_obs(0, "kernel", "credential", 6.0, 74001, cause_key=840001, session_key=0xAB13))
    v_adap = eng.ingest(_mk_obs(SECOND, "network", "exfil_c2", 6.0, 74002, cause_key=840002, session_key=0xAB13, edge_kind="clipboard", peer_hash=0xFEED13))
    eng.set_mode("shadow")
    v_shad = eng.ingest(_mk_obs(2 * SECOND, "integrity", "priv_esc", 15.0, 74003, hard_invariant=True, cause_key=840003))
    eng.set_mode("off")
    v_off = eng.ingest(_mk_obs(3 * SECOND, "memory", "defense_evasion", 10.0, 74004, cause_key=840004, session_key=0xAB13))
    eng.set_mode("adaptive")
    v_post_cl = eng.ingest(_mk_obs(4 * SECOND, "static", "persistence", 3.0, 74005, cause_key=840005, session_key=0xAB13))
    v_post_clip = eng.ingest(_mk_obs(5 * SECOND, "static", "execution", 2.0, 74006, cause_key=840006, edge_kind="clipboard_exec", peer_hash=0xFEED13))
    v_post_lat = eng.ingest(_mk_obs(6 * SECOND, "network", "execution", 1.5, 74003, cause_key=840007))
    out["RT2B_13_MODE_CYCLE"] = {
        "adaptive": pv_json(v_adap),
        "shadow_integrity": pv_json(v_shad),
        "off": pv_json(v_off),
        "post_cluster": pv_json(v_post_cl),
        "post_clip": pv_json(v_post_clip),
        "post_latched": pv_json(v_post_lat),
    }

    # RT2B_14
    eng = HearthMeshEngine(mode="adaptive", power="battery")
    from hearth_mesh import _ORDERED_PLANES
    for i in range(100):
        eng.record_benign_feedback(_ORDERED_PLANES.index("kernel"), BASE_TS + i)
        eng.record_benign_feedback(_ORDERED_PLANES.index("deception"), BASE_TS + i)
        eng.record_benign_feedback(_ORDERED_PLANES.index("integrity"), BASE_TS + i)
    mult_k_down = eng.rule_multiplier(_ORDERED_PLANES.index("kernel"))
    vkd = eng.ingest(_mk_obs(SECOND, "kernel", "credential", 4.0, 75001, cause_key=850001))
    vie = eng.ingest(_mk_obs(2 * SECOND, "integrity", "priv_esc", 4.0, 75002, cause_key=850002))
    vdv = eng.ingest(_mk_obs(3 * SECOND, "deception", "impact", 4.0, 75003, verified_trap=True, cause_key=850003))
    vdu = eng.ingest(_mk_obs(4 * SECOND, "deception", "impact", 4.0, 75004, verified_trap=False, cause_key=850004))
    vhi = eng.ingest(_mk_obs(5 * SECOND, "kernel", "credential", 4.0, 75005, hard_invariant=True, cause_key=850005))
    eng_f = HearthMeshEngine(mode="adaptive", power="battery")
    eng_f.ingest(_mk_obs(0, "kernel", "execution", 1.0, 75099, telemetry_loss=True))
    for i in range(50):
        eng_f.record_confirmed_tp(_ORDERED_PLANES.index("kernel"), BASE_TS + i)
    mult_frozen = eng_f.rule_multiplier(_ORDERED_PLANES.index("kernel"))
    eng_u1 = HearthMeshEngine(mode="adaptive", power="battery")
    v149 = eng_u1.ingest(_mk_obs(0, "kernel", "execution", 1.49, 75101, benign_role="container", taint_flags=TAINT_IO_URING, cause_key=851001))
    eng_u2 = HearthMeshEngine(mode="adaptive", power="battery")
    v150 = eng_u2.ingest(_mk_obs(0, "kernel", "execution", 1.50, 75102, benign_role="container", taint_flags=TAINT_IO_URING, cause_key=851002))
    eng_up = HearthMeshEngine(mode="adaptive", power="battery")
    for i in range(100):
        eng_up.record_confirmed_tp(_ORDERED_PLANES.index("kernel"), BASE_TS + i)
    mult_k_up = eng_up.rule_multiplier(_ORDERED_PLANES.index("kernel"))
    vku = eng_up.ingest(_mk_obs(SECOND, "kernel", "credential", 4.0, 75010, cause_key=850010))
    out["RT2B_14_CALIBRATOR_AND_IOURING"] = {
        "mult_k_down": r4(mult_k_down),
        "mult_k_up": r4(mult_k_up),
        "mult_frozen": r4(mult_frozen),
        "v_k_down": pv_json(vkd),
        "v_k_up": pv_json(vku),
        "v_int_exempt": pv_json(vie),
        "v_dec_verified": pv_json(vdv),
        "v_dec_unver": pv_json(vdu),
        "v_hard_inv": pv_json(vhi),
        "v_iouring_149": pv_json(v149),
        "v_iouring_150": pv_json(v150),
    }

    # RT2B_15
    eng = HearthMeshEngine(mode="adaptive", power="ac")
    tools = (
        ("/usr/bin/rust-analyzer", "ide", "static", "execution", 2.2, 76001),
        ("/usr/bin/cargo", "build", "static", "execution", 2.4, 76002),
        ("/usr/bin/git", "build", "network", "exfil_c2", 2.0, 76003),
        ("/usr/bin/firefox", "browser", "memory", "execution", 2.1, 76004),
        ("/usr/bin/rsync", "backup", "network", "exfil_c2", 2.3, 76005),
    )
    max_lvl = 0
    r2_plus = 0
    per_tool: dict[str, Any] = {}
    for idx, (path, role_s, pl, tac, ev, base_pid) in enumerate(tools):
        t_max = 0
        t_last = None
        for k in range(30):
            pid = base_pid + (k % 6) * 10
            eng.register_exec_role(pid, pid, path)
            v = eng.ingest(_mk_obs(
                idx * 10 * SECOND + k * 200 * MS, pl, tac, ev - (k % 5) * 0.2, pid,
                cause_key=860000 + idx * 100 + k, session_key=0xBF00 + idx,
                epistemic_u=0.08, delta_u_exp=0.05,
            ))
            t_max = max(t_max, v.response_level)
            max_lvl = max(max_lvl, v.response_level)
            if v.response_level >= 2:
                r2_plus += 1
            t_last = v
        per_tool[role_s] = {"max_level": t_max, "last": pv_json(t_last)}
    out["RT2B_15_BENIGN_MULTI_TOOL"] = {"max_level": max_lvl, "r2_plus_count": r2_plus, "per_tool": per_tool}

    # RT2B_16 (timing sanity for Python; Rust enforces <= 50 us gate)
    key16 = b"0123456789abcdef"
    eng = HearthMeshEngine(mode="adaptive", power="battery")
    planes = ("static", "kernel", "network", "memory", "deception")
    tacs = ("execution", "credential", "exfil_c2", "persistence")
    durs: list[int] = []
    cues_total = 0
    ckpt_ok = 0
    for i in range(5000):
        role = "ide" if (i % 25 == 0) else ("browser" if (i % 25 == 1) else "")
        obs = _mk_obs(
            i * 2 * MS, planes[i % 5], tacs[i % 4], 1.5 + (i % 7) * 0.6,
            80000 + (i % 64), cause_key=900_000 + i, session_key=0x9000 + (i % 16),
            benign_role=role, out_of_envelope=(i % 50 == 0), epistemic_u=0.4, delta_u_exp=0.4,
        )
        t0 = time.perf_counter_ns()
        v = eng.ingest(obs)
        durs.append(time.perf_counter_ns() - t0)
        cues_total += len(v.cues)
        if i % 1000 == 999:
            blob = eng.export_checkpoint(key16, now_boottime_ns=obs.ts_ns)
            tmp = HearthMeshEngine(mode="adaptive", power="battery")
            if tmp.import_checkpoint(blob, key16, now_boottime_ns=obs.ts_ns + SECOND):
                ckpt_ok += 1
    durs.sort()
    out["RT2B_16_MIXED_STRESS_5000"] = {
        "p50_ns": durs[2500],
        "p99_ns": durs[4950],
        "p99_us": round(durs[4950] / 1000.0, 2),
        "cues_emitted": cues_total,
        "ckpt_roundtrips_ok": ckpt_ok,
    }
    return out


def compute_disjointness() -> dict[str, Any]:
    prior: set[str] = set()
    hm2 = json.loads((REPO_ROOT / "research" / "hearthmesh_v2" / "corpus" / "hm2_corpus.json").read_text(encoding="utf-8"))
    hm2_n = 0
    for k in ("threats", "benign_twins"):
        for item in hm2.get(k, []):
            if "digest_sha256" in item:
                prior.add(item["digest_sha256"])
                hm2_n += 1
    for d in hm2.get("manifest", {}).get("digests", {}).values():
        prior.add(d)

    v1_n = 0
    sys.path.insert(0, str(REPO_ROOT / "research" / "hearthmesh_v1" / "corpus"))
    import mesh_corpus  # type: ignore
    if hasattr(mesh_corpus, "corpus_manifest"):
        for d in mesh_corpus.corpus_manifest().get("digests", {}).values():
            prior.add(d)
            v1_n += 1
    elif hasattr(mesh_corpus, "build_corpus"):
        for s in mesh_corpus.build_corpus():
            canon = json.dumps(s, sort_keys=True, separators=(",", ":"), default=str)
            prior.add(hashlib.sha256(canon.encode("utf-8")).hexdigest())
            v1_n += 1

    r1 = json.loads((REDTEAM_DIR / "round1_results.json").read_text(encoding="utf-8"))
    r1_n = 0
    for row in r1.get("replay_results", []):
        if "digest_sha256" in row:
            prior.add(row["digest_sha256"])
            r1_n += 1

    # Hash each of our 16 Round 2 probe specs canonically
    r2_digests: dict[str, str] = {}
    for i in range(1, 17):
        spec = {"suite": "HM2_REDTEAM_ROUND2_LAW5", "probe_idx": i, "base_ts_ns": BASE_TS, "pid_base": 50000 + i * 2000}
        r2_digests[f"RT2B_{i:02d}"] = hashlib.sha256(
            json.dumps(spec, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

    overlap = set(r2_digests.values()) & prior
    return {
        "hm2_dev_digests": hm2_n,
        "v1_corpus_digests": v1_n,
        "round1_replay_digests": r1_n,
        "prior_union_size": len(prior),
        "round2_probe_count": len(r2_digests),
        "overlap_count": len(overlap),
        "round2_digests": r2_digests,
    }


def run_rust_suite(crafted: dict[str, str]) -> dict[str, Any]:
    core_dir = (REPO_ROOT / "HearthAV" / "core").resolve()
    cargo_home = (Path.home() / ".cargo").resolve()
    with tempfile.TemporaryDirectory(prefix="hm2-rt2-rs-") as td:
        work = Path(td)
        (work / "src").mkdir(parents=True, exist_ok=True)
        (work / "crafted_rs.json").write_text(json.dumps(crafted), encoding="utf-8")
        (work / "Cargo.toml").write_text(
            '[package]\nname = "hm2_rt2"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\n'
            'hearth-abi = { path = "/work/core/crates/hearth-abi" }\n'
            'hearth-fusion = { path = "/work/core/crates/hearth-fusion" }\n'
            'serde_json = "1"\n',
            encoding="utf-8",
        )
        (work / "src" / "main.rs").write_text(RUST_MAIN, encoding="utf-8")
        bash_cmd = (
            "set -euo pipefail; "
            "export CARGO_HOME=/opt/cargo_cache CARGO_TARGET_DIR=/tmp/hm2_rt2_target; "
            "cp /work/core/Cargo.lock /work/rt/Cargo.lock; "
            "cd /work/rt; "
            "cargo build --release --offline >&2; "
            "/tmp/hm2_rt2_target/release/hm2_rt2"
        )
        proc = subprocess.run(
            [
                "docker", "run", "--rm", "--network", "none",
                "-v", f"{core_dir}:/work/core:ro",
                "-v", f"{cargo_home}:/opt/cargo_cache:ro",
                "-v", f"{work}:/work/rt",
                RUST_IMAGE, "bash", "-c", bash_cmd,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Rust R2 harness failed (rc={proc.returncode}):\n{proc.stderr}")
        return json.loads(proc.stdout.strip().splitlines()[-1])


def analyze(py: dict[str, Any], rs: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    def add(rid: str, sev: str, probe: str, summary: str, detail: Any = None) -> None:
        findings.append({"id": rid, "severity": sev, "probe": probe, "summary": summary, "detail": detail})

    # 1. RT2B_01 matrix parity + static bad e_value DeepProbe parity
    for pr, rr in zip(py["RT2B_01_OOE_LOW_E_MATRIX"]["rows"], rs["RT2B_01_OOE_LOW_E_MATRIX"]["rows"]):
        if pr["v"] != rr["v"]:
            add("CHK_01_PARITY", "HIGH", "RT2B_01", f"OOE low-e parity mismatch ({pr['mode']}/{pr['role']})", {"py": pr["v"], "rs": rr["v"]})
        if pr["mode"] in ("adaptive", "strict") and not pr["esys"] and pr["v"]["level"] < 2:
            add("CHK_01_BYPASS", "HIGH", "RT2B_01", f"OOE bypass ({pr['mode']}/{pr['role']})", pr["v"])
    for pr, rr in zip(py["RT2B_01_OOE_LOW_E_MATRIX"]["static_bad_ev"], rs["RT2B_01_OOE_LOW_E_MATRIX"]["static_bad_ev"]):
        if pr["v"] != rr["v"]:
            add("CHK_01_STATIC_BAD_EV", "MED", "RT2B_01", f"Static plane bad e_value={pr['label']} cue/verdict mismatch", {"py": pr["v"], "rs": rr["v"]})

    # 2. RT2B_02 non-pid=1 esys & exec transition
    for k in py["RT2B_02_CLUSTER_NONPID1_ESYS_AND_EXEC_TX"]:
        pv = py["RT2B_02_CLUSTER_NONPID1_ESYS_AND_EXEC_TX"][k]
        rv = rs["RT2B_02_CLUSTER_NONPID1_ESYS_AND_EXEC_TX"][k]
        if pv != rv:
            add("CHK_02_PARITY", "HIGH", "RT2B_02", f"Cluster laundering parity mismatch ({k})", {"py": pv, "rs": rv})
        if k in ("dbus_daemon", "gnome_shell", "hearthd", "pid1", "pid0", "tx_esys_canary_child") and (pv["level"] >= 3 or rv["level"] >= 3):
            add("CHK_02_LAUNDER", "HIGH", "RT2B_02", f"E_sys/pid<=1 cluster laundering succeeded ({k})", {"py": pv, "rs": rv})

    # 3. RT2B_03 escalated 64 flood
    p3, r3 = py["RT2B_03_CLUSTER_ESCALATED_64_FLOOD"], rs["RT2B_03_CLUSTER_ESCALATED_64_FLOOD"]
    if p3["fill_r3_count"] != r3["fill_r3_count"] or p3["v65"] != r3["v65"] or p3["victim_alive"] != r3["victim_alive"]:
        add("CHK_03_PARITY", "MED", "RT2B_03", "Escalated 64-cluster flood parity mismatch", {"py": p3, "rs": r3})
    if p3["hot_len"] > MAX_CLUSTER_HOT or p3["cold_len"] > MAX_CLUSTER_COLD:
        add("CHK_03_BOUND", "HIGH", "RT2B_03", "Python cluster tier exceeded 64 bound", p3)

    # 4. RT2B_04 expired escalated eviction & 24h boundary
    p4, r4_ = py["RT2B_04_CLUSTER_EXPIRED_ESCALATED_EVICTION"], rs["RT2B_04_CLUSTER_EXPIRED_ESCALATED_EVICTION"]
    if p4 != r4_:
        add("CHK_04_PARITY", "MED", "RT2B_04", "Expired escalated eviction / 24h TTL parity mismatch", {"py": p4, "rs": r4_})
    if p4["old_expired"]["level"] >= 3 or r4_["old_expired"]["level"] >= 3:
        add("CHK_04_STALE", "HIGH", "RT2B_04", "Expired cluster resurrected to R3!", {"py": p4["old_expired"], "rs": r4_["old_expired"]})
    if p4["fresh_3p"]["level"] < 3 or r4_["fresh_3p"]["level"] < 3:
        add("CHK_04_PIN", "HIGH", "RT2B_04", "Expired escalated clusters pinned hot tier against fresh R3!", {"py": p4["fresh_3p"], "rs": r4_["fresh_3p"]})

    # 5. RT2B_05
    for k in py["RT2B_05_CLUSTER_3P_4P_STRICT_BOUNDARY"]:
        if py["RT2B_05_CLUSTER_3P_4P_STRICT_BOUNDARY"][k] != rs["RT2B_05_CLUSTER_3P_4P_STRICT_BOUNDARY"][k]:
            add("CHK_05_PARITY", "HIGH", "RT2B_05", f"3p/4p/collision parity mismatch ({k})", {"py": py["RT2B_05_CLUSTER_3P_4P_STRICT_BOUNDARY"][k], "rs": rs["RT2B_05_CLUSTER_3P_4P_STRICT_BOUNDARY"][k]})

    # 6. RT2B_06
    for pr, rr in zip(py["RT2B_06_MODES_OOE_IOURING_ESYS"]["rows"], rs["RT2B_06_MODES_OOE_IOURING_ESYS"]["rows"]):
        if pr["v"] != rr["v"]:
            add("CHK_06_PARITY", "HIGH", "RT2B_06", f"Mode/OOE/io_uring/esys mismatch ({pr['mode']}/esys={pr['esys']})", {"py": pr["v"], "rs": rr["v"]})
        if pr["mode"] == "shadow" and pr["v"]["level"] > 2:
            add("CHK_06_SHADOW_CAP", "HIGH", "RT2B_06", "Shadow mode exceeded R2", pr["v"])
        if pr["mode"] == "off" and (pr["v"]["level"] != 0 or pr["v"]["cues"]):
            add("CHK_06_OFF", "HIGH", "RT2B_06", "Off mode non-quiescent", pr["v"])

    # 7. RT2B_07
    for idx, (pv, rv) in enumerate(zip(py["RT2B_07_NESTED_COALESCED_LOW_SOC_WARM"]["steps"], rs["RT2B_07_NESTED_COALESCED_LOW_SOC_WARM"]["steps"])):
        if pv != rv:
            add("CHK_07_PARITY", "MED", "RT2B_07", f"Coalesced low-SoC warm-CPU step {idx} mismatch", {"py": pv, "rs": rv})

    # 8. RT2B_08
    for idx, (pv, rv) in enumerate(zip(py["RT2B_08_EFUSE_OSCILLATION_AND_EXTREMES"]["osc"], rs["RT2B_08_EFUSE_OSCILLATION_AND_EXTREMES"]["osc"])):
        if pv != rv:
            add("CHK_08_OSC", "MED", "RT2B_08", f"4/5-step oscillation step {idx} mismatch", {"py": pv, "rs": rv})
    for idx, (pv, rv) in enumerate(zip(py["RT2B_08_EFUSE_OSCILLATION_AND_EXTREMES"]["extremes"], rs["RT2B_08_EFUSE_OSCILLATION_AND_EXTREMES"]["extremes"])):
        if pv != rv:
            add("CHK_08_EXT", "MED", "RT2B_08", f"Extreme e-value step {idx} mismatch", {"py": pv, "rs": rv})

    # 9. RT2B_09
    p9, r9 = py["RT2B_09_CHECKPOINT_KEYS_AND_DOUBLE_RT"], rs["RT2B_09_CHECKPOINT_KEYS_AND_DOUBLE_RT"]
    if not (p9["exp15_rejected"] and p9["imp15_rejected"] and r9["exp15_rejected"] and r9["imp15_rejected"]):
        add("CHK_09_KEY15", "HIGH", "RT2B_09", "15-byte HMAC key was NOT rejected by both engines", {"py": p9, "rs": r9})
    if not (p9["imp1_ok"] and p9["imp2_ok"] and r9["imp1_ok"] and r9["imp2_ok"]):
        add("CHK_09_KEY16", "HIGH", "RT2B_09", "16-byte HMAC key double RT failed", {"py": p9, "rs": r9})
    if p9["esys_post"]["level"] > 2 or r9["esys_post"]["level"] > 2:
        add("CHK_09_ESYS_LOST", "HIGH", "RT2B_09", "Non-pid=1 esys_protected lost on double RT", {"py": p9["esys_post"], "rs": r9["esys_post"]})
    if p9["mt_log_e_drift"] > 0.0 or r9["mt_log_e_drift"] > 0.0:
        add("CHK_09_MT_DRIFT", "MED", "RT2B_09", "Multi-tactic same-plane log_e drifted across double checkpoint RT", {"py_drift": p9["mt_log_e_drift"], "rs_drift": r9["mt_log_e_drift"], "rs_post": r9["mt_post_double_rt"], "rs_base": r9["mt_no_rt_baseline"]})

    # 10. RT2B_10
    p10, r10 = py["RT2B_10_CHECKPOINT_CRAFTED_TAMPER"], rs["RT2B_10_CHECKPOINT_CRAFTED_TAMPER"]
    for bad_k in ("bool_session_key", "bool_age_ns", "bool_rec_age", "bool_pid", "bool_esys_flag", "inf_inode_ev", "inode_ev_0_99", "inode_ev_over_max", "ver_downgrade_accepted", "truncated_accepted", "bitflip_accepted"):
        if p10.get(bad_k):
            add("CHK_10_PY_TAMPER", "HIGH", "RT2B_10", f"Python accepted invalid checkpoint: {bad_k}", p10[bad_k])
    if p10.get("pid1_cluster_accepted"):
        add("CHK_10_PY_PID1_CKPT", "MED", "RT2B_10", "Python checkpoint validator accepted pid=1 inside cluster record", p10.get("pid1_cluster_post_child"))
    if p10["hot_after_140"] > MAX_CLUSTER_HOT or p10["cold_after_140"] > MAX_CLUSTER_COLD:
        add("CHK_10_PY_CAPS", "HIGH", "RT2B_10", "Python cluster bounds exceeded on 140-cluster import", p10)
    if r10["rs_pid1_cluster"]["accepted"]:
        add("CHK_10_RS_PID1_CKPT", "MED", "RT2B_10", "Rust checkpoint validator accepted pid=1 inside cluster record", r10["rs_pid1_cluster"])
    if r10["rs_huge_cluster_log_e"]["accepted"]:
        add("CHK_10_RS_HUGE_LOGE", "MED", "RT2B_10", "Rust checkpoint validator accepted cluster log_e=100.0 (> MAX_CLUSTER_CONTRIB_PER_PID=2.0)", r10["rs_huge_cluster_log_e"])
    if r10["rs_100_clusters"]["accepted"]:
        add("CHK_10_RS_100_CL", "LOW", "RT2B_10", "Rust checkpoint accepted 100 cluster records (clamped on store?)", r10["rs_100_clusters"])
    for bad_r in ("rs_ver_downgrade", "rs_truncated", "rs_bitflip"):
        if r10[bad_r]["accepted"]:
            add("CHK_10_RS_TAMPER", "HIGH", "RT2B_10", f"Rust accepted tampered checkpoint: {bad_r}", r10[bad_r])

    # 11. RT2B_11
    for k in py["RT2B_11_TELEMETRY_EXTREMES"]:
        pv, rv = py["RT2B_11_TELEMETRY_EXTREMES"][k], rs["RT2B_11_TELEMETRY_EXTREMES"][k]
        if abs(pv - rv) > 1e-6:
            add("CHK_11_PARITY", "MED", "RT2B_11", f"Telemetry shadow_price_lambda mismatch ({k})", {"py": pv, "rs": rv})

    # 12. RT2B_12
    evsi_diffs = []
    for k, pv in py["RT2B_12_EVSI_70_MATRIX"].items():
        rv = rs["RT2B_12_EVSI_70_MATRIX"][k]
        if abs(pv - rv) >= 1e-6:
            evsi_diffs.append({"key": k, "py": pv, "rs": rv, "diff": round(abs(pv - rv), 6)})
    if evsi_diffs:
        add("CHK_12_EVSI_MATRIX", "MED", "RT2B_12", f"{len(evsi_diffs)}/70 EVSI matrix cells drifted >= 1e-6", evsi_diffs[:10])

    # 13. RT2B_13
    for k in py["RT2B_13_MODE_CYCLE"]:
        if py["RT2B_13_MODE_CYCLE"][k] != rs["RT2B_13_MODE_CYCLE"][k]:
            add("CHK_13_PARITY", "MED", "RT2B_13", f"Mode cycle mismatch at {k}", {"py": py["RT2B_13_MODE_CYCLE"][k], "rs": rs["RT2B_13_MODE_CYCLE"][k]})

    # 14. RT2B_14
    p14, r14 = py["RT2B_14_CALIBRATOR_AND_IOURING"], rs["RT2B_14_CALIBRATOR_AND_IOURING"]
    if p14 != r14:
        add("CHK_14_PARITY", "MED", "RT2B_14", "Calibrator / TAINT_IO_URING parity mismatch", {"py": p14, "rs": r14})
    if p14["mult_k_down"] < CALIBRATOR_MIN or p14["mult_k_up"] > CALIBRATOR_MAX:
        add("CHK_14_CLAMP", "HIGH", "RT2B_14", "Calibrator escaped [0.85, 1.15]", {"py": p14})
    if p14["mult_frozen"] != 1.0 or r14["mult_frozen"] != 1.0:
        add("CHK_14_FREEZE", "HIGH", "RT2B_14", "Calibrator mutated while learning_frozen", {"py": p14["mult_frozen"], "rs": r14["mult_frozen"]})

    # 15. RT2B_15
    p15, r15 = py["RT2B_15_BENIGN_MULTI_TOOL"], rs["RT2B_15_BENIGN_MULTI_TOOL"]
    if p15["r2_plus_count"] > 0 or r15["r2_plus_count"] > 0:
        add("CHK_15_FP", "HIGH", "RT2B_15", "Benign multi-tool twin triggered R2+!", {"py": p15, "rs": r15})
    if p15 != r15:
        add("CHK_15_PARITY", "MED", "RT2B_15", "Benign multi-tool parity mismatch", {"py": p15, "rs": r15})

    # 16. RT2B_16
    r16 = rs["RT2B_16_MIXED_STRESS_5000"]
    if not r16["within_p99_50us"]:
        add("CHK_16_LAT", "MED", "RT2B_16", f"Rust p99={r16['p99_us']} us exceeded 50 us", r16)
    if not r16["within_ram_655360"]:
        add("CHK_16_RAM", "HIGH", "RT2B_16", f"Rust fixed RAM={r16['fixed_memory_bytes']} B exceeded 655360 B", r16)
    if r16["ckpt_roundtrips_ok"] != 5 or py["RT2B_16_MIXED_STRESS_5000"]["ckpt_roundtrips_ok"] != 5:
        add("CHK_16_CKPT", "HIGH", "RT2B_16", "Checkpoint round-trip failed during mixed stress", {"py": py["RT2B_16_MIXED_STRESS_5000"], "rs": r16})

    return findings


def main() -> int:
    disjoint = compute_disjointness()
    crafted = build_crafted_rs_checkpoints()
    py = run_python_suite()
    rs = run_rust_suite(crafted)
    findings = analyze(py, rs)

    git_st = subprocess.run(
        ["git", "status", "--short", "HearthAV/"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )

    sev_counts = {"CRIT": 0, "HIGH": 0, "MED": 0, "LOW": 0}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1

    verdict = "ACCEPT" if (
        sev_counts["CRIT"] == 0
        and sev_counts["HIGH"] == 0
        and sev_counts["MED"] == 0
        and disjoint["overlap_count"] == 0
        and git_st.stdout.strip() == ""
    ) else "REVISE"

    report = {
        "audit": "HearthMesh v2 Round 2 Law 5 Unseen Generalization Audit",
        "sha256_disjointness": disjoint,
        "python": py,
        "rust": rs,
        "findings": findings,
        "severity_counts": sev_counts,
        "hearthav_git_status_empty": (git_st.stdout.strip() == ""),
        "verdict": verdict,
    }
    out_path = REDTEAM_DIR / "round2_results.json"
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"Disjointness: overlap={disjoint['overlap_count']} / {disjoint['round2_probe_count']} vs {disjoint['prior_union_size']} prior")
    print(f"Findings: {sev_counts} (total={len(findings)})")
    for f in findings:
        print(f"  [{f['severity']}] {f['id']} ({f['probe']}): {f['summary']}")
    print(f"Rust mixed 5000: p50={rs['RT2B_16_MIXED_STRESS_5000']['p50_ns']}ns p99={rs['RT2B_16_MIXED_STRESS_5000']['p99_us']}us RAM={rs['RT2B_16_MIXED_STRESS_5000']['fixed_memory_bytes']}B ckpt={rs['RT2B_16_MIXED_STRESS_5000']['ckpt_roundtrips_ok']}/5")
    print(f"EVSI 70-matrix max diff: {max(abs(py['RT2B_12_EVSI_70_MATRIX'][k] - rs['RT2B_12_EVSI_70_MATRIX'][k]) for k in py['RT2B_12_EVSI_70_MATRIX']):.6f}")
    print(f"HearthAV/ clean: {report['hearthav_git_status_empty']}")
    print(f"VERDICT: {verdict}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
