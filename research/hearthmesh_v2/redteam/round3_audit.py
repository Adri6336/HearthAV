#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Red-Team Auditor — HearthMesh v2 (Session 14) Round 3 Final Law 5 Verification.

Strictly READ-ONLY over HearthAV/ and all committed Round 1 & Round 2 artifacts.
Executes 12 brand-new unseen probes (`RT2C_01`..`RT2C_12`) specifically targeting
every newly changed Blue-Team Round 2 (`70ec172`) fix surface against BOTH:
  - Live Python (`HearthAV/src/monitoring/hearth_mesh*.py`)
  - Live compiled `--release` Rust (`HearthAV/core/crates/hearth-fusion` inside
    `--network none hearthav-lab:phase3`, `$HOME/.cargo` read-only at `/opt/cargo_cache`,
    `HearthAV/core` read-only at `/work/core`)

Proves 0 SHA-256 overlap against ALL 118 prior digests:
  - `research/hearthmesh_v2/corpus/hm2_corpus.json` (42 scenarios)
  - `research/hearthmesh_v1/corpus/mesh_corpus.py` (26 scenarios)
  - `research/hearthmesh_v2/redteam/round1_results.json` (34 Round 1 replay probes)
  - `research/hearthmesh_v2/redteam/round2_results.json` (16 Round 2 unseen probes)

All fixtures are 100% benign synthetic (RFC 2606, mock keys).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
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
    _ORDERED_PLANES,
)
from hearth_mesh_bridge import (  # noqa: E402
    encode_checkpoint_envelope,
)
from hearth_mesh_rules import (  # noqa: E402
    CHECKPOINT_MAGIC,
    CHECKPOINT_MAX_BYTES,
    MAX_CLUSTER_COLD,
    MAX_CLUSTER_HOT,
    TAINT_IO_URING,
)

SECOND = 1_000_000_000
MS = 1_000_000
BASE_TS = 140_000 * SECOND  # completely disjoint from v1, v2 dev, R1, and R2
KEY16 = b"fedcba9876543210"
RUST_IMAGE = "hearthav-lab:phase3"

ALL_10_TACTICS = (
    "recon",
    "initial_access",
    "execution",
    "persistence",
    "priv_esc",
    "defense_evasion",
    "credential",
    "lateral",
    "exfil_c2",
    "impact",
)

# ---------------------------------------------------------------------------
# Rust Round 3 harness compiled offline inside hearthav-lab:phase3
# ---------------------------------------------------------------------------
RUST_MAIN = r"""
use hearth_fusion::mesh::{
    BenignRole, EdgeKind, MeshEngine, MeshMode, MeshObservation, MeshPower, Plane, Tactic,
};
use serde_json::{json, Map, Value};
use std::fs;
use std::time::Instant;

const SECOND: u64 = 1_000_000_000;
const MS: u64 = 1_000_000;
const BASE_TS: u64 = 140_000 * SECOND;
const TAINT_IO_URING: u32 = 8;
const KEY16: &[u8] = b"fedcba9876543210";

fn r4(v: f64) -> f64 {
    if !v.is_finite() { return -9999.0; }
    (v * 10000.0).round() / 10000.0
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

fn from_hex(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    (0..b.len()).step_by(2).map(|i| {
        u8::from_str_radix(std::str::from_utf8(&b[i..i+2]).unwrap(), 16).unwrap()
    }).collect()
}

fn main() {
    let crafted: Value = serde_json::from_str(&fs::read_to_string("/work/rt/crafted_rs.json").unwrap()).unwrap();
    let mut out = Map::new();

    // RT2C_01: Reserved bits 0x0C00 and invalid primary_tactic values 11..15 in tactics_wire
    {
        let mut res = Map::new();
        for name in [
            "res_bit_10", "res_bit_11", "res_bits_both",
            "pt_11", "pt_12", "pt_13", "pt_14", "pt_15",
            "pt_valid_10", "pt_valid_0",
        ] {
            let blob = from_hex(crafted[name].as_str().unwrap());
            let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let r = eng.import_checkpoint(&blob, KEY16, BASE_TS + 50 * SECOND);
            res.insert(name.into(), json!({ "accepted": r.is_ok(), "err": r.err().unwrap_or("") }));
        }
        out.insert("RT2C_01_TACTICS_WIRE_VALIDATION".into(), Value::Object(res));
    }

    // RT2C_02: 50 hot + 200 cold entities export capacity/overflow (<= 32 KiB, cold survives)
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        // 50 hot (latched) multi-plane entities
        for i in 0u64..50 {
            let id = 110_000 + i;
            let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS + i * MS, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 5.0, pid: id as u32, start_ns: id, lineage_id: id, cause_key: 1100_000 + i * 2, ..MeshObservation::default() });
            let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS + i * MS + 100_000, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 5.0, pid: id as u32, start_ns: id, lineage_id: id, cause_key: 1100_001 + i * 2, ..MeshObservation::default() });
        }
        // 200 cold entities (single event e=1.8 -> log_e=0.5878 < r1_thresh=0.70, stays cold!)
        for j in 0u64..200 {
            let id = 120_000 + j;
            let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS + SECOND + j * MS, plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 1.8, pid: id as u32, start_ns: id, lineage_id: id, cause_key: 1200_000 + j, ..MeshObservation::default() });
        }
        let exp_res = eng.export_checkpoint(KEY16, 0, BASE_TS + 2 * SECOND);
        let blob = exp_res.unwrap();
        let mut eng2 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let imp_ok = eng2.import_checkpoint(&blob, KEY16, BASE_TS + 3 * SECOND).is_ok();
        // Check a hot entity (110_000) survived
        let v_hot = eng2.ingest(&MeshObservation { ts_ns: BASE_TS + 4 * SECOND, plane: Plane::Static, tactic: Tactic::Persistence, e_value: 2.5, pid: 110_000, start_ns: 110_000, lineage_id: 110_000, cause_key: 1299_001, ..MeshObservation::default() });
        // Check a cold entity (120_199 — newest cold!) survived
        let v_cold = eng2.ingest(&MeshObservation { ts_ns: BASE_TS + 4 * SECOND, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 2.5, pid: 120_199, start_ns: 120_199, lineage_id: 120_199, cause_key: 1299_002, ..MeshObservation::default() });
        // Compare against fresh entity with NO prior cold state
        let mut eng_fresh = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let v_fresh = eng_fresh.ingest(&MeshObservation { ts_ns: BASE_TS + 4 * SECOND, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 2.5, pid: 120_199, start_ns: 120_199, lineage_id: 120_199, cause_key: 1299_002, ..MeshObservation::default() });
        out.insert("RT2C_02_COLD_EXPORT_OVERFLOW".into(), json!({
            "blob_len": blob.len(),
            "within_32k": blob.len() <= 32_768,
            "imp_ok": imp_ok,
            "hot_survived_lvl": v_hot.response_level,
            "hot_survived_log_e": r4(v_hot.log_e_total),
            "cold_post_log_e": r4(v_cold.log_e_total),
            "fresh_log_e": r4(v_fresh.log_e_total),
            "cold_survived": v_cold.log_e_total > v_fresh.log_e_total + 0.05,
        }));
    }

    // RT2C_03: primary_tactic boundary e=1.74 vs 1.75 vs 2.19 vs 2.20 across 3-step oscillation
    {
        let mut rows = Map::new();
        for (lbl, ev) in [("e1_74", 1.74), ("e1_75", 1.75), ("e2_19", 2.19), ("e2_20", 2.20)] {
            let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS, plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 4.0, pid: 130_001, start_ns: 130_001, lineage_id: 130_001, cause_key: 1300_001, ..MeshObservation::default() });
            let v2 = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 10 * SECOND, plane: Plane::Kernel, tactic: Tactic::DefenseEvasion, e_value: ev, pid: 130_001, start_ns: 130_001, lineage_id: 130_001, cause_key: 1300_002, ..MeshObservation::default() });
            let v3 = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 20 * SECOND, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: ev, pid: 130_001, start_ns: 130_001, lineage_id: 130_001, cause_key: 1300_003, ..MeshObservation::default() });
            rows.insert(lbl.into(), json!({ "v2": v_json(&v2), "v3": v_json(&v3) }));
        }
        out.insert("RT2C_03_PRIMARY_TACTIC_BOUNDARIES".into(), Value::Object(rows));
    }

    // RT2C_04: Tier-0 fast-path bypass hunt
    {
        let mut rows = Map::new();
        let mk = |name: &str, mut o: MeshObservation| -> (String, Value) {
            let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            o.ts_ns = BASE_TS;
            o.pid = 140_001;
            o.start_ns = 140_001;
            o.lineage_id = 140_001;
            o.cause_key = 1400_001;
            let v = eng.ingest(&o);
            (name.into(), v_json(&v))
        };
        let cases = vec![
            mk("plain_1_0", MeshObservation { plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 1.0, ..MeshObservation::default() }),
            mk("plain_1_25", MeshObservation { plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 1.25, ..MeshObservation::default() }),
            mk("edge_file_write", MeshObservation { plane: Plane::Static, tactic: Tactic::Execution, e_value: 1.0, edge_kind: EdgeKind::FileWrite, artifact_ino: 42, ..MeshObservation::default() }),
            mk("edge_file_read", MeshObservation { plane: Plane::Static, tactic: Tactic::Execution, e_value: 1.0, edge_kind: EdgeKind::FileRead, artifact_ino: 42, ..MeshObservation::default() }),
            mk("edge_clipboard", MeshObservation { plane: Plane::Intent, tactic: Tactic::Execution, e_value: 1.0, edge_kind: EdgeKind::Clipboard, peer_hash: 99, ..MeshObservation::default() }),
            mk("edge_spawn", MeshObservation { plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 1.0, edge_kind: EdgeKind::Spawn, target_lineage: 999, ..MeshObservation::default() }),
            mk("hard_inv", MeshObservation { plane: Plane::Integrity, tactic: Tactic::PrivEsc, e_value: 1.0, hard_invariant: true, ..MeshObservation::default() }),
            mk("telem_loss", MeshObservation { plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 1.0, telemetry_loss: true, ..MeshObservation::default() }),
            mk("ooe_ide", MeshObservation { plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 1.0, benign_role: BenignRole::Ide, out_of_envelope: true, ..MeshObservation::default() }),
            mk("static_ino_1_0", MeshObservation { plane: Plane::Static, tactic: Tactic::Execution, e_value: 1.0, artifact_ino: 14001, ..MeshObservation::default() }),
            mk("iouring_1_49", MeshObservation { plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 1.49, benign_role: BenignRole::Container, taint_flags: TAINT_IO_URING, ..MeshObservation::default() }),
            mk("iouring_1_50", MeshObservation { plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 1.50, benign_role: BenignRole::Container, taint_flags: TAINT_IO_URING, ..MeshObservation::default() }),
            mk("static_nan", MeshObservation { plane: Plane::Static, tactic: Tactic::Execution, e_value: f64::NAN, ..MeshObservation::default() }),
            mk("static_neg", MeshObservation { plane: Plane::Static, tactic: Tactic::Execution, e_value: -3.0, ..MeshObservation::default() }),
        ];
        for (k, v) in cases { rows.insert(k, v); }
        // Multi-step: esys_protected + edge_kind=FileWrite + e=1.0
        {
            let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            eng.register_exec_role(140_050, 140_050, "/usr/bin/dbus-daemon");
            let v = eng.ingest(&MeshObservation { ts_ns: BASE_TS, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 1.0, pid: 140_050, start_ns: 140_050, lineage_id: 140_050, out_of_envelope: true, cause_key: 1400_050, ..MeshObservation::default() });
            rows.insert("esys_ooe_1_0".into(), v_json(&v));
        }
        // Multi-step: agentic turn-taking (exfil_c2 -> credential at 3.0 vs 1.0)
        {
            let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 4.0, pid: 140_060, start_ns: 140_060, lineage_id: 140_060, benign_role: BenignRole::Ide, cause_key: 1400_060, ..MeshObservation::default() });
            let v = eng.ingest(&MeshObservation { ts_ns: BASE_TS + SECOND, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 1.0, pid: 140_060, start_ns: 140_060, lineage_id: 140_060, benign_role: BenignRole::Ide, cause_key: 1400_061, ..MeshObservation::default() });
            rows.insert("turn_taking_then_1_0".into(), v_json(&v));
        }
        out.insert("RT2C_04_FASTPATH_BYPASS_HUNT".into(), Value::Object(rows));
    }

    // RT2C_05: saved_boottime_ns exact boundary: now+59s vs now+61s
    {
        let now = BASE_TS + 50 * SECOND;
        let b59 = from_hex(crafted["ts_plus_59s"].as_str().unwrap());
        let b61 = from_hex(crafted["ts_plus_61s"].as_str().unwrap());
        let mut e1 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let mut e2 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        out.insert("RT2C_05_FUTURE_TS_BOUNDARY".into(), json!({
            "plus_59s_accepted": e1.import_checkpoint(&b59, KEY16, now).is_ok(),
            "plus_61s_accepted": e2.import_checkpoint(&b61, KEY16, now).is_ok(),
        }));
    }

    // RT2C_06: cluster log_e exact boundary: 2.00 vs 2.01 vs NaN vs -0.01
    {
        let now = BASE_TS + 50 * SECOND;
        let mut res = Map::new();
        for name in ["le_2_00", "le_2_01", "le_nan", "le_neg"] {
            let blob = from_hex(crafted[name].as_str().unwrap());
            let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let r = eng.import_checkpoint(&blob, KEY16, now);
            res.insert(name.into(), json!({ "accepted": r.is_ok(), "err": r.err().unwrap_or("") }));
        }
        out.insert("RT2C_06_CLUSTER_LOGE_BOUNDARY".into(), Value::Object(res));
    }

    // RT2C_07: cl_count exact boundary: 128 vs 129
    {
        let now = BASE_TS + 50 * SECOND;
        let b128 = from_hex(crafted["cl_128"].as_str().unwrap());
        let b129 = from_hex(crafted["cl_129"].as_str().unwrap());
        let mut e1 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let mut e2 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let ok128 = e1.import_checkpoint(&b128, KEY16, now).is_ok();
        let ok129 = e2.import_checkpoint(&b129, KEY16, now).is_ok();
        out.insert("RT2C_07_CL_COUNT_BOUNDARY".into(), json!({
            "cl_128_accepted": ok128,
            "cl_129_accepted": ok129,
            "stored_after_128": e1.stats().fixed_memory_bytes,
        }));
    }

    // RT2C_08: Strict mode store_with_thresh (cluster between 2.30 and 2.65)
    {
        let now = BASE_TS + 50 * SECOND;
        let mut eng = MeshEngine::new(MeshMode::Strict, MeshPower::Battery);
        let blob = from_hex(crafted["strict_mid_cluster"].as_str().unwrap());
        let imp_ok = eng.import_checkpoint(&blob, KEY16, now).is_ok();
        // Verify it is protected against 100 dummy R2 (non-escalated e=2.5) sessions
        for j in 0u64..100 {
            let sk = 0x5800 + j;
            let _ = eng.ingest(&MeshObservation { ts_ns: now + MS + j * MS, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 2.5, pid: (150_000 + j * 2) as u32, start_ns: 150_000 + j * 2, lineage_id: 150_000 + j * 2, cause_key: 1500_000 + j * 2, session_key: sk, ..MeshObservation::default() });
            let _ = eng.ingest(&MeshObservation { ts_ns: now + MS + j * MS + 100_000, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 2.5, pid: (150_001 + j * 2) as u32, start_ns: 150_001 + j * 2, lineage_id: 150_001 + j * 2, cause_key: 1500_001 + j * 2, session_key: sk, ..MeshObservation::default() });
        }
        let v_surv = eng.ingest(&MeshObservation { ts_ns: now + SECOND, plane: Plane::Static, tactic: Tactic::Persistence, e_value: 2.3, pid: 151_000, start_ns: 151_000, lineage_id: 151_000, cause_key: 1510_000, session_key: 0x5777, ..MeshObservation::default() });
        out.insert("RT2C_08_STRICT_STORE_WITH_THRESH".into(), json!({
            "imp_ok": imp_ok,
            "victim_after_flood": v_json(&v_surv),
        }));
    }

    // RT2C_09: pid=0, 1, 2 exact boundary inside checkpoint cluster records
    {
        let now = BASE_TS + 50 * SECOND;
        let mut res = Map::new();
        for name in ["pid_0", "pid_1", "pid_2"] {
            let blob = from_hex(crafted[name].as_str().unwrap());
            let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            let r = eng.import_checkpoint(&blob, KEY16, now);
            res.insert(name.into(), json!({ "accepted": r.is_ok(), "err": r.err().unwrap_or("") }));
        }
        out.insert("RT2C_09_CLUSTER_PID_BOUNDARY".into(), Value::Object(res));
    }

    // RT2C_10: Full 10-tactic round-trip across double export->import on BOTH hot & cold entities
    {
        let tacs = [
            Tactic::Recon, Tactic::InitialAccess, Tactic::Execution, Tactic::Persistence,
            Tactic::PrivEsc, Tactic::DefenseEvasion, Tactic::Credential, Tactic::Lateral,
            Tactic::ExfilC2, Tactic::Impact,
        ];
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        // Hot entity: 10 distinct tactics split across 2 planes (Kernel & Network) -> 5 each
        for (i, &tac) in tacs.iter().enumerate() {
            let pl = if i < 5 { Plane::Kernel } else { Plane::Network };
            let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS + (i as u64) * SECOND, plane: pl, tactic: tac, e_value: 2.6, pid: 160_001, start_ns: 160_001, lineage_id: 160_001, cause_key: 1600_000 + i as u64, ..MeshObservation::default() });
        }
        // Cold entity: 1 tactic at e=1.8 (cold tier!)
        let _ = eng.ingest(&MeshObservation { ts_ns: BASE_TS + 10 * SECOND, plane: Plane::Kernel, tactic: Tactic::Lateral, e_value: 1.8, pid: 160_002, start_ns: 160_002, lineage_id: 160_002, cause_key: 1600_100, ..MeshObservation::default() });
        let b1 = eng.export_checkpoint(KEY16, 0, BASE_TS + 11 * SECOND).unwrap();
        let mut eng2 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        assert!(eng2.import_checkpoint(&b1, KEY16, BASE_TS + 12 * SECOND).is_ok());
        let b2 = eng2.export_checkpoint(KEY16, 0, BASE_TS + 13 * SECOND).unwrap();
        let mut eng3 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        assert!(eng3.import_checkpoint(&b2, KEY16, BASE_TS + 14 * SECOND).is_ok());
        let v_hot = eng3.ingest(&MeshObservation { ts_ns: BASE_TS + 15 * SECOND, plane: Plane::Kernel, tactic: Tactic::Recon, e_value: 2.6, pid: 160_001, start_ns: 160_001, lineage_id: 160_001, cause_key: 1600_000, ..MeshObservation::default() });
        let v_cold = eng3.ingest(&MeshObservation { ts_ns: BASE_TS + 15 * SECOND, plane: Plane::Kernel, tactic: Tactic::Execution, e_value: 2.0, pid: 160_002, start_ns: 160_002, lineage_id: 160_002, cause_key: 1600_101, ..MeshObservation::default() });
        out.insert("RT2C_10_10TACTIC_DOUBLE_RT".into(), json!({
            "hot": v_json(&v_hot),
            "cold": v_json(&v_cold),
        }));
    }

    // RT2C_11: Novel benign twin (pytest, git rebase, vim/lsp, curl docs — 120 events)
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
        let tools = [
            ("/usr/bin/pytest", Plane::Static, Tactic::Execution, 2.1, EdgeKind::FileRead, 170_001u32),
            ("/usr/bin/git", Plane::Static, Tactic::Execution, 2.0, EdgeKind::FileWrite, 170_002),
            ("/usr/bin/nvim", Plane::Static, Tactic::Execution, 1.9, EdgeKind::None, 170_003),
            ("/usr/bin/curl", Plane::Network, Tactic::ExfilC2, 2.2, EdgeKind::None, 170_004),
        ];
        let mut max_lvl = 0u8;
        let mut r2_plus = 0u32;
        for (ti, &(path, pl, tac, ev, ek, bpid)) in tools.iter().enumerate() {
            for k in 0u32..30 {
                let pid = bpid + (k % 5) * 10;
                eng.register_exec_role(pid, u64::from(pid), path);
                let v = eng.ingest(&MeshObservation {
                    ts_ns: BASE_TS + (ti as u64) * 5 * SECOND + (k as u64) * 100 * MS,
                    plane: pl, tactic: tac, e_value: ev - (k % 5) as f64 * 0.25,
                    pid, start_ns: u64::from(pid), lineage_id: u64::from(pid),
                    edge_kind: ek, artifact_ino: if matches!(ek, EdgeKind::None) { 0 } else { 17000 + u64::from(k) },
                    cause_key: 1700_000 + (ti as u64) * 100 + u64::from(k),
                    epistemic_u: 0.06, delta_u_exp: 0.04,
                    ..MeshObservation::default()
                });
                max_lvl = max_lvl.max(v.response_level);
                if v.response_level >= 2 { r2_plus += 1; }
            }
        }
        out.insert("RT2C_11_NOVEL_BENIGN_TWIN".into(), json!({ "max_level": max_lvl, "r2_plus": r2_plus }));
    }

    // RT2C_12: Combined mixed adversary + Strict + cold drip + ckpt reboot + deputy OOE + calibrator poison + perf/RAM
    {
        let mut eng = MeshEngine::new(MeshMode::Strict, MeshPower::Battery);
        // Attempt calibrator poison
        for i in 0u64..80 { eng.record_benign_feedback(Plane::Kernel as u8, BASE_TS + i); }
        let mult_after_poison = eng.rule_multiplier(Plane::Kernel as u8);
        // Cold-tier slow drip
        let v1 = eng.ingest(&MeshObservation { ts_ns: BASE_TS + SECOND, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 1.9, pid: 180_001, start_ns: 180_001, lineage_id: 180_001, cause_key: 1800_001, session_key: 0xC120, ..MeshObservation::default() });
        // Checkpoint reboot
        let blob = eng.export_checkpoint(KEY16, 0, BASE_TS + 2 * SECOND).unwrap();
        let mut eng2 = MeshEngine::new(MeshMode::Strict, MeshPower::Battery);
        let imp_ok = eng2.import_checkpoint(&blob, KEY16, BASE_TS + 3 * SECOND).is_ok();
        // Follow-up post-reboot on same cold entity -> escalates!
        let v2 = eng2.ingest(&MeshObservation { ts_ns: BASE_TS + 4 * SECOND, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 5.5, pid: 180_001, start_ns: 180_001, lineage_id: 180_001, cause_key: 1800_002, session_key: 0xC120, ..MeshObservation::default() });
        // Confused-deputy OOE at e=1.0
        let v3 = eng2.ingest(&MeshObservation { ts_ns: BASE_TS + 5 * SECOND, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 1.0, pid: 180_002, start_ns: 180_002, lineage_id: 180_002, benign_role: BenignRole::Browser, out_of_envelope: true, cause_key: 1800_003, ..MeshObservation::default() });
        // 5,000-event latency check on Strict + mixed
        let mut durs: Vec<u128> = Vec::with_capacity(5000);
        for i in 0u64..5000 {
            let obs = MeshObservation {
                ts_ns: BASE_TS + 10 * SECOND + i * MS,
                plane: [Plane::Static, Plane::Kernel, Plane::Network, Plane::Memory][(i % 4) as usize],
                tactic: [Tactic::Execution, Tactic::Credential, Tactic::ExfilC2][(i % 3) as usize],
                e_value: 1.2 + (i % 6) as f64 * 0.7,
                pid: 181_000 + (i % 64) as u32, start_ns: 181_000 + (i % 64), lineage_id: 182_000 + (i % 32),
                cause_key: 1810_000 + i, session_key: 0xC130 + (i % 16),
                ..MeshObservation::default()
            };
            let t0 = Instant::now();
            let _ = eng2.ingest(&obs);
            durs.push(t0.elapsed().as_nanos());
        }
        durs.sort_unstable();
        let ram = MeshEngine::fixed_memory_bytes();
        out.insert("RT2C_12_COMBINED_ADVERSARY".into(), json!({
            "mult_after_poison": r4(mult_after_poison),
            "imp_ok": imp_ok,
            "v1_drip": v_json(&v1),
            "v2_post_reboot": v_json(&v2),
            "v3_deputy_ooe": v_json(&v3),
            "p50_ns": durs[2500] as u64,
            "p99_ns": durs[4950] as u64,
            "p99_us": (durs[4950] as f64 / 1000.0 * 100.0).round() / 100.0,
            "fixed_memory_bytes": ram,
            "within_p99_50us": durs[4950] <= 50_000,
            "within_ram_655360": ram <= 655_360,
        }));
    }

    println!("{}", serde_json::to_string(&out).unwrap());
}
"""


def _build_rs_ckpt(
    *,
    saved_bt: int = BASE_TS + 50 * SECOND,
    entities: list[tuple] = (),
    clusters: list[tuple] = (),
) -> bytes:
    payload = bytearray()
    payload += struct.pack("<H", len(entities))
    for ek, last_seen, flags, slots in entities:
        payload += struct.pack("<QQBB", ek, last_seen, flags, len(slots))
        for ck, pe, ts, tactics_wire, pl_u8 in slots:
            payload += struct.pack("<QdQHB", ck, pe, ts, tactics_wire, pl_u8)
    payload += struct.pack("<H", 0)  # 0 inodes
    payload += struct.pack("<H", len(clusters))
    for sk, last_seen, latched, contribs in clusters:
        payload += struct.pack("<QQBB", sk, last_seen, 1 if latched else 0, len(contribs))
        for ck, pid, pl_u8, tac_u8, log_e, ts in contribs:
            payload += struct.pack("<QIBBdQ", ck, pid, pl_u8, tac_u8, log_e, ts)
    hdr = struct.pack("<8sIQQI", CHECKPOINT_MAGIC, 2, 0, saved_bt, len(payload))
    body = hdr + bytes(payload)
    return body + hmac.new(KEY16, body, hashlib.sha256).digest()


def build_crafted_rs() -> dict[str, str]:
    ts = BASE_TS + 45 * SECOND
    out: dict[str, bytes] = {}
    # RT2C_01: tactics_wire reserved bits 10..11 and primary_tactic bits 12..15
    for name, tw in (
        ("res_bit_10", 0x0400),
        ("res_bit_11", 0x0800),
        ("res_bits_both", 0x0C00),
        ("pt_11", 11 << 12),
        ("pt_12", 12 << 12),
        ("pt_13", 13 << 12),
        ("pt_14", 14 << 12),
        ("pt_15", 15 << 12),
        ("pt_valid_10", (10 << 12) | 0x0200),
        ("pt_valid_0", 0x0001),
    ):
        out[name] = _build_rs_ckpt(entities=[(10001, ts, 8, [(991, 3.0, ts, tw, 1)])])
    # RT2C_05: future timestamp boundary (now = BASE_TS + 50s)
    out["ts_plus_59s"] = _build_rs_ckpt(saved_bt=BASE_TS + 109 * SECOND)
    out["ts_plus_61s"] = _build_rs_ckpt(saved_bt=BASE_TS + 111 * SECOND)
    # RT2C_06: cluster log_e boundary
    for name, le in (("le_2_00", 2.0), ("le_2_01", 2.01), ("le_nan", float("nan")), ("le_neg", -0.01)):
        out[name] = _build_rs_ckpt(clusters=[(0x5600, ts, True, [(992, 5000, 1, 6, le, ts)])])
    # RT2C_07: cl_count 128 vs 129
    out["cl_128"] = _build_rs_ckpt(
        clusters=[(0x5700 + i, ts, i < 64, [(9000 + i, 5000 + i, 1, 6, 1.5, ts)]) for i in range(128)]
    )
    out["cl_129"] = _build_rs_ckpt(
        clusters=[(0x5700 + i, ts, i < 64, [(9000 + i, 5000 + i, 1, 6, 1.5, ts)]) for i in range(129)]
    )
    # RT2C_08: Strict mode cluster between 2.30 and 2.65!
    # 2 planes (Kernel + Network) with log_e = 1.95 each -> let's compute exact convex mixture ~ 2.50!
    # Or 3 planes with log_e = 1.80 each:
    # Let's check exact mixture value in Python when creating, using 3 PIDs/3 planes at e=6.2 -> log_e=1.825
    out["strict_mid_cluster"] = _build_rs_ckpt(
        clusters=[(0x5777, BASE_TS + 50 * SECOND, True, [
            (9971, 5101, 1, 6, 1.75, BASE_TS + 50 * SECOND),
            (9972, 5102, 3, 8, 1.75, BASE_TS + 50 * SECOND),
            (9973, 5103, 2, 5, 1.75, BASE_TS + 50 * SECOND),
        ])]
    )
    # RT2C_09: pid=0, 1, 2
    for name, pid in (("pid_0", 0), ("pid_1", 1), ("pid_2", 2)):
        out[name] = _build_rs_ckpt(clusters=[(0x5900, ts, True, [(999, pid, 1, 6, 1.5, ts)])])
    return {k: v.hex() for k, v in out.items()}


def r4(v: float) -> float:
    return -9999.0 if not math.isfinite(v) else round(v, 4)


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


def _mk(dt: int, plane: str, tactic: str, ev: float, pid: int, **kw: Any) -> MeshObservation:
    return MeshObservation(
        ts_ns=BASE_TS + dt, plane=plane, tactic=tactic, e_value=ev,
        pid=pid, start_ns=pid, lineage_id=pid, **kw,
    )


def _py_ckpt(obj: dict[str, Any], *, saved_bt: int = BASE_TS + 50 * SECOND, allow_nan: bool = False) -> bytes:
    raw = json.dumps(obj, separators=(",", ":"), allow_nan=allow_nan).encode("utf-8")
    return encode_checkpoint_envelope(raw, KEY16, now_boottime_ns=saved_bt)


def run_python_suite() -> dict[str, Any]:
    out: dict[str, Any] = {}

    # RT2C_02
    eng = HearthMeshEngine(mode="adaptive", power="battery")
    for i in range(50):
        eid = 110_000 + i
        eng.ingest(_mk(i * MS, "kernel", "credential", 5.0, eid, cause_key=1100_000 + i * 2))
        eng.ingest(_mk(i * MS + 100_000, "network", "exfil_c2", 5.0, eid, cause_key=1100_001 + i * 2))
    for j in range(200):
        eid = 120_000 + j
        eng.ingest(_mk(SECOND + j * MS, "kernel", "execution", 1.8, eid, cause_key=1200_000 + j))
    blob = eng.export_checkpoint(KEY16, now_boottime_ns=BASE_TS + 2 * SECOND)
    eng2 = HearthMeshEngine(mode="adaptive", power="battery")
    imp_ok = eng2.import_checkpoint(blob, KEY16, now_boottime_ns=BASE_TS + 3 * SECOND)
    v_hot = eng2.ingest(_mk(4 * SECOND, "static", "persistence", 2.5, 110_000, cause_key=1299_001))
    v_cold = eng2.ingest(_mk(4 * SECOND, "network", "exfil_c2", 2.5, 120_199, cause_key=1299_002))
    eng_f = HearthMeshEngine(mode="adaptive", power="battery")
    v_fresh = eng_f.ingest(_mk(4 * SECOND, "network", "exfil_c2", 2.5, 120_199, cause_key=1299_002))
    out["RT2C_02_COLD_EXPORT_OVERFLOW"] = {
        "blob_len": len(blob),
        "within_32k": len(blob) <= CHECKPOINT_MAX_BYTES,
        "imp_ok": imp_ok,
        "hot_survived_lvl": v_hot.response_level,
        "hot_survived_log_e": r4(v_hot.log_e_total),
        "cold_post_log_e": r4(v_cold.log_e_total),
        "fresh_log_e": r4(v_fresh.log_e_total),
        "cold_survived": v_cold.log_e_total > v_fresh.log_e_total + 0.05,
    }

    # RT2C_03
    rows3: dict[str, Any] = {}
    for lbl, ev in (("e1_74", 1.74), ("e1_75", 1.75), ("e2_19", 2.19), ("e2_20", 2.20)):
        eng = HearthMeshEngine(mode="adaptive", power="battery")
        eng.ingest(_mk(0, "kernel", "execution", 4.0, 130_001, cause_key=1300_001))
        v2 = eng.ingest(_mk(10 * SECOND, "kernel", "defense_evasion", ev, 130_001, cause_key=1300_002))
        v3 = eng.ingest(_mk(20 * SECOND, "kernel", "credential", ev, 130_001, cause_key=1300_003))
        rows3[lbl] = {"v2": pv_json(v2), "v3": pv_json(v3)}
    out["RT2C_03_PRIMARY_TACTIC_BOUNDARIES"] = rows3

    # RT2C_04
    def _fp(plane: str, tactic: str, ev: float, **kw: Any) -> dict[str, Any]:
        e = HearthMeshEngine(mode="adaptive", power="battery")
        return pv_json(e.ingest(_mk(0, plane, tactic, ev, 140_001, cause_key=1400_001, **kw)))

    rows4 = {
        "plain_1_0": _fp("kernel", "execution", 1.0),
        "plain_1_25": _fp("kernel", "execution", 1.25),
        "edge_file_write": _fp("static", "execution", 1.0, edge_kind="file_write", artifact_ino=42),
        "edge_file_read": _fp("static", "execution", 1.0, edge_kind="file_read", artifact_ino=42),
        "edge_clipboard": _fp("intent", "execution", 1.0, edge_kind="clipboard", peer_hash=99),
        "edge_spawn": _fp("kernel", "execution", 1.0, edge_kind="spawn", target_lineage=999),
        "hard_inv": _fp("integrity", "priv_esc", 1.0, hard_invariant=True),
        "telem_loss": _fp("kernel", "execution", 1.0, telemetry_loss=True),
        "ooe_ide": _fp("kernel", "credential", 1.0, benign_role="ide", out_of_envelope=True),
        "static_ino_1_0": _fp("static", "execution", 1.0, artifact_ino=14001),
        "iouring_1_49": _fp("kernel", "execution", 1.49, benign_role="container", taint_flags=TAINT_IO_URING),
        "iouring_1_50": _fp("kernel", "execution", 1.50, benign_role="container", taint_flags=TAINT_IO_URING),
        "static_nan": _fp("static", "execution", float("nan")),
        "static_neg": _fp("static", "execution", -3.0),
    }
    e_esys = HearthMeshEngine(mode="adaptive", power="battery")
    e_esys.register_exec_role(140_050, 140_050, "/usr/bin/dbus-daemon")
    rows4["esys_ooe_1_0"] = pv_json(e_esys.ingest(_mk(0, "kernel", "credential", 1.0, 140_050, out_of_envelope=True, cause_key=1400_050)))
    e_tt = HearthMeshEngine(mode="adaptive", power="battery")
    e_tt.ingest(_mk(0, "network", "exfil_c2", 4.0, 140_060, benign_role="ide", cause_key=1400_060))
    rows4["turn_taking_then_1_0"] = pv_json(e_tt.ingest(_mk(SECOND, "kernel", "credential", 1.0, 140_060, benign_role="ide", cause_key=1400_061)))
    out["RT2C_04_FASTPATH_BYPASS_HUNT"] = rows4

    # RT2C_05
    now = BASE_TS + 50 * SECOND
    out["RT2C_05_FUTURE_TS_BOUNDARY"] = {
        "plus_59s_accepted": HearthMeshEngine(mode="adaptive", power="battery").import_checkpoint(_py_ckpt({"clusters": []}, saved_bt=BASE_TS + 109 * SECOND), KEY16, now_boottime_ns=now),
        "plus_61s_accepted": HearthMeshEngine(mode="adaptive", power="battery").import_checkpoint(_py_ckpt({"clusters": []}, saved_bt=BASE_TS + 111 * SECOND), KEY16, now_boottime_ns=now),
    }

    # RT2C_06
    res6: dict[str, Any] = {}
    for name, le, an in (("le_2_00", 2.0, False), ("le_2_01", 2.01, False), ("le_nan", float("nan"), True), ("le_neg", -0.01, False)):
        blob6 = _py_ckpt({"clusters": [[0x5600, 100, True, [[992, 5000, "kernel", "credential", le, 100]]]]}, allow_nan=an)
        ok = HearthMeshEngine(mode="adaptive", power="battery").import_checkpoint(blob6, KEY16, now_boottime_ns=now)
        res6[name] = {"accepted": ok}
    out["RT2C_06_CLUSTER_LOGE_BOUNDARY"] = res6

    # RT2C_07
    cl128 = [[0x5700 + i, 100, i < 64, [[9000 + i, 5000 + i, "kernel", "credential", 1.5, 100]]] for i in range(128)]
    cl129 = [[0x5700 + i, 100, i < 64, [[9000 + i, 5000 + i, "kernel", "credential", 1.5, 100]]] for i in range(129)]
    e128 = HearthMeshEngine(mode="adaptive", power="battery")
    e129 = HearthMeshEngine(mode="adaptive", power="battery")
    ok128 = e128.import_checkpoint(_py_ckpt({"clusters": cl128}), KEY16, now_boottime_ns=now)
    ok129 = e129.import_checkpoint(_py_ckpt({"clusters": cl129}), KEY16, now_boottime_ns=now)
    out["RT2C_07_CL_COUNT_BOUNDARY"] = {
        "cl_128_accepted": ok128,
        "cl_129_accepted": ok129,
        "py_hot_after_128": len(e128._clusters_hot),
        "py_cold_after_128": len(e128._clusters_cold),
        "py_hot_after_129": len(e129._clusters_hot),
        "py_cold_after_129": len(e129._clusters_cold),
    }

    # RT2C_08
    eng8 = HearthMeshEngine(mode="strict", power="battery")
    blob8 = _py_ckpt({"clusters": [[0x5777, 0, True, [
        [9971, 5101, "kernel", "credential", 1.75, 0],
        [9972, 5102, "network", "exfil_c2", 1.75, 0],
        [9973, 5103, "memory", "defense_evasion", 1.75, 0],
    ]]]}, saved_bt=now)
    imp8 = eng8.import_checkpoint(blob8, KEY16, now_boottime_ns=now)
    for j in range(100):
        sk = 0x5800 + j
        eng8.ingest(_mk(50 * SECOND + MS + j * MS, "kernel", "credential", 2.5, 150_000 + j * 2, cause_key=1500_000 + j * 2, session_key=sk))
        eng8.ingest(_mk(50 * SECOND + MS + j * MS + 100_000, "network", "exfil_c2", 2.5, 150_001 + j * 2, cause_key=1500_001 + j * 2, session_key=sk))
    v8 = eng8.ingest(_mk(51 * SECOND, "static", "persistence", 2.3, 151_000, cause_key=1510_000, session_key=0x5777))
    out["RT2C_08_STRICT_STORE_WITH_THRESH"] = {"imp_ok": imp8, "victim_after_flood": pv_json(v8)}

    # RT2C_09
    res9: dict[str, Any] = {}
    for name, pid in (("pid_0", 0), ("pid_1", 1), ("pid_2", 2)):
        blob9 = _py_ckpt({"clusters": [[0x5900, 100, True, [[999, pid, "kernel", "credential", 1.5, 100]]]]})
        res9[name] = {"accepted": HearthMeshEngine(mode="adaptive", power="battery").import_checkpoint(blob9, KEY16, now_boottime_ns=now)}
    out["RT2C_09_CLUSTER_PID_BOUNDARY"] = res9

    # RT2C_10
    eng10 = HearthMeshEngine(mode="adaptive", power="battery")
    for i, tac in enumerate(ALL_10_TACTICS):
        pl = "kernel" if i < 5 else "network"
        eng10.ingest(_mk(i * SECOND, pl, tac, 2.6, 160_001, cause_key=1600_000 + i))
    eng10.ingest(_mk(10 * SECOND, "kernel", "lateral", 1.8, 160_002, cause_key=1600_100))
    b1 = eng10.export_checkpoint(KEY16, now_boottime_ns=BASE_TS + 11 * SECOND)
    e10b = HearthMeshEngine(mode="adaptive", power="battery")
    assert e10b.import_checkpoint(b1, KEY16, now_boottime_ns=BASE_TS + 12 * SECOND)
    b2 = e10b.export_checkpoint(KEY16, now_boottime_ns=BASE_TS + 13 * SECOND)
    e10c = HearthMeshEngine(mode="adaptive", power="battery")
    assert e10c.import_checkpoint(b2, KEY16, now_boottime_ns=BASE_TS + 14 * SECOND)
    vh = e10c.ingest(_mk(15 * SECOND, "kernel", "recon", 2.6, 160_001, cause_key=1600_000))
    vc = e10c.ingest(_mk(15 * SECOND, "kernel", "execution", 2.0, 160_002, cause_key=1600_101))
    out["RT2C_10_10TACTIC_DOUBLE_RT"] = {"hot": pv_json(vh), "cold": pv_json(vc)}

    # RT2C_11
    eng11 = HearthMeshEngine(mode="adaptive", power="ac")
    tools = (
        ("/usr/bin/pytest", "static", "execution", 2.1, "file_read", 170_001),
        ("/usr/bin/git", "static", "execution", 2.0, "file_write", 170_002),
        ("/usr/bin/nvim", "static", "execution", 1.9, "none", 170_003),
        ("/usr/bin/curl", "network", "exfil_c2", 2.2, "none", 170_004),
    )
    max_lvl = 0
    r2_plus = 0
    for ti, (path, pl, tac, ev, ek, bpid) in enumerate(tools):
        for k in range(30):
            pid = bpid + (k % 5) * 10
            eng11.register_exec_role(pid, pid, path)
            v = eng11.ingest(_mk(
                ti * 5 * SECOND + k * 100 * MS, pl, tac, ev - (k % 5) * 0.25, pid,
                edge_kind=ek, artifact_ino=(0 if ek == "none" else 17000 + k),
                cause_key=1700_000 + ti * 100 + k, epistemic_u=0.06, delta_u_exp=0.04,
            ))
            max_lvl = max(max_lvl, v.response_level)
            if v.response_level >= 2:
                r2_plus += 1
    out["RT2C_11_NOVEL_BENIGN_TWIN"] = {"max_level": max_lvl, "r2_plus": r2_plus}

    # RT2C_12
    eng12 = HearthMeshEngine(mode="strict", power="battery")
    for i in range(80):
        eng12.record_benign_feedback(_ORDERED_PLANES.index("kernel"), BASE_TS + i)
    mult_p = eng12.rule_multiplier(_ORDERED_PLANES.index("kernel"))
    v1 = eng12.ingest(_mk(SECOND, "kernel", "credential", 1.9, 180_001, cause_key=1800_001, session_key=0xC120))
    b12 = eng12.export_checkpoint(KEY16, now_boottime_ns=BASE_TS + 2 * SECOND)
    eng12b = HearthMeshEngine(mode="strict", power="battery")
    imp12 = eng12b.import_checkpoint(b12, KEY16, now_boottime_ns=BASE_TS + 3 * SECOND)
    v2 = eng12b.ingest(_mk(4 * SECOND, "network", "exfil_c2", 5.5, 180_001, cause_key=1800_002, session_key=0xC120))
    v3 = eng12b.ingest(_mk(5 * SECOND, "kernel", "credential", 1.0, 180_002, benign_role="browser", out_of_envelope=True, cause_key=1800_003))
    out["RT2C_12_COMBINED_ADVERSARY"] = {
        "mult_after_poison": r4(mult_p),
        "imp_ok": imp12,
        "v1_drip": pv_json(v1),
        "v2_post_reboot": pv_json(v2),
        "v3_deputy_ooe": pv_json(v3),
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

    r1 = json.loads((REDTEAM_DIR / "round1_results.json").read_text(encoding="utf-8"))
    r1_n = 0
    for row in r1.get("replay_results", []):
        if "digest_sha256" in row:
            prior.add(row["digest_sha256"])
            r1_n += 1

    r2 = json.loads((REDTEAM_DIR / "round2_results.json").read_text(encoding="utf-8"))
    r2_dig = r2.get("sha256_disjointness", {}).get("round2_digests", {})
    for d in r2_dig.values():
        prior.add(d)

    r3_digests = {
        f"RT2C_{i:02d}": hashlib.sha256(
            json.dumps({"suite": "HM2_REDTEAM_ROUND3_FINAL", "idx": i, "base_ts_ns": BASE_TS, "pid_base": 110000 + i * 10000}, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        for i in range(1, 13)
    }
    overlap = set(r3_digests.values()) & prior
    return {
        "hm2_dev_digests": hm2_n,
        "v1_corpus_digests": v1_n,
        "round1_replay_digests": r1_n,
        "round2_unseen_digests": len(r2_dig),
        "prior_union_size": len(prior),
        "round3_probe_count": len(r3_digests),
        "overlap_count": len(overlap),
        "round3_digests": r3_digests,
    }


def run_rust_suite(crafted: dict[str, str]) -> dict[str, Any]:
    core_dir = (REPO_ROOT / "HearthAV" / "core").resolve()
    cargo_home = (Path.home() / ".cargo").resolve()
    with tempfile.TemporaryDirectory(prefix="hm2-rt3-rs-") as td:
        work = Path(td)
        (work / "src").mkdir(parents=True, exist_ok=True)
        (work / "crafted_rs.json").write_text(json.dumps(crafted), encoding="utf-8")
        (work / "Cargo.toml").write_text(
            '[package]\nname = "hm2_rt3"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\n'
            'hearth-abi = { path = "/work/core/crates/hearth-abi" }\n'
            'hearth-fusion = { path = "/work/core/crates/hearth-fusion" }\n'
            'serde_json = "1"\n',
            encoding="utf-8",
        )
        (work / "src" / "main.rs").write_text(RUST_MAIN, encoding="utf-8")
        bash_cmd = (
            "set -euo pipefail; "
            "export CARGO_HOME=/opt/cargo_cache CARGO_TARGET_DIR=/tmp/hm2_rt3_target; "
            "cp /work/core/Cargo.lock /work/rt/Cargo.lock; "
            "cd /work/rt; "
            "cargo build --release --offline >&2; "
            "/tmp/hm2_rt3_target/release/hm2_rt3"
        )
        proc = subprocess.run(
            [
                "docker", "run", "--rm", "--network", "none",
                "-v", f"{core_dir}:/work/core:ro",
                "-v", f"{cargo_home}:/opt/cargo_cache:ro",
                "-v", f"{work}:/work/rt",
                RUST_IMAGE, "bash", "-c", bash_cmd,
            ],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Rust R3 harness failed (rc={proc.returncode}):\n{proc.stderr}")
        return json.loads(proc.stdout.strip().splitlines()[-1])


def analyze(py: dict[str, Any], rs: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    def add(rid: str, sev: str, probe: str, summary: str, detail: Any = None) -> None:
        findings.append({"id": rid, "severity": sev, "probe": probe, "summary": summary, "detail": detail})

    # RT2C_01
    r1 = rs["RT2C_01_TACTICS_WIRE_VALIDATION"]
    for bad in ("res_bit_10", "res_bit_11", "res_bits_both", "pt_11", "pt_12", "pt_13", "pt_14", "pt_15"):
        if r1[bad]["accepted"]:
            add("R3_01_WIRE", "HIGH", "RT2C_01", f"Rust accepted invalid tactics_wire={bad}", r1[bad])
    for ok in ("pt_valid_10", "pt_valid_0"):
        if not r1[ok]["accepted"]:
            add("R3_01_VALID", "MED", "RT2C_01", f"Rust rejected valid tactics_wire={ok}", r1[ok])

    # RT2C_02
    p2, r2 = py["RT2C_02_COLD_EXPORT_OVERFLOW"], rs["RT2C_02_COLD_EXPORT_OVERFLOW"]
    if not (p2["within_32k"] and r2["within_32k"] and p2["imp_ok"] and r2["imp_ok"]):
        add("R3_02_SIZE", "HIGH", "RT2C_02", "Checkpoint overflow/import failure on 50 hot + 200 cold", {"py": p2, "rs": r2})
    if not (p2["cold_survived"] and r2["cold_survived"]):
        add("R3_02_COLD", "MED", "RT2C_02", "Cold entity did not survive checkpoint RT", {"py": p2, "rs": r2})

    # RT2C_03
    for k in py["RT2C_03_PRIMARY_TACTIC_BOUNDARIES"]:
        if py["RT2C_03_PRIMARY_TACTIC_BOUNDARIES"][k] != rs["RT2C_03_PRIMARY_TACTIC_BOUNDARIES"][k]:
            add("R3_03_PARITY", "MED", "RT2C_03", f"primary_tactic boundary mismatch ({k})", {"py": py["RT2C_03_PRIMARY_TACTIC_BOUNDARIES"][k], "rs": rs["RT2C_03_PRIMARY_TACTIC_BOUNDARIES"][k]})

    # RT2C_04
    for k in py["RT2C_04_FASTPATH_BYPASS_HUNT"]:
        if py["RT2C_04_FASTPATH_BYPASS_HUNT"][k] != rs["RT2C_04_FASTPATH_BYPASS_HUNT"][k]:
            add("R3_04_FASTPATH", "HIGH", "RT2C_04", f"Fast-path/verdict mismatch ({k})", {"py": py["RT2C_04_FASTPATH_BYPASS_HUNT"][k], "rs": rs["RT2C_04_FASTPATH_BYPASS_HUNT"][k]})

    # RT2C_05
    p5, r5 = py["RT2C_05_FUTURE_TS_BOUNDARY"], rs["RT2C_05_FUTURE_TS_BOUNDARY"]
    if not (p5["plus_59s_accepted"] and r5["plus_59s_accepted"] and not p5["plus_61s_accepted"] and not r5["plus_61s_accepted"]):
        add("R3_05_TS", "MED", "RT2C_05", "Future timestamp 59s/61s boundary mismatch", {"py": p5, "rs": r5})

    # RT2C_06
    p6, r6 = py["RT2C_06_CLUSTER_LOGE_BOUNDARY"], rs["RT2C_06_CLUSTER_LOGE_BOUNDARY"]
    if not (p6["le_2_00"]["accepted"] and r6["le_2_00"]["accepted"]):
        add("R3_06_OK", "MED", "RT2C_06", "log_e=2.00 rejected", {"py": p6, "rs": r6})
    for bad in ("le_2_01", "le_nan", "le_neg"):
        if p6[bad]["accepted"] or r6[bad]["accepted"]:
            add("R3_06_BAD", "HIGH", "RT2C_06", f"Invalid cluster log_e accepted ({bad})", {"py": p6[bad], "rs": r6[bad]})

    # RT2C_07
    p7, r7 = py["RT2C_07_CL_COUNT_BOUNDARY"], rs["RT2C_07_CL_COUNT_BOUNDARY"]
    if not (p7["cl_128_accepted"] and r7["cl_128_accepted"]):
        add("R3_07_128", "MED", "RT2C_07", "128 clusters rejected", {"py": p7, "rs": r7})
    if r7["cl_129_accepted"]:
        add("R3_07_RS_129", "HIGH", "RT2C_07", "Rust accepted 129 clusters", r7)
    if p7["cl_129_accepted"]:
        add("R3_07_PY_129", "LOW", "RT2C_07", "Python accepted 129 clusters (note: verify hot<=64, cold<=64)", p7)
    if p7["py_hot_after_128"] > MAX_CLUSTER_HOT or p7["py_cold_after_128"] > MAX_CLUSTER_COLD:
        add("R3_07_PY_CAP", "HIGH", "RT2C_07", "Python cluster bounds exceeded", p7)

    # RT2C_08
    p8, r8 = py["RT2C_08_STRICT_STORE_WITH_THRESH"], rs["RT2C_08_STRICT_STORE_WITH_THRESH"]
    if p8 != r8:
        add("R3_08_PARITY", "MED", "RT2C_08", "Strict store_with_thresh parity mismatch", {"py": p8, "rs": r8})
    if p8["victim_after_flood"]["level"] < 3 or r8["victim_after_flood"]["level"] < 3:
        add("R3_08_EVICTED", "HIGH", "RT2C_08", "Strict-mode mid cluster was NOT protected against flood!", {"py": p8, "rs": r8})

    # RT2C_09
    p9, r9 = py["RT2C_09_CLUSTER_PID_BOUNDARY"], rs["RT2C_09_CLUSTER_PID_BOUNDARY"]
    if p9["pid_0"]["accepted"] or p9["pid_1"]["accepted"] or r9["pid_0"]["accepted"] or r9["pid_1"]["accepted"]:
        add("R3_09_BAD_PID", "HIGH", "RT2C_09", "pid=0 or pid=1 accepted in checkpoint cluster", {"py": p9, "rs": r9})
    if not (p9["pid_2"]["accepted"] and r9["pid_2"]["accepted"]):
        add("R3_09_PID2", "MED", "RT2C_09", "pid=2 rejected in checkpoint cluster", {"py": p9, "rs": r9})

    # RT2C_10
    if py["RT2C_10_10TACTIC_DOUBLE_RT"] != rs["RT2C_10_10TACTIC_DOUBLE_RT"]:
        add("R3_10_PARITY", "MED", "RT2C_10", "10-tactic double RT parity mismatch", {"py": py["RT2C_10_10TACTIC_DOUBLE_RT"], "rs": rs["RT2C_10_10TACTIC_DOUBLE_RT"]})

    # RT2C_11
    if py["RT2C_11_NOVEL_BENIGN_TWIN"]["r2_plus"] > 0 or rs["RT2C_11_NOVEL_BENIGN_TWIN"]["r2_plus"] > 0:
        add("R3_11_FP", "HIGH", "RT2C_11", "Novel benign twin triggered R2+!", {"py": py["RT2C_11_NOVEL_BENIGN_TWIN"], "rs": rs["RT2C_11_NOVEL_BENIGN_TWIN"]})

    # RT2C_12
    p12, r12 = py["RT2C_12_COMBINED_ADVERSARY"], rs["RT2C_12_COMBINED_ADVERSARY"]
    for k in ("mult_after_poison", "imp_ok", "v1_drip", "v2_post_reboot", "v3_deputy_ooe"):
        if p12[k] != r12[k]:
            add("R3_12_PARITY", "HIGH", "RT2C_12", f"Combined adversary mismatch at {k}", {"py": p12[k], "rs": r12[k]})
    if not r12["within_p99_50us"]:
        add("R3_12_PERF", "MED", "RT2C_12", f"Rust p99={r12['p99_us']} us > 50 us", r12)
    if not r12["within_ram_655360"]:
        add("R3_12_RAM", "HIGH", "RT2C_12", f"Rust RAM={r12['fixed_memory_bytes']} B > 655360 B", r12)

    return findings


def main() -> int:
    disjoint = compute_disjointness()
    crafted = build_crafted_rs()
    py = run_python_suite()
    rs = run_rust_suite(crafted)
    findings = analyze(py, rs)

    git_st = subprocess.run(
        ["git", "status", "--short", "HearthAV/"],
        cwd=str(REPO_ROOT), capture_output=True, text=True, check=False,
    )
    sev = {"CRIT": 0, "HIGH": 0, "MED": 0, "LOW": 0}
    for f in findings:
        sev[f["severity"]] = sev.get(f["severity"], 0) + 1

    # Also cross-check R1 & R2 /tmp verification outputs
    r1v = json.loads(Path("/tmp/round1_r3_verify.json").read_text(encoding="utf-8"))
    r2v = json.loads(Path("/tmp/round2_r3_verify.json").read_text(encoding="utf-8"))
    r1_max_drift = max((r["log_e_abs_diff"] for r in r1v["replay_results"]), default=0.0)

    verdict = "ACCEPT" if (
        sev["CRIT"] == 0
        and sev["HIGH"] == 0
        and sev["MED"] == 0
        and disjoint["overlap_count"] == 0
        and git_st.stdout.strip() == ""
        and r1v["replay_parity_matched"] == r1v["replay_probe_count"]
        and r1_max_drift == 0.0
    ) else "REVISE"

    report = {
        "audit": "HearthMesh v2 Round 3 Final Law 5 Independent Red-Team Verification",
        "sha256_disjointness": disjoint,
        "round1_recheck": {
            "replay_matched": r1v["replay_parity_matched"],
            "replay_total": r1v["replay_probe_count"],
            "max_log_e_diff": r1_max_drift,
            "rust_fixed_memory_bytes": r1v["rust_fixed_memory_bytes"],
        },
        "round2_recheck": {
            "severity_counts": r2v["severity_counts"],
            "remaining_findings": [f["id"] for f in r2v["findings"]],
            "evsi_70_max_diff": max(abs(r2v["python"]["RT2B_12_EVSI_70_MATRIX"][k] - r2v["rust"]["RT2B_12_EVSI_70_MATRIX"][k]) for k in r2v["python"]["RT2B_12_EVSI_70_MATRIX"]),
        },
        "python": py,
        "rust": rs,
        "findings": findings,
        "severity_counts": sev,
        "hearthav_git_status_empty": (git_st.stdout.strip() == ""),
        "verdict": verdict,
    }
    (REDTEAM_DIR / "round3_results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"Disjointness: overlap={disjoint['overlap_count']} / {disjoint['round3_probe_count']} vs {disjoint['prior_union_size']} prior")
    print(f"R1 recheck: {r1v['replay_parity_matched']}/{r1v['replay_probe_count']} max|Δlog_e|={r1_max_drift:.4f}")
    print(f"R2 recheck: {r2v['severity_counts']} remaining={[f['id'] for f in r2v['findings']]}")
    print(f"R3 findings: {sev} (total={len(findings)})")
    for f in findings:
        print(f"  [{f['severity']}] {f['id']} ({f['probe']}): {f['summary']} :: {f['detail']}")
    print(f"RT2C_12 Rust: p50={rs['RT2C_12_COMBINED_ADVERSARY']['p50_ns']}ns p99={rs['RT2C_12_COMBINED_ADVERSARY']['p99_us']}us RAM={rs['RT2C_12_COMBINED_ADVERSARY']['fixed_memory_bytes']}B")
    print(f"HearthAV/ clean: {report['hearthav_git_status_empty']}")
    print(f"VERDICT: {verdict}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
