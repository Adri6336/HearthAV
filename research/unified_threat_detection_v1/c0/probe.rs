// SPDX-License-Identifier: GPL-2.0-only
//! In-memory baseline only. A fixed input is embedded at build time. The exported
//! function accepts no pointer and returns immutable, process-lifetime JSON.

use hearth_fusion::mesh::{
    BenignRole, EdgeKind, EntityState, MeshEngine, MeshMode, MeshObservation, MeshPower, MeshVerdict,
    Plane, Tactic, BRIDGE_SKEW_TOLERANCE_NS,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::{c_char, CString};
use std::sync::OnceLock;

// Exact function bodies taken from the source-checked baseline. No daemon linkage.
mod receiver {
    use super::{MeshObservation, Plane, Tactic};
    include!(env!("C0_PARSER"));
}
include!(env!("C0_CLOCK"));

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inputs {
    transfer: Vec<Vec<Row>>,
    side: BTreeMap<String, Vec<Row>>,
    frames: BTreeMap<String, String>,
    receiver: BTreeMap<String, String>,
    roles: Vec<String>,
}

// This is an in-memory fixture mapping. It is never used to translate a sender frame.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    ts_ns: u64,
    plane: String,
    tactic: String,
    e_value: f64,
    pid: u32,
    start_ns: u64,
    lineage_id: u64,
    artifact_ino: u64,
    peer_hash: u64,
    cause_key: u64,
    edge_kind: String,
    target_lineage: u64,
    benign_role: String,
    hard_invariant: bool,
    verified_trap: bool,
    cue_nonce: u64,
    independent_physical: bool,
    telemetry_loss: bool,
    epistemic_u: f64,
    delta_u_exp: f64,
    dissonance: f64,
    session_key: u64,
    taint_flags: u32,
    out_of_envelope: bool,
}

impl Row {
    fn observation(&self) -> Option<MeshObservation> {
        let plane = Plane::ALL.into_iter().find(|p| p.as_str() == self.plane)?;
        let tactic = (0..10).filter_map(Tactic::from_u8).find(|t| t.as_str() == self.tactic)?;
        let edge_kind = match self.edge_kind.as_str() {
            "" => EdgeKind::None,
            "clipboard" => EdgeKind::Clipboard,
            "inbound_srv" => EdgeKind::InboundSrv,
            _ => return None,
        };
        let benign_role = match self.benign_role.as_str() {
            "" => BenignRole::None,
            "build" => BenignRole::Build,
            _ => return None,
        };
        Some(MeshObservation {
            ts_ns: self.ts_ns, plane, tactic, e_value: self.e_value, pid: self.pid,
            start_ns: self.start_ns, lineage_id: self.lineage_id, artifact_ino: self.artifact_ino,
            peer_hash: self.peer_hash, cause_key: self.cause_key, edge_kind,
            target_lineage: self.target_lineage, benign_role, hard_invariant: self.hard_invariant,
            verified_trap: self.verified_trap, cue_seq: self.cue_nonce,
            independent_physical: self.independent_physical, telemetry_loss: self.telemetry_loss,
            epistemic_u: self.epistemic_u, delta_u_exp: self.delta_u_exp, dissonance: self.dissonance,
            session_key: self.session_key, taint_flags: self.taint_flags,
            out_of_envelope: self.out_of_envelope,
        })
    }
}

fn verdict(v: MeshVerdict) -> Value {
    let mut planes: Vec<_> = Plane::ALL.iter().filter(|p| p.bit() & v.active_planes_mask != 0)
        .map(|p| p.as_str()).collect();
    planes.sort_unstable();
    json!({"level":v.response_level, "rule":v.rule_id, "log_e":v.log_e_total,
           "planes":planes, "tactics":v.tactic_count, "frozen":v.learning_frozen,
           "skipped":v.skipped_fastpath,
           "cues":v.cues.iter().map(|cue| cue.kind.as_str()).collect::<Vec<_>>()})
}

fn replay(rows: &[Row], public: bool) -> Option<Vec<Value>> {
    let mut mesh = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
    let mut entities = BTreeMap::new();
    let mut result = Vec::new();
    for row in rows {
        let obs = row.observation()?;
        let mut separate = Value::Null;
        // The engine does not expose its intermediate level. Separately replay the
        // public EntityState API only for the uncomplicated, same-generation traces.
        if public && obs.independent_physical {
            if obs.session_key != 0 || obs.hard_invariant || obs.out_of_envelope ||
                obs.benign_role != BenignRole::None || obs.edge_kind != EdgeKind::None {
                return None;
            }
            let state = entities.entry((obs.pid, obs.start_ns, obs.lineage_id))
                .or_insert_with(|| EntityState::new(u64::from(obs.pid), obs.ts_ns));
            state.precedence.record(obs.plane, obs.tactic, obs.ts_ns);
            state.merge_plane_evidence(obs.plane, obs.e_value, obs.ts_ns, obs.cause_key, obs.tactic);
            let (score, mask, _) = state.compute_fusion(obs.ts_ns);
            let (level, rule) = state.select_response(MeshMode::Adaptive, score, mask);
            separate = json!({"level":level, "rule":rule, "log_e":score});
        }
        result.push(json!({"entity_only":separate, "final":verdict(mesh.ingest(&obs))}));
    }
    Some(result)
}

fn parse(s: &str) -> Value {
    let Some(obs) = receiver::parse_mesh_obs(s.as_bytes(), 90_000_000_000) else {
        return Value::Null;
    };
    json!({"plane":obs.plane.as_str(),"tactic":obs.tactic.as_str(),"ts_ns":obs.ts_ns,
           "e":obs.e_value,"pid":obs.pid,"cue_seq":obs.cue_seq,"hard":obs.hard_invariant,
           "loss":obs.telemetry_loss,"physical":obs.independent_physical,"u":obs.epistemic_u})
}

fn card_path(rows: &[Row]) -> Vec<Value> {
    let mut engine = MeshEngine::new(MeshMode::Adaptive, MeshPower::AcPower);
    let rules = ["fusion.yara", "sensor.memory_execution", "fw.feed", "sensor.persistence_write"];
    rows.iter().zip(rules).map(|(row, rule)| {
        let card = hearth_fusion::Card {
            rule, ts: row.ts_ns, pid: row.pid, start: row.start_ns, lineage: row.lineage_id,
            ..Default::default()
        };
        verdict(engine.ingest_fusion_card(&card))
    }).collect()
}

fn measure() -> Option<Value> {
    let input: Inputs = serde_json::from_slice(include_bytes!(env!("C0_INPUT"))).ok()?;
    let mut transfer = Vec::new();
    for rows in &input.transfer {
        let runs: Option<Vec<_>> = (0..12).map(|_| replay(rows, true)).collect();
        transfer.push(runs?);
    }
    let mut side = BTreeMap::new();
    for (name, rows) in &input.side {
        side.insert(name, replay(rows, false)?);
    }
    let packets = |table: &BTreeMap<String, String>| {
        table.iter().map(|(k, v)| (k.clone(), parse(v))).collect::<BTreeMap<_,_>>()
    };
    let roles: Vec<_> = input.roles.iter().map(|path| {
        let role = BenignRole::from_verified_path(path);
        if role == BenignRole::None { String::new() } else { format!("{role:?}").to_lowercase() }
    }).collect();
    let bridge: Vec<_> = (120_049_999_999..=120_050_000_001)
        .map(|t| bridge_ts_valid(120_000_000_000, t, 1_000_000_000)).collect();
    Some(json!({"transfer":transfer, "side":side, "roles":roles, "bridge":bridge,
                "frames":packets(&input.frames), "receiver":packets(&input.receiver),
                "native_card":card_path(input.transfer.first()?)}))
}

#[no_mangle]
pub extern "C" fn c0_replay() -> *const c_char {
    static OUTPUT: OnceLock<CString> = OnceLock::new();
    OUTPUT.get_or_init(|| measure().and_then(|v| CString::new(v.to_string()).ok())
        .unwrap_or_default()).as_ptr()
}
