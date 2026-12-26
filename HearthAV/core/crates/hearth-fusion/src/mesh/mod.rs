// SPDX-License-Identifier: GPL-2.0-only
//! **HearthMesh v1** — Zero-unsafe cross-subsystem cohesion, causal orthogonal
//! e-value fusion (`OP-eFuse`), Value-of-Information (`VoI`) active sensor
//! cueing, and Conformal-Risk-Controlled (`CRC-Mesh`) response selection.
//!
//! Unites all 8 HearthAV defense planes (`HearthShell`, `HearthProbe`/`HearthGate`,
//! `eBPF`/`hearth-fusion`, `HearthMem`, `HearthWall v2`, `Deception`,
//! `HearthImmune`, and `HearthBoot`/`CrossView`) inside a strictly bounded
//! (`<= 512 KiB`) fixed-capacity memory footprint with `0 Hz` idle polling,
//! zero PII retention, and instant `Off`/`Shadow` rollback.

pub mod efuse;
pub mod voi;

#[cfg(test)]
mod tests;

pub use efuse::{
    BenignRole, EntityState, MeshMode, Plane, PlaneEvidence, Tactic, HOP_ATTENUATION,
    PER_PLANE_LOG_CAP, PLANE_COUNT, R1_LOG_THRESH, R2_LOG_THRESH, R3_LOG_THRESH, R4_LOG_THRESH,
};
pub use voi::{CueCommand, CueKind, MeshPower, VoiGovernor};

use std::collections::{BTreeMap, VecDeque};

/// Hard capacity of the cold entity tier (NODLINK 2-tier cache).
pub const MAX_COLD_ENTITIES: usize = 448;
/// Hard capacity of the protected latch entity tier (immune to dummy PID floods).
pub const MAX_LATCH_ENTITIES: usize = 256;
/// Hard capacity of the `(dev, ino)` staged-artifact causal bridge.
pub const MAX_INODE_BRIDGES: usize = 512;
/// Hard capacity of the remote-peer / Mirage causal bridge.
pub const MAX_PEER_BRIDGES: usize = 256;
/// Hard capacity of the `HearthShell` clipboard IOC pending bridge.
pub const MAX_CLIPBOARD_BRIDGES: usize = 64;
/// Hard capacity of the `(pid, start_ns) -> entity_key` lookup index.
pub const MAX_PID_INDEX: usize = 768;
/// Maximum age (`24 h` in `ns`) for cross-PID staged file handoff transfer.
pub const INODE_BRIDGE_TTL_NS: u64 = 86_400_000_000_000;
/// Maximum age (`120 s` in `ns`) for clipboard copy -> terminal execution correlation.
pub const CLIPBOARD_BRIDGE_TTL_NS: u64 = 120_000_000_000;
/// Maximum age (`300 s` in `ns`) for inbound peer -> local service correlation.
pub const PEER_BRIDGE_TTL_NS: u64 = 300_000_000_000;

/// Canonical static rule catalog (100% parity with Python `hearth_mesh_rules.py`).
pub const MESH_RULE_CATALOG: &[(&str, &str)] = &[
    (
        "mesh.r1_silent_cue",
        "HearthMesh silently cued a targeted orthogonal check on a borderline process.",
    ),
    (
        "mesh.r2_defensive_prep",
        "HearthMesh detected correlated multi-plane risk and prepared silent pre-write protection.",
    ),
    (
        "mesh.r3_corroborated_stasis",
        "HearthMesh corroborated a multi-plane threat across independent defenses and recommended reversible containment.",
    ),
    (
        "mesh.r4_corroborated_heal",
        "HearthMesh verified a high-confidence cross-plane intrusion eligible for reversible active healing.",
    ),
    (
        "mesh.r5_crossview_offline",
        "HearthMesh detected kernel/cross-view integrity divergence; offline HearthBoot recovery is advised.",
    ),
    (
        "mesh.shadow_advisory",
        "HearthMesh (observe-only) noted corroborated multi-plane activity for review.",
    ),
    (
        "mesh.esys_advisory_only",
        "HearthMesh observed corroborated activity on a protected system component; containment withheld for safety.",
    ),
];

/// Canonical cross-subsystem cue catalog (100% parity with Python `hearth_mesh_rules.py`).
pub const MESH_CUE_CATALOG: &[&str] = &[
    "cue.mem_inspect",
    "cue.probe_scan",
    "cue.wall_egress_scrutiny",
    "cue.wall_egress_hold",
    "cue.wall_watch_ioc",
    "cue.immune_pre_shadow",
    "cue.deception_arm_lure",
    "cue.freeze_learners",
];

/// Causal handoff edge linking two observations across PID/file/network boundaries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum EdgeKind {
    /// No cross-entity handoff edge.
    #[default]
    None = 0,
    /// Entity wrote/staged an artifact inode (`artifact_ino`).
    FileWrite = 1,
    /// Entity read/loaded a previously staged artifact inode (`artifact_ino`).
    FileRead = 2,
    /// `HearthShell` observed a risky copied command carrying `peer_hash`.
    Clipboard = 3,
    /// Terminal/interpreter executed a command associated with `peer_hash`.
    ClipboardExec = 4,
    /// Inbound network attack/Mirage interaction involving `peer_hash` or service PID.
    InboundSrv = 5,
    /// Child process spawned from `target_lineage`.
    Spawn = 6,
}

/// Normalized, zero-PII cross-plane observation fed into `MeshEngine`.
#[derive(Clone, Copy, Debug)]
pub struct MeshObservation {
    /// Monotonic event timestamp (`ns`).
    pub ts_ns: u64,
    /// Originating orthogonal HearthAV plane.
    pub plane: Plane,
    /// Observed MITRE-aligned tactic.
    pub tactic: Tactic,
    /// Calibrated local e-value (`<= 1.0` neutral/benign, `> 1.0` evidence against H0).
    pub e_value: f64,
    /// Process ID (`0` for host/clipboard/XDP events).
    pub pid: u32,
    /// Kernel process start timestamp (`ns`) preventing PID-reuse taint leakage.
    pub start_ns: u64,
    /// Process lineage identifier (`0` if unattributed).
    pub lineage_id: u64,
    /// Keyed file/artifact inode token (`0` if none).
    pub artifact_ino: u64,
    /// Keyed network peer/IOC digest (`0` if none).
    pub peer_hash: u64,
    /// Shared underlying root-cause token preventing cross-plane double-counting.
    pub cause_key: u64,
    /// Optional causal handoff edge kind.
    pub edge_kind: EdgeKind,
    /// Optional parent/target lineage for `EdgeKind::Spawn`.
    pub target_lineage: u64,
    /// Optional verified benign role (e.g., `Build`, `Browser`, `Backup`, `Esys`).
    pub benign_role: BenignRole,
    /// True ONLY for verified canary / `SelfDefense` / `CrossView` hard invariants.
    pub hard_invariant: bool,
    /// True when event comes from a verified honeyfile/decoy/canary trap.
    pub verified_trap: bool,
    /// Non-zero when this observation was triggered by a prior `CueCommand`.
    pub cue_nonce: u64,
    /// False if this is a derived echo carrying no fresh independent physical evidence.
    pub independent_physical: bool,
    /// True if telemetry/audit loss occurred (freezes online adaptation immediately).
    pub telemetry_loss: bool,
}

impl Default for MeshObservation {
    fn default() -> Self {
        Self {
            ts_ns: 0,
            plane: Plane::Kernel,
            tactic: Tactic::Execution,
            e_value: 1.0,
            pid: 0,
            start_ns: 0,
            lineage_id: 0,
            artifact_ino: 0,
            peer_hash: 0,
            cause_key: 0,
            edge_kind: EdgeKind::None,
            target_lineage: 0,
            benign_role: BenignRole::None,
            hard_invariant: false,
            verified_trap: false,
            cue_nonce: 0,
            independent_physical: true,
            telemetry_loss: false,
        }
    }
}

/// Output verdict and surgical cross-subsystem cues returned for one observation.
#[derive(Clone, Debug, Default)]
pub struct MeshVerdict {
    /// Graduated `CRC-Mesh` response level (`0=R0 .. 5=R5`).
    pub response_level: u8,
    /// Fused orthogonal-plane log e-value.
    pub log_e_total: f64,
    /// Bitmask of active corroborating orthogonal planes.
    pub active_planes_mask: u8,
    /// Number of distinct MITRE tactics corroborated.
    pub tactic_count: u8,
    /// Fixed static rule identifier (never contains attacker strings or PII).
    pub rule_id: &'static str,
    /// Zero or more coalesced surgical cues for companion subsystems.
    pub cues: Vec<CueCommand>,
    /// True when online learners must pause adaptation due to loss/compromise.
    pub learning_frozen: bool,
    /// True when filtered in Tier-0 fast-path without graph mutation.
    pub skipped_fastpath: bool,
}

/// Compact runtime telemetry snapshot for `hearth-ctl` / desktop status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MeshStats {
    /// Total observations processed.
    pub total_events: u64,
    /// Total observations fast-path skipped in Tier-0.
    pub fastpath_skipped: u64,
    /// Active entities in cold tier.
    pub cold_entities: usize,
    /// Active entities in flood-protected latch tier.
    pub latch_entities: usize,
    /// Total surgical cues admitted.
    pub cues_emitted: u64,
    /// Total distinct post-coalescing wake bursts.
    pub coalesced_wake_bursts: u64,
    /// Total candidate cues suppressed by VoI price/cooldown/token bucket.
    pub cues_clamped: u64,
    /// True if online adaptation is frozen.
    pub learning_frozen: bool,
    /// Worst-case pre-allocated fixed memory ceiling in bytes (`<= 524_288`).
    pub fixed_memory_bytes: usize,
}

#[derive(Clone, Copy, Debug)]
struct BridgeEntry {
    src_entity: u64,
    ts_ns: u64,
    e_val: f32,
    plane: Plane,
    tactic: Tactic,
}

/// Bounded LRU-ordered map over fixed capacity (zero `unsafe`, deterministic eviction).
#[derive(Clone, Debug)]
struct BoundedTable<K: Ord + Copy, V> {
    cap: usize,
    map: BTreeMap<K, (u64, V)>,
    order: VecDeque<(u64, K)>,
    seq: u64,
}

impl<K: Ord + Copy, V> BoundedTable<K, V> {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            map: BTreeMap::new(),
            order: VecDeque::new(),
            seq: 0,
        }
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key).map(|(_, v)| v)
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        self.map.remove(key).map(|(_, v)| v)
    }

    fn insert(&mut self, key: K, val: V) {
        self.seq = self.seq.saturating_add(1);
        let gen = self.seq;
        self.map.insert(key, (gen, val));
        self.order.push_back((gen, key));
        while self.map.len() > self.cap {
            if let Some((old_gen, old_k)) = self.order.pop_front() {
                if self.map.get(&old_k).is_some_and(|(cur, _)| *cur == old_gen) {
                    self.map.remove(&old_k);
                }
            } else {
                break;
            }
        }
        if self.order.len() > self.cap.saturating_mul(4) {
            self.compact_order();
        }
    }

    fn compact_order(&mut self) {
        let mut live: Vec<(u64, K)> = self.map.iter().map(|(&k, &(g, _))| (g, k)).collect();
        live.sort_unstable_by_key(|&(g, _)| g);
        self.order = live.into_iter().collect();
    }
}

/// Unified zero-unsafe **HearthMesh v1** cohesion engine.
#[derive(Clone, Debug)]
pub struct MeshEngine {
    mode: MeshMode,
    voi: VoiGovernor,
    cold: BoundedTable<u64, EntityState>,
    latch: BoundedTable<u64, EntityState>,
    inode_bridge: BoundedTable<u64, BridgeEntry>,
    peer_bridge: BoundedTable<u64, BridgeEntry>,
    clipboard_bridge: BoundedTable<u64, BridgeEntry>,
    pid_index: BoundedTable<(u32, u64), u64>,
    last_global_ts: u64,
    learning_frozen: bool,
    total_events: u64,
    fastpath_skipped: u64,
}

impl Default for MeshEngine {
    fn default() -> Self {
        Self::new(MeshMode::Shadow, MeshPower::Battery)
    }
}

impl MeshEngine {
    /// Construct a fresh `MeshEngine` in the requested mode and power profile.
    pub fn new(mode: MeshMode, power: MeshPower) -> Self {
        Self {
            mode,
            voi: VoiGovernor::new(power),
            cold: BoundedTable::new(MAX_COLD_ENTITIES),
            latch: BoundedTable::new(MAX_LATCH_ENTITIES),
            inode_bridge: BoundedTable::new(MAX_INODE_BRIDGES),
            peer_bridge: BoundedTable::new(MAX_PEER_BRIDGES),
            clipboard_bridge: BoundedTable::new(MAX_CLIPBOARD_BRIDGES),
            pid_index: BoundedTable::new(MAX_PID_INDEX),
            last_global_ts: 0,
            learning_frozen: false,
            total_events: 0,
            fastpath_skipped: 0,
        }
    }

    /// Worst-case fixed RAM ceiling of all bounded tables (strictly `<= 512 KiB`).
    pub const fn fixed_memory_bytes() -> usize {
        let ent = core::mem::size_of::<EntityState>() + 32;
        let br = core::mem::size_of::<BridgeEntry>() + 32;
        let pid_entry = core::mem::size_of::<((u32, u64), u64)>() + 32;
        (MAX_COLD_ENTITIES + MAX_LATCH_ENTITIES) * ent
            + (MAX_INODE_BRIDGES + MAX_PEER_BRIDGES + MAX_CLIPBOARD_BRIDGES) * br
            + MAX_PID_INDEX * pid_entry
            + 4096
    }

    /// Current operating mode.
    pub const fn mode(&self) -> MeshMode {
        self.mode
    }

    /// Switch mode cleanly; `Off` or `Shadow` immediately clears ephemeral pending bridges.
    pub fn set_mode(&mut self, mode: MeshMode) {
        self.mode = mode;
        if matches!(mode, MeshMode::Off | MeshMode::Shadow) {
            self.clipboard_bridge.clear();
        }
    }

    /// Update power posture (`Battery` vs `AcPower`).
    pub fn set_power(&mut self, power: MeshPower) {
        self.voi.set_power(power);
    }

    /// Whether online learning across companion engines is frozen.
    pub const fn learning_frozen(&self) -> bool {
        self.learning_frozen
    }

    /// Explicitly resume learning after verified recovery window.
    pub fn resume_learning(&mut self) {
        self.learning_frozen = false;
    }

    /// Snapshot bounded runtime statistics.
    pub fn stats(&self) -> MeshStats {
        MeshStats {
            total_events: self.total_events,
            fastpath_skipped: self.fastpath_skipped,
            cold_entities: self.cold.len(),
            latch_entities: self.latch.len(),
            cues_emitted: self.voi.cues_emitted,
            coalesced_wake_bursts: self.voi.coalesced_wake_bursts,
            cues_clamped: self.voi.cues_clamped,
            learning_frozen: self.learning_frozen,
            fixed_memory_bytes: Self::fixed_memory_bytes(),
        }
    }

    fn resolve_entity_key(&mut self, obs: &MeshObservation) -> u64 {
        if obs.lineage_id > 0 {
            if obs.pid > 0 {
                self.pid_index
                    .insert((obs.pid, obs.start_ns), obs.lineage_id);
            }
            return obs.lineage_id;
        }
        if obs.pid > 0 {
            let pk = (obs.pid, obs.start_ns);
            if let Some(&existing) = self.pid_index.get(&pk) {
                return existing;
            }
            let synth =
                (u64::from(obs.pid) << 32) ^ (obs.start_ns & 0xFFFF_FFFF) ^ 0x5A5A_0001;
            self.pid_index.insert(pk, synth);
            return synth;
        }
        if obs.peer_hash > 0 {
            return 0x7000_0000_0000_0000 | (obs.peer_hash & 0x0FFF_FFFF_FFFF_FFFF);
        }
        if obs.artifact_ino > 0 {
            return 0x6000_0000_0000_0000 | (obs.artifact_ino & 0x0FFF_FFFF_FFFF_FFFF);
        }
        if obs.hard_invariant && matches!(obs.plane, Plane::Integrity) {
            return 0x7FFF_FFFF_FFFF_FFFF;
        }
        0
    }

    fn take_or_create_entity(&mut self, key: u64, ts_ns: u64) -> EntityState {
        if let Some(mut ent) = self.latch.remove(&key) {
            ent.last_seen_ns = ent.last_seen_ns.max(ts_ns);
            return ent;
        }
        if let Some(mut ent) = self.cold.remove(&key) {
            ent.last_seen_ns = ent.last_seen_ns.max(ts_ns);
            return ent;
        }
        EntityState::new(key, ts_ns)
    }

    fn store_entity(&mut self, mut ent: EntityState, promote_latch: bool) {
        if promote_latch {
            ent.latched = true;
        }
        let key = ent.entity_key;
        if ent.latched {
            self.latch.insert(key, ent);
        } else {
            self.cold.insert(key, ent);
        }
    }

    fn apply_causal_bridges(&mut self, obs: &MeshObservation, ent: &mut EntityState, e_eff: f64, ts_ns: u64) {
        // 1. Publish producer edges
        if obs.artifact_ino > 0
            && ((matches!(obs.edge_kind, EdgeKind::FileWrite) && e_eff >= 2.2)
                || (matches!(obs.plane, Plane::Static) && e_eff >= 2.5))
        {
            self.inode_bridge.insert(
                obs.artifact_ino,
                BridgeEntry {
                    src_entity: ent.entity_key,
                    ts_ns,
                    e_val: e_eff as f32,
                    plane: obs.plane,
                    tactic: obs.tactic,
                },
            );
        }
        if matches!(obs.edge_kind, EdgeKind::Clipboard) && obs.peer_hash > 0 && e_eff >= 2.5 {
            self.clipboard_bridge.insert(
                obs.peer_hash,
                BridgeEntry {
                    src_entity: ent.entity_key,
                    ts_ns,
                    e_val: e_eff as f32,
                    plane: Plane::Intent,
                    tactic: obs.tactic,
                },
            );
        }
        if matches!(obs.edge_kind, EdgeKind::InboundSrv) && obs.peer_hash > 0 && e_eff >= 3.0 {
            self.peer_bridge.insert(
                obs.peer_hash,
                BridgeEntry {
                    src_entity: ent.entity_key,
                    ts_ns,
                    e_val: e_eff as f32,
                    plane: obs.plane,
                    tactic: obs.tactic,
                },
            );
        }

        // 2. Consume attenuated upstream causal edges
        if obs.artifact_ino > 0 && matches!(obs.edge_kind, EdgeKind::FileRead) {
            if let Some(&src) = self.inode_bridge.get(&obs.artifact_ino) {
                if src.src_entity != ent.entity_key
                    && ts_ns >= src.ts_ns
                    && ts_ns.saturating_sub(src.ts_ns) <= INODE_BRIDGE_TTL_NS
                {
                    let xfer = 1.0 + (f64::from(src.e_val) - 1.0) * HOP_ATTENUATION;
                    ent.merge_plane_evidence(src.plane, xfer, ts_ns, 0, src.tactic);
                }
            }
        }
        if obs.peer_hash > 0 && matches!(obs.edge_kind, EdgeKind::ClipboardExec) {
            if let Some(&clip) = self.clipboard_bridge.get(&obs.peer_hash) {
                if ts_ns >= clip.ts_ns
                    && ts_ns.saturating_sub(clip.ts_ns) <= CLIPBOARD_BRIDGE_TTL_NS
                {
                    let xfer = 1.0 + (f64::from(clip.e_val) - 1.0) * HOP_ATTENUATION;
                    ent.merge_plane_evidence(Plane::Intent, xfer, ts_ns, 0, clip.tactic);
                }
            }
        }
        if obs.peer_hash > 0 && obs.pid > 0 {
            if let Some(&pb) = self.peer_bridge.get(&obs.peer_hash) {
                if pb.src_entity != ent.entity_key
                    && ts_ns >= pb.ts_ns
                    && ts_ns.saturating_sub(pb.ts_ns) <= PEER_BRIDGE_TTL_NS
                {
                    let xfer = 1.0 + (f64::from(pb.e_val) - 1.0) * HOP_ATTENUATION;
                    ent.merge_plane_evidence(pb.plane, xfer, ts_ns, 0, pb.tactic);
                }
            }
        }
        if matches!(obs.edge_kind, EdgeKind::Spawn)
            && obs.target_lineage > 0
            && obs.target_lineage != ent.entity_key
        {
            let parent_planes = self
                .latch
                .get(&obs.target_lineage)
                .or_else(|| self.cold.get(&obs.target_lineage))
                .map(|p| p.planes);
            if let Some(mut p_planes) = parent_planes {
                for plane in Plane::ALL {
                    if let Some(pe) = p_planes.get_mut(plane.idx()) {
                        let ev_val = pe.effective_e(ts_ns);
                        if ev_val > 1.5 {
                            let xfer = 1.0 + (ev_val - 1.0) * HOP_ATTENUATION;
                            ent.merge_plane_evidence(plane, xfer, ts_ns, 0, obs.tactic);
                        }
                    }
                }
            }
        }
    }

    fn emit_surgical_cues(
        &mut self,
        obs: &MeshObservation,
        ent: &mut EntityState,
        log_e: f64,
        level: u8,
        ts_ns: u64,
    ) -> Vec<CueCommand> {
        let mut cues = Vec::new();
        if matches!(self.mode, MeshMode::Off) {
            return cues;
        }
        // Anti-loop guard: cued responses never re-cue unless critical escalation
        if obs.cue_nonce > 0 && level < 3 && !ent.hard_integrity {
            return cues;
        }

        let lin = if obs.lineage_id > 0 {
            obs.lineage_id
        } else {
            ent.entity_key
        };
        let gain_e = log_e.max(obs.e_value.max(1.0).ln());

        if ent.hard_integrity || self.learning_frozen {
            if let Some(c) = self.voi.try_emit(
                CueKind::FreezeLearners,
                gain_e,
                ent,
                ts_ns,
                obs.plane,
                obs.pid,
                lin,
                obs.artifact_ino,
                obs.peer_hash,
                true,
            ) {
                cues.push(c);
            }
        }
        if matches!(obs.plane, Plane::Intent) && obs.e_value >= 3.5 && obs.peer_hash > 0 {
            if let Some(c) = self.voi.try_emit(
                CueKind::WallWatchIoc,
                gain_e,
                ent,
                ts_ns,
                obs.plane,
                obs.pid,
                lin,
                obs.artifact_ino,
                obs.peer_hash,
                false,
            ) {
                cues.push(c);
            }
        }
        let mem_already_present = ent
            .planes
            .get(Plane::Memory.idx())
            .is_some_and(|p| p.event_count > 0);
        let should_cue_mem = obs.pid > 1
            && !mem_already_present
            && ((matches!(obs.plane, Plane::Static | Plane::Kernel) && log_e >= R1_LOG_THRESH)
                || (matches!(obs.plane, Plane::Network)
                    && matches!(obs.edge_kind, EdgeKind::InboundSrv)
                    && obs.e_value >= 3.8)
                || (matches!(obs.plane, Plane::Deception) && obs.e_value >= 4.5));
        if should_cue_mem {
            if let Some(c) = self.voi.try_emit(
                CueKind::MemInspect,
                gain_e,
                ent,
                ts_ns,
                obs.plane,
                obs.pid,
                lin,
                obs.artifact_ino,
                obs.peer_hash,
                false,
            ) {
                cues.push(c);
            }
        }
        if matches!(obs.plane, Plane::Deception) && obs.e_value >= 4.5 && obs.pid > 1 {
            if let Some(c) = self.voi.try_emit(
                CueKind::WallEgressScrutiny,
                gain_e,
                ent,
                ts_ns,
                obs.plane,
                obs.pid,
                lin,
                obs.artifact_ino,
                obs.peer_hash,
                false,
            ) {
                cues.push(c);
            }
            if let Some(c) = self.voi.try_emit(
                CueKind::ProbeScan,
                gain_e,
                ent,
                ts_ns,
                obs.plane,
                obs.pid,
                lin,
                obs.artifact_ino,
                obs.peer_hash,
                false,
            ) {
                cues.push(c);
            }
        }
        let has_static = ent
            .planes
            .get(Plane::Static.idx())
            .is_some_and(|p| p.event_count > 0);
        let has_decep = ent
            .planes
            .get(Plane::Deception.idx())
            .is_some_and(|p| p.event_count > 0);
        if (has_static && has_decep && log_e >= 2.0)
            || (level >= 2 && matches!(obs.tactic, Tactic::Impact))
        {
            if let Some(c) = self.voi.try_emit(
                CueKind::ImmunePreShadow,
                gain_e,
                ent,
                ts_ns,
                obs.plane,
                obs.pid,
                lin,
                obs.artifact_ino,
                obs.peer_hash,
                false,
            ) {
                cues.push(c);
            }
        }
        if matches!(obs.plane, Plane::Immune) && obs.e_value >= 5.0 {
            if obs.pid > 1 {
                if let Some(c) = self.voi.try_emit(
                    CueKind::WallEgressHold,
                    gain_e,
                    ent,
                    ts_ns,
                    obs.plane,
                    obs.pid,
                    lin,
                    obs.artifact_ino,
                    obs.peer_hash,
                    true,
                ) {
                    cues.push(c);
                }
            }
            if obs.artifact_ino > 0 {
                if let Some(c) = self.voi.try_emit(
                    CueKind::ProbeScan,
                    gain_e,
                    ent,
                    ts_ns,
                    obs.plane,
                    obs.pid,
                    lin,
                    obs.artifact_ino,
                    obs.peer_hash,
                    false,
                ) {
                    cues.push(c);
                }
            }
        }
        cues
    }

    /// Ingest one cross-plane observation and compute the cohesive `MeshVerdict`.
    pub fn ingest(&mut self, obs: &MeshObservation) -> MeshVerdict {
        self.total_events = self.total_events.saturating_add(1);
        if matches!(self.mode, MeshMode::Off) {
            return MeshVerdict {
                rule_id: "mesh.none",
                skipped_fastpath: true,
                learning_frozen: self.learning_frozen,
                ..MeshVerdict::default()
            };
        }

        // Monotonic clock-skew guard
        let ts_ns = if obs.ts_ns == 0 {
            self.last_global_ts.max(1)
        } else {
            obs.ts_ns
        };
        if ts_ns > self.last_global_ts {
            self.last_global_ts = ts_ns;
        }

        if obs.telemetry_loss || (obs.hard_invariant && matches!(obs.plane, Plane::Integrity)) {
            self.learning_frozen = true;
        }

        // Strict Anti-Echo Gate (AERS-2)
        if obs.cue_nonce > 0 && !obs.independent_physical {
            self.fastpath_skipped = self.fastpath_skipped.saturating_add(1);
            return MeshVerdict {
                rule_id: "mesh.echo_rejected",
                skipped_fastpath: true,
                learning_frozen: self.learning_frozen,
                ..MeshVerdict::default()
            };
        }

        let e_raw = if obs.e_value.is_finite() && obs.e_value >= 0.0 {
            obs.e_value.min(1000.0)
        } else {
            1.0
        };

        // Tier-0 Quiescent Fast-Path Skip (Attentional Cascade)
        if e_raw <= 1.25
            && !obs.hard_invariant
            && matches!(obs.edge_kind, EdgeKind::None)
            && !obs.telemetry_loss
        {
            self.fastpath_skipped = self.fastpath_skipped.saturating_add(1);
            return MeshVerdict {
                rule_id: "mesh.none",
                skipped_fastpath: true,
                learning_frozen: self.learning_frozen,
                ..MeshVerdict::default()
            };
        }

        let ekey = self.resolve_entity_key(obs);
        if ekey == 0 {
            self.fastpath_skipped = self.fastpath_skipped.saturating_add(1);
            return MeshVerdict {
                rule_id: "mesh.none",
                skipped_fastpath: true,
                learning_frozen: self.learning_frozen,
                ..MeshVerdict::default()
            };
        }

        let mut ent = self.take_or_create_entity(ekey, ts_ns);
        if obs.pid == 1 || obs.benign_role.is_esys() {
            ent.esys_protected = true;
        } else if !matches!(obs.benign_role, BenignRole::None)
            && matches!(ent.benign_role, BenignRole::None)
        {
            ent.benign_role = obs.benign_role;
        }

        let role = if !matches!(obs.benign_role, BenignRole::None) {
            obs.benign_role
        } else {
            ent.benign_role
        };
        let e_eff = if obs.hard_invariant
            || matches!(obs.plane, Plane::Integrity)
            || (matches!(obs.plane, Plane::Deception) && obs.verified_trap)
        {
            e_raw
        } else if !matches!(role, BenignRole::None | BenignRole::Esys) {
            1.0 + (e_raw - 1.0).max(0.0) * role.discount()
        } else {
            e_raw
        };

        if obs.hard_invariant && matches!(obs.plane, Plane::Integrity) {
            ent.hard_integrity = true;
        }
        if obs.hard_invariant && matches!(obs.plane, Plane::Deception) {
            ent.hard_canary = true;
        }

        self.apply_causal_bridges(obs, &mut ent, e_eff, ts_ns);
        ent.merge_plane_evidence(obs.plane, e_eff, ts_ns, obs.cause_key, obs.tactic);

        let (log_e, active_mask, tactic_count) = ent.compute_fusion(ts_ns);
        let promote = log_e >= R1_LOG_THRESH || ent.hard_integrity || ent.hard_canary;
        let (level, rule_id) = ent.select_response(self.mode, log_e, active_mask);
        let cues = self.emit_surgical_cues(obs, &mut ent, log_e, level, ts_ns);
        self.store_entity(ent, promote);

        MeshVerdict {
            response_level: level,
            log_e_total: log_e,
            active_planes_mask: active_mask,
            tactic_count,
            rule_id,
            cues,
            learning_frozen: self.learning_frozen,
            skipped_fastpath: false,
        }
    }

    /// Translate a `hearth-fusion::Card` emitted inside `hearthd` into a `MeshObservation`
    /// and ingest it cleanly.
    pub fn ingest_fusion_card(&mut self, card: &crate::Card) -> MeshVerdict {
        let (plane, tactic, e_val, hard_inv, loss) = match card.rule {
            "sensor.telemetry_loss" => (Plane::Kernel, Tactic::DefenseEvasion, 1.0, false, true),
            "protect.self_defense" | "protect.rogue_bpf" => {
                (Plane::Integrity, Tactic::PrivEsc, 15.0, true, false)
            }
            "sensor.memory_execution" => (Plane::Kernel, Tactic::DefenseEvasion, 5.2, false, false),
            "sensor.credential_egress" => (Plane::Kernel, Tactic::Credential, 5.0, false, false),
            "sensor.credential_local_dns" => (Plane::Kernel, Tactic::Credential, 2.4, false, false),
            "sensor.document_burst" => (Plane::Kernel, Tactic::Impact, 4.4, false, false),
            "sensor.persistence_write" => (Plane::Kernel, Tactic::Persistence, 4.8, false, false),
            "sensor.process_interference" => {
                (Plane::Kernel, Tactic::DefenseEvasion, 4.6, false, false)
            }
            "sensor.kernel_activity" => (Plane::Kernel, Tactic::PrivEsc, 3.8, false, false),
            "fw.feed" => (Plane::Network, Tactic::ExfilC2, 5.4, false, false),
            "agent.denied" => (Plane::Network, Tactic::ExfilC2, 2.6, false, false),
            "fusion.major" => (
                Plane::Kernel,
                Tactic::Execution,
                f64::from(card.score).clamp(2.5, 12.0),
                false,
                false,
            ),
            _ => (Plane::Kernel, Tactic::Execution, 1.0, false, false),
        };
        let obs = MeshObservation {
            ts_ns: card.ts,
            plane,
            tactic,
            e_value: e_val,
            pid: card.pid,
            start_ns: card.start,
            lineage_id: card.lineage,
            cause_key: card.ts ^ (card.lineage.rotate_left(7)),
            hard_invariant: hard_inv,
            telemetry_loss: loss,
            ..MeshObservation::default()
        };
        self.ingest(&obs)
    }
}
