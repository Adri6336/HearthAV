// SPDX-License-Identifier: GPL-2.0-only
//! **HearthMesh v2** — Zero-unsafe cross-subsystem cohesion, causal orthogonal
//! convex-mixture e-value fusion (`OP-eFuse v2`), multi-PID `SessionCluster`
//! swarm correlation (`CTEG-2`), decision-boundary `EVSI-Cue v2` active sensor
//! cueing, and zero-PII HMAC-SHA256 reboot checkpoints.
//!
//! Unites all 8 HearthAV defense planes (`HearthShell`, `HearthProbe`/`HearthGate`,
//! `eBPF`/`hearth-fusion`, `HearthMem`, `HearthWall v2`, `Deception`,
//! `HearthImmune`, and `HearthBoot`/`CrossView`) inside a strictly bounded
//! (`<= 640 KiB`) fixed-capacity memory footprint with `0 Hz` idle polling,
//! zero PII retention, and instant `Off`/`Shadow` rollback.

pub mod checkpoint;
pub mod cluster;
pub mod efuse;
pub mod voi;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_v2;

pub use checkpoint::{CHECKPOINT_MAGIC, CHECKPOINT_MAX_BYTES, CHECKPOINT_VERSION};
pub use cluster::{
    ClusterContrib, ClusterSummary, SessionCluster, SessionClusterTable, CLUSTER_CONTRIB_SLOTS,
    CLUSTER_MIN_E_EFF, CLUSTER_TTL_NS, MAX_CLUSTERS, MAX_CLUSTER_COLD, MAX_CLUSTER_CONTRIB_PER_PID,
    MAX_CLUSTER_HOT,
};
pub use efuse::{
    BenignRole, CauseSlot, EntityState, MeshMode, Plane, PlaneEvidence, PrecedenceRecord,
    RuleCalibrator, Tactic, BETA_FWD, BETA_REV, CALIBRATOR_MAX_MULT, CALIBRATOR_MIN_MULT,
    CALIBRATOR_SLOTS, CAUSE_RING_SLOTS, HOP_ATTENUATION, HOP_ATTENUATION_TAINTED,
    MAX_SLOTS_PER_PLANE, PER_PLANE_LOG_CAP, PLANE_COUNT, R1_LOG_THRESH, R1_LOG_THRESH_STRICT,
    R2_LOG_THRESH, R2_LOG_THRESH_STRICT, R3_LOG_THRESH, R3_LOG_THRESH_STRICT, R4_LOG_THRESH,
    R4_LOG_THRESH_STRICT, W_AVG, W_NULL, W_PAIR, W_PROD,
};
pub use voi::{
    compute_evsi, lambda_eff, CueCommand, CueKind, EvsiContext, MeshPower, PowerTelemetry,
    VoiGovernor,
};

/// Hard fixed-memory ceiling (`640 KiB`) for `MeshEngine::fixed_memory_bytes()`.
pub const FIXED_MEMORY_BUDGET_BYTES: usize = 655_360;
/// Taint bit: anonymous `memfd` execution origin.
pub const TAINT_MEMFD: u32 = 1 << 0;
/// Taint bit: untrusted download origin.
pub const TAINT_DOWNLOAD: u32 = 1 << 1;
/// Taint bit: supervised agent lineage.
pub const TAINT_AGENT: u32 = 1 << 2;
/// Taint bit: unprivileged `io_uring_setup` activity.
pub const TAINT_IO_URING: u32 = 1 << 3;
/// High-risk taint mask raising `Spawn` hop attenuation from `0.78` to `0.90`.
pub const TAINT_HIGH_RISK: u32 = TAINT_MEMFD | TAINT_DOWNLOAD | TAINT_AGENT;

use std::collections::{BTreeMap, VecDeque};

/// Hard capacity of the cold entity tier (NODLINK 2-tier cache).
pub const MAX_COLD_ENTITIES: usize = 176;
/// Hard capacity of the priority-protected latch entity tier (immune to dummy floods).
pub const MAX_LATCH_ENTITIES: usize = 256;
/// Dedicated pinned capacity for verified `E_sys` executing-binary provenance (immune to build churn).
pub const MAX_ESYS_EXEC_PROVENANCE: usize = 64;
/// Capacity for non-`E_sys` verified `Kind::Exec` provenance cache `(pid, start_ns) -> BenignRole`.
pub const MAX_NON_ESYS_EXEC_PROVENANCE: usize = 192;
/// Combined capacity of the verified `Kind::Exec` provenance caches (`64 E_sys + 192 benign`).
pub const MAX_EXEC_PROVENANCE: usize = MAX_ESYS_EXEC_PROVENANCE + MAX_NON_ESYS_EXEC_PROVENANCE;
/// Hard capacity of the `(dev, ino)` staged-artifact causal bridge (`384 cold + 128 hot`).
pub const MAX_INODE_BRIDGES: usize = 512;
/// Hard capacity of the remote-peer / Mirage causal bridge (`192 cold + 64 hot`).
pub const MAX_PEER_BRIDGES: usize = 256;
/// Hard capacity of the `HearthShell` clipboard IOC pending bridge (`48 cold + 16 hot`).
pub const MAX_CLIPBOARD_BRIDGES: usize = 64;
/// Hard capacity of the cold `(pid, start_ns) -> entity_key` lookup index.
pub const MAX_PID_INDEX_COLD: usize = 512;
/// Hard capacity of the pinned latched `(pid, start_ns) -> entity_key` index.
pub const MAX_PID_INDEX_LATCH: usize = 256;
/// Maximum pinned PIDs allowed per single latched lineage (prevents fork-bomb starvation).
pub const MAX_PIDS_PER_LATCHED_LINEAGE: usize = 16;
/// Combined PID index capacity (`512 cold + 256 pinned latch`).
pub const MAX_PID_INDEX: usize = MAX_PID_INDEX_COLD + MAX_PID_INDEX_LATCH;
/// Maximum age (`24 h` in `ns`) for cross-PID staged file handoff transfer.
pub const INODE_BRIDGE_TTL_NS: u64 = 86_400_000_000_000;
/// Maximum age (`120 s` in `ns`) for clipboard copy -> terminal execution correlation.
pub const CLIPBOARD_BRIDGE_TTL_NS: u64 = 120_000_000_000;
/// Maximum age (`300 s` in `ns`) for inbound peer -> local service correlation.
pub const PEER_BRIDGE_TTL_NS: u64 = 300_000_000_000;
/// Multi-CPU eBPF ring-buffer backward clock skew tolerance (`50 ms` in `ns`).
pub const BRIDGE_SKEW_TOLERANCE_NS: u64 = 50_000_000;
/// Quiet recovery duration (`60 s` in `ns`) after transient `telemetry_loss`.
pub const TELEMETRY_LOSS_RECOVERY_NS: u64 = 60_000_000_000;
/// Maximum generation TTL (`3 s` in `ns`) for unverified bare PIDs (`start_ns == 0 && lineage == 0`).
pub const UNVERIFIED_PID_TTL_NS: u64 = 3_000_000_000;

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
        "mesh.r3_cluster_swarm",
        "HearthMesh corroborated a multi-process session swarm across independent defenses and tactics.",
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
        "mesh.shadow_cue",
        "HearthMesh (observe-only) noted borderline activity eligible for silent cueing.",
    ),
    (
        "mesh.shadow_advisory",
        "HearthMesh (observe-only) noted corroborated multi-plane activity for review.",
    ),
    (
        "mesh.esys_advisory_only",
        "HearthMesh observed corroborated activity on a protected system component; containment withheld for safety.",
    ),
    (
        "mesh.echo_rejected",
        "HearthMesh rejected a non-physical derived observation to preserve anti-echo independence.",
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
    "cue.deep_probe",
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
    /// Non-zero monotonic correlation sequence ID when triggered by a prior `CueCommand`.
    pub cue_seq: u64,
    /// False if this is a derived echo carrying no fresh independent physical evidence.
    pub independent_physical: bool,
    /// True if telemetry/audit loss occurred (freezes online adaptation immediately).
    pub telemetry_loss: bool,
    /// Real Subjective-Logic vacuity `u in [0.0, 1.0]` (`-1.0` = unset / calibrated default).
    pub epistemic_u: f64,
    /// Expected vacuity reduction `[0.0, 1.0]` (`-1.0` = unset / derive from `u_eff`).
    pub delta_u_exp: f64,
    /// Inter-sensor conflict / dissonance in `[0.0, 1.0]`.
    pub dissonance: f64,
    /// Keyed `(uid, cgroup_id, session_root_hash)` session swarm identifier (`0` = disabled).
    pub session_key: u64,
    /// Taint bitmask (`TAINT_MEMFD | TAINT_DOWNLOAD | TAINT_AGENT | TAINT_IO_URING`).
    pub taint_flags: u32,
    /// True on confused-deputy capability-envelope violation.
    pub out_of_envelope: bool,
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
            cue_seq: 0,
            independent_physical: true,
            telemetry_loss: false,
            epistemic_u: -1.0,
            delta_u_exp: -1.0,
            dissonance: 0.0,
            session_key: 0,
            taint_flags: 0,
            out_of_envelope: false,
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
    /// Number of distinct live MITRE tactics corroborated.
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
    cause_key: u64,
    e_val: f64,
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

    fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.map.get_mut(key).map(|(_, v)| v)
    }

    fn values(&self) -> impl Iterator<Item = &V> {
        self.map.values().map(|(_, v)| v)
    }

    fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.map.values_mut().map(|(_, v)| v)
    }

    fn touch_get(&mut self, key: &K) -> Option<&V> {
        if self.map.contains_key(key) {
            self.seq = self.seq.saturating_add(1);
            let gen = self.seq;
            if let Some((g, _)) = self.map.get_mut(key) {
                *g = gen;
            }
            self.order.push_back((gen, *key));
            if self.order.len() > self.cap.saturating_mul(4) {
                self.compact_order();
            }
        }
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

/// Two-tier flood-protected causal bridge table (`hot` priority tier + `cold` LRU tier).
#[derive(Clone, Debug)]
struct PriorityBridgeTable {
    cold: BoundedTable<u64, BridgeEntry>,
    hot: BTreeMap<u64, BridgeEntry>,
    hot_cap: usize,
    hot_thresh: f64,
    ttl_ns: u64,
}

impl PriorityBridgeTable {
    fn new(cold_cap: usize, hot_cap: usize, hot_thresh: f64, ttl_ns: u64) -> Self {
        Self {
            cold: BoundedTable::new(cold_cap),
            hot: BTreeMap::new(),
            hot_cap,
            hot_thresh,
            ttl_ns,
        }
    }

    fn clear(&mut self) {
        self.cold.clear();
        self.hot.clear();
    }

    fn hot_iter(&self) -> impl Iterator<Item = (&u64, &BridgeEntry)> {
        self.hot.iter()
    }

    fn get(&self, key: &u64) -> Option<BridgeEntry> {
        if let Some(&entry) = self.hot.get(key) {
            return Some(entry);
        }
        self.cold.get(key).copied()
    }

    fn insert(&mut self, key: u64, entry: BridgeEntry, now_ns: u64) {
        if entry.e_val >= self.hot_thresh {
            self.cold.remove(&key);
            if let std::collections::btree_map::Entry::Occupied(mut e) = self.hot.entry(key) {
                e.insert(entry);
                return;
            }
            if self.hot.len() >= self.hot_cap {
                // Evict expired entry first, otherwise lowest e_val, oldest ts, smallest key.
                let mut victim_k: Option<u64> = None;
                let mut victim_expired = false;
                let mut victim_e = f64::INFINITY;
                let mut victim_ts = u64::MAX;
                for (&k, v) in &self.hot {
                    let expired = now_ns.saturating_sub(v.ts_ns) > self.ttl_ns;
                    let better = if expired && !victim_expired {
                        true
                    } else if expired == victim_expired {
                        v.e_val < victim_e
                            || ((v.e_val - victim_e).abs() <= 1e-12
                                && (v.ts_ns < victim_ts
                                    || (v.ts_ns == victim_ts
                                        && victim_k.is_none_or(|vk| k < vk))))
                    } else {
                        false
                    };
                    if better {
                        victim_k = Some(k);
                        victim_expired = expired;
                        victim_e = v.e_val;
                        victim_ts = v.ts_ns;
                    }
                }
                if let Some(vk) = victim_k {
                    if victim_expired || entry.e_val >= victim_e {
                        self.hot.remove(&vk);
                        self.hot.insert(key, entry);
                    } else {
                        self.cold.insert(key, entry);
                    }
                }
            } else {
                self.hot.insert(key, entry);
            }
        } else if !self.hot.contains_key(&key) {
            self.cold.insert(key, entry);
        }
    }
}

/// Unified zero-unsafe **HearthMesh v2** cohesion engine.
#[derive(Clone, Debug)]
pub struct MeshEngine {
    mode: MeshMode,
    voi: VoiGovernor,
    cold: BoundedTable<u64, EntityState>,
    latch: BTreeMap<u64, EntityState>,
    inode_bridge: PriorityBridgeTable,
    peer_bridge: PriorityBridgeTable,
    clipboard_bridge: PriorityBridgeTable,
    clusters: SessionClusterTable,
    calibrator: RuleCalibrator,
    pid_index_cold: BoundedTable<(u32, u64), (u64, bool)>,
    pid_index_latch: BTreeMap<(u32, u64), (u64, u64)>,
    esys_exec_roles: BoundedTable<(u32, u64), BenignRole>,
    exec_roles: BoundedTable<(u32, u64), BenignRole>,
    pid_latch_seq: u64,
    last_global_ts: u64,
    learning_frozen: bool,
    hard_integrity_frozen: bool,
    loss_started_ns: u64,
    total_events: u64,
    fastpath_skipped: u64,
}

impl Default for MeshEngine {
    fn default() -> Self {
        Self::new(MeshMode::Adaptive, MeshPower::Battery)
    }
}

impl MeshEngine {
    /// Construct a fresh `MeshEngine` in the requested mode and power profile.
    pub fn new(mode: MeshMode, power: MeshPower) -> Self {
        Self {
            mode,
            voi: VoiGovernor::new(power),
            cold: BoundedTable::new(MAX_COLD_ENTITIES),
            latch: BTreeMap::new(),
            inode_bridge: PriorityBridgeTable::new(384, 128, 3.5, INODE_BRIDGE_TTL_NS),
            peer_bridge: PriorityBridgeTable::new(192, 64, 3.8, PEER_BRIDGE_TTL_NS),
            clipboard_bridge: PriorityBridgeTable::new(48, 16, 3.5, CLIPBOARD_BRIDGE_TTL_NS),
            clusters: SessionClusterTable::new(),
            calibrator: RuleCalibrator::new(),
            pid_index_cold: BoundedTable::new(MAX_PID_INDEX_COLD),
            pid_index_latch: BTreeMap::new(),
            esys_exec_roles: BoundedTable::new(MAX_ESYS_EXEC_PROVENANCE),
            exec_roles: BoundedTable::new(MAX_NON_ESYS_EXEC_PROVENANCE),
            pid_latch_seq: 0,
            last_global_ts: 0,
            learning_frozen: false,
            hard_integrity_frozen: false,
            loss_started_ns: 0,
            total_events: 0,
            fastpath_skipped: 0,
        }
    }

    /// Worst-case fixed RAM ceiling of all bounded tables (strictly `<= 640 KiB`).
    pub const fn fixed_memory_bytes() -> usize {
        let ent = core::mem::size_of::<EntityState>() + 32;
        let br = core::mem::size_of::<BridgeEntry>() + 32;
        let pid_cold = core::mem::size_of::<((u32, u64), (u64, bool))>() + 32;
        let pid_latch = core::mem::size_of::<((u32, u64), (u64, u64))>() + 32;
        let exec_entry = core::mem::size_of::<((u32, u64), BenignRole)>() + 32;
        (MAX_COLD_ENTITIES + MAX_LATCH_ENTITIES) * ent
            + (MAX_INODE_BRIDGES + MAX_PEER_BRIDGES + MAX_CLIPBOARD_BRIDGES) * br
            + MAX_PID_INDEX_COLD * pid_cold
            + MAX_PID_INDEX_LATCH * pid_latch
            + MAX_EXEC_PROVENANCE * exec_entry
            + SessionClusterTable::fixed_memory_bytes()
            + core::mem::size_of::<RuleCalibrator>()
            + 4096
    }

    /// Return `true` iff `ent` is eligible to hold `E_sys` non-lockout protection for `pid`.
    ///
    /// PID 1 (`systemd`) and already-protected `E_sys` entities retain protection, while an
    /// already-active, latched, or discount-revoked non-`E_sys` entity can NEVER hijack `E_sys`
    /// immunity mid-compromise via `execve("/usr/bin/dbus-daemon")` (`RC-03`).
    fn can_grant_esys(ent: &EntityState, pid: u32) -> bool {
        if pid == 1 || ent.esys_protected {
            return true;
        }
        ent.last_pid == 0
            && !ent.latched
            && ent.active_planes_cached == 0
            && ent.peak_log_e_q == 0
            && !ent.discount_revoked
            && !ent.hard_integrity
            && !ent.hard_canary
    }

    /// Return `true` iff any orthogonal plane other than `exclude_plane` carries live
    /// `tactic` evidence whose pre-discount magnitude is `>= 4.0` (with slow-decay margin `3.9`).
    fn has_strong_prior_tactic(
        ent: &EntityState,
        exclude_plane: Plane,
        tactic: Tactic,
        role: BenignRole,
        now_ns: u64,
    ) -> bool {
        let d = role.discount();
        let bit = tactic.bit();
        for plane in Plane::ALL {
            if plane == exclude_plane {
                continue;
            }
            let (ev, tmask) = ent.plane_effective_e(plane, now_ns);
            if ev <= 1.15 || (tmask & bit) == 0 {
                continue;
            }
            let orig_e = if !ent.discount_revoked && d > 0.0 && d < 1.0 {
                1.0 + (ev - 1.0).max(0.0) / d
            } else {
                ev
            };
            if orig_e >= 3.9 {
                return true;
            }
        }
        false
    }

    /// Register verified executing-binary provenance from a `Kind::Exec | Kind::Execveat`
    /// (`Reason::None`) kernel event so subsequent non-`Exec` cards retain verified
    /// `E_sys`/`BenignRole` classification — immediately revoking sticky `E_sys` roles on
    /// unverified exec while enforcing strictly monotonic `discount_revoked` and blocking
    /// mid-compromise `E_sys` immunity hijacks (`RC-03`, `RC-28`, `RC-29`).
    pub fn register_exec_role(&mut self, pid: u32, start_ns: u64, verified_path: &str) {
        if pid == 0 {
            return;
        }
        let role = BenignRole::from_verified_path(verified_path);
        let pk = (pid, start_ns);
        let mapped_key = self
            .pid_index_latch
            .get(&pk)
            .map(|&(ek, _)| ek)
            .or_else(|| self.pid_index_cold.get(&pk).map(|&(ek, _)| ek));
        let sk = Self::synthetic_pid_key(pid, start_ns);

        // Locate any existing live entity associated with `(pid, start_ns)` before granting E_sys.
        let existing_ent_allows_esys = if let Some(ek) = mapped_key {
            self.latch
                .get(&ek)
                .or_else(|| self.cold.get(&ek))
                .is_none_or(|ent| Self::can_grant_esys(ent, pid))
        } else if let Some(ent) = self.latch.get(&sk).or_else(|| self.cold.get(&sk)) {
            Self::can_grant_esys(ent, pid)
        } else {
            let mut ok = true;
            for ent in self.latch.values() {
                if ent.last_pid == pid && ent.last_start_ns == start_ns {
                    ok &= Self::can_grant_esys(ent, pid);
                }
            }
            for ent in self.cold.values() {
                if ent.last_pid == pid && ent.last_start_ns == start_ns {
                    ok &= Self::can_grant_esys(ent, pid);
                }
            }
            ok
        };
        let had_prior_non_esys_exec = self.exec_roles.get(&pk).is_some();
        let allow_esys =
            pid == 1 || (role.is_esys() && existing_ent_allows_esys && !had_prior_non_esys_exec);

        match role {
            BenignRole::None => {
                self.esys_exec_roles.remove(&pk);
                self.exec_roles.remove(&pk);
            }
            BenignRole::Esys => {
                self.exec_roles.remove(&pk);
                if allow_esys {
                    self.esys_exec_roles.insert(pk, BenignRole::Esys);
                } else {
                    self.esys_exec_roles.remove(&pk);
                }
            }
            other => {
                self.esys_exec_roles.remove(&pk);
                self.exec_roles.insert(pk, other);
            }
        }
        let new_esys = pid == 1 || (role.is_esys() && allow_esys);
        let new_benign = if role.is_esys() {
            BenignRole::None
        } else {
            role
        };
        let sync_ent = |ent: &mut EntityState| {
            if ent.last_pid == pid && ent.last_start_ns == start_ns {
                ent.esys_protected = if new_esys {
                    Self::can_grant_esys(ent, pid)
                } else {
                    false
                };
                ent.benign_role = new_benign;
                // Strictly monotonic: NEVER clear `ent.discount_revoked` on re-exec (`RC-03`).
            }
        };
        let mut updated = false;
        if let Some(ek) = mapped_key {
            if let Some(ent) = self.latch.get_mut(&ek) {
                sync_ent(ent);
                updated = true;
            } else if let Some(ent) = self.cold.get_mut(&ek) {
                sync_ent(ent);
                updated = true;
            }
        }
        if !updated {
            if let Some(ent) = self.latch.get_mut(&sk) {
                sync_ent(ent);
                updated = true;
            } else if let Some(ent) = self.cold.get_mut(&sk) {
                sync_ent(ent);
                updated = true;
            }
        }
        if !updated {
            for ent in self.latch.values_mut() {
                sync_ent(ent);
            }
            for ent in self.cold.values_mut() {
                sync_ent(ent);
            }
        }
    }

    /// Release verified executing-binary provenance when a process exits (`Kind::Exit`, `RC-29`, `RC-34`).
    pub fn unregister_exec_role(&mut self, pid: u32, start_ns: u64) {
        if pid == 0 {
            return;
        }
        let pk = (pid, start_ns);
        self.esys_exec_roles.remove(&pk);
        self.exec_roles.remove(&pk);
        if pid == 1 {
            return;
        }
        let mapped_key = self
            .pid_index_latch
            .get(&pk)
            .map(|&(ek, _)| ek)
            .or_else(|| self.pid_index_cold.get(&pk).map(|&(ek, _)| ek));
        if let Some(ek) = mapped_key {
            if let Some(ent) = self.latch.get_mut(&ek) {
                if ent.last_pid == pid && ent.last_start_ns == start_ns {
                    ent.esys_protected = false;
                    ent.benign_role = BenignRole::None;
                }
            } else if let Some(ent) = self.cold.get_mut(&ek) {
                if ent.last_pid == pid && ent.last_start_ns == start_ns {
                    ent.esys_protected = false;
                    ent.benign_role = BenignRole::None;
                }
            }
        }
    }

    /// Look up cached verified executing-binary role, refreshing LRU recency on hit (`RC-29`).
    fn lookup_exec_role(&mut self, pid: u32, start_ns: u64) -> BenignRole {
        if pid == 0 {
            return BenignRole::None;
        }
        let pk = (pid, start_ns);
        if let Some(&role) = self.esys_exec_roles.touch_get(&pk) {
            return role;
        }
        self.exec_roles
            .touch_get(&pk)
            .copied()
            .unwrap_or(BenignRole::None)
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
            if matches!(mode, MeshMode::Off) {
                self.clusters.clear();
            }
        }
    }

    /// Update power posture (`Battery` vs `AcPower`).
    pub fn set_power(&mut self, power: MeshPower) {
        self.voi.set_power(power);
    }

    /// Update continuous power, SoC, thermal, and C0-piggyback telemetry.
    pub fn set_power_telemetry(&mut self, tel: PowerTelemetry) {
        self.voi.set_power_telemetry(tel);
    }

    /// Current power, SoC, thermal, and C0-piggyback telemetry snapshot.
    pub const fn power_telemetry(&self) -> PowerTelemetry {
        self.voi.power_telemetry()
    }

    /// Record benign feedback for `rule_slot` (clamped `[0.85, 1.15]`, no-op when frozen).
    pub fn record_benign_feedback(&mut self, rule_slot: u8, _ts_ns: u64) {
        self.calibrator
            .record_benign_feedback(rule_slot, self.learning_frozen());
    }

    /// Record confirmed true-positive feedback for `rule_slot` (clamped `[0.85, 1.15]`, no-op when frozen).
    pub fn record_confirmed_tp(&mut self, rule_slot: u8, _ts_ns: u64) {
        self.calibrator
            .record_confirmed_tp(rule_slot, self.learning_frozen());
    }

    /// Return the anchor-bounded multiplier `[0.85, 1.15]` for `rule_slot`.
    pub fn rule_multiplier(&self, rule_slot: u8) -> f64 {
        self.calibrator.multiplier(rule_slot)
    }

    /// Export a zero-PII HMAC-SHA256 authenticated cross-reboot checkpoint (`<= 32 KiB`).
    pub fn export_checkpoint(
        &self,
        key: &[u8],
        boot_offset_ns: u64,
        saved_boottime_ns: u64,
    ) -> Result<Vec<u8>, &'static str> {
        checkpoint::export_checkpoint(self, key, boot_offset_ns, saved_boottime_ns)
    }

    /// Import and strictly verify a zero-PII HMAC-SHA256 checkpoint (fail-closed before mutation).
    pub fn import_checkpoint(
        &mut self,
        blob: &[u8],
        key: &[u8],
        now_boottime_ns: u64,
    ) -> Result<(), &'static str> {
        checkpoint::import_checkpoint(self, blob, key, now_boottime_ns)
    }

    /// Whether online learning across companion engines is frozen.
    pub const fn learning_frozen(&self) -> bool {
        self.hard_integrity_frozen || self.learning_frozen
    }

    /// Resume online learning after a transient `telemetry_loss` recovery window.
    /// Never clears a `hard_integrity` (`R5`) kernel compromise latch!
    pub fn resume_learning(&mut self) {
        if !self.hard_integrity_frozen {
            self.learning_frozen = false;
            self.loss_started_ns = 0;
        }
    }

    /// Explicit operator-authorized reset after offline recovery from an `R5` compromise.
    pub fn force_resume_after_integrity_reset(&mut self) {
        self.learning_frozen = false;
        self.hard_integrity_frozen = false;
        self.loss_started_ns = 0;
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
            learning_frozen: self.learning_frozen(),
            fixed_memory_bytes: Self::fixed_memory_bytes(),
        }
    }

    fn bridge_ts_valid(raw_ts: u64, src_ts: u64, ttl_ns: u64) -> bool {
        raw_ts.saturating_add(BRIDGE_SKEW_TOLERANCE_NS) >= src_ts
            && raw_ts.saturating_sub(src_ts) <= ttl_ns
    }

    fn synthetic_pid_key(pid: u32, start_ns: u64) -> u64 {
        let mut h = u64::from(pid)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ start_ns.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h = (h ^ (h >> 30)).wrapping_mul(0x94D0_49BB_1331_11EB);
        h ^= h >> 31;
        0x5000_0000_0000_0000 | (h & 0x0FFF_FFFF_FFFF_FFFF)
    }

    fn merge_entity_into(src: &EntityState, dst: &mut EntityState, raw_ts: u64) -> u64 {
        // Strictly monotonic merge clock: never resurrect expired synthetic evidence on backward ts!
        let merge_ts = raw_ts.max(src.last_seen_ns).max(dst.last_seen_ns).max(1);
        dst.last_seen_ns = merge_ts;
        if src.last_pid > 0
            && src.last_pid == dst.last_pid
            && src.last_start_ns == dst.last_start_ns
            && (dst.last_pid == 1
                || dst.esys_protected
                || (!dst.latched && dst.active_planes_cached == 0 && !dst.discount_revoked))
        {
            dst.esys_protected |= src.esys_protected;
        }
        dst.discount_revoked |= src.discount_revoked;
        dst.hard_integrity |= src.hard_integrity;
        dst.hard_canary |= src.hard_canary;
        if matches!(dst.benign_role, BenignRole::None)
            && !matches!(src.benign_role, BenignRole::None)
        {
            dst.benign_role = src.benign_role;
        }
        for idx in 0..9 {
            if let (Some(&s_ts), Some(d_ts)) = (src.last_cue_ts.get(idx), dst.last_cue_ts.get_mut(idx)) {
                *d_ts = (*d_ts).max(s_ts);
            }
        }
        // Preserve unkeyed plane evidence + exact tactics_mask (no phantom Tactic::Execution!).
        for plane in Plane::ALL {
            if let Some(pe) = src.planes.get(plane.idx()) {
                let ev_val = pe.effective_e(merge_ts);
                if ev_val > 1.05 {
                    dst.merge_plane_with_tmask(plane, ev_val, merge_ts, 0, pe.tactics_mask);
                }
            }
        }
        // Replay ALL live CauseSlots verbatim so zero causes are dropped on merge!
        for slot in &src.cause_ring {
            if slot.cause_key != 0 {
                let ev_val = slot.effective_e(merge_ts);
                if ev_val > 1.05 {
                    if let Some(pl) = Plane::from_u8(slot.plane) {
                        dst.merge_plane_with_tmask(
                            pl,
                            ev_val,
                            merge_ts,
                            slot.cause_key,
                            slot.tactics_mask,
                        );
                    }
                }
            }
        }
        merge_ts
    }

    /// Single canonical bounded insert into `pid_index_latch` (`<= MAX_PID_INDEX_LATCH`,
    /// `<= MAX_PIDS_PER_LATCHED_LINEAGE` per lineage, priority-protected against low-tier churn).
    fn pin_latched_pid(&mut self, pk: (u32, u64), entity_key: u64, owner_prio: (u8, u16)) {
        self.pid_latch_seq = self.pid_latch_seq.saturating_add(1);
        let seq = self.pid_latch_seq;
        if let std::collections::btree_map::Entry::Occupied(mut e) = self.pid_index_latch.entry(pk)
        {
            e.insert((entity_key, seq));
            return;
        }

        // 1. Enforce per-lineage cap (<= 16) so 1 fork-bombing lineage never fills the table.
        let mut lin_count = 0usize;
        let mut oldest_lin: Option<((u32, u64), u64)> = None;
        for (&k, &(ek, s)) in &self.pid_index_latch {
            if ek == entity_key {
                lin_count += 1;
                if oldest_lin.is_none_or(|(ok, os)| s < os || (s == os && k < ok)) {
                    oldest_lin = Some((k, s));
                }
            }
        }
        if lin_count >= MAX_PIDS_PER_LATCHED_LINEAGE {
            if let Some((ok, _)) = oldest_lin {
                self.pid_index_latch.remove(&ok);
            }
        }

        // 2. Enforce strict global ceiling (<= 256): prune stale entries first, then evict
        //    strictly by lowest owner priority -> oldest seq -> smallest pk.
        if self.pid_index_latch.len() >= MAX_PID_INDEX_LATCH {
            let stale: Vec<(u32, u64)> = self
                .pid_index_latch
                .iter()
                .filter_map(|(&k, &(ek, _))| {
                    if ek != entity_key && !self.latch.contains_key(&ek) {
                        Some(k)
                    } else {
                        None
                    }
                })
                .collect();
            for sk in stale {
                self.pid_index_latch.remove(&sk);
            }
        }

        if self.pid_index_latch.len() >= MAX_PID_INDEX_LATCH {
            let mut victim_k: Option<(u32, u64)> = None;
            let mut victim_rank = (u8::MAX, u16::MAX, u64::MAX, (u32::MAX, u64::MAX));
            for (&k, &(ek, s)) in &self.pid_index_latch {
                let (et, ep) = if ek == entity_key {
                    owner_prio
                } else {
                    self.latch
                        .get(&ek)
                        .map(|e| {
                            let lp = e.latch_priority();
                            (lp.0, lp.1)
                        })
                        .unwrap_or((0, 0))
                };
                let rank = (et, ep, s, k);
                if rank < victim_rank {
                    victim_rank = rank;
                    victim_k = Some(k);
                }
            }
            let can_evict = owner_prio.0 > victim_rank.0
                || (owner_prio.0 == victim_rank.0 && owner_prio.1 >= victim_rank.1);
            if can_evict {
                if let Some(vk) = victim_k {
                    self.pid_index_latch.remove(&vk);
                }
            } else {
                return;
            }
        }

        self.pid_index_latch.insert(pk, (entity_key, seq));
    }

    fn resolve_entity_key(&mut self, obs: &MeshObservation, raw_ts: u64) -> (u64, bool) {
        if obs.lineage_id > 0 {
            if obs.pid > 0 {
                let pk = (obs.pid, obs.start_ns);
                let prev_key = self
                    .pid_index_latch
                    .get(&pk)
                    .map(|&(ek, _)| ek)
                    .or_else(|| self.pid_index_cold.get(&pk).map(|&(ek, _)| ek));
                if let Some(old_k) = prev_key {
                    if old_k != obs.lineage_id {
                        let old_ent = self
                            .latch
                            .remove(&old_k)
                            .or_else(|| self.cold.remove(&old_k));
                        if let Some(mut prior_ent) = old_ent {
                            if prior_ent.is_synthetic {
                                self.pid_index_latch.remove(&pk);
                                // Enforce UNVERIFIED_PID_TTL_NS (3 s) on bare PIDs (`start_ns == 0`)
                                // before merging into a newly arriving lineage (`RC-32`).
                                let bare_expired = obs.start_ns == 0
                                    && prior_ent.last_start_ns == 0
                                    && prior_ent.last_seen_ns > 0
                                    && raw_ts.saturating_sub(prior_ent.last_seen_ns)
                                        > UNVERIFIED_PID_TTL_NS;
                                if !bare_expired {
                                    let mut target =
                                        self.take_or_create_entity(obs.lineage_id, raw_ts, false);
                                    let merge_ts =
                                        Self::merge_entity_into(&prior_ent, &mut target, raw_ts);
                                    let (le, am, _) = target.compute_fusion(merge_ts);
                                    target.active_planes_cached = am.count_ones() as u8;
                                    target.peak_log_e_q = target
                                        .peak_log_e_q
                                        .max((le.clamp(0.0, 60.0) * 1000.0) as u16);
                                    let promote = target.latched
                                        || prior_ent.latched
                                        || le >= self.mode.thresholds().0
                                        || target.hard_integrity
                                        || target.hard_canary;
                                    self.store_entity(target, promote);
                                }
                            } else if obs.start_ns > 0 {
                                // Exact same `(pid, start_ns)` process incarnation reported under a
                                // second non-synthetic lineage ID (e.g. `hearth-fusion::Graph::serial`
                                // vs `hearth-wall` kernel `start ^ (pid << 32)`): fuse cleanly into
                                // the canonical `old_k` entity (`RC-02`). Different PIDs or recycled
                                // PIDs with distinct `start_ns` never share `pk` and never fuse.
                                let incoming_ent = self
                                    .latch
                                    .remove(&obs.lineage_id)
                                    .or_else(|| self.cold.remove(&obs.lineage_id));
                                let mut promote = prior_ent.latched;
                                if let Some(inc) = incoming_ent {
                                    let merge_ts =
                                        Self::merge_entity_into(&inc, &mut prior_ent, raw_ts);
                                    let (le, am, _) = prior_ent.compute_fusion(merge_ts);
                                    prior_ent.active_planes_cached = am.count_ones() as u8;
                                    prior_ent.peak_log_e_q = prior_ent
                                        .peak_log_e_q
                                        .max((le.clamp(0.0, 60.0) * 1000.0) as u16);
                                    promote = promote
                                        || inc.latched
                                        || le >= self.mode.thresholds().0
                                        || prior_ent.hard_integrity
                                        || prior_ent.hard_canary;
                                    for (ek, _) in self.pid_index_cold.values_mut() {
                                        if *ek == obs.lineage_id {
                                            *ek = old_k;
                                        }
                                    }
                                    for (ek, _) in self.pid_index_latch.values_mut() {
                                        if *ek == obs.lineage_id {
                                            *ek = old_k;
                                        }
                                    }
                                }
                                self.store_entity(prior_ent, promote);
                                self.pid_index_cold.insert(pk, (old_k, false));
                                if let Some(latched_ent) = self.latch.get(&old_k) {
                                    let lp = latched_ent.latch_priority();
                                    self.pin_latched_pid(pk, old_k, (lp.0, lp.1));
                                }
                                return (old_k, false);
                            } else {
                                self.store_entity(prior_ent, false);
                            }
                        }
                    }
                }
                self.pid_index_cold.insert(pk, (obs.lineage_id, false));
                if let Some(latched_ent) = self.latch.get(&obs.lineage_id) {
                    let lp = latched_ent.latch_priority();
                    self.pin_latched_pid(pk, obs.lineage_id, (lp.0, lp.1));
                }
            }
            return (obs.lineage_id, false);
        }
        if obs.pid > 0 {
            let pk = (obs.pid, obs.start_ns);
            if let Some(&(existing, _)) = self.pid_index_latch.get(&pk) {
                let ent_ref = self.latch.get(&existing);
                // Enforce UNVERIFIED_PID_TTL_NS (3 s) for bare PIDs (`start_ns == 0`) regardless
                // of `is_synthetic`, preventing recycled PIDs from inheriting stale lineages (`RC-35`).
                let bare_expired = obs.start_ns == 0
                    && match ent_ref {
                        Some(e) => {
                            e.last_seen_ns == 0
                                || e.last_pid != obs.pid
                                || e.last_start_ns != 0
                                || raw_ts.saturating_sub(e.last_seen_ns) > UNVERIFIED_PID_TTL_NS
                        }
                        None => true,
                    };
                if bare_expired {
                    let was_synth = ent_ref.is_some_and(|e| e.is_synthetic);
                    self.pid_index_latch.remove(&pk);
                    self.pid_index_cold.remove(&pk);
                    if was_synth {
                        self.latch.remove(&existing);
                        self.cold.remove(&existing);
                    }
                } else {
                    let was_synth = ent_ref.map(|e| e.is_synthetic).unwrap_or(false);
                    return (existing, was_synth);
                }
            }
            if let Some(&(existing, was_synth)) = self.pid_index_cold.touch_get(&pk) {
                if obs.start_ns == 0 {
                    let ent_ref = self.latch.get(&existing).or_else(|| self.cold.get(&existing));
                    let bare_expired = match ent_ref {
                        Some(e) => {
                            e.last_seen_ns == 0
                                || e.last_pid != obs.pid
                                || e.last_start_ns != 0
                                || raw_ts.saturating_sub(e.last_seen_ns) > UNVERIFIED_PID_TTL_NS
                        }
                        None => true,
                    };
                    if bare_expired {
                        let is_s = ent_ref.is_some_and(|e| e.is_synthetic);
                        self.pid_index_cold.remove(&pk);
                        if is_s {
                            self.latch.remove(&existing);
                            self.cold.remove(&existing);
                        }
                    } else {
                        return (existing, was_synth);
                    }
                } else {
                    return (existing, was_synth);
                }
            }
            let synth = Self::synthetic_pid_key(obs.pid, obs.start_ns);
            if obs.start_ns == 0 {
                let stale_synth = self
                    .latch
                    .get(&synth)
                    .or_else(|| self.cold.get(&synth))
                    .is_some_and(|e| {
                        e.is_synthetic
                            && (e.last_seen_ns == 0
                                || raw_ts.saturating_sub(e.last_seen_ns) > UNVERIFIED_PID_TTL_NS)
                    });
                if stale_synth {
                    self.latch.remove(&synth);
                    self.cold.remove(&synth);
                }
            }
            self.pid_index_cold.insert(pk, (synth, true));
            return (synth, true);
        }
        if obs.peer_hash > 0 {
            return (
                0x7000_0000_0000_0000 | (obs.peer_hash & 0x0FFF_FFFF_FFFF_FFFF),
                false,
            );
        }
        if obs.artifact_ino > 0 {
            return (
                0x6000_0000_0000_0000 | (obs.artifact_ino & 0x0FFF_FFFF_FFFF_FFFF),
                false,
            );
        }
        if obs.hard_invariant && matches!(obs.plane, Plane::Integrity) {
            return (0x7FFF_FFFF_FFFF_FFFF, false);
        }
        (0, false)
    }

    fn take_or_create_entity(&mut self, key: u64, mono_ts: u64, is_synth: bool) -> EntityState {
        if let Some(ent) = self.latch.remove(&key) {
            return ent;
        }
        if let Some(ent) = self.cold.remove(&key) {
            return ent;
        }
        let mut ent = EntityState::new(key, mono_ts);
        ent.is_synthetic = is_synth;
        ent
    }

    fn store_entity(&mut self, mut ent: EntityState, promote_latch: bool) {
        if promote_latch {
            ent.latched = true;
        }
        let key = ent.entity_key;
        if ent.latched {
            if !self.latch.contains_key(&key) && self.latch.len() >= MAX_LATCH_ENTITIES {
                let new_prio = ent.latch_priority();
                let mut victim_k: Option<u64> = None;
                let mut victim_prio = (u8::MAX, u16::MAX, u64::MAX);
                for (&k, v) in &self.latch {
                    let vp = v.latch_priority();
                    if vp < victim_prio || (vp == victim_prio && victim_k.is_none_or(|vk| k < vk)) {
                        victim_prio = vp;
                        victim_k = Some(k);
                    }
                }
                let can_evict = new_prio.0 > victim_prio.0
                    || (new_prio.0 == victim_prio.0 && new_prio.1 >= victim_prio.1);
                if can_evict {
                    if let Some(vk) = victim_k {
                        if let Some(evicted) = self.latch.remove(&vk) {
                            let dead_pks: Vec<(u32, u64)> = self
                                .pid_index_latch
                                .iter()
                                .filter_map(|(&pk, &(ek, _))| {
                                    if ek == evicted.entity_key {
                                        Some(pk)
                                    } else {
                                        None
                                    }
                                })
                                .collect();
                            for dpk in dead_pks {
                                self.pid_index_latch.remove(&dpk);
                            }
                        }
                    }
                } else {
                    ent.latched = false;
                    self.cold.insert(key, ent);
                    return;
                }
            }
            let last_pid = ent.last_pid;
            let last_start = ent.last_start_ns;
            let lp = ent.latch_priority();
            self.latch.insert(key, ent);
            if last_pid > 0 {
                self.pin_latched_pid((last_pid, last_start), key, (lp.0, lp.1));
            }
        } else {
            self.cold.insert(key, ent);
        }
    }

    fn apply_causal_bridges(
        &mut self,
        obs: &MeshObservation,
        ent: &mut EntityState,
        e_eff: f64,
        raw_ts: u64,
        mono_ts: u64,
    ) {
        // 1. Publish producer edges (preserve cause_key for cross-PID Vovk-Wang dedup!)
        if obs.artifact_ino > 0
            && ((matches!(obs.edge_kind, EdgeKind::FileWrite) && e_eff >= 2.2)
                || (matches!(obs.plane, Plane::Static) && e_eff >= 2.5))
        {
            self.inode_bridge.insert(
                obs.artifact_ino,
                BridgeEntry {
                    src_entity: ent.entity_key,
                    ts_ns: raw_ts,
                    cause_key: obs.cause_key,
                    e_val: e_eff,
                    plane: obs.plane,
                    tactic: obs.tactic,
                },
                mono_ts,
            );
        }
        if matches!(obs.edge_kind, EdgeKind::Clipboard) && obs.peer_hash > 0 && e_eff >= 2.5 {
            self.clipboard_bridge.insert(
                obs.peer_hash,
                BridgeEntry {
                    src_entity: ent.entity_key,
                    ts_ns: raw_ts,
                    cause_key: obs.cause_key,
                    e_val: e_eff,
                    plane: Plane::Intent,
                    tactic: obs.tactic,
                },
                mono_ts,
            );
        }
        if matches!(obs.edge_kind, EdgeKind::InboundSrv) && obs.peer_hash > 0 && e_eff >= 3.0 {
            self.peer_bridge.insert(
                obs.peer_hash,
                BridgeEntry {
                    src_entity: ent.entity_key,
                    ts_ns: raw_ts,
                    cause_key: obs.cause_key,
                    e_val: e_eff,
                    plane: obs.plane,
                    tactic: obs.tactic,
                },
                mono_ts,
            );
        }

        // 2. Consume attenuated upstream causal edges (50ms skew tolerant + cause_key preserved)
        if obs.artifact_ino > 0 && matches!(obs.edge_kind, EdgeKind::FileRead) {
            if let Some(src) = self.inode_bridge.get(&obs.artifact_ino) {
                if src.src_entity != ent.entity_key
                    && Self::bridge_ts_valid(raw_ts, src.ts_ns, INODE_BRIDGE_TTL_NS)
                {
                    let xfer = 1.0 + (src.e_val - 1.0) * HOP_ATTENUATION;
                    ent.merge_plane_evidence(src.plane, xfer, mono_ts, src.cause_key, src.tactic);
                }
            }
        }
        if obs.peer_hash > 0 && matches!(obs.edge_kind, EdgeKind::ClipboardExec) {
            if let Some(clip) = self.clipboard_bridge.get(&obs.peer_hash) {
                if Self::bridge_ts_valid(raw_ts, clip.ts_ns, CLIPBOARD_BRIDGE_TTL_NS) {
                    let xfer = 1.0 + (clip.e_val - 1.0) * HOP_ATTENUATION;
                    ent.merge_plane_evidence(
                        Plane::Intent,
                        xfer,
                        mono_ts,
                        clip.cause_key,
                        clip.tactic,
                    );
                }
            }
        }
        if obs.peer_hash > 0 && obs.pid > 0 {
            if let Some(pb) = self.peer_bridge.get(&obs.peer_hash) {
                if pb.src_entity != ent.entity_key
                    && Self::bridge_ts_valid(raw_ts, pb.ts_ns, PEER_BRIDGE_TTL_NS)
                {
                    let xfer = 1.0 + (pb.e_val - 1.0) * HOP_ATTENUATION;
                    ent.merge_plane_evidence(pb.plane, xfer, mono_ts, pb.cause_key, pb.tactic);
                }
            }
        }
        if matches!(obs.edge_kind, EdgeKind::Spawn)
            && obs.target_lineage > 0
            && obs.target_lineage != ent.entity_key
        {
            // Taint-conditioned hop attenuation (`0.90` high-risk tainted, `0.78` default).
            let atten = if (obs.taint_flags & TAINT_HIGH_RISK) != 0 {
                HOP_ATTENUATION_TAINTED
            } else {
                HOP_ATTENUATION
            };
            // Pure read of parent planes: preserve parent's OWN tactics_mask (never child obs.tactic!).
            let parent_snap = self
                .latch
                .get(&obs.target_lineage)
                .or_else(|| self.cold.get(&obs.target_lineage))
                .copied();
            if let Some(parent) = parent_snap {
                for plane in Plane::ALL {
                    let (ev_val, ptmask) = parent.plane_effective_e(plane, mono_ts);
                    if ev_val > 1.5 {
                        let xfer = 1.0 + (ev_val - 1.0) * atten;
                        let p_ck = parent.plane_dominant_cause(plane, mono_ts);
                        ent.merge_plane_with_tmask(plane, xfer, mono_ts, p_ck, ptmask);
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_surgical_cues(
        &mut self,
        obs: &MeshObservation,
        ent: &mut EntityState,
        log_e: f64,
        active_mask: u8,
        level: u8,
        ent_ts: u64,
        voi_ts: u64,
        confused_deputy_revoked: bool,
    ) -> Vec<CueCommand> {
        let mut cues = Vec::new();
        if matches!(self.mode, MeshMode::Off) {
            return cues;
        }
        // Anti-loop guard: ONLY genuinely issued cue sequence IDs suppress re-cueing on < R3!
        let valid_cued_reply = self.voi.is_valid_issued_cue(obs.cue_seq);
        if valid_cued_reply && level < 3 && !ent.hard_integrity && !ent.hard_canary {
            return cues;
        }
        let strict_mode = matches!(self.mode, MeshMode::Strict);
        let r1_thresh = self.mode.thresholds().0;
        let lin = if obs.lineage_id > 0 { obs.lineage_id } else { ent.entity_key };
        let evsi = EvsiContext {
            active_mask,
            e_value: obs.e_value,
            epistemic_u: obs.epistemic_u,
            delta_u_exp: obs.delta_u_exp,
            dissonance: obs.dissonance,
            tactic: obs.tactic,
        };
        let gain = log_e.max(
            if obs.e_value.is_finite() && obs.e_value >= 0.0 {
                obs.e_value.min(1000.0)
            } else {
                1.0
            }
            .max(1.0)
            .ln(),
        );
        let mut emit = |gov: &mut VoiGovernor,
                        kind: CueKind,
                        ent: &mut EntityState,
                        critical: bool,
                        bypass_evsi: bool| {
            if let Some(c) = gov.try_emit_evsi_opt(
                kind, gain, &evsi, ent, voi_ts, obs.plane, obs.pid, lin, obs.artifact_ino,
                obs.peer_hash, critical, bypass_evsi, strict_mode,
            ) {
                cues.push(c);
            }
        };

        if confused_deputy_revoked
            && matches!(self.mode, MeshMode::Adaptive | MeshMode::Strict)
            && !ent.esys_protected
        {
            emit(&mut self.voi, CueKind::WallEgressScrutiny, ent, false, true);
            if obs.pid > 1 {
                emit(&mut self.voi, CueKind::MemInspect, ent, false, true);
            }
        }
        if matches!(obs.plane, Plane::Intent) && obs.e_value >= 3.5 && obs.peer_hash > 0 {
            emit(&mut self.voi, CueKind::WallWatchIoc, ent, false, false);
        }
        // Check LIVE analytical plane evidence (> 1.15) on the entity's own clock!
        let mem_already_present = ent.plane_effective_e(Plane::Memory, ent_ts).0 > 1.15;
        let should_cue_mem = obs.pid > 1
            && !mem_already_present
            && ((matches!(obs.plane, Plane::Static | Plane::Kernel) && log_e >= r1_thresh)
                || (matches!(obs.plane, Plane::Network)
                    && matches!(obs.edge_kind, EdgeKind::InboundSrv)
                    && obs.e_value >= 3.8)
                || (matches!(obs.plane, Plane::Deception) && obs.e_value >= 4.5));
        if should_cue_mem {
            emit(&mut self.voi, CueKind::MemInspect, ent, false, false);
            if strict_mode && matches!(obs.plane, Plane::Static | Plane::Kernel) {
                emit(&mut self.voi, CueKind::WallEgressScrutiny, ent, false, false);
            }
        }
        if matches!(obs.plane, Plane::Deception) && obs.e_value >= 4.5 && obs.pid > 1 {
            emit(&mut self.voi, CueKind::WallEgressScrutiny, ent, false, false);
            emit(&mut self.voi, CueKind::ProbeScan, ent, false, false);
        }
        let has_static = ent.plane_effective_e(Plane::Static, ent_ts).0 > 1.15;
        let has_decep = ent.plane_effective_e(Plane::Deception, ent_ts).0 > 1.15;
        if (has_static && has_decep && log_e >= 2.0)
            || (level >= 2 && matches!(obs.tactic, Tactic::Impact))
        {
            emit(&mut self.voi, CueKind::ImmunePreShadow, ent, false, false);
        }
        if matches!(obs.plane, Plane::Immune) && obs.e_value >= 5.0 {
            if obs.pid > 1 {
                emit(&mut self.voi, CueKind::WallEgressHold, ent, true, false);
            }
            if obs.artifact_ino > 0 {
                emit(&mut self.voi, CueKind::ProbeScan, ent, false, false);
            }
        }
        if matches!(obs.plane, Plane::Static)
            && ((1.0..5.0).contains(&obs.e_value) || obs.artifact_ino > 0)
        {
            emit(&mut self.voi, CueKind::DeepProbe, ent, false, false);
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
                learning_frozen: self.learning_frozen(),
                ..MeshVerdict::default()
            };
        }

        // Monotonic clock guard: keep `raw_ts` for skew-tolerant bridge checks,
        // and clamp `mono_ts` strictly non-decreasing for decay & VoI buckets.
        let raw_ts = if obs.ts_ns == 0 {
            self.last_global_ts.max(1)
        } else {
            obs.ts_ns
        };
        let mono_ts = raw_ts.max(self.last_global_ts).max(1);
        self.last_global_ts = mono_ts;

        // Overflow-free transient loss recovery after 60s quiet window; NEVER auto-resume hard_integrity.
        if !obs.telemetry_loss
            && !self.hard_integrity_frozen
            && self.learning_frozen
            && self.loss_started_ns > 0
            && mono_ts.saturating_sub(self.loss_started_ns) >= TELEMETRY_LOSS_RECOVERY_NS
        {
            self.learning_frozen = false;
            self.loss_started_ns = 0;
        }

        // Strict Unconditional Anti-Echo Gate (AERS-2): reject ANY non-physical echo!
        if !obs.independent_physical {
            self.fastpath_skipped = self.fastpath_skipped.saturating_add(1);
            return MeshVerdict {
                rule_id: "mesh.echo_rejected",
                skipped_fastpath: true,
                learning_frozen: self.learning_frozen(),
                ..MeshVerdict::default()
            };
        }

        // Host-global FreezeLearners transition handled BEFORE ekey == 0 early return!
        let mut global_cues = Vec::new();
        let is_hard_integrity = obs.hard_invariant && matches!(obs.plane, Plane::Integrity);
        if obs.telemetry_loss || is_hard_integrity {
            if is_hard_integrity {
                self.hard_integrity_frozen = true;
            } else {
                self.loss_started_ns = mono_ts;
            }
            self.learning_frozen = true;
            if let Some(c) = self.voi.try_emit_global_freeze(
                mono_ts,
                obs.plane,
                obs.pid,
                obs.lineage_id,
                obs.artifact_ino,
                obs.peer_hash,
            ) {
                global_cues.push(c);
            }
        }

        let e_raw = if obs.e_value.is_finite() && obs.e_value >= 0.0 {
            obs.e_value.min(1000.0)
        } else {
            1.0
        };

        // Tier-0 Quiescent Fast-Path Skip (Attentional Cascade; never skip out_of_envelope `RC-01`).
        if e_raw <= 1.25
            && !obs.hard_invariant
            && matches!(obs.edge_kind, EdgeKind::None)
            && !obs.telemetry_loss
            && !obs.out_of_envelope
        {
            self.fastpath_skipped = self.fastpath_skipped.saturating_add(1);
            return MeshVerdict {
                rule_id: "mesh.none",
                cues: global_cues,
                skipped_fastpath: true,
                learning_frozen: self.learning_frozen(),
                ..MeshVerdict::default()
            };
        }

        let (ekey, is_synth) = self.resolve_entity_key(obs, raw_ts);
        if ekey == 0 {
            let skipped = global_cues.is_empty();
            if skipped {
                self.fastpath_skipped = self.fastpath_skipped.saturating_add(1);
            }
            return MeshVerdict {
                rule_id: "mesh.none",
                cues: global_cues,
                skipped_fastpath: skipped,
                learning_frozen: self.learning_frozen(),
                ..MeshVerdict::default()
            };
        }

        let mut ent = self.take_or_create_entity(ekey, raw_ts, is_synth);
        // Per-entity monotonic clock: never warped forward by an unrelated entity's future timestamp!
        let ent_ts = raw_ts.max(ent.last_seen_ns).max(1);
        // Ephemeral generation reset for unverified bare PIDs (`start_ns == 0 && lineage == 0`).
        if obs.pid > 0
            && obs.start_ns == 0
            && obs.lineage_id == 0
            && ent.is_synthetic
            && ent.last_start_ns == 0
            && ent.last_seen_ns > 0
            && ent_ts.saturating_sub(ent.last_seen_ns) > UNVERIFIED_PID_TTL_NS
        {
            self.pid_index_latch.remove(&(obs.pid, 0));
            ent = EntityState::new(ekey, raw_ts);
            ent.is_synthetic = true;
        }
        let raw_obs_role = if !matches!(obs.benign_role, BenignRole::None) {
            obs.benign_role
        } else if obs.pid > 0 {
            self.lookup_exec_role(obs.pid, obs.start_ns)
        } else {
            BenignRole::None
        };
        let prior_clean_esys = Self::can_grant_esys(&ent, obs.pid);
        let effective_obs_role = if raw_obs_role.is_esys() && !prior_clean_esys {
            BenignRole::None
        } else {
            raw_obs_role
        };
        let same_proc = obs.pid == 0
            || ent.last_pid == 0
            || (obs.pid == ent.last_pid && obs.start_ns == ent.last_start_ns);
        ent.last_seen_ns = ent_ts;
        if obs.pid > 0 {
            ent.last_pid = obs.pid;
            ent.last_start_ns = obs.start_ns;
        }

        if obs.pid == 1 || effective_obs_role.is_esys() {
            ent.esys_protected = true;
            if effective_obs_role.is_esys() {
                ent.benign_role = BenignRole::None;
            }
        } else if !same_proc {
            // Different non-E_sys PID within a shared lineage never inherits parent E_sys/benign immunity.
            // `discount_revoked` is strictly monotonic (one-way sticky) per entity lifecycle (`RC-03`).
            ent.esys_protected = false;
            ent.benign_role = effective_obs_role;
        } else if !matches!(effective_obs_role, BenignRole::None)
            && matches!(ent.benign_role, BenignRole::None)
        {
            ent.benign_role = effective_obs_role;
        }

        let obs_has_role = !matches!(effective_obs_role, BenignRole::None);
        let role = if obs_has_role {
            effective_obs_role
        } else {
            ent.benign_role
        };
        let (_, pre_active_mask, _, pre_tactics_mask) = ent.compute_fusion_with_tactics(ent_ts);
        let pre_planes = pre_active_mask.count_ones();
        let is_new_plane = (pre_active_mask & obs.plane.bit()) == 0;
        let has_prior_cred = (pre_tactics_mask & u32::from(Tactic::Credential.bit())) != 0;
        let has_prior_exfil = (pre_tactics_mask & u32::from(Tactic::ExfilC2.bit())) != 0;
        let (kern_e, kern_tmask) = ent.plane_effective_e(Plane::Kernel, ent_ts);
        let prior_kernel_cred = kern_e >= 2.25 && (kern_tmask & Tactic::Credential.bit()) != 0;
        let is_persist_revocable = matches!(
            role,
            BenignRole::Build
                | BenignRole::Ide
                | BenignRole::Browser
                | BenignRole::Container
                | BenignRole::Backup
                | BenignRole::PwdMgr
                | BenignRole::Gaming
                | BenignRole::Server
        );
        let is_cred_revocable = is_persist_revocable || matches!(role, BenignRole::Pkg);
        let strong_prior_cred = is_cred_revocable
            && Self::has_strong_prior_tactic(&ent, obs.plane, Tactic::Credential, role, ent_ts);
        let strong_prior_persist = is_cred_revocable
            && Self::has_strong_prior_tactic(&ent, obs.plane, Tactic::Persistence, role, ent_ts);
        let persist_revoke =
            is_persist_revocable && matches!(obs.tactic, Tactic::Persistence) && e_raw >= 3.5;
        let corroborated_exfil_revoke = is_cred_revocable
            && e_raw >= 3.2
            && is_new_plane
            && matches!(obs.tactic, Tactic::ExfilC2)
            && (strong_prior_cred || strong_prior_persist);
        let cred_exfil_revoke = corroborated_exfil_revoke
            || (is_cred_revocable
                && e_raw >= 3.5
                && ((has_prior_cred && matches!(obs.tactic, Tactic::ExfilC2))
                    || (has_prior_exfil && matches!(obs.tactic, Tactic::Credential))
                    || (matches!(obs.plane, Plane::Kernel)
                        && matches!(obs.tactic, Tactic::Credential)
                        && e_raw >= 5.0
                        && pre_planes >= 1
                        && is_new_plane)
                    || (prior_kernel_cred && is_new_plane)));
        let third_plane_compromise = is_new_plane && pre_planes >= 2 && e_raw >= 3.5;
        let third_plane_revoke =
            third_plane_compromise && !matches!(role, BenignRole::None | BenignRole::Esys);
        // Confused-Deputy Capability-Envelope revocation (`DESIGN_CONTRACT.md` §6).
        let is_deputy_role = matches!(
            role,
            BenignRole::Ide | BenignRole::Build | BenignRole::Browser | BenignRole::Container
        );
        let confused_deputy_trigger = is_deputy_role
            && (obs.out_of_envelope
                || ((obs.taint_flags & TAINT_IO_URING) != 0 && e_raw >= 1.5)
                || (matches!(obs.plane, Plane::Kernel)
                    && matches!(obs.tactic, Tactic::Credential)
                    && e_raw >= 3.0
                    && has_prior_exfil));
        if !ent.discount_revoked
            && (persist_revoke
                || cred_exfil_revoke
                || third_plane_revoke
                || confused_deputy_trigger)
        {
            ent.discount_revoked = true;
            ent.restore_discounted_evidence(role, ent_ts);
        }
        let mem_bypass = matches!(obs.plane, Plane::Memory)
            && (e_raw >= 7.0 || (e_raw >= 3.5 && !role.is_jit_role()));
        let exempt_from_discount = obs.hard_invariant
            || matches!(obs.plane, Plane::Integrity)
            || (matches!(obs.plane, Plane::Deception) && obs.verified_trap)
            || matches!(role, BenignRole::None | BenignRole::Esys)
            || ent.discount_revoked
            || mem_bypass
            || third_plane_compromise;
        let allow_role_discount = !exempt_from_discount && (obs_has_role || pre_planes < 2);

        let e_base = if allow_role_discount {
            1.0 + (e_raw - 1.0).max(0.0) * role.discount()
        } else {
            e_raw
        };
        // Anchor-bounded calibrator (`[0.85, 1.15]`, default `1.0`; never scales hard invariants `RC-14`).
        let cal_exempt = obs.hard_invariant
            || matches!(obs.plane, Plane::Integrity)
            || (matches!(obs.plane, Plane::Deception) && obs.verified_trap);
        let e_eff = if !cal_exempt && e_base > 1.0 {
            let mult = self.calibrator.multiplier(obs.plane as u8);
            1.0 + (e_base - 1.0) * mult
        } else {
            e_base
        };

        if is_hard_integrity {
            ent.hard_integrity = true;
        }
        if obs.hard_invariant && matches!(obs.plane, Plane::Deception) {
            ent.hard_canary = true;
        }

        self.apply_causal_bridges(obs, &mut ent, e_eff, raw_ts, ent_ts);
        let obs_tmask = if e_eff.is_finite()
            && (e_eff.min(efuse::MAX_PLANE_E) >= 2.2
                || (allow_role_discount && e_raw >= 3.0)
                || (e_raw >= 3.5 && matches!(obs.tactic, Tactic::Credential | Tactic::ExfilC2)))
        {
            ent.precedence.record(obs.plane, obs.tactic, ent_ts);
            obs.tactic.bit()
        } else {
            0
        };
        ent.merge_plane_with_tmask_and_primary(
            obs.plane,
            e_eff,
            ent_ts,
            obs.cause_key,
            obs_tmask,
            obs.tactic as u8,
        );

        let (mut log_e, mut active_mask, mut tactic_count) = ent.compute_fusion(ent_ts);
        let (r1_thresh, _, r3_thresh, _) = self.mode.thresholds();
        let (mut level, mut rule_id) = ent.select_response(self.mode, log_e, active_mask);

        // CTEG-2 SessionCluster swarm projection (high-salience tactics only, e_eff >= 2.2,
        // never projecting `pid <= 1` or `esys_protected` processes `RC-02`).
        if obs.session_key != 0 && obs.pid > 1 && !ent.esys_protected {
            if let Some(summary) = self.clusters.record_and_evaluate(
                obs.session_key,
                obs.plane,
                obs.tactic,
                e_eff,
                obs.pid,
                obs.start_ns,
                obs.lineage_id,
                obs.cause_key,
                ent_ts,
                r3_thresh,
            ) {
                if matches!(self.mode, MeshMode::Adaptive | MeshMode::Strict)
                    && !ent.hard_integrity
                {
                    // Unify MeshVerdict fields identically with Python (`RC-04`).
                    log_e = log_e.max(summary.cluster_log_e);
                    active_mask |= summary.planes_mask;
                    tactic_count = tactic_count.max(summary.tactic_count);
                    if level < 3 {
                        level = 3;
                        rule_id = "mesh.r3_cluster_swarm";
                    }
                }
            }
        }
        if confused_deputy_trigger
            && !matches!(self.mode, MeshMode::Shadow)
            && !ent.esys_protected
            && level < 2
        {
            level = 2;
            rule_id = "mesh.r2_defensive_prep";
        }
        ent.active_planes_cached = active_mask.count_ones() as u8;
        ent.peak_log_e_q = ent
            .peak_log_e_q
            .max((log_e.clamp(0.0, 60.0) * 1000.0) as u16);
        let promote = log_e >= r1_thresh
            || ent.active_planes_cached >= 2
            || level >= 2
            || ent.hard_integrity
            || ent.hard_canary
            || confused_deputy_trigger;
        let mut cues = self.emit_surgical_cues(
            obs,
            &mut ent,
            log_e,
            active_mask,
            level,
            ent_ts,
            mono_ts,
            confused_deputy_trigger,
        );
        if !global_cues.is_empty() {
            global_cues.extend(cues);
            cues = global_cues;
        }
        self.store_entity(ent, promote);

        MeshVerdict {
            response_level: level,
            log_e_total: log_e,
            active_planes_mask: active_mask,
            tactic_count,
            rule_id,
            cues,
            learning_frozen: self.learning_frozen(),
            skipped_fastpath: false,
        }
    }

    /// Return `true` iff `rule` is a primary (non-`fusion.major`) rule that maps to
    /// non-trivial physical evidence (`e > 1.0`, hard invariant, or telemetry loss) in
    /// `ingest_fusion_card_with_path`. Advisory zero-evidence cards (`fusion.suspicion`,
    /// `fw.shadow`, etc.) return `false` so derived `fusion.major` cards are never dropped
    /// when paired only with non-scoring advisories (`RC-36`).
    pub fn is_scoring_primary_card(rule: &str) -> bool {
        matches!(
            rule,
            "sensor.telemetry_loss"
                | "protect.self_defense"
                | "protect.rogue_bpf"
                | "sensor.memory_execution"
                | "fusion.yara"
                | "protect.denied"
                | "protect.quarantine"
                | "fusion.sigma"
                | "fusion.eql"
                | "sensor.credential_egress"
                | "sensor.credential_local_dns"
                | "sensor.document_burst"
                | "sensor.persistence_write"
                | "sensor.process_interference"
                | "sensor.kernel_activity"
                | "fw.feed"
                | "fw.uncategorized"
                | "agent.denied"
        )
    }

    /// Translate a `hearth-fusion::Card` emitted inside `hearthd` into a `MeshObservation`
    /// with full causal context (`artifact_ino`, `Spawn` parent lineage, `session_key`,
    /// `taint_flags`, and `out_of_envelope`).
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_fusion_card_with_context(
        &mut self,
        card: &crate::Card,
        verified_path: Option<&str>,
        artifact_ino: u64,
        target_lineage: u64,
        session_key: u64,
        taint_flags: u32,
        out_of_envelope: bool,
    ) -> MeshVerdict {
        let (plane, tactic, e_val, hard_inv, loss) = match card.rule {
            "sensor.telemetry_loss" => (Plane::Kernel, Tactic::DefenseEvasion, 1.0, false, true),
            "protect.self_defense" | "protect.rogue_bpf" => {
                (Plane::Integrity, Tactic::PrivEsc, 15.0, true, false)
            }
            "sensor.memory_execution" => {
                (Plane::Memory, Tactic::DefenseEvasion, 5.2, false, false)
            }
            "fusion.yara" => (Plane::Static, Tactic::Execution, 5.4, false, false),
            "protect.denied" | "protect.quarantine" => {
                (Plane::Static, Tactic::Execution, 4.6, false, false)
            }
            "fusion.sigma" | "fusion.eql" => {
                (Plane::Kernel, Tactic::Execution, 4.4, false, false)
            }
            "sensor.credential_egress" => (Plane::Kernel, Tactic::Credential, 5.0, false, false),
            "sensor.credential_local_dns" => (Plane::Kernel, Tactic::Credential, 2.4, false, false),
            "sensor.document_burst" => (Plane::Kernel, Tactic::Impact, 4.4, false, false),
            "sensor.persistence_write" => (Plane::Kernel, Tactic::Persistence, 4.8, false, false),
            "sensor.process_interference" => {
                (Plane::Kernel, Tactic::DefenseEvasion, 4.6, false, false)
            }
            "sensor.kernel_activity" => (Plane::Kernel, Tactic::PrivEsc, 3.8, false, false),
            "fw.feed" => (Plane::Network, Tactic::ExfilC2, 5.4, false, false),
            "fw.uncategorized" => (Plane::Network, Tactic::ExfilC2, 3.2, false, false),
            "agent.denied" => (Plane::Network, Tactic::ExfilC2, 3.4, false, false),
            "fusion.major" => (
                Plane::Kernel,
                Tactic::Execution,
                f64::from(card.score).clamp(2.5, 12.0),
                false,
                false,
            ),
            _ => (Plane::Kernel, Tactic::Execution, 1.0, false, false),
        };
        let target_file_denial = matches!(
            card.rule,
            "protect.denied"
                | "protect.quarantine"
                | "protect.self_defense"
                | "protect.rogue_bpf"
                | "fusion.yara"
        );
        let cached_exec_role = self.lookup_exec_role(card.pid, card.start);
        let role = if target_file_denial {
            cached_exec_role
        } else {
            let inline_role = verified_path
                .map(BenignRole::from_verified_path)
                .unwrap_or(BenignRole::None);
            if !matches!(inline_role, BenignRole::None) {
                inline_role
            } else {
                cached_exec_role
            }
        };
        let edge_kind = if target_lineage > 0 && target_lineage != card.lineage {
            EdgeKind::Spawn
        } else if artifact_ino > 0 && matches!(plane, Plane::Static) {
            EdgeKind::FileWrite
        } else {
            EdgeKind::None
        };
        let obs = MeshObservation {
            ts_ns: card.ts,
            plane,
            tactic,
            e_value: e_val,
            pid: card.pid,
            start_ns: card.start,
            lineage_id: card.lineage,
            artifact_ino,
            cause_key: card.ts ^ (card.lineage.rotate_left(7)) ^ u64::from(card.pid),
            edge_kind,
            target_lineage,
            benign_role: role,
            hard_invariant: hard_inv,
            telemetry_loss: loss,
            session_key,
            taint_flags,
            out_of_envelope,
            ..MeshObservation::default()
        };
        self.ingest(&obs)
    }

    /// Translate a `hearth-fusion::Card` emitted inside `hearthd` into a `MeshObservation`
    /// with optional verified executing-binary path provenance and ingest it cleanly.
    pub fn ingest_fusion_card_with_path(
        &mut self,
        card: &crate::Card,
        verified_path: Option<&str>,
    ) -> MeshVerdict {
        self.ingest_fusion_card_with_context(card, verified_path, 0, 0, 0, 0, false)
    }

    /// Ingest an inbound Mirage/XDP verdict into `Plane::Network` (`EdgeKind::InboundSrv`),
    /// populating `peer_bridge` under the keyed `peer_hash`.
    pub fn ingest_xdp_verdict(
        &mut self,
        peer_hash: u64,
        ts_ns: u64,
        e_value: f64,
        cause_key: u64,
    ) -> MeshVerdict {
        let obs = MeshObservation {
            ts_ns,
            plane: Plane::Network,
            tactic: Tactic::InitialAccess,
            e_value,
            peer_hash,
            cause_key,
            edge_kind: EdgeKind::InboundSrv,
            independent_physical: true,
            ..MeshObservation::default()
        };
        self.ingest(&obs)
    }

    /// Ingest a bounded physical `HearthProbe Deep v1` reply into `Plane::Static`.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_deep_probe_feedback(
        &mut self,
        pid: u32,
        start_ns: u64,
        lineage_id: u64,
        artifact_ino: u64,
        ts_ns: u64,
        e_value: f64,
        epistemic_u: f64,
        cue_seq: u64,
    ) -> MeshVerdict {
        let cause_key = (ts_ns / 1_000_000) ^ artifact_ino.rotate_left(11) ^ u64::from(pid);
        let obs = MeshObservation {
            ts_ns,
            plane: Plane::Static,
            tactic: Tactic::Execution,
            e_value: if e_value.is_finite() { e_value.clamp(1.0, 50.0) } else { 1.0 },
            pid,
            start_ns,
            lineage_id,
            artifact_ino,
            cause_key,
            cue_seq,
            epistemic_u,
            independent_physical: true,
            ..MeshObservation::default()
        };
        self.ingest(&obs)
    }

    /// Translate a `hearth-fusion::Card` emitted inside `hearthd` into a `MeshObservation`
    /// and ingest it cleanly.
    pub fn ingest_fusion_card(&mut self, card: &crate::Card) -> MeshVerdict {
        self.ingest_fusion_card_with_path(card, None)
    }

    /// Ingest an untrusted observation, stripping inline `BenignRole::Esys` unless `pid == 1`
    /// or corroborated by kernel-verified `Kind::Exec` provenance (`register_exec_role`).
    pub fn ingest_untrusted_observation(&mut self, obs: &MeshObservation) -> MeshVerdict {
        let mut sanitized = *obs;
        if sanitized.benign_role.is_esys() && sanitized.pid != 1 {
            let verified = self.lookup_exec_role(sanitized.pid, sanitized.start_ns);
            sanitized.benign_role = if verified.is_esys() {
                BenignRole::Esys
            } else {
                BenignRole::None
            };
        }
        self.ingest(&sanitized)
    }

    /// Feed a `hearth-wall` `Decision` directly into `HearthMesh` (`Plane::Network`).
    ///
    /// Returns `None` for Mesh-originated egress cues (`wall.mesh_egress_*`) to enforce
    /// strict anti-echo isolation. `wall.agentic_turn_taking` maps to calibrated
    /// `e in [3.8, 4.2]` (`Plane::Network`, `Tactic::ExfilC2`) so solo benign AI CLIs
    /// stay strictly advisory (`<= R1`) while corroborated multi-plane or third-plane
    /// `BenignRole` compromises escalate cleanly to `>= R3`.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_wall_decision(
        &mut self,
        rule: &str,
        pid: u32,
        start_ns: u64,
        lineage_id: u64,
        ts_ns: u64,
        e_override: Option<f64>,
        verified_path: Option<&str>,
    ) -> Option<MeshVerdict> {
        if rule.is_empty()
            || rule == "wall.mesh_egress_hold"
            || rule == "wall.mesh_egress_scrutiny"
            || rule == "wall.mesh_watch_ioc"
        {
            return None;
        }
        let (tactic, e_val, edge_kind) = if rule == "wall.agentic_turn_taking" {
            let ev = e_override
                .filter(|v| v.is_finite())
                .unwrap_or(4.0)
                .clamp(3.8, 4.2);
            (Tactic::ExfilC2, ev, EdgeKind::None)
        } else if rule.starts_with("wall.inbound.") {
            (Tactic::InitialAccess, 5.2, EdgeKind::InboundSrv)
        } else if rule == "wall.blocked" || rule == "wall.isolated" {
            (Tactic::ExfilC2, 5.2, EdgeKind::None)
        } else if rule == "wall.cloud_metadata" {
            let ev = e_override
                .filter(|v| v.is_finite())
                .unwrap_or(4.8)
                .clamp(3.6, 5.2);
            (Tactic::Credential, ev, EdgeKind::None)
        } else if matches!(
            rule,
            "wall.private_network_fanout" | "wall.admin_service" | "wall.control_plane"
        ) {
            let ev = e_override
                .filter(|v| v.is_finite())
                .unwrap_or(4.0)
                .clamp(3.6, 5.2);
            (Tactic::Lateral, ev, EdgeKind::None)
        } else if matches!(
            rule,
            "wall.ssh_on_web"
                | "wall.tls_on_ssh"
                | "wall.tls_stack_mismatch"
                | "wall.ssh_stack_mismatch"
                | "wall.covert_protocol"
        ) {
            let ev = e_override
                .filter(|v| v.is_finite())
                .unwrap_or(3.8)
                .clamp(3.6, 5.2);
            (Tactic::DefenseEvasion, ev, EdgeKind::None)
        } else if matches!(
            rule,
            "wall.asymmetric_egress"
                | "wall.sustained_egress"
                | "wall.dns_tunnel"
                | "wall.interactive_cadence"
                | "wall.periodic_egress"
                | "wall.multi_destination_cadence"
                | "wall.beacon"
                | "wall.credential_egress"
        ) {
            let ev = e_override
                .filter(|v| v.is_finite())
                .unwrap_or(3.8)
                .clamp(3.6, 5.2);
            (Tactic::ExfilC2, ev, EdgeKind::None)
        } else {
            let ev = e_override
                .filter(|v| v.is_finite())
                .unwrap_or(3.4)
                .clamp(2.0, 5.2);
            (Tactic::ExfilC2, ev, EdgeKind::None)
        };
        let cached_role = self.lookup_exec_role(pid, start_ns);
        let role = if !matches!(cached_role, BenignRole::None) {
            cached_role
        } else {
            verified_path
                .map(BenignRole::from_verified_path)
                .unwrap_or(BenignRole::None)
        };
        let obs = MeshObservation {
            ts_ns,
            plane: Plane::Network,
            tactic,
            e_value: e_val,
            pid,
            start_ns,
            lineage_id,
            cause_key: (ts_ns / 1_000_000_000)
                ^ lineage_id.rotate_left(13)
                ^ u64::from(pid).rotate_left(3),
            benign_role: role,
            edge_kind,
            independent_physical: true,
            ..MeshObservation::default()
        };
        Some(self.ingest(&obs))
    }
}
