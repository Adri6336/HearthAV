// SPDX-License-Identifier: GPL-2.0-only
//! Value-of-Information (`VoI`) Event-Driven Active Sensor Cueing &
//! Race-to-Idle Battery Governor.
//!
//! Grounded in Howard (IEEE TSSC 1966), Krause & Guestrin (JAIR 2009),
//! Viola & Jones (IJCV 2004), and Le Sueur & Heiser (USENIX ATC 2011).
//! Keeps deep sensors (`HearthMem`, `HearthProbe`, `HearthImmune` shadow prep)
//! dormant at `0 Hz` idle polling, waking only the highest-VoI targeted sensor
//! within a `25 ms` coalesced micro-burst governed by a unified strictly
//! monotonic wakeup-metered pool (`<= 21 wakes/min` combined normal + emergency
//! on Battery) with a protected emergency reserve floor.

use super::efuse::{EntityState, Plane};

/// `25 ms` Race-to-Idle burst coalescing window (`ns`).
pub const COALESCE_WINDOW_NS: u64 = 25_000_000;
/// `10 s` per-entity per-cue deduplication cooldown (`ns`).
pub const ENTITY_CUE_COOLDOWN_NS: u64 = 10_000_000_000;
/// `60 s` host-global cooldown for `FreezeLearners` cues (`ns`).
pub const GLOBAL_FREEZE_COOLDOWN_NS: u64 = 60_000_000_000;
/// Battery-mode shared token bucket burst capacity (`21 / min` combined ceiling).
pub const BATTERY_BUCKET_CAP: f64 = 12.0;
/// Battery-mode shared token refill rate (`0.35 / s` = `21 / min` combined normal+emergency ceiling).
pub const BATTERY_REFILL_PER_SEC: f64 = 0.35;
/// Emergency floor protected inside the shared Battery pool so normal storms never starve crises.
pub const EMERGENCY_RESERVE_FLOOR_BATTERY: f64 = 2.0;
/// AC-power shared token bucket burst capacity.
pub const AC_BUCKET_CAP: f64 = 32.0;
/// AC-power shared token refill rate (`1.50 / s`).
pub const AC_REFILL_PER_SEC: f64 = 1.50;
/// Emergency floor protected inside the shared AC pool.
pub const EMERGENCY_RESERVE_FLOOR_AC: f64 = 6.0;
/// Bounded emergency sub-bucket capacity capping pure `critical=true` storms on Battery.
pub const EMERGENCY_BUCKET_CAP_BATTERY: f64 = 6.0;
/// Bounded emergency sub-bucket refill rate on Battery (`0.15 / s` = `9 / min`).
pub const EMERGENCY_REFILL_BATTERY: f64 = 0.15;
/// Bounded emergency sub-bucket capacity on AC.
pub const EMERGENCY_BUCKET_CAP_AC: f64 = 16.0;
/// Bounded emergency sub-bucket refill rate on AC (`0.50 / s`).
pub const EMERGENCY_REFILL_AC: f64 = 0.50;
/// Size of the issued-cue sequence ring preventing forged `cue_seq` suppression.
pub const ISSUED_CUE_RING_SIZE: usize = 64;

/// Power posture controlling the VoI energy price `lambda(power)` and token buckets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MeshPower {
    /// Laptop discharging on battery: prioritizes deep C10 residency and low wake rate.
    #[default]
    Battery,
    /// Plugged into AC power: allows wider surgical cueing budget while staying DoS-bounded.
    AcPower,
}

/// Surgical cross-subsystem wake/inform cues emitted by `HearthMesh`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CueKind {
    /// Wake `HearthMem` for targeted Tier-2/3 PTE inspection of a single suspect PID.
    MemInspect = 0,
    /// Wake `HearthProbe` for targeted static inspection of a single file/exe inode.
    ProbeScan = 1,
    /// Notify `HearthWall` to elevate outbound egress scrutiny on a suspect PID's sockets.
    WallEgressScrutiny = 2,
    /// Synchronize `HearthWall` egress hold alongside `HearthImmune` stasis/persistence.
    WallEgressHold = 3,
    /// Register a temporary watch-only IOC tint from `HearthShell` clipboard inspection.
    WallWatchIoc = 4,
    /// Trigger silent pre-write CoW Shadow Journal snapshot in `HearthImmune`.
    ImmunePreShadow = 5,
    /// Arm a transient local lure in `Deception` near a targeted service workspace.
    DeceptionArmLure = 6,
    /// Freeze online baseline adaptation across all learners on loss/compromise.
    FreezeLearners = 7,
    /// Escalate a grey-zone or uncertain file to `HearthProbe Deep v1` streaming analysis.
    DeepProbe = 8,
}

impl CueKind {
    /// Canonical string identifier matching Python `hearth_mesh_rules.py`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MemInspect => "cue.mem_inspect",
            Self::ProbeScan => "cue.probe_scan",
            Self::WallEgressScrutiny => "cue.wall_egress_scrutiny",
            Self::WallEgressHold => "cue.wall_egress_hold",
            Self::WallWatchIoc => "cue.wall_watch_ioc",
            Self::ImmunePreShadow => "cue.immune_pre_shadow",
            Self::DeceptionArmLure => "cue.deception_arm_lure",
            Self::FreezeLearners => "cue.freeze_learners",
            Self::DeepProbe => "cue.deep_probe",
        }
    }

    /// Array index in `0..9`.
    pub const fn idx(self) -> usize {
        self as usize
    }

    /// Relative physical energy cost (`1.0` = `18 uJ` single-PID `HearthMem` scan).
    pub const fn energy_cost(self) -> f64 {
        match self {
            Self::FreezeLearners => 0.05,
            Self::WallWatchIoc => 0.10,
            Self::WallEgressScrutiny | Self::WallEgressHold => 0.15,
            Self::DeceptionArmLure => 0.35,
            Self::ImmunePreShadow => 0.40,
            Self::MemInspect => 1.00,
            Self::ProbeScan => 2.20,
            Self::DeepProbe => 4.50,
        }
    }

    /// Coalesced intra-burst token debit; uncoalesced CPU wake bursts always debit `>= 1.0`.
    pub const fn token_cost(self) -> f64 {
        match self {
            Self::MemInspect | Self::ProbeScan => 1.0,
            Self::DeepProbe => 1.50,
            _ => 0.35,
        }
    }
}

/// Sanitized, privacy-safe cue emitted to another HearthAV subsystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CueCommand {
    /// Target cue action.
    pub kind: CueKind,
    /// Suspect PID (`0` if host/peer/artifact-scoped).
    pub target_pid: u32,
    /// Suspect lineage/entity key.
    pub target_lineage: u64,
    /// Keyed file/artifact inode token (`0` if unused).
    pub target_artifact: u64,
    /// Keyed network peer/IOC digest (`0` if unused).
    pub target_peer: u64,
    /// Event timestamp (`ns`).
    pub ts_ns: u64,
    /// Originating plane (enforces anti-echo provenance).
    pub origin_plane: Plane,
    /// Unique monotonic correlation sequence ID tagging any resulting physical sensor reply.
    pub cue_seq: u64,
    /// True if coalesced into an already-active `25 ms` Race-to-Idle wake burst.
    pub coalesced: bool,
}

/// Battery-aware Value-of-Information cue governor and `25 ms` Race-to-Idle coalescer.
#[derive(Clone, Debug)]
pub struct VoiGovernor {
    power: MeshPower,
    tokens: f64,
    emergency_tokens: f64,
    last_refill_ns: u64,
    last_wake_burst_ns: u64,
    last_global_freeze_ts: u64,
    next_cue_seq: u64,
    issued_cue_seqs: [u64; ISSUED_CUE_RING_SIZE],
    issued_cursor: usize,
    /// Total cues admitted across all kinds.
    pub cues_emitted: u64,
    /// Total `MemInspect` cues admitted.
    pub mem_cues_emitted: u64,
    /// Total `ProbeScan` cues admitted.
    pub probe_cues_emitted: u64,
    /// Total `DeepProbe` cues admitted.
    pub deep_cues_emitted: u64,
    /// Total distinct CPU wake bursts (post-coalescing).
    pub coalesced_wake_bursts: u64,
    /// Total candidate cues suppressed by VoI price, cooldown, or DoS bucket.
    pub cues_clamped: u64,
}

impl VoiGovernor {
    /// Construct a fresh governor for the given power posture.
    pub fn new(power: MeshPower) -> Self {
        let (cap, ecap) = match power {
            MeshPower::Battery => (BATTERY_BUCKET_CAP, EMERGENCY_BUCKET_CAP_BATTERY),
            MeshPower::AcPower => (AC_BUCKET_CAP, EMERGENCY_BUCKET_CAP_AC),
        };
        Self {
            power,
            tokens: cap,
            emergency_tokens: ecap,
            last_refill_ns: 0,
            last_wake_burst_ns: 0,
            last_global_freeze_ts: 0,
            next_cue_seq: 1,
            issued_cue_seqs: [0; ISSUED_CUE_RING_SIZE],
            issued_cursor: 0,
            cues_emitted: 0,
            mem_cues_emitted: 0,
            probe_cues_emitted: 0,
            deep_cues_emitted: 0,
            coalesced_wake_bursts: 0,
            cues_clamped: 0,
        }
    }

    /// Update active power posture without losing existing burst accounting.
    pub fn set_power(&mut self, power: MeshPower) {
        self.power = power;
        let (cap, ecap) = match power {
            MeshPower::Battery => (BATTERY_BUCKET_CAP, EMERGENCY_BUCKET_CAP_BATTERY),
            MeshPower::AcPower => (AC_BUCKET_CAP, EMERGENCY_BUCKET_CAP_AC),
        };
        if self.tokens > cap {
            self.tokens = cap;
        }
        if self.emergency_tokens > ecap {
            self.emergency_tokens = ecap;
        }
    }

    /// Current power posture.
    pub const fn power(&self) -> MeshPower {
        self.power
    }

    /// True ONLY if `seq` was genuinely issued by this governor (defeats forged cue replies).
    pub fn is_valid_issued_cue(&self, seq: u64) -> bool {
        seq > 0 && self.issued_cue_seqs.contains(&seq)
    }

    fn record_cue_seq(&mut self, seq: u64) {
        let slot_idx = self.issued_cursor % ISSUED_CUE_RING_SIZE;
        if let Some(slot) = self.issued_cue_seqs.get_mut(slot_idx) {
            *slot = seq;
        }
        self.issued_cursor = self.issued_cursor.wrapping_add(1);
    }

    fn refill(&mut self, ts_ns: u64) {
        let (cap, rate, ecap, erate) = match self.power {
            MeshPower::Battery => (
                BATTERY_BUCKET_CAP,
                BATTERY_REFILL_PER_SEC,
                EMERGENCY_BUCKET_CAP_BATTERY,
                EMERGENCY_REFILL_BATTERY,
            ),
            MeshPower::AcPower => (
                AC_BUCKET_CAP,
                AC_REFILL_PER_SEC,
                EMERGENCY_BUCKET_CAP_AC,
                EMERGENCY_REFILL_AC,
            ),
        };
        if self.last_refill_ns == 0 {
            self.last_refill_ns = ts_ns;
            return;
        }
        // Strictly monotonic: backward timestamps NEVER rewind `last_refill_ns`!
        if ts_ns <= self.last_refill_ns {
            return;
        }
        let dt_s = ((ts_ns.saturating_sub(self.last_refill_ns)) as f64 * 1e-9).min(120.0);
        self.tokens = (self.tokens + dt_s * rate).min(cap);
        self.emergency_tokens = (self.emergency_tokens + dt_s * erate).min(ecap);
        self.last_refill_ns = ts_ns;
    }

    /// Host-global deduplicated `FreezeLearners` cue emitted immediately on
    /// `telemetry_loss` or `Integrity` hard invariant (even when `ekey == 0`).
    pub fn try_emit_global_freeze(
        &mut self,
        ts_ns: u64,
        origin_plane: Plane,
        target_pid: u32,
        target_lineage: u64,
        target_artifact: u64,
        target_peer: u64,
    ) -> Option<CueCommand> {
        if self.last_global_freeze_ts > 0
            && (ts_ns <= self.last_global_freeze_ts
                || ts_ns.saturating_sub(self.last_global_freeze_ts) < GLOBAL_FREEZE_COOLDOWN_NS)
        {
            self.cues_clamped = self.cues_clamped.saturating_add(1);
            return None;
        }
        self.refill(ts_ns);
        let coalesced = self.last_wake_burst_ns > 0
            && (ts_ns <= self.last_wake_burst_ns
                || ts_ns.saturating_sub(self.last_wake_burst_ns) <= COALESCE_WINDOW_NS);
        let ecost = if coalesced { 0.5 } else { 1.0 };
        if self.emergency_tokens < ecost || self.tokens < ecost {
            self.cues_clamped = self.cues_clamped.saturating_add(1);
            return None;
        }
        self.emergency_tokens -= ecost;
        self.tokens -= ecost;
        self.last_global_freeze_ts = self.last_global_freeze_ts.max(ts_ns);
        if !coalesced {
            self.coalesced_wake_bursts = self.coalesced_wake_bursts.saturating_add(1);
            self.last_wake_burst_ns = self.last_wake_burst_ns.max(ts_ns);
        }
        let seq = self.next_cue_seq;
        self.next_cue_seq = self.next_cue_seq.saturating_add(1);
        self.record_cue_seq(seq);
        self.cues_emitted = self.cues_emitted.saturating_add(1);
        Some(CueCommand {
            kind: CueKind::FreezeLearners,
            target_pid,
            target_lineage,
            target_artifact,
            target_peer,
            ts_ns,
            origin_plane,
            cue_seq: seq,
            coalesced,
        })
    }

    /// Attempt to admit and construct a coalesced `CueCommand` for `ent`.
    #[allow(clippy::too_many_arguments)]
    pub fn try_emit(
        &mut self,
        kind: CueKind,
        log_e: f64,
        ent: &mut EntityState,
        ts_ns: u64,
        origin_plane: Plane,
        target_pid: u32,
        target_lineage: u64,
        target_artifact: u64,
        target_peer: u64,
        critical: bool,
        strict_mode: bool,
    ) -> Option<CueCommand> {
        if matches!(kind, CueKind::FreezeLearners) {
            return self.try_emit_global_freeze(
                ts_ns,
                origin_plane,
                target_pid,
                target_lineage,
                target_artifact,
                target_peer,
            );
        }

        let last_c = ent.last_cue_ts.get(kind.idx()).copied().unwrap_or(0);
        // Strictly monotonic cooldown: backward or within-window timestamps are clamped.
        if last_c > 0 && (ts_ns <= last_c || ts_ns.saturating_sub(last_c) < ENTITY_CUE_COOLDOWN_NS)
        {
            self.cues_clamped = self.cues_clamped.saturating_add(1);
            return None;
        }

        self.refill(ts_ns);
        let coalesced = self.last_wake_burst_ns > 0
            && (ts_ns <= self.last_wake_burst_ns
                || ts_ns.saturating_sub(self.last_wake_burst_ns) <= COALESCE_WINDOW_NS);

        if critical {
            // Bounded by BOTH the emergency sub-cap AND the shared global wakeup ceiling!
            let ecost = if coalesced { 0.5 } else { 1.0 };
            if self.emergency_tokens < ecost || self.tokens < ecost {
                self.cues_clamped = self.cues_clamped.saturating_add(1);
                return None;
            }
            self.emergency_tokens -= ecost;
            self.tokens -= ecost;
        } else {
            let lambda = match (self.power, strict_mode) {
                (MeshPower::Battery, false) => 0.55,
                (MeshPower::Battery, true) => 0.40,
                (MeshPower::AcPower, false) => 0.25,
                (MeshPower::AcPower, true) => 0.18,
            };
            let expected_gain = log_e.max(0.0) * 1.15;
            if expected_gain - lambda * kind.energy_cost() <= 0.0 {
                self.cues_clamped = self.cues_clamped.saturating_add(1);
                return None;
            }
            // Wakeup-aware C-state metering + protected emergency reserve floor.
            let tcost = if coalesced {
                kind.token_cost()
            } else {
                kind.token_cost().max(1.0)
            };
            let floor = match self.power {
                MeshPower::Battery => EMERGENCY_RESERVE_FLOOR_BATTERY,
                MeshPower::AcPower => EMERGENCY_RESERVE_FLOOR_AC,
            };
            if self.tokens < tcost + floor {
                self.cues_clamped = self.cues_clamped.saturating_add(1);
                return None;
            }
            self.tokens -= tcost;
        }

        if let Some(slot) = ent.last_cue_ts.get_mut(kind.idx()) {
            *slot = (*slot).max(ts_ns);
        }

        if !coalesced {
            self.coalesced_wake_bursts = self.coalesced_wake_bursts.saturating_add(1);
            self.last_wake_burst_ns = self.last_wake_burst_ns.max(ts_ns);
        }

        let seq = self.next_cue_seq;
        self.next_cue_seq = self.next_cue_seq.saturating_add(1);
        self.record_cue_seq(seq);
        self.cues_emitted = self.cues_emitted.saturating_add(1);
        match kind {
            CueKind::MemInspect => self.mem_cues_emitted = self.mem_cues_emitted.saturating_add(1),
            CueKind::ProbeScan => {
                self.probe_cues_emitted = self.probe_cues_emitted.saturating_add(1)
            }
            CueKind::DeepProbe => {
                self.deep_cues_emitted = self.deep_cues_emitted.saturating_add(1)
            }
            _ => {}
        }

        Some(CueCommand {
            kind,
            target_pid,
            target_lineage,
            target_artifact,
            target_peer,
            ts_ns,
            origin_plane,
            cue_seq: seq,
            coalesced,
        })
    }

    /// Attempt to admit a `CueKind::DeepProbe` escalation using the exact Subjective-Logic
    /// Value-of-Information gate (100% parity with Python `compute_deep_probe_voi`):
    ///
    /// `(max(0, log_e) + gamma * clamp(u_fast, 0, 1)) * clamp(delta_u_exp, 0, 1) - lambda * 4.50 > 0`
    ///
    /// Enforces per-entity cooldown (`10 s`), `25 ms` Race-to-Idle coalescing, the unified
    /// `<= 21 wakes/min` Battery ceiling, emergency reserve floor, and `issued_cue_seqs`
    /// anti-echo provenance recording.
    #[allow(clippy::too_many_arguments)]
    pub fn try_emit_deep_cue(
        &mut self,
        log_e: f64,
        u_fast: f64,
        delta_u_exp: f64,
        gamma: f64,
        ent: &mut EntityState,
        ts_ns: u64,
        origin_plane: Plane,
        target_pid: u32,
        target_lineage: u64,
        target_artifact: u64,
        target_peer: u64,
        strict_mode: bool,
    ) -> Option<CueCommand> {
        let kind = CueKind::DeepProbe;
        let last_c = ent.last_cue_ts.get(kind.idx()).copied().unwrap_or(0);
        if last_c > 0 && (ts_ns <= last_c || ts_ns.saturating_sub(last_c) < ENTITY_CUE_COOLDOWN_NS)
        {
            self.cues_clamped = self.cues_clamped.saturating_add(1);
            return None;
        }

        self.refill(ts_ns);
        let lambda = match (self.power, strict_mode) {
            (MeshPower::Battery, false) => 0.55,
            (MeshPower::Battery, true) => 0.40,
            (MeshPower::AcPower, false) => 0.25,
            (MeshPower::AcPower, true) => 0.18,
        };
        let le_pos = if log_e.is_finite() {
            log_e.max(0.0)
        } else {
            0.0
        };
        let uf_c = if u_fast.is_finite() {
            u_fast.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let du_c = if delta_u_exp.is_finite() {
            delta_u_exp.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let gm_c = if gamma.is_finite() {
            gamma.max(0.0)
        } else {
            1.60
        };
        let voi = (le_pos + gm_c * uf_c) * du_c - lambda * kind.energy_cost();
        if !voi.is_finite() || voi <= 0.0 {
            self.cues_clamped = self.cues_clamped.saturating_add(1);
            return None;
        }

        let coalesced = self.last_wake_burst_ns > 0
            && (ts_ns <= self.last_wake_burst_ns
                || ts_ns.saturating_sub(self.last_wake_burst_ns) <= COALESCE_WINDOW_NS);
        let tcost = if coalesced {
            kind.token_cost()
        } else {
            kind.token_cost().max(1.0)
        };
        let floor = match self.power {
            MeshPower::Battery => EMERGENCY_RESERVE_FLOOR_BATTERY,
            MeshPower::AcPower => EMERGENCY_RESERVE_FLOOR_AC,
        };
        if self.tokens < tcost + floor {
            self.cues_clamped = self.cues_clamped.saturating_add(1);
            return None;
        }
        self.tokens -= tcost;

        if let Some(slot) = ent.last_cue_ts.get_mut(kind.idx()) {
            *slot = (*slot).max(ts_ns);
        }
        if !coalesced {
            self.coalesced_wake_bursts = self.coalesced_wake_bursts.saturating_add(1);
            self.last_wake_burst_ns = self.last_wake_burst_ns.max(ts_ns);
        }

        let seq = self.next_cue_seq;
        self.next_cue_seq = self.next_cue_seq.saturating_add(1);
        self.record_cue_seq(seq);
        self.cues_emitted = self.cues_emitted.saturating_add(1);
        self.deep_cues_emitted = self.deep_cues_emitted.saturating_add(1);

        Some(CueCommand {
            kind,
            target_pid,
            target_lineage,
            target_artifact,
            target_peer,
            ts_ns,
            origin_plane,
            cue_seq: seq,
            coalesced,
        })
    }
}
