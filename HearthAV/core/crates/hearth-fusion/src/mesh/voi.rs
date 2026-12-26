// SPDX-License-Identifier: GPL-2.0-only
//! Value-of-Information (`VoI`) Event-Driven Active Sensor Cueing &
//! Race-to-Idle Battery Governor.
//!
//! Grounded in Howard (IEEE TSSC 1966), Krause & Guestrin (JAIR 2009),
//! Viola & Jones (IJCV 2004), and Le Sueur & Heiser (USENIX ATC 2011).
//! Keeps deep sensors (`HearthMem`, `HearthProbe`, `HearthImmune` shadow prep)
//! dormant at `0 Hz` idle polling, waking only the highest-VoI targeted sensor
//! within a `25 ms` coalesced micro-burst subject to a battery-aware DoS token bucket.

use super::efuse::{EntityState, Plane};

/// `25 ms` Race-to-Idle burst coalescing window (`ns`).
pub const COALESCE_WINDOW_NS: u64 = 25_000_000;
/// `10 s` per-entity per-cue deduplication cooldown (`ns`).
pub const ENTITY_CUE_COOLDOWN_NS: u64 = 10_000_000_000;
/// Battery-mode token bucket burst capacity (caps cue-storm DoS cleanly).
pub const BATTERY_BUCKET_CAP: f64 = 12.0;
/// Battery-mode token refill rate (`0.35 / s` = `21 / min` sustained ceiling).
pub const BATTERY_REFILL_PER_SEC: f64 = 0.35;
/// AC-power token bucket burst capacity.
pub const AC_BUCKET_CAP: f64 = 32.0;
/// AC-power token refill rate (`1.50 / s`).
pub const AC_REFILL_PER_SEC: f64 = 1.50;

/// Power posture controlling the VoI energy price `lambda(power)` and token bucket.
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
        }
    }

    /// Array index in `0..8`.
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
        }
    }

    /// Token-bucket debit for global DoS protection.
    pub const fn token_cost(self) -> f64 {
        match self {
            Self::MemInspect | Self::ProbeScan => 1.0,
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
    /// Unique monotonic nonce tagging any resulting physical sensor reply.
    pub cue_nonce: u64,
    /// True if coalesced into an already-active `25 ms` Race-to-Idle wake burst.
    pub coalesced: bool,
}

/// Battery-aware Value-of-Information cue governor and `25 ms` Race-to-Idle coalescer.
#[derive(Clone, Debug)]
pub struct VoiGovernor {
    power: MeshPower,
    tokens: f64,
    last_refill_ns: u64,
    last_wake_burst_ns: u64,
    nonce_seq: u64,
    /// Total cues admitted across all kinds.
    pub cues_emitted: u64,
    /// Total `MemInspect` cues admitted.
    pub mem_cues_emitted: u64,
    /// Total `ProbeScan` cues admitted.
    pub probe_cues_emitted: u64,
    /// Total distinct CPU wake bursts (post-coalescing).
    pub coalesced_wake_bursts: u64,
    /// Total candidate cues suppressed by VoI price, cooldown, or DoS bucket.
    pub cues_clamped: u64,
}

impl VoiGovernor {
    /// Construct a fresh governor for the given power posture.
    pub fn new(power: MeshPower) -> Self {
        let cap = match power {
            MeshPower::Battery => BATTERY_BUCKET_CAP,
            MeshPower::AcPower => AC_BUCKET_CAP,
        };
        Self {
            power,
            tokens: cap,
            last_refill_ns: 0,
            last_wake_burst_ns: 0,
            nonce_seq: 1,
            cues_emitted: 0,
            mem_cues_emitted: 0,
            probe_cues_emitted: 0,
            coalesced_wake_bursts: 0,
            cues_clamped: 0,
        }
    }

    /// Update active power posture without losing existing burst accounting.
    pub fn set_power(&mut self, power: MeshPower) {
        self.power = power;
        let cap = match power {
            MeshPower::Battery => BATTERY_BUCKET_CAP,
            MeshPower::AcPower => AC_BUCKET_CAP,
        };
        if self.tokens > cap {
            self.tokens = cap;
        }
    }

    /// Current power posture.
    pub const fn power(&self) -> MeshPower {
        self.power
    }

    fn refill(&mut self, ts_ns: u64) {
        let (cap, rate) = match self.power {
            MeshPower::Battery => (BATTERY_BUCKET_CAP, BATTERY_REFILL_PER_SEC),
            MeshPower::AcPower => (AC_BUCKET_CAP, AC_REFILL_PER_SEC),
        };
        if self.last_refill_ns == 0 || ts_ns <= self.last_refill_ns {
            self.last_refill_ns = ts_ns;
            return;
        }
        let dt_s = ((ts_ns.saturating_sub(self.last_refill_ns)) as f64 * 1e-9).min(120.0);
        self.tokens = (self.tokens + dt_s * rate).min(cap);
        self.last_refill_ns = ts_ns;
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
    ) -> Option<CueCommand> {
        let last_c = ent.last_cue_ts.get(kind.idx()).copied().unwrap_or(0);
        if last_c > 0 && ts_ns >= last_c && ts_ns.saturating_sub(last_c) < ENTITY_CUE_COOLDOWN_NS {
            self.cues_clamped = self.cues_clamped.saturating_add(1);
            return None;
        }

        if !critical && !matches!(kind, CueKind::FreezeLearners) {
            let lambda = match self.power {
                MeshPower::Battery => 0.55,
                MeshPower::AcPower => 0.25,
            };
            let expected_gain = log_e.max(0.0) * 1.15;
            if expected_gain - lambda * kind.energy_cost() <= 0.0 {
                self.cues_clamped = self.cues_clamped.saturating_add(1);
                return None;
            }
            self.refill(ts_ns);
            let tcost = kind.token_cost();
            if self.tokens < tcost {
                self.cues_clamped = self.cues_clamped.saturating_add(1);
                return None;
            }
            self.tokens -= tcost;
        }

        if let Some(slot) = ent.last_cue_ts.get_mut(kind.idx()) {
            *slot = ts_ns;
        }

        let coalesced = self.last_wake_burst_ns > 0
            && ts_ns >= self.last_wake_burst_ns
            && ts_ns.saturating_sub(self.last_wake_burst_ns) <= COALESCE_WINDOW_NS;
        if !coalesced {
            self.coalesced_wake_bursts = self.coalesced_wake_bursts.saturating_add(1);
            self.last_wake_burst_ns = ts_ns;
        }

        let nonce = self.nonce_seq;
        self.nonce_seq = self.nonce_seq.saturating_add(1);
        self.cues_emitted = self.cues_emitted.saturating_add(1);
        match kind {
            CueKind::MemInspect => self.mem_cues_emitted = self.mem_cues_emitted.saturating_add(1),
            CueKind::ProbeScan => {
                self.probe_cues_emitted = self.probe_cues_emitted.saturating_add(1)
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
            cue_nonce: nonce,
            coalesced,
        })
    }
}
