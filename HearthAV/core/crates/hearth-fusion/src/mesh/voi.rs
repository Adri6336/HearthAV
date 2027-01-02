// SPDX-License-Identifier: GPL-2.0-only
//! Value-of-Information (`VoI`) Event-Driven Active Sensor Cueing &
//! Race-to-Idle Battery Governor.
//!
//! Grounded in Howard (IEEE TSSC 1966), Krause & Guestrin (JAIR 2009),
//! Viola & Jones (IJCV 2004), and Le Sueur & Heiser (USENIX ATC 2011).
//! Keeps deep sensors (`HearthMem`, `HearthProbe`, `HearthImmune` shadow prep)
//! dormant at `0 Hz` idle polling, waking only the highest-VoI targeted sensor
//! within a `25 ms` coalesced micro-burst governed by a strictly monotonic
//! normal wakeup pool (protected by an emergency reserve floor) plus an
//! isolated bounded emergency lane for `critical=true` and `FreezeLearners`.

use super::efuse::{EntityState, MeshMode, Plane, Tactic};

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

/// Dynamic power, battery state-of-charge, thermal, and C0-piggyback telemetry
/// controlling the smooth `EVSI-Cue v2` shadow price `lambda_eff` (`DESIGN_CONTRACT.md` §5.1).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PowerTelemetry {
    /// True when mains/AC power is online.
    pub on_ac: bool,
    /// Battery state-of-charge fraction in `[0.0, 1.0]` (`1.0` when AC/unknown; `0.80` default on Battery).
    pub soc_frac: f64,
    /// CPU package temperature in Celsius (default `45.0`).
    pub cpu_temp_c: f64,
    /// NVMe/SSD temperature in Celsius (default `38.0`).
    pub nvme_temp_c: f64,
    /// True when dispatching inside an already-awake C0 burst (discounts wakeup price by `0.20x`).
    pub c0_piggyback: bool,
}

impl Default for PowerTelemetry {
    fn default() -> Self {
        Self::for_power(MeshPower::Battery)
    }
}

impl PowerTelemetry {
    /// Default telemetry snapshot for `power` matching `DESIGN_CONTRACT.md` §5.1.
    pub const fn for_power(power: MeshPower) -> Self {
        match power {
            MeshPower::Battery => Self {
                on_ac: false,
                soc_frac: 0.80,
                cpu_temp_c: 45.0,
                nvme_temp_c: 38.0,
                c0_piggyback: false,
            },
            MeshPower::AcPower => Self {
                on_ac: true,
                soc_frac: 1.0,
                cpu_temp_c: 45.0,
                nvme_temp_c: 38.0,
                c0_piggyback: false,
            },
        }
    }

    /// Sanitize all floating-point fields against `NaN`/`Inf`/out-of-range inputs.
    pub fn sanitized(self) -> Self {
        let soc_default = if self.on_ac { 1.0 } else { 0.80 };
        let soc_frac = if self.soc_frac.is_finite() {
            self.soc_frac.clamp(0.0, 1.0)
        } else {
            soc_default
        };
        // Reject implausible sensor wraparound temperatures to safe defaults (`RC-11`).
        let cpu_temp_c = if self.cpu_temp_c.is_finite() && (-20.0..=120.0).contains(&self.cpu_temp_c)
        {
            self.cpu_temp_c
        } else {
            45.0
        };
        let nvme_temp_c =
            if self.nvme_temp_c.is_finite() && (-20.0..=110.0).contains(&self.nvme_temp_c) {
                self.nvme_temp_c
            } else {
                38.0
            };
        Self {
            on_ac: self.on_ac,
            soc_frac,
            cpu_temp_c,
            nvme_temp_c,
            c0_piggyback: self.c0_piggyback,
        }
    }
}

/// Smooth continuous shadow price `lambda_eff(telemetry, strict_mode)` (`DESIGN_CONTRACT.md` §5.1).
pub fn lambda_eff(telemetry: PowerTelemetry, strict_mode: bool) -> f64 {
    let tel = telemetry.sanitized();
    let mut lam_base = if tel.on_ac {
        if strict_mode {
            0.14
        } else {
            0.18
        }
    } else {
        let base = if strict_mode { 0.28 } else { 0.35 };
        base + 0.65 * (1.0 - tel.soc_frac).powi(2)
    };
    let cpu_over = ((tel.cpu_temp_c - if tel.on_ac { 85.0 } else { 75.0 }) / 10.0).max(0.0);
    let nvme_over = ((tel.nvme_temp_c - if tel.on_ac { 68.0 } else { 60.0 }) / 10.0).max(0.0);
    lam_base += (0.30 * cpu_over + 0.30 * nvme_over).min(0.60);
    lam_base * if tel.c0_piggyback { 0.20 } else { 1.00 }
}

/// Target orthogonal plane whose observation a cue aims to elicit.
pub const fn cue_target_plane(kind: CueKind) -> Option<Plane> {
    match kind {
        CueKind::MemInspect => Some(Plane::Memory),
        CueKind::ProbeScan | CueKind::DeepProbe => Some(Plane::Static),
        CueKind::WallEgressScrutiny | CueKind::WallEgressHold | CueKind::WallWatchIoc => {
            Some(Plane::Network)
        }
        CueKind::ImmunePreShadow => Some(Plane::Immune),
        CueKind::DeceptionArmLure => Some(Plane::Deception),
        CueKind::FreezeLearners => None,
    }
}

/// Sensor-tactic mutual-information gain multiplier (`DESIGN_CONTRACT.md` §5.2, `RC-12`).
pub const fn cue_mi_factor(kind: CueKind, tactic: Tactic, plane: Plane) -> f64 {
    match kind {
        CueKind::DeepProbe => match plane {
            Plane::Static => 1.55,
            _ => 1.35,
        },
        CueKind::MemInspect => match plane {
            Plane::Network | Plane::Kernel | Plane::Static | Plane::Deception => 1.35,
            _ => 1.10,
        },
        CueKind::WallEgressScrutiny => match tactic {
            Tactic::Credential | Tactic::ExfilC2 => 1.30,
            _ => 1.10,
        },
        CueKind::ImmunePreShadow
            if matches!(tactic, Tactic::Impact | Tactic::DefenseEvasion)
                || matches!(plane, Plane::Deception) =>
        {
            1.45
        }
        CueKind::ProbeScan => 1.20,
        _ => 1.10,
    }
}

/// Decision-boundary Expected Value of Sample Information (`DESIGN_CONTRACT.md` §5.2, `RC-12`).
#[allow(clippy::too_many_arguments)]
pub fn compute_evsi(
    kind: CueKind,
    log_e: f64,
    active_mask: u8,
    e_value: f64,
    epistemic_u: f64,
    delta_u_exp: f64,
    dissonance: f64,
    tactic: Tactic,
    plane: Plane,
    telemetry: PowerTelemetry,
    strict_mode: bool,
) -> f64 {
    if !log_e.is_finite() {
        return -1.0;
    }
    let l_star = if strict_mode {
        MeshMode::Strict.thresholds().2
    } else {
        MeshMode::Adaptive.thresholds().2
    };
    let le = log_e.clamp(-60.0, 60.0);
    let p = 1.0 / (1.0 + (-(le - l_star)).exp());
    let ev = if e_value.is_finite() && e_value >= 0.0 {
        e_value
    } else {
        1.0
    };
    let u_eff = if epistemic_u.is_finite() && epistemic_u >= 0.0 {
        epistemic_u.clamp(0.0, 1.0)
    } else if (1.5..5.0).contains(&ev) {
        0.65
    } else {
        0.25
    };
    let du_eff = if delta_u_exp.is_finite() && delta_u_exp >= 0.0 {
        delta_u_exp.clamp(0.0, 1.0)
    } else {
        (u_eff * 0.85).clamp(0.05, 1.0)
    };
    let diss = if dissonance.is_finite() {
        dissonance.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let u_gap = 4.0 * p * (1.0 - p) + 1.40 * u_eff + 0.80 * diss;
    let target_active = cue_target_plane(kind)
        .is_some_and(|tp| (active_mask & tp.bit()) != 0);
    let deep_escalation = matches!(kind, CueKind::DeepProbe)
        && matches!(plane, Plane::Static)
        && ev < 5.0;
    let novelty = if !target_active || deep_escalation || diss > 0.35 {
        1.0
    } else {
        0.15
    };
    let mi = cue_mi_factor(kind, tactic, plane);
    let lam = lambda_eff(telemetry, strict_mode);
    (u_gap * du_eff * novelty * mi) - lam * kind.energy_cost()
}

/// Epistemic context passed from `MeshEngine` to `VoiGovernor::try_emit_evsi`.
#[derive(Clone, Copy, Debug)]
pub struct EvsiContext {
    /// Active orthogonal plane bitmask on the entity.
    pub active_mask: u8,
    /// Sanitized observation e-value (`>= 0`).
    pub e_value: f64,
    /// Optional explicit Subjective-Logic vacuity (`-1.0` = unset).
    pub epistemic_u: f64,
    /// Optional explicit expected vacuity reduction (`-1.0` = unset).
    pub delta_u_exp: f64,
    /// Inter-sensor dissonance in `[0.0, 1.0]`.
    pub dissonance: f64,
    /// Observation tactic.
    pub tactic: Tactic,
}

impl Default for EvsiContext {
    fn default() -> Self {
        Self {
            active_mask: 0,
            e_value: 1.0,
            epistemic_u: -1.0,
            delta_u_exp: -1.0,
            dissonance: 0.0,
            tactic: Tactic::Execution,
        }
    }
}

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
    telemetry: PowerTelemetry,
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
            telemetry: PowerTelemetry::for_power(power),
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
        self.telemetry.on_ac = matches!(power, MeshPower::AcPower);
        if self.telemetry.on_ac {
            self.telemetry.soc_frac = 1.0;
        } else if self.telemetry.soc_frac >= 0.999 {
            self.telemetry.soc_frac = 0.80;
        }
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

    /// Update continuous power/thermal/C0-piggyback telemetry and sync `MeshPower`.
    pub fn set_power_telemetry(&mut self, tel: PowerTelemetry) {
        let clean = tel.sanitized();
        let new_power = if clean.on_ac {
            MeshPower::AcPower
        } else {
            MeshPower::Battery
        };
        self.set_power(new_power);
        self.telemetry = clean;
    }

    /// Return current power/thermal/C0-piggyback telemetry snapshot.
    pub const fn power_telemetry(&self) -> PowerTelemetry {
        self.telemetry
    }

    /// Current effective shadow price `lambda_eff`.
    pub fn current_lambda(&self, strict_mode: bool) -> f64 {
        lambda_eff(self.telemetry, strict_mode)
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
        if self.emergency_tokens < ecost {
            self.cues_clamped = self.cues_clamped.saturating_add(1);
            return None;
        }
        self.emergency_tokens -= ecost;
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
            // Isolated emergency bucket so normal entity churn never starves critical cues.
            let ecost = if coalesced { 0.5 } else { 1.0 };
            if self.emergency_tokens < ecost {
                self.cues_clamped = self.cues_clamped.saturating_add(1);
                return None;
            }
            self.emergency_tokens -= ecost;
        } else {
            let mut tel = self.telemetry;
            if coalesced {
                tel.c0_piggyback = true;
            }
            let lambda = lambda_eff(tel, strict_mode);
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

    /// Attempt to admit a candidate cue using `EVSI-Cue v2` (`DESIGN_CONTRACT.md` §5.2).
    #[allow(clippy::too_many_arguments)]
    pub fn try_emit_evsi(
        &mut self,
        kind: CueKind,
        log_e: f64,
        evsi: &EvsiContext,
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
        self.try_emit_evsi_opt(
            kind, log_e, evsi, ent, ts_ns, origin_plane, target_pid, target_lineage,
            target_artifact, target_peer, critical, false, strict_mode,
        )
    }

    /// Attempt to admit a candidate cue using `EVSI-Cue v2` with explicit `bypass_evsi` parity (`RC-05`).
    #[allow(clippy::too_many_arguments)]
    pub fn try_emit_evsi_opt(
        &mut self,
        kind: CueKind,
        log_e: f64,
        evsi: &EvsiContext,
        ent: &mut EntityState,
        ts_ns: u64,
        origin_plane: Plane,
        target_pid: u32,
        target_lineage: u64,
        target_artifact: u64,
        target_peer: u64,
        critical: bool,
        bypass_evsi: bool,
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
            // Isolated emergency bucket so normal entity churn never starves critical cues.
            let ecost = if coalesced { 0.5 } else { 1.0 };
            if self.emergency_tokens < ecost {
                self.cues_clamped = self.cues_clamped.saturating_add(1);
                return None;
            }
            self.emergency_tokens -= ecost;
        } else {
            if !bypass_evsi {
                let mut tel = self.telemetry;
                if coalesced {
                    tel.c0_piggyback = true;
                }
                let voi = compute_evsi(
                    kind,
                    log_e,
                    evsi.active_mask,
                    evsi.e_value,
                    evsi.epistemic_u,
                    evsi.delta_u_exp,
                    evsi.dissonance,
                    evsi.tactic,
                    origin_plane,
                    tel,
                    strict_mode,
                );
                if !voi.is_finite() || voi <= 0.0 {
                    self.cues_clamped = self.cues_clamped.saturating_add(1);
                    return None;
                }
            }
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
        let lambda = lambda_eff(self.telemetry, strict_mode);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_cues_and_global_freeze_use_isolated_emergency_pool() {
        let mut gov = VoiGovernor::new(MeshPower::Battery);
        let mut ent = EntityState::new(1, 0);
        let t0 = 10_000_000_000u64;
        gov.tokens = 0.0;

        let hold = gov.try_emit(
            CueKind::WallEgressHold,
            4.0,
            &mut ent,
            t0,
            Plane::Immune,
            42,
            1,
            0,
            0,
            true,
            false,
        );
        assert!(hold.is_some());
        assert_eq!(gov.tokens, 0.0);
        assert!((gov.emergency_tokens - (EMERGENCY_BUCKET_CAP_BATTERY - 1.0)).abs() < 1e-12);

        // Advance 1s: normal tokens only refill (+0.35), never debited by critical cues.
        let evsi = EvsiContext::default();
        let mem = gov.try_emit_evsi_opt(
            CueKind::MemInspect,
            4.0,
            &evsi,
            &mut ent,
            t0 + 1_000_000_000,
            Plane::Immune,
            42,
            1,
            0,
            0,
            true,
            false,
            false,
        );
        assert!(mem.is_some());
        assert!((gov.tokens - BATTERY_REFILL_PER_SEC).abs() < 1e-12);
        assert!(
            (gov.emergency_tokens
                - (EMERGENCY_BUCKET_CAP_BATTERY - 2.0 + EMERGENCY_REFILL_BATTERY))
                .abs()
                < 1e-12
        );

        let freeze = gov.try_emit_global_freeze(
            t0 + 2_000_000_000,
            Plane::Integrity,
            0,
            0,
            0,
            0,
        );
        assert!(freeze.is_some());
        assert!((gov.tokens - 2.0 * BATTERY_REFILL_PER_SEC).abs() < 1e-12);
        assert!(
            (gov.emergency_tokens
                - (EMERGENCY_BUCKET_CAP_BATTERY - 3.0 + 2.0 * EMERGENCY_REFILL_BATTERY))
                .abs()
                < 1e-12
        );

        // Once the isolated emergency bucket is exhausted, critical cues still clamp.
        gov.emergency_tokens = 0.0;
        assert!(gov
            .try_emit(
                CueKind::DeepProbe,
                4.0,
                &mut ent,
                t0 + 3_000_000_000,
                Plane::Static,
                42,
                1,
                9,
                0,
                true,
                false,
            )
            .is_none());
    }
}
