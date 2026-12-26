// SPDX-License-Identifier: GPL-2.0-only
//! Orthogonal-Plane Anytime-Valid e-Value Fusion (`OP-eFuse`) and
//! Conformal-Risk-Controlled Response Selection (`CRC-Mesh`).
//!
//! Implements Vovk & Wang (Annals of Statistics 2021) dependence-safe
//! within-plane and shared-cause merging paired with bounded orthogonal
//! cross-plane log-e-process accumulation and dual-scale continuous-time decay
//! (`120 s` fast AI-speed scale, `24 h` slow-drip APT scale) requiring `0 Hz`
//! idle maintenance timers.

/// Fast continuous-time decay horizon (`120 s`) for AI-speed APTs.
pub const TAU_FAST_SECS: f64 = 120.0;
/// Slow continuous-time decay horizon (`24 h`) for low-and-slow trickle APTs.
pub const TAU_SLOW_SECS: f64 = 86_400.0;
/// Maximum log e-value contributed by any single non-integrity/non-canary plane.
pub const PER_PLANE_LOG_CAP: f64 = 2.15;
/// Maximum stored e-value per plane to bound arithmetic range.
pub const MAX_PLANE_E: f64 = 50.0;

/// Silent surgical sensor-cue grey-zone threshold (`R1`).
pub const R1_LOG_THRESH: f64 = 1.35;
/// Silent defensive preparation + advisory threshold (`R2`).
pub const R2_LOG_THRESH: f64 = 2.45;
/// Multi-plane corroborated reversible stasis threshold (`R3`).
pub const R3_LOG_THRESH: f64 = 3.65;
/// Multi-plane corroborated active healing threshold (`R4`).
pub const R4_LOG_THRESH: f64 = 5.40;
/// Bounded causal hop attenuation factor across inode/clipboard/peer edges.
pub const HOP_ATTENUATION: f64 = 0.78;

/// Number of canonical HearthAV orthogonal observation planes.
pub const PLANE_COUNT: usize = 8;
/// Bounded per-entity cause-key deduplication ring slots.
pub const CAUSE_RING_SLOTS: usize = 12;

/// Canonical orthogonal observation planes across HearthAV's 8 defense systems.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Plane {
    /// HearthProbe / HearthGate static binary, polyglot, ACG, and ML inspection.
    Static = 0,
    /// eBPF LSM / fentry / tracepoint kernel sensor and `hearth-fusion` rules.
    Kernel = 1,
    /// HearthMem live PTE/VMA/procfs process memory forensics.
    Memory = 2,
    /// HearthWall v1 outbound DPI + v2 inbound `InboundSentinel` / `EB-Mirage`.
    Network = 3,
    /// Organic honeyfiles, dormant cold-files, decoy sockets, and `/proc` recon.
    Deception = 4,
    /// HearthShell clipboard / CLI pre-execution comprehension and URL provenance.
    Intent = 5,
    /// HearthImmune Bateman liquid sentinel, persistence healer, and shadow journal.
    Immune = 6,
    /// HearthBoot / CrossView hidden-task and `protect.rogue_bpf` integrity checks.
    Integrity = 7,
}

impl Plane {
    /// Stable wire/JSON identifier matching Python `hearth_mesh_rules.py`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Kernel => "kernel",
            Self::Memory => "memory",
            Self::Network => "network",
            Self::Deception => "deception",
            Self::Intent => "intent",
            Self::Immune => "immune",
            Self::Integrity => "integrity",
        }
    }

    /// Array index in `0..PLANE_COUNT`.
    pub const fn idx(self) -> usize {
        self as usize
    }

    /// Bitmask representation for compact plane sets.
    pub const fn bit(self) -> u8 {
        1u8 << (self as u8)
    }

    /// All 8 planes in canonical index order.
    pub const ALL: [Self; PLANE_COUNT] = [
        Self::Static,
        Self::Kernel,
        Self::Memory,
        Self::Network,
        Self::Deception,
        Self::Intent,
        Self::Immune,
        Self::Integrity,
    ];
}

/// Canonical MITRE-aligned tactic categories tracked per entity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Tactic {
    /// Reconnaissance / discovery.
    Recon = 0,
    /// Initial access (clipboard, inbound exploit, untrusted download).
    InitialAccess = 1,
    /// Execution (interpreter, memfd, dropped binary).
    Execution = 2,
    /// Persistence (systemd unit, shell rc, `.pth`, cron).
    Persistence = 3,
    /// Privilege escalation (`userns`, kernel module, rogue BPF).
    PrivEsc = 4,
    /// Defense evasion (RWX injection, hollowing, process hiding).
    DefenseEvasion = 5,
    /// Credential access (`.ssh`, `.aws`, `.gnupg`, honeyfile).
    Credential = 6,
    /// Lateral movement (LAN pivot, SSH/Mirage capture).
    Lateral = 7,
    /// Exfiltration / Command-and-Control.
    ExfilC2 = 8,
    /// Impact (bulk document encryption, destructive rush).
    Impact = 9,
}

impl Tactic {
    /// Bitmask bit for this tactic.
    pub const fn bit(self) -> u16 {
        1u16 << (self as u16)
    }
}

/// Verified benign actor roles eligible for contextual NoDoze/CRC discounting.
/// Never discounts verified honeyfiles or hard integrity invariants.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum BenignRole {
    /// Unclassified / ordinary process.
    #[default]
    None = 0,
    /// Build toolchains (`cargo`, `rustc`, `gcc`, `npm`, `pytest`, `git`).
    Build = 1,
    /// Signed desktop web browser (`firefox`, `chromium`) with WebAssembly JIT.
    Browser = 2,
    /// Verified local backup utility (`timeshift`, `borg`, `rsync`).
    Backup = 3,
    /// Distribution package manager (`apt`, `dpkg`, `flatpak`).
    Pkg = 4,
    /// Gaming runtime (`steam`, `proton`, `gamescope`).
    Gaming = 5,
    /// IDE / LSP / code indexer.
    Ide = 6,
    /// Legitimate user-exposed local network service.
    Server = 7,
    /// Verified password manager / GPG keyring client.
    PwdMgr = 8,
    /// Rootless container runtime (`podman`, `docker`).
    Container = 9,
    /// Critical OS / compositor / audio / HearthAV process (`E_sys` non-lockout).
    Esys = 10,
}

impl BenignRole {
    /// Contextual attenuation factor for mild/moderate non-canary telemetry.
    pub const fn discount(self) -> f64 {
        match self {
            Self::None | Self::Esys => 1.0,
            Self::Build | Self::Ide | Self::Container => 0.45,
            Self::Browser | Self::Gaming | Self::PwdMgr => 0.42,
            Self::Backup => 0.40,
            Self::Pkg => 0.35,
            Self::Server => 0.48,
        }
    }

    /// True if this role is strictly exempt from autonomous `R3+` containment.
    pub const fn is_esys(self) -> bool {
        matches!(self, Self::Esys)
    }
}

/// Operating enforcement mode for `HearthMesh`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MeshMode {
    /// Completely disabled (zero state mutation, zero cues, zero alerts).
    Off,
    /// Observe-only mode: computes fusion & advisories (`<= R2`), never enforces `R3+`.
    #[default]
    Shadow,
    /// Full adaptive cohesion with battery-aware VoI cueing and reversible `R3`/`R4` gating.
    Adaptive,
    /// Strict enforcement posture (identical safety invariants, tighter AC/battery vigilance).
    Strict,
}

/// Per-plane dual-scale continuous-time evidence accumulator (zero heap allocation).
#[derive(Clone, Copy, Debug)]
pub struct PlaneEvidence {
    /// Fast-horizon (`120 s`) e-value accumulator.
    pub fast_e: f32,
    /// Slow-horizon (`24 h`) e-value accumulator.
    pub slow_e: f32,
    /// Timestamp (`ns`) of the most recent observation on this plane.
    pub last_ts_ns: u64,
    /// Total accepted events on this plane.
    pub event_count: u16,
}

impl Default for PlaneEvidence {
    fn default() -> Self {
        Self {
            fast_e: 1.0,
            slow_e: 1.0,
            last_ts_ns: 0,
            event_count: 0,
        }
    }
}

impl PlaneEvidence {
    /// Analytically decay fast and slow accumulators toward neutral `1.0` (`0 Hz` idle cost).
    pub fn decay_to(&mut self, now_ns: u64) {
        if self.last_ts_ns == 0 || now_ns <= self.last_ts_ns {
            return;
        }
        let dt_s = (now_ns.saturating_sub(self.last_ts_ns)) as f64 * 1e-9;
        if dt_s > 0.0 {
            let af = (-dt_s / TAU_FAST_SECS).exp();
            let asl = (-dt_s / TAU_SLOW_SECS).exp();
            self.fast_e = (1.0 + (f64::from(self.fast_e) - 1.0) * af) as f32;
            self.slow_e = (1.0 + (f64::from(self.slow_e) - 1.0) * asl) as f32;
        }
    }

    /// Return current decayed effective e-value (`>= 1.0`).
    pub fn effective_e(&mut self, now_ns: u64) -> f64 {
        self.decay_to(now_ns);
        f64::from(self.fast_e).max(f64::from(self.slow_e)).max(1.0)
    }
}

/// Compact, fixed-size entity evidence node (`0` heap allocations per entity).
#[derive(Clone, Copy, Debug)]
pub struct EntityState {
    /// Canonical non-spoofable entity key (lineage ID or PID+start_ns digest).
    pub entity_key: u64,
    /// Monotonic timestamp (`ns`) of most recent activity.
    pub last_seen_ns: u64,
    /// Whether this entity is protected in the NODLINK latch tier against floods.
    pub latched: bool,
    /// Orthogonal per-plane evidence slots.
    pub planes: [PlaneEvidence; PLANE_COUNT],
    /// Compact ring of `(cause_key, plane_idx, peak_e)` preventing same-cause multiplication.
    pub cause_ring: [(u64, u8, f32); CAUSE_RING_SLOTS],
    /// Next write cursor for `cause_ring`.
    pub cause_cursor: u8,
    /// Last cue emission timestamp per `CueKind` for per-entity deduplication cooldown.
    pub last_cue_ts: [u64; 8],
    /// Bitmask of observed MITRE tactics.
    pub tactics_mask: u16,
    /// Sticky verified benign role (if any).
    pub benign_role: BenignRole,
    /// True if a verified `Integrity` hard invariant fired (triggers `R5`).
    pub hard_integrity: bool,
    /// True if a verified `Deception` canary hard invariant fired.
    pub hard_canary: bool,
    /// True if entity belongs to protected `E_sys` critical infrastructure.
    pub esys_protected: bool,
}

impl EntityState {
    /// Create a fresh neutral entity state.
    pub fn new(entity_key: u64, ts_ns: u64) -> Self {
        Self {
            entity_key,
            last_seen_ns: ts_ns,
            latched: false,
            planes: [PlaneEvidence::default(); PLANE_COUNT],
            cause_ring: [(0, 0, 0.0); CAUSE_RING_SLOTS],
            cause_cursor: 0,
            last_cue_ts: [0; 8],
            tactics_mask: 0,
            benign_role: BenignRole::None,
            hard_integrity: false,
            hard_canary: false,
            esys_protected: false,
        }
    }

    /// Merge one sanitized observation onto `plane` with Vovk-Wang dependence safety.
    ///
    /// - If `cause_key > 0` was already recorded on ANY plane with `>= e_eff`, the
    ///   duplicate observation is ignored so correlated sensors on the same syscall
    ///   never multiply.
    /// - If `cause_key > 0` moves to a stronger plane, the weaker plane's sole
    ///   contribution for that cause is neutralized rather than double-counted.
    /// - Benign observations (`e_eff <= 1.0`) never subtract from existing evidence
    ///   (defeating Goyal et al. NDSS 2023 mimicry dilution!).
    pub fn merge_plane_evidence(
        &mut self,
        plane: Plane,
        e_eff: f64,
        ts_ns: u64,
        cause_key: u64,
        tactic: Tactic,
    ) {
        if !e_eff.is_finite() || e_eff <= 1.0 {
            return;
        }
        let e_clamped = e_eff.min(MAX_PLANE_E);

        if cause_key > 0 {
            let mut found_idx: Option<usize> = None;
            for (idx, &(ck, prev_p, prev_e)) in self.cause_ring.iter().enumerate() {
                if ck == cause_key {
                    found_idx = Some(idx);
                    if e_clamped <= f64::from(prev_e) {
                        return;
                    }
                    if prev_p != plane as u8 {
                        if let Some(old_pe) = self.planes.get_mut(usize::from(prev_p)) {
                            if old_pe.event_count <= 1 {
                                old_pe.fast_e = 1.0;
                                old_pe.slow_e = 1.0;
                                old_pe.event_count = 0;
                            }
                        }
                    }
                    break;
                }
            }
            if let Some(idx) = found_idx {
                if let Some(slot) = self.cause_ring.get_mut(idx) {
                    *slot = (cause_key, plane as u8, e_clamped as f32);
                }
            } else {
                let cur = usize::from(self.cause_cursor) % CAUSE_RING_SLOTS;
                if let Some(slot) = self.cause_ring.get_mut(cur) {
                    *slot = (cause_key, plane as u8, e_clamped as f32);
                }
                self.cause_cursor = self.cause_cursor.wrapping_add(1);
            }
        }

        if let Some(pe) = self.planes.get_mut(plane.idx()) {
            pe.decay_to(ts_ns);
            pe.last_ts_ns = pe.last_ts_ns.max(ts_ns);
            pe.event_count = pe.event_count.saturating_add(1);
            let cur_f = f64::from(pe.fast_e);
            let cur_s = f64::from(pe.slow_e);
            // Dependence-safe convex/peak envelope (Vovk & Wang 2021)
            let merged_f = cur_f.max(e_clamped).max(0.75 * cur_f + 0.25 * e_clamped);
            let merged_s = cur_s.max(e_clamped).max(0.85 * cur_s + 0.15 * e_clamped);
            pe.fast_e = merged_f.min(MAX_PLANE_E) as f32;
            pe.slow_e = merged_s.min(MAX_PLANE_E) as f32;
        }
        if e_clamped >= 2.2 {
            self.tactics_mask |= tactic.bit();
        }
    }

    /// Compute orthogonal-plane log e-process sum, active plane mask, and tactic count.
    pub fn compute_fusion(&mut self, ts_ns: u64) -> (f64, u8, u8) {
        let mut log_sum = 0.0_f64;
        let mut active_mask = 0u8;
        let mut active_planes = 0u32;

        for plane in Plane::ALL {
            let Some(pe) = self.planes.get_mut(plane.idx()) else {
                continue;
            };
            let ev_val = pe.effective_e(ts_ns);
            if ev_val <= 1.15 {
                continue;
            }
            let mut lp = ev_val.ln();
            let uncapped = matches!(plane, Plane::Integrity)
                || (matches!(plane, Plane::Deception) && self.hard_canary);
            if !uncapped {
                lp = lp.min(PER_PLANE_LOG_CAP);
            }
            log_sum += lp;
            if lp >= 0.45 {
                active_mask |= plane.bit();
                active_planes += 1;
            }
        }

        let n_tactics = self.tactics_mask.count_ones();
        if active_planes >= 2 && n_tactics >= 2 {
            let plane_bonus = 0.30 * f64::from(active_planes.saturating_sub(1).min(3));
            let tactic_bonus = 0.22 * f64::from(n_tactics.saturating_sub(1).min(3));
            log_sum += plane_bonus + tactic_bonus;
        }
        (log_sum, active_mask, n_tactics as u8)
    }

    /// Select graduated `CRC-Mesh` response tier (`0..=5`) and static rule ID.
    pub fn select_response(&self, mode: MeshMode, log_e: f64, active_mask: u8) -> (u8, &'static str) {
        if self.hard_integrity {
            return (5, "mesh.r5_crossview_offline");
        }
        if matches!(mode, MeshMode::Shadow) {
            return if log_e >= R2_LOG_THRESH {
                (2, "mesh.shadow_advisory")
            } else if log_e >= R1_LOG_THRESH {
                (1, "mesh.shadow_cue")
            } else {
                (0, "mesh.none")
            };
        }
        if self.esys_protected {
            return if log_e >= R2_LOG_THRESH {
                (2, "mesh.esys_advisory_only")
            } else {
                (0, "mesh.none")
            };
        }
        let n_planes = active_mask.count_ones();
        if log_e >= R4_LOG_THRESH && n_planes >= 2 {
            (4, "mesh.r4_corroborated_heal")
        } else if (log_e >= R3_LOG_THRESH && n_planes >= 2) || (self.hard_canary && log_e >= 2.1) {
            (3, "mesh.r3_corroborated_stasis")
        } else if log_e >= R2_LOG_THRESH {
            (2, "mesh.r2_defensive_prep")
        } else if log_e >= R1_LOG_THRESH {
            (1, "mesh.r1_silent_cue")
        } else {
            (0, "mesh.none")
        }
    }
}
