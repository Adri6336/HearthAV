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

/// Silent surgical sensor-cue grey-zone threshold (`R1`, Adaptive).
pub const R1_LOG_THRESH: f64 = 1.35;
/// Silent defensive preparation + advisory threshold (`R2`, Adaptive).
pub const R2_LOG_THRESH: f64 = 2.45;
/// Multi-plane corroborated reversible stasis threshold (`R3`, Adaptive).
pub const R3_LOG_THRESH: f64 = 3.65;
/// Multi-plane corroborated active healing threshold (`R4`, Adaptive).
pub const R4_LOG_THRESH: f64 = 5.40;

/// Tighter thresholds for `MeshMode::Strict` posture (identical non-lockout invariants).
pub const R1_LOG_THRESH_STRICT: f64 = 1.15;
/// Strict `R2` threshold.
pub const R2_LOG_THRESH_STRICT: f64 = 2.10;
/// Strict `R3` threshold (still requires `>= 2` orthogonal planes or verified canary).
pub const R3_LOG_THRESH_STRICT: f64 = 3.15;
/// Strict `R4` threshold (still requires `>= 2` orthogonal planes).
pub const R4_LOG_THRESH_STRICT: f64 = 4.80;

/// Bounded causal hop attenuation factor across inode/clipboard/peer edges.
pub const HOP_ATTENUATION: f64 = 0.78;

/// Number of canonical HearthAV orthogonal observation planes.
pub const PLANE_COUNT: usize = 8;
/// Bounded per-entity cause-key deduplication slots (100% parity with Python).
pub const CAUSE_RING_SLOTS: usize = 16;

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
/// Never discounts verified honeyfiles, hard integrity invariants, or non-JIT
/// RWX memory shellcode injection.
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

    /// True if this role legitimately allocates dynamic JIT executable pages.
    pub const fn is_jit_role(self) -> bool {
        matches!(self, Self::Browser | Self::Gaming | Self::Ide)
    }

    /// Classify a canonical, package-verified system executable path into a
    /// `BenignRole` (100% parity with Python `classify_verified_benign_role`).
    ///
    /// Rejects user-writable prefixes (`/tmp/`, `/home/`, `/var/tmp/`) and path
    /// traversal (`..`) so attackers cannot spoof benign roles via filenames.
    pub fn from_verified_path(path: &str) -> Self {
        if path.is_empty() || path.contains("..") {
            return Self::None;
        }
        let trusted_prefix = path.starts_with("/usr/bin/")
            || path.starts_with("/usr/sbin/")
            || path.starts_with("/usr/libexec/")
            || path.starts_with("/usr/lib/")
            || path.starts_with("/bin/")
            || path.starts_with("/sbin/")
            || path.starts_with("/lib/systemd/");
        if !trusted_prefix {
            return Self::None;
        }
        if path.starts_with("/usr/lib/hearthav/") || path == "/usr/sbin/hearthd" {
            return Self::Esys;
        }
        let Some(base) = path.rsplit('/').next() else {
            return Self::None;
        };
        match base {
            "systemd" | "gnome-shell" | "kwin_wayland" | "kwin_x11" | "sway" | "Xorg"
            | "pipewire" | "wireplumber" | "dbus-daemon" | "dbus-broker" | "hearthd" => Self::Esys,
            "apt" | "apt-get" | "dpkg" | "flatpak" | "dnf" | "pacman" | "zypper" | "rpm" => {
                Self::Pkg
            }
            "cargo" | "rustc" | "gcc" | "g++" | "clang" | "clang++" | "cc" | "ld" | "make"
            | "ninja" | "git" | "cmake" => Self::Build,
            "firefox" | "firefox-esr" | "chromium" | "chromium-browser" | "google-chrome" => {
                Self::Browser
            }
            "borg" | "restic" | "rsync" | "timeshift" => Self::Backup,
            "podman" | "docker" | "dockerd" | "containerd" => Self::Container,
            "rust-analyzer" | "clangd" | "code" => Self::Ide,
            "keepassxc" | "gpg" | "gpg-agent" => Self::PwdMgr,
            "steam" | "gamescope" => Self::Gaming,
            _ => Self::None,
        }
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
    /// Strict enforcement posture: tighter thresholds & VoI vigilance, identical `E_sys` non-lockout.
    Strict,
}

impl MeshMode {
    /// Return `(r1, r2, r3, r4)` log-e thresholds for this mode.
    pub const fn thresholds(self) -> (f64, f64, f64, f64) {
        match self {
            Self::Strict => (
                R1_LOG_THRESH_STRICT,
                R2_LOG_THRESH_STRICT,
                R3_LOG_THRESH_STRICT,
                R4_LOG_THRESH_STRICT,
            ),
            Self::Off | Self::Shadow | Self::Adaptive => (
                R1_LOG_THRESH,
                R2_LOG_THRESH,
                R3_LOG_THRESH,
                R4_LOG_THRESH,
            ),
        }
    }
}

/// Exact `f64` cause-deduplication slot (`24 B`, zero `f32` truncation).
#[derive(Clone, Copy, Debug, Default)]
pub struct CauseSlot {
    /// Non-zero root cause identifier.
    pub cause_key: u64,
    /// Full-precision IEEE-754 `f64` peak e-value recorded for this cause.
    pub peak_e: f64,
    /// Monotonic timestamp (`s`) used for priority expiry after `TAU_SLOW_SECS`.
    pub last_ts_secs: u32,
    /// Monotonic per-entity insertion sequence for deterministic tie-breaking.
    pub seq: u16,
    /// Plane index (`0..PLANE_COUNT`) currently owning this cause.
    pub plane: u8,
    /// Tactic index (`0..10`) associated with this cause.
    pub tactic: u8,
}

impl CauseSlot {
    fn decayed_peak(&self, now_secs: u32) -> f64 {
        if self.cause_key == 0 || self.peak_e <= 1.0 {
            return 1.0;
        }
        let dt_s = f64::from(now_secs.saturating_sub(self.last_ts_secs));
        if dt_s <= 0.0 {
            return self.peak_e;
        }
        1.0 + (self.peak_e - 1.0) * (-dt_s / TAU_SLOW_SECS).exp()
    }
}

/// Per-plane dual-scale continuous-time evidence accumulator (zero heap allocation).
///
/// Tracks `dominant_cause` alongside `pre_dom_*` backup accumulators so upgrading
/// a shared `cause_key` to a stronger plane cleanly strips its exact contribution
/// from the weaker plane even when `event_count >= 2`, and binds `tactics_mask`
/// directly to the plane so tactics expire analytically with evidence decay.
#[derive(Clone, Copy, Debug)]
pub struct PlaneEvidence {
    /// Fast-horizon (`120 s`) e-value accumulator.
    pub fast_e: f32,
    /// Slow-horizon (`24 h`) e-value accumulator.
    pub slow_e: f32,
    /// Pre-dominant-cause fast accumulator (for exact O(1) rollback on cause move).
    pub pre_dom_fast_e: f32,
    /// Pre-dominant-cause slow accumulator (for exact O(1) rollback on cause move).
    pub pre_dom_slow_e: f32,
    /// Timestamp (`ns`) of the most recent mutation/decay on this plane.
    pub last_ts_ns: u64,
    /// `cause_key` responsible for the current peak envelope on this plane (`0` if unkeyed).
    pub dominant_cause: u64,
    /// Total accepted events currently active on this plane.
    pub event_count: u16,
    /// MITRE tactics contributed by active evidence on this plane (decays with plane).
    pub tactics_mask: u16,
    /// Pre-dominant-cause tactics backup for exact rollback on cause move.
    pub pre_dom_tactics: u16,
}

impl Default for PlaneEvidence {
    fn default() -> Self {
        Self {
            fast_e: 1.0,
            slow_e: 1.0,
            pre_dom_fast_e: 1.0,
            pre_dom_slow_e: 1.0,
            last_ts_ns: 0,
            dominant_cause: 0,
            event_count: 0,
            tactics_mask: 0,
            pre_dom_tactics: 0,
        }
    }
}

impl PlaneEvidence {
    /// Analytically decay fast, slow, and backup accumulators toward neutral `1.0`
    /// and advance `last_ts_ns` monotonically so repeated reads NEVER compound-decay.
    pub fn decay_to(&mut self, now_ns: u64) {
        if self.event_count == 0 || self.last_ts_ns == 0 || now_ns <= self.last_ts_ns {
            return;
        }
        let dt_s = (now_ns.saturating_sub(self.last_ts_ns)) as f64 * 1e-9;
        if dt_s > 0.0 {
            let af = (-dt_s / TAU_FAST_SECS).exp();
            let asl = (-dt_s / TAU_SLOW_SECS).exp();
            self.fast_e = (1.0 + (f64::from(self.fast_e) - 1.0) * af) as f32;
            self.slow_e = (1.0 + (f64::from(self.slow_e) - 1.0) * asl) as f32;
            self.pre_dom_fast_e = (1.0 + (f64::from(self.pre_dom_fast_e) - 1.0) * af) as f32;
            self.pre_dom_slow_e = (1.0 + (f64::from(self.pre_dom_slow_e) - 1.0) * asl) as f32;
            self.last_ts_ns = now_ns;
            if f64::from(self.pre_dom_fast_e) <= 1.05 && f64::from(self.pre_dom_slow_e) <= 1.05 {
                self.pre_dom_fast_e = 1.0;
                self.pre_dom_slow_e = 1.0;
                self.pre_dom_tactics = 0;
            }
            if f64::from(self.fast_e) <= 1.05 && f64::from(self.slow_e) <= 1.05 {
                self.reset();
            }
        }
    }

    /// Pure non-mutating analytical projection of current decayed e-value (`>= 1.0`).
    /// Safe to invoke arbitrarily many times during fusion or `Spawn` without altering state.
    pub fn effective_e(&self, now_ns: u64) -> f64 {
        if self.event_count == 0 {
            return 1.0;
        }
        if self.last_ts_ns == 0 || now_ns <= self.last_ts_ns {
            return f64::from(self.fast_e).max(f64::from(self.slow_e)).max(1.0);
        }
        let dt_s = (now_ns.saturating_sub(self.last_ts_ns)) as f64 * 1e-9;
        let af = (-dt_s / TAU_FAST_SECS).exp();
        let asl = (-dt_s / TAU_SLOW_SECS).exp();
        let f = 1.0 + (f64::from(self.fast_e) - 1.0) * af;
        let s = 1.0 + (f64::from(self.slow_e) - 1.0) * asl;
        f.max(s).max(1.0)
    }

    /// True if this plane holds live non-zero evidence.
    pub const fn is_active(&self) -> bool {
        self.event_count > 0
    }

    /// Reset plane to completely neutral state.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Compact, fixed-size entity evidence node (`0` heap allocations per entity).
#[derive(Clone, Copy, Debug)]
pub struct EntityState {
    /// Canonical non-spoofable entity key (lineage ID or PID+start_ns digest).
    pub entity_key: u64,
    /// Monotonic timestamp (`ns`) of most recent activity.
    pub last_seen_ns: u64,
    /// Most recent kernel start timestamp (`ns`) for pinned latched PID lookup.
    pub last_start_ns: u64,
    /// Orthogonal per-plane evidence slots.
    pub planes: [PlaneEvidence; PLANE_COUNT],
    /// Exact `f64` priority-protected cause-key deduplication table (`16` slots).
    pub cause_ring: [CauseSlot; CAUSE_RING_SLOTS],
    /// Last cue emission timestamp per entity-scoped `CueKind` (`0..7`).
    pub last_cue_ts: [u64; 7],
    /// Most recent PID bound to this entity (`0` if none).
    pub last_pid: u32,
    /// Quantized peak fused `log_e * 1000` for NODLINK latch priority protection.
    pub peak_log_e_q: u16,
    /// Monotonic sequence counter for `cause_ring` tie-breaking.
    pub cause_seq: u16,
    /// Cached active plane count for fast latch-priority comparison.
    pub active_planes_cached: u8,
    /// Sticky verified benign role (if any).
    pub benign_role: BenignRole,
    /// Whether this entity is protected in the NODLINK latch tier against floods.
    pub latched: bool,
    /// True if a verified `Integrity` hard invariant fired (triggers `R5`).
    pub hard_integrity: bool,
    /// True if a verified `Deception` canary hard invariant fired.
    pub hard_canary: bool,
    /// True if entity belongs to protected `E_sys` critical infrastructure.
    pub esys_protected: bool,
    /// True if entity was created from an unattributed PID key (`lineage_id == 0`).
    pub is_synthetic: bool,
}

impl EntityState {
    /// Create a fresh neutral entity state.
    pub fn new(entity_key: u64, ts_ns: u64) -> Self {
        Self {
            entity_key,
            last_seen_ns: ts_ns,
            last_start_ns: 0,
            planes: [PlaneEvidence::default(); PLANE_COUNT],
            cause_ring: [CauseSlot::default(); CAUSE_RING_SLOTS],
            last_cue_ts: [0; 7],
            last_pid: 0,
            peak_log_e_q: 0,
            cause_seq: 0,
            active_planes_cached: 0,
            benign_role: BenignRole::None,
            latched: false,
            hard_integrity: false,
            hard_canary: false,
            esys_protected: false,
            is_synthetic: false,
        }
    }

    /// Protection priority tuple `(tier, peak_log_e_q, last_seen_ns)` preventing
    /// single-plane `R1` floods from evicting multi-plane or invariant APTs from `latch`.
    pub const fn latch_priority(&self) -> (u8, u16, u64) {
        let tier = if self.hard_integrity || self.hard_canary {
            3
        } else if self.active_planes_cached >= 2 {
            2
        } else {
            1
        };
        (tier, self.peak_log_e_q, self.last_seen_ns)
    }

    /// Merge one sanitized observation onto `plane` with Vovk-Wang dependence safety.
    ///
    /// - Full `f64` cause-key deduplication prevents `f32` rounding bypasses.
    /// - Priority-protected 16-slot `cause_ring` prevents low-`e` noise floods from
    ///   evicting strong root causes.
    /// - Exact `dominant_cause` rollback restores `pre_dom_*` when a shared cause
    ///   upgrades to a stronger plane, even when `event_count >= 2`.
    /// - Benign observations (`e_eff <= 1.0`) never subtract from existing evidence.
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
        let now_secs = (ts_ns / 1_000_000_000).min(u64::from(u32::MAX)) as u32;

        if cause_key > 0 {
            let mut found_idx: Option<usize> = None;
            for (idx, slot) in self.cause_ring.iter().enumerate() {
                if slot.cause_key == cause_key {
                    found_idx = Some(idx);
                    if e_clamped <= slot.peak_e {
                        return;
                    }
                    if slot.plane != plane as u8 {
                        if let Some(old_pe) = self.planes.get_mut(usize::from(slot.plane)) {
                            if old_pe.dominant_cause == cause_key {
                                old_pe.fast_e = old_pe.pre_dom_fast_e;
                                old_pe.slow_e = old_pe.pre_dom_slow_e;
                                old_pe.tactics_mask = old_pe.pre_dom_tactics;
                                old_pe.dominant_cause = 0;
                                old_pe.pre_dom_fast_e = 1.0;
                                old_pe.pre_dom_slow_e = 1.0;
                                old_pe.pre_dom_tactics = 0;
                                old_pe.event_count = old_pe.event_count.saturating_sub(1);
                                if f64::from(old_pe.fast_e) <= 1.0001
                                    && f64::from(old_pe.slow_e) <= 1.0001
                                {
                                    old_pe.reset();
                                }
                            } else if old_pe.event_count <= 1 {
                                old_pe.reset();
                            }
                        }
                    }
                    break;
                }
            }

            self.cause_seq = self.cause_seq.wrapping_add(1);
            let next_seq = self.cause_seq;
            if let Some(idx) = found_idx {
                if let Some(slot) = self.cause_ring.get_mut(idx) {
                    slot.peak_e = e_clamped;
                    slot.plane = plane as u8;
                    slot.tactic = tactic as u8;
                    slot.last_ts_secs = now_secs;
                    slot.seq = next_seq;
                }
            } else if let Some(empty_idx) = self.cause_ring.iter().position(|s| s.cause_key == 0) {
                if let Some(slot) = self.cause_ring.get_mut(empty_idx) {
                    *slot = CauseSlot {
                        cause_key,
                        peak_e: e_clamped,
                        last_ts_secs: now_secs,
                        seq: next_seq,
                        plane: plane as u8,
                        tactic: tactic as u8,
                    };
                }
            } else {
                // Priority-protected eviction: never allow low/equal-e noise to evict
                // a live higher-or-equal-e cause from the dedup ledger.
                let mut victim_idx = 0usize;
                let mut victim_eff = f64::INFINITY;
                let mut victim_ts = u32::MAX;
                let mut victim_seq = u16::MAX;
                for (idx, slot) in self.cause_ring.iter().enumerate() {
                    let eff = slot.decayed_peak(now_secs);
                    let better = eff < victim_eff
                        || ((eff - victim_eff).abs() <= 1e-12
                            && (slot.last_ts_secs < victim_ts
                                || (slot.last_ts_secs == victim_ts && slot.seq < victim_seq)));
                    if better {
                        victim_idx = idx;
                        victim_eff = eff;
                        victim_ts = slot.last_ts_secs;
                        victim_seq = slot.seq;
                    }
                }
                if victim_eff <= 1.15 || e_clamped > victim_eff {
                    if let Some(slot) = self.cause_ring.get_mut(victim_idx) {
                        *slot = CauseSlot {
                            cause_key,
                            peak_e: e_clamped,
                            last_ts_secs: now_secs,
                            seq: next_seq,
                            plane: plane as u8,
                            tactic: tactic as u8,
                        };
                    }
                }
            }
        }

        if let Some(pe) = self.planes.get_mut(plane.idx()) {
            if pe.event_count == 0 {
                pe.fast_e = e_clamped as f32;
                pe.slow_e = e_clamped as f32;
                pe.pre_dom_fast_e = 1.0;
                pe.pre_dom_slow_e = 1.0;
                pe.dominant_cause = cause_key;
                pe.last_ts_ns = ts_ns;
                pe.event_count = 1;
                pe.pre_dom_tactics = 0;
                pe.tactics_mask = if e_clamped >= 2.2 { tactic.bit() } else { 0 };
            } else {
                pe.decay_to(ts_ns);
                let cur_f = f64::from(pe.fast_e);
                let cur_s = f64::from(pe.slow_e);
                let cur_max = cur_f.max(cur_s);
                if cause_key > 0 && cause_key == pe.dominant_cause {
                    pe.fast_e = cur_f.max(e_clamped).min(MAX_PLANE_E) as f32;
                    pe.slow_e = cur_s.max(e_clamped).min(MAX_PLANE_E) as f32;
                    if e_clamped >= 2.2 {
                        pe.tactics_mask |= tactic.bit();
                    }
                } else if e_clamped > cur_max {
                    pe.pre_dom_fast_e = pe.fast_e;
                    pe.pre_dom_slow_e = pe.slow_e;
                    pe.pre_dom_tactics = pe.tactics_mask;
                    pe.dominant_cause = cause_key;
                    pe.fast_e = e_clamped.min(MAX_PLANE_E) as f32;
                    pe.slow_e = e_clamped.min(MAX_PLANE_E) as f32;
                    if e_clamped >= 2.2 {
                        pe.tactics_mask |= tactic.bit();
                    }
                } else {
                    pe.pre_dom_fast_e =
                        f64::from(pe.pre_dom_fast_e).max(e_clamped).min(MAX_PLANE_E) as f32;
                    pe.pre_dom_slow_e =
                        f64::from(pe.pre_dom_slow_e).max(e_clamped).min(MAX_PLANE_E) as f32;
                    if e_clamped >= 2.2 {
                        pe.tactics_mask |= tactic.bit();
                        pe.pre_dom_tactics |= tactic.bit();
                    }
                }
                pe.last_ts_ns = pe.last_ts_ns.max(ts_ns);
                pe.event_count = pe.event_count.saturating_add(1);
            }
        }
    }

    /// Compute orthogonal-plane log e-process sum, active plane mask, and live
    /// decaying tactic count (pure `&self`, zero mutation).
    pub fn compute_fusion(&self, ts_ns: u64) -> (f64, u8, u8) {
        let mut log_sum = 0.0_f64;
        let mut active_mask = 0u8;
        let mut active_planes = 0u32;
        let mut live_tactics = 0u16;

        for plane in Plane::ALL {
            let Some(pe) = self.planes.get(plane.idx()) else {
                continue;
            };
            let ev_val = pe.effective_e(ts_ns);
            if ev_val <= 1.15 {
                continue;
            }
            live_tactics |= pe.tactics_mask;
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

        let n_tactics = live_tactics.count_ones();
        if active_planes >= 2 && n_tactics >= 2 {
            let plane_bonus = 0.30 * f64::from(active_planes.saturating_sub(1).min(3));
            let tactic_bonus = 0.22 * f64::from(n_tactics.saturating_sub(1).min(3));
            log_sum += plane_bonus + tactic_bonus;
        }
        (log_sum, active_mask, n_tactics as u8)
    }

    /// Select graduated `CRC-Mesh` response tier (`0..=5`) and static rule ID.
    pub fn select_response(&self, mode: MeshMode, log_e: f64, active_mask: u8) -> (u8, &'static str) {
        let (r1, r2, r3, r4) = mode.thresholds();
        // Strict Shadow mode guarantee: NEVER emit R3/R4/R5 enforcement verdicts.
        if matches!(mode, MeshMode::Shadow) {
            return if self.hard_integrity || log_e >= r2 {
                (2, "mesh.shadow_advisory")
            } else if log_e >= r1 {
                (1, "mesh.shadow_cue")
            } else {
                (0, "mesh.none")
            };
        }
        if self.hard_integrity {
            return (5, "mesh.r5_crossview_offline");
        }
        if self.esys_protected {
            return if log_e >= r2 {
                (2, "mesh.esys_advisory_only")
            } else {
                (0, "mesh.none")
            };
        }
        let n_planes = active_mask.count_ones();
        if log_e >= r4 && n_planes >= 2 {
            (4, "mesh.r4_corroborated_heal")
        } else if (log_e >= r3 && n_planes >= 2) || (self.hard_canary && log_e >= 2.1) {
            (3, "mesh.r3_corroborated_stasis")
        } else if log_e >= r2 {
            (2, "mesh.r2_defensive_prep")
        } else if log_e >= r1 {
            (1, "mesh.r1_silent_cue")
        } else {
            (0, "mesh.none")
        }
    }
}
