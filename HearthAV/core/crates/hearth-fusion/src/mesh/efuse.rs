// SPDX-License-Identifier: GPL-2.0-only
//! Orthogonal-Plane Anytime-Valid e-Value Fusion (`OP-eFuse`) and
//! Conformal-Risk-Controlled Response Selection (`CRC-Mesh`).
//!
//! Implements Vovk & Wang (Annals of Statistics 2021) dependence-safe
//! within-plane and shared-cause merging paired with bounded orthogonal
//! cross-plane log-e-process accumulation and dual-scale continuous-time decay
//! (`120 s` fast AI-speed scale, `24 h` slow-drip APT scale) requiring `0 Hz`
//! idle maintenance timers.
//!
//! All keyed (`cause_key > 0`) evidence is stored directly inside the exact
//! IEEE-754 `f64` 16-slot `CauseSlot` ledger with a per-plane slot quota
//! (`MAX_SLOTS_PER_PLANE = 6`) and fail-closed admission, eliminating `f32`/`f64`
//! rounding drift, phantom rollback ghosts, and full-ring dedup bypasses.

/// Fast continuous-time decay horizon (`120 s`) for AI-speed APTs.
pub const TAU_FAST_SECS: f64 = 120.0;
/// Slow continuous-time decay horizon (`24 h`) for low-and-slow trickle APTs.
pub const TAU_SLOW_SECS: f64 = 86_400.0;
/// Extended slow decay horizon (`72 h`) for organic deception honeyfiles/traps
/// (Pawlick, Colbert & Zhu, ACM CSUR 2019 — zero-touch benign baseline; strictly Ville-valid).
pub const TAU_DECEPTION_SLOW_SECS: f64 = 259_200.0;
/// Maximum log e-value contributed by any single non-integrity/non-canary plane.
pub const PER_PLANE_LOG_CAP: f64 = 2.15;
/// Maximum stored e-value per plane to bound arithmetic range.
pub const MAX_PLANE_E: f64 = 50.0;

/// Silent surgical sensor-cue grey-zone threshold (`R1`, Adaptive, v2 convex mixture).
pub const R1_LOG_THRESH: f64 = 1.05;
/// Silent defensive preparation + advisory threshold (`R2`, Adaptive, v2 convex mixture).
pub const R2_LOG_THRESH: f64 = 1.95;
/// Multi-plane corroborated reversible stasis threshold (`R3`, Adaptive, v2 convex mixture).
pub const R3_LOG_THRESH: f64 = 2.65;
/// Multi-plane corroborated active healing threshold (`R4`, Adaptive, v2 convex mixture).
pub const R4_LOG_THRESH: f64 = 3.95;

/// Tighter thresholds for `MeshMode::Strict` posture (identical non-lockout invariants).
pub const R1_LOG_THRESH_STRICT: f64 = 0.90;
/// Strict `R2` threshold.
pub const R2_LOG_THRESH_STRICT: f64 = 1.70;
/// Strict `R3` threshold (still requires `>= 2` orthogonal planes or verified canary).
pub const R3_LOG_THRESH_STRICT: f64 = 2.30;
/// Strict `R4` threshold (still requires `>= 2` orthogonal planes).
pub const R4_LOG_THRESH_STRICT: f64 = 3.45;

/// Bounded causal hop attenuation factor across inode/clipboard/peer edges.
pub const HOP_ATTENUATION: f64 = 0.78;
/// Higher causal hop attenuation for tainted `Spawn` lineages (`MEMFD | DOWNLOAD | AGENT`).
pub const HOP_ATTENUATION_TAINTED: f64 = 0.90;

/// Forward causal kill-chain betting weight (`DESIGN_CONTRACT.md` §4.1).
pub const BETA_FWD: f64 = 0.30;
/// Reverse/unordered distinct-tactic betting weight (`DESIGN_CONTRACT.md` §4.1).
pub const BETA_REV: f64 = 0.08;

/// Convex mixture weights summing to `1.00` exact (`DESIGN_CONTRACT.md` §4.2).
pub const W_NULL: f64 = 0.02;
/// Arithmetic-mean mixture weight.
pub const W_AVG: f64 = 0.04;
/// Per-pair coherent kill-chain subset weight (6 pairs, total `0.24`).
pub const W_PAIR: f64 = 0.04;
/// Full orthogonal product mixture weight.
pub const W_PROD: f64 = 0.70;

/// Anchor-bounded per-rule calibrator bucket count.
pub const CALIBRATOR_SLOTS: usize = 32;
/// Minimum allowed per-rule multiplier (`-15%` anchor bound).
pub const CALIBRATOR_MIN_MULT: f64 = 0.85;
/// Maximum allowed per-rule multiplier (`+15%` anchor bound).
pub const CALIBRATOR_MAX_MULT: f64 = 1.15;

/// Number of canonical HearthAV orthogonal observation planes.
pub const PLANE_COUNT: usize = 8;
/// Bounded per-entity cause-key deduplication slots (100% parity with Python).
pub const CAUSE_RING_SLOTS: usize = 16;
/// Maximum live `cause_ring` slots any single plane may occupy (prevents single-plane starvation).
pub const MAX_SLOTS_PER_PLANE: usize = 6;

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

    /// Convert raw `u8` index back to `Plane`.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Static),
            1 => Some(Self::Kernel),
            2 => Some(Self::Memory),
            3 => Some(Self::Network),
            4 => Some(Self::Deception),
            5 => Some(Self::Intent),
            6 => Some(Self::Immune),
            7 => Some(Self::Integrity),
            _ => None,
        }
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

    /// Canonical wire/string name matching Python `hearth_mesh_rules.py`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recon => "recon",
            Self::InitialAccess => "initial_access",
            Self::Execution => "execution",
            Self::Persistence => "persistence",
            Self::PrivEsc => "priv_esc",
            Self::DefenseEvasion => "defense_evasion",
            Self::Credential => "credential",
            Self::Lateral => "lateral",
            Self::ExfilC2 => "exfil_c2",
            Self::Impact => "impact",
        }
    }

    /// Convert raw `u8` index back to `Tactic`.
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Recon),
            1 => Some(Self::InitialAccess),
            2 => Some(Self::Execution),
            3 => Some(Self::Persistence),
            4 => Some(Self::PrivEsc),
            5 => Some(Self::DefenseEvasion),
            6 => Some(Self::Credential),
            7 => Some(Self::Lateral),
            8 => Some(Self::ExfilC2),
            9 => Some(Self::Impact),
            _ => None,
        }
    }
}

/// Forward causal kill-chain transition predicate (`DESIGN_CONTRACT.md` §4.1).
pub const fn is_forward_tactic_pair(prev: Tactic, next: Tactic) -> bool {
    matches!(
        (prev, next),
        (
            Tactic::Recon,
            Tactic::Credential | Tactic::InitialAccess | Tactic::Lateral | Tactic::ExfilC2
        ) | (
            Tactic::InitialAccess,
            Tactic::Execution | Tactic::DefenseEvasion | Tactic::Credential | Tactic::Persistence
        ) | (
            Tactic::Execution,
            Tactic::DefenseEvasion
                | Tactic::Credential
                | Tactic::Persistence
                | Tactic::PrivEsc
                | Tactic::Impact
        ) | (
            Tactic::PrivEsc,
            Tactic::DefenseEvasion | Tactic::Credential | Tactic::Persistence | Tactic::Impact
        ) | (
            Tactic::DefenseEvasion,
            Tactic::Persistence | Tactic::Credential | Tactic::ExfilC2 | Tactic::Impact
        ) | (
            Tactic::Credential,
            Tactic::ExfilC2 | Tactic::Lateral | Tactic::Persistence
        ) | (
            Tactic::Persistence,
            Tactic::ExfilC2 | Tactic::Impact | Tactic::Lateral
        )
    )
}

/// Returns `true` iff any tactic bit in `prev_mask` precedes any tactic bit in `next_mask`.
pub fn has_forward_tactic_transition(prev_mask: u16, next_mask: u16) -> bool {
    if prev_mask == 0 || next_mask == 0 || prev_mask == next_mask {
        return false;
    }
    for p in 0u8..10 {
        if (prev_mask & (1u16 << u16::from(p))) == 0 {
            continue;
        }
        let Some(tp) = Tactic::from_u8(p) else {
            continue;
        };
        for n in 0u8..10 {
            if n == p || (next_mask & (1u16 << u16::from(n))) == 0 {
                continue;
            }
            let Some(tn) = Tactic::from_u8(n) else {
                continue;
            };
            if is_forward_tactic_pair(tp, tn) {
                return true;
            }
        }
    }
    false
}

/// Compact `16`-byte per-entity causal precedence tracker (`DESIGN_CONTRACT.md` §4.1).
#[derive(Clone, Copy, Debug)]
pub struct PrecedenceRecord {
    /// Per-plane last observed tactic (`0xFF` = none observed yet).
    pub last_plane_tactic: [u8; PLANE_COUNT],
    /// Bitmask of all high-salience tactics observed on this entity.
    pub seen_tactics_mask: u16,
    /// Last tactic transition timestamp (seconds since boot/epoch).
    pub last_tac_ts_s: u32,
    /// Count of forward causal kill-chain transitions observed (saturating).
    pub fwd_pairs: u8,
    /// Count of reverse/unordered distinct-tactic transitions observed (saturating).
    pub rev_pairs: u8,
}

impl Default for PrecedenceRecord {
    fn default() -> Self {
        Self {
            last_plane_tactic: [0xFF; PLANE_COUNT],
            seen_tactics_mask: 0,
            last_tac_ts_s: 0,
            fwd_pairs: 0,
            rev_pairs: 0,
        }
    }
}

impl PrecedenceRecord {
    /// Record a significant tactic observation on `plane` at `ts_ns`.
    pub fn record(&mut self, plane: Plane, tactic: Tactic, ts_ns: u64) {
        let ts_s = (ts_ns / 1_000_000_000).min(u64::from(u32::MAX)) as u32;
        if let Some(prev_raw) = self.last_plane_tactic.get_mut(plane.idx()) {
            if let Some(prev) = Tactic::from_u8(*prev_raw) {
                if prev != tactic && ts_s >= self.last_tac_ts_s {
                    if is_forward_tactic_pair(prev, tactic) {
                        self.fwd_pairs = self.fwd_pairs.saturating_add(1);
                    } else {
                        self.rev_pairs = self.rev_pairs.saturating_add(1);
                    }
                }
            }
            *prev_raw = tactic as u8;
        }
        self.seen_tactics_mask |= tactic.bit();
        self.last_tac_ts_s = self.last_tac_ts_s.max(ts_s);
    }
}

/// Anchor-bounded per-rule calibrator (`32` slots, strictly clamped to `[0.85, 1.15]`,
/// immediately frozen whenever `learning_frozen == true`; `DESIGN_CONTRACT.md` §4.3).
#[derive(Clone, Copy, Debug)]
pub struct RuleCalibrator {
    multipliers: [f64; CALIBRATOR_SLOTS],
}

impl Default for RuleCalibrator {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleCalibrator {
    /// Initialize all `32` rule buckets to the anchored neutral prior `1.0`.
    pub const fn new() -> Self {
        Self {
            multipliers: [1.0; CALIBRATOR_SLOTS],
        }
    }

    /// Return the current bounded multiplier for `rule_slot` (clamped `[0.85, 1.15]`).
    pub fn multiplier(&self, rule_slot: u8) -> f64 {
        let idx = usize::from(rule_slot) % CALIBRATOR_SLOTS;
        self.multipliers
            .get(idx)
            .copied()
            .unwrap_or(1.0)
            .clamp(CALIBRATOR_MIN_MULT, CALIBRATOR_MAX_MULT)
    }

    /// Apply confirmed benign feedback (`* 0.99`, floored at `0.85`). No-op if frozen.
    pub fn record_benign_feedback(&mut self, rule_slot: u8, learning_frozen: bool) {
        if learning_frozen {
            return;
        }
        let idx = usize::from(rule_slot) % CALIBRATOR_SLOTS;
        if let Some(m) = self.multipliers.get_mut(idx) {
            *m = (*m * 0.99).clamp(CALIBRATOR_MIN_MULT, CALIBRATOR_MAX_MULT);
        }
    }

    /// Apply confirmed true-positive feedback (`* 1.01`, capped at `1.15`). No-op if frozen.
    pub fn record_confirmed_tp(&mut self, rule_slot: u8, learning_frozen: bool) {
        if learning_frozen {
            return;
        }
        let idx = usize::from(rule_slot) % CALIBRATOR_SLOTS;
        if let Some(m) = self.multipliers.get_mut(idx) {
            *m = (*m * 1.01).clamp(CALIBRATOR_MIN_MULT, CALIBRATOR_MAX_MULT);
        }
    }

    pub(super) const fn multipliers(&self) -> &[f64; CALIBRATOR_SLOTS] {
        &self.multipliers
    }

    pub(super) fn set_multiplier(&mut self, rule_slot: u8, mult: f64) {
        if let Some(m) = self.multipliers.get_mut(usize::from(rule_slot)) {
            *m = mult.clamp(CALIBRATOR_MIN_MULT, CALIBRATOR_MAX_MULT);
        }
    }
}

/// Verified benign actor roles eligible for contextual NoDoze/CRC discounting.
/// Never discounts verified honeyfiles, hard integrity invariants, extreme
/// shellcode/hollowing memory findings (`e >= 7.0`), non-JIT memory execution
/// (`e >= 3.5`), or corroborated 3rd-plane compromises (`e >= 3.5`).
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
    /// Strictly rejects non-canonical paths (`..`, `//`, `/./`, `\0`, trailing `/`)
    /// and user-writable prefixes (`/tmp/`, `/home/`, `/var/tmp/`).
    pub fn from_verified_path(path: &str) -> Self {
        if path.is_empty()
            || path.contains("..")
            || path.contains("//")
            || path.contains("/./")
            || path.contains('\0')
            || path.ends_with('/')
        {
            return Self::None;
        }
        let Some(base) = path.rsplit('/').next() else {
            return Self::None;
        };
        let browser_rt = matches!(
            base,
            "firefox" | "firefox-bin" | "firefox-esr" | "chromium" | "chromium-browser"
                | "google-chrome" | "chrome" | "brave" | "brave-browser"
        ) && ["/var/lib/flatpak/app/org.mozilla.firefox/", "/var/lib/flatpak/app/com.google.Chrome/",
              "/var/lib/flatpak/app/org.chromium.Chromium/", "/var/lib/flatpak/app/com.brave.Browser/",
              "/snap/firefox/", "/snap/chromium/", "/snap/brave/"]
            .iter().any(|p| path.starts_with(p));
        if browser_rt {
            return Self::Browser;
        }
        let gaming_rt = matches!(base, "steam" | "gamescope" | "proton" | "wine64-preloader")
            && ["/var/lib/flatpak/app/com.valvesoftware.Steam/", "/usr/share/steam/",
                "/usr/lib/steam/", "/usr/lib/gamescope/"]
            .iter().any(|p| path.starts_with(p));
        if gaming_rt {
            return Self::Gaming;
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
        match base {
            "systemd" | "gnome-shell" | "kwin_wayland" | "kwin_x11" | "sway" | "Xorg"
            | "pipewire" | "wireplumber" | "dbus-daemon" | "dbus-broker" | "hearthd" => Self::Esys,
            "apt" | "apt-get" | "dpkg" | "dpkg-query" | "flatpak" | "dnf" | "pacman" | "zypper"
            | "rpm" => Self::Pkg,
            "cargo" | "rustc" | "gcc" | "g++" | "cc1" | "cc1plus" | "collect2" | "as" | "ar"
            | "ranlib" | "clang" | "clang++" | "cc" | "ld" | "make" | "ninja" | "git"
            | "cmake" => Self::Build,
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

/// Exact `f64` cause-deduplication and evidence slot (`32 B`, full nanosecond accuracy).
#[derive(Clone, Copy, Debug)]
pub struct CauseSlot {
    /// Non-zero root cause identifier (`0` means slot is empty).
    pub cause_key: u64,
    /// Full-precision IEEE-754 `f64` peak e-value recorded for this cause.
    pub peak_e: f64,
    /// Exact monotonic timestamp (`ns`) of the peak observation on this cause.
    pub last_ts_ns: u64,
    /// MITRE tactics contributed by this cause (moves cleanly with the cause across planes).
    pub tactics_mask: u16,
    /// Monotonic per-entity insertion sequence for deterministic tie-breaking.
    pub seq: u16,
    /// Plane index (`0..PLANE_COUNT`) currently owning this cause.
    pub plane: u8,
    /// Primary observation tactic index (`0..10`, or `0xFF` if unset); packed in free padding (`0 B` growth).
    pub primary_tactic: u8,
}

impl Default for CauseSlot {
    fn default() -> Self {
        Self {
            cause_key: 0,
            peak_e: 0.0,
            last_ts_ns: 0,
            tactics_mask: 0,
            seq: 0,
            plane: 0,
            primary_tactic: 0xFF,
        }
    }
}

impl CauseSlot {
    /// Pure non-mutating dual-scale analytical projection (`exact f64`, `0 Hz` idle).
    pub fn effective_e(&self, now_ns: u64) -> f64 {
        if self.cause_key == 0 || self.peak_e <= 1.0 {
            return 1.0;
        }
        if self.last_ts_ns == 0 || now_ns <= self.last_ts_ns {
            return self.peak_e.max(1.0);
        }
        let dt_s = (now_ns.saturating_sub(self.last_ts_ns)) as f64 * 1e-9;
        let tau_slow = if self.plane == Plane::Deception as u8 {
            TAU_DECEPTION_SLOW_SECS
        } else {
            TAU_SLOW_SECS
        };
        let af = (-dt_s / TAU_FAST_SECS).exp();
        let asl = (-dt_s / tau_slow).exp();
        let f = 1.0 + (self.peak_e - 1.0) * af;
        let s = 1.0 + (self.peak_e - 1.0) * asl;
        let val = f.max(s).max(1.0);
        if val <= 1.05 {
            1.0
        } else {
            val
        }
    }
}

/// Exact `f64` per-plane accumulator for unkeyed (`cause_key == 0`) evidence (`32 B`).
#[derive(Clone, Copy, Debug)]
pub struct PlaneEvidence {
    /// Fast-horizon (`120 s`) e-value accumulator (`exact f64`).
    pub fast_e: f64,
    /// Slow-horizon (`24 h`) e-value accumulator (`exact f64`).
    pub slow_e: f64,
    /// Timestamp (`ns`) of the most recent mutation/decay on this plane (`0` if empty).
    pub last_ts_ns: u64,
    /// MITRE tactics contributed by active unkeyed evidence on this plane.
    pub tactics_mask: u16,
}

impl Default for PlaneEvidence {
    fn default() -> Self {
        Self {
            fast_e: 1.0,
            slow_e: 1.0,
            last_ts_ns: 0,
            tactics_mask: 0,
        }
    }
}

impl PlaneEvidence {
    /// Analytically decay accumulators toward neutral `1.0` with an explicit slow horizon.
    pub fn decay_to_with_tau(&mut self, now_ns: u64, tau_slow_secs: f64) {
        if self.last_ts_ns == 0 || now_ns <= self.last_ts_ns {
            return;
        }
        let dt_s = (now_ns.saturating_sub(self.last_ts_ns)) as f64 * 1e-9;
        if dt_s > 0.0 {
            let af = (-dt_s / TAU_FAST_SECS).exp();
            let asl = (-dt_s / tau_slow_secs).exp();
            self.fast_e = 1.0 + (self.fast_e - 1.0) * af;
            self.slow_e = 1.0 + (self.slow_e - 1.0) * asl;
            self.last_ts_ns = now_ns;
            if self.fast_e <= 1.05 && self.slow_e <= 1.05 {
                self.reset();
            }
        }
    }

    /// Analytically decay accumulators toward neutral `1.0` and advance `last_ts_ns`.
    pub fn decay_to(&mut self, now_ns: u64) {
        self.decay_to_with_tau(now_ns, TAU_SLOW_SECS);
    }

    /// Pure non-mutating analytical projection with an explicit slow horizon (`>= 1.0`).
    pub fn effective_e_with_tau(&self, now_ns: u64, tau_slow_secs: f64) -> f64 {
        if self.last_ts_ns == 0 {
            return 1.0;
        }
        if now_ns <= self.last_ts_ns {
            let v = self.fast_e.max(self.slow_e).max(1.0);
            return if v <= 1.05 { 1.0 } else { v };
        }
        let dt_s = (now_ns.saturating_sub(self.last_ts_ns)) as f64 * 1e-9;
        let af = (-dt_s / TAU_FAST_SECS).exp();
        let asl = (-dt_s / tau_slow_secs).exp();
        let f = 1.0 + (self.fast_e - 1.0) * af;
        let s = 1.0 + (self.slow_e - 1.0) * asl;
        let val = f.max(s).max(1.0);
        if val <= 1.05 {
            1.0
        } else {
            val
        }
    }

    /// Pure non-mutating analytical projection of current decayed unkeyed e-value (`>= 1.0`).
    pub fn effective_e(&self, now_ns: u64) -> f64 {
        self.effective_e_with_tau(now_ns, TAU_SLOW_SECS)
    }

    /// Reset unkeyed plane slot to completely neutral state.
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
    /// Per-plane unkeyed (`cause_key == 0`) exact `f64` evidence slots.
    pub planes: [PlaneEvidence; PLANE_COUNT],
    /// Unified exact `f64` keyed (`cause_key > 0`) evidence & dedup ledger (`16` slots).
    pub cause_ring: [CauseSlot; CAUSE_RING_SLOTS],
    /// Last cue emission timestamp per entity-scoped `CueKind` (`0..9`).
    pub last_cue_ts: [u64; 9],
    /// Compact `16`-byte causal kill-chain precedence tracker (`OP-eFuse v2`).
    pub precedence: PrecedenceRecord,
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
    /// True once a compromised benign role has had its contextual discount revoked.
    pub discount_revoked: bool,
}

/// Exact Ville-valid convex subset mixture in log-space (`DESIGN_CONTRACT.md` §4.2).
/// Shared between `EntityState` and `SessionCluster` for 100% Rust↔Python parity (`RC-04`).
pub fn convex_mixture_log_e_from_log_p(log_p: &[f64; PLANE_COUNT]) -> f64 {
    let sanitize_lp = |v: f64| -> f64 {
        if v.is_nan() || v == f64::INFINITY {
            0.0
        } else {
            v
        }
    };
    let mut lp = [0.0_f64; PLANE_COUNT];
    for (dst, &src) in lp.iter_mut().zip(log_p.iter()) {
        *dst = sanitize_lp(src);
    }
    let lp_at = |p: Plane| lp.get(p.idx()).copied().unwrap_or(0.0);
    let lp_max = lp.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let log_avg = if lp_max.is_finite() {
        lp_max
            + lp.iter()
                .map(|&v| (v - lp_max).exp())
                .sum::<f64>()
                .ln()
            - (PLANE_COUNT as f64).ln()
    } else {
        f64::NEG_INFINITY
    };
    let log_prod: f64 = lp.iter().sum();

    let terms = [
        W_NULL.ln(),
        W_AVG.ln() + log_avg,
        W_PAIR.ln() + lp_at(Plane::Network) + lp_at(Plane::Kernel),
        W_PAIR.ln() + lp_at(Plane::Memory) + lp_at(Plane::Network),
        W_PAIR.ln() + lp_at(Plane::Intent) + lp_at(Plane::Kernel),
        W_PAIR.ln() + lp_at(Plane::Static) + lp_at(Plane::Network),
        W_PAIR.ln() + lp_at(Plane::Deception) + lp_at(Plane::Kernel),
        W_PAIR.ln() + lp_at(Plane::Kernel) + lp_at(Plane::Immune),
        W_PROD.ln() + log_prod,
    ];
    let max_term = terms.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    max_term
        + terms
            .iter()
            .map(|&t| (t - max_term).exp())
            .sum::<f64>()
            .ln()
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
            last_cue_ts: [0; 9],
            precedence: PrecedenceRecord::default(),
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
            discount_revoked: false,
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

    /// Pure non-mutating `(effective_e, live_tactics_mask)` for `plane` at `now_ns`,
    /// combining unkeyed `planes[plane]` and all live `CauseSlot`s assigned to `plane`
    /// with directional shrinkage betting across sequential distinct tactics
    /// (`DESIGN_CONTRACT.md` §4.1).
    pub fn plane_effective_e(&self, plane: Plane, now_ns: u64) -> (f64, u16) {
        let mut best_e = 1.0_f64;
        let mut tmask = 0u16;
        if let Some(pe) = self.planes.get(plane.idx()) {
            let tau = if matches!(plane, Plane::Deception) {
                TAU_DECEPTION_SLOW_SECS
            } else {
                TAU_SLOW_SECS
            };
            let ev = pe.effective_e_with_tau(now_ns, tau);
            if ev > 1.05 {
                best_e = best_e.max(ev);
                if ev > 1.15 {
                    tmask |= pe.tactics_mask;
                }
            }
        }
        // Group live keyed CauseSlots on `plane` by primary tactic (same-tactic bursts merge via max).
        // Matches Python `hearth_mesh.py:240-279` bit-for-bit with zero heap allocation (`RC-07`).
        let mut by_tactic: [(bool, f64, u64); 10] = [(false, 1.0, 0); 10];
        let mut tac_count = 0usize;
        for slot in &self.cause_ring {
            if slot.cause_key != 0 && slot.plane == plane as u8 {
                let ev = slot.effective_e(now_ns);
                if ev > 1.05 {
                    best_e = best_e.max(ev);
                    if ev > 1.15 {
                        tmask |= slot.tactics_mask;
                    }
                    let ev_c = ev.min(MAX_PLANE_E);
                    let mut primary_idx = if slot.primary_tactic < 10 {
                        usize::from(slot.primary_tactic)
                    } else {
                        10usize
                    };
                    if primary_idx == 10 && slot.tactics_mask != 0 {
                        // Pick first tactic alphabetically matching Python `sorted(slot.tactics)` tie-break.
                        for idx in 0usize..10 {
                            if (slot.tactics_mask & (1u16 << idx)) != 0 {
                                if primary_idx == 10 {
                                    primary_idx = idx;
                                } else if let (Some(cand), Some(cur)) =
                                    (Tactic::from_u8(idx as u8), Tactic::from_u8(primary_idx as u8))
                                {
                                    if cand.as_str() < cur.as_str() {
                                        primary_idx = idx;
                                    }
                                }
                            }
                        }
                    }
                    if let Some(entry) = by_tactic.get_mut(primary_idx) {
                        if !entry.0 {
                            *entry = (true, ev_c, slot.last_ts_ns);
                            tac_count += 1;
                        } else {
                            entry.1 = entry.1.max(ev_c);
                            entry.2 = entry.2.min(slot.last_ts_ns);
                        }
                    }
                }
            }
        }
        if tac_count == 1 {
            for entry in &by_tactic {
                if entry.0 {
                    best_e = best_e.max(entry.1);
                }
            }
        } else if tac_count >= 2 {
            let mut ordered: [(u64, u8, f64); 10] = [(0, 0, 1.0); 10];
            let mut n = 0usize;
            for (idx, entry) in by_tactic.iter().enumerate() {
                if entry.0 {
                    if let Some(dst) = ordered.get_mut(n) {
                        *dst = (entry.2, idx as u8, entry.1);
                        n += 1;
                    }
                }
            }
            // Stable insertion sort by `(min_ts_ns, tactic_str)` matching Python exactly.
            for i in 1..n {
                let cur = match ordered.get(i).copied() {
                    Some(v) => v,
                    None => continue,
                };
                let cur_name = Tactic::from_u8(cur.1).map(Tactic::as_str).unwrap_or("");
                let mut j = i;
                while j > 0 {
                    let prev = match ordered.get(j - 1).copied() {
                        Some(v) => v,
                        None => break,
                    };
                    let prev_name = Tactic::from_u8(prev.1).map(Tactic::as_str).unwrap_or("");
                    if (prev.0, prev_name) <= (cur.0, cur_name) {
                        break;
                    }
                    if let Some(dst) = ordered.get_mut(j) {
                        *dst = prev;
                    }
                    j -= 1;
                }
                if let Some(dst) = ordered.get_mut(j) {
                    *dst = cur;
                }
            }
            // Directional shrinkage betting e-detector across distinct sequential tactics.
            // Enforces `TAU_SLOW_SECS` gap bound, no A->B->A double-betting, and monotonicity `max(step, ev)`.
            let mut m_val = ordered.first().map(|v| v.2).unwrap_or(1.0);
            let mut prev_ts = ordered.first().map(|v| v.0).unwrap_or(0);
            let mut prev_tac = ordered.first().map(|v| v.1).unwrap_or(0xFF);
            for item in ordered.iter().take(n).skip(1) {
                let (ts_ns, tac_u8, ev) = *item;
                let dt_s = ts_ns.saturating_sub(prev_ts) as f64 * 1e-9;
                if tac_u8 != prev_tac && ts_ns > prev_ts && dt_s <= TAU_SLOW_SECS {
                    let beta_dir = match (Tactic::from_u8(prev_tac), Tactic::from_u8(tac_u8)) {
                        (Some(pt), Some(nt)) if is_forward_tactic_pair(pt, nt) => BETA_FWD,
                        _ => BETA_REV,
                    };
                    let step = (m_val * (1.0 + beta_dir * (ev.min(MAX_PLANE_E) - 1.0))).max(1.0);
                    m_val = step.max(ev);
                } else {
                    m_val = m_val.max(ev);
                }
                prev_ts = prev_ts.max(ts_ns);
                prev_tac = tac_u8;
            }
            best_e = best_e.max(m_val);
        }
        (best_e, tmask)
    }

    /// Return the `cause_key` of the highest-evidence live `CauseSlot` on `plane` (`0` if none).
    pub fn plane_dominant_cause(&self, plane: Plane, now_ns: u64) -> u64 {
        let mut best_ck = 0u64;
        let mut best_e = 1.05_f64;
        for slot in &self.cause_ring {
            if slot.cause_key != 0 && slot.plane == plane as u8 {
                let ev = slot.effective_e(now_ns);
                if ev > best_e {
                    best_e = ev;
                    best_ck = slot.cause_key;
                }
            }
        }
        best_ck
    }

    /// Merge one sanitized observation onto `plane` with a single tactic bit.
    pub fn merge_plane_evidence(
        &mut self,
        plane: Plane,
        e_eff: f64,
        ts_ns: u64,
        cause_key: u64,
        tactic: Tactic,
    ) {
        let tmask = if e_eff.is_finite() && e_eff.min(MAX_PLANE_E) >= 2.2 {
            tactic.bit()
        } else {
            0
        };
        self.merge_plane_with_tmask_and_primary(plane, e_eff, ts_ns, cause_key, tmask, tactic as u8);
    }

    /// Merge one sanitized observation onto `plane` with an explicit tactic bitmask.
    ///
    /// - `cause_key > 0`: lives EXCLUSIVELY inside `self.cause_ring` (exact `f64`,
    ///   `MAX_SLOTS_PER_PLANE = 6` quota, fail-closed admission). Moving a cause to
    ///   a stronger plane cleanly removes 100% of its evidence & tactics from the
    ///   old plane with zero phantom ghosts.
    /// - `cause_key == 0`: merges onto `self.planes[plane]` in exact `f64`.
    pub fn merge_plane_with_tmask(
        &mut self,
        plane: Plane,
        e_eff: f64,
        ts_ns: u64,
        cause_key: u64,
        tactics_mask: u16,
    ) {
        self.merge_plane_with_tmask_and_primary(plane, e_eff, ts_ns, cause_key, tactics_mask, 0xFF);
    }

    /// Merge one sanitized observation onto `plane` with both tactic bitmask and primary tactic index.
    pub fn merge_plane_with_tmask_and_primary(
        &mut self,
        plane: Plane,
        e_eff: f64,
        ts_ns: u64,
        cause_key: u64,
        tactics_mask: u16,
        primary_tactic: u8,
    ) {
        if !e_eff.is_finite() || e_eff <= 1.0 {
            return;
        }
        let e_clamped = e_eff.min(MAX_PLANE_E);
        let eff_tmask = if e_clamped >= 1.75 { tactics_mask } else { 0 };
        // Match Python `hearth_mesh.py:1035` exactly: drop primary_tactic below 1.75 (`RC2-04`).
        let eff_primary = if e_clamped >= 1.75 && primary_tactic < 10 {
            primary_tactic
        } else {
            0xFF
        };

        if cause_key == 0 {
            if let Some(pe) = self.planes.get_mut(plane.idx()) {
                pe.decay_to_with_tau(ts_ns, if matches!(plane, Plane::Deception) { TAU_DECEPTION_SLOW_SECS } else { TAU_SLOW_SECS });
                if pe.last_ts_ns == 0 {
                    pe.fast_e = e_clamped;
                    pe.slow_e = e_clamped;
                    pe.last_ts_ns = ts_ns;
                    pe.tactics_mask = eff_tmask;
                } else {
                    pe.fast_e = pe.fast_e.max(e_clamped).min(MAX_PLANE_E);
                    pe.slow_e = pe.slow_e.max(e_clamped).min(MAX_PLANE_E);
                    pe.last_ts_ns = pe.last_ts_ns.max(ts_ns);
                    pe.tactics_mask |= eff_tmask;
                }
            }
            return;
        }

        // 1. Check existing slot for `cause_key` across ALL planes (Vovk-Wang dedup).
        let mut found_idx: Option<usize> = None;
        for (idx, slot) in self.cause_ring.iter().enumerate() {
            if slot.cause_key == cause_key {
                if slot.effective_e(ts_ns) <= 1.05 {
                    // Expired slot: clear first and route through canonical quota-enforced path!
                    if let Some(dead) = self.cause_ring.get_mut(idx) {
                        *dead = CauseSlot::default();
                    }
                    break;
                }
                if e_clamped <= slot.peak_e {
                    return;
                }
                found_idx = Some(idx);
                break;
            }
        }

        self.cause_seq = self.cause_seq.wrapping_add(1);
        let next_seq = self.cause_seq;

        if let Some(idx) = found_idx {
            let old_plane = self.cause_ring.get(idx).map(|s| s.plane).unwrap_or(0);
            // Keep on the same plane — and never downgrade a specialized physical plane
            // (Memory/Static/Network/Deception/Integrity/Immune/Intent) into generic Kernel
            // (e.g. derived `fusion.major` cards sharing the same frame cause_key, RC-31).
            if old_plane == plane as u8
                || (old_plane != Plane::Kernel as u8 && matches!(plane, Plane::Kernel))
            {
                if let Some(slot) = self.cause_ring.get_mut(idx) {
                    slot.peak_e = e_clamped;
                    slot.last_ts_ns = ts_ns;
                    slot.seq = next_seq;
                    slot.tactics_mask |= eff_tmask;
                    if eff_primary < 10 {
                        slot.primary_tactic = eff_primary;
                    }
                }
            } else {
                // Cross-plane upgrade: check destination plane quota BEFORE evicting anything!
                let mut dest_live = 0usize;
                let mut dest_victim_idx: Option<usize> = None;
                let mut dest_victim_eff = f64::INFINITY;
                let mut dest_victim_ts = u64::MAX;
                let mut dest_victim_seq = u16::MAX;
                for (didx, dslot) in self.cause_ring.iter().enumerate() {
                    if dslot.cause_key != 0 && dslot.plane == plane as u8 {
                        let eff = dslot.effective_e(ts_ns);
                        if eff > 1.05 {
                            dest_live += 1;
                            let better = eff < dest_victim_eff
                                || ((eff - dest_victim_eff).abs() <= 1e-12
                                    && (dslot.last_ts_ns < dest_victim_ts
                                        || (dslot.last_ts_ns == dest_victim_ts
                                            && dslot.seq < dest_victim_seq)));
                            if better {
                                dest_victim_idx = Some(didx);
                                dest_victim_eff = eff;
                                dest_victim_ts = dslot.last_ts_ns;
                                dest_victim_seq = dslot.seq;
                            }
                        }
                    }
                }
                if dest_live >= MAX_SLOTS_PER_PLANE {
                    if e_clamped > dest_victim_eff {
                        if let Some(vidx) = dest_victim_idx {
                            if let Some(vslot) = self.cause_ring.get_mut(vidx) {
                                *vslot = CauseSlot::default();
                            }
                        }
                        if let Some(slot) = self.cause_ring.get_mut(idx) {
                            slot.plane = plane as u8;
                            slot.peak_e = e_clamped;
                            slot.last_ts_ns = ts_ns;
                            slot.tactics_mask = eff_tmask;
                            slot.seq = next_seq;
                            slot.primary_tactic = eff_primary;
                        }
                    }
                    // Rejected cross-plane move fails closed as a pure no-op: keep existing
                    // cause intact on `old_plane` to preserve evidence monotonicity (RC-30).
                } else if let Some(slot) = self.cause_ring.get_mut(idx) {
                    slot.plane = plane as u8;
                    slot.peak_e = e_clamped;
                    slot.last_ts_ns = ts_ns;
                    slot.tactics_mask = eff_tmask;
                    slot.seq = next_seq;
                    slot.primary_tactic = eff_primary;
                }
            }
            return;
        }

        // 2. Brand-new `cause_key`: enforce per-plane quota (<= 6) so single-plane spam
        //    can NEVER crowd out other planes, and fail closed if untrackable!
        let mut plane_live = 0usize;
        let mut plane_victim_idx: Option<usize> = None;
        let mut plane_victim_eff = f64::INFINITY;
        let mut plane_victim_ts = u64::MAX;
        let mut plane_victim_seq = u16::MAX;
        let mut empty_or_expired_idx: Option<usize> = None;

        for (idx, slot) in self.cause_ring.iter().enumerate() {
            let eff = slot.effective_e(ts_ns);
            if slot.cause_key == 0 || eff <= 1.05 {
                if empty_or_expired_idx.is_none() {
                    empty_or_expired_idx = Some(idx);
                }
                continue;
            }
            if slot.plane == plane as u8 {
                plane_live += 1;
                let better = eff < plane_victim_eff
                    || ((eff - plane_victim_eff).abs() <= 1e-12
                        && (slot.last_ts_ns < plane_victim_ts
                            || (slot.last_ts_ns == plane_victim_ts && slot.seq < plane_victim_seq)));
                if better {
                    plane_victim_idx = Some(idx);
                    plane_victim_eff = eff;
                    plane_victim_ts = slot.last_ts_ns;
                    plane_victim_seq = slot.seq;
                }
            }
        }

        let new_slot = CauseSlot {
            cause_key,
            peak_e: e_clamped,
            last_ts_ns: ts_ns,
            tactics_mask: eff_tmask,
            seq: next_seq,
            plane: plane as u8,
            primary_tactic: eff_primary,
        };

        if plane_live >= MAX_SLOTS_PER_PLANE {
            if let Some(vidx) = plane_victim_idx {
                if e_clamped > plane_victim_eff {
                    if let Some(slot) = self.cause_ring.get_mut(vidx) {
                        *slot = new_slot;
                    }
                }
            }
            // Fail closed: plane already holds MAX_SLOTS_PER_PLANE stronger/equal live causes.
            return;
        }

        if let Some(eidx) = empty_or_expired_idx {
            if let Some(slot) = self.cause_ring.get_mut(eidx) {
                *slot = new_slot;
            }
            return;
        }

        // All 16 slots occupied by live causes across >= 3 planes: priority eviction or fail closed!
        let mut victim_idx = 0usize;
        let mut victim_eff = f64::INFINITY;
        let mut victim_ts = u64::MAX;
        let mut victim_seq = u16::MAX;
        for (idx, slot) in self.cause_ring.iter().enumerate() {
            let eff = slot.effective_e(ts_ns);
            let better = eff < victim_eff
                || ((eff - victim_eff).abs() <= 1e-12
                    && (slot.last_ts_ns < victim_ts
                        || (slot.last_ts_ns == victim_ts && slot.seq < victim_seq)));
            if better {
                victim_idx = idx;
                victim_eff = eff;
                victim_ts = slot.last_ts_ns;
                victim_seq = slot.seq;
            }
        }
        if e_clamped > victim_eff {
            if let Some(slot) = self.cause_ring.get_mut(victim_idx) {
                *slot = new_slot;
            }
        }
        // If `e_clamped <= victim_eff`: fail closed (do NOT merge untracked onto planes!).
    }

    /// Undo prior `BenignRole` contextual discounting on live non-exempt slots
    /// when `discount_revoked` transitions from `false` to `true` (`0 B` RAM).
    pub fn restore_discounted_evidence(&mut self, role: BenignRole, now_ns: u64) {
        let d = role.discount();
        if d >= 1.0 || d <= 0.0 {
            return;
        }
        let hard_canary = self.hard_canary;
        let should_skip = |plane: Plane, ev: f64| -> bool {
            if matches!(plane, Plane::Integrity) {
                return true;
            }
            if matches!(plane, Plane::Deception) && (hard_canary || ev >= 7.0) {
                return true;
            }
            if matches!(plane, Plane::Memory) {
                if !role.is_jit_role() && ev >= 3.5 {
                    return true;
                }
                if role.is_jit_role() && ev >= 1.0 + 6.0 * d {
                    return true;
                }
            }
            false
        };
        for plane in Plane::ALL {
            if let Some(pe) = self.planes.get_mut(plane.idx()) {
                pe.decay_to_with_tau(now_ns, if matches!(plane, Plane::Deception) { TAU_DECEPTION_SLOW_SECS } else { TAU_SLOW_SECS });
                if pe.last_ts_ns > 0 {
                    let ev = pe.fast_e.max(pe.slow_e);
                    if ev > 1.05 && !should_skip(plane, ev) {
                        pe.fast_e = (1.0 + (pe.fast_e - 1.0).max(0.0) / d).min(MAX_PLANE_E);
                        pe.slow_e = (1.0 + (pe.slow_e - 1.0).max(0.0) / d).min(MAX_PLANE_E);
                    }
                }
            }
        }
        for slot in &mut self.cause_ring {
            if slot.cause_key != 0 {
                let ev = slot.effective_e(now_ns);
                if ev > 1.05 {
                    if let Some(plane) = Plane::from_u8(slot.plane) {
                        if !should_skip(plane, ev) {
                            slot.peak_e = (1.0 + (ev - 1.0) / d).min(MAX_PLANE_E);
                            slot.last_ts_ns = now_ns;
                        }
                    }
                }
            }
        }
    }

    /// Compute orthogonal-plane convex subset mixture log e-process via log-sum-exp,
    /// active plane mask, live decaying tactic count, and live tactic bitmask (`u32`,
    /// pure `&self`, exact `f64`, strictly Ville-valid under H0; `DESIGN_CONTRACT.md` §4.2).
    pub fn compute_fusion_with_tactics(&self, ts_ns: u64) -> (f64, u8, u8, u32) {
        let mut log_p = [0.0_f64; PLANE_COUNT];
        let mut active_mask = 0u8;
        let mut live_tactics = 0u16;

        for plane in Plane::ALL {
            let (ev_val, ptmask) = self.plane_effective_e(plane, ts_ns);
            if ev_val <= 1.15 {
                continue;
            }
            live_tactics |= ptmask;
            let mut lp = ev_val.ln();
            let uncapped = matches!(plane, Plane::Integrity)
                || (matches!(plane, Plane::Deception) && self.hard_canary);
            if !uncapped {
                lp = lp.min(PER_PLANE_LOG_CAP);
            }
            if let Some(dst) = log_p.get_mut(plane.idx()) {
                *dst = lp;
            }
            if lp >= 0.45 {
                active_mask |= plane.bit();
            }
        }

        let log_e_mix = convex_mixture_log_e_from_log_p(&log_p);
        let n_tactics = live_tactics.count_ones();
        (
            log_e_mix,
            active_mask,
            n_tactics as u8,
            u32::from(live_tactics),
        )
    }

    /// Compute orthogonal-plane log e-process sum, active plane mask, and live
    /// decaying tactic count (pure `&self`, zero mutation, exact `f64`).
    pub fn compute_fusion(&self, ts_ns: u64) -> (f64, u8, u8) {
        let (log_sum, active_mask, n_tactics, _) = self.compute_fusion_with_tactics(ts_ns);
        (log_sum, active_mask, n_tactics)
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
