//! Core data types, schema constants, and report structures for `hearth-crossview`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;
use thiserror::Error;

/// Canonical wire schema identifier for signed live-OS snapshots.
pub const SNAPSHOT_SCHEMA: &str = "hearthboot-live-snap-v1";

/// Canonical report schema identifier for 3-way cross-view triangulation.
pub const CROSSVIEW_REPORT_SCHEMA: &str = "hearthboot-crossview-report-v1";

/// Canonical report schema identifier for unified persistence graph scans.
pub const PERSISTENCE_REPORT_SCHEMA: &str = "hearthboot-persistence-report-v1";

/// Maximum bounded persistence graph nodes stored in a report (closes `BYP5-04`).
pub const MAX_PERSISTENCE_GRAPH_NODES: usize = 512;

/// Maximum per-file read budget when hashing Tier A files during offline view extraction (32 MiB).
pub const MAX_FILE_HASH_BYTES: usize = 32 * 1024 * 1024;

/// Tier A monitored root directory prefixes (exact parity with HearthBoot Tier A contract).
pub const TIER_A_PREFIXES: &[&str] = &[
    "/boot/",
    "/efi/",
    "/etc/ld.so.conf.d/",
    "/etc/sudoers.d/",
    "/etc/pam.d/",
    "/etc/ssh/sshd_config.d/",
    "/etc/systemd/system/",
    "/etc/systemd/system-generators/",
    "/usr/lib/systemd/system/",
    "/usr/lib/systemd/system-generators/",
    "/lib/systemd/system/",
    "/etc/init.d/",
    "/etc/cron.d/",
    "/etc/cron.hourly/",
    "/etc/cron.daily/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/var/spool/cron/",
    "/var/lib/dpkg/",
    "/etc/modules-load.d/",
    "/etc/modprobe.d/",
    "/etc/udev/rules.d/",
    "/etc/apt/apt.conf.d/",
    "/etc/update-motd.d/",
    "/etc/NetworkManager/dispatcher.d/",
    "/etc/binfmt.d/",
    "/etc/profile.d/",
    "/lib/modules/",
    "/usr/lib/modules/",
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
    "/usr/lib/x86_64-linux-gnu/security/",
    "/usr/lib/aarch64-linux-gnu/security/",
    "/usr/lib64/security/",
    "/lib/x86_64-linux-gnu/",
    "/lib/aarch64-linux-gnu/",
    "/usr/lib/x86_64-linux-gnu/",
    "/usr/lib/aarch64-linux-gnu/",
    "/usr/lib/",
    "/lib/",
    "/usr/lib64/",
    "/lib64/",
    "/usr/local/lib/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
];

/// Tier A exact monitored paths.
pub const TIER_A_EXACT_PATHS: &[&str] = &[
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    "/etc/environment",
    "/etc/sudoers",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/ssh/sshd_config",
    "/etc/crontab",
    "/etc/modules",
    "/etc/fstab",
    "/etc/crypttab",
    "/etc/rc.local",
];

/// Tier B volatile directory prefixes excluded from Tier A cross-view diffing.
pub const TIER_B_VOLATILE_PREFIXES: &[&str] = &[
    "/var/log/",
    "/var/cache/",
    "/var/tmp/",
    "/tmp/",
    "/run/",
    "/proc/",
    "/sys/",
    "/dev/",
];

/// Tier B exact volatile paths excluded from Tier A cross-view diffing.
pub const TIER_B_VOLATILE_EXACT: &[&str] = &["/var/lib/systemd/random-seed"];

/// Elevated xattr namespaces that MUST match between `V_live`, `V_off`, and `V_prev`.
pub const ELEVATED_XATTR_PREFIXES: &[&str] = &[
    "security.capability",
    "security.ima",
    "security.evm",
    "security.selinux",
    "trusted.",
];

/// Errors returned by `hearth-crossview` APIs.
#[derive(Debug, Error)]
pub enum CrossViewError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("raw filesystem error: {0}")]
    RawFs(#[from] hearth_rawfs::types::RawFsError),
    #[error("invalid snapshot or input format: {0}")]
    InvalidFormat(String),
    #[error("invalid cryptographic key: {0}")]
    InvalidKey(String),
    #[error("unsupported signing algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("path error ({path}): {reason}")]
    PathError { path: PathBuf, reason: String },
}

/// Five-tier non-floodable severity taxonomy matching Cycle 5 specifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SeverityTier {
    CriticalCompromise,
    HighRisk,
    MediumSuspicious,
    LowReview,
    GapIncomplete,
}

impl SeverityTier {
    /// All five tiers in strict priority order (highest severity first).
    pub const ALL: [Self; 5] = [
        Self::CriticalCompromise,
        Self::HighRisk,
        Self::MediumSuspicious,
        Self::LowReview,
        Self::GapIncomplete,
    ];

    /// Numeric priority rank (0 = highest severity).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::CriticalCompromise => 0,
            Self::HighRisk => 1,
            Self::MediumSuspicious => 2,
            Self::LowReview => 3,
            Self::GapIncomplete => 4,
        }
    }

    /// Canonical wire string name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CriticalCompromise => "CRITICAL_COMPROMISE",
            Self::HighRisk => "HIGH_RISK",
            Self::MediumSuspicious => "MEDIUM_SUSPICIOUS",
            Self::LowReview => "LOW_REVIEW",
            Self::GapIncomplete => "GAP_INCOMPLETE",
        }
    }

    /// Parse loose severity labels (e.g., `"CRITICAL"`, `"HIGH"`, `"GAP"`, or canonical strings).
    #[must_use]
    pub fn parse_loose(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "CRITICAL_COMPROMISE" | "CRITICAL" => Self::CriticalCompromise,
            "HIGH_RISK" | "HIGH" => Self::HighRisk,
            "MEDIUM_SUSPICIOUS" | "MEDIUM" | "SUSPICIOUS" => Self::MediumSuspicious,
            "GAP_INCOMPLETE" | "GAP" | "INCOMPLETE" => Self::GapIncomplete,
            _ => Self::LowReview,
        }
    }
}

/// Fail-closed verdict returned by cross-view and persistence scanners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Clean,
    Suspicious,
    HighRisk,
    CriticalCompromise,
    IncompleteGap,
}

impl Verdict {
    /// Standard POSIX exit code: `0` clean, `1` security finding, `2` incomplete/gap.
    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Clean => 0,
            Self::Suspicious | Self::HighRisk | Self::CriticalCompromise => 1,
            Self::IncompleteGap => 2,
        }
    }
}

/// A single structured security finding or coverage gap.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub code: String,
    pub aliases: Vec<String>,
    pub severity: SeverityTier,
    pub category: String,
    pub path: String,
    pub summary: String,
    pub evidence: Map<String, Value>,
}

/// Benign package-update churn suppressed under the unquiesced causal invariant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenignChurnRecord {
    pub code: String,
    pub path: String,
    pub pkg: String,
    pub reason: String,
}

/// Normalized Tier A file entry shared by `V_live`, `V_off`, and `V_prev`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TierAEntry {
    pub vol: String,
    pub path: String,
    pub ino: u64,
    #[serde(rename = "type")]
    pub file_type: String,
    pub size: u64,
    pub mode: String,
    pub uid: u32,
    pub gid: u32,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
    pub crtime_ns: u64,
    pub sha256: Option<String>,
    pub md5: Option<String>,
    pub xattr_sha256: Option<String>,
    pub xattrs: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_target: Option<String>,
}

/// Tier 0 package provenance record for a single canonical path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgEntry {
    pub pkg: String,
    pub md5: Option<String>,
    pub sha256: Option<String>,
    pub size: Option<u64>,
}

/// Map of canonical paths to Tier 0 package provenance records (`V_pkg`).
pub type PkgView = BTreeMap<String, PkgEntry>;

/// Normalized offline filesystem truth (`V_off`) extracted from raw ext4 or an offline directory.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OfflineView {
    pub source: String,
    pub usrmerge: bool,
    pub dirty_journal: bool,
    pub files: BTreeMap<String, TierAEntry>,
    pub dpkg_pkg_view: PkgView,
    #[serde(skip)]
    pub embedded_live_snapshot_bytes: Option<Vec<u8>>,
    pub gaps: Vec<Finding>,
}

/// Complete report emitted by [`crate::triangulate::triangulate_crossview`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossViewReport {
    pub schema: String,
    pub verdict: Verdict,
    pub exit_code: i32,
    pub quiesced: bool,
    pub t_snap_ns: u64,
    pub dirty_journal: bool,
    pub indicators: Vec<String>,
    pub finding_count: usize,
    pub gap_count: usize,
    pub benign_churn_suppressed: usize,
    pub findings: Vec<Finding>,
    pub gaps: Vec<Finding>,
    pub benign_churn: Vec<BenignChurnRecord>,
}

/// Single node in the bounded persistence graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersistenceNode {
    pub vector: String,
    pub source: String,
    pub details: Map<String, Value>,
}

/// Result of decoy `/boot` & `/boot/efi` mountpoint shadowing inspection (`P10-04`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BootShadowAudit {
    pub fstab_has_separate_boot: bool,
    pub underlying_boot_files_count: usize,
    pub separate_boot_files_count: usize,
    pub decoy_boot_shadowing_detected: bool,
}

/// Summary of `hearth-recovery` offline state and policy checks (`P10-06` / `H-01` / `H-02`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HearthRecoveryState {
    pub managed_marker_present: bool,
    pub firewall_file_present: bool,
    pub managed_systemd_links: Vec<String>,
    pub service_has_condition_path_exists_firewall: bool,
    pub main_rs_has_firewall_toctou: bool,
}

/// Standalone report returned by [`crate::persistence::audit_hearth_recovery_policy`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HearthRecoveryAuditReport {
    pub policy_compliant: bool,
    pub state: HearthRecoveryState,
    pub finding_count: usize,
    pub findings: Vec<Finding>,
}

/// Queue summary statistics included in persistence reports.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QueueStats {
    pub tier_caps: BTreeMap<String, usize>,
    pub stored_by_tier: BTreeMap<String, usize>,
    pub total_received_by_tier: BTreeMap<String, usize>,
    pub dropped_by_tier: BTreeMap<String, usize>,
}

/// Complete report emitted by [`crate::persistence::scan_persistence_rootfs`] and
/// [`crate::persistence::scan_persistence_memory`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceReport {
    pub schema: String,
    pub verdict: Verdict,
    pub exit_code: i32,
    pub rootfs_input: String,
    pub usrmerge: bool,
    pub discovered_security_dirs: Vec<String>,
    pub boot_shadow_audit: BootShadowAudit,
    pub hearth_recovery_state: HearthRecoveryState,
    pub indicators: Vec<String>,
    pub queue_stats: QueueStats,
    pub persistence_graph_count: usize,
    pub persistence_graph_total_seen: usize,
    pub persistence_graph_truncated: bool,
    pub persistence_graph: Vec<PersistenceNode>,
    /// Deduplicated binary/library paths referenced by systemd units/drop-ins,
    /// `/etc/ld.so.preload`, PAM, SSH hooks, etc. (for `SEAM-03` downstream binary triage).
    pub referenced_binaries: Vec<String>,
    pub finding_count: usize,
    pub gap_count: usize,
    pub findings: Vec<Finding>,
    pub gaps: Vec<Finding>,
}
