//! Core data types, RFC 8259 string hygiene, and scan context collector for `hearth-rawfs`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use thiserror::Error;

/// Default logical sector size in bytes.
pub const SECTOR_SIZE_DEFAULT: u64 = 512;

/// Resource & safety budgets matching HearthBoot Cycle 2 invariants.
pub const MAX_DIR_DEPTH: usize = 128;
pub const MAX_PATH_LENGTH: usize = 4095;
pub const MAX_ENTRIES_PER_VOL: usize = 500_000;
pub const MAX_EXTENT_DEPTH: u16 = 5;
pub const MAX_EXTENT_NODES: usize = 65_536;
pub const MAX_FAT_CHAIN_CLUSTERS: usize = 262_144;
pub const MAX_GAP_SCAN_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_FILE_READ_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_CONFIG_READ_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_ASN1_DEPTH: usize = 32;
pub const MAX_ASN1_NODES: usize = 8192;
pub const MAX_GPT_ENTRIES: u32 = 4096;
pub const MAX_JBD2_SCAN_BLOCKS: u64 = 1024;
pub const MAX_INODE_SIZE_BUDGET: u64 = 256 * 1024 * 1024;
pub const MAX_CARVED_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CARVED_PAYLOADS: usize = 64;

/// Standard GPT Partition Type GUIDs (mixed-endian decoded canonical strings).
pub const GUID_EFI_SYSTEM: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
pub const GUID_BIOS_BOOT: &str = "21686148-6449-6e6f-744e-656564454649";
pub const GUID_LINUX_FS: &str = "0fc63daf-8483-4772-8e79-3d69d8477de4";
pub const GUID_MICROSOFT_DATA: &str = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7";

/// Error type returned by top-level `hearth-rawfs` APIs.
#[derive(Debug, Error)]
pub enum RawFsError {
    #[error("I/O error opening or reading image: {0}")]
    Io(#[from] std::io::Error),
    #[error("no readable {0} filesystem found in target image")]
    FilesystemNotFound(&'static str),
    #[error("invalid filesystem metadata: {0}")]
    InvalidFormat(String),
}

/// Tri-state fail-closed verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Clean,
    Findings,
    IncompleteGap,
}

impl Verdict {
    #[must_use]
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Clean => 0,
            Self::Findings => 1,
            Self::IncompleteGap => 2,
        }
    }
}

/// Severity level for forensic findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// A single security or forensic finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub code: String,
    pub aliases: Vec<String>,
    pub severity: Severity,
    pub category: String,
    pub summary: String,
    pub evidence: Map<String, Value>,
}

/// A fail-closed parsing gap or resilience event (`INCOMPLETE_GAP`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Gap {
    pub code: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub evidence: Map<String, Value>,
}

/// Partition metadata discovered in GPT/MBR tables.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionInfo {
    pub index: u32,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub type_guid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_guid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mbr_type: Option<String>,
    pub start_lba: u64,
    pub end_lba: u64,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<String>,
    pub detected_fs: String,
}

/// Counters collected during a raw-disk scan.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanStats {
    pub files_inspected: u64,
    pub dirs_inspected: u64,
    pub inodes_inspected: u64,
    pub efi_binaries_inspected: u64,
    pub configs_inspected: u64,
    pub control_chars_escaped: u64,
    pub invalid_utf8_escaped: u64,
    pub bytes_read: u64,
}

/// Origin category for raw bytes carved out of hidden/unallocated structures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarvedSource {
    PostGptGap,
    InterPartitionGap,
    GptHeaderReserved,
    GptUnusedEntry,
    PeCertTableStuffing,
    PeOverlay,
    Fat32DeletedEntry,
    Fat32PostEodSlack,
    Fat32FileTailSlack,
    Ext4OrphanInode,
    Ext4DetachedInode,
    Ext4DirentSlackTarget,
    Ext4SuspiciousXattr,
    Ext4FileTailSlack,
    Ext4JournalResidual,
}

/// Raw bytes carved from hidden disk/filesystem regions for downstream deep inspection
/// (e.g. Phase 3B `hearthboot-guardian` escalation into HearthProbe / Pillar C).
#[derive(Debug, Clone)]
pub struct CarvedPayload {
    pub source: CarvedSource,
    pub label: String,
    pub partition: Option<String>,
    pub byte_offset: Option<u64>,
    pub inode: Option<u32>,
    pub sha256: String,
    pub bytes: Vec<u8>,
}

/// Parsed LUKS1/LUKS2 container header telemetry exposed for cross-view firmware/boot checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LuksMetadata {
    pub partition: String,
    pub version: u16,
    pub uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    pub active_keyslots: Vec<u32>,
    pub total_keyslots: usize,
    pub has_tpm2_token: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tokens: Vec<String>,
    pub header_valid: bool,
}

/// Complete report returned by [`crate::scan_image`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawFsReport {
    pub schema_version: String,
    pub engine: String,
    pub native_accel: bool,
    pub target_path: String,
    pub image_size_bytes: u64,
    pub image_type: String,
    pub verdict: Verdict,
    pub exit_code: i32,
    pub gaps_present: bool,
    pub incomplete: bool,
    pub elapsed_seconds: f64,
    pub indicators: Vec<String>,
    pub findings: Vec<Finding>,
    pub gaps: Vec<Gap>,
    pub partitions: Vec<PartitionInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub luks_volumes: Vec<LuksMetadata>,
    pub stats: ScanStats,
    /// Raw carved payloads extracted in-memory from gaps, orphans, dir-slack targets,
    /// suspicious xattrs, file tail slack, and journal residuals.
    #[serde(skip)]
    pub carved_payloads: Vec<CarvedPayload>,
}

/// Extended attribute entry extracted from an ext4 inode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ext4Xattr {
    pub name: String,
    pub name_index: u8,
    pub value_size: u32,
    pub location: String,
    pub external_block: Option<u64>,
    pub value: Vec<u8>,
}

/// Metadata entry for a file in an ext4 zero-mount snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ext4FileEntry {
    pub path: String,
    pub inode: u32,
    pub size: u64,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub ctime_s: i64,
    pub ctime_ns: u32,
    pub mtime_s: i64,
    pub mtime_ns: u32,
    pub crtime_s: i64,
    pub crtime_ns: u32,
    pub sha256: Option<String>,
    pub xattrs: Vec<Ext4Xattr>,
    pub symlink_target: Option<String>,
}

/// In-memory zero-mount snapshot of an ext4 filesystem partition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ext4Snapshot {
    pub partition_label: String,
    pub partition_offset: u64,
    pub partition_size: u64,
    pub uuid: String,
    pub block_size: u64,
    pub mkfs_time: u32,
    pub files: Vec<Ext4FileEntry>,
    pub gaps: Vec<Gap>,
}

/// Metadata for a file discovered inside a FAT32 EFI System Partition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EspFileEntry {
    pub path: String,
    pub first_cluster: u32,
    pub size: u32,
    pub is_dir: bool,
}

/// Result of sanitizing untrusted filename / path bytes into strict RFC 8259 text.
#[derive(Debug, Clone)]
pub struct SanitizedName {
    pub text: String,
    pub invalid_utf8: bool,
    pub control_escaped: bool,
    pub bidi_detected: bool,
    pub bidi_codepoints: Vec<String>,
    pub raw_hex: Option<String>,
}

/// Check if a Unicode scalar value is a Bidi override / isolate control character.
#[must_use]
pub const fn is_bidi_override(cp: u32) -> bool {
    matches!(
        cp,
        0x202A..=0x202E | 0x2066..=0x2069
    )
}

/// Encode bytes to lowercase hexadecimal string.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0F);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(char::from(c1));
            out.push(char::from(c2));
        }
    }
    out
}

/// Sanitize arbitrary untrusted bytes into strict RFC 8259 safe UTF-8 text:
/// - Invalid UTF-8 bytes become `\xHH`.
/// - C0 (`0x00..=0x1F`) and DEL (`0x7F`) become `\xHH`.
/// - C1 (`U+0080..=U+009F`) become `\u00xx`.
/// - Bidi overrides (`U+202A..=U+202E`, `U+2066..=U+2069`) are escaped as `\uXXXX` and flagged.
/// - Valid international UTF-8 (CJK, accented Latin, etc.) is preserved cleanly.
#[must_use]
pub fn sanitize_bytes_name(raw: &[u8]) -> SanitizedName {
    let mut invalid_utf8 = false;
    let mut control_escaped = false;
    let mut bidi_detected = false;
    let mut bidi_set: BTreeSet<String> = BTreeSet::new();
    let mut out = String::with_capacity(raw.len());

    let mut i = 0usize;
    let n = raw.len();
    while i < n {
        let Some(&b) = raw.get(i) else {
            break;
        };
        if b < 0x80 {
            if b < 0x20 || b == 0x7F {
                out.push_str(&format!("\\x{b:02x}"));
                control_escaped = true;
            } else {
                out.push(char::from(b));
            }
            i = i.saturating_add(1);
        } else {
            let seq_len = if (b & 0xE0) == 0xC0 {
                2
            } else if (b & 0xF0) == 0xE0 {
                3
            } else if (b & 0xF8) == 0xF0 {
                4
            } else {
                0
            };
            let decoded = if seq_len > 0 {
                i.checked_add(seq_len)
                    .and_then(|end| raw.get(i..end))
                    .and_then(|chunk| std::str::from_utf8(chunk).ok())
                    .and_then(|s| {
                        let mut chars = s.chars();
                        let ch = chars.next()?;
                        if chars.next().is_none() {
                            Some(ch)
                        } else {
                            None
                        }
                    })
            } else {
                None
            };

            if let Some(ch) = decoded {
                let cp = u32::from(ch);
                if (0x80..=0x9F).contains(&cp) {
                    out.push_str(&format!("\\u{cp:04x}"));
                    control_escaped = true;
                } else if is_bidi_override(cp) {
                    out.push_str(&format!("\\u{cp:04x}"));
                    bidi_detected = true;
                    bidi_set.insert(format!("U+{cp:04X}"));
                } else {
                    out.push(ch);
                }
                i = i.saturating_add(seq_len);
            } else {
                out.push_str(&format!("\\x{b:02x}"));
                invalid_utf8 = true;
                i = i.saturating_add(1);
            }
        }
    }

    let raw_hex = if invalid_utf8 || control_escaped || bidi_detected {
        Some(hex_encode(raw))
    } else {
        None
    };

    SanitizedName {
        text: out,
        invalid_utf8,
        control_escaped,
        bidi_detected,
        bidi_codepoints: bidi_set.into_iter().collect(),
        raw_hex,
    }
}

/// Sanitize a Rust `&str` into strict RFC 8259 safe text.
#[must_use]
pub fn sanitize_str(s: &str) -> String {
    sanitize_bytes_name(s.as_bytes()).text
}

/// Recursively sanitize all strings and floats in a `serde_json::Value` for RFC 8259 safety.
#[must_use]
pub fn sanitize_json_value(val: Value) -> Value {
    match val {
        Value::Null | Value::Bool(_) => val,
        Value::Number(num) => {
            if let Some(f) = num.as_f64() {
                if !f.is_finite() {
                    return Value::from(0.0);
                }
            }
            Value::Number(num)
        }
        Value::String(s) => Value::String(sanitize_str(&s)),
        Value::Array(arr) => Value::Array(arr.into_iter().map(sanitize_json_value).collect()),
        Value::Object(map) => {
            let mut clean = Map::new();
            for (k, v) in map {
                clean.insert(sanitize_str(&k), sanitize_json_value(v));
            }
            Value::Object(clean)
        }
    }
}

/// Sanitize a JSON object map for RFC 8259 safety.
#[must_use]
pub fn sanitize_json_map(map: Map<String, Value>) -> Map<String, Value> {
    let mut clean = Map::new();
    for (k, v) in map {
        clean.insert(sanitize_str(&k), sanitize_json_value(v));
    }
    clean
}

/// Produce a safe single-line printable ASCII preview of arbitrary bytes.
#[must_use]
pub fn sanitize_text_preview(data: &[u8], max_len: usize) -> String {
    let end = data.len().min(max_len);
    let snippet = data.get(..end).unwrap_or_default();
    let mut out = String::with_capacity(snippet.len());
    for &b in snippet {
        if (0x20..=0x7E).contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

/// Strip leading zero bytes from a slice.
#[must_use]
pub fn strip_leading_zeros(data: &[u8]) -> &[u8] {
    let pos = data.iter().position(|&b| b != 0).unwrap_or(data.len());
    data.get(pos..).unwrap_or_default()
}

/// Decode a 16-byte mixed-endian GPT GUID into canonical lowercase string.
#[must_use]
pub fn decode_gpt_guid(raw: &[u8]) -> String {
    if raw.len() != 16 {
        return "00000000-0000-0000-0000-000000000000".to_string();
    }
    let d1 = raw
        .get(0..4)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map_or(0, u32::from_le_bytes);
    let d2 = raw
        .get(4..6)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map_or(0, u16::from_le_bytes);
    let d3 = raw
        .get(6..8)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map_or(0, u16::from_le_bytes);
    let d4 = hex_encode(raw.get(8..10).unwrap_or_default());
    let d5 = hex_encode(raw.get(10..16).unwrap_or_default());
    format!("{d1:08x}-{d2:04x}-{d3:04x}-{d4}-{d5}")
}

/// Format a 16-byte big-endian UUID into canonical lowercase hyphenated string.
#[must_use]
pub fn format_uuid(raw: &[u8]) -> String {
    if raw.len() != 16 {
        return hex_encode(raw);
    }
    let p1 = hex_encode(raw.get(0..4).unwrap_or_default());
    let p2 = hex_encode(raw.get(4..6).unwrap_or_default());
    let p3 = hex_encode(raw.get(6..8).unwrap_or_default());
    let p4 = hex_encode(raw.get(8..10).unwrap_or_default());
    let p5 = hex_encode(raw.get(10..16).unwrap_or_default());
    format!("{p1}-{p2}-{p3}-{p4}-{p5}")
}

/// Case-insensitive exclusion for `systemd-boot` `loader/random-seed` (0% FPR on `NEG-01`).
#[must_use]
pub fn is_random_seed_path(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    let trimmed = norm.trim_matches('/').to_ascii_lowercase();
    trimmed.ends_with("loader/random-seed") || trimmed == "random-seed"
}

/// Round a finite `f64` to 4 decimal places safely (returns `0.0` for NaN/Inf).
#[must_use]
pub fn round4(v: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else {
        (v * 10_000.0).round() / 10_000.0
    }
}

/// Round a finite `f64` to 2 decimal places safely.
#[must_use]
pub fn round2(v: f64) -> f64 {
    if !v.is_finite() {
        0.0
    } else {
        (v * 100.0).round() / 100.0
    }
}

/// Mutable scan state collecting findings, gaps, indicators, partitions, stats, and carved payloads.
pub struct ScanContext {
    pub target_path: String,
    pub image_size: u64,
    pub image_type: String,
    pub findings: Vec<Finding>,
    pub gaps: Vec<Gap>,
    pub indicators: BTreeSet<String>,
    pub partitions: Vec<PartitionInfo>,
    pub luks_volumes: Vec<LuksMetadata>,
    pub seen_uuids: HashMap<(String, String), String>,
    pub stats: ScanStats,
    pub carved_payloads: Vec<CarvedPayload>,
    dedup_keys: HashSet<String>,
}

impl ScanContext {
    #[must_use]
    pub fn new(target_path: &str, image_size: u64) -> Self {
        Self {
            target_path: sanitize_str(target_path),
            image_size,
            image_type: "unknown".to_string(),
            findings: Vec::new(),
            gaps: Vec::new(),
            indicators: BTreeSet::new(),
            partitions: Vec::new(),
            luks_volumes: Vec::new(),
            seen_uuids: HashMap::new(),
            stats: ScanStats::default(),
            carved_payloads: Vec::new(),
            dedup_keys: HashSet::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_finding(
        &mut self,
        code: &str,
        severity: Severity,
        category: &str,
        summary: impl Into<String>,
        evidence: Map<String, Value>,
        aliases: &[&str],
        dedup_key: Option<&str>,
    ) {
        if let Some(dk) = dedup_key {
            if !self.dedup_keys.insert(dk.to_string()) {
                return;
            }
        }
        let alias_vec: Vec<String> = aliases.iter().map(|s| (*s).to_string()).collect();
        self.indicators.insert(code.to_string());
        for a in &alias_vec {
            self.indicators.insert(a.clone());
        }
        self.findings.push(Finding {
            code: sanitize_str(code),
            aliases: alias_vec,
            severity,
            category: sanitize_str(category),
            summary: sanitize_str(&summary.into()),
            evidence: sanitize_json_map(evidence),
        });
    }

    pub fn add_gap(
        &mut self,
        code: &str,
        summary: impl Into<String>,
        evidence: Map<String, Value>,
        aliases: &[&str],
        dedup_key: Option<&str>,
    ) {
        if let Some(dk) = dedup_key {
            if !self.dedup_keys.insert(dk.to_string()) {
                return;
            }
        }
        let alias_vec: Vec<String> = aliases.iter().map(|s| (*s).to_string()).collect();
        self.indicators.insert("INCOMPLETE_GAP".to_string());
        self.indicators.insert(code.to_string());
        for a in &alias_vec {
            self.indicators.insert(a.clone());
        }
        self.gaps.push(Gap {
            code: sanitize_str(code),
            aliases: alias_vec,
            summary: sanitize_str(&summary.into()),
            evidence: sanitize_json_map(evidence),
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_carved_payload(
        &mut self,
        source: CarvedSource,
        label: impl Into<String>,
        partition: Option<&str>,
        byte_offset: Option<u64>,
        inode: Option<u32>,
        sha256: String,
        bytes: &[u8],
    ) {
        if bytes.is_empty() || self.carved_payloads.len() >= MAX_CARVED_PAYLOADS {
            return;
        }
        let take = bytes.len().min(MAX_CARVED_PAYLOAD_BYTES);
        let slice = bytes.get(..take).unwrap_or_default();
        self.carved_payloads.push(CarvedPayload {
            source,
            label: sanitize_str(&label.into()),
            partition: partition.map(sanitize_str),
            byte_offset,
            inode,
            sha256,
            bytes: slice.to_vec(),
        });
    }

    pub fn register_fs_uuid(&mut self, fs_type: &str, uuid_str: &str, partition_label: &str) {
        if uuid_str.is_empty()
            || uuid_str == "00000000"
            || uuid_str == "00000000-0000-0000-0000-000000000000"
        {
            return;
        }
        let key = (fs_type.to_string(), uuid_str.to_ascii_lowercase());
        if let Some(first_part) = self.seen_uuids.get(&key).cloned() {
            let mut ev = Map::new();
            ev.insert("fs_type".to_string(), Value::from(fs_type));
            ev.insert("uuid".to_string(), Value::from(uuid_str));
            ev.insert("first_partition".to_string(), Value::from(first_part));
            ev.insert("duplicate_partition".to_string(), Value::from(partition_label));
            let dk = format!("dup_uuid:{fs_type}:{uuid_str}");
            self.add_finding(
                "OFFLINE_DUPLICATE_FS_UUID",
                Severity::High,
                "boot_chain",
                format!("Duplicate {fs_type} filesystem UUID {uuid_str} across partitions"),
                ev,
                &[],
                Some(&dk),
            );
        } else {
            self.seen_uuids.insert(key, partition_label.to_string());
        }
    }

    pub fn check_name_hygiene(&mut self, raw_name: &[u8], location: &str) -> String {
        let info = sanitize_bytes_name(raw_name);
        if info.control_escaped {
            self.stats.control_chars_escaped = self.stats.control_chars_escaped.saturating_add(1);
        }
        if info.invalid_utf8 {
            self.stats.invalid_utf8_escaped = self.stats.invalid_utf8_escaped.saturating_add(1);
        }
        if info.bidi_detected {
            let raw_hex = info.raw_hex.unwrap_or_default();
            let mut ev = Map::new();
            ev.insert("location".to_string(), Value::from(location));
            ev.insert("sanitized_name".to_string(), Value::from(info.text.clone()));
            ev.insert(
                "bidi_codepoints".to_string(),
                Value::Array(info.bidi_codepoints.into_iter().map(Value::String).collect()),
            );
            ev.insert("raw_hex".to_string(), Value::from(raw_hex.clone()));
            let dk = format!("bidi:{location}:{raw_hex}");
            self.add_finding(
                "FILENAME_BIDI_OVERRIDE_DETECTED",
                Severity::High,
                "hygiene",
                format!("Unicode Bidi override character detected in filename at {location}"),
                ev,
                &[],
                Some(&dk),
            );
        }
        info.text
    }

    #[must_use]
    pub fn build_report(mut self, elapsed_seconds: f64, bytes_read: u64) -> RawFsReport {
        self.stats.bytes_read = bytes_read;
        let gaps_present = !self.gaps.is_empty();
        let verdict = if !self.findings.is_empty() {
            Verdict::Findings
        } else if gaps_present {
            Verdict::IncompleteGap
        } else {
            Verdict::Clean
        };
        RawFsReport {
            schema_version: "1.0.0".to_string(),
            engine: "hearth-rawfs".to_string(),
            native_accel: true,
            target_path: self.target_path,
            image_size_bytes: self.image_size,
            image_type: self.image_type,
            verdict,
            exit_code: verdict.exit_code(),
            gaps_present,
            incomplete: gaps_present,
            elapsed_seconds: round4(elapsed_seconds),
            indicators: self.indicators.into_iter().collect(),
            findings: self.findings,
            gaps: self.gaps,
            partitions: self.partitions,
            luks_volumes: self.luks_volumes,
            stats: self.stats,
            carved_payloads: self.carved_payloads,
        }
    }
}

/// Helper for building a `serde_json::Map` from key-value pairs cleanly.
#[must_use]
pub fn evidence_from_btree(entries: BTreeMap<&str, Value>) -> Map<String, Value> {
    let mut map = Map::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    map
}
