// SPDX-License-Identifier: GPL-2.0-only
//! Stage 1: Zero-Mount Raw Disk & Boot-Chain Forensics (`hearth-rawfs`) +
//! Raw-Carved Payload Escalation into `hearth-probe` AND `hearth-kernel-forensics` (`SEAM-01`).

use hearth_crossview::{sanitize_str, PrioritizedFindingQueue, SeverityTier};
use hearth_kernel_forensics::{
    analyze_ebpf_bytes, analyze_lkm_bytes, carve_embedded_ebpf_bytes, ForensicReport,
    Severity as KfSeverity, Verdict as KfVerdict,
};
use hearth_probe::{DetailedProbeVerdict, ProbeEngine};
use hearth_provenance::inspect_elf_provenance;
use hearth_rawfs::types::{
    CarvedPayload, CarvedSource, PartitionInfo, RawFsReport, ScanStats, Severity as RawSeverity,
    MAX_CARVED_PAYLOADS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ET_REL: u16 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_BPF: u16 = 247;

/// Record describing a single Stage 1 raw-carved payload escalation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarvedEscalationRecord {
    pub source_kind: String,
    pub virtual_path: String,
    pub sha256: String,
    pub size_bytes: usize,
    pub probe_detected: bool,
    pub probe_tier: u8,
    pub probe_score: f32,
    pub probe_top_signal: String,
    pub probe_signals: Vec<String>,
    pub pillar_c_kind: Option<String>,
    pub pillar_c_verdict: String,
    pub summary: String,
}

/// Machine-readable Stage 1 summary emitted into the Guardian report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stage1Summary {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_type: Option<String>,
    pub image_size_bytes: u64,
    pub native_accel: bool,
    pub partitions: Vec<PartitionInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rawfs_verdict: Option<String>,
    pub rawfs_finding_count: usize,
    pub rawfs_gap_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rawfs_stats: Option<ScanStats>,
    pub carved_escalations_count: usize,
    pub carved_escalations: Vec<CarvedEscalationRecord>,
}

/// Execute Stage 1: `hearth_rawfs::scan_image` + carved payload escalation (`SEAM-01`).
pub fn execute_stage1(
    disk_path: &Path,
    probe: &ProbeEngine,
    queue: &mut PrioritizedFindingQueue,
) -> (Stage1Summary, Option<RawFsReport>) {
    let disk_str = sanitize_str(&disk_path.to_string_lossy());
    let rawfs_report = match hearth_rawfs::scan_image(disk_path) {
        Ok(rep) => rep,
        Err(err) => {
            let mut ev = Map::new();
            ev.insert("error".to_string(), Value::String(err.to_string()));
            queue.add_gap(
                "GUARDIAN_DISK_OPEN_ERROR",
                &disk_str,
                format!("Failed to open target disk image read-only: {err}"),
                ev,
                Some("stage1:disk_open_error"),
            );
            return (
                Stage1Summary {
                    status: "IO_ERROR".to_string(),
                    error: Some(err.to_string()),
                    image_type: None,
                    image_size_bytes: 0,
                    native_accel: true,
                    partitions: Vec::new(),
                    rawfs_verdict: None,
                    rawfs_finding_count: 0,
                    rawfs_gap_count: 1,
                    rawfs_stats: None,
                    carved_escalations_count: 0,
                    carved_escalations: Vec::new(),
                },
                None,
            );
        }
    };

    // Route all Stage 1 rawfs findings into the unified PrioritizedFindingQueue.
    for f in &rawfs_report.findings {
        let fpath = f
            .evidence
            .get("path")
            .and_then(Value::as_str)
            .or_else(|| f.evidence.get("gap_label").and_then(Value::as_str))
            .or_else(|| f.evidence.get("partition").and_then(Value::as_str))
            .unwrap_or(&disk_str);
        let sev = map_rawfs_severity(f.severity);
        let cat = format!("rawfs:{}", f.category);
        let alias_refs: Vec<&str> = f.aliases.iter().map(String::as_str).collect();
        queue.add(
            &f.code,
            sev,
            &cat,
            fpath,
            f.summary.clone(),
            f.evidence.clone(),
            &alias_refs,
            None,
        );
    }

    // Route all Stage 1 rawfs gaps preserving aliases (e.g. EXT4_DIRTY_JOURNAL -> FS_DIRTY_UNCLEAN_WARNING).
    for g in &rawfs_report.gaps {
        let gpath = g
            .evidence
            .get("path")
            .and_then(Value::as_str)
            .or_else(|| g.evidence.get("partition").and_then(Value::as_str))
            .unwrap_or(&disk_str);
        let alias_refs: Vec<&str> = g.aliases.iter().map(String::as_str).collect();
        queue.add(
            &g.code,
            SeverityTier::GapIncomplete,
            "coverage_gap",
            gpath,
            g.summary.clone(),
            g.evidence.clone(),
            &alias_refs,
            None,
        );
    }

    // SEAM-01 Closure: Escalate EVERY raw carved payload into hearth-probe AND hearth-kernel-forensics!
    let carved_escalations = escalate_carved_payloads(&rawfs_report.carved_payloads, probe, queue);

    let verdict_str = match rawfs_report.verdict {
        hearth_rawfs::types::Verdict::Clean => "CLEAN",
        hearth_rawfs::types::Verdict::Findings => "FINDINGS",
        hearth_rawfs::types::Verdict::IncompleteGap => "INCOMPLETE_GAP",
    };

    let summary = Stage1Summary {
        status: "COMPLETED".to_string(),
        error: None,
        image_type: Some(rawfs_report.image_type.clone()),
        image_size_bytes: rawfs_report.image_size_bytes,
        native_accel: rawfs_report.native_accel,
        partitions: rawfs_report.partitions.clone(),
        rawfs_verdict: Some(verdict_str.to_string()),
        rawfs_finding_count: rawfs_report.findings.len(),
        rawfs_gap_count: rawfs_report.gaps.len(),
        rawfs_stats: Some(rawfs_report.stats.clone()),
        carved_escalations_count: carved_escalations.len(),
        carved_escalations,
    };

    (summary, Some(rawfs_report))
}

fn map_rawfs_severity(s: RawSeverity) -> SeverityTier {
    match s {
        RawSeverity::Critical => SeverityTier::CriticalCompromise,
        RawSeverity::High => SeverityTier::HighRisk,
        RawSeverity::Medium => SeverityTier::MediumSuspicious,
        RawSeverity::Low => SeverityTier::LowReview,
    }
}

/// Map `hearth-kernel-forensics` severity to the unified `SeverityTier`.
pub fn map_kf_severity(s: KfSeverity) -> SeverityTier {
    match s {
        KfSeverity::Critical => SeverityTier::CriticalCompromise,
        KfSeverity::High => SeverityTier::HighRisk,
        KfSeverity::Medium => SeverityTier::MediumSuspicious,
        KfSeverity::Low | KfSeverity::Info => SeverityTier::LowReview,
    }
}

/// Prepare a raw sector-aligned gap or tail-slack blob for forensic analysis:
/// - Strip leading zero padding.
/// - If an ELF header starts within the first 4096 bytes after leading padding, slice from it.
/// - Strip trailing null padding on raw non-ELF blobs (preserving ELF bytes intact).
pub fn trim_raw_carved_blob(blob: &[u8]) -> &[u8] {
    if blob.is_empty() {
        return &[];
    }
    let lead_idx = blob.iter().position(|&b| b != 0);
    let Some(start) = lead_idx else {
        return &[];
    };
    let stripped_lead = blob.get(start..).unwrap_or_default();
    if stripped_lead.starts_with(ELF_MAGIC) {
        return stripped_lead;
    }
    let search_cap = blob.len().min(4096);
    if let Some(head) = blob.get(..search_cap) {
        if let Some(elf_pos) = find_subslice(head, ELF_MAGIC) {
            if elf_pos > 0 {
                return blob.get(elf_pos..).unwrap_or_default();
            }
        }
    }
    let end = stripped_lead
        .iter()
        .rposition(|&b| b != 0)
        .map_or(0, |p| p.saturating_add(1));
    stripped_lead.get(..end).unwrap_or_default()
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn source_kind_str(src: CarvedSource) -> &'static str {
    match src {
        CarvedSource::PostGptGap => "disk_gap",
        CarvedSource::InterPartitionGap => "inter_partition_gap",
        CarvedSource::GptHeaderReserved => "gpt_header_reserved",
        CarvedSource::GptUnusedEntry => "gpt_unused_entry",
        CarvedSource::PeCertTableStuffing => "pe_cert_stuffing",
        CarvedSource::PeOverlay => "pe_overlay",
        CarvedSource::Fat32DeletedEntry => "fat32_deleted_entry",
        CarvedSource::Fat32PostEodSlack => "fat32_post_eod_slack",
        CarvedSource::Fat32FileTailSlack => "fat32_tail_slack",
        CarvedSource::Ext4OrphanInode => "orphan_inode",
        CarvedSource::Ext4DetachedInode => "detached_inode",
        CarvedSource::Ext4DirentSlackTarget => "dir_slack_inode",
        CarvedSource::Ext4SuspiciousXattr => "xattr_payload",
        CarvedSource::Ext4FileTailSlack => "tail_slack",
        CarvedSource::Ext4JournalResidual => "journal_residual",
    }
}

fn format_virtual_path(p: &CarvedPayload) -> String {
    let clean_label = sanitize_str(&p.label);
    let part = p.partition.as_deref().unwrap_or("raw");
    match p.source {
        CarvedSource::PostGptGap | CarvedSource::InterPartitionGap => {
            format!("raw://gap/{clean_label}@off_{}", p.byte_offset.unwrap_or(0))
        }
        CarvedSource::Ext4OrphanInode | CarvedSource::Ext4DetachedInode => {
            format!("ext4://{part}/orphan/inode_{}", p.inode.unwrap_or(0))
        }
        CarvedSource::Ext4DirentSlackTarget => {
            format!("ext4://{part}/{clean_label}#dirslack_inode_{}", p.inode.unwrap_or(0))
        }
        CarvedSource::Ext4SuspiciousXattr => {
            format!("ext4://{part}/{clean_label}#xattr")
        }
        CarvedSource::Ext4FileTailSlack => {
            format!("ext4://{part}/{clean_label}#tail_slack")
        }
        _ => format!("raw://{part}/{clean_label}"),
    }
}

/// Inspect a raw binary blob with `hearth-kernel-forensics` (`EM_BPF`, `ET_REL` LKM, or embedded `EM_BPF`).
pub struct PillarCBlobResult {
    pub kind: Option<&'static str>,
    pub report: Option<ForensicReport>,
}

pub fn inspect_blob_pillar_c(blob: &[u8], display_name: &str) -> PillarCBlobResult {
    if blob.len() < 20 || blob.get(..4) != Some(ELF_MAGIC.as_slice()) {
        return PillarCBlobResult {
            kind: None,
            report: None,
        };
    }
    let ei_class = blob.get(4).copied().unwrap_or(0);
    let ei_data = blob.get(5).copied().unwrap_or(0);
    if !matches!(ei_class, 1 | 2) || !matches!(ei_data, 1 | 2) {
        return PillarCBlobResult {
            kind: None,
            report: None,
        };
    }
    let is_le = ei_data == 1;
    let e_type = read_u16_endian(blob, 16, is_le).unwrap_or(0);
    let e_machine = read_u16_endian(blob, 18, is_le).unwrap_or(0);

    if e_machine == EM_BPF {
        let rep = analyze_ebpf_bytes(blob, display_name, false, false);
        return PillarCBlobResult {
            kind: Some("ebpf"),
            report: Some(rep),
        };
    }
    if e_type == ET_REL
        && (find_subslice(blob, b".modinfo").is_some()
            || find_subslice(blob, b"__this_module").is_some())
    {
        let rep = analyze_lkm_bytes(blob, display_name, None, false);
        return PillarCBlobResult {
            kind: Some("lkm"),
            report: Some(rep),
        };
    }
    if e_type == ET_EXEC || e_type == ET_DYN {
        let rep = carve_embedded_ebpf_bytes(blob, display_name);
        if !rep.findings.is_empty() || !rep.gaps.is_empty() {
            return PillarCBlobResult {
                kind: Some("embedded_ebpf"),
                report: Some(rep),
            };
        }
    }
    PillarCBlobResult {
        kind: None,
        report: None,
    }
}

fn read_u16_endian(data: &[u8], off: usize, is_le: bool) -> Option<u16> {
    let slice = data.get(off..off.checked_add(2)?)?;
    let arr = <[u8; 2]>::try_from(slice).ok()?;
    Some(if is_le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

/// Translate `hearth-probe` signal codes and coverage gaps into canonical Guardian indicator aliases.
pub fn map_probe_signals_to_aliases(detailed: &DetailedProbeVerdict) -> BTreeSet<String> {
    let mut aliases = BTreeSet::new();
    for sig in &detailed.signals {
        let c = sig.code.as_str();
        match c {
            "obf.xor_single_byte_recovered"
            | "obf.xor_multibyte_recovered"
            | "elf.xor_rodata_iocs"
            | "elf.xor_rodata_rolling_iocs"
            | "elf.xor_rodata_multibyte_iocs" => {
                aliases.insert("DEOBF_XOR_DECODED".to_string());
                aliases.insert("DEOBF_CRYPT_DECODED".to_string());
            }
            "obf.raw_stream_recovered" => {
                aliases.insert("DEOBF_CRYPT_DECODED".to_string());
            }
            "obf.deep_nested_encoding" | "obf.compressed_encoded_payload" => {
                aliases.insert("DEOBF_NESTED_CHAIN_UNWRAPPED".to_string());
            }
            "polyglot.png_trailing_zip" | "polyglot.png_trailing_overlay" => {
                aliases.insert("POLYGLOT_PNG_ZIP_OVERLAY".to_string());
                aliases.insert("PNG_TRAILING_OVERLAY".to_string());
            }
            "polyglot.png_trailing_elf" | "polyglot.jpeg_trailing_elf" => {
                aliases.insert("POLYGLOT_TRAILING_ELF".to_string());
            }
            "elf.raw_syscall_fileless" => {
                aliases.insert("ASM_DIRECT_SYSCALL_SEQUENCE".to_string());
                aliases.insert("STATIC_CAP_MEMEXEC".to_string());
                aliases.insert("CAP_COMBO_FILELESS_EXEC".to_string());
                aliases.insert("SYSCALL_COMBO_CAP_COMBO_FILELESS_EXEC".to_string());
            }
            "elf.raw_syscall_fileless_net" => {
                aliases.insert("ASM_DIRECT_SYSCALL_SEQUENCE".to_string());
                aliases.insert("STATIC_CAP_MEMEXEC".to_string());
                aliases.insert("CAP_COMBO_FILELESS_EXEC".to_string());
                aliases.insert("CAP_COMBO_FILELESS_C2".to_string());
                aliases.insert("SYSCALL_COMBO_CAP_COMBO_FILELESS_C2".to_string());
            }
            "elf.raw_syscall_injection"
            | "elf.raw_syscall_net_shell"
            | "elf.raw_syscall_kernel_implant"
            | "elf.raw_syscall_container_escape" => {
                aliases.insert("ASM_DIRECT_SYSCALL_SEQUENCE".to_string());
            }
            "elf.in_memory_exec_loader" => {
                aliases.insert("STATIC_CAP_MEMEXEC".to_string());
            }
            "elf.rtld_next_interposition" => {
                aliases.insert("ELF_RTLD_NEXT_HOOK_PATTERN".to_string());
                aliases.insert("ELF_INTERPOSITION_HOOK_LIB".to_string());
            }
            "elf.exec_stack_rwx" => {
                aliases.insert("ELF_EXEC_STACK_OR_RELRO_DOWNGRADE".to_string());
                aliases.insert("ELF_EXEC_STACK".to_string());
            }
            "elf.dynamic_linker_hijack_and_execstack" => {
                aliases.insert("ELF_EXEC_STACK_OR_RELRO_DOWNGRADE".to_string());
                aliases.insert("ELF_EXEC_STACK".to_string());
                aliases.insert("ELF_DT_AUDIT_HIJACK".to_string());
            }
            _ => {}
        }
    }
    aliases
}

/// Map a raw `hearth-probe` coverage gap string to canonical Guardian gap code(s).
pub fn map_probe_gap_code(raw_gap: &str) -> (&'static str, Vec<&'static str>) {
    if raw_gap.starts_with("elf:malformed_header") {
        ("RESILIENCE_ELF_MALFORMED_HEADER", vec!["ELF_MALFORMED_HEADER"])
    } else if raw_gap.contains("ratio_exceeded") {
        ("RESILIENCE_DECOMPRESSION_BOMB", vec!["GAP_DEOBF_RATIO_CAP"])
    } else if raw_gap.contains("max_depth_reached") {
        ("GAP_DEOBF_MAX_DEPTH", vec![])
    } else if raw_gap.contains("member_size_capped") {
        ("GAP_ARCHIVE_SIZE_CAP", vec![])
    } else if raw_gap.contains("path_traversal") {
        ("ARCHIVE_PATH_TRAVERSAL_REJECTED", vec![])
    } else {
        ("HEARTHPROBE_COVERAGE_GAP", vec![])
    }
}

/// Attempt single-byte XOR recovery of a compact ELF (`\x7fELF` magic) if raw bytes are
/// XOR-obfuscated (closing `SEAM-01` for compact OMAGIC ELFs where byte distribution is small).
fn try_single_byte_xor_elf(blob: &[u8]) -> Option<(u8, Vec<u8>)> {
    if blob.len() < 52 || blob.starts_with(ELF_MAGIC) {
        return None;
    }
    let b0 = *blob.first()?;
    let key = b0 ^ 0x7F;
    if key == 0 {
        return None;
    }
    let b1 = *blob.get(1)? ^ key;
    let b2 = *blob.get(2)? ^ key;
    let b3 = *blob.get(3)? ^ key;
    if [b1, b2, b3] != [b'E', b'L', b'F'] {
        return None;
    }
    let ei_class = *blob.get(4)? ^ key;
    let ei_data = *blob.get(5)? ^ key;
    if !matches!(ei_class, 1 | 2) || !matches!(ei_data, 1 | 2) {
        return None;
    }
    let decoded: Vec<u8> = blob.iter().map(|&b| b ^ key).collect();
    Some((key, decoded))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn escalate_carved_payloads(
    carved: &[CarvedPayload],
    probe: &ProbeEngine,
    queue: &mut PrioritizedFindingQueue,
) -> Vec<CarvedEscalationRecord> {
    let mut escalations = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();

    for payload in carved {
        if escalations.len() >= MAX_CARVED_PAYLOADS {
            queue.add_gap(
                "GUARDIAN_CARVE_CAP_REACHED",
                "raw://carve_escalations",
                format!("Raw-carved payload escalation cap ({MAX_CARVED_PAYLOADS}) reached"),
                Map::from_iter([("cap".to_string(), json!(MAX_CARVED_PAYLOADS))]),
                Some("stage1:carve_cap"),
            );
            break;
        }

        let trimmed = match payload.source {
            CarvedSource::Ext4SuspiciousXattr => payload.bytes.as_slice(),
            _ => trim_raw_carved_blob(&payload.bytes),
        };
        if trimmed.len() < 4 {
            continue;
        }

        let vpath = format_virtual_path(payload);
        let blob_sha = sha256_hex(trimmed);
        if !seen.insert((vpath.clone(), blob_sha.clone())) {
            continue;
        }

        let source_kind = source_kind_str(payload.source);
        let mut detailed = probe.scan_bytes_detailed(&vpath, trimmed);
        let mut pc = inspect_blob_pillar_c(trimmed, &vpath);
        let mut aliases = map_probe_signals_to_aliases(&detailed);
        let mut xor_decoded_key: Option<u8> = None;

        // SEAM-01 fallback/enrichment: if carved bytes are single-byte XOR-obfuscated ELF,
        // ensure both XOR recovery AND decrypted ELF syscall/Pillar-C inspection fire!
        if let Some((xkey, decoded_elf)) = try_single_byte_xor_elf(trimmed) {
            xor_decoded_key = Some(xkey);
            aliases.insert("DEOBF_XOR_DECODED".to_string());
            aliases.insert("DEOBF_CRYPT_DECODED".to_string());
            let dec_detailed = probe.scan_bytes_detailed(&format!("{vpath}#xor_0x{xkey:02x}"), &decoded_elf);
            for a in map_probe_signals_to_aliases(&dec_detailed) {
                aliases.insert(a);
            }
            if dec_detailed.verdict.score > detailed.verdict.score {
                for s in dec_detailed.signals {
                    if !detailed.signals.iter().any(|x| x.code == s.code) {
                        detailed.signals.push(s);
                    }
                }
                detailed.verdict.detected |= dec_detailed.verdict.detected;
                detailed.verdict.tier = detailed.verdict.tier.max(dec_detailed.verdict.tier);
                detailed.verdict.score = detailed.verdict.score.max(dec_detailed.verdict.score);
                if detailed.verdict.top_signal.is_empty() {
                    detailed.verdict.top_signal = dec_detailed.verdict.top_signal;
                }
            }
            if pc.kind.is_none() {
                let dec_pc = inspect_blob_pillar_c(&decoded_elf, &format!("{vpath}#xor_0x{xkey:02x}"));
                if dec_pc.kind.is_some() {
                    pc = dec_pc;
                }
            }
        }

        let is_raw_elf = trimmed.starts_with(ELF_MAGIC) || xor_decoded_key.is_some();
        let elf_prov = if trimmed.starts_with(ELF_MAGIC) {
            Some(inspect_elf_provenance(trimmed))
        } else {
            None
        };

        let pc_verdict_str = pc
            .report
            .as_ref()
            .map_or("CLEAN", |r| match r.verdict {
                KfVerdict::Clean => "CLEAN",
                KfVerdict::Suspicious => "SUSPICIOUS",
                KfVerdict::HighRisk => "HIGH_RISK",
                KfVerdict::CriticalCompromise => "CRITICAL_COMPROMISE",
                KfVerdict::IncompleteGap => "INCOMPLETE_GAP",
            })
            .to_string();

        let pc_is_crit = pc
            .report
            .as_ref()
            .is_some_and(|r| r.verdict == KfVerdict::CriticalCompromise);
        let pc_is_high = pc
            .report
            .as_ref()
            .is_some_and(|r| matches!(r.verdict, KfVerdict::CriticalCompromise | KfVerdict::HighRisk));

        let is_crit = detailed.verdict.tier >= 3
            || pc_is_crit
            || pc.kind.is_some()
            || is_raw_elf
            || aliases.contains("ASM_DIRECT_SYSCALL_SEQUENCE")
            || aliases.contains("STATIC_CAP_MEMEXEC");
        let is_high = is_crit
            || detailed.verdict.tier >= 2
            || pc_is_high
            || xor_decoded_key.is_some()
            || detailed.verdict.detected;
        let is_med = is_high
            || detailed.verdict.tier >= 1
            || matches!(
                payload.source,
                CarvedSource::Ext4OrphanInode
                    | CarvedSource::Ext4DetachedInode
                    | CarvedSource::Ext4DirentSlackTarget
            );

        let sig_codes: Vec<String> = detailed.signals.iter().map(|s| s.code.clone()).collect();
        let summary = format!(
            "Carved {source_kind} at {vpath} ({}B, sha256={}) analyzed by HearthProbe (tier={}, score={:.2}, top='{}') & PillarC={pc_verdict_str}{}",
            trimmed.len(),
            blob_sha.get(..16).unwrap_or(&blob_sha),
            detailed.verdict.tier,
            detailed.verdict.score,
            detailed.verdict.top_signal,
            xor_decoded_key.map_or_else(String::new, |k| format!(" [XOR 0x{k:02x} decoded ELF]"))
        );

        escalations.push(CarvedEscalationRecord {
            source_kind: source_kind.to_string(),
            virtual_path: vpath.clone(),
            sha256: blob_sha.clone(),
            size_bytes: trimmed.len(),
            probe_detected: detailed.verdict.detected,
            probe_tier: detailed.verdict.tier,
            probe_score: detailed.verdict.score,
            probe_top_signal: detailed.verdict.top_signal.clone(),
            probe_signals: sig_codes.clone(),
            pillar_c_kind: pc.kind.map(str::to_string),
            pillar_c_verdict: pc_verdict_str.clone(),
            summary: summary.clone(),
        });

        if is_med {
            let sev = if is_crit {
                SeverityTier::CriticalCompromise
            } else if is_high {
                SeverityTier::HighRisk
            } else {
                SeverityTier::MediumSuspicious
            };

            aliases.insert("RAW_CARVED_PAYLOAD_ESCALATION".to_string());
            match payload.source {
                CarvedSource::Ext4SuspiciousXattr => {
                    aliases.insert("RAW_CARVED_XATTR_IMPLANT".to_string());
                }
                CarvedSource::Ext4FileTailSlack => {
                    aliases.insert("RAW_CARVED_TAIL_SLACK_IMPLANT".to_string());
                }
                CarvedSource::Ext4OrphanInode
                | CarvedSource::Ext4DetachedInode
                | CarvedSource::Ext4DirentSlackTarget
                    if is_raw_elf || detailed.verdict.detected =>
                {
                    aliases.insert("CV_ORPHAN_INODE_EXEC".to_string());
                }
                _ => {}
            }
            if let Some(kind) = pc.kind {
                if kind == "ebpf" || kind == "embedded_ebpf" {
                    aliases.insert("RAW_CARVED_EBPF_IMPLANT".to_string());
                } else if kind == "lkm" {
                    aliases.insert("RAW_CARVED_LKM_IMPLANT".to_string());
                }
            }

            let mut ev = Map::new();
            ev.insert("source_kind".to_string(), Value::String(source_kind.to_string()));
            ev.insert("sha256".to_string(), Value::String(blob_sha.clone()));
            ev.insert("size_bytes".to_string(), json!(trimmed.len()));
            ev.insert("probe_tier".to_string(), json!(detailed.verdict.tier));
            ev.insert("probe_score".to_string(), json!(detailed.verdict.score));
            ev.insert("probe_top_signal".to_string(), Value::String(detailed.verdict.top_signal.clone()));
            ev.insert("probe_signals".to_string(), json!(sig_codes));
            ev.insert("is_static".to_string(), json!(is_raw_elf));
            if let Some(xk) = xor_decoded_key {
                ev.insert("xor_key_hex".to_string(), Value::String(format!("0x{xk:02x}")));
            }
            if let Some(ep) = &elf_prov {
                ev.insert("elf_e_machine".to_string(), json!(ep.e_machine));
                ev.insert("elf_anomalies".to_string(), json!(ep.anomalies));
            }
            if let Some(rep) = &pc.report {
                ev.insert("pillar_c_kind".to_string(), json!(pc.kind));
                ev.insert("pillar_c_verdict".to_string(), Value::String(pc_verdict_str.clone()));
                ev.insert("pillar_c_indicators".to_string(), json!(rep.indicators));
            }

            let alias_vec: Vec<String> = aliases.into_iter().collect();
            let alias_refs: Vec<&str> = alias_vec.iter().map(String::as_str).collect();
            let dkey = format!("carved_esc:{vpath}:{blob_sha}");
            queue.add(
                "RAW_CARVED_PAYLOAD_ESCALATION",
                sev,
                "carved_payload",
                &vpath,
                summary,
                ev,
                &alias_refs,
                Some(&dkey),
            );
        }

        // Propagate any Pillar C findings & gaps from the carved blob.
        if let Some(rep) = pc.report {
            for pf in rep.findings {
                let mut ev = match pf.evidence {
                    Value::Object(m) => m,
                    other => {
                        let mut m = Map::new();
                        m.insert("detail".to_string(), other);
                        m
                    }
                };
                ev.insert("carved_sha256".to_string(), Value::String(blob_sha.clone()));
                let alias_refs: Vec<&str> = pf.aliases.iter().map(String::as_str).collect();
                let dkey = format!("carved_pc:{}:{vpath}:{blob_sha}", pf.code);
                queue.add(
                    &pf.code,
                    map_kf_severity(pf.severity),
                    "carved_kernel_ebpf",
                    &vpath,
                    format!("[Carved {source_kind}] {}", pf.summary),
                    ev,
                    &alias_refs,
                    Some(&dkey),
                );
            }
            for pg in rep.gaps {
                let ev = match pg.evidence {
                    Value::Object(m) => m,
                    other => {
                        let mut m = Map::new();
                        m.insert("detail".to_string(), other);
                        m
                    }
                };
                queue.add_gap(
                    &pg.code,
                    &vpath,
                    format!("[Carved {source_kind}] {}", pg.summary),
                    ev,
                    None,
                );
            }
        }

        for raw_gap in &detailed.verdict.coverage_gaps {
            let (gcode, galiases) = map_probe_gap_code(raw_gap);
            let mut ev = Map::new();
            ev.insert("raw_gap".to_string(), Value::String(raw_gap.clone()));
            ev.insert("sha256".to_string(), Value::String(blob_sha.clone()));
            queue.add(
                gcode,
                SeverityTier::GapIncomplete,
                "coverage_gap",
                &vpath,
                format!("[Carved {source_kind}] HearthProbe coverage gap: {raw_gap}"),
                ev,
                &galiases,
                None,
            );
        }
    }

    escalations.sort_by(|a, b| {
        a.virtual_path
            .cmp(&b.virtual_path)
            .then_with(|| a.sha256.cmp(&b.sha256))
    });
    escalations
}
