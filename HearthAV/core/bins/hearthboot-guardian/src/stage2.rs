// SPDX-License-Identifier: GPL-2.0-only
//! Stage 2: Zero-Mount In-Memory Raw Ext4 & FAT32 ESP Extraction +
//! Stage 2A (`hearth-kernel-forensics`: Initramfs + LKM + eBPF + `SEAM-02`) +
//! Stage 2B (`hearth-provenance`: `DpkgOracle::from_memory` + ELF Notes) +
//! Stage 2C (`hearth-probe`: Deep File/XOR/Polyglot/Syscall/Bomb Engine).

use crate::stage1::{map_kf_severity, map_probe_gap_code, map_probe_signals_to_aliases};
use hearth_crossview::{
    canonicalize_path, is_tier_a_path, offline_view_from_ext4_snapshot, parse_raw_dpkg_maps,
    sanitize_str, OfflineView, PkgView, PrioritizedFindingQueue, SeverityTier,
};
use hearth_kernel_forensics::types::{MAX_LKM_DECOMPRESSED_BYTES, MAX_RATIO};
use hearth_kernel_forensics::{
    analyze_ebpf_bytes, analyze_initramfs_bytes, analyze_lkm_bytes, carve_embedded_ebpf_bytes,
    decompress_single_blob, is_ko_extension, sha256_hex as kf_sha256_hex, strip_ko_extension,
    ForensicReport,
};
use hearth_probe::ProbeEngine;
use hearth_provenance::{
    inspect_elf_provenance, md5_hex, DpkgOracle, ProvenanceVerdict,
    ANOMALY_ELF_MALFORMED_HEADER,
};
use hearth_rawfs::bootcfg::extract_initrd_references;
use hearth_rawfs::ext4::Ext4Volume;
use hearth_rawfs::fat32::Fat32Volume;
use hearth_rawfs::gpt::discover_partition_slices;
use hearth_rawfs::reader::{read_u32_le, PartitionSlice, RawImageReader};
use hearth_rawfs::types::{Ext4Snapshot, ScanContext};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, OnceLock};

pub const MAX_SINGLE_FILE_EXTRACT_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_TOTAL_EXTRACT_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_HEARTHPROBE_TARGETS: usize = 2048;
pub const MAX_PERSISTENCE_MEM_FILE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_PERSISTENCE_MEM_TOTAL_BYTES: usize = 64 * 1024 * 1024;

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ET_REL: u16 = 1;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const EM_BPF: u16 = 247;

const EBPF_CARVE_PREFIXES: &[&str] = &[
    "/usr/libexec/",
    "/usr/sbin/",
    "/usr/bin/",
    "/sbin/",
    "/bin/",
    "/usr/local/",
    "/var/cache/",
    "/opt/",
    "/etc/",
];

const PERSISTENCE_PROBE_PREFIXES: &[&str] = &[
    "/etc/ld.so.preload",
    "/etc/systemd/",
    "/usr/lib/systemd/system/",
    "/lib/systemd/system/",
    "/etc/cron",
    "/var/spool/cron/",
    "/etc/pam.d/",
    "/etc/sudoers",
    "/etc/apt/apt.conf.d/",
    "/etc/udev/rules.d/",
    "/etc/update-motd.d/",
    "/etc/NetworkManager/dispatcher.d/",
    "/etc/profile",
    "/etc/init.d/",
    "/etc/rc.local",
    "/etc/ssh/",
    "/etc/modules-load.d/",
    "/usr/local/lib/python",
    "/opt/",
    "/var/cache/",
];

const PERSISTENCE_MEM_PREFIXES: &[&str] = &[
    "/etc/",
    "/lib/systemd/",
    "/usr/lib/systemd/",
    "/lib/udev/",
    "/usr/lib/udev/",
    "/lib/modules-load.d/",
    "/usr/lib/modules-load.d/",
    "/run/modules-load.d/",
    "/usr/local/lib/python",
    "/usr/lib/python",
    "/var/spool/cron/",
    "/boot/",
    "/var/tmp/",
    "/tmp/",
    "/lib/x86_64-linux-gnu/security/",
    "/usr/lib/x86_64-linux-gnu/security/",
    "/lib/aarch64-linux-gnu/security/",
    "/usr/lib/aarch64-linux-gnu/security/",
    "/lib/security/",
    "/usr/lib/security/",
    "/lib64/security/",
    "/usr/lib64/security/",
];

const SCRIPT_AND_ARCHIVE_EXTS: &[&str] = &[
    ".sh", ".bash", ".zsh", ".dash", ".py", ".pyc", ".pl", ".rb", ".lua", ".luac", ".js", ".mjs",
    ".awk", ".php", ".wasm", ".pth", ".so", ".elf", ".bin", ".out", ".zip", ".jar", ".whl", ".gz",
    ".tgz", ".xz", ".zst", ".bz2", ".png", ".jpg", ".jpeg", ".pdf", ".service", ".timer", ".conf",
    ".rules", ".b64", ".base64", ".hex", ".enc",
];

/// Reference from a persistence configuration file to an on-disk raw ext4 target (`SEAM-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceTargetRef {
    pub source_path: String,
    pub vector: String,
    pub directive: String,
}

/// Summary of a finding detected on a specific raw ext4 path (used for `SEAM-03` chaining).
#[derive(Debug, Clone)]
pub struct TargetFindingRecord {
    pub code: String,
    pub severity: SeverityTier,
    pub source: &'static str,
    pub sha256: Option<String>,
    pub signals: Vec<String>,
}

/// Quantitative telemetry for Stage 2.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Stage2Stats {
    pub root_partition: Option<String>,
    pub separate_boot_partition: Option<String>,
    pub usrmerge: bool,
    pub dirty_journal: bool,
    pub ext4_entries_walked: usize,
    pub regular_files_indexed: usize,
    pub unique_inodes_cached: usize,
    pub hardlinks_deduped: usize,
    pub total_ext4_bytes_read: usize,
    pub dpkg_pkg_entries: usize,
    pub pillar_c_initramfs_scanned: usize,
    pub pillar_c_esp_initrds_scanned: usize,
    pub pillar_c_lkms_scanned: usize,
    pub pillar_c_ebpf_standalone_scanned: usize,
    pub pillar_c_ebpf_carve_scanned: usize,
    pub hearthprobe_deep_scanned: usize,
    pub hearthprobe_tier0_fastpath_skipped: usize,
    pub hearthprobe_findings_emitted: usize,
}

/// Machine-readable Stage 2 summary emitted into the Guardian report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stage2Summary {
    pub status: String,
    pub dpkg_db_loaded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inferred_kernel_release: Option<String>,
    pub stats: Stage2Stats,
}

/// In-memory handoff state produced by Stage 2 for Stages 3 and 4.
pub struct Stage2Artifacts {
    pub summary: Stage2Summary,
    pub v_off: Option<OfflineView>,
    pub v_pkg: PkgView,
    pub dpkg_oracle: Option<DpkgOracle>,
    pub mem_files: BTreeMap<String, Vec<u8>>,
    pub mem_symlinks: BTreeMap<String, String>,
    pub mem_modes: BTreeMap<String, u32>,
    pub separate_boot_present: bool,
    pub persistence_refs: BTreeMap<String, Vec<PersistenceTargetRef>>,
    pub target_findings_by_path: BTreeMap<String, Vec<TargetFindingRecord>>,
}

struct CachedInode {
    bytes: Option<Arc<Vec<u8>>>,
    sha256: Option<String>,
    md5: Option<String>,
    size: u64,
    mode: u16,
}

struct ExtractedExt4 {
    label: String,
    snapshot: Ext4Snapshot,
    dirty_journal: bool,
    usrmerge: bool,
    inode_cache: HashMap<u32, CachedInode>,
    path_to_ino: BTreeMap<String, u32>,
    symlinks: BTreeMap<String, String>,
    modes: BTreeMap<String, u32>,
    dpkg_status_bytes: Option<Vec<u8>>,
    dpkg_diversions_bytes: Option<Vec<u8>>,
    dpkg_list_raw: BTreeMap<String, Vec<u8>>,
    dpkg_md5_raw: BTreeMap<String, Vec<u8>>,
    embedded_snapshot_bytes: Option<Vec<u8>>,
    hardlinks_deduped: usize,
    total_read_bytes: usize,
}

/// Execute Stage 2 completely in memory (zero mounts, zero temp files, zero disk writes).
pub fn execute_stage2(
    disk_path: &Path,
    expected_release: Option<&str>,
    probe: &ProbeEngine,
    queue: &mut PrioritizedFindingQueue,
) -> Stage2Artifacts {
    let Ok(reader) = RawImageReader::open(disk_path) else {
        return empty_stage2("SKIPPED_IO_ERROR");
    };
    let slices = discover_partition_slices(&reader);

    // 1. Discover ESP-hosted initrds AND GRUB/systemd-boot initrd references (SEAM-02)
    let mut esp_initrd_blobs: Vec<(String, Vec<u8>)> = Vec::new();
    let mut ext4_extra_initrd_paths: BTreeSet<String> = BTreeSet::new();
    for (label, fs_kind, base_off, size_bytes) in &slices {
        if *fs_kind != "fat32" {
            continue;
        }
        let pslice = PartitionSlice::new(&reader, *base_off, *size_bytes, label.clone());
        if let Ok(mut fat) = Fat32Volume::open(pslice, label) {
            let files = fat.list_files();
            for f in &files {
                if f.is_dir || f.size == 0 || f.size > 256 * 1024 {
                    continue;
                }
                let lp = f.path.to_ascii_lowercase();
                let base = lp.rsplit('/').next().unwrap_or("");
                let is_cfg = base == "grub.cfg"
                    || (lp.contains("/loader/entries/") && base.ends_with(".conf"));
                if is_cfg {
                    if let Some(cfg_bytes) = fat.read_file_bytes(&f.path, 256 * 1024) {
                        for ref_p in extract_initrd_references(&cfg_bytes) {
                            let norm = normalize_posix_path(&ref_p);
                            if norm.len() > 1 && norm.starts_with('/') {
                                ext4_extra_initrd_paths.insert(norm);
                            }
                        }
                    }
                }
            }
            esp_initrd_blobs.extend(fat.find_esp_initrds(MAX_SINGLE_FILE_EXTRACT_BYTES));
        }
    }

    // 2. Discover & snapshot all ext4 partitions
    let mut ext4_vols: Vec<(String, u64, u64, Ext4Snapshot, bool)> = Vec::new();
    for (label, fs_kind, base_off, size_bytes) in &slices {
        if *fs_kind != "ext4" {
            continue;
        }
        let pslice = PartitionSlice::new(&reader, *base_off, *size_bytes, label.clone());
        let sb_probe = pslice.pread(1024, 128);
        let dirty_journal =
            read_u32_le(&sb_probe, 0x60).is_some_and(|flags| (flags & 0x0004) != 0);
        let mut vol = Ext4Volume::new(pslice, label);
        if let Some(snap) = vol.build_snapshot(MAX_SINGLE_FILE_EXTRACT_BYTES) {
            ext4_vols.push((label.clone(), *base_off, *size_bytes, snap, dirty_journal));
        }
    }

    if ext4_vols.is_empty() {
        let non_esp: Vec<String> = slices
            .iter()
            .filter(|(_, kind, _, _)| *kind != "fat32" && *kind != "swap")
            .map(|(lbl, kind, _, _)| format!("{lbl}:{kind}"))
            .collect();
        if !non_esp.is_empty() {
            let mut ev = Map::new();
            ev.insert(
                "uninspected_partitions".to_string(),
                Value::Array(non_esp.iter().cloned().map(Value::String).collect()),
            );
            queue.add_gap(
                "GUARDIAN_NO_EXT4_ROOTFS",
                &disk_path.to_string_lossy(),
                format!(
                    "No inspectable ext4 root filesystem found; skipped non-ext4/encrypted partitions ({})",
                    non_esp.join(", ")
                ),
                ev,
                Some("stage2:no_ext4_rootfs"),
            );
        }
        return empty_stage2("SKIPPED_NO_EXT4");
    }

    let (root_idx, boot_idx) = select_root_and_boot_ext4(&ext4_vols);
    let Some(root_tuple) = ext4_vols.get(root_idx) else {
        return empty_stage2("SKIPPED_NO_EXT4");
    };
    let root_ext = extract_ext4_in_memory(
        &reader,
        &root_tuple.0,
        root_tuple.1,
        root_tuple.2,
        root_tuple.3.clone(),
        root_tuple.4,
        queue,
    );
    let boot_ext = boot_idx.and_then(|bi| {
        ext4_vols.get(bi).map(|bt| {
            extract_ext4_in_memory(
                &reader,
                &bt.0,
                bt.1,
                bt.2,
                bt.3.clone(),
                bt.4,
                queue,
            )
        })
    });

    // 3. Build DpkgOracle::from_memory_with_options & PkgView (V_pkg)
    let dpkg_oracle = build_dpkg_oracle_in_memory(&root_ext, queue);
    let v_pkg = parse_raw_dpkg_maps(
        &root_ext.dpkg_md5_raw,
        &root_ext.dpkg_list_raw,
        root_ext.usrmerge,
    );

    // 4. Build OfflineView (V_off) directly from Ext4Snapshot + computed MD5s + dpkg_pkg_view
    let mut v_off = offline_view_from_ext4_snapshot(&root_ext.snapshot);
    v_off.dirty_journal |= root_ext.dirty_journal;
    v_off.usrmerge = root_ext.usrmerge;
    v_off.dpkg_pkg_view = v_pkg.clone();
    v_off.embedded_live_snapshot_bytes = root_ext.embedded_snapshot_bytes.clone();
    for (fpath, &ino) in &root_ext.path_to_ino {
        if let Some(cached) = root_ext.inode_cache.get(&ino) {
            if let Some(rec) = v_off.files.get_mut(fpath) {
                rec.md5 = cached.md5.clone();
            }
        }
    }

    // 5. Build rootfs_modules SHA-256 map (decompressed .ko* bytes) for initramfs cross-verification (SEAM-02)
    let rootfs_modules = build_rootfs_modules_map(&root_ext);
    let inferred_rel = expected_release
        .map(str::to_string)
        .or_else(|| infer_expected_kernel_release(&root_ext.path_to_ino));

    // 6. Extract persistence-referenced target paths for SEAM-03 & APT04-B2 chaining
    let persistence_refs = extract_persistence_referenced_paths(&root_ext);
    let mut target_findings_by_path: BTreeMap<String, Vec<TargetFindingRecord>> = BTreeMap::new();

    // 7. Stage 2A — Pillar C (hearth-kernel-forensics): Initramfs + ESP initrds + LKM + eBPF
    let mut stats = Stage2Stats {
        root_partition: Some(root_ext.label.clone()),
        separate_boot_partition: boot_ext.as_ref().map(|b| b.label.clone()),
        usrmerge: root_ext.usrmerge,
        dirty_journal: root_ext.dirty_journal,
        ext4_entries_walked: root_ext.snapshot.files.len(),
        regular_files_indexed: root_ext.path_to_ino.len(),
        unique_inodes_cached: root_ext.inode_cache.len(),
        hardlinks_deduped: root_ext.hardlinks_deduped,
        total_ext4_bytes_read: root_ext.total_read_bytes,
        dpkg_pkg_entries: v_pkg.len(),
        ..Stage2Stats::default()
    };

    let mut pillar_c_scanned_inodes: HashSet<(&'static str, String, u32)> = HashSet::new();
    let mut scanned_initrd_paths: BTreeSet<String> = BTreeSet::new();

    run_pillar_c_on_volume(
        &root_ext,
        false,
        &rootfs_modules,
        inferred_rel.as_deref(),
        &ext4_extra_initrd_paths,
        &persistence_refs,
        &mut pillar_c_scanned_inodes,
        &mut scanned_initrd_paths,
        &mut stats,
        queue,
        &mut target_findings_by_path,
    );
    if let Some(bext) = &boot_ext {
        run_pillar_c_on_volume(
            bext,
            true,
            &rootfs_modules,
            inferred_rel.as_deref(),
            &ext4_extra_initrd_paths,
            &persistence_refs,
            &mut pillar_c_scanned_inodes,
            &mut scanned_initrd_paths,
            &mut stats,
            queue,
            &mut target_findings_by_path,
        );
    }

    // SEAM-02 Closure: Cross-verify FAT32 ESP-hosted initramfs images against raw ext4 /lib/modules/!
    for (esp_path, esp_blob) in &esp_initrd_blobs {
        stats.pillar_c_initramfs_scanned += 1;
        stats.pillar_c_esp_initrds_scanned += 1;
        let esp_disp = format!("esp:{esp_path}");
        let init_rep = analyze_initramfs_bytes(
            esp_blob,
            &esp_disp,
            Some(&rootfs_modules),
            inferred_rel.as_deref(),
            None,
        );
        route_kf_report(&init_rep, &esp_disp, queue, &mut target_findings_by_path);
    }

    // 8. Stage 2B + 2C — hearth-provenance + hearth-probe across extracted root ext4 files
    let mut hp_scanned_inodes: HashSet<u32> = HashSet::new();

    for (full_path, &ino) in &root_ext.path_to_ino {
        if full_path.starts_with("/var/lib/dpkg/") {
            continue;
        }
        let low = full_path.to_ascii_lowercase();
        let base_low = low.rsplit('/').next().unwrap_or("");
        if (low.starts_with("/boot/")
            && (base_low.starts_with("initrd") || base_low.starts_with("initramfs")))
            || scanned_initrd_paths.contains(full_path)
        {
            continue;
        }

        let Some(cached) = root_ext.inode_cache.get(&ino) else {
            continue;
        };
        let Some(blob_arc) = &cached.bytes else {
            continue;
        };
        let blob: &[u8] = blob_arc.as_slice();
        let fmode = u32::from(cached.mode);
        let rel_path = full_path.trim_start_matches('/');

        // Tier 0 dpkg provenance classification
        let prov_rep = dpkg_oracle.as_ref().map(|o| o.classify_detailed(rel_path, blob));
        let is_verified_clean = prov_rep.as_ref().is_some_and(|pr| {
            matches!(pr.verdict, ProvenanceVerdict::VerifiedPkg { .. })
                && pr.anomalies.is_empty()
                && pr.elf.as_ref().is_none_or(|e| e.anomalies.is_empty())
        });
        let is_tampered_or_ghost = prov_rep.as_ref().is_some_and(|pr| {
            matches!(
                pr.verdict,
                ProvenanceVerdict::TamperedPkg { .. }
                    | ProvenanceVerdict::GhostSysBin { .. }
                    | ProvenanceVerdict::MissingChecksums { .. }
            )
        });
        let is_persistence_target =
            persistence_refs.contains_key(full_path) && !is_verified_clean;

        let should_probe = is_persistence_target
            || is_tampered_or_ghost
            || prov_rep.as_ref().is_some_and(|pr| {
                !pr.anomalies.is_empty()
                    || pr.elf.as_ref().is_some_and(|e| !e.anomalies.is_empty())
            })
            || should_deep_probe_file(full_path, blob, fmode, is_verified_clean);

        if !should_probe {
            stats.hearthprobe_tier0_fastpath_skipped += 1;
            continue;
        }

        // Inode deduplication for hardlinks
        if hp_scanned_inodes.contains(&ino) && !is_tampered_or_ghost {
            continue;
        }
        hp_scanned_inodes.insert(ino);

        // Emit explicit Tier 0 dpkg provenance findings first (always, even if probe cap hit!)
        if let Some(pr) = &prov_rep {
            emit_provenance_findings(
                full_path,
                pr,
                cached.sha256.as_deref(),
                queue,
                &mut target_findings_by_path,
            );
        } else if blob.starts_with(ELF_MAGIC) {
            let elf_p = inspect_elf_provenance(blob);
            emit_elf_provenance_anomalies(
                full_path,
                &elf_p.anomalies,
                cached.sha256.as_deref(),
                queue,
                &mut target_findings_by_path,
            );
        }

        if stats.hearthprobe_deep_scanned >= MAX_HEARTHPROBE_TARGETS {
            queue.add_gap(
                "GUARDIAN_HEARTHPROBE_TARGET_CAP_REACHED",
                full_path,
                format!("Stage 2 HearthProbe deep-scan cap ({MAX_HEARTHPROBE_TARGETS} files) reached"),
                Map::from_iter([("cap".to_string(), json!(MAX_HEARTHPROBE_TARGETS))]),
                Some("stage2:hp_cap"),
            );
            continue;
        }

        stats.hearthprobe_deep_scanned += 1;
        let detailed = probe.scan_bytes_detailed(full_path, blob);

        // Also check embedded EM_BPF on any unpackaged/tampered ELF outside standard prefixes
        if blob.len() >= 20
            && blob.starts_with(ELF_MAGIC)
            && !pillar_c_scanned_inodes.contains(&("ebpf_carve", root_ext.label.clone(), ino))
        {
            let ei_class = blob.get(4).copied().unwrap_or(0);
            let ei_data = blob.get(5).copied().unwrap_or(0);
            if matches!(ei_class, 1 | 2) && matches!(ei_data, 1 | 2) {
                let is_le = ei_data == 1;
                let e_type = read_u16_le_or_be(blob, 16, is_le).unwrap_or(0);
                let e_machine = read_u16_le_or_be(blob, 18, is_le).unwrap_or(0);
                if (e_type == ET_EXEC || e_type == ET_DYN) && e_machine != EM_BPF {
                    pillar_c_scanned_inodes.insert(("ebpf_carve", root_ext.label.clone(), ino));
                    stats.pillar_c_ebpf_carve_scanned += 1;
                    let carve_rep = carve_embedded_ebpf_bytes(blob, rel_path);
                    if !carve_rep.findings.is_empty() || !carve_rep.gaps.is_empty() {
                        route_kf_report(&carve_rep, full_path, queue, &mut target_findings_by_path);
                    }
                }
            }
        }

        // Route HearthProbe coverage gaps (e.g. malformed ELF, gzip bomb!)
        for raw_gap in &detailed.verdict.coverage_gaps {
            let (gcode, galiases) = map_probe_gap_code(raw_gap);
            let mut ev = Map::new();
            ev.insert("raw_gap".to_string(), Value::String(raw_gap.clone()));
            ev.insert("size_bytes".to_string(), json!(cached.size));
            if let Some(sha) = &cached.sha256 {
                ev.insert("sha256".to_string(), Value::String(sha.clone()));
            }
            let dkey = format!("hp_gap:{gcode}:{full_path}");
            queue.add(
                gcode,
                SeverityTier::GapIncomplete,
                "coverage_gap",
                full_path,
                format!("HearthProbe coverage gap ({raw_gap}) on {full_path}"),
                ev,
                &galiases,
                Some(&dkey),
            );
        }

        // Route HearthProbe detection verdict & all matched signals
        if detailed.verdict.detected {
            stats.hearthprobe_findings_emitted += 1;
            let sev = match detailed.verdict.tier {
                4 => SeverityTier::CriticalCompromise,
                3 => SeverityTier::HighRisk,
                2 => SeverityTier::MediumSuspicious,
                _ => SeverityTier::LowReview,
            };
            let mut aliases = map_probe_signals_to_aliases(&detailed);
            let sig_codes: Vec<String> = detailed.signals.iter().map(|s| s.code.clone()).collect();

            // Choose primary code for crisp kill-chain correlation
            let primary_code = if aliases.contains("ASM_DIRECT_SYSCALL_SEQUENCE")
                || aliases.contains("STATIC_CAP_MEMEXEC")
            {
                "HEARTHPROBE_DIRECT_SYSCALL_IMPLANT"
            } else if aliases.contains("POLYGLOT_PNG_ZIP_OVERLAY") {
                "POLYGLOT_PNG_ZIP_OVERLAY"
            } else if aliases.contains("ELF_RTLD_NEXT_HOOK_PATTERN") {
                "ELF_RTLD_NEXT_HOOK_PATTERN"
            } else if aliases.contains("DEOBF_NESTED_CHAIN_UNWRAPPED")
                || aliases.contains("DEOBF_XOR_DECODED")
            {
                "HEARTHPROBE_OBFUSCATED_PAYLOAD"
            } else if detailed.verdict.tier >= 4 {
                "HEARTHPROBE_CRITICAL_COMPROMISE"
            } else if detailed.verdict.tier == 3 {
                "HEARTHPROBE_HIGH_RISK"
            } else {
                "HEARTHPROBE_SUSPICIOUS"
            };

            if let Some(pr) = &prov_rep {
                for a in &pr.anomalies {
                    aliases.insert(a.clone());
                }
            }
            // Promote to CRITICAL_COMPROMISE if high-impact ELF interposition/direct-syscall/polyglot fired
            let eff_sev = if aliases.contains("ASM_DIRECT_SYSCALL_SEQUENCE")
                || aliases.contains("STATIC_CAP_MEMEXEC")
                || aliases.contains("ELF_RTLD_NEXT_HOOK_PATTERN")
            {
                SeverityTier::CriticalCompromise
            } else {
                sev
            };

            let mut ev = Map::new();
            ev.insert("size_bytes".to_string(), json!(cached.size));
            ev.insert("probe_tier".to_string(), json!(detailed.verdict.tier));
            ev.insert("probe_score".to_string(), json!(detailed.verdict.score));
            ev.insert(
                "probe_top_signal".to_string(),
                Value::String(detailed.verdict.top_signal.clone()),
            );
            ev.insert("probe_signals".to_string(), json!(sig_codes));
            if let Some(sha) = &cached.sha256 {
                ev.insert("sha256".to_string(), Value::String(sha.clone()));
            }
            if let Some(m5) = &cached.md5 {
                ev.insert("md5".to_string(), Value::String(m5.clone()));
            }
            if let Some(pr) = &prov_rep {
                ev.insert(
                    "tier0_class".to_string(),
                    Value::String(pr.verdict.severity_str().to_string()),
                );
            }

            let alias_vec: Vec<String> = aliases.into_iter().collect();
            let alias_refs: Vec<&str> = alias_vec.iter().map(String::as_str).collect();
            let dkey = format!(
                "hp:{}:{}:{}",
                primary_code,
                full_path,
                cached.sha256.as_deref().unwrap_or("")
            );
            queue.add(
                primary_code,
                eff_sev,
                "hearthprobe",
                full_path,
                format!(
                    "HearthProbe T{} (score={:.2}, top='{}') on {full_path}: signals=[{}]",
                    detailed.verdict.tier,
                    detailed.verdict.score,
                    detailed.verdict.top_signal,
                    sig_codes.join(",")
                ),
                ev,
                &alias_refs,
                Some(&dkey),
            );

            target_findings_by_path
                .entry(full_path.clone())
                .or_default()
                .push(TargetFindingRecord {
                    code: primary_code.to_string(),
                    severity: eff_sev,
                    source: "hearthprobe",
                    sha256: cached.sha256.clone(),
                    signals: sig_codes,
                });
        }
    }

    // 9. Build bounded in-memory file map for Stage 4 (`hearth-crossview::scan_persistence_memory_with_options`)
    let mem_files = build_persistence_mem_files(&root_ext, &persistence_refs, queue);

    let summary = Stage2Summary {
        status: "COMPLETED".to_string(),
        dpkg_db_loaded: dpkg_oracle.is_some(),
        inferred_kernel_release: inferred_rel,
        stats,
    };

    Stage2Artifacts {
        summary,
        v_off: Some(v_off),
        v_pkg,
        dpkg_oracle,
        mem_files,
        mem_symlinks: root_ext.symlinks,
        mem_modes: root_ext.modes,
        separate_boot_present: boot_ext.is_some(),
        persistence_refs,
        target_findings_by_path,
    }
}

fn empty_stage2(status: &str) -> Stage2Artifacts {
    Stage2Artifacts {
        summary: Stage2Summary {
            status: status.to_string(),
            dpkg_db_loaded: false,
            inferred_kernel_release: None,
            stats: Stage2Stats::default(),
        },
        v_off: None,
        v_pkg: PkgView::new(),
        dpkg_oracle: None,
        mem_files: BTreeMap::new(),
        mem_symlinks: BTreeMap::new(),
        mem_modes: BTreeMap::new(),
        separate_boot_present: false,
        persistence_refs: BTreeMap::new(),
        target_findings_by_path: BTreeMap::new(),
    }
}

fn select_root_and_boot_ext4(
    vols: &[(String, u64, u64, Ext4Snapshot, bool)],
) -> (usize, Option<usize>) {
    if vols.len() == 1 {
        return (0, None);
    }
    let mut best_root_idx = 0usize;
    let mut best_root_score: (usize, u64) = (0, 0);
    let mut boot_candidates: Vec<usize> = Vec::new();

    for (idx, (_lbl, _off, size, snap, _dirty)) in vols.iter().enumerate() {
        let mut has_etc = false;
        let mut root_hits = 0usize;
        let mut has_boot_markers = false;
        let mut top_seen: HashSet<&str> = HashSet::new();

        for f in &snap.files {
            if let Some(top) = f.path.trim_start_matches('/').split('/').next() {
                if top_seen.insert(top) {
                    if matches!(top, "etc" | "usr" | "var" | "bin" | "lib") {
                        root_hits += 1;
                    }
                    if top == "etc" {
                        has_etc = true;
                    }
                    if top == "grub"
                        || top == "grub2"
                        || top.starts_with("initrd")
                        || top.starts_with("initramfs")
                        || top.starts_with("vmlinuz")
                    {
                        has_boot_markers = true;
                    }
                }
            }
        }
        let sc = (root_hits, *size);
        if sc > best_root_score {
            best_root_score = sc;
            best_root_idx = idx;
        }
        if !has_etc && has_boot_markers {
            boot_candidates.push(idx);
        }
    }

    let boot_idx = boot_candidates.into_iter().find(|&i| i != best_root_idx);
    (best_root_idx, boot_idx)
}

fn extract_ext4_in_memory(
    reader: &RawImageReader,
    label: &str,
    base_off: u64,
    size_bytes: u64,
    snapshot: Ext4Snapshot,
    dirty_journal: bool,
    queue: &mut PrioritizedFindingQueue,
) -> ExtractedExt4 {
    let pslice = PartitionSlice::new(reader, base_off, size_bytes, label.to_string());
    let mut vol = Ext4Volume::new(pslice, label);
    let mut tmp_ctx = ScanContext::new(label, size_bytes);
    let sb_ok = vol.load_superblock(&mut tmp_ctx);

    let mut usrmerge = false;
    let mut inode_cache: HashMap<u32, CachedInode> = HashMap::new();
    let mut path_to_ino: BTreeMap<String, u32> = BTreeMap::new();
    let mut symlinks: BTreeMap<String, String> = BTreeMap::new();
    let mut modes: BTreeMap<String, u32> = BTreeMap::new();
    let mut dpkg_status_bytes: Option<Vec<u8>> = None;
    let mut dpkg_diversions_bytes: Option<Vec<u8>> = None;
    let mut dpkg_list_raw: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut dpkg_md5_raw: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut embedded_snapshot_bytes: Option<Vec<u8>> = None;
    let mut total_read_bytes = 0usize;
    let mut hardlinks_deduped = 0usize;
    let mut budget_exhausted = false;

    for entry in &snapshot.files {
        let mode_u32 = u32::from(entry.mode);
        let ftype = mode_u32 & 0xF000;
        let canon = canonicalize_path(&entry.path, false);
        modes.insert(canon.clone(), mode_u32);

        if ftype == 0xA000 {
            if let Some(tgt) = &entry.symlink_target {
                if matches!(canon.as_str(), "/bin" | "/sbin" | "/lib") {
                    let norm_t = tgt.trim_start_matches('/');
                    let expected = format!("usr{canon}");
                    if norm_t == expected || norm_t.ends_with(&format!("/{expected}")) {
                        usrmerge = true;
                    }
                }
                symlinks.insert(canon, tgt.clone());
            }
            continue;
        }

        if ftype != 0x8000 {
            continue;
        }

        path_to_ino.insert(canon.clone(), entry.inode);

        if let std::collections::hash_map::Entry::Vacant(vac) = inode_cache.entry(entry.inode) {
            let mut bytes_opt: Option<Arc<Vec<u8>>> = None;
            let mut md5_opt: Option<String> = None;

            if entry.size > (MAX_SINGLE_FILE_EXTRACT_BYTES as u64) {
                queue.add_gap(
                    "GUARDIAN_FILE_OVERSIZE_SKIPPED",
                    &canon,
                    format!(
                        "Regular file exceeded per-file extraction cap ({}B > {MAX_SINGLE_FILE_EXTRACT_BYTES}B): {canon}",
                        entry.size
                    ),
                    Map::from_iter([
                        ("partition".to_string(), Value::String(label.to_string())),
                        ("inode".to_string(), json!(entry.inode)),
                        ("size".to_string(), json!(entry.size)),
                        ("cap".to_string(), json!(MAX_SINGLE_FILE_EXTRACT_BYTES)),
                    ]),
                    Some(&format!("s2_oversize:{label}:{}", entry.inode)),
                );
            } else if total_read_bytes.saturating_add(usize::try_from(entry.size).unwrap_or(usize::MAX))
                > MAX_TOTAL_EXTRACT_BYTES
            {
                if !budget_exhausted {
                    budget_exhausted = true;
                    queue.add_gap(
                        "GUARDIAN_EXTRACT_BUDGET_EXCEEDED",
                        &canon,
                        format!(
                            "Total raw ext4 extraction memory budget ({MAX_TOTAL_EXTRACT_BYTES}B) exceeded on {label}"
                        ),
                        Map::from_iter([
                            ("partition".to_string(), Value::String(label.to_string())),
                            ("total_read_bytes".to_string(), json!(total_read_bytes)),
                            ("cap".to_string(), json!(MAX_TOTAL_EXTRACT_BYTES)),
                        ]),
                        Some(&format!("s2_budget:{label}")),
                    );
                }
            } else if sb_ok {
                if let Some(inode) = vol.read_inode(None, entry.inode) {
                    let (exts, _) = vol.get_extents_or_blocks(&mut tmp_ctx, &inode, &canon);
                    let raw = vol.read_inode_data(&inode, &exts, MAX_SINGLE_FILE_EXTRACT_BYTES);
                    total_read_bytes = total_read_bytes.saturating_add(raw.len());
                    md5_opt = Some(md5_hex(&raw));
                    bytes_opt = Some(Arc::new(raw));
                }
            }

            vac.insert(CachedInode {
                bytes: bytes_opt,
                sha256: entry.sha256.clone(),
                md5: md5_opt,
                size: entry.size,
                mode: entry.mode,
            });
        } else {
            hardlinks_deduped += 1;
        }

        if let Some(cached) = inode_cache.get(&entry.inode) {
            if let Some(b_arc) = &cached.bytes {
                if canon == "/var/lib/dpkg/status" {
                    dpkg_status_bytes = Some(b_arc.as_ref().clone());
                } else if canon == "/var/lib/dpkg/diversions" {
                    dpkg_diversions_bytes = Some(b_arc.as_ref().clone());
                } else if canon.starts_with("/var/lib/dpkg/info/") {
                    let base = canon.rsplit('/').next().unwrap_or("");
                    if let Some(stem) = base.strip_suffix(".md5sums") {
                        let pkg = stem.split(':').next().unwrap_or(stem).to_string();
                        dpkg_md5_raw.insert(pkg, b_arc.as_ref().clone());
                    } else if let Some(stem) = base.strip_suffix(".list") {
                        let pkg = stem.split(':').next().unwrap_or(stem).to_string();
                        dpkg_list_raw.insert(pkg, b_arc.as_ref().clone());
                    }
                } else if canon == "/var/lib/hearthav/snapshots/latest.json" {
                    embedded_snapshot_bytes = Some(b_arc.as_ref().clone());
                }
            }
        }
    }

    ExtractedExt4 {
        label: label.to_string(),
        snapshot,
        dirty_journal,
        usrmerge,
        inode_cache,
        path_to_ino,
        symlinks,
        modes,
        dpkg_status_bytes,
        dpkg_diversions_bytes,
        dpkg_list_raw,
        dpkg_md5_raw,
        embedded_snapshot_bytes,
        hardlinks_deduped,
        total_read_bytes,
    }
}

fn build_dpkg_oracle_in_memory(
    root_ext: &ExtractedExt4,
    queue: &mut PrioritizedFindingQueue,
) -> Option<DpkgOracle> {
    let status = root_ext.dpkg_status_bytes.as_deref()?;
    let list_iter = root_ext
        .dpkg_list_raw
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()));
    let md5_iter = root_ext
        .dpkg_md5_raw
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()));

    match DpkgOracle::from_memory_with_options(
        status,
        list_iter,
        md5_iter,
        root_ext.dpkg_diversions_bytes.as_deref(),
        root_ext.usrmerge,
    ) {
        Ok(oracle) => {
            for anom in oracle.db_anomalies() {
                queue.add_gap(
                    anom,
                    "/var/lib/dpkg/status",
                    format!("Tier 0 dpkg provenance oracle anomaly: {anom}"),
                    Map::from_iter([("anomaly".to_string(), Value::String(anom.clone()))]),
                    Some(&format!("dpkg_anom:{anom}")),
                );
            }
            Some(oracle)
        }
        Err(err) => {
            queue.add_gap(
                "DPKG_DB_LOAD_ERROR",
                "/var/lib/dpkg/status",
                format!("Failed to initialize in-memory DpkgOracle: {err}"),
                Map::from_iter([("error".to_string(), Value::String(err.to_string()))]),
                Some("dpkg_db_load_err"),
            );
            None
        }
    }
}

fn build_rootfs_modules_map(root_ext: &ExtractedExt4) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (full_path, &ino) in &root_ext.path_to_ino {
        let low = full_path.to_ascii_lowercase();
        if !(low.starts_with("/lib/modules/") || low.starts_with("/usr/lib/modules/")) {
            continue;
        }
        if !is_ko_extension(&low) {
            continue;
        }
        let Some(cached) = root_ext.inode_cache.get(&ino) else {
            continue;
        };
        let Some(raw) = &cached.bytes else {
            continue;
        };
        let decomp = decompress_single_blob(raw, MAX_LKM_DECOMPRESSED_BYTES, MAX_RATIO)
            .map(|(v, _)| v)
            .unwrap_or_else(|_| raw.as_ref().clone());
        let digest = kf_sha256_hex(&decomp);
        let rel = full_path.trim_start_matches('/').to_string();
        map.insert(rel.clone(), digest.clone());
        if let Some(stripped) = rel.strip_prefix("usr/") {
            map.entry(stripped.to_string()).or_insert_with(|| digest.clone());
            map.entry(strip_ko_extension(stripped).to_string())
                .or_insert_with(|| digest.clone());
        } else if rel.starts_with("lib/") {
            let with_usr = format!("usr/{rel}");
            map.entry(with_usr.clone()).or_insert_with(|| digest.clone());
            map.entry(strip_ko_extension(&with_usr).to_string())
                .or_insert_with(|| digest.clone());
        }
        map.entry(strip_ko_extension(&rel).to_string())
            .or_insert_with(|| digest.clone());
    }
    map
}

fn infer_expected_kernel_release(path_to_ino: &BTreeMap<String, u32>) -> Option<String> {
    let mut releases: BTreeSet<String> = BTreeSet::new();
    for p in path_to_ino.keys() {
        for pref in ["/lib/modules/", "/usr/lib/modules/"] {
            if let Some(rest) = p.strip_prefix(pref) {
                if let Some(ver) = rest.split('/').next() {
                    if !ver.is_empty() && ver.chars().any(|c| c.is_ascii_digit()) {
                        releases.insert(ver.to_string());
                    }
                }
            }
        }
    }
    if releases.len() == 1 {
        releases.into_iter().next()
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn run_pillar_c_on_volume(
    ext: &ExtractedExt4,
    is_separate_boot: bool,
    rootfs_modules: &HashMap<String, String>,
    inferred_rel: Option<&str>,
    extra_initrds: &BTreeSet<String>,
    persistence_refs: &BTreeMap<String, Vec<PersistenceTargetRef>>,
    scanned_inodes: &mut HashSet<(&'static str, String, u32)>,
    scanned_initrd_paths: &mut BTreeSet<String>,
    stats: &mut Stage2Stats,
    queue: &mut PrioritizedFindingQueue,
    target_findings_by_path: &mut BTreeMap<String, Vec<TargetFindingRecord>>,
) {
    for (full_path, &ino) in &ext.path_to_ino {
        let Some(cached) = ext.inode_cache.get(&ino) else {
            continue;
        };
        let Some(blob_arc) = &cached.bytes else {
            continue;
        };
        let blob = blob_arc.as_slice();
        let low = full_path.to_ascii_lowercase();
        let base_low = low.rsplit('/').next().unwrap_or("");
        let display_p = if is_separate_boot && !full_path.starts_with("/boot/") {
            format!("/boot{full_path}")
        } else {
            full_path.clone()
        };

        // 1. Initramfs images (/boot/initrd*, /boot/initramfs*, or GRUB/sd-boot referenced custom paths)
        let in_boot = is_separate_boot || low.starts_with("/boot/");
        let is_boot_ref =
            extra_initrds.contains(&display_p) || extra_initrds.contains(full_path);
        if (in_boot
            && (base_low.starts_with("initrd") || base_low.starts_with("initramfs"))
            && !(base_low.ends_with(".json")
                || base_low.ends_with(".txt")
                || base_low.ends_with(".sig")
                || base_low.ends_with(".sha256")))
            || is_boot_ref
        {
            if scanned_inodes.insert(("initramfs", ext.label.clone(), ino)) {
                scanned_initrd_paths.insert(display_p.clone());
                stats.pillar_c_initramfs_scanned += 1;
                let init_rep = analyze_initramfs_bytes(
                    blob,
                    &display_p,
                    Some(rootfs_modules),
                    inferred_rel,
                    None,
                );
                route_kf_report(&init_rep, &display_p, queue, target_findings_by_path);
            }
            continue;
        }

        // 2. Kernel modules (.ko, .ko.zst, .ko.xz, .ko.gz, .ko.bz2, .ko.lz4)
        if is_ko_extension(&low) {
            if scanned_inodes.insert(("lkm", ext.label.clone(), ino)) {
                stats.pillar_c_lkms_scanned += 1;
                let rel = display_p.trim_start_matches('/');
                let lkm_rep = analyze_lkm_bytes(blob, rel, inferred_rel, true);
                route_kf_report(&lkm_rep, &display_p, queue, target_findings_by_path);
            }
            continue;
        }

        // 3. ELF sniff: standalone EM_BPF, renamed .o ET_REL LKM, or embedded EM_BPF skeletons
        if blob.len() >= 20 && blob.starts_with(ELF_MAGIC) {
            let ei_class = blob.get(4).copied().unwrap_or(0);
            let ei_data = blob.get(5).copied().unwrap_or(0);
            if matches!(ei_class, 1 | 2) && matches!(ei_data, 1 | 2) {
                let is_le = ei_data == 1;
                let e_type = read_u16_le_or_be(blob, 16, is_le).unwrap_or(0);
                let e_machine = read_u16_le_or_be(blob, 18, is_le).unwrap_or(0);
                let rel = display_p.trim_start_matches('/');

                if e_machine == EM_BPF {
                    if scanned_inodes.insert(("ebpf", ext.label.clone(), ino)) {
                        stats.pillar_c_ebpf_standalone_scanned += 1;
                        let bpf_rep = analyze_ebpf_bytes(blob, rel, false, true);
                        route_kf_report(&bpf_rep, &display_p, queue, target_findings_by_path);
                    }
                } else if e_type == ET_REL
                    && low.ends_with(".o")
                    && blob.windows(8).any(|w| w == b".modinfo")
                {
                    if scanned_inodes.insert(("lkm_o", ext.label.clone(), ino)) {
                        stats.pillar_c_lkms_scanned += 1;
                        let lkm_rep = analyze_lkm_bytes(blob, rel, inferred_rel, true);
                        route_kf_report(&lkm_rep, &display_p, queue, target_findings_by_path);
                    }
                } else if e_type == ET_EXEC || e_type == ET_DYN {
                    let in_carve_dir = EBPF_CARVE_PREFIXES
                        .iter()
                        .any(|pref| display_p.starts_with(pref))
                        || persistence_refs.contains_key(&display_p);
                    if in_carve_dir && scanned_inodes.insert(("ebpf_carve", ext.label.clone(), ino)) {
                        stats.pillar_c_ebpf_carve_scanned += 1;
                        let carve_rep = carve_embedded_ebpf_bytes(blob, rel);
                        if !carve_rep.findings.is_empty() || !carve_rep.gaps.is_empty() {
                            route_kf_report(
                                &carve_rep,
                                &display_p,
                                queue,
                                target_findings_by_path,
                            );
                        }
                    }
                }
            }
        }
    }
}

fn route_kf_report(
    rep: &ForensicReport,
    default_path: &str,
    queue: &mut PrioritizedFindingQueue,
    target_findings_by_path: &mut BTreeMap<String, Vec<TargetFindingRecord>>,
) {
    for f in &rep.findings {
        let ev = match &f.evidence {
            Value::Object(m) => m.clone(),
            other => {
                let mut m = Map::new();
                m.insert("detail".to_string(), other.clone());
                m
            }
        };
        let fpath = ev
            .get("path")
            .and_then(Value::as_str)
            .or_else(|| ev.get("member_path").and_then(Value::as_str))
            .or_else(|| ev.get("module_path").and_then(Value::as_str))
            .unwrap_or(default_path)
            .to_string();
        let sev = map_kf_severity(f.severity);
        let cat = format!("kernel_forensics:{}", f.category);
        let alias_refs: Vec<&str> = f.aliases.iter().map(String::as_str).collect();
        queue.add(
            &f.code,
            sev,
            &cat,
            &fpath,
            f.summary.clone(),
            ev,
            &alias_refs,
            None,
        );
        target_findings_by_path
            .entry(default_path.to_string())
            .or_default()
            .push(TargetFindingRecord {
                code: f.code.clone(),
                severity: sev,
                source: "pillar_c",
                sha256: None,
                signals: Vec::new(),
            });
    }
    for g in &rep.gaps {
        let ev = match &g.evidence {
            Value::Object(m) => m.clone(),
            other => {
                let mut m = Map::new();
                m.insert("detail".to_string(), other.clone());
                m
            }
        };
        let gpath = ev
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or(default_path)
            .to_string();
        let alias_refs: Vec<&str> = g.aliases.iter().map(String::as_str).collect();
        queue.add(
            &g.code,
            SeverityTier::GapIncomplete,
            "coverage_gap",
            &gpath,
            g.summary.clone(),
            ev,
            &alias_refs,
            None,
        );
    }
}

fn emit_provenance_findings(
    full_path: &str,
    pr: &hearth_provenance::ProvenanceReport,
    sha256: Option<&str>,
    queue: &mut PrioritizedFindingQueue,
    target_findings_by_path: &mut BTreeMap<String, Vec<TargetFindingRecord>>,
) {
    match &pr.verdict {
        ProvenanceVerdict::TamperedPkg {
            package,
            expected_md5,
            actual_md5,
            build_id_anomaly,
        } => {
            let mut ev = Map::new();
            ev.insert("package".to_string(), Value::String(package.clone()));
            ev.insert("expected_md5".to_string(), Value::String(expected_md5.clone()));
            ev.insert("actual_md5".to_string(), Value::String(actual_md5.clone()));
            if let Some(sha) = sha256 {
                ev.insert("sha256".to_string(), Value::String(sha.to_string()));
            }
            if let Some(ba) = build_id_anomaly {
                ev.insert("build_id_anomaly".to_string(), Value::String(ba.clone()));
            }
            ev.insert("tier0_anomalies".to_string(), json!(pr.anomalies));
            let mut aliases = vec!["HEARTHPROBE_TAMPERED_PKG", "TAMPERED_PKG", "DPKG_MD5_MISMATCH"];
            for a in &pr.anomalies {
                aliases.push(a.as_str());
            }
            let dkey = format!("prov_tampered:{full_path}:{actual_md5}");
            queue.add(
                "PKG_BINARY_HASH_MISMATCH",
                SeverityTier::CriticalCompromise,
                "provenance",
                full_path,
                format!(
                    "Packaged file {full_path} (pkg={package}) failed dpkg md5sums verification (expected {expected_md5}, got {actual_md5})"
                ),
                ev,
                &aliases,
                Some(&dkey),
            );
            target_findings_by_path
                .entry(full_path.to_string())
                .or_default()
                .push(TargetFindingRecord {
                    code: "PKG_BINARY_HASH_MISMATCH".to_string(),
                    severity: SeverityTier::CriticalCompromise,
                    source: "provenance",
                    sha256: sha256.map(str::to_string),
                    signals: Vec::new(),
                });
        }
        ProvenanceVerdict::GhostSysBin { system_dir } => {
            let mut ev = Map::new();
            ev.insert("system_dir".to_string(), Value::String(system_dir.clone()));
            ev.insert("actual_md5".to_string(), Value::String(pr.actual_md5.clone()));
            if let Some(sha) = sha256 {
                ev.insert("sha256".to_string(), Value::String(sha.to_string()));
            }
            let dkey = format!("prov_ghost:{full_path}:{}", pr.actual_md5);
            queue.add(
                "HEARTHPROBE_GHOST_SYS_BIN",
                SeverityTier::HighRisk,
                "provenance",
                full_path,
                format!("Unowned executable/library in system directory {system_dir}: {full_path}"),
                ev,
                &["GHOST_SYS_BIN", "UNOWNED_SYSTEM_BINARY"],
                Some(&dkey),
            );
            target_findings_by_path
                .entry(full_path.to_string())
                .or_default()
                .push(TargetFindingRecord {
                    code: "HEARTHPROBE_GHOST_SYS_BIN".to_string(),
                    severity: SeverityTier::HighRisk,
                    source: "provenance",
                    sha256: sha256.map(str::to_string),
                    signals: Vec::new(),
                });
        }
        ProvenanceVerdict::MissingChecksums { package } => {
            let mut ev = Map::new();
            ev.insert("package".to_string(), Value::String(package.clone()));
            let dkey = format!("prov_nomd5:{full_path}");
            queue.add(
                "DPKG_MD5SUMS_MISSING_OR_TRUNCATED",
                SeverityTier::HighRisk,
                "provenance",
                full_path,
                format!(
                    "System executable {full_path} owned by package '{package}' lacks a valid dpkg .md5sums entry"
                ),
                ev,
                &["UNVERIFIED_PKG_NO_MD5"],
                Some(&dkey),
            );
        }
        ProvenanceVerdict::VerifiedPkg { .. } | ProvenanceVerdict::Unpackaged => {}
    }

    if let Some(elf_p) = &pr.elf {
        emit_elf_provenance_anomalies(
            full_path,
            &elf_p.anomalies,
            sha256,
            queue,
            target_findings_by_path,
        );
    }
}

fn emit_elf_provenance_anomalies(
    full_path: &str,
    anomalies: &[String],
    sha256: Option<&str>,
    queue: &mut PrioritizedFindingQueue,
    target_findings_by_path: &mut BTreeMap<String, Vec<TargetFindingRecord>>,
) {
    for anom in anomalies {
        let mut ev = Map::new();
        ev.insert("anomaly".to_string(), Value::String(anom.clone()));
        if let Some(sha) = sha256 {
            ev.insert("sha256".to_string(), Value::String(sha.to_string()));
        }
        if anom == ANOMALY_ELF_MALFORMED_HEADER {
            let dkey = format!("elf_malformed:{full_path}");
            queue.add(
                "RESILIENCE_ELF_MALFORMED_HEADER",
                SeverityTier::GapIncomplete,
                "coverage_gap",
                full_path,
                format!("Malformed ELF header detected on {full_path}"),
                ev,
                &["ELF_MALFORMED_HEADER"],
                Some(&dkey),
            );
        } else if anom == "ELF_DT_AUDIT_HIJACK"
            || anom == "ELF_SUSPICIOUS_RUNPATH"
            || anom == "ELF_UNEXPECTED_INTERP"
            || anom == "ELF_SUSPICIOUS_DT_NEEDED"
            || anom == "ELF_FAKE_BUILD_ID"
        {
            let sev = if anom == "ELF_DT_AUDIT_HIJACK" {
                SeverityTier::CriticalCompromise
            } else {
                SeverityTier::HighRisk
            };
            let dkey = format!("elf_prov:{anom}:{full_path}");
            queue.add(
                anom,
                sev,
                "provenance:elf",
                full_path,
                format!("ELF provenance anomaly ({anom}) on {full_path}"),
                ev,
                &[],
                Some(&dkey),
            );
            target_findings_by_path
                .entry(full_path.to_string())
                .or_default()
                .push(TargetFindingRecord {
                    code: anom.clone(),
                    severity: sev,
                    source: "provenance",
                    sha256: sha256.map(str::to_string),
                    signals: Vec::new(),
                });
        }
    }
}

fn should_deep_probe_file(
    full_path: &str,
    data: &[u8],
    file_mode: u32,
    is_verified_clean: bool,
) -> bool {
    if full_path == "/etc/ld.so.preload" {
        return true;
    }
    if is_verified_clean {
        return false;
    }
    if PERSISTENCE_PROBE_PREFIXES
        .iter()
        .any(|p| full_path.starts_with(p))
    {
        return true;
    }
    // Executable bit set
    if (file_mode & 0o111) != 0 {
        return true;
    }
    // Magic header match
    if data.starts_with(ELF_MAGIC)
        || data.starts_with(b"#!")
        || data.starts_with(b"\x00asm")
        || data.starts_with(b"\x1bLua")
        || data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"\x89PNG\r\n\x1a\n")
        || data.starts_with(b"\xff\xd8\xff")
        || data.starts_with(b"%PDF-")
        || data.starts_with(b"\x1f\x8b\x08")
        || data.starts_with(b"\xfd7zXZ\x00")
        || data.starts_with(b"\x28\xb5\x2f\xfd")
        || data.starts_with(b"BZh")
    {
        return true;
    }
    let low = full_path.to_ascii_lowercase();
    if SCRIPT_AND_ARCHIVE_EXTS.iter().any(|ext| low.ends_with(ext)) {
        return true;
    }
    if ["/tmp/", "/var/tmp/", "/dev/shm/", "/var/cache/", "/opt/", "/usr/local/", "/root/", "/home/"]
        .iter()
        .any(|p| full_path.starts_with(p))
        && (16..=2 * 1024 * 1024).contains(&data.len())
    {
        return true;
    }
    false
}

fn abs_path_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(/[A-Za-z0-9._@+%-]+(?:/[A-Za-z0-9._@+%-]+)+)").ok())
        .as_ref()
}

fn systemd_exec_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(ExecStart|ExecStartPre|ExecStartPost|ExecStop|ExecStopPost|ExecReload|ExecCondition)\s*=\s*(.+)$",
        )
        .ok()
    })
    .as_ref()
}

fn ssh_cmd_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(AuthorizedKeysCommand|ForceCommand)\s+(.+)$").ok())
        .as_ref()
}

/// Extract every binary/script/payload path referenced by persistence configs on raw ext4
/// (`SEAM-03` and `APT04-B2` closure).
fn extract_persistence_referenced_paths(
    root_ext: &ExtractedExt4,
) -> BTreeMap<String, Vec<PersistenceTargetRef>> {
    let mut refs: BTreeMap<String, Vec<PersistenceTargetRef>> = BTreeMap::new();
    let Some(abs_re) = abs_path_regex() else {
        return refs;
    };

    let mut record = |target: &str, source: &str, vector: &str, directive: &str| {
        let norm = normalize_posix_path(target);
        if !norm.starts_with('/') || norm == source || !root_ext.path_to_ino.contains_key(&norm) {
            return;
        }
        let item = PersistenceTargetRef {
            source_path: source.to_string(),
            vector: vector.to_string(),
            directive: directive.to_string(),
        };
        let list = refs.entry(norm).or_default();
        if !list.contains(&item) {
            list.push(item);
        }
    };

    for (full_path, &ino) in &root_ext.path_to_ino {
        let is_systemd = (full_path.starts_with("/etc/systemd/system/")
            || full_path.starts_with("/usr/lib/systemd/system/")
            || full_path.starts_with("/lib/systemd/system/"))
            && (full_path.ends_with(".service")
                || full_path.ends_with(".timer")
                || full_path.ends_with(".conf"));
        let is_apt = full_path.starts_with("/etc/apt/apt.conf.d/");
        let is_ssh = full_path == "/etc/ssh/sshd_config" || full_path.starts_with("/etc/ssh/");
        let is_cron = full_path == "/etc/crontab"
            || full_path.starts_with("/etc/cron.d/")
            || full_path.starts_with("/var/spool/cron/")
            || full_path.starts_with("/etc/cron.hourly/")
            || full_path.starts_with("/etc/cron.daily/");
        let is_udev =
            full_path.starts_with("/etc/udev/rules.d/") && full_path.ends_with(".rules");
        let is_preload = full_path == "/etc/ld.so.preload";
        let is_rclocal =
            full_path == "/etc/rc.local" || full_path.starts_with("/etc/profile.d/");

        if !(is_systemd || is_apt || is_ssh || is_cron || is_udev || is_preload || is_rclocal) {
            continue;
        }
        let Some(cached) = root_ext.inode_cache.get(&ino) else {
            continue;
        };
        let Some(b_arc) = &cached.bytes else {
            continue;
        };
        if b_arc.len() > 256 * 1024 {
            continue;
        }
        let text = String::from_utf8_lossy(b_arc);

        if is_systemd {
            if let Some(sre) = systemd_exec_regex() {
                for ln in text.lines() {
                    let s = ln.trim();
                    if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
                        continue;
                    }
                    if let Some(caps) = sre.captures(s) {
                        let dkey = caps.get(1).map_or("ExecStart", |m| m.as_str());
                        let dval = caps.get(2).map_or("", |m| m.as_str()).trim();
                        if let Some(first_tok) = dval.split_whitespace().next() {
                            let exec_tok = first_tok
                                .trim_start_matches(['-', '+', '!', '@', ':'])
                                .trim_matches(['"', '\'']);
                            if exec_tok.starts_with('/') {
                                record(exec_tok, full_path, "systemd", dkey);
                            }
                        }
                        for m in abs_re.find_iter(dval) {
                            record(m.as_str(), full_path, "systemd", dkey);
                        }
                    }
                }
            }
        } else if is_apt {
            for ln in text.lines() {
                let s = ln.trim();
                if s.is_empty() || s.starts_with('#') || s.starts_with("//") {
                    continue;
                }
                if s.contains("Pre-Invoke")
                    || s.contains("Post-Invoke")
                    || s.contains("Pre-Install-Pkgs")
                    || s.contains("DPkg::")
                    || s.contains("APT::Update::")
                {
                    for m in abs_re.find_iter(s) {
                        record(m.as_str(), full_path, "apt_hook", "APT_Invoke");
                    }
                }
            }
        } else if is_ssh {
            if let Some(ssh_re) = ssh_cmd_regex() {
                for ln in text.lines() {
                    let s = ln.trim();
                    if s.is_empty() || s.starts_with('#') {
                        continue;
                    }
                    if let Some(caps) = ssh_re.captures(s) {
                        let dkey = caps.get(1).map_or("AuthorizedKeysCommand", |m| m.as_str());
                        let dval = caps.get(2).map_or("", |m| m.as_str()).trim();
                        if let Some(first_tok) = dval.split_whitespace().next() {
                            if first_tok.starts_with('/') {
                                record(first_tok, full_path, "ssh", dkey);
                            }
                        }
                        for m in abs_re.find_iter(dval) {
                            record(m.as_str(), full_path, "ssh", dkey);
                        }
                    }
                }
            }
        } else if is_udev {
            for ln in text.lines() {
                let s = ln.trim();
                if s.is_empty() || s.starts_with('#') {
                    continue;
                }
                if s.contains("RUN") {
                    for m in abs_re.find_iter(s) {
                        record(m.as_str(), full_path, "udev", "RUN");
                    }
                }
            }
        } else if is_preload {
            for ln in text.lines() {
                let s = ln.trim();
                if !s.is_empty() && !s.starts_with('#') && s.starts_with('/') {
                    record(s, full_path, "ld_so_preload", "preload");
                }
            }
        } else {
            let vec = if is_cron { "cron" } else { "shell_init" };
            for ln in text.lines() {
                let s = ln.trim();
                if s.is_empty() || s.starts_with('#') {
                    continue;
                }
                for m in abs_re.find_iter(s) {
                    record(m.as_str(), full_path, vec, "exec_ref");
                }
            }
        }
    }

    refs
}

fn build_persistence_mem_files(
    root_ext: &ExtractedExt4,
    persistence_refs: &BTreeMap<String, Vec<PersistenceTargetRef>>,
    queue: &mut PrioritizedFindingQueue,
) -> BTreeMap<String, Vec<u8>> {
    let mut mem_files = BTreeMap::new();
    let mut total_bytes = 0usize;
    let mut skipped_cap = 0usize;

    for (full_path, &ino) in &root_ext.path_to_ino {
        let low = full_path.to_ascii_lowercase();
        let base = low.rsplit('/').next().unwrap_or("");
        // Skip huge initramfs blobs and noisy /opt/vendor_jars/
        if (low.starts_with("/boot/")
            && (base.starts_with("initrd") || base.starts_with("initramfs")))
            || low.starts_with("/var/lib/dpkg/")
        {
            continue;
        }
        let want = PERSISTENCE_MEM_PREFIXES
            .iter()
            .any(|p| full_path.starts_with(p))
            || base == "sitecustomize.py"
            || base == "usercustomize.py"
            || base.ends_with(".pth")
            || persistence_refs.contains_key(full_path)
            || is_tier_a_path(full_path);
        if !want {
            continue;
        }
        let Some(cached) = root_ext.inode_cache.get(&ino) else {
            continue;
        };
        let Some(b_arc) = &cached.bytes else {
            continue;
        };
        if b_arc.len() > MAX_PERSISTENCE_MEM_FILE_BYTES
            || total_bytes.saturating_add(b_arc.len()) > MAX_PERSISTENCE_MEM_TOTAL_BYTES
        {
            skipped_cap += 1;
            continue;
        }
        total_bytes = total_bytes.saturating_add(b_arc.len());
        mem_files.insert(full_path.clone(), b_arc.as_ref().clone());
    }
    if skipped_cap > 0 {
        let mut ev = Map::new();
        ev.insert("skipped_files".to_string(), json!(skipped_cap));
        queue.add("RESILIENCE_PERSISTENCE_MEM_CAP", SeverityTier::GapIncomplete, "persistence", "/",
            format!("Skipped {skipped_cap} persistence files exceeding {MAX_PERSISTENCE_MEM_TOTAL_BYTES} B memory budget"), ev, &[], None);
    }
    mem_files
}

fn read_u16_le_or_be(data: &[u8], off: usize, is_le: bool) -> Option<u16> {
    let slice = data.get(off..off.checked_add(2)?)?;
    let arr = <[u8; 2]>::try_from(slice).ok()?;
    Some(if is_le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    })
}

fn normalize_posix_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let abs = path.starts_with('/');
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    let clean = sanitize_str(&parts.join("/"));
    if abs {
        format!("/{clean}")
    } else {
        clean
    }
}
