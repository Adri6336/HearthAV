//! HearthAV Zero-Unsafe Offline Kernel, Multi-Segment Initramfs, LKM (`.ko*`),
//! and Persistent/Embedded eBPF (`EM_BPF`) Forensic Engine.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

pub mod codecs;
pub mod ebpf;
pub mod elf;
pub mod initramfs;
pub mod lkm;
pub mod types;

pub use codecs::{
    decompress_single_blob, decompress_zlib_bounded, detect_stream_codec,
    parse_zstd_frame_boundary, stream_decompress_segment, CodecError, StreamCodec,
};
pub use ebpf::{
    analyze_ebpf_bytes, analyze_ebpf_file, carve_embedded_ebpf_bytes, carve_embedded_ebpf_file,
};
pub use initramfs::{
    analyze_initramfs_bytes, analyze_initramfs_file, collect_rootfs_modules, is_ko_extension,
    strip_ko_extension,
};
pub use lkm::{
    analyze_lkm_bytes, analyze_lkm_bytes_with_trust, analyze_lkm_file, is_anomalous_lkm_location,
};
pub use types::{
    sanitize_bytes_name, sanitize_str, sanitize_text_preview, sha256_hex, shannon_entropy,
    Finding, ForensicReport, Gap, ReportBuilder, Severity, Verdict, ENGINE_NAME, SCHEMA_VERSION,
};

use crate::ebpf::read_file_bounded;
use crate::elf::{is_em_bpf_header, read_u16, ELF_MAGIC, EM_BPF, ET_DYN, ET_EXEC, ET_REL};
use crate::types::{MAX_DIR_DEPTH, MAX_DIR_FILES, MAX_LKM_DECOMPRESSED_BYTES};
use memchr::memmem;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

struct PersistRegexes {
    bpftool_load: Regex,
    insmod: Regex,
    modprobe: Regex,
}

fn persist_regexes() -> Option<&'static PersistRegexes> {
    static RE: OnceLock<Option<PersistRegexes>> = OnceLock::new();
    RE.get_or_init(|| {
        Some(PersistRegexes {
            bpftool_load: Regex::new(
                r#"(?i)\bbpftool\s+prog\s+load(?:all)?\s+["']?([^\s"']+)["']?"#,
            )
            .ok()?,
            insmod: Regex::new(r#"(?i)\binsmod\s+["']?([^\s"']+)["']?"#).ok()?,
            modprobe: Regex::new(
                r#"(?i)\bmodprobe\s+(?:-[a-zA-Z0-9]+\s+)*["']?([A-Za-z0-9_.\-]+)["']?"#,
            )
            .ok()?,
        })
    })
    .as_ref()
}

fn norm_kmod_name(name: &str) -> String {
    let base = name.rsplit('/').next().unwrap_or(name);
    strip_ko_extension(base).replace('-', "_")
}

fn iter_dir_files_safe(root_dir: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let Ok(root_real) = root_dir.canonicalize() else {
        return out;
    };
    let mut stack: Vec<(PathBuf, String, usize)> = vec![(root_real, String::new(), 0)];
    let mut seen_dirs: HashSet<(u64, u64)> = HashSet::new();

    while let Some((cur_abs, cur_rel, depth)) = stack.pop() {
        if out.len() >= MAX_DIR_FILES || depth > MAX_DIR_DEPTH {
            continue;
        }
        let Ok(md) = std::fs::symlink_metadata(&cur_abs) else {
            continue;
        };
        if !seen_dirs.insert((md.dev(), md.ino())) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&cur_abs) else {
            continue;
        };
        let mut entries: Vec<(String, PathBuf, std::fs::FileType)> = Vec::new();
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            entries.push((name, entry.path(), ft));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut subdirs: Vec<(PathBuf, String, usize)> = Vec::new();
        for (name, path, ft) in entries {
            if out.len() >= MAX_DIR_FILES {
                break;
            }
            if ft.is_symlink() {
                continue;
            }
            let rel_p = if cur_rel.is_empty() {
                name
            } else {
                format!("{cur_rel}/{name}")
            };
            if ft.is_dir() {
                subdirs.push((path, rel_p, depth + 1));
            } else if ft.is_file() {
                out.push((path, rel_p));
            }
        }
        for sd in subdirs.into_iter().rev() {
            stack.push(sd);
        }
    }
    out
}

/// Scan a target rootfs / persistence directory for `.ko*`, standalone & spoofed `EM_BPF`,
/// user-space ELFs with embedded libbpf skeletons, initramfs images, `/etc/modules-load.d/*.conf`,
/// and `/etc/systemd/system/*.service` persistence loaders, cross-correlating all references.
pub fn scan_kernel_persistence_dir(
    root_dir: &Path,
    expected_release: Option<&str>,
) -> ForensicReport {
    let root_str = root_dir.to_string_lossy().into_owned();
    let mut rep = ReportBuilder::new(&root_str, "kernel_persistence_dir");

    let mut modules_load_refs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut systemd_bpf_refs: Vec<(String, String, String)> = Vec::new();
    let mut systemd_lkm_refs: Vec<Value> = Vec::new();
    let mut discovered_lkms: BTreeMap<String, (String, ForensicReport)> = BTreeMap::new();
    let mut discovered_bpfs: BTreeMap<String, ForensicReport> = BTreeMap::new();

    let files = iter_dir_files_safe(root_dir);
    let files_scanned = files.len();

    for (abs_path, rel_path) in files {
        let low = rel_path.to_ascii_lowercase();
        rep.check_name_hygiene(rel_path.as_bytes(), "dir_walk");

        // 1. /etc/modules-load.d/*.conf
        if (low.starts_with("etc/modules-load.d/")
            || low.starts_with("run/modules-load.d/")
            || low.starts_with("usr/lib/modules-load.d/"))
            && low.ends_with(".conf")
        {
            if let Ok((raw_c, _, _)) = read_file_bounded(&abs_path, 256 * 1024) {
                for ln in String::from_utf8_lossy(&raw_c).lines() {
                    let s = ln.trim();
                    if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
                        continue;
                    }
                    if let Some(mod_tok) = s.split_whitespace().next() {
                        modules_load_refs
                            .entry(norm_kmod_name(mod_tok))
                            .or_default()
                            .push(rel_path.clone());
                    }
                }
            }
            continue;
        }

        // 2. /etc/systemd/system/*.service & drop-ins
        if (low.starts_with("etc/systemd/system/")
            || low.starts_with("usr/lib/systemd/system/")
            || low.starts_with("lib/systemd/system/"))
            && (low.ends_with(".service") || low.ends_with(".conf"))
        {
            if let (Ok((raw_u, _, _)), Some(re)) =
                (read_file_bounded(&abs_path, 256 * 1024), persist_regexes())
            {
                let text = String::from_utf8_lossy(&raw_u);
                for ln in text.lines() {
                    let ls = ln.trim();
                    if ls.is_empty() || ls.starts_with('#') {
                        continue;
                    }
                    if let Some(cap) = re.bpftool_load.captures(ls) {
                        if let Some(tgt) = cap.get(1) {
                            let target_obj = tgt.as_str().to_string();
                            let preview = sanitize_text_preview(ls.as_bytes(), 120);
                            systemd_bpf_refs.push((
                                rel_path.clone(),
                                target_obj.clone(),
                                preview.clone(),
                            ));
                            rep.add_finding(
                                "PERSISTENCE_BPF_LOADER_UNIT",
                                Severity::High,
                                "persistence",
                                format!(
                                    "Systemd unit '{rel_path}' persistently loads eBPF program '{target_obj}' via bpftool"
                                ),
                                json!({
                                    "unit": rel_path,
                                    "bpf_target": target_obj,
                                    "line": preview,
                                }),
                                &[],
                                None,
                            );
                        }
                    }
                    if let Some(cap) = re.insmod.captures(ls) {
                        if let Some(tgt) = cap.get(1) {
                            let target_ko = tgt.as_str().to_string();
                            systemd_lkm_refs.push(json!({
                                "unit": rel_path,
                                "cmd": "insmod",
                                "target": target_ko,
                            }));
                            rep.add_finding(
                                "PERSISTENCE_LKM_LOADER_UNIT",
                                Severity::High,
                                "persistence",
                                format!(
                                    "Systemd unit '{rel_path}' loads kernel module directly via insmod '{target_ko}'"
                                ),
                                json!({ "unit": rel_path, "target": target_ko }),
                                &[],
                                None,
                            );
                        }
                    }
                    if low.starts_with("etc/systemd/system/") {
                        if let Some(cap) = re.modprobe.captures(ls) {
                            if let Some(tgt) = cap.get(1) {
                                systemd_lkm_refs.push(json!({
                                    "unit": rel_path,
                                    "cmd": "modprobe",
                                    "target": tgt.as_str(),
                                }));
                            }
                        }
                    }
                }
            }
            continue;
        }

        // 3. Kernel modules (.ko*)
        if is_ko_extension(&low) {
            let lkm_rep = match read_file_bounded(&abs_path, MAX_LKM_DECOMPRESSED_BYTES) {
                Ok((raw, _, _)) => analyze_lkm_bytes(&raw, &rel_path, expected_release, true),
                Err(_) => analyze_lkm_file(&abs_path, expected_release, true),
            };
            let mod_key = norm_kmod_name(&rel_path);
            rep.merge_subreport(&lkm_rep, &rel_path, None);
            discovered_lkms.insert(mod_key, (rel_path, lkm_rep));
            continue;
        }

        // 4. Initramfs images under boot/
        let base_low = low.rsplit('/').next().unwrap_or(&low);
        if (low.starts_with("boot/") || !low.contains('/'))
            && (base_low.starts_with("initrd") || base_low.starts_with("initramfs"))
            && !base_low.ends_with(".json")
            && !base_low.ends_with(".txt")
            && !base_low.ends_with(".sig")
            && !base_low.ends_with(".sha256")
        {
            let init_rep =
                analyze_initramfs_file(&abs_path, Some(root_dir), None, expected_release, None);
            rep.merge_subreport(&init_rep, &rel_path, None);
            continue;
        }

        // 5. Sniff ELF header for spoofed EM_BPF, user-space libbpf loaders, or renamed .ko
        let mut head = [0u8; 24];
        let n_read = File::open(&abs_path)
            .and_then(|mut f| f.read(&mut head))
            .unwrap_or(0);
        if n_read >= 20 && head.get(..4) == Some(ELF_MAGIC.as_slice()) {
            let ei_class = head.get(4).copied().unwrap_or(0);
            let ei_data = head.get(5).copied().unwrap_or(0);
            if (ei_class == 1 || ei_class == 2) && (ei_data == 1 || ei_data == 2) {
                let is_le = ei_data == 1;
                let e_type = read_u16(&head, 16, is_le).unwrap_or(0);
                let e_machine = read_u16(&head, 18, is_le).unwrap_or(0);
                if e_machine == EM_BPF {
                    if let Ok((raw, _, _)) = read_file_bounded(&abs_path, MAX_LKM_DECOMPRESSED_BYTES) {
                        let bpf_rep = analyze_ebpf_bytes(&raw, &rel_path, false, true);
                        rep.merge_subreport(&bpf_rep, &rel_path, None);
                        discovered_bpfs.insert(rel_path, bpf_rep);
                    }
                } else if e_type == ET_EXEC || e_type == ET_DYN {
                    if let Ok((raw, _, _)) = read_file_bounded(&abs_path, MAX_LKM_DECOMPRESSED_BYTES) {
                        let carve_rep = carve_embedded_ebpf_bytes(&raw, &rel_path);
                        if !carve_rep.findings.is_empty() || !carve_rep.gaps.is_empty() {
                            rep.merge_subreport(&carve_rep, &rel_path, None);
                        }
                    }
                } else if e_type == ET_REL && low.ends_with(".o") {
                    if let Ok((raw, _, _)) = read_file_bounded(&abs_path, MAX_LKM_DECOMPRESSED_BYTES) {
                        if memmem::find(&raw, b".modinfo").is_some() {
                            let lkm_rep =
                                analyze_lkm_bytes(&raw, &rel_path, expected_release, true);
                            rep.merge_subreport(&lkm_rep, &rel_path, None);
                        }
                    }
                }
            }
        }
    }

    // Cross-correlate /etc/modules-load.d/*.conf with discovered .ko* modules
    for (mod_key, conf_files) in &modules_load_refs {
        if let Some((rel_p, lkm_rep)) = discovered_lkms.get(mod_key) {
            let prefixed = format!("/{rel_p}");
            let is_extra_or_flagged = !lkm_rep.findings.is_empty()
                || prefixed.contains("/extra/")
                || prefixed.contains("/updates/")
                || is_anomalous_lkm_location(rel_p);
            if is_extra_or_flagged {
                let sev = if !lkm_rep.findings.is_empty() {
                    Severity::High
                } else {
                    Severity::Medium
                };
                rep.add_finding(
                    "PERSISTENCE_MODULES_LOAD_D_REF",
                    sev,
                    "persistence",
                    format!(
                        "Kernel module '{rel_p}' is auto-loaded at boot via {}",
                        conf_files.join(", ")
                    ),
                    json!({
                        "module_name": mod_key,
                        "module_path": rel_p,
                        "config_files": conf_files,
                        "module_verdict": lkm_rep.verdict,
                    }),
                    &[],
                    None,
                );
            }
        }
    }

    // Cross-correlate systemd bpftool loaders with discovered EM_BPF objects
    let mut bpf_refs_meta: Vec<Value> = Vec::new();
    for (unit, target, line) in &systemd_bpf_refs {
        bpf_refs_meta.push(json!({ "unit": unit, "target": target, "line": line }));
        let mut norm_t = target.trim_start_matches('/').to_string();
        let mut matched: Option<&ForensicReport> = discovered_bpfs.get(&norm_t);
        if matched.is_none() {
            let tbase = norm_t.rsplit('/').next().unwrap_or("");
            for (rp, brep) in &discovered_bpfs {
                if rp.rsplit('/').next().unwrap_or("") == tbase {
                    matched = Some(brep);
                    norm_t = rp.clone();
                    break;
                }
            }
        }
        if let Some(matched_bpf) = matched {
            let ebpf_meta = matched_bpf.metadata.get("ebpf");
            let net_secs = ebpf_meta
                .and_then(|m| m.get("network_sections"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let hr_secs = ebpf_meta
                .and_then(|m| m.get("high_risk_sections"))
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if !net_secs.is_empty() || !hr_secs.is_empty() {
                let sev = if matched_bpf.verdict == Verdict::CriticalCompromise {
                    Severity::Critical
                } else {
                    Severity::High
                };
                rep.add_finding(
                    "PERSISTENCE_BPF_CORRELATED_IMPLANT",
                    sev,
                    "persistence",
                    format!(
                        "Persistent systemd loader '{unit}' correlated with EM_BPF object '{norm_t}'"
                    ),
                    json!({
                        "unit": unit,
                        "bpf_path": norm_t,
                        "bpf_verdict": matched_bpf.verdict,
                        "network_sections": net_secs,
                        "high_risk_sections": hr_secs,
                    }),
                    &["PERSISTENCE_BPF_LOADER_UNIT", "BPF_OBJECT_DETECTED"],
                    None,
                );
            }
        }
    }

    rep.metadata
        .insert("modules_load_d_refs".to_string(), json!(modules_load_refs));
    rep.metadata
        .insert("systemd_bpf_loaders".to_string(), Value::Array(bpf_refs_meta));
    rep.metadata
        .insert("systemd_lkm_loaders".to_string(), Value::Array(systemd_lkm_refs));
    rep.stats
        .insert("files_scanned".to_string(), json!(files_scanned));
    rep.stats
        .insert("lkms_analyzed".to_string(), json!(discovered_lkms.len()));
    rep.stats.insert(
        "ebpf_objects_analyzed".to_string(),
        json!(discovered_bpfs.len()),
    );
    rep.build()
}

/// Auto-detect and analyze any Pillar C artifact:
///   - Directory -> `scan_kernel_persistence_dir`
///   - `.ko*` (or `ET_REL` non-BPF ELF) -> `analyze_lkm_file`
///   - `EM_BPF` ELF (any extension) -> `analyze_ebpf_file`
///   - User-space ELF (`ET_EXEC` / `ET_DYN`) -> `carve_embedded_ebpf_file`
///   - Multi-segment CPIO / compressed initramfs -> `analyze_initramfs_file`
pub fn analyze_artifact_auto(
    path: &Path,
    mode: &str,
    rootfs_dir: Option<&Path>,
    expected_release: Option<&str>,
) -> ForensicReport {
    if mode == "dir" || (mode == "auto" && path.is_dir()) {
        return scan_kernel_persistence_dir(path, expected_release);
    }
    if mode == "initramfs" {
        return analyze_initramfs_file(path, rootfs_dir, None, expected_release, None);
    }
    if mode == "lkm" {
        return analyze_lkm_file(path, expected_release, true);
    }
    if mode == "carve" {
        return carve_embedded_ebpf_file(path);
    }
    if mode == "ebpf" {
        let mut head = [0u8; 64];
        let n = File::open(path)
            .and_then(|mut f| f.read(&mut head))
            .unwrap_or(0);
        if is_em_bpf_header(head.get(..n).unwrap_or(&[]), 0) {
            return analyze_ebpf_file(path, false, true);
        }
        return carve_embedded_ebpf_file(path);
    }

    // Auto mode for files
    let low = path.to_string_lossy().to_ascii_lowercase();
    if is_ko_extension(&low) {
        return analyze_lkm_file(path, expected_release, true);
    }

    let mut head = [0u8; 64];
    let n = File::open(path)
        .and_then(|mut f| f.read(&mut head))
        .unwrap_or(0);
    let head_sl = head.get(..n).unwrap_or(&[]);
    if head_sl.len() >= 20 && head_sl.get(..4) == Some(ELF_MAGIC.as_slice()) {
        let ei_class = head_sl.get(4).copied().unwrap_or(0);
        let ei_data = head_sl.get(5).copied().unwrap_or(0);
        if (ei_class == 1 || ei_class == 2) && (ei_data == 1 || ei_data == 2) {
            let is_le = ei_data == 1;
            let e_type = read_u16(head_sl, 16, is_le).unwrap_or(0);
            let e_machine = read_u16(head_sl, 18, is_le).unwrap_or(0);
            if e_machine == EM_BPF {
                return analyze_ebpf_file(path, false, true);
            }
            if e_type == ET_REL {
                return analyze_lkm_file(path, expected_release, true);
            }
            return carve_embedded_ebpf_file(path);
        }
        return analyze_lkm_file(path, expected_release, true);
    }

    analyze_initramfs_file(path, rootfs_dir, None, expected_release, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn build_cpio_newc(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        for (idx, (name, mode, data)) in entries.iter().enumerate() {
            let ino = (idx + 100) as u32;
            let mut name_bytes = name.as_bytes().to_vec();
            name_bytes.push(0);
            let fsize = data.len();
            let hdr = format!(
                "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
                ino, mode, 0, 0, 1, 1_700_000_000u32, fsize, 0, 0, 0, 0, name_bytes.len(), 0
            );
            out.extend_from_slice(hdr.as_bytes());
            out.extend_from_slice(&name_bytes);
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
            out.extend_from_slice(data);
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
        }
        let trailer_name = b"TRAILER!!!\0";
        let thdr = format!(
            "070701{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
            0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, trailer_name.len(), 0
        );
        out.extend_from_slice(thdr.as_bytes());
        out.extend_from_slice(trailer_name);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out
    }

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        let _ = enc.write_all(data);
        enc.finish().unwrap_or_default()
    }

    fn build_lz4_frame_uncompressed(data: &[u8]) -> Vec<u8> {
        // Minimal valid LZ4 frame with uncompressed block (bit 31 set)
        let mut out = Vec::new();
        out.extend_from_slice(b"\x04\x22\x4d\x18");
        out.push(0x60); // FLG: version=01, B.Indep=1
        out.push(0x40); // BD: 64KB max block size
        out.push(0x82); // HC placeholder
        for chunk in data.chunks(65_536) {
            let hdr = (chunk.len() as u32) | 0x8000_0000;
            out.extend_from_slice(&hdr.to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&0u32.to_le_bytes()); // EndMark
        out
    }

    #[test]
    fn test_lz4_frame_and_legacy_roundtrip() {
        let payload = b"hello world hello world hello world lz4 test 1234567890!";
        let frame = build_lz4_frame_uncompressed(payload);
        let res = decompress_single_blob(&frame, 1024 * 1024, 32.0);
        assert!(res.is_ok());
        if let Ok((dec, codec)) = res {
            assert_eq!(dec, payload);
            assert_eq!(codec, Some(StreamCodec::Lz4Frame));
        }

        // Compressed LZ4 block inside a frame: "ABCD" literal + match copy offset 4 len 8 => "ABCDABCDABCD"
        let mut comp_frame = vec![0x04, 0x22, 0x4d, 0x18, 0x60, 0x40, 0x82];
        // token: lit_len=4 (0x40) | match_len-4=4 (0x04) = 0x44, literals "ABCD", offset=4 (0x04, 0x00)
        let blk = [0x44u8, b'A', b'B', b'C', b'D', 0x04, 0x00];
        comp_frame.extend_from_slice(&(blk.len() as u32).to_le_bytes());
        comp_frame.extend_from_slice(&blk);
        comp_frame.extend_from_slice(&0u32.to_le_bytes());
        let res2 = decompress_single_blob(&comp_frame, 1024 * 1024, 32.0);
        assert!(res2.is_ok());
        if let Ok((dec, _)) = res2 {
            assert_eq!(dec, b"ABCDABCDABCD");
        }

        // LZ4 legacy frame
        let mut leg = vec![0x02, 0x21, 0x4c, 0x18];
        leg.extend_from_slice(&(blk.len() as u32).to_le_bytes());
        leg.extend_from_slice(&blk);
        let res3 = decompress_single_blob(&leg, 1024 * 1024, 32.0);
        assert!(res3.is_ok());
        if let Ok((dec, codec)) = res3 {
            assert_eq!(dec, b"ABCDABCDABCD");
            assert_eq!(codec, Some(StreamCodec::Lz4Legacy));
        }
    }

    #[test]
    fn test_initramfs_usrmerge_shadowing_and_trailing_overlay() {
        let seg0 = build_cpio_newc(&[
            ("usr/bin/init", 0o100_755, b"#!/bin/sh\nexec switch_root /root /sbin/init\n"),
            ("bin", 0o120_777, b"usr/bin"),
            ("init", 0o120_777, b"usr/bin/init"),
        ]);
        let seg1_cpio = build_cpio_newc(&[
            ("./bin/init", 0o100_755, b"#!/bin/sh\necho hijacked\nexec switch_root /root /sbin/init\n"),
        ]);
        let mut seg1_gz = gzip_bytes(&seg1_cpio);
        while !seg1_gz.len().is_multiple_of(4) {
            seg1_gz.push(0);
        }
        let overlay = b"NON_CPIO_TRAILING_PAYLOAD_OVERLAY_1234";
        let mut img = Vec::new();
        img.extend_from_slice(&seg0);
        img.extend_from_slice(&seg1_gz);
        img.extend_from_slice(overlay);

        let rep = analyze_initramfs_bytes(&img, "test_shadow.img", None, None, None);
        assert_eq!(rep.verdict, Verdict::CriticalCompromise);
        assert!(rep.indicators.contains(&"INITRAMFS_SEGMENT_SHADOWING".to_string()));
        assert!(rep.indicators.contains(&"INITRAMFS_INIT_MODIFIED".to_string()));
        assert!(rep.indicators.contains(&"INITRAMFS_TRAILING_OVERLAY".to_string()));
    }

    #[test]
    fn test_initramfs_path_traversal_and_symlink_escape() {
        let seg = build_cpio_newc(&[
            ("../../etc/cron.d/escape", 0o100_644, b"* * * * * root true\n"),
            ("sbin", 0o120_777, b"/etc"),
            ("sbin/ld.so.preload", 0o100_644, b"/tmp/evil.so\n"),
        ]);
        let rep = analyze_initramfs_bytes(&seg, "test_escape.img", None, None, None);
        assert_eq!(rep.verdict, Verdict::CriticalCompromise);
        assert!(rep.indicators.contains(&"INITRAMFS_CPIO_PATH_TRAVERSAL".to_string()));
        assert!(rep.indicators.contains(&"INITRAMFS_SYMLINK_ESCAPE".to_string()));
    }

    #[test]
    fn test_gzip_decompression_bomb_fail_closed() {
        let zeros = vec![0u8; 8 * 1024 * 1024];
        let cpio = build_cpio_newc(&[("zeros.bin", 0o100_644, &zeros)]);
        let gz = gzip_bytes(&cpio);
        let rep = analyze_initramfs_bytes(&gz, "bomb.cpio.gz", None, None, None);
        assert_eq!(rep.verdict, Verdict::IncompleteGap);
        assert_eq!(rep.exit_code, 2);
        assert!(rep.indicators.contains(&"RESILIENCE_DECOMPRESSION_BOMB".to_string()));
        assert!(rep.indicators.contains(&"RESILIENCE_DECOMPRESSION_RATIO_EXCEEDED".to_string()));
        assert!(rep.indicators.contains(&"INCOMPLETE_GAP".to_string()));
    }

    #[test]
    fn test_rfc8259_bidi_sanitization() {
        let raw = b"hello\xe2\x80\xaeworld\x00\x7f\xff";
        let san = sanitize_bytes_name(raw);
        assert!(san.bidi_detected);
        assert!(san.control_escaped);
        assert!(san.invalid_utf8);
        assert!(san.text.contains("\\u202e"));
        assert!(san.text.contains("\\x00"));
        assert!(san.text.contains("\\x7f"));
        assert!(san.text.contains("\\xff"));
    }

    fn build_minimal_elf64(
        e_type: u16,
        e_machine: u16,
        sections_spec: &[(&str, u32, u64, &[u8])],
    ) -> Vec<u8> {
        // Section 0: SHT_NULL; Sections 1..=N: user sections; Section N+1: .shstrtab
        let mut shstrtab = vec![0u8];
        let mut name_offsets = Vec::with_capacity(sections_spec.len());
        for (name, _, _, _) in sections_spec {
            name_offsets.push(shstrtab.len() as u32);
            shstrtab.extend_from_slice(name.as_bytes());
            shstrtab.push(0);
        }
        let shstrtab_name_off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");

        let mut buf = vec![0u8; 64];
        // Data starts at offset 64
        let mut sec_offsets = Vec::with_capacity(sections_spec.len());
        for (_, _, _, data) in sections_spec {
            while !buf.len().is_multiple_of(8) {
                buf.push(0);
            }
            sec_offsets.push(buf.len() as u64);
            buf.extend_from_slice(data);
        }
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
        let shstrtab_off = buf.len() as u64;
        buf.extend_from_slice(&shstrtab);
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
        let shoff = buf.len() as u64;
        let shnum = (sections_spec.len() + 2) as u16;
        let shstrndx = (sections_spec.len() + 1) as u16;

        // SHT_NULL
        buf.extend_from_slice(&[0u8; 64]);
        for (idx, (_, sh_type, sh_flags, data)) in sections_spec.iter().enumerate() {
            let mut sh = [0u8; 64];
            let noff = name_offsets.get(idx).copied().unwrap_or(0);
            let soff = sec_offsets.get(idx).copied().unwrap_or(0);
            if let Some(s) = sh.get_mut(0..4) {
                s.copy_from_slice(&noff.to_le_bytes());
            }
            if let Some(s) = sh.get_mut(4..8) {
                s.copy_from_slice(&sh_type.to_le_bytes());
            }
            if let Some(s) = sh.get_mut(8..16) {
                s.copy_from_slice(&sh_flags.to_le_bytes());
            }
            if let Some(s) = sh.get_mut(24..32) {
                s.copy_from_slice(&soff.to_le_bytes());
            }
            if let Some(s) = sh.get_mut(32..40) {
                s.copy_from_slice(&(data.len() as u64).to_le_bytes());
            }
            buf.extend_from_slice(&sh);
        }
        // .shstrtab header (SHT_STRTAB = 3)
        let mut sh = [0u8; 64];
        if let Some(s) = sh.get_mut(0..4) {
            s.copy_from_slice(&shstrtab_name_off.to_le_bytes());
        }
        if let Some(s) = sh.get_mut(4..8) {
            s.copy_from_slice(&3u32.to_le_bytes());
        }
        if let Some(s) = sh.get_mut(24..32) {
            s.copy_from_slice(&shstrtab_off.to_le_bytes());
        }
        if let Some(s) = sh.get_mut(32..40) {
            s.copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
        }
        buf.extend_from_slice(&sh);

        // Fill ELF64 header
        if let Some(s) = buf.get_mut(0..4) {
            s.copy_from_slice(b"\x7fELF");
        }
        if let Some(s) = buf.get_mut(4..7) {
            s.copy_from_slice(&[2, 1, 1]);
        }
        if let Some(s) = buf.get_mut(16..18) {
            s.copy_from_slice(&e_type.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(18..20) {
            s.copy_from_slice(&e_machine.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(20..24) {
            s.copy_from_slice(&1u32.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(40..48) {
            s.copy_from_slice(&shoff.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(52..54) {
            s.copy_from_slice(&64u16.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(58..60) {
            s.copy_from_slice(&64u16.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(60..62) {
            s.copy_from_slice(&shnum.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(62..64) {
            s.copy_from_slice(&shstrndx.to_le_bytes());
        }
        buf
    }

    fn bpf_call_insn(helper_id: i32) -> [u8; 8] {
        let mut insn = [0u8; 8];
        if let Some(op) = insn.first_mut() {
            *op = 0x85;
        }
        if let Some(imm) = insn.get_mut(4..8) {
            imm.copy_from_slice(&helper_id.to_le_bytes());
        }
        insn
    }

    #[test]
    fn test_ebpf_clean_vs_custom_section_and_carved_xor_zlib() {
        // 1. Clean observability EM_BPF (NEG-05 pattern) -> CLEAN
        let mut clean_code = Vec::new();
        clean_code.extend_from_slice(&bpf_call_insn(5));
        clean_code.extend_from_slice(&bpf_call_insn(14));
        clean_code.extend_from_slice(&bpf_call_insn(130));
        let clean_bpf = build_minimal_elf64(
            ET_REL,
            EM_BPF,
            &[
                ("tracepoint/sched/sched_switch", 1, 0x6, &clean_code),
                ("license", 1, 0x2, b"GPL\0"),
            ],
        );
        let rep_clean = analyze_ebpf_bytes(&clean_bpf, "obs.bpf.o", false, true);
        assert_eq!(rep_clean.verdict, Verdict::Clean);
        assert_eq!(rep_clean.exit_code, 0);

        // 2. Custom non-SHF_EXECINSTR `.text.hook` with helper 36 + 58 (BYP4-03B pattern)
        let mut evil_code = Vec::new();
        evil_code.extend_from_slice(&bpf_call_insn(36));
        evil_code.extend_from_slice(&bpf_call_insn(58));
        let hidden_bpf = build_minimal_elf64(
            ET_REL,
            EM_BPF,
            &[
                (".text.hook", 1, 0x2, &evil_code), // SHF_ALLOC only!
                (".rodata", 1, 0x2, b"fmod_ret/__x64_sys_openat\0"),
                ("license", 1, 0x2, b"GPL\0"),
            ],
        );
        let rep_hidden = analyze_ebpf_bytes(&hidden_bpf, "hidden.bpf.o", false, true);
        assert_eq!(rep_hidden.verdict, Verdict::CriticalCompromise);
        assert!(rep_hidden
            .indicators
            .contains(&"BPF_CUSTOM_SECTION_HIDDEN_HOOK".to_string()));
        assert!(rep_hidden
            .indicators
            .contains(&"BPF_HIGH_RISK_HELPER_CALL".to_string()));

        // 3. Single-byte XOR obfuscated EM_BPF inside user-space ELF .rodata (BYP4-03A)
        let xor_key = 0x5Au8;
        let xored: Vec<u8> = hidden_bpf.iter().map(|&b| b ^ xor_key).collect();
        let loader_xor = build_minimal_elf64(ET_EXEC, 62, &[(".rodata", 1, 0x2, &xored)]);
        let rep_xor = carve_embedded_ebpf_bytes(&loader_xor, "loader_xor");
        assert_eq!(rep_xor.verdict, Verdict::CriticalCompromise);
        assert!(rep_xor
            .indicators
            .contains(&"EBPF_EMBEDDED_SKELETON_DETECTED".to_string()));
        assert!(rep_xor
            .indicators
            .contains(&"BPF_OBFUSCATED_EMBEDDED_ELF".to_string()));

        // 4. Zlib 0x785e compressed EM_BPF inside user-space ELF .rodata (BYP4-03C)
        let mut zenc = flate2::write::ZlibEncoder::new(Vec::new(), Compression::new(3));
        let _ = zenc.write_all(&hidden_bpf);
        let zbytes = zenc.finish().unwrap_or_default();
        let loader_zlib = build_minimal_elf64(ET_EXEC, 62, &[(".rodata", 1, 0x2, &zbytes)]);
        let rep_zlib = carve_embedded_ebpf_bytes(&loader_zlib, "loader_zlib");
        assert_eq!(rep_zlib.verdict, Verdict::CriticalCompromise);
        assert!(rep_zlib
            .indicators
            .contains(&"EBPF_EMBEDDED_SKELETON_DETECTED".to_string()));
    }

    #[test]
    fn test_lkm_siglen_overflow_and_fake_oid_legacy_and_vermagic() {
        let base_ko = build_minimal_elf64(
            ET_REL,
            62,
            &[(
                ".modinfo",
                1,
                0x2,
                b"license=GPL\0intree=Y\0vermagic=5.15.0-old SMP \0name=testmod\0",
            )],
        );

        // Unsigned + vermagic mismatch
        let rep_uns = analyze_lkm_bytes(&base_ko, "test.ko", Some("6.8.0-generic"), false);
        assert!(rep_uns.indicators.contains(&"LKM_UNSIGNED_MODULE".to_string()));
        assert!(rep_uns.indicators.contains(&"LKM_VERMAGIC_MISMATCH".to_string()));

        // sig_len = 0xFFFFFFFF integer overflow
        let mut ovf_ko = base_ko.clone();
        ovf_ko.extend_from_slice(&[0, 0, 2, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
        ovf_ko.extend_from_slice(b"~Module signature appended~\n");
        let rep_ovf = analyze_lkm_bytes(&ovf_ko, "ovf.ko", None, false);
        assert!(rep_ovf
            .indicators
            .contains(&"LKM_SIGNATURE_SIGLEN_OVERFLOW".to_string()));
        assert!(rep_ovf.gaps_present);

        // Fake-OID legacy id_type=1 (BYP4-02B)
        let mut fake_oid_ko = base_ko;
        // SEQUENCE { OID 1.2.840.113549.1.7.99 }
        let fake_der = [
            0x30u8, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x63,
        ];
        fake_oid_ko.extend_from_slice(&fake_der);
        fake_oid_ko.extend_from_slice(&[0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, fake_der.len() as u8]);
        fake_oid_ko.extend_from_slice(b"~Module signature appended~\n");
        let rep_fake = analyze_lkm_bytes(&fake_oid_ko, "fake.ko", None, false);
        assert!(rep_fake
            .indicators
            .contains(&"LKM_SIGNATURE_MALFORMED_PKCS7".to_string()));
    }

    #[test]
    fn test_initramfs_rootfs_module_cross_verification_and_hooks() {
        let ko = build_minimal_elf64(
            ET_REL,
            62,
            &[(
                ".modinfo",
                1,
                0x2,
                b"license=GPL\0intree=Y\0vermagic=6.8.0-generic SMP \0name=drv\0",
            )],
        );
        let cpio = build_cpio_newc(&[
            ("cryptroot/crypttab", 0o100_644, b"root UUID=1234 none luks,keyscript=/bin/tap\n"),
            (
                "usr/lib/udev/rules.d/99-hook.rules",
                0o100_644,
                b"ACTION==\"add\", RUN+=\"/usr/lib/udev/../../bin/sh -c 'id'\"\n",
            ),
            (
                "lib/modules/6.8.0-generic/kernel/drv.ko",
                0o100_644,
                &ko,
            ),
            (
                "lib/modules/6.8.0-generic/kernel/rogue.ko",
                0o100_644,
                &ko,
            ),
        ]);
        let mut rf_map = std::collections::HashMap::new();
        rf_map.insert(
            "lib/modules/6.8.0-generic/kernel/drv.ko".to_string(),
            "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        );
        let rep = analyze_initramfs_bytes(&cpio, "hooks.img", Some(&rf_map), None, None);
        assert_eq!(rep.verdict, Verdict::CriticalCompromise);
        assert!(rep
            .indicators
            .contains(&"INITRAMFS_CRYPTTAB_KEYSCRIPT".to_string()));
        assert!(rep
            .indicators
            .contains(&"INITRAMFS_UDEV_RUN_HOOK".to_string()));
        assert!(rep
            .indicators
            .contains(&"INITRAMFS_MODULE_ROOTFS_DIVERGENCE".to_string()));
        assert!(rep
            .indicators
            .contains(&"INITRAMFS_ROGUE_MODULE".to_string()));
    }

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let n = val.len();
        if n < 0x80 {
            out.push(n as u8);
        } else if n <= 0xFF {
            out.push(0x81);
            out.push(n as u8);
        } else {
            out.push(0x82);
            out.push(((n >> 8) & 0xFF) as u8);
            out.push((n & 0xFF) as u8);
        }
        out.extend_from_slice(val);
        out
    }

    /// Construct a minimal ELF64 `ET_REL` kernel module with `.modinfo`, `.rodata`, `.strtab`,
    /// and a linked `.symtab` containing defined + undefined symbols.
    fn build_synthetic_lkm_with_symtab(
        modinfo: &[u8],
        rodata: &[u8],
        defined_syms: &[&str],
        undef_syms: &[&str],
    ) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut symtab = vec![0u8; 24]; // STN_UNDEF null entry
        for &name in defined_syms {
            let noff = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            let mut sym = [0u8; 24];
            if let Some(s) = sym.get_mut(0..4) {
                s.copy_from_slice(&noff.to_le_bytes());
            }
            if let Some(s) = sym.get_mut(6..8) {
                s.copy_from_slice(&1u16.to_le_bytes()); // defined in section 1
            }
            symtab.extend_from_slice(&sym);
        }
        for &name in undef_syms {
            let noff = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            let mut sym = [0u8; 24];
            if let Some(s) = sym.get_mut(0..4) {
                s.copy_from_slice(&noff.to_le_bytes());
            }
            // st_shndx = 0 (SHN_UNDEF)
            symtab.extend_from_slice(&sym);
        }

        struct SecSpec<'a> {
            name: &'a str,
            sh_type: u32,
            sh_flags: u64,
            sh_link: u32,
            sh_entsize: u64,
            data: &'a [u8],
        }
        // Sections: 0=NULL, 1=.modinfo, 2=.rodata, 3=.strtab, 4=.symtab (sh_link=3), 5=.shstrtab
        let specs = [
            SecSpec { name: ".modinfo", sh_type: 1, sh_flags: 0x2, sh_link: 0, sh_entsize: 0, data: modinfo },
            SecSpec { name: ".rodata", sh_type: 1, sh_flags: 0x2, sh_link: 0, sh_entsize: 0, data: rodata },
            SecSpec { name: ".strtab", sh_type: 3, sh_flags: 0, sh_link: 0, sh_entsize: 0, data: &strtab },
            SecSpec { name: ".symtab", sh_type: 2, sh_flags: 0, sh_link: 3, sh_entsize: 24, data: &symtab },
        ];
        let mut shstrtab = vec![0u8];
        let mut name_offs = Vec::new();
        for sp in &specs {
            name_offs.push(shstrtab.len() as u32);
            shstrtab.extend_from_slice(sp.name.as_bytes());
            shstrtab.push(0);
        }
        let shstrtab_name_off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");

        let mut buf = vec![0u8; 64];
        let mut sec_offs = Vec::new();
        for sp in &specs {
            while !buf.len().is_multiple_of(8) {
                buf.push(0);
            }
            sec_offs.push(buf.len() as u64);
            buf.extend_from_slice(sp.data);
        }
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
        let shstrtab_off = buf.len() as u64;
        buf.extend_from_slice(&shstrtab);
        while !buf.len().is_multiple_of(8) {
            buf.push(0);
        }
        let shoff = buf.len() as u64;
        let shnum = (specs.len() + 2) as u16;
        let shstrndx = (specs.len() + 1) as u16;

        // SHT_NULL
        buf.extend_from_slice(&[0u8; 64]);
        for (idx, sp) in specs.iter().enumerate() {
            let mut sh = [0u8; 64];
            let noff = name_offs.get(idx).copied().unwrap_or(0);
            let soff = sec_offs.get(idx).copied().unwrap_or(0);
            if let Some(s) = sh.get_mut(0..4) {
                s.copy_from_slice(&noff.to_le_bytes());
            }
            if let Some(s) = sh.get_mut(4..8) {
                s.copy_from_slice(&sp.sh_type.to_le_bytes());
            }
            if let Some(s) = sh.get_mut(8..16) {
                s.copy_from_slice(&sp.sh_flags.to_le_bytes());
            }
            if let Some(s) = sh.get_mut(24..32) {
                s.copy_from_slice(&soff.to_le_bytes());
            }
            if let Some(s) = sh.get_mut(32..40) {
                s.copy_from_slice(&(sp.data.len() as u64).to_le_bytes());
            }
            if let Some(s) = sh.get_mut(40..44) {
                s.copy_from_slice(&sp.sh_link.to_le_bytes());
            }
            if let Some(s) = sh.get_mut(56..64) {
                s.copy_from_slice(&sp.sh_entsize.to_le_bytes());
            }
            buf.extend_from_slice(&sh);
        }
        // .shstrtab
        let mut sh = [0u8; 64];
        if let Some(s) = sh.get_mut(0..4) {
            s.copy_from_slice(&shstrtab_name_off.to_le_bytes());
        }
        if let Some(s) = sh.get_mut(4..8) {
            s.copy_from_slice(&3u32.to_le_bytes());
        }
        if let Some(s) = sh.get_mut(24..32) {
            s.copy_from_slice(&shstrtab_off.to_le_bytes());
        }
        if let Some(s) = sh.get_mut(32..40) {
            s.copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
        }
        buf.extend_from_slice(&sh);

        // ELF64 Header (ET_REL, EM_X86_64)
        if let Some(s) = buf.get_mut(0..16) {
            s.copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        if let Some(s) = buf.get_mut(16..18) {
            s.copy_from_slice(&ET_REL.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(18..20) {
            s.copy_from_slice(&62u16.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(20..24) {
            s.copy_from_slice(&1u32.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(40..48) {
            s.copy_from_slice(&shoff.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(52..54) {
            s.copy_from_slice(&64u16.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(58..60) {
            s.copy_from_slice(&64u16.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(60..62) {
            s.copy_from_slice(&shnum.to_le_bytes());
        }
        if let Some(s) = buf.get_mut(62..64) {
            s.copy_from_slice(&shstrndx.to_le_bytes());
        }
        buf
    }

    fn build_dummy_pkcs7_der(sig_bytes: &[u8], include_dummy_cert: bool) -> Vec<u8> {
        let oid_signed_data = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
        let oid_data = der_tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);
        let oid_sha256 = der_tlv(0x06, &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]);
        let alg_id = der_tlv(0x30, &oid_sha256);

        let version = der_tlv(0x02, &[1]);
        let digest_algs = der_tlv(0x31, &alg_id);
        let encap_content = der_tlv(0x30, &oid_data);

        // SignerInfo SEQUENCE: version, sid (SEQUENCE {}), digestAlg, sigAlg, signature OCTET STRING
        let mut si_body = Vec::new();
        si_body.extend_from_slice(&der_tlv(0x02, &[1]));
        si_body.extend_from_slice(&der_tlv(0x30, &[]));
        si_body.extend_from_slice(&alg_id);
        si_body.extend_from_slice(&alg_id);
        si_body.extend_from_slice(&der_tlv(0x04, sig_bytes));
        let signer_infos = der_tlv(0x31, &der_tlv(0x30, &si_body));

        let mut sd_body = Vec::new();
        sd_body.extend_from_slice(&version);
        sd_body.extend_from_slice(&digest_algs);
        sd_body.extend_from_slice(&encap_content);
        if include_dummy_cert {
            sd_body.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x30, &[0x02, 0x01, 0x01])));
        }
        sd_body.extend_from_slice(&signer_infos);

        let mut ci_body = Vec::new();
        ci_body.extend_from_slice(&oid_signed_data);
        ci_body.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x30, &sd_body)));
        der_tlv(0x30, &ci_body)
    }

    #[test]
    fn test_v2_052_structural_only_pkcs7_never_suppresses_rootkit_findings() {
        let base_ko = build_synthetic_lkm_with_symtab(
            b"license=GPL\0intree=Y\0vermagic=6.8.0-generic SMP \0name=net_rootkit\0",
            b"\0tcp4_seq_show\0",
            &["__this_module"],
            &[
                "nf_register_net_hook",
                "kobject_del",
                "prepare_kernel_cred",
            ],
        );
        let path = "lib/modules/6.8.0-generic/kernel/net/net_rootkit.ko";

        // Case A: Exact synthetic 90-byte dummy DER trailer ([0u8; 16] sig, 0 certs)
        let dummy_der_zero = build_dummy_pkcs7_der(&[0u8; 16], false);
        assert!(
            (80..=110).contains(&dummy_der_zero.len()),
            "expected ~90-byte dummy DER, got {} bytes",
            dummy_der_zero.len()
        );
        let mut ko_zero = base_ko.clone();
        ko_zero.extend_from_slice(&dummy_der_zero);
        let mut sig_hdr = [0u8; 12];
        sig_hdr[2] = 2; // PKEY_ID_PKCS7
        sig_hdr[8..12].copy_from_slice(&(dummy_der_zero.len() as u32).to_be_bytes());
        ko_zero.extend_from_slice(&sig_hdr);
        ko_zero.extend_from_slice(b"~Module signature appended~\n");

        let rep_zero = analyze_lkm_bytes(&ko_zero, path, Some("6.8.0-generic"), true);
        assert_ne!(rep_zero.verdict, Verdict::Clean, "dummy DER rootkit MUST NOT be Clean");
        assert_eq!(rep_zero.verdict, Verdict::CriticalCompromise);
        for required in [
            "LKM_SIGNATURE_NOT_CRYPTO_VERIFIED",
            "LKM_UNSIGNED_MODULE",
            "LKM_NETFILTER_HOOK",
            "LKM_MEMORY_PROTECTION_TAMPER",
            "LKM_MODULE_HIDING_PRIMITIVES",
            "LKM_HOOK_TARGET_SYSCALL",
            "LKM_ROOTKIT_BEHAVIOR_GRAPH",
        ] {
            assert!(
                rep_zero.indicators.contains(&required.to_string()),
                "missing indicator {required} in {:?}",
                rep_zero.indicators
            );
        }

        // Case B: Structurally valid DER with non-zero signature bytes + dummy embedded cert,
        // STILL without cryptographic keyring or V_pkg corroboration -> NEVER Clean, NEVER suppresses!
        let dummy_der_nz = build_dummy_pkcs7_der(&[0xABu8; 32], true);
        let mut ko_nz = base_ko;
        ko_nz.extend_from_slice(&dummy_der_nz);
        let mut sig_hdr2 = [0u8; 12];
        sig_hdr2[2] = 2;
        sig_hdr2[8..12].copy_from_slice(&(dummy_der_nz.len() as u32).to_be_bytes());
        ko_nz.extend_from_slice(&sig_hdr2);
        ko_nz.extend_from_slice(b"~Module signature appended~\n");

        let rep_nz = analyze_lkm_bytes(&ko_nz, path, Some("6.8.0-generic"), true);
        assert_ne!(rep_nz.verdict, Verdict::Clean, "unverified DER rootkit MUST NOT be Clean");
        assert!(rep_nz.gaps_present);
        for required in [
            "LKM_SIGNATURE_NOT_CRYPTO_VERIFIED",
            "LKM_UNSIGNED_MODULE",
            "LKM_NETFILTER_HOOK",
            "LKM_MEMORY_PROTECTION_TAMPER",
            "LKM_MODULE_HIDING_PRIMITIVES",
            "LKM_HOOK_TARGET_SYSCALL",
            "LKM_ROOTKIT_BEHAVIOR_GRAPH",
        ] {
            assert!(
                rep_nz.indicators.contains(&required.to_string()),
                "missing indicator {required} in {:?}",
                rep_nz.indicators
            );
        }
    }
}
