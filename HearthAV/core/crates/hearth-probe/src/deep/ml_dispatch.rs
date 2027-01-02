// SPDX-License-Identifier: GPL-2.0-only
//! Shared ML artifact tail-scan dispatcher and giant archive view-budget ceilings.

use std::path::Path;

use crate::types::Signal;
use super::ml_gguf::run_ml_artifact_checks;

const PKG_ARCHIVE_EXTS: &[&str] = &["nupkg", "jar", "zap"];
const MAX_PKG_ARCHIVE_VIEWS: usize = 128;
const MAX_PKG_ARCHIVE_STAGE1_BYTES: usize = 1024 * 1024;
const MAX_ST_TAIL_SCAN_BYTES: usize = 4 * 1024 * 1024;
const MAX_ST_TAIL_HALF_BYTES: usize = 2 * 1024 * 1024;

fn scan_st_tail_chunk(
    path: &Path,
    tail: &[u8],
    collector: &mut Vec<Signal>,
    coverage_gaps: &mut Vec<String>,
    tail_label: &str,
) {
    if tail.len() < 2 {
        return;
    }
    let s0 = crate::stage0::inspect_containers_and_carve(path, tail);
    for lim in s0.limits {
        crate::push_unique_gap(coverage_gaps, lim);
    }
    for (code, sev, detail) in s0.signals {
        let mitre = crate::map_mitre(&code, "");
        collector.push(Signal::new(code, sev, mitre, format!("[{tail_label}] {detail}"), "stage0"));
    }
    if crate::stage3::is_binary_or_bytecode(path, tail) {
        crate::run_binary_pipeline(path, tail, collector, coverage_gaps, tail_label);
    } else {
        crate::run_text_pipeline(path, tail, collector, coverage_gaps, None, tail_label);
    }
    for (ivname, ivbytes) in s0.extracted_views.into_iter().take(16) {
        if ivbytes.len() < 2 { continue; }
        let ivpath = crate::virtual_path_from_view(&ivname, path);
        let lbl = format!("{tail_label}!{ivname}");
        let _ = run_ml_artifact_checks(&ivpath, &ivbytes, Some(ivbytes.len() as u64), collector, coverage_gaps);
        if crate::stage3::is_binary_or_bytecode(&ivpath, &ivbytes) {
            crate::run_binary_pipeline(&ivpath, &ivbytes, collector, coverage_gaps, &lbl);
        } else {
            crate::run_text_pipeline(&ivpath, &ivbytes, collector, coverage_gaps, None, &lbl);
        }
    }
}

/// Run ML artifact checks and scan any non-zero unreferenced SafeTensors trailing tail via Stages 0..3.
pub(crate) fn run_ml_and_tail(
    path: &Path,
    data: &[u8],
    total_file_size: Option<u64>,
    collector: &mut Vec<Signal>,
    coverage_gaps: &mut Vec<String>,
    view_label: &str,
) {
    let Some(tail_off) = run_ml_artifact_checks(path, data, total_file_size, collector, coverage_gaps) else {
        return;
    };
    let Some(rem) = data.get(tail_off..).filter(|s| s.len() >= 2) else {
        return;
    };
    let tail_label = if view_label.is_empty() {
        "st_tail".to_string()
    } else {
        format!("{view_label}!st_tail")
    };
    if rem.len() > MAX_ST_TAIL_SCAN_BYTES {
        if let Some(head) = rem.get(..MAX_ST_TAIL_HALF_BYTES) {
            scan_st_tail_chunk(path, head, collector, coverage_gaps, &tail_label);
        }
        if let Some(tail) = rem.get(rem.len().saturating_sub(MAX_ST_TAIL_HALF_BYTES)..) {
            scan_st_tail_chunk(path, tail, collector, coverage_gaps, &tail_label);
        }
    } else {
        scan_st_tail_chunk(path, rem, collector, coverage_gaps, &tail_label);
    }
}

fn pkg_member_priority(vname: &str) -> (u8, usize) {
    let low = vname.to_ascii_lowercase();
    let prio = if low.ends_with(".nuspec")
        || low.ends_with(".ps1")
        || low.ends_with(".psm1")
        || low.ends_with(".sh")
        || low.ends_with(".py")
        || low.ends_with("manifest.mf")
        || low.ends_with(".targets")
        || low.ends_with(".props")
        || low.ends_with(".class")
        || low.ends_with(".jar")
        || low.ends_with(".elf")
        || low.ends_with(".wasm")
        || low.ends_with(".pyc")
        || low.ends_with(".luac")
    {
        0
    } else if low.ends_with(".js")
        || low.ends_with(".ts")
        || low.ends_with(".json")
        || low.ends_with(".xml")
        || low.ends_with(".yml")
        || low.ends_with(".yaml")
        || low.ends_with(".dll")
        || low.ends_with(".so")
    {
        1
    } else {
        2
    };
    (prio, low.len())
}

/// Apply bounded view count and byte ceilings for giant `.nupkg`/`.jar`/`.zap` archives.
pub(crate) fn cap_pkg_archive_views(
    root_path: &Path,
    views: &mut Vec<(String, Vec<u8>)>,
    gaps: &mut Vec<String>,
) -> Option<usize> {
    let ext = root_path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    if !PKG_ARCHIVE_EXTS.contains(&ext.as_str()) || views.is_empty() {
        return None;
    }
    let total_bytes: usize = views.iter().map(|(_, b)| b.len()).sum();
    if views.len() <= MAX_PKG_ARCHIVE_VIEWS && total_bytes <= MAX_PKG_ARCHIVE_STAGE1_BYTES {
        return Some(MAX_PKG_ARCHIVE_STAGE1_BYTES);
    }
    views.sort_by_key(|(name, body)| {
        let (p, _) = pkg_member_priority(name);
        (p, body.len())
    });
    let mut kept = Vec::with_capacity(views.len().min(MAX_PKG_ARCHIVE_VIEWS));
    let mut used = 0usize;
    let mut capped = false;
    for (name, mut body) in std::mem::take(views) {
        if kept.len() >= MAX_PKG_ARCHIVE_VIEWS || used >= MAX_PKG_ARCHIVE_STAGE1_BYTES {
            capped = true;
            break;
        }
        let rem = MAX_PKG_ARCHIVE_STAGE1_BYTES.saturating_sub(used);
        if body.len() > rem {
            body.truncate(rem);
            capped = true;
            kept.push((name, body));
            break;
        }
        used = used.saturating_add(body.len());
        kept.push((name, body));
    }
    *views = kept;
    if capped {
        crate::push_unique_gap(gaps, "engine:archive_view_budget_capped".to_string());
    }
    Some(MAX_PKG_ARCHIVE_STAGE1_BYTES)
}
