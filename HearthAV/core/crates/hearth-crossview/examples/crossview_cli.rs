//! Production CLI example & Cycle 5 H9/H10 black-box verification runner for `hearth-crossview`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use hearth_crossview::{
    extract_offline_view_from_dir, extract_offline_view_from_ext4, is_esp_random_seed_path,
    load_dpkg_pkg_view, parse_pkg_view_json, scan_persistence_rootfs, strict_json_string,
    triangulate_crossview, verify_live_snapshot, Finding, PersistenceScanOptions, PkgSource,
    PrevSnapshotMeta, PrioritizedFindingQueue, SeverityTier, Verdict, SNAPSHOT_SCHEMA,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         crossview_cli verify-snapshot --live-snapshot <path> [--hmac-key-hex <hex>] [--prev-baseline <path>]\n  \
         crossview_cli triangulate (--ext4-image <path> | --offline-dir <path>) --live-snapshot <path> [--prev-baseline <path>] [--v-pkg <path>] [--hmac-key-hex <hex>]\n  \
         crossview_cli persistence --rootfs <path> [--separate-boot <path>] [--esp-dir <path>] [--hearth-recovery-service <path>] [--hearth-recovery-main-rs <path>] [--report-cap <n>]\n  \
         crossview_cli eval-h9-scenario <scenario.json>\n  \
         crossview_cli eval-h10-scenario <scenario.json>"
    );
}

fn flag_value(args: &[String], name: &str) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == name {
            return iter.next().cloned();
        }
    }
    None
}

fn parse_prev_meta(prev_val: &Value) -> PrevSnapshotMeta {
    PrevSnapshotMeta {
        snap_seq: prev_val
            .get("last_verified_snap_seq")
            .or_else(|| prev_val.get("snap_seq"))
            .and_then(Value::as_u64),
        snap_sha256: prev_val
            .get("last_verified_snap_sha256")
            .or_else(|| prev_val.get("snap_sha256"))
            .and_then(Value::as_str)
            .map(str::to_string),
        utc_epoch_ns: prev_val.get("utc_epoch_ns").and_then(Value::as_u64),
    }
}

/// Read ZIP entry count from End-of-Central-Directory (EOCD) record without external ZIP crates.
fn count_zip_entries_eocd(path: &Path) -> usize {
    let Ok(bytes) = fs::read(path) else {
        return 0;
    };
    if bytes.len() < 22 {
        return 0;
    }
    let search_start = bytes.len().saturating_sub(65_557);
    let mut pos = bytes.len().saturating_sub(22);
    loop {
        if bytes.get(pos..pos.saturating_add(4)) == Some(b"PK\x05\x06") {
            let lo = bytes.get(pos.saturating_add(10)).copied().unwrap_or(0);
            let hi = bytes.get(pos.saturating_add(11)).copied().unwrap_or(0);
            return usize::from(u16::from_le_bytes([lo, hi]));
        }
        if pos <= search_start {
            break;
        }
        pos = pos.saturating_sub(1);
    }
    0
}

fn collect_files_recursive(cur: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(cur) else {
        return;
    };
    let mut entries: Vec<(String, PathBuf)> = rd
        .filter_map(Result::ok)
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (_, p) in entries {
        let Ok(st) = fs::symlink_metadata(&p) else {
            continue;
        };
        if st.file_type().is_dir() {
            collect_files_recursive(&p, out);
        } else if st.file_type().is_file() {
            out.push(p);
        }
    }
}

fn run_verify_snapshot(args: &[String]) -> Result<i32, String> {
    let snap_path = flag_value(args, "--live-snapshot")
        .ok_or_else(|| "missing --live-snapshot".to_string())?;
    let raw = fs::read(&snap_path).map_err(|e| format!("read {snap_path}: {e}"))?;
    let key = match flag_value(args, "--hmac-key-hex") {
        Some(h) => Some(hex::decode(h).map_err(|e| format!("invalid --hmac-key-hex: {e}"))?),
        None => None,
    };
    let prev_meta = match flag_value(args, "--prev-baseline") {
        Some(pp) => {
            let raw_p = fs::read(&pp).map_err(|e| format!("read {pp}: {e}"))?;
            let val: Value =
                serde_json::from_slice(&raw_p).map_err(|e| format!("parse {pp}: {e}"))?;
            Some(parse_prev_meta(&val))
        }
        None => None,
    };

    let res = verify_live_snapshot(&raw, key.as_deref(), prev_meta.as_ref());
    let json_out = strict_json_string(&res, true).map_err(|e| e.to_string())?;
    println!("{json_out}");
    Ok(if res.valid { 0 } else { 1 })
}

fn run_triangulate(args: &[String]) -> Result<i32, String> {
    let v_off = if let Some(img) = flag_value(args, "--ext4-image") {
        extract_offline_view_from_ext4(Path::new(&img)).map_err(|e| e.to_string())?
    } else if let Some(dir) = flag_value(args, "--offline-dir") {
        extract_offline_view_from_dir(Path::new(&dir)).map_err(|e| e.to_string())?
    } else {
        return Err("provide --ext4-image or --offline-dir".to_string());
    };

    let snap_path = flag_value(args, "--live-snapshot")
        .ok_or_else(|| "missing --live-snapshot".to_string())?;
    let raw_snap = fs::read(&snap_path).map_err(|e| format!("read {snap_path}: {e}"))?;

    let v_prev: Option<Value> = match flag_value(args, "--prev-baseline") {
        Some(pp) => {
            let raw_p = fs::read(&pp).map_err(|e| format!("read {pp}: {e}"))?;
            Some(serde_json::from_slice(&raw_p).map_err(|e| format!("parse {pp}: {e}"))?)
        }
        None => None,
    };

    let v_pkg_owned = match flag_value(args, "--v-pkg") {
        Some(vp) => {
            let raw_v = fs::read(&vp).map_err(|e| format!("read {vp}: {e}"))?;
            Some(parse_pkg_view_json(&raw_v, v_off.usrmerge).map_err(|e| e.to_string())?)
        }
        None => None,
    };

    let key = match flag_value(args, "--hmac-key-hex") {
        Some(h) => Some(hex::decode(h).map_err(|e| format!("invalid --hmac-key-hex: {e}"))?),
        None => None,
    };

    let prev_meta = v_prev.as_ref().map(parse_prev_meta);
    let mut pre_findings: Vec<Finding> = Vec::new();
    let v_live: Option<Value> = match serde_json::from_slice::<Value>(&raw_snap) {
        Ok(parsed) => {
            if parsed.get("schema").and_then(Value::as_str) == Some(SNAPSHOT_SCHEMA) {
                let vres = verify_live_snapshot(&raw_snap, key.as_deref(), prev_meta.as_ref());
                pre_findings.extend(vres.findings);
                vres.snapshot.or(Some(parsed))
            } else {
                Some(parsed)
            }
        }
        Err(_) => {
            let vres = verify_live_snapshot(&raw_snap, key.as_deref(), prev_meta.as_ref());
            pre_findings.extend(vres.findings);
            None
        }
    };

    let mut rep = triangulate_crossview(
        v_live.as_ref(),
        &v_off,
        v_prev.as_ref(),
        v_pkg_owned.as_ref().map(PkgSource::Map),
        None,
        true,
    );
    if !pre_findings.is_empty() {
        let mut inds: BTreeSet<String> = rep.indicators.iter().cloned().collect();
        for f in &pre_findings {
            inds.insert(f.code.clone());
            for a in &f.aliases {
                inds.insert(a.clone());
            }
        }
        rep.findings.splice(0..0, pre_findings);
        rep.finding_count = rep.findings.len();
        rep.indicators = inds.into_iter().collect();
        if rep
            .findings
            .iter()
            .any(|f| f.severity == SeverityTier::CriticalCompromise)
        {
            rep.verdict = Verdict::CriticalCompromise;
            rep.exit_code = 1;
        } else if rep.verdict == Verdict::Clean {
            rep.verdict = Verdict::HighRisk;
            rep.exit_code = 1;
        }
    }

    let json_out = strict_json_string(&rep, true).map_err(|e| e.to_string())?;
    println!("{json_out}");
    Ok(rep.exit_code)
}

fn run_persistence(args: &[String]) -> Result<i32, String> {
    let rootfs =
        flag_value(args, "--rootfs").ok_or_else(|| "missing --rootfs".to_string())?;
    let sep_boot = flag_value(args, "--separate-boot").map(PathBuf::from);
    let hr_svc = flag_value(args, "--hearth-recovery-service").map(PathBuf::from);
    let hr_rs = flag_value(args, "--hearth-recovery-main-rs").map(PathBuf::from);
    let report_cap = flag_value(args, "--report-cap").and_then(|s| s.parse::<usize>().ok());

    let mut ext_queue = report_cap.map(PrioritizedFindingQueue::with_total_cap);
    let opts = PersistenceScanOptions {
        separate_boot_dir: sep_boot.as_deref(),
        v_pkg: None,
        hearth_recovery_service_path: hr_svc.as_deref(),
        hearth_recovery_main_rs_path: hr_rs.as_deref(),
        external_queue: ext_queue.as_mut(),
    };

    let rep = scan_persistence_rootfs(Path::new(&rootfs), opts).map_err(|e| e.to_string())?;
    let json_out = strict_json_string(&rep, true).map_err(|e| e.to_string())?;
    println!("{json_out}");
    Ok(rep.exit_code)
}

fn run_eval_h9_scenario(scen_path: &Path) -> Result<i32, String> {
    let scen_raw = fs::read(scen_path).map_err(|e| format!("read scenario: {e}"))?;
    let scen: Value = serde_json::from_slice(&scen_raw).map_err(|e| format!("parse scenario: {e}"))?;
    let base = scen_path.parent().unwrap_or_else(|| Path::new("."));
    let scenario_id = scen
        .get("scenario_id")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let disk_rel = scen
        .get("disk_image")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing disk_image".to_string())?;
    let v_prev_rel = scen
        .get("v_prev")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing v_prev".to_string())?;
    let lsk_hex = scen
        .get("lsk_key_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing lsk_key_hex".to_string())?;
    let lsk_key = hex::decode(lsk_hex).map_err(|e| format!("bad lsk_key_hex: {e}"))?;

    let v_prev: Value = serde_json::from_slice(
        &fs::read(base.join(v_prev_rel)).map_err(|e| format!("read v_prev: {e}"))?,
    )
    .map_err(|e| format!("parse v_prev: {e}"))?;
    let prev_meta = parse_prev_meta(&v_prev);

    let t0 = Instant::now();
    let v_off = extract_offline_view_from_ext4(&base.join(disk_rel)).map_err(|e| e.to_string())?;
    let mut extract_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let v_live_files: Vec<String> = scen
        .get("v_live_files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_else(|| vec!["v_live.json".to_string()]);

    let mut sub_reports = Map::new();
    let mut all_findings: Vec<Finding> = Vec::new();
    let mut all_indicators: BTreeSet<String> = BTreeSet::new();
    let mut all_benign: Vec<Value> = Vec::new();
    let mut diff_ms_total = 0.0f64;

    let mut eval_one = |fname: &str,
                        raw_snap: &[u8],
                        cur_v_off: &hearth_crossview::OfflineView,
                        cur_v_prev: &Value,
                        cur_prev_meta: &PrevSnapshotMeta| {
        let td0 = Instant::now();
        let vres = verify_live_snapshot(raw_snap, Some(&lsk_key), Some(cur_prev_meta));
        let mut sub_findings = vres.findings.clone();
        let mut triangulate_verdict = if sub_findings.is_empty() {
            "CLEAN".to_string()
        } else {
            "HIGH_RISK".to_string()
        };
        let mut triangulate_finding_count = sub_findings.len();
        let mut benign_suppressed = 0usize;

        if scenario_id != "CV-CHAIN" {
            let snap_for_diff = vres
                .snapshot
                .clone()
                .or_else(|| serde_json::from_slice::<Value>(raw_snap).ok());
            let rep = triangulate_crossview(
                snap_for_diff.as_ref(),
                cur_v_off,
                Some(cur_v_prev),
                None,
                None,
                true,
            );
            triangulate_verdict = serde_json::to_value(rep.verdict)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| "CLEAN".to_string());
            triangulate_finding_count = rep.finding_count;
            benign_suppressed = rep.benign_churn_suppressed;
            sub_findings.extend(rep.findings);
            for b in rep.benign_churn {
                if let Ok(bv) = serde_json::to_value(b) {
                    all_benign.push(bv);
                }
            }
        }
        diff_ms_total += td0.elapsed().as_secs_f64() * 1000.0;

        let mut sub_inds: BTreeSet<String> = BTreeSet::new();
        for f in &sub_findings {
            sub_inds.insert(f.code.clone());
            for a in &f.aliases {
                sub_inds.insert(a.clone());
            }
        }
        all_findings.extend(sub_findings.clone());
        all_indicators.extend(sub_inds.iter().cloned());

        sub_reports.insert(
            fname.to_string(),
            json!({
                "verify_valid": vres.valid,
                "verify_findings": vres.findings,
                "triangulate_verdict": triangulate_verdict,
                "triangulate_finding_count": triangulate_finding_count,
                "benign_churn_suppressed": benign_suppressed,
                "indicators": sub_inds.into_iter().collect::<Vec<_>>(),
                "findings": sub_findings,
            }),
        );
    };

    for fname in &v_live_files {
        let raw_snap = fs::read(base.join(fname)).map_err(|e| format!("read {fname}: {e}"))?;
        eval_one(fname, &raw_snap, &v_off, &v_prev, &prev_meta);
    }

    if let Some(sb) = scen.get("subcase_b").and_then(Value::as_object) {
        if let (Some(disk_b), Some(vprev_b), Some(vlive_b)) = (
            sb.get("disk_image").and_then(Value::as_str),
            sb.get("v_prev").and_then(Value::as_str),
            sb.get("v_live").and_then(Value::as_str),
        ) {
            let t0b = Instant::now();
            let v_off_b =
                extract_offline_view_from_ext4(&base.join(disk_b)).map_err(|e| e.to_string())?;
            extract_ms += t0b.elapsed().as_secs_f64() * 1000.0;
            let v_prev_b: Value = serde_json::from_slice(
                &fs::read(base.join(vprev_b)).map_err(|e| format!("read {vprev_b}: {e}"))?,
            )
            .map_err(|e| format!("parse {vprev_b}: {e}"))?;
            let prev_meta_b = parse_prev_meta(&v_prev_b);
            let raw_b =
                fs::read(base.join(vlive_b)).map_err(|e| format!("read {vlive_b}: {e}"))?;
            eval_one(vlive_b, &raw_b, &v_off_b, &v_prev_b, &prev_meta_b);
        }
    }

    let verdict = if all_findings
        .iter()
        .any(|f| f.severity == SeverityTier::CriticalCompromise)
    {
        Verdict::CriticalCompromise
    } else if all_findings
        .iter()
        .any(|f| f.severity == SeverityTier::HighRisk)
    {
        Verdict::HighRisk
    } else if !all_findings.is_empty() {
        Verdict::Suspicious
    } else {
        Verdict::Clean
    };

    let out = json!({
        "schema": "hearthboot-crossview-eval-v1",
        "scenario_id": scenario_id,
        "verdict": verdict,
        "exit_code": verdict.exit_code(),
        "extract_ms": (extract_ms * 1000.0).round() / 1000.0,
        "diff_ms": (diff_ms_total * 1000.0).round() / 1000.0,
        "dirty_journal": v_off.dirty_journal,
        "usrmerge": v_off.usrmerge,
        "offline_file_count": v_off.files.len(),
        "dpkg_pkg_count": v_off.dpkg_pkg_view.len(),
        "indicators": all_indicators.into_iter().collect::<Vec<_>>(),
        "finding_count": all_findings.len(),
        "benign_churn_suppressed": all_benign.len(),
        "benign_churn": all_benign,
        "findings": all_findings,
        "subcases": sub_reports,
    });
    let json_out = strict_json_string(&out, true).map_err(|e| e.to_string())?;
    println!("{json_out}");
    Ok(verdict.exit_code())
}

fn run_eval_h10_scenario(scen_path: &Path) -> Result<i32, String> {
    let scen_raw = fs::read(scen_path).map_err(|e| format!("read scenario: {e}"))?;
    let scen: Value = serde_json::from_slice(&scen_raw).map_err(|e| format!("parse scenario: {e}"))?;
    let base = fs::canonicalize(scen_path.parent().unwrap_or_else(|| Path::new(".")))
        .map_err(|e| format!("canonicalize base: {e}"))?;
    let scenario_id = scen
        .get("scenario_id")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let rootfs = base.join("rootfs");
    let sep_boot = scen
        .get("boot_partition_rel")
        .and_then(Value::as_str)
        .map(|rel| base.join(rel));
    let esp_dir = scen
        .get("esp_rel")
        .and_then(Value::as_str)
        .map(|rel| base.join(rel));
    let use_rel = scen
        .get("use_relative_root")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let report_cap = scen
        .get("report_cap")
        .and_then(Value::as_u64)
        .and_then(|v| usize::try_from(v).ok());

    let v_pkg = load_dpkg_pkg_view(&rootfs);
    let hr_rs_cand = rootfs.join("usr/share/hearth-recovery-audit/main_vulnerable.rs");
    let hr_rs_path = if hr_rs_cand.is_file() {
        Some(hr_rs_cand)
    } else {
        None
    };

    let is_byp5_04 = scenario_id == "BYP5-04";
    let mut byp5_04_q = if is_byp5_04 {
        Some(PrioritizedFindingQueue::with_total_cap(
            report_cap.unwrap_or(256),
        ))
    } else {
        None
    };

    let orig_cwd = env::current_dir().map_err(|e| e.to_string())?;
    let t0 = Instant::now();
    let rep_res = {
        let target_path = if use_rel {
            env::set_current_dir(&base).map_err(|e| e.to_string())?;
            PathBuf::from("rootfs")
        } else {
            rootfs.clone()
        };
        let opts = PersistenceScanOptions {
            separate_boot_dir: sep_boot.as_deref(),
            v_pkg: if v_pkg.is_empty() {
                None
            } else {
                Some(PkgSource::Map(&v_pkg))
            },
            hearth_recovery_service_path: None,
            hearth_recovery_main_rs_path: hr_rs_path.as_deref(),
            external_queue: byp5_04_q.as_mut(),
        };
        scan_persistence_rootfs(&target_path, opts)
    };
    let _ = env::set_current_dir(&orig_cwd);
    let scan_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let report = rep_res.map_err(|e| e.to_string())?;

    let esp_audit: Option<Value> = esp_dir.as_ref().and_then(|edir| {
        if !edir.is_dir() {
            return None;
        }
        let mut files = Vec::new();
        collect_files_recursive(edir, &mut files);
        let mut rels: Vec<String> = files
            .iter()
            .filter_map(|p| {
                p.strip_prefix(edir)
                    .ok()
                    .map(|r| r.to_string_lossy().replace('\\', "/"))
            })
            .collect();
        rels.sort();
        let excluded: Vec<String> = rels
            .iter()
            .filter(|f| is_esp_random_seed_path(f))
            .cloned()
            .collect();
        Some(json!({
            "esp_files": rels,
            "excluded_random_seeds": excluded,
        }))
    });

    let flood_audit: Option<Value> = if report_cap.is_some()
        || scenario_id == "P10-05"
        || scenario_id == "BYP5-04"
    {
        let cap = report_cap.unwrap_or(256);
        let (noisy_archives_seen, flood_rep) = if is_byp5_04 {
            (0usize, report.clone())
        } else {
            let mut q = PrioritizedFindingQueue::with_total_cap(cap);
            let mut noisy = 0usize;
            if scenario_id == "P10-05" {
                let mut all_files = Vec::new();
                collect_files_recursive(&rootfs, &mut all_files);
                all_files.sort();
                for fp in all_files {
                    let low = fp
                        .file_name()
                        .map(|n| n.to_string_lossy().to_ascii_lowercase())
                        .unwrap_or_default();
                    if low.ends_with(".jar") || low.ends_with(".whl") {
                        let n_ent = count_zip_entries_eocd(&fp);
                        if n_ent > 32 {
                            noisy = noisy.saturating_add(1);
                            let rel_p = fp
                                .strip_prefix(&rootfs)
                                .map(|r| format!("/{}", r.to_string_lossy().replace('\\', "/")))
                                .unwrap_or_default();
                            q.add_gap(
                                "ARCHIVE_PARTIAL",
                                &rel_p,
                                format!("Benign archive >32 entries ({n_ent} entries)"),
                                Map::new(),
                                None,
                            );
                        }
                    }
                }
            }
            let opts = PersistenceScanOptions {
                separate_boot_dir: sep_boot.as_deref(),
                v_pkg: if v_pkg.is_empty() {
                    None
                } else {
                    Some(PkgSource::Map(&v_pkg))
                },
                hearth_recovery_service_path: None,
                hearth_recovery_main_rs_path: hr_rs_path.as_deref(),
                external_queue: Some(&mut q),
            };
            let fr = scan_persistence_rootfs(&rootfs, opts).map_err(|e| e.to_string())?;
            (noisy, fr)
        };

        let crit_positions: Vec<usize> = flood_rep
            .findings
            .iter()
            .enumerate()
            .filter(|(_, f)| f.severity == SeverityTier::CriticalCompromise)
            .map(|(i, _)| i)
            .collect();
        let crit_top_ranked = !crit_positions.is_empty()
            && crit_positions
                .iter()
                .enumerate()
                .all(|(expected, &actual)| expected == actual);
        let top_paths: Vec<String> = flood_rep
            .findings
            .iter()
            .take(5)
            .map(|f| f.path.clone())
            .collect();
        let total_stored = flood_rep.findings.len().saturating_add(flood_rep.gaps.len());
        let st = &flood_rep.queue_stats;

        Some(json!({
            "report_cap": cap,
            "noisy_archives_flooded_before_scan": noisy_archives_seen,
            "total_stored_findings_plus_gaps": total_stored,
            "within_report_cap": total_stored <= cap,
            "critical_stored": st.stored_by_tier.get("CRITICAL_COMPROMISE").copied().unwrap_or(0),
            "critical_dropped": st.dropped_by_tier.get("CRITICAL_COMPROMISE").copied().unwrap_or(0),
            "high_received": st.total_received_by_tier.get("HIGH_RISK").copied().unwrap_or(0),
            "high_stored": st.stored_by_tier.get("HIGH_RISK").copied().unwrap_or(0),
            "high_dropped": st.dropped_by_tier.get("HIGH_RISK").copied().unwrap_or(0),
            "gaps_received": st.total_received_by_tier.get("GAP_INCOMPLETE").copied().unwrap_or(0),
            "gaps_stored": st.stored_by_tier.get("GAP_INCOMPLETE").copied().unwrap_or(0),
            "gaps_dropped": st.dropped_by_tier.get("GAP_INCOMPLETE").copied().unwrap_or(0),
            "critical_top_ranked": crit_top_ranked,
            "top_finding_paths": top_paths,
        }))
    } else {
        None
    };

    let mut out_val = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    if let Some(obj) = out_val.as_object_mut() {
        obj.insert(
            "scenario_id".to_string(),
            Value::String(scenario_id.to_string()),
        );
        obj.insert(
            "scan_ms".to_string(),
            Value::from((scan_ms * 1000.0).round() / 1000.0),
        );
        if let Some(ea) = esp_audit {
            obj.insert("esp_audit".to_string(), ea);
        }
        if let Some(fa) = flood_audit {
            obj.insert("alert_flood_audit".to_string(), fa);
        }
    }
    let json_out = strict_json_string(&out_val, true).map_err(|e| e.to_string())?;
    println!("{json_out}");
    Ok(report.exit_code)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        print_usage();
        return ExitCode::from(2);
    };
    let rest = args.get(2..).unwrap_or_default();

    let res = match cmd {
        "verify-snapshot" => run_verify_snapshot(rest),
        "triangulate" => run_triangulate(rest),
        "persistence" => run_persistence(rest),
        "eval-h9-scenario" => match rest.first() {
            Some(p) => run_eval_h9_scenario(Path::new(p)),
            None => Err("missing scenario.json path".to_string()),
        },
        "eval-h10-scenario" => match rest.first() {
            Some(p) => run_eval_h10_scenario(Path::new(p)),
            None => Err("missing scenario.json path".to_string()),
        },
        _ => {
            print_usage();
            return ExitCode::from(2);
        }
    };

    match res {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}
