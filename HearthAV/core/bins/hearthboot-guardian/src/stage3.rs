// SPDX-License-Identifier: GPL-2.0-only
//! Stage 3: 3-Way Cross-View Truth Triangulation (`hearth-crossview`).
//!
//! Triangulates zero-mount raw ext4 truth (`V_off`) against optional `--live-snap` (`V_live`,
//! or embedded `/var/lib/hearthav/snapshots/latest.json`), optional `--prev-baseline` (`V_prev`),
//! and `DpkgOracle` / raw `V_pkg`.

use hearth_crossview::{
    is_tier_a_path, pkg_view_from_verified_anchor, triangulate_crossview, verify_live_snapshot,
    OfflineView, PkgSource, PkgTrustLevel, PkgView, PrevSnapshotMeta, PrioritizedFindingQueue,
    SeverityTier, Verdict as CvVerdict,
};
use hearth_provenance::{verify_apt_anchor_dir, DpkgOracle};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::Path;

/// Machine-readable Stage 3 summary emitted into the Guardian report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stage3Summary {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    pub live_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_snapshot_valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_snap_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quiesced: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub t_snap_ns: Option<u64>,
    pub dirty_journal: bool,
    pub v_off_file_count: usize,
    pub v_off_tier_a_count: usize,
    pub benign_churn_suppressed: usize,
    pub finding_count: usize,
    pub gap_count: usize,
}

/// Execute Stage 3 Cross-View Truth Triangulation.
#[allow(clippy::too_many_arguments)]
pub fn execute_stage3(
    v_off: Option<&OfflineView>,
    v_pkg: &PkgView,
    dpkg_oracle: Option<&DpkgOracle>,
    live_snap_path: Option<&Path>,
    prev_baseline_path: Option<&Path>,
    live_verify_key: Option<&[u8]>,
    require_live_snapshot: bool,
    offline_firmware_state: Option<&Map<String, Value>>,
    apt_anchor_dir: Option<&Path>,
    apt_keyring_path: Option<&Path>,
    queue: &mut PrioritizedFindingQueue,
) -> Stage3Summary {
    let Some(off) = v_off else {
        return Stage3Summary {
            status: "SKIPPED_NO_EXT4".to_string(),
            verdict: None,
            live_source: "none".to_string(),
            live_snapshot_valid: None,
            live_snap_sha256: None,
            quiesced: None,
            t_snap_ns: None,
            dirty_journal: false,
            v_off_file_count: 0,
            v_off_tier_a_count: 0,
            benign_churn_suppressed: 0,
            finding_count: 0,
            gap_count: 0,
        };
    };

    let tier_a_count = off.files.keys().filter(|p| is_tier_a_path(p)).count();

    // Load optional V_prev baseline JSON
    let v_prev_val: Option<Value> = if let Some(pp) = prev_baseline_path {
        match std::fs::read(pp) {
            Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
                Ok(val) => Some(val),
                Err(err) => {
                    queue.add(
                        "CV_PREV_BASELINE_MALFORMED",
                        SeverityTier::HighRisk,
                        "cross_view",
                        "baseline://v_prev",
                        format!("Failed to parse V_prev baseline JSON: {err}"),
                        Map::from_iter([("error".to_string(), Value::String(err.to_string()))]),
                        &[],
                        Some("stage3:v_prev_parse_err"),
                    );
                    None
                }
            },
            Err(err) => {
                queue.add(
                    "CV_PREV_BASELINE_MALFORMED",
                    SeverityTier::HighRisk,
                    "cross_view",
                    "baseline://v_prev",
                    format!("Failed to read V_prev baseline '{}': {err}", pp.display()),
                    Map::from_iter([("error".to_string(), Value::String(err.to_string()))]),
                    &[],
                    Some("stage3:v_prev_read_err"),
                );
                None
            }
        }
    } else {
        None
    };

    let prev_meta = v_prev_val.as_ref().and_then(|val| {
        let obj = val.as_object()?;
        if obj.contains_key("snap_seq")
            || obj.contains_key("snap_sha256")
            || obj.contains_key("utc_epoch_ns")
        {
            Some(PrevSnapshotMeta {
                snap_seq: obj.get("snap_seq").and_then(Value::as_u64),
                snap_sha256: obj
                    .get("snap_sha256")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                utc_epoch_ns: obj.get("utc_epoch_ns").and_then(Value::as_u64),
            })
        } else {
            None
        }
    });

    // Resolve V_live (caller-supplied takes precedence over embedded ext4 snapshot)
    let (live_source, raw_live_bytes): (&str, Option<Vec<u8>>) =
        if let Some(lp) = live_snap_path {
            match std::fs::read(lp) {
                Ok(b) => ("caller_supplied", Some(b)),
                Err(err) => {
                    queue.add(
                        "CV_SNAPSHOT_MALFORMED",
                        SeverityTier::HighRisk,
                        "cross_view_snapshot",
                        &lp.to_string_lossy(),
                        format!("Failed to read live snapshot file: {err}"),
                        Map::from_iter([("error".to_string(), Value::String(err.to_string()))]),
                        &["CV_SNAPSHOT_CHAIN_BROKEN"],
                        Some("stage3:live_read_err"),
                    );
                    ("caller_supplied", None)
                }
            }
        } else if let Some(emb) = &off.embedded_live_snapshot_bytes {
            ("embedded_ext4", Some(emb.clone()))
        } else {
            ("none", None)
        };

    let has_malformed_efivar = offline_firmware_state
        .and_then(|fw| fw.get("efi_secure_boot_malformed"))
        .and_then(Value::as_bool)
        == Some(true);
    let has_external_anchor = apt_anchor_dir.is_some() || apt_keyring_path.is_some();

    // Baseline-only short-circuit ONLY when no V_live, no V_prev, no malformed offline efivar,
    // and no external APT provenance anchor was supplied.
    if raw_live_bytes.is_none()
        && v_prev_val.is_none()
        && !require_live_snapshot
        && !has_malformed_efivar
        && !has_external_anchor
    {
        return Stage3Summary {
            status: "BASELINE_ONLY_NO_LIVE_SNAPSHOT".to_string(),
            verdict: None,
            live_source: "none".to_string(),
            live_snapshot_valid: None,
            live_snap_sha256: None,
            quiesced: None,
            t_snap_ns: None,
            dirty_journal: off.dirty_journal,
            v_off_file_count: off.files.len(),
            v_off_tier_a_count: tier_a_count,
            benign_churn_suppressed: 0,
            finding_count: 0,
            gap_count: 0,
        };
    }

    let mut verified_live_doc: Option<Value> = None;
    let mut live_verify_valid: Option<bool> = None;
    let mut live_snap_sha256: Option<String> = None;
    let mut pre_triangulate_findings = 0usize;
    let mut pre_triangulate_gaps = 0usize;
    let mut live_verify_worst_sev: Option<SeverityTier> = None;

    if let Some(raw_bytes) = &raw_live_bytes {
        let vres = verify_live_snapshot(raw_bytes, live_verify_key, prev_meta.as_ref());
        live_verify_valid = Some(vres.valid);
        live_snap_sha256 = vres.snap_sha256;
        verified_live_doc = vres.snapshot;
        for f in vres.findings {
            pre_triangulate_findings = pre_triangulate_findings.saturating_add(1);
            live_verify_worst_sev = Some(match live_verify_worst_sev {
                Some(prev) if prev.rank() <= f.severity.rank() => prev,
                _ => f.severity,
            });
            let alias_refs: Vec<&str> = f.aliases.iter().map(String::as_str).collect();
            queue.add(
                &f.code,
                f.severity,
                "cross_view_snapshot",
                "/var/lib/hearthav/snapshots/latest.json",
                f.summary,
                f.evidence,
                &alias_refs,
                None,
            );
        }
    }

    let mut external_pkg_view: Option<PkgView> = None;
    let mut external_anchor_failed = false;
    let mut external_anchor_incomplete = false;
    match (apt_anchor_dir, apt_keyring_path) {
        (Some(anchor_dir), Some(kr_path)) => match std::fs::read(kr_path) {
            Ok(kr_bytes) => match verify_apt_anchor_dir(anchor_dir, &kr_bytes) {
                Ok(verified) => {
                    let is_incomplete = verified.incomplete_anchor
                        || verified.missing_release_files > 0
                        || verified.missing_debs > 0
                        || !verified.unsupported_deb_compressions.is_empty();
                    if is_incomplete {
                        external_anchor_incomplete = true;
                        pre_triangulate_gaps = pre_triangulate_gaps.saturating_add(1);
                        let mut ev = Map::new();
                        ev.insert(
                            "anchor_dir".to_string(),
                            Value::String(anchor_dir.to_string_lossy().into_owned()),
                        );
                        ev.insert(
                            "missing_release_files".to_string(),
                            Value::from(verified.missing_release_files),
                        );
                        ev.insert(
                            "missing_debs".to_string(),
                            Value::from(verified.missing_debs),
                        );
                        ev.insert(
                            "unsupported_deb_compressions".to_string(),
                            Value::Array(
                                verified
                                    .unsupported_deb_compressions
                                    .iter()
                                    .map(|s| Value::String(s.clone()))
                                    .collect(),
                            ),
                        );
                        queue.add(
                            "CV_ANCHOR_INCOMPLETE",
                            SeverityTier::GapIncomplete,
                            "coverage_gap",
                            "apt_anchor://external",
                            format!(
                                "External OpenPGP APT provenance anchor is incomplete (missing_release_files={}, missing_debs={}, unsupported_deb_compressions={}); offline dpkg cross-view cannot attest CLEAN",
                                verified.missing_release_files,
                                verified.missing_debs,
                                verified.unsupported_deb_compressions.len(),
                            ),
                            ev,
                            &[],
                            Some("stage3:apt_anchor_incomplete"),
                        );
                    }
                    external_pkg_view = Some(pkg_view_from_verified_anchor(&verified, off.usrmerge));
                }
                Err(err) => {
                    external_anchor_failed = true;
                    pre_triangulate_findings = pre_triangulate_findings.saturating_add(1);
                    let mut ev = Map::new();
                    ev.insert(
                        "anchor_dir".to_string(),
                        Value::String(anchor_dir.to_string_lossy().into_owned()),
                    );
                    ev.insert("error".to_string(), Value::String(err.to_string()));
                    queue.add(
                        "CV_DPKG_FORGERY_DETECTED",
                        SeverityTier::CriticalCompromise,
                        "cross_view",
                        "apt_anchor://external",
                        format!("External OpenPGP APT provenance anchor verification failed: {err}"),
                        ev,
                        &[],
                        Some("stage3:apt_anchor_verify_err"),
                    );
                }
            },
            Err(err) => {
                external_anchor_failed = true;
                pre_triangulate_findings = pre_triangulate_findings.saturating_add(1);
                let mut ev = Map::new();
                ev.insert("error".to_string(), Value::String(err.to_string()));
                queue.add(
                    "CV_DPKG_FORGERY_DETECTED",
                    SeverityTier::CriticalCompromise,
                    "cross_view",
                    "apt_anchor://keyring",
                    format!("Failed to read external APT OpenPGP keyring: {err}"),
                    ev,
                    &[],
                    Some("stage3:apt_keyring_read_err"),
                );
            }
        },
        (Some(_), None) | (None, Some(_)) => {
            external_anchor_failed = true;
            pre_triangulate_findings = pre_triangulate_findings.saturating_add(1);
            queue.add(
                "CV_DPKG_FORGERY_DETECTED",
                SeverityTier::CriticalCompromise,
                "cross_view",
                "apt_anchor://config",
                "Both --apt-anchor-dir and --apt-keyring must be supplied together".to_string(),
                Map::new(),
                &[],
                Some("stage3:apt_anchor_incomplete_cfg"),
            );
        }
        (None, None) => {}
    }

    let empty_pkg_view = PkgView::new();
    let pkg_src = if let Some(ref ext_view) = external_pkg_view {
        Some(PkgSource::Anchored {
            view: ext_view,
            trust: PkgTrustLevel::ExternalVerified,
        })
    } else if external_anchor_failed {
        // Fail closed: do NOT fall back to untrusted on-disk dpkg after external anchor failure!
        Some(PkgSource::Anchored {
            view: &empty_pkg_view,
            trust: PkgTrustLevel::ExternalVerified,
        })
    } else if !v_pkg.is_empty() {
        Some(PkgSource::Map(v_pkg))
    } else {
        dpkg_oracle.map(PkgSource::Oracle)
    };

    let cv_rep = triangulate_crossview(
        verified_live_doc.as_ref(),
        off,
        v_prev_val.as_ref(),
        pkg_src,
        offline_firmware_state,
        true,
    );

    for f in cv_rep.findings {
        let alias_refs: Vec<&str> = f.aliases.iter().map(String::as_str).collect();
        queue.add(
            &f.code,
            f.severity,
            "cross_view",
            &f.path,
            f.summary,
            f.evidence,
            &alias_refs,
            None,
        );
    }
    for g in cv_rep.gaps {
        let alias_refs: Vec<&str> = g.aliases.iter().map(String::as_str).collect();
        queue.add(
            &g.code,
            SeverityTier::GapIncomplete,
            "coverage_gap",
            &g.path,
            g.summary,
            g.evidence,
            &alias_refs,
            None,
        );
    }

    let verdict_str = if external_anchor_failed
        || matches!(live_verify_worst_sev, Some(SeverityTier::CriticalCompromise))
    {
        "CRITICAL_COMPROMISE"
    } else if matches!(live_verify_worst_sev, Some(SeverityTier::HighRisk))
        && matches!(
            cv_rep.verdict,
            CvVerdict::Clean | CvVerdict::Suspicious | CvVerdict::IncompleteGap
        )
    {
        "HIGH_RISK"
    } else if external_anchor_incomplete && matches!(cv_rep.verdict, CvVerdict::Clean) {
        "INCOMPLETE_GAP"
    } else {
        match cv_rep.verdict {
            CvVerdict::Clean => "CLEAN",
            CvVerdict::Suspicious => "SUSPICIOUS",
            CvVerdict::HighRisk => "HIGH_RISK",
            CvVerdict::CriticalCompromise => "CRITICAL_COMPROMISE",
            CvVerdict::IncompleteGap => "INCOMPLETE_GAP",
        }
    };

    Stage3Summary {
        status: "TRIANGULATED".to_string(),
        verdict: Some(verdict_str.to_string()),
        live_source: live_source.to_string(),
        live_snapshot_valid: live_verify_valid,
        live_snap_sha256,
        quiesced: Some(cv_rep.quiesced),
        t_snap_ns: Some(cv_rep.t_snap_ns),
        dirty_journal: cv_rep.dirty_journal,
        v_off_file_count: off.files.len(),
        v_off_tier_a_count: tier_a_count,
        benign_churn_suppressed: cv_rep.benign_churn_suppressed,
        finding_count: cv_rep.finding_count.saturating_add(pre_triangulate_findings),
        gap_count: cv_rep.gap_count.saturating_add(pre_triangulate_gaps),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hearth_crossview::{sign_live_snapshot, SNAPSHOT_SCHEMA};

    #[test]
    fn test_stage3_fails_closed_when_hmac_snapshot_has_no_verify_key() {
        let key = b"0123456789abcdef0123456789abcdef";
        let body = serde_json::json!({
            "schema": SNAPSHOT_SCHEMA,
            "snap_seq": 1,
            "prev_snap_sha256": "0".repeat(64),
            "utc_epoch_ns": 1_700_000_500_000_000_000u64,
            "quiesced": true,
            "live_claims": {"efi_secure_boot": 1},
            "tier_a_inventory": []
        });
        let Ok(signed) = sign_live_snapshot(&body, key, "HMAC-SHA256-LSK", "0x81000042") else {
            panic!("sign failed");
        };
        let Ok(raw) = serde_json::to_vec(&signed) else {
            panic!("serialize failed");
        };
        let tmp = std::env::temp_dir().join(format!("hearth_stage3_h41_{}.json", std::process::id()));
        assert!(std::fs::write(&tmp, &raw).is_ok());

        let v_off = OfflineView::default();
        let v_pkg = PkgView::new();
        let mut queue = PrioritizedFindingQueue::default();
        let summary = execute_stage3(
            Some(&v_off),
            &v_pkg,
            None,
            Some(&tmp),
            None,
            None,
            true,
            None,
            None,
            None,
            &mut queue,
        );
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(summary.live_snapshot_valid, Some(false));
        assert_eq!(summary.verdict.as_deref(), Some("HIGH_RISK"));
        let all = queue.all_findings(false);
        assert!(
            all.iter().any(|f| f.code == "CV_SNAPSHOT_SIG_UNVERIFIED"),
            "expected CV_SNAPSHOT_SIG_UNVERIFIED in queue, got {all:?}"
        );
    }
}
