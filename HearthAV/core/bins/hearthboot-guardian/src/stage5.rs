// SPDX-License-Identifier: GPL-2.0-only
//! Stage 5: Non-Floodable Severity-Prioritized Reporting & Strict RFC 8259 Canonical JSON.

use crate::stage0::Stage0Summary;
use crate::stage1::Stage1Summary;
use crate::stage2::Stage2Summary;
use crate::stage3::Stage3Summary;
use crate::stage4::{sorted_indicator_list, KillChainRecord, Stage4Summary};
use hearth_crossview::{
    canonical_json_bytes, sanitize_json_value, sanitize_str, Finding, PrioritizedFindingQueue,
    QueueStats, SeverityTier,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SCHEMA_VERSION: &str = "hearthboot-guardian-report-v1";
pub const ENGINE_NAME: &str = "hearthboot-guardian";

/// Complete canonical Guardian report serialized to strict RFC 8259 JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianReport {
    pub schema: String,
    pub engine: String,
    pub target_disk: String,
    pub verdict: String,
    pub exit_code: i32,
    pub incomplete: bool,
    pub finding_count: usize,
    pub gap_count: usize,
    pub kill_chain_count: usize,
    pub indicators: Vec<String>,
    pub queue_stats: QueueStats,
    pub stage0_tpm: Stage0Summary,
    pub stage1_rawfs: Stage1Summary,
    pub stage2_extraction: Stage2Summary,
    pub stage3_crossview: Stage3Summary,
    pub stage4_persistence: Stage4Summary,
    pub kill_chains: Vec<KillChainRecord>,
    pub findings: Vec<Finding>,
    pub gaps: Vec<Finding>,
}

/// Finalize the unified `PrioritizedFindingQueue` into a canonical `GuardianReport`.
///
/// Exit code contract:
/// - `0`: `CLEAN` (`0` findings AND `0` gaps)
/// - `1`: Findings detected (`CRITICAL_COMPROMISE` | `HIGH_RISK` | `SUSPICIOUS`), STILL setting
///   `incomplete: true` & reporting all `gaps` when gaps occurred!
/// - `2`: `INCOMPLETE_GAP` with zero compromise findings, or fatal operational error.
#[allow(clippy::too_many_arguments)]
pub fn finalize_report(
    disk_path: &str,
    queue: &PrioritizedFindingQueue,
    stage0_tpm: Stage0Summary,
    stage1_rawfs: Stage1Summary,
    stage2_extraction: Stage2Summary,
    stage3_crossview: Stage3Summary,
    stage4_persistence: Stage4Summary,
    kill_chains: Vec<KillChainRecord>,
) -> GuardianReport {
    let findings = queue.all_findings(false);
    let gaps = queue.all_gaps();
    let queue_stats = queue.summary_stats();

    let n_crit = queue.received_count(SeverityTier::CriticalCompromise);
    let n_high = queue.received_count(SeverityTier::HighRisk);
    let n_med = queue.received_count(SeverityTier::MediumSuspicious);
    let n_low = queue.received_count(SeverityTier::LowReview);
    let n_gap = queue.received_count(SeverityTier::GapIncomplete);

    let incomplete = n_gap > 0 || !gaps.is_empty();

    let (verdict, exit_code) = if n_crit > 0 {
        ("CRITICAL_COMPROMISE", 1)
    } else if n_high > 0 {
        ("HIGH_RISK", 1)
    } else if n_med > 0 || n_low > 0 {
        ("SUSPICIOUS", 1)
    } else if incomplete {
        ("INCOMPLETE_GAP", 2)
    } else {
        ("CLEAN", 0)
    };

    GuardianReport {
        schema: SCHEMA_VERSION.to_string(),
        engine: ENGINE_NAME.to_string(),
        target_disk: sanitize_str(disk_path),
        verdict: verdict.to_string(),
        exit_code,
        incomplete,
        finding_count: findings.len(),
        gap_count: gaps.len(),
        kill_chain_count: kill_chains.len(),
        indicators: sorted_indicator_list(queue),
        queue_stats,
        stage0_tpm,
        stage1_rawfs,
        stage2_extraction,
        stage3_crossview,
        stage4_persistence,
        kill_chains,
        findings,
        gaps,
    }
}

/// Serialize any JSON-serializable report to strict RFC 8259 deterministic canonical JSON
/// (ASCII-escaped, sorted keys, zero raw ANSI/C0/C1/Bidi/surrogates/NaN/Infinity).
pub fn render_canonical_rfc8259_json<T: Serialize>(
    val: &T,
    compact: bool,
) -> Result<String, serde_json::Error> {
    let raw_val = serde_json::to_value(val)?;
    let sanitized = sanitize_json_value(raw_val);
    let sorted = sort_json_keys(sanitized);
    if compact {
        let bytes = canonical_json_bytes(&sorted);
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    } else {
        let pretty = serde_json::to_string_pretty(&sorted)?;
        Ok(escape_non_ascii_rfc8259(&pretty))
    }
}

fn sort_json_keys(val: Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut entries: Vec<(String, Value)> = map
                .into_iter()
                .map(|(k, v)| (k, sort_json_keys(v)))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut out = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.into_iter().map(sort_json_keys).collect()),
        other => other,
    }
}

fn escape_non_ascii_rfc8259(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let cp = u32::from(ch);
        if cp < 0x80 {
            out.push(ch);
        } else if cp <= 0xFFFF {
            out.push_str(&format!("\\u{cp:04x}"));
        } else {
            let mut buf = [0u16; 2];
            for u in ch.encode_utf16(&mut buf) {
                out.push_str(&format!("\\u{u:04x}"));
            }
        }
    }
    out
}
