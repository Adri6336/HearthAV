// SPDX-License-Identifier: GPL-2.0-only
//! Stage 0: Pre-OS TPM 2.0 Attestation & Irreversible Phase-0 `PCR 11` Hardware Latch.
//!
//! Executes STRICTLY BEFORE opening or reading a single byte of the target disk image!

use hearth_crossview::{PrioritizedFindingQueue, SeverityTier};
use hearth_tpm_attest::{evaluate_h1_json, Phase0Status, ScenarioEvaluationReport};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::Path;

/// Machine-readable Stage 0 summary emitted into the Guardian report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stage0Summary {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scenario_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uki_svn: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nv_min_ver: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch_hotp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtc_totp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pcr11_post_latch_hex: Option<String>,
    pub phase0_latched: bool,
    pub proof_seed_zeroized: bool,
    pub bus_plaintext_leaks: usize,
    pub luks_prompt_allowed: bool,
    pub disk_bytes_read_before_latch: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub indicators: Vec<String>,
}

/// Execute Stage 0 TPM 2.0 attestation strictly prior to reading any target disk byte.
pub fn execute_stage0(
    tpm_ctx_path: Option<&Path>,
    queue: &mut PrioritizedFindingQueue,
) -> Stage0Summary {
    let Some(ctx_path) = tpm_ctx_path else {
        return Stage0Summary {
            status: "SKIPPED_NO_TPM_CONTEXT".to_string(),
            scenario_id: None,
            verdict: None,
            profile: None,
            uki_svn: None,
            nv_min_ver: None,
            scan_epoch: None,
            epoch_hotp: None,
            rtc_totp: None,
            pcr11_post_latch_hex: None,
            phase0_latched: false,
            proof_seed_zeroized: false,
            bus_plaintext_leaks: 0,
            luks_prompt_allowed: false,
            disk_bytes_read_before_latch: 0,
            indicators: Vec::new(),
        };
    };

    let raw_json = match std::fs::read_to_string(ctx_path) {
        Ok(s) => s,
        Err(err) => {
            let mut ev = Map::new();
            ev.insert("error".to_string(), Value::String(err.to_string()));
            queue.add(
                "TPM_CONTEXT_MALFORMED",
                SeverityTier::HighRisk,
                "tpm_boot",
                "tpm://phase0",
                format!("Failed to read TPM boot context '{}': {err}", ctx_path.display()),
                ev,
                &[],
                Some("stage0:tpm_ctx_read_err"),
            );
            return Stage0Summary {
                status: "ERROR_MALFORMED_CONTEXT".to_string(),
                scenario_id: None,
                verdict: Some("HIGH_RISK".to_string()),
                profile: None,
                uki_svn: None,
                nv_min_ver: None,
                scan_epoch: None,
                epoch_hotp: None,
                rtc_totp: None,
                pcr11_post_latch_hex: None,
                phase0_latched: false,
                proof_seed_zeroized: false,
                bus_plaintext_leaks: 0,
                luks_prompt_allowed: false,
                disk_bytes_read_before_latch: 0,
                indicators: vec!["TPM_CONTEXT_MALFORMED".to_string()],
            };
        }
    };

    match evaluate_h1_json(&raw_json) {
        Ok(report) => ingest_h1_report(report, queue),
        Err(err) => {
            let mut ev = Map::new();
            ev.insert("error".to_string(), Value::String(err.clone()));
            queue.add(
                "TPM_CONTEXT_MALFORMED",
                SeverityTier::HighRisk,
                "tpm_boot",
                "tpm://phase0",
                format!("Invalid TPM boot context JSON: {err}"),
                ev,
                &[],
                Some("stage0:tpm_ctx_parse_err"),
            );
            Stage0Summary {
                status: "ERROR_MALFORMED_CONTEXT".to_string(),
                scenario_id: None,
                verdict: Some("HIGH_RISK".to_string()),
                profile: None,
                uki_svn: None,
                nv_min_ver: None,
                scan_epoch: None,
                epoch_hotp: None,
                rtc_totp: None,
                pcr11_post_latch_hex: None,
                phase0_latched: false,
                proof_seed_zeroized: false,
                bus_plaintext_leaks: 0,
                luks_prompt_allowed: false,
                disk_bytes_read_before_latch: 0,
                indicators: vec!["TPM_CONTEXT_MALFORMED".to_string()],
            }
        }
    }
}

fn ingest_h1_report(
    report: ScenarioEvaluationReport,
    queue: &mut PrioritizedFindingQueue,
) -> Stage0Summary {
    for f in &report.findings {
        let sev = SeverityTier::parse_loose(&f.severity);
        let ev = match &f.evidence {
            Value::Object(m) => m.clone(),
            other => {
                let mut m = Map::new();
                m.insert("detail".to_string(), other.clone());
                m
            }
        };
        let alias_refs: Vec<&str> = f.aliases.iter().map(String::as_str).collect();
        let dkey = format!("stage0:{}:{}", f.code, f.path);
        queue.add(
            &f.code,
            sev,
            "tpm_boot",
            &f.path,
            f.summary.clone(),
            ev,
            &alias_refs,
            Some(&dkey),
        );
    }

    let phase0_obj = report.evidence.get("phase0").and_then(Value::as_object);
    let profile = phase0_obj
        .and_then(|o| o.get("profile"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let uki_svn = phase0_obj.and_then(|o| o.get("uki_svn")).and_then(Value::as_u64);
    let nv_min_ver = phase0_obj.and_then(|o| o.get("nv_min_ver")).and_then(Value::as_u64);
    let scan_epoch = phase0_obj.and_then(|o| o.get("scan_epoch")).and_then(Value::as_u64);
    let epoch_hotp = phase0_obj
        .and_then(|o| o.get("epoch_hotp"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let rtc_totp = phase0_obj
        .and_then(|o| o.get("rtc_totp"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let pcr11_post_latch_hex = phase0_obj
        .and_then(|o| o.get("pcr11_post_latch_hex"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let luks_prompt_allowed = phase0_obj
        .and_then(|o| o.get("luks_prompt_allowed"))
        .and_then(Value::as_bool)
        .unwrap_or(report.phase0_latched && report.findings.is_empty());

    let status = if let Some(st_val) = phase0_obj.and_then(|o| o.get("status")) {
        if let Ok(parsed) = serde_json::from_value::<Phase0Status>(st_val.clone()) {
            match parsed {
                Phase0Status::AttestedAndLatched => "ATTESTED_AND_LATCHED".to_string(),
                Phase0Status::Denied => "DENIED".to_string(),
                Phase0Status::Escalate => "ESCALATE".to_string(),
            }
        } else if report.phase0_latched {
            "ATTESTED_AND_LATCHED".to_string()
        } else {
            "DENIED".to_string()
        }
    } else if report.phase0_latched {
        "ATTESTED_AND_LATCHED".to_string()
    } else {
        "DENIED".to_string()
    };

    Stage0Summary {
        status,
        scenario_id: if report.scenario_id.is_empty() {
            None
        } else {
            Some(report.scenario_id)
        },
        verdict: Some(report.verdict),
        profile,
        uki_svn,
        nv_min_ver,
        scan_epoch,
        epoch_hotp,
        rtc_totp,
        pcr11_post_latch_hex,
        phase0_latched: report.phase0_latched,
        proof_seed_zeroized: report.proof_seed_zeroized,
        bus_plaintext_leaks: report.bus_plaintext_leaks,
        luks_prompt_allowed,
        disk_bytes_read_before_latch: 0,
        indicators: report.indicators,
    }
}
