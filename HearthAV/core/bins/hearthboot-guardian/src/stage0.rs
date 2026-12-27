// SPDX-License-Identifier: GPL-2.0-only
//! Stage 0: Pre-OS TPM 2.0 Attestation & Irreversible Phase-0 `PCR 11` Hardware Latch.
//!
//! Executes STRICTLY BEFORE opening or reading a single byte of the target disk image!

use hearth_crossview::{PrioritizedFindingQueue, SeverityTier};
use hearth_tpm_attest::{
    attest_hardware_tpm, evaluate_h1_json, probe_hardware_tpm, HardwareEnrollmentPolicy,
    HardwareTpmAttestation, Phase0Status, ScenarioEvaluationReport,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs::OpenOptions;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const MAX_STAGE0_JSON_BYTES: u64 = 256 * 1024;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "powerpc",
    target_arch = "powerpc64"
))]
const STAGE0_O_NOFOLLOW: i32 = 0o0_100_000;
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "powerpc",
    target_arch = "powerpc64"
)))]
const STAGE0_O_NOFOLLOW: i32 = 0o0_400_000;
const STAGE0_O_NONBLOCK: i32 = 0o0_004_000;
const STAGE0_O_CLOEXEC: i32 = 0o2_000_000;

/// Read a Stage 0 JSON input (`--tpm-policy` or `--tpm-ctx`) safely:
/// refuses symlinks (`O_NOFOLLOW`), never blocks on POSIX FIFOs (`O_NONBLOCK` + `S_ISREG`),
/// and enforces a strict upper byte ceiling (`256 KiB`) to prevent pre-OS memory exhaustion.
pub(crate) fn read_bounded_stage0_json(path: &Path, label: &str) -> Result<String, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(STAGE0_O_NOFOLLOW | STAGE0_O_NONBLOCK | STAGE0_O_CLOEXEC);
    let file = opts
        .open(path)
        .map_err(|e| format!("failed to open {label} '{}': {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to fstat {label} '{}': {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "{label} '{}' is not a regular file (refusing FIFO/device/directory)",
            path.display()
        ));
    }
    if meta.len() > MAX_STAGE0_JSON_BYTES {
        return Err(format!(
            "{label} '{}' exceeds maximum size ({} > {} bytes)",
            path.display(),
            meta.len(),
            MAX_STAGE0_JSON_BYTES
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(65_536));
    file.take(MAX_STAGE0_JSON_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {label} '{}': {e}", path.display()))?;
    if (buf.len() as u64) > MAX_STAGE0_JSON_BYTES {
        return Err(format!(
            "{label} '{}' exceeded maximum size ({} bytes) during read",
            path.display(),
            MAX_STAGE0_JSON_BYTES
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("{label} '{}' is not valid UTF-8: {e}", path.display()))
}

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
    execute_stage0_with_device(tpm_ctx_path, None, false, queue)
}

/// Summarize a raw `/dev/tpmrm0` hardware probe honestly without claiming cryptographic
/// attestation or allowing LUKS unlock unless an enrolled cryptographic baseline/quote
/// and unsealed `ProofSeed` have been verified.
pub fn summarize_hardware_probe(
    att: HardwareTpmAttestation,
    queue: &mut PrioritizedFindingQueue,
) -> Stage0Summary {
    let mut indicators = Vec::new();
    let mut ev = Map::new();
    ev.insert("device".to_string(), Value::String(att.device_path.clone()));
    ev.insert(
        "phase0_latched".to_string(),
        Value::Bool(att.phase0_latched),
    );
    ev.insert(
        "pcr_count".to_string(),
        Value::Number(serde_json::Number::from(att.pcr_sha256_hex.len())),
    );
    ev.insert(
        "hw_nonce_hex".to_string(),
        Value::String(att.hw_nonce_hex.clone()),
    );
    ev.insert(
        "baseline_verified".to_string(),
        Value::Bool(att.baseline_verified),
    );
    if let Some(ref e) = att.nv_min_ver_error {
        ev.insert("nv_min_ver_error".to_string(), Value::String(e.clone()));
    }
    if let Some(ref e) = att.nv_scan_epoch_error {
        ev.insert("nv_scan_epoch_error".to_string(), Value::String(e.clone()));
    }

    if !att.baseline_verified {
        queue.add_gap(
            "TPM_BASELINE_NOT_ENROLLED",
            "tpm://hardware",
            format!(
                "Hardware TPM 2.0 device '{}' probed without an enrolled cryptographic PCR baseline, quote, or sealed ProofSeed; attestation unverified",
                att.device_path
            ),
            ev.clone(),
            Some("stage0:tpm_baseline_not_enrolled"),
        );
        indicators.push("TPM_BASELINE_NOT_ENROLLED".to_string());
    }

    if att.nv_min_ver_error.is_some() || att.nv_scan_epoch_error.is_some() {
        queue.add_gap(
            "TPM_HW_NV_READ_ERROR",
            "tpm://hardware",
            format!(
                "Hardware TPM 2.0 NV counter read failed on '{}': min_ver={:?}, scan_epoch={:?}",
                att.device_path, att.nv_min_ver_error, att.nv_scan_epoch_error
            ),
            ev,
            Some("stage0:tpm_hw_nv_read_error"),
        );
        indicators.push("TPM_HW_NV_READ_ERROR".to_string());
    }

    if att.baseline_verified && att.status == Some(Phase0Status::AttestedAndLatched) {
        if !att.phase0_latched {
            let mut unlatched_ev = Map::new();
            unlatched_ev.insert("device".to_string(), Value::String(att.device_path.clone()));
            unlatched_ev.insert("phase0_latched".to_string(), Value::Bool(false));
            queue.add(
                "TPM_PHASE0_NOT_LATCHED",
                SeverityTier::HighRisk,
                "tpm_boot",
                "tpm://hardware",
                format!(
                    "Hardware TPM 2.0 on '{}' completed unseal without irreversible PCR 11 Phase-0 latch; refusing ATTESTED_AND_LATCHED/CLEAN",
                    att.device_path
                ),
                unlatched_ev,
                &["TPM_HW_ACCESS_ERROR"],
                Some("stage0:tpm_phase0_not_latched"),
            );
            indicators.push("TPM_PHASE0_NOT_LATCHED".to_string());
            return Stage0Summary {
                status: "DENIED_UNLATCHED".to_string(),
                scenario_id: None,
                verdict: Some("HIGH_RISK".to_string()),
                profile: Some(format!("hardware:{}", att.device_path)),
                uki_svn: None,
                nv_min_ver: att.nv_min_ver,
                scan_epoch: att.nv_scan_epoch,
                epoch_hotp: None,
                rtc_totp: None,
                pcr11_post_latch_hex: Some(att.pcr11_after_latch_hex),
                phase0_latched: false,
                proof_seed_zeroized: att.proof_seed_zeroized.unwrap_or(false),
                bus_plaintext_leaks: 0,
                luks_prompt_allowed: false,
                disk_bytes_read_before_latch: 0,
                indicators,
            };
        }
        let profile_label = match (&att.boot_profile, att.secure_boot_required) {
            (Some(bp), Some(false)) => format!("hardware:{}:profile_{bp}_measured_no_sb", att.device_path),
            (Some(bp), _) => format!("hardware:{}:profile_{bp}", att.device_path),
            _ => format!("hardware:{}", att.device_path),
        };
        return Stage0Summary {
            status: "ATTESTED_AND_LATCHED".to_string(),
            scenario_id: None,
            verdict: Some("CLEAN".to_string()),
            profile: Some(profile_label),
            uki_svn: None,
            nv_min_ver: att.nv_min_ver,
            scan_epoch: att.nv_scan_epoch,
            epoch_hotp: att.epoch_hotp,
            rtc_totp: None,
            pcr11_post_latch_hex: Some(att.pcr11_after_latch_hex),
            phase0_latched: true,
            proof_seed_zeroized: att.proof_seed_zeroized.unwrap_or(false),
            bus_plaintext_leaks: 0,
            luks_prompt_allowed: att.luks_prompt_allowed.unwrap_or(false),
            disk_bytes_read_before_latch: 0,
            indicators,
        };
    }

    Stage0Summary {
        status: "HW_PROBED_UNVERIFIED".to_string(),
        scenario_id: None,
        verdict: None,
        profile: Some(format!("hardware:{}", att.device_path)),
        uki_svn: None,
        nv_min_ver: att.nv_min_ver,
        scan_epoch: att.nv_scan_epoch,
        epoch_hotp: None,
        rtc_totp: None,
        pcr11_post_latch_hex: Some(att.pcr11_after_latch_hex),
        phase0_latched: att.phase0_latched,
        proof_seed_zeroized: false,
        bus_plaintext_leaks: 0,
        luks_prompt_allowed: false,
        disk_bytes_read_before_latch: 0,
        indicators,
    }
}

/// Execute Stage 0 TPM 2.0 attestation using either an offline JSON scenario (`--tpm-ctx`)
/// or a live Linux kernel TPM 2.0 Resource Manager device (`--tpm-device /dev/tpmrm0`),
/// strictly prior to opening or reading any byte of the target disk image.
pub fn execute_stage0_with_device(
    tpm_ctx_path: Option<&Path>,
    tpm_device_path: Option<&Path>,
    tpm_latch_pcr11: bool,
    queue: &mut PrioritizedFindingQueue,
) -> Stage0Summary {
    execute_stage0_with_policy(tpm_ctx_path, tpm_device_path, None, tpm_latch_pcr11, queue)
}

/// Execute Stage 0 TPM 2.0 attestation with an optional enrolled [`HardwareEnrollmentPolicy`]
/// (`--tpm-policy FILE`, supporting Secure Boot Profiles A/B AND Profile C `MeasuredNoSecureBoot`
/// on UEFI-without-Secure-Boot and Legacy BIOS + TPM 2.0 systems).
pub fn execute_stage0_with_policy(
    tpm_ctx_path: Option<&Path>,
    tpm_device_path: Option<&Path>,
    tpm_policy_path: Option<&Path>,
    tpm_latch_pcr11: bool,
    queue: &mut PrioritizedFindingQueue,
) -> Stage0Summary {
    // Fail-closed configuration guards (defense-in-depth for both CLI and library callers):
    // never silently skip --tpm-policy or allow --tpm-ctx to shadow hardware TPM flags.
    let cfg_err: Option<String> = if tpm_ctx_path.is_some()
        && (tpm_device_path.is_some() || tpm_policy_path.is_some() || tpm_latch_pcr11)
    {
        Some(
            "--tpm-ctx is mutually exclusive with --tpm-device, --tpm-policy, and --tpm-latch"
                .to_string(),
        )
    } else if tpm_device_path.is_none() && (tpm_policy_path.is_some() || tpm_latch_pcr11) {
        Some("--tpm-policy and --tpm-latch require --tpm-device PATH".to_string())
    } else {
        None
    };
    if let Some(reason) = cfg_err {
        let mut ev = Map::new();
        ev.insert("error".to_string(), Value::String(reason.clone()));
        queue.add(
            "TPM_STAGE0_CONFIG_ERROR",
            SeverityTier::HighRisk,
            "tpm_boot",
            "tpm://stage0/config",
            format!("Invalid Stage 0 TPM configuration: {reason}"),
            ev,
            &["TPM_HW_ACCESS_ERROR"],
            Some("stage0:tpm_cfg_err"),
        );
        return Stage0Summary {
            status: "ERROR_HARDWARE_TPM".to_string(),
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
            indicators: vec!["TPM_STAGE0_CONFIG_ERROR".to_string()],
        };
    }

    if tpm_ctx_path.is_none() {
        if let Some(dev_path) = tpm_device_path {
            let hw_res = if let Some(pol_path) = tpm_policy_path {
                match read_bounded_stage0_json(pol_path, "--tpm-policy") {
                    Ok(raw) => match serde_json::from_str::<HardwareEnrollmentPolicy>(&raw) {
                        Ok(pol) => attest_hardware_tpm(dev_path, &pol),
                        Err(e) => Err(hearth_tpm_attest::TpmError::HardwareProtocol(format!(
                            "invalid --tpm-policy JSON '{}': {e}",
                            pol_path.display()
                        ))),
                    },
                    Err(msg) => Err(hearth_tpm_attest::TpmError::HardwareIo(msg)),
                }
            } else {
                probe_hardware_tpm(dev_path, tpm_latch_pcr11)
            };
            return match hw_res {
                Ok(att) => summarize_hardware_probe(att, queue),
                Err(err) => {
                    let mut ev = Map::new();
                    ev.insert("device".to_string(), Value::String(dev_path.to_string_lossy().into_owned()));
                    ev.insert("error".to_string(), Value::String(err.to_string()));
                    queue.add(
                        "TPM_HW_ACCESS_ERROR",
                        SeverityTier::HighRisk,
                        "tpm_boot",
                        "tpm://hardware",
                        format!("Hardware TPM 2.0 Stage 0 failed on '{}': {err}", dev_path.display()),
                        ev,
                        &[],
                        Some("stage0:tpm_hw_err"),
                    );
                    Stage0Summary {
                        status: "ERROR_HARDWARE_TPM".to_string(),
                        scenario_id: None,
                        verdict: Some("HIGH_RISK".to_string()),
                        profile: Some(format!("hardware:{}", dev_path.display())),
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
                        indicators: vec!["TPM_HW_ACCESS_ERROR".to_string()],
                    }
                }
            };
        }
    }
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

    let raw_json = match read_bounded_stage0_json(ctx_path, "--tpm-ctx") {
        Ok(s) => s,
        Err(err) => {
            let mut ev = Map::new();
            ev.insert("error".to_string(), Value::String(err.clone()));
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn test_v2_050_raw_hw_probe_never_claims_clean_or_allows_luks_unlock() {
        let mut pcrs = BTreeMap::new();
        for idx in [0u8, 2, 7, 8, 9, 11, 14] {
            pcrs.insert(idx, "aa".repeat(32));
        }
        let att = HardwareTpmAttestation {
            device_path: "/dev/tpmrm0".to_string(),
            pcr_sha256_hex: pcrs,
            pcr11_before_latch_hex: "00".repeat(32),
            pcr11_after_latch_hex: "bb".repeat(32),
            phase0_latched: true,
            nv_min_ver: None,
            nv_scan_epoch: None,
            nv_min_ver_error: Some("NV_MIN_VER read failed: TPM_RC 0x0000018b".to_string()),
            nv_scan_epoch_error: Some("NV_SCAN_EPOCH read failed: TPM_RC 0x0000018b".to_string()),
            hw_nonce_hex: "a5".repeat(16),
            baseline_verified: false,
            status: None,
            quote_verified: None,
            ak_pub_sha256: None,
            pcr_digest_hex: None,
            policy_digest_hex: None,
            proof_seed_zeroized: None,
            luks_prompt_allowed: None,
            epoch_hotp: None,
            personal_canary: None,
            sas_words: None,
            identicon_5x5: None,
            clock_reset_count: None,
            boot_profile: None,
            secure_boot_required: None,
        };
        let mut queue = PrioritizedFindingQueue::default();
        let summary = summarize_hardware_probe(att, &mut queue);

        assert_eq!(summary.status, "HW_PROBED_UNVERIFIED");
        assert!(summary.verdict.is_none());
        assert!(!summary.proof_seed_zeroized);
        assert!(!summary.luks_prompt_allowed);
        assert!(summary.phase0_latched);
        assert!(summary
            .indicators
            .contains(&"TPM_BASELINE_NOT_ENROLLED".to_string()));
        assert!(summary
            .indicators
            .contains(&"TPM_HW_NV_READ_ERROR".to_string()));
        let gaps = queue.all_gaps();
        assert!(gaps.iter().any(|g| g.code == "TPM_BASELINE_NOT_ENROLLED"));
        assert!(gaps.iter().any(|g| g.code == "TPM_HW_NV_READ_ERROR"));
    }

    #[test]
    fn test_v2_050_execute_stage0_rejects_regular_file_tpm_device() {
        let tmp = std::env::temp_dir().join(format!(
            "hearth_stage0_fake_tpm_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);
        std::fs::write(&tmp, b"not a tpm char dev").unwrap();
        let mut queue = PrioritizedFindingQueue::default();
        let summary = execute_stage0_with_device(None, Some(&tmp), true, &mut queue);
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(summary.status, "ERROR_HARDWARE_TPM");
        assert_eq!(summary.verdict.as_deref(), Some("HIGH_RISK"));
        assert!(!summary.luks_prompt_allowed);
        assert!(!summary.proof_seed_zeroized);
        assert!(queue
            .all_findings(false)
            .iter()
            .any(|f| f.code == "TPM_HW_ACCESS_ERROR"));
    }

    #[test]
    fn test_stage0_profile_c_hardware_attestation_summary_labels_measured_no_sb() {
        let mut pcrs = BTreeMap::new();
        for idx in [0u8, 2, 4, 8, 9, 11] {
            pcrs.insert(idx, "aa".repeat(32));
        }
        let att = HardwareTpmAttestation {
            device_path: "/dev/tpmrm0".to_string(),
            pcr_sha256_hex: pcrs,
            pcr11_before_latch_hex: "00".repeat(32),
            pcr11_after_latch_hex: "bb".repeat(32),
            phase0_latched: true,
            nv_min_ver: Some(2),
            nv_scan_epoch: Some(43),
            nv_min_ver_error: None,
            nv_scan_epoch_error: None,
            hw_nonce_hex: "a5".repeat(32),
            baseline_verified: true,
            status: Some(Phase0Status::AttestedAndLatched),
            quote_verified: Some(true),
            ak_pub_sha256: Some("cc".repeat(32)),
            pcr_digest_hex: Some("dd".repeat(32)),
            policy_digest_hex: Some("ee".repeat(32)),
            proof_seed_zeroized: Some(true),
            luks_prompt_allowed: Some(true),
            epoch_hotp: Some("123456".to_string()),
            personal_canary: Some("cedar-quartz-beacon".to_string()),
            sas_words: Some(["oak".into(), "pine".into(), "flint".into()]),
            identicon_5x5: None,
            clock_reset_count: Some(7),
            boot_profile: Some("C".to_string()),
            secure_boot_required: Some(false),
        };
        let mut queue = PrioritizedFindingQueue::default();
        let summary = summarize_hardware_probe(att, &mut queue);

        assert_eq!(summary.status, "ATTESTED_AND_LATCHED");
        assert_eq!(summary.verdict.as_deref(), Some("CLEAN"));
        assert_eq!(
            summary.profile.as_deref(),
            Some("hardware:/dev/tpmrm0:profile_C_measured_no_sb")
        );
        assert!(summary.phase0_latched);
        assert!(summary.proof_seed_zeroized);
        assert!(summary.luks_prompt_allowed);
        assert!(summary.indicators.is_empty());
        assert!(queue.all_gaps().is_empty());
    }

    #[test]
    fn test_stage0_execute_with_invalid_tpm_policy_fails_closed() {
        let tmp_dev = std::env::temp_dir().join(format!(
            "hearth_stage0_pol_dev_{}",
            std::process::id()
        ));
        let tmp_pol = std::env::temp_dir().join(format!(
            "hearth_stage0_bad_pol_{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp_dev);
        let _ = std::fs::remove_file(&tmp_pol);
        std::fs::write(&tmp_dev, b"fake").unwrap();
        std::fs::write(&tmp_pol, b"{ invalid json").unwrap();

        let mut queue = PrioritizedFindingQueue::default();
        let summary =
            execute_stage0_with_policy(None, Some(&tmp_dev), Some(&tmp_pol), true, &mut queue);
        let _ = std::fs::remove_file(&tmp_dev);
        let _ = std::fs::remove_file(&tmp_pol);

        assert_eq!(summary.status, "ERROR_HARDWARE_TPM");
        assert_eq!(summary.verdict.as_deref(), Some("HIGH_RISK"));
        assert!(!summary.luks_prompt_allowed);
        assert!(queue
            .all_findings(false)
            .iter()
            .any(|f| f.code == "TPM_HW_ACCESS_ERROR"));
    }

    #[test]
    fn test_rc20_rc21_rc25_unlatched_conflict_and_bounded_policy_guards() {
        // 1. RC-20: summarize_hardware_probe MUST refuse ATTESTED_AND_LATCHED when phase0_latched == false
        let att_unlatched = HardwareTpmAttestation {
            device_path: "/dev/tpmrm0".to_string(),
            pcr_sha256_hex: BTreeMap::new(),
            pcr11_before_latch_hex: "00".repeat(32),
            pcr11_after_latch_hex: "00".repeat(32),
            phase0_latched: false,
            nv_min_ver: Some(2),
            nv_scan_epoch: Some(43),
            nv_min_ver_error: None,
            nv_scan_epoch_error: None,
            hw_nonce_hex: "a5".repeat(32),
            baseline_verified: true,
            status: Some(Phase0Status::AttestedAndLatched),
            quote_verified: Some(true),
            ak_pub_sha256: Some("cc".repeat(32)),
            pcr_digest_hex: Some("dd".repeat(32)),
            policy_digest_hex: Some("ee".repeat(32)),
            proof_seed_zeroized: Some(true),
            luks_prompt_allowed: Some(false),
            epoch_hotp: None,
            personal_canary: None,
            sas_words: None,
            identicon_5x5: None,
            clock_reset_count: Some(7),
            boot_profile: Some("C".to_string()),
            secure_boot_required: Some(false),
        };
        let mut q_unlatched = PrioritizedFindingQueue::default();
        let sum_unlatched = summarize_hardware_probe(att_unlatched, &mut q_unlatched);
        assert_eq!(sum_unlatched.status, "DENIED_UNLATCHED");
        assert_eq!(sum_unlatched.verdict.as_deref(), Some("HIGH_RISK"));
        assert!(!sum_unlatched.luks_prompt_allowed);
        assert!(q_unlatched
            .all_findings(false)
            .iter()
            .any(|f| f.code == "TPM_PHASE0_NOT_LATCHED"));

        // 2. RC-21: --tpm-policy without --tpm-device AND --tpm-ctx + --tpm-device MUST fail closed!
        let mut q_no_dev = PrioritizedFindingQueue::default();
        let s_no_dev = execute_stage0_with_policy(
            None,
            None,
            Some(Path::new("/tmp/missing_policy.json")),
            false,
            &mut q_no_dev,
        );
        assert_eq!(s_no_dev.status, "ERROR_HARDWARE_TPM");
        assert_eq!(s_no_dev.verdict.as_deref(), Some("HIGH_RISK"));
        assert!(q_no_dev
            .all_findings(false)
            .iter()
            .any(|f| f.code == "TPM_STAGE0_CONFIG_ERROR"));

        let mut q_conflict = PrioritizedFindingQueue::default();
        let s_conflict = execute_stage0_with_policy(
            Some(Path::new("/tmp/ctx.json")),
            Some(Path::new("/dev/tpmrm0")),
            Some(Path::new("/tmp/pol.json")),
            false,
            &mut q_conflict,
        );
        assert_eq!(s_conflict.status, "ERROR_HARDWARE_TPM");
        assert_eq!(s_conflict.verdict.as_deref(), Some("HIGH_RISK"));

        // 3. RC-25: Symlink & oversized (>256 KiB) --tpm-policy MUST be rejected without reading unbounded bytes
        let base = std::env::temp_dir().join(format!(
            "hearth_stage0_rc25_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let target = base.join("real.json");
        std::fs::write(&target, b"{}").unwrap();
        let sym = base.join("link.json");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &sym).unwrap();
        let big = base.join("big.json");
        std::fs::write(&big, vec![b' '; (MAX_STAGE0_JSON_BYTES as usize) + 64]).unwrap();

        #[cfg(unix)]
        assert!(read_bounded_stage0_json(&sym, "--tpm-policy").is_err());
        assert!(read_bounded_stage0_json(&big, "--tpm-policy").is_err());
        assert!(read_bounded_stage0_json(&base, "--tpm-policy").is_err());
        assert!(read_bounded_stage0_json(&target, "--tpm-policy").is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }
}
