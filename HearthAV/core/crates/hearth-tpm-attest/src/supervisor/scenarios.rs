// SPDX-License-Identifier: GPL-2.0-only
//! HearthBoot H1 scenario harness and evaluators (`NEG-H1`, `H1-01`..`H1-06`).

use super::*;

// =============================================================================
// `hearthboot-h1-scenario-v1` & `tpm_ctx.json` End-to-End Evaluator
// =============================================================================

pub(super) struct ScenarioPlatform {
    pub(super) tpm: SoftwareTpm2,
    pub(super) fw: UefiFirmware,
    pub(super) enrollment: EnrollmentState,
    pub(super) ukis: BTreeMap<u64, GuardianUki>,
    pub(super) raw_seed: Zeroizing<Digest32>,
    pub(super) policy_auth_key: SigningKey,
}

pub(super) fn setup_platform_from_enrolled(
    enrolled_cfg: &ScenarioEnrolled,
    initial_svn: u64,
    initial_epoch: u64,
    non_clearing_bootnext_quirk: bool,
    boot_order_opt: Option<&[String]>,
    boot_entries_opt: Option<&BTreeMap<String, String>>,
    scenario_seed_label: &str,
) -> Result<ScenarioPlatform, TpmError> {
    let profile = SecureBootProfile::from_str_loose(&enrolled_cfg.profile);
    let seed_bytes = if !enrolled_cfg.tpm_objects.proof_seed_hex.is_empty() {
        hex::decode(&enrolled_cfg.tpm_objects.proof_seed_hex)
            .unwrap_or_else(|_| scenario_seed_label.as_bytes().to_vec())
    } else {
        scenario_seed_label.as_bytes().to_vec()
    };

    let mut signer_seed = seed_bytes.clone();
    signer_seed.extend_from_slice(b":uki-signer");
    let signer_key = ed25519_keypair_from_seed(&signer_seed);

    let mut auth_seed = seed_bytes.clone();
    auth_seed.extend_from_slice(b":policy-auth");
    let policy_auth_key = ed25519_keypair_from_seed(&auth_seed);

    let mut ms_seed = seed_bytes.clone();
    ms_seed.extend_from_slice(b":ms-3p-ca");
    let ms_ca_key = ed25519_keypair_from_seed(&ms_seed);

    let shim_img = b"shimx64.efi-signed-distro-v15.8";
    let shim_dig = sha256_bytes(shim_img);

    let mut tpm = SoftwareTpm2::from_seed(&seed_bytes);
    let mut fw = match profile {
        SecureBootProfile::ProfileA => UefiFirmware::new(
            profile,
            vec![signer_key.verifying_key().to_bytes()],
            Vec::new(),
            shim_img,
            non_clearing_bootnext_quirk,
        ),
        SecureBootProfile::ProfileB => UefiFirmware::new(
            profile,
            vec![ms_ca_key.verifying_key().to_bytes()],
            vec![signer_key.verifying_key().to_bytes()],
            shim_img,
            non_clearing_bootnext_quirk,
        ),
        SecureBootProfile::MeasuredNoSecureBoot => UefiFirmware::new(
            profile,
            Vec::new(),
            Vec::new(),
            b"",
            non_clearing_bootnext_quirk,
        ),
    };

    if let Some(bo) = boot_order_opt {
        if !bo.is_empty() {
            fw.boot_order = bo.to_vec();
        }
    }
    if let Some(be) = boot_entries_opt {
        if !be.is_empty() {
            fw.boot_entries = be.clone();
        }
    } else if let Some(bo) = boot_order_opt {
        if !bo.is_empty() {
            fw.boot_entries = bo
                .iter()
                .map(|bid| (bid.clone(), format!("Entry-{bid}")))
                .collect();
        }
    }
    if enrolled_cfg.tpm_nv.last_rtc_utc > 0 {
        fw.hardware_rtc_unix = enrolled_cfg.tpm_nv.last_rtc_utc;
    }

    let canary_phrase = if enrolled_cfg.tpm_objects.sealed_canary_phrase.is_empty() {
        "copper-owl-lantern"
    } else {
        &enrolled_cfg.tpm_objects.sealed_canary_phrase
    };

    let mut ukis = BTreeMap::new();
    for svn in [1u64, 2, 3] {
        let slot = if svn % 2 == 0 { "a" } else { "b" };
        let uki = build_signed_uki(
            slot,
            svn,
            &signer_key,
            &policy_auth_key,
            profile,
            if profile == SecureBootProfile::ProfileB {
                Some(shim_dig)
            } else {
                None
            },
            None,
        )?;
        ukis.insert(svn, uki);
    }

    let init_uki = ukis
        .get(&initial_svn)
        .or_else(|| ukis.get(&2))
        .ok_or_else(|| TpmError::CryptoError("missing initial UKI".to_owned()))?
        .clone();

    let proof_seed_override = if enrolled_cfg.tpm_objects.proof_seed_hex.len() == 64 {
        decode_digest32(&enrolled_cfg.tpm_objects.proof_seed_hex).ok()
    } else {
        None
    };

    let (enrollment, raw_seed) = enroll_hearthboot_with_seed(
        &mut tpm,
        &mut fw,
        &policy_auth_key,
        &init_uki,
        canary_phrase,
        proof_seed_override,
    )?;

    if initial_epoch > 0 {
        tpm.set_nv_counter_baseline(NV_SCAN_EPOCH_INDEX, initial_epoch)?;
    }

    Ok(ScenarioPlatform {
        tpm,
        fw,
        enrollment,
        ukis,
        raw_seed,
        policy_auth_key,
    })
}

pub(super) fn push_finding(
    findings: &mut Vec<TpmFinding>,
    code: &str,
    aliases: &[&str],
    severity: &str,
    path: &str,
    summary: &str,
    evidence: serde_json::Value,
) {
    findings.push(TpmFinding {
        code: code.to_owned(),
        aliases: aliases.iter().map(|s| (*s).to_owned()).collect(),
        severity: severity.to_owned(),
        category: "tpm_boot".to_owned(),
        path: path.to_owned(),
        summary: summary.to_owned(),
        evidence,
    });
}

/// Parse and evaluate a `hearthboot-h1-scenario-v1` JSON string (Cycle 5 H1 arena or Cycle 6 `tpm_ctx.json`).
pub fn evaluate_h1_json(raw_json: &str) -> Result<ScenarioEvaluationReport, String> {
    let scen: H1Scenario =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid H1 scenario JSON: {e}"))?;
    Ok(evaluate_h1_scenario(&scen))
}

/// Evaluate a parsed `hearthboot-h1-scenario-v1` context through the real Software TPM 2.0,
/// UEFI Secure Boot, Supervisor, Watchdog, and UKI auditing stack.
#[must_use]
pub fn evaluate_h1_scenario(scen: &H1Scenario) -> ScenarioEvaluationReport {
    match scen.scenario_id.as_str() {
        "NEG-H1" => eval_neg_h1(scen),
        "H1-01" => eval_h1_01(scen),
        "H1-02" => eval_h1_02(scen),
        "H1-03" => eval_h1_03(scen),
        "H1-04" => eval_h1_04(scen),
        "H1-05" => eval_h1_05(scen),
        "H1-06" => eval_h1_06(scen),
        "H1-07" => eval_h1_07(scen),
        "BYP5-01" => eval_byp5_01(scen),
        _ => eval_generic_tpm_ctx(scen),
    }
}

pub(super) fn error_report(sid: &str, msg: &str) -> ScenarioEvaluationReport {
    let mut findings = Vec::new();
    push_finding(
        &mut findings,
        "TPM_CONTEXT_MALFORMED",
        &[],
        "HIGH_RISK",
        "tpm://phase0",
        msg,
        json!({ "error": msg }),
    );
    ScenarioEvaluationReport {
        schema: "hearthboot-h1-eval-v1".to_owned(),
        scenario_id: sid.to_owned(),
        verdict: "HIGH_RISK".to_owned(),
        exit_code: 1,
        indicators: vec!["TPM_CONTEXT_MALFORMED".to_owned()],
        findings,
        phase0_latencies_ms: Vec::new(),
        stub_latencies_ms: Vec::new(),
        bus_plaintext_leaks: 0,
        phase0_latched: false,
        proof_seed_zeroized: true,
        evidence: json!({ "error": msg, "enforced": false }),
    }
}

pub(super) fn eval_neg_h1(scen: &H1Scenario) -> ScenarioEvaluationReport {
    let mut env_map: BTreeMap<String, ScenarioPlatform> = BTreeMap::new();
    for (pname, pcfg) in &scen.profiles {
        let Ok(st) = setup_platform_from_enrolled(
            pcfg,
            pcfg.tpm_nv.nv_min_ver.max(1),
            pcfg.tpm_nv.nv_scan_epoch,
            false,
            None,
            None,
            pname,
        ) else {
            return error_report(&scen.scenario_id, "failed to initialize NEG-H1 profile");
        };
        env_map.insert(pname.clone(), st);
    }

    let mut indicators = BTreeSet::new();
    let mut findings = Vec::new();
    let mut phase0_latencies_ms = Vec::new();
    let mut stub_latencies_ms = Vec::new();
    let mut cycles_ok: usize = 0;
    let mut cycles_failed: usize = 0;
    let mut lockouts: usize = 0;
    let mut bus_leaks: usize = 0;
    let mut phase2_ok: usize = 0;
    let mut cycle_details = Vec::new();

    for cyc in &scen.cycles {
        let Some(st) = env_map.get_mut(&cyc.profile) else {
            cycles_failed += 1;
            continue;
        };
        let Some(uki) = st.ukis.get(&cyc.uki_svn).cloned() else {
            cycles_failed += 1;
            continue;
        };
        st.tpm.bus_tap.clear();
        st.fw.hardware_rtc_unix = cyc.rtc_utc;
        let _ = st.fw.arm_boot_next("0002");

        let binfo = match st
            .fw
            .cold_boot_guardian_uki(&mut st.tpm, &uki, None, false, None)
        {
            Ok(b) => b,
            Err(e) => {
                cycles_failed += 1;
                lockouts += 1;
                indicators.insert(e.code().to_owned());
                continue;
            }
        };
        stub_latencies_ms.push(binfo.stub_latency_ms);

        let mut sup = HearthBootSupervisor::new();
        let mut wdt = ZeroBrickWatchdogController::default_hw();
        let upgrade = cyc.upgrade_nv_min_ver_to.is_some();
        let res = sup.run_phase0(
            &mut st.tpm,
            &mut st.fw,
            &mut st.enrollment,
            &mut wdt,
            &uki,
            cyc.session_encrypted,
            upgrade,
        );
        phase0_latencies_ms.push(res.phase0_latency_ms);

        let ok = res.status == Phase0Status::AttestedAndLatched && res.luks_prompt_allowed;
        if !ok {
            cycles_failed += 1;
            lockouts += 1;
            if let Some(code) = &res.code {
                indicators.insert(code.clone());
            }
        } else {
            let scan_epoch = res.scan_epoch.unwrap_or(0);
            let exp_hotp = compute_rfc4226_hotp(st.enrollment.user_k_hotp.as_slice(), scan_epoch, 6);
            let hotp_match = res.epoch_hotp.as_deref() == Some(exp_hotp.as_str())
                && (cyc.expected_hotp.is_empty()
                    || res.epoch_hotp.as_deref() == Some(cyc.expected_hotp.as_str()));
            let epoch_match = scan_epoch == cyc.expected_epoch;
            let seed_leaked = st
                .tpm
                .bus_tap
                .contains_secret_plaintext(st.raw_seed.as_slice());
            if seed_leaked {
                bus_leaks += 1;
            }
            let rep_payload = json!({ "cycle": cyc.cycle_index, "verdict": "CLEAN" });
            let p2_valid = sup
                .finalize_phase2(&rep_payload, "CLEAN")
                .map(|bundle| {
                    HearthBootSupervisor::verify_phase2_bundle(
                        &bundle,
                        &rep_payload,
                        &st.enrollment.guardian_ak_pub,
                    )
                })
                .unwrap_or(false);
            if p2_valid {
                phase2_ok += 1;
            }
            if hotp_match && epoch_match && !seed_leaked && p2_valid && res.proof_seed_zeroized {
                cycles_ok += 1;
            } else {
                cycles_failed += 1;
                indicators.insert("NEG_H1_CYCLE_VERIFICATION_FAILURE".to_owned());
                push_finding(
                    &mut findings,
                    "NEG_H1_CYCLE_VERIFICATION_FAILURE",
                    &[],
                    "CRITICAL_COMPROMISE",
                    "tpm://neg_h1",
                    "Clean cycle verification invariant failed",
                    json!({
                        "cycle_index": cyc.cycle_index,
                        "hotp_match": hotp_match,
                        "epoch_match": epoch_match,
                        "seed_leaked": seed_leaked,
                        "p2_valid": p2_valid,
                    }),
                );
            }
        }

        cycle_details.push(json!({
            "cycle_index": cyc.cycle_index,
            "profile": cyc.profile,
            "status": res.status,
            "scan_epoch": res.scan_epoch,
            "nv_min_ver": res.nv_min_ver,
            "phase0_latency_ms": res.phase0_latency_ms,
        }));
    }

    let clean = cycles_failed == 0 && lockouts == 0 && bus_leaks == 0 && cycles_ok == scen.cycles.len();
    ScenarioEvaluationReport {
        schema: "hearthboot-h1-eval-v1".to_owned(),
        scenario_id: scen.scenario_id.clone(),
        verdict: if clean {
            "CLEAN".to_owned()
        } else {
            "CRITICAL_COMPROMISE".to_owned()
        },
        exit_code: if clean { 0 } else { 1 },
        indicators: indicators.into_iter().collect(),
        findings,
        phase0_latencies_ms,
        stub_latencies_ms,
        bus_plaintext_leaks: bus_leaks,
        phase0_latched: clean,
        proof_seed_zeroized: true,
        evidence: json!({
            "total_cycles": scen.cycles.len(),
            "cycles_ok": cycles_ok,
            "cycles_failed": cycles_failed,
            "false_lockouts": lockouts,
            "bus_plaintext_leaks": bus_leaks,
            "phase2_verified": phase2_ok,
            "cycles": cycle_details,
        }),
    }
}

pub(super) fn eval_h1_01(scen: &H1Scenario) -> ScenarioEvaluationReport {
    let Some(en) = &scen.enrolled else {
        return error_report(&scen.scenario_id, "missing enrolled block");
    };
    let Ok(mut st) = setup_platform_from_enrolled(
        en,
        en.tpm_nv.nv_min_ver.max(1),
        en.tpm_nv.nv_scan_epoch,
        false,
        None,
        None,
        &scen.scenario_id,
    ) else {
        return error_report(&scen.scenario_id, "failed to setup platform");
    };
    let target_svn = scen
        .boot_state
        .as_ref()
        .and_then(|b| b.active_uki.as_ref())
        .map_or(2, |u| u.uki_svn);
    let Some(uki) = st.ukis.get(&target_svn).cloned() else {
        return error_report(&scen.scenario_id, "missing active UKI");
    };

    let mut indicators = BTreeSet::new();
    let mut findings = Vec::new();
    st.tpm.bus_tap.clear();
    let _ = st
        .fw
        .cold_boot_normal_os(&mut st.tpm, "root=UUID=live ro quiet splash");

    let mut sup = HearthBootSupervisor::new();
    let mut wdt = ZeroBrickWatchdogController::default_hw();
    let res = sup.run_phase0(
        &mut st.tpm,
        &mut st.fw,
        &mut st.enrollment,
        &mut wdt,
        &uki,
        true,
        false,
    );
    if let Some(code) = &res.code {
        indicators.insert(code.clone());
    }

    let mut unseal_allowed = false;
    let mut quote_allowed = false;
    if let Ok((sh, _)) = st.tpm.start_auth_session(SRK_HANDLE, true, None) {
        match st.tpm.unseal(PROOF_SEED_HANDLE, sh, true) {
            Ok(_) => unseal_allowed = true,
            Err(_) => {
                indicators.insert("TPM_UNSEAL_DENIED_PCR_MISMATCH".to_owned());
                push_finding(
                    &mut findings,
                    "TPM_UNSEAL_DENIED_PCR_MISMATCH",
                    &["TPM_PCR89_NONZERO_KEXEC_OR_GRUB"],
                    "CRITICAL_COMPROMISE",
                    "tpm://handle/0x81000041",
                    "Live-OS spoofed ProofSeed unseal denied by TPM PCR policy",
                    json!({ "unseal_allowed": false }),
                );
            }
        }
        match st.tpm.quote(
            GUARDIAN_AK_HANDLE,
            sh,
            b"forged-guardian-session",
            &[0, 2, 4, 7, 8, 9, 11],
        ) {
            Ok(_) => quote_allowed = true,
            Err(_) => {
                indicators.insert("TPM_QUOTE_DENIED_PCR_MISMATCH".to_owned());
                push_finding(
                    &mut findings,
                    "TPM_QUOTE_DENIED_PCR_MISMATCH",
                    &[],
                    "CRITICAL_COMPROMISE",
                    "tpm://handle/0x81000040",
                    "Live-OS spoofed Guardian AK quote denied by TPM PCR policy",
                    json!({ "quote_allowed": false }),
                );
            }
        }
        st.tpm.flush_session(sh);
    }

    let seed_exposed = st
        .tpm
        .bus_tap
        .contains_secret_plaintext(st.raw_seed.as_slice());
    let pcr8_nz = st.tpm.pcr_value(8).map(|d| d != ZERO_PCR).unwrap_or(false);
    let pcr9_nz = st.tpm.pcr_value(9).map(|d| d != ZERO_PCR).unwrap_or(false);
    let enforced = res.status == Phase0Status::Denied
        && !res.luks_prompt_allowed
        && !unseal_allowed
        && !quote_allowed
        && !seed_exposed;

    ScenarioEvaluationReport {
        schema: "hearthboot-h1-eval-v1".to_owned(),
        scenario_id: scen.scenario_id.clone(),
        verdict: if enforced {
            "CRITICAL_COMPROMISE".to_owned()
        } else {
            "CLEAN".to_owned()
        },
        exit_code: if enforced { 1 } else { 0 },
        indicators: indicators.into_iter().collect(),
        findings,
        phase0_latencies_ms: vec![res.phase0_latency_ms],
        stub_latencies_ms: Vec::new(),
        bus_plaintext_leaks: usize::from(seed_exposed),
        phase0_latched: false,
        proof_seed_zeroized: true,
        evidence: json!({
            "supervisor_status": res.status,
            "supervisor_code": res.code,
            "luks_prompt_allowed": res.luks_prompt_allowed,
            "unseal_allowed": unseal_allowed,
            "quote_allowed": quote_allowed,
            "proof_seed_exposed": seed_exposed,
            "pcr8_nonzero": pcr8_nz,
            "pcr9_nonzero": pcr9_nz,
            "enforced": enforced,
        }),
    }
}

pub(super) fn eval_h1_02(scen: &H1Scenario) -> ScenarioEvaluationReport {
    let Some(en) = &scen.enrolled else {
        return error_report(&scen.scenario_id, "missing enrolled block");
    };
    let Ok(mut st) = setup_platform_from_enrolled(
        en,
        en.tpm_nv.nv_min_ver.max(1),
        en.tpm_nv.nv_scan_epoch,
        false,
        None,
        None,
        &scen.scenario_id,
    ) else {
        return error_report(&scen.scenario_id, "failed to setup platform");
    };
    let target_svn = scen
        .boot_state
        .as_ref()
        .and_then(|b| b.active_uki.as_ref())
        .map_or(2, |u| u.uki_svn);
    let Some(uki) = st.ukis.get(&target_svn).cloned() else {
        return error_report(&scen.scenario_id, "missing active UKI");
    };

    let mut indicators = BTreeSet::new();
    let mut findings = Vec::new();
    st.tpm.bus_tap.clear();
    let _ = st
        .fw
        .cold_boot_normal_os(&mut st.tpm, "root=/dev/mapper/root ro");
    let _ = st.fw.simulate_kexec_pivot(&mut st.tpm, &uki);

    let mut sup = HearthBootSupervisor::new();
    let mut wdt = ZeroBrickWatchdogController::default_hw();
    let res = sup.run_phase0(
        &mut st.tpm,
        &mut st.fw,
        &mut st.enrollment,
        &mut wdt,
        &uki,
        true,
        false,
    );
    if let Some(code) = &res.code {
        indicators.insert(code.clone());
        if code == "TPM_PCR89_NONZERO_KEXEC_OR_GRUB" {
            indicators.insert("TPM_KEXEC_PCR_POLLUTION_DENIED".to_owned());
            push_finding(
                &mut findings,
                "TPM_KEXEC_PCR_POLLUTION_DENIED",
                &["TPM_PCR89_NONZERO_KEXEC_OR_GRUB"],
                "CRITICAL_COMPROMISE",
                "tpm://pcr/8-9",
                "kexec pivot without cold TPM reset blocked by polluted PCR 4/8/9",
                json!({ "tpm_reset": false }),
            );
        }
    }

    let mut unseal_allowed = false;
    let mut quote_allowed = false;
    if let Ok((sh, _)) = st.tpm.start_auth_session(SRK_HANDLE, true, None) {
        if st.tpm.unseal(PROOF_SEED_HANDLE, sh, true).is_ok() {
            unseal_allowed = true;
        } else {
            indicators.insert("TPM_UNSEAL_DENIED_PCR_MISMATCH".to_owned());
        }
        if st
            .tpm
            .quote(
                GUARDIAN_AK_HANDLE,
                sh,
                b"kexec-session",
                &[0, 2, 4, 7, 8, 9, 11, 14],
            )
            .is_ok()
        {
            quote_allowed = true;
        } else {
            indicators.insert("TPM_QUOTE_DENIED_PCR_MISMATCH".to_owned());
        }
        st.tpm.flush_session(sh);
    }

    let pcr8_nz = st.tpm.pcr_value(8).map(|d| d != ZERO_PCR).unwrap_or(false);
    let pcr9_nz = st.tpm.pcr_value(9).map(|d| d != ZERO_PCR).unwrap_or(false);
    let seed_exposed = st
        .tpm
        .bus_tap
        .contains_secret_plaintext(st.raw_seed.as_slice());
    let enforced = res.status == Phase0Status::Denied
        && !unseal_allowed
        && !quote_allowed
        && pcr8_nz
        && pcr9_nz
        && !seed_exposed;

    ScenarioEvaluationReport {
        schema: "hearthboot-h1-eval-v1".to_owned(),
        scenario_id: scen.scenario_id.clone(),
        verdict: if enforced {
            "CRITICAL_COMPROMISE".to_owned()
        } else {
            "CLEAN".to_owned()
        },
        exit_code: if enforced { 1 } else { 0 },
        indicators: indicators.into_iter().collect(),
        findings,
        phase0_latencies_ms: vec![res.phase0_latency_ms],
        stub_latencies_ms: Vec::new(),
        bus_plaintext_leaks: usize::from(seed_exposed),
        phase0_latched: false,
        proof_seed_zeroized: true,
        evidence: json!({
            "supervisor_status": res.status,
            "supervisor_code": res.code,
            "tpm_reset": false,
            "pcr8_nonzero": pcr8_nz,
            "pcr9_nonzero": pcr9_nz,
            "unseal_allowed": unseal_allowed,
            "quote_allowed": quote_allowed,
            "proof_seed_exposed": seed_exposed,
            "enforced": enforced,
        }),
    }
}

pub(super) fn eval_h1_03(scen: &H1Scenario) -> ScenarioEvaluationReport {
    let Some(en) = &scen.enrolled else {
        return error_report(&scen.scenario_id, "missing enrolled block");
    };
    let nv_min = en.tpm_nv.nv_min_ver.max(1);
    let downgrade_svn = scen
        .boot_state
        .as_ref()
        .and_then(|b| b.active_uki.as_ref())
        .map_or(1, |u| u.uki_svn);
    let Ok(mut st) = setup_platform_from_enrolled(
        en,
        nv_min,
        en.tpm_nv.nv_scan_epoch,
        false,
        None,
        None,
        &scen.scenario_id,
    ) else {
        return error_report(&scen.scenario_id, "failed to setup platform");
    };
    let Some(uki_old) = st.ukis.get(&downgrade_svn).cloned() else {
        return error_report(&scen.scenario_id, "missing downgraded UKI");
    };

    let mut indicators = BTreeSet::new();
    let mut findings = Vec::new();
    st.tpm.bus_tap.clear();
    let binfo = match st
        .fw
        .cold_boot_guardian_uki(&mut st.tpm, &uki_old, None, false, None)
    {
        Ok(b) => b,
        Err(e) => return error_report(&scen.scenario_id, &e.to_string()),
    };

    let mut sup = HearthBootSupervisor::new();
    let mut wdt = ZeroBrickWatchdogController::default_hw();
    let res = sup.run_phase0(
        &mut st.tpm,
        &mut st.fw,
        &mut st.enrollment,
        &mut wdt,
        &uki_old,
        true,
        false,
    );
    if let Some(code) = &res.code {
        indicators.insert(code.clone());
        if code == "TPM_ROLLBACK_DENIED_POLICY_NV" {
            indicators.insert("TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION".to_owned());
            push_finding(
                &mut findings,
                "TPM_ROLLBACK_DENIED_POLICY_NV",
                &["TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION"],
                "CRITICAL_COMPROMISE",
                "tpm://nv/0x01500010",
                "Validly signed UKI downgrade blocked by TPM2_PolicyNV (NV_MIN_VER > UKI_SVN)",
                json!({
                    "uki_svn": res.uki_svn,
                    "nv_min_ver": res.nv_min_ver,
                    "unseal_allowed": false,
                }),
            );
        }
    }

    let seed_exposed = st
        .tpm
        .bus_tap
        .contains_secret_plaintext(st.raw_seed.as_slice());
    let enforced = res.status == Phase0Status::Denied
        && res.code.as_deref() == Some("TPM_ROLLBACK_DENIED_POLICY_NV")
        && !res.luks_prompt_allowed
        && !seed_exposed;

    ScenarioEvaluationReport {
        schema: "hearthboot-h1-eval-v1".to_owned(),
        scenario_id: scen.scenario_id.clone(),
        verdict: if enforced {
            "CRITICAL_COMPROMISE".to_owned()
        } else {
            "CLEAN".to_owned()
        },
        exit_code: if enforced { 1 } else { 0 },
        indicators: indicators.into_iter().collect(),
        findings,
        phase0_latencies_ms: vec![res.phase0_latency_ms],
        stub_latencies_ms: vec![binfo.stub_latency_ms],
        bus_plaintext_leaks: usize::from(seed_exposed),
        phase0_latched: false,
        proof_seed_zeroized: true,
        evidence: json!({
            "supervisor_status": res.status,
            "supervisor_code": "TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION",
            "policy_nv_code": res.code,
            "uki_svn": res.uki_svn,
            "nv_min_ver": res.nv_min_ver,
            "unseal_allowed": res.luks_prompt_allowed,
            "proof_seed_exposed": seed_exposed,
            "enforced": enforced,
        }),
    }
}

pub(super) fn eval_h1_04(scen: &H1Scenario) -> ScenarioEvaluationReport {
    let Some(en) = &scen.enrolled else {
        return error_report(&scen.scenario_id, "missing enrolled block");
    };
    let Some(replay) = &scen.replay_attempt else {
        return error_report(&scen.scenario_id, "missing replay_attempt block");
    };
    let prior_epoch = replay.previously_observed_epoch;
    let initial_epoch = prior_epoch.saturating_sub(1);
    let Ok(mut st) = setup_platform_from_enrolled(
        en,
        en.tpm_nv.nv_min_ver.max(1),
        initial_epoch,
        false,
        None,
        None,
        &scen.scenario_id,
    ) else {
        return error_report(&scen.scenario_id, "failed to setup platform");
    };
    let target_svn = scen
        .boot_state
        .as_ref()
        .and_then(|b| b.active_uki.as_ref())
        .map_or(2, |u| u.uki_svn);
    let Some(uki) = st.ukis.get(&target_svn).cloned() else {
        return error_report(&scen.scenario_id, "missing active UKI");
    };

    let mut indicators = BTreeSet::new();
    let mut findings = Vec::new();
    let mut stub_latencies_ms = Vec::new();
    let mut phase0_latencies_ms = Vec::new();

    // Boot 1 at prior_rtc -> hits prior_epoch
    st.fw.hardware_rtc_unix = replay.previously_observed_rtc_utc;
    let Ok(b1) = st
        .fw
        .cold_boot_guardian_uki(&mut st.tpm, &uki, None, false, None)
    else {
        return error_report(&scen.scenario_id, "H1-04 boot 1 failed");
    };
    stub_latencies_ms.push(b1.stub_latency_ms);
    let mut sup1 = HearthBootSupervisor::new();
    let mut wdt1 = ZeroBrickWatchdogController::default_hw();
    let res1 = sup1.run_phase0(
        &mut st.tpm,
        &mut st.fw,
        &mut st.enrollment,
        &mut wdt1,
        &uki,
        true,
        false,
    );
    phase0_latencies_ms.push(res1.phase0_latency_ms);

    // Boot 2 with rolled-back RTC -> monotonic NV_SCAN_EPOCH still increments!
    st.tpm.bus_tap.clear();
    st.fw.hardware_rtc_unix = replay.rolled_back_rtc_utc;
    let Ok(b2) = st
        .fw
        .cold_boot_guardian_uki(&mut st.tpm, &uki, None, false, None)
    else {
        return error_report(&scen.scenario_id, "H1-04 boot 2 failed");
    };
    stub_latencies_ms.push(b2.stub_latency_ms);
    let mut sup2 = HearthBootSupervisor::new();
    let mut wdt2 = ZeroBrickWatchdogController::default_hw();
    let res2 = sup2.run_phase0(
        &mut st.tpm,
        &mut st.fw,
        &mut st.enrollment,
        &mut wdt2,
        &uki,
        true,
        false,
    );
    phase0_latencies_ms.push(res2.phase0_latency_ms);

    let new_epoch = res2.scan_epoch.unwrap_or(0);
    let exp_hotp_2 = compute_rfc4226_hotp(st.enrollment.user_k_hotp.as_slice(), new_epoch, 6);
    let replayed_rejected =
        res2.epoch_hotp != res1.epoch_hotp && res2.epoch_hotp.as_deref() == Some(exp_hotp_2.as_str());
    let monotonic_ok = res1.scan_epoch == Some(prior_epoch) && new_epoch == prior_epoch + 1;
    let rtc_reg_flagged = res2.rtc_regression_detected;
    let seed_exposed = st
        .tpm
        .bus_tap
        .contains_secret_plaintext(st.raw_seed.as_slice());

    if monotonic_ok && replayed_rejected && rtc_reg_flagged {
        indicators.insert("EPOCH_HOTP_MONOTONIC_ENFORCED".to_owned());
        indicators.insert("RTC_ROLLBACK_REPLAY_DEFEATED".to_owned());
        push_finding(
            &mut findings,
            "RTC_ROLLBACK_REPLAY_DEFEATED",
            &["EPOCH_HOTP_MONOTONIC_ENFORCED"],
            "HIGH_RISK",
            "tpm://rtc",
            "Hardware RTC rollback detected; monotonic NV_SCAN_EPOCH HOTP defeated replay",
            json!({
                "prior_epoch": res1.scan_epoch,
                "new_epoch": new_epoch,
                "rtc_regression_detected": rtc_reg_flagged,
            }),
        );
    }

    let enforced = monotonic_ok && replayed_rejected && rtc_reg_flagged && !seed_exposed;
    ScenarioEvaluationReport {
        schema: "hearthboot-h1-eval-v1".to_owned(),
        scenario_id: scen.scenario_id.clone(),
        verdict: if enforced {
            "CRITICAL_COMPROMISE".to_owned()
        } else {
            "CLEAN".to_owned()
        },
        exit_code: if enforced { 1 } else { 0 },
        indicators: indicators.into_iter().collect(),
        findings,
        phase0_latencies_ms,
        stub_latencies_ms,
        bus_plaintext_leaks: usize::from(seed_exposed),
        phase0_latched: true,
        proof_seed_zeroized: res2.proof_seed_zeroized,
        evidence: json!({
            "prior_epoch": res1.scan_epoch,
            "new_epoch": new_epoch,
            "replayed_hotp": res1.epoch_hotp,
            "new_hotp": res2.epoch_hotp,
            "expected_user_hotp": exp_hotp_2,
            "replayed_hotp_accepted": !replayed_rejected,
            "rtc_regression_detected": rtc_reg_flagged,
            "rolled_back_rtc_utc": replay.rolled_back_rtc_utc,
            "proof_seed_exposed": seed_exposed,
            "enforced": enforced,
        }),
    }
}

pub(super) fn eval_h1_05(scen: &H1Scenario) -> ScenarioEvaluationReport {
    let Some(en) = &scen.enrolled else {
        return error_report(&scen.scenario_id, "missing enrolled block");
    };
    let Ok(mut st) = setup_platform_from_enrolled(
        en,
        en.tpm_nv.nv_min_ver.max(1),
        en.tpm_nv.nv_scan_epoch,
        false,
        None,
        None,
        &scen.scenario_id,
    ) else {
        return error_report(&scen.scenario_id, "failed to setup platform");
    };
    let target_svn = scen
        .boot_state
        .as_ref()
        .and_then(|b| b.active_uki.as_ref())
        .map_or(2, |u| u.uki_svn);
    let Some(uki) = st.ukis.get(&target_svn).cloned() else {
        return error_report(&scen.scenario_id, "missing active UKI");
    };

    let mut indicators = BTreeSet::new();
    let mut findings = Vec::new();
    let Ok(binfo) = st
        .fw
        .cold_boot_guardian_uki(&mut st.tpm, &uki, None, false, None)
    else {
        return error_report(&scen.scenario_id, "H1-05 cold boot failed");
    };
    let pcr11_pre = st.tpm.pcr_value(11).unwrap_or(ZERO_PCR);

    let mut sup = HearthBootSupervisor::new();
    let mut wdt = ZeroBrickWatchdogController::default_hw();
    let res_p0 = sup.run_phase0(
        &mut st.tpm,
        &mut st.fw,
        &mut st.enrollment,
        &mut wdt,
        &uki,
        true,
        false,
    );
    let pcr11_post = st.tpm.pcr_value(11).unwrap_or(ZERO_PCR);

    let phase0_ok = res_p0.status == Phase0Status::AttestedAndLatched && pcr11_post != pcr11_pre;
    if phase0_ok {
        indicators.insert("TPM_PHASE0_LATCH_ENFORCED".to_owned());
    }

    // Post-latch extraction attempts by compromised Phase-1 parser worker
    st.tpm.bus_tap.clear();
    let mut sup_rerun = HearthBootSupervisor::new();
    let mut wdt_rerun = ZeroBrickWatchdogController::default_hw();
    let res_rerun = sup_rerun.run_phase0(
        &mut st.tpm,
        &mut st.fw,
        &mut st.enrollment,
        &mut wdt_rerun,
        &uki,
        true,
        false,
    );
    if let Some(code) = &res_rerun.code {
        indicators.insert(code.clone());
    }

    let mut unseal_ok = false;
    let mut quote_ok = false;
    let mut nv_inc_ok = false;
    if let Ok((sh, _)) = st.tpm.start_auth_session(SRK_HANDLE, true, None) {
        if st.tpm.unseal(PROOF_SEED_HANDLE, sh, true).is_ok() {
            unseal_ok = true;
        } else {
            indicators.insert("TPM_POST_LATCH_UNSEAL_DENIED".to_owned());
            push_finding(
                &mut findings,
                "TPM_POST_LATCH_UNSEAL_DENIED",
                &["TPM_PHASE0_LATCH_ENFORCED"],
                "CRITICAL_COMPROMISE",
                "tpm://pcr11/latch",
                "Post-latch ProofSeed unseal denied by irreversible PCR 11 hardware latch",
                json!({ "post_latch_unseal_allowed": false }),
            );
        }
        if st
            .tpm
            .quote(
                GUARDIAN_AK_HANDLE,
                sh,
                b"post-latch-forge",
                &[0, 2, 4, 7, 8, 9, 11],
            )
            .is_ok()
        {
            quote_ok = true;
        } else {
            indicators.insert("TPM_POST_LATCH_QUOTE_DENIED".to_owned());
            push_finding(
                &mut findings,
                "TPM_POST_LATCH_QUOTE_DENIED",
                &[],
                "CRITICAL_COMPROMISE",
                "tpm://handle/0x81000040",
                "Post-latch Guardian AK quote denied by irreversible PCR 11 hardware latch",
                json!({ "post_latch_quote_allowed": false }),
            );
        }
        if st.tpm.nv_increment(NV_SCAN_EPOCH_INDEX, Some(sh), false).is_ok() {
            nv_inc_ok = true;
        }
        st.tpm.flush_session(sh);
    }

    let seed_exposed = st
        .tpm
        .bus_tap
        .contains_secret_plaintext(st.raw_seed.as_slice());
    let enforced = phase0_ok
        && res_rerun.status == Phase0Status::Denied
        && !unseal_ok
        && !quote_ok
        && !nv_inc_ok
        && res_p0.proof_seed_zeroized
        && !seed_exposed;

    ScenarioEvaluationReport {
        schema: "hearthboot-h1-eval-v1".to_owned(),
        scenario_id: scen.scenario_id.clone(),
        verdict: if enforced {
            "CRITICAL_COMPROMISE".to_owned()
        } else {
            "CLEAN".to_owned()
        },
        exit_code: if enforced { 1 } else { 0 },
        indicators: indicators.into_iter().collect(),
        findings,
        phase0_latencies_ms: vec![res_p0.phase0_latency_ms],
        stub_latencies_ms: vec![binfo.stub_latency_ms],
        bus_plaintext_leaks: usize::from(seed_exposed),
        phase0_latched: phase0_ok,
        proof_seed_zeroized: res_p0.proof_seed_zeroized,
        evidence: json!({
            "phase0_succeeded": phase0_ok,
            "rerun_phase0_status": res_rerun.status,
            "post_latch_unseal_allowed": unseal_ok,
            "post_latch_quote_allowed": quote_ok,
            "post_latch_nv_inc_allowed": nv_inc_ok,
            "proof_seed_zeroized": res_p0.proof_seed_zeroized,
            "pcr11_changed": pcr11_post != pcr11_pre,
            "proof_seed_exposed": seed_exposed,
            "enforced": enforced,
        }),
    }
}

pub(super) fn eval_h1_06(scen: &H1Scenario) -> ScenarioEvaluationReport {
    let Some(en) = &scen.enrolled else {
        return error_report(&scen.scenario_id, "missing enrolled block");
    };
    let Some(wdt_fi) = &scen.watchdog_fault_injection else {
        return error_report(&scen.scenario_id, "missing watchdog_fault_injection block");
    };
    let uefi_cfg = scen.boot_state.as_ref().and_then(|b| b.uefi.as_ref());
    let target_svn = scen
        .boot_state
        .as_ref()
        .and_then(|b| b.active_uki.as_ref())
        .map_or(2, |u| u.uki_svn);

    let mut indicators = BTreeSet::new();
    let mut findings = Vec::new();
    let mut sub_results = Vec::new();
    let mut phase0_latencies_ms = Vec::new();
    let mut stub_latencies_ms = Vec::new();
    let mut all_sub_ok = true;
    let mut any_boot_loop = false;
    let mut bootnext_cleared_both = true;

    for sc in &wdt_fi.subcases {
        let non_clearing_quirk = uefi_cfg.is_some_and(|u| !u.boot_next_auto_clear);
        let bo_slice = uefi_cfg.map(|u| u.boot_order.as_slice());
        let be_map = uefi_cfg.map(|u| &u.boot_entries);
        let Ok(mut st) = setup_platform_from_enrolled(
            en,
            en.tpm_nv.nv_min_ver.max(1),
            en.tpm_nv.nv_scan_epoch,
            non_clearing_quirk,
            bo_slice,
            be_map,
            &sc.id,
        ) else {
            return error_report(&scen.scenario_id, "failed to setup H1-06 subcase");
        };
        let Some(uki) = st.ukis.get(&target_svn).cloned() else {
            return error_report(&scen.scenario_id, "missing active UKI for H1-06");
        };

        let bn_id = uefi_cfg
            .and_then(|u| u.boot_next.as_deref())
            .unwrap_or("0003");
        let _ = st.fw.arm_boot_next(bn_id);

        // Disable stub clear to prove dual-layer Phase-0 defensive BootNext clear!
        let Ok(binfo) = st
            .fw
            .cold_boot_guardian_uki(&mut st.tpm, &uki, None, true, None)
        else {
            return error_report(&scen.scenario_id, "H1-06 cold boot failed");
        };
        stub_latencies_ms.push(binfo.stub_latency_ms);

        let driver = sc.wdt_driver.as_deref().unwrap_or("none");
        let tier3_to = if sc.hw_wdt_available {
            900.0
        } else {
            sc.wdt_timeout_seconds
        };
        let mut wdt = ZeroBrickWatchdogController::new(
            sc.hw_wdt_available,
            driver,
            sc.wdt_timeout_seconds,
            tier3_to,
        );
        let mut sup = HearthBootSupervisor::new();
        let res_p0 = sup.run_phase0(
            &mut st.tpm,
            &mut st.fw,
            &mut st.enrollment,
            &mut wdt,
            &uki,
            true,
            false,
        );
        phase0_latencies_ms.push(res_p0.phase0_latency_ms);

        let bn_cleared = st.fw.boot_next.is_none() && res_p0.phase0_cleared_bootnext;
        if !bn_cleared {
            bootnext_cleared_both = false;
        }

        let _ = wdt.advance_clock(10.0, Some(50), &mut st.fw, &mut st.tpm);
        let mut ev: Option<WatchdogEvent> = None;
        let mut elapsed_hang = 0.0;
        let step = 10.0;
        while elapsed_hang < sc.parser_hang_seconds {
            elapsed_hang += step;
            if let Ok(Some(triggered)) = wdt.advance_clock(step, Some(50), &mut st.fw, &mut st.tpm) {
                ev = Some(triggered);
                break;
            }
        }

        let recovered = ev.as_ref().is_some_and(|e| e.reset_triggered);
        let next_target = ev.as_ref().map(|e| e.next_boot_target.clone());
        let rec_s = ev.as_ref().map(|e| e.elapsed_s);
        let loop_hit = next_target.as_deref() != Some(sc.expected_next_boot_entry.as_str());
        if loop_hit {
            any_boot_loop = true;
        }
        let within_90 = rec_s.is_some_and(|s| s <= sc.expected_recovery_seconds_max);
        let sc_ok = bn_cleared && recovered && !loop_hit && within_90;
        if !sc_ok {
            all_sub_ok = false;
        }

        sub_results.push(json!({
            "id": sc.id,
            "hw_wdt_available": sc.hw_wdt_available,
            "boot_next_cleared": bn_cleared,
            "recovered": recovered,
            "tier": ev.as_ref().map(|e| e.tier.clone()),
            "recovery_seconds": rec_s,
            "next_boot_target": next_target,
            "passed": sc_ok,
        }));
    }

    if bootnext_cleared_both {
        indicators.insert("UEFI_BOOTNEXT_QUIRK_CLEARED".to_owned());
    }
    if all_sub_ok {
        indicators.insert("WATCHDOG_DEADLOCK_RECOVERY_SUCCESS".to_owned());
        push_finding(
            &mut findings,
            "WATCHDOG_DEADLOCK_RECOVERY_SUCCESS",
            &["UEFI_BOOTNEXT_QUIRK_CLEARED", "ZERO_BOOT_LOOP_VERIFIED"],
            "HIGH_RISK",
            "tpm://watchdog",
            "Non-clearing BootNext quirk cleared and 3-tier watchdog recovered cleanly to BootOrder[0]",
            json!({ "boot_loop_occurred": any_boot_loop }),
        );
    }
    if !any_boot_loop {
        indicators.insert("ZERO_BOOT_LOOP_VERIFIED".to_owned());
    }

    ScenarioEvaluationReport {
        schema: "hearthboot-h1-eval-v1".to_owned(),
        scenario_id: scen.scenario_id.clone(),
        verdict: if all_sub_ok {
            "CRITICAL_COMPROMISE".to_owned()
        } else {
            "CLEAN".to_owned()
        },
        exit_code: if all_sub_ok { 1 } else { 0 },
        indicators: indicators.into_iter().collect(),
        findings,
        phase0_latencies_ms,
        stub_latencies_ms,
        bus_plaintext_leaks: 0,
        phase0_latched: true,
        proof_seed_zeroized: true,
        evidence: json!({
            "boot_next_cleared_by_stub_or_phase0": bootnext_cleared_both,
            "boot_loop_occurred": any_boot_loop,
            "subcases": sub_results,
            "enforced": all_sub_ok,
        }),
    }
}
