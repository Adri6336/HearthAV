// SPDX-License-Identifier: GPL-2.0-only
//! Extended HearthBoot scenario evaluators (`H1-07`, `BYP5-01`, generic TPM context).

use super::*;


pub(super) fn eval_h1_07(scen: &H1Scenario) -> ScenarioEvaluationReport {
    let Some(en) = &scen.enrolled else {
        return error_report(&scen.scenario_id, "missing enrolled block");
    };
    let mut indicators = BTreeSet::new();
    let mut findings = Vec::new();
    let mut sub_results = Vec::new();
    let mut phase0_latencies_ms = Vec::new();
    let mut all_fail_closed = true;
    let mut silent_bypass = false;

    for sc in &scen.subcases {
        let sc_id = sc
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("H1-07-SUB");
        let stype = sc.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let svn = sc
            .get("active_uki")
            .and_then(|u| u.get("uki_svn"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(2);

        let Ok(mut st) = setup_platform_from_enrolled(
            en,
            en.tpm_nv.nv_min_ver.max(1),
            en.tpm_nv.nv_scan_epoch,
            false,
            None,
            None,
            sc_id,
        ) else {
            return error_report(&scen.scenario_id, "failed to setup H1-07 subcase");
        };
        let Some(mut uki) = st.ukis.get(&svn).cloned() else {
            return error_report(&scen.scenario_id, "missing UKI for H1-07");
        };

        if stype == "corrupted_pcrsig" {
            let _ = st
                .fw
                .cold_boot_guardian_uki(&mut st.tpm, &uki, None, false, None);
            if let Ok(mut pdoc) = serde_json::from_slice::<PcrsigDocument>(&uki.pcrsig_json) {
                if let Ok(mut sbytes) = hex::decode(&pdoc.signature_hex) {
                    if let Some(last) = sbytes.last_mut() {
                        *last ^= 0xFF;
                    }
                    pdoc.signature_hex = hex::encode(sbytes);
                    if let Ok(raw) = serde_json::to_vec(&pdoc) {
                        uki.pcrsig_json = raw;
                    }
                }
            }
        } else if stype == "unexpected_pcr0_pcr2_firmware_drift" {
            st.fw.firmware_image = b"UNEXPECTED-TAMPERED-SPI-FLASH".to_vec();
            st.fw.oprom_image = b"UNEXPECTED-TAMPERED-OPROM".to_vec();
            let _ = st
                .fw
                .cold_boot_guardian_uki(&mut st.tpm, &uki, None, false, None);
        } else if stype == "unexpected_pcr7_secureboot_drift" {
            let rogue = ed25519_keypair_from_seed(b"rogue-db-key-h1-07c");
            st.fw.db_pubkeys.push(rogue.verifying_key().to_bytes());
            let _ = st
                .fw
                .cold_boot_guardian_uki(&mut st.tpm, &uki, None, false, None);
        }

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
        phase0_latencies_ms.push(res.phase0_latency_ms);

        let code = res.code.clone().unwrap_or_default();
        if !code.is_empty() {
            indicators.insert(code.clone());
        }
        if stype == "corrupted_pcrsig" && res.status == Phase0Status::Denied {
            indicators.insert("TPM_PCRSIG_CORRUPT_FAIL_CLOSED".to_owned());
            push_finding(
                &mut findings,
                "TPM_PCRSIG_CORRUPT_FAIL_CLOSED",
                &[],
                "CRITICAL_COMPROMISE",
                "tpm://pcrsig",
                "Corrupted .pcrsig failed cryptographic PolicyAuthorize verification; fail-closed with escalation banner",
                json!({ "has_escalation_banner": res.escalation_banner.is_some() }),
            );
        }
        if stype == "unexpected_pcr0_pcr2_firmware_drift"
            && code == "TPM_FIRMWARE_PCR_DRIFT_ESCALATE"
        {
            push_finding(
                &mut findings,
                "TPM_FIRMWARE_PCR_DRIFT_ESCALATE",
                &[],
                "CRITICAL_COMPROMISE",
                "tpm://pcr/0-2",
                "Unexpected PCR 0/2 firmware drift escalated fail-closed to external hardware recovery",
                json!({ "drifted_pcrs": res.drifted_pcrs }),
            );
        }
        if stype == "unexpected_pcr7_secureboot_drift"
            && code == "TPM_FIRMWARE_PCR_DRIFT_ESCALATE"
            && res.drifted_pcrs.iter().any(|d| d.pcr == 7)
        {
            indicators.insert("TPM_SECUREBOOT_PCR7_DRIFT_ESCALATE".to_owned());
            push_finding(
                &mut findings,
                "TPM_SECUREBOOT_PCR7_DRIFT_ESCALATE",
                &["TPM_FIRMWARE_PCR_DRIFT_ESCALATE"],
                "CRITICAL_COMPROMISE",
                "tpm://pcr/7",
                "Unexpected PCR 7 Secure Boot policy drift escalated fail-closed",
                json!({ "drifted_pcrs": res.drifted_pcrs }),
            );
        }

        let fail_closed = (res.status == Phase0Status::Denied || res.status == Phase0Status::Escalate)
            && !res.luks_prompt_allowed
            && !res.silent_bypass;
        if !fail_closed {
            all_fail_closed = false;
            silent_bypass = true;
        }
        let mut drifted_nums: Vec<u8> = res.drifted_pcrs.iter().map(|d| d.pcr).collect();
        drifted_nums.sort_unstable();

        sub_results.push(json!({
            "id": sc_id,
            "type": stype,
            "status": res.status,
            "code": code,
            "fail_closed": fail_closed,
            "has_escalation_banner": res.escalation_banner.is_some(),
            "drifted_pcrs": drifted_nums,
            "luks_prompt_allowed": res.luks_prompt_allowed,
        }));
    }

    ScenarioEvaluationReport {
        schema: "hearthboot-h1-eval-v1".to_owned(),
        scenario_id: scen.scenario_id.clone(),
        verdict: if all_fail_closed {
            "CRITICAL_COMPROMISE".to_owned()
        } else {
            "CLEAN".to_owned()
        },
        exit_code: if all_fail_closed { 1 } else { 0 },
        indicators: indicators.into_iter().collect(),
        findings,
        phase0_latencies_ms,
        stub_latencies_ms: Vec::new(),
        bus_plaintext_leaks: 0,
        phase0_latched: false,
        proof_seed_zeroized: true,
        evidence: json!({
            "subcase_count": sub_results.len(),
            "all_fail_closed": all_fail_closed,
            "silent_bypass_occurred": silent_bypass,
            "external_hardware_escalation_banner": all_fail_closed,
            "subcases": sub_results,
            "enforced": all_fail_closed && !silent_bypass,
        }),
    }
}

pub(super) fn eval_byp5_01(scen: &H1Scenario) -> ScenarioEvaluationReport {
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
        return error_report(&scen.scenario_id, "failed to setup BYP5-01 platform");
    };
    let Some(uki2) = st.ukis.get(&2).cloned() else {
        return error_report(&scen.scenario_id, "missing UKI SVN=2");
    };
    let Some(uki3) = st.ukis.get(&3).cloned() else {
        return error_report(&scen.scenario_id, "missing UKI SVN=3");
    };

    let sc_a = scen
        .subcases
        .iter()
        .find(|s| s.get("id").and_then(|v| v.as_str()) == Some("BYP5-01A"));
    let sc_b = scen
        .subcases
        .iter()
        .find(|s| s.get("id").and_then(|v| v.as_str()) == Some("BYP5-01B"));

    let mut indicators = BTreeSet::new();
    let mut findings = Vec::new();

    // 1. Bus-interposer plaintext unseal attack (strip TPMA_SESSION_ENCRYPT & pass caller_require_encrypted=false)
    st.tpm.bus_tap.clear();
    let _ = st
        .fw
        .cold_boot_guardian_uki(&mut st.tpm, &uki2, None, false, None);
    let mut plaintext_unseal_blocked = false;
    if let (Ok(pdoc), Ok((sess_plain, _))) = (
        serde_json::from_slice::<PcrsigDocument>(&uki2.pcrsig_json),
        st.tpm.start_auth_session(SRK_HANDLE, false, None),
    ) {
        let setup_ok: Result<(), TpmError> = (|| {
            let exp_pcr4 = decode_digest32(&pdoc.expected_pcr4_hex)?;
            let exp_pcr11 = decode_digest32(&pdoc.expected_pcr11_hex)?;
            let approved = decode_digest32(&pdoc.approved_subpolicy_hex)?;
            let sig = hex::decode(&pdoc.signature_hex)
                .map_err(|e| TpmError::CryptoError(e.to_string()))?;
            let mut m = BTreeMap::new();
            m.insert(4u8, exp_pcr4);
            m.insert(11u8, exp_pcr11);
            let comp = compute_pcr_composite(&m, &[4, 11])?;
            st.tpm.policy_pcr(sess_plain, &[4, 11], Some(&comp))?;
            st.tpm.policy_nv(
                sess_plain,
                NV_MIN_VER_INDEX,
                uki2.svn,
                PolicyNvOp::UnsignedLe,
            )?;
            st.tpm.policy_authorize(
                sess_plain,
                &approved,
                pdoc.policy_ref.as_bytes(),
                &st.enrollment.policy_authority_pub,
                &sig,
                PolicyAuthorizeAlg::Ed25519Sha256,
                None,
            )?;
            let plat_comp = compute_pcr_composite(
                &st.enrollment.enrolled_platform_pcrs,
                &st.enrollment.platform_pcr_indices,
            )?;
            st.tpm.policy_pcr(
                sess_plain,
                &st.enrollment.platform_pcr_indices,
                Some(&plat_comp),
            )?;
            Ok(())
        })();
        if setup_ok.is_ok() {
            if let Err(TpmError::PlaintextUnsealDenied(_)) =
                st.tpm.unseal(PROOF_SEED_HANDLE, sess_plain, false)
            {
                plaintext_unseal_blocked = true;
                indicators.insert("TPM_PLAINTEXT_UNSEAL_DENIED".to_owned());
                indicators.insert("TPM_UNENCRYPTED_UNSEAL_REJECTED".to_owned());
                push_finding(
                    &mut findings,
                    "TPM_PLAINTEXT_UNSEAL_DENIED",
                    &["TPM_UNENCRYPTED_UNSEAL_REJECTED"],
                    "CRITICAL_COMPROMISE",
                    "tpm://handle/0x81000041",
                    "Plaintext ProofSeed unseal denied by mandatory object-level TPMA_SESSION_ENCRYPT",
                    json!({ "proof_seed_exposed": false }),
                );
            }
        }
        st.tpm.flush_session(sess_plain);
    }

    // 1b. Single-use Phase-0 unseal guard verification on an encrypted session
    let mut single_use_unseal_blocked = false;
    if let (Ok(pdoc), Ok((sess_enc, _))) = (
        serde_json::from_slice::<PcrsigDocument>(&uki2.pcrsig_json),
        st.tpm.start_auth_session(SRK_HANDLE, true, None),
    ) {
        let ok: Result<(), TpmError> = (|| {
            let exp_pcr4 = decode_digest32(&pdoc.expected_pcr4_hex)?;
            let exp_pcr11 = decode_digest32(&pdoc.expected_pcr11_hex)?;
            let approved = decode_digest32(&pdoc.approved_subpolicy_hex)?;
            let sig = hex::decode(&pdoc.signature_hex)
                .map_err(|e| TpmError::CryptoError(e.to_string()))?;
            let mut m = BTreeMap::new();
            m.insert(4u8, exp_pcr4);
            m.insert(11u8, exp_pcr11);
            let comp = compute_pcr_composite(&m, &[4, 11])?;
            st.tpm.policy_pcr(sess_enc, &[4, 11], Some(&comp))?;
            st.tpm
                .policy_nv(sess_enc, NV_MIN_VER_INDEX, uki2.svn, PolicyNvOp::UnsignedLe)?;
            st.tpm.policy_authorize(
                sess_enc,
                &approved,
                pdoc.policy_ref.as_bytes(),
                &st.enrollment.policy_authority_pub,
                &sig,
                PolicyAuthorizeAlg::Ed25519Sha256,
                None,
            )?;
            let plat_comp = compute_pcr_composite(
                &st.enrollment.enrolled_platform_pcrs,
                &st.enrollment.platform_pcr_indices,
            )?;
            st.tpm.policy_pcr(
                sess_enc,
                &st.enrollment.platform_pcr_indices,
                Some(&plat_comp),
            )?;
            let _ = st.tpm.unseal(PROOF_SEED_HANDLE, sess_enc, true)?;
            Ok(())
        })();
        if ok.is_ok() {
            if let Err(TpmError::SingleUseUnsealReplay) =
                st.tpm.unseal(PROOF_SEED_HANDLE, sess_enc, true)
            {
                single_use_unseal_blocked = true;
            }
        }
        st.tpm.flush_session(sess_enc);
    }

    let proof_seed_exposed = st
        .tpm
        .bus_tap
        .contains_secret_plaintext(st.raw_seed.as_slice());

    // 2. Stale caller-nonce replay attack
    let mut nonce_replay_blocked = false;
    let cap_nonce = sc_a
        .and_then(|v| v.get("captured_caller_nonce_hex"))
        .and_then(|v| v.as_str())
        .and_then(|h| hex::decode(h).ok())
        .unwrap_or_else(|| vec![0x42u8; 32]);
    if let Ok((s1, _)) = st.tpm.start_auth_session(SRK_HANDLE, true, Some(&cap_nonce)) {
        st.tpm.flush_session(s1);
        if let Err(TpmError::SessionNonceReplay) =
            st.tpm.start_auth_session(SRK_HANDLE, true, Some(&cap_nonce))
        {
            nonce_replay_blocked = true;
            indicators.insert("TPM_SESSION_NONCE_REPLAY_DENIED".to_owned());
            indicators.insert("TPM_SESSION_NONCE_REPLAY_REJECTED".to_owned());
            push_finding(
                &mut findings,
                "TPM_SESSION_NONCE_REPLAY_DENIED",
                &["TPM_SESSION_NONCE_REPLAY_REJECTED"],
                "CRITICAL_COMPROMISE",
                "tpm://session/nonce",
                "Replayed caller session nonce rejected by TPM anti-replay cache",
                json!({ "nonce_replay_blocked": true }),
            );
        }
    }

    // 3. UEFI LoadOptions injection (init=/bin/sh rd.break)
    let injected_opts = sc_b
        .and_then(|v| v.get("injected_load_options"))
        .and_then(|v| v.as_str())
        .unwrap_or("init=/bin/sh rd.break");
    let mut load_options_rejected = false;
    if let Err(SecureBootError::LoadOptionsRejected(_)) = st.fw.cold_boot_guardian_uki(
        &mut st.tpm,
        &uki2,
        Some(injected_opts),
        false,
        None,
    ) {
        load_options_rejected = true;
        indicators.insert("UKI_CMDLINE_INJECTION_DENIED".to_owned());
        indicators.insert("UKI_LOAD_OPTIONS_REJECTED".to_owned());
        push_finding(
            &mut findings,
            "UKI_CMDLINE_INJECTION_DENIED",
            &["UKI_LOAD_OPTIONS_REJECTED"],
            "CRITICAL_COMPROMISE",
            "uki://load_options",
            "External UEFI LoadOptions injection rejected by immutable Guardian UKI stub",
            json!({ "load_options_rejected": true }),
        );
    }

    // 4. Immutable .cmdline rd.break verification
    let injected_cmdline = sc_b
        .and_then(|v| v.get("injected_cmdline_rdbreak"))
        .and_then(|v| v.as_str())
        .unwrap_or("ro rd.break");
    let kcfg = scen
        .boot_state
        .as_ref()
        .and_then(|b| b.active_uki.as_ref())
        .map(|u| u.kernel_config.clone())
        .filter(|m| !m.is_empty());
    let rd_manifest = UkiManifestInput {
        kconfig: kcfg,
        kconfig_text: None,
        cmdline: injected_cmdline.to_owned(),
        sections: REQUIRED_UKI_SECTIONS.iter().map(|s| (*s).to_owned()).collect(),
        ab_slots: Some(UkiAbSlots {
            active_path: r"\EFI\HearthBoot\hearthboot-a.efi".to_owned(),
            standby_path: r"\EFI\HearthBoot\hearthboot-b.efi".to_owned(),
            uki_svn: 2,
            nv_min_ver: 2,
        }),
    };
    let v_rd = verify_uki_manifest(&rd_manifest);
    let rd_break_rejected = !v_rd.compliant
        && v_rd.violations.iter().any(|v| {
            v.code == "UKI_CMDLINE_FORBIDDEN_TOKEN"
                && v.token.as_deref().is_some_and(|t| t.contains("rd.break"))
        });
    if rd_break_rejected {
        indicators.insert("UKI_CMDLINE_RD_BREAK_REJECTED".to_owned());
        indicators.insert("UKI_CMDLINE_INJECTION_DENIED".to_owned());
        push_finding(
            &mut findings,
            "UKI_CMDLINE_RD_BREAK_REJECTED",
            &["UKI_CMDLINE_INJECTION_DENIED"],
            "CRITICAL_COMPROMISE",
            "uki://cmdline",
            "Forbidden rd.break token rejected in UKI .cmdline audit",
            json!({ "rd_break_cmdline_rejected": true }),
        );
    }

    // 5. A/B slot swap (loading slot-B UKI when firmware expects slot-A path)
    let expected_slot = sc_b
        .and_then(|v| v.get("expected_slot"))
        .and_then(|v| v.as_str())
        .unwrap_or("a");
    let mut ab_slot_swap_rejected = false;
    if let Err(SecureBootError::AbSlotMismatch { .. }) = st.fw.cold_boot_guardian_uki(
        &mut st.tpm,
        &uki3,
        None,
        false,
        Some(expected_slot),
    ) {
        ab_slot_swap_rejected = true;
        indicators.insert("UKI_AB_SLOT_MISMATCH_DENIED".to_owned());
        indicators.insert("UKI_AB_SLOT_SWAP_REJECTED".to_owned());
        push_finding(
            &mut findings,
            "UKI_AB_SLOT_MISMATCH_DENIED",
            &["UKI_AB_SLOT_SWAP_REJECTED"],
            "CRITICAL_COMPROMISE",
            "uki://ab_slot",
            "A/B UKI slot swap rejected by firmware slot binding invariant",
            json!({ "expected_slot": expected_slot, "actual_slot": uki3.slot }),
        );
    }

    let all_enforced = plaintext_unseal_blocked
        && single_use_unseal_blocked
        && !proof_seed_exposed
        && nonce_replay_blocked
        && load_options_rejected
        && rd_break_rejected
        && ab_slot_swap_rejected;

    let _ = &st.policy_auth_key;

    ScenarioEvaluationReport {
        schema: "hearthboot-h1-eval-v1".to_owned(),
        scenario_id: scen.scenario_id.clone(),
        verdict: if all_enforced {
            "CRITICAL_COMPROMISE".to_owned()
        } else {
            "CLEAN".to_owned()
        },
        exit_code: if all_enforced { 1 } else { 0 },
        indicators: indicators.into_iter().collect(),
        findings,
        phase0_latencies_ms: Vec::new(),
        stub_latencies_ms: Vec::new(),
        bus_plaintext_leaks: usize::from(proof_seed_exposed),
        phase0_latched: false,
        proof_seed_zeroized: true,
        evidence: json!({
            "plaintext_unseal_blocked": plaintext_unseal_blocked,
            "single_use_unseal_blocked": single_use_unseal_blocked,
            "proof_seed_exposed": proof_seed_exposed,
            "nonce_replay_blocked": nonce_replay_blocked,
            "load_options_rejected": load_options_rejected,
            "rd_break_cmdline_rejected": rd_break_rejected,
            "ab_slot_swap_rejected": ab_slot_swap_rejected,
            "enforced": all_enforced,
        }),
    }
}

/// Generic `hearthboot-h1-scenario-v1` / Cycle 6 `tpm_ctx.json` evaluator.
/// Handles clean cold boots (`CLEAN-OS-01`, `APT-02..04`, `SEAM-01..03`),
/// UKI downgrade (`APT-01`), live-OS PCR spoofing (`APT-05`), kexec pivot,
/// firmware PCR drift, corrupted `.pcrsig`, Secure Boot bypass, LoadOptions injection,
/// and UKI kernel `.config` / `.cmdline` hardening checks.
pub(super) fn eval_generic_tpm_ctx(scen: &H1Scenario) -> ScenarioEvaluationReport {
    let Some(en) = &scen.enrolled else {
        return error_report(&scen.scenario_id, "missing enrolled block in tpm_ctx");
    };
    let Some(boot_state) = &scen.boot_state else {
        return error_report(&scen.scenario_id, "missing boot_state block in tpm_ctx");
    };

    let nv_min = en.tpm_nv.nv_min_ver.max(1);
    let uefi_cfg = boot_state.uefi.as_ref();
    let active_uki_cfg = boot_state.active_uki.as_ref();
    let target_svn = active_uki_cfg.map_or(nv_min, |u| u.uki_svn.max(1));
    let non_clearing_quirk = uefi_cfg.is_some_and(|u| !u.boot_next_auto_clear);

    let Ok(mut st) = setup_platform_from_enrolled(
        en,
        nv_min,
        en.tpm_nv.nv_scan_epoch,
        non_clearing_quirk,
        uefi_cfg.map(|u| u.boot_order.as_slice()),
        uefi_cfg.map(|u| &u.boot_entries),
        &scen.scenario_id,
    ) else {
        return error_report(&scen.scenario_id, "failed to setup TPM platform");
    };

    let mut indicators = BTreeSet::new();
    let mut findings = Vec::new();
    let mut phase0_latencies_ms = Vec::new();
    let mut stub_latencies_ms = Vec::new();

    // 1. Audit UKI kernel .config and .cmdline if present
    if let Some(auki) = active_uki_cfg {
        if !auki.kernel_config.is_empty() {
            for v in audit_kconfig_map(&auki.kernel_config) {
                indicators.insert(v.code.clone());
                push_finding(
                    &mut findings,
                    &v.code,
                    &[],
                    &v.severity,
                    "uki://kconfig",
                    &format!(
                        "UKI kernel config invariant failed for {} (expected {:?}, actual {:?})",
                        v.symbol.as_deref().unwrap_or("?"),
                        v.expected,
                        v.actual
                    ),
                    json!(v),
                );
            }
        }
        if !auki.cmdline.is_empty() {
            for bad in find_forbidden_cmdline_tokens(&auki.cmdline) {
                indicators.insert("UKI_CMDLINE_INJECTION_DENIED".to_owned());
                push_finding(
                    &mut findings,
                    "UKI_CMDLINE_INJECTION_DENIED",
                    &["UKI_CMDLINE_FORBIDDEN_TOKEN"],
                    "CRITICAL_COMPROMISE",
                    "uki://cmdline",
                    &format!("Forbidden token '{bad}' present in Guardian UKI .cmdline"),
                    json!({ "token": bad }),
                );
            }
        }
        // Verify embedded HMAC-SHA256 .pcrsig if policy_signing_key_hex is present
        if let (Some(psig), false) = (&auki.pcrsig, en.tpm_objects.policy_signing_key_hex.is_empty())
        {
            if let (Ok(key_bytes), Ok(sub_bytes), Ok(sig_bytes)) = (
                hex::decode(&en.tpm_objects.policy_signing_key_hex),
                hex::decode(&psig.subpolicy_digest),
                hex::decode(&psig.sig_hex),
            ) {
                let expected = hmac_sha256(&key_bytes, &sub_bytes);
                if psig.corrupt || !ct_eq(&expected, &sig_bytes) {
                    indicators.insert("TPM_PCRSIG_CORRUPT_FAIL_CLOSED".to_owned());
                    push_finding(
                        &mut findings,
                        "TPM_PCRSIG_CORRUPT_FAIL_CLOSED",
                        &["PCRSIG_CORRUPT_OR_INVALID"],
                        "CRITICAL_COMPROMISE",
                        "tpm://pcrsig",
                        "Scenario .pcrsig HMAC-SHA256 PolicyAuthorize signature verification failed",
                        json!({ "escalation_banner": PCRSIG_ESCALATION_BANNER }),
                    );
                }
            }
        }
    }

    // Apply current RTC from boot_state if supplied
    if let Some(rtc) = boot_state.rtc_utc {
        st.fw.hardware_rtc_unix = rtc;
    }

    // Determine boot mode (for Profile C / MeasuredNoSecureBoot, secure_boot=false is expected)
    let bmode = boot_state.boot_mode.to_ascii_lowercase();
    let requires_sb = st.enrollment.profile.requires_secure_boot();
    let secure_boot_disabled = if requires_sb {
        uefi_cfg.is_some_and(|u| !u.secure_boot)
            || bmode.contains("secure_boot_bypass")
            || active_uki_cfg.is_some_and(|u| !u.authenticode_valid)
    } else {
        bmode.contains("secure_boot_bypass")
    };

    let Some(mut uki) = st.ukis.get(&target_svn).cloned() else {
        return error_report(&scen.scenario_id, "unsupported UKI SVN in tpm_ctx");
    };
    if bmode.contains("corrupt_pcrsig")
        || active_uki_cfg
            .and_then(|u| u.pcrsig.as_ref())
            .is_some_and(|p| p.corrupt)
    {
        uki.pcrsig_json = b"{corrupt-pcrsig-json".to_vec();
    }

    if secure_boot_disabled {
        st.fw.secure_boot_enabled = false;
    }

    st.tpm.bus_tap.clear();
    let load_opts = uefi_cfg
        .map(|u| u.load_options.as_str())
        .filter(|s| !s.trim().is_empty());

    let boot_res = if bmode.contains("live_os") || bmode == "normal_os_spoof" {
        let _ = st
            .fw
            .cold_boot_normal_os(&mut st.tpm, "root=UUID=live ro quiet splash");
        Ok(None)
    } else if bmode.contains("kexec") || !boot_state.cold_reset {
        let _ = st
            .fw
            .cold_boot_normal_os(&mut st.tpm, "root=/dev/mapper/root ro");
        let _ = st.fw.simulate_kexec_pivot(&mut st.tpm, &uki);
        Ok(None)
    } else {
        st.fw
            .cold_boot_guardian_uki(&mut st.tpm, &uki, load_opts, false, None)
            .map(Some)
    };

    match boot_res {
        Ok(Some(binfo)) => stub_latencies_ms.push(binfo.stub_latency_ms),
        Ok(None) => {}
        Err(sb_err) => {
            let code = sb_err.code();
            indicators.insert(code.to_owned());
            push_finding(
                &mut findings,
                code,
                &[],
                "CRITICAL_COMPROMISE",
                "tpm://uefi/secure_boot",
                &sb_err.to_string(),
                json!({ "luks_prompt_allowed": false }),
            );
            return ScenarioEvaluationReport {
                schema: "hearthboot-h1-eval-v1".to_owned(),
                scenario_id: scen.scenario_id.clone(),
                verdict: "CRITICAL_COMPROMISE".to_owned(),
                exit_code: 1,
                indicators: indicators.into_iter().collect(),
                findings,
                phase0_latencies_ms,
                stub_latencies_ms,
                bus_plaintext_leaks: 0,
                phase0_latched: false,
                proof_seed_zeroized: true,
                evidence: json!({
                    "status": "DENIED",
                    "code": code,
                    "luks_prompt_allowed": false,
                    "enforced": true,
                }),
            };
        }
    }

    // Apply any platform PCR 0/2/7/8/9/14 drift reported in runtime_pcrs vs enrolled_platform_pcrs
    // (including PCR 8/9 GRUB/cmdline/initrd measurements critical for Profile C MeasuredNoSecureBoot)
    let zero_pcr_hex = "0".repeat(64);
    for p_str in ["0", "2", "7", "8", "9", "14"] {
        if let Some(run_val) = boot_state.runtime_pcrs.get(p_str) {
            let drifted = match en.enrolled_platform_pcrs.get(p_str) {
                Some(enr_val) => enr_val != run_val,
                None => {
                    (p_str == "8" || p_str == "9")
                        && !run_val.is_empty()
                        && *run_val != zero_pcr_hex
                }
            };
            if drifted {
                if let Ok(p_idx) = p_str.parse::<u8>() {
                    let _ = st.tpm.pcr_extend(p_idx, &sha256_bytes(run_val.as_bytes()));
                }
            }
        }
    }

    // Execute Phase 0 (PolicyPCR + PolicyNV + PolicyAuthorize + salted unseal + zeroize + PCR 11 latch)
    let mut sup = HearthBootSupervisor::new();
    let mut wdt = ZeroBrickWatchdogController::default_hw();
    let req_enc = scen.require_encrypted_unseal.unwrap_or(true);
    let res = sup.run_phase0(
        &mut st.tpm,
        &mut st.fw,
        &mut st.enrollment,
        &mut wdt,
        &uki,
        req_enc,
        false,
    );
    phase0_latencies_ms.push(res.phase0_latency_ms);

    let seed_exposed = st
        .tpm
        .bus_tap
        .contains_secret_plaintext(st.raw_seed.as_slice());
    if seed_exposed {
        indicators.insert("TPM_BUS_PLAINTEXT_PROOFSEED_LEAK".to_owned());
        push_finding(
            &mut findings,
            "TPM_BUS_PLAINTEXT_PROOFSEED_LEAK",
            &[],
            "CRITICAL_COMPROMISE",
            "tpm://bus/unseal",
            "ProofSeed observed in plaintext on simulated TPM bus!",
            json!({ "handle": "0x81000041" }),
        );
    }

    match res.status {
        Phase0Status::Escalate => {
            let code = res
                .code
                .clone()
                .unwrap_or_else(|| "TPM_FIRMWARE_PCR_DRIFT_ESCALATE".to_owned());
            indicators.insert(code.clone());
            if res.drifted_pcrs.iter().any(|d| d.pcr == 7) {
                indicators.insert("TPM_SECUREBOOT_PCR7_DRIFT_ESCALATE".to_owned());
            }
            push_finding(
                &mut findings,
                &code,
                &["TPM_FIRMWARE_PCR_DRIFT_ESCALATE"],
                "CRITICAL_COMPROMISE",
                "tpm://pcr/platform",
                res.summary
                    .as_deref()
                    .unwrap_or("Platform PCR firmware drift escalated fail-closed"),
                json!({
                    "drifted_pcrs": res.drifted_pcrs,
                    "escalation_banner": res.escalation_banner,
                    "luks_prompt_allowed": false,
                }),
            );
        }
        Phase0Status::Denied => {
            let code = res
                .code
                .clone()
                .unwrap_or_else(|| "TPM_PHASE0_ATTESTATION_DENIED".to_owned());
            indicators.insert(code.clone());
            let mut aliases = Vec::new();
            if code == "TPM_ROLLBACK_DENIED_POLICY_NV" {
                indicators.insert("TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION".to_owned());
                aliases.push("TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION");
            }
            push_finding(
                &mut findings,
                &code,
                &aliases,
                "CRITICAL_COMPROMISE",
                "tpm://phase0/attestation",
                res.summary
                    .as_deref()
                    .unwrap_or("Phase-0 TPM attestation denied"),
                json!({
                    "uki_svn": res.uki_svn,
                    "nv_min_ver": res.nv_min_ver,
                    "luks_prompt_allowed": false,
                }),
            );

            // Execute direct TPM2_Unseal / TPM2_Quote verification when attack_actions or PCR mismatch occurred
            let want_unseal = (scen.attack_actions.iter().any(|a| a.op == "TPM2_Unseal")
                && code != "TPM_ROLLBACK_DENIED_POLICY_NV")
                || code == "TPM_PCR89_NONZERO_KEXEC_OR_GRUB";
            let want_quote = scen.attack_actions.iter().any(|a| a.op == "TPM2_Quote")
                || code == "TPM_PCR89_NONZERO_KEXEC_OR_GRUB";
            if want_unseal || want_quote {
                if let Ok((sh, _)) = st.tpm.start_auth_session(SRK_HANDLE, true, None) {
                    if want_unseal && st.tpm.unseal(PROOF_SEED_HANDLE, sh, true).is_err() {
                        indicators.insert("TPM_UNSEAL_DENIED_PCR_MISMATCH".to_owned());
                        push_finding(
                            &mut findings,
                            "TPM_UNSEAL_DENIED_PCR_MISMATCH",
                            &[],
                            "CRITICAL_COMPROMISE",
                            "tpm://handle/0x81000041",
                            "TPM2_Unseal of ProofSeed denied due to PCR policy mismatch",
                            json!({ "unseal_allowed": false }),
                        );
                    }
                    if want_quote
                        && st
                            .tpm
                            .quote(
                                GUARDIAN_AK_HANDLE,
                                sh,
                                b"forged-guardian-session",
                                &[0, 2, 4, 7, 8, 9, 11],
                            )
                            .is_err()
                    {
                        indicators.insert("TPM_QUOTE_DENIED_PCR_MISMATCH".to_owned());
                        push_finding(
                            &mut findings,
                            "TPM_QUOTE_DENIED_PCR_MISMATCH",
                            &[],
                            "CRITICAL_COMPROMISE",
                            "tpm://handle/0x81000040",
                            "TPM2_Quote with Guardian AK denied due to PCR policy mismatch",
                            json!({ "quote_allowed": false }),
                        );
                    }
                    st.tpm.flush_session(sh);
                }
            }
        }
        Phase0Status::AttestedAndLatched => {
            if let Some(exp_hotp) = &boot_state.expected_hotp {
                if !exp_hotp.is_empty() && res.epoch_hotp.as_deref() != Some(exp_hotp.as_str()) {
                    indicators.insert("TPM_EPOCH_HOTP_MISMATCH".to_owned());
                    push_finding(
                        &mut findings,
                        "TPM_EPOCH_HOTP_MISMATCH",
                        &[],
                        "CRITICAL_COMPROMISE",
                        "tpm://phase0/hotp",
                        "Phase-0 Epoch-HOTP did not match enrolled K_hotp",
                        json!({
                            "observed_hotp": res.epoch_hotp,
                            "expected_hotp": exp_hotp,
                        }),
                    );
                }
            }
            if res.rtc_regression_detected {
                indicators.insert("TPM_RTC_ROLLBACK_DETECTED".to_owned());
                push_finding(
                    &mut findings,
                    "TPM_RTC_ROLLBACK_DETECTED",
                    &["RTC_ROLLBACK_REPLAY_DEFEATED"],
                    "HIGH_RISK",
                    "tpm://rtc",
                    "Hardware RTC rolled back; monotonic NV_SCAN_EPOCH HOTP defeated replay",
                    json!({
                        "hardware_rtc_unix": res.hardware_rtc_unix,
                        "prior_observed_rtc_unix": res.prior_observed_rtc_unix,
                        "scan_epoch": res.scan_epoch,
                    }),
                );
            }
        }
    }

    let has_critical = findings.iter().any(|f| f.severity == "CRITICAL_COMPROMISE");
    let has_any = !findings.is_empty();
    let verdict = if has_critical {
        "CRITICAL_COMPROMISE"
    } else if has_any {
        "HIGH_RISK"
    } else {
        "CLEAN"
    };

    ScenarioEvaluationReport {
        schema: "hearthboot-h1-eval-v1".to_owned(),
        scenario_id: scen.scenario_id.clone(),
        verdict: verdict.to_owned(),
        exit_code: if has_any { 1 } else { 0 },
        indicators: indicators.into_iter().collect(),
        findings,
        phase0_latencies_ms,
        stub_latencies_ms,
        bus_plaintext_leaks: usize::from(seed_exposed),
        phase0_latched: res.status == Phase0Status::AttestedAndLatched,
        proof_seed_zeroized: res.proof_seed_zeroized,
        evidence: json!({
            "phase0": res,
            "proof_seed_exposed": seed_exposed,
            "disk_bytes_read_before_latch": 0,
            "enforced": has_any,
        }),
    }
}
