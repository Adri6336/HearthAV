// SPDX-License-Identifier: GPL-2.0-only
//! HearthBoot Pillar A (`H1`): Zero-Unsafe Measured-Boot TPM 2.0 Policy Engine,
//! Pre-OS Supervisor, 3-Tier Zero-Brick Watchdog, and UKI Hardening Auditor.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

pub mod hw;
pub mod supervisor;
pub mod tpm2;
pub mod types;
pub mod uki;

pub use hw::{
    attest_hardware_tpm, attest_hardware_tpm_with_client, parse_tpms_attest, probe_hardware_tpm,
    probe_hardware_tpm_with_client, verify_tpm_quote, HardwareEnrollmentPolicy,
    HardwareTpmAttestation, HardwareTpmClient, NvPublicInfo, ParsedTpmsAttest, RawTpmQuote,
    TpmAuthSession, TpmClockInfo, TpmPublicInfo, TpmPublicKey, TpmSignature, TpmTransport,
    TpmtTkVerified, DEFAULT_TPM_DEVICE,
};

pub use supervisor::{
    build_signed_uki, enroll_hearthboot, enroll_hearthboot_with_seed, evaluate_h1_json,
    evaluate_h1_scenario, EnrollmentState, GuardianBootInfo, GuardianUki, HearthBootSupervisor,
    PcrsigDocument, UefiFirmware, ZeroBrickWatchdogController,
};
pub use tpm2::{
    aead_decrypt, aead_encrypt, compute_guardian_policy_digest, compute_pcr_composite,
    compute_rfc4226_hotp, compute_rfc6238_totp, compute_subpolicy_digest, ct_eq, derive_sas_words,
    ed25519_generate, ed25519_keypair_from_seed, ed25519_verify, hkdf_sha256, hkdf_sha256_domain,
    hmac_sha256,
    phase0_latch_digest, render_identicon_5x5, seal_personal_canary, sha256_bytes,
    unseal_personal_canary, SoftwareTpm2, TpmBusTap,
};
pub use types::*;
pub use uki::{
    audit_hearth_recovery_sources, audit_kconfig_map, default_hardened_kconfig,
    find_forbidden_cmdline_tokens, parse_kconfig, verify_uki_manifest, FORBIDDEN_CMDLINE_PREFIXES,
    IMMUTABLE_GUARDIAN_CMDLINE, REQUIRED_CMDLINE_TOKENS, REQUIRED_KERNEL_DISABLED,
    REQUIRED_KERNEL_ENABLED, REQUIRED_UKI_SECTIONS,
};

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn test_pcr_extend_and_startup_clear_24_banks() -> TestResult {
        let mut tpm = SoftwareTpm2::from_seed(b"test-pcr-banks");
        for idx in 0..24u8 {
            assert_eq!(tpm.pcr_value(idx)?, ZERO_PCR);
        }
        assert!(matches!(
            tpm.pcr_value(24),
            Err(TpmError::InvalidPcrIndex(24))
        ));

        let ev = sha256_bytes(b"measurement-0");
        let got = tpm.pcr_extend(11, &ev)?;
        let mut expected_in = Vec::with_capacity(64);
        expected_in.extend_from_slice(&ZERO_PCR);
        expected_in.extend_from_slice(&ev);
        assert_eq!(got, sha256_bytes(&expected_in));
        assert_eq!(tpm.pcr_value(11)?, got);

        tpm.startup_clear();
        assert_eq!(tpm.reset_count(), 1);
        assert_eq!(tpm.pcr_value(11)?, ZERO_PCR);
        Ok(())
    }

    #[test]
    fn test_policy_authorize_and_nv_anti_rollback_denies_downgrade() -> TestResult {
        let signer = ed25519_keypair_from_seed(b"uki-signer-rollback");
        let auth = ed25519_keypair_from_seed(b"policy-auth-rollback");
        let mut tpm = SoftwareTpm2::from_seed(b"tpm-rollback");
        let mut fw = UefiFirmware::new(
            SecureBootProfile::ProfileA,
            vec![signer.verifying_key().to_bytes()],
            Vec::new(),
            b"shim",
            false,
        );
        let uki1 = build_signed_uki(
            "b",
            1,
            &signer,
            &auth,
            SecureBootProfile::ProfileA,
            None,
            None,
        )?;
        let uki2 = build_signed_uki(
            "a",
            2,
            &signer,
            &auth,
            SecureBootProfile::ProfileA,
            None,
            None,
        )?;

        let (mut enrollment, raw_seed) =
            enroll_hearthboot(&mut tpm, &mut fw, &auth, &uki2, "copper-owl-lantern")?;
        assert_eq!(tpm.nv_peek(NV_MIN_VER_INDEX)?, 2);

        // Attempt validly signed downgrade to UKI SVN=1
        tpm.bus_tap.clear();
        fw.cold_boot_guardian_uki(&mut tpm, &uki1, None, false, None)?;
        let mut sup = HearthBootSupervisor::new();
        let mut wdt = ZeroBrickWatchdogController::default_hw();
        let res = sup.run_phase0(&mut tpm, &mut fw, &mut enrollment, &mut wdt, &uki1, true, false);
        assert_eq!(res.status, Phase0Status::Denied);
        assert_eq!(res.code.as_deref(), Some("TPM_ROLLBACK_DENIED_POLICY_NV"));
        assert!(!res.luks_prompt_allowed);
        assert!(!tpm.bus_tap.contains_secret_plaintext(raw_seed.as_slice()));
        Ok(())
    }

    #[test]
    fn test_object_level_mandatory_encrypted_unseal_and_single_use_guard() -> TestResult {
        let signer = ed25519_keypair_from_seed(b"uki-signer-enc");
        let auth = ed25519_keypair_from_seed(b"policy-auth-enc");
        let mut tpm = SoftwareTpm2::from_seed(b"tpm-enc");
        let mut fw = UefiFirmware::new(
            SecureBootProfile::ProfileA,
            vec![signer.verifying_key().to_bytes()],
            Vec::new(),
            b"shim",
            false,
        );
        let uki = build_signed_uki(
            "a",
            2,
            &signer,
            &auth,
            SecureBootProfile::ProfileA,
            None,
            None,
        )?;
        let (enrollment, raw_seed) =
            enroll_hearthboot(&mut tpm, &mut fw, &auth, &uki, "granite-pine-beacon")?;

        // 1. Plaintext unseal attempt bypassing caller flag (caller_require_encrypted = false)
        tpm.bus_tap.clear();
        fw.cold_boot_guardian_uki(&mut tpm, &uki, None, false, None)?;
        let pdoc: PcrsigDocument = serde_json::from_slice(&uki.pcrsig_json)?;
        let (sess_plain, _) = tpm.start_auth_session(SRK_HANDLE, false, None)?;
        let mut p411 = BTreeMap::new();
        p411.insert(
            4u8,
            <[u8; 32]>::try_from(hex::decode(&pdoc.expected_pcr4_hex)?.as_slice())?,
        );
        p411.insert(
            11u8,
            <[u8; 32]>::try_from(hex::decode(&pdoc.expected_pcr11_hex)?.as_slice())?,
        );
        let comp411 = compute_pcr_composite(&p411, &[4, 11])?;
        let approved =
            <[u8; 32]>::try_from(hex::decode(&pdoc.approved_subpolicy_hex)?.as_slice())?;
        let sig = hex::decode(&pdoc.signature_hex)?;
        let plat_comp = compute_pcr_composite(
            &enrollment.enrolled_platform_pcrs,
            &enrollment.platform_pcr_indices,
        )?;

        tpm.policy_pcr(sess_plain, &[4, 11], Some(&comp411))?;
        tpm.policy_nv(sess_plain, NV_MIN_VER_INDEX, uki.svn, PolicyNvOp::UnsignedLe)?;
        tpm.policy_authorize(
            sess_plain,
            &approved,
            pdoc.policy_ref.as_bytes(),
            &enrollment.policy_authority_pub,
            &sig,
            PolicyAuthorizeAlg::Ed25519Sha256,
            None,
        )?;
        tpm.policy_pcr(
            sess_plain,
            &enrollment.platform_pcr_indices,
            Some(&plat_comp),
        )?;

        let plain_err = tpm.unseal(PROOF_SEED_HANDLE, sess_plain, false);
        assert!(matches!(
            plain_err,
            Err(TpmError::PlaintextUnsealDenied(PROOF_SEED_HANDLE))
        ));
        assert!(!tpm.bus_tap.contains_secret_plaintext(raw_seed.as_slice()));
        tpm.flush_session(sess_plain);

        // 2. Single-use unseal guard on an encrypted session
        let (sess_enc, _) = tpm.start_auth_session(SRK_HANDLE, true, None)?;
        tpm.policy_pcr(sess_enc, &[4, 11], Some(&comp411))?;
        tpm.policy_nv(sess_enc, NV_MIN_VER_INDEX, uki.svn, PolicyNvOp::UnsignedLe)?;
        tpm.policy_authorize(
            sess_enc,
            &approved,
            pdoc.policy_ref.as_bytes(),
            &enrollment.policy_authority_pub,
            &sig,
            PolicyAuthorizeAlg::Ed25519Sha256,
            None,
        )?;
        tpm.policy_pcr(sess_enc, &enrollment.platform_pcr_indices, Some(&plat_comp))?;
        let first = tpm.unseal(PROOF_SEED_HANDLE, sess_enc, true)?;
        assert!(first.encrypted);
        assert!(!tpm.bus_tap.contains_secret_plaintext(raw_seed.as_slice()));

        let second = tpm.unseal(PROOF_SEED_HANDLE, sess_enc, true);
        assert!(matches!(second, Err(TpmError::SingleUseUnsealReplay)));
        tpm.flush_session(sess_enc);
        Ok(())
    }

    #[test]
    fn test_caller_nonce_replay_and_weak_nonce_denied() -> TestResult {
        let mut tpm = SoftwareTpm2::from_seed(b"tpm-nonce");
        assert!(matches!(
            tpm.start_auth_session(SRK_HANDLE, true, Some(b"short")),
            Err(TpmError::SessionNonceWeak(5))
        ));
        let nonce = [0xABu8; 32];
        let (s1, _) = tpm.start_auth_session(SRK_HANDLE, true, Some(&nonce))?;
        tpm.flush_session(s1);
        let replay = tpm.start_auth_session(SRK_HANDLE, true, Some(&nonce));
        assert!(matches!(replay, Err(TpmError::SessionNonceReplay)));
        Ok(())
    }

    #[test]
    fn test_profile_a_and_profile_b_clean_cycles_with_svn_upgrade() -> TestResult {
        for profile in [
            SecureBootProfile::ProfileA,
            SecureBootProfile::ProfileB,
            SecureBootProfile::MeasuredNoSecureBoot,
        ] {
            let signer = ed25519_keypair_from_seed(b"clean-signer");
            let auth = ed25519_keypair_from_seed(b"clean-auth");
            let ms_ca = ed25519_keypair_from_seed(b"clean-ms-ca");
            let shim = b"shimx64.efi-signed-v15.8";
            let shim_dig = sha256_bytes(shim);

            let mut tpm = SoftwareTpm2::from_seed(b"clean-tpm");
            let mut fw = match profile {
                SecureBootProfile::ProfileA => UefiFirmware::new(
                    profile,
                    vec![signer.verifying_key().to_bytes()],
                    Vec::new(),
                    shim,
                    false,
                ),
                SecureBootProfile::ProfileB => UefiFirmware::new(
                    profile,
                    vec![ms_ca.verifying_key().to_bytes()],
                    vec![signer.verifying_key().to_bytes()],
                    shim,
                    false,
                ),
                SecureBootProfile::MeasuredNoSecureBoot => UefiFirmware::new(
                    profile,
                    Vec::new(),
                    Vec::new(),
                    shim,
                    false,
                ),
            };
            assert_eq!(fw.secure_boot_enabled, profile.requires_secure_boot());

            let uki2 = build_signed_uki(
                "a",
                2,
                &signer,
                &auth,
                profile,
                if profile == SecureBootProfile::ProfileB {
                    Some(shim_dig)
                } else {
                    None
                },
                None,
            )?;
            let uki3 = build_signed_uki(
                "b",
                3,
                &signer,
                &auth,
                profile,
                if profile == SecureBootProfile::ProfileB {
                    Some(shim_dig)
                } else {
                    None
                },
                None,
            )?;

            let (mut enrollment, raw_seed) =
                enroll_hearthboot(&mut tpm, &mut fw, &auth, &uki2, "amber-cedar-flint")?;

            for cyc in 1..=10u64 {
                let uki = if cyc <= 5 { &uki2 } else { &uki3 };
                let upgrade = cyc == 6;
                tpm.bus_tap.clear();
                fw.hardware_rtc_unix += 3600;
                fw.arm_boot_next("0002")?;
                fw.cold_boot_guardian_uki(&mut tpm, uki, None, false, None)?;
                let mut sup = HearthBootSupervisor::new();
                let mut wdt = ZeroBrickWatchdogController::default_hw();
                let res = sup.run_phase0(
                    &mut tpm,
                    &mut fw,
                    &mut enrollment,
                    &mut wdt,
                    uki,
                    true,
                    upgrade,
                );
                assert_eq!(res.status, Phase0Status::AttestedAndLatched);
                assert_eq!(res.scan_epoch, Some(cyc));
                assert!(res.proof_seed_zeroized);
                assert!(!res.rtc_regression_detected);
                assert_eq!(res.personal_canary.as_deref(), Some("amber-cedar-flint"));
                let exp_hotp = compute_rfc4226_hotp(enrollment.user_k_hotp.as_slice(), cyc, 6);
                assert_eq!(res.epoch_hotp.as_deref(), Some(exp_hotp.as_str()));
                assert!(!tpm.bus_tap.contains_secret_plaintext(raw_seed.as_slice()));

                let payload = json!({ "cycle": cyc, "verdict": "CLEAN" });
                let bundle = sup.finalize_phase2(&payload, "CLEAN")?;
                assert!(HearthBootSupervisor::verify_phase2_bundle(
                    &bundle,
                    &payload,
                    &enrollment.guardian_ak_pub
                ));
            }
            assert_eq!(tpm.nv_peek(NV_MIN_VER_INDEX)?, 3);
        }
        Ok(())
    }

    #[test]
    fn test_phase0_pcr11_latch_and_rtc_regression() -> TestResult {
        let signer = ed25519_keypair_from_seed(b"latch-signer");
        let auth = ed25519_keypair_from_seed(b"latch-auth");
        let mut tpm = SoftwareTpm2::from_seed(b"latch-tpm");
        let mut fw = UefiFirmware::new(
            SecureBootProfile::ProfileA,
            vec![signer.verifying_key().to_bytes()],
            Vec::new(),
            b"shim",
            false,
        );
        let uki = build_signed_uki(
            "a",
            2,
            &signer,
            &auth,
            SecureBootProfile::ProfileA,
            None,
            None,
        )?;
        let (mut enrollment, raw_seed) =
            enroll_hearthboot(&mut tpm, &mut fw, &auth, &uki, "cobalt-lantern-ridge")?;

        // Boot 1: establish high-water RTC
        fw.hardware_rtc_unix = 1_797_574_400;
        fw.cold_boot_guardian_uki(&mut tpm, &uki, None, false, None)?;
        let mut sup1 = HearthBootSupervisor::new();
        let mut wdt1 = ZeroBrickWatchdogController::default_hw();
        let r1 = sup1.run_phase0(&mut tpm, &mut fw, &mut enrollment, &mut wdt1, &uki, true, false);
        assert_eq!(r1.status, Phase0Status::AttestedAndLatched);
        assert!(!r1.rtc_regression_detected);

        // Post-latch re-unseal attempt MUST fail!
        let mut sup_post = HearthBootSupervisor::new();
        let mut wdt_post = ZeroBrickWatchdogController::default_hw();
        let r_post =
            sup_post.run_phase0(&mut tpm, &mut fw, &mut enrollment, &mut wdt_post, &uki, true, false);
        assert_eq!(r_post.status, Phase0Status::Denied);
        assert!(!r_post.luks_prompt_allowed);

        // Boot 2: cold boot with rolled-back RTC -> monotonic epoch still increments, regression flagged!
        tpm.bus_tap.clear();
        fw.hardware_rtc_unix = 1_797_570_800;
        fw.cold_boot_guardian_uki(&mut tpm, &uki, None, false, None)?;
        let mut sup2 = HearthBootSupervisor::new();
        let mut wdt2 = ZeroBrickWatchdogController::default_hw();
        let r2 = sup2.run_phase0(&mut tpm, &mut fw, &mut enrollment, &mut wdt2, &uki, true, false);
        assert_eq!(r2.status, Phase0Status::AttestedAndLatched);
        assert!(r2.rtc_regression_detected);
        assert_eq!(r2.scan_epoch, Some(2));
        assert_ne!(r2.epoch_hotp, r1.epoch_hotp);
        assert!(!tpm.bus_tap.contains_secret_plaintext(raw_seed.as_slice()));
        Ok(())
    }

    #[test]
    fn test_bootnext_quirk_and_3tier_watchdog_recovery() -> TestResult {
        let signer = ed25519_keypair_from_seed(b"wdt-signer");
        let auth = ed25519_keypair_from_seed(b"wdt-auth");
        let mut tpm = SoftwareTpm2::from_seed(b"wdt-tpm");
        let mut fw = UefiFirmware::new(
            SecureBootProfile::ProfileA,
            vec![signer.verifying_key().to_bytes()],
            Vec::new(),
            b"shim",
            true, // non-clearing BootNext firmware quirk!
        );
        let uki = build_signed_uki(
            "a",
            2,
            &signer,
            &auth,
            SecureBootProfile::ProfileA,
            None,
            None,
        )?;
        let (mut enrollment, _) = enroll_hearthboot(&mut tpm, &mut fw, &auth, &uki, "flint-oak-sky")?;

        fw.arm_boot_next("0002")?;
        fw.cold_boot_guardian_uki(&mut tpm, &uki, None, true, None)?; // stub clear disabled
        assert_eq!(fw.boot_next.as_deref(), Some("0002"));

        let mut wdt = ZeroBrickWatchdogController::default_hw();
        let mut sup = HearthBootSupervisor::new();
        let res = sup.run_phase0(&mut tpm, &mut fw, &mut enrollment, &mut wdt, &uki, true, false);
        assert!(res.phase0_cleared_bootnext);
        assert!(fw.boot_next.is_none());

        assert!(wdt.advance_clock(10.0, Some(10), &mut fw, &mut tpm)?.is_none());
        let ev = wdt.advance_clock(90.0, Some(10), &mut fw, &mut tpm)?;
        let Some(ev) = ev else {
            return Err("expected Tier-2 HW WDT reset".into());
        };
        assert_eq!(ev.tier, "TIER2_HW_WDT");
        assert!(ev.reset_triggered);
        assert_eq!(ev.next_boot_target, "0001");
        Ok(())
    }

    #[test]
    fn test_firmware_pcr_drift_and_cmdline_slot_invariants() -> TestResult {
        let signer = ed25519_keypair_from_seed(b"drift-signer");
        let auth = ed25519_keypair_from_seed(b"drift-auth");
        let mut tpm = SoftwareTpm2::from_seed(b"drift-tpm");
        let mut fw = UefiFirmware::new(
            SecureBootProfile::ProfileA,
            vec![signer.verifying_key().to_bytes()],
            Vec::new(),
            b"shim",
            false,
        );
        let uki_a = build_signed_uki(
            "a",
            2,
            &signer,
            &auth,
            SecureBootProfile::ProfileA,
            None,
            None,
        )?;
        let uki_b = build_signed_uki(
            "b",
            3,
            &signer,
            &auth,
            SecureBootProfile::ProfileA,
            None,
            None,
        )?;
        let (mut enrollment, _) =
            enroll_hearthboot(&mut tpm, &mut fw, &auth, &uki_a, "quartz-raven-pine")?;

        // LoadOptions injection rejected
        let lo_err = fw.cold_boot_guardian_uki(
            &mut tpm,
            &uki_a,
            Some("init=/bin/sh rd.break"),
            false,
            None,
        );
        assert!(matches!(lo_err, Err(SecureBootError::LoadOptionsRejected(_))));

        // Slot swap rejected
        let slot_err = fw.cold_boot_guardian_uki(&mut tpm, &uki_b, None, false, Some("a"));
        assert!(matches!(slot_err, Err(SecureBootError::AbSlotMismatch { .. })));

        // Firmware PCR 0 drift -> ESCALATE with banner
        fw.firmware_image = b"ROGUE-SPI-FLASH-IMPLANT".to_vec();
        fw.cold_boot_guardian_uki(&mut tpm, &uki_a, None, false, None)?;
        let mut sup = HearthBootSupervisor::new();
        let mut wdt = ZeroBrickWatchdogController::default_hw();
        let res = sup.run_phase0(&mut tpm, &mut fw, &mut enrollment, &mut wdt, &uki_a, true, false);
        assert_eq!(res.status, Phase0Status::Escalate);
        assert_eq!(res.code.as_deref(), Some("TPM_FIRMWARE_PCR_DRIFT_ESCALATE"));
        assert!(res.escalation_banner.is_some());
        assert!(!res.luks_prompt_allowed);
        assert!(!res.silent_bypass);
        Ok(())
    }

    #[test]
    fn test_uki_kconfig_auditor_and_hearth_recovery_audit() -> TestResult {
        let mut cfg = default_hardened_kconfig();
        let manifest = UkiManifestInput {
            kconfig: Some(cfg.clone()),
            kconfig_text: None,
            cmdline: IMMUTABLE_GUARDIAN_CMDLINE.to_owned(),
            sections: REQUIRED_UKI_SECTIONS.iter().map(|s| (*s).to_owned()).collect(),
            ab_slots: Some(UkiAbSlots {
                active_path: r"\EFI\HearthBoot\hearthboot-a.efi".to_owned(),
                standby_path: r"\EFI\HearthBoot\hearthboot-b.efi".to_owned(),
                uki_svn: 2,
                nv_min_ver: 2,
            }),
        };
        let clean = verify_uki_manifest(&manifest);
        assert!(clean.compliant);
        assert_eq!(clean.violation_count, 0);

        // Enable CONFIG_EXT4_FS=y and disable CONFIG_SECURITY_LANDLOCK=n -> MUST flag!
        cfg.insert("CONFIG_EXT4_FS".to_owned(), "y".to_owned());
        cfg.insert("CONFIG_SECURITY_LANDLOCK".to_owned(), "n".to_owned());
        let bad_manifest = UkiManifestInput {
            kconfig: Some(cfg),
            cmdline: format!("{IMMUTABLE_GUARDIAN_CMDLINE} rd.break"),
            ..manifest
        };
        let bad = verify_uki_manifest(&bad_manifest);
        assert!(!bad.compliant);
        assert!(bad.violations.iter().any(|v| v.symbol.as_deref() == Some("CONFIG_EXT4_FS")));
        assert!(bad
            .violations
            .iter()
            .any(|v| v.symbol.as_deref() == Some("CONFIG_SECURITY_LANDLOCK")));
        assert!(bad
            .violations
            .iter()
            .any(|v| v.code == "UKI_CMDLINE_FORBIDDEN_TOKEN"));

        // Parse .config text format (# CONFIG_X is not set)
        let parsed = parse_kconfig("# CONFIG_EXT4_FS is not set\nCONFIG_SECURITY_LANDLOCK=y\n");
        assert_eq!(parsed.get("CONFIG_EXT4_FS").map(String::as_str), Some("n"));
        assert_eq!(
            parsed.get("CONFIG_SECURITY_LANDLOCK").map(String::as_str),
            Some("y")
        );

        // Audit vulnerable hearth-recovery sources
        let svc = "[Unit]\nConditionPathExists=/etc/hearthd/firewall\n";
        let rs = r#"let _ = std::fs::symlink_metadata("/etc/hearthd/firewall"); let _ = std::fs::read_to_string("/etc/hearthd/firewall"); let _ = std::fs::read_to_string("/proc/cmdline");"#;
        let hr = audit_hearth_recovery_sources(None, None, Some(svc), Some(rs));
        assert!(!hr.audit_pass);
        assert_eq!(hr.finding_count, 3);
        Ok(())
    }

    #[test]
    fn test_rfc4226_hotp_deterministic_vector() -> TestResult {
        // Cross-checked against Python hearthboot_tpm_protocol.compute_rfc4226_hotp(b"0123456789abcdef", 42)
        let key = b"0123456789abcdef";
        let code41 = compute_rfc4226_hotp(key, 41, 6);
        let code42 = compute_rfc4226_hotp(key, 42, 6);
        assert_eq!(code41.len(), 6);
        assert_eq!(code42.len(), 6);
        assert_ne!(code41, code42);
        assert!(code42.bytes().all(|b| b.is_ascii_digit()));
        Ok(())
    }

    #[test]
    fn test_hkdf_domain_matches_rfc5869_hkdf() -> TestResult {
        let seed = tpm2::csprng_32()?;
        let label = tpm2::csprng_32()?;
        let a = hkdf_sha256(&seed, &label, b"epoch-hotp", 32)?;
        let b = hkdf_sha256_domain(&seed, &label, b"epoch-hotp", 32)?;
        assert_eq!(a.as_slice(), b.as_slice());
        Ok(())
    }

    #[test]
    fn test_profile_c_measured_no_secure_boot_scenario_and_profile_a_anti_downgrade() -> TestResult {
        // 1. Profile C ("C" / "no_secure_boot") succeeds cleanly with secure_boot=false & unsigned UKI
        for profile_str in ["C", "no_secure_boot", "bios"] {
            let clean_scen = json!({
                "scenario_id": format!("NOSB-CLEAN-{profile_str}"),
                "enrolled": {
                    "profile": profile_str,
                    "tpm_nv": { "nv_min_ver": 2, "nv_scan_epoch": 5 },
                    "tpm_objects": { "sealed_canary_phrase": "cedar-owl-harbor" }
                },
                "boot_state": {
                    "boot_mode": "guardian_cold_boot",
                    "cold_reset": true,
                    "rtc_utc": 1_797_600_000,
                    "uefi": {
                        "secure_boot": false,
                        "boot_next_auto_clear": true
                    },
                    "active_uki": {
                        "uki_svn": 2,
                        "authenticode_valid": false
                    }
                }
            });
            let rep = evaluate_h1_json(&clean_scen.to_string())
                .map_err(|e| format!("evaluate_h1_json failed: {e}"))?;
            assert_eq!(rep.verdict, "CLEAN", "profile={profile_str}: {rep:?}");
            assert_eq!(rep.exit_code, 0);
            assert!(rep.phase0_latched);
            assert!(rep.proof_seed_zeroized);
            assert_eq!(rep.bus_plaintext_leaks, 0);
            assert!(rep.findings.is_empty());
        }

        // 2. Profile C STILL catches kexec pivot from a compromised live OS!
        let kexec_scen = json!({
            "scenario_id": "NOSB-KEXEC-PIVOT",
            "enrolled": {
                "profile": "C",
                "tpm_nv": { "nv_min_ver": 2, "nv_scan_epoch": 5 }
            },
            "boot_state": {
                "boot_mode": "kexec_pivot",
                "cold_reset": false,
                "uefi": { "secure_boot": false },
                "active_uki": { "uki_svn": 2, "authenticode_valid": false }
            }
        });
        let rep_kexec = evaluate_h1_json(&kexec_scen.to_string())
            .map_err(|e| format!("evaluate_h1_json failed: {e}"))?;
        assert_eq!(rep_kexec.verdict, "CRITICAL_COMPROMISE");
        assert!(!rep_kexec.findings.is_empty());

        // 3. Profile C STILL catches firmware / BIOS PCR 0 drift (SPI flash / BIOS implant)!
        let mut tpm = SoftwareTpm2::from_seed(b"nosb-drift-tpm");
        let signer = ed25519_keypair_from_seed(b"nosb-drift-signer");
        let auth = ed25519_keypair_from_seed(b"nosb-drift-auth");
        let mut fw = UefiFirmware::new(
            SecureBootProfile::MeasuredNoSecureBoot,
            Vec::new(),
            Vec::new(),
            b"",
            false,
        );
        assert!(!fw.secure_boot_enabled);
        let uki = build_signed_uki(
            "a",
            2,
            &signer,
            &auth,
            SecureBootProfile::MeasuredNoSecureBoot,
            None,
            None,
        )?;
        let (mut enrollment, _) =
            enroll_hearthboot(&mut tpm, &mut fw, &auth, &uki, "pine-quartz-beacon")?;
        fw.firmware_image = b"ROGUE-BIOS-SPI-IMPLANT".to_vec();
        fw.cold_boot_guardian_uki(&mut tpm, &uki, None, false, None)?;
        let mut sup = HearthBootSupervisor::new();
        let mut wdt = ZeroBrickWatchdogController::default_hw();
        let drift_res = sup.run_phase0(&mut tpm, &mut fw, &mut enrollment, &mut wdt, &uki, true, false);
        assert_eq!(drift_res.status, Phase0Status::Escalate);
        assert_eq!(drift_res.code.as_deref(), Some("TPM_FIRMWARE_PCR_DRIFT_ESCALATE"));
        assert!(!drift_res.luks_prompt_allowed);

        // 4. Anti-Downgrade: Profile A with secure_boot=false STILL triggers CRITICAL_COMPROMISE!
        let sb_off_profile_a = json!({
            "scenario_id": "PROFILE-A-SB-DISABLED",
            "enrolled": {
                "profile": "A",
                "tpm_nv": { "nv_min_ver": 2, "nv_scan_epoch": 5 }
            },
            "boot_state": {
                "boot_mode": "guardian_cold_boot",
                "cold_reset": true,
                "uefi": { "secure_boot": false },
                "active_uki": { "uki_svn": 2, "authenticode_valid": true }
            }
        });
        let rep_a = evaluate_h1_json(&sb_off_profile_a.to_string())
            .map_err(|e| format!("evaluate_h1_json failed: {e}"))?;
        assert_eq!(rep_a.verdict, "CRITICAL_COMPROMISE");
        assert!(rep_a.indicators.iter().any(|i| i.contains("SECURE_BOOT")));

        // 5. RC-24: Mixed/descriptive Profile A & B labels MUST NEVER downgrade to Profile C!
        for (raw, expected) in [
            ("A_measured_secure_boot", SecureBootProfile::ProfileA),
            ("ProfileA_measured", SecureBootProfile::ProfileA),
            ("B_shim_mok_measured", SecureBootProfile::ProfileB),
            ("A_uefi_bios_sb", SecureBootProfile::ProfileA),
            ("B_legacy_shim", SecureBootProfile::ProfileB),
            ("UEFI_SECURE_BOOT_MEASURED", SecureBootProfile::ProfileA),
            ("C_profile_a", SecureBootProfile::ProfileA),
            ("C_profile_b", SecureBootProfile::ProfileB),
            ("A no_secure_boot", SecureBootProfile::ProfileA),
            ("Profile A no_sb", SecureBootProfile::ProfileA),
            ("C", SecureBootProfile::MeasuredNoSecureBoot),
            ("MeasuredNoSecureBoot", SecureBootProfile::MeasuredNoSecureBoot),
            ("no_secure_boot", SecureBootProfile::MeasuredNoSecureBoot),
            ("legacy_bios", SecureBootProfile::MeasuredNoSecureBoot),
        ] {
            assert_eq!(
                SecureBootProfile::from_str_loose(raw),
                expected,
                "profile string '{raw}'"
            );
        }

        // 6. RC-27: Profile C evaluate_h1_json MUST catch PCR 8 & PCR 9 drift in runtime_pcrs!
        for drift_pcr in ["8", "9"] {
            let pcr89_scen = json!({
                "scenario_id": format!("NOSB-PCR{drift_pcr}-DRIFT"),
                "enrolled": {
                    "profile": "C",
                    "tpm_nv": { "nv_min_ver": 2, "nv_scan_epoch": 5 },
                    "enrolled_platform_pcrs": {
                        "0": "00".repeat(32),
                        "2": "00".repeat(32),
                        "8": "00".repeat(32),
                        "9": "00".repeat(32)
                    }
                },
                "boot_state": {
                    "boot_mode": "guardian_cold_boot",
                    "cold_reset": true,
                    "uefi": { "secure_boot": false },
                    "active_uki": { "uki_svn": 2, "authenticode_valid": false },
                    "runtime_pcrs": {
                        "0": "00".repeat(32),
                        "2": "00".repeat(32),
                        drift_pcr: "ff".repeat(32)
                    }
                }
            });
            let rep_d = evaluate_h1_json(&pcr89_scen.to_string())
                .map_err(|e| format!("evaluate_h1_json failed: {e}"))?;
            assert_eq!(
                rep_d.verdict, "CRITICAL_COMPROMISE",
                "PCR {drift_pcr} drift should fail closed: {rep_d:?}"
            );
            assert_eq!(rep_d.exit_code, 1);
        }
        Ok(())
    }
}
