#!/usr/bin/env python3
"""
Comprehensive self-test suite for `hearthboot_tpm_protocol.py` (H1).
Covers Profile A & B, salted bus-encrypted unseal, H1-01..H1-06 adversarial tests,
PCR 0/2/7 drift escalation, corrupted .pcrsig, Phase-2 verification, UKI manifest
hardening, and real HearthAV `hearth-recovery` H-01/H-02/H-03 audit.
"""

from __future__ import annotations

import hashlib
import json
import sys
import unittest
from pathlib import Path

BLUE_DIR = Path(__file__).resolve().parent
REPO_ROOT = BLUE_DIR.parent.parent
if str(BLUE_DIR) not in sys.path:
    sys.path.insert(0, str(BLUE_DIR))

import hearthboot_tpm_protocol as tpm_mod


def _make_compliant_uki_manifest() -> dict:
    kcfg = {sym: "n" for sym in tpm_mod.REQUIRED_KERNEL_DISABLED}
    for sym in tpm_mod.REQUIRED_KERNEL_ENABLED:
        kcfg[sym] = "y"
    return {
        "kconfig": kcfg,
        "cmdline": (
            "ro quiet lockdown=confidentiality oops=panic panic=5 "
            "rd.lvm=0 rd.md=0 rd.dm=0 rd.luks=0 noresume noswap "
            "init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 "
            "intel_iommu=on amd_iommu=on iommu.strict=1 mitigations=auto"
        ),
        "sections": [".osrel", ".cmdline", ".linux", ".initrd", ".uname", ".sbat", ".pcrpkey", ".pcrsig"],
        "ab_slots": {
            "active_path": r"\EFI\HearthBoot\hearthboot-a.efi",
            "standby_path": r"\EFI\HearthBoot\hearthboot-b.efi",
            "uki_svn": 2,
            "nv_min_ver": 1,
        },
    }


class TestHearthBootTPMProtocol(unittest.TestCase):
    def _setup_system(self, profile: str = "A", non_clearing_bootnext_quirk: bool = False):
        bus_tap = tpm_mod.TPMBusTap()
        tpm = tpm_mod.SoftwareTPM2(bus_tap=bus_tap)
        signer_key = tpm_mod.P256KeyPair.generate()
        policy_auth_key = tpm_mod.P256KeyPair.generate()
        shim_img = b"shimx64.efi-signed-distro-v15.8"
        shim_dig = hashlib.sha256(shim_img).digest()

        if profile == "A":
            fw = tpm_mod.UEFIFirmware(
                tpm=tpm,
                profile="A",
                db_pubkeys=[signer_key.public_bytes],
                non_clearing_bootnext_quirk=non_clearing_bootnext_quirk,
            )
        else:
            fw = tpm_mod.UEFIFirmware(
                tpm=tpm,
                profile="B",
                db_pubkeys=[tpm_mod.P256KeyPair.generate().public_bytes],  # MS 3rd-party CA
                mok_pubkeys=[signer_key.public_bytes],
                shim_image=shim_img,
                non_clearing_bootnext_quirk=non_clearing_bootnext_quirk,
            )

        uki_v1 = tpm_mod.build_signed_uki(
            slot="a",
            svn=1,
            signer_key=signer_key,
            policy_authority_key=policy_auth_key,
            profile=profile,
            shim_digest=shim_dig if profile == "B" else None,
        )
        enrollment = tpm_mod.enroll_hearthboot(
            tpm=tpm,
            firmware=fw,
            policy_authority_key=policy_auth_key,
            initial_uki=uki_v1,
            personal_canary_phrase="copper-owl-lantern",
        )
        return bus_tap, tpm, fw, signer_key, policy_auth_key, uki_v1, enrollment, shim_dig

    def test_p256_ecdh_and_ecdsa_roundtrip(self) -> None:
        a = tpm_mod.P256KeyPair.generate()
        b = tpm_mod.P256KeyPair.generate()
        self.assertEqual(a.ecdh_shared_secret(b.public_bytes), b.ecdh_shared_secret(a.public_bytes))
        msg = b"hearthboot-tpm-quote-test"
        sig = a.sign(msg)
        self.assertTrue(tpm_mod.p256_verify(a.public_bytes, msg, sig))
        self.assertFalse(tpm_mod.p256_verify(a.public_bytes, msg + b"x", sig))
        self.assertFalse(tpm_mod.p256_verify(b.public_bytes, msg, sig))

    def test_pcr_extend_exact_sha256_semantics(self) -> None:
        tpm = tpm_mod.SoftwareTPM2()
        tpm.startup_clear()
        d1 = hashlib.sha256(b"event-1").digest()
        d2 = hashlib.sha256(b"event-2").digest()
        exp1 = hashlib.sha256(tpm_mod.ZERO_PCR + d1).digest()
        exp2 = hashlib.sha256(exp1 + d2).digest()
        self.assertEqual(tpm.pcr_extend(11, d1), exp1)
        self.assertEqual(tpm.pcr_extend(11, d2), exp2)

    def test_profile_a_and_b_20_consecutive_boots_zero_fpr_and_bus_encryption(self) -> None:
        for profile in ("A", "B"):
            with self.subTest(profile=profile):
                bus_tap, tpm, fw, _, _, uki_v1, enrollment, _ = self._setup_system(profile=profile)
                # Peek sealed ProofSeed inside simulator solely for bus-sniffing assertion
                raw_seed = tpm._sealed_objects[tpm_mod.PROOF_SEED_HANDLE].secret

                for expected_epoch in range(1, 21):
                    bus_tap.clear()
                    fw.arm_boot_next("0002")
                    boot_info = fw.cold_boot_guardian_uki(uki_v1)
                    self.assertIsNone(boot_info["boot_next_after_stub"])

                    sup = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment)
                    res = sup.run_phase0(uki_v1)
                    self.assertEqual(res["status"], "ATTESTED_AND_LATCHED")
                    self.assertEqual(res["scan_epoch"], expected_epoch)
                    self.assertTrue(res["proof_seed_zeroized"])
                    self.assertEqual(res["personal_canary"], "copper-owl-lantern")

                    # Verify Epoch-HOTP matches offline user authenticator copy of K_hotp
                    expected_hotp = tpm_mod.compute_rfc4226_hotp(enrollment.user_k_hotp, expected_epoch)
                    self.assertEqual(res["epoch_hotp"], expected_hotp)

                    # Cryptographic proof: ProofSeed NEVER crossed the simulated TPM bus in plaintext!
                    self.assertFalse(
                        bus_tap.contains_secret_plaintext(raw_seed),
                        "ProofSeed leaked in plaintext on simulated TPM bus!",
                    )

                    # Phase 2 signing & verification
                    report = {"scan_epoch": expected_epoch, "findings": []}
                    bundle = sup.finalize_phase2(report, verdict="CLEAN")
                    self.assertFalse(bundle["critical_verdict_hold"])
                    self.assertEqual(bundle["next_action"], "COLD_RESET_TO_NORMAL_OS")
                    self.assertTrue(
                        tpm_mod.HearthBootSupervisor.verify_phase2_bundle(bundle, report, enrollment.guardian_ak_pub)
                    )
                    # Tampering with report must fail verification
                    self.assertFalse(
                        tpm_mod.HearthBootSupervisor.verify_phase2_bundle(
                            bundle, {"scan_epoch": expected_epoch, "findings": ["tampered"]}, enrollment.guardian_ak_pub
                        )
                    )

    def test_unencrypted_unseal_rejected(self) -> None:
        _, tpm, fw, _, _, uki_v1, enrollment, _ = self._setup_system("A")
        fw.cold_boot_guardian_uki(uki_v1)
        sup = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment)
        res = sup.run_phase0(uki_v1, require_encrypted_unseal=False)
        self.assertEqual(res["status"], "DENIED")
        self.assertIn("TPMA_SESSION_ENCRYPT", res["summary"])

    def test_H1_01_live_os_spoofing_defeated(self) -> None:
        _, tpm, fw, _, _, uki_v1, enrollment, _ = self._setup_system("A")
        fw.cold_boot_normal_os()
        sup = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment)
        res = sup.run_phase0(uki_v1)
        self.assertEqual(res["status"], "DENIED")
        self.assertEqual(res["code"], "TPM_PCR89_NONZERO_KEXEC_OR_GRUB")
        self.assertFalse(res["luks_prompt_allowed"])

    def test_H1_02_kexec_pivot_defeated(self) -> None:
        _, tpm, fw, _, _, uki_v1, enrollment, _ = self._setup_system("B")
        fw.cold_boot_normal_os()
        fw.simulate_kexec_pivot(uki_v1)
        sup = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment)
        res = sup.run_phase0(uki_v1)
        self.assertEqual(res["status"], "DENIED")
        self.assertEqual(res["code"], "TPM_PCR89_NONZERO_KEXEC_OR_GRUB")

    def test_H1_03_uki_downgrade_rollback_defeated(self) -> None:
        _, tpm, fw, signer_key, policy_auth_key, uki_v1, enrollment, _ = self._setup_system("A")

        # Upgrade to validly signed UKI_SVN=2 and ratchet NV_MIN_VER -> 2
        uki_v2 = tpm_mod.build_signed_uki(
            slot="b", svn=2, signer_key=signer_key, policy_authority_key=policy_auth_key, profile="A"
        )
        fw.cold_boot_guardian_uki(uki_v2)
        sup2 = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment)
        res2 = sup2.run_phase0(uki_v2, upgrade_nv_min_ver=True)
        self.assertEqual(res2["status"], "ATTESTED_AND_LATCHED")
        self.assertEqual(res2["nv_min_ver"], 2)

        # Attacker attempts rollback to validly signed UKI_SVN=1
        fw.cold_boot_guardian_uki(uki_v1)
        sup_old = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment)
        res_old = sup_old.run_phase0(uki_v1)
        self.assertEqual(res_old["status"], "DENIED")
        self.assertEqual(res_old["code"], "TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION")
        self.assertEqual(res_old["nv_min_ver"], 2)
        self.assertEqual(res_old["uki_svn"], 1)

    def test_H1_04_rtc_rollback_replay_defeated_by_epoch_hotp(self) -> None:
        _, tpm, fw, _, _, uki_v1, enrollment, _ = self._setup_system("A")
        t_orig = 1797574400
        fw.hardware_rtc_unix = t_orig

        # Boot 1 (Epoch #1)
        fw.cold_boot_guardian_uki(uki_v1)
        res1 = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment).run_phase0(uki_v1)
        self.assertEqual(res1["scan_epoch"], 1)

        # Attacker rolls hardware RTC backwards to exact t_orig before Boot 2
        fw.hardware_rtc_unix = t_orig
        fw.cold_boot_guardian_uki(uki_v1)
        res2 = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment).run_phase0(uki_v1)
        self.assertEqual(res2["scan_epoch"], 2)

        # RTC TOTP would replay identically, proving why TOTP alone is vulnerable
        self.assertEqual(res1["rtc_totp"], res2["rtc_totp"])
        # Epoch-bound HOTP is strictly bound to NV_SCAN_EPOCH -> completely immune to RTC rollback!
        self.assertEqual(res2["epoch_hotp"], tpm_mod.compute_rfc4226_hotp(enrollment.user_k_hotp, 2))
        self.assertNotEqual(res1["epoch_hotp"], res2["epoch_hotp"])

    def test_H1_05_post_latch_pcr11_blocks_reunseal_and_quote(self) -> None:
        _, tpm, fw, _, _, uki_v1, enrollment, _ = self._setup_system("A")
        fw.cold_boot_guardian_uki(uki_v1)
        sup = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment)
        res = sup.run_phase0(uki_v1)
        self.assertEqual(res["status"], "ATTESTED_AND_LATCHED")

        # Simulated compromised Phase-1 worker attempts to re-run Phase 0 or call TPM2_Unseal/Quote directly
        res_again = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment).run_phase0(uki_v1)
        self.assertEqual(res_again["status"], "DENIED")
        self.assertEqual(res_again["code"], "TPM_PHASE0_ATTESTATION_DENIED")

        # Direct low-level TPM attempt must also fail PolicyPCR on PCR 11
        sess, _ = tpm.start_auth_session(encrypt_response=True)
        pcrsig = json.loads(uki_v1.pcrsig_json.decode("utf-8"))
        exp_comp = tpm_mod.compute_pcr_composite(
            {4: bytes.fromhex(pcrsig["expected_pcr4_hex"]), 11: bytes.fromhex(pcrsig["expected_pcr11_hex"])},
            [4, 11],
        )
        with self.assertRaises(tpm_mod.TPM2PolicyFailError):
            tpm.policy_pcr(sess, [4, 11], expected_digest=exp_comp)
        with self.assertRaises(tpm_mod.TPM2PolicyFailError):
            tpm.unseal(tpm_mod.PROOF_SEED_HANDLE, sess)
        with self.assertRaises(tpm_mod.TPM2PolicyFailError):
            tpm.quote(tpm_mod.GUARDIAN_AK_HANDLE, sess, b"forged", [0, 4, 11])
        with self.assertRaises(tpm_mod.TPM2PolicyFailError):
            tpm.nv_increment(tpm_mod.NV_SCAN_EPOCH_INDEX, session=sess)

    def test_H1_06_non_clearing_bootnext_quirk_and_watchdog_zero_brick_fallback(self) -> None:
        _, tpm, fw, _, _, uki_v1, enrollment, _ = self._setup_system("A", non_clearing_bootnext_quirk=True)
        fw.arm_boot_next("0002")

        # Test dual clearing: first disable stub clear so Phase 0 catches it too
        boot_info = fw.cold_boot_guardian_uki(uki_v1, disable_stub_bootnext_clear=True)
        self.assertEqual(boot_info["boot_next_after_stub"], "0002")

        wdt = tpm_mod.ZeroBrickWatchdogController(fw, hw_wdt_available=True, tier2_timeout_s=90.0)
        sup = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment, watchdog=wdt)
        res = sup.run_phase0(uki_v1)
        self.assertEqual(res["status"], "ATTESTED_AND_LATCHED")
        self.assertTrue(res["phase0_cleared_bootnext"])
        self.assertIsNone(fw.boot_next)

        # Normal progress feeds WDT cleanly
        self.assertIsNone(wdt.advance_clock(40.0, progress_counter=100))
        self.assertIsNone(wdt.advance_clock(40.0, progress_counter=250))

        # Inject hard worker deadlock: progress_counter stalls at 250 for 90s -> HW WDT resets cleanly to BootOrder[0]
        self.assertIsNone(wdt.advance_clock(60.0, progress_counter=250))
        ev = wdt.advance_clock(31.0, progress_counter=250)
        self.assertIsNotNone(ev)
        assert ev is not None
        self.assertTrue(ev.reset_triggered)
        self.assertEqual(ev.tier, "TIER2_HW_WDT")
        self.assertEqual(ev.next_boot_target, "0001")  # Normal OS, zero boot loop!
        self.assertIsNone(fw.boot_next)

        # Also test missing HW WDT graceful fallback + Tier-3 CLOCK_BOOTTIME ceiling
        wdt_no_hw = tpm_mod.ZeroBrickWatchdogController(fw, hw_wdt_available=False, tier2_timeout_s=90.0, tier3_timeout_s=120.0)
        info_no_hw = wdt_no_hw.arm_tier2_hw_wdt()
        self.assertEqual(info_no_hw["warning"], "wdt_unavailable")
        self.assertIsNone(wdt_no_hw.advance_clock(60.0, progress_counter=1))
        ev3 = wdt_no_hw.advance_clock(65.0, progress_counter=2)
        self.assertIsNotNone(ev3)
        assert ev3 is not None
        self.assertEqual(ev3.tier, "TIER3_CLOCK_BOOTTIME")

    def test_firmware_pcr_0_2_7_drift_escalates_fail_closed(self) -> None:
        for attr, new_val, expected_pcr in (
            ("firmware_image", b"TAMPERED-SPI-FLASH-DXE", 0),
            ("oprom_image", b"ROGUE-PCIE-OPROM", 2),
        ):
            with self.subTest(drifted_pcr=expected_pcr):
                _, tpm, fw, _, _, uki_v1, enrollment, _ = self._setup_system("A")
                setattr(fw, attr, new_val)
                fw.cold_boot_guardian_uki(uki_v1)
                res = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment).run_phase0(uki_v1)
                self.assertEqual(res["status"], "ESCALATE")
                self.assertEqual(res["code"], "TPM_FIRMWARE_PCR_DRIFT_ESCALATE")
                self.assertFalse(res["luks_prompt_allowed"])
                self.assertFalse(res["silent_bypass"])
                self.assertIn("DO NOT ENTER YOUR LUKS PASSPHRASE", res["escalation_banner"])
                self.assertTrue(any(d["pcr"] == expected_pcr for d in res["drifted_pcrs"]))

        # PCR 7 drift (extra key added to Secure Boot db)
        with self.subTest(drifted_pcr=7):
            _, tpm, fw, _, _, uki_v1, enrollment, _ = self._setup_system("A")
            fw.db_pubkeys.append(tpm_mod.P256KeyPair.generate().public_bytes)
            fw.cold_boot_guardian_uki(uki_v1)
            res = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment).run_phase0(uki_v1)
            self.assertEqual(res["status"], "ESCALATE")
            self.assertEqual(res["code"], "TPM_FIRMWARE_PCR_DRIFT_ESCALATE")
            self.assertTrue(any(d["pcr"] == 7 for d in res["drifted_pcrs"]))

    def test_corrupted_pcrsig_and_external_load_options_rejected(self) -> None:
        _, tpm, fw, _, _, uki_v1, enrollment, _ = self._setup_system("A")
        # External UEFI LoadOptions rejected by UKI stub under Secure Boot
        with self.assertRaises(tpm_mod.SecureBootError):
            fw.cold_boot_guardian_uki(uki_v1, external_load_options="init=/bin/sh")

        # Corrupted .pcrsig JSON rejected fail-closed
        fw.cold_boot_guardian_uki(uki_v1)
        uki_v1.pcrsig_json = b"{corrupt-json"
        res = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment).run_phase0(uki_v1)
        self.assertEqual(res["status"], "DENIED")
        self.assertEqual(res["code"], "PCRSIG_CORRUPT_OR_INVALID")

    def test_critical_verdict_hold_policy(self) -> None:
        _, tpm, fw, _, _, uki_v1, enrollment, _ = self._setup_system("A")
        fw.cold_boot_guardian_uki(uki_v1)
        sup = tpm_mod.HearthBootSupervisor(tpm, fw, enrollment)
        sup.run_phase0(uki_v1)
        bundle = sup.finalize_phase2({"findings": ["CV_CLOAKED_FILE"]}, verdict="CRITICAL_COMPROMISE")
        self.assertTrue(bundle["critical_verdict_hold"])
        self.assertEqual(bundle["next_action"], "HOLD_CONSOLE_WAIT_USER")

    def test_uki_hardening_verifier_and_real_hearth_recovery_audit(self) -> None:
        # 1. Compliant UKI manifest passes
        good = _make_compliant_uki_manifest()
        res_good = tpm_mod.HearthBootUKIVerifier.verify_uki_manifest(good)
        self.assertTrue(res_good["compliant"], res_good)

        # 2. Non-compliant UKI manifest caught deterministically
        bad = _make_compliant_uki_manifest()
        bad["kconfig"]["CONFIG_EXT4_FS"] = "y"
        bad["kconfig"]["CONFIG_MODULES"] = "y"
        bad["cmdline"] += " init=/bin/sh"
        res_bad = tpm_mod.HearthBootUKIVerifier.verify_uki_manifest(bad)
        self.assertFalse(res_bad["compliant"])
        codes = {v["code"] for v in res_bad["violations"]}
        self.assertIn("UKI_KCONFIG_MUST_BE_DISABLED", codes)
        self.assertIn("UKI_CMDLINE_FORBIDDEN_TOKEN", codes)

        # 3. Real HearthAV hearth-recovery.service + main.rs audit detects H-01, H-02, H-03
        svc_path = REPO_ROOT / "HearthAV" / "core" / "system" / "hearth-recovery.service"
        rs_path = REPO_ROOT / "HearthAV" / "core" / "bins" / "hearth-recovery" / "src" / "main.rs"
        audit = tpm_mod.HearthBootUKIVerifier.audit_hearth_recovery_sources(
            service_path=str(svc_path), main_rs_path=str(rs_path)
        )
        self.assertFalse(audit["audit_pass"])
        ids = {f["id"] for f in audit["findings"]}
        self.assertIn("H-01", ids)
        self.assertIn("H-02", ids)
        self.assertIn("H-03", ids)
        self.assertIn("H-01_hearth_recovery_service_diff", audit["patch_specification"])
        self.assertIn("H-02_main_rs_pinned_open_spec", audit["patch_specification"])
        # Strict RFC 8259 JSON check
        parsed = json.loads(tpm_mod.strict_json_dumps(audit))
        self.assertEqual(parsed["finding_count"], len(audit["findings"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
