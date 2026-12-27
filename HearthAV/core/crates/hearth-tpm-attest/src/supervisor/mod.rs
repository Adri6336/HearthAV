// SPDX-License-Identifier: GPL-2.0-only
//! HearthBoot Pre-OS UEFI/UKI Boot Model, Supervisor State Machine,
//! 3-Tier Zero-Brick Watchdog, and `hearthboot-h1-scenario-v1` Evaluator.

use crate::tpm2::{
    aead_decrypt, compute_guardian_policy_digest, compute_pcr_composite, compute_rfc4226_hotp,
    compute_rfc6238_totp, compute_subpolicy_digest, csprng_32, ct_eq, derive_sas_words,
    ed25519_generate, ed25519_keypair_from_seed, ed25519_verify, hkdf_sha256, hkdf_sha256_domain,
    hmac_sha256,
    phase0_latch_digest, render_identicon_5x5, seal_personal_canary, sha256_bytes,
    unseal_personal_canary, SoftwareTpm2,
};
use crate::types::{
    Digest32, DriftedPcr, H1Scenario, Phase0Outcome, Phase0Status, Phase2Bundle,
    PolicyAuthorizeAlg, PolicyNvOp, QuoteBundle, ScenarioEnrolled, ScenarioEvaluationReport,
    SealedCanaryBlob, SecureBootError, SecureBootProfile, TpmError, TpmFinding, UkiAbSlots,
    UkiManifestInput, WatchdogArmInfo, WatchdogEvent, GUARDIAN_AK_HANDLE, NV_MIN_VER_INDEX,
    NV_SCAN_EPOCH_INDEX, POLICY_REF_DEFAULT, PROOF_SEED_HANDLE, SRK_HANDLE, ZERO_PCR,
};
use crate::uki::{
    audit_kconfig_map, find_forbidden_cmdline_tokens, verify_uki_manifest,
    IMMUTABLE_GUARDIAN_CMDLINE, REQUIRED_UKI_SECTIONS,
};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;
use zeroize::{Zeroize, Zeroizing};


mod scenarios;
mod scenarios_extra;

pub use scenarios::{evaluate_h1_json, evaluate_h1_scenario};
use scenarios::*;
use scenarios_extra::*;

/// Serialized `.pcrsig` JSON payload embedded in a Guardian UKI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PcrsigDocument {
    pub schema: String,
    pub uki_svn: u64,
    pub profile: String,
    pub alg: String,
    pub policy_ref: String,
    pub expected_pcr4_hex: String,
    pub expected_pcr11_hex: String,
    pub approved_subpolicy_hex: String,
    pub signature_hex: String,
}

/// Guardian Unified Kernel Image (UKI) model.
#[derive(Debug, Clone)]
pub struct GuardianUki {
    pub slot: String,
    pub svn: u64,
    pub osrel: String,
    pub cmdline: String,
    pub linux_blob: Vec<u8>,
    pub initrd_blob: Vec<u8>,
    pub uname: String,
    pub sbat: String,
    pub pcrpkey_bytes: Digest32,
    pub pcrsig_json: Vec<u8>,
    pub authenticode_sig: [u8; 64],
    pub signer_pub_bytes: Digest32,
}

impl GuardianUki {
    /// Compute the Authenticode PE digest over all signed UKI sections.
    #[must_use]
    pub fn authenticode_digest(&self) -> Digest32 {
        let mut h = Sha256::new();
        h.update(self.osrel.as_bytes());
        h.update(self.cmdline.as_bytes());
        h.update(&self.linux_blob);
        h.update(&self.initrd_blob);
        h.update(self.uname.as_bytes());
        h.update(self.sbat.as_bytes());
        h.update(self.pcrpkey_bytes);
        let out = h.finalize();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&out);
        digest
    }

    /// Compute exact PCR 11 section measurement sequence performed by the UKI stub.
    #[must_use]
    pub fn section_digests(&self) -> [Digest32; 6] {
        let hash_section = |prefix: &[u8], payload: &[u8]| -> Digest32 {
            let inner = sha256_bytes(payload);
            let mut buf = Vec::with_capacity(prefix.len() + 32);
            buf.extend_from_slice(prefix);
            buf.extend_from_slice(&inner);
            sha256_bytes(&buf)
        };
        [
            hash_section(b".linux:", &self.linux_blob),
            hash_section(b".osrel:", self.osrel.as_bytes()),
            hash_section(b".cmdline:", self.cmdline.as_bytes()),
            hash_section(b".initrd:", &self.initrd_blob),
            hash_section(b".uname:", self.uname.as_bytes()),
            hash_section(b".sbat:", self.sbat.as_bytes()),
        ]
    }

    /// Compute expected Phase-0 PCR 11 value before the irreversible hardware latch.
    #[must_use]
    pub fn expected_pcr11_phase0(&self) -> Digest32 {
        let mut pcr11 = ZERO_PCR;
        for dig in self.section_digests() {
            let mut h = Sha256::new();
            h.update(pcr11);
            h.update(dig);
            let out = h.finalize();
            pcr11.copy_from_slice(&out);
        }
        pcr11
    }
}

/// Build an Authenticode + `.pcrsig` signed Guardian UKI for Profile A or B.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_uki(
    slot: &str,
    svn: u64,
    signer_key: &SigningKey,
    policy_authority_key: &SigningKey,
    profile: SecureBootProfile,
    shim_digest: Option<Digest32>,
    cmdline_override: Option<&str>,
) -> Result<GuardianUki, TpmError> {
    let cmdline = cmdline_override
        .unwrap_or(IMMUTABLE_GUARDIAN_CMDLINE)
        .to_owned();
    let linux_blob = format!("HEARTHBOOT_MONOLITHIC_KERNEL_SVN_{svn}").into_bytes();
    let initrd_blob = format!("HEARTHBOOT_GUARDIAN_INITRD_SVN_{svn}").into_bytes();
    let osrel = format!("NAME=\"HearthBoot Guardian\"\nVERSION_ID=\"1.0\"\nUKI_SVN={svn}\n");
    let uname = "6.12.10-hearthboot".to_owned();
    let sbat =
        "sbat,1,SBAT Version,sbat,1\nhearthboot,1,HearthAV,hearthboot,1.0,https://hearthav.local\n"
            .to_owned();

    let mut uki = GuardianUki {
        slot: slot.to_ascii_lowercase(),
        svn,
        osrel,
        cmdline,
        linux_blob,
        initrd_blob,
        uname,
        sbat,
        pcrpkey_bytes: policy_authority_key.verifying_key().to_bytes(),
        pcrsig_json: Vec::new(),
        authenticode_sig: [0u8; 64],
        signer_pub_bytes: signer_key.verifying_key().to_bytes(),
    };

    let auth_dig = uki.authenticode_digest();
    uki.authenticode_sig = signer_key.sign(&auth_dig).to_bytes();

    // Expected PCR 4: Profile A = extend(0, auth_dig); Profile B = extend(extend(0, shim), auth_dig)
    let mut pcr4 = ZERO_PCR;
    if profile == SecureBootProfile::ProfileB {
        let s_dig = shim_digest.unwrap_or_else(|| sha256_bytes(b"shimx64.efi-signed-v1"));
        let mut h = Sha256::new();
        h.update(pcr4);
        h.update(s_dig);
        pcr4.copy_from_slice(&h.finalize());
    }
    {
        let mut h = Sha256::new();
        h.update(pcr4);
        h.update(auth_dig);
        pcr4.copy_from_slice(&h.finalize());
    }

    let pcr11 = uki.expected_pcr11_phase0();
    let subpolicy = compute_subpolicy_digest(&pcr4, &pcr11, svn, NV_MIN_VER_INDEX)?;
    let mut auth_msg_in = Vec::with_capacity(32 + POLICY_REF_DEFAULT.len());
    auth_msg_in.extend_from_slice(&subpolicy);
    auth_msg_in.extend_from_slice(POLICY_REF_DEFAULT);
    let auth_msg = sha256_bytes(&auth_msg_in);
    let pcrsig_sig = policy_authority_key.sign(&auth_msg).to_bytes();

    let doc = PcrsigDocument {
        schema: "hearthboot-pcrsig-v1".to_owned(),
        uki_svn: svn,
        profile: profile.short_name().to_owned(),
        alg: "ED25519-SHA256".to_owned(),
        policy_ref: String::from_utf8_lossy(POLICY_REF_DEFAULT).into_owned(),
        expected_pcr4_hex: hex::encode(pcr4),
        expected_pcr11_hex: hex::encode(pcr11),
        approved_subpolicy_hex: hex::encode(subpolicy),
        signature_hex: hex::encode(pcrsig_sig),
    };
    uki.pcrsig_json = serde_json::to_vec(&doc)
        .map_err(|e| TpmError::CryptoError(format!("pcrsig serialize error: {e}")))?;

    Ok(uki)
}

// =============================================================================
// Simulated UEFI 2.7+ Firmware (Profiles A & B + BootNext Quirk)
// =============================================================================

/// Result of cold-booting a Guardian UKI through the UEFI stub.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardianBootInfo {
    pub booted_target: String,
    pub profile: String,
    pub uki_svn: u64,
    pub uefi_wdt_armed_s: u32,
    pub stub_cleared_bootnext: bool,
    pub boot_next_after_stub: Option<String>,
    pub stub_latency_ms: f64,
}

/// Simulated UEFI 2.7+ Firmware with Secure Boot Profiles A & B and BootNext quirk emulation.
#[derive(Debug, Clone)]
pub struct UefiFirmware {
    pub profile: SecureBootProfile,
    pub firmware_image: Vec<u8>,
    pub oprom_image: Vec<u8>,
    pub db_pubkeys: Vec<Digest32>,
    pub dbx_digests: BTreeSet<Digest32>,
    pub mok_pubkeys: Vec<Digest32>,
    pub shim_digest: Digest32,
    pub secure_boot_enabled: bool,
    pub non_clearing_bootnext_quirk: bool,
    pub boot_order: Vec<String>,
    pub boot_entries: BTreeMap<String, String>,
    pub boot_next: Option<String>,
    pub uefi_wdt_seconds: u32,
    pub hardware_rtc_unix: i64,
}

impl UefiFirmware {
    /// Construct UEFI firmware configured for `profile`.
    #[must_use]
    pub fn new(
        profile: SecureBootProfile,
        db_pubkeys: Vec<Digest32>,
        mok_pubkeys: Vec<Digest32>,
        shim_image: &[u8],
        non_clearing_bootnext_quirk: bool,
    ) -> Self {
        let mut boot_entries = BTreeMap::new();
        boot_entries.insert("0001".to_owned(), r"\EFI\ubuntu\shimx64.efi".to_owned());
        boot_entries.insert(
            "0002".to_owned(),
            r"\EFI\HearthBoot\hearthboot-a.efi".to_owned(),
        );
        Self {
            profile,
            firmware_image: b"UEFI-CRTM-DXE-v2.7.1".to_vec(),
            oprom_image: b"PCIe-GPU-OpROM-v1.0".to_vec(),
            db_pubkeys,
            dbx_digests: BTreeSet::new(),
            mok_pubkeys,
            shim_digest: sha256_bytes(shim_image),
            secure_boot_enabled: profile.requires_secure_boot(),
            non_clearing_bootnext_quirk,
            boot_order: vec!["0001".to_owned(), "0002".to_owned()],
            boot_entries,
            boot_next: None,
            uefi_wdt_seconds: 0,
            hardware_rtc_unix: 1_797_574_400,
        }
    }

    /// Arm UEFI `BootNext` variable to a known boot entry.
    pub fn arm_boot_next(&mut self, boot_id: &str) -> Result<(), SecureBootError> {
        if !self.boot_entries.contains_key(boot_id) {
            return Err(SecureBootError::UntrustedSigner(format!(
                "unknown UEFI Boot entry: {boot_id}"
            )));
        }
        self.boot_next = Some(boot_id.to_owned());
        Ok(())
    }

    /// Clear UEFI `BootNext`; returns `true` if a pending entry was cleared.
    pub fn clear_boot_next(&mut self) -> bool {
        self.boot_next.take().is_some()
    }

    /// First entry in `BootOrder` (normal OS fallback target).
    #[must_use]
    pub fn primary_boot_order_target(&self) -> String {
        self.boot_order
            .first()
            .cloned()
            .unwrap_or_else(|| "0001".to_owned())
    }

    fn measure_platform_early(&self, tpm: &mut SoftwareTpm2) -> Result<(), TpmError> {
        tpm.pcr_extend(0, &sha256_bytes(&self.firmware_image))?;
        tpm.pcr_extend(2, &sha256_bytes(&self.oprom_image))?;

        let mut db_hex: Vec<String> = self.db_pubkeys.iter().map(hex::encode).collect();
        db_hex.sort();
        let mut dbx_hex: Vec<String> = self.dbx_digests.iter().map(hex::encode).collect();
        dbx_hex.sort();
        let sb_state = json!({
            "db": db_hex,
            "dbx": dbx_hex,
            "profile": self.profile.short_name(),
            "secure_boot": if self.secure_boot_enabled { 1 } else { 0 },
        });
        let sb_bytes = serde_json::to_vec(&sb_state)
            .map_err(|e| TpmError::CryptoError(format!("sb_state serialize error: {e}")))?;
        tpm.pcr_extend(7, &sha256_bytes(&sb_bytes))?;
        Ok(())
    }

    fn measure_mok_pcr14(&self, tpm: &mut SoftwareTpm2) -> Result<(), TpmError> {
        let mut mok_hex: Vec<String> = self.mok_pubkeys.iter().map(hex::encode).collect();
        mok_hex.sort();
        let mok_state = json!({
            "mok_list": mok_hex,
            "mok_sb_state": 1,
        });
        let mok_bytes = serde_json::to_vec(&mok_state)
            .map_err(|e| TpmError::CryptoError(format!("mok_state serialize error: {e}")))?;
        tpm.pcr_extend(14, &sha256_bytes(&mok_bytes))?;
        Ok(())
    }

    fn verify_uki_secure_boot(&self, uki: &GuardianUki) -> Result<(), SecureBootError> {
        let auth_dig = uki.authenticode_digest();
        if self.dbx_digests.contains(&auth_dig) {
            return Err(SecureBootError::RevokedInDbx);
        }
        if !self.profile.requires_secure_boot() {
            // Profile C (MeasuredNoSecureBoot): UEFI Secure Boot is intentionally absent/off
            // (UEFI-SB-off or Legacy BIOS); cryptographic integrity is anchored by TPM 2.0
            // measured PCRs {0, 2, 4, 8, 9, 11}, PolicyNV anti-rollback, and PolicyAuthorize.
            return Ok(());
        }
        if !self.secure_boot_enabled {
            return Err(SecureBootError::Disabled);
        }
        match self.profile {
            SecureBootProfile::ProfileA => {
                if !self.db_pubkeys.contains(&uki.signer_pub_bytes) {
                    return Err(SecureBootError::UntrustedSigner(
                        "Profile A: UKI signer not enrolled in custom db".to_owned(),
                    ));
                }
            }
            SecureBootProfile::ProfileB => {
                if !self.mok_pubkeys.contains(&uki.signer_pub_bytes) {
                    return Err(SecureBootError::UntrustedSigner(
                        "Profile B: UKI signer not enrolled in MokList".to_owned(),
                    ));
                }
            }
            SecureBootProfile::MeasuredNoSecureBoot => return Ok(()),
        }
        if !ed25519_verify(&uki.signer_pub_bytes, &auth_dig, &uki.authenticode_sig) {
            return Err(SecureBootError::InvalidAuthenticodeSignature);
        }
        Ok(())
    }

    /// Simulate normal Linux OS boot (GRUB -> kernel + external initrd, populating PCRs 4, 8, 9).
    pub fn cold_boot_normal_os(
        &mut self,
        tpm: &mut SoftwareTpm2,
        grub_cmdline: &str,
    ) -> Result<String, TpmError> {
        tpm.startup_clear();
        if !self.non_clearing_bootnext_quirk {
            self.boot_next = None;
        }
        self.measure_platform_early(tpm)?;
        tpm.pcr_extend(4, &sha256_bytes(b"grubx64.efi"))?;
        tpm.pcr_extend(8, &sha256_bytes(grub_cmdline.as_bytes()))?;
        tpm.pcr_extend(9, &sha256_bytes(b"external-distro-initrd.img"))?;
        if self.profile == SecureBootProfile::ProfileB {
            self.measure_mok_pcr14(tpm)?;
        }
        Ok(self.primary_boot_order_target())
    }

    /// Simulate ACPI/EFI cold reset into Guardian UKI.
    ///
    /// Enforces Secure Boot, immutable `.cmdline`, zero external `LoadOptions`,
    /// strict A/B slot binding (`BYP5-01B`), defensive stub `BootNext` clear,
    /// and PCR 4 / 11 (/ 14) measurements while keeping PCR 8 & 9 all-zero.
    pub fn cold_boot_guardian_uki(
        &mut self,
        tpm: &mut SoftwareTpm2,
        uki: &GuardianUki,
        external_load_options: Option<&str>,
        disable_stub_bootnext_clear: bool,
        expected_slot: Option<&str>,
    ) -> Result<GuardianBootInfo, SecureBootError> {
        let t0 = Instant::now();
        tpm.startup_clear();

        if !self.non_clearing_bootnext_quirk {
            self.boot_next = None;
        }
        self.uefi_wdt_seconds = 60;

        self.measure_platform_early(tpm)
            .map_err(|e| SecureBootError::UntrustedSigner(e.to_string()))?;
        self.verify_uki_secure_boot(uki)?;

        let auth_dig = uki.authenticode_digest();
        if self.profile == SecureBootProfile::ProfileB {
            tpm.pcr_extend(4, &self.shim_digest)
                .map_err(|e| SecureBootError::UntrustedSigner(e.to_string()))?;
            self.measure_mok_pcr14(tpm)
                .map_err(|e| SecureBootError::UntrustedSigner(e.to_string()))?;
        }
        tpm.pcr_extend(4, &auth_dig)
            .map_err(|e| SecureBootError::UntrustedSigner(e.to_string()))?;

        // Hard-reject ANY external UEFI LoadOptions (immutable .cmdline invariant!)
        if let Some(opts) = external_load_options {
            let trimmed = opts.trim();
            if !trimmed.is_empty() {
                return Err(SecureBootError::LoadOptionsRejected(trimmed.to_owned()));
            }
        }

        // Enforce A/B slot binding (blocks silent A/B slot swaps, BYP5-01B)
        if let Some(exp_slot) = expected_slot {
            if !uki.slot.eq_ignore_ascii_case(exp_slot) {
                return Err(SecureBootError::AbSlotMismatch {
                    expected: exp_slot.to_ascii_lowercase(),
                    actual: uki.slot.to_ascii_lowercase(),
                });
            }
        }

        // Enforce immutable .cmdline contains zero forbidden debug/shell tokens
        let bad_tokens = find_forbidden_cmdline_tokens(&uki.cmdline);
        if let Some(first_bad) = bad_tokens.first() {
            return Err(SecureBootError::ForbiddenCmdlineToken(first_bad.clone()));
        }

        // Defensive stub-level BootNext clear BEFORE ExitBootServices()
        let stub_cleared = if disable_stub_bootnext_clear {
            false
        } else {
            self.clear_boot_next()
        };

        // Measure UKI sections into PCR 11
        for sec_dig in uki.section_digests() {
            tpm.pcr_extend(11, &sec_dig)
                .map_err(|e| SecureBootError::UntrustedSigner(e.to_string()))?;
        }

        let stub_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
        Ok(GuardianBootInfo {
            booted_target: "guardian_uki".to_owned(),
            profile: self.profile.short_name().to_owned(),
            uki_svn: uki.svn,
            uefi_wdt_armed_s: self.uefi_wdt_seconds,
            stub_cleared_bootnext: stub_cleared,
            boot_next_after_stub: self.boot_next.clone(),
            stub_latency_ms: stub_ms,
        })
    }

    /// Simulate a compromised live OS invoking `kexec` into a genuine UKI WITHOUT
    /// cold-resetting the TPM (PCRs 4, 8, 9 remain polluted!).
    pub fn simulate_kexec_pivot(
        &self,
        tpm: &mut SoftwareTpm2,
        uki: &GuardianUki,
    ) -> Result<(), TpmError> {
        for sec_dig in uki.section_digests() {
            tpm.pcr_extend(11, &sec_dig)?;
        }
        Ok(())
    }
}

// =============================================================================
// 3-Tier Zero-Brick Watchdog Controller
// =============================================================================

/// Implements HearthBoot's 3-Tier Zero-Brick Watchdog Architecture:
/// - Tier 1: UEFI Boot Services WDT (60s)
/// - Tier 2: Linux HW WDT (`iTCO_wdt`, 90s, NOWAYOUT) fed only on forward progress
/// - Tier 3: Global `CLOCK_BOOTTIME` ceiling (900s unattended; paused interactively)
#[derive(Debug, Clone)]
pub struct ZeroBrickWatchdogController {
    pub hw_wdt_available: bool,
    pub hw_wdt_driver: String,
    pub tier1_timeout_s: f64,
    pub tier2_timeout_s: f64,
    pub tier3_timeout_s: f64,
    pub boot_time_s: f64,
    pub last_progress_counter: u64,
    pub last_hw_pet_s: f64,
    pub interactive_paused: bool,
    pub unattended_elapsed_s: f64,
    pub tier2_armed: bool,
    pub warnings: Vec<String>,
    pub events: Vec<WatchdogEvent>,
}

impl ZeroBrickWatchdogController {
    /// Construct a new 3-Tier watchdog controller.
    #[must_use]
    pub fn new(
        hw_wdt_available: bool,
        hw_wdt_driver: &str,
        tier2_timeout_s: f64,
        tier3_timeout_s: f64,
    ) -> Self {
        Self {
            hw_wdt_available,
            hw_wdt_driver: if hw_wdt_available {
                hw_wdt_driver.to_owned()
            } else {
                "none".to_owned()
            },
            tier1_timeout_s: 60.0,
            tier2_timeout_s,
            tier3_timeout_s,
            boot_time_s: 0.0,
            last_progress_counter: 0,
            last_hw_pet_s: 0.0,
            interactive_paused: false,
            unattended_elapsed_s: 0.0,
            tier2_armed: false,
            warnings: Vec::new(),
            events: Vec::new(),
        }
    }

    /// Default configuration (`iTCO_wdt`, 90s Tier-2, 900s Tier-3).
    #[must_use]
    pub fn default_hw() -> Self {
        Self::new(true, "iTCO_wdt", 90.0, 900.0)
    }

    /// Arm Tier-2 HW watchdog (or record soft fallback when HW WDT is unavailable).
    pub fn arm_tier2_hw_wdt(&mut self) -> WatchdogArmInfo {
        self.tier2_armed = true;
        self.last_hw_pet_s = self.boot_time_s;
        if !self.hw_wdt_available {
            self.warnings.push("wdt_unavailable".to_owned());
            WatchdogArmInfo {
                hw_wdt_available: false,
                driver: "none".to_owned(),
                timeout_s: None,
                nowayout: None,
                fallback: Some("panic=5+oops=panic+CLOCK_BOOTTIME+nmi_watchdog".to_owned()),
                warning: Some("wdt_unavailable".to_owned()),
            }
        } else {
            WatchdogArmInfo {
                hw_wdt_available: true,
                driver: self.hw_wdt_driver.clone(),
                timeout_s: Some(self.tier2_timeout_s),
                nowayout: Some(true),
                fallback: None,
                warning: None,
            }
        }
    }

    /// Feed Tier-2 HW WDT strictly when `progress_counter` advances monotonically.
    pub fn report_progress(&mut self, progress_counter: u64) -> bool {
        if progress_counter > self.last_progress_counter {
            self.last_progress_counter = progress_counter;
            self.last_hw_pet_s = self.boot_time_s;
            true
        } else {
            false
        }
    }

    /// Advance monotonic `CLOCK_BOOTTIME` and trigger clean reset to `BootOrder[0]` if starved.
    pub fn advance_clock(
        &mut self,
        delta_s: f64,
        progress_counter: Option<u64>,
        firmware: &mut UefiFirmware,
        tpm: &mut SoftwareTpm2,
    ) -> Result<Option<WatchdogEvent>, TpmError> {
        if delta_s < 0.0 {
            return Err(TpmError::CryptoError(
                "CLOCK_BOOTTIME delta must be non-negative".to_owned(),
            ));
        }
        self.boot_time_s += delta_s;
        if !self.interactive_paused {
            self.unattended_elapsed_s += delta_s;
        }
        if let Some(ctr) = progress_counter {
            self.report_progress(ctr);
        }

        let since_pet = self.boot_time_s - self.last_hw_pet_s;
        if self.tier2_armed && since_pet >= self.tier2_timeout_s && !self.interactive_paused {
            let next_target = firmware
                .boot_next
                .clone()
                .unwrap_or_else(|| firmware.primary_boot_order_target());
            firmware.cold_boot_normal_os(tpm, "root=/dev/nvme0n1p2 quiet")?;
            let ev = WatchdogEvent {
                tier: if self.hw_wdt_available {
                    "TIER2_HW_WDT".to_owned()
                } else {
                    "TIER2_SOFT_PANIC_FALLBACK".to_owned()
                },
                reason: format!(
                    "Supervisor/worker deadlock: no forward progress for {since_pet:.1}s (>= {:.1}s)",
                    self.tier2_timeout_s
                ),
                elapsed_s: (since_pet * 1000.0).round() / 1000.0,
                reset_triggered: true,
                next_boot_target: next_target,
            };
            self.events.push(ev.clone());
            return Ok(Some(ev));
        }

        if !self.interactive_paused && self.unattended_elapsed_s >= self.tier3_timeout_s {
            let next_target = firmware
                .boot_next
                .clone()
                .unwrap_or_else(|| firmware.primary_boot_order_target());
            firmware.cold_boot_normal_os(tpm, "root=/dev/nvme0n1p2 quiet")?;
            let ev = WatchdogEvent {
                tier: "TIER3_CLOCK_BOOTTIME".to_owned(),
                reason: format!(
                    "INCOMPLETE_GAP: global wall-clock ceiling {:.1}s reached",
                    self.tier3_timeout_s
                ),
                elapsed_s: (self.unattended_elapsed_s * 1000.0).round() / 1000.0,
                reset_triggered: true,
                next_boot_target: next_target,
            };
            self.events.push(ev.clone());
            return Ok(Some(ev));
        }

        Ok(None)
    }
}

// =============================================================================
// Enrollment & HearthBoot Pre-OS Supervisor State Machine
// =============================================================================

/// Local zero-cloud enrollment state persisted across reboots.
#[derive(Debug, Clone)]
pub struct EnrollmentState {
    pub profile: SecureBootProfile,
    pub platform_pcr_indices: Vec<u8>,
    pub enrolled_platform_pcrs: BTreeMap<u8, Digest32>,
    pub guardian_policy_digest: Digest32,
    pub policy_authority_pub: Digest32,
    pub guardian_ak_pub: Digest32,
    pub sealed_canary_blob: SealedCanaryBlob,
    pub user_k_hotp: Zeroizing<Digest32>,
    pub user_k_totp: Zeroizing<Digest32>,
    pub initial_min_ver: u64,
    pub last_observed_rtc_unix: i64,
}

impl Drop for EnrollmentState {
    fn drop(&mut self) {
        self.user_k_hotp.zeroize();
        self.user_k_totp.zeroize();
    }
}

/// Perform local zero-cloud HearthBoot enrollment with CSPRNG-generated `ProofSeed`.
pub fn enroll_hearthboot(
    tpm: &mut SoftwareTpm2,
    firmware: &mut UefiFirmware,
    policy_authority_key: &SigningKey,
    initial_uki: &GuardianUki,
    personal_canary_phrase: &str,
) -> Result<(EnrollmentState, Zeroizing<Digest32>), TpmError> {
    enroll_hearthboot_with_seed(
        tpm,
        firmware,
        policy_authority_key,
        initial_uki,
        personal_canary_phrase,
        None,
    )
}

/// Perform local HearthBoot enrollment, optionally seeding `ProofSeed` deterministically
/// (used when validating `hearthboot-h1-scenario-v1` fixtures against expected HOTP codes).
pub fn enroll_hearthboot_with_seed(
    tpm: &mut SoftwareTpm2,
    firmware: &mut UefiFirmware,
    policy_authority_key: &SigningKey,
    initial_uki: &GuardianUki,
    personal_canary_phrase: &str,
    proof_seed_override: Option<Digest32>,
) -> Result<(EnrollmentState, Zeroizing<Digest32>), TpmError> {
    firmware
        .cold_boot_guardian_uki(tpm, initial_uki, None, false, None)
        .map_err(|e| TpmError::CryptoError(format!("enrollment boot failed: {e}")))?;

    let platform_indices = firmware.profile.platform_pcr_indices();
    let enrolled_pcrs = tpm.pcr_read(&platform_indices)?;
    let authority_pub = policy_authority_key.verifying_key().to_bytes();

    let guardian_policy = compute_guardian_policy_digest(
        &authority_pub,
        &enrolled_pcrs,
        &platform_indices,
        POLICY_REF_DEFAULT,
    )?;

    tpm.define_nv_counter(NV_MIN_VER_INDEX, initial_uki.svn, Some(guardian_policy));
    tpm.define_nv_counter(NV_SCAN_EPOCH_INDEX, 0, Some(guardian_policy));

    let raw_seed_arr = match proof_seed_override {
        Some(seed) => seed,
        None => {
            let rnd = tpm.get_random(32)?;
            let mut arr = [0u8; 32];
            for (dst, src) in arr.iter_mut().zip(rnd.iter()) {
                *dst = *src;
            }
            arr
        }
    };
    let mut proof_seed = Zeroizing::new(raw_seed_arr);
    // Keep a separate zeroizing copy solely for test bus-leak assertions.
    let audit_seed_copy = Zeroizing::new(*proof_seed);

    // Mandatory object-level TPMA_SESSION_ENCRYPT = true on ProofSeed!
    tpm.seal_data(PROOF_SEED_HANDLE, proof_seed.as_slice(), guardian_policy, true);
    let ak_pub = tpm.create_restricted_ak(GUARDIAN_AK_HANDLE, guardian_policy)?;
    let sealed_canary = seal_personal_canary(proof_seed.as_slice(), personal_canary_phrase)?;

    let k_hotp_vec = hkdf_sha256_domain(proof_seed.as_slice(), POLICY_REF_DEFAULT, b"epoch-hotp", 32)?;
    let k_totp_vec = hkdf_sha256_domain(proof_seed.as_slice(), POLICY_REF_DEFAULT, b"rtc-totp", 32)?;
    let mut user_k_hotp = Zeroizing::new([0u8; 32]);
    let mut user_k_totp = Zeroizing::new([0u8; 32]);
    for (dst, src) in user_k_hotp.iter_mut().zip(k_hotp_vec.iter()) {
        *dst = *src;
    }
    for (dst, src) in user_k_totp.iter_mut().zip(k_totp_vec.iter()) {
        *dst = *src;
    }

    proof_seed.zeroize();

    Ok((
        EnrollmentState {
            profile: firmware.profile,
            platform_pcr_indices: platform_indices,
            enrolled_platform_pcrs: enrolled_pcrs,
            guardian_policy_digest: guardian_policy,
            policy_authority_pub: authority_pub,
            guardian_ak_pub: ak_pub,
            sealed_canary_blob: sealed_canary,
            user_k_hotp,
            user_k_totp,
            initial_min_ver: initial_uki.svn,
            last_observed_rtc_unix: firmware.hardware_rtc_unix,
        },
        audit_seed_copy,
    ))
}

const FIRMWARE_DRIFT_BANNER: &str = "\
======================================================================\n\
  [CRITICAL] TPM_FIRMWARE_PCR_DRIFT_ESCALATE\n\
  Platform firmware / OpROM / Secure Boot PCRs changed unexpectedly!\n\
  DO NOT ENTER YOUR LUKS PASSPHRASE ON THIS MACHINE.\n\
  Power off immediately and inspect using external write-protected\n\
  recovery media on SEPARATE TRUSTED HARDWARE.\n\
======================================================================";

const PCRSIG_ESCALATION_BANNER: &str = "\
======================================================================\n\
  [CRITICAL] TPM_PCRSIG_CORRUPT_FAIL_CLOSED\n\
  Guardian UKI .pcrsig policy authorization failed cryptographic check!\n\
  DO NOT ENTER YOUR LUKS PASSPHRASE ON THIS MACHINE.\n\
  Power off immediately and inspect using external write-protected\n\
  recovery media on SEPARATE TRUSTED HARDWARE.\n\
======================================================================";

struct DeniedSpec<'a> {
    profile: SecureBootProfile,
    phase: &'a str,
    code: &'a str,
    summary: String,
    uki_svn: Option<u64>,
    nv_min_ver: Option<u64>,
    banner: Option<String>,
    latency_ms: f64,
}

struct Phase0ProofOutput {
    epoch: u64,
    epoch_hotp: String,
    rtc_totp: String,
    personal_canary: String,
    identicon: Vec<String>,
    sas_words: [String; 3],
    boot_nonce: Digest32,
    eph_key: SigningKey,
    quote_bundle: QuoteBundle,
}

/// HearthBoot Pre-OS Supervisor State Machine:
/// Phase 0 (Pre-Disk-Touch) -> PCR 11 Hardware Latch -> Phase 1 (Disk Inspect) -> Phase 2 (Finalize).
pub struct HearthBootSupervisor {
    pub phase: String,
    tpm_closed: bool,
    ephemeral_key: Option<SigningKey>,
    phase0_quote: Option<QuoteBundle>,
    epoch: Option<u64>,
    boot_nonce: Option<Digest32>,
    pub proof_seed_zeroized: bool,
}

impl Default for HearthBootSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl HearthBootSupervisor {
    /// Create a fresh supervisor in `INIT` state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            phase: "INIT".to_owned(),
            tpm_closed: false,
            ephemeral_key: None,
            phase0_quote: None,
            epoch: None,
            boot_nonce: None,
            proof_seed_zeroized: false,
        }
    }

    /// Whether the Phase-0 PCR 11 latch has sealed off the TPM handle.
    #[must_use]
    pub const fn is_tpm_closed(&self) -> bool {
        self.tpm_closed
    }

    fn check_platform_firmware_drift(
        &self,
        tpm: &SoftwareTpm2,
        enrollment: &EnrollmentState,
    ) -> Result<Vec<DriftedPcr>, TpmError> {
        let check_pcrs: Vec<u8> = match enrollment.profile {
            SecureBootProfile::ProfileA => vec![0, 2, 7],
            SecureBootProfile::ProfileB => vec![0, 2, 7, 14],
            SecureBootProfile::MeasuredNoSecureBoot => vec![0, 2],
        };
        let current = tpm.pcr_read(&check_pcrs)?;
        let mut drifted = Vec::new();
        for idx in check_pcrs {
            if let (Some(expected), Some(actual)) = (
                enrollment.enrolled_platform_pcrs.get(&idx),
                current.get(&idx),
            ) {
                if !ct_eq(actual, expected) {
                    drifted.push(DriftedPcr {
                        pcr: idx,
                        expected_hex: hex::encode(expected),
                        actual_hex: hex::encode(actual),
                    });
                }
            }
        }
        Ok(drifted)
    }

    fn parse_and_validate_pcrsig(uki: &GuardianUki) -> Result<PcrsigDocument, TpmError> {
        let doc: PcrsigDocument = serde_json::from_slice(&uki.pcrsig_json).map_err(|e| {
            TpmError::PolicyAuthorizeFailed(format!("PCRSIG_CORRUPT_OR_INVALID: JSON parse ({e})"))
        })?;
        if doc.schema != "hearthboot-pcrsig-v1" {
            return Err(TpmError::PolicyAuthorizeFailed(
                "PCRSIG_CORRUPT_OR_INVALID: invalid schema".to_owned(),
            ));
        }
        if doc.uki_svn != uki.svn {
            return Err(TpmError::PolicyAuthorizeFailed(
                "PCRSIG_CORRUPT_OR_INVALID: UKI SVN mismatch".to_owned(),
            ));
        }
        Ok(doc)
    }

    fn build_denied_outcome(spec: DeniedSpec<'_>) -> Phase0Outcome {
        Phase0Outcome {
            status: Phase0Status::Denied,
            phase: spec.phase.to_owned(),
            code: Some(spec.code.to_owned()),
            summary: Some(spec.summary),
            profile: spec.profile.short_name().to_owned(),
            uki_svn: spec.uki_svn,
            nv_min_ver: spec.nv_min_ver,
            scan_epoch: None,
            epoch_hotp: None,
            rtc_totp: None,
            hardware_rtc_unix: None,
            prior_observed_rtc_unix: None,
            rtc_regression_detected: false,
            personal_canary: None,
            identicon_5x5: None,
            sas_words: None,
            boot_nonce_hex: None,
            ephemeral_pub_hex: None,
            phase0_quote: None,
            pcr11_post_latch_hex: None,
            proof_seed_zeroized: true,
            phase0_cleared_bootnext: false,
            boot_next_current: None,
            watchdog: None,
            phase0_latency_ms: spec.latency_ms,
            luks_prompt_allowed: false,
            escalation_banner: spec.banner,
            silent_bypass: false,
            drifted_pcrs: Vec::new(),
        }
    }

    /// Execute Guardian Phase 0 strictly BEFORE inspecting any target disk byte.
    #[allow(clippy::too_many_arguments)]
    pub fn run_phase0(
        &mut self,
        tpm: &mut SoftwareTpm2,
        firmware: &mut UefiFirmware,
        enrollment: &mut EnrollmentState,
        watchdog: &mut ZeroBrickWatchdogController,
        uki: &GuardianUki,
        require_encrypted_unseal: bool,
        upgrade_nv_min_ver: bool,
    ) -> Phase0Outcome {
        let t0 = Instant::now();
        self.phase = "PHASE0_STARTING".to_owned();
        let elapsed_ms = || (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;

        // 1. Phase-0 defensive BootNext clear (layer 2 after stub clear)
        let phase0_cleared_bootnext = firmware.clear_boot_next();

        // 2. Arm Tier-2 HW watchdog
        let wdt_info = watchdog.arm_tier2_hw_wdt();

        // 3. Check PCR 0/2/7 (/14) firmware drift — fail-closed with external-hardware banner!
        match self.check_platform_firmware_drift(tpm, enrollment) {
            Ok(drifted) if !drifted.is_empty() => {
                self.phase = "ESCALATED_FIRMWARE_DRIFT".to_owned();
                return Phase0Outcome {
                    status: Phase0Status::Escalate,
                    phase: self.phase.clone(),
                    code: Some("TPM_FIRMWARE_PCR_DRIFT_ESCALATE".to_owned()),
                    summary: Some(
                        "Platform firmware / OpROM / Secure Boot PCRs drifted unexpectedly"
                            .to_owned(),
                    ),
                    profile: enrollment.profile.short_name().to_owned(),
                    uki_svn: Some(uki.svn),
                    nv_min_ver: tpm.nv_peek(NV_MIN_VER_INDEX).ok(),
                    scan_epoch: None,
                    epoch_hotp: None,
                    rtc_totp: None,
                    hardware_rtc_unix: Some(firmware.hardware_rtc_unix),
                    prior_observed_rtc_unix: Some(enrollment.last_observed_rtc_unix),
                    rtc_regression_detected: false,
                    personal_canary: None,
                    identicon_5x5: None,
                    sas_words: None,
                    boot_nonce_hex: None,
                    ephemeral_pub_hex: None,
                    phase0_quote: None,
                    pcr11_post_latch_hex: None,
                    proof_seed_zeroized: true,
                    phase0_cleared_bootnext,
                    boot_next_current: firmware.boot_next.clone(),
                    watchdog: Some(wdt_info),
                    phase0_latency_ms: elapsed_ms(),
                    luks_prompt_allowed: false,
                    escalation_banner: Some(FIRMWARE_DRIFT_BANNER.to_owned()),
                    silent_bypass: false,
                    drifted_pcrs: drifted,
                };
            }
            Err(err) => {
                self.phase = "PHASE0_FAILED".to_owned();
                return Self::build_denied_outcome(DeniedSpec {
                    profile: enrollment.profile,
                    phase: &self.phase,
                    code: err.code(),
                    summary: err.to_string(),
                    uki_svn: Some(uki.svn),
                    nv_min_ver: tpm.nv_peek(NV_MIN_VER_INDEX).ok(),
                    banner: None,
                    latency_ms: elapsed_ms(),
                });
            }
            _ => {}
        }

        // 4. Validate PCR 8 == 0 and PCR 9 == 0 (anti-GRUB / anti-kexec fast check)
        if let (Ok(pcr8), Ok(pcr9)) = (tpm.pcr_value(8), tpm.pcr_value(9)) {
            if !ct_eq(&pcr8, &ZERO_PCR) || !ct_eq(&pcr9, &ZERO_PCR) {
                self.phase = "PHASE0_FAILED".to_owned();
                return Self::build_denied_outcome(DeniedSpec {
                    profile: enrollment.profile,
                    phase: &self.phase,
                    code: "TPM_PCR89_NONZERO_KEXEC_OR_GRUB",
                    summary: "PCR 8/9 non-zero: refusing unseal (possible kexec hijack or GRUB intermediary)".to_owned(),
                    uki_svn: Some(uki.svn),
                    nv_min_ver: tpm.nv_peek(NV_MIN_VER_INDEX).ok(),
                    banner: None,
                    latency_ms: elapsed_ms(),
                });
            }
        }

        // 5. Parse & validate .pcrsig
        let pcrsig = match Self::parse_and_validate_pcrsig(uki) {
            Ok(doc) => doc,
            Err(err) => {
                self.phase = "PHASE0_FAILED".to_owned();
                return Self::build_denied_outcome(DeniedSpec {
                    profile: enrollment.profile,
                    phase: &self.phase,
                    code: "TPM_PCRSIG_CORRUPT_FAIL_CLOSED",
                    summary: err.to_string(),
                    uki_svn: Some(uki.svn),
                    nv_min_ver: tpm.nv_peek(NV_MIN_VER_INDEX).ok(),
                    banner: Some(PCRSIG_ESCALATION_BANNER.to_owned()),
                    latency_ms: elapsed_ms(),
                });
            }
        };

        // 6. Start SRK-salted encrypted policy session
        let (session_handle, host_session_key) =
            match tpm.start_auth_session(SRK_HANDLE, require_encrypted_unseal, None) {
                Ok(pair) => pair,
                Err(err) => {
                    self.phase = "PHASE0_FAILED".to_owned();
                    return Self::build_denied_outcome(DeniedSpec {
                        profile: enrollment.profile,
                        phase: &self.phase,
                        code: err.code(),
                        summary: err.to_string(),
                        uki_svn: Some(uki.svn),
                        nv_min_ver: tpm.nv_peek(NV_MIN_VER_INDEX).ok(),
                        banner: None,
                        latency_ms: elapsed_ms(),
                    });
                }
            };

        let policy_result: Result<Phase0ProofOutput, TpmError> = (|| {
            let exp_pcr4 = decode_digest32(&pcrsig.expected_pcr4_hex)?;
            let exp_pcr11 = decode_digest32(&pcrsig.expected_pcr11_hex)?;
            let approved_sub = decode_digest32(&pcrsig.approved_subpolicy_hex)?;
            let pcrsig_sig = hex::decode(&pcrsig.signature_hex).map_err(|e| {
                TpmError::PolicyAuthorizeFailed(format!("invalid signature hex: {e}"))
            })?;

            // SubPolicy_V: PolicyPCR({4,11}) + PolicyNV(NV_MIN_VER <= UKI_SVN)
            let mut pcr411 = BTreeMap::new();
            pcr411.insert(4u8, exp_pcr4);
            pcr411.insert(11u8, exp_pcr11);
            let exp_comp_4_11 = compute_pcr_composite(&pcr411, &[4, 11])?;
            tpm.policy_pcr(session_handle, &[4, 11], Some(&exp_comp_4_11))?;
            tpm.policy_nv(
                session_handle,
                NV_MIN_VER_INDEX,
                uki.svn,
                PolicyNvOp::UnsignedLe,
            )?;

            // PolicyAuthorize collapses SubPolicy_V to invariant authority anchor
            tpm.policy_authorize(
                session_handle,
                &approved_sub,
                pcrsig.policy_ref.as_bytes(),
                &enrollment.policy_authority_pub,
                &pcrsig_sig,
                PolicyAuthorizeAlg::Ed25519Sha256,
                None,
            )?;

            // Bind enrolled platform PCRs {0, 2, 7, 8, 9 [, 14]}
            let plat_comp = compute_pcr_composite(
                &enrollment.enrolled_platform_pcrs,
                &enrollment.platform_pcr_indices,
            )?;
            tpm.policy_pcr(
                session_handle,
                &enrollment.platform_pcr_indices,
                Some(&plat_comp),
            )?;

            // 7. Salted Encrypted Unseal of ProofSeed
            let unseal_env = tpm.unseal(PROOF_SEED_HANDLE, session_handle, true)?;
            let mut aad = Vec::with_capacity(8);
            aad.extend_from_slice(&PROOF_SEED_HANDLE.to_be_bytes());
            aad.extend_from_slice(&session_handle.to_be_bytes());
            let mut proof_seed_buf = aead_decrypt(
                host_session_key.as_slice(),
                &unseal_env.nonce,
                &unseal_env.ciphertext,
                &unseal_env.tag,
                &aad,
            )?;

            // 8. Optional atomic anti-rollback ratchet on verified UKI upgrade
            if upgrade_nv_min_ver {
                while tpm.nv_read(NV_MIN_VER_INDEX)? < uki.svn {
                    tpm.nv_increment(NV_MIN_VER_INDEX, Some(session_handle), false)?;
                }
            }

            // 9. Increment hardware monotonic NV_SCAN_EPOCH
            let epoch = tpm.nv_increment(NV_SCAN_EPOCH_INDEX, Some(session_handle), false)?;

            // 10. Derive local anti-spoofing proofs from ProofSeed
            let k_hotp = hkdf_sha256_domain(
                proof_seed_buf.as_slice(),
                POLICY_REF_DEFAULT,
                b"epoch-hotp",
                32,
            )?;
            let k_totp = hkdf_sha256_domain(
                proof_seed_buf.as_slice(),
                POLICY_REF_DEFAULT,
                b"rtc-totp",
                32,
            )?;
            let epoch_hotp = compute_rfc4226_hotp(k_hotp.as_slice(), epoch, 6);
            let rtc_totp =
                compute_rfc6238_totp(k_totp.as_slice(), firmware.hardware_rtc_unix, 30, 6);
            let personal_canary =
                unseal_personal_canary(proof_seed_buf.as_slice(), &enrollment.sealed_canary_blob)?;

            let tpm_rnd = tpm.get_random(32)?;
            let host_rnd = csprng_32()?;
            let mut boot_nonce = [0u8; 32];
            for ((dst, a), b) in boot_nonce
                .iter_mut()
                .zip(tpm_rnd.iter())
                .zip(host_rnd.iter())
            {
                *dst = a ^ b;
            }

            let mut sas_salt = Vec::with_capacity(40);
            sas_salt.extend_from_slice(&epoch.to_be_bytes());
            sas_salt.extend_from_slice(&boot_nonce);
            let sas_seed = hkdf_sha256(proof_seed_buf.as_slice(), &sas_salt, b"sas-identicon", 32)?;
            let identicon = render_identicon_5x5(sas_seed.as_slice());
            let sas_words = derive_sas_words(sas_seed.as_slice());

            // 11. Explicitly zeroize ProofSeed BEFORE Phase 1 / LUKS prompt!
            proof_seed_buf.zeroize();
            if proof_seed_buf.iter().any(|&b| b != 0) {
                return Err(TpmError::CryptoError(
                    "ProofSeed zeroization verification failed".to_owned(),
                ));
            }
            self.proof_seed_zeroized = true;

            // 12. Generate ephemeral session keypair & hardware TPM2_Quote(GuardianAK)
            let eph_key = ed25519_generate()?;
            let eph_pub = eph_key.verifying_key().to_bytes();
            let mut qd_in = Vec::with_capacity(21 + 8 + 32 + 32);
            qd_in.extend_from_slice(b"HearthBoot-Session-v1");
            qd_in.extend_from_slice(&epoch.to_be_bytes());
            qd_in.extend_from_slice(&boot_nonce);
            qd_in.extend_from_slice(&eph_pub);
            let qualifying_data = sha256_bytes(&qd_in);

            let mut quote_pcrs = enrollment.platform_pcr_indices.clone();
            quote_pcrs.push(4);
            quote_pcrs.push(11);
            let quote_bundle = tpm.quote(
                GUARDIAN_AK_HANDLE,
                session_handle,
                &qualifying_data,
                &quote_pcrs,
            )?;

            Ok(Phase0ProofOutput {
                epoch,
                epoch_hotp,
                rtc_totp,
                personal_canary,
                identicon,
                sas_words,
                boot_nonce,
                eph_key,
                quote_bundle,
            })
        })();

        // Always flush and zeroize policy session!
        tpm.flush_session(session_handle);

        let Phase0ProofOutput {
            epoch,
            epoch_hotp,
            rtc_totp,
            personal_canary,
            identicon,
            sas_words,
            boot_nonce,
            eph_key,
            quote_bundle,
        } = match policy_result {
            Ok(v) => v,
            Err(TpmError::PolicyNvDenied {
                nv_value,
                operand_b,
                ..
            }) => {
                self.phase = "PHASE0_FAILED".to_owned();
                return Self::build_denied_outcome(DeniedSpec {
                    profile: enrollment.profile,
                    phase: &self.phase,
                    code: "TPM_ROLLBACK_DENIED_POLICY_NV",
                    summary: format!(
                        "TPM2_PolicyNV anti-rollback violation: NV_MIN_VER ({nv_value}) > UKI_SVN ({operand_b})"
                    ),
                    uki_svn: Some(operand_b),
                    nv_min_ver: Some(nv_value),
                    banner: None,
                    latency_ms: elapsed_ms(),
                });
            }
            Err(TpmError::PolicyAuthorizeFailed(msg)) => {
                self.phase = "PHASE0_FAILED".to_owned();
                return Self::build_denied_outcome(DeniedSpec {
                    profile: enrollment.profile,
                    phase: &self.phase,
                    code: "TPM_PCRSIG_CORRUPT_FAIL_CLOSED",
                    summary: msg,
                    uki_svn: Some(uki.svn),
                    nv_min_ver: tpm.nv_peek(NV_MIN_VER_INDEX).ok(),
                    banner: Some(PCRSIG_ESCALATION_BANNER.to_owned()),
                    latency_ms: elapsed_ms(),
                });
            }
            Err(err) => {
                self.phase = "PHASE0_FAILED".to_owned();
                return Self::build_denied_outcome(DeniedSpec {
                    profile: enrollment.profile,
                    phase: &self.phase,
                    code: err.code(),
                    summary: err.to_string(),
                    uki_svn: Some(uki.svn),
                    nv_min_ver: tpm.nv_peek(NV_MIN_VER_INDEX).ok(),
                    banner: None,
                    latency_ms: elapsed_ms(),
                });
            }
        };

        // 13. IRREVERSIBLE PHASE-0 PCR 11 HARDWARE LATCH (BEFORE TOUCHING ANY DISK BYTE!)
        let latch_dig = phase0_latch_digest();
        let pcr11_post_latch = match tpm.pcr_extend(11, &latch_dig) {
            Ok(d) => d,
            Err(err) => {
                self.phase = "PHASE0_FAILED".to_owned();
                return Self::build_denied_outcome(DeniedSpec {
                    profile: enrollment.profile,
                    phase: &self.phase,
                    code: err.code(),
                    summary: err.to_string(),
                    uki_svn: Some(uki.svn),
                    nv_min_ver: tpm.nv_peek(NV_MIN_VER_INDEX).ok(),
                    banner: None,
                    latency_ms: elapsed_ms(),
                });
            }
        };

        let eph_pub_hex = hex::encode(eph_key.verifying_key().to_bytes());
        self.ephemeral_key = Some(eph_key);
        self.phase0_quote = Some(quote_bundle.clone());
        self.epoch = Some(epoch);
        self.boot_nonce = Some(boot_nonce);
        self.tpm_closed = true;
        self.phase = "PHASE1_DISK_INSPECT_LATCHED".to_owned();

        // Explicit RTC rollback regression telemetry (non-blocking: monotonic NV_SCAN_EPOCH HOTP defeats replay!)
        let current_rtc = firmware.hardware_rtc_unix;
        let prior_rtc = enrollment.last_observed_rtc_unix;
        let rtc_regression_detected = prior_rtc > 0 && current_rtc < prior_rtc;
        if current_rtc > prior_rtc {
            enrollment.last_observed_rtc_unix = current_rtc;
        }

        Phase0Outcome {
            status: Phase0Status::AttestedAndLatched,
            phase: self.phase.clone(),
            code: None,
            summary: None,
            profile: enrollment.profile.short_name().to_owned(),
            uki_svn: Some(uki.svn),
            nv_min_ver: tpm.nv_peek(NV_MIN_VER_INDEX).ok(),
            scan_epoch: Some(epoch),
            epoch_hotp: Some(epoch_hotp),
            rtc_totp: Some(rtc_totp),
            hardware_rtc_unix: Some(current_rtc),
            prior_observed_rtc_unix: Some(prior_rtc),
            rtc_regression_detected,
            personal_canary: Some(personal_canary),
            identicon_5x5: Some(identicon),
            sas_words: Some(sas_words),
            boot_nonce_hex: Some(hex::encode(boot_nonce)),
            ephemeral_pub_hex: Some(eph_pub_hex),
            phase0_quote: Some(quote_bundle),
            pcr11_post_latch_hex: Some(hex::encode(pcr11_post_latch)),
            proof_seed_zeroized: self.proof_seed_zeroized,
            phase0_cleared_bootnext,
            boot_next_current: firmware.boot_next.clone(),
            watchdog: Some(wdt_info),
            phase0_latency_ms: elapsed_ms(),
            luks_prompt_allowed: true,
            escalation_banner: None,
            silent_bypass: false,
            drifted_pcrs: Vec::new(),
        }
    }

    /// Phase 2: Sign canonical report payload with ephemeral session key, attach Phase-0
    /// `TPM2_Quote`, drop ephemeral signing key, and enforce Critical Verdict Hold policy.
    pub fn finalize_phase2(
        &mut self,
        report_payload: &serde_json::Value,
        verdict: &str,
    ) -> Result<Phase2Bundle, TpmError> {
        if self.phase != "PHASE1_DISK_INSPECT_LATCHED" {
            return Err(TpmError::PolicyMismatch(
                "Phase 2 requires completed Phase 0 latch".to_owned(),
            ));
        }
        let eph_key = self
            .ephemeral_key
            .take()
            .ok_or_else(|| TpmError::PolicyMismatch("ephemeral session key unavailable".to_owned()))?;
        let epoch = self
            .epoch
            .ok_or_else(|| TpmError::PolicyMismatch("scan epoch unavailable".to_owned()))?;
        let boot_nonce = self
            .boot_nonce
            .ok_or_else(|| TpmError::PolicyMismatch("boot nonce unavailable".to_owned()))?;
        let phase0_quote = self
            .phase0_quote
            .clone()
            .ok_or_else(|| TpmError::PolicyMismatch("phase0 quote unavailable".to_owned()))?;

        let report_bytes = serde_json::to_vec(report_payload)
            .map_err(|e| TpmError::CryptoError(format!("report serialize error: {e}")))?;
        let report_hash = sha256_bytes(&report_bytes);
        let mut sign_msg = Vec::with_capacity(32 + 8 + 32 + verdict.len());
        sign_msg.extend_from_slice(&report_hash);
        sign_msg.extend_from_slice(&epoch.to_be_bytes());
        sign_msg.extend_from_slice(&boot_nonce);
        sign_msg.extend_from_slice(verdict.as_bytes());

        let sig = eph_key.sign(&sign_msg).to_bytes();
        let eph_pub = eph_key.verifying_key().to_bytes();
        drop(eph_key);
        self.phase = "PHASE2_FINALIZED".to_owned();

        let hold_required = verdict == "CRITICAL_COMPROMISE" || verdict == "HIGH_RISK";
        Ok(Phase2Bundle {
            schema: "hearthboot-phase2-bundle-v1".to_owned(),
            scan_epoch: epoch,
            boot_nonce_hex: hex::encode(boot_nonce),
            verdict: verdict.to_owned(),
            report_sha256: hex::encode(report_hash),
            ephemeral_pub_hex: hex::encode(eph_pub),
            ephemeral_sig_hex: hex::encode(sig),
            phase0_quote,
            critical_verdict_hold: hold_required,
            next_action: if hold_required {
                "HOLD_CONSOLE_WAIT_USER".to_owned()
            } else {
                "COLD_RESET_TO_NORMAL_OS".to_owned()
            },
        })
    }

    /// Offline verifier for a Phase-2 signed HearthBoot bundle.
    #[must_use]
    pub fn verify_phase2_bundle(
        bundle: &Phase2Bundle,
        report_payload: &serde_json::Value,
        guardian_ak_pub: &[u8],
    ) -> bool {
        let Ok(report_bytes) = serde_json::to_vec(report_payload) else {
            return false;
        };
        let report_hash = sha256_bytes(&report_bytes);
        if hex::encode(report_hash) != bundle.report_sha256 {
            return false;
        }
        let Ok(boot_nonce) = hex::decode(&bundle.boot_nonce_hex) else {
            return false;
        };
        let Ok(eph_pub) = hex::decode(&bundle.ephemeral_pub_hex) else {
            return false;
        };
        let Ok(eph_sig) = hex::decode(&bundle.ephemeral_sig_hex) else {
            return false;
        };

        // 1. Verify Phase-0 hardware TPM2_Quote bound to (epoch, boot_nonce, eph_pub)
        let mut qd_in = Vec::with_capacity(21 + 8 + boot_nonce.len() + eph_pub.len());
        qd_in.extend_from_slice(b"HearthBoot-Session-v1");
        qd_in.extend_from_slice(&bundle.scan_epoch.to_be_bytes());
        qd_in.extend_from_slice(&boot_nonce);
        qd_in.extend_from_slice(&eph_pub);
        let expected_qd = sha256_bytes(&qd_in);
        if !SoftwareTpm2::verify_quote(&bundle.phase0_quote, guardian_ak_pub, &expected_qd) {
            return false;
        }

        // 2. Verify ephemeral signature over report_hash || epoch || boot_nonce || verdict
        let mut sign_msg = Vec::with_capacity(32 + 8 + boot_nonce.len() + bundle.verdict.len());
        sign_msg.extend_from_slice(&report_hash);
        sign_msg.extend_from_slice(&bundle.scan_epoch.to_be_bytes());
        sign_msg.extend_from_slice(&boot_nonce);
        sign_msg.extend_from_slice(bundle.verdict.as_bytes());
        ed25519_verify(&eph_pub, &sign_msg, &eph_sig)
    }
}

fn decode_digest32(hex_str: &str) -> Result<Digest32, TpmError> {
    let raw = hex::decode(hex_str)
        .map_err(|e| TpmError::PolicyAuthorizeFailed(format!("invalid hex digest: {e}")))?;
    <[u8; 32]>::try_from(raw.as_slice())
        .map_err(|_| TpmError::PolicyAuthorizeFailed("expected 32-byte SHA-256 digest".to_owned()))
}

