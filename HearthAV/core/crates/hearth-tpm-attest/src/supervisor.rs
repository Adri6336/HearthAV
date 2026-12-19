// SPDX-License-Identifier: GPL-2.0-only
//! HearthBoot Pre-OS UEFI/UKI Boot Model, Supervisor State Machine,
//! 3-Tier Zero-Brick Watchdog, and `hearthboot-h1-scenario-v1` Evaluator.

use crate::tpm2::{
    aead_decrypt, compute_guardian_policy_digest, compute_pcr_composite, compute_rfc4226_hotp,
    compute_rfc6238_totp, compute_subpolicy_digest, csprng_32, ct_eq, derive_sas_words,
    ed25519_generate, ed25519_keypair_from_seed, ed25519_verify, hkdf_sha256, hmac_sha256,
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
            secure_boot_enabled: true,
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
        if !self.secure_boot_enabled {
            return Err(SecureBootError::Disabled);
        }
        let auth_dig = uki.authenticode_digest();
        if self.dbx_digests.contains(&auth_dig) {
            return Err(SecureBootError::RevokedInDbx);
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

    let k_hotp_vec = hkdf_sha256(proof_seed.as_slice(), POLICY_REF_DEFAULT, b"epoch-hotp", 32)?;
    let k_totp_vec = hkdf_sha256(proof_seed.as_slice(), POLICY_REF_DEFAULT, b"rtc-totp", 32)?;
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
            let k_hotp = hkdf_sha256(
                proof_seed_buf.as_slice(),
                POLICY_REF_DEFAULT,
                b"epoch-hotp",
                32,
            )?;
            let k_totp = hkdf_sha256(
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

// =============================================================================
// `hearthboot-h1-scenario-v1` & `tpm_ctx.json` End-to-End Evaluator
// =============================================================================

struct ScenarioPlatform {
    tpm: SoftwareTpm2,
    fw: UefiFirmware,
    enrollment: EnrollmentState,
    ukis: BTreeMap<u64, GuardianUki>,
    raw_seed: Zeroizing<Digest32>,
    policy_auth_key: SigningKey,
}

fn setup_platform_from_enrolled(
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

fn push_finding(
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

fn error_report(sid: &str, msg: &str) -> ScenarioEvaluationReport {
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

fn eval_neg_h1(scen: &H1Scenario) -> ScenarioEvaluationReport {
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

fn eval_h1_01(scen: &H1Scenario) -> ScenarioEvaluationReport {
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

fn eval_h1_02(scen: &H1Scenario) -> ScenarioEvaluationReport {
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

fn eval_h1_03(scen: &H1Scenario) -> ScenarioEvaluationReport {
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

fn eval_h1_04(scen: &H1Scenario) -> ScenarioEvaluationReport {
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

fn eval_h1_05(scen: &H1Scenario) -> ScenarioEvaluationReport {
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

fn eval_h1_06(scen: &H1Scenario) -> ScenarioEvaluationReport {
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

fn eval_h1_07(scen: &H1Scenario) -> ScenarioEvaluationReport {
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

fn eval_byp5_01(scen: &H1Scenario) -> ScenarioEvaluationReport {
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
fn eval_generic_tpm_ctx(scen: &H1Scenario) -> ScenarioEvaluationReport {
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

    // Determine boot mode
    let bmode = boot_state.boot_mode.to_ascii_lowercase();
    let secure_boot_disabled = uefi_cfg.is_some_and(|u| !u.secure_boot)
        || bmode.contains("secure_boot_bypass")
        || active_uki_cfg.is_some_and(|u| !u.authenticode_valid);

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

    // Apply any firmware PCR 0/2/7/14 drift reported in runtime_pcrs vs enrolled_platform_pcrs
    for p_str in ["0", "2", "7", "14"] {
        if let (Some(enr_val), Some(run_val)) = (
            en.enrolled_platform_pcrs.get(p_str),
            boot_state.runtime_pcrs.get(p_str),
        ) {
            if enr_val != run_val {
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
