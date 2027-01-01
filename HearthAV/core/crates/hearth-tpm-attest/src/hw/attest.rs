// SPDX-License-Identifier: GPL-2.0-only
//! Stage 0 live hardware TPM 2.0 probing and full cryptographic Phase-0 attestation.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use super::commands::{ParsedTpmsAttest, RawTpmQuote, TpmSignature};
use super::session::{
    encode_ecc_uncompressed_point, encode_rsa_spki_der, TpmAuthSession, TpmPublicKey,
};
use super::{
    HardwareTpmAttestation, HardwareTpmClient, REQUIRED_HW_PCRS, TPM_ECC_NIST_P256,
    TPM_ECC_NIST_P384, TPM_RH_OWNER, TPM_SE_POLICY,
};
use crate::tpm2::{
    compute_pcr_composite, compute_rfc4226_hotp, ct_eq, derive_sas_words, hkdf_sha256_domain,
    phase0_latch_digest, render_identicon_5x5, sha256_bytes, unseal_personal_canary,
};
use crate::types::{
    Digest32, Phase0Status, PolicyNvOp, SealedCanaryBlob, SecureBootProfile, TpmError,
    GUARDIAN_AK_HANDLE, NV_MIN_VER_INDEX, NV_SCAN_EPOCH_INDEX, PROOF_SEED_HANDLE, SRK_HANDLE,
    TPM2_GENERATED_VALUE, TPM2_ST_ATTEST_QUOTE,
};
use aws_lc_rs::signature::{
    self, EcdsaCurve, EcdsaSignatureFormat, EcdsaVerificationAlgorithm, UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::Path;

/// Enrolled hardware TPM 2.0 policy baseline used by [`attest_hardware_tpm`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareEnrollmentPolicy {
    /// Enrolled Guardian Attestation Key (AK) public key (`GUARDIAN_AK_HANDLE = 0x8100_0040`).
    pub ak_pub: TpmPublicKey,
    /// Enrolled Storage Root Key (SRK) public key (`SRK_HANDLE = 0x8100_0001`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub srk_pub: Option<TpmPublicKey>,
    /// Raw `TPMT_PUBLIC` wire bytes of the `PolicyAuthorize` signing authority key.
    pub policy_authority_pub_area: Vec<u8>,
    /// `PolicyAuthorize` domain reference label (e.g. `b"HearthBoot-v1"`).
    pub policy_ref: Vec<u8>,
    /// Active Guardian UKI Security Version Number checked via `TPM2_PolicyNV(NV_MIN_VER <= uki_svn)`.
    pub uki_svn: u64,
    /// Expected pre-latch PCR 4 digest.
    pub expected_pcr4: Digest32,
    /// Expected pre-latch PCR 11 digest.
    pub expected_pcr11_pre_latch: Digest32,
    /// Enrolled platform PCR indices (e.g. `[0, 2, 7, 8, 9]` or `[0, 2, 7, 8, 9, 14]`).
    pub platform_pcr_indices: Vec<u8>,
    /// Expected platform PCR values at boot.
    pub enrolled_platform_pcrs: BTreeMap<u8, Digest32>,
    /// Signed per-release subpolicy digest (`PolicyPCR({4,11}) -> PolicyNV(NV_MIN_VER <= uki_svn)`).
    pub approved_subpolicy: Digest32,
    /// Authority signature over `SHA256(approved_subpolicy || policy_ref)`.
    pub subpolicy_signature: TpmSignature,
    /// Expected immutable root `GuardianPolicy` digest bound to `PROOF_SEED_HANDLE`.
    pub expected_guardian_policy: Digest32,
    /// Optional AEAD-sealed personal canary blob decrypted from unsealed `ProofSeed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_canary: Option<SealedCanaryBlob>,
    /// Whether to execute the irreversible `PCR 11` hardware latch (always `true` in production).
    #[serde(default = "default_true")]
    pub latch_pcr11: bool,
    /// Optional explicit boot profile (`ProfileA`, `ProfileB`, or `MeasuredNoSecureBoot` `"C"`
    /// for OSes without UEFI Secure Boot, including Legacy BIOS and UEFI-with-SB-off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_profile: Option<SecureBootProfile>,
}

/// Mandatory firmware/boot-chain platform PCRs required across ALL profiles (A, B, and C).
pub const MANDATORY_PLATFORM_PCRS: [u8; 4] = [0, 2, 8, 9];

impl HardwareEnrollmentPolicy {
    /// Resolve the effective boot profile (explicit `boot_profile` or inferred from enrolled PCRs).
    #[must_use]
    pub fn effective_profile(&self) -> SecureBootProfile {
        if let Some(p) = self.boot_profile {
            return p;
        }
        if self.platform_pcr_indices.contains(&14) {
            SecureBootProfile::ProfileB
        } else if self.platform_pcr_indices.contains(&7) {
            SecureBootProfile::ProfileA
        } else {
            SecureBootProfile::MeasuredNoSecureBoot
        }
    }

    /// Strictly validate policy invariants before starting a TPM session or unsealing `ProofSeed`.
    ///
    /// Enforces:
    /// - `latch_pcr11 == true` (unlatched Phase-0 attestation is unconditionally forbidden),
    /// - Non-empty, duplicate-free `platform_pcr_indices`,
    /// - Rejects UKI PCRs `{4, 11}` and resettable debug/locality PCRs `>= 16`,
    /// - Requires mandatory firmware/boot-chain platform PCRs `{0, 2, 8, 9}` across all profiles,
    /// - Requires PCR `7` for `ProfileA`/`ProfileB` and PCR `14` for `ProfileB`,
    /// - Requires an enrolled baseline digest for every declared platform PCR.
    pub fn validate(&self) -> Result<(), TpmError> {
        if self.srk_pub.is_none() {
            return Err(TpmError::HardwareProtocol(
                "HardwareEnrollmentPolicy must pin srk_pub".to_string(),
            ));
        }
        if !self.latch_pcr11 {
            return Err(TpmError::HardwareProtocol(
                "HardwareEnrollmentPolicy must set latch_pcr11=true; unlatched Phase-0 ProofSeed unseal is forbidden"
                    .to_string(),
            ));
        }
        if self.platform_pcr_indices.is_empty() {
            return Err(TpmError::HardwareProtocol(
                "HardwareEnrollmentPolicy must bind at least one platform PCR".to_string(),
            ));
        }
        let mut seen = BTreeSet::new();
        for &idx in &self.platform_pcr_indices {
            if !seen.insert(idx) {
                return Err(TpmError::HardwareProtocol(format!(
                    "HardwareEnrollmentPolicy contains duplicate platform PCR {idx}"
                )));
            }
            if idx >= 16 {
                return Err(TpmError::HardwareProtocol(format!(
                    "HardwareEnrollmentPolicy forbids resettable/out-of-range platform PCR {idx}"
                )));
            }
            if idx == 4 || idx == 11 {
                return Err(TpmError::HardwareProtocol(format!(
                    "HardwareEnrollmentPolicy forbids UKI PCR {idx} inside platform_pcr_indices"
                )));
            }
            if !self.enrolled_platform_pcrs.contains_key(&idx) {
                return Err(TpmError::InvalidPcrIndex(idx));
            }
        }
        for req in MANDATORY_PLATFORM_PCRS {
            if !seen.contains(&req) {
                return Err(TpmError::HardwareProtocol(format!(
                    "HardwareEnrollmentPolicy missing mandatory platform PCR {req} (baseline {{0, 2, 8, 9}} required)"
                )));
            }
        }
        let eff = self.effective_profile();
        if eff.requires_secure_boot() && !seen.contains(&7) {
            return Err(TpmError::HardwareProtocol(format!(
                "Profile {} HardwareEnrollmentPolicy requires PCR 7 in platform_pcr_indices",
                eff.short_name()
            )));
        }
        if eff == SecureBootProfile::ProfileB && !seen.contains(&14) {
            return Err(TpmError::HardwareProtocol(
                "Profile B HardwareEnrollmentPolicy requires PCR 14 in platform_pcr_indices"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

const fn default_true() -> bool {
    true
}

/// Probe a live Linux `/dev/tpmrm0` device in Stage 0 prior to opening any target disk image.
pub fn probe_hardware_tpm(
    device_path: &Path,
    latch_pcr11: bool,
) -> Result<HardwareTpmAttestation, TpmError> {
    let mut client = HardwareTpmClient::open_device(device_path)?;
    probe_hardware_tpm_with_client(&mut client, &device_path.to_string_lossy(), latch_pcr11)
}

/// Probe any `Read + Write` TPM 2.0 transport (enables deterministic unit testing without silicon).
pub fn probe_hardware_tpm_with_client<T: Read + Write>(
    client: &mut HardwareTpmClient<T>,
    device_label: &str,
    latch_pcr11: bool,
) -> Result<HardwareTpmAttestation, TpmError> {
    let nonce = client.get_random(16)?;
    if nonce.len() != 16 {
        return Err(TpmError::HardwareProtocol(format!(
            "TPM2_GetRandom returned {} bytes, expected exactly 16",
            nonce.len()
        )));
    }
    if nonce.iter().all(|&b| b == 0) {
        return Err(TpmError::HardwareProtocol(
            "TPM2_GetRandom returned an all-zero degenerate 16-byte nonce".to_string(),
        ));
    }

    let before = client.pcr_read_sha256(&REQUIRED_HW_PCRS)?;
    for &idx in &REQUIRED_HW_PCRS {
        if !before.contains_key(&idx) {
            return Err(TpmError::HardwareProtocol(format!(
                "TPM did not return required SHA-256 PCR {idx}"
            )));
        }
    }
    let pcr11_before = before
        .get(&11)
        .copied()
        .ok_or_else(|| TpmError::HardwareProtocol("TPM did not return PCR 11".to_string()))?;

    let mut phase0_latched = false;
    let mut after = before.clone();
    if latch_pcr11 {
        let latch = phase0_latch_digest();
        client.pcr_extend_sha256(11, &latch)?;
        let reread = client.pcr_read_sha256(&[11])?;
        let pcr11_after = reread.get(&11).copied().ok_or_else(|| {
            TpmError::HardwareProtocol("TPM did not return PCR 11 after latch".to_string())
        })?;
        let mut extend_input = [0u8; 64];
        let (lo, hi) = extend_input.split_at_mut(32);
        lo.copy_from_slice(&pcr11_before);
        hi.copy_from_slice(&latch);
        let expected_pcr11_after = sha256_bytes(&extend_input);
        if !ct_eq(&pcr11_after, &expected_pcr11_after) {
            return Err(TpmError::HardwareProtocol(format!(
                "PCR 11 post-latch digest mismatch: expected {}, got {}",
                hex::encode(expected_pcr11_after),
                hex::encode(pcr11_after)
            )));
        }
        after.insert(11, pcr11_after);
        phase0_latched = true;
    }

    let pcr11_after = after.get(&11).copied().unwrap_or(pcr11_before);

    let (nv_min_ver, nv_min_ver_error) = match client.nv_read_u64(NV_MIN_VER_INDEX) {
        Ok(v) => (Some(v), None),
        Err(TpmError::HardwareResponseCode(rc)) => (
            None,
            Some(format!("NV_MIN_VER read failed: TPM_RC 0x{rc:08x}")),
        ),
        Err(other) => return Err(other),
    };
    let (nv_scan_epoch, nv_scan_epoch_error) = match client.nv_read_u64(NV_SCAN_EPOCH_INDEX) {
        Ok(v) => (Some(v), None),
        Err(TpmError::HardwareResponseCode(rc)) => (
            None,
            Some(format!("NV_SCAN_EPOCH read failed: TPM_RC 0x{rc:08x}")),
        ),
        Err(other) => return Err(other),
    };

    let mut pcr_sha256_hex = BTreeMap::new();
    for (idx, val) in after {
        pcr_sha256_hex.insert(idx, hex::encode(val));
    }

    Ok(HardwareTpmAttestation {
        device_path: device_label.to_string(),
        pcr_sha256_hex,
        pcr11_before_latch_hex: hex::encode(pcr11_before),
        pcr11_after_latch_hex: hex::encode(pcr11_after),
        phase0_latched,
        nv_min_ver,
        nv_scan_epoch,
        nv_min_ver_error,
        nv_scan_epoch_error,
        hw_nonce_hex: hex::encode(nonce),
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
    })
}

/// Cryptographically verify a `TPM2_Quote` binary `TPMS_ATTEST` + `TPMT_SIGNATURE` against
/// the enrolled Guardian AK public key, expected qualifying data, and expected SHA-256 PCR values.
pub fn verify_tpm_quote(
    raw_quote: &RawTpmQuote,
    ak_pub: &TpmPublicKey,
    expected_qualifying_data: &[u8],
    observed_pcrs: &BTreeMap<u8, Digest32>,
    pcr_indices: &[u8],
) -> Result<ParsedTpmsAttest, TpmError> {
    let parsed = &raw_quote.parsed;
    if parsed.magic != TPM2_GENERATED_VALUE || parsed.attest_type != TPM2_ST_ATTEST_QUOTE {
        return Err(TpmError::HardwareProtocol(
            "invalid TPMS_ATTEST magic or type in TPM2_Quote".to_string(),
        ));
    }
    if !ct_eq(&parsed.extra_data, expected_qualifying_data) {
        return Err(TpmError::HardwareProtocol(
            "TPM2_Quote extraData does not match fresh qualifyingData (possible replay)".to_string(),
        ));
    }

    let expected_indices: Vec<u8> = pcr_indices
        .iter()
        .copied()
        .collect::<BTreeSet<u8>>()
        .into_iter()
        .collect();
    if parsed.pcr_indices != expected_indices {
        return Err(TpmError::HardwareProtocol(format!(
            "TPM2_Quote PCR selection mismatch: expected {expected_indices:?}, got {:?}",
            parsed.pcr_indices
        )));
    }
    let expected_pcr_digest = compute_pcr_composite(observed_pcrs, &expected_indices)?;
    if !ct_eq(&parsed.pcr_digest, &expected_pcr_digest) {
        return Err(TpmError::PolicyMismatch(
            "TPM2_Quote pcrDigest does not match SHA-256 composite of observed PCRs".to_string(),
        ));
    }

    verify_tpm_signature(ak_pub, &raw_quote.quoted_bytes, &raw_quote.signature)?;
    Ok(parsed.clone())
}

/// Verify a `TPMT_SIGNATURE` over `message` against `pub_key` using `aws-lc-rs`.
fn verify_tpm_signature(
    pub_key: &TpmPublicKey,
    message: &[u8],
    sig: &TpmSignature,
) -> Result<(), TpmError> {
    match (pub_key, sig) {
        (TpmPublicKey::Rsa { exponent, modulus }, TpmSignature::RsaSsaSha256(sig_bytes)) => {
            let spki = encode_rsa_spki_der(modulus, *exponent);
            let upk = UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, spki);
            upk.verify(message, sig_bytes)
                .map_err(|_| TpmError::HardwareProtocol("AK RSASSA-SHA256 quote signature invalid".to_string()))
        }
        (TpmPublicKey::Rsa { exponent, modulus }, TpmSignature::RsaPssSha256(sig_bytes)) => {
            let spki = encode_rsa_spki_der(modulus, *exponent);
            let upk = UnparsedPublicKey::new(&signature::RSA_PSS_2048_8192_SHA256, spki);
            upk.verify(message, sig_bytes)
                .map_err(|_| TpmError::HardwareProtocol("AK RSAPSS-SHA256 quote signature invalid".to_string()))
        }
        (
            TpmPublicKey::Ecc {
                curve_id: TPM_ECC_NIST_P256,
                x,
                y,
            },
            TpmSignature::EcdsaP256Sha256 { r, s },
        ) => {
            let pt = encode_ecc_uncompressed_point(x, y, 32)?;
            let fixed = pad_ecdsa_fixed(r, s, 32)?;
            let alg = EcdsaVerificationAlgorithm::get(
                EcdsaCurve::P256,
                &aws_lc_rs::digest::SHA256,
                EcdsaSignatureFormat::Fixed,
            )
            .ok_or_else(|| TpmError::CryptoError("ECDSA P-256 verifier unavailable".to_string()))?;
            let upk = UnparsedPublicKey::new(alg, pt);
            upk.verify(message, &fixed)
                .map_err(|_| TpmError::HardwareProtocol("AK ECDSA-P256 quote signature invalid".to_string()))
        }
        (
            TpmPublicKey::Ecc {
                curve_id: TPM_ECC_NIST_P384,
                x,
                y,
            },
            TpmSignature::EcdsaP384Sha384 { r, s },
        ) => {
            let pt = encode_ecc_uncompressed_point(x, y, 48)?;
            let fixed = pad_ecdsa_fixed(r, s, 48)?;
            let alg = EcdsaVerificationAlgorithm::get(
                EcdsaCurve::P384,
                &aws_lc_rs::digest::SHA384,
                EcdsaSignatureFormat::Fixed,
            )
            .ok_or_else(|| TpmError::CryptoError("ECDSA P-384 verifier unavailable".to_string()))?;
            let upk = UnparsedPublicKey::new(alg, pt);
            upk.verify(message, &fixed)
                .map_err(|_| TpmError::HardwareProtocol("AK ECDSA-P384 quote signature invalid".to_string()))
        }
        _ => Err(TpmError::HardwareProtocol(
            "AK public key type does not match TPM2_Quote signature algorithm".to_string(),
        )),
    }
}

fn pad_ecdsa_fixed(r: &[u8], s: &[u8], coord_len: usize) -> Result<Vec<u8>, TpmError> {
    if r.len() > coord_len || s.len() > coord_len {
        return Err(TpmError::HardwareProtocol(
            "ECDSA signature component exceeds curve field size".to_string(),
        ));
    }
    let mut out = vec![0u8; coord_len * 2];
    let r_pad = coord_len.saturating_sub(r.len());
    let s_pad = coord_len.saturating_sub(s.len());
    if let Some(dst) = out.get_mut(r_pad..coord_len) {
        dst.copy_from_slice(r);
    }
    if let Some(dst) = out.get_mut(coord_len + s_pad..coord_len * 2) {
        dst.copy_from_slice(s);
    }
    Ok(out)
}

/// RAII flush guard ensuring transient handles and sessions are ALWAYS flushed via `TPM2_FlushContext`.
struct FlushGuard<'a, T: Read + Write> {
    client: &'a mut HardwareTpmClient<T>,
    handle: Option<u32>,
}

impl<'a, T: Read + Write> FlushGuard<'a, T> {
    fn new(client: &'a mut HardwareTpmClient<T>, handle: u32) -> Self {
        Self {
            client,
            handle: Some(handle),
        }
    }

    fn client(&mut self) -> &mut HardwareTpmClient<T> {
        self.client
    }

    fn flush_now(mut self) -> Result<(), TpmError> {
        if let Some(h) = self.handle.take() {
            self.client.flush_context(h)?;
        }
        Ok(())
    }
}

impl<T: Read + Write> Drop for FlushGuard<'_, T> {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            let _ = self.client.flush_context(h);
        }
    }
}

/// Execute full live Phase-0 cryptographic attestation on a Linux `/dev/tpmrm0` hardware TPM 2.0.
pub fn attest_hardware_tpm(
    device_path: &Path,
    policy: &HardwareEnrollmentPolicy,
) -> Result<HardwareTpmAttestation, TpmError> {
    let mut client = HardwareTpmClient::open_device(device_path)?;
    attest_hardware_tpm_with_client(&mut client, &device_path.to_string_lossy(), policy)
}

/// Execute full live Phase-0 cryptographic attestation over any `Read + Write` TPM 2.0 transport:
/// 1. `TPM2_GetRandom(32)` fresh boot nonce
/// 2. `TPM2_ReadPublic` on SRK, Guardian AK (pinned against enrolled AK), and `ProofSeed`, plus `TPM2_NV_ReadPublic`
/// 3. SRK-salted AES-128-CFB128 `TPM2_StartAuthSession(TPM_SE_POLICY)`
/// 4. `TPM2_PolicyPCR({4,11})` -> `TPM2_PolicyNV(NV_MIN_VER <= uki_svn)` ->
///    `TPM2_LoadExternal` + `TPM2_VerifySignature` -> `TPM2_PolicyAuthorize` ->
///    `TPM2_PolicyPCR(platform_pcrs)` -> `TPM2_PolicyGetDigest` check
/// 5. Mandatory `TPMA_SESSION_ENCRYPT` `TPM2_Unseal(PROOF_SEED_HANDLE)` into `Zeroizing<Vec<u8>>`
/// 6. `TPM2_NV_Increment(NV_SCAN_EPOCH_INDEX)` -> anti-spoofing derivations (HOTP, canary, SAS, identicon)
/// 7. Explicit zeroization of `ProofSeed` BEFORE irreversible `PCR 11` latch
/// 8. `TPM2_PCR_Extend(11, phase0_latch_digest())` + post-latch verification
/// 9. `TPM2_Quote(GUARDIAN_AK_HANDLE)` + binary `TPMS_ATTEST` & `TPMT_SIGNATURE` verification
/// 10. Guaranteed `TPM2_FlushContext` cleanup on every exit path!
pub fn attest_hardware_tpm_with_client<T: Read + Write>(
    client: &mut HardwareTpmClient<T>,
    device_label: &str,
    policy: &HardwareEnrollmentPolicy,
) -> Result<HardwareTpmAttestation, TpmError> {
    // 1. Fresh 32-byte boot nonce mixed from TPM RNG and host CSPRNG
    let mut boot_nonce = client.get_random(32)?;
    if boot_nonce.len() != 32 || boot_nonce.iter().all(|&b| b == 0) {
        return Err(TpmError::HardwareProtocol(
            "TPM2_GetRandom returned degenerate boot nonce".to_string(),
        ));
    }
    let host_nonce = crate::tpm2::csprng_32()?;
    for (b, h) in boot_nonce.iter_mut().zip(host_nonce.iter()) {
        *b ^= *h;
    }

    // 2. Read & verify public metadata of SRK, Guardian AK, ProofSeed, and NV counters
    let srk_pub = client.read_public(SRK_HANDLE)?;
    let expected_srk = policy.srk_pub.as_ref().ok_or_else(|| {
        TpmError::HardwareProtocol("HardwareEnrollmentPolicy missing pinned srk_pub".to_string())
    })?;
    const SRK_ATTRS: u32 = 0x0003_0012; // FIXEDTPM | FIXEDPARENT | RESTRICTED | DECRYPT
    const AK_ATTRS: u32 = 0x0005_0012; // FIXEDTPM | FIXEDPARENT | RESTRICTED | SIGN_ENCRYPT
    if srk_pub.key != *expected_srk || (srk_pub.object_attributes & SRK_ATTRS) != SRK_ATTRS {
        return Err(TpmError::HardwareProtocol(
            "TPM SRK_HANDLE key or attributes do not match enrolled SRK".to_string(),
        ));
    }
    let ak_pub_info = client.read_public(GUARDIAN_AK_HANDLE)?;
    if ak_pub_info.key != policy.ak_pub || (ak_pub_info.object_attributes & AK_ATTRS) != AK_ATTRS {
        return Err(TpmError::HardwareProtocol(
            "TPM GUARDIAN_AK_HANDLE key or attributes do not match enrolled Guardian AK".to_string(),
        ));
    }
    let ak_pub_sha256 = hex::encode(sha256_bytes(&ak_pub_info.public_area_bytes));
    let proof_seed_pub = client.read_public(PROOF_SEED_HANDLE)?;
    let _nv_min_pub = client.nv_read_public(NV_MIN_VER_INDEX)?;
    let nv_epoch_pub = client.nv_read_public(NV_SCAN_EPOCH_INDEX)?;

    // 3. Validate policy invariants (mandatory PCR 11 latch, mandatory {0,2,8,9}, anti-debug PCRs)
    policy.validate()?;
    let eff_profile = policy.effective_profile();
    let mut all_pcr_set: BTreeSet<u8> = policy.platform_pcr_indices.iter().copied().collect();
    all_pcr_set.insert(4);
    all_pcr_set.insert(11);
    let all_pcr_list: Vec<u8> = all_pcr_set.into_iter().collect();

    let pcrs_before = client.pcr_read_sha256(&all_pcr_list)?;
    let pcr4_now = pcrs_before
        .get(&4)
        .copied()
        .ok_or_else(|| TpmError::HardwareProtocol("TPM did not return PCR 4".to_string()))?;
    let pcr11_before = pcrs_before
        .get(&11)
        .copied()
        .ok_or_else(|| TpmError::HardwareProtocol("TPM did not return PCR 11".to_string()))?;

    if !ct_eq(&pcr4_now, &policy.expected_pcr4) || !ct_eq(&pcr11_before, &policy.expected_pcr11_pre_latch) {
        return Err(TpmError::PolicyMismatch(
            "Pre-latch UKI PCR {4, 11} does not match signed .pcrsig expectation".to_string(),
        ));
    }
    for &idx in &policy.platform_pcr_indices {
        let exp = policy
            .enrolled_platform_pcrs
            .get(&idx)
            .ok_or(TpmError::InvalidPcrIndex(idx))?;
        let obs = pcrs_before
            .get(&idx)
            .ok_or(TpmError::InvalidPcrIndex(idx))?;
        if !ct_eq(exp, obs) {
            return Err(TpmError::PolicyMismatch(format!(
                "Platform PCR {idx} drifted from enrolled hardware baseline"
            )));
        }
    }

    // 4. Start SRK-salted AES-128-CFB128 policy session (always flushed on exit via FlushGuard)
    let mut session: TpmAuthSession =
        client.start_auth_session(SRK_HANDLE, &srk_pub, TPM_SE_POLICY)?;
    let sess_handle = session.handle;

    let unseal_outcome = run_policy_and_unseal(
        client,
        &mut session,
        policy,
        &pcrs_before,
        &proof_seed_pub.computed_name,
    );
    // Always flush the policy session immediately after unseal (success or error)
    let flush_res = client.flush_context(sess_handle);
    session.flushed = true;
    let (policy_digest, proof_seed) = unseal_outcome?;
    flush_res?;

    if proof_seed.len() < 32 {
        return Err(TpmError::HardwareProtocol(format!(
            "unsealed ProofSeed too short ({} bytes, expected >= 32)",
            proof_seed.len()
        )));
    }

    // 5. Atomically advance monotonic NV_SCAN_EPOCH and read NV_MIN_VER
    client.nv_increment(NV_SCAN_EPOCH_INDEX, &nv_epoch_pub.computed_name, None)?;
    let nv_min_ver = client.nv_read_u64(NV_MIN_VER_INDEX)?;
    let scan_epoch = client.nv_read_u64(NV_SCAN_EPOCH_INDEX)?;

    // 6. Derive anti-spoofing outputs from ProofSeed, then IMMEDIATELY zeroize ProofSeed!
    let k_hotp = hkdf_sha256_domain(
        proof_seed.as_slice(),
        &policy.policy_ref,
        b"epoch-hotp",
        32,
    )?;
    let epoch_hotp = compute_rfc4226_hotp(k_hotp.as_slice(), scan_epoch, 6);
    let personal_canary = match &policy.sealed_canary {
        Some(blob) => Some(unseal_personal_canary(proof_seed.as_slice(), blob)?),
        None => None,
    };
    let visual_seed = hkdf_sha256_domain(
        proof_seed.as_slice(),
        &policy.policy_ref,
        &scan_epoch.to_be_bytes(),
        32,
    )?;
    let sas_words = derive_sas_words(visual_seed.as_slice());
    let identicon_5x5 = render_identicon_5x5(visual_seed.as_slice());

    // Explicit ProofSeed zeroization BEFORE PCR 11 latch!
    drop(proof_seed);
    drop(k_hotp);
    drop(visual_seed);

    // 7. Execute irreversible Phase-0 PCR 11 latch & cryptographically verify extension
    let mut pcrs_after = pcrs_before;
    let mut phase0_latched = false;
    if policy.latch_pcr11 {
        let latch = phase0_latch_digest();
        client.pcr_extend_sha256(11, &latch)?;
        let reread = client.pcr_read_sha256(&[11])?;
        let pcr11_after = reread.get(&11).copied().ok_or_else(|| {
            TpmError::HardwareProtocol("TPM did not return PCR 11 after latch".to_string())
        })?;
        let mut extend_input = [0u8; 64];
        let (lo, hi) = extend_input.split_at_mut(32);
        lo.copy_from_slice(&pcr11_before);
        hi.copy_from_slice(&latch);
        let expected_pcr11_after = sha256_bytes(&extend_input);
        if !ct_eq(&pcr11_after, &expected_pcr11_after) {
            return Err(TpmError::HardwareProtocol(
                "PCR 11 post-latch digest verification failed".to_string(),
            ));
        }
        pcrs_after.insert(11, pcr11_after);
        phase0_latched = true;
    }
    let pcr11_after = pcrs_after.get(&11).copied().unwrap_or(pcr11_before);

    // 8. Execute TPM2_Quote on GUARDIAN_AK_HANDLE and verify binary TPMS_ATTEST + TPMT_SIGNATURE
    let mut qd_hasher = Sha256::new();
    qd_hasher.update(&boot_nonce);
    qd_hasher.update(pcr11_after);
    qd_hasher.update(scan_epoch.to_be_bytes());
    let qualifying_data: Digest32 = qd_hasher.finalize().into();

    let raw_quote = client.quote(
        GUARDIAN_AK_HANDLE,
        &ak_pub_info.computed_name,
        &qualifying_data,
        &all_pcr_list,
        None,
    )?;
    let verified_attest = verify_tpm_quote(
        &raw_quote,
        &policy.ak_pub,
        &qualifying_data,
        &pcrs_after,
        &all_pcr_list,
    )?;

    let mut pcr_sha256_hex = BTreeMap::new();
    for (idx, val) in pcrs_after {
        pcr_sha256_hex.insert(idx, hex::encode(val));
    }

    Ok(HardwareTpmAttestation {
        device_path: device_label.to_string(),
        pcr_sha256_hex,
        pcr11_before_latch_hex: hex::encode(pcr11_before),
        pcr11_after_latch_hex: hex::encode(pcr11_after),
        phase0_latched,
        nv_min_ver: Some(nv_min_ver),
        nv_scan_epoch: Some(scan_epoch),
        nv_min_ver_error: None,
        nv_scan_epoch_error: None,
        hw_nonce_hex: hex::encode(boot_nonce),
        baseline_verified: true,
        status: Some(Phase0Status::AttestedAndLatched),
        quote_verified: Some(true),
        ak_pub_sha256: Some(ak_pub_sha256),
        pcr_digest_hex: Some(hex::encode(verified_attest.pcr_digest)),
        policy_digest_hex: Some(hex::encode(policy_digest)),
        proof_seed_zeroized: Some(true),
        luks_prompt_allowed: Some(phase0_latched),
        epoch_hotp: Some(epoch_hotp),
        personal_canary,
        sas_words: Some(sas_words),
        identicon_5x5: Some(identicon_5x5),
        clock_reset_count: Some(verified_attest.clock_info.reset_count),
        boot_profile: Some(eff_profile.short_name().to_string()),
        secure_boot_required: Some(eff_profile.requires_secure_boot()),
    })
}

fn run_policy_and_unseal<T: Read + Write>(
    client: &mut HardwareTpmClient<T>,
    session: &mut TpmAuthSession,
    policy: &HardwareEnrollmentPolicy,
    pcrs_before: &BTreeMap<u8, Digest32>,
    proof_seed_name: &[u8],
) -> Result<(Digest32, zeroize::Zeroizing<Vec<u8>>), TpmError> {
    // PolicyPCR({4, 11})
    let comp411 = compute_pcr_composite(pcrs_before, &[4, 11])?;
    client.policy_pcr(session, &[4, 11], &comp411)?;

    // PolicyNV(NV_MIN_VER <= uki_svn)
    client.policy_nv(
        session,
        NV_MIN_VER_INDEX,
        policy.uki_svn,
        0,
        PolicyNvOp::UnsignedLe,
    )?;

    // LoadExternal(policy_authority_pub) + VerifySignature -> TPMT_TK_VERIFIED (always flushed!)
    let (ext_handle, ext_name) =
        client.load_external_public(&policy.policy_authority_pub_area, TPM_RH_OWNER)?;
    let ticket = {
        let mut ext_guard = FlushGuard::new(client, ext_handle);
        let mut auth_msg_in = Vec::with_capacity(32 + policy.policy_ref.len());
        auth_msg_in.extend_from_slice(&policy.approved_subpolicy);
        auth_msg_in.extend_from_slice(&policy.policy_ref);
        let auth_digest = sha256_bytes(&auth_msg_in);
        let tk = ext_guard
            .client()
            .verify_signature(ext_handle, &auth_digest, &policy.subpolicy_signature)?;
        ext_guard.flush_now()?;
        tk
    };

    // PolicyAuthorize
    client.policy_authorize(
        session,
        &policy.approved_subpolicy,
        &policy.policy_ref,
        &ext_name,
        &ticket,
    )?;

    // PolicyPCR(platform_pcr_indices)
    let plat_comp = compute_pcr_composite(pcrs_before, &policy.platform_pcr_indices)?;
    client.policy_pcr(session, &policy.platform_pcr_indices, &plat_comp)?;

    // PolicyGetDigest check against expected GuardianPolicy
    let policy_digest = client.policy_get_digest(session.handle)?;
    if !ct_eq(&policy_digest, &policy.expected_guardian_policy) {
        return Err(TpmError::PolicyMismatch(format!(
            "TPM policyDigest mismatch: expected {}, got {}",
            hex::encode(policy.expected_guardian_policy),
            hex::encode(policy_digest)
        )));
    }

    // Mandatory TPMA_SESSION_ENCRYPT Unseal!
    let proof_seed = client.unseal_encrypted(PROOF_SEED_HANDLE, proof_seed_name, session)?;
    Ok((policy_digest, proof_seed))
}
