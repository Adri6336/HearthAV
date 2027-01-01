// SPDX-License-Identifier: GPL-2.0-only
//! Cryptographically faithful zero-unsafe Software TPM 2.0 Policy Engine,
//! SRK-salted parameter encryption, anti-replay session cache, monotonic NV
//! counters, and RFC 4226 / RFC 6238 anti-spoofing derivations.

use crate::types::{
    Digest32, PolicyAuthorizeAlg, PolicyNvOp, QuoteAttest, QuoteBundle, SealedCanaryBlob,
    TpmBusFrame, TpmError, UnsealEnvelope, PCR_COUNT, PHASE0_LATCH_LABEL, POLICY_REF_DEFAULT,
    SAS_WORDLIST, SRK_HANDLE, TPM2_GENERATED_VALUE, TPM2_ST_ATTEST_QUOTE, ZERO_PCR,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Maximum entries retained in the caller-nonce anti-replay cache before bounded rotation.
const MAX_NONCE_CACHE_ENTRIES: usize = 4096;

/// Compute SHA-256 digest of `data`.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> Digest32 {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Constant-time equality comparison for secrets, MACs, and policy digests.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// Internal RFC 2104 SHA-256 keyed-compression primitive with explicit pad zeroization.
#[must_use]
fn rfc2104_sha256(block_input: &[u8], payload: &[u8]) -> Digest32 {
    let mut padded = Zeroizing::new([0u8; 64]);
    if block_input.len() > 64 {
        let hashed = sha256_bytes(block_input);
        for (dst, src) in padded.iter_mut().zip(hashed.iter()) {
            *dst = *src;
        }
    } else {
        for (dst, src) in padded.iter_mut().zip(block_input.iter()) {
            *dst = *src;
        }
    }

    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5Cu8; 64]);
    for ((ip, op), pb) in ipad.iter_mut().zip(opad.iter_mut()).zip(padded.iter()) {
        *ip ^= *pb;
        *op ^= *pb;
    }

    let mut inner = Sha256::new();
    inner.update(ipad.as_slice());
    inner.update(payload);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad.as_slice());
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Pure-Rust RFC 2104 HMAC-SHA256 with explicit key-block zeroization.
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Digest32 {
    rfc2104_sha256(key, message)
}

/// RFC 5869 HKDF-Extract using SHA-256.
#[must_use]
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<Digest32> {
    let prk = if salt.is_empty() {
        rfc2104_sha256(&ZERO_PCR, ikm)
    } else {
        rfc2104_sha256(salt, ikm)
    };
    Zeroizing::new(prk)
}

/// RFC 5869 HKDF-Expand using SHA-256.
pub fn hkdf_expand(
    prk: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    if length > 255 * 32 {
        return Err(TpmError::CryptoError("HKDF output length exceeds 255*32".to_owned()));
    }
    let mut okm = Zeroizing::new(Vec::with_capacity(length));
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < length {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        let block = hmac_sha256(prk, &msg);
        prev.clear();
        prev.extend_from_slice(&block);
        let remaining = length.saturating_sub(okm.len());
        let take = remaining.min(block.len());
        if let Some(slice) = block.get(..take) {
            okm.extend_from_slice(slice);
        }
        counter = counter.wrapping_add(1);
    }
    prev.zeroize();
    Ok(okm)
}

/// RFC 5869 HKDF-SHA256 single-shot extract+expand.
pub fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    let prk = hkdf_extract(salt, ikm);
    hkdf_expand(prk.as_slice(), info, length)
}

/// RFC 5869 §3.1 domain-separated HKDF-SHA256 for uniform 256-bit hardware-sealed secrets
/// (e.g., `ProofSeed`), where `domain_label` is a public protocol domain separator
/// (`PolicyAuthorize` `policyRef`) rather than a secret key or password-hashing salt.
pub fn hkdf_sha256_domain(
    ikm: &[u8],
    domain_label: &[u8],
    info: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    let prk = Zeroizing::new(if domain_label.is_empty() {
        rfc2104_sha256(&ZERO_PCR, ikm)
    } else {
        rfc2104_sha256(domain_label, ikm)
    });
    hkdf_expand(prk.as_slice(), info, length)
}

/// Generate `len` cryptographically secure random bytes from the OS CSPRNG.
pub fn csprng_bytes(len: usize) -> Result<Vec<u8>, TpmError> {
    let mut buf = vec![0u8; len];
    getrandom::getrandom(&mut buf)
        .map_err(|e| TpmError::CryptoError(format!("getrandom failed: {e}")))?;
    Ok(buf)
}

/// Generate a 32-byte random array from the OS CSPRNG.
pub fn csprng_32() -> Result<Digest32, TpmError> {
    let mut buf = [0u8; 32];
    getrandom::getrandom(&mut buf)
        .map_err(|e| TpmError::CryptoError(format!("getrandom failed: {e}")))?;
    Ok(buf)
}

/// Generate a 16-byte random nonce from the OS CSPRNG.
fn csprng_16() -> Result<[u8; 16], TpmError> {
    let mut buf = [0u8; 16];
    getrandom::getrandom(&mut buf)
        .map_err(|e| TpmError::CryptoError(format!("getrandom failed: {e}")))?;
    Ok(buf)
}

fn hmac_ctr_keystream(key: &[u8], nonce: &[u8], length: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(length));
    let mut blk: u32 = 0;
    while out.len() < length {
        let mut msg = Vec::with_capacity(8 + nonce.len() + 4);
        msg.extend_from_slice(b"TPM2-ENC");
        msg.extend_from_slice(nonce);
        msg.extend_from_slice(&blk.to_be_bytes());
        let block = hmac_sha256(key, &msg);
        let remaining = length.saturating_sub(out.len());
        let take = remaining.min(block.len());
        if let Some(slice) = block.get(..take) {
            out.extend_from_slice(slice);
        }
        blk = blk.wrapping_add(1);
    }
    out
}

/// Encrypt-then-MAC AEAD using HKDF-separated HMAC-SHA256-CTR + HMAC-SHA256.
pub fn aead_encrypt(
    key: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    nonce_override: Option<[u8; 16]>,
) -> Result<([u8; 16], Vec<u8>, Digest32), TpmError> {
    let nonce = match nonce_override {
        Some(n) => n,
        None => csprng_16()?,
    };
    let k_enc = hkdf_sha256(key, &nonce, b"aead-enc", 32)?;
    let k_mac = hkdf_sha256(key, &nonce, b"aead-mac", 32)?;
    let ks = hmac_ctr_keystream(k_enc.as_slice(), &nonce, plaintext.len());
    let ct: Vec<u8> = plaintext
        .iter()
        .zip(ks.iter())
        .map(|(p, k)| p ^ k)
        .collect();

    let mut mac_input = Vec::with_capacity(aad.len() + nonce.len() + 8 + ct.len());
    mac_input.extend_from_slice(aad);
    mac_input.extend_from_slice(&nonce);
    mac_input.extend_from_slice(&(ct.len() as u64).to_be_bytes());
    mac_input.extend_from_slice(&ct);
    let tag = hmac_sha256(k_mac.as_slice(), &mac_input);
    Ok((nonce, ct, tag))
}

/// Authenticate and decrypt an AEAD envelope into a `Zeroizing<Vec<u8>>` buffer.
pub fn aead_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    let k_enc = hkdf_sha256(key, nonce, b"aead-enc", 32)?;
    let k_mac = hkdf_sha256(key, nonce, b"aead-mac", 32)?;

    let mut mac_input = Vec::with_capacity(aad.len() + nonce.len() + 8 + ciphertext.len());
    mac_input.extend_from_slice(aad);
    mac_input.extend_from_slice(nonce);
    mac_input.extend_from_slice(&(ciphertext.len() as u64).to_be_bytes());
    mac_input.extend_from_slice(ciphertext);
    let expected_tag = hmac_sha256(k_mac.as_slice(), &mac_input);
    if !ct_eq(&expected_tag, tag) {
        return Err(TpmError::AeadAuthFailed);
    }

    let ks = hmac_ctr_keystream(k_enc.as_slice(), nonce, ciphertext.len());
    let pt: Vec<u8> = ciphertext
        .iter()
        .zip(ks.iter())
        .map(|(c, k)| c ^ k)
        .collect();
    Ok(Zeroizing::new(pt))
}

/// Derive a deterministic Ed25519 `SigningKey` from an arbitrary seed slice.
#[must_use]
pub fn ed25519_keypair_from_seed(seed: &[u8]) -> SigningKey {
    let mut sk_bytes = Zeroizing::new(sha256_bytes(seed));
    let key = SigningKey::from_bytes(&sk_bytes);
    sk_bytes.zeroize();
    key
}

/// Generate a fresh Ed25519 `SigningKey` from OS CSPRNG.
pub fn ed25519_generate() -> Result<SigningKey, TpmError> {
    let mut sk_bytes = Zeroizing::new(csprng_32()?);
    let key = SigningKey::from_bytes(&sk_bytes);
    sk_bytes.zeroize();
    Ok(key)
}

/// Strictly verify an Ed25519 signature (`verify_strict`, rejecting weak keys).
#[must_use]
pub fn ed25519_verify(pub_bytes: &[u8], message: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; 32]>::try_from(pub_bytes) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
        return false;
    };
    if vk.is_weak() {
        return false;
    }
    let Ok(sig) = Signature::from_slice(sig_bytes) else {
        return false;
    };
    vk.verify_strict(message, &sig).is_ok()
}

/// Compute the canonical Phase-0 PCR 11 latch digest `SHA256("HEARTHBOOT_PHASE0_LATCH")`.
#[must_use]
pub fn phase0_latch_digest() -> Digest32 {
    sha256_bytes(PHASE0_LATCH_LABEL)
}

// =============================================================================
// Anti-Spoofing Derivations: RFC 4226 HOTP, RFC 6238 TOTP, Canary, Identicon, SAS
// =============================================================================

/// Compute RFC 4226 dynamic-truncation HOTP bound strictly to a monotonic counter.
/// Uses HMAC-SHA256, matching `hearthboot_tpm_protocol.py` and `gen_boot_crossview_arena.py`
/// byte-for-byte.
#[must_use]
pub fn compute_rfc4226_hotp(key: &[u8], counter: u64, digits: u32) -> String {
    let mac = hmac_sha256(key, &counter.to_be_bytes());
    let last_byte = mac.last().copied().unwrap_or(0);
    let offset = usize::from(last_byte & 0x0F);
    let b0 = u32::from(mac.get(offset).copied().unwrap_or(0) & 0x7F);
    let b1 = u32::from(mac.get(offset + 1).copied().unwrap_or(0));
    let b2 = u32::from(mac.get(offset + 2).copied().unwrap_or(0));
    let b3 = u32::from(mac.get(offset + 3).copied().unwrap_or(0));
    let code_int = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
    let clamped_digits = digits.clamp(1, 9);
    let modulus = 10u32.pow(clamped_digits);
    let val = code_int % modulus;
    let width = clamped_digits as usize;
    format!("{val:0width$}")
}

/// Compute RFC 6238 TOTP (informational companion to monotonic Epoch-HOTP).
#[must_use]
pub fn compute_rfc6238_totp(key: &[u8], unix_ts: i64, step: u64, digits: u32) -> String {
    let eff_step = step.max(1);
    let non_neg = u64::try_from(unix_ts).unwrap_or(0);
    compute_rfc4226_hotp(key, non_neg / eff_step, digits)
}

/// Render deterministic symmetric 5x5 visual identicon.
#[must_use]
pub fn render_identicon_5x5(seed_bytes: &[u8]) -> Vec<String> {
    let mut input = Vec::with_capacity(10 + seed_bytes.len());
    input.extend_from_slice(b"identicon:");
    input.extend_from_slice(seed_bytes);
    let bits = sha256_bytes(&input);
    let mut rows = Vec::with_capacity(5);
    let mut idx: usize = 0;
    for _r in 0..5 {
        let mut half = ['.'; 3];
        for slot in &mut half {
            let byte = bits.get(idx / 8).copied().unwrap_or(0);
            let bit = (byte >> (idx % 8)) & 1;
            *slot = if bit == 1 { '#' } else { '.' };
            idx += 1;
        }
        let c0 = half.first().copied().unwrap_or('.');
        let c1 = half.get(1).copied().unwrap_or('.');
        let c2 = half.get(2).copied().unwrap_or('.');
        rows.push(format!("{c0} {c1} {c2} {c1} {c0}"));
    }
    rows
}

/// Derive 3 deterministic Short Authentication String (SAS) words.
#[must_use]
pub fn derive_sas_words(seed_bytes: &[u8]) -> [String; 3] {
    let mut input = Vec::with_capacity(10 + seed_bytes.len());
    input.extend_from_slice(b"sas-words:");
    input.extend_from_slice(seed_bytes);
    let h = sha256_bytes(&input);
    let pick = |pos: usize| -> String {
        let b = usize::from(h.get(pos).copied().unwrap_or(0));
        SAS_WORDLIST
            .get(b % SAS_WORDLIST.len())
            .copied()
            .unwrap_or("amber")
            .to_owned()
    };
    [pick(0), pick(1), pick(2)]
}

/// Seal the user's personal canary phrase under `HKDF(proof_seed, "HearthBoot-v1", "sealed-canary")`.
pub fn seal_personal_canary(
    proof_seed: &[u8],
    phrase: &str,
) -> Result<SealedCanaryBlob, TpmError> {
    let k_canary = hkdf_sha256_domain(proof_seed, POLICY_REF_DEFAULT, b"sealed-canary", 32)?;
    let (nonce, ct, tag) = aead_encrypt(
        k_canary.as_slice(),
        phrase.as_bytes(),
        b"hearthboot-canary-v1",
        None,
    )?;
    Ok(SealedCanaryBlob {
        nonce_hex: hex::encode(nonce),
        ct_hex: hex::encode(ct),
        tag_hex: hex::encode(tag),
    })
}

/// Decrypt the user's personal canary phrase and zeroize temporary plaintext bytes.
pub fn unseal_personal_canary(
    proof_seed: &[u8],
    blob: &SealedCanaryBlob,
) -> Result<String, TpmError> {
    let k_canary = hkdf_sha256_domain(proof_seed, POLICY_REF_DEFAULT, b"sealed-canary", 32)?;
    let nonce = hex::decode(&blob.nonce_hex)
        .map_err(|e| TpmError::CryptoError(format!("invalid canary nonce hex: {e}")))?;
    let ct = hex::decode(&blob.ct_hex)
        .map_err(|e| TpmError::CryptoError(format!("invalid canary ct hex: {e}")))?;
    let tag = hex::decode(&blob.tag_hex)
        .map_err(|e| TpmError::CryptoError(format!("invalid canary tag hex: {e}")))?;
    let pt = aead_decrypt(
        k_canary.as_slice(),
        &nonce,
        &ct,
        &tag,
        b"hearthboot-canary-v1",
    )?;
    let text = String::from_utf8(pt.as_slice().to_vec())
        .map_err(|e| TpmError::CryptoError(format!("canary utf8 decode failed: {e}")))?;
    Ok(text)
}

// =============================================================================
// TPM 2.0 Policy Digest Algebra
// =============================================================================

/// Compute SHA-256 over concatenated SHA-256 PCR values in canonical sorted index order.
pub fn compute_pcr_composite(
    pcrs_map: &BTreeMap<u8, Digest32>,
    pcr_indices: &[u8],
) -> Result<Digest32, TpmError> {
    let unique: BTreeSet<u8> = pcr_indices.iter().copied().collect();
    let mut hasher = Sha256::new();
    for idx in unique {
        let val = pcrs_map
            .get(&idx)
            .ok_or(TpmError::InvalidPcrIndex(idx))?;
        hasher.update(val);
    }
    Ok(hasher.finalize().into())
}

/// Extend a TPM policy digest with `TPM2_CC_PolicyPCR`.
#[must_use]
pub fn policy_extend_pcr(
    cur_digest: &Digest32,
    pcr_indices: &[u8],
    pcr_composite: &Digest32,
) -> Digest32 {
    let unique: BTreeSet<u8> = pcr_indices.iter().copied().collect();
    let sel_str: String = unique
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut hasher = Sha256::new();
    hasher.update(cur_digest);
    hasher.update(b"TPM2_CC_PolicyPCR");
    hasher.update(sel_str.as_bytes());
    hasher.update(pcr_composite);
    hasher.finalize().into()
}

/// Extend a TPM policy digest with `TPM2_CC_PolicyNV`.
#[must_use]
pub fn policy_extend_nv(
    cur_digest: &Digest32,
    nv_index: u32,
    operand_b: u64,
    op: PolicyNvOp,
) -> Digest32 {
    let mut args = Sha256::new();
    args.update(nv_index.to_be_bytes());
    args.update(operand_b.to_be_bytes());
    args.update(op.as_str().as_bytes());
    let args_hash = args.finalize();

    let mut hasher = Sha256::new();
    hasher.update(cur_digest);
    hasher.update(b"TPM2_CC_PolicyNV");
    hasher.update(args_hash);
    hasher.finalize().into()
}

/// TPM 2.0 Part 3 §23.16 `PolicyAuthorize` invariant digest replacement:
/// `H(H(0^32 || "TPM2_CC_PolicyAuthorize" || SHA256(key_sign_pub)) || policy_ref)`.
#[must_use]
pub fn policy_authorize_digest(key_sign_pub: &[u8], policy_ref: &[u8]) -> Digest32 {
    let key_name = sha256_bytes(key_sign_pub);
    let mut h1 = Sha256::new();
    h1.update(ZERO_PCR);
    h1.update(b"TPM2_CC_PolicyAuthorize");
    h1.update(key_name);
    let d1 = h1.finalize();

    let mut h2 = Sha256::new();
    h2.update(d1);
    h2.update(policy_ref);
    h2.finalize().into()
}

/// Compute canonical per-release `SubPolicy_V = PolicyPCR({4, 11}) || PolicyNV(NV_MIN_VER <= UKI_SVN)`.
pub fn compute_subpolicy_digest(
    pcr4: &Digest32,
    pcr11: &Digest32,
    uki_svn: u64,
    nv_min_ver_index: u32,
) -> Result<Digest32, TpmError> {
    let mut map = BTreeMap::new();
    map.insert(4u8, *pcr4);
    map.insert(11u8, *pcr11);
    let comp = compute_pcr_composite(&map, &[4, 11])?;
    let d = policy_extend_pcr(&ZERO_PCR, &[4, 11], &comp);
    Ok(policy_extend_nv(
        &d,
        nv_min_ver_index,
        uki_svn,
        PolicyNvOp::UnsignedLe,
    ))
}

/// Compute immutable root `GuardianPolicy = PolicyAuthorize(authority_pub, policy_ref) -> PolicyPCR({0,2,7,8,9[,14]})`.
pub fn compute_guardian_policy_digest(
    policy_authority_pub: &[u8],
    platform_pcrs: &BTreeMap<u8, Digest32>,
    platform_pcr_indices: &[u8],
    policy_ref: &[u8],
) -> Result<Digest32, TpmError> {
    let d = policy_authorize_digest(policy_authority_pub, policy_ref);
    let comp = compute_pcr_composite(platform_pcrs, platform_pcr_indices)?;
    Ok(policy_extend_pcr(&d, platform_pcr_indices, &comp))
}

// =============================================================================
// Simulated Discrete TPM LPC/SPI Bus Tap & Software TPM 2.0 Engine
// =============================================================================

/// Passive LPC/SPI logic-analyzer sniffing every frame crossing the host<->TPM bus.
#[derive(Debug, Default, Clone)]
pub struct TpmBusTap {
    frames: Vec<TpmBusFrame>,
}

impl TpmBusTap {
    /// Create an empty bus tap.
    #[must_use]
    pub fn new() -> Self {
        Self { frames: Vec::new() }
    }

    /// Record a bus frame.
    pub fn record(&mut self, direction: &str, command: &str, encrypted: bool, wire_bytes: Vec<u8>) {
        self.frames.push(TpmBusFrame {
            direction: direction.to_owned(),
            command: command.to_owned(),
            encrypted,
            wire_bytes,
        });
    }

    /// Return `true` if ANY recorded bus frame exposed `secret` as contiguous plaintext bytes.
    #[must_use]
    pub fn contains_secret_plaintext(&self, secret: &[u8]) -> bool {
        if secret.is_empty() {
            return false;
        }
        self.frames
            .iter()
            .any(|f| f.wire_bytes.windows(secret.len()).any(|w| w == secret))
    }

    /// Clear all recorded frames.
    pub fn clear(&mut self) {
        self.frames.clear();
    }

    /// Inspect recorded frames.
    #[must_use]
    pub fn frames(&self) -> &[TpmBusFrame] {
        &self.frames
    }
}

struct Tpm2PolicySession {
    encrypt_response: bool,
    session_key: Zeroizing<Digest32>,
    policy_digest: Digest32,
    active: bool,
    unseal_count: u32,
}

impl Drop for Tpm2PolicySession {
    fn drop(&mut self) {
        self.active = false;
        self.session_key.zeroize();
        self.policy_digest.zeroize();
    }
}

struct SealedObject {
    secret: Zeroizing<Vec<u8>>,
    auth_policy: Digest32,
    require_encrypted_session: bool,
}

impl Drop for SealedObject {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

struct RestrictedKeyObject {
    signing_key: SigningKey,
    auth_policy: Digest32,
}

struct NvCounterObject {
    value: u64,
    write_policy: Option<Digest32>,
}

/// Cryptographically faithful Software TPM 2.0 Simulator (24 SHA-256 PCR banks).
pub struct SoftwareTpm2 {
    /// Passive bus tap observing all host<->TPM commands and responses.
    pub bus_tap: TpmBusTap,
    pcrs: [Digest32; PCR_COUNT],
    reset_count: u64,
    srk_secret: Zeroizing<Digest32>,
    srk_pub: Digest32,
    sealed_objects: BTreeMap<u32, SealedObject>,
    keys: BTreeMap<u32, RestrictedKeyObject>,
    nv_counters: BTreeMap<u32, NvCounterObject>,
    sessions: BTreeMap<u32, Tpm2PolicySession>,
    next_session_handle: u32,
    seen_caller_nonces: HashSet<Vec<u8>>,
}

impl Drop for SoftwareTpm2 {
    fn drop(&mut self) {
        self.srk_secret.zeroize();
        self.sessions.clear();
        self.sealed_objects.clear();
    }
}

impl SoftwareTpm2 {
    /// Create a fresh Software TPM 2.0 instance with a CSPRNG-generated SRK.
    pub fn new() -> Result<Self, TpmError> {
        let srk_secret = Zeroizing::new(csprng_32()?);
        Ok(Self::with_srk(srk_secret))
    }

    /// Create a deterministic Software TPM 2.0 instance seeded from `seed`.
    #[must_use]
    pub fn from_seed(seed: &[u8]) -> Self {
        let mut msg = Vec::with_capacity(8 + seed.len());
        msg.extend_from_slice(b"TPM-SRK:");
        msg.extend_from_slice(seed);
        let srk_secret = Zeroizing::new(sha256_bytes(&msg));
        Self::with_srk(srk_secret)
    }

    fn with_srk(srk_secret: Zeroizing<Digest32>) -> Self {
        let mut pub_in = Vec::with_capacity(8 + 32);
        pub_in.extend_from_slice(b"SRK-PUB:");
        pub_in.extend_from_slice(srk_secret.as_slice());
        let srk_pub = sha256_bytes(&pub_in);
        Self {
            bus_tap: TpmBusTap::new(),
            pcrs: [ZERO_PCR; PCR_COUNT],
            reset_count: 0,
            srk_secret,
            srk_pub,
            sealed_objects: BTreeMap::new(),
            keys: BTreeMap::new(),
            nv_counters: BTreeMap::new(),
            sessions: BTreeMap::new(),
            next_session_handle: 0x0300_0001,
            seen_caller_nonces: HashSet::new(),
        }
    }

    /// Number of cold resets (`TPM2_Startup(CLEAR)`) executed.
    #[must_use]
    pub const fn reset_count(&self) -> u64 {
        self.reset_count
    }

    /// Simulate hardware cold reset (`TPM2_Startup(CLEAR)`): zeroes all 24 SHA-256 PCRs.
    pub fn startup_clear(&mut self) {
        for pcr in &mut self.pcrs {
            *pcr = ZERO_PCR;
        }
        self.reset_count = self.reset_count.saturating_add(1);
        self.sessions.clear();
        self.bus_tap.record(
            "HOST->TPM",
            "TPM2_Startup(CLEAR)",
            false,
            b"TPM2_Startup_CLEAR".to_vec(),
        );
    }

    /// Extend a SHA-256 PCR bank: `PCR_new = SHA256(PCR_old || digest)`.
    pub fn pcr_extend(&mut self, pcr_index: u8, digest: &Digest32) -> Result<Digest32, TpmError> {
        let slot = self
            .pcrs
            .get_mut(usize::from(pcr_index))
            .ok_or(TpmError::InvalidPcrIndex(pcr_index))?;
        let mut hasher = Sha256::new();
        hasher.update(*slot);
        hasher.update(digest);
        let out = hasher.finalize();
        let mut new_val = [0u8; 32];
        new_val.copy_from_slice(&out);
        *slot = new_val;

        let mut wire = Vec::with_capacity(4 + 32);
        wire.extend_from_slice(&u32::from(pcr_index).to_be_bytes());
        wire.extend_from_slice(digest);
        self.bus_tap.record(
            "HOST->TPM",
            &format!("TPM2_PCR_Extend({pcr_index})"),
            false,
            wire,
        );
        Ok(new_val)
    }

    /// Read a single SHA-256 PCR bank value.
    pub fn pcr_value(&self, pcr_index: u8) -> Result<Digest32, TpmError> {
        self.pcrs
            .get(usize::from(pcr_index))
            .copied()
            .ok_or(TpmError::InvalidPcrIndex(pcr_index))
    }

    /// Read a subset of SHA-256 PCR banks.
    pub fn pcr_read(&self, pcr_indices: &[u8]) -> Result<BTreeMap<u8, Digest32>, TpmError> {
        let mut out = BTreeMap::new();
        for &idx in pcr_indices {
            let val = self.pcr_value(idx)?;
            out.insert(idx, val);
        }
        Ok(out)
    }

    /// Return `num_bytes` random bytes from the TPM RNG (`TPM2_GetRandom`).
    pub fn get_random(&mut self, num_bytes: usize) -> Result<Vec<u8>, TpmError> {
        let val = csprng_bytes(num_bytes)?;
        self.bus_tap
            .record("TPM->HOST", "TPM2_GetRandom", false, val.clone());
        Ok(val)
    }

    // --- Object & Monotonic NV Provisioning ---

    /// Define a monotonic NV counter index (`NV_MIN_VER` or `NV_SCAN_EPOCH`).
    pub fn define_nv_counter(
        &mut self,
        nv_index: u32,
        initial_value: u64,
        write_policy: Option<Digest32>,
    ) {
        self.nv_counters.insert(
            nv_index,
            NvCounterObject {
                value: initial_value,
                write_policy,
            },
        );
    }

    /// Set an NV counter's baseline value during enrollment/scenario provisioning.
    pub fn set_nv_counter_baseline(&mut self, nv_index: u32, value: u64) -> Result<(), TpmError> {
        let nv = self
            .nv_counters
            .get_mut(&nv_index)
            .ok_or(TpmError::NvNotDefined(nv_index))?;
        nv.value = value;
        Ok(())
    }

    /// Read an NV counter value (`TPM2_NV_Read`, recorded on bus tap).
    pub fn nv_read(&mut self, nv_index: u32) -> Result<u64, TpmError> {
        let val = self
            .nv_counters
            .get(&nv_index)
            .ok_or(TpmError::NvNotDefined(nv_index))?
            .value;
        self.bus_tap.record(
            "TPM->HOST",
            &format!("TPM2_NV_Read(0x{nv_index:08x})"),
            false,
            val.to_be_bytes().to_vec(),
        );
        Ok(val)
    }

    /// Read an NV counter value without generating a bus frame (inspection helper).
    pub fn nv_peek(&self, nv_index: u32) -> Result<u64, TpmError> {
        self.nv_counters
            .get(&nv_index)
            .map(|nv| nv.value)
            .ok_or(TpmError::NvNotDefined(nv_index))
    }

    /// Atomically increment a monotonic NV counter (`TPM2_NV_Increment`).
    pub fn nv_increment(
        &mut self,
        nv_index: u32,
        session_handle: Option<u32>,
        owner_override: bool,
    ) -> Result<u64, TpmError> {
        let write_policy = self
            .nv_counters
            .get(&nv_index)
            .ok_or(TpmError::NvNotDefined(nv_index))?
            .write_policy;

        if let Some(req_policy) = write_policy {
            if !owner_override {
                let sh = session_handle.ok_or(TpmError::InactiveSession)?;
                let sess = self.sessions.get(&sh).ok_or(TpmError::InactiveSession)?;
                if !sess.active {
                    return Err(TpmError::InactiveSession);
                }
                if !ct_eq(&sess.policy_digest, &req_policy) {
                    return Err(TpmError::PolicyMismatch(format!(
                        "NV 0x{nv_index:08x} write policy mismatch"
                    )));
                }
            }
        }

        let nv = self
            .nv_counters
            .get_mut(&nv_index)
            .ok_or(TpmError::NvNotDefined(nv_index))?;
        let next_val = nv
            .value
            .checked_add(1)
            .ok_or(TpmError::CounterOverflow(nv_index))?;
        nv.value = next_val;

        let mut wire = Vec::with_capacity(12);
        wire.extend_from_slice(&nv_index.to_be_bytes());
        wire.extend_from_slice(&next_val.to_be_bytes());
        self.bus_tap.record(
            "HOST->TPM",
            &format!("TPM2_NV_Increment(0x{nv_index:08x})"),
            false,
            wire,
        );
        Ok(next_val)
    }

    /// Seal a secret object under `auth_policy` with mandatory object-level `TPMA_SESSION_ENCRYPT`.
    pub fn seal_data(
        &mut self,
        handle: u32,
        secret: &[u8],
        auth_policy: Digest32,
        require_encrypted_session: bool,
    ) {
        self.sealed_objects.insert(
            handle,
            SealedObject {
                secret: Zeroizing::new(secret.to_vec()),
                auth_policy,
                require_encrypted_session,
            },
        );
    }

    /// Create a restricted Ed25519 Guardian Attestation Key bound to `auth_policy`.
    pub fn create_restricted_ak(
        &mut self,
        handle: u32,
        auth_policy: Digest32,
    ) -> Result<Digest32, TpmError> {
        let sk = ed25519_generate()?;
        let pub_bytes = sk.verifying_key().to_bytes();
        self.keys.insert(
            handle,
            RestrictedKeyObject {
                signing_key: sk,
                auth_policy,
            },
        );
        Ok(pub_bytes)
    }

    /// Create a deterministic restricted Ed25519 Guardian AK from `seed`.
    pub fn create_restricted_ak_from_seed(
        &mut self,
        handle: u32,
        auth_policy: Digest32,
        seed: &[u8],
    ) -> Digest32 {
        let sk = ed25519_keypair_from_seed(seed);
        let pub_bytes = sk.verifying_key().to_bytes();
        self.keys.insert(
            handle,
            RestrictedKeyObject {
                signing_key: sk,
                auth_policy,
            },
        );
        pub_bytes
    }

    /// Retrieve public key bytes for `SRK_HANDLE` or a restricted AK handle.
    pub fn get_public_key(&self, handle: u32) -> Result<Digest32, TpmError> {
        if handle == SRK_HANDLE {
            return Ok(self.srk_pub);
        }
        self.keys
            .get(&handle)
            .map(|k| k.signing_key.verifying_key().to_bytes())
            .ok_or(TpmError::KeyNotFound(handle))
    }

    // --- SRK-Salted Parameter Encryption Session ---

    /// Establish an SRK-salted policy session (`TPM2_StartAuthSession`).
    ///
    /// - Rejects non-SRK handles (`TpmError::InvalidSaltedKeyHandle`).
    /// - Rejects weak caller nonces `< 16` bytes (`TpmError::SessionNonceWeak`).
    /// - Rejects replayed caller nonces (`TpmError::SessionNonceReplay`).
    /// - Transmits ONLY encrypted salt envelope + nonces across `bus_tap` (never the
    ///   plaintext salt or derived `session_key`!).
    pub fn start_auth_session(
        &mut self,
        tpm_key_handle: u32,
        encrypt_response: bool,
        nonce_caller_opt: Option<&[u8]>,
    ) -> Result<(u32, Zeroizing<Digest32>), TpmError> {
        if tpm_key_handle != SRK_HANDLE {
            return Err(TpmError::InvalidSaltedKeyHandle(tpm_key_handle));
        }

        let nonce_caller = match nonce_caller_opt {
            Some(nc) => {
                if nc.len() < 16 {
                    return Err(TpmError::SessionNonceWeak(nc.len()));
                }
                nc.to_vec()
            }
            None => csprng_bytes(32)?,
        };

        if self.seen_caller_nonces.contains(&nonce_caller) {
            return Err(TpmError::SessionNonceReplay);
        }
        if self.seen_caller_nonces.len() >= MAX_NONCE_CACHE_ENTRIES {
            self.seen_caller_nonces.clear();
        }
        self.seen_caller_nonces.insert(nonce_caller.clone());

        // Host generates ephemeral 32-byte salt and encapsulates it under SRK transport key.
        let ephemeral_salt = Zeroizing::new(csprng_32()?);
        let transport_key = hkdf_sha256(
            self.srk_secret.as_slice(),
            &self.srk_pub,
            b"TPM2-SRK-Salt-Wrap-v1",
            32,
        )?;
        let (salt_nonce, enc_salt, salt_tag) = aead_encrypt(
            transport_key.as_slice(),
            ephemeral_salt.as_slice(),
            &nonce_caller,
            None,
        )?;

        let nonce_tpm = csprng_bytes(32)?;

        // Record ONLY encapsulated salt + nonces on the bus (zero plaintext key leakage).
        let mut host_wire =
            Vec::with_capacity(salt_nonce.len() + enc_salt.len() + salt_tag.len() + nonce_caller.len());
        host_wire.extend_from_slice(&salt_nonce);
        host_wire.extend_from_slice(&enc_salt);
        host_wire.extend_from_slice(&salt_tag);
        host_wire.extend_from_slice(&nonce_caller);
        self.bus_tap
            .record("HOST->TPM", "TPM2_StartAuthSession", false, host_wire);
        self.bus_tap.record(
            "TPM->HOST",
            "TPM2_StartAuthSession_Resp",
            false,
            nonce_tpm.clone(),
        );

        // TPM decapsulates salt using SRK and verifies tag.
        let dec_salt = aead_decrypt(
            transport_key.as_slice(),
            &salt_nonce,
            &enc_salt,
            &salt_tag,
            &nonce_caller,
        )?;
        if !ct_eq(dec_salt.as_slice(), ephemeral_salt.as_slice()) {
            return Err(TpmError::AeadAuthFailed);
        }

        let mut kdf_salt = Vec::with_capacity(nonce_caller.len() + nonce_tpm.len());
        kdf_salt.extend_from_slice(&nonce_caller);
        kdf_salt.extend_from_slice(&nonce_tpm);
        let sk_vec = hkdf_sha256(
            dec_salt.as_slice(),
            &kdf_salt,
            b"TPM2-SRK-Salted-Session-v1",
            32,
        )?;
        let mut session_key = Zeroizing::new([0u8; 32]);
        for (dst, src) in session_key.iter_mut().zip(sk_vec.iter()) {
            *dst = *src;
        }

        let handle = self.next_session_handle;
        self.next_session_handle = self.next_session_handle.wrapping_add(1);
        let host_copy = Zeroizing::new(*session_key);
        self.sessions.insert(
            handle,
            Tpm2PolicySession {
                encrypt_response,
                session_key,
                policy_digest: ZERO_PCR,
                active: true,
                unseal_count: 0,
            },
        );

        Ok((handle, host_copy))
    }

    /// Flush and explicitly zeroize an active policy session.
    pub fn flush_session(&mut self, session_handle: u32) {
        if let Some(mut sess) = self.sessions.remove(&session_handle) {
            sess.active = false;
            sess.session_key.zeroize();
            sess.policy_digest.zeroize();
        }
    }

    // --- TPM 2.0 Policy Commands ---

    /// Evaluate `TPM2_PolicyPCR` on `session_handle`.
    pub fn policy_pcr(
        &mut self,
        session_handle: u32,
        pcr_indices: &[u8],
        expected_digest: Option<&Digest32>,
    ) -> Result<Digest32, TpmError> {
        let pcr_map = self.pcr_read(pcr_indices)?;
        let actual_composite = compute_pcr_composite(&pcr_map, pcr_indices)?;

        if let Some(exp) = expected_digest {
            if !ct_eq(&actual_composite, exp) {
                return Err(TpmError::PolicyMismatch(format!(
                    "TPM2_PolicyPCR mismatch on PCRs {pcr_indices:?}"
                )));
            }
        }

        let sess = self
            .sessions
            .get_mut(&session_handle)
            .ok_or(TpmError::InactiveSession)?;
        if !sess.active {
            return Err(TpmError::InactiveSession);
        }
        sess.policy_digest = policy_extend_pcr(&sess.policy_digest, pcr_indices, &actual_composite);
        Ok(sess.policy_digest)
    }

    /// Evaluate `TPM2_PolicyNV` anti-rollback comparison on `session_handle`.
    pub fn policy_nv(
        &mut self,
        session_handle: u32,
        nv_index: u32,
        operand_b: u64,
        op: PolicyNvOp,
    ) -> Result<Digest32, TpmError> {
        let nv_val = self
            .nv_counters
            .get(&nv_index)
            .ok_or(TpmError::NvNotDefined(nv_index))?
            .value;

        let ok = match op {
            PolicyNvOp::UnsignedLe => nv_val <= operand_b,
            PolicyNvOp::UnsignedGe => nv_val >= operand_b,
            PolicyNvOp::Eq => nv_val == operand_b,
        };
        if !ok {
            return Err(TpmError::PolicyNvDenied {
                nv_index,
                nv_value: nv_val,
                operand_b,
                op,
            });
        }

        let sess = self
            .sessions
            .get_mut(&session_handle)
            .ok_or(TpmError::InactiveSession)?;
        if !sess.active {
            return Err(TpmError::InactiveSession);
        }
        sess.policy_digest = policy_extend_nv(&sess.policy_digest, nv_index, operand_b, op);
        Ok(sess.policy_digest)
    }

    /// Evaluate `TPM2_PolicyAuthorize` on `session_handle`.
    #[allow(clippy::too_many_arguments)]
    pub fn policy_authorize(
        &mut self,
        session_handle: u32,
        approved_policy: &Digest32,
        policy_ref: &[u8],
        key_sign_pub: &[u8],
        signature: &[u8],
        alg: PolicyAuthorizeAlg,
        hmac_key: Option<&[u8]>,
    ) -> Result<Digest32, TpmError> {
        let sess = self
            .sessions
            .get_mut(&session_handle)
            .ok_or(TpmError::InactiveSession)?;
        if !sess.active {
            return Err(TpmError::InactiveSession);
        }
        if !ct_eq(&sess.policy_digest, approved_policy) {
            return Err(TpmError::PolicyAuthorizeFailed(
                "session policyDigest != approvedPolicy".to_owned(),
            ));
        }

        let mut msg_in = Vec::with_capacity(32 + policy_ref.len());
        msg_in.extend_from_slice(approved_policy);
        msg_in.extend_from_slice(policy_ref);
        let msg = sha256_bytes(&msg_in);

        let sig_ok = match alg {
            PolicyAuthorizeAlg::Ed25519Sha256 => ed25519_verify(key_sign_pub, &msg, signature),
            PolicyAuthorizeAlg::HmacSha256 => {
                if let Some(hk) = hmac_key {
                    let expected = hmac_sha256(hk, &msg);
                    ct_eq(&expected, signature)
                } else {
                    false
                }
            }
        };
        if !sig_ok {
            return Err(TpmError::PolicyAuthorizeFailed(
                "PolicyAuthorize signature verification failed".to_owned(),
            ));
        }

        sess.policy_digest = policy_authorize_digest(key_sign_pub, policy_ref);
        Ok(sess.policy_digest)
    }

    // --- Privileged Commands: Unseal & Quote ---

    /// Execute `TPM2_Unseal` with object-level mandatory `TPMA_SESSION_ENCRYPT`
    /// and single-use Phase-0 unseal guard (`BYP5-01A`).
    pub fn unseal(
        &mut self,
        handle: u32,
        session_handle: u32,
        caller_require_encrypted: bool,
    ) -> Result<UnsealEnvelope, TpmError> {
        let (obj_require_enc, obj_policy, obj_secret_len) = {
            let obj = self
                .sealed_objects
                .get(&handle)
                .ok_or(TpmError::ObjectNotFound(handle))?;
            (
                obj.require_encrypted_session,
                obj.auth_policy,
                obj.secret.len(),
            )
        };

        let (encrypt_response, sess_policy, sess_key_copy) = {
            let sess = self
                .sessions
                .get(&session_handle)
                .ok_or(TpmError::InactiveSession)?;
            if !sess.active {
                return Err(TpmError::InactiveSession);
            }
            if sess.unseal_count > 0 {
                return Err(TpmError::SingleUseUnsealReplay);
            }
            (
                sess.encrypt_response,
                sess.policy_digest,
                Zeroizing::new(*sess.session_key),
            )
        };

        // Object-level mandatory TPMA_SESSION_ENCRYPT: cannot be bypassed by caller flag!
        if (caller_require_encrypted || obj_require_enc) && !encrypt_response {
            return Err(TpmError::PlaintextUnsealDenied(handle));
        }

        if !ct_eq(&sess_policy, &obj_policy) {
            return Err(TpmError::PolicyMismatch(format!(
                "TPM2_Unseal policy mismatch for handle 0x{handle:08x}"
            )));
        }

        // Mark session single-use unseal consumed BEFORE releasing envelope.
        if let Some(sess) = self.sessions.get_mut(&session_handle) {
            sess.unseal_count = sess.unseal_count.saturating_add(1);
        }

        let obj_secret = {
            let obj = self
                .sealed_objects
                .get(&handle)
                .ok_or(TpmError::ObjectNotFound(handle))?;
            Zeroizing::new(obj.secret.as_slice().to_vec())
        };
        let _ = obj_secret_len;

        if encrypt_response {
            let mut aad = Vec::with_capacity(8);
            aad.extend_from_slice(&handle.to_be_bytes());
            aad.extend_from_slice(&session_handle.to_be_bytes());
            let (nonce, ct, tag) = aead_encrypt(sess_key_copy.as_slice(), &obj_secret, &aad, None)?;

            let mut wire = Vec::with_capacity(nonce.len() + ct.len() + tag.len());
            wire.extend_from_slice(&nonce);
            wire.extend_from_slice(&ct);
            wire.extend_from_slice(&tag);
            self.bus_tap
                .record("TPM->HOST", &format!("TPM2_Unseal(0x{handle:08x})"), true, wire);

            Ok(UnsealEnvelope {
                encrypted: true,
                handle,
                session_handle,
                nonce: nonce.to_vec(),
                ciphertext: ct,
                tag: tag.to_vec(),
            })
        } else {
            self.bus_tap.record(
                "TPM->HOST",
                &format!("TPM2_Unseal(0x{handle:08x})"),
                false,
                obj_secret.as_slice().to_vec(),
            );
            Ok(UnsealEnvelope {
                encrypted: false,
                handle,
                session_handle,
                nonce: Vec::new(),
                ciphertext: obj_secret.as_slice().to_vec(),
                tag: Vec::new(),
            })
        }
    }

    /// Execute `TPM2_Quote` signed by the restricted Guardian AK gated by `authPolicy`.
    pub fn quote(
        &mut self,
        ak_handle: u32,
        session_handle: u32,
        qualifying_data: &[u8],
        pcr_indices: &[u8],
    ) -> Result<QuoteBundle, TpmError> {
        let sess_policy = {
            let sess = self
                .sessions
                .get(&session_handle)
                .ok_or(TpmError::InactiveSession)?;
            if !sess.active {
                return Err(TpmError::InactiveSession);
            }
            sess.policy_digest
        };

        let ak_policy = self
            .keys
            .get(&ak_handle)
            .ok_or(TpmError::KeyNotFound(ak_handle))?
            .auth_policy;

        if !ct_eq(&sess_policy, &ak_policy) {
            return Err(TpmError::PolicyMismatch(format!(
                "TPM2_Quote policy mismatch for AK 0x{ak_handle:08x}"
            )));
        }

        let unique: BTreeSet<u8> = pcr_indices.iter().copied().collect();
        let indices: Vec<u8> = unique.into_iter().collect();
        let pcr_map = self.pcr_read(&indices)?;
        let pcr_comp = compute_pcr_composite(&pcr_map, &indices)?;

        let ak = self
            .keys
            .get(&ak_handle)
            .ok_or(TpmError::KeyNotFound(ak_handle))?;
        let ak_pub = ak.signing_key.verifying_key().to_bytes();

        let attest = QuoteAttest {
            magic: format!("0x{TPM2_GENERATED_VALUE:08x}"),
            attest_type: format!("0x{TPM2_ST_ATTEST_QUOTE:04x}"),
            ak_pub_sha256: hex::encode(sha256_bytes(&ak_pub)),
            qualifying_data_hex: hex::encode(qualifying_data),
            reset_count: self.reset_count,
            pcr_indices: indices,
            pcr_digest_hex: hex::encode(pcr_comp),
        };
        let attest_bytes = serde_json::to_vec(&attest)
            .map_err(|e| TpmError::CryptoError(format!("quote serialize error: {e}")))?;
        let sig = ak.signing_key.sign(&attest_bytes).to_bytes();

        let mut wire = Vec::with_capacity(attest_bytes.len() + sig.len());
        wire.extend_from_slice(&attest_bytes);
        wire.extend_from_slice(&sig);
        self.bus_tap.record(
            "TPM->HOST",
            &format!("TPM2_Quote(0x{ak_handle:08x})"),
            false,
            wire,
        );

        Ok(QuoteBundle {
            attest,
            attest_bytes_hex: hex::encode(&attest_bytes),
            signature_hex: hex::encode(sig),
            ak_pub_hex: hex::encode(ak_pub),
        })
    }

    /// Offline verifier for a `TPM2_Quote` bundle signed by `expected_ak_pub`.
    #[must_use]
    pub fn verify_quote(
        bundle: &QuoteBundle,
        expected_ak_pub: &[u8],
        expected_qualifying_data: &[u8],
    ) -> bool {
        let Ok(attest_bytes) = hex::decode(&bundle.attest_bytes_hex) else {
            return false;
        };
        let Ok(sig_bytes) = hex::decode(&bundle.signature_hex) else {
            return false;
        };
        if !ed25519_verify(expected_ak_pub, &attest_bytes, &sig_bytes) {
            return false;
        }
        let Ok(parsed) = serde_json::from_slice::<QuoteAttest>(&attest_bytes) else {
            return false;
        };
        let expected_magic = format!("0x{TPM2_GENERATED_VALUE:08x}");
        let expected_type = format!("0x{TPM2_ST_ATTEST_QUOTE:04x}");
        if parsed.magic != expected_magic
            || parsed.attest_type != expected_type
            || serde_json::to_vec(&bundle.attest).ok().as_deref() != Some(attest_bytes.as_slice())
        {
            return false;
        }
        parsed.qualifying_data_hex == hex::encode(expected_qualifying_data)
    }
}
