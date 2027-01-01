// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive deterministic wire-protocol tests for `hearth-tpm-attest::hw`.
//!
//! Includes a full-protocol in-memory `MockWireTpm` implementing TCG TPM 2.0 wire framing,
//! ECDH P-256 and RSA-2048 OAEP-SHA256 (`"SECRET\0"`) SRK salt exchange, `KDFa`/`KDFe`,
//! `cpHash`/`rpHash` HMAC verification, AES-128-CFB128 encrypted `TPM2_Unseal`,
//! `PolicyPCR`, `PolicyNV`, `LoadExternal`, `VerifySignature`, `PolicyAuthorize`,
//! `PolicyGetDigest`, `NV_Increment`, `Quote` (ECDSA P-256 & RSA-PSS), and `FlushContext`,
//! plus raw bus-transcript recording proving zero plaintext `ProofSeed` leakage on the wire.

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::tpm2::{compute_pcr_composite, compute_rfc4226_hotp, ct_eq, hkdf_sha256_domain, hmac_sha256, seal_personal_canary, sha256_bytes};
use crate::types::{
    Digest32, Phase0Status, TpmError, GUARDIAN_AK_HANDLE, NV_MIN_VER_INDEX,
    NV_SCAN_EPOCH_INDEX, PCR_COUNT, POLICY_REF_DEFAULT, PROOF_SEED_HANDLE, SRK_HANDLE,
    TPM2_GENERATED_VALUE, TPM2_ST_ATTEST_QUOTE,
};
use aws_lc_rs::agreement;
use aws_lc_rs::digest::{Digest as AwsDigest, SHA256 as AWS_SHA256};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{
    KeyPair as RsaSignKeyPair, KeySize, OaepPrivateDecryptingKey, PrivateDecryptingKey,
    OAEP_SHA256_MGF1SHA256,
};
use aws_lc_rs::signature::{
    self, EcdsaCurve, EcdsaKeyPair, EcdsaSignatureFormat, EcdsaSigningAlgorithm,
    EcdsaVerificationAlgorithm, KeyPair, ParsedPublicKey,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

enum MockSrkKey {
    EccP256 {
        priv_key: agreement::PrivateKey,
        x: [u8; 32],
        pub_area: Vec<u8>,
        name: Vec<u8>,
    },
    Rsa2048 {
        priv_key: PrivateDecryptingKey,
        pub_area: Vec<u8>,
        name: Vec<u8>,
    },
}

enum MockAkKey {
    EcdsaP256 {
        keypair: EcdsaKeyPair,
        pub_key: TpmPublicKey,
        pub_area: Vec<u8>,
        name: Vec<u8>,
    },
    RsaPss2048 {
        keypair: RsaSignKeyPair,
        pub_key: TpmPublicKey,
        pub_area: Vec<u8>,
        name: Vec<u8>,
    },
}

struct MockSessionState {
    session_key: [u8; 32],
    nonce_tpm: Vec<u8>,
    policy_digest: Digest32,
}

/// Full-protocol TCG TPM 2.0 wire responder recording every byte sent or received.
struct MockWireTpm {
    pcrs: [Digest32; PCR_COUNT],
    nv: BTreeMap<u32, u64>,
    nv_pub_areas: BTreeMap<u32, Vec<u8>>,
    srk: MockSrkKey,
    ak: MockAkKey,
    proof_seed: Vec<u8>,
    proof_seed_policy: Digest32,
    proof_seed_pub_area: Vec<u8>,
    proof_seed_name: Vec<u8>,
    transient_objects: BTreeMap<u32, TpmPublicInfo>,
    sessions: BTreeMap<u32, MockSessionState>,
    next_transient: u32,
    next_session: u32,
    ticket_hmac_key: [u8; 32],
    nonce_counter: u64,
    flushed_handles: Vec<u32>,
    wire_transcript: Vec<Vec<u8>>,
    pending_resp: Vec<u8>,
    // Adversarial fault-injection switches:
    override_nonce: Option<Vec<u8>>,
    omit_pcr: Option<u8>,
    corrupt_pcr11_extend: bool,
    override_resp_tag: Option<u16>,
    inject_eintr_reads: usize,
    inject_nv_protocol_err: bool,
    force_plaintext_unseal_response: bool,
    replay_session_nonce_tpm: bool,
    corrupt_quote_signature: bool,
    override_quote_extra_data: Option<Vec<u8>>,
}

/// Compute exact TCG TPM 2.0 Part 3 wire policy digest extensions used by `MockWireTpm`
/// (matches TPM 2.0 `PolicyPCR`, `PolicyNV`, `PolicyAuthorize` algebra).
fn tcg_policy_pcr(cur: &Digest32, pcr_indices: &[u8], pcr_digest: &Digest32) -> Digest32 {
    let mut bitmap = [0u8; 3];
    for &idx in pcr_indices {
        if let Some(slot) = bitmap.get_mut(usize::from(idx / 8)) {
            *slot |= 1u8 << (idx % 8);
        }
    }
    let mut h = Sha256::new();
    h.update(cur);
    h.update(TPM_CC_POLICY_PCR.to_be_bytes());
    // TPML_PCR_SELECTION
    h.update(1u32.to_be_bytes());
    h.update(TPM_ALG_SHA256.to_be_bytes());
    h.update([3u8]);
    h.update(bitmap);
    h.update(pcr_digest);
    h.finalize().into()
}

fn tcg_policy_nv(
    cur: &Digest32,
    nv_name: &[u8],
    operand_b: &[u8],
    offset: u16,
    operation: u16,
) -> Digest32 {
    let mut args = Sha256::new();
    args.update(operand_b);
    args.update(offset.to_be_bytes());
    args.update(operation.to_be_bytes());
    let args_hash = args.finalize();

    let mut h = Sha256::new();
    h.update(cur);
    h.update(TPM_CC_POLICY_NV.to_be_bytes());
    h.update(args_hash);
    h.update(nv_name);
    h.finalize().into()
}

fn tcg_policy_authorize(key_sign_name: &[u8], policy_ref: &[u8]) -> Digest32 {
    let mut h1 = Sha256::new();
    h1.update([0u8; 32]);
    h1.update(TPM_CC_POLICY_AUTHORIZE.to_be_bytes());
    h1.update(key_sign_name);
    let d1 = h1.finalize();

    let mut h2 = Sha256::new();
    h2.update(d1);
    h2.update(policy_ref);
    h2.finalize().into()
}

fn encode_nv_public(nv_index: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(14);
    push_be_u32(&mut out, nv_index);
    push_be_u16(&mut out, TPM_ALG_SHA256);
    push_be_u32(&mut out, 0x0002_0002); // TPMA_NV_OWNERREAD | TPMA_NV_COUNTER
    push_be_u16(&mut out, 0); // empty authPolicy
    push_be_u16(&mut out, 8); // 8-byte monotonic counter
    out
}

fn parse_der_len(buf: &[u8], off: &mut usize) -> Option<usize> {
    let first = *buf.get(*off)?;
    *off = off.saturating_add(1);
    if first < 0x80 {
        return Some(usize::from(first));
    }
    let nbytes = usize::from(first & 0x7F);
    if nbytes == 0 || nbytes > 4 {
        return None;
    }
    let mut len = 0usize;
    for _ in 0..nbytes {
        let b = *buf.get(*off)?;
        *off = off.saturating_add(1);
        len = (len << 8) | usize::from(b);
    }
    Some(len)
}

/// Extract raw big-endian RSA `(modulus, exponent)` from DER X.509 `SubjectPublicKeyInfo`.
fn extract_rsa_n_e_from_spki(spki: &[u8]) -> (Vec<u8>, u32) {
    let mut off = 0usize;
    assert_eq!(spki.get(off), Some(&0x30));
    off += 1;
    let _ = parse_der_len(spki, &mut off).unwrap();
    // Skip AlgorithmIdentifier SEQUENCE
    assert_eq!(spki.get(off), Some(&0x30));
    off += 1;
    let alg_len = parse_der_len(spki, &mut off).unwrap();
    off += alg_len;
    // BIT STRING
    assert_eq!(spki.get(off), Some(&0x03));
    off += 1;
    let _bs_len = parse_der_len(spki, &mut off).unwrap();
    off += 1; // unused bits byte = 0
    // RSAPublicKey SEQUENCE { INTEGER n, INTEGER e }
    assert_eq!(spki.get(off), Some(&0x30));
    off += 1;
    let _seq_len = parse_der_len(spki, &mut off).unwrap();
    assert_eq!(spki.get(off), Some(&0x02));
    off += 1;
    let n_len = parse_der_len(spki, &mut off).unwrap();
    let n_raw = spki.get(off..off + n_len).unwrap();
    off += n_len;
    let n_trimmed = if n_raw.first() == Some(&0x00) && n_raw.len() > 256 {
        n_raw.get(1..).unwrap()
    } else {
        n_raw
    };
    assert_eq!(spki.get(off), Some(&0x02));
    off += 1;
    let e_len = parse_der_len(spki, &mut off).unwrap();
    let e_raw = spki.get(off..off + e_len).unwrap();
    let mut exp = 0u32;
    for &b in e_raw {
        exp = (exp << 8) | u32::from(b);
    }
    (n_trimmed.to_vec(), exp)
}

impl MockWireTpm {
    fn new() -> Self {
        Self::with_keys(false, false)
    }

    fn with_keys(use_rsa_srk: bool, use_rsa_ak: bool) -> Self {
        let mut pcrs = [[0u8; 32]; PCR_COUNT];
        for (idx, label) in [
            (0usize, b"uefi-fw".as_slice()),
            (2, b"oprom-driver"),
            (4, b"guardian-uki-svn2"),
            (7, b"secure-boot-policy"),
            (8, b"grub-cmdline"),
            (9, b"initrd-measure"),
            (11, b"guardian-uki-sections-pre-latch"),
            (14, b"mok-policy"),
        ] {
            if let Some(slot) = pcrs.get_mut(idx) {
                *slot = sha256_bytes(label);
            }
        }

        let mut nv = BTreeMap::new();
        nv.insert(NV_MIN_VER_INDEX, 2);
        nv.insert(NV_SCAN_EPOCH_INDEX, 42);
        let mut nv_pub_areas = BTreeMap::new();
        nv_pub_areas.insert(NV_MIN_VER_INDEX, encode_nv_public(NV_MIN_VER_INDEX));
        nv_pub_areas.insert(NV_SCAN_EPOCH_INDEX, encode_nv_public(NV_SCAN_EPOCH_INDEX));

        let srk = if use_rsa_srk {
            let priv_key = PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap();
            let spki = AsDer::<aws_lc_rs::encoding::PublicKeyX509Der>::as_der(&priv_key.public_key()).unwrap();
            let (modulus, exponent) = extract_rsa_n_e_from_spki(spki.as_ref());
            let pub_area = encode_tpmt_public_rsa(0x0003_0072, &[], true, TPM_ALG_NULL, exponent, &modulus).unwrap();
            let name = compute_tpm_name(TPM_ALG_SHA256, &pub_area).unwrap();
            MockSrkKey::Rsa2048 {
                priv_key,
                pub_area,
                name,
            }
        } else {
            let priv_key = agreement::PrivateKey::generate(&agreement::ECDH_P256).unwrap();
            let pub_pt = priv_key.compute_public_key().unwrap();
            let bytes = pub_pt.as_ref();
            let mut x = [0u8; 32];
            let mut y = [0u8; 32];
            x.copy_from_slice(bytes.get(1..33).unwrap());
            y.copy_from_slice(bytes.get(33..65).unwrap());
            let pub_area =
                encode_tpmt_public_ecc(TPM_ECC_NIST_P256, 0x0003_0072, &[], true, TPM_ALG_NULL, &x, &y)
                    .unwrap();
            let name = compute_tpm_name(TPM_ALG_SHA256, &pub_area).unwrap();
            MockSrkKey::EccP256 {
                priv_key,
                x,
                pub_area,
                name,
            }
        };

        let ak = if use_rsa_ak {
            let keypair = RsaSignKeyPair::generate(KeySize::Rsa2048).unwrap();
            let spki = AsDer::<aws_lc_rs::encoding::PublicKeyX509Der>::as_der(keypair.public_key()).unwrap();
            let (modulus, exponent) = extract_rsa_n_e_from_spki(spki.as_ref());
            let pub_area =
                encode_tpmt_public_rsa(0x0005_0072, &[], false, TPM_ALG_RSAPSS, exponent, &modulus)
                    .unwrap();
            let name = compute_tpm_name(TPM_ALG_SHA256, &pub_area).unwrap();
            MockAkKey::RsaPss2048 {
                keypair,
                pub_key: TpmPublicKey::Rsa { exponent, modulus },
                pub_area,
                name,
            }
        } else {
            let alg = EcdsaSigningAlgorithm::get(
                EcdsaCurve::P256,
                &AWS_SHA256,
                EcdsaSignatureFormat::Fixed,
            )
            .unwrap();
            let keypair = EcdsaKeyPair::generate(alg).unwrap();
            let pt = keypair.public_key().as_ref();
            let x = pt.get(1..33).unwrap().to_vec();
            let y = pt.get(33..65).unwrap().to_vec();
            let pub_area = encode_tpmt_public_ecc(
                TPM_ECC_NIST_P256,
                0x0005_0072,
                &[],
                false,
                TPM_ALG_ECDSA,
                &x,
                &y,
            )
            .unwrap();
            let name = compute_tpm_name(TPM_ALG_SHA256, &pub_area).unwrap();
            MockAkKey::EcdsaP256 {
                keypair,
                pub_key: TpmPublicKey::Ecc {
                    curve_id: TPM_ECC_NIST_P256,
                    x,
                    y,
                },
                pub_area,
                name,
            }
        };

        // Distinctive 32-byte ProofSeed secret that MUST NEVER appear in plaintext on the wire!
        let proof_seed = b"HEARTH_PROOF_SEED_SECRET_32BYTES".to_vec();
        let proof_seed_policy = [0u8; 32];
        let proof_seed_pub_area =
            encode_tpmt_public_keyedhash(0x0000_0002, &proof_seed_policy, &[0x11; 32]).unwrap();
        let proof_seed_name = compute_tpm_name(TPM_ALG_SHA256, &proof_seed_pub_area).unwrap();

        Self {
            pcrs,
            nv,
            nv_pub_areas,
            srk,
            ak,
            proof_seed,
            proof_seed_policy,
            proof_seed_pub_area,
            proof_seed_name,
            transient_objects: BTreeMap::new(),
            sessions: BTreeMap::new(),
            next_transient: 0x8000_0001,
            next_session: 0x0300_0001,
            ticket_hmac_key: sha256_bytes(b"mock-tpm-hierarchy-proof"),
            nonce_counter: 1,
            flushed_handles: Vec::new(),
            wire_transcript: Vec::new(),
            pending_resp: Vec::new(),
            override_nonce: None,
            omit_pcr: None,
            corrupt_pcr11_extend: false,
            override_resp_tag: None,
            inject_eintr_reads: 0,
            inject_nv_protocol_err: false,
            force_plaintext_unseal_response: false,
            replay_session_nonce_tpm: false,
            corrupt_quote_signature: false,
            override_quote_extra_data: None,
        }
    }

    fn ak_public_key(&self) -> TpmPublicKey {
        match &self.ak {
            MockAkKey::EcdsaP256 { pub_key, .. } | MockAkKey::RsaPss2048 { pub_key, .. } => {
                pub_key.clone()
            }
        }
    }

    /// Provision `PROOF_SEED_HANDLE` policy and return a matching [`HardwareEnrollmentPolicy`].
    fn provision_enrollment(&mut self, uki_svn: u64) -> (HardwareEnrollmentPolicy, Vec<u8>) {
        self.provision_enrollment_for_pcrs(uki_svn, None, vec![0u8, 2, 7, 8, 9])
    }

    /// Provision `PROOF_SEED_HANDLE` policy for an explicit profile & platform PCR set
    /// (supporting Secure Boot Profiles A/B AND Profile C `MeasuredNoSecureBoot` without PCR 7/14).
    fn provision_enrollment_for_pcrs(
        &mut self,
        uki_svn: u64,
        boot_profile: Option<crate::types::SecureBootProfile>,
        platform_pcr_indices: Vec<u8>,
    ) -> (HardwareEnrollmentPolicy, Vec<u8>) {
        // Generate PolicyAuthorize authority keypair (ECDSA P-256)
        let alg = EcdsaSigningAlgorithm::get(
            EcdsaCurve::P256,
            &AWS_SHA256,
            EcdsaSignatureFormat::Fixed,
        )
        .unwrap();
        let auth_kp = EcdsaKeyPair::generate(alg).unwrap();
        let pt = auth_kp.public_key().as_ref();
        let ax = pt.get(1..33).unwrap();
        let ay = pt.get(33..65).unwrap();
        let auth_pub_area = encode_tpmt_public_ecc(
            TPM_ECC_NIST_P256,
            0x0004_0072,
            &[],
            false,
            TPM_ALG_ECDSA,
            ax,
            ay,
        )
        .unwrap();
        let auth_name = compute_tpm_name(TPM_ALG_SHA256, &auth_pub_area).unwrap();

        let pcr4 = self.pcrs[4];
        let pcr11 = self.pcrs[11];
        let mut p411 = BTreeMap::new();
        p411.insert(4u8, pcr4);
        p411.insert(11u8, pcr11);
        let comp411 = compute_pcr_composite(&p411, &[4, 11]).unwrap();
        let d_pcr = tcg_policy_pcr(&[0u8; 32], &[4, 11], &comp411);
        let nv_min_name =
            compute_tpm_name(TPM_ALG_SHA256, self.nv_pub_areas.get(&NV_MIN_VER_INDEX).unwrap())
                .unwrap();
        let approved_subpolicy =
            tcg_policy_nv(&d_pcr, &nv_min_name, &uki_svn.to_be_bytes(), 0, TPM_EO_UNSIGNED_LE);

        // Sign SHA256(approved_subpolicy || policy_ref) with authority ECDSA P-256 key
        let mut auth_msg_in = Vec::with_capacity(32 + POLICY_REF_DEFAULT.len());
        auth_msg_in.extend_from_slice(&approved_subpolicy);
        auth_msg_in.extend_from_slice(POLICY_REF_DEFAULT);
        let auth_digest = sha256_bytes(&auth_msg_in);
        let aws_dig = AwsDigest::import_less_safe(&auth_digest, &AWS_SHA256).unwrap();
        let raw_sig = auth_kp.sign_digest(&aws_dig).unwrap();
        let subpolicy_signature = TpmSignature::EcdsaP256Sha256 {
            r: raw_sig.as_ref().get(0..32).unwrap().to_vec(),
            s: raw_sig.as_ref().get(32..64).unwrap().to_vec(),
        };

        let mut enrolled_platform_pcrs = BTreeMap::new();
        for &idx in &platform_pcr_indices {
            enrolled_platform_pcrs.insert(idx, *self.pcrs.get(usize::from(idx)).unwrap());
        }
        let plat_comp = compute_pcr_composite(&enrolled_platform_pcrs, &platform_pcr_indices).unwrap();
        let d_auth = tcg_policy_authorize(&auth_name, POLICY_REF_DEFAULT);
        let guardian_policy = tcg_policy_pcr(&d_auth, &platform_pcr_indices, &plat_comp);

        // Bind ProofSeed object's authPolicy to guardian_policy
        self.proof_seed_policy = guardian_policy;
        self.proof_seed_pub_area =
            encode_tpmt_public_keyedhash(0x0000_0002, &guardian_policy, &[0x11; 32]).unwrap();
        self.proof_seed_name = compute_tpm_name(TPM_ALG_SHA256, &self.proof_seed_pub_area).unwrap();

        let sealed_canary = seal_personal_canary(&self.proof_seed, "cedar-quartz-beacon").unwrap();

        let srk_pub_area = match &self.srk {
            MockSrkKey::Rsa2048 { pub_area, .. } | MockSrkKey::EccP256 { pub_area, .. } => pub_area,
        };
        let srk_pub = Some(parse_tpmt_public(srk_pub_area).unwrap().key);
        let policy = HardwareEnrollmentPolicy {
            ak_pub: self.ak_public_key(),
            srk_pub,
            policy_authority_pub_area: auth_pub_area,
            policy_ref: POLICY_REF_DEFAULT.to_vec(),
            uki_svn,
            expected_pcr4: pcr4,
            expected_pcr11_pre_latch: pcr11,
            platform_pcr_indices,
            enrolled_platform_pcrs,
            approved_subpolicy,
            subpolicy_signature,
            expected_guardian_policy: guardian_policy,
            sealed_canary: Some(sealed_canary),
            latch_pcr11: true,
            boot_profile,
        };
        (policy, self.proof_seed.clone())
    }

    fn next_tpm_nonce(&mut self) -> Vec<u8> {
        let ctr = self.nonce_counter;
        if !self.replay_session_nonce_tpm {
            self.nonce_counter = self.nonce_counter.saturating_add(1);
        }
        sha256_bytes(&format!("mock-tpm-nonce-{ctr}").into_bytes()).to_vec()
    }

    fn compute_ticket(&self, hierarchy: u32, key_name: &[u8], digest: &[u8]) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&TPM_ST_VERIFIED.to_be_bytes());
        msg.extend_from_slice(&hierarchy.to_be_bytes());
        msg.extend_from_slice(key_name);
        msg.extend_from_slice(digest);
        hmac_sha256(&self.ticket_hmac_key, &msg).to_vec()
    }

    fn wire_contains_secret(&self, secret: &[u8]) -> bool {
        if secret.is_empty() {
            return false;
        }
        // Check full secret AND every 16-byte window of the secret!
        let win_len = secret.len().min(16);
        self.wire_transcript.iter().any(|frame| {
            secret
                .windows(win_len)
                .any(|needle| frame.windows(needle.len()).any(|w| w == needle))
        })
    }

    fn error_resp(rc: u32) -> Vec<u8> {
        let mut r = Vec::with_capacity(10);
        push_be_u16(&mut r, TPM_ST_NO_SESSIONS);
        push_be_u32(&mut r, 10);
        push_be_u32(&mut r, rc);
        r
    }

    fn decrypt_srk_salt(&self, enc_salt: &[u8]) -> Result<[u8; 32], ()> {
        match &self.srk {
            MockSrkKey::EccP256 {
                priv_key,
                x: srk_x,
                ..
            } => {
                let mut off = 0usize;
                let eph_x = read_tpm2b(enc_salt, &mut off).map_err(|_| ())?;
                let eph_y = read_tpm2b(enc_salt, &mut off).map_err(|_| ())?;
                let peer_pt = encode_ecc_uncompressed_point(eph_x, eph_y, 32).map_err(|_| ())?;
                let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &peer_pt);
                let salt_vec = agreement::agree(priv_key, peer, (), |z| {
                    Ok(kdfe_sha256(z, "SECRET", eph_x, srk_x, 256))
                })?;
                let mut salt = [0u8; 32];
                salt.copy_from_slice(salt_vec.as_slice());
                Ok(salt)
            }
            MockSrkKey::Rsa2048 { priv_key, .. } => {
                let oaep = OaepPrivateDecryptingKey::new(priv_key.clone()).map_err(|_| ())?;
                let mut pt = vec![0u8; oaep.min_output_size()];
                let dec = oaep
                    .decrypt(&OAEP_SHA256_MGF1SHA256, enc_salt, &mut pt, Some(b"SECRET\0"))
                    .map_err(|_| ())?;
                if dec.len() != 32 {
                    return Err(());
                }
                let mut salt = [0u8; 32];
                salt.copy_from_slice(dec);
                Ok(salt)
            }
        }
    }
}

impl Write for MockWireTpm {
    fn write(&mut self, cmd: &[u8]) -> io::Result<usize> {
        self.wire_transcript.push(cmd.to_vec());
        let cc = read_be_u32(cmd, 6).map_err(|_| io::Error::other("bad cc"))?;
        let mut resp = Vec::new();
        match cc {
            TPM_CC_GET_RANDOM => {
                let req = usize::from(read_be_u16(cmd, 10).map_err(|_| io::Error::other("len"))?);
                let payload = self
                    .override_nonce
                    .clone()
                    .unwrap_or_else(|| vec![0xA5u8; req]);
                let tag = self.override_resp_tag.unwrap_or(TPM_ST_NO_SESSIONS);
                push_be_u16(&mut resp, tag);
                push_be_u32(&mut resp, (12 + payload.len()) as u32);
                push_be_u32(&mut resp, TPM_RC_SUCCESS);
                push_be_u16(&mut resp, payload.len() as u16);
                resp.extend_from_slice(&payload);
            }
            TPM_CC_PCR_READ => {
                let mut bitmap = [0u8; 3];
                let req_bm = cmd.get(17..20).ok_or_else(|| io::Error::other("bitmap"))?;
                bitmap.copy_from_slice(req_bm);
                if let Some(omit) = self.omit_pcr {
                    if let Some(slot) = bitmap.get_mut(usize::from(omit / 8)) {
                        *slot &= !(1u8 << (omit % 8));
                    }
                }
                let mut digests: Vec<Digest32> = Vec::new();
                for idx in 0..PCR_COUNT {
                    let b = bitmap.get(idx / 8).copied().unwrap_or(0);
                    if (b & (1u8 << (idx % 8))) != 0 {
                        if let Some(v) = self.pcrs.get(idx) {
                            digests.push(*v);
                        }
                    }
                }
                let mut body = Vec::new();
                push_be_u32(&mut body, 1);
                push_be_u32(&mut body, 1);
                push_be_u16(&mut body, TPM_ALG_SHA256);
                body.push(3);
                body.extend_from_slice(&bitmap);
                push_be_u32(&mut body, digests.len() as u32);
                for d in digests {
                    push_be_u16(&mut body, 32);
                    body.extend_from_slice(&d);
                }
                let tag = self.override_resp_tag.unwrap_or(TPM_ST_NO_SESSIONS);
                push_be_u16(&mut resp, tag);
                push_be_u32(&mut resp, (10 + body.len()) as u32);
                push_be_u32(&mut resp, TPM_RC_SUCCESS);
                resp.extend_from_slice(&body);
            }
            TPM_CC_PCR_EXTEND => {
                let pcr_idx = read_be_u32(cmd, 10).map_err(|_| io::Error::other("pcr"))? as usize;
                let dig = cmd.get(33..65).ok_or_else(|| io::Error::other("dig"))?;
                if let Some(slot) = self.pcrs.get_mut(pcr_idx) {
                    if self.corrupt_pcr11_extend && pcr_idx == 11 {
                        *slot = [0xEEu8; 32];
                    } else {
                        let mut inp = Vec::with_capacity(64);
                        inp.extend_from_slice(slot);
                        inp.extend_from_slice(dig);
                        *slot = sha256_bytes(&inp);
                    }
                }
                let tag = self.override_resp_tag.unwrap_or(TPM_ST_SESSIONS);
                push_be_u16(&mut resp, tag);
                push_be_u32(&mut resp, 10);
                push_be_u32(&mut resp, TPM_RC_SUCCESS);
            }
            TPM_CC_NV_READ => {
                if self.inject_nv_protocol_err {
                    push_be_u16(&mut resp, TPM_ST_SESSIONS);
                    push_be_u32(&mut resp, 12);
                    push_be_u32(&mut resp, TPM_RC_SUCCESS);
                    push_be_u16(&mut resp, 0);
                } else {
                    let nv_idx = read_be_u32(cmd, 14).map_err(|_| io::Error::other("nv"))?;
                    if let Some(&val) = self.nv.get(&nv_idx) {
                        let tag = self.override_resp_tag.unwrap_or(TPM_ST_SESSIONS);
                        push_be_u16(&mut resp, tag);
                        push_be_u32(&mut resp, 24);
                        push_be_u32(&mut resp, TPM_RC_SUCCESS);
                        push_be_u32(&mut resp, 10);
                        push_be_u16(&mut resp, 8);
                        resp.extend_from_slice(&val.to_be_bytes());
                    } else {
                        resp = Self::error_resp(0x0000_018B);
                    }
                }
            }
            TPM_CC_NV_READ_PUBLIC => {
                let nv_idx = read_be_u32(cmd, 10).map_err(|_| io::Error::other("nv_idx"))?;
                if let Some(area) = self.nv_pub_areas.get(&nv_idx) {
                    let name = compute_tpm_name(TPM_ALG_SHA256, area).unwrap();
                    let mut body = Vec::new();
                    push_tpm2b(&mut body, area).unwrap();
                    push_tpm2b(&mut body, &name).unwrap();
                    push_be_u16(&mut resp, TPM_ST_NO_SESSIONS);
                    push_be_u32(&mut resp, (10 + body.len()) as u32);
                    push_be_u32(&mut resp, TPM_RC_SUCCESS);
                    resp.extend_from_slice(&body);
                } else {
                    resp = Self::error_resp(0x0000_018B);
                }
            }
            TPM_CC_NV_INCREMENT => {
                let nv_idx = read_be_u32(cmd, 14).map_err(|_| io::Error::other("nv_idx"))?;
                if let Some(slot) = self.nv.get_mut(&nv_idx) {
                    *slot = slot.saturating_add(1);
                    push_be_u16(&mut resp, TPM_ST_SESSIONS);
                    push_be_u32(&mut resp, 14);
                    push_be_u32(&mut resp, TPM_RC_SUCCESS);
                    push_be_u32(&mut resp, 0);
                } else {
                    resp = Self::error_resp(0x0000_018B);
                }
            }
            TPM_CC_READ_PUBLIC => {
                let handle = read_be_u32(cmd, 10).map_err(|_| io::Error::other("handle"))?;
                let pair = match handle {
                    SRK_HANDLE => match &self.srk {
                        MockSrkKey::EccP256 { pub_area, name, .. }
                        | MockSrkKey::Rsa2048 { pub_area, name, .. } => Some((pub_area, name)),
                    },
                    GUARDIAN_AK_HANDLE => match &self.ak {
                        MockAkKey::EcdsaP256 { pub_area, name, .. }
                        | MockAkKey::RsaPss2048 { pub_area, name, .. } => Some((pub_area, name)),
                    },
                    PROOF_SEED_HANDLE => Some((&self.proof_seed_pub_area, &self.proof_seed_name)),
                    _ => None,
                };
                if let Some((area, name)) = pair {
                    let mut body = Vec::new();
                    push_tpm2b(&mut body, area).unwrap();
                    push_tpm2b(&mut body, name).unwrap();
                    push_tpm2b(&mut body, name).unwrap();
                    push_be_u16(&mut resp, TPM_ST_NO_SESSIONS);
                    push_be_u32(&mut resp, (10 + body.len()) as u32);
                    push_be_u32(&mut resp, TPM_RC_SUCCESS);
                    resp.extend_from_slice(&body);
                } else {
                    resp = Self::error_resp(0x0000_018B);
                }
            }
            TPM_CC_START_AUTH_SESSION => {
                let tpm_key = read_be_u32(cmd, 10).map_err(|_| io::Error::other("tpm_key"))?;
                let mut off = 18usize;
                let nonce_caller = read_tpm2b(cmd, &mut off).map_err(|_| io::Error::other("nc"))?;
                let enc_salt = read_tpm2b(cmd, &mut off).map_err(|_| io::Error::other("salt"))?;
                if tpm_key != SRK_HANDLE {
                    resp = Self::error_resp(0x0000_018B);
                } else if let Ok(salt) = self.decrypt_srk_salt(enc_salt) {
                    let nonce_tpm = self.next_tpm_nonce();
                    let sk_vec = kdfa_sha256(&salt, "ATH", &nonce_tpm, nonce_caller, 256);
                    let mut session_key = [0u8; 32];
                    session_key.copy_from_slice(sk_vec.as_slice());
                    let handle = self.next_session;
                    self.next_session = self.next_session.saturating_add(1);
                    self.sessions.insert(
                        handle,
                        MockSessionState {
                            session_key,
                            nonce_tpm: nonce_tpm.clone(),
                            policy_digest: [0u8; 32],
                        },
                    );
                    let mut body = Vec::new();
                    push_be_u32(&mut body, handle);
                    push_tpm2b(&mut body, &nonce_tpm).unwrap();
                    push_be_u16(&mut resp, TPM_ST_NO_SESSIONS);
                    push_be_u32(&mut resp, (10 + body.len()) as u32);
                    push_be_u32(&mut resp, TPM_RC_SUCCESS);
                    resp.extend_from_slice(&body);
                } else {
                    resp = Self::error_resp(0x0000_009D);
                }
            }
            TPM_CC_POLICY_PCR => {
                let sess_h = read_be_u32(cmd, 10).map_err(|_| io::Error::other("sh"))?;
                let mut off = 14usize;
                let expected_dig = read_tpm2b(cmd, &mut off).map_err(|_| io::Error::other("dig"))?;
                let _sel_cnt = read_be_u32(cmd, off).map_err(|_| io::Error::other("sc"))?;
                let bitmap = cmd.get(off + 7..off + 10).ok_or_else(|| io::Error::other("bm"))?;
                let mut pcr_indices = Vec::new();
                let mut cur_map = BTreeMap::new();
                for idx in 0..PCR_COUNT {
                    let b = bitmap.get(idx / 8).copied().unwrap_or(0);
                    if (b & (1u8 << (idx % 8))) != 0 {
                        let i8 = u8::try_from(idx).unwrap();
                        pcr_indices.push(i8);
                        cur_map.insert(i8, *self.pcrs.get(idx).unwrap());
                    }
                }
                let actual_comp = compute_pcr_composite(&cur_map, &pcr_indices).unwrap();
                if !expected_dig.is_empty() && !ct_eq(expected_dig, &actual_comp) {
                    resp = Self::error_resp(0x0000_0125); // TPM_RC_VALUE
                } else if let Some(s) = self.sessions.get_mut(&sess_h) {
                    s.policy_digest = tcg_policy_pcr(&s.policy_digest, &pcr_indices, &actual_comp);
                    push_be_u16(&mut resp, TPM_ST_NO_SESSIONS);
                    push_be_u32(&mut resp, 10);
                    push_be_u32(&mut resp, TPM_RC_SUCCESS);
                } else {
                    resp = Self::error_resp(0x0000_018B);
                }
            }
            TPM_CC_POLICY_NV => {
                let nv_idx = read_be_u32(cmd, 14).map_err(|_| io::Error::other("nv"))?;
                let sess_h = read_be_u32(cmd, 18).map_err(|_| io::Error::other("sh"))?;
                let auth_size = read_be_u32(cmd, 22).map_err(|_| io::Error::other("as"))? as usize;
                let mut off = 26 + auth_size;
                let op_b = read_tpm2b(cmd, &mut off).map_err(|_| io::Error::other("opb"))?;
                let offset = read_be_u16(cmd, off).map_err(|_| io::Error::other("off"))?;
                let operation = read_be_u16(cmd, off + 2).map_err(|_| io::Error::other("op"))?;
                let nv_val = self.nv.get(&nv_idx).copied();
                let nv_area = self.nv_pub_areas.get(&nv_idx).cloned();
                if let (Some(nv_v), Some(area)) = (nv_val, nv_area) {
                    let operand_val = u64::from_be_bytes(op_b.try_into().unwrap_or([0u8; 8]));
                    let cmp_ok = match operation {
                        TPM_EO_UNSIGNED_LE => nv_v <= operand_val,
                        TPM_EO_UNSIGNED_GE => nv_v >= operand_val,
                        TPM_EO_EQ => nv_v == operand_val,
                        _ => false,
                    };
                    if !cmp_ok {
                        resp = Self::error_resp(0x0000_0126); // TPM_RC_POLICY
                    } else if let Some(s) = self.sessions.get_mut(&sess_h) {
                        let nv_name = compute_tpm_name(TPM_ALG_SHA256, &area).unwrap();
                        s.policy_digest =
                            tcg_policy_nv(&s.policy_digest, &nv_name, op_b, offset, operation);
                        push_be_u16(&mut resp, TPM_ST_SESSIONS);
                        push_be_u32(&mut resp, 14);
                        push_be_u32(&mut resp, TPM_RC_SUCCESS);
                        push_be_u32(&mut resp, 0);
                    } else {
                        resp = Self::error_resp(0x0000_018B);
                    }
                } else {
                    resp = Self::error_resp(0x0000_018B);
                }
            }
            TPM_CC_LOAD_EXTERNAL => {
                let mut off = 10usize;
                let _in_priv = read_tpm2b(cmd, &mut off).map_err(|_| io::Error::other("priv"))?;
                let in_pub = read_tpm2b(cmd, &mut off).map_err(|_| io::Error::other("pub"))?;
                if let Ok(info) = parse_tpmt_public(in_pub) {
                    let h = self.next_transient;
                    self.next_transient = self.next_transient.saturating_add(1);
                    let name = info.computed_name.clone();
                    self.transient_objects.insert(h, info);
                    let mut body = Vec::new();
                    push_be_u32(&mut body, h);
                    push_tpm2b(&mut body, &name).unwrap();
                    push_be_u16(&mut resp, TPM_ST_NO_SESSIONS);
                    push_be_u32(&mut resp, (10 + body.len()) as u32);
                    push_be_u32(&mut resp, TPM_RC_SUCCESS);
                    resp.extend_from_slice(&body);
                } else {
                    resp = Self::error_resp(0x0000_01C4);
                }
            }
            TPM_CC_VERIFY_SIGNATURE => {
                let key_h = read_be_u32(cmd, 10).map_err(|_| io::Error::other("kh"))?;
                let mut off = 14usize;
                let digest = read_tpm2b(cmd, &mut off).map_err(|_| io::Error::other("dig"))?;
                let sig = TpmSignature::parse(cmd, &mut off).map_err(|_| io::Error::other("sig"))?;
                let verify_ok = self.transient_objects.get(&key_h).is_some_and(|info| {
                    match (&info.key, &sig) {
                        (
                            TpmPublicKey::Ecc {
                                curve_id: TPM_ECC_NIST_P256,
                                x,
                                y,
                            },
                            TpmSignature::EcdsaP256Sha256 { r, s },
                        ) => {
                            let pt = encode_ecc_uncompressed_point(x, y, 32).unwrap();
                            let alg = EcdsaVerificationAlgorithm::get(
                                EcdsaCurve::P256,
                                &AWS_SHA256,
                                EcdsaSignatureFormat::Fixed,
                            )
                            .unwrap();
                            let pk = ParsedPublicKey::new(alg, &pt).unwrap();
                            let Ok(d) = AwsDigest::import_less_safe(digest, &AWS_SHA256) else {
                                return false;
                            };
                            let mut fixed = vec![0u8; 64];
                            fixed.get_mut(32 - r.len()..32).unwrap().copy_from_slice(r);
                            fixed.get_mut(64 - s.len()..64).unwrap().copy_from_slice(s);
                            pk.verify_digest_sig(&d, &fixed).is_ok()
                        }
                        _ => false,
                    }
                });
                if verify_ok {
                    let key_name = self.transient_objects.get(&key_h).unwrap().computed_name.clone();
                    let tk_dig = self.compute_ticket(TPM_RH_OWNER, &key_name, digest);
                    let mut body = Vec::new();
                    push_be_u16(&mut body, TPM_ST_VERIFIED);
                    push_be_u32(&mut body, TPM_RH_OWNER);
                    push_tpm2b(&mut body, &tk_dig).unwrap();
                    push_be_u16(&mut resp, TPM_ST_NO_SESSIONS);
                    push_be_u32(&mut resp, (10 + body.len()) as u32);
                    push_be_u32(&mut resp, TPM_RC_SUCCESS);
                    resp.extend_from_slice(&body);
                } else {
                    resp = Self::error_resp(0x0000_01DB); // TPM_RC_SIGNATURE
                }
            }
            TPM_CC_POLICY_AUTHORIZE => {
                let sess_h = read_be_u32(cmd, 10).map_err(|_| io::Error::other("sh"))?;
                let mut off = 14usize;
                let approved = read_tpm2b(cmd, &mut off).map_err(|_| io::Error::other("ap"))?;
                let policy_ref = read_tpm2b(cmd, &mut off).map_err(|_| io::Error::other("pr"))?;
                let key_sign_name = read_tpm2b(cmd, &mut off).map_err(|_| io::Error::other("ksn"))?;
                let tk_tag = read_be_u16(cmd, off).map_err(|_| io::Error::other("tag"))?;
                let tk_hier = read_be_u32(cmd, off + 2).map_err(|_| io::Error::other("hier"))?;
                off += 6;
                let tk_dig = read_tpm2b(cmd, &mut off).map_err(|_| io::Error::other("tkd"))?;

                let mut msg_in = Vec::with_capacity(approved.len() + policy_ref.len());
                msg_in.extend_from_slice(approved);
                msg_in.extend_from_slice(policy_ref);
                let expected_auth_dig = sha256_bytes(&msg_in);
                let expected_tk = self.compute_ticket(tk_hier, key_sign_name, &expected_auth_dig);

                if tk_tag != TPM_ST_VERIFIED || !ct_eq(tk_dig, &expected_tk) {
                    resp = Self::error_resp(0x0000_01F6); // TPM_RC_TICKET
                } else if let Some(s) = self.sessions.get_mut(&sess_h) {
                    if !ct_eq(&s.policy_digest, approved) {
                        resp = Self::error_resp(0x0000_0125);
                    } else {
                        s.policy_digest = tcg_policy_authorize(key_sign_name, policy_ref);
                        push_be_u16(&mut resp, TPM_ST_NO_SESSIONS);
                        push_be_u32(&mut resp, 10);
                        push_be_u32(&mut resp, TPM_RC_SUCCESS);
                    }
                } else {
                    resp = Self::error_resp(0x0000_018B);
                }
            }
            TPM_CC_POLICY_GET_DIGEST => {
                let sess_h = read_be_u32(cmd, 10).map_err(|_| io::Error::other("sh"))?;
                if let Some(s) = self.sessions.get(&sess_h) {
                    let mut body = Vec::new();
                    push_tpm2b(&mut body, &s.policy_digest).unwrap();
                    push_be_u16(&mut resp, TPM_ST_NO_SESSIONS);
                    push_be_u32(&mut resp, (10 + body.len()) as u32);
                    push_be_u32(&mut resp, TPM_RC_SUCCESS);
                    resp.extend_from_slice(&body);
                } else {
                    resp = Self::error_resp(0x0000_018B);
                }
            }
            TPM_CC_UNSEAL => {
                let item_h = read_be_u32(cmd, 10).map_err(|_| io::Error::other("ih"))?;
                let _auth_sz = read_be_u32(cmd, 14).map_err(|_| io::Error::other("as"))?;
                let sess_h = read_be_u32(cmd, 18).map_err(|_| io::Error::other("sh"))?;
                let mut off = 22usize;
                let nonce_caller = read_tpm2b(cmd, &mut off).map_err(|_| io::Error::other("nc"))?;
                let sess_attrs = *cmd.get(off).ok_or_else(|| io::Error::other("sa"))?;
                off += 1;
                let cmd_hmac = read_tpm2b(cmd, &mut off).map_err(|_| io::Error::other("hmac"))?;

                if item_h != PROOF_SEED_HANDLE || (sess_attrs & TPMA_SESSION_ENCRYPT) == 0 {
                    resp = Self::error_resp(0x0000_099D);
                } else if let Some(s) = self.sessions.get(&sess_h) {
                    let cp_hash = TpmAuthSession::compute_cp_hash(
                        TPM_CC_UNSEAL,
                        &[&self.proof_seed_name],
                        &[],
                    );
                    let mut hmac_in = Vec::new();
                    hmac_in.extend_from_slice(&cp_hash);
                    hmac_in.extend_from_slice(nonce_caller);
                    hmac_in.extend_from_slice(&s.nonce_tpm);
                    hmac_in.push(sess_attrs);
                    let exp_hmac = hmac_sha256(&s.session_key, &hmac_in);
                    if !ct_eq(&exp_hmac, cmd_hmac) || !ct_eq(&s.policy_digest, &self.proof_seed_policy)
                    {
                        resp = Self::error_resp(0x0000_099D); // TPM_RC_POLICY_FAIL
                    } else {
                        let sk = s.session_key;
                        let new_nonce_tpm = self.next_tpm_nonce();
                        if let Some(sm) = self.sessions.get_mut(&sess_h) {
                            sm.nonce_tpm = new_nonce_tpm.clone();
                        }
                        let mut plain_params = Vec::new();
                        push_tpm2b(&mut plain_params, &self.proof_seed).unwrap();
                        let rp_hash = TpmAuthSession::compute_rp_hash(
                            TPM_RC_SUCCESS,
                            TPM_CC_UNSEAL,
                            &plain_params,
                        );
                        let resp_attrs = if self.force_plaintext_unseal_response {
                            TPMA_SESSION_CONTINUE_SESSION
                        } else {
                            sess_attrs
                        };
                        let resp_params = if self.force_plaintext_unseal_response {
                            plain_params
                        } else {
                            let derived = kdfa_sha256(&sk, "CFB", &new_nonce_tpm, nonce_caller, 256);
                            let aes_k: [u8; 16] = derived
                                .get(0..16)
                                .and_then(|s| s.try_into().ok())
                                .unwrap();
                            let iv: [u8; 16] = derived
                                .get(16..32)
                                .and_then(|s| s.try_into().ok())
                                .unwrap();
                            let ct = aes_128_cfb128_encrypt(&aes_k, &iv, &self.proof_seed).unwrap();
                            let mut ep = Vec::new();
                            push_tpm2b(&mut ep, &ct).unwrap();
                            ep
                        };
                        let mut rh_in = Vec::new();
                        rh_in.extend_from_slice(&rp_hash);
                        rh_in.extend_from_slice(&new_nonce_tpm);
                        rh_in.extend_from_slice(nonce_caller);
                        rh_in.push(resp_attrs);
                        let resp_hmac = hmac_sha256(&sk, &rh_in);

                        let mut auth_out = Vec::new();
                        push_tpm2b(&mut auth_out, &new_nonce_tpm).unwrap();
                        auth_out.push(resp_attrs);
                        push_tpm2b(&mut auth_out, &resp_hmac).unwrap();

                        push_be_u16(&mut resp, TPM_ST_SESSIONS);
                        push_be_u32(&mut resp, (14 + resp_params.len() + auth_out.len()) as u32);
                        push_be_u32(&mut resp, TPM_RC_SUCCESS);
                        push_be_u32(&mut resp, resp_params.len() as u32);
                        resp.extend_from_slice(&resp_params);
                        resp.extend_from_slice(&auth_out);
                    }
                } else {
                    resp = Self::error_resp(0x0000_018B);
                }
            }
            TPM_CC_QUOTE => {
                let ak_h = read_be_u32(cmd, 10).map_err(|_| io::Error::other("ak"))?;
                let auth_sz = read_be_u32(cmd, 14).map_err(|_| io::Error::other("as"))? as usize;
                let mut off = 18 + auth_sz;
                let qd = read_tpm2b(cmd, &mut off).map_err(|_| io::Error::other("qd"))?;
                let _in_scheme = read_be_u16(cmd, off).map_err(|_| io::Error::other("sch"))?;
                off += 2;
                let _sel_cnt = read_be_u32(cmd, off).map_err(|_| io::Error::other("sc"))?;
                let bitmap = cmd.get(off + 7..off + 10).ok_or_else(|| io::Error::other("bm"))?;
                if ak_h != GUARDIAN_AK_HANDLE {
                    resp = Self::error_resp(0x0000_018B);
                } else {
                    let mut pcr_indices = Vec::new();
                    let mut pmap = BTreeMap::new();
                    for idx in 0..PCR_COUNT {
                        let b = bitmap.get(idx / 8).copied().unwrap_or(0);
                        if (b & (1u8 << (idx % 8))) != 0 {
                            let i8 = u8::try_from(idx).unwrap();
                            pcr_indices.push(i8);
                            pmap.insert(i8, *self.pcrs.get(idx).unwrap());
                        }
                    }
                    let pcr_digest = compute_pcr_composite(&pmap, &pcr_indices).unwrap();
                    let extra = self
                        .override_quote_extra_data
                        .clone()
                        .unwrap_or_else(|| qd.to_vec());
                    let ak_name = match &self.ak {
                        MockAkKey::EcdsaP256 { name, .. } | MockAkKey::RsaPss2048 { name, .. } => {
                            name.as_slice()
                        }
                    };
                    // Marshal TPMS_ATTEST
                    let mut attest = Vec::new();
                    push_be_u32(&mut attest, TPM2_GENERATED_VALUE);
                    push_be_u16(&mut attest, TPM2_ST_ATTEST_QUOTE);
                    push_tpm2b(&mut attest, ak_name).unwrap();
                    push_tpm2b(&mut attest, &extra).unwrap();
                    push_be_u64(&mut attest, 123_456); // clock
                    push_be_u32(&mut attest, 7); // resetCount
                    push_be_u32(&mut attest, 1); // restartCount
                    attest.push(1); // safe
                    push_be_u64(&mut attest, 0x0001_0002_0003_0004);
                    // TPMS_QUOTE_INFO
                    push_be_u32(&mut attest, 1);
                    push_be_u16(&mut attest, TPM_ALG_SHA256);
                    attest.push(3);
                    attest.extend_from_slice(bitmap);
                    push_tpm2b(&mut attest, &pcr_digest).unwrap();

                    let rng = SystemRandom::new();
                    let mut sig = match &self.ak {
                        MockAkKey::EcdsaP256 { keypair, .. } => {
                            let s = keypair.sign(&rng, &attest).unwrap();
                            TpmSignature::EcdsaP256Sha256 {
                                r: s.as_ref().get(0..32).unwrap().to_vec(),
                                s: s.as_ref().get(32..64).unwrap().to_vec(),
                            }
                        }
                        MockAkKey::RsaPss2048 { keypair, .. } => {
                            let mut buf = vec![0u8; keypair.public_modulus_len()];
                            keypair
                                .sign(&signature::RSA_PSS_SHA256, &rng, &attest, &mut buf)
                                .unwrap();
                            TpmSignature::RsaPssSha256(buf)
                        }
                    };
                    if self.corrupt_quote_signature {
                        match &mut sig {
                            TpmSignature::EcdsaP256Sha256 { r, .. } => {
                                if let Some(b) = r.first_mut() {
                                    *b ^= 0xFF;
                                }
                            }
                            TpmSignature::RsaPssSha256(v) => {
                                if let Some(b) = v.first_mut() {
                                    *b ^= 0xFF;
                                }
                            }
                            _ => {}
                        }
                    }

                    let mut rp = Vec::new();
                    push_tpm2b(&mut rp, &attest).unwrap();
                    sig.marshal(&mut rp).unwrap();
                    push_be_u16(&mut resp, TPM_ST_SESSIONS);
                    push_be_u32(&mut resp, (14 + rp.len()) as u32);
                    push_be_u32(&mut resp, TPM_RC_SUCCESS);
                    push_be_u32(&mut resp, rp.len() as u32);
                    resp.extend_from_slice(&rp);
                }
            }
            TPM_CC_FLUSH_CONTEXT => {
                let h = read_be_u32(cmd, 10).map_err(|_| io::Error::other("h"))?;
                self.sessions.remove(&h);
                self.transient_objects.remove(&h);
                self.flushed_handles.push(h);
                push_be_u16(&mut resp, TPM_ST_NO_SESSIONS);
                push_be_u32(&mut resp, 10);
                push_be_u32(&mut resp, TPM_RC_SUCCESS);
            }
            _ => {
                resp = Self::error_resp(0x0000_0143);
            }
        }
        self.wire_transcript.push(resp.clone());
        self.pending_resp = resp;
        Ok(cmd.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for MockWireTpm {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.inject_eintr_reads > 0 {
            self.inject_eintr_reads -= 1;
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let take = self.pending_resp.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..take), self.pending_resp.get(..take)) {
            dst.copy_from_slice(src);
        }
        self.pending_resp.clear();
        Ok(take)
    }
}

#[test]
fn test_wire_tpm_pcr_read_latch_nv_and_random() {
    let mut client = HardwareTpmClient::new(MockWireTpm::new());
    let att = probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true)
        .expect("wire TPM probe should succeed");
    assert!(att.phase0_latched);
    assert!(!att.baseline_verified);
    assert_ne!(att.pcr11_before_latch_hex, att.pcr11_after_latch_hex);
    assert_eq!(att.nv_min_ver, Some(2));
    assert_eq!(att.nv_scan_epoch, Some(42));
    assert!(att.nv_min_ver_error.is_none());
    assert!(att.nv_scan_epoch_error.is_none());
    assert_eq!(att.hw_nonce_hex.len(), 32);
    for &idx in &REQUIRED_HW_PCRS {
        assert!(att.pcr_sha256_hex.contains_key(&idx));
    }
}

#[test]
fn test_v2_050_open_device_rejects_regular_files_symlinks_ptys_and_non_root() {
    let tpm_rdev = 253u64 << 8;
    assert!(
        validate_tpm_device_metadata(Path::new("/dev/tpmrm0"), false, true, 0, tpm_rdev).is_ok()
    );
    assert!(
        validate_tpm_device_metadata(Path::new("/dev/tpmrm0"), true, true, 0, tpm_rdev).is_err()
    );
    assert!(
        validate_tpm_device_metadata(Path::new("/tmp/fake_tpm"), false, false, 0, 0).is_err()
    );
    assert!(
        validate_tpm_device_metadata(Path::new("/dev/tpmrm0"), false, true, 1000, tpm_rdev)
            .is_err()
    );
    assert!(
        validate_tpm_device_metadata(Path::new("/dev/pts/0"), false, true, 0, 136u64 << 8)
            .is_err()
    );
    assert!(
        validate_tpm_device_metadata(Path::new("/dev/ptmx"), false, true, 0, 5u64 << 8).is_err()
    );

    let tmp = std::env::temp_dir().join(format!("hearth_tpm_r404_test_{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    std::fs::write(&tmp, b"fake tpm").unwrap();
    assert!(HardwareTpmClient::open_device(&tmp).is_err());

    let sym = std::env::temp_dir().join(format!("hearth_tpm_r404_sym_{}", std::process::id()));
    let _ = std::fs::remove_file(&sym);
    std::os::unix::fs::symlink(&tmp, &sym).unwrap();
    assert!(HardwareTpmClient::open_device(&sym).is_err());

    let _ = std::fs::remove_file(&sym);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn test_v2_050_rejects_short_zero_nonce_missing_pcr_spoofed_latch_and_bad_tag() {
    let mut mock_short = MockWireTpm::new();
    mock_short.override_nonce = Some(vec![0x11; 8]);
    let mut client = HardwareTpmClient::new(mock_short);
    assert!(matches!(
        probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
        Err(TpmError::HardwareProtocol(_))
    ));

    let mut mock_empty = MockWireTpm::new();
    mock_empty.override_nonce = Some(Vec::new());
    let mut client = HardwareTpmClient::new(mock_empty);
    assert!(matches!(
        probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
        Err(TpmError::HardwareProtocol(_))
    ));

    let mut mock_zero = MockWireTpm::new();
    mock_zero.override_nonce = Some(vec![0u8; 16]);
    let mut client = HardwareTpmClient::new(mock_zero);
    assert!(matches!(
        probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
        Err(TpmError::HardwareProtocol(_))
    ));

    let mut mock_missing_pcr = MockWireTpm::new();
    mock_missing_pcr.omit_pcr = Some(7);
    let mut client = HardwareTpmClient::new(mock_missing_pcr);
    assert!(matches!(
        probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
        Err(TpmError::HardwareProtocol(_))
    ));

    let mut mock_bad_latch = MockWireTpm::new();
    mock_bad_latch.corrupt_pcr11_extend = true;
    let mut client = HardwareTpmClient::new(mock_bad_latch);
    assert!(matches!(
        probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
        Err(TpmError::HardwareProtocol(_))
    ));

    let mut mock_bad_tag = MockWireTpm::new();
    mock_bad_tag.override_resp_tag = Some(0x9999);
    let mut client = HardwareTpmClient::new(mock_bad_tag);
    assert!(matches!(
        probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
        Err(TpmError::HardwareProtocol(_))
    ));

    let mut mock_wrong_tag = MockWireTpm::new();
    mock_wrong_tag.override_resp_tag = Some(TPM_ST_SESSIONS);
    let mut client = HardwareTpmClient::new(mock_wrong_tag);
    assert!(matches!(
        probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
        Err(TpmError::HardwareProtocol(_))
    ));

    let mut mock_eintr = MockWireTpm::new();
    mock_eintr.inject_eintr_reads = 2;
    let mut client = HardwareTpmClient::new(mock_eintr);
    let att = probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true)
        .expect("EINTR retries should succeed");
    assert!(att.phase0_latched);

    let mut mock_missing_nv = MockWireTpm::new();
    mock_missing_nv.nv.clear();
    let mut client = HardwareTpmClient::new(mock_missing_nv);
    let att_nv = probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true)
        .expect("unprovisioned NV_RC_HANDLE should surface error fields");
    assert!(att_nv.nv_min_ver.is_none());
    assert!(att_nv.nv_scan_epoch.is_none());
    assert!(att_nv
        .nv_min_ver_error
        .as_deref()
        .is_some_and(|e| e.contains("0x0000018b")));
    assert!(att_nv
        .nv_scan_epoch_error
        .as_deref()
        .is_some_and(|e| e.contains("0x0000018b")));

    let mut mock_nv_corrupt = MockWireTpm::new();
    mock_nv_corrupt.inject_nv_protocol_err = true;
    let mut client = HardwareTpmClient::new(mock_nv_corrupt);
    assert!(matches!(
        probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
        Err(TpmError::HardwareProtocol(_))
    ));
}

#[test]
fn test_full_hw_attestation_ecc_srk_and_rsa_srk_zero_wire_plaintext_leak() {
    for (use_rsa_srk, use_rsa_ak) in [(false, false), (true, true)] {
        let mut mock = MockWireTpm::with_keys(use_rsa_srk, use_rsa_ak);
        let (policy, secret_seed) = mock.provision_enrollment(2);
        let mut client = HardwareTpmClient::new(mock);

        let att = attest_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", &policy)
            .expect("full live hardware TPM 2.0 attestation should succeed");

        assert!(att.baseline_verified);
        assert_eq!(att.status, Some(Phase0Status::AttestedAndLatched));
        assert_eq!(att.quote_verified, Some(true));
        assert_eq!(att.proof_seed_zeroized, Some(true));
        assert_eq!(att.luks_prompt_allowed, Some(true));
        assert!(att.phase0_latched);
        assert_ne!(att.pcr11_before_latch_hex, att.pcr11_after_latch_hex);
        assert_eq!(att.nv_min_ver, Some(2));
        assert_eq!(att.nv_scan_epoch, Some(43)); // incremented from 42 -> 43!
        assert_eq!(att.personal_canary.as_deref(), Some("cedar-quartz-beacon"));
        assert_eq!(att.clock_reset_count, Some(7));

        let k_hotp = hkdf_sha256_domain(&secret_seed, POLICY_REF_DEFAULT, b"epoch-hotp", 32).unwrap();
        let expected_hotp = compute_rfc4226_hotp(k_hotp.as_slice(), 43, 6);
        assert_eq!(att.epoch_hotp.as_deref(), Some(expected_hotp.as_str()));

        // Bus-snooping immunity: ZERO bytes of plaintext ProofSeed on the wire!
        let mock_inner = client.into_inner();
        assert!(!mock_inner.wire_transcript.is_empty());
        assert!(
            !mock_inner.wire_contains_secret(&secret_seed),
            "CRITICAL: plaintext ProofSeed leaked on TPM wire bus!"
        );
        // Both transient PolicyAuthorize key AND policy session were cleanly flushed!
        assert!(mock_inner.sessions.is_empty());
        assert!(mock_inner.transient_objects.is_empty());
        assert!(mock_inner.flushed_handles.len() >= 2);
    }
}

#[test]
fn test_hw_attestation_rejects_plaintext_unseal_tampered_pcr_bad_ticket_replay_and_bad_ak_sig() {
    // 1. Plaintext unseal unconditionally rejected (both client API and forced-plaintext TPM response)
    {
        let mut mock = MockWireTpm::new();
        let (policy, secret_seed) = mock.provision_enrollment(2);
        mock.force_plaintext_unseal_response = true;
        let mut client = HardwareTpmClient::new(mock);
        let err = attest_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", &policy);
        assert!(matches!(err, Err(TpmError::PlaintextUnsealDenied(PROOF_SEED_HANDLE))));
        assert!(client.transport().sessions.is_empty());
        let _ = secret_seed;
    }
    {
        let mock = MockWireTpm::new();
        let srk_pub = {
            let mut c = HardwareTpmClient::new(MockWireTpm::new());
            c.read_public(SRK_HANDLE).unwrap()
        };
        let mut client = HardwareTpmClient::new(mock);
        let mut sess = TpmAuthSession::from_start_response(
            0x0300_0001,
            TPM_SE_POLICY,
            &Zeroizing::new([0x42u8; 32]),
            &[0x11u8; 32],
            vec![0x22u8; 32],
            false,
        )
        .unwrap();
        let err_api = client.unseal_plaintext_forbidden(PROOF_SEED_HANDLE, &mut sess);
        assert!(matches!(err_api, Err(TpmError::PlaintextUnsealDenied(PROOF_SEED_HANDLE))));
        let err_no_cfb = client.unseal_encrypted(PROOF_SEED_HANDLE, &srk_pub.computed_name, &mut sess);
        assert!(matches!(err_no_cfb, Err(TpmError::PlaintextUnsealDenied(PROOF_SEED_HANDLE))));
    }

    // 2. Tampered platform PCR 0 fails closed
    {
        let mut mock = MockWireTpm::new();
        let (policy, secret_seed) = mock.provision_enrollment(2);
        if let Some(p0) = mock.pcrs.get_mut(0) {
            *p0 = sha256_bytes(b"ROGUE-SPI-FLASH");
        }
        let mut client = HardwareTpmClient::new(mock);
        let err = attest_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", &policy);
        assert!(matches!(err, Err(TpmError::PolicyMismatch(_))));
        assert!(!client.transport().wire_contains_secret(&secret_seed));
    }

    // 3. Invalid PolicyAuthorize signature/ticket fails closed (and flushes handles!)
    {
        let mut mock = MockWireTpm::new();
        let (mut policy, secret_seed) = mock.provision_enrollment(2);
        if let TpmSignature::EcdsaP256Sha256 { ref mut r, .. } = policy.subpolicy_signature {
            if let Some(b) = r.first_mut() {
                *b ^= 0x5A;
            }
        }
        let mut client = HardwareTpmClient::new(mock);
        let err = attest_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", &policy);
        assert!(matches!(err, Err(TpmError::PolicyAuthorizeFailed(_))));
        assert!(client.transport().sessions.is_empty());
        assert!(client.transport().transient_objects.is_empty());
        assert!(!client.transport().wire_contains_secret(&secret_seed));
    }

    // 4. Replayed session nonceTPM fails closed
    {
        let mut mock = MockWireTpm::new();
        let (policy, _) = mock.provision_enrollment(2);
        mock.replay_session_nonce_tpm = true;
        let mut client = HardwareTpmClient::new(mock);
        let err = attest_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", &policy);
        assert!(matches!(err, Err(TpmError::SessionNonceReplay)));
    }

    // 5. Replayed/mismatched Quote extraData (qualifyingData) fails closed
    {
        let mut mock = MockWireTpm::new();
        let (policy, _) = mock.provision_enrollment(2);
        mock.override_quote_extra_data = Some(vec![0x99; 32]);
        let mut client = HardwareTpmClient::new(mock);
        let err = attest_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", &policy);
        assert!(matches!(err, Err(TpmError::HardwareProtocol(_))));
    }

    // 6. Wrong / corrupted AK signature on TPM2_Quote fails closed
    {
        let mut mock = MockWireTpm::new();
        let (policy, _) = mock.provision_enrollment(2);
        mock.corrupt_quote_signature = true;
        let mut client = HardwareTpmClient::new(mock);
        let err = attest_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", &policy);
        assert!(matches!(err, Err(TpmError::HardwareProtocol(_))));
    }

    // 7. UKI SVN rollback (NV_MIN_VER = 5 > uki_svn = 2) fails closed via PolicyNV!
    {
        let mut mock = MockWireTpm::new();
        let (policy, secret_seed) = mock.provision_enrollment(2);
        mock.nv.insert(NV_MIN_VER_INDEX, 5);
        let mut client = HardwareTpmClient::new(mock);
        let err = attest_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", &policy);
        assert!(matches!(err, Err(TpmError::PolicyNvDenied { .. })));
        assert!(client.transport().sessions.is_empty());
        assert!(!client.transport().wire_contains_secret(&secret_seed));
    }
}

#[test]
fn test_hw_tpm_measured_no_secure_boot_bios_and_uefi_off_and_anti_downgrade() {
    use crate::types::SecureBootProfile;

    // 1. Legacy BIOS / CSM + discrete/fTPM 2.0 (PCR 7 == ZERO, PCR 14 == ZERO)
    //    AND UEFI with Secure Boot OFF (PCR 7 == SB_OFF_HASH, PCR 14 == ZERO)
    for (label, pcr7_val) in [
        ("legacy_bios_zero_pcr7", [0u8; 32]),
        ("uefi_secure_boot_off", sha256_bytes(b"uefi-secure-boot-disabled-no-pk")),
    ] {
        let mut mock = MockWireTpm::new();
        mock.pcrs[7] = pcr7_val;
        mock.pcrs[14] = [0u8; 32];
        let (policy, secret_seed) = mock.provision_enrollment_for_pcrs(
            2,
            Some(SecureBootProfile::MeasuredNoSecureBoot),
            SecureBootProfile::MeasuredNoSecureBoot.platform_pcr_indices(),
        );
        assert_eq!(policy.platform_pcr_indices, vec![0, 2, 8, 9]);
        assert!(!policy.platform_pcr_indices.contains(&7));
        assert!(!policy.platform_pcr_indices.contains(&14));

        let mut client = HardwareTpmClient::new(mock);
        let att = attest_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", &policy)
            .unwrap_or_else(|e| panic!("Profile C attestation failed for {label}: {e}"));
        assert!(att.baseline_verified);
        assert_eq!(att.status, Some(Phase0Status::AttestedAndLatched));
        assert_eq!(att.boot_profile.as_deref(), Some("C"));
        assert_eq!(att.secure_boot_required, Some(false));
        assert_eq!(att.quote_verified, Some(true));
        assert_eq!(att.proof_seed_zeroized, Some(true));
        assert_eq!(att.luks_prompt_allowed, Some(true));
        assert!(att.phase0_latched);
        assert_eq!(att.nv_scan_epoch, Some(43));
        assert_eq!(att.personal_canary.as_deref(), Some("cedar-quartz-beacon"));

        let k_hotp = hkdf_sha256_domain(&secret_seed, POLICY_REF_DEFAULT, b"epoch-hotp", 32).unwrap();
        let expected_hotp = compute_rfc4226_hotp(k_hotp.as_slice(), 43, 6);
        assert_eq!(att.epoch_hotp.as_deref(), Some(expected_hotp.as_str()));

        let mock_inner = client.into_inner();
        assert!(!mock_inner.wire_contains_secret(&secret_seed));
        assert!(mock_inner.sessions.is_empty());
        assert!(mock_inner.transient_objects.is_empty());
    }

    // 2. Tampering BIOS/firmware PCR 0 OR bootloader/cmdline PCR 8 under Profile C STILL fails closed!
    for tamper_pcr in [0usize, 8] {
        let mut mock = MockWireTpm::new();
        mock.pcrs[7] = [0u8; 32];
        mock.pcrs[14] = [0u8; 32];
        let (policy, secret_seed) = mock.provision_enrollment_for_pcrs(
            2,
            Some(SecureBootProfile::MeasuredNoSecureBoot),
            vec![0, 2, 8, 9],
        );
        if let Some(slot) = mock.pcrs.get_mut(tamper_pcr) {
            *slot = sha256_bytes(b"EVIL-BOOTKIT-OR-GRUB-TAMPER");
        }
        let mut client = HardwareTpmClient::new(mock);
        let err = attest_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", &policy);
        assert!(matches!(err, Err(TpmError::PolicyMismatch(_))));
        assert!(!client.transport().wire_contains_secret(&secret_seed));
    }

    // 3. Hardware Silicon Anti-Downgrade:
    //    Host enrolled under Profile A (PCR 7 bound in TPM PROOF_SEED_HANDLE.authPolicy).
    //    Attacker disables Secure Boot (mutating PCR 7) AND rewrites on-disk policy JSON to Profile C
    //    (omitting PCR 7 and even recomputing expected_guardian_policy) -> TPM silicon MUST reject!
    {
        let mut mock = MockWireTpm::new();
        let (profile_a_policy, secret_seed) = mock.provision_enrollment_for_pcrs(
            2,
            Some(SecureBootProfile::ProfileA),
            vec![0, 2, 7, 8, 9],
        );
        // Attacker turns off Secure Boot (changes PCR 7)
        mock.pcrs[7] = sha256_bytes(b"ATTACKER-DISABLED-SECURE-BOOT");

        // Attacker constructs a forged Profile C policy omitting PCR 7 with recomputed digest
        let mut forged = profile_a_policy;
        forged.boot_profile = Some(SecureBootProfile::MeasuredNoSecureBoot);
        forged.platform_pcr_indices = vec![0, 2, 8, 9];
        forged.enrolled_platform_pcrs.remove(&7);
        let auth_name = compute_tpm_name(TPM_ALG_SHA256, &forged.policy_authority_pub_area).unwrap();
        let plat_comp = compute_pcr_composite(&forged.enrolled_platform_pcrs, &forged.platform_pcr_indices).unwrap();
        let d_auth = tcg_policy_authorize(&auth_name, &forged.policy_ref);
        forged.expected_guardian_policy = tcg_policy_pcr(&d_auth, &forged.platform_pcr_indices, &plat_comp);

        let mut client = HardwareTpmClient::new(mock);
        let err = attest_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", &forged);
        assert!(
            matches!(err, Err(TpmError::PolicyMismatch(_))),
            "expected silicon PolicyMismatch on ProfileA -> ProfileC downgrade, got {err:?}"
        );
        assert!(client.transport().sessions.is_empty());
        assert!(!client.transport().wire_contains_secret(&secret_seed));
    }

    // 4. Explicit ProfileA/ProfileB policy consistency guard rejects missing PCR 7/14 upfront
    {
        let mut mock = MockWireTpm::new();
        let (mut policy, _) = mock.provision_enrollment_for_pcrs(
            2,
            Some(SecureBootProfile::MeasuredNoSecureBoot),
            vec![0, 2, 8, 9],
        );
        policy.boot_profile = Some(SecureBootProfile::ProfileA);
        let mut client = HardwareTpmClient::new(mock);
        let err = attest_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", &policy);
        assert!(matches!(err, Err(TpmError::HardwareProtocol(_))));
        assert!(client.transport().sessions.is_empty());
    }

    // 5. RC-20 & RC-22 guards: latch_pcr11=false AND narrowed/debug platform_pcr_indices MUST fail closed!
    {
        let mut mock = MockWireTpm::new();
        mock.pcrs[7] = [0u8; 32];
        mock.pcrs[14] = [0u8; 32];
        let (mut policy, secret_seed) = mock.provision_enrollment_for_pcrs(
            2,
            Some(SecureBootProfile::MeasuredNoSecureBoot),
            vec![0, 2, 8, 9],
        );
        policy.latch_pcr11 = false;
        let mut client = HardwareTpmClient::new(mock);
        let err = attest_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", &policy);
        assert!(matches!(err, Err(TpmError::HardwareProtocol(_))));
        assert!(!client.transport().wire_contains_secret(&secret_seed));
    }
    for bad_pcrs in [vec![4u8, 11], vec![16u8], vec![7u8], vec![0u8, 2], vec![0u8, 0, 2, 8, 9]] {
        let mut mock = MockWireTpm::new();
        let (policy, secret_seed) = mock.provision_enrollment_for_pcrs(
            2,
            Some(SecureBootProfile::MeasuredNoSecureBoot),
            bad_pcrs.clone(),
        );
        let mut client = HardwareTpmClient::new(mock);
        let err = attest_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", &policy);
        assert!(
            matches!(err, Err(TpmError::HardwareProtocol(_))),
            "expected HardwareProtocol rejection for platform_pcr_indices={bad_pcrs:?}, got {err:?}"
        );
        assert!(!client.transport().wire_contains_secret(&secret_seed));
    }
}
