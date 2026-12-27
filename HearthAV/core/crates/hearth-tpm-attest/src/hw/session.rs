// SPDX-License-Identifier: GPL-2.0-only
//! TCG TPM 2.0 SRK-salted session cryptography:
//! - `KDFa` (NIST SP 800-108 counter-mode HMAC-SHA256)
//! - `KDFe` (NIST SP 800-56A Concat KDF SHA-256)
//! - ECDH NIST P-256 and RSA-2048 OAEP-SHA256 (`"SECRET\0"`) salt exchange
//! - `TPMT_PUBLIC` parser/encoder & `TPM2B_NAME` computation
//! - `cpHash` / `rpHash` HMAC verification and AES-128-CFB128 parameter encryption/decryption

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use super::{
    push_be_u16, push_be_u32, push_tpm2b, read_be_u16, read_be_u32, read_tpm2b, TPM_ALG_AES,
    TPM_ALG_CFB, TPM_ALG_ECC, TPM_ALG_KEYEDHASH, TPM_ALG_NULL, TPM_ALG_RSA, TPM_ALG_SHA256,
    TPM_ALG_SHA384, TPM_ECC_NIST_P256, TPM_ECC_NIST_P384,
};
use crate::tpm2::{csprng_32, ct_eq, hmac_sha256, sha256_bytes};
use crate::types::{Digest32, TpmError};
use aws_lc_rs::agreement;
use aws_lc_rs::cipher::{
    DecryptingKey, DecryptionContext, EncryptingKey, EncryptionContext, UnboundCipherKey, AES_128,
};
use aws_lc_rs::iv::{FixedLength, IV_LEN_128_BIT};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{OaepPublicEncryptingKey, PublicEncryptingKey, OAEP_SHA256_MGF1SHA256};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use zeroize::{Zeroize, Zeroizing};

/// Parsed public key material from a TPM 2.0 `TPMT_PUBLIC` area.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TpmPublicKey {
    /// RSA public key (modulus big-endian bytes, public exponent — `0` in TPM wire means `65537`).
    Rsa { exponent: u32, modulus: Vec<u8> },
    /// NIST ECC public point `(x, y)` on `curve_id` (`0x0003` = P-256, `0x0004` = P-384).
    Ecc {
        curve_id: u16,
        x: Vec<u8>,
        y: Vec<u8>,
    },
    /// Sealed data / HMAC `TPM_ALG_KEYEDHASH` public object.
    KeyedHash { unique: Vec<u8> },
}

/// Parsed `TPM2_ReadPublic` object metadata and verified `TPM2B_NAME`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmPublicInfo {
    pub public_area_bytes: Vec<u8>,
    pub name_alg: u16,
    pub object_attributes: u32,
    pub auth_policy: Vec<u8>,
    pub key: TpmPublicKey,
    pub computed_name: Vec<u8>,
}

/// Compute exact TCG `TPM2B_NAME` (`nameAlg_be2 || Hash(area_bytes)`) for SHA-256 nameAlg.
pub fn compute_tpm_name(name_alg: u16, area_bytes: &[u8]) -> Result<Vec<u8>, TpmError> {
    match name_alg {
        TPM_ALG_SHA256 => {
            let digest = sha256_bytes(area_bytes);
            let mut name = Vec::with_capacity(34);
            push_be_u16(&mut name, TPM_ALG_SHA256);
            name.extend_from_slice(&digest);
            Ok(name)
        }
        other => Err(TpmError::HardwareProtocol(format!(
            "unsupported TPM nameAlg 0x{other:04x} (SHA-256 required)"
        ))),
    }
}

/// Parse a TCG `TPMT_PUBLIC` buffer (the body inside `TPM2B_PUBLIC`) and compute its `TPM2B_NAME`.
pub fn parse_tpmt_public(public_area: &[u8]) -> Result<TpmPublicInfo, TpmError> {
    let key_type = read_be_u16(public_area, 0)?;
    let name_alg = read_be_u16(public_area, 2)?;
    let object_attributes = read_be_u32(public_area, 4)?;
    let mut off = 8usize;
    let auth_policy = read_tpm2b(public_area, &mut off)?.to_vec();

    let key = match key_type {
        TPM_ALG_RSA => {
            skip_sym_def_object(public_area, &mut off)?;
            skip_asym_scheme(public_area, &mut off)?;
            let _key_bits = read_be_u16(public_area, off)?;
            off = off.saturating_add(2);
            let raw_exp = read_be_u32(public_area, off)?;
            off = off.saturating_add(4);
            let exponent = if raw_exp == 0 { 65_537 } else { raw_exp };
            let modulus = read_tpm2b(public_area, &mut off)?.to_vec();
            if modulus.len() < 256 {
                return Err(TpmError::HardwareProtocol(format!(
                    "RSA public modulus too small ({} bytes, minimum 256)",
                    modulus.len()
                )));
            }
            TpmPublicKey::Rsa { exponent, modulus }
        }
        TPM_ALG_ECC => {
            skip_sym_def_object(public_area, &mut off)?;
            skip_asym_scheme(public_area, &mut off)?;
            let curve_id = read_be_u16(public_area, off)?;
            off = off.saturating_add(2);
            // KDF scheme (TPMT_KDF_SCHEME)
            let kdf_alg = read_be_u16(public_area, off)?;
            off = off.saturating_add(2);
            if kdf_alg != TPM_ALG_NULL {
                off = off.saturating_add(2); // hashAlg inside TPMS_KDF_SCHEME
            }
            let x = read_tpm2b(public_area, &mut off)?.to_vec();
            let y = read_tpm2b(public_area, &mut off)?.to_vec();
            let expected_coord = match curve_id {
                TPM_ECC_NIST_P256 => 32usize,
                TPM_ECC_NIST_P384 => 48usize,
                other => {
                    return Err(TpmError::HardwareProtocol(format!(
                        "unsupported TPM ECC curve 0x{other:04x}"
                    )));
                }
            };
            if x.len() != expected_coord || y.len() != expected_coord {
                return Err(TpmError::HardwareProtocol(format!(
                    "invalid ECC point coordinate lengths ({}, {}) for curve 0x{curve_id:04x}",
                    x.len(),
                    y.len()
                )));
            }
            TpmPublicKey::Ecc { curve_id, x, y }
        }
        TPM_ALG_KEYEDHASH => {
            let scheme = read_be_u16(public_area, off)?;
            off = off.saturating_add(2);
            if scheme != TPM_ALG_NULL {
                // HMAC/XOR scheme hashAlg
                off = off.saturating_add(2);
            }
            let unique = read_tpm2b(public_area, &mut off)?.to_vec();
            TpmPublicKey::KeyedHash { unique }
        }
        other => {
            return Err(TpmError::HardwareProtocol(format!(
                "unsupported TPMT_PUBLIC type 0x{other:04x}"
            )));
        }
    };

    if off != public_area.len() {
        return Err(TpmError::HardwareProtocol(format!(
            "trailing bytes in TPMT_PUBLIC ({off} != {})",
            public_area.len()
        )));
    }
    let computed_name = compute_tpm_name(name_alg, public_area)?;
    Ok(TpmPublicInfo {
        public_area_bytes: public_area.to_vec(),
        name_alg,
        object_attributes,
        auth_policy,
        key,
        computed_name,
    })
}

fn skip_sym_def_object(buf: &[u8], off: &mut usize) -> Result<(), TpmError> {
    let alg = read_be_u16(buf, *off)?;
    *off = off.saturating_add(2);
    if alg != TPM_ALG_NULL {
        // keyBits (u16) + mode (u16)
        let _bits = read_be_u16(buf, *off)?;
        *off = off.saturating_add(2);
        let _mode = read_be_u16(buf, *off)?;
        *off = off.saturating_add(2);
    }
    Ok(())
}

fn skip_asym_scheme(buf: &[u8], off: &mut usize) -> Result<(), TpmError> {
    let scheme = read_be_u16(buf, *off)?;
    *off = off.saturating_add(2);
    if scheme != TPM_ALG_NULL {
        // hashAlg (u16) for RSASSA / RSAPSS / ECDSA / OAEP
        let _hash = read_be_u16(buf, *off)?;
        *off = off.saturating_add(2);
    }
    Ok(())
}

/// Encode a minimal valid TCG `TPMT_PUBLIC` area for an ECC signing/storage key.
pub fn encode_tpmt_public_ecc(
    curve_id: u16,
    object_attributes: u32,
    auth_policy: &[u8],
    is_storage_srk: bool,
    scheme_alg: u16,
    x: &[u8],
    y: &[u8],
) -> Result<Vec<u8>, TpmError> {
    let mut out = Vec::with_capacity(128);
    push_be_u16(&mut out, TPM_ALG_ECC);
    push_be_u16(&mut out, TPM_ALG_SHA256);
    push_be_u32(&mut out, object_attributes);
    push_tpm2b(&mut out, auth_policy)?;
    if is_storage_srk {
        push_be_u16(&mut out, TPM_ALG_AES);
        push_be_u16(&mut out, 128);
        push_be_u16(&mut out, TPM_ALG_CFB);
    } else {
        push_be_u16(&mut out, TPM_ALG_NULL);
    }
    push_be_u16(&mut out, scheme_alg);
    if scheme_alg != TPM_ALG_NULL {
        let hash_alg = if curve_id == TPM_ECC_NIST_P384 {
            TPM_ALG_SHA384
        } else {
            TPM_ALG_SHA256
        };
        push_be_u16(&mut out, hash_alg);
    }
    push_be_u16(&mut out, curve_id);
    push_be_u16(&mut out, TPM_ALG_NULL); // kdf
    push_tpm2b(&mut out, x)?;
    push_tpm2b(&mut out, y)?;
    Ok(out)
}

/// Encode a minimal valid TCG `TPMT_PUBLIC` area for an RSA-2048+ storage or signing key.
pub fn encode_tpmt_public_rsa(
    object_attributes: u32,
    auth_policy: &[u8],
    is_storage_srk: bool,
    scheme_alg: u16,
    exponent: u32,
    modulus: &[u8],
) -> Result<Vec<u8>, TpmError> {
    let key_bits = u16::try_from(modulus.len().saturating_mul(8))
        .map_err(|_| TpmError::HardwareProtocol("RSA modulus bit length overflow".to_string()))?;
    let mut out = Vec::with_capacity(modulus.len().saturating_add(64));
    push_be_u16(&mut out, TPM_ALG_RSA);
    push_be_u16(&mut out, TPM_ALG_SHA256);
    push_be_u32(&mut out, object_attributes);
    push_tpm2b(&mut out, auth_policy)?;
    if is_storage_srk {
        push_be_u16(&mut out, TPM_ALG_AES);
        push_be_u16(&mut out, 128);
        push_be_u16(&mut out, TPM_ALG_CFB);
    } else {
        push_be_u16(&mut out, TPM_ALG_NULL);
    }
    push_be_u16(&mut out, scheme_alg);
    if scheme_alg != TPM_ALG_NULL {
        push_be_u16(&mut out, TPM_ALG_SHA256);
    }
    push_be_u16(&mut out, key_bits);
    push_be_u32(&mut out, if exponent == 65_537 { 0 } else { exponent });
    push_tpm2b(&mut out, modulus)?;
    Ok(out)
}

/// Encode a minimal valid TCG `TPMT_PUBLIC` area for a sealed `TPM_ALG_KEYEDHASH` object.
pub fn encode_tpmt_public_keyedhash(
    object_attributes: u32,
    auth_policy: &[u8],
    unique: &[u8],
) -> Result<Vec<u8>, TpmError> {
    let mut out = Vec::with_capacity(64 + auth_policy.len() + unique.len());
    push_be_u16(&mut out, TPM_ALG_KEYEDHASH);
    push_be_u16(&mut out, TPM_ALG_SHA256);
    push_be_u32(&mut out, object_attributes);
    push_tpm2b(&mut out, auth_policy)?;
    push_be_u16(&mut out, TPM_ALG_NULL);
    push_tpm2b(&mut out, unique)?;
    Ok(out)
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
}

fn encode_der_integer_unsigned(val: &[u8]) -> Vec<u8> {
    let first_nz = val.iter().position(|&b| b != 0).unwrap_or(val.len());
    let trimmed = val.get(first_nz..).unwrap_or(&[]);
    let mut body = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.is_empty() {
        body.push(0);
    } else {
        if trimmed.first().copied().unwrap_or(0) & 0x80 != 0 {
            body.push(0);
        }
        body.extend_from_slice(trimmed);
    }
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(0x02);
    push_der_len(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

/// Encode raw RSA `(modulus, exponent)` into DER-encoded X.509 `SubjectPublicKeyInfo`.
#[must_use]
pub fn encode_rsa_spki_der(modulus: &[u8], exponent: u32) -> Vec<u8> {
    let exp_bytes = exponent.to_be_bytes();
    let n_der = encode_der_integer_unsigned(modulus);
    let e_der = encode_der_integer_unsigned(&exp_bytes);

    let mut rsa_pub_body = Vec::with_capacity(n_der.len() + e_der.len());
    rsa_pub_body.extend_from_slice(&n_der);
    rsa_pub_body.extend_from_slice(&e_der);
    let mut rsa_pub_seq = Vec::with_capacity(rsa_pub_body.len() + 4);
    rsa_pub_seq.push(0x30);
    push_der_len(&mut rsa_pub_seq, rsa_pub_body.len());
    rsa_pub_seq.extend_from_slice(&rsa_pub_body);

    // AlgorithmIdentifier for rsaEncryption (OID 1.2.840.113549.1.1.1 + NULL)
    const RSA_ALG_ID: &[u8] = &[
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut bit_str = Vec::with_capacity(rsa_pub_seq.len() + 5);
    bit_str.push(0x03);
    push_der_len(&mut bit_str, rsa_pub_seq.len() + 1);
    bit_str.push(0x00); // unused bits
    bit_str.extend_from_slice(&rsa_pub_seq);

    let mut spki = Vec::with_capacity(RSA_ALG_ID.len() + bit_str.len() + 4);
    spki.push(0x30);
    push_der_len(&mut spki, RSA_ALG_ID.len() + bit_str.len());
    spki.extend_from_slice(RSA_ALG_ID);
    spki.extend_from_slice(&bit_str);
    spki
}

/// Encode uncompressed SEC1 ECC point `0x04 || pad(x) || pad(y)`.
pub fn encode_ecc_uncompressed_point(
    x: &[u8],
    y: &[u8],
    coord_len: usize,
) -> Result<Vec<u8>, TpmError> {
    if x.len() > coord_len || y.len() > coord_len {
        return Err(TpmError::HardwareProtocol(
            "ECC coordinate exceeds curve field size".to_string(),
        ));
    }
    let mut pt = vec![0u8; 1 + coord_len * 2];
    if let Some(first) = pt.first_mut() {
        *first = 0x04;
    }
    let x_pad = coord_len.saturating_sub(x.len());
    let y_pad = coord_len.saturating_sub(y.len());
    if let Some(dst) = pt.get_mut(1 + x_pad..1 + coord_len) {
        dst.copy_from_slice(x);
    }
    if let Some(dst) = pt.get_mut(1 + coord_len + y_pad..1 + coord_len * 2) {
        dst.copy_from_slice(y);
    }
    Ok(pt)
}

/// TCG TPM 2.0 Part 1 §11.4.9.2 `KDFa` (NIST SP 800-108 counter-mode HMAC-SHA256).
#[must_use]
pub fn kdfa_sha256(
    key: &[u8],
    label: &str,
    context_u: &[u8],
    context_v: &[u8],
    bits: u32,
) -> Zeroizing<Vec<u8>> {
    let out_len = usize::try_from(bits.div_ceil(8)).unwrap_or(0);
    let mut out = Zeroizing::new(Vec::with_capacity(out_len));
    let mut counter: u32 = 1;
    let label_bytes = label.as_bytes();
    let include_nul = label_bytes.last().copied() != Some(0);
    while out.len() < out_len {
        let mut msg = Vec::with_capacity(
            4 + label_bytes.len() + usize::from(include_nul) + context_u.len() + context_v.len() + 4,
        );
        msg.extend_from_slice(&counter.to_be_bytes());
        msg.extend_from_slice(label_bytes);
        if include_nul {
            msg.push(0x00);
        }
        msg.extend_from_slice(context_u);
        msg.extend_from_slice(context_v);
        msg.extend_from_slice(&bits.to_be_bytes());
        let block = hmac_sha256(key, &msg);
        let take = out_len.saturating_sub(out.len()).min(block.len());
        if let Some(slice) = block.get(..take) {
            out.extend_from_slice(slice);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

/// TCG TPM 2.0 Part 1 §11.4.9.3 `KDFe` (NIST SP 800-56A Concat KDF using SHA-256).
#[must_use]
pub fn kdfe_sha256(
    z: &[u8],
    use_label: &str,
    party_u_info: &[u8],
    party_v_info: &[u8],
    bits: u32,
) -> Zeroizing<Vec<u8>> {
    let out_len = usize::try_from(bits.div_ceil(8)).unwrap_or(0);
    let mut out = Zeroizing::new(Vec::with_capacity(out_len));
    let mut counter: u32 = 1;
    let label_bytes = use_label.as_bytes();
    let include_nul = label_bytes.last().copied() != Some(0);
    while out.len() < out_len {
        let mut hasher = Sha256::new();
        hasher.update(counter.to_be_bytes());
        hasher.update(z);
        hasher.update(label_bytes);
        if include_nul {
            hasher.update([0x00u8]);
        }
        hasher.update(party_u_info);
        hasher.update(party_v_info);
        let block = hasher.finalize();
        let take = out_len.saturating_sub(out.len()).min(block.len());
        if let Some(slice) = block.get(..take) {
            out.extend_from_slice(slice);
        }
        counter = counter.wrapping_add(1);
    }
    out
}

/// Generate a fresh SRK-protected salt and wire `encryptedSalt` payload for `TPM2_StartAuthSession`.
///
/// - **ECC NIST P-256 SRK**: generates an ephemeral P-256 keypair, runs ECDH against SRK point,
///   derives `salt = KDFe(SHA256, Z, "SECRET", Q_e.x, Q_srk.x, 256)`, and marshals `TPMS_ECC_POINT`.
/// - **RSA-2048+ SRK**: generates a 32-byte CSPRNG `salt` and encrypts it with RSA-OAEP-SHA256
///   using TCG label `"SECRET\0"`.
pub fn create_srk_salt(srk_key: &TpmPublicKey) -> Result<(Zeroizing<Digest32>, Vec<u8>), TpmError> {
    match srk_key {
        TpmPublicKey::Ecc {
            curve_id: TPM_ECC_NIST_P256,
            x: srk_x,
            y: srk_y,
        } => {
            let rng = SystemRandom::new();
            let eph_priv = agreement::EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng)
                .map_err(|_| TpmError::CryptoError("ECDH P-256 ephemeral keygen failed".to_string()))?;
            let eph_pub = eph_priv
                .compute_public_key()
                .map_err(|_| TpmError::CryptoError("ECDH P-256 compute public key failed".to_string()))?;
            let eph_bytes = eph_pub.as_ref();
            if eph_bytes.len() != 65 || eph_bytes.first().copied() != Some(0x04) {
                return Err(TpmError::CryptoError(
                    "unexpected ephemeral P-256 public key encoding".to_string(),
                ));
            }
            let eph_x = eph_bytes.get(1..33).ok_or_else(|| {
                TpmError::CryptoError("truncated ephemeral P-256 x".to_string())
            })?;
            let eph_y = eph_bytes.get(33..65).ok_or_else(|| {
                TpmError::CryptoError("truncated ephemeral P-256 y".to_string())
            })?;
            let srk_uncomp = encode_ecc_uncompressed_point(srk_x, srk_y, 32)?;
            let peer = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, &srk_uncomp);
            let salt_vec = agreement::agree_ephemeral(
                eph_priv,
                peer,
                TpmError::CryptoError("ECDH P-256 key agreement with SRK failed".to_string()),
                |z| Ok(kdfe_sha256(z, "SECRET", eph_x, srk_x, 256)),
            )?;
            let mut salt = Zeroizing::new([0u8; 32]);
            salt.copy_from_slice(salt_vec.as_slice());

            // Marshal TPMS_ECC_POINT (TPM2B_ECC_PARAMETER x || TPM2B_ECC_PARAMETER y)
            let mut enc_salt = Vec::with_capacity(68);
            push_tpm2b(&mut enc_salt, eph_x)?;
            push_tpm2b(&mut enc_salt, eph_y)?;
            Ok((salt, enc_salt))
        }
        TpmPublicKey::Rsa { exponent, modulus } => {
            let salt = Zeroizing::new(csprng_32()?);
            let spki = encode_rsa_spki_der(modulus, *exponent);
            let pub_key = PublicEncryptingKey::from_der(&spki)
                .map_err(|_| TpmError::CryptoError("invalid SRK RSA public key".to_string()))?;
            let oaep = OaepPublicEncryptingKey::new(pub_key)
                .map_err(|_| TpmError::CryptoError("RSA-OAEP key init failed".to_string()))?;
            let mut ct = vec![0u8; oaep.ciphertext_size()];
            let written = oaep
                .encrypt(
                    &OAEP_SHA256_MGF1SHA256,
                    salt.as_slice(),
                    &mut ct,
                    Some(b"SECRET\0"),
                )
                .map_err(|_| TpmError::CryptoError("SRK RSA-OAEP-SHA256 encryption failed".to_string()))?;
            let enc_salt = written.to_vec();
            Ok((salt, enc_salt))
        }
        other => Err(TpmError::HardwareProtocol(format!(
            "unsupported SRK key type for salted session: {other:?}"
        ))),
    }
}

/// Encrypt `plaintext` using AES-128-CFB128 with explicit 16-byte key and IV.
pub fn aes_128_cfb128_encrypt(
    key: &[u8; 16],
    iv: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>, TpmError> {
    let unbound = UnboundCipherKey::new(&AES_128, key)
        .map_err(|_| TpmError::CryptoError("AES-128 key init failed".to_string()))?;
    let enc_key = EncryptingKey::cfb128(unbound)
        .map_err(|_| TpmError::CryptoError("AES-128-CFB128 enc init failed".to_string()))?;
    let ctx = EncryptionContext::Iv128(FixedLength::<IV_LEN_128_BIT>::from(*iv));
    let mut buf = plaintext.to_vec();
    let _ = enc_key
        .less_safe_encrypt(&mut buf, ctx)
        .map_err(|_| TpmError::CryptoError("AES-128-CFB128 encrypt failed".to_string()))?;
    Ok(buf)
}

/// Decrypt `ciphertext` using AES-128-CFB128 into a `Zeroizing<Vec<u8>>`.
pub fn aes_128_cfb128_decrypt(
    key: &[u8; 16],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, TpmError> {
    let unbound = UnboundCipherKey::new(&AES_128, key)
        .map_err(|_| TpmError::CryptoError("AES-128 key init failed".to_string()))?;
    let dec_key = DecryptingKey::cfb128(unbound)
        .map_err(|_| TpmError::CryptoError("AES-128-CFB128 dec init failed".to_string()))?;
    let ctx = DecryptionContext::Iv128(FixedLength::<IV_LEN_128_BIT>::from(*iv));
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let plain_slice = dec_key
        .decrypt(buf.as_mut_slice(), ctx)
        .map_err(|_| TpmError::CryptoError("AES-128-CFB128 decrypt failed".to_string()))?;
    let plain_len = plain_slice.len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// Active SRK-salted TCG TPM 2.0 HMAC or Policy authorization session with AES-128-CFB128 support.
pub struct TpmAuthSession {
    pub handle: u32,
    pub session_type: u8,
    session_key: Zeroizing<Digest32>,
    nonce_tpm: Vec<u8>,
    seen_tpm_nonces: HashSet<Vec<u8>>,
    pub has_aes_cfb128: bool,
    pub flushed: bool,
}

impl Drop for TpmAuthSession {
    fn drop(&mut self) {
        self.session_key.zeroize();
        self.nonce_tpm.zeroize();
    }
}

impl TpmAuthSession {
    /// Construct a validated session state from `TPM2_StartAuthSession` output.
    pub fn from_start_response(
        handle: u32,
        session_type: u8,
        salt: &Zeroizing<Digest32>,
        nonce_caller_start: &[u8],
        nonce_tpm_start: Vec<u8>,
        has_aes_cfb128: bool,
    ) -> Result<Self, TpmError> {
        if nonce_tpm_start.len() < 16 || nonce_tpm_start.iter().all(|&b| b == 0) {
            return Err(TpmError::HardwareProtocol(
                "TPM2_StartAuthSession returned weak or zero nonceTPM".to_string(),
            ));
        }
        let sk_vec = kdfa_sha256(
            salt.as_slice(),
            "ATH",
            &nonce_tpm_start,
            nonce_caller_start,
            256,
        );
        let mut session_key = Zeroizing::new([0u8; 32]);
        session_key.copy_from_slice(sk_vec.as_slice());

        let mut seen_tpm_nonces = HashSet::new();
        seen_tpm_nonces.insert(nonce_tpm_start.clone());
        Ok(Self {
            handle,
            session_type,
            session_key,
            nonce_tpm: nonce_tpm_start,
            seen_tpm_nonces,
            has_aes_cfb128,
            flushed: false,
        })
    }

    /// Current rolling `nonceTPM` from the TPM's previous response.
    #[must_use]
    pub fn nonce_tpm(&self) -> &[u8] {
        &self.nonce_tpm
    }

    /// Compute `cpHash = SHA256(commandCode || handleNames... || plaintextParams)`.
    #[must_use]
    pub fn compute_cp_hash(command_code: u32, handle_names: &[&[u8]], params: &[u8]) -> Digest32 {
        let mut h = Sha256::new();
        h.update(command_code.to_be_bytes());
        for name in handle_names {
            h.update(name);
        }
        h.update(params);
        h.finalize().into()
    }

    /// Compute `rpHash = SHA256(responseCode || commandCode || plaintextRespParams)`.
    #[must_use]
    pub fn compute_rp_hash(
        response_code: u32,
        command_code: u32,
        resp_params: &[u8],
    ) -> Digest32 {
        let mut h = Sha256::new();
        h.update(response_code.to_be_bytes());
        h.update(command_code.to_be_bytes());
        h.update(resp_params);
        h.finalize().into()
    }

    /// Compute command or response authorization HMAC:
    /// `HMAC_SHA256(sessionKey || authValue, hash || nonceNewer || nonceOlder || sessionAttributes)`.
    #[must_use]
    pub fn compute_auth_hmac(
        &self,
        hash: &Digest32,
        nonce_newer: &[u8],
        nonce_older: &[u8],
        session_attributes: u8,
        auth_value: &[u8],
    ) -> Digest32 {
        let mut key = Zeroizing::new(Vec::with_capacity(32 + auth_value.len()));
        key.extend_from_slice(self.session_key.as_slice());
        key.extend_from_slice(auth_value);

        let mut msg = Vec::with_capacity(32 + nonce_newer.len() + nonce_older.len() + 1);
        msg.extend_from_slice(hash);
        msg.extend_from_slice(nonce_newer);
        msg.extend_from_slice(nonce_older);
        msg.push(session_attributes);
        hmac_sha256(key.as_slice(), &msg)
    }

    /// Derive AES-128-CFB128 `(key, iv)` via `KDFa(SHA256, sessionKey || authValue, "CFB", nonceNewer, nonceOlder, 256)`.
    #[must_use]
    pub fn derive_cfb_key_iv(
        &self,
        nonce_newer: &[u8],
        nonce_older: &[u8],
        auth_value: &[u8],
    ) -> (Zeroizing<[u8; 16]>, Zeroizing<[u8; 16]>) {
        let mut key_in = Zeroizing::new(Vec::with_capacity(32 + auth_value.len()));
        key_in.extend_from_slice(self.session_key.as_slice());
        key_in.extend_from_slice(auth_value);
        let derived = kdfa_sha256(key_in.as_slice(), "CFB", nonce_newer, nonce_older, 256);
        let mut aes_key = Zeroizing::new([0u8; 16]);
        let mut iv = Zeroizing::new([0u8; 16]);
        if let Some(k) = derived.get(0..16) {
            aes_key.copy_from_slice(k);
        }
        if let Some(i) = derived.get(16..32) {
            iv.copy_from_slice(i);
        }
        (aes_key, iv)
    }

    /// Record a new `nonceTPM` from a command response, rejecting weak, zero, or replayed nonces.
    pub fn update_nonce_tpm(&mut self, new_nonce: &[u8]) -> Result<(), TpmError> {
        if new_nonce.len() < 16 || new_nonce.iter().all(|&b| b == 0) {
            return Err(TpmError::HardwareProtocol(
                "TPM response returned weak or zero nonceTPM".to_string(),
            ));
        }
        if !self.seen_tpm_nonces.insert(new_nonce.to_vec()) {
            return Err(TpmError::SessionNonceReplay);
        }
        self.nonce_tpm.zeroize();
        self.nonce_tpm = new_nonce.to_vec();
        Ok(())
    }

    /// Verify a TPM response authorization HMAC in constant time.
    pub fn verify_response_hmac(
        &self,
        rp_hash: &Digest32,
        resp_nonce_tpm: &[u8],
        cmd_nonce_caller: &[u8],
        resp_session_attrs: u8,
        auth_value: &[u8],
        provided_hmac: &[u8],
    ) -> Result<(), TpmError> {
        let expected = self.compute_auth_hmac(
            rp_hash,
            resp_nonce_tpm,
            cmd_nonce_caller,
            resp_session_attrs,
            auth_value,
        );
        if !ct_eq(&expected, provided_hmac) {
            return Err(TpmError::HardwareProtocol(
                "TPM response authorization HMAC verification failed".to_string(),
            ));
        }
        Ok(())
    }
}
