// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust `#![forbid(unsafe_code)]` OpenPGP v4 (RFC 4880 / 9580) APT Repository &
//! External `V_pkg` Cryptographic Anchor Verifier.
//!
//! Breaks the on-disk `/var/lib/dpkg/` trust circularity by anchoring package file hashes
//! to an external pinned OpenPGP keyring:
//! - Parses binary and ASCII-armored OpenPGP v4 public keys (Tag 6 & Tag 14) and
//!   signatures (Tag 2) with CRC-24 armor verification.
//! - Verifies cleartext-signed `InRelease` and detached `Release` + `Release.gpg` /
//!   `v_pkg.json` + `v_pkg.json.asc` signatures via `aws-lc-rs`:
//!   - RSA PKCS#1 v1.5 (SHA-256 / SHA-384 / SHA-512)
//!   - ECDSA NIST P-256 (SHA-256) and NIST P-384 (SHA-384)
//!   - Ed25519 (OID `1.3.6.1.4.1.11591.15.1`)
//! - Verifies `Release` `SHA256:` stanza digests for `Packages` / `Packages.gz` (with
//!   bounded `flate2` decompression bomb protection), parses RFC-822 `Packages` stanzas,
//!   and extracts `control.tar` / `control.tar.gz` `md5sums` from SHA-256-verified `.deb`
//!   (`ar` + USTAR `tar`) packages.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use aws_lc_rs::signature::{self, UnparsedPublicKey};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine as _;
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use thiserror::Error;

/// Default maximum decompressed bytes for `Packages.gz` or `control.tar.gz` (64 MiB).
pub const MAX_APT_DECOMPRESS_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum decompression ratio before flagging a gzip bomb.
pub const MAX_APT_DECOMPRESS_RATIO: usize = 100;

const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
const OID_ED25519: &[u8] = &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];

/// Errors returned by external APT / OpenPGP anchor verification.
#[derive(Debug, Error)]
pub enum AptAnchorError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("malformed OpenPGP armor or packet: {0}")]
    MalformedOpenPgp(String),
    #[error("OpenPGP armor CRC-24 mismatch")]
    ArmorCrcMismatch,
    #[error("no trusted signing keys found in keyring")]
    EmptyKeyring,
    #[error("OpenPGP signature verification failed: {0}")]
    SignatureInvalid(String),
    #[error("decompression bomb or size limit exceeded ({0})")]
    DecompressionBomb(String),
    #[error("digest verification failed for '{path}': expected {expected}, got {actual}")]
    DigestMismatch {
        path: String,
        expected: String,
        actual: String,
    },
    #[error("malformed APT Release/Packages/deb artifact: {0}")]
    MalformedArtifact(String),
    #[error("unsupported .deb control archive compression '{0}' (fail-closed)")]
    UnsupportedCompression(String),
}

/// Supported OpenPGP v4 public key material.
#[derive(Debug, Clone)]
pub enum OpenPgpKeyMaterial {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcdsaP256 { point_uncompressed: Vec<u8> },
    EcdsaP384 { point_uncompressed: Vec<u8> },
    Ed25519 { pubkey: [u8; 32] },
}

/// Parsed OpenPGP v4 public key or subkey with computed RFC 4880 v4 fingerprint and KeyID.
#[derive(Debug, Clone)]
pub struct OpenPgpPublicKey {
    pub fingerprint: [u8; 20],
    pub key_id: [u8; 8],
    pub pub_alg: u8,
    pub material: OpenPgpKeyMaterial,
}

/// Collection of pinned OpenPGP public keys.
#[derive(Debug, Clone, Default)]
pub struct OpenPgpKeyring {
    pub keys: Vec<OpenPgpPublicKey>,
}

/// Single entry from an APT `Release` / `InRelease` `SHA256:` stanza.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseFileHash {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

/// Single package stanza parsed from an APT `Packages` index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AptPackageRecord {
    pub package: String,
    pub version: String,
    pub architecture: String,
    pub filename: String,
    pub size: Option<u64>,
    pub sha256: String,
}

/// Externally anchored file provenance entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorFileRecord {
    pub pkg: String,
    pub md5: Option<String>,
    pub sha256: Option<String>,
    pub size: Option<u64>,
}

/// Verified output of an external APT / OpenPGP provenance anchor directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedAptAnchor {
    pub signing_key_fingerprint: String,
    pub release_files_verified: usize,
    pub packages_indexed: usize,
    pub debs_verified: usize,
    #[serde(default)]
    pub missing_release_files: usize,
    #[serde(default)]
    pub missing_debs: usize,
    #[serde(default)]
    pub missing_artifacts: Vec<String>,
    #[serde(default)]
    pub unsupported_deb_compressions: Vec<String>,
    #[serde(default)]
    pub incomplete_anchor: bool,
    pub files: BTreeMap<String, AnchorFileRecord>,
}

// =============================================================================
// Pure-Rust RFC 3174 SHA-1 (for RFC 4880 §12.2 v4 Key Fingerprint / KeyID)
// =============================================================================

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).saturating_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16usize {
            let off = i.saturating_mul(4);
            if let Some(arr) = block.get(off..off + 4).and_then(|s| <[u8; 4]>::try_from(s).ok()) {
                if let Some(slot) = w.get_mut(i) {
                    *slot = u32::from_be_bytes(arr);
                }
            }
        }
        for i in 16..80usize {
            let a = w.get(i - 3).copied().unwrap_or(0);
            let b = w.get(i - 8).copied().unwrap_or(0);
            let c = w.get(i - 14).copied().unwrap_or(0);
            let d = w.get(i - 16).copied().unwrap_or(0);
            if let Some(slot) = w.get_mut(i) {
                *slot = (a ^ b ^ c ^ d).rotate_left(1);
            }
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (idx, word) in [h0, h1, h2, h3, h4].iter().enumerate() {
        let off = idx.saturating_mul(4);
        if let Some(dst) = out.get_mut(off..off + 4) {
            dst.copy_from_slice(&word.to_be_bytes());
        }
    }
    out
}

fn crc24_openpgp(data: &[u8]) -> u32 {
    let mut crc: u32 = 0x00B7_04CE;
    for &b in data {
        crc ^= u32::from(b) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if (crc & 0x0100_0000) != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

fn decode_ascii_armor(text: &str, expected_block: Option<&str>) -> Result<Vec<u8>, AptAnchorError> {
    let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    let begin_idx = lines
        .iter()
        .position(|l| {
            if let Some(kind) = expected_block {
                *l == format!("-----BEGIN {kind}-----")
            } else {
                l.starts_with("-----BEGIN PGP ") && l.ends_with("-----")
            }
        })
        .ok_or_else(|| AptAnchorError::MalformedOpenPgp("missing ASCII armor BEGIN line".into()))?;

    let end_idx = lines
        .iter()
        .skip(begin_idx.saturating_add(1))
        .position(|l| l.starts_with("-----END PGP ") && l.ends_with("-----"))
        .map(|rel| begin_idx.saturating_add(1).saturating_add(rel))
        .ok_or_else(|| AptAnchorError::MalformedOpenPgp("missing ASCII armor END line".into()))?;

    let mut body_start = begin_idx.saturating_add(1);
    // Skip armor header lines until first blank line (if any)
    if let Some(blank_rel) = lines
        .get(body_start..end_idx)
        .and_then(|sl| sl.iter().position(|l| l.trim().is_empty()))
    {
        body_start = body_start.saturating_add(blank_rel).saturating_add(1);
    }

    let mut b64 = String::new();
    let mut crc_b64: Option<&str> = None;
    for line in lines.get(body_start..end_idx).unwrap_or_default() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(crc_str) = t.strip_prefix('=') {
            crc_b64 = Some(crc_str);
            break;
        }
        b64.push_str(t);
    }

    let raw = BASE64_STD
        .decode(b64.as_bytes())
        .map_err(|e| AptAnchorError::MalformedOpenPgp(format!("armor base64 decode: {e}")))?;

    if let Some(crc_str) = crc_b64 {
        let crc_bytes = BASE64_STD
            .decode(crc_str.as_bytes())
            .map_err(|e| AptAnchorError::MalformedOpenPgp(format!("armor crc base64: {e}")))?;
        if crc_bytes.len() != 3 {
            return Err(AptAnchorError::ArmorCrcMismatch);
        }
        let stored = (u32::from(crc_bytes.first().copied().unwrap_or(0)) << 16)
            | (u32::from(crc_bytes.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(crc_bytes.get(2).copied().unwrap_or(0));
        if stored != crc24_openpgp(&raw) {
            return Err(AptAnchorError::ArmorCrcMismatch);
        }
    }

    Ok(raw)
}

#[derive(Debug)]
struct PgpPacket<'a> {
    tag: u8,
    body: &'a [u8],
}

fn parse_openpgp_packets(raw: &[u8]) -> Result<Vec<PgpPacket<'_>>, AptAnchorError> {
    let mut packets = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let hdr = raw
            .get(pos)
            .copied()
            .ok_or_else(|| AptAnchorError::MalformedOpenPgp("unexpected EOF".into()))?;
        if (hdr & 0x80) == 0 {
            return Err(AptAnchorError::MalformedOpenPgp(
                "packet header missing bit 7".into(),
            ));
        }
        pos = pos.saturating_add(1);
        let (tag, body_len) = if (hdr & 0x40) != 0 {
            // New packet format (RFC 4880 §4.2.2)
            let tag = hdr & 0x3F;
            let b0 = raw
                .get(pos)
                .copied()
                .ok_or_else(|| AptAnchorError::MalformedOpenPgp("truncated new-format length".into()))?;
            pos = pos.saturating_add(1);
            if b0 < 192 {
                (tag, usize::from(b0))
            } else if b0 <= 223 {
                let b1 = raw.get(pos).copied().ok_or_else(|| {
                    AptAnchorError::MalformedOpenPgp("truncated 2-byte packet length".into())
                })?;
                pos = pos.saturating_add(1);
                let len = (usize::from(b0 - 192) << 8)
                    .saturating_add(usize::from(b1))
                    .saturating_add(192);
                (tag, len)
            } else if b0 == 255 {
                let arr: [u8; 4] = raw
                    .get(pos..pos.saturating_add(4))
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| {
                        AptAnchorError::MalformedOpenPgp("truncated 5-byte packet length".into())
                    })?;
                pos = pos.saturating_add(4);
                let len = usize::try_from(u32::from_be_bytes(arr)).map_err(|_| {
                    AptAnchorError::MalformedOpenPgp("packet length overflow".into())
                })?;
                (tag, len)
            } else {
                return Err(AptAnchorError::MalformedOpenPgp(
                    "partial-length OpenPGP packets unsupported".into(),
                ));
            }
        } else {
            // Old packet format (RFC 4880 §4.2.1)
            let tag = (hdr >> 2) & 0x0F;
            let len_type = hdr & 0x03;
            let len = match len_type {
                0 => {
                    let b0 = raw.get(pos).copied().ok_or_else(|| {
                        AptAnchorError::MalformedOpenPgp("truncated old 1B length".into())
                    })?;
                    pos = pos.saturating_add(1);
                    usize::from(b0)
                }
                1 => {
                    let arr: [u8; 2] = raw
                        .get(pos..pos.saturating_add(2))
                        .and_then(|s| s.try_into().ok())
                        .ok_or_else(|| {
                            AptAnchorError::MalformedOpenPgp("truncated old 2B length".into())
                        })?;
                    pos = pos.saturating_add(2);
                    usize::from(u16::from_be_bytes(arr))
                }
                2 => {
                    let arr: [u8; 4] = raw
                        .get(pos..pos.saturating_add(4))
                        .and_then(|s| s.try_into().ok())
                        .ok_or_else(|| {
                            AptAnchorError::MalformedOpenPgp("truncated old 4B length".into())
                        })?;
                    pos = pos.saturating_add(4);
                    usize::try_from(u32::from_be_bytes(arr)).map_err(|_| {
                        AptAnchorError::MalformedOpenPgp("packet length overflow".into())
                    })?
                }
                _ => raw.len().saturating_sub(pos),
            };
            (tag, len)
        };

        let end = pos
            .checked_add(body_len)
            .ok_or_else(|| AptAnchorError::MalformedOpenPgp("packet body overflow".into()))?;
        let body = raw
            .get(pos..end)
            .ok_or_else(|| AptAnchorError::MalformedOpenPgp("truncated packet body".into()))?;
        packets.push(PgpPacket { tag, body });
        pos = end;
    }
    Ok(packets)
}

fn read_mpi(buf: &[u8], pos: &mut usize) -> Result<Vec<u8>, AptAnchorError> {
    let arr: [u8; 2] = buf
        .get(*pos..pos.saturating_add(2))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| AptAnchorError::MalformedOpenPgp("truncated MPI bit length".into()))?;
    let bits = usize::from(u16::from_be_bytes(arr));
    *pos = pos.saturating_add(2);
    let nbytes = bits.div_ceil(8);
    let end = pos
        .checked_add(nbytes)
        .ok_or_else(|| AptAnchorError::MalformedOpenPgp("MPI length overflow".into()))?;
    let bytes = buf
        .get(*pos..end)
        .ok_or_else(|| AptAnchorError::MalformedOpenPgp("truncated MPI payload".into()))?;
    *pos = end;
    Ok(bytes.to_vec())
}

fn left_pad_fixed(bytes: &[u8], width: usize) -> Result<Vec<u8>, AptAnchorError> {
    let trimmed = if let Some(nz) = bytes.iter().position(|&b| b != 0) {
        bytes.get(nz..).unwrap_or_default()
    } else {
        &[]
    };
    if trimmed.len() > width {
        return Err(AptAnchorError::MalformedOpenPgp(format!(
            "scalar length {} exceeds fixed width {width}",
            trimmed.len()
        )));
    }
    let mut out = vec![0u8; width];
    let start = width.saturating_sub(trimmed.len());
    if let Some(dst) = out.get_mut(start..) {
        dst.copy_from_slice(trimmed);
    }
    Ok(out)
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xFF {
        vec![0x81, len as u8]
    } else {
        vec![0x82, ((len >> 8) & 0xFF) as u8, (len & 0xFF) as u8]
    }
}

fn der_integer_unsigned(be: &[u8]) -> Vec<u8> {
    let stripped = if let Some(nz) = be.iter().position(|&b| b != 0) {
        be.get(nz..).unwrap_or_default()
    } else {
        &[0u8]
    };
    let need_zero = stripped.first().copied().unwrap_or(0) >= 0x80;
    let payload_len = stripped.len().saturating_add(usize::from(need_zero));
    let mut out = Vec::with_capacity(2 + payload_len);
    out.push(0x02);
    out.extend_from_slice(&der_len(payload_len));
    if need_zero {
        out.push(0x00);
    }
    out.extend_from_slice(stripped);
    out
}

fn encode_rsa_pkcs1_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    let n_der = der_integer_unsigned(n);
    let e_der = der_integer_unsigned(e);
    let seq_len = n_der.len().saturating_add(e_der.len());
    let mut out = Vec::with_capacity(4 + seq_len);
    out.push(0x30);
    out.extend_from_slice(&der_len(seq_len));
    out.extend_from_slice(&n_der);
    out.extend_from_slice(&e_der);
    out
}

fn current_unix_secs() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn encode_key_hash_input(key_body: &[u8]) -> Result<Vec<u8>, AptAnchorError> {
    let len_u16 = u16::try_from(key_body.len())
        .map_err(|_| AptAnchorError::MalformedOpenPgp("public key packet > 65535B".into()))?;
    let mut out = Vec::with_capacity(3 + key_body.len());
    out.push(0x99);
    out.extend_from_slice(&len_u16.to_be_bytes());
    out.extend_from_slice(key_body);
    Ok(out)
}

fn parse_v4_public_key_packet(
    body: &[u8],
) -> Result<Option<(OpenPgpPublicKey, u32)>, AptAnchorError> {
    if body.len() < 6 {
        return Err(AptAnchorError::MalformedOpenPgp("public key packet too short".into()));
    }
    let version = body.first().copied().unwrap_or(0);
    if version != 4 {
        return Ok(None);
    }
    let creation_time = u32::from_be_bytes(
        body.get(1..5)
            .and_then(|s| <[u8; 4]>::try_from(s).ok())
            .ok_or_else(|| AptAnchorError::MalformedOpenPgp("truncated key creation time".into()))?,
    );
    let pub_alg = body.get(5).copied().unwrap_or(0);
    let mut pos = 6usize;

    let material = match pub_alg {
        1 | 3 => {
            let n = read_mpi(body, &mut pos)?;
            let e = read_mpi(body, &mut pos)?;
            OpenPgpKeyMaterial::Rsa { n, e }
        }
        19 => {
            let oid_len = usize::from(body.get(pos).copied().ok_or_else(|| {
                AptAnchorError::MalformedOpenPgp("truncated ECDSA OID length".into())
            })?);
            pos = pos.saturating_add(1);
            let oid = body
                .get(pos..pos.saturating_add(oid_len))
                .ok_or_else(|| AptAnchorError::MalformedOpenPgp("truncated ECDSA OID".into()))?;
            pos = pos.saturating_add(oid_len);
            let q = read_mpi(body, &mut pos)?;
            if oid == OID_P256 && q.len() == 65 && q.first() == Some(&0x04) {
                OpenPgpKeyMaterial::EcdsaP256 {
                    point_uncompressed: q,
                }
            } else if oid == OID_P384 && q.len() == 97 && q.first() == Some(&0x04) {
                OpenPgpKeyMaterial::EcdsaP384 {
                    point_uncompressed: q,
                }
            } else {
                return Ok(None);
            }
        }
        22 => {
            let oid_len = usize::from(body.get(pos).copied().ok_or_else(|| {
                AptAnchorError::MalformedOpenPgp("truncated EdDSA OID length".into())
            })?);
            pos = pos.saturating_add(1);
            let oid = body
                .get(pos..pos.saturating_add(oid_len))
                .ok_or_else(|| AptAnchorError::MalformedOpenPgp("truncated EdDSA OID".into()))?;
            pos = pos.saturating_add(oid_len);
            let q = read_mpi(body, &mut pos)?;
            if oid == OID_ED25519 && q.len() == 33 && q.first() == Some(&0x40) {
                let pk: [u8; 32] = q
                    .get(1..33)
                    .and_then(|s| s.try_into().ok())
                    .ok_or_else(|| AptAnchorError::MalformedOpenPgp("invalid Ed25519 key".into()))?;
                OpenPgpKeyMaterial::Ed25519 { pubkey: pk }
            } else {
                return Ok(None);
            }
        }
        _ => return Ok(None),
    };

    // RFC 4880 §12.2 v4 fingerprint = SHA1(0x99 || u16_be(len) || body)
    let fp_input = encode_key_hash_input(body)?;
    let fingerprint = sha1_digest(&fp_input);
    let key_id: [u8; 8] = fingerprint
        .get(12..20)
        .and_then(|s| s.try_into().ok())
        .unwrap_or([0u8; 8]);

    Ok(Some((
        OpenPgpPublicKey {
            fingerprint,
            key_id,
            pub_alg,
            material,
        },
        creation_time,
    )))
}

struct SubkeyCertState<'a> {
    key: OpenPgpPublicKey,
    body: &'a [u8],
    creation_time: u32,
    bound_verified: bool,
    revoked: bool,
    key_expiration_secs: Option<u32>,
    key_flags: Option<u8>,
    latest_bind_ts: Option<u32>,
}

struct PrimaryCertState<'a> {
    key: OpenPgpPublicKey,
    body: &'a [u8],
    creation_time: u32,
    revoked: bool,
    key_expiration_secs: Option<u32>,
    key_flags: Option<u8>,
    latest_self_sig_ts: Option<u32>,
    last_uid: Option<(u8, &'a [u8])>,
    subkeys: Vec<SubkeyCertState<'a>>,
    active_subkey: Option<usize>,
}

fn is_key_expired(creation_time: u32, exp_secs: Option<u32>, ref_now: Option<u64>) -> bool {
    match (exp_secs, ref_now) {
        (Some(exp), Some(now)) if exp > 0 => {
            u64::from(creation_time).saturating_add(u64::from(exp)) <= now
        }
        _ => false,
    }
}

fn is_sig_expired(sig: &ParsedV4Signature, ref_now: Option<u64>) -> bool {
    match (sig.sig_creation_time, sig.sig_expiration_secs, ref_now) {
        (Some(ct), Some(exp), Some(now)) if exp > 0 => {
            u64::from(ct).saturating_add(u64::from(exp)) <= now
        }
        _ => false,
    }
}

fn flush_cert_keys(cert: PrimaryCertState<'_>, ref_now: Option<u64>, out: &mut Vec<OpenPgpPublicKey>) {
    if cert.revoked || is_key_expired(cert.creation_time, cert.key_expiration_secs, ref_now) {
        return;
    }
    let primary_can_sign = cert.key_flags.is_none_or(|f| (f & 0x02) != 0);
    if primary_can_sign {
        out.push(cert.key);
    }
    for sub in cert.subkeys {
        if !sub.bound_verified
            || sub.revoked
            || is_key_expired(sub.creation_time, sub.key_expiration_secs, ref_now)
        {
            continue;
        }
        let sub_can_sign = sub.key_flags.is_none_or(|f| (f & 0x02) != 0);
        if sub_can_sign {
            out.push(sub.key);
        }
    }
}

/// Parse an external pinned OpenPGP keyring (binary `.gpg` or ASCII-armored `.asc`),
/// verifying Tag 14 subkey bindings (`0x18`), `Sign Data` key flags (`0x02`),
/// primary/subkey revocations (`0x20`/`0x28`), and key expiration (subpacket `9`).
pub fn parse_openpgp_keyring(raw: &[u8]) -> Result<OpenPgpKeyring, AptAnchorError> {
    parse_openpgp_keyring_at(raw, current_unix_secs())
}

fn parse_openpgp_keyring_at(
    raw: &[u8],
    ref_now: Option<u64>,
) -> Result<OpenPgpKeyring, AptAnchorError> {
    let bin = if let Ok(text) = std::str::from_utf8(raw) {
        if text.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
            decode_ascii_armor(text, Some("PGP PUBLIC KEY BLOCK"))?
        } else {
            raw.to_vec()
        }
    } else {
        raw.to_vec()
    };

    let packets = parse_openpgp_packets(&bin)?;
    let mut keys = Vec::new();
    let mut current: Option<PrimaryCertState<'_>> = None;

    for pkt in packets {
        match pkt.tag {
            6 => {
                if let Some(prev) = current.take() {
                    flush_cert_keys(prev, ref_now, &mut keys);
                }
                if let Some((key, creation_time)) = parse_v4_public_key_packet(pkt.body)? {
                    current = Some(PrimaryCertState {
                        key,
                        body: pkt.body,
                        creation_time,
                        revoked: false,
                        key_expiration_secs: None,
                        key_flags: None,
                        latest_self_sig_ts: None,
                        last_uid: None,
                        subkeys: Vec::new(),
                        active_subkey: None,
                    });
                }
            }
            13 | 17 => {
                if let Some(cert) = current.as_mut() {
                    cert.last_uid = Some((pkt.tag, pkt.body));
                    cert.active_subkey = None;
                }
            }
            14 => {
                if let Some(cert) = current.as_mut() {
                    if let Some((sub_key, sub_creation)) = parse_v4_public_key_packet(pkt.body)? {
                        let idx = cert.subkeys.len();
                        cert.subkeys.push(SubkeyCertState {
                            key: sub_key,
                            body: pkt.body,
                            creation_time: sub_creation,
                            bound_verified: false,
                            revoked: false,
                            key_expiration_secs: None,
                            key_flags: None,
                            latest_bind_ts: None,
                        });
                        cert.active_subkey = Some(idx);
                    } else {
                        cert.active_subkey = None;
                    }
                }
            }
            2 => {
                let Some(cert) = current.as_mut() else {
                    continue;
                };
                let Ok(sig) = parse_v4_signature_packet(pkt.body) else {
                    continue;
                };
                match sig.sig_type {
                    0x20 => {
                        if let Ok(prefix) = encode_key_hash_input(cert.body) {
                            if verify_raw_v4_signature(&prefix, &sig, &cert.key).is_ok() {
                                cert.revoked = true;
                            }
                        }
                    }
                    0x1F => {
                        if is_sig_expired(&sig, ref_now) {
                            continue;
                        }
                        if let Ok(prefix) = encode_key_hash_input(cert.body) {
                            if verify_raw_v4_signature(&prefix, &sig, &cert.key).is_ok()
                                && cert
                                    .latest_self_sig_ts
                                    .is_none_or(|prev| sig.sig_creation_time.unwrap_or(0) >= prev)
                            {
                                cert.latest_self_sig_ts = sig.sig_creation_time;
                                if sig.key_expiration_secs.is_some() {
                                    cert.key_expiration_secs = sig.key_expiration_secs;
                                }
                                if sig.key_flags.is_some() {
                                    cert.key_flags = sig.key_flags;
                                }
                            }
                        }
                    }
                    0x10..=0x13 => {
                        if is_sig_expired(&sig, ref_now) {
                            continue;
                        }
                        if let Some((uid_tag, uid_body)) = cert.last_uid {
                            if let (Ok(mut prefix), Ok(uid_len)) = (
                                encode_key_hash_input(cert.body),
                                u32::try_from(uid_body.len()),
                            ) {
                                prefix.push(if uid_tag == 13 { 0xB4 } else { 0xD1 });
                                prefix.extend_from_slice(&uid_len.to_be_bytes());
                                prefix.extend_from_slice(uid_body);
                                if verify_raw_v4_signature(&prefix, &sig, &cert.key).is_ok()
                                    && cert.latest_self_sig_ts.is_none_or(|prev| {
                                        sig.sig_creation_time.unwrap_or(0) >= prev
                                    })
                                {
                                    cert.latest_self_sig_ts = sig.sig_creation_time;
                                    if sig.key_expiration_secs.is_some() {
                                        cert.key_expiration_secs = sig.key_expiration_secs;
                                    }
                                    if sig.key_flags.is_some() {
                                        cert.key_flags = sig.key_flags;
                                    }
                                }
                            }
                        }
                    }
                    0x18 => {
                        if is_sig_expired(&sig, ref_now) {
                            continue;
                        }
                        if let Some(sub) = cert.active_subkey.and_then(|i| cert.subkeys.get_mut(i))
                        {
                            if let (Ok(mut prefix), Ok(sub_part)) = (
                                encode_key_hash_input(cert.body),
                                encode_key_hash_input(sub.body),
                            ) {
                                prefix.extend_from_slice(&sub_part);
                                if verify_raw_v4_signature(&prefix, &sig, &cert.key).is_ok() {
                                    sub.bound_verified = true;
                                    if sub.latest_bind_ts.is_none_or(|prev| {
                                        sig.sig_creation_time.unwrap_or(0) >= prev
                                    }) {
                                        sub.latest_bind_ts = sig.sig_creation_time;
                                        sub.key_expiration_secs = sig.key_expiration_secs;
                                        sub.key_flags = sig.key_flags;
                                    }
                                }
                            }
                        }
                    }
                    0x28 => {
                        if let Some(sub) = cert.active_subkey.and_then(|i| cert.subkeys.get_mut(i))
                        {
                            if let (Ok(mut prefix), Ok(sub_part)) = (
                                encode_key_hash_input(cert.body),
                                encode_key_hash_input(sub.body),
                            ) {
                                prefix.extend_from_slice(&sub_part);
                                if verify_raw_v4_signature(&prefix, &sig, &cert.key).is_ok() {
                                    sub.revoked = true;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    if let Some(last) = current.take() {
        flush_cert_keys(last, ref_now, &mut keys);
    }
    if keys.is_empty() {
        return Err(AptAnchorError::EmptyKeyring);
    }
    Ok(OpenPgpKeyring { keys })
}

#[derive(Debug, Default)]
struct ParsedSubpackets {
    sig_creation_time: Option<u32>,
    sig_expiration_secs: Option<u32>,
    key_expiration_secs: Option<u32>,
    issuer_key_id: Option<[u8; 8]>,
    issuer_fingerprint: Option<[u8; 20]>,
    key_flags: Option<u8>,
}

struct ParsedV4Signature {
    sig_type: u8,
    pub_alg: u8,
    hash_alg: u8,
    header_and_hashed: Vec<u8>,
    sig_creation_time: Option<u32>,
    sig_expiration_secs: Option<u32>,
    key_expiration_secs: Option<u32>,
    key_flags: Option<u8>,
    issuer_key_id: Option<[u8; 8]>,
    issuer_fingerprint: Option<[u8; 20]>,
    fingerprint_from_hashed: bool,
    key_id_from_hashed: bool,
    hash_left16: [u8; 2],
    sig_mpis: Vec<Vec<u8>>,
}

fn parse_subpackets(sub_bytes: &[u8]) -> ParsedSubpackets {
    let mut out = ParsedSubpackets::default();
    let mut pos = 0usize;
    while pos < sub_bytes.len() {
        let Some(&b0) = sub_bytes.get(pos) else {
            break;
        };
        pos = pos.saturating_add(1);
        let len = if b0 < 192 {
            usize::from(b0)
        } else if b0 < 255 {
            let Some(&b1) = sub_bytes.get(pos) else {
                break;
            };
            pos = pos.saturating_add(1);
            (usize::from(b0 - 192) << 8)
                .saturating_add(usize::from(b1))
                .saturating_add(192)
        } else {
            let Some(arr) = sub_bytes
                .get(pos..pos.saturating_add(4))
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
            else {
                break;
            };
            pos = pos.saturating_add(4);
            usize::try_from(u32::from_be_bytes(arr)).unwrap_or(0)
        };
        if len == 0 {
            break;
        }
        let end = pos.saturating_add(len);
        let Some(sp) = sub_bytes.get(pos..end) else {
            break;
        };
        pos = end;
        let sp_type = sp.first().copied().unwrap_or(0) & 0x7F;
        let payload = sp.get(1..).unwrap_or_default();
        match sp_type {
            2 if payload.len() == 4 => {
                if let Ok(arr) = <[u8; 4]>::try_from(payload) {
                    out.sig_creation_time = Some(u32::from_be_bytes(arr));
                }
            }
            3 if payload.len() == 4 => {
                if let Ok(arr) = <[u8; 4]>::try_from(payload) {
                    out.sig_expiration_secs = Some(u32::from_be_bytes(arr));
                }
            }
            9 if payload.len() == 4 => {
                if let Ok(arr) = <[u8; 4]>::try_from(payload) {
                    out.key_expiration_secs = Some(u32::from_be_bytes(arr));
                }
            }
            16 if payload.len() == 8 => {
                if let Ok(arr) = <[u8; 8]>::try_from(payload) {
                    out.issuer_key_id = Some(arr);
                }
            }
            27 if !payload.is_empty() => {
                out.key_flags = payload.first().copied();
            }
            33 if payload.len() == 21 && payload.first() == Some(&4) => {
                if let Ok(arr) = <[u8; 20]>::try_from(payload.get(1..21).unwrap_or_default()) {
                    out.issuer_fingerprint = Some(arr);
                }
            }
            _ => {}
        }
    }
    out
}

fn parse_v4_signature_packet(body: &[u8]) -> Result<ParsedV4Signature, AptAnchorError> {
    if body.len() < 10 || body.first() != Some(&4) {
        return Err(AptAnchorError::MalformedOpenPgp(
            "only OpenPGP v4 signatures are supported".into(),
        ));
    }
    let sig_type = body.get(1).copied().unwrap_or(0);
    let pub_alg = body.get(2).copied().unwrap_or(0);
    let hash_alg = body.get(3).copied().unwrap_or(0);
    let hashed_len = usize::from(u16::from_be_bytes(
        body.get(4..6)
            .and_then(|s| <[u8; 2]>::try_from(s).ok())
            .ok_or_else(|| AptAnchorError::MalformedOpenPgp("truncated hashed subpackets len".into()))?,
    ));
    let hashed_end = 6usize
        .checked_add(hashed_len)
        .ok_or_else(|| AptAnchorError::MalformedOpenPgp("hashed subpackets overflow".into()))?;
    let header_and_hashed = body
        .get(0..hashed_end)
        .ok_or_else(|| AptAnchorError::MalformedOpenPgp("truncated hashed subpackets".into()))?
        .to_vec();

    let hashed_sp = parse_subpackets(body.get(6..hashed_end).unwrap_or_default());

    let unhashed_len = usize::from(u16::from_be_bytes(
        body.get(hashed_end..hashed_end.saturating_add(2))
            .and_then(|s| <[u8; 2]>::try_from(s).ok())
            .ok_or_else(|| {
                AptAnchorError::MalformedOpenPgp("truncated unhashed subpackets len".into())
            })?,
    ));
    let unhashed_start = hashed_end.saturating_add(2);
    let unhashed_end = unhashed_start
        .checked_add(unhashed_len)
        .ok_or_else(|| AptAnchorError::MalformedOpenPgp("unhashed subpackets overflow".into()))?;
    let unhashed_slice = body
        .get(unhashed_start..unhashed_end)
        .ok_or_else(|| AptAnchorError::MalformedOpenPgp("truncated unhashed subpackets".into()))?;
    let unhashed_sp = parse_subpackets(unhashed_slice);

    // Track hashed vs. unhashed issuer provenance separately so unhashed subpacket 33
    // can NEVER shadow a cryptographically signed hashed subpacket 16 (KeyID) (RC-17).
    let fingerprint_from_hashed = hashed_sp.issuer_fingerprint.is_some();
    let key_id_from_hashed = hashed_sp.issuer_key_id.is_some();
    let issuer_fingerprint = hashed_sp
        .issuer_fingerprint
        .or(unhashed_sp.issuer_fingerprint);
    let issuer_key_id = hashed_sp.issuer_key_id.or(unhashed_sp.issuer_key_id);

    let hash_left16: [u8; 2] = body
        .get(unhashed_end..unhashed_end.saturating_add(2))
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| AptAnchorError::MalformedOpenPgp("truncated hash_left16".into()))?;
    let mut pos = unhashed_end.saturating_add(2);

    let mut sig_mpis = Vec::new();
    match pub_alg {
        1 | 3 => {
            sig_mpis.push(read_mpi(body, &mut pos)?);
        }
        19 | 22 => {
            sig_mpis.push(read_mpi(body, &mut pos)?);
            sig_mpis.push(read_mpi(body, &mut pos)?);
        }
        other => {
            return Err(AptAnchorError::SignatureInvalid(format!(
                "unsupported OpenPGP signature algorithm {other}"
            )));
        }
    }

    Ok(ParsedV4Signature {
        sig_type,
        pub_alg,
        hash_alg,
        header_and_hashed,
        sig_creation_time: hashed_sp.sig_creation_time,
        sig_expiration_secs: hashed_sp.sig_expiration_secs,
        key_expiration_secs: hashed_sp.key_expiration_secs,
        key_flags: hashed_sp.key_flags,
        issuer_key_id,
        issuer_fingerprint,
        fingerprint_from_hashed,
        key_id_from_hashed,
        hash_left16,
        sig_mpis,
    })
}

fn canonicalize_text_document(data: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(data);
    let mut out = Vec::with_capacity(data.len().saturating_add(64));
    let mut first = true;
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r').trim_end_matches([' ', '\t']);
        if !first {
            out.extend_from_slice(b"\r\n");
        }
        first = false;
        out.extend_from_slice(line.as_bytes());
    }
    out
}

fn verify_sig_against_key(
    signed_data: &[u8],
    sig: &ParsedV4Signature,
    key: &OpenPgpPublicKey,
) -> Result<(), AptAnchorError> {
    let doc_bytes: Vec<u8> = match sig.sig_type {
        0x00 => signed_data.to_vec(),
        0x01 => canonicalize_text_document(signed_data),
        other => {
            return Err(AptAnchorError::SignatureInvalid(format!(
                "disallowed OpenPGP document signature type 0x{other:02x} (expected 0x00 or 0x01)"
            )));
        }
    };
    verify_raw_v4_signature(&doc_bytes, sig, key)
}

fn verify_raw_v4_signature(
    signed_prefix: &[u8],
    sig: &ParsedV4Signature,
    key: &OpenPgpPublicKey,
) -> Result<(), AptAnchorError> {
    let hh_len = u32::try_from(sig.header_and_hashed.len())
        .map_err(|_| AptAnchorError::MalformedOpenPgp("signature header too large".into()))?;
    let mut payload = Vec::with_capacity(signed_prefix.len() + sig.header_and_hashed.len() + 6);
    payload.extend_from_slice(signed_prefix);
    payload.extend_from_slice(&sig.header_and_hashed);
    payload.push(0x04);
    payload.push(0xFF);
    payload.extend_from_slice(&hh_len.to_be_bytes());

    let digest: Vec<u8> = match sig.hash_alg {
        8 => Sha256::digest(&payload).to_vec(),
        9 => Sha384::digest(&payload).to_vec(),
        10 => Sha512::digest(&payload).to_vec(),
        other => {
            return Err(AptAnchorError::SignatureInvalid(format!(
                "unsupported OpenPGP hash algorithm {other}"
            )));
        }
    };

    if digest.get(0..2) != Some(sig.hash_left16.as_slice()) {
        return Err(AptAnchorError::SignatureInvalid(
            "OpenPGP hash_left16 quick check mismatch".into(),
        ));
    }

    match (&key.material, sig.pub_alg) {
        (OpenPgpKeyMaterial::Rsa { n, e }, 1 | 3) => {
            let alg = match sig.hash_alg {
                8 => &signature::RSA_PKCS1_2048_8192_SHA256,
                9 => &signature::RSA_PKCS1_2048_8192_SHA384,
                10 => &signature::RSA_PKCS1_2048_8192_SHA512,
                _ => {
                    return Err(AptAnchorError::SignatureInvalid(
                        "unsupported RSA hash alg".into(),
                    ))
                }
            };
            let der = encode_rsa_pkcs1_der(n, e);
            let s_raw = sig
                .sig_mpis
                .first()
                .ok_or_else(|| AptAnchorError::MalformedOpenPgp("missing RSA MPI".into()))?;
            let sig_padded = left_pad_fixed(s_raw, n.len())?;
            UnparsedPublicKey::new(alg, &der)
                .verify(&payload, &sig_padded)
                .map_err(|_| AptAnchorError::SignatureInvalid("RSA PKCS#1 v1.5 verify failed".into()))
        }
        (OpenPgpKeyMaterial::EcdsaP256 { point_uncompressed }, 19) => {
            if sig.hash_alg != 8 {
                return Err(AptAnchorError::SignatureInvalid(
                    "ECDSA P-256 requires SHA-256".into(),
                ));
            }
            let r = left_pad_fixed(
                sig.sig_mpis
                    .first()
                    .ok_or_else(|| AptAnchorError::MalformedOpenPgp("missing ECDSA r".into()))?,
                32,
            )?;
            let s = left_pad_fixed(
                sig.sig_mpis
                    .get(1)
                    .ok_or_else(|| AptAnchorError::MalformedOpenPgp("missing ECDSA s".into()))?,
                32,
            )?;
            let mut rs = Vec::with_capacity(64);
            rs.extend_from_slice(&r);
            rs.extend_from_slice(&s);
            UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point_uncompressed)
                .verify(&payload, &rs)
                .map_err(|_| AptAnchorError::SignatureInvalid("ECDSA P-256 verify failed".into()))
        }
        (OpenPgpKeyMaterial::EcdsaP384 { point_uncompressed }, 19) => {
            if sig.hash_alg != 9 {
                return Err(AptAnchorError::SignatureInvalid(
                    "ECDSA P-384 requires SHA-384".into(),
                ));
            }
            let r = left_pad_fixed(
                sig.sig_mpis
                    .first()
                    .ok_or_else(|| AptAnchorError::MalformedOpenPgp("missing ECDSA r".into()))?,
                48,
            )?;
            let s = left_pad_fixed(
                sig.sig_mpis
                    .get(1)
                    .ok_or_else(|| AptAnchorError::MalformedOpenPgp("missing ECDSA s".into()))?,
                48,
            )?;
            let mut rs = Vec::with_capacity(96);
            rs.extend_from_slice(&r);
            rs.extend_from_slice(&s);
            UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, point_uncompressed)
                .verify(&payload, &rs)
                .map_err(|_| AptAnchorError::SignatureInvalid("ECDSA P-384 verify failed".into()))
        }
        (OpenPgpKeyMaterial::Ed25519 { pubkey }, 22) => {
            let r = left_pad_fixed(
                sig.sig_mpis
                    .first()
                    .ok_or_else(|| AptAnchorError::MalformedOpenPgp("missing Ed25519 r".into()))?,
                32,
            )?;
            let s = left_pad_fixed(
                sig.sig_mpis
                    .get(1)
                    .ok_or_else(|| AptAnchorError::MalformedOpenPgp("missing Ed25519 s".into()))?,
                32,
            )?;
            let mut rs = Vec::with_capacity(64);
            rs.extend_from_slice(&r);
            rs.extend_from_slice(&s);
            // OpenPGP v4 EdDSA (alg 22) signs the hash digest directly
            UnparsedPublicKey::new(&signature::ED25519, pubkey)
                .verify(&digest, &rs)
                .map_err(|_| AptAnchorError::SignatureInvalid("Ed25519 verify failed".into()))
        }
        _ => Err(AptAnchorError::SignatureInvalid(
            "key algorithm does not match signature algorithm".into(),
        )),
    }
}

/// Verify a detached OpenPGP signature (binary `.gpg` or ASCII-armored `.asc`) over `data`
/// against a pinned [`OpenPgpKeyring`]. Returns the lowercase hex v4 fingerprint of the
/// verifying signing key.
pub fn verify_detached_signature(
    data: &[u8],
    sig_bytes: &[u8],
    keyring: &OpenPgpKeyring,
) -> Result<String, AptAnchorError> {
    if keyring.keys.is_empty() {
        return Err(AptAnchorError::EmptyKeyring);
    }
    let bin = if let Ok(text) = std::str::from_utf8(sig_bytes) {
        if text.contains("-----BEGIN PGP SIGNATURE-----") {
            decode_ascii_armor(text, Some("PGP SIGNATURE"))?
        } else {
            sig_bytes.to_vec()
        }
    } else {
        sig_bytes.to_vec()
    };

    let packets = parse_openpgp_packets(&bin)?;
    let mut sig_packets = Vec::new();
    for pkt in packets {
        if pkt.tag == 2 {
            sig_packets.push(parse_v4_signature_packet(pkt.body)?);
        }
    }
    if sig_packets.is_empty() {
        return Err(AptAnchorError::MalformedOpenPgp(
            "no Tag 2 Signature packet found".into(),
        ));
    }

    let ref_now = current_unix_secs();
    for sig in &sig_packets {
        if is_sig_expired(sig, ref_now) {
            continue;
        }
        let mut filtered_by_unhashed = false;
        for key in &keyring.keys {
            let issuer_matches = if sig.fingerprint_from_hashed {
                sig.issuer_fingerprint.is_none_or(|fp| fp == key.fingerprint)
            } else if sig.key_id_from_hashed {
                // Signed hashed KeyID takes precedence over any unhashed subpacket 33 hint.
                sig.issuer_key_id.is_none_or(|kid| kid == key.key_id)
            } else if let Some(fp) = sig.issuer_fingerprint {
                filtered_by_unhashed = true;
                fp == key.fingerprint
            } else if let Some(kid) = sig.issuer_key_id {
                filtered_by_unhashed = true;
                kid == key.key_id
            } else {
                true
            };
            if !issuer_matches {
                continue;
            }
            if verify_sig_against_key(data, sig, key).is_ok() {
                return Ok(hex::encode(key.fingerprint));
            }
        }
        // If filtering relied on an unhashed subpacket (attacker-modifiable), fall back to all pinned keys.
        if filtered_by_unhashed {
            for key in &keyring.keys {
                if verify_sig_against_key(data, sig, key).is_ok() {
                    return Ok(hex::encode(key.fingerprint));
                }
            }
        }
    }

    Err(AptAnchorError::SignatureInvalid(
        "no signature matched any key in pinned keyring".into(),
    ))
}

/// Verify an RFC 4880 cleartext-signed message (such as APT `InRelease`) against a pinned
/// [`OpenPgpKeyring`]. Returns `(verified_cleartext, signing_key_fingerprint_hex)`.
pub fn verify_cleartext_signed_message(
    inrelease_text: &str,
    keyring: &OpenPgpKeyring,
) -> Result<(String, String), AptAnchorError> {
    let lines: Vec<&str> = inrelease_text
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .collect();
    let hdr_idx = lines
        .iter()
        .position(|l| *l == "-----BEGIN PGP SIGNED MESSAGE-----")
        .ok_or_else(|| {
            AptAnchorError::MalformedOpenPgp("missing BEGIN PGP SIGNED MESSAGE".into())
        })?;
    let sig_idx = lines
        .iter()
        .position(|l| *l == "-----BEGIN PGP SIGNATURE-----")
        .ok_or_else(|| AptAnchorError::MalformedOpenPgp("missing BEGIN PGP SIGNATURE".into()))?;
    if sig_idx <= hdr_idx {
        return Err(AptAnchorError::MalformedOpenPgp(
            "signature header precedes cleartext".into(),
        ));
    }

    // Blank line terminates armor header after BEGIN PGP SIGNED MESSAGE
    let blank_rel = lines
        .get(hdr_idx.saturating_add(1)..sig_idx)
        .and_then(|sl| sl.iter().position(|l| l.trim().is_empty()))
        .ok_or_else(|| {
            AptAnchorError::MalformedOpenPgp("missing blank line after cleartext headers".into())
        })?;
    let text_start = hdr_idx.saturating_add(1).saturating_add(blank_rel).saturating_add(1);

    // RFC 4880 §7.1: dash-unescape "- " prefix; final line break before BEGIN PGP SIGNATURE is NOT part of signed text
    let mut unescaped_lines: Vec<&str> = Vec::new();
    for &l in lines.get(text_start..sig_idx).unwrap_or_default() {
        unescaped_lines.push(l.strip_prefix("- ").unwrap_or(l));
    }
    let cleartext = unescaped_lines.join("\n");
    let sig_block = lines.get(sig_idx..).unwrap_or_default().join("\n");

    let fp = verify_detached_signature(cleartext.as_bytes(), sig_block.as_bytes(), keyring)?;
    Ok((cleartext, fp))
}

// =============================================================================
// APT Release / Packages / Bounded Gzip / .deb (ar + control.tar[.gz]) Parsers
// =============================================================================

/// Parse the `SHA256:` stanza from a verified APT `Release` / `InRelease` file.
#[must_use]
pub fn parse_release_sha256_entries(release_text: &str) -> BTreeMap<String, ReleaseFileHash> {
    let mut out = BTreeMap::new();
    let mut in_sha256 = false;
    for raw_line in release_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if !line.starts_with(' ') && !line.starts_with('\t') {
            in_sha256 = line.trim() == "SHA256:";
            continue;
        }
        if !in_sha256 {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 {
            let hash = parts.first().copied().unwrap_or("");
            let size_s = parts.get(1).copied().unwrap_or("");
            let path = parts.get(2).copied().unwrap_or("");
            if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                if let Ok(size) = size_s.parse::<u64>() {
                    out.insert(
                        path.to_string(),
                        ReleaseFileHash {
                            path: path.to_string(),
                            sha256: hash.to_ascii_lowercase(),
                            size,
                        },
                    );
                }
            }
        }
    }
    out
}

/// Bounded gzip decompression with hard output byte cap and expansion-ratio bomb guard.
pub fn bounded_gzip_decompress(
    compressed: &[u8],
    max_bytes: usize,
    max_ratio: usize,
) -> Result<Vec<u8>, AptAnchorError> {
    let mut dec = GzDecoder::new(compressed);
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let ratio_cap = compressed
        .len()
        .max(1024)
        .saturating_mul(max_ratio)
        .min(max_bytes);
    let hard_cap = max_bytes.min(ratio_cap);

    loop {
        let n = dec
            .read(&mut buf)
            .map_err(|e| AptAnchorError::MalformedArtifact(format!("gzip decode error: {e}")))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > hard_cap {
            return Err(AptAnchorError::DecompressionBomb(format!(
                "decompressed size exceeded limit ({hard_cap} bytes)"
            )));
        }
        if let Some(chunk) = buf.get(..n) {
            out.extend_from_slice(chunk);
        }
    }
    Ok(out)
}

/// Parse RFC-822 stanzas from an APT `Packages` index.
#[must_use]
pub fn parse_packages_stanzas(packages_text: &str) -> Vec<AptPackageRecord> {
    let mut records = Vec::new();
    let mut pkg = String::new();
    let mut ver = String::new();
    let mut arch = String::new();
    let mut fname = String::new();
    let mut size: Option<u64> = None;
    let mut sha256 = String::new();

    let flush = |records: &mut Vec<AptPackageRecord>,
                 pkg: &mut String,
                 ver: &mut String,
                 arch: &mut String,
                 fname: &mut String,
                 size: &mut Option<u64>,
                 sha256: &mut String| {
        if !pkg.is_empty() && !fname.is_empty() && sha256.len() == 64 {
            records.push(AptPackageRecord {
                package: std::mem::take(pkg),
                version: std::mem::take(ver),
                architecture: std::mem::take(arch),
                filename: std::mem::take(fname),
                size: size.take(),
                sha256: std::mem::take(sha256),
            });
        } else {
            pkg.clear();
            ver.clear();
            arch.clear();
            fname.clear();
            *size = None;
            sha256.clear();
        }
    };

    for raw_line in packages_text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            flush(
                &mut records,
                &mut pkg,
                &mut ver,
                &mut arch,
                &mut fname,
                &mut size,
                &mut sha256,
            );
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let val = v.trim();
            match k.trim() {
                "Package" => pkg = val.to_string(),
                "Version" => ver = val.to_string(),
                "Architecture" => arch = val.to_string(),
                "Filename" => fname = val.to_string(),
                "Size" => size = val.parse::<u64>().ok(),
                "SHA256" => sha256 = val.to_ascii_lowercase(),
                _ => {}
            }
        }
    }
    flush(
        &mut records,
        &mut pkg,
        &mut ver,
        &mut arch,
        &mut fname,
        &mut size,
        &mut sha256,
    );
    records
}

fn parse_tar_md5sums(tar_bytes: &[u8]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut pos = 0usize;
    while pos.saturating_add(512) <= tar_bytes.len() {
        let Some(hdr) = tar_bytes.get(pos..pos.saturating_add(512)) else {
            break;
        };
        if hdr.iter().all(|&b| b == 0) {
            break;
        }
        let name_raw = hdr.get(0..100).unwrap_or_default();
        let name_end = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
        let name = String::from_utf8_lossy(name_raw.get(..name_end).unwrap_or_default());

        let size_raw = hdr.get(124..136).unwrap_or_default();
        let size_str = String::from_utf8_lossy(size_raw)
            .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace())
            .to_string();
        let size = usize::from_str_radix(&size_str, 8).unwrap_or(0);

        let data_start = pos.saturating_add(512);
        let data_end = data_start.saturating_add(size);
        if data_end > tar_bytes.len() {
            break;
        }
        let clean_name = name.trim_start_matches("./");
        if clean_name == "md5sums" {
            let text = String::from_utf8_lossy(tar_bytes.get(data_start..data_end).unwrap_or_default());
            for line in text.lines() {
                let mut parts = line.trim().splitn(2, char::is_whitespace);
                if let (Some(md5), Some(rel)) = (parts.next(), parts.next()) {
                    if md5.len() == 32 && md5.bytes().all(|b| b.is_ascii_hexdigit()) {
                        let p = format!("/{}", rel.trim().trim_start_matches('/'));
                        out.insert(p, md5.to_ascii_lowercase());
                    }
                }
            }
            break;
        }
        let padded = (size.saturating_add(511)) & !511usize;
        pos = data_start.saturating_add(padded);
    }
    out
}

/// Verify optional `.deb` SHA-256 and extract `control.tar` / `control.tar.gz` `md5sums`
/// using zero-unsafe POSIX `ar` + USTAR `tar` + bounded `flate2`.
pub fn extract_deb_md5sums(
    deb_bytes: &[u8],
    expected_sha256: Option<&str>,
) -> Result<BTreeMap<String, String>, AptAnchorError> {
    if let Some(exp) = expected_sha256 {
        let actual = hex::encode(Sha256::digest(deb_bytes));
        if !actual.eq_ignore_ascii_case(exp) {
            return Err(AptAnchorError::DigestMismatch {
                path: "<deb>".to_string(),
                expected: exp.to_ascii_lowercase(),
                actual,
            });
        }
    }

    if deb_bytes.get(0..8) != Some(b"!<arch>\n".as_slice()) {
        return Err(AptAnchorError::MalformedArtifact(
            "invalid .deb ar magic".into(),
        ));
    }

    let mut pos = 8usize;
    while pos.saturating_add(60) <= deb_bytes.len() {
        let Some(hdr) = deb_bytes.get(pos..pos.saturating_add(60)) else {
            break;
        };
        if hdr.get(58..60) != Some(b"`\n".as_slice()) {
            return Err(AptAnchorError::MalformedArtifact(
                "invalid ar member trailer".into(),
            ));
        }
        let member_name = String::from_utf8_lossy(hdr.get(0..16).unwrap_or_default())
            .trim()
            .trim_end_matches('/')
            .to_string();
        let size_s = String::from_utf8_lossy(hdr.get(48..58).unwrap_or_default())
            .trim()
            .to_string();
        let size = size_s.parse::<usize>().map_err(|_| {
            AptAnchorError::MalformedArtifact("invalid ar member size".into())
        })?;
        let data_start = pos.saturating_add(60);
        let data_end = data_start.checked_add(size).ok_or_else(|| {
            AptAnchorError::MalformedArtifact("ar member size overflow".into())
        })?;
        let payload = deb_bytes.get(data_start..data_end).ok_or_else(|| {
            AptAnchorError::MalformedArtifact("truncated ar member payload".into())
        })?;

        if member_name == "control.tar" {
            return Ok(parse_tar_md5sums(payload));
        }
        if member_name == "control.tar.gz" {
            let tar = bounded_gzip_decompress(
                payload,
                MAX_APT_DECOMPRESS_BYTES,
                MAX_APT_DECOMPRESS_RATIO,
            )?;
            return Ok(parse_tar_md5sums(&tar));
        }
        if member_name == "control.tar.zst" || member_name == "control.tar.xz" {
            return Err(AptAnchorError::UnsupportedCompression(member_name));
        }

        // ar members are 2-byte aligned
        pos = data_end.saturating_add(size & 1);
    }

    Err(AptAnchorError::MalformedArtifact(
        "no supported control.tar / control.tar.gz member found in .deb".into(),
    ))
}

/// Verify an external OpenPGP-signed `v_pkg` JSON file-hash manifest.
pub fn verify_signed_v_pkg_manifest(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    keyring: &OpenPgpKeyring,
) -> Result<(String, BTreeMap<String, AnchorFileRecord>), AptAnchorError> {
    let fp = verify_detached_signature(manifest_bytes, sig_bytes, keyring)?;
    let val: Value = serde_json::from_slice(manifest_bytes)
        .map_err(|e| AptAnchorError::MalformedArtifact(format!("v_pkg JSON parse: {e}")))?;
    let root = val
        .as_object()
        .ok_or_else(|| AptAnchorError::MalformedArtifact("v_pkg manifest must be JSON object".into()))?;
    let entries = root.get("files").and_then(Value::as_object).unwrap_or(root);

    let mut out = BTreeMap::new();
    for (k, v) in entries {
        if !k.starts_with('/') {
            continue;
        }
        if let Some(rec) = v.as_object() {
            let pkg = rec
                .get("pkg")
                .or_else(|| rec.get("package"))
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let md5 = rec.get("md5").and_then(Value::as_str).map(str::to_ascii_lowercase);
            let sha256 = rec
                .get("sha256")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase);
            let size = rec.get("size").and_then(Value::as_u64);
            out.insert(
                k.clone(),
                AnchorFileRecord {
                    pkg,
                    md5,
                    sha256,
                    size,
                },
            );
        }
    }
    Ok((fp, out))
}

fn read_anchor_nofollow(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    const FLAGS: i32 = 0x100000 | 0x800;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
    const FLAGS: i32 = 0x20000 | 0x800;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(FLAGS).open(path)?;
    let meta = f.metadata()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes as u64 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "unsafe or oversized anchor file"));
    }
    let mut out = Vec::new();
    f.take(max_bytes as u64 + 1).read_to_end(&mut out)?;
    if out.len() > max_bytes { return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "anchor file exceeds bound")); }
    Ok(out)
}

fn safe_anchor_join(anchor_dir: &Path, rel: &str) -> Result<std::path::PathBuf, AptAnchorError> {
    let rel_p = Path::new(rel);
    if rel_p.is_absolute()
        || rel_p
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::RootDir))
    {
        return Err(AptAnchorError::MalformedArtifact(format!(
            "unsafe path traversal in APT index entry '{rel}'"
        )));
    }
    Ok(anchor_dir.join(rel_p))
}

/// Verify an external APT / `V_pkg` anchor directory against a pinned OpenPGP keyring.
///
/// Supports:
/// 1. Signed `v_pkg.json` + (`v_pkg.json.asc` | `v_pkg.json.sig` | `v_pkg.json.gpg`), AND/OR
/// 2. Signed APT `InRelease` (or `Release` + `Release.gpg`) -> `Packages` / `Packages.gz`
///    -> SHA-256-verified `.deb` packages -> extracted `control.tar[.gz]` `md5sums`.
///
/// Explicitly tracks missing `InRelease` / `.deb` artifacts and unsupported `.deb` control
/// compressions (`control.tar.zst` / `control.tar.xz`) via `incomplete_anchor` so stripped
/// anchor directories never silently appear complete.
pub fn verify_apt_anchor_dir(
    anchor_dir: &Path,
    keyring_bytes: &[u8],
) -> Result<VerifiedAptAnchor, AptAnchorError> {
    const MAX_RECORDED_GAPS: usize = 256;

    let keyring = parse_openpgp_keyring(keyring_bytes)?;
    let mut files: BTreeMap<String, AnchorFileRecord> = BTreeMap::new();
    let mut signing_fp: Option<String> = None;
    let mut release_files_verified = 0usize;
    let mut packages_indexed = 0usize;
    let mut debs_verified = 0usize;
    let mut missing_release_files = 0usize;
    let mut missing_debs = 0usize;
    let mut missing_artifacts: Vec<String> = Vec::new();
    let mut unsupported_deb_compressions: Vec<String> = Vec::new();
    let mut incomplete_anchor = false;

    // 1. Optional GPG-signed v_pkg.json manifest
    let vpkg_json = anchor_dir.join("v_pkg.json");
    if vpkg_json.is_file() {
        let sig_path = ["v_pkg.json.asc", "v_pkg.json.sig", "v_pkg.json.gpg"]
            .iter()
            .map(|n| anchor_dir.join(n))
            .find(|p| p.is_file())
            .ok_or_else(|| {
                AptAnchorError::SignatureInvalid("v_pkg.json present without detached signature".into())
            })?;
        let mbytes = read_anchor_nofollow(&vpkg_json, 64 * 1024 * 1024)?;
        let sbytes = read_anchor_nofollow(&sig_path, 1024 * 1024)?;
        let (fp, map) = verify_signed_v_pkg_manifest(&mbytes, &sbytes, &keyring)?;
        signing_fp = Some(fp);
        files.extend(map);
    }

    // 2. Optional APT InRelease or Release + Release.gpg chain
    let inrelease_path = anchor_dir.join("InRelease");
    let release_path = anchor_dir.join("Release");
    let release_gpg_path = anchor_dir.join("Release.gpg");

    let release_text_opt = if inrelease_path.is_file() {
        let text = String::from_utf8(read_anchor_nofollow(&inrelease_path, 16 * 1024 * 1024)?)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let (clean, fp) = verify_cleartext_signed_message(&text, &keyring)?;
        signing_fp = Some(fp);
        Some(clean)
    } else if release_path.is_file() {
        if !release_gpg_path.is_file() {
            return Err(AptAnchorError::SignatureInvalid(
                "Release present without Release.gpg".into(),
            ));
        }
        let rbytes = read_anchor_nofollow(&release_path, 16 * 1024 * 1024)?;
        let sbytes = read_anchor_nofollow(&release_gpg_path, 1024 * 1024)?;
        let fp = verify_detached_signature(&rbytes, &sbytes, &keyring)?;
        signing_fp = Some(fp);
        Some(String::from_utf8_lossy(&rbytes).into_owned())
    } else {
        None
    };

    if let Some(release_text) = release_text_opt {
        let rel_hashes = parse_release_sha256_entries(&release_text);
        if rel_hashes.is_empty() && files.is_empty() {
            incomplete_anchor = true;
        }
        for (rel_path, entry) in &rel_hashes {
            let candidate = safe_anchor_join(anchor_dir, rel_path)?;
            if candidate.is_file() {
                let raw = read_anchor_nofollow(&candidate, 128 * 1024 * 1024)?;
                let actual_sha = hex::encode(Sha256::digest(&raw));
                if !actual_sha.eq_ignore_ascii_case(&entry.sha256) || (raw.len() as u64) != entry.size
                {
                    return Err(AptAnchorError::DigestMismatch {
                        path: rel_path.clone(),
                        expected: entry.sha256.clone(),
                        actual: actual_sha,
                    });
                }
                release_files_verified = release_files_verified.saturating_add(1);

                let pkg_text = if rel_path.ends_with(".gz") && rel_path.contains("Packages") {
                    let dec = bounded_gzip_decompress(
                        &raw,
                        MAX_APT_DECOMPRESS_BYTES,
                        MAX_APT_DECOMPRESS_RATIO,
                    )?;
                    Some(String::from_utf8_lossy(&dec).into_owned())
                } else if rel_path.ends_with("Packages") {
                    Some(String::from_utf8_lossy(&raw).into_owned())
                } else {
                    None
                };

                if let Some(pt) = pkg_text {
                    let stanzas = parse_packages_stanzas(&pt);
                    packages_indexed = packages_indexed.saturating_add(stanzas.len());
                    for st in stanzas {
                        let deb_path = safe_anchor_join(anchor_dir, &st.filename)?;
                        if deb_path.is_file() {
                            let deb_bytes = read_anchor_nofollow(&deb_path, 256 * 1024 * 1024)?;
                            match extract_deb_md5sums(&deb_bytes, Some(&st.sha256)) {
                                Ok(md5s) => {
                                    debs_verified = debs_verified.saturating_add(1);
                                    for (fpath, md5) in md5s {
                                        files.insert(
                                            fpath,
                                            AnchorFileRecord {
                                                pkg: st.package.clone(),
                                                md5: Some(md5),
                                                sha256: None,
                                                size: None,
                                            },
                                        );
                                    }
                                }
                                Err(AptAnchorError::UnsupportedCompression(comp)) => {
                                    incomplete_anchor = true;
                                    if unsupported_deb_compressions.len() < MAX_RECORDED_GAPS {
                                        unsupported_deb_compressions
                                            .push(format!("{}:{comp}", st.filename));
                                    }
                                }
                                Err(err) => return Err(err),
                            }
                        } else {
                            missing_debs = missing_debs.saturating_add(1);
                            incomplete_anchor = true;
                            if missing_artifacts.len() < MAX_RECORDED_GAPS {
                                missing_artifacts.push(st.filename.clone());
                            }
                        }
                    }
                }
            } else {
                missing_release_files = missing_release_files.saturating_add(1);
                incomplete_anchor = true;
                if missing_artifacts.len() < MAX_RECORDED_GAPS {
                    missing_artifacts.push(rel_path.clone());
                }
            }
        }
    }

    let Some(fp) = signing_fp else {
        return Err(AptAnchorError::MalformedArtifact(
            "anchor directory contains neither InRelease/Release+Release.gpg nor signed v_pkg.json"
                .into(),
        ));
    };

    Ok(VerifiedAptAnchor {
        signing_key_fingerprint: fp,
        release_files_verified,
        packages_indexed,
        debs_verified,
        missing_release_files,
        missing_debs,
        missing_artifacts,
        unsupported_deb_compressions,
        incomplete_anchor,
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING,
    };
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn encode_mpi(bytes: &[u8]) -> Vec<u8> {
        let stripped = if let Some(nz) = bytes.iter().position(|&b| b != 0) {
            bytes.get(nz..).unwrap_or_default()
        } else {
            &[0u8]
        };
        let first = stripped.first().copied().unwrap_or(0);
        let leading_zeros = first.leading_zeros() as usize;
        let bits = stripped.len().saturating_mul(8).saturating_sub(leading_zeros);
        let mut out = Vec::with_capacity(2 + stripped.len());
        out.extend_from_slice(&(bits as u16).to_be_bytes());
        out.extend_from_slice(stripped);
        out
    }

    fn encode_new_packet(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0xC0 | (tag & 0x3F));
        if body.len() < 192 {
            out.push(body.len() as u8);
        } else if body.len() <= 8383 {
            let adj = body.len() - 192;
            out.push(((adj >> 8) as u8) + 192);
            out.push((adj & 0xFF) as u8);
        } else {
            out.push(255);
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn armor_block(kind: &str, raw: &[u8]) -> String {
        let b64 = BASE64_STD.encode(raw);
        let crc = crc24_openpgp(raw);
        let crc_bytes = [
            ((crc >> 16) & 0xFF) as u8,
            ((crc >> 8) & 0xFF) as u8,
            (crc & 0xFF) as u8,
        ];
        let crc_b64 = BASE64_STD.encode(crc_bytes);
        format!("-----BEGIN {kind}-----\n\n{b64}\n={crc_b64}\n-----END {kind}-----\n")
    }

    fn build_ed25519_pubkey_pkt(pk: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(4); // v4
        body.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        body.push(22); // EdDSA
        body.push(OID_ED25519.len() as u8);
        body.extend_from_slice(OID_ED25519);
        let mut q = Vec::with_capacity(33);
        q.push(0x40);
        q.extend_from_slice(pk);
        body.extend_from_slice(&encode_mpi(&q));
        encode_new_packet(6, &body)
    }

    fn sign_openpgp_ed25519(kp: &Ed25519KeyPair, data: &[u8], sig_type: u8, fp: &[u8; 20]) -> Vec<u8> {
        let mut hashed_sub = Vec::new();
        // Subpacket 33: IssuerFingerprint (len=22, type=33, ver=4, fp[20])
        hashed_sub.push(22);
        hashed_sub.push(33);
        hashed_sub.push(4);
        hashed_sub.extend_from_slice(fp);

        let mut header_and_hashed = vec![4, sig_type, 22, 8]; // v4, sig_type, EdDSA, SHA-256
        header_and_hashed.extend_from_slice(&(hashed_sub.len() as u16).to_be_bytes());
        header_and_hashed.extend_from_slice(&hashed_sub);

        let doc_bytes = if sig_type == 0x01 {
            canonicalize_text_document(data)
        } else {
            data.to_vec()
        };
        let mut payload = Vec::new();
        payload.extend_from_slice(&doc_bytes);
        payload.extend_from_slice(&header_and_hashed);
        payload.push(0x04);
        payload.push(0xFF);
        payload.extend_from_slice(&(header_and_hashed.len() as u32).to_be_bytes());

        let digest = Sha256::digest(&payload);
        let sig = kp.sign(&digest);
        let sb = sig.as_ref();

        let mut body = header_and_hashed;
        body.extend_from_slice(&0u16.to_be_bytes()); // unhashed len
        body.extend_from_slice(digest.get(0..2).unwrap_or_default());
        body.extend_from_slice(&encode_mpi(sb.get(0..32).unwrap_or_default()));
        body.extend_from_slice(&encode_mpi(sb.get(32..64).unwrap_or_default()));
        encode_new_packet(2, &body)
    }

    fn build_ecdsa_p256_pubkey_pkt(uncompressed: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(4);
        body.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        body.push(19); // ECDSA
        body.push(OID_P256.len() as u8);
        body.extend_from_slice(OID_P256);
        body.extend_from_slice(&encode_mpi(uncompressed));
        encode_new_packet(6, &body)
    }

    fn sign_openpgp_ecdsa_p256(
        kp: &EcdsaKeyPair,
        rng: &SystemRandom,
        data: &[u8],
        sig_type: u8,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut header_and_hashed = vec![4, sig_type, 19, 8];
        header_and_hashed.extend_from_slice(&0u16.to_be_bytes());

        let doc_bytes = if sig_type == 0x01 {
            canonicalize_text_document(data)
        } else {
            data.to_vec()
        };
        let mut payload = Vec::new();
        payload.extend_from_slice(&doc_bytes);
        payload.extend_from_slice(&header_and_hashed);
        payload.push(0x04);
        payload.push(0xFF);
        payload.extend_from_slice(&(header_and_hashed.len() as u32).to_be_bytes());

        let digest = Sha256::digest(&payload);
        let sig = kp.sign(rng, &payload).map_err(|_| "ecdsa sign failed")?;
        let sb = sig.as_ref();

        let mut body = header_and_hashed;
        body.extend_from_slice(&0u16.to_be_bytes());
        body.extend_from_slice(digest.get(0..2).unwrap_or_default());
        body.extend_from_slice(&encode_mpi(sb.get(0..32).unwrap_or_default()));
        body.extend_from_slice(&encode_mpi(sb.get(32..64).unwrap_or_default()));
        Ok(encode_new_packet(2, &body))
    }

    fn build_synthetic_deb(md5sums_text: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        // USTAR tar with ./md5sums
        let mut tar = vec![0u8; 512];
        let name = b"./md5sums";
        if let Some(d) = tar.get_mut(..name.len()) {
            d.copy_from_slice(name);
        }
        let sz_oct = format!("{:011o}\0", md5sums_text.len());
        if let Some(d) = tar.get_mut(124..136) {
            d.copy_from_slice(sz_oct.as_bytes());
        }
        tar.extend_from_slice(md5sums_text.as_bytes());
        while !tar.len().is_multiple_of(512) {
            tar.push(0);
        }
        tar.extend_from_slice(&[0u8; 1024]);

        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&tar)?;
        let ctrl_gz = enc.finish()?;

        // POSIX ar archive
        let mut ar = b"!<arch>\n".to_vec();
        let hdr = format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "control.tar.gz", "0", "0", "0", "100644", ctrl_gz.len());
        ar.extend_from_slice(hdr.as_bytes());
        ar.extend_from_slice(&ctrl_gz);
        if (ctrl_gz.len() & 1) == 1 {
            ar.push(b'\n');
        }
        Ok(ar)
    }

    #[test]
    fn test_openpgp_ed25519_inrelease_packages_gz_deb_and_tamper_rejection(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "ed25519 gen")?;
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "ed25519 parse")?;
        let pub_pkt = build_ed25519_pubkey_pkt(kp.public_key().as_ref());
        let armored_key = armor_block("PGP PUBLIC KEY BLOCK", &pub_pkt);
        let keyring = parse_openpgp_keyring(armored_key.as_bytes())?;
        let fp = keyring.keys.first().ok_or("missing key")?.fingerprint;

        // Build synthetic .deb and Packages.gz
        let jq_md5 = "b".repeat(32);
        let deb = build_synthetic_deb(&format!("{jq_md5}  usr/bin/jq\n"))?;
        let deb_sha = hex::encode(Sha256::digest(&deb));

        let pkg_index = format!(
            "Package: jq\nVersion: 1.7-1\nArchitecture: amd64\nFilename: pool/main/j/jq/jq_1.7_amd64.deb\nSize: {}\nSHA256: {deb_sha}\n\n",
            deb.len()
        );
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(pkg_index.as_bytes())?;
        let pkg_gz = gz.finish()?;
        let pkg_gz_sha = hex::encode(Sha256::digest(&pkg_gz));

        let release_body = format!(
            "Origin: Debian\nSuite: stable\nSHA256:\n {pkg_gz_sha} {} main/binary-amd64/Packages.gz",
            pkg_gz.len()
        );
        let sig_pkt = sign_openpgp_ed25519(&kp, release_body.as_bytes(), 0x01, &fp);
        let sig_armor = armor_block("PGP SIGNATURE", &sig_pkt);
        let inrelease = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{release_body}\n{sig_armor}"
        );

        let td = tempfile::tempdir()?;
        std::fs::create_dir_all(td.path().join("main/binary-amd64"))?;
        std::fs::create_dir_all(td.path().join("pool/main/j/jq"))?;
        std::fs::write(td.path().join("InRelease"), &inrelease)?;
        std::fs::write(td.path().join("main/binary-amd64/Packages.gz"), &pkg_gz)?;
        std::fs::write(td.path().join("pool/main/j/jq/jq_1.7_amd64.deb"), &deb)?;

        let anchor = verify_apt_anchor_dir(td.path(), armored_key.as_bytes())?;
        assert_eq!(anchor.signing_key_fingerprint, hex::encode(fp));
        assert_eq!(anchor.release_files_verified, 1);
        assert_eq!(anchor.packages_indexed, 1);
        assert_eq!(anchor.debs_verified, 1);
        let rec = anchor.files.get("/usr/bin/jq").ok_or("missing /usr/bin/jq")?;
        assert_eq!(rec.pkg, "jq");
        assert_eq!(rec.md5.as_deref(), Some(jq_md5.as_str()));

        // Tamper .deb byte -> MUST fail closed with DigestMismatch!
        let mut bad_deb = deb;
        if let Some(b) = bad_deb.last_mut() {
            *b ^= 0xFF;
        }
        std::fs::write(td.path().join("pool/main/j/jq/jq_1.7_amd64.deb"), &bad_deb)?;
        assert!(matches!(
            verify_apt_anchor_dir(td.path(), armored_key.as_bytes()),
            Err(AptAnchorError::DigestMismatch { .. })
        ));

        // Tamper InRelease text -> MUST fail closed with SignatureInvalid!
        let tampered_inrel = inrelease.replace("Suite: stable", "Suite: evil");
        std::fs::write(td.path().join("InRelease"), tampered_inrel)?;
        assert!(matches!(
            verify_apt_anchor_dir(td.path(), armored_key.as_bytes()),
            Err(AptAnchorError::SignatureInvalid(_))
        ));
        Ok(())
    }

    #[test]
    fn test_openpgp_ecdsa_p256_detached_v_pkg_and_gzip_bomb_guard(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "ecdsa gen")?;
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .map_err(|_| "ecdsa parse")?;
        let pub_pkt = build_ecdsa_p256_pubkey_pkt(kp.public_key().as_ref());
        let keyring = parse_openpgp_keyring(&pub_pkt)?;

        let manifest = br#"{"files":{"/usr/bin/sudo":{"pkg":"sudo","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}"#;
        let sig = sign_openpgp_ecdsa_p256(&kp, &rng, manifest, 0x00)?;
        let (_fp, map) = verify_signed_v_pkg_manifest(manifest, &sig, &keyring)?;
        assert_eq!(map.get("/usr/bin/sudo").map(|r| r.pkg.as_str()), Some("sudo"));

        // Verify wrong key rejects signature
        let pkcs8_other = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "ecdsa gen 2")?;
        let kp_other =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_other.as_ref())
                .map_err(|_| "ecdsa parse 2")?;
        let other_kr = parse_openpgp_keyring(&build_ecdsa_p256_pubkey_pkt(kp_other.public_key().as_ref()))?;
        assert!(verify_signed_v_pkg_manifest(manifest, &sig, &other_kr).is_err());

        // Gzip bomb ratio guard (compress 256 KiB of zeros -> ~300 bytes -> ratio > 500x)
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(&vec![0u8; 256 * 1024])?;
        let bomb = gz.finish()?;
        assert!(matches!(
            bounded_gzip_decompress(&bomb, 1024 * 1024, 20),
            Err(AptAnchorError::DecompressionBomb(_))
        ));
        Ok(())
    }

    fn read_der_tlv<'a>(buf: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
        let tag = buf.get(*pos).copied()?;
        *pos = pos.saturating_add(1);
        let b0 = buf.get(*pos).copied()?;
        *pos = pos.saturating_add(1);
        let len = if b0 < 0x80 {
            usize::from(b0)
        } else {
            let nbytes = usize::from(b0 & 0x7F);
            let mut l = 0usize;
            for _ in 0..nbytes {
                l = (l << 8) | usize::from(buf.get(*pos).copied()?);
                *pos = pos.saturating_add(1);
            }
            l
        };
        let end = pos.checked_add(len)?;
        let val = buf.get(*pos..end)?;
        *pos = end;
        Some((tag, val))
    }

    #[test]
    fn test_openpgp_rsa2048_detached_release_gpg() -> Result<(), Box<dyn std::error::Error>> {
        use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
        use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
        use aws_lc_rs::signature::{RsaKeyPair, RSA_PKCS1_SHA256};

        let rng = SystemRandom::new();
        let priv_key = PrivateDecryptingKey::generate(KeySize::Rsa2048).map_err(|_| "rsa gen")?;
        let pkcs8: Pkcs8V1Der<'_> = priv_key.as_der().map_err(|_| "rsa pkcs8")?;
        let kp = RsaKeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "rsa kp")?;
        let pkcs1_der = kp.public_key().as_ref();
        let mut p = 0usize;
        let (_seq_tag, seq_body) = read_der_tlv(pkcs1_der, &mut p).ok_or("rsa seq")?;
        let mut sp = 0usize;
        let (_n_tag, n_raw) = read_der_tlv(seq_body, &mut sp).ok_or("rsa n")?;
        let (_e_tag, e_raw) = read_der_tlv(seq_body, &mut sp).ok_or("rsa e")?;
        let n = n_raw.strip_prefix(&[0u8]).unwrap_or(n_raw);
        let e = e_raw.strip_prefix(&[0u8]).unwrap_or(e_raw);

        let mut pk_body = Vec::new();
        pk_body.push(4);
        pk_body.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        pk_body.push(1); // RSA Encrypt or Sign
        pk_body.extend_from_slice(&encode_mpi(n));
        pk_body.extend_from_slice(&encode_mpi(e));
        let keyring = parse_openpgp_keyring(&encode_new_packet(6, &pk_body))?;

        let release = b"Origin: Ubuntu\nSuite: noble\nSHA256:\n";
        let mut hh = vec![4, 0x00, 1, 8]; // v4, binary doc, RSA, SHA-256
        hh.extend_from_slice(&0u16.to_be_bytes());

        let mut payload = release.to_vec();
        payload.extend_from_slice(&hh);
        payload.push(0x04);
        payload.push(0xFF);
        payload.extend_from_slice(&(hh.len() as u32).to_be_bytes());
        let digest = Sha256::digest(&payload);

        let mut sig_out = vec![0u8; kp.public_modulus_len()];
        kp.sign(&RSA_PKCS1_SHA256, &rng, &payload, &mut sig_out)
            .map_err(|_| "rsa sign")?;

        let mut sig_body = hh;
        sig_body.extend_from_slice(&0u16.to_be_bytes());
        sig_body.extend_from_slice(digest.get(0..2).unwrap_or_default());
        sig_body.extend_from_slice(&encode_mpi(&sig_out));
        let sig_pkt = encode_new_packet(2, &sig_body);

        let fp = verify_detached_signature(release, &sig_pkt, &keyring)?;
        assert_eq!(fp.len(), 40);
        Ok(())
    }

    fn build_ed25519_key_body(pk: &[u8], creation_time: u32) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(4);
        body.extend_from_slice(&creation_time.to_be_bytes());
        body.push(22); // EdDSA
        body.push(OID_ED25519.len() as u8);
        body.extend_from_slice(OID_ED25519);
        let mut q = Vec::with_capacity(33);
        q.push(0x40);
        q.extend_from_slice(pk);
        body.extend_from_slice(&encode_mpi(&q));
        body
    }

    fn sign_ed25519_raw_prefix(
        kp: &Ed25519KeyPair,
        prefix: &[u8],
        sig_type: u8,
        hashed_sub: &[u8],
        unhashed_sub: &[u8],
    ) -> Vec<u8> {
        let mut hh = vec![4, sig_type, 22, 8];
        hh.extend_from_slice(&(hashed_sub.len() as u16).to_be_bytes());
        hh.extend_from_slice(hashed_sub);

        let mut payload = Vec::with_capacity(prefix.len() + hh.len() + 6);
        payload.extend_from_slice(prefix);
        payload.extend_from_slice(&hh);
        payload.push(0x04);
        payload.push(0xFF);
        payload.extend_from_slice(&(hh.len() as u32).to_be_bytes());

        let digest = Sha256::digest(&payload);
        let sig = kp.sign(&digest);
        let sb = sig.as_ref();

        let mut body = hh;
        body.extend_from_slice(&(unhashed_sub.len() as u16).to_be_bytes());
        body.extend_from_slice(unhashed_sub);
        body.extend_from_slice(digest.get(0..2).unwrap_or_default());
        body.extend_from_slice(&encode_mpi(sb.get(0..32).unwrap_or_default()));
        body.extend_from_slice(&encode_mpi(sb.get(32..64).unwrap_or_default()));
        encode_new_packet(2, &body)
    }

    #[test]
    fn test_unhashed_subpacket_33_cannot_overwrite_hashed_issuer_or_dos(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "ed25519 gen")?;
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "ed25519 parse")?;
        let pub_pkt = build_ed25519_pubkey_pkt(kp.public_key().as_ref());
        let keyring = parse_openpgp_keyring(&pub_pkt)?;
        let fp = keyring.keys.first().ok_or("missing key")?.fingerprint;

        let doc = b"Origin: Debian\nSuite: stable\n";
        let mut hashed_sp = vec![22, 33, 4];
        hashed_sp.extend_from_slice(&fp);
        let mut bogus_unhashed_sp = vec![22, 33, 4];
        bogus_unhashed_sp.extend_from_slice(&[0xEEu8; 20]);

        // 1. Hashed issuer fp MUST NOT be overwritten by bogus unhashed subpacket 33
        let sig_with_both =
            sign_ed25519_raw_prefix(&kp, doc, 0x00, &hashed_sp, &bogus_unhashed_sp);
        let verified_fp = verify_detached_signature(doc, &sig_with_both, &keyring)?;
        assert_eq!(verified_fp, hex::encode(fp));

        // 2. Even if hashed area had NO issuer subpacket and attacker injected bogus unhashed fp,
        //    verifier falls back to pinned keyring keys and succeeds cleanly
        let sig_unhashed_only = sign_ed25519_raw_prefix(&kp, doc, 0x00, &[], &bogus_unhashed_sp);
        let verified_fp2 = verify_detached_signature(doc, &sig_unhashed_only, &keyring)?;
        assert_eq!(verified_fp2, hex::encode(fp));
        Ok(())
    }

    #[test]
    fn test_rejects_invalid_sig_type_and_unbound_revoked_expired_subkeys(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let p_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "gen p")?;
        let p_kp = Ed25519KeyPair::from_pkcs8(p_pkcs8.as_ref()).map_err(|_| "parse p")?;
        let s_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "gen s")?;
        let s_kp = Ed25519KeyPair::from_pkcs8(s_pkcs8.as_ref()).map_err(|_| "parse s")?;

        let creation = 1_700_000_000u32;
        let p_body = build_ed25519_key_body(p_kp.public_key().as_ref(), creation);
        let s_body = build_ed25519_key_body(s_kp.public_key().as_ref(), creation);
        let p_pkt = encode_new_packet(6, &p_body);
        let s_pkt = encode_new_packet(14, &s_body);

        let p_kr = parse_openpgp_keyring(&p_pkt)?;
        let p_fp = p_kr.keys.first().ok_or("missing primary")?.fingerprint;
        let doc = b"Origin: Debian\n";

        // 1. Reject non-document sig_type (0x13 positive certification, 0x20 revocation)
        let bad_cert_sig = sign_ed25519_raw_prefix(&p_kp, doc, 0x13, &[], &[]);
        assert!(verify_detached_signature(doc, &bad_cert_sig, &p_kr).is_err());
        let bad_rev_sig = sign_ed25519_raw_prefix(&p_kp, doc, 0x20, &[], &[]);
        assert!(verify_detached_signature(doc, &bad_rev_sig, &p_kr).is_err());

        // 2. Unbound Tag 14 subkey MUST NOT be accepted into keyring
        let mut unbound_kr_raw = p_pkt.clone();
        unbound_kr_raw.extend_from_slice(&s_pkt);
        let unbound_kr = parse_openpgp_keyring(&unbound_kr_raw)?;
        assert_eq!(unbound_kr.keys.len(), 1, "unbound subkey must be rejected");
        assert_eq!(unbound_kr.keys.first().map(|k| k.fingerprint), Some(p_fp));

        // 3. Properly 0x18-bound subkey with Sign Data flag (0x02) IS accepted and verifies signatures
        let mut bind_prefix = encode_key_hash_input(&p_body)?;
        bind_prefix.extend_from_slice(&encode_key_hash_input(&s_body)?);
        let sign_flags_sp = [2u8, 27, 0x02]; // subpacket 27: Sign Data
        let valid_bind_sig = sign_ed25519_raw_prefix(&p_kp, &bind_prefix, 0x18, &sign_flags_sp, &[]);
        let mut bound_kr_raw = p_pkt.clone();
        bound_kr_raw.extend_from_slice(&s_pkt);
        bound_kr_raw.extend_from_slice(&valid_bind_sig);
        let bound_kr = parse_openpgp_keyring(&bound_kr_raw)?;
        assert_eq!(bound_kr.keys.len(), 2, "validly 0x18-bound signing subkey must be accepted");
        let sub_fp = bound_kr.keys.get(1).ok_or("missing subkey")?.fingerprint;
        let sub_doc_sig = sign_openpgp_ed25519(&s_kp, doc, 0x00, &sub_fp);
        assert_eq!(verify_detached_signature(doc, &sub_doc_sig, &bound_kr)?, hex::encode(sub_fp));

        // 4. 0x18-bound subkey with encryption-only key flags (0x0C, lacking 0x02) is rejected for signing
        let enc_flags_sp = [2u8, 27, 0x0C];
        let enc_bind_sig = sign_ed25519_raw_prefix(&p_kp, &bind_prefix, 0x18, &enc_flags_sp, &[]);
        let mut enc_kr_raw = p_pkt.clone();
        enc_kr_raw.extend_from_slice(&s_pkt);
        enc_kr_raw.extend_from_slice(&enc_bind_sig);
        let enc_kr = parse_openpgp_keyring(&enc_kr_raw)?;
        assert_eq!(enc_kr.keys.len(), 1, "encryption-only subkey must not be accepted for signing");

        // 5. 0x28 subkey revocation removes subkey while keeping primary
        let sub_rev_sig = sign_ed25519_raw_prefix(&p_kp, &bind_prefix, 0x28, &[], &[]);
        let mut sub_rev_kr_raw = bound_kr_raw.clone();
        sub_rev_kr_raw.extend_from_slice(&sub_rev_sig);
        let sub_rev_kr = parse_openpgp_keyring(&sub_rev_kr_raw)?;
        assert_eq!(sub_rev_kr.keys.len(), 1, "revoked subkey must be rejected");

        // 6. 0x20 primary key revocation rejects primary AND all its subkeys -> EmptyKeyring
        let pri_rev_prefix = encode_key_hash_input(&p_body)?;
        let pri_rev_sig = sign_ed25519_raw_prefix(&p_kp, &pri_rev_prefix, 0x20, &[], &[]);
        let mut pri_rev_kr_raw = bound_kr_raw;
        pri_rev_kr_raw.extend_from_slice(&pri_rev_sig);
        assert!(matches!(
            parse_openpgp_keyring(&pri_rev_kr_raw),
            Err(AptAnchorError::EmptyKeyring)
        ));

        // 7. Expired subkey (subpacket 9 key expiration = 3600s after creation) is rejected
        let mut exp_sp = vec![2u8, 27, 0x02, 5, 9];
        exp_sp.extend_from_slice(&3600u32.to_be_bytes());
        let exp_bind_sig = sign_ed25519_raw_prefix(&p_kp, &bind_prefix, 0x18, &exp_sp, &[]);
        let mut exp_kr_raw = p_pkt;
        exp_kr_raw.extend_from_slice(&s_pkt);
        exp_kr_raw.extend_from_slice(&exp_bind_sig);
        let exp_kr = parse_openpgp_keyring_at(&exp_kr_raw, Some(u64::from(creation) + 7200))?;
        assert_eq!(exp_kr.keys.len(), 1, "expired subkey must be rejected");
        Ok(())
    }

    #[test]
    fn test_stripped_anchor_incomplete_accounting_and_zst_fail_closed(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "ed25519 gen")?;
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "ed25519 parse")?;
        let pub_pkt = build_ed25519_pubkey_pkt(kp.public_key().as_ref());
        let keyring = parse_openpgp_keyring(&pub_pkt)?;
        let fp = keyring.keys.first().ok_or("missing key")?.fingerprint;

        // Build synthetic .deb with control.tar.zst (unsupported compression -> fail closed)
        let zst_payload = b"\x28\xb5\x2f\xfd\x00dummy-zst";
        let mut zst_deb = b"!<arch>\n".to_vec();
        let hdr = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            "control.tar.zst",
            "0",
            "0",
            "0",
            "100644",
            zst_payload.len()
        );
        zst_deb.extend_from_slice(hdr.as_bytes());
        zst_deb.extend_from_slice(zst_payload);
        if (zst_payload.len() & 1) == 1 {
            zst_deb.push(b'\n');
        }
        assert!(matches!(
            extract_deb_md5sums(&zst_deb, None),
            Err(AptAnchorError::UnsupportedCompression(ref c)) if c == "control.tar.zst"
        ));

        let zst_sha = hex::encode(Sha256::digest(&zst_deb));
        let missing_sha = "a".repeat(64);
        let pkg_index = format!(
            "Package: zstpkg\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/main/z/zstpkg.deb\nSize: {}\nSHA256: {zst_sha}\n\n\
             Package: stripped\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/main/s/stripped.deb\nSize: 100\nSHA256: {missing_sha}\n\n",
            zst_deb.len()
        );
        let pkg_sha = hex::encode(Sha256::digest(pkg_index.as_bytes()));
        let missing_idx_sha = "b".repeat(64);
        let release_body = format!(
            "Origin: Ubuntu\nSuite: noble\nSHA256:\n {pkg_sha} {} main/binary-amd64/Packages\n {missing_idx_sha} 123 main/binary-amd64/Packages.gz",
            pkg_index.len()
        );
        let sig_pkt = sign_openpgp_ed25519(&kp, release_body.as_bytes(), 0x01, &fp);
        let sig_armor = armor_block("PGP SIGNATURE", &sig_pkt);
        let inrelease = format!(
            "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{release_body}\n{sig_armor}"
        );

        let td = tempfile::tempdir()?;
        std::fs::create_dir_all(td.path().join("main/binary-amd64"))?;
        std::fs::create_dir_all(td.path().join("pool/main/z"))?;
        std::fs::write(td.path().join("InRelease"), &inrelease)?;
        std::fs::write(td.path().join("main/binary-amd64/Packages"), &pkg_index)?;
        std::fs::write(td.path().join("pool/main/z/zstpkg.deb"), &zst_deb)?;

        let anchor = verify_apt_anchor_dir(td.path(), &pub_pkt)?;
        assert!(anchor.incomplete_anchor, "stripped/zst anchor MUST report incomplete_anchor=true");
        assert_eq!(anchor.missing_release_files, 1);
        assert_eq!(anchor.missing_debs, 1);
        assert!(anchor
            .missing_artifacts
            .contains(&"main/binary-amd64/Packages.gz".to_string()));
        assert!(anchor
            .missing_artifacts
            .contains(&"pool/main/s/stripped.deb".to_string()));
        assert!(anchor
            .unsupported_deb_compressions
            .contains(&"pool/main/z/zstpkg.deb:control.tar.zst".to_string()));
        Ok(())
    }

    #[test]
    fn rc17_unhashed_subpacket_33_cannot_shadow_hashed_subpacket_16() -> Result<(), Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "ed25519 gen")?;
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "ed25519 parse")?;
        let pub_pkt = build_ed25519_pubkey_pkt(kp.public_key().as_ref());
        let kr = parse_openpgp_keyring(&pub_pkt)?;
        let key = kr.keys.first().ok_or("missing key")?;
        // Hashed subpacket 16 (KeyID) ONLY + bogus unhashed subpacket 33 ([0xEE; 20]).
        let mut hashed = vec![5u8, 2];
        hashed.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        hashed.extend_from_slice(&[9u8, 16]);
        hashed.extend_from_slice(&key.key_id);
        let mut unhashed = vec![22u8, 33, 4];
        unhashed.extend_from_slice(&[0xEEu8; 20]);

        let data = b"Origin: Debian\nSuite: bookworm\n";
        let sig_pkt = sign_ed25519_raw_prefix(&kp, data, 0x00, &hashed, &unhashed);
        let verified_fp = verify_detached_signature(data, &sig_pkt, &kr)?;
        assert_eq!(verified_fp, hex::encode(key.fingerprint));
        Ok(())
    }
}
