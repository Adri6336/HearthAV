// SPDX-License-Identifier: GPL-2.0-only
//! TCG TPM 2.0 wire-protocol command builders & response parsers for [`HardwareTpmClient`].

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use super::session::{
    aes_128_cfb128_decrypt, compute_tpm_name, create_srk_salt, parse_tpmt_public, TpmAuthSession,
    TpmPublicInfo,
};
use super::{
    push_be_u16, push_be_u32, push_tpm2b, read_be_u16, read_be_u32, read_be_u64, read_tpm2b,
    HardwareTpmClient, TPMA_SESSION_CONTINUE_SESSION, TPMA_SESSION_ENCRYPT, TPM_ALG_AES, TPM_ALG_CFB, TPM_ALG_ECDSA, TPM_ALG_NULL, TPM_ALG_RSAPSS, TPM_ALG_RSASSA,
    TPM_ALG_SHA256, TPM_ALG_SHA384, TPM_CC_FLUSH_CONTEXT, TPM_CC_GET_RANDOM, TPM_CC_LOAD_EXTERNAL,
    TPM_CC_NV_INCREMENT, TPM_CC_NV_READ, TPM_CC_NV_READ_PUBLIC, TPM_CC_PCR_EXTEND, TPM_CC_PCR_READ,
    TPM_CC_POLICY_AUTHORIZE, TPM_CC_POLICY_GET_DIGEST, TPM_CC_POLICY_NV, TPM_CC_POLICY_PCR,
    TPM_CC_QUOTE, TPM_CC_READ_PUBLIC, TPM_CC_START_AUTH_SESSION, TPM_CC_UNSEAL,
    TPM_CC_VERIFY_SIGNATURE, TPM_EO_EQ, TPM_EO_UNSIGNED_GE, TPM_EO_UNSIGNED_LE, TPM_RC_SUCCESS,
    TPM_RH_NULL, TPM_RS_PW, TPM_ST_NO_SESSIONS, TPM_ST_SESSIONS, TPM_ST_VERIFIED,
};
use crate::tpm2::{csprng_32, ct_eq};
use crate::types::{
    Digest32, PolicyNvOp, TpmError, PCR_COUNT, TPM2_GENERATED_VALUE, TPM2_ST_ATTEST_QUOTE,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use zeroize::Zeroizing;

/// Parsed `TPM2_NV_ReadPublic` metadata and verified `TPM2B_NAME`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvPublicInfo {
    pub nv_index: u32,
    pub name_alg: u16,
    pub attributes: u32,
    pub auth_policy: Vec<u8>,
    pub data_size: u16,
    pub computed_name: Vec<u8>,
}

/// Verified signature ticket (`TPMT_TK_VERIFIED`) returned by `TPM2_VerifySignature`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmtTkVerified {
    pub tag: u16,
    pub hierarchy: u32,
    pub digest: Vec<u8>,
}

/// TPM 2.0 `TPMT_SIGNATURE` variants supported for `TPM2_VerifySignature` and `TPM2_Quote`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TpmSignature {
    /// RSASSA-PKCS1-v1_5 with SHA-256 (`TPM_ALG_RSASSA = 0x0014`).
    RsaSsaSha256(Vec<u8>),
    /// RSASSA-PSS with SHA-256 (`TPM_ALG_RSAPSS = 0x0016`).
    RsaPssSha256(Vec<u8>),
    /// ECDSA NIST P-256 with SHA-256 (`TPM_ALG_ECDSA = 0x0018`, `(r, s)` 32B each).
    EcdsaP256Sha256 { r: Vec<u8>, s: Vec<u8> },
    /// ECDSA NIST P-384 with SHA-384 (`TPM_ALG_ECDSA = 0x0018`, `(r, s)` 48B each).
    EcdsaP384Sha384 { r: Vec<u8>, s: Vec<u8> },
}

impl TpmSignature {
    /// Marshal into TCG `TPMT_SIGNATURE` wire bytes.
    pub fn marshal(&self, out: &mut Vec<u8>) -> Result<(), TpmError> {
        match self {
            Self::RsaSsaSha256(sig) => {
                push_be_u16(out, TPM_ALG_RSASSA);
                push_be_u16(out, TPM_ALG_SHA256);
                push_tpm2b(out, sig)
            }
            Self::RsaPssSha256(sig) => {
                push_be_u16(out, TPM_ALG_RSAPSS);
                push_be_u16(out, TPM_ALG_SHA256);
                push_tpm2b(out, sig)
            }
            Self::EcdsaP256Sha256 { r, s } => {
                push_be_u16(out, TPM_ALG_ECDSA);
                push_be_u16(out, TPM_ALG_SHA256);
                push_tpm2b(out, r)?;
                push_tpm2b(out, s)
            }
            Self::EcdsaP384Sha384 { r, s } => {
                push_be_u16(out, TPM_ALG_ECDSA);
                push_be_u16(out, TPM_ALG_SHA384);
                push_tpm2b(out, r)?;
                push_tpm2b(out, s)
            }
        }
    }

    /// Parse a TCG `TPMT_SIGNATURE` from `buf` advancing `*off`.
    pub fn parse(buf: &[u8], off: &mut usize) -> Result<Self, TpmError> {
        let sig_alg = read_be_u16(buf, *off)?;
        *off = off.saturating_add(2);
        let hash_alg = read_be_u16(buf, *off)?;
        *off = off.saturating_add(2);
        match (sig_alg, hash_alg) {
            (TPM_ALG_RSASSA, TPM_ALG_SHA256) => {
                let sig = read_tpm2b(buf, off)?.to_vec();
                Ok(Self::RsaSsaSha256(sig))
            }
            (TPM_ALG_RSAPSS, TPM_ALG_SHA256) => {
                let sig = read_tpm2b(buf, off)?.to_vec();
                Ok(Self::RsaPssSha256(sig))
            }
            (TPM_ALG_ECDSA, TPM_ALG_SHA256) => {
                let r = read_tpm2b(buf, off)?.to_vec();
                let s = read_tpm2b(buf, off)?.to_vec();
                Ok(Self::EcdsaP256Sha256 { r, s })
            }
            (TPM_ALG_ECDSA, TPM_ALG_SHA384) => {
                let r = read_tpm2b(buf, off)?.to_vec();
                let s = read_tpm2b(buf, off)?.to_vec();
                Ok(Self::EcdsaP384Sha384 { r, s })
            }
            _ => Err(TpmError::HardwareProtocol(format!(
                "unsupported TPMT_SIGNATURE (alg=0x{sig_alg:04x}, hash=0x{hash_alg:04x})"
            ))),
        }
    }
}

/// Binary `TPMS_CLOCK_INFO` extracted from `TPMS_ATTEST`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TpmClockInfo {
    pub clock: u64,
    pub reset_count: u32,
    pub restart_count: u32,
    pub safe: bool,
}

/// Parsed binary `TPMS_ATTEST` structure (`TPM_ST_ATTEST_QUOTE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedTpmsAttest {
    pub magic: u32,
    pub attest_type: u16,
    pub qualified_signer: Vec<u8>,
    pub extra_data: Vec<u8>,
    pub clock_info: TpmClockInfo,
    pub firmware_version: u64,
    pub pcr_indices: Vec<u8>,
    pub pcr_digest: Digest32,
}

/// Raw output from `TPM2_Quote`: serialized `TPMS_ATTEST` bytes + `TPMT_SIGNATURE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTpmQuote {
    pub quoted_bytes: Vec<u8>,
    pub parsed: ParsedTpmsAttest,
    pub signature: TpmSignature,
}

/// Parse a binary TCG `TPMS_ATTEST` buffer (`TPM_GENERATED_VALUE = 0xFF544347`, `TPM_ST_ATTEST_QUOTE = 0x8018`).
pub fn parse_tpms_attest(raw: &[u8]) -> Result<ParsedTpmsAttest, TpmError> {
    let magic = read_be_u32(raw, 0)?;
    if magic != TPM2_GENERATED_VALUE {
        return Err(TpmError::HardwareProtocol(format!(
            "invalid TPMS_ATTEST magic 0x{magic:08x} (expected 0x{TPM2_GENERATED_VALUE:08x})"
        )));
    }
    let attest_type = read_be_u16(raw, 4)?;
    if attest_type != TPM2_ST_ATTEST_QUOTE {
        return Err(TpmError::HardwareProtocol(format!(
            "invalid TPMS_ATTEST type 0x{attest_type:04x} (expected TPM_ST_ATTEST_QUOTE 0x{TPM2_ST_ATTEST_QUOTE:04x})"
        )));
    }
    let mut off = 6usize;
    let qualified_signer = read_tpm2b(raw, &mut off)?.to_vec();
    let extra_data = read_tpm2b(raw, &mut off)?.to_vec();
    let clock = read_be_u64(raw, off)?;
    off = off.saturating_add(8);
    let reset_count = read_be_u32(raw, off)?;
    off = off.saturating_add(4);
    let restart_count = read_be_u32(raw, off)?;
    off = off.saturating_add(4);
    let safe_byte = *raw.get(off).ok_or_else(|| {
        TpmError::HardwareProtocol("truncated TPMS_CLOCK_INFO.safe".to_string())
    })?;
    off = off.saturating_add(1);
    let firmware_version = read_be_u64(raw, off)?;
    off = off.saturating_add(8);

    // TPMS_QUOTE_INFO: TPML_PCR_SELECTION + TPM2B_DIGEST pcrDigest
    let sel_count = read_be_u32(raw, off)? as usize;
    if sel_count != 1 {
        return Err(TpmError::HardwareProtocol(
            "TPMS_QUOTE_INFO must contain exactly one SHA-256 PCR selection".to_string(),
        ));
    }
    off = off.saturating_add(4);
    let mut pcr_indices = Vec::new();
    for _ in 0..sel_count {
        let alg = read_be_u16(raw, off)?;
        let sz = usize::from(*raw.get(off.saturating_add(2)).ok_or_else(|| {
            TpmError::HardwareProtocol("truncated TPMS_QUOTE_INFO PCR selection".to_string())
        })?);
        if alg != TPM_ALG_SHA256 || sz != 3 {
            return Err(TpmError::HardwareProtocol(
                "TPMS_QUOTE_INFO must use SHA-256 with 3-byte PCR bitmap".to_string(),
            ));
        }
        let sel_bytes = raw
            .get(off.saturating_add(3)..off.saturating_add(3 + sz))
            .ok_or_else(|| {
                TpmError::HardwareProtocol("truncated TPMS_QUOTE_INFO bitmap".to_string())
            })?;
        for (b_idx, &byte) in sel_bytes.iter().enumerate() {
            for bit in 0..8usize {
                if (byte & (1u8 << bit)) != 0 {
                    if let Ok(pcr_id) = u8::try_from(b_idx * 8 + bit) {
                        pcr_indices.push(pcr_id);
                    }
                }
            }
        }
        off = off.saturating_add(3 + sz);
    }

    let pcr_dig_slice = read_tpm2b(raw, &mut off)?;
    if pcr_dig_slice.len() != 32 {
        return Err(TpmError::HardwareProtocol(format!(
            "expected 32-byte SHA-256 pcrDigest in TPMS_ATTEST, got {}",
            pcr_dig_slice.len()
        )));
    }
    let mut pcr_digest = [0u8; 32];
    pcr_digest.copy_from_slice(pcr_dig_slice);

    if off != raw.len() {
        return Err(TpmError::HardwareProtocol(format!(
            "trailing bytes in TPMS_ATTEST ({off} != {})",
            raw.len()
        )));
    }

    Ok(ParsedTpmsAttest {
        magic,
        attest_type,
        qualified_signer,
        extra_data,
        clock_info: TpmClockInfo {
            clock,
            reset_count,
            restart_count,
            safe: safe_byte != 0,
        },
        firmware_version,
        pcr_indices,
        pcr_digest,
    })
}

fn build_pcr_bitmap(pcr_indices: &[u8]) -> Result<(Vec<u8>, [u8; 3]), TpmError> {
    let mut sorted: Vec<u8> = Vec::with_capacity(pcr_indices.len());
    let mut bitmap = [0u8; 3];
    for &idx in pcr_indices {
        if usize::from(idx) >= PCR_COUNT {
            return Err(TpmError::InvalidPcrIndex(idx));
        }
        if !sorted.contains(&idx) {
            sorted.push(idx);
        }
        let byte_idx = usize::from(idx / 8);
        let bit = idx % 8;
        if let Some(slot) = bitmap.get_mut(byte_idx) {
            *slot |= 1u8 << bit;
        }
    }
    sorted.sort_unstable();
    Ok((sorted, bitmap))
}

fn push_pw_auth(out: &mut Vec<u8>) {
    push_be_u32(out, 9);
    push_be_u32(out, TPM_RS_PW);
    push_be_u16(out, 0);
    out.push(0);
    push_be_u16(out, 0);
}

fn push_session_auth(
    out: &mut Vec<u8>,
    session: &TpmAuthSession,
    nonce_caller: &[u8],
    attrs: u8,
    hmac: &Digest32,
) -> Result<(), TpmError> {
    let mut area = Vec::with_capacity(4 + 2 + nonce_caller.len() + 1 + 2 + 32);
    push_be_u32(&mut area, session.handle);
    push_tpm2b(&mut area, nonce_caller)?;
    area.push(attrs);
    push_tpm2b(&mut area, hmac)?;
    let area_len = u32::try_from(area.len())
        .map_err(|_| TpmError::HardwareProtocol("auth area too large".to_string()))?;
    push_be_u32(out, area_len);
    out.extend_from_slice(&area);
    Ok(())
}

fn patch_cmd_len(cmd: &mut [u8]) -> Result<(), TpmError> {
    let total = u32::try_from(cmd.len())
        .map_err(|_| TpmError::HardwareProtocol("TPM command exceeds u32::MAX".to_string()))?;
    if let Some(slot) = cmd.get_mut(2..6) {
        slot.copy_from_slice(&total.to_be_bytes());
    }
    Ok(())
}

struct ParsedSessionResp<'a> {
    params: &'a [u8],
    nonce_tpm: &'a [u8],
    attrs: u8,
    hmac: &'a [u8],
}

fn parse_session_response_auth(
    resp: &[u8],
    handles_bytes: usize,
) -> Result<ParsedSessionResp<'_>, TpmError> {
    let param_len_off = 10usize.saturating_add(handles_bytes);
    let param_size = read_be_u32(resp, param_len_off)? as usize;
    let params_start = param_len_off.saturating_add(4);
    let params_end = params_start
        .checked_add(param_size)
        .ok_or_else(|| TpmError::HardwareProtocol("response paramSize overflow".to_string()))?;
    let params = resp.get(params_start..params_end).ok_or_else(|| {
        TpmError::HardwareProtocol("truncated TPM response parameters".to_string())
    })?;
    let mut auth_off = params_end;
    let resp_nonce_tpm = read_tpm2b(resp, &mut auth_off)?;
    let resp_attrs = *resp.get(auth_off).ok_or_else(|| {
        TpmError::HardwareProtocol("truncated response sessionAttributes".to_string())
    })?;
    auth_off = auth_off.saturating_add(1);
    let resp_hmac = read_tpm2b(resp, &mut auth_off)?;
    if auth_off != resp.len() {
        return Err(TpmError::HardwareProtocol(format!(
            "trailing bytes in session response auth area ({auth_off} != {})",
            resp.len()
        )));
    }
    Ok(ParsedSessionResp {
        params,
        nonce_tpm: resp_nonce_tpm,
        attrs: resp_attrs,
        hmac: resp_hmac,
    })
}

impl<T: Read + Write> HardwareTpmClient<T> {
    /// Execute `TPM2_GetRandom` for `num_bytes` (1..=32) hardware entropy bytes.
    pub fn get_random(&mut self, num_bytes: u16) -> Result<Vec<u8>, TpmError> {
        if num_bytes == 0 || num_bytes > 32 {
            return Err(TpmError::HardwareProtocol(format!(
                "invalid GetRandom length: {num_bytes}"
            )));
        }
        let mut cmd = Vec::with_capacity(12);
        push_be_u16(&mut cmd, TPM_ST_NO_SESSIONS);
        push_be_u32(&mut cmd, 12);
        push_be_u32(&mut cmd, TPM_CC_GET_RANDOM);
        push_be_u16(&mut cmd, num_bytes);

        let resp = self.transact(&cmd, TPM_ST_NO_SESSIONS)?;
        let out_len = usize::from(read_be_u16(&resp, 10)?);
        let req_len = usize::from(num_bytes);
        if out_len == 0 || out_len > req_len || 12usize.saturating_add(out_len) != resp.len() {
            return Err(TpmError::HardwareProtocol(format!(
                "invalid TPM2_GetRandom payload length {out_len} (requested {req_len}, resp={})",
                resp.len()
            )));
        }
        let payload = resp.get(12..12usize.saturating_add(out_len)).ok_or_else(|| {
            TpmError::HardwareProtocol("truncated TPM2_GetRandom payload".to_string())
        })?;
        Ok(payload.to_vec())
    }

    /// Execute `TPM2_PCR_Read` for the specified SHA-256 PCR indices (`0..24`).
    pub fn pcr_read_sha256(&mut self, pcr_indices: &[u8]) -> Result<BTreeMap<u8, [u8; 32]>, TpmError> {
        let (sorted, bitmap) = build_pcr_bitmap(pcr_indices)?;

        let mut cmd = Vec::with_capacity(20);
        push_be_u16(&mut cmd, TPM_ST_NO_SESSIONS);
        push_be_u32(&mut cmd, 20);
        push_be_u32(&mut cmd, TPM_CC_PCR_READ);
        push_be_u32(&mut cmd, 1);
        push_be_u16(&mut cmd, TPM_ALG_SHA256);
        cmd.push(3);
        cmd.extend_from_slice(&bitmap);

        let resp = self.transact(&cmd, TPM_ST_NO_SESSIONS)?;
        let mut off = 14usize;
        let sel_count = read_be_u32(&resp, off)? as usize;
        off = off.saturating_add(4);
        let mut returned_indices: Vec<u8> = Vec::new();
        for _ in 0..sel_count {
            let alg = read_be_u16(&resp, off)?;
            let sz = usize::from(*resp.get(off.saturating_add(2)).ok_or_else(|| {
                TpmError::HardwareProtocol("truncated TPMS_PCR_SELECTION".to_string())
            })?);
            let sel_bytes = resp
                .get(off.saturating_add(3)..off.saturating_add(3 + sz))
                .ok_or_else(|| {
                    TpmError::HardwareProtocol("truncated PCR selection bitmap".to_string())
                })?;
            if alg == TPM_ALG_SHA256 {
                for (b_idx, &byte) in sel_bytes.iter().enumerate() {
                    for bit in 0..8usize {
                        if (byte & (1u8 << bit)) != 0 {
                            if let Ok(pcr_id) = u8::try_from(b_idx * 8 + bit) {
                                returned_indices.push(pcr_id);
                            }
                        }
                    }
                }
            }
            off = off.saturating_add(3 + sz);
        }

        let digest_count = read_be_u32(&resp, off)? as usize;
        off = off.saturating_add(4);
        if digest_count != returned_indices.len() {
            return Err(TpmError::HardwareProtocol(format!(
                "PCR digest count mismatch: selection={} digests={digest_count}",
                returned_indices.len()
            )));
        }
        let mut out = BTreeMap::new();
        for pcr_id in returned_indices {
            let dlen = usize::from(read_be_u16(&resp, off)?);
            off = off.saturating_add(2);
            if dlen != 32 {
                return Err(TpmError::HardwareProtocol(format!(
                    "expected 32-byte SHA-256 PCR digest, got {dlen}"
                )));
            }
            let slice = resp
                .get(off..off + 32)
                .ok_or_else(|| TpmError::HardwareProtocol("truncated PCR digest".to_string()))?;
            let arr: [u8; 32] = slice.try_into().map_err(|_| {
                TpmError::HardwareProtocol("invalid PCR digest length".to_string())
            })?;
            out.insert(pcr_id, arr);
            off = off.saturating_add(32);
        }
        for &req_idx in &sorted {
            if !out.contains_key(&req_idx) {
                return Err(TpmError::HardwareProtocol(format!(
                    "TPM2_PCR_Read omitted requested SHA-256 PCR {req_idx}"
                )));
            }
        }
        if out.len() != sorted.len() {
            return Err(TpmError::HardwareProtocol(format!(
                "TPM2_PCR_Read returned {} PCRs, expected {}",
                out.len(),
                sorted.len()
            )));
        }
        Ok(out)
    }

    /// Execute `TPM2_PCR_Extend` on SHA-256 bank for `pcr_index` using empty `TPM_RS_PW` auth.
    pub fn pcr_extend_sha256(&mut self, pcr_index: u8, digest: &[u8; 32]) -> Result<(), TpmError> {
        if usize::from(pcr_index) >= PCR_COUNT {
            return Err(TpmError::InvalidPcrIndex(pcr_index));
        }
        let mut cmd = Vec::with_capacity(65);
        push_be_u16(&mut cmd, TPM_ST_SESSIONS);
        push_be_u32(&mut cmd, 65);
        push_be_u32(&mut cmd, TPM_CC_PCR_EXTEND);
        push_be_u32(&mut cmd, u32::from(pcr_index));
        push_pw_auth(&mut cmd);
        push_be_u32(&mut cmd, 1);
        push_be_u16(&mut cmd, TPM_ALG_SHA256);
        cmd.extend_from_slice(digest);

        let _resp = self.transact(&cmd, TPM_ST_SESSIONS)?;
        Ok(())
    }

    /// Execute `TPM2_NV_Read` for an 8-byte big-endian unsigned NV counter (e.g. `NV_MIN_VER_INDEX`).
    pub fn nv_read_u64(&mut self, nv_index: u32) -> Result<u64, TpmError> {
        let mut cmd = Vec::with_capacity(35);
        push_be_u16(&mut cmd, TPM_ST_SESSIONS);
        push_be_u32(&mut cmd, 35);
        push_be_u32(&mut cmd, TPM_CC_NV_READ);
        push_be_u32(&mut cmd, nv_index);
        push_be_u32(&mut cmd, nv_index);
        push_pw_auth(&mut cmd);
        push_be_u16(&mut cmd, 8);
        push_be_u16(&mut cmd, 0);

        let resp = self.transact(&cmd, TPM_ST_SESSIONS)?;
        let dlen = usize::from(read_be_u16(&resp, 14)?);
        if dlen < 8 {
            return Err(TpmError::HardwareProtocol(format!(
                "short NV_Read response ({dlen} bytes)"
            )));
        }
        let raw = resp
            .get(16..24)
            .ok_or_else(|| TpmError::HardwareProtocol("truncated NV_Read payload".to_string()))?;
        let arr: [u8; 8] = raw
            .try_into()
            .map_err(|_| TpmError::HardwareProtocol("invalid NV_Read u64 slice".to_string()))?;
        Ok(u64::from_be_bytes(arr))
    }

    /// Execute `TPM2_ReadPublic` (`0x0173`), parse `TPMT_PUBLIC`, and verify `TPM2B_NAME`.
    pub fn read_public(&mut self, handle: u32) -> Result<TpmPublicInfo, TpmError> {
        let mut cmd = Vec::with_capacity(14);
        push_be_u16(&mut cmd, TPM_ST_NO_SESSIONS);
        push_be_u32(&mut cmd, 14);
        push_be_u32(&mut cmd, TPM_CC_READ_PUBLIC);
        push_be_u32(&mut cmd, handle);

        let resp = self.transact(&cmd, TPM_ST_NO_SESSIONS)?;
        let mut off = 10usize;
        let pub_area = read_tpm2b(&resp, &mut off)?;
        let returned_name = read_tpm2b(&resp, &mut off)?;
        let _qualified_name = read_tpm2b(&resp, &mut off)?;

        let info = parse_tpmt_public(pub_area)?;
        if !ct_eq(&info.computed_name, returned_name) {
            return Err(TpmError::HardwareProtocol(format!(
                "TPM2_ReadPublic(0x{handle:08x}) returned Name disagreeing with SHA256(TPMT_PUBLIC)"
            )));
        }
        Ok(info)
    }

    /// Execute `TPM2_NV_ReadPublic` (`0x0169`), parse `TPMS_NV_PUBLIC`, and verify `nvName`.
    pub fn nv_read_public(&mut self, nv_index: u32) -> Result<NvPublicInfo, TpmError> {
        let mut cmd = Vec::with_capacity(14);
        push_be_u16(&mut cmd, TPM_ST_NO_SESSIONS);
        push_be_u32(&mut cmd, 14);
        push_be_u32(&mut cmd, TPM_CC_NV_READ_PUBLIC);
        push_be_u32(&mut cmd, nv_index);

        let resp = self.transact(&cmd, TPM_ST_NO_SESSIONS)?;
        let mut off = 10usize;
        let nv_pub_area = read_tpm2b(&resp, &mut off)?;
        let returned_name = read_tpm2b(&resp, &mut off)?;

        let parsed_idx = read_be_u32(nv_pub_area, 0)?;
        if parsed_idx != nv_index {
            return Err(TpmError::HardwareProtocol(format!(
                "TPM2_NV_ReadPublic index mismatch: expected 0x{nv_index:08x}, got 0x{parsed_idx:08x}"
            )));
        }
        let name_alg = read_be_u16(nv_pub_area, 4)?;
        let attributes = read_be_u32(nv_pub_area, 6)?;
        let mut inner_off = 10usize;
        let auth_policy = read_tpm2b(nv_pub_area, &mut inner_off)?.to_vec();
        let data_size = read_be_u16(nv_pub_area, inner_off)?;

        let computed_name = compute_tpm_name(name_alg, nv_pub_area)?;
        if !ct_eq(&computed_name, returned_name) {
            return Err(TpmError::HardwareProtocol(format!(
                "TPM2_NV_ReadPublic(0x{nv_index:08x}) returned nvName disagreeing with SHA256(TPMS_NV_PUBLIC)"
            )));
        }
        Ok(NvPublicInfo {
            nv_index,
            name_alg,
            attributes,
            auth_policy,
            data_size,
            computed_name,
        })
    }

    /// Execute SRK-salted `TPM2_StartAuthSession` (`0x0176`) with AES-128-CFB128 and SHA-256.
    pub fn start_auth_session(
        &mut self,
        srk_handle: u32,
        srk_pub: &TpmPublicInfo,
        session_type: u8,
    ) -> Result<TpmAuthSession, TpmError> {
        let (salt, encrypted_salt) = create_srk_salt(&srk_pub.key)?;
        let nonce_caller = csprng_32()?;

        let mut cmd = Vec::with_capacity(96 + encrypted_salt.len());
        push_be_u16(&mut cmd, TPM_ST_NO_SESSIONS);
        push_be_u32(&mut cmd, 0); // patched
        push_be_u32(&mut cmd, TPM_CC_START_AUTH_SESSION);
        push_be_u32(&mut cmd, srk_handle);
        push_be_u32(&mut cmd, TPM_RH_NULL);
        push_tpm2b(&mut cmd, &nonce_caller)?;
        push_tpm2b(&mut cmd, &encrypted_salt)?;
        cmd.push(session_type);
        // TPMT_SYM_DEF: AES-128-CFB
        push_be_u16(&mut cmd, TPM_ALG_AES);
        push_be_u16(&mut cmd, 128);
        push_be_u16(&mut cmd, TPM_ALG_CFB);
        push_be_u16(&mut cmd, TPM_ALG_SHA256);
        patch_cmd_len(&mut cmd)?;

        let resp = self.transact(&cmd, TPM_ST_NO_SESSIONS)?;
        let session_handle = read_be_u32(&resp, 10)?;
        let mut off = 14usize;
        let nonce_tpm = read_tpm2b(&resp, &mut off)?.to_vec();
        TpmAuthSession::from_start_response(
            session_handle,
            session_type,
            &salt,
            &nonce_caller,
            nonce_tpm,
            true,
        )
    }

    /// Execute `TPM2_PolicyPCR` (`0x017F`) on an active policy session.
    pub fn policy_pcr(
        &mut self,
        session: &TpmAuthSession,
        pcr_indices: &[u8],
        expected_pcr_digest: &[u8],
    ) -> Result<(), TpmError> {
        let (_sorted, bitmap) = build_pcr_bitmap(pcr_indices)?;
        let mut cmd = Vec::with_capacity(64 + expected_pcr_digest.len());
        push_be_u16(&mut cmd, TPM_ST_NO_SESSIONS);
        push_be_u32(&mut cmd, 0);
        push_be_u32(&mut cmd, TPM_CC_POLICY_PCR);
        push_be_u32(&mut cmd, session.handle);
        push_tpm2b(&mut cmd, expected_pcr_digest)?;
        push_be_u32(&mut cmd, 1);
        push_be_u16(&mut cmd, TPM_ALG_SHA256);
        cmd.push(3);
        cmd.extend_from_slice(&bitmap);
        patch_cmd_len(&mut cmd)?;

        let _resp = self.transact(&cmd, TPM_ST_NO_SESSIONS)?;
        Ok(())
    }

    /// Execute `TPM2_PolicyNV` (`0x0149`) comparing an 8-byte NV counter against `operand_b`.
    pub fn policy_nv(
        &mut self,
        session: &TpmAuthSession,
        nv_index: u32,
        operand_b: u64,
        offset: u16,
        op: PolicyNvOp,
    ) -> Result<(), TpmError> {
        let op_code = match op {
            PolicyNvOp::Eq => TPM_EO_EQ,
            PolicyNvOp::UnsignedGe => TPM_EO_UNSIGNED_GE,
            PolicyNvOp::UnsignedLe => TPM_EO_UNSIGNED_LE,
        };
        let mut cmd = Vec::with_capacity(64);
        push_be_u16(&mut cmd, TPM_ST_SESSIONS);
        push_be_u32(&mut cmd, 0);
        push_be_u32(&mut cmd, TPM_CC_POLICY_NV);
        push_be_u32(&mut cmd, nv_index); // authHandle
        push_be_u32(&mut cmd, nv_index); // nvIndex
        push_be_u32(&mut cmd, session.handle); // policySession
        push_pw_auth(&mut cmd);
        push_tpm2b(&mut cmd, &operand_b.to_be_bytes())?;
        push_be_u16(&mut cmd, offset);
        push_be_u16(&mut cmd, op_code);
        patch_cmd_len(&mut cmd)?;

        match self.transact(&cmd, TPM_ST_SESSIONS) {
            Ok(_) => Ok(()),
            Err(TpmError::HardwareResponseCode(0x0000_0126)) => Err(TpmError::PolicyNvDenied {
                nv_index,
                nv_value: 0,
                operand_b,
                op,
            }),
            Err(other) => Err(other),
        }
    }

    /// Execute `TPM2_LoadExternal` (`0x0167`) loading a public-only key into `hierarchy`,
    /// returning `(transient_handle, verified_name)`.
    pub fn load_external_public(
        &mut self,
        public_area: &[u8],
        hierarchy: u32,
    ) -> Result<(u32, Vec<u8>), TpmError> {
        let expected_info = parse_tpmt_public(public_area)?;
        let mut cmd = Vec::with_capacity(32 + public_area.len());
        push_be_u16(&mut cmd, TPM_ST_NO_SESSIONS);
        push_be_u32(&mut cmd, 0);
        push_be_u32(&mut cmd, TPM_CC_LOAD_EXTERNAL);
        push_be_u16(&mut cmd, 0); // inPrivate = empty TPM2B_SENSITIVE
        push_tpm2b(&mut cmd, public_area)?;
        push_be_u32(&mut cmd, hierarchy);
        patch_cmd_len(&mut cmd)?;

        let resp = self.transact(&cmd, TPM_ST_NO_SESSIONS)?;
        let handle = read_be_u32(&resp, 10)?;
        let mut off = 14usize;
        let name = read_tpm2b(&resp, &mut off)?.to_vec();
        if !ct_eq(&expected_info.computed_name, &name) {
            let _ = self.flush_context(handle);
            return Err(TpmError::HardwareProtocol(
                "TPM2_LoadExternal returned Name disagreeing with SHA256(TPMT_PUBLIC)".to_string(),
            ));
        }
        Ok((handle, name))
    }

    /// Execute `TPM2_VerifySignature` (`0x0177`), returning a validated `TPMT_TK_VERIFIED` ticket.
    pub fn verify_signature(
        &mut self,
        key_handle: u32,
        digest: &Digest32,
        signature: &TpmSignature,
    ) -> Result<TpmtTkVerified, TpmError> {
        let mut cmd = Vec::with_capacity(128);
        push_be_u16(&mut cmd, TPM_ST_NO_SESSIONS);
        push_be_u32(&mut cmd, 0);
        push_be_u32(&mut cmd, TPM_CC_VERIFY_SIGNATURE);
        push_be_u32(&mut cmd, key_handle);
        push_tpm2b(&mut cmd, digest)?;
        signature.marshal(&mut cmd)?;
        patch_cmd_len(&mut cmd)?;

        let resp = match self.transact(&cmd, TPM_ST_NO_SESSIONS) {
            Ok(r) => r,
            Err(TpmError::HardwareResponseCode(rc)) => {
                return Err(TpmError::PolicyAuthorizeFailed(format!(
                    "TPM2_VerifySignature failed with TPM_RC 0x{rc:08x}"
                )));
            }
            Err(other) => return Err(other),
        };

        let tag = read_be_u16(&resp, 10)?;
        let hierarchy = read_be_u32(&resp, 12)?;
        let mut off = 16usize;
        let ticket_digest = read_tpm2b(&resp, &mut off)?.to_vec();
        if tag != TPM_ST_VERIFIED {
            return Err(TpmError::PolicyAuthorizeFailed(format!(
                "invalid TPMT_TK_VERIFIED tag 0x{tag:04x}"
            )));
        }
        Ok(TpmtTkVerified {
            tag,
            hierarchy,
            digest: ticket_digest,
        })
    }

    /// Execute `TPM2_PolicyAuthorize` (`0x016A`) replacing the session `policyDigest` using
    /// a TPM-issued `TPMT_TK_VERIFIED` ticket.
    pub fn policy_authorize(
        &mut self,
        session: &TpmAuthSession,
        approved_policy: &Digest32,
        policy_ref: &[u8],
        key_sign_name: &[u8],
        ticket: &TpmtTkVerified,
    ) -> Result<(), TpmError> {
        if ticket.tag != TPM_ST_VERIFIED {
            return Err(TpmError::PolicyAuthorizeFailed(
                "refusing PolicyAuthorize with non-VERIFIED ticket tag".to_string(),
            ));
        }
        let mut cmd = Vec::with_capacity(
            64 + policy_ref.len() + key_sign_name.len() + ticket.digest.len(),
        );
        push_be_u16(&mut cmd, TPM_ST_NO_SESSIONS);
        push_be_u32(&mut cmd, 0);
        push_be_u32(&mut cmd, TPM_CC_POLICY_AUTHORIZE);
        push_be_u32(&mut cmd, session.handle);
        push_tpm2b(&mut cmd, approved_policy)?;
        push_tpm2b(&mut cmd, policy_ref)?;
        push_tpm2b(&mut cmd, key_sign_name)?;
        push_be_u16(&mut cmd, ticket.tag);
        push_be_u32(&mut cmd, ticket.hierarchy);
        push_tpm2b(&mut cmd, &ticket.digest)?;
        patch_cmd_len(&mut cmd)?;

        match self.transact(&cmd, TPM_ST_NO_SESSIONS) {
            Ok(_) => Ok(()),
            Err(TpmError::HardwareResponseCode(rc)) => Err(TpmError::PolicyAuthorizeFailed(
                format!("TPM2_PolicyAuthorize rejected by TPM: TPM_RC 0x{rc:08x}"),
            )),
            Err(other) => Err(other),
        }
    }

    /// Execute `TPM2_PolicyGetDigest` (`0x0189`) to read the current 32-byte session `policyDigest`.
    pub fn policy_get_digest(&mut self, session_handle: u32) -> Result<Digest32, TpmError> {
        let mut cmd = Vec::with_capacity(14);
        push_be_u16(&mut cmd, TPM_ST_NO_SESSIONS);
        push_be_u32(&mut cmd, 14);
        push_be_u32(&mut cmd, TPM_CC_POLICY_GET_DIGEST);
        push_be_u32(&mut cmd, session_handle);

        let resp = self.transact(&cmd, TPM_ST_NO_SESSIONS)?;
        let mut off = 10usize;
        let digest = read_tpm2b(&resp, &mut off)?;
        if digest.len() != 32 {
            return Err(TpmError::HardwareProtocol(format!(
                "expected 32-byte policyDigest, got {}",
                digest.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(digest);
        Ok(out)
    }

    /// Execute `TPM2_NV_Increment` (`0x0134`) atomically incrementing a monotonic NV counter.
    pub fn nv_increment(
        &mut self,
        nv_index: u32,
        nv_name: &[u8],
        session: Option<&mut TpmAuthSession>,
    ) -> Result<(), TpmError> {
        let mut cmd = Vec::with_capacity(96);
        push_be_u16(&mut cmd, TPM_ST_SESSIONS);
        push_be_u32(&mut cmd, 0);
        push_be_u32(&mut cmd, TPM_CC_NV_INCREMENT);
        push_be_u32(&mut cmd, nv_index);
        push_be_u32(&mut cmd, nv_index);

        if let Some(sess) = session {
            let nonce_caller = csprng_32()?;
            let attrs = TPMA_SESSION_CONTINUE_SESSION;
            let cp_hash = TpmAuthSession::compute_cp_hash(
                TPM_CC_NV_INCREMENT,
                &[nv_name, nv_name],
                &[],
            );
            let cmd_hmac = sess.compute_auth_hmac(&cp_hash, &nonce_caller, sess.nonce_tpm(), attrs, &[]);
            push_session_auth(&mut cmd, sess, &nonce_caller, attrs, &cmd_hmac)?;
            patch_cmd_len(&mut cmd)?;

            let resp = self.transact(&cmd, TPM_ST_SESSIONS)?;
            let parsed = parse_session_response_auth(&resp, 0)?;
            let rp_hash =
                TpmAuthSession::compute_rp_hash(TPM_RC_SUCCESS, TPM_CC_NV_INCREMENT, parsed.params);
            sess.verify_response_hmac(
                &rp_hash,
                parsed.nonce_tpm,
                &nonce_caller,
                parsed.attrs,
                &[],
                parsed.hmac,
            )?;
            sess.update_nonce_tpm(parsed.nonce_tpm)?;
            Ok(())
        } else {
            push_pw_auth(&mut cmd);
            patch_cmd_len(&mut cmd)?;
            let _resp = self.transact(&cmd, TPM_ST_SESSIONS)?;
            Ok(())
        }
    }

    /// Execute `TPM2_Unseal` (`0x015E`) with **MANDATORY `TPMA_SESSION_ENCRYPT` (0x40)**.
    ///
    /// Unconditionally refuses any session without AES-128-CFB128 encryption; verifies
    /// `TPMA_SESSION_ENCRYPT` in the TPM response, decrypts the returned `TPM2B_SENSITIVE_DATA`
    /// directly into a `Zeroizing<Vec<u8>>`, verifies the response HMAC over decrypted `rpHash`,
    /// and updates the session rolling `nonceTPM`.
    pub fn unseal_encrypted(
        &mut self,
        item_handle: u32,
        item_name: &[u8],
        session: &mut TpmAuthSession,
    ) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        if !session.has_aes_cfb128 {
            return Err(TpmError::PlaintextUnsealDenied(item_handle));
        }
        let nonce_caller = csprng_32()?;
        let attrs = TPMA_SESSION_CONTINUE_SESSION | TPMA_SESSION_ENCRYPT;
        let cp_hash = TpmAuthSession::compute_cp_hash(TPM_CC_UNSEAL, &[item_name], &[]);
        let cmd_hmac = session.compute_auth_hmac(
            &cp_hash,
            &nonce_caller,
            session.nonce_tpm(),
            attrs,
            &[],
        );

        let mut cmd = Vec::with_capacity(96);
        push_be_u16(&mut cmd, TPM_ST_SESSIONS);
        push_be_u32(&mut cmd, 0);
        push_be_u32(&mut cmd, TPM_CC_UNSEAL);
        push_be_u32(&mut cmd, item_handle);
        push_session_auth(&mut cmd, session, &nonce_caller, attrs, &cmd_hmac)?;
        patch_cmd_len(&mut cmd)?;

        let resp = match self.transact(&cmd, TPM_ST_SESSIONS) {
            Ok(r) => r,
            Err(TpmError::HardwareResponseCode(0x0000_099D)) => {
                return Err(TpmError::PolicyMismatch(format!(
                    "TPM2_Unseal(0x{item_handle:08x}) denied: TPM_RC_POLICY_FAIL"
                )));
            }
            Err(other) => return Err(other),
        };

        let parsed = parse_session_response_auth(&resp, 0)?;
        let (enc_params, resp_nonce, resp_attrs, resp_hmac) =
            (parsed.params, parsed.nonce_tpm, parsed.attrs, parsed.hmac);
        if (resp_attrs & TPMA_SESSION_ENCRYPT) == 0 {
            return Err(TpmError::PlaintextUnsealDenied(item_handle));
        }

        let mut poff = 0usize;
        let ct_bytes = read_tpm2b(enc_params, &mut poff)?;
        if poff != enc_params.len() {
            return Err(TpmError::HardwareProtocol(
                "unexpected trailing bytes in TPM2_Unseal encrypted parameter".to_string(),
            ));
        }

        // Derive response AES-128-CFB128 key + IV: KDFa(sessionKey, "CFB", nonceTPM, nonceCaller, 256)
        let (aes_key, iv) = session.derive_cfb_key_iv(resp_nonce, &nonce_caller, &[]);
        let plaintext = aes_128_cfb128_decrypt(&aes_key, &iv, ct_bytes)?;

        // Reconstruct plaintext parameter area (TPM2B_SENSITIVE_DATA) to verify rpHash & HMAC!
        let mut plain_params = Zeroizing::new(Vec::with_capacity(2 + plaintext.len()));
        push_tpm2b(&mut plain_params, plaintext.as_slice())?;
        let rp_hash = TpmAuthSession::compute_rp_hash(
            TPM_RC_SUCCESS,
            TPM_CC_UNSEAL,
            plain_params.as_slice(),
        );
        session.verify_response_hmac(
            &rp_hash,
            resp_nonce,
            &nonce_caller,
            resp_attrs,
            &[],
            resp_hmac,
        )?;
        session.update_nonce_tpm(resp_nonce)?;

        Ok(plaintext)
    }

    /// Explicitly refuses plaintext `TPM2_Unseal` without ever transmitting a wire command.
    pub fn unseal_plaintext_forbidden(
        &mut self,
        item_handle: u32,
        _session: &mut TpmAuthSession,
    ) -> Result<Zeroizing<Vec<u8>>, TpmError> {
        Err(TpmError::PlaintextUnsealDenied(item_handle))
    }

    /// Execute `TPM2_Quote` (`0x0158`) on `ak_handle` with `qualifying_data` over `pcr_indices`.
    pub fn quote(
        &mut self,
        ak_handle: u32,
        ak_name: &[u8],
        qualifying_data: &[u8],
        pcr_indices: &[u8],
        session: Option<&mut TpmAuthSession>,
    ) -> Result<RawTpmQuote, TpmError> {
        let (_sorted, bitmap) = build_pcr_bitmap(pcr_indices)?;

        let mut params = Vec::with_capacity(16 + qualifying_data.len());
        push_tpm2b(&mut params, qualifying_data)?;
        push_be_u16(&mut params, TPM_ALG_NULL); // inScheme = use key's restricted scheme
        push_be_u32(&mut params, 1);
        push_be_u16(&mut params, TPM_ALG_SHA256);
        params.push(3);
        params.extend_from_slice(&bitmap);

        let mut cmd = Vec::with_capacity(96 + params.len());
        push_be_u16(&mut cmd, TPM_ST_SESSIONS);
        push_be_u32(&mut cmd, 0);
        push_be_u32(&mut cmd, TPM_CC_QUOTE);
        push_be_u32(&mut cmd, ak_handle);

        let resp_params = if let Some(sess) = session {
            let nonce_caller = csprng_32()?;
            let attrs = TPMA_SESSION_CONTINUE_SESSION;
            let cp_hash = TpmAuthSession::compute_cp_hash(TPM_CC_QUOTE, &[ak_name], &params);
            let cmd_hmac =
                sess.compute_auth_hmac(&cp_hash, &nonce_caller, sess.nonce_tpm(), attrs, &[]);
            push_session_auth(&mut cmd, sess, &nonce_caller, attrs, &cmd_hmac)?;
            cmd.extend_from_slice(&params);
            patch_cmd_len(&mut cmd)?;

            let resp = self.transact(&cmd, TPM_ST_SESSIONS)?;
            let parsed = parse_session_response_auth(&resp, 0)?;
            let rp_hash = TpmAuthSession::compute_rp_hash(TPM_RC_SUCCESS, TPM_CC_QUOTE, parsed.params);
            sess.verify_response_hmac(
                &rp_hash,
                parsed.nonce_tpm,
                &nonce_caller,
                parsed.attrs,
                &[],
                parsed.hmac,
            )?;
            sess.update_nonce_tpm(parsed.nonce_tpm)?;
            parsed.params.to_vec()
        } else {
            push_pw_auth(&mut cmd);
            cmd.extend_from_slice(&params);
            patch_cmd_len(&mut cmd)?;
            let resp = self.transact(&cmd, TPM_ST_SESSIONS)?;
            let param_size = read_be_u32(&resp, 10)? as usize;
            resp.get(14..14usize.saturating_add(param_size))
                .ok_or_else(|| {
                    TpmError::HardwareProtocol("truncated TPM2_Quote response params".to_string())
                })?
                .to_vec()
        };

        let mut off = 0usize;
        let quoted_bytes = read_tpm2b(&resp_params, &mut off)?.to_vec();
        let signature = TpmSignature::parse(&resp_params, &mut off)?;
        if off != resp_params.len() {
            return Err(TpmError::HardwareProtocol(format!(
                "trailing bytes in TPM2_Quote response ({off} != {})",
                resp_params.len()
            )));
        }
        let parsed = parse_tpms_attest(&quoted_bytes)?;
        Ok(RawTpmQuote {
            quoted_bytes,
            parsed,
            signature,
        })
    }

    /// Execute `TPM2_FlushContext` (`0x0165`) to release a transient object or session handle.
    pub fn flush_context(&mut self, handle: u32) -> Result<(), TpmError> {
        let mut cmd = Vec::with_capacity(14);
        push_be_u16(&mut cmd, TPM_ST_NO_SESSIONS);
        push_be_u32(&mut cmd, 14);
        push_be_u32(&mut cmd, TPM_CC_FLUSH_CONTEXT);
        push_be_u32(&mut cmd, handle);
        let _resp = self.transact(&cmd, TPM_ST_NO_SESSIONS)?;
        Ok(())
    }
}
