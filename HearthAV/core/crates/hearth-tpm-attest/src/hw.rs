// SPDX-License-Identifier: GPL-2.0-only
//! Zero-unsafe Linux TPM 2.0 Resource Manager (`/dev/tpmrm0`) wire-protocol client.
//!
//! Speaks standard big-endian TCG TPM 2.0 command/response framing over plain `Read + Write`
//! (no `unsafe`, no `ioctl`, no external FFI). Supports:
//!   - `TPM2_PCR_Read` (`0x0000_017E`) for SHA-256 PCR banks (`TPM_ALG_SHA256 = 0x000B`)
//!   - `TPM2_PCR_Extend` (`0x0000_0182`) with `TPM_RS_PW` empty-password authorization for the
//!     irreversible Phase-0 `PCR 11` latch
//!   - `TPM2_NV_Read` (`0x0000_014E`) for 8-byte monotonic NV counters (`NV_MIN_VER`, `NV_SCAN_EPOCH`)
//!   - `TPM2_GetRandom` (`0x0000_017B`) for hardware entropy nonces

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use crate::tpm2::{ct_eq, phase0_latch_digest, sha256_bytes};
use crate::types::{TpmError, NV_MIN_VER_INDEX, NV_SCAN_EPOCH_INDEX, PCR_COUNT};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

/// Standard Linux kernel TPM 2.0 Resource Manager device path.
pub const DEFAULT_TPM_DEVICE: &str = "/dev/tpmrm0";

/// Required SHA-256 PCR indices sampled during hardware Stage 0 probing.
pub const REQUIRED_HW_PCRS: [u8; 7] = [0, 2, 7, 8, 9, 11, 14];

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;
const TPM_RC_SUCCESS: u32 = 0x0000_0000;

const TPM_CC_PCR_READ: u32 = 0x0000_017E;
const TPM_CC_PCR_EXTEND: u32 = 0x0000_0182;
const TPM_CC_GET_RANDOM: u32 = 0x0000_017B;
const TPM_CC_NV_READ: u32 = 0x0000_014E;

const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_RS_PW: u32 = 0x4000_0009;
const MAX_TPM_RESPONSE_BYTES: usize = 4096;
const MAX_EINTR_RETRIES: usize = 16;

/// Result of probing a live Linux `/dev/tpmrm0` hardware TPM 2.0 device in Stage 0.
///
/// Raw device probing proves hardware liveness and deterministic `PCR 11` latch extension
/// (`SHA256(pcr11_before || phase0_latch_digest())`), NOT cryptographic baseline enrollment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareTpmAttestation {
    pub device_path: String,
    pub pcr_sha256_hex: BTreeMap<u8, String>,
    pub pcr11_before_latch_hex: String,
    pub pcr11_after_latch_hex: String,
    pub phase0_latched: bool,
    pub nv_min_ver: Option<u64>,
    pub nv_scan_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nv_min_ver_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nv_scan_epoch_error: Option<String>,
    pub hw_nonce_hex: String,
    /// Always `false` for unverified raw hardware probing without an enrolled baseline & quote.
    #[serde(default)]
    pub baseline_verified: bool,
}

/// Extract Linux `major(dev_t)` from an `st_rdev` value.
#[must_use]
const fn linux_major(rdev: u64) -> u64 {
    ((rdev >> 8) & 0x0FFF) | ((rdev >> 32) & !0x0FFF)
}

/// Returns `true` when a character device's major number or path belongs to a PTY/TTY device
/// (which an attacker could otherwise supply as a spoofed `/dev/tpmrm0` responder).
#[must_use]
fn is_pty_or_tty_device(rdev: u64, path: &Path) -> bool {
    let major = linux_major(rdev);
    // Linux PTY/TTY majors: 2 (BSD PTY master), 3 (BSD PTY slave), 4 (VC/serial TTY),
    // 5 (/dev/tty, /dev/console, /dev/ptmx), 136..=143 (Unix98 PTY slaves /dev/pts/*).
    if matches!(major, 2 | 3 | 4 | 5 | 136..=143) {
        return true;
    }
    let s = path.to_string_lossy();
    s.starts_with("/dev/pts/") || s == "/dev/ptmx" || s.starts_with("/dev/tty")
}

/// Validate that a TPM device path refers directly to a root-owned, non-symlink, non-PTY
/// character device (`S_ISCHR` && `uid == 0`).
fn validate_tpm_device_metadata(
    path: &Path,
    is_symlink: bool,
    is_char_device: bool,
    uid: u32,
    rdev: u64,
) -> Result<(), TpmError> {
    if is_symlink {
        return Err(TpmError::HardwareIo(format!(
            "refusing symlink TPM device path '{}'",
            path.display()
        )));
    }
    if !is_char_device {
        return Err(TpmError::HardwareIo(format!(
            "TPM device '{}' is not a character device (S_ISCHR required)",
            path.display()
        )));
    }
    if uid != 0 {
        return Err(TpmError::HardwareIo(format!(
            "TPM device '{}' must be owned by root (uid=0), found uid={uid}",
            path.display()
        )));
    }
    if is_pty_or_tty_device(rdev, path) {
        return Err(TpmError::HardwareIo(format!(
            "refusing PTY/TTY character device '{}' as TPM device",
            path.display()
        )));
    }
    Ok(())
}

/// Zero-unsafe TCG TPM 2.0 wire client over any `Read + Write` byte stream.
pub struct HardwareTpmClient<T: Read + Write> {
    transport: T,
}

impl HardwareTpmClient<File> {
    /// Open a Linux kernel TPM 2.0 Resource Manager device (e.g., `/dev/tpmrm0`).
    ///
    /// Enforces non-symlink `S_ISCHR` character device type, root ownership (`uid == 0`),
    /// non-PTY/TTY device major, and TOCTOU-safe post-open `fstat` identity verification.
    pub fn open_device(path: &Path) -> Result<Self, TpmError> {
        let lmeta = std::fs::symlink_metadata(path)
            .map_err(|e| TpmError::HardwareIo(format!("stat {}: {e}", path.display())))?;
        validate_tpm_device_metadata(
            path,
            lmeta.file_type().is_symlink(),
            lmeta.file_type().is_char_device(),
            lmeta.uid(),
            lmeta.rdev(),
        )?;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| TpmError::HardwareIo(format!("open {}: {e}", path.display())))?;

        let fmeta = file
            .metadata()
            .map_err(|e| TpmError::HardwareIo(format!("fstat {}: {e}", path.display())))?;
        validate_tpm_device_metadata(
            path,
            false,
            fmeta.file_type().is_char_device(),
            fmeta.uid(),
            fmeta.rdev(),
        )?;
        if fmeta.dev() != lmeta.dev()
            || fmeta.ino() != lmeta.ino()
            || fmeta.rdev() != lmeta.rdev()
        {
            return Err(TpmError::HardwareIo(format!(
                "TOCTOU mismatch while opening TPM device '{}'",
                path.display()
            )));
        }
        Ok(Self { transport: file })
    }
}

impl<T: Read + Write> HardwareTpmClient<T> {
    /// Wrap any `Read + Write` transport (used for `/dev/tpmrm0` or deterministic wire tests).
    #[must_use]
    pub const fn new(transport: T) -> Self {
        Self { transport }
    }

    fn write_all_retry_eintr(&mut self, mut buf: &[u8]) -> Result<(), TpmError> {
        let mut retries = 0usize;
        while !buf.is_empty() {
            match self.transport.write(buf) {
                Ok(0) => {
                    return Err(TpmError::HardwareIo(
                        "TPM write failed: wrote 0 bytes".to_string(),
                    ));
                }
                Ok(n) => {
                    buf = buf.get(n..).unwrap_or(&[]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    retries = retries.saturating_add(1);
                    if retries > MAX_EINTR_RETRIES {
                        return Err(TpmError::HardwareIo(format!(
                            "TPM write interrupted too many times: {e}"
                        )));
                    }
                }
                Err(e) => {
                    return Err(TpmError::HardwareIo(format!("TPM write failed: {e}")));
                }
            }
        }
        retries = 0;
        loop {
            match self.transport.flush() {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    retries = retries.saturating_add(1);
                    if retries > MAX_EINTR_RETRIES {
                        return Err(TpmError::HardwareIo(format!(
                            "TPM flush interrupted too many times: {e}"
                        )));
                    }
                }
                Err(e) => {
                    return Err(TpmError::HardwareIo(format!("TPM flush failed: {e}")));
                }
            }
        }
    }

    fn read_retry_eintr(&mut self, buf: &mut [u8]) -> Result<usize, TpmError> {
        let mut retries = 0usize;
        loop {
            match self.transport.read(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    retries = retries.saturating_add(1);
                    if retries > MAX_EINTR_RETRIES {
                        return Err(TpmError::HardwareIo(format!(
                            "TPM read interrupted too many times: {e}"
                        )));
                    }
                }
                Err(e) => {
                    return Err(TpmError::HardwareIo(format!("TPM read failed: {e}")));
                }
            }
        }
    }

    fn transact(&mut self, cmd: &[u8], expected_tag: u16) -> Result<Vec<u8>, TpmError> {
        self.write_all_retry_eintr(cmd)?;

        let mut buf = vec![0u8; MAX_TPM_RESPONSE_BYTES];
        let n = self.read_retry_eintr(&mut buf)?;
        if n < 10 {
            return Err(TpmError::HardwareProtocol(format!(
                "short TPM response header ({n} bytes)"
            )));
        }
        buf.truncate(n);
        let resp_tag = read_be_u16(&buf, 0)?;
        if resp_tag != TPM_ST_NO_SESSIONS && resp_tag != TPM_ST_SESSIONS {
            return Err(TpmError::HardwareProtocol(format!(
                "invalid TPM response tag 0x{resp_tag:04x}"
            )));
        }
        let resp_size = read_be_u32(&buf, 2)? as usize;
        let rc = read_be_u32(&buf, 6)?;
        if !(10..=MAX_TPM_RESPONSE_BYTES).contains(&resp_size) || resp_size != buf.len() {
            return Err(TpmError::HardwareProtocol(format!(
                "invalid TPM response length {resp_size} (received {})",
                buf.len()
            )));
        }
        if rc != TPM_RC_SUCCESS {
            return Err(TpmError::HardwareResponseCode(rc));
        }
        if resp_tag != expected_tag {
            return Err(TpmError::HardwareProtocol(format!(
                "unexpected TPM response tag 0x{resp_tag:04x}, expected 0x{expected_tag:04x}"
            )));
        }
        Ok(buf)
    }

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

        // Header(10) + TPML_PCR_SELECTION(count=4 + alg=2 + sizeOfSelect=1 + select=3) = 20 bytes
        let mut cmd = Vec::with_capacity(20);
        push_be_u16(&mut cmd, TPM_ST_NO_SESSIONS);
        push_be_u32(&mut cmd, 20);
        push_be_u32(&mut cmd, TPM_CC_PCR_READ);
        push_be_u32(&mut cmd, 1); // count = 1 selection
        push_be_u16(&mut cmd, TPM_ALG_SHA256);
        cmd.push(3); // sizeOfSelect = 3 bytes (24 PCRs)
        cmd.extend_from_slice(&bitmap);

        let resp = self.transact(&cmd, TPM_ST_NO_SESSIONS)?;
        // Parse: header(10) + pcrUpdateCounter(4) + TPML_PCR_SELECTION + TPML_DIGEST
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
            let slice = resp.get(off..off + 32).ok_or_else(|| {
                TpmError::HardwareProtocol("truncated PCR digest".to_string())
            })?;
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
        // Auth area: handle(4) + nonceSize(2=0) + sessionAttrs(1=0) + hmacSize(2=0) = 9 bytes
        // Digests: count(4=1) + alg(2=SHA256) + digest(32) = 38 bytes
        // Total = 10 + 4 (pcrHandle) + 4 (authSize=9) + 9 + 38 = 65 bytes
        let mut cmd = Vec::with_capacity(65);
        push_be_u16(&mut cmd, TPM_ST_SESSIONS);
        push_be_u32(&mut cmd, 65);
        push_be_u32(&mut cmd, TPM_CC_PCR_EXTEND);
        push_be_u32(&mut cmd, u32::from(pcr_index));
        push_be_u32(&mut cmd, 9); // authorizationSize
        push_be_u32(&mut cmd, TPM_RS_PW);
        push_be_u16(&mut cmd, 0); // nonceCaller size
        cmd.push(0); // sessionAttributes
        push_be_u16(&mut cmd, 0); // hmac size
        push_be_u32(&mut cmd, 1); // TPML_DIGEST_VALUES count
        push_be_u16(&mut cmd, TPM_ALG_SHA256);
        cmd.extend_from_slice(digest);

        let _resp = self.transact(&cmd, TPM_ST_SESSIONS)?;
        Ok(())
    }

    /// Execute `TPM2_NV_Read` for an 8-byte big-endian unsigned NV counter (e.g. `NV_MIN_VER_INDEX`).
    pub fn nv_read_u64(&mut self, nv_index: u32) -> Result<u64, TpmError> {
        // Header(10) + authHandle(4) + nvIndex(4) + authSize(4=9) + pwAuth(9) + size(2=8) + offset(2=0) = 35
        let mut cmd = Vec::with_capacity(35);
        push_be_u16(&mut cmd, TPM_ST_SESSIONS);
        push_be_u32(&mut cmd, 35);
        push_be_u32(&mut cmd, TPM_CC_NV_READ);
        push_be_u32(&mut cmd, nv_index); // authHandle = nvIndex (owner/index auth)
        push_be_u32(&mut cmd, nv_index); // nvIndex
        push_be_u32(&mut cmd, 9);
        push_be_u32(&mut cmd, TPM_RS_PW);
        push_be_u16(&mut cmd, 0);
        cmd.push(0);
        push_be_u16(&mut cmd, 0);
        push_be_u16(&mut cmd, 8); // size
        push_be_u16(&mut cmd, 0); // offset

        let resp = self.transact(&cmd, TPM_ST_SESSIONS)?;
        // Response with TPM_ST_SESSIONS: header(10) + paramSize(4) + TPM2B_MAX_NV_BUFFER(2 + 8)
        let dlen = usize::from(read_be_u16(&resp, 14)?);
        if dlen < 8 {
            return Err(TpmError::HardwareProtocol(format!(
                "short NV_Read response ({dlen} bytes)"
            )));
        }
        let raw = resp.get(16..24).ok_or_else(|| {
            TpmError::HardwareProtocol("truncated NV_Read payload".to_string())
        })?;
        let arr: [u8; 8] = raw.try_into().map_err(|_| {
            TpmError::HardwareProtocol("invalid NV_Read u64 slice".to_string())
        })?;
        Ok(u64::from_be_bytes(arr))
    }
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
        // Exact cryptographic verification: pcr11_after == SHA256(pcr11_before || phase0_latch_digest()).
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

    // Explicitly surface NV read errors instead of swallowing them silently:
    // transport/protocol corruption fails closed immediately, while TPM response codes
    // (such as unprovisioned NV_HANDLE) are surfaced verbatim in `nv_*_error`.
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
    })
}

fn push_be_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_be_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn read_be_u16(buf: &[u8], off: usize) -> Result<u16, TpmError> {
    let slice = buf
        .get(off..off.saturating_add(2))
        .ok_or_else(|| TpmError::HardwareProtocol(format!("truncated u16 at offset {off}")))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| TpmError::HardwareProtocol(format!("invalid u16 at offset {off}")))?;
    Ok(u16::from_be_bytes(arr))
}

fn read_be_u32(buf: &[u8], off: usize) -> Result<u32, TpmError> {
    let slice = buf
        .get(off..off.saturating_add(4))
        .ok_or_else(|| TpmError::HardwareProtocol(format!("truncated u32 at offset {off}")))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| TpmError::HardwareProtocol(format!("invalid u32 at offset {off}")))?;
    Ok(u32::from_be_bytes(arr))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::tpm2::sha256_bytes;
    use std::io;

    /// In-memory TCG TPM 2.0 wire responder for deterministic zero-silicon wire testing.
    struct MockWireTpm {
        pcrs: [[u8; 32]; PCR_COUNT],
        nv: BTreeMap<u32, u64>,
        pending_resp: Vec<u8>,
        /// Optional overrides to inject adversarial TPM hardware/MITM behaviors:
        override_nonce: Option<Vec<u8>>,
        omit_pcr: Option<u8>,
        corrupt_pcr11_extend: bool,
        override_resp_tag: Option<u16>,
        inject_eintr_reads: usize,
        inject_nv_protocol_err: bool,
    }

    impl MockWireTpm {
        fn new() -> Self {
            let mut pcrs = [[0u8; 32]; PCR_COUNT];
            if let Some(p0) = pcrs.get_mut(0) {
                *p0 = sha256_bytes(b"uefi-fw");
            }
            if let Some(p7) = pcrs.get_mut(7) {
                *p7 = sha256_bytes(b"secure-boot-policy");
            }
            let mut nv = BTreeMap::new();
            nv.insert(NV_MIN_VER_INDEX, 2);
            nv.insert(NV_SCAN_EPOCH_INDEX, 42);
            Self {
                pcrs,
                nv,
                pending_resp: Vec::new(),
                override_nonce: None,
                omit_pcr: None,
                corrupt_pcr11_extend: false,
                override_resp_tag: None,
                inject_eintr_reads: 0,
                inject_nv_protocol_err: false,
            }
        }
    }

    impl Write for MockWireTpm {
        fn write(&mut self, cmd: &[u8]) -> io::Result<usize> {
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
                    let mut digests: Vec<[u8; 32]> = Vec::new();
                    for idx in 0..PCR_COUNT {
                        let b = bitmap.get(idx / 8).copied().unwrap_or(0);
                        if (b & (1u8 << (idx % 8))) != 0 {
                            if let Some(v) = self.pcrs.get(idx) {
                                digests.push(*v);
                            }
                        }
                    }
                    let mut body = Vec::new();
                    push_be_u32(&mut body, 1); // updateCounter
                    push_be_u32(&mut body, 1); // selection count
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
                            // Spoof a different (but cryptographically wrong) PCR 11 value!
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
                        // Truncated malformed NV response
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
                            push_be_u32(&mut resp, 10); // paramSize
                            push_be_u16(&mut resp, 8);
                            resp.extend_from_slice(&val.to_be_bytes());
                        } else {
                            push_be_u16(&mut resp, TPM_ST_NO_SESSIONS);
                            push_be_u32(&mut resp, 10);
                            push_be_u32(&mut resp, 0x0000_018B); // TPM_RC_HANDLE
                        }
                    }
                }
                _ => {
                    push_be_u16(&mut resp, TPM_ST_NO_SESSIONS);
                    push_be_u32(&mut resp, 10);
                    push_be_u32(&mut resp, 0x0000_0143); // TPM_RC_COMMAND_CODE
                }
            }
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
        // 1. Metadata validator unit coverage for every forbidden device class
        let tpm_rdev = 253u64 << 8; // dynamic char major 253 (typical /dev/tpmrm0)
        assert!(
            validate_tpm_device_metadata(Path::new("/dev/tpmrm0"), false, true, 0, tpm_rdev)
                .is_ok()
        );
        // Reject symlink
        assert!(
            validate_tpm_device_metadata(Path::new("/dev/tpmrm0"), true, true, 0, tpm_rdev)
                .is_err()
        );
        // Reject regular file / FIFO (not S_ISCHR)
        assert!(
            validate_tpm_device_metadata(Path::new("/tmp/fake_tpm"), false, false, 0, 0).is_err()
        );
        // Reject non-root owner
        assert!(
            validate_tpm_device_metadata(Path::new("/dev/tpmrm0"), false, true, 1000, tpm_rdev)
                .is_err()
        );
        // Reject PTY slave (major 136) and /dev/ptmx (major 5)
        assert!(
            validate_tpm_device_metadata(Path::new("/dev/pts/0"), false, true, 0, 136u64 << 8)
                .is_err()
        );
        assert!(
            validate_tpm_device_metadata(Path::new("/dev/ptmx"), false, true, 0, 5u64 << 8)
                .is_err()
        );

        // 2. Real filesystem check: open_device rejects regular file & symlink
        let tmp = std::env::temp_dir().join(format!(
            "hearth_tpm_r404_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);
        std::fs::write(&tmp, b"fake tpm").unwrap();
        assert!(HardwareTpmClient::open_device(&tmp).is_err());

        let sym = std::env::temp_dir().join(format!(
            "hearth_tpm_r404_sym_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sym);
        std::os::unix::fs::symlink(&tmp, &sym).unwrap();
        assert!(HardwareTpmClient::open_device(&sym).is_err());

        let _ = std::fs::remove_file(&sym);
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_v2_050_rejects_short_zero_nonce_missing_pcr_spoofed_latch_and_bad_tag() {
        // 1. Short nonce (< 16 bytes) rejected
        let mut mock_short = MockWireTpm::new();
        mock_short.override_nonce = Some(vec![0x11; 8]);
        let mut client = HardwareTpmClient::new(mock_short);
        assert!(matches!(
            probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
            Err(TpmError::HardwareProtocol(_))
        ));

        // 2. Zero-byte nonce rejected
        let mut mock_empty = MockWireTpm::new();
        mock_empty.override_nonce = Some(Vec::new());
        let mut client = HardwareTpmClient::new(mock_empty);
        assert!(matches!(
            probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
            Err(TpmError::HardwareProtocol(_))
        ));

        // 3. All-zero 16-byte degenerate nonce rejected
        let mut mock_zero = MockWireTpm::new();
        mock_zero.override_nonce = Some(vec![0u8; 16]);
        let mut client = HardwareTpmClient::new(mock_zero);
        assert!(matches!(
            probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
            Err(TpmError::HardwareProtocol(_))
        ));

        // 4. Missing PCR (PCR 7 omitted from TPM2_PCR_Read) rejected
        let mut mock_missing_pcr = MockWireTpm::new();
        mock_missing_pcr.omit_pcr = Some(7);
        let mut client = HardwareTpmClient::new(mock_missing_pcr);
        assert!(matches!(
            probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
            Err(TpmError::HardwareProtocol(_))
        ));

        // 5. Spoofed PCR 11 extend (different from before, but NOT SHA256(before || latch)) rejected
        let mut mock_bad_latch = MockWireTpm::new();
        mock_bad_latch.corrupt_pcr11_extend = true;
        let mut client = HardwareTpmClient::new(mock_bad_latch);
        assert!(matches!(
            probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
            Err(TpmError::HardwareProtocol(_))
        ));

        // 6. Wrong TPM response tag rejected
        let mut mock_bad_tag = MockWireTpm::new();
        mock_bad_tag.override_resp_tag = Some(0x9999);
        let mut client = HardwareTpmClient::new(mock_bad_tag);
        assert!(matches!(
            probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
            Err(TpmError::HardwareProtocol(_))
        ));

        // 7. Mismatched valid tag (TPM_ST_SESSIONS returned for GetRandom expecting NO_SESSIONS) rejected
        let mut mock_wrong_tag = MockWireTpm::new();
        mock_wrong_tag.override_resp_tag = Some(TPM_ST_SESSIONS);
        let mut client = HardwareTpmClient::new(mock_wrong_tag);
        assert!(matches!(
            probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
            Err(TpmError::HardwareProtocol(_))
        ));

        // 8. EINTR during read retries transparently and succeeds
        let mut mock_eintr = MockWireTpm::new();
        mock_eintr.inject_eintr_reads = 2;
        let mut client = HardwareTpmClient::new(mock_eintr);
        let att = probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true)
            .expect("EINTR retries should succeed");
        assert!(att.phase0_latched);

        // 9. Missing NV indices surface explicit error strings (never silently swallowed)
        let mut mock_missing_nv = MockWireTpm::new();
        mock_missing_nv.nv.clear();
        let mut client = HardwareTpmClient::new(mock_missing_nv);
        let att_nv = probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true)
            .expect("unprovisioned NV_RC_HANDLE should surface error fields");
        assert!(att_nv.nv_min_ver.is_none());
        assert!(att_nv.nv_scan_epoch.is_none());
        assert!(att_nv.nv_min_ver_error.as_deref().is_some_and(|e| e.contains("0x0000018b")));
        assert!(att_nv.nv_scan_epoch_error.as_deref().is_some_and(|e| e.contains("0x0000018b")));

        // 10. Corrupted protocol response on NV_Read fails closed with Err
        let mut mock_nv_corrupt = MockWireTpm::new();
        mock_nv_corrupt.inject_nv_protocol_err = true;
        let mut client = HardwareTpmClient::new(mock_nv_corrupt);
        assert!(matches!(
            probe_hardware_tpm_with_client(&mut client, "/dev/tpmrm0", true),
            Err(TpmError::HardwareProtocol(_))
        ));
    }
}
