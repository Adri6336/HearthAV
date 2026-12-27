// SPDX-License-Identifier: GPL-2.0-only
//! Zero-unsafe Linux TPM 2.0 Resource Manager (`/dev/tpmrm0`) & `swtpm` wire-protocol client.
//!
//! Speaks standard big-endian TCG TPM 2.0 command/response framing over plain `Read + Write`
//! (zero `unsafe`, zero `ioctl`, zero FFI outside `aws-lc-rs`).
//!
//! Submodules:
//! - [`session`]: SRK-salted session crypto (`KDFa`, `KDFe`, ECDH P-256 & RSA-OAEP-SHA256
//!   `"SECRET\0"` salt encryption, `cpHash`/`rpHash` HMAC verification, AES-128-CFB128 parameter
//!   encryption/decryption, and `TPMT_PUBLIC` parsing).
//! - [`commands`]: TCG TPM 2.0 wire commands (`ReadPublic`, `NV_ReadPublic`, `StartAuthSession`,
//!   `PolicyPCR`, `PolicyNV`, `LoadExternal`, `VerifySignature`, `PolicyAuthorize`,
//!   `PolicyGetDigest`, `NV_Read`, `NV_Increment`, mandatory-encrypted `Unseal`, `Quote`,
//!   `PCR_Read`, `PCR_Extend`, `GetRandom`, `FlushContext`).
//! - [`attest`]: Raw device probing ([`probe_hardware_tpm`]) and full cryptographic Phase-0
//!   hardware attestation ([`attest_hardware_tpm`]).

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

pub mod attest;
pub mod commands;
pub mod session;
#[cfg(test)]
mod tests;

pub use attest::{
    attest_hardware_tpm, attest_hardware_tpm_with_client, probe_hardware_tpm,
    probe_hardware_tpm_with_client, verify_tpm_quote, HardwareEnrollmentPolicy,
};
pub use commands::{
    parse_tpms_attest, NvPublicInfo, ParsedTpmsAttest, RawTpmQuote, TpmClockInfo, TpmSignature,
    TpmtTkVerified,
};
pub use session::{
    aes_128_cfb128_decrypt, aes_128_cfb128_encrypt, compute_tpm_name, create_srk_salt,
    encode_ecc_uncompressed_point, encode_rsa_spki_der, encode_tpmt_public_ecc,
    encode_tpmt_public_keyedhash, encode_tpmt_public_rsa, kdfa_sha256, kdfe_sha256,
    parse_tpmt_public, TpmAuthSession, TpmPublicInfo, TpmPublicKey,
};

use crate::types::{Phase0Status, TpmError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;

#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "powerpc",
    target_arch = "powerpc64"
))]
const O_NOFOLLOW: i32 = 0o0_100_000;
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "powerpc",
    target_arch = "powerpc64"
)))]
const O_NOFOLLOW: i32 = 0o0_400_000;
const O_NOCTTY: i32 = 0o0_000_400;
const O_CLOEXEC: i32 = 0o2_000_000;
const TPM_RESPONSE_HEADER_BYTES: usize = 10;

/// Standard Linux kernel TPM 2.0 Resource Manager device path.
pub const DEFAULT_TPM_DEVICE: &str = "/dev/tpmrm0";

/// Required SHA-256 PCR indices sampled during hardware Stage 0 probing.
pub const REQUIRED_HW_PCRS: [u8; 7] = [0, 2, 7, 8, 9, 11, 14];

pub(crate) const TPM_ST_NO_SESSIONS: u16 = 0x8001;
pub(crate) const TPM_ST_SESSIONS: u16 = 0x8002;
pub(crate) const TPM_ST_VERIFIED: u16 = 0x8021;
pub(crate) const TPM_RC_SUCCESS: u32 = 0x0000_0000;

pub(crate) const TPM_CC_NV_INCREMENT: u32 = 0x0000_0134;
pub(crate) const TPM_CC_POLICY_NV: u32 = 0x0000_0149;
pub(crate) const TPM_CC_NV_READ: u32 = 0x0000_014E;
pub(crate) const TPM_CC_QUOTE: u32 = 0x0000_0158;
pub(crate) const TPM_CC_UNSEAL: u32 = 0x0000_015E;
pub(crate) const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
pub(crate) const TPM_CC_LOAD_EXTERNAL: u32 = 0x0000_0167;
pub(crate) const TPM_CC_NV_READ_PUBLIC: u32 = 0x0000_0169;
pub(crate) const TPM_CC_POLICY_AUTHORIZE: u32 = 0x0000_016A;
pub(crate) const TPM_CC_READ_PUBLIC: u32 = 0x0000_0173;
pub(crate) const TPM_CC_START_AUTH_SESSION: u32 = 0x0000_0176;
pub(crate) const TPM_CC_VERIFY_SIGNATURE: u32 = 0x0000_0177;
pub(crate) const TPM_CC_GET_RANDOM: u32 = 0x0000_017B;
pub(crate) const TPM_CC_PCR_READ: u32 = 0x0000_017E;
pub(crate) const TPM_CC_POLICY_PCR: u32 = 0x0000_017F;
pub(crate) const TPM_CC_PCR_EXTEND: u32 = 0x0000_0182;
pub(crate) const TPM_CC_POLICY_GET_DIGEST: u32 = 0x0000_0189;

pub(crate) const TPM_ALG_RSA: u16 = 0x0001;
pub(crate) const TPM_ALG_AES: u16 = 0x0006;
pub(crate) const TPM_ALG_KEYEDHASH: u16 = 0x0008;
pub(crate) const TPM_ALG_SHA256: u16 = 0x000B;
pub(crate) const TPM_ALG_SHA384: u16 = 0x000C;
pub(crate) const TPM_ALG_NULL: u16 = 0x0010;
pub(crate) const TPM_ALG_RSASSA: u16 = 0x0014;
pub(crate) const TPM_ALG_RSAPSS: u16 = 0x0016;
pub(crate) const TPM_ALG_ECDSA: u16 = 0x0018;
pub(crate) const TPM_ALG_ECC: u16 = 0x0023;
pub(crate) const TPM_ALG_CFB: u16 = 0x0043;

pub(crate) const TPM_ECC_NIST_P256: u16 = 0x0003;
pub(crate) const TPM_ECC_NIST_P384: u16 = 0x0004;

pub(crate) const TPM_RH_OWNER: u32 = 0x4000_0001;
pub(crate) const TPM_RH_NULL: u32 = 0x4000_0007;
pub(crate) const TPM_RS_PW: u32 = 0x4000_0009;

/// TCG `TPM_SE_HMAC` authorization session type (`0x00`).
pub const TPM_SE_HMAC: u8 = 0x00;
/// TCG `TPM_SE_POLICY` authorization session type (`0x01`).
pub const TPM_SE_POLICY: u8 = 0x01;

pub(crate) const TPMA_SESSION_CONTINUE_SESSION: u8 = 0x01;
pub(crate) const TPMA_SESSION_ENCRYPT: u8 = 0x40;

pub(crate) const TPM_EO_EQ: u16 = 0x0000;
pub(crate) const TPM_EO_UNSIGNED_GE: u16 = 0x0007;
pub(crate) const TPM_EO_UNSIGNED_LE: u16 = 0x0009;

pub(crate) const MAX_TPM_RESPONSE_BYTES: usize = 4096;
const MAX_EINTR_RETRIES: usize = 16;

/// Trait representing a byte-oriented TCG TPM 2.0 command/response transport
/// (such as `/dev/tpmrm0`, a `swtpm` Unix socket, or an in-memory mock responder).
pub trait TpmTransport: Read + Write {}
impl<T: Read + Write> TpmTransport for T {}

/// Result of probing or cryptographically attesting a live hardware TPM 2.0 device in Stage 0.
///
/// Raw device probing ([`probe_hardware_tpm`]) sets `baseline_verified = false` and never grants
/// LUKS unlock. Full enrolled hardware attestation ([`attest_hardware_tpm`]) verifies the
/// SRK-salted policy chain, encrypted `ProofSeed` unseal, irreversible `PCR 11` latch, and
/// signed `TPM2_Quote`, reaching `baseline_verified = true` and `status = Some(Phase0Status::AttestedAndLatched)`.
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
    /// `true` ONLY after full SRK-salted policy unseal, PCR 11 latch, and AK-verified `TPM2_Quote`.
    #[serde(default)]
    pub baseline_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<Phase0Status>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ak_pub_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcr_digest_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_seed_zeroized: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub luks_prompt_allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch_hotp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personal_canary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sas_words: Option<[String; 3]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identicon_5x5: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clock_reset_count: Option<u32>,
    /// Enrolled boot profile (`"A"`, `"B"`, or `"C"` for `MeasuredNoSecureBoot`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_profile: Option<String>,
    /// Whether UEFI Secure Boot was required by the enrolled TPM policy (`false` for Profile C).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secure_boot_required: Option<bool>,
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
    if matches!(major, 2 | 3 | 4 | 5 | 136..=143) {
        return true;
    }
    let s = path.to_string_lossy();
    s.starts_with("/dev/pts/") || s == "/dev/ptmx" || s.starts_with("/dev/tty")
}

/// Validate that a TPM device path refers directly to a root-owned, non-symlink, non-PTY
/// character device (`S_ISCHR` && `uid == 0`).
pub(crate) fn validate_tpm_device_metadata(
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
            .custom_flags(O_NOFOLLOW | O_NOCTTY | O_CLOEXEC)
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

impl HardwareTpmClient<UnixStream> {
    /// Connect to a local `swtpm` Unix domain socket (`--tpm2 --server type=unixio,path=...`).
    ///
    /// Rejects symlinks and non-socket paths before connecting.
    pub fn connect_swtpm_unix(path: &Path) -> Result<Self, TpmError> {
        let lmeta = std::fs::symlink_metadata(path)
            .map_err(|e| TpmError::HardwareIo(format!("stat {}: {e}", path.display())))?;
        if lmeta.file_type().is_symlink() {
            return Err(TpmError::HardwareIo(format!(
                "refusing symlink swtpm socket path '{}'",
                path.display()
            )));
        }
        if !lmeta.file_type().is_socket() {
            return Err(TpmError::HardwareIo(format!(
                "swtpm path '{}' is not a Unix domain socket",
                path.display()
            )));
        }
        let stream = UnixStream::connect(path)
            .map_err(|e| TpmError::HardwareIo(format!("connect {}: {e}", path.display())))?;
        Ok(Self { transport: stream })
    }
}

impl<T: Read + Write> HardwareTpmClient<T> {
    /// Wrap any `Read + Write` transport (used for `/dev/tpmrm0`, `swtpm`, or wire tests).
    #[must_use]
    pub const fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Borrow the underlying transport.
    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Mutably borrow the underlying transport.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Consume the client and return its underlying transport.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.transport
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

    pub(crate) fn transact(&mut self, cmd: &[u8], expected_tag: u16) -> Result<Vec<u8>, TpmError> {
        self.write_all_retry_eintr(cmd)?;

        let mut buf = vec![0u8; MAX_TPM_RESPONSE_BYTES];
        let mut filled = 0usize;
        // Loop-read until the full 10-byte TCG TPM 2.0 response header arrives (or EOF),
        // handling fragmented reads cleanly on both char devices and Unix stream sockets.
        while filled < TPM_RESPONSE_HEADER_BYTES {
            let Some(dst) = buf.get_mut(filled..) else {
                return Err(TpmError::HardwareProtocol(format!(
                    "short TPM response header ({filled} bytes)"
                )));
            };
            let n = self.read_retry_eintr(dst)?;
            if n == 0 {
                return Err(TpmError::HardwareProtocol(format!(
                    "short TPM response header ({filled} bytes before EOF)"
                )));
            }
            filled = filled.saturating_add(n);
        }
        let resp_tag = read_be_u16(&buf, 0)?;
        if resp_tag != TPM_ST_NO_SESSIONS && resp_tag != TPM_ST_SESSIONS {
            return Err(TpmError::HardwareProtocol(format!(
                "invalid TPM response tag 0x{resp_tag:04x}"
            )));
        }
        let resp_size = read_be_u32(&buf, 2)? as usize;
        if !(TPM_RESPONSE_HEADER_BYTES..=MAX_TPM_RESPONSE_BYTES).contains(&resp_size) {
            return Err(TpmError::HardwareProtocol(format!(
                "invalid TPM response length {resp_size} (received {filled})"
            )));
        }
        // Complete partial reads on stream transports (e.g., swtpm Unix sockets)
        while filled < resp_size {
            let Some(dst) = buf.get_mut(filled..resp_size) else {
                break;
            };
            let n = self.read_retry_eintr(dst)?;
            if n == 0 {
                break;
            }
            filled = filled.saturating_add(n);
        }
        buf.truncate(filled);
        let rc = read_be_u32(&buf, 6)?;
        if resp_size != buf.len() {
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
}

pub(crate) fn push_be_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub(crate) fn push_be_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

#[cfg(test)]
pub(crate) fn push_be_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub(crate) fn push_tpm2b(out: &mut Vec<u8>, data: &[u8]) -> Result<(), TpmError> {
    let len_u16 = u16::try_from(data.len())
        .map_err(|_| TpmError::HardwareProtocol("TPM2B payload exceeds u16::MAX".to_string()))?;
    push_be_u16(out, len_u16);
    out.extend_from_slice(data);
    Ok(())
}

pub(crate) fn read_be_u16(buf: &[u8], off: usize) -> Result<u16, TpmError> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| TpmError::HardwareProtocol(format!("offset overflow at {off}")))?;
    let slice = buf
        .get(off..end)
        .ok_or_else(|| TpmError::HardwareProtocol(format!("truncated u16 at offset {off}")))?;
    let arr: [u8; 2] = slice
        .try_into()
        .map_err(|_| TpmError::HardwareProtocol(format!("invalid u16 at offset {off}")))?;
    Ok(u16::from_be_bytes(arr))
}

pub(crate) fn read_be_u32(buf: &[u8], off: usize) -> Result<u32, TpmError> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| TpmError::HardwareProtocol(format!("offset overflow at {off}")))?;
    let slice = buf
        .get(off..end)
        .ok_or_else(|| TpmError::HardwareProtocol(format!("truncated u32 at offset {off}")))?;
    let arr: [u8; 4] = slice
        .try_into()
        .map_err(|_| TpmError::HardwareProtocol(format!("invalid u32 at offset {off}")))?;
    Ok(u32::from_be_bytes(arr))
}

pub(crate) fn read_be_u64(buf: &[u8], off: usize) -> Result<u64, TpmError> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| TpmError::HardwareProtocol(format!("offset overflow at {off}")))?;
    let slice = buf
        .get(off..end)
        .ok_or_else(|| TpmError::HardwareProtocol(format!("truncated u64 at offset {off}")))?;
    let arr: [u8; 8] = slice
        .try_into()
        .map_err(|_| TpmError::HardwareProtocol(format!("invalid u64 at offset {off}")))?;
    Ok(u64::from_be_bytes(arr))
}

pub(crate) fn read_tpm2b<'a>(buf: &'a [u8], off: &mut usize) -> Result<&'a [u8], TpmError> {
    let len = usize::from(read_be_u16(buf, *off)?);
    let start = off
        .checked_add(2)
        .ok_or_else(|| TpmError::HardwareProtocol("TPM2B offset overflow".to_string()))?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| TpmError::HardwareProtocol("TPM2B length overflow".to_string()))?;
    let slice = buf.get(start..end).ok_or_else(|| {
        TpmError::HardwareProtocol(format!("truncated TPM2B ({len}B) at offset {}", *off))
    })?;
    *off = end;
    Ok(slice)
}

#[cfg(test)]
mod hw_hardening_tests {
    use super::*;

    struct FragmentedTpmTransport {
        response: Vec<u8>,
        cursor: usize,
        max_chunk: usize,
    }

    impl FragmentedTpmTransport {
        fn new(response: Vec<u8>, max_chunk: usize) -> Self {
            Self {
                response,
                cursor: 0,
                max_chunk: max_chunk.max(1),
            }
        }
    }

    impl Write for FragmentedTpmTransport {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.cursor = 0;
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Read for FragmentedTpmTransport {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let remaining = self.response.len().saturating_sub(self.cursor);
            if remaining == 0 {
                return Ok(0);
            }
            let take = remaining.min(self.max_chunk).min(buf.len());
            let end = self.cursor.saturating_add(take);
            if let (Some(dst), Some(src)) = (buf.get_mut(..take), self.response.get(self.cursor..end))
            {
                dst.copy_from_slice(src);
                self.cursor = end;
                Ok(take)
            } else {
                Ok(0)
            }
        }
    }

    #[test]
    fn test_transact_handles_fragmented_sub_10_byte_header_reads() -> Result<(), TpmError> {
        let mut resp = Vec::new();
        push_be_u16(&mut resp, TPM_ST_NO_SESSIONS);
        push_be_u32(&mut resp, 28);
        push_be_u32(&mut resp, TPM_RC_SUCCESS);
        push_be_u16(&mut resp, 16);
        resp.extend_from_slice(&[0x5Au8; 16]);

        let cmd = [0x80, 0x01, 0x00, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x01, 0x7B, 0x00, 0x10];

        for chunk_sz in [1usize, 3, 4, 9] {
            let mut client = HardwareTpmClient::new(FragmentedTpmTransport::new(resp.clone(), chunk_sz));
            let got = client.transact(&cmd, TPM_ST_NO_SESSIONS)?;
            assert_eq!(got, resp, "chunk_sz={chunk_sz} must assemble complete TPM response");
        }

        // Premature EOF before 10-byte header completes must still fail closed
        let mut truncated = HardwareTpmClient::new(FragmentedTpmTransport::new(
            resp.get(..6).unwrap_or_default().to_vec(),
            2,
        ));
        assert!(matches!(
            truncated.transact(&cmd, TPM_ST_NO_SESSIONS),
            Err(TpmError::HardwareProtocol(_))
        ));
        Ok(())
    }
}
