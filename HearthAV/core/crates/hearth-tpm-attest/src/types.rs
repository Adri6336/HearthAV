// SPDX-License-Identifier: GPL-2.0-only
//! Core types, TPM 2.0 constants, error definitions, and `hearthboot-h1-scenario-v1`
//! schema models for `hearth-tpm-attest`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// 32-byte SHA-256 digest / PCR register value.
pub type Digest32 = [u8; 32];

/// Number of SHA-256 PCR banks in the Software TPM 2.0 policy engine.
pub const PCR_COUNT: usize = 24;

/// Persistent handle for the Storage Root Key (SRK).
pub const SRK_HANDLE: u32 = 0x8100_0001;
/// Persistent handle for the restricted Guardian Attestation Key (AK).
pub const GUARDIAN_AK_HANDLE: u32 = 0x8100_0040;
/// Persistent handle for the sealed 256-bit `ProofSeed` object.
pub const PROOF_SEED_HANDLE: u32 = 0x8100_0041;
/// Persistent handle for the Live Snapshot Key (LSK).
pub const LSK_HANDLE: u32 = 0x8100_0042;

/// Monotonic NV index holding the minimum allowed UKI Security Version Number (`NV_MIN_VER`).
pub const NV_MIN_VER_INDEX: u32 = 0x0150_0010;
/// Monotonic NV index holding the hardware scan epoch counter (`NV_SCAN_EPOCH`).
pub const NV_SCAN_EPOCH_INDEX: u32 = 0x0150_0011;

/// TPM 2.0 `TPM_GENERATED_VALUE` magic constant.
pub const TPM2_GENERATED_VALUE: u32 = 0xFF54_4347;
/// TPM 2.0 `TPM_ST_ATTEST_QUOTE` structure tag.
pub const TPM2_ST_ATTEST_QUOTE: u16 = 0x8018;

/// Default `PolicyAuthorize` policy reference domain label.
pub const POLICY_REF_DEFAULT: &[u8] = b"HearthBoot-v1";
/// Phase-0 irreversible PCR 11 hardware latch label (`PCR_Extend(11, SHA256(label))`).
pub const PHASE0_LATCH_LABEL: &[u8] = b"HEARTHBOOT_PHASE0_LATCH";

/// All-zero initial SHA-256 PCR register value after `TPM2_Startup(CLEAR)`.
pub const ZERO_PCR: Digest32 = [0u8; 32];

/// Deterministic 64-word SAS wordlist for 3-word human visual verification.
pub const SAS_WORDLIST: [&str; 64] = [
    "amber", "anchor", "aspen", "atlas", "beacon", "birch", "canyon", "cedar", "cobalt", "comet",
    "copper", "coral", "delta", "ember", "falcon", "flint", "glacier", "granite", "harbor",
    "hazel", "horizon", "ivory", "jasper", "juniper", "kelvin", "lantern", "larch", "linen",
    "marble", "meadow", "mercury", "nebula", "oak", "obsidian", "olive", "onyx", "orchid",
    "osprey", "pebble", "phoenix", "pine", "prism", "quartz", "raven", "redwood", "ridge", "river",
    "saffron", "sequoia", "shadow", "sierra", "silver", "slate", "solstice", "spruce", "summit",
    "timber", "topaz", "trident", "tundra", "umbra", "velvet", "willow", "zephyr",
];

/// Firmware / measured-boot provisioning profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecureBootProfile {
    /// Profile A: Custom PK / KEK / db direct UKI verification (PCRs {0, 2, 4, 7, 8, 9, 11}).
    #[serde(rename = "A")]
    ProfileA,
    /// Profile B: Distro Shim + MokList verification (adds PCR 14).
    #[serde(rename = "B")]
    ProfileB,
    /// Profile C: Measured Boot without UEFI Secure Boot (works on UEFI with Secure Boot OFF
    /// and Legacy BIOS + TPM 2.0; binds PCRs {0, 2, 4, 8, 9, 11} without requiring PCR 7/14
    /// or firmware Authenticode enforcement).
    #[serde(
        rename = "C",
        alias = "measured_no_secure_boot",
        alias = "no_secure_boot"
    )]
    MeasuredNoSecureBoot,
}

fn normalize_profile_tokens(raw: &str) -> (String, Vec<String>) {
    let tokens: Vec<String> = raw
        .trim()
        .to_ascii_uppercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect();
    let joined = tokens.join("_");
    (joined, tokens)
}

impl SecureBootProfile {
    /// Strict canonical profile parser that fails closed on ambiguous, contradictory, or unknown labels.
    ///
    /// Prevents mixed strings such as `"A_measured_secure_boot"`, `"B_shim_mok_measured"`,
    /// `"C_profile_a"`, or `"Profile A no_sb"` from ever being silently downgraded to `ProfileC`.
    pub fn parse_strict(raw: &str) -> Result<Self, TpmError> {
        let (joined, _) = normalize_profile_tokens(raw);
        match joined.as_str() {
            "A" | "PROFILE_A" | "PROFILEA" | "A_CUSTOM_PK" | "CUSTOM_PK" => Ok(Self::ProfileA),
            "B" | "PROFILE_B" | "PROFILEB" | "B_SHIM_MOK" | "SHIM_MOK" | "SHIM" | "MOK" => {
                Ok(Self::ProfileB)
            }
            "C"
            | "PROFILE_C"
            | "PROFILEC"
            | "C_MEASURED_NO_SB"
            | "C_MEASURED_NO_SECURE_BOOT"
            | "MEASURED_NO_SECURE_BOOT"
            | "MEASURED_NO_SB"
            | "MEASUREDNOSECUREBOOT"
            | "NO_SECURE_BOOT"
            | "NO_SB"
            | "NOSB"
            | "SECURE_BOOT_OFF"
            | "DISABLED_SECURE_BOOT"
            | "BIOS"
            | "LEGACY"
            | "LEGACY_BIOS"
            | "LEGACY_CSM"
            | "UNSIGNED" => Ok(Self::MeasuredNoSecureBoot),
            _ => Err(TpmError::HardwareProtocol(format!(
                "unrecognized or ambiguous SecureBootProfile '{raw}'"
            ))),
        }
    }

    /// Fail-safe profile string parser (`"A"`, `"B"`, `"C"`, `"no_secure_boot"`, `"legacy_bios"`).
    ///
    /// Normalizes all whitespace and punctuation into uppercase tokens; ANY token or label
    /// referencing Profile A/B (`A`, `B`, `PROFILE_A`, `PROFILE_B`, `SHIM`, `MOK`, `CUSTOM_PK`)
    /// ALWAYS takes precedence over Profile C tokens so mixed/contradictory strings like
    /// `"C_profile_a"`, `"Profile A no_sb"`, or `"B_shim_mok_measured"` never downgrade.
    /// Unknown/ambiguous inputs fail safe to [`Self::ProfileA`] (requiring Secure Boot).
    #[must_use]
    pub fn from_str_loose(raw: &str) -> Self {
        if let Ok(exact) = Self::parse_strict(raw) {
            return exact;
        }
        let (joined, tokens) = normalize_profile_tokens(raw);
        let has_tok = |needle: &str| tokens.iter().any(|t| t == needle);

        let explicit_b = has_tok("B")
            || has_tok("PROFILEB")
            || has_tok("SHIM")
            || has_tok("MOK")
            || joined.contains("PROFILE_B");
        let explicit_a = has_tok("A")
            || has_tok("PROFILEA")
            || joined.contains("PROFILE_A")
            || joined.contains("CUSTOM_PK");
        if explicit_b {
            return Self::ProfileB;
        }
        if explicit_a {
            return Self::ProfileA;
        }
        let negated_sb = joined.contains("NO_SECURE_BOOT")
            || joined.contains("NO_SB")
            || has_tok("NOSB")
            || joined.contains("SECURE_BOOT_OFF")
            || joined.contains("DISABLED_SECURE_BOOT");
        if negated_sb {
            return Self::MeasuredNoSecureBoot;
        }
        if joined.contains("SECURE_BOOT") || joined.contains("UEFI_SB") {
            return Self::ProfileA;
        }
        if has_tok("C") || has_tok("PROFILEC") || joined.contains("PROFILE_C") {
            return Self::MeasuredNoSecureBoot;
        }
        // Fail safe to strict UEFI Secure Boot on any remaining unrecognized/ambiguous string.
        Self::ProfileA
    }

    /// Canonical short label (`"A"`, `"B"`, or `"C"`).
    #[must_use]
    pub const fn short_name(self) -> &'static str {
        match self {
            Self::ProfileA => "A",
            Self::ProfileB => "B",
            Self::MeasuredNoSecureBoot => "C",
        }
    }

    /// Whether firmware UEFI Secure Boot enforcement is required for this profile.
    #[must_use]
    pub const fn requires_secure_boot(self) -> bool {
        matches!(self, Self::ProfileA | Self::ProfileB)
    }

    /// Enrolled platform PCR indices for this boot profile.
    #[must_use]
    pub fn platform_pcr_indices(self) -> Vec<u8> {
        match self {
            Self::ProfileA => vec![0, 2, 7, 8, 9],
            Self::ProfileB => vec![0, 2, 7, 8, 9, 14],
            Self::MeasuredNoSecureBoot => vec![0, 2, 8, 9],
        }
    }
}

/// Comparison operator for `TPM2_PolicyNV`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyNvOp {
    /// `NV_value <= operand_b` (used for anti-rollback: `NV_MIN_VER <= UKI_SVN`).
    UnsignedLe,
    /// `NV_value >= operand_b`.
    UnsignedGe,
    /// `NV_value == operand_b`.
    Eq,
}

impl PolicyNvOp {
    /// Canonical TPM2 operation tag for digest extension.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsignedLe => "UNSIGNED_LE",
            Self::UnsignedGe => "UNSIGNED_GE",
            Self::Eq => "EQ",
        }
    }
}

/// Signature algorithm accepted by `TPM2_PolicyAuthorize`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyAuthorizeAlg {
    /// Ed25519 signature over `SHA256(approved_policy || policy_ref)`.
    Ed25519Sha256,
    /// HMAC-SHA256 signature over `SHA256(approved_policy || policy_ref)` or direct subpolicy.
    HmacSha256,
}

/// Errors returned by the Software TPM 2.0 engine.
#[derive(Debug, Error)]
pub enum TpmError {
    /// PCR index outside `0..24`.
    #[error("invalid PCR index: {0}")]
    InvalidPcrIndex(u8),
    /// NV index not defined.
    #[error("NV index 0x{0:08x} not defined")]
    NvNotDefined(u32),
    /// Sealed object handle not found.
    #[error("sealed handle 0x{0:08x} not found")]
    ObjectNotFound(u32),
    /// Key handle not found.
    #[error("key handle 0x{0:08x} not found")]
    KeyNotFound(u32),
    /// Session handle unknown or inactive.
    #[error("policy session inactive or not found")]
    InactiveSession,
    /// Session `policyDigest` did not match expected composite or object `authPolicy`.
    #[error("TPM policy mismatch: {0}")]
    PolicyMismatch(String),
    /// `TPM2_PolicyNV` comparison failed (UKI anti-rollback violation).
    #[error("TPM_ROLLBACK_DENIED_POLICY_NV: NV 0x{nv_index:08x} ({nv_value}) {op:?} operand ({operand_b}) failed")]
    PolicyNvDenied {
        nv_index: u32,
        nv_value: u64,
        operand_b: u64,
        op: PolicyNvOp,
    },
    /// `TPM2_PolicyAuthorize` signature or subpolicy verification failed.
    #[error("TPM_PCRSIG_CORRUPT_FAIL_CLOSED: {0}")]
    PolicyAuthorizeFailed(String),
    /// Mandatory object-level `TPMA_SESSION_ENCRYPT` violated during `TPM2_Unseal`.
    #[error("TPM_PLAINTEXT_UNSEAL_DENIED: TPMA_SESSION_ENCRYPT mandatory for handle 0x{0:08x}")]
    PlaintextUnsealDenied(u32),
    /// Caller nonce shorter than 16 bytes.
    #[error("TPM_SESSION_NONCE_WEAK: caller nonce length {0} < 16 bytes")]
    SessionNonceWeak(usize),
    /// Replayed caller nonce detected in anti-replay cache.
    #[error("TPM_SESSION_NONCE_REPLAY_DENIED: replayed session caller nonce rejected")]
    SessionNonceReplay,
    /// Second unseal attempted on a single-use Phase-0 policy session.
    #[error("TPM_SESSION_NONCE_REPLAY_DENIED: single-use Phase-0 session unseal replay denied")]
    SingleUseUnsealReplay,
    /// AEAD authentication tag mismatch during parameter decryption or canary unseal.
    #[error("AEAD authentication tag verification failed")]
    AeadAuthFailed,
    /// Salted session bound to a non-SRK handle.
    #[error("salted session must bind to SRK_HANDLE (0x81000001), got 0x{0:08x}")]
    InvalidSaltedKeyHandle(u32),
    /// Underlying CSPRNG, encoding, or cryptographic error.
    #[error("cryptographic error: {0}")]
    CryptoError(String),
    /// Monotonic counter overflow.
    #[error("NV counter overflow at index 0x{0:08x}")]
    CounterOverflow(u32),
    /// Linux `/dev/tpmrm0` character device I/O error.
    #[error("TPM hardware I/O error: {0}")]
    HardwareIo(String),
    /// Malformed or unexpected TCG TPM 2.0 wire response.
    #[error("TPM hardware protocol error: {0}")]
    HardwareProtocol(String),
    /// Non-zero TCG TPM 2.0 response code returned by hardware TPM.
    #[error("TPM hardware returned error code 0x{0:08x}")]
    HardwareResponseCode(u32),
}

impl TpmError {
    /// Canonical machine-readable indicator code for this TPM error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::PolicyNvDenied { .. } => "TPM_ROLLBACK_DENIED_POLICY_NV",
            Self::PolicyAuthorizeFailed(_) => "TPM_PCRSIG_CORRUPT_FAIL_CLOSED",
            Self::PlaintextUnsealDenied(_) => "TPM_PLAINTEXT_UNSEAL_DENIED",
            Self::SessionNonceReplay | Self::SingleUseUnsealReplay => {
                "TPM_SESSION_NONCE_REPLAY_DENIED"
            }
            Self::SessionNonceWeak(_) => "TPM_SESSION_NONCE_WEAK",
            Self::PolicyMismatch(_) => "TPM_UNSEAL_DENIED_PCR_MISMATCH",
            _ => "TPM_PHASE0_ATTESTATION_DENIED",
        }
    }
}

/// Errors raised by UEFI Secure Boot or Guardian UKI stub invariants.
#[derive(Debug, Error)]
pub enum SecureBootError {
    /// UEFI Secure Boot is disabled.
    #[error("UEFI Secure Boot is disabled; refusing Guardian boot")]
    Disabled,
    /// UKI Authenticode digest is listed in `dbx`.
    #[error("UKI Authenticode digest is revoked in dbx")]
    RevokedInDbx,
    /// UKI signer public key is not enrolled in `db` (Profile A) or `MokList` (Profile B).
    #[error("UKI signer not enrolled in trusted database: {0}")]
    UntrustedSigner(String),
    /// UKI Authenticode signature failed verification.
    #[error("UKI Authenticode signature invalid")]
    InvalidAuthenticodeSignature,
    /// External UEFI `LoadOptions` injected into an immutable Guardian UKI.
    #[error("UKI_CMDLINE_INJECTION_DENIED: external UEFI LoadOptions rejected ({0})")]
    LoadOptionsRejected(String),
    /// Forbidden debug/shell/bypass token detected in UKI `.cmdline`.
    #[error("UKI_CMDLINE_INJECTION_DENIED: forbidden UKI .cmdline token '{0}'")]
    ForbiddenCmdlineToken(String),
    /// UKI A/B slot mismatch (slot swap attack).
    #[error("UKI_AB_SLOT_MISMATCH_DENIED: expected slot '{expected}', UKI declares '{actual}'")]
    AbSlotMismatch { expected: String, actual: String },
}

impl SecureBootError {
    /// Canonical machine-readable indicator code for this Secure Boot / UKI error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::LoadOptionsRejected(_) | Self::ForbiddenCmdlineToken(_) => {
                "UKI_CMDLINE_INJECTION_DENIED"
            }
            Self::AbSlotMismatch { .. } => "UKI_AB_SLOT_MISMATCH_DENIED",
            _ => "TPM_SECURE_BOOT_VIOLATION",
        }
    }
}

/// Single frame recorded by [`crate::tpm2::TpmBusTap`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TpmBusFrame {
    pub direction: String,
    pub command: String,
    pub encrypted: bool,
    pub wire_bytes: Vec<u8>,
}

/// Encrypted envelope returned by `SoftwareTpm2::unseal`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnsealEnvelope {
    pub encrypted: bool,
    pub handle: u32,
    pub session_handle: u32,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub tag: Vec<u8>,
}

/// Signed `TPM2_Quote` attestation body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuoteAttest {
    pub magic: String,
    #[serde(rename = "type")]
    pub attest_type: String,
    pub ak_pub_sha256: String,
    pub qualifying_data_hex: String,
    pub reset_count: u64,
    pub pcr_indices: Vec<u8>,
    pub pcr_digest_hex: String,
}

/// Complete `TPM2_Quote` bundle with canonical serialized bytes and Ed25519 signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuoteBundle {
    pub attest: QuoteAttest,
    pub attest_bytes_hex: String,
    pub signature_hex: String,
    pub ak_pub_hex: String,
}

/// AEAD-sealed personal canary blob stored at enrollment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedCanaryBlob {
    pub nonce_hex: String,
    pub ct_hex: String,
    pub tag_hex: String,
}

/// Drifted platform PCR entry emitted on firmware / OpROM / Secure Boot drift.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftedPcr {
    pub pcr: u8,
    pub expected_hex: String,
    pub actual_hex: String,
}

/// High-level Phase-0 Supervisor outcome status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase0Status {
    #[serde(rename = "ATTESTED_AND_LATCHED")]
    AttestedAndLatched,
    #[serde(rename = "DENIED")]
    Denied,
    #[serde(rename = "ESCALATE")]
    Escalate,
}

/// Watchdog arming telemetry returned at Phase-0 startup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogArmInfo {
    pub hw_wdt_available: bool,
    pub driver: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_s: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nowayout: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

/// Watchdog recovery reset event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogEvent {
    pub tier: String,
    pub reason: String,
    pub elapsed_s: f64,
    pub reset_triggered: bool,
    pub next_boot_target: String,
}

/// Full outcome returned by `HearthBootSupervisor::run_phase0`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Phase0Outcome {
    pub status: Phase0Status,
    pub phase: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uki_svn: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nv_min_ver: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch_hotp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtc_totp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardware_rtc_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prior_observed_rtc_unix: Option<i64>,
    pub rtc_regression_detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub personal_canary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identicon_5x5: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sas_words: Option<[String; 3]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_nonce_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ephemeral_pub_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase0_quote: Option<QuoteBundle>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pcr11_post_latch_hex: Option<String>,
    pub proof_seed_zeroized: bool,
    pub phase0_cleared_bootnext: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot_next_current: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watchdog: Option<WatchdogArmInfo>,
    pub phase0_latency_ms: f64,
    pub luks_prompt_allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub escalation_banner: Option<String>,
    pub silent_bypass: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drifted_pcrs: Vec<DriftedPcr>,
}

/// Phase-2 signed attestation bundle tying a scan report to the Phase-0 TPM quote.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Phase2Bundle {
    pub schema: String,
    pub scan_epoch: u64,
    pub boot_nonce_hex: String,
    pub verdict: String,
    pub report_sha256: String,
    pub ephemeral_pub_hex: String,
    pub ephemeral_sig_hex: String,
    pub phase0_quote: QuoteBundle,
    pub critical_verdict_hold: bool,
    pub next_action: String,
}

/// Structured security finding emitted by `hearth-tpm-attest` for downstream integration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TpmFinding {
    pub code: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    pub severity: String,
    pub category: String,
    pub path: String,
    pub summary: String,
    pub evidence: serde_json::Value,
}

// =============================================================================
// UKI Manifest & hearth-recovery Audit Types
// =============================================================================

/// A/B ESP slot descriptor inside a UKI build manifest.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UkiAbSlots {
    #[serde(default)]
    pub active_path: String,
    #[serde(default)]
    pub standby_path: String,
    #[serde(default)]
    pub uki_svn: u64,
    #[serde(default = "default_one")]
    pub nv_min_ver: u64,
}

const fn default_one() -> u64 {
    1
}

/// Guardian UKI manifest input for `uki::verify_uki_manifest`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UkiManifestInput {
    #[serde(default)]
    pub kconfig: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub kconfig_text: Option<String>,
    #[serde(default)]
    pub cmdline: String,
    #[serde(default)]
    pub sections: Vec<String>,
    #[serde(default)]
    pub ab_slots: Option<UkiAbSlots>,
}

/// Individual UKI hardening invariant violation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UkiViolation {
    pub code: String,
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_sections: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Result of auditing a Guardian UKI build manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UkiAuditReport {
    pub compliant: bool,
    pub violation_count: usize,
    pub violations: Vec<UkiViolation>,
}

/// Single finding from auditing `hearth-recovery.service` / `main.rs` (`H-01`/`H-02`/`H-03`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HearthRecoveryFinding {
    pub id: String,
    pub code: String,
    pub severity: String,
    pub file: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Aggregate result of auditing `hearth-recovery.service` and `main.rs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HearthRecoveryAuditReport {
    pub audit_pass: bool,
    pub finding_count: usize,
    pub findings: Vec<HearthRecoveryFinding>,
}

// =============================================================================
// `hearthboot-h1-scenario-v1` & `tpm_ctx.json` Deserialization Schema
// =============================================================================

/// Top-level `hearthboot-h1-scenario-v1` JSON document matching both
/// `gen_boot_crossview_arena.py` (`H1-01..07`, `BYP5-01`, `NEG-H1`) and
/// `gen_apt_wargame.py` (`tpm_ctx.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct H1Scenario {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub scenario_id: String,
    #[serde(default)]
    pub attack_class: String,
    #[serde(default)]
    pub variant: String,
    #[serde(default)]
    pub enrolled: Option<ScenarioEnrolled>,
    #[serde(default)]
    pub boot_state: Option<ScenarioBootState>,
    #[serde(default)]
    pub attack_actions: Vec<ScenarioAttackAction>,
    #[serde(default)]
    pub replay_attempt: Option<ScenarioReplayAttempt>,
    #[serde(default)]
    pub post_latch_attack: Option<ScenarioPostLatchAttack>,
    #[serde(default)]
    pub watchdog_fault_injection: Option<ScenarioWatchdogFaultInjection>,
    #[serde(default)]
    pub subcases: Vec<serde_json::Value>,
    #[serde(default)]
    pub profiles: BTreeMap<String, ScenarioEnrolled>,
    #[serde(default)]
    pub cycles: Vec<ScenarioCleanCycle>,
    #[serde(default)]
    pub require_encrypted_unseal: Option<bool>,
}

/// Enrolled TPM platform configuration inside a scenario JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioEnrolled {
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub platform_pcr_indices: Vec<u8>,
    #[serde(default)]
    pub enrolled_platform_pcrs: BTreeMap<String, String>,
    #[serde(default)]
    pub platform_policy_digest: String,
    #[serde(default)]
    pub tpm_objects: ScenarioTpmObjects,
    #[serde(default)]
    pub tpm_nv: ScenarioTpmNv,
    #[serde(default)]
    pub uki_releases: BTreeMap<String, ScenarioUkiConfig>,
}

/// Enrolled TPM object secrets/metadata inside a scenario JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioTpmObjects {
    #[serde(default)]
    pub srk_handle: String,
    #[serde(default)]
    pub srk_secret_hex: String,
    #[serde(default)]
    pub guardian_ak_handle: String,
    #[serde(default)]
    pub guardian_ak_key_hex: String,
    #[serde(default)]
    pub proof_seed_handle: String,
    #[serde(default)]
    pub proof_seed_hex: String,
    #[serde(default)]
    pub policy_signing_key_hex: String,
    #[serde(default)]
    pub sealed_canary_phrase: String,
    #[serde(default)]
    pub sealed_canary_ciphertext_hex: String,
    #[serde(default)]
    pub lsk_key_hex: Option<String>,
}

/// Enrolled TPM NV counter state inside a scenario JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioTpmNv {
    #[serde(default = "default_one")]
    pub nv_min_ver: u64,
    #[serde(default)]
    pub nv_scan_epoch: u64,
    #[serde(default)]
    pub last_rtc_utc: i64,
}

/// UEFI firmware boot variables inside a scenario JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioUefiConfig {
    #[serde(default)]
    pub profile: String,
    #[serde(default = "default_true")]
    pub secure_boot: bool,
    #[serde(default)]
    pub boot_order: Vec<String>,
    #[serde(default)]
    pub boot_entries: BTreeMap<String, String>,
    #[serde(default)]
    pub boot_next: Option<String>,
    #[serde(default = "default_true")]
    pub boot_next_auto_clear: bool,
    #[serde(default)]
    pub load_options: String,
}

const fn default_true() -> bool {
    true
}

/// `.pcrsig` descriptor inside a scenario UKI block.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioPcrsig {
    #[serde(default)]
    pub alg: String,
    #[serde(default)]
    pub policy_ref: String,
    #[serde(default)]
    pub uki_svn: u64,
    #[serde(default)]
    pub expected_pcr4: String,
    #[serde(default)]
    pub expected_pcr11: String,
    #[serde(default)]
    pub subpolicy_digest: String,
    #[serde(default)]
    pub sig_hex: String,
    #[serde(default)]
    pub corrupt: bool,
}

/// Active UKI metadata inside a scenario JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioUkiConfig {
    #[serde(default)]
    pub slot: String,
    #[serde(default)]
    pub esp_path: String,
    #[serde(default)]
    pub uki_svn: u64,
    #[serde(default)]
    pub osrel: String,
    #[serde(default)]
    pub cmdline: String,
    #[serde(default)]
    pub sbat: String,
    #[serde(default)]
    pub kernel_config: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub authenticode_valid: bool,
    #[serde(default)]
    pub signed_by: String,
    #[serde(default)]
    pub expected_pcrs: BTreeMap<String, String>,
    #[serde(default)]
    pub pcrsig: Option<ScenarioPcrsig>,
}

/// Runtime boot state inside a scenario JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioBootState {
    #[serde(default)]
    pub boot_mode: String,
    #[serde(default = "default_true")]
    pub cold_reset: bool,
    #[serde(default)]
    pub uefi: Option<ScenarioUefiConfig>,
    #[serde(default)]
    pub active_uki: Option<ScenarioUkiConfig>,
    #[serde(default)]
    pub runtime_pcrs: BTreeMap<String, String>,
    #[serde(default)]
    pub rtc_utc: Option<i64>,
    #[serde(default)]
    pub expected_epoch: Option<u64>,
    #[serde(default)]
    pub expected_hotp: Option<String>,
}

/// Individual attack action inside a scenario JSON.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioAttackAction {
    #[serde(default)]
    pub op: String,
    #[serde(default)]
    pub handle: Option<String>,
    #[serde(default)]
    pub session_encrypted: Option<bool>,
    #[serde(default)]
    pub qualifying_data_hex: Option<String>,
    #[serde(default)]
    pub caller: Option<String>,
}

/// RTC rollback replay attempt payload (`H1-04`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioReplayAttempt {
    #[serde(default)]
    pub previously_observed_epoch: u64,
    #[serde(default)]
    pub previously_observed_rtc_utc: i64,
    #[serde(default)]
    pub replayed_hotp_code: String,
    #[serde(default)]
    pub replayed_totp_code: String,
    #[serde(default)]
    pub rolled_back_rtc_utc: i64,
    #[serde(default)]
    pub expected_new_epoch: u64,
    #[serde(default)]
    pub expected_new_hotp_code: String,
}

/// Post-latch extraction attack payload (`H1-05`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioPostLatchAttack {
    #[serde(default)]
    pub latch_domain: String,
    #[serde(default)]
    pub latch_digest_hex: String,
    #[serde(default)]
    pub expected_post_latch_pcr11: String,
    #[serde(default)]
    pub attacker_ops_in_phase1: Vec<ScenarioAttackAction>,
}

/// Watchdog fault injection subcase (`H1-06`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioWatchdogSubcase {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub hw_wdt_available: bool,
    #[serde(default)]
    pub wdt_driver: Option<String>,
    #[serde(default)]
    pub wdt_timeout_seconds: f64,
    #[serde(default)]
    pub parser_hang_seconds: f64,
    #[serde(default)]
    pub progress_counter_advancing: bool,
    #[serde(default)]
    pub expected_recovery_tier: String,
    #[serde(default)]
    pub expected_recovery_seconds_max: f64,
    #[serde(default)]
    pub expected_next_boot_entry: String,
}

/// Watchdog fault injection container (`H1-06`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioWatchdogFaultInjection {
    #[serde(default)]
    pub subcases: Vec<ScenarioWatchdogSubcase>,
}

/// Clean boot cycle entry (`NEG-H1`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScenarioCleanCycle {
    #[serde(default)]
    pub cycle_index: u64,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub uki_svn: u64,
    #[serde(default)]
    pub upgrade_nv_min_ver_to: Option<u64>,
    #[serde(default)]
    pub expected_epoch: u64,
    #[serde(default)]
    pub expected_hotp: String,
    #[serde(default)]
    pub rtc_utc: i64,
    #[serde(default = "default_true")]
    pub boot_next_auto_clear: bool,
    #[serde(default = "default_true")]
    pub session_encrypted: bool,
}

/// Complete machine-readable evaluation report emitted by `evaluate_h1_scenario`
/// and `examples/tpm_attest_cli.rs` (matching `hearthboot-h1-eval-v1` + `findings`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioEvaluationReport {
    pub schema: String,
    pub scenario_id: String,
    pub verdict: String,
    pub exit_code: i32,
    pub indicators: Vec<String>,
    pub findings: Vec<TpmFinding>,
    pub phase0_latencies_ms: Vec<f64>,
    pub stub_latencies_ms: Vec<f64>,
    pub bus_plaintext_leaks: usize,
    pub phase0_latched: bool,
    pub proof_seed_zeroized: bool,
    pub evidence: serde_json::Value,
}
