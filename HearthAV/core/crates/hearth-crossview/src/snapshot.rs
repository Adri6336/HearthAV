//! Canonical `hearthboot-live-snap-v1` signer, constant-time HMAC-SHA256 verifier,
//! hash-chain continuity validator, and causal timestamp integrity checker.
//!
//! Closes `CV-CHAIN` (`CV_SNAPSHOT_MALFORMED`, `CV_SNAPSHOT_SIG_INVALID`,
//! `CV_SNAPSHOT_CHAIN_BROKEN`, `CV_SNAPSHOT_SEQ_ROLLBACK`) and `BYP5-02`
//! (`CV_SNAPSHOT_TIMESTAMP_ROLLBACK`, `CV_SNAPSHOT_TIMESTAMP_STALE`).

use crate::sanitize::{canonical_json_bytes, sanitize_json_map, sanitize_str};
use crate::types::{CrossViewError, Finding, SeverityTier, SNAPSHOT_SCHEMA};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use subtle::ConstantTimeEq;

/// Expected metadata from the prior verified offline baseline (`V_prev`) for chain verification.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrevSnapshotMeta {
    pub snap_seq: Option<u64>,
    pub snap_sha256: Option<String>,
    pub utc_epoch_ns: Option<u64>,
}

/// Result returned by [`verify_live_snapshot`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotVerifyResult {
    pub valid: bool,
    pub snapshot: Option<Value>,
    pub snap_sha256: Option<String>,
    pub findings: Vec<Finding>,
}

/// Pure-Rust RFC 2104 HMAC-SHA256 using `sha2::Sha256` (zero `unsafe`, zero indexing).
#[must_use]
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        for (dst, src) in key_block.iter_mut().zip(digest.iter()) {
            *dst = *src;
        }
    } else {
        for (dst, src) in key_block.iter_mut().zip(key.iter()) {
            *dst = *src;
        }
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5Cu8; BLOCK_SIZE];
    for ((ip, op), &kb) in ipad.iter_mut().zip(opad.iter_mut()).zip(key_block.iter()) {
        *ip ^= kb;
        *op ^= kb;
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    for (dst, src) in out.iter_mut().zip(outer_digest.iter()) {
        *dst = *src;
    }
    out
}

/// Constant-time HMAC-SHA256 verification powered by `subtle::ConstantTimeEq`.
#[must_use]
pub fn hmac_sha256_verify(key: &[u8], message: &[u8], provided_sig: &[u8]) -> bool {
    if provided_sig.len() != 32 {
        return false;
    }
    let expected = hmac_sha256(key, message);
    bool::from(expected.ct_eq(provided_sig))
}

/// Compute canonical SHA-256 hex digest of a snapshot JSON object excluding `"signature"`.
pub fn compute_snapshot_digest(snapshot: &Value) -> Result<String, CrossViewError> {
    let Some(obj) = snapshot.as_object() else {
        return Err(CrossViewError::InvalidFormat(
            "snapshot must be a JSON object".to_string(),
        ));
    };
    let mut body = Map::with_capacity(obj.len());
    for (k, v) in obj {
        if k != "signature" {
            body.insert(k.clone(), v.clone());
        }
    }
    let payload = canonical_json_bytes(&Value::Object(body));
    Ok(hex::encode(Sha256::digest(payload)))
}

/// Sign a `hearthboot-live-snap-v1` JSON object using `"HMAC-SHA256"` or `"HMAC-SHA256-LSK"`.
///
/// Returns a new signed `Value::Object` without mutating `snapshot_body`.
pub fn sign_live_snapshot(
    snapshot_body: &Value,
    signing_key: &[u8],
    alg: &str,
    key_handle: &str,
) -> Result<Value, CrossViewError> {
    if alg != "HMAC-SHA256" && alg != "HMAC-SHA256-LSK" {
        return Err(CrossViewError::UnsupportedAlgorithm(alg.to_string()));
    }
    if signing_key.is_empty() {
        return Err(CrossViewError::InvalidKey(
            "signing key must be non-empty".to_string(),
        ));
    }
    let Some(obj) = snapshot_body.as_object() else {
        return Err(CrossViewError::InvalidFormat(
            "snapshot body must be a JSON object".to_string(),
        ));
    };

    let mut body = Map::with_capacity(obj.len().saturating_add(1));
    for (k, v) in obj {
        if k != "signature" {
            body.insert(k.clone(), v.clone());
        }
    }
    let payload = canonical_json_bytes(&Value::Object(body.clone()));
    let sig_hex = hex::encode(hmac_sha256(signing_key, &payload));

    let mut sig_obj = Map::new();
    sig_obj.insert("alg".to_string(), Value::String(alg.to_string()));
    sig_obj.insert(
        "key_handle".to_string(),
        Value::String(key_handle.to_string()),
    );
    sig_obj.insert("sig_hex".to_string(), Value::String(sig_hex));
    body.insert("signature".to_string(), Value::Object(sig_obj));

    Ok(Value::Object(body))
}

/// Safely load an LSK HMAC key file using `O_NOFOLLOW | O_CLOEXEC` and bounded reads.
///
/// Supports either:
/// - 64-char ASCII hex key (with optional trailing whitespace/newline) -> 32 decoded bytes
/// - Raw binary key bytes (`16..=4096` bytes)
pub fn load_lsk_key(path: &Path) -> Result<Vec<u8>, CrossViewError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > 4096 {
        return Err(CrossViewError::InvalidKey(format!(
            "invalid LSK key file type or size at {}",
            path.display()
        )));
    }
    let mut raw = Vec::new();
    file.take(4097).read_to_end(&mut raw)?;
    if raw.len() > 4096 {
        return Err(CrossViewError::InvalidKey(
            "LSK key exceeds 4096-byte limit".to_string(),
        ));
    }
    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return hex::decode(trimmed)
                .map_err(|e| CrossViewError::InvalidKey(format!("invalid hex key: {e}")));
        }
    }
    if raw.len() < 16 {
        return Err(CrossViewError::InvalidKey(
            "LSK key must be at least 16 bytes".to_string(),
        ));
    }
    Ok(raw)
}

fn make_snap_finding(
    code: &str,
    severity: SeverityTier,
    summary: String,
    evidence: Map<String, Value>,
    aliases: &[&str],
) -> Finding {
    Finding {
        code: code.to_string(),
        aliases: aliases.iter().map(|s| (*s).to_string()).collect(),
        severity,
        category: "cross_view_snapshot".to_string(),
        path: "/var/lib/hearthav/snapshots/latest.json".to_string(),
        summary: sanitize_str(&summary),
        evidence: sanitize_json_map(evidence),
    }
}

fn fail_result(
    code: &str,
    severity: SeverityTier,
    summary: String,
    evidence: Map<String, Value>,
    aliases: &[&str],
) -> SnapshotVerifyResult {
    SnapshotVerifyResult {
        valid: false,
        snapshot: None,
        snap_sha256: None,
        findings: vec![make_snap_finding(code, severity, summary, evidence, aliases)],
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Strict fail-closed verification of a `hearthboot-live-snap-v1` JSON payload.
///
/// Validates:
/// 1. Strict RFC 8259 UTF-8 JSON parsing (`CV_SNAPSHOT_MALFORMED`)
/// 2. Structural schema & field types (`CV_SNAPSHOT_MALFORMED`)
/// 3. Constant-time HMAC-SHA256 / HMAC-SHA256-LSK signature verification (`CV_SNAPSHOT_SIG_INVALID`)
/// 4. Monotonic `snap_seq` (`CV_SNAPSHOT_SEQ_ROLLBACK`), `prev_snap_sha256` hash-chain continuity
///    (`CV_SNAPSHOT_CHAIN_BROKEN`), and monotonic `utc_epoch_ns` (`CV_SNAPSHOT_TIMESTAMP_ROLLBACK`)
/// 5. Internal causal timestamp sanity: no entry inside `tier_a_inventory` may have
///    `ctime_ns > utc_epoch_ns` (`CV_SNAPSHOT_TIMESTAMP_STALE`)
#[must_use]
pub fn verify_live_snapshot(
    raw_json: &[u8],
    verify_key: Option<&[u8]>,
    prev_meta: Option<&PrevSnapshotMeta>,
) -> SnapshotVerifyResult {
    // 1. Strict UTF-8 + RFC 8259 JSON parse (serde_json rejects NaN, Infinity, lone surrogates, truncation)
    let text = match std::str::from_utf8(raw_json) {
        Ok(s) => s,
        Err(exc) => {
            let mut ev = Map::new();
            ev.insert("error".to_string(), Value::String(exc.to_string()));
            return fail_result(
                "CV_SNAPSHOT_MALFORMED",
                SeverityTier::HighRisk,
                format!("Snapshot UTF-8 decode error: {exc}"),
                ev,
                &["CV_SNAPSHOT_CHAIN_BROKEN"],
            );
        }
    };

    let doc: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(exc) => {
            let mut ev = Map::new();
            ev.insert("error".to_string(), Value::String(exc.to_string()));
            return fail_result(
                "CV_SNAPSHOT_MALFORMED",
                SeverityTier::HighRisk,
                format!("Snapshot JSON decode error: {exc}"),
                ev,
                &["CV_SNAPSHOT_CHAIN_BROKEN"],
            );
        }
    };

    // 2. Structural schema validation
    let Some(obj) = doc.as_object() else {
        let mut ev = Map::new();
        ev.insert("schema".to_string(), Value::Null);
        return fail_result(
            "CV_SNAPSHOT_MALFORMED",
            SeverityTier::HighRisk,
            format!("Invalid or missing snapshot schema (expected {SNAPSHOT_SCHEMA})"),
            ev,
            &["CV_SNAPSHOT_CHAIN_BROKEN"],
        );
    };

    if obj.get("schema").and_then(Value::as_str) != Some(SNAPSHOT_SCHEMA) {
        let mut ev = Map::new();
        ev.insert(
            "schema".to_string(),
            obj.get("schema").cloned().unwrap_or(Value::Null),
        );
        return fail_result(
            "CV_SNAPSHOT_MALFORMED",
            SeverityTier::HighRisk,
            format!("Invalid or missing snapshot schema (expected {SNAPSHOT_SCHEMA})"),
            ev,
            &["CV_SNAPSHOT_CHAIN_BROKEN"],
        );
    }

    let Some(snap_seq) = obj.get("snap_seq").and_then(Value::as_u64) else {
        let mut ev = Map::new();
        ev.insert("field".to_string(), Value::String("snap_seq".to_string()));
        return fail_result(
            "CV_SNAPSHOT_MALFORMED",
            SeverityTier::HighRisk,
            "Snapshot field 'snap_seq' missing, negative, or wrong type".to_string(),
            ev,
            &["CV_SNAPSHOT_CHAIN_BROKEN"],
        );
    };

    let Some(prev_hex) = obj.get("prev_snap_sha256").and_then(Value::as_str) else {
        let mut ev = Map::new();
        ev.insert(
            "field".to_string(),
            Value::String("prev_snap_sha256".to_string()),
        );
        return fail_result(
            "CV_SNAPSHOT_MALFORMED",
            SeverityTier::HighRisk,
            "Snapshot field 'prev_snap_sha256' missing or wrong type".to_string(),
            ev,
            &["CV_SNAPSHOT_CHAIN_BROKEN"],
        );
    };

    if !is_hex64(prev_hex) {
        let mut ev = Map::new();
        let preview: String = prev_hex.chars().take(80).collect();
        ev.insert("prev_snap_sha256".to_string(), Value::String(preview));
        return fail_result(
            "CV_SNAPSHOT_MALFORMED",
            SeverityTier::HighRisk,
            "Malformed prev_snap_sha256 hex digest".to_string(),
            ev,
            &["CV_SNAPSHOT_CHAIN_BROKEN"],
        );
    }

    let Some(utc_epoch_ns) = obj.get("utc_epoch_ns").and_then(Value::as_u64) else {
        let mut ev = Map::new();
        ev.insert(
            "field".to_string(),
            Value::String("utc_epoch_ns".to_string()),
        );
        return fail_result(
            "CV_SNAPSHOT_MALFORMED",
            SeverityTier::HighRisk,
            "Snapshot field 'utc_epoch_ns' missing, negative, or wrong type".to_string(),
            ev,
            &["CV_SNAPSHOT_CHAIN_BROKEN"],
        );
    };

    if obj.get("quiesced").and_then(Value::as_bool).is_none() {
        let mut ev = Map::new();
        ev.insert("field".to_string(), Value::String("quiesced".to_string()));
        return fail_result(
            "CV_SNAPSHOT_MALFORMED",
            SeverityTier::HighRisk,
            "Snapshot field 'quiesced' missing or wrong type".to_string(),
            ev,
            &["CV_SNAPSHOT_CHAIN_BROKEN"],
        );
    }

    let Some(inventory) = obj.get("tier_a_inventory").and_then(Value::as_array) else {
        let mut ev = Map::new();
        ev.insert(
            "field".to_string(),
            Value::String("tier_a_inventory".to_string()),
        );
        return fail_result(
            "CV_SNAPSHOT_MALFORMED",
            SeverityTier::HighRisk,
            "Snapshot field 'tier_a_inventory' missing or wrong type".to_string(),
            ev,
            &["CV_SNAPSHOT_CHAIN_BROKEN"],
        );
    };

    for (idx, item) in inventory.iter().enumerate() {
        let ok = item
            .as_object()
            .and_then(|m| m.get("path"))
            .and_then(Value::as_str)
            .is_some();
        if !ok {
            let mut ev = Map::new();
            ev.insert("index".to_string(), Value::from(idx));
            return fail_result(
                "CV_SNAPSHOT_MALFORMED",
                SeverityTier::HighRisk,
                format!("Malformed tier_a_inventory entry at index {idx}"),
                ev,
                &["CV_SNAPSHOT_CHAIN_BROKEN"],
            );
        }
    }

    let Some(sig_obj) = obj.get("signature").and_then(Value::as_object) else {
        let mut ev = Map::new();
        ev.insert("field".to_string(), Value::String("signature".to_string()));
        return fail_result(
            "CV_SNAPSHOT_MALFORMED",
            SeverityTier::HighRisk,
            "Snapshot field 'signature' missing or wrong type".to_string(),
            ev,
            &["CV_SNAPSHOT_CHAIN_BROKEN"],
        );
    };

    // 3. Cryptographic signature verification
    let alg = sig_obj.get("alg").and_then(Value::as_str);
    let sig_hex = sig_obj.get("sig_hex").and_then(Value::as_str);
    let (Some(alg), Some(sig_hex)) = (alg, sig_hex) else {
        let mut ev = Map::new();
        ev.insert("signature".to_string(), Value::Object(sig_obj.clone()));
        return fail_result(
            "CV_SNAPSHOT_SIG_INVALID",
            SeverityTier::CriticalCompromise,
            "Missing signature alg or sig_hex".to_string(),
            ev,
            &["CV_SNAPSHOT_CHAIN_BROKEN"],
        );
    };

    if sig_hex.is_empty() {
        let mut ev = Map::new();
        ev.insert("signature".to_string(), Value::Object(sig_obj.clone()));
        return fail_result(
            "CV_SNAPSHOT_SIG_INVALID",
            SeverityTier::CriticalCompromise,
            "Empty signature sig_hex".to_string(),
            ev,
            &["CV_SNAPSHOT_CHAIN_BROKEN"],
        );
    }

    if let Some(top_sig_alg) = obj.get("sig_alg") {
        if top_sig_alg.as_str() != Some(alg) {
            let mut ev = Map::new();
            ev.insert("sig_alg".to_string(), top_sig_alg.clone());
            ev.insert("signature_alg".to_string(), Value::String(alg.to_string()));
            return fail_result(
                "CV_SNAPSHOT_SIG_INVALID",
                SeverityTier::CriticalCompromise,
                "Mismatched top-level sig_alg and signature.alg".to_string(),
                ev,
                &["CV_SNAPSHOT_CHAIN_BROKEN"],
            );
        }
    }

    let mut body_map = Map::with_capacity(obj.len());
    for (k, v) in obj {
        if k != "signature" {
            body_map.insert(k.clone(), v.clone());
        }
    }
    let payload_bytes = canonical_json_bytes(&Value::Object(body_map));
    let snap_sha256 = hex::encode(Sha256::digest(&payload_bytes));

    if alg != "HMAC-SHA256" && alg != "HMAC-SHA256-LSK" {
        let mut ev = Map::new();
        ev.insert("alg".to_string(), Value::String(alg.to_string()));
        ev.insert("snap_seq".to_string(), Value::from(snap_seq));
        ev.insert("snap_sha256".to_string(), Value::String(snap_sha256));
        return fail_result(
            "CV_SNAPSHOT_SIG_INVALID", SeverityTier::CriticalCompromise,
            format!("Unsupported snapshot signature algorithm ({alg})"), ev, &["CV_SNAPSHOT_CHAIN_BROKEN"],
        );
    }
    if let Some(key) = verify_key {
        let sig_ok = hex::decode(sig_hex)
            .map(|sig_bytes| hmac_sha256_verify(key, &payload_bytes, &sig_bytes))
            .unwrap_or(false);
        if !sig_ok {
            let mut ev = Map::new();
            ev.insert("alg".to_string(), Value::String(alg.to_string()));
            ev.insert("snap_seq".to_string(), Value::from(snap_seq));
            ev.insert("snap_sha256".to_string(), Value::String(snap_sha256));
            return fail_result(
                "CV_SNAPSHOT_SIG_INVALID", SeverityTier::CriticalCompromise,
                format!("Live snapshot cryptographic signature verification failed ({alg})"), ev, &["CV_SNAPSHOT_CHAIN_BROKEN"],
            );
        }
    } else {
        let mut ev = Map::new();
        ev.insert("alg".to_string(), Value::String(alg.to_string()));
        ev.insert("snap_seq".to_string(), Value::from(snap_seq));
        ev.insert("snap_sha256".to_string(), Value::String(snap_sha256));
        return fail_result(
            "CV_SNAPSHOT_SIG_UNVERIFIED", SeverityTier::HighRisk,
            format!("Live snapshot claims signature ({alg}) but no verification key was supplied"), ev, &["CV_SNAPSHOT_CHAIN_BROKEN"],
        );
    }

    // 4. Monotonic sequence, hash-chain continuity, and timestamp monotonicity checks
    let mut findings = Vec::new();
    if let Some(prev) = prev_meta {
        if let Some(prev_seq) = prev.snap_seq {
            if snap_seq <= prev_seq {
                let mut ev = Map::new();
                ev.insert("current_seq".to_string(), Value::from(snap_seq));
                ev.insert("previous_seq".to_string(), Value::from(prev_seq));
                findings.push(make_snap_finding(
                    "CV_SNAPSHOT_SEQ_ROLLBACK",
                    SeverityTier::HighRisk,
                    format!(
                        "Live snapshot sequence rolled back or replayed: current={snap_seq} <= previous={prev_seq}"
                    ),
                    ev,
                    &["CV_SNAPSHOT_CHAIN_BROKEN"],
                ));
            }
        }

        if let Some(ref expected_prev_hash) = prev.snap_sha256 {
            if !prev_hex.eq_ignore_ascii_case(expected_prev_hash) {
                let mut ev = Map::new();
                ev.insert(
                    "claimed_prev_sha256".to_string(),
                    Value::String(prev_hex.to_ascii_lowercase()),
                );
                ev.insert(
                    "expected_prev_sha256".to_string(),
                    Value::String(expected_prev_hash.to_ascii_lowercase()),
                );
                ev.insert("snap_seq".to_string(), Value::from(snap_seq));
                findings.push(make_snap_finding(
                    "CV_SNAPSHOT_CHAIN_BROKEN",
                    SeverityTier::HighRisk,
                    "Live snapshot hash chain broken: prev_snap_sha256 does not match prior snapshot digest"
                        .to_string(),
                    ev,
                    &[],
                ));
            }
        }

        if let Some(prev_ts) = prev.utc_epoch_ns {
            if prev_ts > 0 && utc_epoch_ns < prev_ts {
                let mut ev = Map::new();
                ev.insert("t_snap_ns".to_string(), Value::from(utc_epoch_ns));
                ev.insert("prev_utc_epoch_ns".to_string(), Value::from(prev_ts));
                ev.insert("snap_seq".to_string(), Value::from(snap_seq));
                findings.push(make_snap_finding(
                    "CV_SNAPSHOT_TIMESTAMP_ROLLBACK",
                    SeverityTier::CriticalCompromise,
                    format!(
                        "Live snapshot timestamp T_snap rolled back before TPM-anchored V_prev ({utc_epoch_ns} < {prev_ts}); possible causal-invariant gaming"
                    ),
                    ev,
                    &[],
                ));
            }
        }
    }

    // 5. Internal causal timestamp sanity: no file inside V_live can have ctime_ns > T_snap!
    if utc_epoch_ns > 0 {
        let mut future_entries = Vec::new();
        for item in inventory {
            if let Some(m) = item.as_object() {
                if let Some(ct) = m.get("ctime_ns").and_then(Value::as_u64) {
                    if ct > utc_epoch_ns {
                        let p = m
                            .get("path")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string();
                        future_entries.push(p);
                    }
                }
            }
        }
        if !future_entries.is_empty() {
            let count = future_entries.len();
            let sample: Vec<Value> = future_entries
                .into_iter()
                .take(8)
                .map(Value::String)
                .collect();
            let mut ev = Map::new();
            ev.insert("t_snap_ns".to_string(), Value::from(utc_epoch_ns));
            ev.insert("future_entry_count".to_string(), Value::from(count));
            ev.insert("sample_paths".to_string(), Value::Array(sample));
            findings.push(make_snap_finding(
                "CV_SNAPSHOT_TIMESTAMP_STALE",
                SeverityTier::CriticalCompromise,
                format!(
                    "Live snapshot T_snap ({utc_epoch_ns}) predates {count} file(s) already recorded inside V_live (artificially backdated/stale T_snap)"
                ),
                ev,
                &[],
            ));
        }
    }

    // 6. Baseline firmware/LUKS live_claims integrity check (exact parity with Python
    // crossview_snap.py): empty/missing live_claims MUST NOT silently pass verification.
    let live_claims_val = doc.get("live_claims");
    if !has_valid_baseline_live_claim(live_claims_val) {
        let present_keys: Vec<Value> = live_claims_val
            .and_then(Value::as_object)
            .map(|m| m.keys().map(|k| Value::String(k.clone())).collect())
            .unwrap_or_default();
        let mut ev = Map::new();
        ev.insert("present_keys".to_string(), Value::Array(present_keys));
        ev.insert(
            "expected_any_of".to_string(),
            Value::Array(
                [
                    "efi_secure_boot",
                    "efi_pk_sha256",
                    "efi_db_sha256",
                    "efi_boot_order",
                    "luks_active_keyslots",
                ]
                .into_iter()
                .map(|s| Value::String(s.to_string()))
                .collect(),
            ),
        );
        findings.push(make_snap_finding(
            "CV_FIRMWARE_CLAIM_MISSING",
            SeverityTier::HighRisk,
            "Live snapshot live_claims is empty or missing baseline firmware/LUKS claims"
                .to_string(),
            ev,
            &["CV_FIRMWARE_BOOT_DRIFT"],
        ));
    }

    SnapshotVerifyResult {
        valid: findings.is_empty(),
        snapshot: Some(doc),
        snap_sha256: Some(snap_sha256),
        findings,
    }
}

/// Return `true` iff `live_claims` contains at least one structurally valid baseline
/// firmware or LUKS claim (parity with Python `crossview_snap._has_valid_baseline_live_claim`).
fn has_valid_baseline_live_claim(claims: Option<&Value>) -> bool {
    let Some(obj) = claims.and_then(Value::as_object) else {
        return false;
    };
    if obj.is_empty() {
        return false;
    }
    if let Some(sb) = obj.get("efi_secure_boot").and_then(Value::as_u64) {
        if sb <= 1 {
            return true;
        }
    }
    if let Some(luks) = obj.get("luks_active_keyslots").and_then(Value::as_array) {
        if luks.iter().all(|v| v.as_u64().is_some()) {
            return true;
        }
    }
    for hash_key in ["efi_pk_sha256", "efi_db_sha256"] {
        if let Some(s) = obj.get(hash_key).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                return true;
            }
        }
    }
    if let Some(bo) = obj.get("efi_boot_order").and_then(Value::as_array) {
        if !bo.is_empty() && bo.iter().all(|v| v.as_str().is_some()) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_live_snapshot_fails_closed_without_key_for_hmac() {
        let key = b"0123456789abcdef0123456789abcdef";
        let body = serde_json::json!({
            "schema": SNAPSHOT_SCHEMA, "snap_seq": 1, "prev_snap_sha256": "0".repeat(64),
            "utc_epoch_ns": 1_700_000_500_000_000_000u64, "quiesced": true,
            "live_claims": {"efi_secure_boot": 1}, "tier_a_inventory": []
        });
        let Ok(signed) = sign_live_snapshot(&body, key, "HMAC-SHA256-LSK", "0x81000042") else { panic!("sign failed"); };
        let Ok(raw) = serde_json::to_vec(&signed) else { panic!("serialize failed"); };
        let res = verify_live_snapshot(&raw, None, None);
        assert!(!res.valid && res.snapshot.is_none());
        assert!(res.findings.iter().any(|f| f.code == "CV_SNAPSHOT_SIG_UNVERIFIED"));
        for bad_alg in ["NONE", "ED25519", ""] {
            let mut bad = body.clone();
            bad["sig_alg"] = Value::String(bad_alg.to_string());
            bad["signature"] = serde_json::json!({"alg": bad_alg, "sig_hex": "aa".repeat(32)});
            let raw_bad = serde_json::to_vec(&bad).unwrap_or_default();
            for vk in [None, Some(key.as_slice())] {
                let r = verify_live_snapshot(&raw_bad, vk, None);
                assert!(!r.valid && r.snapshot.is_none(), "alg={bad_alg:?} key={}", vk.is_some());
                assert!(r.findings.iter().any(|f| f.code == "CV_SNAPSHOT_SIG_INVALID" && f.severity == SeverityTier::CriticalCompromise));
            }
        }
    }
}
