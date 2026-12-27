// SPDX-License-Identifier: GPL-2.0-only
//! Zero-unsafe, zero-mount LUKS1 & LUKS2 header forensic parser.
//!
//! Inspects LUKS1 (592-byte big-endian binary header, 8 keyslots) and LUKS2 (4096-byte primary
//! and secondary binary headers with SHA-256 checksum verification plus JSON metadata parsing
//! for `keyslots`, `segments`, `digests`, and `tokens` including `systemd-tpm2`).
//!
//! Exposes structured [`LuksMetadata`] on [`crate::types::RawFsReport::luks_volumes`] so Stage 3
//! cross-view checks can detect hidden keyslot additions (`CV_FIRMWARE_BOOT_DRIFT`), while ALWAYS
//! emitting a fail-closed `FS_UNSUPPORTED_PARTITION` coverage gap for the locked encrypted payload.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]

use crate::reader::{read_u16_be, read_u32_be, read_u64_be, PartitionSlice};
use crate::types::{hex_encode, sanitize_str, LuksMetadata, ScanContext, Severity};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

const LUKS_MAGIC_PRIMARY: &[u8; 6] = b"LUKS\xba\xbe";
const LUKS_MAGIC_SECONDARY: &[u8; 6] = b"SKUL\xba\xbe";

const LUKS1_HEADER_SIZE: usize = 592;
const LUKS1_KEY_ENABLED: u32 = 0x00AC_71F3;
const LUKS1_KEY_DISABLED: u32 = 0x0000_DEAD;
const LUKS1_NUM_KEYSLOTS: usize = 8;

const LUKS2_BIN_HEADER_SIZE: usize = 4096;
const LUKS2_CSUM_OFFSET: usize = 0x1C0;
const LUKS2_CSUM_FIELD_LEN: usize = 64;
const LUKS2_MAX_HDR_SIZE: u64 = 4 * 1024 * 1024;
const LUKS2_MIN_HDR_SIZE: u64 = 16 * 1024;

fn read_cstr_ascii(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let raw = slice.get(..end).unwrap_or_default();
    sanitize_str(&String::from_utf8_lossy(raw)).trim().to_string()
}

fn sha256_luks2_header(raw: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    let csum_start = LUKS2_CSUM_OFFSET.min(raw.len());
    let csum_end = LUKS2_CSUM_OFFSET
        .saturating_add(LUKS2_CSUM_FIELD_LEN)
        .min(raw.len());
    if let Some(head) = raw.get(..csum_start) {
        hasher.update(head);
    }
    let zeros = [0u8; LUKS2_CSUM_FIELD_LEN];
    let zlen = csum_end.saturating_sub(csum_start);
    if let Some(zslice) = zeros.get(..zlen) {
        hasher.update(zslice);
    }
    if let Some(tail) = raw.get(csum_end..) {
        hasher.update(tail);
    }
    hasher.finalize().into()
}

fn parse_u64_json(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    v.as_str()?.trim().parse::<u64>().ok()
}

#[derive(Debug, Default)]
struct Luks2JsonSummary {
    keyslots: Vec<u32>,
    tokens: Vec<String>,
    has_tpm2_token: bool,
    root: Map<String, Value>,
}

fn extract_luks2_keyslots(json_area: &[u8]) -> Option<Luks2JsonSummary> {
    let json_end = json_area.iter().position(|&b| b == 0).unwrap_or(json_area.len());
    let json_slice = json_area.get(..json_end).unwrap_or_default();
    let Value::Object(root) = serde_json::from_slice::<Value>(json_slice).ok()? else {
        return None;
    };

    let mut keyslots = Vec::new();
    if let Some(ks_map) = root.get("keyslots").and_then(Value::as_object) {
        for slot_key in ks_map.keys() {
            if let Ok(slot_id) = slot_key.parse::<u32>() {
                keyslots.push(slot_id);
            }
        }
    }
    keyslots.sort_unstable();
    keyslots.dedup();

    let mut tokens = Vec::new();
    let mut has_tpm2_token = false;
    if let Some(tok_map) = root.get("tokens").and_then(Value::as_object) {
        for (tid, tval) in tok_map {
            let ttype = tval
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            if ttype.to_ascii_lowercase().contains("tpm2") {
                has_tpm2_token = true;
            }
            tokens.push(format!("{}:{}", sanitize_str(tid), sanitize_str(ttype)));
        }
        tokens.sort();
        tokens.dedup();
    }

    Some(Luks2JsonSummary {
        keyslots,
        tokens,
        has_tpm2_token,
        root,
    })
}

/// Inspect a LUKS1 or LUKS2 partition slice, record forensic findings & [`LuksMetadata`],
/// and ALWAYS emit the fail-closed `FS_UNSUPPORTED_PARTITION` coverage gap for locked payload.
pub fn scan_luks_partition(
    ctx: &mut ScanContext,
    pslice: &PartitionSlice<'_>,
    label: &str,
    type_guid: &str,
) -> LuksMetadata {
    let head = pslice.pread(0, LUKS2_BIN_HEADER_SIZE);
    let version = if head.get(0..6) == Some(LUKS_MAGIC_PRIMARY.as_slice()) {
        read_u16_be(&head, 6).unwrap_or(0)
    } else {
        0
    };

    let meta = match version {
        1 => parse_luks1(ctx, &head, label),
        2 => parse_luks2(ctx, pslice, &head, label),
        other => {
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::String(label.to_string()));
            ev.insert("version".to_string(), Value::from(other));
            ctx.add_gap(
                "LUKS_HEADER_UNSUPPORTED_OR_TRUNCATED",
                format!("LUKS partition {label} has unsupported or truncated version ({other})"),
                ev,
                &[],
                Some(&format!("luks:bad_ver:{label}")),
            );
            LuksMetadata {
                partition: label.to_string(),
                version: other,
                uuid: String::new(),
                label: None,
                cipher: None,
                active_keyslots: Vec::new(),
                total_keyslots: 0,
                has_tpm2_token: false,
                tokens: Vec::new(),
                header_valid: false,
            }
        }
    };

    if !meta.uuid.is_empty() {
        ctx.register_fs_uuid("luks", &meta.uuid, label);
    }
    ctx.luks_volumes.push(meta.clone());

    // Fail-closed invariant: encrypted LUKS payload cannot be inspected without unlocking.
    let mut gap_ev = Map::new();
    gap_ev.insert("partition".to_string(), Value::String(label.to_string()));
    gap_ev.insert("detected_fs".to_string(), Value::String("luks".to_string()));
    gap_ev.insert("type_guid".to_string(), Value::String(type_guid.to_string()));
    gap_ev.insert("size_bytes".to_string(), Value::from(pslice.size()));
    gap_ev.insert("luks_version".to_string(), Value::from(meta.version));
    gap_ev.insert("luks_uuid".to_string(), Value::String(meta.uuid.clone()));
    gap_ev.insert(
        "active_keyslots".to_string(),
        Value::Array(meta.active_keyslots.iter().map(|&k| Value::from(k)).collect()),
    );
    gap_ev.insert("has_tpm2_token".to_string(), Value::Bool(meta.has_tpm2_token));
    gap_ev.insert("header_valid".to_string(), Value::Bool(meta.header_valid));
    ctx.add_gap(
        "FS_UNSUPPORTED_PARTITION",
        format!(
            "Partition {label} is a locked LUKS{} container ({} bytes, active keyslots {:?}); encrypted payload uninspected",
            meta.version,
            pslice.size(),
            meta.active_keyslots
        ),
        gap_ev,
        &["RAWFS_UNSUPPORTED_FS", "LUKS_LOCKED_PAYLOAD"],
        Some(&format!("rawfs:unsupported_part:{label}:luks")),
    );

    meta
}

fn parse_luks1(ctx: &mut ScanContext, head: &[u8], label: &str) -> LuksMetadata {
    if head.len() < LUKS1_HEADER_SIZE {
        let mut ev = Map::new();
        ev.insert("partition".to_string(), Value::String(label.to_string()));
        ev.insert("actual_bytes".to_string(), Value::from(head.len() as u64));
        ctx.add_gap(
            "LUKS_HEADER_TRUNCATED",
            format!("LUKS1 header truncated on {label} ({} < {LUKS1_HEADER_SIZE} bytes)", head.len()),
            ev,
            &[],
            Some(&format!("luks1:trunc:{label}")),
        );
        return LuksMetadata {
            partition: label.to_string(),
            version: 1,
            uuid: String::new(),
            label: None,
            cipher: None,
            active_keyslots: Vec::new(),
            total_keyslots: LUKS1_NUM_KEYSLOTS,
            has_tpm2_token: false,
            tokens: Vec::new(),
            header_valid: false,
        };
    }

    let cipher_name = read_cstr_ascii(head.get(0x08..0x28).unwrap_or_default());
    let cipher_mode = read_cstr_ascii(head.get(0x28..0x48).unwrap_or_default());
    let hash_spec = read_cstr_ascii(head.get(0x48..0x68).unwrap_or_default());
    let payload_offset = read_u32_be(head, 0x68).unwrap_or(0);
    let key_bytes = read_u32_be(head, 0x6C).unwrap_or(0);
    let mk_digest_iter = read_u32_be(head, 0xA4).unwrap_or(0);
    let uuid = read_cstr_ascii(head.get(0xA8..0xD0).unwrap_or_default());

    let cipher_full = if cipher_mode.is_empty() {
        cipher_name
    } else {
        format!("{cipher_name}-{cipher_mode}")
    };

    let hash_low = hash_spec.to_ascii_lowercase();
    if matches!(hash_low.as_str(), "md5" | "sha1" | "ripemd160") || mk_digest_iter < 1000 {
        let mut ev = Map::new();
        ev.insert("partition".to_string(), Value::String(label.to_string()));
        ev.insert("hash_spec".to_string(), Value::String(hash_spec.clone()));
        ev.insert("mk_digest_iter".to_string(), Value::from(mk_digest_iter));
        ctx.add_finding(
            "LUKS_WEAK_CRYPTO_PARAMS",
            Severity::Medium,
            "luks",
            format!("LUKS1 partition {label} uses weak hash '{hash_spec}' or low mk_digest_iter ({mk_digest_iter})"),
            ev,
            &[],
            Some(&format!("luks1:weak_hdr:{label}")),
        );
    }

    let mut active_keyslots = Vec::new();
    let mut slot_ranges: Vec<(u32, u64, u64)> = Vec::new();
    let mut header_valid = true;

    for slot_idx in 0..LUKS1_NUM_KEYSLOTS {
        let off = 0xD0usize.saturating_add(slot_idx.saturating_mul(48));
        let active = read_u32_be(head, off).unwrap_or(0);
        let iterations = read_u32_be(head, off + 4).unwrap_or(0);
        let km_offset = read_u32_be(head, off + 40).unwrap_or(0);
        let stripes = read_u32_be(head, off + 44).unwrap_or(0);

        if active == LUKS1_KEY_ENABLED {
            let slot_u32 = u32::try_from(slot_idx).unwrap_or(0);
            active_keyslots.push(slot_u32);

            if iterations < 10_000 {
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::String(label.to_string()));
                ev.insert("keyslot".to_string(), Value::from(slot_u32));
                ev.insert("iterations".to_string(), Value::from(iterations));
                ctx.add_finding(
                    "LUKS_WEAK_CRYPTO_PARAMS",
                    Severity::Medium,
                    "luks",
                    format!("LUKS1 keyslot {slot_u32} on {label} has weak PBKDF2 iteration count ({iterations} < 10000)"),
                    ev,
                    &[],
                    Some(&format!("luks1:weak_slot:{label}:{slot_u32}")),
                );
            }

            let af_bytes = u64::from(key_bytes).saturating_mul(u64::from(stripes.max(1)));
            let af_sectors = af_bytes.div_ceil(512).max(1);
            let start_sec = u64::from(km_offset);
            let end_sec = start_sec.saturating_add(af_sectors);
            if start_sec < 2 || (payload_offset > 0 && end_sec > u64::from(payload_offset)) {
                header_valid = false;
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::String(label.to_string()));
                ev.insert("keyslot".to_string(), Value::from(slot_u32));
                ev.insert("key_material_offset".to_string(), Value::from(start_sec));
                ev.insert("key_material_end".to_string(), Value::from(end_sec));
                ev.insert("payload_offset".to_string(), Value::from(payload_offset));
                ctx.add_finding(
                    "LUKS_KEYSLOT_OVERLAP",
                    Severity::High,
                    "luks",
                    format!("LUKS1 keyslot {slot_u32} on {label} overlaps header or payload region"),
                    ev,
                    &[],
                    Some(&format!("luks1:overlap_hdr:{label}:{slot_u32}")),
                );
            }
            slot_ranges.push((slot_u32, start_sec, end_sec));
        } else if active != LUKS1_KEY_DISABLED && active != 0 {
            header_valid = false;
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::String(label.to_string()));
            ev.insert("keyslot".to_string(), Value::from(slot_idx as u64));
            ev.insert("active_magic".to_string(), Value::String(format!("0x{active:08x}")));
            ctx.add_finding(
                "LUKS_HEADER_CORRUPT",
                Severity::High,
                "luks",
                format!("LUKS1 keyslot {slot_idx} on {label} has invalid state magic 0x{active:08x}"),
                ev,
                &[],
                Some(&format!("luks1:bad_slot_magic:{label}:{slot_idx}")),
            );
        }
    }

    // Check pairwise keyslot overlaps
    slot_ranges.sort_by_key(|&(_, s, _)| s);
    for pair in slot_ranges.windows(2) {
        if let (Some(&(sa, a_s, a_e)), Some(&(sb, b_s, _))) = (pair.first(), pair.get(1)) {
            if a_e > b_s {
                header_valid = false;
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::String(label.to_string()));
                ev.insert("slot_a".to_string(), Value::from(sa));
                ev.insert("slot_b".to_string(), Value::from(sb));
                ev.insert("a_start".to_string(), Value::from(a_s));
                ev.insert("a_end".to_string(), Value::from(a_e));
                ev.insert("b_start".to_string(), Value::from(b_s));
                ctx.add_finding(
                    "LUKS_KEYSLOT_OVERLAP",
                    Severity::Critical,
                    "luks",
                    format!("LUKS1 active keyslots {sa} and {sb} overlap on {label}"),
                    ev,
                    &[],
                    Some(&format!("luks1:slot_overlap:{label}:{sa}:{sb}")),
                );
            }
        }
    }

    active_keyslots.sort_unstable();
    LuksMetadata {
        partition: label.to_string(),
        version: 1,
        uuid,
        label: None,
        cipher: (!cipher_full.is_empty()).then_some(cipher_full),
        active_keyslots,
        total_keyslots: LUKS1_NUM_KEYSLOTS,
        has_tpm2_token: false,
        tokens: Vec::new(),
        header_valid,
    }
}

fn parse_luks2(
    ctx: &mut ScanContext,
    pslice: &PartitionSlice<'_>,
    bin_hdr: &[u8],
    label: &str,
) -> LuksMetadata {
    if bin_hdr.len() < LUKS2_BIN_HEADER_SIZE {
        return LuksMetadata {
            partition: label.to_string(),
            version: 2,
            uuid: String::new(),
            label: None,
            cipher: None,
            active_keyslots: Vec::new(),
            total_keyslots: 0,
            has_tpm2_token: false,
            tokens: Vec::new(),
            header_valid: false,
        };
    }

    let hdr_size = read_u64_be(bin_hdr, 0x08).unwrap_or(0);
    let seqid = read_u64_be(bin_hdr, 0x10).unwrap_or(0);
    let vol_label = read_cstr_ascii(bin_hdr.get(0x18..0x48).unwrap_or_default());
    let csum_alg = read_cstr_ascii(bin_hdr.get(0x48..0x68).unwrap_or_default());
    let uuid = read_cstr_ascii(bin_hdr.get(0xA8..0xD0).unwrap_or_default());
    let hdr_offset = read_u64_be(bin_hdr, 0x100).unwrap_or(u64::MAX);
    let stored_csum = bin_hdr.get(LUKS2_CSUM_OFFSET..LUKS2_CSUM_OFFSET + 32).unwrap_or_default();

    let mut header_valid = true;

    if hdr_offset != 0
        || !(LUKS2_MIN_HDR_SIZE..=LUKS2_MAX_HDR_SIZE).contains(&hdr_size)
        || !hdr_size.is_power_of_two()
    {
        let mut ev = Map::new();
        ev.insert("partition".to_string(), Value::String(label.to_string()));
        ev.insert("hdr_size".to_string(), Value::from(hdr_size));
        ev.insert("hdr_offset".to_string(), Value::from(hdr_offset));
        ctx.add_finding(
            "LUKS_HEADER_CORRUPT",
            Severity::High,
            "luks",
            format!("LUKS2 primary header geometry invalid on {label} (hdr_size={hdr_size}, offset={hdr_offset})"),
            ev,
            &[],
            Some(&format!("luks2:geom:{label}")),
        );
        return LuksMetadata {
            partition: label.to_string(),
            version: 2,
            uuid,
            label: (!vol_label.is_empty()).then_some(vol_label),
            cipher: None,
            active_keyslots: Vec::new(),
            total_keyslots: 0,
            has_tpm2_token: false,
            tokens: Vec::new(),
            header_valid: false,
        };
    }

    let hdr_usize = usize::try_from(hdr_size).unwrap_or(LUKS2_BIN_HEADER_SIZE);
    let full_primary = pslice.pread(0, hdr_usize);
    if full_primary.len() < hdr_usize {
        let mut ev = Map::new();
        ev.insert("partition".to_string(), Value::String(label.to_string()));
        ev.insert("expected".to_string(), Value::from(hdr_size));
        ev.insert("actual".to_string(), Value::from(full_primary.len() as u64));
        ctx.add_gap(
            "LUKS_HEADER_TRUNCATED",
            format!("LUKS2 primary header truncated on {label}"),
            ev,
            &[],
            Some(&format!("luks2:trunc:{label}")),
        );
        return LuksMetadata {
            partition: label.to_string(),
            version: 2,
            uuid,
            label: (!vol_label.is_empty()).then_some(vol_label),
            cipher: None,
            active_keyslots: Vec::new(),
            total_keyslots: 0,
            has_tpm2_token: false,
            tokens: Vec::new(),
            header_valid: false,
        };
    }

    // Verify primary header checksum (fail-closed for any csum_alg other than explicitly verified "sha256")
    let csum_alg_norm = csum_alg.to_ascii_lowercase();
    let csum_alg_supported = csum_alg_norm == "sha256";
    match csum_alg_norm.as_str() {
        "sha256" => {
            let computed = sha256_luks2_header(&full_primary);
            if computed.as_slice() != stored_csum {
                header_valid = false;
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::String(label.to_string()));
                ev.insert("stored_sha256".to_string(), Value::String(hex_encode(stored_csum)));
                ev.insert("computed_sha256".to_string(), Value::String(hex_encode(&computed)));
                ctx.add_finding(
                    "LUKS2_HEADER_CHECKSUM_MISMATCH",
                    Severity::Critical,
                    "luks",
                    format!("LUKS2 primary header SHA-256 checksum mismatch on {label}"),
                    ev,
                    &["LUKS_HEADER_CORRUPT"],
                    Some(&format!("luks2:pri_csum:{label}")),
                );
            }
        }
        _ => {
            header_valid = false;
            let mut ev = Map::new();
            ev.insert("partition".to_string(), Value::String(label.to_string()));
            ev.insert("csum_alg".to_string(), Value::String(csum_alg.clone()));
            ctx.add_finding(
                "CV_LUKS_UNSUPPORTED_CSUM",
                Severity::High,
                "luks",
                format!(
                    "LUKS2 primary header uses unsupported checksum algorithm '{csum_alg}' on {label} (fail-closed)"
                ),
                ev,
                &["LUKS2_UNSUPPORTED_CSUM_ALG", "LUKS_HEADER_CORRUPT"],
                Some(&format!("luks2:unsup_csum:{label}")),
            );
        }
    }

    // Parse primary LUKS2 JSON metadata area [4096..hdr_size]
    let json_area = full_primary.get(LUKS2_BIN_HEADER_SIZE..).unwrap_or_default();
    let pri_summary = extract_luks2_keyslots(json_area);

    let mut active_keyslots = Vec::new();
    let mut total_keyslots = 0usize;
    let mut cipher: Option<String> = None;
    let mut has_tpm2_token = false;
    let mut tokens = Vec::new();

    if let Some(ref summary) = pri_summary {
        let root = &summary.root;
        // Keyslots
        if let Some(ks_map) = root.get("keyslots").and_then(Value::as_object) {
            total_keyslots = ks_map.len();
            let mut area_ranges: Vec<(u32, u64, u64)> = Vec::new();
            for (slot_key, slot_val) in ks_map {
                let Some(slot_id) = slot_key.parse::<u32>().ok() else {
                    continue;
                };
                active_keyslots.push(slot_id);
                if let Some(sobj) = slot_val.as_object() {
                    if let Some(kdf) = sobj.get("kdf").and_then(Value::as_object) {
                        let ktype = kdf.get("type").and_then(Value::as_str).unwrap_or("");
                        let weak = match ktype {
                            "pbkdf2" => kdf
                                .get("iterations")
                                .and_then(parse_u64_json)
                                .is_some_and(|it| it < 10_000),
                            "argon2i" | "argon2id" => {
                                let mem = kdf.get("memory").and_then(parse_u64_json).unwrap_or(0);
                                let t = kdf.get("time").and_then(parse_u64_json).unwrap_or(0);
                                mem < 16_384 || t < 1
                            }
                            _ => false,
                        };
                        if weak {
                            let mut ev = Map::new();
                            ev.insert("partition".to_string(), Value::String(label.to_string()));
                            ev.insert("keyslot".to_string(), Value::from(slot_id));
                            ev.insert("kdf_type".to_string(), Value::String(ktype.to_string()));
                            ctx.add_finding(
                                "LUKS_WEAK_CRYPTO_PARAMS",
                                Severity::Medium,
                                "luks",
                                format!("LUKS2 keyslot {slot_id} on {label} uses weak KDF parameters ({ktype})"),
                                ev,
                                &[],
                                Some(&format!("luks2:weak_kdf:{label}:{slot_id}")),
                            );
                        }
                    }
                    if let Some(area) = sobj.get("area").and_then(Value::as_object) {
                        if let (Some(off), Some(sz)) = (
                            area.get("offset").and_then(parse_u64_json),
                            area.get("size").and_then(parse_u64_json),
                        ) {
                            let end = off.saturating_add(sz);
                            if off < hdr_size.saturating_mul(2) {
                                header_valid = false;
                                let mut ev = Map::new();
                                ev.insert("partition".to_string(), Value::String(label.to_string()));
                                ev.insert("keyslot".to_string(), Value::from(slot_id));
                                ev.insert("area_offset".to_string(), Value::from(off));
                                ev.insert("min_offset".to_string(), Value::from(hdr_size.saturating_mul(2)));
                                ctx.add_finding(
                                    "LUKS_KEYSLOT_OVERLAP",
                                    Severity::High,
                                    "luks",
                                    format!("LUKS2 keyslot {slot_id} area overlaps metadata headers on {label}"),
                                    ev,
                                    &[],
                                    Some(&format!("luks2:hdr_overlap:{label}:{slot_id}")),
                                );
                            }
                            area_ranges.push((slot_id, off, end));
                        }
                    }
                }
            }
            area_ranges.sort_by_key(|&(_, s, _)| s);
            for pair in area_ranges.windows(2) {
                if let (Some(&(sa, _, a_e)), Some(&(sb, b_s, _))) = (pair.first(), pair.get(1)) {
                    if a_e > b_s {
                        header_valid = false;
                        let mut ev = Map::new();
                        ev.insert("partition".to_string(), Value::String(label.to_string()));
                        ev.insert("slot_a".to_string(), Value::from(sa));
                        ev.insert("slot_b".to_string(), Value::from(sb));
                        ctx.add_finding(
                            "LUKS_KEYSLOT_OVERLAP",
                            Severity::Critical,
                            "luks",
                            format!("LUKS2 keyslots {sa} and {sb} have overlapping areas on {label}"),
                            ev,
                            &[],
                            Some(&format!("luks2:slot_overlap:{label}:{sa}:{sb}")),
                        );
                    }
                }
            }
        }

        // Segments
        if let Some(segs) = root.get("segments").and_then(Value::as_object) {
            for seg_val in segs.values() {
                if let Some(enc) = seg_val.get("encryption").and_then(Value::as_str) {
                    cipher = Some(sanitize_str(enc));
                    break;
                }
            }
        }

        // Tokens (detect systemd-tpm2 / clevis / fido2)
        has_tpm2_token = summary.has_tpm2_token;
        tokens = summary.tokens.clone();
    } else {
        header_valid = false;
        let mut ev = Map::new();
        ev.insert("partition".to_string(), Value::String(label.to_string()));
        ctx.add_finding(
            "LUKS_HEADER_CORRUPT",
            Severity::High,
            "luks",
            format!("LUKS2 JSON metadata area is malformed on {label}"),
            ev,
            &[],
            Some(&format!("luks2:bad_json:{label}")),
        );
    }

    active_keyslots.sort_unstable();
    active_keyslots.dedup();

    // Verify secondary header binary fields AND parse/compare secondary header JSON [4096..hdr_size]
    if pslice.size() >= hdr_size.saturating_mul(2) {
        let sec_raw = pslice.pread(hdr_size, hdr_usize);
        if sec_raw.len() == hdr_usize {
            let sec_magic_ok = sec_raw.get(0..6) == Some(LUKS_MAGIC_SECONDARY.as_slice());
            let sec_ver = read_u16_be(&sec_raw, 6).unwrap_or(0);
            let sec_seqid = read_u64_be(&sec_raw, 0x10).unwrap_or(0);
            let sec_csum_alg = read_cstr_ascii(sec_raw.get(0x48..0x68).unwrap_or_default());
            let sec_uuid = read_cstr_ascii(sec_raw.get(0xA8..0xD0).unwrap_or_default());
            let sec_off = read_u64_be(&sec_raw, 0x100).unwrap_or(0);
            let sec_stored = sec_raw.get(LUKS2_CSUM_OFFSET..LUKS2_CSUM_OFFSET + 32).unwrap_or_default();
            let sec_csum_alg_ok = csum_alg_supported && sec_csum_alg.eq_ignore_ascii_case("sha256");
            let sec_csum_ok =
                sec_csum_alg_ok && sha256_luks2_header(&sec_raw).as_slice() == sec_stored;

            if !sec_magic_ok
                || sec_ver != 2
                || sec_off != hdr_size
                || sec_uuid != uuid
                || sec_seqid != seqid
                || !sec_csum_ok
            {
                header_valid = false;
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::String(label.to_string()));
                ev.insert("sec_magic_ok".to_string(), Value::Bool(sec_magic_ok));
                ev.insert("sec_csum_ok".to_string(), Value::Bool(sec_csum_ok));
                ev.insert("sec_csum_alg".to_string(), Value::String(sec_csum_alg));
                ev.insert("primary_seqid".to_string(), Value::from(seqid));
                ev.insert("secondary_seqid".to_string(), Value::from(sec_seqid));
                ev.insert("primary_uuid".to_string(), Value::String(uuid.clone()));
                ev.insert("secondary_uuid".to_string(), Value::String(sec_uuid));
                ctx.add_finding(
                    "LUKS2_SECONDARY_HEADER_MISMATCH",
                    Severity::High,
                    "luks",
                    format!("LUKS2 secondary header mismatch or checksum failure on {label}"),
                    ev,
                    &[],
                    Some(&format!("luks2:sec_mismatch:{label}")),
                );
            }

            let sec_json_area = sec_raw.get(LUKS2_BIN_HEADER_SIZE..).unwrap_or_default();
            let sec_summary = extract_luks2_keyslots(sec_json_area);
            let (header_divergence, sec_keyslots, hidden_secondary_keyslots, sec_tokens, sec_json_valid) =
                match (&pri_summary, &sec_summary) {
                    (Some(pri), Some(sec)) => {
                        let hidden: Vec<u32> = sec
                            .keyslots
                            .iter()
                            .copied()
                            .filter(|s| !pri.keyslots.contains(s))
                            .collect();
                        let diverged = pri.keyslots != sec.keyslots
                            || pri.tokens != sec.tokens
                            || pri.root.get("digests") != sec.root.get("digests")
                            || pri.root.get("segments") != sec.root.get("segments")
                            || pri.root != sec.root;
                        (diverged, sec.keyslots.clone(), hidden, sec.tokens.clone(), true)
                    }
                    (None, Some(sec)) => (true, sec.keyslots.clone(), sec.keyslots.clone(), sec.tokens.clone(), true),
                    (Some(_), None) => (true, Vec::new(), Vec::new(), Vec::new(), false),
                    (None, None) => (true, Vec::new(), Vec::new(), Vec::new(), false),
                };

            if let Some(sec) = sec_summary {
                if sec.has_tpm2_token {
                    has_tpm2_token = true;
                }
                for tok in sec.tokens {
                    if !tokens.contains(&tok) {
                        tokens.push(tok);
                    }
                }
                tokens.sort();
                tokens.dedup();
            }

            if !hidden_secondary_keyslots.is_empty() {
                for &slot_id in &hidden_secondary_keyslots {
                    active_keyslots.push(slot_id);
                }
                active_keyslots.sort_unstable();
                active_keyslots.dedup();
                total_keyslots = total_keyslots.max(active_keyslots.len());
            }

            if header_divergence {
                header_valid = false;
                let pri_ks = pri_summary
                    .as_ref()
                    .map(|p| p.keyslots.clone())
                    .unwrap_or_default();
                let mut ev = Map::new();
                ev.insert("partition".to_string(), Value::String(label.to_string()));
                ev.insert("header_divergence".to_string(), Value::Bool(true));
                ev.insert("secondary_json_valid".to_string(), Value::Bool(sec_json_valid));
                ev.insert(
                    "primary_keyslots".to_string(),
                    Value::Array(pri_ks.iter().map(|&k| Value::from(k)).collect()),
                );
                ev.insert(
                    "secondary_keyslots".to_string(),
                    Value::Array(sec_keyslots.iter().map(|&k| Value::from(k)).collect()),
                );
                ev.insert(
                    "hidden_secondary_keyslots".to_string(),
                    Value::Array(hidden_secondary_keyslots.iter().map(|&k| Value::from(k)).collect()),
                );
                ev.insert(
                    "secondary_tokens".to_string(),
                    Value::Array(sec_tokens.into_iter().map(Value::String).collect()),
                );
                ctx.add_finding(
                    "CV_LUKS_HEADER_DIVERGENCE",
                    Severity::Critical,
                    "luks",
                    format!(
                        "LUKS2 primary and secondary JSON metadata diverge on {label} (hidden secondary keyslots: {hidden_secondary_keyslots:?})"
                    ),
                    ev,
                    &["LUKS2_SECONDARY_HEADER_MISMATCH", "LUKS_HEADER_DIVERGENCE"],
                    Some(&format!("luks2:hdr_divergence:{label}")),
                );
            }
        }
    }

    LuksMetadata {
        partition: label.to_string(),
        version: 2,
        uuid,
        label: (!vol_label.is_empty()).then_some(vol_label),
        cipher,
        active_keyslots,
        total_keyslots,
        has_tpm2_token,
        tokens,
        header_valid,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_image;
    use crate::types::Verdict;

    fn write_bytes(dst: &mut [u8], off: usize, src: &[u8]) {
        if let Some(s) = dst.get_mut(off..off.saturating_add(src.len())) {
            s.copy_from_slice(src);
        }
    }

    fn build_synthetic_luks2(tamper_csum: bool, overlap_slots: bool) -> Vec<u8> {
        let hdr_size = 16384usize;
        let mut img = vec![0u8; hdr_size * 4];
        let json = if overlap_slots {
            r#"{"keyslots":{"0":{"type":"luks2","key_size":64,"area":{"type":"raw","offset":"32768","size":"131072","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"argon2id","time":4,"memory":65536,"cpus":2}},"1":{"type":"luks2","key_size":64,"area":{"type":"raw","offset":"65536","size":"131072","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"argon2id","time":4,"memory":65536,"cpus":2}}},"tokens":{"0":{"type":"systemd-tpm2","keyslots":["1"]}},"segments":{"0":{"type":"crypt","offset":"2097152","size":"dynamic","encryption":"aes-xts-plain64","sector_size":512}},"digests":{"0":{"type":"pbkdf2","keyslots":["0","1"],"segments":["0"]}}}"#
        } else {
            r#"{"keyslots":{"0":{"type":"luks2","key_size":64,"area":{"type":"raw","offset":"32768","size":"65536","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"argon2id","time":4,"memory":65536,"cpus":2}},"2":{"type":"luks2","key_size":64,"area":{"type":"raw","offset":"131072","size":"65536","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"argon2id","time":4,"memory":65536,"cpus":2}}},"tokens":{"0":{"type":"systemd-tpm2","keyslots":["2"]}},"segments":{"0":{"type":"crypt","offset":"2097152","size":"dynamic","encryption":"aes-xts-plain64","sector_size":512}},"digests":{"0":{"type":"pbkdf2","keyslots":["0","2"],"segments":["0"]}}}"#
        };

        let make_hdr = |magic: &[u8; 6], hdr_offset: u64| -> Vec<u8> {
            let mut h = vec![0u8; hdr_size];
            write_bytes(&mut h, 0, magic);
            write_bytes(&mut h, 6, &2u16.to_be_bytes());
            write_bytes(&mut h, 8, &(hdr_size as u64).to_be_bytes());
            write_bytes(&mut h, 0x10, &1u64.to_be_bytes());
            write_bytes(&mut h, 0x18, b"hearth_root");
            write_bytes(&mut h, 0x48, b"sha256");
            write_bytes(&mut h, 0xA8, b"11111111-2222-3333-4444-555555555555");
            write_bytes(&mut h, 0x100, &hdr_offset.to_be_bytes());
            write_bytes(&mut h, 4096, json.as_bytes());
            let csum = sha256_luks2_header(&h);
            write_bytes(&mut h, LUKS2_CSUM_OFFSET, &csum);
            h
        };

        let mut pri = make_hdr(LUKS_MAGIC_PRIMARY, 0);
        if tamper_csum {
            if let Some(b) = pri.get_mut(4100) {
                *b ^= 0x01;
            }
        }
        let sec = make_hdr(LUKS_MAGIC_SECONDARY, hdr_size as u64);
        write_bytes(&mut img, 0, &pri);
        write_bytes(&mut img, hdr_size, &sec);
        img
    }

    #[test]
    fn test_luks2_valid_and_tampered_images() -> Result<(), Box<dyn std::error::Error>> {
        let img = build_synthetic_luks2(false, false);
        let p = std::env::temp_dir().join("hearth_rawfs_luks2_valid.img");
        std::fs::write(&p, &img)?;
        let rep = scan_image(&p)?;
        let _ = std::fs::remove_file(&p);

        assert_eq!(rep.luks_volumes.len(), 1);
        let meta = rep.luks_volumes.first().ok_or("missing luks meta")?;
        assert_eq!(meta.version, 2);
        assert!(meta.header_valid);
        assert_eq!(meta.active_keyslots, vec![0, 2]);
        assert!(meta.has_tpm2_token);
        assert_eq!(meta.cipher.as_deref(), Some("aes-xts-plain64"));
        assert!(rep.incomplete);
        assert!(rep.indicators.contains(&"FS_UNSUPPORTED_PARTITION".to_string()));
        assert_eq!(rep.verdict, Verdict::IncompleteGap);

        // Tampered primary header checksum must emit LUKS2_HEADER_CHECKSUM_MISMATCH
        let bad_csum = build_synthetic_luks2(true, false);
        let p2 = std::env::temp_dir().join("hearth_rawfs_luks2_bad_csum.img");
        std::fs::write(&p2, &bad_csum)?;
        let rep2 = scan_image(&p2)?;
        let _ = std::fs::remove_file(&p2);
        assert!(rep2.indicators.contains(&"LUKS2_HEADER_CHECKSUM_MISMATCH".to_string()));
        assert_eq!(rep2.verdict, Verdict::Findings);

        // Overlapping keyslots must emit LUKS_KEYSLOT_OVERLAP
        let ov = build_synthetic_luks2(false, true);
        let p3 = std::env::temp_dir().join("hearth_rawfs_luks2_overlap.img");
        std::fs::write(&p3, &ov)?;
        let rep3 = scan_image(&p3)?;
        let _ = std::fs::remove_file(&p3);
        assert!(rep3.indicators.contains(&"LUKS_KEYSLOT_OVERLAP".to_string()));
        Ok(())
    }

    #[test]
    fn test_luks1_weak_crypto_and_keyslot_extraction() -> Result<(), Box<dyn std::error::Error>> {
        let mut img = vec![0u8; 65536];
        write_bytes(&mut img, 0, LUKS_MAGIC_PRIMARY);
        write_bytes(&mut img, 6, &1u16.to_be_bytes());
        write_bytes(&mut img, 0x08, b"aes");
        write_bytes(&mut img, 0x28, b"xts-plain64");
        write_bytes(&mut img, 0x48, b"sha1"); // weak hash
        write_bytes(&mut img, 0x68, &4096u32.to_be_bytes()); // payload_offset
        write_bytes(&mut img, 0x6C, &32u32.to_be_bytes()); // key_bytes
        write_bytes(&mut img, 0xA4, &500u32.to_be_bytes()); // low mk_digest_iter
        write_bytes(&mut img, 0xA8, b"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        // Enable slot 0 and slot 3
        let s0 = 0xD0;
        write_bytes(&mut img, s0, &LUKS1_KEY_ENABLED.to_be_bytes());
        write_bytes(&mut img, s0 + 4, &20_000u32.to_be_bytes());
        write_bytes(&mut img, s0 + 40, &8u32.to_be_bytes());
        write_bytes(&mut img, s0 + 44, &4000u32.to_be_bytes());
        let s3 = 0xD0 + 3 * 48;
        write_bytes(&mut img, s3, &LUKS1_KEY_ENABLED.to_be_bytes());
        write_bytes(&mut img, s3 + 4, &5_000u32.to_be_bytes()); // weak slot iterations
        write_bytes(&mut img, s3 + 40, &600u32.to_be_bytes());
        write_bytes(&mut img, s3 + 44, &4000u32.to_be_bytes());

        let p = std::env::temp_dir().join("hearth_rawfs_luks1_unit.img");
        std::fs::write(&p, &img)?;
        let rep = scan_image(&p)?;
        let _ = std::fs::remove_file(&p);

        let meta = rep.luks_volumes.first().ok_or("missing luks1 meta")?;
        assert_eq!(meta.version, 1);
        assert_eq!(meta.active_keyslots, vec![0, 3]);
        assert!(rep.indicators.contains(&"LUKS_WEAK_CRYPTO_PARAMS".to_string()));
        assert!(rep.indicators.contains(&"FS_UNSUPPORTED_PARTITION".to_string()));
        Ok(())
    }

    #[test]
    fn test_luks2_unsupported_csum_alg_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
        for alg in [b"none\0\0".as_slice(), b"sha512".as_slice()] {
            let mut img = build_synthetic_luks2(false, false);
            // Overwrite csum_alg at offset 0x48 in primary and secondary headers
            write_bytes(&mut img, 0x48, &[0u8; 32]);
            write_bytes(&mut img, 0x48, alg);
            write_bytes(&mut img, 16384 + 0x48, &[0u8; 32]);
            write_bytes(&mut img, 16384 + 0x48, alg);

            let p = std::env::temp_dir().join("hearth_rawfs_luks2_unsup_csum.img");
            std::fs::write(&p, &img)?;
            let rep = scan_image(&p)?;
            let _ = std::fs::remove_file(&p);

            let meta = rep.luks_volumes.first().ok_or("missing luks2 meta")?;
            assert!(
                !meta.header_valid,
                "unsupported LUKS2 csum_alg must fail closed with header_valid=false"
            );
            assert!(rep.indicators.contains(&"CV_LUKS_UNSUPPORTED_CSUM".to_string()));
            assert_eq!(rep.verdict, Verdict::Findings);
        }
        Ok(())
    }

    #[test]
    fn test_luks2_rogue_secondary_json_keyslot_detected() -> Result<(), Box<dyn std::error::Error>> {
        let hdr_size = 16384usize;
        let mut img = build_synthetic_luks2(false, false);
        // Replace secondary header JSON with a validly checksummed JSON carrying rogue keyslot 7
        let sec_json = r#"{"keyslots":{"0":{"type":"luks2","key_size":64,"area":{"type":"raw","offset":"32768","size":"65536","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"argon2id","time":4,"memory":65536,"cpus":2}},"2":{"type":"luks2","key_size":64,"area":{"type":"raw","offset":"131072","size":"65536","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"argon2id","time":4,"memory":65536,"cpus":2}},"7":{"type":"luks2","key_size":64,"area":{"type":"raw","offset":"262144","size":"65536","encryption":"aes-xts-plain64","key_size":64},"kdf":{"type":"argon2id","time":4,"memory":65536,"cpus":2}}},"tokens":{"0":{"type":"systemd-tpm2","keyslots":["2"]}},"segments":{"0":{"type":"crypt","offset":"2097152","size":"dynamic","encryption":"aes-xts-plain64","sector_size":512}},"digests":{"0":{"type":"pbkdf2","keyslots":["0","2","7"],"segments":["0"]}}}"#;

        let mut sec = vec![0u8; hdr_size];
        write_bytes(&mut sec, 0, LUKS_MAGIC_SECONDARY);
        write_bytes(&mut sec, 6, &2u16.to_be_bytes());
        write_bytes(&mut sec, 8, &(hdr_size as u64).to_be_bytes());
        write_bytes(&mut sec, 0x10, &1u64.to_be_bytes());
        write_bytes(&mut sec, 0x18, b"hearth_root");
        write_bytes(&mut sec, 0x48, b"sha256");
        write_bytes(&mut sec, 0xA8, b"11111111-2222-3333-4444-555555555555");
        write_bytes(&mut sec, 0x100, &(hdr_size as u64).to_be_bytes());
        write_bytes(&mut sec, 4096, sec_json.as_bytes());
        let sec_csum = sha256_luks2_header(&sec);
        write_bytes(&mut sec, LUKS2_CSUM_OFFSET, &sec_csum);
        write_bytes(&mut img, hdr_size, &sec);

        let p = std::env::temp_dir().join("hearth_rawfs_luks2_sec_rogue_slot.img");
        std::fs::write(&p, &img)?;
        let rep = scan_image(&p)?;
        let _ = std::fs::remove_file(&p);

        let meta = rep.luks_volumes.first().ok_or("missing luks2 meta")?;
        assert!(!meta.header_valid);
        assert_eq!(meta.active_keyslots, vec![0, 2, 7]);
        assert!(rep.indicators.contains(&"CV_LUKS_HEADER_DIVERGENCE".to_string()));
        assert_eq!(rep.verdict, Verdict::Findings);
        let div_finding = rep
            .findings
            .iter()
            .find(|f| f.code == "CV_LUKS_HEADER_DIVERGENCE")
            .ok_or("missing CV_LUKS_HEADER_DIVERGENCE finding")?;
        assert_eq!(
            div_finding.evidence.get("header_divergence"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            div_finding.evidence.get("hidden_secondary_keyslots"),
            Some(&Value::Array(vec![Value::from(7)]))
        );
        Ok(())
    }
}
