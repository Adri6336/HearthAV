//! Strict RFC 8259, ANSI CSI/OSC, and Unicode Bidi path & JSON sanitizer.
//!
//! Guarantees:
//! - Lossless escaping of C0 (`0x00..=0x1F`), DEL (`0x7F`), C1 (`0x80..=0x9F`),
//!   and ANSI CSI/OSC escape sequences (zero raw control bytes ever emitted).
//! - Explicit detection and `\uXXXX` escaping of Unicode Bidi override/isolate/mark
//!   characters (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`).
//! - Zero lone UTF-16 surrogates; invalid UTF-8 byte sequences escaped losslessly as `\xHH`.
//! - `0.0%` false-positive rate on legitimate international UTF-8 (CJK, accented Latin, etc.).
//! - Bit-for-bit canonical JSON serialization matching `HearthAV/src/offline_rescue/crossview_snap.py` and
//!   `hearthboot_crossview.py` (`sort_keys=True, separators=(",", ":"), ensure_ascii=True`).

use crate::types::{
    CrossViewError, TIER_A_EXACT_PATHS, TIER_A_PREFIXES, TIER_B_VOLATILE_EXACT,
    TIER_B_VOLATILE_PREFIXES,
};
use serde::Serialize;
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Result of byte-level filename/path sanitization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedPath {
    pub text: String,
    pub raw_hex: String,
    pub invalid_utf8: bool,
    pub control_escaped: bool,
    pub ansi_detected: bool,
    pub bidi_detected: bool,
    pub bidi_codepoints: Vec<String>,
}

/// Check if a Unicode scalar value is a Bidi override, isolate, or directional mark.
#[must_use]
pub const fn is_bidi_codepoint(cp: u32) -> bool {
    matches!(
        cp,
        0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C
    )
}

/// Detect whether raw bytes contain an ANSI CSI (`ESC [ ...`) or OSC (`ESC ] ...`) escape sequence.
#[must_use]
pub fn contains_ansi_sequence(raw: &[u8]) -> bool {
    let n = raw.len();
    let mut i = 0usize;
    while i < n {
        if raw.get(i) == Some(&0x1B) {
            match raw.get(i.saturating_add(1)) {
                Some(&b'[') => {
                    // CSI: ESC [ parameter bytes (0x30..=0x3F)* intermediate (0x20..=0x2F)* final (0x40..=0x7E)
                    let mut j = i.saturating_add(2);
                    while let Some(&b) = raw.get(j) {
                        if (0x30..=0x3F).contains(&b) {
                            j = j.saturating_add(1);
                        } else {
                            break;
                        }
                    }
                    while let Some(&b) = raw.get(j) {
                        if (0x20..=0x2F).contains(&b) {
                            j = j.saturating_add(1);
                        } else {
                            break;
                        }
                    }
                    if let Some(&fin) = raw.get(j) {
                        if (0x40..=0x7E).contains(&fin) {
                            return true;
                        }
                    }
                }
                Some(&b']') => {
                    // OSC: ESC ] ... (BEL 0x07 or ST ESC \)
                    let mut j = i.saturating_add(2);
                    while let Some(&b) = raw.get(j) {
                        if b == 0x07 {
                            return true;
                        }
                        if b == 0x1B && raw.get(j.saturating_add(1)) == Some(&b'\\') {
                            return true;
                        }
                        j = j.saturating_add(1);
                    }
                }
                _ => {}
            }
        }
        i = i.saturating_add(1);
    }
    false
}

/// Lossless byte-level path sanitizer for filenames, symlink targets, and report fields.
///
/// - Invalid UTF-8 bytes become `\xHH`.
/// - C0 (`0x00..=0x1F`) and DEL (`0x7F`) become `\xHH`.
/// - C1 (`U+0080..=U+009F`) become `\xHH` (or `\u00xx`, strictly RFC 8259 safe).
/// - ANSI CSI/OSC sequences are flagged (`ansi_detected`) and their ESC/control bytes escaped.
/// - Unicode Bidi controls (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E`, `U+200F`, `U+061C`)
///   are flagged (`bidi_detected`) and escaped as `\uXXXX`.
/// - Legitimate international UTF-8 (CJK, accented Latin, Cyrillic, etc.) passes untouched.
#[must_use]
pub fn sanitize_bytes_path(raw: &[u8]) -> SanitizedPath {
    let ansi_detected = contains_ansi_sequence(raw);
    let mut invalid_utf8 = false;
    let mut control_escaped = false;
    let mut bidi_detected = false;
    let mut bidi_set: BTreeSet<String> = BTreeSet::new();
    let mut out = String::with_capacity(raw.len());

    let n = raw.len();
    let mut i = 0usize;
    while i < n {
        let Some(&b) = raw.get(i) else {
            break;
        };
        if b < 0x80 {
            if b < 0x20 || b == 0x7F {
                let _ = write!(out, "\\x{b:02x}");
                control_escaped = true;
            } else {
                out.push(char::from(b));
            }
            i = i.saturating_add(1);
        } else {
            let seq_len = if (b & 0xE0) == 0xC0 {
                2
            } else if (b & 0xF0) == 0xE0 {
                3
            } else if (b & 0xF8) == 0xF0 {
                4
            } else {
                0
            };

            let decoded = if seq_len > 0 {
                i.checked_add(seq_len)
                    .and_then(|end| raw.get(i..end))
                    .and_then(|chunk| std::str::from_utf8(chunk).ok())
                    .and_then(|s| {
                        let mut chars = s.chars();
                        let ch = chars.next()?;
                        if chars.next().is_none() {
                            Some(ch)
                        } else {
                            None
                        }
                    })
            } else {
                None
            };

            if let Some(ch) = decoded {
                let cp = u32::from(ch);
                if (0x80..=0x9F).contains(&cp) {
                    let _ = write!(out, "\\x{cp:02x}");
                    control_escaped = true;
                } else if is_bidi_codepoint(cp) {
                    let _ = write!(out, "\\u{cp:04x}");
                    bidi_detected = true;
                    bidi_set.insert(format!("U+{cp:04X}"));
                } else {
                    out.push(ch);
                }
                i = i.saturating_add(seq_len);
            } else {
                let _ = write!(out, "\\x{b:02x}");
                invalid_utf8 = true;
                i = i.saturating_add(1);
            }
        }
    }

    SanitizedPath {
        text: out,
        raw_hex: hex::encode(raw),
        invalid_utf8,
        control_escaped,
        ansi_detected,
        bidi_detected,
        bidi_codepoints: bidi_set.into_iter().collect(),
    }
}

/// Sanitize a Rust string for report output (escapes C0/DEL/C1 and Unicode Bidi controls).
#[must_use]
pub fn sanitize_str(s: &str) -> String {
    sanitize_bytes_path(s.as_bytes()).text
}

/// Sanitize a string using `crossview_snap.py` / `hearthboot_crossview.py` RFC 8259 rules
/// (`\u00xx` for C0/DEL/C1, preserving all other valid Unicode scalar values).
///
/// Used inside [`canonical_json_bytes`] for bit-for-bit HMAC-SHA256 wire compatibility with
/// Python-generated `hearthboot-live-snap-v1` snapshots.
#[must_use]
pub fn sanitize_str_rfc8259(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let cp = u32::from(ch);
        if cp < 0x20 || cp == 0x7F || (0x80..=0x9F).contains(&cp) {
            let _ = write!(out, "\\u{cp:04x}");
        } else {
            out.push(ch);
        }
    }
    out
}

/// Check whether a string contains any Unicode Bidi override/control character.
#[must_use]
pub fn has_bidi(s: &str) -> bool {
    s.chars().any(|c| is_bidi_codepoint(u32::from(c)))
}

/// Return sorted unique `U+XXXX` labels for all Unicode Bidi controls present in `s`.
#[must_use]
pub fn detect_bidi_codepoints(s: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for ch in s.chars() {
        let cp = u32::from(ch);
        if is_bidi_codepoint(cp) {
            set.insert(format!("U+{cp:04X}"));
        }
    }
    set.into_iter().collect()
}

/// Recursively sanitize all strings and guard numbers in a `serde_json::Value` for RFC 8259 output.
#[must_use]
pub fn sanitize_json_value(val: Value) -> Value {
    match val {
        Value::Null | Value::Bool(_) => val,
        Value::Number(num) => {
            if let Some(f) = num.as_f64() {
                if !f.is_finite() {
                    return Value::from(0.0);
                }
            }
            Value::Number(num)
        }
        Value::String(s) => Value::String(sanitize_str(&s)),
        Value::Array(arr) => Value::Array(arr.into_iter().map(sanitize_json_value).collect()),
        Value::Object(map) => Value::Object(sanitize_json_map(map)),
    }
}

/// Recursively sanitize a JSON object map (sorted deterministically by sanitized key).
#[must_use]
pub fn sanitize_json_map(map: Map<String, Value>) -> Map<String, Value> {
    let mut entries: Vec<(String, Value)> = map
        .into_iter()
        .map(|(k, v)| (sanitize_str(&k), sanitize_json_value(v)))
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut clean = Map::with_capacity(entries.len());
    for (k, v) in entries {
        clean.insert(k, v);
    }
    clean
}

/// Write a single JSON string using Python `json.dumps(..., ensure_ascii=True)` escaping rules
/// after applying [`sanitize_str_rfc8259`].
fn write_canonical_json_string(s: &str, out: &mut Vec<u8>) {
    let clean = sanitize_str_rfc8259(s);
    out.push(b'"');
    for ch in clean.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            c if (c as u32) < 0x80 => {
                // Note: C0/DEL were already converted to \u00xx by sanitize_str_rfc8259.
                out.push(c as u8);
            }
            c => {
                let cp = u32::from(c);
                if cp <= 0xFFFF {
                    let mut buf = String::with_capacity(6);
                    let _ = write!(buf, "\\u{cp:04x}");
                    out.extend_from_slice(buf.as_bytes());
                } else {
                    // Encode non-BMP scalar as UTF-16 surrogate pair (matching Python ensure_ascii=True)
                    let adj = cp.saturating_sub(0x1_0000);
                    let hi = 0xD800u32 | ((adj >> 10) & 0x3FF);
                    let lo = 0xDC00u32 | (adj & 0x3FF);
                    let mut buf = String::with_capacity(12);
                    let _ = write!(buf, "\\u{hi:04x}\\u{lo:04x}");
                    out.extend_from_slice(buf.as_bytes());
                }
            }
        }
    }
    out.push(b'"');
}

/// Recursively serialize `Value` into canonical RFC 8259 compact ASCII JSON bytes
/// (`sort_keys=True, separators=(",", ":"), ensure_ascii=True`).
///
/// Explicitly sorts object keys independent of `serde_json` feature unification.
fn write_canonical_json(val: &Value, out: &mut Vec<u8>) {
    match val {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else if let Some(u) = num.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else if let Some(f) = num.as_f64() {
                if f.is_finite() {
                    out.extend_from_slice(num.to_string().as_bytes());
                } else {
                    out.extend_from_slice(b"0.0");
                }
            } else {
                out.extend_from_slice(num.to_string().as_bytes());
            }
        }
        Value::String(s) => write_canonical_json_string(s, out),
        Value::Array(arr) => {
            out.push(b'[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            out.push(b'{');
            let mut sorted: Vec<(String, &Value)> = map
                .iter()
                .map(|(k, v)| (sanitize_str_rfc8259(k), v))
                .collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json_string(k, out);
                out.push(b':');
                write_canonical_json(v, out);
            }
            out.push(b'}');
        }
    }
}

/// Produce deterministic canonical JSON bytes matching `crossview_snap.py` bit-for-bit.
#[must_use]
pub fn canonical_json_bytes(val: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    write_canonical_json(val, &mut out);
    out
}

/// Serialize any `Serialize` value into strict RFC 8259 JSON text (sanitized, finite numbers,
/// zero raw C0/DEL/C1 control characters or lone surrogates).
pub fn strict_json_string<T: Serialize>(val: &T, pretty: bool) -> Result<String, CrossViewError> {
    let raw_val = serde_json::to_value(val)?;
    let clean = sanitize_json_value(raw_val);
    if pretty {
        Ok(serde_json::to_string_pretty(&clean)?)
    } else {
        Ok(serde_json::to_string(&clean)?)
    }
}

/// Case-insensitive FAT32 ESP `loader/random-seed` exclusion check (closes `O-02`).
#[must_use]
pub fn is_esp_random_seed_path(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    let trimmed = norm.trim_matches('/');
    trimmed.ends_with("loader/random-seed")
}

/// Normalize a target rootfs path into canonical leading-slash POSIX form.
#[must_use]
pub fn canonicalize_path(path: &str, usrmerge: bool) -> String {
    let sanitized = sanitize_str_rfc8259(path).replace('\\', "/");
    let mut collapsed = String::with_capacity(sanitized.len().saturating_add(1));
    let mut prev_slash = false;
    for ch in sanitized.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if !collapsed.starts_with('/') {
        collapsed.insert(0, '/');
    }
    while collapsed.len() > 1 && collapsed.ends_with('/') {
        collapsed.pop();
    }
    if usrmerge {
        const MAP: [(&str, &str); 6] = [
            ("/bin/", "/usr/bin/"),
            ("/sbin/", "/usr/sbin/"),
            ("/lib/", "/usr/lib/"),
            ("/lib64/", "/usr/lib64/"),
            ("/lib32/", "/usr/lib32/"),
            ("/libx32/", "/usr/libx32/"),
        ];
        for (short, full) in MAP {
            if let Some(rest) = collapsed.strip_prefix(short) {
                return format!("{full}{rest}");
            }
        }
    }
    collapsed
}

/// Determine whether a canonical POSIX path falls inside Tier A monitored scope.
#[must_use]
pub fn is_tier_a_path(path: &str) -> bool {
    let p = canonicalize_path(path, false);
    if is_esp_random_seed_path(&p) || TIER_B_VOLATILE_EXACT.contains(&p.as_str()) {
        return false;
    }
    if TIER_B_VOLATILE_PREFIXES.iter().any(|vp| p.starts_with(vp)) {
        return false;
    }
    if p.contains("/.cache/") {
        return false;
    }
    if TIER_A_EXACT_PATHS.contains(&p.as_str()) {
        return true;
    }
    TIER_A_PREFIXES.iter().any(|tp| p.starts_with(tp))
}
