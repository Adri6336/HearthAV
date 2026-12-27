// SPDX-License-Identifier: GPL-2.0-only
//! Stage 1 pure-Rust codecs, bounded decompression, and XOR / statistical cryptanalysis.

use std::borrow::Cow;

use super::*;

// ---------------------------------------------------------------------------
// Pure-Rust Zero-Unsafe Codecs (Base64, Base32, Base85/RFC1924, ASCII85, Hex, ROT13)
// ---------------------------------------------------------------------------
pub(super) fn rot13_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let c = match b {
            b'A'..=b'M' | b'a'..=b'm' => b + 13,
            b'N'..=b'Z' | b'n'..=b'z' => b - 13,
            _ => b,
        };
        out.push(c as char);
    }
    out
}

pub(super) fn decode_base64_flex(tok: &str) -> Option<Vec<u8>> {
    let capped = if tok.len() > 90_000 {
        &tok[..floor_char_boundary(tok, 90_000)]
    } else {
        tok
    };
    let clean: Vec<u8> = capped
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| match b {
            b'-' => b'+',
            b'_' => b'/',
            _ => b,
        })
        .collect();
    if clean.len() < 16 || clean.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut buf = [0u8; 4];
    let mut idx = 0usize;
    let mut pad = 0usize;
    for &b in &clean {
        if b == b'=' {
            pad += 1;
            if let Some(slot) = buf.get_mut(idx) {
                *slot = 0;
            }
            idx += 1;
        } else {
            if pad > 0 {
                return None;
            }
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            if let Some(slot) = buf.get_mut(idx) {
                *slot = v;
            }
            idx += 1;
        }
        if idx == 4 {
            out.push((buf[0] << 2) | (buf[1] >> 4));
            if pad < 2 {
                out.push((buf[1] << 4) | (buf[2] >> 2));
            }
            if pad < 1 {
                out.push((buf[2] << 6) | buf[3]);
            }
            idx = 0;
            pad = 0;
            if out.len() >= MAX_ITEM_DECODED_BYTES {
                break;
            }
        }
    }
    if idx >= 2 && out.len() < MAX_ITEM_DECODED_BYTES {
        out.push((buf[0] << 2) | (buf[1] >> 4));
        if idx >= 3 {
            out.push((buf[1] << 4) | (buf[2] >> 2));
        }
    }
    if out.len() >= 8 {
        Some(out)
    } else {
        None
    }
}

pub(super) fn decode_base32(tok: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = tok.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() < 24 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() * 5) / 8);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut saw_pad = false;
    for &b in &clean {
        if b == b'=' {
            saw_pad = true;
            continue;
        }
        if saw_pad {
            return None;
        }
        let v: u32 = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'2'..=b'7' => (b - b'2' + 26) as u32,
            _ => return None,
        };
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
            if out.len() >= MAX_ITEM_DECODED_BYTES {
                break;
            }
        }
    }
    if out.len() >= 8 {
        Some(out)
    } else {
        None
    }
}

pub(super) fn decode_base85_rfc1924(tok: &str) -> Option<Vec<u8>> {
    const ALPH: &[u8; 85] =
        b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~";
    let mut lut = [255u8; 128];
    for (i, &c) in ALPH.iter().enumerate() {
        if let Some(slot) = lut.get_mut(c as usize) {
            *slot = i as u8;
        }
    }
    let clean: Vec<u8> = tok.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() < 16 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() * 4) / 5 + 4);
    for slice in clean.chunks(5) {
        if out.len() >= MAX_ITEM_DECODED_BYTES {
            break;
        }
        let mut val: u64 = 0;
        for &b in slice {
            let &digit = lut.get(b as usize)?;
            if digit == 255 {
                return None;
            }
            val = val * 85 + (digit as u64);
        }
        if slice.len() == 5 {
            if val > 0xFFFF_FFFF {
                return None;
            }
            out.extend_from_slice(&(val as u32).to_be_bytes());
        } else {
            let pad = 5 - slice.len();
            for _ in 0..pad {
                val = val * 85 + 84;
            }
            if val > 0xFFFF_FFFF {
                return None;
            }
            let bytes = (val as u32).to_be_bytes();
            let keep = slice.len().saturating_sub(1);
            if let Some(prefix) = bytes.get(..keep) {
                out.extend_from_slice(prefix);
            }
        }
    }
    if out.len() >= 8 {
        Some(out)
    } else {
        None
    }
}

pub(super) fn decode_ascii85(tok: &str) -> Option<Vec<u8>> {
    let mut s = tok.trim();
    if s.starts_with("<~") && s.ends_with("~>") && s.len() >= 4 {
        s = &s[2..s.len() - 2];
    }
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() < 16 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() * 4) / 5 + 4);
    let mut group = [0u8; 5];
    let mut glen = 0usize;
    for &b in &clean {
        if out.len() >= MAX_ITEM_DECODED_BYTES {
            break;
        }
        if b == b'z' && glen == 0 {
            out.extend_from_slice(&[0, 0, 0, 0]);
            continue;
        }
        if b == b'y' && glen == 0 {
            out.extend_from_slice(b"    ");
            continue;
        }
        if !(33..=117).contains(&b) {
            return None;
        }
        if let Some(slot) = group.get_mut(glen) {
            *slot = b - 33;
        }
        glen += 1;
        if glen == 5 {
            let mut val: u64 = 0;
            for &g in &group {
                val = val * 85 + (g as u64);
            }
            if val > 0xFFFF_FFFF {
                return None;
            }
            out.extend_from_slice(&(val as u32).to_be_bytes());
            glen = 0;
        }
    }
    if glen >= 2 && out.len() < MAX_ITEM_DECODED_BYTES {
        let mut val: u64 = 0;
        for &g in group.iter().take(glen) {
            val = val * 85 + (g as u64);
        }
        for _ in glen..5 {
            val = val * 85 + 84;
        }
        if val > 0xFFFF_FFFF {
            return None;
        }
        let bytes = (val as u32).to_be_bytes();
        if let Some(prefix) = bytes.get(..glen.saturating_sub(1)) {
            out.extend_from_slice(prefix);
        }
    }
    if out.len() >= 8 {
        Some(out)
    } else {
        None
    }
}

pub(super) fn decode_hex_flex(tok: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = tok.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() < 16 || !clean.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.chunks_exact(2) {
        let [a, b] = *pair else {
            continue;
        };
        let hi = hex_nibble(a)?;
        let lo = hex_nibble(b)?;
        out.push((hi << 4) | lo);
        if out.len() >= MAX_ITEM_DECODED_BYTES {
            break;
        }
    }
    if out.len() >= 8 {
        Some(out)
    } else {
        None
    }
}

#[inline]
pub(super) fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Bounded Decompression on Decoded Payloads (+ BZ2/XZ/LZMA magic detection)
// ---------------------------------------------------------------------------
pub(super) enum DecompOutcome {
    Decompressed(&'static str, Vec<u8>),
    DetectedCompressedMagic(&'static str),
    None,
}

pub(super) fn try_decompress_decoded(
    raw: &[u8],
    has_raw_deflate_hint: bool,
    coverage_gaps: &mut Vec<String>,
) -> DecompOutcome {
    if raw.len() < 9 {
        return DecompOutcome::None;
    }
    if is_valid_gzip_at(raw, 0) {
        let (out, lim) = safe_decompress_stream_bounded(raw, Codec::Gzip, MAX_ITEM_DECODED_BYTES);
        if let Some(l) = lim {
            coverage_gaps.push(l);
        }
        if let Some(d) = out {
            return DecompOutcome::Decompressed("gzip", d);
        }
    }
    if is_valid_zstd_at(raw, 0) {
        let (out, lim) = decode_zstd_bounded(raw, MAX_ITEM_DECODED_BYTES);
        if let Some(l) = lim {
            coverage_gaps.push(l);
        }
        if let Some(d) = out {
            return DecompOutcome::Decompressed("zstd", d);
        }
        return DecompOutcome::DetectedCompressedMagic("zstd");
    }
    if is_valid_bz2_at(raw, 0) {
        let (out, lim) = decode_bz2_bounded(raw, MAX_ITEM_DECODED_BYTES);
        if let Some(l) = lim {
            coverage_gaps.push(l);
        }
        if let Some(d) = out {
            return DecompOutcome::Decompressed("bz2", d);
        }
        return DecompOutcome::DetectedCompressedMagic("bz2");
    }
    if is_valid_xz_at(raw, 0) {
        let (out, lim) = decode_xz_bounded(raw, MAX_ITEM_DECODED_BYTES);
        if let Some(l) = lim {
            coverage_gaps.push(l);
        }
        if let Some(d) = out {
            return DecompOutcome::Decompressed("xz", d);
        }
        return DecompOutcome::DetectedCompressedMagic("xz");
    }
    if raw.len() >= 13 && raw.starts_with(&[0x5D, 0x00, 0x00]) {
        let (out, lim) = decode_lzma_alone_bounded(raw, MAX_ITEM_DECODED_BYTES);
        if let Some(l) = lim {
            coverage_gaps.push(l);
        }
        if let Some(d) = out {
            return DecompOutcome::Decompressed("lzma", d);
        }
        return DecompOutcome::DetectedCompressedMagic("lzma");
    }
    // Zlib header check: CMF=0x78 and (CMF*256 + FLG) % 31 == 0
    if raw.get(..2).is_some_and(|hdr| match *hdr {
        [0x78, flg] => (0x78u16 * 256 + u16::from(flg)).is_multiple_of(31),
        _ => false,
    }) {
        let (out, lim) = safe_decompress_stream_bounded(raw, Codec::Zlib, MAX_ITEM_DECODED_BYTES);
        if let Some(l) = lim {
            coverage_gaps.push(l);
        }
        if let Some(d) = out {
            return DecompOutcome::Decompressed("zlib", d);
        }
    }
    if has_raw_deflate_hint && printable_ratio(raw) < 0.70 {
        let (out, lim) =
            safe_decompress_stream_bounded(raw, Codec::RawDeflate, MAX_ITEM_DECODED_BYTES);
        if let Some(l) = lim {
            coverage_gaps.push(l);
        }
        if let Some(d) = out {
            if d.len() >= 8 && printable_ratio(&d) >= 0.65 {
                return DecompOutcome::Decompressed("raw_deflate", d);
            }
        }
    }
    DecompOutcome::None
}

// ---------------------------------------------------------------------------
// Verified ASN.1 DER PEM Certificate / CRL / Public-Key Armor Exemption
// ---------------------------------------------------------------------------
const PEM_CERT_LABELS: &[&str] = &[
    "CERTIFICATE",
    "TRUSTED CERTIFICATE",
    "X509 CRL",
    "PUBLIC KEY",
    "RSA PUBLIC KEY",
    "EC PUBLIC KEY",
    "CERTIFICATE REQUEST",
];

/// Parse a single canonical ASN.1 DER Tag-Length-Value element at `pos`.
/// Returns `(tag, value_start, element_end)` with strict bounds checking.
pub(super) fn parse_der_tlv(raw: &[u8], pos: usize) -> Option<(u8, usize, usize)> {
    let &tag = raw.get(pos)?;
    let &lb = raw.get(pos.checked_add(1)?)?;
    let (val_start, val_len) = if lb < 0x80 {
        (pos.checked_add(2)?, usize::from(lb))
    } else if lb == 0x81 {
        let &b2 = raw.get(pos.checked_add(2)?)?;
        if b2 < 0x80 {
            return None; // non-canonical DER length
        }
        (pos.checked_add(3)?, usize::from(b2))
    } else if lb == 0x82 {
        let (&b2, &b3) = (raw.get(pos.checked_add(2)?)?, raw.get(pos.checked_add(3)?)?);
        let len = (usize::from(b2) << 8) | usize::from(b3);
        if len < 0x100 {
            return None;
        }
        (pos.checked_add(4)?, len)
    } else if lb == 0x83 {
        let (&b2, &b3, &b4) = (
            raw.get(pos.checked_add(2)?)?,
            raw.get(pos.checked_add(3)?)?,
            raw.get(pos.checked_add(4)?)?,
        );
        let len = (usize::from(b2) << 16) | (usize::from(b3) << 8) | usize::from(b4);
        if len < 0x10000 {
            return None;
        }
        (pos.checked_add(5)?, len)
    } else {
        return None;
    };
    let end = val_start.checked_add(val_len)?;
    if end > raw.len() {
        return None;
    }
    Some((tag, val_start, end))
}

/// Strictly validate real ASN.1 DER X.509 Certificate / CRL / CSR / PublicKey structure
/// so an attacker cannot evade Stage 1 merely by prepending `0x30 <len>` to an XOR payload.
pub(super) fn is_verified_x509_der(label: &str, raw: &[u8]) -> bool {
    if raw.len() < 32 {
        return false;
    }
    let Some((outer_tag, outer_val, outer_end)) = parse_der_tlv(raw, 0) else {
        return false;
    };
    if outer_tag != 0x30 {
        return false;
    }
    // TRUSTED CERTIFICATE may append an auxiliary CertAux SEQUENCE after the X.509 cert.
    let trailing_ok = if outer_end == raw.len() {
        true
    } else if label == "TRUSTED CERTIFICATE" {
        parse_der_tlv(raw, outer_end)
            .is_some_and(|(t, _, e)| t == 0x30 && raw.len().saturating_sub(e) <= 4)
    } else {
        false
    };
    if !trailing_ok {
        return false;
    }
    let Some(inner) = raw.get(outer_val..outer_end) else {
        return false;
    };
    match label {
        "CERTIFICATE" | "TRUSTED CERTIFICATE" | "X509 CRL" | "CERTIFICATE REQUEST" => {
            // Must contain exact 3-child SEQUENCE:
            //   1. TBSCertificate / TBSCertList / CertificationRequestInfo (SEQUENCE >= 16 B)
            //   2. signatureAlgorithm AlgorithmIdentifier (SEQUENCE starting with OID 0x06 >= 3 B)
            //   3. signatureValue (BIT STRING 0x03 >= 8 B) ending at outer_end
            let Some((t1, v1, e1)) = parse_der_tlv(inner, 0) else {
                return false;
            };
            if t1 != 0x30 || e1.saturating_sub(v1) < 16 {
                return false;
            }
            let Some((t2, v2, e2)) = parse_der_tlv(inner, e1) else {
                return false;
            };
            if t2 != 0x30 || e2.saturating_sub(v2) < 5 {
                return false;
            }
            let Some(alg_inner) = inner.get(v2..e2) else {
                return false;
            };
            let Some((oid_t, oid_v, oid_e)) = parse_der_tlv(alg_inner, 0) else {
                return false;
            };
            if oid_t != 0x06 || oid_e.saturating_sub(oid_v) < 3 {
                return false;
            }
            let Some((t3, v3, e3)) = parse_der_tlv(inner, e2) else {
                return false;
            };
            t3 == 0x03 && e3.saturating_sub(v3) >= 8 && e3 == inner.len()
        }
        "PUBLIC KEY" | "EC PUBLIC KEY" => {
            // SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier (OID), BIT STRING }
            let Some((t1, v1, e1)) = parse_der_tlv(inner, 0) else {
                return false;
            };
            if t1 != 0x30 || e1.saturating_sub(v1) < 5 {
                return false;
            }
            let Some(alg_inner) = inner.get(v1..e1) else {
                return false;
            };
            let Some((oid_t, oid_v, oid_e)) = parse_der_tlv(alg_inner, 0) else {
                return false;
            };
            if oid_t != 0x06 || oid_e.saturating_sub(oid_v) < 3 {
                return false;
            }
            let Some((t2, v2, e2)) = parse_der_tlv(inner, e1) else {
                return false;
            };
            t2 == 0x03 && e2.saturating_sub(v2) >= 8 && e2 == inner.len()
        }
        "RSA PUBLIC KEY" => {
            // RSAPublicKey: SEQUENCE { INTEGER modulus (>= 16 B), INTEGER publicExponent }
            let Some((t1, v1, e1)) = parse_der_tlv(inner, 0) else {
                return false;
            };
            if t1 != 0x02 || e1.saturating_sub(v1) < 16 {
                return false;
            }
            let Some((t2, v2, e2)) = parse_der_tlv(inner, e1) else {
                return false;
            };
            t2 == 0x02 && e2.saturating_sub(v2) >= 1 && e2 == inner.len()
        }
        _ => false,
    }
}

fn should_skip_pem_strip_context(path: &Path, text: &str) -> bool {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if matches!(
            ext.to_ascii_lowercase().as_str(),
            "py" | "pyw" | "sh" | "bash" | "zsh" | "ksh" | "dash" | "js" | "mjs" | "cjs" | "ts"
                | "tsx" | "ps1" | "psm1" | "pl" | "pm" | "rb" | "php" | "phtml" | "lua" | "awk"
                | "tcl"
        ) {
            return true;
        }
    }
    if text.trim_start().starts_with("#!") {
        return true;
    }
    let low = text.to_ascii_lowercase();
    [
        "b64decode",
        "base64_decode",
        "decode64",
        "atob(",
        "buffer.from",
        "frombase64string",
        "base64 -d",
        "base64 --decode",
        "eval(",
        "exec(",
        "getattr(",
        "xor",
    ]
    .iter()
    .any(|&tok| low.contains(tok))
        || text.contains('^')
}

fn decode_pem_b64_strict(body: &str) -> Option<Vec<u8>> {
    let mut clean = Vec::with_capacity(body.len());
    for b in body.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') {
            clean.push(b);
        } else {
            return None;
        }
    }
    if clean.len() < 32 || !clean.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let mut buf = [0u8; 4];
    let mut idx = 0usize;
    let mut pad = 0usize;
    for &b in &clean {
        if b == b'=' {
            pad += 1;
            if let Some(slot) = buf.get_mut(idx) {
                *slot = 0;
            }
            idx += 1;
        } else {
            if pad > 0 {
                return None;
            }
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            if let Some(slot) = buf.get_mut(idx) {
                *slot = v;
            }
            idx += 1;
        }
        if idx == 4 {
            out.push((buf[0] << 2) | (buf[1] >> 4));
            if pad < 2 {
                out.push((buf[1] << 4) | (buf[2] >> 2));
            }
            if pad < 1 {
                out.push((buf[2] << 6) | buf[3]);
            }
            idx = 0;
            pad = 0;
        }
    }
    Some(out)
}

/// Strip verified ASN.1 DER X.509 PEM certificate/CRL/public-key armor blocks before codec/XOR scan.
/// Never strips PEM blocks embedded inside executable scripts or alongside decode/XOR code.
pub(super) fn strip_verified_pem_cert_blocks<'a>(path: &Path, text: &'a str) -> Cow<'a, str> {
    if !text.contains("-----BEGIN ") || should_skip_pem_strip_context(path, text) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut pos = 0usize;
    let mut stripped_any = false;
    while let Some(rest) = text.get(pos..) {
        let Some(rel_begin) = rest.find("-----BEGIN ") else {
            out.push_str(rest);
            break;
        };
        let begin_pos = pos + rel_begin;
        if let Some(before) = text.get(pos..begin_pos) {
            out.push_str(before);
        }
        let after_prefix = begin_pos + "-----BEGIN ".len();
        let Some(tail_after_begin) = text.get(after_prefix..) else {
            break;
        };
        let Some(rel_dashes) = tail_after_begin.find("-----") else {
            if let Some(rem) = text.get(begin_pos..) {
                out.push_str(rem);
            }
            break;
        };
        let label = tail_after_begin.get(..rel_dashes).unwrap_or("");
        let body_start = after_prefix + rel_dashes + 5;
        if PEM_CERT_LABELS.contains(&label) {
            let end_marker = format!("-----END {label}-----");
            let mut win_end = body_start.saturating_add(65536).min(text.len());
            while win_end > body_start && !text.is_char_boundary(win_end) {
                win_end -= 1;
            }
            if let Some(search_window) = text.get(body_start..win_end) {
                if let Some(rel_end) = search_window.find(&end_marker) {
                    let body = search_window.get(..rel_end).unwrap_or("");
                    if let Some(raw) = decode_pem_b64_strict(body) {
                        if is_verified_x509_der(label, &raw) {
                            out.push('\n');
                            pos = body_start + rel_end + end_marker.len();
                            stripped_any = true;
                            continue;
                        }
                    }
                }
            }
        }
        if let Some(hdr) = text.get(begin_pos..body_start) {
            out.push_str(hdr);
        }
        pos = body_start;
    }
    if stripped_any {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(text)
    }
}

/// Extract decoded payloads from unstripped PEM armor blocks (e.g., fake ASN.1 DER
/// smuggling inside scripts). When the decoded bytes start with a fake outer `0x30`
/// DER TLV wrapper, also emit the unwrapped inner slice so multi-byte XOR key phases align.
pub(super) fn extract_unstripped_pem_payloads(text: &str) -> Vec<Vec<u8>> {
    if !text.contains("-----BEGIN ") {
        return Vec::new();
    }
    let mut payloads = Vec::new();
    let mut pos = 0usize;
    let mut blocks = 0usize;
    while blocks < 8 {
        let Some(rest) = text.get(pos..) else {
            break;
        };
        let Some(rel_begin) = rest.find("-----BEGIN ") else {
            break;
        };
        let after_prefix = pos + rel_begin + "-----BEGIN ".len();
        let Some(tail) = text.get(after_prefix..) else {
            break;
        };
        let Some(rel_dashes) = tail.find("-----") else {
            break;
        };
        let label = tail.get(..rel_dashes).unwrap_or("");
        let body_start = after_prefix + rel_dashes + 5;
        if label.is_empty() || label.len() > 48 || label.contains('\n') {
            pos = body_start;
            continue;
        }
        let end_marker = format!("-----END {label}-----");
        let mut win_end = body_start.saturating_add(65536).min(text.len());
        while win_end > body_start && !text.is_char_boundary(win_end) {
            win_end -= 1;
        }
        if let Some(win) = text.get(body_start..win_end) {
            if let Some(rel_end) = win.find(&end_marker) {
                blocks += 1;
                let body = win.get(..rel_end).unwrap_or("");
                if let Some(raw) = decode_pem_b64_strict(body) {
                    if raw.len() >= 16 && raw.len() <= MAX_ITEM_DECODED_BYTES {
                        if let Some((0x30, val_start, val_end)) = parse_der_tlv(&raw, 0) {
                            if (2..=5).contains(&val_start) && val_end == raw.len() {
                                if let Some(inner) = raw.get(val_start..val_end) {
                                    if inner.len() >= 16 {
                                        payloads.push(inner.to_vec());
                                    }
                                }
                            }
                        }
                        payloads.push(raw);
                    }
                }
                pos = body_start + rel_end + end_marker.len();
                continue;
            }
        }
        pos = body_start;
    }
    payloads
}

pub(super) fn alpha_ratio(buf: &[u8]) -> f64 {
    if buf.is_empty() {
        return 0.0;
    }
    let sample = buf.get(..buf.len().min(2048)).unwrap_or(buf);
    let alpha = sample.iter().filter(|&&b| b.is_ascii_alphabetic()).count();
    alpha as f64 / sample.len() as f64
}

fn count_distinct_bytes_prefix(buf: &[u8], limit: usize) -> usize {
    let sample = buf.get(..buf.len().min(limit)).unwrap_or(buf);
    let mut seen = [false; 256];
    let mut cnt = 0usize;
    for &b in sample {
        if let Some(slot) = seen.get_mut(b as usize) {
            if !*slot {
                *slot = true;
                cnt += 1;
            }
        }
    }
    cnt
}

// ---------------------------------------------------------------------------
// Fast O(n) Single-Byte & Multi-Byte XOR Cryptanalysis (Crib-Gated, Zero-FP)
// ---------------------------------------------------------------------------
pub(super) fn count_xor_cribs(buf: &[u8]) -> usize {
    let mut hits = HashSet::new();
    for mat in rx().xor_crib_ac.find_iter(buf) {
        hits.insert(mat.pattern().as_usize());
        if hits.len() >= 4 {
            break;
        }
    }
    hits.len()
}

pub(super) fn xor_repeat(data: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    data.iter()
        .zip(key.iter().cycle())
        .map(|(&b, &k)| b ^ k)
        .collect()
}

pub(super) fn extract_short_key_literals(text: &str) -> Vec<Vec<u8>> {
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    for cap in rx().re_short_key.captures_iter(text).take(64) {
        let lit = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str()).unwrap_or("");
        if lit.len() >= 2 && lit.len() <= 16 && seen.insert(lit.to_string()) {
            keys.push(lit.as_bytes().to_vec());
        }
    }
    keys
}

pub(super) fn cryptanalyze_xor_blob(
    blob: &[u8],
    hint_keys: &[Vec<u8>],
) -> Option<(&'static str, Vec<u8>, Vec<u8>)> {
    if blob.len() < 16 {
        return None;
    }
    let sample = blob
        .get(..blob.len().min(MAX_ITEM_DECODED_BYTES))
        .unwrap_or(blob);
    let prefix = sample.get(..sample.len().min(256)).unwrap_or(sample);
    if count_distinct_bytes_prefix(prefix, 256) < 8 {
        return None;
    }
    let input_was_printable = printable_ratio(prefix) >= 0.85;
    if input_was_printable && count_xor_cribs(sample) >= 1 {
        return None;
    }

    // 0. Try explicit short key literals extracted from the script first (O(1)!)
    for key in hint_keys {
        if key.is_empty() || key.iter().all(|&b| b == 0) {
            continue;
        }
        let dec_p = xor_repeat(prefix, key);
        if printable_ratio(&dec_p) >= 0.85 {
            let dec = xor_repeat(sample, key);
            if printable_ratio(&dec) >= 0.85
                && (!input_was_printable || alpha_ratio(&dec) >= 0.35)
                && count_xor_cribs(&dec) >= 1
            {
                let kind = if key.len() == 1 { "single" } else { "multi" };
                return Some((kind, key.clone(), dec));
            }
        }
    }

    // 1. Single-byte XOR (keys 1..=255)
    let mut best_single: Option<(usize, u8, Vec<u8>)> = None;
    for k in 1u8..=255 {
        let mut p_ok = 0usize;
        for &b in prefix {
            if is_printable(b ^ k) {
                p_ok += 1;
            }
        }
        if (p_ok as f64 / prefix.len() as f64) < 0.85 {
            continue;
        }
        let dec: Vec<u8> = sample.iter().map(|&b| b ^ k).collect();
        if printable_ratio(&dec) < 0.85 {
            continue;
        }
        if input_was_printable && alpha_ratio(&dec) < 0.35 {
            continue;
        }
        let cribs = count_xor_cribs(&dec);
        if cribs >= 1 {
            let take = match &best_single {
                None => true,
                Some((prev, _, _)) => cribs > *prev,
            };
            if take {
                best_single = Some((cribs, k, dec));
                if cribs >= 3 {
                    break;
                }
            }
        }
    }
    if let Some((_, k, dec)) = best_single {
        return Some(("single", vec![k], dec));
    }

    // 2. Multi-byte XOR (key lengths 2..=8) via prefix-crib recovery (strict tail validation)
    if sample.len() >= 24 {
        for &crib in XOR_PREFIX_CRIBS {
            if sample.len() < crib.len() {
                continue;
            }
            for klen in 2usize..=8 {
                if crib.len() < klen {
                    continue;
                }
                let key: Vec<u8> = sample
                    .iter()
                    .zip(crib.iter())
                    .take(klen)
                    .map(|(&s, &c)| s ^ c)
                    .collect();
                let first_k = key.first().copied().unwrap_or(0);
                if key.iter().all(|&b| b == 0) || key.iter().all(|&b| b == first_k) {
                    continue;
                }
                // Check consistency on remaining crib bytes
                let consistent = sample
                    .iter()
                    .zip(crib.iter())
                    .enumerate()
                    .skip(klen)
                    .all(|(i, (&s, &c))| key.get(i % klen).is_some_and(|&k| (s ^ k) == c));
                if !consistent {
                    continue;
                }
                let dec_p = xor_repeat(prefix, &key);
                if printable_ratio(&dec_p) >= 0.88
                    && !(dec_p.len() >= 32 && dec_p.get(..16) == dec_p.get(16..32))
                    && count_distinct_bytes_prefix(&dec_p, 128) >= 12
                {
                    let dec = xor_repeat(sample, &key);
                    if dec.starts_with(crib) {
                        let tail = dec.get(crib.len()..).unwrap_or(&[]);
                        if tail.len() >= 16
                            && printable_ratio(&dec) >= 0.88
                            && printable_ratio(tail) >= 0.92
                            && alpha_ratio(tail) >= 0.35
                            && ((klen < 4 && crib.len().saturating_sub(klen) >= 3)
                                || count_xor_cribs(tail) >= 1)
                        {
                            return Some(("multi", key, dec));
                        }
                    }
                }
            }
        }
    }

    None
}

// ---------------------------------------------------------------------------
// Raw-Buffer Statistical Cryptanalysis (1..32B IoC XOR, CBC-XOR, ADD+ROT,
// Linear ADD+ROT, & Low-IoC Known-Plaintext ELF/GZIP/ZIP Anchors)
// Strictly bounded & verified — NEVER fires standalone without Stage 2/3/0!
// ---------------------------------------------------------------------------
pub(super) const MAX_RAW_CRYPT_INPUT: usize = 2 * 1024 * 1024;
pub(super) const MAX_RAW_CRYPT_SAMPLE: usize = 16_384;
pub(super) const MAX_RAW_CRYPT_IOC_SAMPLE: usize = 8_192;
pub(super) const MAX_RAW_CRYPT_BINARY_OUT: usize = 256 * 1024;

pub(super) fn ascii_weights() -> &'static [f64; 256] {
    static CELL: OnceLock<[f64; 256]> = OnceLock::new();
    CELL.get_or_init(|| {
        let mut w = [-6.0f64; 256];
        for &(b, val) in &[(b'\n', 2.2), (b'\r', 0.8), (b'\t', 1.6), (b' ', 3.4)] {
            if let Some(slot) = w.get_mut(b as usize) {
                *slot = val;
            }
        }

        let letters: &[u8; 26] = b"etaoinshrdlcumwfgypbvkjxqz";
        let scores: [f64; 26] = [
            3.2, 2.9, 2.7, 2.6, 2.6, 2.5, 2.4, 2.2, 2.3, 2.1, 2.0, 2.1, 1.9, 1.9, 1.6, 1.7, 1.6,
            1.8, 1.5, 1.4, 1.3, 1.2, 0.8, 0.9, 0.7, 0.8,
        ];
        for (&lc, &sc) in letters.iter().zip(scores.iter()) {
            if let Some(slot) = w.get_mut(lc as usize) {
                *slot = sc;
            }
            let uc = lc.to_ascii_uppercase();
            if let Some(slot) = w.get_mut(uc as usize) {
                *slot = sc * 0.72;
            }
        }
        for d in b'0'..=b'9' {
            if let Some(slot) = w.get_mut(d as usize) {
                *slot = 1.3;
            }
        }
        for &p in b".,:/_-()[]{}=;'\"$<>!+*#\\" {
            if let Some(slot) = w.get_mut(p as usize) {
                *slot = 1.1;
            }
        }
        for c in 0x21u8..=0x7Eu8 {
            if let Some(slot) = w.get_mut(c as usize) {
                if *slot < 0.0 {
                    *slot = 0.15;
                }
            }
        }
        w
    })
}

pub(super) fn is_valid_printable_utf8_sample(buf: &[u8]) -> bool {
    let sample = buf.get(..buf.len().min(4096)).unwrap_or(buf);
    if sample.is_empty() {
        return false;
    }
    let valid_slice = match std::str::from_utf8(sample) {
        Ok(s) => s,
        Err(e) if e.error_len().is_none() && e.valid_up_to() >= sample.len().saturating_sub(3) => {
            std::str::from_utf8(sample.get(..e.valid_up_to()).unwrap_or(&[])).unwrap_or("")
        }
        Err(_) => return false,
    };
    if valid_slice.is_empty() {
        return false;
    }
    let mut total = 0usize;
    let mut ok = 0usize;
    let mut non_ascii = 0usize;
    for ch in valid_slice.chars() {
        total += 1;
        let cp = ch as u32;
        if cp < 0x80 {
            if is_printable(cp as u8) {
                ok += 1;
            } else {
                return false;
            }
        } else if (0x80..=0x9F).contains(&cp) {
            return false;
        } else {
            ok += 1;
            non_ascii += 1;
        }
    }
    non_ascii > 0 && total > 0 && (ok as f64 / total as f64) >= 0.90
}

pub(super) fn has_known_plaintext_header(buf: &[u8]) -> bool {
    if buf.len() < 8 {
        return false;
    }
    if is_likely_binary_non_script(buf) {
        return true;
    }
    buf.starts_with(b"%PDF-")
        || buf.starts_with(b"#!/")
        || buf.starts_with(b"!<arch>\n")
        || buf.starts_with(b"070701")
        || buf.starts_with(b"070702")
        || (buf.len() >= 512 && crate::stage0::is_valid_tar_header(buf))
}

#[inline]
pub(super) fn quick_magic4(b0: u8, b1: u8, b2: u8, b3: u8) -> bool {
    (b0 == 0x7F && b1 == b'E' && b2 == b'L' && b3 == b'F')
        || (b0 == b'#' && b1 == b'!' && b2 == b'/')
        || (b0 == b'P' && b1 == b'K' && b2 == 0x03 && b3 == 0x04)
        || (b0 == 0x1F && b1 == 0x8B && b2 == 0x08)
        || (b0 == 0x28 && b1 == 0xB5 && b2 == 0x2F && b3 == 0xFD)
}

pub(super) fn validate_recovered_elf_strict(dec: &[u8]) -> bool {
    if dec.len() < 52 || !dec.starts_with(b"\x7fELF") {
        return false;
    }
    let (Some(&ei_class), Some(&ei_data), Some(&ei_ver)) = (dec.get(4), dec.get(5), dec.get(6))
    else {
        return false;
    };
    if (ei_class != 1 && ei_class != 2) || (ei_data != 1 && ei_data != 2) || ei_ver != 1 {
        return false;
    }
    if dec.get(9..16) != Some(&[0u8; 7][..]) {
        return false;
    }
    let le = ei_data == 1;
    let r16 = |off: usize| -> Option<u16> {
        let b: [u8; 2] = dec.get(off..off.checked_add(2)?)?.try_into().ok()?;
        Some(if le { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) })
    };
    let r32 = |off: usize| -> Option<u32> {
        let b: [u8; 4] = dec.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(if le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) })
    };
    let r64 = |off: usize| -> Option<u64> {
        let b: [u8; 8] = dec.get(off..off.checked_add(8)?)?.try_into().ok()?;
        Some(if le { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) })
    };
    let Some(e_type) = r16(16) else { return false };
    let Some(e_machine) = r16(18) else { return false };
    let Some(e_version) = r32(20) else { return false };
    let mach_ok = matches!(e_machine, 3 | 40 | 62 | 183 | 243 | 247);
    if !(1..=4).contains(&e_type) || !mach_ok || e_version != 1 {
        return false;
    }
    if ei_class == 2 {
        if dec.len() < 64 {
            return false;
        }
        let e_phoff = r64(32).unwrap_or(u64::MAX);
        let e_ehsize = r16(52).unwrap_or(0);
        let e_phentsize = r16(54).unwrap_or(0);
        let e_phnum = r16(56).unwrap_or(u16::MAX);
        let e_shentsize = r16(58).unwrap_or(0);
        e_ehsize == 64
            && (e_phentsize == 0 || e_phentsize == 56)
            && (e_phoff == 0 || e_phoff == 64)
            && e_phnum <= 64
            && (e_shentsize == 0 || e_shentsize == 64)
    } else {
        let e_phoff = r32(28).unwrap_or(u32::MAX);
        let e_ehsize = r16(40).unwrap_or(0);
        let e_phentsize = r16(42).unwrap_or(0);
        let e_phnum = r16(44).unwrap_or(u16::MAX);
        let e_shentsize = r16(46).unwrap_or(0);
        e_ehsize == 52
            && (e_phentsize == 0 || e_phentsize == 32)
            && (e_phoff == 0 || e_phoff == 52)
            && e_phnum <= 64
            && (e_shentsize == 0 || e_shentsize == 40)
    }
}

pub(super) fn validate_recovered_gzip_strict(dec: &[u8]) -> bool {
    if dec.len() < 20 || !is_valid_gzip_at(dec, 0) {
        return false;
    }
    let (Some(&xfl), Some(&osb)) = (dec.get(8), dec.get(9)) else {
        return false;
    };
    if !matches!(xfl, 0 | 2 | 4) || (osb > 13 && osb != 255) {
        return false;
    }
    safe_decompress_stream_bounded(dec, Codec::Gzip, MAX_ITEM_DECODED_BYTES)
        .0
        .is_some_and(|d| d.len() >= 12)
}

pub(super) fn validate_recovered_zip_strict(dec: &[u8]) -> bool {
    if dec.len() < 34 || !dec.starts_with(b"PK\x03\x04") {
        return false;
    }
    let method = dec
        .get(8..10)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map(u16::from_le_bytes)
        .unwrap_or(99);
    let name_len = dec
        .get(26..28)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map(u16::from_le_bytes)
        .unwrap_or(0) as usize;
    matches!(method, 0 | 8) && (1..=256).contains(&name_len) && 30 + name_len < dec.len()
}

pub(super) fn accept_recovered_text(dec: &[u8]) -> bool {
    if dec.len() < 16 {
        return false;
    }
    let w = ascii_weights();
    let mut pr = 0usize;
    let mut alpha = 0usize;
    let mut ws = 0usize;
    let mut wsum = 0.0f64;
    for &b in dec {
        if is_printable(b) {
            pr += 1;
        }
        if b.is_ascii_alphabetic() {
            alpha += 1;
        }
        if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
            ws += 1;
        }
        wsum += w.get(b as usize).copied().unwrap_or(-6.0);
    }
    let n = dec.len() as f64;
    let pr_ratio = pr as f64 / n;
    let alpha_ratio = alpha as f64 / n;
    let ws_ratio = ws as f64 / n;
    let mean_w = wsum / n;

    if dec.starts_with(b"#!/") && pr_ratio >= 0.85 && dec.contains(&b'\n') {
        return true;
    }
    pr_ratio >= 0.88
        && alpha_ratio >= 0.30
        && ws_ratio >= 0.04
        && mean_w >= 1.25
        && count_xor_cribs(dec) >= 1
}

pub(super) struct RawCryptHit {
    pub(super) tag: String,
    pub(super) is_binary_reentry: bool,
    pub(super) decrypted: Vec<u8>,
}

pub(super) fn looks_like_readable_text(buf: &[u8]) -> bool {
    let take = buf.len().min(4096);
    let Some(sample) = buf.get(..take) else {
        return false;
    };
    if sample.is_empty() {
        return false;
    }
    let w = ascii_weights();
    let mut pr = 0usize;
    let mut ws = 0usize;
    let mut alpha = 0usize;
    let mut b64_like = 0usize;
    let mut wsum = 0.0f64;
    for &b in sample {
        if is_printable(b) {
            pr += 1;
        }
        if b.is_ascii_alphabetic() {
            alpha += 1;
        }
        if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
            ws += 1;
            b64_like += 1;
        } else if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_') {
            b64_like += 1;
        }
        wsum += w.get(b as usize).copied().unwrap_or(-6.0);
    }
    let n = sample.len() as f64;
    let pr_ratio = pr as f64 / n;
    let ws_ratio = ws as f64 / n;
    let alpha_ratio = alpha as f64 / n;
    let b64_ratio = b64_like as f64 / n;
    let mean_w = wsum / n;

    // Pure Base64/Hex/PEM text should go to codec unwrap, not raw XOR cryptanalysis
    if pr_ratio >= 0.95 && (b64_ratio >= 0.96 || sample.starts_with(b"-----BEGIN ")) {
        return true;
    }
    // Normal ASCII English/code text has high printability, whitespace, alphabetic density, and English weight
    if pr_ratio >= 0.85 && ws_ratio >= 0.045 && alpha_ratio >= 0.30 && mean_w >= 1.20 {
        return true;
    }
    is_valid_printable_utf8_sample(sample)
}

pub(super) fn cryptanalyze_raw_buffer(blob: &[u8]) -> Option<RawCryptHit> {
    if blob.len() < 16 || blob.len() > MAX_RAW_CRYPT_INPUT {
        return None;
    }
    if has_known_plaintext_header(blob) || looks_like_readable_text(blob) {
        return None;
    }

    let w = ascii_weights();
    let slen = blob.len().min(MAX_RAW_CRYPT_SAMPLE);
    let sample = blob.get(..slen)?;
    let full_text_cap = blob.len().min(MAX_ITEM_DECODED_BYTES);
    let full_bin_cap = blob.len().min(MAX_RAW_CRYPT_BINARY_OUT);

    let mut hist = [0u32; 256];
    for &b in sample {
        if let Some(c) = hist.get_mut(b as usize) {
            *c += 1;
        }
    }
    let (Some(&b0), Some(&b1), Some(&b2), Some(&b3)) =
        (sample.first(), sample.get(1), sample.get(2), sample.get(3))
    else {
        return None;
    };

    let check_binary_or_text = |tag: String,
                                dec_sample: &[u8],
                                decrypt_full: &dyn Fn(&[u8]) -> Vec<u8>|
     -> Option<RawCryptHit> {
        if validate_recovered_elf_strict(dec_sample) {
            let full = decrypt_full(blob.get(..full_bin_cap).unwrap_or(blob));
            if validate_recovered_elf_strict(&full) {
                return Some(RawCryptHit {
                    tag,
                    is_binary_reentry: true,
                    decrypted: full,
                });
            }
        }
        if validate_recovered_zip_strict(dec_sample) {
            let full = decrypt_full(blob.get(..full_bin_cap).unwrap_or(blob));
            return Some(RawCryptHit {
                tag,
                is_binary_reentry: true,
                decrypted: full,
            });
        }
        if dec_sample.starts_with(b"\x1f\x8b\x08") {
            let full = decrypt_full(blob.get(..full_bin_cap).unwrap_or(blob));
            if validate_recovered_gzip_strict(&full) {
                return Some(RawCryptHit {
                    tag,
                    is_binary_reentry: true,
                    decrypted: full,
                });
            }
        }
        if accept_recovered_text(dec_sample) {
            let full = decrypt_full(blob.get(..full_text_cap).unwrap_or(blob));
            return Some(RawCryptHit {
                tag,
                is_binary_reentry: false,
                decrypted: full,
            });
        }
        None
    };

    // 1. Single-Byte XOR (keys 1..=255) via O(256) histogram + magic prefix check
    let mut top_w = [-1e9f64; 3];
    let mut top_k = [0u8; 3];
    for k in 1u8..=255 {
        if quick_magic4(b0 ^ k, b1 ^ k, b2 ^ k, b3 ^ k) {
            let dec_s: Vec<u8> = sample.iter().map(|&b| b ^ k).collect();
            if let Some(hit) = check_binary_or_text(
                format!("raw_xor_1b_0x{k:02x}"),
                &dec_s,
                &|src| src.iter().map(|&b| b ^ k).collect(),
            ) {
                return Some(hit);
            }
        }
        let mut ws = 0.0f64;
        for (b, &cnt) in hist.iter().enumerate() {
            if cnt > 0 {
                ws += (cnt as f64) * w.get(b ^ (k as usize)).copied().unwrap_or(-6.0);
            }
        }
        let mw = ws / (slen as f64);
        if mw > top_w[2] {
            top_w[2] = mw;
            top_k[2] = k;
            let mut t = 2usize;
            while t > 0 && top_w.get(t) > top_w.get(t - 1) {
                top_w.swap(t, t - 1);
                top_k.swap(t, t - 1);
                t -= 1;
            }
        }
    }
    for (&mw, &k) in top_w.iter().zip(top_k.iter()) {
        if k > 0 && mw >= 1.05 {
            let dec_s: Vec<u8> = sample.iter().map(|&b| b ^ k).collect();
            if accept_recovered_text(&dec_s) {
                let full: Vec<u8> = blob
                    .get(..full_text_cap)
                    .unwrap_or(blob)
                    .iter()
                    .map(|&b| b ^ k)
                    .collect();
                return Some(RawCryptHit {
                    tag: format!("raw_xor_1b_0x{k:02x}"),
                    is_binary_reentry: false,
                    decrypted: full,
                });
            }
        }
    }

    // 2. Rolling CBC-XOR: pt[i] = ct[i] ^ ct[i-1] ^ k (k = 0..=255)
    if slen >= 24 {
        let mut dhist = [0u32; 256];
        for pair in sample.windows(2) {
            if let [prev, cur] = *pair {
                if let Some(c) = dhist.get_mut((cur ^ prev) as usize) {
                    *c += 1;
                }
            }
        }
        let mut best_cbc_w = -1e9f64;
        let mut best_cbc_k = 0u8;
        for k in 0u8..=255 {
            let mut ws = 0.0f64;
            for (b, &cnt) in dhist.iter().enumerate() {
                if cnt > 0 {
                    ws += (cnt as f64) * w.get(b ^ (k as usize)).copied().unwrap_or(-6.0);
                }
            }
            let mw = ws / ((slen - 1) as f64);
            if mw > best_cbc_w {
                best_cbc_w = mw;
                best_cbc_k = k;
            }
        }
        if best_cbc_w >= 1.10 {
            let k = best_cbc_k;
            let decrypt_cbc = |src: &[u8]| -> Vec<u8> {
                let mut out = Vec::with_capacity(src.len());
                if let Some(&first) = src.first() {
                    out.push(first ^ k);
                }
                for pair in src.windows(2) {
                    if let [prev, cur] = *pair {
                        out.push(cur ^ prev ^ k);
                    }
                }
                if out.get(1..3) == Some(b"!/") {
                    if let Some(slot) = out.first_mut() {
                        *slot = b'#';
                    }
                }
                out
            };
            let dec_s = decrypt_cbc(sample);
            let check_slice = dec_s.get(1..).unwrap_or(&dec_s);
            if accept_recovered_text(&dec_s) || accept_recovered_text(check_slice) {
                let full = decrypt_cbc(blob.get(..full_text_cap).unwrap_or(blob));
                return Some(RawCryptHit {
                    tag: format!("raw_cbc_xor_0x{k:02x}"),
                    is_binary_reentry: false,
                    decrypted: full,
                });
            }
        }
    }

    // 3. Constant Additive + Bit-Rotate: pt[i] = ror8(ct[i], r).wrapping_sub(k)
    {
        let mut best_ar_w = -1e9f64;
        let mut best_ar_r = 0u32;
        let mut best_ar_k = 0u8;
        for r in 0u32..=7 {
            let mut rhist = [0u32; 256];
            for (b, &cnt) in hist.iter().enumerate() {
                if cnt > 0 {
                    let rb = (b as u8).rotate_right(r) as usize;
                    if let Some(c) = rhist.get_mut(rb) {
                        *c += cnt;
                    }
                }
            }
            let r0 = b0.rotate_right(r);
            let r1 = b1.rotate_right(r);
            let r2 = b2.rotate_right(r);
            let r3 = b3.rotate_right(r);
            for k in 0u8..=255 {
                if r == 0 && k == 0 {
                    continue;
                }
                if quick_magic4(
                    r0.wrapping_sub(k),
                    r1.wrapping_sub(k),
                    r2.wrapping_sub(k),
                    r3.wrapping_sub(k),
                ) {
                    let dec_s: Vec<u8> = sample
                        .iter()
                        .map(|&b| b.rotate_right(r).wrapping_sub(k))
                        .collect();
                    if let Some(hit) = check_binary_or_text(
                        format!("raw_add_rot_r{r}_k{k:02x}"),
                        &dec_s,
                        &|src| {
                            src.iter()
                                .map(|&b| b.rotate_right(r).wrapping_sub(k))
                                .collect()
                        },
                    ) {
                        return Some(hit);
                    }
                }
                let mut ws = 0.0f64;
                for (b, &cnt) in rhist.iter().enumerate() {
                    if cnt > 0 {
                        let p = (b as u8).wrapping_sub(k) as usize;
                        ws += (cnt as f64) * w.get(p).copied().unwrap_or(-6.0);
                    }
                }
                let mw = ws / (slen as f64);
                if mw > best_ar_w {
                    best_ar_w = mw;
                    best_ar_r = r;
                    best_ar_k = k;
                }
            }
        }
        if best_ar_w >= 1.15 && (best_ar_r != 0 || best_ar_k != 0) {
            let (r, k) = (best_ar_r, best_ar_k);
            let dec_s: Vec<u8> = sample
                .iter()
                .map(|&b| b.rotate_right(r).wrapping_sub(k))
                .collect();
            if accept_recovered_text(&dec_s) {
                let full: Vec<u8> = blob
                    .get(..full_text_cap)
                    .unwrap_or(blob)
                    .iter()
                    .map(|&b| b.rotate_right(r).wrapping_sub(k))
                    .collect();
                return Some(RawCryptHit {
                    tag: format!("raw_add_rot_r{r}_k{k:02x}"),
                    is_binary_reentry: false,
                    decrypted: full,
                });
            }
        }
    }

    // 4. Position-Dependent Linear ADD+ROT: pt[i] = ror8(ct[i], r) - (bias + i * step)
    if slen >= 24 {
        const MAGICS: &[(&[u8], usize)] = &[
            (b"#!/\0", 3),
            (b"\x7fELF", 4),
            (b"PK\x03\x04", 4),
            (b"\x1f\x8b\x08\0", 3),
        ];
        for r in 0u32..=7 {
            let r0 = b0.rotate_right(r);
            let r1 = b1.rotate_right(r);
            let r2 = b2.rotate_right(r);
            let r3 = b3.rotate_right(r);
            for &(m, mlen) in MAGICS {
                let (Some(&m0), Some(&m1), Some(&m2), Some(&m3)) =
                    (m.first(), m.get(1), m.get(2), m.get(3))
                else {
                    continue;
                };
                let bias = r0.wrapping_sub(m0);
                let step = r1.wrapping_sub(m1).wrapping_sub(bias);
                if step == 0 {
                    continue;
                }
                if r2.wrapping_sub(bias.wrapping_add(step.wrapping_mul(2))) != m2 {
                    continue;
                }
                if mlen == 4 && r3.wrapping_sub(bias.wrapping_add(step.wrapping_mul(3))) != m3 {
                    continue;
                }
                let dec_lin = |src: &[u8]| -> Vec<u8> {
                    src.iter()
                        .enumerate()
                        .map(|(i, &b)| {
                            let delta = bias.wrapping_add((i as u8).wrapping_mul(step));
                            b.rotate_right(r).wrapping_sub(delta)
                        })
                        .collect()
                };
                let dec_s = dec_lin(sample);
                if let Some(hit) = check_binary_or_text(
                    format!("raw_add_rot_lin_r{r}_b{bias:02x}_s{step:02x}"),
                    &dec_s,
                    &dec_lin,
                ) {
                    return Some(hit);
                }
            }
        }
        // General ASCII fallback via first-difference mode (for scripts without #!/ magic)
        let probe_len = slen.min(1024);
        let probe = sample.get(..probe_len).unwrap_or(sample);
        for r in 0u32..=7 {
            let mut dh = [0u32; 256];
            let mut prev = b0.rotate_right(r);
            for &cb in probe.iter().skip(1) {
                let cur = cb.rotate_right(r);
                let diff = cur.wrapping_sub(prev) as usize;
                if let Some(c) = dh.get_mut(diff) {
                    *c += 1;
                }
                prev = cur;
            }
            let mut top_dc = [0u32; 3];
            let mut top_st = [0u8; 3];
            for s in 1u8..=255 {
                let cnt = dh.get(s as usize).copied().unwrap_or(0);
                if cnt > top_dc[2] {
                    top_dc[2] = cnt;
                    top_st[2] = s;
                    let mut t = 2usize;
                    while t > 0 && top_dc.get(t) > top_dc.get(t - 1) {
                        top_dc.swap(t, t - 1);
                        top_st.swap(t, t - 1);
                        t -= 1;
                    }
                }
            }
            for (&cnt, &step) in top_dc.iter().zip(top_st.iter()) {
                if step == 0 || cnt < 4 {
                    continue;
                }
                let mut uh = [0u32; 256];
                for (i, &cb) in probe.iter().enumerate() {
                    let u = cb
                        .rotate_right(r)
                        .wrapping_sub((i as u8).wrapping_mul(step)) as usize;
                    if let Some(c) = uh.get_mut(u) {
                        *c += 1;
                    }
                }
                let mut best_bw = -1e9f64;
                let mut best_b = 0u8;
                for bias in 0u8..=255 {
                    let mut ws = 0.0f64;
                    for (v, &c) in uh.iter().enumerate() {
                        if c > 0 {
                            let p = (v as u8).wrapping_sub(bias) as usize;
                            ws += (c as f64) * w.get(p).copied().unwrap_or(-6.0);
                        }
                    }
                    let mw = ws / (probe_len as f64);
                    if mw > best_bw {
                        best_bw = mw;
                        best_b = bias;
                    }
                }
                if best_bw >= 1.25 {
                    let bias = best_b;
                    let dec_s: Vec<u8> = sample
                        .iter()
                        .enumerate()
                        .map(|(i, &b)| {
                            let delta = bias.wrapping_add((i as u8).wrapping_mul(step));
                            b.rotate_right(r).wrapping_sub(delta)
                        })
                        .collect();
                    if accept_recovered_text(&dec_s) {
                        let full: Vec<u8> = blob
                            .get(..full_text_cap)
                            .unwrap_or(blob)
                            .iter()
                            .enumerate()
                            .map(|(i, &b)| {
                                let delta = bias.wrapping_add((i as u8).wrapping_mul(step));
                                b.rotate_right(r).wrapping_sub(delta)
                            })
                            .collect();
                        return Some(RawCryptHit {
                            tag: format!("raw_add_rot_lin_r{r}_b{bias:02x}_s{step:02x}"),
                            is_binary_reentry: false,
                            decrypted: full,
                        });
                    }
                }
            }
        }
    }

    // 5. Multi-Byte Repeating-Key XOR (keylen 2..=32) via Normalized Per-Column IoC
    if slen >= 32 {
        let num1: f64 = hist
            .iter()
            .filter(|&&c| c > 1)
            .map(|&c| (c as f64) * ((c - 1) as f64))
            .sum();
        let ioc1 = num1 / ((slen as f64) * ((slen - 1) as f64));

        let ioc_len = slen.min(MAX_RAW_CRYPT_IOC_SAMPLE);
        let ioc_buf = sample.get(..ioc_len).unwrap_or(sample);
        let max_klen = (ioc_len / 3).min(32);
        let mut ioc_vals = [0.0f64; 33];

        for klen in 2..=max_klen {
            let mut ioc_sum = 0.0f64;
            for r in 0..klen {
                let mut ch = [0u32; 256];
                let mut nr = 0usize;
                let mut idx = r;
                while let Some(&bv) = ioc_buf.get(idx) {
                    if let Some(c) = ch.get_mut(bv as usize) {
                        *c += 1;
                    }
                    nr += 1;
                    idx += klen;
                }
                if nr > 1 {
                    let num: f64 = ch
                        .iter()
                        .filter(|&&c| c > 1)
                        .map(|&c| (c as f64) * ((c - 1) as f64))
                        .sum();
                    ioc_sum += num / ((nr as f64) * ((nr - 1) as f64));
                }
            }
            if let Some(slot) = ioc_vals.get_mut(klen) {
                *slot = ioc_sum / (klen as f64);
            }
        }

        let mut cands: Vec<(usize, f64)> = Vec::new();
        for klen in 2..=max_klen {
            let v = ioc_vals.get(klen).copied().unwrap_or(0.0);
            if v < 0.015 {
                continue;
            }
            if ioc1 >= 0.028 && ioc1 >= v * 0.80 {
                continue;
            }
            let mut is_harmonic = false;
            let mut d = 2usize;
            while d * 2 <= klen {
                if klen.is_multiple_of(d) {
                    let dv = ioc_vals.get(d).copied().unwrap_or(0.0);
                    if dv >= v * 0.78 && dv >= 0.018 {
                        is_harmonic = true;
                        break;
                    }
                }
                d += 1;
            }
            if !is_harmonic {
                cands.push((klen, v));
            }
        }
        cands.sort_by(|a, b| b.1.total_cmp(&a.1));

        for (klen, _) in cands.into_iter().take(6) {
            let mut key_ascii = vec![0u8; klen];
            let mut key_elf = vec![0u8; klen];
            for r in 0..klen {
                let mut ch = [0u32; 256];
                let mut max_c = 0u32;
                let mut mode_b = 0u8;
                let mut idx = r;
                while let Some(&bv) = sample.get(idx) {
                    if let Some(c) = ch.get_mut(bv as usize) {
                        *c += 1;
                        if *c > max_c {
                            max_c = *c;
                            mode_b = bv;
                        }
                    }
                    idx += klen;
                }
                if let Some(slot) = key_elf.get_mut(r) {
                    *slot = mode_b;
                }
                let mut best_col_w = -1e18f64;
                let mut best_kb = 0u8;
                for k in 0u8..=255 {
                    let mut ws = 0.0f64;
                    for (b, &cnt) in ch.iter().enumerate() {
                        if cnt > 0 {
                            ws += (cnt as f64) * w.get(b ^ (k as usize)).copied().unwrap_or(-6.0);
                        }
                    }
                    if ws > best_col_w {
                        best_col_w = ws;
                        best_kb = k;
                    }
                }
                if let Some(slot) = key_ascii.get_mut(r) {
                    *slot = best_kb;
                }
            }

            let first_a = key_ascii.first().copied().unwrap_or(0);
            if !key_ascii.iter().all(|&b| b == 0) && !key_ascii.iter().all(|&b| b == first_a) {
                let dec_s = xor_repeat(sample, &key_ascii);
                if accept_recovered_text(&dec_s) {
                    let full = xor_repeat(blob.get(..full_text_cap).unwrap_or(blob), &key_ascii);
                    let kh: String = key_ascii.iter().take(8).map(|b| format!("{b:02x}")).collect();
                    return Some(RawCryptHit {
                        tag: format!("raw_xor_mb{klen}_0x{kh}"),
                        is_binary_reentry: false,
                        decrypted: full,
                    });
                }
            }

            if slen >= 64 {
                let first_e = key_elf.first().copied().unwrap_or(0);
                if !key_elf.iter().all(|&b| b == 0) && !key_elf.iter().all(|&b| b == first_e) {
                    let dec_s = xor_repeat(sample, &key_elf);
                    if validate_recovered_elf_strict(&dec_s) {
                        let full = xor_repeat(blob.get(..full_bin_cap).unwrap_or(blob), &key_elf);
                        let kh: String = key_elf.iter().take(8).map(|b| format!("{b:02x}")).collect();
                        return Some(RawCryptHit {
                            tag: format!("raw_xor_mb{klen}_elf_0x{kh}"),
                            is_binary_reentry: true,
                            decrypted: full,
                        });
                    }
                }
            }
        }
    }

    // 6. Low-IoC Known-Plaintext Binary Magic-Anchor Recovery (ELF64/32 2..=16B, GZIP 2..=8B)
    // Closes high-entropy/low-null multi-byte XOR payloads like BYP3-02c and BYP3-02d in O(1)!
    if slen >= 52 {
        const ELF_IDENTS: &[[u8; 16]] = &[
            [0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0x7F, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ];
        for ident in ELF_IDENTS {
            for klen in 2usize..=16 {
                let mut kcand = Vec::with_capacity(klen);
                for r in 0..klen {
                    let (Some(&sb), Some(&ib)) = (sample.get(r), ident.get(r)) else {
                        break;
                    };
                    kcand.push(sb ^ ib);
                }
                if kcand.len() != klen {
                    continue;
                }
                let k0 = kcand.first().copied().unwrap_or(0);
                if kcand.iter().all(|&b| b == 0) || kcand.iter().all(|&b| b == k0) {
                    continue;
                }
                let ident_ok = (klen..16).all(|i| {
                    sample
                        .get(i)
                        .zip(ident.get(i))
                        .zip(kcand.get(i % klen))
                        .is_some_and(|((&sb, &ib), &kb)| (sb ^ kb) == ib)
                });
                if !ident_ok {
                    continue;
                }
                let eh_len = if ident[4] == 2 { 64 } else { 52 };
                if let Some(eh_raw) = sample.get(..eh_len) {
                    let eh_dec = xor_repeat(eh_raw, &kcand);
                    if validate_recovered_elf_strict(&eh_dec) {
                        let full = xor_repeat(blob.get(..full_bin_cap).unwrap_or(blob), &kcand);
                        let kh: String = kcand.iter().take(8).map(|b| format!("{b:02x}")).collect();
                        return Some(RawCryptHit {
                            tag: format!("raw_xor_mb{klen}_elf_0x{kh}"),
                            is_binary_reentry: true,
                            decrypted: full,
                        });
                    }
                }
            }
        }
    }

    if slen >= 32 {
        const GZ_HDR: [u8; 8] = [0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00];
        for klen in 2usize..=8 {
            let mut kcand = Vec::with_capacity(klen);
            for r in 0..klen {
                let (Some(&sb), Some(&gb)) = (sample.get(r), GZ_HDR.get(r)) else {
                    break;
                };
                kcand.push(sb ^ gb);
            }
            if kcand.len() != klen {
                continue;
            }
            let k0 = kcand.first().copied().unwrap_or(0);
            if kcand.iter().all(|&b| b == 0) || kcand.iter().all(|&b| b == k0) {
                continue;
            }
            let hdr_ok = (klen..8).all(|i| {
                sample
                    .get(i)
                    .zip(GZ_HDR.get(i))
                    .zip(kcand.get(i % klen))
                    .is_some_and(|((&sb, &gb), &kb)| (sb ^ kb) == gb)
            });
            if !hdr_ok {
                continue;
            }
            let xfl = sample.get(8).copied().unwrap_or(0) ^ kcand.get(8 % klen).copied().unwrap_or(0);
            let osb = sample.get(9).copied().unwrap_or(0) ^ kcand.get(9 % klen).copied().unwrap_or(0);
            let b10 = sample.get(10).copied().unwrap_or(0) ^ kcand.get(10 % klen).copied().unwrap_or(0);
            let btype = (b10 >> 1) & 3;
            if matches!(xfl, 0 | 2 | 4) && matches!(osb, 0 | 3 | 255) && matches!(btype, 1 | 2) {
                let full = xor_repeat(blob.get(..full_bin_cap).unwrap_or(blob), &kcand);
                if validate_recovered_gzip_strict(&full) {
                    let kh: String = kcand.iter().take(8).map(|b| format!("{b:02x}")).collect();
                    return Some(RawCryptHit {
                        tag: format!("raw_xor_mb{klen}_gzip_0x{kh}"),
                        is_binary_reentry: true,
                        decrypted: full,
                    });
                }
            }
        }
    }

    None
}

#[cfg(test)]
mod mscan3_utf8_boundary_tests {
    use super::*;

    #[test]
    fn mscan3_pem_scan_snaps_utf8_char_boundary() {
        let b64 = "SGVsbG8sIHRoaXMgaXMgYSB0ZXN0IFBFTSBwYXlsb2FkIGJvZHkh";
        let mut s = String::from("-----BEGIN FAKE-----\n");
        s.push_str(b64);
        s.push_str("\n-----END FAKE-----\n");
        let body_start = "-----BEGIN FAKE-----".len();
        // Pad so a 4-byte UTF-8 emoji straddles byte index `body_start + 65536`.
        let target_pos = body_start + 65535;
        while s.len() < target_pos {
            s.push('a');
        }
        s.push('😀'); // bytes [target_pos .. target_pos + 4] straddle body_start + 65536!
        s.push_str("tail");
        assert!(!s.is_char_boundary(body_start + 65536));

        let payloads = extract_unstripped_pem_payloads(&s);
        assert!(
            !payloads.is_empty(),
            "extract_unstripped_pem_payloads must snap char boundary and decode PEM block"
        );
        // Also ensure strip_verified_pem_cert_blocks handles straddling UTF-8 cleanly.
        let mut cert_s = String::from("-----BEGIN CERTIFICATE-----\n");
        let cert_body_start = cert_s.len() - 1;
        cert_s.push_str(b64);
        cert_s.push_str("\n-----END CERTIFICATE-----\n");
        while cert_s.len() < cert_body_start + 65535 {
            cert_s.push('b');
        }
        cert_s.push('😀');
        assert!(!cert_s.is_char_boundary(cert_body_start + 65536));
        let _ = strip_verified_pem_cert_blocks(Path::new("cert.pem"), &cert_s);
    }
}
