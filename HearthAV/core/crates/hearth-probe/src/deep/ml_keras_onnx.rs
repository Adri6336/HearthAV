// SPDX-License-Identifier: GPL-2.0-only
//! Strict offset-0 Pickle stream-head grammar validator plus bounded zero-execution
//! Keras v3 (`.keras` `Lambda` bytecode) and ONNX (`external_data` path traversal) auditors.

use super::ml_artifacts::{decode_zip_member, find_valid_zip_eocd, MlArtifactFinding};

const MAX_KERAS_CONFIG_BYTES: usize = 2 * 1024 * 1024;
const MAX_KERAS_META_BYTES: usize = 64 * 1024;
const MAX_ONNX_SCAN_BYTES: usize = 4 * 1024 * 1024;

fn is_valid_pkl_opcode(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'.' | b'0' | b'1' | b'2' | b'B' | b'C' | b'F' | b'G' | b'I' | b'L'
            | b'M' | b'N' | b'P' | b'R' | b'S' | b'T' | b'U' | b'V' | b'X' | b'a'..=b'j'
            | b'l' | b'o'..=b'u' | b']' | b'}' | 0x80..=0x98
    )
}

fn is_post_global_op(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'.' | b'0' | b'2' | b'B' | b'C' | b'F' | b'G' | b'I' | b'L' | b'N'
            | b'P' | b'S' | b'T' | b'U' | b'V' | b'X' | b'c' | b'h' | b'j' | b'p' | b'q'
            | b'r' | b's' | b']' | b'}' | 0x82..=0x84 | 0x88..=0x8F | 0x94 | 0x95
    )
}

fn is_post_mark_op(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'B' | b'C' | b'F' | b'G' | b'I' | b'L' | b'N' | b'P' | b'S' | b'T'
            | b'U' | b'V' | b'X' | b'c' | b'd' | b'g' | b'h' | b'j' | b'l' | b't' | b']'
            | b'}' | 0x82..=0x84 | 0x88..=0x8F | 0x91
    )
}

fn is_post_cont_op(b: u8) -> bool {
    matches!(b, b'q' | b'r' | b'p' | b'(' | b's' | b'u' | b'a' | b'e' | b'.' | 0x94)
}

fn is_post_str_op(b: u8) -> bool {
    matches!(
        b,
        b'S' | b'V' | b'U' | b'X' | b'T' | b'p' | b'q' | b'r' | b'Q' | b'.'
            | 0x8C | 0x8D | 0x93 | 0x94
    )
}

fn is_pkl_ident(bytes: &[u8]) -> bool {
    let Some(&first) = bytes.first() else {
        return false;
    };
    if bytes.len() > 128 || !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

fn valid_proto0_global_at(buf: &[u8], pos: usize) -> bool {
    if buf.get(pos) != Some(&b'c') {
        return false;
    }
    let lim1 = pos.saturating_add(130).min(buf.len());
    let Some(rel1) = buf.get(pos + 1..lim1).and_then(|s| s.iter().position(|&b| b == b'\n')) else {
        return false;
    };
    let nl1 = pos + 1 + rel1;
    let lim2 = nl1.saturating_add(130).min(buf.len());
    let Some(rel2) = buf.get(nl1 + 1..lim2).and_then(|s| s.iter().position(|&b| b == b'\n')) else {
        return false;
    };
    let nl2 = nl1 + 1 + rel2;
    let Some(&next_op) = buf.get(nl2 + 1) else {
        return false;
    };
    let m = buf.get(pos + 1..nl1).unwrap_or(&[]);
    let a = buf.get(nl1 + 1..nl2).unwrap_or(&[]);
    is_pkl_ident(m) && is_pkl_ident(a) && is_post_global_op(next_op)
}

fn valid_framed_str_head(buf: &[u8]) -> bool {
    let b0 = buf.first().copied().unwrap_or(0);
    if b0 == b'S' && buf.len() >= 4 {
        let q = buf.get(1).copied().unwrap_or(0);
        if matches!(q, b'\'' | b'"') {
            let lim = buf.len().min(260);
            if let Some(rel) = buf.get(2..lim).and_then(|s| s.iter().position(|&b| b == b'\n')) {
                let nl = 2 + rel;
                return nl > 2
                    && buf.get(nl - 1) == Some(&q)
                    && buf.get(nl + 1).is_some_and(|&op| is_post_str_op(op));
            }
        }
        return false;
    }
    if matches!(b0, b'U' | 0x8C) && buf.len() >= 3 {
        let len = usize::from(buf.get(1).copied().unwrap_or(0));
        let end = 2usize.saturating_add(len);
        return buf.get(end).is_some_and(|&op| is_post_str_op(op));
    }
    false
}

/// Strict offset-0, zero-whitespace-skip, 2-opcode-continuity Pickle proto 0-5 gate.
pub(super) fn is_pickle_stream_head(buf: &[u8]) -> bool {
    if buf.len() < 2 {
        return false;
    }
    let b0 = buf.first().copied().unwrap_or(0);
    let b1 = buf.get(1).copied().unwrap_or(0);
    match b0 {
        0x80 => buf.len() >= 3 && b1 <= 5 && buf.get(2).is_some_and(|&op| is_valid_pkl_opcode(op)),
        b'c' => valid_proto0_global_at(buf, 0),
        b'(' => match b1 {
            b'c' => valid_proto0_global_at(buf, 1),
            b'S' => buf.get(2).is_some_and(|&q| matches!(q, b'\'' | b'"')),
            _ => is_post_mark_op(b1),
        },
        b'}' | b']' | b')' => is_post_cont_op(b1),
        b'S' | b'U' | 0x8C => valid_framed_str_head(buf),
        b'P' => {
            let lim = buf.len().min(66);
            let Some(rel) = buf.get(1..lim).and_then(|s| s.iter().position(|&b| b == b'\n')) else {
                return false;
            };
            let nl = 1 + rel;
            let body = buf.get(1..nl).unwrap_or(&[]);
            !body.is_empty()
                && body.len() <= 64
                && body.iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b':' | b'/' | b'=' | b'-'))
                && buf.get(nl + 1).is_some_and(|&op| {
                    matches!(
                        op,
                        b'(' | b')' | b'.' | b'0' | b'2' | b'N' | b'R' | b'a' | b'b' | b'd'
                            | b'e' | b'l' | b'q' | b'r' | b's' | b't' | b'u' | b']' | b'}' | 0x94
                    )
                })
        }
        0x82..=0x84 => {
            let arg_len = match b0 {
                0x82 => 1usize,
                0x83 => 2usize,
                _ => 4usize,
            };
            buf.get(1 + arg_len).is_some_and(|&op| {
                matches!(op, b'.' | b'(' | b')' | b'R' | b'q' | b'p' | b'r' | 0x81 | 0x85..=0x87 | 0x92 | 0x94)
            }) && buf.get(1 + arg_len..buf.len().min(256)).is_some_and(|tail| tail.contains(&b'.'))
        }
        _ => false,
    }
}

fn read_le_u16(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from(data.get(off).copied()?) | (u16::from(data.get(off + 1).copied()?) << 8))
}

fn read_le_u32(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from(read_le_u16(data, off)?) | (u32::from(read_le_u16(data, off + 2)?) << 16))
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_b64_prefix_4(tok: &[u8]) -> Option<[u8; 4]> {
    if tok.len() < 8 {
        return None;
    }
    let mut out = [0u8; 4];
    let mut n = 0usize;
    let mut i = 0usize;
    while i + 4 <= tok.len() && n < 4 {
        let c0 = b64_val(tok.get(i).copied()?)?;
        let c1 = b64_val(tok.get(i + 1).copied()?)?;
        let c2_b = tok.get(i + 2).copied()?;
        let c3_b = tok.get(i + 3).copied()?;
        let c2 = if c2_b == b'=' { 0 } else { b64_val(c2_b)? };
        let c3 = if c3_b == b'=' { 0 } else { b64_val(c3_b)? };
        if let Some(slot) = out.get_mut(n) {
            *slot = (c0 << 2) | (c1 >> 4);
            n += 1;
        }
        if c2_b != b'=' && n < 4 {
            if let Some(slot) = out.get_mut(n) {
                *slot = (c1 << 4) | (c2 >> 2);
                n += 1;
            }
        }
        if c3_b != b'=' && n < 4 {
            if let Some(slot) = out.get_mut(n) {
                *slot = (c2 << 6) | c3;
                n += 1;
            }
        }
        i += 4;
    }
    (n == 4).then_some(out)
}

fn keras_has_marshal_b64(text: &[u8]) -> bool {
    let mut i = 0usize;
    let mut seen = 0usize;
    while i < text.len() && seen < 64 {
        let is_b64 = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=');
        while i < text.len() && !text.get(i).copied().is_some_and(is_b64) {
            i += 1;
        }
        let start = i;
        while i < text.len() && text.get(i).copied().is_some_and(is_b64) {
            i += 1;
        }
        let tok = text.get(start..i).unwrap_or(&[]);
        if tok.len() >= 8 && tok.len() <= 87_384 {
            seen += 1;
            if let Some(head) = decode_b64_prefix_4(tok) {
                if head[0] == 0xE3 && head[1] <= 0x10 {
                    return true;
                }
            }
        }
    }
    false
}

fn json_key_has_str_value(text: &[u8], key: &[u8], values: &[&[u8]]) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = text.get(pos..).and_then(|s| memchr::memmem::find(s, key)) {
        let mut cur = pos.saturating_add(rel).saturating_add(key.len());
        while text.get(cur).is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) {
            cur += 1;
        }
        if text.get(cur) == Some(&b':') {
            cur += 1;
            while text.get(cur).is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n')) {
                cur += 1;
            }
            if text.get(cur) == Some(&b'"') {
                let vstart = cur + 1;
                if let Some(vend_rel) = text.get(vstart..vstart.saturating_add(64).min(text.len())).and_then(|s| s.iter().position(|&b| b == b'"')) {
                    let val = text.get(vstart..vstart + vend_rel).unwrap_or(&[]);
                    if values.contains(&val) {
                        return true;
                    }
                }
            }
        }
        pos = pos.saturating_add(rel).saturating_add(key.len());
    }
    false
}

fn has_word_needle(text: &[u8], needle: &[u8]) -> bool {
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut pos = 0usize;
    while let Some(rel) = text.get(pos..).and_then(|s| memchr::memmem::find(s, needle)) {
        let start = pos.saturating_add(rel);
        let end = start.saturating_add(needle.len());
        let prev_ok = start == 0 || !text.get(start - 1).copied().is_some_and(is_word);
        let next_ok = !text.get(end).copied().is_some_and(is_word);
        if prev_ok && next_ok {
            return true;
        }
        pos = start.saturating_add(1);
    }
    false
}

fn extract_keras_json_pair(data: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let Some(pk0) = data.get(..data.len().min(65_536)).and_then(|s| memchr::memmem::find(s, b"PK\x03\x04")) else {
        return (None, None);
    };
    let Some((eocd, total, cd_sz, cd_off)) = find_valid_zip_eocd(data) else {
        return (None, None);
    };
    let delta = eocd.saturating_sub(cd_off.saturating_add(cd_sz));
    let mut pos = cd_off.saturating_add(delta);
    let cd_end = cd_off.saturating_add(cd_sz).saturating_add(delta).min(eocd);
    let (mut count, mut cfg, mut meta) = (0usize, None, None);
    while pos.saturating_add(46) <= cd_end && count < total.min(1024) && data.get(pos..pos + 4) == Some(b"PK\x01\x02") {
        count += 1;
        let flags = read_le_u16(data, pos + 8).unwrap_or(0);
        let method = read_le_u16(data, pos + 10).unwrap_or(0);
        let comp_sz = read_le_u32(data, pos + 20).unwrap_or(0) as usize;
        let uncomp_sz = read_le_u32(data, pos + 24).unwrap_or(0) as usize;
        let name_len = read_le_u16(data, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_le_u16(data, pos + 30).unwrap_or(0) as usize;
        let cmt_len = read_le_u16(data, pos + 32).unwrap_or(0) as usize;
        let lfh_raw = read_le_u32(data, pos + 42).unwrap_or(0) as usize;
        let name = std::str::from_utf8(data.get(pos + 46..pos.saturating_add(46 + name_len).min(cd_end)).unwrap_or(&[])).unwrap_or("").to_ascii_lowercase();
        let next_cd = pos.saturating_add(46 + name_len + extra_len + cmt_len);
        if next_cd <= pos {
            break;
        }
        pos = next_cd;
        if (flags & 0x1) != 0 {
            continue;
        }
        let is_cfg = name == "config.json" || name.ends_with("/config.json");
        let is_meta = name == "metadata.json" || name.ends_with("/metadata.json");
        if !(is_cfg || is_meta) {
            continue;
        }
        let cap = if is_cfg { MAX_KERAS_CONFIG_BYTES } else { MAX_KERAS_META_BYTES };
        if uncomp_sz > cap || (comp_sz > 0 && uncomp_sz > 65_536 && uncomp_sz / comp_sz > 200) {
            continue;
        }
        let lfh_off = if delta > 0 {
            lfh_raw.saturating_add(delta)
        } else if data.get(lfh_raw..lfh_raw.saturating_add(4)) == Some(b"PK\x03\x04") {
            lfh_raw
        } else {
            lfh_raw.saturating_add(pk0)
        };
        if data.get(lfh_off..lfh_off.saturating_add(4)) != Some(b"PK\x03\x04") {
            continue;
        }
        let b_start = lfh_off.saturating_add(30 + usize::from(read_le_u16(data, lfh_off + 26).unwrap_or(0)) + usize::from(read_le_u16(data, lfh_off + 28).unwrap_or(0)));
        let raw = data.get(b_start..b_start.saturating_add(comp_sz).min(data.len())).unwrap_or(&[]);
        if let Some(blob) = decode_zip_member(raw, method, cap) {
            if is_cfg && cfg.is_none() {
                cfg = Some(blob);
            } else if is_meta && meta.is_none() {
                meta = Some(blob);
            }
        }
    }
    (cfg, meta)
}

/// Inspect Keras v3 ZIP (`config.json`) for `Lambda` bytecode or dangerous module hooks.
#[must_use]
pub fn scan_keras_zip(data: &[u8], ext: &str) -> Vec<MlArtifactFinding> {
    if !data.starts_with(b"PK\x03\x04") {
        return Vec::new();
    }
    let (Some(cfg), meta) = extract_keras_json_pair(data) else {
        return Vec::new();
    };
    let is_keras = ext.eq_ignore_ascii_case("keras")
        || meta.as_deref().is_some_and(|m| memchr::memmem::find(m, b"\"keras_version\"").is_some());
    if !is_keras {
        return Vec::new();
    }
    let dangerous_mod = json_key_has_str_value(
        &cfg,
        b"\"module\"",
        &[b"builtins", b"posix", b"nt", b"os", b"subprocess", b"ctypes"],
    );
    let has_lambda = json_key_has_str_value(&cfg, b"\"class_name\"", &[b"Lambda"]);
    let dangerous_lambda = has_lambda
        && (has_word_needle(&cfg, b"exec")
            || has_word_needle(&cfg, b"eval")
            || has_word_needle(&cfg, b"subprocess")
            || memchr::memmem::find(&cfg, b"os.system").is_some()
            || keras_has_marshal_b64(&cfg));
    if dangerous_mod || dangerous_lambda {
        return vec![MlArtifactFinding {
            code: "ml.keras.lambda_code_exec",
            severity: 8.8,
            detail: "Keras v3 model config embeds Lambda bytecode/code execution or dangerous Python module reference.".to_string(),
        }];
    }
    Vec::new()
}

fn read_proto_varint(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for shift in (0..64u32).step_by(7) {
        let b = buf.get(pos).copied()?;
        pos = pos.saturating_add(1);
        val |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
    }
    None
}

/// Audit `.onnx` Protobuf `ModelProto` `external_data` `location` entries for path traversal.
#[must_use]
pub fn scan_onnx_bytes(data: &[u8], ext: &str) -> Vec<MlArtifactFinding> {
    if !ext.eq_ignore_ascii_case("onnx") || data.len() < 2 {
        return Vec::new();
    }
    let head_lim = data.len().saturating_sub(1).min(15);
    let valid_ir = (0..head_lim).any(|i| {
        data.get(i) == Some(&0x08) && data.get(i + 1).is_some_and(|&v| (1..=15).contains(&v))
    });
    if !valid_ir {
        return Vec::new();
    }
    let capped = data.get(..data.len().min(MAX_ONNX_SCAN_BYTES)).unwrap_or(data);
    let needle = b"\x0a\x08location\x12";
    let mut pos = 0usize;
    while let Some(rel) = capped.get(pos..).and_then(|s| memchr::memmem::find(s, needle)) {
        pos = pos.saturating_add(rel).saturating_add(needle.len());
        let Some((vlen, vstart)) = read_proto_varint(capped, pos) else {
            continue;
        };
        if vlen == 0 || vlen > 4096 {
            continue;
        }
        let Ok(vlen_u) = usize::try_from(vlen) else {
            continue;
        };
        let Some(loc_bytes) = vstart.checked_add(vlen_u).and_then(|e| capped.get(vstart..e)) else {
            continue;
        };
        let loc = String::from_utf8_lossy(loc_bytes);
        if loc.starts_with('/') || loc.starts_with("~/") || loc.contains("..") {
            return vec![MlArtifactFinding {
                code: "ml.onnx.external_data_traversal",
                severity: 8.0,
                detail: "ONNX external_data location escapes model directory via absolute, home, or '..' path.".to_string(),
            }];
        }
    }
    Vec::new()
}
