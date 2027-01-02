// SPDX-License-Identifier: GPL-2.0-only
//! Strict offset-0 Pickle stream-head grammar validator.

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
pub(crate) fn is_pickle_stream_head(buf: &[u8]) -> bool {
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

pub(super) struct KerasZipEntries {
    pub(super) cfgs: Vec<Vec<u8>>,
    pub(super) meta: Option<Vec<u8>>,
    pub(super) cfg_oversized: bool,
    pub(super) cfg_encrypted: bool,
    pub(super) entry_limit_exceeded: bool,
}

fn read_le_u16_local(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from(data.get(off).copied()?) | (u16::from(data.get(off + 1).copied()?) << 8))
}

/// Extract up to 8 duplicate `config.json` entries plus `metadata.json` from a Keras v3 ZIP.
pub(super) fn extract_keras_zip_entries(
    data: &[u8],
    max_cfg_bytes: usize,
    max_meta_bytes: usize,
) -> KerasZipEntries {
    let mut out = KerasZipEntries {
        cfgs: Vec::new(),
        meta: None,
        cfg_oversized: false,
        cfg_encrypted: false,
        entry_limit_exceeded: false,
    };
    let Some(pk0) = data.get(..data.len().min(65_536)).and_then(|s| memchr::memmem::find(s, b"PK\x03\x04")) else {
        return out;
    };
    let Some((eocd, total, cd_sz, cd_off)) = super::ml_artifacts::find_valid_zip_eocd(data) else {
        return out;
    };
    if total > 1024 {
        out.entry_limit_exceeded = true;
    }
    let delta = eocd.saturating_sub(cd_off.saturating_add(cd_sz));
    let mut pos = cd_off.saturating_add(delta);
    let cd_end = cd_off.saturating_add(cd_sz).saturating_add(delta).min(eocd);
    let mut count = 0usize;
    while pos.saturating_add(46) <= cd_end && count < total.min(1024) && data.get(pos..pos + 4) == Some(b"PK\x01\x02") {
        count += 1;
        let flags = read_le_u16_local(data, pos + 8).unwrap_or(0);
        let method = read_le_u16_local(data, pos + 10).unwrap_or(0);
        let comp_sz = super::ml_artifacts::read_le_u32(data, pos + 20).unwrap_or(0) as usize;
        let uncomp_sz = super::ml_artifacts::read_le_u32(data, pos + 24).unwrap_or(0) as usize;
        let name_len = read_le_u16_local(data, pos + 28).unwrap_or(0) as usize;
        let extra_len = read_le_u16_local(data, pos + 30).unwrap_or(0) as usize;
        let cmt_len = read_le_u16_local(data, pos + 32).unwrap_or(0) as usize;
        let lfh_raw = super::ml_artifacts::read_le_u32(data, pos + 42).unwrap_or(0) as usize;
        let name = std::str::from_utf8(data.get(pos + 46..pos.saturating_add(46 + name_len).min(cd_end)).unwrap_or(&[]))
            .unwrap_or("")
            .to_ascii_lowercase();
        let next_cd = pos.saturating_add(46 + name_len + extra_len + cmt_len);
        if next_cd <= pos {
            break;
        }
        pos = next_cd;
        let is_cfg = name == "config.json" || name.ends_with("/config.json");
        let is_meta = name == "metadata.json" || name.ends_with("/metadata.json");
        if !(is_cfg || is_meta) {
            continue;
        }
        if (flags & 0x1) != 0 {
            if is_cfg {
                out.cfg_encrypted = true;
            }
            continue;
        }
        let cap = if is_cfg { max_cfg_bytes } else { max_meta_bytes };
        if uncomp_sz > cap || (comp_sz > 0 && uncomp_sz > 65_536 && uncomp_sz / comp_sz > 200) {
            if is_cfg {
                out.cfg_oversized = true;
            }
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
        let b_start = lfh_off.saturating_add(
            30 + usize::from(read_le_u16_local(data, lfh_off + 26).unwrap_or(0))
                + usize::from(read_le_u16_local(data, lfh_off + 28).unwrap_or(0)),
        );
        let raw = data.get(b_start..b_start.saturating_add(comp_sz).min(data.len())).unwrap_or(&[]);
        if let Some(blob) = super::ml_artifacts::decode_zip_member(raw, method, cap.saturating_add(1)) {
            if is_cfg && blob.len() > max_cfg_bytes {
                out.cfg_oversized = true;
            } else if is_cfg {
                if out.cfgs.len() < 8 {
                    out.cfgs.push(blob);
                } else {
                    out.entry_limit_exceeded = true;
                }
            } else if is_meta && (out.meta.is_none() || memchr::memmem::find(&blob, b"\"keras_version\"").is_some()) {
                out.meta = Some(blob);
            }
        }
    }
    if count >= 1024 && pos.saturating_add(46) <= cd_end && data.get(pos..pos + 4) == Some(b"PK\x01\x02") {
        out.entry_limit_exceeded = true;
    }
    out
}

/// Byte-level fallback matching Python `_KERAS_DANGEROUS_MOD_RE` for malformed `config.json`.
pub(super) fn has_dangerous_keras_mod_bytes(text: &[u8], dangerous_mods: &[&str]) -> bool {
    let mut pos = 0usize;
    while let Some(rel) = text.get(pos..).and_then(|s| memchr::memmem::find(s, b"\"module\"")) {
        let mut cur = pos.saturating_add(rel).saturating_add(8);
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
                let vend = vstart.saturating_add(256).min(text.len());
                if let Some(qrel) = text.get(vstart..vend).and_then(|s| s.iter().position(|&b| b == b'"')) {
                    let val = text.get(vstart..vstart + qrel).unwrap_or(&[]);
                    let root = val.split(|&b| b == b'.').next().unwrap_or(val);
                    if let Ok(rs) = std::str::from_utf8(root) {
                        if dangerous_mods.contains(&rs) {
                            return true;
                        }
                    }
                }
            }
        }
        pos = pos.saturating_add(rel).saturating_add(8);
    }
    false
}

