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

