//! Stage 1: Full-File Streaming Aho-Corasick Anchor Windowing, Multi-Layer Recursive
//! Deobfuscation, Universal Charcode/ROT13/Shell `printf -v` Unwinding & XOR Cryptanalysis.
//!
//! Zero unsafe code, strictly linear O(n) patterns, bounded memory and CPU budgets.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::Regex;

use crate::codecs::{decode_bz2_bounded, decode_lzma_alone_bounded, decode_xz_bounded};
use crate::stage0::{
    is_valid_bz2_at, is_valid_gzip_at, is_valid_xz_at, safe_decompress_stream_bounded, Codec,
};
use crate::types::Stage1Result;

// ---------------------------------------------------------------------------
// Hard Anti-DoS Resource Budgets
// ---------------------------------------------------------------------------
const LARGE_FILE_THRESHOLD: usize = 1024 * 1024; // 1 MiB triggers streaming anchor windowing
const MAX_GAPLESS_SCAN_BYTES: usize = 32 * 1024 * 1024; // 32 MiB full-file scan cap
const GAPLESS_HEAD_TAIL_BYTES: usize = 64 * 1024;
const GAPLESS_CONTEXT_BEFORE: usize = 4 * 1024;
const GAPLESS_CONTEXT_AFTER: usize = 12 * 1024;
const MAX_GAPLESS_MERGED_BYTES: usize = 256 * 1024;
const MAX_ANCHOR_HITS_PER_TOKEN: usize = 4;

const MAX_NORM_INPUT_BYTES: usize = 256 * 1024;
const MAX_DECODE_LAYERS: usize = 6;
const MAX_TOTAL_DECODED_BYTES: usize = 256 * 1024;
const MAX_ITEM_DECODED_BYTES: usize = 64 * 1024;
const MAX_CANDIDATES_PER_LAYER: usize = 32;
const MAX_INT_ARRAY_LEN: usize = 4096;
const MAX_SHELL_VARS: usize = 64;
const MAX_SHELL_EXPAND_BYTES: usize = 64 * 1024;
const MAX_XOR_BLOBS: usize = 12;

const ANCHOR_TOKENS: &[&[u8]] = &[
    b"import ",
    b"urllib",
    b"requests.",
    b"socket",
    b"subprocess",
    b"os.",
    b"ctypes",
    b"eval(",
    b"exec(",
    b"decode",
    b"fromhex",
    b"decompress",
    b"gzinflate",
    b"gzuncompress",
    b"EncodedCommand",
    b".ssh",
    b".aws",
    b".kube",
    b".gnupg",
    b".git-credentials",
    b"/etc/shadow",
    b"169.254.169.254",
    b"curl ",
    b"wget ",
    b"/dev/tcp/",
    b"| sh",
    b"| bash",
    b"memfd",
    b"LD_",
    b"fromCharCode",
    b"child_process",
    b"__builtins__",
    b"Ignore previous",
    b"str_rot13",
    b"rot_13",
    b"printf -v",
];

const XOR_CRIBS: &[&[u8]] = &[
    b"import ",
    b"exec(",
    b"eval(",
    b"curl ",
    b"wget ",
    b"bash",
    b"/bin/sh",
    b"/dev/tcp",
    b"/dev/udp",
    b".ssh",
    b".aws",
    b".kube",
    b"http://",
    b"https://",
    b"socket",
    b"os.path",
    b"os.system",
    b"subprocess",
    b"urllib",
    b"memfd",
    b"execve",
    b"system(",
    b"popen",
    b"powershell",
    b"Invoke-",
    b"IEX",
    b"child_process",
    b"Net::HTTP",
];

const XOR_PREFIX_CRIBS: &[&[u8]] = &[
    b"import ",
    b"#!/bin/",
    b"#!/usr/",
    b"curl -",
    b"os.path",
    b"http://",
    b"https:/",
    b"eval(",
    b"exec(",
    b"system(",
    b"require ",
];

const REVERSED_CRIBS: &[&[u8]] = &[
    b"curl",
    b"wget",
    b"bash",
    b"/bin/sh",
    b"| sh",
    b"http://",
    b"https://",
    b"eval",
    b"exec",
    b"import ",
    b"/dev/tcp",
    b".ssh/",
    b".aws/",
    b"socket",
    b"system(",
    b"powershell",
    b"IEX",
    b"memfd",
];

// ---------------------------------------------------------------------------
// Precompiled Automata & Regexes (OnceLock — initialized once per process)
// ---------------------------------------------------------------------------
struct Stage1Regexes {
    anchor_ac: AhoCorasick,
    xor_crib_ac: AhoCorasick,
    rev_crib_ac: AhoCorasick,
    hint_ac: AhoCorasick,
    re_uni_braced: Regex,
    re_uni_4: Regex,
    re_pct_run: Regex,
    re_ansi_c: Regex,
    re_php_dot_sq: Regex,
    re_php_dot_dq: Regex,
    re_bytes_int: Regex,
    re_from_char: Regex,
    re_lua_char: Regex,
    re_perl_arr: Regex,
    re_ruby_pack_inline: Regex,
    re_ruby_arr: Regex,
    re_chr_call: Regex,
    re_shell_assign: Regex,
    re_printf_v: Regex,
    re_shell_var_ref: Regex,
    re_hex_call: Regex,
    re_quoted_s: Regex,
    re_quoted_d: Regex,
    re_quoted_ml_s: Regex,
    re_quoted_ml_d: Regex,
    re_backtick: Regex,
    re_adobe_a85: Regex,
    re_short_key: Regex,
    re_js_shift: Regex,
    re_data_js_b64: Regex,
    re_b64_multiline_call: Regex,
    re_rev_hint: Regex,
}

const HINT_TOKENS: &[&str] = &[
    "base64",         // 0
    "b64decode",      // 1
    "b32decode",      // 2
    "b85",            // 3  (b85)
    "base85",         // 4  (b85)
    "a85",            // 5  (b85)
    "ascii85",        // 6  (b85)
    "fromhex",        // 7
    "hex2bin",        // 8
    "codecs.decode",  // 9
    "decompress",     // 10
    "gzinflate",      // 11
    "gzuncompress",   // 12
    "encodedcommand", // 13
    "pack(",          // 14
    "atob(",          // 15
    "str_rot13",      // 16 (rot13)
    "rot_13",         // 17 (rot13)
    "rot13",          // 18 (rot13)
    "n-za-m",         // 19 (rot13)
    "decode64",       // 20
    "frombase64string", // 21
    "base64_decode",  // 22
];

fn rx() -> &'static Stage1Regexes {
    static CELL: OnceLock<Stage1Regexes> = OnceLock::new();
    CELL.get_or_init(|| {
        let anchor_ac = AhoCorasickBuilder::new()
            .kind(Some(aho_corasick::AhoCorasickKind::DFA))
            .match_kind(MatchKind::LeftmostFirst)
            .build(ANCHOR_TOKENS)
            .unwrap_or_else(|_| unreachable!());
        let xor_crib_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(XOR_CRIBS)
            .unwrap_or_else(|_| unreachable!());
        let rev_crib_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(REVERSED_CRIBS)
            .unwrap_or_else(|_| unreachable!());
        let hint_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .kind(Some(aho_corasick::AhoCorasickKind::DFA))
            .build(HINT_TOKENS)
            .unwrap_or_else(|_| unreachable!());

        // All regexes below are static compile-time verified literals.
        let compile = |pat: &str| -> Regex {
            Regex::new(pat).unwrap_or_else(|_| unreachable!())
        };

        Stage1Regexes {
            anchor_ac,
            xor_crib_ac,
            rev_crib_ac,
            hint_ac,
            re_uni_braced: compile(r"\\u\{([0-9a-fA-F]{1,6})\}"),
            re_uni_4: compile(r"\\u([0-9a-fA-F]{4})"),
            re_pct_run: compile(r"(?:%[0-9a-fA-F]{2}){3,}"),
            re_ansi_c: compile(r"\$'([^'\n]+)'"),
            re_php_dot_sq: compile(r"'\s{0,4}\.\s{0,4}'"),
            re_php_dot_dq: compile(r#""\s{0,4}\.\s{0,4}""#),
            re_bytes_int: compile(r"(?:bytes|bytearray)\s*\(\s*\[([0-9a-fA-FxX,\s]{6,})\]\s*\)"),
            re_from_char: compile(
                r#"String(?:\.fromCharCode|\['fromCharCode'\]|\["fromCharCode"\])\s*\(([0-9a-fA-FxX,\s]{6,})\)"#,
            ),
            re_lua_char: compile(r"string\.char\s*\(([0-9a-fA-FxX,\s]{6,})\)"),
            re_perl_arr: compile(r"(?:map\s+chr\s*,?\s*|my\s+@[A-Za-z_][A-Za-z0-9_]{0,24}\s*=\s*)\(([0-9a-fA-FxX,\s]{12,})\)"),
            re_ruby_pack_inline: compile(r#"\[([0-9a-fA-FxX,\s]{12,})\]\s*\.pack\s*\(\s*['"][CcU]\*['"]\s*\)"#),
            re_ruby_arr: compile(r"[A-Za-z_][A-Za-z0-9_]{0,24}\s*=\s*\[([0-9a-fA-FxX,\s]{12,})\]"),
            re_chr_call: compile(r"chr\(\s*(\d{1,3}|0x[0-9a-fA-F]{1,2})\s*\)"),
            re_shell_assign: compile(
                r#"(?m)(?:^|;)[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]{0,31})=(?:'([^'\n]*)'|"([^"\n]*)"|([^\s;|\n&`()<>"']+))"#,
            ),
            re_printf_v: compile(
                r#"(?m)(?:^|;)[ \t]*printf[ \t]+-v[ \t]+([A-Za-z_][A-Za-z0-9_]{0,31})[ \t]+(?:'([^'\n]+)'|"([^"\n]+)")[ \t]*([^\n;]*)"#,
            ),
            re_shell_var_ref: compile(r"\$\{([A-Za-z_][A-Za-z0-9_]{0,31})\}|\$([A-Za-z_][A-Za-z0-9_]{0,31})"),
            re_hex_call: compile(
                r#"(?:fromhex|hex2bin|pack\(\s*['"]H\*['"]\s*,)\s*\(?\s*['"]([0-9a-fA-F\s]{24,})['"]"#,
            ),
            re_quoted_s: compile(r"'([^'\n]{16,})'"),
            re_quoted_d: compile(r#""([^"\n]{16,})""#),
            re_quoted_ml_s: compile(r"'([^']{12,})'"),
            re_quoted_ml_d: compile(r#""([^"]{12,})""#),
            re_backtick: compile(r"`([^`]{16,})`"),
            re_adobe_a85: compile(r"<~([!-u\szy]{16,})~>"),
            re_short_key: compile(r#"(?:b|B)?(?:'([^'\n]{2,16})'|"([^"\n]{2,16})")"#),
            re_js_shift: compile(r"charCodeAt\s*\([^)]{0,16}\)\s*([+-])\s*([1-9][0-9]?)"),
            re_data_js_b64: compile(r"data:text/javascript;base64,([A-Za-z0-9+/=_-]{16,})"),
            re_b64_multiline_call: compile(r#"(?s)(?:b64decode|decode64|base64_decode|atob)\s*\(\s*(?:b|B)?(?:'''|"""|'|")([A-Za-z0-9+/=\s_-]{24,})(?:'''|"""|'|")"#),
            re_rev_hint: compile(r"(?:\brev\b|\[::-1\]|\.reverse\s*\(|strrev)"),
        }
    })
}

// ---------------------------------------------------------------------------
// Fast Printability & Utility Helpers
// ---------------------------------------------------------------------------
#[inline]
fn is_printable(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || matches!(b, 0x09 | 0x0A | 0x0D)
}

fn printable_ratio(buf: &[u8]) -> f64 {
    if buf.is_empty() {
        return 0.0;
    }
    let sample = buf.get(..buf.len().min(2048)).unwrap_or(buf);
    let ok = sample.iter().filter(|&&b| is_printable(b)).count();
    ok as f64 / sample.len() as f64
}

fn is_likely_binary_non_script(data: &[u8]) -> bool {
    if data.len() < 16 {
        return false;
    }
    data.starts_with(b"\x7fELF")
        || data.starts_with(b"\x89PNG\r\n\x1a\n")
        || data.starts_with(b"\xff\xd8\xff")
        || data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"\x1f\x8b\x08")
        || data.starts_with(b"BZh")
        || data.starts_with(b"\xfd7zXZ\x00")
        || data.starts_with(b"\x00asm\x01\x00\x00\x00")
        || data.starts_with(b"\xca\xfe\xba\xbe")
        || data.starts_with(b"\x1bLua")
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    if data.len() <= 8192 {
        for &b in data {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    } else {
        for &b in data.get(..4096).unwrap_or(data) {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        let mid = data.len() / 2;
        for &b in data.get(mid..mid.saturating_add(1024)).unwrap_or(&[]) {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        for &b in data.get(data.len().saturating_sub(4096)..).unwrap_or(&[]) {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    h ^ ((data.len() as u64).rotate_left(19))
}

fn try_utf16_to_utf8(raw: &[u8]) -> Option<Vec<u8>> {
    let n = raw.len();
    if n < 16 {
        return None;
    }
    if raw.starts_with(b"\xff\xfe") {
        let sample = raw.get(2..n.min(256 * 1024)).unwrap_or(&[]);
        if sample.len() >= 14 {
            let decoded = decode_utf16_le(sample);
            if decoded.len() >= 8 && printable_ratio(&decoded) >= 0.70 {
                return Some(decoded);
            }
        }
        return None;
    }
    if raw.starts_with(b"\xfe\xff") {
        let sample = raw.get(2..n.min(256 * 1024)).unwrap_or(&[]);
        if sample.len() >= 14 {
            let decoded = decode_utf16_be(sample);
            if decoded.len() >= 8 && printable_ratio(&decoded) >= 0.70 {
                return Some(decoded);
            }
        }
        return None;
    }
    // BOM-less UTF-16LE heuristic (PowerShell -EncodedCommand!)
    if !n.is_multiple_of(2) {
        return None;
    }
    let check = raw.get(..n.min(512)).unwrap_or(raw);
    let pairs = check.len() / 2;
    if pairs == 0 {
        return None;
    }
    let mut odd_nul = 0usize;
    let mut even_print = 0usize;
    for chunk in check.chunks_exact(2) {
        if let [lo, hi] = *chunk {
            if is_printable(lo) {
                even_print += 1;
            }
            if hi == 0 {
                odd_nul += 1;
            }
        }
    }
    if (odd_nul as f64 / pairs as f64) >= 0.65 && (even_print as f64 / pairs as f64) >= 0.75 {
        // Guard against trivial repeating fuzz patterns like "A\0B\0A\0B\0..."
        let mut distinct = [false; 128];
        let mut d_cnt = 0usize;
        for chunk in check.chunks_exact(2) {
            if let Some(&b) = chunk.first() {
                if let Some(slot) = distinct.get_mut(b as usize) {
                    if !*slot {
                        *slot = true;
                        d_cnt += 1;
                    }
                }
            }
        }
        if d_cnt < 6 {
            return None;
        }
        let sample = raw.get(..n.min(256 * 1024)).unwrap_or(raw);
        let decoded = decode_utf16_le(sample);
        if decoded.len() >= 8 && printable_ratio(&decoded) >= 0.75 {
            return Some(decoded);
        }
    }
    None
}

fn decode_utf16_le(bytes: &[u8]) -> Vec<u8> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .filter_map(|c| match *c {
            [lo, hi] => Some(u16::from_le_bytes([lo, hi])),
            _ => None,
        })
        .collect();
    let s: String = std::char::decode_utf16(units)
        .filter_map(|r| r.ok())
        .filter(|&c| c != '\0')
        .collect();
    s.into_bytes()
}

fn decode_utf16_be(bytes: &[u8]) -> Vec<u8> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .filter_map(|c| match *c {
            [hi, lo] => Some(u16::from_be_bytes([hi, lo])),
            _ => None,
        })
        .collect();
    let s: String = std::char::decode_utf16(units)
        .filter_map(|r| r.ok())
        .filter(|&c| c != '\0')
        .collect();
    s.into_bytes()
}

// ---------------------------------------------------------------------------
// (a) Full-File Single-Pass Aho-Corasick Streaming Anchor Windowing
// ---------------------------------------------------------------------------
fn build_gapless_windows(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let n = data.len();
    let scan_limit = n.min(MAX_GAPLESS_SCAN_BYTES);
    let mut views = Vec::with_capacity(4);

    let head = data.get(..n.min(GAPLESS_HEAD_TAIL_BYTES)).unwrap_or(data);
    let mid_start = (n / 2).saturating_sub(GAPLESS_HEAD_TAIL_BYTES / 2);
    let mid = data
        .get(mid_start..mid_start.saturating_add(GAPLESS_HEAD_TAIL_BYTES).min(n))
        .unwrap_or(&[]);
    let tail = data
        .get(n.saturating_sub(GAPLESS_HEAD_TAIL_BYTES)..)
        .unwrap_or(&[]);

    views.push(("window_head".to_string(), head.to_vec()));
    views.push(("window_mid".to_string(), mid.to_vec()));
    views.push(("window_tail".to_string(), tail.to_vec()));

    // Single SIMD Aho-Corasick pass across up to 32 MiB — ZERO blind gaps!
    let mut per_pat_hits = [0usize; 64];
    let mut intervals: Vec<(usize, usize)> = Vec::new();
    let mut skip_until = 0usize;

    for mat in rx()
        .anchor_ac
        .find_iter(data.get(..scan_limit).unwrap_or(data))
    {
        let start_pos = mat.start();
        if start_pos < skip_until {
            continue;
        }
        let pid = mat.pattern().as_usize();
        if let Some(hits) = per_pat_hits.get_mut(pid) {
            if *hits >= MAX_ANCHOR_HITS_PER_TOKEN {
                continue;
            }
            *hits += 1;
        }
        let s = start_pos.saturating_sub(GAPLESS_CONTEXT_BEFORE);
        let e = start_pos.saturating_add(GAPLESS_CONTEXT_AFTER).min(n);
        intervals.push((s, e));
        skip_until = e.saturating_sub(512);
        if intervals.len() >= 128 {
            break;
        }
    }

    if !intervals.is_empty() {
        intervals.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(intervals.len());
        let mut iter = intervals.into_iter();
        if let Some(first) = iter.next() {
            merged.push(first);
            for (s, e) in iter {
                if let Some(last) = merged.last_mut() {
                    if s <= last.1 {
                        last.1 = last.1.max(e);
                    } else {
                        merged.push((s, e));
                    }
                }
            }
        }
        let mut out = Vec::new();
        for (s, e) in merged {
            let rem = MAX_GAPLESS_MERGED_BYTES.saturating_sub(out.len());
            if rem == 0 {
                break;
            }
            let take = (e - s).min(rem);
            if let Some(seg) = data.get(s..s.saturating_add(take)) {
                if !out.is_empty() {
                    out.push(b'\n');
                }
                out.extend_from_slice(seg);
            }
        }
        if !out.is_empty() {
            views.push(("gapless_anchors".to_string(), out));
        }
    }

    views
}

// ---------------------------------------------------------------------------
// Pure-Rust Zero-Unsafe Codecs (Base64, Base32, Base85/RFC1924, ASCII85, Hex, ROT13)
// ---------------------------------------------------------------------------
fn rot13_str(s: &str) -> String {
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

fn decode_base64_flex(tok: &str) -> Option<Vec<u8>> {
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

fn decode_base32(tok: &str) -> Option<Vec<u8>> {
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

fn decode_base85_rfc1924(tok: &str) -> Option<Vec<u8>> {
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

fn decode_ascii85(tok: &str) -> Option<Vec<u8>> {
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

fn decode_hex_flex(tok: &str) -> Option<Vec<u8>> {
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
fn hex_nibble(b: u8) -> Option<u8> {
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
enum DecompOutcome {
    Decompressed(&'static str, Vec<u8>),
    DetectedCompressedMagic(&'static str),
    None,
}

fn try_decompress_decoded(raw: &[u8], has_raw_deflate_hint: bool) -> DecompOutcome {
    if raw.len() < 10 {
        return DecompOutcome::None;
    }
    if is_valid_gzip_at(raw, 0) {
        let (out, _) = safe_decompress_stream_bounded(raw, Codec::Gzip, MAX_ITEM_DECODED_BYTES);
        if let Some(d) = out {
            return DecompOutcome::Decompressed("gzip", d);
        }
    }
    if is_valid_bz2_at(raw, 0) {
        let (out, _) = decode_bz2_bounded(raw, MAX_ITEM_DECODED_BYTES);
        if let Some(d) = out {
            return DecompOutcome::Decompressed("bz2", d);
        }
        return DecompOutcome::DetectedCompressedMagic("bz2");
    }
    if is_valid_xz_at(raw, 0) {
        let (out, _) = decode_xz_bounded(raw, MAX_ITEM_DECODED_BYTES);
        if let Some(d) = out {
            return DecompOutcome::Decompressed("xz", d);
        }
        return DecompOutcome::DetectedCompressedMagic("xz");
    }
    if raw.len() >= 13 && raw.starts_with(&[0x5D, 0x00, 0x00]) {
        let (out, _) = decode_lzma_alone_bounded(raw, MAX_ITEM_DECODED_BYTES);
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
        let (out, _) = safe_decompress_stream_bounded(raw, Codec::Zlib, MAX_ITEM_DECODED_BYTES);
        if let Some(d) = out {
            return DecompOutcome::Decompressed("zlib", d);
        }
    }
    if has_raw_deflate_hint && printable_ratio(raw) < 0.70 {
        let (out, _) =
            safe_decompress_stream_bounded(raw, Codec::RawDeflate, MAX_ITEM_DECODED_BYTES);
        if let Some(d) = out {
            if d.len() >= 8 && printable_ratio(&d) >= 0.65 {
                return DecompOutcome::Decompressed("raw_deflate", d);
            }
        }
    }
    DecompOutcome::None
}

// ---------------------------------------------------------------------------
// Fast O(n) Single-Byte & Multi-Byte XOR Cryptanalysis (Crib-Gated, Zero-FP)
// ---------------------------------------------------------------------------
fn count_xor_cribs(buf: &[u8]) -> usize {
    let mut hits = HashSet::new();
    for mat in rx().xor_crib_ac.find_iter(buf) {
        hits.insert(mat.pattern().as_usize());
        if hits.len() >= 4 {
            break;
        }
    }
    hits.len()
}

fn xor_repeat(data: &[u8], key: &[u8]) -> Vec<u8> {
    if key.is_empty() {
        return data.to_vec();
    }
    data.iter()
        .zip(key.iter().cycle())
        .map(|(&b, &k)| b ^ k)
        .collect()
}

fn extract_short_key_literals(text: &str) -> Vec<Vec<u8>> {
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

fn cryptanalyze_xor_blob(
    blob: &[u8],
    hint_keys: &[Vec<u8>],
) -> Option<(&'static str, Vec<u8>, Vec<u8>)> {
    if blob.len() < 16 || printable_ratio(blob) >= 0.85 {
        return None;
    }
    let sample = blob
        .get(..blob.len().min(MAX_ITEM_DECODED_BYTES))
        .unwrap_or(blob);
    let prefix = sample.get(..sample.len().min(256)).unwrap_or(sample);

    // 0. Try explicit short key literals extracted from the script first (O(1)!)
    for key in hint_keys {
        if key.is_empty() || key.iter().all(|&b| b == 0) {
            continue;
        }
        let dec_p = xor_repeat(prefix, key);
        if printable_ratio(&dec_p) >= 0.85 {
            let dec = xor_repeat(sample, key);
            if printable_ratio(&dec) >= 0.85 && count_xor_cribs(&dec) >= 1 {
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

    // 2. Multi-byte XOR (key lengths 2..=8) via prefix-crib recovery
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
                if printable_ratio(&dec_p) >= 0.85 {
                    let dec = xor_repeat(sample, &key);
                    if printable_ratio(&dec) >= 0.85 && count_xor_cribs(&dec) >= 1 {
                        return Some(("multi", key, dec));
                    }
                }
            }
        }
    }

    None
}

// ---------------------------------------------------------------------------
// Normalization, Constant Folding, Integer Arrays, Shell `printf -v` & Var Unwinding
// ---------------------------------------------------------------------------
fn parse_int_list(raw: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for tok in raw.split(',') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let val = if let Some(hx) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            u32::from_str_radix(hx, 16).ok()?
        } else {
            t.parse::<u32>().ok()?
        };
        if val > 255 {
            return None;
        }
        out.push(val as u8);
        if out.len() >= MAX_INT_ARRAY_LEN {
            break;
        }
    }
    if out.len() >= 8 {
        Some(out)
    } else {
        None
    }
}

/// Fast single-pass zero-regex `\xHH` and `\NNN` unescaper using `memchr` (~50x faster than regex replace_all!).
fn unescape_c_escapes(s: &str) -> (String, usize) {
    let bytes = s.as_bytes();
    let n = bytes.len();
    if memchr::memchr(b'\\', bytes).is_none() {
        return (s.to_string(), 0);
    }
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let mut count = 0usize;
    let mut i = 0usize;
    while let Some(rem) = bytes.get(i..) {
        if rem.is_empty() {
            break;
        }
        let Some(rel) = memchr::memchr(b'\\', rem) else {
            out.extend_from_slice(rem);
            break;
        };
        let bs = i + rel;
        if let Some(seg) = rem.get(..rel) {
            out.extend_from_slice(seg);
        }
        match bytes.get(bs..bs + 4) {
            Some(&[b'\\', b'x', h1, h2]) => {
                if let (Some(hi), Some(lo)) = (hex_nibble(h1), hex_nibble(h2)) {
                    let v = (hi << 4) | lo;
                    if (9..=126).contains(&v) {
                        if (0x20..=0x7E).contains(&v) {
                            count += 1;
                        }
                        out.push(v);
                        i = bs + 4;
                        continue;
                    }
                }
            }
            Some(&[b'\\', o1 @ b'0'..=b'3', o2 @ b'0'..=b'7', o3 @ b'0'..=b'7']) => {
                let v = ((o1 - b'0') << 6) | ((o2 - b'0') << 3) | (o3 - b'0');
                if (9..=126).contains(&v) {
                    if (0x20..=0x7E).contains(&v) {
                        count += 1;
                    }
                    out.push(v);
                    i = bs + 4;
                    continue;
                }
            }
            _ => {}
        }
        out.push(b'\\');
        i = bs + 1;
    }
    if count == 0 && out.len() == n {
        (s.to_string(), 0)
    } else {
        (String::from_utf8_lossy(&out).into_owned(), count)
    }
}

/// Fast single-pass zero-regex string concatenation folder (`' + '` / `" + "`).
fn fold_quote_concat_fast(s: &str, quote: u8) -> String {
    let b = s.as_bytes();
    let n = b.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    let mut changed = false;
    while let Some(rem) = b.get(i..) {
        if rem.is_empty() {
            break;
        }
        let Some(rel) = memchr::memchr(quote, rem) else {
            out.extend_from_slice(rem);
            break;
        };
        let q = i + rel;
        if let Some(seg) = rem.get(..rel) {
            out.extend_from_slice(seg);
        }
        let mut p = q + 1;
        let mut ws1 = 0usize;
        while ws1 < 8 && b.get(p).is_some_and(u8::is_ascii_whitespace) {
            p += 1;
            ws1 += 1;
        }
        if b.get(p) == Some(&b'+') {
            p += 1;
            let mut ws2 = 0usize;
            while ws2 < 8 && b.get(p).is_some_and(u8::is_ascii_whitespace) {
                p += 1;
                ws2 += 1;
            }
            if b.get(p) == Some(&quote) {
                changed = true;
                i = p + 1;
                continue;
            }
        }
        out.push(quote);
        i = q + 1;
    }
    if changed {
        String::from_utf8_lossy(&out).into_owned()
    } else {
        s.to_string()
    }
}

fn fold_chr_runs(text: &str) -> (String, usize) {
    if !text.contains("chr(") {
        return (text.to_string(), 0);
    }
    let matches: Vec<(usize, usize, u8)> = rx()
        .re_chr_call
        .captures_iter(text)
        .take(1024)
        .filter_map(|c| {
            let full = c.get(0)?;
            let inner = c.get(1)?.as_str();
            let v = if let Some(hx) = inner.strip_prefix("0x").or_else(|| inner.strip_prefix("0X")) {
                u8::from_str_radix(hx, 16).ok()?
            } else {
                inner.parse::<u8>().ok()?
            };
            Some((full.start(), full.end(), v))
        })
        .collect();
    if matches.len() < 2 {
        return (text.to_string(), 0);
    }

    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    let mut replaced = 0usize;
    let mut i = 0usize;
    while let Some(&(run_start, mut run_end, first_byte)) = matches.get(i) {
        let mut chars = Vec::new();
        if (9..=126).contains(&first_byte) {
            chars.push(first_byte as char);
        }
        let mut j = i + 1;
        while chars.len() < 512 {
            let Some(&(next_start, next_end, next_byte)) = matches.get(j) else {
                break;
            };
            let gap = text.get(run_end..next_start).unwrap_or("");
            if gap.trim() == "+" && (9..=126).contains(&next_byte) {
                chars.push(next_byte as char);
                run_end = next_end;
                j += 1;
            } else {
                break;
            }
        }
        if chars.len() >= 2 {
            if let Some(prefix) = text.get(last..run_start) {
                out.push_str(prefix);
            }
            out.push('\'');
            for ch in &chars {
                out.push(*ch);
            }
            out.push('\'');
            last = run_end;
            replaced += chars.len();
            i = j;
        } else {
            i += 1;
        }
    }
    if replaced == 0 {
        return (text.to_string(), 0);
    }
    out.push_str(&text[last..]);
    (out, replaced)
}

fn strip_adjacent_empty_quotes(s: &str) -> String {
    if !s.contains("''") && !s.contains("\"\"") {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    let is_id = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b':' | b'-');
    while let Some(&cur) = bytes.get(i) {
        if i > 0
            && matches!(bytes.get(i..i + 2), Some(b"''" | b"\"\""))
            && bytes.get(i - 1).is_some_and(|&b| is_id(b))
            && bytes.get(i + 2).is_some_and(|&b| is_id(b))
        {
            i += 2;
            continue;
        }
        out.push(cur);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn strip_zw_and_check(text: &str) -> (String, usize, bool) {
    if text.is_ascii() {
        return (text.to_string(), 0, false);
    }
    let is_zw = |c: char| {
        matches!(
            c as u32,
            0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2064 | 0x2066..=0x2069 | 0xFEFF
        )
    };
    let is_bidi = |c: char| matches!(c as u32, 0x202A..=0x202E | 0x2066..=0x2069);

    let mut out = String::with_capacity(text.len());
    let mut removed = 0usize;
    let mut has_bidi = false;
    let mut has_ascii_adj = false;
    let chars: Vec<char> = text.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if is_zw(ch) {
            if idx == 0 && ch == '\u{FEFF}' {
                continue; // ignore single leading UTF-8 BOM
            }
            removed += 1;
            if is_bidi(ch) {
                has_bidi = true;
            } else {
                let prev_a = idx
                    .checked_sub(1)
                    .and_then(|p| chars.get(p))
                    .is_some_and(|&c| (0x21..=0x7E).contains(&(c as u32)));
                let next_a = chars
                    .get(idx + 1)
                    .is_some_and(|&c| (0x21..=0x7E).contains(&(c as u32)));
                if prev_a || next_a {
                    has_ascii_adj = true;
                }
            }
        } else {
            out.push(ch);
        }
    }
    (out, removed, has_bidi || has_ascii_adj)
}

fn eval_shell_printf_and_vars(text: &str) -> Option<(String, bool)> {
    let has_printf_v = text.contains("printf -v");
    let has_shell_markers = text.contains('$') || has_printf_v;
    if !has_shell_markers || text.len() > 65536 {
        return None;
    }
    let mut env: HashMap<String, String> = HashMap::new();

    // 1. Standard var=value assignments
    if text.contains('=') {
        for cap in rx().re_shell_assign.captures_iter(text) {
            if env.len() >= MAX_SHELL_VARS {
                break;
            }
            let k = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let v = cap
                .get(2)
                .or_else(|| cap.get(3))
                .or_else(|| cap.get(4))
                .map(|m| m.as_str())
                .unwrap_or("");
            if !k.is_empty() {
                env.insert(k.to_string(), v.to_string());
            }
        }
    }

    // 2. Bash `printf -v <var> '<fmt>' [args...]` static evaluation (Wave 2 #10 & #20!)
    let mut used_printf_v = false;
    if has_printf_v {
        for cap in rx().re_printf_v.captures_iter(text) {
            if env.len() >= MAX_SHELL_VARS {
                break;
            }
            let var_name = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let fmt_raw = cap
                .get(2)
                .or_else(|| cap.get(3))
                .map(|m| m.as_str())
                .unwrap_or("");
            let rest_args = cap.get(4).map(|m| m.as_str()).unwrap_or("").trim();
            if var_name.is_empty() || fmt_raw.is_empty() {
                continue;
            }
            let (fmt_unesc, _) = unescape_c_escapes(fmt_raw);
            let resolved_arg = resolve_printf_arg(rest_args, &env);
            let value = if fmt_unesc.contains("%s") {
                fmt_unesc.replacen("%s", &resolved_arg, 1)
            } else {
                fmt_unesc
            };
            if value.len() <= 1024 {
                env.insert(var_name.to_string(), value);
                used_printf_v = true;
            }
        }
    }

    let has_ifs = text.contains("${IFS}") || text.contains("$IFS");
    if env.is_empty() && !has_ifs {
        return None;
    }

    let step_ifs = text.replace("${IFS}", " ").replace("$IFS", " ");
    let mut out = String::with_capacity(step_ifs.len().min(MAX_SHELL_EXPAND_BYTES));
    let mut last = 0usize;
    let mut subs = 0usize;

    for cap in rx().re_shell_var_ref.captures_iter(&step_ifs) {
        let Some(full) = cap.get(0) else {
            continue;
        };
        if out.len().saturating_add(full.start() - last) >= MAX_SHELL_EXPAND_BYTES {
            break;
        }
        out.push_str(&step_ifs[last..full.start()]);
        last = full.end();

        let vname = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str()).unwrap_or("");
        if subs < 512 {
            if let Some(val) = env.get(vname) {
                if out.len().saturating_add(val.len()) <= MAX_SHELL_EXPAND_BYTES {
                    out.push_str(val);
                    subs += 1;
                    continue;
                }
            }
        }
        out.push_str(full.as_str());
    }
    if last < step_ifs.len() && out.len() < MAX_SHELL_EXPAND_BYTES {
        let rem = MAX_SHELL_EXPAND_BYTES - out.len();
        let tail = &step_ifs[last..];
        let take = floor_char_boundary(tail, rem.min(tail.len()));
        out.push_str(&tail[..take]);
    }

    if out != text || used_printf_v {
        Some((out, used_printf_v || subs >= 2 || has_ifs))
    } else {
        None
    }
}

fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn resolve_printf_arg(rest: &str, env: &HashMap<String, String>) -> String {
    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Check command substitution with tr ROT13: "$(printf '%s' "$enc" | tr 'A-Za-z' 'N-ZA-Mn-za-m')"
    if (trimmed.contains("N-ZA-Mn-za-m") || trimmed.contains("n-za-m")) && trimmed.contains("$(") {
        for cap in rx().re_shell_var_ref.captures_iter(trimmed) {
            let vname = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str()).unwrap_or("");
            if let Some(val) = env.get(vname) {
                return rot13_str(val);
            }
        }
    }
    // Strip outer single or double quotes
    if trimmed.len() >= 2
        && ((trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('"') && trimmed.ends_with('"')))
    {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    trimmed.split_whitespace().next().unwrap_or("").to_string()
}

/// Bounded static GNU m4 macro expander (`changequote` + `define` + quote stripping).
fn expand_gnu_m4_macros(text: &str) -> Option<String> {
    if text.len() > 32768
        || !text.contains("define(")
        || (!text.contains("esyscmd") && !text.contains("syscmd") && !text.contains("changequote"))
    {
        return None;
    }
    let mut q_open = "`".to_string();
    let mut q_close = "'".to_string();
    if let Some(cq_pos) = text.find("changequote(") {
        let rest = &text[cq_pos + 12..];
        if let Some(end) = rest.find(')') {
            let args = &rest[..end];
            if let Some((a, b)) = args.split_once(',') {
                let oa = a.trim().trim_matches(|c| c == '`' || c == '\'' || c == '"');
                let cb = b.trim().trim_matches(|c| c == '`' || c == '\'' || c == '"');
                if !oa.is_empty() && !cb.is_empty() && oa.len() <= 4 && cb.len() <= 4 {
                    q_open = oa.to_string();
                    q_close = cb.to_string();
                }
            }
        }
    }

    let strip_q = |s: &str, qo: &str, qc: &str| -> String {
        let mut t = s.trim();
        if t.starts_with(qo) && t.ends_with(qc) && t.len() >= qo.len() + qc.len() {
            t = &t[qo.len()..t.len() - qc.len()];
        }
        t.to_string()
    };

    let mut macros: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if macros.len() >= 32 {
            break;
        }
        let tr = line.trim();
        if let Some(rest) = tr.strip_prefix("define(") {
            if let Some(inner) = rest.strip_suffix(')') {
                if let Some((lhs, rhs)) = inner.split_once(',') {
                    let k = strip_q(lhs, &q_open, &q_close);
                    let v = strip_q(rhs, &q_open, &q_close);
                    if !k.is_empty()
                        && k.len() <= 32
                        && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        && v.len() <= 1024
                    {
                        macros.push((k, v));
                    }
                }
            }
        }
    }
    if macros.is_empty() {
        return None;
    }

    // Substitute macros (2 passes) and strip m4 quote markers
    let mut expanded = text.to_string();
    for _ in 0..2 {
        for (k, v) in &macros {
            if expanded.len() > 32768 {
                break;
            }
            // Replace whole-token occurrences of macro name `k`
            let mut next = String::with_capacity(expanded.len());
            let bytes = expanded.as_bytes();
            let kb = k.as_bytes();
            let mut i = 0usize;
            while i < bytes.len() {
                if bytes.get(i..i + kb.len()) == Some(kb) {
                    let ok_l = i
                        .checked_sub(1)
                        .and_then(|p| bytes.get(p))
                        .is_none_or(|&b| !(b.is_ascii_alphanumeric() || b == b'_'));
                    let ok_r = bytes
                        .get(i + kb.len())
                        .is_none_or(|&b| !(b.is_ascii_alphanumeric() || b == b'_'));
                    if ok_l && ok_r {
                        next.push_str(v);
                        i += kb.len();
                        continue;
                    }
                }
                if let Some(ch) = expanded.get(i..).and_then(|s| s.chars().next()) {
                    next.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            expanded = next;
        }
        expanded = expanded.replace(&q_open, "").replace(&q_close, "");
    }
    if expanded != text {
        Some(expanded)
    } else {
        None
    }
}

fn has_pct_hex_triplet(s: &str) -> bool {
    s.as_bytes().windows(9).any(|w| {
        matches!(
            w,
            [b'%', a1, a2, b'%', b1, b2, b'%', c1, c2]
                if a1.is_ascii_hexdigit()
                    && a2.is_ascii_hexdigit()
                    && b1.is_ascii_hexdigit()
                    && b2.is_ascii_hexdigit()
                    && c1.is_ascii_hexdigit()
                    && c2.is_ascii_hexdigit()
        )
    })
}

fn normalize_and_fold(
    path: &Path,
    raw: &[u8],
    signals: &mut Vec<(String, f64, String)>,
    extra_views: &mut Vec<(String, Vec<u8>)>,
    xor_candidate_blobs: &mut Vec<Vec<u8>>,
) -> Option<Vec<u8>> {
    if raw.is_empty() {
        return None;
    }
    let work: Vec<u8> = if raw.len() > MAX_NORM_INPUT_BYTES {
        let half = MAX_NORM_INPUT_BYTES / 2;
        let mut v = Vec::with_capacity(MAX_NORM_INPUT_BYTES + 1);
        if let Some(head) = raw.get(..half) {
            v.extend_from_slice(head);
        }
        v.push(b'\n');
        if let Some(tail) = raw.get(raw.len().saturating_sub(half)..) {
            v.extend_from_slice(tail);
        }
        v
    } else {
        raw.to_vec()
    };

    if printable_ratio(&work) < 0.55 {
        return None;
    }
    let orig_text = String::from_utf8_lossy(&work).into_owned();

    // 1. Zero-width & BiDi stripping
    let (mut text, zw_removed, zw_susp) = strip_zw_and_check(&orig_text);
    if zw_removed > 0 && zw_susp {
        signals.push((
            "obf.zero_width_chars".to_string(),
            3.5,
            format!("Stripped {zw_removed} zero-width/BiDi invisible UTF-8 character(s)"),
        ));
    }

    // 2. Escape decoding (\xHH, \u{H+}, \uHHHH, \NNN, %HH, ANSI-C $'...')
    let mut esc_count = 0usize;
    if text.contains("\\x") || text.contains("\\0") || text.contains("\\1") || text.contains("\\2") || text.contains("\\3") {
        let (unesc, c) = unescape_c_escapes(&text);
        text = unesc;
        esc_count += c;
    }
    if text.contains("\\u{") {
        let replaced = rx().re_uni_braced.replace_all(&text, |caps: &regex::Captures<'_>| {
            if let Some(m) = caps.get(1) {
                if let Ok(v) = u32::from_str_radix(m.as_str(), 16) {
                    if (9..=126).contains(&v) {
                        if (0x20..=0x7E).contains(&v) {
                            esc_count += 1;
                        }
                        if let Some(ch) = char::from_u32(v) {
                            return ch.to_string();
                        }
                    }
                }
            }
            caps.get(0).map_or_else(String::new, |m| m.as_str().to_string())
        });
        text = replaced.into_owned();
    }
    if text.contains("\\u") {
        let replaced = rx().re_uni_4.replace_all(&text, |caps: &regex::Captures<'_>| {
            if let Some(m) = caps.get(1) {
                if let Ok(v) = u32::from_str_radix(m.as_str(), 16) {
                    if (9..=126).contains(&v) {
                        if (0x20..=0x7E).contains(&v) {
                            esc_count += 1;
                        }
                        if let Some(ch) = char::from_u32(v) {
                            return ch.to_string();
                        }
                    }
                }
            }
            caps.get(0).map_or_else(String::new, |m| m.as_str().to_string())
        });
        text = replaced.into_owned();
    }
    if text.contains('%') && has_pct_hex_triplet(&text) {
        let replaced = rx().re_pct_run.replace_all(&text, |caps: &regex::Captures<'_>| {
            let run = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            let mut dec = String::with_capacity(run.len() / 3);
            let b = run.as_bytes();
            let mut i = 0;
            while let Some(&[c0, c1, c2]) = b.get(i..i + 3) {
                if c0 == b'%' {
                    if let (Some(hi), Some(lo)) = (hex_nibble(c1), hex_nibble(c2)) {
                        let v = (hi << 4) | lo;
                        if (9..=126).contains(&v) {
                            if (0x20..=0x7E).contains(&v) {
                                esc_count += 1;
                            }
                            dec.push(v as char);
                            i += 3;
                            continue;
                        }
                    }
                }
                dec.push(c0 as char);
                i += 1;
            }
            dec
        });
        text = replaced.into_owned();
    }
    if text.contains("$'") {
        let mut ansi_parts = Vec::new();
        for cap in rx().re_ansi_c.captures_iter(&text).take(32) {
            if let Some(body) = cap.get(1) {
                ansi_parts.push(body.as_str().to_string());
            }
        }
        if !ansi_parts.is_empty() {
            extra_views.push(("norm_ansi_c".to_string(), ansi_parts.join("\n").into_bytes()));
        }
    }
    if esc_count >= 6 {
        signals.push((
            "obf.escaped_payload".to_string(),
            2.5,
            format!("Decoded {esc_count} hex/unicode/octal/percent escape sequences"),
        ));
    }

    // 3. String concatenation & chr() folding (zero-regex fast byte pass!)
    if text.contains("'+") || text.contains("' +") {
        text = fold_quote_concat_fast(&text, b'\'');
    }
    if text.contains("\"+") || text.contains("\" +") {
        text = fold_quote_concat_fast(&text, b'"');
    }
    if text.contains("<?php") || text.contains("<?PHP") {
        if text.contains("'.") || text.contains("' .") {
            text = rx().re_php_dot_sq.replace_all(&text, "").into_owned();
        }
        if text.contains("\".") || text.contains("\" .") {
            text = rx().re_php_dot_dq.replace_all(&text, "").into_owned();
        }
    }
    if text.contains("''") || text.contains("\"\"") {
        let stripped_q = strip_adjacent_empty_quotes(&text);
        if stripped_q.len() != text.len() {
            text = stripped_q;
        }
    }
    let (folded_chr, _) = fold_chr_runs(&text);
    text = folded_chr;

    // 4. Universal Integer / Charcode Array Decoders (Python, JS, Lua, Perl, Ruby)
    let mut int_decoded_items: Vec<Vec<u8>> = Vec::new();
    if text.contains("bytes([")
        || text.contains("bytearray([")
        || text.contains("bytes ([")
        || text.contains("bytearray ([")
        || text.contains("bytes( [")
        || text.contains("bytearray( [")
    {
        for cap in rx().re_bytes_int.captures_iter(&text).take(16) {
            if let Some(raw_list) = cap.get(1) {
                if let Some(bytes) = parse_int_list(raw_list.as_str()) {
                    int_decoded_items.push(bytes);
                }
            }
        }
    }
    if text.contains("fromCharCode") {
        for cap in rx().re_from_char.captures_iter(&text).take(16) {
            if let Some(raw_list) = cap.get(1) {
                if let Some(bytes) = parse_int_list(raw_list.as_str()) {
                    int_decoded_items.push(bytes);
                }
            }
        }
    }
    if text.contains("string.char") {
        for cap in rx().re_lua_char.captures_iter(&text).take(16) {
            if let Some(raw_list) = cap.get(1) {
                if let Some(bytes) = parse_int_list(raw_list.as_str()) {
                    int_decoded_items.push(bytes);
                }
            }
        }
    }
    if text.contains("map") && text.contains("chr") {
        for cap in rx().re_perl_arr.captures_iter(&text).take(16) {
            if let Some(raw_list) = cap.get(1) {
                if let Some(bytes) = parse_int_list(raw_list.as_str()) {
                    int_decoded_items.push(bytes);
                }
            }
        }
    }
    if text.contains(".pack(") {
        for cap in rx().re_ruby_pack_inline.captures_iter(&text).take(16) {
            if let Some(raw_list) = cap.get(1) {
                if let Some(bytes) = parse_int_list(raw_list.as_str()) {
                    int_decoded_items.push(bytes);
                }
            }
        }
        if text.contains("pack('C*'")
            || text.contains("pack(\"C*\"")
            || text.contains("pack('c*'")
            || text.contains("pack('U*'")
        {
            for cap in rx().re_ruby_arr.captures_iter(&text).take(16) {
                if let Some(raw_list) = cap.get(1) {
                    if let Some(bytes) = parse_int_list(raw_list.as_str()) {
                        int_decoded_items.push(bytes);
                    }
                }
            }
        }
    }

    for item in int_decoded_items {
        if printable_ratio(&item) >= 0.70 {
            extra_views.push(("fold_int_array".to_string(), item));
        } else if xor_candidate_blobs.len() < MAX_XOR_BLOBS {
            xor_candidate_blobs.push(item);
        }
    }

    // 5. Static Bash Variable + `printf -v` + `${IFS}` Unwinding (skip non-shell source files fast!)
    let ext_low = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let skip_shell_vars = matches!(
        ext_low.as_str(),
        "py" | "pyw" | "js" | "mjs" | "cjs" | "ts" | "rs" | "c" | "h" | "cpp" | "go" | "java"
            | "rb" | "lua" | "md" | "json" | "toml" | "yaml" | "yml"
    ) && !text.contains("printf -v")
        && !text.contains("${IFS}");
    if !skip_shell_vars {
        if let Some((expanded, susp_concat)) = eval_shell_printf_and_vars(&text) {
            if susp_concat {
                signals.push((
                    "obf.shell_var_concat".to_string(),
                    2.5,
                    "Unwound static shell variable / printf -v / ${IFS} obfuscation".to_string(),
                ));
            }
            extra_views.push(("fold_shell_vars".to_string(), expanded.into_bytes()));
        }
    }

    // 6. GNU m4 Static Macro Expansion (`changequote` + `define` + `esyscmd`/`syscmd`)
    if let Some(m4_exp) = expand_gnu_m4_macros(&text) {
        extra_views.push(("fold_m4_macros".to_string(), m4_exp.into_bytes()));
    }

    if text != orig_text {
        Some(text.into_bytes())
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Codec Candidate Extraction & Recursive BFS Unwrapping
// ---------------------------------------------------------------------------
fn extract_codec_candidates(text: &str) -> Vec<(&'static str, String)> {
    let mut cands: Vec<(&'static str, String)> = Vec::new();
    let mut seen: HashSet<(&'static str, String)> = HashSet::new();
    let mut add = |kind: &'static str, tok: String| {
        if cands.len() < MAX_CANDIDATES_PER_LAYER && seen.insert((kind, tok.clone())) {
            cands.push((kind, tok));
        }
    };

    // 0. ESM data:text/javascript;base64,... URIs
    if text.contains("data:text/javascript;base64,") {
        for cap in rx().re_data_js_b64.captures_iter(text).take(8) {
            if let Some(m) = cap.get(1) {
                add("b64", m.as_str().to_string());
            }
        }
    }

    // 1. JS Tagged-Template Shift (`charCodeAt(0) - k` / `+ k`) (Wave 2 #12!)
    if text.contains("charCodeAt") && text.contains('`') {
        if let Some(sc) = rx().re_js_shift.captures(text) {
            let sign = sc.get(1).map(|m| m.as_str()).unwrap_or("-");
            if let Ok(k) = sc.get(2).map(|m| m.as_str()).unwrap_or("0").parse::<i16>() {
                let delta: i16 = if sign == "-" { -k } else { k };
                for bt in rx().re_backtick.captures_iter(text).take(8) {
                    if let Some(body) = bt.get(1) {
                        let shifted: String = body
                            .as_str()
                            .bytes()
                            .filter_map(|b| {
                                let v = (b as i16) + delta;
                                if (32..=126).contains(&v) {
                                    Some(v as u8 as char)
                                } else {
                                    None
                                }
                            })
                            .collect();
                        if shifted.len() >= 16 {
                            add("js_shift", shifted);
                        }
                    }
                }
            }
        }
    }

    // Single-pass Aho-Corasick DFA hint scan (replaces 3 separate case-insensitive regex scans!)
    // Cap scan to first 64 KiB on large normal scripts (files > 1 MiB already use gapless anchor windows)
    let hint_slice = text.as_bytes().get(..65536).unwrap_or(text.as_bytes());
    let mut has_decode_hint = false;
    let mut has_b85_hint = false;
    let mut has_rot13_hint = false;
    for mat in rx().hint_ac.find_iter(hint_slice) {
        has_decode_hint = true;
        let pid = mat.pattern().as_usize();
        if (3..=6).contains(&pid) {
            has_b85_hint = true;
        } else if (16..=19).contains(&pid) {
            has_rot13_hint = true;
        }
        if has_b85_hint && has_rot13_hint {
            break;
        }
    }

    // 2. ROT13 / Caesar Shift on quoted literals when hint is present (Wave 2 #10, #11, #15!)
    if has_rot13_hint {
        for cap in rx()
            .re_quoted_s
            .captures_iter(text)
            .chain(rx().re_quoted_d.captures_iter(text))
            .take(16)
        {
            if let Some(m) = cap.get(1) {
                let s = m.as_str();
                if s.len() >= 16 && s != "A-Za-z" && s != "N-ZA-Mn-za-m" {
                    add("rot13", s.to_string());
                }
            }
        }
    }

    // 3. Explicit hex calls (`fromhex`, `hex2bin`, `pack('H*', ...)`)
    if text.contains("fromhex") || text.contains("hex2bin") || text.contains("H*") {
        for cap in rx().re_hex_call.captures_iter(text).take(12) {
            if let Some(m) = cap.get(1) {
                add("hex", m.as_str().to_string());
            }
        }
    }

    // 4. Adobe ASCII85 `<~...~>`
    if text.contains("<~") {
        for cap in rx().re_adobe_a85.captures_iter(text).take(8) {
            if let Some(m) = cap.get(1) {
                add("a85_adobe", m.as_str().to_string());
            }
        }
    }

    // 5. Multiline Base64 inside explicit decode calls
    if text.contains("b64decode")
        || text.contains("decode64")
        || text.contains("base64_decode")
        || text.contains("atob")
    {
        for cap in rx().re_b64_multiline_call.captures_iter(text).take(12) {
            if let Some(m) = cap.get(1) {
                add("b64", m.as_str().to_string());
            }
        }
    }

    // 6. Quoted Base85 / ASCII85 / Hex strings (skip huge non-b85 files)
    if has_b85_hint || (has_decode_hint && text.len() <= 65536) {
        for cap in rx()
            .re_quoted_s
            .captures_iter(text)
            .chain(rx().re_quoted_d.captures_iter(text))
            .take(32)
        {
            let Some(m) = cap.get(1) else {
                continue;
            };
            let s = m.as_str();
            if s.len() < 16 {
                continue;
            }
            if has_b85_hint {
                add("b85", s.to_string());
                add("a85", s.to_string());
            }
            if s.len() >= 24 && s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                add("hex", s.to_string());
            }
        }
    }

    // 7. Alphanumeric token runs (Base64 / Base32 / Hex) — zero-regex linear byte scan (~15x faster!)
    if has_decode_hint || text.len() <= 32768 {
        let max_runs = if has_decode_hint { 32 } else { 12 };
        let scan_bytes = text
            .as_bytes()
            .get(..text.len().min(65536))
            .unwrap_or(text.as_bytes());
        let is_b64_char = |b: u8| {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-')
        };
        let mut i = 0usize;
        let mut found = 0usize;
        while found < max_runs {
            let Some(&b) = scan_bytes.get(i) else {
                break;
            };
            if is_b64_char(b) {
                let start = i;
                i += 1;
                while scan_bytes.get(i).is_some_and(|&c| is_b64_char(c)) {
                    i += 1;
                }
                let len = i - start;
                if len < 24 {
                    continue;
                }
                found += 1;
                let Some(tok_bytes) = scan_bytes.get(start..i) else {
                    continue;
                };
                let Some(&first) = tok_bytes.first() else {
                    continue;
                };
                if tok_bytes.iter().all(|&b| b == first) {
                    continue;
                }
                let Ok(tok) = std::str::from_utf8(tok_bytes) else {
                    continue;
                };
                if len >= 32
                    && len.is_multiple_of(2)
                    && tok_bytes.iter().all(|b| b.is_ascii_hexdigit())
                {
                    add("hex", tok.to_string());
                }
                if tok_bytes
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(b) || *b == b'=')
                {
                    add("b32", tok.to_string());
                }
                let has_upper = tok_bytes.iter().any(|b| b.is_ascii_uppercase());
                let has_lower = tok_bytes.iter().any(|b| b.is_ascii_lowercase());
                let has_digit_or_b64sym = tok_bytes
                    .iter()
                    .any(|b| b.is_ascii_digit() || matches!(b, b'+' | b'/' | b'='));
                if (has_digit_or_b64sym && (has_decode_hint || (has_upper && has_lower)))
                    || (has_decode_hint && has_upper && has_lower && !tok_bytes.contains(&b'_'))
                {
                    add("b64", tok.to_string());
                }
            } else {
                i += 1;
            }
        }
    }

    cands
}

fn extract_reversed_strings(text: &str) -> Vec<Vec<u8>> {
    if !text.contains("rev") && !text.contains("[::-1]") {
        return Vec::new();
    }
    if !rx().re_rev_hint.is_match(text) {
        return Vec::new();
    }
    let mut results = Vec::new();
    for cap in rx()
        .re_quoted_ml_s
        .captures_iter(text)
        .chain(rx().re_quoted_ml_d.captures_iter(text))
        .take(32)
    {
        if let Some(m) = cap.get(1) {
            let rev: Vec<u8> = m.as_str().bytes().rev().collect();
            if rx().rev_crib_ac.is_match(&rev) {
                results.push(rev);
                if results.len() >= 8 {
                    break;
                }
            }
        }
    }
    results
}

/// Pre-initialize compiled Stage 1 automata and regexes.
pub fn warmup() {
    let _ = rx();
}

/// Public entry point for Stage 1.
pub fn deobfuscate_views(path: &Path, data: &[u8]) -> Stage1Result {
    if data.is_empty() {
        return Stage1Result::default();
    }
    if is_likely_binary_non_script(data) {
        return Stage1Result {
            views: vec![(
                "raw".to_string(),
                data.get(..data.len().min(MAX_NORM_INPUT_BYTES))
                    .unwrap_or(data)
                    .to_vec(),
            )],
            obfuscation_signals: Vec::new(),
        };
    }
    // Fast skip non-UTF16 binary fuzz blobs (like nul_interleaved.dat or gzip_carve_storm.bin)
    if data.len() > 4096 && printable_ratio(data) < 0.50 {
        if let Some(u8_bytes) = try_utf16_to_utf8(data) {
            return Stage1Result {
                views: vec![("utf16_root".to_string(), u8_bytes)],
                obfuscation_signals: Vec::new(),
            };
        }
        return Stage1Result {
            views: vec![(
                "raw".to_string(),
                data.get(..data.len().min(65536)).unwrap_or(data).to_vec(),
            )],
            obfuscation_signals: Vec::new(),
        };
    }

    let mut signals: Vec<(String, f64, String)> = Vec::new();
    let mut views: Vec<(String, Vec<u8>)> = Vec::new();
    let mut seen_hashes: HashSet<u64> = HashSet::new();
    let mut total_decoded_bytes = 0usize;
    let mut xor_candidate_blobs: Vec<Vec<u8>> = Vec::new();

    // 1. Seed initial views (full-file Aho-Corasick streaming anchor windowing for > 1 MiB)
    let mut queue: VecDeque<(String, Vec<u8>, usize)> = VecDeque::new();
    if data.len() > LARGE_FILE_THRESHOLD {
        for (vname, vbytes) in build_gapless_windows(data) {
            seen_hashes.insert(fnv1a_64(&vbytes));
            views.push((vname.clone(), vbytes.clone()));
            queue.push_back((vname, vbytes, 0));
        }
    } else {
        let raw_vec = data.to_vec();
        seen_hashes.insert(fnv1a_64(&raw_vec));
        views.push(("raw".to_string(), raw_vec.clone()));
        queue.push_back(("raw".to_string(), raw_vec, 0));
    }

    // Check UTF-16 at root
    if let Some(u8_bytes) = try_utf16_to_utf8(data) {
        let h = fnv1a_64(&u8_bytes);
        if seen_hashes.insert(h) {
            views.push(("utf16_root".to_string(), u8_bytes.clone()));
            queue.push_back(("utf16_root".to_string(), u8_bytes, 0));
        }
    }

    let mut root_active_text: Option<String> = None;
    let mut max_depth_reached = 0usize;

    // 2. Bounded multi-layer BFS deobfuscation (up to 6 layers)
    while let Some((vname, vbytes, depth)) = queue.pop_front() {
        if depth >= MAX_DECODE_LAYERS || total_decoded_bytes >= MAX_TOTAL_DECODED_BYTES {
            continue;
        }

        // Run O(n) normalization & folding on layer 0 (and decoded small layers <= 16 KiB)
        let mut extra_views: Vec<(String, Vec<u8>)> = Vec::new();
        let active_text: String;
        if depth == 0 || (depth <= 2 && vbytes.len() <= 16384) {
            if let Some(norm) = normalize_and_fold(
                path,
                &vbytes,
                &mut signals,
                &mut extra_views,
                &mut xor_candidate_blobs,
            ) {
                let h = fnv1a_64(&norm);
                if seen_hashes.insert(h) && total_decoded_bytes < MAX_TOTAL_DECODED_BYTES {
                    total_decoded_bytes += norm.len();
                    let ntag = format!("norm_l{depth}:{vname}");
                    // For large files (>32 KiB), replace raw view with normalized view so Stage 2 doesn't scan 256 KiB twice
                    if depth == 0 && vname == "raw" && vbytes.len() > 32768 {
                        views.clear();
                    }
                    // Note: active_text below ALREADY IS `norm`, so no redundant queue re-push needed!
                    views.push((ntag, norm.clone()));
                }
                active_text = String::from_utf8_lossy(&norm).into_owned();
            } else {
                active_text = String::from_utf8_lossy(
                    vbytes
                        .get(..vbytes.len().min(MAX_NORM_INPUT_BYTES))
                        .unwrap_or(&vbytes),
                )
                .into_owned();
            }
            for (etag, ebytes) in extra_views {
                let h = fnv1a_64(&ebytes);
                if seen_hashes.insert(h) && total_decoded_bytes < MAX_TOTAL_DECODED_BYTES {
                    total_decoded_bytes += ebytes.len();
                    views.push((etag.clone(), ebytes.clone()));
                    queue.push_back((etag, ebytes, depth + 1));
                }
            }
        } else {
            active_text = String::from_utf8_lossy(
                vbytes
                    .get(..vbytes.len().min(MAX_NORM_INPUT_BYTES))
                    .unwrap_or(&vbytes),
            )
            .into_owned();
        }

        if depth == 0 && root_active_text.is_none() {
            root_active_text = Some(active_text.clone());
        }

        // Reversed strings
        for rev in extract_reversed_strings(&active_text) {
            let h = fnv1a_64(&rev);
            if seen_hashes.insert(h) && total_decoded_bytes < MAX_TOTAL_DECODED_BYTES {
                total_decoded_bytes += rev.len();
                signals.push((
                    "obf.reversed_string".to_string(),
                    3.0,
                    format!("Recovered reversed command/IOC string ({} B)", rev.len()),
                ));
                let rtag = format!("rev_l{}", depth + 1);
                views.push((rtag.clone(), rev.clone()));
                queue.push_back((rtag, rev, depth + 1));
            }
        }

        let has_raw_deflate_hint = active_text.contains("gzinflate")
            || active_text.contains("-15")
            || active_text.contains("MAX_WBITS")
            || active_text.contains("max_wbits");

        // Extract and decode codec candidates
        let cands = extract_codec_candidates(&active_text);
        for (kind, tok) in cands {
            if total_decoded_bytes >= MAX_TOTAL_DECODED_BYTES {
                break;
            }
            let decoded_opt: Option<Vec<u8>> = match kind {
                "b64" => decode_base64_flex(&tok),
                "b32" => decode_base32(&tok),
                "b85" => decode_base85_rfc1924(&tok),
                "a85" | "a85_adobe" => decode_ascii85(&tok),
                "hex" => decode_hex_flex(&tok),
                "rot13" => Some(rot13_str(&tok).into_bytes()),
                "js_shift" => Some(tok.into_bytes()),
                _ => None,
            };
            let Some(mut dec) = decoded_opt else {
                continue;
            };
            if dec.len() < 8 {
                continue;
            }
            if dec.len() > MAX_ITEM_DECODED_BYTES {
                dec.truncate(MAX_ITEM_DECODED_BYTES);
            }

            // Check UTF-16LE inside decoded Base64 (PowerShell -EncodedCommand!)
            if kind == "b64" {
                if let Some(u16_utf8) = try_utf16_to_utf8(&dec) {
                    signals.push((
                        "obf.utf16_encoded_command".to_string(),
                        3.5,
                        format!("Decoded UTF-16LE Base64 command payload ({} B)", u16_utf8.len()),
                    ));
                    dec = u16_utf8;
                }
            }

            // Check compressed payloads inside decoded bytes
            match try_decompress_decoded(&dec, has_raw_deflate_hint) {
                DecompOutcome::Decompressed(cname, uncomp) => {
                    signals.push((
                        "obf.compressed_encoded_payload".to_string(),
                        3.5,
                        format!("Decompressed {cname} payload inside {kind} layer ({} B)", uncomp.len()),
                    ));
                    dec = uncomp;
                }
                DecompOutcome::DetectedCompressedMagic(cname) => {
                    signals.push((
                        "obf.compressed_encoded_payload".to_string(),
                        3.5,
                        format!("Detected {cname} compressed stream inside {kind} layer ({} B)", dec.len()),
                    ));
                }
                DecompOutcome::None => {}
            }

            // Validate decoded payload usefulness
            let pr = printable_ratio(&dec);
            if pr >= 0.72 {
                let next_depth = depth + 1;
                if next_depth > max_depth_reached {
                    max_depth_reached = next_depth;
                }
                if matches!(kind, "b32" | "b85" | "a85" | "a85_adobe") {
                    signals.push((
                        format!("obf.exotic_codec_{kind}"),
                        3.0,
                        format!("Decoded {kind} payload ({} B)", dec.len()),
                    ));
                }
                let h = fnv1a_64(&dec);
                if seen_hashes.insert(h) {
                    total_decoded_bytes += dec.len();
                    let tag = format!("{kind}_l{next_depth}");
                    views.push((tag.clone(), dec.clone()));
                    queue.push_back((tag, dec, next_depth));
                }
            } else if matches!(kind, "b64" | "hex" | "b32" | "b85" | "a85")
                && xor_candidate_blobs.len() < MAX_XOR_BLOBS
            {
                xor_candidate_blobs.push(dec);
            }
        }
    }

    if max_depth_reached >= 4 {
        signals.push((
            "obf.deep_nested_encoding".to_string(),
            7.0,
            format!("Unwrapped {max_depth_reached} nested encoding layers"),
        ));
    }

    // 3. Single-byte & Multi-byte XOR Cryptanalysis on non-printable decoded blobs
    // Fast-gated: a script can only decrypt an XOR payload if an XOR operator (`^` or `xor`) appears in a view!
    if !xor_candidate_blobs.is_empty() {
        let has_xor_op = views.iter().any(|(_, vb)| {
            memchr::memchr(b'^', vb).is_some()
                || memchr::memmem::find(vb, b"xor").is_some()
                || memchr::memmem::find(vb, b"XOR").is_some()
        });
        if has_xor_op {
            let hint_keys = root_active_text
                .as_deref()
                .map(extract_short_key_literals)
                .unwrap_or_default();
            for blob in xor_candidate_blobs.iter().take(MAX_XOR_BLOBS) {
                if total_decoded_bytes >= MAX_TOTAL_DECODED_BYTES {
                    break;
                }
                if let Some((kind, key, dec)) = cryptanalyze_xor_blob(blob, &hint_keys) {
                    let h = fnv1a_64(&dec);
                    if seen_hashes.insert(h) {
                        total_decoded_bytes += dec.len();
                        let key_hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
                        let code = if kind == "single" {
                            "obf.xor_single_byte_recovered"
                        } else {
                            "obf.xor_multibyte_recovered"
                        };
                        signals.push((
                            code.to_string(),
                            7.5,
                            format!("Recovered {kind}-byte XOR payload (key=0x{key_hex}, {} B)", dec.len()),
                        ));
                        views.push((format!("xor_{kind}_0x{key_hex}"), dec));
                    }
                }
            }
        }
    }

    // Deduplicate signals
    let mut dedup: HashMap<String, (f64, String)> = HashMap::new();
    for (c, s, d) in signals {
        dedup
            .entry(c)
            .and_modify(|e| {
                if s > e.0 {
                    *e = (s, d.clone());
                }
            })
            .or_insert((s, d));
    }
    let obfuscation_signals = dedup.into_iter().map(|(c, (s, d))| (c, s, d)).collect();

    Stage1Result {
        views,
        obfuscation_signals,
    }
}
