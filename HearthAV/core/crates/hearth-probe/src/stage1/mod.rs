//! Stage 1: Full-File Streaming Aho-Corasick Anchor Windowing, Multi-Layer Recursive
//! Deobfuscation, Universal Charcode/ROT13/Shell `printf -v` Unwinding & XOR Cryptanalysis.
//!
//! Zero unsafe code, strictly linear O(n) patterns, bounded memory and CPU budgets.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::Regex;

use crate::codecs::{
    decode_bz2_bounded, decode_lzma_alone_bounded, decode_xz_bounded, decode_zstd_bounded,
};
use crate::stage0::{
    is_valid_bz2_at, is_valid_gzip_at, is_valid_xz_at, is_valid_zstd_at, looks_like_container,
    safe_decompress_stream_bounded, Codec,
};
use crate::stage3::is_binary_or_bytecode;
use crate::types::Stage1Result;


mod codecs_xor;
mod normalize;
#[cfg(test)]
mod tests;

use codecs_xor::*;
use normalize::*;

// ---------------------------------------------------------------------------
// Hard Anti-DoS Resource Budgets
// ---------------------------------------------------------------------------
const LARGE_FILE_THRESHOLD: usize = 64 * 1024; // 64 KiB triggers streaming anchor windowing
const MAX_RAW_STAGE2_RETENTION_BYTES: usize = 1024 * 1024; // Retain full raw view for Stage 2 up to 1 MiB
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
const MAX_REENTRY_VIEWS: usize = 8;
const MAX_REENTRY_VIEW_BYTES: usize = 4 * 1024 * 1024;

/// True when decoded/recovered bytes match a structured container, bytecode, or ML artifact
/// eligible for bounded 1-hop Stage 1 -> Stage 0/3/ML re-entry.
pub(crate) fn is_reentry_artifact(data: &[u8]) -> bool {
    if data.len() < 3 {
        return false;
    }
    if is_binary_or_bytecode(Path::new(""), data) || looks_like_container(data, "") {
        return true;
    }
    if crate::deep::ml_artifacts::is_gguf_header(data, false) {
        return true;
    }
    if data.len() >= 24 && data.get(8) == Some(&b'{') {
        if let Some(arr) = data.get(..8).and_then(|s| <[u8; 8]>::try_from(s).ok()) {
            let hdr_len = u64::from_le_bytes(arr);
            if (16..=100 * 1024 * 1024).contains(&hdr_len) {
                if let Some(h) = data.get(8..data.len().min(4096)) {
                    if memchr::memmem::find(h, b"\"data_offsets\"").is_some()
                        || memchr::memmem::find(h, b"\"__metadata__\"").is_some()
                    {
                        return true;
                    }
                }
            }
        }
    }
    crate::deep::ml_artifacts::is_pickle_stream_head(data)
}

fn push_reentry(reentry_views: &mut Vec<(String, Vec<u8>)>, tag: String, mut bin: Vec<u8>) -> bool {
    if reentry_views.len() >= MAX_REENTRY_VIEWS || bin.len() < 3 {
        return false;
    }
    if bin.len() > MAX_REENTRY_VIEW_BYTES {
        bin.truncate(MAX_REENTRY_VIEW_BYTES);
    }
    reentry_views.push((tag, bin));
    true
}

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
    b"base64",
    b"atob(",
    b"ProxyCommand",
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
    re_py_join_chr: Regex,
    re_py_join_list: Regex,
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
            re_rev_hint: compile(r"(?:\brev\b|\[::-1\]|\.reverse\s*\(|\breversed\s*\(|strrev)"),
            re_py_join_chr: compile(r#"(?:''|"")\.join\(\s*(?:chr\(\s*[A-Za-z_][A-Za-z0-9_]{0,12}\s*\)\s+for\s+[A-Za-z_][A-Za-z0-9_]{0,12}\s+in\s+|map\(\s*chr\s*,\s*)[\(\[]([0-9a-fA-FxX,\s]{3,1024})[\)\]]\s*\)?\s*\)"#),
            re_py_join_list: compile(r#"(?:''|"")\.join\(\s*[\[\(](\s*(?:['"][^'"\\\n]{1,8}['"]\s*,\s*){1,64}['"][^'"\\\n]{1,8}['"]\s*,?\s*)[\]\)]\s*\)"#),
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

fn utf8_valid_prefix(sample: &[u8]) -> Option<&str> {
    match std::str::from_utf8(sample) {
        Ok(s) => Some(s),
        Err(e) => {
            // Allow an incomplete multibyte UTF-8 char only at the 2048-byte slice boundary.
            if e.error_len().is_none() && e.valid_up_to() > 0 {
                std::str::from_utf8(sample.get(..e.valid_up_to())?).ok()
            } else {
                None
            }
        }
    }
}

fn printable_ratio(buf: &[u8]) -> f64 {
    if buf.is_empty() {
        return 0.0;
    }
    let sample = buf.get(..buf.len().min(2048)).unwrap_or(buf);
    if let Some(s) = utf8_valid_prefix(sample) {
        let total = s.len();
        if total == 0 {
            return 0.0;
        }
        let ok: usize = s
            .chars()
            .filter(|&c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
            .map(char::len_utf8)
            .sum();
        return ok as f64 / total as f64;
    }
    let ok = sample.iter().filter(|&&b| is_printable(b)).count();
    ok as f64 / sample.len() as f64
}

fn dedup_stage1_signals(signals: Vec<(String, f64, String)>) -> Vec<(String, f64, String)> {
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
    dedup.into_iter().map(|(c, (s, d))| (c, s, d)).collect()
}

fn try_push_reentry_candidate(
    dec: &[u8],
    dec_h: u64,
    label: String,
    reentry_views: &mut Vec<(String, Vec<u8>)>,
    seen_hashes: &mut HashSet<u64>,
    total_decoded_bytes: &mut usize,
) -> bool {
    if reentry_views.len() >= MAX_REENTRY_VIEWS
        || *total_decoded_bytes >= MAX_TOTAL_DECODED_BYTES
        || !seen_hashes.insert(dec_h)
    {
        return false;
    }
    let len = dec.len().min(MAX_REENTRY_VIEW_BYTES);
    if push_reentry(reentry_views, label, dec.to_vec()) {
        *total_decoded_bytes += len;
        return true;
    }
    false
}

fn is_valid_gif_structure(data: &[u8]) -> bool {
    if data.len() < 15 || (!data.starts_with(b"GIF89a") && !data.starts_with(b"GIF87a")) {
        return false;
    }
    let (Some(w_b), Some(h_b), Some(&packed)) = (data.get(6..8), data.get(8..10), data.get(10))
    else {
        return false;
    };
    let (Ok(w_arr), Ok(h_arr)) = (<[u8; 2]>::try_from(w_b), <[u8; 2]>::try_from(h_b)) else {
        return false;
    };
    let width = u16::from_le_bytes(w_arr);
    let height = u16::from_le_bytes(h_arr);
    if width == 0 || height == 0 {
        return false;
    }
    let gct_size = if (packed & 0x80) != 0 {
        3usize << ((packed & 0x07) + 1)
    } else {
        0
    };
    let introducer_off = 13usize.saturating_add(gct_size);
    matches!(data.get(introducer_off), Some(0x2C | 0x21)) && data.last() == Some(&0x3B)
}

fn is_likely_binary_non_script(data: &[u8]) -> bool {
    if data.len() < 16 {
        return false;
    }
    if crate::stage3::is_valid_gettext_mo(data) {
        return true;
    }
    // High-confidence binary magics containing non-ASCII bytes.
    if data.starts_with(b"\x7fELF")
        || data.starts_with(b"\x89PNG\r\n\x1a\n")
        || data.starts_with(b"\xff\xd8\xff")
        || data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"\x1f\x8b\x08")
        || data.starts_with(b"\xfd7zXZ\x00")
        || data.starts_with(b"\x28\xb5\x2f\xfd")
        || data.starts_with(b"\x00asm\x01\x00\x00\x00")
        || data.starts_with(b"\xca\xfe\xba\xbe")
        || data.starts_with(b"\x1bLua")
        || data.starts_with(b"SQLite format 3\0")
        || data.starts_with(b"\x00\x01\x00\x00\x00")
    {
        return true;
    }

    // 3-4 ASCII byte container/media/font magics MUST pass both low ASCII printability (< 0.85)
    // and structural binary header validation so scripts starting with `ID3=1\n`, `RIFF=1\n`, etc.
    // can never evade Stage 1 deobfuscation.
    if printable_ratio(data) >= 0.85 {
        return false;
    }

    if is_valid_gif_structure(data) {
        return true;
    }
    if data.starts_with(b"BZh")
        && data.get(3).is_some_and(|&b| (b'1'..=b'9').contains(&b))
        && (data.get(4..10) == Some(b"\x31\x41\x59\x26\x53\x59".as_slice())
            || data.get(4..10) == Some(b"\x17\x72\x45\x38\x50\x90".as_slice()))
    {
        return true;
    }
    // ID3v2: version 2..=4, revision 0, valid flags, 4-byte synchsafe size (> 0, all MSBs 0).
    if data.starts_with(b"ID3") {
        if let (Some(&ver), Some(&rev), Some(&flags), Some(sz_bytes)) =
            (data.get(3), data.get(4), data.get(5), data.get(6..10))
        {
            if (2..=4).contains(&ver)
                && rev == 0
                && (flags & 0x0F) == 0
                && sz_bytes.iter().all(|&b| (b & 0x80) == 0)
            {
                let sz = ((sz_bytes.first().copied().unwrap_or(0) as usize) << 21)
                    | ((sz_bytes.get(1).copied().unwrap_or(0) as usize) << 14)
                    | ((sz_bytes.get(2).copied().unwrap_or(0) as usize) << 7)
                    | (sz_bytes.get(3).copied().unwrap_or(0) as usize);
                if sz > 0 && sz.saturating_add(10) <= data.len().saturating_add(4096) {
                    return true;
                }
            }
        }
    }
    // OggS: len >= 27, version == 0, valid header_type bits.
    if data.starts_with(b"OggS")
        && data.len() >= 27
        && data.get(4) == Some(&0)
        && data.get(5).is_some_and(|&ft| (ft & 0xF8) == 0)
    {
        return true;
    }
    // RIFF: valid size + 4CC (`WAVE`, `AVI `, `WEBP`).
    if data.starts_with(b"RIFF") {
        if let (Some(sz_b), Some(fourcc)) = (data.get(4..8), data.get(8..12)) {
            if let Ok(arr) = <[u8; 4]>::try_from(sz_b) {
                let riff_sz = u32::from_le_bytes(arr) as usize;
                if riff_sz >= 4
                    && riff_sz.saturating_add(8) <= data.len().saturating_add(4096)
                    && matches!(fourcc, b"WAVE" | b"AVI " | b"WEBP")
                {
                    return true;
                }
            }
        }
    }
    // fLaC: len >= 42, first metadata block is STREAMINFO (type 0, length 34).
    if data.starts_with(b"fLaC")
        && data.len() >= 42
        && data.get(4).is_some_and(|&h| (h & 0x7F) == 0)
        && data.get(5..8) == Some(&[0x00, 0x00, 0x22][..])
    {
        return true;
    }
    // OTTO: OpenType CFF font table directory.
    if data.starts_with(b"OTTO") {
        if let Some(nt_b) = data.get(4..6) {
            if let Ok(arr) = <[u8; 2]>::try_from(nt_b) {
                let num_tables = u16::from_be_bytes(arr) as usize;
                if (1..=128).contains(&num_tables) && 12 + num_tables * 16 <= data.len() {
                    return true;
                }
            }
        }
    }
    // wOFF (WOFF 1.0) and wOF2 (WOFF 2.0).
    if (data.starts_with(b"wOFF") && data.len() >= 44)
        || (data.starts_with(b"wOF2") && data.len() >= 48)
    {
        let min_len = if data.starts_with(b"wOFF") { 44 } else { 48 };
        if let (Some(flavor), Some(len_b), Some(nt_b)) =
            (data.get(4..8), data.get(8..12), data.get(12..14))
        {
            if let (Ok(len_arr), Ok(nt_arr)) =
                (<[u8; 4]>::try_from(len_b), <[u8; 2]>::try_from(nt_b))
            {
                let length = u32::from_be_bytes(len_arr) as usize;
                let num_tables = u16::from_be_bytes(nt_arr) as usize;
                if matches!(flavor, b"\x00\x01\x00\x00" | b"OTTO" | b"true")
                    && length >= min_len
                    && length <= data.len().saturating_add(4096)
                    && (1..=128).contains(&num_tables)
                {
                    return true;
                }
            }
        }
    }
    // SquashFS 4.0 superblock.
    if (data.starts_with(b"hsqs") || data.starts_with(b"sqsh"))
        && crate::stage0::validate_squashfs_superblock(data).is_some()
    {
        return true;
    }
    // ISO BMFF / MP4 `ftyp` box: box_size in 8..=128 at offset 0..4, `ftyp` at offset 4..8.
    if data.get(4..8) == Some(b"ftyp".as_slice()) {
        if let Some(sz_b) = data.get(0..4) {
            if let Ok(arr) = <[u8; 4]>::try_from(sz_b) {
                let box_sz = u32::from_be_bytes(arr) as usize;
                if (8..=128).contains(&box_sz) && box_sz <= data.len() {
                    return true;
                }
            }
        }
    }
    false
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

fn is_in_comment_only_line(data: &[u8], pos: usize) -> bool {
    let search_lo = pos.saturating_sub(4096);
    let line_start = data
        .get(search_lo..pos)
        .and_then(|sl| memchr::memrchr(b'\n', sl))
        .map_or(search_lo, |rel| search_lo + rel + 1);
    let mut i = line_start;
    while i < pos && matches!(data.get(i), Some(b' ' | b'\t' | b'\r')) {
        i += 1;
    }
    match data.get(i) {
        Some(b'#') => data.get(i + 1) != Some(&b'!'),
        Some(b'/') => data.get(i + 1) == Some(&b'/'),
        _ => false,
    }
}

fn push_stage1_truncated(coverage_gaps: &mut Vec<String>) {
    if !coverage_gaps.iter().any(|g| g == "stage1:truncated") {
        coverage_gaps.push("stage1:truncated".to_string());
    }
}

// ---------------------------------------------------------------------------
// (a) Full-File Single-Pass Aho-Corasick Streaming Anchor Windowing
// ---------------------------------------------------------------------------
fn build_gapless_windows(data: &[u8], coverage_gaps: &mut Vec<String>) -> Vec<(String, Vec<u8>)> {
    let n = data.len();
    let scan_limit = n.min(MAX_GAPLESS_SCAN_BYTES);
    let mut views = Vec::with_capacity(4);
    let mut truncated = scan_limit < n;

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
        // Ignore comment-only lines so comment flooding cannot exhaust anchor budgets.
        if is_in_comment_only_line(data, start_pos) {
            continue;
        }
        let pid = mat.pattern().as_usize();
        if let Some(hits) = per_pat_hits.get_mut(pid) {
            if *hits >= MAX_ANCHOR_HITS_PER_TOKEN {
                truncated = true;
                continue;
            }
            *hits += 1;
        }
        if intervals.len() >= 128 {
            truncated = true;
            break;
        }
        let s = start_pos.saturating_sub(GAPLESS_CONTEXT_BEFORE);
        let e = start_pos.saturating_add(GAPLESS_CONTEXT_AFTER).min(n);
        intervals.push((s, e));
        skip_until = e.saturating_sub(512);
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
                truncated = true;
                break;
            }
            let take = (e - s).min(rem);
            if take < (e - s) {
                truncated = true;
            }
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

    if truncated {
        push_stage1_truncated(coverage_gaps);
    }

    views
}


// ---------------------------------------------------------------------------
// Codec Candidate Extraction & Recursive BFS Unwrapping
// ---------------------------------------------------------------------------
fn extract_codec_candidates(path: &Path, raw_text: &str) -> Vec<(&'static str, String)> {
    let stripped = strip_verified_pem_cert_blocks(path, raw_text);
    let text = stripped.as_ref();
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

    // 0b. Whole-buffer / line-wrapped pure Base64 (incl. unpadded URL-safe) or raw RFC 1924 Base85
    // Closes BYP3-02a (unpadded URL-safe B64 -> XOR), BYP3-02b (raw Base85 -> XOR), and BYP3-03b (40-col wrapped B64)
    if text.len() >= 24 && text.len() <= 131_072 {
        let bytes = text.as_bytes();
        let has_hws = bytes.iter().any(|&b| b == b' ' || b == b'\t');
        if !has_hws {
            let clean: Vec<u8> = bytes
                .iter()
                .copied()
                .filter(|&b| b != b'\r' && b != b'\n')
                .collect();
            if clean.len() >= 24 {
                let has_upper = clean.iter().any(|b| b.is_ascii_uppercase());
                let has_lower = clean.iter().any(|b| b.is_ascii_lowercase());
                let all_b64 = clean.iter().all(|&b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                });
                if all_b64 && clean.len() % 4 != 1 && has_upper && has_lower {
                    if let Ok(s) = std::str::from_utf8(&clean) {
                        add("b64", s.to_string());
                    }
                } else {
                    let is_b85 = |b: u8| {
                        b.is_ascii_alphanumeric()
                            || matches!(
                                b,
                                b'!' | b'#' | b'$' | b'%' | b'&' | b'(' | b')' | b'*' | b'+'
                                    | b'-' | b';' | b'<' | b'=' | b'>' | b'?' | b'@' | b'^'
                                    | b'_' | b'`' | b'{' | b'|' | b'}' | b'~'
                            )
                    };
                    if clean.iter().all(|&b| is_b85(b)) && has_upper && has_lower {
                        let punct_cnt = clean
                            .iter()
                            .filter(|&&b| !b.is_ascii_alphanumeric())
                            .count();
                        if punct_cnt >= 3 {
                            if let Ok(s) = std::str::from_utf8(&clean) {
                                add("b85", s.to_string());
                            }
                        }
                    }
                }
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
    // Cap scan to MAX_NORM_INPUT_BYTES (files > 64 KiB already use gapless anchor windows)
    let hint_slice = text
        .as_bytes()
        .get(..MAX_NORM_INPUT_BYTES)
        .unwrap_or(text.as_bytes());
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
    if has_b85_hint || (has_decode_hint && text.len() <= MAX_NORM_INPUT_BYTES) {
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
            .get(..text.len().min(MAX_NORM_INPUT_BYTES))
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
                let has_digit_or_b64sym = tok_bytes.iter().any(|b| {
                    b.is_ascii_digit() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                });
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

enum ReversedItem {
    Plain(Vec<u8>),
    DecodedCompressed(&'static str, Vec<u8>),
    DecodedBinary(Vec<u8>),
    XorBlob(Vec<u8>),
}

fn looks_like_encoded_token(rev: &[u8]) -> bool {
    if rev.len() < 16 || rev.len() > 90_000 {
        return false;
    }
    let clean_len = rev.iter().filter(|b| !b.is_ascii_whitespace()).count();
    if clean_len < 16 {
        return false;
    }
    rev.iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || b.is_ascii_whitespace()
            || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
    })
}

fn extract_reversed_strings(
    text: &str,
    has_raw_deflate_hint: bool,
    coverage_gaps: &mut Vec<String>,
) -> Vec<ReversedItem> {
    if !text.contains("rev") && !text.contains("[::-1]") {
        return Vec::new();
    }
    if !rx().re_rev_hint.is_match(text) {
        return Vec::new();
    }
    let has_xor = text.contains('^') || text.contains("xor") || text.contains("XOR");
    let mut results = Vec::new();
    for cap in rx()
        .re_quoted_ml_s
        .captures_iter(text)
        .chain(rx().re_quoted_ml_d.captures_iter(text))
        .take(32)
    {
        if results.len() >= 8 {
            break;
        }
        let Some(m) = cap.get(1) else {
            continue;
        };
        let rev: Vec<u8> = m.as_str().bytes().rev().collect();
        if rx().rev_crib_ac.is_match(&rev) {
            results.push(ReversedItem::Plain(rev));
            continue;
        }
        // Allow reversed strings forming valid base64 / base32 / hex tokens to be decoded
        // and inflated (gzip/zlib/bz2/xz/lzma/zstd) without requiring plaintext cribs first!
        if !looks_like_encoded_token(&rev) {
            continue;
        }
        let Ok(rev_str) = std::str::from_utf8(&rev) else {
            continue;
        };
        let clean_bytes: Vec<u8> = rev
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        let is_hex = clean_bytes.len() >= 24
            && clean_bytes.len().is_multiple_of(2)
            && clean_bytes.iter().all(u8::is_ascii_hexdigit);
        let is_b32 = clean_bytes.len() >= 24
            && clean_bytes
                .iter()
                .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(b) || *b == b'=');
        let is_b64 = clean_bytes.len() >= 16 && clean_bytes.len() % 4 != 1;

        let mut decoders: [Option<(&'static str, Vec<u8>)>; 3] = [None, None, None];
        if is_hex {
            decoders[0] = decode_hex_flex(rev_str).map(|d| ("hex", d));
        }
        if is_b32 {
            decoders[1] = decode_base32(rev_str).map(|d| ("b32", d));
        }
        if is_b64 {
            decoders[2] = decode_base64_flex(rev_str).map(|d| ("b64", d));
        }

        for item in decoders.into_iter().flatten() {
            let (kind, mut dec) = item;
            if dec.len() < 8 {
                continue;
            }
            if dec.len() > MAX_ITEM_DECODED_BYTES {
                dec.truncate(MAX_ITEM_DECODED_BYTES);
            }
            if kind == "b64" {
                if let Some(u16_utf8) = try_utf16_to_utf8(&dec) {
                    dec = u16_utf8;
                }
            }
            match try_decompress_decoded(&dec, has_raw_deflate_hint, coverage_gaps) {
                DecompOutcome::Decompressed(cname, uncomp) => {
                    if printable_ratio(&uncomp) >= 0.72 {
                        results.push(ReversedItem::DecodedCompressed(cname, uncomp));
                        break;
                    } else if is_binary_or_bytecode(Path::new(""), &uncomp)
                        || looks_like_container(&uncomp, "")
                    {
                        results.push(ReversedItem::DecodedBinary(uncomp));
                        break;
                    }
                }
                DecompOutcome::DetectedCompressedMagic(_) | DecompOutcome::None => {}
            }
            let pr = printable_ratio(&dec);
            if pr >= 0.78
                && (rx().rev_crib_ac.is_match(&dec)
                    || count_xor_cribs(&dec) >= 1
                    || (dec.len() >= 24 && looks_like_encoded_token(&dec)))
            {
                results.push(ReversedItem::Plain(dec));
                break;
            } else if is_reentry_artifact(&dec) {
                results.push(ReversedItem::DecodedBinary(dec));
                break;
            } else if pr < 0.72 && has_xor {
                results.push(ReversedItem::XorBlob(dec));
                break;
            }
        }
    }
    results
}

/// Pre-initialize compiled Stage 1 automata and regexes.
pub fn warmup() {
    let _ = rx();
    let _ = ascii_weights();
}

/// Public entry point for Stage 1.
fn try_raw_opaque_fast_path(
    data: &[u8],
    root_pr: f64,
    signals: &mut Vec<(String, f64, String)>,
    views: &mut Vec<(String, Vec<u8>)>,
    reentry_views: &mut Vec<(String, Vec<u8>)>,
    seen_hashes: &mut HashSet<u64>,
    total_decoded_bytes: &mut usize,
    queue: &mut VecDeque<(String, Vec<u8>, usize)>,
) -> Option<Stage1Result> {
    if root_pr < 0.50 {
        if let Some(u8_bytes) = try_utf16_to_utf8(data) {
            return Some(Stage1Result {
                views: vec![("utf16_root".to_string(), u8_bytes)],
                obfuscation_signals: Vec::new(),
                reentry_views: Vec::new(),
                coverage_gaps: Vec::new(),
            });
        }
    }
    if !has_known_plaintext_header(data) && !looks_like_readable_text(data) {
        if let Some(hit) = cryptanalyze_raw_buffer(data) {
            signals.push((
                "obf.raw_stream_recovered".to_string(),
                3.5,
                format!("Recovered raw encrypted/obfuscated stream ({}, {} B)", hit.tag, hit.decrypted.len()),
            ));
            if hit.is_binary_reentry {
                let h = fnv1a_64(&hit.decrypted);
                let len = hit.decrypted.len().min(MAX_REENTRY_VIEW_BYTES);
                if *total_decoded_bytes < MAX_TOTAL_DECODED_BYTES
                    && seen_hashes.insert(h)
                    && push_reentry(reentry_views, hit.tag, hit.decrypted)
                {
                    *total_decoded_bytes += len;
                }
                return Some(Stage1Result {
                    views: Vec::new(),
                    obfuscation_signals: std::mem::take(signals),
                    reentry_views: std::mem::take(reentry_views),
                    coverage_gaps: Vec::new(),
                });
            }
            seen_hashes.insert(fnv1a_64(&hit.decrypted));
            *total_decoded_bytes += hit.decrypted.len();
            views.push((hit.tag.clone(), hit.decrypted.clone()));
            queue.push_back((hit.tag, hit.decrypted, 1));
        } else if root_pr < 0.50 && data.len() > 4096 {
            return Some(Stage1Result {
                views: vec![("raw".to_string(), data.get(..data.len().min(65536)).unwrap_or(data).to_vec())],
                obfuscation_signals: Vec::new(),
                reentry_views: Vec::new(),
                coverage_gaps: Vec::new(),
            });
        }
    }
    None
}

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
            reentry_views: Vec::new(),
            coverage_gaps: Vec::new(),
        };
    }

    let mut signals: Vec<(String, f64, String)> = Vec::new();
    let mut views: Vec<(String, Vec<u8>)> = Vec::new();
    let mut reentry_views: Vec<(String, Vec<u8>)> = Vec::new();
    let mut coverage_gaps: Vec<String> = Vec::new();
    let mut seen_hashes: HashSet<u64> = HashSet::new();
    let mut total_decoded_bytes = 0usize;
    let mut xor_candidate_blobs: Vec<Vec<u8>> = Vec::new();
    let mut queue: VecDeque<(String, Vec<u8>, usize)> = VecDeque::new();

    let root_pr = printable_ratio(data);
    if let Some(early) = try_raw_opaque_fast_path(
        data, root_pr, &mut signals, &mut views, &mut reentry_views,
        &mut seen_hashes, &mut total_decoded_bytes, &mut queue,
    ) {
        return early;
    }

    // 1. Seed initial views (full-file Aho-Corasick streaming anchor windowing for > 64 KiB)
    // Always seed raw text when root_pr >= 0.50 so pure Base64/Base85/script codecs still unwrap!
    if queue.is_empty() || root_pr >= 0.50 {
        if data.len() > LARGE_FILE_THRESHOLD {
            if data.len() > MAX_GAPLESS_SCAN_BYTES
                && !coverage_gaps.iter().any(|g| g == "stage1:truncated")
            {
                coverage_gaps.push("stage1:truncated".to_string());
            }
            for (vname, vbytes) in build_gapless_windows(data, &mut coverage_gaps) {
                seen_hashes.insert(fnv1a_64(&vbytes));
                views.push((vname.clone(), vbytes.clone()));
                queue.push_back((vname, vbytes, 0));
            }
            if data.len() <= MAX_RAW_STAGE2_RETENTION_BYTES {
                let raw_vec = data.to_vec();
                if seen_hashes.insert(fnv1a_64(&raw_vec)) {
                    views.push(("raw".to_string(), raw_vec));
                }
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
                &mut coverage_gaps,
            ) {
                let h = fnv1a_64(&norm);
                if seen_hashes.insert(h) && total_decoded_bytes < MAX_TOTAL_DECODED_BYTES {
                    total_decoded_bytes += norm.len();
                    let ntag = format!("norm_l{depth}:{vname}");
                    // Replace raw view with normalized view ONLY when normalization did not
                    // truncate the input and raw is the sole view (prevents erasing raw threats).
                    if depth == 0
                        && vname == "raw"
                        && vbytes.len() > 32768
                        && vbytes.len() <= MAX_NORM_INPUT_BYTES
                        && views.len() == 1
                    {
                        views.clear();
                    }
                    // Note: active_text below ALREADY IS `norm`, so no redundant queue re-push needed!
                    views.push((ntag, norm.clone()));
                }
                active_text = String::from_utf8_lossy(&norm).into_owned();
            } else {
                if vbytes.len() > MAX_NORM_INPUT_BYTES
                    && !coverage_gaps.iter().any(|g| g == "stage1:truncated")
                {
                    coverage_gaps.push("stage1:truncated".to_string());
                }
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
            if vbytes.len() > MAX_NORM_INPUT_BYTES
                && !coverage_gaps.iter().any(|g| g == "stage1:truncated")
            {
                coverage_gaps.push("stage1:truncated".to_string());
            }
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

        let has_raw_deflate_hint = active_text.contains("gzinflate")
            || active_text.contains("-15")
            || active_text.contains("MAX_WBITS")
            || active_text.contains("max_wbits");

        // Reversed strings (plaintext cribs AND reversed encoded/compressed tokens)
        for rev_item in extract_reversed_strings(&active_text, has_raw_deflate_hint, &mut coverage_gaps) {
            match rev_item {
                ReversedItem::Plain(rev) => {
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
                ReversedItem::DecodedCompressed(cname, uncomp) => {
                    let h = fnv1a_64(&uncomp);
                    if seen_hashes.insert(h) && total_decoded_bytes < MAX_TOTAL_DECODED_BYTES {
                        total_decoded_bytes += uncomp.len();
                        signals.push((
                            "obf.reversed_string".to_string(),
                            3.0,
                            format!("Recovered reversed encoded+{cname} payload ({} B)", uncomp.len()),
                        ));
                        signals.push((
                            "obf.compressed_encoded_payload".to_string(),
                            3.5,
                            format!("Decompressed {cname} payload inside reversed layer ({} B)", uncomp.len()),
                        ));
                        let rtag = format!("rev_{cname}_l{}", depth + 1);
                        views.push((rtag.clone(), uncomp.clone()));
                        queue.push_back((rtag, uncomp, depth + 1));
                    }
                }
                ReversedItem::DecodedBinary(bin) => {
                    let h = fnv1a_64(&bin);
                    let len = bin.len().min(MAX_REENTRY_VIEW_BYTES);
                    if reentry_views.len() < MAX_REENTRY_VIEWS
                        && total_decoded_bytes < MAX_TOTAL_DECODED_BYTES
                        && seen_hashes.insert(h)
                        && push_reentry(&mut reentry_views, format!("rev_l{}_bin", depth + 1), bin)
                    {
                        total_decoded_bytes += len;
                    }
                }
                ReversedItem::XorBlob(blob) => {
                    if xor_candidate_blobs.len() < MAX_XOR_BLOBS {
                        xor_candidate_blobs.push(blob);
                    }
                }
            }
        }

        // Unstripped PEM armor payload extraction (e.g., fake ASN.1 DER smuggling in scripts)
        if active_text.contains("-----BEGIN ") {
            let pem_stripped = strip_verified_pem_cert_blocks(path, &active_text);
            for mut pem_raw in extract_unstripped_pem_payloads(pem_stripped.as_ref()) {
                if total_decoded_bytes >= MAX_TOTAL_DECODED_BYTES {
                    break;
                }
                if let DecompOutcome::Decompressed(cname, uncomp) =
                    try_decompress_decoded(&pem_raw, has_raw_deflate_hint, &mut coverage_gaps)
                {
                    signals.push((
                        "obf.compressed_encoded_payload".to_string(),
                        3.5,
                        format!("Decompressed {cname} payload inside PEM armor ({} B)", uncomp.len()),
                    ));
                    pem_raw = uncomp;
                }
                let pr = printable_ratio(&pem_raw);
                let is_reentry = is_reentry_artifact(&pem_raw);
                let pem_h = fnv1a_64(&pem_raw);
                let mut pem_counted = false;
                if is_reentry
                    && reentry_views.len() < MAX_REENTRY_VIEWS
                    && total_decoded_bytes < MAX_TOTAL_DECODED_BYTES
                    && seen_hashes.insert(pem_h)
                {
                    let len = pem_raw.len().min(MAX_REENTRY_VIEW_BYTES);
                    if push_reentry(&mut reentry_views, format!("pem_b64_l{}_bin", depth + 1), pem_raw.clone()) {
                        total_decoded_bytes += len;
                        pem_counted = true;
                    }
                }
                if pr >= 0.72 {
                    if xor_candidate_blobs.len() < MAX_XOR_BLOBS
                        && count_xor_cribs(&pem_raw) == 0
                        && (alpha_ratio(&pem_raw) < 0.45 || active_text.contains('^'))
                    {
                        xor_candidate_blobs.push(pem_raw.clone());
                    }
                    if pem_counted || seen_hashes.insert(pem_h) {
                        if !pem_counted {
                            total_decoded_bytes += pem_raw.len();
                        }
                        let tag = format!("pem_b64_l{}", depth + 1);
                        views.push((tag.clone(), pem_raw.clone()));
                        queue.push_back((tag, pem_raw, depth + 1));
                    }
                } else if is_reentry {
                    if !pem_counted && seen_hashes.insert(pem_h) {
                        total_decoded_bytes += pem_raw.len();
                    }
                } else if xor_candidate_blobs.len() < MAX_XOR_BLOBS {
                    xor_candidate_blobs.push(pem_raw);
                }
            }
        }

        // Extract and decode codec candidates
        let cands = extract_codec_candidates(path, &active_text);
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
            match try_decompress_decoded(&dec, has_raw_deflate_hint, &mut coverage_gaps) {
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

            // Validate decoded payload usefulness; re-enter ALL structured formats (incl. printable Pickle/SafeTensors)
            let pr = printable_ratio(&dec);
            let is_reentry = is_reentry_artifact(&dec);
            let dec_h = fnv1a_64(&dec);
            let dec_counted = is_reentry
                && try_push_reentry_candidate(
                    &dec,
                    dec_h,
                    format!("{kind}_l{}_bin", depth + 1),
                    &mut reentry_views,
                    &mut seen_hashes,
                    &mut total_decoded_bytes,
                );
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
                // Printable ASCII-to-ASCII XOR blobs (e.g. `b ^ 0x5a` inside Base64) still
                // reach >= 0.72 printability while lacking cribs; queue them for XOR analysis.
                if matches!(kind, "b64" | "hex" | "b32" | "b85" | "a85")
                    && dec.len() >= 16
                    && xor_candidate_blobs.len() < MAX_XOR_BLOBS
                    && count_xor_cribs(&dec) == 0
                    && (alpha_ratio(&dec) < 0.45 || active_text.contains('^'))
                {
                    xor_candidate_blobs.push(dec.clone());
                }
                if dec_counted || seen_hashes.insert(dec_h) {
                    if !dec_counted {
                        total_decoded_bytes += dec.len();
                    }
                    let tag = format!("{kind}_l{next_depth}");
                    views.push((tag.clone(), dec.clone()));
                    queue.push_back((tag, dec, next_depth));
                }
            } else if is_reentry {
                if !dec_counted && seen_hashes.insert(dec_h) {
                    total_decoded_bytes += dec.len();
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
    // (a) In-script XOR (when script contains `^`/`xor`)
    // (b) Raw-buffer IoC/CBC/ADD+ROT cryptanalysis on unhinted encoded blobs (BYP3-02a/b)
    if !xor_candidate_blobs.is_empty() {
        let has_xor_op = views.iter().any(|(_, vb)| {
            memchr::memchr(b'^', vb).is_some()
                || memchr::memmem::find(vb, b"xor").is_some()
                || memchr::memmem::find(vb, b"XOR").is_some()
        });
        let hint_keys = if has_xor_op {
            root_active_text
                .as_deref()
                .map(extract_short_key_literals)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut raw_crypt_tries = 0usize;
        for blob in xor_candidate_blobs.iter().take(MAX_XOR_BLOBS) {
            if total_decoded_bytes >= MAX_TOTAL_DECODED_BYTES {
                break;
            }
            if has_xor_op {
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
                            format!(
                                "Recovered {kind}-byte XOR payload (key=0x{key_hex}, {} B)",
                                dec.len()
                            ),
                        ));
                        views.push((format!("xor_{kind}_0x{key_hex}"), dec));
                    }
                    continue;
                }
            }
            if raw_crypt_tries < 4 {
                raw_crypt_tries += 1;
                if let Some(hit) = cryptanalyze_raw_buffer(blob) {
                    if seen_hashes.insert(fnv1a_64(&hit.decrypted)) {
                        total_decoded_bytes += hit.decrypted.len();
                        signals.push(("obf.raw_stream_recovered".to_string(), 3.5, format!("Recovered encrypted stream inside encoded blob ({}, {} B)", hit.tag, hit.decrypted.len())));
                        if hit.is_binary_reentry || is_reentry_artifact(&hit.decrypted) {
                            push_reentry(&mut reentry_views, hit.tag, hit.decrypted);
                        } else {
                            views.push((hit.tag, hit.decrypted));
                        }
                    }
                }
            }
        }
    }

    let obfuscation_signals = dedup_stage1_signals(signals);

    Stage1Result {
        views,
        obfuscation_signals,
        reentry_views,
        coverage_gaps,
    }
}

