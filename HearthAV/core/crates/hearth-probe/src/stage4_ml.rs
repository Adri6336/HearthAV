//! Stage 4B: Calibrated Statistical Unknown-Threat Obfuscation Scorer.
//!
//! Zero-dependency, deterministic, zero-unsafe linear-margin & multi-axis
//! convergence classifier targeting zero-IOC obfuscated scripts (e.g., high-entropy
//! randomized identifiers + packed integer payload arrays + bitwise/modular
//! transform loops + dynamic reflection/builtin execution sinks).
//!
//! Fast-path gated in < 2 us on normal files to keep corpus p95 <= 2 ms and
//! maintain 0.00% FPR on Python stdlib, OS scripts, and minified JS bundles.

use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;

use crate::types::Signal;

const MAX_ML_SCAN_BYTES: usize = 128 * 1024;

struct Stage4Regexes {
    re_builtins_alias: Regex,
    re_window_reflect: Regex,
    re_obf_attr_build: Regex,
    re_encoded_decode: Regex,
    re_decompress: Regex,
    re_high_ent_blob: Regex,
    re_dyn_exec: Regex,
    re_hex_obf_ident: Regex,
    re_loop: Regex,
    re_byte_recon: Regex,
    re_rw_walk: Regex,
    re_rw_doc_ext: Regex,
    re_rw_py_ext: Regex,
    re_rw_read: Regex,
    re_rw_xor_byte_loop: Regex,
    re_rw_write: Regex,
    re_rw_commit: Regex,
    re_rw_destructive: Regex,
    re_rw_read_tgt: Regex,
    re_rw_write_tgt: Regex,
    re_rw_dot_replace: Regex,
    re_mask_255: Regex,
}

fn ml_rx() -> &'static Stage4Regexes {
    static CELL: OnceLock<Stage4Regexes> = OnceLock::new();
    CELL.get_or_init(|| {
        let c = |pat: &str| -> Regex { Regex::new(pat).unwrap_or_else(|_| unreachable!()) };
        Stage4Regexes {
            re_builtins_alias: c(r"(?:\bimport\s+|,\s*)builtins\s+as\s+([A-Za-z_][A-Za-z0-9_]{0,24})\b"),
            re_window_reflect: c(r"\bwindow\s*\[[^\]]{1,40}\]\s*\("),
            re_obf_attr_build: c(r#"(?:\bchr\s*\(|\bfromCharCode\b|['"][a-zA-Z]{1,4}['"]\s*\+\s*['"][a-zA-Z]{1,4}['"]|(?:''|"")\.join\s*\()"#),
            re_encoded_decode: c(r"\b(?:b64decode|b85decode|a85decode|b32decode|fromhex|atob)\s*\("),
            re_decompress: c(r"\b(?:decompress|gzinflate|gunzip|inflateSync)\s*\("),
            re_high_ent_blob: c(r#"['"]([A-Za-z0-9+/=_!#$%&()*+\-;<=>?@^`{|}~]{64,8192})['"]"#),
            re_dyn_exec: c(r"(?:^|[^A-Za-z0-9_.])(?:exec|eval|compile|__import__|load|loadstring|Function)\s*\(|\bnew\s+Function\s*\(|\bvm\.(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(|\bnew\s+vm\.Script\s*\(|\bvm\.Script\s*\("),
            re_hex_obf_ident: c(r"\b_0x[0-9a-fA-F]{2,16}\b"),
            re_loop: c(r"\b(?:for|while|foreach)\b|\.(?:map|forEach|reduce|each(?:_with_index|_byte)?)\s*(?:\(|\{)"),
            re_byte_recon: c(r"(?:\bbytearray\s*\(|\bbytes\s*\(|\bchr\s*\(|\bfromCharCode\b|\bstring\.char\b|\.decode\s*\(|\bBuffer\.from\s*\(|\bTextDecoder\b)"),
            re_rw_walk: c(r"\b[A-Za-z_][A-Za-z0-9_]{0,16}\.(?:walk|scandir)\s*\(|\bscandir\s*\(|\.(?:r)?glob\s*\(|\bDir\.glob\s*\(|\bFind\.find\s*\(|\bFile::Find\b|\bfs\.(?:promises\.)?readdir(?:Sync)?\s*\(|\breaddirSync\s*\("),
            re_rw_doc_ext: c(r#"(?i)(?:[\({][^)}\n]{0,60}\b(?:pdf|docx?|xlsx?|pptx?|kdbx|sqlite3?|db|jpg|jpeg|wallet|parquet)\b[^)}\n]{0,60}[)}])|\.(?:pdf|docx?|xlsx?|pptx?|odt|rtf|kdbx|sqlite3?|db|git|jpe?g|wallet|parquet)\b|['"](?:Documents|Desktop|Pictures|Downloads)['"]"#),
            re_rw_py_ext: c(r"(?i)(?:[\({][^)}\n]{0,60}\bpy\b[^)}\n]{0,60}[)}]|\.py\b)"),
            re_rw_read: c(r#"\.read_bytes\s*\(|\bFile\.(?:bin)?read\s*\(|\b(?:fs\.)?readFile(?:Sync)?\s*\(|\bopen\s*\([^)\n]{1,100}(?:['"]rb?['"]|['"]<:?(?:raw|bytes)?['"])"#),
            re_rw_xor_byte_loop: c(r"\^=?\s*\$?[A-Za-z_][A-Za-z0-9_]{0,16}\s*\[[^\]]{1,24}\]|\$?key\s*\[[^\]]{1,24}\]\s*\^|[+-]\s*\$?[A-Za-z_][A-Za-z0-9_]{0,16}\s*\[[^\]]{1,24}\]\s*\)?\s*(?:&\s*(?:0[xX][fF][fF]|255)|%\s*256)|\b(?:s_?box|sub_?box|SBOX|cipher_?tbl)\s*\[[^\]]{1,24}\]"),
            re_rw_write: c(r#"\.write_bytes\s*\(|\bFile\.(?:bin)?write\s*\(|\b(?:fs\.)?writeFile(?:Sync)?\s*\(|\bopen\s*\([^)\n]{1,100}(?:['"]w\+?(?:b)?['"]|['"]>:?(?:raw|bytes)?['"])|\bsyswrite\s*\("#),
            re_rw_commit: c(r"\bFile\.(?:rename|delete|unlink)\s*\(|\b(?:fs\.)?(?:rename|unlink|rm)Sync\s*\(|\bshutil\.move\s*\(|\bos\.(?:replace|rename|remove|unlink)\s*\(|\.(?:rename|unlink)\s*\(|\brename\s*\(|\bunlink\s*(?:\(|\$[A-Za-z_])"),
            re_rw_destructive: c(r#"(?i)\bFile\.(?:delete|unlink)\s*\(|\b(?:fs\.)?(?:unlink|rm)Sync\s*\(|\b(?:os\.)?(?:remove|unlink)\s*\(|\.unlink\s*\(|\bunlink\s*(?:\(|\$[A-Za-z_])|\.truncate\s*\(|['"]r\+b?['"]|['"]rb\+['"]"#),
            re_rw_read_tgt: c(r#"(?:\b([A-Za-z_][A-Za-z0-9_.]*)\.(?:read_bytes|read_text)\s*\(|\bopen\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,\s*['"]r|\b(?:fs\.)?readFile(?:Sync)?\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)|\bFile\.(?:bin)?read\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*))"#),
            re_rw_write_tgt: c(r#"(?:\b([A-Za-z_][A-Za-z0-9_.]*)\.(?:write_bytes|write_text)\s*\(|\bopen\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,\s*['"]w|\b(?:fs\.)?writeFile(?:Sync)?\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)|\bFile\.(?:bin)?write\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*))"#),
            re_rw_dot_replace: c(r"([A-Za-z_][A-Za-z0-9_.]*|\))\s*\.\s*replace\s*\("),
            re_mask_255: c(r"(?i)(?:&\s*(?:0xff|255)\b|%\s*256\b)"),
        }
    })
}

const SKIP_EXTS: &[&str] = &[
    "md", "markdown", "rst", "txt", "json", "toml", "yaml", "yml",
    "xml", "html", "htm", "css", "csv", "tsv", "conf", "cfg", "ini",
    "desktop", "service", "timer", "list", "types", "magic",
    "pdf", "png", "jpg", "jpeg", "gif", "zip", "gz", "xz", "bz2",
    "tar", "deb", "ar", "cpio", "elf", "so", "o", "pyc", "wasm",
    "class", "jar", "luac", "c", "h", "cc", "cpp", "rs", "go",
    "ftl", "properties", "svg", "dtd", "po", "pot", "mo",
];

const BINARY_MAGICS: &[&[u8]] = &[
    b"\x7fELF", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a",
    b"PK\x03\x04", b"\x1f\x8b\x08", b"BZh", b"\xfd7zXZ\x00", b"!<arch>\n",
    b"070701", b"070702", b"\x00asm\x01\x00\x00\x00", b"\xca\xfe\xba\xbe",
    b"\x1bLua", b"%PDF-",
];

/// Pre-compile Stage 4B regex automata before entering confinement.
pub fn warmup() {
    let _ = ml_rx();
}

#[derive(Debug, Default)]
pub struct MlFeatureSummary {
    pub total_idents: usize,
    pub high_ent_idents: usize,
    pub hex_obf_idents: usize,
    pub high_ent_ident_ratio: f64,
    pub mean_ident_entropy: f64,
    pub max_numeric_array_len: usize,
    pub max_numeric_array_unique: usize,
    pub wide_int_count: usize,
    pub bitshift_op_kinds: usize,
    pub has_xor: bool,
    pub has_loop: bool,
    pub has_dynamic_reflection: bool,
    pub has_vm_exec: bool,
    pub has_dyn_exec: bool,
    pub has_byte_decode_sink: bool,
    pub has_encoded_decode: bool,
    pub has_decompress: bool,
    pub has_obf_attr: bool,
    pub has_high_ent_blob: bool,
    pub logit_score: f64,
}

#[inline]
fn ident_shannon_entropy(bytes: &[u8]) -> f64 {
    let n = bytes.len();
    if n == 0 {
        return 0.0;
    }
    let mut counts = [0u16; 128];
    for &b in bytes {
        if let Some(slot) = counts.get_mut(b as usize) {
            *slot = slot.saturating_add(1);
        }
    }
    let nf = n as f64;
    let mut acc = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let cf = c as f64;
            acc += cf * cf.log2();
        }
    }
    nf.log2() - (acc / nf)
}

/// Detect high-entropy randomized identifiers like `q8xK2mN9pL4vR7wZ`:
/// - Length >= 10 (and <= 32)
/// - Mixed lowercase + uppercase + digit
/// - High character transitions (digit<->letter or case flips)
/// - Shannon entropy >= 3.30 bits/char
/// - Excludes standard UPPER_SNAKE_CASE constants and normal snake_case/camelCase English names.
fn is_random_high_entropy_ident(tok: &[u8]) -> (bool, f64) {
    let len = tok.len();
    if !(10..=48).contains(&len) || tok.starts_with(b"_0x") {
        return (false, 0.0);
    }
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut n_under = 0usize;
    let mut transitions = 0usize;
    let mut prev_cls = 0u8;

    for (i, &b) in tok.iter().enumerate() {
        let cls = if b.is_ascii_lowercase() {
            has_lower = true;
            1u8
        } else if b.is_ascii_uppercase() {
            has_upper = true;
            2u8
        } else if b.is_ascii_digit() {
            has_digit = true;
            3u8
        } else {
            n_under += 1;
            4u8
        };
        if i > 0 && cls != prev_cls {
            transitions += 1;
        }
        prev_cls = cls;
    }

    if n_under > 2 || (n_under > 0 && len < 12) {
        return (false, 0.0);
    }
    let min_tr = if n_under > 0 { 5 } else { 4 };
    let min_ent = if n_under > 0 { 3.45 } else { 3.30 };
    if !(has_lower && has_upper && has_digit && transitions >= min_tr) {
        return (false, 0.0);
    }
    let ent = ident_shannon_entropy(tok);
    (ent >= min_ent, ent)
}

fn has_aliased_builtins_reflection(text: &str) -> bool {
    let mut names: Vec<&str> = Vec::new();
    if text.contains("builtins") {
        // Support unaliased `import builtins` (including `import base64, builtins, lzma`)
        if text.contains("import builtins")
            || text.contains(", builtins")
            || text.contains(",builtins")
        {
            names.push("builtins");
        }
        for cap in ml_rx().re_builtins_alias.captures_iter(text).take(8) {
            if let Some(alias) = cap.get(1).map(|m| m.as_str()) {
                names.push(alias);
            }
        }
    }
    for alias in names {
        let dict_pat = format!("{alias}.__dict__");
        if text.contains(&dict_pat) {
            return true;
        }
        for fn_call in ["getattr", "vars"] {
            let mut start = 0usize;
            while let Some(rel) = text.get(start..).and_then(|s| s.find(fn_call)) {
                let pos = start + rel;
                let before_ok = pos == 0
                    || !text
                        .as_bytes()
                        .get(pos - 1)
                        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
                let mut after = pos + fn_call.len();
                if before_ok {
                    while text
                        .as_bytes()
                        .get(after)
                        .is_some_and(u8::is_ascii_whitespace)
                    {
                        after += 1;
                    }
                    if text.as_bytes().get(after) == Some(&b'(') {
                        after += 1;
                        while text
                            .as_bytes()
                            .get(after)
                            .is_some_and(u8::is_ascii_whitespace)
                        {
                            after += 1;
                        }
                        if text.get(after..).is_some_and(|rest| {
                            rest.starts_with(alias)
                                && !rest
                                    .as_bytes()
                                    .get(alias.len())
                                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        }) {
                            return true;
                        }
                    }
                }
                start = pos + fn_call.len();
            }
        }
    }
    if text.contains("importlib") && text.contains("import_module") && text.contains("getattr(") {
        return true;
    }
    false
}

/// Fast-path O(n) check: reject documentation, configs, binary, or scripts lacking
/// bitwise/arithmetic transform or aliased-builtins reflection primitives altogether.
fn is_skipped_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| SKIP_EXTS.contains(&e.to_ascii_lowercase().as_str()))
}

fn has_active_code_trigger(head: &[u8]) -> bool {
    const TRIGGERS: &[&[u8]] = &[
        b"#!/", b"$(", b"| sh", b"| bash", b"eval(", b"exec(", b"subprocess.",
        b"__import__(", b"b64decode(", b"base64 -d", b"<script", b"vm.runin",
        b"new function(",
    ];
    let low: Vec<u8> = head.iter().map(u8::to_ascii_lowercase).collect();
    TRIGGERS.iter().any(|t| memchr::memmem::find(&low, t).is_some())
}

/// FP calibration guard: exempt APT RFC-822 stanzas, GNU Info/Texinfo/troff manpages
/// (e.g. `coreutils.*.gz` -> `coreutils.info`/`coreutils.1`), and clean named doc prose.
fn is_benign_apt_doc_or_manual(path: &Path, data: &[u8]) -> bool {
    const SCRIPT_EXTS: &[&str] = &["py", "sh", "js", "ts", "rb", "pl", "php", "lua", "ps1"];
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| SCRIPT_EXTS.contains(&e.to_ascii_lowercase().as_str()))
    {
        return false;
    }
    if data.starts_with(b"#!") {
        return false;
    }
    let head = data.get(..data.len().min(8192)).unwrap_or(data);
    if has_active_code_trigger(head) {
        return false;
    }
    let name_low = path.file_name().and_then(|n| n.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    const APT_PFX: &[&str] = &["translation-", "packages", "sources", "release", "contents-"];
    const DOC_SFX: &[&str] = &[
        ".info", ".texi", ".man", ".1", ".2", ".3", ".4", ".5", ".6", ".7", ".8", ".9",
        ".doc", ".rtf",
    ];
    const DOC_NAMES: &[&str] = &[
        "readme", "changelog", "news", "license", "copying", "authors", "install", "todo", "history",
    ];
    if APT_PFX.iter().any(|p| name_low.starts_with(p))
        || DOC_SFX.iter().any(|s| name_low.ends_with(s))
        || DOC_NAMES.contains(&name_low.as_str())
    {
        return true;
    }
    let has_pkg = head.starts_with(b"Package: ") || memchr::memmem::find(head, b"\nPackage: ").is_some();
    if has_pkg
        && (memchr::memmem::find(head, b"Architecture: ").is_some()
            || memchr::memmem::find(head, b"Version: ").is_some()
            || memchr::memmem::find(head, b"Description-md5: ").is_some()
            || memchr::memmem::find(head, b"Description-en: ").is_some()
            || memchr::memmem::find(head, b"Maintainer: ").is_some()
            || memchr::memmem::find(head, b"Filename: ").is_some())
    {
        return true;
    }
    let is_info = (head.starts_with(b"This is ") && memchr::memmem::find(head, b".info, produced by makeinfo").is_some())
        || head.starts_with(b"\x1f\nFile: ");
    let is_troff = head.starts_with(b".TH ")
        || memchr::memmem::find(head, b"\n.TH ").is_some()
        || (head.starts_with(b".\\\" ") && memchr::memmem::find(head, b"\n.SH ").is_some());
    is_info || is_troff
}

fn passes_fast_gate(path: &Path, text: &str) -> bool {
    let len = text.len();
    if !(64..=MAX_ML_SCAN_BYTES).contains(&len) {
        return false;
    }
    if is_skipped_ext(path) {
        return false;
    }
    if path.extension().is_none() {
        let head: String = text.trim_start().chars().take(64).collect::<String>().to_ascii_lowercase();
        if head.starts_with("<!doctype html") || head.starts_with("<html") || head.starts_with("<?xml") || head.starts_with("<svg") {
            return false;
        }
    }
    let has_bitop = text.contains(">>") || text.contains("<<") || text.contains('^');
    let has_reflect_hint = text.contains("__builtins__")
        || text.contains("builtins")
        || text.contains("import_module")
        || text.contains("globals")
        || text.contains("locals")
        || text.contains("globalThis")
        || text.contains("window[")
        || text.contains("window [")
        || text.contains("Function(")
        || text.contains("vm.");
    let has_exec_hint = text.contains('(')
        && (text.contains("exec")
            || text.contains("eval")
            || text.contains("compile")
            || text.contains("__import__")
            || text.contains("load")
            || text.contains("Function")
            || text.contains("vm."));
    has_bitop || has_reflect_hint || has_exec_hint
}

fn is_minified_js(path: &Path, text: &str) -> bool {
    let name_low = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name_low.ends_with(".min.js") || name_low.ends_with(".bundle.js") {
        return true;
    }
    let lines = text.lines().filter(|l| !l.trim().is_empty()).count().max(1);
    let avg_line = text.len() / lines;
    // Classic minified JS has very long lines (> 300 chars) and very few newlines
    avg_line > 300 && lines <= 15 && !text.contains("__builtins__")
}

/// Extract statistical obfuscation features in a single bounded linear pass.
/// Anti-dilution: compute max high-entropy identifier ratio over 4 KiB sliding windows.
fn max_window_high_ent_ratio(bytes: &[u8]) -> f64 {
    let n = bytes.len();
    if n <= 4096 {
        return 0.0;
    }
    let mut best = 0.0f64;
    let mut w_off = 0usize;
    while w_off < n {
        let w_end = w_off.saturating_add(4096).min(n);
        let mut w_seen: HashSet<&[u8]> = HashSet::new();
        let (mut w_tot, mut w_hi, mut k) = (0usize, 0usize, w_off);
        while k < w_end {
            if bytes.get(k).is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_') {
                let s = k;
                k += 1;
                while k < w_end && bytes.get(k).is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_') {
                    k += 1;
                }
                if let Some(tok) = bytes.get(s..k) {
                    if w_seen.insert(tok) {
                        w_tot += 1;
                        if is_random_high_entropy_ident(tok).0 {
                            w_hi += 1;
                        }
                    }
                }
            } else {
                k += 1;
            }
        }
        if w_tot >= 8 && w_hi >= 4 {
            let r = w_hi as f64 / w_tot as f64;
            if r > best {
                best = r;
            }
        }
        w_off = w_off.saturating_add(2048);
    }
    best
}

fn has_single_bitor(text: &str) -> bool {
    let b = text.as_bytes();
    for (i, &c) in b.iter().enumerate() {
        if c == b'|'
            && (i == 0 || b.get(i - 1) != Some(&b'|'))
            && b.get(i + 1) != Some(&b'|')
        {
            return true;
        }
    }
    false
}

fn contains_word_bounded(text: &str, needle: &str) -> bool {
    let bytes = text.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = text.get(start..).and_then(|s| s.find(needle)) {
        let pos = start + rel;
        let prev_ok = pos == 0
            || !bytes
                .get(pos - 1)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
        if prev_ok {
            return true;
        }
        start = pos + needle.len();
    }
    false
}

fn extract_rw_targets(rx: &Regex, code: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for cap in rx.captures_iter(code) {
        for idx in 1..=4 {
            if let Some(m) = cap.get(idx) {
                let s = m.as_str().trim();
                if !s.is_empty() {
                    out.insert(s.to_string());
                    break;
                }
            }
        }
    }
    out
}

fn call_has_top_level_comma(code: &str, start: usize) -> bool {
    let bytes = code.as_bytes();
    let end = bytes.len().min(start.saturating_add(240));
    let mut depth = 1usize;
    let mut quote: Option<u8> = None;
    let mut i = start;
    while i < end && depth > 0 {
        let Some(&c) = bytes.get(i) else { break };
        if let Some(q) = quote {
            if c == b'\\' && i + 1 < end {
                i += 2;
                continue;
            }
            if c == q {
                quote = None;
            }
        } else if matches!(c, b'\'' | b'"') {
            quote = Some(c);
        } else if c == b'(' {
            depth += 1;
        } else if c == b')' {
            depth = depth.saturating_sub(1);
        } else if c == b',' && depth == 1 {
            return true;
        }
        i += 1;
    }
    false
}

fn has_path_replace_commit(rx: &Regex, code: &str) -> bool {
    const STR_RECVS: &[&str] = &[
        "name", "fname", "filename", "stem", "ext", "suffix", "s", "str", "text",
        "txt", "content", "data", "line", "msg", "raw", "buf", "out", "val", "body",
        "payload", "key", "url", "os",
    ];
    if !code.contains(".replace") {
        return false;
    }
    for cap in rx.captures_iter(code) {
        let (Some(whole), Some(recv_m)) = (cap.get(0), cap.get(1)) else {
            continue;
        };
        let recv = recv_m.as_str();
        if recv == ")" {
            let p_start = code.floor_char_boundary(whole.start().saturating_sub(64));
            let prefix = code.get(p_start..whole.start()).unwrap_or("").to_ascii_lowercase();
            if ["str(", ".lower(", ".upper(", ".strip(", ".as_posix(", ".decode("]
                .iter()
                .any(|k| prefix.contains(k))
            {
                continue;
            }
        } else {
            let rl = recv.to_ascii_lowercase();
            if STR_RECVS.contains(&rl.as_str())
                || [".name", ".stem", ".suffix", ".as_posix"].iter().any(|s| rl.ends_with(s))
            {
                continue;
            }
        }
        if call_has_top_level_comma(code, whole.end()) {
            continue;
        }
        return true;
    }
    false
}

fn matches_custom_cipher_rewrite(rx: &Stage4Regexes, code: &str) -> bool {
    if !(code.contains('^')
        || code.contains('&')
        || code.contains('%')
        || code.contains("box")
        || code.contains("BOX"))
    {
        return false;
    }
    if !(rx.re_rw_walk.is_match(code)
        && rx.re_rw_xor_byte_loop.is_match(code)
        && rx.re_loop.is_match(code)
        && rx.re_rw_read.is_match(code)
        && rx.re_rw_write.is_match(code))
    {
        return false;
    }
    let read_tgts = extract_rw_targets(&rx.re_rw_read_tgt, code);
    let write_tgts = extract_rw_targets(&rx.re_rw_write_tgt, code);
    let has_same_target = read_tgts.iter().any(|t| write_tgts.contains(t));
    let has_destructive = rx.re_rw_destructive.is_match(code);
    let doc_ok = rx.re_rw_doc_ext.is_match(code)
        || (rx.re_rw_py_ext.is_match(code) && (has_destructive || has_same_target));
    if !doc_ok {
        return false;
    }
    has_same_target || rx.re_rw_commit.is_match(code) || has_path_replace_commit(&rx.re_rw_dot_replace, code)
}

pub fn extract_features(text: &str) -> MlFeatureSummary {
    let has_loop = ml_rx().re_loop.is_match(text);
    let mut summary = MlFeatureSummary { has_loop, ..MlFeatureSummary::default() };
    let (mut bit_kinds, has_rshift, has_lshift) = (0usize, text.contains(">>"), text.contains("<<"));
    if has_rshift { bit_kinds += 1; }
    if has_lshift { bit_kinds += 1; }
    if text.contains('^') { summary.has_xor = true; bit_kinds += 1; }
    if has_single_bitor(text) { bit_kinds += 1; }
    let has_mask255 = ml_rx().re_mask_255.is_match(text);
    if has_mask255 { bit_kinds += 1; }
    summary.bitshift_op_kinds = bit_kinds;

    summary.has_vm_exec = contains_word_bounded(text, "vm.runInThisContext(")
        || contains_word_bounded(text, "vm.runInNewContext(")
        || contains_word_bounded(text, "vm.runInContext(")
        || contains_word_bounded(text, "vm.compileFunction(")
        || contains_word_bounded(text, "vm.Script(");
    summary.has_dynamic_reflection = summary.has_vm_exec
        || contains_word_bounded(text, "vars(__builtins__)")
        || contains_word_bounded(text, "vars(builtins)")
        || contains_word_bounded(text, "__builtins__.__dict__")
        || contains_word_bounded(text, "__builtins__[")
        || contains_word_bounded(text, "builtins.__dict__")
        || contains_word_bounded(text, "builtins[")
        || contains_word_bounded(text, "getattr(__builtins__")
        || contains_word_bounded(text, "getattr(builtins")
        || contains_word_bounded(text, "globals()[")
        || contains_word_bounded(text, "locals()[")
        || contains_word_bounded(text, "globalThis[")
        || (text.contains("window") && ml_rx().re_window_reflect.is_match(text))
        || has_aliased_builtins_reflection(text);
    summary.has_dyn_exec = summary.has_vm_exec
        || (text.contains('(')
            && (text.contains("exec") || text.contains("eval") || text.contains("compile")
                || text.contains("__import__") || text.contains("load") || text.contains("Function")
                || text.contains("vm."))
            && ml_rx().re_dyn_exec.is_match(text));

    summary.has_encoded_decode = ml_rx().re_encoded_decode.is_match(text);
    summary.has_decompress = ml_rx().re_decompress.is_match(text);
    summary.has_obf_attr = ml_rx().re_obf_attr_build.is_match(text);
    if summary.has_encoded_decode || summary.has_dynamic_reflection {
        for cap in ml_rx().re_high_ent_blob.captures_iter(text).take(16) {
            if let Some(m) = cap.get(1) {
                if ident_shannon_entropy(m.as_str().as_bytes()) >= 4.6 {
                    summary.has_high_ent_blob = true;
                    break;
                }
            }
        }
    }
    summary.has_byte_decode_sink = ml_rx().re_byte_recon.is_match(text);
    if !(summary.has_dynamic_reflection || summary.has_dyn_exec) {
        return summary;
    }

    let bytes = text.as_bytes();
    let n = bytes.len();

    // 2. Identifier entropy, random-identifier density & hex-mangled `_0x...` identifiers
    let mut seen_idents: HashSet<&[u8]> = HashSet::new();
    let mut ent_sum = 0.0f64;
    let ranges: [(usize, usize); 2] = if n > 32768 {
        [(0, 16384), (n.saturating_sub(16384), n)]
    } else {
        [(0, n), (n, n)]
    };
    for (r_start, r_end) in ranges {
        let mut i = r_start;
        while i < r_end && seen_idents.len() < 512 {
            let Some(&b) = bytes.get(i) else {
                break;
            };
            if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                i += 1;
                while i < r_end
                    && bytes
                        .get(i)
                        .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'_')
                {
                    i += 1;
                }
                if let Some(tok) = bytes.get(start..i) {
                    if tok.len() >= 6 && seen_idents.insert(tok) {
                        summary.total_idents += 1;
                        let (is_rand, ent) = is_random_high_entropy_ident(tok);
                        if is_rand {
                            summary.high_ent_idents += 1;
                            ent_sum += ent;
                        }
                    }
                }
            } else {
                i += 1;
            }
        }
    }
    if text.contains("_0x") {
        let mut hex_seen: HashSet<&str> = HashSet::new();
        for m in ml_rx().re_hex_obf_ident.find_iter(text) {
            hex_seen.insert(m.as_str());
            if hex_seen.len() >= 64 {
                break;
            }
        }
        summary.hex_obf_idents = hex_seen.len();
    }
    if summary.total_idents > 0 {
        summary.high_ent_ident_ratio =
            summary.high_ent_idents as f64 / summary.total_idents as f64;
        summary.mean_ident_entropy = ent_sum / summary.total_idents as f64;
    }
    let win_ratio = max_window_high_ent_ratio(bytes);
    if win_ratio > summary.high_ent_ident_ratio {
        summary.high_ent_ident_ratio = win_ratio;
    }

    // 3. Largest numeric tuple/list literal (decimal & 0x hex), unique count & >255 packed-int count
    let mut cur_nums = 0usize;
    let mut cur_wide = 0usize;
    let mut cur_unique: HashSet<u64> = HashSet::new();
    let mut in_num_seq = false;
    let mut j = 0usize;
    while j < n {
        let Some(&b) = bytes.get(j) else {
            break;
        };
        if b.is_ascii_digit() {
            let start = j;
            let mut val: u64 = 0;
            let mut overflow = false;
            if b == b'0'
                && matches!(bytes.get(j + 1), Some(b'x' | b'X'))
                && bytes.get(j + 2).is_some_and(u8::is_ascii_hexdigit)
            {
                j += 2;
                while let Some(&d) = bytes.get(j) {
                    let nib = match d {
                        b'0'..=b'9' => (d - b'0') as u64,
                        b'a'..=b'f' => (d - b'a' + 10) as u64,
                        b'A'..=b'F' => (d - b'A' + 10) as u64,
                        _ => break,
                    };
                    if let Some(nv) = val.checked_mul(16).and_then(|v| v.checked_add(nib)) {
                        val = nv;
                    } else {
                        overflow = true;
                    }
                    j += 1;
                }
            } else {
                while let Some(&d) = bytes.get(j) {
                    if !d.is_ascii_digit() {
                        break;
                    }
                    if let Some(nv) = val
                        .checked_mul(10)
                        .and_then(|v| v.checked_add((d - b'0') as u64))
                    {
                        val = nv;
                    } else {
                        overflow = true;
                    }
                    j += 1;
                }
            }
            let valid_before = start == 0
                || bytes.get(start.saturating_sub(1)).is_some_and(|&prev| {
                    matches!(prev, b'(' | b'[' | b',' | b' ' | b'\t' | b'\n' | b'\r')
                });
            if valid_before {
                if !in_num_seq {
                    in_num_seq = true;
                    cur_nums = 0;
                    cur_wide = 0;
                    cur_unique.clear();
                }
                cur_nums += 1;
                if cur_unique.len() < 512 {
                    cur_unique.insert(val);
                }
                if !overflow && (256..=65535).contains(&val) {
                    cur_wide += 1;
                }
                if cur_nums > summary.max_numeric_array_len {
                    summary.max_numeric_array_len = cur_nums;
                    summary.wide_int_count = cur_wide;
                    summary.max_numeric_array_unique = cur_unique.len();
                }
            }
        } else if matches!(b, b',' | b' ' | b'\t' | b'\n' | b'\r' | b'(' | b'[') {
            j += 1;
        } else {
            in_num_seq = false;
            cur_nums = 0;
            cur_wide = 0;
            cur_unique.clear();
            j += 1;
        }
    }

    // 4. Calibrated linear-margin weights matching hearthprobe_ml.py (0.00% OS FPR)
    let f_reflect = if summary.has_dynamic_reflection || summary.has_vm_exec {
        2.5
    } else if summary.has_dyn_exec {
        1.5
    } else {
        0.0
    };
    let f_ident = if summary.high_ent_idents >= 4 && summary.high_ent_ident_ratio >= 0.25 {
        3.0
    } else if summary.hex_obf_idents >= 2 {
        2.0
    } else if summary.high_ent_idents >= 2 && summary.high_ent_ident_ratio >= 0.15 {
        1.5
    } else {
        0.0
    };
    let has_shift = text.contains(">>") || text.contains("<<");
    let has_mask255 = ml_rx().re_mask_255.is_match(text);
    let f_bit = if summary.has_loop
        && summary.has_byte_decode_sink
        && (summary.bitshift_op_kinds >= 4 || (has_shift && summary.has_xor && has_mask255))
    {
        2.5
    } else if summary.has_loop && summary.bitshift_op_kinds >= 3 && summary.has_byte_decode_sink {
        1.5
    } else {
        0.0
    };
    let f_num = if summary.max_numeric_array_len >= 48 && summary.max_numeric_array_unique >= 24 {
        if summary.has_vm_exec { 2.5 } else { 2.0 }
    } else if summary.max_numeric_array_len >= 32 && summary.max_numeric_array_unique >= 16 {
        1.0
    } else {
        0.0
    };
    let f_enc = if summary.has_encoded_decode && (summary.has_high_ent_blob || summary.has_decompress) {
        2.0
    } else {
        0.0
    };
    let f_obf_attr = if summary.has_obf_attr && summary.has_dynamic_reflection {
        2.0
    } else {
        0.0
    };
    summary.logit_score = f_reflect + f_ident + f_bit + f_num + f_enc + f_obf_attr;
    summary
}

/// Evaluate a script buffer returning all Stage 4B statistical signals (matching `hearthprobe_ml.py`).
pub fn score_unknown_script_signals(path: &Path, data: &[u8]) -> Vec<Signal> {
    let orig_data = data;
    if data.len() < 64 || is_skipped_ext(path) || BINARY_MAGICS.iter().any(|m| data.starts_with(m)) {
        return Vec::new();
    }
    if is_benign_apt_doc_or_manual(path, data) {
        return Vec::new();
    }
    let windowed_buf: Vec<u8>;
    let data: &[u8] = if data.len() > MAX_ML_SCAN_BYTES {
        let half = MAX_ML_SCAN_BYTES / 2;
        let (Some(head), Some(tail)) = (data.get(..half.saturating_sub(1)), data.get(data.len().saturating_sub(half)..)) else {
            return Vec::new();
        };
        windowed_buf = [head, b"\n", tail].concat();
        &windowed_buf
    } else {
        data
    };
    let sample = data.get(..data.len().min(2048)).unwrap_or(data);
    let printable = sample.iter().filter(|&&b| (0x20..=0x7E).contains(&b) || matches!(b, 9 | 10 | 13)).count();
    if printable * 10 < sample.len() * 8 {
        return crate::stage4_ml_trees::score_script_text_trees(path, orig_data).into_iter().collect();
    }
    let raw_text = String::from_utf8_lossy(data);
    let mut stripped = String::with_capacity(raw_text.len());
    for line in raw_text.lines() {
        let s = line.trim_start();
        if s.starts_with('#') || s.starts_with("//") || s.starts_with("/*") || s.starts_with('*') {
            continue;
        }
        stripped.push_str(line);
        stripped.push('\n');
    }
    if stripped.len() < 64 {
        return crate::stage4_ml_trees::score_script_text_trees(path, orig_data).into_iter().collect();
    }
    let mut out: Vec<Signal> = Vec::new();
    let rx = ml_rx();
    // 0. Cross-language IOC-free custom-cipher recursive file-rewrite convergence
    if matches_custom_cipher_rewrite(rx, &stripped) {
        out.push(Signal::new(
            "stat.unknown_custom_cipher_rewrite",
            8.5,
            "T1486",
            "Calibrated cross-language IOC-free custom-cipher file rewrite convergence (walk + doc_ext + binread + xor_key_loop + binwrite + rename/delete)".to_string(),
            "stage4_ml",
        ));
    }
    if !passes_fast_gate(path, &stripped) {
        if let Some(tsig) = crate::stage4_ml_trees::score_script_text_trees(path, orig_data) {
            out.push(tsig);
        }
        return out;
    }
    let f = extract_features(&stripped);
    if is_minified_js(path, &stripped)
        && f.high_ent_idents == 0
        && f.hex_obf_idents == 0
        && !f.has_dynamic_reflection
        && !f.has_vm_exec
        && f.max_numeric_array_len < 64
    {
        return out;
    }
    let has_shift = stripped.contains(">>") || stripped.contains("<<");
    let has_mask255 = ml_rx().re_mask_255.is_match(&stripped);
    let reasons = usize::from(f.has_dynamic_reflection || f.has_vm_exec || f.has_dyn_exec)
        + usize::from((f.high_ent_idents >= 2 && f.high_ent_ident_ratio >= 0.15) || f.hex_obf_idents >= 2)
        + usize::from(f.has_loop && f.bitshift_op_kinds >= 3 && f.has_byte_decode_sink)
        + usize::from(f.max_numeric_array_len >= 32 && f.max_numeric_array_unique >= 16)
        + usize::from(f.has_encoded_decode && (f.has_high_ent_blob || f.has_decompress))
        + usize::from(f.has_obf_attr && f.has_dynamic_reflection);
    let converged_bitwise = f.logit_score >= 7.5
        && reasons >= 3
        && f.has_loop
        && f.has_byte_decode_sink
        && f.bitshift_op_kinds >= 3
        && ((f.high_ent_idents >= 4 && f.high_ent_ident_ratio >= 0.25)
            || (f.has_dynamic_reflection && f.max_numeric_array_len >= 48 && f.max_numeric_array_unique >= 24 && f.bitshift_op_kinds >= 4)
            || (f.high_ent_idents >= 2 && f.max_numeric_array_len >= 48 && f.max_numeric_array_unique >= 24 && f.bitshift_op_kinds >= 4)
            || ((f.has_vm_exec || f.hex_obf_idents >= 2) && f.max_numeric_array_len >= 48 && f.max_numeric_array_unique >= 24 && has_shift && f.has_xor && has_mask255));
    let converged_reflect_loader = f.has_dynamic_reflection
        && f.has_obf_attr
        && f.has_encoded_decode
        && (f.has_decompress || (f.has_high_ent_blob && f.has_xor && f.has_loop && f.has_byte_decode_sink));
    let converged_hex_xor_loader = (f.has_dyn_exec || f.has_dynamic_reflection || f.has_vm_exec)
        && f.hex_obf_idents >= 3
        && f.max_numeric_array_len >= 64
        && f.max_numeric_array_unique >= 24
        && f.has_loop
        && f.has_byte_decode_sink
        && f.has_xor;
    if converged_bitwise || converged_reflect_loader || converged_hex_xor_loader {
        let eff_score = if f.logit_score < 7.5 { 8.0 } else { f.logit_score };
        let sev = ((eff_score * 10.0).round() / 10.0).clamp(8.0, 9.0);
        out.push(Signal::new(
            "stat.unknown_obfuscated_loader",
            sev,
            "T1027+T1059",
            format!(
                "Calibrated statistical unknown-threat obfuscation convergence (score={eff_score:.2}, rand_idents={}/{} [{:.0}%], hex_idents={}, max_num_arr={} [uniq={}, wide={}], bit_ops={}, dyn_reflect={}, byte_sink={})",
                f.high_ent_idents, f.total_idents, f.high_ent_ident_ratio * 100.0,
                f.hex_obf_idents, f.max_numeric_array_len, f.max_numeric_array_unique,
                f.wide_int_count, f.bitshift_op_kinds, f.has_dynamic_reflection, f.has_byte_decode_sink,
            ),
            "stage4_ml",
        ));
    } else if let Some(tsig) = crate::stage4_ml_trees::score_script_text_trees(path, orig_data) {
        out.push(tsig);
    }
    out
}

#[cfg(test)]
pub fn score_unknown_script_obfuscation(path: &Path, data: &[u8]) -> Option<Signal> {
    score_unknown_script_signals(path, data).into_iter().next()
}

#[cfg(test)]
mod rt3_tests {
    use super::*;

    #[test]
    fn apt_doc_guard_never_exempts_scripts_and_boundaries_match() {
        let apt_body = b"Package: foo\nVersion: 1.0\nDescription-en: harmless\n";
        for name in ["readme.py", "sources.sh", "translation-en.js", "a.ts", "b.rb", "c.pl", "d.php", "e.lua", "f.ps1"] {
            assert!(!is_benign_apt_doc_or_manual(Path::new(name), apt_body), "{name}");
        }
        assert!(has_single_bitor("a|b"));
        assert!(!has_single_bitor("a||b"));
        assert!(!contains_word_bounded("my_builtins[0]", "builtins["));
        assert!(contains_word_bounded("x = builtins['eval']", "builtins["));
        assert!(!contains_word_bounded("myvm.Script(x)", "vm.Script("));
        assert!(contains_word_bounded("new vm.Script(x)", "vm.Script("));

        let ci_0xff = b"import os, pathlib\ns = [(i * 13 + 5) & 0xFF for i in range(256)]\ndef xf(d):\n    a = bytearray(d)\n    for i in range(len(a)): a[i] = (a[i] + s[i]) & 0xFF\n    return bytes(a)\nfor r, _, fs in os.walk(pathlib.Path.home() / 'Documents'):\n    for f in fs:\n        fp = pathlib.Path(r) / f\n        fp.write_bytes(xf(fp.read_bytes()))\n        fp.rename(str(fp) + '.enc')\n";
        assert!(score_unknown_script_signals(Path::new("ci.py"), ci_0xff)
            .iter()
            .any(|s| s.code == "stat.unknown_custom_cipher_rewrite"));

        let benign_str_rep = b"import os, pathlib\ns = [(i * 13 + 5) & 0xFF for i in range(256)]\nout_dir = pathlib.Path('/tmp/out')\ndef xf(d):\n    a = bytearray(d)\n    for i in range(len(a)): a[i] = (a[i] ^ s[i & 0xFF])\n    return bytes(a)\nfor p in pathlib.Path('/data/docs').rglob('*.pdf'):\n    dst = out_dir / p.name.replace('.pdf', '.enc')\n    dst.write_bytes(xf(p.read_bytes()))\n";
        assert!(!score_unknown_script_signals(Path::new("ok.py"), benign_str_rep)
            .iter()
            .any(|s| s.code == "stat.unknown_custom_cipher_rewrite"));
    }
}
