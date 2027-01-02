// SPDX-License-Identifier: GPL-2.0-only
//! Bounded zero-execution GGUF v2/v3 metadata KV parser, Jinja2 SSTI detector,
//! and shared ML artifact dispatch helper for `hearth-probe`.

use std::path::Path;

use crate::types::Signal;

use super::ml_artifacts::{
    is_pickle_stream_head, read_le_u32, read_le_u64, scan_pickle_opcodes_mode,
    scan_safetensors_header, GgufScanResult, MlArtifactFinding,
};

pub(crate) use super::ml_dispatch::{cap_pkg_archive_views, run_ml_and_tail};
fn unescape_once_jinja(text: &str) -> String {
    let (bytes, mut i, mut out) = (text.as_bytes(), 0usize, String::with_capacity(text.len()));
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'\\') && i + 1 < bytes.len() {
            let parsed = match bytes.get(i + 1).copied().unwrap_or(0) {
                b'x' => text.get(i + 2..i + 4).and_then(|s| u32::from_str_radix(s, 16).ok()).map(|v| (v, 4)),
                b'u' => text.get(i + 2..i + 6).and_then(|s| u32::from_str_radix(s, 16).ok()).map(|v| (v, 6)),
                b'U' => text.get(i + 2..i + 10).and_then(|s| u32::from_str_radix(s, 16).ok()).map(|v| (v, 10)),
                b'0'..=b'7' => {
                    let end = (i + 2..i.saturating_add(4).min(bytes.len()))
                        .take_while(|&k| bytes.get(k).is_some_and(|c| (b'0'..=b'7').contains(c)))
                        .last()
                        .map_or(i + 2, |k| k + 1);
                    text.get(i + 1..end).and_then(|s| u32::from_str_radix(s, 8).ok()).map(|v| (v, end - i))
                }
                _ => None,
            };
            if let Some((cp, step)) = parsed {
                if let Some(ch) = char::from_u32(cp) {
                    out.push(ch);
                    i = i.saturating_add(step);
                    continue;
                }
            }
        }
        let ch = text.get(i..).and_then(|s| s.chars().next()).unwrap_or('\0');
        let mapped = if ('\u{FF01}'..='\u{FF5E}').contains(&ch) {
            char::from_u32(u32::from(ch) - 0xFEE0).unwrap_or(ch)
        } else {
            ch
        };
        out.push(mapped);
        i = i.saturating_add(ch.len_utf8());
    }
    out
}

fn unescape_and_normalize_jinja(text: &str) -> String {
    let mut cur = unescape_once_jinja(text);
    if cur.contains('\\') {
        cur = unescape_once_jinja(&cur);
    }
    let (ub, mut j, mut out) = (cur.as_bytes(), 0usize, String::with_capacity(cur.len()));
    while let Some(&b) = ub.get(j) {
        if b == b'\'' || b == b'"' {
            let mut k = j + 1;
            while ub.get(k).is_some_and(|&c| matches!(c, b' ' | b'\t' | b'\r' | b'\n')) { k += 1; }
            if ub.get(k).is_some_and(|&c| c == b'~' || c == b'+') {
                k += 1;
                while ub.get(k).is_some_and(|&c| matches!(c, b' ' | b'\t' | b'\r' | b'\n')) { k += 1; }
                if ub.get(k).copied() == Some(b) {
                    j = k + 1;
                    continue;
                }
            }
        }
        if b == b'|' {
            while out.ends_with([' ', '\t']) { out.pop(); }
            out.push('|');
            j += 1;
            while ub.get(j).is_some_and(|&c| matches!(c, b' ' | b'\t')) { j += 1; }
            continue;
        }
        out.push(b.to_ascii_lowercase() as char);
        j += 1;
    }
    out
}

fn gguf_scalar_size(vtype: u32) -> Option<usize> {
    match vtype {
        0 | 1 | 7 => Some(1),
        2 | 3 => Some(2),
        4 | 5 | 6 => Some(4),
        10 | 11 | 12 => Some(8),
        _ => None,
    }
}

const GGUF_MAX_KV: u64 = 4_096;
const GGUF_MAX_STR_BYTES: u64 = 1024 * 1024;
const GGUF_MAX_STR_ARRAY_ELEMS: u64 = 4_096;
const GGUF_MAX_STR_ARRAY_BYTES: usize = 4 * 1024 * 1024;
const PICKLE_MAX_OPS: usize = 50_000;

fn gguf_read_str(data: &[u8], pos: usize) -> (Option<String>, usize, bool) {
    let Some(slen) = read_le_u64(data, pos) else { return (None, pos, false); };
    let start = pos.saturating_add(8);
    if slen > GGUF_MAX_STR_BYTES {
        return (None, pos, true);
    }
    let Some(end) = usize::try_from(slen).ok().and_then(|s| start.checked_add(s)).filter(|&e| e <= data.len()) else {
        return (None, pos, false);
    };
    (Some(String::from_utf8_lossy(data.get(start..end).unwrap_or(&[])).into_owned()), end, false)
}

fn gguf_skip_str_array(data: &[u8], mut pos: usize, alen: u64) -> (Vec<String>, usize, bool, bool, bool) {
    let (mut out, mut acc, mut idx, mut scan_budget) = (Vec::new(), 0usize, 0u64, 2 * 1024 * 1024usize);
    let (mut hit, mut truncated) = (false, false);
    while idx < alen && pos < data.len() {
        let orig = pos;
        let Some(slen) = read_le_u64(data, pos) else { return (out, orig, hit, truncated, true); };
        pos = pos.saturating_add(8);
        let Some(end) = usize::try_from(slen).ok().and_then(|s| pos.checked_add(s)).filter(|&e| e <= data.len()) else {
            return (out, orig, hit, truncated, true);
        };
        if idx < GGUF_MAX_STR_ARRAY_ELEMS && acc <= GGUF_MAX_STR_ARRAY_BYTES && slen <= GGUF_MAX_STR_BYTES {
            let s = String::from_utf8_lossy(data.get(pos..end).unwrap_or(&[])).into_owned();
            acc = acc.saturating_add(s.len());
            if acc <= GGUF_MAX_STR_ARRAY_BYTES {
                out.push(s);
            } else {
                truncated = true;
                if !hit && scan_budget > 0 {
                    let take = (end - pos).min(scan_budget);
                    scan_budget -= take;
                    hit = scan_malformed_gguf_tail(data.get(pos..end).unwrap_or(&[]));
                }
            }
        } else {
            truncated = true;
            if !hit && (slen > GGUF_MAX_STR_BYTES || scan_budget > 0) {
                if slen <= GGUF_MAX_STR_BYTES { scan_budget = scan_budget.saturating_sub(end - pos); }
                hit = scan_malformed_gguf_tail(data.get(pos..end).unwrap_or(&[]));
            }
        }
        pos = end;
        idx = idx.saturating_add(1);
    }
    (out, pos, hit, truncated, false)
}

fn gguf_read_value_strings(data: &[u8], pos: usize, vtype: u32, depth: usize) -> (Vec<String>, usize, bool, bool, bool) {
    if depth > 4 || pos >= data.len() { return (Vec::new(), pos, false, false, true); }
    if vtype == 8 {
        let (s, nx, trunc) = gguf_read_str(data, pos);
        let failed = s.is_none();
        return (s.into_iter().collect(), nx, false, trunc, failed);
    }
    if let Some(sz) = gguf_scalar_size(vtype) {
        return (Vec::new(), pos.saturating_add(sz).min(data.len()), false, false, false);
    }
    if vtype != 9 || pos.saturating_add(12) > data.len() { return (Vec::new(), pos, false, false, true); }
    let elem_t = read_le_u32(data, pos).unwrap_or(u32::MAX);
    let alen = read_le_u64(data, pos + 4).unwrap_or(0);
    let mut cur = pos.saturating_add(12);
    if let Some(sz) = gguf_scalar_size(elem_t) {
        let skip = usize::try_from(alen).ok().and_then(|a| a.checked_mul(sz));
        return match skip.and_then(|s| cur.checked_add(s)).filter(|&e| e <= data.len()) {
            Some(end) => (Vec::new(), end, false, false, false),
            None => (Vec::new(), pos, false, false, true),
        };
    }
    if elem_t == 8 { return gguf_skip_str_array(data, cur, alen); }
    if alen > 4096 { return (Vec::new(), pos, false, true, true); }
    let (mut out, mut acc, mut hit, mut truncated) = (Vec::new(), 0usize, false, false);
    for idx in 0..alen {
        if cur >= data.len() { break; }
        let (sub, nx, sub_hit, sub_trunc, sub_fail) = gguf_read_value_strings(data, cur, elem_t, depth + 1);
        hit |= sub_hit;
        truncated |= sub_trunc;
        if sub_fail { return (out, pos, hit, truncated, true); }
        cur = nx;
        if idx < 256 && acc <= 262_144 {
            for item in sub {
                acc = acc.saturating_add(item.len());
                if acc <= 262_144 { out.push(item); }
            }
        }
    }
    (out, cur, hit, truncated, false)
}

fn extract_jinja_exprs(text: &str) -> Vec<&str> {
    let (mut exprs, mut pos) = (Vec::new(), 0usize);
    while pos < text.len() && exprs.len() < 128 {
        let rest = text.get(pos..).unwrap_or("");
        let i_val = rest.find("{{").map(|i| pos + i);
        let i_stmt = rest.find("{%").map(|i| pos + i);
        let (start, closer) = match (i_val, i_stmt) {
            (None, None) => break,
            (Some(v), None) => (v, "}}"),
            (None, Some(s)) => (s, "%}"),
            (Some(v), Some(s)) if v < s => (v, "}}"),
            (Some(_), Some(s)) => (s, "%}"),
        };
        let lim = start.saturating_add(16_384).min(text.len());
        let search = text.get(start + 2..lim).unwrap_or("");
        if let Some(rel) = search.find(closer) {
            let end = start + 2 + rel + 2;
            if let Some(e) = text.get(start..end) { exprs.push(e); }
            pos = end;
        } else {
            pos = start + 2;
        }
    }
    exprs
}

const SSTI_MARKERS: &[&str] = &[
    "__class__", "__mro__", "__subclasses__", "__globals__", "__builtins__", "__import__",
    "popen(", "attr(", "|map", "|select", "|attr", "dict|list",
];
const SSTI_GADGETS: &[&str] = &["cycler", "joiner", "namespace", "lipsum"];
const SSTI_FRAGS: &[&str] = &[
    "__cl", "ass__", "__sub", "__glob", "__imp", "__built",
    "ssalc", "lave", "cexe", "tropmi", "class", "mro", "globals", "builtins", "subclasses",
];
const STRONG_DUNDERS: &[&[u8]] = &[
    b"__class__", b"__mro__", b"__subclasses__", b"__globals__", b"__builtins__", b"__import__",
];

fn expr_has_ssti(expr: &str) -> bool {
    let norm = unescape_and_normalize_jinja(expr);
    let raw_low = expr.to_ascii_lowercase();
    if !(norm.contains("{{") || norm.contains("{%")) {
        return false;
    }
    let gadget_hit = SSTI_GADGETS.iter().any(|g| norm.contains(g));
    let has_obf_op = ["~", "+", "|format", "|join", "|replace", "[::-1]", "dict|list"]
        .iter()
        .any(|o| norm.contains(o) || raw_low.contains(o));
    let frag_hit = has_obf_op && SSTI_FRAGS.iter().any(|p| norm.contains(p) || raw_low.contains(p));
    SSTI_MARKERS.iter().any(|m| norm.contains(m) || raw_low.contains(m)) || gadget_hit || frag_hit
}

fn scan_malformed_gguf_chunk(capped: &[u8]) -> bool {
    if STRONG_DUNDERS.iter().any(|n| memchr::memmem::find(capped, n).is_some()) {
        return true;
    }
    let mut search = 0usize;
    while let Some(rel) = capped.get(search..).and_then(|s| memchr::memmem::find(s, b"{{")) {
        let start = search.saturating_add(rel);
        let end = start.saturating_add(4096).min(capped.len());
        let slice = capped.get(start..end).unwrap_or(&[]);
        if let Some(close) = memchr::memmem::find(slice, b"}}") {
            let expr = String::from_utf8_lossy(slice.get(..close + 2).unwrap_or(&[]));
            if expr_has_ssti(&expr) { return true; }
            search = start.saturating_add(close + 2);
        } else {
            search = start.saturating_add(2);
        }
    }
    false
}

fn scan_malformed_gguf_tail(tail: &[u8]) -> bool {
    let head = tail.get(..tail.len().min(2 * 1024 * 1024)).unwrap_or(tail);
    if scan_malformed_gguf_chunk(head) { return true; }
    if tail.len() > 2 * 1024 * 1024 {
        let tail_start = tail.len().saturating_sub(256 * 1024).max(2 * 1024 * 1024);
        return scan_malformed_gguf_chunk(tail.get(tail_start..).unwrap_or(&[]));
    }
    false
}

/// Validate GGUF binary framing (require u32 version in `1..=3` when tentatively sniffing).
pub(crate) fn is_gguf_header(data: &[u8], known_gguf: bool) -> bool {
    if data.len() < 24 || data.get(..4) != Some(b"GGUF") {
        return false;
    }
    known_gguf
        || (data.get(5..8) == Some(b"\x00\x00\x00")
            && data.get(4).is_some_and(|&v| (1..=3).contains(&v)))
}

/// Inspect GGUF v2/v3 header sanity and scan bounded KV string Jinja2 expressions for SSTI.
#[must_use]
pub fn scan_gguf_header(data: &[u8]) -> GgufScanResult {
    scan_gguf_header_mode(data, true)
}

/// Two-mode GGUF scanner suppressing `unexpected_version` on non-`.gguf` ASCII prose.
#[must_use]
pub fn scan_gguf_header_mode(data: &[u8], known_gguf: bool) -> GgufScanResult {
    let mut result = GgufScanResult::default();
    if !is_gguf_header(data, known_gguf) {
        return result;
    }
    let Some(version) = read_le_u32(data, 4) else { return result; };
    result.version = Some(version);
    if !matches!(version, 2 | 3) {
        if known_gguf || data.get(6..8) == Some(b"\x00\x00") {
            result.findings.push(MlArtifactFinding {
                code: "ml.gguf.unexpected_version",
                severity: 4.5,
                detail: "GGUF header reports an unsupported format version.".to_string(),
            });
        }
        return result;
    }
    let kv_count = read_le_u64(data, 16).unwrap_or(0);
    if let Some(tensors) = read_le_u64(data, 8) {
        if tensors > 1_000_000 || kv_count > 1_000_000 {
            result.findings.push(MlArtifactFinding {
                code: "ml.gguf.header_count_anomaly",
                severity: 6.5,
                detail: "GGUF header declares an abnormally large tensor or metadata count.".to_string(),
            });
        }
    }
    let mut pos = 24usize;
    let mut parsed_kvs = 0u64;
    let mut hit = false;
    let mut kv_truncated = false;
    if kv_count > GGUF_MAX_KV {
        kv_truncated = true;
    }
    for _ in 0..kv_count.min(GGUF_MAX_KV) {
        if pos >= data.len() || hit { break; }
        let (key_opt, nx, k_trunc) = gguf_read_str(data, pos);
        kv_truncated |= k_trunc;
        let Some(key) = key_opt else { break; };
        pos = nx;
        let Some(vtype) = read_le_u32(data, pos) else { break; };
        pos = pos.saturating_add(4);
        let (strs, nx_val, v_hit, v_trunc, v_fail) = gguf_read_value_strings(data, pos, vtype, 0);
        hit |= v_hit;
        kv_truncated |= v_trunc;
        pos = nx_val;
        if v_fail { break; }
        if !key.is_empty() && vtype <= 12 {
            parsed_kvs = parsed_kvs.saturating_add(1);
        }
        for sval in strs {
            if !sval.contains("{{") && !sval.contains("{%") { continue; }
            if extract_jinja_exprs(&sval).into_iter().any(expr_has_ssti) {
                hit = true;
                break;
            }
        }
    }
    if !hit && pos < data.len() {
        hit = scan_malformed_gguf_tail(data.get(pos..).unwrap_or(&[]));
    }
    if kv_truncated {
        result.truncated = true;
    }
    if hit {
        result.findings.push(MlArtifactFinding {
            code: "ml.gguf.jinja_ssti",
            severity: 8.5,
            detail: "GGUF metadata/chat template contains Jinja2 server-side template injection markers.".to_string(),
        });
    }
    result
}

/// Dispatch bounded ML artifact checks for primary buffers and extracted container views.
pub(crate) fn run_ml_artifact_checks(
    path: &Path,
    data: &[u8],
    total_file_size: Option<u64>,
    collector: &mut Vec<Signal>,
    coverage_gaps: &mut Vec<String>,
) -> Option<usize> {
    let mut st_trailing_start: Option<usize> = None;
    let ext = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    let is_zip = data.starts_with(b"PK\x03\x04");
    if let Some((code, sev, mitre, detail)) =
        crate::stage2::cross_file::audit_python_pth_hook(path.to_str().unwrap_or(""), data)
    {
        collector.push(Signal::new(code, sev, mitre, detail, "stage2"));
    }
    if is_zip {
        let (k_findings, k_gaps) = super::ml_keras_onnx::scan_keras_zip_with_gaps(data, &ext);
        for g in k_gaps {
            crate::push_unique_gap(coverage_gaps, g);
        }
        for f in k_findings {
            collector.push(Signal::new(f.code, f.severity, "T1059", f.detail, "stage3"));
        }
    }
    let (o_findings, o_gaps) = super::ml_keras_onnx::scan_onnx_bytes_with_gaps(data, &ext);
    for g in o_gaps {
        crate::push_unique_gap(coverage_gaps, g);
    }
    for f in o_findings {
        collector.push(Signal::new(f.code, f.severity, "T1083", f.detail, "stage3"));
    }
    if data.len() >= 4096 && super::infotheory::detect_entropy_camouflaged_loader(data) {
        collector.push(Signal::new(
            "obf.entropy_camouflaged_loader",
            7.8,
            "T1027",
            "Buffer combines entropy-camouflaged statistical distribution with dynamic loader/exec sink.",
            "stage4b",
        ));
    }
    let known_gguf = ext == "gguf";
    let is_gguf = known_gguf || is_gguf_header(data, false);
    let is_bin_pkl = data.len() >= 2 && data.first() == Some(&0x80) && data.get(1).is_some_and(|&v| v <= 5);
    let known_pickle = matches!(ext.as_str(), "pkl" | "pickle" | "ckp") || (matches!(ext.as_str(), "pt" | "ckpt") && is_bin_pkl);
    let is_pickle = !is_zip && (known_pickle || is_pickle_stream_head(data));
    let is_safetensors = ext == "safetensors"
        || (data.len() >= 24
            && data.get(8) == Some(&b'{')
            && read_le_u64(data, 0).is_some_and(|l| (16..=100 * 1024 * 1024).contains(&l))
            && data.get(8..data.len().min(4096)).is_some_and(|h| {
                memchr::memmem::find(h, b"\"data_offsets\"").is_some()
                    || memchr::memmem::find(h, b"\"__metadata__\"").is_some()
            }));
    let is_ml_container = matches!(ext.as_str(), "pt" | "pth" | "ckpt" | "bin");
    let pkl_res = if is_pickle {
        Some(scan_pickle_opcodes_mode(data, PICKLE_MAX_OPS, known_pickle))
    } else if is_zip {
        super::ml_artifacts::scan_pytorch_zip_pickle_inner(data, is_ml_container)
    } else {
        None
    };
    if let Some(res) = pkl_res {
        if res.truncated {
            crate::push_unique_gap(coverage_gaps, "ml.pickle.truncated_stream".to_string());
            collector.push(Signal::new(
                "ml.pickle.truncated_stream",
                6.5,
                "T1059",
                "Pickle opcode walk hit step limit or unreadable member before STOP.",
                "stage3",
            ));
        }
        for f in res.findings {
            collector.push(Signal::new(f.code, f.severity, "T1059", f.detail, "stage3"));
        }
    }
    if is_gguf {
        let gg = scan_gguf_header_mode(data, known_gguf);
        if gg.truncated {
            crate::push_unique_gap(coverage_gaps, "ml.gguf.kv_limit_exceeded".to_string());
        }
        for f in gg.findings {
            collector.push(Signal::new(f.code, f.severity, "T1059", f.detail, "stage3"));
        }
    }
    if is_safetensors {
        let st = scan_safetensors_header(data, 100 * 1024 * 1024, total_file_size);
        st_trailing_start = st.trailing_start;
        if st.truncated {
            crate::push_unique_gap(coverage_gaps, "ml.safetensors.truncated_header".to_string());
        }
        for f in st.findings {
            collector.push(Signal::new(f.code, f.severity, "T1203", f.detail, "stage3"));
        }
    }
    st_trailing_start
}

