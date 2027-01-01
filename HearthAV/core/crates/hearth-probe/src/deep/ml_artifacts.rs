// SPDX-License-Identifier: GPL-2.0-only
//! Bounded zero-execution static scanners for ML artifact formats:
//! Pickle strict safe-global allowlist VM, PyTorch ZIP CD `data.pkl`/magic extraction,
//! Safetensors header bounds/overlap checks, and GGUF obfuscated Jinja2 SSTI checks.

use std::collections::HashMap;
use std::io::Read;
use flate2::read::DeflateDecoder;

/// One static ML artifact security finding.
#[derive(Clone, Debug, PartialEq)]
pub struct MlArtifactFinding { pub code: &'static str, pub severity: f64, pub detail: String }
/// Output of [`scan_pickle_opcodes`] / [`scan_pytorch_zip_pickle`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PickleScanResult { pub steps_inspected: usize, pub truncated: bool, pub findings: Vec<MlArtifactFinding> }
/// Output of [`scan_safetensors_header`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SafetensorsScanResult { pub parsed_header: bool, pub findings: Vec<MlArtifactFinding> }
/// Output of [`scan_gguf_header`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GgufScanResult { pub version: Option<u32>, pub findings: Vec<MlArtifactFinding> }

fn read_line_end(data: &[u8], start: usize, max_len: usize) -> Option<usize> {
    (start..start.saturating_add(max_len).min(data.len())).find(|&i| data.get(i) == Some(&b'\n'))
}
fn read_le_u16(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from(data.get(off).copied()?) | (u16::from(data.get(off.saturating_add(1)).copied()?) << 8))
}
fn read_le_u32(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from(read_le_u16(data, off)?) | (u32::from(read_le_u16(data, off.saturating_add(2))?) << 16))
}
fn read_le_u64(data: &[u8], off: usize) -> Option<u64> {
    Some(u64::from(read_le_u32(data, off)?) | (u64::from(read_le_u32(data, off.saturating_add(4))?) << 32))
}

/// Exact strict safe-global allowlist for ML Pickle/PyTorch serialization.
#[must_use]
pub fn is_safe_pickle_global(module: &str, name: &str) -> bool {
    matches!(
        (module, name),
        ("torch._utils", "_rebuild_tensor" | "_rebuild_tensor_v2" | "_rebuild_tensor_v3"
            | "_rebuild_device_tensor_from_numpy" | "_rebuild_parameter" | "_rebuild_parameter_with_state"
            | "_rebuild_qtensor" | "_rebuild_sparse_tensor" | "_rebuild_sparse_csr_tensor"
            | "_rebuild_nested_tensor" | "_rebuild_from_type_v2")
            | ("torch", "FloatStorage" | "LongStorage" | "ByteStorage" | "HalfStorage" | "BFloat16Storage" | "IntStorage")
            | ("collections", "OrderedDict")
            | ("builtins", "set" | "frozenset" | "slice" | "complex" | "bytes" | "bytearray" | "range")
            | ("numpy.core.multiarray" | "numpy._core.multiarray", "_reconstruct")
            | ("numpy", "ndarray" | "dtype")
            | ("_codecs", "encode")
    )
}

fn is_safe_qual(qual: &str) -> bool {
    qual.rsplit_once('.').is_some_and(|(m, n)| is_safe_pickle_global(m, n))
}

#[derive(Clone, Debug)]
enum PklVal { Mark, Str(String), Global(bool), Other }

fn read_two_lines(data: &[u8], pos: usize) -> (String, usize) {
    let e1 = read_line_end(data, pos, 256).unwrap_or(data.len().min(pos + 256));
    let m = String::from_utf8_lossy(data.get(pos..e1).unwrap_or(&[])).trim().to_string();
    let nx = e1.saturating_add(1);
    let e2 = read_line_end(data, nx, 256).unwrap_or(data.len().min(nx + 256));
    let a = String::from_utf8_lossy(data.get(nx..e2).unwrap_or(&[])).trim().to_string();
    (format!("{m}.{a}"), e2.saturating_add(1))
}

fn pop_to_mark(st: &mut Vec<PklVal>) -> Vec<PklVal> {
    let mut items = Vec::new();
    while let Some(v) = st.pop() {
        if matches!(v, PklVal::Mark) { break; }
        items.push(v);
    }
    items.reverse();
    items
}

fn memo_put(memo: &mut HashMap<u32, PklVal>, idx: u32, val: Option<&PklVal>) {
    if let Some(v) = val {
        if memo.len() < 4096 || memo.contains_key(&idx) { memo.insert(idx, v.clone()); }
    }
}

fn push_bounded(st: &mut Vec<PklVal>, v: PklVal, unsafe_call: &mut bool) {
    if st.len() < 2048 { st.push(v); } else { *unsafe_call = true; }
}

fn note_global(qual: String, unsafe_names: &mut Vec<String>, unsafe_glob: &mut bool) -> bool {
    let safe = is_safe_qual(&qual);
    if !safe {
        *unsafe_glob = true;
        if unsafe_names.len() < 8 && !unsafe_names.contains(&qual) { unsafe_names.push(qual); }
    }
    safe
}

fn check_callee(callee: Option<PklVal>, unsafe_glob: bool) -> bool {
    match callee { Some(PklVal::Global(true)) => false, Some(PklVal::Global(false)) => true, _ => unsafe_glob }
}

fn unescape_hex_bytes(data: &[u8]) -> Vec<u8> {
    let (mut i, mut out) = (0usize, Vec::with_capacity(data.len()));
    while i < data.len() {
        if data[i] == b'\\' && data.get(i + 1) == Some(&b'x') {
            if let Some(v) = data.get(i + 2..i + 4).and_then(|s| std::str::from_utf8(s).ok()).and_then(|s| u8::from_str_radix(s, 16).ok()) {
                out.push(v); i += 4; continue;
            }
        }
        out.push(data[i]); i += 1;
    }
    out
}
fn has_sleepy_dunder(data: &[u8]) -> bool {
    const DUNDERS: &[&[u8]] = &[
        b"__setstate__", b"__reduce__", b"__reduce_ex__", b"__getattr__", b"__getattribute__",
        b"__setitem__", b"__setattr__", b"__dict__", b"__del__", b"__delattr__", b"__init_subclass__",
    ];
    let has_in = |b: &[u8]| DUNDERS.iter().any(|n| b.len() >= n.len() && b.windows(n.len()).any(|w| w == *n));
    has_in(data) || (data.windows(2).any(|w| w == b"\\x") && has_in(&unescape_hex_bytes(data)))
}

/// Bounded zero-execution walk over Python Pickle opcodes using an exact safe-global allowlist.
#[must_use]
pub fn scan_pickle_opcodes(data: &[u8], max_steps: usize) -> PickleScanResult {
    let mut result = PickleScanResult::default();
    if data.is_empty() || max_steps == 0 { return result; }
    let (mut pos, mut memo_next) = (0usize, 0u32);
    let (mut stack, mut memo, mut unsafe_names) = (Vec::new(), HashMap::new(), Vec::new());
    let (mut saw_ug, mut saw_uc, mut saw_build, mut saw_ext) = (false, false, false, false);
    while pos < data.len() {
        if result.steps_inspected >= max_steps { result.truncated = true; break; }
        let op = data.get(pos).copied().unwrap_or(0);
        pos = pos.saturating_add(1);
        result.steps_inspected = result.steps_inspected.saturating_add(1);
        match op {
            b'.' => break,
            0x80 => pos = pos.saturating_add(1),
            0x95 => pos = pos.saturating_add(8),
            b'(' => push_bounded(&mut stack, PklVal::Mark, &mut saw_uc),
            b'0' => { stack.pop(); }
            b'1' => { let _ = pop_to_mark(&mut stack); }
            b'2' => if let Some(t) = stack.last().cloned() { push_bounded(&mut stack, t, &mut saw_uc); },
            b')' | b']' | b'}' | 0x8F | 0x91 | b'N' | 0x88 | 0x89 => push_bounded(&mut stack, PklVal::Other, &mut saw_uc),
            b't' | b'l' | b'd' => { let _ = pop_to_mark(&mut stack); push_bounded(&mut stack, PklVal::Other, &mut saw_uc); }
            0x85..=0x87 => { for _ in 0..=(op - 0x85) { stack.pop(); } push_bounded(&mut stack, PklVal::Other, &mut saw_uc); }
            0x4B | 0x4D | 0x4A | 0x47 => {
                pos = pos.saturating_add(match op { 0x4B => 1, 0x4D => 2, 0x4A => 4, _ => 8 });
                push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
            }
            0x68 | 0x6A => {
                let idx = if op == 0x68 { u32::from(data.get(pos).copied().unwrap_or(0)) } else { read_le_u32(data, pos).unwrap_or(0) };
                pos = pos.saturating_add(if op == 0x68 { 1 } else { 4 });
                push_bounded(&mut stack, memo.get(&idx).cloned().unwrap_or(PklVal::Other), &mut saw_uc);
            }
            0x71 | 0x72 => {
                let idx = if op == 0x71 { u32::from(data.get(pos).copied().unwrap_or(0)) } else { read_le_u32(data, pos).unwrap_or(0) };
                pos = pos.saturating_add(if op == 0x71 { 1 } else { 4 });
                memo_put(&mut memo, idx, stack.last());
            }
            0x94 => { memo_put(&mut memo, memo_next, stack.last()); memo_next = memo_next.saturating_add(1); }
            b'c' => {
                let (qual, nx) = read_two_lines(data, pos);
                pos = nx;
                push_bounded(&mut stack, PklVal::Global(note_global(qual, &mut unsafe_names, &mut saw_ug)), &mut saw_uc);
            }
            0x93 => {
                let attr = match stack.pop() { Some(PklVal::Str(s)) => s, _ => String::new() };
                let mod_n = match stack.pop() { Some(PklVal::Str(s)) => s, _ => String::new() };
                let safe = if mod_n.is_empty() || attr.is_empty() { saw_ug = true; false } else { note_global(format!("{mod_n}.{attr}"), &mut unsafe_names, &mut saw_ug) };
                push_bounded(&mut stack, PklVal::Global(safe), &mut saw_uc);
            }
            b'i' => {
                let _ = pop_to_mark(&mut stack);
                let (qual, nx) = read_two_lines(data, pos);
                pos = nx;
                if !note_global(qual, &mut unsafe_names, &mut saw_ug) { saw_uc = true; }
                push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
            }
            b'o' => {
                let items = pop_to_mark(&mut stack);
                if check_callee(items.into_iter().next(), saw_ug) { saw_uc = true; }
                push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
            }
            0x82..=0x84 => {
                saw_ext = true;
                saw_ug = true;
                pos = pos.saturating_add(match op { 0x82 => 1, 0x83 => 2, _ => 4 });
                push_bounded(&mut stack, PklVal::Global(false), &mut saw_uc);
            }
            b'R' | 0x81 | 0x92 => {
                if op == 0x92 { stack.pop(); }
                stack.pop();
                if check_callee(stack.pop(), saw_ug) { saw_uc = true; }
                push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
            }
            b'b' => { saw_build = true; stack.pop(); }
            0x8C | b'U' => {
                let l = usize::from(data.get(pos).copied().unwrap_or(0));
                let s = String::from_utf8_lossy(data.get(pos + 1..pos.saturating_add(1 + l).min(data.len())).unwrap_or(&[])).into_owned();
                pos = pos.saturating_add(1 + l);
                push_bounded(&mut stack, PklVal::Str(s), &mut saw_uc);
            }
            0x43 | 0x8A => {
                let l = usize::from(data.get(pos).copied().unwrap_or(0));
                pos = pos.saturating_add(1 + l);
                push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
            }
            0x58 | 0x54 => {
                let l = read_le_u32(data, pos).unwrap_or(0) as usize;
                let s = String::from_utf8_lossy(data.get(pos + 4..pos.saturating_add(4 + l.min(4096)).min(data.len())).unwrap_or(&[])).into_owned();
                pos = pos.saturating_add(4 + l.min(data.len()));
                push_bounded(&mut stack, PklVal::Str(s), &mut saw_uc);
            }
            0x42 | 0x8B => {
                let l = read_le_u32(data, pos).unwrap_or(0) as usize;
                pos = pos.saturating_add(4 + l.min(data.len()));
                push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
            }
            0x8D => {
                let l = read_le_u64(data, pos).unwrap_or(0).min(data.len() as u64) as usize;
                let s = String::from_utf8_lossy(data.get(pos + 8..pos.saturating_add(8 + l.min(4096)).min(data.len())).unwrap_or(&[])).into_owned();
                pos = pos.saturating_add(8 + l);
                push_bounded(&mut stack, PklVal::Str(s), &mut saw_uc);
            }
            0x8E | 0x96 => {
                let l = read_le_u64(data, pos).unwrap_or(0).min(data.len() as u64) as usize;
                pos = pos.saturating_add(8 + l);
                push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
            }
            b'g' | b'p' | b'S' | b'V' | b'I' | b'F' | b'L' | b'P' => {
                let end = read_line_end(data, pos, data.len().saturating_sub(pos)).unwrap_or(data.len());
                let line = data.get(pos..end).unwrap_or(&[]);
                pos = end.saturating_add(1);
                if op == b'g' {
                    let v = std::str::from_utf8(line).ok().and_then(|s| s.trim().parse::<u32>().ok()).and_then(|i| memo.get(&i).cloned()).unwrap_or(PklVal::Other);
                    push_bounded(&mut stack, v, &mut saw_uc);
                } else if op == b'p' {
                    if let Ok(i) = std::str::from_utf8(line).unwrap_or("").trim().parse::<u32>() { memo_put(&mut memo, i, stack.last()); }
                } else if matches!(op, b'S' | b'V') {
                    push_bounded(&mut stack, PklVal::Str(String::from_utf8_lossy(line).trim().trim_matches(|c| c == '\'' || c == '"').to_string()), &mut saw_uc);
                } else {
                    push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
                }
            }
            _ => {}
        }
    }
    let (sleepy, mut findings) = (has_sleepy_dunder(data), Vec::new());
    if saw_uc {
        let names = if unsafe_names.is_empty() { "EXT/unknown".to_string() } else { unsafe_names.join(", ") };
        findings.push(MlArtifactFinding { code: "ml.pickle.unsafe_callable_exec", severity: 9.0, detail: format!("Pickle invokes non-allowlisted callable(s) [{names}].") });
    } else if saw_ug {
        findings.push(MlArtifactFinding { code: "ml.pickle.global_import", severity: 5.5, detail: format!("Pickle imports non-allowlisted callable(s): [{}].", unsafe_names.join(", ")) });
    }
    if saw_ext { findings.push(MlArtifactFinding { code: "ml.pickle.extension_registry", severity: 6.5, detail: "Pickle stream uses EXT1/EXT2/EXT4 registry opcodes.".to_string() }); }
    if saw_build && (sleepy || saw_ug || saw_uc) { findings.push(MlArtifactFinding { code: "ml.pickle.build_setstate_tamper", severity: 8.5, detail: "Pickle stream combines BUILD with non-allowlisted global or dunder hook.".to_string() }); }
    if saw_build && sleepy { findings.push(MlArtifactFinding { code: "ml.pickle.sleepy_attr_hook", severity: 8.0, detail: "Pickle stream combines BUILD with Sleepy-Pickle attribute hook names.".to_string() }); }
    result.findings = findings;
    result
}
fn decode_zip_member(raw: &[u8], method: u16, cap: usize) -> Option<Vec<u8>> {
    match method {
        0 => Some(raw.get(..raw.len().min(cap)).unwrap_or(raw).to_vec()),
        8 => { let mut buf = Vec::new(); DeflateDecoder::new(raw).take(cap as u64).read_to_end(&mut buf).ok().map(|_| buf) }
        _ => None,
    }
}

fn is_pickle_stream_head(buf: &[u8]) -> bool {
    if buf.len() >= 2 && buf.first() == Some(&0x80) && buf.get(1).is_some_and(|&v| (2..=5).contains(&v)) { return true; }
    // Protocol 0/1 global+call shape: c<mod>\n<name>\n...R
    let mut i = 0usize;
    while let Some(c) = buf.get(i).copied() {
        if matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b'(' | b']' | b'}' | b')') { i += 1; continue; }
        if c == b'c' {
            if let Some(e1) = read_line_end(buf, i + 1, 128) {
                if let Some(e2) = read_line_end(buf, e1 + 1, 128) {
                    let tail = buf.get(e2 + 1..).unwrap_or(&[]);
                    return tail.iter().any(|&b| matches!(b, b'R' | b'o' | b'('));
                }
            }
        }
        break;
    }
    false
}
fn find_valid_zip_eocd(data: &[u8]) -> Option<(usize, usize, usize, usize)> {
    let eocd_lo = data.len().saturating_sub(65_557);
    let tail = data.get(eocd_lo..)?;
    let mut end = tail.len();
    while let Some(rel) = tail.get(..end)?.windows(4).rposition(|w| w == b"PK\x05\x06") {
        let eocd = eocd_lo.saturating_add(rel);
        let (total, cd_sz, cd_off) = (usize::from(read_le_u16(data, eocd + 10).unwrap_or(0)).min(4096), read_le_u32(data, eocd + 12).unwrap_or(0) as usize, read_le_u32(data, eocd + 16).unwrap_or(0) as usize);
        if cd_off.checked_add(cd_sz).is_some_and(|cd_end| cd_off < cd_end && cd_end <= eocd) { return Some((eocd, total, cd_sz, cd_off)); }
        if rel == 0 { break; }
        end = rel;
    }
    None
}
/// Extract & scan pickle members from a (possibly prefixed) `.pt`/`.pth` ZIP via validated CD.
#[must_use]
pub fn scan_pytorch_zip_pickle(data: &[u8]) -> Option<PickleScanResult> {
    if data.len() < 22 { return None; }
    let pk0 = data.get(..data.len().min(65_536))?.windows(4).position(|w| w == b"PK\x03\x04")?;
    let (eocd, total, cd_sz, cd_off) = find_valid_zip_eocd(data)?;
    let delta = eocd.saturating_sub(cd_off.saturating_add(cd_sz));
    let (mut pos, cd_end, mut count, mut found_any) = (cd_off.saturating_add(delta), cd_off.saturating_add(cd_sz).saturating_add(delta).min(eocd), 0usize, false);
    let mut combined = PickleScanResult::default();
    while pos.saturating_add(46) <= cd_end && count < total && data.get(pos..pos + 4) == Some(b"PK\x01\x02") {
        count = count.saturating_add(1);
        let (method, comp_sz) = (read_le_u16(data, pos + 10).unwrap_or(0), read_le_u32(data, pos + 20).unwrap_or(0) as usize);
        let (name_len, extra_len, cmt_len) = (read_le_u16(data, pos + 28).unwrap_or(0) as usize, read_le_u16(data, pos + 30).unwrap_or(0) as usize, read_le_u16(data, pos + 32).unwrap_or(0) as usize);
        let lfh_raw = read_le_u32(data, pos + 42).unwrap_or(0) as usize;
        let name = std::str::from_utf8(data.get(pos + 46..pos.saturating_add(46 + name_len).min(cd_end)).unwrap_or(&[])).unwrap_or("").to_ascii_lowercase();
        let next_cd = pos.saturating_add(46 + name_len + extra_len + cmt_len);
        if next_cd <= pos { break; }
        pos = next_cd;
        let lfh_off = if delta > 0 { lfh_raw.saturating_add(delta) } else if data.get(lfh_raw..lfh_raw.saturating_add(4)) == Some(b"PK\x03\x04") { lfh_raw } else { lfh_raw.saturating_add(pk0) };
        if data.get(lfh_off..lfh_off.saturating_add(4)) != Some(b"PK\x03\x04") { continue; }
        let b_start = lfh_off.saturating_add(30 + read_le_u16(data, lfh_off + 26).unwrap_or(0) as usize + read_le_u16(data, lfh_off + 28).unwrap_or(0) as usize);
        let raw = data.get(b_start..b_start.saturating_add(comp_sz).min(data.len())).unwrap_or(&[]);
        let is_pkl = name == "data.pkl" || name.ends_with("/data.pkl") || name.ends_with(".pkl") || name.ends_with(".pickle");
        let pkl_opt = if is_pkl || decode_zip_member(raw, method, 256).is_some_and(|h| is_pickle_stream_head(&h)) { decode_zip_member(raw, method, 1024 * 1024) } else { None };
        if let Some(pkl) = pkl_opt {
            found_any = true;
            let res = scan_pickle_opcodes(&pkl, 16_384);
            combined.steps_inspected = combined.steps_inspected.saturating_add(res.steps_inspected);
            combined.truncated |= res.truncated;
            for f in res.findings { if !combined.findings.iter().any(|e| e.code == f.code) { combined.findings.push(f); } }
        }
    }
    found_any.then_some(combined)
}

fn unescape_once_jinja(text: &str) -> String {
    let (bytes, mut i, mut out) = (text.as_bytes(), 0usize, String::with_capacity(text.len()));
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let parsed = match bytes[i + 1] {
                b'x' => text.get(i + 2..i + 4).and_then(|s| u32::from_str_radix(s, 16).ok()).map(|v| (v, 4)),
                b'u' => text.get(i + 2..i + 6).and_then(|s| u32::from_str_radix(s, 16).ok()).map(|v| (v, 6)),
                b'U' => text.get(i + 2..i + 10).and_then(|s| u32::from_str_radix(s, 16).ok()).map(|v| (v, 10)),
                b'0'..=b'7' => {
                    let end = (i + 2..i.saturating_add(4).min(bytes.len())).take_while(|&k| bytes.get(k).is_some_and(|c| (b'0'..=b'7').contains(c))).last().map_or(i + 2, |k| k + 1);
                    text.get(i + 1..end).and_then(|s| u32::from_str_radix(s, 8).ok()).map(|v| (v, end - i))
                }
                _ => None,
            };
            if let Some((cp, step)) = parsed { if let Some(ch) = char::from_u32(cp) { out.push(ch); i += step; continue; } }
        }
        let ch = text.get(i..).and_then(|s| s.chars().next()).unwrap_or('\0');
        out.push(if ('\u{FF01}'..='\u{FF5E}').contains(&ch) { char::from_u32(u32::from(ch) - 0xFEE0).unwrap_or(ch) } else { ch });
        i += ch.len_utf8();
    }
    out
}
fn unescape_and_normalize_jinja(text: &str) -> String {
    let mut cur = unescape_once_jinja(text);
    if cur.contains('\\') { cur = unescape_once_jinja(&cur); }
    let (ub, mut j, mut out) = (cur.as_bytes(), 0usize, String::with_capacity(cur.len()));
    while j < ub.len() {
        let b = ub[j];
        if b == b'\'' || b == b'"' {
            let mut k = j + 1;
            while ub.get(k).is_some_and(|&c| matches!(c, b' ' | b'\t' | b'\r' | b'\n')) { k += 1; }
            if ub.get(k).is_some_and(|&c| c == b'~' || c == b'+') {
                k += 1;
                while ub.get(k).is_some_and(|&c| matches!(c, b' ' | b'\t' | b'\r' | b'\n')) { k += 1; }
                if ub.get(k).copied() == Some(b) { j = k + 1; continue; }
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

/// Validate a Safetensors header's `uint64` length and `data_offsets` bounds/overlaps.
#[must_use]
pub fn scan_safetensors_header(data: &[u8], max_header_bytes: u64, total_file_size: Option<u64>) -> SafetensorsScanResult {
    let mut result = SafetensorsScanResult::default();
    let Some(header_len) = read_le_u64(data, 0) else { return result; };
    if header_len == 0 || header_len > max_header_bytes {
        if header_len > max_header_bytes {
            result.findings.push(MlArtifactFinding { code: "ml.safetensors.span_oob", severity: 7.5, detail: "Safetensors header length exceeds safety bound.".to_string() });
        }
        return result;
    }
    let header_end = 8usize.saturating_add(header_len as usize);
    let Some(hdr) = data.get(8..header_end).filter(|h| h.first() == Some(&b'{')) else { return result; };
    result.parsed_header = true;
    let payload_len = total_file_size.unwrap_or(data.len() as u64).max(data.len() as u64).saturating_sub(header_end as u64);
    let (marker, mut spans, mut oob_seen, mut entries, mut search) = (b"\"data_offsets\"", Vec::new(), 0usize, 0usize, 0usize);
    let push_oob = |r: &mut SafetensorsScanResult, oob: &mut usize| {
        *oob = oob.saturating_add(1);
        if r.findings.len() < 64 {
            r.findings.push(MlArtifactFinding { code: "ml.safetensors.span_oob", severity: 7.5, detail: "Safetensors tensor span is negative, inverted, or extends beyond file bounds.".to_string() });
        }
    };
    while let Some(rel) = hdr.get(search..).and_then(|s| s.windows(marker.len()).position(|w| w == marker)) {
        let mut c = search.saturating_add(rel).saturating_add(marker.len());
        while let Some(b) = hdr.get(c).copied() { c = c.saturating_add(1); if b == b'[' || b == b'}' { break; } }
        let mut ws = c;
        while hdr.get(ws).copied().is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r')) { ws = ws.saturating_add(1); }
        if hdr.get(ws) == Some(&b'-') { push_oob(&mut result, &mut oob_seen); }
        else if let Some((s, next)) = parse_u64_ascii(hdr, ws) {
            let mut c2 = next;
            while hdr.get(c2).copied().is_some_and(|b| matches!(b, b' ' | b'\t' | b',')) { c2 = c2.saturating_add(1); }
            if hdr.get(c2) == Some(&b'-') { push_oob(&mut result, &mut oob_seen); }
            else if let Some((e, _)) = parse_u64_ascii(hdr, c2) {
                entries = entries.saturating_add(1);
                if e < s || e > payload_len { push_oob(&mut result, &mut oob_seen); } else { spans.push((s, e)); }
            }
        }
        search = c.saturating_add(1);
        if search >= hdr.len() || spans.len() >= 16_384 || entries >= 16_384 || oob_seen >= 64 { break; }
    }
    spans.sort_unstable();
    let max_end = spans.iter().map(|&(_, e)| e).max().unwrap_or(0);
    for pair in spans.windows(2) {
        if let [prev, cur] = pair {
            if cur.0 < prev.1 && result.findings.len() < 64 {
                result.findings.push(MlArtifactFinding { code: "ml.safetensors.span_overlap", severity: 7.0, detail: "Safetensors header declares overlapping tensor byte ranges.".to_string() });
                break;
            }
        }
    }
    if let Some(trailing) = usize::try_from(max_end).ok().and_then(|m| header_end.checked_add(m)).and_then(|o| data.get(o..)) {
        let t = trailing.iter().position(|&b| b != 0).and_then(|i| trailing.get(i..)).unwrap_or(&[]);
        if !t.is_empty() && (is_pickle_stream_head(t) || t.starts_with(b"PK\x03\x04") || t.starts_with(b"\x7fELF")) {
            result.findings.push(MlArtifactFinding { code: "ml.safetensors.trailing_payload", severity: 8.0, detail: "Safetensors file carries embedded pickle/archive/ELF payload past declared tensor data.".to_string() });
        }
    }
    result
}

fn parse_u64_ascii(bytes: &[u8], start: usize) -> Option<(u64, usize)> {
    let mut pos = start;
    while bytes.get(pos).copied().is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r')) { pos = pos.saturating_add(1); }
    let (mut val, mut digits) = (0u64, 0usize);
    while let Some(b) = bytes.get(pos).copied().filter(u8::is_ascii_digit) {
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        pos = pos.saturating_add(1);
        digits = digits.saturating_add(1);
    }
    (digits > 0).then_some((val, pos))
}

/// Inspect GGUF v2/v3 header sanity and scan full metadata buffer for obfuscated Jinja2 SSTI.
#[must_use]
pub fn scan_gguf_header(data: &[u8]) -> GgufScanResult {
    let mut result = GgufScanResult::default();
    if data.get(..4) != Some(b"GGUF") { return result; }
    let Some(version) = read_le_u32(data, 4) else { return result; };
    result.version = Some(version);
    if !matches!(version, 2 | 3) {
        result.findings.push(MlArtifactFinding { code: "ml.gguf.unexpected_version", severity: 4.5, detail: "GGUF header reports an unsupported format version.".to_string() });
    }
    if let (Some(tensors), Some(kv_count)) = (read_le_u64(data, 8), read_le_u64(data, 16)) {
        if tensors > 1_000_000 || kv_count > 1_000_000 {
            result.findings.push(MlArtifactFinding { code: "ml.gguf.header_count_anomaly", severity: 6.5, detail: "GGUF header declares an abnormally large tensor or metadata count.".to_string() });
        }
    }
    const SSTI_MARKERS: &[&str] = &[
        "__class__", "__mro__", "__subclasses__", "__globals__", "__builtins__", "__import__",
        "popen(", "attr(", "|map", "|select", "|attr", "dict|list",
    ];
    const GADGETS: &[&str] = &["cycler", "joiner", "namespace", "lipsum"];
    const FRAGS: &[&str] = &[
        "__cl", "ass__", "__sub", "__glob", "__imp", "__built",
        "ssalc", "lave", "cexe", "tropmi", "class", "mro", "globals", "builtins", "subclasses",
    ];
    let text = String::from_utf8_lossy(data);
    let norm = unescape_and_normalize_jinja(&text);
    let raw_low = text.to_ascii_lowercase();
    let in_tmpl = norm.contains("{{") || norm.contains("{%");
    let gadget_hit = GADGETS.iter().any(|g| {
        (in_tmpl && norm.contains(g))
            || [".__init__", ".__globals__", "|attr"].iter().any(|s| norm.contains(&format!("{g}{s}")))
    });
    let has_obf_op = ["~", "+", "|format", "|join", "|replace", "[::-1]", "dict|list"].iter().any(|o| norm.contains(o) || raw_low.contains(o));
    let frag_hit = has_obf_op && FRAGS.iter().any(|p| norm.contains(p) || raw_low.contains(p));
    if SSTI_MARKERS.iter().any(|m| norm.contains(m) || raw_low.contains(m)) || gadget_hit || frag_hit {
        result.findings.push(MlArtifactFinding { code: "ml.gguf.jinja_ssti", severity: 8.5, detail: "GGUF metadata/chat template contains Jinja2 server-side template injection markers.".to_string() });
    }
    result
}
