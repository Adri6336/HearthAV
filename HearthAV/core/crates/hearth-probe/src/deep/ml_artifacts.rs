// SPDX-License-Identifier: GPL-2.0-only
//! Bounded zero-execution static scanners for ML artifact formats:
//! Pickle strict safe-global allowlist VM, PyTorch ZIP CD `data.pkl`/magic extraction,
//! Safetensors header bounds/overlap checks, and GGUF obfuscated Jinja2 SSTI checks.

use std::collections::HashMap;
use std::io::Read;
use flate2::read::DeflateDecoder;

pub use super::ml_gguf::scan_gguf_header;
pub(crate) use super::ml_gguf::run_ml_artifact_checks;
pub(super) use super::ml_keras_onnx::is_pickle_stream_head;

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
pub(super) fn read_le_u32(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from(read_le_u16(data, off)?) | (u32::from(read_le_u16(data, off.saturating_add(2))?) << 16))
}
pub(super) fn read_le_u64(data: &[u8], off: usize) -> Option<u64> {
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

fn read_two_lines(data: &[u8], pos: usize) -> Option<(String, usize)> {
    let e1 = read_line_end(data, pos, 256)?;
    let m = String::from_utf8_lossy(data.get(pos..e1)?).trim().to_string();
    let nx = e1.saturating_add(1);
    let e2 = read_line_end(data, nx, 256)?;
    let a = String::from_utf8_lossy(data.get(nx..e2)?).trim().to_string();
    Some((format!("{m}.{a}"), e2.saturating_add(1)))
}

fn pop_to_mark(st: &mut Vec<PklVal>, mark_depth: &mut usize) -> Vec<PklVal> {
    let mut items = Vec::new();
    while let Some(v) = st.pop() {
        if matches!(v, PklVal::Mark) {
            *mark_depth = mark_depth.saturating_sub(1);
            break;
        }
        items.push(v);
    }
    items.reverse();
    items
}

fn memo_put(memo: &mut HashMap<u32, PklVal>, idx: u32, val: Option<&PklVal>, memo_overflow: &mut bool) {
    if let Some(v) = val {
        if memo.len() < 4096 || memo.contains_key(&idx) {
            memo.insert(idx, v.clone());
        } else {
            *memo_overflow = true;
        }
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
    scan_pickle_opcodes_mode(data, max_steps, true)
}

/// Two-mode Pickle walker: strict fail-closed when `known_pickle` is true; suppresses
/// uncorroborated malformed/unknown-opcode findings when tentatively sniffing unknown bytes.
#[must_use]
pub fn scan_pickle_opcodes_mode(data: &[u8], max_steps: usize, known_pickle: bool) -> PickleScanResult {
    let mut result = PickleScanResult::default();
    if data.is_empty() || max_steps == 0 { return result; }
    let (mut pos, mut mark_depth, mut saw_stop) = (0usize, 0usize, false);
    let (mut stack, mut memo, mut unsafe_names) = (Vec::new(), HashMap::new(), Vec::new());
    let (mut saw_ug, mut saw_uc, mut saw_build, mut saw_ext) = (false, false, false, false);
    let (mut memo_overflow, mut saw_unknown_op, mut saw_persid) = (false, false, false);
    while pos < data.len() {
        if result.steps_inspected >= max_steps { result.truncated = true; break; }
        let op = data.get(pos).copied().unwrap_or(0);
        pos = pos.saturating_add(1);
        result.steps_inspected = result.steps_inspected.saturating_add(1);
        match op {
            b'.' => { saw_stop = true; break; }
            0x80 => if data.get(pos).is_some_and(|&v| v <= 5) { pos = pos.saturating_add(1); } else { saw_unknown_op = true; break; },
            0x95 => if pos.saturating_add(8) <= data.len() { pos = pos.saturating_add(8); } else { saw_unknown_op = true; break; },
            b'(' => { mark_depth = mark_depth.saturating_add(1); push_bounded(&mut stack, PklVal::Mark, &mut saw_uc); }
            b'0' => { stack.pop(); }
            b'1' | 0x90 | b'e' | b'u' => { let _ = pop_to_mark(&mut stack, &mut mark_depth); }
            b'a' => { stack.pop(); }
            b's' => { stack.pop(); stack.pop(); }
            b'2' => if let Some(t) = stack.last().cloned() { push_bounded(&mut stack, t, &mut saw_uc); },
            0x98 => {}
            b')' | b']' | b'}' | 0x8F | 0x97 | b'N' | 0x88 | 0x89 => push_bounded(&mut stack, PklVal::Other, &mut saw_uc),
            0x91 | b't' | b'l' | b'd' => { let _ = pop_to_mark(&mut stack, &mut mark_depth); push_bounded(&mut stack, PklVal::Other, &mut saw_uc); }
            0x51 => { stack.pop(); saw_persid = true; saw_ug = true; saw_uc = true; push_bounded(&mut stack, PklVal::Other, &mut saw_uc); }
            0x85..=0x87 => { for _ in 0..=(op - 0x85) { stack.pop(); } push_bounded(&mut stack, PklVal::Other, &mut saw_uc); }
            0x4B | 0x4D | 0x4A | 0x47 => {
                let sz = match op { 0x4B => 1, 0x4D => 2, 0x4A => 4, _ => 8 };
                if pos.saturating_add(sz) > data.len() { saw_unknown_op = true; break; }
                pos = pos.saturating_add(sz);
                push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
            }
            0x68 | 0x6A => {
                let sz = if op == 0x68 { 1 } else { 4 };
                if pos.saturating_add(sz) > data.len() { saw_unknown_op = true; break; }
                let idx = if op == 0x68 { u32::from(data.get(pos).copied().unwrap_or(0)) } else { read_le_u32(data, pos).unwrap_or(0) };
                pos = pos.saturating_add(sz);
                push_bounded(&mut stack, memo.get(&idx).cloned().unwrap_or(PklVal::Other), &mut saw_uc);
            }
            0x71 | 0x72 => {
                let sz = if op == 0x71 { 1 } else { 4 };
                if pos.saturating_add(sz) > data.len() { saw_unknown_op = true; break; }
                let idx = if op == 0x71 { u32::from(data.get(pos).copied().unwrap_or(0)) } else { read_le_u32(data, pos).unwrap_or(0) };
                pos = pos.saturating_add(sz);
                memo_put(&mut memo, idx, stack.last(), &mut memo_overflow);
            }
            0x94 => { let idx = memo.len() as u32; memo_put(&mut memo, idx, stack.last(), &mut memo_overflow); }
            b'c' => {
                let Some((qual, nx)) = read_two_lines(data, pos) else { saw_unknown_op = true; break; };
                pos = nx;
                push_bounded(&mut stack, PklVal::Global(note_global(qual, &mut unsafe_names, &mut saw_ug)), &mut saw_uc);
            }
            0x93 => {
                if stack.len() < 2 { saw_unknown_op = true; break; }
                let attr = match stack.pop() { Some(PklVal::Str(s)) => s, _ => String::new() };
                let mod_n = match stack.pop() { Some(PklVal::Str(s)) => s, _ => String::new() };
                let safe = if mod_n.is_empty() || attr.is_empty() { saw_ug = true; false } else { note_global(format!("{mod_n}.{attr}"), &mut unsafe_names, &mut saw_ug) };
                push_bounded(&mut stack, PklVal::Global(safe), &mut saw_uc);
            }
            b'i' => {
                if mark_depth == 0 { saw_unknown_op = true; break; }
                let _ = pop_to_mark(&mut stack, &mut mark_depth);
                let Some((qual, nx)) = read_two_lines(data, pos) else { saw_unknown_op = true; break; };
                pos = nx;
                if !note_global(qual, &mut unsafe_names, &mut saw_ug) { saw_uc = true; }
                push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
            }
            b'o' => {
                if mark_depth == 0 { saw_unknown_op = true; break; }
                let items = pop_to_mark(&mut stack, &mut mark_depth);
                if check_callee(items.into_iter().next(), saw_ug) { saw_uc = true; }
                push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
            }
            0x82..=0x84 => {
                let sz = match op { 0x82 => 1, 0x83 => 2, _ => 4 };
                if pos.saturating_add(sz) > data.len() { saw_unknown_op = true; break; }
                saw_ext = true; saw_ug = true; pos = pos.saturating_add(sz);
                push_bounded(&mut stack, PklVal::Global(false), &mut saw_uc);
            }
            b'R' | 0x81 | 0x92 => {
                if stack.len() < (if op == 0x92 { 3 } else { 2 }) { saw_unknown_op = true; break; }
                if op == 0x92 { stack.pop(); }
                stack.pop();
                if check_callee(stack.pop(), saw_ug) { saw_uc = true; }
                push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
            }
            b'b' => { if stack.len() < 2 { saw_unknown_op = true; break; } saw_build = true; stack.pop(); }
            0x8C | b'U' => {
                let Some(l) = data.get(pos).map(|&b| usize::from(b)) else { saw_unknown_op = true; break; };
                let Some(end) = pos.checked_add(1 + l).filter(|&e| e <= data.len()) else { saw_unknown_op = true; break; };
                let s = String::from_utf8_lossy(data.get(pos + 1..end).unwrap_or(&[])).into_owned();
                pos = end;
                push_bounded(&mut stack, PklVal::Str(s), &mut saw_uc);
            }
            0x43 | 0x8A => {
                let Some(l) = data.get(pos).map(|&b| usize::from(b)) else { saw_unknown_op = true; break; };
                let Some(end) = pos.checked_add(1 + l).filter(|&e| e <= data.len()) else { saw_unknown_op = true; break; };
                pos = end;
                push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
            }
            0x58 | 0x54 => {
                let Some(l) = read_le_u32(data, pos).map(|v| v as usize) else { saw_unknown_op = true; break; };
                let Some(end) = pos.checked_add(4).and_then(|p| p.checked_add(l)).filter(|&e| e <= data.len()) else { saw_unknown_op = true; break; };
                let s = String::from_utf8_lossy(data.get(pos + 4..pos.saturating_add(4 + l.min(4096)).min(end)).unwrap_or(&[])).into_owned();
                pos = end;
                push_bounded(&mut stack, PklVal::Str(s), &mut saw_uc);
            }
            0x42 | 0x8B => {
                let Some(l) = read_le_u32(data, pos).map(|v| v as usize) else { saw_unknown_op = true; break; };
                let Some(end) = pos.checked_add(4).and_then(|p| p.checked_add(l)).filter(|&e| e <= data.len()) else { saw_unknown_op = true; break; };
                pos = end;
                push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
            }
            0x8D | 0x8E | 0x96 => {
                let Some(l) = read_le_u64(data, pos).and_then(|v| usize::try_from(v).ok()) else { saw_unknown_op = true; break; };
                let Some(end) = pos.checked_add(8).and_then(|p| p.checked_add(l)).filter(|&e| e <= data.len()) else { saw_unknown_op = true; break; };
                let v = if op == 0x8D { PklVal::Str(String::from_utf8_lossy(data.get(pos + 8..pos.saturating_add(8 + l.min(4096)).min(end)).unwrap_or(&[])).into_owned()) } else { PklVal::Other };
                pos = end;
                push_bounded(&mut stack, v, &mut saw_uc);
            }
            b'g' | b'p' | b'S' | b'V' | b'I' | b'F' | b'L' | b'P' => {
                let Some(end) = read_line_end(data, pos, data.len().saturating_sub(pos)) else { saw_unknown_op = true; break; };
                let line = data.get(pos..end).unwrap_or(&[]);
                pos = end.saturating_add(1);
                if op == b'g' {
                    let v = std::str::from_utf8(line).ok().and_then(|s| s.trim().parse::<u32>().ok()).and_then(|i| memo.get(&i).cloned()).unwrap_or(PklVal::Other);
                    push_bounded(&mut stack, v, &mut saw_uc);
                } else if op == b'p' {
                    if let Ok(i) = std::str::from_utf8(line).unwrap_or("").trim().parse::<u32>() { memo_put(&mut memo, i, stack.last(), &mut memo_overflow); }
                } else if op == b'P' {
                    saw_persid = true; saw_ug = true; saw_uc = true;
                    push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
                } else if matches!(op, b'S' | b'V') {
                    push_bounded(&mut stack, PklVal::Str(String::from_utf8_lossy(line).trim().trim_matches(|c| c == '\'' || c == '"').to_string()), &mut saw_uc);
                } else {
                    push_bounded(&mut stack, PklVal::Other, &mut saw_uc);
                }
            }
            _ => { saw_unknown_op = true; break; }
        }
    }
    if !saw_stop && !result.truncated { saw_unknown_op = true; }
    let sleepy = has_sleepy_dunder(data);
    let confirmed = saw_uc || saw_persid || (saw_build && (sleepy || saw_ug));
    if saw_unknown_op && !known_pickle && !confirmed { return PickleScanResult::default(); }
    let mut findings = Vec::new();
    if saw_uc {
        let names = if unsafe_names.is_empty() { "EXT/unknown".to_string() } else { unsafe_names.join(", ") };
        findings.push(MlArtifactFinding { code: "ml.pickle.unsafe_callable_exec", severity: 9.0, detail: format!("Pickle invokes non-allowlisted callable(s) [{names}].") });
    } else if saw_ug {
        findings.push(MlArtifactFinding { code: "ml.pickle.global_import", severity: 5.5, detail: format!("Pickle imports non-allowlisted callable(s): [{}].", unsafe_names.join(", ")) });
    }
    if saw_persid { findings.push(MlArtifactFinding { code: "ml.pickle.persid_load", severity: 7.5, detail: "Pickle stream invokes persistent_load (PERSID/BINPERSID).".to_string() }); }
    if saw_ext { findings.push(MlArtifactFinding { code: "ml.pickle.extension_registry", severity: 6.5, detail: "Pickle stream uses EXT1/EXT2/EXT4 registry opcodes.".to_string() }); }
    if memo_overflow { findings.push(MlArtifactFinding { code: "ml.pickle.memo_limit_exceeded", severity: 6.5, detail: "Pickle stream exceeded memo table capacity (fail-closed).".to_string() }); }
    if saw_unknown_op && known_pickle { findings.push(MlArtifactFinding { code: "ml.pickle.unknown_opcode", severity: 6.0, detail: "Pickle stream contains unknown or unsupported opcode before STOP.".to_string() }); }
    if saw_build && (sleepy || saw_ug || saw_uc) { findings.push(MlArtifactFinding { code: "ml.pickle.build_setstate_tamper", severity: 8.5, detail: "Pickle stream combines BUILD with non-allowlisted global or dunder hook.".to_string() }); }
    if saw_build && sleepy { findings.push(MlArtifactFinding { code: "ml.pickle.sleepy_attr_hook", severity: 8.0, detail: "Pickle stream combines BUILD with Sleepy-Pickle attribute hook names.".to_string() }); }
    result.findings = findings;
    result
}
pub(super) fn decode_zip_member(raw: &[u8], method: u16, cap: usize) -> Option<Vec<u8>> {
    match method {
        0 => Some(raw.get(..raw.len().min(cap)).unwrap_or(raw).to_vec()),
        8 => { let mut buf = Vec::new(); DeflateDecoder::new(raw).take(cap as u64).read_to_end(&mut buf).ok().map(|_| buf) }
        12 => crate::codecs::decode_bz2_bounded(raw, cap).0,
        14 => crate::codecs::decode_zip_method14_lzma(raw, None, cap).0,
        93 => crate::codecs::decode_zstd_bounded(raw, cap).0,
        _ => None,
    }
}

pub(super) fn find_valid_zip_eocd(data: &[u8]) -> Option<(usize, usize, usize, usize)> {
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
    scan_pytorch_zip_pickle_inner(data, true)
}

pub(crate) fn scan_pytorch_zip_pickle_inner(data: &[u8], is_ml_container: bool) -> Option<PickleScanResult> {
    if data.len() < 22 { return None; }
    let pk0 = data.get(..data.len().min(65_536))?.windows(4).position(|w| w == b"PK\x03\x04")?;
    let (eocd, total, cd_sz, cd_off) = find_valid_zip_eocd(data)?;
    let delta = eocd.saturating_sub(cd_off.saturating_add(cd_sz));
    let (mut pos, cd_end, mut count, mut found_any) = (cd_off.saturating_add(delta), cd_off.saturating_add(cd_sz).saturating_add(delta).min(eocd), 0usize, false);
    let mut combined = PickleScanResult::default();
    while pos.saturating_add(46) <= cd_end && count < total && data.get(pos..pos + 4) == Some(b"PK\x01\x02") {
        count = count.saturating_add(1);
        let flags = read_le_u16(data, pos + 8).unwrap_or(0);
        let (method, comp_sz) = (read_le_u16(data, pos + 10).unwrap_or(0), read_le_u32(data, pos + 20).unwrap_or(0) as usize);
        let (name_len, extra_len, cmt_len) = (read_le_u16(data, pos + 28).unwrap_or(0) as usize, read_le_u16(data, pos + 30).unwrap_or(0) as usize, read_le_u16(data, pos + 32).unwrap_or(0) as usize);
        let lfh_raw = read_le_u32(data, pos + 42).unwrap_or(0) as usize;
        let name = std::str::from_utf8(data.get(pos + 46..pos.saturating_add(46 + name_len).min(cd_end)).unwrap_or(&[])).unwrap_or("").to_ascii_lowercase();
        let next_cd = pos.saturating_add(46 + name_len + extra_len + cmt_len);
        if next_cd <= pos { break; }
        pos = next_cd;
        let lfh_off = if delta > 0 { lfh_raw.saturating_add(delta) } else if data.get(lfh_raw..lfh_raw.saturating_add(4)) == Some(b"PK\x03\x04") { lfh_raw } else { lfh_raw.saturating_add(pk0) };
        if data.get(lfh_off..lfh_off.saturating_add(4)) != Some(b"PK\x03\x04") { continue; }
        let is_pkl = name == "data.pkl" || name.ends_with("/data.pkl") || name.ends_with(".pkl") || name.ends_with(".pickle");
        if (flags & 0x1) != 0 {
            if is_ml_container || is_pkl {
                found_any = true;
                if !combined.findings.iter().any(|e| e.code == "ml.pickle.unreadable_member") {
                    combined.findings.push(MlArtifactFinding { code: "ml.pickle.unreadable_member", severity: 6.5, detail: "PyTorch ZIP contains encrypted member.".to_string() });
                }
            }
            continue;
        }
        let b_start = lfh_off.saturating_add(30 + read_le_u16(data, lfh_off + 26).unwrap_or(0) as usize + read_le_u16(data, lfh_off + 28).unwrap_or(0) as usize);
        let raw = data.get(b_start..b_start.saturating_add(comp_sz).min(data.len())).unwrap_or(&[]);
        let pkl_opt = if is_pkl || decode_zip_member(raw, method, 256).is_some_and(|h| is_pickle_stream_head(&h)) {
            decode_zip_member(raw, method, 1024 * 1024)
        } else {
            None
        };
        if is_pkl && pkl_opt.is_none() {
            found_any = true;
            combined.truncated = true;
            if !combined.findings.iter().any(|e| e.code == "ml.pickle.unreadable_member") {
                combined.findings.push(MlArtifactFinding { code: "ml.pickle.unreadable_member", severity: 6.5, detail: format!("PyTorch ZIP pickle member uses unsupported or unreadable compression method {method}.") });
            }
        }
        if let Some(pkl) = pkl_opt {
            found_any = true;
            let res = scan_pickle_opcodes_mode(&pkl, 16_384, is_pkl);
            combined.steps_inspected = combined.steps_inspected.saturating_add(res.steps_inspected);
            combined.truncated |= res.truncated;
            for f in res.findings { if !combined.findings.iter().any(|e| e.code == f.code) { combined.findings.push(f); } }
        }
    }
    found_any.then_some(combined)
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
    let effective_len = total_file_size.unwrap_or(data.len() as u64).max(data.len() as u64);
    let Some(header_end_u64) = 8u64.checked_add(header_len) else {
        result.findings.push(MlArtifactFinding { code: "ml.safetensors.span_oob", severity: 7.5, detail: "Safetensors header length overflows bounds.".to_string() });
        return result;
    };
    if header_end_u64 > effective_len {
        result.findings.push(MlArtifactFinding { code: "ml.safetensors.span_oob", severity: 7.5, detail: "Safetensors header length exceeds file bounds.".to_string() });
        return result;
    }
    let Ok(header_end) = usize::try_from(header_end_u64) else { return result; };
    let Some(hdr) = data.get(8..header_end).filter(|h| h.first() == Some(&b'{')) else { return result; };
    result.parsed_header = true;
    let payload_len = effective_len.saturating_sub(header_end_u64);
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
