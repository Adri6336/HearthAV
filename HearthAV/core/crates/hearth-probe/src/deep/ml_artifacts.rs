// SPDX-License-Identifier: GPL-2.0-only
//! Bounded zero-execution static scanners for ML artifact formats:
//!   - Pickle opcodes (`GLOBAL`, `STACK_GLOBAL`, `INST`, `EXT1/2/4`, `REDUCE`,
//!     `NEWOBJ_EX`, `BUILD`, and Sleepy-Pickle attribute hooks).
//!   - Safetensors `uint64` header span, bounds, and overlap verification.
//!   - GGUF v2/v3 header sanity and Jinja2 chat-template SSTI pattern checks.
//!
//! Performs zero deserialization, zero `eval`, and zero unsafe memory accesses.

/// One static ML artifact security finding.
#[derive(Clone, Debug, PartialEq)]
pub struct MlArtifactFinding {
    /// Stable symbolic finding code.
    pub code: &'static str,
    /// Severity score on a `0.0..=10.0` scale.
    pub severity: f64,
    /// Concise plain-English explanation (never raw untrusted payload bytes).
    pub detail: String,
}

/// Output of [`scan_pickle_opcodes`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PickleScanResult {
    /// Number of opcode bytes/steps inspected before stopping.
    pub steps_inspected: usize,
    /// True when the scan hit `max_steps` before reaching `STOP`.
    pub truncated: bool,
    /// Detected risky opcodes or attribute hooks.
    pub findings: Vec<MlArtifactFinding>,
}

/// Output of [`scan_safetensors_header`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SafetensorsScanResult {
    /// True when the leading 8-byte header length looked like a Safetensors JSON header.
    pub parsed_header: bool,
    /// Detected span/overlap/bounds findings.
    pub findings: Vec<MlArtifactFinding>,
}

/// Output of [`scan_gguf_header`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GgufScanResult {
    /// Detected GGUF version (`2` or `3`) when valid magic was found.
    pub version: Option<u32>,
    /// Detected header/template findings.
    pub findings: Vec<MlArtifactFinding>,
}

fn read_line_end(data: &[u8], start: usize, max_len: usize) -> Option<usize> {
    let limit = start.saturating_add(max_len).min(data.len());
    let mut pos = start;
    while pos < limit {
        if data.get(pos).copied() == Some(b'\n') {
            return Some(pos);
        }
        pos = pos.saturating_add(1);
    }
    None
}

fn read_le_u32(data: &[u8], offset: usize) -> Option<u32> {
    let b0 = u32::from(data.get(offset).copied()?);
    let b1 = u32::from(data.get(offset.saturating_add(1)).copied()?);
    let b2 = u32::from(data.get(offset.saturating_add(2)).copied()?);
    let b3 = u32::from(data.get(offset.saturating_add(3)).copied()?);
    Some(b0 | (b1 << 8) | (b2 << 16) | (b3 << 24))
}

fn read_le_u64(data: &[u8], offset: usize) -> Option<u64> {
    let lo = u64::from(read_le_u32(data, offset)?);
    let hi = u64::from(read_le_u32(data, offset.saturating_add(4))?);
    Some(lo | (hi << 32))
}

/// Perform a bounded zero-execution walk over Python Pickle opcodes.
///
/// Detects `GLOBAL` (`c`), `STACK_GLOBAL` (`\x93`), `INST` (`i`), `EXT1/2/4`
/// (`\x82`/`\x83`/`\x84`), `REDUCE` (`R`), `NEWOBJ_EX` (`\x92`), `BUILD` (`b`),
/// and Sleepy-Pickle attribute hijack strings (`__setstate__`, `__reduce__`, etc.).
#[must_use]
pub fn scan_pickle_opcodes(data: &[u8], max_steps: usize) -> PickleScanResult {
    let mut result = PickleScanResult::default();
    if data.is_empty() || max_steps == 0 {
        return result;
    }

    let mut pos = 0usize;
    let mut saw_global = false;
    let mut saw_reduce = false;
    let mut saw_build = false;
    let mut saw_ext = false;
    let mut saw_newobj_ex = false;

    while pos < data.len() {
        if result.steps_inspected >= max_steps {
            result.truncated = true;
            break;
        }
        let op = data.get(pos).copied().unwrap_or(0);
        pos = pos.saturating_add(1);
        result.steps_inspected = result.steps_inspected.saturating_add(1);

        match op {
            b'.' => break, // STOP
            0x80 => pos = pos.saturating_add(1), // PROTO + 1B version
            0x95 => pos = pos.saturating_add(8), // FRAME + 8B LE frame length (do not skip body)
            0x4B | 0x68 | 0x71 => pos = pos.saturating_add(1), // BININT1 / BINGET / BINPUT
            0x4D => pos = pos.saturating_add(2), // BININT2
            0x4A | 0x6A | 0x72 => pos = pos.saturating_add(4), // BININT / LONG_BINGET / LONG_BINPUT
            0x47 => pos = pos.saturating_add(8), // BINFLOAT
            b'c' => {
                // GLOBAL: two newline-terminated strings
                saw_global = true;
                let end1 = read_line_end(data, pos, 256).unwrap_or(data.len().min(pos + 256));
                let next = end1.saturating_add(1);
                let end2 = read_line_end(data, next, 256).unwrap_or(data.len().min(next + 256));
                pos = end2.saturating_add(1);
            }
            0x93 => saw_global = true, // STACK_GLOBAL
            b'i' => {
                // INST: two newline-terminated strings
                saw_global = true;
                let end1 = read_line_end(data, pos, 256).unwrap_or(data.len().min(pos + 256));
                let next = end1.saturating_add(1);
                let end2 = read_line_end(data, next, 256).unwrap_or(data.len().min(next + 256));
                pos = end2.saturating_add(1);
            }
            0x82 => {
                saw_ext = true;
                pos = pos.saturating_add(1); // EXT1
            }
            0x83 => {
                saw_ext = true;
                pos = pos.saturating_add(2); // EXT2
            }
            0x84 => {
                saw_ext = true;
                pos = pos.saturating_add(4); // EXT4
            }
            b'R' => saw_reduce = true,    // REDUCE
            0x92 => saw_newobj_ex = true, // NEWOBJ_EX
            b'b' => saw_build = true,     // BUILD
            0x8C | b'U' | 0x43 | 0x8A => {
                // SHORT_BINUNICODE / SHORT_BINSTRING / SHORT_BINBYTES / LONG1: 1-byte length
                let l = usize::from(data.get(pos).copied().unwrap_or(0));
                pos = pos.saturating_add(1 + l);
            }
            0x58 | 0x54 | 0x42 | 0x8B => {
                // BINUNICODE / BINSTRING / BINBYTES / LONG4: 4-byte LE length
                let l = read_le_u32(data, pos).unwrap_or(0) as usize;
                pos = pos.saturating_add(4 + l.min(data.len()));
            }
            0x8D | 0x8E | 0x96 => {
                // BINUNICODE8 / BINBYTES8 / BYTEARRAY8: 8-byte LE length
                let l = read_le_u64(data, pos).unwrap_or(0).min(data.len() as u64) as usize;
                pos = pos.saturating_add(8 + l);
            }
            b'S' | b'V' | b'I' | b'F' | b'L' | b'g' | b'p' | b'P' => {
                // Newline-terminated text opcodes (STRING/UNICODE/INT/FLOAT/LONG/GET/PUT/PERSID)
                let rem = data.len().saturating_sub(pos);
                let end = read_line_end(data, pos, rem).unwrap_or(data.len());
                pos = end.saturating_add(1);
            }
            _ => {}
        }
    }

    if saw_global && (saw_reduce || saw_newobj_ex) {
        result.findings.push(MlArtifactFinding {
            code: "ml.pickle.callable_exec",
            severity: 8.5,
            detail: "Pickle stream combines dynamic import (GLOBAL/STACK_GLOBAL/INST) with call execution (REDUCE/NEWOBJ_EX).".to_string(),
        });
    } else if saw_global {
        result.findings.push(MlArtifactFinding {
            code: "ml.pickle.global_import",
            severity: 5.5,
            detail: "Pickle stream imports external Python callables.".to_string(),
        });
    }
    if saw_ext {
        result.findings.push(MlArtifactFinding {
            code: "ml.pickle.extension_registry",
            severity: 6.5,
            detail: "Pickle stream uses EXT1/EXT2/EXT4 registry opcodes.".to_string(),
        });
    }
    if saw_build && (contains_bytes(data, b"__setstate__") || contains_bytes(data, b"__reduce__")) {
        result.findings.push(MlArtifactFinding {
            code: "ml.pickle.sleepy_attr_hook",
            severity: 8.0,
            detail: "Pickle stream combines BUILD with Sleepy-Pickle attribute hook names.".to_string(),
        });
    }
    result
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    let scan = haystack.len().min(512 * 1024);
    let view = haystack.get(..scan).unwrap_or(&[]);
    view.windows(needle.len()).any(|w| w == needle)
}

const MAX_SAFETENSORS_FINDINGS: usize = 64;
const MAX_SAFETENSORS_ENTRIES: usize = 16_384;

/// Validate a Safetensors header's `uint64` length and `data_offsets` bounds/overlaps.
///
/// When inspecting a truncated prefix slice, pass `total_file_size = Some(true_size)`
/// so tensor `data_offsets` are validated against the real file length rather than
/// only the sampled buffer length.
#[must_use]
pub fn scan_safetensors_header(
    data: &[u8],
    max_header_bytes: u64,
    total_file_size: Option<u64>,
) -> SafetensorsScanResult {
    let mut result = SafetensorsScanResult::default();
    let Some(header_len) = read_le_u64(data, 0) else {
        return result;
    };
    if header_len == 0 || header_len > max_header_bytes {
        if header_len > max_header_bytes {
            result.findings.push(MlArtifactFinding {
                code: "ml.safetensors.header_oversize",
                severity: 6.0,
                detail: "Safetensors header length exceeds safety bound.".to_string(),
            });
        }
        return result;
    }
    let header_end = 8usize.saturating_add(header_len as usize);
    let Some(header_bytes) = data.get(8..header_end) else {
        return result;
    };
    if header_bytes.first().copied() != Some(b'{') {
        return result;
    }
    result.parsed_header = true;
    let effective_len = total_file_size
        .unwrap_or(data.len() as u64)
        .max(data.len() as u64);
    let payload_len = effective_len.saturating_sub(header_end as u64);

    // Extract `"data_offsets":[start,end]` tuples strictly without regex or recursion.
    let marker = b"\"data_offsets\"";
    let mut spans: Vec<(u64, u64)> = Vec::new();
    let mut oob_seen = 0usize;
    let mut entries_seen = 0usize;
    let mut search = 0usize;
    while let Some(rel) = find_subslice(header_bytes.get(search..).unwrap_or(&[]), marker) {
        let mut cursor = search.saturating_add(rel).saturating_add(marker.len());
        while let Some(b) = header_bytes.get(cursor).copied() {
            if b == b'[' {
                cursor = cursor.saturating_add(1);
                break;
            }
            if b == b'}' {
                break;
            }
            cursor = cursor.saturating_add(1);
        }
        if let Some((s, next)) = parse_u64_ascii(header_bytes, cursor) {
            let mut c2 = next;
            while header_bytes.get(c2).copied().is_some_and(|b| matches!(b, b' ' | b'\t' | b',')) {
                c2 = c2.saturating_add(1);
            }
            if let Some((e, _)) = parse_u64_ascii(header_bytes, c2) {
                entries_seen = entries_seen.saturating_add(1);
                if e < s || e > payload_len {
                    oob_seen = oob_seen.saturating_add(1);
                    if result.findings.len() < MAX_SAFETENSORS_FINDINGS {
                        result.findings.push(MlArtifactFinding {
                            code: "ml.safetensors.span_oob",
                            severity: 7.5,
                            detail: "Safetensors tensor span is inverted or extends beyond file bounds.".to_string(),
                        });
                    }
                } else {
                    spans.push((s, e));
                }
            }
        }
        search = cursor.saturating_add(1);
        if search >= header_bytes.len()
            || spans.len() >= MAX_SAFETENSORS_ENTRIES
            || entries_seen >= MAX_SAFETENSORS_ENTRIES
            || oob_seen >= MAX_SAFETENSORS_FINDINGS
        {
            break;
        }
    }

    spans.sort_unstable();
    let mut idx = 0usize;
    while idx.saturating_add(1) < spans.len() {
        let prev = spans.get(idx).copied().unwrap_or((0, 0));
        let cur = spans.get(idx.saturating_add(1)).copied().unwrap_or((0, 0));
        if cur.0 < prev.1 {
            if result.findings.len() < MAX_SAFETENSORS_FINDINGS {
                result.findings.push(MlArtifactFinding {
                    code: "ml.safetensors.span_overlap",
                    severity: 7.0,
                    detail: "Safetensors header declares overlapping tensor byte ranges.".to_string(),
                });
            }
            break;
        }
        idx = idx.saturating_add(1);
    }
    result
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_u64_ascii(bytes: &[u8], start: usize) -> Option<(u64, usize)> {
    let mut pos = start;
    while bytes.get(pos).copied().is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r')) {
        pos = pos.saturating_add(1);
    }
    let mut val = 0u64;
    let mut digits = 0usize;
    while let Some(b) = bytes.get(pos).copied() {
        if !b.is_ascii_digit() {
            break;
        }
        val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        pos = pos.saturating_add(1);
        digits = digits.saturating_add(1);
    }
    if digits == 0 {
        None
    } else {
        Some((val, pos))
    }
}

/// Inspect GGUF v2/v3 header sanity and scan metadata for Jinja2 chat-template SSTI patterns.
#[must_use]
pub fn scan_gguf_header(data: &[u8]) -> GgufScanResult {
    let mut result = GgufScanResult::default();
    if data.get(..4) != Some(b"GGUF") {
        return result;
    }
    let Some(version) = read_le_u32(data, 4) else {
        return result;
    };
    result.version = Some(version);
    if !matches!(version, 2 | 3) {
        result.findings.push(MlArtifactFinding {
            code: "ml.gguf.unexpected_version",
            severity: 4.5,
            detail: "GGUF header reports an unsupported format version.".to_string(),
        });
    }
    if let (Some(tensors), Some(kv_count)) = (read_le_u64(data, 8), read_le_u64(data, 16)) {
        if tensors > 1_000_000 || kv_count > 1_000_000 {
            result.findings.push(MlArtifactFinding {
                code: "ml.gguf.header_count_anomaly",
                severity: 6.5,
                detail: "GGUF header declares an abnormally large tensor or metadata count.".to_string(),
            });
        }
    }
    const SSTI_MARKERS: &[&[u8]] = &[
        b"__class__",
        b"__mro__",
        b"__subclasses__",
        b"__globals__",
        b"__builtins__",
        b"popen(",
        b"cycler.__init__",
    ];
    if SSTI_MARKERS.iter().any(|m| contains_bytes(data, m)) {
        result.findings.push(MlArtifactFinding {
            code: "ml.gguf.jinja2_ssti",
            severity: 8.5,
            detail: "GGUF metadata/chat template contains Jinja2 server-side template injection markers.".to_string(),
        });
    }
    result
}

#[cfg(test)]
mod audit_regression_tests {
    use super::*;

    #[test]
    fn h10_pickle_frame_and_operand_skipping_catches_stack_global_reduce() {
        // PROTO 4, FRAME(len=0x2E which equals b'.'), several binary/text opcodes
        // carrying 0x2E bytes, then SHORT_BINUNICODE "os", "system", STACK_GLOBAL,
        // SHORT_BINUNICODE "id", TUPLE1, REDUCE, STOP.
        let mut pkl = Vec::new();
        pkl.extend_from_slice(&[0x80, 0x04]); // PROTO 4
        pkl.push(0x95);
        pkl.extend_from_slice(&0x2Eu64.to_le_bytes()); // FRAME len = 0x2E ('.')
        pkl.extend_from_slice(&[0x4B, 0x2E]); // BININT1 '.'
        pkl.extend_from_slice(&[0x4D, 0x2E, 0x2E]); // BININT2 '..'
        pkl.extend_from_slice(&[0x4A, 0x2E, 0x00, 0x00, 0x00]); // BININT
        pkl.extend_from_slice(&[0x47, 0x2E, 0x2E, 0x2E, 0x2E, 0x2E, 0x2E, 0x2E, 0x2E]); // BINFLOAT
        pkl.extend_from_slice(&[0x43, 0x01, 0x2E]); // SHORT_BINBYTES b"."
        pkl.extend_from_slice(&[0x42, 0x01, 0x00, 0x00, 0x00, 0x2E]); // BINBYTES b"."
        pkl.extend_from_slice(&[0x8A, 0x01, 0x2E]); // LONG1
        pkl.extend_from_slice(b"S'a.b'\n"); // STRING with '.'
        pkl.extend_from_slice(b"p0\n"); // PUT 0
        pkl.extend_from_slice(b"g0\n"); // GET 0
        pkl.extend_from_slice(&[0x68, 0x2E]); // BINGET '.'
        pkl.extend_from_slice(&[0x71, 0x2E]); // BINPUT '.'
        pkl.extend_from_slice(&[0x6A, 0x2E, 0x00, 0x00, 0x00]); // LONG_BINGET
        pkl.extend_from_slice(&[0x72, 0x2E, 0x00, 0x00, 0x00]); // LONG_BINPUT
        pkl.extend_from_slice(&[0x8C, 0x02, b'o', b's']);
        pkl.extend_from_slice(&[0x8C, 0x06, b's', b'y', b's', b't', b'e', b'm']);
        pkl.push(0x93); // STACK_GLOBAL
        pkl.extend_from_slice(&[0x8C, 0x02, b'i', b'd']);
        pkl.push(0x85); // TUPLE1
        pkl.push(b'R'); // REDUCE
        pkl.push(b'.'); // STOP

        let res = scan_pickle_opcodes(&pkl, 128);
        assert!(
            res.findings.iter().any(|f| f.code == "ml.pickle.callable_exec"),
            "expected ml.pickle.callable_exec after FRAME(0x2E) & operands, got {:?}",
            res.findings
        );
    }

    #[test]
    fn h14_safetensors_total_file_size_and_finding_cap() {
        // 1. Valid >32 MiB tensor on a truncated slice with true size 40 MiB.
        let hdr = br#"{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,37748736]}}"#;
        let mut st_buf = (hdr.len() as u64).to_le_bytes().to_vec();
        st_buf.extend_from_slice(hdr);
        st_buf.extend_from_slice(&[0u8; 64]);

        let no_size = scan_safetensors_header(&st_buf, 1024, None);
        assert!(no_size.findings.iter().any(|f| f.code == "ml.safetensors.span_oob"));

        let with_size = scan_safetensors_header(&st_buf, 1024, Some(40 * 1024 * 1024));
        assert!(
            with_size.findings.is_empty(),
            "expected no false OOB with true total_file_size, got {:?}",
            with_size.findings
        );

        // 2. Adversarial 100k-OOB header must cap pushed findings <= 64.
        let mut big_hdr = Vec::with_capacity(100_000 * 34);
        big_hdr.push(b'{');
        for i in 0..100_000usize {
            if i > 0 {
                big_hdr.push(b',');
            }
            big_hdr.extend_from_slice(format!("\"t{i}\":{{\"data_offsets\":[999999,1000000]}}").as_bytes());
        }
        big_hdr.push(b'}');
        let mut adv = (big_hdr.len() as u64).to_le_bytes().to_vec();
        adv.extend_from_slice(&big_hdr);
        adv.extend_from_slice(&[0u8; 16]);
        let adv_res = scan_safetensors_header(&adv, 16 * 1024 * 1024, None);
        assert!(adv_res.parsed_header);
        assert!(
            adv_res.findings.iter().any(|f| f.code == "ml.safetensors.span_oob"),
            "expected span_oob finding"
        );
        assert!(
            adv_res.findings.len() <= 64,
            "expected <= 64 findings on 100k-OOB header, got {}",
            adv_res.findings.len()
        );
    }
}
