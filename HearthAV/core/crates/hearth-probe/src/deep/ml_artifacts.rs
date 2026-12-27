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
            0x8C => {
                // SHORT_BINUNICODE: 1-byte length
                let l = usize::from(data.get(pos).copied().unwrap_or(0));
                pos = pos.saturating_add(1 + l);
            }
            0x58 => {
                // BINUNICODE: 4-byte LE length
                let l = read_le_u32(data, pos).unwrap_or(0) as usize;
                pos = pos.saturating_add(4 + l.min(data.len()));
            }
            b'U' => {
                // SHORT_BINSTRING: 1-byte length
                let l = usize::from(data.get(pos).copied().unwrap_or(0));
                pos = pos.saturating_add(1 + l);
            }
            0x54 => {
                // BINSTRING: 4-byte LE length
                let l = read_le_u32(data, pos).unwrap_or(0) as usize;
                pos = pos.saturating_add(4 + l.min(data.len()));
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

/// Validate a Safetensors header's `uint64` length and `data_offsets` bounds/overlaps.
#[must_use]
pub fn scan_safetensors_header(data: &[u8], max_header_bytes: u64) -> SafetensorsScanResult {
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
    let payload_len = data.len().saturating_sub(header_end) as u64;

    // Extract `"data_offsets":[start,end]` tuples strictly without regex or recursion.
    let marker = b"\"data_offsets\"";
    let mut spans: Vec<(u64, u64)> = Vec::new();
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
                if e < s || e > payload_len {
                    result.findings.push(MlArtifactFinding {
                        code: "ml.safetensors.span_oob",
                        severity: 7.5,
                        detail: "Safetensors tensor span is inverted or extends beyond file bounds.".to_string(),
                    });
                } else {
                    spans.push((s, e));
                }
            }
        }
        search = cursor.saturating_add(1);
        if search >= header_bytes.len() || spans.len() >= 16_384 {
            break;
        }
    }

    spans.sort_unstable();
    let mut idx = 0usize;
    while idx.saturating_add(1) < spans.len() {
        let prev = spans.get(idx).copied().unwrap_or((0, 0));
        let cur = spans.get(idx.saturating_add(1)).copied().unwrap_or((0, 0));
        if cur.0 < prev.1 {
            result.findings.push(MlArtifactFinding {
                code: "ml.safetensors.span_overlap",
                severity: 7.0,
                detail: "Safetensors header declares overlapping tensor byte ranges.".to_string(),
            });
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
