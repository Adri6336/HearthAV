// SPDX-License-Identifier: GPL-2.0-only
//! Bounded streaming ONNX Protobuf `ModelProto` and `external_data` path auditor.

use super::ml_artifacts::MlArtifactFinding;

const MAX_ONNX_PROTO_STEPS: usize = 200_000;
const MAX_ONNX_PROTO_DEPTH: usize = 8;

fn read_proto_varint(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for shift in (0..64u32).step_by(7) {
        let b = buf.get(pos).copied()?;
        pos = pos.saturating_add(1);
        val |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
    }
    None
}

fn is_unsafe_onnx_location(loc: &str) -> bool {
    let loc = loc.trim();
    let low = loc.to_ascii_lowercase();
    let has_drive = loc.len() >= 2
        && loc.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && loc.as_bytes().get(1) == Some(&b':');
    loc.contains('\0')
        || loc.starts_with('/')
        || loc.starts_with('\\')
        || loc.starts_with('~')
        || has_drive
        || loc.split(['/', '\\']).any(|seg| seg == "..")
        || low.contains("%2e%2e")
        || low.contains("%252e")
        || low.contains("%2f")
        || low.starts_with("file://")
        || low.contains("/etc/")
        || low.contains("/proc/")
        || low.contains("/dev/")
        || low.contains("/.ssh/")
        || low.contains("/.aws/")
}

fn parse_string_entry_proto(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    let (mut pos, mut key, mut val) = (0usize, None, None);
    let mut steps = 0usize;
    while pos < buf.len() && steps < 64 {
        steps += 1;
        let (tag, p1) = read_proto_varint(buf, pos)?;
        let fnum = tag >> 3;
        let wt = tag & 7;
        pos = p1;
        match wt {
            0 => { let (_, p2) = read_proto_varint(buf, pos)?; pos = p2; }
            1 => { pos = pos.checked_add(8)?; }
            2 => {
                let (ln, p2) = read_proto_varint(buf, pos)?;
                let end = p2.checked_add(usize::try_from(ln).ok()?)?;
                let sl = buf.get(p2..end)?;
                if fnum == 1 { key = Some(sl); } else if fnum == 2 { val = Some(sl); }
                pos = end;
            }
            5 => { pos = pos.checked_add(4)?; }
            _ => return None,
        }
    }
    if pos != buf.len() {
        return None;
    }
    Some((key?, val?))
}

fn skip_proto_field(buf: &[u8], wt: u64, pos: usize) -> Option<(usize, Option<&[u8]>)> {
    match wt {
        0 => { let (_, p2) = read_proto_varint(buf, pos)?; Some((p2, None)) }
        1 => { let e = pos.checked_add(8).filter(|&x| x <= buf.len())?; Some((e, None)) }
        2 => {
            let (ln, p2) = read_proto_varint(buf, pos)?;
            let e = p2.checked_add(usize::try_from(ln).ok()?).filter(|&x| x <= buf.len())?;
            Some((e, buf.get(p2..e)))
        }
        5 => { let e = pos.checked_add(4).filter(|&x| x <= buf.len())?; Some((e, None)) }
        _ => None,
    }
}

fn walk_onnx_msg(buf: &[u8], depth: usize, steps: &mut usize, hit: &mut bool, truncated: &mut bool) {
    if depth > MAX_ONNX_PROTO_DEPTH || *hit {
        return;
    }
    let mut pos = 0usize;
    while pos < buf.len() && !*hit {
        if *steps >= MAX_ONNX_PROTO_STEPS {
            *truncated = true;
            return;
        }
        *steps += 1;
        let Some((tag, p1)) = read_proto_varint(buf, pos) else {
            *truncated = true;
            return;
        };
        let fnum = tag >> 3;
        let wt = tag & 7;
        if fnum == 0 {
            *truncated = true;
            return;
        }
        let Some((p2, bytes_opt)) = skip_proto_field(buf, wt, p1) else {
            *truncated = true;
            return;
        };
        pos = p2;
        if let Some(sub) = bytes_opt {
            // Only TensorProto.external_data (field 13 at depth >= 2); ignore metadata_props/producer_version.
            let is_entry = depth >= 2 && fnum == 13;
            if is_entry && sub.len() <= 8192 {
                if let Some((k, v)) = parse_string_entry_proto(sub) {
                    if k == b"location" && is_unsafe_onnx_location(&String::from_utf8_lossy(v)) {
                        *hit = true;
                        return;
                    }
                    continue;
                }
            }
            // Stream past large raw tensor weight payloads (field 9 raw_data / float_data / etc.)
            // while recursing into ModelProto/GraphProto/NodeProto/TensorProto/AttributeProto containers.
            let is_container = match depth {
                0 => matches!(fnum, 7 | 8 | 20 | 25),
                1 => matches!(fnum, 1 | 5 | 10 | 15),
                _ => matches!(fnum, 1 | 5 | 6 | 7 | 10 | 11 | 13),
            };
            if is_container && !sub.is_empty() {
                walk_onnx_msg(sub, depth + 1, steps, hit, truncated);
            }
        }
    }
}

/// Content-sniff whether bytes form a valid ONNX `ModelProto` wire stream regardless of extension.
pub(crate) fn looks_like_onnx_proto(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    let (mut pos, mut saw_ir, mut saw_struct, mut fields) = (0usize, false, false, 0usize);
    while pos < data.len() && fields < 64 {
        let Some((tag, p1)) = read_proto_varint(data, pos) else {
            return false;
        };
        let fnum = tag >> 3;
        let wt = tag & 7;
        if fnum == 0 || fnum > 100 || !matches!(wt, 0 | 1 | 2 | 5) {
            return false;
        }
        fields += 1;
        if fnum == 1 && wt == 0 {
            let Some((v, p2)) = read_proto_varint(data, p1) else {
                return false;
            };
            if !(1..=20).contains(&v) {
                return false;
            }
            saw_ir = true;
            pos = p2;
            continue;
        }
        let Some((p2, sub_opt)) = skip_proto_field(data, wt, p1) else {
            return false;
        };
        if matches!(fnum, 2 | 3 | 7 | 8 | 14 | 20 | 25) && wt == 2 {
            if let Some(sub) = sub_opt {
                if fnum == 2 || fnum == 3 {
                    if !sub.is_empty()
                        && (sub.iter().all(|&c| (0x20..=0x7E).contains(&c))
                            || parse_string_entry_proto(sub).is_some())
                    {
                        saw_struct = true;
                    }
                } else {
                    saw_struct = true;
                }
            }
        }
        pos = p2;
    }
    saw_ir && saw_struct
}

/// Audit ONNX Protobuf `ModelProto` (content-sniffed, any wire order, streaming past 4 MiB)
/// for `external_data` path traversal, returning `(findings, coverage_gaps)`.
#[must_use]
pub fn scan_onnx_bytes_with_gaps(data: &[u8], ext: &str) -> (Vec<MlArtifactFinding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut gaps = Vec::new();
    let known = ext.eq_ignore_ascii_case("onnx");
    if data.len() < 4 || (!known && !looks_like_onnx_proto(data)) {
        return (findings, gaps);
    }
    let (mut steps, mut hit, mut truncated) = (0usize, false, false);
    walk_onnx_msg(data, 0, &mut steps, &mut hit, &mut truncated);
    if hit {
        findings.push(MlArtifactFinding {
            code: "ml.onnx.external_data_traversal",
            severity: 8.0,
            detail: "ONNX external_data location escapes model directory via absolute, home, URI, or '..' path.".to_string(),
        });
    }
    if truncated && known {
        gaps.push("ml.onnx.truncated_stream".to_string());
    }
    (findings, gaps)
}

/// Audit ONNX Protobuf `ModelProto` `external_data` `location` entries for path traversal.
#[must_use]
pub fn scan_onnx_bytes(data: &[u8], ext: &str) -> Vec<MlArtifactFinding> {
    scan_onnx_bytes_with_gaps(data, ext).0
}
