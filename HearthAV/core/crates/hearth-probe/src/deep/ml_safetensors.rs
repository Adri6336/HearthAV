// SPDX-License-Identifier: GPL-2.0-only
//! Strict zero-panic JSON header validator and bounds auditor for SafeTensors.

use super::ml_artifacts::{
    is_pickle_stream_head, read_le_u64, MlArtifactFinding, SafetensorsScanResult,
    SAFE_SAFETENSORS_DTYPES,
};

fn st_skip_ws(b: &[u8], pos: &mut usize) {
    while b.get(*pos).is_some_and(|c| matches!(c, b' ' | b'\t' | b'\r' | b'\n')) {
        *pos = pos.saturating_add(1);
    }
}

fn st_parse_str(b: &[u8], pos: &mut usize) -> Option<String> {
    if b.get(*pos) != Some(&b'"') {
        return None;
    }
    *pos += 1;
    let mut out = String::new();
    while let Some(&c) = b.get(*pos) {
        *pos += 1;
        if c == b'"' {
            return Some(out);
        }
        if c == b'\\' {
            let esc = b.get(*pos).copied()?;
            *pos += 1;
            let ch = match esc {
                b'"' => '"', b'\\' => '\\', b'/' => '/', b'b' => '\u{0008}',
                b'f' => '\u{000C}', b'n' => '\n', b'r' => '\r', b't' => '\t',
                b'u' => {
                    let h = std::str::from_utf8(b.get(*pos..pos.saturating_add(4))?).ok()?;
                    *pos += 4;
                    char::from_u32(u32::from_str_radix(h, 16).ok()?).unwrap_or('\u{FFFD}')
                }
                _ => return None,
            };
            if out.len() < 128 { out.push(ch); }
        } else if c < 0x20 {
            return None;
        } else if out.len() < 128 {
            out.push(c as char);
        }
    }
    None
}

fn st_skip_val(b: &[u8], pos: &mut usize, depth: usize) -> bool {
    if depth > 16 { return false; }
    st_skip_ws(b, pos);
    match b.get(*pos) {
        Some(b'"') => st_parse_str(b, pos).is_some(),
        Some(b'{') => {
            *pos += 1; st_skip_ws(b, pos);
            if b.get(*pos) == Some(&b'}') { *pos += 1; return true; }
            loop {
                st_skip_ws(b, pos);
                if st_parse_str(b, pos).is_none() { return false; }
                st_skip_ws(b, pos);
                if b.get(*pos) != Some(&b':') { return false; }
                *pos += 1;
                if !st_skip_val(b, pos, depth + 1) { return false; }
                st_skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b'}') => { *pos += 1; return true; }
                    _ => return false,
                }
            }
        }
        Some(b'[') => {
            *pos += 1; st_skip_ws(b, pos);
            if b.get(*pos) == Some(&b']') { *pos += 1; return true; }
            loop {
                if !st_skip_val(b, pos, depth + 1) { return false; }
                st_skip_ws(b, pos);
                match b.get(*pos) {
                    Some(b',') => *pos += 1,
                    Some(b']') => { *pos += 1; return true; }
                    _ => return false,
                }
            }
        }
        Some(b't') if b.get(*pos..pos.saturating_add(4)) == Some(b"true") => { *pos += 4; true }
        Some(b'f') if b.get(*pos..pos.saturating_add(5)) == Some(b"false") => { *pos += 5; true }
        Some(b'n') if b.get(*pos..pos.saturating_add(4)) == Some(b"null") => { *pos += 4; true }
        Some(b'-' | b'0'..=b'9') => {
            if b.get(*pos) == Some(&b'-') { *pos += 1; }
            let start = *pos;
            while b.get(*pos).is_some_and(u8::is_ascii_digit) { *pos += 1; }
            if *pos == start { return false; }
            if b.get(*pos) == Some(&b'.') {
                *pos += 1;
                let fs = *pos;
                while b.get(*pos).is_some_and(u8::is_ascii_digit) { *pos += 1; }
                if *pos == fs { return false; }
            }
            if b.get(*pos).is_some_and(|c| matches!(c, b'e' | b'E')) {
                *pos += 1;
                if b.get(*pos).is_some_and(|c| matches!(c, b'+' | b'-')) { *pos += 1; }
                let es = *pos;
                while b.get(*pos).is_some_and(u8::is_ascii_digit) { *pos += 1; }
                if *pos == es { return false; }
            }
            true
        }
        _ => false,
    }
}

fn st_parse_u64_arr(b: &[u8], pos: &mut usize) -> Option<(Vec<u64>, bool)> {
    st_skip_ws(b, pos);
    if b.get(*pos) != Some(&b'[') { return None; }
    *pos += 1;
    st_skip_ws(b, pos);
    let (mut vals, mut ok) = (Vec::new(), true);
    if b.get(*pos) == Some(&b']') { *pos += 1; return Some((vals, true)); }
    loop {
        st_skip_ws(b, pos);
        if let Some((v, nx)) = parse_u64_ascii(b, *pos) {
            if vals.len() < 16 { vals.push(v); }
            *pos = nx;
        } else {
            ok = false;
            if !st_skip_val(b, pos, 2) { return None; }
        }
        st_skip_ws(b, pos);
        match b.get(*pos) {
            Some(b',') => *pos += 1,
            Some(b']') => { *pos += 1; return Some((vals, ok)); }
            _ => return None,
        }
    }
}

fn push_st_finding(r: &mut SafetensorsScanResult, code: &'static str, sev: f64, detail: &'static str) {
    if r.findings.len() < 64 && !r.findings.iter().any(|f| f.code == code) {
        r.findings.push(MlArtifactFinding { code, severity: sev, detail: detail.to_string() });
    }
}

fn is_embedded_st_trailing_payload(t: &[u8]) -> bool {
    is_pickle_stream_head(t)
        || t.starts_with(b"PK\x03\x04")
        || t.starts_with(b"\x7fELF")
        || t.starts_with(b"\x1f\x8b\x08")
        || t.starts_with(b"\x28\xb5\x2f\xfd")
        || (t.len() >= 4 && t.starts_with(b"BZh") && t.get(3).is_some_and(|b| (b'1'..=b'9').contains(b)))
        || t.starts_with(b"\xfd7zXZ\x00")
        || t.starts_with(b"\x00asm\x01\x00\x00\x00")
        || t.starts_with(b"#!/")
}

/// Validate a Safetensors header's `uint64` length, JSON schema, `data_offsets` bounds/overlaps, and trailing data.
#[must_use]
pub fn scan_safetensors_header(data: &[u8], max_header_bytes: u64, total_file_size: Option<u64>) -> SafetensorsScanResult {
    let mut result = SafetensorsScanResult::default();
    let Some(header_len) = read_le_u64(data, 0) else { return result; };
    if header_len == 0 || header_len > max_header_bytes {
        if header_len > max_header_bytes {
            push_st_finding(&mut result, "ml.safetensors.span_oob", 7.5, "Safetensors header length exceeds safety bound.");
        }
        return result;
    }
    let effective_len = total_file_size.unwrap_or(data.len() as u64).max(data.len() as u64);
    let Some(header_end_u64) = 8u64.checked_add(header_len) else {
        push_st_finding(&mut result, "ml.safetensors.span_oob", 7.5, "Safetensors header length overflows bounds.");
        return result;
    };
    if header_end_u64 > effective_len {
        push_st_finding(&mut result, "ml.safetensors.span_oob", 7.5, "Safetensors header length exceeds file bounds.");
        return result;
    }
    let Ok(header_end) = usize::try_from(header_end_u64) else { return result; };
    let Some(hdr) = data.get(8..header_end) else { return result; };
    let mut pos = 0usize;
    st_skip_ws(hdr, &mut pos);
    if hdr.get(pos) != Some(&b'{') {
        push_st_finding(&mut result, "ml.safetensors.invalid_json_header", 6.5, "Safetensors header is not a valid JSON object.");
        return result;
    }
    pos += 1;
    result.parsed_header = true;
    let payload_len = effective_len.saturating_sub(header_end_u64);
    let (mut spans, mut entries, mut json_ok) = (Vec::new(), 0usize, true);
    st_skip_ws(hdr, &mut pos);
    if hdr.get(pos) == Some(&b'}') {
        pos += 1;
    } else {
        while entries < 16_384 {
            st_skip_ws(hdr, &mut pos);
            let Some(tname) = st_parse_str(hdr, &mut pos) else { json_ok = false; break; };
            st_skip_ws(hdr, &mut pos);
            if hdr.get(pos) != Some(&b':') { json_ok = false; break; }
            pos += 1;
            st_skip_ws(hdr, &mut pos);
            if tname == "__metadata__" {
                if !st_skip_val(hdr, &mut pos, 1) { json_ok = false; break; }
            } else {
                entries += 1;
                if hdr.get(pos) != Some(&b'{') {
                    push_st_finding(&mut result, "ml.safetensors.bad_tensor_entry", 6.5, "Safetensors tensor entry is not a JSON object.");
                    if !st_skip_val(hdr, &mut pos, 1) { json_ok = false; break; }
                } else {
                    pos += 1;
                    let (mut has_off, mut has_dtype, mut has_shape) = (false, false, false);
                    st_skip_ws(hdr, &mut pos);
                    if hdr.get(pos) != Some(&b'}') {
                        loop {
                            st_skip_ws(hdr, &mut pos);
                            let Some(fk) = st_parse_str(hdr, &mut pos) else { json_ok = false; break; };
                            st_skip_ws(hdr, &mut pos);
                            if hdr.get(pos) != Some(&b':') { json_ok = false; break; }
                            pos += 1;
                            st_skip_ws(hdr, &mut pos);
                            if fk == "data_offsets" {
                                has_off = true;
                                match st_parse_u64_arr(hdr, &mut pos) {
                                    Some((vals, true)) if vals.len() == 2 => {
                                        let s = vals.first().copied().unwrap_or(0);
                                        let e = vals.get(1).copied().unwrap_or(0);
                                        if e < s || e > payload_len || e >= (1u64 << 62) {
                                            push_st_finding(&mut result, "ml.safetensors.span_oob", 7.5, "Safetensors tensor span is negative, inverted, or extends beyond file bounds.");
                                        } else {
                                            spans.push((s, e));
                                        }
                                    }
                                    Some(_) => push_st_finding(&mut result, "ml.safetensors.bad_offsets", 6.5, "Safetensors data_offsets must be a 2-element array of non-negative integers."),
                                    None => { json_ok = false; break; }
                                }
                            } else if fk == "dtype" {
                                has_dtype = true;
                                match st_parse_str(hdr, &mut pos) {
                                    Some(dt) if SAFE_SAFETENSORS_DTYPES.contains(&dt.as_str()) => {}
                                    Some(_) => push_st_finding(&mut result, "ml.safetensors.bad_dtype", 6.5, "Safetensors declares an unknown or invalid dtype."),
                                    None => { json_ok = false; break; }
                                }
                            } else if fk == "shape" {
                                has_shape = true;
                                match st_parse_u64_arr(hdr, &mut pos) {
                                    Some((_, true)) => {}
                                    Some((_, false)) => push_st_finding(&mut result, "ml.safetensors.bad_shape", 6.5, "Safetensors shape must contain non-negative integers."),
                                    None => { json_ok = false; break; }
                                }
                            } else if !st_skip_val(hdr, &mut pos, 2) {
                                json_ok = false;
                                break;
                            }
                            st_skip_ws(hdr, &mut pos);
                            match hdr.get(pos) {
                                Some(b',') => pos += 1,
                                Some(b'}') => { pos += 1; break; }
                                _ => { json_ok = false; break; }
                            }
                        }
                    } else {
                        pos += 1;
                    }
                    if json_ok && !has_off {
                        push_st_finding(&mut result, "ml.safetensors.bad_tensor_entry", 6.5, "Safetensors tensor entry lacks data_offsets.");
                    } else if json_ok {
                        if !has_dtype {
                            push_st_finding(&mut result, "ml.safetensors.bad_dtype", 6.5, "Safetensors tensor entry lacks dtype.");
                        }
                        if !has_shape {
                            push_st_finding(&mut result, "ml.safetensors.bad_shape", 6.5, "Safetensors tensor entry lacks shape.");
                        }
                    }
                }
            }
            if !json_ok { break; }
            st_skip_ws(hdr, &mut pos);
            match hdr.get(pos) {
                Some(b',') => pos += 1,
                Some(b'}') => { pos += 1; break; }
                _ => { json_ok = false; break; }
            }
        }
    }
    st_skip_ws(hdr, &mut pos);
    if !json_ok || pos != hdr.len() {
        push_st_finding(&mut result, "ml.safetensors.invalid_json_header", 6.5, "Safetensors header failed strict JSON validation.");
    }
    if entries >= 16_384 && pos != hdr.len() {
        result.truncated = true;
    }
    spans.sort_unstable();
    let max_end = spans.iter().map(|&(_, e)| e).max().unwrap_or(0);
    for pair in spans.windows(2) {
        if let [prev, cur] = pair {
            if cur.0 < prev.1 {
                push_st_finding(&mut result, "ml.safetensors.span_overlap", 7.0, "Safetensors header declares overlapping tensor byte ranges.");
                break;
            }
        }
    }
    if let Some(tail_off) = usize::try_from(max_end).ok().and_then(|m| header_end.checked_add(m)) {
        if let Some(trailing) = data.get(tail_off..) {
            if let Some(nz) = trailing.iter().position(|&b| b != 0) {
                let t = trailing.get(nz..).unwrap_or(&[]);
                result.trailing_start = Some(tail_off.saturating_add(nz));
                if is_embedded_st_trailing_payload(t) {
                    push_st_finding(&mut result, "ml.safetensors.trailing_payload", 8.0, "Safetensors file carries embedded pickle/archive/ELF/script payload past declared tensor data.");
                } else {
                    push_st_finding(&mut result, "ml.safetensors.trailing_unreferenced_data", 4.5, "Safetensors file carries non-zero unreferenced trailing data past declared tensor spans.");
                }
            }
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
