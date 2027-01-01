// SPDX-License-Identifier: GPL-2.0-only
//! Stage 0 extension masquerades, PNG/JPEG/GIF/ELF/PDF/shell polyglots, and SIMD carving.

use super::*;

// ---------------------------------------------------------------------------
// PNG / JPEG / PDF / Shell Polyglot & Extension Masquerade Checks
// ---------------------------------------------------------------------------
pub(super) fn compute_elf_logical_end(data: &[u8]) -> Option<usize> {
    let [0x7f, b'E', b'L', b'F', ei_class, ei_data, ..] = *data else {
        return None;
    };
    if data.len() < 52 {
        return None;
    }
    if (ei_class != 1 && ei_class != 2) || (ei_data != 1 && ei_data != 2) {
        return None;
    }
    let wide = ei_class == 2;
    let le = ei_data == 1;
    let hdr_size = if wide { 64 } else { 52 };
    if data.len() < hdr_size {
        return None;
    }
    let r16 = |off: usize| -> Option<u16> {
        let bytes: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
        Some(if le { u16::from_le_bytes(bytes) } else { u16::from_be_bytes(bytes) })
    };
    let r32 = |off: usize| -> Option<u32> {
        let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(if le { u32::from_le_bytes(bytes) } else { u32::from_be_bytes(bytes) })
    };
    let r64 = |off: usize| -> Option<u64> {
        let bytes: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
        Some(if le { u64::from_le_bytes(bytes) } else { u64::from_be_bytes(bytes) })
    };

    let (phoff, shoff, phent, phnum, shent, shnum) = if wide {
        (
            r64(32)? as usize,
            r64(40)? as usize,
            r16(54)? as usize,
            r16(56)? as usize,
            r16(58)? as usize,
            r16(60)? as usize,
        )
    } else {
        (
            r32(28)? as usize,
            r32(32)? as usize,
            r16(42)? as usize,
            r16(44)? as usize,
            r16(46)? as usize,
            r16(48)? as usize,
        )
    };
    let exp_phent = if wide { 56 } else { 32 };
    let exp_shent = if wide { 64 } else { 40 };
    if phnum > 1024 {
        return None;
    }

    let mut max_end = hdr_size;
    if phnum > 0 && phent >= exp_phent && phent <= 256 && phoff > 0 && phoff < data.len() {
        let cnt = phnum.min((data.len() - phoff) / phent);
        max_end = max_end.max(phoff.saturating_add(cnt * phent));
        for i in 0..cnt {
            let off = phoff + i * phent;
            let (p_off, p_fsz) = if wide {
                (r64(off + 8).unwrap_or(0) as usize, r64(off + 32).unwrap_or(0) as usize)
            } else {
                (r32(off + 4).unwrap_or(0) as usize, r32(off + 16).unwrap_or(0) as usize)
            };
            if p_fsz > 0 && p_off <= data.len() && p_off.saturating_add(p_fsz) <= data.len() {
                max_end = max_end.max(p_off + p_fsz);
            }
        }
    }
    if shnum > 0 && shnum <= 512 && shent >= exp_shent && shent <= 256 && shoff > 0 && shoff < data.len() {
        let cnt = shnum.min((data.len() - shoff) / shent);
        max_end = max_end.max(shoff.saturating_add(cnt * shent));
        for i in 0..cnt {
            let off = shoff + i * shent;
            let (sh_type, sh_off, sh_sz) = if wide {
                (
                    r32(off + 4).unwrap_or(0),
                    r64(off + 24).unwrap_or(0) as usize,
                    r64(off + 32).unwrap_or(0) as usize,
                )
            } else {
                (
                    r32(off + 4).unwrap_or(0),
                    r32(off + 16).unwrap_or(0) as usize,
                    r32(off + 20).unwrap_or(0) as usize,
                )
            };
            if sh_type != 8 && sh_sz > 0 && sh_off <= data.len() && sh_off.saturating_add(sh_sz) <= data.len() {
                max_end = max_end.max(sh_off + sh_sz);
            }
        }
    }
    Some(max_end)
}

pub(super) fn contains_script_marker_ci(buf: &[u8]) -> bool {
    let sample = buf.get(..buf.len().min(4096)).unwrap_or(buf);
    let low: Vec<u8> = sample.iter().map(|b| b.to_ascii_lowercase()).collect();
    const MARKERS: &[&[u8]] = &[
        b"<?php",
        b"<script",
        b"#!/",
        b"passthru(",
        b"shell_exec(",
        b"system(",
        b"eval(",
        b"exec(",
        b"fetch(",
        b"function(",
        b"new function",
        b"curl ",
        b"wget ",
        b"import ",
        b"require(",
    ];
    MARKERS.iter().any(|&m| memmem::find(&low, m).is_some())
}

pub(super) fn inspect_gif_polyglot(
    data: &[u8],
    vprefix: &str,
    state: &mut ScanState,
    carved_offsets: &mut HashSet<usize>,
) -> bool {
    if data.len() < 14 || (!data.starts_with(b"GIF89a") && !data.starts_with(b"GIF87a")) {
        return false;
    }
    let mut zip_handled = false;
    let Some(&packed) = data.get(10) else {
        return false;
    };
    let mut pos = 13usize;
    if (packed & 0x80) != 0 {
        let gct_size = 3usize << ((packed & 7) + 1);
        pos = pos.saturating_add(gct_size);
    }

    let mut trailer_after: Option<usize> = None;
    let mut blocks = 0usize;
    while pos < data.len() && blocks < 4096 {
        blocks += 1;
        let Some(&tag_byte) = data.get(pos) else {
            break;
        };
        match tag_byte {
            0x21 => {
                // Extension block
                let ext_start = pos;
                if pos + 2 >= data.len() {
                    break;
                }
                let Some(&label) = data.get(pos + 1) else {
                    break;
                };
                pos += 2;
                let mut comment_buf = Vec::new();
                let mut sub_blocks = 0usize;
                while pos < data.len() && sub_blocks < 1024 {
                    sub_blocks += 1;
                    let Some(&sz_byte) = data.get(pos) else {
                        break;
                    };
                    let sz = sz_byte as usize;
                    pos += 1;
                    if sz == 0 {
                        break;
                    }
                    let end = pos.saturating_add(sz).min(data.len());
                    if label == 0xFE && comment_buf.len() < MAX_MEMBER_BYTES {
                        let rem = MAX_MEMBER_BYTES - comment_buf.len();
                        if let Some(chunk) = data.get(pos..end.min(pos + rem)) {
                            comment_buf.extend_from_slice(chunk);
                        }
                    }
                    pos = end;
                }
                if label == 0xFE && comment_buf.len() >= 8 && contains_script_marker_ci(&comment_buf) {
                    carved_offsets.insert(ext_start);
                    state.add_signal(
                        "polyglot.gif_comment_script",
                        7.5,
                        format!(
                            "GIF Comment Extension (0x21 0xFE) embeds executable script payload ({} B at offset {ext_start})",
                            comment_buf.len()
                        ),
                    );
                    state.add_view(
                        format!("{vprefix}!gif_comment@{ext_start}.php"),
                        &comment_buf,
                    );
                }
            }
            0x2C => {
                // Image Descriptor
                if pos + 10 > data.len() {
                    break;
                }
                let Some(&l_packed) = data.get(pos + 9) else {
                    break;
                };
                pos += 10;
                if (l_packed & 0x80) != 0 {
                    let lct_size = 3usize << ((l_packed & 7) + 1);
                    pos = pos.saturating_add(lct_size);
                }
                if pos >= data.len() {
                    break;
                }
                pos += 1; // LZW minimum code size
                let mut sub_blocks = 0usize;
                while pos < data.len() && sub_blocks < 4096 {
                    sub_blocks += 1;
                    let Some(&sz_byte) = data.get(pos) else {
                        break;
                    };
                    let sz = sz_byte as usize;
                    pos += 1;
                    if sz == 0 {
                        break;
                    }
                    pos = pos.saturating_add(sz).min(data.len());
                }
            }
            0x3B => {
                trailer_after = Some(pos + 1);
                break;
            }
            0x00 => {
                pos += 1;
            }
            _ => break,
        }
    }

    if let Some(t_off) = trailer_after {
        if t_off + 8 <= data.len() {
            if let Some(trailing) = data.get(t_off..) {
                let trimmed_start = trailing
                    .iter()
                    .position(|&b| !b.is_ascii_whitespace() && b != 0)
                    .unwrap_or(trailing.len());
                if let Some(payload) = trailing.get(trimmed_start..).filter(|p| !p.is_empty()) {
                    let abs_off = t_off + trimmed_start;
                    if let Some(pk_rel) = memmem::find(payload, b"PK\x03\x04") {
                        carved_offsets.insert(abs_off + pk_rel);
                        state.add_signal(
                            "polyglot.gif_trailing_payload",
                            7.5,
                            format!("GIF image carries appended ZIP archive after 0x3B at offset {}", abs_off + pk_rel),
                        );
                        zip_handled = inspect_zip_bytes(payload, vprefix, 1, state, None, true);
                    } else if payload.len() >= 12 && (contains_script_marker_ci(payload) || looks_like_container(payload, "")) {
                        carved_offsets.insert(abs_off);
                        state.add_signal(
                            "polyglot.gif_trailing_payload",
                            7.5,
                            format!(
                                "GIF image carries trailing executable/container payload after 0x3B ({} B at offset {abs_off})",
                                payload.len()
                            ),
                        );
                        let tag = format!("{vprefix}!gif_trailing@{abs_off}.js");
                        state.add_view(tag.clone(), payload);
                        if looks_like_container(payload, "") {
                            inspect_recursive(payload, &tag, 1, state);
                        }
                    }
                }
            }
        }
    }

    // Fallback carve for malformed GIFs embedding `<?php` or `<script`
    if carved_offsets.is_empty() && data.len() <= MAX_CARVE_SCAN_BYTES {
        if let Some(body) = data.get(6..) {
            for &(tag, needle) in &[("php", b"<?php".as_slice()), ("script", b"<script".as_slice())] {
                if let Some(idx) = memmem::find(body, needle) {
                    let abs = 6 + idx;
                    carved_offsets.insert(abs);
                    state.add_signal(
                        "polyglot.gif_comment_script",
                        7.5,
                        format!("GIF image embeds '{tag}' tag at offset {abs}"),
                    );
                    let end = abs.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                    if let Some(view_slice) = data.get(abs..end) {
                        state.add_view(format!("{vprefix}!gif_carved@{abs}.{tag}"), view_slice);
                    }
                }
            }
        }
    }

    zip_handled
}

pub(super) fn is_standard_png_chunk(ctype: &[u8]) -> bool {
    matches!(
        ctype,
        b"IHDR"
            | b"PLTE"
            | b"IDAT"
            | b"IEND"
            | b"cHRM"
            | b"gAMA"
            | b"iCCP"
            | b"sBIT"
            | b"sRGB"
            | b"bKGD"
            | b"hIST"
            | b"tRNS"
            | b"pHYs"
            | b"sPLT"
            | b"tIME"
            | b"eXIf"
            | b"acTL"
            | b"fcTL"
            | b"fdAT"
            | b"cICP"
            | b"mDCv"
            | b"cLLi"
            | b"oFFs"
            | b"pCAL"
            | b"sCAL"
            | b"vpAg"
            | b"orNT"
            | b"iDOT"
            | b"CgBI"
    )
}

/// Walk PNG ancillary (`tEXt`, `zTXt`, `iTXt`) and non-standard private chunks,
/// emitting extracted/inflated views into Stage 1/2/3 without flagging benign metadata.
pub(super) fn inspect_png_ancillary_chunks(data: &[u8], vprefix: &str, state: &mut ScanState) {
    if !data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return;
    }
    let mut pos = 8usize;
    let n = data.len();
    let mut chunks_walked = 0usize;
    let mut extracted = 0usize;

    while pos + 12 <= n && chunks_walked < 4096 && extracted < 16 {
        chunks_walked += 1;
        let Some(len) = read_u32_be(data, pos).map(|v| v as usize) else {
            break;
        };
        let Some(ctype) = data.get(pos + 4..pos + 8) else {
            break;
        };
        let Some(body_end) = pos.checked_add(8).and_then(|p| p.checked_add(len)) else {
            break;
        };
        let Some(chunk_end) = body_end.checked_add(4) else {
            break;
        };
        if ctype == b"IEND" {
            break;
        }
        if chunk_end <= pos || chunk_end > n {
            break;
        }
        let body = data.get(pos + 8..body_end).unwrap_or(&[]);

        if ctype == b"tEXt" && body.len() >= 18 {
            if let Some(nul) = memchr::memchr(0, body) {
                let kw = String::from_utf8_lossy(body.get(..nul).unwrap_or(&[])).into_owned();
                if let Some(text) = body.get(nul + 1..).filter(|t| t.len() >= 16) {
                    let tag = format!("{vprefix}!png_tEXt:{kw}@{pos}");
                    if state.add_view(tag.clone(), text) {
                        extracted += 1;
                    }
                }
            }
        } else if ctype == b"zTXt" && body.len() >= 12 {
            if let Some(nul) = memchr::memchr(0, body) {
                let kw = String::from_utf8_lossy(body.get(..nul).unwrap_or(&[])).into_owned();
                let comp_method = body.get(nul + 1).copied().unwrap_or(255);
                if comp_method == 0 {
                    if let Some(comp_data) = body.get(nul + 2..).filter(|c| !c.is_empty()) {
                        let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
                        if cap > 0 {
                            let (out, lim) =
                                safe_decompress_stream_bounded(comp_data, Codec::Zlib, cap);
                            if let Some(l) = lim {
                                state.add_limit(l);
                            }
                            if let Some(dec) = out.filter(|d| d.len() >= 16) {
                                let tag = format!("{vprefix}!png_zTXt:{kw}@{pos}");
                                if state.add_view(tag.clone(), &dec) {
                                    extracted += 1;
                                    if looks_like_container(&dec, "") {
                                        inspect_recursive(&dec, &tag, 1, state);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if ctype == b"iTXt" && body.len() >= 16 {
            if let Some(nul1) = memchr::memchr(0, body) {
                let kw = String::from_utf8_lossy(body.get(..nul1).unwrap_or(&[])).into_owned();
                let comp_flag = body.get(nul1 + 1).copied().unwrap_or(255);
                let comp_method = body.get(nul1 + 2).copied().unwrap_or(255);
                if let Some(after_flags) = body.get(nul1 + 3..) {
                    if let Some(nul2) = memchr::memchr(0, after_flags) {
                        if let Some(after_lang) = after_flags.get(nul2 + 1..) {
                            if let Some(nul3) = memchr::memchr(0, after_lang) {
                                if let Some(text_raw) = after_lang.get(nul3 + 1..).filter(|t| !t.is_empty()) {
                                    let payload_opt = if comp_flag == 1 && comp_method == 0 {
                                        let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
                                        if cap > 0 {
                                            let (out, lim) = safe_decompress_stream_bounded(
                                                text_raw,
                                                Codec::Zlib,
                                                cap,
                                            );
                                            if let Some(l) = lim {
                                                state.add_limit(l);
                                            }
                                            out
                                        } else {
                                            None
                                        }
                                    } else if comp_flag == 0 {
                                        Some(text_raw.to_vec())
                                    } else {
                                        None
                                    };
                                    if let Some(payload) = payload_opt.filter(|p| p.len() >= 16) {
                                        let tag = format!("{vprefix}!png_iTXt:{kw}@{pos}");
                                        if state.add_view(tag.clone(), &payload) {
                                            extracted += 1;
                                            if looks_like_container(&payload, "") {
                                                inspect_recursive(&payload, &tag, 1, state);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if !is_standard_png_chunk(ctype) && body.len() >= 16 && body.len() <= MAX_MEMBER_BYTES {
            let ctype_str = String::from_utf8_lossy(ctype).into_owned();
            let tag = format!("{vprefix}!png_chunk:{ctype_str}@{pos}");
            if state.add_view(tag.clone(), body) {
                extracted += 1;
                if looks_like_container(body, "") {
                    inspect_recursive(body, &tag, 1, state);
                }
            }
        }

        pos = chunk_end;
    }
}

/// Strip `%...` PDF line comments while respecting escaped `(...)` literal strings,
/// then extract the innermost `<< ... >>` dict slice immediately preceding `stream`.
fn extract_pdf_stream_dict_stripped(hdr: &[u8]) -> Vec<u8> {
    let mut no_comments = Vec::with_capacity(hdr.len());
    let mut in_comment = false;
    let mut paren_depth = 0usize;
    let mut escaped = false;
    for &b in hdr {
        if in_comment {
            if b == b'\n' || b == b'\r' {
                in_comment = false;
                no_comments.push(b);
            }
            continue;
        }
        if paren_depth > 0 {
            no_comments.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'(' {
                paren_depth = paren_depth.saturating_add(1);
            } else if b == b')' {
                paren_depth = paren_depth.saturating_sub(1);
            }
            continue;
        }
        if b == b'(' {
            paren_depth = 1;
            no_comments.push(b);
        } else if b == b'%' {
            in_comment = true;
        } else {
            no_comments.push(b);
        }
    }
    if let Some(end_dict) = memmem::rfind(&no_comments, b">>") {
        // O(W) forward escape-parity mask (avoids O(W^2) backward backslash rescans).
        let mut escaped_mask = vec![false; no_comments.len()];
        let mut run_bs = 0usize;
        for (idx, &b) in no_comments.iter().enumerate() {
            if let Some(slot) = escaped_mask.get_mut(idx) {
                *slot = (run_bs & 1) == 1;
            }
            if b == b'\\' {
                run_bs = run_bs.saturating_add(1);
            } else {
                run_bs = 0;
            }
        }
        let mut depth = 0usize;
        let mut i = end_dict;
        let mut in_paren_rev = 0usize;
        loop {
            let b = no_comments.get(i).copied().unwrap_or(0);
            let is_esc = escaped_mask.get(i).copied().unwrap_or(false);
            if !is_esc {
                if b == b')' {
                    in_paren_rev = in_paren_rev.saturating_add(1);
                    if i == 0 { break; }
                    i -= 1;
                    continue;
                }
                if b == b'(' && in_paren_rev > 0 {
                    in_paren_rev = in_paren_rev.saturating_sub(1);
                    if i == 0 { break; }
                    i -= 1;
                    continue;
                }
            }
            if in_paren_rev == 0 {
                if i + 1 < no_comments.len() && no_comments.get(i..i + 2) == Some(b">>") {
                    depth = depth.saturating_add(1);
                    if i == 0 { break; }
                    i -= 1;
                    continue;
                }
                if i + 1 < no_comments.len() && no_comments.get(i..i + 2) == Some(b"<<") {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return no_comments.get(i..end_dict + 2).unwrap_or(&[]).to_vec();
                    }
                }
            }
            if i == 0 { break; }
            i -= 1;
        }
    }
    no_comments
}

/// Return true iff `/Subtype /Image` appears strictly at dictionary depth 1
/// outside escaped `(...)` PDF literal strings.
fn pdf_dict_is_image_subtype(dict: &[u8]) -> bool {
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut paren_depth = 0usize;
    let mut escaped = false;
    while i < dict.len() {
        let b = dict.get(i).copied().unwrap_or(0);
        if paren_depth > 0 {
            if escaped { escaped = false; }
            else if b == b'\\' { escaped = true; }
            else if b == b'(' { paren_depth = paren_depth.saturating_add(1); }
            else if b == b')' { paren_depth = paren_depth.saturating_sub(1); }
            i += 1;
            continue;
        }
        if b == b'(' { paren_depth = 1; i += 1; continue; }
        if i + 1 < dict.len() && dict.get(i..i + 2) == Some(b"<<") {
            depth = depth.saturating_add(1);
            i += 2;
            continue;
        }
        if i + 1 < dict.len() && dict.get(i..i + 2) == Some(b">>") {
            depth = depth.saturating_sub(1);
            i += 2;
            continue;
        }
        if depth == 1 && dict.get(i..i + 8) == Some(b"/Subtype") {
            let mut pos = i + 8;
            while dict.get(pos).is_some_and(|&c| matches!(c, b' ' | b'\t' | b'\r' | b'\n')) {
                pos += 1;
            }
            if dict.get(pos..pos + 6) == Some(b"/Image") {
                let next_ok = dict.get(pos + 6).is_none_or(|&c| {
                    matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>' | b']' | b')')
                });
                if next_ok {
                    return true;
                }
            }
            i = pos;
            continue;
        }
        i += 1;
    }
    false
}

fn decode_pdf_hex_names(buf: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(buf.len());
    let mut i = 0usize;
    let mut in_name = false;
    while i < buf.len() {
        let b = buf[i];
        if b == b'/' {
            in_name = true;
            out.push(b);
            i += 1;
            continue;
        }
        if in_name {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'%') {
                in_name = false;
                out.push(b);
                i += 1;
                continue;
            }
            if b == b'#' && i + 2 < buf.len() {
                if let (Some(h1), Some(h2)) = (
                    (buf[i + 1] as char).to_digit(16),
                    (buf[i + 2] as char).to_digit(16),
                ) {
                    out.push(((h1 << 4) | h2) as u8);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(b);
        i += 1;
    }
    out
}

/// Bounded PDF `/FlateDecode` embedded object stream extractor (closes D5-06b).
pub(super) fn inspect_pdf_flate_streams(data: &[u8], vprefix: &str, state: &mut ScanState) {
    if !data.starts_with(b"%PDF-") || data.len() < 32 {
        return;
    }
    let scan_end = data.len().min(MAX_CARVE_SCAN_BYTES);
    let mut search = 5usize;
    let mut inflated_cnt = 0usize;
    let mut probes = 0usize;
    const MAX_PDF_STREAM_PROBES: usize = 512;

    while search < scan_end && inflated_cnt < 64 && state.remaining_bytes() > 0 {
        if probes >= MAX_PDF_STREAM_PROBES {
            state.add_limit("archive:pdf_stream_probe_cap".to_string());
            break;
        }
        probes = probes.saturating_add(1);
        let Some(window) = data.get(search..scan_end) else {
            break;
        };
        let Some(rel) = memmem::find(window, b"stream") else {
            break;
        };
        let s_pos = search + rel;
        search = s_pos + 6;

        // Avoid matching `endstream` or identifiers ending in `stream`
        if s_pos > 0 && data.get(s_pos - 1).is_some_and(|&b| b.is_ascii_alphanumeric()) {
            continue;
        }
        // Must be followed by `\r\n` or `\n` (or `\r`)
        let mut body_start = s_pos + 6;
        if data.get(body_start) == Some(&b'\r') {
            body_start += 1;
        }
        if data.get(body_start) == Some(&b'\n') {
            body_start += 1;
        } else if body_start == s_pos + 6 {
            continue;
        }

        // Inspect preceding object dictionary window (up to 4096 bytes), stripping PDF
        // `%...` comments, decoding `#HH` name escapes, and skipping `(...)` strings.
        let hdr_start = s_pos.saturating_sub(4096);
        let hdr_raw = data.get(hdr_start..s_pos).unwrap_or(&[]);
        let hdr = decode_pdf_hex_names(&extract_pdf_stream_dict_stripped(hdr_raw));
        let is_flate = memmem::find(&hdr, b"/FlateDecode").is_some()
            || memmem::find(&hdr, b"/Fl ").is_some()
            || memmem::find(&hdr, b"/Fl]").is_some()
            || memmem::find(&hdr, b"/Fl/").is_some();
        if !is_flate {
            continue;
        }
        // Skip raster image pixel streams for performance
        if pdf_dict_is_image_subtype(&hdr) {
            continue;
        }
        let is_embedded_file = memmem::find(&hdr, b"/EmbeddedFile").is_some();

        let max_stream_end = body_start.saturating_add(MAX_MEMBER_BYTES).min(scan_end);
        let Some(rem_buf) = data.get(body_start..max_stream_end) else {
            continue;
        };
        let Some(end_rel) = memmem::find(rem_buf, b"endstream") else {
            continue;
        };
        let mut raw_stream = rem_buf.get(..end_rel).unwrap_or(&[]);
        while raw_stream.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
            raw_stream = raw_stream.get(..raw_stream.len() - 1).unwrap_or(&[]);
        }
        search = body_start + end_rel + 9;
        if raw_stream.len() < 8 {
            continue;
        }

        let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
        if cap == 0 {
            break;
        }
        inflated_cnt += 1;
        let (out, lim) = safe_decompress_stream_bounded(raw_stream, Codec::Zlib, cap);
        if let Some(l) = lim {
            state.add_limit(l);
        }
        if let Some(dec) = out.filter(|d| d.len() >= 16) {
            let tag = if is_embedded_file {
                format!("{vprefix}!pdf_embedded_flate@{body_start}")
            } else {
                format!("{vprefix}!pdf_flate@{body_start}")
            };
            state.add_view(tag.clone(), &dec);
            if looks_like_container(&dec, "") {
                inspect_recursive(&dec, &tag, 1, state);
            }
        }
    }
}

pub(super) fn find_png_logical_end(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return None;
    }
    let mut pos = 8usize;
    let n = data.len();
    let mut steps = 0usize;
    while pos + 12 <= n && steps < 4096 {
        let len = read_u32_be(data, pos)? as usize;
        let ctype = data.get(pos + 4..pos + 8)?;
        let chunk_end = pos.checked_add(12)?.checked_add(len)?;
        if ctype == b"IEND" {
            return Some(chunk_end.min(n));
        }
        if chunk_end <= pos || chunk_end > n {
            break;
        }
        pos = chunk_end;
        steps += 1;
    }
    if let Some(rel) = data.get(8..).and_then(|s| memmem::find(s, b"IEND")) {
        let end = 8 + rel + 8;
        if end <= n {
            return Some(end);
        }
    }
    None
}

fn check_elf_shnum_overlay_limit(data: &[u8], elf_end: usize, state: &mut ScanState) {
    let shnum = match (data.get(4), data.get(5)) {
        (Some(&2), Some(&1)) => read_u16_le(data, 60),
        (_, Some(&1)) => read_u16_le(data, 48),
        _ => None,
    };
    if shnum.is_some_and(|s| s > 512) && elf_end < data.len() {
        state.add_limit("elf:unmapped_trailing_overlay_limit".to_string());
    }
}

pub(super) fn check_outer_masquerades_and_polyglots(
    path: &Path,
    data: &[u8],
    vprefix: &str,
    state: &mut ScanState,
) -> (bool, HashSet<usize>) {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default();
    let mut zip_handled = false;
    let mut carved_offsets = HashSet::new();

    // 1. Extension-vs-Magic Masquerade at offset 0
    if DOC_IMAGE_EXTS.contains(&ext.as_str()) {
        if is_valid_elf_at(data, 0) {
            state.add_signal(
                "polyglot.ext_magic_masquerade",
                7.5,
                format!("ELF executable masquerading with document/image extension '{ext}'"),
            );
        } else if data.starts_with(b"#!") && data.len() >= 8 {
            let head = data.get(..data.len().min(64)).unwrap_or(data);
            let first_line = head.split(|&b| b == b'\n').next().unwrap_or(head);
            if memmem::find(first_line, b"/bin/").is_some()
                || memmem::find(first_line, b"/usr/").is_some()
                || memmem::find(first_line, b"env ").is_some()
            {
                state.add_signal(
                    "polyglot.ext_magic_masquerade",
                    6.5,
                    format!("Executable shebang script masquerading with extension '{ext}'"),
                );
            }
        } else if is_valid_wasm_at(data, 0) {
            state.add_signal(
                "polyglot.ext_magic_masquerade",
                7.0,
                format!("WebAssembly binary masquerading with extension '{ext}'"),
            );
        } else if is_valid_jvm_class_at(data, 0) {
            state.add_signal(
                "polyglot.ext_magic_masquerade",
                7.0,
                format!("JVM class bytecode masquerading with extension '{ext}'"),
            );
        } else if is_valid_lua_bytecode_at(data, 0) {
            state.add_signal(
                "polyglot.ext_magic_masquerade",
                7.0,
                format!("Lua bytecode masquerading with extension '{ext}'"),
            );
        }
    }

    // 2. PNG Outer Carrier: Ancillary Chunk Walker + Trailing Overlay after IEND
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        inspect_png_ancillary_chunks(data, vprefix, state);
        if let Some(iend_end) = find_png_logical_end(data) {
            if let Some(overlay) = data.get(iend_end..).filter(|s| !s.is_empty()) {
                if let Some(elf_rel) = memmem::find(overlay, b"\x7fELF") {
                    if is_valid_elf_at(overlay, elf_rel) {
                        let abs_off = iend_end + elf_rel;
                        carved_offsets.insert(abs_off);
                        state.add_signal(
                            "polyglot.png_trailing_elf",
                            8.5,
                            format!("PNG image carries trailing ELF binary after IEND at offset {abs_off}"),
                        );
                        let end = abs_off.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                        if let Some(view_slice) = data.get(abs_off..end) {
                            state.add_view(format!("{vprefix}!png_overlay_elf@{abs_off}"), view_slice);
                        }
                    }
                } else if let Some(pk_rel) = memmem::find(overlay, b"PK\x03\x04") {
                    if find_zip_eocd(data).is_some() {
                        let abs_off = iend_end + pk_rel;
                        carved_offsets.insert(abs_off);
                        state.add_signal(
                            "polyglot.png_trailing_zip",
                            7.5,
                            format!("PNG image carries appended ZIP archive after IEND at offset {abs_off}"),
                        );
                        zip_handled = inspect_zip_bytes(data, vprefix, 1, state, Some(path), true);
                    }
                } else if is_valid_tar_header(overlay) {
                    // Wave 2 #8: PNG + trailing POSIX ustar TAR archive!
                    carved_offsets.insert(iend_end);
                    state.add_signal(
                        "polyglot.png_trailing_tar",
                        7.5,
                        format!("PNG image carries trailing POSIX ustar TAR archive after IEND at offset {iend_end}"),
                    );
                    inspect_tar_bytes(overlay, &format!("{vprefix}!png_overlay_tar@{iend_end}"), 1, state);
                } else if overlay.len() >= 16
                    && (overlay.starts_with(b"#!")
                        || is_valid_gzip_at(overlay, 0)
                        || is_valid_bz2_at(overlay, 0)
                        || is_valid_xz_at(overlay, 0))
                {
                    carved_offsets.insert(iend_end);
                    state.add_signal(
                        "polyglot.png_trailing_overlay",
                        6.5,
                        format!("PNG image carries executable/compressed trailing overlay at offset {iend_end}"),
                    );
                    let tag = format!("{vprefix}!png_overlay@{iend_end}");
                    state.add_view(tag.clone(), overlay);
                    if looks_like_container(overlay, "") {
                        inspect_recursive(overlay, &tag, 1, state);
                    }
                }
            }
        }
    }

    // 3. JPEG Outer Carrier + Trailing Overlay after EOI (FF D9)
    if data.starts_with(b"\xff\xd8\xff") && data.len() > 32 {
        if let Some(eoi) = memmem::rfind(data, b"\xff\xd9") {
            if eoi + 18 <= data.len() {
                if let Some(overlay) = data.get(eoi + 2..) {
                    if let Some(elf_rel) = memmem::find(overlay, b"\x7fELF") {
                        if is_valid_elf_at(overlay, elf_rel) {
                            let abs_off = eoi + 2 + elf_rel;
                            carved_offsets.insert(abs_off);
                            state.add_signal(
                                "polyglot.jpeg_trailing_elf",
                                8.5,
                                format!("JPEG image carries trailing ELF binary after EOI at offset {abs_off}"),
                            );
                            if let Some(view_slice) = data.get(abs_off..) {
                                state.add_view(format!("{vprefix}!jpeg_overlay_elf@{abs_off}"), view_slice);
                            }
                        }
                    } else if let Some(pk_rel) = memmem::find(overlay, b"PK\x03\x04") {
                        if find_zip_eocd(data).is_some() {
                            let abs_off = eoi + 2 + pk_rel;
                            carved_offsets.insert(abs_off);
                            state.add_signal(
                                "polyglot.jpeg_trailing_zip",
                                7.5,
                                format!("JPEG image carries appended ZIP archive after EOI at offset {abs_off}"),
                            );
                            zip_handled = inspect_zip_bytes(data, vprefix, 1, state, Some(path), true);
                        }
                    }
                }
            }
        }
    }

    // 4. PDF Outer Carrier: Embedded /FlateDecode Streams + Appended/Embedded ZIP or ELF
    if data.starts_with(b"%PDF-") && data.len() > 16 {
        inspect_pdf_flate_streams(data, vprefix, state);
        let eof_pos = memmem::rfind(data, b"%%EOF");
        let scan_end = data.len().min(MAX_CARVE_SCAN_BYTES);
        if let Some(pdf_body) = data.get(5..scan_end) {
            if let Some(pk_rel) = memmem::find(pdf_body, b"PK\x03\x04") {
                let pk_pos = 5 + pk_rel;
                let has_eocd = find_zip_eocd(data).is_some();
                // Validate LFH structure if EOCD was stripped or pushed far out
                let valid_lfh = pk_pos + 30 <= data.len()
                    && read_u16_le(data, pk_pos + 26).is_some_and(|nl| nl > 0 && nl < 260);
                if has_eocd || valid_lfh {
                    carved_offsets.insert(pk_pos);
                    let where_str = if eof_pos.is_some_and(|ep| pk_pos > ep) {
                        "after %%EOF"
                    } else {
                        "embedded"
                    };
                    state.add_signal(
                        "polyglot.pdf_appended_zip",
                        7.5,
                        format!("PDF document contains {where_str} ZIP archive at offset {pk_pos}"),
                    );
                    zip_handled = inspect_zip_bytes(data, vprefix, 1, state, Some(path), true);
                }
            }
            if let Some(elf_rel) = memmem::find(pdf_body, b"\x7fELF") {
                let elf_pos = 5 + elf_rel;
                if is_valid_elf_at(data, elf_pos) {
                    carved_offsets.insert(elf_pos);
                    state.add_signal(
                        "polyglot.pdf_embedded_elf",
                        8.5,
                        format!("PDF document contains embedded ELF binary at offset {elf_pos}"),
                    );
                    if let Some(view_slice) = data.get(elf_pos..) {
                        state.add_view(format!("{vprefix}!pdf_carved_elf@{elf_pos}"), view_slice);
                    }
                }
            }
        }
    }

    // 5. Shell Script (`#!`) Embedding ELF (Makeself / SFX Pattern)
    if data.starts_with(b"#!") {
        let scan_end = data.len().min(MAX_CARVE_SCAN_BYTES);
        let mut search = 2usize;
        while search < scan_end {
            let Some(window) = data.get(search..scan_end) else {
                break;
            };
            let Some(rel) = memmem::find(window, b"\x7fELF") else {
                break;
            };
            let elf_pos = search + rel;
            search = elf_pos + 4;
            if is_valid_elf_at(data, elf_pos) {
                carved_offsets.insert(elf_pos);
                let end = elf_pos.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                if let Some(view_slice) = data.get(elf_pos..end) {
                    state.add_view(format!("{vprefix}!shell_carved_elf@{elf_pos}"), view_slice);
                }
                let stub = data.get(..elf_pos.min(16384)).unwrap_or(&[]);
                let stub_low: Vec<u8> = stub.iter().map(|b| b.to_ascii_lowercase()).collect();
                let mut hits = Vec::new();
                for &m in MAKESELF_MARKERS {
                    if memmem::find(&stub_low, m).is_some() {
                        hits.push(String::from_utf8_lossy(m).into_owned());
                    }
                }
                if hits.len() >= 2
                    || memmem::find(&stub_low, b"tail").is_some()
                    || memmem::find(&stub_low, b"dd ").is_some()
                    || memmem::find(&stub_low, b"/tmp").is_some()
                {
                    state.add_signal(
                        "polyglot.shell_wrapped_elf",
                        7.5,
                        format!(
                            "Shell script embeds ELF binary at offset {elf_pos} (stub markers: {})",
                            hits.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
                        ),
                    );
                } else {
                    state.add_signal(
                        "polyglot.embedded_elf",
                        5.5,
                        format!("Shell script embeds ELF binary at offset {elf_pos}"),
                    );
                }
                break;
            }
        }
    }

    // 6. GIF87a / GIF89a Polyglot (Comment Extension 0x21 0xFE + Post-Trailer 0x3B)
    if (data.starts_with(b"GIF89a") || data.starts_with(b"GIF87a"))
        && inspect_gif_polyglot(data, vprefix, state, &mut carved_offsets)
    {
        zip_handled = true;
    }

    // 7. Triple Polyglot: ELF Trailing Overlay beyond elf_end (ZIP with 72KiB+ tailpad, TAR, GZIP, XZ, BZ2, scripts)
    // Zero cost on normal /usr/bin ELFs because elf_end == data.len()!
    if data.starts_with(b"\x7fELF") {
        if let Some(elf_end) = compute_elf_logical_end(data).inspect(|&e| check_elf_shnum_overlay_limit(data, e, state)) {
            if let Some(overlay) = data.get(elf_end..).filter(|o| o.len() >= 16) {
                let ov_scan = overlay
                    .get(..overlay.len().min(MAX_CARVE_SCAN_BYTES))
                    .unwrap_or(overlay);
                // Skip structurally verified PyInstaller MEI CArchive overlays (handled natively by Stage 3 MEI TOC extractor)
                let is_pyinstaller = is_verified_pyinstaller_mei(data, elf_end);
                if !is_pyinstaller {
                    // Carve any non-zero trailing payload appended past a SquashFS 4.0 image
                    // (including non-zero bytes hidden inside the <= 4096 B alignment slack, RV-B-10).
                    if let Some(sq_used_u64) = validate_squashfs_superblock(overlay) {
                        if let Ok(sq_used) = usize::try_from(sq_used_u64) {
                            if let Some(slack) = overlay.get(sq_used..) {
                                if let Some(rel_nz) = slack.iter().position(|&b| b != 0) {
                                    let trail_off = sq_used.saturating_add(rel_nz);
                                    if let Some(trail) =
                                        overlay.get(trail_off..).filter(|t| !t.is_empty())
                                    {
                                        let abs_off = elf_end.saturating_add(trail_off);
                                        carved_offsets.insert(abs_off);
                                        state.add_signal(
                                            "polyglot.elf_squashfs_trailing_overlay",
                                            7.5,
                                            format!(
                                                "ELF SquashFS trailer carries {} B trailing payload past bytes_used ({sq_used}) at offset {abs_off}",
                                                trail.len()
                                            ),
                                        );
                                        let vname = format!("{vprefix}!squashfs_trailing@{abs_off}");
                                        state.add_view(vname.clone(), trail);
                                        if looks_like_container(trail, "") {
                                            inspect_recursive(trail, &vname, 1, state);
                                        }
                                    }
                                }
                            }
                        }
                    } else if (overlay.starts_with(b"hsqs") || overlay.starts_with(b"sqsh"))
                        && overlay.len() > 96
                    {
                        // Unverified / forged SquashFS superblock prefix: carve bytes after 96B header
                        // if they begin with an embedded ELF, script, or container.
                        if let Some(after_hdr) = overlay.get(96..) {
                            let abs_off = elf_end.saturating_add(96);
                            let after_head =
                                after_hdr.get(..after_hdr.len().min(4096)).unwrap_or(after_hdr);
                            if is_valid_elf_at(after_hdr, 0)
                                || after_hdr.starts_with(b"#!")
                                || memmem::find(after_head, b"<?php").is_some()
                                || memmem::find(after_head, b"<script").is_some()
                                || looks_like_container(after_hdr, "")
                            {
                                carved_offsets.insert(abs_off);
                                state.add_signal(
                                    "polyglot.elf_forged_squashfs_overlay",
                                    7.5,
                                    format!(
                                        "ELF carries forged SquashFS header hiding trailing payload at offset {abs_off}"
                                    ),
                                );
                                let vname = format!("{vprefix}!forged_squashfs@{abs_off}");
                                state.add_view(vname.clone(), after_hdr);
                                if looks_like_container(after_hdr, "") {
                                    inspect_recursive(after_hdr, &vname, 1, state);
                                }
                            }
                        }
                    }

                    let ov_head = ov_scan.get(..ov_scan.len().min(4096)).unwrap_or(ov_scan);
                    if let Some(pk_rel) = memmem::find(ov_scan, b"PK\x03\x04") {
                        let pk_pos = elf_end + pk_rel;
                        let valid_lfh = pk_pos + 30 <= data.len()
                            && read_u16_le(data, pk_pos + 26).is_some_and(|nl| nl > 0 && nl < 260);
                        if valid_lfh || find_zip_eocd(overlay).is_some() {
                            carved_offsets.insert(pk_pos);
                            state.add_signal(
                                "polyglot.elf_trailing_zip",
                                8.0,
                                format!("ELF executable carries appended ZIP archive in trailing overlay at offset {pk_pos}"),
                            );
                            zip_handled = inspect_zip_bytes(overlay, &format!("{vprefix}!elf_overlay@{elf_end}"), 1, state, Some(path), true);
                        }
                    } else if is_valid_tar_header(overlay) {
                        carved_offsets.insert(elf_end);
                        state.add_signal(
                            "polyglot.elf_trailing_tar",
                            7.5,
                            format!("ELF executable carries trailing TAR archive at offset {elf_end}"),
                        );
                        inspect_tar_bytes(overlay, &format!("{vprefix}!elf_overlay_tar@{elf_end}"), 1, state);
                    } else if is_valid_gzip_at(overlay, 0)
                        || is_valid_xz_at(overlay, 0)
                        || is_valid_bz2_at(overlay, 0)
                        || overlay.starts_with(b"!<arch>\n")
                        || is_cpio_newc_at(overlay, 0)
                    {
                        carved_offsets.insert(elf_end);
                        state.add_signal(
                            "polyglot.elf_trailing_container",
                            7.5,
                            format!("ELF executable carries trailing compressed/archive container at offset {elf_end}"),
                        );
                        inspect_recursive(overlay, &format!("{vprefix}!elf_overlay@{elf_end}"), 1, state);
                    } else if overlay.starts_with(b"#!")
                        || memmem::find(ov_head, b"<?php").is_some()
                        || memmem::find(ov_head, b"<script").is_some()
                    {
                        carved_offsets.insert(elf_end);
                        state.add_signal(
                            "polyglot.elf_trailing_script",
                            7.5,
                            format!("ELF executable carries trailing script payload at offset {elf_end}"),
                        );
                        state.add_view(format!("{vprefix}!elf_overlay_script@{elf_end}"), overlay);
                    }
                }
            }
        }
    }

    (zip_handled, carved_offsets)
}

// ---------------------------------------------------------------------------
// Single-Pass SIMD Aho-Corasick Multi-Offset Carver (Zero-Unsafe, Carve-Storm Budgeted)
// ---------------------------------------------------------------------------
fn is_pe_uefi_host(data: &[u8]) -> bool {
    if data.len() < 0x40 || !data.starts_with(b"MZ") {
        return false;
    }
    let Some(pe_off) = data
        .get(0x3c..0x40)
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map(|b| u32::from_le_bytes(b) as usize)
    else {
        return false;
    };
    if pe_off < 0x40 || pe_off.saturating_add(94) > data.len() {
        return false;
    }
    if data.get(pe_off..pe_off + 4) != Some(b"PE\x00\x00".as_slice()) {
        return false;
    }
    let opt_off = pe_off + 24;
    let Some(opt_magic) = data
        .get(opt_off..opt_off + 2)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map(u16::from_le_bytes)
    else {
        return false;
    };
    if opt_magic != 0x010b && opt_magic != 0x020b {
        return false;
    }
    let Some(subsystem) = data
        .get(opt_off + 68..opt_off + 70)
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map(u16::from_le_bytes)
    else {
        return false;
    };
    matches!(subsystem, 10 | 11 | 12)
}

fn is_elf_et_rel_or_non_host_at(data: &[u8], idx: usize) -> bool {
    let Some(&ei_data) = data.get(idx + 5) else {
        return false;
    };
    let (Some(et_arr), Some(em_arr)) = (
        data.get(idx + 16..idx + 18).and_then(|s| <[u8; 2]>::try_from(s).ok()),
        data.get(idx + 18..idx + 20).and_then(|s| <[u8; 2]>::try_from(s).ok()),
    ) else {
        return false;
    };
    let (e_type, e_machine) = match ei_data {
        1 => (u16::from_le_bytes(et_arr), u16::from_le_bytes(em_arr)),
        2 => (u16::from_be_bytes(et_arr), u16::from_be_bytes(em_arr)),
        _ => return false,
    };
    e_type == 1 || !matches!(e_machine, 3 | 8 | 20 | 21 | 22 | 40 | 62 | 183 | 243 | 258)
}

fn pe_logical_end(data: &[u8]) -> Option<usize> {
    if data.len() < 0x40 || !data.starts_with(b"MZ") {
        return None;
    }
    let pe_off = u32::from_le_bytes(data.get(0x3C..0x40)?.try_into().ok()?) as usize;
    if data.get(pe_off..pe_off.checked_add(4)?) != Some(b"PE\x00\x00".as_slice()) {
        return None;
    }
    let num_sec = u16::from_le_bytes(data.get(pe_off + 6..pe_off + 8)?.try_into().ok()?) as usize;
    let opt_sz = u16::from_le_bytes(data.get(pe_off + 20..pe_off + 22)?.try_into().ok()?) as usize;
    let sec_off = pe_off.checked_add(24)?.checked_add(opt_sz)?;
    let mut max_end = sec_off.checked_add(num_sec.checked_mul(40)?)?;
    if max_end > data.len() || num_sec > 96 {
        return None;
    }
    for i in 0..num_sec {
        let so = sec_off.saturating_add(i * 40);
        let raw_sz = u32::from_le_bytes(data.get(so + 16..so + 20)?.try_into().ok()?) as usize;
        let raw_ptr = u32::from_le_bytes(data.get(so + 20..so + 24)?.try_into().ok()?) as usize;
        if raw_sz > 0 {
            if let Some(end) = raw_ptr.checked_add(raw_sz) {
                if end <= data.len() {
                    max_end = max_end.max(end);
                }
            }
        }
    }
    Some(max_end)
}

fn is_verified_firmware_embedded_elf(data: &[u8], idx: usize) -> bool {
    let Some(hdr) = data.get(idx..idx.saturating_add(52)) else {
        return false;
    };
    let (Some(&ei_class), Some(&ei_data), Some(&ei_osabi)) = (hdr.get(4), hdr.get(5), hdr.get(7))
    else {
        return false;
    };
    if !matches!(ei_class, 1 | 2) || !matches!(ei_data, 1 | 2) {
        return false;
    }
    let le = ei_data == 1;
    let r16 = |off: usize| -> Option<u16> {
        let a: [u8; 2] = data.get(off..off.checked_add(2)?)?.try_into().ok()?;
        Some(if le { u16::from_le_bytes(a) } else { u16::from_be_bytes(a) })
    };
    let r32 = |off: usize| -> Option<u32> {
        let a: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
        Some(if le { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) })
    };
    let r64 = |off: usize| -> Option<u64> {
        let a: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
        Some(if le { u64::from_le_bytes(a) } else { u64::from_be_bytes(a) })
    };
    let wide = ei_class == 2;
    let (Some(e_machine), Some(e_phoff), Some(e_phent), Some(e_phnum)) = (
        r16(idx + 18),
        if wide { r64(idx + 32).map(|v| v as usize) } else { r32(idx + 28).map(|v| v as usize) },
        r16(idx + if wide { 54 } else { 42 }).map(usize::from),
        r16(idx + if wide { 56 } else { 44 }).map(usize::from),
    ) else {
        return false;
    };
    let ph_min = if wide { 56usize } else { 32usize };
    if e_phnum == 0 || e_phent < ph_min || e_phnum > 64 {
        return false;
    }
    let mut has_exec = false;
    let mut has_interp = false;
    for i in 0..e_phnum {
        let poff = idx.saturating_add(e_phoff).saturating_add(i.saturating_mul(e_phent));
        if poff.saturating_add(ph_min) > data.len() {
            return false;
        }
        let (Some(p_type), Some(p_flags)) = (
            r32(poff),
            r32(poff + if wide { 4 } else { 24 }),
        ) else {
            return false;
        };
        if p_type == 3 {
            has_interp = true;
        }
        if p_type == 1 && (p_flags & 1) != 0 {
            has_exec = true;
        }
    }
    if data.starts_with(b"QCA-ATH") && ei_osabi == 97 && e_machine == 40 && !has_exec && !has_interp {
        return true;
    }
    let head64 = data.get(..data.len().min(64)).unwrap_or(&[]);
    if data.starts_with(b"CNIC")
        && memmem::find(head64, b"bootoct").is_some()
        && ei_class == 1
        && ei_data == 2
        && e_machine == 8
        && !has_interp
    {
        let sample = data.get(idx..data.len().min(idx.saturating_add(MAX_MEMBER_BYTES))).unwrap_or(&[]);
        const CRIBS: &[&[u8]] = &[b"/bin/sh", b"memfd_create", b"execveat", b"LD_PRELOAD", b"/dev/tcp/"];
        return !CRIBS.iter().any(|&c| memmem::find(sample, c).is_some());
    }
    false
}

pub(super) fn carve_non_zero_magics(
    data: &[u8],
    vprefix: &str,
    depth: usize,
    state: &mut ScanState,
    already_carved: &mut HashSet<usize>,
    is_root_elf: bool,
) {
    let scan_len = data.len().min(MAX_CARVE_SCAN_BYTES);
    if scan_len < 16 || is_root_elf {
        return;
    }
    let Some(slice) = data.get(..scan_len) else {
        return;
    };
    let is_uefi_host = is_pe_uefi_host(data);
    let uefi_pe_end = if is_uefi_host { pe_logical_end(data) } else { None };
    let ac = &finders().ac;
    let mut skip_until = 1usize;
    let prev_suppress = state.suppress_limits;
    state.suppress_limits = true;

    for mat in ac.find_iter(slice) {
        if state.carved_objects >= MAX_CARVED_OBJECTS {
            break;
        }
        let idx = mat.start();
        if idx < skip_until || already_carved.contains(&idx) {
            continue;
        }
        match mat.pattern().as_usize() {
            0 if idx >= 4 && is_valid_elf_at(data, idx) => {
                // Embedded ELF (skip ET_REL, non-Linux DSP/MCU e_machine, verified firmware containers, and inside UEFI PE body)
                let skip_uefi = is_uefi_host && uefi_pe_end.is_some_and(|pe_end| idx < pe_end);
                if is_elf_et_rel_or_non_host_at(data, idx)
                    || skip_uefi
                    || is_verified_firmware_embedded_elf(data, idx)
                {
                    already_carved.insert(idx);
                    skip_until = idx + 52;
                    continue;
                }
                already_carved.insert(idx);
                state.carved_objects += 1;
                state.add_signal(
                    "carve.embedded_elf",
                    6.5,
                    format!("Embedded ELF binary carved at non-zero offset {idx}"),
                );
                let end = idx.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                if let Some(view_slice) = data.get(idx..end) {
                    state.add_view(format!("{vprefix}!carved_elf@{idx}"), view_slice);
                }
                skip_until = idx + 52;
            }
            1 => {
                // Embedded WebAssembly
                already_carved.insert(idx);
                state.carved_objects += 1;
                state.add_signal(
                    "carve.embedded_wasm",
                    5.5,
                    format!("Embedded WASM module carved at offset {idx}"),
                );
                let end = idx.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                if let Some(view_slice) = data.get(idx..end) {
                    state.add_view(format!("{vprefix}!carved_wasm@{idx}"), view_slice);
                }
                skip_until = idx + 8;
            }
            2 if is_valid_jvm_class_at(data, idx) => {
                // Embedded JVM .class
                already_carved.insert(idx);
                state.carved_objects += 1;
                state.add_signal(
                    "carve.embedded_jvm_class",
                    5.0,
                    format!("Embedded JVM class carved at offset {idx}"),
                );
                let end = idx.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                if let Some(view_slice) = data.get(idx..end) {
                    state.add_view(format!("{vprefix}!carved_class@{idx}"), view_slice);
                }
                skip_until = idx + 10;
            }
            3 if is_valid_lua_bytecode_at(data, idx) => {
                // Embedded Lua bytecode
                already_carved.insert(idx);
                state.carved_objects += 1;
                state.add_signal(
                    "carve.embedded_luac",
                    5.0,
                    format!("Embedded Lua bytecode carved at offset {idx}"),
                );
                let end = idx.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                if let Some(view_slice) = data.get(idx..end) {
                    state.add_view(format!("{vprefix}!carved_luac@{idx}"), view_slice);
                }
                skip_until = idx + 12;
            }
            4 => {
                // Embedded GZIP (probe-budgeted + RFC 1952 XFL/OS sanity check)
                if depth + 1 >= MAX_RECURSION_DEPTH || state.failed_gzip_probes >= MAX_FAILED_GZIP_PROBES {
                    continue;
                }
                if !is_valid_gzip_at(data, idx) {
                    continue;
                }
                let (Some(&xfl), Some(&os_id)) = (data.get(idx + 8), data.get(idx + 9)) else {
                    continue;
                };
                if !matches!(xfl, 0 | 2 | 4) || (os_id > 13 && os_id != 255) {
                    continue;
                }
                let cap = MAX_MEMBER_BYTES.min(state.remaining_bytes());
                if cap == 0 {
                    continue;
                }
                let end = idx.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                let Some(gz_slice) = data.get(idx..end) else {
                    continue;
                };
                let (out, lim) = safe_decompress_stream_bounded(gz_slice, Codec::Gzip, cap);
                if let Some(l) = lim {
                    state.add_limit(l);
                }
                if let Some(decompressed) = out {
                    if decompressed.len() >= 16 {
                        already_carved.insert(idx);
                        state.carved_objects += 1;
                        let sub_vname = format!("{vprefix}!carved_gzip@{idx}");
                        state.add_member(sub_vname, &decompressed, "", depth + 1);
                        continue;
                    }
                }
                state.failed_gzip_probes += 1;
            }
            5 if depth + 1 < MAX_RECURSION_DEPTH && is_valid_xz_at(data, idx) => {
                // Embedded XZ
                let end = idx.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                if let Some(xz_slice) = data.get(idx..end) {
                    if inspect_xz_bytes(xz_slice, &format!("{vprefix}!carved_xz@{idx}"), depth + 1, state) {
                        already_carved.insert(idx);
                        state.carved_objects += 1;
                    }
                }
            }
            6 if depth + 1 < MAX_RECURSION_DEPTH => {
                // A speculative marker alone does not establish an embedded ar file.
                if data.get(idx + 66..idx + 68) != Some(b"`\n") {
                    continue;
                }
                // Embedded AR archive
                let end = idx.saturating_add(MAX_MEMBER_BYTES * 2).min(data.len());
                if let Some(ar_slice) = data.get(idx..end) {
                    if inspect_ar_bytes(ar_slice, &format!("{vprefix}!carved_ar@{idx}"), depth + 1, state) {
                        already_carved.insert(idx);
                        state.carved_objects += 1;
                    }
                }
            }
            7 | 8 if depth + 1 < MAX_RECURSION_DEPTH && idx + 110 <= data.len() => {
                // Embedded CPIO archive
                let end = idx.saturating_add(MAX_MEMBER_BYTES * 2).min(data.len());
                if let Some(cpio_slice) = data.get(idx..end) {
                    if inspect_cpio_bytes(cpio_slice, &format!("{vprefix}!carved_cpio@{idx}"), depth + 1, state) {
                        already_carved.insert(idx);
                        state.carved_objects += 1;
                        skip_until = idx + 110;
                    }
                }
            }
            9 | 10 if depth + 1 < MAX_RECURSION_DEPTH && idx >= 257 => {
                // Embedded POSIX/GNU TAR (`ustar` sits at offset 257 inside a 512-byte TAR header!)
                let tar_start = idx - 257;
                if let Some(tar_slice) = data.get(tar_start..) {
                    if !already_carved.contains(&tar_start) && plausible_embedded_tar(tar_slice) {
                        already_carved.insert(tar_start);
                        state.carved_objects += 1;
                        inspect_tar_bytes(
                            tar_slice,
                            &format!("{vprefix}!carved_tar@{tar_start}"),
                            depth + 1,
                            state,
                        );
                        skip_until = tar_start + 512;
                    }
                }
            }
            11 if depth + 1 < MAX_RECURSION_DEPTH && is_valid_zstd_at(data, idx) => {
                // Embedded Zstandard frame
                let end = idx.saturating_add(MAX_MEMBER_BYTES).min(data.len());
                if let Some(zst_slice) = data.get(idx..end) {
                    if inspect_zstd_bytes(zst_slice, &format!("{vprefix}!carved_zstd@{idx}"), depth + 1, state) {
                        already_carved.insert(idx);
                        state.carved_objects += 1;
                    }
                }
            }
            _ => {}
        }
    }
    state.suppress_limits = prev_suppress;
}

pub(super) fn inspect_recursive(data: &[u8], vprefix: &str, depth: usize, state: &mut ScanState) {
    if depth >= MAX_RECURSION_DEPTH {
        state.add_limit(format!("archive:max_depth_reached:{MAX_RECURSION_DEPTH}"));
        return;
    }
    if interrupted_header(data) {
        state.add_limit("archive:header_unverified".to_string());
        return;
    }
    if data.len() < 4 {
        return;
    }
    if data.starts_with(b"PK\x03\x04") || find_zip_eocd(data).is_some() {
        inspect_zip_bytes(data, vprefix, depth, state, None, true);
        return;
    }
    if data.starts_with(b"\x1f\x8b\x08") {
        let cap = MAX_CONTAINER_STREAM_BYTES.min(state.remaining_bytes());
        if cap == 0 {
            state.add_limit(format!("budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}"));
            return;
        }
        let (out, lim) = safe_decompress_stream_bounded(data, Codec::Gzip, cap);
        if let Some(l) = lim {
            state.add_limit(l);
        }
        if let Some(decompressed) = out {
            let sub_vname = format!("{vprefix}!gzip");
            inspect_decoded(&decompressed, sub_vname, depth + 1, state);
        }
        return;
    }
    if is_valid_xz_at(data, 0) {
        inspect_xz_bytes(data, vprefix, depth, state);
        return;
    }
    if is_valid_bz2_at(data, 0) {
        inspect_bz2_bytes(data, vprefix, depth, state);
        return;
    }
    if is_valid_zstd_at(data, 0) {
        inspect_zstd_bytes(data, vprefix, depth, state);
        return;
    }
    if data.starts_with(b"!<arch>\n") {
        inspect_ar_bytes(data, vprefix, depth, state);
        return;
    }
    if is_cpio_newc_at(data, 0) {
        inspect_cpio_bytes(data, vprefix, depth, state);
        return;
    }
    if is_valid_tar_header(data) {
        inspect_tar_bytes(data, vprefix, depth, state);
    }
}

#[cfg(test)]
mod tier_b5_tests {
    use super::*;

    #[test]
    fn b5_04_pdf_backslash_dict_is_linear_time() {
        let mut adv = b"%PDF-1.4\n<< (".to_vec();
        adv.extend(std::iter::repeat_n(b'\\', 4096));
        adv.extend_from_slice(b") /FlateDecode >>\nstream\n");
        adv.extend(std::iter::repeat_n(b'A', 64));
        adv.extend_from_slice(b"\nendstream\n");
        let t0 = std::time::Instant::now();
        let _ = extract_pdf_stream_dict_stripped(&adv);
        assert!(t0.elapsed().as_millis() < 50, "PDF dict parser took {:?}", t0.elapsed());
    }

    #[test]
    fn b5_05_xz_unsupported_filter_fails_closed() {
        // Valid XZ stream header + block with num_filters=2 (Delta + LZMA2) must fail closed.
        let mut xz = b"\xfd7zXZ\x00\x00\x01".to_vec();
        xz.extend_from_slice(&[0u8; 4]); // CRC32 placeholder
        xz.push(0x02); // hdr_size = 12 bytes
        xz.push(0x01); // num_filters = 2!
        xz.extend_from_slice(&[0x03, 0x01, 0x00, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x00]);
        xz.extend_from_slice(&[0u8; 16]);
        let (out, err) = crate::codecs::decode_xz_bounded(&xz, 4096);
        assert!(out.is_none());
        assert_eq!(err.as_deref(), Some("archive:unsupported_filter:xz"));
    }

    #[test]
    fn b5_06_elf_shnum_gt_512_still_computes_logical_end() {
        let mut elf = vec![0u8; 128];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&0u16.to_le_bytes()); // e_phnum
        elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf[60..62].copy_from_slice(&600u16.to_le_bytes()); // e_shnum > 512
        assert!(compute_elf_logical_end(&elf).is_some());
    }

    #[test]
    fn b5_09_stage4_ml_131073_window_stays_bounded() {
        let mut payload = vec![b'a'; 131_073];
        payload[0] = b'^';
        let _ = crate::stage4_ml::score_unknown_script_obfuscation(Path::new("big.py"), &payload);
    }
}

