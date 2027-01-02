# SPDX-License-Identifier: GPL-2.0-only
"""Stage 0 polyglot, extension masquerade, and multi-offset magic carving."""

from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path

from hearthprobe_archive_formats import (
    _carve_zip_lfh_entries,
    _find_tar_in_overlay,
    _find_zip_eocd,
    _is_embedded_tar_header,
    _is_valid_zip_lfh_at,
    inspect_tar_bytes,
    inspect_zip_bytes,
)
from hearthprobe_container_common import (
    DOC_IMAGE_EXTS,
    MAX_CARVE_SCAN_BYTES,
    MAX_CARVED_OBJECTS,
    MAX_FAILED_CARVE_PROBES,
    MAX_MEMBER_BYTES,
    _MAKESELF_MARKERS,
    _ScanState,
    _is_valid_bz2_at,
    _is_valid_elf_at,
    _is_valid_gzip_at,
    _is_valid_jvm_class_at,
    _is_valid_lua_bytecode_at,
    _is_valid_tar_header,
    _is_valid_wasm_at,
    _is_valid_xz_at,
    _looks_like_container,
    _sanitize_display_name,
    _verified_elf_trailer_end,
)

def _find_elf_logical_end(data: bytes) -> int | None:
    """Compute exact logical EOF of an ELF binary from its program & section headers."""
    if not _is_valid_elf_at(data, 0):
        return None
    ei_class = data[4]
    ei_data = data[5]
    wide = ei_class == 2
    endian = "<" if ei_data == 1 else ">"
    hdr_size = 64 if wide else 52
    n = len(data)
    if n < hdr_size:
        return None
    if wide:
        _et, _em, _ev, _ee, e_phoff, e_shoff, _ef, _ehs, e_phentsize, e_phnum, e_shentsize, e_shnum, _esx = (
            struct.unpack_from(endian + "HHIQQQIHHHHHH", data, 16)
        )
        exp_ph, exp_sh = 56, 64
    else:
        _et, _em, _ev, _ee, e_phoff, e_shoff, _ef, _ehs, e_phentsize, e_phnum, e_shentsize, e_shnum, _esx = (
            struct.unpack_from(endian + "HHIIIIIHHHHHH", data, 16)
        )
        exp_ph, exp_sh = 32, 40

    max_end = hdr_size
    if e_phnum > 0 and exp_ph <= e_phentsize <= 256 and 0 < e_phoff < n:
        ph_count = min(e_phnum, 1024, (n - e_phoff) // e_phentsize)
        if ph_count > 0:
            max_end = max(max_end, e_phoff + ph_count * e_phentsize)
        for i in range(ph_count):
            off = e_phoff + i * e_phentsize
            if wide:
                _pt, _pf, p_offset, _pv, _pp, p_filesz = struct.unpack_from(endian + "IIQQQQ", data, off)
            else:
                _pt, p_offset, _pv, _pp, p_filesz = struct.unpack_from(endian + "IIIII", data, off)
            if p_filesz > 0 and p_offset <= n and p_offset + p_filesz <= n:
                max_end = max(max_end, p_offset + p_filesz)

    if e_shnum > 0 and exp_sh <= e_shentsize <= 256 and 0 < e_shoff < n:
        sh_count = min(e_shnum, 512, (n - e_shoff) // e_shentsize)
        if sh_count > 0:
            max_end = max(max_end, e_shoff + sh_count * e_shentsize)
        for i in range(sh_count):
            off = e_shoff + i * e_shentsize
            if wide:
                _sn, sh_type, _sf, _sa, sh_offset, sh_size = struct.unpack_from(endian + "IIQQQQ", data, off)
            else:
                _sn, sh_type, _sf, _sa, sh_offset, sh_size = struct.unpack_from(endian + "IIIIII", data, off)
            if sh_type != 8 and sh_size > 0 and sh_offset <= n and sh_offset + sh_size <= n:
                max_end = max(max_end, sh_offset + sh_size)

    return max_end


_GIF_SCRIPT_MARKERS = (
    b"<?php", b"<script", b"#!/", b"eval(", b"system(",
    b"passthru(", b"shell_exec(", b"exec(", b"new function(",
)


def _inspect_gif_polyglot(data: bytes, vprefix: str, state: _ScanState) -> tuple[bool, set[int]]:
    """Safely parse GIF87a/GIF89a blocks to extract Comment Extensions and post-trailer payloads."""
    n = len(data)
    carved: set[int] = set()
    if n < 14 or not data.startswith((b"GIF89a", b"GIF87a")):
        return False, carved

    packed = data[10]
    pos = 13
    if packed & 0x80:
        gct_size = 3 * (1 << ((packed & 0x07) + 1))
        pos += gct_size
    if pos > n:
        pos = 13

    comments: list[bytes] = []
    trailer_pos: int | None = None
    steps = 0

    while pos < n and steps < 4096:
        steps += 1
        b = data[pos]
        if b == 0x3B:  # GIF Trailer
            trailer_pos = pos
            break
        elif b == 0x21:  # Extension Introducer
            if pos + 2 > n:
                break
            label = data[pos + 1]
            pos += 2
            ext_chunks: list[bytes] = []
            sub_steps = 0
            while pos < n and sub_steps < 1024:
                sub_steps += 1
                blen = data[pos]
                pos += 1
                if blen == 0:
                    break
                if pos + blen > n:
                    ext_chunks.append(data[pos:n])
                    pos = n
                    break
                ext_chunks.append(data[pos : pos + blen])
                pos += blen
            if label == 0xFE and ext_chunks:  # Comment Extension
                comments.append(b"".join(ext_chunks))
        elif b == 0x2C:  # Image Descriptor
            if pos + 10 > n:
                break
            img_packed = data[pos + 9]
            pos += 10
            if img_packed & 0x80:
                lct_size = 3 * (1 << ((img_packed & 0x07) + 1))
                pos += lct_size
            if pos >= n:
                break
            pos += 1  # LZW minimum code size
            sub_steps = 0
            while pos < n and sub_steps < 4096:
                sub_steps += 1
                blen = data[pos]
                pos += 1
                if blen == 0:
                    break
                pos += blen
        else:
            break

    def _guess_script_ext(buf: bytes) -> str:
        low = buf.lower()
        if b"<?php" in low:
            return ".php"
        if b"<script" in low or b"new function(" in low or b"fetch(" in low:
            return ".js"
        if b"#!/" in low:
            return ".sh"
        return ".txt"

    script_hits: list[str] = []

    for idx, cbytes in enumerate(comments[:16]):
        low = cbytes.lower()
        if any(m in low for m in _GIF_SCRIPT_MARKERS):
            ext = _guess_script_ext(cbytes)
            script_hits.append(f"comment[{idx}]({len(cbytes)}B)")
            state.add_view(f"{vprefix}!gif_comment_{idx}{ext}", cbytes)

    if trailer_pos is not None and trailer_pos + 1 < n:
        trailing = data[trailer_pos + 1 :]
        low_tr = trailing.lower()
        if any(m in low_tr for m in _GIF_SCRIPT_MARKERS) or (
            len(trailing.strip()) >= 16 and (b"fetch(" in low_tr or b"curl " in low_tr or b"wget " in low_tr)
        ):
            ext = _guess_script_ext(trailing)
            script_hits.append(f"post_trailer@{trailer_pos + 1}({len(trailing)}B)")
            carved.add(trailer_pos + 1)
            state.add_view(f"{vprefix}!gif_trailer{ext}", trailing)

    # Fallback direct scan for embedded script tags anywhere inside GIF body
    if not script_hits:
        body_low = data[6 : min(n, MAX_CARVE_SCAN_BYTES)].lower()
        for marker in (b"<?php", b"<script", b"#!/bin/", b"#!/usr/bin/"):
            m_idx = body_low.find(marker)
            if m_idx != -1:
                abs_off = 6 + m_idx
                snippet = data[abs_off : min(n, abs_off + state.max_member_bytes)]
                ext = _guess_script_ext(snippet)
                script_hits.append(f"embedded@{abs_off}")
                carved.add(abs_off)
                state.add_view(f"{vprefix}!gif_embedded{ext}", snippet)
                break

    if script_hits:
        state.add_signal(
            "polyglot.gif_embedded_script",
            8.0,
            f"GIF89a/GIF87a image polyglot embeds active script payload: {', '.join(script_hits)}",
        )
        return True, carved
    return False, carved


def _inspect_png_text_chunks(data: bytes, vprefix: str, state: _ScanState) -> None:
    """Walk PNG tEXt / zTXt / iTXt chunks with strict bounds, emitting views for Stage 1/2/3."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return
    pos = 8
    n = len(data)
    steps = 0
    extracted = 0
    while pos + 12 <= n and steps < 4096 and extracted < 16 and state.remaining_bytes > 0:
        steps += 1
        length = struct.unpack_from(">I", data, pos)[0]
        ctype = data[pos + 4 : pos + 8]
        body_end = pos + 8 + length
        chunk_end = body_end + 4
        if ctype == b"IEND":
            break
        if chunk_end <= pos or chunk_end > n:
            break
        body = data[pos + 8 : body_end]

        if ctype == b"tEXt" and len(body) >= 18:
            nul = body.find(b"\x00")
            if nul != -1:
                kw = _sanitize_display_name(body[:nul].decode("latin-1", errors="replace")[:64])
                text = body[nul + 1 :]
                if len(text) >= 16:
                    tag = f"{vprefix}!png_tEXt:{kw}@{pos}"
                    state.add_view(tag, text[:state.max_member_bytes])
                    extracted += 1
                    if _looks_like_container(text):
                        state.recurse(text, tag, 1)
        elif ctype == b"zTXt" and len(body) >= 12:
            nul = body.find(b"\x00")
            if nul != -1 and nul + 2 < len(body) and body[nul + 1] == 0:
                kw = _sanitize_display_name(body[:nul].decode("latin-1", errors="replace")[:64])
                comp_data = body[nul + 2 :]
                out, _ = state.decompress(comp_data, "zlib", state.max_member_bytes)
                if out and len(out) >= 16:
                    tag = f"{vprefix}!png_zTXt:{kw}@{pos}"
                    state.add_view(tag, out, decoded=True)
                    extracted += 1
                    if _looks_like_container(out):
                        state.recurse(out, tag, 1)
        elif ctype == b"iTXt" and len(body) >= 16:
            nul1 = body.find(b"\x00")
            if nul1 != -1 and nul1 + 3 < len(body):
                kw = _sanitize_display_name(body[:nul1].decode("latin-1", errors="replace")[:64])
                comp_flag = body[nul1 + 1]
                comp_method = body[nul1 + 2]
                nul2 = body.find(b"\x00", nul1 + 3)
                nul3 = body.find(b"\x00", nul2 + 1) if nul2 != -1 else -1
                if nul3 != -1 and nul3 + 1 < len(body):
                    raw_payload = body[nul3 + 1 :]
                    payload: bytes | None = None
                    if comp_flag == 1 and comp_method == 0:
                        payload, _ = state.decompress(raw_payload, "zlib", state.max_member_bytes)
                    elif comp_flag == 0:
                        payload = raw_payload[:state.max_member_bytes]
                    if payload and len(payload) >= 16:
                        tag = f"{vprefix}!png_iTXt:{kw}@{pos}"
                        state.add_view(tag, payload, decoded=(comp_flag == 1))
                        extracted += 1
                        if _looks_like_container(payload):
                            state.recurse(payload, tag, 1)

        pos = chunk_end


def _is_escaped_byte(buf: bytes, idx: int) -> bool:
    bs = 0
    p = idx
    while p > 0 and buf[p - 1] == 0x5C:
        bs += 1
        p -= 1
    return (bs % 2) == 1


def _slice_outermost_pdf_dict(cleaned: bytes) -> bytes:
    """Walk backward from the last `>>` respecting escaped `(...)` PDF strings in O(W)."""
    end_dict = cleaned.rfind(b">>")
    if end_dict == -1:
        return cleaned
    escaped_mask = bytearray(len(cleaned))
    run_bs = 0
    for idx, ch in enumerate(cleaned):
        if run_bs & 1:
            escaped_mask[idx] = 1
        run_bs = run_bs + 1 if ch == 0x5C else 0
    depth = 0
    in_paren_rev = 0
    i = end_dict
    while i >= 0:
        b = cleaned[i]
        if not escaped_mask[i]:
            if b == 0x29:
                in_paren_rev += 1
                i -= 1
                continue
            if b == 0x28 and in_paren_rev > 0:
                in_paren_rev -= 1
                i -= 1
                continue
        if in_paren_rev == 0 and i + 1 < len(cleaned):
            pair = cleaned[i : i + 2]
            if pair == b">>":
                depth += 1
                i -= 1
                continue
            if pair == b"<<":
                depth -= 1
                if depth == 0:
                    return cleaned[i : end_dict + 2]
        i -= 1
    return cleaned


def _extract_pdf_stream_dict_stripped(hdr: bytes) -> bytes:
    """Strip `%...` PDF line comments respecting `(...)` escaped literal strings,
    then extract innermost `<< ... >>` dict before `stream`."""
    out = bytearray()
    in_comment = False
    paren_depth = 0
    escaped = False
    for b in hdr:
        if in_comment:
            if b in (0x0A, 0x0D):
                in_comment = False
                out.append(b)
            continue
        if paren_depth > 0:
            out.append(b)
            if escaped:
                escaped = False
            elif b == 0x5C:  # '\\'
                escaped = True
            elif b == 0x28:  # '('
                paren_depth += 1
            elif b == 0x29:  # ')'
                paren_depth -= 1
            continue
        if b == 0x28:
            paren_depth = 1
            out.append(b)
        elif b == 0x25:  # '%'
            in_comment = True
        else:
            out.append(b)
    return _slice_outermost_pdf_dict(bytes(out))


def _decode_pdf_hex_names(buf: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(buf)
    in_name = False
    while i < n:
        b = buf[i]
        if b == 0x2F:
            in_name = True
            out.append(b)
            i += 1
            continue
        if in_name:
            if b in b" \t\r\n()<>[]{}%":
                in_name = False
                out.append(b)
                i += 1
                continue
            if b == 0x23 and i + 2 < n:
                hx = buf[i + 1 : i + 3]
                try:
                    out.append(int(hx.decode("ascii"), 16))
                    i += 3
                    continue
                except (UnicodeDecodeError, ValueError):
                    pass
        out.append(b)
        i += 1
    return bytes(out)


def _pdf_dict_is_image_subtype(hdr_dict: bytes) -> bool:
    """Return True iff `/Subtype /Image` appears at dict depth 1 outside `(...)` strings."""
    i = 0
    depth = 0
    paren_depth = 0
    escaped = False
    n = len(hdr_dict)
    while i < n:
        b = hdr_dict[i]
        if paren_depth > 0:
            if escaped:
                escaped = False
            elif b == 0x5C:
                escaped = True
            elif b == 0x28:
                paren_depth += 1
            elif b == 0x29:
                paren_depth -= 1
            i += 1
            continue
        if b == 0x28:
            paren_depth = 1
            i += 1
            continue
        pair = hdr_dict[i : i + 2]
        if pair == b"<<":
            depth += 1
            i += 2
            continue
        if pair == b">>":
            depth = max(0, depth - 1)
            i += 2
            continue
        if depth == 1 and hdr_dict[i : i + 8] == b"/Subtype":
            pos = i + 8
            while pos < n and hdr_dict[pos] in (0x20, 0x09, 0x0D, 0x0A):
                pos += 1
            if hdr_dict[pos : pos + 6] == b"/Image":
                nxt = hdr_dict[pos + 6 : pos + 7]
                if not nxt or nxt in (b" ", b"\t", b"\r", b"\n", b"/", b">", b"]", b")"):
                    return True
            i = pos
            continue
        i += 1
    return False


def _inspect_pdf_flate_streams(data: bytes, vprefix: str, state: _ScanState) -> None:
    """Bounded PDF /FlateDecode stream extractor mirroring Rust stage0 parity."""
    if not data.startswith(b"%PDF-") or len(data) < 32:
        return
    scan_end = min(len(data), MAX_CARVE_SCAN_BYTES)
    search = 5
    inflated = 0
    probes = 0
    max_probes = 512

    while search < scan_end and inflated < 64 and state.remaining_bytes > 0:
        if probes >= max_probes:
            state.add_limit("archive:pdf_stream_probe_cap")
            break
        probes += 1
        s_pos = data.find(b"stream", search, scan_end)
        if s_pos == -1:
            break
        search = s_pos + 6
        if s_pos > 0 and data[s_pos - 1 : s_pos].isalnum():
            continue
        body_start = s_pos + 6
        if body_start < scan_end and data[body_start] == 0x0D:
            body_start += 1
        if body_start < scan_end and data[body_start] == 0x0A:
            body_start += 1
        elif body_start == s_pos + 6:
            continue

        hdr = _decode_pdf_hex_names(_extract_pdf_stream_dict_stripped(data[max(0, s_pos - 4096) : s_pos]))
        if not (b"/FlateDecode" in hdr or b"/Fl " in hdr or b"/Fl]" in hdr or b"/Fl/" in hdr):
            continue
        if _pdf_dict_is_image_subtype(hdr):
            continue
        is_embedded_file = b"/EmbeddedFile" in hdr

        max_end = min(body_start + state.max_member_bytes, scan_end)
        end_pos = data.find(b"endstream", body_start, max_end)
        if end_pos == -1:
            continue
        raw_stream = data[body_start:end_pos].rstrip(b"\r\n")
        search = end_pos + 9
        if len(raw_stream) < 8:
            continue

        inflated += 1
        # Isolate decompression error sink for speculative PDF /FlateDecode streams
        # (e.g. encrypted, predictor-encoded, or multi-filter PDFs) so decode errors
        # do not pollute state.limits while keeping total extraction budgets bounded.
        probe_state = state.fork_probe()
        out, _ = probe_state.decompress(raw_stream, "zlib", state.max_member_bytes)
        state.total_extracted = max(state.total_extracted, probe_state.total_extracted)
        if out and len(out) >= 16:
            tag = (
                f"{vprefix}!pdf_embedded_flate@{body_start}"
                if is_embedded_file
                else f"{vprefix}!pdf_flate@{body_start}"
            )
            state.add_view(tag, out, decoded=True)
            if _looks_like_container(out):
                state.recurse(out, tag, 1)


def _find_png_logical_end(data: bytes) -> int | None:
    """Compute exact logical EOF after PNG IEND chunk (+4B CRC)."""
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return None
    pos = 8
    n = len(data)
    steps = 0
    while pos + 12 <= n and steps < 4096:
        length = struct.unpack_from(">I", data, pos)[0]
        ctype = data[pos + 4 : pos + 8]
        chunk_end = pos + 12 + length
        if ctype == b"IEND":
            return min(chunk_end, n)
        if chunk_end <= pos or chunk_end > n:
            break
        pos = chunk_end
        steps += 1
    # Fallback for minimal/synthetic PNGs: locate literal IEND + 4B CRC
    iend_pos = data.find(b"IEND", 8)
    if iend_pos != -1 and iend_pos + 8 <= n:
        return iend_pos + 8
    return None



def _check_ext_magic_masquerade(ext: str, data: bytes, state: _ScanState) -> None:
    """1. Extension-vs-Magic Masquerades (at offset 0)."""
    if ext not in DOC_IMAGE_EXTS:
        return
    if _is_valid_elf_at(data, 0):
        state.add_signal(
            "polyglot.ext_magic_masquerade",
            7.5,
            f"ELF executable masquerading with document/image extension '{ext}'",
        )
    elif data.startswith(b"#!") and len(data) >= 8:
        shebang_line = data[:64].split(b"\n", 1)[0]
        if b"/bin/" in shebang_line or b"/usr/" in shebang_line or b"env " in shebang_line:
            state.add_signal(
                "polyglot.ext_magic_masquerade",
                6.5,
                f"Executable shebang script masquerading with extension '{ext}'",
            )
    elif _is_valid_wasm_at(data, 0):
        state.add_signal(
            "polyglot.ext_magic_masquerade",
            7.0,
            f"WebAssembly binary masquerading with extension '{ext}'",
        )
    elif _is_valid_jvm_class_at(data, 0):
        state.add_signal(
            "polyglot.ext_magic_masquerade",
            7.0,
            f"JVM class bytecode masquerading with extension '{ext}'",
        )
    elif _is_valid_lua_bytecode_at(data, 0):
        state.add_signal(
            "polyglot.ext_magic_masquerade",
            7.0,
            f"Lua bytecode masquerading with extension '{ext}'",
        )


def _check_png_outer_polyglot(
    path: Path, data: bytes, vprefix: str, state: _ScanState, carved_offsets: set[int]
) -> bool:
    """2. PNG Outer Carrier + Text/Compressed Chunks + Trailing Overlay (after IEND)."""
    zip_handled = False
    _inspect_png_text_chunks(data, vprefix, state)
    iend_end = _find_png_logical_end(data)
    if iend_end is None or iend_end >= len(data):
        return False
    overlay = data[iend_end:]
    elf_rel = overlay.find(b"\x7fELF")
    if elf_rel != -1 and _is_valid_elf_at(overlay, elf_rel):
        abs_off = iend_end + elf_rel
        carved_offsets.add(abs_off)
        elf_bytes = data[abs_off : abs_off + state.max_member_bytes]
        state.add_signal(
            "polyglot.png_trailing_elf",
            8.5,
            f"PNG image carries trailing ELF binary after IEND at offset {abs_off}",
        )
        state.add_view(f"{vprefix}!png_overlay_elf@{abs_off}", elf_bytes)
    elif b"PK\x03\x04" in overlay:
        pk_rel = overlay.find(b"PK\x03\x04")
        abs_off = iend_end + pk_rel
        eocd = _find_zip_eocd(data, start_hint=abs_off, allow_full_scan=True)
        if eocd is not None:
            carved_offsets.add(abs_off)
            state.add_signal(
                "polyglot.png_trailing_zip",
                7.5,
                f"PNG image carries appended ZIP archive after IEND at offset {abs_off}",
            )
            zip_handled = inspect_zip_bytes(
                data, vprefix, 1, state, root_path=path, outer_polyglot_flagged=True, eocd=eocd
            )
        elif _is_valid_zip_lfh_at(data, abs_off):
            carved_offsets.add(abs_off)
            state.add_signal(
                "polyglot.png_trailing_zip",
                7.5,
                f"PNG image carries appended ZIP archive after IEND at offset {abs_off}",
            )
            zip_handled = _carve_zip_lfh_entries(data, abs_off, vprefix, 1, state)
    if not zip_handled and iend_end not in carved_offsets:
        tar_rel = _find_tar_in_overlay(overlay)
        if tar_rel is not None:
            abs_off = iend_end + tar_rel
            carved_offsets.add(abs_off)
            state.add_signal(
                "polyglot.png_trailing_archive",
                7.5,
                f"PNG image carries trailing TAR archive after IEND at offset {abs_off}",
            )
            inspect_tar_bytes(overlay[tar_rel:], f"{vprefix}!png_overlay_tar@{abs_off}", 1, state)
        elif len(overlay) >= 16 and (
            overlay.startswith(b"#!")
            or _is_valid_gzip_at(overlay, 0)
            or _is_valid_bz2_at(overlay, 0)
            or _is_valid_xz_at(overlay, 0)
        ):
            carved_offsets.add(iend_end)
            state.add_signal(
                "polyglot.png_trailing_overlay",
                6.5,
                f"PNG image carries executable/compressed trailing overlay at offset {iend_end}",
            )
            state.add_view(f"{vprefix}!png_overlay@{iend_end}", overlay)
            if _looks_like_container(overlay):
                state.recurse(overlay, f"{vprefix}!png_overlay@{iend_end}", 1)
    return zip_handled


def _check_jpeg_outer_polyglot(
    path: Path, data: bytes, vprefix: str, state: _ScanState, carved_offsets: set[int]
) -> bool:
    """3. JPEG Outer Carrier + Trailing Overlay (after 0xFF 0xD9)."""
    zip_handled = False
    eoi = data.rfind(b"\xff\xd9")
    if eoi == -1 or eoi + 2 + 16 > len(data):
        return False
    overlay = data[eoi + 2 :]
    elf_rel = overlay.find(b"\x7fELF")
    if elf_rel != -1 and _is_valid_elf_at(overlay, elf_rel):
        abs_off = eoi + 2 + elf_rel
        carved_offsets.add(abs_off)
        state.add_signal(
            "polyglot.jpeg_trailing_elf",
            8.5,
            f"JPEG image carries trailing ELF binary after EOI at offset {abs_off}",
        )
        state.add_view(f"{vprefix}!jpeg_overlay_elf@{abs_off}", data[abs_off:])
    elif b"PK\x03\x04" in overlay:
        pk_rel = overlay.find(b"PK\x03\x04")
        abs_off = eoi + 2 + pk_rel
        eocd = _find_zip_eocd(data, start_hint=abs_off, allow_full_scan=True)
        if eocd is not None:
            carved_offsets.add(abs_off)
            state.add_signal(
                "polyglot.jpeg_trailing_zip",
                7.5,
                f"JPEG image carries appended ZIP archive after EOI at offset {abs_off}",
            )
            zip_handled = inspect_zip_bytes(
                data, vprefix, 1, state, root_path=path, outer_polyglot_flagged=True, eocd=eocd
            )
        elif _is_valid_zip_lfh_at(data, abs_off):
            carved_offsets.add(abs_off)
            state.add_signal(
                "polyglot.jpeg_trailing_zip",
                7.5,
                f"JPEG image carries appended ZIP archive after EOI at offset {abs_off}",
            )
            zip_handled = _carve_zip_lfh_entries(data, abs_off, vprefix, 1, state)
    if not zip_handled:
        tar_rel = _find_tar_in_overlay(overlay)
        if tar_rel is not None:
            abs_off = eoi + 2 + tar_rel
            carved_offsets.add(abs_off)
            state.add_signal(
                "polyglot.jpeg_trailing_archive",
                7.5,
                f"JPEG image carries trailing TAR archive after EOI at offset {abs_off}",
            )
            inspect_tar_bytes(overlay[tar_rel:], f"{vprefix}!jpeg_overlay_tar@{abs_off}", 1, state)
    return zip_handled


def _check_elf_outer_polyglot(
    path: Path, data: bytes, vprefix: str, state: _ScanState, carved_offsets: set[int]
) -> bool:
    """3c. ELF Outer Carrier + Embedded ZIP / Archive / Script Triple Polyglot (after elf_end)."""
    zip_handled = False
    elf_end = _find_elf_logical_end(data)
    if elf_end is None or elf_end + 16 > len(data):
        return False
    wide_sh = data[4] == 2
    end_sh = "little" if data[5] == 1 else "big"
    if len(data) >= (64 if wide_sh else 52):
        shnum_v = int.from_bytes(data[60:62] if wide_sh else data[48:50], end_sh)
        if shnum_v > 512:
            state.add_limit("elf:unmapped_trailing_overlay_limit")
    trailer_end = _verified_elf_trailer_end(data, elf_end)
    scan_start = trailer_end if trailer_end is not None else elf_end
    if scan_start + 16 > len(data):
        return False
    overlay = data[scan_start:]
    scan_lim = min(len(data), scan_start + MAX_CARVE_SCAN_BYTES)

    # 1) Embedded ZIP
    search_pos = scan_start
    pk_probes = 0
    while search_pos < scan_lim and pk_probes < 8:
        pk_pos = data.find(b"PK\x03\x04", search_pos, scan_lim)
        if pk_pos == -1:
            break
        search_pos = pk_pos + 4
        pk_probes += 1
        if not _is_valid_zip_lfh_at(data, pk_pos):
            continue
        carved_offsets.add(pk_pos)
        state.add_signal(
            "polyglot.elf_embedded_archive_or_script",
            8.0,
            f"ELF binary carries embedded ZIP archive after logical EOF at offset {pk_pos}",
        )
        eocd = _find_zip_eocd(data, start_hint=pk_pos, allow_full_scan=True)
        if eocd is not None:
            zip_handled = inspect_zip_bytes(
                data,
                f"{vprefix}!elf_polyglot_zip@{pk_pos}",
                1,
                state,
                root_path=path,
                outer_polyglot_flagged=True,
                eocd=eocd,
            )
        if not zip_handled:
            zip_handled = _carve_zip_lfh_entries(
                data, pk_pos, f"{vprefix}!elf_polyglot_zip@{pk_pos}", 1, state
            )
        break

    # 2) Embedded TAR after scan_start
    if not zip_handled:
        tar_rel = _find_tar_in_overlay(overlay)
        if tar_rel is not None:
            abs_off = scan_start + tar_rel
            carved_offsets.add(abs_off)
            state.add_signal(
                "polyglot.elf_embedded_archive_or_script",
                8.0,
                f"ELF binary carries embedded TAR archive after logical EOF at offset {abs_off}",
            )
            inspect_tar_bytes(overlay[tar_rel:], f"{vprefix}!elf_polyglot_tar@{abs_off}", 1, state)

    # 3) Embedded compressed stream (GZIP/BZ2/XZ) or active script after scan_start
    if not carved_offsets:
        for magic, codec, validator in (
            (b"\x1f\x8b\x08", "gzip", _is_valid_gzip_at),
            (b"BZh", "bz2", _is_valid_bz2_at),
            (b"\xfd7zXZ\x00", "lzma", _is_valid_xz_at),
        ):
            m_pos = data.find(magic, scan_start, min(scan_lim, scan_start + 65536))
            if m_pos != -1 and validator(data, m_pos):
                sub = data[m_pos : min(len(data), m_pos + state.max_member_bytes)]
                probe_state = state.fork_probe()
                out, _ = probe_state.decompress(sub, codec, state.max_member_bytes)
                state.total_extracted = max(state.total_extracted, probe_state.total_extracted)
                if out and len(out) >= 16:
                    carved_offsets.add(m_pos)
                    state.add_signal(
                        "polyglot.elf_embedded_archive_or_script",
                        8.0,
                        f"ELF binary carries embedded {codec} stream after logical EOF at offset {m_pos}",
                    )
                    sub_vname = f"{vprefix}!elf_polyglot_{codec}@{m_pos}"
                    state.add_view(sub_vname, out, decoded=True)
                    if _looks_like_container(out):
                        state.recurse(out, sub_vname, 1)
                    break

    if not carved_offsets:
        ov_low = overlay[: min(len(overlay), 65536)].lower()
        for smark, sext in ((b"#!/bin/", ".sh"), (b"#!/usr/bin/", ".sh"), (b"<script", ".js"), (b"<?php", ".php")):
            s_rel = ov_low.find(smark)
            if s_rel != -1:
                abs_off = scan_start + s_rel
                carved_offsets.add(abs_off)
                state.add_signal(
                    "polyglot.elf_embedded_archive_or_script",
                    8.0,
                    f"ELF binary carries embedded script ({smark.decode('ascii')}) after logical EOF at offset {abs_off}",
                )
                state.add_view(
                    f"{vprefix}!elf_polyglot_script@{abs_off}{sext}",
                    data[abs_off : min(len(data), abs_off + state.max_member_bytes)],
                )
                break
    return zip_handled


def _check_pdf_outer_polyglot(
    path: Path, data: bytes, vprefix: str, state: _ScanState, carved_offsets: set[int]
) -> bool:
    """4. PDF Outer Carrier + /FlateDecode Streams + Appended/Embedded ZIP / Embedded ELF."""
    zip_handled = False
    _inspect_pdf_flate_streams(data, vprefix, state)
    eof_pos = data.rfind(b"%%EOF")
    scan_lim = min(len(data), MAX_CARVE_SCAN_BYTES)
    search_pos = 5
    pk_probes = 0
    while search_pos < scan_lim and pk_probes < 8:
        pk_pos = data.find(b"PK\x03\x04", search_pos, scan_lim)
        if pk_pos == -1:
            break
        search_pos = pk_pos + 4
        pk_probes += 1
        if not _is_valid_zip_lfh_at(data, pk_pos):
            continue
        eocd = _find_zip_eocd(data, start_hint=pk_pos, allow_full_scan=True)
        carved_offsets.add(pk_pos)
        where = "after %%EOF" if (eof_pos != -1 and pk_pos > eof_pos) else "embedded"
        state.add_signal(
            "polyglot.pdf_appended_zip",
            7.5,
            f"PDF document contains {where} ZIP archive at offset {pk_pos}",
        )
        if eocd is not None:
            zip_handled = inspect_zip_bytes(
                data, vprefix, 1, state, root_path=path, outer_polyglot_flagged=True, eocd=eocd
            )
        if not zip_handled:
            zip_handled = _carve_zip_lfh_entries(data, pk_pos, vprefix, 1, state)
        break
    elf_pos = data.find(b"\x7fELF", 5)
    if elf_pos != -1 and _is_valid_elf_at(data, elf_pos):
        carved_offsets.add(elf_pos)
        state.add_signal(
            "polyglot.pdf_embedded_elf",
            8.5,
            f"PDF document contains embedded ELF binary at offset {elf_pos}",
        )
        state.add_view(f"{vprefix}!pdf_carved_elf@{elf_pos}", data[elf_pos:])
    return zip_handled


def _check_shell_wrapped_elf(
    data: bytes, vprefix: str, state: _ScanState, carved_offsets: set[int]
) -> None:
    """5. Shell Script (`#!`) Embedding ELF (Makeself / SFX Pattern)."""
    scan_limit = min(len(data), MAX_CARVE_SCAN_BYTES)
    search_pos = 2
    while search_pos < scan_limit:
        elf_pos = data.find(b"\x7fELF", search_pos, scan_limit)
        if elf_pos == -1:
            break
        if _is_valid_elf_at(data, elf_pos):
            carved_offsets.add(elf_pos)
            elf_bytes = data[elf_pos : elf_pos + state.max_member_bytes]
            state.add_view(f"{vprefix}!shell_carved_elf@{elf_pos}", elf_bytes)
            stub_low = data[: min(elf_pos, 16384)].lower()
            hits = [m.decode("ascii") for m in _MAKESELF_MARKERS if m in stub_low]
            if len(hits) >= 2 or any(k in stub_low for k in (b"tail", b"dd ", b"/tmp")):
                state.add_signal(
                    "polyglot.shell_wrapped_elf",
                    7.5,
                    f"Shell script embeds ELF binary at offset {elf_pos} (stub markers: {', '.join(hits[:4])})",
                )
            else:
                state.add_signal(
                    "polyglot.embedded_elf",
                    5.5,
                    f"Shell script embeds ELF binary at offset {elf_pos}",
                )
            break
        search_pos = elf_pos + 4


def _check_outer_masquerades_and_polyglots(
    path: Path,
    data: bytes,
    vprefix: str,
    state: _ScanState,
) -> tuple[bool, set[int]]:
    """Detect extension masquerades, PNG/JPEG/PDF trailing overlays, and shell-wrapped ELFs.

    Returns (zip_already_handled, carved_offsets_set).
    """
    ext = path.suffix.lower()
    zip_handled = False
    carved_offsets: set[int] = set()

    _check_ext_magic_masquerade(ext, data, state)

    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        zip_handled = _check_png_outer_polyglot(path, data, vprefix, state, carved_offsets) or zip_handled

    if data.startswith(b"\xff\xd8\xff") and len(data) > 32:
        zip_handled = _check_jpeg_outer_polyglot(path, data, vprefix, state, carved_offsets) or zip_handled

    if data.startswith((b"GIF89a", b"GIF87a")):
        _gif_hit, gif_carved = _inspect_gif_polyglot(data, vprefix, state)
        carved_offsets.update(gif_carved)

    if _is_valid_elf_at(data, 0):
        zip_handled = _check_elf_outer_polyglot(path, data, vprefix, state, carved_offsets) or zip_handled

    if data.startswith(b"%PDF-"):
        zip_handled = _check_pdf_outer_polyglot(path, data, vprefix, state, carved_offsets) or zip_handled

    if data.startswith(b"#!"):
        _check_shell_wrapped_elf(data, vprefix, state, carved_offsets)

    return zip_handled, carved_offsets


def _is_pe_uefi_host(data: bytes) -> bool:
    """True only for valid PE/COFF UEFI images (Subsystem 10=APP, 11=BOOT, 12=RUNTIME)."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    pe_off = int.from_bytes(data[0x3C:0x40], "little")
    if pe_off < 0x40 or pe_off + 24 + 70 > len(data):
        return False
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return False
    opt_off = pe_off + 24
    opt_magic = int.from_bytes(data[opt_off : opt_off + 2], "little")
    if opt_magic not in (0x010B, 0x020B):
        return False
    subsystem = int.from_bytes(data[opt_off + 68 : opt_off + 70], "little")
    return subsystem in (10, 11, 12)


_LINUX_HOST_EM = frozenset({3, 8, 20, 21, 22, 40, 62, 183, 243, 258})


def _is_elf_et_rel_or_non_host_at(data: bytes, idx: int) -> bool:
    """True when an ELF header at `idx` is ET_REL (1) or a non-Linux DSP/MCU e_machine."""
    if idx + 20 > len(data):
        return False
    ei_data = data[idx + 5]
    if ei_data not in (1, 2):
        return False
    endian = "little" if ei_data == 1 else "big"
    e_type = int.from_bytes(data[idx + 16 : idx + 18], endian)
    e_machine = int.from_bytes(data[idx + 18 : idx + 20], endian)
    return e_type == 1 or e_machine not in _LINUX_HOST_EM


def _pe_logical_end(data: bytes) -> int | None:
    """Compute logical EOF of a PE/COFF file from section headers."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    pe_off = int.from_bytes(data[0x3C:0x40], "little")
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return None
    num_sec = int.from_bytes(data[pe_off + 6 : pe_off + 8], "little")
    opt_sz = int.from_bytes(data[pe_off + 20 : pe_off + 22], "little")
    sec_off = pe_off + 24 + opt_sz
    max_end = sec_off + num_sec * 40
    if max_end > len(data) or num_sec > 96:
        return None
    for i in range(num_sec):
        so = sec_off + i * 40
        raw_sz = int.from_bytes(data[so + 16 : so + 20], "little")
        raw_ptr = int.from_bytes(data[so + 20 : so + 24], "little")
        if raw_sz > 0 and raw_ptr + raw_sz <= len(data):
            max_end = max(max_end, raw_ptr + raw_sz)
    return max_end


def _is_verified_firmware_embedded_elf(data: bytes, idx: int) -> bool:
    """True only for non-exec ARM blobs inside QCA-ATH* board-data or MIPS32 BE bare-metal inside CNIC bootoct."""
    if idx + 52 > len(data):
        return False
    ei_class = data[idx + 4]
    ei_data = data[idx + 5]
    ei_osabi = data[idx + 7]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return False
    endian = "little" if ei_data == 1 else "big"
    e_machine = int.from_bytes(data[idx + 18 : idx + 20], endian)
    wide = ei_class == 2
    e_phoff = int.from_bytes(data[idx + (32 if wide else 28) : idx + (40 if wide else 32)], endian)
    e_phent = int.from_bytes(data[idx + (54 if wide else 42) : idx + (56 if wide else 44)], endian)
    e_phnum = int.from_bytes(data[idx + (56 if wide else 44) : idx + (58 if wide else 46)], endian)
    ph_min = 56 if wide else 32
    if e_phnum == 0 or e_phent < ph_min or e_phnum > 64:
        return False
    has_exec = False
    has_interp = False
    for i in range(e_phnum):
        poff = idx + e_phoff + i * e_phent
        if poff + ph_min > len(data):
            return False
        if wide:
            p_type, p_flags = struct.unpack_from(("<" if ei_data == 1 else ">") + "II", data, poff)
        else:
            p_type = struct.unpack_from(("<" if ei_data == 1 else ">") + "I", data, poff)[0]
            p_flags = struct.unpack_from(("<" if ei_data == 1 else ">") + "I", data, poff + 24)[0]
        if p_type == 3:
            has_interp = True
        if p_type == 1 and (p_flags & 1):
            has_exec = True
    # (a) Qualcomm ath11k/ath12k board-data container: QCA-ATH* header + non-exec ARM ELF (osabi=97)
    if data.startswith(b"QCA-ATH") and ei_osabi == 97 and e_machine == 40 and not has_exec and not has_interp:
        return True
    # (b) Cavium LiquidIO Octeon NIC firmware: CNIC + bootoct header + BE MIPS32 bare-metal ELF, zero cribs in full slice
    if data.startswith(b"CNIC") and b"bootoct" in data[:64] and ei_class == 1 and ei_data == 2 and e_machine == 8 and not has_interp:
        sample = data[idx : min(len(data), idx + MAX_MEMBER_BYTES)]
        if not any(c in sample for c in (b"/bin/sh", b"memfd_create", b"execveat", b"LD_PRELOAD", b"/dev/tcp/")):
            return True
    return False


def _compute_root_elf_carve_start(data: bytes, scan_len: int) -> int | None:
    """Return overlay carve start for root ELFs, or None when truncated/no overlay exists."""
    wide_r = data[4] == 2
    end_r = "little" if data[5] == 1 else "big"
    if len(data) >= (64 if wide_r else 52):
        r_shoff = int.from_bytes(data[40:48] if wide_r else data[32:36], end_r)
        r_shnum = int.from_bytes(data[60:62] if wide_r else data[48:50], end_r)
        if r_shnum > 0 and r_shoff >= len(data):
            return None
    elf_end = _find_elf_logical_end(data)
    if elf_end is None or elf_end >= scan_len:
        return None
    trailer_end = _verified_elf_trailer_end(data, elf_end)
    if trailer_end is not None:
        return None if trailer_end >= scan_len else trailer_end
    return elf_end


def _carve_embedded_elfs(
    data: bytes,
    vprefix: str,
    state: _ScanState,
    already_carved: set[int],
    carve_start: int,
    scan_len: int,
) -> None:
    """Carve non-zero embedded ELF images, skipping ET_REL, non-host ISAs, firmware, and UEFI PE bodies."""
    is_uefi_host = _is_pe_uefi_host(data)
    uefi_pe_end = _pe_logical_end(data) if is_uefi_host else None
    pos = max(4, carve_start)
    while pos < scan_len and state.carved_objects < MAX_CARVED_OBJECTS:
        idx = data.find(b"\x7fELF", pos, scan_len)
        if idx == -1:
            break
        pos = idx + 4
        if idx in already_carved or not _is_valid_elf_at(data, idx):
            continue
        skip_uefi = is_uefi_host and uefi_pe_end is not None and idx < uefi_pe_end
        if _is_elf_et_rel_or_non_host_at(data, idx) or skip_uefi or _is_verified_firmware_embedded_elf(data, idx):
            already_carved.add(idx)
            continue
        already_carved.add(idx)
        state.carved_objects += 1
        state.add_signal(
            "carve.embedded_elf",
            6.5,
            f"Embedded ELF binary carved at non-zero offset {idx}",
        )
        state.add_view(f"{vprefix}!carved_elf@{idx}", data[idx : idx + state.max_member_bytes])


def _carve_non_zero_magics(
    data: bytes,
    vprefix: str,
    depth: int,
    state: _ScanState,
    already_carved: set[int],
    *,
    is_root_elf: bool = False,
) -> None:
    """Linear multi-offset magic carver for embedded binaries, bytecode, and archives."""
    scan_len = min(len(data), MAX_CARVE_SCAN_BYTES)
    if scan_len < 16:
        return

    # For root ELF executables, restrict multi-offset carving to trailing overlays beyond elf_end
    # (avoids false hits on glibc .rodata ELFMAG templates or truncated multi-MB ELFs while catching overlays)
    carve_start = 1
    if is_root_elf:
        resolved = _compute_root_elf_carve_start(data, scan_len)
        if resolved is None:
            return
        carve_start = resolved

    # 1. Embedded ELF at non-zero offsets (skip ET_REL, non-host ISAs, verified firmware containers, and inside UEFI PE body)
    _carve_embedded_elfs(data, vprefix, state, already_carved, carve_start, scan_len)

    # 2. Embedded WebAssembly (\x00asm\x01\x00\x00\x00)
    pos = carve_start
    while pos < scan_len and state.carved_objects < MAX_CARVED_OBJECTS:
        idx = data.find(b"\x00asm\x01\x00\x00\x00", pos, scan_len)
        if idx == -1:
            break
        pos = idx + 8
        if idx in already_carved:
            continue
        already_carved.add(idx)
        state.carved_objects += 1
        state.add_signal("carve.embedded_wasm", 5.5, f"Embedded WASM module carved at offset {idx}")
        state.add_view(f"{vprefix}!carved_wasm@{idx}", data[idx : idx + state.max_member_bytes])

    # 3. Embedded JVM .class (\xca\xfe\xba\xbe with valid major version)
    pos = carve_start
    while pos < scan_len and state.carved_objects < MAX_CARVED_OBJECTS:
        idx = data.find(b"\xca\xfe\xba\xbe", pos, scan_len)
        if idx == -1:
            break
        pos = idx + 4
        if idx in already_carved:
            continue
        if _is_valid_jvm_class_at(data, idx):
            already_carved.add(idx)
            state.carved_objects += 1
            state.add_signal("carve.embedded_jvm_class", 5.0, f"Embedded JVM class carved at offset {idx}")
            state.add_view(f"{vprefix}!carved_class@{idx}", data[idx : idx + state.max_member_bytes])

    # 4. Embedded Lua bytecode (\x1bLua)
    pos = carve_start
    while pos < scan_len and state.carved_objects < MAX_CARVED_OBJECTS:
        idx = data.find(b"\x1bLua", pos, scan_len)
        if idx == -1:
            break
        pos = idx + 4
        if idx in already_carved:
            continue
        if _is_valid_lua_bytecode_at(data, idx):
            already_carved.add(idx)
            state.carved_objects += 1
            state.add_signal("carve.embedded_luac", 5.0, f"Embedded Lua bytecode carved at offset {idx}")
            state.add_view(f"{vprefix}!carved_luac@{idx}", data[idx : idx + state.max_member_bytes])

    # 5. Embedded ZIP (`PK\x03\x04`) and TAR (`ustar`) at non-zero offsets (e.g. tail-padded containers)
    if depth + 1 >= state.max_recursion_depth:
        return

    def _merge_speculative(probe_state: _ScanState) -> None:
        state.total_extracted = max(state.total_extracted, probe_state.total_extracted)
        state.members_inspected = max(state.members_inspected, probe_state.members_inspected)
        state.carved_objects = max(state.carved_objects, probe_state.carved_objects)
        for code, sev, detail in probe_state.signals:
            state.add_signal(code, sev, detail)
        for vname, vbytes in probe_state.extracted_views:
            digest = hashlib.blake2b(vbytes, digest_size=12).digest()
            if digest not in state._seen_hashes:
                state._seen_hashes.add(digest)
                state.extracted_views.append((vname, vbytes))
        for k, d in probe_state._nested_depth.items():
            prev = state._nested_depth.get(k)
            if prev is None or d < prev:
                state._nested_depth[k] = d
        for lim in probe_state.limits:
            if lim.startswith(("archive:ratio_exceeded", "archive:path_traversal_rejected")):
                state.add_limit(lim)

    pos = carve_start
    pk_attempts = 0
    while pos < scan_len and state.carved_objects < MAX_CARVED_OBJECTS and pk_attempts < 8:
        idx = data.find(b"PK\x03\x04", pos, scan_len)
        if idx == -1:
            break
        pos = idx + 4
        if idx in already_carved:
            continue
        if not _is_valid_zip_lfh_at(data, idx):
            continue
        pk_attempts += 1
        already_carved.add(idx)
        state.carved_objects += 1
        eocd = _find_zip_eocd(data, start_hint=idx, allow_full_scan=True)
        probe_state = state.fork_probe(copy_dedup=True)
        parsed = False
        if eocd is not None:
            parsed = inspect_zip_bytes(
                data, f"{vprefix}!carved_zip@{idx}", depth + 1, probe_state, outer_polyglot_flagged=True, eocd=eocd
            )
        if not parsed:
            _carve_zip_lfh_entries(data, idx, f"{vprefix}!carved_zip@{idx}", depth + 1, probe_state)
        _merge_speculative(probe_state)
        break

    pos = max(257, carve_start + 257)
    tar_attempts = 0
    while pos < scan_len and state.carved_objects < MAX_CARVED_OBJECTS and tar_attempts < 8:
        idx = data.find(b"ustar", pos, scan_len)
        if idx == -1:
            break
        pos = idx + 5
        tar_off = idx - 257
        if tar_off < carve_start or tar_off in already_carved:
            continue
        tar_attempts += 1
        if _is_embedded_tar_header(data, tar_off):
            already_carved.add(tar_off)
            state.carved_objects += 1
            inspect_tar_bytes(data[tar_off:], f"{vprefix}!carved_tar@{tar_off}", depth + 1, state)
            break

    # 6. Embedded GZIP / BZ2 / XZ streams at non-zero offsets (validated + probe-budgeted + isolated error sink)
    for magic, codec, validator in (
        (b"\x1f\x8b\x08", "gzip", _is_valid_gzip_at),
        (b"BZh", "bz2", _is_valid_bz2_at),
        (b"\xfd7zXZ\x00", "lzma", _is_valid_xz_at),
    ):
        pos = carve_start
        failed_probes = 0
        while (
            pos < scan_len
            and state.carved_objects < MAX_CARVED_OBJECTS
            and failed_probes < MAX_FAILED_CARVE_PROBES
        ):
            idx = data.find(magic, pos, scan_len)
            if idx == -1:
                break
            pos = idx + len(magic)
            if idx in already_carved:
                continue
            if not validator(data, idx):
                continue
            sub = data[idx : min(len(data), idx + state.max_member_bytes)]
            probe_state = state.fork_probe()
            out, _aborted = probe_state.decompress(sub, codec, state.max_member_bytes)
            state.total_extracted = max(state.total_extracted, probe_state.total_extracted)
            if out and len(out) >= 16:
                already_carved.add(idx)
                state.carved_objects += 1
                sub_vname = f"{vprefix}!carved_{codec}@{idx}"
                state.add_view(sub_vname, out, decoded=True)
                if _is_valid_tar_header(out) or _looks_like_container(out):
                    state.recurse(out, sub_vname, depth + 1)
            else:
                failed_probes += 1


