# SPDX-License-Identifier: GPL-2.0-only
"""Stage 0 bounded archive format parsers: ZIP, TAR, AR (.deb), and CPIO."""

from __future__ import annotations

import re
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path

from hearthprobe_container_common import (
    MAX_CARVE_SCAN_BYTES,
    MAX_CARVED_LFH_ENTRIES,
    MAX_CD_ENTRIES_SCANNED,
    MAX_MEMBER_BYTES,
    MAX_MEMBERS_INSPECTED,
    ZIP_PREFIX_BENIGN_EXTS,
    _ScanState,
    _check_and_sanitize_member_name,
    _classify_cred_families,
    _is_valid_elf_at,
    _is_valid_tar_header,
    _looks_like_container,
    _member_priority,
    _sanitize_display_name,
    _tar_checksum_valid,
)

# Tolerant ZIP / PYZ / JAR Inspector (Prefixed + Diluted > 32 + Anti-DoS)
# ---------------------------------------------------------------------------
@dataclass
class _ZipEntry:
    name: str
    safe_name: str
    is_traversal: bool
    method: int
    comp_size: int
    uncomp_size: int
    lfh_offset: int
    flags: int
    crc: int | None


def _is_valid_zip_lfh_at(data: bytes, pos: int) -> bool:
    """Validate a ZIP Local File Header (`PK\\x03\\x04`) at offset `pos`."""
    rem = len(data) - pos
    if rem < 30 or data[pos : pos + 4] != b"PK\x03\x04":
        return False
    ver_need, _flags, method, _mtime, _mdate, _crc, _comp, _uncomp, name_len, extra_len = (
        struct.unpack_from("<HHHHHIIIHH", data, pos + 4)
    )
    if ver_need > 63 or method not in (0, 8, 12, 14, 93):
        return False
    if not (1 <= name_len <= 512) or extra_len > 4096:
        return False
    if pos + 30 + name_len + extra_len > len(data):
        return False
    name_bytes = data[pos + 30 : pos + 30 + name_len]
    return all(b >= 0x20 for b in name_bytes)


def _in_translation(data: bytes, pos: int) -> bool:
    """Confirm that a word occurs inside an indexed GNU MO translation."""
    order = {b"\xde\x12\x04\x95": "<", b"\x95\x04\x12\xde": ">"}.get(data[:4])
    if not order or len(data) < 28:
        return False
    version, count, originals, table = struct.unpack_from(order + "4I", data, 4)
    end = table + 8 * count
    if not (version == 0 and 28 <= originals and originals + 8 * count <= table and end <= len(data)):
        return False
    # Only accept a descriptor we can verify directly. Unsorted or partial
    # catalogs may miss this check and keep their normal archive assessment.
    low, high = 0, count
    while low < high:
        mid = (low + high) // 2
        length, start = struct.unpack_from(order + "2I", data, table + 8 * mid)
        if start > pos:
            high = mid
        elif start + length <= pos:
            low = mid + 1
        else:
            return (end <= start and pos + 6 <= start + length < len(data)
                    and data[start + length] == 0)
    return False


def _is_embedded_tar_header(data: bytes, offset: int = 0) -> bool:
    """Distinguish localized text from a header at an arbitrary offset."""
    header = data[offset:offset+512]
    if not _is_valid_tar_header(header):
        return False
    # Retain POSIX, GNU, checksum-only and damaged headers with supporting
    # fields. At known container boundaries the parser handles them directly.
    if header[257:263] != b"ustar " or header[263:265] == b" \0" or _tar_checksum_valid(header):
        return True
    size = header[124:136]
    if _parse_tar_size(size) >= 0 and (size.strip() or not header.isascii() or b"\0" in header):
        return True
    for start, stop in ((100, 108), (108, 116), (116, 124), (136, 148), (148, 156)):
        field = header[start:stop].rstrip(b"\0 ").strip()
        if field and all(48 <= ch <= 55 for ch in field):
            return True
    if b"\0" in header and not _in_translation(data, offset + 257):
        return True
    # A fixed 512-byte window can bisect a character at either end. Extend
    # only over continuation bytes, then strictly decode the whole window.
    start, end = offset, offset + 512
    while start > max(0, offset - 3) and data[start] & 0xc0 == 0x80:
        start -= 1
    while end < min(len(data), offset + 515) and data[end] & 0xc0 == 0x80:
        end += 1
    try:
        text = data[start:end].decode("utf-8")
    except UnicodeDecodeError:
        return True
    return any(not ch.isprintable() and ch not in "\0\t\r\n\f"
               and not (ord(ch) >= 160 and ch.isspace()) for ch in text)


def _find_tar_in_overlay(overlay: bytes, max_scan: int = 65536) -> int | None:
    """Locate a valid POSIX/GNU TAR header at offset 0 or via `ustar` carving inside `overlay`."""
    if len(overlay) < 512:
        return None
    if _is_embedded_tar_header(overlay):
        return 0
    limit = min(len(overlay), max_scan)
    pos = 257
    probes = 0
    while pos < limit and probes < 16:
        idx = overlay.find(b"ustar", pos, limit)
        if idx == -1:
            break
        pos = idx + 5
        probes += 1
        tar_off = idx - 257
        if tar_off >= 0 and _is_embedded_tar_header(overlay, tar_off):
            return tar_off
    return None


def _parse_zip64_extra(
    extra_bytes: bytes,
    uncomp_size: int,
    comp_size: int,
    lfh_offset: int | None = None,
    disk_start: int | None = None,
) -> tuple[int, int, int | None]:
    """Parse ZIP64 Extended Information Extra Field (header ID `0x0001`).

    Per APPNOTE.TXT Section 4.5.3, 8-byte fields appear in fixed order strictly for
    corresponding 32-bit sentinel (`0xFFFFFFFF`) values.
    """
    elen = len(extra_bytes)
    pos = 0
    steps = 0
    while pos + 4 <= elen and steps < 32:
        steps += 1
        header_id, data_size = struct.unpack_from("<HH", extra_bytes, pos)
        field_start = pos + 4
        field_end = field_start + data_size
        if field_end > elen:
            break
        if header_id == 0x0001:
            epos = field_start
            if uncomp_size == 0xFFFFFFFF and epos + 8 <= field_end:
                uncomp_size = struct.unpack_from("<Q", extra_bytes, epos)[0]
                epos += 8
            if comp_size == 0xFFFFFFFF and epos + 8 <= field_end:
                comp_size = struct.unpack_from("<Q", extra_bytes, epos)[0]
                epos += 8
            if lfh_offset is not None and lfh_offset == 0xFFFFFFFF and epos + 8 <= field_end:
                lfh_offset = struct.unpack_from("<Q", extra_bytes, epos)[0]
                epos += 8
            if disk_start is not None and disk_start == 0xFFFF and epos + 4 <= field_end:
                epos += 4
            break
        pos = field_end
    return uncomp_size, comp_size, lfh_offset


def _resolve_zip64_eocd(
    data: bytes,
    eocd_pos: int,
    total_entries: int,
    cd_size: int,
    cd_offset: int,
) -> tuple[int, int, int]:
    """Resolve ZIP64 EOCD sentinels (`0xFFFF` / `0xFFFFFFFF`) via `PK\\x06\\x07` + `PK\\x06\\x06`."""
    if total_entries != 0xFFFF and cd_size != 0xFFFFFFFF and cd_offset != 0xFFFFFFFF:
        return total_entries, cd_size, cd_offset
    z64_pos = -1
    if eocd_pos >= 20 and data[eocd_pos - 20 : eocd_pos - 16] == b"PK\x06\x07":
        cand_off = struct.unpack_from("<Q", data, eocd_pos - 12)[0]
        if cand_off + 56 <= eocd_pos and data[cand_off : cand_off + 4] == b"PK\x06\x06":
            z64_pos = cand_off
    if z64_pos == -1:
        # Fallback for prefixed ZIP64: search backward near EOCD for PK\x06\x06
        scan_lo = max(0, eocd_pos - 4096)
        found = data.rfind(b"PK\x06\x06", scan_lo, eocd_pos)
        if found != -1 and found + 56 <= eocd_pos:
            z64_pos = found
    if z64_pos != -1:
        _disk_entries64, total64, cd_size64, cd_offset64 = struct.unpack_from("<QQQQ", data, z64_pos + 24)
        if total_entries == 0xFFFF:
            total_entries = total64
        if cd_size == 0xFFFFFFFF:
            cd_size = cd_size64
        if cd_offset == 0xFFFFFFFF:
            cd_offset = cd_offset64
    return total_entries, cd_size, cd_offset


def _find_zip_eocd(
    data: bytes,
    *,
    start_hint: int = 0,
    allow_full_scan: bool = False,
) -> tuple[int, int, int, int] | None:
    """Locate ZIP EOCD (`PK\\x05\\x06`) in the final 66 KiB, or optionally anywhere after `start_hint`.

    Returns (eocd_pos, total_entries, cd_size, cd_offset) or None.
    """
    n = len(data)
    if n < 22:
        return None
    search_start = max(start_hint, n - 65557)
    pos = n - 22
    fallback: tuple[int, int, int, int] | None = None
    while pos >= search_start:
        idx = data.rfind(b"PK\x05\x06", search_start, pos + 4)
        if idx == -1:
            break
        if idx + 22 <= n:
            (
                _disk,
                _cd_disk,
                _disk_entries,
                total_entries,
                cd_size,
                cd_offset,
                comment_len,
            ) = struct.unpack_from("<HHHHIIH", data, idx + 4)
            total_entries, cd_size, cd_offset = _resolve_zip64_eocd(
                data, idx, total_entries, cd_size, cd_offset
            )
            if idx + 22 + comment_len == n:
                direct_ok = cd_offset + 4 <= n and data[cd_offset : cd_offset + 4] == b"PK\x01\x02"
                delta_ok = cd_size <= idx and data[idx - cd_size : idx - cd_size + 4] == b"PK\x01\x02"
                if (cd_size > 0 and (direct_ok or delta_ok)) or (total_entries == 0 and comment_len >= 16):
                    return idx, total_entries, cd_size, cd_offset
            if fallback is None and 0 < cd_size <= idx and idx + 22 <= n:
                fallback = (idx, total_entries, cd_size, cd_offset)
        pos = idx - 1
    if fallback is not None or not allow_full_scan:
        return fallback

    # Arbitrary-trailer polyglot scan: locate PK\x05\x06 anywhere after start_hint (bounded)
    scan_end = min(n, max(0, start_hint) + MAX_CARVE_SCAN_BYTES)
    scan_pos = max(0, start_hint)
    probes = 0
    while scan_pos + 22 <= scan_end and probes < 32:
        idx = data.find(b"PK\x05\x06", scan_pos, scan_end)
        if idx == -1 or idx + 22 > n:
            break
        scan_pos = idx + 4
        probes += 1
        (
            _disk,
            _cd_disk,
            _disk_entries,
            total_entries,
            cd_size,
            cd_offset,
            _comment_len,
        ) = struct.unpack_from("<HHHHIIH", data, idx + 4)
        total_entries, cd_size, cd_offset = _resolve_zip64_eocd(
            data, idx, total_entries, cd_size, cd_offset
        )
        if cd_size <= 0 or cd_size > idx:
            continue
        cd_start_cand = idx - cd_size
        if (
            cd_start_cand >= start_hint
            and data[cd_start_cand : cd_start_cand + 4] == b"PK\x01\x02"
        ) or data.find(b"PK\x01\x02", start_hint, idx) != -1:
            return idx, total_entries, cd_size, cd_offset
    return None


def _parse_zip_central_directory(
    data: bytes,
    eocd_pos: int,
    total_entries: int,
    cd_size: int,
    cd_offset: int,
    state: _ScanState,
) -> tuple[list[_ZipEntry], int]:
    """Parse up to state.max_cd_entries_scanned Central Directory entries, handling prefixed ZIPs."""
    # Compute base_offset for prefixed ZIPs (e.g. .pyz, PDF+ZIP, shell+ZIP)
    base_offset = 0
    actual_cd_start = cd_offset
    computed_start = eocd_pos - cd_size
    if 0 <= computed_start < len(data) and data[computed_start : computed_start + 4] == b"PK\x01\x02":
        actual_cd_start = computed_start
        base_offset = computed_start - cd_offset
        if base_offset < 0:
            base_offset = 0
            actual_cd_start = cd_offset
    elif not (0 <= cd_offset < len(data) and data[cd_offset : cd_offset + 4] == b"PK\x01\x02"):
        # Fallback: locate first PK\x01\x02 before eocd_pos
        found = data.find(b"PK\x01\x02", 0, eocd_pos)
        if found == -1:
            return [], 0
        actual_cd_start = found
        base_offset = max(0, found - cd_offset)

    entries: list[_ZipEntry] = []
    pos = actual_cd_start
    cd_end = min(len(data), actual_cd_start + max(cd_size, 0))
    if cd_end <= pos:
        cd_end = eocd_pos

    if total_entries > state.max_cd_entries_scanned:
        state.add_limit(f"archive:zip_cd_entries_capped:{state.max_cd_entries_scanned}")

    count = 0
    while pos + 46 <= cd_end and count < state.max_cd_entries_scanned:
        if data[pos : pos + 4] != b"PK\x01\x02":
            break
        (
            _ver_made,
            _ver_need,
            flags,
            method,
            _mtime,
            _mdate,
            _crc,
            comp_size,
            uncomp_size,
            name_len,
            extra_len,
            comment_len,
            _disk_start,
            _int_attr,
            _ext_attr,
            lfh_offset,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", data, pos + 4)

        name_start = pos + 46
        name_end = name_start + name_len
        next_pos = name_end + extra_len + comment_len
        if next_pos > cd_end:
            state.add_limit("archive:zip_cd_truncated")
            break

        raw_name = data[name_start:name_end].decode("utf-8", errors="replace")
        safe_name, is_traversal = _check_and_sanitize_member_name(raw_name)
        if (
            comp_size == 0xFFFFFFFF
            or uncomp_size == 0xFFFFFFFF
            or lfh_offset == 0xFFFFFFFF
            or _disk_start == 0xFFFF
        ) and extra_len >= 4:
            extra_bytes = data[name_end : name_end + extra_len]
            uncomp_size, comp_size, resolved_lfh = _parse_zip64_extra(
                extra_bytes, uncomp_size, comp_size, lfh_offset, _disk_start
            )
            if resolved_lfh is not None:
                lfh_offset = resolved_lfh
        entries.append(
            _ZipEntry(
                name=raw_name,
                safe_name=safe_name,
                is_traversal=is_traversal,
                method=method,
                comp_size=comp_size,
                uncomp_size=uncomp_size,
                lfh_offset=lfh_offset,
                flags=flags,
                crc=_crc,
            )
        )
        pos = next_pos
        count += 1

    if count != total_entries or pos != cd_end or actual_cd_start + cd_size > eocd_pos:
        state.add_limit("archive:zip_directory_incomplete")
    return entries, base_offset


def _decompress_zip_entry(
    data: bytes,
    entry: _ZipEntry,
    base_offset: int,
    state: _ScanState,
) -> bytes | None:
    """Safely extract a single ZIP member from its Local File Header."""
    lfh_pos = entry.lfh_offset + base_offset
    if lfh_pos < 0 or lfh_pos + 30 > len(data):
        state.add_limit("archive:zip_lfh_oob")
        return None
    if data[lfh_pos : lfh_pos + 4] != b"PK\x03\x04":
        state.add_limit("archive:zip_lfh_bad_magic")
        return None

    (
        _ver_need,
        _lfh_flags,
        lfh_method,
        _mtime,
        _mdate,
        _crc,
        lfh_comp,
        lfh_uncomp,
        lfh_name_len,
        lfh_extra_len,
    ) = struct.unpack_from("<HHHHHIIIHH", data, lfh_pos + 4)

    data_start = lfh_pos + 30 + lfh_name_len + lfh_extra_len
    if data_start > len(data):
        state.add_limit("archive:zip_lfh_oob")
        return None
    if (lfh_comp == 0xFFFFFFFF or lfh_uncomp == 0xFFFFFFFF) and lfh_extra_len >= 4:
        lfh_extra = data[lfh_pos + 30 + lfh_name_len : data_start]
        lfh_uncomp, lfh_comp, _ = _parse_zip64_extra(lfh_extra, lfh_uncomp, lfh_comp)

    comp_size = (
        entry.comp_size
        if (0 < entry.comp_size < 0xFFFFFFFF)
        else (lfh_comp if lfh_comp < 0xFFFFFFFF else 0)
    )
    uncomp_size = (
        entry.uncomp_size
        if (0 < entry.uncomp_size < 0xFFFFFFFF)
        else (lfh_uncomp if lfh_uncomp < 0xFFFFFFFF else 0)
    )
    method = entry.method
    if (lfh_method != method or _lfh_flags != entry.flags
            or (not _lfh_flags & 8 and (lfh_comp, lfh_uncomp, _crc) !=
                (entry.comp_size, entry.uncomp_size, entry.crc))):
        state.add_limit("archive:zip_header_mismatch")

    if comp_size == 0 and method in (8, 12, 14):
        # Data-descriptor member (bit 3) or carved LFH with deferred size: bound read safely
        next_pk = data.find(b"PK\x03\x04", data_start, min(len(data), data_start + state.max_member_bytes))
        next_cd = data.find(b"PK\x01\x02", data_start, min(len(data), data_start + state.max_member_bytes))
        cands = [p for p in (next_pk, next_cd) if p != -1]
        end_bound = min(cands) if cands else min(len(data), data_start + state.max_member_bytes)
        comp_slice = data[data_start:end_bound]
        if not comp_slice:
            return None
    elif data_start + comp_size > len(data):
        state.add_limit("archive:zip_member_truncated")
        # Allow bounded partial read if truncated
        comp_slice = data[data_start : min(len(data), data_start + state.max_member_bytes)]
        if not comp_slice:
            return None
    else:
        comp_slice = data[data_start : data_start + comp_size]

    # Pre-check declared compression ratio for obvious zip bombs
    if (
        uncomp_size >= state.ratio_min_output_bytes
        and uncomp_size > state.max_compression_ratio * max(len(comp_slice), 512)
    ):
        state.add_limit("archive:ratio_exceeded:zip")
        return None

    # Encrypted member (bit 0) -> cannot decrypt
    if (entry.flags | _lfh_flags) & 0x1:
        state.add_limit("archive:zip_encrypted_member")
        return None

    if method == 0:  # STORE
        out = comp_slice[:state.member_size(len(comp_slice))]
    elif method in (8, 12):  # DEFLATE / BZIP2
        codec = "raw_deflate" if method == 8 else "bz2"
        out, _ = state.decompress(comp_slice, codec, state.max_member_bytes)
    elif method == 14:  # ZIP LZMA has a two-byte version and five property bytes.
        if len(comp_slice) <= 9 or struct.unpack_from("<H", comp_slice, 2)[0] != 5:
            state.add_limit("archive:zip_invalid_lzma")
            return None
        # Reconstruct LZMA-alone header (5B props + 8B unknown size)
        lzma_stream = comp_slice[4:9] + b"\xff" * 8 + comp_slice[9:]
        out, _ = state.decompress(lzma_stream, "lzma", state.max_member_bytes)
    elif method == 93:  # Zstandard
        out, _ = state.decompress(comp_slice, "zstd", state.max_member_bytes)
    else:
        state.add_limit("archive:zip_unsupported_method")
        return None

    # Check only the bounded output already in memory. Keep any useful
    # evidence even when the directory and the observed content disagree.
    if entry.crc is not None:
        if len(out or b"") != entry.uncomp_size:
            state.add_limit("archive:zip_size_mismatch")
        elif zlib.crc32(out or b"") != entry.crc:
            state.add_limit("archive:zip_crc_mismatch")
    return out


def _carve_zip_lfh_entries(
    data: bytes,
    start_pos: int,
    vprefix: str,
    depth: int,
    state: _ScanState,
) -> bool:
    """Directly parse local file headers (`PK\\x03\\x04`) when EOCD is absent or tail-padded.

    Bounded strictly to MAX_CARVED_LFH_ENTRIES (64), 100:1 compression ratio, and 4 MiB global cap.
    """
    n = len(data)
    scan_end = min(n, start_pos + MAX_CARVE_SCAN_BYTES)
    pos = start_pos
    entries: list[_ZipEntry] = []

    while pos + 30 <= scan_end and len(entries) < MAX_CARVED_LFH_ENTRIES:
        if not _is_valid_zip_lfh_at(data, pos):
            next_idx = data.find(b"PK\x03\x04", pos + 4, scan_end)
            if next_idx == -1:
                break
            pos = next_idx
            continue

        (
            _ver_need,
            flags,
            method,
            _mtime,
            _mdate,
            _crc,
            comp_size,
            uncomp_size,
            name_len,
            extra_len,
        ) = struct.unpack_from("<HHHHHIIIHH", data, pos + 4)

        name_start = pos + 30
        name_end = name_start + name_len
        data_start = name_end + extra_len
        if data_start > n:
            break

        if (comp_size == 0xFFFFFFFF or uncomp_size == 0xFFFFFFFF) and extra_len >= 4:
            extra_bytes = data[name_end:data_start]
            uncomp_size, comp_size, _ = _parse_zip64_extra(extra_bytes, uncomp_size, comp_size)

        raw_name = data[name_start:name_end].decode("utf-8", errors="replace")
        safe_name, is_traversal = _check_and_sanitize_member_name(raw_name)
        entries.append(
            _ZipEntry(
                name=raw_name,
                safe_name=safe_name,
                is_traversal=is_traversal,
                method=method,
                comp_size=comp_size if comp_size < 0xFFFFFFFF else 0,
                uncomp_size=uncomp_size if uncomp_size < 0xFFFFFFFF else 0,
                lfh_offset=pos,
                flags=flags,
                crc=None if flags & 8 else _crc,
            )
        )

        if 0 < comp_size < 0xFFFFFFFF and data_start + comp_size <= scan_end:
            pos = data_start + comp_size
        else:
            next_idx = data.find(b"PK\x03\x04", data_start, scan_end)
            if next_idx == -1:
                break
            pos = next_idx

    if not entries:
        return False

    traversal_names = [e.name for e in entries if e.is_traversal]
    if traversal_names:
        sample = ", ".join(_sanitize_display_name(n) for n in traversal_names[:3])
        state.add_signal(
            "archive.path_traversal",
            2.0,
            f"Carved ZIP contains {len(traversal_names)} path-traversal member(s): {sample}",
        )
        state.add_limit("archive:path_traversal_rejected")

    families = _classify_cred_families(e.name for e in entries if e.uncomp_size > 0)
    state.cred_families.update(families)
    if len(families) >= 3:
        state.add_signal(
            "archive.private_stores_v2",
            8.0,
            f"Carved ZIP bundles {len(families)} private credential families: {', '.join(sorted(families))}",
        )

    extracted_any = False
    for entry in entries:
        if entry.name.endswith("/"):
            continue
        if state.members_inspected >= MAX_MEMBERS_INSPECTED:
            state.add_limit(f"archive:max_members_inspected:{MAX_MEMBERS_INSPECTED}")
            break
        if state.remaining_bytes <= 0:
            state.add_limit(f"budget:max_total_extracted:{state.max_total_extracted}")
            break
        state.members_inspected += 1
        content = _decompress_zip_entry(data, entry, 0, state)
        if not content:
            continue
        extracted_any = True
        member_vname = f"{vprefix}!zip:{entry.safe_name}"
        state.add_view(member_vname, content, decoded=entry.method != 0)
        if _looks_like_container(content, entry.safe_name):
            state.recurse(content, member_vname, depth + 1)

    return extracted_any or bool(entries)


def _find_valid_elf_in_comment(comment: bytes) -> int:
    """Return offset of the first structurally valid ELF inside a ZIP EOCD comment, or -1."""
    search = 0
    while True:
        idx = comment.find(b"\x7fELF", search)
        if idx == -1:
            return -1
        if _is_valid_elf_at(comment, idx):
            return idx
        search = idx + 4


def inspect_zip_bytes(
    data: bytes,
    vprefix: str,
    depth: int,
    state: _ScanState,
    *,
    root_path: Path | None = None,
    outer_polyglot_flagged: bool = False,
    eocd: tuple[int, int, int, int] | None = None,
) -> bool:
    """Inspect a ZIP / PYZ / JAR / prefixed-ZIP buffer in memory. Returns True if parsed as ZIP."""
    if eocd is None:
        eocd = _find_zip_eocd(data)
    if eocd is None:
        return False

    eocd_pos, total_entries, cd_size, cd_offset = eocd
    entries, base_offset = _parse_zip_central_directory(
        data, eocd_pos, total_entries, cd_size, cd_offset, state
    )

    # ZIP EOCD comment carving (handles both normal and 0-entry ZIPs carrying EOCD comment payloads)
    eocd_comment_handled = False
    if eocd_pos + 22 <= len(data):
        comment_len = struct.unpack_from("<H", data, eocd_pos + 20)[0]
        if eocd_pos + 22 + comment_len > len(data):
            state.add_limit("archive:zip_eocd_comment_truncated")
        elif comment_len >= 16:
            c_start = eocd_pos + 22
            comment = data[c_start : c_start + min(comment_len, 65535)]
            elf_rel = _find_valid_elf_in_comment(comment)
            if elf_rel != -1:
                eocd_comment_handled = True
                elf_slice = comment[elf_rel:]
                elf_off = c_start + elf_rel
                state.add_signal(
                    "polyglot.zip_eocd_comment_elf",
                    8.5,
                    f"ZIP EOCD comment embeds ELF binary ({len(elf_slice)} B at offset {elf_off})",
                )
                state.add_view(f"{vprefix}!zip_eocd_comment_elf@{elf_off}", elf_slice[:state.max_member_bytes])
            else:
                eocd_comment_handled = True
                c_tag = f"{vprefix}!zip_eocd_comment@{c_start}"
                state.add_view(c_tag, comment[:state.max_member_bytes])
                if _looks_like_container(comment):
                    state.recurse(comment, c_tag, depth + 1)

    if not entries:
        return eocd_comment_handled

    # Check for concatenated leading ZIP archive before primary CD's LFH base.
    min_lfh = min(e.lfh_offset + base_offset for e in entries)
    if depth < 2 and min_lfh >= 22 and data.startswith(b"PK\x03\x04"):
        prefix_zip = data[:min_lfh]
        if b"PK\x05\x06" in prefix_zip:
            state.add_signal(
                "polyglot.concatenated_zip",
                7.0,
                f"Archive prepends an earlier ZIP stream ({min_lfh} B) before final Central Directory",
            )
            inspect_zip_bytes(
                prefix_zip,
                f"{vprefix}!concat_zip@0",
                depth + 1,
                state,
                root_path=root_path,
                outer_polyglot_flagged=True,
            )

    # Detect prefixed ZIP when not already handled as PDF/PNG polyglot or benign .pyz
    first_pk = data.find(b"PK\x03\x04", 0, min(len(data), 65536))
    lead_prefix = base_offset if base_offset > 0 else (first_pk if first_pk > 0 else 0)
    if depth == 0 and lead_prefix > 0 and not outer_polyglot_flagged:
        ext = root_path.suffix.lower() if root_path else ""
        first_line = data[: min(lead_prefix, 256)].split(b"\n", 1)[0].lower()
        is_benign_pyz = (
            ext in ZIP_PREFIX_BENIGN_EXTS
            and first_line.startswith(b"#!")
            and b"python" in first_line
        )
        if not is_benign_pyz:
            state.add_signal(
                "polyglot.prefixed_zip",
                7.0,
                f"ZIP archive prefixed with {lead_prefix} leading non-ZIP bytes",
            )

    # Path traversal check across all scanned CD entries
    traversal_names = [e.name for e in entries if e.is_traversal]
    if traversal_names:
        sample = ", ".join(_sanitize_display_name(n) for n in traversal_names[:3])
        state.add_signal(
            "archive.path_traversal",
            2.0,
            f"ZIP contains {len(traversal_names)} path-traversal member(s): {sample}",
        )
        state.add_limit("archive:path_traversal_rejected")

    # Private credential store bundle detection (up to 512 entries — defeats 32-entry dilution!)
    families = _classify_cred_families(e.name for e in entries if e.uncomp_size > 0)
    state.cred_families.update(families)
    if len(families) >= 3:
        state.add_signal(
            "archive.private_stores_v2",
            8.0,
            f"ZIP archive bundles {len(families)} private credential families: {', '.join(sorted(families))}",
        )

    # Priority-order member extraction (scripts, bytecode, binaries, nested archives first)
    indexed = list(enumerate(entries))
    indexed.sort(key=lambda pair: (_member_priority(pair[1].name), pair[0]))

    for _orig_idx, entry in indexed:
        if entry.name.endswith("/"):
            continue
        if state.members_inspected >= MAX_MEMBERS_INSPECTED:
            state.add_limit(f"archive:max_members_inspected:{MAX_MEMBERS_INSPECTED}")
            break
        if state.remaining_bytes <= 0:
            state.add_limit(f"budget:max_total_extracted:{state.max_total_extracted}")
            break

        state.members_inspected += 1
        content = _decompress_zip_entry(data, entry, base_offset, state)
        if not content:
            continue

        member_vname = f"{vprefix}!zip:{entry.safe_name}"
        state.add_view(member_vname, content, decoded=entry.method != 0)

        # Recurse into nested containers (respecting MAX_RECURSION_DEPTH)
        if _looks_like_container(content, entry.safe_name):
            state.recurse(content, member_vname, depth + 1)

    return True


# ---------------------------------------------------------------------------
# Safe In-Memory TAR Inspector
# ---------------------------------------------------------------------------
def _parse_tar_size(raw: bytes) -> int:
    if not raw:
        return 0
    # GNU base-256 extension (high bit set)
    if raw[0] & 0x80:
        val = raw[0] & 0x7F
        for b in raw[1:]:
            val = (val << 8) | b
        return val
    txt = raw.rstrip(b"\x00 ").strip()
    if not txt:
        return 0
    try:
        return int(txt, 8)
    except ValueError:
        return -1


MAX_PAX_HEADER_BYTES = 16 * 1024
MAX_PAX_RECORDS = 128


def _parse_pax_records(raw: bytes) -> tuple[dict[str, str], bool]:
    """Parse POSIX.1-2001 PAX extended header records (`<len> <key>=<value>\\n`).

    Strictly bounded to MAX_PAX_HEADER_BYTES and MAX_PAX_RECORDS.
    Returns (extracted_kv_map, malformed_flag).
    """
    out: dict[str, str] = {}
    malformed = False
    n = min(len(raw), MAX_PAX_HEADER_BYTES)
    pos = 0
    recs = 0
    while pos < n and recs < MAX_PAX_RECORDS:
        sp = raw.find(b" ", pos, min(n, pos + 16))
        if sp == -1 or sp == pos:
            malformed = True
            break
        len_tok = raw[pos:sp]
        if not len_tok.isdigit():
            malformed = True
            break
        rec_len = int(len_tok)
        rec_end = pos + rec_len
        if rec_len < 5 or rec_end > n or raw[rec_end - 1] != 0x0A:
            malformed = True
            break
        body = raw[sp + 1 : rec_end - 1]
        eq = body.find(b"=")
        if eq <= 0:
            malformed = True
            break
        key = body[:eq].decode("utf-8", errors="replace")
        val = body[eq + 1 : eq + 1 + 4096].decode("utf-8", errors="replace")
        if key in ("path", "linkpath", "size"):
            out[key] = val
        pos = rec_end
        recs += 1
    if pos < n and recs >= MAX_PAX_RECORDS:
        malformed = True
    return out, malformed


def _is_safe_tar_symlink_target(
    member_name: str, link_target: str, *, allow_abs_deb: bool
) -> bool:
    """Validate a TAR symlink target against archive-root escape (POSIX stack norm).

    Relative symlinks are resolved against ``dirname(member_name)`` so legitimate
    intra-tree links (e.g. ``usr/bin/a -> ../share/a``) do not trigger traversal.
    Absolute symlinks (e.g. Debian Policy §10.5 cross-directory FHS symlinks) are
    accepted ONLY inside a validated ``.deb`` ``data.tar*`` member and must still
    reject NUL/backslash/control chars and ``..`` escaping root.
    """
    if not link_target or "\x00" in link_target or "\\" in link_target:
        return False
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in link_target):
        return False
    norm_member = member_name.replace("\\", "/")
    member_parts = [p for p in norm_member.split("/") if p and p != "."]
    # Remove the symlink's own filename to get its parent directory depth.
    if link_target.startswith("/"):
        if not allow_abs_deb:
            return False
        parts = [p for p in link_target.split("/") if p and p != "."]
        if any(p == ".." for p in parts):
            return False
        norm_abs = "/" + "/".join(parts)
        if norm_abs.startswith(("/etc/cron", "/etc/pam")):
            return False
        sensitive = (
            "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/ld.so.preload",
            "/etc/systemd", "/root", "/home", "/proc", "/sys", "/dev",
        )
        return not any(norm_abs == pfx or norm_abs.startswith(pfx + "/") for pfx in sensitive)
    depth = max(0, len(member_parts) - 1)
    for part in link_target.split("/"):
        if not part or part == ".":
            continue
        if part == "..":
            if depth == 0:
                return False
            depth -= 1
        else:
            depth += 1
    return True


def _record_tar_non_regular_entry(
    typeflag: bytes,
    full_name: str,
    link_name: str,
    allow_abs_deb: bool,
    traversal_names: list[str],
) -> None:
    """Validate non-regular TAR entries and their symlink/hardlink targets."""
    _, is_trav = _check_and_sanitize_member_name(full_name)
    if is_trav:
        traversal_names.append(full_name)
    if not link_name:
        return
    if typeflag == b"2":
        if not _is_safe_tar_symlink_target(full_name, link_name, allow_abs_deb=allow_abs_deb):
            traversal_names.append(link_name)
    elif typeflag == b"1":
        _, link_trav = _check_and_sanitize_member_name(link_name)
        if link_trav:
            traversal_names.append(link_name)


def _parse_tar_gnu_long(
    typeflag: bytes, data: bytes, data_off: int, size: int, state: _ScanState, current: str | None
) -> str | None:
    """Handle GNU LongName (``L``) and LongLink (``K``) headers while preserving pending PAX."""
    if size > 4096:
        state.add_limit("archive:tar_longname_oversized")
    if typeflag == b"L":
        long_bytes = data[data_off : data_off + min(size, 4096)]
        return long_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
    return current


def inspect_tar_bytes(data: bytes, vprefix: str, depth: int, state: _ScanState) -> bool:
    """Safely parse an in-memory POSIX/GNU/PAX TAR stream. Returns True if valid TAR."""
    if depth >= state.max_recursion_depth:
        state.add_limit(f"archive:max_depth_reached:{state.max_recursion_depth}")
        return False
    if not _is_valid_tar_header(data):
        return False

    n = len(data)
    pos = 0
    header_count = 0
    member_names: list[str] = []
    traversal_names: list[str] = []
    regular_entries: list[tuple[str, str, int, int]] = []  # (raw_name, safe_name, data_off, size)
    pending_longname: str | None = None
    global_pax: dict[str, str] = {}
    pending_pax: dict[str, str] | None = None

    while pos + 512 <= n and header_count < state.max_cd_entries_scanned:
        hdr = data[pos : pos + 512]
        if hdr == b"\x00" * 512:
            break
        if not _tar_checksum_valid(hdr):
            state.add_limit("archive:tar_header_checksum")

        typeflag = hdr[156:157]
        size = _parse_tar_size(hdr[124:136])

        eff_pax: dict[str, str] = {}
        if typeflag not in (b"x", b"g", b"L", b"K"):
            if global_pax:
                eff_pax.update(global_pax)
            if pending_pax:
                eff_pax.update(pending_pax)

        if "size" in eff_pax:
            pax_size_str = eff_pax["size"].strip()
            if not pax_size_str.isdigit():
                state.add_limit("archive:tar_pax_malformed")
                break
            pax_size = int(pax_size_str)
            if pax_size < 0 or pax_size > n - (pos + 512):
                state.add_limit("archive:tar_pax_malformed")
                break
            size = pax_size

        if size < 0 or size > n - (pos + 512):
            state.add_limit("archive:tar_member_truncated")
            break

        name_raw = hdr[0:100].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        prefix_raw = hdr[345:500].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        full_name = f"{prefix_raw}/{name_raw}" if prefix_raw else name_raw
        if pending_longname is not None and typeflag not in (b"x", b"g", b"L", b"K"):
            full_name = pending_longname
            pending_longname = None
        if "path" in eff_pax:
            full_name = eff_pax["path"]

        link_name = eff_pax.get("linkpath") or hdr[157:257].split(b"\x00", 1)[0].decode("utf-8", errors="replace")

        data_off = pos + 512
        blocks = (size + 511) // 512
        next_pos = data_off + blocks * 512

        header_count += 1  # GNU/PAX metadata records consume a header slot too.
        if typeflag == b"x":  # POSIX PAX per-file extended header
            if size > MAX_PAX_HEADER_BYTES:
                state.add_limit("archive:tar_pax_oversize")
            pax_kv, pax_bad = _parse_pax_records(data[data_off : data_off + min(size, MAX_PAX_HEADER_BYTES)])
            if pax_bad:
                state.add_limit("archive:tar_pax_malformed")
            pending_pax = pax_kv
        elif typeflag == b"g":  # POSIX PAX global extended header
            if size > MAX_PAX_HEADER_BYTES:
                state.add_limit("archive:tar_pax_oversize")
            pax_kv, pax_bad = _parse_pax_records(data[data_off : data_off + min(size, MAX_PAX_HEADER_BYTES)])
            if pax_bad:
                state.add_limit("archive:tar_pax_malformed")
            global_pax.update(pax_kv)
        elif typeflag in (b"L", b"K"):  # GNU LongName / LongLink (K preserves pending_pax)
            pending_longname = _parse_tar_gnu_long(typeflag, data, data_off, size, state, pending_longname)
        elif typeflag in (b"0", b"\x00", b""):
            pending_pax = None
            if size:
                member_names.append(full_name)
            safe_name, is_trav = _check_and_sanitize_member_name(full_name)
            if is_trav:
                traversal_names.append(full_name)
            regular_entries.append((full_name, safe_name, data_off, size))
        else:
            pending_pax = None
            _record_tar_non_regular_entry(
                typeflag, full_name, link_name, state.in_deb_data_tar, traversal_names
            )

        if next_pos <= pos:
            break
        pos = next_pos

    # A completed body alone cannot tell us whether later records were lost.
    # Require both terminal blocks. Reaching the exact budget is fine when the
    # next record is the terminator.
    if data[pos:pos + 1024] != bytes(1024) or pending_longname is not None or pending_pax is not None:
        if header_count >= state.max_cd_entries_scanned:
            state.add_limit(f"archive:tar_entries_capped:{state.max_cd_entries_scanned}")
        else:
            state.add_limit("archive:tar_end_unverified")
    elif data.count(0, pos) != n - pos:
        state.add_limit("archive:tar_trailing_data")

    if traversal_names:
        sample = ", ".join(_sanitize_display_name(n) for n in traversal_names[:3])
        state.add_signal(
            "archive.path_traversal",
            2.0,
            f"TAR contains {len(traversal_names)} path-traversal member(s): {sample}",
        )
        state.add_limit("archive:path_traversal_rejected")

    families = _classify_cred_families(member_names)
    state.cred_families.update(families)
    if len(families) >= 3:
        state.add_signal(
            "archive.private_stores_v2",
            8.0,
            f"TAR archive bundles {len(families)} private credential families: {', '.join(sorted(families))}",
        )

    # Priority-order extraction
    regular_entries.sort(key=lambda item: _member_priority(item[0]))
    for _raw_name, safe_name, data_off, size in regular_entries:
        if state.members_inspected >= MAX_MEMBERS_INSPECTED:
            state.add_limit(f"archive:max_members_inspected:{MAX_MEMBERS_INSPECTED}")
            break
        if state.remaining_bytes <= 0:
            state.add_limit(f"budget:max_total_extracted:{state.max_total_extracted}")
            break
        if size == 0:
            continue

        state.members_inspected += 1
        take = state.member_size(size)
        content = data[data_off : data_off + take]
        member_vname = f"{vprefix}!tar:{safe_name}"
        state.add_view(member_vname, content)

        if _looks_like_container(content, safe_name):
            prev_deb = state.in_deb_data_tar
            state.in_deb_data_tar = False
            try:
                state.recurse(content, member_vname, depth + 1)
            finally:
                state.in_deb_data_tar = prev_deb

    return header_count > 0 or bool(regular_entries)


# ---------------------------------------------------------------------------
# Safe In-Memory AR / .deb (`!<arch>\n`) & CPIO (`070701`/`070702`) Inspectors
# ---------------------------------------------------------------------------
def _is_valid_ar_header(data: bytes) -> bool:
    return len(data) >= 68 and data[:8] == b"!<arch>\n"


def _resolve_ar_member_name(
    data: bytes,
    raw_name: str,
    data_off: int,
    size: int,
    gnu_strtab: bytes,
    state: _ScanState,
    traversal_names: list[str],
) -> tuple[str, int, int, bytes]:
    """Decode BSD `#1/<len>` and GNU `//` + `/<off>` ar member names."""
    actual_off = data_off
    actual_size = size
    name = raw_name
    if name.startswith("#1/"):
        try:
            ext_len = int(name[3:], 10)
        except ValueError:
            ext_len = 0
        if 0 < ext_len <= actual_size and ext_len <= 4096:
            name = data[actual_off : actual_off + ext_len].rstrip(b"\x00").decode("utf-8", errors="replace")
            actual_off += ext_len
            actual_size -= ext_len
    elif name == "//":
        # GNU long filename table (raised cap to 1 MiB; check tail beyond cap for traversal!)
        tab_cap = min(actual_size, 1_048_576)
        gnu_strtab = data[actual_off : actual_off + tab_cap]
        if actual_size > tab_cap and b".." in data[actual_off + tab_cap : actual_off + actual_size]:
            traversal_names.append("<gnu_strtab_overflow_traversal>")
        name = ""
    elif name.startswith("/") and len(name) > 1 and name[1:].isdigit():
        str_off = int(name[1:], 10)
        if gnu_strtab and str_off < len(gnu_strtab):
            end_idx = gnu_strtab.find(b"/\n", str_off)
            if end_idx == -1:
                end_idx = gnu_strtab.find(b"\n", str_off)
            if end_idx == -1:
                end_idx = min(len(gnu_strtab), str_off + 256)
            name = gnu_strtab[str_off:end_idx].decode("utf-8", errors="replace")
        else:
            state.add_limit("archive:ar_strtab_oob")
    else:
        name = name.rstrip("/")
    return name, actual_off, actual_size, gnu_strtab


def inspect_ar_bytes(data: bytes, vprefix: str, depth: int, state: _ScanState) -> bool:
    """Safely parse a Unix `ar` / Debian `.deb` archive in memory.

    Strictly validates 60-byte ASCII headers and member sizes against remaining
    bytes so truncated/fuzz archives with huge declared sizes abort in < 1 ms.
    """
    if not _is_valid_ar_header(data):
        return False

    n = len(data)
    pos = 8
    header_count = 0
    member_names: list[str] = []
    traversal_names: list[str] = []
    regular_entries: list[tuple[str, str, int, int]] = []
    gnu_strtab: bytes = b""

    while pos + 60 <= n and header_count < state.max_cd_entries_scanned:
        hdr = data[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            state.add_limit("archive:ar_bad_header_magic")
            break
        size_raw = hdr[48:58].strip()
        try:
            size = int(size_raw, 10)
        except ValueError:
            state.add_limit("archive:ar_bad_size")
            break

        data_off = pos + 60
        rem = n - data_off
        if size < 0 or size > rem:
            state.add_limit("archive:ar_member_truncated")
            break

        raw_name_b = hdr[0:16].rstrip(b" ")
        name = raw_name_b.decode("utf-8", errors="replace")
        name, actual_off, actual_size, gnu_strtab = _resolve_ar_member_name(
            data, name, data_off, size, gnu_strtab, state, traversal_names
        )

        header_count += 1
        if name and name not in ("/", "SYM64", "__.SYMDEF", "__.SYMDEF SORTED"):
            if actual_size:
                member_names.append(name)
            safe_name, is_trav = _check_and_sanitize_member_name(name)
            if is_trav:
                traversal_names.append(name)
            if actual_size > 0:
                regular_entries.append((name, safe_name, actual_off, actual_size))

        # ar members are 2-byte aligned
        next_pos = data_off + size + (size & 1)
        if next_pos <= pos:
            break
        pos = next_pos

    if pos != n:
        if header_count >= state.max_cd_entries_scanned:
            state.add_limit(f"archive:ar_entries_capped:{state.max_cd_entries_scanned}")
        else:
            state.add_limit("archive:ar_record_truncated")

    if traversal_names:
        sample = ", ".join(_sanitize_display_name(n) for n in traversal_names[:3])
        state.add_signal(
            "archive.path_traversal",
            2.0,
            f"AR archive contains {len(traversal_names)} path-traversal member(s): {sample}",
        )
        state.add_limit("archive:path_traversal_rejected")

    families = _classify_cred_families(member_names)
    state.cred_families.update(families)
    if len(families) >= 3:
        state.add_signal(
            "archive.private_stores_v2",
            8.0,
            f"AR archive bundles {len(families)} private credential families: {', '.join(sorted(families))}",
        )

    has_deb_bin = any(
        raw_name == "debian-binary"
        and bool(re.fullmatch(rb"2\.\d{1,3}\r?\n?", data[d_off : d_off + min(sz, 16)]))
        for raw_name, _safe, d_off, sz in regular_entries
    )
    has_ctrl_tar = any(
        raw_name.startswith("control.tar") for raw_name, _safe, _d_off, _sz in regular_entries
    )
    is_deb_ar = has_deb_bin and has_ctrl_tar
    regular_entries.sort(key=lambda item: _member_priority(item[0]))
    for raw_name, safe_name, data_off, size in regular_entries:
        if state.members_inspected >= MAX_MEMBERS_INSPECTED:
            state.add_limit(f"archive:max_members_inspected:{MAX_MEMBERS_INSPECTED}")
            break
        if state.remaining_bytes <= 0:
            state.add_limit(f"budget:max_total_extracted:{state.max_total_extracted}")
            break
        state.members_inspected += 1
        head_probe = data[data_off : min(n, data_off + min(size, 512))]
        is_nested = _looks_like_container(head_probe, safe_name)
        take = state.container_member_size(size) if is_nested else state.member_size(size)
        content = data[data_off : data_off + take]
        member_vname = f"{vprefix}!ar:{safe_name}"
        if is_nested:
            state.total_extracted += len(content)
            is_data_tar = is_deb_ar and raw_name.startswith("data.tar")
            prev_deb = state.in_deb_data_tar
            state.in_deb_data_tar = is_data_tar
            try:
                state.recurse(content, member_vname, depth + 1)
            finally:
                state.in_deb_data_tar = prev_deb
        else:
            state.add_view(member_vname, content)

    return header_count > 0 or bool(regular_entries)


def _is_valid_cpio_header(data: bytes, pos: int = 0) -> bool:
    return (len(data) - pos) >= 110 and data[pos : pos + 6] in (b"070701", b"070702")


def inspect_cpio_bytes(data: bytes, vprefix: str, depth: int, state: _ScanState) -> bool:
    """Safely parse SVR4 newc (`070701`) and crc (`070702`) CPIO archives in memory.

    Enforces strict bounds on namesize (<= 4096), filesize (<= remaining bytes),
    member count (<= MAX_MEMBERS_INSPECTED), and 4-byte alignment padding.
    """
    if not _is_valid_cpio_header(data, 0):
        return False

    n = len(data)
    pos = 0
    header_count = 0
    member_names: list[str] = []
    traversal_names: list[str] = []
    regular_entries: list[tuple[str, str, int, int]] = []

    terminated = False
    while pos + 110 <= n:
        magic = data[pos : pos + 6]
        if magic not in (b"070701", b"070702"):
            break
        try:
            mode = int(data[pos + 14 : pos + 22], 16)
            filesize = int(data[pos + 54 : pos + 62], 16)
            namesize = int(data[pos + 94 : pos + 102], 16)
        except ValueError:
            state.add_limit("archive:cpio_bad_hex_header")
            break

        if (not 1 <= namesize <= 4096 or pos + 110 + namesize > n
                or data[pos + 109 + namesize] != 0):
            state.add_limit("archive:cpio_namesize_invalid")
            break

        raw_name = data[pos + 110 : pos + 110 + namesize].rstrip(b"\x00").decode("utf-8", errors="replace")
        data_start = (pos + 110 + namesize + 3) & ~3
        if data_start > n or not 0 <= filesize <= n - data_start:
            state.add_limit("archive:cpio_member_truncated")
            break

        if raw_name == "TRAILER!!!":
            terminated = filesize == 0 and data.count(0, data_start) == n - data_start
            break
        if header_count >= MAX_MEMBERS_INSPECTED:
            state.add_limit(f"archive:cpio_entries_capped:{MAX_MEMBERS_INSPECTED}")
            break
        header_count += 1
        # S_IFREG == 0o100000 (0x8000); also accept mode == 0 synthetic regular entries
        file_type = mode & 0xF000
        is_regular = (file_type == 0x8000) or (file_type == 0 and filesize > 0)
        if raw_name:
            if is_regular and filesize:
                member_names.append(raw_name)
            safe_name, is_trav = _check_and_sanitize_member_name(raw_name)
            if is_trav:
                traversal_names.append(raw_name)
            if is_regular and filesize > 0:
                regular_entries.append((raw_name, safe_name, data_start, filesize))

        next_pos = (data_start + filesize + 3) & ~3
        if next_pos <= pos:
            break
        pos = next_pos

    if not terminated:
        state.add_limit("archive:cpio_end_unverified")

    if traversal_names:
        sample = ", ".join(_sanitize_display_name(n) for n in traversal_names[:3])
        state.add_signal(
            "archive.path_traversal",
            2.0,
            f"CPIO archive contains {len(traversal_names)} path-traversal member(s): {sample}",
        )
        state.add_limit("archive:path_traversal_rejected")

    families = _classify_cred_families(member_names)
    state.cred_families.update(families)
    if len(families) >= 3:
        state.add_signal(
            "archive.private_stores_v2",
            8.0,
            f"CPIO archive bundles {len(families)} private credential families: {', '.join(sorted(families))}",
        )

    regular_entries.sort(key=lambda item: _member_priority(item[0]))
    for _raw_name, safe_name, data_off, size in regular_entries:
        if state.members_inspected >= MAX_MEMBERS_INSPECTED:
            state.add_limit(f"archive:max_members_inspected:{MAX_MEMBERS_INSPECTED}")
            break
        if state.remaining_bytes <= 0:
            state.add_limit(f"budget:max_total_extracted:{state.max_total_extracted}")
            break
        state.members_inspected += 1
        take = state.member_size(size)
        content = data[data_off : data_off + take]
        member_vname = f"{vprefix}!cpio:{safe_name}"
        state.add_view(member_vname, content)
        if _looks_like_container(content, safe_name):
            prev_deb = state.in_deb_data_tar
            state.in_deb_data_tar = False
            try:
                state.recurse(content, member_vname, depth + 1)
            finally:
                state.in_deb_data_tar = prev_deb

    return header_count > 0 or bool(regular_entries)

