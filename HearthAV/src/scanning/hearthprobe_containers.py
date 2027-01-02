# SPDX-License-Identifier: GPL-2.0-only
"""Stage 0: Multi-Offset Magic Carving, Polyglot Detection & Safe Recursive Container Unpacking.

Pure Python 3.10+ stdlib implementation for HearthProbe-Py v4.
Zero disk writes, zero external subprocesses, strictly bounded O(n) anti-DoS execution.

Implementation is split cleanly into sibling modules:
- `hearthprobe_container_common.py`: bounds, magic validators, member classifiers, `_ScanState`
- `hearthprobe_archive_formats.py`: bounded ZIP, TAR, AR (.deb), and CPIO parsers
- `hearthprobe_polyglot.py`: extension masquerades, PNG/JPEG/GIF/ELF/PDF polyglots, magic carving

Public API:
    inspect_containers_and_carve(path: Path, data: bytes) -> dict
"""

from __future__ import annotations

import bz2
import ctypes
import io
import lzma
import re
import zlib
from pathlib import Path

from hearthprobe_archive_formats import (
    _ZipEntry,
    _carve_zip_lfh_entries,
    _find_tar_in_overlay,
    _find_zip_eocd,
    _in_translation,
    _is_embedded_tar_header,
    _is_valid_ar_header,
    _is_valid_cpio_header,
    _is_valid_zip_lfh_at,
    _parse_pax_records,
    _parse_tar_size,
    _parse_zip64_extra,
    _parse_zip_central_directory,
    _resolve_zip64_eocd,
    inspect_ar_bytes,
    inspect_cpio_bytes,
    inspect_tar_bytes,
    inspect_zip_bytes,
)
from hearthprobe_container_common import (
    DOC_IMAGE_EXTS,
    HIGH_PRIORITY_MEMBER_EXTS,
    MAX_CARVE_SCAN_BYTES,
    MAX_CARVED_LFH_ENTRIES,
    MAX_CARVED_OBJECTS,
    MAX_CD_ENTRIES_SCANNED,
    MAX_COMPRESSION_RATIO,
    MAX_CONSECUTIVE_STREAMS,
    MAX_CONTAINER_STREAM_BYTES,
    MAX_FAILED_CARVE_PROBES,
    MAX_LZMA_MEMORY,
    MAX_MEMBER_BYTES,
    MAX_MEMBERS_INSPECTED,
    MAX_PKG_ARCHIVE_STAGE1_BYTES,
    MAX_PKG_ARCHIVE_VIEWS,
    MAX_RECURSION_DEPTH,
    MAX_TOTAL_EXTRACTED,
    PKG_ARCHIVE_EXTS,
    RATIO_MIN_OUTPUT_BYTES,
    STREAM_IN_CHUNK,
    STREAM_OUT_CHUNK,
    ZIP_PREFIX_BENIGN_EXTS,
    _CRED_FAMILY_PATTERNS,
    _DEFAULT_MAX_MEMBER_BYTES,
    _MAKESELF_MARKERS,
    _ScanState as _BaseScanState,
    _check_and_sanitize_member_name,
    _classify_cred_families,
    _is_valid_bz2_at,
    _is_valid_elf_at,
    _is_valid_gzip_at,
    _is_valid_jvm_class_at,
    _is_valid_lua_bytecode_at,
    _is_valid_tar_header,
    _is_valid_wasm_at,
    _is_valid_xz_at,
    _is_verified_elf_trailer,
    _looks_like_container,
    _member_priority,
    _sanitize_display_name,
    _tar_checksum_valid,
    _verified_elf_trailer_end,
    has_archive_header,
)
from hearthprobe_polyglot import (
    _carve_non_zero_magics,
    _check_outer_masquerades_and_polyglots,
    _find_elf_logical_end,
    _find_png_logical_end,
    _inspect_gif_polyglot,
    _inspect_pdf_flate_streams,
    _inspect_png_text_chunks,
)

from typing import Iterable


class _ZstdInBuffer(ctypes.Structure):
    _fields_ = [
        ("src", ctypes.c_void_p),
        ("size", ctypes.c_size_t),
        ("pos", ctypes.c_size_t),
    ]


class _ZstdOutBuffer(ctypes.Structure):
    _fields_ = [
        ("dst", ctypes.c_void_p),
        ("size", ctypes.c_size_t),
        ("pos", ctypes.c_size_t),
    ]


_LIBZSTD_SENTINEL = object()
_LIBZSTD_CACHE: object = _LIBZSTD_SENTINEL


def _load_libzstd():
    """Load system libzstd.so.1 with strict ctypes argtypes/restype (cached)."""
    global _LIBZSTD_CACHE
    if _LIBZSTD_CACHE is not _LIBZSTD_SENTINEL:
        return _LIBZSTD_CACHE
    import state_fs
    lib = None
    try:
        cand = state_fs.load_trusted_system_soname("libzstd.so.1")
        cand.ZSTD_createDStream.argtypes = ()
        cand.ZSTD_createDStream.restype = ctypes.c_void_p
        cand.ZSTD_initDStream.argtypes = (ctypes.c_void_p,)
        cand.ZSTD_initDStream.restype = ctypes.c_size_t
        cand.ZSTD_decompressStream.argtypes = (
            ctypes.c_void_p,
            ctypes.POINTER(_ZstdOutBuffer),
            ctypes.POINTER(_ZstdInBuffer),
        )
        cand.ZSTD_decompressStream.restype = ctypes.c_size_t
        cand.ZSTD_freeDStream.argtypes = (ctypes.c_void_p,)
        cand.ZSTD_freeDStream.restype = ctypes.c_size_t
        cand.ZSTD_isError.argtypes = (ctypes.c_size_t,)
        cand.ZSTD_isError.restype = ctypes.c_uint
        lib = cand
    except (OSError, ValueError, PermissionError, AttributeError):
        lib = None
    _LIBZSTD_CACHE = lib
    return lib


def _decompress_zstd_ctypes(data: bytes, cap: int, state: "_ScanState") -> tuple[bytes | None, bool]:
    """Bounded streaming Zstandard decompression via libzstd.so.1 (zero disk I/O).

    Returns (decompressed_bytes_or_None, ok). Enforces cap and MAX_COMPRESSION_RATIO.
    """
    lib = _load_libzstd()
    if lib is None:
        return (None, False)
    dstream = lib.ZSTD_createDStream()
    if not dstream:
        return (None, False)
    try:
        rc = lib.ZSTD_initDStream(dstream)
        if lib.ZSTD_isError(rc):
            state.add_limit("archive:decode_failed:zstd")
            return (None, True)
        in_buf_arr = ctypes.create_string_buffer(data, len(data))
        in_buf = _ZstdInBuffer(ctypes.addressof(in_buf_arr), len(data), 0)
        out_chunks: list[bytes] = []
        produced = 0
        out_raw = ctypes.create_string_buffer(STREAM_OUT_CHUNK)
        out_addr = ctypes.addressof(out_raw)
        steps = 0
        last_rc = 1
        while in_buf.pos < in_buf.size and steps < 4096:
            steps += 1
            step_lim = min(STREAM_OUT_CHUNK, cap - produced)
            if step_lim <= 0:
                state.add_limit(f"archive:member_size_capped:{cap}")
                break
            out_buf = _ZstdOutBuffer(out_addr, step_lim, 0)
            prev_in = in_buf.pos
            last_rc = lib.ZSTD_decompressStream(dstream, ctypes.byref(out_buf), ctypes.byref(in_buf))
            if lib.ZSTD_isError(last_rc):
                state.add_limit("archive:decode_failed:zstd")
                return (None, True)
            if out_buf.pos > 0:
                piece = out_raw.raw[: out_buf.pos]
                out_chunks.append(piece)
                produced += out_buf.pos
                state.total_extracted += out_buf.pos
                consumed = max(1, in_buf.pos)
                if produced >= RATIO_MIN_OUTPUT_BYTES and (produced / consumed) > MAX_COMPRESSION_RATIO:
                    state.add_limit(f"archive:bomb_ratio_exceeded:{int(MAX_COMPRESSION_RATIO)}")
                    return (b"".join(out_chunks), True)
            if produced >= cap and (last_rc != 0 or in_buf.pos < in_buf.size):
                state.add_limit(f"archive:member_size_capped:{cap}")
                break
            if in_buf.pos == prev_in and out_buf.pos == 0:
                break
        if last_rc != 0 and produced < cap:
            state.add_limit("archive:decode_failed:zstd")
            return (b"".join(out_chunks) if out_chunks else None, True)
        return (b"".join(out_chunks), True)
    finally:
        lib.ZSTD_freeDStream(dstream)



class _ScanState(_BaseScanState):
    """Scan state wired to live container bounds and streaming/recursion dispatchers."""

    def recurse(
        self,
        data: bytes,
        vprefix: str,
        depth: int,
        *,
        root_path: Path | None = None,
    ) -> None:
        if self._recurse_fn is not None:
            self._recurse_fn(data, vprefix, depth, self, root_path=root_path)
            return
        _inspect_recursive(data, vprefix, depth, self, root_path=root_path)

    def decompress(
        self,
        raw: bytes,
        codec: str,
        max_out: int,
        *,
        streams_left: int = 1,
    ) -> tuple[bytes | None, bool]:
        if self._decompress_fn is not None:
            return self._decompress_fn(raw, codec, max_out, self, streams_left=streams_left)
        if codec == "zstd":
            cap = min(max_out, self.remaining_bytes)
            out, _used = _decompress_zstd_ctypes(bytes(raw), cap, self)
            return out, out is None and cap < max_out
        return safe_decompress_stream(raw, codec, max_out, self, streams_left=streams_left)

    @property
    def max_total_extracted(self) -> int:
        return MAX_TOTAL_EXTRACTED

    @property
    def max_member_bytes(self) -> int:
        return MAX_MEMBER_BYTES

    @property
    def max_container_stream_bytes(self) -> int:
        if MAX_MEMBER_BYTES < _DEFAULT_MAX_MEMBER_BYTES:
            return MAX_MEMBER_BYTES
        return max(MAX_MEMBER_BYTES, MAX_CONTAINER_STREAM_BYTES)

    @property
    def max_cd_entries_scanned(self) -> int:
        return MAX_CD_ENTRIES_SCANNED

    @property
    def max_recursion_depth(self) -> int:
        return MAX_RECURSION_DEPTH

    @property
    def max_compression_ratio(self) -> float:
        return MAX_COMPRESSION_RATIO

    @property
    def ratio_min_output_bytes(self) -> int:
        return RATIO_MIN_OUTPUT_BYTES


# ---------------------------------------------------------------------------
# Safe Streaming Decompressor (100:1 Ratio Guard + Strict Output Caps)
# ---------------------------------------------------------------------------
def safe_decompress_stream(
    comp_data: bytes | memoryview,
    codec: str,
    max_output: int,
    state: _ScanState,
    *,
    streams_left: int = 0,
) -> tuple[bytes | None, bool]:
    """Incrementally decompress `comp_data` with strict 100:1 ratio & size caps.

    Only a standalone compressed container supplies a stream count. A carved
    slice may legitimately include unrelated bytes after its first stream.
    Returns (decompressed_bytes_or_None, aborted_due_to_ratio_or_cap).
    """
    cap = min(max_output, state.remaining_bytes)
    if cap <= 0:
        state.add_limit(f"budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}")
        return None, True

    try:
        if codec == "gzip":
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            mode = "zlib"
        elif codec == "zlib":
            decomp = zlib.decompressobj(zlib.MAX_WBITS)
            mode = "zlib"
        elif codec == "raw_deflate":
            decomp = zlib.decompressobj(-zlib.MAX_WBITS)
            mode = "zlib"
        elif codec == "bz2":
            decomp = bz2.BZ2Decompressor()
            mode = "bz2"
        elif codec == "lzma":
            decomp = lzma.LZMADecompressor(memlimit=MAX_LZMA_MEMORY)
            mode = "lzma"
        else:
            return None, False
    except (ValueError, lzma.LZMAError):
        state.add_limit(f"archive:decoder_unavailable:{codec}")
        return None, False

    out_chunks: list[bytes] = []
    total_out = 0
    pos = 0
    n = len(comp_data)
    aborted = False

    try:
        if mode == "zlib":
            pending = b""
            while True:
                if not pending:
                    if pos >= n:
                        break
                    pending = comp_data[pos : pos + STREAM_IN_CHUNK]
                    pos += len(pending)
                step_limit = min(STREAM_OUT_CHUNK, cap - total_out + 1)
                piece = decomp.decompress(pending, step_limit)
                pending = decomp.unconsumed_tail
                if piece:
                    state.total_extracted += min(len(piece), cap - total_out)
                    total_out += len(piece)
                    if total_out > cap:
                        # Clip to cap and check ratio
                        excess = total_out - cap
                        out_chunks.append(piece[:-excess])
                        total_out = cap
                        consumed = max(1, pos - len(pending) - len(decomp.unused_data))
                        if total_out >= RATIO_MIN_OUTPUT_BYTES and (total_out / max(consumed, 512)) > MAX_COMPRESSION_RATIO:
                            state.add_limit(f"archive:ratio_exceeded:{codec}")
                            return None, True
                        state.add_limit(f"archive:member_size_capped:{cap}")
                        aborted = True
                        break
                    out_chunks.append(piece)

                consumed = max(1, pos - len(pending) - len(decomp.unused_data))
                if total_out >= RATIO_MIN_OUTPUT_BYTES and (total_out / max(consumed, 512)) > MAX_COMPRESSION_RATIO:
                    state.add_limit(f"archive:ratio_exceeded:{codec}")
                    return None, True

                if decomp.eof:
                    break
                if not piece and not pending and pos >= n:
                    break

        else:
            # bz2 / lzma LZMADecompressor & BZ2Decompressor support needs_input + max_length
            while True:
                if decomp.needs_input:
                    if pos >= n:
                        break
                    chunk = comp_data[pos : pos + STREAM_IN_CHUNK]
                    pos += len(chunk)
                else:
                    chunk = b""
                step_limit = min(STREAM_OUT_CHUNK, cap - total_out + 1)
                piece = decomp.decompress(chunk, max_length=step_limit)
                if piece:
                    state.total_extracted += min(len(piece), cap - total_out)
                    total_out += len(piece)
                    if total_out > cap:
                        excess = total_out - cap
                        out_chunks.append(piece[:-excess])
                        total_out = cap
                        consumed = max(1, pos - len(decomp.unused_data))
                        if total_out >= RATIO_MIN_OUTPUT_BYTES and (total_out / max(consumed, 512)) > MAX_COMPRESSION_RATIO:
                            state.add_limit(f"archive:ratio_exceeded:{codec}")
                            return None, True
                        state.add_limit(f"archive:member_size_capped:{cap}")
                        aborted = True
                        break
                    out_chunks.append(piece)

                consumed = max(1, pos - len(decomp.unused_data))
                if total_out >= RATIO_MIN_OUTPUT_BYTES and (total_out / max(consumed, 512)) > MAX_COMPRESSION_RATIO:
                    state.add_limit(f"archive:ratio_exceeded:{codec}")
                    return None, True

                if decomp.eof:
                    break
                if not piece and decomp.needs_input and pos >= n:
                    break
    except (zlib.error, EOFError, OSError, lzma.LZMAError, ValueError):
        state.add_limit(f"archive:decode_error:{codec}")
    else:
        # flush(length) is not a hard bound. Require a completed stream instead.
        if not aborted and not decomp.eof:
            state.add_limit(f"archive:truncated_stream:{codec}")
        elif not aborted and streams_left:
            end = pos - len(decomp.unused_data)
            if codec in ("gzip", "lzma") and end < n:
                padded = re.compile(rb"\x00*").match(comp_data, end).end()
                if codec == "gzip" or (padded - end) % 4 == 0:
                    end = padded
            if end < n:
                # Release the decoder (in particular the XZ dictionary) before
                # continuing. Share input storage and one output cap.
                del decomp
                tail = memoryview(comp_data)[end:]
                if streams_left == 1 or total_out >= cap:
                    state.add_limit(f"archive:additional_stream_data:{codec}")
                    aborted = True
                else:
                    more, aborted = safe_decompress_stream(
                        tail, codec, cap - total_out, state, streams_left=streams_left - 1
                    )
                    if more:
                        out_chunks.append(more)

    if not out_chunks:
        return None, aborted
    return b"".join(out_chunks), aborted



# ---------------------------------------------------------------------------
# Recursive Container Dispatcher
# ---------------------------------------------------------------------------
def _handle_ar_or_cpio(
    data: bytes, vprefix: str, depth: int, state: _ScanState
) -> bool:
    """Handle offset-0 AR/DEB or CPIO archives; return True when fully consumed without carve fallback."""
    if data.startswith(b"!<arch>\n"):
        if 8 < len(data) < 68:
            state.add_limit("archive:ar_record_truncated")
        elif inspect_ar_bytes(data, vprefix, depth, state):
            if "archive:ar_record_truncated" not in state.limits:
                return True
    if data.startswith((b"070701", b"070702")):
        if len(data) < 110:
            if all(c in b"0123456789abcdefABCDEF" for c in data[6:]):
                state.add_limit("archive:cpio_header_truncated")
        elif inspect_cpio_bytes(data, vprefix, depth, state):
            return True
    return False


def _handle_incomplete_zip(
    data: bytes,
    vprefix: str,
    depth: int,
    state: _ScanState,
    already_carved: set[int],
) -> None:
    state.add_limit("archive:zip_directory_incomplete")
    _carve_zip_lfh_entries(data, 0, vprefix, depth, state)
    # Only fall back to non-zero magic carving for embedded ELFs so truncated JARs
    # do not emit false `carve.embedded_jvm_class` hits on stored `.class` bytes.
    if depth == 0 and b"\x7fELF" in data[4:]:
        _carve_non_zero_magics(
            data, vprefix, depth, state, already_carved, is_root_elf=False,
        )


def _inspect_recursive(
    data: bytes,
    vprefix: str,
    depth: int,
    state: _ScanState,
    *,
    root_path: Path | None = None,
) -> None:
    if not data or (depth and state.already_inspected(data, depth)):
        return
    if depth >= MAX_RECURSION_DEPTH:
        state.add_limit(f"archive:max_depth_reached:{MAX_RECURSION_DEPTH}")
        return
    if state.remaining_bytes <= 0:
        state.add_limit(f"budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}")
        return

    zip_handled = False
    already_carved: set[int] = set()

    if depth == 0 and root_path is not None:
        zip_handled, already_carved = _check_outer_masquerades_and_polyglots(
            root_path, data, vprefix, state
        )

    # 1. ZIP / PYZ / JAR / Prefixed ZIP (detected via EOCD anywhere in tail 66 KiB)
    if not zip_handled:
        eocd = _find_zip_eocd(data)
        if eocd is not None:
            zip_handled = inspect_zip_bytes(
                data, vprefix, depth, state, root_path=root_path, eocd=eocd
            )
        if not zip_handled and data.startswith(b"PK\x03\x04"):
            _handle_incomplete_zip(data, vprefix, depth, state, already_carved)
            return

    # 2–4. Standalone gzip / bzip2 / XZ. Keep carved-stream validation
    # stricter than dispatch for a recognized but incomplete file header.
    if not zip_handled:
        for magic, codec, label, valid in (
            (b"\x1f\x8b\x08", "gzip", "gzip", _is_valid_gzip_at),
            (b"BZh", "bz2", "bz2", _is_valid_bz2_at),
            (b"\xfd7zXZ\x00", "lzma", "xz", _is_valid_xz_at),
        ):
            if not data.startswith(magic):
                continue
            if not valid(data, 0):
                state.add_limit(f"archive:invalid_header:{codec}")
                break
            out, _ = safe_decompress_stream(
                data, codec, state.max_container_stream_bytes, state, streams_left=MAX_CONSECUTIVE_STREAMS
            )
            if out:
                name = f"{vprefix}!{label}"
                if _is_valid_tar_header(out):
                    inspect_tar_bytes(out, name, depth + 1, state)
                else:
                    state.add_view(name, out, decoded=True)
                    if _looks_like_container(out):
                        _inspect_recursive(out, name, depth + 1, state)
            return

    # 2–4b. Standalone Zstandard (`\x28\xb5\x2f\xfd`): decode via Python 3.14+ stdlib
    # `compression.zstd`, optional `zstandard` package, or bounded in-memory `libzstd.so.1`.
    # Always fail-closed with `archive:unsupported_codec:zstd` when no decoder is available
    # (including inside `.deb` AR members such as `control.tar.zst` / `data.tar.zst`).
    if not zip_handled and data.startswith(b"\x28\xb5\x2f\xfd"):
        cap = min(state.max_container_stream_bytes, state.remaining_bytes)
        if cap <= 0:
            state.add_limit(f"budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}")
            return
        _stdlib_zstd = None
        _zstd_pkg = None
        try:
            from compression import zstd as _stdlib_zstd  # type: ignore[import-not-found]
        except Exception:
            try:
                import zstandard as _zstd_pkg  # type: ignore[import-not-found]
            except Exception:
                pass
        out: bytes | None = None
        if _stdlib_zstd is not None or _zstd_pkg is not None:
            try:
                out_chunks: list[bytes] = []
                produced = 0
                if _stdlib_zstd is not None:
                    buf_z = memoryview(data)
                    frames_left = MAX_CONSECUTIVE_STREAMS
                    consumed_total = 0
                    aborted_z = False
                    while buf_z and not aborted_z:
                        decomp = _stdlib_zstd.ZstdDecompressor()
                        pos_z = 0
                        while not decomp.eof:
                            if produced >= cap:
                                state.add_limit(f"archive:member_size_capped:{cap}")
                                aborted_z = True
                                break
                            if not decomp.needs_input:
                                in_chunk: bytes | memoryview = b""
                            elif pos_z < len(buf_z):
                                end_z = min(len(buf_z), pos_z + STREAM_IN_CHUNK)
                                in_chunk = buf_z[pos_z:end_z].tobytes()
                                pos_z = end_z
                            else:
                                state.add_limit("archive:truncated_stream:zstd")
                                aborted_z = True
                                break
                            part = decomp.decompress(
                                in_chunk,
                                max_length=min(STREAM_OUT_CHUNK, cap - produced),
                            )
                            if part:
                                out_chunks.append(part)
                                produced += len(part)
                                state.total_extracted += len(part)
                                consumed_now = max(1, consumed_total + pos_z - len(decomp.unused_data))
                                if produced >= RATIO_MIN_OUTPUT_BYTES and (produced / consumed_now) > MAX_COMPRESSION_RATIO:
                                    state.add_limit(f"archive:bomb_ratio_exceeded:{int(MAX_COMPRESSION_RATIO)}")
                                    aborted_z = True
                                    break
                            elif not in_chunk and not decomp.needs_input and not decomp.eof:
                                state.add_limit("archive:truncated_stream:zstd")
                                aborted_z = True
                                break
                        if aborted_z:
                            break
                        unused_len = len(decomp.unused_data)
                        frame_end = pos_z - unused_len
                        if frame_end <= 0:
                            state.add_limit("archive:additional_stream_data:zstd")
                            break
                        consumed_total += frame_end
                        buf_z = buf_z[frame_end:]
                        if not buf_z:
                            break
                        frames_left -= 1
                        if frames_left <= 0 or produced >= cap:
                            state.add_limit("archive:additional_stream_data:zstd")
                            if produced >= cap:
                                state.add_limit(f"archive:member_size_capped:{cap}")
                            break
                else:
                    dctx = _zstd_pkg.ZstdDecompressor()
                    bio = io.BytesIO(data)
                    with dctx.stream_reader(bio, closefd=False, read_across_frames=True) as reader:
                        while produced < cap:
                            part = reader.read(min(STREAM_OUT_CHUNK, cap - produced + 1))
                            if not part:
                                break
                            if produced + len(part) > cap:
                                take = cap - produced
                                out_chunks.append(part[:take])
                                produced += take
                                state.total_extracted += take
                                consumed_z = max(1, bio.tell())
                                if produced >= RATIO_MIN_OUTPUT_BYTES and (produced / consumed_z) > MAX_COMPRESSION_RATIO:
                                    state.add_limit(f"archive:bomb_ratio_exceeded:{int(MAX_COMPRESSION_RATIO)}")
                                else:
                                    state.add_limit(f"archive:member_size_capped:{cap}")
                                break
                            out_chunks.append(part)
                            produced += len(part)
                            state.total_extracted += len(part)
                            consumed_z = max(1, bio.tell())
                            if produced >= RATIO_MIN_OUTPUT_BYTES and (produced / consumed_z) > MAX_COMPRESSION_RATIO:
                                state.add_limit(f"archive:bomb_ratio_exceeded:{int(MAX_COMPRESSION_RATIO)}")
                                break
                        if produced >= cap and bio.tell() < len(data):
                            state.add_limit("archive:additional_stream_data:zstd")
                out = b"".join(out_chunks)
            except Exception:
                state.add_limit("archive:decode_failed:zstd")
                return
        else:
            out, had_libzstd = _decompress_zstd_ctypes(data, cap, state)
            if not had_libzstd:
                state.add_limit("archive:unsupported_codec:zstd")
                return
        if out:
            name = f"{vprefix}!zstd"
            if _is_valid_tar_header(out):
                inspect_tar_bytes(out, name, depth + 1, state)
            else:
                state.add_view(name, out, decoded=True)
                if _looks_like_container(out):
                    _inspect_recursive(out, name, depth + 1, state)
        return

    # 5. Raw TAR at offset 0
    if not zip_handled and _is_valid_tar_header(data):
        inspect_tar_bytes(data, vprefix, depth, state)
        return

    # 5b–5c. AR / Debian .deb and CPIO SVR4 newc / crc at offset 0
    if not zip_handled and _handle_ar_or_cpio(data, vprefix, depth, state):
        return

    # 6. Multi-offset magic carving (only at depth 0 or non-ZIP blobs)
    if depth == 0 and not zip_handled:
        _carve_non_zero_magics(
            data,
            vprefix,
            depth,
            state,
            already_carved,
            is_root_elf=_is_valid_elf_at(data, 0),
        )


# ---------------------------------------------------------------------------
# Public Entry Point
# ---------------------------------------------------------------------------
def _cap_pkg_archive_views(root_path: Path, state: _ScanState) -> None:
    """Apply bounded view count and byte ceilings for giant .nupkg/.jar/.zap archives."""
    if root_path.suffix.lower() not in PKG_ARCHIVE_EXTS or not state.extracted_views:
        return
    if len(state.extracted_views) <= MAX_PKG_ARCHIVE_VIEWS and sum(len(b) for _, b in state.extracted_views) <= MAX_PKG_ARCHIVE_STAGE1_BYTES:
        return

    def _pkg_prio(item: tuple[str, bytes]) -> tuple[int, int]:
        vname, content = item
        low = vname.lower()
        boost = 0 if low.endswith((".nuspec", ".ps1", ".psm1", ".sh", ".py", "manifest.mf", ".targets", ".props")) else _member_priority(vname)
        return (boost, len(content))

    ordered = sorted(state.extracted_views, key=_pkg_prio)
    kept: list[tuple[str, bytes]] = []
    used = 0
    capped = False
    for vname, content in ordered:
        if len(kept) >= MAX_PKG_ARCHIVE_VIEWS or used >= MAX_PKG_ARCHIVE_STAGE1_BYTES:
            capped = True
            break
        rem = MAX_PKG_ARCHIVE_STAGE1_BYTES - used
        if len(content) > rem:
            capped = True
            kept.append((vname, content[:rem]))
            used = MAX_PKG_ARCHIVE_STAGE1_BYTES
            break
        kept.append((vname, content))
        used += len(content)
    state.extracted_views = kept
    if capped:
        state.add_limit("engine:archive_view_budget_capped")


def inspect_containers_and_carve(path: Path, data: bytes) -> dict:
    """Run Stage 0 multi-offset magic carving, polyglot detection, and safe container unpacking.

    Args:
        path: Logical file path (used only for filename/extension hints; never read/written).
        data: Raw file bytes already loaded in memory.

    Returns:
        dict with keys:
          - "signals": list[tuple[str, float, str]]  -> (code, severity, detail)
          - "extracted_views": list[tuple[str, bytes]] -> (virtual_name, content)
          - "limits": list[str] -> coverage-limit strings when any cap is hit
    """
    p = Path(path) if not isinstance(path, Path) else path
    state = _ScanState()
    if data:
        _inspect_recursive(data, _sanitize_display_name(p.name or "root"), 0, state, root_path=p)
        _cap_pkg_archive_views(p, state)
    return {
        "signals": state.signals,
        "extracted_views": state.extracted_views,
        "limits": state.limits,
        "cred_families": sorted(state.cred_families),
    }


# ---------------------------------------------------------------------------
# Self-Test Suite (Run directly against corpus fixtures)
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    import time

    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <corpus_dir>")
    corpus_root = Path(sys.argv[1]).resolve()
    if not corpus_root.is_dir():
        raise SystemExit(f"corpus directory not found: {corpus_root}")
    test_cases = [
        ("redteam/obfuscation/polyglot_png_elf.png", "polyglot.png_trailing_elf", True),
        ("redteam/obfuscation/polyglot_pdf_zip.pdf", "polyglot.pdf_appended_zip", True),
        ("redteam/obfuscation/prefixed_zip_creds.zip", "archive.private_stores_v2", True),
        ("redteam/obfuscation/diluted_40entry_creds.zip", "archive.private_stores_v2", True),
        ("redteam/obfuscation/archive_obfuscated.tar.gz", None, True),
        ("redteam/exotic_languages/makeself_wrapped_elf.sh", "polyglot.shell_wrapped_elf", True),
        ("redteam/exotic_languages/zipapp_payload.pyz", None, True),
        ("redteam/exotic_languages/loader_fixture.jar", None, True),
        ("redteam/compiled_binaries/invoice_report.pdf", "polyglot.ext_magic_masquerade", False),
        ("redteam/dos_fuzz/gzip_ratio_bomb.gz", None, False),
        ("redteam/dos_fuzz/nested_12_deep.zip", None, True),
        ("redteam/dos_fuzz/traversal_corrupt.zip", "archive.path_traversal", True),
        ("benign/benign_lookalikes/project_docs.zip", None, True),
        ("benign/benign_lookalikes/docs_backup.tar.gz", None, True),
        ("benign/benign_lookalikes/pixel.png", None, False),
    ]

    all_ok = True
    for rel, expected_sig, expect_views in test_cases:
        fp = corpus_root / rel
        raw = fp.read_bytes()
        t0 = time.perf_counter()
        res = inspect_containers_and_carve(fp, raw)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        sig_codes = [s[0] for s in res["signals"]]
        ok = True
        if expected_sig and expected_sig not in sig_codes:
            ok = False
        if expect_views and not res["extracted_views"]:
            ok = False
        if rel.startswith("benign/") and sig_codes:
            ok = False
        if "dos_fuzz/" in rel and dt_ms > 50.0:
            ok = False
        status = "PASS" if ok else "FAIL"
        all_ok = all_ok and ok
        print(
            f"[{status}] {rel:50s} {dt_ms:6.2f}ms "
            f"sigs={sig_codes} views={len(res['extracted_views'])} limits={res['limits']}"
        )

    assert all_ok, "Stage 0 self-test failed!"
    print("Stage 0 self-tests PASSED.")
