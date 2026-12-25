#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""HearthProbe-Py v3 — Stage 0: Multi-Offset Magic Carving, Triple Polyglot Detection
& Safe Exotic Container Unpacker (ZIP/ZIP64, TAR, GZIP, BZ2, XZ, AR/.deb, CPIO).

Pure Python 3.10+ stdlib only. Zero code execution, zero disk extraction.
Strict resource bounds enforced per root scan to prevent archive bombs,
recursion bombs, path traversal, and parser DoS.
"""

from __future__ import annotations

import bz2
import ctypes
import hashlib
import io
import lzma
import re
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path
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
    lib = None
    for soname in ("libzstd.so.1", "libzstd.so"):
        try:
            cand = ctypes.CDLL(soname)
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
            break
        except (OSError, AttributeError):
            continue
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
                state.add_limit(f"archive:member_size_capped:{MAX_MEMBER_BYTES}")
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
                state.add_limit(f"archive:member_size_capped:{MAX_MEMBER_BYTES}")
                break
            if in_buf.pos == prev_in and out_buf.pos == 0:
                break
        if last_rc != 0 and produced < cap:
            state.add_limit("archive:decode_failed:zstd")
            return (b"".join(out_chunks) if out_chunks else None, True)
        return (b"".join(out_chunks), True)
    finally:
        lib.ZSTD_freeDStream(dstream)

# ---------------------------------------------------------------------------
# Hard Anti-DoS Resource Bounds (Per Root Scan)
# ---------------------------------------------------------------------------
MAX_RECURSION_DEPTH = 8
MAX_CONSECUTIVE_STREAMS = 8
MAX_LZMA_MEMORY = 96 * 1024 * 1024  # Includes room for the preset-9 dictionary.
MAX_TOTAL_EXTRACTED = 4 * 1024 * 1024      # 4 MiB global extracted budget
MAX_MEMBER_BYTES = 512 * 1024              # 512 KiB per member / stream
MAX_COMPRESSION_RATIO = 100.0              # Abort immediately when ratio > 100:1
RATIO_MIN_OUTPUT_BYTES = 64 * 1024         # Enforce ratio check once output >= 64 KiB
MAX_MEMBERS_INSPECTED = 512                # Max archive members decompressed
MAX_CD_ENTRIES_SCANNED = 4096              # Max ZIP/TAR directory headers scanned for cred bundles
MAX_CARVED_OBJECTS = 24                    # Max non-zero offset carved objects per root
MAX_CARVE_SCAN_BYTES = 8 * 1024 * 1024     # Max bytes scanned for multi-offset carving
MAX_CARVED_LFH_ENTRIES = 64                # Max local-file-header entries carved directly
MAX_FAILED_CARVE_PROBES = 64               # Cap failed carved stream probes per codec (anti-DoS)
STREAM_IN_CHUNK = 4096                     # Compressed input chunk size
STREAM_OUT_CHUNK = 32768                   # Max decompressed bytes per incremental step

# ---------------------------------------------------------------------------
# Format Constants & Classification Tables
# ---------------------------------------------------------------------------
DOC_IMAGE_EXTS = frozenset({
    ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp",
    ".txt", ".docx", ".xlsx", ".pptx", ".svg", ".rtf", ".odt", ".csv",
})

HIGH_PRIORITY_MEMBER_EXTS = frozenset({
    ".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts",
    ".rb", ".php", ".pl", ".ps1", ".lua", ".awk", ".tcl", ".nix",
    ".scm", ".m4", ".toml",
    ".class", ".jar", ".pyc", ".wasm", ".luac", ".elf", ".so", ".o",
    ".c", ".rs", ".go", ".zip", ".pyz", ".tar", ".gz", ".tgz", ".bz2", ".xz",
    ".deb", ".ar", ".cpio",
    ".json", ".yaml", ".yml", ".desktop", ".service", ".md",
})

ZIP_PREFIX_BENIGN_EXTS = frozenset({".pyz", ".whl", ".egg"})

# Private credential store families (normalized lowercase POSIX path)
_CRED_FAMILY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ssh_key", re.compile(r"(?:^|/)\.?ssh/(?:id_(?:rsa|ed25519|ecdsa|dsa)|authorized_keys|identity)$")),
    ("aws_creds", re.compile(r"(?:^|/)\.?aws/(?:credentials|config)$")),
    ("git_creds", re.compile(r"(?:^|/)\.?git-credentials$")),
    ("kube_config", re.compile(r"(?:^|/)\.?kube/config$")),
    ("pypi_rc", re.compile(r"(?:^|/)\.?pypirc$")),
    ("npm_rc", re.compile(r"(?:^|/)\.?npmrc$")),
    ("docker_cfg", re.compile(r"(?:^|/)\.?docker/config\.json$")),
    ("gnupg_priv", re.compile(r"(?:^|/)\.?gnupg/(?:private-keys|secring\.gpg|trustdb\.gpg)")),
    ("firefox_creds", re.compile(r"(?:^|/)(?:key4\.db|logins\.json)$")),
    ("chromium_creds", re.compile(r"(?:^|/)(?:login data|local state)$")),
    ("crypto_wallet", re.compile(r"(?:^|/)(?:wallet\.dat|keystore/[^/]+\.json)$")),
    ("netrc", re.compile(r"(?:^|/)\.netrc$")),
)

_MAKESELF_MARKERS = (
    b"tail", b"dd ", b"/tmp", b"/dev/shm", b"chmod",
    b"mktemp", b"skip=", b"archive", b"exec ", b"eval ",
)


@dataclass
class _ScanState:
    signals: list[tuple[str, float, str]] = field(default_factory=list)
    extracted_views: list[tuple[str, bytes]] = field(default_factory=list)
    limits: list[str] = field(default_factory=list)
    total_extracted: int = 0
    members_inspected: int = 0
    carved_objects: int = 0
    _seen_signals: set[tuple[str, str]] = field(default_factory=set)
    _seen_limits: set[str] = field(default_factory=set)
    _seen_hashes: set[bytes] = field(default_factory=set)
    _nested_depth: dict[bytes, int] = field(default_factory=dict)

    @property
    def remaining_bytes(self) -> int:
        return max(0, MAX_TOTAL_EXTRACTED - self.total_extracted)

    def add_signal(self, code: str, severity: float, detail: str) -> None:
        key = (code, detail)
        if key not in self._seen_signals:
            self._seen_signals.add(key)
            self.signals.append((code, float(severity), detail))

    def add_limit(self, limit: str) -> None:
        if limit not in self._seen_limits:
            self._seen_limits.add(limit)
            self.limits.append(limit)

    def member_size(self, size: int) -> int:
        take = min(size, MAX_MEMBER_BYTES, self.remaining_bytes)
        if take < size:
            self.add_limit(f"archive:member_size_capped:{take}")
        return take

    def add_view(self, virtual_name: str, content: bytes, *, decoded: bool = False) -> bool:
        if not content:
            return False
        # The decoder accounts for output as it is produced, even when it
        # stops on a limit. Charge uncompressed members before deduplication.
        if not decoded:
            if not self.remaining_bytes:
                self.add_limit(f"budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}")
                return False
            content = content[:self.member_size(len(content))]
            self.total_extracted += len(content)
        digest = hashlib.blake2b(content, digest_size=12).digest()
        if digest in self._seen_hashes:
            return False
        self._seen_hashes.add(digest)
        self.extracted_views.append((virtual_name, content))
        return True

    def already_inspected(self, content: bytes, depth: int) -> bool:
        """Allow a shallower revisit when it can reach more nested members."""
        digest = hashlib.blake2b(content, digest_size=12).digest()
        previous = self._nested_depth.get(digest)
        if previous is not None and previous <= depth:
            return True
        self._nested_depth[digest] = depth
        return False


# ---------------------------------------------------------------------------
# Magic Validators (High-Precision Pre-Checks)
# ---------------------------------------------------------------------------
def _is_valid_elf_at(data: bytes, pos: int) -> bool:
    """Validate an ELF header at offset `pos` (handles standard, synthetic stub, and non-zero EI_PAD ELFs)."""
    rem = len(data) - pos
    if rem < 52:
        return False
    if data[pos : pos + 4] != b"\x7fELF":
        return False
    ei_class = data[pos + 4]
    ei_data = data[pos + 5]
    ei_version = data[pos + 6]
    if ei_class not in (1, 2) or ei_data not in (1, 2) or ei_version != 1:
        return False
    endian = "<" if ei_data == 1 else ">"
    e_type = struct.unpack_from(endian + "H", data, pos + 16)[0]
    if e_type not in (0, 1, 2, 3, 4):
        return False
    # Standard and synthetic stub ELFs have zeroed EI_PAD bytes [9..16].
    if data[pos + 9 : pos + 16] == b"\x00\x00\x00\x00\x00\x00\x00":
        return True
    # Linux fs/binfmt_elf.c ignores e_ident[EI_PAD]. Accept non-zero EI_PAD when
    # the remaining ELF header fields satisfy kernel-loadable structural invariants.
    hdr_size = 52 if ei_class == 1 else 64
    if rem < hdr_size or e_type not in (1, 2, 3):
        return False
    e_machine = struct.unpack_from(endian + "H", data, pos + 18)[0]
    e_version = struct.unpack_from(endian + "I", data, pos + 20)[0]
    ehsize_off = 40 if ei_class == 1 else 52
    e_ehsize, e_phentsize = struct.unpack_from(endian + "HH", data, pos + ehsize_off)
    expected_phent = 32 if ei_class == 1 else 56
    return (
        e_machine != 0
        and e_version == 1
        and e_ehsize == hdr_size
        and e_phentsize in (0, expected_phent)
    )


_SQUASHFS_INVALID_TBL = 0xFFFFFFFFFFFFFFFF


def _verified_elf_trailer_end(data: bytes, elf_end: int) -> int | None:
    """Return the verified end offset of a legitimate ELF trailer, or None if unverified.

    For AppImage SquashFS 4.0 trailers, enforces strict structural invariants:
    inodes > 0, no_ids >= 1, bytes_used >= 4096, valid table offsets < bytes_used,
    and returns elf_end + bytes_used + 4096 when an unverified tail exists beyond
    the 4 KiB SquashFS block-alignment slack so trailing payloads are still carved.
    """
    n = len(data)
    if elf_end <= 0 or elf_end >= n:
        return None
    overlay_len = n - elf_end

    # 1. AppImage SquashFS 4.0 superblock (96 bytes at elf_end)
    if overlay_len >= 96 and data[elf_end : elf_end + 4] in (b"hsqs", b"sqsh"):
        sq_endian = "<" if data[elf_end : elf_end + 4] == b"hsqs" else ">"
        inodes = struct.unpack_from(sq_endian + "I", data, elf_end + 4)[0]
        block_size = struct.unpack_from(sq_endian + "I", data, elf_end + 12)[0]
        comp_id, block_log = struct.unpack_from(sq_endian + "HH", data, elf_end + 20)
        no_ids = struct.unpack_from(sq_endian + "H", data, elf_end + 26)[0]
        s_major, s_minor = struct.unpack_from(sq_endian + "HH", data, elf_end + 28)
        (
            bytes_used,
            id_tbl,
            xattr_tbl,
            inode_tbl,
            dir_tbl,
            frag_tbl,
            lookup_tbl,
        ) = struct.unpack_from(sq_endian + "7Q", data, elf_end + 40)

        def _opt_tbl(off: int) -> bool:
            return off == _SQUASHFS_INVALID_TBL or (96 <= off < bytes_used)

        def _valid_sq_meta_block(rel_off: int) -> bool:
            if not (96 <= rel_off and rel_off + 2 < bytes_used):
                return False
            abs_off = elf_end + rel_off
            hdr = struct.unpack_from(sq_endian + "H", data, abs_off)[0]
            blk_sz = hdr & 0x7FFF
            uncompressed = bool(hdr & 0x8000)
            if not (1 <= blk_sz <= 8192) or rel_off + 2 + blk_sz > bytes_used:
                return False
            if not uncompressed:
                if comp_id == 1:
                    if blk_sz < 6:
                        return False
                    cmf, flg = data[abs_off + 2], data[abs_off + 3]
                    if (cmf & 0x0F) != 8 or (cmf >> 4) > 7 or (((cmf << 8) | flg) % 31) != 0:
                        return False
                elif comp_id == 4:
                    if blk_sz < 12 or data[abs_off + 2 : abs_off + 8] != b"\xfd7zXZ\x00":
                        return False
                elif comp_id == 6:
                    if blk_sz < 8 or data[abs_off + 2 : abs_off + 6] != b"\x28\xb5\x2f\xfd":
                        return False
            return True

        def _valid_id_table() -> bool:
            if id_tbl + 8 > bytes_used:
                return False
            id_blk_ptr = struct.unpack_from(sq_endian + "Q", data, elf_end + id_tbl)[0]
            return 96 <= id_blk_ptr < id_tbl and _valid_sq_meta_block(id_blk_ptr)

        if (
            s_major == 4
            and s_minor == 0
            and inodes > 0
            and no_ids >= 1
            and 1 <= comp_id <= 6
            and 12 <= block_log <= 20
            and block_size == (1 << block_log)
            and 4096 <= bytes_used <= overlay_len
            and 96 <= inode_tbl < dir_tbl <= id_tbl < bytes_used
            and _opt_tbl(xattr_tbl)
            and _opt_tbl(frag_tbl)
            and _opt_tbl(lookup_tbl)
            and _valid_sq_meta_block(inode_tbl)
            and _valid_sq_meta_block(dir_tbl)
            and _valid_id_table()
        ):
            sq_end = elf_end + bytes_used
            if overlay_len - bytes_used <= 4096:
                if data[sq_end:n].count(0) == (n - sq_end):
                    return n
                # Non-zero trailing slack within 4 KiB window must be carved!
                return sq_end
            # Valid SquashFS followed by tail beyond 4 KiB block padding:
            # skip only verified all-zero 4 KiB alignment padding.
            pad_end = sq_end + 4096
            if data[sq_end:pad_end].count(0) == 4096:
                return pad_end
            return sq_end

    # 2. Linux kernel module signature (ET_REL only, exact EOF magic + struct module_signature + DER)
    mod_magic = b"~Module signature appended~\n"
    if overlay_len >= 72 and data.endswith(mod_magic) and len(data) >= 20:
        ei_data = data[5]
        if ei_data in (1, 2):
            e_type = struct.unpack_from(("<" if ei_data == 1 else ">") + "H", data, 16)[0]
            if e_type == 1:  # ET_REL
                hdr_off = n - len(mod_magic) - 12
                if hdr_off > elf_end:
                    _algo, _hash, id_type, signer_len, key_id_len = data[hdr_off : hdr_off + 5]
                    sig_len = struct.unpack_from(">I", data, hdr_off + 8)[0]
                    if (
                        id_type in (0, 1, 2)
                        and sig_len >= 32
                        and elf_end + sig_len + 12 + len(mod_magic) == n
                        and (id_type != 2 or (signer_len == 0 and key_id_len == 0 and data[elf_end] == 0x30))
                    ):
                        return n

    # 3. PyInstaller CArchive MEI cookie (24 B or 88 B ending at EOF with valid TOC/pkg_len)
    mei_magic = b"MEI\x0c\x0b\x0a\x0b\x0e"
    for cookie_len in (88, 24):
        if overlay_len >= cookie_len and n >= cookie_len:
            cookie_pos = n - cookie_len
            if cookie_pos >= elf_end and data[cookie_pos : cookie_pos + 8] == mei_magic:
                pkg_len, toc_pos, toc_len, pyvers = struct.unpack_from(">IIII", data, cookie_pos + 8)
                if (
                    cookie_len <= pkg_len <= overlay_len
                    and overlay_len - pkg_len <= 4096
                    and toc_len >= 18
                    and toc_pos + toc_len <= pkg_len
                    and 20 <= pyvers <= 400
                ):
                    return n

    return None


def _is_verified_elf_trailer(data: bytes, elf_end: int) -> bool:
    """Return True iff the entire ELF overlay from elf_end to EOF is a verified trailer."""
    return _verified_elf_trailer_end(data, elf_end) == len(data)


def _is_valid_gzip_at(data: bytes, pos: int) -> bool:
    rem = len(data) - pos
    if rem < 18:
        return False
    if data[pos : pos + 3] != b"\x1f\x8b\x08":
        return False
    flg = data[pos + 3]
    if (flg & 0xE0) != 0:
        return False
    return True


def _is_valid_bz2_at(data: bytes, pos: int) -> bool:
    rem = len(data) - pos
    if rem < 14:
        return False
    if data[pos : pos + 3] != b"BZh":
        return False
    lvl = data[pos + 3]
    if not (ord("1") <= lvl <= ord("9")):
        return False
    # Standard 6-byte pi block header (1AY&SY) or empty stream footer (177245385090)
    hdr6 = data[pos + 4 : pos + 10]
    return hdr6 == b"\x31\x41\x59\x26\x53\x59" or hdr6 == b"\x17\x72\x45\x38\x50\x90"


def _is_valid_xz_at(data: bytes, pos: int) -> bool:
    rem = len(data) - pos
    if rem < 12:
        return False
    if data[pos : pos + 6] != b"\xfd7zXZ\x00":
        return False
    flags = data[pos + 6 : pos + 8]
    if flags[0] != 0 or (flags[1] & 0xF0) != 0:
        return False
    expected_crc = struct.unpack_from("<I", data, pos + 8)[0]
    return (zlib.crc32(flags) & 0xFFFFFFFF) == expected_crc


def _is_valid_wasm_at(data: bytes, pos: int) -> bool:
    return (len(data) - pos) >= 8 and data[pos : pos + 8] == b"\x00asm\x01\x00\x00\x00"


def _is_valid_jvm_class_at(data: bytes, pos: int) -> bool:
    """Validate JVM .class header (0xCAFEBABE) while rejecting Mach-O fat binaries."""
    rem = len(data) - pos
    if rem < 10 or data[pos : pos + 4] != b"\xca\xfe\xba\xbe":
        return False
    minor, major, cp_count = struct.unpack_from(">HHH", data, pos + 4)
    # JVM major versions: 45 (Java 1.1) through ~74; Mach-O fat has small nfat_arch (< 30) in bytes 4..8
    return 45 <= major <= 74 and cp_count >= 2


def _is_valid_lua_bytecode_at(data: bytes, pos: int) -> bool:
    rem = len(data) - pos
    if rem < 12 or data[pos : pos + 4] != b"\x1bLua":
        return False
    ver = data[pos + 4]
    fmt = data[pos + 5]
    return 0x51 <= ver <= 0x54 and fmt == 0


def _is_valid_tar_header(buf: bytes) -> bool:
    if len(buf) < 512:
        return False
    hdr = buf[:512]
    if hdr == b"\x00" * 512:
        return False
    # Fast path: POSIX/GNU ustar magic
    magic = hdr[257:263]
    if magic in (b"ustar\x00", b"ustar "):
        return True
    # Fallback: verify octal header checksum
    return _tar_checksum_valid(hdr)


def _tar_checksum_valid(hdr: bytes) -> bool:
    chksum_raw = hdr[148:156].rstrip(b"\x00 ").strip()
    if not chksum_raw:
        return False
    try:
        expected = int(chksum_raw, 8)
    except ValueError:
        return False
    actual = sum(hdr[:148]) + 8 * 32 + sum(hdr[156:512])
    # Some historical writers treated name bytes as signed characters.
    if actual != expected and not hdr.isascii():
        actual -= 256 * sum(byte >= 128 for byte in hdr)
    return actual == expected and expected > 0


# ---------------------------------------------------------------------------
# Path Normalization & Private Credential Store Classifier
# ---------------------------------------------------------------------------
def _check_and_sanitize_member_name(raw_name: str) -> tuple[str, bool]:
    """Return (safe_virtual_name, is_path_traversal). Never touches disk."""
    norm = raw_name.replace("\\", "/")
    is_traversal = False
    if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":" and norm[0].isalpha()):
        is_traversal = True
    parts = norm.split("/")
    safe_parts: list[str] = []
    for p in parts:
        if p == "..":
            is_traversal = True
            safe_parts.append("_dotdot_")
        elif p in ("", "."):
            continue
        else:
            safe_parts.append(p)
    safe_name = "/".join(safe_parts) or "unnamed"
    return safe_name, is_traversal


def _classify_cred_families(member_names: Iterable[str]) -> set[str]:
    """Identify distinct private credential store families present in archive entries."""
    families: set[str] = set()
    firefox_parts: set[str] = set()
    for raw in member_names:
        norm = raw.replace("\\", "/").lstrip("./").lower()
        if not norm or norm.endswith("/"):
            continue
        if norm.endswith(".pub"):
            continue
        for fam, pat in _CRED_FAMILY_PATTERNS:
            if pat.search(norm):
                if fam == "firefox_creds":
                    if norm.endswith("key4.db"):
                        firefox_parts.add("key4.db")
                    elif norm.endswith("logins.json"):
                        firefox_parts.add("logins.json")
                    families.add(fam)
                else:
                    families.add(fam)
                break
    return families


def _member_priority(name: str) -> int:
    """Lower integer = higher priority for bounded content extraction."""
    low = name.lower()
    base = low.rsplit("/", 1)[-1]
    if base in ("__main__.py", "makefile", "setup.py", "pyproject.toml", "build.rs", "manifest.mf", "skill.md", ".cursorrules"):
        return 0
    dot = base.rfind(".")
    if dot == -1:
        return 1  # extensionless (possible script/ELF)
    ext = base[dot:]
    if ext in HIGH_PRIORITY_MEMBER_EXTS:
        return 0 if ext in (".py", ".sh", ".class", ".jar", ".elf", ".wasm", ".pyc", ".luac") else 1
    return 2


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
    cap = min(max_output, MAX_MEMBER_BYTES, state.remaining_bytes)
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
    if ver_need > 63 or method not in (0, 8, 12, 14):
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
    """Parse up to MAX_CD_ENTRIES_SCANNED Central Directory entries, handling prefixed ZIPs."""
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

    if total_entries > MAX_CD_ENTRIES_SCANNED:
        state.add_limit(f"archive:zip_cd_entries_capped:{MAX_CD_ENTRIES_SCANNED}")

    count = 0
    while pos + 46 <= cd_end and count < MAX_CD_ENTRIES_SCANNED:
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
        next_pk = data.find(b"PK\x03\x04", data_start, min(len(data), data_start + MAX_MEMBER_BYTES))
        next_cd = data.find(b"PK\x01\x02", data_start, min(len(data), data_start + MAX_MEMBER_BYTES))
        cands = [p for p in (next_pk, next_cd) if p != -1]
        end_bound = min(cands) if cands else min(len(data), data_start + MAX_MEMBER_BYTES)
        comp_slice = data[data_start:end_bound]
        if not comp_slice:
            return None
    elif data_start + comp_size > len(data):
        state.add_limit("archive:zip_member_truncated")
        # Allow bounded partial read if truncated
        comp_slice = data[data_start : min(len(data), data_start + MAX_MEMBER_BYTES)]
        if not comp_slice:
            return None
    else:
        comp_slice = data[data_start : data_start + comp_size]

    # Pre-check declared compression ratio for obvious zip bombs
    if (
        uncomp_size >= RATIO_MIN_OUTPUT_BYTES
        and uncomp_size > MAX_COMPRESSION_RATIO * max(len(comp_slice), 512)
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
        out, _ = safe_decompress_stream(comp_slice, codec, MAX_MEMBER_BYTES, state)
    elif method == 14:  # ZIP LZMA has a two-byte version and five property bytes.
        if len(comp_slice) <= 9 or struct.unpack_from("<H", comp_slice, 2)[0] != 5:
            state.add_limit("archive:zip_invalid_lzma")
            return None
        # Reconstruct LZMA-alone header (5B props + 8B unknown size)
        lzma_stream = comp_slice[4:9] + b"\xff" * 8 + comp_slice[9:]
        out, _ = safe_decompress_stream(lzma_stream, "lzma", MAX_MEMBER_BYTES, state)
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
        sample = ", ".join(traversal_names[:3])
        state.add_signal(
            "archive.path_traversal",
            2.0,
            f"Carved ZIP contains {len(traversal_names)} path-traversal member(s): {sample}",
        )
        state.add_limit("archive:path_traversal_rejected")

    families = _classify_cred_families(e.name for e in entries if e.uncomp_size > 0)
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
            state.add_limit(f"budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}")
            break
        state.members_inspected += 1
        content = _decompress_zip_entry(data, entry, 0, state)
        if not content:
            continue
        extracted_any = True
        member_vname = f"{vprefix}!zip:{entry.safe_name}"
        state.add_view(member_vname, content, decoded=entry.method != 0)
        if _looks_like_container(content, entry.safe_name):
            _inspect_recursive(content, member_vname, depth + 1, state)

    return extracted_any or bool(entries)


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
            comment = data[c_start : c_start + comment_len]
            if _is_valid_elf_at(comment, 0):
                eocd_comment_handled = True
                state.add_signal(
                    "polyglot.zip_eocd_comment_elf",
                    8.5,
                    f"ZIP EOCD comment embeds ELF binary ({len(comment)} B at offset {c_start})",
                )
                state.add_view(f"{vprefix}!zip_eocd_comment_elf@{c_start}", comment[:MAX_MEMBER_BYTES])
            else:
                eocd_comment_handled = True
                c_tag = f"{vprefix}!zip_eocd_comment@{c_start}"
                state.add_view(c_tag, comment[:MAX_MEMBER_BYTES])
                if _looks_like_container(comment):
                    _inspect_recursive(comment, c_tag, depth + 1, state)

    if not entries:
        return eocd_comment_handled

    # Detect prefixed ZIP when not already handled as PDF/PNG polyglot or benign .pyz
    if depth == 0 and base_offset > 0 and not outer_polyglot_flagged:
        ext = root_path.suffix.lower() if root_path else ""
        prefix_head = data[: min(base_offset, 256)].lower()
        is_benign_pyz = (
            ext in ZIP_PREFIX_BENIGN_EXTS
            and prefix_head.startswith(b"#!")
            and b"python" in prefix_head
        )
        if not is_benign_pyz:
            state.add_signal(
                "polyglot.prefixed_zip",
                4.5,
                f"ZIP archive has {base_offset}-byte leading prefix before first header",
            )

    # Path traversal check across all scanned CD entries
    traversal_names = [e.name for e in entries if e.is_traversal]
    if traversal_names:
        sample = ", ".join(traversal_names[:3])
        state.add_signal(
            "archive.path_traversal",
            2.0,
            f"ZIP contains {len(traversal_names)} path-traversal member(s): {sample}",
        )
        state.add_limit("archive:path_traversal_rejected")

    # Private credential store bundle detection (up to 512 entries — defeats 32-entry dilution!)
    families = _classify_cred_families(e.name for e in entries if e.uncomp_size > 0)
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
            state.add_limit(f"budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}")
            break

        state.members_inspected += 1
        content = _decompress_zip_entry(data, entry, base_offset, state)
        if not content:
            continue

        member_vname = f"{vprefix}!zip:{entry.safe_name}"
        state.add_view(member_vname, content, decoded=entry.method != 0)

        # Recurse into nested containers (respecting MAX_RECURSION_DEPTH)
        if _looks_like_container(content, entry.safe_name):
            _inspect_recursive(content, member_vname, depth + 1, state)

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


def inspect_tar_bytes(data: bytes, vprefix: str, depth: int, state: _ScanState) -> bool:
    """Safely parse an in-memory POSIX/GNU/PAX TAR stream. Returns True if valid TAR."""
    if depth >= MAX_RECURSION_DEPTH:
        state.add_limit(f"archive:max_depth_reached:{MAX_RECURSION_DEPTH}")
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

    while pos + 512 <= n and header_count < MAX_CD_ENTRIES_SCANNED:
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
        elif typeflag == b"L":  # GNU LongName
            long_bytes = data[data_off : data_off + min(size, 4096)]
            pending_longname = long_bytes.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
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
            _, is_trav = _check_and_sanitize_member_name(full_name)
            if is_trav:
                traversal_names.append(full_name)
            if typeflag in (b"1", b"2") and link_name:
                _, link_trav = _check_and_sanitize_member_name(link_name)
                if link_trav:
                    traversal_names.append(link_name)

        if next_pos <= pos:
            break
        pos = next_pos

    # A completed body alone cannot tell us whether later records were lost.
    # Require both terminal blocks. Reaching the exact budget is fine when the
    # next record is the terminator.
    if data[pos:pos + 1024] != bytes(1024) or pending_longname is not None or pending_pax is not None:
        if header_count >= MAX_CD_ENTRIES_SCANNED:
            state.add_limit(f"archive:tar_entries_capped:{MAX_CD_ENTRIES_SCANNED}")
        else:
            state.add_limit("archive:tar_end_unverified")
    elif data.count(0, pos) != n - pos:
        state.add_limit("archive:tar_trailing_data")

    if traversal_names:
        sample = ", ".join(traversal_names[:3])
        state.add_signal(
            "archive.path_traversal",
            2.0,
            f"TAR contains {len(traversal_names)} path-traversal member(s): {sample}",
        )
        state.add_limit("archive:path_traversal_rejected")

    families = _classify_cred_families(member_names)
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
            state.add_limit(f"budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}")
            break
        if size == 0:
            continue

        state.members_inspected += 1
        take = state.member_size(size)
        content = data[data_off : data_off + take]
        member_vname = f"{vprefix}!tar:{safe_name}"
        state.add_view(member_vname, content)

        if _looks_like_container(content, safe_name):
            _inspect_recursive(content, member_vname, depth + 1, state)

    return header_count > 0 or bool(regular_entries)


# ---------------------------------------------------------------------------
# Safe In-Memory AR / .deb (`!<arch>\n`) & CPIO (`070701`/`070702`) Inspectors
# ---------------------------------------------------------------------------
def _is_valid_ar_header(data: bytes) -> bool:
    return len(data) >= 68 and data[:8] == b"!<arch>\n"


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

    while pos + 60 <= n and header_count < MAX_CD_ENTRIES_SCANNED:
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
        actual_off = data_off
        actual_size = size

        # BSD extended name `#1/<len>`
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
            # GNU long filename table
            gnu_strtab = data[actual_off : actual_off + min(actual_size, 65536)]
            name = ""
        elif name.startswith("/") and len(name) > 1 and name[1:].isdigit() and gnu_strtab:
            str_off = int(name[1:], 10)
            if str_off < len(gnu_strtab):
                end_idx = gnu_strtab.find(b"/\n", str_off)
                if end_idx == -1:
                    end_idx = gnu_strtab.find(b"\n", str_off)
                if end_idx == -1:
                    end_idx = min(len(gnu_strtab), str_off + 256)
                name = gnu_strtab[str_off:end_idx].decode("utf-8", errors="replace")
        else:
            name = name.rstrip("/")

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
        if header_count >= MAX_CD_ENTRIES_SCANNED:
            state.add_limit(f"archive:ar_entries_capped:{MAX_CD_ENTRIES_SCANNED}")
        else:
            state.add_limit("archive:ar_record_truncated")

    if traversal_names:
        sample = ", ".join(traversal_names[:3])
        state.add_signal(
            "archive.path_traversal",
            2.0,
            f"AR archive contains {len(traversal_names)} path-traversal member(s): {sample}",
        )
        state.add_limit("archive:path_traversal_rejected")

    families = _classify_cred_families(member_names)
    if len(families) >= 3:
        state.add_signal(
            "archive.private_stores_v2",
            8.0,
            f"AR archive bundles {len(families)} private credential families: {', '.join(sorted(families))}",
        )

    regular_entries.sort(key=lambda item: _member_priority(item[0]))
    for _raw_name, safe_name, data_off, size in regular_entries:
        if state.members_inspected >= MAX_MEMBERS_INSPECTED:
            state.add_limit(f"archive:max_members_inspected:{MAX_MEMBERS_INSPECTED}")
            break
        if state.remaining_bytes <= 0:
            state.add_limit(f"budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}")
            break
        state.members_inspected += 1
        take = state.member_size(size)
        content = data[data_off : data_off + take]
        member_vname = f"{vprefix}!ar:{safe_name}"
        state.add_view(member_vname, content)
        if _looks_like_container(content, safe_name):
            _inspect_recursive(content, member_vname, depth + 1, state)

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
        sample = ", ".join(traversal_names[:3])
        state.add_signal(
            "archive.path_traversal",
            2.0,
            f"CPIO archive contains {len(traversal_names)} path-traversal member(s): {sample}",
        )
        state.add_limit("archive:path_traversal_rejected")

    families = _classify_cred_families(member_names)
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
            state.add_limit(f"budget:max_total_extracted:{MAX_TOTAL_EXTRACTED}")
            break
        state.members_inspected += 1
        take = state.member_size(size)
        content = data[data_off : data_off + take]
        member_vname = f"{vprefix}!cpio:{safe_name}"
        state.add_view(member_vname, content)
        if _looks_like_container(content, safe_name):
            _inspect_recursive(content, member_vname, depth + 1, state)

    return header_count > 0 or bool(regular_entries)


# ---------------------------------------------------------------------------
# Polyglot, Masquerade & Multi-Offset Carving
# ---------------------------------------------------------------------------
def has_archive_header(data: bytes) -> bool:
    """Recognize supported headers even when the following bytes are incomplete."""
    return (data.startswith((b"PK\x03\x04", b"\x1f\x8b\x08", b"BZh", b"\xfd7zXZ\x00",
                             b"\x28\xb5\x2f\xfd", b"!<arch>\n", b"070701", b"070702"))
            or _is_valid_tar_header(data))


def _looks_like_container(data: bytes, name_hint: str = "") -> bool:
    if has_archive_header(data):
        return True
    if len(data) < 12:
        return False
    low = name_hint.lower()
    if low.endswith((".zip", ".jar", ".pyz", ".tar", ".gz", ".tgz", ".bz2", ".xz",
                     ".zst", ".zstd", ".tzst", ".deb", ".ar", ".cpio")):
        return True
    return False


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
        ph_count = min(e_phnum, 256, (n - e_phoff) // e_phentsize)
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
                snippet = data[abs_off : min(n, abs_off + MAX_MEMBER_BYTES)]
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
                kw = body[:nul].decode("latin-1", errors="replace")[:64]
                text = body[nul + 1 :]
                if len(text) >= 16:
                    tag = f"{vprefix}!png_tEXt:{kw}@{pos}"
                    state.add_view(tag, text[:MAX_MEMBER_BYTES])
                    extracted += 1
                    if _looks_like_container(text):
                        _inspect_recursive(text, tag, 1, state)
        elif ctype == b"zTXt" and len(body) >= 12:
            nul = body.find(b"\x00")
            if nul != -1 and nul + 2 < len(body) and body[nul + 1] == 0:
                kw = body[:nul].decode("latin-1", errors="replace")[:64]
                comp_data = body[nul + 2 :]
                out, _ = safe_decompress_stream(comp_data, "zlib", MAX_MEMBER_BYTES, state)
                if out and len(out) >= 16:
                    tag = f"{vprefix}!png_zTXt:{kw}@{pos}"
                    state.add_view(tag, out, decoded=True)
                    extracted += 1
                    if _looks_like_container(out):
                        _inspect_recursive(out, tag, 1, state)
        elif ctype == b"iTXt" and len(body) >= 16:
            nul1 = body.find(b"\x00")
            if nul1 != -1 and nul1 + 3 < len(body):
                kw = body[:nul1].decode("latin-1", errors="replace")[:64]
                comp_flag = body[nul1 + 1]
                comp_method = body[nul1 + 2]
                nul2 = body.find(b"\x00", nul1 + 3)
                nul3 = body.find(b"\x00", nul2 + 1) if nul2 != -1 else -1
                if nul3 != -1 and nul3 + 1 < len(body):
                    raw_payload = body[nul3 + 1 :]
                    payload: bytes | None = None
                    if comp_flag == 1 and comp_method == 0:
                        payload, _ = safe_decompress_stream(raw_payload, "zlib", MAX_MEMBER_BYTES, state)
                    elif comp_flag == 0:
                        payload = raw_payload[:MAX_MEMBER_BYTES]
                    if payload and len(payload) >= 16:
                        tag = f"{vprefix}!png_iTXt:{kw}@{pos}"
                        state.add_view(tag, payload, decoded=(comp_flag == 1))
                        extracted += 1
                        if _looks_like_container(payload):
                            _inspect_recursive(payload, tag, 1, state)

        pos = chunk_end


def _inspect_pdf_flate_streams(data: bytes, vprefix: str, state: _ScanState) -> None:
    """Bounded PDF /FlateDecode stream extractor mirroring Rust stage0 parity."""
    if not data.startswith(b"%PDF-") or len(data) < 32:
        return
    scan_end = min(len(data), MAX_CARVE_SCAN_BYTES)
    search = 5
    inflated = 0

    while search < scan_end and inflated < 64 and state.remaining_bytes > 0:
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

        hdr = data[max(0, s_pos - 512) : s_pos]
        if not (b"/FlateDecode" in hdr or b"/Fl " in hdr or b"/Fl]" in hdr or b"/Fl/" in hdr):
            continue
        if b"/Subtype /Image" in hdr or b"/Subtype/Image" in hdr:
            continue
        is_embedded_file = b"/EmbeddedFile" in hdr

        max_end = min(body_start + MAX_MEMBER_BYTES, scan_end)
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
        probe_state = _ScanState(
            total_extracted=state.total_extracted,
            members_inspected=state.members_inspected,
            carved_objects=state.carved_objects,
        )
        out, _ = safe_decompress_stream(raw_stream, "zlib", MAX_MEMBER_BYTES, probe_state)
        state.total_extracted = max(state.total_extracted, probe_state.total_extracted)
        if out and len(out) >= 16:
            tag = (
                f"{vprefix}!pdf_embedded_flate@{body_start}"
                if is_embedded_file
                else f"{vprefix}!pdf_flate@{body_start}"
            )
            state.add_view(tag, out, decoded=True)
            if _looks_like_container(out):
                _inspect_recursive(out, tag, 1, state)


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

    # 1. Extension-vs-Magic Masquerades (at offset 0)
    if ext in DOC_IMAGE_EXTS:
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

    # 2. PNG Outer Carrier + Text/Compressed Chunks + Trailing Overlay (after IEND)
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        _inspect_png_text_chunks(data, vprefix, state)
        iend_end = _find_png_logical_end(data)
        if iend_end is not None and iend_end < len(data):
            overlay = data[iend_end:]
            elf_rel = overlay.find(b"\x7fELF")
            if elf_rel != -1 and _is_valid_elf_at(overlay, elf_rel):
                abs_off = iend_end + elf_rel
                carved_offsets.add(abs_off)
                elf_bytes = data[abs_off : abs_off + MAX_MEMBER_BYTES]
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
                        _inspect_recursive(overlay, f"{vprefix}!png_overlay@{iend_end}", 1, state)

    # 3. JPEG Outer Carrier + Trailing Overlay (after 0xFF 0xD9)
    if data.startswith(b"\xff\xd8\xff") and len(data) > 32:
        eoi = data.rfind(b"\xff\xd9")
        if eoi != -1 and eoi + 2 + 16 <= len(data):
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

    # 3b. GIF87a / GIF89a Outer Carrier + Comment / Post-Trailer Embedded Script Polyglot
    if data.startswith((b"GIF89a", b"GIF87a")):
        _gif_hit, gif_carved = _inspect_gif_polyglot(data, vprefix, state)
        carved_offsets.update(gif_carved)

    # 3c. ELF Outer Carrier + Embedded ZIP / Archive / Script Triple Polyglot (after elf_end)
    if _is_valid_elf_at(data, 0):
        elf_end = _find_elf_logical_end(data)
        if elf_end is not None and elf_end + 16 <= len(data):
            trailer_end = _verified_elf_trailer_end(data, elf_end)
            scan_start = trailer_end if trailer_end is not None else elf_end
            if scan_start + 16 <= len(data):
                overlay = data[scan_start:]
                scan_lim = min(len(data), scan_start + MAX_CARVE_SCAN_BYTES)
                # 1) Embedded ZIP (handles arbitrary tail-padding past 66 KiB EOCD window!)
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
                            data, f"{vprefix}!elf_polyglot_zip@{pk_pos}", 1, state,
                            root_path=path, outer_polyglot_flagged=True, eocd=eocd,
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
                            sub = data[m_pos : min(len(data), m_pos + MAX_MEMBER_BYTES)]
                            probe_state = _ScanState(
                                total_extracted=state.total_extracted,
                                members_inspected=state.members_inspected,
                                carved_objects=state.carved_objects,
                            )
                            out, _ = safe_decompress_stream(sub, codec, MAX_MEMBER_BYTES, probe_state)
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
                                    _inspect_recursive(out, sub_vname, 1, state)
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
                                data[abs_off : min(len(data), abs_off + MAX_MEMBER_BYTES)],
                            )
                            break

    # 4. PDF Outer Carrier + /FlateDecode Streams + Appended/Embedded ZIP / Embedded ELF
    if data.startswith(b"%PDF-"):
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

    # 5. Shell Script (`#!`) Embedding ELF (Makeself / SFX Pattern)
    if data.startswith(b"#!"):
        scan_limit = min(len(data), MAX_CARVE_SCAN_BYTES)
        search_pos = 2
        while search_pos < scan_limit:
            elf_pos = data.find(b"\x7fELF", search_pos, scan_limit)
            if elf_pos == -1:
                break
            if _is_valid_elf_at(data, elf_pos):
                carved_offsets.add(elf_pos)
                elf_bytes = data[elf_pos : elf_pos + MAX_MEMBER_BYTES]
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

    return zip_handled, carved_offsets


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
    # (avoids false hits on glibc .rodata ELFMAG templates while catching ELF+ZIP/TAR/GZ/script polyglots)
    carve_start = 1
    if is_root_elf:
        elf_end = _find_elf_logical_end(data)
        if elf_end is None or elf_end >= scan_len:
            return
        trailer_end = _verified_elf_trailer_end(data, elf_end)
        if trailer_end is not None:
            if trailer_end >= scan_len:
                return
            carve_start = trailer_end
        else:
            carve_start = elf_end

    # 1. Embedded ELF at non-zero offsets
    pos = max(4, carve_start)
    while pos < scan_len and state.carved_objects < MAX_CARVED_OBJECTS:
        idx = data.find(b"\x7fELF", pos, scan_len)
        if idx == -1:
            break
        pos = idx + 4
        if idx in already_carved:
            continue
        if _is_valid_elf_at(data, idx):
            already_carved.add(idx)
            state.carved_objects += 1
            state.add_signal(
                "carve.embedded_elf",
                6.5,
                f"Embedded ELF binary carved at non-zero offset {idx}",
            )
            state.add_view(f"{vprefix}!carved_elf@{idx}", data[idx : idx + MAX_MEMBER_BYTES])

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
        state.add_view(f"{vprefix}!carved_wasm@{idx}", data[idx : idx + MAX_MEMBER_BYTES])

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
            state.add_view(f"{vprefix}!carved_class@{idx}", data[idx : idx + MAX_MEMBER_BYTES])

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
            state.add_view(f"{vprefix}!carved_luac@{idx}", data[idx : idx + MAX_MEMBER_BYTES])

    # 5. Embedded ZIP (`PK\x03\x04`) and TAR (`ustar`) at non-zero offsets (e.g. tail-padded containers)
    if depth + 1 >= MAX_RECURSION_DEPTH:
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
        probe_state = _ScanState(
            total_extracted=state.total_extracted,
            members_inspected=state.members_inspected,
            carved_objects=state.carved_objects,
            _seen_hashes=set(state._seen_hashes),
            _nested_depth=dict(state._nested_depth),
        )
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
            sub = data[idx : min(len(data), idx + MAX_MEMBER_BYTES)]
            probe_state = _ScanState(
                total_extracted=state.total_extracted,
                members_inspected=state.members_inspected,
                carved_objects=state.carved_objects,
            )
            out, _aborted = safe_decompress_stream(sub, codec, MAX_MEMBER_BYTES, probe_state)
            state.total_extracted = max(state.total_extracted, probe_state.total_extracted)
            if out and len(out) >= 16:
                already_carved.add(idx)
                state.carved_objects += 1
                sub_vname = f"{vprefix}!carved_{codec}@{idx}"
                state.add_view(sub_vname, out, decoded=True)
                if _is_valid_tar_header(out) or _looks_like_container(out):
                    _inspect_recursive(out, sub_vname, depth + 1, state)
            else:
                failed_probes += 1


# ---------------------------------------------------------------------------
# Recursive Container Dispatcher
# ---------------------------------------------------------------------------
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
            state.add_limit("archive:zip_directory_incomplete")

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
                data, codec, MAX_MEMBER_BYTES, state, streams_left=MAX_CONSECUTIVE_STREAMS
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
        cap = min(MAX_MEMBER_BYTES, state.remaining_bytes)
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
                    decomp = _stdlib_zstd.ZstdDecompressor()
                    pos_z = 0
                    while pos_z < len(data) and not decomp.eof:
                        part = decomp.decompress(
                            data[pos_z : pos_z + STREAM_IN_CHUNK],
                            max_length=min(STREAM_OUT_CHUNK, cap - produced),
                        )
                        pos_z += STREAM_IN_CHUNK
                        if part:
                            out_chunks.append(part)
                            produced += len(part)
                            state.total_extracted += len(part)
                        if produced >= cap and not decomp.eof:
                            state.add_limit(f"archive:member_size_capped:{MAX_MEMBER_BYTES}")
                            break
                else:
                    dctx = _zstd_pkg.ZstdDecompressor()
                    with dctx.stream_reader(io.BytesIO(data), closefd=False) as reader:
                        while produced < cap:
                            part = reader.read(min(STREAM_OUT_CHUNK, cap - produced + 1))
                            if not part:
                                break
                            if produced + len(part) > cap:
                                take = cap - produced
                                out_chunks.append(part[:take])
                                produced += take
                                state.total_extracted += take
                                state.add_limit(f"archive:member_size_capped:{MAX_MEMBER_BYTES}")
                                break
                            out_chunks.append(part)
                            produced += len(part)
                            state.total_extracted += len(part)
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

    # 5b. AR / Debian .deb (`!<arch>\n`) at offset 0
    if not zip_handled and data.startswith(b"!<arch>\n"):
        if 8 < len(data) < 68:
            state.add_limit("archive:ar_record_truncated")
        elif inspect_ar_bytes(data, vprefix, depth, state):
            return

    # 5c. CPIO SVR4 newc / crc (`070701` / `070702`) at offset 0
    if not zip_handled and data.startswith((b"070701", b"070702")):
        if len(data) < 110:
            if all(c in b"0123456789abcdefABCDEF" for c in data[6:]):
                state.add_limit("archive:cpio_header_truncated")
        elif inspect_cpio_bytes(data, vprefix, depth, state):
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
        _inspect_recursive(data, p.name or "root", 0, state, root_path=p)
    return {
        "signals": state.signals,
        "extracted_views": state.extracted_views,
        "limits": state.limits,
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
