# SPDX-License-Identifier: GPL-2.0-only
"""Shared bounds, magic validators, member classifiers, and scan state for Stage 0 containers."""

from __future__ import annotations

import hashlib
import re
import struct
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

# ---------------------------------------------------------------------------
# Hard Anti-DoS Resource Bounds (Per Root Scan)
# ---------------------------------------------------------------------------
MAX_RECURSION_DEPTH = 8
MAX_CONSECUTIVE_STREAMS = 8
MAX_LZMA_MEMORY = 96 * 1024 * 1024  # Includes room for the preset-9 dictionary.
MAX_TOTAL_EXTRACTED = 8 * 1024 * 1024      # 8 MiB global extracted budget
MAX_MEMBER_BYTES = 512 * 1024              # 512 KiB per extracted leaf member
_DEFAULT_MAX_MEMBER_BYTES = MAX_MEMBER_BYTES
MAX_CONTAINER_STREAM_BYTES = 4 * 1024 * 1024  # 4 MiB for compressed TAR/AR wrapper streams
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
    cred_families: set[str] = field(default_factory=set)
    total_extracted: int = 0
    members_inspected: int = 0
    carved_objects: int = 0
    in_deb_data_tar: bool = False
    _seen_signals: set[tuple[str, str]] = field(default_factory=set)
    _seen_limits: set[str] = field(default_factory=set)
    _seen_hashes: set[bytes] = field(default_factory=set)
    _nested_depth: dict[bytes, int] = field(default_factory=dict)
    _recurse_fn: Callable[..., None] | None = field(default=None, repr=False)
    _decompress_fn: Callable[..., tuple[bytes | None, bool]] | None = field(default=None, repr=False)

    @property
    def max_total_extracted(self) -> int:
        return MAX_TOTAL_EXTRACTED

    @property
    def max_member_bytes(self) -> int:
        return MAX_MEMBER_BYTES

    @property
    def max_container_stream_bytes(self) -> int:
        mb = self.max_member_bytes
        if mb < _DEFAULT_MAX_MEMBER_BYTES:
            return mb
        return max(mb, MAX_CONTAINER_STREAM_BYTES)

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

    @property
    def remaining_bytes(self) -> int:
        return max(0, self.max_total_extracted - self.total_extracted)

    def fork_probe(self, *, copy_dedup: bool = False) -> "_ScanState":
        kwargs: dict = {
            "total_extracted": self.total_extracted,
            "members_inspected": self.members_inspected,
            "carved_objects": self.carved_objects,
            "_recurse_fn": self._recurse_fn,
            "_decompress_fn": self._decompress_fn,
        }
        if copy_dedup:
            kwargs["_seen_hashes"] = set(self._seen_hashes)
            kwargs["_nested_depth"] = dict(self._nested_depth)
        return type(self)(**kwargs)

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

    def decompress(
        self,
        raw: bytes,
        codec: str,
        max_out: int,
        *,
        streams_left: int = 1,
    ) -> tuple[bytes | None, bool]:
        if self._decompress_fn is None:
            return None, False
        return self._decompress_fn(raw, codec, max_out, self, streams_left=streams_left)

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
        take = min(size, self.max_member_bytes, self.remaining_bytes)
        if take < size:
            self.add_limit(f"archive:member_size_capped:{take}")
        return take

    def container_member_size(self, size: int) -> int:
        take = min(size, self.max_container_stream_bytes, self.remaining_bytes)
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
                self.add_limit(f"budget:max_total_extracted:{self.max_total_extracted}")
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

    # 3. PyInstaller CArchive MEI cookie (24 B or 88 B ending at EOF with valid TOC/pkg_len + entry)
    if _is_verified_pyinstaller_mei(data, elf_end):
        return n

    # 4. Godot Engine PCK archive trailer (`GDPC` magic, version <= 3, bounded file count)
    if _is_verified_godot_pck(data[elf_end:]):
        return n

    return None


def _is_verified_pyinstaller_mei(data: bytes, elf_end: int) -> bool:
    """Validate PyInstaller MEI cookie, full TOC walk, and pure-NUL alignment gap."""
    n = len(data)
    overlay_len = n - elf_end
    mei_magic = b"MEI\x0c\x0b\x0a\x0b\x0e"
    for cookie_len in (88, 24):
        if overlay_len < cookie_len or n < cookie_len:
            continue
        cookie_pos = n - cookie_len
        if cookie_pos < elf_end or data[cookie_pos : cookie_pos + 8] != mei_magic:
            continue
        pkg_len, toc_pos, toc_len, pyvers = struct.unpack_from(">IIII", data, cookie_pos + 8)
        gap_len = overlay_len - pkg_len
        if not (
            cookie_len <= pkg_len <= overlay_len
            and gap_len <= 4096
            and toc_len >= 18
            and toc_pos + toc_len <= pkg_len - cookie_len
            and 20 <= pyvers <= 400
        ):
            continue
        pkg_start = n - pkg_len
        if gap_len > 64 and any(b != 0 for b in data[elf_end:pkg_start]):
            continue
        toc_start = pkg_start + toc_pos
        toc_end = toc_start + toc_len
        if toc_start >= elf_end and toc_end <= cookie_pos and _has_valid_pyinstaller_toc_entry(data, toc_start, toc_end):
            return True
    return False


def _has_valid_pyinstaller_toc_entry(data: bytes, toc_start: int, toc_end: int) -> bool:
    """Walk the entire PyInstaller CArchive TOC and require it to end cleanly at toc_end."""
    if toc_start >= toc_end or toc_end > len(data):
        return False
    pos = toc_start
    count = 0
    valid_codes = (ord("s"), ord("m"), ord("M"), ord("z"), ord("b"), ord("x"), ord("o"), ord("d"), ord("l"))
    while pos < toc_end and count < 4096:
        if pos + 18 > toc_end:
            return False
        entry_len = struct.unpack_from(">I", data, pos)[0]
        if entry_len < 18 or entry_len > 4096 or pos + entry_len > toc_end:
            return False
        if data[pos + 17] not in valid_codes:
            return False
        name_raw = data[pos + 18 : pos + entry_len]
        nul = name_raw.find(0)
        name = name_raw[:nul] if nul != -1 else name_raw
        if not (1 <= len(name) <= 512 and all(0x20 <= b <= 0x7E for b in name)):
            return False
        pos += entry_len
        count += 1
    return count >= 1 and pos == toc_end


def _is_verified_godot_pck(overlay: bytes) -> bool:
    """Structurally validate Godot `.pck` (`GDPC`, version <= 3, all entries <= 4096, tail <= 64 B)."""
    n = len(overlay)
    if n < 100 or overlay[:4] != b"GDPC":
        return False
    pack_ver = struct.unpack_from("<I", overlay, 4)[0]
    if pack_ver > 3:
        return False
    file_count_off = 96 if pack_ver >= 2 else 84
    if file_count_off + 4 > n:
        return False
    file_count = struct.unpack_from("<I", overlay, file_count_off)[0]
    if file_count == 0 or file_count > 65_536:
        return False
    file_base = 0
    if pack_ver >= 2:
        file_base = struct.unpack_from("<Q", overlay, 24)[0]
        if file_base > n:
            return False
    pos = file_count_off + 4
    max_end = 0
    for _ in range(min(file_count, 4096)):
        if pos + 4 > n:
            return False
        path_len = struct.unpack_from("<I", overlay, pos)[0]
        if path_len == 0 or path_len > 512:
            return False
        path_start = pos + 4
        path_end = path_start + path_len
        if path_end + 16 > n:
            return False
        raw_path = overlay[path_start:path_end]
        nul = raw_path.find(0)
        trimmed = raw_path[:nul] if nul != -1 else raw_path
        try:
            if not trimmed or not trimmed.decode("utf-8"):
                return False
        except UnicodeDecodeError:
            return False
        f_off, f_sz = struct.unpack_from("<QQ", overlay, path_end)
        end = file_base + f_off + f_sz
        if end > n:
            return False
        max_end = max(max_end, end)
        meta_end = path_end + 32
        if meta_end + 4 <= n and 1 <= struct.unpack_from("<I", overlay, meta_end)[0] <= 512:
            pos = meta_end
        else:
            pos = path_end + 16
    logical_end = max(max_end, pos)
    return n - logical_end <= 64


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
    # Fast path: POSIX/GNU ustar magic (checksum validated in inspect_tar_bytes
    # so damaged TAR headers fail closed with archive:tar_header_checksum).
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
_HAS_ANSI_RE = re.compile(r"[\x1b\x90\x98\x9b\x9d\x9e\x9f]")
_ANSI_STR_TERM_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[^\x07\x1b\x9c]{0,4096}(?:\x07|\x1b\\|\x9c)"
)
_ANSI_STR_UNTERM_RE = re.compile(
    r"(?:\x1b[\]PX^_]|[\x90\x98\x9d\x9e\x9f])[\x20-\x7e]*"
)
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]?")
_ANSI_ESC2_RE = re.compile(r"\x1b[ -/]*[@-Z\\-_~]")
_UNSAFE_DISPLAY_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_AMP_UNESCAPED_RE = re.compile(r"&(?!(?:amp|lt|gt);)")


def _strip_ansi_sequences(raw: str) -> str:
    """Strip 7-bit and 8-bit C1 ECMA-48 CSI/OSC/DCS/SOS/PM/APC sequences in O(n)."""
    if not _HAS_ANSI_RE.search(raw):
        return raw
    clean = _ANSI_STR_TERM_RE.sub("", raw)
    clean = _ANSI_CSI_RE.sub("", clean)
    clean = _ANSI_STR_UNTERM_RE.sub("", clean)
    clean = _ANSI_ESC2_RE.sub("", clean)
    return clean.replace("\x1b", "")


def _escape_unsafe_cp(match: re.Match[str]) -> str:
    cp = ord(match.group(0))
    return f"\\U{cp:08x}" if cp > 0xFFFF else f"\\u{cp:04x}"


def _sanitize_display_name(raw: str) -> str:
    """Neutralize Pango/XML tags & entities, ANSI escapes, brackets, controls, and BiDi/Tag chars."""
    if not raw:
        return "unnamed"
    clean = _strip_ansi_sequences(raw)
    clean = _UNSAFE_DISPLAY_RE.sub(_escape_unsafe_cp, clean)
    if "[" in clean:
        clean = clean.replace("[", "%5B")
    if "]" in clean:
        clean = clean.replace("]", "%5D")
    if "&" in clean:
        clean = _AMP_UNESCAPED_RE.sub("&amp;", clean)
    if "<" in clean:
        clean = clean.replace("<", "&lt;")
    if ">" in clean:
        clean = clean.replace(">", "&gt;")
    return clean or "unnamed"


def _check_and_sanitize_member_name(raw_name: str) -> tuple[str, bool]:
    """Return (safe_virtual_name, is_path_traversal). Never touches disk."""
    # Strip ECMA-48 escape sequences BEFORE converting `\` -> `/` so 7-bit ST (`\x1b\\`)
    # terminates DCS/APC/OSC/PM/SOS cleanly instead of splitting the member path.
    stripped = _strip_ansi_sequences(raw_name)
    norm = stripped.replace("\\", "/")
    raw_norm = raw_name.replace("\\", "/")
    is_traversal = False
    if (
        norm.startswith("/")
        or raw_norm.startswith("/")
        or (len(norm) >= 2 and norm[1] == ":" and norm[0].isalpha())
        or (len(raw_norm) >= 2 and raw_norm[1] == ":" and raw_norm[0].isalpha())
        or ".." in raw_norm.split("/")
    ):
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
            safe_parts.append(_sanitize_display_name(p))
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


_KERAS_LAMBDA_RE = re.compile(r'"class_name"\s*:\s*"Lambda"')
_KERAS_CODE_SINK_RE = re.compile(r"\b(?:exec|eval|subprocess)\b|os\.system")
_KERAS_DANGEROUS_MOD_RE = re.compile(r'"module"\s*:\s*"(?:builtins|__builtin__|posix|nt|os|subprocess|ctypes|importlib|sys|socket|urllib|http|shutil|pickle|marshal|codecs|operator|pty|tempfile|pathlib|runpy|code|types)(?:\.[^"]*)?"')
_KERAS_B64_RE = re.compile(r"[A-Za-z0-9+/]{8,}={0,2}")
_MAX_KERAS_CONFIG_BYTES = 2 * 1024 * 1024
_MAX_KERAS_JSON_NODES = 16_384
_MAX_KERAS_JSON_DEPTH = 32
_MAX_ONNX_PROTO_STEPS = 200_000
_MAX_ONNX_PROTO_DEPTH = 8

PKG_ARCHIVE_EXTS = frozenset({".nupkg", ".jar", ".zap"})
MAX_PKG_ARCHIVE_VIEWS = 128
MAX_PKG_ARCHIVE_STAGE1_BYTES = 1 * 1024 * 1024

_SAFE_KERAS_CLASSES = frozenset({
    "Sequential", "Functional", "Model", "Input", "InputLayer",
    "Dense", "EinsumDense", "Activation", "Dropout", "AlphaDropout", "GaussianDropout",
    "GaussianNoise", "SpatialDropout1D", "SpatialDropout2D", "SpatialDropout3D",
    "Flatten", "Reshape", "Permute", "RepeatVector", "Masking", "Embedding",
    "Conv1D", "Conv2D", "Conv3D", "Conv1DTranspose", "Conv2DTranspose", "Conv3DTranspose",
    "SeparableConv1D", "SeparableConv2D", "DepthwiseConv1D", "DepthwiseConv2D",
    "LocallyConnected1D", "LocallyConnected2D",
    "MaxPooling1D", "MaxPooling2D", "MaxPooling3D", "MaxPool1D", "MaxPool2D", "MaxPool3D",
    "AveragePooling1D", "AveragePooling2D", "AveragePooling3D", "AvgPool1D", "AvgPool2D", "AvgPool3D",
    "GlobalMaxPooling1D", "GlobalMaxPooling2D", "GlobalMaxPooling3D",
    "GlobalAveragePooling1D", "GlobalAveragePooling2D", "GlobalAveragePooling3D",
    "UpSampling1D", "UpSampling2D", "UpSampling3D",
    "ZeroPadding1D", "ZeroPadding2D", "ZeroPadding3D",
    "Cropping1D", "Cropping2D", "Cropping3D",
    "BatchNormalization", "LayerNormalization", "GroupNormalization", "UnitNormalization", "SpectralNormalization",
    "LSTM", "GRU", "SimpleRNN", "Bidirectional", "TimeDistributed", "StackedRNNCells", "RNN",
    "ConvLSTM1D", "ConvLSTM2D", "ConvLSTM3D",
    "Attention", "MultiHeadAttention", "AdditiveAttention",
    "Concatenate", "Add", "Subtract", "Multiply", "Average", "Maximum", "Minimum", "Dot",
    "ReLU", "LeakyReLU", "PReLU", "ELU", "ThresholdedReLU", "Softmax", "Identity",
    "Rescaling", "Normalization", "TextVectorization", "CategoryEncoding", "StringLookup",
    "IntegerLookup", "Discretization", "Hashing", "CenterCrop", "Resizing",
    "RandomFlip", "RandomRotation", "RandomZoom", "RandomContrast", "RandomBrightness", "RandomTranslation",
    "DTypePolicy", "MixedPrecisionPolicy", "FloatDTypePolicy",
    "Zeros", "Ones", "Constant", "RandomNormal", "RandomUniform", "TruncatedNormal",
    "VarianceScaling", "GlorotUniform", "GlorotNormal", "HeUniform", "HeNormal",
    "LecunUniform", "LecunNormal", "Orthogonal", "IdentityInitializer",
    "L1", "L2", "L1L2", "OrthogonalRegularizer",
    "MaxNorm", "MinMaxNorm", "NonNeg", "UnitNorm",
    "Adam", "AdamW", "SGD", "RMSprop", "Adagrad", "Adadelta", "Adamax", "Nadam", "Ftrl", "Lion", "Lamb",
    "ExponentialDecay", "PiecewiseConstantDecay", "PolynomialDecay", "InverseTimeDecay",
    "CosineDecay", "CosineDecayRestarts",
    "MeanSquaredError", "MeanAbsoluteError", "MeanAbsolutePercentageError", "Huber",
    "BinaryCrossentropy", "CategoricalCrossentropy", "SparseCategoricalCrossentropy",
    "KLDivergence", "CosineSimilarity", "Hinge", "SquaredHinge", "CategoricalHinge",
    "Accuracy", "BinaryAccuracy", "CategoricalAccuracy", "SparseCategoricalAccuracy",
    "TopKCategoricalAccuracy", "AUC", "Precision", "Recall", "Mean", "Sum",
})

_DANGEROUS_KERAS_MODULES = frozenset({
    "builtins", "__builtin__", "posix", "nt", "os", "subprocess", "ctypes", "importlib",
    "sys", "socket", "urllib", "http", "shutil", "pickle", "marshal", "codecs",
    "operator", "pty", "tempfile", "pathlib", "runpy", "code", "types",
})

_SAFE_KERAS_MODULE_PREFIXES = ("keras.", "keras_core.", "tensorflow.keras.", "tf_keras.")


def _keras_has_marshal_b64(text: str) -> bool:
    import base64

    for idx, m in enumerate(_KERAS_B64_RE.finditer(text)):
        if idx >= 512:
            break
        tok = m.group(0)
        if len(tok) > 87_384:
            continue
        pad = tok + "=" * ((-len(tok)) % 4)
        try:
            raw = base64.b64decode(pad, validate=True)
        except Exception:
            continue
        if len(raw) >= 4 and raw[0] == 0xE3 and raw[1] <= 0x10:
            return True
    return False


def _check_keras_kv(key: str, val: str, flags: dict[str, bool]) -> None:
    if key == "module":
        mod_root = val.split(".", 1)[0]
        if mod_root in _DANGEROUS_KERAS_MODULES:
            flags["dangerous_mod"] = True
        elif val.endswith((".Lambda", ".lambda")):
            flags["has_lambda"] = True
        elif val != "keras" and not val.startswith(_SAFE_KERAS_MODULE_PREFIXES):
            flags["unknown_mod"] = True
    elif key == "class_name":
        if val == "Lambda":
            flags["has_lambda"] = True
        elif val not in _SAFE_KERAS_CLASSES:
            flags["unknown_class"] = True
    elif not flags["lambda_exec"] and key in ("function", "code"):
        if _KERAS_CODE_SINK_RE.search(val) or _keras_has_marshal_b64(val):
            flags["lambda_exec"] = True


def _walk_keras_json_obj(root: object) -> dict[str, bool]:
    flags = {"dangerous_mod": False, "unknown_mod": False, "has_lambda": False, "unknown_class": False, "lambda_exec": False, "invalid": False}
    stack: list[tuple[object, int]] = [(root, 0)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        if depth > _MAX_KERAS_JSON_DEPTH or nodes >= _MAX_KERAS_JSON_NODES:
            flags["invalid"] = True
            break
        nodes += 1
        if isinstance(node, dict):
            for k, v in node.items():
                if isinstance(v, str):
                    _check_keras_kv(k, v, flags)
                elif isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(node, list):
            stack.extend((item, depth + 1) for item in node if isinstance(item, (dict, list)))
    return flags


def _read_keras_zip_entries(zf: object) -> tuple[list[bytes], bytes, bool, bool, bool]:
    cfg_blobs: list[bytes] = []
    meta_raw = b""
    cfg_oversized = False
    cfg_encrypted = False
    entry_cap_exceeded = False
    infos = zf.infolist()  # type: ignore[attr-defined]
    if len(infos) > 1024:
        entry_cap_exceeded = True
        infos = infos[:1024]
    for info in infos:
        if info.is_dir():
            continue
        low = info.filename.lower()
        is_cfg = low == "config.json" or low.endswith("/config.json")
        is_meta = low == "metadata.json" or low.endswith("/metadata.json")
        if not (is_cfg or is_meta):
            continue
        if info.flag_bits & 0x1:
            if is_cfg:
                cfg_encrypted = True
            continue
        cap = _MAX_KERAS_CONFIG_BYTES if is_cfg else 65_536
        if info.file_size > cap or (info.compress_size > 0 and info.file_size > 65_536 and info.file_size / info.compress_size > 200):
            if is_cfg:
                cfg_oversized = True
            continue
        try:
            with zf.open(info, "r") as fh:  # type: ignore[attr-defined]
                blob = fh.read(cap + 1)
        except Exception:
            continue
        if is_cfg and len(blob) > _MAX_KERAS_CONFIG_BYTES:
            cfg_oversized = True
        elif is_cfg:
            if len(cfg_blobs) < 8:
                cfg_blobs.append(blob)
            else:
                entry_cap_exceeded = True
        elif is_meta and (not meta_raw or b'"keras_version"' in blob):
            meta_raw = blob
    return cfg_blobs, meta_raw, cfg_oversized, cfg_encrypted, entry_cap_exceeded


def audit_keras_zip(
    data: bytes,
    *,
    ext: str = "",
    gaps: list[str] | None = None,
) -> list[tuple[str, float, str, str]]:
    """Inspect Keras v3 ZIP (`config.json`) enforcing a strict layer allowlist and size gaps."""
    import io
    import json
    import zipfile

    if not data.startswith(b"PK\x03\x04"):
        return []
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except Exception:
        return []
    with zf:
        cfg_blobs, meta_raw, cfg_oversized, cfg_encrypted, entry_cap_exceeded = _read_keras_zip_entries(zf)
    is_keras = ext.lower() == ".keras" or b'"keras_version"' in meta_raw
    if not is_keras:
        return []
    if gaps is not None:
        for cond, gname in (
            (cfg_oversized, "ml.keras.config_size_exceeded"),
            (cfg_encrypted, "ml.keras.encrypted_config"),
            (entry_cap_exceeded, "ml.keras.entry_limit_exceeded"),
        ):
            if cond and gname not in gaps:
                gaps.append(gname)
    if not cfg_blobs:
        return []
    any_exec = any_custom = any_lambda = any_invalid = False
    for cfg_raw in cfg_blobs:
        text = cfg_raw.decode("utf-8", errors="ignore")
        try:
            flags = _walk_keras_json_obj(json.loads(cfg_raw.decode("utf-8")))
        except (ValueError, UnicodeDecodeError, RecursionError):
            flags = {"dangerous_mod": False, "unknown_mod": False, "has_lambda": False, "unknown_class": False, "lambda_exec": False, "invalid": True}
        dangerous_mod = flags["dangerous_mod"] or bool(_KERAS_DANGEROUS_MOD_RE.search(text))
        dangerous_lambda = (flags["has_lambda"] or bool(_KERAS_LAMBDA_RE.search(text))) and (
            flags["lambda_exec"] or bool(_KERAS_CODE_SINK_RE.search(text)) or _keras_has_marshal_b64(text)
        )
        if dangerous_mod or dangerous_lambda:
            any_exec = True
            break
        if flags["has_lambda"] or flags["unknown_class"] or flags["unknown_mod"]:
            any_custom = True
            any_lambda = any_lambda or flags["has_lambda"]
        any_invalid = any_invalid or flags["invalid"]
    if any_exec:
        return [(
            "ml.keras.lambda_code_exec",
            8.8,
            "T1059",
            "Keras v3 model config embeds Lambda bytecode/code execution or dangerous Python module reference.",
        )]
    if any_custom:
        return [(
            "ml.keras.unsafe_custom_layer",
            7.5 if any_lambda else 7.2,
            "T1059",
            "Keras v3 model config declares Lambda or non-allowlisted custom layer/module.",
        )]
    if any_invalid and gaps is not None and "ml.keras.invalid_config_json" not in gaps:
        gaps.append("ml.keras.invalid_config_json")
    return []


def _read_proto_varint(buf: bytes | memoryview, pos: int, end: int | None = None) -> tuple[int, int] | None:
    limit = len(buf) if end is None else end
    val = 0
    for shift in range(0, 64, 7):
        if pos >= limit:
            return None
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
    return None


def _skip_proto_field(buf: bytes | memoryview, wt: int, pos: int, end: int) -> tuple[int, tuple[int, int] | None] | None:
    if wt == 0:
        parsed = _read_proto_varint(buf, pos, end)
        return (parsed[1], None) if parsed is not None else None
    if wt == 1:
        nxt = pos + 8
        return (nxt, None) if nxt <= end else None
    if wt == 2:
        parsed = _read_proto_varint(buf, pos, end)
        if parsed is None:
            return None
        ln, p2 = parsed
        nxt = p2 + ln
        return (nxt, (p2, nxt)) if nxt <= end else None
    if wt == 5:
        nxt = pos + 4
        return (nxt, None) if nxt <= end else None
    return None


def _parse_string_entry_proto(buf: bytes | memoryview, start: int, end: int) -> tuple[bytes, bytes] | None:
    pos, key, val, steps = start, None, None, 0
    while pos < end and steps < 64:
        steps += 1
        parsed = _read_proto_varint(buf, pos, end)
        if parsed is None:
            return None
        tag, p1 = parsed
        fnum, wt = tag >> 3, tag & 7
        skipped = _skip_proto_field(buf, wt, p1, end)
        if skipped is None:
            return None
        pos, span = skipped
        if span is not None:
            if fnum == 1:
                key = bytes(buf[span[0] : span[1]])
            elif fnum == 2:
                val = bytes(buf[span[0] : span[1]])
    if pos != end or key is None or val is None:
        return None
    return key, val


def _is_unsafe_onnx_location(loc: str) -> bool:
    loc = loc.strip()
    low = loc.lower()
    has_drive = len(loc) >= 2 and loc[0].isascii() and loc[0].isalpha() and loc[1] == ":"
    return (
        "\x00" in loc
        or loc.startswith(("/", "\\", "~"))
        or has_drive
        or ".." in loc
        or "%2e%2e" in low
        or "%252e" in low
        or "%2f" in low
        or low.startswith("file://")
        or any(seg in low for seg in ("/etc/", "/proc/", "/dev/", "/.ssh/", "/.aws/"))
    )


def _looks_like_onnx_proto(data: bytes | memoryview) -> bool:
    """Content-sniff whether bytes form a valid ONNX `ModelProto` wire stream regardless of extension."""
    n = len(data)
    if n < 4:
        return False
    pos, saw_ir, saw_struct, fields = 0, False, False, 0
    while pos < n and fields < 64:
        parsed = _read_proto_varint(data, pos, n)
        if parsed is None:
            return False
        tag, p1 = parsed
        fnum, wt = tag >> 3, tag & 7
        if fnum == 0 or fnum > 100 or wt not in (0, 1, 2, 5):
            return False
        fields += 1
        if fnum == 1 and wt == 0:
            vparsed = _read_proto_varint(data, p1, n)
            if vparsed is None or not (1 <= vparsed[0] <= 20):
                return False
            saw_ir = True
            pos = vparsed[1]
            continue
        skipped = _skip_proto_field(data, wt, p1, n)
        if skipped is None:
            return False
        pos, span = skipped
        if wt == 2 and span is not None and fnum in (2, 3, 7, 8, 14, 20, 25):
            sub_len = span[1] - span[0]
            if fnum in (2, 3):
                if sub_len > 0 and (
                    all(0x20 <= b <= 0x7E for b in data[span[0] : min(span[1], span[0] + 256)])
                    or (sub_len <= 8192 and _parse_string_entry_proto(data, span[0], span[1]) is not None)
                ):
                    saw_struct = True
            else:
                saw_struct = True
    return saw_ir and saw_struct


def _onnx_is_container_field(depth: int, fnum: int) -> bool:
    if depth == 0:
        return fnum in (3, 7, 8, 14, 20, 25)
    if depth == 1:
        return fnum in (1, 5, 10, 15, 16)
    return fnum in (1, 5, 6, 7, 13, 14, 15)


def _scan_onnx_proto_frame(
    mv: memoryview, pos: int, end: int, depth: int, steps: int, stack: list[tuple[int, int, int]],
) -> tuple[bool, bool, int]:
    while pos < end:
        if steps >= _MAX_ONNX_PROTO_STEPS:
            return False, True, steps
        steps += 1
        parsed = _read_proto_varint(mv, pos, end)
        if parsed is None:
            return False, True, steps
        tag, p1 = parsed
        fnum, wt = tag >> 3, tag & 7
        skipped = None if fnum == 0 else _skip_proto_field(mv, wt, p1, end)
        if skipped is None:
            return False, True, steps
        pos, span = skipped
        if span is None:
            continue
        s0, s1 = span
        slen = s1 - s0
        is_entry = (depth == 0 and fnum in (3, 14)) or (depth >= 2 and fnum == 13)
        if is_entry and slen <= 8192:
            kv = _parse_string_entry_proto(mv, s0, s1)
            if kv is not None:
                if kv[0] == b"location" and _is_unsafe_onnx_location(kv[1].decode("utf-8", errors="ignore")):
                    return True, False, steps
                continue
        if slen > 0 and _onnx_is_container_field(depth, fnum):
            if pos < end:
                stack.append((pos, end, depth))
            stack.append((s0, s1, depth + 1))
            return False, False, steps
    return False, False, steps


def audit_onnx_bytes(
    data: bytes,
    *,
    ext: str = "",
    gaps: list[str] | None = None,
) -> list[tuple[str, float, str, str]]:
    """Audit ONNX Protobuf `ModelProto` (content-sniffed, any wire order, streaming past 4 MiB)."""
    known = ext.lower() == ".onnx"
    mv = memoryview(data)
    if len(mv) < 4 or (not known and not _looks_like_onnx_proto(mv)):
        return []
    steps, hit, truncated = 0, False, False
    stack: list[tuple[int, int, int]] = [(0, len(mv), 0)]
    while stack and not hit:
        pos, end, depth = stack.pop()
        if depth <= _MAX_ONNX_PROTO_DEPTH:
            hit, t_flag, steps = _scan_onnx_proto_frame(mv, pos, end, depth, steps, stack)
            truncated = truncated or t_flag
    if truncated and known and gaps is not None and "ml.onnx.truncated_stream" not in gaps:
        gaps.append("ml.onnx.truncated_stream")
    if hit:
        return [(
            "ml.onnx.external_data_traversal",
            8.0,
            "T1083",
            "ONNX external_data location escapes model directory via absolute, home, URI, or '..' path.",
        )]
    return []
