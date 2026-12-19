#!/usr/bin/env python3
"""
hearthboot_rawfs.py — HearthBoot Pure-Userspace, Zero-Mount, Read-Only
Raw Disk & Filesystem Forensic Scanner (HearthAV Research Branch 2).

Security & Engineering Invariants:
  - ZERO mounts, ZERO root privileges, 100% read-only (os.open(..., O_RDONLY)).
  - Never writes a single byte to any target image (sha256_before == sha256_after).
  - Auto-detects whole GPT/MBR raw disk images, standalone FAT32 partitions,
    standalone ext4 partitions, and standalone PE32+ (.efi) files.
  - Accelerated via native C11 shared library (librawscan.so) through ctypes.
  - Strict overflow, zero-division, cycle, depth, and memory-budget bounds.
  - Strict RFC 8259 JSON hygiene: escapes C0/C1/ANSI/non-UTF-8 cleanly with zero
    lone surrogates and flags Unicode Bidi overrides (U+202E, etc.).
  - Fail-closed tri-state exit codes:
      0 = CLEAN (no findings, no gaps)
      1 = FINDINGS detected (gaps_present flag indicates if gaps also occurred)
      2 = INCOMPLETE_GAP (malformed/truncated/cyclic/dirty structure, no security findings)

CLI:
  python3 hearthboot_rawfs.py <image_path> [--json-out FILE]

Python API:
  from hearthboot_rawfs import scan_image
  report = scan_image("/path/to/disk.img")
"""

from __future__ import annotations

import argparse
from collections import deque
import ctypes
import hashlib
import json
import math
import os
import re
import struct
import sys
import time
import zlib
from typing import Any, Dict, List, Optional, Set, Tuple


# =============================================================================
# Constants & Resource Safety Budgets
# =============================================================================

SECTOR_SIZE_DEFAULT = 512

MAX_DIR_DEPTH = 128
MAX_PATH_LENGTH = 4095
MAX_ENTRIES_PER_VOL = 500_000
MAX_EXTENT_DEPTH = 5
MAX_EXTENT_NODES = 65_536
MAX_FAT_CHAIN_CLUSTERS = 262_144
MAX_GAP_SCAN_BYTES = 16 * 1024 * 1024        # 16 MiB cap per raw gap
MAX_FILE_READ_BYTES = 16 * 1024 * 1024       # 16 MiB cap for EFI / config / orphan inspection
MAX_CONFIG_READ_BYTES = 2 * 1024 * 1024      # 2 MiB cap for text bootloader configs
MAX_ASN1_DEPTH = 32
MAX_ASN1_NODES = 8192
MAX_GPT_ENTRIES = 4096
MAX_JBD2_SCAN_BLOCKS = 1024
MAX_INODE_SIZE_BUDGET = 256 * 1024 * 1024    # 256 MiB sparse-size sanity cap relative to image

# Native C flag bitmasks (must match rawscan_fast.c)
RAWSCAN_FLAG_ELF_MAGIC    = 1 << 0
RAWSCAN_FLAG_PE_MZ        = 1 << 1
RAWSCAN_FLAG_NOP_SLED     = 1 << 2
RAWSCAN_FLAG_SHEBANG      = 1 << 3
RAWSCAN_FLAG_ASCII_TEXT   = 1 << 4
RAWSCAN_FLAG_X86_BOOT_OP  = 1 << 5
RAWSCAN_FLAG_HLT_SLED     = 1 << 6
RAWSCAN_FLAG_HIGH_ENTROPY = 1 << 7

# Standard GPT Partition Type GUIDs (mixed-endian decoded canonical strings)
GUID_EFI_SYSTEM     = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
GUID_BIOS_BOOT      = "21686148-6449-6e6f-744e-656564454649"
GUID_LINUX_FS       = "0fc63daf-8483-4772-8e79-3d69d8477de4"
GUID_MICROSOFT_DATA = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"

# Standard mkfs.fat / dosfstools VBR stub prefix at offset 0x5A
MKFS_FAT_VBR_PREFIX = bytes.fromhex(
    "0e1fbe777cac22c0740b56b40ebb0700cd105eebf032e4cd16cd19ebfe"
)

# Unicode Bidirectional control code points (Trojan Source / filename spoofing)
BIDI_OVERRIDE_CODEPOINTS = frozenset({
    0x202A,  # LRE
    0x202B,  # RLE
    0x202C,  # PDF
    0x202D,  # LRO
    0x202E,  # RLO
    0x2066,  # LRI
    0x2067,  # RLI
    0x2068,  # FSI
    0x2069,  # PDI
})

# Standard GRUB2 modules allowlist (0% FPR on clean Linux grub.cfg)
STANDARD_GRUB_MODULES = frozenset({
    "all_video", "bitmap", "bitmap_scale", "boot", "btrfs", "cat", "chain",
    "configfile", "cpio", "cryptodisk", "echo", "efi_gop", "efi_uga", "efifwsetup",
    "ext2", "fat", "font", "gcry_rijndael", "gcry_sha1", "gcry_sha256", "gcry_sha512",
    "gettext", "gfxmenu", "gfxterm", "gfxterm_background", "gzio", "halt",
    "help", "iso9660", "jfs", "jpeg", "keystatus", "linux", "linux16", "linuxefi",
    "loadenv", "loopback", "ls", "luks", "luks2", "lvm", "lzopio", "mdraid09",
    "mdraid1x", "minicmd", "normal", "ntfs", "part_apple", "part_gpt", "part_msdos",
    "pbkdf2", "png", "probe", "raid5rec", "raid6rec", "reboot", "regexp",
    "search", "search_fs_file", "search_fs_uuid", "search_label", "sleep",
    "squash4", "test", "tga", "trig", "true", "udf", "ufs2", "vbe", "vga",
    "video", "video_bochs", "video_cirrus", "video_fb", "xfs", "xzio", "zfs",
    "zstd",
})

# Standard microcode initrd filename markers
MICROCODE_NAME_PATTERNS = (
    "intel-ucode", "amd-ucode", "ucode.img", "microcode", "early_ucode",
)

# Ext4 xattr namespace index table
EXT4_XATTR_PREFIXES = {
    1: "user.",
    2: "system.posix_acl_access",
    3: "system.posix_acl_default",
    4: "trusted.",
    6: "security.",
    7: "system.",
    8: "system.richacl",
}

BENIGN_XATTR_NAMES = frozenset({
    "security.capability",
    "security.selinux",
    "security.apparmor",
    "security.ima",
    "security.evm",
    "security.SMACK64",
    "security.SMACK64EXEC",
    "security.SMACK64TRANSMUTE",
    "security.SMACK64MMAP",
    "system.posix_acl_access",
    "system.posix_acl_default",
    "system.data",
})

SYSTEM_PATH_PREFIXES = (
    "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/etc/", "/boot/",
    "/var/lib/", "/opt/",
)


# =============================================================================
# Native C11 Accelerator Binding (librawscan.so via ctypes)
# =============================================================================

class _RawEntropySummary(ctypes.Structure):
    _fields_ = [
        ("global_entropy",   ctypes.c_double),
        ("max_entropy",      ctypes.c_double),
        ("min_entropy",      ctypes.c_double),
        ("p95_entropy",      ctypes.c_double),
        ("max_cliff",        ctypes.c_double),
        ("cliff_offset",     ctypes.c_uint64),
        ("high_ent_windows", ctypes.c_uint64),
        ("total_windows",    ctypes.c_uint64),
        ("nonzero_bytes",    ctypes.c_uint64),
    ]


class _RawNonZeroRun(ctypes.Structure):
    _fields_ = [
        ("offset",        ctypes.c_uint64),
        ("length",        ctypes.c_uint64),
        ("nonzero_count", ctypes.c_uint64),
        ("entropy",       ctypes.c_double),
        ("crc32",         ctypes.c_uint32),
        ("flags",         ctypes.c_uint32),
    ]


class NativeRawScan:
    """Thin ctypes wrapper around librawscan.so with pure-Python fallback."""

    def __init__(self) -> None:
        self._lib = None
        self.available = False
        so_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "librawscan.so")
        if os.path.isfile(so_path):
            try:
                lib = ctypes.CDLL(so_path)
                c_u8_p = ctypes.c_char_p

                lib.rawscan_crc32.argtypes = [c_u8_p, ctypes.c_size_t, ctypes.c_uint32]
                lib.rawscan_crc32.restype = ctypes.c_uint32

                lib.rawscan_shannon_entropy.argtypes = [c_u8_p, ctypes.c_size_t]
                lib.rawscan_shannon_entropy.restype = ctypes.c_double

                lib.rawscan_sliding_entropy.argtypes = [
                    c_u8_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_size_t,
                    ctypes.POINTER(_RawEntropySummary),
                ]
                lib.rawscan_sliding_entropy.restype = ctypes.c_int

                lib.rawscan_is_all_zero.argtypes = [c_u8_p, ctypes.c_size_t]
                lib.rawscan_is_all_zero.restype = ctypes.c_int

                lib.rawscan_count_nonzero.argtypes = [c_u8_p, ctypes.c_size_t]
                lib.rawscan_count_nonzero.restype = ctypes.c_uint64

                lib.rawscan_inspect_bootcode.argtypes = [
                    c_u8_p, ctypes.c_size_t,
                    ctypes.POINTER(ctypes.c_double),
                    ctypes.POINTER(ctypes.c_uint64),
                    ctypes.POINTER(ctypes.c_uint64),
                ]
                lib.rawscan_inspect_bootcode.restype = ctypes.c_uint32

                lib.rawscan_find_nonzero_runs.argtypes = [
                    c_u8_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_size_t,
                    ctypes.POINTER(_RawNonZeroRun), ctypes.c_size_t,
                    ctypes.POINTER(ctypes.c_uint64),
                ]
                lib.rawscan_find_nonzero_runs.restype = ctypes.c_size_t

                lib.rawscan_mem_diff_count.argtypes = [
                    c_u8_p, c_u8_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint64),
                ]
                lib.rawscan_mem_diff_count.restype = ctypes.c_size_t

                self._lib = lib
                self.available = True
            except OSError:
                self._lib = None
                self.available = False

    def crc32(self, data: bytes, init: int = 0) -> int:
        if not data:
            return init & 0xFFFFFFFF
        if self._lib is not None:
            return int(self._lib.rawscan_crc32(data, len(data), init & 0xFFFFFFFF))
        return zlib.crc32(data, init) & 0xFFFFFFFF

    def entropy(self, data: bytes) -> float:
        if not data:
            return 0.0
        if self._lib is not None:
            return float(self._lib.rawscan_shannon_entropy(data, len(data)))
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        n = float(len(data))
        h = 0.0
        for c in counts:
            if c:
                p = c / n
                h -= p * math.log2(p)
        return max(0.0, min(8.0, h))

    def sliding_entropy(self, data: bytes, window: int = 4096, stride: int = 2048) -> Dict[str, Any]:
        if self._lib is not None:
            summary = _RawEntropySummary()
            self._lib.rawscan_sliding_entropy(data, len(data), window, stride, ctypes.byref(summary))
            return {
                "global_entropy": round(summary.global_entropy, 4),
                "max_entropy": round(summary.max_entropy, 4),
                "min_entropy": round(summary.min_entropy, 4),
                "p95_entropy": round(summary.p95_entropy, 4),
                "max_cliff": round(summary.max_cliff, 4),
                "cliff_offset": int(summary.cliff_offset),
                "high_ent_windows": int(summary.high_ent_windows),
                "total_windows": int(summary.total_windows),
                "nonzero_bytes": int(summary.nonzero_bytes),
            }
        ent = self.entropy(data)
        return {
            "global_entropy": round(ent, 4),
            "max_entropy": round(ent, 4),
            "min_entropy": round(ent, 4),
            "p95_entropy": round(ent, 4),
            "max_cliff": 0.0,
            "cliff_offset": 0,
            "high_ent_windows": 1 if ent > 7.2 else 0,
            "total_windows": 1 if data else 0,
            "nonzero_bytes": self.count_nonzero(data),
        }

    def is_all_zero(self, data: bytes) -> bool:
        if not data:
            return True
        if self._lib is not None:
            return bool(self._lib.rawscan_is_all_zero(data, len(data)))
        return not any(data)

    def count_nonzero(self, data: bytes) -> int:
        if not data:
            return 0
        if self._lib is not None:
            return int(self._lib.rawscan_count_nonzero(data, len(data)))
        return len(data) - data.count(0)

    def inspect_bootcode(self, data: bytes) -> Dict[str, Any]:
        if not data:
            return {"flags": 0, "entropy": 0.0, "nonzero": 0, "max_nop_run": 0}
        if self._lib is not None:
            ent = ctypes.c_double(0.0)
            nz = ctypes.c_uint64(0)
            nop = ctypes.c_uint64(0)
            flags = int(self._lib.rawscan_inspect_bootcode(
                data, len(data), ctypes.byref(ent), ctypes.byref(nz), ctypes.byref(nop)
            ))
            return {
                "flags": flags,
                "entropy": round(float(ent.value), 4),
                "nonzero": int(nz.value),
                "max_nop_run": int(nop.value),
            }
        nz = self.count_nonzero(data)
        ent = self.entropy(data)
        max_nop = 0
        cur_nop = 0
        for b in data:
            if b == 0x90:
                cur_nop += 1
                if cur_nop > max_nop:
                    max_nop = cur_nop
            else:
                cur_nop = 0
        flags = 0
        if max_nop >= 8:
            flags |= RAWSCAN_FLAG_NOP_SLED
        if b"\x7fELF" in data:
            flags |= RAWSCAN_FLAG_ELF_MAGIC
        if b"MZ" in data:
            flags |= RAWSCAN_FLAG_PE_MZ
        if ent > 6.5:
            flags |= RAWSCAN_FLAG_HIGH_ENTROPY
        return {"flags": flags, "entropy": round(ent, 4), "nonzero": nz, "max_nop_run": max_nop}

    def find_nonzero_runs(
        self,
        data: bytes,
        block_size: int = 512,
        merge_gap_blocks: int = 1,
        max_runs: int = 64,
    ) -> Tuple[List[Dict[str, Any]], int]:
        if not data:
            return [], 0
        if self._lib is not None:
            arr_type = _RawNonZeroRun * max_runs
            arr = arr_type()
            total_nz = ctypes.c_uint64(0)
            n = int(self._lib.rawscan_find_nonzero_runs(
                data, len(data), block_size, merge_gap_blocks,
                arr, max_runs, ctypes.byref(total_nz),
            ))
            out: List[Dict[str, Any]] = []
            for i in range(n):
                r = arr[i]
                out.append({
                    "offset": int(r.offset),
                    "length": int(r.length),
                    "nonzero_count": int(r.nonzero_count),
                    "entropy": round(float(r.entropy), 4),
                    "crc32": int(r.crc32),
                    "flags": int(r.flags),
                })
            return out, int(total_nz.value)
        # Fallback
        if self.is_all_zero(data):
            return [], 0
        nz = self.count_nonzero(data)
        return [{
            "offset": 0,
            "length": len(data),
            "nonzero_count": nz,
            "entropy": round(self.entropy(data), 4),
            "crc32": self.crc32(data),
            "flags": 0,
        }], nz

    def mem_diff_count(self, a: bytes, b: bytes) -> Tuple[int, Optional[int]]:
        n = min(len(a), len(b))
        if n == 0:
            return 0, None
        if self._lib is not None:
            first = ctypes.c_uint64(0)
            diffs = int(self._lib.rawscan_mem_diff_count(a, b, n, ctypes.byref(first)))
            if diffs == 0:
                return 0, None
            return diffs, int(first.value)
        first_off = None
        diffs = 0
        for i in range(n):
            if a[i] != b[i]:
                if first_off is None:
                    first_off = i
                diffs += 1
        return diffs, first_off


_NATIVE = NativeRawScan()


# =============================================================================
# Strictly Read-Only Raw Image & Partition Slice Readers
# =============================================================================

class RawImageReader:
    """Strictly read-only (O_RDONLY) pread-based image reader. Never writes."""

    def __init__(self, path: str) -> None:
        self.path = path
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        self._fd = os.open(path, flags)
        st = os.fstat(self._fd)
        self.size = int(st.st_size)
        self.bytes_read = 0

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1

    def __enter__(self) -> "RawImageReader":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def pread(self, offset: int, size: int) -> bytes:
        if self._fd < 0 or offset < 0 or size <= 0 or offset >= self.size:
            return b""
        to_read = min(size, self.size - offset)
        if to_read <= 0:
            return b""
        chunks: List[bytes] = []
        remaining = to_read
        cur = offset
        while remaining > 0:
            chunk = os.pread(self._fd, min(remaining, 1024 * 1024), cur)
            if not chunk:
                break
            chunks.append(chunk)
            cur += len(chunk)
            remaining -= len(chunk)
            self.bytes_read += len(chunk)
        return b"".join(chunks) if len(chunks) > 1 else (chunks[0] if chunks else b"")


class PartitionSlice:
    """Zero-copy read-only window onto a partition inside a RawImageReader."""

    def __init__(self, reader: RawImageReader, base_offset: int, length: int, name: str = "disk") -> None:
        self._reader = reader
        self.base_offset = max(0, base_offset)
        self.size = max(0, min(length, max(0, reader.size - self.base_offset)))
        self.name = name

    def pread(self, offset: int, size: int) -> bytes:
        if offset < 0 or size <= 0 or offset >= self.size:
            return b""
        clamped = min(size, self.size - offset)
        return self._reader.pread(self.base_offset + offset, clamped)


# =============================================================================
# Strict RFC 8259 Sanitization & Hygiene
# =============================================================================

def sanitize_bytes_name(raw: bytes) -> Dict[str, Any]:
    """
    Sanitize untrusted filename / path bytes into strict RFC 8259 safe text:
      - Zero lone UTF-8 surrogates (invalid UTF-8 bytes become \\xHH).
      - All C0 (0x00-0x1F), 0x7F, and C1 (0x80-0x9F) control chars escaped.
      - Detects and escapes Unicode Bidi override characters (U+202A..U+202E, U+2066..U+2069).
      - Preserves legitimate international UTF-8 (CJK, accented Latin, etc.) cleanly.
    """
    invalid_utf8 = False
    control_escaped = False
    bidi_detected = False
    bidi_codepoints: List[str] = []

    out_parts: List[str] = []
    i = 0
    n = len(raw)

    while i < n:
        b = raw[i]
        if b < 0x80:
            if b < 0x20 or b == 0x7F:
                out_parts.append(f"\\x{b:02x}")
                control_escaped = True
            else:
                out_parts.append(chr(b))
            i += 1
        else:
            # Attempt strict UTF-8 decoding of a single multi-byte sequence
            seq_len = 0
            if (b & 0xE0) == 0xC0:
                seq_len = 2
            elif (b & 0xF0) == 0xE0:
                seq_len = 3
            elif (b & 0xF8) == 0xF0:
                seq_len = 4
            if seq_len and i + seq_len <= n:
                chunk = raw[i : i + seq_len]
                try:
                    ch = chunk.decode("utf-8", "strict")
                    if len(ch) == 1:
                        cp = ord(ch)
                        if 0x80 <= cp <= 0x9F:
                            out_parts.append(f"\\u{cp:04x}")
                            control_escaped = True
                        elif cp in BIDI_OVERRIDE_CODEPOINTS:
                            out_parts.append(f"\\u{cp:04x}")
                            bidi_detected = True
                            bidi_codepoints.append(f"U+{cp:04X}")
                        else:
                            out_parts.append(ch)
                        i += seq_len
                        continue
                except UnicodeDecodeError:
                    pass
            # Invalid UTF-8 byte
            out_parts.append(f"\\x{b:02x}")
            invalid_utf8 = True
            i += 1

    sanitized = "".join(out_parts)
    result: Dict[str, Any] = {
        "text": sanitized,
        "invalid_utf8": invalid_utf8,
        "control_escaped": control_escaped,
        "bidi_detected": bidi_detected,
    }
    if bidi_detected:
        result["bidi_codepoints"] = sorted(set(bidi_codepoints))
    if invalid_utf8 or control_escaped or bidi_detected:
        result["raw_hex"] = raw.hex()
    return result


def _sanitize_obj_rfc8259(obj: Any) -> Any:
    """Recursively sanitize any object so zero raw C0/C1/DEL/Bidi/surrogate chars reach JSON."""
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            return 0.0
        return obj
    if isinstance(obj, str):
        return sanitize_bytes_name(os.fsencode(obj))["text"]
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return bytes(obj).hex()
    if isinstance(obj, dict):
        return {
            sanitize_bytes_name(os.fsencode(str(k)))["text"]: _sanitize_obj_rfc8259(v)
            for k, v in obj.items()
        }
    if isinstance(obj, (list, tuple)):
        return [_sanitize_obj_rfc8259(x) for x in obj]
    if isinstance(obj, set):
        return sorted(_sanitize_obj_rfc8259(x) for x in obj)
    return sanitize_bytes_name(os.fsencode(str(obj)))["text"]


def sanitize_text_preview(data: bytes, max_len: int = 96) -> str:
    """Produce a safe single-line ASCII preview of arbitrary bytes."""
    snippet = data[:max_len]
    out = []
    for b in snippet:
        if 0x20 <= b <= 0x7E:
            out.append(chr(b))
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out)


def decode_flags_list(flags: int) -> List[str]:
    names = []
    if flags & RAWSCAN_FLAG_ELF_MAGIC:
        names.append("ELF_MAGIC")
    if flags & RAWSCAN_FLAG_PE_MZ:
        names.append("PE_MZ")
    if flags & RAWSCAN_FLAG_NOP_SLED:
        names.append("X86_NOP_SLED")
    if flags & RAWSCAN_FLAG_SHEBANG:
        names.append("SHEBANG")
    if flags & RAWSCAN_FLAG_ASCII_TEXT:
        names.append("ASCII_TEXT")
    if flags & RAWSCAN_FLAG_X86_BOOT_OP:
        names.append("X86_BOOT_OPCODES")
    if flags & RAWSCAN_FLAG_HLT_SLED:
        names.append("X86_HLT_SLED")
    if flags & RAWSCAN_FLAG_HIGH_ENTROPY:
        names.append("HIGH_ENTROPY")
    return names


def decode_gpt_guid(raw: bytes) -> str:
    """Decode 16-byte mixed-endian GPT GUID to lowercase canonical string."""
    if len(raw) != 16:
        return "00000000-0000-0000-0000-000000000000"
    d1, d2, d3 = struct.unpack("<IHH", raw[0:8])
    d4 = raw[8:10].hex()
    d5 = raw[10:16].hex()
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4}-{d5}"


def format_uuid(raw: bytes) -> str:
    if len(raw) != 16:
        return raw.hex()
    h = raw.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def is_random_seed_path(path: str) -> bool:
    """Case-insensitive exclusion for systemd-boot loader/random-seed."""
    norm = path.replace("\\", "/").strip("/").lower()
    return norm.endswith("loader/random-seed") or norm == "random-seed"


# =============================================================================
# Scan Context (Collector for Findings, Gaps, Indicators, Stats)
# =============================================================================

class ScanContext:
    def __init__(self, target_path: str, image_size: int) -> None:
        self.target_path = target_path
        self.image_size = image_size
        self.image_type = "unknown"
        self.findings: List[Dict[str, Any]] = []
        self.gaps: List[Dict[str, Any]] = []
        self.indicators: Set[str] = set()
        self.partitions: List[Dict[str, Any]] = []
        self.seen_uuids: Dict[Tuple[str, str], str] = {}
        self.stats: Dict[str, int] = {
            "files_inspected": 0,
            "dirs_inspected": 0,
            "inodes_inspected": 0,
            "efi_binaries_inspected": 0,
            "configs_inspected": 0,
            "control_chars_escaped": 0,
            "invalid_utf8_escaped": 0,
            "bytes_read": 0,
        }
        self._dedup_keys: Set[str] = set()

    def add_finding(
        self,
        code: str,
        severity: str,
        category: str,
        summary: str,
        evidence: Dict[str, Any],
        aliases: Optional[List[str]] = None,
        dedup_key: Optional[str] = None,
    ) -> None:
        if dedup_key is not None:
            if dedup_key in self._dedup_keys:
                return
            self._dedup_keys.add(dedup_key)
        alias_list = list(aliases) if aliases else []
        self.findings.append({
            "code": code,
            "aliases": alias_list,
            "severity": severity,
            "category": category,
            "summary": summary,
            "evidence": evidence,
        })
        self.indicators.add(code)
        for a in alias_list:
            self.indicators.add(a)

    def add_gap(
        self,
        code: str,
        summary: str,
        evidence: Dict[str, Any],
        aliases: Optional[List[str]] = None,
        dedup_key: Optional[str] = None,
    ) -> None:
        if dedup_key is not None:
            if dedup_key in self._dedup_keys:
                return
            self._dedup_keys.add(dedup_key)
        alias_list = list(aliases) if aliases else []
        self.gaps.append({
            "code": code,
            "aliases": alias_list,
            "summary": summary,
            "evidence": evidence,
        })
        self.indicators.add("INCOMPLETE_GAP")
        self.indicators.add(code)
        for a in alias_list:
            self.indicators.add(a)

    def register_fs_uuid(self, fs_type: str, uuid_str: str, partition_label: str) -> None:
        if not uuid_str or uuid_str in ("00000000", "00000000-0000-0000-0000-000000000000"):
            return
        key = (fs_type, uuid_str.lower())
        if key in self.seen_uuids:
            self.add_finding(
                code="OFFLINE_DUPLICATE_FS_UUID",
                severity="HIGH",
                category="boot_chain",
                summary=f"Duplicate {fs_type} filesystem UUID {uuid_str} across partitions",
                evidence={
                    "fs_type": fs_type,
                    "uuid": uuid_str,
                    "first_partition": self.seen_uuids[key],
                    "duplicate_partition": partition_label,
                },
                dedup_key=f"dup_uuid:{fs_type}:{uuid_str}",
            )
        else:
            self.seen_uuids[key] = partition_label

    def check_name_hygiene(self, raw_name: bytes, location: str) -> str:
        info = sanitize_bytes_name(raw_name)
        if info["control_escaped"]:
            self.stats["control_chars_escaped"] += 1
        if info["invalid_utf8"]:
            self.stats["invalid_utf8_escaped"] += 1
        if info["bidi_detected"]:
            self.add_finding(
                code="FILENAME_BIDI_OVERRIDE_DETECTED",
                severity="HIGH",
                category="hygiene",
                summary=f"Unicode Bidi override character detected in filename at {location}",
                evidence={
                    "location": location,
                    "sanitized_name": info["text"],
                    "bidi_codepoints": info.get("bidi_codepoints", []),
                    "raw_hex": info.get("raw_hex", ""),
                },
                dedup_key=f"bidi:{location}:{info.get('raw_hex', '')}",
            )
        return info["text"]

    def build_report(self, elapsed_s: float, bytes_read: int) -> Dict[str, Any]:
        self.stats["bytes_read"] = bytes_read
        gaps_present = len(self.gaps) > 0
        if self.findings:
            verdict = "FINDINGS"
            exit_code = 1
        elif gaps_present:
            verdict = "INCOMPLETE_GAP"
            exit_code = 2
        else:
            verdict = "CLEAN"
            exit_code = 0

        return _sanitize_obj_rfc8259({
            "schema_version": "1.0.0",
            "engine": "hearthboot_rawfs",
            "native_accel": _NATIVE.available,
            "target_path": sanitize_bytes_name(os.fsencode(self.target_path))["text"],
            "image_size_bytes": self.image_size,
            "image_type": self.image_type,
            "verdict": verdict,
            "exit_code": exit_code,
            "gaps_present": gaps_present,
            "elapsed_seconds": round(elapsed_s, 4),
            "indicators": sorted(self.indicators),
            "findings": self.findings,
            "gaps": self.gaps,
            "partitions": self.partitions,
            "stats": self.stats,
        })


# =============================================================================
# UEFI PE32+ (.efi) Deep Analyzer & Bounded ASN.1 DER Validator (H2)
# =============================================================================

# DER OID encodings for Authenticode SpcIndirectDataContent & digest algorithms
_OID_SPC_INDIRECT_DATA = bytes.fromhex("2b060104018237020104")   # 1.3.6.1.4.1.311.2.1.4
_OID_HASH_ALGS = {
    bytes.fromhex("2b0e03021a"):         ("sha1",   20),         # 1.3.14.3.2.26
    bytes.fromhex("608648016503040201"): ("sha256", 32),         # 2.16.840.1.101.3.4.2.1
    bytes.fromhex("608648016503040202"): ("sha384", 48),         # 2.16.840.1.101.3.4.2.2
    bytes.fromhex("608648016503040203"): ("sha512", 64),         # 2.16.840.1.101.3.4.2.3
}


def _parse_asn1_der_bounded(
    buf: bytes,
    max_depth: int = MAX_ASN1_DEPTH,
    max_nodes: int = MAX_ASN1_NODES,
) -> Tuple[Optional[List[Dict[str, Any]]], Optional[str]]:
    """
    Iterative, strictly bounds-checked ASN.1 DER parser.
    Rejects indefinite lengths, depth > max_depth, truncated/OOB lengths,
    and huge node explosions without recursion.
    Returns (nodes_list, error_reason).
    """
    n = len(buf)
    if n < 2:
        return None, "asn1_truncated_header"

    # Iterative stack of (start, end, depth, parent_idx)
    nodes: List[Dict[str, Any]] = []
    stack: List[Tuple[int, int, int, int]] = [(0, n, 0, -1)]

    while stack:
        pos, end, depth, parent_idx = stack.pop()
        if depth > max_depth:
            return None, f"asn1_depth_exceeded:{depth}"

        # Parse all sibling TLV elements in [pos, end)
        cur = pos
        children_to_push: List[Tuple[int, int, int, int]] = []
        while cur < end:
            if len(nodes) >= max_nodes:
                return None, "asn1_node_budget_exceeded"
            if cur >= n:
                return None, "asn1_oob_offset"

            tag = buf[cur]
            cur += 1
            # High-tag-number form (bits 0..4 all 1)
            if (tag & 0x1F) == 0x1F:
                tag_bytes = 0
                while cur < end:
                    tb = buf[cur]
                    cur += 1
                    tag_bytes += 1
                    if tag_bytes > 4:
                        return None, "asn1_invalid_high_tag"
                    if (tb & 0x80) == 0:
                        break
                else:
                    return None, "asn1_truncated_high_tag"

            if cur >= end:
                return None, "asn1_missing_length"

            first_len = buf[cur]
            cur += 1
            if first_len == 0x80:
                return None, "asn1_indefinite_length_disallowed"
            elif first_len < 0x80:
                length = first_len
            else:
                num_len_bytes = first_len & 0x7F
                if num_len_bytes == 0 or num_len_bytes > 4:
                    return None, f"asn1_invalid_length_octets:{num_len_bytes}"
                if cur + num_len_bytes > end:
                    return None, "asn1_truncated_length_octets"
                length = int.from_bytes(buf[cur : cur + num_len_bytes], "big")
                cur += num_len_bytes

            val_start = cur
            val_end = val_start + length
            if val_end > end or val_end > n:
                return None, f"asn1_length_oob:{length}"

            node_idx = len(nodes)
            is_constructed = bool(tag & 0x20)
            node = {
                "idx": node_idx,
                "parent": parent_idx,
                "tag": tag,
                "constructed": is_constructed,
                "val_start": val_start,
                "val_end": val_end,
                "depth": depth,
                "children": [],
            }
            nodes.append(node)
            if parent_idx >= 0:
                nodes[parent_idx]["children"].append(node_idx)

            if is_constructed and length > 0:
                children_to_push.append((val_start, val_end, depth + 1, node_idx))

            cur = val_end

            # At top-level (depth == 0), Authenticode WIN_CERTIFICATE may have
            # up to 7 trailing 0x00 alignment padding bytes after the root SEQUENCE.
            if depth == 0:
                rem = buf[cur:end]
                if not rem or _NATIVE.is_all_zero(rem):
                    break
                else:
                    return None, "asn1_trailing_nonzero_garbage"

        # Push in reverse so first child is processed first
        for item in reversed(children_to_push):
            stack.append(item)

    if not nodes or nodes[0]["tag"] != 0x30:
        return None, "asn1_root_not_sequence"
    return nodes, None


def _extract_authenticode_digest(buf: bytes, nodes: List[Dict[str, Any]]) -> Optional[Tuple[str, bytes]]:
    """
    Extract (hash_alg_name, digest_bytes) from SpcIndirectDataContent inside
    parsed PKCS#7 SignedData ASN.1 DER nodes.
    """
    for node in nodes:
        if node["tag"] == 0x06:  # OBJECT IDENTIFIER
            oid_bytes = buf[node["val_start"] : node["val_end"]]
            if oid_bytes == _OID_SPC_INDIRECT_DATA:
                parent_idx = node["parent"]
                if parent_idx < 0:
                    continue
                siblings = nodes[parent_idx]["children"]
                # Expect [0] EXPLICIT (tag 0xA0) sibling holding SpcIndirectDataContent SEQUENCE
                for sib_idx in siblings:
                    if sib_idx == node["idx"]:
                        continue
                    sib = nodes[sib_idx]
                    if sib["tag"] == 0xA0 and sib["children"]:
                        spc_seq = nodes[sib["children"][0]]
                        if spc_seq["tag"] == 0x30 and len(spc_seq["children"]) >= 2:
                            digest_info = nodes[spc_seq["children"][1]]
                            if digest_info["tag"] == 0x30 and len(digest_info["children"]) >= 2:
                                alg_seq = nodes[digest_info["children"][0]]
                                oct_node = nodes[digest_info["children"][1]]
                                if alg_seq["tag"] == 0x30 and alg_seq["children"] and oct_node["tag"] == 0x04:
                                    alg_oid_node = nodes[alg_seq["children"][0]]
                                    if alg_oid_node["tag"] == 0x06:
                                        alg_oid = buf[alg_oid_node["val_start"] : alg_oid_node["val_end"]]
                                        if alg_oid in _OID_HASH_ALGS:
                                            alg_name, expected_len = _OID_HASH_ALGS[alg_oid]
                                            digest_bytes = buf[oct_node["val_start"] : oct_node["val_end"]]
                                            if len(digest_bytes) == expected_len:
                                                return alg_name, digest_bytes
    return None


def _compute_pe_authenticode_hash(
    data: bytes,
    alg_name: str,
    checksum_off: int,
    cert_dd_off: int,
    size_of_headers: int,
    sections: List[Dict[str, Any]],
    sec_off: int,
    sec_size: int,
) -> bytes:
    """Compute Microsoft PE Authenticode digest over header, sorted sections, and extra data."""
    h = hashlib.new(alg_name)
    n = len(data)
    hdr_end = min(size_of_headers, n)

    # 1. [0 .. checksum_off)
    h.update(data[0:checksum_off])
    # 2. skip 4-byte CheckSum -> [checksum_off + 4 .. cert_dd_off)
    h.update(data[checksum_off + 4 : cert_dd_off])
    # 3. skip 8-byte SECURITY DataDirectory -> [cert_dd_off + 8 .. SizeOfHeaders)
    if cert_dd_off + 8 <= hdr_end:
        h.update(data[cert_dd_off + 8 : hdr_end])

    sum_hashed = hdr_end
    # 4. Hash raw sections sorted by PointerToRawData ascending
    sorted_secs = sorted(
        (s for s in sections if s["raw_size"] > 0),
        key=lambda s: s["raw_ptr"],
    )
    for s in sorted_secs:
        ptr = s["raw_ptr"]
        sz = s["raw_size"]
        if ptr < n:
            end = min(ptr + sz, n)
            h.update(data[ptr:end])
            sum_hashed += (end - ptr)

    # 5. Hash any remaining bytes outside the certificate table
    if sec_size > 0 and sec_off > 0 and sec_off + sec_size <= n:
        if sum_hashed < sec_off:
            h.update(data[sum_hashed:sec_off])
        cert_end = sec_off + sec_size
        if cert_end < n:
            h.update(data[cert_end:n])
    elif sum_hashed < n:
        h.update(data[sum_hashed:n])

    return h.digest()


def analyze_pe32_efi(ctx: ScanContext, data: bytes, file_path: str) -> None:
    """
    Deep bounds-checked UEFI PE32+ (.efi) structural & Authenticode analyzer.
    Safe against OOB e_lfanew, NumberOfSections overflow, truncated headers,
    and malicious ASN.1 DER structures.
    """
    ctx.stats["efi_binaries_inspected"] += 1
    n = len(data)
    if n < 64 or data[0:2] != b"MZ":
        ctx.add_gap(
            code="MALFORMED_PE_HEADER",
            summary=f"Truncated or invalid DOS header in UEFI binary {file_path}",
            evidence={"path": file_path, "file_size": n, "reason": "missing_mz_or_truncated"},
            aliases=["RESILIENCE_PE_MALFORMED_HEADER"],
        )
        return

    e_lfanew = struct.unpack_from("<I", data, 60)[0]
    # Reject negative-as-unsigned or out-of-bounds e_lfanew
    if e_lfanew < 64 or e_lfanew > n - 24:
        ctx.add_gap(
            code="MALFORMED_PE_HEADER",
            summary=f"Out-of-bounds e_lfanew ({e_lfanew:#x}) in {file_path}",
            evidence={"path": file_path, "file_size": n, "e_lfanew": e_lfanew},
            aliases=["RESILIENCE_PE_MALFORMED_HEADER"],
        )
        return

    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        ctx.add_gap(
            code="MALFORMED_PE_HEADER",
            summary=f"Invalid PE signature at e_lfanew={e_lfanew:#x} in {file_path}",
            evidence={"path": file_path, "e_lfanew": e_lfanew},
            aliases=["RESILIENCE_PE_MALFORMED_HEADER"],
        )
        return

    machine, num_sections, _ts, _sym_ptr, _num_syms, opt_hdr_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, e_lfanew + 4
    )
    opt_off = e_lfanew + 24

    if num_sections == 0 or num_sections > 128:
        ctx.add_gap(
            code="MALFORMED_PE_HEADER",
            summary=f"Invalid NumberOfSections ({num_sections}) in {file_path}",
            evidence={"path": file_path, "num_sections": num_sections, "file_size": n},
            aliases=["RESILIENCE_PE_MALFORMED_HEADER"],
        )
        return

    sec_table_off = opt_off + opt_hdr_size
    sec_table_end = sec_table_off + num_sections * 40
    if opt_hdr_size < 96 or sec_table_off > n or sec_table_end > n:
        ctx.add_gap(
            code="MALFORMED_PE_HEADER",
            summary=f"Section table or optional header exceeds file bounds in {file_path}",
            evidence={
                "path": file_path,
                "opt_hdr_size": opt_hdr_size,
                "num_sections": num_sections,
                "sec_table_end": sec_table_end,
                "file_size": n,
            },
            aliases=["RESILIENCE_PE_MALFORMED_HEADER"],
        )
        return

    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    if opt_magic == 0x020B:  # PE32+
        if opt_hdr_size < 112:
            ctx.add_gap(
                code="MALFORMED_PE_HEADER",
                summary=f"Truncated PE32+ optional header in {file_path}",
                evidence={"path": file_path, "opt_hdr_size": opt_hdr_size},
                aliases=["RESILIENCE_PE_MALFORMED_HEADER"],
            )
            return
        dd_off = opt_off + 112
        num_rva_sizes = struct.unpack_from("<I", data, opt_off + 108)[0]
    elif opt_magic == 0x010B:  # PE32 (IA32 UEFI)
        dd_off = opt_off + 96
        num_rva_sizes = struct.unpack_from("<I", data, opt_off + 92)[0]
    else:
        ctx.add_gap(
            code="MALFORMED_PE_HEADER",
            summary=f"Unsupported PE OptionalHeader magic {opt_magic:#x} in {file_path}",
            evidence={"path": file_path, "opt_magic": opt_magic},
            aliases=["RESILIENCE_PE_MALFORMED_HEADER"],
        )
        return

    entry_point_rva = struct.unpack_from("<I", data, opt_off + 16)[0]
    size_of_headers = struct.unpack_from("<I", data, opt_off + 60)[0]
    checksum_off = opt_off + 64
    subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]

    if size_of_headers > n:
        ctx.add_gap(
            code="MALFORMED_PE_HEADER",
            summary=f"SizeOfHeaders ({size_of_headers}) exceeds file size ({n}) in {file_path}",
            evidence={"path": file_path, "size_of_headers": size_of_headers, "file_size": n},
            aliases=["RESILIENCE_PE_MALFORMED_HEADER"],
        )
        return

    # Parse IMAGE_DIRECTORY_ENTRY_SECURITY (index 4)
    sec_dir_off = 0
    sec_dir_size = 0
    cert_dd_off = dd_off + 4 * 8
    if num_rva_sizes > 4 and cert_dd_off + 8 <= sec_table_off:
        sec_dir_off, sec_dir_size = struct.unpack_from("<II", data, cert_dd_off)

    # Parse Section Table
    sections: List[Dict[str, Any]] = []
    max_raw_end = size_of_headers
    oob_section = False
    for idx in range(num_sections):
        off = sec_table_off + idx * 40
        raw_name = data[off : off + 8].rstrip(b"\x00")
        sec_name = sanitize_bytes_name(raw_name)["text"]
        vsize, vaddr, raw_size, raw_ptr, _reloc, _linenum, _nrel, _nln, s_chars = struct.unpack_from(
            "<IIIIIIHHI", data, off + 8
        )
        if raw_size > 0:
            if raw_ptr > n or raw_ptr + raw_size > n:
                oob_section = True
                ctx.add_gap(
                    code="MALFORMED_PE_HEADER",
                    summary=f"Section '{sec_name}' raw bounds exceed file size in {file_path}",
                    evidence={
                        "path": file_path,
                        "section": sec_name,
                        "raw_ptr": raw_ptr,
                        "raw_size": raw_size,
                        "file_size": n,
                    },
                    aliases=["RESILIENCE_PE_MALFORMED_HEADER"],
                )
            else:
                if raw_ptr + raw_size > max_raw_end:
                    max_raw_end = raw_ptr + raw_size

        sections.append({
            "name": sec_name,
            "vsize": vsize,
            "vaddr": vaddr,
            "raw_size": raw_size,
            "raw_ptr": raw_ptr,
            "characteristics": s_chars,
        })

        # Check W+X section permissions AND R+X non-code sections (BYP-02)
        is_write = bool(s_chars & 0x80000000)
        is_exec = bool(s_chars & 0x20000000)
        is_code = bool(s_chars & 0x00000020)
        sec_low = sec_name.lower()
        is_data_sec_name = sec_low in (".data", ".rdata", ".bss", ".reloc", ".rsrc", ".sdata", ".idata", ".edata")
        if is_write and is_exec:
            ctx.add_finding(
                code="EFI_SECTION_WX_PERMISSIONS",
                severity="HIGH",
                category="pe32",
                summary=f"UEFI binary {file_path} has writable+executable (W+X) section '{sec_name}'",
                evidence={
                    "path": file_path,
                    "section": sec_name,
                    "characteristics": f"0x{s_chars:08x}",
                    "machine": f"0x{machine:04x}",
                    "subsystem": subsystem,
                },
            )
        elif is_exec and ((not is_code) or is_data_sec_name):
            ctx.add_finding(
                code="EFI_EXEC_NON_CODE_SECTION",
                severity="HIGH",
                category="pe32",
                summary=(
                    f"UEFI binary {file_path} has executable non-code section '{sec_name}' "
                    f"(MEM_EXECUTE without IMAGE_SCN_CNT_CODE or data section name)"
                ),
                evidence={
                    "path": file_path,
                    "section": sec_name,
                    "characteristics": f"0x{s_chars:08x}",
                    "has_cnt_code": is_code,
                    "machine": f"0x{machine:04x}",
                    "subsystem": subsystem,
                },
            )

    # Account cleanly for valid COFF Symbol Table + String Table (e.g., GNU-EFI / systemd-boot)
    if _sym_ptr != 0 and _num_syms > 0:
        symtab_end = _sym_ptr + _num_syms * 18
        if _sym_ptr >= max_raw_end and symtab_end + 4 <= n:
            strtab_sz = struct.unpack_from("<I", data, symtab_end)[0]
            if strtab_sz >= 4 and symtab_end + strtab_sz <= n:
                if symtab_end + strtab_sz > max_raw_end:
                    max_raw_end = symtab_end + strtab_sz

    # Check AddressOfEntryPoint falls inside an executable non-writable code section (D1-04)
    if not oob_section and entry_point_rva != 0:
        ep_section = None
        for s in sections:
            span = max(s["vsize"], s["raw_size"])
            if s["vaddr"] <= entry_point_rva < s["vaddr"] + span:
                ep_section = s
                break
        if ep_section is None:
            ctx.add_finding(
                code="EFI_ENTRYPOINT_NON_CODE_SECTION",
                severity="HIGH",
                category="pe32",
                summary=f"UEFI binary {file_path} entrypoint 0x{entry_point_rva:x} lies outside all sections",
                evidence={"path": file_path, "entrypoint_rva": f"0x{entry_point_rva:x}"},
            )
        else:
            s_chars = ep_section["characteristics"]
            is_exec = bool(s_chars & 0x20000000)
            is_code = bool(s_chars & 0x00000020)
            is_write = bool(s_chars & 0x80000000)
            ep_name_low = ep_section["name"].lower()
            is_data_name = ep_name_low in (".data", ".rdata", ".bss", ".reloc", ".rsrc", ".sdata", ".idata", ".edata")
            if (not is_exec) or (not is_code) or is_write or is_data_name:
                ctx.add_finding(
                    code="EFI_ENTRYPOINT_NON_CODE_SECTION",
                    severity="HIGH",
                    category="pe32",
                    summary=(
                        f"UEFI binary {file_path} entrypoint 0x{entry_point_rva:x} "
                        f"targets non-code/writable section '{ep_section['name']}'"
                    ),
                    evidence={
                        "path": file_path,
                        "entrypoint_rva": f"0x{entry_point_rva:x}",
                        "section": ep_section["name"],
                        "characteristics": f"0x{s_chars:08x}",
                    },
                )

    # Check Authenticode IMAGE_DIRECTORY_ENTRY_SECURITY (always run even if oob_section for D6-07!)
    valid_cert_region = False
    cert_region_bounds_ok = False
    if sec_dir_off == 0 or sec_dir_size == 0:
        if not oob_section:
            ctx.add_finding(
                code="EFI_SIGNATURE_MISSING",
                severity="HIGH",
                category="pe32",
                summary=f"UEFI binary {file_path} is unsigned (missing IMAGE_DIRECTORY_ENTRY_SECURITY)",
                evidence={
                    "path": file_path,
                    "machine": f"0x{machine:04x}",
                    "subsystem": subsystem,
                    "sha256": hashlib.sha256(data).hexdigest(),
                },
            )
    else:
        if sec_dir_size < 8 or sec_dir_off < size_of_headers or sec_dir_off + sec_dir_size > n:
            ctx.add_gap(
                code="RESILIENCE_ASN1_MALFORMED_CERT",
                summary=f"Malformed/OOB WIN_CERTIFICATE region in {file_path}",
                evidence={
                    "path": file_path,
                    "sec_dir_off": sec_dir_off,
                    "sec_dir_size": sec_dir_size,
                    "file_size": n,
                },
                aliases=["MALFORMED_PE_HEADER", "RESILIENCE_PE_MALFORMED_HEADER"],
            )
        else:
            cert_region_bounds_ok = True
            cert_end = sec_dir_off + sec_dir_size
            cur_cert = sec_dir_off
            cert_idx = 0
            all_certs_valid = True

            while cur_cert < cert_end and cert_idx < 16:
                rem = cert_end - cur_cert
                if rem < 8:
                    # Allow up to 7 trailing zero alignment bytes after at least one valid cert
                    tail_pad = data[cur_cert:cert_end]
                    if cert_idx > 0 and _NATIVE.is_all_zero(tail_pad):
                        break
                    if cert_idx > 0:
                        ctx.add_finding(
                            code="EFI_CERT_TABLE_STUFFING",
                            severity="CRITICAL",
                            category="pe32",
                            summary=f"Non-zero trailing slack ({rem}B) inside Authenticode cert table in {file_path}",
                            evidence={
                                "path": file_path,
                                "stuffing_offset": cur_cert,
                                "stuffing_length": rem,
                                "overlay_offset": cur_cert,
                                "overlay_length": rem,
                                "nonzero_bytes": _NATIVE.count_nonzero(tail_pad),
                                "sha256": hashlib.sha256(tail_pad).hexdigest(),
                            },
                            aliases=["EFI_OVERLAY_DATA_PRESENT"],
                        )
                    else:
                        ctx.add_gap(
                            code="RESILIENCE_ASN1_MALFORMED_CERT",
                            summary=f"Truncated WIN_CERTIFICATE header in {file_path}",
                            evidence={"path": file_path, "sec_dir_off": sec_dir_off, "sec_dir_size": sec_dir_size},
                            aliases=["MALFORMED_PE_HEADER"],
                        )
                        all_certs_valid = False
                    break

                dw_length, w_revision, w_cert_type = struct.unpack_from("<IHH", data, cur_cert)
                if dw_length < 8 or dw_length > rem or w_cert_type != 0x0002 or w_revision not in (0x0100, 0x0200):
                    if cert_idx > 0:
                        # Hidden payload stuffed past the end of valid WIN_CERTIFICATE(s) inside DataDirectory[4]! (CVE-2013-3900 / BYP-02)
                        stuffed = data[cur_cert:cert_end]
                        nz_stuff = _NATIVE.count_nonzero(stuffed)
                        if nz_stuff > 0 or len(stuffed) > 8:
                            ctx.add_finding(
                                code="EFI_CERT_TABLE_STUFFING",
                                severity="CRITICAL",
                                category="pe32",
                                summary=(
                                    f"Authenticode certificate table stuffing ({len(stuffed)} bytes) "
                                    f"hidden beyond WIN_CERTIFICATE.dwLength in {file_path}"
                                ),
                                evidence={
                                    "path": file_path,
                                    "stuffing_offset": cur_cert,
                                    "stuffing_length": len(stuffed),
                                    "overlay_offset": cur_cert,
                                    "overlay_length": len(stuffed),
                                    "sec_dir_off": sec_dir_off,
                                    "sec_dir_size": sec_dir_size,
                                    "nonzero_bytes": nz_stuff,
                                    "entropy": round(_NATIVE.entropy(stuffed), 4),
                                    "sha256": hashlib.sha256(stuffed).hexdigest(),
                                    "preview": sanitize_text_preview(stuffed, 64),
                                },
                                aliases=["EFI_OVERLAY_DATA_PRESENT"],
                            )
                        break
                    ctx.add_gap(
                        code="RESILIENCE_ASN1_MALFORMED_CERT",
                        summary=f"Invalid WIN_CERTIFICATE header in {file_path}",
                        evidence={
                            "path": file_path,
                            "dwLength": dw_length,
                            "wRevision": f"0x{w_revision:04x}",
                            "wCertificateType": f"0x{w_cert_type:04x}",
                            "sec_dir_size": sec_dir_size,
                        },
                        aliases=["MALFORMED_PE_HEADER"],
                    )
                    all_certs_valid = False
                    break

                cert_der = data[cur_cert + 8 : cur_cert + dw_length]
                nodes, asn1_err = _parse_asn1_der_bounded(cert_der)
                if asn1_err is not None or nodes is None:
                    if cert_idx > 0:
                        stuffed = data[cur_cert:cert_end]
                        ctx.add_finding(
                            code="EFI_CERT_TABLE_STUFFING",
                            severity="CRITICAL",
                            category="pe32",
                            summary=f"Invalid secondary cert / stuffed payload ({len(stuffed)}B) in {file_path}: {asn1_err}",
                            evidence={
                                "path": file_path,
                                "stuffing_offset": cur_cert,
                                "stuffing_length": len(stuffed),
                                "overlay_offset": cur_cert,
                                "overlay_length": len(stuffed),
                                "asn1_error": asn1_err,
                                "nonzero_bytes": _NATIVE.count_nonzero(stuffed),
                                "entropy": round(_NATIVE.entropy(stuffed), 4),
                                "sha256": hashlib.sha256(stuffed).hexdigest(),
                            },
                            aliases=["EFI_OVERLAY_DATA_PRESENT"],
                        )
                        break
                    ctx.add_gap(
                        code="RESILIENCE_ASN1_MALFORMED_CERT",
                        summary=f"Malformed ASN.1 DER Authenticode payload in {file_path}: {asn1_err}",
                        evidence={"path": file_path, "asn1_error": asn1_err, "cert_len": len(cert_der)},
                        aliases=["MALFORMED_PE_HEADER"],
                    )
                    all_certs_valid = False
                    break

                # Verify embedded SpcIndirectDataContent PE Authenticode digest (first cert, when sections valid)
                if cert_idx == 0 and not oob_section:
                    extracted = _extract_authenticode_digest(cert_der, nodes)
                    if extracted is not None:
                        alg_name, embedded_digest = extracted
                        computed_digest = _compute_pe_authenticode_hash(
                            data, alg_name, checksum_off, cert_dd_off,
                            size_of_headers, sections, sec_dir_off, sec_dir_size,
                        )
                        if computed_digest != embedded_digest:
                            ctx.add_finding(
                                code="EFI_SIGNATURE_DIGEST_MISMATCH",
                                severity="CRITICAL",
                                category="pe32",
                                summary=f"Authenticode {alg_name} PE digest mismatch in {file_path}",
                                evidence={
                                    "path": file_path,
                                    "algorithm": alg_name,
                                    "embedded_digest": embedded_digest.hex(),
                                    "computed_digest": computed_digest.hex(),
                                },
                            )

                aligned_step = (dw_length + 7) & ~7
                pad_end = min(cur_cert + aligned_step, cert_end)
                if pad_end > cur_cert + dw_length:
                    pad_bytes = data[cur_cert + dw_length : pad_end]
                    if not _NATIVE.is_all_zero(pad_bytes):
                        ctx.add_finding(
                            code="EFI_CERT_TABLE_STUFFING",
                            severity="HIGH",
                            category="pe32",
                            summary=f"Non-zero alignment padding inside WIN_CERTIFICATE in {file_path}",
                            evidence={
                                "path": file_path,
                                "stuffing_offset": cur_cert + dw_length,
                                "stuffing_length": len(pad_bytes),
                                "overlay_offset": cur_cert + dw_length,
                                "overlay_length": len(pad_bytes),
                                "nonzero_bytes": _NATIVE.count_nonzero(pad_bytes),
                                "sha256": hashlib.sha256(pad_bytes).hexdigest(),
                            },
                            aliases=["EFI_OVERLAY_DATA_PRESENT"],
                        )
                cur_cert += aligned_step
                cert_idx += 1

            valid_cert_region = all_certs_valid and cert_idx > 0

    if oob_section:
        return

    # Check Trailing Overlays (accounting cleanly for Authenticode cert table at EOF!)
    if valid_cert_region or cert_region_bounds_ok:
        # 1. Check pre-certificate gap between max_raw_end and sec_dir_off
        if sec_dir_off > max_raw_end:
            gap_bytes = data[max_raw_end:sec_dir_off]
            nz_gap = _NATIVE.count_nonzero(gap_bytes)
            if nz_gap > 0 or len(gap_bytes) > 64:
                ctx.add_finding(
                    code="EFI_OVERLAY_DATA_PRESENT",
                    severity="HIGH",
                    category="pe32",
                    summary=f"Hidden pre-certificate overlay ({len(gap_bytes)} bytes) in {file_path}",
                    evidence={
                        "path": file_path,
                        "overlay_offset": max_raw_end,
                        "overlay_length": len(gap_bytes),
                        "nonzero_bytes": nz_gap,
                        "entropy": round(_NATIVE.entropy(gap_bytes), 4),
                        "sha256": hashlib.sha256(gap_bytes).hexdigest(),
                    },
                )
        # 2. Check post-certificate trailing overlay after sec_dir_off + sec_dir_size
        cert_end = sec_dir_off + sec_dir_size
        effective_end = max(max_raw_end, cert_end)
        if n > effective_end:
            tail = data[effective_end:n]
            nz_tail = _NATIVE.count_nonzero(tail)
            if nz_tail > 0 or len(tail) > 8:
                ctx.add_finding(
                    code="EFI_OVERLAY_DATA_PRESENT",
                    severity="HIGH",
                    category="pe32",
                    summary=f"Trailing overlay ({len(tail)} bytes) past Authenticode cert table in {file_path}",
                    evidence={
                        "path": file_path,
                        "overlay_offset": effective_end,
                        "overlay_length": len(tail),
                        "nonzero_bytes": nz_tail,
                        "entropy": round(_NATIVE.entropy(tail), 4),
                        "sha256": hashlib.sha256(tail).hexdigest(),
                    },
                )
    elif sec_dir_off == 0 and sec_dir_size == 0:
        # Unsigned: any non-zero/large trailing data past max_raw_end
        if n > max_raw_end:
            tail = data[max_raw_end:n]
            nz_tail = _NATIVE.count_nonzero(tail)
            if nz_tail > 0 or len(tail) > 64:
                ctx.add_finding(
                    code="EFI_OVERLAY_DATA_PRESENT",
                    severity="HIGH",
                    category="pe32",
                    summary=f"Trailing overlay ({len(tail)} bytes) past last PE section in {file_path}",
                    evidence={
                        "path": file_path,
                        "overlay_offset": max_raw_end,
                        "overlay_length": len(tail),
                        "nonzero_bytes": nz_tail,
                        "entropy": round(_NATIVE.entropy(tail), 4),
                        "sha256": hashlib.sha256(tail).hexdigest(),
                    },
                )


# =============================================================================
# GRUB2 & systemd-boot Semantic Config Auditor (H2)
# =============================================================================

_CMDLINE_DOWNGRADE_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("apparmor=0",           re.compile(r"(?:^|\s)apparmor=0(?:\s|$)")),
    ("selinux=0",            re.compile(r"(?:^|\s)selinux=0(?:\s|$)")),
    ("enforcing=0",          re.compile(r"(?:^|\s)enforcing=0(?:\s|$)")),
    ("nokaslr",              re.compile(r"(?:^|\s)nokaslr(?:\s|$)")),
    ("module.sig_enforce=0", re.compile(r"(?:^|\s)module\.sig_enforce=0(?:\s|$)")),
    ("lockdown=none",        re.compile(r"(?:^|\s)lockdown=none(?:\s|$)")),
    ("lsm_stripped",         re.compile(r"(?:^|\s)lsm=(?:none)?(?:\s|$)")),
    ("init_override",        re.compile(r"(?:^|\s)(?:rw\s+)?init=[^\s]+")),
    ("rdinit_override",      re.compile(r"(?:^|\s)rdinit=(?:/tmp/|/dev/shm/|/bin/sh|/bin/bash)")),
    ("single_user_mode",     re.compile(r"(?:^|\s)single(?:\s|$)")),
    ("systemd.debug-shell",  re.compile(r"(?:^|\s)systemd\.debug-shell=1(?:\s|$)")),
    ("emergency_or_rescue",  re.compile(r"(?:^|\s)systemd\.unit=(?:emergency|rescue)\.target(?:\s|$)")),
    ("audit=0",              re.compile(r"(?:^|\s)audit=0(?:\s|$)")),
]


def _check_cmdline_downgrades(cmdline: str) -> List[str]:
    hits: List[str] = []
    for label, pat in _CMDLINE_DOWNGRADE_PATTERNS:
        if pat.search(cmdline):
            hits.append(label)
    return hits


def _is_microcode_path(arg: str) -> bool:
    low = arg.lower()
    return any(p in low for p in MICROCODE_NAME_PATTERNS)


def _normalize_grub_cmdline(cmdline: str, grub_vars: Dict[str, str]) -> str:
    """
    Expand $var / ${var} references from tracked GRUB `set` statements (bounded 2 passes),
    strip quoting around tokens, and unescape single-char backslash escapes.
    """
    expanded = cmdline
    var_re = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
    for _ in range(2):
        def _sub(m: re.Match[str]) -> str:
            vname = m.group(1) or m.group(2) or ""
            return grub_vars.get(vname, m.group(0))
        nxt = var_re.sub(_sub, expanded)
        if nxt == expanded:
            break
        expanded = nxt

    # Unquote tokens and unescape backslash-escaped characters (e.g. "apparmor=0" or app\armor=0)
    out: List[str] = []
    in_squote = False
    in_dquote = False
    i = 0
    n = len(expanded)
    while i < n:
        ch = expanded[i]
        if ch == "\\" and not in_squote and i + 1 < n:
            out.append(expanded[i + 1])
            i += 2
            continue
        if ch == "'" and not in_dquote:
            in_squote = not in_squote
            i += 1
            continue
        if ch == '"' and not in_squote:
            in_dquote = not in_dquote
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _join_grub_logical_lines(text: str) -> List[Tuple[int, str]]:
    """Join trailing backslash-continued GRUB lines while preserving starting line numbers."""
    logical: List[Tuple[int, str]] = []
    buf_parts: List[str] = []
    start_lineno = 1
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped_r = raw_line.rstrip()
        if not buf_parts:
            start_lineno = lineno
        if stripped_r.endswith("\\") and not stripped_r.lstrip().startswith("#"):
            buf_parts.append(stripped_r[:-1])
        else:
            buf_parts.append(raw_line)
            logical.append((start_lineno, " ".join(p.strip() for p in buf_parts if p.strip())))
            buf_parts = []
    if buf_parts:
        logical.append((start_lineno, " ".join(p.strip() for p in buf_parts if p.strip())))
    return logical


def _strip_grub_inline_comment(line: str) -> str:
    """Strip unquoted `# ...` comment from a GRUB line."""
    in_sq = False
    in_dq = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and not in_sq and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "#" and not in_sq and not in_dq:
            if i == 0 or line[i - 1].isspace():
                return line[:i].strip()
        i += 1
    return line.strip()


def audit_grub_cfg(ctx: ScanContext, data: bytes, file_path: str) -> None:
    ctx.stats["configs_inspected"] += 1
    text = data[:MAX_CONFIG_READ_BYTES].decode("utf-8", errors="replace")
    grub_vars: Dict[str, str] = {}
    assign_re = re.compile(r"^(?:set\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")

    for lineno, joined_line in _join_grub_logical_lines(text):
        line = _strip_grub_inline_comment(joined_line)
        if not line or line.startswith("#"):
            continue

        # Track GRUB variable assignments (`set var=...` or `var=...`) for indirection defense (BYP-02)
        m_set = assign_re.match(line)
        if m_set and (line.startswith("set ") or "=" in line.split(None, 1)[0]):
            vname = m_set.group(1)
            raw_val = m_set.group(2).strip()
            norm_val = _normalize_grub_cmdline(raw_val, grub_vars)
            grub_vars[vname] = norm_val
            continue

        tokens = line.split()
        if not tokens:
            continue
        cmd = tokens[0].lower()

        if cmd in ("linux", "linuxefi", "linux16", "multiboot", "multiboot2"):
            raw_cmdline = " ".join(tokens[2:]) if len(tokens) > 2 else ""
            cmdline = _normalize_grub_cmdline(raw_cmdline, grub_vars)
            hits = _check_cmdline_downgrades(cmdline)
            if hits:
                ctx.add_finding(
                    code="BOOT_CMDLINE_SECURITY_DOWNGRADE",
                    severity="CRITICAL",
                    category="bootloader_config",
                    summary=f"Kernel cmdline security downgrade ({', '.join(hits)}) in {file_path}:{lineno}",
                    evidence={
                        "path": file_path,
                        "line_number": lineno,
                        "downgrades": hits,
                        "kernel": tokens[1] if len(tokens) > 1 else "",
                        "cmdline": sanitize_text_preview(cmdline.encode("utf-8", "replace"), 256),
                    },
                )
        elif cmd in ("initrd", "initrdefi", "initrd16"):
            args = tokens[1:]
            non_ucode = [a for a in args if not _is_microcode_path(a)]
            if len(non_ucode) > 1:
                ctx.add_finding(
                    code="BOOT_GRUB_EXTRA_INITRD",
                    severity="HIGH",
                    category="bootloader_config",
                    summary=f"Unexpected extra initrd arguments in {file_path}:{lineno}",
                    evidence={
                        "path": file_path,
                        "line_number": lineno,
                        "initrd_args": args,
                    },
                )
        elif cmd == "insmod" and len(tokens) >= 2:
            mod = tokens[1].strip("\"'").lower()
            if mod.endswith(".mod"):
                mod_base = mod[:-4]
            else:
                mod_base = mod
            if "/" in mod or mod_base not in STANDARD_GRUB_MODULES:
                ctx.add_finding(
                    code="BOOT_GRUB_UNEXPECTED_MODULE_OR_CHAINLOAD",
                    severity="HIGH",
                    category="bootloader_config",
                    summary=f"Unexpected GRUB insmod '{tokens[1]}' in {file_path}:{lineno}",
                    evidence={"path": file_path, "line_number": lineno, "directive": "insmod", "target": tokens[1]},
                )
        elif cmd == "chainloader" and len(tokens) >= 2:
            target = tokens[1].strip("\"'")
            low = target.lower()
            benign_chain = (
                low.endswith("/bootmgfw.efi")
                or low.endswith("/shimx64.efi")
                or low.endswith("/grubx64.efi")
                or low.endswith("/systemd-bootx64.efi")
                or low == "+1"
            )
            if not benign_chain:
                ctx.add_finding(
                    code="BOOT_GRUB_UNEXPECTED_MODULE_OR_CHAINLOAD",
                    severity="HIGH",
                    category="bootloader_config",
                    summary=f"Unexpected GRUB chainloader target '{target}' in {file_path}:{lineno}",
                    evidence={"path": file_path, "line_number": lineno, "directive": "chainloader", "target": target},
                )


def audit_grubenv(ctx: ScanContext, data: bytes, file_path: str) -> None:
    ctx.stats["configs_inspected"] += 1
    text = data[:4096].decode("utf-8", errors="replace")
    lines = text.splitlines()
    if not lines or not lines[0].startswith("# GRUB Environment Block"):
        ctx.add_finding(
            code="BOOT_GRUBENV_REDIRECT",
            severity="MEDIUM",
            category="bootloader_config",
            summary=f"Malformed or non-standard GRUB environment block header in {file_path}",
            evidence={"path": file_path, "size": len(data)},
        )
        return

    standard_keys = {
        "saved_entry", "next_entry", "recordfail", "kernelopts",
        "boot_success", "boot_indeterminate", "menu_auto_hide", "boot_once",
    }
    suspicious_entry_re = re.compile(r"(rogue|hidden|debug|shell|single|custom_boot|recovery)", re.I)

    for line in lines[1:]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = val.strip()

        if key in ("kernelopts", "extra_args", "linux_args"):
            hits = _check_cmdline_downgrades(val)
            if hits:
                ctx.add_finding(
                    code="BOOT_CMDLINE_SECURITY_DOWNGRADE",
                    severity="CRITICAL",
                    category="bootloader_config",
                    summary=f"GRUB environment '{key}' injects security downgrade ({', '.join(hits)}) in {file_path}",
                    evidence={"path": file_path, "key": key, "value": val, "downgrades": hits},
                    aliases=["BOOT_GRUBENV_REDIRECT"],
                )
        if key in ("saved_entry", "next_entry", "boot_once"):
            if suspicious_entry_re.search(val) or _check_cmdline_downgrades(val):
                ctx.add_finding(
                    code="BOOT_GRUBENV_REDIRECT",
                    severity="HIGH",
                    category="bootloader_config",
                    summary=f"Suspicious grubenv override {key}={val} in {file_path}",
                    evidence={"path": file_path, "key": key, "value": val},
                )
        elif key not in standard_keys:
            ctx.add_finding(
                code="BOOT_GRUBENV_REDIRECT",
                severity="MEDIUM",
                category="bootloader_config",
                summary=f"Non-standard grubenv variable '{key}' in {file_path}",
                evidence={"path": file_path, "key": key, "value": val},
            )


def audit_sdboot_loader_conf(ctx: ScanContext, data: bytes, file_path: str) -> None:
    ctx.stats["configs_inspected"] += 1
    text = data[:MAX_CONFIG_READ_BYTES].decode("utf-8", errors="replace")
    suspicious_default_re = re.compile(r"(rogue|hidden|debug|shell|single|recovery)", re.I)
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        key, val = parts[0].lower(), parts[1].strip()
        if key == "editor" and val.lower() in ("yes", "1", "true", "on"):
            ctx.add_finding(
                code="BOOT_SDBOOT_CONFIG_TAMPERED",
                severity="HIGH",
                category="bootloader_config",
                summary=f"systemd-boot editor enabled ('editor {val}') in {file_path}:{lineno}",
                evidence={"path": file_path, "line_number": lineno, "key": key, "value": val},
            )
        elif key == "default" and suspicious_default_re.search(val):
            ctx.add_finding(
                code="BOOT_SDBOOT_CONFIG_TAMPERED",
                severity="HIGH",
                category="bootloader_config",
                summary=f"Suspicious systemd-boot default entry '{val}' in {file_path}:{lineno}",
                evidence={"path": file_path, "line_number": lineno, "key": key, "value": val},
            )


def audit_sdboot_entry_conf(ctx: ScanContext, data: bytes, file_path: str) -> None:
    ctx.stats["configs_inspected"] += 1
    text = data[:MAX_CONFIG_READ_BYTES].decode("utf-8", errors="replace")
    initrds: List[str] = []
    suspicious_path_re = re.compile(r"(\.\.|/tmp/|/dev/shm/|/var/tmp/)", re.I)

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        key, val = parts[0].lower(), parts[1].strip()
        if key == "options":
            hits = _check_cmdline_downgrades(val)
            if hits:
                ctx.add_finding(
                    code="BOOT_CMDLINE_SECURITY_DOWNGRADE",
                    severity="CRITICAL",
                    category="bootloader_config",
                    summary=f"systemd-boot entry options downgrade ({', '.join(hits)}) in {file_path}:{lineno}",
                    evidence={"path": file_path, "line_number": lineno, "downgrades": hits, "options": val},
                    aliases=["BOOT_SDBOOT_ROGUE_ENTRY"],
                )
        elif key == "initrd":
            initrds.append(val)
            if suspicious_path_re.search(val):
                ctx.add_finding(
                    code="BOOT_SDBOOT_ROGUE_ENTRY",
                    severity="HIGH",
                    category="bootloader_config",
                    summary=f"Suspicious initrd path '{val}' in systemd-boot entry {file_path}:{lineno}",
                    evidence={"path": file_path, "line_number": lineno, "key": key, "value": val},
                )
        elif key in ("linux", "efi"):
            if suspicious_path_re.search(val):
                ctx.add_finding(
                    code="BOOT_SDBOOT_ROGUE_ENTRY",
                    severity="HIGH",
                    category="bootloader_config",
                    summary=f"Suspicious {key} path '{val}' in systemd-boot entry {file_path}:{lineno}",
                    evidence={"path": file_path, "line_number": lineno, "key": key, "value": val},
                )

    non_ucode_initrds = [x for x in initrds if not _is_microcode_path(x)]
    if len(non_ucode_initrds) > 1:
        ctx.add_finding(
            code="BOOT_SDBOOT_ROGUE_ENTRY",
            severity="HIGH",
            category="bootloader_config",
            summary=f"Multiple non-microcode initrd directives in {file_path}",
            evidence={"path": file_path, "initrds": initrds},
        )


def dispatch_boot_artifact(ctx: ScanContext, file_path: str, data: bytes) -> None:
    """Route extracted ESP / /boot artifacts to PE32+ or bootloader config auditors."""
    if is_random_seed_path(file_path):
        return
    norm = file_path.replace("\\", "/").lower()
    base = norm.rsplit("/", 1)[-1]

    if base.endswith(".efi"):
        analyze_pe32_efi(ctx, data, file_path)
    elif base == "grub.cfg":
        audit_grub_cfg(ctx, data, file_path)
    elif base == "grubenv":
        audit_grubenv(ctx, data, file_path)
    elif norm.endswith("/loader/loader.conf") or norm == "loader/loader.conf":
        audit_sdboot_loader_conf(ctx, data, file_path)
    elif ("/loader/entries/" in norm or norm.startswith("loader/entries/")) and base.endswith(".conf"):
        audit_sdboot_entry_conf(ctx, data, file_path)


# =============================================================================
# Boot-Chain & Partition Layer: MBR, GPT, Gaps (H2)
# =============================================================================

def _scan_raw_gap(
    ctx: ScanContext,
    reader: RawImageReader,
    lba_start: int,
    lba_end: int,
    sector_size: int,
    code: str,
    label: str,
) -> None:
    """Scan [lba_start, lba_end] inclusive for non-zero hidden payloads."""
    if lba_end < lba_start:
        return
    byte_start = lba_start * sector_size
    total_bytes = (lba_end - lba_start + 1) * sector_size
    scan_bytes = min(total_bytes, MAX_GAP_SCAN_BYTES)
    if byte_start >= reader.size:
        return
    scan_bytes = min(scan_bytes, reader.size - byte_start)
    if scan_bytes <= 0:
        return

    chunk_size = 1024 * 1024
    rel = 0
    while rel < scan_bytes:
        to_read = min(chunk_size, scan_bytes - rel)
        buf = reader.pread(byte_start + rel, to_read)
        if not buf:
            break
        if not _NATIVE.is_all_zero(buf):
            runs, _total_nz = _NATIVE.find_nonzero_runs(buf, block_size=sector_size, merge_gap_blocks=1, max_runs=32)
            for r in runs:
                abs_off = byte_start + rel + r["offset"]
                r_lba_start = abs_off // sector_size
                r_lba_end = (abs_off + r["length"] - 1) // sector_size
                run_bytes = buf[r["offset"] : r["offset"] + r["length"]]
                flags_list = decode_flags_list(r["flags"])
                aliases = ["BOOT_GAP_NONZERO"]
                if r["entropy"] > 7.0:
                    aliases.append("ENTROPY_HIGH_UNALLOCATED")
                ctx.add_finding(
                    code=code,
                    severity="CRITICAL" if code == "BOOT_POST_GPT_GAP_NONZERO" else "HIGH",
                    category="boot_chain",
                    summary=(
                        f"Non-zero hidden payload in {label} "
                        f"(LBA {r_lba_start}..{r_lba_end}, {r['length']} bytes, H={r['entropy']})"
                    ),
                    evidence={
                        "gap_label": label,
                        "lba_start": r_lba_start,
                        "lba_end": r_lba_end,
                        "byte_offset": abs_off,
                        "byte_count": r["length"],
                        "nonzero_bytes": r["nonzero_count"],
                        "entropy": r["entropy"],
                        "crc32": f"0x{r['crc32']:08x}",
                        "sha256": hashlib.sha256(run_bytes).hexdigest(),
                        "magic_flags": flags_list,
                        "preview": sanitize_text_preview(run_bytes, 64),
                    },
                    aliases=aliases,
                )
        rel += len(buf)


def _parse_gpt_header(raw_sec: bytes) -> Optional[Dict[str, Any]]:
    if len(raw_sec) < 92 or raw_sec[0:8] != b"EFI PART":
        return None
    (
        rev, hdr_size, hdr_crc, reserved,
        my_lba, alt_lba, first_usable, last_usable,
    ) = struct.unpack_from("<IIIIQQQQ", raw_sec, 8)
    disk_guid = decode_gpt_guid(raw_sec[56:72])
    part_entry_lba, num_entries, entry_size, entries_crc = struct.unpack_from("<QIII", raw_sec, 72)

    crc_valid = False
    computed_crc = 0
    if 92 <= hdr_size <= len(raw_sec):
        hdr_copy = bytearray(raw_sec[:hdr_size])
        hdr_copy[16:20] = b"\x00\x00\x00\x00"
        computed_crc = _NATIVE.crc32(bytes(hdr_copy))
        crc_valid = (computed_crc == hdr_crc)

    return {
        "revision": rev,
        "header_size": hdr_size,
        "header_crc32": hdr_crc,
        "computed_header_crc32": computed_crc,
        "header_crc_valid": crc_valid,
        "reserved": reserved,
        "my_lba": my_lba,
        "alternate_lba": alt_lba,
        "first_usable_lba": first_usable,
        "last_usable_lba": last_usable,
        "disk_guid": disk_guid,
        "partition_entry_lba": part_entry_lba,
        "num_partition_entries": num_entries,
        "sizeof_partition_entry": entry_size,
        "entries_crc32": entries_crc,
    }


def _scan_gpt_disk(ctx: ScanContext, reader: RawImageReader, sector_size: int = SECTOR_SIZE_DEFAULT) -> None:
    ctx.image_type = "gpt_disk"
    mbr = reader.pread(0, sector_size)
    if len(mbr) < 512:
        ctx.add_gap(
            code="RESILIENCE_TRUNCATED_IMAGE",
            summary="Truncated LBA 0 MBR sector on GPT disk",
            evidence={"size": reader.size},
        )
        return

    # 1. Inspect LBA 0 Protective MBR bootstrap code [0..439]
    is_protective = False
    for i in range(4):
        ptype = mbr[446 + i * 16 + 4]
        if ptype == 0xEE:
            is_protective = True
            break

    bootcode = mbr[0:440]
    bc_info = _NATIVE.inspect_bootcode(bootcode)
    if is_protective and bc_info["nonzero"] > 0:
        # Clean GPT protective MBR has zeroed bootstrap bytes [0..439]
        ctx.add_finding(
            code="BOOT_MBR_CODE_MODIFIED",
            severity="CRITICAL" if (bc_info["flags"] & (RAWSCAN_FLAG_NOP_SLED | RAWSCAN_FLAG_HIGH_ENTROPY | RAWSCAN_FLAG_X86_BOOT_OP)) else "HIGH",
            category="boot_chain",
            summary=(
                f"Unexpected non-zero bootstrap code in GPT Protective MBR LBA 0 "
                f"({bc_info['nonzero']} bytes, H={bc_info['entropy']})"
            ),
            evidence={
                "lba": 0,
                "protective_mbr": True,
                "nonzero_bytes": bc_info["nonzero"],
                "entropy": bc_info["entropy"],
                "max_nop_run": bc_info["max_nop_run"],
                "flags": decode_flags_list(bc_info["flags"]),
                "sha256": hashlib.sha256(bootcode).hexdigest(),
                "preview": sanitize_text_preview(bootcode, 64),
            },
        )

    # 2. Parse & validate Primary GPT Header (LBA 1)
    pri_sec = reader.pread(sector_size, sector_size)
    pri = _parse_gpt_header(pri_sec)
    if pri is None:
        ctx.add_gap(
            code="BOOT_GPT_HEADER_INVALID",
            summary="Primary GPT header at LBA 1 missing or invalid signature",
            evidence={"lba": 1},
        )
        return

    if not pri["header_crc_valid"]:
        ctx.add_finding(
            code="BOOT_GPT_HEADER_CRC_INVALID",
            severity="CRITICAL",
            category="boot_chain",
            summary="Primary GPT header CRC32 mismatch",
            evidence={
                "lba": 1,
                "stored_crc32": f"0x{pri['header_crc32']:08x}",
                "computed_crc32": f"0x{pri['computed_header_crc32']:08x}",
            },
        )

    # Check Primary GPT header trailing reserved bytes [header_size..sector_size) (UEFI §5.3.2 must be zero; BYP-01)
    if 92 <= pri["header_size"] < len(pri_sec):
        pri_res = pri_sec[pri["header_size"] :]
        pri_res_nz = _NATIVE.count_nonzero(pri_res)
        if pri_res_nz > 0:
            ctx.add_finding(
                code="BOOT_GPT_HEADER_RESERVED_NONZERO",
                severity="HIGH",
                category="boot_chain",
                summary=f"Non-zero payload ({pri_res_nz} bytes) hidden in Primary GPT header reserved bytes (LBA 1)",
                evidence={
                    "lba": 1,
                    "header_size": pri["header_size"],
                    "byte_offset": sector_size + pri["header_size"],
                    "nonzero_bytes": pri_res_nz,
                    "entropy": round(_NATIVE.entropy(pri_res), 4),
                    "sha256": hashlib.sha256(pri_res).hexdigest(),
                    "preview": sanitize_text_preview(pri_res.lstrip(b"\x00"), 64),
                },
            )

    num_entries = pri["num_partition_entries"]
    entry_size = pri["sizeof_partition_entry"]
    if num_entries == 0 or num_entries > MAX_GPT_ENTRIES or entry_size < 128 or entry_size > 4096 or (entry_size % 8 != 0):
        ctx.add_gap(
            code="BOOT_GPT_HEADER_INVALID",
            summary="Out-of-bounds GPT partition entry table geometry",
            evidence={"num_entries": num_entries, "entry_size": entry_size},
        )
        return

    entries_bytes_len = num_entries * entry_size
    pri_entries_off = pri["partition_entry_lba"] * sector_size
    pri_entries_raw = reader.pread(pri_entries_off, entries_bytes_len)
    if len(pri_entries_raw) < entries_bytes_len:
        ctx.add_gap(
            code="RESILIENCE_TRUNCATED_IMAGE",
            summary="Primary GPT partition entry array truncated",
            evidence={"expected": entries_bytes_len, "actual": len(pri_entries_raw)},
        )
        return

    computed_entries_crc = _NATIVE.crc32(pri_entries_raw)
    if computed_entries_crc != pri["entries_crc32"]:
        ctx.add_finding(
            code="BOOT_GPT_ENTRIES_CRC_INVALID",
            severity="CRITICAL",
            category="boot_chain",
            summary="Primary GPT partition entries array CRC32 mismatch",
            evidence={
                "stored_crc32": f"0x{pri['entries_crc32']:08x}",
                "computed_crc32": f"0x{computed_entries_crc:08x}",
            },
        )

    # 3. Parse & Cross-Check Backup GPT Header + Entries
    total_lbas = reader.size // sector_size
    bak_lba = pri["alternate_lba"]
    if bak_lba == 0 or bak_lba >= total_lbas:
        bak_lba = total_lbas - 1

    bak_sec = reader.pread(bak_lba * sector_size, sector_size)
    bak = _parse_gpt_header(bak_sec)
    if bak is None:
        ctx.add_finding(
            code="BOOT_GPT_BACKUP_MISMATCH",
            severity="HIGH",
            category="boot_chain",
            summary=f"Backup GPT header missing or corrupt at LBA {bak_lba}",
            evidence={"expected_backup_lba": bak_lba, "total_lbas": total_lbas},
        )
    else:
        mismatches: List[str] = []
        if not bak["header_crc_valid"]:
            mismatches.append("backup_header_crc_invalid")
        if bak["my_lba"] != pri["alternate_lba"]:
            mismatches.append("my_lba_mismatch")
        if bak["alternate_lba"] != pri["my_lba"]:
            mismatches.append("alternate_lba_mismatch")
        if bak["disk_guid"] != pri["disk_guid"]:
            mismatches.append("disk_guid_mismatch")
        if bak["first_usable_lba"] != pri["first_usable_lba"]:
            mismatches.append("first_usable_lba_mismatch")
        if bak["last_usable_lba"] != pri["last_usable_lba"]:
            mismatches.append("last_usable_lba_mismatch")
        if bak["num_partition_entries"] != pri["num_partition_entries"]:
            mismatches.append("num_entries_mismatch")
        if bak["sizeof_partition_entry"] != pri["sizeof_partition_entry"]:
            mismatches.append("entry_size_mismatch")
        if bak["entries_crc32"] != pri["entries_crc32"]:
            mismatches.append("entries_crc32_mismatch")

        bak_entries_off = bak["partition_entry_lba"] * sector_size
        bak_entries_raw = reader.pread(bak_entries_off, entries_bytes_len)
        if len(bak_entries_raw) != entries_bytes_len:
            mismatches.append("backup_entries_truncated")
        else:
            if _NATIVE.crc32(bak_entries_raw) != bak["entries_crc32"]:
                mismatches.append("backup_entries_crc_invalid")
            diff_cnt, first_diff = _NATIVE.mem_diff_count(pri_entries_raw, bak_entries_raw)
            if diff_cnt > 0:
                mismatches.append(f"entries_byte_diff:{diff_cnt}@0x{first_diff:x}")

        if mismatches:
            ctx.add_finding(
                code="BOOT_GPT_BACKUP_MISMATCH",
                severity="HIGH",
                category="boot_chain",
                summary=f"Primary vs Backup GPT mismatch ({', '.join(mismatches)})",
                evidence={
                    "primary_lba": pri["my_lba"],
                    "backup_lba": bak_lba,
                    "mismatches": mismatches,
                },
            )

        # Check Backup GPT header trailing reserved bytes [header_size..sector_size)
        if 92 <= bak["header_size"] < len(bak_sec):
            bak_res = bak_sec[bak["header_size"] :]
            bak_res_nz = _NATIVE.count_nonzero(bak_res)
            if bak_res_nz > 0:
                ctx.add_finding(
                    code="BOOT_GPT_HEADER_RESERVED_NONZERO",
                    severity="HIGH",
                    category="boot_chain",
                    summary=f"Non-zero payload ({bak_res_nz} bytes) hidden in Backup GPT header reserved bytes (LBA {bak_lba})",
                    evidence={
                        "lba": bak_lba,
                        "header_size": bak["header_size"],
                        "byte_offset": bak_lba * sector_size + bak["header_size"],
                        "nonzero_bytes": bak_res_nz,
                        "entropy": round(_NATIVE.entropy(bak_res), 4),
                        "sha256": hashlib.sha256(bak_res).hexdigest(),
                        "preview": sanitize_text_preview(bak_res.lstrip(b"\x00"), 64),
                    },
                )

    # 4. Parse Partition Entries & Scan Unused Slots for Non-Zero Dirt
    active_parts: List[Dict[str, Any]] = []
    dirty_slots: List[int] = []
    dirty_nonzero_total = 0
    dirty_hasher = hashlib.sha256()

    for idx in range(num_entries):
        off = idx * entry_size
        ent = pri_entries_raw[off : off + entry_size]
        type_guid_raw = ent[0:16]
        if _NATIVE.is_all_zero(type_guid_raw):
            # Unused GPT entry slot: entire slot must be zero
            nz = _NATIVE.count_nonzero(ent)
            if nz > 0:
                dirty_slots.append(idx)
                dirty_nonzero_total += nz
                dirty_hasher.update(ent)
            continue

        type_guid = decode_gpt_guid(type_guid_raw)
        unique_guid = decode_gpt_guid(ent[16:32])
        start_lba, end_lba, attrs = struct.unpack_from("<QQQ", ent, 32)
        raw_part_name = ent[56:128]
        try:
            pname = raw_part_name.decode("utf-16le", errors="replace").split("\x00", 1)[0]
        except Exception:
            pname = ""
        pname_safe = sanitize_bytes_name(pname.encode("utf-8", "replace"))["text"]

        if start_lba == 0 or end_lba < start_lba or (end_lba + 1) * sector_size > reader.size:
            ctx.add_gap(
                code="BOOT_GPT_PARTITION_OOB",
                summary=f"GPT partition {idx + 1} LBA range ({start_lba}..{end_lba}) out of disk bounds",
                evidence={"slot": idx, "start_lba": start_lba, "end_lba": end_lba, "total_lbas": total_lbas},
            )
            continue

        pinfo = {
            "index": idx + 1,
            "name": pname_safe,
            "type_guid": type_guid,
            "unique_guid": unique_guid,
            "start_lba": start_lba,
            "end_lba": end_lba,
            "size_bytes": (end_lba - start_lba + 1) * sector_size,
            "attributes": f"0x{attrs:016x}",
            "detected_fs": "unknown",
        }
        active_parts.append(pinfo)

    if dirty_slots:
        ctx.add_finding(
            code="BOOT_GPT_UNUSED_ENTRY_DIRTY",
            severity="HIGH",
            category="boot_chain",
            summary=f"Non-zero data hidden in {len(dirty_slots)} unused GPT partition entry slot(s)",
            evidence={
                "dirty_slot_indices": dirty_slots[:32],
                "dirty_slot_count": len(dirty_slots),
                "total_nonzero_bytes": dirty_nonzero_total,
                "sha256": dirty_hasher.hexdigest(),
            },
        )

    active_parts.sort(key=lambda p: p["start_lba"])

    # Check overlapping partitions
    for i in range(len(active_parts) - 1):
        if active_parts[i]["end_lba"] >= active_parts[i + 1]["start_lba"]:
            ctx.add_finding(
                code="BOOT_GPT_PARTITION_OVERLAP",
                severity="CRITICAL",
                category="boot_chain",
                summary=f"Overlapping GPT partitions {active_parts[i]['index']} and {active_parts[i + 1]['index']}",
                evidence={"part_a": active_parts[i], "part_b": active_parts[i + 1]},
            )

    # 5. Post-GPT Gap (LBA 34 .. first_partition_start - 1) & Inter-Partition Gaps
    # Always scan unpartitioned post-GPT gap even if a BIOS Boot partition exists elsewhere (BYP-01):
    # GRUB core.img resides *inside* a BIOS Boot partition, never in unpartitioned space before it!
    gpt_entries_sectors = (entries_bytes_len + sector_size - 1) // sector_size
    gpt_entries_end_lba = pri["partition_entry_lba"] + gpt_entries_sectors - 1

    if active_parts:
        first_start = active_parts[0]["start_lba"]
        if first_start > gpt_entries_end_lba + 1:
            _scan_raw_gap(
                ctx, reader,
                gpt_entries_end_lba + 1, first_start - 1,
                sector_size,
                code="BOOT_POST_GPT_GAP_NONZERO",
                label="post_gpt_gap",
            )

        for i in range(len(active_parts) - 1):
            gap_s = active_parts[i]["end_lba"] + 1
            gap_e = active_parts[i + 1]["start_lba"] - 1
            if gap_e >= gap_s:
                _scan_raw_gap(
                    ctx, reader, gap_s, gap_e, sector_size,
                    code="BOOT_INTER_PARTITION_GAP_NONZERO",
                    label=f"inter_partition_gap_{active_parts[i]['index']}_{active_parts[i + 1]['index']}",
                )

        # Trailing gap before backup GPT entry array
        bak_entries_start = bak["partition_entry_lba"] if bak else max(0, total_lbas - 1 - gpt_entries_sectors)
        last_end = active_parts[-1]["end_lba"]
        if bak_entries_start > last_end + 1:
            _scan_raw_gap(
                ctx, reader, last_end + 1, bak_entries_start - 1, sector_size,
                code="BOOT_INTER_PARTITION_GAP_NONZERO",
                label="post_last_partition_gap",
            )

    # 6. Inspect Each Partition's Filesystem
    for pinfo in active_parts:
        pslice = PartitionSlice(
            reader,
            pinfo["start_lba"] * sector_size,
            pinfo["size_bytes"],
            name=f"gpt_p{pinfo['index']}",
        )
        fs_kind = _detect_partition_fs(pslice)
        pinfo["detected_fs"] = fs_kind
        ctx.partitions.append(pinfo)
        if fs_kind == "fat32":
            scan_fat32_partition(ctx, pslice, partition_label=pslice.name)
        elif fs_kind == "ext4":
            scan_ext4_partition(ctx, pslice, partition_label=pslice.name)


def _scan_mbr_disk(ctx: ScanContext, reader: RawImageReader, sector_size: int = SECTOR_SIZE_DEFAULT) -> None:
    ctx.image_type = "mbr_disk"
    mbr = reader.pread(0, sector_size)
    if len(mbr) < 512:
        ctx.add_gap(
            code="RESILIENCE_TRUNCATED_IMAGE",
            summary="Truncated MBR disk image",
            evidence={"size": reader.size},
        )
        return

    # On legacy MBR disk, only flag suspicious NOP/HLT sleds in bootcode
    bootcode = mbr[0:440]
    bc_info = _NATIVE.inspect_bootcode(bootcode)
    if bc_info["max_nop_run"] >= 16 or (bc_info["flags"] & RAWSCAN_FLAG_HLT_SLED):
        ctx.add_finding(
            code="BOOT_MBR_CODE_MODIFIED",
            severity="HIGH",
            category="boot_chain",
            summary=f"Suspicious NOP/HLT sled in legacy MBR LBA 0 (max_nop={bc_info['max_nop_run']})",
            evidence={
                "lba": 0,
                "protective_mbr": False,
                "nonzero_bytes": bc_info["nonzero"],
                "entropy": bc_info["entropy"],
                "max_nop_run": bc_info["max_nop_run"],
                "sha256": hashlib.sha256(bootcode).hexdigest(),
            },
        )

    total_lbas = reader.size // sector_size
    parts: List[Dict[str, Any]] = []
    for idx in range(4):
        ent = mbr[446 + idx * 16 : 446 + (idx + 1) * 16]
        ptype = ent[4]
        if ptype == 0:
            continue
        start_lba, num_secs = struct.unpack_from("<II", ent, 8)
        if start_lba == 0 or num_secs == 0 or start_lba + num_secs > total_lbas:
            ctx.add_gap(
                code="BOOT_MBR_PARTITION_OOB",
                summary=f"MBR partition {idx + 1} out of disk bounds",
                evidence={"slot": idx + 1, "start_lba": start_lba, "num_sectors": num_secs},
            )
            continue
        parts.append({
            "index": idx + 1,
            "mbr_type": f"0x{ptype:02x}",
            "start_lba": start_lba,
            "end_lba": start_lba + num_secs - 1,
            "size_bytes": num_secs * sector_size,
            "detected_fs": "unknown",
        })

    parts.sort(key=lambda p: p["start_lba"])
    for i in range(len(parts) - 1):
        gap_s = parts[i]["end_lba"] + 1
        gap_e = parts[i + 1]["start_lba"] - 1
        if gap_e >= gap_s:
            _scan_raw_gap(
                ctx, reader, gap_s, gap_e, sector_size,
                code="BOOT_INTER_PARTITION_GAP_NONZERO",
                label=f"mbr_inter_gap_{parts[i]['index']}_{parts[i + 1]['index']}",
            )

    for pinfo in parts:
        pslice = PartitionSlice(
            reader,
            pinfo["start_lba"] * sector_size,
            pinfo["size_bytes"],
            name=f"mbr_p{pinfo['index']}",
        )
        fs_kind = _detect_partition_fs(pslice)
        pinfo["detected_fs"] = fs_kind
        ctx.partitions.append(pinfo)
        if fs_kind == "fat32":
            scan_fat32_partition(ctx, pslice, partition_label=pslice.name)
        elif fs_kind == "ext4":
            scan_ext4_partition(ctx, pslice, partition_label=pslice.name)


# =============================================================================
# Pure-Userspace Cycle-Proof FAT32 Forensic Parser (H3 & H4)
# =============================================================================

def _inspect_fat32_vbr_bootcode(ctx: ScanContext, vbr: bytes, partition_label: str) -> None:
    """Detect tampered FAT32 VBR boot code [0x5A..0x1FD] with 0% FPR on standard mkfs.fat."""
    if len(vbr) < 512:
        return
    oem = vbr[3:11]
    boot = vbr[0x5A:0x1FE]
    if _NATIVE.is_all_zero(boot):
        return

    bc_info = _NATIVE.inspect_bootcode(boot)

    # Check standard mkfs.fat / dosfstools stub
    if boot.startswith(MKFS_FAT_VBR_PREFIX) and b"This is not a bootable disk" in boot[:140]:
        # Standard stub ends within first 140 bytes; trailing bytes must be zero
        trailing_nz = _NATIVE.count_nonzero(boot[140:])
        if trailing_nz == 0 and bc_info["max_nop_run"] < 8:
            return
        # Trailing payload injected after mkfs.fat stub!
        ctx.add_finding(
            code="BOOT_VBR_CODE_MODIFIED",
            severity="HIGH",
            category="boot_chain",
            summary=f"Unexpected payload appended to FAT32 VBR boot code on {partition_label}",
            evidence={
                "partition": partition_label,
                "trailing_nonzero_bytes": trailing_nz,
                "sha256": hashlib.sha256(boot).hexdigest(),
            },
        )
        return

    # Standard benign Windows/MSDOS/GRUB VBR strings (unless NOP sled / high-entropy tamper)
    benign_markers = (
        b"Invalid system disk", b"Remove disks or other media",
        b"BOOTMGR", b"NTLDR", b"Non-System disk", b"GRUB ",
    )
    if any(m in boot for m in benign_markers) and bc_info["max_nop_run"] < 8 and not (bc_info["flags"] & RAWSCAN_FLAG_HLT_SLED):
        return

    # Suspicious / modified VBR bootcode (NOP sled, HLT sled, high entropy, or non-standard mkfs.fat VBR)
    is_mkfs_oem = oem.startswith(b"mkfs.fat") or oem.startswith(b"MSDOS")
    if (
        bc_info["max_nop_run"] >= 8
        or (bc_info["flags"] & (RAWSCAN_FLAG_HLT_SLED | RAWSCAN_FLAG_ELF_MAGIC))
        or bc_info["entropy"] > 5.8
        or (is_mkfs_oem and bc_info["nonzero"] > 0)
    ):
        ctx.add_finding(
            code="BOOT_VBR_CODE_MODIFIED",
            severity="HIGH",
            category="boot_chain",
            summary=f"Modified or suspicious FAT32 VBR boot code on {partition_label} (H={bc_info['entropy']})",
            evidence={
                "partition": partition_label,
                "oem": sanitize_text_preview(oem, 16),
                "nonzero_bytes": bc_info["nonzero"],
                "entropy": bc_info["entropy"],
                "max_nop_run": bc_info["max_nop_run"],
                "flags": decode_flags_list(bc_info["flags"]),
                "sha256": hashlib.sha256(boot).hexdigest(),
            },
        )


def _fat83_checksum(short_name_11: bytes) -> int:
    s = 0
    for b in short_name_11:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def _decode_fat_short_name(raw11: bytes) -> str:
    name_part = raw11[0:8].rstrip(b" ")
    ext_part = raw11[8:11].rstrip(b" ")
    if name_part and name_part[0] == 0x05:
        name_part = b"\xe5" + name_part[1:]
    base = name_part.decode("ascii", errors="replace")
    ext = ext_part.decode("ascii", errors="replace")
    return f"{base}.{ext}" if ext else base


def _decode_lfn_entry_chars(ent: bytes) -> bytes:
    """Return raw 26 bytes of UTF-16LE characters from a 32-byte LFN entry."""
    return ent[1:11] + ent[14:26] + ent[28:32]


def _decode_lfn_sequence(lfn_parts: List[Tuple[int, bytes]]) -> bytes:
    """Assemble LFN sequence sorted by ordinal into UTF-8 bytes."""
    ordered = sorted(lfn_parts, key=lambda x: x[0])
    raw_u16 = b"".join(p[1] for p in ordered)
    chars: List[int] = []
    for i in range(0, len(raw_u16) - 1, 2):
        code_unit = struct.unpack_from("<H", raw_u16, i)[0]
        if code_unit == 0x0000 or code_unit == 0xFFFF:
            break
        chars.append(code_unit)
    try:
        text = bytes(b for cu in chars for b in struct.pack("<H", cu)).decode("utf-16le", errors="replace")
        return text.encode("utf-8", errors="replace")
    except Exception:
        return b""


def _validate_fat_timestamps(
    ctx: ScanContext,
    full_path: str,
    crt_tenth: int,
    crt_time: int,
    crt_date: int,
    wrt_time: int,
    wrt_date: int,
) -> None:
    issues: List[str] = []

    def _decode_date(d: int) -> Tuple[int, int, int]:
        return 1980 + ((d >> 9) & 0x7F), (d >> 5) & 0x0F, d & 0x1F

    def _decode_time(t: int) -> Tuple[int, int, int]:
        return (t >> 11) & 0x1F, (t >> 5) & 0x3F, (t & 0x1F) * 2

    if crt_tenth >= 200:
        issues.append(f"invalid_crt_tenth:{crt_tenth}")

    if crt_date != 0:
        cy, cm, cd = _decode_date(crt_date)
        if cm == 0 or cm > 12 or cd == 0 or cd > 31:
            issues.append(f"invalid_crt_date:{cy}-{cm:02d}-{cd:02d}")
    if crt_time != 0:
        ch, cmi, cs = _decode_time(crt_time)
        if ch > 23 or cmi > 59 or cs > 59:
            issues.append(f"invalid_crt_time:{ch:02d}:{cmi:02d}:{cs:02d}")

    if wrt_date != 0:
        wy, wm, wd = _decode_date(wrt_date)
        if wm == 0 or wm > 12 or wd == 0 or wd > 31:
            issues.append(f"invalid_wrt_date:{wy}-{wm:02d}-{wd:02d}")
    if wrt_time != 0:
        wh, wmi, ws = _decode_time(wrt_time)
        if wh > 23 or wmi > 59 or ws > 59:
            issues.append(f"invalid_wrt_time:{wh:02d}:{wmi:02d}:{ws:02d}")

    if crt_date != 0 and wrt_date != 0:
        if wrt_date < crt_date:
            issues.append("wrt_date_before_crt_date")
        elif wrt_date == crt_date and wrt_time != 0 and crt_time != 0:
            ch, cmi, cs = _decode_time(crt_time)
            wh, wmi, ws = _decode_time(wrt_time)
            crt_sec = ch * 3600 + cmi * 60 + cs
            wrt_sec = wh * 3600 + wmi * 60 + ws
            # Allow 2s FAT write-time granularity tolerance
            if crt_sec - wrt_sec > 2:
                issues.append("wrt_time_before_crt_time")

    if issues:
        ctx.add_finding(
            code="FAT32_TIMESTAMP_INCONSISTENCY",
            severity="MEDIUM",
            category="fat32",
            summary=f"FAT32 timestamp anomaly ({', '.join(issues)}) on {full_path}",
            evidence={
                "path": full_path,
                "issues": issues,
                "crt_date_raw": f"0x{crt_date:04x}",
                "crt_time_raw": f"0x{crt_time:04x}",
                "crt_time_tenth": crt_tenth,
                "wrt_date_raw": f"0x{wrt_date:04x}",
                "wrt_time_raw": f"0x{wrt_time:04x}",
            },
        )


def scan_fat32_partition(ctx: ScanContext, pslice: PartitionSlice, partition_label: str = "fat32") -> None:
    """Pure-userspace cycle-proof FAT32 parser & forensic auditor."""
    vbr = pslice.pread(0, 512)
    if len(vbr) < 512:
        ctx.add_gap(
            code="RESILIENCE_TRUNCATED_IMAGE",
            summary=f"FAT32 partition {partition_label} truncated (< 512 bytes)",
            evidence={"partition": partition_label, "size": pslice.size},
        )
        return

    # Overflow & zero-division safe BPB parsing
    byts_per_sec = struct.unpack_from("<H", vbr, 11)[0]
    sec_per_clus = vbr[13]
    rsvd_sec_cnt = struct.unpack_from("<H", vbr, 14)[0]
    num_fats = vbr[16]
    tot_sec_16 = struct.unpack_from("<H", vbr, 19)[0]
    fat_sz_16 = struct.unpack_from("<H", vbr, 22)[0]
    tot_sec_32 = struct.unpack_from("<I", vbr, 32)[0]
    fat_sz_32 = struct.unpack_from("<I", vbr, 36)[0]
    root_clus = struct.unpack_from("<I", vbr, 44)[0]
    vol_id = struct.unpack_from("<I", vbr, 67)[0]

    tot_sec = tot_sec_32 if tot_sec_32 != 0 else tot_sec_16
    fat_sz = fat_sz_32 if fat_sz_32 != 0 else fat_sz_16

    if (
        byts_per_sec not in (512, 1024, 2048, 4096)
        or sec_per_clus == 0
        or (sec_per_clus & (sec_per_clus - 1)) != 0
        or sec_per_clus > 128
        or rsvd_sec_cnt == 0
        or num_fats not in (1, 2)
        or fat_sz == 0
        or tot_sec == 0
    ):
        ctx.add_gap(
            code="RESILIENCE_FAT32_CORRUPT_BPB",
            summary=f"Invalid/corrupt FAT32 BPB geometry on {partition_label}",
            evidence={
                "partition": partition_label,
                "BytsPerSec": byts_per_sec,
                "SecPerClus": sec_per_clus,
                "RsvdSecCnt": rsvd_sec_cnt,
                "NumFATs": num_fats,
                "FATSz32": fat_sz,
                "TotSec": tot_sec,
            },
        )
        return

    cluster_size = byts_per_sec * sec_per_clus
    data_start_sec = rsvd_sec_cnt + num_fats * fat_sz
    if data_start_sec >= tot_sec:
        ctx.add_gap(
            code="RESILIENCE_FAT32_CORRUPT_BPB",
            summary=f"FAT32 data region starts beyond total sectors on {partition_label}",
            evidence={"data_start_sec": data_start_sec, "tot_sec": tot_sec},
        )
        return

    data_sectors = tot_sec - data_start_sec
    total_clusters = data_sectors // sec_per_clus
    max_valid_cluster = total_clusters + 2
    fat_bytes = fat_sz * byts_per_sec
    fat1_off = rsvd_sec_cnt * byts_per_sec
    data_off = data_start_sec * byts_per_sec

    if fat1_off + fat_bytes > pslice.size or data_off >= pslice.size:
        ctx.add_gap(
            code="RESILIENCE_TRUNCATED_IMAGE",
            summary=f"FAT32 tables or data area truncated on {partition_label}",
            evidence={"partition": partition_label, "size": pslice.size, "data_off": data_off},
        )
        return

    if root_clus < 2 or root_clus >= max_valid_cluster:
        ctx.add_gap(
            code="RESILIENCE_FAT32_CORRUPT_BPB",
            summary=f"FAT32 RootClus ({root_clus}) out of valid cluster range",
            evidence={"root_clus": root_clus, "max_valid_cluster": max_valid_cluster},
        )
        return

    ctx.register_fs_uuid("fat32", f"{vol_id:08x}", partition_label)
    _inspect_fat32_vbr_bootcode(ctx, vbr, partition_label)

    # 1. FAT1 vs FAT2 Consistency Check
    if num_fats >= 2:
        fat2_off = (rsvd_sec_cnt + fat_sz) * byts_per_sec
        if fat2_off + fat_bytes <= pslice.size:
            chunk_sz = 1024 * 1024
            diff_total = 0
            first_diff_abs: Optional[int] = None
            pos = 0
            while pos < fat_bytes:
                c = min(chunk_sz, fat_bytes - pos)
                b1 = pslice.pread(fat1_off + pos, c)
                b2 = pslice.pread(fat2_off + pos, c)
                d, fd = _NATIVE.mem_diff_count(b1, b2)
                if d > 0:
                    diff_total += d
                    if first_diff_abs is None and fd is not None:
                        first_diff_abs = pos + fd
                pos += c
            if diff_total > 0:
                ctx.add_finding(
                    code="FAT32_FAT_TABLE_MISMATCH",
                    severity="HIGH",
                    category="fat32",
                    summary=f"FAT1 vs FAT2 divergence ({diff_total} differing bytes) on {partition_label}",
                    evidence={
                        "partition": partition_label,
                        "diff_bytes": diff_total,
                        "first_diff_offset": first_diff_abs,
                        "first_diff_cluster": (first_diff_abs // 4) if first_diff_abs is not None else None,
                    },
                    aliases=["FAT_TABLE_DIVERGENCE"],
                )

    # Helper: read single FAT32 entry (cached in 64 KiB page chunks)
    fat_cache: Dict[int, bytes] = {}
    FAT_PAGE = 65536

    def read_fat_entry(clus: int) -> int:
        byte_off = clus * 4
        if byte_off + 4 > fat_bytes:
            return 0x0FFFFFFF
        page_idx = byte_off // FAT_PAGE
        page = fat_cache.get(page_idx)
        if page is None:
            page = pslice.pread(fat1_off + page_idx * FAT_PAGE, min(FAT_PAGE, fat_bytes - page_idx * FAT_PAGE))
            if len(fat_cache) > 128:
                fat_cache.clear()
            fat_cache[page_idx] = page
        rel = byte_off - page_idx * FAT_PAGE
        if rel + 4 > len(page):
            return 0x0FFFFFFF
        return struct.unpack_from("<I", page, rel)[0] & 0x0FFFFFFF

    def cluster_offset(clus: int) -> int:
        return data_off + (clus - 2) * cluster_size

    cluster_owners: Dict[int, str] = {}

    def walk_cluster_chain(
        start_clus: int,
        owner_path: str,
        max_clusters: int = MAX_FAT_CHAIN_CLUSTERS,
        record_ownership: bool = True,
    ) -> Tuple[List[int], bool]:
        """Cycle-proof cluster chain walker. Returns (clusters, had_cycle_or_error)."""
        if start_clus < 2 or start_clus >= max_valid_cluster:
            return [], False
        chain: List[int] = []
        visited: Set[int] = set()
        cur = start_clus
        had_err = False

        while 2 <= cur < max_valid_cluster:
            if cur in visited:
                ctx.add_gap(
                    code="RESILIENCE_FAT32_CLUSTER_CYCLE",
                    summary=f"Circular FAT32 cluster chain at cluster {cur} for {owner_path}",
                    evidence={"partition": partition_label, "path": owner_path, "cycle_cluster": cur, "chain_len": len(chain)},
                    aliases=["MALFORMED_FAT_CYCLE"],
                    dedup_key=f"fat_cycle:{partition_label}:{cur}",
                )
                had_err = True
                break
            visited.add(cur)

            if record_ownership:
                prev_owner = cluster_owners.get(cur)
                if prev_owner is not None and prev_owner != owner_path:
                    ctx.add_gap(
                        code="RESILIENCE_FAT32_CROSSLINK",
                        summary=f"Cross-linked FAT32 cluster {cur} shared by '{prev_owner}' and '{owner_path}'",
                        evidence={
                            "partition": partition_label,
                            "cluster": cur,
                            "first_owner": prev_owner,
                            "second_owner": owner_path,
                        },
                        dedup_key=f"fat_crosslink:{partition_label}:{cur}",
                    )
                    had_err = True
                else:
                    cluster_owners[cur] = owner_path

            chain.append(cur)
            if len(chain) >= max_clusters:
                ctx.add_gap(
                    code="RESILIENCE_FAT32_CHAIN_CAP",
                    summary=f"FAT32 cluster chain cap ({max_clusters}) exceeded for {owner_path}",
                    evidence={"partition": partition_label, "path": owner_path, "start_cluster": start_clus},
                )
                had_err = True
                break

            nxt = read_fat_entry(cur)
            if nxt >= 0x0FFFFFF8:
                break
            if nxt == 0x0FFFFFF7 or nxt == 0 or nxt < 2 or nxt >= max_valid_cluster:
                if nxt != 0:
                    ctx.add_gap(
                        code="RESILIENCE_FAT32_BAD_CLUSTER",
                        summary=f"Invalid next cluster {nxt:#x} in FAT32 chain for {owner_path}",
                        evidence={"partition": partition_label, "path": owner_path, "cluster": cur, "next": nxt},
                    )
                    had_err = True
                break
            cur = nxt
        return chain, had_err

    def read_chain_bytes(chain: List[int], byte_limit: int) -> bytes:
        chunks: List[bytes] = []
        rem = byte_limit
        for clus in chain:
            if rem <= 0:
                break
            raw = pslice.pread(cluster_offset(clus), min(cluster_size, rem))
            if not raw:
                break
            chunks.append(raw)
            rem -= len(raw)
        return b"".join(chunks)

    # 2. Iterative Directory Tree Walk
    visited_dir_clusters: Set[int] = set()
    queue: deque[Tuple[int, str, int]] = deque([(root_clus, "", 0)])
    total_entries = 0

    while queue:
        dir_clus, dir_path, depth = queue.popleft()
        if dir_clus in visited_dir_clusters:
            continue
        if depth > MAX_DIR_DEPTH:
            ctx.add_gap(
                code="RESILIENCE_DIR_DEPTH_EXCEEDED",
                summary=f"FAT32 directory recursion depth > {MAX_DIR_DEPTH} at {dir_path}",
                evidence={"partition": partition_label, "path": dir_path, "depth": depth},
            )
            continue
        visited_dir_clusters.add(dir_clus)
        ctx.stats["dirs_inspected"] += 1

        dir_chain, _ = walk_cluster_chain(dir_clus, dir_path or "/", max_clusters=4096, record_ownership=True)
        pending_lfn: List[Tuple[int, bytes]] = []
        pending_lfn_csum: Optional[int] = None
        pending_lfn_clus: int = dir_clus
        hit_eod = False

        def flush_orphan_lfn(reason: str) -> None:
            nonlocal pending_lfn, pending_lfn_csum
            if pending_lfn:
                raw_lfn_bytes = _decode_lfn_sequence(pending_lfn)
                safe_lfn = sanitize_bytes_name(raw_lfn_bytes)["text"]
                ctx.add_finding(
                    code="FAT32_ORPHAN_LFN_DATA",
                    severity="MEDIUM",
                    category="fat32",
                    summary=f"Orphaned FAT32 LFN sequence ({reason}) in {dir_path or '/'}",
                    evidence={
                        "partition": partition_label,
                        "directory": dir_path or "/",
                        "cluster": pending_lfn_clus,
                        "reason": reason,
                        "lfn_entries": len(pending_lfn),
                        "recovered_text": safe_lfn,
                        "raw_hex": raw_lfn_bytes.hex(),
                    },
                )
            pending_lfn = []
            pending_lfn_csum = None

        for clus in dir_chain:
            cbuf = pslice.pread(cluster_offset(clus), cluster_size)
            if len(cbuf) < 32:
                continue

            if hit_eod:
                # Entire subsequent cluster after EOD: check for non-zero hidden slack
                nz = _NATIVE.count_nonzero(cbuf)
                if nz > 0:
                    ctx.add_finding(
                        code="FAT32_POST_EOD_DIR_SLACK",
                        severity="HIGH",
                        category="fat32",
                        summary=f"Non-zero post-EOD directory cluster slack in {dir_path or '/'} (cluster {clus})",
                        evidence={
                            "partition": partition_label,
                            "directory": dir_path or "/",
                            "cluster": clus,
                            "offset_in_cluster": 0,
                            "nonzero_bytes": nz,
                            "entropy": round(_NATIVE.entropy(cbuf), 4),
                            "preview": sanitize_text_preview(cbuf, 64),
                        },
                    )
                continue

            for off in range(0, len(cbuf) - 31, 32):
                total_entries += 1
                if total_entries > MAX_ENTRIES_PER_VOL:
                    ctx.add_gap(
                        code="RESILIENCE_ENTRY_CAP_EXCEEDED",
                        summary=f"FAT32 entry cap ({MAX_ENTRIES_PER_VOL}) reached on {partition_label}",
                        evidence={"partition": partition_label},
                    )
                    return

                ent = cbuf[off : off + 32]
                first_byte = ent[0]
                attr = ent[11]

                # End-of-directory sentinel (0x00)
                if first_byte == 0x00:
                    flush_orphan_lfn("interrupted_by_eod")
                    hit_eod = True
                    # Inspect post-EOD slack in remainder of this cluster
                    rem_slack = cbuf[off + 32 :]
                    if rem_slack:
                        nz = _NATIVE.count_nonzero(rem_slack)
                        if nz > 0:
                            ctx.add_finding(
                                code="FAT32_POST_EOD_DIR_SLACK",
                                severity="HIGH",
                                category="fat32",
                                summary=f"Non-zero data hidden past FAT32 EOD sentinel in {dir_path or '/'}",
                                evidence={
                                    "partition": partition_label,
                                    "directory": dir_path or "/",
                                    "cluster": clus,
                                    "offset_in_cluster": off + 32,
                                    "nonzero_bytes": nz,
                                    "entropy": round(_NATIVE.entropy(rem_slack), 4),
                                    "sha256": hashlib.sha256(rem_slack).hexdigest(),
                                    "preview": sanitize_text_preview(rem_slack.lstrip(b"\x00"), 64),
                                },
                            )
                    break

                # Deleted entry (0xE5)
                if first_byte == 0xE5:
                    flush_orphan_lfn("interrupted_by_deleted_entry")
                    if attr == 0x0F or (attr & 0x08):
                        continue
                    fst_hi = struct.unpack_from("<H", ent, 20)[0]
                    fst_lo = struct.unpack_from("<H", ent, 26)[0]
                    del_clus = (fst_hi << 16) | fst_lo
                    del_size = struct.unpack_from("<I", ent, 28)[0]
                    del_name = _decode_fat_short_name(b"?" + ent[1:11])
                    if 2 <= del_clus < max_valid_cluster:
                        # Recover bounded payload without mutating ownership map
                        read_cap = min(max(del_size, cluster_size), 256 * 1024)
                        dchain, _ = walk_cluster_chain(
                            del_clus, f"{dir_path}/{del_name}(deleted)",
                            max_clusters=max(1, (read_cap + cluster_size - 1) // cluster_size),
                            record_ownership=False,
                        )
                        if not dchain:
                            dchain = [del_clus]
                        payload = read_chain_bytes(dchain, read_cap)
                        nz_pay = _NATIVE.count_nonzero(payload)
                        if nz_pay > 0:
                            ctx.add_finding(
                                code="FAT32_DELETED_ENTRY_RECOVERABLE_CHAIN",
                                severity="HIGH",
                                category="fat32",
                                summary=f"Deleted FAT32 entry '{del_name}' in {dir_path or '/'} retains recoverable payload at cluster {del_clus}",
                                evidence={
                                    "partition": partition_label,
                                    "directory": dir_path or "/",
                                    "deleted_name": sanitize_bytes_name(del_name.encode("utf-8", "replace"))["text"],
                                    "first_cluster": del_clus,
                                    "declared_size": del_size,
                                    "recovered_bytes": len(payload),
                                    "nonzero_bytes": nz_pay,
                                    "entropy": round(_NATIVE.entropy(payload), 4),
                                    "sha256": hashlib.sha256(payload).hexdigest(),
                                    "preview": sanitize_text_preview(payload, 64),
                                },
                            )
                    continue

                # Long File Name (LFN) entry
                if attr == 0x0F:
                    seq_ord = first_byte & 0x1F
                    is_last_lfn = bool(first_byte & 0x40)
                    lfn_csum = ent[13]
                    if is_last_lfn and pending_lfn:
                        flush_orphan_lfn("new_lfn_started_without_short_entry")
                    if not pending_lfn:
                        pending_lfn_csum = lfn_csum
                        pending_lfn_clus = clus
                    elif pending_lfn_csum != lfn_csum:
                        flush_orphan_lfn("lfn_checksum_change_mid_sequence")
                        pending_lfn_csum = lfn_csum
                        pending_lfn_clus = clus
                    pending_lfn.append((seq_ord, _decode_lfn_entry_chars(ent)))
                    continue

                # Volume label entry
                if attr & 0x08:
                    flush_orphan_lfn("interrupted_by_volume_label")
                    continue

                # Regular 8.3 directory or file entry
                raw_short = ent[0:11]
                short_name = _decode_fat_short_name(raw_short)
                raw_entry_name = short_name.encode("utf-8", "replace")
                if pending_lfn:
                    expected_csum = _fat83_checksum(raw_short)
                    if pending_lfn_csum == expected_csum:
                        lfn_bytes = _decode_lfn_sequence(pending_lfn)
                        if lfn_bytes:
                            raw_entry_name = lfn_bytes
                        pending_lfn = []
                        pending_lfn_csum = None
                    else:
                        flush_orphan_lfn(f"checksum_mismatch_before_{short_name}")

                if short_name in (".", ".."):
                    continue

                safe_name = ctx.check_name_hygiene(raw_entry_name, f"{partition_label}:{dir_path or '/'}")
                full_path = f"{dir_path}/{safe_name}" if dir_path else f"/{safe_name}"
                if len(full_path) > MAX_PATH_LENGTH:
                    ctx.add_gap(
                        code="RESILIENCE_PATH_LENGTH_EXCEEDED",
                        summary=f"FAT32 path length exceeded {MAX_PATH_LENGTH} bytes",
                        evidence={"partition": partition_label, "path_prefix": full_path[:256], "length": len(full_path)},
                    )
                    continue

                crt_tenth = ent[13]
                crt_time, crt_date = struct.unpack_from("<HH", ent, 14)
                wrt_time, wrt_date = struct.unpack_from("<HH", ent, 22)
                fst_hi = struct.unpack_from("<H", ent, 20)[0]
                fst_lo = struct.unpack_from("<H", ent, 26)[0]
                first_clus = (fst_hi << 16) | fst_lo
                file_size = struct.unpack_from("<I", ent, 28)[0]

                if not is_random_seed_path(full_path):
                    _validate_fat_timestamps(ctx, full_path, crt_tenth, crt_time, crt_date, wrt_time, wrt_date)

                is_dir = bool(attr & 0x10)
                if is_dir:
                    if 2 <= first_clus < max_valid_cluster:
                        queue.append((first_clus, full_path, depth + 1))
                else:
                    ctx.stats["files_inspected"] += 1
                    if first_clus >= 2 and first_clus < max_valid_cluster:
                        fchain, _ = walk_cluster_chain(first_clus, full_path, record_ownership=True)
                        # Check file tail slack in the last cluster
                        if fchain and file_size > 0 and not is_random_seed_path(full_path):
                            used_in_last = file_size % cluster_size
                            if used_in_last != 0:
                                last_idx = (file_size - 1) // cluster_size
                                if last_idx < len(fchain):
                                    last_clus = fchain[last_idx]
                                    last_raw = pslice.pread(cluster_offset(last_clus), cluster_size)
                                    slack = last_raw[used_in_last:]
                                    nz_slack = _NATIVE.count_nonzero(slack)
                                    if nz_slack > 0:
                                        ctx.add_finding(
                                            code="FS_FILE_TAIL_SLACK_NONZERO",
                                            severity="HIGH",
                                            category="fat32",
                                            summary=f"Non-zero file tail slack ({nz_slack} bytes) in FAT32 file {full_path}",
                                            evidence={
                                                "filesystem": "fat32",
                                                "partition": partition_label,
                                                "path": full_path,
                                                "cluster": last_clus,
                                                "logical_size": file_size,
                                                "cluster_size": cluster_size,
                                                "slack_bytes_nonzero": nz_slack,
                                                "entropy": round(_NATIVE.entropy(slack), 4),
                                                "sha256": hashlib.sha256(slack).hexdigest(),
                                                "preview": sanitize_text_preview(slack.lstrip(b"\x00"), 64),
                                            },
                                            aliases=["FAT32_FILE_TAIL_SLACK"],
                                        )

                        # Audit boot-chain files (.efi, grub.cfg, grubenv, systemd-boot configs)
                        low_path = full_path.lower()
                        is_boot_target = (
                            low_path.endswith(".efi")
                            or low_path.endswith("/grub.cfg")
                            or low_path.endswith("/grubenv")
                            or low_path.endswith("/loader/loader.conf")
                            or ("/loader/entries/" in low_path and low_path.endswith(".conf"))
                        )
                        if is_boot_target and fchain and not is_random_seed_path(full_path):
                            read_sz = min(file_size, MAX_FILE_READ_BYTES)
                            if read_sz > 0:
                                fdata = read_chain_bytes(fchain, read_sz)
                                dispatch_boot_artifact(ctx, full_path, fdata)

        # End of all clusters in this directory: flush any dangling LFN entries
        flush_orphan_lfn("dangling_at_end_of_directory")


# =============================================================================
# Pure-Userspace Cycle-Proof Ext4 Forensic Parser (H3 & H4)
# =============================================================================

def _ext4_decode_extra_time(base_i32: int, extra_u32: int) -> Tuple[int, int]:
    """Decode Linux ext4 32-bit signed base + 32-bit extra (2-bit epoch, 30-bit nsec)."""
    epoch_bits = extra_u32 & 0x03
    nsec = (extra_u32 >> 2)
    sec = base_i32 + (epoch_bits << 32)
    return sec, nsec


def _median_and_quartiles(sorted_vals: List[int]) -> Tuple[float, float, float]:
    n = len(sorted_vals)
    if n == 0:
        return 0.0, 0.0, 0.0

    def pct(p: float) -> float:
        idx = p * (n - 1)
        lo = int(math.floor(idx))
        hi = int(math.ceil(idx))
        if lo == hi:
            return float(sorted_vals[lo])
        frac = idx - lo
        return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac

    return pct(0.25), pct(0.50), pct(0.75)


class Ext4Volume:
    """Bounds-checked, overflow-safe, read-only Ext4 volume parser."""

    def __init__(self, ctx: ScanContext, pslice: PartitionSlice, partition_label: str) -> None:
        self.ctx = ctx
        self.pslice = pslice
        self.label = partition_label
        self.valid = False

        self.inodes_count = 0
        self.blocks_count = 0
        self.first_data_block = 0
        self.block_size = 4096
        self.blocks_per_group = 0
        self.inodes_per_group = 0
        self.state = 0
        self.first_ino = 11
        self.inode_size = 256
        self.feature_compat = 0
        self.feature_incompat = 0
        self.feature_ro_compat = 0
        self.uuid = ""
        self.journal_inum = 8
        self.last_orphan = 0
        self.desc_size = 32
        self.mkfs_time = 0
        self.is_64bit = False
        self.num_groups = 0
        self.groups: List[Dict[str, int]] = []
        self.inode_bitmaps: Dict[int, bytes] = {}

    def load_superblock(self) -> bool:
        sb = self.pslice.pread(1024, 1024)
        if len(sb) < 1024:
            self.ctx.add_gap(
                code="RESILIENCE_TRUNCATED_IMAGE",
                summary=f"Ext4 superblock truncated on {self.label}",
                evidence={"partition": self.label, "size": self.pslice.size},
            )
            return False

        magic = struct.unpack_from("<H", sb, 56)[0]
        if magic != 0xEF53:
            self.ctx.add_gap(
                code="RESILIENCE_EXT4_CORRUPT_SUPERBLOCK",
                summary=f"Invalid ext4 superblock magic {magic:#x} on {self.label}",
                evidence={"partition": self.label, "magic": f"0x{magic:04x}"},
            )
            return False

        self.inodes_count = struct.unpack_from("<I", sb, 0)[0]
        blocks_lo = struct.unpack_from("<I", sb, 4)[0]
        self.first_data_block = struct.unpack_from("<I", sb, 20)[0]
        log_block_size = struct.unpack_from("<I", sb, 24)[0]
        self.blocks_per_group = struct.unpack_from("<I", sb, 32)[0]
        self.inodes_per_group = struct.unpack_from("<I", sb, 40)[0]
        self.state = struct.unpack_from("<H", sb, 58)[0]
        rev_level = struct.unpack_from("<I", sb, 76)[0]
        self.first_ino = struct.unpack_from("<I", sb, 84)[0] if rev_level >= 1 else 11
        self.inode_size = struct.unpack_from("<H", sb, 88)[0] if rev_level >= 1 else 128
        self.feature_compat = struct.unpack_from("<I", sb, 92)[0]
        self.feature_incompat = struct.unpack_from("<I", sb, 96)[0]
        self.feature_ro_compat = struct.unpack_from("<I", sb, 100)[0]
        self.uuid = format_uuid(sb[104:120])
        self.journal_inum = struct.unpack_from("<I", sb, 224)[0]
        self.last_orphan = struct.unpack_from("<I", sb, 232)[0]
        raw_desc_size = struct.unpack_from("<H", sb, 254)[0]
        self.mkfs_time = struct.unpack_from("<I", sb, 264)[0]
        blocks_hi = struct.unpack_from("<I", sb, 336)[0]

        self.is_64bit = bool(self.feature_incompat & 0x0080)
        self.blocks_count = blocks_lo | ((blocks_hi << 32) if self.is_64bit else 0)

        # Strict overflow & zero-division validation
        if (
            log_block_size > 6
            or self.inodes_count == 0
            or self.blocks_count == 0
            or self.blocks_per_group == 0
            or self.inodes_per_group == 0
            or self.first_data_block >= self.blocks_count
        ):
            self.ctx.add_gap(
                code="RESILIENCE_EXT4_CORRUPT_SUPERBLOCK",
                summary=f"Corrupt ext4 superblock geometry on {self.label}",
                evidence={
                    "partition": self.label,
                    "s_log_block_size": log_block_size,
                    "s_inodes_count": self.inodes_count,
                    "s_blocks_count": self.blocks_count,
                    "s_blocks_per_group": self.blocks_per_group,
                    "s_inodes_per_group": self.inodes_per_group,
                },
            )
            return False

        self.block_size = 1024 << log_block_size
        if (
            self.inode_size < 128
            or self.inode_size > self.block_size
            or (self.inode_size & (self.inode_size - 1)) != 0
        ):
            self.ctx.add_gap(
                code="RESILIENCE_EXT4_CORRUPT_SUPERBLOCK",
                summary=f"Invalid ext4 s_inode_size ({self.inode_size}) on {self.label}",
                evidence={"partition": self.label, "s_inode_size": self.inode_size, "block_size": self.block_size},
            )
            return False

        if self.is_64bit and raw_desc_size >= 64:
            self.desc_size = raw_desc_size
        else:
            self.desc_size = 32
        if self.desc_size < 32 or self.desc_size > 256 or (self.desc_size & (self.desc_size - 1)) != 0:
            self.ctx.add_gap(
                code="RESILIENCE_EXT4_CORRUPT_SUPERBLOCK",
                summary=f"Invalid ext4 s_desc_size ({self.desc_size}) on {self.label}",
                evidence={"partition": self.label, "s_desc_size": self.desc_size},
            )
            return False

        self.num_groups = (
            (self.blocks_count - self.first_data_block + self.blocks_per_group - 1)
            // self.blocks_per_group
        )
        if self.num_groups <= 0 or self.num_groups > 1_000_000:
            self.ctx.add_gap(
                code="RESILIENCE_EXT4_CORRUPT_SUPERBLOCK",
                summary=f"Invalid ext4 block group count ({self.num_groups}) on {self.label}",
                evidence={"partition": self.label, "num_groups": self.num_groups},
            )
            return False

        # Check truncation relative to declared blocks_count
        expected_bytes = self.blocks_count * self.block_size
        if self.pslice.size < expected_bytes:
            self.ctx.add_gap(
                code="RESILIENCE_TRUNCATED_IMAGE",
                summary=f"Ext4 image truncated ({self.pslice.size} < {expected_bytes} declared bytes) on {self.label}",
                evidence={
                    "partition": self.label,
                    "actual_bytes": self.pslice.size,
                    "declared_bytes": expected_bytes,
                },
            )

        # Load Block Group Descriptors
        bgdt_block = self.first_data_block + 1
        bgdt_off = bgdt_block * self.block_size
        bgdt_raw = self.pslice.pread(bgdt_off, self.num_groups * self.desc_size)
        if len(bgdt_raw) < self.desc_size:
            self.ctx.add_gap(
                code="RESILIENCE_EXT4_CORRUPT_SUPERBLOCK",
                summary=f"Ext4 Block Group Descriptor Table truncated on {self.label}",
                evidence={"partition": self.label, "bgdt_off": bgdt_off},
            )
            return False

        actual_groups = min(self.num_groups, len(bgdt_raw) // self.desc_size)
        for g in range(actual_groups):
            off = g * self.desc_size
            bb_lo, ib_lo, it_lo = struct.unpack_from("<III", bgdt_raw, off)
            bb_hi = ib_hi = it_hi = 0
            if self.is_64bit and self.desc_size >= 64:
                bb_hi, ib_hi, it_hi = struct.unpack_from("<III", bgdt_raw, off + 32)
            self.groups.append({
                "block_bitmap": bb_lo | (bb_hi << 32),
                "inode_bitmap": ib_lo | (ib_hi << 32),
                "inode_table":  it_lo | (it_hi << 32),
            })

        self.ctx.register_fs_uuid("ext4", self.uuid, self.label)
        self.valid = True
        return True

    def read_block(self, blk_num: int) -> Optional[bytes]:
        if blk_num >= self.blocks_count:
            return None
        off = blk_num * self.block_size
        if off + self.block_size > self.pslice.size:
            return None
        raw = self.pslice.pread(off, self.block_size)
        return raw if len(raw) == self.block_size else None

    def is_inode_allocated_in_bitmap(self, ino: int) -> bool:
        if ino < 1 or ino > self.inodes_count:
            return False
        g = (ino - 1) // self.inodes_per_group
        idx = (ino - 1) % self.inodes_per_group
        if g >= len(self.groups):
            return False
        bmap = self.inode_bitmaps.get(g)
        if bmap is None:
            bmap = self.read_block(self.groups[g]["inode_bitmap"]) or b""
            self.inode_bitmaps[g] = bmap
        byte_idx = idx // 8
        bit_idx = idx % 8
        if byte_idx >= len(bmap):
            return False
        return bool(bmap[byte_idx] & (1 << bit_idx))

    def read_inode(self, ino: int) -> Optional[Dict[str, Any]]:
        if ino < 1 or ino > self.inodes_count:
            return None
        g = (ino - 1) // self.inodes_per_group
        idx = (ino - 1) % self.inodes_per_group
        if g >= len(self.groups):
            return None
        itable_blk = self.groups[g]["inode_table"]
        if itable_blk >= self.blocks_count:
            return None
        off = itable_blk * self.block_size + idx * self.inode_size
        if off + self.inode_size > self.pslice.size:
            return None
        raw = self.pslice.pread(off, self.inode_size)
        if len(raw) < 128:
            return None

        self.ctx.stats["inodes_inspected"] += 1
        i_mode, i_uid_lo, i_size_lo = struct.unpack_from("<HHI", raw, 0)
        i_atime, i_ctime, i_mtime, i_dtime = struct.unpack_from("<iiii", raw, 8)
        i_gid_lo, i_links_count, i_blocks_lo, i_flags = struct.unpack_from("<HHII", raw, 24)
        i_block = raw[40:100]
        i_file_acl_lo = struct.unpack_from("<I", raw, 104)[0]
        i_size_high = struct.unpack_from("<I", raw, 108)[0]
        i_file_acl_hi = struct.unpack_from("<H", raw, 118)[0]
        i_uid_hi, i_gid_hi = struct.unpack_from("<HH", raw, 120)

        i_uid = i_uid_lo | (i_uid_hi << 16)
        i_gid = i_gid_lo | (i_gid_hi << 16)
        file_type_mode = i_mode & 0xF000
        i_size = i_size_lo | ((i_size_high << 32) if file_type_mode == 0x8000 else 0)
        i_file_acl = i_file_acl_lo | (i_file_acl_hi << 32)

        # Extra 256-byte inode fields (MACB 4-timestamps + nanoseconds)
        i_extra_isize = 0
        ctime_s, ctime_ns = int(i_ctime), 0
        mtime_s, mtime_ns = int(i_mtime), 0
        atime_s, atime_ns = int(i_atime), 0
        crtime_s, crtime_ns = 0, 0
        has_crtime = False
        has_extra_ts = False

        if self.inode_size > 128 and len(raw) >= 132:
            i_extra_isize = struct.unpack_from("<H", raw, 128)[0]
            if 128 + i_extra_isize <= len(raw):
                if i_extra_isize >= 8 and len(raw) >= 136:
                    c_extra = struct.unpack_from("<I", raw, 132)[0]
                    ctime_s, ctime_ns = _ext4_decode_extra_time(i_ctime, c_extra)
                    has_extra_ts = True
                if i_extra_isize >= 12 and len(raw) >= 140:
                    m_extra = struct.unpack_from("<I", raw, 136)[0]
                    mtime_s, mtime_ns = _ext4_decode_extra_time(i_mtime, m_extra)
                if i_extra_isize >= 16 and len(raw) >= 144:
                    a_extra = struct.unpack_from("<I", raw, 140)[0]
                    atime_s, atime_ns = _ext4_decode_extra_time(i_atime, a_extra)
                if i_extra_isize >= 20 and len(raw) >= 148:
                    cr_base = struct.unpack_from("<i", raw, 144)[0]
                    cr_extra = struct.unpack_from("<I", raw, 148)[0] if (i_extra_isize >= 24 and len(raw) >= 152) else 0
                    crtime_s, crtime_ns = _ext4_decode_extra_time(cr_base, cr_extra)
                    has_crtime = True

        return {
            "ino": ino,
            "raw": raw,
            "mode": i_mode,
            "type": file_type_mode,
            "uid": i_uid,
            "gid": i_gid,
            "size": i_size,
            "links_count": i_links_count,
            "blocks_512": i_blocks_lo,
            "flags": i_flags,
            "i_block": i_block,
            "dtime_raw": struct.unpack_from("<I", raw, 20)[0],
            "file_acl": i_file_acl,
            "extra_isize": i_extra_isize,
            "atime_s": atime_s,
            "atime_ns": atime_ns,
            "mtime_s": mtime_s,
            "mtime_ns": mtime_ns,
            "ctime_s": ctime_s,
            "ctime_ns": ctime_ns,
            "crtime_s": crtime_s,
            "crtime_ns": crtime_ns,
            "has_crtime": has_crtime,
            "has_extra_ts": has_extra_ts,
        }

    def get_extents_or_blocks(self, inode: Dict[str, Any], owner_path: str) -> Tuple[List[Tuple[int, int, int, bool]], bool]:
        """
        Cycle-proof, depth-bounded extent-tree and legacy direct/indirect block mapper.
        Returns list of (logical_blk, phys_blk, count, is_unwritten) and error_flag.
        """
        ino = inode["ino"]
        flags = inode["flags"]
        extents: List[Tuple[int, int, int, bool]] = []
        had_error = False

        # Sparse / giant i_size budget guard (D6-02B)
        size_cap = max(self.pslice.size * 4, MAX_INODE_SIZE_BUDGET)
        if inode["size"] > size_cap:
            self.ctx.add_gap(
                code="RESILIENCE_EXT4_SIZE_BUDGET_EXCEEDED",
                summary=f"Ext4 inode #{ino} ({owner_path}) declares excessive i_size={inode['size']} bytes",
                evidence={"partition": self.label, "inode": ino, "path": owner_path, "i_size": inode["size"]},
                dedup_key=f"ext4_size_cap:{self.label}:{ino}",
            )
            had_error = True

        # Ext4 Extent Tree (EXT4_EXTENTS_FL = 0x80000)
        if flags & 0x00080000:
            visited_nodes: Set[int] = set()
            nodes_processed = 0
            # Stack items: (buf, expected_depth, block_id_or_minus1)
            eh_magic, eh_entries, eh_max, eh_depth = struct.unpack_from("<HHHH", inode["i_block"], 0)
            if eh_magic != 0xF30A:
                self.ctx.add_gap(
                    code="RESILIENCE_EXT4_CORRUPT_EXTENT",
                    summary=f"Invalid extent header magic {eh_magic:#x} on inode #{ino} ({owner_path})",
                    evidence={"partition": self.label, "inode": ino, "path": owner_path, "magic": f"0x{eh_magic:04x}"},
                )
                return [], True
            if eh_depth > MAX_EXTENT_DEPTH:
                self.ctx.add_gap(
                    code="RESILIENCE_EXT4_EXTENT_DEPTH_INVALID",
                    summary=f"Ext4 extent tree depth {eh_depth} > {MAX_EXTENT_DEPTH} on inode #{ino} ({owner_path})",
                    evidence={"partition": self.label, "inode": ino, "path": owner_path, "eh_depth": eh_depth},
                    dedup_key=f"ext4_depth:{self.label}:{ino}",
                )
                return [], True

            stack: List[Tuple[bytes, int, int]] = [(inode["i_block"], eh_depth, -1)]
            while stack:
                buf, expected_depth, blk_id = stack.pop()
                nodes_processed += 1
                if nodes_processed > MAX_EXTENT_NODES:
                    self.ctx.add_gap(
                        code="RESILIENCE_EXT4_EXTENT_CYCLE",
                        summary=f"Ext4 extent node budget ({MAX_EXTENT_NODES}) exceeded on inode #{ino}",
                        evidence={"partition": self.label, "inode": ino, "path": owner_path},
                    )
                    had_error = True
                    break

                if len(buf) < 12:
                    had_error = True
                    continue
                magic, entries, max_ent, depth = struct.unpack_from("<HHHH", buf, 0)
                if magic != 0xF30A or depth != expected_depth:
                    # Bounded multi-hop cycle chase even when depth mismatches (e.g. b1 -> b2 -> b1 with eh_depth=1; D6-01)
                    if magic == 0xF30A and depth > 0:
                        chase_visited: Set[int] = set(visited_nodes)
                        if blk_id >= 0:
                            chase_visited.add(blk_id)
                        chase_stack: List[Tuple[bytes, int]] = [(buf, blk_id)]
                        chase_hops = 0
                        while chase_stack and chase_hops < 32:
                            cbuf, cblk = chase_stack.pop()
                            chase_hops += 1
                            if len(cbuf) < 12:
                                continue
                            cmagic, centries, _cmax, cdepth = struct.unpack_from("<HHHH", cbuf, 0)
                            if cmagic != 0xF30A or cdepth == 0:
                                continue
                            max_p = min(centries, (len(cbuf) - 12) // 12)
                            for pi in range(max_p):
                                _, p_leaf_lo, p_leaf_hi, _ = struct.unpack_from("<IIHH", cbuf, 12 + pi * 12)
                                p_leaf = p_leaf_lo | (p_leaf_hi << 32)
                                if p_leaf in chase_visited or p_leaf == cblk:
                                    self.ctx.add_gap(
                                        code="RESILIENCE_EXT4_EXTENT_CYCLE",
                                        summary=f"Circular ext4 extent index pointing to block {p_leaf} on inode #{ino} ({owner_path})",
                                        evidence={"partition": self.label, "inode": ino, "path": owner_path, "cycle_block": p_leaf},
                                        aliases=["MALFORMED_EXTENT_LOOP"],
                                        dedup_key=f"ext4_cycle:{self.label}:{ino}:{p_leaf}",
                                    )
                                elif p_leaf < self.blocks_count:
                                    chase_visited.add(p_leaf)
                                    nxt_buf = self.read_block(p_leaf)
                                    if nxt_buf is not None:
                                        chase_stack.append((nxt_buf, p_leaf))
                    self.ctx.add_gap(
                        code="RESILIENCE_EXT4_EXTENT_DEPTH_INVALID",
                        summary=f"Corrupt or cyclic extent node depth ({depth} != {expected_depth}) on inode #{ino}",
                        evidence={"partition": self.label, "inode": ino, "path": owner_path, "block": blk_id},
                    )
                    had_error = True
                    continue

                max_possible = (len(buf) - 12) // 12
                if entries > max_possible or (max_ent > 0 and entries > max_ent):
                    entries = min(entries, max_possible)
                    had_error = True

                if depth == 0:
                    for i in range(entries):
                        ee_block, ee_len, ee_start_hi, ee_start_lo = struct.unpack_from("<IHHI", buf, 12 + i * 12)
                        is_unwritten = ee_len > 32768
                        actual_len = (ee_len - 32768) if is_unwritten else ee_len
                        phys = ee_start_lo | (ee_start_hi << 32)
                        if actual_len == 0:
                            continue
                        if phys >= self.blocks_count or phys + actual_len > self.blocks_count:
                            self.ctx.add_gap(
                                code="RESILIENCE_EXT4_OOB_BLOCK",
                                summary=f"Ext4 extent physical block {phys}+{actual_len} out of bounds on inode #{ino} ({owner_path})",
                                evidence={
                                    "partition": self.label,
                                    "inode": ino,
                                    "path": owner_path,
                                    "phys_block": phys,
                                    "count": actual_len,
                                    "s_blocks_count": self.blocks_count,
                                },
                                dedup_key=f"ext4_oob:{self.label}:{ino}:{phys}",
                            )
                            had_error = True
                            continue
                        extents.append((ee_block, phys, actual_len, is_unwritten))
                else:
                    children: List[Tuple[bytes, int, int]] = []
                    for i in range(entries):
                        _ei_block, ei_leaf_lo, ei_leaf_hi, _unused = struct.unpack_from("<IIHH", buf, 12 + i * 12)
                        leaf_blk = ei_leaf_lo | (ei_leaf_hi << 32)
                        if leaf_blk in visited_nodes or leaf_blk == blk_id:
                            self.ctx.add_gap(
                                code="RESILIENCE_EXT4_EXTENT_CYCLE",
                                summary=f"Circular ext4 extent index pointing to block {leaf_blk} on inode #{ino} ({owner_path})",
                                evidence={"partition": self.label, "inode": ino, "path": owner_path, "cycle_block": leaf_blk},
                                aliases=["MALFORMED_EXTENT_LOOP"],
                                dedup_key=f"ext4_cycle:{self.label}:{ino}:{leaf_blk}",
                            )
                            had_error = True
                            continue
                        if leaf_blk >= self.blocks_count:
                            self.ctx.add_gap(
                                code="RESILIENCE_EXT4_OOB_BLOCK",
                                summary=f"Ext4 extent index block {leaf_blk} out of bounds on inode #{ino}",
                                evidence={"partition": self.label, "inode": ino, "path": owner_path, "block": leaf_blk},
                                dedup_key=f"ext4_oob_idx:{self.label}:{ino}:{leaf_blk}",
                            )
                            had_error = True
                            continue
                        visited_nodes.add(leaf_blk)
                        child_buf = self.read_block(leaf_blk)
                        if child_buf is None:
                            self.ctx.add_gap(
                                code="RESILIENCE_EXT4_OOB_BLOCK",
                                summary=f"Unreadable ext4 extent node block {leaf_blk} on inode #{ino}",
                                evidence={"partition": self.label, "inode": ino, "block": leaf_blk},
                            )
                            had_error = True
                            continue
                        children.append((child_buf, depth - 1, leaf_blk))
                    for ch in reversed(children):
                        stack.append(ch)
            extents.sort(key=lambda e: e[0])
            return extents, had_error

        # Legacy Direct / Indirect Block Pointers
        ptrs = struct.unpack_from("<15I", inode["i_block"], 0)
        visited_ind: Set[int] = set()
        ptrs_per_blk = self.block_size // 4
        max_blocks_cap = 65536
        mapped_count = 0

        def emit_data_blk(lblk: int, pblk: int) -> None:
            nonlocal had_error, mapped_count
            if pblk == 0:
                return
            if pblk >= self.blocks_count:
                self.ctx.add_gap(
                    code="RESILIENCE_EXT4_OOB_BLOCK",
                    summary=f"Ext4 direct/indirect block {pblk} out of bounds on inode #{ino}",
                    evidence={"partition": self.label, "inode": ino, "path": owner_path, "block": pblk},
                    dedup_key=f"ext4_oob_leg:{self.label}:{ino}:{pblk}",
                )
                had_error = True
                return
            extents.append((lblk, pblk, 1, False))
            mapped_count += 1

        # Direct 0..11
        for i in range(12):
            emit_data_blk(i, ptrs[i])

        # Iterative Indirect (level 1, 2, 3)
        ind_roots = [
            (ptrs[12], 1, 12),
            (ptrs[13], 2, 12 + ptrs_per_blk),
            (ptrs[14], 3, 12 + ptrs_per_blk + ptrs_per_blk * ptrs_per_blk),
        ]
        ind_stack: List[Tuple[int, int, int]] = [(b, lv, base) for b, lv, base in reversed(ind_roots) if b != 0]
        while ind_stack and mapped_count < max_blocks_cap:
            ind_blk, level, base_lblk = ind_stack.pop()
            if ind_blk in visited_ind:
                self.ctx.add_gap(
                    code="RESILIENCE_EXT4_EXTENT_CYCLE",
                    summary=f"Circular ext4 indirect block {ind_blk} on inode #{ino}",
                    evidence={"partition": self.label, "inode": ino, "path": owner_path, "block": ind_blk},
                )
                had_error = True
                continue
            if ind_blk >= self.blocks_count:
                self.ctx.add_gap(
                    code="RESILIENCE_EXT4_OOB_BLOCK",
                    summary=f"Ext4 indirect block {ind_blk} out of bounds on inode #{ino}",
                    evidence={"partition": self.label, "inode": ino, "path": owner_path, "block": ind_blk},
                )
                had_error = True
                continue
            visited_ind.add(ind_blk)
            raw_ind = self.read_block(ind_blk)
            if raw_ind is None:
                had_error = True
                continue
            sub_ptrs = struct.unpack_from(f"<{ptrs_per_blk}I", raw_ind, 0)
            if level == 1:
                for idx_p, p in enumerate(sub_ptrs):
                    if mapped_count >= max_blocks_cap:
                        break
                    if p != 0:
                        emit_data_blk(base_lblk + idx_p, p)
            else:
                stride_blks = ptrs_per_blk ** (level - 1)
                for idx_p in range(ptrs_per_blk - 1, -1, -1):
                    p = sub_ptrs[idx_p]
                    if p != 0:
                        ind_stack.append((p, level - 1, base_lblk + idx_p * stride_blks))

        extents.sort(key=lambda e: e[0])
        return extents, had_error

    def read_inode_data(
        self,
        inode: Dict[str, Any],
        extents: List[Tuple[int, int, int, bool]],
        max_bytes: int = MAX_FILE_READ_BYTES,
    ) -> bytes:
        target_size = min(inode["size"], max_bytes)
        if target_size <= 0:
            return b""
        out = bytearray(target_size)
        bs = self.block_size
        for lblk, pblk, count, is_unwritten in extents:
            if is_unwritten:
                continue
            start_byte = lblk * bs
            if start_byte >= target_size:
                break
            for i in range(count):
                cur_byte = (lblk + i) * bs
                if cur_byte >= target_size:
                    break
                blk_data = self.read_block(pblk + i)
                if blk_data is None:
                    break
                take = min(bs, target_size - cur_byte)
                out[cur_byte : cur_byte + take] = blk_data[:take]
        return bytes(out)

    def _parse_xattr_entries(
        self,
        buf: bytes,
        entry_start: int,
        val_base: int,
        location: str,
        external_block: Optional[int],
    ) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        off = entry_start
        n = len(buf)
        count = 0
        while off + 16 <= n and count < 256:
            e_name_len = buf[off]
            e_name_index = buf[off + 1]
            e_value_offs = struct.unpack_from("<H", buf, off + 2)[0]
            e_value_inum = struct.unpack_from("<I", buf, off + 4)[0]
            e_value_size = struct.unpack_from("<I", buf, off + 8)[0]
            if e_name_len == 0 and e_name_index == 0 and e_value_offs == 0 and e_value_inum == 0:
                break
            name_end = off + 16 + e_name_len
            if name_end > n:
                break
            raw_name = buf[off + 16 : name_end]
            prefix = EXT4_XATTR_PREFIXES.get(e_name_index, f"idx{e_name_index}.")
            suffix = sanitize_bytes_name(raw_name)["text"]
            full_name = f"{prefix}{suffix}"

            val_bytes = b""
            if e_value_inum == 0 and e_value_size > 0:
                vstart = val_base + e_value_offs
                vend = vstart + e_value_size
                if 0 <= vstart <= vend <= n:
                    val_bytes = buf[vstart:vend]
            results.append({
                "name": full_name,
                "name_index": e_name_index,
                "value": val_bytes,
                "value_size": e_value_size,
                "location": location,
                "external_block": external_block,
            })
            step = ((16 + e_name_len + 3) // 4) * 4
            if step <= 0:
                break
            off += step
            count += 1
        return results

    def inspect_xattrs(self, inode: Dict[str, Any], file_path: str) -> None:
        all_xattrs: List[Dict[str, Any]] = []
        raw = inode["raw"]

        # 1. Inline xattrs inside 256-byte inode after 128 + i_extra_isize
        if self.inode_size > 128:
            ibody_start = 128 + inode["extra_isize"]
            if ibody_start + 4 <= len(raw):
                magic = struct.unpack_from("<I", raw, ibody_start)[0]
                if magic == 0xEA020000:
                    all_xattrs.extend(
                        self._parse_xattr_entries(
                            raw,
                            entry_start=ibody_start + 4,
                            val_base=ibody_start + 4,
                            location="inline",
                            external_block=None,
                        )
                    )

        # 2. External xattr block via i_file_acl
        acl_blk = inode["file_acl"]
        if acl_blk != 0:
            if acl_blk >= self.blocks_count:
                self.ctx.add_gap(
                    code="RESILIENCE_EXT4_OOB_BLOCK",
                    summary=f"External xattr block {acl_blk} out of bounds on inode #{inode['ino']}",
                    evidence={"partition": self.label, "inode": inode["ino"], "block": acl_blk},
                )
            else:
                blk = self.read_block(acl_blk)
                if blk is not None and len(blk) >= 32:
                    h_magic = struct.unpack_from("<I", blk, 0)[0]
                    if h_magic == 0xEA020000:
                        all_xattrs.extend(
                            self._parse_xattr_entries(
                                blk,
                                entry_start=32,
                                val_base=0,
                                location="external_block",
                                external_block=acl_blk,
                            )
                        )

        # 3. Evaluate extracted xattrs with 0% FPR on standard security/system xattrs
        is_system_path = any(file_path.startswith(p) for p in SYSTEM_PATH_PREFIXES)
        for xa in all_xattrs:
            xname = xa["name"]
            if xname in BENIGN_XATTR_NAMES:
                continue

            val = xa["value"]
            vsize = xa["value_size"]
            ent = round(_NATIVE.entropy(val), 4) if val else 0.0
            has_magic = (b"\x7fELF" in val) or (b"#!/" in val) or (b"MZ" in val[:2])
            non_printable = sum(1 for b in val if b < 0x20 and b not in (9, 10, 13) or b >= 0x7F)
            is_binary = (len(val) > 0 and (non_printable / len(val)) > 0.25)

            if xname.startswith("trusted.") or xname.startswith("user.") or xname.startswith("security."):
                # Note: legitimate security.* xattrs (capability, selinux, apparmor, ima, evm, SMACK64*)
                # were already allowlisted above via BENIGN_XATTR_NAMES! Any remaining security.* xattr
                # is a non-standard namespace (BYP-03).
                suspicious_payload = (vsize >= 64) or has_magic or is_binary or (len(val) >= 24 and ent >= 4.5)
                if is_system_path or xname.startswith("trusted.") or xname.startswith("security.") or suspicious_payload:
                    aliases = []
                    if vsize >= 128 or has_magic or ent >= 5.5:
                        aliases.append("EXT4_XATTR_LARGE_PAYLOAD")
                    self.ctx.add_finding(
                        code="EXT4_XATTR_UNEXPECTED_NAMESPACE",
                        severity="HIGH" if (xname.startswith(("trusted.", "security.")) or vsize >= 128 or has_magic) else "MEDIUM",
                        category="ext4",
                        summary=f"Suspicious {xa['location']} xattr '{xname}' ({vsize}B) on {file_path}",
                        evidence={
                            "partition": self.label,
                            "inode": inode["ino"],
                            "path": file_path,
                            "xattr_name": xname,
                            "location": xa["location"],
                            "external_block": xa["external_block"],
                            "value_size": vsize,
                            "entropy": ent,
                            "sha256": hashlib.sha256(val).hexdigest(),
                            "preview": sanitize_text_preview(val, 64),
                        },
                        aliases=aliases,
                    )
            elif vsize > 512:
                self.ctx.add_finding(
                    code="EXT4_XATTR_LARGE_PAYLOAD",
                    severity="MEDIUM",
                    category="ext4",
                    summary=f"Large unexpected xattr '{xname}' ({vsize}B) on {file_path}",
                    evidence={
                        "partition": self.label,
                        "inode": inode["ino"],
                        "path": file_path,
                        "xattr_name": xname,
                        "location": xa["location"],
                        "external_block": xa["external_block"],
                        "value_size": vsize,
                        "entropy": ent,
                        "sha256": hashlib.sha256(val).hexdigest(),
                    },
                )

    def inspect_file_tail_slack(
        self,
        inode: Dict[str, Any],
        extents: List[Tuple[int, int, int, bool]],
        file_path: str,
    ) -> None:
        """Inspect [i_size, ceil(i_size/block_size)*block_size) in last allocated block."""
        fsize = inode["size"]
        if fsize <= 0 or not extents:
            return
        bs = self.block_size
        used_in_last = fsize % bs
        if used_in_last == 0:
            return
        last_lblk = (fsize - 1) // bs

        # Locate physical block covering last_lblk
        target_pblk: Optional[int] = None
        for lblk, pblk, count, is_unwritten in extents:
            if is_unwritten:
                continue
            if lblk <= last_lblk < lblk + count:
                target_pblk = pblk + (last_lblk - lblk)
                break
        if target_pblk is None:
            return

        blk_data = self.read_block(target_pblk)
        if blk_data is None:
            return
        slack = blk_data[used_in_last:]
        nz = _NATIVE.count_nonzero(slack)
        if nz > 0:
            self.ctx.add_finding(
                code="EXT4_FILE_TAIL_SLACK",
                severity="HIGH",
                category="ext4",
                summary=f"Non-zero file tail slack ({nz} bytes) in ext4 file {file_path}",
                evidence={
                    "filesystem": "ext4",
                    "partition": self.label,
                    "inode": inode["ino"],
                    "path": file_path,
                    "physical_block": target_pblk,
                    "logical_size": fsize,
                    "block_size": bs,
                    "slack_length": len(slack),
                    "slack_bytes_nonzero": nz,
                    "entropy": round(_NATIVE.entropy(slack), 4),
                    "sha256": hashlib.sha256(slack).hexdigest(),
                    "preview": sanitize_text_preview(slack.lstrip(b"\x00"), 64),
                },
                aliases=["FS_FILE_TAIL_SLACK_NONZERO"],
            )

    def inspect_dirent_slack(
        self,
        blk_data: bytes,
        dir_ino: int,
        dir_path: str,
        phys_blk: int,
        entry_off: int,
        actual_min_len: int,
        rec_len: int,
    ) -> None:
        """Scan [entry_off + actual_min_len, entry_off + rec_len) for swallowed/hidden dirents."""
        slack_start = entry_off + actual_min_len
        slack_end = entry_off + rec_len
        if slack_end - slack_start < 12:
            return
        if _NATIVE.is_all_zero(blk_data[slack_start:slack_end]):
            return

        s_off = slack_start
        while s_off + 8 <= slack_end:
            h_ino, h_rec_len, h_name_len, h_ftype = struct.unpack_from("<IHBB", blk_data, s_off)
            # Skip ext4 metadata_csum directory tail (inode=0, rec_len=12, ftype=0xDE)
            if h_ino == 0 and h_ftype == 0xDE and h_rec_len == 12:
                break
            if (
                1 <= h_ino <= self.inodes_count
                and h_rec_len >= 8
                and (h_rec_len % 4) == 0
                and s_off + h_rec_len <= slack_end
                and 1 <= h_name_len <= 255
                and 8 + h_name_len <= h_rec_len
                and h_ftype <= 7
            ):
                raw_hname = blk_data[s_off + 8 : s_off + 8 + h_name_len]
                if b"\x00" not in raw_hname and raw_hname not in (b".", b".."):
                    # Verify target inode is still allocated or live (eliminates normal unlink FP!)
                    is_alloc = self.is_inode_allocated_in_bitmap(h_ino)
                    target_inode = self.read_inode(h_ino)
                    inode_live = (
                        target_inode is not None
                        and target_inode["mode"] != 0
                        and (is_alloc or (target_inode["dtime_raw"] == 0 and target_inode["links_count"] > 0))
                    )
                    if is_alloc or inode_live:
                        safe_hname = self.ctx.check_name_hygiene(raw_hname, f"{self.label}:{dir_path}(slack)")
                        payload_sha = None
                        payload_size = target_inode["size"] if target_inode else 0
                        if target_inode is not None and target_inode["type"] == 0x8000 and target_inode["size"] > 0:
                            exts, _ = self.get_extents_or_blocks(target_inode, f"{dir_path}/{safe_hname}(hidden)")
                            pdata = self.read_inode_data(target_inode, exts, max_bytes=256 * 1024)
                            if pdata:
                                payload_sha = hashlib.sha256(pdata).hexdigest()
                        self.ctx.add_finding(
                            code="EXT4_DIRENT_SLACK_HIDDEN",
                            severity="CRITICAL",
                            category="ext4",
                            summary=f"Hidden directory entry '{safe_hname}' (inode #{h_ino}) recovered from rec_len slack in {dir_path}",
                            evidence={
                                "partition": self.label,
                                "directory": dir_path,
                                "directory_inode": dir_ino,
                                "physical_block": phys_blk,
                                "offset_in_block": s_off,
                                "hidden_name": safe_hname,
                                "target_inode": h_ino,
                                "file_type": h_ftype,
                                "inode_allocated": is_alloc,
                                "target_size": payload_size,
                                "payload_sha256": payload_sha,
                            },
                            aliases=["EXT4_DIRENT_RECLEN_SLACK_HIDDEN_ENTRY"],
                            dedup_key=f"dirent_slack:{self.label}:{dir_ino}:{s_off}:{h_ino}",
                        )
                        s_off += h_rec_len
                        continue
            s_off += 4

    def inspect_jbd2_journal(self) -> None:
        """Read-only JBD2 journal dirty-state check and residual artifact scanner."""
        # 1. Check EXT4_FEATURE_INCOMPAT_RECOVER (0x0004)
        needs_recovery = bool(self.feature_incompat & 0x0004)
        if needs_recovery:
            self.ctx.add_gap(
                code="EXT4_DIRTY_JOURNAL",
                summary=f"Ext4 filesystem {self.label} has EXT4_FEATURE_INCOMPAT_RECOVER set (dirty/unclean journal)",
                evidence={
                    "partition": self.label,
                    "s_feature_incompat": f"0x{self.feature_incompat:08x}",
                    "s_state": f"0x{self.state:04x}",
                },
                aliases=["FS_DIRTY_UNCLEAN_WARNING", "DIRTY_JOURNAL_WARNING"],
                dedup_key=f"dirty_journal:{self.label}",
            )

        # 2. Read-only inspection of inode #8 (JBD2 Journal)
        if not (self.feature_compat & 0x0004):
            return
        j_ino = self.journal_inum if self.journal_inum >= 1 else 8
        j_inode = self.read_inode(j_ino)
        if j_inode is None or j_inode["mode"] == 0:
            return

        j_exts, _ = self.get_extents_or_blocks(j_inode, f"<journal:#{j_ino}>")
        if not j_exts:
            return

        # Build bounded logical -> physical map for journal blocks
        j_phys_map: Dict[int, int] = {}
        for lblk, pblk, count, is_unwritten in j_exts:
            if is_unwritten:
                continue
            for i in range(count):
                if lblk + i >= MAX_JBD2_SCAN_BLOCKS:
                    break
                j_phys_map[lblk + i] = pblk + i

        sb_pblk = j_phys_map.get(0)
        if sb_pblk is None:
            return
        jsb = self.read_block(sb_pblk)
        if jsb is None or len(jsb) < 64:
            return

        j_magic, j_blocktype, _j_seq = struct.unpack_from(">III", jsb, 0)
        if j_magic != 0xC03B3998 or j_blocktype not in (3, 4):
            return

        j_blksize, j_maxlen, j_first, _j_sequence, j_start = struct.unpack_from(">IIIII", jsb, 12)
        j_incompat = struct.unpack_from(">I", jsb, 40)[0]
        if j_start != 0:
            self.ctx.add_gap(
                code="EXT4_DIRTY_JOURNAL",
                summary=f"JBD2 journal inode #{j_ino} on {self.label} has active uncheckpointed log (s_start={j_start})",
                evidence={
                    "partition": self.label,
                    "journal_inode": j_ino,
                    "j_start": j_start,
                    "j_maxlen": j_maxlen,
                },
                aliases=["FS_DIRTY_UNCLEAN_WARNING", "DIRTY_JOURNAL_WARNING"],
                dedup_key=f"dirty_journal:{self.label}",
            )

        # Scan bounded JBD2 descriptor blocks for residual / reverted security artifacts (D4-10)
        # JBD2 tag size depends on feature flags (CSUM_V3 -> 16B, 64BIT -> 12B, default -> 8B)
        has_csum_v3 = bool(j_incompat & 0x10)
        has_j64 = bool(j_incompat & 0x02)
        tag_base_size = 16 if has_csum_v3 else (12 if has_j64 else 8)
        scan_limit = min(j_maxlen if j_maxlen > 0 else MAX_JBD2_SCAN_BLOCKS, MAX_JBD2_SCAN_BLOCKS)
        start_blk = j_first if (0 < j_first < scan_limit) else 1

        sensitive_journal_re = re.compile(
            rb"(NOPASSWD|ld\.so\.preload|/etc/sudoers|authorized_keys|ALL=\(ALL|#!/bin/|#!/usr/bin/|\x7fELF|insmod|bpftool|/(?:usr/)?lib[^\x00\n]*\.so(?:\.\d+)*|ssh-rsa |ssh-ed25519 )",
            re.I,
        )
        journal_is_dirty = needs_recovery or (j_start != 0)

        cur = start_blk
        while cur < scan_limit:
            pblk = j_phys_map.get(cur)
            if pblk is None:
                cur += 1
                continue
            blk = self.read_block(pblk)
            if blk is None or len(blk) < 32:
                cur += 1
                continue
            h_magic, h_type, h_seq = struct.unpack_from(">III", blk, 0)
            if h_magic == 0xC03B3998 and h_type == 1:  # JBD2_DESCRIPTOR_BLOCK
                # Parse journal_block_tag entries starting at offset 12
                toff = 12
                data_jblk = cur + 1
                tags_seen = 0
                while toff + tag_base_size <= len(blk) - 4 and tags_seen < 256 and data_jblk < scan_limit:
                    if has_csum_v3:
                        t_blocknr_lo, t_flags, t_blocknr_hi, _t_csum = struct.unpack_from(">IIII", blk, toff)
                        t_blocknr = t_blocknr_lo | (t_blocknr_hi << 32)
                    else:
                        t_blocknr_lo, _t_csum, t_flags = struct.unpack_from(">IHH", blk, toff)
                        t_blocknr = t_blocknr_lo
                        if has_j64:
                            t_blocknr_hi = struct.unpack_from(">I", blk, toff + 8)[0]
                            t_blocknr |= (t_blocknr_hi << 32)

                    # Read associated journaled data block
                    dpblk = j_phys_map.get(data_jblk)
                    if dpblk is not None:
                        jdata = self.read_block(dpblk)
                        if jdata is not None and not _NATIVE.is_all_zero(jdata):
                            # Compare against current main-FS block at t_blocknr
                            cur_fs_blk = self.read_block(t_blocknr) if t_blocknr < self.blocks_count else None
                            differs_from_main = (cur_fs_blk is None) or (cur_fs_blk != jdata)
                            sens_match = sensitive_journal_re.search(jdata)
                            dirty_divergent = (
                                journal_is_dirty
                                and differs_from_main
                                and cur_fs_blk is not None
                                and not _NATIVE.is_all_zero(cur_fs_blk)
                            )
                            if (differs_from_main and sens_match is not None) or dirty_divergent:
                                self.ctx.add_finding(
                                    code="EXT4_JOURNAL_RESIDUAL_ARTIFACT",
                                    severity="HIGH",
                                    category="ext4",
                                    summary=(
                                        f"Reverted/residual artifact recovered from JBD2 journal tx #{h_seq} "
                                        f"(target block {t_blocknr}) on {self.label}"
                                    ),
                                    evidence={
                                        "partition": self.label,
                                        "journal_tx_seq": h_seq,
                                        "journal_block": data_jblk,
                                        "target_fs_block": t_blocknr,
                                        "dirty_journal_divergent": dirty_divergent,
                                        "matched_token": sanitize_text_preview(sens_match.group(0), 64) if sens_match else None,
                                        "sha256": hashlib.sha256(jdata).hexdigest(),
                                        "preview": sanitize_text_preview(jdata.lstrip(b"\x00"), 96),
                                    },
                                    dedup_key=f"jbd2_res:{self.label}:{h_seq}:{t_blocknr}",
                                )

                    tags_seen += 1
                    data_jblk += 1
                    is_same_uuid = bool(t_flags & 0x0002)
                    is_last_tag = bool(t_flags & 0x0008)
                    toff += tag_base_size + (0 if is_same_uuid else 16)
                    if is_last_tag:
                        break
                cur = data_jblk
                continue
            cur += 1

    def analyze_directory_macb_and_inodes(self, dir_path: str, records: List[Dict[str, Any]]) -> None:
        """
        H4: 4-Timestamp MACB Timestomping & Sibling Inode-Order Outlier Detector.
        Carefully calibrated for 0% FPR on clean images (NEG-06) and real distro trees.
        """
        if not records:
            return

        n_recs = len(records)
        # Sibling distributions
        mtime_before_crtime_cnt = sum(
            1 for r in records if r["has_crtime"] and r["crtime_s"] > 0 and r["mtime_s"] > 0 and (r["crtime_s"] - r["mtime_s"] > 2)
        )
        mtime_before_mkfs_cnt = sum(
            1 for r in records if self.mkfs_time > 0 and r["mtime_s"] > 0 and r["mtime_s"] < self.mkfs_time - 60
        )
        skew_cnt = sum(
            1 for r in records if r["ctime_s"] > 0 and r["mtime_s"] > 0 and (r["ctime_s"] - r["mtime_s"] > 86400)
        )
        nonzero_mtime_ns_cnt = sum(1 for r in records if r["mtime_ns"] != 0)

        # Sibling inode-number & timestamp baselines (require >= 5 siblings for statistical stability)
        q1_ino = med_ino = q3_ino = 0.0
        fence_hi = 0.0
        med_crtime = med_mtime = med_ctime = 0.0
        if n_recs >= 5:
            sorted_inos = sorted(r["ino"] for r in records)
            q1_ino, med_ino, q3_ino = _median_and_quartiles(sorted_inos)
            iqr = max(q3_ino - q1_ino, 1.0)
            fence_hi = q3_ino + max(3.0 * iqr, 50.0)
            cr_vals = sorted(r["crtime_s"] for r in records if r["has_crtime"] and r["crtime_s"] > 0)
            mt_vals = sorted(r["mtime_s"] for r in records if r["mtime_s"] > 0)
            ct_vals = sorted(r["ctime_s"] for r in records if r["ctime_s"] > 0)
            if cr_vals:
                _, med_crtime, _ = _median_and_quartiles(cr_vals)
            if mt_vals:
                _, med_mtime, _ = _median_and_quartiles(mt_vals)
            if ct_vals:
                _, med_ctime, _ = _median_and_quartiles(ct_vals)

        for r in records:
            macb = {
                "mtime_s": r["mtime_s"], "mtime_ns": r["mtime_ns"],
                "atime_s": r["atime_s"], "atime_ns": r["atime_ns"],
                "ctime_s": r["ctime_s"], "ctime_ns": r["ctime_ns"],
                "crtime_s": r["crtime_s"], "crtime_ns": r["crtime_ns"],
                "s_mkfs_time": self.mkfs_time,
            }

            # 1. mtime < crtime OR mtime < s_mkfs_time (outlier-gated for 0% FPR on bulk dpkg unpacks)
            before_crtime = r["has_crtime"] and r["crtime_s"] > 0 and r["mtime_s"] > 0 and (r["crtime_s"] - r["mtime_s"] > 2)
            before_mkfs = self.mkfs_time > 0 and r["mtime_s"] > 0 and (r["mtime_s"] < self.mkfs_time - 60)

            cr_outlier = before_crtime and (n_recs < 5 or (mtime_before_crtime_cnt / n_recs) < 0.30)
            mkfs_outlier = before_mkfs and (n_recs < 5 or (mtime_before_mkfs_cnt / n_recs) < 0.30)

            if cr_outlier:
                self.ctx.add_finding(
                    code="EXT4_TIMESTOMP_MTIME_BEFORE_CRTIME",
                    severity="HIGH",
                    category="ext4",
                    summary=f"Timestomping detected on {r['path']}: mtime precedes crtime",
                    evidence={
                        "partition": self.label,
                        "inode": r["ino"],
                        "path": r["path"],
                        "mtime_before_crtime": before_crtime,
                        "mtime_before_mkfs_time": before_mkfs,
                        "macb": macb,
                    },
                )
            if mkfs_outlier:
                self.ctx.add_finding(
                    code="EXT4_TIMESTOMP_MTIME_BEFORE_MKFS",
                    severity="HIGH",
                    category="ext4",
                    summary=f"Timestomping detected on {r['path']}: mtime precedes filesystem s_mkfs_time",
                    evidence={
                        "partition": self.label,
                        "inode": r["ino"],
                        "path": r["path"],
                        "mtime_before_crtime": before_crtime,
                        "mtime_before_mkfs_time": before_mkfs,
                        "macb": macb,
                    },
                )

            # 2. Zeroed nanoseconds relative to ctime_ns/crtime_ns or sibling distribution (D4-06 & BYP-04 UTIME_OMIT)
            zeroed_nsec = False
            if r["has_extra_ts"]:
                if r["mtime_ns"] == 0 and r["atime_ns"] == 0 and r["ctime_ns"] != 0:
                    zeroed_nsec = True
                elif n_recs >= 3 and r["mtime_ns"] == 0 and (nonzero_mtime_ns_cnt / n_recs) >= 0.70:
                    zeroed_nsec = True
                elif (
                    r["mtime_ns"] == 0
                    and r["ctime_ns"] != 0
                    and r["has_crtime"]
                    and r["crtime_ns"] != 0
                    and (n_recs == 1 or (nonzero_mtime_ns_cnt / n_recs) >= 0.50)
                ):
                    zeroed_nsec = True

            if zeroed_nsec:
                self.ctx.add_finding(
                    code="EXT4_TIMESTOMP_ZEROED_NSEC",
                    severity="HIGH",
                    category="ext4",
                    summary=f"Zeroed mtime/atime nanoseconds on {r['path']} contradicting ctime/siblings",
                    evidence={
                        "partition": self.label,
                        "inode": r["ino"],
                        "path": r["path"],
                        "sibling_count": n_recs,
                        "siblings_with_nonzero_mtime_ns": nonzero_mtime_ns_cnt,
                        "macb": macb,
                    },
                )

            # 3. ctime - mtime > 86400s combined with zeroed nsec or outlier relative to siblings
            has_skew = r["ctime_s"] > 0 and r["mtime_s"] > 0 and (r["ctime_s"] - r["mtime_s"] > 86400)
            if has_skew and (zeroed_nsec or cr_outlier or mkfs_outlier or n_recs < 5 or (skew_cnt / n_recs) < 0.30):
                self.ctx.add_finding(
                    code="EXT4_TIMESTOMP_CTIME_MTIME_SKEW",
                    severity="HIGH",
                    category="ext4",
                    summary=f"Large ctime-mtime skew ({r['ctime_s'] - r['mtime_s']}s) on {r['path']}",
                    evidence={
                        "partition": self.label,
                        "inode": r["ino"],
                        "path": r["path"],
                        "skew_seconds": r["ctime_s"] - r["mtime_s"],
                        "zeroed_nsec": zeroed_nsec,
                        "macb": macb,
                    },
                )

            # 4. Sibling Inode-Order Outlier + Timestamp Contradiction (D4-07A & BYP-04 sub-hour ctime drift)
            if n_recs >= 5 and r["ino"] > fence_hi and (r["ino"] - med_ino) >= 100:
                cr_newer_than_sibs = (
                    r["has_crtime"] and med_crtime > 0 and (r["crtime_s"] - med_crtime > 3600)
                )
                ct_newer_than_sibs = (med_ctime > 0 and (r["ctime_s"] - med_ctime > 3600))
                mtime_backdated = (
                    (r["has_crtime"] and r["crtime_s"] > 0 and (r["crtime_s"] - r["mtime_s"] > 3600))
                    or (r["ctime_s"] > 0 and (r["ctime_s"] - r["mtime_s"] > 3600))
                    or (med_mtime > 0 and abs(r["mtime_s"] - med_mtime) <= 86400 and (cr_newer_than_sibs or ct_newer_than_sibs))
                )
                # Subtle forged-crtime/mtime drift on massive IQR inode outlier (BYP-04):
                # ctime > mtime + 300s AND ctime > sibling median + 300s while mtime mimics siblings
                ct_drift_from_mtime = (r["ctime_s"] > 0 and r["mtime_s"] > 0 and (r["ctime_s"] - r["mtime_s"] > 300))
                ct_newer_subtle = (med_ctime > 0 and (r["ctime_s"] - med_ctime > 300))
                mtime_mimics_sibs = (med_mtime > 0 and abs(r["mtime_s"] - med_mtime) <= 3600)
                subtle_outlier_drift = ct_drift_from_mtime and ct_newer_subtle and mtime_mimics_sibs

                if ((cr_newer_than_sibs or ct_newer_than_sibs or zeroed_nsec) and mtime_backdated) or subtle_outlier_drift:
                    self.ctx.add_finding(
                        code="EXT4_INODE_ORDER_OUTLIER",
                        severity="HIGH",
                        category="ext4",
                        summary=(
                            f"Inode allocation outlier #{r['ino']} (sibling median={med_ino:.1f}) "
                            f"with backdated mtime on {r['path']}"
                        ),
                        evidence={
                            "partition": self.label,
                            "inode": r["ino"],
                            "path": r["path"],
                            "directory": dir_path,
                            "sibling_count": n_recs,
                            "sibling_inode_q1": q1_ino,
                            "sibling_inode_median": med_ino,
                            "sibling_inode_q3": q3_ino,
                            "upper_fence": round(fence_hi, 2),
                            "sibling_median_crtime": med_crtime,
                            "sibling_median_mtime": med_mtime,
                            "sibling_median_ctime": med_ctime,
                            "macb": macb,
                        },
                    )

    def scan(self) -> None:
        if not self.load_superblock():
            return

        # 1. JBD2 Journal Dirty & Residual Artifact Check
        self.inspect_jbd2_journal()

        # 2. Iterative Directory Tree Walk starting at root inode #2
        reachable_inodes: Set[int] = {2}
        visited_dirs: Set[int] = set()
        queued_or_visited_dirs: Set[int] = {2}
        scanned_file_inodes: Set[int] = set()  # Hardlink deduplication (D6-09)
        queue: deque[Tuple[int, str, int, int]] = deque([(2, "", 0, 2)])
        total_entries = 0

        while queue:
            dir_ino, dir_path, depth, parent_ino = queue.popleft()
            if dir_ino in visited_dirs:
                self.ctx.add_gap(
                    code="RESILIENCE_EXT4_DIR_CYCLE",
                    summary=f"Circular ext4 directory reference to inode #{dir_ino} at {dir_path or '/'}",
                    evidence={"partition": self.label, "dir_inode": dir_ino, "path": dir_path or "/"},
                    dedup_key=f"ext4_dir_cycle:{self.label}:{dir_ino}",
                )
                continue
            if depth > MAX_DIR_DEPTH:
                self.ctx.add_gap(
                    code="RESILIENCE_DIR_DEPTH_EXCEEDED",
                    summary=f"Ext4 directory recursion depth > {MAX_DIR_DEPTH} at {dir_path}",
                    evidence={"partition": self.label, "path": dir_path[:256], "depth": depth, "inode": dir_ino},
                )
                continue
            visited_dirs.add(dir_ino)

            dir_inode = self.read_inode(dir_ino)
            if dir_inode is None or dir_inode["type"] != 0x4000:
                continue
            self.ctx.stats["dirs_inspected"] += 1
            self.inspect_xattrs(dir_inode, dir_path or "/")

            is_htree = bool(dir_inode["flags"] & 0x00001000)
            dir_exts, _ = self.get_extents_or_blocks(dir_inode, dir_path or "/")

            dir_file_records: List[Dict[str, Any]] = []

            for lblk, pblk, count, is_unwritten in dir_exts:
                if is_unwritten:
                    continue
                for bi in range(count):
                    cur_lblk = lblk + bi
                    cur_pblk = pblk + bi
                    blk_data = self.read_block(cur_pblk)
                    if blk_data is None:
                        continue

                    # Skip HTree internal index blocks (fake dirent inode=0, rec_len=block_size)
                    if is_htree and cur_lblk > 0:
                        f_ino, f_rlen, f_nlen, f_ft = struct.unpack_from("<IHBB", blk_data, 0)
                        if f_ino == 0 and f_rlen == self.block_size and f_nlen == 0 and f_ft == 0:
                            continue

                    off = 0
                    bs = self.block_size
                    while off + 8 <= bs:
                        e_ino, e_rlen, e_nlen, e_ft = struct.unpack_from("<IHBB", blk_data, off)
                        if e_rlen == 0xFFFF and bs == 65536:
                            e_rlen = 65536
                        if e_rlen < 8 or (e_rlen % 4) != 0 or off + e_rlen > bs:
                            self.ctx.add_gap(
                                code="MALFORMED_EXT4_DIRENT",
                                summary=f"Malformed ext4 directory entry rec_len={e_rlen} in {dir_path or '/'}",
                                evidence={"partition": self.label, "dir_inode": dir_ino, "block": cur_pblk, "offset": off},
                            )
                            break

                        # Ext4 metadata checksum tail entry (ftype=0xDE)
                        if e_ino == 0 and e_ft == 0xDE and e_rlen == 12:
                            break

                        # Skip HTree dx_root body after ".." in logical block 0
                        is_htree_root_dotdot = is_htree and cur_lblk == 0 and off == 12

                        if e_ino == 0:
                            # Unused/placeholder directory entry (including 2nd-level dir blocks; BYP-03):
                            # inspect its [off + 8 .. off + e_rlen) slack for hidden live dirents!
                            if not is_htree_root_dotdot and e_rlen >= 20:
                                self.inspect_dirent_slack(
                                    blk_data, dir_ino, dir_path or "/", cur_pblk,
                                    off, 8, e_rlen,
                                )
                        elif e_nlen > 0 and 8 + e_nlen <= e_rlen:
                            raw_name = blk_data[off + 8 : off + 8 + e_nlen]
                            actual_min_len = ((8 + e_nlen + 3) // 4) * 4

                            # Active entry rec_len slack recovery (D4-02)
                            if not is_htree_root_dotdot and e_rlen > actual_min_len:
                                self.inspect_dirent_slack(
                                    blk_data, dir_ino, dir_path or "/", cur_pblk,
                                    off, actual_min_len, e_rlen,
                                )

                            if raw_name == b".":
                                if e_ino != dir_ino:
                                    self.ctx.add_gap(
                                        code="RESILIENCE_EXT4_DIR_CYCLE",
                                        summary=f"Corrupt '.' entry in {dir_path or '/'} (inode #{e_ino} != #{dir_ino})",
                                        evidence={"partition": self.label, "dir_inode": dir_ino, "dot_inode": e_ino, "path": dir_path or "/"},
                                        dedup_key=f"ext4_dir_cycle_dot:{self.label}:{dir_ino}",
                                    )
                            elif raw_name == b"..":
                                if dir_ino != 2 and (e_ino == dir_ino or e_ino != parent_ino):
                                    self.ctx.add_gap(
                                        code="RESILIENCE_EXT4_DIR_CYCLE",
                                        summary=f"Circular/corrupt '..' entry in {dir_path or '/'} (points to #{e_ino}, expected #{parent_ino})",
                                        evidence={"partition": self.label, "dir_inode": dir_ino, "dotdot_inode": e_ino, "expected_parent": parent_ino, "path": dir_path or "/"},
                                        dedup_key=f"ext4_dir_cycle_dotdot:{self.label}:{dir_ino}",
                                    )
                            else:
                                total_entries += 1
                                if total_entries > MAX_ENTRIES_PER_VOL:
                                    self.ctx.add_gap(
                                        code="RESILIENCE_ENTRY_CAP_EXCEEDED",
                                        summary=f"Ext4 entry cap ({MAX_ENTRIES_PER_VOL}) reached on {self.label}",
                                        evidence={"partition": self.label},
                                    )
                                    return

                                safe_name = self.ctx.check_name_hygiene(raw_name, f"{self.label}:{dir_path or '/'}")
                                full_path = f"{dir_path}/{safe_name}" if dir_path else f"/{safe_name}"
                                reachable_inodes.add(e_ino)

                                if len(full_path) > MAX_PATH_LENGTH:
                                    self.ctx.add_gap(
                                        code="RESILIENCE_PATH_LENGTH_EXCEEDED",
                                        summary=f"Ext4 path length ({len(full_path)}) > {MAX_PATH_LENGTH}",
                                        evidence={"partition": self.label, "path_prefix": full_path[:256], "length": len(full_path)},
                                        dedup_key=f"ext4_pathlen:{self.label}:{e_ino}",
                                    )
                                    off += e_rlen
                                    continue

                                child_inode = self.read_inode(e_ino)
                                if child_inode is not None:
                                    ctype = child_inode["type"]
                                    if ctype == 0x4000:  # Directory
                                        if e_ino == dir_ino or e_ino in visited_dirs or e_ino in queued_or_visited_dirs:
                                            self.ctx.add_gap(
                                                code="RESILIENCE_EXT4_DIR_CYCLE",
                                                summary=f"Circular ext4 directory link {full_path} -> inode #{e_ino} (parent #{dir_ino})",
                                                evidence={
                                                    "partition": self.label,
                                                    "path": full_path,
                                                    "dir_inode": dir_ino,
                                                    "target_inode": e_ino,
                                                },
                                                dedup_key=f"ext4_dir_cycle:{self.label}:{dir_ino}:{e_ino}",
                                            )
                                        else:
                                            queued_or_visited_dirs.add(e_ino)
                                            queue.append((e_ino, full_path, depth + 1, dir_ino))
                                    elif ctype == 0xA000:  # Symlink (NEVER follow; check boot-config escape)
                                        self._inspect_symlink(child_inode, full_path)
                                    elif ctype == 0x8000:  # Regular file
                                        dir_file_records.append({
                                            "ino": e_ino,
                                            "path": full_path,
                                            "atime_s": child_inode["atime_s"],
                                            "atime_ns": child_inode["atime_ns"],
                                            "mtime_s": child_inode["mtime_s"],
                                            "mtime_ns": child_inode["mtime_ns"],
                                            "ctime_s": child_inode["ctime_s"],
                                            "ctime_ns": child_inode["ctime_ns"],
                                            "crtime_s": child_inode["crtime_s"],
                                            "crtime_ns": child_inode["crtime_ns"],
                                            "has_crtime": child_inode["has_crtime"],
                                            "has_extra_ts": child_inode["has_extra_ts"],
                                        })
                                        if e_ino not in scanned_file_inodes:
                                            scanned_file_inodes.add(e_ino)
                                            self.ctx.stats["files_inspected"] += 1
                                            self.inspect_xattrs(child_inode, full_path)
                                            f_exts, _ = self.get_extents_or_blocks(child_inode, full_path)
                                            self.inspect_file_tail_slack(child_inode, f_exts, full_path)

                                            # Audit boot configs & EFI files on ext4 (/boot, /etc/ld.so.preload)
                                            low_p = full_path.lower()
                                            if (
                                                low_p.endswith(".efi")
                                                or low_p.endswith("/grub.cfg")
                                                or low_p.endswith("/grubenv")
                                                or low_p.endswith("/loader/loader.conf")
                                                or ("/loader/entries/" in low_p and low_p.endswith(".conf"))
                                            ):
                                                fdata = self.read_inode_data(child_inode, f_exts, MAX_FILE_READ_BYTES)
                                                if fdata:
                                                    dispatch_boot_artifact(self.ctx, full_path, fdata)
                                            elif low_p == "/etc/ld.so.preload" and child_inode["size"] > 0:
                                                fdata = self.read_inode_data(child_inode, f_exts, 65536)
                                                if fdata.strip():
                                                    self.ctx.add_finding(
                                                        code="PERSISTENCE_LD_SO_PRELOAD",
                                                        severity="CRITICAL",
                                                        category="ext4",
                                                        summary=f"Non-empty /etc/ld.so.preload detected on {self.label}",
                                                        evidence={
                                                            "partition": self.label,
                                                            "inode": e_ino,
                                                            "content": sanitize_text_preview(fdata, 256),
                                                        },
                                                    )
                        off += e_rlen

            # Run H4 MACB & sibling inode-order analysis on this directory's regular files
            self.analyze_directory_macb_and_inodes(dir_path or "/", dir_file_records)

        # 3. Inspect s_last_orphan Active Orphan Chain (D4-01A)
        reported_orphans: Set[int] = set()
        if self.last_orphan != 0:
            cur_orphan = self.last_orphan
            orphan_steps = 0
            while 1 <= cur_orphan <= self.inodes_count and cur_orphan not in reported_orphans and orphan_steps < 4096:
                reported_orphans.add(cur_orphan)
                orphan_steps += 1
                oinode = self.read_inode(cur_orphan)
                if oinode is None:
                    break
                oexts, _ = self.get_extents_or_blocks(oinode, f"<orphan:#{cur_orphan}>")
                odata = self.read_inode_data(oinode, oexts, max_bytes=1024 * 1024)
                self.ctx.add_finding(
                    code="EXT4_ORPHAN_INODE_ACTIVE",
                    severity="HIGH",
                    category="ext4",
                    summary=f"Active orphan inode #{cur_orphan} in s_last_orphan list (size={oinode['size']}B) on {self.label}",
                    evidence={
                        "partition": self.label,
                        "inode": cur_orphan,
                        "i_size": oinode["size"],
                        "i_blocks": oinode["blocks_512"],
                        "i_links_count": oinode["links_count"],
                        "physical_blocks": [e[1] for e in oexts[:16]],
                        "has_elf_magic": odata.startswith(b"\x7fELF"),
                        "sha256": hashlib.sha256(odata).hexdigest() if odata else None,
                        "preview": sanitize_text_preview(odata, 96) if odata else "",
                    },
                )
                # Next orphan inode is stored in raw i_dtime field
                nxt_orphan = oinode["dtime_raw"]
                if nxt_orphan == 0 or nxt_orphan > self.inodes_count:
                    break
                cur_orphan = nxt_orphan

        # 4. Inode Bitmap vs Reachable Tree Reconciliation
        #    Covers BOTH normal detached inodes (>= 11; D4-01B) AND abused reserved inodes (1..10, e.g. #5; BYP-03)
        has_journal_feat = bool(self.feature_compat & 0x0004)
        has_resize_feat = bool(self.feature_compat & 0x0010)
        j_ino_skip = (self.journal_inum if self.journal_inum >= 1 else 8) if has_journal_feat else -1

        for g_idx, grp in enumerate(self.groups):
            bmap = self.inode_bitmaps.get(g_idx)
            if bmap is None:
                bmap = self.read_block(grp["inode_bitmap"]) or b""
                self.inode_bitmaps[g_idx] = bmap
            if not bmap:
                continue

            max_bits = min(self.inodes_per_group, len(bmap) * 8)
            for byte_i in range((max_bits + 7) // 8):
                val = bmap[byte_i]
                if val == 0:
                    continue
                for bit in range(8):
                    if not (val & (1 << bit)):
                        continue
                    local_idx = byte_i * 8 + bit
                    if local_idx >= max_bits:
                        break
                    ino = g_idx * self.inodes_per_group + local_idx + 1
                    if ino < 1 or ino > self.inodes_count:
                        continue
                    if ino in reachable_inodes or ino in reported_orphans:
                        continue
                    if ino == j_ino_skip:
                        continue

                    dinode = self.read_inode(ino)
                    if dinode is None or dinode["mode"] == 0:
                        continue

                    # Skip legitimate ext4 online resize_inode (#7) when feature is set and it uses legacy indirect blocks
                    if ino == 7 and has_resize_feat and not (dinode["flags"] & 0x00080000):
                        continue

                    is_reserved = ino < max(self.first_ino, 11)
                    if dinode["size"] > 0 or dinode["blocks_512"] > 0 or (not is_reserved and dinode["links_count"] == 0):
                        dexts, _ = self.get_extents_or_blocks(dinode, f"<detached:#{ino}>")
                        ddata = self.read_inode_data(dinode, dexts, max_bytes=1024 * 1024)
                        self.ctx.add_finding(
                            code="EXT4_UNREACHABLE_ALLOCATED_INODE",
                            severity="CRITICAL" if (ddata.startswith(b"\x7fELF") or ddata.startswith(b"#!") or is_reserved) else "HIGH",
                            category="ext4",
                            summary=(
                                f"Detached/unreachable allocated {'reserved ' if is_reserved else ''}inode #{ino} "
                                f"(size={dinode['size']}B, links={dinode['links_count']}) on {self.label}"
                            ),
                            evidence={
                                "partition": self.label,
                                "inode": ino,
                                "reserved_inode": is_reserved,
                                "i_size": dinode["size"],
                                "i_blocks": dinode["blocks_512"],
                                "i_links_count": dinode["links_count"],
                                "i_mode": f"0o{dinode['mode']:06o}",
                                "physical_blocks": [e[1] for e in dexts[:16]],
                                "has_elf_magic": ddata.startswith(b"\x7fELF"),
                                "sha256": hashlib.sha256(ddata).hexdigest() if ddata else None,
                                "preview": sanitize_text_preview(ddata, 96) if ddata else "",
                            },
                            aliases=["CV_ORPHAN_INODE_EXEC"] if (ddata.startswith(b"\x7fELF") or ddata.startswith(b"#!")) else None,
                        )

    def _inspect_symlink(self, inode: Dict[str, Any], full_path: str) -> None:
        # Read symlink target safely without ever following it
        if inode["blocks_512"] == 0 and inode["size"] <= 60:
            raw_target = inode["i_block"][: inode["size"]]
        else:
            exts, _ = self.get_extents_or_blocks(inode, full_path)
            raw_target = self.read_inode_data(inode, exts, max_bytes=4096)

        safe_target = sanitize_bytes_name(raw_target)["text"]
        sensitive_paths = (
            "/boot/grub/grub.cfg", "/boot/grub/grubenv", "/etc/crypttab",
            "/etc/fstab", "/etc/sudoers", "/etc/ld.so.preload",
        )
        if full_path.lower() in sensitive_paths:
            if safe_target.startswith("/proc/") or safe_target.count("../") >= 3 or safe_target.startswith("/etc/passwd"):
                self.ctx.add_finding(
                    code="OFFLINE_SYMLINK_ESCAPE_ATTEMPT",
                    severity="HIGH",
                    category="boot_chain",
                    summary=f"Sensitive config {full_path} replaced with escaping symlink -> {safe_target}",
                    evidence={"partition": self.label, "path": full_path, "symlink_target": safe_target},
                )


def scan_ext4_partition(ctx: ScanContext, pslice: PartitionSlice, partition_label: str = "ext4") -> None:
    vol = Ext4Volume(ctx, pslice, partition_label)
    vol.scan()


# =============================================================================
# Image & Partition Format Auto-Detection
# =============================================================================

def _looks_like_fat32_vbr(sec0: bytes) -> bool:
    if len(sec0) < 512:
        return False
    has_sig = (sec0[510:512] == b"\x55\xaa")
    has_jmp = sec0[0] in (0xEB, 0xE9)
    has_fat32_str = (sec0[82:87] == b"FAT32") or (sec0[54:57] == b"FAT")
    oem = sec0[3:11]
    has_fat_oem = any(oem.startswith(p) for p in (b"mkfs.fat", b"MSDOS", b"MSWIN", b"BSD", b"IBM", b"FRDOS"))
    if has_fat32_str:
        return True
    if has_sig and has_jmp and has_fat_oem:
        return True
    if has_sig and has_jmp:
        byts = struct.unpack_from("<H", sec0, 11)[0]
        spc = sec0[13]
        nfats = sec0[16]
        fatsz32 = struct.unpack_from("<I", sec0, 36)[0]
        if byts in (512, 1024, 2048, 4096) and spc in (1, 2, 4, 8, 16, 32, 64, 128) and nfats in (1, 2) and fatsz32 > 0:
            return True
    return False


def _looks_like_mbr_partition_table(sec0: bytes, total_size: int) -> bool:
    if len(sec0) < 512 or sec0[510:512] != b"\x55\xaa":
        return False
    total_lbas = total_size // 512
    valid_parts = 0
    for i in range(4):
        ent = sec0[446 + i * 16 : 446 + (i + 1) * 16]
        boot_flag = ent[0]
        ptype = ent[4]
        start_lba, num_secs = struct.unpack_from("<II", ent, 8)
        if ptype == 0:
            continue
        if boot_flag not in (0x00, 0x80):
            return False
        if start_lba > 0 and num_secs > 0 and start_lba + num_secs <= total_lbas:
            valid_parts += 1
        else:
            return False
    return valid_parts > 0


def _detect_partition_fs(pslice: PartitionSlice) -> str:
    # Check Ext4 superblock magic 0xEF53 at byte offset 1024 + 56
    sb_magic = pslice.pread(1024 + 56, 2)
    if len(sb_magic) == 2 and struct.unpack("<H", sb_magic)[0] == 0xEF53:
        return "ext4"
    sec0 = pslice.pread(0, 512)
    if _looks_like_fat32_vbr(sec0):
        return "fat32"
    return "unknown"


# =============================================================================
# Top-Level Public API: scan_image(path) -> dict
# =============================================================================

def scan_image(path: str) -> Dict[str, Any]:
    """
    Scan a raw disk image (GPT/MBR), standalone FAT32 partition image,
    standalone ext4 partition image, or standalone PE32+ (.efi) binary.
    Strictly read-only (O_RDONLY) and zero-mount.
    """
    t0 = time.monotonic()
    with RawImageReader(path) as reader:
        ctx = ScanContext(path, reader.size)

        if reader.size < 512:
            # Allow standalone tiny malformed PE (.efi) if it starts with MZ
            head = reader.pread(0, reader.size)
            if head.startswith(b"MZ"):
                ctx.image_type = "pe32_efi"
                analyze_pe32_efi(ctx, head, path)
            else:
                ctx.add_gap(
                    code="RESILIENCE_TRUNCATED_IMAGE",
                    summary=f"Image is empty or truncated ({reader.size} bytes < 512B sector)",
                    evidence={"size": reader.size},
                )
            return ctx.build_report(time.monotonic() - t0, reader.bytes_read)

        sec0 = reader.pread(0, 512)
        sec1 = reader.pread(512, 512)
        ext4_magic = reader.pread(1024 + 56, 2)
        has_protective_ee = (
            sec0[510:512] == b"\x55\xaa"
            and any(sec0[446 + i * 16 + 4] == 0xEE for i in range(4))
        )

        # Priority 1: GPT Disk (EFI PART at LBA 1 or Protective MBR 0xEE)
        if sec1[0:8] == b"EFI PART" or has_protective_ee:
            _scan_gpt_disk(ctx, reader, sector_size=512)
        # Priority 2: Standalone Ext4 Partition (0xEF53 at offset 1080)
        elif len(ext4_magic) == 2 and struct.unpack("<H", ext4_magic)[0] == 0xEF53:
            ctx.image_type = "ext4_partition"
            pslice = PartitionSlice(reader, 0, reader.size, name="ext4_root")
            scan_ext4_partition(ctx, pslice, partition_label="ext4_root")
        # Priority 3: Standalone FAT32 Partition
        elif _looks_like_fat32_vbr(sec0):
            ctx.image_type = "fat32_partition"
            pslice = PartitionSlice(reader, 0, reader.size, name="fat32_root")
            scan_fat32_partition(ctx, pslice, partition_label="fat32_root")
        # Priority 4: Legacy MBR Disk
        elif _looks_like_mbr_partition_table(sec0, reader.size):
            _scan_mbr_disk(ctx, reader, sector_size=512)
        # Priority 5: Standalone UEFI PE32+ (.efi) binary
        elif sec0[0:2] == b"MZ":
            ctx.image_type = "pe32_efi"
            data = reader.pread(0, min(reader.size, MAX_FILE_READ_BYTES))
            analyze_pe32_efi(ctx, data, sanitize_bytes_name(os.fsencode(path))["text"])
        else:
            ctx.add_gap(
                code="RESILIENCE_TRUNCATED_IMAGE",
                summary="Unrecognized, corrupt, or truncated raw disk/filesystem image",
                evidence={"size": reader.size, "head_hex": sec0[:16].hex()},
            )

        return ctx.build_report(time.monotonic() - t0, reader.bytes_read)


# =============================================================================
# CLI Entrypoint
# =============================================================================

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hearthboot_rawfs.py",
        description="HearthBoot Zero-Mount Pure-Userspace Read-Only Raw Disk Forensic Scanner",
    )
    parser.add_argument("image_path", help="Path to raw disk, FAT32, ext4, or .efi image")
    parser.add_argument("--json-out", metavar="FILE", help="Write canonical RFC 8259 JSON report to FILE")
    args = parser.parse_args(argv)

    try:
        report = scan_image(args.image_path)
    except OSError as exc:
        err_msg = (
            f"[Errno {exc.errno}] {exc.strerror or 'OS error'}: {sanitize_bytes_name(os.fsencode(exc.filename))['text']}"
            if exc.filename is not None
            else sanitize_bytes_name(os.fsencode(str(exc)))["text"]
        )
        err_report = _sanitize_obj_rfc8259({
            "schema_version": "1.0.0",
            "engine": "hearthboot_rawfs",
            "verdict": "INCOMPLETE_GAP",
            "exit_code": 2,
            "gaps_present": True,
            "indicators": ["INCOMPLETE_GAP", "IO_OPEN_ERROR"],
            "findings": [],
            "gaps": [{"code": "IO_OPEN_ERROR", "summary": err_msg, "evidence": {}}],
        })
        payload = json.dumps(err_report, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as fh:
                fh.write(payload + "\n")
        print(payload)
        return 2

    payload = json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False)
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            fh.write(payload + "\n")
    else:
        print(payload)

    return int(report["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
