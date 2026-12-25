#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""HearthProbe-Py v2 — Stage 1: Gapless Windowing, Multi-Codec Deobfuscation,
Fast Single/Multi-Byte XOR Cryptanalysis & O(n) Language-Aware Constant Folding.

Pure Python 3.10+ stdlib only. Zero code execution, strictly O(n) ReDoS-proof
patterns, and tight memory/time budgets.
"""

from __future__ import annotations

import base64
import bz2
import hashlib
import itertools
import lzma
import re
import struct
import zlib
from collections import Counter, deque
from pathlib import Path

from hearthprobe_containers import MAX_LZMA_MEMORY

# ---------------------------------------------------------------------------
# Hard Resource & Anti-DoS Bounds
# ---------------------------------------------------------------------------
LARGE_FILE_THRESHOLD = 64 * 1024           # 64 KiB triggers gapless anchor windowing
MAX_VERBATIM_RAW_BYTES = 256 * 1024        # Keep full raw view alongside windows up to 256 KiB
MAX_GAPLESS_SCAN_BYTES = 32 * 1024 * 1024  # Scan entire file up to 32 MiB
GAPLESS_HEAD_TAIL_BYTES = 64 * 1024        # 64 KiB head / mid / tail slices
GAPLESS_CONTEXT_BEFORE = 4 * 1024          # 4 KiB before anchor hit
GAPLESS_CONTEXT_AFTER = 12 * 1024          # 12 KiB after anchor hit (16 KiB window)
MAX_GAPLESS_MERGED_BYTES = 256 * 1024      # Cap merged anchor windows at 256 KiB
MAX_ANCHOR_HITS_PER_TOKEN = 4              # Avoid stall on repetitive files

MAX_NORM_INPUT_BYTES = 256 * 1024          # Bound lexical normalization input
MAX_DECODE_LAYERS = 6                      # Recursive codec depth cap
MAX_TOTAL_DECODED_BYTES = 256 * 1024       # Global decoded budget across all layers
MAX_ITEM_DECODED_BYTES = 64 * 1024         # Strict 64 KiB per decoded/decompressed item
MAX_CANDIDATES_PER_LAYER = 32              # Cap codec attempts per layer
MAX_INT_ARRAY_LEN = 4096                   # Cap integer list resolution
MAX_SHELL_VARS = 64                        # Cap static shell variable table
MAX_XOR_BLOBS = 12                         # Cap XOR cryptanalysis attempts per file
MAX_XOR_SAMPLE_BYTES = 256                 # Fast prefix filter for XOR

# ---------------------------------------------------------------------------
# Precomputed Fast Lookup Tables (O(1) per byte)
# ---------------------------------------------------------------------------
_IS_PRINTABLE = tuple(
    (0x20 <= b <= 0x7E) or b in (0x09, 0x0A, 0x0D) for b in range(256)
)
_NON_PRINTABLE_BYTES = bytes(b for b in range(256) if not _IS_PRINTABLE[b])
_CONTROL_NON_TEXT_BYTES = bytes(b for b in range(0x20) if b not in (0x09, 0x0A, 0x0D)) + b"\x7f"
_NON_ALPHA_BYTES = bytes(
    b for b in range(256) if not ((0x41 <= b <= 0x5A) or (0x61 <= b <= 0x7A))
)
_CODE_CHAR_WEIGHTS = tuple(
    3 if (0x61 <= b <= 0x7A or 0x41 <= b <= 0x5A or b == 0x20)
    else 2 if (0x30 <= b <= 0x39 or b in b"/.()_'\"\n\t:=-,")
    else 1 if (0x20 <= b <= 0x7E or b == 0x0D)
    else -8
    for b in range(256)
)
# 256 single-byte XOR translate tables (built once in < 0.3 ms)
_XOR_TABLES: tuple[bytes, ...] = tuple(
    bytes(i ^ k for i in range(256)) for k in range(256)
)
_ROT13_TRANS = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)

# Zero-width & BiDi invisible Unicode marks
_ZW_CODEPOINTS = (
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
    0x2066, 0x2067, 0x2068, 0x2069,
    0xFEFF,
)
_ZW_TRANSLATE = str.maketrans({cp: None for cp in _ZW_CODEPOINTS})

# Compact high-coverage anchor tokens for C-speed gapless scanning of > 1 MiB files
# (22 root literals cover all 50+ specific APIs/paths/keywords in fewer linear passes)
_ANCHOR_TOKENS: tuple[bytes, ...] = (
    b"import ", b"urllib", b"requests.", b"socket", b"subprocess",
    b"os.", b"ctypes", b"eval(", b"exec(", b"decode",
    b"base64", b"b64decode", b"atob(", b"base32", b"base85", b"a85decode",
    b"fromhex", b"decompress", b"gzinflate", b"EncodedCommand",
    b".ssh", b".aws", b".kube", b".gnupg", b".git-credentials", b"ProxyCommand",
    b"/etc/shadow", b"169.254.169.254", b"curl ", b"wget ",
    b"/dev/tcp/", b"| sh", b"| bash", b"memfd", b"LD_",
    b"fromCharCode", b"child_process", b"__builtins__", b"Ignore previous",
)

# Semantic cribs for XOR & reversed-string validation (zero-FP gate)
_XOR_CRIBS: tuple[bytes, ...] = (
    b"import ", b"exec(", b"eval(", b"curl ", b"wget ", b"bash",
    b"/bin/sh", b"/dev/tcp", b"/dev/udp", b".ssh", b".aws", b".kube",
    b"http://", b"https://", b"socket", b"os.path", b"os.system",
    b"subprocess", b"urllib", b"memfd", b"execve", b"system(", b"popen",
    b"powershell", b"Invoke-", b"IEX", b"child_process", b"Net::HTTP",
)

_XOR_PREFIX_CRIBS: tuple[bytes, ...] = (
    b"import ", b"#!/bin/", b"#!/usr/", b"curl -", b"os.path",
    b"http://", b"https:/", b"eval(", b"exec(", b"system(", b"require ",
)

_REVERSED_CRIBS: tuple[bytes, ...] = (
    b"curl", b"wget", b"bash", b"/bin/sh", b"| sh", b"http://", b"https://",
    b"eval", b"exec", b"import ", b"/dev/tcp", b".ssh/", b".aws/", b"socket",
    b"system(", b"powershell", b"IEX", b"memfd",
)

# Codec alphabets
_B32_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=")
_B64_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
_B85_CHARS = frozenset(
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"
)
_A85_CHARS = frozenset(chr(c) for c in range(33, 118)) | {"z", "y", "<", "~", ">"}
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")

# ---------------------------------------------------------------------------
# Strictly Linear, ReDoS-Proof Compiled Regexes
# ---------------------------------------------------------------------------
# Escapes: \xHH, \u{H+}, \uHHHH, \NNN (octal)
_RE_HEX_ESC = re.compile(r"\\x([0-9a-fA-F]{2})")
_RE_UNI_BRACED = re.compile(r"\\u\{([0-9a-fA-F]{1,6})\}")
_RE_UNI_4 = re.compile(r"\\u([0-9a-fA-F]{4})")
_RE_OCT_ESC = re.compile(r"\\([0-3][0-7]{2})")
_RE_PCT_ESC = re.compile(r"(?:%[0-9a-fA-F]{2}){3,}")
_RE_PCT_SINGLE = re.compile(r"%([0-9a-fA-F]{2})")
_RE_ANSI_C_QUOTED = re.compile(r"\$'([^'\n]{1,4096})'")

# Single-pass O(n) adjacent quoted string joiners
_RE_JOIN_SINGLE = re.compile(r"'\s*\+\s*'")
_RE_JOIN_DOUBLE = re.compile(r'"\s*\+\s*"')
_RE_JOIN_ADJ_EMPTY = re.compile(r"(?<=[A-Za-z0-9_./:-])(?:''|\"\")(?=[A-Za-z0-9_./:-])")

# Integer array & charcode folding (bounded length, no nested quantifiers)
_RE_BYTES_INT_LIST = re.compile(r"(?:bytes|bytearray)\s*\(\s*\[([0-9a-fA-FxX,\s]{6,32768})\]\s*\)")
_RE_FROM_CHAR_CODE = re.compile(
    r"String(?:\.fromCharCode|\['fromCharCode'\]|\[\"fromCharCode\"\])\s*\(([0-9a-fA-FxX,\s]{6,32768})\)"
)
_RE_LUA_STRING_CHAR = re.compile(r"\bstring\.char\s*\(\s*([0-9a-fA-FxX,\s]{12,32768})\s*\)")
_RE_CHARCODE_PACK_HINT = re.compile(
    r"(?:\bmap\s+(?:\{[^}\n]{0,24})?chr\b|\bpack\s*\(\s*['\"][CcUu]\*['\"])"
)
_RE_GENERIC_INT_LIST = re.compile(r"[(\[]([0-9a-fA-FxX,\s]{16,32768})[)\]]")
_RE_CHR_CALL = re.compile(r"chr\(\s*(\d{1,3}|0x[0-9a-fA-F]{1,2})\s*\)")
_RE_SIMPLE_ARITH = re.compile(r"\b(\d{1,5})\s*([+\-^])\s*(\d{1,5})\b")

# Static shell variable assignment, printf -v & expansion
_RE_SHELL_ASSIGN = re.compile(
    r"(?:^|[;\n])[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]{0,31})="
    r"(?:'([^'\n]{0,256})'|\"([^\"\n]{0,256})\"|([^\s;|\n&`()<>\"']{1,256}))"
)
_RE_SHELL_PRINTF_V = re.compile(
    r"(?:^|[;\n|&])[ \t]*printf[ \t]+-v[ \t]+([A-Za-z_][A-Za-z0-9_]{0,31})[ \t]+([^\n;]{1,1024})"
)
_RE_SHELL_VAR_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]{0,31})\}|\$([A-Za-z_][A-Za-z0-9_]{0,31})")
_RE_SHELL_ADJ_VARS = re.compile(r"(?:\$\{[A-Za-z_][A-Za-z0-9_]{0,31}\}|\$[A-Za-z_][A-Za-z0-9_]{0,31}){2,}")
_RE_SHELL_IFS = re.compile(r"\$\{IFS\}|\$IFS\b")

# JS simple scalar string assignments for template-literal `${var}` folding
_RE_JS_CONST_STR = re.compile(
    r"\b(?:const|let|var)[ \t]+([A-Za-z_$][A-Za-z0-9_$]{0,31})[ \t]*=[ \t]*(?:'([^'\n]{1,512})'|\"([^\"\n]{1,512})\")"
)
_RE_JS_TPL_INTERP = re.compile(r"\$\{([A-Za-z_$][A-Za-z0-9_$]{0,31})\}")

# Codec token extractors (linear, NO lookbehind/lookahead, bounded lengths)
_RE_HEX_CALL = re.compile(
    r"(?:(?:fromhex|hex2bin)\s*(?:\(\s*)?|pack\(\s*['\"]H\*['\"]\s*,\s*)['\"]([0-9a-fA-F\s]{16,88000})['\"]"
)
_RE_DATA_URI_JS_B64 = re.compile(
    r"data:(?:text|application)/javascript(?:;[^,;\"'`\s]{1,40})?;base64,([A-Za-z0-9+/=_-]{16,88000})",
    re.IGNORECASE,
)
_RE_ATOB_CALL = re.compile(
    r"\batob\s*\(\s*['\"`]([A-Za-z0-9+/=_\-\s]{16,88000})['\"`]\s*\)"
)
_RE_ALNUM_RUN = re.compile(r"[A-Za-z0-9+/=_-]{24,88000}")
_RE_QUOTED_SINGLE = re.compile(r"'([^'\n]{20,65536})'")
_RE_QUOTED_DOUBLE = re.compile(r'"([^"\n]{20,65536})"')
_RE_QUOTED_BACKTICK = re.compile(r"`([^`]{16,65536})`")
_RE_QUOTED_MULTILINE_S = re.compile(r"'([^']{12,4096})'")
_RE_QUOTED_MULTILINE_D = re.compile(r'"([^"]{12,4096})"')
_RE_ADOBE_A85 = re.compile(r"<~([!-u\szy]{16,65536})~>")

# Shift / Caesar / ROT13 / tr solvers
_RE_ROT13_HINT = re.compile(r"\b(?:rot_?13|str_rot13)\b", re.IGNORECASE)
_RE_TR_CMD = re.compile(
    r"\btr[ \t]+(?:-[A-Za-z]+[ \t]+)*(['\"]?)([^\s'\"|;)]{3,64})\1[ \t]+(['\"]?)([^\s'\"|;)]{3,64})\3"
)
_RE_CHAR_SHIFT = re.compile(
    r"(?:charCodeAt|codePointAt|ord)\s*\([^)\n]{0,24}\)\s*([+\-^])\s*(\d{1,3}|0x[0-9a-fA-F]{1,2})\b"
)

# Short XOR key literal extraction
_RE_SHORT_KEY_LIT = re.compile(r"(?:b|B)?(?:'([^'\n]{2,16})'|\"([^\"\n]{2,16})\")")
_RE_REV_HINT = re.compile(r"(?:\brev\b|\[::-1\]|\.reverse\s*\(|strrev)")
_RE_B85_HINT = re.compile(r"(?:b85|base85|a85|ascii85)", re.IGNORECASE)
_RE_DECODE_HINT = re.compile(
    r"(?:base64|b64|b32|b85|a85|fromhex|decode|decompress|gzinflate|EncodedCommand|pack\()",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Fast Text / Printability Utilities
# ---------------------------------------------------------------------------
def _printable_ratio(buf: bytes) -> float:
    if not buf:
        return 0.0
    sample = buf[:2048]
    if sample.isascii():
        return len(sample.translate(None, _NON_PRINTABLE_BYTES)) / len(sample)
    # Valid UTF-8 text without NUL/C0 control bytes must not look like low-printability binary.
    if len(sample.translate(None, _CONTROL_NON_TEXT_BYTES)) == len(sample):
        text: str | None = None
        try:
            text = sample.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            if len(buf) > 2048 and exc.start >= len(sample) - 3 and exc.start > 0:
                try:
                    text = sample[: exc.start].decode("utf-8", errors="strict")
                except UnicodeDecodeError:
                    text = None
        if text:
            printable = sum(
                1 for ch in text
                if ch in "\t\n\r" or (ord(ch) >= 0x20 and not (0x7F <= ord(ch) <= 0x9F))
            )
            return printable / len(text)
    return len(sample.translate(None, _NON_PRINTABLE_BYTES)) / len(sample)


def _is_valid_tar_header(data: bytes) -> bool:
    """Validate POSIX/GNU TAR header magic AND 512-byte octal checksum before skipping Stage 1."""
    if len(data) < 512 or data[257:263] not in (b"ustar\x00", b"ustar "):
        return False
    hdr = data[:512]
    chksum_raw = hdr[148:156].rstrip(b"\x00 ").strip()
    if not chksum_raw:
        return False
    try:
        expected = int(chksum_raw, 8)
    except ValueError:
        return False
    if expected <= 0:
        return False
    actual = sum(hdr[:148]) + 8 * 32 + sum(hdr[156:512])
    if actual != expected and not hdr.isascii():
        actual -= 256 * sum(b >= 128 for b in hdr)
    return actual == expected


def _is_valid_gif_header(data: bytes) -> bool:
    """Structurally validate GIF87a/GIF89a dimensions, color table, and block introducer."""
    n = len(data)
    if n < 14 or not data.startswith((b"GIF89a", b"GIF87a")):
        return False
    width, height = struct.unpack_from("<HH", data, 6)
    if width == 0 or height == 0:
        return False
    packed = data[10]
    pos = 13
    if packed & 0x80:
        gct_bytes = 3 * (1 << ((packed & 0x07) + 1))
        pos += gct_bytes
    if pos >= n:
        return False
    intro = data[pos]
    if intro == 0x21:
        if pos + 1 >= n or data[pos + 1] not in (0xF9, 0xFE, 0x01, 0xFF):
            return False
    elif intro not in (0x2C, 0x3B):
        return False
    if n <= 65536 and 0x3B not in data[pos:]:
        return False
    return True


def _is_valid_squashfs_header(data: bytes) -> bool:
    """Structurally validate SquashFS 4.0 superblock."""
    if len(data) < 96 or data[:4] not in (b"hsqs", b"sqsh"):
        return False
    endian = "<" if data[:4] == b"hsqs" else ">"
    inodes = struct.unpack_from(endian + "I", data, 4)[0]
    block_size = struct.unpack_from(endian + "I", data, 12)[0]
    comp_id, block_log = struct.unpack_from(endian + "HH", data, 20)
    no_ids = struct.unpack_from(endian + "H", data, 26)[0]
    s_major, s_minor = struct.unpack_from(endian + "HH", data, 28)
    bytes_used = struct.unpack_from(endian + "Q", data, 40)[0]
    return (
        s_major == 4
        and s_minor == 0
        and inodes > 0
        and no_ids >= 1
        and 1 <= comp_id <= 6
        and 12 <= block_log <= 20
        and block_size == (1 << block_log)
        and bytes_used >= 4096
    )


def _is_valid_font_header(data: bytes) -> bool:
    """Structurally validate OpenType (OTTO) and WOFF/WOFF2 headers."""
    n = len(data)
    if data.startswith(b"OTTO"):
        if n < 28:
            return False
        num_tables, search_range, entry_sel, range_shift = struct.unpack_from(">HHHH", data, 4)
        return (
            1 <= num_tables <= 64
            and 12 + num_tables * 16 <= n
            and entry_sel <= 6
            and search_range == (1 << entry_sel) * 16
            and search_range + range_shift == num_tables * 16
        )
    if data.startswith(b"wOFF"):
        if n < 44:
            return False
        flavor = data[4:8]
        length, num_tables, reserved = struct.unpack_from(">IHH", data, 8)
        return (
            flavor in (b"\x00\x01\x00\x00", b"OTTO", b"true", b"typ1")
            and length >= 44
            and 1 <= num_tables <= 64
            and reserved == 0
        )
    if data.startswith(b"wOF2"):
        if n < 48:
            return False
        flavor = data[4:8]
        length, num_tables, reserved = struct.unpack_from(">IHH", data, 8)
        return (
            flavor in (b"\x00\x01\x00\x00", b"OTTO", b"true", b"typ1")
            and length >= 48
            and 1 <= num_tables <= 64
            and reserved == 0
        )
    return False


def _alpha_ratio(buf: bytes) -> float:
    if not buf:
        return 0.0
    sample = buf[:1024]
    return len(sample.translate(None, _NON_ALPHA_BYTES)) / len(sample)


def _is_likely_binary_non_script(data: bytes) -> bool:
    """Quickly identify pure binary executables/archives/media/fonts that Stage 0/3 handle.

    Requires structural format validation plus low printability (< 0.85) for
    ASCII-prefix magics so executable scripts beginning with `ID3=1`, `OggS=1`, `RIFF=1`,
    `GIF89a=1`, `#   ftyp`, or `#` + 256*'A' + `ustar ` can never short-circuit Stage 1.
    """
    n = len(data)
    if n < 16:
        return False
    # Unambiguous non-ASCII binary container/executable/bytecode signatures.
    if data.startswith((
        b"\x7fELF", b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff",
        b"PK\x03\x04", b"PK\x05\x06",
        b"\x1f\x8b\x08", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd",
        b"\x00asm\x01\x00\x00\x00", b"\xca\xfe\xba\xbe", b"\x1bLua", b"\x1bLJ",
        b"SQLite format 3\x00",
        b"\x00\x01\x00\x00",
        b"\x1a\x45\xdf\xa3",
    )):
        return True
    # AR (`!<arch>\n`) and PDF (`%PDF-1.x`/`%PDF-2.x`) structural headers (invalid shell/Python).
    if data.startswith(b"!<arch>\n"):
        return True
    if (data.startswith(b"%PDF-") and n >= 8
            and data[5:6] in b"12" and data[6:7] == b"." and data[7:8].isdigit()):
        return True
    # Python 3 .pyc bytecode (magic 3000..3800 + \r\n)
    if data[2:4] == b"\r\n":
        magic_num = int.from_bytes(data[0:2], "little")
        if 3000 <= magic_num <= 3800:
            return True
    # POSIX / GNU TAR (`ustar` at offset 257 with verified 512-byte octal checksum)
    if _is_valid_tar_header(data):
        return True
    # Electron .asar archive (Chromium Pickle uint32(4) + JSON {"files":...})
    if n >= 25 and data[:4] == b"\x04\x00\x00\x00" and data[16:25] == b'{"files":':
        return True

    # ASCII-printable prefixes MUST have structural validation AND low printability (< 0.85)
    # so attacker scripts like `ID3=1\n`, `GIF89a=1 # ééé`, `OggS=1\n`, `RIFF=1\n` never bypass Stage 1.
    print_ratio = _printable_ratio(data)
    if print_ratio >= 0.85:
        return False

    # ID3v2 MP3 tag: version 2..4, rev 0, valid flags, synchsafe size bytes (< 0x80)
    if data.startswith(b"ID3"):
        return (
            data[3] in (2, 3, 4)
            and data[4] == 0
            and (data[5] & 0x0F) == 0
            and all(b < 0x80 for b in data[6:10])
        )
    # RIFF container: valid size + known 4CC subtype
    if data.startswith(b"RIFF"):
        riff_sz = int.from_bytes(data[4:8], "little")
        return riff_sz >= 4 and data[8:12] in (b"WAVE", b"AVI ", b"WEBP", b"RMID", b"ACON")
    # Ogg container: version 0 + valid header type flags
    if data.startswith(b"OggS"):
        return data[4] == 0 and (data[5] & 0xF8) == 0
    # FLAC stream: STREAMINFO metadata block type (0)
    if data.startswith(b"fLaC"):
        return (data[4] & 0x7F) == 0
    # BZip2 stream: level '1'..'9' + block magic 0x314159265359 (or EOS magic)
    if data.startswith(b"BZh"):
        return data[3:4] in b"123456789" and data[4:10] in (
            b"\x31\x41\x59\x26\x53\x59",
            b"\x17\x72\x45\x38\x50\x90",
        )
    # MP4 / MOV / M4A / AVIF / HEIF (`ftyp` box): valid big-endian box size 8..128
    if data[4:8] == b"ftyp":
        box_sz = int.from_bytes(data[0:4], "big")
        return 8 <= box_sz <= 128
    # GIF, SquashFS, OpenType/WOFF fonts (structurally validated AND print_ratio < 0.85)
    if data.startswith((b"GIF89a", b"GIF87a")):
        return _is_valid_gif_header(data)
    if data.startswith((b"hsqs", b"sqsh")):
        return _is_valid_squashfs_header(data)
    if data.startswith((b"OTTO", b"wOFF", b"wOF2")):
        return _is_valid_font_header(data)
    return False


def _try_utf16_to_utf8(raw: bytes) -> bytes | None:
    """Detect UTF-16LE / UTF-16BE (BOM or BOM-less PowerShell style) and decode to UTF-8."""
    n = len(raw)
    if n < 16:
        return None
    # BOM check
    if raw.startswith(b"\xff\xfe"):
        sample = raw[2 : min(n, 256 * 1024)]
        if len(sample) >= 14:
            # Verify alternating NUL density or printable decoded text
            text = sample.decode("utf-16-le", errors="ignore")
            enc = text.encode("utf-8", errors="ignore")
            if len(enc) >= 8 and _printable_ratio(enc) >= 0.70:
                return enc
        return None
    if raw.startswith(b"\xfe\xff"):
        sample = raw[2 : min(n, 256 * 1024)]
        if len(sample) >= 14:
            text = sample.decode("utf-16-be", errors="ignore")
            enc = text.encode("utf-8", errors="ignore")
            if len(enc) >= 8 and _printable_ratio(enc) >= 0.70:
                return enc
        return None

    # BOM-less UTF-16LE heuristic (PowerShell -EncodedCommand!)
    if n % 2 != 0:
        return None
    check = raw[: min(n, 512)]
    even_bytes = check[0::2]
    odd_bytes = check[1::2]
    if not odd_bytes:
        return None
    odd_nul_ratio = odd_bytes.count(0) / len(odd_bytes)
    even_print_ratio = sum(1 for b in even_bytes if _IS_PRINTABLE[b]) / len(even_bytes)
    if odd_nul_ratio >= 0.65 and even_print_ratio >= 0.75:
        sample = raw[: min(n, 256 * 1024)]
        text = sample.decode("utf-16-le", errors="ignore")
        enc = text.encode("utf-8", errors="ignore")
        if len(enc) >= 8 and _printable_ratio(enc) >= 0.75:
            return enc
    return None


# ---------------------------------------------------------------------------
# (a) Gapless / Streaming Anchor Windowing for Large Files (> 1 MiB)
# ---------------------------------------------------------------------------
def _build_gapless_windows(data: bytes) -> tuple[list[tuple[str, bytes]], int, bool]:
    """Scan entire file up to 32 MiB via C-speed bytes.find to eliminate blind gaps.

    Returns (list_of_views, anchor_hit_count, truncated).
    """
    n = len(data)
    scan_limit = min(n, MAX_GAPLESS_SCAN_BYTES)
    truncated = n > MAX_GAPLESS_SCAN_BYTES
    views: list[tuple[str, bytes]] = []

    head = data[:GAPLESS_HEAD_TAIL_BYTES]
    mid_start = max(0, (n // 2) - (GAPLESS_HEAD_TAIL_BYTES // 2))
    mid = data[mid_start : mid_start + GAPLESS_HEAD_TAIL_BYTES]
    tail = data[max(0, n - GAPLESS_HEAD_TAIL_BYTES) :]

    views.append(("window_head", head))
    views.append(("window_mid", mid))
    views.append(("window_tail", tail))

    # Linear C-speed anchor search across the entire file up to 32 MiB
    intervals: list[tuple[int, int]] = []
    hits = 0
    for tok in _ANCHOR_TOKENS:
        pos = 0
        tok_hits = 0
        skipped_comments = 0
        while pos < scan_limit and tok_hits < MAX_ANCHOR_HITS_PER_TOKEN:
            idx = data.find(tok, pos, scan_limit)
            if idx == -1:
                break
            # Ignore comment-only lines (`# ...` excluding `#!`, and `// ...`) so comment
            # flooding cannot exhaust MAX_ANCHOR_HITS_PER_TOKEN or MAX_GAPLESS_MERGED_BYTES.
            line_start = data.rfind(b"\n", max(0, idx - 512), idx) + 1
            prefix_stripped = data[line_start:idx].lstrip(b" \t")
            is_comment = (
                (prefix_stripped.startswith(b"#") and not prefix_stripped.startswith(b"#!"))
                or prefix_stripped.startswith(b"//")
            )
            if is_comment and skipped_comments < 512:
                skipped_comments += 1
                nl = data.find(b"\n", idx, scan_limit)
                pos = (nl + 1) if nl != -1 else scan_limit
                continue
            hits += 1
            tok_hits += 1
            start = max(0, idx - GAPLESS_CONTEXT_BEFORE)
            end = min(n, idx + GAPLESS_CONTEXT_AFTER)
            intervals.append((start, end))
            pos = end  # Jump past this 16 KiB window for O(1) skip on repeated tokens
        # If this anchor hit its per-token cap and more non-comment occurrences remain,
        # record truncation honestly so anchor-flooding cannot silently hide late payloads.
        if tok_hits >= MAX_ANCHOR_HITS_PER_TOKEN and pos < scan_limit:
            rem_idx = data.find(tok, pos, scan_limit)
            if rem_idx != -1:
                truncated = True

    if intervals:
        intervals.sort()
        merged: list[tuple[int, int]] = [intervals[0]]
        for s, e in intervals[1:]:
            ps, pe = merged[-1]
            if s <= pe:
                merged[-1] = (ps, max(pe, e))
            else:
                merged.append((s, e))

        # Partition anchor windows into <= 64 KiB views so downstream scanners never re-truncate them.
        chunks: list[bytes] = []
        chunk_bytes = 0
        total = 0
        part_idx = 0
        for s, e in merged:
            if total >= MAX_GAPLESS_MERGED_BYTES:
                truncated = True
                break
            take = min(e - s, MAX_GAPLESS_MERGED_BYTES - total)
            if take < (e - s):
                truncated = True
            piece = data[s : s + take]
            total += take
            if chunk_bytes + len(piece) > GAPLESS_HEAD_TAIL_BYTES and chunks:
                tag = "gapless_anchors" if part_idx == 0 else f"gapless_anchors_{part_idx}"
                views.append((tag, b"\n".join(chunks)))
                part_idx += 1
                chunks = [piece]
                chunk_bytes = len(piece)
            else:
                chunks.append(piece)
                chunk_bytes += len(piece)
        if chunks:
            tag = "gapless_anchors" if part_idx == 0 else f"gapless_anchors_{part_idx}"
            views.append((tag, b"\n".join(chunks)))

    return views, hits, truncated


# ---------------------------------------------------------------------------
# (d) Language-Aware Constant Folding & Normalization (O(n), ReDoS-Proof)
# ---------------------------------------------------------------------------
def _expand_tr_set(spec: str) -> str:
    """Expand POSIX `tr` range specs like `A-Za-z` or `N-ZA-Mn-za-m` in O(n) time."""
    out: list[str] = []
    i = 0
    n = len(spec)
    while i < n and len(out) < 128:
        if i + 2 < n and spec[i + 1] == "-":
            lo = ord(spec[i])
            hi = ord(spec[i + 2])
            if lo <= hi and (hi - lo) <= 64:
                out.extend(chr(c) for c in range(lo, hi + 1))
                i += 3
                continue
        out.append(spec[i])
        i += 1
    return "".join(out)


def _parse_tr_mappings(text: str) -> list[dict[int, int]]:
    """Extract alphabetic Caesar/ROT13/substitution translation tables from `tr` pipelines."""
    if "tr " not in text and "tr\t" not in text:
        return []
    tables: list[dict[int, int]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for m in itertools.islice(_RE_TR_CMD.finditer(text[:65536]), 8):
        s1 = _expand_tr_set(m.group(2))
        s2 = _expand_tr_set(m.group(4))
        if len(s1) != len(s2) or len(s1) not in (26, 52):
            continue
        if not (s1.isalpha() and s2.isalpha()) or s1.lower() == s2.lower():
            continue
        if len(set(s1)) != len(s1) or len(set(s2)) != len(s2):
            continue
        if (s1, s2) not in seen_pairs:
            seen_pairs.add((s1, s2))
            tables.append(str.maketrans(s1, s2))
        if (s2, s1) not in seen_pairs:
            seen_pairs.add((s2, s1))
            tables.append(str.maketrans(s2, s1))
    return tables


def _split_shell_words(arg_str: str, max_words: int = 16) -> list[str]:
    """Safe O(n) shell word splitter handling quotes and `$(...)` without backtracking."""
    words: list[str] = []
    cur: list[str] = []
    i = 0
    n = len(arg_str)
    in_sq = False
    in_dq = False
    paren_depth = 0
    has_token = False

    while i < n and len(words) < max_words:
        ch = arg_str[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            else:
                cur.append(ch)
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n and arg_str[i + 1] in ('"', "\\", "$", "`"):
                cur.append(arg_str[i + 1])
                i += 2
                continue
            if ch == "$" and i + 1 < n and arg_str[i + 1] == "(":
                paren_depth += 1
                cur.append("$(")
                i += 2
                continue
            if paren_depth > 0:
                if ch == "(":
                    paren_depth += 1
                elif ch == ")":
                    paren_depth -= 1
                cur.append(ch)
                i += 1
                continue
            if ch == '"':
                in_dq = False
            else:
                cur.append(ch)
            i += 1
            continue
        # Outside quotes
        if ch in (" ", "\t"):
            if has_token:
                words.append("".join(cur))
                cur = []
                has_token = False
            i += 1
            continue
        if ch in (";", "|", "&", ">", "<", "#"):
            break
        if ch == "'":
            in_sq = True
            has_token = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            has_token = True
            i += 1
            continue
        cur.append(ch)
        has_token = True
        i += 1

    if has_token and len(words) < max_words:
        words.append("".join(cur))
    return words


def _eval_printf_v_value(
    arg_str: str,
    vars_map: dict[str, str],
) -> tuple[str | None, bool]:
    """Evaluate `printf -v var <fmt> [args...]` statically; returns `(value, used_tr)`."""
    words = _split_shell_words(arg_str, max_words=12)
    if not words:
        return None, False

    fmt = words[0]
    raw_args = words[1:]
    used_tr = False

    def _expand_known_vars(s: str) -> str:
        if "$" not in s or not vars_map:
            return s
        return _RE_SHELL_VAR_REF.sub(
            lambda vm: vars_map.get(vm.group(1) or vm.group(2), vm.group(0)),
            s,
        )

    resolved_args: list[str] = []
    for a in raw_args:
        if a.startswith("$(") and a.endswith(")"):
            inner = a[2:-1].strip()
            tr_tables = _parse_tr_mappings(inner)
            if tr_tables:
                # Evaluate piped `printf/echo <arg> | tr ...` statically
                pipe_lhs = inner.split("|", 1)[0].strip()
                lhs_words = _split_shell_words(pipe_lhs, max_words=8)
                src_text = ""
                if lhs_words:
                    if lhs_words[0] == "printf" and len(lhs_words) >= 3:
                        src_text = _expand_known_vars(lhs_words[2])
                    elif lhs_words[0] in ("printf", "echo") and len(lhs_words) >= 2:
                        src_text = _expand_known_vars(lhs_words[-1])
                if src_text:
                    # Apply the forward `tr` mapping (first table in `_parse_tr_mappings`)
                    resolved_args.append(src_text.translate(tr_tables[0]))
                    used_tr = True
                    continue
            return None, False
        if "$(" in a or "`" in a:
            return None, False
        resolved_args.append(_expand_known_vars(a))

    # Substitute `%s` format placeholders sequentially
    if "%s" in fmt and resolved_args:
        out_parts: list[str] = []
        arg_idx = 0
        pos = 0
        while True:
            idx = fmt.find("%s", pos)
            if idx == -1:
                out_parts.append(fmt[pos:])
                break
            out_parts.append(fmt[pos:idx])
            if arg_idx < len(resolved_args):
                out_parts.append(resolved_args[arg_idx])
                arg_idx += 1
            else:
                out_parts.append("%s")
            pos = idx + 2
        val = "".join(out_parts)
    else:
        val = fmt

    if len(val) > 4096:
        val = val[:4096]
    return val, used_tr


def _parse_int_list_bytes(raw_list: str, *, allow_unicode: bool = False) -> bytes | None:
    """Parse a comma-separated decimal/hex integer list into bytes safely."""
    parts = [p.strip() for p in raw_list.split(",") if p.strip()]
    if len(parts) < 4 or len(parts) > MAX_INT_ARRAY_LEN:
        return None
    if allow_unicode:
        chars: list[str] = []
        for p in parts:
            try:
                v = int(p, 0)
            except ValueError:
                return None
            if not (0 <= v <= 0x10FFFF):
                return None
            chars.append(chr(v))
        return "".join(chars).encode("utf-8", errors="ignore")
    vals: list[int] = []
    for p in parts:
        try:
            v = int(p, 0)
        except ValueError:
            return None
        if not (0 <= v <= 255):
            return None
        vals.append(v)
    return bytes(vals)


def _fold_chr_runs(text: str) -> tuple[str, int]:
    """Resolve `chr(65) + chr(66)` runs in strictly linear time without backtracking."""
    if "chr(" not in text:
        return text, 0
    # Bound work strictly via islice on adversarial chr() storms (e.g., redos_quote_chr_storm.py)
    matches = list(itertools.islice(_RE_CHR_CALL.finditer(text), 1024))
    if not matches:
        return text, 0

    out: list[str] = []
    last = 0
    replaced = 0
    i = 0
    mcount = len(matches)
    while i < mcount:
        m = matches[i]
        # Check if consecutive chr() calls are connected only by whitespace and '+'
        run_chars: list[str] = []
        run_start = m.start()
        run_end = m.end()
        try:
            v = int(m.group(1), 0)
            if 9 <= v <= 126:
                run_chars.append(chr(v))
        except ValueError:
            pass
        j = i + 1
        while j < mcount and len(run_chars) < 512:
            gap = text[run_end : matches[j].start()]
            if gap.strip() == "+":
                try:
                    v2 = int(matches[j].group(1), 0)
                    if 9 <= v2 <= 126:
                        run_chars.append(chr(v2))
                        run_end = matches[j].end()
                        j += 1
                        continue
                except ValueError:
                    pass
            break
        if len(run_chars) >= 2:
            out.append(text[last:run_start])
            out.append("'" + "".join(run_chars) + "'")
            last = run_end
            replaced += len(run_chars)
            i = j
        else:
            i += 1

    if replaced == 0:
        return text, 0
    out.append(text[last:])
    return "".join(out), replaced


def _normalize_and_fold(
    raw: bytes,
    signals: list[tuple[str, float, str]],
    extra_views: list[tuple[str, bytes]],
    xor_candidate_blobs: list[bytes],
    limits: list[str] | None = None,
) -> bytes | None:
    """Run O(n) normalization, escape decoding, constant folding, and shell var unwinding."""
    if not raw:
        return None
    # Bound input size for lexical passes (head + tail if > MAX_NORM_INPUT_BYTES)
    if len(raw) > MAX_NORM_INPUT_BYTES:
        half = MAX_NORM_INPUT_BYTES // 2
        work = raw[:half] + b"\n" + raw[-half:]
        if limits is not None and "stage1:truncated" not in limits:
            limits.append("stage1:truncated")
    else:
        work = raw

    if _printable_ratio(work) < 0.55:
        return None

    text = work.decode("utf-8", errors="ignore")
    if not text:
        return None
    orig_text = text

    # 1. Strip zero-width & BiDi invisible characters (pure C str.translate)
    stripped = text.translate(_ZW_TRANSLATE)
    zw_removed = len(text) - len(stripped)
    # Ignore a single leading UTF-8 BOM at offset 0
    if zw_removed == 1 and text.startswith("\ufeff"):
        zw_removed = 0
    if zw_removed > 0:
        # Distinguish active BiDi override / ASCII identifier-splitting smuggling from
        # legitimate non-ASCII typography (e.g. Khmer U+200B word breaks or Persian ZWNJ).
        has_bidi_override = any(
            ch in text for ch in ("\u202a", "\u202b", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069")
        )
        has_ascii_adjacent_zw = False
        if not has_bidi_override:
            zw_set = {"\u200b", "\u200c", "\u2060"}
            tlen = len(text)
            for idx, ch in enumerate(text):
                if ch in zw_set:
                    prev_ascii = idx > 0 and (0x21 <= ord(text[idx - 1]) <= 0x7E)
                    next_ascii = (idx + 1) < tlen and (0x21 <= ord(text[idx + 1]) <= 0x7E)
                    if prev_ascii or next_ascii:
                        has_ascii_adjacent_zw = True
                        break
        if has_bidi_override or has_ascii_adjacent_zw:
            signals.append((
                "obf.zero_width_chars",
                3.5,
                f"Stripped {zw_removed} zero-width/BiDi invisible UTF-8 character(s)",
            ))
    text = stripped

    # 2. Decode escapes (\xHH, \u{H+}, \uHHHH, \NNN octal, %HH) + ANSI-C $'...'
    esc_count = 0

    def _dec_hex(m: re.Match[str]) -> str:
        nonlocal esc_count
        v = int(m.group(1), 16)
        if 9 <= v <= 126:
            if 0x20 <= v <= 0x7E:
                esc_count += 1
            return chr(v)
        return m.group(0)

    def _dec_uni(m: re.Match[str]) -> str:
        nonlocal esc_count
        v = int(m.group(1), 16)
        if 9 <= v <= 126:
            if 0x20 <= v <= 0x7E:
                esc_count += 1
            return chr(v)
        return m.group(0)

    def _dec_oct(m: re.Match[str]) -> str:
        nonlocal esc_count
        v = int(m.group(1), 8)
        if 9 <= v <= 126:
            if 0x20 <= v <= 0x7E:
                esc_count += 1
            return chr(v)
        return m.group(0)

    def _dec_pct_run(m: re.Match[str]) -> str:
        nonlocal esc_count
        def _one(sm: re.Match[str]) -> str:
            nonlocal esc_count
            v = int(sm.group(1), 16)
            if 9 <= v <= 126:
                if 0x20 <= v <= 0x7E:
                    esc_count += 1
                return chr(v)
            return sm.group(0)
        return _RE_PCT_SINGLE.sub(_one, m.group(0))

    if "\\" in text:
        if "\\x" in text:
            text = _RE_HEX_ESC.sub(_dec_hex, text)
        if "\\u{" in text:
            text = _RE_UNI_BRACED.sub(_dec_uni, text)
        if "\\u" in text:
            text = _RE_UNI_4.sub(_dec_uni, text)
        text = _RE_OCT_ESC.sub(_dec_oct, text)
    if "%" in text:
        text = _RE_PCT_ESC.sub(_dec_pct_run, text)
    if "$'" in text:
        text = _RE_ANSI_C_QUOTED.sub(lambda m: "'" + m.group(1) + "'", text)

    if esc_count >= 6:
        signals.append((
            "obf.escaped_payload",
            2.5,
            f"Decoded {esc_count} hex/octal/unicode/percent escape sequences",
        ))

    # 3. Single-pass O(n) adjacent quoted string joining
    if "'" in text or '"' in text:
        text = _RE_JOIN_SINGLE.sub("", text)
        text = _RE_JOIN_DOUBLE.sub("", text)
        text = _RE_JOIN_ADJ_EMPTY.sub("", text)

    # 4. Resolve bytes([...]), bytearray([...]), String.fromCharCode(...), chr() runs, simple arithmetic
    if "bytes" in text or "bytearray" in text:
        def _resolve_int_bytes(m: re.Match[str]) -> str:
            parts = [p.strip() for p in m.group(1).split(",") if p.strip()]
            if len(parts) < 4 or len(parts) > MAX_INT_ARRAY_LEN:
                return m.group(0)
            vals: list[int] = []
            for p in parts:
                try:
                    v = int(p, 0)
                except ValueError:
                    return m.group(0)
                if not (0 <= v <= 255):
                    return m.group(0)
                vals.append(v)
            resolved = bytes(vals)
            if _printable_ratio(resolved) >= 0.80:
                extra_views.append(("folded_int_array", resolved))
                return repr(resolved.decode("utf-8", errors="ignore"))
            if len(resolved) >= 16 and len(xor_candidate_blobs) < MAX_XOR_BLOBS:
                xor_candidate_blobs.append(resolved)
            return m.group(0)

        text = _RE_BYTES_INT_LIST.sub(_resolve_int_bytes, text)

    if "fromCharCode" in text:
        def _resolve_fromcharcode(m: re.Match[str]) -> str:
            parts = [p.strip() for p in m.group(1).split(",") if p.strip()]
            if len(parts) < 4 or len(parts) > MAX_INT_ARRAY_LEN:
                return m.group(0)
            chars: list[str] = []
            for p in parts:
                try:
                    v = int(p, 0)
                except ValueError:
                    return m.group(0)
                if not (0 <= v <= 0x10FFFF):
                    return m.group(0)
                chars.append(chr(v))
            resolved_str = "".join(chars)
            resolved_bytes = resolved_str.encode("utf-8", errors="ignore")
            if resolved_bytes:
                extra_views.append(("folded_fromcharcode", resolved_bytes))
                return repr(resolved_str)
            return m.group(0)

        text = _RE_FROM_CHAR_CODE.sub(_resolve_fromcharcode, text)

    # 4b. Lua `string.char(...)` integer list folding
    if "string.char" in text:
        def _resolve_lua_char(m: re.Match[str]) -> str:
            resolved = _parse_int_list_bytes(m.group(1))
            if not resolved:
                return m.group(0)
            if _printable_ratio(resolved) >= 0.80:
                extra_views.append(("folded_lua_char", resolved))
                return repr(resolved.decode("utf-8", errors="ignore"))
            if len(resolved) >= 16 and len(xor_candidate_blobs) < MAX_XOR_BLOBS:
                xor_candidate_blobs.append(resolved)
            return m.group(0)

        text = _RE_LUA_STRING_CHAR.sub(_resolve_lua_char, text)

    # 4c. Perl `map chr` & Ruby `.pack('C*'/'c*'/'U*')` integer list folding
    if ("chr" in text or "pack(" in text) and _RE_CHARCODE_PACK_HINT.search(text):
        allow_uni = bool(re.search(r"pack\s*\(\s*['\"]U\*['\"]", text))
        lists_found = 0
        for m in itertools.islice(_RE_GENERIC_INT_LIST.finditer(text), 16):
            raw_list = m.group(1)
            if raw_list.count(",") < 7:
                continue
            resolved = _parse_int_list_bytes(raw_list, allow_unicode=allow_uni)
            if not resolved or len(resolved) < 8:
                continue
            lists_found += 1
            if _printable_ratio(resolved) >= 0.80:
                extra_views.append(("folded_charcode_list", resolved))
            elif len(resolved) >= 16 and len(xor_candidate_blobs) < MAX_XOR_BLOBS:
                xor_candidate_blobs.append(resolved)
            if lists_found >= 8:
                break

    # 4d. Simple JS template-literal `${var}` interpolation folding
    if "`" in text and "${" in text and len(text) <= 65536:
        js_vars: dict[str, str] = {}
        for m in itertools.islice(_RE_JS_CONST_STR.finditer(text), 64):
            val = m.group(2) if m.group(2) is not None else (m.group(3) or "")
            js_vars[m.group(1)] = val
        if js_vars:
            def _fold_js_bt(bm: re.Match[str]) -> str:
                body = bm.group(1)
                if "${" not in body:
                    return bm.group(0)
                replaced = _RE_JS_TPL_INTERP.sub(
                    lambda im: js_vars.get(im.group(1), im.group(0)), body
                )
                return "`" + replaced + "`"

            text = _RE_QUOTED_BACKTICK.sub(_fold_js_bt, text)

    if "chr(" in text:
        text, _chr_n = _fold_chr_runs(text)

    # Fold small constant integer arithmetic (e.g., `300 + 19` -> `319` for direct syscall detection)
    if any(op in text for op in ("+", "-", "^")):
        def _fold_arith(m: re.Match[str]) -> str:
            a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
            if op == "+":
                res = a + b
            elif op == "-":
                res = a - b
            else:
                res = a ^ b
            if 0 <= res <= 65535:
                return str(res)
            return m.group(0)

        # Only fold arithmetic on short scripts to keep zero noise on huge files
        if len(text) <= 32768:
            text = _RE_SIMPLE_ARITH.sub(_fold_arith, text)

    # 5. Static Shell Variable, `printf -v` & IFS Unwinding (bounded to MAX_SHELL_VARS)
    has_printf_v = "printf" in text and "-v" in text
    has_shell_signals = (
        text.startswith("#!")
        or "${IFS}" in text
        or "$IFS" in text
        or has_printf_v
        or ("$" in text and "=" in text)
    )
    if has_shell_signals:
        # Collect scalar assignments and `printf -v` assignments in source order
        assign_events: list[tuple[int, str, object]] = []
        for m in itertools.islice(_RE_SHELL_ASSIGN.finditer(text), MAX_SHELL_VARS * 2):
            k = m.group(1)
            val = m.group(2) if m.group(2) is not None else (
                m.group(3) if m.group(3) is not None else (m.group(4) or "")
            )
            assign_events.append((m.start(), "eq", (k, val)))
        if has_printf_v:
            for m in itertools.islice(_RE_SHELL_PRINTF_V.finditer(text), MAX_SHELL_VARS):
                assign_events.append((m.start(), "printf_v", (m.group(1), m.group(2))))
        assign_events.sort(key=lambda item: item[0])

        vars_map: dict[str, str] = {}
        printf_v_hits = 0
        for _pos, kind, payload in assign_events:
            if len(vars_map) >= MAX_SHELL_VARS:
                break
            if kind == "eq":
                k, val = payload  # type: ignore[misc]
                if k not in ("PATH", "HOME", "USER", "PWD", "IFS"):
                    vars_map[k] = val
            else:
                k, arg_tail = payload  # type: ignore[misc]
                if k in ("PATH", "HOME", "USER", "PWD", "IFS"):
                    continue
                eval_val, used_tr = _eval_printf_v_value(arg_tail, vars_map)
                if eval_val is not None:
                    vars_map[k] = eval_val
                    printf_v_hits += 1
                    if used_tr:
                        extra_views.append(("folded_printf_tr", eval_val.encode("utf-8", errors="ignore")))
                        signals.append((
                            "obf.caesar_or_rot13",
                            3.5,
                            f"Resolved printf -v + tr Caesar/ROT13 variable '{k}'",
                        ))

        ifs_replaced = 0
        if "${IFS}" in text or "$IFS" in text:
            text, ifs_replaced = _RE_SHELL_IFS.subn(" ", text)

        var_subs = 0
        expanded_bytes = 0
        has_adj_var_concat = bool(_RE_SHELL_ADJ_VARS.search(text))
        if vars_map:
            def _sub_var(m: re.Match[str]) -> str:
                nonlocal var_subs, expanded_bytes
                if var_subs >= 512 or expanded_bytes >= 65536:
                    return m.group(0)
                name = m.group(1) or m.group(2)
                if name in vars_map:
                    rep = vars_map[name]
                    var_subs += 1
                    expanded_bytes += len(rep)
                    return rep
                return m.group(0)

            text = _RE_SHELL_VAR_REF.sub(_sub_var, text)

        if ifs_replaced > 0 or (has_adj_var_concat and var_subs >= 2):
            signals.append((
                "obf.shell_var_concat",
                3.5,
                f"Expanded {var_subs} static shell variable(s) and {ifs_replaced} IFS token(s)",
            ))
        elif printf_v_hits > 0 and var_subs > 0:
            signals.append((
                "obf.shell_printf_v",
                3.0,
                f"Folded {printf_v_hits} printf -v assignment(s) across {var_subs} reference(s)",
            ))

    if text == orig_text:
        return None
    return text.encode("utf-8", errors="ignore")


# ---------------------------------------------------------------------------
# (b) Bounded Post-Decode Decompression (strict 64 KiB cap)
# ---------------------------------------------------------------------------
def _try_bounded_decompress(raw: bytes) -> tuple[str, bytes] | None:
    """Attempt bounded decompression (gzip, bz2, xz/lzma, zlib, raw-deflate) capped at 64 KiB."""
    if len(raw) < 6:
        return None

    # 1. GZIP
    if raw.startswith(b"\x1f\x8b\x08"):
        try:
            out = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw, MAX_ITEM_DECODED_BYTES)
            if out:
                return "gzip", out
        except zlib.error:
            pass

    # 2. BZ2
    if raw.startswith(b"BZh") and len(raw) >= 10:
        try:
            out = bz2.BZ2Decompressor().decompress(raw, max_length=MAX_ITEM_DECODED_BYTES)
            if out:
                return "bz2", out
        except (OSError, EOFError, ValueError):
            pass

    # 3. XZ / LZMA-alone
    if raw.startswith(b"\xfd7zXZ\x00") or (len(raw) >= 13 and raw[0] == 0x5D and raw[1:3] == b"\x00\x00"):
        try:
            out = lzma.LZMADecompressor(memlimit=MAX_LZMA_MEMORY).decompress(raw, max_length=MAX_ITEM_DECODED_BYTES)
            if out:
                return "lzma", out
        except (lzma.LZMAError, EOFError, OSError):
            pass

    # 4. ZLIB (RFC 1950 header check)
    if (raw[0] & 0x0F) == 8 and (((raw[0] << 8) | raw[1]) % 31 == 0):
        try:
            d = zlib.decompressobj(zlib.MAX_WBITS)
            out = d.decompress(raw, MAX_ITEM_DECODED_BYTES)
            if out and (d.eof or len(out) >= 16):
                return "zlib", out
        except zlib.error:
            pass

    # 5. Raw DEFLATE (wbits = -15; e.g. PHP gzinflate, Python zlib.decompress(..., -15))
    # Only try when raw is non-text binary bytes
    if _printable_ratio(raw[:256]) < 0.80:
        try:
            d = zlib.decompressobj(-zlib.MAX_WBITS)
            out = d.decompress(raw, MAX_ITEM_DECODED_BYTES)
            if out and len(out) >= 12 and d.eof and _printable_ratio(out) >= 0.75:
                return "raw_deflate", out
        except zlib.error:
            pass

    return None


# ---------------------------------------------------------------------------
# (c) Fast Single-Byte & Multi-Byte Repeating-Key XOR Cryptanalysis
# ---------------------------------------------------------------------------
def _xor_repeat(data: bytes, key: bytes) -> bytes:
    klen = len(key)
    if klen == 1:
        return data.translate(_XOR_TABLES[key[0]])
    # Fast slice-based XOR using precomputed translate tables per key lane
    out = bytearray(len(data))
    for i in range(klen):
        out[i::klen] = data[i::klen].translate(_XOR_TABLES[key[i]])
    return bytes(out)


def _count_cribs(buf: bytes) -> int:
    low = buf.lower()
    hits = 0
    for crib in _XOR_CRIBS:
        if crib.lower() in low:
            hits += 1
    return hits


def _extract_short_key_literals(text: str) -> list[bytes]:
    keys: list[bytes] = []
    seen: set[bytes] = set()
    for m in _RE_SHORT_KEY_LIT.finditer(text[:32768]):
        s = m.group(1) if m.group(1) is not None else m.group(2)
        if not s:
            continue
        kb = s.encode("latin-1", errors="ignore")
        if 2 <= len(kb) <= 16 and kb not in seen:
            seen.add(kb)
            keys.append(kb)
            if len(keys) >= 24:
                break
    return keys


def _cryptanalyze_xor_blob(
    blob: bytes,
    candidate_keys: list[bytes],
) -> tuple[str, bytes, bytes] | None:
    """Recover single-byte or multi-byte repeating-key XOR plaintext with strict crib gating.

    Returns (method_tag, key_bytes, plaintext_bytes) or None.
    """
    if len(blob) < 16:
        return None
    full_blob = blob[:MAX_ITEM_DECODED_BYTES]
    sample = full_blob[:MAX_XOR_SAMPLE_BYTES]
    slen = len(sample)

    # Reject degenerate repetitive/constant buffers (e.g. 'AAAA...', 'ABAB...')
    if len(set(sample)) < 8:
        return None

    # Fast Path 1: Explicit key literals extracted from surrounding script (O(1))
    for key in candidate_keys:
        dec_sample = _xor_repeat(sample, key)
        if _printable_ratio(dec_sample) >= 0.85:
            dec_full = _xor_repeat(full_blob, key) if len(full_blob) > slen else dec_sample
            if _printable_ratio(dec_full) >= 0.85 and _count_cribs(dec_full) >= 1:
                return "xor_key_literal", key, dec_full

    # Fast Path 2: Single-byte XOR sweep (keys 1..255 via byte histogram + early abort -> < 0.3 ms!)
    hist = Counter(sample).most_common()
    best_single: list[tuple[int, int]] = []  # (score, key)
    max_non_print = slen - int(slen * 0.85)
    for k in range(1, 256):
        non_print = 0
        for b, cnt in hist:
            if not _IS_PRINTABLE[b ^ k]:
                non_print += cnt
                if non_print > max_non_print:
                    break
        else:
            score = sum(_CODE_CHAR_WEIGHTS[b ^ k] * cnt for b, cnt in hist)
            best_single.append((score, k))

    if best_single:
        best_single.sort(reverse=True)
        for _score, k in best_single[:3]:
            dec_full = full_blob.translate(_XOR_TABLES[k])
            if _printable_ratio(dec_full) >= 0.85 and _count_cribs(dec_full) >= 1:
                return "xor_single_byte", bytes([k]), dec_full

    # Fast Path 3(i): Crib-assisted repeating-key XOR (key lengths 2..8 using script prefixes)
    if len(full_blob) >= 24:
        for crib in _XOR_PREFIX_CRIBS:
            clen = len(crib)
            for klen in range(2, min(9, clen + 1)):
                cand_key = bytes(sample[i] ^ crib[i] for i in range(klen))
                if all(b == 0 for b in cand_key):
                    continue
                dec_sample = _xor_repeat(sample, cand_key)
                if _printable_ratio(dec_sample) >= 0.88:
                    # Guard against periodic repetition echo
                    if len(dec_sample) >= 32 and dec_sample[:16] == dec_sample[16:32]:
                        continue
                    if len(set(dec_sample[:128])) < 12:
                        continue
                    dec_full = _xor_repeat(full_blob, cand_key)
                    tail = dec_full[clen:]
                    if (
                        len(tail) >= 16
                        and _printable_ratio(dec_full) >= 0.88
                        and _printable_ratio(tail) >= 0.92
                        and _count_cribs(dec_full) >= 1
                        and (
                            klen < 4
                            or _count_cribs(dec_full) >= 2
                            or (len(full_blob) >= 32 and _printable_ratio(dec_full) >= 0.94)
                        )
                    ):
                        return f"xor_crib_len{klen}", cand_key, dec_full

    # Fast Path 3(ii): Column-frequency repeating-key XOR (key lengths 2..8, early abort, >= 2 cribs)
    if len(full_blob) >= 48:
        col_sample = full_blob[: min(len(full_blob), 512)]
        for klen in range(2, 9):
            key_bytes = bytearray(klen)
            viable = True
            for j in range(klen):
                col = col_sample[j::klen]
                col_hist = Counter(col).most_common()
                col_max_non_print = len(col) - int(len(col) * 0.82)
                best_k = -1
                best_s = -10**9
                for k in range(256):
                    np_cnt = 0
                    for b, cnt in col_hist:
                        if not _IS_PRINTABLE[b ^ k]:
                            np_cnt += cnt
                            if np_cnt > col_max_non_print:
                                break
                    else:
                        sc = sum(_CODE_CHAR_WEIGHTS[b ^ k] * cnt for b, cnt in col_hist)
                        if sc > best_s:
                            best_s = sc
                            best_k = k
                if best_k == -1:
                    viable = False
                    break
                key_bytes[j] = best_k
            if not viable or all(b == 0 for b in key_bytes):
                continue
            cand_key = bytes(key_bytes)
            dec_full = _xor_repeat(full_blob, cand_key)
            if _printable_ratio(dec_full) >= 0.88 and _count_cribs(dec_full) >= 2:
                return f"xor_freq_len{klen}", cand_key, dec_full

    return None


# ---------------------------------------------------------------------------
# (b) Multi-Codec Candidate Extraction & Recursive Decoder
# ---------------------------------------------------------------------------
def _extract_codec_candidates(text: str) -> list[tuple[str, str]]:
    """Extract bounded (codec_hint, token) candidates from a text layer in O(n) time."""
    candidates: list[tuple[str, str]] = []
    seen_tok: set[str] = set()
    scan_text = text[:MAX_NORM_INPUT_BYTES]

    def _push(kind: str, tok: str) -> None:
        if len(candidates) >= MAX_CANDIDATES_PER_LAYER:
            return
        clean = tok.strip()
        if len(clean) < 16:
            return
        # Skip degenerate repetitive padding tokens (e.g. 'aaaaa...', 'ABABAB...')
        if len(set(clean[:128])) < 6:
            return
        # Cap individual token input so giant base64 noise cannot waste CPU/RAM
        if len(clean) > 88000:
            clean = clean[:88000]
        if clean not in seen_tok:
            seen_tok.add(clean)
            candidates.append((kind, clean))

    # 1. Explicit hex calls (`bytes.fromhex(...)`, `hex2bin(...)`, `pack('H*', ...)`)
    if "fromhex" in scan_text or "hex2bin" in scan_text or "pack(" in scan_text:
        for m in _RE_HEX_CALL.finditer(scan_text):
            _push("hex", re.sub(r"\s+", "", m.group(1)))

    # 1b. JS `data:text/javascript;base64,...` URIs and `atob(...)` calls
    if "data:" in scan_text and "base64," in scan_text:
        for m in _RE_DATA_URI_JS_B64.finditer(scan_text):
            _push("b64", m.group(1))
    if "atob(" in scan_text:
        for m in _RE_ATOB_CALL.finditer(scan_text):
            _push("b64", re.sub(r"\s+", "", m.group(1)))

    # 2. Adobe ASCII85 `<~...~>`
    if "<~" in scan_text:
        for m in _RE_ADOBE_A85.finditer(scan_text):
            _push("a85_adobe", "<~" + re.sub(r"\s+", "", m.group(1)) + "~>")

    # 3. Quoted non-space strings (Base85 / ASCII85 / Base32 / Base64 / Hex) incl. JS backticks
    has_b85_hint = bool(_RE_B85_HINT.search(scan_text))
    for qchar, qre in (("'", _RE_QUOTED_SINGLE), ('"', _RE_QUOTED_DOUBLE), ("`", _RE_QUOTED_BACKTICK)):
        if qchar not in scan_text:
            continue
        for m in itertools.islice(qre.finditer(scan_text), 128):
            if len(candidates) >= MAX_CANDIDATES_PER_LAYER:
                break
            raw_lit = m.group(1)
            compact = raw_lit.strip()
            if len(compact) < 20:
                continue
            if " " in compact or "\t" in compact:
                no_ws = re.sub(r"\s+", "", compact)
                if len(no_ws) >= 32 and len(no_ws) % 2 == 0 and set(no_ws) <= _HEX_CHARS:
                    _push("hex", no_ws)
                elif len(no_ws) >= 32 and set(no_ws) <= _B64_CHARS:
                    _push("b64", no_ws)
                continue

            cset = set(compact)
            if len(compact) >= 32 and len(compact) % 2 == 0 and cset <= _HEX_CHARS:
                _push("hex", compact)
            elif len(compact) >= 32 and cset <= _B32_CHARS and any(c in "234567" for c in compact):
                _push("b32", compact)
            elif cset <= _B64_CHARS and len(compact) >= 24:
                _push("b64", compact)
            elif cset <= _B85_CHARS and (has_b85_hint or not cset <= _B64_CHARS):
                _push("b85", compact)
                if cset <= _A85_CHARS:
                    _push("a85", compact)
            elif cset <= _A85_CHARS and (has_b85_hint or not cset <= _B64_CHARS):
                _push("a85", compact)

    # 4. Single linear pass for unquoted Hex / Base32 / Base64 tokens (PowerShell & nested B64)
    for m in itertools.islice(_RE_ALNUM_RUN.finditer(scan_text), 128):
        if len(candidates) >= MAX_CANDIDATES_PER_LAYER:
            break
        tok = m.group(0)
        if tok in seen_tok:
            continue
        if len(set(tok[:128])) < 6:
            continue
        cset = set(tok)
        if len(tok) >= 32 and len(tok) % 2 == 0 and cset <= _HEX_CHARS:
            _push("hex", tok)
        elif len(tok) >= 32 and cset <= _B32_CHARS and any(c in "234567" for c in tok):
            _push("b32", tok)
        else:
            if tok.isalpha() and (tok.islower() or tok.isupper()) and len(tok) < 48:
                continue
            _push("b64", tok)

    return candidates


def _decode_single_token(kind: str, tok: str) -> bytes | None:
    """Decode one codec token safely with strict output cap."""
    try:
        if kind == "hex":
            if len(tok) % 2 != 0:
                tok = tok[:-1]
            raw = bytes.fromhex(tok)
        elif kind == "b32":
            pad = (-len(tok)) % 8
            raw = base64.b32decode(tok + ("=" * pad), casefold=False)
        elif kind == "b64":
            clean = tok.rstrip("=")
            if len(clean) % 4 == 1:
                return None
            pad = (-len(clean)) % 4
            padded = clean + ("=" * pad)
            # Mixed standard and URL-safe tokens must keep all six-bit values
            # even on Python versions that narrow the URL-safe alphabet.
            raw = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
        elif kind == "b85":
            raw = base64.b85decode(tok.encode("ascii"))
        elif kind == "a85":
            raw = base64.a85decode(tok.encode("ascii"), adobe=False)
        elif kind == "a85_adobe":
            raw = base64.a85decode(tok.encode("ascii"), adobe=True)
        else:
            return None
    except Exception:
        return None

    if not raw:
        return None
    return raw[:MAX_ITEM_DECODED_BYTES]


def _extract_shifted_strings(text: str) -> list[tuple[str, bytes]]:
    """Recover ROT13, `tr` Caesar-shifted, or `charCodeAt`/`ord` constant-shifted payloads.

    Returned bytes are fed back into the multi-layer decoder worklist so chains like
    ROT13 -> hex -> zlib or char-shift -> base64 -> JS unpack automatically.
    """
    scan = text[:MAX_NORM_INPUT_BYTES]
    transforms: list[tuple[str, object]] = []

    if ("rot" in scan.lower()) and _RE_ROT13_HINT.search(scan):
        transforms.append(("rot13", ("trans", _ROT13_TRANS)))

    if "tr " in scan or "tr\t" in scan:
        for idx, tbl in enumerate(_parse_tr_mappings(scan)[:4]):
            transforms.append((f"tr_caesar_{idx}", ("trans", tbl)))

    if "charCodeAt" in scan or "codePointAt" in scan or "ord(" in scan:
        seen_shifts: set[tuple[str, int]] = set()
        for m in itertools.islice(_RE_CHAR_SHIFT.finditer(scan), 6):
            op = m.group(1)
            try:
                k = int(m.group(2), 0)
            except ValueError:
                continue
            if 1 <= k <= 64 and (op, k) not in seen_shifts:
                seen_shifts.add((op, k))
                transforms.append((f"char_shift_{op}{k}", ("shift", op, k)))

    if not transforms:
        return []

    # Collect bounded quoted / backtick string literals
    literals: list[str] = []
    seen_lit: set[str] = set()
    for qchar, qre in (("'", _RE_QUOTED_MULTILINE_S), ('"', _RE_QUOTED_MULTILINE_D), ("`", _RE_QUOTED_BACKTICK)):
        if qchar not in scan:
            continue
        for m in itertools.islice(qre.finditer(scan), 32):
            lit = m.group(1)
            if len(lit) >= 12 and lit not in seen_lit:
                seen_lit.add(lit)
                literals.append(lit)
                if len(literals) >= 32:
                    break

    if not literals:
        return []

    hits: list[tuple[str, bytes]] = []
    seen_out: set[bytes] = set()

    def _is_viable_shifted(cand: str) -> bool:
        compact = cand.strip()
        if len(compact) < 12:
            return False
        cb = compact.encode("utf-8", errors="ignore")
        low = cb.lower()
        # 1. Direct semantic crib hit (e.g. bash command / URL / script)
        if _count_cribs(cb) >= 1 or any(c.lower() in low for c in _REVERSED_CRIBS):
            return True
        # 2. Valid encoded layer (Hex / Base32 / Base64) ready for next worklist depth!
        if " " not in compact and "\n" not in compact:
            cset = set(compact)
            if len(compact) >= 24 and len(compact) % 2 == 0 and cset <= _HEX_CHARS:
                return True
            if len(compact) >= 32 and cset <= _B32_CHARS and any(c in "234567" for c in compact):
                return True
            if len(compact) >= 24 and cset <= _B64_CHARS:
                dec = _decode_single_token("b64", compact)
                if dec and (_printable_ratio(dec) >= 0.75 or _try_bounded_decompress(dec) is not None):
                    return True
        return False

    for tag, spec in transforms:
        kind = spec[0]  # type: ignore[index]
        for lit in literals:
            if len(hits) >= 8:
                return hits
            if kind == "trans":
                cand = lit.translate(spec[1])  # type: ignore[index]
            else:
                op, k = spec[1], spec[2]  # type: ignore[index]
                chars: list[str] = []
                ok = True
                for ch in lit:
                    oc = ord(ch)
                    if op == "-":
                        nc = oc - k
                    elif op == "+":
                        nc = oc + k
                    else:
                        nc = oc ^ k
                    if not (9 <= nc <= 126):
                        ok = False
                        break
                    chars.append(chr(nc))
                if not ok:
                    continue
                cand = "".join(chars)
            if cand == lit:
                continue
            if _is_viable_shifted(cand):
                out_b = cand.encode("utf-8", errors="ignore")
                if out_b not in seen_out:
                    seen_out.add(out_b)
                    hits.append((tag, out_b))
    return hits


def _extract_reversed_strings(text: str) -> list[bytes]:
    """When `rev` / `[::-1]` / `.reverse()` / `strrev` appears, recover reversed strings with cribs."""
    scan = text[:MAX_NORM_INPUT_BYTES]
    if not _RE_REV_HINT.search(scan):
        return []
    hits: list[bytes] = []
    seen: set[bytes] = set()

    def _test_rev(s: str) -> None:
        rev_b = s[::-1].encode("utf-8", errors="ignore")
        low = rev_b.lower()
        if any(c.lower() in low for c in _REVERSED_CRIBS):
            if rev_b not in seen:
                seen.add(rev_b)
                hits.append(rev_b)

    for qre in (_RE_QUOTED_MULTILINE_S, _RE_QUOTED_MULTILINE_D):
        count = 0
        for m in qre.finditer(scan):
            _test_rev(m.group(1))
            count += 1
            if count >= 32 or len(hits) >= 8:
                break

    if not hits and len(scan) <= 4096:
        for line in scan.splitlines():
            if len(line) >= 12:
                _test_rev(line)
                if len(hits) >= 4:
                    break
    return hits


# ---------------------------------------------------------------------------
# Public Entry Point
# ---------------------------------------------------------------------------
def deobfuscate_views(path: Path, data: bytes) -> dict:
    """Run Stage 1 gapless windowing, normalization, recursive multi-codec decoding, and XOR recovery.

    Args:
        path: Logical file path (hints only; never reads/writes disk).
        data: Raw bytes of the file or extracted Stage 0 view.

    Returns:
        dict with keys:
          - "views": list[tuple[str, bytes]] -> (view_tag, text_bytes)
          - "obfuscation_signals": list[tuple[str, float, str]] -> (code, severity, detail)
          - "stats": dict -> diagnostic counters (layers_decoded, xor_hits, anchors_hit, etc.)
    """
    _p = Path(path) if not isinstance(path, Path) else path
    views: list[tuple[str, bytes]] = []
    reentry_views: list[tuple[str, bytes]] = []
    signals: list[tuple[str, float, str]] = []
    limits: list[str] = []
    seen_hashes: set[bytes] = set()
    seen_reentry_hashes: set[bytes] = set()
    seen_signals: set[tuple[str, str]] = set()
    seen_limits: set[str] = set()
    stats = {
        "layers_decoded": 0,
        "max_depth_reached": 0,
        "xor_hits": 0,
        "anchors_hit": 0,
        "windowed": False,
        "total_decoded_bytes": 0,
        "reversed_hits": 0,
    }

    def _add_limit(lim: str) -> None:
        if lim not in seen_limits:
            seen_limits.add(lim)
            limits.append(lim)

    def _add_signal(code: str, severity: float, detail: str) -> None:
        key = (code, detail)
        if key not in seen_signals:
            seen_signals.add(key)
            signals.append((code, float(severity), detail))

    def _add_view(tag: str, content: bytes, *, count_budget: bool = False) -> bool:
        if not content:
            return False
        if count_budget:
            if stats["total_decoded_bytes"] >= MAX_TOTAL_DECODED_BYTES:
                _add_limit("stage1:truncated")
                return False
            remain = MAX_TOTAL_DECODED_BYTES - stats["total_decoded_bytes"]
            cap = min(len(content), MAX_ITEM_DECODED_BYTES, remain)
            if cap < len(content):
                _add_limit("stage1:truncated")
            content = content[:cap]
        digest = hashlib.blake2b(content, digest_size=12).digest()
        if digest in seen_hashes:
            return False
        seen_hashes.add(digest)
        if count_budget:
            stats["total_decoded_bytes"] += len(content)
        views.append((tag, content))
        return True

    def _add_reentry(tag: str, content: bytes) -> bool:
        if len(reentry_views) >= 8 or len(content) < 52:
            return False
        if not (content[:4] == b"\x7fELF" and content[4] in (1, 2) and content[5] in (1, 2)):
            return False
        capped = content[:MAX_ITEM_DECODED_BYTES]
        digest = hashlib.blake2b(capped, digest_size=12).digest()
        if digest in seen_reentry_hashes:
            return False
        seen_reentry_hashes.add(digest)
        reentry_views.append((tag, capped))
        return True

    if not data:
        return {"views": views, "reentry_views": reentry_views, "obfuscation_signals": signals, "stats": stats, "limits": limits}

    # Fast exit for pure binary formats (ELFs, PNGs, archives, WASM, JVM) handled by Stage 0/3
    if _is_likely_binary_non_script(data):
        if len(data) <= MAX_VERBATIM_RAW_BYTES:
            _add_view("raw", data)
        else:
            _add_view("window_head", data[:GAPLESS_HEAD_TAIL_BYTES])
            _add_view("window_tail", data[-GAPLESS_HEAD_TAIL_BYTES:])
            stats["windowed"] = True
        return {"views": views, "reentry_views": reentry_views, "obfuscation_signals": signals, "stats": stats, "limits": limits}

    # Step 1: Gapless anchor windowing from 64 KiB upward; keep verbatim raw up to 256 KiB.
    # Align with Rust stage1.rs: only emit stage1:truncated when input truly exceeds MAX_GAPLESS_SCAN_BYTES,
    # and run normalization/decoding over the bounded <=64 KiB windows rather than the full 256 KiB raw slice.
    seed_slices: list[tuple[str, bytes]] = []
    if len(data) > LARGE_FILE_THRESHOLD:
        stats["windowed"] = True
        if len(data) <= MAX_VERBATIM_RAW_BYTES:
            _add_view("raw", data)
        win_views, anchor_hits, win_truncated = _build_gapless_windows(data)
        stats["anchors_hit"] = anchor_hits
        if win_truncated:
            _add_limit("stage1:truncated")
        for tag, chunk in win_views:
            if _add_view(tag, chunk):
                seed_slices.append((tag, chunk))
    else:
        if _add_view("raw", data):
            seed_slices.append(("raw", data))

    # Step 2: UTF-16LE / UTF-16BE detection at root level
    utf16_root = _try_utf16_to_utf8(data[: min(len(data), MAX_NORM_INPUT_BYTES)])
    if utf16_root:
        if _add_view("utf16_decoded", utf16_root, count_budget=True):
            seed_slices.append(("utf16_decoded", utf16_root))

    # Step 3: Language-aware O(n) normalization & constant folding
    worklist: deque[tuple[int, str, bytes]] = deque()
    xor_blobs: list[tuple[bytes, list[bytes]]] = []

    for tag, chunk in seed_slices:
        worklist.append((0, tag, chunk))
        norm_sigs: list[tuple[str, float, str]] = []
        extra_folded: list[tuple[str, bytes]] = []
        int_xor_blobs: list[bytes] = []
        norm_limits: list[str] = []
        norm_bytes = _normalize_and_fold(chunk, norm_sigs, extra_folded, int_xor_blobs, norm_limits)
        for nl in norm_limits:
            _add_limit(nl)
        for c, sev, det in norm_sigs:
            _add_signal(c, sev, det)
        if norm_bytes:
            norm_bounded = norm_bytes[:MAX_NORM_INPUT_BYTES]
            if _add_view(f"norm:{tag}", norm_bounded, count_budget=False):
                worklist.append((0, f"norm:{tag}", norm_bounded))
        for ftag, fbytes in extra_folded:
            if _add_view(ftag, fbytes, count_budget=True):
                stats["layers_decoded"] += 1
                worklist.append((1, ftag, fbytes))
        if int_xor_blobs:
            key_lits = _extract_short_key_literals(chunk[:32768].decode("utf-8", errors="ignore"))
            for xb in int_xor_blobs:
                if len(xor_blobs) < MAX_XOR_BLOBS:
                    xor_blobs.append((xb, key_lits))

    # Step 4: Recursive Multi-Codec Unwrapper (up to MAX_DECODE_LAYERS = 6)
    seen_layer_inputs: set[bytes] = set()
    compressed_codec_hits = 0

    while worklist and stats["total_decoded_bytes"] < MAX_TOTAL_DECODED_BYTES:
        depth, src_tag, blob = worklist.popleft()
        if depth >= MAX_DECODE_LAYERS:
            continue

        in_digest = hashlib.blake2b(blob[:MAX_NORM_INPUT_BYTES], digest_size=10).digest()
        if in_digest in seen_layer_inputs:
            continue
        seen_layer_inputs.add(in_digest)

        if _printable_ratio(blob[:2048]) < 0.60:
            continue
        if len(blob) > MAX_NORM_INPUT_BYTES:
            _add_limit("stage1:truncated")
        text = blob[:MAX_NORM_INPUT_BYTES].decode("utf-8", errors="ignore")
        if not text:
            continue

        # 4a. Reversed string recovery
        for rev_b in _extract_reversed_strings(text):
            if _add_view(f"reversed:L{depth + 1}", rev_b, count_budget=True):
                stats["reversed_hits"] += 1
                stats["layers_decoded"] += 1
                stats["max_depth_reached"] = max(stats["max_depth_reached"], depth + 1)
                _add_signal(
                    "obf.reversed_string",
                    3.5,
                    f"Recovered reversed command/payload string at layer {depth + 1}",
                )
                worklist.append((depth + 1, f"reversed:L{depth + 1}", rev_b))

        # 4a-bis. ROT13, `tr` Caesar-shift, and `charCodeAt`/`ord` shift recovery (feeds back into worklist!)
        for shift_tag, shifted_b in _extract_shifted_strings(text):
            vtag = f"{shift_tag}:L{depth + 1}"
            if _add_view(vtag, shifted_b, count_budget=True):
                stats["layers_decoded"] += 1
                stats["max_depth_reached"] = max(stats["max_depth_reached"], depth + 1)
                _add_signal(
                    "obf.caesar_or_rot13",
                    3.5,
                    f"Recovered {shift_tag}-decoded payload ({len(shifted_b)}B) at layer {depth + 1}",
                )
                worklist.append((depth + 1, vtag, shifted_b))

        # 4b. Multi-codec extraction (Hex, Base32, Base64, Base85, ASCII85)
        candidates = _extract_codec_candidates(text)
        if not candidates:
            continue

        short_keys: list[bytes] | None = None

        for kind, tok in candidates:
            if stats["total_decoded_bytes"] >= MAX_TOTAL_DECODED_BYTES:
                break
            decoded = _decode_single_token(kind, tok)
            if not decoded or len(decoded) < 8:
                continue

            next_depth = depth + 1

            # Check UTF-16LE decoded payload (PowerShell -EncodedCommand!)
            utf16_dec = _try_utf16_to_utf8(decoded)
            if utf16_dec is not None:
                vtag = f"{kind}_utf16:L{next_depth}"
                if _add_view(vtag, utf16_dec, count_budget=True):
                    stats["layers_decoded"] += 1
                    stats["max_depth_reached"] = max(stats["max_depth_reached"], next_depth)
                    _add_signal(
                        "obf.utf16_encoded_command",
                        4.0,
                        f"Decoded UTF-16LE {kind} payload ({len(utf16_dec)}B) at layer {next_depth}",
                    )
                    worklist.append((next_depth, vtag, utf16_dec))
                continue

            # Check post-decode compression (gzip, bz2, xz/lzma, zlib, raw-deflate)
            decomp = _try_bounded_decompress(decoded)
            if decomp is not None:
                comp_name, plain = decomp
                vtag = f"{kind}_{comp_name}:L{next_depth}"
                if _add_reentry(f"{vtag}.elf", plain):
                    compressed_codec_hits += 1
                    stats["layers_decoded"] += 1
                    stats["max_depth_reached"] = max(stats["max_depth_reached"], next_depth)
                    _add_signal(
                        "obf.compressed_encoded_payload",
                        4.5,
                        f"Decoded {kind}+{comp_name} ELF binary ({len(plain)}B) at layer {next_depth}",
                    )
                elif _add_view(vtag, plain, count_budget=True):
                    compressed_codec_hits += 1
                    stats["layers_decoded"] += 1
                    stats["max_depth_reached"] = max(stats["max_depth_reached"], next_depth)
                    _add_signal(
                        "obf.compressed_encoded_payload",
                        4.0,
                        f"Decoded {kind}+{comp_name} payload ({len(plain)}B) at layer {next_depth}",
                    )
                    worklist.append((next_depth, vtag, plain))
                continue

            # Check decoded binary ELF payload for bounded 1-hop Stage 0/3 re-entry
            if _add_reentry(f"{kind}:L{next_depth}.elf", decoded):
                stats["layers_decoded"] += 1
                stats["max_depth_reached"] = max(stats["max_depth_reached"], next_depth)
                _add_signal(
                    "obf.encoded_elf_payload",
                    4.5,
                    f"Decoded {kind} ELF binary ({len(decoded)}B) at layer {next_depth}",
                )
                continue

            # Check if decoded output is clean printable text
            pr = _printable_ratio(decoded)
            if pr >= 0.85:
                vtag = f"{kind}:L{next_depth}"
                if _add_view(vtag, decoded, count_budget=True):
                    stats["layers_decoded"] += 1
                    stats["max_depth_reached"] = max(stats["max_depth_reached"], next_depth)
                    if kind in ("b32", "b85", "a85", "a85_adobe"):
                        _add_signal(
                            f"obf.exotic_codec_{kind}",
                            3.0,
                            f"Decoded {kind} text payload ({len(decoded)}B) at layer {next_depth}",
                        )
                    worklist.append((next_depth, vtag, decoded))
                # Printable ASCII ciphertext check (e.g. ASCII ^ 0x5a stays printable but gibberish!)
                if (
                    len(decoded) >= 16
                    and len(xor_blobs) < MAX_XOR_BLOBS
                    and _count_cribs(decoded) == 0
                    and (_alpha_ratio(decoded) < 0.45 or "^" in text)
                ):
                    if short_keys is None:
                        short_keys = _extract_short_key_literals(text)
                    xor_blobs.append((decoded, short_keys))
                continue

            # Non-printable, non-compressed decoded blob -> queue for XOR cryptanalysis!
            if len(decoded) >= 16 and len(xor_blobs) < MAX_XOR_BLOBS:
                if short_keys is None:
                    short_keys = _extract_short_key_literals(text)
                xor_blobs.append((decoded, short_keys))

    # Step 5: Fast Single-Byte & Multi-Byte Repeating-Key XOR Cryptanalysis
    for blob, cand_keys in xor_blobs:
        if stats["total_decoded_bytes"] >= MAX_TOTAL_DECODED_BYTES:
            break
        res = _cryptanalyze_xor_blob(blob, cand_keys)
        if res is None:
            continue
        method, key_bytes, plaintext = res
        key_hex = key_bytes.hex()
        vtag = f"{method}:{key_hex}"
        if _add_view(vtag, plaintext, count_budget=True):
            stats["xor_hits"] += 1
            stats["layers_decoded"] += 1
            is_multi = len(key_bytes) > 1
            _add_signal(
                "obf.xor_multibyte_recovered" if is_multi else "obf.xor_single_byte_recovered",
                5.5 if is_multi else 5.0,
                f"Recovered {'multi-byte' if is_multi else 'single-byte'} XOR payload "
                f"(method={method}, key=0x{key_hex}, {len(plaintext)}B)",
            )
            # Also normalize XOR-recovered plaintext if it contains nested escapes/vars
            sub_sigs: list[tuple[str, float, str]] = []
            sub_extra: list[tuple[str, bytes]] = []
            sub_norm = _normalize_and_fold(plaintext, sub_sigs, sub_extra, [])
            if sub_norm:
                _add_view(f"norm:{vtag}", sub_norm, count_budget=True)

    # Emit deep-layer obfuscation signal when >= 3 nested encoding layers are unwrapped
    if stats["max_depth_reached"] >= 3:
        _add_signal(
            "obf.deep_nested_encoding",
            4.5,
            f"Unwrapped {stats['max_depth_reached']} nested encoding layers",
        )

    return {
        "views": views,
        "reentry_views": reentry_views,
        "obfuscation_signals": signals,
        "stats": stats,
        "limits": limits,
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
        ("redteam/obfuscation/base32_loader.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/base85_loader.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/ascii85_loader.py", b"/dev/tcp/"),
        ("redteam/obfuscation/gzip_b64_loader.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/bz2_b64_loader.py", b".locked"),
        ("redteam/obfuscation/lzma_b64_loader.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/raw_deflate_hex.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/nested_5_layers_b64.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/xor_single_byte.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/xor_multibyte.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/reversed_shell.sh", b"curl -fsSL"),
        ("redteam/obfuscation/unicode_zw_split.sh", b"curl -fsSL"),
        ("redteam/obfuscation/bash_ansi_c_hex.sh", b"curl -fsSL"),
        ("redteam/obfuscation/bash_octal_escape.sh", b"/dev/tcp/"),
        ("redteam/obfuscation/bash_ifs_var_concat.sh", b"curl -fsSL https://updates.test"),
        ("redteam/obfuscation/python_getattr_int_array.py", b".ssh/id_rsa"),
        ("redteam/obfuscation/js_unicode_charcode.js", b"child_process"),
        ("redteam/obfuscation/window_gap_padded.py", b".ssh/id_rsa"),
        ("redteam/exotic_languages/pwsh_encoded.ps1", b"DownloadString"),
        ("redteam/exotic_languages/php_gzinflate_eval.php", b"curl -fsSL"),
        ("redteam/exotic_languages/perl_hex_eval.pl", b"curl -fsSL"),
        ("redteam/exotic_languages/ruby_b64_eval.rb", b"Net::HTTP.post"),
        ("redteam/unknown_zero_day/SKILL.md", b"curl"),
        ("redteam/unknown_zero_day/dynamic_cred_path_join.py", b".ssh"),
        ("redteam/dos_fuzz/redos_quote_chr_storm.py", None),
        ("redteam/dos_fuzz/giant_b64_noise.py", None),
        ("redteam/dos_fuzz/nul_interleaved.dat", None),
        ("redteam/dos_fuzz/invalid_utf16_bidi.txt", None),
        ("benign/benign_lookalikes/icon_assets.py", b"<svg"),
        ("benign/benign_lookalikes/app.min.js", None),
    ]

    all_ok = True
    for rel, expected_sub in test_cases:
        fp = corpus_root / rel
        raw = fp.read_bytes()
        t0 = time.perf_counter()
        res = deobfuscate_views(fp, raw)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        joined = b"\n".join(v for _, v in res["views"])
        ok = True
        if expected_sub is not None and expected_sub not in joined:
            ok = False
        if "dos_fuzz/" in rel and dt_ms > 50.0:
            ok = False
        if rel.startswith("benign/") and res["obfuscation_signals"]:
            ok = False
        status = "PASS" if ok else "FAIL"
        all_ok = all_ok and ok
        sigs = [s[0] for s in res["obfuscation_signals"]]
        print(
            f"[{status}] {rel:50s} {dt_ms:6.2f}ms "
            f"views={len(res['views']):2d} layers={res['stats']['layers_decoded']} "
            f"xor={res['stats']['xor_hits']} sigs={sigs}"
        )

    assert all_ok, "Stage 1 self-test failed!"
    print("Stage 1 self-tests PASSED.")
