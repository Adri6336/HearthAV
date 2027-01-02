# SPDX-License-Identifier: GPL-2.0-only
"""Stage 1 constants, printability/binary pre-checks, bounded decompression, XOR & codec decoders."""

from __future__ import annotations

import base64
import bz2
import itertools
import lzma
import operator
import re
import struct
import zlib
from collections import Counter

from hearthprobe_container_common import MAX_LZMA_MEMORY

# ---------------------------------------------------------------------------
# Hard Resource & Anti-DoS Bounds
# ---------------------------------------------------------------------------
LARGE_FILE_THRESHOLD = 256 * 1024          # > 256 KiB triggers gapless anchor windowing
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
MAX_REENTRY_VIEWS = 8                      # Max Stage 1 -> Stage 0/3/ML re-entry views
MAX_REENTRY_VIEW_BYTES = 4 * 1024 * 1024   # 4 MiB unified re-entry cap (parity with Rust)
MAX_RAW_CRYPT_INPUT = 2 * 1024 * 1024
MAX_RAW_CRYPT_SAMPLE = 16_384
MAX_RAW_CRYPT_BINARY_OUT = 256 * 1024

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


_PEM_CERT_LABELS: frozenset[str] = frozenset({
    "CERTIFICATE", "TRUSTED CERTIFICATE",
    "X509 CRL", "TRUSTED X509 CRL",
    "PUBLIC KEY", "TRUSTED PUBLIC KEY",
    "RSA PUBLIC KEY", "TRUSTED RSA PUBLIC KEY",
    "EC PUBLIC KEY", "TRUSTED EC PUBLIC KEY",
    "CERTIFICATE REQUEST", "TRUSTED CERTIFICATE REQUEST",
})
_PEM_LABEL_CHARS: frozenset[str] = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ")
_RE_PEM_CERT_BLOCK = re.compile(
    r"-----BEGIN (?:TRUSTED )?(?:CERTIFICATE|X509 CRL|PUBLIC KEY|RSA PUBLIC KEY|EC PUBLIC KEY|CERTIFICATE REQUEST)-----"
)
_OPAQUE_BINARY_NEEDLES: tuple[bytes, ...] = (
    b"http://", b"https://", b"curl", b"wget", b"/bin/sh", b"/bin/bash",
    b"eval(", b"exec(", b".ssh", b".aws", b"memfd", b"#!/", b"<?php",
    b"<script", b"/dev/tcp", b"base64", b"import ",
)


_PEM_SCRIPT_CTX_RE = re.compile(
    r"(?:\b(?:b64decode|b85decode|a85decode|b32decode|frombase64string|atob|eval|exec|getattr|builtins)\s*[(\.]"
    r"|\bBuffer\.from\s*\(|\bimport\s+(?:base64|builtins|os|sys|zlib|lzma|bz2|gzip)\b|\^)",
    re.IGNORECASE,
)


def _der_read_tlv(raw: bytes, pos: int, end: int) -> tuple[int, int, int] | None:
    """Read one ASN.1 DER TLV header at `pos`, returning `(tag, body_start, body_end)`."""
    if pos + 2 > end:
        return None
    tag = raw[pos]
    lb = raw[pos + 1]
    if lb < 0x80:
        bstart = pos + 2
        blen = lb
    elif lb == 0x81 and pos + 3 <= end:
        bstart = pos + 3
        blen = raw[pos + 2]
    elif lb == 0x82 and pos + 4 <= end:
        bstart = pos + 4
        blen = (raw[pos + 2] << 8) | raw[pos + 3]
    elif lb == 0x83 and pos + 5 <= end:
        bstart = pos + 5
        blen = (raw[pos + 2] << 16) | (raw[pos + 3] << 8) | raw[pos + 4]
    else:
        return None
    bend = bstart + blen
    if bend > end:
        return None
    return tag, bstart, bend


def _is_valid_der_sequence(raw: bytes) -> bool:
    """Verify full ASN.1 DER X.509 certificate / CRL / SPKI structure (defeats 2-byte prefix spoof)."""
    n = len(raw)
    if n < 32 or raw[0] != 0x30:
        return False
    outer = _der_read_tlv(raw, 0, n)
    if outer is None:
        return False
    _otag, obody_start, obody_end = outer
    if abs(obody_end - n) > 2:
        return False

    # Walk direct children of outer SEQUENCE (bounded to 8 children)
    children: list[tuple[int, int, int]] = []
    pos = obody_start
    while pos < obody_end and len(children) < 8:
        child = _der_read_tlv(raw, pos, obody_end)
        if child is None:
            return False
        children.append(child)
        pos = child[2]
    if pos != obody_end or len(children) < 2:
        return False

    # X.509 Certificate / CRL / CSR: SEQUENCE { SEQUENCE (tbs), SEQUENCE { OID ... }, BIT STRING }
    if (
        len(children) == 3
        and children[0][0] == 0x30
        and children[1][0] == 0x30
        and children[2][0] == 0x03
    ):
        alg = _der_read_tlv(raw, children[1][1], children[1][2])
        return alg is not None and alg[0] == 0x06

    # SubjectPublicKeyInfo: SEQUENCE { SEQUENCE { OID ... }, BIT STRING }
    if len(children) == 2 and children[0][0] == 0x30 and children[1][0] == 0x03:
        alg = _der_read_tlv(raw, children[0][1], children[0][2])
        return alg is not None and alg[0] == 0x06

    # PKCS#1 RSA public key: SEQUENCE { INTEGER (n), INTEGER (e) }
    if len(children) == 2 and children[0][0] == 0x02 and children[1][0] == 0x02:
        return (children[0][2] - children[0][1]) >= 32
    return False


def _strip_verified_pem_cert_blocks(text: str, *, allow_strip: bool = True) -> str:
    """Strip verified X.509 ASN.1 DER PEM blocks in non-script files before XOR/codec scan."""
    if not allow_strip or "-----BEGIN " not in text or "-----END " not in text:
        return text
    if text.lstrip().startswith("#!") or _PEM_SCRIPT_CTX_RE.search(text[:8192]):
        return text

    out: list[str] = []
    pos = 0
    changed = False
    while pos < len(text):
        begin_pos = text.find("-----BEGIN ", pos)
        if begin_pos == -1:
            out.append(text[pos:])
            break
        label_start = begin_pos + 11
        hdr_end = text.find("-----", label_start, label_start + 48)
        if hdr_end == -1:
            out.append(text[pos:])
            break
        body_start = hdr_end + 5
        label = text[label_start:hdr_end]
        if label not in _PEM_CERT_LABELS:
            out.append(text[pos:body_start])
            pos = body_start
            continue
        end_pos = text.find("-----END ", body_start, body_start + 65536 + 128)
        if end_pos == -1:
            if text.find("-----END ", body_start) == -1:
                out.append(text[pos:])
                break
            out.append(text[pos:body_start])
            pos = body_start
            continue
        end_label_start = end_pos + 9
        end_hdr_end = text.find("-----", end_label_start, end_label_start + 48)
        if end_hdr_end == -1:
            out.append(text[pos:body_start])
            pos = body_start
            continue
        end_label = text[end_label_start:end_hdr_end]
        block_end = end_hdr_end + 5
        body = text[body_start:end_pos].strip()
        if end_label in _PEM_CERT_LABELS and 32 <= len(body) <= 65536:
            compact = "".join(body.split())
            if set(compact) <= _B64_CHARS:
                try:
                    raw = base64.b64decode(compact, validate=True)
                except Exception:
                    raw = b""
                if raw and _is_valid_der_sequence(raw):
                    out.append(text[pos:begin_pos])
                    out.append("\n")
                    pos = block_end
                    changed = True
                    continue
        out.append(text[pos:block_end])
        pos = block_end
    return "".join(out) if changed else text


def _is_opaque_binary_blob(data: bytes) -> bool:
    """Fast O(1)-sampled check for opaque high-entropy / random binary padding blobs."""
    n = len(data)
    if n < 256:
        return False
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return False
    mid = max(0, (n // 2) - 256)
    slices = (data[:512], data[mid : mid + 512], data[-512:])
    for sl in slices:
        if len(sl.translate(None, _CONTROL_NON_TEXT_BYTES)) == len(sl):
            return False
        if (len(sl.translate(None, _NON_PRINTABLE_BYTES)) / len(sl)) >= 0.55:
            return False
    if _try_utf16_to_utf8(data[:512]) is not None:
        return False
    low_check = data if n <= 262144 else (data[:131072] + data[-131072:])
    for needle in _OPAQUE_BINARY_NEEDLES:
        if needle in low_check:
            return False
    return True


def _alpha_ratio(buf: bytes) -> float:
    if not buf:
        return 0.0
    sample = buf[:1024]
    return len(sample.translate(None, _NON_ALPHA_BYTES)) / len(sample)


def _mo_rev1_check_sysdep_str(data: bytes, endian: str, sp: int, n_seg: int) -> int | None:
    """Validate one GNU Gettext rev-1 sysdep_string entry and return its max end offset."""
    n = len(data)
    if sp < 48 or sp + 4 > n:
        return None
    cur_off = int.from_bytes(data[sp : sp + 4], endian)
    if cur_off < 48 or cur_off > n:
        return None
    pos, mx = sp + 4, cur_off
    for _ in range(256):
        if pos + 8 > n:
            return None
        sl = int.from_bytes(data[pos : pos + 4], endian)
        sref = int.from_bytes(data[pos + 4 : pos + 8], endian)
        pos += 8
        cur_off += sl
        if cur_off > n:
            return None
        mx = max(mx, cur_off, pos)
        if sref == 0xFFFFFFFF:
            return mx
        if sref >= n_seg:
            return None
    return None


def _mo_rev1_sysdep_end(data: bytes, endian: str, orig_off: int, trans_off: int) -> int | None:
    """Validate GNU Gettext rev-1 sysdep segment/string tables and return max end offset."""
    n = len(data)
    if n < 48 or orig_off < 48 or trans_off < 48:
        return None
    n_seg, seg_off, n_sys, o_sys, t_sys = (int.from_bytes(data[i : i + 4], endian) for i in range(28, 48, 4))
    if n_seg > 65_536 or n_sys > 65_536:
        return None
    mx = 48
    if n_seg > 0:
        if seg_off < 48 or seg_off + n_seg * 8 > n:
            return None
        mx = max(mx, seg_off + n_seg * 8)
        for i in range(n_seg):
            slen = int.from_bytes(data[seg_off + i * 8 : seg_off + i * 8 + 4], endian)
            soff = int.from_bytes(data[seg_off + i * 8 + 4 : seg_off + i * 8 + 8], endian)
            if soff < 48 or soff + slen > n:
                return None
            mx = max(mx, soff + slen)
    for tbl in (o_sys, t_sys):
        if n_sys == 0:
            continue
        if tbl < 48 or tbl + n_sys * 4 > n:
            return None
        mx = max(mx, tbl + n_sys * 4)
        for j in range(min(n_sys, 256)):
            sp = int.from_bytes(data[tbl + j * 4 : tbl + j * 4 + 4], endian)
            end = _mo_rev1_check_sysdep_str(data, endian, sp, n_seg)
            if end is None:
                return None
            mx = max(mx, end)
    return mx


def _is_valid_gettext_mo(data: bytes) -> bool:
    """Structurally validate a GNU Gettext .mo binary catalog (anti-spoofing)."""
    n = len(data)
    if n < 28:
        return False
    magic = data[:4]
    if magic == b"\xde\x12\x04\x95":
        endian = "little"
    elif magic == b"\x95\x04\x12\xde":
        endian = "big"
    else:
        return False
    rev = int.from_bytes(data[4:8], endian)
    if rev > 1:
        return False
    nstrings = int.from_bytes(data[8:12], endian)
    orig_off = int.from_bytes(data[12:16], endian)
    trans_off = int.from_bytes(data[16:20], endian)
    hash_sz = int.from_bytes(data[20:24], endian)
    hash_off = int.from_bytes(data[24:28], endian)
    if nstrings == 0 or nstrings > 1_000_000 or orig_off < 28 or trans_off < 28 or orig_off == trans_off:
        return False
    tab_bytes = nstrings * 8
    orig_end, trans_end = orig_off + tab_bytes, trans_off + tab_bytes
    if orig_end > n or trans_end > n or (orig_off < trans_end and trans_off < orig_end):
        return False
    max_end = max(orig_end, trans_end)
    if rev == 1:
        sys_end = _mo_rev1_sysdep_end(data, endian, orig_off, trans_off)
        if sys_end is None:
            return False
        max_end = max(max_end, sys_end)
    if hash_sz > 0:
        hend = hash_off + hash_sz * 4
        if hash_off < 28 or hend > n:
            return False
        max_end = max(max_end, hend)
    indices = list(range(min(nstrings, 64)))
    if nstrings > 64:
        indices.append(nstrings - 1)
    for base in (orig_off, trans_off):
        for i in indices:
            pos = base + i * 8
            slen = int.from_bytes(data[pos : pos + 4], endian)
            soff = int.from_bytes(data[pos + 4 : pos + 8], endian)
            send = soff + slen
            if soff < 28 or send >= n or data[send] != 0:
                return False
            max_end = max(max_end, send + 1)
    return (n - max_end) <= 64


def _is_likely_binary_non_script(data: bytes) -> bool:
    """Quickly identify pure binary executables/archives/media/fonts that Stage 0/3 handle.

    Requires structural format validation plus low printability (< 0.85) for
    ASCII-prefix magics so executable scripts beginning with `ID3=1`, `OggS=1`, `RIFF=1`,
    `GIF89a=1`, `#   ftyp`, or `#` + 256*'A' + `ustar ` can never short-circuit Stage 1.
    """
    n = len(data)
    if n < 16:
        return False
    if _is_valid_gettext_mo(data):
        return True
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


def _accept_crib_xor_candidate(
    dec_full: bytes, clen: int, crib: bytes, klen: int
) -> bool:
    """Validate crib-assisted repeating-key XOR candidate against tail printability/crib gates."""
    if dec_full[:clen] != crib:
        return False
    tail = dec_full[clen:]
    return (
        len(tail) >= 16
        and _printable_ratio(dec_full) >= 0.88
        and _printable_ratio(tail) >= 0.92
        and _alpha_ratio(tail) >= 0.35
        and (
            _count_cribs(tail) >= 1
            or (klen < 4 and clen >= 7 and _alpha_ratio(tail) >= 0.45)
        )
    )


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
                    if _accept_crib_xor_candidate(dec_full, clen, crib, klen):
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
                    # Fast 8-byte prefix rejection using lookup table before summing histogram
                    if (
                        not _IS_PRINTABLE[col[0] ^ k]
                        and len(col) > 1
                        and not _IS_PRINTABLE[col[1] ^ k]
                    ):
                        continue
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
def _extract_codec_candidates(text: str, *, allow_pem_strip: bool = True) -> list[tuple[str, str]]:
    """Extract bounded (codec_hint, token) candidates from a text layer in O(n) time."""
    candidates: list[tuple[str, str]] = []
    seen_tok: set[str] = set()
    scan_text = _strip_verified_pem_cert_blocks(text[:MAX_NORM_INPUT_BYTES], allow_strip=allow_pem_strip)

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

    # 0. Any unstripped PEM armor blocks (fake DER / embedded in scripts) joined across line wraps
    if "-----BEGIN " in scan_text and "-----END " in scan_text:
        p_pos = 0
        p_found = 0
        while p_found < 8 and p_pos < len(scan_text):
            b_idx = scan_text.find("-----BEGIN ", p_pos)
            if b_idx == -1:
                break
            l_start = b_idx + 11
            h_end = scan_text.find("-----", l_start, l_start + 41)
            if h_end == -1:
                break
            body_start = h_end + 5
            label = scan_text[l_start:h_end]
            if not (3 <= len(label) <= 40 and set(label) <= _PEM_LABEL_CHARS):
                p_pos = body_start
                continue
            e_idx = scan_text.find("-----END ", body_start, body_start + 65536 + 128)
            if e_idx == -1:
                if scan_text.find("-----END ", body_start) == -1:
                    break
                p_pos = body_start
                continue
            el_start = e_idx + 9
            eh_end = scan_text.find("-----", el_start, el_start + 41)
            if eh_end == -1:
                p_pos = body_start
                continue
            end_label = scan_text[el_start:eh_end]
            p_pos = eh_end + 5
            if not (3 <= len(end_label) <= 40 and set(end_label) <= _PEM_LABEL_CHARS):
                continue
            body = scan_text[body_start:e_idx].strip()
            if 24 <= len(body) <= 65536:
                compact = "".join(body.split())
                if len(compact) >= 24 and set(compact) <= _B64_CHARS:
                    _push("b64", compact)
                    p_found += 1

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
    has_b85_hint = ("85" in scan_text) and bool(_RE_B85_HINT.search(scan_text))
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
    # Fast C-level pre-check avoids regex scanning across large plain-English prose lacking >=24-char runs.
    run_alnum_scan = True
    if len(scan_text) >= 4096 and scan_text.isascii():
        raw_ascii = scan_text.encode("ascii")
        _run_tbl = getattr(_extract_codec_candidates, "_run_tbl", None)
        if _run_tbl is None:
            _al = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/_-="
            _run_tbl = bytes.maketrans(_al, b"A" * len(_al))
            _extract_codec_candidates._run_tbl = _run_tbl  # type: ignore[attr-defined]
        run_alnum_scan = (b"A" * 24) in raw_ascii.translate(_run_tbl)
    if run_alnum_scan:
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


def _is_viable_transformed_candidate(cand: str) -> bool:
    """Accept transformed text containing plaintext cribs OR a valid encoded/compressed layer."""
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
            dec = _decode_single_token("hex", compact)
            if dec and (_printable_ratio(dec) >= 0.75 or _try_bounded_decompress(dec) is not None):
                return True
        if len(compact) >= 32 and cset <= _B32_CHARS and any(c in "234567" for c in compact):
            dec = _decode_single_token("b32", compact)
            if dec and (_printable_ratio(dec) >= 0.75 or _try_bounded_decompress(dec) is not None):
                return True
        if len(compact) >= 24 and cset <= _B64_CHARS:
            dec = _decode_single_token("b64", compact)
            if dec and (_printable_ratio(dec) >= 0.75 or _try_bounded_decompress(dec) is not None):
                return True
    return False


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
            if _is_viable_transformed_candidate(cand):
                out_b = cand.encode("utf-8", errors="ignore")
                if out_b not in seen_out:
                    seen_out.add(out_b)
                    hits.append((tag, out_b))
    return hits


def _extract_reversed_strings(text: str) -> list[bytes]:
    """When `rev` / `[::-1]` / `.reverse()` / `strrev` appears, recover reversed commands or encoded blobs."""
    scan = text[:MAX_NORM_INPUT_BYTES]
    if "rev" not in scan and "::-1" not in scan:
        return []
    if not _RE_REV_HINT.search(scan):
        return []
    hits: list[bytes] = []
    seen: set[bytes] = set()

    def _test_rev(s: str) -> None:
        rev_s = s[::-1]
        if _is_viable_transformed_candidate(rev_s):
            rev_b = rev_s.encode("utf-8", errors="ignore")
            if rev_b not in seen:
                seen.add(rev_b)
                hits.append(rev_b)

    for qre in (_RE_QUOTED_MULTILINE_S, _RE_QUOTED_MULTILINE_D, _RE_QUOTED_BACKTICK):
        count = 0
        for m in qre.finditer(scan):
            _test_rev(m.group(1))
            count += 1
            if count >= 32 or len(hits) >= 8:
                break

    if len(hits) < 8:
        for m in itertools.islice(_RE_ALNUM_RUN.finditer(scan), 32):
            _test_rev(m.group(0))
            if len(hits) >= 8:
                break

    if not hits and len(scan) <= 4096:
        for line in scan.splitlines():
            if len(line) >= 12:
                _test_rev(line)
                if len(hits) >= 4:
                    break
    return hits


# ---------------------------------------------------------------------------
# (e) Raw-Buffer CBC-XOR, ADD+ROT & Linear ADD+ROT Recovery + Re-Entry Gate
# ---------------------------------------------------------------------------
def _build_raw_ascii_weights() -> tuple[float, ...]:
    w = [-6.0] * 256
    for b, val in ((10, 2.2), (13, 0.8), (9, 1.6), (32, 3.4)):
        w[b] = val
    scores = (
        3.2, 2.9, 2.7, 2.6, 2.6, 2.5, 2.4, 2.2, 2.3, 2.1, 2.0, 2.1, 1.9,
        1.9, 1.6, 1.7, 1.6, 1.8, 1.5, 1.4, 1.3, 1.2, 0.8, 0.9, 0.7, 0.8,
    )
    for ch, sc in zip(b"etaoinshrdlcumwfgypbvkjxqz", scores):
        w[ch] = sc
        w[ch - 32] = sc * 0.72
    for d in range(ord("0"), ord("9") + 1):
        w[d] = 1.3
    for p in b".,:/_-()[]{}=;'\"$<>!+*#\\":
        w[p] = 1.1
    for c in range(0x21, 0x7F):
        if w[c] < 0.0:
            w[c] = 0.15
    return tuple(w)


_RAW_ASCII_WEIGHTS = _build_raw_ascii_weights()
_ROR8_TABLES: tuple[bytes, ...] = tuple(
    bytes(((b >> r) | (b << (8 - r))) & 0xFF for b in range(256)) for r in range(8)
)
_SUB8_TABLES: tuple[bytes, ...] = tuple(
    bytes((b - k) & 0xFF for b in range(256)) for k in range(256)
)
_RAW_B64_BYTES = frozenset(b" \n\r\tABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_")
_RAW_ELF_MACHINES = frozenset({3, 40, 62, 183, 243, 247})
_PKL_OPS_FAST = frozenset(b"().012BCFGILMNPRSTUVXabcdefghijlopqrstu]}" + bytes(range(0x80, 0x99)))
_PKL_IDENT_RE_FAST = re.compile(rb"^[A-Za-z_][A-Za-z0-9_.]{0,127}$")
_PKL_POST_GLOBAL_FAST = frozenset(
    b"().02BCFGILNPSTUVXchjpqrs]}"
    + bytes((0x82, 0x83, 0x84, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F, 0x94, 0x95))
)
_PKL_POST_CONT_FAST = frozenset(b"qrp(suae.\x94")
_PKL_POST_MARK_FAST = frozenset(
    b"()BCFGILNPSTUVXcdghjlt]}"
    + bytes((0x82, 0x83, 0x84, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D, 0x8E, 0x8F, 0x91))
)
_PKL_POST_STR_FAST = frozenset(b"SVUXTpqrQ.\x8c\x8d\x93\x94")
_PKL_POST_EXT_FAST = frozenset(b".()Rqpr" + bytes((0x81, 0x85, 0x86, 0x87, 0x92, 0x94)))


def _is_valid_tar_fast(buf: bytes) -> bool:
    if len(buf) < 512:
        return False
    hdr = buf[:512]
    if hdr[257:263] not in (b"ustar\x00", b"ustar "):
        return False
    raw_chk = hdr[148:156].rstrip(b"\x00 ").strip()
    if not raw_chk:
        return False
    try:
        expected = int(raw_chk, 8)
    except ValueError:
        return False
    actual = sum(hdr[:148]) + 8 * 32 + sum(hdr[156:512])
    return actual == expected and expected > 0


def _looks_like_pickle_head_fast(buf: bytes) -> bool:
    if len(buf) < 3:
        return False
    b0 = buf[0]
    if b0 == 0x80:
        return buf[1] <= 5 and buf[2] in _PKL_OPS_FAST
    if b0 == ord("c") or (b0 == ord("(") and buf[1] == ord("c")):
        p = 1 if b0 == ord("c") else 2
        nl1 = buf.find(b"\n", p, min(len(buf), p + 130))
        if nl1 == -1:
            return False
        nl2 = buf.find(b"\n", nl1 + 1, min(len(buf), nl1 + 130))
        return (
            nl2 != -1
            and nl2 + 1 < len(buf)
            and bool(_PKL_IDENT_RE_FAST.match(buf[p:nl1]))
            and bool(_PKL_IDENT_RE_FAST.match(buf[nl1 + 1 : nl2]))
            and buf[nl2 + 1] in _PKL_POST_GLOBAL_FAST
        )
    if b0 == ord("("):
        return (buf[2] in (39, 34)) if buf[1] == ord("S") else (buf[1] in _PKL_POST_MARK_FAST)
    if b0 in (ord("}"), ord("]"), ord(")")):
        return buf[1] in _PKL_POST_CONT_FAST
    if b0 == ord("S") and len(buf) >= 4 and buf[1] in (39, 34):
        nl = buf.find(b"\n", 2, min(len(buf), 260))
        return nl > 2 and buf[nl - 1] == buf[1] and nl + 1 < len(buf) and buf[nl + 1] in _PKL_POST_STR_FAST
    if b0 in (ord("U"), 0x8C):
        end = 2 + buf[1]
        return end < len(buf) and buf[end] in _PKL_POST_STR_FAST
    if b0 in (0x82, 0x83, 0x84):
        arg_len = 1 if b0 == 0x82 else (2 if b0 == 0x83 else 4)
        return len(buf) >= 2 + arg_len and buf[1 + arg_len] in _PKL_POST_EXT_FAST and b"." in buf[1 + arg_len : 256]
    return False


def _is_reentry_artifact(data: bytes) -> bool:
    """True for decoded/recovered structured formats eligible for 1-hop Stage 0/3/ML re-entry."""
    n = len(data)
    if n < 3:
        return False
    if n >= 52 and data[:4] == b"\x7fELF" and data[4] in (1, 2) and data[5] in (1, 2):
        return True
    if n >= 22 and data[:4] == b"PK\x03\x04":
        return True
    if n >= 18 and data[:3] == b"\x1f\x8b\x08" and (data[3] & 0xE0) == 0:
        return True
    if n >= 9 and data[:4] == b"\x28\xb5\x2f\xfd":
        return True
    if n >= 14 and data[:3] == b"BZh" and 49 <= data[3] <= 57:
        return True
    if n >= 12 and data[:6] == b"\xfd7zXZ\x00":
        return True
    if n >= 512 and _is_valid_tar_fast(data):
        return True
    if n >= 8 and data[:8] == b"\x00asm\x01\x00\x00\x00":
        return True
    if n >= 10 and data[:4] == b"\xca\xfe\xba\xbe" and 45 <= struct.unpack_from(">H", data, 6)[0] <= 85:
        return True
    if n >= 12 and (data[:4] == b"\x1bLua" or data[:4] == b"\x1bLJ"):
        return True
    if n >= 16 and data[2:4] == b"\r\n" and 3000 <= struct.unpack_from("<H", data, 0)[0] <= 3800:
        return True
    if n >= 24 and data[:4] == b"GGUF" and data[5:8] == b"\x00\x00\x00" and data[4] in (1, 2, 3):
        return True
    if n >= 24 and data[8:9] == b"{":
        hdr_len = struct.unpack_from("<Q", data, 0)[0]
        if 16 <= hdr_len <= 100 * 1024 * 1024:
            head = data[8 : min(n, 8 + min(hdr_len, 4096))]
            if b'"data_offsets"' in head or b'"__metadata__"' in head:
                return True
    return _looks_like_pickle_head_fast(data[:256])


def _validate_recovered_elf_strict(dec: bytes) -> bool:
    if len(dec) < 52 or dec[:4] != b"\x7fELF":
        return False
    ei_class, ei_data, ei_ver = dec[4], dec[5], dec[6]
    if ei_class not in (1, 2) or ei_data not in (1, 2) or ei_ver != 1 or dec[9:16] != b"\x00" * 7:
        return False
    end = "<" if ei_data == 1 else ">"
    e_type, e_machine, e_version = struct.unpack_from(f"{end}HHI", dec, 16)
    if not (1 <= e_type <= 4) or e_machine not in _RAW_ELF_MACHINES or e_version != 1:
        return False
    if ei_class == 2:
        if len(dec) < 64:
            return False
        e_phoff = struct.unpack_from(f"{end}Q", dec, 32)[0]
        e_ehsize, e_phentsize, e_phnum, e_shentsize = struct.unpack_from(f"{end}HHHH", dec, 52)
        return e_ehsize == 64 and e_phentsize in (0, 56) and e_phoff in (0, 64) and e_phnum <= 64 and e_shentsize in (0, 64)
    e_phoff = struct.unpack_from(f"{end}I", dec, 28)[0]
    e_ehsize, e_phentsize, e_phnum, e_shentsize = struct.unpack_from(f"{end}HHHH", dec, 40)
    return e_ehsize == 52 and e_phentsize in (0, 32) and e_phoff in (0, 52) and e_phnum <= 64 and e_shentsize in (0, 40)


def _quick_magic4(b0: int, b1: int, b2: int, b3: int) -> bool:
    return (
        (b0 == 0x7F and b1 == 69 and b2 == 76 and b3 == 70)
        or (b0 == 35 and b1 == 33 and b2 == 47)
        or (b0 == 80 and b1 == 75 and b2 == 3 and b3 == 4)
        or (b0 == 0x1F and b1 == 0x8B and b2 == 0x08)
        or (b0 == 0x28 and b1 == 0xB5 and b2 == 0x2F and b3 == 0xFD)
    )


def _accept_recovered_raw_text(dec: bytes) -> bool:
    n = len(dec)
    if n < 16:
        return False
    hist = Counter(dec)
    w = _RAW_ASCII_WEIGHTS
    pr = ws = alpha = 0
    wsum = 0.0
    for b, cnt in hist.items():
        if _IS_PRINTABLE[b]:
            pr += cnt
        if b in (32, 10, 13, 9):
            ws += cnt
        if 65 <= b <= 90 or 97 <= b <= 122:
            alpha += cnt
        wsum += w[b] * cnt
    if dec.startswith(b"#!/") and pr / n >= 0.85 and b"\n" in dec:
        return True
    return pr / n >= 0.88 and alpha / n >= 0.30 and ws / n >= 0.04 and wsum / n >= 1.25 and _count_cribs(dec) >= 1


def _has_known_raw_plaintext_header(buf: bytes) -> bool:
    if len(buf) < 8:
        return False
    return _is_likely_binary_non_script(buf) or buf.startswith((b"%PDF-", b"#!/", b"!<arch>\n", b"070701", b"070702")) or _is_valid_tar_fast(buf)


def _is_valid_printable_utf8_sample(sample: bytes) -> bool:
    if not sample or sample.isascii():
        return False
    try:
        text = sample.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        if exc.reason == "unexpected end of data" and exc.start >= len(sample) - 3:
            try:
                text = sample[: exc.start].decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                return False
        else:
            return False
    if not text:
        return False
    non_ascii = 0
    for ch in text:
        cp = ord(ch)
        if cp < 0x80:
            if not _IS_PRINTABLE[cp]:
                return False
        elif 0x80 <= cp <= 0x9F:
            return False
        else:
            non_ascii += 1
    return non_ascii > 0


def _looks_like_raw_readable_text(buf: bytes) -> bool:
    sample = buf[:4096]
    n = len(sample)
    if n == 0:
        return False
    hist = Counter(sample)
    w = _RAW_ASCII_WEIGHTS
    pr = ws = alpha = b64_r = 0
    wsum = 0.0
    for b, cnt in hist.items():
        if _IS_PRINTABLE[b]:
            pr += cnt
        if b in (32, 10, 13, 9):
            ws += cnt
        if 65 <= b <= 90 or 97 <= b <= 122:
            alpha += cnt
        if b in _RAW_B64_BYTES:
            b64_r += cnt
        wsum += w[b] * cnt
    if pr / n >= 0.95 and (b64_r / n >= 0.96 or sample.startswith(b"-----BEGIN ")):
        return True
    if pr / n >= 0.85 and ws / n >= 0.045 and alpha / n >= 0.30 and wsum / n >= 1.20:
        return True
    return _is_valid_printable_utf8_sample(sample)


_SORTED_RAW_WEIGHTS: tuple[float, ...] = tuple(sorted(_RAW_ASCII_WEIGHTS, reverse=True))
_RAW_WEIGHT_CACHE: tuple[tuple[tuple[float, ...], ...], tuple[tuple[float, ...], ...]] | None = None
_LINEAR_STEP_CACHE: dict[int, bytes] = {}
_RAW_MAGIC4_SPECS: tuple[tuple[int, int, int, int, int], ...] = (
    (0x7F, 69, 76, 70, 4),
    (35, 33, 47, 0, 3),
    (80, 75, 3, 4, 4),
    (0x1F, 0x8B, 0x08, 0, 3),
    (0x28, 0xB5, 0x2F, 0xFD, 4),
)


def _raw_weight_tables() -> tuple[tuple[tuple[float, ...], ...], tuple[tuple[float, ...], ...]]:
    global _RAW_WEIGHT_CACHE
    if _RAW_WEIGHT_CACHE is None:
        w = _RAW_ASCII_WEIGHTS
        xor_t = tuple(tuple(w[b ^ k] for b in range(256)) for k in range(256))
        sub_t = tuple(tuple(w[(b - k) & 0xFF] for b in range(256)) for k in range(256))
        _RAW_WEIGHT_CACHE = (xor_t, sub_t)
    return _RAW_WEIGHT_CACHE


def _vec_sub_mod256(a: bytes, b: bytes) -> bytes:
    """Exact lane-wise `(a[i] - b[i]) & 0xFF` in C using bigint arithmetic (no cross-byte borrows)."""
    n = len(a)
    hi = int.from_bytes(b"\x80" * n, "big")
    lo = int.from_bytes(b"\x7f" * n, "big")
    ai = int.from_bytes(a, "big")
    bi = int.from_bytes(b, "big")
    t = (ai | hi) - (bi & lo)
    return (t ^ ((ai ^ bi ^ hi) & hi)).to_bytes(n, "big")


def _hist_bounds(hist: Counter[int], threshold: float, denom: float) -> tuple[bool, int, float]:
    """Lossless rearrangement bound returning `(feasible, top_byte, min_top_weight)`."""
    sc = sorted(hist.values(), reverse=True)
    if sum(map(operator.mul, sc, _SORTED_RAW_WEIGHTS)) < threshold * denom:
        return False, 0, 99.0
    top_b = max(hist, key=hist.__getitem__)
    rest_ub = sum(map(operator.mul, sc[1:], _SORTED_RAW_WEIGHTS))
    min_top_w = (threshold * denom - rest_ub) / sc[0]
    return True, top_b, min_top_w


def _counts_list_from_hist(hist: Counter[int]) -> list[int]:
    counts = [0] * 256
    for b, cnt in hist.items():
        counts[b] = cnt
    return counts


def _cryptanalyze_raw_cbc_xor(blob: bytes, sample: bytes, text_cap: int) -> tuple[str, bool, bytes] | None:
    if len(sample) < 24:
        return None
    n = len(sample) - 1
    diffs = (int.from_bytes(sample[1:], "big") ^ int.from_bytes(sample[:-1], "big")).to_bytes(n, "big")
    dhist = Counter(diffs)
    denom = float(n)
    ok, top_b, min_w = _hist_bounds(dhist, 1.10, denom)
    if not ok:
        return None
    xor_t, _ = _raw_weight_tables()
    dcounts = _counts_list_from_hist(dhist)
    mul = operator.mul
    w = _RAW_ASCII_WEIGHTS
    best_w, best_k = -1e9, 0
    for k in range(256):
        if w[top_b ^ k] < min_w:
            continue
        mw = sum(map(mul, dcounts, xor_t[k]))
        if mw > best_w:
            best_w, best_k = mw, k
    if best_w / denom < 1.10:
        return None

    def _dec_cbc(src: bytes) -> bytes:
        if not src:
            return b""
        xt = _XOR_TABLES[best_k]
        if len(src) == 1:
            return bytes((src[0] ^ best_k,))
        sd = (int.from_bytes(src[1:], "big") ^ int.from_bytes(src[:-1], "big")).to_bytes(len(src) - 1, "big")
        body = sd.translate(xt)
        b0 = ord("#") if body[:2] == b"!/" else (src[0] ^ best_k)
        return bytes((b0,)) + body

    dec_s = _dec_cbc(sample)
    if _accept_recovered_raw_text(dec_s) or _accept_recovered_raw_text(dec_s[1:]):
        return (f"raw_cbc_xor_0x{best_k:02x}", False, _dec_cbc(blob[:text_cap]))
    return None


def _check_raw_binary_or_text(
    blob: bytes, tag: str, dec_s: bytes, dec_fn, text_cap: int, bin_cap: int,
) -> tuple[str, bool, bytes] | None:
    if _validate_recovered_elf_strict(dec_s):
        full = dec_fn(blob[:bin_cap])
        if _validate_recovered_elf_strict(full):
            return (tag, True, full)
    if len(dec_s) >= 34 and dec_s[:4] == b"PK\x03\x04":
        meth, nlen = struct.unpack_from("<H", dec_s, 8)[0], struct.unpack_from("<H", dec_s, 26)[0]
        if meth in (0, 8) and 1 <= nlen <= 256 and 30 + nlen < len(dec_s):
            return (tag, True, dec_fn(blob[:bin_cap]))
    if len(dec_s) >= 20 and dec_s[:3] == b"\x1f\x8b\x08" and (dec_s[3] & 0xE0) == 0 and dec_s[8] in (0, 2, 4):
        full = dec_fn(blob[:bin_cap])
        if _try_bounded_decompress(full) is not None:
            return (tag, True, full)
    if _accept_recovered_raw_text(dec_s):
        return (tag, False, dec_fn(blob[:text_cap]))
    return None


def _cryptanalyze_raw_add_rot(
    blob: bytes, sample: bytes, hist: Counter[int], text_cap: int, bin_cap: int,
) -> tuple[str, bool, bytes] | None:
    slen = float(len(sample))
    b0, b1, b2, b3 = sample[0], sample[1], sample[2], sample[3]
    for r in range(8):
        rtbl = _ROR8_TABLES[r]
        r0, r1, r2, r3 = rtbl[b0], rtbl[b1], rtbl[b2], rtbl[b3]
        for m0, m1, m2, m3, mlen in _RAW_MAGIC4_SPECS:
            k = (r0 - m0) & 0xFF
            if (r == 0 and k == 0) or ((r1 - k) & 0xFF) != m1 or ((r2 - k) & 0xFF) != m2:
                continue
            if mlen == 4 and ((r3 - k) & 0xFF) != m3:
                continue
            tbl = _SUB8_TABLES[k]
            fn = lambda src, _rt=rtbl, _st=tbl: src.translate(_rt).translate(_st)
            hit = _check_raw_binary_or_text(blob, f"raw_add_rot_r{r}_k{k:02x}", fn(sample), fn, text_cap, bin_cap)
            if hit is not None:
                return hit
    ok, top_b, min_w = _hist_bounds(hist, 1.15, slen)
    if not ok:
        return None
    _, sub_t = _raw_weight_tables()
    w = _RAW_ASCII_WEIGHTS
    mul = operator.mul
    best_w, best_r, best_k = -1e9, 0, 0
    for r in range(8):
        rtbl = _ROR8_TABLES[r]
        rcounts = [0] * 256
        for b, cnt in hist.items():
            rcounts[rtbl[b]] = cnt
        rtop = rtbl[top_b]
        for k in range(1 if r == 0 else 0, 256):
            if w[(rtop - k) & 0xFF] < min_w:
                continue
            mw = sum(map(mul, rcounts, sub_t[k]))
            if mw > best_w:
                best_w, best_r, best_k = mw, r, k
    if best_w / slen >= 1.15 and (best_r != 0 or best_k != 0):
        rtbl, stbl = _ROR8_TABLES[best_r], _SUB8_TABLES[best_k]
        dec_s = sample.translate(rtbl).translate(stbl)
        if _accept_recovered_raw_text(dec_s):
            return (f"raw_add_rot_r{best_r}_k{best_k:02x}", False, blob[:text_cap].translate(rtbl).translate(stbl))
    return None


def _try_linear_add_rot_step(
    blob: bytes, sample: bytes, rot_p: bytes, rtbl: bytes, r: int, step: int, plen: float, text_cap: int,
) -> tuple[str, bool, bytes] | None:
    base_ramp = _LINEAR_STEP_CACHE.get(step)
    if base_ramp is None:
        base_ramp = bytes((i * step) & 0xFF for i in range(256))
        if len(_LINEAR_STEP_CACHE) < 256:
            _LINEAR_STEP_CACHE[step] = base_ramp
    reps = (len(rot_p) + 255) >> 8
    ramp = (base_ramp * reps)[: len(rot_p)]
    uh = Counter(_vec_sub_mod256(rot_p, ramp))
    ok, top_b, min_w = _hist_bounds(uh, 1.25, plen)
    if not ok:
        return None
    _, sub_t = _raw_weight_tables()
    ucounts = _counts_list_from_hist(uh)
    w = _RAW_ASCII_WEIGHTS
    mul = operator.mul
    best_bw, best_b = -1e9, 0
    for bias in range(256):
        if w[(top_b - bias) & 0xFF] < min_w:
            continue
        mw = sum(map(mul, ucounts, sub_t[bias]))
        if mw > best_bw:
            best_bw, best_b = mw, bias
    if best_bw / plen < 1.25:
        return None
    dec_s = bytes((rtbl[v] - (best_b + i * step)) & 0xFF for i, v in enumerate(sample))
    if not _accept_recovered_raw_text(dec_s):
        return None
    full = bytes((rtbl[v] - (best_b + i * step)) & 0xFF for i, v in enumerate(blob[:text_cap]))
    return (f"raw_add_rot_lin_r{r}_b{best_b:02x}_s{step:02x}", False, full)


def _cryptanalyze_raw_linear_add_rot(
    blob: bytes, sample: bytes, text_cap: int, bin_cap: int,
) -> tuple[str, bool, bytes] | None:
    if len(sample) < 24:
        return None
    b0, b1, b2, b3 = sample[0], sample[1], sample[2], sample[3]
    magics = ((b"#!/\x00", 3), (b"\x7fELF", 4), (b"PK\x03\x04", 4), (b"\x1f\x8b\x08\x00", 3))
    for r in range(8):
        rtbl = _ROR8_TABLES[r]
        r0, r1, r2, r3 = rtbl[b0], rtbl[b1], rtbl[b2], rtbl[b3]
        for mag, mlen in magics:
            bias = (r0 - mag[0]) & 0xFF
            step = (r1 - mag[1] - bias) & 0xFF
            if step == 0 or ((r2 - (bias + step * 2)) & 0xFF) != mag[2]:
                continue
            if mlen == 4 and ((r3 - (bias + step * 3)) & 0xFF) != mag[3]:
                continue
            fn = lambda src, _rt=rtbl, _b=bias, _s=step: bytes(
                (_rt[v] - (_b + i * _s)) & 0xFF for i, v in enumerate(src)
            )
            hit = _check_raw_binary_or_text(blob, f"raw_add_rot_lin_r{r}_b{bias:02x}_s{step:02x}", fn(sample), fn, text_cap, bin_cap)
            if hit is not None:
                return hit
    probe = sample[: min(len(sample), 1024)]
    plen = float(len(probe))
    for r in range(8):
        rtbl = _ROR8_TABLES[r]
        rot_p = probe.translate(rtbl)
        dh = Counter(_vec_sub_mod256(rot_p[1:], rot_p[:-1]))
        dh.pop(0, None)
        for step, cnt in sorted(dh.items(), key=lambda kv: (-kv[1], kv[0]))[:3]:
            if cnt < 4:
                break
            hit = _try_linear_add_rot_step(blob, sample, rot_p, rtbl, r, step, plen, text_cap)
            if hit is not None:
                return hit
    return None


def _cryptanalyze_raw_buffer(blob: bytes) -> tuple[str, bool, bytes] | None:
    """Bounded raw-buffer cryptanalysis (1B XOR, CBC-XOR, ADD+ROT, linear ADD+ROT; parity with Rust)."""
    n = len(blob)
    if n < 16 or n > MAX_RAW_CRYPT_INPUT:
        return None
    if _has_known_raw_plaintext_header(blob) or _looks_like_raw_readable_text(blob):
        return None
    sample = blob[: min(n, MAX_RAW_CRYPT_SAMPLE)]
    text_cap = min(n, MAX_ITEM_DECODED_BYTES)
    bin_cap = min(n, MAX_RAW_CRYPT_BINARY_OUT)
    b0, b1, b2, b3 = sample[0], sample[1], sample[2], sample[3]
    for m0, m1, m2, m3, mlen in _RAW_MAGIC4_SPECS:
        k = b0 ^ m0
        if k == 0 or (b1 ^ k) != m1 or (b2 ^ k) != m2:
            continue
        if mlen == 4 and (b3 ^ k) != m3:
            continue
        xt = _XOR_TABLES[k]
        fn = lambda src, _t=xt: src.translate(_t)
        hit = _check_raw_binary_or_text(blob, f"raw_xor_1b_0x{k:02x}", fn(sample), fn, text_cap, bin_cap)
        if hit is not None:
            return hit
    hist = Counter(sample)
    slen = float(len(sample))
    ok, top_b, min_w = _hist_bounds(hist, 1.05, slen)
    if ok:
        xor_t, _ = _raw_weight_tables()
        counts = _counts_list_from_hist(hist)
        w = _RAW_ASCII_WEIGHTS
        mul = operator.mul
        top = sorted(
            ((sum(map(mul, counts, xor_t[k])) / slen, k) for k in range(1, 256) if w[top_b ^ k] >= min_w),
            reverse=True,
        )
        for mw, k in top[:3]:
            if mw >= 1.05:
                dec_s = sample.translate(_XOR_TABLES[k])
                if _accept_recovered_raw_text(dec_s):
                    return (f"raw_xor_1b_0x{k:02x}", False, blob[:text_cap].translate(_XOR_TABLES[k]))
    for hit in (
        _cryptanalyze_raw_cbc_xor(blob, sample, text_cap),
        _cryptanalyze_raw_add_rot(blob, sample, hist, text_cap, bin_cap),
        _cryptanalyze_raw_linear_add_rot(blob, sample, text_cap, bin_cap),
    ):
        if hit is not None:
            return hit
    return None


