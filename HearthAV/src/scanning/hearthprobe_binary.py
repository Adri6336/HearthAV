# SPDX-License-Identifier: GPL-2.0-only
"""Stage 3: Deep Zero-Symbol Binary, Disassembly, Entropy & Bytecode Analyzer.

Pure Python 3.10+ stdlib implementation for HearthProbe-Py v4.
Zero code execution, zero marshal.loads, strictly O(n) bounded, fuzz-hardened.

Public API:
    analyze_binary_and_bytecode(path: Path, data: bytes) -> dict
"""

from __future__ import annotations

import base64
import math
import re
import struct
import zlib
from collections import Counter
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Hard anti-DoS resource bounds
# ---------------------------------------------------------------------------
MAX_PHNUM = 256
MAX_SHNUM = 512
MAX_DYN_ENTRIES = 2048
MAX_DYNSYM_SCAN = 16384
MAX_EXEC_SCAN_BYTES = 2 * 1024 * 1024  # 2 MiB executable code scan cap
MAX_SYSCALL_SITES = 256
MAX_SLICE_EVALS = 3072
SYSCALL_BACK_WINDOW = 64
ARM64_BACK_INSNS = 16
MAX_INIT_ARRAY_PTRS = 64
MAX_ENTROPY_SCAN_BYTES = 65536  # 64 KiB (E=256/bin for chi2)
MAX_OVERLAY_SAMPLE_BYTES = 65536
MIN_OVERLAY_BYTES = 16384  # 16 KiB
MAX_RODATA_XOR_BYTES = 65536  # 64 KiB
MAX_CUSTOM_SEC_BYTES = 262144  # 256 KiB
MAX_BYTECODE_SCAN_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_BYTECODE_TAIL_BYTES = 256 * 1024  # 256 KiB tail window when bytecode exceeds cap
MAX_MARSHAL_NODES = 16384
MAX_MARSHAL_DEPTH = 32
MAX_WASM_SECTIONS = 256
MAX_WASM_ENTRIES = 4096
MAX_JVM_CP_ENTRIES = 16384

# ELF constants
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_GNU_STACK = 0x6474E551

PF_X = 1
PF_W = 2
PF_R = 4

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHT_NOBITS = 8

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SONAME = 14
DT_RPATH = 15
DT_INIT_ARRAY = 25
DT_FINI_ARRAY = 26
DT_INIT_ARRAYSZ = 27
DT_FINI_ARRAYSZ = 28
DT_RUNPATH = 29
DT_PREINIT_ARRAY = 32
DT_PREINIT_ARRAYSZ = 33
DT_DEPAUDIT = 0x6FFFFEFB
DT_AUDIT = 0x6FFFFEFC
DT_AUXILIARY = 0x7FFFFFFD
DT_FILTER = 0x7FFFFFFF

EM_386 = 3
EM_X86_64 = 62
EM_AARCH64 = 183
EM_BPF = 247

# Precomputed single-byte XOR translation tables (keys 1..255)
_XOR_TABLES: dict[int, bytes] = {
    k: bytes(i ^ k for i in range(256)) for k in range(1, 256)
}

# High-value >=8-byte markers for zero-FP .rodata XOR cryptanalysis
_RODATA_XOR_CRIBS: tuple[bytes, ...] = (
    b"memfd_create",
    b"execveat",
    b"/proc/self/fd/",
    b".ssh/id_ed25519",
    b".ssh/id_rsa",
    b".ssh/id_",
    b".aws/credentials",
    b"curl_easy_perform",
    b"169.254.169.254",
    b"LD_PRELOAD",
    b"process_vm_writev",
    b"/dev/tcp/",
    b"metadata.google.internal",
    b"security-credentials",
    b"syscall.RawSyscall",
)

# Precompute key-independent adjacent-byte XOR deltas for each crib.
# Mathematical invariant: (a ^ k) ^ (b ^ k) == a ^ b for ALL keys k in 1..255!
_DELTA_XOR_CRIBS: tuple[tuple[bytes, bytes], ...] = tuple(
    (c, bytes(a ^ b for a, b in zip(c, c[1:]))) for c in _RODATA_XOR_CRIBS
)

# Mod-4 lookup table for exact parity-alternating affine/rolling XOR crib search.
# Mathematical invariant for EVERY odd stride s (e.g. s in (1, 3, 5, 7, 255)):
# since s is odd, k_j = (k0 + j*s) & 0xff strictly alternates parity, so
# ((k_j ^ k_{j+1}) & 3) strictly alternates (1, 3, 1, 3, ...) or (3, 1, 3, 1, ...)
# regardless of seed k0 or stride s!
_MOD4_TABLE: bytes = bytes(i & 3 for i in range(256))
_AFFINE_XOR_STRIDES: tuple[int, ...] = (1, 3, 5, 7, 255)
_AFFINE_XOR_CRIBS: tuple[tuple[bytes, bytes, bytes], ...] = tuple(
    (
        c,
        bytes(((c[j] ^ c[j + 1]) & 3) ^ (1 if (j & 1) == 0 else 3) for j in range(len(c) - 1)),
        bytes(((c[j] ^ c[j + 1]) & 3) ^ (3 if (j & 1) == 0 else 1) for j in range(len(c) - 1)),
    )
    for c in _RODATA_XOR_CRIBS
    if len(c) >= 8
)

# Precompute lag-L XOR delta patterns for multi-byte repeating XOR (period L = 2..8).
# Mathematical invariant: (b[p+j] ^ k[j%L]) ^ (b[p+j-L] ^ k[j%L]) == C[j] ^ C[j-L].
# Guard against self-periodic cribs (e.g. "169.254.169.254" at L=8 has all-zero lag-8 delta)
# by requiring >= 4 non-zero lag-delta bytes and >= 3 distinct byte values.
_MULTIBYTE_LAG_CRIBS: dict[int, tuple[tuple[bytes, bytes], ...]] = {}
for _period in range(2, 9):
    _items: list[tuple[bytes, bytes]] = []
    for _c in _RODATA_XOR_CRIBS:
        if len(_c) >= 10 and len(_c) - _period >= 4:
            _dc = bytes(_c[j] ^ _c[j - _period] for j in range(_period, len(_c)))
            if sum(1 for _b in _dc if _b != 0) >= 4 and len(set(_dc)) >= 3:
                _items.append((_c, _dc))
    _MULTIBYTE_LAG_CRIBS[_period] = tuple(_items)

# Trusted Linux dynamic loader prefixes for PT_INTERP validation
_TRUSTED_INTERP_PREFIXES: tuple[str, ...] = (
    "/lib/",
    "/lib64/",
    "/lib32/",
    "/libx32/",
    "/usr/lib",
    "/nix/store/",
    "/snap/",
    "/run/current-system/",
    "/system/bin/linker",
)

# Standard executable sections where legitimate DT_INIT_ARRAY / DT_FINI_ARRAY pointers reside
_STD_INIT_ARRAY_SECTIONS = frozenset({".text", ".init", ".fini", ".plt", ".plt.got", ".plt.sec"})
_STD_INIT_ARRAY_PREFIXES = (".text.", ".init.", ".fini.", ".plt.")

# Standard compressed/image asset headers exempted from packed/encrypted blob morphology
_BENIGN_COMPRESSED_ASSET_MAGICS = (
    b"\x78\x9c",
    b"\x78\xda",
    b"\x78\x01",
    b"\x89PNG\r\n\x1a\n",
    b"\x1f\x8b\x08",
    b"\xfd7zXZ\x00",
    b"BZh",
    b"\x28\xb5\x2f\xfd",
)

# High-risk x86-64 Linux syscall clusters for indirect/table dispatch verification
_X64_DANGEROUS_SYSCALL_CLUSTERS: tuple[frozenset[int], ...] = (
    frozenset({319, 322}),          # memfd_create + execveat
    frozenset({101, 311}),          # ptrace + process_vm_writev
    frozenset({321, 175}),          # bpf + init_module
    frozenset({321, 313}),          # bpf + finit_module
    frozenset({41, 42, 33, 59}),    # socket + connect + dup2 + execve
    frozenset({41, 42, 292, 59}),   # socket + connect + dup3 + execve
    frozenset({425, 323}),          # io_uring_setup + userfaultfd
    frozenset({272, 308, 165}),     # unshare + setns + mount
)

# Precompiled regexes (linear-time, ReDoS-free)
_ASCII_RUN_RE = re.compile(rb"[ -~]{4,256}")
_B64_CANDIDATE_RE = re.compile(rb"[A-Za-z0-9+/=]{32,131072}")

# Document/image extensions that should never contain raw ELF binaries
_MASQ_DOC_EXTS = frozenset(
    {
        ".pdf",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".webp",
        ".svg",
        ".docx",
        ".xlsx",
        ".pptx",
        ".doc",
        ".xls",
        ".ppt",
        ".txt",
        ".csv",
        ".rtf",
    }
)

# Standard ELF section names (from System V ABI + GNU/GCC/Go/Systemd conventions)
_STD_ELF_SECTIONS = frozenset(
    {
        "",
        ".interp",
        ".note.gnu.property",
        ".note.gnu.build-id",
        ".note.ABI-tag",
        ".note.gnu.gold-version",
        ".note.stapsdt",
        ".note.package",
        ".note.dlopen",
        ".note.go.buildid",
        ".gnu.hash",
        ".hash",
        ".dynsym",
        ".dynstr",
        ".gnu.version",
        ".gnu.version_r",
        ".gnu.version_d",
        ".rela.dyn",
        ".rela.plt",
        ".rel.dyn",
        ".rel.plt",
        ".init",
        ".plt",
        ".plt.got",
        ".plt.sec",
        ".text",
        ".fini",
        ".rodata",
        ".eh_frame_hdr",
        ".eh_frame",
        ".gcc_except_table",
        ".init_array",
        ".fini_array",
        ".preinit_array",
        ".data.rel.ro",
        ".dynamic",
        ".got",
        ".got.plt",
        ".data",
        ".bss",
        ".tdata",
        ".tbss",
        ".comment",
        ".shstrtab",
        ".symtab",
        ".strtab",
        ".gnu_debugaltlink",
        ".gnu_debuglink",
        ".gnu_debugdata",
        ".ctors",
        ".dtors",
        ".jcr",
        ".tm_clone_table",
        ".probes",
        ".stapsdt.base",
        ".gopclntab",
        ".gosymtab",
        ".go.buildinfo",
        ".noptrdata",
        ".noptrbss",
        ".typelink",
        ".itablink",
        ".sframe",
        ".dynbss",
        "nocommon",
        "SYSTEMD_STATIC_DESTRUCT",
    }
)

_STD_ELF_SEC_PREFIXES = (
    ".debug_",
    ".zdebug_",
    ".rela.",
    ".rel.",
    ".rodata.",
    ".text.",
    ".data.",
    ".bss.",
    ".gnu.",
    ".note.gnu.",
    ".note.go.",
    ".gresource.",
    "__libc_",
)

# Linux x86-64 monitored syscall names
_X64_SYSCALL_NAMES: dict[int, str] = {
    10: "mprotect",
    33: "dup2",
    41: "socket",
    42: "connect",
    59: "execve",
    101: "ptrace",
    165: "mount",
    175: "init_module",
    272: "unshare",
    292: "dup3",
    308: "setns",
    311: "process_vm_writev",
    313: "finit_module",
    319: "memfd_create",
    321: "bpf",
    322: "execveat",
    323: "userfaultfd",
    425: "io_uring_setup",
}

# Linux IA32 (int 0x80) monitored syscall names (used for ELFCLASS32 & x64 compat-mode evasion)
_IA32_SYSCALL_NAMES: dict[int, str] = {
    11: "execve",
    21: "mount",
    26: "ptrace",
    63: "dup2",
    102: "socketcall",
    125: "mprotect",
    128: "init_module",
    310: "unshare",
    330: "dup3",
    346: "setns",
    348: "process_vm_writev",
    350: "finit_module",
    356: "memfd_create",
    357: "bpf",
    358: "execveat",
    359: "socket",
    362: "connect",
    374: "userfaultfd",
    425: "io_uring_setup",
}

# Linux ARM64 (AArch64 svc #0, x8) monitored syscall names
_ARM64_SYSCALL_NAMES: dict[int, str] = {
    24: "dup3",
    40: "mount",
    97: "unshare",
    105: "init_module",
    117: "ptrace",
    198: "socket",
    203: "connect",
    221: "execve",
    226: "mprotect",
    268: "setns",
    271: "process_vm_writev",
    273: "finit_module",
    279: "memfd_create",
    280: "bpf",
    281: "execveat",
    282: "userfaultfd",
    425: "io_uring_setup",
}

# Dangerous eBPF helper IDs (include/uapi/linux/bpf.h)
_EBPF_DANGEROUS_HELPERS: dict[int, str] = {
    36: "bpf_probe_write_user",
    58: "bpf_override_return",
    109: "bpf_send_signal",
    117: "bpf_send_signal_thread",
    148: "bpf_copy_from_user",
}

# Reusable credential / IMDS indicator tuples
_CRED_MARKERS_LOWER: tuple[bytes, ...] = (
    b".ssh/id_",
    b".aws/credentials",
    b".kube/config",
    b".gnupg/private-keys",
    b".gnupg/",
    b".docker/config.json",
    b".git-credentials",
    b".netrc",
    b".npmrc",
    b".pypirc",
    b"key4.db",
    b"logins.json",
    b"cookies.sqlite",
    b"/etc/shadow",
)

_IMDS_MARKERS_LOWER: tuple[bytes, ...] = (
    b"169.254.169.254",
    b"metadata.google.internal",
    b"168.63.129.16",
    b"100.100.100.200",
)


# ---------------------------------------------------------------------------
# Entropy & statistical helpers (single-pass C-level Counter)
# ---------------------------------------------------------------------------
def _entropy_and_chi2(buf: bytes) -> tuple[float, float]:
    """Compute (shannon_entropy, pearson_chi2) in a single pass over buf."""
    n = len(buf)
    if n == 0:
        return 0.0, 999999.0
    counts = Counter(buf)
    log2 = math.log2
    acc = 0.0
    for c in counts.values():
        acc += c * log2(c)
    ent = log2(n) - (acc / n)
    if n < 256:
        return ent, 999999.0
    expected = n / 256.0
    # Include all 256 buckets: present buckets + (256 - len(counts)) zero buckets
    chi2 = (256 - len(counts)) * expected
    for c in counts.values():
        diff = c - expected
        chi2 += (diff * diff) / expected
    return ent, chi2


def shannon_entropy(buf: bytes) -> float:
    """Compute Shannon entropy in bits/byte [0.0, 8.0]."""
    return _entropy_and_chi2(buf)[0]


def chi2_uniformity(buf: bytes) -> float:
    """Compute Pearson chi-squared byte-uniformity statistic (df=255)."""
    return _entropy_and_chi2(buf)[1]


def max_window_entropy(buf: bytes, window: int = 4096, stride: int = 2048) -> float:
    """Compute maximum Shannon entropy across sliding windows (bounded)."""
    n = len(buf)
    if n == 0:
        return 0.0
    if n <= window:
        return shannon_entropy(buf)
    best = 0.0
    limit = min(n, MAX_ENTROPY_SCAN_BYTES)
    for off in range(0, limit - window + 1, stride):
        h = shannon_entropy(buf[off : off + window])
        if h > best:
            best = h
            if best >= 7.99:
                break
    return best


def _find_localized_packed_4k_blocks(
    buf: bytes,
    *,
    h_thresh: float = 7.65,
    chi2_thresh: float = 400.0,
    stride: int = 1024,
    max_scan: int = 131072,
) -> list[tuple[int, float, float]]:
    """Find distinct non-overlapping 4 KiB high-entropy uniform blocks (anti-dilution).

    Resistant to padding dilution: accepts a 4 KiB block when either the full 4 KiB
    window satisfies (H > h_thresh, chi2 < chi2_thresh), OR the 4 KiB window has
    H > 7.80 and its unaligned-boundary-free interior 2 KiB sub-window satisfies
    (H > 7.75, chi2 < chi2_thresh). Exempts blocks starting with benign compressed
    asset headers (zlib/PNG/gzip/xz/bz2/zstd).
    """
    n = min(len(buf), max_scan)
    if n < 4096:
        return []
    hits: list[tuple[int, float, float]] = []
    off = 0
    while off + 4096 <= n and len(hits) < 16:
        blk = buf[off : off + 4096]
        if blk.startswith(_BENIGN_COMPRESSED_ASSET_MAGICS):
            off += 4096
            continue
        h, chi2 = _entropy_and_chi2(blk)
        if h > h_thresh and chi2 < chi2_thresh:
            hits.append((off, h, chi2))
            off += 4096
            continue
        if h > 7.80:
            ih, ichi2 = _entropy_and_chi2(blk[1024:3072])
            if ih > 7.75 and ichi2 < chi2_thresh:
                hits.append((off, ih, ichi2))
                off += 4096
                continue
        off += 3072 if h < 4.5 else stride
    return hits


def _extract_ascii_runs(buf: bytes, min_len: int = 4, max_runs: int = 2048) -> list[bytes]:
    """Safely extract bounded printable ASCII runs."""
    runs: list[bytes] = []
    for m in _ASCII_RUN_RE.finditer(buf):
        s = m.group(0)
        if len(s) >= min_len:
            runs.append(s)
            if len(runs) >= max_runs:
                break
    return runs


def _cstr(buf: bytes, offset: int, max_len: int = 256) -> str:
    """Safely read a NUL-terminated ASCII/Latin-1 string from buf."""
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset, min(len(buf), offset + max_len))
    if end == -1:
        end = min(len(buf), offset + max_len)
    return buf[offset:end].decode("latin1", errors="replace")


# ---------------------------------------------------------------------------
# x86-64 Bounded Instruction Decoder & Abstract Register Slicer
# ---------------------------------------------------------------------------
def _modrm_extra_len(buf: bytes, pos: int) -> int | None:
    """Return total bytes consumed by ModR/M + SIB + displacement starting at pos."""
    if pos >= len(buf):
        return None
    modrm = buf[pos]
    mod = (modrm >> 6) & 3
    rm = modrm & 7
    size = 1
    if mod == 3:
        return size
    if rm == 4:  # SIB byte present
        if pos + 1 >= len(buf):
            return None
        sib = buf[pos + 1]
        base = sib & 7
        size += 1
        if mod == 0 and base == 5:
            size += 4
    elif mod == 0 and rm == 5:  # RIP-relative disp32
        size += 4
    if mod == 1:
        size += 1
    elif mod == 2:
        size += 4
    if pos + size > len(buf):
        return None
    return size


def _sign_ext8(v: int) -> int:
    return v - 256 if v & 0x80 else v


def _sign_ext16(v: int) -> int:
    return v - 0x10000 if v & 0x8000 else v


def _sign_ext32(v: int) -> int:
    return v - 0x100000000 if v & 0x80000000 else v


def _decode_stack_slot(
    win: bytes, pos: int, rex_b: int, rex_x: int
) -> tuple[str, int] | None:
    """Decode [rsp + disp] or [rbp + disp] ModR/M+SIB addressing to ('rsp'|'rbp', disp).

    Must be called only after `_modrm_extra_len(win, pos)` succeeded.
    Covers:
      - [rsp] / [rsp + disp8] / [rsp + disp32] (mod in {0,1,2}, rm=4, SIB base=rsp & no index)
      - [rbp + disp8] / [rbp + disp32] (mod in {1,2}, rm=5, rex_b=0)
    """
    modrm = win[pos]
    mod = (modrm >> 6) & 3
    if mod == 3:
        return None
    rm = modrm & 7
    if rm == 4:
        if rex_b != 0 or rex_x != 0:
            return None
        sib = win[pos + 1]
        if (sib & 0x3F) != 0x24:  # idx=4 (none), base=4 (rsp)
            return None
        if mod == 0:
            return ("rsp", 0)
        if mod == 1:
            return ("rsp", _sign_ext8(win[pos + 2]))
        if mod == 2:
            return ("rsp", _sign_ext32(struct.unpack_from("<I", win, pos + 2)[0]))
        return None
    if rm == 5 and rex_b == 0:
        if mod == 1:
            return ("rbp", _sign_ext8(win[pos + 1]))
        if mod == 2:
            return ("rbp", _sign_ext32(struct.unpack_from("<I", win, pos + 1)[0]))
    return None


def _eval_x64_slice(
    win: bytes,
    start: int,
    is_64bit: bool = True,
    visited: list[int] | None = None,
    target_reg: int = 0,
) -> tuple[bool, int, int | None]:
    """Decode & abstractly evaluate x86-64 / IA32 instructions from win[start:] to end.

    Tracks rax/eax/ax/al..r15 across mov, xchg, xor/sub/add/or/and, shl/shr/sar,
    imul (2-op & 3-op), lea (with full ModRM/SIB scale 1/2/4/8 + disp8/disp32),
    push/pop, and [rsp+disp]/[rbp+disp] stack-slot spill/reload operations.

    Returns (reached_end_cleanly, insn_count, rax_value_or_None).
    """
    n = len(win)
    pos = start
    regs: list[int | None] = [None] * 16  # 0=rax, 1=rcx, 2=rdx, 3=rbx, ..., 15=r15
    stack: list[int | None] = []
    stack_slots: dict[tuple[str, int], int | None] = {}
    word_sz = 8 if is_64bit else 4
    insns = 0

    def _shift_rsp_slots(delta: int) -> None:
        if not stack_slots:
            return
        updated: dict[tuple[str, int], int | None] = {}
        for (base, disp), val in stack_slots.items():
            if base == "rsp":
                updated[("rsp", disp + delta)] = val
            else:
                updated[(base, disp)] = val
        stack_slots.clear()
        stack_slots.update(updated)

    def _drop_base_slots(base_name: str) -> None:
        if not stack_slots:
            return
        for k in [k for k in stack_slots if k[0] == base_name]:
            del stack_slots[k]

    while pos < n:
        if visited is not None:
            visited.append(pos)
        if insns > 48:
            return False, insns, None
        # Check common 4-byte endbr64 / endbr32 before prefix loop
        if pos + 4 <= n and win[pos : pos + 4] in (b"\xf3\x0f\x1e\xfa", b"\xf3\x0f\x1e\xfb"):
            pos += 4
            insns += 1
            continue

        # Parse legacy prefixes
        op_override = False
        pfx_count = 0
        while pos < n and pfx_count < 4 and win[pos] in (
            0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x2E, 0x3E, 0x26, 0x36, 0x64, 0x65
        ):
            if win[pos] == 0x66:
                op_override = True
            pos += 1
            pfx_count += 1
        if pos >= n:
            return False, insns, None

        # Parse REX prefix (0x40..0x4F) in 64-bit mode only
        rex = 0
        if is_64bit and 0x40 <= win[pos] <= 0x4F:
            rex = win[pos]
            pos += 1
            if pos >= n:
                return False, insns, None

        rex_w = bool(rex & 0x08)
        rex_r = 8 if (rex & 0x04) else 0
        rex_x = 8 if (rex & 0x02) else 0
        rex_b = 8 if (rex & 0x01) else 0
        mask = 0xFFFFFFFFFFFFFFFF if rex_w else 0xFFFFFFFF

        op = win[pos]
        pos += 1
        insns += 1

        # 0. IA32 1-byte INC/DEC r32 (0x40..0x4F) in 32-bit mode
        if not is_64bit and 0x40 <= op <= 0x4F:
            dst = op & 7
            cur = regs[dst]
            if cur is not None:
                regs[dst] = ((cur + 1) if op < 0x48 else (cur - 1)) & 0xFFFFFFFF
            continue

        # 1. Single-byte NOP / XCHG eax, reg (0x90..0x97)
        if 0x90 <= op <= 0x97:
            dst = (op - 0x90) | rex_b
            if op == 0x90 and not rex_b:
                continue
            regs[0], regs[dst] = regs[dst], regs[0]
            continue

        # 1b. XCHG r/m, reg (0x87)
        if op == 0x87:
            mlen = _modrm_extra_len(win, pos)
            if mlen is None:
                return False, insns, None
            modrm = win[pos]
            mod = (modrm >> 6) & 3
            reg = ((modrm >> 3) & 7) | rex_r
            rm = (modrm & 7) | rex_b
            pos += mlen
            if mod == 3:
                vr = (regs[reg] & mask) if regs[reg] is not None else None
                vm = (regs[rm] & mask) if regs[rm] is not None else None
                regs[reg], regs[rm] = vm, vr
            else:
                regs[reg] = None
            continue

        # 2. Control-flow / clobber barriers
        if op in (0xC3, 0xCB, 0xCC, 0xF4, 0xCF):  # ret, retf, int3, hlt, iret
            regs = [None] * 16
            stack.clear()
            stack_slots.clear()
            continue
        if op == 0xCD:  # int imm8 (e.g. prior int 0x80 clobbers eax)
            if pos + 1 > n:
                return False, insns, None
            pos += 1
            regs[0] = None
            continue
        if op == 0xE8:  # call rel32 (clobbers rax, caller-saved regs, & red-zone [rsp-disp])
            if pos + 4 > n:
                return False, insns, None
            pos += 4
            for r in (0, 1, 2, 6, 7, 8, 9, 10, 11):
                regs[r] = None
            for k in [k for k in stack_slots if k[0] == "rsp" and k[1] < 0]:
                del stack_slots[k]
            continue
        if op == 0xE9:  # jmp rel32
            if pos + 4 > n:
                return False, insns, None
            pos += 4
            regs = [None] * 16
            stack.clear()
            stack_slots.clear()
            continue
        if op == 0xEB:  # jmp rel8
            if pos + 1 > n:
                return False, insns, None
            pos += 1
            regs = [None] * 16
            stack.clear()
            stack_slots.clear()
            continue
        if 0x70 <= op <= 0x7F:  # short conditional jump jcc rel8
            if pos + 1 > n:
                return False, insns, None
            pos += 1
            continue

        # 3. PUSH / POP reg & imm
        if 0x50 <= op <= 0x57:  # push r64/r32
            src = (op - 0x50) | rex_b
            stack.append(regs[src])
            _shift_rsp_slots(word_sz)
            continue
        if 0x58 <= op <= 0x5F:  # pop r64/r32
            dst = (op - 0x58) | rex_b
            regs[dst] = stack.pop() if stack else None
            _shift_rsp_slots(-word_sz)
            if dst == 5:
                _drop_base_slots("rbp")
            continue
        if op == 0x6A:  # push imm8 (sign-extended)
            if pos + 1 > n:
                return False, insns, None
            imm = _sign_ext8(win[pos]) & (0xFFFFFFFFFFFFFFFF if is_64bit else 0xFFFFFFFF)
            pos += 1
            stack.append(imm)
            _shift_rsp_slots(word_sz)
            continue
        if op == 0x68:  # push imm32 (sign-extended)
            if pos + 4 > n:
                return False, insns, None
            imm = _sign_ext32(struct.unpack_from("<I", win, pos)[0]) & (
                0xFFFFFFFFFFFFFFFF if is_64bit else 0xFFFFFFFF
            )
            pos += 4
            stack.append(imm)
            _shift_rsp_slots(word_sz)
            continue

        # 4. MOV r8, imm8 (0xB0..0xB7, handling ah/ch/dh/bh when no REX)
        if 0xB0 <= op <= 0xB7:
            if pos + 1 > n:
                return False, insns, None
            imm = win[pos]
            pos += 1
            raw_r = op - 0xB0
            if not rex and raw_r >= 4:
                # ah(4)->0, ch(5)->1, dh(6)->2, bh(7)->3
                dst = raw_r - 4
                cur = regs[dst]
                if cur is not None:
                    regs[dst] = (cur & ~0xFF00) | (imm << 8)
            else:
                dst = raw_r | rex_b
                cur = regs[dst]
                if cur is not None:
                    regs[dst] = (cur & ~0xFF) | imm
                else:
                    regs[dst] = imm if (dst == 0 and pos == n) else None
            continue

        # 5. MOV r32/r64, imm32/imm64 (0xB8..0xBF)
        if 0xB8 <= op <= 0xBF:
            dst = (op - 0xB8) | rex_b
            if rex_w:
                if pos + 8 > n:
                    return False, insns, None
                regs[dst] = struct.unpack_from("<Q", win, pos)[0]
                pos += 8
            elif op_override:
                if pos + 2 > n:
                    return False, insns, None
                imm16 = struct.unpack_from("<H", win, pos)[0]
                pos += 2
                regs[dst] = ((regs[dst] & ~0xFFFF) | imm16) if regs[dst] is not None else imm16
            else:
                if pos + 4 > n:
                    return False, insns, None
                regs[dst] = struct.unpack_from("<I", win, pos)[0]
                pos += 4
            continue

        # 6. Accumulator immediate ALU:
        # 8-bit AL: ADD(04), OR(0C), AND(24), SUB(2C), XOR(34), CMP(3C)
        if op in (0x04, 0x0C, 0x24, 0x2C, 0x34, 0x3C):
            if pos + 1 > n:
                return False, insns, None
            imm8 = win[pos]
            pos += 1
            if op == 0x3C:
                continue
            cur = regs[0]
            if cur is not None:
                lo = cur & 0xFF
                if op == 0x04:
                    lo = (lo + imm8) & 0xFF
                elif op == 0x0C:
                    lo = (lo | imm8) & 0xFF
                elif op == 0x24:
                    lo = (lo & imm8) & 0xFF
                elif op == 0x2C:
                    lo = (lo - imm8) & 0xFF
                elif op == 0x34:
                    lo = (lo ^ imm8) & 0xFF
                regs[0] = (cur & ~0xFF) | lo
            continue

        # 32/64-bit EAX/RAX: ADD(05), OR(0D), AND(25), SUB(2D), XOR(35), CMP(3D)
        if op in (0x05, 0x0D, 0x25, 0x2D, 0x35, 0x3D):
            imm_len = 2 if (op_override and not rex_w) else 4
            if pos + imm_len > n:
                return False, insns, None
            raw_imm = (
                struct.unpack_from("<H", win, pos)[0]
                if imm_len == 2
                else struct.unpack_from("<I", win, pos)[0]
            )
            pos += imm_len
            if op == 0x3D:  # cmp
                continue
            imm = (_sign_ext32(raw_imm) & mask) if rex_w else (raw_imm & mask)
            cur = regs[0]
            if cur is not None:
                if op == 0x05:
                    regs[0] = (cur + imm) & mask
                elif op == 0x0D:
                    regs[0] = (cur | imm) & mask
                elif op == 0x25:
                    regs[0] = (cur & imm) & mask
                elif op == 0x2D:
                    regs[0] = (cur - imm) & mask
                elif op == 0x35:
                    regs[0] = (cur ^ imm) & mask
            continue

        # 7. Group 1 ALU r/m, imm8 (0x83) and imm32 (0x81)
        if op in (0x81, 0x83):
            mlen = _modrm_extra_len(win, pos)
            if mlen is None:
                return False, insns, None
            modrm = win[pos]
            mod = (modrm >> 6) & 3
            subop = (modrm >> 3) & 7
            rm = (modrm & 7) | rex_b
            imm_len = 1 if op == 0x83 else (2 if (op_override and not rex_w) else 4)
            if pos + mlen + imm_len > n:
                return False, insns, None
            if op == 0x83:
                signed_imm = _sign_ext8(win[pos + mlen])
                imm = signed_imm & mask
            elif imm_len == 2:
                signed_imm = struct.unpack_from("<H", win, pos + mlen)[0]
                imm = signed_imm
            else:
                raw_i = struct.unpack_from("<I", win, pos + mlen)[0]
                signed_imm = _sign_ext32(raw_i)
                imm = (signed_imm & mask) if rex_w else raw_i
            slot = _decode_stack_slot(win, pos, rex_b, rex_x) if mod != 3 else None
            pos += mlen + imm_len
            if mod == 3 and subop != 7:  # 7 is cmp
                if rm == 4:
                    if subop == 5:  # sub rsp, imm
                        _shift_rsp_slots(signed_imm)
                    elif subop == 0:  # add rsp, imm
                        _shift_rsp_slots(-signed_imm)
                    else:
                        _drop_base_slots("rsp")
                elif rm == 5:
                    _drop_base_slots("rbp")
                cur = regs[rm]
                if cur is not None:
                    if subop == 0:  # add
                        regs[rm] = (cur + imm) & mask
                    elif subop == 1:  # or
                        regs[rm] = (cur | imm) & mask
                    elif subop == 4:  # and
                        regs[rm] = (cur & imm) & mask
                    elif subop == 5:  # sub
                        regs[rm] = (cur - imm) & mask
                    elif subop == 6:  # xor
                        regs[rm] = (cur ^ imm) & mask
                    else:
                        regs[rm] = None
            elif mod != 3 and subop != 7 and slot is not None:
                cur_s = stack_slots.get(slot)
                if cur_s is not None:
                    if subop == 0:
                        stack_slots[slot] = (cur_s + imm) & mask
                    elif subop == 1:
                        stack_slots[slot] = (cur_s | imm) & mask
                    elif subop == 4:
                        stack_slots[slot] = (cur_s & imm) & mask
                    elif subop == 5:
                        stack_slots[slot] = (cur_s - imm) & mask
                    elif subop == 6:
                        stack_slots[slot] = (cur_s ^ imm) & mask
                    else:
                        stack_slots[slot] = None
            continue

        # 8. MOV r/m, imm32 (0xC7 /0) and MOV r/m8, imm8 (0xC6 /0)
        if op in (0xC6, 0xC7):
            mlen = _modrm_extra_len(win, pos)
            if mlen is None:
                return False, insns, None
            modrm = win[pos]
            mod = (modrm >> 6) & 3
            subop = (modrm >> 3) & 7
            rm = (modrm & 7) | rex_b
            imm_len = 1 if op == 0xC6 else (2 if (op_override and not rex_w) else 4)
            if subop != 0 or pos + mlen + imm_len > n:
                return False, insns, None
            slot = _decode_stack_slot(win, pos, rex_b, rex_x) if mod != 3 else None
            if op == 0xC6:
                imm = win[pos + mlen]
                if mod == 3:
                    regs[rm] = ((regs[rm] & ~0xFF) | imm) if regs[rm] is not None else None
                elif slot is not None:
                    stack_slots.pop(slot, None)
            else:
                raw_i = (
                    struct.unpack_from("<H", win, pos + mlen)[0]
                    if imm_len == 2
                    else struct.unpack_from("<I", win, pos + mlen)[0]
                )
                val = (_sign_ext32(raw_i) & mask) if rex_w else (raw_i & mask)
                if mod == 3:
                    regs[rm] = val
                elif slot is not None:
                    stack_slots[slot] = val
            pos += mlen + imm_len
            continue

        # 9. ALU reg/rm: ADD(01/03), OR(09/0B), AND(21/23), SUB(29/2B), XOR(31/33), CMP(39/3B), TEST(85)
        if op in (0x01, 0x03, 0x09, 0x0B, 0x21, 0x23, 0x29, 0x2B, 0x31, 0x33, 0x39, 0x3B, 0x85):
            mlen = _modrm_extra_len(win, pos)
            if mlen is None:
                return False, insns, None
            modrm = win[pos]
            mod = (modrm >> 6) & 3
            reg = ((modrm >> 3) & 7) | rex_r
            rm = (modrm & 7) | rex_b
            slot = _decode_stack_slot(win, pos, rex_b, rex_x) if mod != 3 else None
            pos += mlen
            if op in (0x39, 0x3B, 0x85):  # cmp / test
                continue
            rm_is_dst = op in (0x01, 0x09, 0x21, 0x29, 0x31)
            dst = rm if rm_is_dst else reg
            src = reg if rm_is_dst else rm
            if mod != 3:
                if rm_is_dst:
                    if slot is not None:
                        stack_slots.pop(slot, None)
                else:
                    regs[dst] = None
                continue
            if op in (0x31, 0x33) and dst == src:  # xor r, r -> 0
                regs[dst] = 0
            elif op in (0x29, 0x2B) and dst == src:  # sub r, r -> 0
                regs[dst] = 0
            else:
                vd, vs = regs[dst], regs[src]
                if vd is not None and vs is not None:
                    if op in (0x01, 0x03):
                        regs[dst] = (vd + vs) & mask
                    elif op in (0x09, 0x0B):
                        regs[dst] = (vd | vs) & mask
                    elif op in (0x21, 0x23):
                        regs[dst] = (vd & vs) & mask
                    elif op in (0x29, 0x2B):
                        regs[dst] = (vd - vs) & mask
                    elif op in (0x31, 0x33):
                        regs[dst] = (vd ^ vs) & mask
                else:
                    regs[dst] = None
            continue

        # 10. MOV r/m, r (0x89) and MOV r, r/m (0x8B)
        if op in (0x89, 0x8B):
            mlen = _modrm_extra_len(win, pos)
            if mlen is None:
                return False, insns, None
            modrm = win[pos]
            mod = (modrm >> 6) & 3
            reg = ((modrm >> 3) & 7) | rex_r
            rm = (modrm & 7) | rex_b
            slot = _decode_stack_slot(win, pos, rex_b, rex_x) if mod != 3 else None
            pos += mlen
            if op == 0x89:  # mov rm, reg
                if mod == 3:
                    val = regs[reg]
                    regs[rm] = (val & mask) if val is not None else None
                    if rm == 4:
                        _drop_base_slots("rsp")
                    elif rm == 5:
                        _drop_base_slots("rbp")
                elif slot is not None:
                    val = regs[reg]
                    stack_slots[slot] = (val & mask) if val is not None else None
            else:  # mov reg, rm
                if mod == 3:
                    val = regs[rm]
                    regs[reg] = (val & mask) if val is not None else None
                elif slot is not None and stack_slots.get(slot) is not None:
                    regs[reg] = stack_slots[slot] & mask  # type: ignore[operator]
                else:
                    regs[reg] = None
                if reg == 4:
                    _drop_base_slots("rsp")
                elif reg == 5:
                    _drop_base_slots("rbp")
            continue

        # 11. LEA r, m (0x8D) — full ModR/M + SIB scaled-index (scale 1/2/4/8) + disp8/disp32
        if op == 0x8D:
            mlen = _modrm_extra_len(win, pos)
            if mlen is None:
                return False, insns, None
            modrm = win[pos]
            mod = (modrm >> 6) & 3
            reg = ((modrm >> 3) & 7) | rex_r
            rm = modrm & 7
            if mod == 3:
                return False, insns, None
            computed: int | None = None
            if rm == 4:
                # SIB byte present at win[pos + 1]
                sib = win[pos + 1]
                scale = 1 << ((sib >> 6) & 3)
                idx_raw = (sib >> 3) & 7
                base_raw = sib & 7
                has_idx = not (idx_raw == 4 and rex_x == 0)
                idx_reg = idx_raw | rex_x
                has_base = not (mod == 0 and base_raw == 5)
                base_reg = base_raw | rex_b
                if mod == 0 and base_raw == 5:
                    disp = _sign_ext32(struct.unpack_from("<I", win, pos + 2)[0])
                elif mod == 1:
                    disp = _sign_ext8(win[pos + 2])
                elif mod == 2:
                    disp = _sign_ext32(struct.unpack_from("<I", win, pos + 2)[0])
                else:
                    disp = 0
                acc = disp
                ok_ea = True
                if has_base:
                    bv = regs[base_reg]
                    if bv is None:
                        ok_ea = False
                    else:
                        acc += bv
                if ok_ea and has_idx:
                    iv = regs[idx_reg]
                    if iv is None:
                        ok_ea = False
                    else:
                        acc += iv * scale
                if ok_ea:
                    computed = acc & mask
            elif not (mod == 0 and rm == 5):
                base_reg = rm | rex_b
                bv = regs[base_reg]
                if bv is not None:
                    if mod == 0:
                        computed = bv & mask
                    elif mod == 1:
                        computed = (bv + _sign_ext8(win[pos + 1])) & mask
                    elif mod == 2:
                        disp = _sign_ext32(struct.unpack_from("<I", win, pos + 1)[0])
                        computed = (bv + disp) & mask
            regs[reg] = computed
            pos += mlen
            continue

        # 12. Shift r/m, imm8 (0xC1), r/m, 1 (0xD1), r/m, cl (0xD3)
        if op in (0xC1, 0xD1, 0xD3):
            mlen = _modrm_extra_len(win, pos)
            extra_imm = 1 if op == 0xC1 else 0
            if mlen is None or pos + mlen + extra_imm > n:
                return False, insns, None
            modrm = win[pos]
            mod = (modrm >> 6) & 3
            subop = (modrm >> 3) & 7
            rm = (modrm & 7) | rex_b
            shift_mask = 63 if rex_w else 31
            cnt: int | None
            if op == 0xC1:
                cnt = win[pos + mlen] & shift_mask
            elif op == 0xD1:
                cnt = 1
            else:
                cnt = (regs[1] & shift_mask) if regs[1] is not None else None
            pos += mlen + extra_imm
            if mod == 3 and regs[rm] is not None and cnt is not None:
                cur = regs[rm] & mask
                if subop == 4:  # shl
                    regs[rm] = (cur << cnt) & mask
                elif subop == 5:  # shr
                    regs[rm] = (cur >> cnt) & mask
                elif subop == 7:  # sar
                    sbits = 64 if rex_w else 32
                    sval = cur - (1 << sbits) if (cur & (1 << (sbits - 1))) else cur
                    regs[rm] = (sval >> cnt) & mask
                else:
                    regs[rm] = None
            elif mod == 3:
                regs[rm] = None
            continue

        # 12b. Unary Group 3: TEST/NOT/NEG/MUL/IMUL (0xF7)
        if op == 0xF7:
            mlen = _modrm_extra_len(win, pos)
            if mlen is None:
                return False, insns, None
            modrm = win[pos]
            mod = (modrm >> 6) & 3
            subop = (modrm >> 3) & 7
            rm = (modrm & 7) | rex_b
            if subop in (0, 1):  # test r/m, imm32
                imm_len = 2 if (op_override and not rex_w) else 4
                if pos + mlen + imm_len > n:
                    return False, insns, None
                pos += mlen + imm_len
                continue
            pos += mlen
            if mod == 3 and subop == 2:  # not
                regs[rm] = ((~regs[rm]) & mask) if regs[rm] is not None else None
            elif mod == 3 and subop == 3:  # neg
                regs[rm] = ((-regs[rm]) & mask) if regs[rm] is not None else None
            elif subop in (4, 5, 6, 7):  # mul/imul/div/idiv clobber rax, rdx
                regs[0] = None
                regs[2] = None
            continue

        # 13. INC/DEC/CALL/JMP indirect (0xFF)
        if op == 0xFF:
            mlen = _modrm_extra_len(win, pos)
            if mlen is None:
                return False, insns, None
            modrm = win[pos]
            mod = (modrm >> 6) & 3
            subop = (modrm >> 3) & 7
            rm = (modrm & 7) | rex_b
            pos += mlen
            if mod == 3 and subop == 0:  # inc
                regs[rm] = ((regs[rm] + 1) & mask) if regs[rm] is not None else None
            elif mod == 3 and subop == 1:  # dec
                regs[rm] = ((regs[rm] - 1) & mask) if regs[rm] is not None else None
            elif subop in (2, 4):  # call/jmp r/m
                regs[0] = None
            continue

        # 14. Two-byte 0x0F opcodes (syscall, imul r,r/m, nop, jcc rel32, movzx/movsx, cmov, ud2)
        if op == 0x0F:
            if pos >= n:
                return False, insns, None
            op2 = win[pos]
            pos += 1
            if op2 == 0x05:  # prior syscall clobbers rax
                regs[0] = None
                continue
            if op2 == 0x0B:  # ud2
                regs = [None] * 16
                stack.clear()
                stack_slots.clear()
                continue
            if op2 == 0x1F:  # multi-byte NOP r/m
                mlen = _modrm_extra_len(win, pos)
                if mlen is None:
                    return False, insns, None
                pos += mlen
                continue
            if 0x80 <= op2 <= 0x8F:  # jcc rel32
                if pos + 4 > n:
                    return False, insns, None
                pos += 4
                continue
            if op2 == 0xAF:  # 2-operand IMUL reg, r/m
                mlen = _modrm_extra_len(win, pos)
                if mlen is None:
                    return False, insns, None
                modrm = win[pos]
                mod = (modrm >> 6) & 3
                reg = ((modrm >> 3) & 7) | rex_r
                rm = (modrm & 7) | rex_b
                pos += mlen
                if mod == 3 and regs[reg] is not None and regs[rm] is not None:
                    regs[reg] = (regs[reg] * regs[rm]) & mask
                else:
                    regs[reg] = None
                continue
            if op2 in (0xB6, 0xB7, 0xBE, 0xBF):  # movzx / movsx
                mlen = _modrm_extra_len(win, pos)
                if mlen is None:
                    return False, insns, None
                modrm = win[pos]
                mod = (modrm >> 6) & 3
                reg = ((modrm >> 3) & 7) | rex_r
                rm = (modrm & 7) | rex_b
                slot = _decode_stack_slot(win, pos, rex_b, rex_x) if mod != 3 else None
                pos += mlen
                v_src: int | None = None
                if mod == 3:
                    v_src = regs[rm]
                elif slot is not None:
                    v_src = stack_slots.get(slot)
                if v_src is not None:
                    if op2 == 0xB6:
                        regs[reg] = v_src & 0xFF
                    elif op2 == 0xB7:
                        regs[reg] = v_src & 0xFFFF
                    elif op2 == 0xBE:
                        regs[reg] = _sign_ext8(v_src & 0xFF) & mask
                    else:
                        regs[reg] = _sign_ext16(v_src & 0xFFFF) & mask
                else:
                    regs[reg] = None
                continue
            if 0x40 <= op2 <= 0x4F:  # cmov
                mlen = _modrm_extra_len(win, pos)
                if mlen is None:
                    return False, insns, None
                reg = ((win[pos] >> 3) & 7) | rex_r
                regs[reg] = None
                pos += mlen
                continue
            return False, insns, None

        # 15. Other common benign 1-byte / ModR/M instructions (cltd/cqo, mov r8, etc.)
        if op in (0x98, 0x99):  # cwde/cdqe, cdq/cqo
            if op == 0x99:
                regs[2] = None
            continue
        if op in (0x88, 0x8A, 0x84, 0x38, 0x3A, 0x30, 0x32):  # 8-bit mov/test/cmp/xor
            mlen = _modrm_extra_len(win, pos)
            if mlen is None:
                return False, insns, None
            modrm = win[pos]
            mod = (modrm >> 6) & 3
            reg = ((modrm >> 3) & 7) | rex_r
            rm = (modrm & 7) | rex_b
            pos += mlen
            if op in (0x30, 0x32) and mod == 3 and reg == rm:
                if regs[reg] is not None:
                    regs[reg] &= ~0xFF
            elif op == 0x8A:
                regs[reg] = None
            elif op == 0x88 and mod == 3:
                regs[rm] = None
            continue
        if op == 0xA8:  # test al, imm8
            if pos + 1 > n:
                return False, insns, None
            pos += 1
            continue
        if op == 0x69:  # imul r, r/m, imm32
            mlen = _modrm_extra_len(win, pos)
            if mlen is None or pos + mlen + 4 > n:
                return False, insns, None
            modrm = win[pos]
            mod = (modrm >> 6) & 3
            reg = ((modrm >> 3) & 7) | rex_r
            rm = (modrm & 7) | rex_b
            imm = _sign_ext32(struct.unpack_from("<I", win, pos + mlen)[0])
            pos += mlen + 4
            regs[reg] = ((regs[rm] * imm) & mask) if (mod == 3 and regs[rm] is not None) else None
            continue
        if op == 0x6B:  # imul r, r/m, imm8
            mlen = _modrm_extra_len(win, pos)
            if mlen is None or pos + mlen + 1 > n:
                return False, insns, None
            modrm = win[pos]
            mod = (modrm >> 6) & 3
            reg = ((modrm >> 3) & 7) | rex_r
            rm = (modrm & 7) | rex_b
            imm = _sign_ext8(win[pos + mlen])
            pos += mlen + 1
            regs[reg] = ((regs[rm] * imm) & mask) if (mod == 3 and regs[rm] is not None) else None
            continue

        # Unknown/unsupported opcode -> chain breaks here
        return False, insns, None

    return (pos == n), insns, regs[target_reg]


def slice_x64_syscalls(exec_chunks: list[bytes]) -> set[int]:
    """Recover Linux x86-64 syscall numbers preceding `0f 05` instructions."""
    recovered: set[int] = set()
    sites_checked = 0
    eval_budget = MAX_SLICE_EVALS
    total_bytes = 0
    seen_wins: set[bytes] = set()

    for chunk in exec_chunks:
        if total_bytes >= MAX_EXEC_SCAN_BYTES or sites_checked >= MAX_SYSCALL_SITES or eval_budget <= 0:
            break
        remaining = MAX_EXEC_SCAN_BYTES - total_bytes
        buf = chunk[:remaining]
        total_bytes += len(buf)

        search_pos = 0
        while sites_checked < MAX_SYSCALL_SITES and eval_budget > 0:
            idx = buf.find(b"\x0f\x05", search_pos)
            if idx == -1:
                break
            search_pos = idx + 2
            sites_checked += 1

            win_start = max(0, idx - SYSCALL_BACK_WINDOW)
            win = buf[win_start:idx]
            if not win or win in seen_wins:
                continue
            seen_wins.add(win)

            # Try candidate instruction starts from longest window to shortest;
            # pick the longest synchronized decode chain ending cleanly at idx
            # that resolves a valid Linux syscall number [0..512].
            # Monotone pruning: any offset along a clean `ok=True, rax=None`
            # trace cannot yield a known `rax` when started with empty regs.
            best_val: int | None = None
            dead_starts: set[int] = set()
            for s in range(len(win)):
                if s in dead_starts:
                    continue
                if eval_budget <= 0:
                    break
                eval_budget -= 1
                trace: list[int] = []
                ok, _insns, rax = _eval_x64_slice(win, s, is_64bit=True, visited=trace)
                if ok:
                    if rax is not None and 0 <= rax <= 512:
                        best_val = rax
                        break
                    if rax is None:
                        dead_starts.update(trace)
            if best_val is not None:
                recovered.add(best_val)

    return recovered


def _extract_rodata_syscall_table_clusters(
    data: bytes,
    sections: dict[str, tuple[int, int, int, int]],
    endian: str = "<",
) -> set[int]:
    """Scan .rodata/.data for compact u32/u16/u64 Linux syscall dispatch tables.

    Only invoked when the binary ALSO contains an indirect/trampoline `0f 05` site.
    Requires consecutive small integers in [0..512] forming a high-risk syscall cluster.
    """
    recovered: set[int] = set()
    for sec_name in (".rodata", ".data"):
        if sec_name not in sections:
            continue
        sh_type, _sf, s_off, s_sz = sections[sec_name]
        if sh_type == SHT_NOBITS or s_sz < 8 or s_off >= len(data):
            continue
        buf = data[s_off : min(len(data), s_off + min(s_sz, 65536))]
        n = len(buf)
        for fmt_ch, width in (("I", 4), ("H", 2), ("Q", 8)):
            if n < width * 2:
                continue
            count = n // width
            vals = struct.unpack_from(endian + f"{count}{fmt_ch}", buf, 0)
            # Walk maximal runs of plausible Linux syscall IDs [1..512]
            i = 0
            while i < count:
                if 1 <= vals[i] <= 512:
                    j = i + 1
                    while j < count and (j - i) < 24 and 0 <= vals[j] <= 512:
                        j += 1
                    run_len = j - i
                    if 2 <= run_len <= 16:
                        run_set = set(vals[i:j])
                        for cluster in _X64_DANGEROUS_SYSCALL_CLUSTERS:
                            if cluster.issubset(run_set):
                                recovered.update(cluster)
                    i = j
                else:
                    i += 1
    return recovered


def slice_x64_trampoline_and_tables(
    exec_segs: list[tuple[int, bytes]],
    data: bytes,
    sections: dict[str, tuple[int, int, int, int]],
    vaddr_to_offset: Any,
) -> tuple[set[int], bool]:
    """Inter-procedural x86-64 syscall trampoline caller & RIP-relative dispatch table slicer.

    Handles:
      1. Shared trampoline wrappers (`mov eax, edi; ...; syscall`, `mov rax, rdi; ...; syscall`,
         `mov eax, esi; ...; syscall`) by scanning `e8 rel32` call-sites and evaluating the
         argument register loaded before the `call`.
      2. RIP-relative `.rodata` table loads (`lea disp32(%rip), reg; mov (reg, idx, 4), eax; syscall`).
      3. Compact `.rodata`/`.data` syscall dispatch tables when an indirect trampoline exists.

    Returns `(recovered_syscall_ids, found_trampoline_or_table)`.
    """
    recovered: set[int] = set()
    trampoline_targets: dict[int, int] = {}  # entry_va -> arg_reg (7=rdi, 6=rsi, 2=rdx)
    has_indirect_syscall = False
    sites_checked = 0
    total_bytes = 0

    for seg_va, chunk in exec_segs:
        if total_bytes >= MAX_EXEC_SCAN_BYTES or sites_checked >= MAX_SYSCALL_SITES:
            break
        remaining = MAX_EXEC_SCAN_BYTES - total_bytes
        buf = chunk[:remaining]
        total_bytes += len(buf)
        blen = len(buf)

        search_pos = 0
        while sites_checked < MAX_SYSCALL_SITES:
            idx = buf.find(b"\x0f\x05", search_pos)
            if idx == -1:
                break
            search_pos = idx + 2
            sites_checked += 1

            win_start = max(0, idx - 28)
            win = buf[win_start:idx]
            if len(win) < 2:
                continue

            # 1) Argument-passed trampoline check (`mov eax, edi` / `mov rax, rdi` / `esi` / `edx`)
            for pat, arg_reg in (
                (b"\x48\x89\xf8", 7),
                (b"\x89\xf8", 7),
                (b"\x48\x89\xf0", 6),
                (b"\x89\xf0", 6),
                (b"\x48\x89\xd0", 2),
                (b"\x89\xd0", 2),
            ):
                p_rel = win.rfind(pat)
                if p_rel != -1:
                    has_indirect_syscall = True
                    mov_off = win_start + p_rel
                    mov_va = seg_va + mov_off
                    trampoline_targets[mov_va] = arg_reg
                    # Account for `endbr64` (`f3 0f 1e fa`) or `push rbp` (`55`) function prologue
                    if mov_off >= 4 and buf[mov_off - 4 : mov_off] == b"\xf3\x0f\x1e\xfa":
                        trampoline_targets[mov_va - 4] = arg_reg
                    if mov_off >= 1 and buf[mov_off - 1] == 0x55:
                        trampoline_targets[mov_va - 1] = arg_reg
                    if mov_off >= 5 and buf[mov_off - 5 : mov_off - 1] == b"\xf3\x0f\x1e\xfa":
                        trampoline_targets[mov_va - 5] = arg_reg
                    break

            # 2) RIP-relative LEA + indexed load into eax/rax (`lea disp32(%rip), reg; mov [mem], eax; syscall`)
            if b"\x8b" in win and (b"\x48\x8d" in win or b"\x4c\x8d" in win):
                for lpos in range(len(win) - 6):
                    if win[lpos] in (0x48, 0x4C) and win[lpos + 1] == 0x8D:
                        modrm = win[lpos + 2]
                        if (modrm & 0xC7) == 0x05:  # mod=00, rm=101 (RIP-relative disp32)
                            has_indirect_syscall = True
                            disp32 = _sign_ext32(struct.unpack_from("<I", win, lpos + 3)[0])
                            next_insn_va = seg_va + win_start + lpos + 7
                            table_va = next_insn_va + disp32
                            table_off = vaddr_to_offset(table_va)
                            if table_off is not None and table_off + 8 <= len(data):
                                # Read up to 16 u32 syscall candidates from exact referenced table
                                n_ents = min(16, (len(data) - table_off) // 4)
                                tbl_vals = struct.unpack_from(f"<{n_ents}I", data, table_off)
                                valid_run: set[int] = set()
                                for v in tbl_vals:
                                    if 1 <= v <= 512:
                                        valid_run.add(v)
                                    elif v == 0 and not valid_run:
                                        continue
                                    else:
                                        break
                                for cluster in _X64_DANGEROUS_SYSCALL_CLUSTERS:
                                    if cluster.issubset(valid_run):
                                        recovered.update(cluster)
                            break

    # 3) Scan callers (`e8 rel32`) of discovered trampoline entry VAs and slice arg register
    if trampoline_targets:
        caller_sites = 0
        eval_budget = 1024
        scan_bytes = 0
        for seg_va, chunk in exec_segs:
            if scan_bytes >= MAX_EXEC_SCAN_BYTES or caller_sites >= 128 or eval_budget <= 0:
                break
            buf = chunk[: MAX_EXEC_SCAN_BYTES - scan_bytes]
            scan_bytes += len(buf)
            blen = len(buf)
            pos = 0
            while pos + 5 <= blen and caller_sites < 128 and eval_budget > 0:
                cidx = buf.find(b"\xe8", pos, blen - 4)
                if cidx == -1:
                    break
                pos = cidx + 1
                rel32 = _sign_ext32(struct.unpack_from("<I", buf, cidx + 1)[0])
                target_va = seg_va + cidx + 5 + rel32
                arg_reg = trampoline_targets.get(target_va)
                if arg_reg is None:
                    continue
                caller_sites += 1
                w0 = max(0, cidx - 48)
                cwin = buf[w0:cidx]
                if not cwin:
                    continue
                dead_starts: set[int] = set()
                for s in range(len(cwin)):
                    if s in dead_starts:
                        continue
                    if eval_budget <= 0:
                        break
                    eval_budget -= 1
                    trace: list[int] = []
                    ok, _insns, aval = _eval_x64_slice(
                        cwin, s, is_64bit=True, visited=trace, target_reg=arg_reg
                    )
                    if ok:
                        if aval is not None and 0 <= aval <= 512:
                            recovered.add(aval)
                            break
                        if aval is None:
                            dead_starts.update(trace)

    # 4) General `.rodata`/`.data` dispatch table fallback when an indirect trampoline exists
    if has_indirect_syscall:
        recovered.update(_extract_rodata_syscall_table_clusters(data, sections, "<"))

    return recovered, (has_indirect_syscall and bool(recovered))


def _detect_rc4_ksa_sbox(exec_chunks: list[bytes]) -> bool:
    """Detect canonical 256-byte RC4 KSA / S-box permutation loop in x86-64/x86 machine code.

    Looks for a 256 (`0x100`) loop bound or `0xff` modulo-256 mask paired with multiple
    byte-table loads/stores (`0x88` + `0x0f 0xb6`/`0x8a`), a backward loop branch,
    and either a second 256-iteration loop (init + KSA) or byte-XOR (`0x30`/`0x32`).
    Strictly bounded (<= 256 KiB code, <= 64 candidate sites).
    """
    total = 0
    for chunk in exec_chunks:
        if total >= 262144:
            break
        buf = chunk[: 262144 - total]
        total += len(buf)
        blen = len(buf)
        if blen < 32:
            continue

        pos = 0
        probes = 0
        while pos < blen and probes < 64:
            idx = buf.find(b"\x00\x01\x00\x00", pos)
            if idx == -1:
                break
            pos = idx + 4
            probes += 1

            # Verify it is an immediate operand of cmp/sub/mov (e.g., 3d, 81, b8..bf, c7)
            if idx < 1 or buf[idx - 1] not in (
                0x3D, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF,
                0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,
                0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7,
            ):
                # Allow ModRM disp8/SIB before cmp imm32 as well
                if idx < 2 or buf[idx - 2] != 0x81:
                    continue

            w0 = max(0, idx - 96)
            w1 = min(blen, idx + 192)
            win = buf[w0:w1]

            # Count S-box byte stores (`88`), byte zero-extended loads (`0f b6` / `8a`),
            # backward loop jump (`75`/`72`/`7c`/`7e` + negative disp8 >= 0x80), and XOR (`30`/`32`)
            n_byte_store = win.count(b"\x88")
            n_byte_load = win.count(b"\x0f\xb6") + win.count(b"\x8a")
            has_back_jcc = False
            for j in range(max(0, idx - w0), min(len(win) - 1, idx - w0 + 16)):
                if win[j] in (0x75, 0x72, 0x7C, 0x7E) and win[j + 1] >= 0x80:
                    has_back_jcc = True
                    break
            if not has_back_jcc:
                for j in range(len(win) - 1):
                    if win[j] in (0x75, 0x72, 0x7C, 0x7E) and win[j + 1] >= 0x80:
                        has_back_jcc = True
                        break

            has_second_256 = win.count(b"\x00\x01\x00\x00") >= 2
            has_byte_xor = (b"\x30" in win or b"\x32" in win)
            if n_byte_store >= 2 and n_byte_load >= 2 and has_back_jcc and (has_second_256 or has_byte_xor):
                return True
    return False


def _extract_pyinstaller_mei(
    data: bytes,
    elf_end: int,
    recovered_views: list[tuple[str, bytes]],
    features: dict[str, Any],
) -> bool:
    """Safely locate and unpack embedded zlib payloads from a PyInstaller MEI CArchive overlay."""
    n = len(data)
    tail_start = max(0, n - 65536)
    cookie_pos = data.rfind(b"MEI\x0c\x0b\x0a\x0b\x0e", tail_start)
    if cookie_pos == -1:
        return False

    features["is_pyinstaller_mei"] = True
    # Determine bounded overlay region to inspect (use cookie pkg_len if valid, else elf_end..cookie_pos)
    scan_start = elf_end if 0 < elf_end < cookie_pos else max(0, cookie_pos - 512 * 1024)
    if cookie_pos + 24 <= n:
        pkg_len = struct.unpack_from(">I", data, cookie_pos + 8)[0]
        cookie_rem = n - cookie_pos
        if 24 <= pkg_len <= n:
            cand_start = (cookie_pos + cookie_rem) - pkg_len
            if 0 <= cand_start < cookie_pos:
                scan_start = min(scan_start, cand_start) if elf_end > 0 else cand_start
    scan_start = max(0, cookie_pos - min(cookie_pos - scan_start, 512 * 1024))

    extracted_chunks: list[bytes] = []
    total_out = 0
    streams_tried = 0
    pos = scan_start

    while pos + 6 < cookie_pos and streams_tried < 32 and total_out < 262144:
        # Locate next zlib header (`78 9c`, `78 da`, `78 01`)
        next_pos = -1
        for hdr in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
            p = data.find(hdr, pos, cookie_pos)
            if p != -1 and (next_pos == -1 or p < next_pos):
                next_pos = p
        if next_pos == -1:
            break
        streams_tried += 1
        pos = next_pos + 2
        cap = min(65536, 262144 - total_out)
        try:
            dobj = zlib.decompressobj(zlib.MAX_WBITS)
            raw_slice = data[next_pos : min(cookie_pos, next_pos + 131072)]
            out = dobj.decompress(raw_slice, cap + 1)
            if len(out) > cap:
                # Ratio guard
                consumed = max(1, len(raw_slice) - len(dobj.unused_data) - len(dobj.unconsumed_tail))
                if len(out) / max(consumed, 512) > 100.0:
                    continue
                out = out[:cap]
            if out and len(out) >= 16:
                printable = sum(1 for b in out[:1024] if b in (9, 10, 13) or 32 <= b <= 126)
                if printable / min(len(out), 1024) >= 0.70:
                    extracted_chunks.append(out)
                    total_out += len(out)
                else:
                    runs = _extract_ascii_runs(out, min_len=5, max_runs=256)
                    if runs:
                        joined_r = b"\n".join(runs)
                        extracted_chunks.append(joined_r)
                        total_out += len(joined_r)
                consumed = max(2, len(raw_slice) - len(dobj.unused_data) - len(dobj.unconsumed_tail))
                pos = max(pos, next_pos + consumed)
        except zlib.error:
            continue

    if extracted_chunks:
        recovered_views.append(("elf_pyinstaller_mei", b"\n".join(extracted_chunks)))
        return True
    # Fallback: extract ASCII runs from MEI overlay directly
    ov_runs = _extract_ascii_runs(data[scan_start:cookie_pos], min_len=6, max_runs=512)
    if ov_runs:
        recovered_views.append(("elf_pyinstaller_mei", b"\n".join(ov_runs)))
    return True


def slice_ia32_syscalls(exec_chunks: list[bytes], is_64bit: bool = False) -> set[int]:
    """Recover IA32 `int 0x80` (`cd 80`) syscall numbers (raw IA32 IDs).

    Works on BOTH 32-bit ELFCLASS32 (is_64bit=False) AND 64-bit ELFCLASS64
    binaries using compat-mode `int 0x80` evasion (is_64bit=True).
    """
    recovered: set[int] = set()
    sites_checked = 0
    eval_budget = MAX_SLICE_EVALS
    total_bytes = 0
    seen_wins: set[bytes] = set()

    for chunk in exec_chunks:
        if total_bytes >= MAX_EXEC_SCAN_BYTES or sites_checked >= MAX_SYSCALL_SITES or eval_budget <= 0:
            break
        remaining = MAX_EXEC_SCAN_BYTES - total_bytes
        buf = chunk[:remaining]
        total_bytes += len(buf)

        search_pos = 0
        while sites_checked < MAX_SYSCALL_SITES and eval_budget > 0:
            idx = buf.find(b"\xcd\x80", search_pos)
            if idx == -1:
                break
            search_pos = idx + 2
            sites_checked += 1

            win_start = max(0, idx - SYSCALL_BACK_WINDOW)
            win = buf[win_start:idx]
            if not win or win in seen_wins:
                continue
            seen_wins.add(win)

            dead_starts: set[int] = set()
            for s in range(len(win)):
                if s in dead_starts:
                    continue
                if eval_budget <= 0:
                    break
                eval_budget -= 1
                trace: list[int] = []
                ok, _insns, eax = _eval_x64_slice(win, s, is_64bit=is_64bit, visited=trace)
                if ok:
                    if eax is not None and 0 <= eax <= 512:
                        recovered.add(eax)
                        break
                    if eax is None:
                        dead_starts.update(trace)
    return recovered


# ---------------------------------------------------------------------------
# ARM64 (EM_AARCH64 = 183) `svc #0` (0xD4000001) Backward Register Slicer
# ---------------------------------------------------------------------------
def _arm64_apply_shift(val: int, shift_t: int, amount: int, sf: int) -> int:
    mask = 0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF
    bits = 64 if sf else 32
    v = val & mask
    amt = amount & (bits - 1)
    if amt == 0:
        return v
    if shift_t == 0:  # LSL
        return (v << amt) & mask
    if shift_t == 1:  # LSR
        return (v >> amt) & mask
    if shift_t == 2:  # ASR
        sval = v - (1 << bits) if (v & (1 << (bits - 1))) else v
        return (sval >> amt) & mask
    # ROR
    return ((v >> amt) | (v << (bits - amt))) & mask


def _eval_arm64_slice(buf: bytes, svc_off: int) -> int | None:
    """Decode up to ARM64_BACK_INSNS fixed-width 32-bit LE instructions before svc #0."""
    win_start = max(0, svc_off - (ARM64_BACK_INSNS * 4))
    win_start &= ~3
    regs: list[int | None] = [None] * 31  # x0..x30 (31 is XZR/SP)

    for off in range(win_start, svc_off, 4):
        insn = struct.unpack_from("<I", buf, off)[0]
        if insn == 0xD503201F:  # NOP
            continue
        if insn == 0xD4000001:  # prior svc #0 clobbers x0; reset x8 to avoid bleed
            regs[0] = None
            regs[8] = None
            continue
        if (insn & 0xFFFFFC1F) == 0xD65F0000 or (insn >> 26) == 0x05:  # RET / B
            regs = [None] * 31
            continue
        if (insn >> 26) == 0x25:  # BL clobbers caller-saved x0..x18
            for r in range(19):
                regs[r] = None
            continue

        top_wide = insn & 0x7F800000
        if top_wide in (0x52800000, 0x12800000, 0x72800000):  # MOVZ / MOVN / MOVK
            sf = (insn >> 31) & 1
            hw = (insn >> 21) & 3
            imm16 = (insn >> 5) & 0xFFFF
            rd = insn & 0x1F
            if rd < 31 and (sf or hw < 2):
                mask = 0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF
                shift = hw * 16
                if top_wide == 0x52800000:  # MOVZ
                    regs[rd] = (imm16 << shift) & mask
                elif top_wide == 0x12800000:  # MOVN
                    regs[rd] = (~(imm16 << shift)) & mask
                else:  # MOVK
                    if regs[rd] is not None:
                        regs[rd] = ((regs[rd] & ~(0xFFFF << shift)) | (imm16 << shift)) & mask
            continue

        top_addsub = insn & 0x5F800000
        if top_addsub in (0x11000000, 0x51000000):  # ADD(S) / SUB(S) immediate
            sf = (insn >> 31) & 1
            sh = (insn >> 22) & 3
            imm12 = (insn >> 10) & 0xFFF
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if sh in (0, 1) and rd < 31:
                imm = (imm12 << 12) if sh == 1 else imm12
                mask = 0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF
                if rn < 31 and regs[rn] is not None:
                    if top_addsub == 0x11000000:
                        regs[rd] = (regs[rn] + imm) & mask
                    else:
                        regs[rd] = (regs[rn] - imm) & mask
                else:
                    regs[rd] = None
            continue

        if (insn & 0x1F000000) == 0x0A000000:  # AND / ORR (incl. MOV reg) / EOR / ANDS shifted reg
            sf = (insn >> 31) & 1
            opc = (insn >> 29) & 3
            shift_t = (insn >> 22) & 3
            n_bit = (insn >> 21) & 1
            rm = (insn >> 16) & 0x1F
            imm6 = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if rd < 31:
                vn = 0 if rn == 31 else regs[rn]
                vm = 0 if rm == 31 else regs[rm]
                if vn is not None and vm is not None:
                    mask = 0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF
                    vm_s = _arm64_apply_shift(vm, shift_t, imm6, sf)
                    if n_bit:
                        vm_s = (~vm_s) & mask
                    if opc in (0, 3):
                        regs[rd] = (vn & vm_s) & mask
                    elif opc == 1:
                        regs[rd] = (vn | vm_s) & mask
                    else:
                        regs[rd] = (vn ^ vm_s) & mask
                else:
                    regs[rd] = None
            continue

        if (insn & 0x1F200000) == 0x0B000000:  # ADD(S) / SUB(S) shifted reg
            sf = (insn >> 31) & 1
            is_sub = bool((insn >> 30) & 1)
            shift_t = (insn >> 22) & 3
            rm = (insn >> 16) & 0x1F
            imm6 = (insn >> 10) & 0x3F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if shift_t < 3 and rd < 31:
                vn = 0 if rn == 31 else regs[rn]
                vm = 0 if rm == 31 else regs[rm]
                if vn is not None and vm is not None:
                    mask = 0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF
                    vm_s = _arm64_apply_shift(vm, shift_t, imm6, sf)
                    regs[rd] = ((vn - vm_s) if is_sub else (vn + vm_s)) & mask
                else:
                    regs[rd] = None
            continue

        if (insn & 0x7FE08000) == 0x1B000000:  # MADD / MUL (ra == 31)
            sf = (insn >> 31) & 1
            rm = (insn >> 16) & 0x1F
            ra = (insn >> 10) & 0x1F
            rn = (insn >> 5) & 0x1F
            rd = insn & 0x1F
            if rd < 31:
                vn = 0 if rn == 31 else regs[rn]
                vm = 0 if rm == 31 else regs[rm]
                va = 0 if ra == 31 else regs[ra]
                if vn is not None and vm is not None and va is not None:
                    mask = 0xFFFFFFFFFFFFFFFF if sf else 0xFFFFFFFF
                    regs[rd] = (va + vn * vm) & mask
                else:
                    regs[rd] = None
            continue

        if (insn & 0x1F000000) == 0x10000000:  # ADR / ADRP
            rd = insn & 0x1F
            if rd < 31:
                regs[rd] = None
            continue

    x8 = regs[8]
    if x8 is not None and 0 <= x8 <= 512:
        return x8
    return None


def slice_arm64_syscalls(exec_chunks: list[bytes]) -> set[int]:
    """Recover ARM64 (AArch64) Linux syscall numbers (x8) before 4B-aligned `svc #0`."""
    recovered: set[int] = set()
    sites_checked = 0
    total_bytes = 0

    for chunk in exec_chunks:
        if total_bytes >= MAX_EXEC_SCAN_BYTES or sites_checked >= MAX_SYSCALL_SITES:
            break
        remaining = MAX_EXEC_SCAN_BYTES - total_bytes
        buf = chunk[:remaining]
        total_bytes += len(buf)

        search_pos = 0
        while sites_checked < MAX_SYSCALL_SITES:
            idx = buf.find(b"\x01\x00\x00\xd4", search_pos)
            if idx == -1:
                break
            if idx % 4 != 0:
                search_pos = idx + 1
                continue
            search_pos = idx + 4
            sites_checked += 1

            sc = _eval_arm64_slice(buf, idx)
            if sc is not None:
                recovered.add(sc)

    return recovered


# ---------------------------------------------------------------------------
# Fast Single-Byte, Rolling/Additive & Multi-Byte XOR .rodata Cryptanalysis
# ---------------------------------------------------------------------------
_IOC_DELIM_BYTES = frozenset(b"\x00\t\n\r /\"'=:~;,()[]{}")
_IOC_CLEAN_BYTES = (
    frozenset(range(ord("A"), ord("Z") + 1))
    | frozenset(range(ord("a"), ord("z") + 1))
    | frozenset(range(ord("0"), ord("9") + 1))
    | frozenset(b"\x00\t\n\r _./:-=?+%@~\"'")
)


def _is_printable_context(
    dec: bytes, local_start: int, clen: int, strict_both_bounds: bool = False
) -> bool:
    """Validate that a single-crib rolling/multi-byte XOR hit has clean IOC string context.

    Rejects random collisions inside plaintext ASCII (where small-byte XOR keys produce
    dense punctuation gibberish without NUL/delimiter boundaries around the crib).
    """
    n = len(dec)
    local_end = local_start + clen
    before_ok = local_start == 0 or dec[local_start - 1] in _IOC_DELIM_BYTES
    after_ok = local_end >= n or dec[local_end] in _IOC_DELIM_BYTES
    if strict_both_bounds:
        if not (before_ok and after_ok):
            return False
    else:
        if not (before_ok or after_ok):
            return False

    # Require at least one adjacent 20-byte flank to be clean C-string/path/NUL text
    left = dec[max(0, local_start - 20) : local_start]
    right = dec[local_end : min(n, local_end + 20)]
    left_ok = len(left) >= 6 and (sum(1 for b in left if b in _IOC_CLEAN_BYTES) / len(left)) >= 0.80
    right_ok = len(right) >= 6 and (sum(1 for b in right if b in _IOC_CLEAN_BYTES) / len(right)) >= 0.80
    if left_ok or right_ok:
        return True
    # Also accept compact standalone C-string bounded on BOTH sides by NUL/delimiter
    return before_ok and after_ok and (
        (local_start > 0 and dec[local_start - 1] == 0)
        or (local_end < n and dec[local_end] == 0)
    )


def _recover_xor_rodata(
    rodata: bytes, tag_prefix: str
) -> tuple[str | None, list[str], bytes]:
    """Scan bounded section for XOR-encoded high-value IOC markers.

    Supports three general O(N) C-speed cryptanalysis families:
      1. Single-byte static XOR via exact key-independent adjacent-byte Delta-XOR.
      2. Rolling/Additive XOR `b ^ ((seed + i * step) & 0xff)` for step in (+1, -1)
         via parity-invariant even/odd adjacent-delta crib search (+ CBC byte-chain XOR).
      3. Multi-byte repeating XOR (period L = 2..8) via exact key-independent
         lag-L Delta-XOR crib search with self-periodicity & context guards.

    Returns (mode_tag, matched_cribs, recovered_text_bytes).
    """
    sample = rodata[:MAX_RODATA_XOR_BYTES]
    n = len(sample)
    if n < 16:
        return None, [], b""

    # Compute adjacent-byte XOR delta in C-speed bigint arithmetic (< 0.6 ms on 64 KiB)
    x = int.from_bytes(sample, "little")
    delta = (x ^ (x >> 8)).to_bytes(n, "little")[: n - 1]

    # 1. Single-byte static XOR
    key_hits: dict[int, list[str]] = {}
    for crib, dcrib in _DELTA_XOR_CRIBS:
        start = 0
        clen = len(crib)
        while True:
            pos = delta.find(dcrib, start)
            if pos == -1:
                break
            start = pos + 1
            k = sample[pos] ^ crib[0]
            if k == 0:
                continue  # plaintext, not XOR-obfuscated
            if sample[pos : pos + clen].translate(_XOR_TABLES[k]) == crib:
                name = crib.decode("ascii")
                lst = key_hits.setdefault(k, [])
                if name not in lst:
                    lst.append(name)

    if key_hits:
        best_key, hits = max(key_hits.items(), key=lambda kv: len(kv[1]))
        decoded = sample.translate(_XOR_TABLES[best_key])
        runs = _extract_ascii_runs(decoded, min_len=4, max_runs=512)
        text_bytes = b"\n".join(runs)
        return f"xor_0x{best_key:02x}", hits, text_bytes

    # 2. Affine / Rolling XOR: byte ^ ((seed + i * step) & 0xff) for odd strides (1, 3, 5, 7, 255)
    # Uses exact C-speed mod-4 parity-alternating delta filter across all odd strides simultaneously.
    delta_m4 = delta.translate(_MOD4_TABLE)
    rolling_hits: dict[tuple[int, int], tuple[list[str], int, int]] = {}

    for crib, pat_a, pat_b in _AFFINE_XOR_CRIBS:
        clen = len(crib)
        cand_offsets: set[int] = set()

        for pat in (pat_a, pat_b):
            st = 0
            pat_hits = 0
            while pat_hits < 1024:
                idx = delta_m4.find(pat, st)
                if idx == -1:
                    break
                st = idx + 1
                pat_hits += 1
                cand_offsets.add(idx)

        for p in cand_offsets:
            if p < 0 or p + clen > n:
                continue
            if len(set(sample[p : p + clen])) < 5:
                continue
            k0 = sample[p] ^ crib[0]
            for step in _AFFINE_XOR_STRIDES:
                matched = True
                for j in range(1, clen):
                    if (sample[p + j] ^ crib[j]) != ((k0 + j * step) & 0xFF):
                        matched = False
                        break
                if matched:
                    seed = (k0 - p * step) & 0xFF
                    name = crib.decode("ascii")
                    entry = rolling_hits.get((seed, step))
                    if entry is None:
                        rolling_hits[(seed, step)] = ([name], p, clen)
                    elif name not in entry[0]:
                        entry[0].append(name)

    if rolling_hits:
        (best_seed, best_step), (hits, first_p, first_clen) = max(
            rolling_hits.items(), key=lambda kv: len(kv[1][0])
        )
        w0 = max(0, first_p - 256)
        w1 = min(n, first_p + 1792)
        dec_win = bytes(
            sample[i] ^ ((best_seed + i * best_step) & 0xFF) for i in range(w0, w1)
        )
        if len(hits) >= 2 or _is_printable_context(dec_win, first_p - w0, first_clen):
            runs = _extract_ascii_runs(dec_win, min_len=4, max_runs=512)
            text_bytes = b"\n".join(runs)
            step_lbl = "m1" if best_step == 255 else f"p{best_step}"
            return f"rolling_xor_0x{best_seed:02x}_{step_lbl}", hits, text_bytes

    # 2b. CBC byte-chained XOR: c[i] = p[i] ^ c[i-1] => delta[i-1] == p[i]
    cbc_hits: list[str] = []
    cbc_first_p = -1
    cbc_first_clen = 0
    for crib in _RODATA_XOR_CRIBS:
        if len(crib) < 10:
            continue
        pos = delta.find(crib)
        if pos != -1 and pos + len(crib) < n:
            if len(set(sample[pos + 1 : pos + 1 + len(crib)])) >= 5:
                name = crib.decode("ascii")
                if name not in cbc_hits:
                    cbc_hits.append(name)
                    if cbc_first_p == -1:
                        cbc_first_p = pos
                        cbc_first_clen = len(crib)
    if cbc_hits:
        w0 = max(0, cbc_first_p - 256)
        w1 = min(len(delta), cbc_first_p + 1792)
        dec_win = delta[w0:w1]
        if len(cbc_hits) >= 2 or _is_printable_context(dec_win, cbc_first_p - w0, cbc_first_clen):
            runs = _extract_ascii_runs(dec_win, min_len=4, max_runs=512)
            return "cbc_xor", cbc_hits, b"\n".join(runs)

    # 3. Multi-byte repeating XOR (period L = 2..8) via exact Lag-L Delta invariant
    mb_hits: dict[bytes, tuple[list[str], int, int]] = {}
    for period in range(2, 9):
        cribs_for_l = _MULTIBYTE_LAG_CRIBS.get(period)
        if not cribs_for_l or n <= period + 10:
            continue
        lag_delta = (x ^ (x >> (8 * period))).to_bytes(n, "little")[: n - period]

        for crib, dcrib in cribs_for_l:
            clen = len(crib)
            start = 0
            while True:
                pos = lag_delta.find(dcrib, start)
                if pos == -1:
                    break
                start = pos + 1
                if pos + clen > n:
                    continue
                if len(set(sample[pos : pos + clen])) < 5:
                    continue
                ks = [sample[pos + j] ^ crib[j] for j in range(period)]
                # Reject plaintext (all zeros) or single-byte static XOR (all equal)
                if len(set(ks)) < 2:
                    continue
                # Verify exact repeating key across entire crib
                ok = True
                for j in range(period, clen):
                    if (sample[pos + j] ^ ks[j % period]) != crib[j]:
                        ok = False
                        break
                if not ok:
                    continue
                # Align repeating key to offset 0 of sample
                aligned_key = bytes(ks[(i - pos) % period] for i in range(period))
                name = crib.decode("ascii")
                entry = mb_hits.get(aligned_key)
                if entry is None:
                    mb_hits[aligned_key] = ([name], pos, clen)
                elif name not in entry[0]:
                    entry[0].append(name)

    if mb_hits:
        # Prefer most distinct cribs matched; tie-break by shortest period
        best_key, (hits, first_p, first_clen) = max(
            mb_hits.items(), key=lambda kv: (len(kv[1][0]), -len(kv[0]))
        )
        L = len(best_key)
        w0 = max(0, first_p - 256)
        w1 = min(n, first_p + 1792)
        dec_win = bytes(sample[i] ^ best_key[i % L] for i in range(w0, w1))
        strict_bounds = (first_clen - L) <= 4
        if len(hits) >= 2 or _is_printable_context(
            dec_win, first_p - w0, first_clen, strict_both_bounds=strict_bounds
        ):
            runs = _extract_ascii_runs(dec_win, min_len=4, max_runs=512)
            text_bytes = b"\n".join(runs)
            return f"mbxor_{L}b_{best_key.hex()}", hits, text_bytes

    return None, [], b""


# ---------------------------------------------------------------------------
# ELF & eBPF Structural Analyzer
# ---------------------------------------------------------------------------
_BENIGN_RPATH_DOT_SEGS: frozenset[str] = frozenset({
    ".local",
    ".venv",
    ".pyenv",
    ".conda",
    ".cargo",
    ".rustup",
    ".steam",
    ".nix-profile",
})


def _is_suspicious_rpath_entry(entry: str) -> bool:
    p = entry.strip()
    if not p:
        return False
    low = p.lower()
    if low in (".", "./", "..", "../", "$origin/.", "$origin/..", "${origin}/.", "${origin}/.."):
        return True
    if low.startswith(("/tmp", "/var/tmp", "/dev/shm", "/run/shm", "./", "../")):
        return True
    # Check for hidden dot-directories (e.g. "/.hidden_lib"), without false-positiving
    # on standard parent-directory traversals or standard user-env dot-dirs.
    segs = [s for s in low.split("/") if s]
    has_hidden_dir = False
    for idx, seg in enumerate(segs):
        if seg.startswith(".") and seg not in (".", ".."):
            if seg in _BENIGN_RPATH_DOT_SEGS:
                continue
            if seg == ".var" and idx + 1 < len(segs) and segs[idx + 1] == "app":
                continue
            has_hidden_dir = True
            break
    if has_hidden_dir and not low.startswith(("/usr/", "/lib/", "/lib64/")):
        return True
    return False


def _is_nonstandard_section(name: str) -> bool:
    if name in _STD_ELF_SECTIONS:
        return False
    for pfx in _STD_ELF_SEC_PREFIXES:
        if name.startswith(pfx):
            return False
    return True


def _analyze_ebpf(
    data: bytes,
    endian: str,
    sections: dict[str, tuple[int, int, int, int]],
    signals: list[tuple[str, float, str, str]],
    recovered_views: list[tuple[str, bytes]],
    features: dict[str, Any],
) -> None:
    """Analyze EM_BPF (e_machine == 247) eBPF relocatable ELF objects."""
    scan_buf = data[:MAX_BYTECODE_SCAN_BYTES]
    runs = _extract_ascii_runs(scan_buf, min_len=3, max_runs=1024)
    sec_names = list(sections.keys())
    combined_strings = "\n".join(
        sec_names + [r.decode("latin1", errors="replace") for r in runs]
    )
    low = combined_strings.lower()

    if combined_strings:
        recovered_views.append(("ebpf_strings", combined_strings.encode("utf-8", errors="replace")))

    hook_tokens = (
        "kprobe/",
        "kretprobe/",
        "fentry/",
        "fexit/",
        "tracepoint/",
        "tp/",
        "raw_tp/",
        "lsm/",
        "xdp",
    )
    tamper_tokens = (
        "bpf_probe_write_user",
        "bpf_override_return",
        "bpf_send_signal",
        "getdents",
        "hide_pid",
        "sys_kill",
    )

    matched_hooks = [t for t in hook_tokens if t in low]
    matched_tamper = [t for t in tamper_tokens if t in low]

    # Walk 8-byte eBPF instructions in executable sections for BPF_CALL (0x85) helper IDs
    helper_hits: list[str] = []
    exec_slices: list[bytes] = []
    for name, (sh_type, sh_flags, sh_off, sh_sz) in sections.items():
        if (sh_flags & SHF_EXECINSTR) and sh_type != SHT_NOBITS and sh_sz >= 8:
            end = min(len(data), sh_off + min(sh_sz, 262144))
            if sh_off < end:
                exec_slices.append(data[sh_off:end])
    for sl in exec_slices:
        n_insns = (len(sl) // 8) * 8
        for off in range(0, n_insns, 8):
            opcode = sl[off]
            regs = sl[off + 1]
            soff = struct.unpack_from(endian + "h", sl, off + 2)[0]
            if opcode == 0x85 and regs == 0 and soff == 0:
                imm = struct.unpack_from(endian + "i", sl, off + 4)[0]
                if imm in _EBPF_DANGEROUS_HELPERS:
                    hname = _EBPF_DANGEROUS_HELPERS[imm]
                    if hname not in helper_hits:
                        helper_hits.append(hname)

    features["ebpf_hooks"] = matched_hooks
    features["ebpf_tamper_markers"] = matched_tamper
    features["ebpf_helper_calls"] = helper_hits

    if (matched_hooks and (matched_tamper or helper_hits)) or (
        "bpf_probe_write_user" in helper_hits or "bpf_override_return" in helper_hits
    ):
        detail = (
            f"eBPF offensive hook/tamper combination: hooks={matched_hooks}, "
            f"tamper={matched_tamper}, helpers={helper_hits}"
        )
        signals.append(("ebpf.offensive_implant", 9.0, "T1014", detail))


def _analyze_elf(
    path: Path,
    data: bytes,
) -> dict[str, Any]:
    signals: list[tuple[str, float, str, str]] = []
    recovered_views: list[tuple[str, bytes]] = []
    limits: list[str] = []
    features: dict[str, Any] = {
        "truncated": False,
        "parse_warnings": [],
        "syscalls": [],
    }

    if len(data) < 52:
        features["truncated"] = True
        features["parse_warnings"].append("elf_header_truncated")
        limits.append("elf:malformed_header")
        return {
            "format": "elf",
            "signals": signals,
            "recovered_views": recovered_views,
            "features": features,
            "limits": limits,
        }

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        features["parse_warnings"].append("invalid_elf_ident")
        limits.append("elf:malformed_header")
        return {
            "format": "elf",
            "signals": signals,
            "recovered_views": recovered_views,
            "features": features,
            "limits": limits,
        }

    wide = ei_class == 2
    endian = "<" if ei_data == 1 else ">"
    hdr_size = 64 if wide else 52
    if len(data) < hdr_size:
        features["truncated"] = True
        features["parse_warnings"].append("elf64_header_truncated")
        limits.append("elf:malformed_header")
        return {
            "format": "elf",
            "signals": signals,
            "recovered_views": recovered_views,
            "features": features,
            "limits": limits,
        }

    if wide:
        (
            e_type,
            e_machine,
            e_version,
            e_entry,
            e_phoff,
            e_shoff,
            e_flags,
            e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from(endian + "HHIQQQIHHHHHH", data, 16)
        exp_phent, exp_shent = 56, 64
    else:
        (
            e_type,
            e_machine,
            e_version,
            e_entry,
            e_phoff,
            e_shoff,
            e_flags,
            e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            e_shstrndx,
        ) = struct.unpack_from(endian + "HHIIIIIHHHHHH", data, 16)
        exp_phent, exp_shent = 32, 40

    features.update(
        {
            "bits": 64 if wide else 32,
            "endian": "little" if endian == "<" else "big",
            "e_type": e_type,
            "e_machine": e_machine,
            "e_phnum_declared": e_phnum,
            "e_shnum_declared": e_shnum,
        }
    )

    if e_phnum > MAX_PHNUM:
        features["parse_warnings"].append(f"phnum_capped:{e_phnum}")
        limits.append("elf:malformed_header")
    if e_shnum > MAX_SHNUM:
        features["parse_warnings"].append(f"shnum_capped:{e_shnum}")
        limits.append("elf:malformed_header")

    # ------------------------------------------------------------------
    # 1. Program Headers (strictly bounded)
    # ------------------------------------------------------------------
    pt_loads: list[dict[str, int]] = []
    dyn_off = 0
    dyn_sz = 0
    has_interp = False
    interp_str = ""
    has_rwx = False
    has_exec_stack = False
    max_phdr_end = hdr_size
    parsed_phnum = 0

    if e_phnum > 0 and e_phentsize >= exp_phent and e_phentsize <= 256 and 0 < e_phoff < len(data):
        max_fit = (len(data) - e_phoff) // e_phentsize
        if e_phnum > max_fit:
            features["parse_warnings"].append("phdr_oob")
            limits.append("elf:malformed_header")
        ph_count = min(e_phnum, MAX_PHNUM, max_fit)
        if ph_count > 0:
            max_phdr_end = max(max_phdr_end, e_phoff + ph_count * e_phentsize)
        for i in range(ph_count):
            off = e_phoff + i * e_phentsize
            if wide:
                p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
                    struct.unpack_from(endian + "IIQQQQQQ", data, off)
                )
            else:
                p_type, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, p_flags, _p_align = (
                    struct.unpack_from(endian + "IIIIIIII", data, off)
                )
            parsed_phnum += 1
            if p_filesz > 0 and p_offset <= len(data) and p_offset + p_filesz <= len(data):
                max_phdr_end = max(max_phdr_end, p_offset + p_filesz)
            if p_type == PT_LOAD:
                is_rwx = (p_flags & (PF_W | PF_X)) == (PF_W | PF_X)
                if is_rwx:
                    has_rwx = True
                pt_loads.append(
                    {
                        "flags": p_flags,
                        "offset": p_offset,
                        "vaddr": p_vaddr,
                        "filesz": p_filesz,
                        "memsz": p_memsz,
                        "is_exec": int(bool(p_flags & PF_X)),
                        "is_rwx": int(is_rwx),
                    }
                )
            elif p_type == PT_DYNAMIC:
                dyn_off, dyn_sz = p_offset, p_filesz
            elif p_type == PT_INTERP:
                has_interp = True
                if p_offset < len(data) and p_filesz > 0:
                    interp_str = _cstr(data, p_offset, min(p_filesz, 256))
            elif p_type == PT_GNU_STACK and (p_flags & PF_X):
                has_exec_stack = True
    elif e_phnum > 0:
        features["parse_warnings"].append("phdr_invalid_bounds")
        limits.append("elf:malformed_header")

    def _vaddr_to_offset(va: int) -> int | None:
        for seg in pt_loads:
            v0 = seg["vaddr"]
            fsz = seg["filesz"]
            if v0 <= va < v0 + fsz:
                off = seg["offset"] + (va - v0)
                if 0 <= off < len(data):
                    return off
        return None

    # ------------------------------------------------------------------
    # 2. Section Headers (strictly bounded)
    # ------------------------------------------------------------------
    sections: dict[str, tuple[int, int, int, int]] = {}  # name -> (type, flags, off, size)
    section_list: list[tuple[str, int, int, int, int, int]] = []  # (name, type, flags, addr, off, size)
    section_entsizes: dict[str, int] = {}
    max_shdr_end = hdr_size
    parsed_shnum = 0
    shstr_bytes = b""

    if e_shnum > 0 and e_shentsize >= exp_shent and e_shentsize <= 256 and 0 < e_shoff < len(data):
        max_fit = (len(data) - e_shoff) // e_shentsize
        if e_shnum > max_fit:
            features["parse_warnings"].append("shdr_oob")
            limits.append("elf:malformed_header")
        sh_count = min(e_shnum, MAX_SHNUM, max_fit)
        if sh_count > 0:
            max_shdr_end = max(max_shdr_end, e_shoff + sh_count * e_shentsize)
        if e_shstrndx < sh_count:
            s_off = e_shoff + e_shstrndx * e_shentsize
            if wide:
                str_off, str_sz = struct.unpack_from(endian + "QQ", data, s_off + 24)
            else:
                str_off, str_sz = struct.unpack_from(endian + "II", data, s_off + 16)
            if str_off < len(data) and str_sz > 0:
                shstr_bytes = data[str_off : min(len(data), str_off + min(str_sz, 262144))]

        for i in range(sh_count):
            soff = e_shoff + i * e_shentsize
            if wide:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                    endian + "IIQQQQ", data, soff
                )
                sh_entsize = struct.unpack_from(endian + "Q", data, soff + 56)[0]
            else:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(
                    endian + "IIIIII", data, soff
                )
                sh_entsize = struct.unpack_from(endian + "I", data, soff + 36)[0]
            parsed_shnum += 1
            if sh_type != SHT_NOBITS and sh_size > 0 and sh_offset <= len(data) and sh_offset + sh_size <= len(data):
                max_shdr_end = max(max_shdr_end, sh_offset + sh_size)
            sec_name = _cstr(shstr_bytes, sh_name, 128) if shstr_bytes else ""
            if sec_name:
                sections[sec_name] = (sh_type, sh_flags, sh_offset, sh_size)
                section_entsizes[sec_name] = sh_entsize
            if sh_size > 0 and sh_type != 0:
                section_list.append((sec_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size))
    elif e_shnum > 0:
        features["parse_warnings"].append("shdr_invalid_bounds")
        limits.append("elf:malformed_header")

    # Handle EM_BPF immediately after header & section parsing
    if e_machine == EM_BPF:
        features["sections_count"] = parsed_shnum
        _analyze_ebpf(data, endian, sections, signals, recovered_views, features)
        return {
            "format": "ebpf",
            "signals": signals,
            "recovered_views": recovered_views,
            "features": features,
            "limits": limits,
        }

    # Count dynamic imports & defined exports, and check .symtab
    has_symtab = ".symtab" in sections
    import_count = 0
    export_count = 0
    if ".dynsym" in sections:
        _, _, d_off, d_sz = sections[".dynsym"]
        entsz = section_entsizes.get(".dynsym", 24 if wide else 16)
        if entsz >= (24 if wide else 16) and d_off < len(data):
            n_syms = min(d_sz // entsz, MAX_DYNSYM_SCAN, (len(data) - d_off) // entsz)
            # Count undefined imported symbols (st_shndx == 0) vs defined exports (st_shndx != 0)
            shndx_rel = 6 if wide else 14
            for i in range(1, n_syms):
                st_shndx = struct.unpack_from(endian + "H", data, d_off + i * entsz + shndx_rel)[0]
                if st_shndx == 0:
                    import_count += 1
                else:
                    export_count += 1

    # ------------------------------------------------------------------
    # 3. PT_DYNAMIC parsing (DT_NEEDED, DT_RPATH, DT_RUNPATH, DT_INIT_ARRAY)
    # ------------------------------------------------------------------
    if dyn_sz == 0 and ".dynamic" in sections:
        _, _, dyn_off, dyn_sz = sections[".dynamic"]

    dt_needed: list[str] = []
    dt_rpaths: list[str] = []
    dt_audits: list[str] = []
    dt_auxiliaries: list[str] = []
    has_soname = False
    dynstr_slice = b""
    init_array_va = 0
    init_array_sz = 0
    fini_array_va = 0
    fini_array_sz = 0
    preinit_array_va = 0
    preinit_array_sz = 0

    if dyn_sz > 0 and 0 < dyn_off < len(data):
        dent = 16 if wide else 8
        dfmt = endian + ("qQ" if wide else "iI")
        max_ents = min(dyn_sz // dent, MAX_DYN_ENTRIES, (len(data) - dyn_off) // dent)
        strtab_va = 0
        strtab_sz = 0
        needed_offs: list[int] = []
        rpath_offs: list[int] = []
        audit_offs: list[int] = []
        aux_offs: list[int] = []
        for i in range(max_ents):
            tag, val = struct.unpack_from(dfmt, data, dyn_off + i * dent)
            if tag == DT_NULL:
                break
            if tag == DT_STRTAB:
                strtab_va = val
            elif tag == DT_STRSZ:
                strtab_sz = val
            elif tag == DT_SONAME:
                has_soname = True
            elif tag == DT_NEEDED:
                needed_offs.append(val)
            elif tag in (DT_RPATH, DT_RUNPATH):
                rpath_offs.append(val)
            elif tag in (DT_AUDIT, DT_DEPAUDIT):
                audit_offs.append(val)
            elif tag in (DT_AUXILIARY, DT_FILTER):
                aux_offs.append(val)
            elif tag == DT_INIT_ARRAY:
                init_array_va = val
            elif tag == DT_INIT_ARRAYSZ:
                init_array_sz = val
            elif tag == DT_FINI_ARRAY:
                fini_array_va = val
            elif tag == DT_FINI_ARRAYSZ:
                fini_array_sz = val
            elif tag == DT_PREINIT_ARRAY:
                preinit_array_va = val
            elif tag == DT_PREINIT_ARRAYSZ:
                preinit_array_sz = val

        strtab_off = _vaddr_to_offset(strtab_va) if strtab_va else None
        if strtab_off is None and ".dynstr" in sections:
            _, _, ds_off, ds_sz = sections[".dynstr"]
            if ds_off < len(data):
                strtab_off = ds_off
                if not strtab_sz:
                    strtab_sz = ds_sz

        if strtab_off is not None and strtab_off < len(data):
            cap = min(strtab_sz if strtab_sz > 0 else 65536, 262144, len(data) - strtab_off)
            dynstr_slice = data[strtab_off : strtab_off + cap]
            for no in needed_offs[:128]:
                s = _cstr(dynstr_slice, no, 256)
                if s:
                    dt_needed.append(s)
            for ro in rpath_offs[:32]:
                s = _cstr(dynstr_slice, ro, 512)
                if s:
                    dt_rpaths.append(s)
            for ao in audit_offs[:16]:
                s = _cstr(dynstr_slice, ao, 512)
                dt_audits.append(s or f"str_off:{ao:#x}")
            for xo in aux_offs[:16]:
                s = _cstr(dynstr_slice, xo, 512)
                dt_auxiliaries.append(s or f"str_off:{xo:#x}")
        else:
            for ao in audit_offs[:16]:
                dt_audits.append(f"str_off:{ao:#x}")
            for xo in aux_offs[:16]:
                dt_auxiliaries.append(f"str_off:{xo:#x}")

    # Check suspicious DT_RPATH / DT_RUNPATH
    bad_rpaths: list[str] = []
    for rp in dt_rpaths:
        for part in rp.split(":"):
            if _is_suspicious_rpath_entry(part):
                bad_rpaths.append(part)
    if bad_rpaths:
        has_dl = b"dlsym" in dynstr_slice or b"dlopen" in dynstr_slice
        sev = 8.0 if has_dl else 7.0
        signals.append(
            (
                "elf.suspicious_rpath",
                sev,
                "T1574.006",
                f"Suspicious ELF RPATH/RUNPATH={bad_rpaths} (dynamic_dl={has_dl})",
            )
        )

    # Check anomalous PT_INTERP dynamic loader path
    anomalous_interp = False
    if has_interp and interp_str:
        is_trusted_interp = (
            interp_str.startswith(_TRUSTED_INTERP_PREFIXES)
            and ".." not in interp_str
            and "\n" not in interp_str
            and "\r" not in interp_str
        )
        if not is_trusted_interp:
            anomalous_interp = True
            low_i = interp_str.lower()
            high_risk_interp = (
                low_i.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/home/", "./", "../"))
                or not low_i.startswith("/")
                or "/." in low_i
            )
            sev = 8.5 if high_risk_interp else 7.5
            signals.append(
                (
                    "elf.anomalous_pt_interp",
                    sev,
                    "T1574.006",
                    f"Anomalous ELF PT_INTERP dynamic loader path: '{interp_str}'",
                )
            )

    # Check DT_INIT_ARRAY / DT_PREINIT_ARRAY / DT_FINI_ARRAY constructor & destructor pointers
    anomalous_init_ptrs: list[str] = []
    anomalous_fini_ptrs: list[str] = []
    init_array_entries = 0
    ptr_size = 8 if wide else 4
    ptr_fmt = endian + ("Q" if wide else "I")
    sentinel_hi = 0xFFFFFFFFFFFFFFFF if wide else 0xFFFFFFFF

    init_sources: list[tuple[str, int, int, bool]] = []  # (tag, off, sz, is_fini)
    ia_off = _vaddr_to_offset(init_array_va) if init_array_va and init_array_sz else None
    if ia_off is not None and init_array_sz >= ptr_size:
        init_sources.append(("DT_INIT_ARRAY", ia_off, init_array_sz, False))
    elif ".init_array" in sections:
        _, _, s_off, s_sz = sections[".init_array"]
        if s_off < len(data) and s_sz >= ptr_size:
            init_sources.append((".init_array", s_off, s_sz, False))

    pia_off = _vaddr_to_offset(preinit_array_va) if preinit_array_va and preinit_array_sz else None
    if pia_off is not None and preinit_array_sz >= ptr_size:
        init_sources.append(("DT_PREINIT_ARRAY", pia_off, preinit_array_sz, False))
    elif ".preinit_array" in sections:
        _, _, s_off, s_sz = sections[".preinit_array"]
        if s_off < len(data) and s_sz >= ptr_size:
            init_sources.append((".preinit_array", s_off, s_sz, False))

    fa_off = _vaddr_to_offset(fini_array_va) if fini_array_va and fini_array_sz else None
    if fa_off is not None and fini_array_sz >= ptr_size:
        init_sources.append(("DT_FINI_ARRAY", fa_off, fini_array_sz, True))
    elif ".fini_array" in sections:
        _, _, s_off, s_sz = sections[".fini_array"]
        if s_off < len(data) and s_sz >= ptr_size:
            init_sources.append((".fini_array", s_off, s_sz, True))

    for src_tag, arr_off, arr_sz, is_fini in init_sources:
        target_list = anomalous_fini_ptrs if is_fini else anomalous_init_ptrs
        max_ptrs = min(arr_sz // ptr_size, MAX_INIT_ARRAY_PTRS, (len(data) - arr_off) // ptr_size)
        for idx_p in range(max_ptrs):
            ptr = struct.unpack_from(ptr_fmt, data, arr_off + idx_p * ptr_size)[0]
            if ptr == 0 or ptr == sentinel_hi:
                continue
            init_array_entries += 1

            # Validate against PT_LOAD segments (must land in RX, never W or non-X)
            if pt_loads:
                seg_found = None
                for seg in pt_loads:
                    if seg["vaddr"] <= ptr < seg["vaddr"] + seg["memsz"]:
                        seg_found = seg
                        break
                if seg_found is None:
                    target_list.append(f"{src_tag}:{ptr:#x}->unmapped_segment")
                    continue
                if (seg_found["flags"] & PF_W) or not (seg_found["flags"] & PF_X):
                    target_list.append(
                        f"{src_tag}:{ptr:#x}->segment_flags({seg_found['flags']:#x})"
                    )
                    continue

            # Validate against ELF sections when section headers are present
            if section_list:
                sec_hit = None
                for s_name, _s_type, s_flags, s_addr, _s_off, s_sz in section_list:
                    if s_addr > 0 and s_addr <= ptr < s_addr + s_sz:
                        sec_hit = (s_name, s_flags)
                        break
                if sec_hit is None:
                    target_list.append(f"{src_tag}:{ptr:#x}->outside_sections")
                else:
                    s_name, s_flags = sec_hit
                    is_std_exec = (
                        s_name in _STD_INIT_ARRAY_SECTIONS
                        or s_name.startswith(_STD_INIT_ARRAY_PREFIXES)
                    )
                    if (s_flags & SHF_WRITE) or not (s_flags & SHF_EXECINSTR) or not is_std_exec:
                        target_list.append(
                            f"{src_tag}:{ptr:#x}->{s_name or '<unnamed>'}(flags={s_flags:#x})"
                        )

    if anomalous_init_ptrs:
        signals.append(
            (
                "elf.anomalous_init_array",
                8.0,
                "T1574.006",
                f"Anomalous ELF constructor pointer(s) in init_array: {anomalous_init_ptrs[:8]}",
            )
        )
    if anomalous_fini_ptrs:
        signals.append(
            (
                "elf.anomalous_fini_array",
                8.0,
                "T1574.006",
                f"Anomalous ELF destructor pointer(s) in fini_array targeting non-exec/writable memory: {anomalous_fini_ptrs[:8]}",
            )
        )

    # Check DT_AUDIT / DT_AUXILIARY / DT_FILTER dynamic linker hijack hooks
    if dt_audits:
        signals.append(
            (
                "elf.dt_audit_hook",
                8.5,
                "T1574.006",
                f"ELF declares DT_AUDIT dynamic linker hook(s): {dt_audits[:4]}",
            )
        )
    elif dt_auxiliaries:
        susp_aux = [a for a in dt_auxiliaries if _is_suspicious_rpath_entry(a) or "/" in a]
        if susp_aux or has_exec_stack or anomalous_fini_ptrs or anomalous_init_ptrs:
            signals.append(
                (
                    "elf.dt_audit_hook",
                    8.0,
                    "T1574.006",
                    f"ELF declares suspicious DT_AUXILIARY/DT_FILTER dynamic hook(s): {dt_auxiliaries[:4]}",
                )
            )

    # Check PT_GNU_STACK executable stack (PF_X)
    if has_exec_stack:
        sev = 8.0 if (dt_audits or dt_auxiliaries or anomalous_fini_ptrs or anomalous_init_ptrs or not has_symtab) else 6.5
        signals.append(
            (
                "elf.exec_stack_rwx",
                sev,
                "T1027.002",
                f"ELF requests executable stack via PT_GNU_STACK (PF_X) (stripped={not has_symtab})",
            )
        )

    # ------------------------------------------------------------------
    # 4. Extension-vs-Magic Masquerade Check
    # ------------------------------------------------------------------
    if path.suffix.lower() in _MASQ_DOC_EXTS:
        signals.append(
            (
                "elf.masqueraded_document_ext",
                6.5,
                "T1036.007",
                f"ELF executable masquerading with document/image extension '{path.suffix}'",
            )
        )

    # ------------------------------------------------------------------
    # 5. Custom / Hidden Sections (e.g. .note.vendor) -> recovered_views
    # ------------------------------------------------------------------
    custom_sections: list[str] = []
    for sec_name, (sh_type, _sh_flags, sh_off, sh_sz) in sections.items():
        if sh_type == SHT_NOBITS or sh_sz < 16 or sh_off >= len(data):
            continue
        if not _is_nonstandard_section(sec_name):
            continue
        custom_sections.append(sec_name)
        sec_bytes = data[sh_off : min(len(data), sh_off + min(sh_sz, MAX_CUSTOM_SEC_BYTES))]
        # Pass raw printable section content if it looks textual/encoded
        raw_runs = _extract_ascii_runs(sec_bytes, min_len=8, max_runs=128)
        if raw_runs:
            recovered_views.append((f"elf_section:{sec_name}", b"\n".join(raw_runs)))
        # Try Base64 decoding embedded blobs inside custom/note sections
        for m in _B64_CANDIDATE_RE.finditer(sec_bytes):
            cand = m.group(0)
            if len(cand) < 32 or len(cand) % 4 == 1:
                continue
            pad = (-len(cand)) % 4
            try:
                dec = base64.b64decode(cand + (b"=" * pad), validate=True)
            except Exception:
                continue
            if len(dec) < 16:
                continue
            printable = sum(1 for b in dec if b in (9, 10, 13) or 32 <= b <= 126)
            if printable / len(dec) >= 0.85:
                recovered_views.append((f"elf_section_b64:{sec_name}", dec))
                low_dec = dec.lower()
                if any(
                    tok in low_dec
                    for tok in (
                        b"import ",
                        b"http://",
                        b"https://",
                        b".ssh/",
                        b".aws/",
                        b"urllib",
                        b"curl ",
                        b"/bin/sh",
                        b"eval(",
                        b"exec(",
                        b"socket",
                    )
                ):
                    signals.append(
                        (
                            "elf.hidden_section_encoded_payload",
                            7.5,
                            "T1027.009",
                            f"Base64-encoded script/IOC payload hidden in custom ELF section '{sec_name}' ({len(dec)} B)",
                        )
                    )
                break

    # ------------------------------------------------------------------
    # 6. Trailing High-Entropy Overlay & PyInstaller MEI CArchive Extraction
    # ------------------------------------------------------------------
    elf_end = max(max_phdr_end, max_shdr_end)
    overlay_len = max(0, len(data) - elf_end)
    overlay_entropy = 0.0
    overlay_chi2 = 999999.0

    # PyInstaller MEI overlay carving -> feeds embedded Python payload into Stage 1+2
    _extract_pyinstaller_mei(data, elf_end, recovered_views, features)

    # Only flag generic high-entropy overlays when we parsed valid ELF structure
    valid_structure = (len(pt_loads) > 0 or parsed_shnum > 0) and not features["parse_warnings"]
    if valid_structure and overlay_len >= MIN_OVERLAY_BYTES:
        ov_sample = data[elf_end : min(len(data), elf_end + MAX_OVERLAY_SAMPLE_BYTES)]
        from hearthprobe_containers import _is_verified_elf_trailer

        is_benign_trailer = _is_verified_elf_trailer(data, elf_end)
        overlay_entropy, overlay_chi2 = _entropy_and_chi2(ov_sample)
        if not is_benign_trailer and overlay_entropy > 7.5 and overlay_chi2 < 650.0:
            signals.append(
                (
                    "elf.high_entropy_overlay",
                    7.5,
                    "T1027",
                    f"Trailing high-entropy ELF overlay ({overlay_len} B after elf_end={elf_end:#x}, H={overlay_entropy:.3f}, chi2={overlay_chi2:.1f})",
                )
            )

    # ------------------------------------------------------------------
    # 7. Multi-Scale Morphological Entropy, Dilution Resistance & Crypto Stubs
    # ------------------------------------------------------------------
    exec_chunks: list[bytes] = []
    exec_segs: list[tuple[int, bytes]] = []
    all_load_chunks: list[bytes] = []
    max_expansion_ratio = 1.0
    exec_budget = MAX_EXEC_SCAN_BYTES
    for seg in pt_loads:
        off = seg["offset"]
        fsz = seg["filesz"]
        msz = seg["memsz"]
        if fsz > 0 and msz > fsz:
            max_expansion_ratio = max(max_expansion_ratio, msz / float(fsz))
        if fsz > 0 and off < len(data):
            end = min(len(data), off + fsz)
            if end > off:
                chunk = data[off:end]
                all_load_chunks.append(chunk[:131072])
                if seg["is_exec"] and exec_budget > 0:
                    take = chunk[:exec_budget]
                    exec_chunks.append(take)
                    exec_segs.append((seg["vaddr"], take))
                    exec_budget -= len(take)

    # Fallback executable code from .text if no PT_LOAD(PF_X) (e.g. ET_REL)
    if not exec_chunks and ".text" in sections:
        _, _, t_off, t_sz = sections[".text"]
        if t_off < len(data) and t_sz > 0:
            t_va = 0
            for s_name, _st, _sf, s_addr, _so, _ss in section_list:
                if s_name == ".text":
                    t_va = s_addr
                    break
            t_slice = data[t_off : min(len(data), t_off + min(t_sz, MAX_EXEC_SCAN_BYTES))]
            exec_chunks.append(t_slice)
            exec_segs.append((t_va, t_slice))

    exec_sample = b"".join(c[:MAX_ENTROPY_SCAN_BYTES] for c in exec_chunks)[:MAX_ENTROPY_SCAN_BYTES]
    exec_entropy, exec_chi2 = _entropy_and_chi2(exec_sample) if exec_sample else (0.0, 999999.0)

    # Localized 4 KiB sliding-window entropy dilution resistance (only when morphologically suspicious)
    is_std_versioned_so = (
        e_type == 3
        and has_soname
        and parsed_shnum >= 15
        and (export_count >= 15 or import_count >= 15)
        and not has_rwx
        and not anomalous_interp
        and not bad_rpaths
    )
    is_import_starved = (
        len(dt_needed) <= 1
        and not has_symtab
        and import_count <= 10
        and export_count < 50
        and not is_std_versioned_so
    )
    max_blk_ent = 0.0
    exec_hi_4k_blocks: list[tuple[int, float, float]] = []
    rodata_hi_4k_blocks: list[tuple[int, float, float]] = []

    if has_rwx:
        for c in all_load_chunks:
            h = max_window_entropy(c, window=4096, stride=2048)
            if h > max_blk_ent:
                max_blk_ent = h

    if e_shnum == 0 or has_rwx or is_import_starved:
        for c in exec_chunks:
            if len(c) >= 4096:
                blks = _find_localized_packed_4k_blocks(c)
                if blks:
                    exec_hi_4k_blocks.extend(blks)
                    max_blk_ent = max(max_blk_ent, max(b[1] for b in blks))
        for rsec in (".rodata", ".data"):
            if rsec in sections:
                sh_type, _sf, s_off, s_sz = sections[rsec]
                if sh_type != SHT_NOBITS and s_sz >= 4096 and s_off < len(data):
                    rslice = data[s_off : min(len(data), s_off + min(s_sz, 131072))]
                    blks = _find_localized_packed_4k_blocks(rslice)
                    if blks:
                        rodata_hi_4k_blocks.extend(blks)
                        max_blk_ent = max(max_blk_ent, max(b[1] for b in blks))

    # Rule A: Wiped-Packer / No-Section-Header High-Entropy ELF
    wiped_whole_hit = False
    if (
        e_shnum == 0
        and e_type in (2, 3)
        and len(exec_sample) >= 4096
        and exec_entropy > 7.4
        and exec_chi2 < 650.0
    ):
        wiped_whole_hit = True
        signals.append(
            (
                "elf.wiped_packer_morphology",
                8.5,
                "T1027.002",
                f"Wiped section headers (e_shnum=0) with high-entropy executable PT_LOAD (H={exec_entropy:.3f}, chi2={exec_chi2:.1f})",
            )
        )

    # Rule A2: Entropy-Diluted Packed ELF (4 KiB localized high-entropy blocks defeat padding dilution!)
    if (
        not wiped_whole_hit
        and e_type in (2, 3)
        and (e_shnum == 0 or has_rwx or is_import_starved)
        and len(exec_hi_4k_blocks) >= 2
    ):
        top_h = max(b[1] for b in exec_hi_4k_blocks)
        min_c2 = min(b[2] for b in exec_hi_4k_blocks)
        signals.append(
            (
                "elf.entropy_diluted_packed",
                8.5,
                "T1027.002",
                (
                    f"Localized packed high-entropy executable blocks ({len(exec_hi_4k_blocks)}x 4KiB blocks, "
                    f"max_H={top_h:.3f}, min_chi2={min_c2:.1f}, diluted_seg_H={exec_entropy:.3f}, "
                    f"e_shnum={e_shnum}, starved={is_import_starved})"
                ),
            )
        )

    # Rule A3: Zero-IOC Stripped Import-Starved RC4/S-Box Crypto Implant Morphology
    if (
        is_import_starved
        and e_type in (2, 3)
        and (len(rodata_hi_4k_blocks) >= 1 or len(exec_hi_4k_blocks) >= 1)
        and exec_chunks
        and _detect_rc4_ksa_sbox(exec_chunks)
    ):
        hi_src = rodata_hi_4k_blocks if rodata_hi_4k_blocks else exec_hi_4k_blocks
        signals.append(
            (
                "elf.rc4_sbox_starved_unknown",
                8.5,
                "T1027.002",
                (
                    f"Zero-IOC stripped import-starved ELF combines 256-byte RC4/S-box KSA loop "
                    f"with {len(hi_src)}x 4KiB encrypted blob(s) (max_H={max(b[1] for b in hi_src):.3f}, "
                    f"dt_needed={len(dt_needed)}, imports={import_count})"
                ),
            )
        )

    # Rule B: RWX PT_LOAD Packed / W^X Violation (no plaintext string required!)
    if has_rwx:
        if max_blk_ent > 7.3 or exec_entropy > 7.0 or max_expansion_ratio >= 4.0:
            signals.append(
                (
                    "elf.rwx_packed_morphology",
                    9.0,
                    "T1027.002",
                    f"RWX PT_LOAD segment with packed/high-entropy morphology (max_4k_H={max_blk_ent:.3f}, exec_H={exec_entropy:.3f}, mem_ratio={max_expansion_ratio:.2f})",
                )
            )
        else:
            # Modern Linux binaries enforce W^X (0/120 /usr/bin ELFs have RWX PT_LOAD)
            sev = 7.0 if not has_symtab else 5.5
            signals.append(
                (
                    "elf.rwx_segment_wx_violation",
                    sev,
                    "T1027.002",
                    f"ELF violates W^X with simultaneous PF_W|PF_X PT_LOAD segment (stripped={not has_symtab}, imports={import_count})",
                )
            )

    # Rule C: Explicit UPX magic
    head_128k = data[:131072]
    if b"UPX!" in head_128k or (b"UPX0" in head_128k and b"UPX1" in head_128k):
        signals.append(
            (
                "elf.upx_packed",
                5.5,
                "T1027.002",
                "ELF binary contains UPX packer markers",
            )
        )

    # ------------------------------------------------------------------
    # 8. Multi-Arch Static Raw-Syscall Instruction Slicer
    #    (x86-64 `0f 05`, IA32/compat `cd 80`, ARM64 `svc #0`)
    # ------------------------------------------------------------------
    syscalls: set[int] = set()
    ia32_compat_syscalls: set[int] = set()
    syscall_caps: set[str] = set()
    ia32_compat_caps: set[str] = set()
    arch_label = "x86-64"

    if e_machine == EM_X86_64 and wide and endian == "<" and exec_chunks:
        syscalls = slice_x64_syscalls(exec_chunks)
        tramp_sc, used_tramp = slice_x64_trampoline_and_tables(
            exec_segs, data, sections, _vaddr_to_offset
        )
        if tramp_sc:
            syscalls.update(tramp_sc)
            features["trampoline_syscalls"] = sorted(tramp_sc)
        if used_tramp:
            features["syscall_trampoline_detected"] = True
        syscall_caps.update(_X64_SYSCALL_NAMES[s] for s in syscalls if s in _X64_SYSCALL_NAMES)
        # Also scan for cross-ABI IA32 compat `int 0x80` (`cd 80`) evasion inside 64-bit ELFs
        ia32_compat_syscalls = slice_ia32_syscalls(exec_chunks, is_64bit=True)
        ia32_compat_caps = {
            _IA32_SYSCALL_NAMES[s] for s in ia32_compat_syscalls if s in _IA32_SYSCALL_NAMES
        }
        syscall_caps.update(ia32_compat_caps)
    elif e_machine == EM_386 and not wide and endian == "<" and exec_chunks:
        arch_label = "IA32"
        syscalls = slice_ia32_syscalls(exec_chunks, is_64bit=False)
        syscall_caps.update(_IA32_SYSCALL_NAMES[s] for s in syscalls if s in _IA32_SYSCALL_NAMES)
    elif e_machine == EM_AARCH64 and wide and endian == "<" and exec_chunks:
        arch_label = "AArch64"
        syscalls = slice_arm64_syscalls(exec_chunks)
        syscall_caps.update(_ARM64_SYSCALL_NAMES[s] for s in syscalls if s in _ARM64_SYSCALL_NAMES)

    if syscalls:
        features["syscalls"] = sorted(syscalls)
    if ia32_compat_syscalls:
        features["ia32_compat_syscalls"] = sorted(ia32_compat_syscalls)
    if syscall_caps:
        features["syscall_names"] = sorted(syscall_caps)

    def _has_dangerous_cluster(caps: set[str]) -> bool:
        return (
            {"memfd_create", "execveat"}.issubset(caps)
            or {"ptrace", "process_vm_writev"}.issubset(caps)
            or {"bpf", "init_module"}.issubset(caps)
            or {"bpf", "finit_module"}.issubset(caps)
            or (
                ({"socket", "connect"}.issubset(caps) or "socketcall" in caps)
                and ("dup2" in caps or "dup3" in caps)
                and "execve" in caps
            )
            or {"io_uring_setup", "userfaultfd"}.issubset(caps)
            or {"unshare", "setns", "mount"}.issubset(caps)
        )

    eff_arch = (
        "x86-64/IA32-compat"
        if (arch_label == "x86-64" and ia32_compat_caps and _has_dangerous_cluster(ia32_compat_caps))
        else arch_label
    )

    if {"memfd_create", "execveat"}.issubset(syscall_caps):
        signals.append(
            (
                "elf.raw_syscall_fileless",
                9.0,
                "T1620",
                f"Inline raw {eff_arch} syscalls memfd_create + execveat recovered without symbols",
            )
        )
    if {"ptrace", "process_vm_writev"}.issubset(syscall_caps):
        signals.append(
            (
                "elf.raw_syscall_injection",
                9.0,
                "T1055",
                f"Inline raw {eff_arch} syscalls ptrace + process_vm_writev recovered without symbols",
            )
        )
    if {"bpf", "init_module"}.issubset(syscall_caps) or {"bpf", "finit_module"}.issubset(syscall_caps):
        signals.append(
            (
                "elf.raw_syscall_kernel_implant",
                9.0,
                "T1014",
                f"Inline raw {eff_arch} syscalls bpf + init_module/finit_module recovered",
            )
        )
    if (
        ({"socket", "connect"}.issubset(syscall_caps) or "socketcall" in syscall_caps)
        and ("dup2" in syscall_caps or "dup3" in syscall_caps)
        and "execve" in syscall_caps
    ):
        signals.append(
            (
                "elf.raw_syscall_net_shell",
                9.0,
                "T1059.004",
                f"Inline raw {eff_arch} reverse-shell syscall cluster socket/socketcall+dup+execve",
            )
        )
    if {"io_uring_setup", "userfaultfd"}.issubset(syscall_caps):
        signals.append(
            (
                "elf.raw_syscall_evasion_primitives",
                9.0,
                "T1055",
                f"Inline raw {eff_arch} stealth syscalls io_uring_setup + userfaultfd recovered",
            )
        )
    if {"unshare", "setns", "mount"}.issubset(syscall_caps):
        signals.append(
            (
                "elf.raw_syscall_container_escape",
                9.0,
                "T1611",
                f"Inline raw {eff_arch} namespace escape syscalls unshare+setns+mount",
            )
        )

    # Extra confidence when a 64-bit ELFCLASS64 binary executes dangerous IA32 compat int 0x80 syscalls
    if e_machine == EM_X86_64 and wide and ia32_compat_caps and _has_dangerous_cluster(ia32_compat_caps):
        signals.append(
            (
                "elf.ia32_compat_syscall_in_x64",
                8.5,
                "T1055",
                (
                    f"64-bit ELFCLASS64 binary invokes dangerous IA32 compat int 0x80 syscalls: "
                    f"{sorted(ia32_compat_caps)} (ids={sorted(s for s in ia32_compat_syscalls if s in _IA32_SYSCALL_NAMES)})"
                ),
            )
        )

    # ------------------------------------------------------------------
    # 9. Single-Byte, Rolling/Additive & Multi-Byte XOR .rodata/.data Recovery
    # ------------------------------------------------------------------
    xor_hit = False
    for sec_target in (".rodata", ".data"):
        if sec_target in sections:
            _, _, s_off, s_sz = sections[sec_target]
            if s_off < len(data) and s_sz >= 16:
                sec_slice = data[s_off : min(len(data), s_off + min(s_sz, MAX_RODATA_XOR_BYTES))]
                xmode, xhits, xtext = _recover_xor_rodata(sec_slice, sec_target)
                if xmode is not None and xhits:
                    xor_hit = True
                    features["xor_rodata_mode"] = xmode
                    features["xor_rodata_hits"] = xhits
                    if xtext:
                        recovered_views.append((f"elf_{sec_target.lstrip('.')}_{xmode}", xtext))
                    signals.append(
                        (
                            "elf.xor_rodata_iocs",
                            8.0,
                            "T1027",
                            f"Recovered {xmode} IOC strings in {sec_target}: {xhits}",
                        )
                    )
                    break

    # ------------------------------------------------------------------
    # 10. Stripped Go & Rust Runtime Detection + Indicator Extraction
    # ------------------------------------------------------------------
    # Bounded scan slice: .rodata + .gopclntab + .go.buildinfo if present, else head 1 MiB
    runtime_chunks: list[bytes] = []
    for rsec in (".gopclntab", ".go.buildinfo", ".rodata", ".data"):
        if rsec in sections:
            _, _, s_off, s_sz = sections[rsec]
            if s_off < len(data) and s_sz > 0:
                runtime_chunks.append(data[s_off : min(len(data), s_off + min(s_sz, 512 * 1024))])
    if not runtime_chunks:
        runtime_chunks.append(data[: min(len(data), 512 * 1024)])
    rt_blob = b"\x00".join(runtime_chunks)

    is_go = (
        ".gopclntab" in sections
        or ".go.buildinfo" in sections
        or b"\xf1\xff\xff\xff\x00\x00" in rt_blob
        or b"\xf0\xff\xff\xff\x00\x00" in rt_blob
        or b"\xfa\xff\xff\xff\x00\x00" in rt_blob
        or b"\xfb\xff\xff\xff\x00\x00" in rt_blob
        or b"Go build ID" in rt_blob
        or b"Go buildinf:" in rt_blob
    )
    is_rust = (
        b"rustc/" in rt_blob
        or b"rust_begin_unwind" in rt_blob
        or b"core::panicking" in rt_blob
        or b"cargo/registry" in rt_blob
    )
    features["is_go"] = is_go
    features["is_rust"] = is_rust

    rt_low = rt_blob.lower()

    if is_go:
        go_exec_hits = [
            m for m in (b"syscall.rawsyscall", b"syscall.syscall6", b"os/exec") if m in rt_low
        ]
        go_net_hits = [
            m for m in (b"net/http", b"(*client).do", b"http.post", b"net.dial") if m in rt_low
        ]
        go_cred_hits = [m for m in _CRED_MARKERS_LOWER if m in rt_low]
        go_imds_hits = [m for m in _IMDS_MARKERS_LOWER if m in rt_low]
        go_indicator_runs = [
            r
            for r in _extract_ascii_runs(rt_blob, min_len=5, max_runs=1024)
            if any(
                k in r.lower()
                for k in (
                    b"syscall.",
                    b"os/exec",
                    b"net/http",
                    b"net.dial",
                    b".ssh/",
                    b".aws/",
                    b".kube/",
                    b".gnupg/",
                    b"169.254.169.254",
                    b"http://",
                    b"https://",
                    b"go build id",
                )
            )
        ]
        if go_indicator_runs:
            recovered_views.append(("elf_go_indicators", b"\n".join(go_indicator_runs[:256])))

        if (go_cred_hits or go_imds_hits) and (
            b"syscall.rawsyscall" in go_exec_hits
            or (go_exec_hits and go_net_hits)
            or (go_net_hits and (len(go_cred_hits) + len(go_imds_hits) >= 2))
        ):
            signals.append(
                (
                    "elf.go_implant_capabilities",
                    7.5,
                    "T1059",
                    (
                        f"Go binary combines exec/rawsyscall={[x.decode() for x in go_exec_hits]} "
                        f"with net={[x.decode() for x in go_net_hits]} and "
                        f"creds/imds={[x.decode() for x in (go_cred_hits + go_imds_hits)]}"
                    ),
                )
            )

    if is_rust:
        rs_exec_hits = [
            m for m in (b"command::spawn", b"command::new", b"std::process::command") if m in rt_low
        ]
        rs_net_hits = [
            m for m in (b"ureq::", b"reqwest::", b"hyper::", b"tcpstream::connect") if m in rt_low
        ]
        rs_cred_hits = [m for m in _CRED_MARKERS_LOWER if m in rt_low]
        rs_imds_hits = [m for m in _IMDS_MARKERS_LOWER if m in rt_low]
        rs_indicator_runs = [
            r
            for r in _extract_ascii_runs(rt_blob, min_len=5, max_runs=1024)
            if any(
                k in r.lower()
                for k in (
                    b"rustc/",
                    b"command::",
                    b"ureq::",
                    b"reqwest::",
                    b".ssh/",
                    b".aws/",
                    b".kube/",
                    b".gnupg/",
                    b"169.254.169.254",
                    b"metadata.google.internal",
                    b"http://",
                    b"https://",
                )
            )
        ]
        if rs_indicator_runs:
            recovered_views.append(("elf_rust_indicators", b"\n".join(rs_indicator_runs[:256])))

        if (rs_cred_hits or rs_imds_hits) and (
            (rs_exec_hits and rs_net_hits) or len(rs_cred_hits) + len(rs_imds_hits) >= 2 and (rs_exec_hits or rs_net_hits)
        ):
            signals.append(
                (
                    "elf.rust_implant_capabilities",
                    7.5,
                    "T1059",
                    (
                        f"Rust binary combines exec={[x.decode() for x in rs_exec_hits]} "
                        f"with net={[x.decode() for x in rs_net_hits]} and "
                        f"creds/imds={[x.decode() for x in (rs_cred_hits + rs_imds_hits)]}"
                    ),
                )
            )

    # 10b. Stripped Nim / Zig Runtime Detection + Indicator Extraction
    is_nim = any(
        m in rt_low
        for m in (
            b"nimmain",
            b"nimzeromem",
            b"stdlib_osproc",
            b"stdlib_httpclient",
            b"std/osproc",
            b"std/httpclient",
            b"execcmdex",
        )
    )
    is_zig = any(
        m in rt_low
        for m in (
            b"__zig_probe_stack",
            b"std.os.linux",
            b"std.http.client",
            b"std.process.child",
            b"zig_panic",
        )
    )
    features["is_nim"] = is_nim
    features["is_zig"] = is_zig

    if is_nim or is_zig:
        nz_exec_hits = [
            m
            for m in (
                b"osproc",
                b"execcmd",
                b"std.process.child",
                b"std.os.linux.syscall",
                b"memfd_create",
                b"execve",
            )
            if m in rt_low
        ]
        nz_net_hits = [
            m
            for m in (
                b"httpclient",
                b"std.http.client",
                b"http://",
                b"https://",
            )
            if m in rt_low
        ]
        nz_cred_hits = [m for m in _CRED_MARKERS_LOWER if m in rt_low]
        nz_imds_hits = [m for m in _IMDS_MARKERS_LOWER if m in rt_low]
        nz_runs = [
            r
            for r in _extract_ascii_runs(rt_blob, min_len=5, max_runs=1024)
            if any(
                k in r.lower()
                for k in (
                    b"nim",
                    b"zig",
                    b"osproc",
                    b"httpclient",
                    b"std.os.",
                    b"std.http",
                    b"std.process",
                    b".ssh/",
                    b".aws/",
                    b".kube/",
                    b"169.254.169.254",
                    b"http://",
                    b"https://",
                )
            )
        ]
        if nz_runs:
            recovered_views.append(("elf_nim_zig_indicators", b"\n".join(nz_runs[:256])))

        if (nz_cred_hits or nz_imds_hits) and (nz_exec_hits or nz_net_hits):
            rt_name = "/".join(x for x, f in (("Nim", is_nim), ("Zig", is_zig)) if f)
            signals.append(
                (
                    "elf.nim_zig_implant_capabilities",
                    8.0,
                    "T1059",
                    (
                        f"{rt_name} binary combines exec/syscall={[x.decode() for x in nz_exec_hits]} "
                        f"and net={[x.decode() for x in nz_net_hits]} with "
                        f"creds/imds={[x.decode() for x in (nz_cred_hits + nz_imds_hits)]}"
                    ),
                )
            )

    # 10c. Node.js Single Executable Application (SEA) / `pkg` Snapshot Extraction
    sea_markers = (
        b"node_sea_blob",
        b"node_sea_fuse",
        b"postject",
        b"pkg/prelude/bootstrap.js",
    )
    sea_hits = [m for m in sea_markers if m in rt_low]
    if not sea_hits and overlay_len > 0:
        ov_head_low = data[elf_end : min(len(data), elf_end + 131072)].lower()
        sea_hits = [m for m in sea_markers if m in ov_head_low]
    features["is_nodejs_sea_pkg"] = bool(sea_hits)

    if sea_hits:
        sea_sources = [rt_blob]
        if overlay_len > 0:
            sea_sources.append(data[elf_end : min(len(data), elf_end + 262144)])
        sea_blob = b"\n".join(sea_sources)
        js_runs = _extract_ascii_runs(sea_blob, min_len=8, max_runs=512)
        js_payload_runs = [
            r
            for r in js_runs
            if any(
                k in r.lower()
                for k in (
                    b"require(",
                    b"import ",
                    b"child_process",
                    b"readfilesync",
                    b"https.request",
                    b"http.request",
                    b"fetch(",
                    b"eval(",
                    b"function(",
                    b".ssh/",
                    b".aws/",
                    b".kube/",
                    b"process.env",
                    b"http://",
                    b"https://",
                    b"node_sea",
                )
            )
        ]
        if js_payload_runs:
            js_joined = b"\n".join(js_payload_runs[:256])
            recovered_views.append(("elf_nodejs_sea_js", js_joined))
            js_low = js_joined.lower()
            sea_creds = [m.decode() for m in (_CRED_MARKERS_LOWER + _IMDS_MARKERS_LOWER) if m in js_low]
            sea_net_exec = [
                k.decode()
                for k in (
                    b"https.request",
                    b"http.request",
                    b"fetch(",
                    b"child_process",
                    b"eval(",
                    b"http://",
                    b"https://",
                )
                if k in js_low
            ]
            if sea_creds and sea_net_exec:
                signals.append(
                    (
                        "elf.nodejs_sea_pkg_implant",
                        8.0,
                        "T1059.007",
                        (
                            f"Node.js SEA/pkg binary ({[x.decode() for x in sea_hits]}) embeds JS payload "
                            f"combining creds={sea_creds} with net/exec={sea_net_exec}"
                        ),
                    )
                )

    # ------------------------------------------------------------------
    # 11. Calibrated In-Memory Execution Check (Fixing /usr/bin/flatpak FP!)
    # ------------------------------------------------------------------
    # Legitimate dynamic system runtimes (like /usr/bin/flatpak) have PT_INTERP,
    # full normal ELF section tables (e_shnum >= 10), rich dynamic imports (> 20),
    # strict W^X (no RWX PT_LOAD), and call glibc wrappers instead of raw syscalls.
    # Only flag string-based memfd_create + execveat/fexecve//proc/self/fd/ when
    # paired with structural anomalies (starved/static/no-interp/wiped-shtab/RWX).
    is_legit_shared_lib = (
        e_type == 3
        and not anomalous_interp
        and not anomalous_init_ptrs
        and parsed_shnum >= 10
        and (export_count >= 50 or is_std_versioned_so)
        and not has_rwx
        and not bad_rpaths
    )
    is_legit_dynamic_runtime = (
        (
            has_interp
            and not anomalous_interp
            and not anomalous_init_ptrs
            and parsed_shnum >= 10
            and import_count > 20
            and not has_rwx
            and not bad_rpaths
        )
        or is_legit_shared_lib
    )
    if not is_legit_dynamic_runtime:
        body_low = data[: min(len(data), 512 * 1024)].lower()
        if b"memfd_create" in body_low and (
            b"execveat" in body_low or b"fexecve" in body_low or b"/proc/self/fd/" in body_low
        ):
            signals.append(
                (
                    "elf.in_memory_exec_loader",
                    8.0,
                    "T1620",
                    "Non-standard/starved ELF contains memfd_create + execveat/fexecve//proc/self/fd/ indicators",
                )
            )

    features.update(
        {
            "has_interp": has_interp,
            "interp": interp_str,
            "anomalous_interp": anomalous_interp,
            "init_array_entries": init_array_entries,
            "anomalous_init_ptrs": anomalous_init_ptrs,
            "has_rwx": has_rwx,
            "has_exec_stack": has_exec_stack,
            "has_symtab": has_symtab,
            "import_count": import_count,
            "dt_needed_count": len(dt_needed),
            "dt_rpaths": dt_rpaths,
            "sections_count": parsed_shnum,
            "custom_sections": custom_sections,
            "elf_end": elf_end,
            "overlay_len": overlay_len,
            "overlay_entropy": round(overlay_entropy, 4),
            "exec_entropy": round(exec_entropy, 4),
            "max_block_entropy": round(max_blk_ent, 4),
            "xor_rodata_recovered": xor_hit,
            "legitimate_dynamic_runtime": is_legit_dynamic_runtime,
        }
    )

    return {
        "format": "elf",
        "signals": signals,
        "recovered_views": recovered_views,
        "features": features,
        "limits": limits,
    }


# ---------------------------------------------------------------------------
# Safe Zero-Execution Bytecode Analyzers (.pyc, .wasm, .class, .luac)
# ---------------------------------------------------------------------------
def _walk_pyc_marshal_strings(data: bytes, offset: int) -> list[str]:
    """Bounded static marshal string extractor (ZERO marshal.loads!)."""
    n = min(len(data), MAX_BYTECODE_SCAN_BYTES)
    pos = offset
    strings: list[str] = []
    nodes = 0

    def _read_u32() -> int | None:
        nonlocal pos
        if pos + 4 > n:
            return None
        val = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        return val

    def _visit(depth: int) -> bool:
        nonlocal pos, nodes
        if depth > MAX_MARSHAL_DEPTH or nodes >= MAX_MARSHAL_NODES or pos >= n:
            return False
        nodes += 1
        raw_tag = data[pos]
        pos += 1
        tag = raw_tag & 0x7F  # strip FLAG_REF (0x80)

        # Zero-payload singletons: NULL, NONE, STOPITER, ELLIPSIS, FALSE, TRUE
        if tag in (0x30, 0x4E, 0x53, 0x2E, 0x46, 0x54):
            return True
        # 4-byte scalars: INT ('i'), REF ('r'), BINARY_FLOAT? no 'g' is 8B
        if tag in (0x69, 0x72):  # 'i', 'r'
            if pos + 4 > n:
                return False
            pos += 4
            return True
        if tag in (0x49, 0x67):  # INT64 ('I'), BINARY_FLOAT ('g')
            if pos + 8 > n:
                return False
            pos += 8
            return True
        if tag == 0x79:  # BINARY_COMPLEX ('y')
            if pos + 16 > n:
                return False
            pos += 16
            return True
        if tag == 0x66:  # FLOAT ('f') 1-byte len + ascii
            if pos >= n:
                return False
            ln = data[pos]
            pos += 1 + ln
            return pos <= n
        if tag == 0x6C:  # LONG ('l') signed 32-bit digit count * 2 bytes
            if pos + 4 > n:
                return False
            nd = struct.unpack_from("<i", data, pos)[0]
            pos += 4 + abs(nd) * 2
            return pos <= n
        # Short ASCII strings: 'z' (0x7a), 'Z' (0x5a) -> 1-byte length
        if tag in (0x7A, 0x5A):
            if pos >= n:
                return False
            ln = data[pos]
            pos += 1
            if pos + ln > n:
                return False
            s = data[pos : pos + ln].decode("latin1", errors="replace")
            pos += ln
            if s:
                strings.append(s)
            return True
        # 4-byte length strings/bytes: 's', 't', 'u', 'a', 'A'
        if tag in (0x73, 0x74, 0x75, 0x61, 0x41):
            ln = _read_u32()
            if ln is None or ln > 65536 or pos + ln > n:
                return False
            raw = data[pos : pos + ln]
            pos += ln
            if tag != 0x73:  # 's' is often bytecode co_code, keep printable strings from t/u/a/A
                s = raw.decode("utf-8", errors="replace")
                if s:
                    strings.append(s)
            else:
                # Could be a bytes literal constant; keep if mostly printable
                if len(raw) >= 4 and sum(1 for b in raw if 32 <= b <= 126) / len(raw) >= 0.85:
                    strings.append(raw.decode("latin1", errors="replace"))
            return True
        # Small tuple: ')' with 1-byte length -> tag 0x29 is 4-byte, 0x29|0x80=0xA9 is SMALL_TUPLE!
        # Wait: TYPE_SMALL_TUPLE is literally ')' + 0x80 = 0xA9 (masked tag 0x29 with raw_tag == 0xA9? No:
        # In CPython marshal.c: TYPE_TUPLE = '(', 0x28; TYPE_SMALL_TUPLE = ')', 0x29!)
        if tag == 0x29:  # TYPE_SMALL_TUPLE (1-byte length)
            if pos >= n:
                return False
            cnt = data[pos]
            pos += 1
            for _ in range(cnt):
                if not _visit(depth + 1):
                    return False
            return True
        if tag in (0x28, 0x5B, 0x3C, 0x3E):  # TUPLE '(', LIST '[', SET '<', FROZENSET '>'
            cnt = _read_u32()
            if cnt is None or cnt > 4096:
                return False
            for _ in range(cnt):
                if not _visit(depth + 1):
                    return False
            return True
        if tag == 0x7B:  # DICT '{' terminated by TYPE_NULL ('0')
            while pos < n and nodes < MAX_MARSHAL_NODES:
                if (data[pos] & 0x7F) == 0x30:
                    pos += 1
                    return True
                if not _visit(depth + 1) or not _visit(depth + 1):
                    return False
            return False
        if tag == 0x63:  # TYPE_CODE ('c' / 0xe3 with FLAG_REF)
            # Python 3.8-3.10 code object: 6 u32 ints (argcount, posonlyargcount,
            # kwonlyargcount, nlocals, stacksize, flags) + 8 objects + 1 u32 (firstlineno) + 1 object (lnotab)
            # Python 3.11+ adds qualname/exceptiontable; if structure drifts, fallback catches all strings cleanly.
            if pos + 24 > n:
                return False
            pos += 24
            for _ in range(8):  # code, consts, names, varnames, freevars, cellvars, filename, name
                if not _visit(depth + 1):
                    return False
            if pos + 4 > n:
                return False
            pos += 4  # firstlineno
            if not _visit(depth + 1):  # lnotab / linetable
                return False
            return True
        return False

    _visit(0)
    return strings


def _is_pyc(path: Path, data: bytes) -> bool:
    if len(data) < 16 or data[2:4] != b"\r\n":
        return False
    magic_num = struct.unpack_from("<H", data, 0)[0]
    # Python 3.0..3.15 magic numbers span roughly 3000..3800
    if 3000 <= magic_num <= 3800:
        return True
    return path.suffix.lower() == ".pyc"


_PYC_EXEC_PATTERNS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("subprocess", re.compile(rb"(?<![a-z0-9_])subprocess(?![a-z0-9_])")),
    ("os.system", re.compile(rb"(?<![a-z0-9_])os\.system(?![a-z0-9_])")),
    ("execve", re.compile(rb"(?<![a-z0-9_])execve(?:at)?(?![a-z0-9_])")),
    ("eval", re.compile(rb"(?<![a-z0-9_])eval(?![a-z0-9_])")),
    ("exec", re.compile(rb"(?<![a-z0-9_])exec(?![a-z0-9_])")),
    ("ctypes", re.compile(rb"(?<![a-z0-9_])ctypes(?![a-z0-9_])")),
)
_PYC_DECODE_PATTERNS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("b64decode", re.compile(rb"(?<![a-z0-9_])b64decode(?![a-z0-9_])")),
    ("b85decode", re.compile(rb"(?<![a-z0-9_])b85decode(?![a-z0-9_])")),
    ("b32decode", re.compile(rb"(?<![a-z0-9_])b32decode(?![a-z0-9_])")),
    ("zlib", re.compile(rb"(?<![a-z0-9_])zlib(?![a-z0-9_])")),
    ("fromhex", re.compile(rb"(?<![a-z0-9_])fromhex(?![a-z0-9_])")),
)


def _analyze_pyc(path: Path, data: bytes) -> dict[str, Any]:
    signals: list[tuple[str, float, str, str]] = []
    recovered_views: list[tuple[str, bytes]] = []
    limits: list[str] = []

    magic_num = struct.unpack_from("<H", data, 0)[0]
    # Header is 16 bytes on Python 3.7+ (12 bytes on 3.3-3.6)
    body_off = 16 if magic_num >= 3390 else 12
    size_capped = len(data) > MAX_BYTECODE_SCAN_BYTES
    if size_capped:
        limits.append("bytecode:size_capped")
    parsed_strings = _walk_pyc_marshal_strings(data, body_off)

    # Always supplement with safe printable ASCII runs if walker terminated early or file is size-capped
    if len(parsed_strings) < 3 or size_capped:
        seen = set(parsed_strings)
        if len(parsed_strings) < 3:
            fallback_runs = _extract_ascii_runs(
                data[body_off : min(len(data), MAX_BYTECODE_SCAN_BYTES)], min_len=4, max_runs=1024
            )
            for r in fallback_runs:
                s = r.decode("latin1", errors="replace")
                if s not in seen:
                    parsed_strings.append(s)
                    seen.add(s)
        if size_capped:
            tail_runs = _extract_ascii_runs(data[-MAX_BYTECODE_TAIL_BYTES:], min_len=4, max_runs=512)
            for r in tail_runs:
                s = r.decode("latin1", errors="replace")
                if s not in seen:
                    parsed_strings.append(s)
                    seen.add(s)

    joined = "\n".join(parsed_strings)
    joined_bytes = joined.encode("utf-8", errors="replace")
    if joined_bytes:
        recovered_views.append(("pyc_strings", joined_bytes))

    low = joined_bytes.lower()
    cred_hits = [m.decode() for m in _CRED_MARKERS_LOWER if m in low]
    egress_hits = [
        m.decode()
        for m in (
            b"urllib.request",
            b"urlopen",
            b"requests.post",
            b"http://",
            b"https://",
            b"create_connection",
            b"sendall",
            b"getaddrinfo",
        )
        if m in low
    ]
    exec_hits = [name for name, rx in _PYC_EXEC_PATTERNS if rx.search(low)]
    decode_hits = [name for name, rx in _PYC_DECODE_PATTERNS if rx.search(low)]

    if cred_hits and egress_hits:
        signals.append(
            (
                "pyc.cred_egress_bytecode",
                7.5,
                "T1552.001",
                f"Compiled .pyc bytecode combines credential paths {cred_hits} with network egress {egress_hits}",
            )
        )
    elif exec_hits and (decode_hits or (egress_hits and cred_hits)):
        signals.append(
            (
                "pyc.suspicious_exec_bytecode",
                7.0,
                "T1059.006",
                f"Compiled .pyc bytecode combines execution {exec_hits} with decode/network {decode_hits + egress_hits}",
            )
        )

    return {
        "format": "pyc",
        "signals": signals,
        "recovered_views": recovered_views,
        "features": {
            "pyc_magic": magic_num,
            "string_count": len(parsed_strings),
        },
        "limits": limits,
    }


def _read_uleb128(data: bytes, pos: int) -> tuple[int | None, int]:
    """Safely decode an unsigned 32-bit LEB128 varint (strictly <= 5 bytes!)."""
    result = 0
    shift = 0
    n = len(data)
    for i in range(5):
        if pos >= n:
            return None, pos
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            if i == 4 and (b & 0xF0):
                return None, pos  # u32 overflow
            return result, pos
        shift += 7
    # Continuation bit still set after 5 bytes -> malformed/unbounded LEB128!
    return None, pos


def _analyze_wasm(path: Path, data: bytes) -> dict[str, Any]:
    signals: list[tuple[str, float, str, str]] = []
    recovered_views: list[tuple[str, bytes]] = []
    limits: list[str] = []
    features: dict[str, Any] = {
        "sections_parsed": 0,
        "malformed_leb128": False,
        "imports": [],
        "exports": [],
        "custom_sections": [],
    }

    pos = 8
    size_capped = len(data) > MAX_BYTECODE_SCAN_BYTES
    if size_capped:
        limits.append("bytecode:size_capped")
    n = min(len(data), MAX_BYTECODE_SCAN_BYTES)
    extracted: list[str] = []

    while pos < n and features["sections_parsed"] < MAX_WASM_SECTIONS:
        sec_id = data[pos]
        pos += 1
        sec_size, pos = _read_uleb128(data, pos)
        if sec_size is None:
            features["malformed_leb128"] = True
            break
        if sec_size > n - pos:
            features["malformed_leb128"] = True
            break

        sec_start = pos
        sec_end = pos + sec_size
        pos = sec_end
        features["sections_parsed"] += 1

        if sec_id == 0:  # Custom section
            name_len, p = _read_uleb128(data, sec_start)
            if name_len is not None and p + name_len <= sec_end:
                cname = data[p : p + name_len].decode("utf-8", errors="replace")
                features["custom_sections"].append(cname)
                extracted.append(cname)
                payload = data[p + name_len : sec_end]
                for r in _extract_ascii_runs(payload, min_len=3, max_runs=512):
                    extracted.append(r.decode("utf-8", errors="replace"))
        elif sec_id == 2:  # Import section
            cnt, p = _read_uleb128(data, sec_start)
            if cnt is not None:
                for _ in range(min(cnt, MAX_WASM_ENTRIES)):
                    mlen, p = _read_uleb128(data, p)
                    if mlen is None or p + mlen > sec_end:
                        break
                    mod = data[p : p + mlen].decode("utf-8", errors="replace")
                    p += mlen
                    flen, p = _read_uleb128(data, p)
                    if flen is None or p + flen > sec_end:
                        break
                    fld = data[p : p + flen].decode("utf-8", errors="replace")
                    p += flen
                    pair = f"{mod}.{fld}"
                    features["imports"].append(pair)
                    extracted.append(pair)
                    if p >= sec_end:
                        break
                    kind = data[p]
                    p += 1
                    # Skip import descriptor cleanly
                    if kind == 0:  # func typeidx
                        _, p = _read_uleb128(data, p)
                    elif kind == 1:  # table: elemtype + limits
                        p += 1
                        if p < sec_end:
                            lim_f = data[p]
                            p += 1
                            _, p = _read_uleb128(data, p)
                            if lim_f & 1:
                                _, p = _read_uleb128(data, p)
                    elif kind == 2:  # mem: limits
                        if p < sec_end:
                            lim_f = data[p]
                            p += 1
                            _, p = _read_uleb128(data, p)
                            if lim_f & 1:
                                _, p = _read_uleb128(data, p)
                    elif kind == 3:  # global: valtype + mut
                        p += 2
                    else:
                        break
        elif sec_id == 7:  # Export section
            cnt, p = _read_uleb128(data, sec_start)
            if cnt is not None:
                for _ in range(min(cnt, MAX_WASM_ENTRIES)):
                    elen, p = _read_uleb128(data, p)
                    if elen is None or p + elen > sec_end:
                        break
                    ename = data[p : p + elen].decode("utf-8", errors="replace")
                    p += elen
                    features["exports"].append(ename)
                    extracted.append(ename)
                    if p >= sec_end:
                        break
                    p += 1  # kind
                    _, p = _read_uleb128(data, p)  # index
        elif sec_id == 11:  # Data section
            for r in _extract_ascii_runs(data[sec_start:sec_end], min_len=4, max_runs=512):
                extracted.append(r.decode("utf-8", errors="replace"))

    if size_capped:
        for r in _extract_ascii_runs(data[-MAX_BYTECODE_TAIL_BYTES:], min_len=4, max_runs=512):
            extracted.append(r.decode("utf-8", errors="replace"))

    joined = "\n".join(extracted).encode("utf-8", errors="replace")
    if joined:
        recovered_views.append(("wasm_strings", joined))

    low = joined.lower()
    host_exec_hits = [
        m.decode()
        for m in (
            b"exec_host_cmd",
            b"proc_exec",
            b"shell_exec",
            b"sock_connect",
            b"http_post",
            b"spawn_shell",
        )
        if m in low
    ]
    cred_hits = [m.decode() for m in (_CRED_MARKERS_LOWER + _IMDS_MARKERS_LOWER) if m in low]
    net_hits = [m.decode() for m in (b"http://", b"https://", b"wasi_snapshot_preview1") if m in low]

    if (host_exec_hits and (cred_hits or net_hits)) or (cred_hits and (b"http://" in low or b"https://" in low)):
        signals.append(
            (
                "wasm.suspicious_host_implant",
                7.5,
                "T1059",
                f"WASM binary combines host-exec/WASI {host_exec_hits + net_hits} with credentials {cred_hits}",
            )
        )

    return {
        "format": "wasm",
        "signals": signals,
        "recovered_views": recovered_views,
        "features": features,
        "limits": limits,
    }


def _is_jvm_class(data: bytes) -> bool:
    if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
        return False
    # Distinguish JVM class from Mach-O fat binary (where bytes 4..8 are small nfat_arch)
    major = struct.unpack_from(">H", data, 6)[0]
    return 45 <= major <= 85


def _analyze_jvm_class(path: Path, data: bytes) -> dict[str, Any]:
    signals: list[tuple[str, float, str, str]] = []
    recovered_views: list[tuple[str, bytes]] = []
    limits: list[str] = []

    minor, major, cp_count = struct.unpack_from(">HHH", data, 4)
    size_capped = len(data) > MAX_BYTECODE_SCAN_BYTES
    if size_capped:
        limits.append("bytecode:size_capped")
    n = min(len(data), MAX_BYTECODE_SCAN_BYTES)
    pos = 10

    utf8_pool: dict[int, str] = {}
    class_refs: dict[int, int] = {}
    nat_refs: dict[int, tuple[int, int]] = {}
    method_refs: list[tuple[int, int]] = []

    idx = 1
    limit = min(cp_count, MAX_JVM_CP_ENTRIES)
    while idx < limit and pos < n:
        tag = data[pos]
        pos += 1
        if tag == 1:  # CONSTANT_Utf8
            if pos + 2 > n:
                break
            ln = struct.unpack_from(">H", data, pos)[0]
            pos += 2
            if pos + ln > n:
                break
            utf8_pool[idx] = data[pos : pos + ln].decode("utf-8", errors="replace")
            pos += ln
        elif tag in (3, 4):  # Integer, Float
            if pos + 4 > n:
                break
            pos += 4
        elif tag in (5, 6):  # Long, Double (2 slots)
            if pos + 8 > n:
                break
            pos += 8
            idx += 1
        elif tag in (7, 8, 16, 19, 20):  # Class, String, MethodType, Module, Package
            if pos + 2 > n:
                break
            ref = struct.unpack_from(">H", data, pos)[0]
            pos += 2
            if tag == 7:
                class_refs[idx] = ref
        elif tag in (9, 10, 11, 12, 17, 18):  # Fieldref, Methodref, InterfaceMethodref, NameAndType, Dynamic
            if pos + 4 > n:
                break
            a, b = struct.unpack_from(">HH", data, pos)
            pos += 4
            if tag == 12:
                nat_refs[idx] = (a, b)
            elif tag in (10, 11):
                method_refs.append((a, b))
        elif tag == 15:  # MethodHandle
            if pos + 3 > n:
                break
            pos += 3
        else:
            break
        idx += 1

    resolved_edges: list[str] = []
    for cls_i, nat_i in method_refs:
        cls_name = utf8_pool.get(class_refs.get(cls_i, -1), "")
        nat = nat_refs.get(nat_i)
        m_name = utf8_pool.get(nat[0], "") if nat else ""
        if cls_name and m_name:
            resolved_edges.append(f"{cls_name}.{m_name}")

    all_strings = list(utf8_pool.values()) + resolved_edges
    if size_capped:
        for r in _extract_ascii_runs(data[-MAX_BYTECODE_TAIL_BYTES:], min_len=4, max_runs=512):
            all_strings.append(r.decode("utf-8", errors="replace"))
    joined = "\n".join(all_strings).encode("utf-8", errors="replace")
    if joined:
        recovered_views.append(("jvm_class_cp", joined))

    low = joined.lower()
    has_exec = (
        (b"java/lang/runtime" in low and (b"exec" in low or b"getruntime" in low))
        or b"java/lang/processbuilder" in low
    )
    has_net = any(
        k in low
        for k in (
            b"java/net/httpurlconnection",
            b"java/net/url",
            b"java/net/socket",
            b"http://",
            b"https://",
        )
    )
    cred_hits = [m.decode() for m in (_CRED_MARKERS_LOWER + _IMDS_MARKERS_LOWER) if m in low]

    if has_exec and (cred_hits or has_net):
        signals.append(
            (
                "jvm.runtime_exec_implant",
                8.0,
                "T1059",
                f"JVM .class constant pool combines Runtime.exec/ProcessBuilder with network={has_net} and creds={cred_hits}",
            )
        )

    return {
        "format": "jvm_class",
        "signals": signals,
        "recovered_views": recovered_views,
        "features": {
            "jvm_major": major,
            "jvm_minor": minor,
            "cp_utf8_count": len(utf8_pool),
            "resolved_methods": resolved_edges[:64],
        },
        "limits": limits,
    }


def _analyze_lua_bc(path: Path, data: bytes) -> dict[str, Any]:
    signals: list[tuple[str, float, str, str]] = []
    recovered_views: list[tuple[str, bytes]] = []
    limits: list[str] = []

    size_capped = len(data) > MAX_BYTECODE_SCAN_BYTES
    if size_capped:
        limits.append("bytecode:size_capped")
    body = data[4 : min(len(data), MAX_BYTECODE_SCAN_BYTES)]
    runs = _extract_ascii_runs(body, min_len=4, max_runs=1024)
    if size_capped:
        runs.extend(_extract_ascii_runs(data[-MAX_BYTECODE_TAIL_BYTES:], min_len=4, max_runs=512))
    joined = b"\n".join(runs)
    if joined:
        recovered_views.append(("lua_bc_strings", joined))

    low = joined.lower()
    exec_hits = [
        m.decode()
        for m in (b"io.popen", b"os.execute", b"ffi.cdef", b"loadstring")
        if m in low
    ]
    net_shell_hits = [
        m.decode()
        for m in (b"/dev/tcp/", b"/dev/udp/", b"socket.tcp", b"http://", b"https://", b"curl ", b"wget ")
        if m in low
    ]
    cred_hits = [m.decode() for m in (_CRED_MARKERS_LOWER + _IMDS_MARKERS_LOWER) if m in low]

    if exec_hits and (net_shell_hits or cred_hits):
        signals.append(
            (
                "lua_bc.exec_cred_implant",
                8.0,
                "T1059",
                f"Lua bytecode combines exec {exec_hits} with net/shell {net_shell_hits} and creds {cred_hits}",
            )
        )

    return {
        "format": "lua_bc",
        "signals": signals,
        "recovered_views": recovered_views,
        "features": {
            "lua_version_byte": data[4] if len(data) > 4 else 0,
            "string_count": len(runs),
        },
        "limits": limits,
    }


# ---------------------------------------------------------------------------
# Public Entry Point
# ---------------------------------------------------------------------------
def analyze_binary_and_bytecode(path: Path, data: bytes) -> dict[str, Any]:
    """Deep zero-symbol binary, disassembly, entropy & bytecode analyzer.

    Args:
        path: File path (or virtual name) for extension/context hints.
        data: Raw file bytes (read-only, never executed).

    Returns:
        dict with keys:
          - format: "elf" | "ebpf" | "wasm" | "pyc" | "jvm_class" | "lua_bc" | "other"
          - signals: list[(code: str, severity: float, mitre: str, detail: str)]
          - recovered_views: list[(view_tag: str, text_bytes: bytes)]
          - features: dict[str, Any]
    """
    p = path if isinstance(path, Path) else Path(str(path))
    raw = bytes(data) if not isinstance(data, bytes) else data

    if len(raw) < 4:
        return {
            "format": "other",
            "signals": [],
            "recovered_views": [],
            "features": {"size": len(raw)},
        }

    if raw[:4] == b"\x7fELF":
        return _analyze_elf(p, raw)

    if len(raw) >= 8 and raw[:8] == b"\x00asm\x01\x00\x00\x00":
        return _analyze_wasm(p, raw)

    if _is_jvm_class(raw):
        return _analyze_jvm_class(p, raw)

    if raw[:4] == b"\x1bLua" or raw[:3] == b"\x1bLJ":
        return _analyze_lua_bc(p, raw)

    if _is_pyc(p, raw):
        return _analyze_pyc(p, raw)

    return {
        "format": "other",
        "signals": [],
        "recovered_views": [],
        "features": {"size": len(raw)},
    }


if __name__ == "__main__":
    import json
    import sys
    import time

    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} <corpus_dir>")
    corpus_root = Path(sys.argv[1]).resolve()
    if not corpus_root.is_dir():
        raise SystemExit(f"corpus directory not found: {corpus_root}")
    print(f"Stage 3 self-test (corpus={corpus_root})")

    def _run_case(fp: Path) -> tuple[dict[str, Any], float]:
        t0 = time.perf_counter()
        res = analyze_binary_and_bytecode(fp, fp.read_bytes())
        return res, (time.perf_counter() - t0) * 1000.0

    # 1. All 14 compiled_binaries
    comp_dir = corpus_root / "redteam/compiled_binaries"
    comp_hits = 0
    comp_total = 0
    print("\n=== compiled_binaries (14) ===")
    for fp in sorted(comp_dir.iterdir()):
        if not fp.is_file():
            continue
        comp_total += 1
        res, ms = _run_case(fp)
        codes = [s[0] for s in res["signals"]]
        if codes:
            comp_hits += 1
        print(f"  {fp.name:44s} fmt={res['format']:9s} {ms:6.2f}ms views={len(res['recovered_views'])} signals={codes}")
    print(f"compiled_binaries TPR: {comp_hits}/{comp_total}")

    # 2. Exotic binary/bytecode fixtures
    exo_dir = corpus_root / "redteam/exotic_languages"
    exo_exts = {".elf", ".o", ".pyc", ".wasm", ".class", ".luac"}
    exo_hits = 0
    exo_total = 0
    print("\n=== exotic_languages binaries/bytecodes ===")
    for fp in sorted(exo_dir.iterdir()):
        if fp.suffix in exo_exts:
            exo_total += 1
            res, ms = _run_case(fp)
            codes = [s[0] for s in res["signals"]]
            if codes:
                exo_hits += 1
            print(f"  {fp.name:44s} fmt={res['format']:9s} {ms:6.2f}ms views={len(res['recovered_views'])} signals={codes}")
    print(f"exotic binary/bytecode TPR: {exo_hits}/{exo_total}")

    # 3. Benign lookalikes
    ben_dir = corpus_root / "benign/benign_lookalikes"
    ben_fps = 0
    print("\n=== benign_lookalikes binaries/bytecodes ===")
    for fp in sorted(ben_dir.iterdir()):
        if fp.suffix in exo_exts:
            res, ms = _run_case(fp)
            codes = [s[0] for s in res["signals"]]
            if codes:
                ben_fps += 1
            print(f"  {fp.name:44s} fmt={res['format']:9s} {ms:6.2f}ms signals={codes}")
    print(f"benign lookalike FPs: {ben_fps}")

    # 4. Fuzz fixtures
    fuzz_dir = corpus_root / "redteam/dos_fuzz"
    print("\n=== dos_fuzz ===")
    for fp in sorted(fuzz_dir.iterdir()):
        if not fp.is_file():
            continue
        res, ms = _run_case(fp)
        codes = [s[0] for s in res["signals"]]
        print(f"  {fp.name:44s} fmt={res['format']:9s} {ms:6.2f}ms signals={codes}")

    # 5. All 120 /usr/bin ELFs
    sys_list = json.loads((corpus_root / "benign_system_list.json").read_text())
    usr_elfs = [Path(e["path"]) for e in sys_list["entries"] if e["subtype"] == "usr_bin_elf"]
    usr_fps = []
    max_ms = 0.0
    total_ms = 0.0
    for fp in usr_elfs:
        res, ms = _run_case(fp)
        total_ms += ms
        if ms > max_ms:
            max_ms = ms
        if res["signals"]:
            usr_fps.append((str(fp), res["signals"], res["features"].get("syscalls")))
    print(f"\n=== /usr/bin ELFs ({len(usr_elfs)}) ===")
    print(f"  FPs: {len(usr_fps)}/{len(usr_elfs)}, total={total_ms:.1f}ms, avg={total_ms/len(usr_elfs):.2f}ms, max={max_ms:.2f}ms")
    for item in usr_fps:
        print("  FP:", item)
