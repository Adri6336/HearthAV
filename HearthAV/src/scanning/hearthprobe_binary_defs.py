# SPDX-License-Identifier: GPL-2.0-only
"""Stage 3 binary & bytecode analyzer constants, ELF definitions, and XOR crib tables."""

from __future__ import annotations

import re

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
RISCV_BACK_INSNS = 16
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
PT_GNU_RELRO = 0x6474E552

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
EM_RISCV = 243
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

# Linux RISC-V (asm-generic ecall, a7/x17) monitored syscall names
_RISCV_SYSCALL_NAMES: dict[int, str] = {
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
    270: "process_vm_writev",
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


def has_valid_gopclntab(data: bytes, sections: dict[str, tuple[int, int, int, int]]) -> bool:
    """Structurally validate a Go `.gopclntab` section header (anti-spoofing)."""
    sec = sections.get(".gopclntab")
    if not sec:
        return False
    _stype, _sflags, off, sz = sec
    if sz < 16 or off + 16 > len(data):
        return False
    hdr = data[off : off + 16]
    magic_le = int.from_bytes(hdr[0:4], "little")
    magic_be = int.from_bytes(hdr[0:4], "big")
    valid = (0xFFFFFFF1, 0xFFFFFFF0, 0xFFFFFFFA, 0xFFFFFFFB)
    is_le = magic_le in valid
    is_be = magic_be in valid
    if (not is_le and not is_be) or hdr[4] != 0 or hdr[5] != 0:
        return False
    min_lc, ptr_sz = hdr[6], hdr[7]
    if min_lc not in (1, 2, 4) or ptr_sz not in (4, 8):
        return False
    endian = "little" if is_le else "big"
    nfunc = int.from_bytes(hdr[8 : 8 + ptr_sz], endian)
    return 1 <= nfunc <= sz


def rescue_ebpf_tail_iocs(scan_buf: bytes, runs: list[bytes]) -> tuple[list[bytes], bool]:
    """Emit a cap flag and rescue high-signal eBPF IOC tokens past the 1,024-run cap."""
    if len(runs) < 1024:
        return runs, False
    low_buf = scan_buf.lower()
    extra = [
        tok for tok in (
            b"bpf_override_return", b"bpf_probe_write_user", b"bpf_send_signal",
            b"http://", b"https://", b"/etc/shadow", b".ssh/", b"ld.so.preload",
        )
        if tok in low_buf
    ]
    return runs + extra, True


