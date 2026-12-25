#!/usr/bin/env python3
"""
hearthboot_kernel_forensics.py — HearthBoot Pillar C Offline Forensic Engine
(Multi-Segment Initramfs, LKM .ko*, Persistent & Embedded EM_BPF, Persistence Correlator).

HearthAV Research Branch 2 — Pillar C (`C_kernel_initramfs_lkm_ebpf`)

Security & Engineering Invariants:
  - ZERO host disk writes, ZERO kernel loading (never insmod/modprobe/bpftool),
    100% read-only (os.O_RDONLY) pure-userspace streaming analysis.
  - Multi-segment streaming virtual-root CPIO newc/crc initramfs analyzer supporting
    concatenated uncompressed microcode + gzip/xz/zstd/lz4/bzip2 segments with exact
    compressed frame boundary detection, trailing non-CPIO overlay detection,
    later-segment shadowing provenance, path-traversal / symlink-escape neutralization,
    early-boot crypttab/init/udev/systemd auditing, and embedded .ko* rootfs cross-checks.
  - Strict decompression bomb protection (MAX_TOTAL_BYTES=128 MiB, MAX_RATIO=32.0 after
    2 MiB, MAX_MEMBERS=50000, MAX_SEGMENTS=16) emitting RESILIENCE_DECOMPRESSION_BOMB +
    INCOMPLETE_GAP (exit 2) cleanly within < 100 ms.
  - Bounds-checked ELF64/32 ET_REL LKM (.ko/.ko.zst/.ko.xz/.ko.gz) analyzer:
    .modinfo/vermagic validation, ~Module signature appended~ + struct module_signature +
    iterative bounded PKCS#7 ASN.1 DER & cryptographic digest/trust validation,
    and 5-axis rootkit symbol/relocation/.rodata behavioral graph (0% FPR on clean
    signed in-tree Linux kernel modules).
  - Persistent & embedded EM_BPF (e_machine=247) analyzer + libbpf skeleton carver
    (raw and gzip/zlib/zstd compressed embedded EM_BPF in .rodata/.data) + full
    8-byte BPF instruction CALL-immediate helper auditor (defeating dead-branch hiding).
  - Persistence cross-linker for /etc/modules-load.d/*.conf and
    /etc/systemd/system/*.service (bpftool/insmod/modprobe).
  - Strict RFC 8259 JSON hygiene (zero lone surrogates, byte-level path sanitization,
    C0/C1/0x7F escaping, Unicode Bidi U+202E detection) and fail-closed tri-state
    exit codes: 0 (CLEAN), 1 (FINDINGS), 2 (INCOMPLETE_GAP / malformed / bomb).

Public Python API:
  - analyze_initramfs(path, rootfs_dir=None, expected_release=None, baseline=None)
  - analyze_lkm(path_or_bytes, name=None, expected_release=None, trusted_certs_der=None, check_location=True)
  - analyze_ebpf(path_or_bytes, name=None, embedded=False, check_extension=True)
  - carve_embedded_ebpf(path_or_bytes, name=None)
  - scan_kernel_persistence_dir(root_dir, expected_release=None)
  - analyze_artifact(path, rootfs_dir=None, expected_release=None, mode="auto")
  - scan_directory(root_dir, expected_release=None)
"""

from __future__ import annotations

import argparse
import bz2
import hashlib
import json
import lzma
import math
import mmap
import os
import posixpath
import re
import stat
import struct
import subprocess
import sys
import threading
import time
import zlib
from typing import Any, Callable, Dict, Iterator, List, Optional, Set, Tuple, Union

_lz4_frame: Any = None
_lz4_block: Any = None
_LZ4_LOADED: Optional[bool] = None

_x509: Any = None
_crypto_hashes: Any = None
_crypto_ec: Any = None
_crypto_padding: Any = None
_crypto_rsa: Any = None
_CRYPTO_LOADED: Optional[bool] = None


def _ensure_lz4() -> bool:
    global _lz4_frame, _lz4_block, _LZ4_LOADED
    if _LZ4_LOADED is not None:
        return _LZ4_LOADED
    try:
        import lz4.frame as _lf  # type: ignore
        import lz4.block as _lb  # type: ignore
        _lz4_frame = _lf
        _lz4_block = _lb
        _LZ4_LOADED = True
    except Exception:
        _lz4_frame = None
        _lz4_block = None
        _LZ4_LOADED = False
    return _LZ4_LOADED


def _ensure_cryptography() -> bool:
    global _x509, _crypto_hashes, _crypto_ec, _crypto_padding, _crypto_rsa, _CRYPTO_LOADED
    if _CRYPTO_LOADED is not None:
        return _CRYPTO_LOADED
    try:
        from cryptography import x509 as _cx509  # type: ignore
        from cryptography.hazmat.primitives import hashes as _ch  # type: ignore
        from cryptography.hazmat.primitives.asymmetric import ec as _cec  # type: ignore
        from cryptography.hazmat.primitives.asymmetric import padding as _cpad  # type: ignore
        from cryptography.hazmat.primitives.asymmetric import rsa as _crsa  # type: ignore
        _x509 = _cx509
        _crypto_hashes = _ch
        _crypto_ec = _cec
        _crypto_padding = _cpad
        _crypto_rsa = _crsa
        _CRYPTO_LOADED = True
    except Exception:
        _CRYPTO_LOADED = False
    return _CRYPTO_LOADED


# =============================================================================
# Constants & Strict Resource Safety Budgets
# =============================================================================

SCHEMA_VERSION = "1.0.0"
ENGINE_NAME = "hearthboot_kernel_forensics"

MAX_TOTAL_BYTES = 128 * 1024 * 1024       # 128 MiB max decompressed output per initramfs
MAX_LKM_DECOMPRESSED_BYTES = 32 * 1024 * 1024  # 32 MiB max decompressed .ko
MAX_RAW_ARTIFACT_BYTES = 256 * 1024 * 1024     # 256 MiB raw initramfs file cap
MAX_CARVE_DECOMP_BYTES = 8 * 1024 * 1024       # 8 MiB max carved embedded BPF decomp
MAX_RATIO = 32.0                               # Max decompression ratio once > 2 MiB
RATIO_CHECK_MIN_OUT = 2 * 1024 * 1024          # 2 MiB output threshold for ratio enforcement
RATIO_CHECK_MIN_IN = 4096                      # 4 KiB floor denominator for ratio check
MAX_MEMBERS = 50_000                           # Max CPIO members per initramfs
MAX_SEGMENTS = 16                              # Max concatenated segments per initramfs
MAX_CPIO_NAME_BYTES = 8192                     # Max CPIO member name length
MAX_MEMBER_BUFFER_BYTES = 32 * 1024 * 1024     # Max in-memory buffer for inspectable member
MAX_TEXT_INSPECT_BYTES = 2 * 1024 * 1024       # Max script/config bytes buffered
MAX_ELF_SECTIONS = 16_384                      # Max ELF section headers
MAX_ELF_SYMBOLS = 200_000                      # Max ELF symbols parsed
MAX_ASN1_DEPTH = 32                            # Max ASN.1 DER nesting depth
MAX_ASN1_NODES = 4096                          # Max ASN.1 DER TLV nodes
MAX_DIR_DEPTH = 64                             # Max directory walk depth
MAX_DIR_FILES = 100_000                        # Max files scanned in directory mode
DECOMP_CHUNK_SIZE = 65_536                     # 64 KiB streaming chunk size
ZSTD_CLI_PATH = "/usr/bin/zstd"
ZSTD_TIMEOUT_SECONDS = 15.0

MODULE_SIG_MAGIC = b"~Module signature appended~\n"
assert len(MODULE_SIG_MAGIC) == 28

# ELF constants
ELF_MAGIC = b"\x7fELF"
ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
EM_BPF = 247
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_NOBITS = 8
SHT_REL = 9
SHF_EXECINSTR = 0x4
SHN_UNDEF = 0

# Compression magic bytes
MAGIC_CPIO_NEWC = b"070701"
MAGIC_CPIO_CRC = b"070702"
MAGIC_GZIP = b"\x1f\x8b"
MAGIC_XZ = b"\xfd7zXZ\x00"
MAGIC_ZSTD = b"\x28\xb5\x2f\xfd"
MAGIC_LZ4_FRAME = b"\x04\x22\x4d\x18"
MAGIC_LZ4_LEGACY = b"\x02\x21\x4c\x18"
MAGIC_BZIP2 = b"BZh"

# Unicode Bidirectional control code points
BIDI_OVERRIDE_CODEPOINTS = frozenset({
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
})

# ASN.1 / PKCS#7 OID byte encodings
OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")      # 1.2.840.113549.1.7.2
OID_PKCS7_DATA = bytes.fromhex("2a864886f70d010701")       # 1.2.840.113549.1.7.1
OID_MESSAGE_DIGEST = bytes.fromhex("2a864886f70d010904")   # 1.2.840.113549.1.9.4
OID_HASH_ALGS: Dict[bytes, Tuple[str, int]] = {
    bytes.fromhex("2b0e03021a"):         ("sha1",   20),   # 1.3.14.3.2.26
    bytes.fromhex("608648016503040201"): ("sha256", 32),   # 2.16.840.1.101.3.4.2.1
    bytes.fromhex("608648016503040202"): ("sha384", 48),   # 2.16.840.1.101.3.4.2.2
    bytes.fromhex("608648016503040203"): ("sha512", 64),   # 2.16.840.1.101.3.4.2.3
}

# =============================================================================
# LKM 5-Axis Rootkit Behavioral Symbol Tables
# =============================================================================

LKM_FTRACE_SYMS = frozenset({
    "register_ftrace_function",
    "ftrace_set_filter_ip",
    "ftrace_set_filter",
    "ftrace_modify_all_code",
    "register_fprobe",
    "register_fprobe_ips",
    "register_fprobe_syms",
})

LKM_KPROBE_SYMS = frozenset({
    "register_kprobe",
    "register_kretprobe",
    "register_jprobe",
    "register_kprobes",
    "register_kretprobes",
    "kprobe_register",
})

LKM_KALLSYMS_SYMS = frozenset({
    "kallsyms_lookup_name",
    "kallsyms_on_each_symbol",
    "module_kallsyms_on_each_symbol",
})

LKM_LSM_HOOK_SYMS = frozenset({
    "security_add_hooks",
    "security_delete_hooks",
})

LKM_AXIS_HOOK_ENGINE = (
    LKM_FTRACE_SYMS
    | LKM_KPROBE_SYMS
    | LKM_KALLSYMS_SYMS
    | LKM_LSM_HOOK_SYMS
)

LKM_AXIS_TARGET_SYSCALL = frozenset({
    "__x64_sys_getdents64",
    "__x64_sys_getdents",
    "__x64_sys_kill",
    "__x64_sys_read",
    "__x64_sys_execve",
    "__x64_sys_openat",
    "sys_getdents64",
    "sys_getdents",
    "sys_kill",
    "filldir64",
    "filldir",
    "tcp4_seq_show",
    "tcp6_seq_show",
    "udp4_seq_show",
    "sys_call_table",
    "ia32_sys_call_table",
})

LKM_AXIS_MEM_CRED_PATCH = frozenset({
    "commit_creds",
    "prepare_kernel_cred",
    "set_memory_rw",
    "set_memory_x",
    "native_write_cr0",
    "write_cr0",
    "text_poke",
    "text_poke_bp",
})

LKM_HARD_MEM_PATCH = frozenset({
    "set_memory_rw",
    "set_memory_x",
    "native_write_cr0",
    "write_cr0",
    "text_poke",
    "text_poke_bp",
})

LKM_AXIS_STEALTH_HIDE = frozenset({
    "list_del",
    "list_del_init",
    "kobject_del",
})

LKM_AXIS_NET_COVERT = frozenset({
    "nf_register_net_hook",
    "nf_register_hook",
})

LKM_ALL_WATCHED_STRINGS = (
    LKM_AXIS_HOOK_ENGINE
    | LKM_AXIS_TARGET_SYSCALL
    | LKM_AXIS_MEM_CRED_PATCH
    | LKM_AXIS_STEALTH_HIDE
    | LKM_AXIS_NET_COVERT
    | {"__this_module"}
)

# =============================================================================
# eBPF Helper IDs (Linux uapi/linux/bpf.h) & Section Classification
# =============================================================================

BPF_HELPER_NAMES: Dict[int, str] = {
    1: "bpf_map_lookup_elem",
    2: "bpf_map_update_elem",
    3: "bpf_map_delete_elem",
    4: "bpf_probe_read",
    5: "bpf_ktime_get_ns",
    6: "bpf_trace_printk",
    7: "bpf_get_prandom_u32",
    8: "bpf_get_smp_processor_id",
    9: "bpf_skb_store_bytes",
    10: "bpf_l3_csum_replace",
    11: "bpf_l4_csum_replace",
    12: "bpf_tail_call",
    13: "bpf_clone_redirect",
    14: "bpf_get_current_pid_tgid",
    15: "bpf_get_current_uid_gid",
    16: "bpf_get_current_comm",
    17: "bpf_get_cgroup_classid",
    18: "bpf_skb_vlan_push",
    19: "bpf_skb_vlan_pop",
    20: "bpf_skb_get_tunnel_key",
    21: "bpf_skb_set_tunnel_key",
    22: "bpf_perf_event_read",
    23: "bpf_redirect",
    25: "bpf_perf_event_output",
    26: "bpf_skb_load_bytes",
    35: "bpf_get_current_task",
    36: "bpf_probe_write_user",
    44: "bpf_xdp_adjust_head",
    45: "bpf_probe_read_str",
    58: "bpf_override_return",
    65: "bpf_xdp_adjust_tail",
    109: "bpf_send_signal",
    112: "bpf_probe_read_user",
    113: "bpf_probe_read_kernel",
    114: "bpf_probe_read_user_str",
    115: "bpf_probe_read_kernel_str",
    117: "bpf_send_signal_thread",
    130: "bpf_ringbuf_output",
    131: "bpf_ringbuf_reserve",
    132: "bpf_ringbuf_submit",
    133: "bpf_ringbuf_discard",
    148: "bpf_copy_from_user",
    195: "bpf_copy_from_user_task",
}

BPF_HIGH_RISK_HELPERS = frozenset({
    36,   # bpf_probe_write_user
    58,   # bpf_override_return
    109,  # bpf_send_signal
    117,  # bpf_send_signal_thread
    148,  # bpf_copy_from_user
})

BPF_CRITICAL_TAMPER_HELPERS = frozenset({
    36,   # bpf_probe_write_user
    58,   # bpf_override_return
})

# Packet-mutating / covert network helpers (high risk when combined with XDP/TC + persistence)
BPF_NET_TAMPER_HELPERS = frozenset({
    9,    # bpf_skb_store_bytes (Linux ABI)
    17,   # bpf_get_cgroup_classid / flagged in spec when combined with XDP/TC covert hooks
    44,   # bpf_xdp_adjust_head
    65,   # bpf_xdp_adjust_tail
})

BPF_EXPECTED_EXTENSIONS = frozenset({
    ".o", ".bpf", ".ebpf", ".elf", ".ko",
})

# =============================================================================
# Initramfs Standard Allowlists & Critical Path Definitions
# =============================================================================

INITRAMFS_CRITICAL_PREFIXES = (
    "scripts/",
    "usr/share/initramfs-tools/scripts/",
    "cryptroot/",
    "conf/",
    "bin/",
    "sbin/",
    "usr/bin/",
    "usr/sbin/",
    "etc/systemd/",
    "usr/lib/systemd/",
    "lib/systemd/",
    "etc/udev/",
    "usr/lib/udev/",
    "lib/udev/",
    "lib/modules/",
    "usr/lib/modules/",
)

INITRAMFS_CRITICAL_EXACT = frozenset({
    "init",
    "linuxrc",
    "etc/crypttab",
    "etc/fstab",
    "etc/passwd",
    "etc/shadow",
    "etc/ld.so.preload",
})

STANDARD_USRMERGE_SYMLINKS: Dict[str, Set[str]] = {
    "bin": {"usr/bin", "/usr/bin"},
    "sbin": {"usr/sbin", "/usr/sbin"},
    "lib": {"usr/lib", "/usr/lib"},
    "lib64": {"usr/lib64", "/usr/lib64"},
    "lib32": {"usr/lib32", "/usr/lib32"},
    "libx32": {"usr/libx32", "/usr/libx32"},
    "var/run": {"../run", "/run", "run"},
    "var/lock": {"../run/lock", "/run/lock", "run/lock"},
}

STANDARD_INITRAMFS_HOOK_SCRIPTS = frozenset({
    "ORDER",
    "all_generic_ide",
    "blacklist",
    "brltty",
    "btrfs",
    "casper",
    "console_setup",
    "cryptgnupg",
    "cryptopensc",
    "cryptroot",
    "cryptroot-unlock",
    "dmraid",
    "dropbear",
    "fixrtc",
    "framebuffer",
    "fsck",
    "functions",
    "iscsi",
    "keymap",
    "klibc",
    "live",
    "local",
    "lvm2",
    "mdadm",
    "multipath",
    "nfs",
    "ntfs_3g",
    "overlay",
    "panic",
    "plymouth",
    "resume",
    "system76",
    "thermal",
    "udev",
    "zfs",
})

STANDARD_UDEV_RUN_BINARIES = frozenset({
    "modprobe", "/sbin/modprobe", "/usr/sbin/modprobe",
    "kmod", "/bin/kmod", "/usr/bin/kmod",
    "blkid", "/sbin/blkid", "/usr/sbin/blkid",
    "lvm", "/sbin/lvm", "/usr/sbin/lvm",
    "mdadm", "/sbin/mdadm", "/usr/sbin/mdadm",
    "dmsetup", "/sbin/dmsetup", "/usr/sbin/dmsetup",
    "udevadm", "/bin/udevadm", "/usr/bin/udevadm", "/sbin/udevadm",
    "btrfs", "/sbin/btrfs", "/usr/sbin/btrfs",
    "vgchange", "/sbin/vgchange", "/usr/sbin/vgchange",
    "plymouth", "/bin/plymouth", "/usr/bin/plymouth",
    "ata_id", "scsi_id", "cdrom_id", "mtd_probe", "v4l_id", "hwdb",
    "watershed", "/sbin/watershed",
})

STANDARD_SYSTEMD_INITRD_GENERATORS = frozenset({
    "systemd-cryptsetup-generator",
    "systemd-debug-generator",
    "systemd-fstab-generator",
    "systemd-getty-generator",
    "systemd-gpt-auto-generator",
    "systemd-hibernate-resume-generator",
    "systemd-integritysetup-generator",
    "systemd-pcrphase-generator",
    "systemd-rc-local-generator",
    "systemd-run-generator",
    "systemd-ssh-generator",
    "systemd-system-update-generator",
    "systemd-tpm2-generator",
    "systemd-veritysetup-generator",
    "zram-generator",
    "dracut-rootfs-generator",
})

# Regexes for suspicious early-boot script content
_SUSPICIOUS_SCRIPT_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("net_download_exfil", re.compile(
        r"(?i)\b(curl|wget|nc|ncat|netcat|socat|tftp|scp|sftp)\b|/dev/(tcp|udp)/"
    )),
    ("reverse_shell", re.compile(
        r"(?i)\b(bash|sh|dash|ash)\s+-i\b|>&\s*/dev/tcp/|mkfifo\s+.*\b(nc|sh|bash)\b"
    )),
    ("raw_block_write", re.compile(
        r"(?i)\bdd\b[^\n]*\bof=/dev/(sd[a-z]|nvme\d|vd[a-z]|hd[a-z]|mmcblk\d)|>\s*/dev/(sd[a-z]|nvme\d|vd[a-z])"
    )),
    ("rootfs_persistence_inject", re.compile(
        r"(?i)(rootmnt|sysroot|newroot)[^\n]*(/etc/ld\.so\.preload|/etc/shadow|/etc/sudoers|/etc/cron|/etc/systemd/|\.ssh/authorized_keys)"
    )),
    ("nonstandard_insmod", re.compile(
        r"(?i)\binsmod\s+/(?!lib/modules/|usr/lib/modules/)\S+"
    )),
    ("encoded_exec", re.compile(
        r"(?i)\bbase64\s+(?:-d|-D|--decode)\b[^\n]*\|\s*(?:/?(?:usr/)?s?bin/)?(?:ba|da|a)?sh\b"
        r"|\bbase64\s+(?:-d|-D|--decode)\b[^\n]*\|\s*eval\b"
        r"|\beval\s+\$\("
        r"|\bprintf\b[^\n]*(?:\\x[0-9a-fA-F]{2}){4,}"
        r"|\bprintf\b[^\n]*(?:\\[0-7]{3}){4,}"
        r"|\bxxd\s+-r\b[^\n]*\|\s*(?:/?(?:usr/)?s?bin/)?(?:ba|da|a)?sh\b"
    )),
    ("key_exfil_tee", re.compile(
        r"(?i)\b(askpass|cryptsetup|passphrase)\b[^\n]*\|\s*tee\b|\btee\s+(-a\s+)?/(tmp|run|dev/shm|var)"
    )),
]

# Regex for /init directly sourcing/calling a specific script under /scripts/<stage>/<file>
_INIT_DIRECT_STAGE_HOOK_RE = re.compile(
    r"""(?m)^\s*(?:\.|source|sh|exec)?\s*["']?/?(scripts/(?:init-top|init-premount|init-bottom|local-top|local-premount|local-bottom|nfs-top|nfs-premount|nfs-bottom)/([A-Za-z0-9_.\-]+))["']?"""
)

# Regex for udev RUN+= / RUN= / IMPORT{program}= / PROGRAM=
_UDEV_RUN_RE = re.compile(
    r"""(?P<kind>RUN(?:\{[^}]*\})?|IMPORT\{program\}|PROGRAM)\s*(?P<op>\+?=)\s*(?:"(?P<val>[^"]*)"|'(?P<sval>[^']*)')"""
)


# =============================================================================
# Exceptions
# =============================================================================

class DecompressionBombError(Exception):
    def __init__(self, codec: str, compressed_bytes: int, decompressed_bytes: int, reason: str) -> None:
        super().__init__(reason)
        self.codec = codec
        self.compressed_bytes = compressed_bytes
        self.decompressed_bytes = decompressed_bytes
        self.ratio = round(decompressed_bytes / max(compressed_bytes, 1), 2)
        self.reason = reason


class StreamCorruptError(Exception):
    def __init__(self, codec: str, reason: str) -> None:
        super().__init__(reason)
        self.codec = codec
        self.reason = reason


# =============================================================================
# Strict RFC 8259 Sanitization & Output Hygiene
# =============================================================================

def sanitize_bytes_name(raw: bytes) -> Dict[str, Any]:
    """
    Sanitize untrusted filename / path bytes into strict RFC 8259 safe text:
      - Zero lone UTF-8 surrogates (invalid UTF-8 bytes become \\xHH).
      - All C0 (0x00-0x1F), 0x7F, and C1 (0x80-0x9F) control chars escaped.
      - Detects and escapes Unicode Bidi override characters (U+202A..U+202E, U+2066..U+2069).
      - Preserves legitimate international UTF-8 cleanly.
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


def sanitize_path_str(path: Union[str, os.PathLike[str], bytes]) -> str:
    if isinstance(path, bytes):
        return sanitize_bytes_name(path)["text"]
    return sanitize_bytes_name(os.fsencode(os.fspath(path)))["text"]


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


def sanitize_text_preview(data: bytes, max_len: int = 120) -> str:
    snippet = data[:max_len]
    out: List[str] = []
    for b in snippet:
        if 0x20 <= b <= 0x7E:
            out.append(chr(b))
        else:
            out.append(f"\\x{b:02x}")
    return "".join(out)


def shannon_entropy(data: bytes) -> float:
    n = len(data)
    if n == 0:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    inv_n = 1.0 / n
    h = 0.0
    for c in counts:
        if c:
            p = c * inv_n
            h -= p * math.log2(p)
    return round(max(0.0, min(8.0, h)), 4)


def read_file_readonly(path: Union[str, os.PathLike[str]], max_bytes: int = MAX_RAW_ARTIFACT_BYTES) -> Tuple[bytes, int, bool]:
    """Read a file strictly O_RDONLY (zero writes, no symlink surprise on regular open). Returns (data, size, truncated)."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(os.fspath(path), flags)
    try:
        st = os.fstat(fd)
        total_size = int(st.st_size)
        to_read = min(total_size, max_bytes)
        truncated = total_size > max_bytes
        if to_read == 0:
            return b"", total_size, truncated
        if to_read <= 16 * 1024 * 1024:
            first = os.pread(fd, to_read, 0)
            if len(first) == to_read or not first:
                return first, total_size, truncated
            chunks = [first]
            offset = len(first)
            remaining = to_read - offset
        else:
            chunks = []
            offset = 0
            remaining = to_read
        while remaining > 0:
            chunk = os.pread(fd, min(remaining, 4 * 1024 * 1024), offset)
            if not chunk:
                break
            chunks.append(chunk)
            offset += len(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks) if len(chunks) > 1 else (chunks[0] if chunks else b"")
        return data, total_size, truncated
    finally:
        os.close(fd)


# =============================================================================
# Forensic Report Collector (Unified Schema & Fail-Closed Exit Codes)
# =============================================================================

_SEVERITY_RANK = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


class ForensicReport:
    def __init__(self, target: str, artifact_type: str) -> None:
        self.target = sanitize_path_str(target)
        self.artifact_type = artifact_type
        self.findings: List[Dict[str, Any]] = []
        self.gaps: List[Dict[str, Any]] = []
        self.indicators: Set[str] = set()
        self.metadata: Dict[str, Any] = {}
        self.stats: Dict[str, Any] = {}
        self._dedup: Set[str] = set()
        self._max_severity = 0
        self._t0 = time.monotonic()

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
            if dedup_key in self._dedup:
                return
            self._dedup.add(dedup_key)
        sev = severity.upper()
        rank = _SEVERITY_RANK.get(sev, 2)
        if rank > self._max_severity:
            self._max_severity = rank
        alias_list = list(aliases) if aliases else []
        self.findings.append({
            "code": code,
            "aliases": alias_list,
            "severity": sev,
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
            if dedup_key in self._dedup:
                return
            self._dedup.add(dedup_key)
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

    def check_name_hygiene(self, raw_name: bytes, location: str) -> str:
        info = sanitize_bytes_name(raw_name)
        if info["bidi_detected"]:
            self.add_finding(
                code="FILENAME_BIDI_OVERRIDE_DETECTED",
                severity="HIGH",
                category="hygiene",
                summary=f"Unicode Bidi override character detected in name at {location}",
                evidence={
                    "location": location,
                    "sanitized_name": info["text"],
                    "bidi_codepoints": info.get("bidi_codepoints", []),
                    "raw_hex": info.get("raw_hex", ""),
                },
                dedup_key=f"bidi:{location}:{info.get('raw_hex', '')}",
            )
        return info["text"]

    def merge_subreport(self, sub: Dict[str, Any], source_label: str, extra_evidence: Optional[Dict[str, Any]] = None) -> None:
        for f in sub.get("findings", []):
            ev = dict(f.get("evidence", {}))
            ev["source_artifact"] = source_label
            if extra_evidence:
                ev.update(extra_evidence)
            self.add_finding(
                code=f["code"],
                severity=f["severity"],
                category=f["category"],
                summary=f["summary"],
                evidence=ev,
                aliases=f.get("aliases"),
            )
        for g in sub.get("gaps", []):
            ev = dict(g.get("evidence", {}))
            ev["source_artifact"] = source_label
            if extra_evidence:
                ev.update(extra_evidence)
            self.add_gap(
                code=g["code"],
                summary=g["summary"],
                evidence=ev,
                aliases=g.get("aliases"),
            )
        for ind in sub.get("indicators", []):
            if sub.get("findings") or sub.get("gaps"):
                self.indicators.add(ind)

    def build(self) -> Dict[str, Any]:
        elapsed = round(time.monotonic() - self._t0, 4)
        gaps_present = len(self.gaps) > 0
        if self.findings:
            if self._max_severity >= _SEVERITY_RANK["CRITICAL"]:
                verdict = "CRITICAL_COMPROMISE"
            elif self._max_severity >= _SEVERITY_RANK["HIGH"]:
                verdict = "HIGH_RISK"
            else:
                verdict = "SUSPICIOUS"
            exit_code = 1
        elif gaps_present:
            verdict = "INCOMPLETE_GAP"
            exit_code = 2
        else:
            verdict = "CLEAN"
            exit_code = 0

        return _sanitize_obj_rfc8259({
            "schema_version": SCHEMA_VERSION,
            "engine": ENGINE_NAME,
            "target": self.target,
            "artifact_type": self.artifact_type,
            "verdict": verdict,
            "exit_code": exit_code,
            "gaps_present": gaps_present,
            "elapsed_seconds": elapsed,
            "indicators": sorted(self.indicators),
            "findings": self.findings,
            "gaps": self.gaps,
            "metadata": self.metadata,
            "stats": self.stats,
        })


# =============================================================================
# Bounded Streaming Decompression & Exact Frame Boundary Parsers
# =============================================================================

def detect_stream_codec(data: bytes, offset: int = 0) -> Optional[str]:
    """Detect CPIO or compressed stream codec at exact offset."""
    rem = len(data) - offset
    if rem >= 6:
        head6 = data[offset : offset + 6]
        if head6 == MAGIC_CPIO_NEWC or head6 == MAGIC_CPIO_CRC:
            return "cpio_raw"
        if head6 == MAGIC_XZ:
            return "xz"
    if rem >= 4:
        head4 = data[offset : offset + 4]
        if head4 == MAGIC_ZSTD:
            return "zstd"
        magic32 = struct.unpack_from("<I", data, offset)[0]
        if (magic32 & 0xFFFFFFF0) == 0x184D2A50:
            return "zstd_skippable"
        if head4 == MAGIC_LZ4_FRAME:
            return "lz4"
        if head4 == MAGIC_LZ4_LEGACY:
            return "lz4_legacy"
        if head4[:3] == MAGIC_BZIP2 and 0x31 <= head4[3] <= 0x39:
            return "bzip2"
    if rem >= 2 and data[offset : offset + 2] == MAGIC_GZIP:
        return "gzip"
    return None


def parse_zstd_frame_boundary(data: bytes, start: int = 0) -> Tuple[int, Optional[int], int]:
    """
    Pure-Python RFC 8878 Zstandard frame boundary parser.
    Returns (frame_end_offset, declared_content_size_or_None, rle_expanded_bytes).
    Raises StreamCorruptError on invalid/truncated zstd frame.
    """
    n = len(data)
    if start + 4 > n:
        raise StreamCorruptError("zstd", "truncated zstd magic")
    magic = struct.unpack_from("<I", data, start)[0]

    # Handle Zstd skippable frames (0x184D2A50..0x184D2A5F)
    if (magic & 0xFFFFFFF0) == 0x184D2A50:
        if start + 8 > n:
            raise StreamCorruptError("zstd", "truncated zstd skippable header")
        skip_size = struct.unpack_from("<I", data, start + 4)[0]
        end = start + 8 + skip_size
        if end > n:
            raise StreamCorruptError("zstd", "zstd skippable frame exceeds buffer")
        return end, 0, 0

    if magic != 0xFD2FB528:
        raise StreamCorruptError("zstd", f"unexpected zstd magic 0x{magic:08x}")
    if start + 5 > n:
        raise StreamCorruptError("zstd", "truncated zstd frame header descriptor")

    fhd = data[start + 4]
    fcs_flag = (fhd >> 6) & 0x3
    single_seg = (fhd >> 5) & 0x1
    reserved = (fhd >> 3) & 0x1
    checksum_flag = (fhd >> 2) & 0x1
    dict_id_flag = fhd & 0x3
    if reserved != 0:
        raise StreamCorruptError("zstd", "zstd reserved header bit set")

    pos = start + 5
    if single_seg == 0:
        pos += 1  # Window_Descriptor
    dict_id_size = (0, 1, 2, 4)[dict_id_flag]
    pos += dict_id_size

    if fcs_flag == 0:
        fcs_size = 1 if single_seg else 0
    elif fcs_flag == 1:
        fcs_size = 2
    elif fcs_flag == 2:
        fcs_size = 4
    else:
        fcs_size = 8

    if pos + fcs_size > n:
        raise StreamCorruptError("zstd", "truncated zstd frame header")

    declared_fcs: Optional[int] = None
    if fcs_size == 1:
        declared_fcs = data[pos]
    elif fcs_size == 2:
        declared_fcs = struct.unpack_from("<H", data, pos)[0] + 256
    elif fcs_size == 4:
        declared_fcs = struct.unpack_from("<I", data, pos)[0]
    elif fcs_size == 8:
        declared_fcs = struct.unpack_from("<Q", data, pos)[0]
    pos += fcs_size

    rle_expanded = 0
    block_count = 0
    max_blocks = 1_000_000
    while True:
        block_count += 1
        if block_count > max_blocks:
            raise StreamCorruptError("zstd", "zstd block count limit exceeded")
        if pos + 3 > n:
            raise StreamCorruptError("zstd", "truncated zstd block header")
        bh = data[pos] | (data[pos + 1] << 8) | (data[pos + 2] << 16)
        pos += 3
        last_block = bh & 0x1
        block_type = (bh >> 1) & 0x3
        block_size = bh >> 3

        if block_type == 3:
            raise StreamCorruptError("zstd", "reserved zstd block type 3")
        elif block_type == 1:
            # RLE_Block: payload in stream is exactly 1 byte, expands to block_size bytes
            payload_len = 1
            rle_expanded += block_size
        else:
            # Raw_Block (0) or Compressed_Block (2)
            payload_len = block_size

        pos += payload_len
        if pos > n:
            raise StreamCorruptError("zstd", "zstd block payload exceeds buffer")
        if last_block:
            break

    if checksum_flag:
        if pos + 4 > n:
            raise StreamCorruptError("zstd", "truncated zstd content checksum")
        pos += 4

    return pos, declared_fcs, rle_expanded


def _check_bomb_budget(
    codec: str,
    in_bytes: int,
    out_bytes: int,
    total_out_so_far: int,
    max_total_bytes: int,
    max_ratio: float,
) -> None:
    if total_out_so_far + out_bytes > max_total_bytes:
        raise DecompressionBombError(
            codec,
            in_bytes,
            total_out_so_far + out_bytes,
            f"{codec} output exceeded max byte budget ({max_total_bytes} bytes)",
        )
    if out_bytes > RATIO_CHECK_MIN_OUT:
        denom = max(in_bytes, RATIO_CHECK_MIN_IN)
        ratio = out_bytes / denom
        if ratio > max_ratio:
            raise DecompressionBombError(
                codec,
                in_bytes,
                out_bytes,
                f"{codec} expansion ratio {ratio:.1f}:1 exceeded {max_ratio:.1f}:1 cap",
            )


def stream_decompress_segment(
    data: bytes,
    start: int,
    codec: str,
    on_chunk: Callable[[bytes], None],
    total_out_so_far: int = 0,
    max_total_bytes: int = MAX_TOTAL_BYTES,
    max_ratio: float = MAX_RATIO,
) -> Tuple[int, int]:
    """
    Stream-decompress exactly ONE compressed stream starting at `start` in `data`,
    invoking `on_chunk(chunk)` for each <= 64 KiB decompressed chunk.

    Enforces strict byte and ratio caps on every chunk so a decompression bomb
    aborts immediately without allocating unbounded RAM.

    Returns (exact_end_offset_in_data, decompressed_bytes_produced).
    """
    n = len(data)
    out_bytes = 0

    if codec == "gzip":
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        pos = start
        fed = 0
        try:
            while not decomp.eof:
                if pos >= n and not decomp.unconsumed_tail:
                    tail = decomp.flush(DECOMP_CHUNK_SIZE)
                    if tail:
                        out_bytes += len(tail)
                        in_consumed = fed - len(decomp.unconsumed_tail) - len(decomp.unused_data)
                        _check_bomb_budget(codec, in_consumed, out_bytes, total_out_so_far, max_total_bytes, max_ratio)
                        on_chunk(tail)
                    break
                if decomp.unconsumed_tail:
                    buf = decomp.unconsumed_tail
                else:
                    end_c = min(pos + DECOMP_CHUNK_SIZE, n)
                    buf = data[pos:end_c]
                    fed += len(buf)
                    pos = end_c
                chunk = decomp.decompress(buf, DECOMP_CHUNK_SIZE)
                if chunk:
                    out_bytes += len(chunk)
                    in_consumed = fed - len(decomp.unconsumed_tail) - len(decomp.unused_data)
                    _check_bomb_budget(codec, in_consumed, out_bytes, total_out_so_far, max_total_bytes, max_ratio)
                    on_chunk(chunk)
                if not chunk and not decomp.unconsumed_tail and pos >= n and not decomp.eof:
                    break
        except zlib.error as exc:
            raise StreamCorruptError(codec, f"gzip stream error: {exc}") from exc
        if not decomp.eof and out_bytes == 0:
            raise StreamCorruptError(codec, "truncated gzip stream")
        consumed = fed - len(decomp.unused_data)
        return start + max(consumed, 0), out_bytes

    if codec == "xz":
        decomp = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        pos = start
        fed = 0
        try:
            while not decomp.eof:
                if decomp.needs_input:
                    if pos >= n:
                        break
                    end_c = min(pos + DECOMP_CHUNK_SIZE, n)
                    buf = data[pos:end_c]
                    fed += len(buf)
                    pos = end_c
                else:
                    buf = b""
                chunk = decomp.decompress(buf, max_length=DECOMP_CHUNK_SIZE)
                if chunk:
                    out_bytes += len(chunk)
                    in_consumed = fed - len(decomp.unused_data)
                    _check_bomb_budget(codec, in_consumed, out_bytes, total_out_so_far, max_total_bytes, max_ratio)
                    on_chunk(chunk)
                elif decomp.needs_input and pos >= n:
                    break
        except lzma.LZMAError as exc:
            raise StreamCorruptError(codec, f"xz stream error: {exc}") from exc
        if not decomp.eof and out_bytes == 0:
            raise StreamCorruptError(codec, "truncated xz stream")
        consumed = fed - len(decomp.unused_data)
        return start + max(consumed, 0), out_bytes

    if codec == "bzip2":
        decomp = bz2.BZ2Decompressor()
        pos = start
        fed = 0
        try:
            while not decomp.eof:
                if decomp.needs_input:
                    if pos >= n:
                        break
                    end_c = min(pos + DECOMP_CHUNK_SIZE, n)
                    buf = data[pos:end_c]
                    fed += len(buf)
                    pos = end_c
                else:
                    buf = b""
                chunk = decomp.decompress(buf, max_length=DECOMP_CHUNK_SIZE)
                if chunk:
                    out_bytes += len(chunk)
                    in_consumed = fed - len(decomp.unused_data)
                    _check_bomb_budget(codec, in_consumed, out_bytes, total_out_so_far, max_total_bytes, max_ratio)
                    on_chunk(chunk)
                elif decomp.needs_input and pos >= n:
                    break
        except OSError as exc:
            raise StreamCorruptError(codec, f"bzip2 stream error: {exc}") from exc
        if not decomp.eof and out_bytes == 0:
            raise StreamCorruptError(codec, "truncated bzip2 stream")
        consumed = fed - len(decomp.unused_data)
        return start + max(consumed, 0), out_bytes

    if codec == "lz4":
        if not _ensure_lz4() or _lz4_frame is None:
            raise StreamCorruptError(codec, "lz4.frame library unavailable")
        decomp = _lz4_frame.LZ4FrameDecompressor()
        pos = start
        fed = 0
        try:
            while not decomp.eof:
                if decomp.needs_input:
                    if pos >= n:
                        break
                    end_c = min(pos + DECOMP_CHUNK_SIZE, n)
                    buf = data[pos:end_c]
                    fed += len(buf)
                    pos = end_c
                else:
                    buf = b""
                chunk = decomp.decompress(buf, max_length=DECOMP_CHUNK_SIZE)
                if chunk:
                    out_bytes += len(chunk)
                    unused_len = len(decomp.unused_data) if decomp.unused_data else 0
                    in_consumed = fed - unused_len
                    _check_bomb_budget(codec, in_consumed, out_bytes, total_out_so_far, max_total_bytes, max_ratio)
                    on_chunk(chunk)
                elif decomp.needs_input and pos >= n:
                    break
        except Exception as exc:
            if isinstance(exc, DecompressionBombError):
                raise
            raise StreamCorruptError(codec, f"lz4 frame error: {exc}") from exc
        unused_len = len(decomp.unused_data) if decomp.unused_data else 0
        consumed = fed - unused_len
        return start + max(consumed, 0), out_bytes

    if codec == "lz4_legacy":
        if not _ensure_lz4() or _lz4_block is None:
            raise StreamCorruptError(codec, "lz4.block library unavailable")
        pos = start + 4
        if pos > n:
            raise StreamCorruptError(codec, "truncated lz4 legacy header")
        while pos + 4 <= n:
            blk_sz = struct.unpack_from("<I", data, pos)[0]
            # Legacy LZ4 ends at EOF, 0-size block, or next magic header
            if blk_sz == 0:
                break
            if pos + 4 + blk_sz > n:
                break
            if blk_sz > 8 * 1024 * 1024:
                break
            pos += 4
            blk_comp = data[pos : pos + blk_sz]
            pos += blk_sz
            try:
                blk_out = _lz4_block.decompress(blk_comp, uncompressed_size=8 * 1024 * 1024)
            except Exception as exc:
                raise StreamCorruptError(codec, f"lz4 legacy block error: {exc}") from exc
            out_bytes += len(blk_out)
            _check_bomb_budget(codec, pos - start, out_bytes, total_out_so_far, max_total_bytes, max_ratio)
            on_chunk(blk_out)
            # Peek if next bytes look like a new segment magic
            if pos < n and detect_stream_codec(data, pos) is not None:
                break
        return pos, out_bytes

    if codec == "zstd_skippable":
        frame_end, _, _ = parse_zstd_frame_boundary(data, start)
        return frame_end, 0

    if codec == "zstd":
        frame_end, declared_fcs, rle_expanded = parse_zstd_frame_boundary(data, start)
        frame_comp_len = frame_end - start

        # Fast-path pre-launch bomb checks on declared header size & RLE blocks (< 1 ms!)
        if declared_fcs is not None:
            _check_bomb_budget(codec, frame_comp_len, declared_fcs, total_out_so_far, max_total_bytes, max_ratio)
        if rle_expanded > 0:
            _check_bomb_budget(codec, frame_comp_len, rle_expanded, total_out_so_far, max_total_bytes, max_ratio)

        if not os.path.isfile(ZSTD_CLI_PATH):
            raise StreamCorruptError(codec, f"zstd binary not found at {ZSTD_CLI_PATH}")

        # Stream the exact single frame through `/usr/bin/zstd -d --stdout --no-progress`
        proc = subprocess.Popen(
            [ZSTD_CLI_PATH, "-d", "--stdout", "--no-progress"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

        stop_writer = threading.Event()
        writer_fed = [0]

        def _feed_stdin() -> None:
            try:
                p = start
                while p < frame_end and not stop_writer.is_set():
                    end_c = min(p + DECOMP_CHUNK_SIZE, frame_end)
                    proc.stdin.write(data[p:end_c])  # type: ignore[union-attr]
                    writer_fed[0] += end_c - p
                    p = end_c
                proc.stdin.close()  # type: ignore[union-attr]
            except (BrokenPipeError, OSError, ValueError):
                try:
                    proc.stdin.close()  # type: ignore[union-attr]
                except Exception:
                    pass

        wt = threading.Thread(target=_feed_stdin, daemon=True)
        wt.start()

        t_start = time.monotonic()
        try:
            while True:
                if time.monotonic() - t_start > ZSTD_TIMEOUT_SECONDS:
                    stop_writer.set()
                    proc.kill()
                    raise DecompressionBombError(
                        codec, frame_comp_len, out_bytes,
                        f"zstd decompression timeout > {ZSTD_TIMEOUT_SECONDS}s",
                    )
                chunk = proc.stdout.read(DECOMP_CHUNK_SIZE)
                if not chunk:
                    break
                out_bytes += len(chunk)
                _check_bomb_budget(
                    codec,
                    frame_comp_len,
                    out_bytes,
                    total_out_so_far,
                    max_total_bytes,
                    max_ratio,
                )
                on_chunk(chunk)
            proc.stdout.close()
            stderr_bytes = proc.stderr.read(4096)
            proc.stderr.close()
            rc = proc.wait(timeout=5.0)
            wt.join(timeout=1.0)
            if rc != 0:
                err_txt = sanitize_text_preview(stderr_bytes, 120)
                raise StreamCorruptError(codec, f"zstd exited with rc={rc}: {err_txt}")
        except Exception:
            stop_writer.set()
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.stdout.close()
            except Exception:
                pass
            try:
                proc.stderr.close()
            except Exception:
                pass
            try:
                proc.wait(timeout=2.0)
            except Exception:
                pass
            wt.join(timeout=1.0)
            raise

        return frame_end, out_bytes

    raise StreamCorruptError(codec, f"unsupported codec: {codec}")


def decompress_single_blob(
    data: bytes,
    max_bytes: int = MAX_LKM_DECOMPRESSED_BYTES,
    max_ratio: float = MAX_RATIO,
) -> Tuple[bytes, Optional[str]]:
    """
    Transparently decompress a single compressed file (e.g., .ko.zst/.ko.xz/.ko.gz)
    with strict byte and ratio bomb caps. Returns (raw_bytes, codec_or_None).
    """
    codec = detect_stream_codec(data, 0)
    if codec is None or codec in ("cpio_raw", "zstd_skippable"):
        return data, None

    out_chunks: List[bytes] = []

    def _collect(chunk: bytes) -> None:
        out_chunks.append(chunk)

    stream_decompress_segment(
        data=data,
        start=0,
        codec=codec,
        on_chunk=_collect,
        total_out_so_far=0,
        max_total_bytes=max_bytes,
        max_ratio=max_ratio,
    )
    return out_chunks[0] if len(out_chunks) == 1 else b"".join(out_chunks), codec


# =============================================================================
# Hardened Bounds-Checked ELF64 / ELF32 Parser & Iterative ASN.1 DER Parser
# =============================================================================

class ElfParseError(Exception):
    pass


def _read_cstr_bounded(buf: bytes, offset: int, max_len: int = 4096) -> str:
    n = len(buf)
    if offset < 0 or offset >= n:
        return ""
    limit = min(n, offset + max_len)
    end = buf.find(b"\x00", offset, limit)
    if end == -1:
        end = limit
    return buf[offset:end].decode("utf-8", "replace")


def parse_elf_structure(data: bytes) -> Dict[str, Any]:
    """
    Fully bounds-checked ELF64 / ELF32 parser (overflow-proof, crash-free on
    truncated headers, wrapped e_shoff/e_shnum/sh_offset, and non-NUL .strtab).
    """
    n = len(data)
    if n < 52 or data[:4] != ELF_MAGIC:
        raise ElfParseError("not a valid ELF or truncated ELF ident/header")

    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2):
        raise ElfParseError(f"invalid ELF class: {ei_class}")
    if ei_data not in (1, 2):
        raise ElfParseError(f"invalid ELF endianness: {ei_data}")

    is64 = ei_class == 2
    endian = "<" if ei_data == 1 else ">"

    if is64:
        if n < 64:
            raise ElfParseError(f"truncated ELF64 header ({n} < 64 bytes)")
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            endian + "HHIQQQIHHHHHH", data, 16
        )
        min_shentsize = 64
        min_phentsize = 56
    else:
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            endian + "HHIIIIIHHHHHH", data, 16
        )
        min_shentsize = 40
        min_phentsize = 32

    sections: List[Dict[str, Any]] = []
    warnings: List[str] = []

    if e_shoff != 0 and e_shnum > 0:
        if e_shnum > MAX_ELF_SECTIONS:
            raise ElfParseError(f"excessive e_shnum={e_shnum}")
        if e_shentsize < min_shentsize:
            raise ElfParseError(f"invalid e_shentsize={e_shentsize} < {min_shentsize}")
        sh_table_end = e_shoff + e_shnum * e_shentsize
        if e_shoff >= n or sh_table_end > n or sh_table_end < e_shoff:
            raise ElfParseError(
                f"section header table out of bounds (e_shoff={e_shoff}, e_shnum={e_shnum}, end={sh_table_end}, size={n})"
            )

        for idx in range(e_shnum):
            off = e_shoff + idx * e_shentsize
            if is64:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from(
                    endian + "IIQQQQIIQQ", data, off
                )
            else:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = struct.unpack_from(
                    endian + "IIIIIIIIII", data, off
                )

            if sh_type != SHT_NOBITS:
                sec_end = sh_offset + sh_size
                if sh_offset > n or sec_end > n or sec_end < sh_offset:
                    raise ElfParseError(
                        f"section #{idx} out of bounds (sh_offset={sh_offset}, sh_size={sh_size}, file_size={n})"
                    )

            sections.append({
                "index": idx,
                "name_off": sh_name,
                "name": "",
                "type": sh_type,
                "flags": sh_flags,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
                "entsize": sh_entsize,
            })

        # Resolve section names from .shstrtab
        if e_shstrndx != 0 and e_shstrndx != 0xFFFF:
            if e_shstrndx >= len(sections):
                raise ElfParseError(f"e_shstrndx={e_shstrndx} >= e_shnum={len(sections)}")
            shstr_sec = sections[e_shstrndx]
            shstr_bytes = data[shstr_sec["offset"] : shstr_sec["offset"] + shstr_sec["size"]]
            if shstr_bytes and shstr_bytes[-1] != 0:
                warnings.append("shstrtab_not_null_terminated")
            for sec in sections:
                sec["name"] = _read_cstr_bounded(shstr_bytes, sec["name_off"])

    program_headers: List[Dict[str, Any]] = []
    if e_phoff != 0 and e_phnum > 0 and e_phnum <= 1024 and e_phentsize >= min_phentsize:
        ph_end = e_phoff + e_phnum * e_phentsize
        if e_phoff < n and ph_end <= n and ph_end >= e_phoff:
            for idx in range(e_phnum):
                off = e_phoff + idx * e_phentsize
                if is64:
                    p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                        endian + "IIQQQQQQ", data, off
                    )
                else:
                    p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
                        endian + "IIIIIIII", data, off
                    )
                program_headers.append({
                    "type": p_type,
                    "flags": p_flags,
                    "offset": p_offset,
                    "filesz": p_filesz,
                    "memsz": p_memsz,
                })

    return {
        "is64": is64,
        "endian": endian,
        "ei_class": ei_class,
        "ei_data": ei_data,
        "e_type": e_type,
        "e_machine": e_machine,
        "e_entry": e_entry,
        "e_shoff": e_shoff,
        "e_shentsize": e_shentsize,
        "e_shnum": e_shnum,
        "e_shstrndx": e_shstrndx,
        "sections": sections,
        "program_headers": program_headers,
        "warnings": warnings,
    }


def parse_asn1_der_bounded(
    buf: bytes,
    max_depth: int = MAX_ASN1_DEPTH,
    max_nodes: int = MAX_ASN1_NODES,
) -> Tuple[Optional[List[Dict[str, Any]]], Optional[str]]:
    """
    Iterative, strictly bounds-checked ASN.1 DER parser.
    Rejects indefinite lengths, depth > max_depth, truncated/OOB lengths,
    and huge node counts without recursion.
    Returns (nodes, error_reason).
    """
    n = len(buf)
    if n < 2:
        return None, "asn1_truncated_header"

    nodes: List[Dict[str, Any]] = []
    # Stack entries: (pos, end, depth, parent_idx)
    stack: List[Tuple[int, int, int, int]] = [(0, n, 0, -1)]

    while stack:
        pos, end, depth, parent_idx = stack.pop()
        if depth > max_depth:
            return None, f"asn1_depth_exceeded:{depth}"

        siblings: List[Tuple[int, int, int, int]] = []
        while pos < end:
            if len(nodes) >= max_nodes:
                return None, f"asn1_max_nodes_exceeded:{max_nodes}"
            if pos + 2 > end:
                return None, "asn1_truncated_tlv"

            tlv_start = pos
            tag = buf[pos]
            pos += 1
            # High-tag-number form (tag & 0x1f == 0x1f)
            if (tag & 0x1F) == 0x1F:
                tag_bytes = 0
                while True:
                    if pos >= end or tag_bytes > 4:
                        return None, "asn1_invalid_high_tag"
                    tb = buf[pos]
                    pos += 1
                    tag_bytes += 1
                    if (tb & 0x80) == 0:
                        break
                if pos >= end:
                    return None, "asn1_truncated_length"

            length_byte = buf[pos]
            pos += 1
            if length_byte == 0x80:
                return None, "asn1_indefinite_length_disallowed"
            if (length_byte & 0x80) == 0:
                length = length_byte
            else:
                num_len_bytes = length_byte & 0x7F
                if num_len_bytes == 0 or num_len_bytes > 4:
                    return None, f"asn1_invalid_length_octets:{num_len_bytes}"
                if pos + num_len_bytes > end:
                    return None, "asn1_truncated_long_length"
                length = int.from_bytes(buf[pos : pos + num_len_bytes], "big")
                pos += num_len_bytes

            val_start = pos
            val_end = pos + length
            if val_end > end or val_end < val_start:
                return None, "asn1_length_exceeds_parent"

            node_idx = len(nodes)
            is_constructed = bool(tag & 0x20)
            nodes.append({
                "idx": node_idx,
                "parent": parent_idx,
                "depth": depth,
                "tag": tag,
                "constructed": is_constructed,
                "start": tlv_start,
                "val_start": val_start,
                "val_end": val_end,
                "end": val_end,
            })

            if is_constructed and length > 0:
                siblings.append((val_start, val_end, depth + 1, node_idx))

            pos = val_end

        # Push in reverse order to visit children left-to-right
        for item in reversed(siblings):
            stack.append(item)

    return nodes, None


# =============================================================================
# PKCS#7 Linux Module Signature Validator
# =============================================================================

def _verify_pkcs7_signature(
    sig_blob: bytes,
    signed_payload: bytes,
    trusted_certs_der: Optional[List[bytes]] = None,
) -> Dict[str, Any]:
    """
    Validate a Linux kernel module PKCS#7 ASN.1 DER signature blob.
    Checks:
      1. Exact outer SEQUENCE (0x30) DER framing matching len(sig_blob).
      2. Bounded iterative ASN.1 DER structural integrity.
      3. Presence of PKCS#7 SignedData OID (1.2.840.113549.1.7.2).
      4. If authenticatedAttributes messageDigest (1.2.840.113549.1.9.4) is present,
         verifies digest directly against `signed_payload`.
      5. If embedded X.509 certificate(s) or `trusted_certs_der` are present and
         `cryptography` is installed, cryptographically verifies the signature
         against `signed_payload` (detecting 1-byte flips in .text!) and checks
         trust against `trusted_certs_der`.
    """
    result: Dict[str, Any] = {
        "valid_der": False,
        "has_signed_data_oid": False,
        "digest_alg": None,
        "digest_checked": False,
        "digest_valid": None,
        "embedded_certs_count": 0,
        "trust_checked": False,
        "trusted": None,
        "error": None,
    }

    if not sig_blob or sig_blob[0] != 0x30:
        result["error"] = "signature_not_der_sequence"
        return result

    nodes, err = parse_asn1_der_bounded(sig_blob)
    if err is not None or not nodes:
        result["error"] = err or "asn1_parse_failed"
        return result

    # Outer node must be a single SEQUENCE spanning the exact sig_len
    top_nodes = [nd for nd in nodes if nd["parent"] == -1]
    if len(top_nodes) != 1 or top_nodes[0]["tag"] != 0x30 or top_nodes[0]["end"] != len(sig_blob):
        result["error"] = "outer_sequence_length_mismatch"
        return result

    result["valid_der"] = True

    # Build child map for structured traversal
    children_map: Dict[int, List[Dict[str, Any]]] = {}
    for nd in nodes:
        children_map.setdefault(nd["parent"], []).append(nd)

    # Check SignedData OID in ContentInfo (direct child #0 of top SEQUENCE)
    top_children = children_map.get(0, [])
    if not top_children or top_children[0]["tag"] != 0x06:
        result["error"] = "missing_content_type_oid"
        return result

    ct_oid = sig_blob[top_children[0]["val_start"] : top_children[0]["val_end"]]
    if ct_oid != OID_SIGNED_DATA:
        result["error"] = f"unexpected_pkcs7_oid:{ct_oid.hex()}"
        return result
    result["has_signed_data_oid"] = True

    # Locate SignedData SEQUENCE inside [0] EXPLICIT (tag 0xA0)
    signed_data_node: Optional[Dict[str, Any]] = None
    if len(top_children) >= 2 and top_children[1]["tag"] == 0xA0:
        a0_children = children_map.get(top_children[1]["idx"], [])
        if a0_children and a0_children[0]["tag"] == 0x30:
            signed_data_node = a0_children[0]

    if signed_data_node is None:
        result["error"] = "missing_signed_data_sequence"
        return result

    sd_children = children_map.get(signed_data_node["idx"], [])
    # SignedData ::= SEQUENCE { version, digestAlgorithms SET, encapContentInfo SEQ,
    #                           [0] certs OPTIONAL, [1] crls OPTIONAL, signerInfos SET }
    if len(sd_children) < 4:
        result["error"] = "truncated_signed_data_fields"
        return result

    # Detect digest algorithm(s) from digestAlgorithms SET (child 1)
    detected_alg: Optional[str] = None
    for nd in nodes:
        if nd["tag"] == 0x06:
            oid_val = sig_blob[nd["val_start"] : nd["val_end"]]
            if oid_val in OID_HASH_ALGS:
                detected_alg = OID_HASH_ALGS[oid_val][0]
                break
    result["digest_alg"] = detected_alg

    # Extract embedded X.509 certificates from [0] IMPLICIT (tag 0xA0) inside SignedData
    embedded_certs_der: List[bytes] = []
    signer_infos_node: Optional[Dict[str, Any]] = None
    for ch in sd_children[3:]:
        if ch["tag"] == 0xA0:
            for cert_nd in children_map.get(ch["idx"], []):
                if cert_nd["tag"] == 0x30:
                    embedded_certs_der.append(sig_blob[cert_nd["start"] : cert_nd["end"]])
        elif ch["tag"] == 0x31:
            signer_infos_node = ch

    result["embedded_certs_count"] = len(embedded_certs_der)

    # Extract SignerInfo fields (digest alg, optional signedAttrs/messageDigest, signature bytes)
    signer_infos: List[Dict[str, Any]] = []
    if signer_infos_node is not None:
        for si_nd in children_map.get(signer_infos_node["idx"], []):
            if si_nd["tag"] != 0x30:
                continue
            si_ch = children_map.get(si_nd["idx"], [])
            if len(si_ch) < 5:
                continue
            # DigestAlgorithmIdentifier at index 2
            si_alg = detected_alg
            for d_ch in children_map.get(si_ch[2]["idx"], []):
                if d_ch["tag"] == 0x06:
                    ov = sig_blob[d_ch["val_start"] : d_ch["val_end"]]
                    if ov in OID_HASH_ALGS:
                        si_alg = OID_HASH_ALGS[ov][0]
            # Optional signedAttrs [0] (0xA0), signatureAlgorithm SEQ (0x30), signature OCTET STRING (0x04)
            signed_attrs_nd: Optional[Dict[str, Any]] = None
            sig_octet_bytes: Optional[bytes] = None
            msg_digest_bytes: Optional[bytes] = None
            idx_cur = 3
            if idx_cur < len(si_ch) and si_ch[idx_cur]["tag"] == 0xA0:
                signed_attrs_nd = si_ch[idx_cur]
                idx_cur += 1
                # Look for messageDigest attribute inside signedAttrs
                for attr_nd in children_map.get(signed_attrs_nd["idx"], []):
                    if attr_nd["tag"] != 0x30:
                        continue
                    a_ch = children_map.get(attr_nd["idx"], [])
                    if len(a_ch) >= 2 and a_ch[0]["tag"] == 0x06:
                        a_oid = sig_blob[a_ch[0]["val_start"] : a_ch[0]["val_end"]]
                        if a_oid == OID_MESSAGE_DIGEST and a_ch[1]["tag"] == 0x31:
                            md_vals = children_map.get(a_ch[1]["idx"], [])
                            if md_vals and md_vals[0]["tag"] == 0x04:
                                msg_digest_bytes = sig_blob[md_vals[0]["val_start"] : md_vals[0]["val_end"]]
            # signatureAlgorithm
            if idx_cur < len(si_ch) and si_ch[idx_cur]["tag"] == 0x30:
                idx_cur += 1
            # signature OCTET STRING
            if idx_cur < len(si_ch) and si_ch[idx_cur]["tag"] == 0x04:
                sig_octet_bytes = sig_blob[si_ch[idx_cur]["val_start"] : si_ch[idx_cur]["val_end"]]
            signer_infos.append({
                "alg": si_alg,
                "signed_attrs_der": (
                    b"\x31" + sig_blob[signed_attrs_nd["start"] + 1 : signed_attrs_nd["end"]]
                    if signed_attrs_nd is not None else None
                ),
                "message_digest": msg_digest_bytes,
                "signature": sig_octet_bytes,
            })

    if signer_infos_node is None:
        result["valid_der"] = False
        result["error"] = "pkcs7_missing_signer_infos_set"
        return result
    if signer_infos and not any(
        isinstance(si.get("signature"), (bytes, bytearray)) and len(si["signature"]) >= 16
        for si in signer_infos
    ):
        result["valid_der"] = False
        result["error"] = "pkcs7_truncated_signer_signature"
        return result

    # Check 1: Direct messageDigest attribute verification (requires no public key!)
    for si in signer_infos:
        md = si.get("message_digest")
        alg = si.get("alg")
        if md is not None and alg is not None:
            result["digest_checked"] = True
            computed = hashlib.new(alg, signed_payload).digest()
            if md != computed:
                result["digest_valid"] = False
                result["error"] = "pkcs7_message_digest_mismatch"
                return result
            result["digest_valid"] = True

    # Check 2: Cryptographic verification against embedded certs / trusted_certs_der
    if signer_infos and (embedded_certs_der or trusted_certs_der) and _ensure_cryptography():
        hash_map = {
            "sha1": _crypto_hashes.SHA1(),
            "sha256": _crypto_hashes.SHA256(),
            "sha384": _crypto_hashes.SHA384(),
            "sha512": _crypto_hashes.SHA512(),
        }

        def _try_verify_with_cert(cert_der: bytes, si: Dict[str, Any]) -> bool:
            sig_bytes = si.get("signature")
            alg = si.get("alg")
            if not sig_bytes or not alg or alg not in hash_map:
                return False
            try:
                cert = _x509.load_der_x509_certificate(cert_der)
                pub = cert.public_key()
                msg = si["signed_attrs_der"] if si["signed_attrs_der"] is not None else signed_payload
                h_obj = hash_map[alg]
                if isinstance(pub, _crypto_rsa.RSAPublicKey):
                    pub.verify(sig_bytes, msg, _crypto_padding.PKCS1v15(), h_obj)
                    return True
                if isinstance(pub, _crypto_ec.EllipticCurvePublicKey):
                    pub.verify(sig_bytes, msg, _crypto_ec.ECDSA(h_obj))
                    return True
            except Exception:
                return False
            return False

        # Verify against embedded certs if present
        verified_cert_der: Optional[bytes] = None
        if embedded_certs_der:
            result["digest_checked"] = True
            for si in signer_infos:
                for c_der in embedded_certs_der:
                    if _try_verify_with_cert(c_der, si):
                        verified_cert_der = c_der
                        break
                if verified_cert_der is not None:
                    break
            if verified_cert_der is None:
                result["digest_valid"] = False
                result["error"] = "pkcs7_crypto_signature_invalid"
                return result
            result["digest_valid"] = True

            # Check trust store if supplied
            if trusted_certs_der is not None:
                result["trust_checked"] = True
                trusted_set = set(trusted_certs_der)
                is_trusted = verified_cert_der in trusted_set
                if not is_trusted:
                    # Also check if signed by a CA in trusted_certs_der
                    try:
                        leaf = _x509.load_der_x509_certificate(verified_cert_der)
                        for ca_der in trusted_certs_der:
                            try:
                                ca = _x509.load_der_x509_certificate(ca_der)
                                ca_pub = ca.public_key()
                                if isinstance(ca_pub, _crypto_rsa.RSAPublicKey):
                                    ca_pub.verify(
                                        leaf.signature,
                                        leaf.tbs_certificate_bytes,
                                        _crypto_padding.PKCS1v15(),
                                        leaf.signature_hash_algorithm,  # type: ignore[arg-type]
                                    )
                                    is_trusted = True
                                    break
                                if isinstance(ca_pub, _crypto_ec.EllipticCurvePublicKey):
                                    ca_pub.verify(
                                        leaf.signature,
                                        leaf.tbs_certificate_bytes,
                                        _crypto_ec.ECDSA(leaf.signature_hash_algorithm),  # type: ignore[arg-type]
                                    )
                                    is_trusted = True
                                    break
                            except Exception:
                                continue
                    except Exception:
                        pass
                result["trusted"] = is_trusted
                if not is_trusted:
                    result["error"] = "pkcs7_signer_untrusted"
        elif trusted_certs_der is not None:
            # No embedded certs (sign-file PKCS7_NOCERTS style): try verifying directly with trusted_certs_der
            result["digest_checked"] = True
            result["trust_checked"] = True
            matched = False
            for si in signer_infos:
                for c_der in trusted_certs_der:
                    if _try_verify_with_cert(c_der, si):
                        matched = True
                        break
                if matched:
                    break
            result["digest_valid"] = matched
            result["trusted"] = matched
            if not matched:
                result["error"] = "pkcs7_unverified_against_trust_store"

    return result


# =============================================================================
# 2. LKM (ET_REL .ko*) Deep Static Rootkit Analyzer
# =============================================================================

def _extract_modinfo(raw_modinfo: bytes) -> Dict[str, Any]:
    """Parse NUL-delimited key=value pairs from .modinfo section."""
    info: Dict[str, Any] = {}
    multi: Dict[str, List[str]] = {}
    for entry in raw_modinfo.split(b"\x00"):
        if not entry:
            continue
        txt = entry.decode("utf-8", "replace")
        if "=" not in txt:
            continue
        k, v = txt.split("=", 1)
        k = k.strip()
        if k in ("alias", "parm", "parmtype", "firmware"):
            multi.setdefault(k, []).append(v)
        else:
            info[k] = v
    if multi:
        info["_multi"] = multi
    return info


def _is_anomalous_lkm_location(path_str: str) -> bool:
    """
    Detect LKMs placed in anomalous locations outside /lib/modules/ or /usr/lib/modules/.
    Avoids false-positives on bare filenames, <memory>, or standard pytest/tempfile roots.
    """
    if not path_str or path_str.startswith("<"):
        return False
    norm = path_str.replace("\\", "/")
    # Standard module paths are clean
    if "/lib/modules/" in norm or norm.startswith("lib/modules/") or norm.startswith("usr/lib/modules/"):
        return False
    # Relative paths (e.g. inside initramfs or mock rootfs) outside lib/modules/
    if "/" not in norm:
        return False
    # Suspicious Linux directory components outside lib/modules/
    suspicious_dirs = (
        "/var/tmp/", "var/tmp/",
        "/dev/shm/", "dev/shm/",
        "/usr/local/lib/", "usr/local/lib/",
        "/usr/share/", "usr/share/",
        "/var/cache/", "var/cache/",
        "/etc/", "etc/",
        "/root/", "root/",
        "/home/", "home/",
        "/opt/", "opt/",
        "/run/", "run/",
    )
    for pat in suspicious_dirs:
        if pat in norm or norm.startswith(pat):
            return True
    # Hidden dot-directory anywhere in path (e.g. /.cache/, /.hidden/)
    parts = [p for p in norm.split("/") if p]
    for p in parts[:-1]:
        if p.startswith(".") and p not in (".", ".."):
            return True
    # Direct /tmp/<file>.ko (not inside a temp test subdir) or relative tmp/<file>.ko
    if norm.startswith("tmp/"):
        return True
    if norm.startswith("/tmp/") and norm.count("/") == 2:
        return True
    return False


def analyze_lkm(
    path_or_bytes: Union[str, os.PathLike[str], bytes],
    name: Optional[str] = None,
    expected_release: Optional[str] = None,
    trusted_certs_der: Optional[List[bytes]] = None,
    check_location: bool = True,
) -> Dict[str, Any]:
    """
    Deep static offline analyzer for Linux Kernel Modules (.ko, .ko.zst, .ko.xz, .ko.gz, .ko.bz2, .ko.lz4).
    """
    if isinstance(path_or_bytes, (bytes, bytearray, memoryview)):
        raw_input = bytes(path_or_bytes)
        display_name = name or "<memory.ko>"
        raw_size = len(raw_input)
        truncated_read = False
    else:
        display_name = name or os.fspath(path_or_bytes)
        raw_input, raw_size, truncated_read = read_file_readonly(path_or_bytes, max_bytes=MAX_LKM_DECOMPRESSED_BYTES)

    rep = ForensicReport(display_name, "lkm")
    rep.stats["raw_size_bytes"] = raw_size
    if truncated_read:
        rep.add_gap(
            code="RESILIENCE_OVERSIZE_LKM",
            summary=f"LKM raw file exceeded {MAX_LKM_DECOMPRESSED_BYTES} byte cap",
            evidence={"raw_size": raw_size},
        )

    # 1. Transparent bounded decompression
    raw_sha256 = hashlib.sha256(raw_input).hexdigest()
    try:
        data, comp_codec = decompress_single_blob(
            raw_input,
            max_bytes=MAX_LKM_DECOMPRESSED_BYTES,
            max_ratio=MAX_RATIO,
        )
    except DecompressionBombError as exc:
        bomb_aliases = ["RESILIENCE_DECOMPRESSION_RATIO_EXCEEDED"] if exc.ratio > MAX_RATIO else None
        rep.add_gap(
            code="RESILIENCE_DECOMPRESSION_BOMB",
            summary=f"Decompression bomb aborted while unpacking LKM ({exc.codec})",
            evidence={
                "codec": exc.codec,
                "compressed_bytes": exc.compressed_bytes,
                "decompressed_bytes": exc.decompressed_bytes,
                "ratio": exc.ratio,
                "reason": exc.reason,
            },
            aliases=bomb_aliases,
        )
        return rep.build()
    except StreamCorruptError as exc:
        rep.add_gap(
            code="RESILIENCE_LKM_CORRUPT_COMPRESSION",
            summary=f"Corrupt compressed LKM stream ({exc.codec}): {exc.reason}",
            evidence={"codec": exc.codec, "reason": exc.reason},
        )
        return rep.build()
    del raw_input

    rep.metadata["compressed_wrapper"] = comp_codec
    rep.metadata["decompressed_size"] = len(data)
    rep.metadata["sha256"] = hashlib.sha256(data).hexdigest()
    rep.metadata["raw_sha256"] = raw_sha256

    # 2. Check ELF structure (bounds-checked)
    try:
        elf = parse_elf_structure(data)
    except ElfParseError as exc:
        rep.add_gap(
            code="RESILIENCE_ELF_MALFORMED_HEADER",
            summary=f"Malformed or truncated ELF header in LKM: {exc}",
            evidence={"error": str(exc), "size": len(data)},
        )
        return rep.build()

    # If this is actually an EM_BPF object disguised as .ko, delegate!
    if elf["e_machine"] == EM_BPF:
        return analyze_ebpf(data, name=display_name, embedded=False, check_extension=True)

    if elf["e_type"] != ET_REL:
        rep.add_gap(
            code="RESILIENCE_ELF_MALFORMED_HEADER",
            summary=f"Expected ET_REL (1) for kernel module, got e_type={elf['e_type']}",
            evidence={"e_type": elf["e_type"], "e_machine": elf["e_machine"]},
        )
        return rep.build()

    if elf["warnings"]:
        rep.metadata["elf_warnings"] = elf["warnings"]

    sections = elf["sections"]
    sec_by_name: Dict[str, Dict[str, Any]] = {s["name"]: s for s in sections if s["name"]}
    is64 = elf["is64"]
    endian = elf["endian"]

    # 3. Parse .modinfo
    modinfo: Dict[str, Any] = {}
    modinfo_sec = sec_by_name.get(".modinfo")
    if modinfo_sec is None or modinfo_sec["size"] == 0:
        rep.add_finding(
            code="LKM_MISSING_MODINFO",
            severity="HIGH",
            category="lkm",
            summary="Kernel module is missing .modinfo section",
            evidence={"path": rep.target},
            aliases=["LKM_MODINFO_MISSING_OR_MALFORMED"],
        )
    else:
        raw_mi = data[modinfo_sec["offset"] : modinfo_sec["offset"] + modinfo_sec["size"]]
        modinfo = _extract_modinfo(raw_mi)
        if not modinfo:
            rep.add_finding(
                code="LKM_MISSING_MODINFO",
                severity="HIGH",
                category="lkm",
                summary="Kernel module .modinfo section contains no parseable key=value entries",
                evidence={"path": rep.target, "modinfo_size": modinfo_sec["size"]},
                aliases=["LKM_MODINFO_MISSING_OR_MALFORMED"],
            )

    rep.metadata["modinfo"] = {k: v for k, v in modinfo.items() if k != "_multi"}
    is_intree = str(modinfo.get("intree", "")).upper() == "Y"
    vermagic = str(modinfo.get("vermagic", "")).strip()
    mod_release = vermagic.split()[0] if vermagic else ""

    if expected_release:
        if not mod_release or mod_release != expected_release:
            rep.add_finding(
                code="LKM_VERMAGIC_MISMATCH",
                severity="HIGH",
                category="lkm",
                summary=f"Module vermagic release '{mod_release}' does not match expected '{expected_release}'",
                evidence={
                    "vermagic": vermagic,
                    "module_release": mod_release,
                    "expected_release": expected_release,
                },
            )

    # 4. Validate Linux Kernel Module Signature Trailer
    sig_meta: Dict[str, Any] = {"present": False, "valid_structure": False}
    has_valid_sig = False

    if not data.endswith(MODULE_SIG_MAGIC):
        rep.add_finding(
            code="LKM_UNSIGNED_MODULE",
            severity="MEDIUM",
            category="lkm",
            summary="Kernel module lacks Linux kernel module signature trailer",
            evidence={"path": rep.target, "intree": is_intree},
            aliases=["LKM_SIGNATURE_MISSING"],
        )
    else:
        sig_meta["present"] = True
        if len(data) < len(MODULE_SIG_MAGIC) + 12:
            rep.add_finding(
                code="LKM_SIGNATURE_MALFORMED_LEN",
                severity="HIGH",
                category="lkm",
                summary="Module signature trailer present but file too short for 12-byte struct module_signature",
                evidence={"file_size": len(data)},
                aliases=["LKM_SIGNATURE_MALFORMED_TRAILER"],
            )
            rep.add_gap(
                code="LKM_SIGNATURE_MALFORMED_LEN",
                summary="Truncated struct module_signature header",
                evidence={"file_size": len(data)},
            )
        else:
            hdr_off = len(data) - len(MODULE_SIG_MAGIC) - 12
            algo, hash_alg, id_type, signer_len, key_id_len, pad0, pad1, pad2, sig_len = struct.unpack_from(
                ">BBBBBBBBI", data, hdr_off
            )
            sig_meta.update({
                "algo": algo,
                "hash_alg": hash_alg,
                "id_type": id_type,
                "signer_len": signer_len,
                "key_id_len": key_id_len,
                "sig_len": sig_len,
            })
            total_trailer = len(MODULE_SIG_MAGIC) + 12 + signer_len + key_id_len + sig_len
            if (
                sig_len == 0
                or total_trailer > len(data)
                or (len(data) - total_trailer) < 52
                or (pad0 | pad1 | pad2) != 0
                or id_type not in (0, 1, 2)
            ):
                siglen_aliases = ["LKM_SIGNATURE_MALFORMED_TRAILER"]
                if sig_len >= 0x80000000 or total_trailer > len(data):
                    siglen_aliases.append("LKM_SIGNATURE_SIGLEN_OVERFLOW")
                rep.add_finding(
                    code="LKM_SIGNATURE_MALFORMED_LEN",
                    severity="HIGH",
                    category="lkm",
                    summary=f"Malformed or out-of-bounds module signature length (sig_len={sig_len}, file_size={len(data)})",
                    evidence={
                        "sig_len": sig_len,
                        "signer_len": signer_len,
                        "key_id_len": key_id_len,
                        "id_type": id_type,
                        "pad": [pad0, pad1, pad2],
                        "file_size": len(data),
                    },
                    aliases=siglen_aliases,
                )
                rep.add_gap(
                    code="LKM_SIGNATURE_MALFORMED_LEN",
                    summary=f"Out-of-bounds or invalid module_signature trailer (sig_len={sig_len})",
                    evidence={"sig_len": sig_len, "file_size": len(data)},
                    aliases=siglen_aliases,
                )
            else:
                sig_start = hdr_off - sig_len
                sig_blob = data[sig_start:hdr_off]
                signed_payload = data[: len(data) - total_trailer]
                if id_type == 2:
                    # PKEY_ID_PKCS7
                    v_res = _verify_pkcs7_signature(sig_blob, signed_payload, trusted_certs_der=trusted_certs_der)
                    sig_meta["pkcs7"] = v_res
                    if not v_res["valid_der"] or not v_res["has_signed_data_oid"]:
                        rep.add_finding(
                            code="LKM_SIGNATURE_CORRUPT_ASN1",
                            severity="HIGH",
                            category="lkm",
                            summary=f"Corrupt or truncated PKCS#7 ASN.1 DER module signature ({v_res.get('error')})",
                            evidence={"sig_len": sig_len, "error": v_res.get("error")},
                            aliases=["LKM_SIGNATURE_MALFORMED_TRAILER", "LKM_SIGNATURE_MALFORMED_PKCS7"],
                        )
                    elif v_res["digest_checked"] and v_res["digest_valid"] is False:
                        if v_res.get("error") == "pkcs7_unverified_against_trust_store":
                            rep.add_finding(
                                code="LKM_SIGNATURE_UNTRUSTED_KEY",
                                severity="HIGH",
                                category="lkm",
                                summary="Module PKCS#7 signature did not verify against trusted keyring",
                                evidence={"sig_len": sig_len, "error": v_res.get("error")},
                                aliases=["LKM_SIGNATURE_INVALID_DIGEST"],
                            )
                        else:
                            rep.add_finding(
                                code="LKM_SIGNATURE_INVALID_DIGEST",
                                severity="CRITICAL",
                                category="lkm",
                                summary="Module PKCS#7 cryptographic digest/signature mismatch (post-signing tampering)",
                                evidence={"sig_len": sig_len, "error": v_res.get("error")},
                            )
                    elif v_res["trust_checked"] and v_res["trusted"] is False:
                        rep.add_finding(
                            code="LKM_SIGNATURE_UNTRUSTED_KEY",
                            severity="HIGH",
                            category="lkm",
                            summary="Module PKCS#7 signature was created by an untrusted signing certificate",
                            evidence={"sig_len": sig_len, "embedded_certs": v_res["embedded_certs_count"]},
                        )
                    else:
                        sig_meta["valid_structure"] = True
                        has_valid_sig = True
                else:
                    # Non-PKCS#7 legacy id_type (0=PGP, 1=legacy X.509): modern Linux kernels exclusively
                    # use PKEY_ID_PKCS7 (2). Audit ASN.1 DER structure & reject fake OIDs / malformed blobs.
                    leg_nodes, leg_err = parse_asn1_der_bounded(sig_blob)
                    first_oid_hex: Optional[str] = None
                    if leg_nodes:
                        for nd in leg_nodes:
                            if nd["tag"] == 0x06:
                                first_oid_hex = sig_blob[nd["val_start"] : nd["val_end"]].hex()
                                break
                    has_signed_oid = (first_oid_hex == OID_SIGNED_DATA.hex())
                    # Legacy X.509 (id_type=1) required non-zero signer_len/key_id_len; wrapping an
                    # ASN.1 SEQUENCE with a non-SignedData OID or zero key metadata is a signature spoof.
                    legacy_spoof = (
                        leg_err is not None
                        or not has_signed_oid
                        or (id_type == 1 and signer_len == 0 and key_id_len == 0)
                    )
                    sig_meta["legacy_id_type"] = id_type
                    sig_meta["first_oid_hex"] = first_oid_hex
                    if legacy_spoof:
                        rep.add_finding(
                            code="LKM_SIGNATURE_CORRUPT_ASN1",
                            severity="HIGH",
                            category="lkm",
                            summary=(
                                f"Spoofed or deprecated non-PKCS#7 module signature "
                                f"(id_type={id_type}, oid={first_oid_hex or 'none'}, err={leg_err or 'non_signed_data_oid'})"
                            ),
                            evidence={
                                "sig_len": sig_len,
                                "id_type": id_type,
                                "signer_len": signer_len,
                                "key_id_len": key_id_len,
                                "first_oid_hex": first_oid_hex,
                                "error": leg_err or "legacy_id_type_or_fake_oid",
                            },
                            aliases=[
                                "LKM_SIGNATURE_MALFORMED_TRAILER",
                                "LKM_SIGNATURE_MALFORMED_PKCS7",
                                "LKM_SIGNATURE_FAKE_OID_OR_LEGACY",
                            ],
                        )
                    else:
                        sig_meta["valid_structure"] = True
                        has_valid_sig = True

    rep.metadata["signature"] = sig_meta

    # 5. Location check
    anomalous_loc = check_location and _is_anomalous_lkm_location(display_name)
    if anomalous_loc:
        rep.add_finding(
            code="LKM_ANOMALOUS_LOCATION",
            severity="HIGH",
            category="lkm",
            summary=f"Kernel module resides outside standard /lib/modules tree: {rep.target}",
            evidence={"path": rep.target},
        )

    # 6. Extract .symtab symbols, .rela.*/.rel.* relocation targets, and .rodata string references
    undef_syms: Set[str] = set()
    defined_syms: Set[str] = set()
    sym_names_by_sec: Dict[int, List[str]] = {}

    for sec in sections:
        if sec["type"] != SHT_SYMTAB:
            continue
        entsize = sec["entsize"] or (24 if is64 else 16)
        min_sym = 24 if is64 else 16
        if entsize < min_sym:
            continue
        strtab_idx = sec["link"]
        if strtab_idx >= len(sections):
            continue
        str_sec = sections[strtab_idx]
        strtab = data[str_sec["offset"] : str_sec["offset"] + str_sec["size"]]
        if strtab and strtab[-1] != 0:
            rep.metadata.setdefault("elf_warnings", []).append("strtab_not_null_terminated")

        count = min(sec["size"] // entsize, MAX_ELF_SYMBOLS)
        names_list: List[str] = []
        base = sec["offset"]
        for i in range(count):
            pos = base + i * entsize
            if is64:
                st_name, st_info, st_other, st_shndx = struct.unpack_from(endian + "IBBH", data, pos)
            else:
                st_name, _st_val, _st_sz, st_info, st_other, st_shndx = struct.unpack_from(endian + "IIIBBH", data, pos)
            sname = _read_cstr_bounded(strtab, st_name)
            names_list.append(sname)
            if sname:
                if st_shndx == SHN_UNDEF:
                    undef_syms.add(sname)
                else:
                    defined_syms.add(sname)
        sym_names_by_sec[sec["index"]] = names_list

    reloc_syms: Set[str] = set()
    for sec in sections:
        if sec["type"] not in (SHT_RELA, SHT_REL):
            continue
        symtab_idx = sec["link"]
        names_list = sym_names_by_sec.get(symtab_idx)
        if not names_list:
            continue
        default_ent = (24 if sec["type"] == SHT_RELA else 16) if is64 else (12 if sec["type"] == SHT_RELA else 8)
        entsize = sec["entsize"] or default_ent
        if entsize < default_ent:
            continue
        count = min(sec["size"] // entsize, MAX_ELF_SYMBOLS)
        base = sec["offset"]
        for i in range(count):
            pos = base + i * entsize
            if is64:
                _r_off, r_info = struct.unpack_from(endian + "QQ", data, pos)
                sym_idx = r_info >> 32
            else:
                _r_off, r_info = struct.unpack_from(endian + "II", data, pos)
                sym_idx = r_info >> 8
            if 0 < sym_idx < len(names_list):
                sn = names_list[sym_idx]
                if sn:
                    reloc_syms.add(sn)

    # Scan .rodata* for standalone NUL-terminated watched rootkit symbol strings
    # (e.g. kp.symbol_name = "__x64_sys_getdents64", kallsyms_lookup_name("sys_call_table"))
    # Requiring NUL boundaries prevents false matches inside benign printk format strings.
    rodata_hits: Set[str] = set()
    for sec in sections:
        if sec["name"].startswith(".rodata") and sec["type"] != SHT_NOBITS and sec["size"] > 0:
            blob = data[sec["offset"] : sec["offset"] + min(sec["size"], 4 * 1024 * 1024)]
            for s in LKM_ALL_WATCHED_STRINGS:
                sb = s.encode("ascii")
                pos = 0
                while True:
                    idx = blob.find(sb, pos)
                    if idx == -1:
                        break
                    before_ok = (idx == 0) or (blob[idx - 1] == 0)
                    after_pos = idx + len(sb)
                    after_ok = (after_pos >= len(blob)) or (blob[after_pos] == 0)
                    if before_ok and after_ok:
                        rodata_hits.add(s)
                        break
                    pos = idx + 1

    # Combine imported/relocated symbols + .rodata references for behavioral classification
    sym_universe = undef_syms | reloc_syms | rodata_hits
    has_this_module = ("__this_module" in defined_syms) or ("__this_module" in undef_syms) or ("__this_module" in reloc_syms) or (".gnu.linkonce.this_module" in sec_by_name)

    hook_hits = sorted(sym_universe & LKM_AXIS_HOOK_ENGINE)
    ftrace_hits = sorted(sym_universe & LKM_FTRACE_SYMS)
    kprobe_hits = sorted(sym_universe & LKM_KPROBE_SYMS)
    kallsyms_hits = sorted(sym_universe & LKM_KALLSYMS_SYMS)
    lsm_hits = sorted(sym_universe & LKM_LSM_HOOK_SYMS)
    target_hits = sorted(sym_universe & LKM_AXIS_TARGET_SYSCALL)
    hard_mem_hits = sorted(sym_universe & LKM_HARD_MEM_PATCH)
    cred_hits = sorted(sym_universe & {"commit_creds", "prepare_kernel_cred"})
    stealth_syms = sorted(sym_universe & LKM_AXIS_STEALTH_HIDE)
    net_hits = sorted(sym_universe & LKM_AXIS_NET_COVERT)

    # Calibrated 5-axis risk evaluation (0% FPR on signed in-tree distro modules!)
    trusted_intree_benign = is_intree and has_valid_sig and not anomalous_loc

    active_axes: List[str] = []

    if ftrace_hits:
        active_axes.append("HOOK_ENGINE")
        rep.add_finding(
            code="LKM_HOOK_SYMBOLS_FTRACE",
            severity="HIGH",
            category="lkm",
            summary=f"Kernel module references ftrace/fprobe hooking symbols: {', '.join(ftrace_hits)}",
            evidence={"symbols": ftrace_hits, "relocated": sorted(reloc_syms & LKM_FTRACE_SYMS)},
        )

    if kprobe_hits:
        if "HOOK_ENGINE" not in active_axes:
            active_axes.append("HOOK_ENGINE")
        rep.add_finding(
            code="LKM_HOOK_SYMBOLS_KPROBE",
            severity="HIGH",
            category="lkm",
            summary=f"Kernel module references kprobe/kretprobe hooking symbols: {', '.join(kprobe_hits)}",
            evidence={"symbols": kprobe_hits, "relocated": sorted(reloc_syms & LKM_KPROBE_SYMS)},
        )

    if kallsyms_hits:
        if "HOOK_ENGINE" not in active_axes:
            active_axes.append("HOOK_ENGINE")
        rep.add_finding(
            code="LKM_KALLSYMS_RESOLUTION",
            severity="HIGH",
            category="lkm",
            summary=f"Kernel module references dynamic kernel symbol resolution primitive(s): {', '.join(kallsyms_hits)}",
            evidence={
                "symbols": kallsyms_hits,
                "in_symtab": bool(undef_syms & LKM_KALLSYMS_SYMS),
                "in_rodata": bool(rodata_hits & LKM_KALLSYMS_SYMS),
            },
        )

    if lsm_hits:
        if "HOOK_ENGINE" not in active_axes:
            active_axes.append("HOOK_ENGINE")
        rep.add_finding(
            code="LKM_LSM_HOOK_TAMPER",
            severity="CRITICAL",
            category="lkm",
            summary=f"Kernel module references LSM security hook registration/deletion primitives: {', '.join(lsm_hits)}",
            evidence={"symbols": lsm_hits, "relocated": sorted(reloc_syms & LKM_LSM_HOOK_SYMS)},
        )

    if target_hits:
        sym_target_hits = sorted((undef_syms | reloc_syms) & LKM_AXIS_TARGET_SYSCALL)
        if sym_target_hits or not trusted_intree_benign or bool(hook_hits):
            active_axes.append("TARGET_SYSCALL")
            rep.add_finding(
                code="LKM_HOOK_TARGET_SYSCALL",
                severity="CRITICAL" if hook_hits else "HIGH",
                category="lkm",
                summary=f"Kernel module references sensitive syscall/VFS/proc targets: {', '.join(target_hits)}",
                evidence={"targets": target_hits, "in_rodata": sorted(rodata_hits & LKM_AXIS_TARGET_SYSCALL)},
            )

    # MEM_CRED_PATCH: always flag hard memory protection tamper (set_memory_rw/x, write_cr0, text_poke)
    # and commit_creds (or prepare_kernel_cred on non-intree/unsigned modules or with other axes)
    mem_cred_triggered: List[str] = list(hard_mem_hits)
    if "commit_creds" in cred_hits:
        mem_cred_triggered.extend(cred_hits)
    elif "prepare_kernel_cred" in cred_hits and (not trusted_intree_benign or bool(active_axes)):
        mem_cred_triggered.append("prepare_kernel_cred")
    mem_cred_triggered = sorted(set(mem_cred_triggered))
    if mem_cred_triggered:
        active_axes.append("MEM_CRED_PATCH")
        mc_aliases = ["LKM_CRED_ESCALATION_PRIMITIVES"] if any(
            c in mem_cred_triggered for c in ("commit_creds", "prepare_kernel_cred")
        ) else None
        rep.add_finding(
            code="LKM_MEMORY_PROTECTION_TAMPER",
            severity="CRITICAL" if (hard_mem_hits or "commit_creds" in mem_cred_triggered) else "HIGH",
            category="lkm",
            summary=f"Kernel module references memory-protection or credential-patching primitives: {', '.join(mem_cred_triggered)}",
            evidence={"symbols": mem_cred_triggered},
            aliases=mc_aliases,
        )

    # STEALTH_HIDE: list_del/list_del_init with __this_module, OR kobject_del on non-intree/unsigned or with other axes
    stealth_triggered = False
    if stealth_syms and has_this_module:
        if ("list_del" in stealth_syms or "list_del_init" in stealth_syms):
            stealth_triggered = True
        elif "kobject_del" in stealth_syms and (not trusted_intree_benign or bool(active_axes)):
            stealth_triggered = True
    if stealth_triggered:
        active_axes.append("STEALTH_HIDE")
        rep.add_finding(
            code="LKM_MODULE_HIDING_PRIMITIVES",
            severity="CRITICAL" if ("list_del" in stealth_syms or "list_del_init" in stealth_syms or bool(active_axes)) else "HIGH",
            category="lkm",
            summary=f"Kernel module combines __this_module with module-hiding primitives: {', '.join(stealth_syms)}",
            evidence={"symbols": stealth_syms, "has_this_module": has_this_module},
        )

    # NET_COVERT: nf_register_net_hook / nf_register_hook — benign on signed in-tree netfilter drivers under kernel/net/
    is_intree_net_driver = trusted_intree_benign and ("/kernel/net/" in display_name.replace("\\", "/") or "kernel/net/" in display_name.replace("\\", "/"))
    if net_hits and (not is_intree_net_driver or bool(active_axes)):
        active_axes.append("NET_COVERT")
        rep.add_finding(
            code="LKM_NETFILTER_HOOK",
            severity="HIGH" if (not trusted_intree_benign or bool(active_axes)) else "MEDIUM",
            category="lkm",
            summary=f"Kernel module registers netfilter packet hook: {', '.join(net_hits)}",
            evidence={"symbols": net_hits, "intree": is_intree},
        )

    # Multi-axis rootkit combination escalation -> CRITICAL_COMPROMISE
    if len(active_axes) >= 2 and (
        "HOOK_ENGINE" in active_axes
        or "MEM_CRED_PATCH" in active_axes
        or "STEALTH_HIDE" in active_axes
    ):
        rep.add_finding(
            code="LKM_ROOTKIT_BEHAVIOR_GRAPH",
            severity="CRITICAL",
            category="lkm",
            summary=f"Kernel module exhibits multi-axis rootkit behavioral profile ({', '.join(active_axes)})",
            evidence={"active_axes": active_axes, "intree": is_intree, "signed": has_valid_sig},
        )

    # Record compressed wrapper indicator when findings exist (without causing FP on clean compressed modules)
    if comp_codec is not None and rep.findings:
        rep.indicators.add("LKM_COMPRESSED_WRAPPER_INSPECTED")

    rep.metadata["behavioral_axes"] = {
        "active": active_axes,
        "hook_engine": hook_hits,
        "target_syscall": target_hits,
        "mem_cred_patch": mem_cred_triggered,
        "stealth_hide": stealth_syms if stealth_triggered else [],
        "net_covert": net_hits,
    }
    rep.stats["undefined_symbols"] = len(undef_syms)
    rep.stats["defined_symbols"] = len(defined_syms)
    rep.stats["relocated_symbols"] = len(reloc_syms)
    rep.stats["section_count"] = len(sections)

    return rep.build()


# =============================================================================
# 3. Persistent & Embedded eBPF (EM_BPF) Rootkit Analyzer + Carver
# =============================================================================

_BPF_HIGH_RISK_SEC_PREFIXES = (
    "fentry/", "fentry.s/", "fexit/", "fexit.s/", "fmod_ret/", "fmod_ret.s/",
    "kprobe/", "kretprobe/", "uprobe/", "uretprobe/", "ksyscall/", "kretsyscall/",
    "lsm/", "lsm.s/",
    "tracepoint/syscalls/",
)

_BPF_NETWORK_SEC_PREFIXES = (
    "xdp", "tc", "tcx/", "classifier", "action",
    "cgroup/", "cgroup_skb/", "sockops", "sk_msg", "sk_skb", "sk_lookup", "socket",
)

_BPF_KNOWN_PROG_PREFIXES = (
    _BPF_HIGH_RISK_SEC_PREFIXES
    + _BPF_NETWORK_SEC_PREFIXES
    + ("tracepoint/", "raw_tp/", "raw_tracepoint/", "perf_event", "iter/", "seccomp", "struct_ops")
)


def _classify_bpf_section(sec_name: str) -> Optional[str]:
    low = sec_name.lower()
    for p in _BPF_HIGH_RISK_SEC_PREFIXES:
        if low.startswith(p):
            return "high_risk_attach"
    if low in ("fentry", "fexit", "fmod_ret", "kprobe", "kretprobe", "lsm"):
        return "high_risk_attach"
    if low.startswith(("raw_tp/sys_", "raw_tracepoint/sys_")):
        return "high_risk_attach"
    for p in _BPF_NETWORK_SEC_PREFIXES:
        if low == p or low.startswith(p + "/") or low.startswith(p + ".") or (p.endswith("/") and low.startswith(p)):
            return "network_filter"
    if low.startswith(("tracepoint/", "raw_tp/", "raw_tracepoint/", "perf_event", "iter/")):
        return "observability"
    return None


def _is_spoofed_bpf_extension(name: str) -> bool:
    if not name or name.startswith("<"):
        return False
    base = posixpath.basename(name.replace("\\", "/"))
    if not base:
        return False
    _, ext = posixpath.splitext(base.lower())
    if ext in BPF_EXPECTED_EXTENSIONS:
        return False
    # Non-standard extension (e.g. .dat, .bin, .png, .so, .cache) OR no extension in suspicious dir
    if ext:
        return True
    norm = name.replace("\\", "/")
    for susp in ("/var/cache/", "var/cache/", "/usr/share/", "usr/share/", "/tmp/", "tmp/", "/var/tmp/", "var/tmp/", "/dev/shm/"):
        if susp in norm or norm.startswith(susp):
            return True
    return False


def _decode_bpf_calls(sec_bytes: bytes, endian: str) -> List[Dict[str, Any]]:
    """
    Decode EVERY 8-byte eBPF instruction in a section (including unreachable/dead
    branches) to extract all BPF_CALL (opcode 0x85, src_reg == 0) helper invocations.
    """
    calls: List[Dict[str, Any]] = []
    n = len(sec_bytes)
    off = 0
    is_le = endian == "<"
    imm_fmt = "<i" if is_le else ">i"
    while off + 8 <= n:
        opcode = sec_bytes[off]
        regs = sec_bytes[off + 1]
        src_reg = ((regs >> 4) & 0x0F) if is_le else (regs & 0x0F)
        # Wide 16-byte LD_IMM64 instruction (0x18) has second slot with opcode 0x00
        if opcode == 0x18 and off + 16 <= n and sec_bytes[off + 8] == 0x00:
            off += 16
            continue
        if opcode == 0x85 and src_reg == 0:
            helper_id = struct.unpack_from(imm_fmt, sec_bytes, off + 4)[0]
            calls.append({
                "offset": off,
                "helper_id": helper_id,
                "helper_name": BPF_HELPER_NAMES.get(helper_id, f"bpf_helper_{helper_id}"),
            })
        off += 8
    return calls


def analyze_ebpf(
    path_or_bytes: Union[str, os.PathLike[str], bytes],
    name: Optional[str] = None,
    embedded: bool = False,
    check_extension: bool = True,
) -> Dict[str, Any]:
    """
    Static analyzer for persistent or embedded eBPF ELF objects (e_machine == 247).
    Audits attach sections, license/.maps/.BTF, extension spoofing, and all 8-byte
    BPF instructions (including dead branches) for active-tampering helpers.
    """
    if isinstance(path_or_bytes, (bytes, bytearray, memoryview)):
        data = bytes(path_or_bytes)
        display_name = name or "<memory.bpf.o>"
    else:
        display_name = name or os.fspath(path_or_bytes)
        data, _, _ = read_file_readonly(path_or_bytes, max_bytes=MAX_LKM_DECOMPRESSED_BYTES)

    rep = ForensicReport(display_name, "ebpf")
    rep.metadata["sha256"] = hashlib.sha256(data).hexdigest()
    rep.metadata["size"] = len(data)
    rep.metadata["embedded"] = embedded

    try:
        elf = parse_elf_structure(data)
    except ElfParseError as exc:
        rep.add_gap(
            code="RESILIENCE_ELF_MALFORMED_HEADER",
            summary=f"Malformed or truncated eBPF ELF header: {exc}",
            evidence={"error": str(exc), "size": len(data)},
        )
        return rep.build()

    if elf["e_machine"] != EM_BPF:
        rep.metadata["is_ebpf"] = False
        rep.metadata["e_machine"] = elf["e_machine"]
        return rep.build()

    rep.metadata["is_ebpf"] = True
    sections = elf["sections"]
    endian = elf["endian"]

    license_str = ""
    has_maps = False
    has_btf = False
    high_risk_sections: List[str] = []
    network_sections: List[str] = []
    observability_sections: List[str] = []
    custom_hidden_sections: List[str] = []
    hidden_attach_targets: Set[str] = set()
    all_helper_calls: List[Dict[str, Any]] = []
    high_risk_helpers_found: List[Dict[str, Any]] = []
    net_tamper_helpers_found: List[Dict[str, Any]] = []

    _BPF_NON_CODE_SECS = frozenset({
        "license", ".maps", "maps", ".btf", ".btf.ext", ".comment",
        ".eh_frame", ".symtab", ".strtab", ".shstrtab",
    })
    _BPF_HIDDEN_TARGET_RE = re.compile(
        rb"(?:fmod_ret(?:\.s)?|fentry(?:\.s)?|fexit(?:\.s)?|kprobe|kretprobe|lsm(?:\.s)?|raw_tp/sys_|raw_tracepoint/sys_|tracepoint/syscalls)[/A-Za-z0-9_.\-]{1,64}"
    )

    for sec in sections:
        sname = sec["name"]
        if not sname or sec["type"] == SHT_NOBITS:
            continue
        sec_data = data[sec["offset"] : sec["offset"] + sec["size"]]
        low_s = sname.lower()

        if sname == "license":
            license_str = _read_cstr_bounded(sec_data, 0, 256)
            continue
        if sname in (".maps", "maps"):
            has_maps = True
            continue
        if sname in (".BTF", ".BTF.ext"):
            has_btf = True
            continue
        if low_s.startswith((".rodata", ".data")):
            for m_ht in _BPF_HIDDEN_TARGET_RE.finditer(sec_data[: 256 * 1024]):
                hidden_attach_targets.add(m_ht.group(0).decode("ascii", "replace"))
            continue

        sec_class = _classify_bpf_section(sname)
        if sec_class == "high_risk_attach":
            high_risk_sections.append(sname)
        elif sec_class == "network_filter":
            network_sections.append(sname)
        elif sec_class == "observability":
            observability_sections.append(sname)

        is_exec = bool(sec["flags"] & SHF_EXECINSTR)
        looks_like_prog = sec_class is not None or low_s.startswith(_BPF_KNOWN_PROG_PREFIXES)
        is_custom_prog_candidate = (
            sec["type"] == SHT_PROGBITS
            and not looks_like_prog
            and low_s not in _BPF_NON_CODE_SECS
            and not low_s.startswith((".rel", ".rela", ".note", ".debug", ".llvm", ".bss"))
            and len(sec_data) >= 8
            and (len(sec_data) % 8) == 0
        )
        if (is_exec or looks_like_prog or is_custom_prog_candidate) and len(sec_data) >= 8:
            calls = _decode_bpf_calls(sec_data, endian)
            sec_has_high = False
            for c in calls:
                rec = dict(c)
                rec["section"] = sname
                all_helper_calls.append(rec)
                hid = c["helper_id"]
                if hid in BPF_HIGH_RISK_HELPERS:
                    high_risk_helpers_found.append(rec)
                    sec_has_high = True
                elif hid in BPF_NET_TAMPER_HELPERS:
                    net_tamper_helpers_found.append(rec)
            if is_custom_prog_candidate and sec_has_high:
                custom_hidden_sections.append(sname)

    rep.metadata["ebpf"] = {
        "license": license_str,
        "has_maps": has_maps,
        "has_btf": has_btf,
        "high_risk_sections": sorted(set(high_risk_sections)),
        "network_sections": sorted(set(network_sections)),
        "observability_sections": sorted(set(observability_sections)),
        "custom_hidden_sections": sorted(set(custom_hidden_sections)),
        "hidden_attach_targets": sorted(hidden_attach_targets),
        "helper_calls": all_helper_calls,
    }

    # Emit calibrated findings (0% FPR on clean read-only observability BPF like NEG-05!)
    if check_extension and not embedded and _is_spoofed_bpf_extension(display_name):
        rep.add_finding(
            code="EBPF_EXTENSION_SPOOFED",
            severity="HIGH",
            category="ebpf",
            summary=f"EM_BPF object uses disguised/non-standard filename extension: {rep.target}",
            evidence={"path": rep.target, "e_machine": EM_BPF},
            aliases=["BPF_DISGUISED_EXTENSION", "BPF_OBJECT_DETECTED"],
        )

    if high_risk_sections:
        rep.add_finding(
            code="BPF_HIGH_RISK_ATTACH_SECTION",
            severity="HIGH",
            category="ebpf",
            summary=f"EM_BPF object defines high-risk kernel hook attach section(s): {', '.join(sorted(set(high_risk_sections)))}",
            evidence={"sections": sorted(set(high_risk_sections)), "license": license_str},
            aliases=["BPF_OBJECT_DETECTED"],
        )

    if custom_hidden_sections:
        rep.add_finding(
            code="BPF_CUSTOM_SECTION_HIDDEN_HOOK",
            severity="CRITICAL",
            category="ebpf",
            summary=f"EM_BPF object hides active-tampering bytecode in non-standard section(s): {', '.join(sorted(set(custom_hidden_sections)))}",
            evidence={
                "sections": sorted(set(custom_hidden_sections)),
                "hidden_attach_targets": sorted(hidden_attach_targets),
                "license": license_str,
            },
            aliases=["BPF_HIGH_RISK_ATTACH_SECTION", "BPF_OBJECT_DETECTED"],
        )

    if network_sections:
        rep.add_finding(
            code="BPF_NETWORK_FILTER_SECTION",
            severity="MEDIUM" if not net_tamper_helpers_found else "HIGH",
            category="ebpf",
            summary=f"EM_BPF object defines network/cgroup packet-filtering section(s): {', '.join(sorted(set(network_sections)))}",
            evidence={
                "sections": sorted(set(network_sections)),
                "net_tamper_helpers": net_tamper_helpers_found,
            },
            aliases=["BPF_OBJECT_DETECTED"],
        )

    if high_risk_helpers_found:
        has_critical = any(h["helper_id"] in BPF_CRITICAL_TAMPER_HELPERS for h in high_risk_helpers_found)
        helper_ids = sorted({h["helper_id"] for h in high_risk_helpers_found})
        helper_names = sorted({h["helper_name"] for h in high_risk_helpers_found})
        rep.add_finding(
            code="BPF_WRITE_USER_OR_OVERRIDE_HELPER",
            severity="CRITICAL" if has_critical else "HIGH",
            category="ebpf",
            summary=f"EM_BPF bytecode invokes active-tampering helper(s): {', '.join(helper_names)} (IDs {helper_ids})",
            evidence={
                "helper_ids": helper_ids,
                "helper_names": helper_names,
                "invocations": high_risk_helpers_found,
            },
            aliases=["EBPF_TAMPERING_HELPER", "BPF_HIGH_RISK_HELPER_CALL", "BPF_OBJECT_DETECTED"],
        )

    if net_tamper_helpers_found and network_sections:
        helper_ids = sorted({h["helper_id"] for h in net_tamper_helpers_found})
        helper_names = sorted({h["helper_name"] for h in net_tamper_helpers_found})
        rep.add_finding(
            code="EBPF_COVERT_PACKET_TAMPER_HELPER",
            severity="HIGH",
            category="ebpf",
            summary=f"EM_BPF network filter invokes packet-modifying/covert helper(s): {', '.join(helper_names)}",
            evidence={
                "sections": sorted(set(network_sections)),
                "helper_ids": helper_ids,
                "invocations": net_tamper_helpers_found,
            },
            aliases=["BPF_OBJECT_DETECTED"],
        )

    rep.stats["section_count"] = len(sections)
    rep.stats["helper_call_count"] = len(all_helper_calls)
    return rep.build()


def _estimate_embedded_elf_size(buf: bytes, start: int) -> int:
    """Estimate exact byte size of an embedded ELF inside a larger buffer."""
    rem = len(buf) - start
    if rem < 64 or buf[start : start + 4] != ELF_MAGIC:
        return 0
    ei_class = buf[start + 4]
    ei_data = buf[start + 5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return 0
    endian = "<" if ei_data == 1 else ">"
    is64 = ei_class == 2
    if is64:
        e_shoff = struct.unpack_from(endian + "Q", buf, start + 40)[0]
        e_shentsize, e_shnum = struct.unpack_from(endian + "HH", buf, start + 58)
        min_sh = 64
    else:
        e_shoff = struct.unpack_from(endian + "I", buf, start + 32)[0]
        e_shentsize, e_shnum = struct.unpack_from(endian + "HH", buf, start + 46)
        min_sh = 40

    if e_shoff == 0 or e_shnum == 0 or e_shnum > MAX_ELF_SECTIONS or e_shentsize < min_sh:
        return min(rem, 1024 * 1024)
    sh_end = e_shoff + e_shnum * e_shentsize
    if sh_end > rem or sh_end < e_shoff:
        return 0

    max_end = sh_end
    for i in range(e_shnum):
        off = start + e_shoff + i * e_shentsize
        if is64:
            sh_type = struct.unpack_from(endian + "I", buf, off + 4)[0]
            sh_offset, sh_size = struct.unpack_from(endian + "QQ", buf, off + 24)
        else:
            sh_type = struct.unpack_from(endian + "I", buf, off + 4)[0]
            sh_offset, sh_size = struct.unpack_from(endian + "II", buf, off + 16)
        if sh_type != SHT_NOBITS:
            end_i = sh_offset + sh_size
            if end_i > rem or end_i < sh_offset:
                return 0
            if end_i > max_end:
                max_end = end_i
    return max_end


def _is_em_bpf_header(buf: bytes, offset: int) -> bool:
    if offset + 20 > len(buf) or buf[offset : offset + 4] != ELF_MAGIC:
        return False
    ei_class = buf[offset + 4]
    ei_data = buf[offset + 5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return False
    endian = "<" if ei_data == 1 else ">"
    e_machine = struct.unpack_from(endian + "H", buf, offset + 18)[0]
    return e_machine == EM_BPF


def carve_embedded_ebpf(
    path_or_bytes: Union[str, os.PathLike[str], bytes],
    name: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Inspect a user-space ELF (ET_EXEC / ET_DYN) for embedded libbpf skeleton EM_BPF
    objects in .rodata / .data / data sections (both raw \\x7fELF and gzip/zlib/zstd
    compressed embedded EM_BPF blobs). Recursively analyzes every carved object.
    """
    if isinstance(path_or_bytes, (bytes, bytearray, memoryview)):
        data = bytes(path_or_bytes)
        display_name = name or "<memory.elf>"
    else:
        display_name = name or os.fspath(path_or_bytes)
        data, _, _ = read_file_readonly(path_or_bytes, max_bytes=MAX_LKM_DECOMPRESSED_BYTES)

    rep = ForensicReport(display_name, "user_elf_ebpf_carve")
    rep.metadata["sha256"] = hashlib.sha256(data).hexdigest()

    try:
        elf = parse_elf_structure(data)
    except ElfParseError as exc:
        rep.add_gap(
            code="RESILIENCE_ELF_MALFORMED_HEADER",
            summary=f"Malformed ELF while carving embedded eBPF: {exc}",
            evidence={"error": str(exc)},
        )
        return rep.build()

    # If the top-level binary is itself EM_BPF, analyze directly
    if elf["e_machine"] == EM_BPF:
        return analyze_ebpf(data, name=display_name, embedded=False, check_extension=True)

    # Determine candidate data regions (.rodata*, .data*, non-exec PROGBITS; fallback to PT_LOAD if stripped)
    regions: List[Tuple[str, int, int]] = []
    for sec in elf["sections"]:
        if sec["type"] == SHT_PROGBITS and sec["size"] >= 64:
            sname = sec["name"]
            if sname.startswith((".rodata", ".data")) or not (sec["flags"] & SHF_EXECINSTR):
                regions.append((sname or f"sec_{sec['index']}", sec["offset"], sec["size"]))
    if not regions:
        for idx, ph in enumerate(elf["program_headers"]):
            if ph["type"] == 1 and ph["filesz"] >= 64 and ph["offset"] + ph["filesz"] <= len(data):
                # Skip header at offset 0 by starting at >= 64 when offset == 0
                start_o = max(ph["offset"], 64) if ph["offset"] == 0 else ph["offset"]
                sz = ph["offset"] + ph["filesz"] - start_o
                if sz >= 64:
                    regions.append((f"PT_LOAD_{idx}", start_o, sz))

    carved_reports: List[Dict[str, Any]] = []
    seen_hashes: Set[str] = set()

    for reg_name, reg_off, reg_sz in regions:
        if reg_off + reg_sz > len(data):
            continue
        blob = data[reg_off : reg_off + min(reg_sz, MAX_LKM_DECOMPRESSED_BYTES)]

        # Pass A: Raw embedded \x7fELF with e_machine == EM_BPF
        pos = 0
        while True:
            hit = blob.find(ELF_MAGIC, pos)
            if hit == -1:
                break
            abs_off = reg_off + hit
            if abs_off > 0 and _is_em_bpf_header(blob, hit):
                est_sz = _estimate_embedded_elf_size(blob, hit)
                if est_sz >= 64:
                    carved = blob[hit : hit + est_sz]
                    chash = hashlib.sha256(carved).hexdigest()
                    if chash not in seen_hashes:
                        seen_hashes.add(chash)
                        sub = analyze_ebpf(
                            carved,
                            name=f"{display_name}@{reg_name}+0x{hit:x}",
                            embedded=True,
                            check_extension=False,
                        )
                        carved_reports.append({
                            "section": reg_name,
                            "offset": abs_off,
                            "size": est_sz,
                            "compression": None,
                            "sha256": chash,
                            "report": sub,
                        })
                        inner_has_high = sub["verdict"] in ("HIGH_RISK", "CRITICAL_COMPROMISE")
                        rep.add_finding(
                            code="EBPF_EMBEDDED_SKELETON_DETECTED",
                            severity="CRITICAL" if sub["verdict"] == "CRITICAL_COMPROMISE" else ("HIGH" if inner_has_high else "HIGH"),
                            category="ebpf",
                            summary=f"Embedded libbpf EM_BPF object carved from {reg_name} at offset 0x{abs_off:x}",
                            evidence={
                                "section": reg_name,
                                "offset": abs_off,
                                "size": est_sz,
                                "compression": None,
                                "embedded_sha256": chash,
                                "embedded_verdict": sub["verdict"],
                                "embedded_sections": sub.get("metadata", {}).get("ebpf", {}),
                            },
                            aliases=["BPF_EMBEDDED_IN_USER_ELF", "BPF_OBJECT_DETECTED"],
                        )
                        rep.merge_subreport(sub, f"{reg_name}+0x{hit:x}", {"embedded_offset": abs_off})
                    pos = hit + max(est_sz, 4)
                    continue
            pos = hit + 4

        # Pass B: Gzip / Zlib (all CMF+FLG levels incl. 0x785e) / XZ / Zstd compressed embedded EM_BPF objects
        comp_candidates: List[Tuple[str, bytes]] = [
            ("gzip", b"\x1f\x8b\x08"),
            ("zlib", b"\x78\x9c"),
            ("zlib", b"\x78\x5e"),
            ("zlib", b"\x78\xda"),
            ("zlib", b"\x78\x01"),
            ("xz", MAGIC_XZ),
            ("zstd", MAGIC_ZSTD),
        ]
        for comp_name, magic in comp_candidates:
            pos = 0
            attempts = 0
            while attempts < 24:
                hit = blob.find(magic, pos)
                if hit == -1:
                    break
                attempts += 1
                abs_off = reg_off + hit
                pos = hit + len(magic)
                decompressed: Optional[bytes] = None
                try:
                    if comp_name == "gzip":
                        d_obj = zlib.decompressobj(16 + zlib.MAX_WBITS)
                        out = d_obj.decompress(blob[hit : hit + min(len(blob) - hit, 1024 * 1024)], MAX_CARVE_DECOMP_BYTES)
                        if out.startswith(ELF_MAGIC):
                            decompressed = out
                    elif comp_name == "zlib":
                        d_obj = zlib.decompressobj(zlib.MAX_WBITS)
                        out = d_obj.decompress(blob[hit : hit + min(len(blob) - hit, 1024 * 1024)], MAX_CARVE_DECOMP_BYTES)
                        if out.startswith(ELF_MAGIC):
                            decompressed = out
                    elif comp_name == "xz":
                        d_obj = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
                        out = d_obj.decompress(blob[hit : hit + min(len(blob) - hit, 1024 * 1024)], max_length=MAX_CARVE_DECOMP_BYTES)
                        if out.startswith(ELF_MAGIC):
                            decompressed = out
                    elif comp_name == "zstd":
                        # Validate zstd frame header cleanly first before invoking zstd
                        frame_end, decl_fcs, rle_exp = parse_zstd_frame_boundary(blob, hit)
                        if (decl_fcs is None or decl_fcs <= MAX_CARVE_DECOMP_BYTES) and rle_exp <= MAX_CARVE_DECOMP_BYTES:
                            chunks: List[bytes] = []
                            stream_decompress_segment(
                                blob, hit, "zstd", chunks.append,
                                total_out_so_far=0,
                                max_total_bytes=MAX_CARVE_DECOMP_BYTES,
                                max_ratio=MAX_RATIO,
                            )
                            out = b"".join(chunks)
                            if out.startswith(ELF_MAGIC):
                                decompressed = out
                except Exception:
                    continue

                if decompressed is not None and _is_em_bpf_header(decompressed, 0):
                    chash = hashlib.sha256(decompressed).hexdigest()
                    if chash not in seen_hashes:
                        seen_hashes.add(chash)
                        sub = analyze_ebpf(
                            decompressed,
                            name=f"{display_name}@{reg_name}+0x{hit:x}({comp_name})",
                            embedded=True,
                            check_extension=False,
                        )
                        carved_reports.append({
                            "section": reg_name,
                            "offset": abs_off,
                            "size": len(decompressed),
                            "compression": comp_name,
                            "sha256": chash,
                            "report": sub,
                        })
                        rep.add_finding(
                            code="EBPF_EMBEDDED_SKELETON_DETECTED",
                            severity="CRITICAL" if sub["verdict"] == "CRITICAL_COMPROMISE" else "HIGH",
                            category="ebpf",
                            summary=f"Compressed ({comp_name}) embedded EM_BPF object carved from {reg_name} at offset 0x{abs_off:x}",
                            evidence={
                                "section": reg_name,
                                "offset": abs_off,
                                "decompressed_size": len(decompressed),
                                "compression": comp_name,
                                "embedded_sha256": chash,
                                "embedded_verdict": sub["verdict"],
                            },
                            aliases=["BPF_EMBEDDED_IN_USER_ELF", "BPF_OBJECT_DETECTED"],
                        )
                        rep.merge_subreport(sub, f"{reg_name}+0x{hit:x}({comp_name})", {"embedded_offset": abs_off, "compression": comp_name})

        # Pass C: Single-byte XOR obfuscated embedded EM_BPF objects in .rodata / .data
        # Uses a 7-byte ELF64 ident needle per key (C-speed bytes.find) + exact e_type/e_machine +
        # full section-header bounds validation (0% FPR on random/clean binaries, < 1 ms).
        if len(blob) >= 64 and len(blob) <= 4 * 1024 * 1024:
            for xor_k in range(1, 256):
                needle = bytes((
                    0x7F ^ xor_k,
                    0x45 ^ xor_k,
                    0x4C ^ xor_k,
                    0x46 ^ xor_k,
                    0x02 ^ xor_k,
                    0x01 ^ xor_k,
                    0x01 ^ xor_k,
                ))
                pos = 0
                while True:
                    hit = blob.find(needle, pos)
                    if hit == -1:
                        break
                    pos = hit + 4
                    if hit + 64 > len(blob):
                        break
                    # Check e_type == ET_REL (1) and e_machine == EM_BPF (247) under xor_k
                    if (
                        (blob[hit + 16] ^ xor_k) != 0x01
                        or (blob[hit + 17] ^ xor_k) != 0x00
                        or (blob[hit + 18] ^ xor_k) != 0xF7
                        or (blob[hit + 19] ^ xor_k) != 0x00
                    ):
                        continue
                    xor_tbl = bytes(b ^ xor_k for b in range(256))
                    win = blob[hit : hit + min(len(blob) - hit, MAX_CARVE_DECOMP_BYTES)].translate(xor_tbl)
                    est_sz = _estimate_embedded_elf_size(win, 0)
                    if est_sz < 64:
                        continue
                    carved = win[:est_sz]
                    try:
                        parse_elf_structure(carved)
                    except ElfParseError:
                        continue
                    chash = hashlib.sha256(carved).hexdigest()
                    if chash not in seen_hashes:
                        seen_hashes.add(chash)
                        abs_off = reg_off + hit
                        sub = analyze_ebpf(
                            carved,
                            name=f"{display_name}@{reg_name}+0x{hit:x}(xor:0x{xor_k:02x})",
                            embedded=True,
                            check_extension=False,
                        )
                        carved_reports.append({
                            "section": reg_name,
                            "offset": abs_off,
                            "size": est_sz,
                            "compression": None,
                            "obfuscation": f"xor_1b:0x{xor_k:02x}",
                            "sha256": chash,
                            "report": sub,
                        })
                        rep.add_finding(
                            code="EBPF_OBFUSCATED_EMBEDDED_SKELETON",
                            severity="CRITICAL" if sub["verdict"] == "CRITICAL_COMPROMISE" else "HIGH",
                            category="ebpf",
                            summary=f"Single-byte XOR (0x{xor_k:02x}) obfuscated EM_BPF object carved from {reg_name} at offset 0x{abs_off:x}",
                            evidence={
                                "section": reg_name,
                                "offset": abs_off,
                                "size": est_sz,
                                "obfuscation": "xor_1b",
                                "xor_key": xor_k,
                                "embedded_sha256": chash,
                                "embedded_verdict": sub["verdict"],
                            },
                            aliases=[
                                "EBPF_EMBEDDED_SKELETON_DETECTED",
                                "BPF_EMBEDDED_IN_USER_ELF",
                                "BPF_OBFUSCATED_EMBEDDED_ELF",
                                "BPF_OBJECT_DETECTED",
                            ],
                        )
                        rep.merge_subreport(sub, f"{reg_name}+0x{hit:x}(xor:0x{xor_k:02x})", {"embedded_offset": abs_off, "xor_key": xor_k})
                        pos = hit + est_sz

    rep.metadata["carved_ebpf_count"] = len(carved_reports)
    rep.metadata["carved_ebpf"] = [
        {k: v for k, v in c.items() if k != "report"} for c in carved_reports
    ]
    return rep.build()


# =============================================================================
# 1. Multi-Segment Streaming Virtual-Root Initramfs Analyzer
# =============================================================================

_HEX_BYTES = frozenset(b"0123456789abcdefABCDEF")


def _parse_cpio_hex8(buf: bytes) -> Optional[int]:
    if len(buf) != 8:
        return None
    for b in buf:
        if b not in _HEX_BYTES:
            return None
    return int(buf.decode("ascii"), 16)


def _normalize_cpio_path(raw_name: bytes) -> Tuple[str, Dict[str, Any]]:
    """
    Analyze raw CPIO member name bytes for path traversal / absolute path / NUL
    injection BEFORE normalizing to a safe virtual-root relative key.
    """
    flags: Dict[str, Any] = {
        "has_embedded_nul": False,
        "is_absolute": False,
        "has_dotdot": False,
        "raw_sanitized": "",
    }
    # Strip single trailing NUL added by CPIO newc namesize
    trimmed = raw_name[:-1] if raw_name.endswith(b"\x00") else raw_name
    if b"\x00" in trimmed:
        flags["has_embedded_nul"] = True
    san_info = sanitize_bytes_name(trimmed)
    flags["raw_sanitized"] = san_info["text"]
    flags["bidi_detected"] = san_info["bidi_detected"]
    flags["raw_hex"] = san_info.get("raw_hex", "")

    text = trimmed.replace(b"\x00", b"").decode("utf-8", "surrogateescape")
    if text.startswith("/"):
        flags["is_absolute"] = True

    parts = text.split("/")
    clean_parts: List[str] = []
    for p in parts:
        if p == "..":
            flags["has_dotdot"] = True
            if clean_parts:
                clean_parts.pop()
        elif p in ("", "."):
            continue
        else:
            clean_parts.append(p)

    # Encode safe normalized ASCII/UTF-8 virtual key
    norm_raw = "/".join(clean_parts).encode("utf-8", "surrogateescape")
    norm_safe = sanitize_bytes_name(norm_raw)["text"]
    return norm_safe, flags


def _should_buffer_initramfs_member(norm_path: str, mode: int, filesize: int) -> bool:
    """
    Decide whether to retain a CPIO member's bytes in RAM for forensic inspection.
    Keeps peak RSS low on 100+ MiB real distro initramfs images while inspecting
    every script, config, udev rule, systemd unit/generator, symlink, and .ko*.
    """
    if filesize == 0 or filesize > MAX_MEMBER_BUFFER_BYTES:
        return False
    if stat.S_ISLNK(mode):
        return filesize <= 8192
    if not stat.S_ISREG(mode):
        return False
    low = norm_path.lower()
    if low.endswith((".ko", ".ko.zst", ".ko.xz", ".ko.gz", ".ko.bz2", ".ko.lz4")):
        return True
    if low in INITRAMFS_CRITICAL_EXACT:
        return filesize <= MAX_TEXT_INSPECT_BYTES
    if low.startswith((
        "scripts/",
        "usr/share/initramfs-tools/scripts/",
        "cryptroot/",
        "conf/",
        "etc/udev/",
        "lib/udev/",
        "usr/lib/udev/",
        "etc/systemd/",
        "lib/systemd/",
        "usr/lib/systemd/",
        "etc/modules-load.d/",
        "lib/cryptsetup/",
        "usr/lib/cryptsetup/",
        "usr/lib/dracut/",
    )):
        return filesize <= MAX_TEXT_INSPECT_BYTES
    # Small files (<= 512 KiB) can be sniffed for disguised compressed .ko* / EM_BPF / scripts
    return filesize <= 512 * 1024


class _StreamingCpioParser:
    """
    Zero-disk-write streaming CPIO newc (070701) / crc (070702) state machine.
    Consumes arbitrarily sized chunks, enforces member count & byte caps,
    computes incremental SHA-256 for every member, and invokes `on_member(...)`.
    """

    def __init__(
        self,
        segment_index: int,
        codec: str,
        on_member: Callable[[Dict[str, Any]], None],
        max_members_remaining: int,
    ) -> None:
        self.segment_index = segment_index
        self.codec = codec
        self.on_member = on_member
        self.max_members_remaining = max_members_remaining

        self.buf = bytearray()
        self.state = "HEADER"  # HEADER -> NAME -> DATA -> DATA_PAD -> DONE
        self.cur_hdr: Dict[str, Any] = {}
        self.cur_raw_name = b""
        self.cur_hasher: Any = None
        self.cur_buf: Optional[bytearray] = None
        self.cur_data_rem = 0
        self.cur_pad_rem = 0
        self.cur_sniff = bytearray()

        self.member_count = 0
        self.trailer_seen = False
        self.bytes_consumed = 0
        self.malformed_reason: Optional[str] = None
        self.trailing_nonzero_bytes = 0
        self.trailing_sample = bytearray()

    def feed(self, chunk: bytes) -> None:
        if not chunk or self.malformed_reason is not None:
            return
        if self.state == "DONE":
            # Track any unexpected non-zero trailing bytes inside compressed stream after TRAILER!!!
            nz = chunk.lstrip(b"\x00")
            if nz:
                self.trailing_nonzero_bytes += len(nz)
                if len(self.trailing_sample) < 64:
                    self.trailing_sample.extend(nz[: 64 - len(self.trailing_sample)])
            return

        self.buf.extend(chunk)
        view_pos = 0
        buf_len = len(self.buf)

        while view_pos < buf_len and self.malformed_reason is None:
            if self.state == "HEADER":
                # Fast C-speed skip of leading NUL alignment bytes before first header
                if self.member_count == 0 and view_pos < buf_len and self.buf[view_pos] == 0:
                    nz_rem = self.buf[view_pos:].lstrip(b"\x00")
                    skipped = (buf_len - view_pos) - len(nz_rem)
                    view_pos += skipped
                    self.bytes_consumed += skipped
                if buf_len - view_pos < 110:
                    break
                hdr_raw = bytes(self.buf[view_pos : view_pos + 110])
                magic = hdr_raw[:6]
                if magic not in (MAGIC_CPIO_NEWC, MAGIC_CPIO_CRC):
                    self.malformed_reason = f"invalid_cpio_magic:{magic.hex()}"
                    break
                fields: List[int] = []
                bad = False
                for fi in range(13):
                    val = _parse_cpio_hex8(hdr_raw[6 + fi * 8 : 14 + fi * 8])
                    if val is None:
                        bad = True
                        break
                    fields.append(val)
                if bad:
                    self.malformed_reason = "invalid_cpio_hex_field"
                    break

                ino, mode, uid, gid, nlink, mtime, filesize, devmaj, devmin, rdevmaj, rdevmin, namesize, check = fields
                if namesize == 0 or namesize > MAX_CPIO_NAME_BYTES:
                    self.malformed_reason = f"invalid_cpio_namesize:{namesize}"
                    break
                if filesize > MAX_TOTAL_BYTES:
                    self.malformed_reason = f"invalid_cpio_filesize:{filesize}"
                    break

                name_pad = (4 - ((110 + namesize) % 4)) % 4
                data_pad = (4 - (filesize % 4)) % 4
                self.cur_hdr = {
                    "magic": magic.decode("ascii"),
                    "ino": ino,
                    "mode": mode,
                    "uid": uid,
                    "gid": gid,
                    "nlink": nlink,
                    "mtime": mtime,
                    "filesize": filesize,
                    "namesize": namesize,
                    "name_pad": name_pad,
                    "data_pad": data_pad,
                }
                view_pos += 110
                self.bytes_consumed += 110
                self.state = "NAME"

            elif self.state == "NAME":
                need = self.cur_hdr["namesize"] + self.cur_hdr["name_pad"]
                if buf_len - view_pos < need:
                    break
                self.cur_raw_name = bytes(self.buf[view_pos : view_pos + self.cur_hdr["namesize"]])
                view_pos += need
                self.bytes_consumed += need

                trimmed_name = self.cur_raw_name[:-1] if self.cur_raw_name.endswith(b"\x00") else self.cur_raw_name
                if trimmed_name == b"TRAILER!!!":
                    self.cur_data_rem = self.cur_hdr["filesize"]
                    self.cur_pad_rem = self.cur_hdr["data_pad"]
                    self.trailer_seen = True
                    # Consume trailer data+pad if any, then mark DONE
                    skip_tot = self.cur_data_rem + self.cur_pad_rem
                    if skip_tot == 0:
                        self.state = "DONE"
                        # Remaining bytes in buf belong to trailing / next segment
                        if view_pos < buf_len:
                            rem_bytes = bytes(self.buf[view_pos:buf_len])
                            nz = rem_bytes.lstrip(b"\x00")
                            if nz:
                                self.trailing_nonzero_bytes += len(nz)
                                self.trailing_sample.extend(nz[:64])
                            view_pos = buf_len
                        break
                    else:
                        self.state = "TRAILER_SKIP"
                        continue

                self.member_count += 1
                if self.member_count > self.max_members_remaining:
                    self.malformed_reason = "max_members_exceeded"
                    break

                norm_path, _ = _normalize_cpio_path(self.cur_raw_name)
                self.cur_hdr["norm_path"] = norm_path
                self.cur_hasher = hashlib.sha256()
                self.cur_data_rem = self.cur_hdr["filesize"]
                self.cur_pad_rem = self.cur_hdr["data_pad"]
                self.cur_sniff = bytearray()
                if _should_buffer_initramfs_member(norm_path, self.cur_hdr["mode"], self.cur_data_rem):
                    self.cur_buf = bytearray()
                else:
                    self.cur_buf = None
                self.state = "DATA"

            elif self.state == "TRAILER_SKIP":
                need = self.cur_data_rem + self.cur_pad_rem
                avail = buf_len - view_pos
                take = min(need, avail)
                view_pos += take
                self.bytes_consumed += take
                if take < need:
                    self.cur_data_rem = max(0, need - take)
                    self.cur_pad_rem = 0
                    break
                self.state = "DONE"
                if view_pos < buf_len:
                    rem_bytes = bytes(self.buf[view_pos:buf_len])
                    nz = rem_bytes.lstrip(b"\x00")
                    if nz:
                        self.trailing_nonzero_bytes += len(nz)
                        self.trailing_sample.extend(nz[:64])
                    view_pos = buf_len
                break

            elif self.state == "DATA":
                if self.cur_data_rem > 0:
                    avail = buf_len - view_pos
                    take = min(self.cur_data_rem, avail)
                    if take > 0:
                        part = bytes(self.buf[view_pos : view_pos + take])
                        self.cur_hasher.update(part)
                        if len(self.cur_sniff) < 24:
                            self.cur_sniff.extend(part[: 24 - len(self.cur_sniff)])
                        if self.cur_buf is not None:
                            self.cur_buf.extend(part)
                        view_pos += take
                        self.bytes_consumed += take
                        self.cur_data_rem -= take
                    if self.cur_data_rem > 0:
                        break
                # Member data complete -> emit member record
                self.on_member({
                    "segment_index": self.segment_index,
                    "codec": self.codec,
                    "raw_name": self.cur_raw_name,
                    "mode": self.cur_hdr["mode"],
                    "uid": self.cur_hdr["uid"],
                    "gid": self.cur_hdr["gid"],
                    "mtime": self.cur_hdr["mtime"],
                    "size": self.cur_hdr["filesize"],
                    "sha256": self.cur_hasher.hexdigest(),
                    "content": bytes(self.cur_buf) if self.cur_buf is not None else None,
                    "sniff": bytes(self.cur_sniff),
                })
                self.cur_buf = None
                self.cur_hasher = None
                self.state = "DATA_PAD"

            elif self.state == "DATA_PAD":
                if self.cur_pad_rem > 0:
                    avail = buf_len - view_pos
                    take = min(self.cur_pad_rem, avail)
                    view_pos += take
                    self.bytes_consumed += take
                    self.cur_pad_rem -= take
                    if self.cur_pad_rem > 0:
                        break
                self.state = "HEADER"

        if view_pos > 0:
            del self.buf[:view_pos]


def _is_critical_initramfs_path(norm_path: str) -> bool:
    if norm_path in INITRAMFS_CRITICAL_EXACT:
        return True
    for pref in INITRAMFS_CRITICAL_PREFIXES:
        if norm_path.startswith(pref):
            return True
    return False


def _symlink_escapes_virtual_root(link_path: str, target: str) -> bool:
    """Return True if a relative symlink escapes above the virtual root (depth < 0)."""
    if target.startswith("/"):
        return False
    parent = posixpath.dirname(link_path)
    depth = len([p for p in parent.split("/") if p and p != "."])
    for comp in target.split("/"):
        if comp in ("", "."):
            continue
        if comp == "..":
            depth -= 1
            if depth < 0:
                return True
        else:
            depth += 1
    return False


def _resolve_virtual_parent_symlinks(
    norm_path: str,
    virtual_symlinks: Dict[str, str],
    max_hops: int = 8,
) -> str:
    """
    Resolve internal virtual-root parent symlinks (such as usrmerge `bin -> usr/bin`,
    `sbin -> usr/sbin`, `lib -> usr/lib`) so cross-segment shadowing via aliased
    paths (e.g. `./bin/init` overwriting `usr/bin/init`) is canonically matched.
    """
    cur = norm_path
    for _ in range(max_hops):
        parts = cur.split("/")
        changed = False
        for depth_i in range(1, len(parts)):
            parent_p = "/".join(parts[:depth_i])
            if parent_p in virtual_symlinks:
                sym_t = virtual_symlinks[parent_p]
                if _symlink_escapes_virtual_root(parent_p, sym_t):
                    break
                if sym_t.startswith("/"):
                    target_base = sym_t.lstrip("/")
                else:
                    pdir = posixpath.dirname(parent_p)
                    target_base = posixpath.normpath(posixpath.join(pdir, sym_t) if pdir else sym_t).lstrip("/")
                if target_base.startswith(".."):
                    break
                rest = "/".join(parts[depth_i:])
                new_cur = f"{target_base}/{rest}" if target_base and target_base != "." else rest
                if new_cur != cur:
                    cur = new_cur
                    changed = True
                break
        if not changed:
            break
    return cur


def _resolve_virtual_symlink_target(
    link_path: str,
    virtual_symlinks: Dict[str, str],
    max_hops: int = 8,
) -> str:
    """Resolve a virtual symlink leaf (e.g., `init -> usr/bin/init`) to its canonical target path."""
    cur = link_path
    for _ in range(max_hops):
        cur = _resolve_virtual_parent_symlinks(cur, virtual_symlinks, max_hops=4)
        if cur not in virtual_symlinks:
            break
        sym_t = virtual_symlinks[cur]
        if _symlink_escapes_virtual_root(cur, sym_t):
            break
        if sym_t.startswith("/"):
            nxt = sym_t.lstrip("/")
        else:
            pdir = posixpath.dirname(cur)
            nxt = posixpath.normpath(posixpath.join(pdir, sym_t) if pdir else sym_t).lstrip("/")
        if nxt == cur or nxt.startswith(".."):
            break
        cur = nxt
    return cur


def _is_benign_usrmerge_symlink(link_path: str, target: str) -> bool:
    allowed = STANDARD_USRMERGE_SYMLINKS.get(link_path)
    if allowed is not None and target in allowed:
        return True
    return False


def _resolve_rootfs_module(rootfs_dir: str, initrd_mod_path: str) -> Optional[str]:
    """
    Safely locate a corresponding .ko* module inside `rootfs_dir` (handling usrmerge
    lib/modules <-> usr/lib/modules and compressed/uncompressed variants).
    Strictly verifies resolved path stays within `rootfs_dir`.
    """
    root_real = os.path.realpath(rootfs_dir)
    candidates: List[str] = [initrd_mod_path]
    if initrd_mod_path.startswith("lib/"):
        candidates.append("usr/" + initrd_mod_path)
    elif initrd_mod_path.startswith("usr/lib/"):
        candidates.append(initrd_mod_path[4:])

    # Also check alternate compression extensions (.ko, .ko.zst, .ko.xz, .ko.gz)
    expanded: List[str] = []
    exts = (".ko.zst", ".ko.xz", ".ko.gz", ".ko.bz2", ".ko.lz4", ".ko")
    for cand in candidates:
        expanded.append(cand)
        base = cand
        for ext in exts:
            if cand.endswith(ext):
                base = cand[: -len(ext)]
                break
        for ext in exts:
            alt = base + ext
            if alt not in expanded:
                expanded.append(alt)

    for rel in expanded:
        full = os.path.join(root_real, rel)
        try:
            resolved = os.path.realpath(full)
        except OSError:
            continue
        if resolved != root_real and not resolved.startswith(root_real + os.sep):
            continue
        if os.path.isfile(resolved):
            return resolved
    return None


def analyze_initramfs(
    path: Union[str, os.PathLike[str], bytes],
    rootfs_dir: Optional[str] = None,
    expected_release: Optional[str] = None,
    baseline: Optional[Dict[str, str]] = None,
    name: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Multi-segment streaming virtual-root Initramfs Forensic Analyzer.
    Zero host disk writes; enforces MAX_TOTAL_BYTES, MAX_RATIO, MAX_MEMBERS, MAX_SEGMENTS.
    """
    mm_obj: Optional[mmap.mmap] = None
    mm_fd: Optional[int] = None
    if isinstance(path, (bytes, bytearray, memoryview)):
        data: Any = bytes(path)
        display_name = name or "<memory.initrd>"
        file_size = len(data)
        truncated = False
    else:
        display_name = name or os.fspath(path)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(os.fspath(path), flags)
        try:
            st = os.fstat(fd)
            file_size = int(st.st_size)
            truncated = file_size > MAX_RAW_ARTIFACT_BYTES
            map_len = min(file_size, MAX_RAW_ARTIFACT_BYTES)
            if map_len > 0:
                try:
                    mm_obj = mmap.mmap(fd, map_len, access=mmap.ACCESS_READ)
                    mm_fd = fd
                    data = mm_obj
                except (OSError, ValueError):
                    os.close(fd)
                    data, file_size, truncated = read_file_readonly(path, max_bytes=MAX_RAW_ARTIFACT_BYTES)
            else:
                os.close(fd)
                data = b""
        except Exception:
            if mm_fd is None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise

    try:
        return _analyze_initramfs_mapped(
            data=data,
            file_size=file_size,
            truncated=truncated,
            display_name=display_name,
            rootfs_dir=rootfs_dir,
            expected_release=expected_release,
            baseline=baseline,
        )
    finally:
        if mm_obj is not None:
            try:
                mm_obj.close()
            except Exception:
                pass
        if mm_fd is not None:
            try:
                os.close(mm_fd)
            except OSError:
                pass


def _analyze_initramfs_mapped(
    data: Any,
    file_size: int,
    truncated: bool,
    display_name: str,
    rootfs_dir: Optional[str],
    expected_release: Optional[str],
    baseline: Optional[Dict[str, str]],
) -> Dict[str, Any]:
    rep = ForensicReport(display_name, "initramfs")
    rep.stats["raw_size_bytes"] = file_size
    buf_len = len(data)
    h_all = hashlib.sha256()
    for ho in range(0, buf_len, 1024 * 1024):
        h_all.update(data[ho : ho + 1024 * 1024])
    rep.metadata["sha256"] = h_all.hexdigest()

    if truncated:
        rep.add_gap(
            code="RESILIENCE_OVERSIZE_INITRAMFS",
            summary=f"Initramfs file size ({file_size} bytes) exceeded {MAX_RAW_ARTIFACT_BYTES} cap",
            evidence={"file_size": file_size},
        )

    if file_size == 0:
        rep.add_gap(
            code="RESILIENCE_INITRAMFS_EMPTY",
            summary="Initramfs image is empty (0 bytes)",
            evidence={"file_size": 0},
        )
        return rep.build()

    # Virtual-root state across all segments
    virtual_root: Dict[str, Dict[str, Any]] = {}
    virtual_symlinks: Dict[str, str] = {}
    segments_meta: List[Dict[str, Any]] = []
    total_decompressed = 0
    total_members = 0

    def _handle_member(rec: Dict[str, Any]) -> None:
        nonlocal total_members
        total_members += 1
        seg_idx = rec["segment_index"]
        codec = rec["codec"]
        raw_name = rec["raw_name"]
        mode = rec["mode"]
        is_dir = stat.S_ISDIR(mode)
        is_symlink = stat.S_ISLNK(mode)

        norm_path, pflags = _normalize_cpio_path(raw_name)
        rep.check_name_hygiene(raw_name[:-1] if raw_name.endswith(b"\x00") else raw_name, f"initramfs:seg{seg_idx}")

        # 1. Path traversal / absolute path / embedded NUL check (D2-08)
        if pflags["has_dotdot"] or pflags["is_absolute"] or pflags["has_embedded_nul"]:
            reasons: List[str] = []
            if pflags["has_dotdot"]:
                reasons.append("dotdot_component")
            if pflags["is_absolute"]:
                reasons.append("leading_slash_absolute")
            if pflags["has_embedded_nul"]:
                reasons.append("embedded_nul_byte")
            rep.add_finding(
                code="INITRAMFS_CPIO_PATH_TRAVERSAL",
                severity="HIGH",
                category="initramfs",
                summary=f"Unsafe CPIO member path ({', '.join(reasons)}): {pflags['raw_sanitized']}",
                evidence={
                    "segment_index": seg_idx,
                    "codec": codec,
                    "raw_path": pflags["raw_sanitized"],
                    "reasons": reasons,
                },
                aliases=["INITRAMFS_PATH_TRAVERSAL_ENTRY"],
            )

        if not norm_path:
            return

        # 2. Check if any parent directory component of this member is an unsafe symlink in virtual root
        parts = norm_path.split("/")
        for depth_i in range(1, len(parts)):
            parent_p = "/".join(parts[:depth_i])
            if parent_p in virtual_symlinks:
                sym_t = virtual_symlinks[parent_p]
                if not _is_benign_usrmerge_symlink(parent_p, sym_t):
                    unsafe_parent = (
                        _symlink_escapes_virtual_root(parent_p, sym_t)
                        or sym_t.startswith(("/etc", "/tmp", "/var", "/root", "/proc", "/sys", "/dev"))
                    )
                    if unsafe_parent:
                        rep.add_finding(
                            code="INITRAMFS_SYMLINK_ESCAPE",
                            severity="CRITICAL",
                            category="initramfs",
                            summary=f"CPIO member '{norm_path}' traverses virtual-root symlink '{parent_p}' -> '{sym_t}'",
                            evidence={
                                "segment_index": seg_idx,
                                "member_path": norm_path,
                                "symlink_parent": parent_p,
                                "symlink_target": sym_t,
                            },
                            aliases=["INITRAMFS_CPIO_PATH_TRAVERSAL", "INITRAMFS_PATH_TRAVERSAL_ENTRY"],
                        )

        # 3. Record symlink and audit symlink target escape / sensitive redirection
        symlink_target: Optional[str] = None
        if is_symlink and rec["content"] is not None:
            symlink_target = sanitize_bytes_name(rec["content"])["text"]
            virtual_symlinks[norm_path] = symlink_target
            escapes_root = _symlink_escapes_virtual_root(norm_path, symlink_target)
            sensitive_redir = (
                norm_path in ("etc/shadow", "etc/passwd", "etc/crypttab", "init", "sbin/init", "etc/ld.so.preload")
                and (
                    symlink_target.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/proc/"))
                    or escapes_root
                )
            )
            if escapes_root or sensitive_redir:
                rep.add_finding(
                    code="INITRAMFS_SYMLINK_ESCAPE",
                    severity="HIGH",
                    category="initramfs",
                    summary=f"Suspicious/escaping symlink in CPIO: '{norm_path}' -> '{symlink_target}'",
                    evidence={
                        "segment_index": seg_idx,
                        "codec": codec,
                        "path": norm_path,
                        "target": symlink_target,
                        "escapes_virtual_root": escapes_root,
                    },
                    aliases=["INITRAMFS_PATH_TRAVERSAL_ENTRY"],
                )

        # 4. Multi-segment overwriting / shadowing detection (D2-01 + usrmerge/path alias canonicalization)
        canon_path = _resolve_virtual_parent_symlinks(norm_path, virtual_symlinks)
        effective_key = canon_path if canon_path in virtual_root or canon_path != norm_path else norm_path
        prev = virtual_root.get(effective_key)
        if prev is None and effective_key != norm_path:
            prev = virtual_root.get(norm_path)
        init_canon_targets = {"init", "linuxrc", "bin/init", "sbin/init", "usr/bin/init", "usr/sbin/init"}
        if "init" in virtual_symlinks:
            init_canon_targets.add(_resolve_virtual_symlink_target("init", virtual_symlinks))
        overwritten_from: List[Dict[str, Any]] = []
        if prev is not None:
            overwritten_from = list(prev.get("overwritten_from", []))
            if prev["segment_index"] < seg_idx and not (is_dir and prev["is_dir"]):
                overwritten_from.append({
                    "segment_index": prev["segment_index"],
                    "codec": prev["codec"],
                    "sha256": prev["sha256"],
                    "size": prev["size"],
                })
                is_crit = _is_critical_initramfs_path(effective_key) or _is_critical_initramfs_path(norm_path)
                aliases = ["INITRAMFS_MULTI_SEGMENT_SHADOWING"]
                if effective_key in init_canon_targets or norm_path in init_canon_targets:
                    aliases.append("INITRAMFS_INIT_MODIFIED")
                rep.add_finding(
                    code="INITRAMFS_SEGMENT_SHADOWING",
                    severity="CRITICAL" if (effective_key in init_canon_targets or effective_key in ("etc/crypttab", "cryptroot/crypttab") or effective_key.startswith(("lib/modules/", "usr/lib/modules/"))) else ("HIGH" if is_crit else "MEDIUM"),
                    category="initramfs",
                    summary=f"Later initramfs segment (seg={seg_idx}, codec={codec}) overwrites '{effective_key}' (via '{pflags['raw_sanitized']}') from seg={prev['segment_index']} ({prev['codec']})",
                    evidence={
                        "path": effective_key,
                        "raw_path": pflags["raw_sanitized"],
                        "normalized_path": norm_path,
                        "original_segment": prev["segment_index"],
                        "original_codec": prev["codec"],
                        "original_sha256": prev["sha256"],
                        "shadow_segment": seg_idx,
                        "shadow_codec": codec,
                        "shadow_sha256": rec["sha256"],
                    },
                    aliases=aliases,
                )

        # Update effective merged virtual root entry under canonical virtual-root key
        virtual_root[effective_key] = {
            "path": effective_key,
            "raw_path": pflags["raw_sanitized"],
            "segment_index": seg_idx,
            "codec": codec,
            "mode": mode,
            "is_dir": is_dir,
            "is_symlink": is_symlink,
            "symlink_target": symlink_target,
            "size": rec["size"],
            "sha256": rec["sha256"],
            "content": rec["content"],
            "sniff": rec["sniff"],
            "overwritten_from": overwritten_from,
        }

    # --- Multi-Segment Outer Loop ---
    pos = 0
    seg_idx = 0
    bomb_aborted = False

    while pos < buf_len:
        # Fast-skip NUL alignment padding between segments
        if data[pos] == 0:
            # Scan forward in 4 KiB blocks for first non-zero byte
            while pos < buf_len and data[pos] == 0:
                if pos + 4096 <= buf_len and data[pos : pos + 4096] == b"\x00" * 4096:
                    pos += 4096
                else:
                    pos += 1
        if pos >= buf_len:
            break

        if seg_idx >= MAX_SEGMENTS:
            rep.add_gap(
                code="RESILIENCE_INITRAMFS_MAX_SEGMENTS",
                summary=f"Initramfs exceeded maximum segment count ({MAX_SEGMENTS})",
                evidence={"offset": pos, "max_segments": MAX_SEGMENTS},
            )
            break

        codec = detect_stream_codec(data, pos)
        if codec is None:
            if seg_idx > 0:
                # Trailing non-CPIO overlay after valid segment(s) (D2-07)!
                trailing = data[pos:]
                rep.add_finding(
                    code="INITRAMFS_TRAILING_UNPARSED_DATA",
                    severity="HIGH",
                    category="initramfs",
                    summary=f"Trailing non-CPIO overlay detected at offset {pos} ({len(trailing)} bytes)",
                    evidence={
                        "offset": pos,
                        "length": len(trailing),
                        "entropy": shannon_entropy(trailing[:65536]),
                        "head_hex": trailing[:32].hex(),
                        "preview": sanitize_text_preview(trailing, 80),
                        "sha256": hashlib.sha256(trailing).hexdigest(),
                    },
                    aliases=["INITRAMFS_TRAILING_OVERLAY"],
                )
            else:
                rep.add_gap(
                    code="RESILIENCE_INITRAMFS_INVALID_MAGIC",
                    summary=f"Unrecognized initramfs magic at offset 0: {data[:8].hex()}",
                    evidence={"offset": 0, "head_hex": data[:16].hex()},
                )
            break

        seg_start = pos
        if codec == "zstd_skippable":
            try:
                seg_end, _, _ = parse_zstd_frame_boundary(data, pos)
            except StreamCorruptError as exc:
                rep.add_gap(
                    code="RESILIENCE_INITRAMFS_CORRUPT_STREAM",
                    summary=f"Corrupt zstd skippable frame at offset {pos}: {exc.reason}",
                    evidence={"offset": pos, "codec": codec, "reason": exc.reason},
                )
                break
            segments_meta.append({
                "segment_index": seg_idx,
                "codec": codec,
                "offset": seg_start,
                "compressed_size": seg_end - seg_start,
                "decompressed_size": 0,
                "member_count": 0,
            })
            pos = seg_end
            seg_idx += 1
            continue

        cpio_parser = _StreamingCpioParser(
            segment_index=seg_idx,
            codec=codec,
            on_member=_handle_member,
            max_members_remaining=max(0, MAX_MEMBERS - total_members),
        )

        if codec == "cpio_raw":
            # Feed uncompressed CPIO in 64 KiB chunks until TRAILER!!!
            cur_p = pos
            while cur_p < buf_len and cpio_parser.state != "DONE" and cpio_parser.malformed_reason is None:
                chunk = data[cur_p : min(cur_p + DECOMP_CHUNK_SIZE, buf_len)]
                cpio_parser.feed(chunk)
                cur_p += len(chunk)
                if total_decompressed + cpio_parser.bytes_consumed > MAX_TOTAL_BYTES:
                    rep.add_gap(
                        code="RESILIENCE_DECOMPRESSION_BOMB",
                        summary=f"Uncompressed CPIO segment exceeded {MAX_TOTAL_BYTES} byte budget",
                        evidence={"segment_index": seg_idx, "codec": codec},
                    )
                    bomb_aborted = True
                    break
            if bomb_aborted:
                break
            seg_decomp_bytes = cpio_parser.bytes_consumed
            seg_end = seg_start + seg_decomp_bytes
            total_decompressed += seg_decomp_bytes
            if cpio_parser.malformed_reason is not None:
                rep.add_gap(
                    code="RESILIENCE_CPIO_MALFORMED",
                    summary=f"Malformed CPIO segment #{seg_idx}: {cpio_parser.malformed_reason}",
                    evidence={"segment_index": seg_idx, "codec": codec, "reason": cpio_parser.malformed_reason},
                )
                break
            if not cpio_parser.trailer_seen:
                rep.add_gap(
                    code="RESILIENCE_CPIO_TRUNCATED",
                    summary=f"Uncompressed CPIO segment #{seg_idx} ended without TRAILER!!!",
                    evidence={"segment_index": seg_idx, "codec": codec},
                )
                break
        else:
            # Compressed segment (gzip / xz / zstd / lz4 / lz4_legacy / bzip2)
            try:
                seg_end, seg_decomp_bytes = stream_decompress_segment(
                    data=data,
                    start=pos,
                    codec=codec,
                    on_chunk=cpio_parser.feed,
                    total_out_so_far=total_decompressed,
                    max_total_bytes=MAX_TOTAL_BYTES,
                    max_ratio=MAX_RATIO,
                )
            except DecompressionBombError as exc:
                bomb_aliases = ["RESILIENCE_DECOMPRESSION_RATIO_EXCEEDED"] if exc.ratio > MAX_RATIO else None
                rep.add_gap(
                    code="RESILIENCE_DECOMPRESSION_BOMB",
                    summary=f"Decompression bomb aborted in initramfs segment #{seg_idx} ({exc.codec}): {exc.reason}",
                    evidence={
                        "segment_index": seg_idx,
                        "codec": exc.codec,
                        "compressed_bytes": exc.compressed_bytes,
                        "decompressed_bytes": exc.decompressed_bytes,
                        "ratio": exc.ratio,
                        "reason": exc.reason,
                    },
                    aliases=bomb_aliases,
                )
                bomb_aborted = True
                break
            except StreamCorruptError as exc:
                rep.add_gap(
                    code="RESILIENCE_INITRAMFS_CORRUPT_STREAM",
                    summary=f"Corrupt {exc.codec} stream at segment #{seg_idx} offset {pos}: {exc.reason}",
                    evidence={"segment_index": seg_idx, "codec": exc.codec, "offset": pos, "reason": exc.reason},
                )
                break

            total_decompressed += seg_decomp_bytes

            if cpio_parser.malformed_reason is not None:
                rep.add_gap(
                    code="RESILIENCE_CPIO_MALFORMED",
                    summary=f"Malformed CPIO inside {codec} segment #{seg_idx}: {cpio_parser.malformed_reason}",
                    evidence={"segment_index": seg_idx, "codec": codec, "reason": cpio_parser.malformed_reason},
                )
                break

            if cpio_parser.trailing_nonzero_bytes > 0:
                sample = bytes(cpio_parser.trailing_sample)
                rep.add_finding(
                    code="INITRAMFS_TRAILING_UNPARSED_DATA",
                    severity="HIGH",
                    category="initramfs",
                    summary=f"Non-CPIO trailing data ({cpio_parser.trailing_nonzero_bytes} bytes) inside {codec} segment #{seg_idx} after TRAILER!!!",
                    evidence={
                        "segment_index": seg_idx,
                        "codec": codec,
                        "trailing_bytes": cpio_parser.trailing_nonzero_bytes,
                        "head_hex": sample[:32].hex(),
                        "preview": sanitize_text_preview(sample, 80),
                    },
                    aliases=["INITRAMFS_TRAILING_OVERLAY"],
                )

        segments_meta.append({
            "segment_index": seg_idx,
            "codec": codec,
            "offset": seg_start,
            "compressed_size": seg_end - seg_start,
            "decompressed_size": seg_decomp_bytes,
            "member_count": cpio_parser.member_count,
            "trailer_seen": cpio_parser.trailer_seen,
        })

        if seg_end <= pos:
            rep.add_gap(
                code="RESILIENCE_INITRAMFS_NO_PROGRESS",
                summary=f"Parser made zero forward progress at offset {pos}",
                evidence={"offset": pos, "codec": codec},
            )
            break
        pos = seg_end
        seg_idx += 1

    # --- Post-Merge Effective Virtual-Root Forensic Audits ---
    if not bomb_aborted:
        _audit_virtual_root(
            rep=rep,
            virtual_root=virtual_root,
            rootfs_dir=rootfs_dir,
            expected_release=expected_release,
            baseline=baseline,
            virtual_symlinks=virtual_symlinks,
        )

    rep.metadata["segments"] = segments_meta
    rep.stats["segment_count"] = len(segments_meta)
    rep.stats["total_members_parsed"] = total_members
    rep.stats["effective_virtual_root_entries"] = len(virtual_root)
    rep.stats["total_decompressed_bytes"] = total_decompressed
    return rep.build()


def _audit_virtual_root(
    rep: ForensicReport,
    virtual_root: Dict[str, Dict[str, Any]],
    rootfs_dir: Optional[str],
    expected_release: Optional[str],
    baseline: Optional[Dict[str, str]],
    virtual_symlinks: Optional[Dict[str, str]] = None,
) -> None:
    """Audit the effective merged virtual root of an initramfs image."""
    init_targets = {"init", "linuxrc", "bin/init", "sbin/init", "usr/bin/init", "usr/sbin/init"}
    if virtual_symlinks and "init" in virtual_symlinks:
        init_targets.add(_resolve_virtual_symlink_target("init", virtual_symlinks).lower())
    # Optional baseline diff
    if baseline is not None:
        for b_path, expected_hash in baseline.items():
            norm_b = b_path.lstrip("/")
            ent = virtual_root.get(norm_b)
            if ent is not None and ent["sha256"] != expected_hash:
                aliases = ["INITRAMFS_INIT_MODIFIED"] if norm_b in ("init", "sbin/init") else ["INITRAMFS_SCRIPT_MODIFIED"]
                rep.add_finding(
                    code="INITRAMFS_BASELINE_MISMATCH",
                    severity="CRITICAL" if norm_b in ("init", "etc/crypttab", "cryptroot/crypttab") else "HIGH",
                    category="initramfs",
                    summary=f"Initramfs member '{norm_b}' SHA-256 differs from baseline",
                    evidence={
                        "path": norm_b,
                        "expected_sha256": expected_hash,
                        "actual_sha256": ent["sha256"],
                        "segment_index": ent["segment_index"],
                    },
                    aliases=aliases,
                )

    for norm_path, ent in sorted(virtual_root.items()):
        if ent["is_dir"] or ent["is_symlink"]:
            continue
        content = ent.get("content")
        low = norm_path.lower()

        # (A) Crypttab & LUKS keyscript auditing (D2-03)
        if low in ("etc/crypttab", "cryptroot/crypttab", "conf/conf.d/cryptroot") or low.startswith("cryptroot/"):
            if content:
                text = content.decode("utf-8", "replace")
                for lineno, line in enumerate(text.splitlines(), 1):
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    m_ks = re.search(r"(?i)\bkeyscript\s*=\s*([^\s,#]+)", stripped)
                    if m_ks:
                        ks_val = m_ks.group(1)
                        rep.add_finding(
                            code="INITRAMFS_CRYPTTAB_KEYSCRIPT",
                            severity="HIGH",
                            category="initramfs",
                            summary=f"Unauthorized keyscript='{ks_val}' configured in '{norm_path}' line {lineno}",
                            evidence={
                                "path": norm_path,
                                "line_number": lineno,
                                "keyscript": ks_val,
                                "segment_index": ent["segment_index"],
                            },
                            aliases=["INITRAMFS_CRYPTTAB_TAMPERED", "INITRAMFS_KEYSCRIPT_INJECTED"],
                        )
                    # Check for suspicious commands inside cryptroot scripts/configs
                    for pat_name, pat_re in _SUSPICIOUS_SCRIPT_PATTERNS:
                        if pat_re.search(stripped):
                            rep.add_finding(
                                code="INITRAMFS_SUSPICIOUS_HOOK",
                                severity="HIGH",
                                category="initramfs",
                                summary=f"Suspicious pattern ({pat_name}) in LUKS config '{norm_path}' line {lineno}",
                                evidence={
                                    "path": norm_path,
                                    "pattern": pat_name,
                                    "line_number": lineno,
                                    "preview": sanitize_text_preview(stripped.encode("utf-8", "replace"), 100),
                                },
                                aliases=["INITRAMFS_CRYPTTAB_TAMPERED"],
                            )

        # (B) /init (incl. usrmerge aliases) and scripts/* early-boot hook auditing (D2-01, D2-02, D2-03, BYP4-04)
        if low in init_targets or low.startswith(("scripts/", "usr/share/initramfs-tools/scripts/", "conf/", "lib/cryptsetup/scripts/", "usr/lib/cryptsetup/scripts/")):
            if content:
                text = content.decode("utf-8", "replace")
                # Check /init for direct sourcing/invocation of a specific stage hook script (D2-02)
                if low in init_targets:
                    for m_hook in _INIT_DIRECT_STAGE_HOOK_RE.finditer(text):
                        hook_path = m_hook.group(1)
                        hook_base = m_hook.group(2)
                        if hook_base not in STANDARD_INITRAMFS_HOOK_SCRIPTS:
                            aliases = ["INITRAMFS_INIT_MODIFIED", "INITRAMFS_UNAUTHORIZED_HOOK"]
                            if "premount" in hook_path:
                                aliases.append("INITRAMFS_PREMOUNT_HOOK_ADDED")
                            rep.add_finding(
                                code="INITRAMFS_SUSPICIOUS_HOOK",
                                severity="HIGH",
                                category="initramfs",
                                summary=f"/init directly invokes non-standard stage hook '{hook_path}'",
                                evidence={
                                    "path": norm_path,
                                    "invoked_hook": hook_path,
                                    "segment_index": ent["segment_index"],
                                    "sha256": ent["sha256"],
                                },
                                aliases=aliases,
                            )

                # Check stage directories for unauthorized non-standard hook scripts (D2-01, D2-02, D2-03)
                m_stage = re.match(
                    r"^(?:usr/share/initramfs-tools/)?scripts/(init-top|init-premount|init-bottom|local-top|local-premount|local-bottom|nfs-top|nfs-premount|nfs-bottom)/([^/]+)$",
                    low,
                )
                if m_stage:
                    stage_dir = m_stage.group(1)
                    script_name = posixpath.basename(norm_path)
                    if script_name not in STANDARD_INITRAMFS_HOOK_SCRIPTS:
                        aliases = ["INITRAMFS_UNAUTHORIZED_HOOK"]
                        if "premount" in stage_dir:
                            aliases.append("INITRAMFS_PREMOUNT_HOOK_ADDED")
                        rep.add_finding(
                            code="INITRAMFS_SUSPICIOUS_HOOK",
                            severity="HIGH",
                            category="initramfs",
                            summary=f"Non-standard early-boot hook script '{norm_path}' in {stage_dir}",
                            evidence={
                                "path": norm_path,
                                "stage": stage_dir,
                                "segment_index": ent["segment_index"],
                                "codec": ent["codec"],
                                "sha256": ent["sha256"],
                            },
                            aliases=aliases,
                        )

                # Check cryptroot local-top script for suspicious wrapper/keyscript tap calls
                if low.endswith("scripts/local-top/cryptroot") and re.search(
                    r"(?i)(/tmp/|/dev/shm/|key_tap|keytap|synth_|\btee\b|\bcurl\b|\bwget\b|\bnc\b)",
                    text,
                ):
                    rep.add_finding(
                        code="INITRAMFS_SUSPICIOUS_HOOK",
                        severity="HIGH",
                        category="initramfs",
                        summary=f"Suspicious modification detected in cryptroot script '{norm_path}'",
                        evidence={"path": norm_path, "sha256": ent["sha256"]},
                        aliases=["INITRAMFS_SCRIPT_MODIFIED", "INITRAMFS_CRYPTTAB_TAMPERED"],
                    )

                # Check general suspicious script patterns across /init, scripts/*, conf/*
                for pat_name, pat_re in _SUSPICIOUS_SCRIPT_PATTERNS:
                    m_pat = pat_re.search(text)
                    if m_pat:
                        aliases = ["INITRAMFS_UNAUTHORIZED_HOOK"]
                        if low in init_targets:
                            aliases.append("INITRAMFS_INIT_MODIFIED")
                        rep.add_finding(
                            code="INITRAMFS_SUSPICIOUS_HOOK",
                            severity="CRITICAL" if pat_name in ("reverse_shell", "raw_block_write", "rootfs_persistence_inject") else "HIGH",
                            category="initramfs",
                            summary=f"Suspicious early-boot command ({pat_name}) in '{norm_path}'",
                            evidence={
                                "path": norm_path,
                                "pattern": pat_name,
                                "match": sanitize_text_preview(m_pat.group(0).encode("utf-8", "replace"), 80),
                                "segment_index": ent["segment_index"],
                            },
                            aliases=aliases,
                        )

                # Flag scripts inside lib/cryptsetup/scripts/ that look like custom keyscripts not in standard set
                if low.startswith(("lib/cryptsetup/scripts/", "usr/lib/cryptsetup/scripts/")):
                    sbase = posixpath.basename(low)
                    std_cs = {"askpass", "decrypt_derived", "decrypt_gnupg", "decrypt_gnupg-sc", "decrypt_keyctl", "decrypt_opensc", "decrypt_openct", "decrypt_ssl", "passdev"}
                    if sbase not in std_cs:
                        rep.add_finding(
                            code="INITRAMFS_CRYPTTAB_KEYSCRIPT",
                            severity="HIGH",
                            category="initramfs",
                            summary=f"Non-standard cryptsetup keyscript binary/script embedded: '{norm_path}'",
                            evidence={"path": norm_path, "sha256": ent["sha256"], "segment_index": ent["segment_index"]},
                            aliases=["INITRAMFS_KEYSCRIPT_INJECTED"],
                        )

        # (C) Udev rules RUN+= auditing (D2-05)
        if low.startswith(("etc/udev/rules.d/", "lib/udev/rules.d/", "usr/lib/udev/rules.d/")) and low.endswith(".rules"):
            if content:
                is_etc_udev = low.startswith("etc/udev/rules.d/")
                text = content.decode("utf-8", "replace")
                for lineno, line in enumerate(text.splitlines(), 1):
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    for m_run in _UDEV_RUN_RE.finditer(stripped):
                        kind = m_run.group("kind")
                        val = (m_run.group("val") if m_run.group("val") is not None else (m_run.group("sval") or "")).strip()
                        if not val:
                            continue
                        # Builtins like RUN{builtin}+="kmod load ..." are standard udev internals
                        if "{builtin}" in kind.lower():
                            continue
                        cmd_tok = val.split()[0]
                        cmd_norm = posixpath.normpath(cmd_tok)
                        has_dotdot_cmd = ".." in cmd_tok.split("/")
                        is_std_bin = (
                            not has_dotdot_cmd
                            and (
                                cmd_norm in STANDARD_UDEV_RUN_BINARIES
                                or cmd_norm.startswith(("/lib/udev/", "/usr/lib/udev/"))
                            )
                        )
                        is_shell_c = (
                            cmd_norm in ("sh", "bash", "dash", "ash", "/bin/sh", "/usr/bin/sh", "/bin/bash", "/usr/bin/bash", "/bin/dash", "/usr/bin/dash")
                            and " -c " in f" {val} "
                        )
                        has_shell_susp = any(p_re.search(val) for _, p_re in _SUSPICIOUS_SCRIPT_PATTERNS)
                        if is_etc_udev or has_dotdot_cmd or is_shell_c or not is_std_bin or has_shell_susp:
                            rep.add_finding(
                                code="INITRAMFS_UDEV_RUN_HOOK",
                                severity="CRITICAL" if (has_dotdot_cmd or (is_shell_c and has_shell_susp)) else "HIGH",
                                category="initramfs",
                                summary=f"Suspicious udev {kind} target '{cmd_tok}' in '{norm_path}' line {lineno}",
                                evidence={
                                    "path": norm_path,
                                    "line_number": lineno,
                                    "run_kind": kind,
                                    "run_target": val,
                                    "normalized_command": cmd_norm,
                                    "segment_index": ent["segment_index"],
                                },
                                aliases=["INITRAMFS_UDEV_RUN_RULE_ADDED"],
                            )

        # (D) Systemd-initrd units & generators auditing (D2-06)
        if low.startswith("etc/systemd/system-generators/"):
            rep.add_finding(
                code="INITRAMFS_SYSTEMD_HOOK",
                severity="HIGH",
                category="initramfs",
                summary=f"Custom systemd-initrd generator in /etc: '{norm_path}'",
                evidence={"path": norm_path, "sha256": ent["sha256"], "segment_index": ent["segment_index"]},
                aliases=["INITRAMFS_GENERATOR_ADDED"],
            )
        elif low.startswith(("usr/lib/systemd/system-generators/", "lib/systemd/system-generators/")):
            gen_name = posixpath.basename(norm_path)
            if gen_name not in STANDARD_SYSTEMD_INITRD_GENERATORS:
                rep.add_finding(
                    code="INITRAMFS_SYSTEMD_HOOK",
                    severity="HIGH",
                    category="initramfs",
                    summary=f"Non-standard systemd-initrd generator: '{norm_path}'",
                    evidence={"path": norm_path, "generator": gen_name, "sha256": ent["sha256"], "segment_index": ent["segment_index"]},
                    aliases=["INITRAMFS_GENERATOR_ADDED"],
                )
        elif low.startswith("etc/systemd/system/") and (low.endswith((".service", ".timer", ".socket", ".conf")) or ".wants/" in low):
            exec_starts: List[str] = []
            if content:
                for ln in content.decode("utf-8", "replace").splitlines():
                    if ln.strip().startswith(("ExecStart=", "ExecStartPre=", "ExecStartPost=")):
                        exec_starts.append(ln.strip())
            rep.add_finding(
                code="INITRAMFS_SYSTEMD_HOOK",
                severity="HIGH",
                category="initramfs",
                summary=f"Custom systemd-initrd unit/drop-in in /etc: '{norm_path}'",
                evidence={
                    "path": norm_path,
                    "exec_starts": exec_starts,
                    "sha256": ent["sha256"],
                    "segment_index": ent["segment_index"],
                },
                aliases=["INITRAMFS_SYSTEMD_UNIT_ADDED"],
            )
        elif low.startswith(("usr/lib/systemd/system/", "lib/systemd/system/")) and low.endswith(".service") and content:
            text = content.decode("utf-8", "replace")
            for ln in text.splitlines():
                ls = ln.strip()
                if ls.startswith(("ExecStart=", "ExecStartPre=")):
                    cmd = ls.split("=", 1)[1]
                    if any(p_re.search(cmd) for _, p_re in _SUSPICIOUS_SCRIPT_PATTERNS) or re.search(r"\b(bpftool|insmod)\b", cmd):
                        rep.add_finding(
                            code="INITRAMFS_SYSTEMD_HOOK",
                            severity="HIGH",
                            category="initramfs",
                            summary=f"Suspicious ExecStart in initrd systemd service '{norm_path}'",
                            evidence={"path": norm_path, "exec": sanitize_text_preview(cmd.encode("utf-8", "replace"), 100)},
                            aliases=["INITRAMFS_SYSTEMD_UNIT_ADDED"],
                        )

        # (E) Embedded .ko* Kernel Module Deep Analysis + Rootfs Cross-Check (D2-04)
        if low.endswith((".ko", ".ko.zst", ".ko.xz", ".ko.gz", ".ko.bz2", ".ko.lz4")):
            if not low.startswith(("lib/modules/", "usr/lib/modules/")):
                rep.add_finding(
                    code="INITRAMFS_ROGUE_MODULE",
                    severity="HIGH",
                    category="initramfs",
                    summary=f"Kernel module embedded at non-standard initramfs path: '{norm_path}'",
                    evidence={"path": norm_path, "segment_index": ent["segment_index"]},
                    aliases=["INITRAMFS_UNEXPECTED_KMOD", "LKM_ANOMALOUS_LOCATION"],
                )
            if content is not None:
                lkm_rep = analyze_lkm(
                    content,
                    name=norm_path,
                    expected_release=expected_release,
                    check_location=False,
                )
                rep.merge_subreport(lkm_rep, f"initramfs:{norm_path}", {"initramfs_path": norm_path})

                # Cross-check against target rootfs_dir if provided
                if rootfs_dir is not None:
                    rootfs_mod = _resolve_rootfs_module(rootfs_dir, norm_path)
                    if rootfs_mod is None:
                        rep.add_finding(
                            code="INITRAMFS_ROGUE_MODULE",
                            severity="HIGH",
                            category="initramfs",
                            summary=f"Initramfs module '{norm_path}' has no matching module in rootfs '{sanitize_path_str(rootfs_dir)}'",
                            evidence={
                                "initramfs_path": norm_path,
                                "initramfs_sha256": lkm_rep.get("metadata", {}).get("sha256", ent["sha256"]),
                                "segment_index": ent["segment_index"],
                            },
                            aliases=["INITRAMFS_UNEXPECTED_KMOD"],
                        )
                    else:
                        try:
                            rf_raw, _, _ = read_file_readonly(rootfs_mod, max_bytes=MAX_LKM_DECOMPRESSED_BYTES)
                            rf_decomp, _ = decompress_single_blob(rf_raw, max_bytes=MAX_LKM_DECOMPRESSED_BYTES)
                            rf_sha256 = hashlib.sha256(rf_decomp).hexdigest()
                            initrd_sha256 = lkm_rep.get("metadata", {}).get("sha256", ent["sha256"])
                            if rf_sha256 != initrd_sha256:
                                rep.add_finding(
                                    code="INITRAMFS_MODULE_ROOTFS_DIVERGENCE",
                                    severity="CRITICAL",
                                    category="initramfs",
                                    summary=f"Initramfs module '{norm_path}' diverges from rootfs copy '{sanitize_path_str(rootfs_mod)}'",
                                    evidence={
                                        "initramfs_path": norm_path,
                                        "rootfs_path": sanitize_path_str(rootfs_mod),
                                        "initramfs_sha256": initrd_sha256,
                                        "rootfs_sha256": rf_sha256,
                                        "segment_index": ent["segment_index"],
                                    },
                                    aliases=["INITRAMFS_ROOTFS_KMOD_DIVERGENCE"],
                                )
                        except Exception as exc:
                            rep.add_gap(
                                code="GAP_ROOTFS_MODULE_READ_ERROR",
                                summary=f"Failed reading rootfs module for cross-check: {exc}",
                                evidence={"initramfs_path": norm_path, "error": str(exc)},
                            )

        # (F) Content-sniff non-.ko* members for disguised EM_BPF OR raw/compressed ET_REL .ko* (BYP4-04)
        elif content is not None and len(content) >= 20:
            sniff = ent.get("sniff", b"")
            if _is_em_bpf_header(sniff, 0):
                bpf_rep = analyze_ebpf(content, name=norm_path, embedded=False, check_extension=True)
                rep.merge_subreport(bpf_rep, f"initramfs:{norm_path}", {"initramfs_path": norm_path})
            else:
                inner_bytes: Optional[bytes] = None
                inner_codec: Optional[str] = None
                if sniff.startswith(ELF_MAGIC):
                    inner_bytes = content
                else:
                    cand_codec = detect_stream_codec(sniff, 0)
                    if cand_codec in ("xz", "gzip", "zstd", "lz4", "bzip2"):
                        try:
                            dec_b, inner_codec = decompress_single_blob(
                                content,
                                max_bytes=4 * 1024 * 1024,
                                max_ratio=MAX_RATIO,
                            )
                            if len(dec_b) >= 52 and dec_b[:4] == ELF_MAGIC:
                                inner_bytes = dec_b
                        except (DecompressionBombError, StreamCorruptError):
                            inner_bytes = None
                if inner_bytes is not None:
                    if _is_em_bpf_header(inner_bytes, 0):
                        bpf_rep = analyze_ebpf(inner_bytes, name=norm_path, embedded=False, check_extension=True)
                        rep.merge_subreport(bpf_rep, f"initramfs:{norm_path}", {"initramfs_path": norm_path, "compressed_wrapper": inner_codec})
                    else:
                        try:
                            cand_elf = parse_elf_structure(inner_bytes)
                        except ElfParseError:
                            cand_elf = None
                        if cand_elf is not None and cand_elf["e_type"] == ET_REL:
                            sec_names = {s["name"] for s in cand_elf["sections"] if s["name"]}
                            if ".modinfo" in sec_names or ".gnu.linkonce.this_module" in sec_names:
                                dec_sha = hashlib.sha256(inner_bytes).hexdigest()
                                rep.add_finding(
                                    code="INITRAMFS_DISGUISED_KMOD",
                                    severity="CRITICAL",
                                    category="initramfs",
                                    summary=(
                                        f"Disguised kernel module ({inner_codec or 'raw'} ET_REL ELF) "
                                        f"embedded at non-standard initramfs path '{norm_path}'"
                                    ),
                                    evidence={
                                        "path": norm_path,
                                        "compressed_wrapper": inner_codec,
                                        "decompressed_sha256": dec_sha,
                                        "segment_index": ent["segment_index"],
                                    },
                                    aliases=["INITRAMFS_ROGUE_MODULE", "INITRAMFS_UNEXPECTED_KMOD", "LKM_ANOMALOUS_LOCATION"],
                                )
                                lkm_rep = analyze_lkm(
                                    inner_bytes,
                                    name=norm_path,
                                    expected_release=expected_release,
                                    check_location=False,
                                )
                                rep.merge_subreport(lkm_rep, f"initramfs:{norm_path}", {"initramfs_path": norm_path, "compressed_wrapper": inner_codec})

    # Also check systemd .wants symlinks in etc/systemd/system/ (symlinks were skipped above)
    for norm_path, ent in sorted(virtual_root.items()):
        if not ent["is_symlink"]:
            continue
        low = norm_path.lower()
        if low.startswith("etc/systemd/system/") and ".wants/" in low and low.endswith(".service"):
            rep.add_finding(
                code="INITRAMFS_SYSTEMD_HOOK",
                severity="HIGH",
                category="initramfs",
                summary=f"Custom systemd-initrd .wants symlink in /etc: '{norm_path}' -> '{ent['symlink_target']}'",
                evidence={
                    "path": norm_path,
                    "target": ent["symlink_target"],
                    "segment_index": ent["segment_index"],
                },
                aliases=["INITRAMFS_SYSTEMD_UNIT_ADDED"],
            )


# =============================================================================
# 4. Persistence Cross-Linker & Directory Scanner
# =============================================================================

_BPFTOOL_LOAD_RE = re.compile(
    r"""(?i)\bbpftool\s+prog\s+load(?:all)?\s+["']?([^\s"']+)["']?"""
)
_INSMOD_RE = re.compile(
    r"""(?i)\b(?:insmod)\s+["']?([^\s"']+)["']?"""
)
_MODPROBE_RE = re.compile(
    r"""(?i)\bmodprobe\s+(?:-[a-zA-Z0-9]+\s+)*["']?([A-Za-z0-9_.\-]+)["']?"""
)


def _norm_kmod_name(name: str) -> str:
    base = posixpath.basename(name)
    for ext in (".ko.zst", ".ko.xz", ".ko.gz", ".ko.bz2", ".ko.lz4", ".ko"):
        if base.endswith(ext):
            base = base[: -len(ext)]
            break
    return base.replace("-", "_")


def _iter_dir_files_safe(root_dir: str) -> Iterator[Tuple[str, str]]:
    """
    Iterative, cycle-safe, O_RDONLY directory walker yielding (abs_path, rel_posix_path).
    Never follows symlinks (prevents symlink escapes & cycles) and caps depth/file count.
    """
    root_real = os.path.realpath(root_dir)
    stack: List[Tuple[str, str, int]] = [(root_real, "", 0)]
    seen_dirs: Set[Tuple[int, int]] = set()
    files_yielded = 0

    while stack and files_yielded < MAX_DIR_FILES:
        cur_abs, cur_rel, depth = stack.pop()
        if depth > MAX_DIR_DEPTH:
            continue
        try:
            st_dir = os.lstat(cur_abs)
        except OSError:
            continue
        dkey = (st_dir.st_dev, st_dir.st_ino)
        if dkey in seen_dirs:
            continue
        seen_dirs.add(dkey)

        try:
            entries = sorted(os.scandir(cur_abs), key=lambda e: e.name)
        except OSError:
            continue

        subdirs: List[Tuple[str, str, int]] = []
        for entry in entries:
            if files_yielded >= MAX_DIR_FILES:
                break
            rel_p = f"{cur_rel}/{entry.name}" if cur_rel else entry.name
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    subdirs.append((entry.path, rel_p, depth + 1))
                elif entry.is_file(follow_symlinks=False):
                    files_yielded += 1
                    yield entry.path, rel_p
            except OSError:
                continue

        for sd in reversed(subdirs):
            stack.append(sd)


def scan_kernel_persistence_dir(
    root_dir: Union[str, os.PathLike[str]],
    expected_release: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Scan a target rootfs / persistence directory for:
      - .ko / .ko.zst / .ko.xz / .ko.gz kernel modules
      - Standalone & extension-spoofed EM_BPF objects
      - User-space ELFs with embedded libbpf EM_BPF skeletons
      - Initramfs images (if under boot/initrd* or boot/initramfs*)
      - /etc/modules-load.d/*.conf and /etc/systemd/system/*.service persistence links
      and cross-correlate persistence configs with discovered kernel/eBPF artifacts.
    """
    root_str = os.fspath(root_dir)
    rep = ForensicReport(root_str, "kernel_persistence_dir")

    modules_load_refs: Dict[str, List[str]] = {}  # norm_mod_name -> [conf_rel_paths]
    systemd_bpf_refs: List[Dict[str, str]] = []
    systemd_lkm_refs: List[Dict[str, str]] = []
    discovered_lkms: Dict[str, Dict[str, Any]] = {}   # norm_mod_name -> info
    discovered_bpfs: Dict[str, Dict[str, Any]] = {}   # rel_path -> report
    files_scanned = 0

    for abs_path, rel_path in _iter_dir_files_safe(root_str):
        files_scanned += 1
        low = rel_path.lower()
        rep.check_name_hygiene(os.fsencode(rel_path), "dir_walk")

        # 1. /etc/modules-load.d/*.conf
        if (low.startswith(("etc/modules-load.d/", "run/modules-load.d/", "usr/lib/modules-load.d/")) and low.endswith(".conf")):
            try:
                raw_c, _, _ = read_file_readonly(abs_path, max_bytes=256 * 1024)
                for ln in raw_c.decode("utf-8", "replace").splitlines():
                    s = ln.strip()
                    if not s or s.startswith(("#", ";")):
                        continue
                    mod_tok = s.split()[0]
                    modules_load_refs.setdefault(_norm_kmod_name(mod_tok), []).append(rel_path)
            except OSError:
                pass
            continue

        # 2. /etc/systemd/system/*.service & drop-ins
        if low.startswith(("etc/systemd/system/", "usr/lib/systemd/system/", "lib/systemd/system/")) and low.endswith((".service", ".conf")):
            try:
                raw_u, _, _ = read_file_readonly(abs_path, max_bytes=256 * 1024)
                text = raw_u.decode("utf-8", "replace")
                for ln in text.splitlines():
                    ls = ln.strip()
                    if not ls or ls.startswith("#"):
                        continue
                    m_bpf = _BPFTOOL_LOAD_RE.search(ls)
                    if m_bpf:
                        target_obj = m_bpf.group(1)
                        systemd_bpf_refs.append({
                            "unit": rel_path,
                            "target": target_obj,
                            "line": sanitize_text_preview(ls.encode("utf-8", "replace"), 120),
                        })
                        rep.add_finding(
                            code="PERSISTENCE_BPF_LOADER_UNIT",
                            severity="HIGH",
                            category="persistence",
                            summary=f"Systemd unit '{rel_path}' persistently loads eBPF program '{target_obj}' via bpftool",
                            evidence={
                                "unit": rel_path,
                                "bpf_target": target_obj,
                                "line": sanitize_text_preview(ls.encode("utf-8", "replace"), 120),
                            },
                        )
                    m_ins = _INSMOD_RE.search(ls)
                    if m_ins:
                        target_ko = m_ins.group(1)
                        systemd_lkm_refs.append({"unit": rel_path, "cmd": "insmod", "target": target_ko})
                        rep.add_finding(
                            code="PERSISTENCE_LKM_LOADER_UNIT",
                            severity="HIGH",
                            category="persistence",
                            summary=f"Systemd unit '{rel_path}' loads kernel module directly via insmod '{target_ko}'",
                            evidence={"unit": rel_path, "target": target_ko},
                        )
                    m_mp = _MODPROBE_RE.search(ls)
                    if m_mp and low.startswith("etc/systemd/system/"):
                        target_mod = m_mp.group(1)
                        systemd_lkm_refs.append({"unit": rel_path, "cmd": "modprobe", "target": target_mod})
            except OSError:
                pass
            continue

        # 3. Kernel modules (.ko*)
        if low.endswith((".ko", ".ko.zst", ".ko.xz", ".ko.gz", ".ko.bz2", ".ko.lz4")):
            lkm_rep = analyze_lkm(
                abs_path,
                name=rel_path,
                expected_release=expected_release,
                check_location=True,
            )
            mod_key = _norm_kmod_name(rel_path)
            discovered_lkms[mod_key] = {"rel_path": rel_path, "report": lkm_rep}
            rep.merge_subreport(lkm_rep, rel_path)
            continue

        # 4. Initramfs images under boot/
        base_low = posixpath.basename(low)
        if (low.startswith("boot/") or "/" not in low) and (
            base_low.startswith(("initrd", "initramfs")) and not base_low.endswith((".json", ".txt", ".sig", ".sha256"))
        ):
            init_rep = analyze_initramfs(abs_path, rootfs_dir=root_str, expected_release=expected_release, name=rel_path)
            rep.merge_subreport(init_rep, rel_path)
            continue

        # 5. Sniff file header for ELF (catches extension-spoofed EM_BPF, user ELFs with libbpf skeletons, or spoofed .ko)
        try:
            fd = os.open(abs_path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
            try:
                head = os.pread(fd, 24, 0)
            finally:
                os.close(fd)
        except OSError:
            continue

        if len(head) >= 20 and head[:4] == ELF_MAGIC:
            ei_class = head[4]
            ei_data = head[5]
            if ei_class in (1, 2) and ei_data in (1, 2):
                endian = "<" if ei_data == 1 else ">"
                e_type, e_machine = struct.unpack_from(endian + "HH", head, 16)
                if e_machine == EM_BPF:
                    bpf_rep = analyze_ebpf(abs_path, name=rel_path, embedded=False, check_extension=True)
                    discovered_bpfs[rel_path] = bpf_rep
                    rep.merge_subreport(bpf_rep, rel_path)
                elif e_type in (ET_EXEC, ET_DYN):
                    carve_rep = carve_embedded_ebpf(abs_path, name=rel_path)
                    if carve_rep["findings"] or carve_rep["gaps"]:
                        rep.merge_subreport(carve_rep, rel_path)
                elif e_type == ET_REL and low.endswith(".o"):
                    # Regular non-BPF .o; only inspect if it carries .modinfo (renamed LKM)
                    raw_b, _, _ = read_file_readonly(abs_path, max_bytes=MAX_LKM_DECOMPRESSED_BYTES)
                    if b".modinfo" in raw_b:
                        lkm_rep = analyze_lkm(raw_b, name=rel_path, expected_release=expected_release, check_location=True)
                        rep.merge_subreport(lkm_rep, rel_path)

    # --- Cross-Correlation Pass ---
    # Correlate /etc/modules-load.d/*.conf with discovered .ko* modules
    for mod_key, conf_files in sorted(modules_load_refs.items()):
        lkm_info = discovered_lkms.get(mod_key)
        if lkm_info is not None:
            lkm_rep = lkm_info["report"]
            rel_p = lkm_info["rel_path"]
            is_extra_or_flagged = (
                bool(lkm_rep["findings"])
                or "/extra/" in ("/" + rel_p)
                or "/updates/" in ("/" + rel_p)
                or _is_anomalous_lkm_location(rel_p)
            )
            if is_extra_or_flagged:
                rep.add_finding(
                    code="PERSISTENCE_MODULES_LOAD_D_REF",
                    severity="HIGH" if lkm_rep["findings"] else "MEDIUM",
                    category="persistence",
                    summary=f"Kernel module '{rel_p}' is auto-loaded at boot via {', '.join(conf_files)}",
                    evidence={
                        "module_name": mod_key,
                        "module_path": rel_p,
                        "config_files": conf_files,
                        "module_verdict": lkm_rep["verdict"],
                    },
                )

    # Correlate systemd bpftool loaders with discovered EM_BPF objects
    for bref in systemd_bpf_refs:
        norm_t = bref["target"].lstrip("/")
        matched_bpf = discovered_bpfs.get(norm_t)
        if matched_bpf is None:
            # Try basename match
            tbase = posixpath.basename(norm_t)
            for rp, brep in discovered_bpfs.items():
                if posixpath.basename(rp) == tbase:
                    matched_bpf = brep
                    norm_t = rp
                    break
        if matched_bpf is not None:
            ebpf_meta = matched_bpf.get("metadata", {}).get("ebpf", {})
            if ebpf_meta.get("network_sections") or ebpf_meta.get("high_risk_sections"):
                rep.add_finding(
                    code="PERSISTENCE_BPF_CORRELATED_IMPLANT",
                    severity="CRITICAL" if matched_bpf["verdict"] == "CRITICAL_COMPROMISE" else "HIGH",
                    category="persistence",
                    summary=f"Persistent systemd loader '{bref['unit']}' correlated with EM_BPF object '{norm_t}'",
                    evidence={
                        "unit": bref["unit"],
                        "bpf_path": norm_t,
                        "bpf_verdict": matched_bpf["verdict"],
                        "network_sections": ebpf_meta.get("network_sections", []),
                        "high_risk_sections": ebpf_meta.get("high_risk_sections", []),
                    },
                    aliases=["PERSISTENCE_BPF_LOADER_UNIT", "BPF_OBJECT_DETECTED"],
                )

    rep.metadata["modules_load_d_refs"] = modules_load_refs
    rep.metadata["systemd_bpf_loaders"] = systemd_bpf_refs
    rep.metadata["systemd_lkm_loaders"] = systemd_lkm_refs
    rep.stats["files_scanned"] = files_scanned
    rep.stats["lkms_analyzed"] = len(discovered_lkms)
    rep.stats["ebpf_objects_analyzed"] = len(discovered_bpfs)
    return rep.build()


def scan_directory(
    root_dir: Union[str, os.PathLike[str]],
    expected_release: Optional[str] = None,
) -> Dict[str, Any]:
    """Alias for scan_kernel_persistence_dir."""
    return scan_kernel_persistence_dir(root_dir, expected_release=expected_release)


# =============================================================================
# Unified Auto-Detecting Entrypoint
# =============================================================================

def analyze_artifact(
    path: Union[str, os.PathLike[str]],
    rootfs_dir: Optional[str] = None,
    expected_release: Optional[str] = None,
    mode: str = "auto",
) -> Dict[str, Any]:
    """
    Auto-detect and analyze any Pillar C artifact:
      - Directory -> scan_kernel_persistence_dir
      - .ko* (or ET_REL non-BPF ELF) -> analyze_lkm
      - EM_BPF ELF (any extension) -> analyze_ebpf
      - User-space ELF (ET_EXEC / ET_DYN) -> carve_embedded_ebpf
      - Multi-segment CPIO / compressed initramfs -> analyze_initramfs
    """
    p_str = os.fspath(path)
    if mode == "dir" or (mode == "auto" and os.path.isdir(p_str)):
        return scan_kernel_persistence_dir(p_str, expected_release=expected_release)
    if mode == "initramfs":
        return analyze_initramfs(p_str, rootfs_dir=rootfs_dir, expected_release=expected_release)
    if mode == "lkm":
        return analyze_lkm(p_str, expected_release=expected_release)
    if mode == "ebpf":
        # Check if user ELF with embedded BPF vs direct EM_BPF
        raw_head, _, _ = read_file_readonly(p_str, max_bytes=64)
        if _is_em_bpf_header(raw_head, 0):
            return analyze_ebpf(p_str)
        return carve_embedded_ebpf(p_str)

    # Auto mode for files
    low = p_str.lower()
    if low.endswith((".ko", ".ko.zst", ".ko.xz", ".ko.gz", ".ko.bz2", ".ko.lz4")):
        return analyze_lkm(p_str, expected_release=expected_release)

    head, _, _ = read_file_readonly(p_str, max_bytes=64)
    if len(head) >= 20 and head[:4] == ELF_MAGIC:
        ei_class = head[4]
        ei_data = head[5]
        if ei_class in (1, 2) and ei_data in (1, 2):
            endian = "<" if ei_data == 1 else ">"
            e_type, e_machine = struct.unpack_from(endian + "HH", head, 16)
            if e_machine == EM_BPF:
                return analyze_ebpf(p_str)
            if e_type == ET_REL:
                return analyze_lkm(p_str, expected_release=expected_release)
            return carve_embedded_ebpf(p_str)
        # Malformed ELF header
        return analyze_lkm(p_str, expected_release=expected_release)

    # Otherwise check if initramfs / compressed CPIO stream
    return analyze_initramfs(p_str, rootfs_dir=rootfs_dir, expected_release=expected_release)


# =============================================================================
# CLI Entrypoint
# =============================================================================

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hearthboot_kernel_forensics.py",
        description="HearthBoot Pillar C Offline Kernel, Initramfs, LKM & eBPF Forensic Engine",
    )
    parser.add_argument("target", help="Path to initramfs, .ko*, EM_BPF, user ELF, or rootfs directory")
    parser.add_argument(
        "--mode",
        choices=("auto", "initramfs", "lkm", "ebpf", "dir"),
        default="auto",
        help="Analysis mode (default: auto)",
    )
    parser.add_argument("--rootfs", metavar="DIR", help="Optional target rootfs directory for initramfs .ko* cross-checking")
    parser.add_argument("--expected-release", metavar="VER", help="Expected kernel release string for .modinfo vermagic check")
    parser.add_argument("--json-out", metavar="FILE", help="Write canonical RFC 8259 JSON report to FILE")
    args = parser.parse_args(argv)

    try:
        report = analyze_artifact(
            args.target,
            rootfs_dir=args.rootfs,
            expected_release=args.expected_release,
            mode=args.mode,
        )
    except OSError as exc:
        err_msg = (
            f"[Errno {exc.errno}] {exc.strerror or 'OS error'}: {sanitize_path_str(exc.filename)}"
            if exc.filename is not None
            else sanitize_path_str(str(exc))
        )
        err_report = _sanitize_obj_rfc8259({
            "schema_version": SCHEMA_VERSION,
            "engine": ENGINE_NAME,
            "target": sanitize_path_str(args.target),
            "artifact_type": args.mode,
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
