#!/usr/bin/env python3
"""
hearthprobe.py — HearthProbe 5-Tier Offline Deep File Investigation Engine

HearthAV Research Branch 2 — Pillar D (Deep File Engine Beyond ClamAV)

Architecture:
  - Tier 0: Offline Package Provenance Oracle (dpkg status/.list/.md5sums/diversions + usrmerge)
  - Tier 1: Fast C11 Info-Theory + Container Polyglot/Overlay Carver (PNG/PDF/ZIP/ELF) + ELF Auditor
  - Tier 2: C11 x86-64 Syscall & Backward Abstract Dataflow + 1-Hop Wrapper Resolution +
            12-Axis Capability Graph + Multi-Language Fingerprinters (Go/Rust/Nim/Zig/WASM/.pyc/.luac)
  - Tier 3: Bounded Universal De-Obfuscation BFS Peeler (depth<=6, 2 MiB, 32:1, 250 ms, SHA-256 dedup)
            + C11 Statistical Cryptanalysis (1B/Multi-byte IoC XOR, CBC/Rolling, Add/Rot)
            + Multi-Language Script Capability IR (Bash, Python AST, Perl, Lua, JS, Awk)
  - Tier 4: Calibrated Correlation-Grouped Bayesian Evidence Fusion (6 Domains + Synergies +
            Hard-Rule Overrides + Honest INCOMPLETE_GAP Coverage Gate)

Security Invariants:
  - Zero cloud, zero network, zero execution of inspected files (never eval/exec/marshal.loads/dlopen)
  - Strict RFC 8259 JSON output (allow_nan=False, zero lone surrogates, byte-level path sanitization)
  - Exit codes: 0 = CLEAN, 1 = SUSPICIOUS | HIGH_RISK | CRITICAL_COMPROMISE, 2 = INCOMPLETE_GAP / error
"""

from __future__ import annotations

import argparse
import ast
import base64
import binascii
import bz2
import codecs
import ctypes
import gzip
import hashlib
import json
import lzma
import math
import os
import re
import stat
import struct
import sys
import time
import zlib
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

# =============================================================================
# Constants, Gap Flags & Syscall Tables
# =============================================================================

SCHEMA_VERSION = "hearthprobe.evidence.v1"
CALIBRATION_ID = "hab2-c2-2026-12"

# Hard anti-DoS resource ceilings
MAX_FILE_FULL_READ = 16 * 1024 * 1024   # 16 MiB full read cap
MAX_T1_ENTROPY_BYTES = 8 * 1024 * 1024  # 8 MiB entropy cap
MAX_DEOBF_DEPTH = 6
MAX_DEOBF_BYTES = 2 * 1024 * 1024       # 2 MiB cumulative decoded cap
MAX_DEOBF_RATIO = 32.0                  # 32:1 decompression ratio cap
MAX_DEOBF_FANOUT = 32
MAX_DEOBF_NODES = 128
MAX_DEOBF_TIME_S = 0.250                # 250 ms/file Tier 3 wall-clock cap
MAX_ZIP_DEPTH = 6
MAX_ZIP_ENTRIES = 500
MAX_AST_NODES = 25000
MAX_AST_DEPTH = 64
MAX_MARSHAL_DEPTH = 16
MAX_MARSHAL_OBJECTS = 8192

# Coverage Gap Bitmask (non-zero prohibits CLEAN verdict -> INCOMPLETE_GAP)
GAP_IO_ERROR            = 1 << 0
GAP_OVERSIZE_SAMPLED    = 1 << 1
GAP_ELF_MALFORMED       = 1 << 2
GAP_CONTAINER_MALFORMED = 1 << 3
GAP_DEOBF_DEPTH_CAP     = 1 << 4
GAP_DEOBF_BYTE_CAP      = 1 << 5
GAP_DEOBF_RATIO_CAP     = 1 << 6
GAP_DEOBF_TIME_CAP      = 1 << 7
GAP_DEOBF_NODE_CAP      = 1 << 8
GAP_ZIP_NESTING_CAP     = 1 << 9
GAP_ZIP_FANOUT_CAP      = 1 << 10
GAP_AST_BUDGET_CAP      = 1 << 11
GAP_BYTECODE_MALFORMED  = 1 << 12

GAP_NAMES: Dict[int, str] = {
    GAP_IO_ERROR:            "GAP_IO_ERROR",
    GAP_OVERSIZE_SAMPLED:    "GAP_T1_OVERSIZE_SAMPLED",
    GAP_ELF_MALFORMED:       "RESILIENCE_ELF_MALFORMED_HEADER",
    GAP_CONTAINER_MALFORMED: "GAP_CONTAINER_MALFORMED",
    GAP_DEOBF_DEPTH_CAP:     "GAP_DEOBF_DEPTH_CAP",
    GAP_DEOBF_BYTE_CAP:      "GAP_DEOBF_BYTE_CAP",
    GAP_DEOBF_RATIO_CAP:     "RESILIENCE_DECOMPRESSION_BOMB",
    GAP_DEOBF_TIME_CAP:      "GAP_DEOBF_TIME_CAP",
    GAP_DEOBF_NODE_CAP:      "GAP_DEOBF_NODE_CAP",
    GAP_ZIP_NESTING_CAP:     "RESILIENCE_ZIP_NESTING_DEPTH",
    GAP_ZIP_FANOUT_CAP:      "RESILIENCE_ZIP_FANOUT_CAP",
    GAP_AST_BUDGET_CAP:      "GAP_AST_BUDGET_CAP",
    GAP_BYTECODE_MALFORMED:  "GAP_BYTECODE_MALFORMED",
}

# Verified Linux x86-64 syscall numbers (asm/unistd_64.h)
X86_64_SYSCALLS: Dict[int, str] = {
    0: "read", 1: "write", 2: "open", 3: "close", 9: "mmap", 10: "mprotect",
    11: "munmap", 32: "dup", 33: "dup2", 41: "socket", 42: "connect",
    43: "accept", 44: "sendto", 45: "recvfrom", 46: "sendmsg", 47: "recvmsg",
    49: "bind", 50: "listen", 54: "setsockopt", 56: "clone", 57: "fork",
    58: "vfork", 59: "execve", 60: "exit", 62: "kill", 78: "getdents",
    87: "unlink", 90: "chmod", 91: "fchmod", 92: "chown", 101: "ptrace",
    105: "setuid", 106: "setgid", 117: "setresuid", 119: "setresgid",
    126: "capset", 155: "pivot_root", 157: "prctl", 161: "chroot",
    165: "mount", 166: "umount2", 172: "iopl", 173: "ioperm",
    175: "init_module", 176: "delete_module", 217: "getdents64",
    231: "exit_group", 246: "kexec_load", 257: "openat", 263: "unlinkat",
    268: "fchmodat", 272: "unshare", 288: "accept4", 292: "dup3",
    308: "setns", 310: "process_vm_readv", 311: "process_vm_writev",
    313: "finit_module", 316: "renameat2", 319: "memfd_create",
    320: "kexec_file_load", 321: "bpf", 322: "execveat", 323: "userfaultfd",
    425: "io_uring_setup", 426: "io_uring_enter", 427: "io_uring_register",
    435: "clone3",
}

# Verified Linux IA-32 int 0x80 syscall numbers (asm/unistd_32.h)
IA32_SYSCALLS: Dict[int, str] = {
    1: "exit", 3: "read", 4: "write", 5: "open", 6: "close", 11: "execve",
    26: "ptrace", 63: "dup2", 90: "mmap", 102: "socketcall", 125: "mprotect",
    128: "init_module", 129: "delete_module", 220: "getdents64",
    283: "kexec_load", 350: "finit_module", 356: "memfd_create",
    357: "bpf", 358: "execveat",
}

# C11 ABI flags
HP_SC_FLAG_DIRECT       = 1 << 0
HP_SC_FLAG_FOLDED       = 1 << 1
HP_SC_FLAG_WRAPPER_1HOP = 1 << 2
HP_SC_FLAG_INT80        = 1 << 3
HP_SC_FLAG_ARG_RDI      = 1 << 4
HP_SC_FLAG_ARG_RDX      = 1 << 5
HP_SC_FLAG_ARG_R8       = 1 << 6

HP_CRYPT_NAMES: Dict[int, str] = {
    1: "XOR_1B",
    2: "XOR_MULTIBYTE",
    3: "CBC_XOR",
    4: "ADDITIVE",
    5: "ROTATE",
    6: "LINEAR_ROLL",
    7: "BITWISE_NOT",
    8: "ADD_ROTATE",
    9: "ADD_ROTATE",
}

HP_CRYPT_MAGIC_NAMES: Dict[int, str] = {
    0: "NONE", 1: "ELF", 2: "SHEBANG", 3: "ZIP", 4: "GZIP",
    5: "WASM", 6: "PDF", 7: "PE", 8: "SCRIPT", 9: "TEXT",
}

# =============================================================================
# C11 Native Core (`libhearthprobe.so`) & Zstd Bindings
# =============================================================================

class HpEntropyResult(ctypes.Structure):
    _fields_ = [
        ("h_global",           ctypes.c_double),
        ("h_win_max",          ctypes.c_double),
        ("h_win_mean",         ctypes.c_double),
        ("h_win_var",          ctypes.c_double),
        ("h_win_min",          ctypes.c_double),
        ("h_win_p95",          ctypes.c_double),
        ("h_cliff_max",        ctypes.c_double),
        ("h_cliff_off",        ctypes.c_uint64),
        ("frac_hi_ent",        ctypes.c_double),
        ("chi2_stat",          ctypes.c_double),
        ("chi2_zscore",        ctypes.c_double),
        ("markov_cond_h",      ctypes.c_double),
        ("markov_mutual_info", ctypes.c_double),
        ("markov_kl_uniform",  ctypes.c_double),
        ("markov_kl_ascii",    ctypes.c_double),
        ("markov_kl_x86",      ctypes.c_double),
        ("printable_ratio",    ctypes.c_double),
        ("null_ratio",         ctypes.c_double),
        ("ioc_order1",         ctypes.c_double),
        ("ioc_diff1",          ctypes.c_double),
        ("total_windows",      ctypes.c_uint64),
        ("total_bytes",        ctypes.c_uint64),
    ]


class HpSyscallEntry(ctypes.Structure):
    _fields_ = [
        ("nr",            ctypes.c_int32),
        ("flags",         ctypes.c_uint32),
        ("site_vaddr",    ctypes.c_uint64),
        ("wrapper_vaddr", ctypes.c_uint64),
        ("arg_rdi",       ctypes.c_uint64),
        ("arg_rdx",       ctypes.c_uint64),
        ("arg_r8",        ctypes.c_uint64),
        ("hit_count",     ctypes.c_uint32),
    ]


class HpSyscallSummary(ctypes.Structure):
    _fields_ = [
        ("total_syscall_sites",        ctypes.c_uint32),
        ("total_int80_sites",          ctypes.c_uint32),
        ("resolved_direct_sites",      ctypes.c_uint32),
        ("resolved_folded_sites",      ctypes.c_uint32),
        ("resolved_wrapper_callsites", ctypes.c_uint32),
        ("unresolved_sites",           ctypes.c_uint32),
        ("wrappers_detected",          ctypes.c_uint32),
        ("entry_count",                ctypes.c_uint32),
        ("entries",                    HpSyscallEntry * 256),
    ]


class HpCryptCandidate(ctypes.Structure):
    _fields_ = [
        ("method",          ctypes.c_uint32),
        ("magic_type",      ctypes.c_uint32),
        ("key_len",         ctypes.c_uint32),
        ("param",           ctypes.c_uint32),
        ("key",             ctypes.c_uint8 * 64),
        ("score",           ctypes.c_double),
        ("printable_ratio", ctypes.c_double),
        ("ioc",             ctypes.c_double),
        ("keyword_hits",    ctypes.c_uint32),
    ]


class HpCryptResult(ctypes.Structure):
    _fields_ = [
        ("count", ctypes.c_uint32),
        ("cands", HpCryptCandidate * 8),
    ]


class _NativeCore:
    def __init__(self) -> None:
        lib_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "libhearthprobe.so")
        self.lib = ctypes.CDLL(lib_path)

        self.lib.hp_analyze_entropy.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(HpEntropyResult)
        ]
        self.lib.hp_analyze_entropy.restype = ctypes.c_int

        self.lib.hp_extract_x86_64_syscalls.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint64, ctypes.POINTER(HpSyscallSummary)
        ]
        self.lib.hp_extract_x86_64_syscalls.restype = ctypes.c_int

        self.lib.hp_xor_cryptanalyze.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(HpCryptResult)
        ]
        self.lib.hp_xor_cryptanalyze.restype = ctypes.c_int

        self.lib.hp_crypt_decrypt.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t,
            ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint32, ctypes.c_uint32,
            ctypes.c_char_p
        ]
        self.lib.hp_crypt_decrypt.restype = ctypes.c_int

        self.lib.hp_dpkg_new.argtypes = [ctypes.c_int]
        self.lib.hp_dpkg_new.restype = ctypes.c_void_p
        self.lib.hp_dpkg_free.argtypes = [ctypes.c_void_p]
        self.lib.hp_dpkg_free.restype = None
        self.lib.hp_dpkg_add_diversion.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        self.lib.hp_dpkg_add_diversion.restype = ctypes.c_int
        self.lib.hp_dpkg_load_md5sums_file.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
        self.lib.hp_dpkg_load_md5sums_file.restype = ctypes.c_int
        self.lib.hp_dpkg_load_list_file.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)
        ]
        self.lib.hp_dpkg_load_list_file.restype = ctypes.c_int
        self.lib.hp_dpkg_finalize.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32)
        ]
        self.lib.hp_dpkg_finalize.restype = ctypes.c_int
        self.lib.hp_dpkg_lookup.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_int)
        ]
        self.lib.hp_dpkg_lookup.restype = ctypes.c_int

    def analyze_entropy(self, data: bytes) -> Dict[str, Any]:
        res = HpEntropyResult()
        if data:
            self.lib.hp_analyze_entropy(data, len(data), ctypes.byref(res))
        return {
            "h_global": round(res.h_global, 4),
            "h_win_max": round(res.h_win_max, 4),
            "h_win_mean": round(res.h_win_mean, 4),
            "h_win_var": round(res.h_win_var, 4),
            "h_win_min": round(res.h_win_min, 4),
            "h_win_p95": round(res.h_win_p95, 4),
            "h_cliff_max": round(res.h_cliff_max, 4),
            "h_cliff_off": int(res.h_cliff_off),
            "frac_hi_ent": round(res.frac_hi_ent, 4),
            "chi2_stat": round(res.chi2_stat, 2),
            "chi2_zscore": round(res.chi2_zscore, 3),
            "markov_cond_h": round(res.markov_cond_h, 4),
            "markov_mutual_info": round(res.markov_mutual_info, 4),
            "markov_kl_uniform": round(res.markov_kl_uniform, 4),
            "markov_kl_ascii": round(res.markov_kl_ascii, 4),
            "markov_kl_x86": round(res.markov_kl_x86, 4),
            "printable_ratio": round(res.printable_ratio, 4),
            "null_ratio": round(res.null_ratio, 4),
            "ioc_order1": round(res.ioc_order1, 5),
            "ioc_diff1": round(res.ioc_diff1, 5),
            "total_windows": int(res.total_windows),
        }

    def extract_x86_64_syscalls(self, code: bytes, vaddr: int = 0) -> Dict[str, Any]:
        summary = HpSyscallSummary()
        if len(code) >= 2:
            self.lib.hp_extract_x86_64_syscalls(code, len(code), vaddr, ctypes.byref(summary))
        entries = []
        for i in range(summary.entry_count):
            e = summary.entries[i]
            is_i80 = bool(e.flags & HP_SC_FLAG_INT80)
            name = (IA32_SYSCALLS if is_i80 else X86_64_SYSCALLS).get(int(e.nr), f"sys_{e.nr}")
            mode = []
            if e.flags & HP_SC_FLAG_DIRECT:
                mode.append("direct")
            if e.flags & HP_SC_FLAG_FOLDED:
                mode.append("folded")
            if e.flags & HP_SC_FLAG_WRAPPER_1HOP:
                mode.append("1hop_wrapper")
            if is_i80:
                mode.append("int80")
            item: Dict[str, Any] = {
                "nr": int(e.nr),
                "name": name,
                "flags": int(e.flags),
                "confidence": mode,
                "site_vaddr": hex(int(e.site_vaddr)),
                "hit_count": int(e.hit_count),
            }
            if e.wrapper_vaddr:
                item["wrapper_vaddr"] = hex(int(e.wrapper_vaddr))
            if e.flags & HP_SC_FLAG_ARG_RDI:
                item["arg_rdi"] = int(e.arg_rdi)
            if e.flags & HP_SC_FLAG_ARG_RDX:
                item["arg_rdx"] = int(e.arg_rdx)
            if e.flags & HP_SC_FLAG_ARG_R8:
                item["arg_r8"] = int(e.arg_r8)
            entries.append(item)
        total_sites = int(summary.total_syscall_sites + summary.total_int80_sites)
        denom = total_sites + int(summary.resolved_wrapper_callsites)
        opaque_ratio = (float(summary.unresolved_sites) / denom) if denom > 0 else 0.0
        return {
            "total_syscall_sites": int(summary.total_syscall_sites),
            "total_int80_sites": int(summary.total_int80_sites),
            "resolved_direct_sites": int(summary.resolved_direct_sites),
            "resolved_folded_sites": int(summary.resolved_folded_sites),
            "resolved_wrapper_callsites": int(summary.resolved_wrapper_callsites),
            "unresolved_sites": int(summary.unresolved_sites),
            "wrappers_detected": int(summary.wrappers_detected),
            "opaque_syscall_ratio": round(opaque_ratio, 4),
            "entries": entries,
        }

    def xor_cryptanalyze(self, data: bytes) -> List[Dict[str, Any]]:
        if len(data) < 16:
            return []
        res = HpCryptResult()
        self.lib.hp_xor_cryptanalyze(data, len(data), ctypes.byref(res))
        cands = []
        for i in range(res.count):
            c = res.cands[i]
            kbytes = bytes(c.key[:c.key_len])
            cands.append({
                "method": int(c.method),
                "method_name": HP_CRYPT_NAMES.get(int(c.method), "UNKNOWN"),
                "magic_type": int(c.magic_type),
                "magic_name": HP_CRYPT_MAGIC_NAMES.get(int(c.magic_type), "NONE"),
                "key_len": int(c.key_len),
                "key_bytes": kbytes,
                "key_hex": kbytes.hex(),
                "param": int(c.param),
                "score": round(c.score, 2),
                "printable_ratio": round(c.printable_ratio, 4),
                "ioc": round(c.ioc, 5),
                "keyword_hits": int(c.keyword_hits),
            })
        return cands

    def crypt_decrypt(self, data: bytes, method: int, key_bytes: bytes, param: int) -> bytes:
        if not data:
            return b""
        out_buf = ctypes.create_string_buffer(len(data))
        key_arr = (ctypes.c_uint8 * max(1, len(key_bytes)))(*key_bytes) if key_bytes else None
        rc = self.lib.hp_crypt_decrypt(
            data, len(data), ctypes.c_uint32(method),
            key_arr, ctypes.c_uint32(len(key_bytes)), ctypes.c_uint32(param),
            out_buf
        )
        if rc != 0:
            return b""
        return out_buf.raw


_CORE: Optional[_NativeCore] = None


def get_native_core() -> _NativeCore:
    global _CORE
    if _CORE is None:
        _CORE = _NativeCore()
    return _CORE


# Bounded streaming Zstd decompressor via ctypes libzstd.so.1 (zero subprocess)
class _ZstdInBuffer(ctypes.Structure):
    _fields_ = [("src", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]


class _ZstdOutBuffer(ctypes.Structure):
    _fields_ = [("dst", ctypes.c_void_p), ("size", ctypes.c_size_t), ("pos", ctypes.c_size_t)]


class _ZstdLoader:
    def __init__(self) -> None:
        self.lib = None
        for name in ("libzstd.so.1", "libzstd.so"):
            try:
                lib = ctypes.CDLL(name)
                lib.ZSTD_createDStream.restype = ctypes.c_void_p
                lib.ZSTD_freeDStream.argtypes = [ctypes.c_void_p]
                lib.ZSTD_freeDStream.restype = ctypes.c_size_t
                lib.ZSTD_initDStream.argtypes = [ctypes.c_void_p]
                lib.ZSTD_initDStream.restype = ctypes.c_size_t
                lib.ZSTD_decompressStream.argtypes = [
                    ctypes.c_void_p, ctypes.POINTER(_ZstdOutBuffer), ctypes.POINTER(_ZstdInBuffer)
                ]
                lib.ZSTD_decompressStream.restype = ctypes.c_size_t
                lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
                lib.ZSTD_isError.restype = ctypes.c_uint
                self.lib = lib
                break
            except OSError:
                continue

    def decompress_bounded(self, data: bytes, max_out: int) -> Tuple[Optional[bytes], bool]:
        """Returns (decompressed_bytes_or_None, bomb_or_limit_hit)."""
        if self.lib is None or not data:
            return None, False
        dstream = self.lib.ZSTD_createDStream()
        if not dstream:
            return None, False
        try:
            rc = self.lib.ZSTD_initDStream(dstream)
            if self.lib.ZSTD_isError(rc):
                return None, False
            in_buf = ctypes.create_string_buffer(data, len(data))
            z_in = _ZstdInBuffer(ctypes.cast(in_buf, ctypes.c_void_p), len(data), 0)
            chunk_sz = 16384
            out_chunk = ctypes.create_string_buffer(chunk_sz)
            out_parts: List[bytes] = []
            total_out = 0
            while z_in.pos < z_in.size:
                z_out = _ZstdOutBuffer(ctypes.cast(out_chunk, ctypes.c_void_p), chunk_sz, 0)
                ret = self.lib.ZSTD_decompressStream(dstream, ctypes.byref(z_out), ctypes.byref(z_in))
                if self.lib.ZSTD_isError(ret):
                    return (b"".join(out_parts) if out_parts else None), False
                if z_out.pos > 0:
                    total_out += z_out.pos
                    if total_out > max_out:
                        return None, True
                    out_parts.append(out_chunk.raw[:z_out.pos])
                if ret == 0:
                    break
            return b"".join(out_parts), False
        finally:
            self.lib.ZSTD_freeDStream(dstream)


_ZSTD = _ZstdLoader()


def bounded_decompress(codec: str, data: bytes, max_bytes: int, max_ratio: float = MAX_DEOBF_RATIO) -> Tuple[Optional[bytes], bool]:
    """
    Strictly streaming bounded decompression for zlib, gzip, xz, bz2, zstd.
    Returns (decoded_bytes_or_None, bomb_detected_bool).
    """
    if not data:
        return None, False
    cap = min(max_bytes, max(4096, int(len(data) * max_ratio)))
    if cap <= 0:
        return None, True

    if codec == "zstd":
        return _ZSTD.decompress_bounded(data, cap)

    try:
        if codec == "zlib":
            decomp = zlib.decompressobj()
            out = decomp.decompress(data, cap + 1)
            if len(out) > cap or decomp.unconsumed_tail:
                return None, True
            tail = decomp.flush(max(1, cap - len(out) + 1))
            if len(out) + len(tail) > cap:
                return None, True
            return out + tail, False
        if codec == "deflate":
            decomp = zlib.decompressobj(-zlib.MAX_WBITS)
            out = decomp.decompress(data, cap + 1)
            if len(out) > cap or decomp.unconsumed_tail:
                return None, True
            tail = decomp.flush(max(1, cap - len(out) + 1))
            if len(out) + len(tail) > cap:
                return None, True
            return out + tail, False
        if codec == "gzip":
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = decomp.decompress(data, cap + 1)
            if len(out) > cap or decomp.unconsumed_tail:
                return None, True
            tail = decomp.flush(max(1, cap - len(out) + 1))
            if len(out) + len(tail) > cap:
                return None, True
            return out + tail, False
        if codec == "xz":
            decomp = lzma.LZMADecompressor()
            out = decomp.decompress(data, max_length=cap + 1)
            if len(out) > cap or (not decomp.eof and not decomp.needs_input):
                return None, True
            return out, False
        if codec == "bz2":
            decomp = bz2.BZ2Decompressor()
            out = decomp.decompress(data, max_length=cap + 1)
            if len(out) > cap or (not decomp.eof and not decomp.needs_input):
                return None, True
            return out, False
    except (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError):
        return None, False
    return None, False


# =============================================================================
# Byte-Level Path Sanitization & RFC 8259 JSON Hygiene
# =============================================================================

_BIDI_CHARS = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f")
_ANSI_ESC_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def sanitize_path(path: Any) -> Tuple[str, Optional[str], List[str]]:
    """
    Sanitize an arbitrary OS path (handling non-UTF-8 bytes, lone surrogates,
    C0/C1 control chars, ANSI escapes, and Unicode Bidi spoofing).
    Returns (safe_str, raw_hex_if_anomalous_or_None, path_anomalies).
    """
    raw = path if isinstance(path, (bytes, bytearray)) else os.fsencode(str(path))
    anomalies: List[str] = []
    needs_hex = False

    try:
        decoded = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        decoded = raw.decode("utf-8", errors="replace")
        needs_hex = True
        anomalies.append("PATH_NON_UTF8_BYTES")

    if _ANSI_ESC_RE.search(decoded):
        anomalies.append("PATH_ANSI_ESCAPE")
        needs_hex = True

    out_chars: List[str] = []
    for ch in decoded:
        cp = ord(ch)
        if ch in _BIDI_CHARS:
            anomalies.append("FILENAME_BIDI_OVERRIDE_DETECTED")
            anomalies.append("PATH_UNICODE_BIDI_SPOOF")
            out_chars.append(f"\\u{cp:04x}")
            needs_hex = True
        elif cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
            anomalies.append("PATH_CONTROL_CHAR")
            out_chars.append(f"\\x{cp:02x}")
            needs_hex = True
        elif 0xD800 <= cp <= 0xDFFF:
            out_chars.append(f"\\u{cp:04x}")
            needs_hex = True
        else:
            out_chars.append(ch)

    safe_str = "".join(out_chars)
    dedup_anom = sorted(set(anomalies))
    return safe_str, (raw.hex() if needs_hex else None), dedup_anom


def _sanitize_text_rfc8259(text: str) -> str:
    """Escape raw C0/C1/DEL control chars, Unicode Bidi overrides, and lone surrogates."""
    out: List[str] = []
    for ch in text:
        cp = ord(ch)
        if ch in _BIDI_CHARS or (0xD800 <= cp <= 0xDFFF):
            out.append(f"\\u{cp:04x}")
        elif cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
            out.append(f"\\x{cp:02x}")
        else:
            out.append(ch)
    return "".join(out)


def _sanitize_obj(obj: Any) -> Any:
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            return 0.0
        return obj
    if isinstance(obj, str):
        return _sanitize_text_rfc8259(obj)
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return bytes(obj).hex()
    if isinstance(obj, dict):
        return {_sanitize_text_rfc8259(str(k)): _sanitize_obj(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_obj(x) for x in obj]
    if isinstance(obj, set):
        return sorted(_sanitize_obj(x) for x in obj)
    return _sanitize_text_rfc8259(str(obj))


def strict_json_dumps(obj: Any, indent: Optional[int] = None) -> str:
    return json.dumps(_sanitize_obj(obj), indent=indent, allow_nan=False, ensure_ascii=True, sort_keys=False)


# =============================================================================
# TIER 0: Offline Package Provenance Oracle (dpkg + usrmerge + diversions)
# =============================================================================

_CRITICAL_CONFFILE_PREFIXES = (
    "etc/pam.d/",
    "etc/sudoers",
    "etc/ld.so.conf",
    "etc/ld.so.preload",
    "etc/cron",
    "etc/systemd/system/",
    "etc/ssh/sshd_config",
    "etc/udev/rules.d/",
    "etc/modprobe.d/",
    "etc/modules-load.d/",
)

_SYSTEM_EXEC_PREFIXES = (
    "bin/", "sbin/", "usr/bin/", "usr/sbin/",
    "lib/", "lib64/", "usr/lib/", "usr/lib64/", "usr/libexec/",
    "boot/",
    "etc/systemd/system/", "etc/cron.d/", "etc/cron.daily/",
    "etc/cron.hourly/", "etc/cron.weekly/", "etc/cron.monthly/",
    "etc/init.d/", "etc/pam.d/", "etc/ld.so.preload",
    "etc/udev/rules.d/", "etc/modprobe.d/",
)

_GENERATED_SYS_ALLOW = (
    "etc/ld.so.cache",
    "usr/lib/modules/",  # modules.dep / modules.alias generated by depmod
    "etc/alternatives/",
    "etc/ssl/certs/",
)

_CRITICAL_SYS_BASENAMES = {
    "libc.so.6", "ld-linux-x86-64.so.2", "ld-linux.so.2",
    "sshd", "sudo", "su", "login", "systemd", "init", "dbus-daemon",
}


class _NativeDpkgMapProxy:
    """Lightweight dict-like view over the C11 compact dpkg index (zero Python dict RAM overhead)."""

    def __init__(self, oracle: "RootfsProvenanceOracle", md5_only: bool) -> None:
        self._oracle = oracle
        self._md5_only = md5_only

    def __len__(self) -> int:
        return self._oracle._md5_count if self._md5_only else self._oracle._owner_count

    def __contains__(self, rel: object) -> bool:
        if not isinstance(rel, str):
            return False
        res = self._oracle._native_lookup(rel)
        if res is None:
            return False
        return (res[0] is not None) if self._md5_only else True

    def __getitem__(self, rel: str) -> Any:
        res = self._oracle._native_lookup(rel)
        if res is None:
            raise KeyError(rel)
        md5_hex, pkg = res
        if self._md5_only:
            if md5_hex is None:
                raise KeyError(rel)
            return (md5_hex, pkg)
        return pkg

    def get(self, rel: str, default: Any = None) -> Any:
        try:
            return self[rel]
        except KeyError:
            return default


class RootfsProvenanceOracle:
    """Offline read-only dpkg provenance index with C11 compact storage, usrmerge and diversions."""

    def __init__(self, rootfs_dir: str) -> None:
        self.rootfs = os.path.abspath(rootfs_dir)
        self.usrmerge = self._detect_usrmerge()
        self.installed_pkgs: Dict[str, Dict[str, Any]] = {}
        self._pkg_list: List[str] = []
        self._pkg_id_map: Dict[str, int] = {}
        self._pkg_md5_counts: Dict[str, int] = {}
        self._pkg_list_exec_counts: Dict[str, int] = {}
        self._native_core = get_native_core()
        self._native_handle: Optional[int] = None
        self._md5_count = 0
        self._owner_count = 0
        self.md5_map: Any = _NativeDpkgMapProxy(self, md5_only=True)
        self.owner_map: Any = _NativeDpkgMapProxy(self, md5_only=False)
        self.conffiles: Dict[str, Tuple[str, str, bool]] = {}  # canon_rel -> (md5_hex, pkg, is_crit)
        self.diversions: Dict[str, Tuple[str, str]] = {}     # orig_rel -> (diverted_rel, pkg)
        self.db_loaded = False
        self.db_anomalies: List[str] = []
        self._load_dpkg()

    def __del__(self) -> None:
        h = getattr(self, "_native_handle", None)
        if h:
            try:
                self._native_core.lib.hp_dpkg_free(h)
            except Exception:
                pass
            self._native_handle = None

    def _get_pkg_id(self, pkg_base: str) -> int:
        pid = self._pkg_id_map.get(pkg_base)
        if pid is None:
            pid = len(self._pkg_list)
            self._pkg_id_map[pkg_base] = pid
            self._pkg_list.append(pkg_base)
        return pid

    def _native_lookup(self, canon_rel: str) -> Optional[Tuple[Optional[str], str]]:
        if not self._native_handle:
            return None
        md5_arr = (ctypes.c_uint8 * 16)()
        pkg_id = ctypes.c_uint32(0)
        has_md5 = ctypes.c_int(0)
        found = self._native_core.lib.hp_dpkg_lookup(
            self._native_handle,
            canon_rel.encode("utf-8", errors="surrogateescape"),
            md5_arr,
            ctypes.byref(pkg_id),
            ctypes.byref(has_md5),
        )
        if not found:
            return None
        pid = int(pkg_id.value)
        pkg = self._pkg_list[pid] if pid < len(self._pkg_list) else ""
        md5_hex = bytes(md5_arr).hex() if has_md5.value else None
        return (md5_hex, pkg)

    def _detect_usrmerge(self) -> bool:
        for d in ("bin", "sbin", "lib"):
            p = os.path.join(self.rootfs, d)
            try:
                if os.path.islink(p):
                    tgt = os.readlink(p).lstrip("/")
                    if tgt == f"usr/{d}" or tgt.endswith(f"/usr/{d}"):
                        return True
            except OSError:
                pass
        return False

    def canonicalize_rel(self, rel_path: str) -> str:
        p = rel_path.lstrip("/")
        while "//" in p:
            p = p.replace("//", "/")
        if self.usrmerge:
            for short, full in (
                ("bin/", "usr/bin/"),
                ("sbin/", "usr/sbin/"),
                ("lib/", "usr/lib/"),
                ("lib64/", "usr/lib64/"),
                ("lib32/", "usr/lib32/"),
                ("libx32/", "usr/libx32/"),
            ):
                if p.startswith(short):
                    p = full + p[len(short):]
                    break
        return p

    def _load_dpkg(self) -> None:
        status_path = os.path.join(self.rootfs, "var", "lib", "dpkg", "status")
        info_dir = os.path.join(self.rootfs, "var", "lib", "dpkg", "info")
        div_path = os.path.join(self.rootfs, "var", "lib", "dpkg", "diversions")

        if not os.path.isfile(status_path):
            return

        lib = self._native_core.lib
        handle = lib.hp_dpkg_new(1 if self.usrmerge else 0)
        if not handle:
            self.db_anomalies.append("DPKG_NATIVE_ALLOC_ERROR")
            return
        self._native_handle = handle

        # 1. Parse var/lib/dpkg/diversions
        if os.path.isfile(div_path):
            try:
                with open(div_path, "r", encoding="utf-8", errors="replace") as f:
                    lines = [ln.rstrip("\r\n") for ln in f]
                for i in range(0, len(lines) - 2, 3):
                    orig = self.canonicalize_rel(lines[i])
                    div_to = self.canonicalize_rel(lines[i + 1])
                    pkg = lines[i + 2].strip()
                    if orig and div_to:
                        self.diversions[orig] = (div_to, pkg)
                        lib.hp_dpkg_add_diversion(
                            handle,
                            orig.encode("utf-8", errors="surrogateescape"),
                            div_to.encode("utf-8", errors="surrogateescape"),
                        )
            except OSError:
                pass

        # 2. Parse var/lib/dpkg/status
        try:
            with open(status_path, "r", encoding="utf-8", errors="replace") as f:
                cur_pkg = ""
                cur_arch = ""
                cur_ver = ""
                cur_status = ""
                cur_ma = ""
                in_conffiles = False
                cur_conffiles: List[Tuple[str, str]] = []

                def flush_stanza() -> None:
                    if not cur_pkg:
                        return
                    if cur_status == "install ok installed":
                        key = f"{cur_pkg}:{cur_arch}" if (cur_ma == "same" and cur_arch) else cur_pkg
                        self.installed_pkgs[key] = {
                            "name": cur_pkg, "arch": cur_arch, "version": cur_ver, "multi_arch": cur_ma
                        }
                        self.installed_pkgs.setdefault(cur_pkg, self.installed_pkgs[key])
                        self._get_pkg_id(cur_pkg)
                        for cf_path, cf_md5 in cur_conffiles:
                            cp = self.canonicalize_rel(cf_path)
                            is_crit = any(cp == pref or cp.startswith(pref) for pref in _CRITICAL_CONFFILE_PREFIXES)
                            self.conffiles[cp] = (cf_md5, cur_pkg, is_crit)

                for raw_line in f:
                    line = raw_line.rstrip("\r\n")
                    if not line:
                        flush_stanza()
                        cur_pkg = cur_arch = cur_ver = cur_status = cur_ma = ""
                        in_conffiles = False
                        cur_conffiles = []
                        continue
                    if line[0] in (" ", "\t"):
                        if in_conffiles:
                            parts = line.strip().split()
                            if len(parts) >= 2 and len(parts[1]) == 32:
                                cur_conffiles.append((parts[0], parts[1].lower()))
                        continue
                    in_conffiles = False
                    if ":" not in line:
                        continue
                    k, v = line.split(":", 1)
                    v = v.strip()
                    if k == "Package":
                        cur_pkg = v
                    elif k == "Architecture":
                        cur_arch = v
                    elif k == "Version":
                        cur_ver = v
                    elif k == "Status":
                        cur_status = v
                    elif k == "Multi-Arch":
                        cur_ma = v
                    elif k == "Conffiles":
                        in_conffiles = True
                flush_stanza()
            self.db_loaded = True
        except OSError:
            self.db_anomalies.append("DPKG_STATUS_READ_ERROR")
            return

        # 3. Parse var/lib/dpkg/info/*.md5sums and *.list directly in C11 (low RSS, fast)
        if not os.path.isdir(info_dir):
            return
        try:
            with os.scandir(info_dir) as it:
                for entry in it:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    name = entry.name
                    if name.endswith(".md5sums"):
                        pkg_key = name[:-8]
                        pkg_base = pkg_key.split(":", 1)[0]
                        if pkg_key not in self.installed_pkgs and pkg_base not in self.installed_pkgs:
                            continue
                        pid = self._get_pkg_id(pkg_base)
                        cnt = lib.hp_dpkg_load_md5sums_file(
                            handle,
                            os.fsencode(entry.path),
                            ctypes.c_uint32(pid),
                        )
                        if cnt >= 0:
                            self._pkg_md5_counts[pkg_base] = self._pkg_md5_counts.get(pkg_base, 0) + cnt
                    elif name.endswith(".list"):
                        pkg_key = name[:-5]
                        pkg_base = pkg_key.split(":", 1)[0]
                        if pkg_key not in self.installed_pkgs and pkg_base not in self.installed_pkgs:
                            continue
                        pid = self._get_pkg_id(pkg_base)
                        sys_cnt = ctypes.c_uint32(0)
                        lib.hp_dpkg_load_list_file(
                            handle,
                            os.fsencode(entry.path),
                            ctypes.c_uint32(pid),
                            ctypes.byref(sys_cnt),
                        )
                        self._pkg_list_exec_counts[pkg_base] = (
                            self._pkg_list_exec_counts.get(pkg_base, 0) + int(sys_cnt.value)
                        )
            out_md5 = ctypes.c_uint32(0)
            out_own = ctypes.c_uint32(0)
            lib.hp_dpkg_finalize(handle, ctypes.byref(out_md5), ctypes.byref(out_own))
            self._md5_count = int(out_md5.value)
            self._owner_count = int(out_own.value)
        except OSError:
            self.db_anomalies.append("DPKG_INFO_SCAN_ERROR")

    def resolve_rel_path(self, target_path: str) -> Optional[str]:
        abs_t = os.path.abspath(target_path)
        if self.rootfs == "/":
            return self.canonicalize_rel(abs_t.lstrip("/"))
        prefix = self.rootfs.rstrip("/") + "/"
        if abs_t.startswith(prefix):
            return self.canonicalize_rel(abs_t[len(prefix):])
        return None

    def classify(
        self,
        target_path: str,
        md5_hex: str,
        file_mode: int,
        magic_head: bytes,
        fdo_note: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        rel = self.resolve_rel_path(target_path)
        if not self.db_loaded or rel is None:
            return {
                "class": "UNPACKAGED",
                "rel_path": rel,
                "package_owner": None,
                "md5_match": None,
                "is_critical_target": False,
                "anomalies": [],
            }

        anomalies: List[str] = []
        basename = os.path.basename(rel)
        is_crit_bin = (
            basename in _CRITICAL_SYS_BASENAMES
            or basename.startswith("libpam")
            or rel.startswith("boot/")
            or "/security/" in rel
        )

        # 1. Check .md5sums table
        if rel in self.md5_map:
            exp_md5, pkg = self.md5_map[rel]
            if fdo_note and fdo_note.get("name") and fdo_note["name"] != pkg:
                # Some Debian binary packages come from a source package with a different name,
                # so check version mismatch specifically if name matches.
                pass
            if fdo_note and fdo_note.get("name") == pkg and fdo_note.get("version"):
                pkg_meta = self.installed_pkgs.get(pkg)
                if pkg_meta and pkg_meta.get("version") and fdo_note["version"] != pkg_meta["version"]:
                    anomalies.append("ELF_FDO_NOTE_VERSION_MISMATCH")
                    return {
                        "class": "TAMPERED_PKG",
                        "rel_path": rel,
                        "package_owner": pkg,
                        "expected_md5": exp_md5,
                        "actual_md5": md5_hex,
                        "md5_match": (md5_hex == exp_md5),
                        "is_critical_target": is_crit_bin,
                        "anomalies": anomalies,
                    }

            if md5_hex == exp_md5:
                return {
                    "class": "VERIFIED_PKG",
                    "rel_path": rel,
                    "package_owner": pkg,
                    "expected_md5": exp_md5,
                    "actual_md5": md5_hex,
                    "md5_match": True,
                    "is_critical_target": is_crit_bin,
                    "anomalies": anomalies,
                }
            else:
                anomalies.append("DPKG_MD5_MISMATCH")
                return {
                    "class": "TAMPERED_PKG",
                    "rel_path": rel,
                    "package_owner": pkg,
                    "expected_md5": exp_md5,
                    "actual_md5": md5_hex,
                    "md5_match": False,
                    "is_critical_target": is_crit_bin,
                    "anomalies": anomalies,
                }

        # 2. Check conffiles table
        if rel in self.conffiles:
            exp_md5, pkg, is_crit_cf = self.conffiles[rel]
            if md5_hex == exp_md5:
                return {
                    "class": "VERIFIED_PKG",
                    "rel_path": rel,
                    "package_owner": pkg,
                    "expected_md5": exp_md5,
                    "actual_md5": md5_hex,
                    "md5_match": True,
                    "is_conffile": True,
                    "is_critical_target": is_crit_cf,
                    "anomalies": [],
                }
            if is_crit_cf:
                anomalies.append("CRITICAL_CONFFILE_MODIFIED")
                return {
                    "class": "TAMPERED_PKG",
                    "rel_path": rel,
                    "package_owner": pkg,
                    "expected_md5": exp_md5,
                    "actual_md5": md5_hex,
                    "md5_match": False,
                    "is_conffile": True,
                    "is_critical_target": True,
                    "anomalies": anomalies,
                }
            return {
                "class": "UNPACKAGED",
                "rel_path": rel,
                "package_owner": pkg,
                "md5_match": False,
                "is_conffile": True,
                "is_critical_target": False,
                "anomalies": ["MUTABLE_CONFFILE_MODIFIED"],
            }

        # 3. Owned in .list without md5sums
        in_sys_dir = any(rel == pref or rel.startswith(pref) for pref in _SYSTEM_EXEC_PREFIXES)
        is_allowed_gen = any(rel == a or rel.startswith(a) for a in _GENERATED_SYS_ALLOW)
        is_exec_bit = bool(file_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
        is_exec_magic = (
            magic_head.startswith(b"\x7fELF")
            or magic_head.startswith(b"#!")
            or magic_head.startswith(b"\x00asm\x01\x00\x00\x00")
            or magic_head.startswith(b"\x1bLua")
            or rel.endswith((".so", ".ko", ".ko.xz", ".ko.zst", ".ko.gz", ".sh", ".py", ".service"))
            or ".so." in basename
            or rel == "etc/ld.so.preload"
        )
        if rel in self.owner_map:
            pkg = self.owner_map[rel]
            if in_sys_dir and not is_allowed_gen and (is_exec_bit or is_exec_magic):
                # System executable listed in .list but missing from .md5sums (absent/truncated md5sums!)
                # Never grant VERIFIED_PKG credit or bypass Tier 2 scanning!
                anom = ["DPKG_MD5SUMS_MISSING_OR_TRUNCATED"]
                if self._pkg_md5_counts.get(pkg, 0) == 0:
                    anom.append("DPKG_PKG_MD5SUMS_EMPTY_OR_ABSENT")
                return {
                    "class": "UNVERIFIED_PKG_NO_MD5",
                    "rel_path": rel,
                    "package_owner": pkg,
                    "md5_match": None,
                    "is_critical_target": True,
                    "anomalies": anom,
                }
            return {
                "class": "VERIFIED_PKG",
                "rel_path": rel,
                "package_owner": pkg,
                "md5_match": None,
                "is_critical_target": is_crit_bin,
                "anomalies": ["OWNED_NO_MD5SUMS"],
            }

        # 4. Check __pycache__/*.pyc whose corresponding .py is owned
        if "__pycache__/" in rel and rel.endswith(".pyc"):
            parent = os.path.dirname(os.path.dirname(rel))
            mod_name = os.path.basename(rel).split(".", 1)[0] + ".py"
            py_rel = f"{parent}/{mod_name}" if parent else mod_name
            if py_rel in self.owner_map:
                return {
                    "class": "VERIFIED_PKG",
                    "rel_path": rel,
                    "package_owner": self.owner_map[py_rel],
                    "md5_match": None,
                    "is_critical_target": False,
                    "anomalies": [],
                }

        # 5. Check Ghost System Binary
        if in_sys_dir and not is_allowed_gen:
            if is_exec_bit or is_exec_magic:
                return {
                    "class": "GHOST_SYS_BIN",
                    "rel_path": rel,
                    "package_owner": None,
                    "md5_match": None,
                    "is_critical_target": True,
                    "anomalies": ["UNOWNED_SYSTEM_BINARY"],
                }

        return {
            "class": "UNPACKAGED",
            "rel_path": rel,
            "package_owner": None,
            "md5_match": None,
            "is_critical_target": False,
            "anomalies": [],
        }


# =============================================================================
# TIER 1: Exact Container Parsers (ELF, PNG, PDF, ZIP) & Polyglot Carving
# =============================================================================

_STANDARD_INTERPS = {
    "/lib64/ld-linux-x86-64.so.2",
    "/lib/ld-linux.so.2",
    "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
    "/lib/ld-linux-aarch64.so.1",
    "/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
    "/lib/ld-linux-armhf.so.3",
    "/lib/ld-musl-x86_64.so.1",
    "/lib/ld-musl-aarch64.so.1",
    "/usr/lib64/ld-linux-x86-64.so.2",
}

_INTERPOSE_HOOK_SYMS = {
    "getdents", "getdents64", "readdir", "readdir64", "readdir_r",
    "pam_authenticate", "pam_sm_authenticate", "pam_open_session",
    "SSL_write", "SSL_read", "pcap_loop",
}

_INTERPOSE_SECONDARY_SYMS = {
    "open", "open64", "openat", "openat64", "execve", "unlink", "unlinkat",
    "stat", "__xstat", "lstat", "__lxstat", "accept", "connect",
}

_SUSPICIOUS_RUNPATH_PREFIXES = ("/tmp", "/dev/shm", "/var/tmp", "/run/shm")

_CORE_RUNTIME_LIBS = (
    "libc.so", "libm.so", "libdl.so", "libpthread.so", "librt.so",
    "libgcc_s.so", "libstdc++.so", "ld-linux", "libresolv.so", "libutil.so",
)

_RODATA_HOOK_TARGET_BYTES = (
    b"\x00readdir\x00", b"\x00readdir64\x00", b"\x00getdents\x00", b"\x00getdents64\x00",
    b"\x00pam_authenticate\x00", b"\x00pam_sm_authenticate\x00",
    b"\x00SSL_write\x00", b"\x00SSL_read\x00", b"\x00pcap_loop\x00",
)


def _has_valid_zip_tail(data: bytes) -> bool:
    """Strictly verify a structurally valid ZIP EOCD -> Central Directory -> Local File Header."""
    n = len(data)
    if n < 22:
        return False
    search_start = max(0, n - 65557)
    pos = n
    while pos > search_start:
        eocd_off = data.rfind(b"PK\x05\x06", search_start, pos)
        if eocd_off == -1:
            return False
        if eocd_off + 22 <= n:
            (_d1, _d2, _ed, entries_total, cd_size, cd_offset, cmt_len) = struct.unpack_from(
                "<HHHHIIH", data, eocd_off + 4
            )
            eof_zip = eocd_off + 22 + cmt_len
            if (
                eof_zip <= n
                and entries_total >= 1
                and cd_size >= 46
                and cd_offset + cd_size <= eocd_off
                and data[cd_offset:cd_offset + 4] == b"PK\x01\x02"
            ):
                # Also validate first CD entry points to a real Local File Header (PK\x03\x04)
                local_off = struct.unpack_from("<I", data, cd_offset + 42)[0]
                if local_off + 30 <= cd_offset and data[local_off:local_off + 4] == b"PK\x03\x04":
                    return True
        pos = eocd_off
    return False


def _safe_cstr(buf: bytes, off: int, limit: int = 512) -> Tuple[str, bool]:
    """Read null-terminated C string safely. Returns (string, was_null_terminated)."""
    if off < 0 or off >= len(buf):
        return "", False
    end = buf.find(b"\x00", off, min(len(buf), off + limit))
    if end == -1:
        return buf[off:min(len(buf), off + limit)].decode("utf-8", errors="replace"), False
    return buf[off:end].decode("utf-8", errors="replace"), True


def _parse_elf_notes(note_bytes: bytes, out: Dict[str, Any]) -> None:
    pos = 0
    nlen = len(note_bytes)
    while pos + 12 <= nlen:
        namesz, descsz, ntype = struct.unpack_from("<III", note_bytes, pos)
        pos += 12
        if namesz > 1024 or descsz > 65536:
            break
        name_end = pos + namesz
        name_aligned = pos + ((namesz + 3) & ~3)
        desc_end = name_aligned + descsz
        next_pos = name_aligned + ((descsz + 3) & ~3)
        if desc_end > nlen or next_pos < pos:
            break
        name = note_bytes[pos:name_end].rstrip(b"\x00")
        desc = note_bytes[name_aligned:desc_end]
        if name == b"GNU" and ntype == 3 and 8 <= descsz <= 64:
            out["build_id"] = desc.hex()
        elif name == b"FDO" and ntype == 0xCAFE1A7E and descsz > 2:
            try:
                jtxt = desc.rstrip(b"\x00").decode("utf-8", errors="strict")
                parsed = json.loads(jtxt)
                if isinstance(parsed, dict):
                    out["fdo_package_note"] = {
                        "type": str(parsed.get("type", "")),
                        "name": str(parsed.get("name", "")),
                        "version": str(parsed.get("version", "")),
                    }
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                pass
        pos = next_pos


def parse_elf(data: bytes, file_size: int) -> Dict[str, Any]:
    """Hardened, overflow-checked ELF32/ELF64 structural parser."""
    res: Dict[str, Any] = {
        "valid": False,
        "bits": 0,
        "e_type": 0,
        "e_machine": 0,
        "e_entry": 0,
        "is_static": False,
        "is_stripped": False,
        "has_shdrs": False,
        "build_id": None,
        "fdo_package_note": None,
        "interp": None,
        "dt_needed": [],
        "dt_runpath": [],
        "dt_audit": [],
        "dynsym_imports": [],
        "dynsym_exports": [],
        "pf_x_segments": [],  # list of (vaddr, bytes)
        "eof_logical": 0,
        "overlay_off": 0,
        "overlay_size": 0,
        "anomalies": [],
        "gap_bits": 0,
        "carved_blobs": [],
    }
    n = len(data)
    if n < 52 or data[:4] != b"\x7fELF":
        res["anomalies"].append("RESILIENCE_ELF_MALFORMED_HEADER")
        res["gap_bits"] |= GAP_ELF_MALFORMED
        return res

    ei_class = data[4]
    ei_data = data[5]
    ei_ver = data[6]
    if ei_class not in (1, 2) or ei_data not in (1, 2) or ei_ver != 1:
        res["anomalies"].append("RESILIENCE_ELF_MALFORMED_HEADER")
        res["gap_bits"] |= GAP_ELF_MALFORMED
        return res

    is64 = (ei_class == 2)
    res["bits"] = 64 if is64 else 32
    end = "<" if ei_data == 1 else ">"

    if is64 and n < 64:
        res["anomalies"].append("RESILIENCE_ELF_MALFORMED_HEADER")
        res["gap_bits"] |= GAP_ELF_MALFORMED
        return res

    if is64:
        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
         e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = (
            struct.unpack_from(end + "HHIQQQIHHHHHH", data, 16)
        )
    else:
        (e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
         e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = (
            struct.unpack_from(end + "HHIIIIIHHHHHH", data, 16)
        )

    res["valid"] = True
    res["e_type"] = e_type
    res["e_machine"] = e_machine
    res["e_entry"] = e_entry

    if e_machine == 247:
        res["anomalies"].append("ELF_EM_BPF_OBJECT")

    # Overflow & bounds checks on program/section header tables
    eof_logical = e_ehsize if e_ehsize <= file_size else 64
    malformed = False

    if e_phnum > 4096 or (e_phnum > 0 and e_phentsize < (56 if is64 else 32)):
        malformed = True
    elif e_phnum > 0:
        ph_end = e_phoff + e_phnum * e_phentsize
        if e_phoff > file_size or ph_end > file_size or ph_end < e_phoff:
            malformed = True
        else:
            eof_logical = max(eof_logical, ph_end)

    if e_shnum > 65535 or (e_shnum > 0 and e_shentsize < (64 if is64 else 40)):
        malformed = True
    elif e_shnum > 0 and e_shoff > 0:
        sh_end = e_shoff + e_shnum * e_shentsize
        if e_shoff > file_size or sh_end > file_size or sh_end < e_shoff:
            malformed = True
        else:
            eof_logical = max(eof_logical, sh_end)
            res["has_shdrs"] = True
    elif e_shnum == 0 and e_type in (2, 3):
        res["anomalies"].append("ELF_NO_SHDRS")

    if e_shnum > 0 and e_shstrndx != 0 and e_shstrndx != 0xFFFF and e_shstrndx >= e_shnum:
        malformed = True

    if malformed:
        res["anomalies"].append("RESILIENCE_ELF_MALFORMED_HEADER")
        res["gap_bits"] |= GAP_ELF_MALFORMED

    # Parse Program Headers
    pt_loads: List[Tuple[int, int, int, int, int]] = []  # (p_flags, p_offset, p_vaddr, p_filesz, p_memsz)
    has_dynamic = False
    has_gnu_relro = False
    has_init_array = False
    dyn_off = dyn_sz = 0
    entry_in_exec = False
    entry_in_wx = False

    if e_phnum > 0 and e_phnum <= 4096 and e_phentsize >= (56 if is64 else 32):
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + (56 if is64 else 32) > n:
                break
            if is64:
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = (
                    struct.unpack_from(end + "IIQQQQQQ", data, off)
                )
            else:
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = (
                    struct.unpack_from(end + "IIIIIIII", data, off)
                )

            seg_end = p_offset + p_filesz
            if seg_end < p_offset or seg_end > file_size:
                res["anomalies"].append("RESILIENCE_ELF_MALFORMED_HEADER")
                res["gap_bits"] |= GAP_ELF_MALFORMED
                continue
            if p_filesz > 0:
                eof_logical = max(eof_logical, seg_end)

            if p_type == 1:  # PT_LOAD
                pt_loads.append((p_flags, p_offset, p_vaddr, p_filesz, p_memsz))
                is_w = bool(p_flags & 2)
                is_x = bool(p_flags & 1)
                if is_w and is_x:
                    res["anomalies"].append("ELF_WX_SEGMENT")
                if is_x and p_filesz > 0 and seg_end <= n:
                    # Cap extracted PF_X segment slice to 12 MiB for bounded Tier 2 analysis
                    res["pf_x_segments"].append((p_vaddr, data[p_offset:min(seg_end, p_offset + 12 * 1024 * 1024)]))
                if e_entry != 0 and p_vaddr <= e_entry < p_vaddr + p_memsz:
                    if is_x:
                        entry_in_exec = True
                    if is_w and is_x:
                        entry_in_wx = True
            elif p_type == 2:  # PT_DYNAMIC
                has_dynamic = True
                dyn_off, dyn_sz = p_offset, p_filesz
            elif p_type == 3:  # PT_INTERP
                if p_filesz > 0 and seg_end <= n:
                    interp_str, _ = _safe_cstr(data, p_offset, min(p_filesz, 256))
                    res["interp"] = interp_str
                    if interp_str and interp_str not in _STANDARD_INTERPS:
                        if not (interp_str.startswith("/lib") or interp_str.startswith("/usr/lib")):
                            res["anomalies"].append("ELF_UNEXPECTED_INTERP")
            elif p_type == 4:  # PT_NOTE
                if p_filesz > 0 and seg_end <= n:
                    _parse_elf_notes(data[p_offset:seg_end], res)
            elif p_type == 0x6474E551:  # PT_GNU_STACK
                if p_flags & 1:  # PF_X
                    res["anomalies"].append("ELF_EXEC_STACK")
            elif p_type == 0x6474E552:  # PT_GNU_RELRO
                has_gnu_relro = True

    if e_type in (2, 3) and e_entry != 0 and pt_loads:
        if not entry_in_exec or entry_in_wx:
            res["anomalies"].append("ELF_ENTRY_ANOMALY")

    # Helper to convert vaddr -> file offset via PT_LOAD
    def vaddr_to_off(va: int) -> Optional[int]:
        for _, p_off, p_va, p_fsz, _ in pt_loads:
            if p_va <= va < p_va + p_fsz:
                return p_off + (va - p_va)
        return None

    # Parse Section Headers (if valid)
    has_symtab = False
    sec_names: List[str] = []
    shstr_off = shstr_sz = 0
    sections: List[Tuple[int, int, int, int, int, int, int]] = []  # (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link)

    if res["has_shdrs"] and not malformed and e_shnum <= 65535:
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + (64 if is64 else 40) > n:
                break
            if is64:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _, _, sh_entsize = (
                    struct.unpack_from(end + "IIQQQQIIQQ", data, off)
                )
            else:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, _, _, sh_entsize = (
                    struct.unpack_from(end + "IIIIIIIIII", data, off)
                )
            if sh_type != 8:  # SHT_NOBITS
                if sh_offset + sh_size < sh_offset or sh_offset + sh_size > file_size:
                    res["anomalies"].append("RESILIENCE_ELF_MALFORMED_HEADER")
                    res["gap_bits"] |= GAP_ELF_MALFORMED
                    continue
                if sh_size > 0:
                    eof_logical = max(eof_logical, sh_offset + sh_size)
            if sh_type == 2:  # SHT_SYMTAB
                has_symtab = True
            sections.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link))
            if i == e_shstrndx:
                shstr_off, shstr_sz = sh_offset, sh_size

        # Validate .shstrtab null termination
        if shstr_sz > 0 and shstr_off + shstr_sz <= n:
            if data[shstr_off + shstr_sz - 1] != 0:
                res["anomalies"].append("RESILIENCE_ELF_MALFORMED_HEADER")
                res["gap_bits"] |= GAP_ELF_MALFORMED
            shstr = data[shstr_off:shstr_off + shstr_sz]
            for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link in sections:
                sname, terminated = _safe_cstr(shstr, sh_name, 128)
                if not terminated and sh_name < len(shstr):
                    res["anomalies"].append("RESILIENCE_ELF_MALFORMED_HEADER")
                    res["gap_bits"] |= GAP_ELF_MALFORMED
                sec_names.append(sname)
                if sh_type == 7 and sh_size > 0 and sh_offset + sh_size <= n:  # SHT_NOTE
                    _parse_elf_notes(data[sh_offset:sh_offset + sh_size], res)
                if sh_type == 11 and sh_link < len(sections):  # SHT_DYNSYM
                    _, _, _, _, str_off, str_sz, _ = sections[sh_link]
                    if str_off + str_sz <= n and sh_offset + sh_size <= n:
                        strtab = data[str_off:str_off + str_sz]
                        esz = 24 if is64 else 16
                        cnt = min(sh_size // esz, 8192)
                        for si in range(cnt):
                            soff = sh_offset + si * esz
                            if is64:
                                st_name, st_info, _, st_shndx = struct.unpack_from(end + "IBBH", data, soff)
                            else:
                                st_name, _, _, st_info, _, st_shndx = struct.unpack_from(end + "IIIBBH", data, soff)
                            if st_name == 0 or st_name >= len(strtab):
                                continue
                            sym, _ = _safe_cstr(strtab, st_name, 128)
                            if not sym:
                                continue
                            if st_shndx == 0:
                                res["dynsym_imports"].append(sym)
                            elif (st_info & 0x0F) in (2, 10):  # STT_FUNC / STT_GNU_IFUNC
                                res["dynsym_exports"].append(sym)

    # Parse PT_DYNAMIC (DT_NEEDED, DT_RPATH, DT_RUNPATH)
    if has_dynamic and dyn_sz > 0 and dyn_off + dyn_sz <= n:
        ent_sz = 16 if is64 else 8
        strtab_va = None
        strsz = 0
        needed_offs: List[int] = []
        rpath_offs: List[int] = []
        audit_offs: List[int] = []
        cnt = min(dyn_sz // ent_sz, 2048)
        for i in range(cnt):
            doff = dyn_off + i * ent_sz
            if is64:
                d_tag, d_val = struct.unpack_from(end + "qQ", data, doff)
            else:
                d_tag, d_val = struct.unpack_from(end + "iI", data, doff)
            if d_tag == 0:
                break
            elif d_tag == 5:  # DT_STRTAB
                strtab_va = d_val
            elif d_tag == 10:  # DT_STRSZ
                strsz = min(d_val, 4 * 1024 * 1024)
            elif d_tag == 1:  # DT_NEEDED
                needed_offs.append(d_val)
            elif d_tag in (15, 29):  # DT_RPATH, DT_RUNPATH
                rpath_offs.append(d_val)
            elif d_tag in (0x6FFFFEFC, 0x6FFFFEFB):  # DT_AUDIT, DT_DEPAUDIT
                audit_offs.append(d_val)
            elif d_tag == 25:  # DT_INIT_ARRAY
                has_init_array = True

        if strtab_va is not None:
            st_off = vaddr_to_off(strtab_va)
            if st_off is not None and st_off < n:
                st_end = min(n, st_off + (strsz if strsz > 0 else 65536))
                dynstr = data[st_off:st_end]
                for noff in needed_offs:
                    s, _ = _safe_cstr(dynstr, noff, 256)
                    if s:
                        res["dt_needed"].append(s)
                        if "/" in s and any(s.startswith(p) for p in _SUSPICIOUS_RUNPATH_PREFIXES) or ".." in s:
                            res["anomalies"].append("ELF_SUSPICIOUS_DT_NEEDED")
                for roff in rpath_offs:
                    rp, _ = _safe_cstr(dynstr, roff, 512)
                    if rp:
                        res["dt_runpath"].append(rp)
                        for comp in rp.split(":"):
                            c = comp.strip()
                            if c == "" or c == "." or c == ".." or c.startswith("./") or c.startswith("../"):
                                res["anomalies"].append("ELF_SUSPICIOUS_RUNPATH")
                            elif c.startswith("$ORIGIN") or c.startswith("${ORIGIN}"):
                                # Explicitly allow benign $ORIGIN (unless pointing into /tmp)
                                if "/tmp" in c or "/dev/shm" in c:
                                    res["anomalies"].append("ELF_SUSPICIOUS_RUNPATH")
                            elif any(c == p or c.startswith(p + "/") for p in _SUSPICIOUS_RUNPATH_PREFIXES):
                                res["anomalies"].append("ELF_SUSPICIOUS_RUNPATH")

                for aoff in audit_offs:
                    aud, _ = _safe_cstr(dynstr, aoff, 512)
                    if aud:
                        res["dt_audit"].append(aud)
                        res["anomalies"].append("ELF_DT_AUDIT_HIJACK")

                # If an insecure RPATH/RUNPATH is present alongside any non-core DT_NEEDED library,
                # that library is directly exposed to dynamic-linker hijacking.
                if "ELF_SUSPICIOUS_RUNPATH" in res["anomalies"]:
                    for dep in res["dt_needed"]:
                        if not any(dep.startswith(core_lib) for core_lib in _CORE_RUNTIME_LIBS):
                            res["anomalies"].append("ELF_SUSPICIOUS_DT_NEEDED")
                            break

    res["is_static"] = (e_type in (2, 3)) and (not has_dynamic or len(res["dt_needed"]) == 0)
    res["is_stripped"] = (e_type in (2, 3)) and (not has_symtab)
    res["sec_names"] = sec_names
    if ".init_array" in sec_names:
        has_init_array = True

    # Detect LD_PRELOAD / RTLD_NEXT interposition libraries
    imp_set = set(res["dynsym_imports"])
    exp_set = set(res["dynsym_exports"])
    if e_type == 3 and ("dlsym" in imp_set or "dlvsym" in imp_set or b"RTLD_NEXT" in data[:min(n, 262144)]):
        hooked_primary = exp_set & _INTERPOSE_HOOK_SYMS
        hooked_sec = exp_set & _INTERPOSE_SECONDARY_SYMS
        if hooked_primary or (len(hooked_sec) >= 2 and len(exp_set) <= 30):
            res["anomalies"].append("ELF_INTERPOSITION_HOOK_LIB")
            res["interposed_symbols"] = sorted(hooked_primary | hooked_sec)
        elif res["interp"] is None and ("dlsym" in imp_set or "dlvsym" in imp_set):
            # Shared library (.so, no PT_INTERP) importing dlsym with constructor/downgraded hardening
            # referencing >= 2 classic interposition hook target names in .rodata
            scan_buf = data[:min(n, 524288)]
            ro_hits = [
                tok.strip(b"\x00").decode("ascii", errors="ignore")
                for tok in _RODATA_HOOK_TARGET_BYTES
                if tok in scan_buf
            ]
            if len(ro_hits) >= 2 and (
                has_init_array
                or "ELF_EXEC_STACK" in res["anomalies"]
                or not has_gnu_relro
                or not res["build_id"]
            ):
                res["anomalies"].append("ELF_INTERPOSITION_HOOK_LIB")
                res["interposed_symbols"] = sorted(ro_hits)

    # UPX packer fingerprint (with or without UPX! magic)
    if b"UPX!" in data[:min(n, 4096)] or (n > 4096 and b"UPX!" in data[-4096:]):
        res["anomalies"].append("ELF_PACKER_UPX")
    elif not res["has_shdrs"] and len(pt_loads) == 2 and e_type in (2, 3):
        # Heuristic: 2 PT_LOAD + no shdrs + small or RWX load
        if "ELF_WX_SEGMENT" in res["anomalies"]:
            res["anomalies"].append("ELF_PACKER_UPX")

    # Logical EOF & Trailing Overlay / Polyglot Check
    res["eof_logical"] = eof_logical
    if not malformed and file_size > eof_logical + 64 and eof_logical < n:
        ov = data[eof_logical:]
        # Ignore pure zero padding or PyInstaller/AppImage handled specially
        if any(b != 0 for b in ov[:4096]):
            res["overlay_off"] = eof_logical
            res["overlay_size"] = file_size - eof_logical
            if b"MEI\x0c\x0b\x0a\x0b\x0e" in ov[-4096:]:
                res["anomalies"].append("ELF_PYINSTALLER_BUNDLE")
            else:
                res["anomalies"].append("ELF_TRAILING_OVERLAY")
                res["carved_blobs"].append(("ELF_OVERLAY", ov[:MAX_DEOBF_BYTES]))
                if ov.startswith(b"PK\x03\x04") or _has_valid_zip_tail(data):
                    res["anomalies"].append("POLYGLOT_ELF_ZIP")
                elif ov.startswith(b"\x7fELF"):
                    res["anomalies"].append("POLYGLOT_ELF_EMBEDDED_ELF")

    # Also check ELF+ZIP polyglot where a structurally valid ZIP EOCD+CD+LFH exists at end of file
    if "POLYGLOT_ELF_ZIP" not in res["anomalies"] and n > 64:
        if _has_valid_zip_tail(data):
            res["anomalies"].append("POLYGLOT_ELF_ZIP")

    res["anomalies"] = sorted(set(res["anomalies"]))
    return res


def parse_png(data: bytes) -> Dict[str, Any]:
    """Exact PNG chunk walker up to IEND + overlay/polyglot + zTXt/tEXt/private chunk inspection."""
    res: Dict[str, Any] = {
        "valid": False,
        "eof_logical": 0,
        "overlay_size": 0,
        "anomalies": [],
        "gap_bits": 0,
        "carved_blobs": [],
        "chunks": [],
    }
    if len(data) < 33 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return res

    pos = 8
    n = len(data)
    saw_iend = False
    chunk_count = 0
    standard_benign = {
        b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"cHRM", b"gAMA",
        b"iCCP", b"sBIT", b"sRGB", b"bKGD", b"hIST", b"pHYs", b"sPLT",
        b"tIME", b"eXIf", b"acTL", b"fcTL", b"fdAT",
    }

    while pos + 12 <= n and chunk_count < 65536:
        clen = struct.unpack_from(">I", data, pos)[0]
        ctype = data[pos + 4:pos + 8]
        data_start = pos + 8
        data_end = data_start + clen
        crc_end = data_end + 4
        if crc_end > n or data_end < data_start:
            res["anomalies"].append("PNG_TRUNCATED_CHUNK")
            res["gap_bits"] |= GAP_CONTAINER_MALFORMED
            break

        chunk_count += 1
        ctype_str = ctype.decode("ascii", errors="replace")
        res["chunks"].append(ctype_str)
        cdata = data[data_start:data_end]

        if ctype == b"IEND":
            saw_iend = True
            res["valid"] = True
            res["eof_logical"] = crc_end
            pos = crc_end
            break

        # Inspect text/compressed-text and unknown/private chunks
        if ctype == b"zTXt" and len(cdata) > 4:
            nul = cdata.find(b"\x00")
            if nul != -1 and nul + 2 < len(cdata) and cdata[nul + 1] == 0:
                comp = cdata[nul + 2:]
                dec, bomb = bounded_decompress("zlib", comp, MAX_DEOBF_BYTES)
                if bomb:
                    res["anomalies"].append("RESILIENCE_DECOMPRESSION_BOMB")
                    res["gap_bits"] |= GAP_DEOBF_RATIO_CAP
                elif dec and len(dec) >= 16:
                    res["carved_blobs"].append(("PNG_zTXt", dec))
                    if _looks_suspicious_chunk_payload(dec):
                        res["anomalies"].append("PNG_SUSPICIOUS_ZTXT_PAYLOAD")
        elif ctype == b"iTXt" and len(cdata) >= 8:
            # PNG iTXt: keyword\0 comp_flag(1B) comp_method(1B) lang_tag\0 trans_kw\0 payload
            nul1 = cdata.find(b"\x00")
            payload_itxt = cdata
            if nul1 != -1 and nul1 + 3 <= len(cdata):
                comp_flag = cdata[nul1 + 1]
                nul2 = cdata.find(b"\x00", nul1 + 3)
                if nul2 != -1:
                    nul3 = cdata.find(b"\x00", nul2 + 1)
                    if nul3 != -1 and nul3 + 1 < len(cdata):
                        payload_itxt = cdata[nul3 + 1:]
                        if comp_flag == 1:
                            dec, bomb = bounded_decompress("zlib", payload_itxt, MAX_DEOBF_BYTES)
                            if bomb:
                                res["anomalies"].append("RESILIENCE_DECOMPRESSION_BOMB")
                                res["gap_bits"] |= GAP_DEOBF_RATIO_CAP
                                payload_itxt = b""
                            elif dec:
                                payload_itxt = dec
            if len(payload_itxt) >= 16:
                stripped_itxt = re.sub(rb"\s+", b"", payload_itxt)
                is_wrapped_b64 = (
                    len(stripped_itxt) >= 48
                    and re.fullmatch(rb"[A-Za-z0-9+/_-]+={0,2}", stripped_itxt) is not None
                    and any(65 <= b <= 90 for b in stripped_itxt)
                    and any(97 <= b <= 122 for b in stripped_itxt)
                    and any(48 <= b <= 57 for b in stripped_itxt)
                )
                if is_wrapped_b64 or _looks_suspicious_chunk_payload(payload_itxt):
                    res["anomalies"].append("PNG_SUSPICIOUS_TEXT_PAYLOAD")
                    res["carved_blobs"].append(("PNG_iTXt", payload_itxt[:MAX_DEOBF_BYTES]))
        elif ctype == b"tEXt" and len(cdata) >= 24:
            if _looks_suspicious_chunk_payload(cdata):
                res["anomalies"].append("PNG_SUSPICIOUS_TEXT_PAYLOAD")
                res["carved_blobs"].append((f"PNG_{ctype_str}", cdata[:MAX_DEOBF_BYTES]))
        elif ctype not in standard_benign:
            # Unknown / private chunk
            if len(cdata) >= 16:
                res["anomalies"].append("PNG_PRIVATE_CHUNK_PAYLOAD")
                res["carved_blobs"].append((f"PNG_CHUNK_{ctype_str}", cdata[:MAX_DEOBF_BYTES]))

        pos = crc_end

    if saw_iend and pos < n:
        ov = data[pos:]
        if any(b != 0 for b in ov):
            res["overlay_size"] = len(ov)
            res["anomalies"].append("PNG_TRAILING_OVERLAY")
            res["carved_blobs"].append(("PNG_OVERLAY", ov[:MAX_DEOBF_BYTES]))
            if ov.startswith(b"PK\x03\x04") or b"PK\x05\x06" in ov[-65557:]:
                res["anomalies"].append("POLYGLOT_PNG_ZIP")
            elif ov.startswith(b"\x7fELF"):
                res["anomalies"].append("POLYGLOT_PNG_ELF")
            elif ov.startswith(b"#!"):
                res["anomalies"].append("POLYGLOT_PNG_SCRIPT")

    res["anomalies"] = sorted(set(res["anomalies"]))
    return res


def _looks_suspicious_chunk_payload(blob: bytes) -> bool:
    if (
        blob.startswith(b"\x7fELF")
        or blob.startswith(b"PK\x03\x04")
        or blob.startswith(b"#!")
        or blob.startswith(b"\x1f\x8b\x08")
    ):
        return True
    low = blob.lower()
    for tok in (
        b"#!/", b"/bin/sh", b"/bin/bash", b"eval(", b"exec(", b"base64",
        b"curl ", b"wget ", b"/dev/tcp", b"subprocess", b"os.system",
        b"socket", b"import ", b"/etc/shadow", b"ld.so.preload",
    ):
        if tok in low:
            return True
    # Check for long base64 or high-entropy non-ASCII embedded blob
    if len(blob) >= 48:
        non_ascii = sum(1 for b in blob[:512] if b < 9 or (13 < b < 32) or b > 126)
        if non_ascii / min(len(blob), 512) > 0.25:
            return True
        if re.search(rb"[A-Za-z0-9+/=_-]{64,}", blob):
            return True
    return False


def parse_jpeg(data: bytes) -> Dict[str, Any]:
    """Bounds-checked JPEG marker walker: inspects COM (FF FE) comments and post-EOI (FF D9) overlays."""
    res: Dict[str, Any] = {
        "valid": False,
        "eof_logical": 0,
        "overlay_size": 0,
        "anomalies": [],
        "gap_bits": 0,
        "carved_blobs": [],
    }
    n = len(data)
    if n < 4 or data[:2] != b"\xff\xd8":
        return res

    pos = 2
    saw_eoi = False
    seg_count = 0
    while pos + 2 <= n and seg_count < 65536:
        # Advance to next 0xFF marker prefix
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < n and data[pos] == 0xFF:
            pos += 1
        if pos >= n:
            break
        marker = data[pos]
        pos += 1
        seg_count += 1

        if marker == 0xD9:  # EOI
            saw_eoi = True
            res["valid"] = True
            res["eof_logical"] = pos
            break
        if marker == 0x00 or marker == 0x01 or (0xD0 <= marker <= 0xD8):
            continue
        if pos + 2 > n:
            res["gap_bits"] |= GAP_CONTAINER_MALFORMED
            break
        seglen = struct.unpack_from(">H", data, pos)[0]
        if seglen < 2 or pos + seglen > n:
            res["gap_bits"] |= GAP_CONTAINER_MALFORMED
            break
        seg_data = data[pos + 2:pos + seglen]
        pos += seglen

        if marker == 0xFE and len(seg_data) >= 16:  # COM comment segment
            if _looks_suspicious_chunk_payload(seg_data):
                res["anomalies"].append("JPEG_SUSPICIOUS_COMMENT")
                res["carved_blobs"].append(("JPEG_COM", seg_data[:MAX_DEOBF_BYTES]))
        elif marker == 0xDA:  # SOS: scan entropy-coded data until non-stuffed marker
            while pos + 1 < n:
                ff = data.find(b"\xff", pos)
                if ff == -1 or ff + 1 >= n:
                    pos = n
                    break
                nxt = data[ff + 1]
                if nxt == 0x00 or nxt == 0xFF or (0xD0 <= nxt <= 0xD7):
                    pos = ff + 2
                    continue
                pos = ff
                break

    if saw_eoi and pos < n:
        ov = data[pos:]
        if len(ov) > 8 and any(b != 0 for b in ov):
            res["overlay_size"] = len(ov)
            res["anomalies"].append("JPEG_TRAILING_OVERLAY")
            res["carved_blobs"].append(("JPEG_OVERLAY", ov[:MAX_DEOBF_BYTES]))
            if ov.startswith(b"PK\x03\x04") or _has_valid_zip_tail(ov):
                res["anomalies"].append("POLYGLOT_JPEG_ZIP")
            elif ov.startswith(b"\x7fELF"):
                res["anomalies"].append("POLYGLOT_JPEG_ELF")
            elif ov.startswith(b"#!"):
                res["anomalies"].append("POLYGLOT_JPEG_SCRIPT")

    res["anomalies"] = sorted(set(res["anomalies"]))
    return res


_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)


def parse_pdf(data: bytes) -> Dict[str, Any]:
    """Exact PDF SOF/EOF parser, overlay/polyglot detector, and bounded stream extractor."""
    res: Dict[str, Any] = {
        "valid": False,
        "sof_logical": 0,
        "eof_logical": 0,
        "overlay_size": 0,
        "anomalies": [],
        "gap_bits": 0,
        "carved_blobs": [],
    }
    sof = data.find(b"%PDF-", 0, min(len(data), 1024))
    if sof == -1:
        return res
    res["valid"] = True
    res["sof_logical"] = sof
    if sof > 0:
        res["anomalies"].append("PDF_PREPEND_POLYGLOT")
        res["carved_blobs"].append(("PDF_PREAMBLE", data[:sof]))

    last_eof = data.rfind(b"%%EOF")
    if last_eof != -1:
        eof_end = last_eof + 5
        while eof_end < len(data) and data[eof_end] in (0x0A, 0x0D, 0x20, 0x09):
            eof_end += 1
        res["eof_logical"] = eof_end
        if len(data) - eof_end > 32:
            ov = data[eof_end:]
            if any(b not in (0, 0x0A, 0x0D, 0x20, 0x09) for b in ov):
                res["overlay_size"] = len(ov)
                res["anomalies"].append("PDF_TRAILING_OVERLAY")
                res["carved_blobs"].append(("PDF_OVERLAY", ov[:MAX_DEOBF_BYTES]))
                if ov.startswith(b"PK\x03\x04") or b"PK\x05\x06" in ov[-65557:]:
                    res["anomalies"].append("POLYGLOT_PDF_ZIP")
                elif ov.startswith(b"\x7fELF"):
                    res["anomalies"].append("POLYGLOT_PDF_ELF")

    # Check PDF+ZIP polyglot anywhere at tail
    if "POLYGLOT_PDF_ZIP" not in res["anomalies"] and len(data) > 64:
        if b"PK\x05\x06" in data[max(0, len(data) - 65557):] and b"PK\x01\x02" in data:
            res["anomalies"].append("POLYGLOT_PDF_ZIP")

    # Inspect active PDF features
    has_js = (b"/JavaScript" in data or b"/JS " in data or b"/JS(" in data or b"/JS<" in data)
    has_open = (b"/OpenAction" in data or b"/Launch" in data)
    has_embedded = (b"/EmbeddedFile" in data)
    if has_js:
        res["anomalies"].append("PDF_ACTIVE_JAVASCRIPT")
    if has_open and (has_js or b"/Launch" in data):
        res["anomalies"].append("PDF_AUTO_LAUNCH_ACTION")
    if has_embedded:
        res["anomalies"].append("PDF_EMBEDDED_FILE")

    # Bounded inspection of FlateDecode / EmbeddedFile streams (max 32 streams)
    budget = MAX_DEOBF_BYTES // 2
    inspected = 0
    for m in _PDF_STREAM_RE.finditer(data):
        if inspected >= 32 or budget <= 0:
            break
        inspected += 1
        header_ctx = data[max(0, m.start() - 320):m.start()]
        stream_raw = m.group(1)
        if not stream_raw or len(stream_raw) > MAX_DEOBF_BYTES:
            continue

        # Parse filter chain order in dict
        decoded = stream_raw
        is_flate = b"/FlateDecode" in header_ctx
        is_ahex = b"/ASCIIHexDecode" in header_ctx
        is_a85 = b"/ASCII85Decode" in header_ctx
        is_emb = b"/EmbeddedFile" in header_ctx or b"/Type /EmbeddedFile" in header_ctx

        # Order filters as listed in /Filter [...]
        filter_order: List[Tuple[int, str]] = []
        for fname in (b"/ASCIIHexDecode", b"/ASCII85Decode", b"/FlateDecode"):
            idx = header_ctx.rfind(fname)
            if idx != -1:
                filter_order.append((idx, fname.decode("ascii")))
        filter_order.sort()

        bomb_hit = False
        for _, fn in filter_order:
            if fn == "/ASCIIHexDecode":
                cleaned = re.sub(rb"[^0-9A-Fa-f]", b"", decoded)
                if len(cleaned) >= 2:
                    if len(cleaned) % 2 == 1:
                        cleaned += b"0"
                    try:
                        decoded = bytes.fromhex(cleaned.decode("ascii"))
                    except ValueError:
                        break
            elif fn == "/ASCII85Decode":
                try:
                    s_clean = decoded.strip()
                    if s_clean.endswith(b"~>"):
                        s_clean = s_clean[:-2]
                    decoded = base64.a85decode(s_clean, adobe=False)
                except (ValueError, binascii.Error):
                    break
            elif fn == "/FlateDecode":
                dec, bomb = bounded_decompress("zlib", decoded, min(budget, 512 * 1024))
                if bomb:
                    res["anomalies"].append("RESILIENCE_DECOMPRESSION_BOMB")
                    res["gap_bits"] |= GAP_DEOBF_RATIO_CAP
                    bomb_hit = True
                    break
                if dec is not None:
                    decoded = dec
                else:
                    break
        if bomb_hit:
            break

        if decoded and (is_emb or is_flate or is_ahex or is_a85):
            if is_emb or _looks_suspicious_chunk_payload(decoded):
                budget -= len(decoded)
                res["carved_blobs"].append(("PDF_STREAM", decoded[:512 * 1024]))

    res["anomalies"] = sorted(set(res["anomalies"]))
    return res


def parse_zip(data: bytes, depth: int = 0) -> Dict[str, Any]:
    """
    Manual bounds-checked ZIP/EOCD/Central-Directory parser.
    Detects: non-zero preamble, inter-entry gaps, duplicate CD filenames,
    trailing overlays, excessive nesting (>6), excessive fan-out (>500),
    and >32:1 decompression bombs.
    """
    res: Dict[str, Any] = {
        "valid": False,
        "sof_logical": 0,
        "eof_logical": 0,
        "entry_count": 0,
        "anomalies": [],
        "gap_bits": 0,
        "carved_blobs": [],
        "member_blobs": [],
    }
    n = len(data)
    if n < 22:
        return res

    if depth > MAX_ZIP_DEPTH:
        res["anomalies"].append("RESILIENCE_ZIP_NESTING_DEPTH")
        res["gap_bits"] |= GAP_ZIP_NESTING_CAP
        return res

    # Locate End of Central Directory (PK\x05\x06) within tail 65,557 bytes
    search_start = max(0, n - 65557)
    eocd_off = data.rfind(b"PK\x05\x06", search_start)
    if eocd_off == -1 or eocd_off + 22 > n:
        return res

    (disk_no, cd_disk, entries_disk, entries_total, cd_size, cd_offset, comment_len) = (
        struct.unpack_from("<HHHHIIH", data, eocd_off + 4)
    )
    eof_zip = eocd_off + 22 + comment_len
    if eof_zip > n:
        res["anomalies"].append("ZIP_MALFORMED_EOCD")
        res["gap_bits"] |= GAP_CONTAINER_MALFORMED
        return res

    res["valid"] = True
    res["eof_logical"] = eof_zip
    res["entry_count"] = entries_total

    if comment_len >= 16:
        cmt = data[eocd_off + 22:eof_zip]
        non_ascii_cmt = sum(1 for b in cmt[:512] if b < 9 or (13 < b < 32) or b > 126)
        if (
            _looks_suspicious_chunk_payload(cmt)
            or cmt.startswith((b"\x7fELF", b"#!", b"PK\x03\x04", b"\x1f\x8b\x08", b"\x00asm", b"\x1bLua"))
            or (len(cmt) >= 64 and non_ascii_cmt / min(len(cmt), 512) > 0.25)
        ):
            res["anomalies"].append("ZIP_SUSPICIOUS_EOCD_COMMENT")
            res["carved_blobs"].append(("ZIP_EOCD_COMMENT", cmt[:MAX_DEOBF_BYTES]))

    if eof_zip < n:
        ov = data[eof_zip:]
        if any(b != 0 for b in ov):
            res["anomalies"].append("ZIP_TRAILING_OVERLAY")
            res["carved_blobs"].append(("ZIP_OVERLAY", ov[:MAX_DEOBF_BYTES]))

    if entries_total > MAX_ZIP_ENTRIES:
        res["anomalies"].append("RESILIENCE_ZIP_FANOUT_CAP")
        res["gap_bits"] |= GAP_ZIP_FANOUT_CAP

    # Parse Central Directory entries
    if cd_offset >= n or cd_offset + cd_size > n:
        res["anomalies"].append("ZIP_MALFORMED_CD")
        res["gap_bits"] |= GAP_CONTAINER_MALFORMED
        return res

    pos = cd_offset
    cd_end = cd_offset + cd_size
    seen_names: Set[str] = set()
    dup_names: List[str] = []
    local_spans: List[Tuple[int, int, str, int, int, int]] = []  # (l_off, l_end, name, method, comp_sz, uncomp_sz)
    parsed_entries = 0

    while pos + 46 <= cd_end and parsed_entries < MAX_ZIP_ENTRIES:
        if data[pos:pos + 4] != b"PK\x01\x02":
            res["anomalies"].append("ZIP_MALFORMED_CD_ENTRY")
            res["gap_bits"] |= GAP_CONTAINER_MALFORMED
            break
        (comp_method, crc32_v, comp_sz, uncomp_sz, fname_len, extra_len, cmt_len,
         _ext_attr, local_off) = struct.unpack_from("<H4xIIIHHH4xII", data, pos + 10)
        name_start = pos + 46
        name_end = name_start + fname_len
        next_cd = name_end + extra_len + cmt_len
        if next_cd > cd_end or next_cd <= pos:
            res["anomalies"].append("ZIP_MALFORMED_CD_ENTRY")
            res["gap_bits"] |= GAP_CONTAINER_MALFORMED
            break
        fname = data[name_start:name_end].decode("utf-8", errors="replace")
        if fname in seen_names:
            dup_names.append(fname)
        seen_names.add(fname)

        # Validate corresponding Local File Header
        if local_off + 30 <= n and data[local_off:local_off + 4] == b"PK\x03\x04":
            l_fn_len, l_ex_len = struct.unpack_from("<HH", data, local_off + 26)
            data_off = local_off + 30 + l_fn_len + l_ex_len
            data_end = data_off + comp_sz
            if data_end <= n:
                local_spans.append((local_off, data_end, fname, comp_method, comp_sz, uncomp_sz))
        parsed_entries += 1
        pos = next_cd

    if dup_names:
        res["anomalies"].append("ZIP_DUPLICATE_ENTRY_SHADOWING")
        res["duplicate_entries"] = sorted(set(dup_names))[:16]

    if local_spans:
        local_spans.sort(key=lambda x: x[0])
        min_off = local_spans[0][0]
        res["sof_logical"] = min_off
        if min_off > 0:
            preamble = data[:min_off]
            # Explicitly recognize benign Python .pyz shebang preamble vs arbitrary polyglot
            if not (preamble.startswith(b"#!/") and len(preamble) < 128 and b"\n" in preamble and not _looks_suspicious_chunk_payload(preamble[3:])):
                res["anomalies"].append("ZIP_NONZERO_PREAMBLE")
                res["carved_blobs"].append(("ZIP_PREAMBLE", preamble[:MAX_DEOBF_BYTES]))

        # Detect inter-entry gaps & gap before Central Directory
        prev_end = local_spans[0][1]
        for l_off, l_end, _, _, _, _ in local_spans[1:]:
            if l_off > prev_end:
                gap = data[prev_end:l_off]
                # Allow 12/16-byte ZIP data descriptor (PK\x07\x08) right after entry
                if not (len(gap) <= 24 and (gap.startswith(b"PK\x07\x08") or all(b == 0 for b in gap))):
                    res["anomalies"].append("ZIP_INTER_ENTRY_GAP")
                    res["carved_blobs"].append(("ZIP_GAP", gap[:MAX_DEOBF_BYTES]))
            prev_end = max(prev_end, l_end)

        if entries_total <= MAX_ZIP_ENTRIES and cd_offset > prev_end:
            gap = data[prev_end:cd_offset]
            if not (len(gap) <= 24 and (gap.startswith(b"PK\x07\x08") or all(b == 0 for b in gap))):
                res["anomalies"].append("ZIP_INTER_ENTRY_GAP")
                res["carved_blobs"].append(("ZIP_CD_GAP", gap[:MAX_DEOBF_BYTES]))

        # Streaming member extraction with strict 32:1 ratio & 2 MiB budget
        rem_budget = MAX_DEOBF_BYTES
        for l_off, l_end, fname, comp_method, comp_sz, uncomp_sz in local_spans:
            if comp_sz > 0 and uncomp_sz > 4096 and (uncomp_sz / max(1, comp_sz)) > MAX_DEOBF_RATIO:
                res["anomalies"].append("RESILIENCE_DECOMPRESSION_BOMB")
                res["gap_bits"] |= GAP_DEOBF_RATIO_CAP
                continue
            if rem_budget <= 0:
                res["gap_bits"] |= GAP_DEOBF_BYTE_CAP
                break
            l_fn_len, l_ex_len = struct.unpack_from("<HH", data, l_off + 26)
            raw_comp = data[l_off + 30 + l_fn_len + l_ex_len:l_end]
            if not raw_comp:
                continue
            member_bytes: Optional[bytes] = None
            if comp_method == 0:
                if len(raw_comp) <= rem_budget:
                    member_bytes = raw_comp
            elif comp_method == 8:
                dec, bomb = bounded_decompress("deflate", raw_comp, rem_budget)
                if bomb:
                    res["anomalies"].append("RESILIENCE_DECOMPRESSION_BOMB")
                    res["gap_bits"] |= GAP_DEOBF_RATIO_CAP
                    continue
                member_bytes = dec
            if member_bytes:
                rem_budget -= len(member_bytes)
                res["member_blobs"].append((fname, member_bytes))
                # Recursive nested ZIP check
                if len(member_bytes) >= 22 and (member_bytes.startswith(b"PK\x03\x04") or b"PK\x05\x06" in member_bytes[-65557:]):
                    sub = parse_zip(member_bytes, depth=depth + 1)
                    res["anomalies"].extend(sub["anomalies"])
                    res["gap_bits"] |= sub["gap_bits"]
                    res["carved_blobs"].extend(sub["carved_blobs"])
                    res["member_blobs"].extend(sub["member_blobs"][:16])

    res["anomalies"] = sorted(set(res["anomalies"]))
    return res


# =============================================================================
# TIER 2: 12-Axis Syscall Capability Graph & Multi-Language Fingerprinters
# =============================================================================

_PERSIST_PATH_BYTES = (
    b"/etc/ld.so.preload", b"/etc/systemd/system", b"/etc/cron",
    b"/etc/pam.d", b"authorized_keys", b"/etc/udev/rules.d", b"/etc/modules-load.d",
)
_AES_SBOX_PREFIX = bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5])
_CHACHA_CONST = b"expand 32-byte k"


def build_capability_graph(
    syscall_summary: Optional[Dict[str, Any]],
    dynsym_imports: List[str],
    raw_data: bytes,
    is_static: bool,
    is_stripped: bool,
) -> Dict[str, Any]:
    """Map resolved x86-64/int80 syscalls + dynsym imports to the 12-axis capability profile."""
    caps: Set[str] = set()
    combos: Set[str] = set()
    sys_names: Set[str] = set()
    folded_sensitive: List[str] = []
    wrapper_sensitive: List[str] = []

    sensitive_names = {
        "execve", "execveat", "memfd_create", "ptrace", "process_vm_writev",
        "process_vm_readv", "bpf", "init_module", "finit_module", "kexec_load",
        "kexec_file_load", "socket", "connect", "bind", "listen", "mprotect",
        "io_uring_setup", "userfaultfd", "unshare", "setns",
    }

    entries = syscall_summary["entries"] if syscall_summary else []
    for e in entries:
        sname = e["name"]
        sys_names.add(sname)
        fl = e["flags"]
        if (fl & HP_SC_FLAG_FOLDED) and sname in sensitive_names:
            folded_sensitive.append(sname)
        if (fl & HP_SC_FLAG_WRAPPER_1HOP) and sname in sensitive_names:
            wrapper_sensitive.append(sname)

        # Constant-arg refinements
        if sname == "mprotect" and (fl & HP_SC_FLAG_ARG_RDX) and (e.get("arg_rdx", 0) & 4):
            caps.add("CAP_MEM_RWX")
        if sname == "mmap" and (fl & HP_SC_FLAG_ARG_RDX) and ((e.get("arg_rdx", 0) & 6) == 6):
            caps.add("CAP_MEM_RWX")
        if sname == "socket" and (fl & HP_SC_FLAG_ARG_RDI) and e.get("arg_rdi") == 17:
            caps.add("CAP_NET_RAW_BPF")
        if sname == "prctl" and (fl & HP_SC_FLAG_ARG_RDI) and e.get("arg_rdi") == 15:
            caps.add("CAP_ANTI_DEBUG_EVADE")

    # Map dynamic imports into the same semantic names (tag whether from inline vs dynsym)
    imp_set = set(dynsym_imports)
    inline_names = set(sys_names)
    dyn_map = {
        "execve": "execve", "execveat": "execveat", "memfd_create": "memfd_create",
        "ptrace": "ptrace", "process_vm_writev": "process_vm_writev",
        "process_vm_readv": "process_vm_readv", "socket": "socket", "connect": "connect",
        "bind": "bind", "listen": "listen", "accept": "accept", "accept4": "accept4",
        "bpf": "bpf", "init_module": "init_module", "finit_module": "finit_module",
        "delete_module": "delete_module", "kexec_load": "kexec_load",
        "setuid": "setuid", "setresuid": "setresuid", "unshare": "unshare",
        "setns": "setns", "mount": "mount", "mprotect": "mprotect",
        "io_uring_setup": "io_uring_setup",
    }
    for imp, canonical in dyn_map.items():
        if imp in imp_set:
            sys_names.add(canonical)

    # 12-axis mapping
    if sys_names & {"execve", "execveat"}:
        caps.add("CAP_EXEC")
    if "memfd_create" in sys_names:
        caps.add("CAP_MEMFD_FILELESS")
    if sys_names & {"ptrace", "process_vm_writev", "process_vm_readv", "userfaultfd"}:
        caps.add("CAP_PROC_INJECT")
    if sys_names & {"socket", "connect", "bind", "listen", "accept", "accept4", "sendto", "recvfrom", "socketcall"}:
        caps.add("CAP_NET_ACTIVE")
    if "bpf" in sys_names:
        caps.add("CAP_NET_RAW_BPF")
    if sys_names & {"init_module", "finit_module", "delete_module", "kexec_load", "kexec_file_load", "iopl", "ioperm"}:
        caps.add("CAP_KERNEL_MOD")
    if sys_names & {"setuid", "setresuid", "capset", "unshare", "setns", "mount", "pivot_root", "chroot"}:
        caps.add("CAP_PRIV_ESC_NS")
    if (sys_names & {"openat", "chmod", "fchmodat", "renameat2", "unlinkat"}) and any(p in raw_data for p in _PERSIST_PATH_BYTES):
        caps.add("CAP_PERSIST_FS")
    if (
        ("getdents64" in sys_names or "getdents" in sys_names)
        and (sys_names & {"renameat2", "unlinkat", "unlink"})
        and (_AES_SBOX_PREFIX in raw_data or _CHACHA_CONST in raw_data)
    ):
        caps.add("CAP_CRYPTO_BULK_FS")
    if "ptrace" in sys_names and "prctl" in sys_names:
        caps.add("CAP_ANTI_DEBUG_EVADE")
    if sys_names & {"io_uring_setup", "io_uring_enter", "io_uring_register"}:
        caps.add("CAP_IO_URING_STEALTH")

    # High-risk capability combinations (tuned for 0% FPR on clean C/Go/Rust distro tools)
    has_memfd = "memfd_create" in sys_names
    has_execveat = "execveat" in sys_names
    has_exec = bool(sys_names & {"execve", "execveat"})
    has_net_client = ("socket" in sys_names and ("connect" in sys_names or "sendto" in sys_names)) or ("socketcall" in sys_names)
    has_net_bind = ("socket" in sys_names and "bind" in sys_names and "listen" in sys_names)

    if has_memfd and (has_execveat or (has_exec and (is_static or b"/proc/self/fd" in raw_data))):
        combos.add("CAP_COMBO_FILELESS_EXEC")
    if has_memfd and (has_net_client or has_net_bind) and (has_execveat or (is_static and has_exec) or ("memfd_create" in inline_names and (has_exec or is_static))):
        combos.add("CAP_COMBO_FILELESS_C2")
    if (has_net_client or has_net_bind) and has_execveat:
        combos.add("CAP_COMBO_NET_EXECVEAT")
    if "ptrace" in sys_names and (
        "process_vm_writev" in sys_names
        or ("process_vm_readv" in sys_names and (is_static or "ptrace" in inline_names or "process_vm_readv" in inline_names))
    ):
        combos.add("CAP_COMBO_PROC_INJECT")
    if "ptrace" in inline_names and (has_net_client or has_memfd):
        combos.add("CAP_COMBO_PROC_INJECT_NET")
    if sys_names & {"init_module", "finit_module", "kexec_load", "kexec_file_load"}:
        # Legitimate kmod/insmod/kexec tools are dynamically linked distro tools; flag static/inline or combo
        if is_static or bool(inline_names & {"init_module", "finit_module", "kexec_load", "kexec_file_load"}):
            combos.add("CAP_COMBO_KERNEL_ROOTKIT")
    if "bpf" in inline_names and (is_static or is_stripped):
        combos.add("CAP_COMBO_BPF_IMPLANT")
    if folded_sensitive:
        combos.add("CAP_OBFUSCATED_SYSCALL_FOLDED")
    if (
        is_static and is_stripped and len(raw_data) < 512 * 1024
        and (has_net_client or has_net_bind) and has_exec
        and ("dup2" in inline_names or "dup3" in inline_names or has_memfd or "CAP_MEM_RWX" in caps)
    ):
        combos.add("CAP_COMBO_STATIC_REVERSE_SHELL")

    if syscall_summary:
        total_sc = syscall_summary["total_syscall_sites"] + syscall_summary["total_int80_sites"]
        if (
            is_stripped and len(raw_data) < 256 * 1024 and total_sc >= 3
            and syscall_summary["opaque_syscall_ratio"] > 0.60
            and syscall_summary["resolved_wrapper_callsites"] == 0
        ):
            combos.add("CAP_OPAQUE_SYSCALL_DISPATCH")

    return {
        "capabilities": sorted(caps),
        "high_risk_combos": sorted(combos),
        "folded_sensitive_syscalls": sorted(set(folded_sensitive)),
        "wrapper_sensitive_syscalls": sorted(set(wrapper_sensitive)),
        "resolved_syscall_names": sorted(sys_names),
    }


def fingerprint_elf_runtime(data: bytes, sec_names: List[str]) -> Dict[str, Any]:
    """Identify Go, Rust, Nim, Zig runtime markers & obfuscator traits."""
    lang = "c_or_native"
    markers: List[str] = []
    obf_flags: List[str] = []

    # Go detection
    has_gopclntab = (
        ".gopclntab" in sec_names
        or b"\xff Go buildinf:" in data
        or b"\xf1\xff\xff\xff\x00\x00" in data
        or b"\xf0\xff\xff\xff\x00\x00" in data
    )
    if has_gopclntab:
        lang = "go"
        if b"\xff Go buildinf:" in data:
            markers.append("go_buildinfo")
        if ".gopclntab" in sec_names:
            markers.append("gopclntab_section")
        m_ver = re.search(rb"go1\.\d{1,2}(?:\.\d{1,2})?", data[:min(len(data), 2 * 1024 * 1024)])
        if m_ver:
            markers.append(m_ver.group(0).decode("ascii", errors="ignore"))
    elif b"rustc/" in data or b"core::panicking" in data or b"_RNv" in data or b".cargo/registry/src/" in data:
        lang = "rust"
        markers.append("rust_runtime")
    elif b"nimFrame" in data or b"nimZeroMem" in data or b"RaiseExceptionEx" in data:
        lang = "nim"
        markers.append("nim_runtime")
    elif b"zig_panic" in data or b"std.os.linux" in data:
        lang = "zig"
        markers.append("zig_runtime")

    return {"lang": lang, "markers": markers, "obf_flags": obf_flags}


# --- WASM Binary Section Parser ---

def _read_uleb128(buf: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    n = len(buf)
    while pos < n and shift < 35:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    return -1, n


def parse_wasm(data: bytes) -> Dict[str, Any]:
    """Bounds-checked WebAssembly binary section parser (Imports, Exports, Data segments)."""
    res: Dict[str, Any] = {
        "valid": False,
        "imports": [],
        "exports": [],
        "data_segments": [],
        "suspicious_imports": [],
        "anomalies": [],
        "gap_bits": 0,
    }
    if len(data) < 8 or data[:8] != b"\x00asm\x01\x00\x00\x00":
        return res
    res["valid"] = True
    pos = 8
    n = len(data)
    sec_count = 0

    susp_import_tokens = (
        "exec", "eval", "system", "shell", "syscall", "popen", "spawn",
        "sock_accept", "sock_connect", "sock_send", "fetch", "http_request",
        "dlopen", "memfd", "ptrace", "chmod",
    )

    while pos < n and sec_count < 256:
        sec_id = data[pos]
        pos += 1
        sec_len, pos = _read_uleb128(data, pos)
        if sec_len < 0 or pos + sec_len > n:
            res["anomalies"].append("WASM_MALFORMED_SECTION")
            res["gap_bits"] |= GAP_BYTECODE_MALFORMED
            break
        sec_end = pos + sec_len
        sec_count += 1

        if sec_id == 2:  # Import section
            cnt, p = _read_uleb128(data, pos)
            if cnt < 0 or cnt > 4096:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED
            else:
                for _ in range(cnt):
                    if p >= sec_end:
                        break
                    mlen, p = _read_uleb128(data, p)
                    if mlen < 0 or p + mlen > sec_end:
                        break
                    mod = _sanitize_text_rfc8259(data[p:p + mlen].decode("utf-8", errors="replace"))
                    p += mlen
                    flen, p = _read_uleb128(data, p)
                    if flen < 0 or p + flen > sec_end:
                        break
                    fld = _sanitize_text_rfc8259(data[p:p + flen].decode("utf-8", errors="replace"))
                    p += flen
                    if p >= sec_end:
                        break
                    kind = data[p]
                    p += 1
                    # Skip import descriptor
                    if kind == 0:  # func typeidx
                        _, p = _read_uleb128(data, p)
                    elif kind == 1:  # table
                        p += 1
                        if p < sec_end:
                            lim_f = data[p]; p += 1
                            _, p = _read_uleb128(data, p)
                            if lim_f & 1:
                                _, p = _read_uleb128(data, p)
                    elif kind == 2:  # mem
                        if p < sec_end:
                            lim_f = data[p]; p += 1
                            _, p = _read_uleb128(data, p)
                            if lim_f & 1:
                                _, p = _read_uleb128(data, p)
                    elif kind == 3:  # global
                        p += 2
                    full = f"{mod}.{fld}"
                    res["imports"].append(full)
                    low = full.lower()
                    if any(t in low for t in susp_import_tokens):
                        res["suspicious_imports"].append(full)
        elif sec_id == 7:  # Export section
            cnt, p = _read_uleb128(data, pos)
            if 0 <= cnt <= 4096:
                for _ in range(cnt):
                    if p >= sec_end:
                        break
                    elen, p = _read_uleb128(data, p)
                    if elen < 0 or p + elen + 1 > sec_end:
                        break
                    ename = _sanitize_text_rfc8259(data[p:p + elen].decode("utf-8", errors="replace"))
                    p += elen + 1
                    _, p = _read_uleb128(data, p)
                    res["exports"].append(ename)
        elif sec_id == 11:  # Data section
            cnt, p = _read_uleb128(data, pos)
            if 0 <= cnt <= 512:
                for _ in range(cnt):
                    if p >= sec_end:
                        break
                    mode, p = _read_uleb128(data, p)
                    if mode == 0 or mode == 2:
                        if mode == 2:
                            _, p = _read_uleb128(data, p)
                        # Skip init expr until 0x0B (end)
                        while p < sec_end and data[p] != 0x0B:
                            p += 1
                        if p < sec_end:
                            p += 1
                    elif mode != 1:
                        break
                    dlen, p = _read_uleb128(data, p)
                    if dlen < 0 or p + dlen > sec_end:
                        break
                    seg = data[p:p + dlen]
                    if len(seg) >= 12:
                        res["data_segments"].append(seg[:256 * 1024])
                    p += dlen

        pos = sec_end

    # Check suspicious WASI combos (environ_get + path_open + sock/fd_write)
    imp_low = {s.lower() for s in res["imports"]}
    has_wasi_sock = any("sock_" in s for s in imp_low)
    has_wasi_fs = any("path_open" in s for s in imp_low)
    has_wasi_env = any("environ_get" in s for s in imp_low)
    if res["suspicious_imports"]:
        res["anomalies"].append("WASM_SUSPICIOUS_HOST_IMPORTS")
    if has_wasi_sock and (has_wasi_fs or has_wasi_env):
        res["anomalies"].append("WASM_WASI_EXFIL_COMBO")

    res["anomalies"] = sorted(set(res["anomalies"]))
    return res


# --- Safe Iterative Python `.pyc` Bytecode Inspector (ZERO marshal.loads / eval) ---

def _is_pyc_header(data: bytes) -> Tuple[bool, int]:
    """Check Python 3.x .pyc header. Returns (is_pyc, body_offset)."""
    if len(data) < 20:
        return False, 0
    if data[2:4] != b"\r\n":
        return False, 0
    magic_num = struct.unpack_from("<H", data, 0)[0]
    # Python 3.0..3.14 magic numbers range ~3000..3600
    if not (2900 <= magic_num <= 3900):
        return False, 0
    # Python 3.7+ uses 16-byte header (magic >= 3390); 3.3-3.6 uses 12-byte header
    hdr_len = 16 if magic_num >= 3390 else 12
    if len(data) <= hdr_len:
        return False, 0
    first_type = data[hdr_len] & 0x7F
    if first_type != ord("c"):  # TYPE_CODE
        return False, 0
    return True, hdr_len


def parse_pyc_safe(data: bytes) -> Dict[str, Any]:
    """
    Safe, iterative, strictly bounded non-executing Python .pyc marshal parser.
    NEVER calls marshal.loads(), eval(), or exec().
    Extracts string constants, byte constants, and code-object names.
    """
    res: Dict[str, Any] = {
        "valid": False,
        "strings": [],
        "bytes_blobs": [],
        "code_names": [],
        "anomalies": [],
        "gap_bits": 0,
    }
    ok, offset = _is_pyc_header(data)
    if not ok:
        return res
    res["valid"] = True
    magic_num = struct.unpack_from("<H", data, 0)[0]
    is_py311_plus = magic_num >= 3450  # 3.11+ code object layout

    pos = offset
    n = len(data)
    objects_parsed = 0
    refs: List[Any] = []
    # Explicit iterative frame stack: each frame is [kind, remaining_items, ref_idx]
    stack: List[List[Any]] = [["ROOT", 1, -1]]

    def read_bytes(k: int) -> Optional[bytes]:
        nonlocal pos
        if k < 0 or pos + k > n:
            return None
        b = data[pos:pos + k]
        pos += k
        return b

    def record_val(val: Any, ref_slot: int) -> None:
        if ref_slot >= 0 and ref_slot < len(refs):
            refs[ref_slot] = val
        if isinstance(val, str) and val:
            if len(res["strings"]) < 2048:
                res["strings"].append(val)
        elif isinstance(val, bytes) and len(val) >= 16:
            if len(res["bytes_blobs"]) < 128:
                res["bytes_blobs"].append(val[:256 * 1024])

    while stack:
        top = stack[-1]
        if top[1] <= 0:
            stack.pop()
            continue
        if len(stack) > MAX_MARSHAL_DEPTH:
            res["gap_bits"] |= GAP_BYTECODE_MALFORMED
            break
        if objects_parsed >= MAX_MARSHAL_OBJECTS:
            res["gap_bits"] |= GAP_BYTECODE_MALFORMED
            break
        if pos >= n:
            res["gap_bits"] |= GAP_BYTECODE_MALFORMED
            break

        top[1] -= 1
        objects_parsed += 1

        raw_code = data[pos]
        pos += 1
        flag_ref = bool(raw_code & 0x80)
        tcode = chr(raw_code & 0x7F)
        ref_slot = -1
        if flag_ref:
            ref_slot = len(refs)
            refs.append(None)

        if tcode in ("0", "N", "F", "T", "S", "."):
            record_val(None, ref_slot)
        elif tcode == "i":
            b = read_bytes(4)
            if b is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
            record_val(struct.unpack("<i", b)[0], ref_slot)
        elif tcode in ("I", "g"):
            b = read_bytes(8)
            if b is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
            record_val(None, ref_slot)
        elif tcode == "f":
            lb = read_bytes(1)
            if lb is None or read_bytes(lb[0]) is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
        elif tcode == "x":
            for _ in range(2):
                lb = read_bytes(1)
                if lb is None or read_bytes(lb[0]) is None:
                    res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
        elif tcode == "y":
            if read_bytes(16) is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
        elif tcode == "l":
            b = read_bytes(4)
            if b is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
            nd = abs(struct.unpack("<i", b)[0])
            if nd > 4096 or read_bytes(nd * 2) is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
        elif tcode in ("s", "t", "u", "a", "A"):
            b = read_bytes(4)
            if b is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
            slen = struct.unpack("<I", b)[0]
            if slen > 262144:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
            sb = read_bytes(slen)
            if sb is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
            if tcode == "s":
                record_val(sb, ref_slot)
            else:
                record_val(sb.decode("utf-8", errors="replace"), ref_slot)
        elif tcode in ("z", "Z"):
            lb = read_bytes(1)
            if lb is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
            sb = read_bytes(lb[0])
            if sb is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
            record_val(sb.decode("ascii", errors="replace"), ref_slot)
        elif tcode == "r":
            b = read_bytes(4)
            if b is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
            idx = struct.unpack("<I", b)[0]
            if idx < len(refs):
                val = refs[idx]
                if isinstance(val, str) and len(res["strings"]) < 2048:
                    res["strings"].append(val)
        elif tcode == ")":
            lb = read_bytes(1)
            if lb is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
            stack.append(["TUPLE", lb[0], ref_slot])
        elif tcode in ("(", "[", "<", ">"):
            b = read_bytes(4)
            if b is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
            cnt = struct.unpack("<I", b)[0]
            if cnt > 4096:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
            stack.append(["SEQ", cnt, ref_slot])
        elif tcode == "{":
            # Dict is terminated by TYPE_NULL ('0'); bound at 256 pairs
            stack.append(["DICT", 512, ref_slot])
        elif tcode == "c":
            # Code object: 6 uint32 header fields (24B) in Python 3.8+, then sub-objects
            # Python 3.8-3.10: 6 ints + 10 objects (code, consts, names, varnames, freevars, cellvars, filename, name, firstlineno(int!), lnotab)
            # Wait: firstlineno is an inline 4-byte int AFTER name, BEFORE lnotab!
            hdr = read_bytes(24)
            if hdr is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED; break
            if is_py311_plus:
                # 3.11+: code, consts, names, localsplusnames, localspluskinds, filename, name, qualname, [4B firstlineno], linetable, exceptiontable
                stack.append(["CODE_TAIL_311", 2, -1])
                stack.append(["INT4", 1, -1])
                stack.append(["CODE_HEAD_311", 8, ref_slot])
            else:
                # 3.8-3.10: code, consts, names, varnames, freevars, cellvars, filename, name, [4B firstlineno], lnotab
                stack.append(["CODE_TAIL_310", 1, -1])
                stack.append(["INT4", 1, -1])
                stack.append(["CODE_HEAD_310", 8, ref_slot])
        else:
            res["gap_bits"] |= GAP_BYTECODE_MALFORMED
            break

        # Handle synthetic INT4 marker frames right after finishing CODE_HEAD
        while stack and stack[-1][0] == "INT4":
            stack.pop()
            if read_bytes(4) is None:
                res["gap_bits"] |= GAP_BYTECODE_MALFORMED
                stack.clear()
                break

    # Analyze extracted strings & names for high-risk Python bytecode capability combos
    str_set = set(res["strings"])
    joined_low = "\n".join(res["strings"]).lower()
    has_dyn_exec = bool(str_set & {"eval", "exec", "compile", "system", "popen", "Popen", "call", "check_output", "run"})
    has_obf_dec = bool(str_set & {"b64decode", "b85decode", "decompress", "loads", "fromhex", "base64", "zlib", "marshal", "codecs"})
    has_net = bool(str_set & {"socket", "connect", "urlopen", "urllib", "requests", "http", "HTTPSConnection", "HTTPConnection"})
    has_ctypes = bool(str_set & {"ctypes", "CDLL", "mmap", "memfd_create"})
    has_cred = any(p in joined_low for p in ("/etc/shadow", ".ssh/id_", ".aws/credentials", "authorized_keys", "169.254.169.254"))
    has_persist = any(p in joined_low for p in ("/etc/ld.so.preload", "/etc/systemd/system", "/etc/cron", "crontab"))
    has_revshell = ("/bin/sh" in joined_low or "/bin/bash" in joined_low) and ("dup2" in str_set or "pty" in str_set or "socket" in str_set)

    if has_dyn_exec and has_obf_dec:
        res["anomalies"].append("PYC_OBFUSCATED_EXEC")
    if has_dyn_exec and has_net and (has_obf_dec or has_revshell or has_cred):
        res["anomalies"].append("PYC_REMOTE_EXEC_OR_C2")
    if has_ctypes and (has_obf_dec or has_dyn_exec or "mmap" in str_set or "memfd_create" in str_set):
        res["anomalies"].append("PYC_MEMORY_LOADER")
    if has_cred and has_net:
        res["anomalies"].append("PYC_CRED_EXFIL")
    if has_persist and (has_dyn_exec or has_obf_dec):
        res["anomalies"].append("PYC_PERSISTENCE_DROPPER")
    if has_revshell:
        res["anomalies"].append("PYC_REVERSE_SHELL")

    res["anomalies"] = sorted(set(res["anomalies"]))
    return res


# --- Safe Lua `.luac` Bytecode Inspector ---

def parse_luac_safe(data: bytes) -> Dict[str, Any]:
    """Bounds-checked Lua 5.1-5.4 / LuaJIT bytecode constant & capability extractor."""
    res: Dict[str, Any] = {
        "valid": False,
        "version": "",
        "strings": [],
        "anomalies": [],
        "gap_bits": 0,
    }
    if len(data) < 12 or not data.startswith(b"\x1bLua"):
        return res
    res["valid"] = True
    ver = data[4]
    res["version"] = f"lua_{ver >> 4}.{ver & 0xF}"

    # Safely extract all printable ASCII string tokens (>= 3 bytes) from the constant pool
    strings = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e]{3,512}", data[4:])]
    res["strings"] = strings[:1024]
    joined = "\n".join(strings).lower()
    str_set = set(strings)

    has_exec = any(k in joined for k in ("execute", "popen", "loadstring", "dofile", "loadlib"))
    has_ffi = ("ffi" in str_set or "ffi.cdef" in joined or "cdef" in str_set)
    has_net = any(k in joined for k in ("socket", "curl", "wget", "http://", "https://", "/dev/tcp", "connect"))
    has_shell = any(k in joined for k in ("/bin/sh", "/bin/bash", "chmod +x", "base64"))
    has_cred = any(k in joined for k in ("/etc/shadow", ".ssh/id_", "authorized_keys", "/etc/ld.so.preload"))

    if has_ffi and (has_exec or has_net or "mprotect" in joined or "memfd" in joined or "syscall" in joined):
        res["anomalies"].append("LUAC_FFI_SYSCALL_LOADER")
    if has_exec and (has_net or has_shell or has_cred):
        res["anomalies"].append("LUAC_SUSPICIOUS_EXEC_COMBO")
    if has_cred and (has_net or has_exec):
        res["anomalies"].append("LUAC_CRED_OR_PERSIST")

    res["anomalies"] = sorted(set(res["anomalies"]))
    return res


# =============================================================================
# TIER 3C: Multi-Language Script Capability IR (Zero Execution)
# =============================================================================

_CRED_PATTERNS = re.compile(
    r"(?:/etc/shadow|/etc/gshadow|\.ssh/id_(?:rsa|ed25519|ecdsa)|\.aws/credentials|"
    r"169\.254\.169\.254|/proc/(?:self|\d+|\$\$)/environ|Login Data|kwallet|secrets\.json)",
    re.IGNORECASE,
)
_PERSIST_PATTERNS = re.compile(
    r"(?:/etc/ld\.so\.preload|/etc/systemd/system/|/etc/cron(?:\.|tab)|crontab\s+-|"
    r"/etc/pam\.d/|authorized_keys|/etc/udev/rules\.d/|/etc/modules-load\.d/|"
    r"systemctl\s+enable|/etc/rc\.local|~/.bashrc|/root/\.bashrc)",
    re.IGNORECASE,
)
_NET_PATTERNS = re.compile(
    r"(?:\bcurl\b|\bwget\b|/dev/tcp/|/dev/udp/|/inet/tcp/|/inet/udp/|"
    r"\burllib\b|\brequests\.(?:get|post)\b|\bhttp\.client\b|IO::Socket|"
    r"net\.Socket|net\.createConnection|\bfetch\s*\(|socket\.socket|"
    r"\bnc\b\s+-[a-z]*e|\bncat\b|\bsocat\b)",
    re.IGNORECASE,
)
_EXEC_PATTERNS = re.compile(
    r"(?:\beval\b|\bexec\b|\bcompile\s*\(|\bos\.system\b|\bos\.popen\b|\bsubprocess\b|"
    r"\bos\.execute\b|\bio\.popen\b|\bchild_process\b|\bexecSync\b|\bvm\.runInNewContext\b|"
    r"\bFunction\s*\(|\bloadstring\b|\|\s*(?:ba|da|z|k)?sh\b|\|\s*python[23]?\b|"
    r"\|\s*perl\b|\bbash\s+-[ic]*c\b|\bsh\s+-c\b|\bsystem\s*\(|\bqx\s*[/{(\[])",
    re.IGNORECASE,
)
_INJECT_PATTERNS = re.compile(
    r"(?:\bmemfd_create\b|\bptrace\b|/proc/self/mem|\bLD_PRELOAD\s*=|"
    r"ctypes\.CDLL|PROT_EXEC|ffi\.cdef|process_vm_writev)",
    re.IGNORECASE,
)
_REVSHELL_PATTERNS = re.compile(
    r"(?:/dev/tcp/[^\s]+/[^\s]+|/inet/tcp/[^\s]+|pty\.spawn\s*\(|"
    r"\bnc\b[^\n]*\s-e\s+/bin/(?:ba)?sh|mkfifo\s+[^\n]+\|\s*/bin/(?:ba)?sh|"
    r"os\.dup2\s*\([^\n]+os\.dup2|0<&\d+;exec\s+\d+<>|bash\s+-i\s*>&\s*/dev/tcp)",
    re.IGNORECASE,
)
_PIPE_EXEC_PATTERNS = re.compile(
    r"(?:(?:curl|wget|fetch|lynx)[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:ba|da|z|k)?sh\b|"
    r"(?:curl|wget)[^\n|;]{0,200}\|\s*python[23]?\b|"
    r"base64\s+-d[^\n|;]{0,80}\|\s*(?:ba|da|z|k)?sh\b|"
    r"rev\s*\|\s*(?:ba|da|z|k)?sh\b|"
    r"(?:eval|exec)\s*\(\s*(?:urllib|requests|.*urlopen|.*b64decode|.*decompress))",
    re.IGNORECASE,
)


_PY_OBF_SINK_RE = re.compile(
    r"(?:\b(?:eval|exec|compile|base64|b64decode|b85decode|zlib|codecs|marshal|builtins|"
    r"subprocess|socket|ctypes|memfd_create|ptrace|rot_13|rot13|curl|wget|__import__|os\.system)\b|"
    r"/bin/(?:ba)?sh|/etc/shadow|/etc/ld\.so\.preload|/dev/tcp/)",
    re.IGNORECASE,
)


def _fold_python_ast(text: str) -> Tuple[str, List[str], int]:
    """
    Safe syntactic Python AST analyzer (ZERO execution, strictly bounded by
    MAX_AST_NODES and MAX_AST_DEPTH). Resolves string concat, chr() chains,
    join(), slice reversal [::-1], bytes([...]), fromhex(), single-assign vars,
    and getattr(__builtins__, ...).
    """
    obf_notes: List[str] = []
    gap_bits = 0
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, TypeError, RecursionError):
        return "", obf_notes, gap_bits

    env: Dict[str, Any] = {}
    recovered_strings: List[str] = []
    calls_resolved: List[str] = []
    node_count = 0

    def _tag_if_sink(val: Any, marker: str, suppress_if_in: Tuple[Any, ...] = ()) -> None:
        s = val if isinstance(val, str) else (val.decode("utf-8", errors="ignore") if isinstance(val, bytes) else "")
        if not s or not _PY_OBF_SINK_RE.search(s):
            return
        for prev in suppress_if_in:
            if isinstance(prev, str) and _PY_OBF_SINK_RE.search(prev):
                return
        obf_notes.append(marker)

    def eval_expr(node: ast.AST, depth: int = 0) -> Any:
        nonlocal node_count, gap_bits
        if depth > 24 or node_count > MAX_AST_NODES:
            gap_bits |= GAP_AST_BUDGET_CAP
            return None
        node_count += 1
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            l = eval_expr(node.left, depth + 1)
            r = eval_expr(node.right, depth + 1)
            if isinstance(l, str) and isinstance(r, str) and len(l) + len(r) < 65536:
                joined = l + r
                _tag_if_sink(joined, "PY_STR_CONCAT", (l, r))
                return joined
            if isinstance(l, bytes) and isinstance(r, bytes) and len(l) + len(r) < 65536:
                joined_b = l + r
                _tag_if_sink(joined_b, "PY_STR_CONCAT")
                return joined_b
            if isinstance(l, int) and isinstance(r, int):
                return l + r
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
            # Detect [::-1] string reversal
            step = eval_expr(node.slice.step, depth + 1) if node.slice.step else None
            if step == -1 and node.slice.lower is None and node.slice.upper is None:
                v = eval_expr(node.value, depth + 1)
                if isinstance(v, (str, bytes)):
                    rev = v[::-1]
                    _tag_if_sink(rev, "PY_SLICE_REVERSE")
                    return rev
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
            v = eval_expr(node.operand, depth + 1)
            if isinstance(v, int):
                return -v
        if isinstance(node, (ast.List, ast.Tuple)):
            vals = [eval_expr(e, depth + 1) for e in node.elts[:512]]
            return vals
        if isinstance(node, ast.Call):
            # Immediate or variable-bound lambda invocation: (lambda x, y: ...)(a, b)
            lam_node: Optional[ast.Lambda] = None
            if isinstance(node.func, ast.Lambda):
                lam_node = node.func
            elif isinstance(node.func, ast.Name) and isinstance(env.get(node.func.id), ast.Lambda):
                lam_node = env[node.func.id]
            if lam_node is not None and not lam_node.args.vararg and not lam_node.args.kwarg:
                arg_names = [a.arg for a in lam_node.args.args]
                if len(arg_names) == len(node.args) and len(arg_names) <= 8:
                    arg_vals = [eval_expr(a, depth + 1) for a in node.args]
                    saved = {k: env.get(k) for k in arg_names}
                    existed = {k: (k in env) for k in arg_names}
                    for k, v in zip(arg_names, arg_vals):
                        env[k] = v
                    lam_res = eval_expr(lam_node.body, depth + 1)
                    for k in arg_names:
                        if existed[k]:
                            env[k] = saved[k]
                        else:
                            env.pop(k, None)
                    if isinstance(lam_res, (str, bytes)):
                        _tag_if_sink(lam_res, "PY_LAMBDA_OBF")
                    return lam_res
            # getattr(obj, attr_expr) inside expressions
            if isinstance(node.func, ast.Name) and node.func.id == "getattr" and len(node.args) >= 2:
                aname = eval_expr(node.args[1], depth + 1)
                if isinstance(aname, str):
                    calls_resolved.append(aname)
                    if not isinstance(node.args[1], ast.Constant) or aname in ("exec", "eval", "compile", "__import__", "system", "b64decode", "b32decode", "b85decode"):
                        obf_notes.append("PY_DYNAMIC_GETATTR")
                    recovered_strings.append(aname)
                    return aname
            # reversed(seq)
            if isinstance(node.func, ast.Name) and node.func.id == "reversed" and len(node.args) == 1:
                v = eval_expr(node.args[0], depth + 1)
                if isinstance(v, str):
                    return list(reversed(v))
                if isinstance(v, list):
                    return list(reversed(v))
            # chr(N)
            if isinstance(node.func, ast.Name) and node.func.id == "chr" and len(node.args) == 1:
                v = eval_expr(node.args[0], depth + 1)
                if isinstance(v, int) and 0 <= v <= 0x10FFFF:
                    return chr(v)
            # bytes([...])
            if isinstance(node.func, ast.Name) and node.func.id == "bytes" and len(node.args) == 1:
                v = eval_expr(node.args[0], depth + 1)
                if isinstance(v, list) and all(isinstance(x, int) and 0 <= x <= 255 for x in v):
                    out_b = bytes(v)
                    _tag_if_sink(out_b, "PY_BYTES_LIST")
                    return out_b
            # sep.join([...]) or bytes.fromhex(...) or .decode() / codecs.decode(..., "rot_13")
            if isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if attr == "join" and len(node.args) == 1:
                    sep = eval_expr(node.func.value, depth + 1)
                    if isinstance(sep, str):
                        arg = node.args[0]
                        items = None
                        was_chr_map = False
                        if isinstance(arg, (ast.List, ast.Tuple)):
                            items = [eval_expr(e, depth + 1) for e in arg.elts[:512]]
                        elif isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name) and arg.func.id == "map" and len(arg.args) == 2:
                            if isinstance(arg.args[0], ast.Name) and arg.args[0].id == "chr":
                                nums = eval_expr(arg.args[1], depth + 1)
                                if isinstance(nums, list) and all(isinstance(x, int) and 0 <= x <= 255 for x in nums):
                                    was_chr_map = True
                                    items = [chr(x) for x in nums]
                        elif isinstance(arg, (ast.ListComp, ast.GeneratorExp)) and len(arg.generators) == 1:
                            gen = arg.generators[0]
                            if isinstance(gen.target, ast.Name):
                                seq = eval_expr(gen.iter, depth + 1)
                                if isinstance(seq, list) and len(seq) <= 512:
                                    out_l = []
                                    old = env.get(gen.target.id)
                                    for elem in seq:
                                        env[gen.target.id] = elem
                                        out_l.append(eval_expr(arg.elt, depth + 1))
                                    if old is None:
                                        env.pop(gen.target.id, None)
                                    else:
                                        env[gen.target.id] = old
                                    items = out_l
                                    was_chr_map = True
                        else:
                            ev_arg = eval_expr(arg, depth + 1)
                            if isinstance(ev_arg, list):
                                items = ev_arg
                        if items and all(isinstance(x, str) for x in items):
                            res_s = sep.join(items)
                            if was_chr_map or len(items) >= 2:
                                _tag_if_sink(res_s, "PY_CHR_CHAIN" if was_chr_map else "PY_STR_JOIN")
                            return res_s
                elif attr == "fromhex" and len(node.args) == 1:
                    v = eval_expr(node.args[0], depth + 1)
                    if isinstance(v, str):
                        try:
                            dec_b = bytes.fromhex(v)
                            _tag_if_sink(dec_b, "PY_FROMHEX")
                            return dec_b
                        except ValueError:
                            pass
                elif attr == "decode":
                    # codecs.decode(text, "rot_13") / obj.decode(text, "rot_13")
                    if len(node.args) == 2:
                        s_val = eval_expr(node.args[0], depth + 1)
                        enc_val = eval_expr(node.args[1], depth + 1)
                        if isinstance(s_val, str) and isinstance(enc_val, str):
                            enc_norm = enc_val.lower().replace("-", "_")
                            if enc_norm in ("rot_13", "rot13"):
                                dec_r13 = codecs.decode(s_val, "rot_13")
                                obf_notes.append("PY_ROT13_DECODE")
                                recovered_strings.append(dec_r13)
                                return dec_r13
                    v = eval_expr(node.func.value, depth + 1)
                    if isinstance(v, bytes):
                        return v.decode("utf-8", errors="replace")
        return None

    # Iterative BFS/DFS traversal over AST statements & expressions
    work: List[Tuple[ast.AST, int]] = [(tree, 0)]
    while work:
        cur, d = work.pop()
        if d > MAX_AST_DEPTH or node_count > MAX_AST_NODES:
            gap_bits |= GAP_AST_BUDGET_CAP
            break
        node_count += 1

        if isinstance(cur, ast.Assign) and len(cur.targets) == 1 and isinstance(cur.targets[0], ast.Name):
            if isinstance(cur.value, ast.Lambda):
                env[cur.targets[0].id] = cur.value
            else:
                val = eval_expr(cur.value)
                if isinstance(val, (str, bytes, int, list)):
                    env[cur.targets[0].id] = val
                    if isinstance(val, str) and len(val) >= 3:
                        recovered_strings.append(val)
                    elif isinstance(val, bytes) and len(val) >= 3:
                        recovered_strings.append(val.decode("utf-8", errors="replace"))
        elif isinstance(cur, ast.Call):
            # Resolve getattr(__builtins__, "ex" + "ec") or __import__("os")
            if isinstance(cur.func, ast.Name) and cur.func.id == "getattr" and len(cur.args) >= 2:
                aname = eval_expr(cur.args[1])
                if isinstance(aname, str):
                    calls_resolved.append(aname)
                    if not isinstance(cur.args[1], ast.Constant) or aname in ("exec", "eval", "compile", "__import__", "system"):
                        obf_notes.append("PY_DYNAMIC_GETATTR")
                    recovered_strings.append(aname)
            elif isinstance(cur.func, ast.Name) and cur.func.id == "__import__" and len(cur.args) >= 1:
                mname = eval_expr(cur.args[0])
                if isinstance(mname, str):
                    calls_resolved.append(f"import {mname}")
                    if not isinstance(cur.args[0], ast.Constant):
                        _tag_if_sink(mname, "PY_DYNAMIC_IMPORT")
                    recovered_strings.append(mname)
            else:
                for a in cur.args[:8]:
                    val = eval_expr(a)
                    if isinstance(val, str) and len(val) >= 4:
                        recovered_strings.append(val)
                    elif isinstance(val, bytes) and len(val) >= 4:
                        recovered_strings.append(val.decode("utf-8", errors="replace"))

        for child in reversed(list(ast.iter_child_nodes(cur))):
            work.append((child, d + 1))

    folded = "\n".join(recovered_strings + calls_resolved)
    return folded, sorted(set(obf_notes)), gap_bits


_REVEALED_SINK_RE = re.compile(
    r"(?:\bcurl\b|\bwget\b|\beval\b|\bexec\b|\bbase64\b|\bpython[23]?\b|\bperl\b|"
    r"/bin/(?:ba)?sh|/dev/tcp/|/inet/tcp/|/etc/shadow|/etc/ld\.so\.preload|"
    r"\bsocket\b|\bsystem\b|\bsubprocess\b|\bmemfd_create\b|\bptrace\b|\bchild_process\b|\bos\.execute\b)",
    re.IGNORECASE,
)


def _strip_hash_comments(text: str, lang: Optional[str]) -> str:
    """Strip full-line # comments (keeping line-1 shebang) so GPL/doc URLs don't trigger capabilities."""
    if lang not in ("bash", "python", "perl", "awk", None):
        return text
    lines = text.splitlines()
    out: List[str] = []
    for idx, ln in enumerate(lines):
        s = ln.lstrip()
        if idx == 0 and s.startswith("#!"):
            out.append(ln)
            continue
        if s.startswith("#"):
            continue
        out.append(ln)
    return "\n".join(out)


def _fold_bash_and_generic_script(text: str, lang: str) -> Tuple[str, List[str]]:
    """
    Deterministic non-backtracking de-obfuscator for Bash, Perl, Lua, JS, Awk.
    Resolves variable concat (a="cu"; b="rl"; $a$b), $IFS, quote-splitting,
    ANSI-C $'\\xNN', pack("H*", ...), string.char(...), String.fromCharCode(...), rev.
    Only emits obfuscation markers when a transform actually reveals a hidden sink/command!
    """
    obf_notes: List[str] = []
    extra_fragments: List[str] = []
    norm = text[:262144]

    # Strip zero-width stego chars
    if any(c in norm for c in ("\u200b", "\u200c", "\u200d", "\ufeff")):
        norm = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", norm)
        obf_notes.append("SCRIPT_ZERO_WIDTH_STEGO")

    # 1. Bash-specific transforms (never misapply Bash syntax to Perl/Python/JS/Lua)
    if lang == "bash":
        if "${IFS}" in norm or "$IFS" in norm:
            # Ignore legitimate `IFS="$IFS_SAVE"` / `old="$IFS"`; only flag unquoted $IFS/${IFS}
            # used directly as a command/argument separator (e.g. `cat$IFS/etc/shadow` or `$B64${IFS}-d`)
            if re.search(r"[A-Za-z0-9_](?:\$\{IFS\}|\$IFS(?![A-Za-z0-9_]))[A-Za-z0-9_./-]", norm):
                norm = re.sub(r"\$\{IFS\}|\$IFS(?![A-Za-z0-9_])", " ", norm)
                obf_notes.append("BASH_IFS_OBF")

        if "$'" in norm:
            def _unesc_ansic(m: re.Match) -> str:
                inner = m.group(1)
                dec = re.sub(r"\\x([0-9a-fA-F]{2})", lambda x: chr(int(x.group(1), 16)), inner)
                dec = re.sub(r"\\([0-7]{1,3})", lambda x: chr(int(x.group(1), 8) & 0xFF), dec)
                if dec != inner and _REVEALED_SINK_RE.search(dec):
                    obf_notes.append("BASH_ANSIC_ESCAPE")
                return dec
            norm = re.sub(r"\$'([^'\n]{1,512})'", _unesc_ansic, norm)

        # Quote-splitting inside command words (e.g. c""u''r\l -> curl)
        if re.search(r"[a-zA-Z](?:\"\"|''|\\[a-zA-Z])[a-zA-Z]", norm):
            def _deq_word(m: re.Match) -> str:
                w = m.group(0)
                clean = w.replace('""', "").replace("''", "")
                clean = re.sub(r"\\([a-zA-Z])", r"\1", clean)
                if clean != w and _REVEALED_SINK_RE.search(clean):
                    obf_notes.append("BASH_QUOTE_SPLIT_OBF")
                    extra_fragments.append(clean)
                return clean
            norm = re.sub(r"[A-Za-z0-9_/.-]*(?:\"\"|''|\\[a-zA-Z])[A-Za-z0-9_/.\"'\\-]*", _deq_word, norm)

        # Scalar variable assignment & adjacent concatenation folding (a="cu"; b="rl"; $a$b)
        var_map: Dict[str, str] = {}
        for m in re.finditer(r"(?:^|[;\s])([A-Za-z_][A-Za-z0-9_]{0,20})=(?:\"([^\"\n]{1,64})\"|'([^'\n]{1,64})'|([^\s;|&`'\"()]{1,32}))", norm):
            vname = m.group(1)
            vval = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
            if vval is not None and "$" not in vval:
                var_map[vname] = vval

        if var_map:
            def _expand_concat(m: re.Match) -> str:
                raw_expr = m.group(0)
                resolved = re.sub(
                    r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
                    lambda vm: var_map.get(vm.group(1) or vm.group(2), vm.group(0)),
                    raw_expr,
                )
                if resolved != raw_expr and _REVEALED_SINK_RE.search(resolved):
                    obf_notes.append("SCRIPT_VAR_CONCAT_OBF")
                    extra_fragments.append(resolved)
                return resolved
            norm = re.sub(
                r"(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*){2,}",
                _expand_concat,
                norm,
            )

        # Reversed command pipes (echo '...' | rev)
        for m in re.finditer(r"(?:echo|printf)\s+['\"]([^'\"\n]{6,512})['\"]\s*\|\s*rev\b", norm):
            rev = m.group(1)[::-1]
            if _REVEALED_SINK_RE.search(rev):
                obf_notes.append("SCRIPT_REV_OBF")
            extra_fragments.append(rev)

        # Bash printf mixed octal/hex escape reconstruction (e.g. printf '\x62\141\x73\145\x33\062')
        if "printf" in norm and ("\\x" in norm or re.search(r"\\[0-3][0-7]{2}", norm)):
            def _unesc_printf(m: re.Match) -> str:
                raw_s = m.group(1) if m.group(1) is not None else m.group(2)
                esc_cnt = len(re.findall(r"(?:\\x[0-9a-fA-F]{2}|\\0?[0-3][0-7]{2})", raw_s))
                if esc_cnt < 2:
                    return m.group(0)
                dec = re.sub(
                    r"\\x([0-9a-fA-F]{2})|\\0?([0-3][0-7]{2})",
                    lambda em: chr(int(em.group(1), 16) if em.group(1) else (int(em.group(2), 8) & 0xFF)),
                    raw_s,
                )
                if dec != raw_s:
                    extra_fragments.append(dec)
                    if (
                        _REVEALED_SINK_RE.search(dec)
                        or re.fullmatch(r"(?:ba|da|z|k)?sh|base32|base64|eval|exec", dec.strip(), re.IGNORECASE)
                        or re.fullmatch(r"[A-Z2-7]{24,}={0,6}", dec.strip())
                        or re.fullmatch(r"[A-Za-z0-9+/_-]{24,}={0,2}", dec.strip())
                    ):
                        obf_notes.append("BASH_PRINTF_ESCAPE_OBF")
                return dec
            norm = re.sub(
                r"printf\s+(?:-[^\s]+\s+)?(?:'([^'\n]{4,16384})'|\"([^\"\n]{4,16384})\")",
                _unesc_printf,
                norm,
            )

    # 2. Perl pack("H*", "...") & pack("C*", ...)
    if lang == "perl":
        for m in re.finditer(r'pack\s*\(\s*["\']H\*["\']\s*,\s*["\']([0-9a-fA-F]{8,8192})["\']\s*\)', norm):
            hx = m.group(1)
            if len(hx) % 2 == 0:
                try:
                    dec = bytes.fromhex(hx).decode("utf-8", errors="replace")
                    if _REVEALED_SINK_RE.search(dec):
                        obf_notes.append("PERL_PACK_HEX")
                    extra_fragments.append(dec)
                except ValueError:
                    pass
        for m in re.finditer(r'pack\s*\(\s*["\']C\*["\']\s*,\s*([0-9,\s]{6,4096})\)', norm):
            nums = [int(x) for x in re.findall(r"\d+", m.group(1)) if 0 <= int(x) <= 255]
            if len(nums) >= 4:
                dec = bytes(nums).decode("utf-8", errors="replace")
                if _REVEALED_SINK_RE.search(dec):
                    obf_notes.append("PERL_PACK_CHARS")
                extra_fragments.append(dec)

    # 3. Lua string.char(...) & string.reverse(...)
    if lang == "lua":
        for m in re.finditer(r"string\.char\s*\(([0-9,\s]{6,4096})\)", norm):
            nums = [int(x) for x in re.findall(r"\d+", m.group(1)) if 0 <= int(x) <= 255]
            if len(nums) >= 4:
                dec = bytes(nums).decode("utf-8", errors="replace")
                if _REVEALED_SINK_RE.search(dec):
                    obf_notes.append("LUA_STRING_CHAR")
                extra_fragments.append(dec)
        for m in re.finditer(r"string\.reverse\s*\(\s*['\"]([^'\"\n]{6,512})['\"]\s*\)", norm):
            rev = m.group(1)[::-1]
            if _REVEALED_SINK_RE.search(rev):
                obf_notes.append("SCRIPT_REV_OBF")
            extra_fragments.append(rev)

    # 4. JavaScript String.fromCharCode(...) & string concat & _0x lookup array
    if lang == "javascript":
        for m in re.finditer(r"String\.fromCharCode\s*\(([0-9,\s]{6,4096})\)", norm):
            nums = [int(x) for x in re.findall(r"\d+", m.group(1)) if 0 <= int(x) <= 255]
            if len(nums) >= 4:
                dec = bytes(nums).decode("utf-8", errors="replace")
                if _REVEALED_SINK_RE.search(dec):
                    obf_notes.append("JS_FROM_CHARCODE")
                extra_fragments.append(dec)
        for m in re.finditer(r'(["\'])([^"\'\n]{1,32})\1\s*\+\s*(["\'])([^"\'\n]{1,32})\3', norm):
            joined = m.group(2) + m.group(4)
            if _REVEALED_SINK_RE.search(joined) and not _REVEALED_SINK_RE.search(m.group(2)) and not _REVEALED_SINK_RE.search(m.group(4)):
                obf_notes.append("SCRIPT_STR_CONCAT")
                extra_fragments.append(joined)
        arr_m = re.search(r"(?:var|let|const)\s+(_0x[0-9a-fA-F]+)\s*=\s*\[([^\]]{8,4096})\]", norm)
        if arr_m:
            aname = arr_m.group(1)
            elems = [x[1] for x in re.findall(r'(["\'])([^"\'\n]{1,128})\1', arr_m.group(2))]
            if elems and f"{aname}[" in norm:
                extra_fragments.append(" ".join(elems))
                if any(_REVEALED_SINK_RE.search(e) for e in elems):
                    obf_notes.append("JS_ARRAY_OBF")

    combined = norm + ("\n" + "\n".join(extra_fragments) if extra_fragments else "")
    return combined, sorted(set(obf_notes))


def detect_script_language(text: str, filename: str = "") -> Optional[str]:
    low_fn = filename.lower()
    first_line = text.split("\n", 1)[0].strip() if text else ""
    if first_line.startswith("#!"):
        fl = first_line.lower()
        if "python" in fl:
            return "python"
        if "perl" in fl:
            return "perl"
        if "lua" in fl:
            return "lua"
        if "node" in fl or "js" in fl:
            return "javascript"
        if "awk" in fl:
            return "awk"
        if "sh" in fl or "bash" in fl or "zsh" in fl or "dash" in fl:
            return "bash"
    if low_fn.endswith(".py"):
        return "python"
    if low_fn.endswith((".sh", ".bash", ".zsh")):
        return "bash"
    if low_fn.endswith((".pl", ".pm")):
        return "perl"
    if low_fn.endswith(".lua"):
        return "lua"
    if low_fn.endswith((".js", ".mjs", ".cjs")):
        return "javascript"
    if low_fn.endswith(".awk"):
        return "awk"

    # Content-based detection for extensionless / decoded blobs
    if re.search(r"\b(?:def |import |from \w+ import |getattr\(__builtins__)\b", text):
        return "python"
    if re.search(r"\b(?:use strict|use Socket|use IO::Socket|pack\s*\(['\"]H\*)\b", text):
        return "perl"
    if re.search(r"\b(?:local\s+\w+\s*=|os\.execute|string\.char|ffi\.cdef)\b", text):
        return "lua"
    if re.search(r"\b(?:require\s*\(['\"]child_process|String\.fromCharCode|Buffer\.from|vm\.runInNewContext)\b", text):
        return "javascript"
    if re.search(r"(?:BEGIN\s*\{|/inet/(?:tcp|udp)/|\|\s*getline)", text):
        return "awk"
    if re.search(r"(?:/dev/tcp/|base64\s+-d|\|\s*(?:ba)?sh|\$\{IFS\}|\bchmod\s+\+x|\bcurl\b|\bwget\b|\beval\b)", text):
        return "bash"
    return None


def analyze_script_ir(text: str, filename: str = "", deobf_depth: int = 0) -> Dict[str, Any]:
    """Extract structured semantic capabilities and composite threat predicates from scripts."""
    lang = detect_script_language(text, filename)
    res: Dict[str, Any] = {
        "language": lang,
        "capabilities": [],
        "predicates": [],
        "obfuscation_markers": [],
        "extracted_blobs": [],
        "gap_bits": 0,
    }
    if not text or len(text) < 6:
        return res

    sample = _strip_hash_comments(text[:262144], lang)
    folded_extra = ""
    obf_markers: List[str] = []

    if lang == "python":
        folded_extra, py_obf, gbits = _fold_python_ast(sample)
        if py_obf:
            obf_markers.extend(py_obf)
        if folded_extra and ("PY_ROT13_DECODE" in py_obf or "PY_FROMHEX" in py_obf or "PY_CHR_CHAIN" in py_obf or "PY_LAMBDA_OBF" in py_obf):
            res["extracted_blobs"].append(("PY_AST_FOLDED", folded_extra.encode("utf-8", errors="replace")))
        res["gap_bits"] |= gbits

    folded_text, gen_obf = _fold_bash_and_generic_script(sample + ("\n" + folded_extra if folded_extra else ""), lang or "bash")
    obf_markers.extend(gen_obf)
    if "BASH_PRINTF_ESCAPE_OBF" in gen_obf:
        res["extracted_blobs"].append(("BASH_PRINTF_DECODED", folded_text.encode("utf-8", errors="replace")))
    obf_markers = sorted(set(obf_markers))
    res["obfuscation_markers"] = obf_markers

    caps: Set[str] = set()
    preds: Set[str] = set()

    has_cred = bool(_CRED_PATTERNS.search(folded_text))
    has_persist = bool(_PERSIST_PATTERNS.search(folded_text))
    has_net = bool(_NET_PATTERNS.search(folded_text))
    has_exec = bool(_EXEC_PATTERNS.search(folded_text))
    has_inject = bool(_INJECT_PATTERNS.search(folded_text))
    has_revshell = bool(_REVSHELL_PATTERNS.search(folded_text))
    has_pipe_exec = bool(_PIPE_EXEC_PATTERNS.search(folded_text))
    has_evasion = bool(obf_markers) or bool(re.search(r"(?:history\s+-c|unset\s+HISTFILE|rm\s+-rf?\s+\$0|touch\s+-r\s+)", folded_text))

    if has_cred:
        caps.add("CREDENTIAL_ACCESS")
    if has_net:
        caps.add("NETWORK_EXFIL")
    if has_exec or has_pipe_exec:
        caps.add("DYNAMIC_EXEC")
    if has_persist:
        caps.add("PERSISTENCE_TARGET")
    if has_evasion or deobf_depth >= 1:
        caps.add("EVASION_OBFUSCATION")
    if has_inject:
        caps.add("PROCESS_INJECT")

    # High-confidence composite semantic predicates (suppressing benign admin/distro script FPs)
    if has_revshell:
        preds.add("SCRIPT_REVERSE_SHELL")
    if has_pipe_exec or (has_net and has_exec and (bool(obf_markers) or deobf_depth >= 1)):
        preds.add("SCRIPT_REMOTE_TO_EXEC")
    if has_inject and (has_exec or has_net or bool(obf_markers) or deobf_depth >= 1 or "memfd_create" in folded_text or "PROT_EXEC" in folded_text):
        preds.add("SCRIPT_MEMORY_LOADER")
    if has_cred and has_net:
        preds.add("SCRIPT_CRED_EXFIL")
    has_high_persist = bool(re.search(
        r"(?:/etc/ld\.so\.preload|authorized_keys|/etc/cron(?:\.|tab)|crontab\s+-|/etc/rc\.local|/root/\.bashrc)",
        folded_text,
        re.IGNORECASE,
    ))
    if has_persist and (
        has_net
        or has_cred
        or bool(obf_markers)
        or deobf_depth >= 1
        or "/etc/ld.so.preload" in folded_text
        or (has_high_persist and has_exec)
    ):
        preds.add("SCRIPT_PERSIST_INSTALL")
    if bool(obf_markers) and (has_exec or has_net or has_cred or has_persist or has_inject):
        preds.add("SCRIPT_OBFUSCATED_SINK")
    if deobf_depth >= 1 and (has_exec or has_net or has_cred or has_persist or has_inject or has_revshell):
        preds.add("SCRIPT_MULTI_LAYER_OBF")

    res["capabilities"] = sorted(caps)
    res["predicates"] = sorted(preds)
    return res


# =============================================================================
# TIER 3A/3B: Bounded Universal De-Obfuscation BFS Peeler
# =============================================================================

_B64_CAND_RE = re.compile(rb"[A-Za-z0-9+/_-]{24,}={0,2}")
_B32_CAND_RE = re.compile(rb"(?<![A-Za-z0-9])[A-Z2-7]{24,}={0,6}(?![A-Za-z0-9])")
_HEX_CAND_RE = re.compile(rb"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){16,}(?![0-9a-fA-F])")
_A85_CAND_RE = re.compile(rb"<~[\x21-\x75\s]{20,}~>")
_B85_CALL_RE = re.compile(rb"b85decode\s*\(\s*b?['\"]([0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]{20,})['\"]")
_URL_ESC_RE  = re.compile(rb"(?:%[0-9a-fA-F]{2}){8,}")
_HEX_ESC_RE  = re.compile(rb"(?:\\x[0-9a-fA-F]{2}){8,}")
_OCT_ESC_RE  = re.compile(rb"(?:\\[0-3][0-7]{2}){8,}")
_MIXED_ESC_RE = re.compile(rb"(?:\\x[0-9a-fA-F]{2}|\\0?[0-3][0-7]{2}){8,}")
_RAW_B85_FULL_RE = re.compile(rb"[0-9A-Za-z!#$%&()*+\-;<=>?@^_`{|}~]{32,}")
_B85_PUNCT_SET = set(b"!#$%&()*+-;<=>?@^_`{|}~")

_REVERSED_HINT_TOKENS = (
    b"hs/nib/", b"hsab/nib/", b"esab64", b"46esab", b"lave", b"cexe",
    b"lruc", b"tegw", b"://ptth", b"pct/ved/", b"wodahs/cte/",
)


def _is_meaningful_decoded(buf: bytes) -> bool:
    """Filter out random noise from speculative Base64/Base32/Hex matches."""
    if len(buf) < 8:
        return False
    # Known binary / compressed magic headers
    if (
        buf.startswith(b"\x7fELF")
        or buf.startswith(b"PK\x03\x04")
        or buf.startswith(b"\x1f\x8b\x08")
        or buf.startswith(b"\xfd7zXZ\x00")
        or buf.startswith(b"\x28\xb5\x2f\xfd")
        or buf.startswith(b"BZh")
        or buf.startswith(b"\x00asm\x01\x00\x00\x00")
        or buf.startswith(b"\x1bLua")
        or buf.startswith(b"%PDF-")
        or buf.startswith(b"\x89PNG\r\n\x1a\n")
        or buf.startswith(b"#!/")
        or (len(buf) >= 2 and buf[0] == 0x78 and buf[1] in (0x01, 0x5E, 0x9C, 0xDA))
    ):
        return True
    # Check high printable ASCII ratio
    sample = buf[:1024]
    pr = sum(1 for b in sample if (0x20 <= b <= 0x7E) or b in (9, 10, 13))
    if pr / len(sample) >= 0.85:
        return True
    return False


def run_deobf_peeler(
    initial_blobs: List[Tuple[str, bytes, bool]],
    filename: str = "",
) -> Dict[str, Any]:
    """
    Bounded BFS Universal De-Obfuscation Peeler:
      initial_blobs: list of (origin_tag, raw_bytes, allow_cryptanalysis)
      Enforces: depth<=6, cumulative decoded<=2 MiB, ratio<=32:1, fanout<=32,
                nodes<=128, timeout<=250 ms, SHA-256 cycle deduplication.
    """
    core = get_native_core()
    t0 = time.monotonic()

    seen_hashes: Set[bytes] = set()
    queue: deque[Tuple[bytes, int, List[str], bool]] = deque()
    for tag, blob, allow_crypt in initial_blobs:
        if not blob:
            continue
        h = hashlib.sha256(blob).digest()
        if h not in seen_hashes:
            seen_hashes.add(h)
            queue.append((blob, 0, [tag], allow_crypt))

    total_decoded_bytes = 0
    total_nodes = 0
    max_depth_reached = 0
    gap_bits = 0
    anomalies: Set[str] = set()
    deobf_chains: List[Dict[str, Any]] = []
    recovered_scripts: List[Dict[str, Any]] = []
    recovered_elfs: List[Dict[str, Any]] = []
    recovered_wasms: List[Dict[str, Any]] = []
    recovered_pycs: List[Dict[str, Any]] = []
    recovered_luacs: List[Dict[str, Any]] = []
    crypt_hits: List[Dict[str, Any]] = []

    def enqueue(child: bytes, depth: int, chain: List[str], allow_crypt: bool) -> bool:
        nonlocal total_decoded_bytes, gap_bits, max_depth_reached
        if not child:
            return False
        if depth > MAX_DEOBF_DEPTH:
            gap_bits |= GAP_DEOBF_DEPTH_CAP
            return False
        if total_decoded_bytes + len(child) > MAX_DEOBF_BYTES:
            gap_bits |= GAP_DEOBF_BYTE_CAP
            return False
        h = hashlib.sha256(child).digest()
        if h in seen_hashes:
            return False
        seen_hashes.add(h)
        total_decoded_bytes += len(child)
        if depth > max_depth_reached:
            max_depth_reached = depth
        queue.append((child, depth, chain, allow_crypt))
        return True

    while queue:
        if time.monotonic() - t0 > MAX_DEOBF_TIME_S:
            gap_bits |= GAP_DEOBF_TIME_CAP
            break
        if total_nodes >= MAX_DEOBF_NODES:
            gap_bits |= GAP_DEOBF_NODE_CAP
            break

        blob, depth, chain, allow_crypt = queue.popleft()
        total_nodes += 1

        # Evaluate decoded artifacts (depth >= 1, or carved overlays at depth 0)
        if depth >= 1 or chain[0] != "ROOT":
            if blob.startswith(b"\x7fELF") and len(blob) >= 52:
                elf_info = parse_elf(blob, len(blob))
                sc_sum = None
                if elf_info["pf_x_segments"]:
                    va, code_buf = elf_info["pf_x_segments"][0]
                    sc_sum = core.extract_x86_64_syscalls(code_buf, va)
                cap_g = build_capability_graph(sc_sum, elf_info["dynsym_imports"], blob, elf_info["is_static"], elf_info["is_stripped"])
                recovered_elfs.append({
                    "chain": chain, "depth": depth, "size": len(blob),
                    "anomalies": elf_info["anomalies"], "capabilities": cap_g["capabilities"],
                    "high_risk_combos": cap_g["high_risk_combos"],
                })
                deobf_chains.append({"chain": chain, "depth": depth, "artifact": "ELF", "size": len(blob)})
                continue
            if blob.startswith(b"\x00asm\x01\x00\x00\x00"):
                w = parse_wasm(blob)
                recovered_wasms.append({"chain": chain, "depth": depth, "anomalies": w["anomalies"], "suspicious_imports": w["suspicious_imports"]})
                deobf_chains.append({"chain": chain, "depth": depth, "artifact": "WASM", "size": len(blob)})
                continue
            if _is_pyc_header(blob)[0]:
                p = parse_pyc_safe(blob)
                recovered_pycs.append({"chain": chain, "depth": depth, "anomalies": p["anomalies"]})
                deobf_chains.append({"chain": chain, "depth": depth, "artifact": "PYC", "size": len(blob)})
                continue
            if blob.startswith(b"\x1bLua"):
                lu = parse_luac_safe(blob)
                recovered_luacs.append({"chain": chain, "depth": depth, "anomalies": lu["anomalies"]})
                deobf_chains.append({"chain": chain, "depth": depth, "artifact": "LUAC", "size": len(blob)})
                continue

            # Check if printable script/text
            pr = sum(1 for b in blob[:1024] if (0x20 <= b <= 0x7E) or b in (9, 10, 13)) / min(len(blob), 1024)
            if pr >= 0.85:
                txt = blob.decode("utf-8", errors="replace")
                sir = analyze_script_ir(txt, filename if depth == 0 else "", deobf_depth=depth)
                if sir["predicates"] or sir["capabilities"]:
                    recovered_scripts.append({
                        "chain": chain, "depth": depth,
                        "language": sir["language"],
                        "capabilities": sir["capabilities"],
                        "predicates": sir["predicates"],
                        "obfuscation_markers": sir["obfuscation_markers"],
                    })
                    deobf_chains.append({
                        "chain": chain, "depth": depth, "artifact": "SCRIPT",
                        "predicates": sir["predicates"], "size": len(blob),
                    })
                gap_bits |= sir["gap_bits"]

        if depth >= MAX_DEOBF_DEPTH:
            continue

        fanout = 0
        rem_b = MAX_DEOBF_BYTES - total_decoded_bytes

        # 1. Bounded Streaming Decompression (Gzip, Zlib, XZ, Bzip2, Zstd)
        comp_codec: Optional[str] = None
        if blob.startswith(b"\x1f\x8b\x08"):
            comp_codec = "gzip"
        elif blob.startswith(b"\xfd7zXZ\x00"):
            comp_codec = "xz"
        elif blob.startswith(b"\x28\xb5\x2f\xfd"):
            comp_codec = "zstd"
        elif blob.startswith(b"BZh") and len(blob) > 4 and blob[3:4] in b"123456789":
            comp_codec = "bz2"
        elif len(blob) >= 6 and blob[0] == 0x78 and blob[1] in (0x01, 0x5E, 0x9C, 0xDA):
            comp_codec = "zlib"

        if comp_codec is not None:
            dec, bomb = bounded_decompress(comp_codec, blob, rem_b)
            if bomb:
                anomalies.add("RESILIENCE_DECOMPRESSION_BOMB")
                gap_bits |= GAP_DEOBF_RATIO_CAP
            elif dec:
                if enqueue(dec, depth + 1, chain + [comp_codec.upper()], True):
                    fanout += 1
                    deobf_chains.append({"chain": chain + [comp_codec.upper()], "depth": depth + 1, "artifact": "LAYER", "size": len(dec)})
            continue

        # 2. Tier 3A C11 Statistical Cryptanalysis (XOR / Multi-byte IoC / CBC / Add / Rot)
        if allow_crypt and len(blob) >= 16:
            # Skip already-clean ASCII unless it's short/encoded-looking, let C11 gate decide
            cands = core.xor_cryptanalyze(blob)
            for c in cands[:3]:
                if fanout >= MAX_DEOBF_FANOUT:
                    break
                dec = core.crypt_decrypt(blob[:min(len(blob), rem_b)], c["method"], c["key_bytes"], c["param"])
                if not dec:
                    continue
                # For GZIP magic candidates from short header cribs, verify actual streaming decompression
                # before accepting to guarantee 0% false positives on random high-entropy bytes!
                if c["magic_name"] == "GZIP":
                    gz_dec, gz_bomb = bounded_decompress("gzip", dec, rem_b)
                    if gz_dec is None and not gz_bomb:
                        continue
                label = f"{c['method_name']}(k={c['key_hex'] or c['param']})"
                crypt_hits.append({
                    "chain": chain + [label],
                    "method": c["method_name"],
                    "magic": c["magic_name"],
                    "key_len": c["key_len"],
                    "key_hex": c["key_hex"],
                    "param": c["param"],
                    "score": c["score"],
                    "ioc": c["ioc"],
                })
                anomalies.add(f"CRYPT_RECOVERED_{c['method_name']}")
                if enqueue(dec, depth + 1, chain + [label], False):
                    fanout += 1

        # 3. Text Encoding Extractors (Base64, Base32, Base85, Hex, Escapes, Reversal)
        pr_check = sum(1 for b in blob[:512] if (0x20 <= b <= 0x7E) or b in (9, 10, 13)) / min(len(blob), 512)
        if pr_check >= 0.80:
            # 3a. Whole-buffer multiline Base64 (including unpadded URL-safe Base64) & raw Base85 check
            stripped = re.sub(rb"\s+", b"", blob)
            if len(stripped) >= 24 and len(stripped) <= 1024 * 1024 and re.fullmatch(rb"[A-Za-z0-9+/_-]+={0,2}", stripped):
                has_u = any(65 <= b <= 90 for b in stripped[:256])
                has_l = any(97 <= b <= 122 for b in stripped[:256])
                has_d = any(48 <= b <= 57 for b in stripped[:256])
                has_b64_sym = any(b in (43, 45, 47, 61, 95) for b in stripped[:256])
                padded = stripped + b"=" * ((-len(stripped)) % 4)
                try:
                    raw_b64 = base64.urlsafe_b64decode(padded) if (b"-" in padded or b"_" in padded) else base64.b64decode(padded, validate=True)
                    looks_pure_b64 = (len(raw_b64) >= 24 and has_u and has_l and (has_d or has_b64_sym) and b" " not in blob[:128])
                    if _is_meaningful_decoded(raw_b64) or (len(raw_b64) >= 16 and depth >= 1) or looks_pure_b64:
                        if enqueue(raw_b64, depth + 1, chain + ["BASE64"], True):
                            fanout += 1
                except (ValueError, binascii.Error):
                    pass
            elif (
                len(stripped) >= 32
                and len(stripped) <= 1024 * 1024
                and b" " not in blob[:128]
                and not blob.startswith(b"#!")
                and _RAW_B85_FULL_RE.fullmatch(stripped)
            ):
                punct_kinds = {b for b in stripped[:512] if b in _B85_PUNCT_SET}
                if len(punct_kinds) >= 3:
                    try:
                        raw_b85 = base64.b85decode(stripped)
                        if len(raw_b85) >= 24:
                            if enqueue(raw_b85, depth + 1, chain + ["BASE85"], True):
                                fanout += 1
                    except (ValueError, binascii.Error):
                        pass

            # 3b. Embedded Base64 tokens (skip snake_case / pure-alpha code identifiers!)
            has_b64_ctx = any(k in blob.lower() for k in (b"b64decode", b"base64", b"atob"))
            for m in _B64_CAND_RE.finditer(blob):
                if fanout >= MAX_DEOBF_FANOUT:
                    break
                tok = m.group(0)
                if len(tok) > 512 * 1024:
                    continue
                if re.fullmatch(rb"[0-9a-fA-F]+", tok) and len(tok) % 2 == 0 and len(tok) >= 32:
                    continue
                if re.fullmatch(rb"[A-Z2-7]+={0,6}", tok) and len(tok) >= 24:
                    continue
                # Filter out snake_case / CamelCase / path-like identifiers unless explicit b64 context
                if not has_b64_ctx:
                    if b"_" in tok and b"+" not in tok and b"=" not in tok:
                        continue
                    has_u = any(65 <= b <= 90 for b in tok)
                    has_l = any(97 <= b <= 122 for b in tok)
                    has_d = any(48 <= b <= 57 for b in tok)
                    if not ((has_u and has_l and has_d) or tok.endswith(b"=") or b"+" in tok):
                        continue
                    if len(tok) < 32 and not tok.endswith(b"="):
                        continue
                padded = tok + b"=" * ((-len(tok)) % 4)
                try:
                    dec = base64.urlsafe_b64decode(padded) if (b"-" in padded or b"_" in padded) else base64.b64decode(padded, validate=True)
                    is_m = _is_meaningful_decoded(dec)
                    if is_m or (has_b64_ctx and len(dec) >= 24):
                        # Only allow speculative XOR cryptanalysis on decoded b64 when explicit b64 ctx or >=48B
                        if enqueue(dec, depth + 1, chain + ["BASE64"], has_b64_ctx or len(dec) >= 48):
                            fanout += 1
                except (ValueError, binascii.Error):
                    pass

            # 3c. Base32 tokens
            for m in _B32_CAND_RE.finditer(blob):
                if fanout >= MAX_DEOBF_FANOUT:
                    break
                tok = m.group(0)
                padded = tok + b"=" * ((-len(tok)) % 8)
                try:
                    dec = base64.b32decode(padded, casefold=False)
                    if _is_meaningful_decoded(dec):
                        if enqueue(dec, depth + 1, chain + ["BASE32"], True):
                            fanout += 1
                except (ValueError, binascii.Error):
                    pass

            # 3d. Base85 / Ascii85
            for m in _A85_CAND_RE.finditer(blob):
                if fanout >= MAX_DEOBF_FANOUT:
                    break
                try:
                    dec = base64.a85decode(m.group(0), adobe=True)
                    if _is_meaningful_decoded(dec) or len(dec) >= 16:
                        if enqueue(dec, depth + 1, chain + ["ASCII85"], True):
                            fanout += 1
                except (ValueError, binascii.Error):
                    pass
            for m in _B85_CALL_RE.finditer(blob):
                if fanout >= MAX_DEOBF_FANOUT:
                    break
                try:
                    dec = base64.b85decode(m.group(1))
                    if _is_meaningful_decoded(dec) or len(dec) >= 16:
                        if enqueue(dec, depth + 1, chain + ["BASE85"], True):
                            fanout += 1
                except (ValueError, binascii.Error):
                    pass

            # 3e. Pure Hex streams
            for m in _HEX_CAND_RE.finditer(blob):
                if fanout >= MAX_DEOBF_FANOUT:
                    break
                tok = m.group(0)
                # Ignore 32/40/64-char standalone hashes unless hex-decode context is present
                if len(tok) in (32, 40, 64) and not any(k in blob.lower() for k in (b"fromhex", b"xxd", b"pack", b"unhexlify", b"hex")):
                    continue
                try:
                    dec = bytes.fromhex(tok.decode("ascii"))
                    if _is_meaningful_decoded(dec) or (len(dec) >= 16 and any(k in blob.lower() for k in (b"fromhex", b"xxd", b"pack", b"unhexlify"))):
                        if enqueue(dec, depth + 1, chain + ["HEX"], True):
                            fanout += 1
                except ValueError:
                    pass

            # 3f. URL-escape, \xNN hex-escape, \NNN octal-escape
            for m in _URL_ESC_RE.finditer(blob):
                if fanout >= MAX_DEOBF_FANOUT:
                    break
                dec = re.sub(rb"%([0-9a-fA-F]{2})", lambda x: bytes([int(x.group(1), 16)]), m.group(0))
                if _is_meaningful_decoded(dec):
                    if enqueue(dec, depth + 1, chain + ["URL_UNESCAPE"], True):
                        fanout += 1

            for m in _HEX_ESC_RE.finditer(blob):
                if fanout >= MAX_DEOBF_FANOUT:
                    break
                dec = bytes(int(x, 16) for x in re.findall(rb"\\x([0-9a-fA-F]{2})", m.group(0)))
                if _is_meaningful_decoded(dec) or len(dec) >= 16:
                    if enqueue(dec, depth + 1, chain + ["HEX_ESCAPE"], True):
                        fanout += 1

            for m in _OCT_ESC_RE.finditer(blob):
                if fanout >= MAX_DEOBF_FANOUT:
                    break
                dec = bytes(int(x, 8) & 0xFF for x in re.findall(rb"\\([0-3][0-7]{2})", m.group(0)))
                if _is_meaningful_decoded(dec):
                    if enqueue(dec, depth + 1, chain + ["OCT_ESCAPE"], True):
                        fanout += 1

            for m in _MIXED_ESC_RE.finditer(blob):
                if fanout >= MAX_DEOBF_FANOUT:
                    break
                tok_m = m.group(0)
                if b"\\x" in tok_m and re.search(rb"\\0?[0-3][0-7]{2}", tok_m):
                    dec_list = []
                    for hm, om in re.findall(rb"\\x([0-9a-fA-F]{2})|\\0?([0-3][0-7]{2})", tok_m):
                        dec_list.append(int(hm, 16) if hm else (int(om, 8) & 0xFF))
                    dec = bytes(dec_list)
                    if _is_meaningful_decoded(dec) or len(dec) >= 16:
                        if enqueue(dec, depth + 1, chain + ["MIXED_ESCAPE"], True):
                            fanout += 1

            # 3g. Reversed buffer detection (bounded <= 64 KiB to prevent slow reversal on huge scripts)
            if len(blob) <= 65536:
                low_b = blob.lower()
                if (
                    any(tok in low_b for tok in _REVERSED_HINT_TOKENS)
                    or (depth >= 1 and (b"rev" in low_b or b"[::-1]" in low_b))
                ):
                    rev = blob[::-1]
                    if enqueue(rev, depth + 1, chain + ["REVERSE"], False):
                        fanout += 1

    return {
        "max_depth_reached": max_depth_reached,
        "total_decoded_bytes": total_decoded_bytes,
        "total_nodes": total_nodes,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "gap_bits": gap_bits,
        "anomalies": sorted(anomalies),
        "crypt_hits": crypt_hits,
        "deobf_chains": deobf_chains[:32],
        "recovered_scripts": recovered_scripts,
        "recovered_elfs": recovered_elfs,
        "recovered_wasms": recovered_wasms,
        "recovered_pycs": recovered_pycs,
        "recovered_luacs": recovered_luacs,
    }


# =============================================================================
# TIER 4: Calibrated Correlation-Grouped Bayesian Evidence Fusion
# =============================================================================

def _sigmoid(x: float) -> float:
    if x >= 35.0:
        return 1.0
    if x <= -35.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-x))


def _clamp(v: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, v))


def fuse_evidence_bayesian(
    prov: Dict[str, Any],
    t1: Dict[str, Any],
    t2: Dict[str, Any],
    t3: Dict[str, Any],
    script_ir: Dict[str, Any],
    file_path: str,
    file_mode: int,
    gap_bits: int,
) -> Dict[str, Any]:
    """
    Correlation-grouped log-odds Bayesian fusion across 6 independent domains:
      PROVENANCE, STRUCTURAL, SYSCALL_GRAPH, OBFUSCATION_DECODE,
      SCRIPT_CAPABILITY, LANG_BYTECODE
    plus cross-domain synergies and deterministic hard-rule overrides.
    """
    p_class = prov.get("class", "UNPACKAGED")
    hard_rules: List[str] = []

    # --- Domain 1: PROVENANCE (Base-Rate Prior) ---
    if p_class == "VERIFIED_PKG":
        prior = -5.6
    elif p_class == "TAMPERED_PKG":
        prior = 4.0
        hard_rules.append("H1_TAMPERED_PACKAGE_CRITICAL")
    elif p_class == "GHOST_SYS_BIN":
        prior = 0.2
        hard_rules.append("H2_GHOST_SYSTEM_BINARY_HIGH")
    elif p_class == "UNVERIFIED_PKG_NO_MD5":
        prior = 0.8
    else:
        # Unpackaged: modest context adjustment for volatile execution paths
        if any(file_path.startswith(vp) for vp in ("/tmp/", "/dev/shm/", "/var/tmp/")):
            prior = -2.8
        else:
            prior = -4.2

    # --- Domain 2: STRUCTURAL (Tier 1 Info-Theory, ELF Invariants, Polyglots/Overlays) ---
    struct_cliques: Dict[str, float] = {}
    t1_anom = set(t1.get("anomalies", []))
    container = t1.get("container", "RAW")

    # Clique 2A: Packed / Encrypted Executable Code
    lz_delta = float(t1.get("lz_delta", 0.0))
    ent = t1.get("entropy", {})
    h_max = float(ent.get("h_win_max", 0.0))
    if container.startswith("ELF") and (
        "ELF_PACKER_UPX" in t1_anom
        or (lz_delta > 0.35 and h_max > 7.4 and ("ELF_NO_SHDRS" in t1_anom or "ELF_WX_SEGMENT" in t1_anom))
    ):
        struct_cliques["PACKED_EXEC"] = 2.0
    elif container.startswith("ELF") and lz_delta > 0.42 and h_max > 7.6 and t1.get("is_static"):
        struct_cliques["PACKED_EXEC"] = 1.4

    # Clique 2B: ELF W^X / Entry / No-Shdrs
    wx_score = 0.0
    if "ELF_WX_SEGMENT" in t1_anom:
        wx_score = max(wx_score, 2.2)
    if "ELF_ENTRY_ANOMALY" in t1_anom:
        wx_score = max(wx_score, 2.4)
    if "ELF_EXEC_STACK" in t1_anom:
        wx_score = max(wx_score, 1.4)
    if "ELF_NO_SHDRS" in t1_anom:
        wx_score = max(wx_score, 1.6)
    if wx_score > 0.0:
        struct_cliques["ELF_WX_ENTRY"] = wx_score

    # Clique 2C: Dynamic Linker Hijack / Interposition / ld.so.preload
    dyn_score = 0.0
    if "PERSISTENCE_LD_SO_PRELOAD" in t1_anom:
        dyn_score = max(dyn_score, 5.2)
    if "ELF_DT_AUDIT_HIJACK" in t1_anom:
        dyn_score = max(dyn_score, 5.0)
    if "ELF_INTERPOSITION_HOOK_LIB" in t1_anom:
        dyn_score = max(dyn_score, 4.8)
    if "ELF_SUSPICIOUS_RUNPATH" in t1_anom:
        dyn_score = max(dyn_score, 3.6)
    if "ELF_UNEXPECTED_INTERP" in t1_anom:
        dyn_score = max(dyn_score, 3.8)
    if "ELF_SUSPICIOUS_DT_NEEDED" in t1_anom:
        dyn_score = max(dyn_score, 3.4)
    if dyn_score > 0.0:
        struct_cliques["DYNAMIC_HIJACK"] = dyn_score

    # Clique 2D: Polyglots, Overlays, ZIP Shadowing & Smuggled Chunks
    poly_score = 0.0
    if t1_anom & {"POLYGLOT_PNG_ZIP", "POLYGLOT_PNG_ELF", "POLYGLOT_PNG_SCRIPT",
                  "POLYGLOT_JPEG_ZIP", "POLYGLOT_JPEG_ELF", "POLYGLOT_JPEG_SCRIPT",
                  "POLYGLOT_PDF_ZIP", "POLYGLOT_PDF_ELF", "POLYGLOT_ELF_ZIP",
                  "POLYGLOT_ELF_EMBEDDED_ELF", "PDF_PREPEND_POLYGLOT"}:
        poly_score = max(poly_score, 4.6)
    if t1_anom & {"ZIP_DUPLICATE_ENTRY_SHADOWING", "ZIP_INTER_ENTRY_GAP",
                  "ZIP_NONZERO_PREAMBLE", "ZIP_SUSPICIOUS_EOCD_COMMENT"}:
        poly_score = max(poly_score, 4.2)
    if t1_anom & {"PNG_TRAILING_OVERLAY", "JPEG_TRAILING_OVERLAY", "PDF_TRAILING_OVERLAY",
                  "ELF_TRAILING_OVERLAY", "ZIP_TRAILING_OVERLAY"}:
        poly_score = max(poly_score, 3.4)
    if t1_anom & {"PNG_SUSPICIOUS_ZTXT_PAYLOAD", "PNG_SUSPICIOUS_TEXT_PAYLOAD",
                  "PNG_PRIVATE_CHUNK_PAYLOAD", "JPEG_SUSPICIOUS_COMMENT"}:
        poly_score = max(poly_score, 3.2)
    if t1_anom & {"PDF_ACTIVE_JAVASCRIPT", "PDF_AUTO_LAUNCH_ACTION"}:
        poly_score = max(poly_score, 2.8)
    if "PDF_EMBEDDED_FILE" in t1_anom and (t3.get("recovered_scripts") or t3.get("recovered_elfs") or t3.get("crypt_hits")):
        poly_score = max(poly_score, 3.6)
    if poly_score > 0.0:
        struct_cliques["POLYGLOT_OVERLAY"] = poly_score

    # Benign structural credit for clean standard dynamic ELF with Build-ID & sections
    if (
        container.startswith("ELF")
        and not struct_cliques
        and t1.get("build_id")
        and t1.get("has_shdrs")
        and not t1.get("is_static")
    ):
        struct_cliques["CLEAN_ELF_CREDIT"] = -0.8

    llr_struct = _clamp(sum(struct_cliques.values()), -0.8, 5.5)

    # --- Domain 3: SYSCALL_GRAPH (Tier 2 Direct & 1-Hop Wrapper Capabilities) ---
    cap_cliques: Dict[str, float] = {}
    cap_g = t2.get("capability_graph", {})
    combos = set(cap_g.get("high_risk_combos", []))
    caps = set(cap_g.get("capabilities", []))

    # Also include capabilities from carved/decoded ELFs in Tier 3
    for relf in t3.get("recovered_elfs", []):
        combos.update(relf.get("high_risk_combos", []))
        caps.update(relf.get("capabilities", []))

    if "CAP_COMBO_FILELESS_EXEC" in combos or "CAP_COMBO_FILELESS_C2" in combos:
        cap_cliques["FILELESS_EXEC"] = 5.2
    elif "CAP_COMBO_NET_EXECVEAT" in combos:
        cap_cliques["FILELESS_EXEC"] = 4.6
    elif "CAP_MEMFD_FILELESS" in caps and t1.get("is_static") and t1.get("is_stripped"):
        cap_cliques["FILELESS_EXEC"] = 3.8

    if "CAP_COMBO_KERNEL_ROOTKIT" in combos:
        cap_cliques["KERNEL_ROOTKIT"] = 5.2
    if "CAP_COMBO_BPF_IMPLANT" in combos:
        cap_cliques["BPF_IMPLANT"] = 4.4
    if "CAP_COMBO_PROC_INJECT" in combos or "CAP_COMBO_PROC_INJECT_NET" in combos:
        cap_cliques["PROC_INJECT"] = 4.6
    if "CAP_COMBO_STATIC_REVERSE_SHELL" in combos:
        cap_cliques["STATIC_REVSHELL"] = 4.8
    if "CAP_OBFUSCATED_SYSCALL_FOLDED" in combos:
        cap_cliques["OBF_SYSCALL"] = 4.6
    if "CAP_OPAQUE_SYSCALL_DISPATCH" in combos:
        cap_cliques["OPAQUE_SYSCALL"] = 2.6
    if "CAP_CRYPTO_BULK_FS" in caps and (t1.get("is_static") or p_class != "VERIFIED_PKG"):
        cap_cliques["RANSOM_MOTIF"] = 3.6
    if "CAP_MEM_RWX" in caps and (t1.get("is_static") or "ELF_WX_SEGMENT" in t1_anom):
        cap_cliques["MEM_RWX"] = 1.8

    llr_syscall = _clamp(sum(cap_cliques.values()), -0.5, 6.0)

    # --- Domain 4: OBFUSCATION_DECODE (Tier 3A Cryptanalysis + Tier 3B Peeler) ---
    deobf_cliques: Dict[str, float] = {}
    crypt_hits = t3.get("crypt_hits", [])
    max_depth = int(t3.get("max_depth_reached", 0))

    if crypt_hits:
        top_c = crypt_hits[0]
        if top_c["magic"] in ("ELF", "SHEBANG", "SCRIPT", "WASM", "PE"):
            deobf_cliques["CRYPT_PAYLOAD"] = 5.2
        elif top_c["magic"] in ("ZIP", "GZIP", "PDF"):
            deobf_cliques["CRYPT_PAYLOAD"] = 4.2
        elif any(rs.get("predicates") for rs in t3.get("recovered_scripts", [])):
            deobf_cliques["CRYPT_PAYLOAD"] = 4.0
        else:
            deobf_cliques["CRYPT_PAYLOAD"] = 1.8

    if t3.get("recovered_elfs"):
        deobf_cliques["DECODED_ELF"] = 5.2
    if t3.get("recovered_wasms") or t3.get("recovered_pycs") or t3.get("recovered_luacs"):
        deobf_cliques["DECODED_BYTECODE"] = 3.8

    has_rec_pred = any(rs.get("predicates") for rs in t3.get("recovered_scripts", []))
    if max_depth >= 3 and (has_rec_pred or t3.get("recovered_elfs") or (crypt_hits and crypt_hits[0]["magic"] != "TEXT")):
        deobf_cliques["DEEP_CHAIN"] = 3.2
    elif max_depth >= 2 and has_rec_pred:
        deobf_cliques["DEEP_CHAIN"] = 2.2

    llr_deobf = _clamp(sum(deobf_cliques.values()), 0.0, 6.0)

    # --- Domain 5: SCRIPT_CAPABILITY (Tier 3C Multi-Language Script IR) ---
    script_cliques: Dict[str, float] = {}
    all_preds: Set[str] = set(script_ir.get("predicates", []))
    for rs in t3.get("recovered_scripts", []):
        all_preds.update(rs.get("predicates", []))

    if "SCRIPT_REVERSE_SHELL" in all_preds:
        script_cliques["REVSHELL"] = 5.2
    if "SCRIPT_MEMORY_LOADER" in all_preds:
        script_cliques["MEM_LOADER"] = 5.0
    if "SCRIPT_CRED_EXFIL" in all_preds:
        script_cliques["CRED_EXFIL"] = 4.8
    if "SCRIPT_REMOTE_TO_EXEC" in all_preds:
        script_cliques["REMOTE_EXEC"] = 4.4
    if "SCRIPT_OBFUSCATED_SINK" in all_preds:
        script_cliques["OBF_SINK"] = 4.4
    if "SCRIPT_MULTI_LAYER_OBF" in all_preds:
        script_cliques["MULTI_OBF"] = 4.2
    if "SCRIPT_PERSIST_INSTALL" in all_preds:
        script_cliques["PERSIST"] = 3.6

    llr_script = _clamp(sum(script_cliques.values()), -0.4, 6.0)

    # --- Domain 6: LANG_BYTECODE (WASM, .pyc, .luac, Go/Rust/Nim/Zig) ---
    bc_cliques: Dict[str, float] = {}
    bc_anoms = set(t2.get("bytecode_anomalies", []))
    for rw in t3.get("recovered_wasms", []):
        bc_anoms.update(rw.get("anomalies", []))
    for rp in t3.get("recovered_pycs", []):
        bc_anoms.update(rp.get("anomalies", []))
    for rl in t3.get("recovered_luacs", []):
        bc_anoms.update(rl.get("anomalies", []))

    if bc_anoms & {"WASM_SUSPICIOUS_HOST_IMPORTS", "WASM_WASI_EXFIL_COMBO"}:
        bc_cliques["WASM_CAP"] = 4.6
    if bc_anoms & {"PYC_OBFUSCATED_EXEC", "PYC_REMOTE_EXEC_OR_C2", "PYC_MEMORY_LOADER",
                   "PYC_CRED_EXFIL", "PYC_REVERSE_SHELL", "PYC_PERSISTENCE_DROPPER"}:
        bc_cliques["PYC_CAP"] = 4.8
    if bc_anoms & {"LUAC_FFI_SYSCALL_LOADER", "LUAC_SUSPICIOUS_EXEC_COMBO", "LUAC_CRED_OR_PERSIST"}:
        bc_cliques["LUAC_CAP"] = 4.8
    if "ELF_EM_BPF_OBJECT" in t1_anom and p_class != "VERIFIED_PKG":
        bc_cliques["EM_BPF"] = 3.8

    llr_bytecode = _clamp(sum(bc_cliques.values()), -0.4, 5.5)

    # --- Cross-Domain Synergy Terms ---
    synergies: List[Dict[str, Any]] = []
    syn_total = 0.0

    if "FILELESS_EXEC" in cap_cliques and ("CAP_NET_ACTIVE" in caps or t1.get("is_stripped")) and (p_class != "VERIFIED_PKG" or "ELF_NO_SHDRS" in t1_anom):
        synergies.append({"id": "SYN_FILELESS_C2", "delta": 2.4})
        syn_total += 2.4
    if p_class == "GHOST_SYS_BIN" and (llr_syscall > 1.0 or llr_struct > 1.0 or llr_script > 1.0):
        synergies.append({"id": "SYN_GHOST_CAPABILITY", "delta": 2.8})
        syn_total += 2.8
    if "POLYGLOT_OVERLAY" in struct_cliques and (llr_deobf > 1.0 or llr_script > 1.0 or llr_syscall > 1.0):
        synergies.append({"id": "SYN_POLYGLOT_PAYLOAD", "delta": 2.8})
        syn_total += 2.8
    if crypt_hits and (llr_script > 1.0 or llr_syscall > 1.0 or bool(t3.get("recovered_elfs"))):
        synergies.append({"id": "SYN_CRYPT_TO_CAPABILITY", "delta": 2.4})
        syn_total += 2.4
    if "PACKED_EXEC" in struct_cliques and ("ELF_WX_ENTRY" in struct_cliques or llr_syscall > 1.0):
        synergies.append({"id": "SYN_PACKED_EXEC", "delta": 2.0})
        syn_total += 2.0

    total_logit = prior + llr_struct + llr_syscall + llr_deobf + llr_script + llr_bytecode + syn_total
    posterior = _sigmoid(total_logit)

    # --- Five-State Verdict Mapping + Hard-Rule Overrides + Gap Gate ---
    if "H1_TAMPERED_PACKAGE_CRITICAL" in hard_rules or posterior >= 0.92:
        verdict = "CRITICAL_COMPROMISE"
    elif "H2_GHOST_SYSTEM_BINARY_HIGH" in hard_rules or posterior >= 0.65:
        verdict = "HIGH_RISK"
    elif gap_bits != 0:
        # Honest Coverage-Gap Gate: never certify CLEAN (or low-confidence SUSPICIOUS) when gaps exist
        verdict = "INCOMPLETE_GAP"
    elif posterior >= 0.25:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"

    if verdict == "CLEAN":
        exit_code = 0
    elif verdict == "INCOMPLETE_GAP":
        exit_code = 2
    else:
        exit_code = 1

    return {
        "verdict": verdict,
        "exit_code": exit_code,
        "posterior_p": round(posterior, 6),
        "logit_breakdown": {
            "PROVENANCE": round(prior, 3),
            "STRUCTURAL": round(llr_struct, 3),
            "SYSCALL_GRAPH": round(llr_syscall, 3),
            "OBFUSCATION_DECODE": round(llr_deobf, 3),
            "SCRIPT_CAPABILITY": round(llr_script, 3),
            "LANG_BYTECODE": round(llr_bytecode, 3),
            "synergies": synergies,
            "hard_rules": hard_rules,
            "total_logit": round(total_logit, 3),
        },
        "domain_cliques": {
            "STRUCTURAL": struct_cliques,
            "SYSCALL_GRAPH": cap_cliques,
            "OBFUSCATION_DECODE": deobf_cliques,
            "SCRIPT_CAPABILITY": script_cliques,
            "LANG_BYTECODE": bc_cliques,
        },
    }


# =============================================================================
# Main Orchestrator (`scan_file`)
# =============================================================================

_EXPECTED_HIGH_ENT_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp3", ".mp4", ".ogg", ".flac",
    ".zip", ".jar", ".whl", ".apk", ".docx", ".xlsx", ".epub", ".gz", ".tgz",
    ".xz", ".zst", ".bz2", ".7z", ".rar", ".pdf", ".woff2", ".ttf",
}


def _detect_container(data: bytes, path: str) -> str:
    if data.startswith(b"\x7fELF"):
        if len(data) >= 5 and data[4] == 2:
            return "ELF64"
        if len(data) >= 5 and data[4] == 1:
            return "ELF32"
        return "ELF_MALFORMED"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if data.find(b"%PDF-", 0, min(len(data), 1024)) != -1:
        return "PDF"
    if data.startswith(b"PK\x03\x04") or _has_valid_zip_tail(data):
        return "ZIP"
    if data.startswith(b"\x00asm\x01\x00\x00\x00"):
        return "WASM"
    if _is_pyc_header(data)[0]:
        return "PYC"
    if data.startswith(b"\x1bLua"):
        return "LUAC"
    if data.startswith(b"\x1f\x8b\x08"):
        return "GZIP"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "XZ"
    if data.startswith(b"\x28\xb5\x2f\xfd"):
        return "ZSTD"
    if data.startswith(b"BZh"):
        return "BZIP2"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if data.startswith(b"MZ") and len(data) >= 64:
        return "PE"
    if data.startswith(b"#!"):
        return "SCRIPT"
    ext = os.path.splitext(path)[1].lower()
    if ext in (".py", ".sh", ".bash", ".pl", ".lua", ".js", ".awk"):
        return "SCRIPT"
    return "RAW"


def scan_file(path: str, rootfs_oracle: Optional[RootfsProvenanceOracle] = None) -> Dict[str, Any]:
    """
    Execute the complete 5-tier HearthProbe investigation on a single file.
    Returns a strict RFC 8259 JSON-serializable evidence dictionary.
    """
    t_start = time.monotonic()
    core = get_native_core()
    safe_path, path_raw_hex, path_anoms = sanitize_path(path)
    gap_bits = 0

    try:
        st = os.lstat(path)
    except OSError as exc:
        err_msg = (
            f"[Errno {exc.errno}] {exc.strerror or 'OS error'}: {sanitize_path(exc.filename)[0]}"
            if exc.filename is not None
            else sanitize_path(str(exc))[0]
        )
        return {
            "schema": SCHEMA_VERSION,
            "calibration_id": CALIBRATION_ID,
            "path": safe_path,
            "path_raw_hex": path_raw_hex,
            "verdict": "INCOMPLETE_GAP",
            "exit_code": 2,
            "posterior_p": 0.0,
            "coverage_gaps": ["GAP_IO_ERROR"],
            "error": err_msg,
        }

    if not stat.S_ISREG(st.st_mode):
        return {
            "schema": SCHEMA_VERSION,
            "calibration_id": CALIBRATION_ID,
            "path": safe_path,
            "path_raw_hex": path_raw_hex,
            "size_bytes": 0,
            "verdict": "CLEAN",
            "exit_code": 0,
            "posterior_p": 0.0,
            "note": "non_regular_file_skipped",
            "coverage_gaps": [],
        }

    file_size = st.st_size
    file_mode = st.st_mode

    # Streaming hash + bounded buffer read (never OOM on huge files)
    h_sha256 = hashlib.sha256()
    h_md5 = hashlib.md5()
    chunks: List[bytes] = []
    read_total = 0
    try:
        with open(path, "rb") as f:
            while True:
                blk = f.read(1048576)
                if not blk:
                    break
                h_sha256.update(blk)
                h_md5.update(blk)
                if read_total < MAX_FILE_FULL_READ:
                    keep = min(len(blk), MAX_FILE_FULL_READ - read_total)
                    chunks.append(blk[:keep])
                    read_total += keep
    except OSError as exc:
        err_msg = (
            f"[Errno {exc.errno}] {exc.strerror or 'OS error'}: {sanitize_path(exc.filename)[0]}"
            if exc.filename is not None
            else sanitize_path(str(exc))[0]
        )
        return {
            "schema": SCHEMA_VERSION,
            "calibration_id": CALIBRATION_ID,
            "path": safe_path,
            "path_raw_hex": path_raw_hex,
            "size_bytes": file_size,
            "verdict": "INCOMPLETE_GAP",
            "exit_code": 2,
            "posterior_p": 0.0,
            "coverage_gaps": ["GAP_IO_ERROR"],
            "error": err_msg,
        }

    data = b"".join(chunks)
    if file_size > MAX_FILE_FULL_READ:
        gap_bits |= GAP_OVERSIZE_SAMPLED

    sha256_hex = h_sha256.hexdigest()
    md5_hex = h_md5.hexdigest()

    # Detect container early
    container = _detect_container(data, safe_path)

    # --- Tier 1: Info-Theory + Container & ELF Audit ---
    ent_sample = data[:MAX_T1_ENTROPY_BYTES]
    entropy = core.analyze_entropy(ent_sample)

    # Container-conditioned zlib compression ratio delta
    lz_sample = data[:131072]
    lz_ratio = (len(zlib.compress(lz_sample, 1)) / len(lz_sample)) if lz_sample else 0.0
    ext = os.path.splitext(safe_path)[1].lower()
    if container in ("PNG", "JPEG", "ZIP", "GZIP", "XZ", "ZSTD", "BZIP2", "PDF") or ext in _EXPECTED_HIGH_ENT_EXTS:
        expected_lz = 0.99
    elif container.startswith("ELF"):
        expected_lz = 0.50
    elif container == "SCRIPT":
        expected_lz = 0.38
    else:
        expected_lz = 0.65
    lz_delta = round(lz_ratio - expected_lz, 4)

    t1_anomalies: List[str] = list(path_anoms)
    carved_blobs: List[Tuple[str, bytes, bool]] = []
    elf_info: Optional[Dict[str, Any]] = None
    fdo_note: Optional[Dict[str, str]] = None

    # Detect /etc/ld.so.preload persistence file (even without --rootfs)
    norm_slash_path = safe_path.replace("\\", "/")
    if (
        norm_slash_path.endswith("/etc/ld.so.preload")
        or os.path.basename(norm_slash_path) == "ld.so.preload"
    ) and len(data) > 0:
        try:
            preload_lines = [
                ln.strip()
                for ln in data[:65536].decode("utf-8", errors="replace").splitlines()
                if ln.strip() and not ln.strip().startswith("#")
            ]
            if any((".so" in ln or ln.startswith("/")) for ln in preload_lines):
                t1_anomalies.append("PERSISTENCE_LD_SO_PRELOAD")
        except Exception:
            pass

    if container.startswith("ELF"):
        elf_info = parse_elf(data, file_size)
        t1_anomalies.extend(elf_info["anomalies"])
        gap_bits |= elf_info["gap_bits"]
        fdo_note = elf_info.get("fdo_package_note")
        for tag, blob in elf_info["carved_blobs"]:
            carved_blobs.append((tag, blob, True))
        # Re-compute code-specific LZ ratio on PF_X if available
        if elf_info["pf_x_segments"]:
            code_sample = elf_info["pf_x_segments"][0][1][:131072]
            if len(code_sample) >= 256:
                lz_ratio = len(zlib.compress(code_sample, 1)) / len(code_sample)
                lz_delta = round(lz_ratio - 0.50, 4)
    elif container == "PNG":
        p_info = parse_png(data)
        t1_anomalies.extend(p_info["anomalies"])
        gap_bits |= p_info["gap_bits"]
        for tag, blob in p_info["carved_blobs"]:
            carved_blobs.append((tag, blob, True))
    elif container == "JPEG":
        j_info = parse_jpeg(data)
        t1_anomalies.extend(j_info["anomalies"])
        gap_bits |= j_info["gap_bits"]
        for tag, blob in j_info["carved_blobs"]:
            carved_blobs.append((tag, blob, True))
    elif container == "PDF":
        pdf_info = parse_pdf(data)
        t1_anomalies.extend(pdf_info["anomalies"])
        gap_bits |= pdf_info["gap_bits"]
        for tag, blob in pdf_info["carved_blobs"]:
            carved_blobs.append((tag, blob, True))
    elif container == "ZIP":
        z_info = parse_zip(data, depth=0)
        t1_anomalies.extend(z_info["anomalies"])
        gap_bits |= z_info["gap_bits"]
        for tag, blob in z_info["carved_blobs"]:
            carved_blobs.append((tag, blob, True))
        for fname, mblob in z_info["member_blobs"][:32]:
            # Feed interesting ZIP members (scripts, ELFs, WASM, pyc, or opaque payloads) into Tier 3
            if (
                mblob.startswith((b"\x7fELF", b"#!", b"\x00asm", b"\x1bLua", b"\x1f\x8b\x08", b"\xfd7zXZ\x00", b"\x28\xb5\x2f\xfd"))
                or _is_pyc_header(mblob)[0]
                or os.path.splitext(fname)[1].lower() in (".sh", ".py", ".pl", ".lua", ".js", ".awk", ".wasm", ".pyc", ".luac", ".bin", ".so")
            ):
                carved_blobs.append((f"ZIP_MEMBER:{fname}", mblob, True))

    # --- Tier 0: Package Provenance Classification ---
    if rootfs_oracle is not None:
        prov = rootfs_oracle.classify(path, md5_hex, file_mode, data[:16], fdo_note=fdo_note)
    else:
        prov = {
            "class": "UNPACKAGED",
            "rel_path": None,
            "package_owner": None,
            "md5_match": None,
            "is_critical_target": False,
            "anomalies": [],
        }

    t1_summary: Dict[str, Any] = {
        "container": container,
        "entropy": entropy,
        "lz_ratio": round(lz_ratio, 4),
        "lz_delta": lz_delta,
        "anomalies": sorted(set(t1_anomalies)),
        "build_id": elf_info["build_id"] if elf_info else None,
        "fdo_package_note": fdo_note,
        "has_shdrs": elf_info["has_shdrs"] if elf_info else False,
        "is_static": elf_info["is_static"] if elf_info else False,
        "is_stripped": elf_info["is_stripped"] if elf_info else False,
        "interp": elf_info["interp"] if elf_info else None,
        "dt_needed_count": len(elf_info["dt_needed"]) if elf_info else 0,
        "dt_runpath": elf_info["dt_runpath"] if elf_info else [],
    }

    # --- Tier 2: Syscall Capability Graph & Multi-Language Runtime/Bytecode Fingerprinting ---
    t2_summary: Dict[str, Any] = {
        "runtime": None,
        "syscalls": None,
        "capability_graph": {"capabilities": [], "high_risk_combos": [], "resolved_syscall_names": []},
        "bytecode_anomalies": [],
        "bytecode_details": None,
    }

    if elf_info and elf_info["valid"]:
        t2_summary["runtime"] = fingerprint_elf_runtime(data, elf_info.get("sec_names", []))
        # Run native C11 x86-64 syscall & backward abstract dataflow engine on PF_X segments
        if elf_info["e_machine"] == 62 and elf_info["pf_x_segments"]:
            # Fast path: skip heavy PF_X scan ONLY on VERIFIED_PKG non-critical dynamic binaries with zero T1 anomalies
            skip_t2 = (
                prov["class"] == "VERIFIED_PKG"
                and not prov.get("is_critical_target")
                and not t1_summary["anomalies"]
                and not elf_info["is_static"]
            )
            if not skip_t2:
                # Concatenate or scan primary PF_X segment(s)
                va0, code0 = elf_info["pf_x_segments"][0]
                sc_sum = core.extract_x86_64_syscalls(code0, va0)
                t2_summary["syscalls"] = sc_sum
                t2_summary["capability_graph"] = build_capability_graph(
                    sc_sum, elf_info["dynsym_imports"], data,
                    elf_info["is_static"], elf_info["is_stripped"]
                )
            else:
                t2_summary["capability_graph"] = build_capability_graph(
                    None, elf_info["dynsym_imports"], data,
                    elf_info["is_static"], elf_info["is_stripped"]
                )
        else:
            t2_summary["capability_graph"] = build_capability_graph(
                None, elf_info["dynsym_imports"], data,
                elf_info["is_static"], elf_info["is_stripped"]
            )
    elif container == "WASM":
        w_info = parse_wasm(data)
        t2_summary["runtime"] = {"lang": "wasm", "markers": ["wasm_v1"]}
        t2_summary["bytecode_anomalies"] = w_info["anomalies"]
        t2_summary["bytecode_details"] = {
            "imports": w_info["imports"][:64],
            "suspicious_imports": w_info["suspicious_imports"],
            "exports": w_info["exports"][:32],
            "data_segment_count": len(w_info["data_segments"]),
        }
        gap_bits |= w_info["gap_bits"]
        for idx, dseg in enumerate(w_info["data_segments"][:16]):
            carved_blobs.append((f"WASM_DATA_{idx}", dseg, True))
    elif container == "PYC":
        pyc_info = parse_pyc_safe(data)
        t2_summary["runtime"] = {"lang": "python_bytecode", "markers": ["pyc_marshal_safe"]}
        t2_summary["bytecode_anomalies"] = pyc_info["anomalies"]
        t2_summary["bytecode_details"] = {
            "string_count": len(pyc_info["strings"]),
            "bytes_blob_count": len(pyc_info["bytes_blobs"]),
        }
        gap_bits |= pyc_info["gap_bits"]
        for idx, bblob in enumerate(pyc_info["bytes_blobs"][:8]):
            carved_blobs.append((f"PYC_BYTES_{idx}", bblob, True))
        # Also inspect suspicious string constants for encoded payloads
        joined_pyc = "\n".join(pyc_info["strings"][:256]).encode("utf-8", errors="replace")
        if len(joined_pyc) >= 24:
            carved_blobs.append(("PYC_STRINGS", joined_pyc, False))
    elif container == "LUAC":
        lu_info = parse_luac_safe(data)
        t2_summary["runtime"] = {"lang": "lua_bytecode", "markers": [lu_info["version"]]}
        t2_summary["bytecode_anomalies"] = lu_info["anomalies"]
        t2_summary["bytecode_details"] = {"string_count": len(lu_info["strings"])}
        gap_bits |= lu_info["gap_bits"]

    # --- Tier 3: Bounded Universal De-Obfuscation Peeler & Script Capability IR ---
    script_ir: Dict[str, Any] = {
        "language": None, "capabilities": [], "predicates": [], "obfuscation_markers": [], "gap_bits": 0
    }
    deobf_inputs: List[Tuple[str, bytes, bool]] = list(carved_blobs)

    is_text_like = (entropy["printable_ratio"] >= 0.85 and container in ("SCRIPT", "RAW"))
    if is_text_like:
        txt = data[:512 * 1024].decode("utf-8", errors="replace")
        script_ir = analyze_script_ir(txt, safe_path, deobf_depth=0)
        gap_bits |= script_ir["gap_bits"]
        for etag, eblob in script_ir.pop("extracted_blobs", []):
            deobf_inputs.append((etag, eblob[:MAX_DEOBF_BYTES], False))
        # Run Tier 3 peeler on scripts/text when encoding/obfuscation markers appear or non-verified
        if (
            prov["class"] != "VERIFIED_PKG"
            or script_ir["predicates"]
            or script_ir["obfuscation_markers"]
        ):
            # Allow Tier 3A cryptanalysis on printable RAW blobs with no recognized script language
            # (catches 1B/4B XOR keys with low bytes that map ASCII into printable ASCII!)
            allow_crypt_text = (
                container == "RAW"
                and script_ir["language"] is None
                and prov["class"] != "VERIFIED_PKG"
            )
            deobf_inputs.append(("ROOT", data[:MAX_DEOBF_BYTES], allow_crypt_text))
    elif container in ("GZIP", "XZ", "ZSTD", "BZIP2"):
        # Always test bounded decompression on compressed streams (catches bombs & hidden payloads)
        deobf_inputs.append(("ROOT", data[:MAX_DEOBF_BYTES], False))
    elif container == "RAW" and len(data) >= 16:
        # Raw opaque/binary file: run Tier 3A C11 cryptanalysis + Tier 3B peeler + raw shellcode check!
        deobf_inputs.append(("ROOT", data[:MAX_DEOBF_BYTES], True))
        if len(data) <= 65536 and (b"\x0f\x05" in data or b"\xcd\x80" in data):
            sc_raw = core.extract_x86_64_syscalls(data, 0)
            if sc_raw["entries"]:
                cap_raw = build_capability_graph(sc_raw, [], data, True, True)
                if cap_raw["high_risk_combos"] or (sc_raw["resolved_direct_sites"] + sc_raw["resolved_folded_sites"] >= 2):
                    t2_summary["syscalls"] = sc_raw
                    t2_summary["capability_graph"] = cap_raw
                    t2_summary["runtime"] = {"lang": "raw_x86_64_shellcode", "markers": ["direct_syscall"]}

    if deobf_inputs:
        t3_summary = run_deobf_peeler(deobf_inputs, safe_path)
        gap_bits |= t3_summary["gap_bits"]
    else:
        t3_summary = {
            "max_depth_reached": 0, "total_decoded_bytes": 0, "total_nodes": 0,
            "elapsed_ms": 0.0, "gap_bits": 0, "anomalies": [], "crypt_hits": [],
            "deobf_chains": [], "recovered_scripts": [], "recovered_elfs": [],
            "recovered_wasms": [], "recovered_pycs": [], "recovered_luacs": [],
        }

    # --- Tier 4: Calibrated Correlation-Grouped Bayesian Fusion ---
    fusion = fuse_evidence_bayesian(
        prov=prov,
        t1=t1_summary,
        t2=t2_summary,
        t3=t3_summary,
        script_ir=script_ir,
        file_path=safe_path,
        file_mode=file_mode,
        gap_bits=gap_bits,
    )

    coverage_gaps = [name for bit, name in GAP_NAMES.items() if gap_bits & bit]

    result: Dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "calibration_id": CALIBRATION_ID,
        "path": safe_path,
        "sha256": sha256_hex,
        "md5": md5_hex,
        "size_bytes": file_size,
        "verdict": fusion["verdict"],
        "exit_code": fusion["exit_code"],
        "posterior_p": fusion["posterior_p"],
        "elapsed_ms": round((time.monotonic() - t_start) * 1000.0, 2),
        "logit_breakdown": fusion["logit_breakdown"],
        "tier0_provenance": prov,
        "tier1_structural": t1_summary,
        "tier2_capabilities": t2_summary,
        "tier3_deobf": {
            "max_depth_reached": t3_summary["max_depth_reached"],
            "total_decoded_bytes": t3_summary["total_decoded_bytes"],
            "anomalies": t3_summary["anomalies"],
            "crypt_hits": t3_summary["crypt_hits"],
            "deobf_chains": t3_summary["deobf_chains"],
            "recovered_scripts": t3_summary["recovered_scripts"],
            "recovered_elfs": t3_summary["recovered_elfs"],
            "script_ir": script_ir,
        },
        "coverage_gaps": coverage_gaps,
    }
    if path_raw_hex is not None:
        result["path_raw_hex"] = path_raw_hex
    return result


# =============================================================================
# CLI Entrypoint
# =============================================================================

MAX_WALK_DIR_DEPTH = 128
MAX_WALK_PATH_BYTES = 4095


def _walk_targets_bounded(target: str) -> Tuple[List[str], Dict[str, Any]]:
    """
    Iterative, O(1)-recursion, cycle-proof directory walker with:
      - Hard depth bound (MAX_WALK_DIR_DEPTH = 128)
      - Hard path-length bound (MAX_WALK_PATH_BYTES = 4095)
      - Inode deduplication by (st_dev, st_ino) for regular-file hardlinks (D6-09)
      - Never follows symlinks (immune to mutual symlink cycles)
    """
    meta: Dict[str, Any] = {
        "hardlinks_deduped": 0,
        "symlinks_skipped": 0,
        "coverage_gaps": [],
        "exists": False,
    }
    try:
        root_st = os.lstat(target)
    except OSError:
        return [], meta

    meta["exists"] = True
    if not stat.S_ISDIR(root_st.st_mode):
        return [target], meta

    files: List[str] = []
    seen_dirs: Set[Tuple[int, int]] = {(root_st.st_dev, root_st.st_ino)}
    seen_file_inodes: Set[Tuple[int, int]] = set()
    gaps: Set[str] = set()

    # Iterative DFS/BFS queue of (dir_path, depth)
    queue: deque[Tuple[str, int]] = deque([(target, 0)])
    while queue:
        cur_dir, depth = queue.popleft()
        if depth > MAX_WALK_DIR_DEPTH:
            gaps.add("RESILIENCE_DIR_DEPTH_EXCEEDED")
            continue
        if len(os.fsencode(cur_dir)) > MAX_WALK_PATH_BYTES:
            gaps.add("RESILIENCE_PATH_LENGTH_EXCEEDED")
            continue

        try:
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: os.fsencode(e.name))
        except OSError as exc:
            if getattr(exc, "errno", None) == 36:  # ENAMETOOLONG
                gaps.add("RESILIENCE_PATH_LENGTH_EXCEEDED")
            else:
                gaps.add("GAP_IO_ERROR")
            continue

        for ent in entries:
            full = os.path.join(cur_dir, ent.name)
            if len(os.fsencode(full)) > MAX_WALK_PATH_BYTES:
                gaps.add("RESILIENCE_PATH_LENGTH_EXCEEDED")
                continue
            try:
                est = ent.stat(follow_symlinks=False)
            except OSError as exc:
                if getattr(exc, "errno", None) == 36:
                    gaps.add("RESILIENCE_PATH_LENGTH_EXCEEDED")
                continue

            if stat.S_ISLNK(est.st_mode):
                meta["symlinks_skipped"] += 1
                continue
            if stat.S_ISDIR(est.st_mode):
                dkey = (est.st_dev, est.st_ino)
                if dkey in seen_dirs:
                    gaps.add("RESILIENCE_DIR_CYCLE")
                    continue
                if depth + 1 > MAX_WALK_DIR_DEPTH:
                    gaps.add("RESILIENCE_DIR_DEPTH_EXCEEDED")
                    continue
                seen_dirs.add(dkey)
                queue.append((full, depth + 1))
            elif stat.S_ISREG(est.st_mode):
                fkey = (est.st_dev, est.st_ino)
                if fkey in seen_file_inodes:
                    meta["hardlinks_deduped"] += 1
                    continue
                seen_file_inodes.add(fkey)
                files.append(full)

    meta["coverage_gaps"] = sorted(gaps)
    return files, meta


def _iter_targets(target: str) -> List[str]:
    files, _ = _walk_targets_bounded(target)
    return files


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hearthprobe",
        description="HearthProbe — 5-Tier Offline Deep File Investigation Engine (HearthAV Research Branch 2)",
    )
    parser.add_argument("path", help="Target file or directory to investigate")
    parser.add_argument("--rootfs", default=None, help="Offline target rootfs directory for Tier 0 dpkg provenance")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit strict RFC 8259 JSON output")
    args = parser.parse_args(argv)

    safe_arg_path, _, _ = sanitize_path(args.path)
    oracle = RootfsProvenanceOracle(args.rootfs) if args.rootfs else None
    targets, walk_meta = _walk_targets_bounded(args.path)
    walk_gaps = walk_meta.get("coverage_gaps", [])

    if not targets:
        if walk_meta.get("exists") and walk_gaps:
            gap_payload: Dict[str, Any] = {
                "schema": SCHEMA_VERSION,
                "calibration_id": CALIBRATION_ID,
                "path": safe_arg_path,
                "verdict": "INCOMPLETE_GAP",
                "exit_code": 2,
                "count": 0,
                "hardlinks_deduped": int(walk_meta.get("hardlinks_deduped", 0)),
                "coverage_gaps": walk_gaps,
                "results": [],
            }
            if args.as_json:
                print(strict_json_dumps(gap_payload, indent=2))
            else:
                print(f"[INCOMPLETE_GAP     ] p=0.0000 (  0.00 ms) {safe_arg_path} gaps=[{','.join(walk_gaps)}]")
            return 2
        err = {"error": "target_not_found_or_empty", "path": safe_arg_path}
        print(strict_json_dumps(err) if args.as_json else f"[ERROR] Target not found: {safe_arg_path}", file=sys.stderr)
        return 2

    results = [scan_file(t, rootfs_oracle=oracle) for t in targets]
    worst_rc = 2 if walk_gaps else 0
    for r in results:
        rc = int(r.get("exit_code", 0))
        if rc == 1:
            worst_rc = 1
        elif rc == 2 and worst_rc == 0:
            worst_rc = 2

    if args.as_json:
        if len(results) == 1 and not walk_gaps and walk_meta.get("hardlinks_deduped", 0) == 0:
            payload: Any = results[0]
        else:
            payload = {
                "results": results,
                "count": len(results),
                "hardlinks_deduped": int(walk_meta.get("hardlinks_deduped", 0)),
                "coverage_gaps": walk_gaps,
                "verdict": "INCOMPLETE_GAP" if (worst_rc == 2 and all(r.get("verdict") == "CLEAN" for r in results)) else (
                    "FINDINGS" if worst_rc == 1 else "CLEAN"
                ),
                "exit_code": worst_rc,
            }
        print(strict_json_dumps(payload, indent=2))
    else:
        for r in results:
            verdict = r["verdict"]
            p = r.get("posterior_p", 0.0)
            ms = r.get("elapsed_ms", 0.0)
            gaps = ",".join(r.get("coverage_gaps", []))
            extra = f" gaps=[{gaps}]" if gaps else ""
            print(f"[{verdict:19s}] p={p:.4f} ({ms:6.2f} ms) {r['path']}{extra}")
    return worst_rc


if __name__ == "__main__":
    sys.exit(main())
