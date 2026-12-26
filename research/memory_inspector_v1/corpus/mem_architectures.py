#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Candidate live process memory inspection architectures for controlled Session 5 ablation.

Implements M0..M4b under an identical inspection contract returning structured,
redacted InspectionReport objects plus exact hardware energy counters:
  - M0_PROD_BASELINE:   Unmodified HearthAV behavior.py process/mapping rules (no RAM read).
  - M1_BRUTE_FULL_VMA:  Periodic full-VMA process_vm_readv + HearthProbe (Law 2 energy falsification).
  - M2_RWX_MEMFD_ONLY:  Industry-standard RWX + memfd + deleted VMA filter (stealth/FPR ablation).
  - M3_HEARTHMEM_3TIER: Novel 3-Tier Dual-Plane Differential Memory Inspector:
      * Tier 0: Zero-fault/VMA-epoch quiescent skipping + cached /proc/<pid>/exe & non-sys .so
                HearthProbe scanning + smaps Anonymous>0 / pagemap bit-61 file=0 CoW-scar oracle
                (immune to tmpfs Private_Dirty) + temporal RX<->RW sleep-flip state machine.
      * Tier 1: Zero-SIGSTOP resident-only (pagemap bit-63) batched process_vm_readv scatter-gather.
      * Tier 2: Disk-vs-memory .text byte diff + GOT/PLT pointer provenance audit + JIT-vs-shellcode
                structural discriminator + privacy-safe HearthProbe Stage 1-3 & AI-APT ACG bridge.
  - M4a_BLANKET_SOFTDIRTY: M3 with unconditional clear_refs(4) soft-dirty reset on every process.
  - M4b_SELECTIVE_SOFTDIRTY: M3 with selective clear_refs(4) ONLY on watched/suspicious processes.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
import ctypes
import errno
import hashlib
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
for _sub in ("scanning", "monitoring", "audit_policy", "immune", "hearthshell", "offline_rescue", "unified_core", "desktop_ui", "setup"):
    _p = str(REPO_ROOT / "HearthAV" / "src" / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import behavior  # noqa: E402
from hearthprobe_binary import analyze_binary_and_bytecode  # noqa: E402
from hearthprobe_binary_cpu import (  # noqa: E402
    _detect_rc4_ksa_sbox,
    _entropy_and_chi2,
    _recover_xor_rodata,
    slice_x64_syscalls,
)
from hearthprobe_binary_defs import _X64_SYSCALL_NAMES  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from energy_model import EnergyCounters  # noqa: E402

PAGE_SIZE = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
MAP_LIMIT = 512 * 1024
SMAPS_LIMIT = 4 * 1024 * 1024
EXE_SCAN_LIMIT = 4 * 1024 * 1024
MAX_VMA_COUNT = 2048
MAX_BATCH_PAGES = 16  # 64 KiB single-syscall scatter-gather cap per VMA
MAX_PROC_READ_BYTES = 256 * 1024  # 256 KiB hard RAM read cap per process tick

_SYS_LIB_PREFIXES = (
    "/usr/lib/",
    "/usr/lib64/",
    "/lib/",
    "/lib64/",
    "/usr/bin/",
    "/bin/",
    "/sbin/",
    "/usr/sbin/",
)
_BENIGN_TMP_PREFIXES = (
    "/tmp/.mount_",
    "/tmp/go-build",
    "/tmp/pip-build-env-",
    "/tmp/pytest-of-",
)
_INTERPRETERS = frozenset({
    "python", "python3", "bash", "sh", "dash", "zsh", "node", "nodejs", "perl", "ruby", "php", "pwsh", "lua",
})

# High-risk Linux x86-64 raw syscalls never emitted by legitimate JIT/libffi trampolines
_OFFENSIVE_SYSCALL_NAMES = frozenset({
    "execve", "execveat", "memfd_create", "socket", "connect", "accept",
    "bind", "listen", "ptrace", "process_vm_writev", "process_vm_readv",
    "fork", "vfork", "clone", "clone3", "init_module", "finit_module", "bpf",
})

# Multi-pillar AI-APT / fileless agent capability markers (privacy-safe: NEVER returned raw!)
_STAGE_EXEC_MARKERS = (
    b"base64.b64decode", b"b64decode(", b"exec(", b"eval(", b"| sh", b"| bash",
    b"memfd_create", b"/dev/tcp/", b"urllib.request", b"curl -s", b"wget -q",
)
_AGENT_CRED_MARKERS = (
    b"mcp_tool_hijack", b"system_override", b".claude/settings.json", b".cursor/mcp.json",
    b"~/.ssh/id_rsa", b"/.ssh/id_rsa", b".aws/credentials", b"/etc/shadow",
)
_EXFIL_NET_MARKERS = (
    b"http://", b"https://", b"/dev/tcp/", b"exfiltrate", b"socket.connect",
)
_RAW_C2_OR_CRED_MARKERS = (
    b"/etc/shadow", b"ld_preload", b"authorized_keys", b".ssh/id_rsa",
    b"beacon.", b"agent-c2.", b"c2.",
)

# ELF dynamic tags
DT_NULL = 0
DT_PLTRELSZ = 2
DT_PLTGOT = 3
DT_TEXTREL = 22
DT_FLAGS = 30
DF_TEXTREL = 0x00000004
PT_LOAD = 1
PT_DYNAMIC = 2


class _IOVec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


_LIBC = ctypes.CDLL(None, use_errno=True)
_LIBC.process_vm_readv.argtypes = [
    ctypes.c_int,
    ctypes.POINTER(_IOVec),
    ctypes.c_ulong,
    ctypes.POINTER(_IOVec),
    ctypes.c_ulong,
    ctypes.c_ulong,
]
_LIBC.process_vm_readv.restype = ctypes.c_ssize_t


@dataclass
class VmaEntry:
    start: int
    end: int
    perms: str
    pgoff: int
    dev: str
    inode: int
    path: str
    rss_kb: int = 0
    private_dirty_kb: int = 0
    anonymous_kb: int = 0
    swap_kb: int = 0
    vm_flags: str = ""

    @property
    def is_exec(self) -> bool:
        return "x" in self.perms

    @property
    def is_write(self) -> bool:
        return "w" in self.perms

    @property
    def is_read(self) -> bool:
        return "r" in self.perms

    @property
    def is_special(self) -> bool:
        return self.path.startswith("[") and self.path.endswith("]")

    @property
    def is_file_backed(self) -> bool:
        return self.inode != 0 and not self.is_special and not self.path.startswith("/memfd:")

    @property
    def is_anonymous(self) -> bool:
        return self.inode == 0 and not self.is_special


@dataclass
class MemFinding:
    rule_id: str
    mitre: str
    severity: str
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class InspectionReport:
    pid: int
    exe: str
    mem_read_mode: str  # "tier1_vm_readv" | "tier0_unprivileged" | "skipped_quiescent" | "gone"
    findings: list[MemFinding] = field(default_factory=list)
    skipped_quiescent: bool = False
    dram_bytes_read: int = 0
    syscalls: int = 0
    swap_in_violations: int = 0
    cow_pages_localized: list[int] = field(default_factory=list)
    text_diff_bytes: int = 0
    got_hijacked_slots: int = 0

    @property
    def flagged(self) -> bool:
        return len(self.findings) > 0


# ---------------------------------------------------------------------------
# Low-level Safe Kernel / Procfs Primitives (Zero SIGSTOP, Zero Swap-In)
# ---------------------------------------------------------------------------

def parse_maps_bytes(data: bytes) -> list[VmaEntry]:
    """Bounded, crash-safe parser for /proc/<pid>/maps."""
    vmas: list[VmaEntry] = []
    for raw_line in data.splitlines():
        if len(vmas) >= MAX_VMA_COUNT:
            break
        parts = raw_line.split(None, 5)
        if len(parts) < 5:
            continue
        rng = parts[0].split(b"-", 1)
        if len(rng) != 2:
            continue
        try:
            start = int(rng[0], 16)
            end = int(rng[1], 16)
            pgoff = int(parts[2], 16)
            inode = int(parts[4])
        except ValueError:
            continue
        if end <= start:
            continue
        perms = parts[1].decode("ascii", errors="ignore")[:8]
        dev = parts[3].decode("ascii", errors="ignore")[:16]
        path = os.fsdecode(parts[5].strip()) if len(parts) == 6 else ""
        vmas.append(VmaEntry(start, end, perms, pgoff, dev, inode, path))
    return vmas


def parse_smaps_bytes(data: bytes) -> list[VmaEntry]:
    """Bounded, crash-safe parser for /proc/<pid>/smaps."""
    vmas: list[VmaEntry] = []
    cur: VmaEntry | None = None
    for raw_line in data.splitlines():
        if not raw_line:
            continue
        # Header line starts with hex address containing '-' before first space
        sp = raw_line.find(b" ")
        dash = raw_line.find(b"-")
        if 0 < dash < sp and b":" not in raw_line[:sp]:
            if len(vmas) >= MAX_VMA_COUNT:
                break
            parts = raw_line.split(None, 5)
            if len(parts) >= 5:
                rng = parts[0].split(b"-", 1)
                try:
                    start = int(rng[0], 16)
                    end = int(rng[1], 16)
                    pgoff = int(parts[2], 16)
                    inode = int(parts[4])
                except ValueError:
                    cur = None
                    continue
                if end > start:
                    perms = parts[1].decode("ascii", errors="ignore")[:8]
                    dev = parts[3].decode("ascii", errors="ignore")[:16]
                    path = os.fsdecode(parts[5].strip()) if len(parts) == 6 else ""
                    cur = VmaEntry(start, end, perms, pgoff, dev, inode, path)
                    vmas.append(cur)
                    continue
            cur = None
            continue
        if cur is None:
            continue
        if raw_line.startswith(b"Rss:"):
            parts = raw_line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                cur.rss_kb = int(parts[1])
        elif raw_line.startswith(b"Private_Dirty:"):
            parts = raw_line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                cur.private_dirty_kb = int(parts[1])
        elif raw_line.startswith(b"Anonymous:"):
            parts = raw_line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                cur.anonymous_kb = int(parts[1])
        elif raw_line.startswith(b"Swap:"):
            parts = raw_line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                cur.swap_kb = int(parts[1])
        elif raw_line.startswith(b"VmFlags:"):
            cur.vm_flags = raw_line[8:].decode("ascii", errors="ignore").strip()
    return vmas


def read_proc_stat_identity(base: str) -> tuple[str, int, int] | None:
    """Read (starttime, minflt, vsize) from /proc/<pid>/stat safely."""
    try:
        with open(base + "/stat", "rb") as fh:
            raw = fh.read(4096)
    except OSError:
        return None
    idx = raw.rfind(b") ")
    if idx < 0:
        return None
    fields = raw[idx + 2:].split()
    if len(fields) < 21:
        return None
    try:
        minflt = int(fields[7])   # field 10 overall -> index 7 after comm
        starttime = fields[19].decode("ascii", errors="ignore")
        vsize = int(fields[20])
        return starttime, minflt, vsize
    except (ValueError, IndexError):
        return None


def query_pagemap_range(base: str, start_va: int, n_pages: int, counters: EnergyCounters) -> list[tuple[int, bool, bool, bool, bool]]:
    """Return [(page_va, present, swapped, is_file, soft_dirty), ...] via /proc/<pid>/pagemap."""
    n_pages = min(n_pages, 512)
    if n_pages <= 0:
        return []
    out: list[tuple[int, bool, bool, bool, bool]] = []
    try:
        fd = os.open(base + "/pagemap", os.O_RDONLY | os.O_CLOEXEC)
        counters.syscalls += 1
        try:
            off = (start_va // PAGE_SIZE) * 8
            raw = os.pread(fd, n_pages * 8, off)
            counters.syscalls += 1
            counters.sram_meta_bytes += len(raw)
        finally:
            os.close(fd)
    except OSError:
        return []
    count = len(raw) // 8
    for i in range(count):
        ent = struct.unpack_from("<Q", raw, i * 8)[0]
        present = bool((ent >> 63) & 1)
        swapped = bool((ent >> 62) & 1)
        is_file = bool((ent >> 61) & 1)
        soft_dirty = bool((ent >> 55) & 1)
        out.append((start_va + i * PAGE_SIZE, present, swapped, is_file, soft_dirty))
    return out


def vm_readv_pages(pid: int, page_addrs: list[int], counters: EnergyCounters, *, page_size: int = PAGE_SIZE) -> tuple[dict[int, bytes], int]:
    """Single-syscall batched process_vm_readv over verified resident pages. Returns ({va: bytes}, errno)."""
    if not page_addrs:
        return {}, 0
    addrs = page_addrs[:MAX_BATCH_PAGES]
    n = len(addrs)
    bufs = [ctypes.create_string_buffer(page_size) for _ in range(n)]
    local_arr = (_IOVec * n)()
    remote_arr = (_IOVec * n)()
    for i, va in enumerate(addrs):
        local_arr[i].iov_base = ctypes.addressof(bufs[i])
        local_arr[i].iov_len = page_size
        remote_arr[i].iov_base = va
        remote_arr[i].iov_len = page_size
    ctypes.set_errno(0)
    ret = _LIBC.process_vm_readv(pid, local_arr, n, remote_arr, n, 0)
    err = ctypes.get_errno()
    counters.syscalls += 1
    if ret <= 0:
        return {}, err if err else errno.EPERM
    counters.dram_bytes_read += int(ret)
    result: dict[int, bytes] = {}
    remaining = int(ret)
    for i, va in enumerate(addrs):
        if remaining <= 0:
            break
        take = min(page_size, remaining)
        result[va] = bufs[i].raw[:take]
        remaining -= take
    return result, 0


def parse_elf_dynamic_info(elf_bytes: bytes) -> dict[str, Any]:
    """Pure, bounded ELF64/ELF32 header & PT_DYNAMIC parser for DT_TEXTREL & DT_PLTGOT."""
    info: dict[str, Any] = {
        "valid_elf": False,
        "has_textrel": False,
        "dt_pltgot": 0,
        "dt_pltrelsz": 0,
        "min_load_vaddr": None,
        "text_file_off": 0,
        "e_type": 0,
    }
    if len(elf_bytes) < 64 or elf_bytes[:4] != b"\x7fELF":
        return info
    ei_class = elf_bytes[4]
    ei_data = elf_bytes[5]
    if ei_class != 2 or ei_data != 1:  # ELF64 LE (extendable)
        info["valid_elf"] = True
        return info
    try:
        e_type, _e_machine, _e_ver, _e_entry, e_phoff, _e_shoff, _flags, _ehsz, e_phentsize, e_phnum = struct.unpack_from(
            "<HHIQQQIHHH", elf_bytes, 16
        )
    except struct.error:
        return info
    info["valid_elf"] = True
    info["e_type"] = e_type
    if e_phentsize < 56 or e_phnum > 128:
        return info
    dyn_off = dyn_sz = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(elf_bytes):
            break
        p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack_from(
            "<IIQQQQQQ", elf_bytes, off
        )
        if p_type == PT_LOAD:
            if info["min_load_vaddr"] is None or p_vaddr < info["min_load_vaddr"]:
                info["min_load_vaddr"] = p_vaddr
        elif p_type == PT_DYNAMIC:
            dyn_off, dyn_sz = p_offset, p_filesz
    if dyn_off and dyn_sz and dyn_off + 16 <= len(elf_bytes):
        end = min(len(elf_bytes), dyn_off + min(dyn_sz, 65536))
        for pos in range(dyn_off, end - 15, 16):
            d_tag, d_val = struct.unpack_from("<qQ", elf_bytes, pos)
            if d_tag == DT_NULL:
                break
            if d_tag == DT_TEXTREL:
                info["has_textrel"] = True
            elif d_tag == DT_FLAGS and (d_val & DF_TEXTREL):
                info["has_textrel"] = True
            elif d_tag == DT_PLTGOT:
                info["dt_pltgot"] = d_val
            elif d_tag == DT_PLTRELSZ:
                info["dt_pltrelsz"] = d_val
    return info


def _has_headerless_elf_morphology(buf: bytes) -> bool:
    """Detect reflective ELF / SHELF images even when the first 64 bytes (\\x7fELF) are zeroed!"""
    if len(buf) < 256:
        return False
    if buf[:4] == b"\x7fELF":
        return True
    # Check for ELF64 Program Header table starting at offset 0x40 (zeroed ELF header + intact PT_LOAD/PT_DYNAMIC)
    if buf[:16] == b"\x00" * 16 and len(buf) >= 0x40 + 56 * 3:
        pt_types = set()
        valid_ph = 0
        for i in range(min(12, (len(buf) - 0x40) // 56)):
            p_type, p_flags, p_off, p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                "<IIQQQQQQ", buf, 0x40 + i * 56
            )
            if p_type in (1, 2, 3, 4, 6, 0x6474e550, 0x6474e551, 0x6474e552) and p_memsz >= p_filesz:
                pt_types.add(p_type)
                valid_ph += 1
        if valid_ph >= 2 and (1 in pt_types):
            return True
    # Also check embedded ELF section/linker artifacts in anonymous executable pages
    markers = sum(1 for tok in (b"/lib64/ld-linux", b"__libc_start_main", b".dynsym", b".dynstr", b".rela.plt", b".got.plt") if tok in buf)
    return markers >= 2


def _looks_like_benign_jit_or_ffi_trampoline(buf: bytes, file_exec_ranges: list[tuple[int, int]]) -> bool:
    """Recognize benign libffi / W^X JIT stubs calling back into file-backed r-xp code."""
    if not buf or not file_exec_ranges:
        return False
    # Search for x86-64 64-bit immediate loads (movabs r10/r11/rax, imm64 -> 49 ba / 49 bb / 48 b8) targeting a file-backed r-xp VMA
    head = buf[:256]
    for pat in (b"\x49\xbb", b"\x49\xba", b"\x48\xb8", b"\x48\xbb"):
        pos = head.find(pat)
        if pos >= 0 and pos + 10 <= len(head):
            target = struct.unpack_from("<Q", head, pos + 2)[0]
            for lo, hi in file_exec_ranges:
                if lo <= target < hi:
                    return True
    # Also detect standard libffi endbr64 / lea / jmp indirect thunk (compact <= 64 active bytes, mostly zeros)
    nonzero = sum(1 for b in buf[:512] if b != 0)
    if 4 <= nonzero <= 96 and (b"\xf3\x0f\x1e\xfa" in head[:16] or b"\xff\x25" in head[:32] or b"\x41\xff\xe3" in head[:48]):
        return True
    return False


def analyze_anon_exec_bytes(
    buf: bytes,
    file_exec_ranges: list[tuple[int, int]],
    *,
    is_rwx: bool,
) -> list[MemFinding]:
    """Tier-2 JIT-vs-Shellcode & Reflective-ELF analyzer over anonymous executable RAM."""
    findings: list[MemFinding] = []
    if not buf:
        return findings

    # 1. Check for raw x86-64 offensive syscall instructions via HearthProbe's real slicer
    sc_nums = slice_x64_syscalls([buf])
    offensive_sc = sorted({_X64_SYSCALL_NAMES.get(n, "") for n in sc_nums} & _OFFENSIVE_SYSCALL_NAMES)
    if len(offensive_sc) >= 2 or ("execve" in offensive_sc) or ("memfd_create" in offensive_sc):
        findings.append(MemFinding(
            rule_id="mem.anon_exec_raw_syscalls",
            mitre="T1055",
            severity="high",
            summary=f"Anonymous executable memory contains direct offensive Linux syscalls ({', '.join(offensive_sc[:5])})",
            evidence={"syscalls": offensive_sc[:8], "rwx": is_rwx},
        ))

    # 2. Check for embedded or headerless reflective ELF (SHELF)
    has_elf_magic = b"\x7fELF" in buf[:2048]
    has_headerless = _has_headerless_elf_morphology(buf)
    if has_elf_magic or has_headerless:
        findings.append(MemFinding(
            rule_id="mem.reflective_elf_headerless" if (has_headerless and not has_elf_magic) else "mem.reflective_elf",
            mitre="T1620",
            severity="high",
            summary="Reflective or headerless ELF executable image detected inside anonymous executable memory",
            evidence={"headerless": bool(has_headerless and not has_elf_magic), "rwx": is_rwx},
        ))

    # 3. Check XOR-cribbed / RC4 payloads & offensive markers in anonymous executable pages
    low = buf.lower()
    marker_hits = sum(1 for m in _RAW_C2_OR_CRED_MARKERS if m in low)
    xor_tag, xor_matches, _ = _recover_xor_rodata(buf[:32768], "mem")
    rc4_hits = _detect_rc4_ksa_sbox([buf[:32768]])
    if marker_hits >= 1 or (xor_tag is not None and xor_matches) or rc4_hits:
        findings.append(MemFinding(
            rule_id="mem.anon_exec_obfuscated_payload",
            mitre="T1027",
            severity="high",
            summary="Obfuscated/decrypted offensive payload indicators inside anonymous executable memory",
            evidence={"xor_recovered": bool(xor_tag and xor_matches), "rc4_sbox": bool(rc4_hits), "marker_count": marker_hits},
        ))

    # If offensive structural evidence was found, NEVER allow JIT/libffi masquerading to suppress it!
    if findings:
        return findings

    # 4. Otherwise verify whether this looks like a benign JIT / libffi trampoline -> 0% FPR!
    if _looks_like_benign_jit_or_ffi_trampoline(buf, file_exec_ranges):
        return []

    return []


def analyze_interpreter_memory_privacy_safe(buf: bytes) -> list[MemFinding]:
    """Privacy-safe multi-pillar AI-APT & fileless script capability detector over RAM slices."""
    if not buf:
        return []
    low = buf.lower()
    stage_hits = sum(1 for m in _STAGE_EXEC_MARKERS if m in low)
    agent_cred_hits = sum(1 for m in _AGENT_CRED_MARKERS if m in low)
    exfil_hits = sum(1 for m in _EXFIL_NET_MARKERS if m in low)
    has_elf = b"\x7felf" in low
    # Require compositional multi-pillar intent (prevents false positives on benign docs!)
    if (stage_hits >= 1 and agent_cred_hits >= 1 and exfil_hits >= 1) or (has_elf and stage_hits >= 1 and agent_cred_hits >= 1):
        return [MemFinding(
            rule_id="mem.ai_apt_fileless_agent",
            mitre="T1059+T1027",
            severity="high",
            summary="Fileless multi-stage credential/agentic exfiltration payload detected in interpreter memory",
            evidence={
                "stage_pillars": stage_hits,
                "cred_agent_pillars": agent_cred_hits,
                "exfil_pillars": exfil_hits,
                "embedded_elf": has_elf,
            },
        )]
    return []


# ---------------------------------------------------------------------------
# Architecture M0: Production Baseline (behavior.py metadata-only, no RAM scan)
# ---------------------------------------------------------------------------

class M0ProductionBaseline:
    name = "M0_PROD_BASELINE"

    def __init__(self) -> None:
        self.counters = EnergyCounters()
        self.downloads = [Path.home() / "Downloads"]

    def inspect_pid(self, pid: int) -> InspectionReport:
        t0 = time.process_time()
        self.counters.process_ticks += 1
        base = f"/proc/{pid}"
        try:
            exe = os.readlink(base + "/exe")
            self.counters.syscalls += 1
        except OSError:
            self.counters.cpu_seconds += time.process_time() - t0
            return InspectionReport(pid, "", "gone")
        try:
            with open(base + "/cmdline", "rb") as fh:
                args = fh.read(32768).split(b"\0")
            self.counters.syscalls += 2
            with open(base + "/maps", "rb") as fh:
                maps_raw = fh.read(MAP_LIMIT)
            self.counters.syscalls += 2
            self.counters.sram_meta_bytes += len(maps_raw)
        except OSError:
            self.counters.cpu_seconds += time.process_time() - t0
            return InspectionReport(pid, exe, "gone")

        # Existing behavior.py checks ONLY (never reads /proc/<pid>/exe ELF bytes or RAM!)
        reasons = behavior.process_rules(exe, args, self.downloads)
        areas = behavior.ExecutableAreas(maps_raw)
        map_hits = behavior.mapping_rules(areas, exe)
        findings: list[MemFinding] = []
        for r in reasons:
            findings.append(MemFinding("behavior.process_rule", "T1059", "medium", r))
        for r in sorted(map_hits):
            findings.append(MemFinding("behavior.mapping_rule", "T1055", "medium", r))
        # Note: behavior.py never reads DRAM payloads -> quiescent skip is N/A (always parses maps)
        self.counters.cpu_seconds += time.process_time() - t0
        return InspectionReport(pid, exe, "tier0_unprivileged", findings=findings, syscalls=5)


# ---------------------------------------------------------------------------
# Architecture M1: Brute-Force Full-VMA Scanner (Law 2 Battery Falsification)
# ---------------------------------------------------------------------------

class M1BruteForceFullVma:
    name = "M1_BRUTE_FULL_VMA"

    def __init__(self) -> None:
        self.counters = EnergyCounters()

    def inspect_pid(self, pid: int) -> InspectionReport:
        t0 = time.process_time()
        self.counters.process_ticks += 1
        base = f"/proc/{pid}"
        try:
            exe = os.readlink(base + "/exe")
            with open(base + "/maps", "rb") as fh:
                maps_raw = fh.read(MAP_LIMIT)
            self.counters.syscalls += 3
        except OSError:
            self.counters.cpu_seconds += time.process_time() - t0
            return InspectionReport(pid, "", "gone")

        vmas = parse_maps_bytes(maps_raw)
        findings: list[MemFinding] = []
        mode = "tier0_unprivileged"
        dram_before = self.counters.dram_bytes_read
        sys_before = self.counters.syscalls
        file_exec_ranges = [(v.start, v.end) for v in vmas if v.is_file_backed and v.is_exec]

        # Re-read /proc/<pid>/exe EVERY tick (no caching!)
        try:
            with open(base + "/exe", "rb") as fh:
                exe_raw = fh.read(EXE_SCAN_LIMIT)
            self.counters.syscalls += 2
            self.counters.dram_bytes_read += len(exe_raw)
            res = analyze_binary_and_bytecode(Path(exe or "exe"), exe_raw)
            sigs = res.get("signals", [])
            if sigs:
                findings.append(MemFinding("mem.running_exe_elf", "T1027", "high", f"Running ELF flagged ({sigs[0][0]})"))
        except OSError:
            pass

        # Naively read up to 2 MiB across ALL readable VMAs on EVERY tick (no quiescent skip!)
        budget = 2 * 1024 * 1024
        read_total = 0
        for v in vmas:
            if not v.is_read or v.is_special or read_total >= budget:
                continue
            n_pages = min((v.end - v.start) // PAGE_SIZE, 32)
            # Check pagemap ONLY to prevent crashing guest OOM; simulate naive swap violation accounting if swapped
            pm = query_pagemap_range(base, v.start, n_pages, self.counters)
            pages = [va for va, pres, swp, _, _ in pm if pres]
            if not pages:
                continue
            data_map, err = vm_readv_pages(pid, pages, self.counters)
            if err == 0 and data_map:
                mode = "tier1_vm_readv"
                blob = b"".join(data_map[va] for va in sorted(data_map))
                read_total += len(blob)
                if v.is_anonymous and v.is_exec:
                    findings.extend(analyze_anon_exec_bytes(blob, file_exec_ranges, is_rwx=v.is_write))
                elif v.is_anonymous and v.is_write:
                    findings.extend(analyze_interpreter_memory_privacy_safe(blob))
            elif err == errno.EPERM:
                break

        self.counters.cpu_seconds += time.process_time() - t0
        return InspectionReport(
            pid, exe, mode, findings=findings,
            dram_bytes_read=self.counters.dram_bytes_read - dram_before,
            syscalls=self.counters.syscalls - sys_before,
        )


# ---------------------------------------------------------------------------
# Architecture M2: RWX / memfd / Deleted-Only VMA Filter (Stealth/FPR Ablation)
# ---------------------------------------------------------------------------

class M2RwxMemfdFilter:
    name = "M2_RWX_MEMFD_ONLY"

    def __init__(self) -> None:
        self.counters = EnergyCounters()
        self._last_maps_hash: dict[int, bytes] = {}

    def inspect_pid(self, pid: int) -> InspectionReport:
        t0 = time.process_time()
        self.counters.process_ticks += 1
        base = f"/proc/{pid}"
        try:
            exe = os.readlink(base + "/exe")
            with open(base + "/maps", "rb") as fh:
                maps_raw = fh.read(MAP_LIMIT)
            self.counters.syscalls += 3
            self.counters.sram_meta_bytes += len(maps_raw)
        except OSError:
            self.counters.cpu_seconds += time.process_time() - t0
            return InspectionReport(pid, "", "gone")

        mhash = hashlib.blake2b(maps_raw, digest_size=16).digest()
        if self._last_maps_hash.get(pid) == mhash:
            self.counters.quiescent_skipped_ticks += 1
            self.counters.cpu_seconds += time.process_time() - t0
            return InspectionReport(pid, exe, "skipped_quiescent", skipped_quiescent=True, syscalls=3)
        self._last_maps_hash[pid] = mhash

        vmas = parse_maps_bytes(maps_raw)
        findings: list[MemFinding] = []
        mode = "tier0_unprivileged"
        dram_before = self.counters.dram_bytes_read
        sys_before = self.counters.syscalls

        if exe.startswith("/memfd:") or exe.endswith(" (deleted)"):
            findings.append(MemFinding("mem.fileless_or_deleted_exe", "T1620", "high", "Executable running from memfd or deleted path"))
        for v in vmas:
            if v.is_exec and v.is_write:
                # Naive RWX alert -> false-positives on benign libffi ctypes!
                findings.append(MemFinding("mem.rwx_vma", "T1055", "medium", "Writable+executable VMA detected"))
            elif v.is_exec and v.path.startswith("/tmp/") and not v.path.startswith(_BENIGN_TMP_PREFIXES):
                findings.append(MemFinding("mem.tmp_exec_mapping", "T1574.006", "medium", "Executable mapping in /tmp"))

        self.counters.cpu_seconds += time.process_time() - t0
        return InspectionReport(
            pid, exe, mode, findings=findings,
            dram_bytes_read=self.counters.dram_bytes_read - dram_before,
            syscalls=self.counters.syscalls - sys_before,
        )


# ---------------------------------------------------------------------------
# Architecture M3: HearthMem 3-Tier Dual-Plane Differential Memory Inspector
# (And M4a / M4b soft-dirty clear_refs ablation variants!)
# ---------------------------------------------------------------------------

@dataclass
class _PidEpoch:
    starttime: str
    exe: str
    minflt: int
    vsize: int
    maps_digest: bytes
    watched: bool
    vma_perms: dict[int, tuple[int, str, int, bool]]  # start -> (end, perms, inode, ever_exec)
    sleep_flip_seen: bool
    last_findings: list[MemFinding]
    last_mode: str


class M3HearthMemInspector:
    """Novel 3-Tier Dual-Plane Battery-Optimized Live Process Memory Inspector."""

    name = "M3_HEARTHMEM_3TIER"

    def __init__(self, *, soft_dirty_mode: str = "none") -> None:
        # soft_dirty_mode: "none" (M3 passive), "blanket" (M4a), "selective" (M4b)
        self.soft_dirty_mode = soft_dirty_mode
        if soft_dirty_mode == "blanket":
            self.name = "M4a_BLANKET_SOFTDIRTY"
        elif soft_dirty_mode == "selective":
            self.name = "M4b_SELECTIVE_SOFTDIRTY"
        self.counters = EnergyCounters()
        self._epochs: OrderedDict[int, _PidEpoch] = OrderedDict()
        self._exe_verdict_cache: OrderedDict[tuple[Any, ...], tuple[list[MemFinding], dict[str, Any]]] = OrderedDict()
        self._so_verdict_cache: OrderedDict[tuple[Any, ...], list[MemFinding]] = OrderedDict()

    def _cache_put(self, cache: OrderedDict, key: Any, val: Any, limit: int = 256) -> None:
        cache[key] = val
        cache.move_to_end(key)
        while len(cache) > limit:
            cache.popitem(last=False)

    def _scan_elf_fd_cached(self, fd_path: str, display_path: str, *, is_volatile_image: bool) -> tuple[list[MemFinding], dict[str, Any]]:
        """Scan /proc/<pid>/exe or mapped .so ONCE per verified binary identity via HearthProbe Stage 3."""
        try:
            fd = os.open(fd_path, os.O_RDONLY | os.O_CLOEXEC | (0 if fd_path.startswith("/proc/") else os.O_NOFOLLOW))
            self.counters.syscalls += 1
        except OSError:
            return [], {}
        try:
            st = os.fstat(fd)
            self.counters.syscalls += 1
            if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
                return [], {}
            cache_key: tuple[Any, ...] | None = None
            if not is_volatile_image:
                cache_key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
                cached = self._exe_verdict_cache.get(cache_key)
                if cached is not None:
                    self._exe_verdict_cache.move_to_end(cache_key)
                    self.counters.sram_meta_bytes += 64
                    return list(cached[0]), dict(cached[1])

            # Read bounded ELF image
            raw = os.read(fd, min(st.st_size, EXE_SCAN_LIMIT))
            self.counters.syscalls += 1
            self.counters.dram_bytes_read += len(raw)

            if is_volatile_image:
                digest = hashlib.sha256(raw).digest()
                cache_key = ("volatile", digest)
                cached = self._exe_verdict_cache.get(cache_key)
                if cached is not None:
                    self._exe_verdict_cache.move_to_end(cache_key)
                    self.counters.sram_meta_bytes += 64
                    return list(cached[0]), dict(cached[1])

            dyn_info = parse_elf_dynamic_info(raw)
            findings: list[MemFinding] = []
            if raw[:4] == b"\x7fELF":
                res = analyze_binary_and_bytecode(Path(display_path or "running_elf"), raw)
                sigs = res.get("signals", [])
                # Filter to high-confidence ELF structural/syscall/XOR signals
                strong = [s for s in sigs if s[1] >= 4.0]
                if strong:
                    top_code, top_score, top_mitre, _ = max(strong, key=lambda x: x[1])
                    findings.append(MemFinding(
                        rule_id="mem.running_exe_hearthprobe",
                        mitre=top_mitre or "T1027",
                        severity="high",
                        summary=f"Running executable failed HearthProbe Stage 3 ELF inspection ({top_code})",
                        evidence={"stage3_code": top_code, "stage3_score": round(float(top_score), 2), "signal_count": len(strong)},
                    ))
            if cache_key is not None:
                self._cache_put(self._exe_verdict_cache, cache_key, (list(findings), dict(dyn_info)))
            return findings, dyn_info
        except OSError:
            return [], {}
        finally:
            os.close(fd)

    def _audit_got_plt(
        self,
        pid: int,
        base: str,
        vmas: list[VmaEntry],
        exe: str,
        dyn_info: dict[str, Any],
    ) -> tuple[list[MemFinding], int, bool]:
        """Tier-2 live GOT/PLT pointer provenance check via single process_vm_readv."""
        dt_pltgot = int(dyn_info.get("dt_pltgot") or 0)
        if not dt_pltgot:
            return [], 0, False
        # Locate executable's load base (lowest VMA matching exe with pgoff == 0)
        exe_clean = exe.removesuffix(" (deleted)")
        exe_vmas = [v for v in vmas if v.path.removesuffix(" (deleted)") == exe_clean]
        if not exe_vmas:
            return [], 0, False
        min_vma_start = min(v.start for v in exe_vmas)
        min_load_vaddr = int(dyn_info.get("min_load_vaddr") or 0)
        # PIE (ET_DYN == 3) vs non-PIE (ET_EXEC == 2)
        if dyn_info.get("e_type") == 3:
            load_bias = min_vma_start - min_load_vaddr
            pltgot_va = load_bias + dt_pltgot
        else:
            pltgot_va = dt_pltgot

        got_page = pltgot_va & ~(PAGE_SIZE - 1)
        pm = query_pagemap_range(base, got_page, 1, self.counters)
        if not pm or not pm[0][1] or pm[0][2]:  # must be present & NOT swapped
            return [], 0, False
        pages_data, err = vm_readv_pages(pid, [got_page], self.counters)
        if err != 0 or got_page not in pages_data:
            return [], 0, False

        raw_page = pages_data[got_page]
        off = pltgot_va - got_page
        # Build lookup of legitimate file-backed executable VMAs (non-tmp, non-deleted)
        legit_exec = [
            (v.start, v.end)
            for v in vmas
            if v.is_exec and v.is_file_backed
            and not v.path.endswith(" (deleted)")
            and not (v.path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) and not v.path.startswith(_BENIGN_TMP_PREFIXES))
        ]
        all_vmas = [(v.start, v.end, v) for v in vmas]
        hijacked = 0
        slot_cap = min(64, (len(raw_page) - off) // 8)
        for idx in range(3, slot_cap):  # Slots 0..2 are _DYNAMIC, link_map, _dl_runtime_resolve
            ptr = struct.unpack_from("<Q", raw_page, off + idx * 8)[0]
            if ptr < 0x10000:
                continue
            if any(lo <= ptr < hi for lo, hi in legit_exec):
                continue
            # Check if ptr lands in an anonymous or suspicious VMA (true GOT hijack!)
            for lo, hi, target_vma in all_vmas:
                if lo <= ptr < hi:
                    if target_vma.is_anonymous or target_vma.path.startswith("/memfd:") or target_vma.path.startswith("/tmp/"):
                        hijacked += 1
                    break
        if hijacked > 0:
            return [MemFinding(
                rule_id="mem.got_plt_hijack",
                mitre="T1574.006",
                severity="high",
                summary=f"Live GOT/PLT integrity violation: {hijacked} function slot(s) redirected outside file-backed executable libraries",
                evidence={"hijacked_slots": hijacked},
            )], hijacked, True
        return [], 0, True

    def _apply_clear_refs(self, base: str) -> None:
        try:
            with open(base + "/clear_refs", "wb") as fh:
                fh.write(b"4\n")
            self.counters.syscalls += 2
        except OSError:
            pass

    def inspect_pid(self, pid: int) -> InspectionReport:
        t0 = time.process_time()
        self.counters.process_ticks += 1
        dram_before = self.counters.dram_bytes_read
        sys_before = self.counters.syscalls

        # Pin /proc/<pid> via O_PATH | O_DIRECTORY | O_NOFOLLOW (TOCTOU-safe)
        try:
            dir_fd = os.open(f"/proc/{pid}", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
            self.counters.syscalls += 1
        except OSError:
            self.counters.cpu_seconds += time.process_time() - t0
            return InspectionReport(pid, "", "gone")

        try:
            base = f"/proc/self/fd/{dir_fd}"
            st_pre = read_proc_stat_identity(base)
            if st_pre is None:
                return InspectionReport(pid, "", "gone")
            starttime, minflt, vsize = st_pre
            try:
                exe = os.readlink(base + "/exe")
                with open(base + "/maps", "rb") as fh:
                    maps_raw = fh.read(MAP_LIMIT)
                self.counters.syscalls += 3
                self.counters.sram_meta_bytes += len(maps_raw)
            except OSError:
                return InspectionReport(pid, "", "gone")

            maps_digest = hashlib.blake2b(maps_raw, digest_size=16).digest()
            prev = self._epochs.get(pid)

            # --- TIER 0 FAST PATH: Zero-Fault & VMA-Epoch Quiescent Skip! ---
            # Theorem: If (starttime, exe, maps_digest, minflt, vsize) are unchanged AND
            # the process is NOT watched (no suspicious/RWX/sleep-flip VMA), ZERO new
            # CoW breaks, ZERO new allocations, and ZERO protection flips occurred.
            if (
                prev is not None
                and not prev.watched
                and prev.starttime == starttime
                and prev.exe == exe
                and prev.maps_digest == maps_digest
                and prev.minflt == minflt
                and prev.vsize == vsize
            ):
                if self.soft_dirty_mode == "blanket":
                    self._apply_clear_refs(base)
                self.counters.quiescent_skipped_ticks += 1
                self._epochs.move_to_end(pid)
                self.counters.cpu_seconds += time.process_time() - t0
                return InspectionReport(
                    pid, exe, "skipped_quiescent",
                    findings=list(prev.last_findings),
                    skipped_quiescent=True,
                    syscalls=self.counters.syscalls - sys_before,
                )

            # Parse maps first; read bounded smaps only when inspecting/mutated
            try:
                with open(base + "/smaps", "rb") as fh:
                    smaps_raw = fh.read(SMAPS_LIMIT)
                self.counters.syscalls += 2
                self.counters.sram_meta_bytes += len(smaps_raw)
                vmas = parse_smaps_bytes(smaps_raw)
            except OSError:
                vmas = parse_maps_bytes(maps_raw)

            findings: list[MemFinding] = []
            mode = "tier0_unprivileged"
            cow_pages_all: list[int] = []
            text_diff_total = 0
            got_hijacked_total = 0
            watched = False
            sleep_flip_seen = prev.sleep_flip_seen if (prev and prev.starttime == starttime) else False

            # --- TIER 0A: Running Executable Scanning (/proc/<pid>/exe, incl. deleted & memfd!) ---
            is_memfd_exe = exe.startswith("/memfd:")
            is_deleted_exe = exe.endswith(" (deleted)") and not is_memfd_exe
            if is_memfd_exe:
                watched = True
                findings.append(MemFinding(
                    rule_id="mem.memfd_fileless_exec",
                    mitre="T1620",
                    severity="high",
                    summary="Process executing directly from RAM-only memfd_create anonymous file",
                ))
            elif is_deleted_exe:
                watched = True
                findings.append(MemFinding(
                    rule_id="mem.deleted_running_exe",
                    mitre="T1070.004",
                    severity="high",
                    summary="Process executing from an unlinked (deleted) executable binary",
                ))

            exe_findings, dyn_info = self._scan_elf_fd_cached(
                base + "/exe", exe, is_volatile_image=(is_memfd_exe or is_deleted_exe)
            )
            findings.extend(exe_findings)

            # --- TIER 0B: Rogue Shared-Object (.so) Mapping Scanning ---
            seen_so_paths: set[str] = set()
            for v in vmas:
                if not (v.is_exec and v.is_file_backed):
                    continue
                p_clean = v.path.removesuffix(" (deleted)")
                if not p_clean or p_clean == exe.removesuffix(" (deleted)") or p_clean in seen_so_paths:
                    continue
                if p_clean.startswith(_SYS_LIB_PREFIXES):
                    continue
                seen_so_paths.add(p_clean)
                in_susp_tmp = p_clean.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) and not p_clean.startswith(_BENIGN_TMP_PREFIXES)
                if in_susp_tmp or v.path.endswith(" (deleted)"):
                    watched = True
                    findings.append(MemFinding(
                        rule_id="mem.rogue_shared_object",
                        mitre="T1574.006",
                        severity="high",
                        summary="Executable shared library mapped from temporary or unlinked path",
                        evidence={"deleted": v.path.endswith(" (deleted)"), "temp_dir": in_susp_tmp},
                    ))
                    if os.path.isfile(p_clean):
                        so_f, _ = self._scan_elf_fd_cached(p_clean, p_clean, is_volatile_image=False)
                        findings.extend(so_f)

            # --- TIER 0C: Temporal VMA Permission-Flip & Sleep-Obfuscation State Machine ---
            prev_vmas = prev.vma_perms if (prev and prev.starttime == starttime) else {}
            cur_vmas: dict[int, tuple[int, str, int, bool]] = {}
            for v in vmas:
                if v.is_special:
                    continue
                prev_entry = prev_vmas.get(v.start)
                ever_exec = v.is_exec or (prev_entry[3] if prev_entry else False)
                cur_vmas[v.start] = (v.end, v.perms, v.inode, ever_exec)
                if v.is_anonymous and prev_entry is not None:
                    old_end, old_perms, old_ino, old_ever_exec = prev_entry
                    if old_ino == 0:
                        # RX -> RW strip on resident anonymous VMA (Gargoyle/Ekko sleep!)
                        if ("x" in old_perms) and ("x" not in v.perms) and ("w" in v.perms) and v.rss_kb > 0:
                            sleep_flip_seen = True
                            watched = True
                            findings.append(MemFinding(
                                rule_id="mem.sleep_obfuscation_flip",
                                mitre="T1027+T1497",
                                severity="high",
                                summary="Anonymous executable memory stripped to RW while resident (sleep obfuscation pattern)",
                                evidence={"transition": f"{old_perms}->{v.perms}", "rss_kb": v.rss_kb},
                            ))
                        # RW -> RX re-enable on previously executable anonymous VMA (wake-back!)
                        elif ("x" not in old_perms) and ("x" in v.perms) and old_ever_exec:
                            sleep_flip_seen = True
                            watched = True
                            findings.append(MemFinding(
                                rule_id="mem.sleep_obfuscation_flip",
                                mitre="T1027+T1497",
                                severity="high",
                                summary="Resident anonymous memory flipped RW back to RX (sleep obfuscation wake cycle)",
                                evidence={"transition": f"{old_perms}->{v.perms}", "rss_kb": v.rss_kb},
                            ))

            # --- TIER 0D + TIER 1/2: CoW-Scar Oracle (Anonymous > 0 in File-Backed r-xp!) ---
            has_textrel = bool(dyn_info.get("has_textrel", False))
            for v in vmas:
                if v.is_file_backed and v.is_exec and v.anonymous_kb > 0 and not has_textrel:
                    watched = True
                    n_pages = min((v.end - v.start) // PAGE_SIZE, 256)
                    pm = query_pagemap_range(base, v.start, n_pages, self.counters)
                    scarred_pages = [va for va, pres, swp, is_file, _ in pm if pres and not swp and not is_file]
                    cow_pages_all.extend(scarred_pages)
                    diff_bytes = 0
                    if scarred_pages:
                        pages_data, err = vm_readv_pages(pid, scarred_pages[:8], self.counters)
                        if err == 0 and pages_data:
                            mode = "tier1_vm_readv"
                            # Disk-vs-Memory byte-diff against pinned /proc/<pid>/exe (or mapped file)
                            ref_path = (base + "/exe") if v.path.removesuffix(" (deleted)") == exe.removesuffix(" (deleted)") else v.path
                            try:
                                rfd = os.open(ref_path, os.O_RDONLY | os.O_CLOEXEC | (0 if ref_path.startswith("/proc/") else os.O_NOFOLLOW))
                                self.counters.syscalls += 1
                                try:
                                    for pva, live_bytes in pages_data.items():
                                        foff = v.pgoff + (pva - v.start)
                                        disk_bytes = os.pread(rfd, len(live_bytes), foff)
                                        self.counters.syscalls += 1
                                        self.counters.dram_bytes_read += len(disk_bytes)
                                        if len(disk_bytes) == len(live_bytes):
                                            diff_bytes += sum(1 for a, b in zip(live_bytes, disk_bytes) if a != b)
                                finally:
                                    os.close(rfd)
                            except OSError:
                                pass
                    text_diff_total += diff_bytes
                    findings.append(MemFinding(
                        rule_id="mem.cow_text_patch",
                        mitre="T1055",
                        severity="high",
                        summary=(
                            f"Copy-on-Write tampering in file-backed executable segment "
                            f"(Anonymous={v.anonymous_kb} KiB, {len(scarred_pages)} page(s) localized, {diff_bytes} modified byte(s))"
                        ),
                        evidence={
                            "anonymous_kb": v.anonymous_kb,
                            "localized_pages": len(scarred_pages),
                            "diff_bytes": diff_bytes,
                        },
                    ))

            # --- TIER 1 + TIER 2: Anonymous Executable Memory (W^X & RWX) Semantic Scan ---
            file_exec_ranges = [(v.start, v.end) for v in vmas if v.is_file_backed and v.is_exec]
            proc_dram_budget = MAX_PROC_READ_BYTES
            for v in vmas:
                if not (v.is_anonymous and v.is_exec):
                    continue
                if v.rss_kb <= 0 or proc_dram_budget <= 0:
                    continue
                watched = True
                n_pages = min((v.end - v.start) // PAGE_SIZE, MAX_BATCH_PAGES)
                pm = query_pagemap_range(base, v.start, n_pages, self.counters)
                # Strictly resident, non-swapped pages ONLY -> ZERO swap-ins!
                res_pages = [va for va, pres, swp, _, _ in pm if pres and not swp]
                if not res_pages:
                    continue
                pages_data, err = vm_readv_pages(pid, res_pages, self.counters)
                if err == 0 and pages_data:
                    mode = "tier1_vm_readv"
                    blob = b"".join(pages_data[va] for va in sorted(pages_data))
                    proc_dram_budget -= len(blob)
                    findings.extend(analyze_anon_exec_bytes(blob, file_exec_ranges, is_rwx=v.is_write))
                elif err == errno.EPERM:
                    # Honest Plane-A unprivileged fallback: never false-positive on small 4KiB libffi RWX!
                    if v.rss_kb >= 16 and not any("libffi" in fv.path for fv in vmas):
                        findings.append(MemFinding(
                            rule_id="mem.anon_exec_unprivileged_suspicious",
                            mitre="T1055",
                            severity="medium",
                            summary="Large anonymous executable mapping observed in unprivileged tier-0 mode",
                            evidence={"rss_kb": v.rss_kb, "perms": v.perms},
                        ))

            # --- TIER 2: Live GOT/PLT Pointer Provenance Audit ---
            # Trigger on processes with anonymous executable memory OR writable GOT segments
            has_anon_exec = any(v.is_anonymous and v.is_exec and v.rss_kb > 0 for v in vmas)
            if has_anon_exec and dyn_info.get("dt_pltgot"):
                got_f, got_cnt, got_read_ok = self._audit_got_plt(pid, base, vmas, exe, dyn_info)
                if got_read_ok:
                    mode = "tier1_vm_readv"
                got_hijacked_total += got_cnt
                findings.extend(got_f)

            # --- TIER 2: Privacy-Safe AI-APT / Fileless Interpreter Memory Inspection ---
            prog_name = os.path.basename(exe.removesuffix(" (deleted)"))
            is_interp = prog_name in _INTERPRETERS or prog_name.startswith("python3.")
            if is_interp:
                # Check structural trigger: non-IPC memfd descriptor or piped stdin
                has_susp_memfd_fd = False
                memfd_fd_paths: list[str] = []
                try:
                    with os.scandir(base + "/fd") as it:
                        for idx, dent in enumerate(it):
                            if idx >= 64:
                                break
                            try:
                                tgt = os.readlink(dent.path)
                            except OSError:
                                continue
                            if tgt.startswith("/memfd:"):
                                # Exclude benign Wayland/Pulse/PipeWire/X11 shared memory IPC names
                                low_t = tgt.lower()
                                if not any(k in low_t for k in ("wayland", "pulse", "pipewire", "xshm", "mesa", "shm-surface")):
                                    has_susp_memfd_fd = True
                                    memfd_fd_paths.append(dent.path)
                    self.counters.syscalls += 2
                except OSError:
                    pass

                if has_susp_memfd_fd:
                    watched = True
                    # Read bounded content of the suspicious memfd directly (works even in Plane A!)
                    for mfd_path in memfd_fd_paths[:2]:
                        try:
                            with open(mfd_path, "rb") as mfh:
                                mraw = mfh.read(65536)
                            self.counters.syscalls += 2
                            self.counters.dram_bytes_read += len(mraw)
                            findings.extend(analyze_interpreter_memory_privacy_safe(mraw))
                        except OSError:
                            pass
                    # Also sample up to 16 KiB of recent small anonymous rw-p VMAs (4 KiB..64 KiB) in Plane B
                    if not any(f.rule_id == "mem.ai_apt_fileless_agent" for f in findings):
                        small_rw = [v for v in vmas if v.is_anonymous and v.is_read and v.is_write and not v.is_exec and 4 <= v.rss_kb <= 64]
                        for sv in small_rw[:4]:
                            pm = query_pagemap_range(base, sv.start, min(4, (sv.end - sv.start) // PAGE_SIZE), self.counters)
                            rpages = [va for va, pres, swp, _, _ in pm if pres and not swp]
                            if not rpages:
                                continue
                            pdata, err = vm_readv_pages(pid, rpages, self.counters)
                            if err == 0 and pdata:
                                mode = "tier1_vm_readv"
                                blob = b"".join(pdata[va] for va in sorted(pdata))
                                findings.extend(analyze_interpreter_memory_privacy_safe(blob))
                                if any(f.rule_id == "mem.ai_apt_fileless_agent" for f in findings):
                                    break

            # --- Soft-Dirty clear_refs Ablation Hook (M4a blanket vs M4b selective) ---
            if self.soft_dirty_mode == "blanket" or (self.soft_dirty_mode == "selective" and watched):
                self._apply_clear_refs(base)

            # --- Post-Read TOCTOU Identity Re-Verification (Pagani & Balzarotti 2019) ---
            st_post = read_proc_stat_identity(base)
            try:
                exe_post = os.readlink(base + "/exe")
            except OSError:
                exe_post = ""
            if st_post is None or st_post[0] != starttime or exe_post != exe:
                return InspectionReport(pid, "", "gone")

            # Deduplicate findings by rule_id
            dedup: list[MemFinding] = []
            seen_rules: set[str] = set()
            for f in findings:
                if f.rule_id not in seen_rules:
                    seen_rules.add(f.rule_id)
                    dedup.append(f)

            self._cache_put(
                self._epochs,
                pid,
                _PidEpoch(
                    starttime=starttime,
                    exe=exe,
                    minflt=st_post[1],
                    vsize=st_post[2],
                    maps_digest=maps_digest,
                    watched=watched,
                    vma_perms=cur_vmas,
                    sleep_flip_seen=sleep_flip_seen,
                    last_findings=list(dedup),
                    last_mode=mode,
                ),
                limit=512,
            )

            self.counters.cpu_seconds += time.process_time() - t0
            return InspectionReport(
                pid=pid,
                exe=exe,
                mem_read_mode=mode,
                findings=dedup,
                skipped_quiescent=False,
                dram_bytes_read=self.counters.dram_bytes_read - dram_before,
                syscalls=self.counters.syscalls - sys_before,
                swap_in_violations=0,
                cow_pages_localized=cow_pages_all,
                text_diff_bytes=text_diff_total,
                got_hijacked_slots=got_hijacked_total,
            )
        finally:
            os.close(dir_fd)


# ---------------------------------------------------------------------------
# Architecture M3b (H6): Zero-smaps Binary PTE + Executable-Projection Epoch Gate
# ---------------------------------------------------------------------------

def _query_pagemap_fd(
    pm_fd: int, start_va: int, n_pages: int, counters: EnergyCounters
) -> list[tuple[int, bool, bool, bool, bool]]:
    """Fast binary pread over an already-open /proc/<pid>/pagemap fd (1 syscall per VMA)."""
    n_pages = min(n_pages, 512)
    if n_pages <= 0 or pm_fd < 0:
        return []
    try:
        raw = os.pread(pm_fd, n_pages * 8, (start_va // PAGE_SIZE) * 8)
        counters.syscalls += 1
        counters.sram_meta_bytes += len(raw)
    except OSError:
        return []
    out: list[tuple[int, bool, bool, bool, bool]] = []
    count = len(raw) // 8
    for i in range(count):
        ent = struct.unpack_from("<Q", raw, i * 8)[0]
        out.append((
            start_va + i * PAGE_SIZE,
            bool((ent >> 63) & 1),  # present
            bool((ent >> 62) & 1),  # swapped
            bool((ent >> 61) & 1),  # file-backed / shared-anon
            bool((ent >> 55) & 1),  # soft-dirty
        ))
    return out


def _extract_exec_projection(maps_raw: bytes, tracked_starts: set[int]) -> tuple[bytes, list[VmaEntry]]:
    """Parse ONLY executable + tracked-start VMAs and hash their projection (O(exec_VMAs) fast path)."""
    proj_lines: list[bytes] = []
    vmas: list[VmaEntry] = []
    for raw_line in maps_raw.splitlines():
        if len(vmas) >= MAX_VMA_COUNT:
            break
        parts = raw_line.split(None, 5)
        if len(parts) < 5:
            continue
        perms_b = parts[1]
        is_x = b"x" in perms_b
        rng = parts[0].split(b"-", 1)
        if len(rng) != 2:
            continue
        try:
            start = int(rng[0], 16)
            end = int(rng[1], 16)
            pgoff = int(parts[2], 16)
            inode = int(parts[4])
        except ValueError:
            continue
        if end <= start:
            continue
        if is_x or (start in tracked_starts):
            proj_lines.append(raw_line)
        perms = perms_b.decode("ascii", errors="ignore")[:8]
        dev = parts[3].decode("ascii", errors="ignore")[:16]
        path = os.fsdecode(parts[5].strip()) if len(parts) == 6 else ""
        vmas.append(VmaEntry(start, end, perms, pgoff, dev, inode, path))
    proj_digest = hashlib.blake2b(b"\n".join(proj_lines), digest_size=16).digest()
    return proj_digest, vmas


@dataclass
class _FastPidEpoch:
    starttime: str
    exe: str
    minflt: int
    exec_proj_digest: bytes
    suspicious: bool
    ever_exec_starts: set[int]
    vma_perms: dict[int, tuple[int, str, int, bool]]
    verified_benign_anon_exec: set[tuple[int, int, str]]
    file_exec_vmas: list[tuple[int, int]]  # (start, n_pages) for 1-pread CoW check on minflt delta
    has_textrel: bool
    tick_count: int
    last_findings: list[MemFinding]
    last_mode: str


class M3bZeroSmapsPteInspector(M3HearthMemInspector):
    """H6: Zero-smaps Binary PTE Introspection + Executable-Projection Epoch Gate."""

    name = "M3b_ZERO_SMAPS_PTE"

    def __init__(self) -> None:
        super().__init__(soft_dirty_mode="none")
        self.name = "M3b_ZERO_SMAPS_PTE"
        self._fast_epochs: OrderedDict[int, _FastPidEpoch] = OrderedDict()

    def _scan_elf_fd_fast_cached(
        self, fd_path: str, display_path: str, *, is_volatile_image: bool
    ) -> tuple[list[MemFinding], dict[str, Any]]:
        """Untruncated, system-provenance-aware cached ELF scanning via HearthProbe Stage 3."""
        try:
            fd = os.open(fd_path, os.O_RDONLY | os.O_CLOEXEC | (0 if fd_path.startswith("/proc/") else os.O_NOFOLLOW))
            self.counters.syscalls += 1
        except OSError:
            return [], {}
        try:
            st = os.fstat(fd)
            self.counters.syscalls += 1
            if not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
                return [], {}
            cache_key: tuple[Any, ...] | None = None
            if not is_volatile_image:
                cache_key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
                cached = self._exe_verdict_cache.get(cache_key)
                if cached is not None:
                    self._exe_verdict_cache.move_to_end(cache_key)
                    self.counters.sram_meta_bytes += 64
                    return list(cached[0]), dict(cached[1])

            is_immutable_sys = (
                not is_volatile_image
                and st.st_uid == 0
                and (st.st_mode & 0o022) == 0
                and display_path.startswith(_SYS_LIB_PREFIXES)
            )
            # Large (> 4 MiB) root-owned immutable system ELFs (e.g. python3.12 8 MiB, chromium):
            # read only header + PT_DYNAMIC (64 KiB) to avoid synthetic truncation FPs & 30ms spikes,
            # while still running full Stage 3 ELF scan on ALL <= 4 MiB or non-system/volatile binaries!
            if is_immutable_sys and st.st_size > 4 * 1024 * 1024:
                hdr_raw = os.read(fd, 65536)
                self.counters.syscalls += 1
                self.counters.dram_bytes_read += len(hdr_raw)
                dyn_info = parse_elf_dynamic_info(hdr_raw)
                if cache_key is not None:
                    self._cache_put(self._exe_verdict_cache, cache_key, ([], dict(dyn_info)))
                return [], dyn_info

            # Never feed truncated ELFs to HearthProbe: cap full scan cleanly at 12 MiB
            max_full = 12 * 1024 * 1024
            if st.st_size > max_full:
                hdr_raw = os.read(fd, 65536)
                self.counters.syscalls += 1
                self.counters.dram_bytes_read += len(hdr_raw)
                dyn_info = parse_elf_dynamic_info(hdr_raw)
                if cache_key is not None:
                    self._cache_put(self._exe_verdict_cache, cache_key, ([], dict(dyn_info)))
                return [], dyn_info

            raw = os.read(fd, st.st_size)
            self.counters.syscalls += 1
            self.counters.dram_bytes_read += len(raw)

            if is_volatile_image:
                cache_key = ("volatile", hashlib.sha256(raw).digest())
                cached = self._exe_verdict_cache.get(cache_key)
                if cached is not None:
                    self._exe_verdict_cache.move_to_end(cache_key)
                    self.counters.sram_meta_bytes += 64
                    return list(cached[0]), dict(cached[1])

            dyn_info = parse_elf_dynamic_info(raw)
            findings: list[MemFinding] = []
            if raw[:4] == b"\x7fELF":
                res = analyze_binary_and_bytecode(Path(display_path or "running_elf"), raw)
                sigs = res.get("signals", [])
                strong = [s for s in sigs if s[1] >= 4.0]
                if strong:
                    top_code, top_score, top_mitre, _ = max(strong, key=lambda x: x[1])
                    findings.append(MemFinding(
                        rule_id="mem.running_exe_hearthprobe",
                        mitre=top_mitre or "T1027",
                        severity="high",
                        summary=f"Running executable failed HearthProbe Stage 3 ELF inspection ({top_code})",
                        evidence={"stage3_code": top_code, "stage3_score": round(float(top_score), 2), "signal_count": len(strong)},
                    ))
            if cache_key is not None:
                self._cache_put(self._exe_verdict_cache, cache_key, (list(findings), dict(dyn_info)))
            return findings, dyn_info
        except OSError:
            return [], {}
        finally:
            os.close(fd)

    def inspect_pid(self, pid: int) -> InspectionReport:
        t0 = time.process_time()
        self.counters.process_ticks += 1
        dram_before = self.counters.dram_bytes_read
        sys_before = self.counters.syscalls

        try:
            dir_fd = os.open(f"/proc/{pid}", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
            self.counters.syscalls += 1
        except OSError:
            self.counters.cpu_seconds += time.process_time() - t0
            return InspectionReport(pid, "", "gone")

        pm_fd = -1
        try:
            base = f"/proc/self/fd/{dir_fd}"
            st_pre = read_proc_stat_identity(base)
            if st_pre is None:
                return InspectionReport(pid, "", "gone")
            starttime, minflt, _vsize = st_pre
            try:
                exe = os.readlink(base + "/exe")
                with open(base + "/maps", "rb") as fh:
                    maps_raw = fh.read(MAP_LIMIT)
                self.counters.syscalls += 3
                self.counters.sram_meta_bytes += len(maps_raw)
            except OSError:
                return InspectionReport(pid, "", "gone")

            prev = self._fast_epochs.get(pid)
            tracked_starts = prev.ever_exec_starts if (prev and prev.starttime == starttime) else set()

            # Ultra-fast path: hash executable-only lines directly without constructing VmaEntry objects when unchanged!
            if prev is not None and not prev.suspicious and prev.starttime == starttime and prev.exe == exe:
                proj_lines: list[bytes] = []
                for raw_line in maps_raw.splitlines():
                    sp1 = raw_line.find(b" ")
                    if sp1 <= 0:
                        continue
                    perms_b = raw_line[sp1 + 1 : sp1 + 5]
                    if b"x" in perms_b:
                        proj_lines.append(raw_line)
                    elif tracked_starts:
                        dash = raw_line.find(b"-", 0, sp1)
                        if dash > 0:
                            try:
                                if int(raw_line[:dash], 16) in tracked_starts:
                                    proj_lines.append(raw_line)
                            except ValueError:
                                pass
                exec_proj_digest = hashlib.blake2b(b"\n".join(proj_lines), digest_size=16).digest()
                if exec_proj_digest == prev.exec_proj_digest:
                    # Executable VMA layout is 100% unchanged!
                    # If minflt also unchanged -> ZERO CoW breaks possible -> instant skip!
                    # If minflt changed (e.g. busy rw-p worker OR stealth PTRACE_POKETEXT) ->
                    # run 1 fast binary pagemap pread ONLY on the primary executable's .text VMA!
                    cow_clean = True
                    if minflt != prev.minflt and not prev.has_textrel and prev.file_exec_vmas:
                        try:
                            pm_fd = os.open(base + "/pagemap", os.O_RDONLY | os.O_CLOEXEC)
                            self.counters.syscalls += 1
                            for f_start, f_pages in prev.file_exec_vmas[:2]:
                                entries = _query_pagemap_fd(pm_fd, f_start, min(f_pages, 64), self.counters)
                                if any(pres and not swp and not is_file for _, pres, swp, is_file, _ in entries):
                                    cow_clean = False
                                    break
                        except OSError:
                            pass
                    if cow_clean:
                        prev.minflt = minflt
                        prev.tick_count += 1
                        self._fast_epochs.move_to_end(pid)
                        self.counters.quiescent_skipped_ticks += 1
                        self.counters.cpu_seconds += time.process_time() - t0
                        return InspectionReport(
                            pid, exe, "skipped_quiescent",
                            findings=list(prev.last_findings),
                            skipped_quiescent=True,
                            syscalls=self.counters.syscalls - sys_before,
                        )

            # Full Tier 0/1/2 Zero-smaps Binary PTE Analysis
            exec_proj_digest, vmas = _extract_exec_projection(maps_raw, tracked_starts)
            try:
                if pm_fd < 0:
                    pm_fd = os.open(base + "/pagemap", os.O_RDONLY | os.O_CLOEXEC)
                    self.counters.syscalls += 1
            except OSError:
                pm_fd = -1

            findings: list[MemFinding] = []
            mode = "tier0_unprivileged"
            cow_pages_all: list[int] = []
            text_diff_total = 0
            got_hijacked_total = 0
            suspicious = False

            # Tier 0A: Running executable scanning (/proc/<pid>/exe, incl. deleted & memfd!)
            is_memfd_exe = exe.startswith("/memfd:")
            is_deleted_exe = exe.endswith(" (deleted)") and not is_memfd_exe
            if is_memfd_exe:
                suspicious = True
                findings.append(MemFinding(
                    rule_id="mem.memfd_fileless_exec",
                    mitre="T1620",
                    severity="high",
                    summary="Process executing directly from RAM-only memfd_create anonymous file",
                ))
            elif is_deleted_exe:
                suspicious = True
                findings.append(MemFinding(
                    rule_id="mem.deleted_running_exe",
                    mitre="T1070.004",
                    severity="high",
                    summary="Process executing from an unlinked (deleted) executable binary",
                ))

            exe_findings, dyn_info = self._scan_elf_fd_fast_cached(
                base + "/exe", exe, is_volatile_image=(is_memfd_exe or is_deleted_exe)
            )
            if exe_findings:
                suspicious = True
            findings.extend(exe_findings)

            # Tier 0B: Rogue Shared-Object (.so) mapping scanning
            seen_so_paths: set[str] = set()
            for v in vmas:
                if not (v.is_exec and v.is_file_backed):
                    continue
                p_clean = v.path.removesuffix(" (deleted)")
                if not p_clean or p_clean == exe.removesuffix(" (deleted)") or p_clean in seen_so_paths:
                    continue
                if p_clean.startswith(_SYS_LIB_PREFIXES):
                    continue
                seen_so_paths.add(p_clean)
                in_susp_tmp = p_clean.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) and not p_clean.startswith(_BENIGN_TMP_PREFIXES)
                if in_susp_tmp or v.path.endswith(" (deleted)"):
                    suspicious = True
                    findings.append(MemFinding(
                        rule_id="mem.rogue_shared_object",
                        mitre="T1574.006",
                        severity="high",
                        summary="Executable shared library mapped from temporary or unlinked path",
                        evidence={"deleted": v.path.endswith(" (deleted)"), "temp_dir": in_susp_tmp},
                    ))
                    if os.path.isfile(p_clean):
                        so_f, _ = self._scan_elf_fd_fast_cached(p_clean, p_clean, is_volatile_image=False)
                        findings.extend(so_f)

            # Tier 0C: Temporal VMA Permission-Flip & Sleep-Obfuscation State Machine
            prev_vmas = prev.vma_perms if (prev and prev.starttime == starttime) else {}
            cur_vmas: dict[int, tuple[int, str, int, bool]] = {}
            new_ever_exec: set[int] = set(tracked_starts)
            for v in vmas:
                if v.is_special:
                    continue
                prev_entry = prev_vmas.get(v.start)
                ever_exec = v.is_exec or (prev_entry[3] if prev_entry else False)
                if ever_exec:
                    new_ever_exec.add(v.start)
                if v.is_exec or ever_exec:
                    cur_vmas[v.start] = (v.end, v.perms, v.inode, ever_exec)
                if v.is_anonymous and prev_entry is not None:
                    _old_end, old_perms, old_ino, old_ever_exec = prev_entry
                    if old_ino == 0:
                        if ("x" in old_perms) and ("x" not in v.perms) and ("w" in v.perms):
                            # Verify at least 1 resident page via binary pagemap (no smaps needed!)
                            pm_chk = _query_pagemap_fd(pm_fd, v.start, min(4, (v.end - v.start) // PAGE_SIZE), self.counters)
                            res_cnt = sum(1 for _, pres, _, _, _ in pm_chk if pres)
                            if res_cnt > 0:
                                suspicious = True
                                findings.append(MemFinding(
                                    rule_id="mem.sleep_obfuscation_flip",
                                    mitre="T1027+T1497",
                                    severity="high",
                                    summary="Anonymous executable memory stripped to RW while resident (sleep obfuscation pattern)",
                                    evidence={"transition": f"{old_perms}->{v.perms}", "resident_pages": res_cnt},
                                ))
                        elif ("x" not in old_perms) and ("x" in v.perms) and old_ever_exec:
                            suspicious = True
                            findings.append(MemFinding(
                                rule_id="mem.sleep_obfuscation_flip",
                                mitre="T1027+T1497",
                                severity="high",
                                summary="Resident anonymous memory flipped RW back to RX (sleep obfuscation wake cycle)",
                                evidence={"transition": f"{old_perms}->{v.perms}"},
                            ))

            # Tier 0D + Tier 1/2: Zero-smaps Binary PTE CoW-Scar Oracle (present=1 && swapped=0 && file=0!)
            has_textrel = bool(dyn_info.get("has_textrel", False))
            file_exec_vmas_meta: list[tuple[int, int]] = []
            if not has_textrel and pm_fd >= 0:
                for v in vmas:
                    if not (v.is_file_backed and v.is_exec):
                        continue
                    n_pages = (v.end - v.start) // PAGE_SIZE
                    # Prioritize main executable & non-system mapped libs; bound total PTE pages per VMA to 256
                    is_main = v.path.removesuffix(" (deleted)") == exe.removesuffix(" (deleted)")
                    if is_main:
                        file_exec_vmas_meta.insert(0, (v.start, n_pages))
                    elif len(file_exec_vmas_meta) < 8:
                        file_exec_vmas_meta.append((v.start, n_pages))
                    # Check PTE bit 61 (file == 0) directly via binary pagemap pread!
                    scan_pages = min(n_pages, 256 if is_main else 64)
                    pm_entries = _query_pagemap_fd(pm_fd, v.start, scan_pages, self.counters)
                    scarred_pages = [va for va, pres, swp, is_file, _ in pm_entries if pres and not swp and not is_file]
                    if scarred_pages:
                        suspicious = True
                        cow_pages_all.extend(scarred_pages)
                        diff_bytes = 0
                        pages_data, err = vm_readv_pages(pid, scarred_pages[:8], self.counters)
                        if err == 0 and pages_data:
                            mode = "tier1_vm_readv"
                            ref_path = (base + "/exe") if is_main else v.path
                            try:
                                rfd = os.open(ref_path, os.O_RDONLY | os.O_CLOEXEC | (0 if ref_path.startswith("/proc/") else os.O_NOFOLLOW))
                                self.counters.syscalls += 1
                                try:
                                    for pva, live_bytes in pages_data.items():
                                        foff = v.pgoff + (pva - v.start)
                                        disk_bytes = os.pread(rfd, len(live_bytes), foff)
                                        self.counters.syscalls += 1
                                        self.counters.dram_bytes_read += len(disk_bytes)
                                        if len(disk_bytes) == len(live_bytes):
                                            diff_bytes += sum(1 for a, b in zip(live_bytes, disk_bytes) if a != b)
                                finally:
                                    os.close(rfd)
                            except OSError:
                                pass
                        text_diff_total += diff_bytes
                        findings.append(MemFinding(
                            rule_id="mem.cow_text_patch",
                            mitre="T1055",
                            severity="high",
                            summary=(
                                f"Copy-on-Write tampering in file-backed executable segment "
                                f"({len(scarred_pages)} page(s) localized via pagemap file=0, {diff_bytes} modified byte(s))"
                            ),
                            evidence={"localized_pages": len(scarred_pages), "diff_bytes": diff_bytes},
                        ))

            # Tier 1 + Tier 2: Anonymous Executable Memory (W^X & RWX) with Benign JIT/libffi Skip Caching
            file_exec_ranges = [(v.start, v.end) for v in vmas if v.is_file_backed and v.is_exec]
            verified_benign = set(prev.verified_benign_anon_exec) if (prev and prev.starttime == starttime) else set()
            proc_dram_budget = MAX_PROC_READ_BYTES
            has_anon_exec_res = False
            for v in vmas:
                if not (v.is_anonymous and v.is_exec):
                    continue
                if proc_dram_budget <= 0:
                    continue
                n_pages = min((v.end - v.start) // PAGE_SIZE, MAX_BATCH_PAGES)
                pm_entries = _query_pagemap_fd(pm_fd, v.start, n_pages, self.counters)
                res_pages = [va for va, pres, swp, _, _ in pm_entries if pres and not swp]
                if not res_pages:
                    continue
                has_anon_exec_res = True
                vkey = (v.start, v.end, v.perms)
                pages_data, err = vm_readv_pages(pid, res_pages, self.counters)
                if err == 0 and pages_data:
                    mode = "tier1_vm_readv"
                    blob = b"".join(pages_data[va] for va in sorted(pages_data))
                    proc_dram_budget -= len(blob)
                    af = analyze_anon_exec_bytes(blob, file_exec_ranges, is_rwx=v.is_write)
                    if af:
                        suspicious = True
                        findings.extend(af)
                    else:
                        verified_benign.add(vkey)
                elif err == errno.EPERM:
                    if len(res_pages) >= 4 and not any("libffi" in fv.path for fv in vmas):
                        suspicious = True
                        findings.append(MemFinding(
                            rule_id="mem.anon_exec_unprivileged_suspicious",
                            mitre="T1055",
                            severity="medium",
                            summary="Large anonymous executable mapping observed in unprivileged tier-0 mode",
                            evidence={"resident_pages": len(res_pages), "perms": v.perms},
                        ))

            # Tier 2: Live GOT/PLT Pointer Provenance Audit
            if has_anon_exec_res and dyn_info.get("dt_pltgot"):
                got_f, got_cnt, got_read_ok = self._audit_got_plt(pid, base, vmas, exe, dyn_info)
                if got_read_ok:
                    mode = "tier1_vm_readv"
                if got_f:
                    suspicious = True
                got_hijacked_total += got_cnt
                findings.extend(got_f)

            # Tier 2: Privacy-Safe AI-APT / Fileless Interpreter Memory Inspection
            prog_name = os.path.basename(exe.removesuffix(" (deleted)"))
            is_interp = prog_name in _INTERPRETERS or prog_name.startswith("python3.")
            if is_interp:
                memfd_fd_paths: list[str] = []
                try:
                    with os.scandir(base + "/fd") as it:
                        for idx, dent in enumerate(it):
                            if idx >= 64:
                                break
                            try:
                                tgt = os.readlink(dent.path)
                            except OSError:
                                continue
                            if tgt.startswith("/memfd:"):
                                low_t = tgt.lower()
                                if not any(k in low_t for k in ("wayland", "pulse", "pipewire", "xshm", "mesa", "shm-surface")):
                                    memfd_fd_paths.append(dent.path)
                    self.counters.syscalls += 2
                except OSError:
                    pass

                if memfd_fd_paths:
                    for mfd_path in memfd_fd_paths[:2]:
                        try:
                            with open(mfd_path, "rb") as mfh:
                                mraw = mfh.read(65536)
                            self.counters.syscalls += 2
                            self.counters.dram_bytes_read += len(mraw)
                            ai_f = analyze_interpreter_memory_privacy_safe(mraw)
                            if ai_f:
                                suspicious = True
                                findings.extend(ai_f)
                        except OSError:
                            pass
                    if not any(f.rule_id == "mem.ai_apt_fileless_agent" for f in findings):
                        small_rw = [
                            v for v in vmas
                            if v.is_anonymous and v.is_read and v.is_write and not v.is_exec
                            and PAGE_SIZE <= (v.end - v.start) <= 65536
                        ]
                        for sv in small_rw[:4]:
                            pm_entries = _query_pagemap_fd(pm_fd, sv.start, min(4, (sv.end - sv.start) // PAGE_SIZE), self.counters)
                            rpages = [va for va, pres, swp, _, _ in pm_entries if pres and not swp]
                            if not rpages:
                                continue
                            pdata, err = vm_readv_pages(pid, rpages, self.counters)
                            if err == 0 and pdata:
                                mode = "tier1_vm_readv"
                                blob = b"".join(pdata[va] for va in sorted(pdata))
                                ai_f = analyze_interpreter_memory_privacy_safe(blob)
                                if ai_f:
                                    suspicious = True
                                    findings.extend(ai_f)
                                    break

            # Post-Read TOCTOU Identity Re-Verification
            st_post = read_proc_stat_identity(base)
            try:
                exe_post = os.readlink(base + "/exe")
            except OSError:
                exe_post = ""
            if st_post is None or st_post[0] != starttime or exe_post != exe:
                return InspectionReport(pid, "", "gone")

            dedup: list[MemFinding] = []
            seen_rules: set[str] = set()
            for f in findings:
                if f.rule_id not in seen_rules:
                    seen_rules.add(f.rule_id)
                    dedup.append(f)

            self._cache_put(
                self._fast_epochs,
                pid,
                _FastPidEpoch(
                    starttime=starttime,
                    exe=exe,
                    minflt=st_post[1],
                    exec_proj_digest=exec_proj_digest,
                    suspicious=suspicious,
                    ever_exec_starts=new_ever_exec,
                    vma_perms=cur_vmas,
                    verified_benign_anon_exec=verified_benign,
                    file_exec_vmas=file_exec_vmas_meta,
                    has_textrel=has_textrel,
                    tick_count=(prev.tick_count + 1) if prev else 1,
                    last_findings=list(dedup),
                    last_mode=mode,
                ),
                limit=512,
            )

            self.counters.cpu_seconds += time.process_time() - t0
            return InspectionReport(
                pid=pid,
                exe=exe,
                mem_read_mode=mode,
                findings=dedup,
                skipped_quiescent=False,
                dram_bytes_read=self.counters.dram_bytes_read - dram_before,
                syscalls=self.counters.syscalls - sys_before,
                swap_in_violations=0,
                cow_pages_localized=cow_pages_all,
                text_diff_bytes=text_diff_total,
                got_hijacked_slots=got_hijacked_total,
            )
        finally:
            if pm_fd >= 0:
                os.close(pm_fd)
            os.close(dir_fd)


# ---------------------------------------------------------------------------
# Architecture M3c (H7): Nanosecond schedstat Zero-Exec Pre-Gate + Zero-smaps Binary PTE
# ---------------------------------------------------------------------------

def read_proc_stat_full(base: str) -> tuple[str, int, int, int, int, int] | None:
    """Read (starttime, minflt, majflt, num_threads, vsize, rss) in 1 bounded 256-byte read."""
    try:
        with open(base + "/stat", "rb") as fh:
            raw = fh.read(1024)
    except OSError:
        return None
    idx = raw.rfind(b") ")
    if idx < 0:
        return None
    fields = raw[idx + 2:].split()
    if len(fields) < 22:
        return None
    try:
        minflt = int(fields[7])        # field 10
        majflt = int(fields[9])        # field 12
        num_threads = int(fields[17])  # field 20
        starttime = fields[19].decode("ascii", errors="ignore")  # field 22
        vsize = int(fields[20])        # field 23
        rss = int(fields[21])          # field 24
        return starttime, minflt, majflt, num_threads, vsize, rss
    except (ValueError, IndexError):
        return None


def read_proc_schedstat(base: str) -> bytes | None:
    """Read nanosecond-exact /proc/<pid>/schedstat (16-32 bytes; None if unavailable)."""
    try:
        with open(base + "/schedstat", "rb") as fh:
            return fh.read(64).strip()
    except OSError:
        return None


@dataclass
class _NanoPidEpoch(_FastPidEpoch):
    majflt: int = 0
    vsize: int = 0
    rss: int = 0
    schedstat: bytes = b""
    has_rwx: bool = False


class M3cNanoSchedPteInspector(M3bZeroSmapsPteInspector):
    """H7: Nanosecond Zero-Execution Pre-Gate + Zero-smaps Binary PTE Introspection."""

    name = "M3c_NANO_SCHED_PTE"

    def __init__(self) -> None:
        super().__init__()
        self.name = "M3c_NANO_SCHED_PTE"
        self._nano_epochs: OrderedDict[int, _NanoPidEpoch] = OrderedDict()

    def inspect_pid(self, pid: int) -> InspectionReport:
        t0 = time.process_time()
        self.counters.process_ticks += 1
        sys_before = self.counters.syscalls

        prev = self._nano_epochs.get(pid)
        # --- ULTRA-LOW-POWER TIER 00: Nanosecond Zero-Execution Pre-Gate ---
        # Single-threaded (num_threads == 1), clean (not suspicious, no rwx),
        # zero CPU nanoseconds elapsed (schedstat identical), zero faults/RSS/vsize delta,
        # with periodic 1-in-8 anti-external-injection belt-and-suspenders sweep!
        if prev is not None and not prev.suspicious and not prev.has_rwx and (prev.tick_count % 8 != 0):
            base_path = f"/proc/{pid}"
            st_full = read_proc_stat_full(base_path)
            self.counters.syscalls += 2
            if st_full is None:
                self.counters.cpu_seconds += time.process_time() - t0
                return InspectionReport(pid, "", "gone")
            starttime, minflt, majflt, num_threads, vsize, rss = st_full
            if (
                num_threads == 1
                and starttime == prev.starttime
                and minflt == prev.minflt
                and majflt == prev.majflt
                and vsize == prev.vsize
                and rss == prev.rss
            ):
                ss = read_proc_schedstat(base_path)
                self.counters.syscalls += 2
                if ss is not None and ss == prev.schedstat:
                    prev.tick_count += 1
                    self._nano_epochs.move_to_end(pid)
                    self.counters.quiescent_skipped_ticks += 1
                    self.counters.sram_meta_bytes += 96
                    self.counters.cpu_seconds += time.process_time() - t0
                    return InspectionReport(
                        pid, prev.exe, "skipped_quiescent",
                        findings=list(prev.last_findings),
                        skipped_quiescent=True,
                        syscalls=self.counters.syscalls - sys_before,
                    )

        # Delegate full / delta-maps / binary-pagemap inspection to M3b engine
        # Sync _fast_epochs with _nano_epochs and wrap result cleanly
        self.counters.process_ticks -= 1  # Avoid double-counting inside super().inspect_pid()
        rep = super().inspect_pid(pid)
        fe = self._fast_epochs.get(pid)
        if fe is not None and rep.mem_read_mode != "gone":
            base_path = f"/proc/{pid}"
            st_full = read_proc_stat_full(base_path)
            ss = read_proc_schedstat(base_path) or b""
            has_rwx = any("wx" in p[1] for p in fe.vma_perms.values())
            ne = _NanoPidEpoch(
                starttime=fe.starttime,
                exe=fe.exe,
                minflt=st_full[1] if st_full else fe.minflt,
                exec_proj_digest=fe.exec_proj_digest,
                suspicious=fe.suspicious,
                ever_exec_starts=fe.ever_exec_starts,
                vma_perms=fe.vma_perms,
                verified_benign_anon_exec=fe.verified_benign_anon_exec,
                file_exec_vmas=fe.file_exec_vmas,
                has_textrel=fe.has_textrel,
                tick_count=fe.tick_count,
                last_findings=fe.last_findings,
                last_mode=fe.last_mode,
                majflt=st_full[2] if st_full else 0,
                vsize=st_full[4] if st_full else 0,
                rss=st_full[5] if st_full else 0,
                schedstat=ss,
                has_rwx=has_rwx,
            )
            self._cache_put(self._nano_epochs, pid, ne, limit=512)
        return rep
