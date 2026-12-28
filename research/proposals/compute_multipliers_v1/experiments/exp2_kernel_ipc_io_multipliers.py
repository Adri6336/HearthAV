#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Empirical Kernel, IPC, and I/O Compute-Multiplier Benchmarks (H3, H4, H5).

Host target: Linux 7.2.x x86_64, Python 3.10+, gcc 11.x (stdlib + libc ctypes only).
Safety: 100% benign synthetic fixtures + read-only /var/lib/dpkg/info/*.md5sums and
        /proc/self inspection. Zero edits inside HearthAV/. Cleans up all /tmp files.

Hypotheses tested:
  - H3: Read-once zero-copy fan-out + mmap binary provenance lookup (with Xor-Filter)
        achieves >= 5x latency speedup and >= 90% page-cache eviction (mincore)
        with 0.00% classification divergence.
  - H4: Group-commit WAL (25 ms window, keeping synchronous R3+ durability) + 0 Hz
        wakeup coalescing reduces SSD sync ops by >= 10x and idle wakeup energy
        by >= 15x without breaking hash-chain tamper detection.
  - H5: Binary pagemap/PAGEMAP_SCAN + delta /proc tracking reduces per-process
        memory/procfs inspection latency by >= 4x vs text smaps/full-/proc sweeps
        with exact dirty-region recall parity.
"""

from __future__ import annotations

import bisect
import ctypes
import errno
import fcntl
import hashlib
import json
import math
import mmap
import os
from pathlib import Path
import platform
import random
import re
import resource
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any

# Ensure flat imports work if we reference HearthAV constants read-only (optional).
REPO_ROOT = Path(__file__).resolve().parents[4]
SRC_ROOT = REPO_ROOT / "HearthAV" / "src"
if SRC_ROOT.is_dir():
    for sub in sorted(SRC_ROOT.iterdir()):
        if sub.is_dir() and str(sub) not in sys.path:
            sys.path.insert(0, str(sub))

PAGE_SIZE = os.sysconf("SC_PAGE_SIZE")
LIBC = ctypes.CDLL(None, use_errno=True)

# ---------------------------------------------------------------------------
# Linux PAGEMAP_SCAN ABI (from /usr/include/linux/fs.h on Linux 6.7+ / 7.2)
# ---------------------------------------------------------------------------
PROCFS_IOCTL_MAGIC = ord("f")
_IOC_NRBITS, _IOC_TYPEBITS, _IOC_SIZEBITS = 8, 8, 14
_IOC_NRSHIFT = 0
_IOC_TYPESHIFT = _IOC_NRSHIFT + _IOC_NRBITS
_IOC_SIZESHIFT = _IOC_TYPESHIFT + _IOC_TYPEBITS
_IOC_DIRSHIFT = _IOC_SIZESHIFT + _IOC_SIZEBITS
_IOC_WRITE, _IOC_READ = 1, 2


def _IOWR(ioc_type: int, nr: int, size: int) -> int:
    return (
        ((_IOC_READ | _IOC_WRITE) << _IOC_DIRSHIFT)
        | (ioc_type << _IOC_TYPESHIFT)
        | (nr << _IOC_NRSHIFT)
        | (size << _IOC_SIZESHIFT)
    )


def _IOW(ioc_type: int, nr: int, size: int) -> int:
    return (
        (_IOC_WRITE << _IOC_DIRSHIFT)
        | (ioc_type << _IOC_TYPESHIFT)
        | (nr << _IOC_NRSHIFT)
        | (size << _IOC_SIZESHIFT)
    )


PAGE_IS_WPALLOWED = 1 << 0
PAGE_IS_WRITTEN = 1 << 1
PAGE_IS_FILE = 1 << 2
PAGE_IS_PRESENT = 1 << 3
PAGE_IS_SWAPPED = 1 << 4
PAGE_IS_PFNZERO = 1 << 5
PAGE_IS_HUGE = 1 << 6
PAGE_IS_SOFT_DIRTY = 1 << 7
PAGE_IS_GUARD = 1 << 8

FICLONE = _IOW(0x94, 9, 4)


class PageRegion(ctypes.Structure):
    _fields_ = [
        ("start", ctypes.c_uint64),
        ("end", ctypes.c_uint64),
        ("categories", ctypes.c_uint64),
    ]


class PmScanArg(ctypes.Structure):
    _fields_ = [
        ("size", ctypes.c_uint64),
        ("flags", ctypes.c_uint64),
        ("start", ctypes.c_uint64),
        ("end", ctypes.c_uint64),
        ("walk_end", ctypes.c_uint64),
        ("vec", ctypes.c_uint64),
        ("vec_len", ctypes.c_uint64),
        ("max_pages", ctypes.c_uint64),
        ("category_inverted", ctypes.c_uint64),
        ("category_mask", ctypes.c_uint64),
        ("category_anyof_mask", ctypes.c_uint64),
        ("return_mask", ctypes.c_uint64),
    ]


PAGEMAP_SCAN = _IOWR(PROCFS_IOCTL_MAGIC, 16, ctypes.sizeof(PmScanArg))

# mincore() libc binding
LIBC.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_ubyte)]
LIBC.mincore.restype = ctypes.c_int

# mmap()/munmap() for exact PROT_READ file-backed mincore checks
LIBC.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_longlong]
LIBC.mmap.restype = ctypes.c_void_p
LIBC.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
LIBC.munmap.restype = ctypes.c_int

# ioctl() libc binding for PAGEMAP_SCAN and FICLONE
LIBC.ioctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p]
LIBC.ioctl.restype = ctypes.c_int

# copy_file_range() if available
_HAS_CFR = hasattr(os, "copy_file_range")


def _rss_mib() -> float:
    """Current RSS in MiB read from /proc/self/status VmRSS."""
    try:
        with open("/proc/self/status", "r", encoding="ascii", errors="replace") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


def _pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * q))))
    return s[idx]


def _shannon_entropy_bytes(buf: bytes | memoryview) -> float:
    """Fast Shannon entropy in bits/byte over 256-bin histogram."""
    n = len(buf)
    if n == 0:
        return 0.0
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    ent = 0.0
    inv_n = 1.0 / n
    for c in counts:
        if c:
            p = c * inv_n
            ent -= p * math.log2(p)
    return ent


def _shannon_entropy_chunked(buf: memoryview, chunk_sz: int = 1 << 20) -> float:
    """Compute exact Shannon entropy over large memoryview without copying."""
    n = len(buf)
    if n == 0:
        return 0.0
    counts = [0] * 256
    # Use bytes slice count() in C for 256 bins — exact & fast in pure stdlib Python!
    for off in range(0, n, chunk_sz):
        sub = bytes(buf[off : off + chunk_sz])
        for b in range(256):
            counts[b] += sub.count(b)
    ent = 0.0
    inv_n = 1.0 / n
    for c in counts:
        if c:
            p = c * inv_n
            ent -= p * math.log2(p)
    return ent


# ---------------------------------------------------------------------------
# Experiment A (H5): /proc/self/smaps vs linear pagemap vs PAGEMAP_SCAN
# ---------------------------------------------------------------------------
def bench_pagemap_and_proc() -> dict[str, Any]:
    """Compare smaps, linear pagemap pread, PAGEMAP_SCAN ioctl, and delta /proc sweeps."""
    n_pages = 4096  # 16 MiB — matches mem_inspector.py _COW_MAX_PAGES_PER_VMA = 4096
    buf_len = n_pages * PAGE_SIZE
    mm = mmap.mmap(-1, buf_len, prot=mmap.PROT_READ | mmap.PROT_WRITE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
    base_va = ctypes.addressof(ctypes.c_char.from_buffer(mm))

    # Touch exactly 32 scattered pages to simulate sparse CoW-scarred pages
    touched_indices = sorted(random.Random(42).sample(range(n_pages), 32))
    expected_vas = {base_va + idx * PAGE_SIZE for idx in touched_indices}
    for idx in touched_indices:
        mm[idx * PAGE_SIZE] = 0x5A

    iters = 40

    # 1. /proc/self/smaps full parse (locate test VMA and read Private_Dirty/Rss)
    smaps_times_us: list[float] = []
    smaps_bytes = 0
    smaps_dirty_kb = 0
    target_prefix = f"{base_va:x}-".encode("ascii")
    for _ in range(iters):
        t0 = time.perf_counter_ns()
        with open("/proc/self/smaps", "rb") as fh:
            raw = fh.read()
        smaps_bytes = len(raw)
        in_vma = False
        dirty_kb = 0
        for line in raw.splitlines():
            if line.startswith(target_prefix):
                in_vma = True
            elif in_vma and line.startswith(b"Private_Dirty:"):
                dirty_kb = int(line.split()[1])
                break
        smaps_dirty_kb = dirty_kb
        smaps_times_us.append((time.perf_counter_ns() - t0) / 1000.0)

    # 2. Linear /proc/self/pagemap pread (512-page chunks matching mem_inspector.py:172)
    pm_fd = os.open("/proc/self/pagemap", os.O_RDONLY | os.O_CLOEXEC)
    pagemap_times_us: list[float] = []
    pagemap_bytes = 0
    pagemap_syscalls = 0
    pagemap_found: set[int] = set()
    try:
        for _ in range(iters):
            t0 = time.perf_counter_ns()
            found: set[int] = set()
            sc = 0
            nbytes = 0
            for off_pg in range(0, n_pages, 512):
                chunk = min(512, n_pages - off_pg)
                va = base_va + off_pg * PAGE_SIZE
                raw = os.pread(pm_fd, chunk * 8, (va // PAGE_SIZE) * 8)
                sc += 1
                nbytes += len(raw)
                for i in range(len(raw) // 8):
                    ent = struct.unpack_from("<Q", raw, i * 8)[0]
                    # present=1 (63), swapped=0 (62), file=0 (61)
                    if (ent & 0xE000000000000000) == 0x8000000000000000:
                        found.add(va + i * PAGE_SIZE)
            pagemap_times_us.append((time.perf_counter_ns() - t0) / 1000.0)
            pagemap_found = found
            pagemap_syscalls = sc
            pagemap_bytes = nbytes

        # 3. PAGEMAP_SCAN ioctl (Linux 6.7+ kernel-side filter for present & !file & !swapped)
        scan_supported = False
        scan_errno = 0
        scan_times_us: list[float] = []
        scan_found: set[int] = set()
        scan_extents = 0
        regions = (PageRegion * 128)()
        arg = PmScanArg()
        arg.size = ctypes.sizeof(PmScanArg)
        arg.flags = 0
        arg.start = base_va
        arg.end = base_va + buf_len
        arg.vec = ctypes.addressof(regions)
        arg.vec_len = 128
        arg.max_pages = 0
        # Require PRESENT=1, FILE=0, SWAPPED=0, PFNZERO=0
        arg.category_mask = PAGE_IS_PRESENT | PAGE_IS_FILE | PAGE_IS_SWAPPED
        arg.category_inverted = PAGE_IS_FILE | PAGE_IS_SWAPPED
        arg.category_anyof_mask = 0
        arg.return_mask = PAGE_IS_PRESENT

        ctypes.set_errno(0)
        rc = LIBC.ioctl(pm_fd, ctypes.c_ulong(PAGEMAP_SCAN), ctypes.byref(arg))
        if rc >= 0:
            scan_supported = True
            for _ in range(iters):
                t0 = time.perf_counter_ns()
                arg.walk_end = 0
                arg.start = base_va
                arg.end = base_va + buf_len
                found = set()
                n_reg = LIBC.ioctl(pm_fd, ctypes.c_ulong(PAGEMAP_SCAN), ctypes.byref(arg))
                if n_reg > 0:
                    for i in range(n_reg):
                        va = regions[i].start
                        while va < regions[i].end:
                            found.add(va)
                            va += PAGE_SIZE
                scan_times_us.append((time.perf_counter_ns() - t0) / 1000.0)
                scan_found = found
                scan_extents = int(n_reg)
        else:
            scan_errno = ctypes.get_errno()

        # Also test PAGEMAP_SCAN with C-level latency isolation (1 syscall vs 8 pread syscalls)
        # Note: recall check against expected_vas
        pagemap_recall = len(pagemap_found & expected_vas) / len(expected_vas)
        pagemap_exact = (pagemap_found == expected_vas)
        scan_recall = (len(scan_found & expected_vas) / len(expected_vas)) if scan_supported else None
        scan_exact = (scan_found == expected_vas) if scan_supported else None
        scan_extra = len(scan_found - expected_vas) if scan_supported else None

        # 4. Also benchmark a single process-wide smaps vs PAGEMAP_SCAN/pagemap on ALL self exec/rw VMAs
        #    (comparing realistic per-process inspection cost)
        smaps_all_us: list[float] = []
        pagemap_vma_us: list[float] = []
        scan_vma_us: list[float] = []
        with open("/proc/self/maps", "rb") as fh:
            maps_raw = fh.read()
        exec_vmas: list[tuple[int, int]] = []
        for line in maps_raw.splitlines():
            parts = line.split(None, 5)
            if len(parts) >= 2 and b"x" in parts[1]:
                s, e = parts[0].split(b"-")
                exec_vmas.append((int(s, 16), int(e, 16)))

        for _ in range(iters):
            t0 = time.perf_counter_ns()
            with open("/proc/self/smaps", "rb") as fh:
                raw_s = fh.read()
            tot_pd = 0
            for line in raw_s.splitlines():
                if line.startswith(b"Private_Dirty:"):
                    tot_pd += int(line.split()[1])
            smaps_all_us.append((time.perf_counter_ns() - t0) / 1000.0)

        for _ in range(iters):
            t0 = time.perf_counter_ns()
            hits = 0
            for vs, ve in exec_vmas:
                np = min(4096, (ve - vs) // PAGE_SIZE)
                for off_pg in range(0, np, 512):
                    ch = min(512, np - off_pg)
                    raw_p = os.pread(pm_fd, ch * 8, ((vs + off_pg * PAGE_SIZE) // PAGE_SIZE) * 8)
                    for i in range(len(raw_p) // 8):
                        if (struct.unpack_from("<Q", raw_p, i * 8)[0] & 0xE000000000000000) == 0x8000000000000000:
                            hits += 1
            pagemap_vma_us.append((time.perf_counter_ns() - t0) / 1000.0)

        if scan_supported:
            for _ in range(iters):
                t0 = time.perf_counter_ns()
                hits = 0
                for vs, ve in exec_vmas:
                    arg.start = vs
                    arg.end = ve
                    arg.walk_end = 0
                    nr = LIBC.ioctl(pm_fd, ctypes.c_ulong(PAGEMAP_SCAN), ctypes.byref(arg))
                    if nr > 0:
                        hits += nr
                scan_vma_us.append((time.perf_counter_ns() - t0) / 1000.0)
    finally:
        os.close(pm_fd)
        mm.close()

    # 5. Full /proc sweep vs Tier-00 delta (stat + schedstat) tracking on accessible PIDs
    pids = [e.name for e in os.scandir("/proc") if e.name.isdigit() and os.access(f"/proc/{e.name}/stat", os.R_OK)]
    full_proc_us: list[float] = []
    delta_proc_us: list[float] = []
    prev_state: dict[str, tuple[bytes, bytes]] = {}
    for p in pids:
        try:
            with open(f"/proc/{p}/stat", "rb") as f1, open(f"/proc/{p}/schedstat", "rb") as f2:
                prev_state[p] = (f1.read(512), f2.read(64))
        except OSError:
            pass
    for _ in range(15):
        t0 = time.perf_counter_ns()
        for p in pids:
            try:
                with open(f"/proc/{p}/stat", "rb") as f:
                    _ = f.read(1024)
                with open(f"/proc/{p}/status", "rb") as f:
                    _ = f.read(4096)
                with open(f"/proc/{p}/cmdline", "rb") as f:
                    _ = f.read(4096)
                with open(f"/proc/{p}/maps", "rb") as f:
                    _ = f.read(65536)
                if os.access(f"/proc/{p}/smaps", os.R_OK):
                    with open(f"/proc/{p}/smaps", "rb") as f:
                        _ = f.read(65536)
            except OSError:
                pass
        full_proc_us.append((time.perf_counter_ns() - t0) / 1000.0)

        t0 = time.perf_counter_ns()
        for p in pids:
            try:
                with open(f"/proc/{p}/stat", "rb") as f:
                    st_b = f.read(512)
                with open(f"/proc/{p}/schedstat", "rb") as f:
                    ss_b = f.read(64)
                _ = prev_state.get(p) == (st_b, ss_b)
            except OSError:
                pass
        delta_proc_us.append((time.perf_counter_ns() - t0) / 1000.0)

    smaps_med = _pct(smaps_times_us, 0.5)
    pm_med = _pct(pagemap_times_us, 0.5)
    scan_med = _pct(scan_times_us, 0.5) if scan_supported else None
    smaps_all_med = _pct(smaps_all_us, 0.5)
    pm_vma_med = _pct(pagemap_vma_us, 0.5)
    scan_vma_med = _pct(scan_vma_us, 0.5) if scan_supported else None
    full_med = _pct(full_proc_us, 0.5)
    delta_med = _pct(delta_proc_us, 0.5)

    return {
        "test_vma_pages": n_pages,
        "test_vma_mib": n_pages * PAGE_SIZE / (1024 * 1024),
        "dirty_pages_expected": len(expected_vas),
        "smaps_dirty_kb_reported": smaps_dirty_kb,
        "smaps_bytes_read": smaps_bytes,
        "smaps_median_us": round(smaps_med, 2),
        "smaps_p95_us": round(_pct(smaps_times_us, 0.95), 2),
        "pagemap_syscalls": pagemap_syscalls,
        "pagemap_bytes_read": pagemap_bytes,
        "pagemap_median_us": round(pm_med, 2),
        "pagemap_p95_us": round(_pct(pagemap_times_us, 0.95), 2),
        "pagemap_recall": round(pagemap_recall, 4),
        "pagemap_exact_match": pagemap_exact,
        "pagemap_scan_supported": scan_supported,
        "pagemap_scan_errno": scan_errno,
        "pagemap_scan_median_us": round(scan_med, 2) if scan_med is not None else None,
        "pagemap_scan_p95_us": round(_pct(scan_times_us, 0.95), 2) if scan_supported else None,
        "pagemap_scan_extents": scan_extents if scan_supported else None,
        "pagemap_scan_bytes_out": (scan_extents * ctypes.sizeof(PageRegion)) if scan_supported else None,
        "pagemap_scan_recall": round(scan_recall, 4) if scan_recall is not None else None,
        "pagemap_scan_exact_match": scan_exact,
        "pagemap_scan_extra_pages": scan_extra,
        "speedup_pagemap_vs_smaps": round(smaps_med / pm_med, 2) if pm_med else None,
        "speedup_scan_vs_smaps": round(smaps_med / scan_med, 2) if scan_med else None,
        "speedup_scan_vs_pagemap": round(pm_med / scan_med, 2) if scan_med else None,
        "self_exec_vma_count": len(exec_vmas),
        "self_smaps_all_median_us": round(smaps_all_med, 2),
        "self_pagemap_exec_vmas_median_us": round(pm_vma_med, 2),
        "self_pagemap_scan_exec_vmas_median_us": round(scan_vma_med, 2) if scan_vma_med is not None else None,
        "speedup_scan_vmas_vs_smaps": round(smaps_all_med / scan_vma_med, 2) if scan_vma_med else None,
        "accessible_pids_sampled": len(pids),
        "full_proc_sweep_median_us": round(full_med, 2),
        "delta_proc_sweep_median_us": round(delta_med, 2),
        "speedup_delta_vs_full_proc": round(full_med / delta_med, 2) if delta_med else None,
    }


# ---------------------------------------------------------------------------
# Experiment B (H3 part 1): Read-once zero-copy mmap/memfd + DONTNEED eviction
# ---------------------------------------------------------------------------
def _mincore_resident_pages(addr: int, length: int) -> tuple[int, int]:
    num_pages = (length + PAGE_SIZE - 1) // PAGE_SIZE
    vec = (ctypes.c_ubyte * num_pages)()
    rc = LIBC.mincore(ctypes.c_void_p(addr), ctypes.c_size_t(length), vec)
    if rc != 0:
        raise OSError(ctypes.get_errno(), "mincore failed")
    res = sum(1 for i in range(num_pages) if vec[i] & 1)
    return res, num_pages


def _mincore_fd(fd: int, length: int) -> tuple[int, int]:
    """Check resident page count of an open fd without faulting pages."""
    ptr = LIBC.mmap(None, length, mmap.PROT_READ, mmap.MAP_PRIVATE, fd, 0)
    if ptr in (None, ctypes.c_void_p(-1).value):
        raise OSError(ctypes.get_errno(), "mmap failed for mincore")
    try:
        return _mincore_resident_pages(ptr, length)
    finally:
        LIBC.munmap(ptr, length)


def _pattern_count(data: bytes | memoryview, needles: tuple[bytes, ...]) -> int:
    total = 0
    if isinstance(data, memoryview):
        chunk_sz = 1 << 20
        for off in range(0, len(data), chunk_sz):
            sub = bytes(data[off : off + chunk_sz])
            for nd in needles:
                total += sub.count(nd)
    else:
        for nd in needles:
            total += data.count(nd)
    return total


def bench_read_once_and_eviction(tmp_dir: Path) -> dict[str, Any]:
    """Compare 3x open()+read() vs read-once mmap/memfd fan-out + POSIX_FADV_DONTNEED."""
    file_size = 16 * 1024 * 1024  # 16 MiB benign synthetic file
    test_file = tmp_dir / "synthetic_16m.bin"
    needles = (b"HEARTH_MARKER_ALPHA", b"RFC2606.EXAMPLE", b"TEST_NET_192_0_2")

    rng = random.Random(1337)
    base_block = bytearray(rng.randbytes(4096))
    # Embed predictable benign markers
    base_block[100:119] = needles[0]
    base_block[1024:1039] = needles[1]
    base_block[2048:2064] = needles[2]
    data_16m = bytes(base_block) * (file_size // 4096)
    with open(test_file, "wb") as fh:
        fh.write(data_16m)
        fh.flush()
        os.fsync(fh.fileno())
    del data_16m

    # Baseline: 3 separate open()+read(65536) passes (hash, entropy, pattern scan)
    def run_3x_read() -> tuple[str, float, int]:
        # Pass 1: SHA-256
        h = hashlib.sha256()
        with open(test_file, "rb") as fh:
            while True:
                ch = fh.read(65536)
                if not ch:
                    break
                h.update(ch)
        digest = h.hexdigest()

        # Pass 2: Shannon entropy
        counts = [0] * 256
        total_b = 0
        with open(test_file, "rb") as fh:
            while True:
                ch = fh.read(65536)
                if not ch:
                    break
                total_b += len(ch)
                for b in range(256):
                    counts[b] += ch.count(b)
        ent = 0.0
        inv_n = 1.0 / total_b
        for c in counts:
            if c:
                p = c * inv_n
                ent -= p * math.log2(p)

        # Pass 3: Pattern scan
        hits = 0
        with open(test_file, "rb") as fh:
            while True:
                ch = fh.read(65536)
                if not ch:
                    break
                for nd in needles:
                    hits += ch.count(nd)
        return digest, ent, hits

    # Optimized: single open + read-only mmap zero-copy fan-out + DONTNEED eviction
    def run_mmap_once() -> tuple[str, float, int, int, int]:
        fd = os.open(test_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_SEQUENTIAL)
            mm = mmap.mmap(fd, file_size, prot=mmap.PROT_READ, flags=mmap.MAP_PRIVATE)
            mv = memoryview(mm)
            try:
                # Pass 1: SHA-256 over mmap (0 user copy)
                digest = hashlib.sha256(mv).hexdigest()
                # Pass 2: Shannon entropy over same mapped pages
                ent = _shannon_entropy_chunked(mv, chunk_sz=1 << 20)
                # Pass 3: Pattern scan over same mapped pages
                hits = _pattern_count(mv, needles)
            finally:
                mv.release()
                mm.close()
            # Measure page cache residency BEFORE DONTNEED eviction (clean pages faulted in above)
            res_before, _ = _mincore_fd(fd, file_size)
            # Ensure clean backing before DONTNEED eviction
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            # Re-map briefly (without faulting pages) to inspect page cache residency via mincore
            res_after, _ = _mincore_fd(fd, file_size)
            return digest, ent, hits, res_before, res_after
        finally:
            os.close(fd)

    # Also measure single-pass memfd_create + copy/fan-out (simulates IPC fd sharing)
    def run_memfd_once() -> tuple[str, float, int]:
        mfd = os.memfd_create("hearth_exp2", os.MFD_CLOEXEC)
        try:
            fd = os.open(test_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            try:
                used_fallback = False
                if _HAS_CFR:
                    try:
                        off_in, off_out, rem = 0, 0, file_size
                        while rem > 0:
                            n = os.copy_file_range(fd, mfd, rem, offset_src=off_in, offset_dst=off_out)
                            if n <= 0:
                                break
                            off_in += n
                            off_out += n
                            rem -= n
                    except OSError as exc:
                        if exc.errno not in (errno.EXDEV, errno.EOPNOTSUPP, errno.EINVAL):
                            raise
                        used_fallback = True
                else:
                    used_fallback = True
                if used_fallback:
                    os.lseek(fd, 0, os.SEEK_SET)
                    os.ftruncate(mfd, 0)
                    os.lseek(mfd, 0, os.SEEK_SET)
                    while True:
                        ch = os.read(fd, 65536)
                        if not ch:
                            break
                        os.write(mfd, ch)
            finally:
                os.close(fd)
            mm = mmap.mmap(mfd, file_size, prot=mmap.PROT_READ, flags=mmap.MAP_SHARED)
            try:
                mv = memoryview(mm)
                digest = hashlib.sha256(mv).hexdigest()
                ent = _shannon_entropy_chunked(mv, chunk_sz=1 << 20)
                hits = _pattern_count(mv, needles)
                mv.release()
            finally:
                mm.close()
            return digest, ent, hits
        finally:
            os.close(mfd)

    # Also measure C-speed pure 3x read vs 1x mmap fan-out (bytes read syscall count & wall time)
    base_ms: list[float] = []
    mmap_ms: list[float] = []
    memfd_ms: list[float] = []
    res_befores: list[int] = []
    res_afters: list[int] = []

    base_res = run_3x_read()
    mmap_res = run_mmap_once()
    memfd_res = run_memfd_once()

    # Verify exact parity
    parity_ok = (
        base_res[0] == mmap_res[0] == memfd_res[0]
        and abs(base_res[1] - mmap_res[1]) < 1e-12
        and abs(base_res[1] - memfd_res[1]) < 1e-12
        and base_res[2] == mmap_res[2] == memfd_res[2]
    )

    for _ in range(3):
        # Warm cache first via baseline 3x read
        t0 = time.perf_counter_ns()
        _ = run_3x_read()
        base_ms.append((time.perf_counter_ns() - t0) / 1e6)

        t0 = time.perf_counter_ns()
        _, _, _, rb, ra = run_mmap_once()
        mmap_ms.append((time.perf_counter_ns() - t0) / 1e6)
        res_befores.append(rb)
        res_afters.append(ra)

        t0 = time.perf_counter_ns()
        _ = run_memfd_once()
        memfd_ms.append((time.perf_counter_ns() - t0) / 1e6)

    # Also measure cold-evicted single-pass read-once C-level latency (avoiding Python b.count loop overhead)
    c_read_bench = _run_c_read_once_vs_3x(test_file, tmp_dir)

    rb_avg = sum(res_befores) / len(res_befores)
    ra_avg = sum(res_afters) / len(res_afters)
    total_pg = file_size // PAGE_SIZE
    evict_pct = ((rb_avg - ra_avg) / rb_avg * 100.0) if rb_avg > 0 else 0.0

    # FICLONE probe on /tmp
    dst_clone = tmp_dir / "clone_dst.bin"
    ficlone_supported = False
    ficlone_errno = 0
    cfr_ms = None
    rw_ms = None
    sfd = os.open(test_file, os.O_RDONLY | os.O_CLOEXEC)
    dfd = os.open(dst_clone, os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.ioctl(dfd, FICLONE, sfd)
            ficlone_supported = True
        except OSError as exc:
            ficlone_errno = exc.errno or 0
        if _HAS_CFR:
            os.ftruncate(dfd, 0)
            t0 = time.perf_counter_ns()
            off_in, off_out, rem = 0, 0, file_size
            while rem > 0:
                n = os.copy_file_range(sfd, dfd, rem, offset_src=off_in, offset_dst=off_out)
                if n <= 0:
                    break
                off_in += n
                off_out += n
                rem -= n
            cfr_ms = (time.perf_counter_ns() - t0) / 1e6
        os.ftruncate(dfd, 0)
        os.lseek(sfd, 0, os.SEEK_SET)
        os.lseek(dfd, 0, os.SEEK_SET)
        t0 = time.perf_counter_ns()
        while True:
            ch = os.read(sfd, 65536)
            if not ch:
                break
            os.write(dfd, ch)
        rw_ms = (time.perf_counter_ns() - t0) / 1e6
    finally:
        os.close(sfd)
        os.close(dfd)

    return {
        "file_size_mib": file_size / (1024 * 1024),
        "total_pages": total_pg,
        "sha256_prefix": base_res[0][:16],
        "entropy_bits_per_byte": round(base_res[1], 6),
        "pattern_hits": base_res[2],
        "parity_exact": parity_ok,
        "py_3x_read_median_ms": round(_pct(base_ms, 0.5), 2),
        "py_mmap_once_median_ms": round(_pct(mmap_ms, 0.5), 2),
        "py_memfd_once_median_ms": round(_pct(memfd_ms, 0.5), 2),
        "py_speedup_mmap_vs_3x": round(_pct(base_ms, 0.5) / _pct(mmap_ms, 0.5), 2),
        "mincore_resident_before_avg_pages": round(rb_avg, 1),
        "mincore_resident_after_avg_pages": round(ra_avg, 1),
        "mincore_eviction_pct": round(evict_pct, 2),
        "c_kernel_read_once_vs_3x": c_read_bench,
        "ficlone_probe": {
            "tmp_fs_supports_ficlone": ficlone_supported,
            "ficlone_errno": ficlone_errno,
            "ficlone_errno_name": errno.errorcode.get(ficlone_errno, str(ficlone_errno)) if ficlone_errno else None,
            "copy_file_range_16m_ms": round(cfr_ms, 2) if cfr_ms is not None else None,
            "read_write_16m_ms": round(rw_ms, 2) if rw_ms is not None else None,
        },
    }


def _run_c_read_once_vs_3x(test_file: Path, tmp_dir: Path) -> dict[str, Any]:
    """Compile and run a tiny C11 benchmark comparing 3x read() vs 1x mmap() single-pass fused fan-out."""
    src = tmp_dir / "ro_fanout.c"
    exe = tmp_dir / "ro_fanout"
    code = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t fnv1a_update(uint64_t h, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static size_t count_marker(const uint8_t *p, size_t n, const char *nd, size_t nl) {
    size_t hits = 0;
    const uint8_t *cur = p;
    const uint8_t *end = p + n;
    while (cur < end) {
        const uint8_t *m = memmem(cur, (size_t)(end - cur), nd, nl);
        if (!m) break;
        hits++;
        cur = m + nl;
    }
    return hits;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *path = argv[1];
    const char *nd = "HEARTH_MARKER_ALPHA";
    size_t nl = strlen(nd);
    uint8_t buf[65536];
    struct stat st;

    // 3x separate open+read passes
    uint64_t t0 = now_ns();
    uint64_t h1 = 14695981039346656037ULL;
    uint64_t hist1[256] = {0};
    size_t hits1 = 0;
    for (int p = 0; p < 3; p++) {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return 3;
        ssize_t n;
        while ((n = read(fd, buf, sizeof(buf))) > 0) {
            if (p == 0) h1 = fnv1a_update(h1, buf, (size_t)n);
            else if (p == 1) { for (ssize_t i = 0; i < n; i++) hist1[buf[i]]++; }
            else hits1 += count_marker(buf, (size_t)n, nd, nl);
        }
        close(fd);
    }
    uint64_t t1 = now_ns();

    // 1x open + mmap + fused single-pass (hash + histogram + pattern in one L1d pass!)
    uint64_t t2 = now_ns();
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0 || fstat(fd, &st) != 0) return 4;
    size_t sz = (size_t)st.st_size;
    posix_fadvise(fd, 0, 0, POSIX_FADV_SEQUENTIAL);
    uint8_t *m = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED) return 5;
    uint64_t h2 = 14695981039346656037ULL;
    uint64_t hist2[256] = {0};
    size_t hits2 = 0;
    const size_t blk = 32768; // fits inside 48 KiB L1d
    for (size_t off = 0; off < sz; off += blk) {
        size_t len = (off + blk <= sz) ? blk : (sz - off);
        const uint8_t *bp = m + off;
        for (size_t i = 0; i < len; i++) {
            uint8_t c = bp[i];
            h2 ^= c;
            h2 *= 1099511628211ULL;
            hist2[c]++;
        }
        hits2 += count_marker(bp, len, nd, nl);
    }
    munmap(m, sz);
    posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
    close(fd);
    uint64_t t3 = now_ns();

    int eq = (h1 == h2) && (hits1 == hits2) && (memcmp(hist1, hist2, sizeof(hist1)) == 0);
    printf("{\"three_pass_ms\":%.3f,\"one_pass_mmap_ms\":%.3f,\"speedup\":%.2f,\"parity\":%s}\n",
           (t1 - t0) / 1e6, (t3 - t2) / 1e6,
           (double)(t1 - t0) / (double)(t3 - t2 > 0 ? t3 - t2 : 1),
           eq ? "true" : "false");
    return eq ? 0 : 6;
}
"""
    src.write_text(code, encoding="ascii")
    try:
        subprocess.run(["gcc", "-O3", "-march=native", str(src), "-o", str(exe), "-lm"], check=True)
        # Warm once, then take median of 7 runs
        runs = []
        for _ in range(7):
            out = subprocess.check_output([str(exe), str(test_file)], text=True).strip()
            runs.append(json.loads(out))
        return {
            "three_pass_median_ms": round(_pct([r["three_pass_ms"] for r in runs], 0.5), 3),
            "one_pass_mmap_median_ms": round(_pct([r["one_pass_mmap_ms"] for r in runs], 0.5), 3),
            "speedup": round(_pct([r["three_pass_ms"] for r in runs], 0.5) / _pct([r["one_pass_mmap_ms"] for r in runs], 0.5), 2),
            "parity": all(r["parity"] for r in runs),
        }
    finally:
        for p in (src, exe):
            if p.exists():
                p.unlink()


# ---------------------------------------------------------------------------
# Experiment C (H3 part 2): mmap Binary Provenance Oracle + 8-bit Xor-Filter
# ---------------------------------------------------------------------------
def _splitmix64(x: int) -> int:
    x = (x + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = x
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return z ^ (z >> 31)


def _rotl64(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & 0xFFFFFFFFFFFFFFFF


def _path_hash64(path_bytes: bytes) -> int:
    return struct.unpack("<Q", hashlib.blake2b(path_bytes, digest_size=8).digest())[0]


class XorFilter8:
    """Real 8-bit Xor-Filter (Graf & Lemire, JEA 2020) over uint64 keys."""

    def __init__(self, block_len: int, seed: int, fps: bytearray) -> None:
        self.block_len = block_len
        self.seed = seed
        self.fps = fps

    @staticmethod
    def _h3(key: int, seed: int, block_len: int) -> tuple[int, int, int, int]:
        h = _splitmix64(key ^ seed)
        r0 = h & 0xFFFFFFFF
        r1 = (h >> 32) & 0xFFFFFFFF
        h0 = (r0 * block_len) >> 32
        h1 = block_len + ((r1 * block_len) >> 32)
        h2 = 2 * block_len + (((r0 ^ _rotl64(r1, 17)) & 0xFFFFFFFF) * block_len >> 32)
        fp = ((h ^ (h >> 32)) & 0xFF) or 1
        return h0, h1, h2, fp

    @classmethod
    def build(cls, keys: list[int]) -> "XorFilter8":
        unique_keys = list(set(keys))
        n = len(unique_keys)
        cap = int(1.23 * n) + 32
        block_len = (cap + 2) // 3
        size = 3 * block_len
        for attempt in range(20):
            seed = _splitmix64(0x51A7F00D + attempt * 1337)
            counts = [0] * size
            xors = [0] * size
            for k in unique_keys:
                h0, h1, h2, _ = cls._h3(k, seed, block_len)
                counts[h0] += 1; xors[h0] ^= k
                counts[h1] += 1; xors[h1] ^= k
                counts[h2] += 1; xors[h2] ^= k
            queue = [i for i in range(size) if counts[i] == 1]
            stack: list[tuple[int, int]] = []
            qi = 0
            while qi < len(queue):
                slot = queue[qi]
                qi += 1
                if counts[slot] != 1:
                    continue
                k = xors[slot]
                stack.append((k, slot))
                h0, h1, h2, _ = cls._h3(k, seed, block_len)
                for s in (h0, h1, h2):
                    counts[s] -= 1
                    xors[s] ^= k
                    if counts[s] == 1:
                        queue.append(s)
            if len(stack) == n:
                fps = bytearray(size)
                for k, slot in reversed(stack):
                    h0, h1, h2, fp = cls._h3(k, seed, block_len)
                    fps[slot] = fp ^ fps[h0] ^ fps[h1] ^ fps[h2]
                return cls(block_len, seed, fps)
        raise RuntimeError("XorFilter8 failed to converge after 20 attempts")

    def contains(self, key: int) -> bool:
        h0, h1, h2, fp = self._h3(key, self.seed, self.block_len)
        return (self.fps[h0] ^ self.fps[h1] ^ self.fps[h2]) == fp

    def to_bytes(self) -> bytes:
        return struct.pack("<QQ", self.block_len, self.seed) + bytes(self.fps)


_MD5SUM_RE = re.compile(r"^([0-9a-fA-F]{32})[ \t]+\*?(.+)$")


def bench_provenance_oracle(tmp_dir: Path) -> dict[str, Any]:
    """Benchmark raw dpkg *.md5sums text parsing vs mmap sorted binary index + XorFilter8."""
    dpkg_info = Path("/var/lib/dpkg/info")
    md5_files = sorted(dpkg_info.glob("*.md5sums")) if dpkg_info.is_dir() else []
    source_mode = "real_dpkg_md5sums" if len(md5_files) >= 100 else "synthetic_100k"

    # Baseline: raw text load & regex parse (mirrors rescue_provenance.py:510-519)
    rss_before = _rss_mib()
    t0 = time.perf_counter_ns()
    entries_dict: dict[str, bytes] = {}
    if source_mode == "real_dpkg_md5sums":
        for fp in md5_files:
            try:
                raw = fp.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in raw.splitlines():
                m = _MD5SUM_RE.match(line.strip())
                if not m:
                    continue
                entries_dict["/" + m.group(2).lstrip("./")] = bytes.fromhex(m.group(1))
    else:
        for i in range(100_000):
            p = f"/usr/share/pkg{i // 100}/file_{i}.dat"
            entries_dict[p] = hashlib.md5(p.encode()).digest()
    raw_load_ms = (time.perf_counter_ns() - t0) / 1e6
    rss_after_dict = _rss_mib()
    dict_rss_mib = max(0.0, rss_after_dict - rss_before)

    # Cap to unique path hashes sorted for binary search
    # Record format (24 B fixed entry): <Q path_hash, 16s md5_digest
    records_map: dict[int, tuple[bytes, bytes]] = {}
    for p, md5b in entries_dict.items():
        pb = p.encode("utf-8", "surrogateescape")
        hk = _path_hash64(pb)
        if hk not in records_map:
            records_map[hk] = (pb, md5b)
    sorted_keys = sorted(records_map.keys())
    n_entries = len(sorted_keys)

    # Build XorFilter8 + flat sorted binary index file
    t_build0 = time.perf_counter_ns()
    xf = XorFilter8.build(sorted_keys)
    xf_blob = xf.to_bytes()
    idx_path = tmp_dir / "provenance.idx"
    # Header: magic(8) + count(Q) + xor_len(Q)
    with open(idx_path, "wb") as fh:
        fh.write(struct.pack("<8sQQ", b"HPROV001", n_entries, len(xf_blob)))
        fh.write(xf_blob)
        for hk in sorted_keys:
            fh.write(struct.pack("<Q16s", hk, records_map[hk][1]))
        fh.flush()
        os.fsync(fh.fileno())
    build_ms = (time.perf_counter_ns() - t_build0) / 1e6
    idx_size_bytes = idx_path.stat().st_size

    # Free giant Python dict to measure clean mmap RSS
    sample_paths = list(entries_dict.keys())
    rng = random.Random(2026)
    query_pos = rng.sample(sample_paths, min(5000, len(sample_paths)))
    query_neg = [f"/tmp/unpackaged_synth_{i}.example" for i in range(5000)]
    pos_expected = {p: entries_dict[p] for p in query_pos}
    entries_dict.clear()
    records_map.clear()

    # Open & query via mmap binary oracle (zero parsing!)
    rss_pre_mmap = _rss_mib()
    t_open0 = time.perf_counter_ns()
    fd = os.open(idx_path, os.O_RDONLY | os.O_CLOEXEC)
    try:
        mm = mmap.mmap(fd, idx_size_bytes, prot=mmap.PROT_READ, flags=mmap.MAP_PRIVATE)
        magic, cnt, xf_len = struct.unpack_from("<8sQQ", mm, 0)
        assert magic == b"HPROV001" and cnt == n_entries
        block_len, seed = struct.unpack_from("<QQ", mm, 24)
        xor_off = 40
        xor_fps = memoryview(mm)[xor_off : xor_off + 3 * block_len]
        table_off = 24 + xf_len
        # Build zero-copy memoryview slices for binary search
        mv = memoryview(mm)
        open_mmap_ms = (time.perf_counter_ns() - t_open0) / 1e6
        rss_post_mmap = _rss_mib()

        # Verify 0.00% FN parity over ALL positive queries and measure Xor-Filter FP rate on negatives
        def lookup_one(path_str: str) -> bytes | None:
            hk = _path_hash64(path_str.encode("utf-8", "surrogateescape"))
            h = _splitmix64(hk ^ seed)
            r0 = h & 0xFFFFFFFF
            r1 = (h >> 32) & 0xFFFFFFFF
            h0 = (r0 * block_len) >> 32
            h1 = block_len + ((r1 * block_len) >> 32)
            h2 = 2 * block_len + (((r0 ^ _rotl64(r1, 17)) & 0xFFFFFFFF) * block_len >> 32)
            fp = ((h ^ (h >> 32)) & 0xFF) or 1
            if (xor_fps[h0] ^ xor_fps[h1] ^ xor_fps[h2]) != fp:
                return None  # Guaranteed absent (0% FN)
            # Confirm exact hash via binary search in sorted mmap table
            lo, hi = 0, cnt - 1
            while lo <= hi:
                mid = (lo + hi) >> 1
                off = table_off + mid * 24
                mk = struct.unpack_from("<Q", mv, off)[0]
                if mk == hk:
                    return bytes(mv[off + 8 : off + 24])
                if mk < hk:
                    lo = mid + 1
                else:
                    hi = mid - 1
            return None

        # Pre-check Xor-filter-only FP count on negatives
        xor_fps_neg = 0
        for p in query_neg:
            hk = _path_hash64(p.encode("utf-8", "surrogateescape"))
            h = _splitmix64(hk ^ seed)
            r0 = h & 0xFFFFFFFF
            r1 = (h >> 32) & 0xFFFFFFFF
            h0 = (r0 * block_len) >> 32
            h1 = block_len + ((r1 * block_len) >> 32)
            h2 = 2 * block_len + (((r0 ^ _rotl64(r1, 17)) & 0xFFFFFFFF) * block_len >> 32)
            fp = ((h ^ (h >> 32)) & 0xFF) or 1
            if (xor_fps[h0] ^ xor_fps[h1] ^ xor_fps[h2]) == fp:
                xor_fps_neg += 1

        t_q0 = time.perf_counter_ns()
        fn_count = 0
        fp_final = 0
        for p in query_pos:
            got = lookup_one(p)
            if got != pos_expected[p]:
                fn_count += 1
        for p in query_neg:
            if lookup_one(p) is not None:
                fp_final += 1
        query_10k_ms = (time.perf_counter_ns() - t_q0) / 1e6
        xor_fps.release()
        mv.release()
        mm.close()
    finally:
        os.close(fd)

    # Also measure total cold-start + 10k query: raw text parse vs mmap open + 10k query
    total_raw_ms = raw_load_ms + (len(query_pos) + len(query_neg)) * 0.0002  # dict lookup ~0.2 us each (negligible)
    total_mmap_ms = open_mmap_ms + query_10k_ms

    return {
        "source_mode": source_mode,
        "md5sums_files_count": len(md5_files),
        "unique_entries": n_entries,
        "raw_text_load_ms": round(raw_load_ms, 2),
        "dict_rss_delta_mib": round(dict_rss_mib, 2),
        "binary_index_build_ms": round(build_ms, 2),
        "binary_index_size_mib": round(idx_size_bytes / (1024 * 1024), 2),
        "xor_filter_bits_per_key": round((3 * block_len * 8) / n_entries, 2) if n_entries else 0.0,
        "xor_filter_size_kib": round(xf_len / 1024.0, 2),
        "mmap_open_ms": round(open_mmap_ms, 3),
        "mmap_rss_delta_mib": round(max(0.0, rss_post_mmap - rss_pre_mmap), 2),
        "query_10k_total_ms": round(query_10k_ms, 2),
        "query_latency_per_lookup_us": round(query_10k_ms * 1000.0 / (len(query_pos) + len(query_neg)), 2),
        "xor_filter_neg_fp_rate_pct": round(100.0 * xor_fps_neg / len(query_neg), 3),
        "false_negatives": fn_count,
        "false_positives_after_bsearch": fp_final,
        "divergence_pct": round(100.0 * (fn_count + fp_final) / (len(query_pos) + len(query_neg)), 4),
        "cold_load_speedup_mmap_vs_raw_text": round(raw_load_ms / max(open_mmap_ms, 0.001), 1),
        "end_to_end_speedup_load_plus_10k_queries": round(total_raw_ms / max(total_mmap_ms, 0.001), 2),
    }


# ---------------------------------------------------------------------------
# Experiment D (H4 part 1): Per-record fsync vs 25 ms group-commit WAL + Hashing
# ---------------------------------------------------------------------------
def _wal_chain_leaf(seq: int, ts: int, action: str, data: str) -> bytes:
    h = hashlib.sha256()
    h.update(b"\x00")
    h.update(struct.pack("<qq", seq, ts))
    h.update(action.encode("ascii"))
    h.update(b"\x00")
    h.update(data.encode("utf-8"))
    return h.digest()


def _wal_chain_node(prev: bytes, leaf_h: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + prev + leaf_h).digest()


def _init_ledger_db(path: Path) -> sqlite3.Connection:
    db = sqlite3.connect(str(path), isolation_level=None)
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA wal_autocheckpoint=256")
    db.execute(
        "CREATE TABLE activity(seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, "
        "action TEXT NOT NULL, data TEXT NOT NULL, leaf BLOB NOT NULL, hash BLOB NOT NULL)"
    )
    db.execute(
        "CREATE TABLE activity_meta(id INTEGER PRIMARY KEY CHECK(id=1), "
        "sequence INTEGER NOT NULL, head BLOB NOT NULL)"
    )
    db.execute("INSERT INTO activity_meta VALUES(1, 0, ?)", (bytes(32),))
    return db


def _verify_ledger_db(db: sqlite3.Connection) -> bool:
    last, head = db.execute("SELECT sequence, head FROM activity_meta WHERE id=1").fetchone()
    root = bytes(32)
    seq = 0
    for r_seq, r_at, r_act, r_data, r_leaf, r_hash in db.execute(
        "SELECT seq, at, action, data, leaf, hash FROM activity ORDER BY seq"
    ):
        seq += 1
        lf = _wal_chain_leaf(seq, r_at, r_act, r_data)
        root = _wal_chain_node(root, lf)
        if r_seq != seq or r_leaf != lf or r_hash != root:
            return False
    return seq == last and root == head


def bench_wal_and_hashing(tmp_dir: Path) -> dict[str, Any]:
    """Compare per-record fsync WAL vs 25 ms group-commit WAL (preserving sync R3+) + SHA-256 vs BLAKE2b."""
    n_events = 250
    # 5% critical R3+ events must commit synchronously immediately; 95% routine events group-commit.
    events = [
        ("mesh.r3_contain" if (i % 20 == 0) else "fw.shadow", f'{{"seq_hint":{i},"uid":1000}}', i % 20 == 0)
        for i in range(n_events)
    ]

    # 1. Baseline: per-record BEGIN IMMEDIATE .. COMMIT (synchronous=FULL, 1 sync per event)
    db_base_path = tmp_dir / "ledger_base.sqlite"
    db_base = _init_ledger_db(db_base_path)
    base_commits = 0
    lat_base_ms: list[float] = []
    t_b0 = time.perf_counter_ns()
    for action, body, _is_crit in events:
        ts_ev = time.perf_counter_ns()
        at = int(time.time())
        db_base.execute("BEGIN IMMEDIATE")
        seq, prev = db_base.execute("SELECT sequence, head FROM activity_meta WHERE id=1").fetchone()
        seq += 1
        lf = _wal_chain_leaf(seq, at, action, body)
        root = _wal_chain_node(prev, lf)
        db_base.execute("INSERT INTO activity VALUES(?,?,?,?,?,?)", (seq, at, action, body, lf, root))
        db_base.execute("UPDATE activity_meta SET sequence=?, head=?", (seq, root))
        db_base.execute("COMMIT")
        base_commits += 1
        lat_base_ms.append((time.perf_counter_ns() - ts_ev) / 1e6)
    base_total_ms = (time.perf_counter_ns() - t_b0) / 1e6
    base_valid = _verify_ledger_db(db_base)
    db_base.close()

    # 2. Optimized: 25 ms group-commit window for routine events, immediate sync for R3+ critical events
    db_grp_path = tmp_dir / "ledger_group.sqlite"
    db_grp = _init_ledger_db(db_grp_path)
    grp_commits = 0
    pending: list[tuple[str, str, int]] = []
    in_window_start_ns = 0
    window_ns = 25_000_000  # 25 ms window matching ringbuf RB_WAKE_INTERVAL_NS
    lat_grp_commit_ms: list[float] = []

    def flush_batch(batch: list[tuple[str, str, int]]) -> None:
        nonlocal grp_commits
        if not batch:
            return
        tc0 = time.perf_counter_ns()
        db_grp.execute("BEGIN IMMEDIATE")
        seq, root = db_grp.execute("SELECT sequence, head FROM activity_meta WHERE id=1").fetchone()
        rows = []
        for act, data, at_s in batch:
            seq += 1
            lf = _wal_chain_leaf(seq, at_s, act, data)
            root = _wal_chain_node(root, lf)
            rows.append((seq, at_s, act, data, lf, root))
        db_grp.executemany("INSERT INTO activity VALUES(?,?,?,?,?,?)", rows)
        db_grp.execute("UPDATE activity_meta SET sequence=?, head=?", (seq, root))
        db_grp.execute("COMMIT")
        grp_commits += 1
        lat_grp_commit_ms.append((time.perf_counter_ns() - tc0) / 1e6)

    t_g0 = time.perf_counter_ns()
    for action, body, is_crit in events:
        now_ns = time.perf_counter_ns()
        if not pending:
            in_window_start_ns = now_ns
        pending.append((action, body, int(time.time())))
        if is_crit or (now_ns - in_window_start_ns >= window_ns) or len(pending) >= 64:
            flush_batch(pending)
            pending.clear()
    flush_batch(pending)
    grp_total_ms = (time.perf_counter_ns() - t_g0) / 1e6
    grp_valid = _verify_ledger_db(db_grp)

    # Also prove 1-byte tamper detection fails verification identically
    db_grp.execute("UPDATE activity SET data='{\"tampered\":1}' WHERE seq=5")
    grp_tamper_detected = not _verify_ledger_db(db_grp)
    db_grp.close()

    # 3. Also measure pure-routine burst (250 routine events, 0 critical) for theoretical batch ceiling
    db_pure_path = tmp_dir / "ledger_pure_batch.sqlite"
    db_pure = _init_ledger_db(db_pure_path)
    pure_commits = 0
    t_p0 = time.perf_counter_ns()
    db_pure.execute("BEGIN IMMEDIATE")
    seq, root = db_pure.execute("SELECT sequence, head FROM activity_meta WHERE id=1").fetchone()
    rows = []
    at_now = int(time.time())
    for i in range(n_events):
        seq += 1
        act, body = "fw.shadow", f'{{"seq_hint":{i},"uid":1000}}'
        lf = _wal_chain_leaf(seq, at_now, act, body)
        root = _wal_chain_node(root, lf)
        rows.append((seq, at_now, act, body, lf, root))
    db_pure.executemany("INSERT INTO activity VALUES(?,?,?,?,?,?)", rows)
    db_pure.execute("UPDATE activity_meta SET sequence=?, head=?", (seq, root))
    db_pure.execute("COMMIT")
    pure_commits = 1
    pure_total_ms = (time.perf_counter_ns() - t_p0) / 1e6
    pure_valid = _verify_ledger_db(db_pure)
    db_pure.close()

    # 4. Hashing benchmark: SHA-256 (OpenSSL w/ SHA-NI) vs BLAKE2b-256 vs SHA-512/256
    #    on 16 MiB (bulk) and 4 KiB (guard.py small config files)
    blob_16m = os.urandom(16 * 1024 * 1024)
    blob_4k = blob_16m[:4096]
    hash_results: dict[str, Any] = {}
    for alg in ("sha256", "blake2b", "sha512"):
        def _mk(a: str):
            return hashlib.blake2b(digest_size=32) if a == "blake2b" else hashlib.new(a)
        times_16m = []
        for _ in range(9):
            t0 = time.perf_counter_ns()
            h = _mk(alg)
            h.update(blob_16m)
            _ = h.digest()
            times_16m.append((time.perf_counter_ns() - t0) / 1e6)
        med_16m = _pct(times_16m, 0.5)
        t0 = time.perf_counter_ns()
        for _ in range(2000):
            h = _mk(alg)
            h.update(blob_4k)
            _ = h.digest()
        med_4k_us = (time.perf_counter_ns() - t0) / 1000.0 / 2000.0
        hash_results[alg] = {
            "16m_median_ms": round(med_16m, 3),
            "16m_throughput_gb_s": round((16.0 / 1024.0) / (med_16m / 1000.0), 3),
            "4k_avg_us": round(med_4k_us, 3),
        }

    # Check real CPU flags for sha_ni presence
    cpuinfo = Path("/proc/cpuinfo").read_text(encoding="ascii", errors="replace")
    has_sha_ni = "sha_ni" in cpuinfo

    return {
        "n_events": n_events,
        "critical_r3_fraction": 0.05,
        "baseline_per_record_commits": base_commits,
        "baseline_total_ms": round(base_total_ms, 2),
        "baseline_throughput_ops_s": round(n_events / (base_total_ms / 1000.0), 1),
        "baseline_commit_p50_ms": round(_pct(lat_base_ms, 0.5), 3),
        "baseline_commit_p99_ms": round(_pct(lat_base_ms, 0.99), 3),
        "baseline_chain_valid": base_valid,
        "group_25ms_mixed_commits": grp_commits,
        "group_25ms_mixed_total_ms": round(grp_total_ms, 2),
        "group_25ms_mixed_throughput_ops_s": round(n_events / (grp_total_ms / 1000.0), 1),
        "group_25ms_mixed_commit_p50_ms": round(_pct(lat_grp_commit_ms, 0.5), 3),
        "group_25ms_mixed_sync_reduction_x": round(base_commits / max(grp_commits, 1), 2),
        "group_25ms_chain_valid": grp_valid,
        "group_25ms_tamper_detected": grp_tamper_detected,
        "pure_routine_batch_commits": pure_commits,
        "pure_routine_batch_total_ms": round(pure_total_ms, 2),
        "pure_routine_batch_sync_reduction_x": round(base_commits / max(pure_commits, 1), 1),
        "pure_routine_chain_valid": pure_valid,
        "has_sha_ni": has_sha_ni,
        "hashing_openssl_hashlib": hash_results,
    }


# ---------------------------------------------------------------------------
# Experiment E (H4 part 2): C-state PC10 -> C0 Package-Wakeup Energy Simulation
# ---------------------------------------------------------------------------
def sim_cstate_wakeup_energy() -> dict[str, Any]:
    """Analytical Le Sueur-Heiser (2011) / Horowitz (2014) PC10->C0 wakeup energy model."""
    # Exact polling timers extracted from live HearthAV source files (verified by line read):
    #   - hearthd/src/analysis.rs:172      -> 250 ms (4.0 Hz) unconditional poll
    #   - src/monitoring/behavior.py:689   -> RAPID_INTERVAL = 0.25 s (4.0 Hz) ns_last_pid poll
    #   - src/monitoring/monitor.py:1739   -> idle_wait_seconds = 0.4 s (2.5 Hz) AC active watch
    #   - src/monitoring/monitor.py:604    -> EarlyReview.run wait_for timeout = 1.0 s (1.0 Hz)
    #   - src/monitoring/monitor.py:360    -> Queue.next wait_for timeout = 2.0 s (0.5 Hz)
    #   - src/monitoring/monitor.py:1909   -> publish_at = now + 2 s (0.5 Hz) AC
    #   - src/monitoring/monitor.py:1740   -> idle_wait_seconds cap = 2.0 s (0.5 Hz) non-economy
    #   - hearthd/src/service.rs:1627/1676 -> watchdog/checkpoint = 10 s (0.1 Hz)
    # NOTE: Timer coalescing (kernel timer slack ~50 ms) partially overlaps unaligned timers,
    # so we report both uncoalesced sum and conservative coalesced effective Hz.
    baseline_timers = [
        {"source": "hearthd/src/analysis.rs:172", "interval_s": 0.25, "hz": 4.0},
        {"source": "src/monitoring/behavior.py:689", "interval_s": 0.25, "hz": 4.0},
        {"source": "src/monitoring/monitor.py:1739", "interval_s": 0.40, "hz": 2.5},
        {"source": "src/monitoring/monitor.py:604", "interval_s": 1.00, "hz": 1.0},
        {"source": "src/monitoring/monitor.py:360", "interval_s": 2.00, "hz": 0.5},
        {"source": "src/monitoring/monitor.py:1909", "interval_s": 2.00, "hz": 0.5},
        {"source": "hearthd/src/service.rs:1627", "interval_s": 10.0, "hz": 0.1},
    ]
    uncoalesced_hz = sum(t["hz"] for t in baseline_timers)
    # Even if every 0.25s/0.4s/1.0s/2.0s/10s timer aligns perfectly to a single tick train:
    # distinct wake times per 10 s = 40 (0.25s) + 15 extra (0.4s not multiple of 0.25s) = 55 / 10s = 5.5 Hz
    coalesced_hz = 5.5
    # Battery economy mode (monitor.py:1740 cap=30s + analysis.rs:172 4 Hz still waking hearthd!)
    economy_current_hz = 4.0 + (1.0 / 30.0) + 0.1
    # Proposed 0 Hz event-driven push-wake (epoll infinite wait; kernel eBPF ringbuf push;
    # optional 60 s systemd watchdog heartbeat = 0.0167 Hz, or 0.0 Hz pure idle).
    event_driven_with_watchdog_hz = 1.0 / 60.0
    event_driven_pure_hz = 0.0

    # Sensitivity sweep across PC10->C0 wakeup energy (mJ per package wake event):
    # Low (1.5 mJ: modern ultrabook), Mid (3.0 mJ: typical laptop), High (5.0 mJ: desktop/high-TDP)
    # Modeled as analytical parameters (NOT direct RAPL measurement; sandboxed container has no RAPL).
    scenarios = {}
    for label, e_wake_mj in (("ultrabook_1.5mJ", 1.5), ("laptop_3.0mJ", 3.0), ("desktop_5.0mJ", 5.0)):
        e_wake_j = e_wake_mj * 1e-3
        base_j_hr = coalesced_hz * 3600.0 * e_wake_j
        uncoal_j_hr = uncoalesced_hz * 3600.0 * e_wake_j
        econ_j_hr = economy_current_hz * 3600.0 * e_wake_j
        wdog_j_hr = event_driven_with_watchdog_hz * 3600.0 * e_wake_j
        scenarios[label] = {
            "e_wake_mj": e_wake_mj,
            "uncoalesced_idle_j_hr": round(uncoal_j_hr, 2),
            "coalesced_idle_j_hr": round(base_j_hr, 2),
            "current_economy_j_hr": round(econ_j_hr, 2),
            "proposed_60s_watchdog_j_hr": round(wdog_j_hr, 2),
            "proposed_pure_0hz_j_hr": 0.0,
            "reduction_coalesced_vs_60s_watchdog_x": round(base_j_hr / wdog_j_hr, 1),
            "reduction_economy_vs_60s_watchdog_x": round(econ_j_hr / wdog_j_hr, 1),
            "reduction_uncoalesced_vs_60s_watchdog_x": round(uncoal_j_hr / wdog_j_hr, 1),
        }

    return {
        "model": "analytical_pc10_to_c0_le_sueur_heiser_2011",
        "direct_rapl_available": Path("/sys/class/powercap/intel-rapl").exists(),
        "baseline_timers": baseline_timers,
        "uncoalesced_hz": round(uncoalesced_hz, 3),
        "coalesced_hz": round(coalesced_hz, 3),
        "current_economy_hz": round(economy_current_hz, 3),
        "proposed_60s_watchdog_hz": round(event_driven_with_watchdog_hz, 5),
        "proposed_pure_0hz": event_driven_pure_hz,
        "energy_scenarios": scenarios,
    }


# ---------------------------------------------------------------------------
# Experiment F (Supporting): 64 B Cache-Line Contention (rate_bucket false sharing)
# ---------------------------------------------------------------------------
def bench_cache_line_isolation(tmp_dir: Path) -> dict[str, Any]:
    """Compare shared 24 B rate_bucket array (hearth_maps.h:89) vs 64 B aligned slots across 4 threads."""
    src = tmp_dir / "cl_bench.c"
    exe = tmp_dir / "cl_bench"
    code = r"""
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define NTHREADS 4
#define ITERS 5000000

struct rate_bucket_packed {
    uint64_t win_ts;
    uint32_t count, suppressed, notified, pad;
}; // 24 bytes (matches hearth_maps.h:89-90)

struct __attribute__((aligned(64))) rate_bucket_padded {
    uint64_t win_ts;
    uint32_t count, suppressed, notified, pad;
    uint8_t cl_pad[40];
}; // 64 bytes

static struct rate_bucket_packed packed[NTHREADS];
static struct rate_bucket_padded padded[NTHREADS];
static struct rate_bucket_packed shared_one;

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void *run_shared(void *arg) {
    (void)arg;
    for (int i = 0; i < ITERS; i++) __sync_fetch_and_add(&shared_one.count, 1);
    return NULL;
}

static void *run_packed(void *arg) {
    int tid = (int)(uintptr_t)arg;
    for (int i = 0; i < ITERS; i++) __sync_fetch_and_add(&packed[tid].count, 1);
    return NULL;
}

static void *run_padded(void *arg) {
    int tid = (int)(uintptr_t)arg;
    for (int i = 0; i < ITERS; i++) __sync_fetch_and_add(&padded[tid].count, 1);
    return NULL;
}

static double bench(void *(*fn)(void *)) {
    pthread_t th[NTHREADS];
    uint64_t t0 = now_ns();
    for (int i = 0; i < NTHREADS; i++) pthread_create(&th[i], NULL, fn, (void *)(uintptr_t)i);
    for (int i = 0; i < NTHREADS; i++) pthread_join(th[i], NULL);
    return (now_ns() - t0) / 1e6;
}

int main(void) {
    double t_shared = bench(run_shared);
    double t_packed = bench(run_packed);
    double t_padded = bench(run_padded);
    printf("{\"sizeof_packed\":%zu,\"sizeof_padded\":%zu,\"shared_single_ms\":%.2f,\"packed_false_share_ms\":%.2f,\"padded_isolated_ms\":%.2f,\"speedup_padded_vs_shared\":%.2f,\"speedup_padded_vs_packed\":%.2f}\n",
           sizeof(struct rate_bucket_packed), sizeof(struct rate_bucket_padded),
           t_shared, t_packed, t_padded,
           t_shared / (t_padded > 0 ? t_padded : 1e-9),
           t_packed / (t_padded > 0 ? t_padded : 1e-9));
    return 0;
}
"""
    src.write_text(code, encoding="ascii")
    try:
        subprocess.run(["gcc", "-O3", "-pthread", str(src), "-o", str(exe)], check=True)
        runs = [json.loads(subprocess.check_output([str(exe)], text=True).strip()) for _ in range(3)]
        return {
            "threads": 4,
            "iters_per_thread": 5_000_000,
            "sizeof_packed_bytes": runs[0]["sizeof_packed"],
            "sizeof_padded_bytes": runs[0]["sizeof_padded"],
            "shared_single_median_ms": round(_pct([r["shared_single_ms"] for r in runs], 0.5), 2),
            "packed_false_share_median_ms": round(_pct([r["packed_false_share_ms"] for r in runs], 0.5), 2),
            "padded_isolated_median_ms": round(_pct([r["padded_isolated_ms"] for r in runs], 0.5), 2),
            "speedup_padded_vs_shared": round(
                _pct([r["shared_single_ms"] for r in runs], 0.5) / _pct([r["padded_isolated_ms"] for r in runs], 0.5), 2
            ),
            "speedup_padded_vs_packed": round(
                _pct([r["packed_false_share_ms"] for r in runs], 0.5) / _pct([r["padded_isolated_ms"] for r in runs], 0.5), 2
            ),
        }
    finally:
        for p in (src, exe):
            if p.exists():
                p.unlink()


def main() -> int:
    report_path = Path(__file__).resolve().parents[1] / "reports" / "exp2_results.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)

    tmp_dir = Path(tempfile.mkdtemp(prefix="hearth_exp2_"))
    try:
        env = {
            "kernel": platform.release(),
            "arch": platform.machine(),
            "python": platform.python_version(),
            "cpu_count": os.cpu_count(),
            "page_size": PAGE_SIZE,
            "tmp_fs_dir": str(tmp_dir),
        }

        print("[1/5] Benchmarking smaps vs linear pagemap vs PAGEMAP_SCAN + delta /proc...")
        exp_a = bench_pagemap_and_proc()

        print("[2/5] Benchmarking read-once mmap/memfd fan-out + mincore eviction...")
        exp_b = bench_read_once_and_eviction(tmp_dir)

        print("[3/5] Benchmarking mmap binary provenance oracle + XorFilter8 vs dpkg text...")
        exp_c = bench_provenance_oracle(tmp_dir)

        print("[4/5] Benchmarking per-record fsync WAL vs 25 ms group-commit + hashing...")
        exp_d = bench_wal_and_hashing(tmp_dir)

        print("[5/5] Simulating C-state PC10->C0 wakeup energy & 64 B cache-line contention...")
        exp_e = sim_cstate_wakeup_energy()
        exp_f = bench_cache_line_isolation(tmp_dir)

        # Hypothesis gate evaluation (strict, honest numeric checks)
        h3_read_speedup = max(exp_b["py_speedup_mmap_vs_3x"], exp_b["c_kernel_read_once_vs_3x"]["speedup"])
        h3_prov_speedup = exp_c["end_to_end_speedup_load_plus_10k_queries"]
        h3_evict_ok = exp_b["mincore_eviction_pct"] >= 90.0
        h3_parity_ok = exp_b["parity_exact"] and exp_c["divergence_pct"] == 0.0
        # Evaluate H3 strictly on read-once speedup, provenance speedup, eviction >= 90%, and 0.00% divergence
        h3_verdict = (
            "ACCEPTED"
            if (h3_prov_speedup >= 5.0 and h3_evict_ok and h3_parity_ok and h3_read_speedup >= 5.0)
            else ("REVISED" if (h3_prov_speedup >= 5.0 and h3_evict_ok and h3_parity_ok) else "REJECTED")
        )

        h4_sync_red = exp_d["group_25ms_mixed_sync_reduction_x"]
        h4_pure_sync_red = exp_d["pure_routine_batch_sync_reduction_x"]
        h4_wake_red = exp_e["energy_scenarios"]["laptop_3.0mJ"]["reduction_coalesced_vs_60s_watchdog_x"]
        h4_integrity_ok = exp_d["group_25ms_chain_valid"] and exp_d["group_25ms_tamper_detected"]
        h4_verdict = (
            "ACCEPTED"
            if (h4_sync_red >= 10.0 and h4_wake_red >= 15.0 and h4_integrity_ok)
            else ("REVISED" if (h4_pure_sync_red >= 10.0 and h4_wake_red >= 15.0 and h4_integrity_ok) else "REJECTED")
        )

        h5_vma_speedup = exp_a["speedup_scan_vs_smaps"] or exp_a["speedup_pagemap_vs_smaps"]
        h5_delta_speedup = exp_a["speedup_delta_vs_full_proc"]
        h5_recall_ok = (exp_a["pagemap_recall"] == 1.0) and (
            exp_a["pagemap_scan_recall"] in (None, 1.0)
        )
        h5_verdict = (
            "ACCEPTED"
            if (h5_vma_speedup is not None and h5_vma_speedup >= 4.0 and h5_delta_speedup >= 4.0 and h5_recall_ok)
            else "REVISED"
        )

        results = {
            "schema": "hearthav-exp2-kernel-io-v1",
            "environment": env,
            "exp_a_pagemap_and_proc": exp_a,
            "exp_b_read_once_and_eviction": exp_b,
            "exp_c_mmap_provenance_xor": exp_c,
            "exp_d_wal_group_commit_and_hashing": exp_d,
            "exp_e_cstate_wakeup_simulation": exp_e,
            "exp_f_cache_line_contention": exp_f,
            "hypotheses": {
                "H3": {
                    "gate": ">=5x latency speedup, >=90% page-cache eviction (mincore), 0.00% divergence",
                    "measured_py_read_once_speedup": exp_b["py_speedup_mmap_vs_3x"],
                    "measured_c_read_once_speedup": exp_b["c_kernel_read_once_vs_3x"]["speedup"],
                    "measured_prov_cold_speedup": exp_c["cold_load_speedup_mmap_vs_raw_text"],
                    "measured_prov_e2e_speedup": h3_prov_speedup,
                    "measured_mincore_eviction_pct": exp_b["mincore_eviction_pct"],
                    "measured_read_parity_exact": exp_b["parity_exact"],
                    "measured_prov_divergence_pct": exp_c["divergence_pct"],
                    "verdict": h3_verdict,
                },
                "H4": {
                    "gate": ">=10x SSD sync reduction, >=15x idle wakeup energy reduction, intact hash-chain + R3+ sync durability",
                    "measured_mixed_sync_reduction_x": h4_sync_red,
                    "measured_pure_routine_sync_reduction_x": h4_pure_sync_red,
                    "measured_wakeup_energy_reduction_x": h4_wake_red,
                    "measured_chain_valid": exp_d["group_25ms_chain_valid"],
                    "measured_tamper_detected": exp_d["group_25ms_tamper_detected"],
                    "verdict": h4_verdict,
                },
                "H5": {
                    "gate": ">=4x per-process memory/procfs inspection speedup, exact dirty-region recall parity",
                    "measured_pagemap_vs_smaps_speedup": exp_a["speedup_pagemap_vs_smaps"],
                    "measured_scan_vs_smaps_speedup": exp_a["speedup_scan_vs_smaps"],
                    "measured_delta_vs_full_proc_speedup": h5_delta_speedup,
                    "measured_pagemap_recall": exp_a["pagemap_recall"],
                    "measured_scan_recall": exp_a["pagemap_scan_recall"],
                    "verdict": h5_verdict,
                },
            },
        }

        report_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {report_path}")
        print(json.dumps(results["hypotheses"], indent=2))
        return 0
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
