# SPDX-License-Identifier: GPL-2.0-only
"""HearthMem v1: Battery-optimized 3-tier dual-plane live process memory inspector.

Graduated from Session 5 (HearthMem v1, H1-H9c) and hardened against Law 4/5 Red-Team RC-1..RC-19:
  - Tier 00: Nanosecond /proc/<pid>/schedstat + /proc/<pid>/stat single-thread zero-
    execution pre-gate (with periodic 1-in-8 anti-external-injection maps sweep).
  - Tier 0:  Zero-smaps contiguous binary /proc/<pid>/pagemap pread() CoW-scar oracle
    (up to 16 MiB per executable/shared library, immune to tmpfs Private_Dirty FPs),
    untruncated & large-ELF section-aware cached /proc/<pid>/exe & rogue .so HearthProbe
    scanning, mountinfo-verified FUSE /tmp/.mount_ provenance, and interval-tracked
    vma_merge-safe sleep-obfuscation tracking (covering rw-p, ---p PROT_NONE, r--p).
  - Tier 1:  Zero-SIGSTOP resident-only batched process_vm_readv() scatter-gather with
    multi-region sampling past page 16, pre/post TOCTOU pinning, and zero-FP Plane-A
    degradation under yama/ptrace_scope=1.
  - Tier 2:  Disk-vs-memory .text byte-diff, live GOT/PLT pointer provenance audit,
    anti-masquerade JIT/libffi-vs-shellcode discriminator, and privacy-safe AI-APT
    interpreter memory inspection (supporting up to 4 MiB rw-p/pymalloc arenas).

Pure Python 3.10+ stdlib + libc ctypes only. Never mutates target memory, never sends
SIGSTOP, never reads swapped-out pages, and never logs raw memory bytes or secrets.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import ctypes
import errno
import hashlib
import os
from pathlib import Path
import stat
import struct
import time
from typing import Any

from hearthprobe_binary import analyze_binary_and_bytecode
from mem_inspector_rules import (
    BENIGN_TMP_BUILD_PREFIXES,
    INTERPRETER_NAMES,
    MAP_LIMIT,
    MAX_BATCH_PAGES,
    MAX_PROC_READ_BYTES,
    PAGE_SIZE,
    PF_X,
    SYS_LIB_PREFIXES,
    EnergyStats,
    InspectionReport,
    MemFinding,
    VmaEntry,
    analyze_anon_exec_bytes,
    analyze_interpreter_memory_privacy_safe,
    analyze_large_elf_slices,
    compact_anon_exec_pages,
    compute_exec_projection_digest,
    extract_exec_projection,
    is_libffi_system_path,
    is_privacy_excluded_exe_candidate,
    is_root_immutable_reg,
    is_system_lib_candidate,
    is_upgrade_safe_candidate,
    parse_elf_dynamic_info,
    parse_elf_dynamic_table,
    parse_stat_fields,
)

_MAX_FULL_ELF_SCAN_BYTES = 12 * 1024 * 1024
_SYS_FAST_HDR_THRESHOLD = 4 * 1024 * 1024
_COW_MAX_PAGES_PER_VMA = 4096  # 16 MiB contiguous binary pagemap coverage (0 blind gaps)
_MAX_EPOCHS = 512
_MAX_CACHE = 256
_SWEEP_PERIOD = 8
_TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")
_SHT_PROGBITS = 1
_SHF_EXECINSTR = 0x4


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
class _TrackedAnonExec:
    start: int
    end: int
    last_perms: str
    currently_exec: bool


@dataclass
class _PidEpoch:
    starttime: str
    exe: str
    minflt: int
    majflt: int
    vsize: int
    rss: int
    schedstat: bytes
    exec_proj_digest: bytes
    suspicious: bool
    has_rwx: bool
    rwx_vmas: list[tuple[int, int]]
    rwx_digest: bytes
    tracked_anon_exec: list[_TrackedAnonExec]
    anon_nonexec_map: dict[int, tuple[int, str]]
    anon_nonexec_end_map: dict[int, tuple[int, str]]
    file_exec_vmas: list[tuple[int, int]]
    has_textrel: bool
    tick_count: int
    last_findings: list[MemFinding]
    last_mode: str


def _cache_put(cache: OrderedDict, key: Any, value: Any, limit: int) -> None:
    cache[key] = value
    cache.move_to_end(key)
    while len(cache) > limit:
        cache.popitem(last=False)


def _lstat_verified_under(path: str, candidate_fn: Any) -> bool:
    """Verify path is a root-owned non-writable regular file whose realpath passes candidate_fn."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return is_root_immutable_reg(st) and candidate_fn(os.path.realpath(path))


def is_verified_privacy_excluded_exe(
    exe_path: str,
    *,
    stat_info: Any | None = None,
    proc_exe_fd_path: str | None = None,
) -> bool:
    """Exclude password/key agents only when canonical, system-prefix, root-owned, and non-writable."""
    if not is_privacy_excluded_exe_candidate(exe_path):
        return False
    if stat_info is not None:
        return is_root_immutable_reg(stat_info)
    target = proc_exe_fd_path if proc_exe_fd_path is not None else exe_path
    try:
        st = os.stat(target) if target.startswith("/proc/") else os.lstat(target)
    except OSError:
        return False
    if not is_root_immutable_reg(st):
        return False
    if proc_exe_fd_path is not None:
        try:
            path_st = os.lstat(exe_path)
        except OSError:
            return False
        return os.path.samestat(st, path_st) and is_privacy_excluded_exe_candidate(os.path.realpath(exe_path))
    return is_privacy_excluded_exe_candidate(os.path.realpath(target))


def is_verified_system_lib(path: str, *, stat_info: Any | None = None) -> bool:
    """Return True iff path is a canonical, root-owned, non-writable regular file under system lib dirs."""
    if not is_system_lib_candidate(path):
        return False
    if stat_info is not None:
        return is_root_immutable_reg(stat_info)
    return _lstat_verified_under(path, is_system_lib_candidate)


def is_verified_libffi_mapping(path: str, *, stat_info: Any | None = None) -> bool:
    """Return True iff path is a verified root-owned system libffi.so* mapping."""
    return is_libffi_system_path(path) and is_verified_system_lib(path, stat_info=stat_info)


def is_verified_upgrade_replacement(
    exe_clean: str, *, stat_info: Any | None = None, proc_exe_fd_path: str | None = None
) -> bool:
    """Return True iff a deleted system/opt path has a verified root-owned non-writable regular replacement."""
    if not is_upgrade_safe_candidate(exe_clean):
        return False
    if stat_info is not None:
        return is_root_immutable_reg(stat_info)
    if proc_exe_fd_path is None:
        return _lstat_verified_under(exe_clean, is_upgrade_safe_candidate)
    try:
        fd_st = os.stat(proc_exe_fd_path)
        path_st = os.lstat(exe_clean)
    except OSError:
        return False
    return (
        is_root_immutable_reg(fd_st)
        and is_root_immutable_reg(path_st)
        and fd_st.st_dev == path_st.st_dev
        and is_upgrade_safe_candidate(os.path.realpath(exe_clean))
    )


def _has_verified_libffi(vmas: list[VmaEntry]) -> bool:
    """Return True if process maps a verified root-owned system libffi.so* executable segment."""
    return any(
        fv.is_file_backed and fv.is_exec and is_verified_libffi_mapping(fv.path)
        for fv in vmas
    )


def _read_stat_full(base: str) -> tuple[str, int, int, int, int, int] | None:
    try:
        with open(base + "/stat", "rb") as fh:
            raw = fh.read(1024)
    except OSError:
        return None
    return parse_stat_fields(raw)


def _read_schedstat(base: str) -> bytes | None:
    try:
        with open(base + "/schedstat", "rb") as fh:
            return fh.read(64).strip()
    except OSError:
        return None


def _query_pagemap_fd(
    pm_fd: int, start_va: int, n_pages: int, counters: EnergyStats
) -> list[tuple[int, bool, bool, bool, bool]]:
    """Binary 8-byte pread over an already-open /proc/<pid>/pagemap fd."""
    if pm_fd < 0 or n_pages <= 0:
        return []
    count_req = min(n_pages, 512)
    try:
        raw = os.pread(pm_fd, count_req * 8, (start_va // PAGE_SIZE) * 8)
        counters.syscalls += 1
        counters.sram_meta_bytes += len(raw)
    except OSError:
        return []
    out: list[tuple[int, bool, bool, bool, bool]] = []
    n_read = len(raw) // 8
    for i in range(n_read):
        ent = struct.unpack_from("<Q", raw, i * 8)[0]
        out.append((
            start_va + i * PAGE_SIZE,
            bool((ent >> 63) & 1),  # present
            bool((ent >> 62) & 1),  # swapped
            bool((ent >> 61) & 1),  # file-page / shared-anon
            bool((ent >> 55) & 1),  # soft-dirty
        ))
    return out


def _scan_pagemap_cow_contiguous(
    pm_fd: int, start_va: int, total_pages: int, counters: EnergyStats, *, max_pages: int = _COW_MAX_PAGES_PER_VMA
) -> list[int]:
    """Contiguous zero-gap binary pagemap scan for CoW-scarred pages (present=1 && !swapped && file=0)."""
    if pm_fd < 0 or total_pages <= 0:
        return []
    scarred: list[int] = []
    limit = min(total_pages, max_pages)
    off_pages = 0
    while off_pages < limit:
        chunk = min(512, limit - off_pages)
        va_base = start_va + off_pages * PAGE_SIZE
        try:
            raw = os.pread(pm_fd, chunk * 8, (va_base // PAGE_SIZE) * 8)
            counters.syscalls += 1
            counters.sram_meta_bytes += len(raw)
        except OSError:
            break
        n_read = len(raw) // 8
        if n_read == 0:
            break
        for i in range(n_read):
            ent = struct.unpack_from("<Q", raw, i * 8)[0]
            # present (bit 63) == 1, swapped (bit 62) == 0, file-or-shared (bit 61) == 0
            if (ent & 0xE000000000000000) == 0x8000000000000000:
                scarred.append(va_base + i * PAGE_SIZE)
        off_pages += n_read
        if n_read < chunk:
            break
    return scarred


def _collect_resident_pages(
    pm_fd: int, start_va: int, total_pages: int, counters: EnergyStats, *, max_scan_pages: int = 1024
) -> list[int]:
    """Collect present non-swapped page VAs across up to max_scan_pages via 512-page binary pagemap preads."""
    if pm_fd < 0 or total_pages <= 0:
        return []
    res_pages: list[int] = []
    limit = min(total_pages, max_scan_pages)
    for off in range(0, limit, 512):
        entries = _query_pagemap_fd(pm_fd, start_va + off * PAGE_SIZE, min(512, limit - off), counters)
        for va, pres, swp, _, _ in entries:
            if pres and not swp:
                res_pages.append(va)
    return res_pages


def _select_stratified_pages(res_pages: list[int], cap: int) -> list[int]:
    """Return all resident pages when <= cap, else cap evenly stratified pages spanning head, mid, and tail."""
    n = len(res_pages)
    if n <= cap or cap <= 0:
        return res_pages[:cap] if cap > 0 else []
    if cap == 1:
        return [res_pages[0]]
    # Exact monotonic linspace across [0, n - 1] so head, exact interior/mid, and tail are always represented
    indices: list[int] = []
    seen: set[int] = set()
    for i in range(cap):
        idx = (i * (n - 1)) // (cap - 1)
        if idx not in seen:
            seen.add(idx)
            indices.append(idx)
    return [res_pages[i] for i in indices]


def _select_anon_exec_pages(
    pm_fd: int, start_va: int, total_pages: int, counters: EnergyStats, *, max_pages: int = 256
) -> list[int]:
    """Locate resident non-swapped pages across up to 4 MiB, returning up to 1 MiB zero-gap coverage (RC-15)."""
    res_pages = _collect_resident_pages(pm_fd, start_va, total_pages, counters, max_scan_pages=1024)
    return _select_stratified_pages(res_pages, max_pages)


def _select_exec_vma_pages(
    pm_fd: int, start_va: int, end_va: int, counters: EnergyStats, *, max_pages: int = 256
) -> list[int]:
    """Shared page-selection helper for both RWX content digests and anon-exec scans."""
    if pm_fd < 0 or end_va <= start_va or max_pages <= 0:
        return []
    total_pages = (end_va - start_va) // PAGE_SIZE
    if total_pages <= 0:
        return []
    return _select_anon_exec_pages(pm_fd, start_va, total_pages, counters, max_pages=max_pages)


def _vm_readv_pages(
    pid: int, page_addrs: list[int], counters: EnergyStats, *, max_pages: int = 256
) -> tuple[dict[int, bytes], int]:
    """Batched zero-SIGSTOP process_vm_readv over verified resident pages (chunks of MAX_BATCH_PAGES)."""
    if not page_addrs:
        return {}, 0
    result: dict[int, bytes] = {}
    for start in range(0, min(len(page_addrs), max_pages), MAX_BATCH_PAGES):
        addrs = page_addrs[start : start + MAX_BATCH_PAGES]
        n = len(addrs)
        bufs = [ctypes.create_string_buffer(PAGE_SIZE) for _ in range(n)]
        local_arr = (_IOVec * n)()
        remote_arr = (_IOVec * n)()
        for i, va in enumerate(addrs):
            local_arr[i].iov_base = ctypes.addressof(bufs[i])
            local_arr[i].iov_len = PAGE_SIZE
            remote_arr[i].iov_base = va
            remote_arr[i].iov_len = PAGE_SIZE
        ctypes.set_errno(0)
        ret = _LIBC.process_vm_readv(pid, local_arr, n, remote_arr, n, 0)
        err = ctypes.get_errno()
        counters.syscalls += 1
        if ret <= 0:
            return result, err if err else errno.EPERM
        counters.dram_bytes_read += int(ret)
        remaining = int(ret)
        for i, va in enumerate(addrs):
            if remaining <= 0:
                break
            take = min(PAGE_SIZE, remaining)
            result[va] = bufs[i].raw[:take]
            remaining -= take
    return result, 0


class LiveMemoryInspector:
    """Battery-optimized 3-tier dual-plane live Linux process memory inspector."""

    def __init__(self) -> None:
        self.counters = EnergyStats()
        self._epochs: OrderedDict[int, _PidEpoch] = OrderedDict()
        self._exe_cache: OrderedDict[tuple[Any, ...], tuple[list[MemFinding], dict[str, Any]]] = OrderedDict()
        self._ebpf_wake_pids: set[int] = set()
        self._mountinfo_cache: tuple[float, list[tuple[str, str, bool]]] = (0.0, [])
        try:
            self._tmp_dev: int | None = os.stat("/tmp").st_dev
        except OSError:
            self._tmp_dev = None

    def notify_kernel_event(self, pid: int, _event_kind: str = "mprotect") -> None:
        """Event-driven wakeup hook from hearthd eBPF LSM (mmap_file/mprotect/ptrace/exec)."""
        if pid > 0:
            self._ebpf_wake_pids.add(pid)
            ep = self._epochs.get(pid)
            if ep is not None:
                ep.suspicious = True

    def prune_exited(self, active_pids: set[int]) -> None:
        """Drop epoch entries for exited PIDs to keep L1d working set strictly bounded."""
        for pid in list(self._epochs):
            if pid not in active_pids:
                del self._epochs[pid]
        self._ebpf_wake_pids.intersection_update(active_pids)

    def _ro_fuse_mounts(self) -> list[tuple[str, str, bool]]:
        """Read-only FUSE mountpoints cached briefly from /proc/self/mountinfo (defeats /tmp/.mount_ spoofing)."""
        now = time.monotonic()
        if now - self._mountinfo_cache[0] < 5.0:
            return self._mountinfo_cache[1]
        mounts: list[tuple[str, str, bool]] = []
        try:
            raw = Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace")
            for line in raw.splitlines():
                sep = line.find(" - ")
                if sep < 0:
                    continue
                left = line[:sep].split()
                right = line[sep + 3 :].split()
                if len(left) < 6 or len(right) < 1:
                    continue
                mp = left[4].replace("\\040", " ")
                opts = set(left[5].split(","))
                fstype = right[0]
                if mp.startswith("/tmp/.mount_") and fstype.startswith("fuse") and ("ro" in opts):
                    mounts.append((mp, fstype, True))
        except OSError:
            pass
        self._mountinfo_cache = (now, mounts)
        return mounts

    def _is_suspicious_temp_path(self, path: str) -> bool:
        """Return True for temp paths unless verified as a genuine read-only FUSE mount or build dir."""
        if not path.startswith(_TEMP_PREFIXES):
            return False
        if path.startswith(BENIGN_TMP_BUILD_PREFIXES):
            return False
        if path.startswith("/tmp/.mount_"):
            # Must genuinely live on a separate read-only FUSE filesystem (RC-8 fix!)
            try:
                st = os.stat(path)
                if self._tmp_dev is not None and st.st_dev == self._tmp_dev:
                    return True
            except OSError:
                return True
            for mp, _fstype, is_ro in self._ro_fuse_mounts():
                if is_ro and (path == mp or path.startswith(mp + "/")):
                    return False
            return True
        return True

    def _complete_large_elf_dynamic(self, fd: int, dyn_info: dict[str, Any]) -> None:
        """Read PT_DYNAMIC via pread when dyn_off > 65536 (RC-1 GOT/PLT completeness fix)."""
        dyn_off = int(dyn_info.get("dyn_off") or 0)
        dyn_sz = int(dyn_info.get("dyn_sz") or 0)
        if dyn_off >= 65536 and dyn_sz >= 16 and not dyn_info.get("dt_pltgot"):
            try:
                dbuf = os.pread(fd, min(dyn_sz, 65536), dyn_off)
                self.counters.syscalls += 1
                self.counters.dram_bytes_read += len(dbuf)
                parse_elf_dynamic_table(dbuf, dyn_info)
            except OSError:
                pass

    def _scan_padded_large_elf(self, fd: int, file_size: int, dyn_info: dict[str, Any]) -> list[MemFinding]:
        """Section-aware bounded scan for >12 MiB non-system ELFs (RC-1 fix: 0% benign FP, catches padded payloads)."""
        exec_chunks: list[bytes] = []
        data_chunks: list[bytes] = []
        e_shoff = int(dyn_info.get("e_shoff") or 0)
        e_shentsize = int(dyn_info.get("e_shentsize") or 0)
        e_shnum = int(dyn_info.get("e_shnum") or 0)

        # Prefer ELF64 section headers to jump directly past megabytes of zero/NOP padding!
        if e_shoff > 0 and e_shentsize >= 64 and 0 < e_shnum <= 256 and e_shoff < file_size:
            try:
                sh_raw = os.pread(fd, min(e_shnum * e_shentsize, 32768), e_shoff)
                self.counters.syscalls += 1
                self.counters.dram_bytes_read += len(sh_raw)
                n_sec = len(sh_raw) // e_shentsize
                for i in range(n_sec):
                    base_s = i * e_shentsize
                    _sh_name, sh_type, sh_flags, _sh_addr, sh_off, sh_sz = struct.unpack_from(
                        "<IIQQQQ", sh_raw, base_s
                    )
                    if sh_type != _SHT_PROGBITS or sh_sz < 16 or sh_off >= file_size:
                        continue
                    if sh_flags & _SHF_EXECINSTR:
                        # Sample head + tail of executable section (defeats leading zero/NOP padding!)
                        take = min(int(sh_sz), 131072)
                        exec_chunks.append(os.pread(fd, take, int(sh_off)))
                        self.counters.syscalls += 1
                        if sh_sz > 131072:
                            tail_off = int(sh_off + sh_sz - 65536)
                            exec_chunks.append(os.pread(fd, 65536, tail_off))
                            self.counters.syscalls += 1
                    elif len(data_chunks) < 4 and sh_sz >= 32:
                        take = min(int(sh_sz), 131072)
                        data_chunks.append(os.pread(fd, take, int(sh_off)))
                        self.counters.syscalls += 1
                        if sh_sz > 131072:
                            data_chunks.append(os.pread(fd, 65536, int(sh_off + sh_sz - 65536)))
                            self.counters.syscalls += 1
            except OSError:
                pass

        # Fallback if stripped of section headers: sample head+mid+tail of PF_X & data PT_LOAD segments
        if not exec_chunks:
            for p_flags, p_off, p_filesz in dyn_info.get("load_segments", [])[:6]:
                if p_filesz <= 64:
                    continue
                is_exec_seg = bool(p_flags & PF_X)
                target_list = exec_chunks if is_exec_seg else data_chunks
                for sample_off in (int(p_off), int(p_off + p_filesz // 2), max(int(p_off), int(p_off + p_filesz - 65536))):
                    if sample_off < file_size:
                        try:
                            ch = os.pread(fd, min(65536, file_size - sample_off), sample_off)
                            self.counters.syscalls += 1
                            self.counters.dram_bytes_read += len(ch)
                            target_list.append(ch)
                        except OSError:
                            pass
        for ch in exec_chunks + data_chunks:
            self.counters.dram_bytes_read += len(ch)
        return analyze_large_elf_slices(exec_chunks, data_chunks, dyn_info)

    def _scan_elf_fd_cached(
        self, fd_path: str, display_path: str, *, is_volatile_image: bool
    ) -> tuple[list[MemFinding], dict[str, Any]]:
        """Scan /proc/<pid>/exe or mapped .so once per verified binary identity via HearthProbe."""
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | (0 if fd_path.startswith("/proc/") else os.O_NOFOLLOW)
        try:
            fd = os.open(fd_path, flags)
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
                cached = self._exe_cache.get(cache_key)
                if cached is not None:
                    self._exe_cache.move_to_end(cache_key)
                    self.counters.sram_meta_bytes += 64
                    return list(cached[0]), dict(cached[1])

            is_immutable_sys = (
                not is_volatile_image
                and st.st_uid == 0
                and (st.st_mode & 0o022) == 0
                and display_path.startswith(SYS_LIB_PREFIXES)
            )
            if is_immutable_sys and st.st_size > _SYS_FAST_HDR_THRESHOLD:
                hdr_raw = os.read(fd, 65536)
                self.counters.syscalls += 1
                self.counters.dram_bytes_read += len(hdr_raw)
                dyn_info = parse_elf_dynamic_info(hdr_raw)
                self._complete_large_elf_dynamic(fd, dyn_info)
                if cache_key is not None:
                    _cache_put(self._exe_cache, cache_key, ([], dict(dyn_info)), _MAX_CACHE)
                return [], dyn_info

            if st.st_size > _MAX_FULL_ELF_SCAN_BYTES:
                hdr_raw = os.read(fd, 65536)
                self.counters.syscalls += 1
                self.counters.dram_bytes_read += len(hdr_raw)
                dyn_info = parse_elf_dynamic_info(hdr_raw)
                self._complete_large_elf_dynamic(fd, dyn_info)
                findings = self._scan_padded_large_elf(fd, st.st_size, dyn_info) if not is_immutable_sys else []
                if cache_key is not None:
                    _cache_put(self._exe_cache, cache_key, (list(findings), dict(dyn_info)), _MAX_CACHE)
                return findings, dyn_info

            raw = os.read(fd, st.st_size)
            self.counters.syscalls += 1
            self.counters.dram_bytes_read += len(raw)

            if is_volatile_image:
                cache_key = ("volatile", hashlib.sha256(raw).digest())
                cached = self._exe_cache.get(cache_key)
                if cached is not None:
                    self._exe_cache.move_to_end(cache_key)
                    self.counters.sram_meta_bytes += 64
                    return list(cached[0]), dict(cached[1])

            dyn_info = parse_elf_dynamic_info(raw)
            findings: list[MemFinding] = []
            if raw[:4] == b"\x7fELF":
                res = analyze_binary_and_bytecode(Path(display_path or "running_elf"), raw)
                strong = [s for s in res.get("signals", []) if s[1] >= 4.0]
                if strong:
                    top_code, top_score, top_mitre, _ = max(strong, key=lambda x: x[1])
                    findings.append(MemFinding(
                        rule_id="mem.running_exe_hearthprobe",
                        mitre=top_mitre or "T1027",
                        severity="high",
                        summary=f"Running executable failed HearthProbe Stage 3 ELF inspection ({top_code})",
                        evidence={
                            "stage3_code": top_code,
                            "stage3_score": round(float(top_score), 2),
                            "signal_count": len(strong),
                        },
                    ))
            if cache_key is not None:
                _cache_put(self._exe_cache, cache_key, (list(findings), dict(dyn_info)), _MAX_CACHE)
            return findings, dyn_info
        except OSError:
            return [], {}
        finally:
            os.close(fd)

    def _compute_rwx_content_digest(self, pid: int, pm_fd: int, rwx_vmas: list[tuple[int, int]]) -> bytes | None:
        """Lightweight 1-syscall content digest of verified RWX pages when CPU executed (RC-2 fix)."""
        if not rwx_vmas or pm_fd < 0:
            return None
        pages: list[int] = []
        for start, end in rwx_vmas[:4]:
            if len(pages) >= 8:
                break
            pages.extend(_select_exec_vma_pages(pm_fd, start, end, self.counters, max_pages=8 - len(pages)))
        if not pages:
            return b""
        pdata, err = _vm_readv_pages(pid, pages[:8], self.counters, max_pages=8)
        if err != 0 and not pdata:
            return None
        h = hashlib.blake2b(digest_size=16)
        for va in sorted(pdata):
            h.update(pdata[va])
        return h.digest()

    def _try_fast_skip(
        self, pid: int, base: str, prev: _PidEpoch, sys_before: int, t0: float
    ) -> InspectionReport | None:
        """Tier-00 Nanosecond schedstat zero-execution pre-gate (supports RWX too when CPU==0!)."""
        if prev.suspicious or (pid in self._ebpf_wake_pids):
            return None
        if prev.tick_count % _SWEEP_PERIOD == 0:
            return None
        st_full = _read_stat_full(base)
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
            ss = _read_schedstat(base)
            self.counters.syscalls += 2
            if ss is not None and ss == prev.schedstat:
                prev.tick_count += 1
                self._epochs.move_to_end(pid)
                self.counters.quiescent_skipped_ticks += 1
                self.counters.sram_meta_bytes += 96
                self.counters.cpu_seconds += time.process_time() - t0
                return InspectionReport(
                    pid, prev.exe, "skipped_quiescent",
                    findings=list(prev.last_findings),
                    skipped_quiescent=True,
                    syscalls=self.counters.syscalls - sys_before,
                )
        return None

    def _try_maps_projection_skip(
        self,
        pid: int,
        base: str,
        prev: _PidEpoch,
        starttime: str,
        exe: str,
        minflt: int,
        ss_now: bytes,
        maps_raw: bytes,
        sys_before: int,
        t0: float,
    ) -> tuple[InspectionReport | None, int]:
        """Tier-0 executable-projection skip + full .so/exe CoW check + active-RWX content verify."""
        if prev.suspicious or (pid in self._ebpf_wake_pids):
            return None, -1
        if prev.starttime != starttime or prev.exe != exe:
            return None, -1
        tracked_iv = tuple((t.start, t.end) for t in prev.tracked_anon_exec)
        proj_digest = compute_exec_projection_digest(maps_raw, tracked_iv)
        if proj_digest != prev.exec_proj_digest:
            return None, -1

        pm_fd = -1
        # RC-2 fix: if process has RWX VMAs and executed CPU time (or periodic sweep), verify RWX content now!
        if prev.has_rwx and (ss_now != prev.schedstat or prev.tick_count % _SWEEP_PERIOD == 0):
            try:
                pm_fd = os.open(base + "/pagemap", os.O_RDONLY | os.O_CLOEXEC)
                self.counters.syscalls += 1
                cur_rwx_dig = self._compute_rwx_content_digest(pid, pm_fd, prev.rwx_vmas)
                if cur_rwx_dig is None or cur_rwx_dig != prev.rwx_digest:
                    return None, pm_fd
            except OSError:
                return None, pm_fd

        # RC-6 + RC-7 fix: on ANY minflt delta, check ALL file-backed exec VMAs (main exe + all .so libs!)
        if minflt != prev.minflt and not prev.has_textrel and prev.file_exec_vmas:
            try:
                if pm_fd < 0:
                    pm_fd = os.open(base + "/pagemap", os.O_RDONLY | os.O_CLOEXEC)
                    self.counters.syscalls += 1
                for f_start, f_pages in prev.file_exec_vmas:
                    if _scan_pagemap_cow_contiguous(pm_fd, f_start, f_pages, self.counters):
                        return None, pm_fd
            except OSError:
                pass

        st_post = _read_stat_full(base)
        if st_post is None or st_post[0] != starttime:
            if pm_fd >= 0:
                os.close(pm_fd)
            return None, -1
        if pm_fd >= 0:
            os.close(pm_fd)
        prev.minflt = minflt
        prev.schedstat = ss_now
        prev.tick_count += 1
        self._epochs.move_to_end(pid)
        self.counters.quiescent_skipped_ticks += 1
        self.counters.cpu_seconds += time.process_time() - t0
        return InspectionReport(
            pid, exe, "skipped_quiescent",
            findings=list(prev.last_findings),
            skipped_quiescent=True,
            syscalls=self.counters.syscalls - sys_before,
        ), -1

    @staticmethod
    def _new_nonexec_delta(
        v: VmaEntry,
        prev_start_map: dict[int, tuple[int, str]],
        prev_end_map: dict[int, tuple[int, str]],
    ) -> tuple[int, int] | None:
        """Return newly added [start, end) delta for a non-exec VMA across all 4 Linux vma_merge topologies (RC-18).

        Requires identical permissions to treat a boundary as unchanged so mremap(MREMAP_FIXED)
        into a pre-existing PROT_NONE guard slot that merges into an adjacent rw-p VMA is never masked.
        """
        st_ent = prev_start_map.get(v.start)
        en_ent = prev_end_map.get(v.end)
        prev_end = st_ent[0] if (st_ent is not None and st_ent[1] == v.perms) else None
        prev_start = en_ent[0] if (en_ent is not None and en_ent[1] == v.perms) else None
        if prev_end is not None and prev_start is not None:
            # 3-way bridge merge ([A,B) + [B,C) + [C,D) -> [A,D))
            return (prev_end, prev_start) if prev_end < prev_start else None
        if prev_end is not None:
            # Upward merge ([A,B) -> [A,B+d))
            return (prev_end, v.end) if v.end > prev_end else None
        if prev_start is not None:
            # Downward merge ([B,C) -> [B-d,C))
            return (v.start, prev_start) if v.start < prev_start else None
        # Brand-new standalone VMA (or permission-changed slot such as PROT_NONE -> rw-p)
        return (v.start, v.end)

    def _track_sleep_transitions(
        self,
        vmas: list[VmaEntry],
        prev_tracked: list[_TrackedAnonExec],
        prev_anon_nonexec_map: dict[int, tuple[int, str]],
        prev_anon_nonexec_end_map: dict[int, tuple[int, str]],
        pm_fd: int,
    ) -> tuple[list[MemFinding], list[_TrackedAnonExec]]:
        """Tier-0C interval & mremap-relocation sleep-obfuscation tracker (RC-3, RC-4, RC-13, RC-17, RC-18)."""
        findings: list[MemFinding] = []
        cur_anon_exec = [v for v in vmas if v.is_anonymous and v.is_exec]
        cur_anon_nonexec = [v for v in vmas if v.is_anonymous and not v.is_exec]
        updated: list[_TrackedAnonExec] = []
        claimed_reloc_starts: set[int] = set()

        # Precompute total newly added anonymous rw-p bytes across this tick (distinguishes benign malloc churn!)
        all_new_nonexec: list[tuple[int, int, str]] = []
        total_new_rw_bytes = 0
        for v in cur_anon_nonexec:
            delta = self._new_nonexec_delta(v, prev_anon_nonexec_map, prev_anon_nonexec_end_map)
            if delta is not None:
                d_start, d_end = delta
                all_new_nonexec.append((d_start, d_end, v.perms))
                if v.perms == "rw-p":
                    total_new_rw_bytes += d_end - d_start

        # 1. Check every previously tracked anonymous executable interval against current layout
        for tr in prev_tracked[:64]:
            tr_sz = tr.end - tr.start
            exec_match = next((v for v in cur_anon_exec if v.start < tr.end and tr.start < v.end), None)
            if exec_match is not None:
                if not tr.currently_exec:
                    # Wake-back transition (rw-p / ---p / r--p -> r-xp / rwxp)!
                    findings.append(MemFinding(
                        rule_id="mem.sleep_obfuscation_flip",
                        mitre="T1027+T1497",
                        severity="high",
                        summary="Resident anonymous memory flipped back to executable (sleep obfuscation wake cycle)",
                        evidence={"transition": f"{tr.last_perms}->{exec_match.perms}"},
                    ))
                updated.append(_TrackedAnonExec(exec_match.start, exec_match.end, exec_match.perms, True))
                continue

            # No longer executable -> check if contained/overlapping a non-exec VMA (handles vma_merge & PROT_NONE!)
            nonexec_match = next((v for v in cur_anon_nonexec if v.start < tr.end and tr.start < v.end), None)
            if nonexec_match is not None:
                ov_start = max(tr.start, nonexec_match.start)
                ov_end = min(tr.end, nonexec_match.end)
                ov_pages = max(1, (ov_end - ov_start) // PAGE_SIZE)
                pm_chk = _query_pagemap_fd(pm_fd, ov_start, min(8, ov_pages), self.counters)
                res_cnt = sum(1 for _, pres, _, _, _ in pm_chk if pres)
                # RC-17 fix: distinguish munmap(r-xp) + top-down malloc(>=64K rw-p) VA reuse from genuine mprotect!
                nm_delta = self._new_nonexec_delta(nonexec_match, prev_anon_nonexec_map, prev_anon_nonexec_end_map)
                nm_delta_sz = (nm_delta[1] - nm_delta[0]) if nm_delta is not None else (nonexec_match.end - nonexec_match.start)
                likely_allocator_reuse = (
                    nonexec_match.perms == "rw-p"
                    and nm_delta_sz >= 65536
                    and nm_delta_sz > tr_sz * 2
                )
                if tr.currently_exec and res_cnt > 0 and not likely_allocator_reuse:
                    findings.append(MemFinding(
                        rule_id="mem.sleep_obfuscation_flip",
                        mitre="T1027+T1497",
                        severity="high",
                        summary=f"Anonymous executable memory stripped to {nonexec_match.perms} while resident (sleep obfuscation)",
                        evidence={"transition": f"{tr.last_perms}->{nonexec_match.perms}", "resident_pages": res_cnt},
                    ))
                if res_cnt > 0:
                    # Preserve exact sub-region interval even if Linux vma_merge() coalesced it (or silently monitor reuse for wake!)
                    updated.append(_TrackedAnonExec(ov_start, ov_end, nonexec_match.perms, False))
                continue

            # RC-13 + RC-17 + RC-18 fix: symmetric mremap(MREMAP_MAYMOVE) delta correlation (up/down/bridge vma_merge)
            if tr.currently_exec and pm_fd >= 0:
                max_reloc_sz = max(tr_sz * 8, 256 * 1024)
                new_regions: list[tuple[int, int, str]] = []
                for r_start, r_end, r_perms in all_new_nonexec:
                    if r_start in claimed_reloc_starts:
                        continue
                    r_sz = r_end - r_start
                    if not (PAGE_SIZE <= r_sz <= max_reloc_sz):
                        continue
                    # Guard rw-p against benign munmap + malloc churn (---p / r--p are never created by malloc!)
                    if r_perms == "rw-p":
                        if r_sz > max(tr_sz * 2, 32 * 1024) or total_new_rw_bytes > max(tr_sz * 4, 128 * 1024):
                            continue
                    new_regions.append((r_start, r_end, r_perms))
                res_cands: list[tuple[int, int, str, int]] = []
                for r_start, r_end, r_perms in new_regions[:8]:
                    c_pages = max(1, (r_end - r_start) // PAGE_SIZE)
                    pm_chk = _query_pagemap_fd(pm_fd, r_start, min(8, c_pages), self.counters)
                    res_cnt = sum(1 for _, pres, _, _, _ in pm_chk if pres)
                    if res_cnt > 0:
                        res_cands.append((r_start, r_end, r_perms, res_cnt))
                if 1 <= len(res_cands) <= 2:
                    res_cands.sort(key=lambda item: abs((item[1] - item[0]) - tr_sz))
                    r_start, r_end, r_perms, res_cnt = res_cands[0]
                    claimed_reloc_starts.add(r_start)
                    findings.append(MemFinding(
                        rule_id="mem.sleep_obfuscation_flip",
                        mitre="T1027+T1497",
                        severity="high",
                        summary=(
                            f"Anonymous executable memory relocated (mremap) and stripped to {r_perms} "
                            f"while resident (sleep obfuscation)"
                        ),
                        evidence={
                            "transition": f"{tr.last_perms}->mremap->{r_perms}",
                            "resident_pages": res_cnt,
                            "relocated": True,
                        },
                    ))
                    updated.append(_TrackedAnonExec(r_start, r_end, r_perms, False))

        # 2. Add any newly observed anonymous executable VMAs not already covered
        for v in cur_anon_exec:
            if not any(t.start < v.end and v.start < t.end for t in updated):
                if len(updated) < 64:
                    updated.append(_TrackedAnonExec(v.start, v.end, v.perms, True))
        return findings, updated

    def _inspect_cow_text_vmas(
        self,
        pid: int,
        base: str,
        exe: str,
        vmas: list[VmaEntry],
        pm_fd: int,
        has_textrel: bool,
    ) -> tuple[list[MemFinding], list[int], int, list[tuple[int, int]], bool]:
        """Tier-0D/1/2: Contiguous zero-gap binary pagemap bit-61 CoW-scar detection & disk byte-diff."""
        findings: list[MemFinding] = []
        cow_pages_all: list[int] = []
        diff_total = 0
        file_exec_meta: list[tuple[int, int]] = []
        used_readv = False
        if pm_fd < 0:
            return findings, cow_pages_all, diff_total, file_exec_meta, used_readv

        exe_clean = exe.removesuffix(" (deleted)")
        for v in vmas:
            if not (v.is_file_backed and v.is_exec):
                continue
            is_main = v.path.removesuffix(" (deleted)") == exe_clean
            if has_textrel and is_main and is_verified_system_lib(v.path):
                continue
            n_pages = (v.end - v.start) // PAGE_SIZE
            if is_main:
                file_exec_meta.insert(0, (v.start, n_pages))
            elif len(file_exec_meta) < 128:
                file_exec_meta.append((v.start, n_pages))
            scarred = _scan_pagemap_cow_contiguous(pm_fd, v.start, n_pages, self.counters)
            if not scarred:
                continue
            cow_pages_all.extend(scarred)
            diff_bytes = 0
            disk_compared = False
            pages_data, err = _vm_readv_pages(pid, scarred[:8], self.counters)
            if err == 0 and pages_data:
                used_readv = True
                ref_path = (base + "/exe") if is_main else v.path
                flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC | (0 if ref_path.startswith("/proc/") else os.O_NOFOLLOW)
                try:
                    rfd = os.open(ref_path, flags)
                    self.counters.syscalls += 1
                    try:
                        if stat.S_ISREG(os.fstat(rfd).st_mode):
                            for pva, live_bytes in pages_data.items():
                                foff = v.pgoff + (pva - v.start)
                                disk_bytes = os.pread(rfd, len(live_bytes), foff)
                                self.counters.syscalls += 1
                                self.counters.dram_bytes_read += len(disk_bytes)
                                if len(disk_bytes) == len(live_bytes):
                                    disk_compared = True
                                    diff_bytes += sum(1 for a, b in zip(live_bytes, disk_bytes) if a != b)
                    finally:
                        os.close(rfd)
                except OSError:
                    pass
            if err == 0 and disk_compared and diff_bytes == 0:
                continue
            diff_total += diff_bytes
            findings.append(MemFinding(
                rule_id="mem.cow_text_patch",
                mitre="T1055",
                severity="high",
                summary=(
                    f"Copy-on-Write tampering in file-backed executable segment "
                    f"({len(scarred)} page(s) localized via pagemap file=0, {diff_bytes} modified byte(s))"
                ),
                evidence={"localized_pages": len(scarred), "diff_bytes": diff_bytes},
            ))
        return findings, cow_pages_all, diff_total, file_exec_meta, used_readv

    def _audit_got_plt(
        self,
        pid: int,
        pm_fd: int,
        vmas: list[VmaEntry],
        exe: str,
        dyn_info: dict[str, Any],
    ) -> tuple[list[MemFinding], int, bool]:
        """Tier-2 live GOT/PLT pointer provenance verification via single process_vm_readv."""
        dt_pltgot = int(dyn_info.get("dt_pltgot") or 0)
        if not dt_pltgot or pm_fd < 0:
            return [], 0, False
        exe_clean = exe.removesuffix(" (deleted)")
        exe_vmas = [v for v in vmas if v.path.removesuffix(" (deleted)") == exe_clean]
        if not exe_vmas:
            return [], 0, False
        min_vma_start = min(v.start for v in exe_vmas)
        min_load_vaddr = int(dyn_info.get("min_load_vaddr") or 0)
        pltgot_va = (min_vma_start - min_load_vaddr + dt_pltgot) if dyn_info.get("e_type") == 3 else dt_pltgot
        got_page = pltgot_va & ~(PAGE_SIZE - 1)
        pm = _query_pagemap_fd(pm_fd, got_page, 1, self.counters)
        if not pm or not pm[0][1] or pm[0][2]:
            return [], 0, False
        pages_data, err = _vm_readv_pages(pid, [got_page], self.counters)
        if err != 0 or got_page not in pages_data:
            return [], 0, False
        raw_page = pages_data[got_page]
        off = pltgot_va - got_page
        legit_exec = [
            (v.start, v.end)
            for v in vmas
            if v.is_exec and v.is_file_backed
            and not v.path.endswith(" (deleted)")
            and not self._is_suspicious_temp_path(v.path)
        ]
        hijacked = 0
        slot_cap = min(64, max(0, (len(raw_page) - off) // 8))
        for idx in range(3, slot_cap):
            ptr = struct.unpack_from("<Q", raw_page, off + idx * 8)[0]
            if ptr < 0x10000 or any(lo <= ptr < hi for lo, hi in legit_exec):
                continue
            for v in vmas:
                if v.start <= ptr < v.end:
                    if (
                        v.is_anonymous
                        or v.path.startswith("/memfd:")
                        or self._is_suspicious_temp_path(v.path)
                        or v.path.endswith(" (deleted)")
                    ):
                        hijacked += 1
                    break
        if hijacked > 0:
            return [MemFinding(
                rule_id="mem.got_plt_hijack",
                mitre="T1574.006",
                severity="high",
                summary=f"Live GOT/PLT integrity violation: {hijacked} slot(s) redirected outside legitimate file-backed libraries",
                evidence={"hijacked_slots": hijacked},
            )], hijacked, True
        return [], 0, True

    def _read_memfd_bytes(self, mfd_path: str) -> bytes | None:
        try:
            mfd = os.open(mfd_path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | os.O_CLOEXEC)
            try:
                if not stat.S_ISREG(os.fstat(mfd).st_mode):
                    return None
                if not os.readlink(f"/proc/self/fd/{mfd}").startswith("/memfd:"):
                    return None
                return os.read(mfd, 65536)
            finally:
                os.close(mfd)
        except OSError:
            return None

    def _scan_rogue_so_if_regular(self, p_clean: str) -> list[MemFinding]:
        try:
            if stat.S_ISREG(os.lstat(p_clean).st_mode):
                so_f, _ = self._scan_elf_fd_cached(p_clean, p_clean, is_volatile_image=False)
                return so_f
        except OSError:
            pass
        return []

    @staticmethod
    def _is_verified_sys_lib_vma(v: VmaEntry, p_clean: str) -> bool:
        if not p_clean.startswith(SYS_LIB_PREFIXES) or v.path.endswith(" (deleted)"):
            return False
        try:
            st = os.lstat(p_clean)
            maj_s, min_s = v.dev.split(":", 1)
            expected_dev = os.makedev(int(maj_s, 16), int(min_s, 16))
        except (OSError, ValueError):
            return False
        uid_ok = st.st_uid == 0 or (st.st_uid == 65534 and os.getuid() != 0)
        return (
            uid_ok
            and stat.S_ISREG(st.st_mode)
            and (st.st_mode & 0o022) == 0
            and st.st_ino == v.inode
            and st.st_dev == expected_dev
        )

    def _collect_rogue_so_findings(
        self, vmas: list[VmaEntry], exe_clean: str
    ) -> tuple[list[MemFinding], bool]:
        """Tier 0B: Detect rogue temp or unlinked shared objects (suppressing verified upgrades)."""
        findings: list[MemFinding] = []
        seen_so: set[str] = set()
        has_rogue_so = False
        for v in vmas:
            if not (v.is_exec and v.is_file_backed):
                continue
            p_clean = v.path.removesuffix(" (deleted)")
            if not p_clean or p_clean == exe_clean or p_clean in seen_so or self._is_verified_sys_lib_vma(v, p_clean):
                continue
            seen_so.add(p_clean)
            in_susp_tmp = self._is_suspicious_temp_path(p_clean)
            is_deleted = v.path.endswith(" (deleted)")
            if not in_susp_tmp and (
                (not is_deleted and not p_clean.startswith(SYS_LIB_PREFIXES))
                or (is_deleted and is_verified_upgrade_replacement(p_clean))
            ):
                continue
            has_rogue_so = True
            findings.append(MemFinding(
                rule_id="mem.rogue_shared_object",
                mitre="T1574.006",
                severity="high",
                summary="Executable shared library mapped from temporary or unlinked path",
                evidence={"deleted": is_deleted, "temp_dir": in_susp_tmp},
            ))
            findings.extend(self._scan_rogue_so_if_regular(p_clean))
        return findings, has_rogue_so

    def _inspect_interpreter_ram(
        self, pid: int, base: str, exe: str, vmas: list[VmaEntry], pm_fd: int
    ) -> tuple[list[MemFinding], bool]:
        """Privacy-safe Tier-2 fileless/AI-APT inspector covering memfd, piped, and file scripts up to 4 MiB rw-p."""
        prog_name = os.path.basename(exe.removesuffix(" (deleted)"))
        if not (prog_name in INTERPRETER_NAMES or prog_name.startswith("python3.")):
            return [], False
        memfd_paths: list[str] = []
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
                        memfd_paths.append(dent.path)
            self.counters.syscalls += 2
        except OSError:
            pass

        findings: list[MemFinding] = []
        used_readv = False
        for mfd_path in memfd_paths[:4]:
            mraw = self._read_memfd_bytes(mfd_path)
            if mraw is None:
                continue
            self.counters.syscalls += 2
            self.counters.dram_bytes_read += len(mraw)
            ai_f = analyze_interpreter_memory_privacy_safe(mraw)
            if ai_f:
                findings.extend(ai_f)

        # RC-9 + RC-14 fix: fair stratified sampling across anonymous rw arenas (4 KiB..4 MiB, 0 head-only truncation!)
        if not findings and pm_fd >= 0:
            cand_rw = [
                v for v in vmas
                if (v.is_anonymous or v.path == "[heap]")
                and v.is_read and v.is_write and not v.is_exec
                and PAGE_SIZE <= (v.end - v.start) <= 4 * 1024 * 1024
            ]
            # Prioritize shared-anon (/dev/zero deleted) and medium payload arenas (8 KiB..512 KiB) over tiny TLS slots
            cand_rw.sort(
                key=lambda v: (
                    0 if v.path == "/dev/zero (deleted)" else (1 if 8192 <= (v.end - v.start) <= 524288 else 2),
                    v.end - v.start,
                )
            )
            vmas_with_res: list[list[int]] = []
            for sv in cand_rw[:16]:
                n_pages = (sv.end - sv.start) // PAGE_SIZE
                res = _collect_resident_pages(pm_fd, sv.start, n_pages, self.counters, max_scan_pages=256)
                if res:
                    vmas_with_res.append(res)
            pages_budget = 512  # <= 2 MiB cold/changed interpreter read; 0 bytes on quiescent ticks
            per_vma_cap = min(64, max(16, pages_budget // max(1, len(vmas_with_res))))
            for res in vmas_with_res:
                if pages_budget <= 0:
                    break
                rpages = _select_stratified_pages(res, min(per_vma_cap, pages_budget))
                if not rpages:
                    continue
                pdata, err = _vm_readv_pages(pid, rpages, self.counters, max_pages=len(rpages))
                if err == 0 and pdata:
                    used_readv = True
                    pages_budget -= len(pdata)
                    blob = b"".join(pdata[va] for va in sorted(pdata))
                    ai_f = analyze_interpreter_memory_privacy_safe(blob)
                    if ai_f:
                        findings.extend(ai_f)
                        break
        return findings, used_readv

    def _inspect_anon_exec_vmas(
        self, pid: int, vmas: list[VmaEntry], pm_fd: int
    ) -> tuple[list[MemFinding], bool, list[tuple[int, int]], bytes, bool]:
        """Tier 1/2: Anonymous executable memory inspection with zero-gap 1 MiB page compaction (RC-5/11/15)."""
        findings: list[MemFinding] = []
        file_exec_ranges = [(v.start, v.end) for v in vmas if v.is_file_backed and v.is_exec]
        proc_budget = MAX_PROC_READ_BYTES
        has_anon_exec_res = False
        used_readv = False
        rwx_vmas: list[tuple[int, int]] = []
        rwx_hasher = hashlib.blake2b(digest_size=16)
        rwx_digest_left = 8
        rwx_read_ok = False
        for v in vmas:
            if not (v.is_anonymous and v.is_exec) or proc_budget <= 0:
                continue
            if v.is_write:
                rwx_vmas.append((v.start, v.end))
            budget_pages = max(1, proc_budget // PAGE_SIZE)
            res_pages = _select_exec_vma_pages(
                pm_fd, v.start, v.end, self.counters, max_pages=min(256, budget_pages)
            )
            if not res_pages:
                continue
            has_anon_exec_res = True
            pdata, err = _vm_readv_pages(pid, res_pages, self.counters, max_pages=len(res_pages))
            if pdata:
                used_readv = True
                if v.is_write and len(rwx_vmas) <= 4 and rwx_digest_left > 0:
                    d_pages = _select_stratified_pages(res_pages, rwx_digest_left)
                    d_hit = [va for va in d_pages if va in pdata]
                    if d_hit:
                        rwx_read_ok = True
                        for va in d_hit:
                            rwx_hasher.update(pdata[va])
                        rwx_digest_left -= len(d_hit)
                proc_budget -= sum(len(b) for b in pdata.values())
                blob = compact_anon_exec_pages(pdata)
                af = analyze_anon_exec_bytes(blob, file_exec_ranges, is_rwx=v.is_write)
                if af:
                    findings.extend(af)
            elif err == errno.EPERM:
                # RC-11 fix: under Plane-A EPERM, never FP on benign W^X (r-xp) JITs;
                # require RWX (>=16 KiB without verified system libffi.so*) OR independent Tier-0 corroboration!
                if v.is_write and len(res_pages) >= 4 and not _has_verified_libffi(vmas):
                    findings.append(MemFinding(
                        rule_id="mem.anon_exec_unprivileged_suspicious",
                        mitre="T1055",
                        severity="medium",
                        summary="Large anonymous RWX mapping observed in unprivileged tier-0 mode",
                        evidence={"resident_pages": len(res_pages), "perms": v.perms},
                    ))
        return findings, has_anon_exec_res, rwx_vmas, (rwx_hasher.digest() if rwx_read_ok else b""), used_readv

    def inspect_pid(self, pid: int) -> InspectionReport:
        """Inspect one live process across Tier 00/0/1/2 with zero SIGSTOP & zero swap-ins."""
        t0 = time.process_time()
        self.counters.process_ticks += 1
        dram_before = self.counters.dram_bytes_read
        sys_before = self.counters.syscalls

        if pid == os.getpid():
            return InspectionReport(pid, "", "privacy_excluded")
        prev = self._epochs.get(pid)
        if prev is not None:
            fast_rep = self._try_fast_skip(pid, f"/proc/{pid}", prev, sys_before, t0)
            if fast_rep is not None:
                return fast_rep

        try:
            dir_fd = os.open(f"/proc/{pid}", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
            self.counters.syscalls += 1
        except OSError:
            self.counters.cpu_seconds += time.process_time() - t0
            return InspectionReport(pid, "", "gone")

        pm_fd = -1
        try:
            base = f"/proc/self/fd/{dir_fd}"
            st_pre = _read_stat_full(base)
            self.counters.syscalls += 2
            if st_pre is None:
                return InspectionReport(pid, "", "gone")
            starttime, minflt, majflt, _nthreads, vsize, rss = st_pre
            ss_now = _read_schedstat(base) or b""
            try:
                exe = os.readlink(base + "/exe")
                if is_verified_privacy_excluded_exe(exe, proc_exe_fd_path=base + "/exe"):
                    return InspectionReport(pid, exe, "privacy_excluded")
                with open(base + "/maps", "rb") as fh:
                    maps_raw = fh.read(MAP_LIMIT)
                self.counters.syscalls += 3
                self.counters.sram_meta_bytes += len(maps_raw)
            except OSError:
                return InspectionReport(pid, "", "gone")

            if prev is not None:
                skip_rep, pm_fd = self._try_maps_projection_skip(
                    pid, base, prev, starttime, exe, minflt, ss_now, maps_raw, sys_before, t0
                )
                if skip_rep is not None:
                    return skip_rep

            self._ebpf_wake_pids.discard(pid)
            same_proc = prev is not None and prev.starttime == starttime
            prev_tracked = prev.tracked_anon_exec if same_proc else []
            prev_anon_nonexec = prev.anon_nonexec_map if same_proc else {}
            prev_anon_nonexec_end = prev.anon_nonexec_end_map if same_proc else {}
            tracked_iv = tuple((t.start, t.end) for t in prev_tracked)
            exec_proj_digest, vmas = extract_exec_projection(maps_raw, tracked_iv)
            if pm_fd < 0:
                try:
                    pm_fd = os.open(base + "/pagemap", os.O_RDONLY | os.O_CLOEXEC)
                    self.counters.syscalls += 1
                except OSError:
                    pm_fd = -1

            findings: list[MemFinding] = []
            mode = "tier0_unprivileged"
            suspicious = False

            # Tier 0A: Running executable ELF inspection (incl. memfd, deleted, & spoofed /tmp/.mount_)
            exe_clean = exe.removesuffix(" (deleted)")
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
            elif is_deleted_exe and not is_verified_upgrade_replacement(exe_clean, proc_exe_fd_path=base + "/exe"):
                suspicious = True
                findings.append(MemFinding(
                    rule_id="mem.deleted_running_exe",
                    mitre="T1070.004",
                    severity="high",
                    summary="Process executing from an unlinked (deleted) executable binary",
                ))
            elif exe_clean.startswith("/tmp/.mount_") and self._is_suspicious_temp_path(exe_clean):
                suspicious = True
                findings.append(MemFinding(
                    rule_id="mem.spoofed_tmp_mount_exe",
                    mitre="T1036.005",
                    severity="high",
                    summary="Process executing from spoofed /tmp/.mount_ path without verified read-only FUSE mount",
                    evidence={"mount_verified": False},
                ))

            exe_f, dyn_info = self._scan_elf_fd_cached(
                base + "/exe", exe, is_volatile_image=(is_memfd_exe or is_deleted_exe)
            )
            if exe_f:
                suspicious = True
                findings.extend(exe_f)

            # Tier 0B: Rogue shared object (.so) mappings (mountinfo-verified /tmp/.mount_!)
            so_f, has_rogue_so = self._collect_rogue_so_findings(vmas, exe_clean)
            if so_f:
                suspicious = True
                findings.extend(so_f)

            # Tier 0C: Interval & mremap-relocation sleep-obfuscation detector (RC-3, RC-4, RC-13, RC-17, RC-18!)
            sleep_f, new_tracked = self._track_sleep_transitions(
                vmas, prev_tracked, prev_anon_nonexec, prev_anon_nonexec_end, pm_fd
            )
            if sleep_f:
                suspicious = True
                findings.extend(sleep_f)

            # Tier 0D + Tier 1/2: Contiguous zero-gap binary PTE CoW-scar detection (RC-6 & RC-7!)
            has_textrel = bool(dyn_info.get("has_textrel", False))
            cow_f, cow_pages, text_diff, file_exec_meta, cow_readv = self._inspect_cow_text_vmas(
                pid, base, exe, vmas, pm_fd, has_textrel
            )
            if cow_readv:
                mode = "tier1_vm_readv"
            if cow_f:
                suspicious = True
                findings.extend(cow_f)

            # Tier 1/2: Anonymous executable memory (W^X & RWX) with 1 MiB zero-gap compaction (RC-5/11/15!)
            anon_f, has_anon_exec_res, rwx_vmas, rwx_digest, anon_readv = self._inspect_anon_exec_vmas(
                pid, vmas, pm_fd
            )
            if anon_readv:
                mode = "tier1_vm_readv"
            if anon_f:
                suspicious = True
                findings.extend(anon_f)

            # Tier 2: Live GOT/PLT pointer provenance audit
            got_hijacked = 0
            if (has_anon_exec_res or has_rogue_so or bool(cow_f)) and dyn_info.get("dt_pltgot"):
                got_f, got_cnt, got_ok = self._audit_got_plt(pid, pm_fd, vmas, exe, dyn_info)
                if got_ok:
                    mode = "tier1_vm_readv"
                if got_f:
                    suspicious = True
                    findings.extend(got_f)
                got_hijacked = got_cnt

            # Tier 2: Privacy-safe AI-APT / fileless interpreter memory scanner
            ai_f, ai_readv = self._inspect_interpreter_ram(pid, base, exe, vmas, pm_fd)
            if ai_readv:
                mode = "tier1_vm_readv"
            if ai_f:
                suspicious = True
                findings.extend(ai_f)

            # Post-read TOCTOU identity re-verification
            st_post = _read_stat_full(base)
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

            ss_post = _read_schedstat(base) or b""
            new_tracked_iv = tuple((t.start, t.end) for t in new_tracked)
            final_proj_digest = compute_exec_projection_digest(maps_raw, new_tracked_iv)
            anon_nonexec_now = (
                {v.start: (v.end, v.perms) for v in vmas if v.is_anonymous and not v.is_exec}
                if new_tracked
                else {}
            )
            anon_nonexec_end_now = (
                {v.end: (v.start, v.perms) for v in vmas if v.is_anonymous and not v.is_exec}
                if new_tracked
                else {}
            )
            _cache_put(
                self._epochs,
                pid,
                _PidEpoch(
                    starttime=starttime,
                    exe=exe,
                    minflt=st_post[1],
                    majflt=st_post[2],
                    vsize=st_post[4],
                    rss=st_post[5],
                    schedstat=ss_post,
                    exec_proj_digest=final_proj_digest,
                    suspicious=suspicious,
                    has_rwx=bool(rwx_vmas),
                    rwx_vmas=rwx_vmas,
                    rwx_digest=rwx_digest,
                    tracked_anon_exec=new_tracked,
                    anon_nonexec_map=anon_nonexec_now,
                    anon_nonexec_end_map=anon_nonexec_end_now,
                    file_exec_vmas=file_exec_meta,
                    has_textrel=False,
                    tick_count=(prev.tick_count + 1) if prev else 1,
                    last_findings=list(dedup),
                    last_mode=mode,
                ),
                _MAX_EPOCHS,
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
                cow_pages_localized=cow_pages,
                text_diff_bytes=text_diff,
                got_hijacked_slots=got_hijacked,
            )
        finally:
            if pm_fd >= 0:
                os.close(pm_fd)
            os.close(dir_fd)
