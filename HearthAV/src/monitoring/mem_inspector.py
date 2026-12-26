# SPDX-License-Identifier: GPL-2.0-only
"""HearthMem v1: Battery-optimized 3-tier dual-plane live process memory inspector.

Graduated from Session 5 (HearthMem v1, H1-H8):
  - Tier 00: Nanosecond /proc/<pid>/schedstat + /proc/<pid>/stat single-thread zero-
    execution pre-gate (with periodic 1-in-8 anti-external-injection maps sweep).
  - Tier 0:  Zero-smaps binary /proc/<pid>/pagemap pread() CoW-scar oracle (bit-63
    present && bit-62 !swapped && bit-61 file==0 on file-backed r-xp VMAs, immune to
    tmpfs Private_Dirty false positives), cached untruncated /proc/<pid>/exe & rogue
    .so HearthProbe Stage 3 scanning (covering deleted & memfd: binaries even under
    yama/ptrace_scope=1!), and temporal r-xp <-> rw-p sleep-obfuscation tracking.
  - Tier 1:  Zero-SIGSTOP resident-only batched process_vm_readv() scatter-gather with
    pre/post (pid, starttime, exe) TOCTOU verification and graceful Yama degradation.
  - Tier 2:  Disk-vs-memory .text byte-diff, live GOT/PLT pointer provenance audit,
    anti-masquerade JIT/libffi-vs-shellcode discriminator, and privacy-safe AI-APT
    interpreter memory inspection.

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
    BENIGN_TMP_PREFIXES,
    INTERPRETER_NAMES,
    MAP_LIMIT,
    MAX_BATCH_PAGES,
    MAX_PROC_READ_BYTES,
    PAGE_SIZE,
    SYS_LIB_PREFIXES,
    EnergyStats,
    InspectionReport,
    MemFinding,
    VmaEntry,
    analyze_anon_exec_bytes,
    analyze_interpreter_memory_privacy_safe,
    compute_exec_projection_digest,
    extract_exec_projection,
    parse_elf_dynamic_info,
    parse_stat_fields,
)

_MAX_FULL_ELF_SCAN_BYTES = 12 * 1024 * 1024
_SYS_FAST_HDR_THRESHOLD = 4 * 1024 * 1024
_PADDED_SECTION_CAP = 512 * 1024
_MAX_EPOCHS = 512
_MAX_CACHE = 256
_SWEEP_PERIOD = 8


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
    ever_exec_starts: set[int]
    vma_perms: dict[int, tuple[int, str, int, bool]]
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


def _query_pagemap_strided(
    pm_fd: int, start_va: int, total_pages: int, counters: EnergyStats, *, cap: int = 256
) -> list[tuple[int, bool, bool, bool, bool]]:
    """Cover contiguous first `cap` pages, plus strided windows for >1 MiB segments."""
    if total_pages <= cap:
        return _query_pagemap_fd(pm_fd, start_va, total_pages, counters)
    out = _query_pagemap_fd(pm_fd, start_va, cap, counters)
    # Sample 4 evenly-spaced 16-page windows across the tail of large .text segments
    tail_pages = total_pages - cap
    step = max(16, tail_pages // 4)
    for idx in range(4):
        off_pages = cap + idx * step
        if off_pages >= total_pages:
            break
        out.extend(_query_pagemap_fd(pm_fd, start_va + off_pages * PAGE_SIZE, min(16, total_pages - off_pages), counters))
    return out


def _vm_readv_pages(
    pid: int, page_addrs: list[int], counters: EnergyStats
) -> tuple[dict[int, bytes], int]:
    """Single-syscall zero-SIGSTOP batched process_vm_readv over verified resident pages."""
    if not page_addrs:
        return {}, 0
    addrs = page_addrs[:MAX_BATCH_PAGES]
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
        return {}, err if err else errno.EPERM
    counters.dram_bytes_read += int(ret)
    result: dict[int, bytes] = {}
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

    def _scan_padded_large_elf(self, fd: int, display_path: str, dyn_info: dict[str, Any]) -> list[MemFinding]:
        """Bounded section-level scan for >12 MiB non-system/volatile padded ELFs."""
        findings: list[MemFinding] = []
        if dyn_info.get("has_rwx_load") or dyn_info.get("has_execstack"):
            findings.append(MemFinding(
                rule_id="mem.running_exe_hearthprobe",
                mitre="T1027",
                severity="high",
                summary="Large running ELF declares RWX load segment or executable stack",
                evidence={"rwx_load": bool(dyn_info.get("has_rwx_load")), "execstack": bool(dyn_info.get("has_execstack"))},
            ))
        sampled = bytearray()
        for p_flags, p_off, p_filesz in dyn_info.get("load_segments", [])[:4]:
            if p_filesz <= 0 or len(sampled) >= _PADDED_SECTION_CAP:
                continue
            take = min(int(p_filesz), _PADDED_SECTION_CAP - len(sampled))
            try:
                chunk = os.pread(fd, take, int(p_off))
                self.counters.syscalls += 1
                self.counters.dram_bytes_read += len(chunk)
                sampled.extend(chunk)
            except OSError:
                continue
        if sampled:
            findings.extend(analyze_anon_exec_bytes(bytes(sampled), [], is_rwx=False))
        return findings

    def _scan_elf_fd_cached(
        self, fd_path: str, display_path: str, *, is_volatile_image: bool
    ) -> tuple[list[MemFinding], dict[str, Any]]:
        """Scan /proc/<pid>/exe or mapped .so once per verified binary identity via HearthProbe."""
        flags = os.O_RDONLY | os.O_CLOEXEC | (0 if fd_path.startswith("/proc/") else os.O_NOFOLLOW)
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
                if cache_key is not None:
                    _cache_put(self._exe_cache, cache_key, ([], dict(dyn_info)), _MAX_CACHE)
                return [], dyn_info

            if st.st_size > _MAX_FULL_ELF_SCAN_BYTES:
                hdr_raw = os.read(fd, 65536)
                self.counters.syscalls += 1
                self.counters.dram_bytes_read += len(hdr_raw)
                dyn_info = parse_elf_dynamic_info(hdr_raw)
                findings = self._scan_padded_large_elf(fd, display_path, dyn_info) if not is_immutable_sys else []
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

    def _try_fast_skip(
        self, pid: int, base: str, prev: _PidEpoch, sys_before: int, t0: float
    ) -> InspectionReport | None:
        """Tier-00 Nanosecond schedstat pre-gate + Tier-0 executable-projection skip."""
        if prev.suspicious or (pid in self._ebpf_wake_pids):
            return None

        # Tier-00: single-threaded zero-nanosecond execution pre-gate (1-in-8 anti-injection sweep)
        if not prev.has_rwx and (prev.tick_count % _SWEEP_PERIOD != 0):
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
        maps_raw: bytes,
        sys_before: int,
        t0: float,
    ) -> tuple[InspectionReport | None, int]:
        """Tier-0 executable-projection skip + 1-pread .text pagemap CoW check on minflt delta."""
        if prev.suspicious or (pid in self._ebpf_wake_pids):
            return None, -1
        if prev.starttime != starttime or prev.exe != exe:
            return None, -1
        # Verified-clean RWX processes (e.g. libffi) re-verify content periodically (every 8th tick)
        if prev.has_rwx and (prev.tick_count % _SWEEP_PERIOD == 0):
            return None, -1
        proj_digest = compute_exec_projection_digest(maps_raw, prev.ever_exec_starts)
        if proj_digest != prev.exec_proj_digest:
            return None, -1
        pm_fd = -1
        cow_clean = True
        if minflt != prev.minflt and not prev.has_textrel and prev.file_exec_vmas:
            try:
                pm_fd = os.open(base + "/pagemap", os.O_RDONLY | os.O_CLOEXEC)
                self.counters.syscalls += 1
                for f_start, f_pages in prev.file_exec_vmas[:2]:
                    entries = _query_pagemap_strided(pm_fd, f_start, f_pages, self.counters, cap=64)
                    if any(pres and not swp and not is_file for _, pres, swp, is_file, _ in entries):
                        cow_clean = False
                        break
            except OSError:
                pass
        if not cow_clean:
            return None, pm_fd
        if pm_fd >= 0:
            os.close(pm_fd)
            pm_fd = -1
        prev.minflt = minflt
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

    def _inspect_cow_text_vmas(
        self,
        pid: int,
        base: str,
        exe: str,
        vmas: list[VmaEntry],
        pm_fd: int,
        has_textrel: bool,
    ) -> tuple[list[MemFinding], list[int], int, list[tuple[int, int]], bool]:
        """Tier-0D/1/2: Zero-smaps binary pagemap bit-61 CoW-scar detection & disk byte-diff."""
        findings: list[MemFinding] = []
        cow_pages_all: list[int] = []
        diff_total = 0
        file_exec_meta: list[tuple[int, int]] = []
        used_readv = False
        if has_textrel or pm_fd < 0:
            return findings, cow_pages_all, diff_total, file_exec_meta, used_readv

        exe_clean = exe.removesuffix(" (deleted)")
        for v in vmas:
            if not (v.is_file_backed and v.is_exec):
                continue
            n_pages = (v.end - v.start) // PAGE_SIZE
            is_main = v.path.removesuffix(" (deleted)") == exe_clean
            if is_main:
                file_exec_meta.insert(0, (v.start, n_pages))
            elif len(file_exec_meta) < 8:
                file_exec_meta.append((v.start, n_pages))
            pm_entries = _query_pagemap_strided(pm_fd, v.start, n_pages, self.counters, cap=256 if is_main else 64)
            scarred = [va for va, pres, swp, is_file, _ in pm_entries if pres and not swp and not is_file]
            if not scarred:
                continue
            cow_pages_all.extend(scarred)
            diff_bytes = 0
            pages_data, err = _vm_readv_pages(pid, scarred[:8], self.counters)
            if err == 0 and pages_data:
                used_readv = True
                ref_path = (base + "/exe") if is_main else v.path
                flags = os.O_RDONLY | os.O_CLOEXEC | (0 if ref_path.startswith("/proc/") else os.O_NOFOLLOW)
                try:
                    rfd = os.open(ref_path, flags)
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
            and not (v.path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) and not v.path.startswith(BENIGN_TMP_PREFIXES))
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
                        or (v.path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) and not v.path.startswith(BENIGN_TMP_PREFIXES))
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

    def _inspect_interpreter_ram(
        self, pid: int, base: str, exe: str, vmas: list[VmaEntry], pm_fd: int
    ) -> tuple[list[MemFinding], bool]:
        """Privacy-safe Tier-2 fileless/AI-APT inspector for script interpreters."""
        prog_name = os.path.basename(exe.removesuffix(" (deleted)"))
        if not (prog_name in INTERPRETER_NAMES or prog_name.startswith("python3.")):
            return [], False
        memfd_paths: list[str] = []
        piped_stdin = False
        try:
            with os.scandir(base + "/fd") as it:
                for idx, dent in enumerate(it):
                    if idx >= 64:
                        break
                    try:
                        tgt = os.readlink(dent.path)
                    except OSError:
                        continue
                    if dent.name == "0" and tgt.startswith(("pipe:[", "/memfd:")):
                        piped_stdin = True
                    if tgt.startswith("/memfd:"):
                        memfd_paths.append(dent.path)
            self.counters.syscalls += 2
        except OSError:
            pass

        findings: list[MemFinding] = []
        used_readv = False
        # Inspect ALL memfd descriptors (4-byte magic + bounded slice -> defeats "wayland" name spoofing!)
        suspicious_trigger = piped_stdin
        for mfd_path in memfd_paths[:4]:
            try:
                with open(mfd_path, "rb") as mfh:
                    mraw = mfh.read(65536)
                self.counters.syscalls += 2
                self.counters.dram_bytes_read += len(mraw)
                if mraw[:4] == b"\x7fELF":
                    suspicious_trigger = True
                ai_f = analyze_interpreter_memory_privacy_safe(mraw)
                if ai_f:
                    findings.extend(ai_f)
                    suspicious_trigger = True
            except OSError:
                continue

        if suspicious_trigger and not findings and pm_fd >= 0:
            small_rw = [
                v for v in vmas
                if v.is_anonymous and v.is_read and v.is_write and not v.is_exec
                and PAGE_SIZE <= (v.end - v.start) <= 65536
            ]
            for sv in small_rw[:4]:
                pm_e = _query_pagemap_fd(pm_fd, sv.start, min(4, (sv.end - sv.start) // PAGE_SIZE), self.counters)
                rpages = [va for va, pres, swp, _, _ in pm_e if pres and not swp]
                if not rpages:
                    continue
                pdata, err = _vm_readv_pages(pid, rpages, self.counters)
                if err == 0 and pdata:
                    used_readv = True
                    blob = b"".join(pdata[va] for va in sorted(pdata))
                    ai_f = analyze_interpreter_memory_privacy_safe(blob)
                    if ai_f:
                        findings.extend(ai_f)
                        break
        return findings, used_readv

    def inspect_pid(self, pid: int) -> InspectionReport:
        """Inspect one live process across Tier 00/0/1/2 with zero SIGSTOP & zero swap-ins."""
        t0 = time.process_time()
        self.counters.process_ticks += 1
        dram_before = self.counters.dram_bytes_read
        sys_before = self.counters.syscalls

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
            try:
                exe = os.readlink(base + "/exe")
                with open(base + "/maps", "rb") as fh:
                    maps_raw = fh.read(MAP_LIMIT)
                self.counters.syscalls += 3
                self.counters.sram_meta_bytes += len(maps_raw)
            except OSError:
                return InspectionReport(pid, "", "gone")

            if prev is not None:
                skip_rep, pm_fd = self._try_maps_projection_skip(
                    pid, base, prev, starttime, exe, minflt, maps_raw, sys_before, t0
                )
                if skip_rep is not None:
                    return skip_rep

            self._ebpf_wake_pids.discard(pid)
            tracked_starts = prev.ever_exec_starts if (prev and prev.starttime == starttime) else set()
            exec_proj_digest, vmas = extract_exec_projection(maps_raw, tracked_starts)
            if pm_fd < 0:
                try:
                    pm_fd = os.open(base + "/pagemap", os.O_RDONLY | os.O_CLOEXEC)
                    self.counters.syscalls += 1
                except OSError:
                    pm_fd = -1

            findings: list[MemFinding] = []
            mode = "tier0_unprivileged"
            suspicious = False

            # Tier 0A: Running executable ELF inspection (incl. memfd & deleted)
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

            exe_f, dyn_info = self._scan_elf_fd_cached(
                base + "/exe", exe, is_volatile_image=(is_memfd_exe or is_deleted_exe)
            )
            if exe_f:
                suspicious = True
                findings.extend(exe_f)

            # Tier 0B: Rogue shared object (.so) mappings
            seen_so: set[str] = set()
            has_rogue_so = False
            exe_clean = exe.removesuffix(" (deleted)")
            for v in vmas:
                if not (v.is_exec and v.is_file_backed):
                    continue
                p_clean = v.path.removesuffix(" (deleted)")
                if not p_clean or p_clean == exe_clean or p_clean in seen_so or p_clean.startswith(SYS_LIB_PREFIXES):
                    continue
                seen_so.add(p_clean)
                in_tmp = p_clean.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) and not p_clean.startswith(BENIGN_TMP_PREFIXES)
                if in_tmp or v.path.endswith(" (deleted)"):
                    suspicious = True
                    has_rogue_so = True
                    findings.append(MemFinding(
                        rule_id="mem.rogue_shared_object",
                        mitre="T1574.006",
                        severity="high",
                        summary="Executable shared library mapped from temporary or unlinked path",
                        evidence={"deleted": v.path.endswith(" (deleted)"), "temp_dir": in_tmp},
                    ))
                    if os.path.isfile(p_clean):
                        so_f, _ = self._scan_elf_fd_cached(p_clean, p_clean, is_volatile_image=False)
                        findings.extend(so_f)

            # Tier 0C: Temporal VMA permission-flip & sleep-obfuscation tracking
            prev_vmas = prev.vma_perms if (prev and prev.starttime == starttime) else {}
            cur_vmas: dict[int, tuple[int, str, int, bool]] = {}
            new_ever_exec = set(tracked_starts)
            for v in vmas:
                if v.is_special:
                    continue
                pe = prev_vmas.get(v.start)
                ever_exec = v.is_exec or (pe[3] if pe else False)
                if ever_exec:
                    new_ever_exec.add(v.start)
                if v.is_exec or ever_exec:
                    cur_vmas[v.start] = (v.end, v.perms, v.inode, ever_exec)
                if v.is_anonymous and pe is not None and pe[2] == 0:
                    old_perms, old_ever_exec = pe[1], pe[3]
                    if ("x" in old_perms) and ("x" not in v.perms) and ("w" in v.perms):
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

            # Tier 0D + Tier 1/2: Zero-smaps binary PTE CoW-scar detection
            has_textrel = bool(dyn_info.get("has_textrel", False))
            cow_f, cow_pages, text_diff, file_exec_meta, cow_readv = self._inspect_cow_text_vmas(
                pid, base, exe, vmas, pm_fd, has_textrel
            )
            if cow_readv:
                mode = "tier1_vm_readv"
            if cow_f:
                suspicious = True
                findings.extend(cow_f)

            # Tier 1/2: Anonymous executable memory (W^X & RWX) semantic analysis
            file_exec_ranges = [(v.start, v.end) for v in vmas if v.is_file_backed and v.is_exec]
            proc_budget = MAX_PROC_READ_BYTES
            has_anon_exec_res = False
            for v in vmas:
                if not (v.is_anonymous and v.is_exec) or proc_budget <= 0:
                    continue
                n_pages = min((v.end - v.start) // PAGE_SIZE, MAX_BATCH_PAGES)
                pm_e = _query_pagemap_fd(pm_fd, v.start, n_pages, self.counters)
                res_pages = [va for va, pres, swp, _, _ in pm_e if pres and not swp]
                if not res_pages:
                    continue
                has_anon_exec_res = True
                pdata, err = _vm_readv_pages(pid, res_pages, self.counters)
                if err == 0 and pdata:
                    mode = "tier1_vm_readv"
                    blob = b"".join(pdata[va] for va in sorted(pdata))
                    proc_budget -= len(blob)
                    af = analyze_anon_exec_bytes(blob, file_exec_ranges, is_rwx=v.is_write)
                    if af:
                        suspicious = True
                        findings.extend(af)
                elif err == errno.EPERM and len(res_pages) >= 4 and not any("libffi" in fv.path for fv in vmas):
                    suspicious = True
                    findings.append(MemFinding(
                        rule_id="mem.anon_exec_unprivileged_suspicious",
                        mitre="T1055",
                        severity="medium",
                        summary="Large anonymous executable mapping observed in unprivileged tier-0 mode",
                        evidence={"resident_pages": len(res_pages), "perms": v.perms},
                    ))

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
            has_rwx = any("wx" in p[1] for p in cur_vmas.values())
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
                    exec_proj_digest=exec_proj_digest,
                    suspicious=suspicious,
                    has_rwx=has_rwx,
                    ever_exec_starts=new_ever_exec,
                    vma_perms=cur_vmas,
                    file_exec_vmas=file_exec_meta,
                    has_textrel=has_textrel,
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
