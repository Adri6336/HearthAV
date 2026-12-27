"""HearthImmune Innate Homeostatic Reflex Engine (EsysGuard + M1/M2/M3)."""
from __future__ import annotations

import hashlib
import os
import secrets
import signal
import stat
import threading
import time
from pathlib import Path
from typing import Callable, Iterable, Sequence

try:
    from .hi_bindings import (
        ContainmentRecord,
        EvidenceSnapshot,
        HICore,
        HIError,
        HIErr,
        HI_COPY_FSYNC,
        HI_REPLACE_FSYNC_DIR,
        HI_REPLACE_REJECT_HARDLINK,
        ResponseLevel,
        ensure_private_dir,
        get_core,
    )
except ImportError:
    from hi_bindings import (
        ContainmentRecord,
        EvidenceSnapshot,
        HICore,
        HIError,
        HIErr,
        HI_COPY_FSYNC,
        HI_REPLACE_FSYNC_DIR,
        HI_REPLACE_REJECT_HARDLINK,
        ResponseLevel,
        ensure_private_dir,
        get_core,
    )

_MAX_EVIDENCE_ELF_BYTES = 16 * 1024 * 1024  # 16 MiB cap for volatile ELF capture
_SYSTEM_EXE_PREFIXES = (
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/libexec/",
    "/lib/",
    "/bin/",
    "/sbin/",
)


def _read_proc_stat_fields(proc_root: Path, pid: int) -> tuple[str, int, int, int] | None:
    """Return (state, ppid, pgrp, starttime) from <proc_root>/<pid>/stat."""
    try:
        raw = (proc_root / str(pid) / "stat").read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    rparen = raw.rfind(")")
    if rparen < 0 or rparen + 2 >= len(raw):
        return None
    rest = raw[rparen + 2 :].split()
    if len(rest) < 20:
        return None
    try:
        state = rest[0]
        ppid = int(rest[1])
        pgrp = int(rest[2])
        starttime = int(rest[19])
        return state, ppid, pgrp, starttime
    except (ValueError, IndexError):
        return None


def _discover_descendants(proc_root: Path, seed_pids: Sequence[int]) -> list[int]:
    """Enumerate seed_pids plus all live descendants currently visible in proc_root."""
    children: dict[int, list[int]] = {}
    live_pids: set[int] = set()
    try:
        entries = list(os.scandir(proc_root))
    except OSError:
        return list(seed_pids)

    for ent in entries:
        if not ent.name.isdigit():
            continue
        pid = int(ent.name)
        info = _read_proc_stat_fields(proc_root, pid)
        if info is None:
            continue
        state, ppid, _pgrp, _st = info
        if state in ("Z", "X", "x"):
            continue
        live_pids.add(pid)
        children.setdefault(ppid, []).append(pid)

    result: list[int] = []
    seen: set[int] = set()
    queue: list[int] = [int(p) for p in seed_pids]
    while queue:
        cur = queue.pop(0)
        if cur in seen:
            continue
        seen.add(cur)
        result.append(cur)
        for ch in children.get(cur, ()):
            if ch not in seen:
                queue.append(ch)
    return result


class EsysGuard:
    """Defense-in-depth immutable OS-safety exclusion guard (C11 + Python)."""

    def __init__(
        self,
        proc_root: Path = Path("/proc"),
        extra_protected_pids: set[int] | None = None,
        core: HICore | None = None,
    ) -> None:
        self.proc_root = Path(proc_root)
        self.extra_protected_pids: frozenset[int] = frozenset(
            int(p) for p in (extra_protected_pids or ())
        )
        self._core = core or get_core()

    def is_protected_pid(self, pid: int) -> bool:
        pid = int(pid)
        if pid <= 2:
            return True
        if pid in self.extra_protected_pids:
            return True
        if pid == os.getpid() or pid == os.getppid():
            return True
        try:
            if self._core.is_esys_pid(pid, self.proc_root):
                return True
        except HIError:
            # Fail safe on invalid/ambiguous errors for low PIDs
            if pid <= 2:
                return True
        return False

    def is_protected_cgroup(self, cgroup_path: Path) -> bool:
        cg = Path(cgroup_path)
        try:
            if self._core.cgroup_is_protected(cg):
                return True
        except HIError:
            return True

        # Predicate 5: Never freeze/kill a shared cgroup containing any E_sys PID
        procs_file = cg / "cgroup.procs"
        try:
            if procs_file.exists() and not procs_file.is_symlink():
                for line in procs_file.read_text(encoding="ascii", errors="ignore").splitlines():
                    line = line.strip()
                    if line.isdigit() and self.is_protected_pid(int(line)):
                        return True
        except OSError:
            pass
        return False

    def filter_targets(self, pids: Iterable[int]) -> tuple[list[int], list[int]]:
        """Returns (actionable_pids, skipped_esys_pids)."""
        actionable: list[int] = []
        skipped: list[int] = []
        seen: set[int] = set()
        for raw_pid in pids:
            pid = int(raw_pid)
            if pid in seen or pid <= 0:
                continue
            seen.add(pid)
            if self.is_protected_pid(pid):
                skipped.append(pid)
            else:
                actionable.append(pid)
        return actionable, skipped


class _ThrottleState:
    def __init__(
        self,
        backend: str,
        pids: list[int],
        cgroup_path: Path | None = None,
        prev_cpu_max: str | None = None,
        prev_nice: dict[int, int] | None = None,
        starttimes: dict[int, int] | None = None,
        stop_event: threading.Event | None = None,
        thread: threading.Thread | None = None,
    ) -> None:
        self.backend = backend
        self.pids = pids
        self.cgroup_path = cgroup_path
        self.prev_cpu_max = prev_cpu_max
        self.prev_nice = prev_nice or {}
        self.starttimes = starttimes or {}
        self.stop_event = stop_event
        self.thread = thread


class _FreezeState:
    def __init__(
        self,
        backend: str,
        pids: list[int],
        starttimes: dict[int, int],
        cgroup_path: Path | None = None,
        evidence: EvidenceSnapshot | None = None,
    ) -> None:
        self.backend = backend
        self.pids = pids
        self.starttimes = starttimes
        self.cgroup_path = cgroup_path
        self.evidence = evidence


class HomeostaticReflex:
    """Executes graduated M1 (throttle), M2 (freeze + evidence), and M3 (evict + quarantine)."""

    def __init__(
        self,
        vault_dir: Path,
        proc_root: Path = Path("/proc"),
        cgroup_root: Path = Path("/sys/fs/cgroup"),
        esys_guard: EsysGuard | None = None,
        core: HICore | None = None,
        external_thaw_check: Callable[[str], bool] | None = None,
        on_external_thaw: Callable[[str], None] | None = None,
    ) -> None:
        self.vault_dir = ensure_private_dir(Path(vault_dir))
        self.evidence_dir = ensure_private_dir(self.vault_dir / "evidence")
        self.quarantine_dir = ensure_private_dir(self.vault_dir / "quarantine")
        self.proc_root = Path(proc_root)
        self.cgroup_root = Path(cgroup_root)
        self._core = core or get_core()
        self.esys_guard = esys_guard or EsysGuard(proc_root=self.proc_root, core=self._core)
        self._external_thaw_check = external_thaw_check
        self._on_external_thaw = on_external_thaw

        self._lock = threading.RLock()
        self._throttled: dict[str, _ThrottleState] = {}
        self._frozen: dict[str, _FreezeState] = {}

    def has_active_containment(self) -> bool:
        """Return True iff any M1 throttle or M2 freeze is currently held locally."""
        with self._lock:
            return bool(self._throttled or self._frozen)

    def _usable_cgroup(self, cgroup_path: Path | None) -> Path | None:
        if cgroup_path is None:
            return None
        cg = Path(cgroup_path)
        if not cg.is_dir() or cg.is_symlink():
            return None
        try:
            cg_root = self.cgroup_root.resolve(strict=False)
            cg_res = cg.resolve(strict=True)
            if cg_res == cg_root or not cg_res.is_relative_to(cg_root):
                return None
        except OSError:
            return None
        if self.esys_guard.is_protected_cgroup(cg_res):
            return None
        return cg_res

    def throttle_m1(
        self,
        incident_id: str,
        pids: Sequence[int],
        cgroup_path: Path | None = None,
        cpu_quota_us: int = 5000,
        cpu_period_us: int = 100000,
    ) -> ContainmentRecord:
        t0 = time.perf_counter()
        actionable, skipped = self.esys_guard.filter_targets(pids)
        if not actionable:
            return ContainmentRecord(
                incident_id=incident_id,
                response_level=ResponseLevel.M0,
                backend="esys_blocked",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                affected_pids=(),
                skipped_esys_pids=tuple(skipped),
                cgroup_path=str(cgroup_path) if cgroup_path else None,
            )

        cg = self._usable_cgroup(cgroup_path)
        if cg is not None and (cg / "cpu.max").exists():
            prev_cpu_max: str | None = None
            try:
                prev_cpu_max = (cg / "cpu.max").read_text(encoding="ascii", errors="ignore").strip()
            except OSError:
                prev_cpu_max = None
            try:
                self._core.cgroup_throttle(cg, cpu_quota_us, cpu_period_us)
                with self._lock:
                    self._throttled[incident_id] = _ThrottleState(
                        backend="cgroup_v2",
                        pids=list(actionable),
                        cgroup_path=cg,
                        prev_cpu_max=prev_cpu_max,
                    )
                return ContainmentRecord(
                    incident_id=incident_id,
                    response_level=ResponseLevel.M1,
                    backend="cgroup_v2",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    affected_pids=tuple(actionable),
                    skipped_esys_pids=tuple(skipped),
                    cgroup_path=str(cg),
                )
            except HIError:
                pass  # Cleanly fall back to pidfd + priority damping

        # Fallback: renice(+19) + bounded duty-cycle damping thread bound to starttime ticks
        starttimes: dict[int, int] = {}
        live_targets: list[int] = []
        for pid in actionable:
            info = _read_proc_stat_fields(self.proc_root, pid)
            if info is None or info[0] in ("Z", "X", "x"):
                continue
            starttimes[pid] = info[3]
            live_targets.append(pid)

        prev_nice: dict[int, int] = {}
        for pid in live_targets:
            try:
                prev_nice[pid] = os.getpriority(os.PRIO_PROCESS, pid)
                os.setpriority(os.PRIO_PROCESS, pid, 19)
            except OSError:
                pass

        stop_evt = threading.Event()
        active_targets: dict[int, int] = dict(starttimes)

        def _damper_loop() -> None:
            # 20ms SIGSTOP / 5ms SIGCONT gentle homeostatic pulse while active;
            # retire dead, PID-reused, or externally thawed entries immediately.
            while not stop_evt.is_set() and active_targets:
                if self._external_thaw_check is not None and self._external_thaw_check(incident_id):
                    self._release_externally_thawed_m1(incident_id)
                    return
                for p, expected_st in list(active_targets.items()):
                    if stop_evt.is_set():
                        break
                    try:
                        self._core.pidfd_signal(p, signal.SIGSTOP, expected_st, self.proc_root)
                    except HIError as exc:
                        if exc.code in (HIErr.NOENT, HIErr.TOCTOU, HIErr.ESYS_PROTECTED):
                            active_targets.pop(p, None)
                if not active_targets or stop_evt.wait(0.020):
                    break
                if self._external_thaw_check is not None and self._external_thaw_check(incident_id):
                    self._release_externally_thawed_m1(incident_id)
                    return
                for p, expected_st in list(active_targets.items()):
                    try:
                        self._core.pidfd_signal(p, signal.SIGCONT, expected_st, self.proc_root)
                    except HIError as exc:
                        if exc.code in (HIErr.NOENT, HIErr.TOCTOU, HIErr.ESYS_PROTECTED):
                            active_targets.pop(p, None)
                if not active_targets or stop_evt.wait(0.005):
                    break

        t = threading.Thread(target=_damper_loop, name=f"hi-m1-{incident_id}", daemon=True)
        with self._lock:
            old = self._throttled.pop(incident_id, None)
            if old and old.stop_event:
                old.stop_event.set()
            self._throttled[incident_id] = _ThrottleState(
                backend="pidfd_fallback",
                pids=live_targets,
                prev_nice=prev_nice,
                starttimes=starttimes,
                stop_event=stop_evt,
                thread=t,
            )
        if active_targets:
            t.start()

        return ContainmentRecord(
            incident_id=incident_id,
            response_level=ResponseLevel.M1,
            backend="pidfd_fallback",
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            affected_pids=tuple(live_targets),
            skipped_esys_pids=tuple(skipped),
            cgroup_path=str(cgroup_path) if cgroup_path else None,
        )

    def _resume_pidfd_targets(
        self,
        pids: Sequence[int],
        starttimes: dict[int, int],
        prev_nice: dict[int, int],
    ) -> None:
        for pid in pids:
            expected_st = starttimes.get(pid, 0)
            try:
                self._core.pidfd_signal(pid, signal.SIGCONT, expected_st, self.proc_root)
            except HIError:
                continue
            if pid in prev_nice:
                info = _read_proc_stat_fields(self.proc_root, pid)
                if info is not None and (expected_st == 0 or info[3] == expected_st):
                    try:
                        os.setpriority(os.PRIO_PROCESS, pid, prev_nice[pid])
                    except OSError:
                        pass

    def _release_externally_thawed_m1(self, incident_id: str) -> None:
        with self._lock:
            state = self._throttled.pop(incident_id, None)
        if state is not None:
            if state.stop_event is not None:
                state.stop_event.set()
            self._resume_pidfd_targets(state.pids, state.starttimes, state.prev_nice)
        if self._on_external_thaw is not None:
            try:
                self._on_external_thaw(incident_id)
            except Exception:
                pass

    def unthrottle_m1(self, incident_id: str) -> bool:
        with self._lock:
            state = self._throttled.pop(incident_id, None)
        if state is None:
            return False

        if state.backend == "cgroup_v2" and state.cgroup_path is not None:
            try:
                period = 100000
                quota = 0
                if state.prev_cpu_max:
                    parts = state.prev_cpu_max.split()
                    if len(parts) == 2:
                        quota = 0 if parts[0] == "max" else int(parts[0])
                        period = int(parts[1])
                self._core.cgroup_throttle(state.cgroup_path, quota, period)
                return True
            except (HIError, ValueError):
                return False

        if state.stop_event is not None:
            state.stop_event.set()
        if (
            state.thread is not None
            and state.thread.is_alive()
            and state.thread is not threading.current_thread()
        ):
            state.thread.join(timeout=0.5)
        self._resume_pidfd_targets(state.pids, state.starttimes, state.prev_nice)
        return True

    def snapshot_evidence(
        self, incident_id: str, pids: Sequence[int]
    ) -> EvidenceSnapshot:
        exe_paths: dict[int, str] = {}
        exe_sha256: dict[int, str] = {}
        cmdlines: dict[int, str] = {}
        fileless_pids: list[int] = []
        io_uring_pids: list[int] = []
        captured_elf_vault_paths: dict[int, str] = {}

        safe_inc = "".join(ch if (ch.isalnum() or ch in "-_") else "_" for ch in incident_id)[:48]
        target_pids: list[int] = []
        seen: set[int] = set()
        for raw_p in pids:
            p = int(raw_p)
            if p > 0 and p not in seen:
                seen.add(p)
                target_pids.append(p)

        for pid in target_pids:
            pdir = self.proc_root / str(pid)
            if not pdir.exists():
                continue

            # 1. cmdline
            try:
                raw_cmd = (pdir / "cmdline").read_bytes()
                cmdlines[pid] = raw_cmd.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            except OSError:
                cmdlines[pid] = ""

            # 2. exe symlink + volatile ELF capture (works on memfd / deleted ELFs while frozen!)
            exe_link = pdir / "exe"
            is_fileless = False
            try:
                resolved = os.readlink(exe_link)
                exe_paths[pid] = resolved
                if (
                    resolved.startswith("/memfd:")
                    or resolved.startswith("memfd:")
                    or resolved.endswith(" (deleted)")
                ):
                    is_fileless = True
            except OSError:
                resolved = ""

            # Capture ELF bytes via /proc/<pid>/exe directly (kernel dentry survives unlink & memfd!)
            try:
                with open(exe_link, "rb") as ef:
                    elf_bytes = ef.read(_MAX_EVIDENCE_ELF_BYTES + 1)
                if len(elf_bytes) <= _MAX_EVIDENCE_ELF_BYTES:
                    digest = hashlib.sha256(elf_bytes).hexdigest()
                    exe_sha256[pid] = digest
                    if is_fileless or not any(resolved.startswith(pre) for pre in _SYSTEM_EXE_PREFIXES):
                        ev_name = f"{safe_inc}_pid{pid}_{digest[:16]}.elf"
                        ev_path = self.evidence_dir / ev_name
                        if not ev_path.exists():
                            self._core.atomic_replace_file(
                                ev_path,
                                elf_bytes,
                                mode=0o400,
                                flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
                            )
                        captured_elf_vault_paths[pid] = str(ev_path)
            except OSError:
                pass

            # 3. /proc/<pid>/fd sweep for anon_inode:[io_uring] and memfd: descriptors
            fd_dir = pdir / "fd"
            has_io_uring = False
            try:
                for entry in os.scandir(fd_dir):
                    try:
                        link_target = os.readlink(entry.path)
                    except OSError:
                        continue
                    if "anon_inode:[io_uring]" in link_target:
                        has_io_uring = True
                    if link_target.startswith("/memfd:") or link_target.startswith("memfd:"):
                        is_fileless = True
            except OSError:
                pass

            if is_fileless:
                fileless_pids.append(pid)
            if has_io_uring:
                io_uring_pids.append(pid)

        return EvidenceSnapshot(
            incident_id=incident_id,
            captured_at=time.time(),
            pids=tuple(target_pids),
            exe_paths=exe_paths,
            exe_sha256=exe_sha256,
            cmdlines=cmdlines,
            fileless_pids=tuple(fileless_pids),
            io_uring_pids=tuple(io_uring_pids),
            captured_elf_vault_paths=captured_elf_vault_paths,
        )

    def freeze_m2(
        self,
        incident_id: str,
        pids: Sequence[int],
        cgroup_path: Path | None = None,
        capture_evidence: bool = True,
    ) -> ContainmentRecord:
        t0 = time.perf_counter()
        # Cancel any M1 damper first so it doesn't send SIGCONT during freeze
        self.unthrottle_m1(incident_id)

        actionable, skipped = self.esys_guard.filter_targets(pids)
        if not actionable:
            return ContainmentRecord(
                incident_id=incident_id,
                response_level=ResponseLevel.M0,
                backend="esys_blocked",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                affected_pids=(),
                skipped_esys_pids=tuple(skipped),
                cgroup_path=str(cgroup_path) if cgroup_path else None,
            )

        cg = self._usable_cgroup(cgroup_path)
        backend = "pidfd_fallback"
        frozen_pids: list[int] = []
        used_cg: Path | None = None

        if cg is not None and (cg / "cgroup.freeze").exists():
            try:
                self._core.cgroup_freeze(cg, True)
                # Poll briefly for frozen 1 (<= 4ms)
                ev_file = cg / "cgroup.events"
                deadline = time.perf_counter() + 0.004
                while time.perf_counter() < deadline:
                    try:
                        txt = ev_file.read_text(encoding="ascii", errors="ignore")
                        if "frozen 1" in txt:
                            break
                    except OSError:
                        break
                    time.sleep(0.0002)
                backend = "cgroup_v2"
                used_cg = cg
                frozen_pids = list(actionable)
            except HIError:
                backend = "pidfd_fallback"

        if backend == "pidfd_fallback":
            try:
                self._core.kill_group_antirespawn(
                    actionable, stop_only=True, max_rounds=32, proc_root=self.proc_root
                )
            except HIError as exc:
                if exc.code == HIErr.ESYS_PROTECTED:
                    return ContainmentRecord(
                        incident_id=incident_id,
                        response_level=ResponseLevel.M0,
                        backend="esys_blocked",
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                        affected_pids=(),
                        skipped_esys_pids=tuple(skipped + actionable),
                    )
            all_desc = _discover_descendants(self.proc_root, actionable)
            desc_ok, desc_skip = self.esys_guard.filter_targets(all_desc)
            frozen_pids = desc_ok
            for s in desc_skip:
                if s not in skipped:
                    skipped.append(s)

        freeze_latency_ms = (time.perf_counter() - t0) * 1000.0

        starttimes: dict[int, int] = {}
        for p in frozen_pids:
            info = _read_proc_stat_fields(self.proc_root, p)
            if info is not None:
                starttimes[p] = info[3]

        evidence = (
            self.snapshot_evidence(incident_id, frozen_pids)
            if capture_evidence
            else None
        )

        with self._lock:
            self._frozen[incident_id] = _FreezeState(
                backend=backend,
                pids=frozen_pids,
                starttimes=starttimes,
                cgroup_path=used_cg,
                evidence=evidence,
            )

        return ContainmentRecord(
            incident_id=incident_id,
            response_level=ResponseLevel.M2,
            backend=backend,
            latency_ms=freeze_latency_ms,
            affected_pids=tuple(frozen_pids),
            skipped_esys_pids=tuple(skipped),
            evidence=evidence,
            cgroup_path=str(used_cg) if used_cg else (str(cgroup_path) if cgroup_path else None),
        )

    def thaw_m2(self, incident_id: str) -> bool:
        with self._lock:
            state = self._frozen.pop(incident_id, None)
        if state is None:
            return False

        if state.backend == "cgroup_v2" and state.cgroup_path is not None:
            try:
                self._core.cgroup_freeze(state.cgroup_path, False)
                return True
            except HIError:
                return False

        any_ok = False
        for pid in state.pids:
            try:
                self._core.pidfd_signal(
                    pid,
                    signal.SIGCONT,
                    state.starttimes.get(pid, 0),
                    self.proc_root,
                )
                any_ok = True
            except HIError:
                pass
        return any_ok

    def thaw_cgroup_cross_process(self, cgroup_path: str | Path, action: str) -> bool:
        """Release a non-E_sys cgroup v2 freeze or throttle recorded in AuditLedger."""
        cg = self._usable_cgroup(Path(cgroup_path))
        if cg is None:
            return False
        try:
            if action == "immune_frozen" and (cg / "cgroup.freeze").exists():
                self._core.cgroup_freeze(cg, False)
                return True
            if action == "immune_throttled" and (cg / "cpu.max").exists():
                self._core.cgroup_throttle(cg, 0, 100000)
                return True
        except HIError:
            return False
        return False

    def thaw_pids_cross_process(self, pids: Sequence[int]) -> bool:
        """Resume non-E_sys same-UID processes recorded in AuditLedger from a separate CLI process."""
        actionable, _skipped = self.esys_guard.filter_targets(pids)
        any_ok = False
        uid = os.getuid()
        for pid in actionable:
            pdir = self.proc_root / str(pid)
            try:
                if os.stat(pdir).st_uid != uid:
                    continue
            except OSError:
                continue
            info = _read_proc_stat_fields(self.proc_root, pid)
            if info is None or info[0] in ("Z", "X", "x"):
                continue
            try:
                self._core.pidfd_signal(pid, signal.SIGCONT, info[3], self.proc_root)
                any_ok = True
            except HIError:
                continue
        return any_ok

    def quarantine_binary(self, src_path: Path, incident_id: str) -> str | None:
        """Copy a dropped payload safely into 0700 quarantine vault as 0400."""
        p = Path(src_path)
        s = str(p)
        if not s or any(s.startswith(pre) for pre in _SYSTEM_EXE_PREFIXES):
            return None
        if s.startswith("/memfd:") or s.endswith(" (deleted)"):
            return None
        if not p.exists() or p.is_symlink():
            return None
        safe_inc = "".join(ch if (ch.isalnum() or ch in "-_") else "_" for ch in incident_id)[:40]
        dst = self.quarantine_dir / f"{safe_inc}_{secrets.token_hex(6)}_{p.name}"
        try:
            self._core.copy_file_safe(
                p,
                dst,
                dst_mode=0o400,
                flags=HI_COPY_FSYNC,
            )
            return str(dst)
        except HIError:
            return None

    def evict_m3(
        self,
        incident_id: str,
        pids: Sequence[int],
        cgroup_path: Path | None = None,
        max_rounds: int = 64,
    ) -> ContainmentRecord:
        t0 = time.perf_counter()
        self.unthrottle_m1(incident_id)

        with self._lock:
            prior_freeze = self._frozen.pop(incident_id, None)

        combined_pids: list[int] = list(pids)
        if prior_freeze is not None:
            for p in prior_freeze.pids:
                if p not in combined_pids:
                    combined_pids.append(p)

        actionable, skipped = self.esys_guard.filter_targets(combined_pids)
        if not actionable:
            return ContainmentRecord(
                incident_id=incident_id,
                response_level=ResponseLevel.M0,
                backend="esys_blocked",
                latency_ms=(time.perf_counter() - t0) * 1000.0,
                affected_pids=(),
                skipped_esys_pids=tuple(skipped),
                evidence=prior_freeze.evidence if prior_freeze else None,
                cgroup_path=str(cgroup_path) if cgroup_path else None,
            )

        # Ensure volatile evidence is captured BEFORE SIGKILL destroys /proc/<pid>/exe
        evidence = prior_freeze.evidence if (prior_freeze and prior_freeze.evidence) else None
        if evidence is None:
            try:
                self._core.kill_group_antirespawn(
                    actionable, stop_only=True, max_rounds=16, proc_root=self.proc_root
                )
            except HIError:
                pass
            all_pre = _discover_descendants(self.proc_root, actionable)
            pre_ok, _ = self.esys_guard.filter_targets(all_pre)
            evidence = self.snapshot_evidence(incident_id, pre_ok or actionable)

        cg = self._usable_cgroup(cgroup_path)
        backend = "pidfd_fallback"
        used_cg: Path | None = None

        if cg is not None and (cg / "cgroup.kill").exists():
            try:
                self._core.cgroup_kill(cg)
                # Poll briefly for empty cgroup
                deadline = time.perf_counter() + 0.050
                while time.perf_counter() < deadline:
                    try:
                        if self._core.cgroup_is_empty(cg):
                            break
                    except HIError:
                        break
                    time.sleep(0.001)
                backend = "cgroup_v2"
                used_cg = cg
            except HIError:
                backend = "pidfd_fallback"

        if backend == "pidfd_fallback":
            try:
                kres = self._core.kill_group_antirespawn(
                    actionable,
                    stop_only=False,
                    max_rounds=max_rounds,
                    proc_root=self.proc_root,
                )
                if kres.skipped_esys_count > 0 and kres.killed_count == 0 and kres.stopped_count == 0:
                    return ContainmentRecord(
                        incident_id=incident_id,
                        response_level=ResponseLevel.M0,
                        backend="esys_blocked",
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                        affected_pids=(),
                        skipped_esys_pids=tuple(skipped),
                        evidence=evidence,
                    )
            except HIError as exc:
                if exc.code == HIErr.ESYS_PROTECTED:
                    return ContainmentRecord(
                        incident_id=incident_id,
                        response_level=ResponseLevel.M0,
                        backend="esys_blocked",
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                        affected_pids=(),
                        skipped_esys_pids=tuple(skipped + actionable),
                        evidence=evidence,
                    )

        # Quarantine dropped non-system executables from evidence
        if evidence is not None:
            seen_exes: set[str] = set()
            for exe_p in evidence.exe_paths.values():
                if exe_p and exe_p not in seen_exes:
                    seen_exes.add(exe_p)
                    self.quarantine_binary(Path(exe_p), incident_id)

        return ContainmentRecord(
            incident_id=incident_id,
            response_level=ResponseLevel.M3,
            backend=backend,
            latency_ms=(time.perf_counter() - t0) * 1000.0,
            affected_pids=tuple(actionable),
            skipped_esys_pids=tuple(skipped),
            evidence=evidence,
            cgroup_path=str(used_cg) if used_cg else (str(cgroup_path) if cgroup_path else None),
        )
