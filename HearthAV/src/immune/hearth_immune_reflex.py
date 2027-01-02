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
            return self._core.is_esys_pid(pid, self.proc_root)
        except HIError:
            return True

    def is_protected_cgroup(self, cgroup_path: Path) -> bool:
        cg = Path(cgroup_path)
        try:
            if self._core.cgroup_is_protected(cg):
                return True
        except HIError:
            return True

        # Predicate 5: Never freeze/kill a shared cgroup containing any E_sys PID (fail closed!)
        procs_file = cg / "cgroup.procs"
        try:
            fd = self._core.open_nosymlink(procs_file, os.O_RDONLY | os.O_NONBLOCK)
        except HIError as exc:
            if exc.code == HIErr.NOENT:
                return False
            return True
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return True
            raw = os.read(fd, 65537)
            if len(raw) > 65536:
                return True
        except OSError:
            return True
        finally:
            os.close(fd)
        for line in raw.decode("ascii", errors="ignore").splitlines():
            line = line.strip()
            if line.isdigit() and self.is_protected_pid(int(line)):
                return True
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


_MAX_M1_INCIDENTS = 16
_MAX_VAULT_SUBDIR_BYTES = 128 * 1024 * 1024


def _dir_total_bytes(folder: Path) -> int:
    total = 0
    try:
        with os.scandir(folder) as it:
            for ent in it:
                try:
                    if ent.is_file(follow_symlinks=False):
                        total += ent.stat(follow_symlinks=False).st_size
                except OSError:
                    continue
    except OSError:
        return _MAX_VAULT_SUBDIR_BYTES
    return total


class _ThrottleState:
    def __init__(
        self,
        backend: str,
        pids: list[int],
        cgroup_path: Path | None = None,
        prev_cpu_max: str | None = None,
        starttimes: dict[int, int] | None = None,
        stop_event: threading.Event | None = None,
        thread: threading.Thread | None = None,
    ) -> None:
        self.backend = backend
        self.pids = pids
        self.cgroup_path = cgroup_path
        self.prev_cpu_max = prev_cpu_max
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
        self._m1_stop = threading.Event()
        self._m1_thread: threading.Thread | None = None
        self._m1_jobs: dict[str, tuple[threading.Event, dict[int, int], set[int]]] = {}

    def has_active_containment(self) -> bool:
        """Return True iff any M1 throttle or M2 freeze is currently held locally."""
        with self._lock:
            return bool(self._throttled or self._frozen)

    def _lifetime_ended(self, pid: int, start: int) -> bool:
        """Confirm exit without signalling anything. A missing stat alone is ambiguous."""
        if self.proc_root != Path("/proc") or not 1 < pid < 2**31 or not 0 < start < 2**64:
            return False
        current = _read_proc_stat_fields(self.proc_root, pid)
        if current is not None:
            return current[3] > start or (current[3] == start and current[0] in ("Z", "X", "x"))
        try:
            fd = os.pidfd_open(pid, 0)
        except ProcessLookupError:
            return True
        except (OSError, AttributeError):
            return False
        os.close(fd)
        return False

    def retire_exited(self, records: dict[str, dict], boot_id: str) -> bool:
        """Forget only fully retired pidfd holds from a verified ledger snapshot.

        Never release a process or cgroup here. A verified change of boot
        retires an earlier lifetime without inspecting its former PID.
        """
        if not records:
            return False
        with self._lock:
            for local in (self._throttled, self._frozen):
                for incident, state in local.items():
                    held = records.get(incident)
                    if (not held or held["boot_id"] != boot_id or state.backend != "pidfd_fallback"
                            or held["start_ticks"] != state.starttimes):
                        return False
            for record in records.values():
                if record["backend"] != "pidfd_fallback" or not record["start_ticks"]:
                    return False
                if record["boot_id"] == boot_id and not all(
                    self._lifetime_ended(pid, start) for pid, start in record["start_ticks"].items()
                ):
                    return False
            for state in self._throttled.values():
                if state.stop_event is not None:
                    state.stop_event.set()
            self._throttled.clear()
            self._frozen.clear()
            return True

    def live_starts(
        self, pids: Iterable[int], expected: dict[int, int] | None = None, *, running_only: bool = False,
    ) -> dict[int, int]:
        """Return positive lifetimes, optionally restricted to a previous observation."""
        starts = {}
        for pid in pids:
            info = _read_proc_stat_fields(self.proc_root, pid)
            if info is None or info[0] in ("Z", "X", "x") or info[3] <= 0:
                continue
            if running_only and info[0] in ("T", "t"):
                continue
            if expected is None or info[3] == expected.get(pid):
                starts[pid] = info[3]
        return starts

    def held_starts(self, incident_id: str) -> dict[int, int]:
        """Return the identities used to signal this incident, never a fresh PID lookup."""
        with self._lock:
            state = self._frozen.get(incident_id) or self._throttled.get(incident_id)
            return dict(state.starttimes) if state is not None else {}

    def _owned_state(self, pid: int, start: int) -> str | None:
        """Match a live same-user process and leave debugger stops alone."""
        if type(pid) is not int or pid <= 1 or type(start) is not int or start <= 0:
            return None
        try:
            if (self.proc_root / str(pid)).stat().st_uid != os.getuid():
                return None
        except (OSError, ValueError, OverflowError):
            return None
        info = _read_proc_stat_fields(self.proc_root, pid)
        if info is None or info[3] != start or info[0] in ("Z", "X", "x", "t"):
            return None
        return info[0]

    def releasable_targets(self, record: dict) -> list[int]:
        """A historical PID alone cannot establish that this user still owns a hold."""
        targets = []
        stopped = record["action"] == "immune_frozen" and record["backend"] == "pidfd_fallback"
        for pid in record["pids"]:
            state = self._owned_state(pid, record["start_ticks"].get(pid, 0))
            if state is not None and (not stopped or state == "T"):
                targets.append(pid)
        return targets

    def _retire_dampers(self, starts: dict[int, int]) -> None:
        """One live identity cannot be both duty-cycled and held in stasis."""
        with self._lock:
            overlapping = [
                incident for incident, state in self._throttled.items()
                if any(starts.get(pid) == tick for pid, tick in state.starttimes.items())
            ]
        for incident in overlapping:
            self.unthrottle_m1(incident)

    def end_dampers(self) -> tuple[str, ...]:
        """Stop periodic workers before their ledger and control channel close."""
        with self._lock:
            active = tuple(self._throttled)
        return tuple(incident for incident in active if self.unthrottle_m1(incident))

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

    def _step_m1_job(
        self,
        incident_id: str,
        stop_evt: threading.Event,
        active: dict[int, int],
        paused: set[int],
        stopping: bool,
    ) -> None:
        if stop_evt.is_set() or not active:
            with self._lock:
                self._m1_jobs.pop(incident_id, None)
            return
        if self._external_thaw_check is not None and self._external_thaw_check(incident_id):
            if not stop_evt.is_set():
                self._release_externally_thawed_m1(incident_id)
            with self._lock:
                self._m1_jobs.pop(incident_id, None)
            return
        action = signal.SIGSTOP if stopping else signal.SIGCONT
        for pid, start in tuple(active.items()):
            if stop_evt.is_set():
                break
            if not stopping and (pid not in paused or self._owned_state(pid, start) != "T"):
                continue
            try:
                self._core.pidfd_signal(pid, action, start, self.proc_root)
                if stopping:
                    paused.add(pid)
            except HIError as exc:
                if exc.code in (HIErr.NOENT, HIErr.TOCTOU, HIErr.ESYS_PROTECTED):
                    active.pop(pid, None)
        if not stopping:
            paused.clear()

    def _m1_scheduler_loop(self) -> None:
        """Single bounded scheduler thread multiplexing all active M1 duty-cycle holds."""
        stopping = True
        while not self._m1_stop.is_set():
            with self._lock:
                jobs = list(self._m1_jobs.items())
                if not jobs:
                    self._m1_thread = None
                    return
            for incident_id, (stop_evt, active, paused) in jobs:
                self._step_m1_job(incident_id, stop_evt, active, paused, stopping)
            self._m1_stop.wait(0.020 if stopping else 0.005)
            stopping = not stopping

    def _start_m1_job(self, incident_id: str, stop_evt: threading.Event, active: dict[int, int]) -> bool:
        with self._lock:
            if incident_id not in self._m1_jobs and len(self._m1_jobs) >= _MAX_M1_INCIDENTS:
                return False
            self._m1_jobs[incident_id] = (stop_evt, active, set())
            if self._m1_thread is None or not self._m1_thread.is_alive():
                self._m1_stop.clear()
                self._m1_thread = threading.Thread(
                    target=self._m1_scheduler_loop, name="hi-m1-sched", daemon=True,
                )
                self._m1_thread.start()
            return True

    def throttle_m1(
        self,
        incident_id: str,
        pids: Sequence[int],
        cgroup_path: Path | None = None,
        cpu_quota_us: int = 5000,
        cpu_period_us: int = 100000,
        *, expected_starts: dict[int, int] | None = None,
    ) -> ContainmentRecord:
        t0 = time.perf_counter()
        actionable, skipped = self.esys_guard.filter_targets(pids)
        starttimes = self.live_starts(actionable, expected_starts, running_only=True)
        actionable = list(starttimes)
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
                        starttimes=starttimes,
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
                pass

        # A desktop user can lower priority but may be unable to restore
        # it. Keep the fallback reversible and bound to positive start times.
        self._retire_dampers(starttimes)
        live_targets = list(starttimes)

        stop_evt = threading.Event()
        with self._lock:
            if incident_id not in self._m1_jobs and len(self._m1_jobs) >= _MAX_M1_INCIDENTS:
                return ContainmentRecord(
                    incident_id=incident_id,
                    response_level=ResponseLevel.M0,
                    backend="m1_capacity_limit",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    affected_pids=(),
                    skipped_esys_pids=tuple(skipped),
                    cgroup_path=str(cgroup_path) if cgroup_path else None,
                )
            old = self._throttled.pop(incident_id, None)
            if old and old.stop_event:
                old.stop_event.set()
            if not self._start_m1_job(incident_id, stop_evt, dict(starttimes)):
                return ContainmentRecord(
                    incident_id=incident_id,
                    response_level=ResponseLevel.M0,
                    backend="m1_capacity_limit",
                    latency_ms=(time.perf_counter() - t0) * 1000.0,
                    affected_pids=(),
                    skipped_esys_pids=tuple(skipped),
                    cgroup_path=str(cgroup_path) if cgroup_path else None,
                )
            self._throttled[incident_id] = _ThrottleState(
                backend="pidfd_fallback",
                pids=live_targets,
                starttimes=starttimes,
                stop_event=stop_evt,
                thread=self._m1_thread,
            )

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
        *,
        periodic: bool,
    ) -> tuple[bool, dict[int, int]]:
        """Return success and the exact stopped lifetimes still awaiting release."""
        released = False
        remaining = {}
        # A successful SIGSTOP submission can precede the kernel state change.
        # Share one small wait budget across all siblings on an immediate undo.
        deadline = None
        for pid in dict.fromkeys(pids):
            start = starttimes.get(pid, 0)
            if self._owned_state(pid, start) is None:
                continue
            protected = self.esys_guard.is_protected_pid(pid)
            # The process may have resumed or attached a debugger while
            # checking exclusions. Reconfirm its state just before release.
            state = self._owned_state(pid, start)
            if state is not None and state != "T":
                deadline = deadline or time.perf_counter() + 0.008
                while state is not None and state != "T" and time.perf_counter() < deadline:
                    time.sleep(0.0005)
                    state = self._owned_state(pid, start)
            if state is None:
                continue
            if protected:
                if state == "T":
                    remaining[pid] = start
                continue
            if state != "T":
                # The running phase of an M1 pulse still needs a receipt so
                # its worker stops. It needs no additional continue signal.
                released |= periodic
                continue
            try:
                self._core.pidfd_signal(pid, signal.SIGCONT, start, self.proc_root)
                released = True
            except HIError:
                if self._owned_state(pid, start) == "T":
                    remaining[pid] = start
        return released and not remaining, remaining

    def _release_pidfd_hold(self, incident_id: str, state: _ThrottleState | _FreezeState) -> bool:
        """Caller holds the reflex lock. Never retry a successfully resumed sibling."""
        periodic = isinstance(state, _ThrottleState)
        done, remaining = self._resume_pidfd_targets(state.pids, state.starttimes, periodic=periodic)
        if remaining:
            state.pids = list(remaining)
            state.starttimes = remaining
        elif periodic:
            del self._throttled[incident_id]
        else:
            del self._frozen[incident_id]
        return done

    def _release_externally_thawed_m1(self, incident_id: str) -> None:
        self.unthrottle_m1(incident_id)
        if self._on_external_thaw is not None:
            try:
                self._on_external_thaw(incident_id)
            except Exception:
                pass

    def unthrottle_m1(self, incident_id: str) -> bool:
        with self._lock:
            state = self._throttled.get(incident_id)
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
                with self._lock:
                    if self._throttled.get(incident_id) is state:
                        del self._throttled[incident_id]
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
        with self._lock:
            if self._throttled.get(incident_id) is not state:
                return False
            return self._release_pidfd_hold(incident_id, state)

    def _write_elf_evidence(self, digest: str, elf_bytes: bytes) -> str | None:
        ev_path = self.evidence_dir / f"{digest}.elf"
        if not ev_path.exists() and not ev_path.is_symlink():
            if _dir_total_bytes(self.evidence_dir) + len(elf_bytes) <= _MAX_VAULT_SUBDIR_BYTES:
                self._core.atomic_replace_file(
                    ev_path,
                    elf_bytes,
                    mode=0o400,
                    flags=HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR,
                )
        if ev_path.is_file() and not ev_path.is_symlink():
            return str(ev_path)
        return None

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
                        ev_str = self._write_elf_evidence(digest, elf_bytes)
                        if ev_str is not None:
                            captured_elf_vault_paths[pid] = ev_str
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

    def _pause_observed(self, starts: dict[int, int]) -> dict[int, int]:
        """Reversible fallback for observed targets only, with no process-group expansion."""
        held = {}
        for pid, tick in starts.items():
            info = _read_proc_stat_fields(self.proc_root, pid)
            if info is None or info[3] != tick or info[0] in ("Z", "X", "x", "t"):
                continue
            # Do not take ownership of unrelated shell or debugger stops.
            if info[0] == "T":
                with self._lock:
                    if not any(s.starttimes.get(pid) == tick for s in self._frozen.values()):
                        continue
            try:
                self._core.pidfd_signal(pid, signal.SIGSTOP, tick, self.proc_root)
                held[pid] = tick
            except HIError:
                continue
        return held

    def _save_freeze(self, incident_id: str, held: _FreezeState) -> None:
        """Keep at most one local thaw authority for the same observed process."""
        with self._lock:
            for key, previous in list(self._frozen.items()):
                if previous.backend != "pidfd_fallback":
                    continue
                for pid, start in held.starttimes.items():
                    if previous.starttimes.get(pid) == start:
                        del previous.starttimes[pid]
                        previous.pids.remove(pid)
                if not previous.pids:
                    del self._frozen[key]
            self._frozen[incident_id] = held

    def freeze_m2(
        self,
        incident_id: str,
        pids: Sequence[int],
        cgroup_path: Path | None = None,
        capture_evidence: bool = True,
        *, expected_starts: dict[int, int] | None = None,
    ) -> ContainmentRecord:
        t0 = time.perf_counter()
        actionable, skipped = self.esys_guard.filter_targets(pids)
        starts = self.live_starts(actionable, expected_starts)
        self._retire_dampers(starts)
        starts = self.live_starts(starts, starts)
        actionable = list(starts)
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
            starts = self._pause_observed(starts)
            frozen_pids = list(starts)
            if not frozen_pids:
                return ContainmentRecord(
                    incident_id=incident_id, response_level=ResponseLevel.M0,
                    backend="no_verified_target", latency_ms=(time.perf_counter() - t0) * 1000.0,
                    affected_pids=(), skipped_esys_pids=tuple(skipped),
                )

        freeze_latency_ms = (time.perf_counter() - t0) * 1000.0
        # A failed evidence write must not leave the process untracked.
        held = _FreezeState(
            backend=backend, pids=frozen_pids, starttimes=starts, cgroup_path=used_cg,
        )
        self._save_freeze(incident_id, held)
        if capture_evidence:
            try:
                held.evidence = self.snapshot_evidence(incident_id, frozen_pids)
            except (OSError, ValueError):
                pass

        return ContainmentRecord(
            incident_id=incident_id, response_level=ResponseLevel.M2, backend=backend,
            latency_ms=freeze_latency_ms, affected_pids=tuple(frozen_pids),
            skipped_esys_pids=tuple(skipped), evidence=held.evidence,
            cgroup_path=str(used_cg) if used_cg else None,
        )

    def thaw_m2(self, incident_id: str) -> bool:
        with self._lock:
            state = self._frozen.get(incident_id)
            if state is None:
                return False
            if state.backend != "cgroup_v2" or state.cgroup_path is None:
                return self._release_pidfd_hold(incident_id, state)
            try:
                self._core.cgroup_freeze(state.cgroup_path, False)
                del self._frozen[incident_id]
                return True
            except HIError:
                return False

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

    def thaw_pids_cross_process(
        self, pids: Sequence[int], starts: dict[int, int], *, periodic: bool = False,
        remaining: dict[int, int] | None = None,
    ) -> bool:
        """Keep the original receipt open on a partial release so another client can retry."""
        done, held = self._resume_pidfd_targets(pids, starts, periodic=periodic)
        if remaining is not None:
            remaining.update(held)
        return done

    def quarantine_binary(self, src_path: Path, incident_id: str, *, expected_digest: str | None = None) -> str | None:
        """Copy a dropped payload safely into 0700 quarantine vault as 0400."""
        p = Path(src_path)
        s = str(p)
        if not s or any(s.startswith(pre) for pre in _SYSTEM_EXE_PREFIXES):
            return None
        if s.startswith("/memfd:") or s.endswith(" (deleted)"):
            return None
        if not p.exists() or p.is_symlink():
            return None
        try:
            src_size = p.lstat().st_size
        except OSError:
            return None
        if _dir_total_bytes(self.quarantine_dir) + src_size > _MAX_VAULT_SUBDIR_BYTES:
            return None
        safe_inc = "".join(ch if (ch.isalnum() or ch in "-_") else "_" for ch in incident_id)[:40]
        dst = self.quarantine_dir / f"{safe_inc}_{secrets.token_hex(6)}_{p.name}"
        try:
            copied = self._core.copy_file_safe(
                p,
                dst,
                dst_mode=0o400,
                flags=HI_COPY_FSYNC | HI_COPY_REJECT_HARDLINK,
            )
            if expected_digest is not None and copied.sha256_hex.decode("ascii") != expected_digest:
                self._core.unlink_nosymlink(dst, expected_id=self._core.stat_nosymlink(dst))
                return None
            return str(dst)
        except HIError:
            return None

    def _evict_observed(self, starts: dict[int, int], max_rounds: int) -> bool:
        """Limit the fallback to the same stopped lifetimes we recorded at M2.

        A desktop launcher can have unrelated children or group members. A
        process observation never grants authority over such applications.
        Recheck exit separately, without sending another signal.
        """
        if self.proc_root != Path("/proc") or not starts or type(max_rounds) is not int:
            return False
        deadline = time.monotonic() + 0.008
        while not all(self._owned_state(pid, tick) == "T" for pid, tick in starts.items()):
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.001)
        for pid, tick in starts.items():
            if self._owned_state(pid, tick) != "T":
                return False
            self._core.pidfd_signal(pid, signal.SIGKILL, tick, self.proc_root)
        for _ in range(min(64, max(0, max_rounds))):
            if all(self._lifetime_ended(pid, tick) for pid, tick in starts.items()):
                return True
            time.sleep(0.001)
        return all(self._lifetime_ended(pid, tick) for pid, tick in starts.items())

    def evict_m3(
        self,
        incident_id: str,
        pids: Sequence[int],
        cgroup_path: Path | None = None,
        max_rounds: int = 64,
    ) -> ContainmentRecord:
        t0 = time.perf_counter()
        with self._lock:
            prior = self._frozen.get(incident_id)
        actionable, skipped = self.esys_guard.filter_targets(pids)
        starts = prior.starttimes if prior else {}
        evidence = prior.evidence if prior else None

        def held(reason: str) -> ContainmentRecord:
            return ContainmentRecord(
                incident_id=incident_id, response_level=ResponseLevel.M2 if prior else ResponseLevel.M0,
                backend=reason, latency_ms=(time.perf_counter() - t0) * 1000.0,
                affected_pids=tuple(starts), skipped_esys_pids=tuple(skipped), evidence=evidence,
            )

        # Never rebuild an actor set from bare PIDs after evidence collection.
        # The user may already have thawed it, or the number may now be reused.
        if not prior or not evidence or not starts or set(actionable) != set(starts):
            return held("unverified_freeze")
        cg = self._usable_cgroup(cgroup_path) if prior.backend == "cgroup_v2" else None
        if cg != prior.cgroup_path:
            return held("cgroup_changed")
        backend = prior.backend
        used_cg = prior.cgroup_path
        if self.live_starts(actionable, starts) != starts:
            return held("process_changed")
        try:
            if cg is not None:
                self._core.cgroup_kill(cg)
                deadline = time.perf_counter() + 0.050
                while not self._core.cgroup_is_empty(cg):
                    if time.perf_counter() >= deadline:
                        return held("group_still_active")
                    time.sleep(0.001)
            elif not self._evict_observed(starts, max_rounds):
                return held("eviction_unconfirmed")
            if self.live_starts(actionable, starts):
                return held("process_still_active")
        except HIError:
            return held("eviction_unconfirmed")

        with self._lock:
            if self._frozen.get(incident_id) is prior:
                self._frozen.pop(incident_id)
        # Preserve only bytes already captured from the frozen executable.
        # A file newly placed at the old executable path is unrelated.
        for pid, copy in evidence.captured_elf_vault_paths.items():
            digest = evidence.exe_sha256.get(pid)
            if digest:
                self.quarantine_binary(Path(copy), incident_id, expected_digest=digest)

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
