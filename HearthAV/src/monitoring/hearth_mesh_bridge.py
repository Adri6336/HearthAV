# SPDX-License-Identifier: GPL-2.0-only
"""HearthMesh v2 desktop bridge, authenticated IPC, push-wake lane & bounded DeepProbe worker.

Extracted from `hearth_mesh.py` (Phase 0 modular split) so the core fusion engine stays
well under the 2,000 LOC ceiling while housing:
  - Alert translation (`observation_from_alert`) with strict `cue.*` anti-echo rejection.
  - Authenticated `/run/hearthd/uid-<uid>/wall-cues` IPC (`send_wall_cue_ipc`,
    `send_mesh_obs_ipc`) and zero-PII `emit_hearthshell_intent`.
  - `< 1 ms` non-blocking `MeshPushWake` pipe for immediate battery `cue.mem_inspect` handling.
  - Single-worker bounded `DeepProbeWorker` (`maxlen=16`, dedup by `(dev, ino)`).
  - Safe HMAC-SHA256 cross-reboot checkpoint persistence helpers (`maybe_save_checkpoint`,
    `load_monitor_checkpoint`) and corroborated `HearthImmune` response dispatch.
"""

from __future__ import annotations

from collections import deque
from contextlib import ExitStack, suppress
from dataclasses import dataclass, replace
import hashlib
import hmac
import importlib
import json
import math
import os
from pathlib import Path
import pwd
import re
import select
import socket
import stat
import struct
import tempfile
import threading
import time
from typing import Any, Callable

from hearth_mesh_rules import (
    CALIBRATOR_MAX, CALIBRATOR_MAX_SLOTS, CALIBRATOR_MIN, CAUSE_RING_SLOTS,
    CHECKPOINT_MAGIC, CHECKPOINT_MAX_BYTES, CHECKPOINT_VERSION,
    CONFUSED_DEPUTY_ROLES,
    CUE_DECEPTION_ARM_LURE, CUE_DEEP_PROBE, CUE_FREEZE_LEARNERS,
    CUE_IMMUNE_PRE_SHADOW, CUE_MEM_INSPECT, CUE_PROBE_SCAN,
    CUE_WALL_EGRESS_HOLD, CUE_WALL_EGRESS_SCRUTINY, CUE_WALL_WATCH_IOC,
    MAX_CLUSTER_COLD, MAX_CLUSTER_CONTRIB_PER_PID, MAX_CLUSTER_HOT, MAX_CLUSTER_RECORDS, MAX_PLANE_E,
    ORTHOGONAL_PLANES, PLANE_DECEPTION, PLANE_IMMUNE, PLANE_INTEGRITY,
    PLANE_INTENT, PLANE_KERNEL, PLANE_MEMORY, PLANE_NETWORK, PLANE_STATIC,
    TAC_CREDENTIAL, TAC_DEFENSE_EVASION, TAC_EXECUTION, TAC_EXFIL_C2, TAC_IMPACT,
    TAC_INITIAL_ACCESS, TAC_PERSISTENCE, TAC_PRIV_ESC, VALID_TACTICS,
    CueCommand, MeshObservation, MeshVerdict, apply_ai_cadence_boost, detect_mesh_power_profile,
    execute_deep_probe_cue, mesh_boottime_ns, read_power_telemetry,
    read_verified_proc_exe, sanitize_alert_role, sanitize_e_value,
    sanitize_unit, sanitize_unit_opt, wall_alert_evidence,
)

_TRAILING_PID_RE = re.compile(r"\(PID\s+(\d{1,7})\)\s*$")
_ObservedProcess = Callable[[], tuple[int, int, str] | None]
_PROC_STAT_MAX_BYTES = 1024
_WALL_CUE_MAX_BYTES = 512
# Only producer pairs covered by the authenticated desktop observation contract.
_DESKTOP_OBSERVATIONS = {
    ("static", "execution"): (0, 2),
    ("static", "defense_evasion"): (0, 5),
    ("intent", "initial_access"): (5, 1),
}
_DEEP_PROBE_MAX_QUEUE = 16
_CHECKPOINT_SAVE_INTERVAL_S = 300.0
_DESKTOP_CUES: frozenset[str] = frozenset({
    CUE_MEM_INSPECT,
    CUE_PROBE_SCAN,
    CUE_DEEP_PROBE,
    CUE_IMMUNE_PRE_SHADOW,
    CUE_DECEPTION_ARM_LURE,
})
_WALL_CUES: frozenset[str] = frozenset({
    CUE_WALL_EGRESS_SCRUTINY,
    CUE_WALL_EGRESS_HOLD,
    CUE_WALL_WATCH_IOC,
})


def _derive_boot_salt() -> bytes:
    """Derive a per-boot 256-bit CSPRNG salt from kernel boot_id + os.urandom(32)."""
    boot_id = b""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open("/proc/sys/kernel/random/boot_id", flags)
        try:
            boot_id = os.read(fd, 64)
        finally:
            os.close(fd)
    except OSError:
        boot_id = b""
    return hashlib.sha256(boot_id + os.urandom(32)).digest()


_BOOT_SALT: bytes = _derive_boot_salt()


def keyed_token_u64(namespace: str, raw_value: str, *, salt: bytes | None = None) -> int:
    """Derive a per-boot keyed 62-bit token without retaining raw paths/IPs/PII."""
    key = salt[:32] if salt is not None else _BOOT_SALT
    digest = hashlib.blake2b(
        f"{namespace}:{raw_value}".encode("utf-8", errors="ignore"),
        key=key,
        digest_size=8,
    ).digest()
    val = int.from_bytes(digest, "little") & ((1 << 62) - 1)
    return val or 1


def read_proc_start_ticks(pid: int) -> int:
    """Read kernel starttime (field 22 of /proc/<pid>/stat) safely via bounded O_NOFOLLOW."""
    if pid <= 1:
        return 0
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(f"/proc/{pid}/stat", flags)
    except OSError:
        return 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return 0
        raw = os.read(fd, _PROC_STAT_MAX_BYTES).decode("ascii", errors="ignore")
    except OSError:
        return 0
    finally:
        os.close(fd)
    rparen = raw.rfind(")")
    if rparen < 0:
        return 0
    fields = raw[rparen + 2:].split()
    if len(fields) >= 20 and fields[19].isdigit():
        return int(fields[19])
    return 0


class MeshPushWake:
    """Sub-millisecond non-blocking pipe wakeup lane for battery `cue.mem_inspect` delivery."""

    def __init__(self) -> None:
        r_fd, w_fd = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC) if hasattr(os, "pipe2") else os.pipe()
        if not hasattr(os, "pipe2"):
            os.set_blocking(r_fd, False)
            os.set_blocking(w_fd, False)
            os.set_inheritable(r_fd, False)
            os.set_inheritable(w_fd, False)
        self._r_fd: int | None = r_fd
        self._w_fd: int | None = w_fd
        self._lock = threading.Lock()
        self._cued_pids: deque[int] = deque(maxlen=64)

    def fileno(self) -> int | None:
        return self._r_fd

    def wake(self, pid: int = 0) -> None:
        """Queue optional target PID and signal the monitor select() loop immediately."""
        with self._lock:
            if isinstance(pid, int) and not isinstance(pid, bool) and pid > 1 and pid not in self._cued_pids:
                self._cued_pids.append(pid)
            w_fd = self._w_fd
        if w_fd is None:
            return
        try:
            os.write(w_fd, b"\x01")
        except (BlockingIOError, OSError):
            pass

    def drain(self) -> list[int]:
        """Drain pipe bytes and return all pending cued PIDs in FIFO order."""
        r_fd = self._r_fd
        if r_fd is not None:
            while True:
                try:
                    chunk = os.read(r_fd, 256)
                    if not chunk:
                        break
                except (BlockingIOError, OSError):
                    break
        with self._lock:
            pids = list(self._cued_pids)
            self._cued_pids.clear()
        return pids

    def close(self) -> None:
        with self._lock:
            r_fd, self._r_fd = self._r_fd, None
            w_fd, self._w_fd = self._w_fd, None
            self._cued_pids.clear()
        for fd in (r_fd, w_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


class DeepProbeBudget:
    """Battery- and thermal-aware rate limiter for closed-loop background DeepProbe runs."""

    def __init__(self, *, battery_cooldown_s: float = 2.0, ac_cooldown_s: float = 0.2) -> None:
        self._battery_cooldown_s = battery_cooldown_s
        self._ac_cooldown_s = ac_cooldown_s
        self._last_probe_s = 0.0
        self._lock = threading.Lock()

    def allow(self, *, on_ac: bool, cpu_temp_c: float = 45.0, now_s: float | None = None) -> bool:
        ts = time.clock_gettime(time.CLOCK_BOOTTIME) if now_s is None else float(now_s)
        base_cd = self._ac_cooldown_s if on_ac else self._battery_cooldown_s
        if cpu_temp_c >= (85.0 if on_ac else 75.0):
            base_cd *= 3.0
        with self._lock:
            if self._last_probe_s > 0.0 and ts - self._last_probe_s < base_cd:
                return False
            self._last_probe_s = ts
            return True


@dataclass(frozen=True)
class _ProbeIdentity:
    """The file version and optional live process observed before queueing."""

    file: os.stat_result
    start: int

    @property
    def key(self) -> tuple[int, int]:
        return self.file.st_dev, self.file.st_ino

    def matches(self, current: os.stat_result) -> bool:
        return (
            os.path.samestat(self.file, current)
            and self.file.st_mode == current.st_mode
            and self.file.st_size == current.st_size
            and self.file.st_ctime_ns == current.st_ctime_ns
            and self.file.st_mtime_ns == current.st_mtime_ns
        )

    def is_current_executable(self, pid: int) -> bool:
        if pid <= 1 or self.start <= 0:
            return False
        try:
            return (
                os.stat(f"/proc/{pid}").st_uid == os.getuid()
                and self.matches(os.stat(f"/proc/{pid}/exe"))
                and read_proc_start_ticks(pid) == self.start
            )
        except OSError:
            return False


class DeepProbeWorker:
    """Single-worker bounded (`maxlen=16`) DeepProbe executor deduplicated by `(dev, ino)`."""

    def __init__(
        self,
        *,
        on_result: Any = None,
        probe_fn: Any = None,
        budget: DeepProbeBudget | None = None,
        max_queue: int = _DEEP_PROBE_MAX_QUEUE,
        power_fn: Any = None,
    ) -> None:
        self._max_queue = max(1, min(_DEEP_PROBE_MAX_QUEUE, int(max_queue)))
        self._queue: deque[tuple[int, Path, _ProbeIdentity]] = deque(maxlen=self._max_queue)
        self._inflight: set[tuple[int, int]] = set()
        self._cond = threading.Condition()
        self._stop = False
        self._thread: threading.Thread | None = None
        self._on_result = on_result
        self._probe_fn = probe_fn
        self._budget = budget if budget is not None else DeepProbeBudget()
        self._power_fn = power_fn
        self.dropped = 0
        self.completed = 0

    def start(self) -> None:
        with self._cond:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop = False
            self._thread = threading.Thread(
                target=self._loop, name="hearthprobe-deep-worker", daemon=True
            )
            self._thread.start()

    def submit(self, target_pid: int, target: Path) -> bool:
        """Enqueue `(target_pid, target)` deduplicated by `(st_dev, st_ino)`."""
        if isinstance(target_pid, bool) or not isinstance(target_pid, int) or target_pid <= 1:
            return False
        path = target if isinstance(target, Path) else Path(str(target))
        try:
            st = os.lstat(path)
        except OSError:
            return False
        if not stat.S_ISREG(st.st_mode):
            return False
        identity = _ProbeIdentity(st, read_proc_start_ticks(target_pid))
        if not identity.is_current_executable(target_pid):
            # Static evidence may still be useful. Do not attach it to a
            # different executable that happens to run later under this PID.
            identity = _ProbeIdentity(st, 0)
        key = identity.key
        with self._cond:
            if key in self._inflight:
                return False
            if len(self._queue) >= self._max_queue:
                self.dropped += 1
                return False
            self._inflight.add(key)
            self._queue.append((target_pid, path, identity))
            self._cond.notify()
        self.start()
        return True

    def _resolve_probe_fn(self) -> Any:
        if callable(self._probe_fn):
            return self._probe_fn
        try:
            mod = importlib.import_module("hearthprobe_deep")
        except ImportError:
            return None
        fn = getattr(mod, "deep_probe_file", None)
        return fn if callable(fn) else None

    def _loop(self) -> None:
        while True:
            with self._cond:
                while not self._queue and not self._stop:
                    self._cond.wait(timeout=0.5)
                if not self._queue and self._stop:
                    return
                pid, path, identity = self._queue.popleft()
            try:
                tel = self._power_fn() if callable(self._power_fn) else read_power_telemetry()
                on_ac = bool(getattr(tel, "on_ac", True))
                cpu_t = float(getattr(tel, "cpu_temp_c", 45.0))
                if not self._budget.allow(on_ac=on_ac, cpu_temp_c=cpu_t):
                    continue
                fn = self._resolve_probe_fn()
                if fn is None:
                    continue
                if not identity.matches(os.lstat(path)):
                    self.dropped += 1
                    continue
                verdict = fn(path, power="ac" if on_ac else "battery") if self._probe_fn is None else fn(path)
                if not identity.matches(os.lstat(path)):
                    self.dropped += 1
                    continue
                self.completed += 1
                if callable(self._on_result) and isinstance(verdict, dict):
                    self._on_result(pid, path, identity, verdict)
            except (OSError, ValueError, RuntimeError, TypeError):
                continue
            finally:
                with self._cond:
                    self._inflight.discard(identity.key)

    def close(self, timeout: float = 1.0) -> None:
        with self._cond:
            self._stop = True
            self._cond.notify_all()
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)


def _observation_from_deep_probe(
    target_pid: int,
    dev_ino: tuple[int, int],
    verdict: dict[str, Any],
    *,
    start_ticks: int = 0,
    ts_ns: int | None = None,
) -> MeshObservation:
    """Convert a `deep_probe_file()` dict into a sanitized zero-PII `MeshObservation`."""
    now = mesh_boottime_ns() if ts_ns is None else int(ts_ns)
    opinion = verdict.get("opinion") if isinstance(verdict.get("opinion"), dict) else {}
    prov = verdict.get("provenance") if isinstance(verdict.get("provenance"), dict) else {}
    e_deep = sanitize_e_value(verdict.get("e_deep", 1.0))
    u_val = sanitize_unit_opt(opinion.get("u", -1.0))
    diss = sanitize_unit(opinion.get("dissonance", verdict.get("dissonance", 0.0)), 0.0)
    tampered = bool(prov.get("tampered", False))
    microvm = bool(verdict.get("microvm_recommended", False))
    chameleon = bool(verdict.get("chameleon", False))
    if tampered or microvm:
        e_deep = max(e_deep, 4.8)
    dev_i, ino_i = dev_ino
    known = type(dev_i) is int and dev_i >= 0 and type(ino_i) is int and ino_i > 0
    art_tok = keyed_token_u64("inode", f"{dev_i}:{ino_i}") if known else 0
    return MeshObservation(
        ts_ns=now,
        plane=PLANE_STATIC,
        tactic=TAC_DEFENSE_EVASION if (chameleon or tampered) else TAC_EXECUTION,
        e_value=e_deep,
        pid=target_pid if start_ticks > 0 else 0,
        start_ns=start_ticks,
        artifact_ino=art_tok,
        cause_key=keyed_token_u64("deep", f"{dev_i}:{ino_i}") if known else 0,
        hard_invariant=tampered,
        independent_physical=True,
        epistemic_u=u_val,
        dissonance=diss,
    )


_IMMUNE_LOCK_FALLBACK = threading.RLock()


def get_monitor_immune_lock(monitor: Any) -> threading.RLock:
    """Return a per-monitor RLock guarding concurrent `monitor.immune` access."""
    lock = getattr(monitor, "_immune_lock", None)
    if lock is not None:
        return lock
    with _IMMUNE_LOCK_FALLBACK:
        lock = getattr(monitor, "_immune_lock", None)
        if lock is None:
            lock = threading.RLock()
            try:
                setattr(monitor, "_immune_lock", lock)
            except (AttributeError, TypeError):
                return _IMMUNE_LOCK_FALLBACK
        return lock


def immune_set(monitor: Any, eng: Any) -> None:
    """Atomically install or clear `monitor.immune` under the per-monitor lock."""
    with get_monitor_immune_lock(monitor):
        monitor.immune = eng


def immune_close(monitor: Any) -> None:
    """Atomically detach and close `monitor.immune` under the per-monitor lock."""
    with get_monitor_immune_lock(monitor):
        eng = getattr(monitor, "immune", None)
        if eng is not None:
            with suppress(Exception):
                eng.close()
            monitor.immune = None


def immune_set_prefs(monitor: Any, prefs: dict[str, Any]) -> bool:
    """Update `monitor.immune.preferences` under lock; return True if active."""
    with get_monitor_immune_lock(monitor):
        eng = getattr(monitor, "immune", None)
        if eng is None:
            return False
        eng.preferences = prefs
        return True


def recent_attributed_proc(deception_mgr: Any, now: float | None = None) -> tuple[int, int] | None:
    """Require an unexpired trap observation and the same live kernel start tick."""
    if deception_mgr is None:
        return None
    fn = getattr(deception_mgr, "recent_attributed_proc", None)
    try:
        pair = fn(now) if callable(fn) else None
    except (OSError, TypeError, ValueError):
        return None
    if not isinstance(pair, tuple) or len(pair) != 2:
        return None
    pid, start = pair
    if type(pid) is not int or type(start) is not int or not 1 < pid < 2**31 or not 0 < start < 2**64:
        return None
    return (pid, start) if read_proc_start_ticks(pid) == start else None


def _read_checkpoint_key_file(key_path: Path) -> bytes | None:
    """Read an existing 32-byte 0600 regular checkpoint key securely."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(key_path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink != 1
            or st.st_uid != os.getuid()
            or (st.st_mode & 0o077) != 0
            or st.st_size != 32
        ):
            return None
        chunks: list[bytes] = []
        total = 0
        while total <= 32:
            part = os.read(fd, 33 - total)
            if not part:
                break
            chunks.append(part)
            total += len(part)
        data = b"".join(chunks)
        return data if len(data) == 32 else None
    except OSError:
        return None
    finally:
        os.close(fd)


def load_or_create_checkpoint_key(state_dir: Path | str) -> bytes:
    """Load or atomically create a 32-byte CSPRNG checkpoint HMAC key (`0o600`).

    Uses `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC` with secure race fallback. On any
    tampered/unreadable key file or read-only directory, returns a fresh
    ephemeral 32-byte CSPRNG key so predictable UID-derived keys are never used.
    """
    target_dir = Path(state_dir)
    key_path = target_dir / "hearth_mesh_v2.key"
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        return os.urandom(32)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(str(key_path), flags, 0o600)
    except FileExistsError:
        existing = _read_checkpoint_key_file(key_path)
        return existing if existing is not None else os.urandom(32)
    except OSError:
        return os.urandom(32)
    key = os.urandom(32)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(key)
        written = 0
        while written < len(key):
            written += os.write(fd, view[written:])
        os.fsync(fd)
    except OSError:
        with suppress(OSError):
            os.unlink(str(key_path))
        return os.urandom(32)
    finally:
        os.close(fd)
    return key


def handle_deep_probe_result(
    monitor: Any,
    target_pid: int,
    target: Path,
    dev_ino: tuple[int, int] | _ProbeIdentity,
    verdict: dict[str, Any],
    *,
    sock_path: Path | None = None,
    verify_owner: bool = True,
) -> MeshVerdict | None:
    """Post a completed `DeepProbe` result back into `monitor.mesh` and `hearthd` IPC."""
    identity = dev_ino if isinstance(dev_ino, _ProbeIdentity) else None
    start_ticks = 0
    if identity is not None:
        try:
            if not identity.matches(os.lstat(target)):
                return None
        except OSError:
            return None
        if identity.is_current_executable(target_pid):
            start_ticks = identity.start
    # Legacy and anonymous results have no observed process lifetime.
    key = identity.key if identity is not None else dev_ino
    obs = _observation_from_deep_probe(target_pid, key, verdict, start_ticks=start_ticks)
    mesh = getattr(monitor, "mesh", None)
    res: MeshVerdict | None = None
    if mesh is not None and hasattr(mesh, "ingest"):
        res = mesh.ingest(obs)
        if res is not None and res.response_level >= 3:
            dispatch_mesh_immune_response(monitor, res, obs, probe=identity)
    if obs.artifact_ino:
        send_mesh_obs_ipc(obs, sock_path=sock_path, verify_owner=verify_owner)
    return res


_EXACT_ALERT_SPECS: dict[str, tuple[str, str, float, str]] = {
    "process.remote_credentials": (PLANE_KERNEL, TAC_CREDENTIAL, 5.2, "cred"),
    "process.credential_then_tcp": (PLANE_KERNEL, TAC_EXFIL_C2, 5.2, "cred"),
    "adaptive.process": (PLANE_MEMORY, TAC_DEFENSE_EVASION, 3.8, "mem"),
    "adaptive.file": (PLANE_STATIC, TAC_EXECUTION, 3.2, "static"),
    "startup.change": (PLANE_KERNEL, TAC_PERSISTENCE, 4.0, "persist"),
    "browser.extension": (PLANE_STATIC, TAC_PERSISTENCE, 3.8, "persist"),
    "browser.permissions": (PLANE_STATIC, TAC_PERSISTENCE, 3.8, "persist"),
    "browser.native_messaging": (PLANE_STATIC, TAC_PERSISTENCE, 4.2, "persist"),
    "browser.extension_change": (PLANE_STATIC, TAC_PERSISTENCE, 3.2, "persist"),
    "browser.policy_change": (PLANE_STATIC, TAC_PERSISTENCE, 4.4, "persist"),
    "browser.extension_review": (PLANE_STATIC, TAC_PERSISTENCE, 3.8, "persist"),
    "browser.debug_flag": (PLANE_KERNEL, TAC_DEFENSE_EVASION, 3.8, "brrt"),
    "browser.load_extension_flag": (PLANE_STATIC, TAC_PERSISTENCE, 4.0, "brrt"),
    "browser.disable_web_security": (PLANE_KERNEL, TAC_DEFENSE_EVASION, 4.0, "brrt"),
    "browser.temp_profile": (PLANE_KERNEL, TAC_DEFENSE_EVASION, 3.4, "brrt"),
    "browser.electron_asar_tamper": (PLANE_STATIC, TAC_PERSISTENCE, 4.8, "brrt"),
    "scan.match": (PLANE_STATIC, TAC_EXECUTION, 5.4, "static"),
}
_BROWSER_EXT_RULES: frozenset[str] = frozenset({
    "browser.extension", "browser.permissions", "browser.native_messaging",
    "browser.extension_change", "browser.extension_review",
})
_CHANGE_ALERT_RULES: frozenset[str] = frozenset({"startup.change", "browser.policy_change"} | _BROWSER_EXT_RULES)


_KERNEL_ALERT_MAP: dict[str, tuple[str, str, float]] = {
    "fusion.yara": (PLANE_STATIC, TAC_EXECUTION, 5.4),
    "protect.denied": (PLANE_STATIC, TAC_EXECUTION, 4.6),
    "protect.quarantine": (PLANE_STATIC, TAC_EXECUTION, 4.6),
    "fusion.sigma": (PLANE_KERNEL, TAC_EXECUTION, 4.4),
    "fusion.eql": (PLANE_KERNEL, TAC_EXECUTION, 4.4),
    "sensor.credential_egress": (PLANE_KERNEL, TAC_CREDENTIAL, 5.0),
    "sensor.credential_local_dns": (PLANE_KERNEL, TAC_CREDENTIAL, 2.4),
    "sensor.document_burst": (PLANE_KERNEL, TAC_IMPACT, 4.4),
    "sensor.persistence_write": (PLANE_KERNEL, TAC_PERSISTENCE, 4.8),
    "sensor.process_interference": (PLANE_KERNEL, TAC_DEFENSE_EVASION, 4.6),
    "sensor.kernel_activity": (PLANE_KERNEL, TAC_PRIV_ESC, 3.8),
    "fw.uncategorized": (PLANE_NETWORK, TAC_EXFIL_C2, 3.2),
    "agent.denied": (PLANE_NETWORK, TAC_EXFIL_C2, 3.4),
    "fusion.major": (PLANE_KERNEL, TAC_EXECUTION, 5.0),
}


def _kernel_alert_evidence(rule_id: str) -> tuple[str, str, float] | None:
    if rule_id in _KERNEL_ALERT_MAP:
        return _KERNEL_ALERT_MAP[rule_id]
    if rule_id.startswith(("fw.", "agent.")):
        return None
    if "cred" in rule_id:
        return (PLANE_KERNEL, TAC_CREDENTIAL, 3.6)
    if "persist" in rule_id:
        return (PLANE_KERNEL, TAC_PERSISTENCE, 3.6)
    if "document" in rule_id:
        return (PLANE_KERNEL, TAC_IMPACT, 3.6)
    return (PLANE_KERNEL, TAC_DEFENSE_EVASION, 3.6)


def _validate_checkpoint_entity_row(row: Any) -> bool:
    if not isinstance(row, list) or len(row) not in (6, 7, 8):
        return False
    ek, age_ns, hc, hi, dr, slots_raw = row[:6]
    esys_p = row[6] if len(row) >= 7 else False
    was_latched = row[7] if len(row) == 8 else False
    if (
        not isinstance(ek, int) or isinstance(ek, bool) or ek <= 0
        or not isinstance(age_ns, int) or isinstance(age_ns, bool) or age_ns < 0
        or not isinstance(hc, bool) or not isinstance(hi, bool) or not isinstance(dr, bool)
        or not isinstance(esys_p, bool) or not isinstance(was_latched, bool)
    ):
        return False
    if not isinstance(slots_raw, list) or len(slots_raw) > CAUSE_RING_SLOTS:
        return False
    for sr in slots_raw:
        if not isinstance(sr, list) or len(sr) not in (5, 6):
            return False
        ck, pe_v, s_age, pl, tac = sr[:5]
        extra_tacs = sr[5] if len(sr) == 6 else []
        if (
            not isinstance(ck, int) or isinstance(ck, bool) or ck <= 0
            or not isinstance(pe_v, (int, float)) or isinstance(pe_v, bool) or not math.isfinite(pe_v)
            or pe_v < 1.0 or pe_v > MAX_PLANE_E
            or not isinstance(s_age, int) or isinstance(s_age, bool) or s_age < 0
            or pl not in ORTHOGONAL_PLANES or tac not in VALID_TACTICS
            or not isinstance(extra_tacs, list) or len(extra_tacs) > len(VALID_TACTICS)
            or any(t not in VALID_TACTICS for t in extra_tacs)
        ):
            return False
    return True


def _read_proc_text(path: str, limit: int = _PROC_STAT_MAX_BYTES) -> str:
    """Read bounded ASCII text from a regular /proc entry via O_NOFOLLOW."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return ""
    try:
        return os.read(fd, limit).decode("ascii", errors="ignore") if stat.S_ISREG(os.fstat(fd).st_mode) else ""
    except OSError:
        return ""
    finally:
        os.close(fd)


def _derive_proc_session_and_spawn(pid: int) -> tuple[int, str, int]:
    """Derive zero-PII session_key from /proc/<pid>/cgroup (leaf user scope/service) with SID + spawn fallback."""
    if pid <= 1:
        return 0, "", 0
    session_key = 0
    for line in _read_proc_text(f"/proc/{pid}/cgroup").splitlines():
        if line.startswith("0::"):
            cg = line[3:].strip()
            leaf = cg.rsplit("/", 1)[-1]
            if cg not in ("", "/") and leaf and leaf != "init.scope" and (
                leaf.endswith((".scope", ".service")) or "/user.slice/" in cg
            ):
                session_key = keyed_token_u64("cg_sess", cg)
            break
    raw_stat = _read_proc_text(f"/proc/{pid}/stat")
    rparen = raw_stat.rfind(")")
    fields = raw_stat[rparen + 2:].split() if rparen >= 0 else []
    if session_key == 0 and len(fields) >= 4 and fields[3].isdigit() and int(fields[3]) > 1:
        session_key = keyed_token_u64("sid_sess", fields[3])
    if len(fields) >= 2 and fields[1].isdigit():
        ppid = int(fields[1])
        if ppid > 1:
            pstart = read_proc_start_ticks(ppid)
            if pstart > 0:
                return session_key, "spawn", pstart ^ ((ppid & 0xFFFF_FFFF) << 32)
    return session_key, "", 0


def _enrich_obs_proc_context(obs: MeshObservation | None) -> MeshObservation | None:
    if obs is None or obs.pid <= 1:
        return obs
    sk, ek, tl = _derive_proc_session_and_spawn(obs.pid)
    updates: dict[str, Any] = {}
    if obs.session_key == 0 and sk > 0:
        updates["session_key"] = sk
    if not obs.edge_kind and ek and tl > 0 and tl != obs.lineage_id:
        updates["edge_kind"] = ek
        updates["target_lineage"] = tl
    return replace(obs, **updates) if updates else obs


def _is_kernel_out_of_envelope(rule_id: str) -> bool:
    return rule_id in ("sensor.credential_egress", "sensor.persistence_write")


def _make_extra_alert_obs(
    rule_id: str, now: int, pid: int, start_ns: int, lineage_id: int, role: str, bucket_s: int,
) -> MeshObservation | None:
    if rule_id.startswith("immune."):
        is_refresh = "refresh" in rule_id
        ev = 1.6 if is_refresh else (
            5.8 if ("frozen" in rule_id or "persist" in rule_id or "stasis" in rule_id) else 4.0
        )
        return MeshObservation(
            ts_ns=now,
            plane=PLANE_IMMUNE,
            tactic=TAC_PERSISTENCE if "persist" in rule_id else TAC_IMPACT,
            e_value=ev,
            pid=pid,
            start_ns=start_ns,
            lineage_id=lineage_id,
            benign_role=role,
            cause_key=keyed_token_u64("imm", f"{rule_id}:{pid}:{bucket_s}"),
        )
    spec = _EXACT_ALERT_SPECS.get(rule_id)
    if spec is not None:
        plane, tactic, ev, ns = spec
    elif rule_id.startswith("document."):
        ev = 3.6 if rule_id == "document.bulk_change" else 4.8
        plane, tactic, ns = PLANE_KERNEL, TAC_IMPACT, "doc"
    else:
        return None
    is_browser_self_ext = (rule_id in _BROWSER_EXT_RULES and role == "browser")
    out_of_env = (not is_browser_self_ext) and (
        (rule_id in _BROWSER_EXT_RULES)
        or (role in CONFUSED_DEPUTY_ROLES and (
            tactic == TAC_CREDENTIAL or (tactic == TAC_PERSISTENCE and rule_id in _CHANGE_ALERT_RULES)
        ))
    )
    return MeshObservation(
        ts_ns=now,
        plane=plane,
        tactic=tactic,
        e_value=ev,
        pid=pid,
        start_ns=start_ns,
        lineage_id=lineage_id,
        benign_role=role,
        out_of_envelope=out_of_env,
        cause_key=keyed_token_u64(ns, f"{rule_id}:{pid}:{bucket_s}"),
    )


_HARD_CANARY_RULES: frozenset[str] = frozenset({"deception.major", "deception.canary_mutation"})
_VERIFIED_TRAP_RULES: frozenset[str] = _HARD_CANARY_RULES | frozenset({
    "deception.cred_read",
    "deception.credential_read",
    "deception.canary",
    "deception.active_trap",
})


def _deception_alert_obs(
    rule_id: str, now: int, pid: int, start_ns: int, lineage_id: int, role: str, bucket_s: int,
) -> MeshObservation:
    is_hard_canary = rule_id in _HARD_CANARY_RULES
    is_trap = rule_id in _VERIFIED_TRAP_RULES
    e_val = 15.0 if is_hard_canary else (8.5 if is_trap else 4.2)
    return MeshObservation(
        ts_ns=now,
        plane=PLANE_DECEPTION,
        tactic=TAC_CREDENTIAL if "cred" in rule_id else TAC_IMPACT,
        e_value=e_val,
        pid=pid,
        start_ns=start_ns,
        lineage_id=lineage_id,
        benign_role=role,
        hard_invariant=is_hard_canary,
        verified_trap=is_trap,
        cause_key=keyed_token_u64("decep", f"{rule_id}:{pid}:{bucket_s}"),
    )


def observation_from_alert(
    rule_id: str,
    reason: str,
    *,
    pid: int = 0,
    start_ns: int = 0,
    lineage_id: int = 0,
    exe: str = "",
    benign_role: str = "",
    ts_ns: int | None = None,
    read_proc_exe_fn: Any = None,
    factors: Any = None,
) -> MeshObservation | None:
    """Translate a HearthAV alert into a sanitized MeshObservation (zero-echo on `cue.*`)."""
    obs = _enrich_obs_proc_context(_observation_from_alert_raw(
        rule_id, reason, pid=pid, start_ns=start_ns, lineage_id=lineage_id,
        exe=exe, benign_role=benign_role, ts_ns=ts_ns, read_proc_exe_fn=read_proc_exe_fn,
    ))
    if obs is not None and factors:
        ev, tf = apply_ai_cadence_boost(obs.plane, obs.tactic, obs.e_value, obs.taint_flags, factors)
        if ev != obs.e_value or tf != obs.taint_flags:
            obs = replace(obs, e_value=ev, taint_flags=tf)
    return obs


def _observation_from_alert_raw(
    rule_id: str,
    reason: str,
    *,
    pid: int = 0,
    start_ns: int = 0,
    lineage_id: int = 0,
    exe: str = "",
    benign_role: str = "",
    ts_ns: int | None = None,
    read_proc_exe_fn: Any = None,
) -> MeshObservation | None:
    if (
        not isinstance(rule_id, str)
        or not rule_id
        or rule_id.startswith("mesh.")
        or rule_id.startswith("cue.")
    ):
        return None
    if isinstance(pid, bool) or not isinstance(pid, int):
        pid = 0
    if pid <= 0 and isinstance(reason, str) and rule_id.startswith(
        ("protect.", "deception.", "behavior.", "mem.", "cue.", "gate.")
    ):
        m = _TRAILING_PID_RE.search(reason)
        if m:
            parsed = int(m.group(1))
            if parsed > 1:
                pid = parsed
    if pid > 1 and start_ns <= 0:
        start_ns = read_proc_start_ticks(pid)
    target_file_denial = rule_id in (
        "protect.denied",
        "protect.quarantine",
        "protect.self_defense",
        "protect.rogue_bpf",
        "fusion.yara",
    )
    exe_reader = read_proc_exe_fn if callable(read_proc_exe_fn) else read_verified_proc_exe
    role = "" if target_file_denial else sanitize_alert_role(benign_role, exe, pid, exe_reader)
    now = mesh_boottime_ns() if ts_ns is None else int(ts_ns)
    bucket_s = now // 1_000_000_000

    if rule_id in _EXACT_ALERT_SPECS:
        return _make_extra_alert_obs(rule_id, now, pid, start_ns, lineage_id, role, bucket_s)
    if rule_id in ("coverage.telemetry_loss", "coverage.audit_loss", "coverage.cross_view"):
        return MeshObservation(
            ts_ns=now,
            plane=PLANE_INTEGRITY if rule_id == "coverage.cross_view" else PLANE_KERNEL,
            tactic=TAC_DEFENSE_EVASION,
            e_value=15.0 if rule_id == "coverage.cross_view" else 1.0,
            pid=pid,
            start_ns=start_ns,
            lineage_id=lineage_id,
            benign_role=role,
            hard_invariant=(rule_id == "coverage.cross_view"),
            telemetry_loss=True,
        )
    if rule_id in ("protect.rogue_bpf", "protect.self_defense"):
        return MeshObservation(
            ts_ns=now,
            plane=PLANE_INTEGRITY,
            tactic=TAC_PRIV_ESC,
            e_value=15.0,
            pid=pid,
            start_ns=start_ns,
            lineage_id=lineage_id,
            benign_role=role,
            hard_invariant=True,
            cause_key=keyed_token_u64("rule", f"{rule_id}:{pid}:{bucket_s}"),
        )
    if rule_id.startswith("deception."):
        return _deception_alert_obs(rule_id, now, pid, start_ns, lineage_id, role, bucket_s)
    if rule_id.startswith(("wall.", "fw.")):
        mapped = wall_alert_evidence(rule_id)
        if mapped is None:
            return None
        w_plane, w_tactic, ev, w_edge = mapped
        return MeshObservation(
            ts_ns=now,
            plane=w_plane,
            tactic=w_tactic,
            e_value=ev,
            pid=pid,
            start_ns=start_ns,
            lineage_id=lineage_id,
            benign_role=role,
            edge_kind=w_edge,
            cause_key=keyed_token_u64("wall", f"{rule_id}:{pid}:{bucket_s}"),
        )
    if rule_id in ("protect.denied", "protect.quarantine"):
        return MeshObservation(
            ts_ns=now,
            plane=PLANE_STATIC,
            tactic=TAC_EXECUTION,
            e_value=4.6,
            pid=pid,
            start_ns=start_ns,
            lineage_id=lineage_id,
            benign_role=role,
            cause_key=keyed_token_u64("static", f"{rule_id}:{pid}:{bucket_s}"),
        )
    if rule_id.startswith(("gate.", "script.", "file.", "fusion.yara")):
        ev = 5.4 if rule_id == "fusion.yara" else (5.0 if "denied" in rule_id else 2.8)
        return MeshObservation(
            ts_ns=now,
            plane=PLANE_STATIC,
            tactic=TAC_EXECUTION,
            e_value=ev,
            pid=pid,
            start_ns=start_ns,
            lineage_id=lineage_id,
            benign_role=role,
            cause_key=keyed_token_u64("static", f"{rule_id}:{pid}:{bucket_s}"),
            epistemic_u=0.65 if ev >= 4.5 else -1.0,
            delta_u_exp=0.70 if ev >= 4.5 else -1.0,
        )
    if rule_id == "sensor.memory_execution":
        return MeshObservation(
            ts_ns=now,
            plane=PLANE_MEMORY,
            tactic=TAC_DEFENSE_EVASION,
            e_value=5.2,
            pid=pid,
            start_ns=start_ns,
            lineage_id=lineage_id,
            benign_role=role,
            cause_key=keyed_token_u64("mem", f"{rule_id}:{pid}:{bucket_s}"),
        )
    if rule_id.startswith(("sensor.", "protect.", "fusion.", "fw.", "agent.")):
        mapped = _kernel_alert_evidence(rule_id)
        if mapped is None:
            return None
        pl, tac, ev = mapped
        return MeshObservation(
            ts_ns=now,
            plane=pl,
            tactic=tac,
            e_value=ev,
            pid=pid,
            start_ns=start_ns,
            lineage_id=lineage_id,
            benign_role=role,
            out_of_envelope=_is_kernel_out_of_envelope(rule_id),
            cause_key=keyed_token_u64("kern", f"{rule_id}:{pid}:{bucket_s}"),
        )
    if rule_id.startswith(("process.", "mem.")):
        is_mem = "mapping" in rule_id or "anonymous" in rule_id or rule_id.startswith("mem.")
        return MeshObservation(
            ts_ns=now,
            plane=PLANE_MEMORY if is_mem else PLANE_KERNEL,
            tactic=TAC_DEFENSE_EVASION,
            e_value=4.8,
            pid=pid,
            start_ns=start_ns,
            lineage_id=lineage_id,
            benign_role=role,
            cause_key=keyed_token_u64("mem", f"{rule_id}:{pid}:{bucket_s}"),
        )
    return _make_extra_alert_obs(rule_id, now, pid, start_ns, lineage_id, role, bucket_s)


def sync_learning_state(mesh: Any, paused: bool) -> bool:
    """Resume transient telemetry-loss freeze when recovery clears; never clears R5 hard_integrity."""
    if mesh is None:
        return bool(paused)
    if not paused and mesh.learning_frozen:
        mesh.resume_learning()
    return bool(paused or mesh.learning_frozen)


def _send_authenticated_wall_cue_frame(
    payload: dict[str, Any],
    *,
    uid: int | None = None,
    sock_path: Path | None = None,
    verify_owner: bool = True,
) -> bool:
    """Send a bounded <= 512 B JSON frame over authenticated `/run/hearthd/uid-<uid>/wall-cues`."""
    target_uid = os.getuid() if uid is None else int(uid)
    path = Path(f"/run/hearthd/uid-{target_uid}/wall-cues") if sock_path is None else Path(sock_path)
    expected_owner: int | None = None
    if verify_owner:
        try:
            owner = pwd.getpwnam("hearthd").pw_uid
            pstat = path.parent.parent.lstat()
            fstat = path.parent.lstat()
            sstat = path.lstat()
            if (
                not owner
                or owner == target_uid
                or not stat.S_ISDIR(pstat.st_mode)
                or pstat.st_uid != owner
                or (pstat.st_mode & 0o022)
                or not stat.S_ISDIR(fstat.st_mode)
                or fstat.st_uid != owner
                or (fstat.st_mode & 0o022)
                or not stat.S_ISSOCK(sstat.st_mode)
                or sstat.st_uid != owner
            ):
                return False
            expected_owner = owner
        except (KeyError, OSError):
            return False
    elif not path.exists():
        return False

    try:
        frame = json.dumps(payload, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError):
        return False
    if len(frame) > _WALL_CUE_MAX_BYTES:
        return False
    try:
        sock_type = socket.SOCK_SEQPACKET | getattr(socket, "SOCK_NONBLOCK", 0) | getattr(socket, "SOCK_CLOEXEC", 0)
        with socket.socket(socket.AF_UNIX, sock_type) as client:
            client.setblocking(False)
            client.connect(str(path))
            if expected_owner is not None:
                raw_cred = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
                _, peer_uid_val, _ = struct.unpack("iII", raw_cred)
                if peer_uid_val != expected_owner:
                    return False
            flags = getattr(socket, "MSG_DONTWAIT", 0) | getattr(socket, "MSG_NOSIGNAL", 0)
            if client.send(frame, flags) != len(frame):
                return False
            if not select.select([client], [], [], 0.2)[0]:
                return False
            return client.recv(64).strip() == b"ok"
    except OSError:
        return False


def send_wall_cue_ipc(
    cue: CueCommand,
    *,
    uid: int | None = None,
    sock_path: Path | None = None,
    verify_owner: bool = True,
) -> bool:
    """Send a bounded <= 512 B JSON wall cue over authenticated `/run/hearthd/uid-<uid>/wall-cues`."""
    lineage_val = getattr(cue, "lineage_token", getattr(cue, "target_lineage", 0))
    raw_ioc = getattr(cue, "target_ioc", None)
    raw_peer = getattr(cue, "target_peer", 0)
    ioc_str = ""
    peer_hash = 0
    if isinstance(raw_ioc, str) and raw_ioc.strip():
        ioc_str = raw_ioc.strip()[:256]
    elif isinstance(raw_ioc, int) and not isinstance(raw_ioc, bool) and raw_ioc > 0:
        peer_hash = int(raw_ioc)
    if peer_hash == 0 and isinstance(raw_peer, int) and not isinstance(raw_peer, bool) and raw_peer > 0:
        peer_hash = int(raw_peer)
    elif not ioc_str and isinstance(raw_peer, str) and raw_peer.strip():
        ioc_str = raw_peer.strip()[:256]
    ttl_val = getattr(cue, "ttl_seconds", 120 if cue.cue_kind == CUE_WALL_WATCH_IOC else 60)
    payload = {
        "kind": str(cue.cue_kind)[:48],
        "pid": max(0, int(getattr(cue, "target_pid", 0) or 0)),
        "lineage": max(0, int(lineage_val or 0)),
        "ioc": ioc_str,
        "peer_hash": peer_hash,
        "ttl_s": max(1, min(600, int(ttl_val or 60))),
    }
    return _send_authenticated_wall_cue_frame(
        payload, uid=uid, sock_path=sock_path, verify_owner=verify_owner
    )


def _mesh_obs_payload(obs: MeshObservation) -> dict[str, Any] | None:
    """Project local evidence into the process-free subset of Rust MeshObsFrame.

    Local start times are /proc ticks. They cannot establish a Rust process
    lifetime. A file or clipboard token grants no process or network authority.
    """
    if not isinstance(obs, MeshObservation) or obs.independent_physical is not True:
        return None
    if type(obs.plane) is not str or type(obs.tactic) is not str:
        return None
    pair = _DESKTOP_OBSERVATIONS.get((obs.plane, obs.tactic))
    if pair is None:
        return None
    tokens = (obs.artifact_ino, obs.peer_hash, obs.cause_key)
    if any(type(token) is not int or not 0 <= token < 1 << 64 for token in tokens):
        return None
    if obs.plane == PLANE_STATIC:
        if not obs.artifact_ino or obs.peer_hash:
            return None
    elif not obs.peer_hash or obs.artifact_ino:
        return None
    plane, tactic = pair
    return {
        "type_tag": "mesh-obs",
        "plane": plane,
        "tactic": tactic,
        "e_value": round(min(MAX_PLANE_E, sanitize_e_value(obs.e_value)), 4),
        "artifact_ino": obs.artifact_ino,
        "peer_hash": obs.peer_hash,
        "cause_key": obs.cause_key,
        "epistemic_u": round(sanitize_unit_opt(obs.epistemic_u), 4),
        "delta_u_exp": round(sanitize_unit_opt(obs.delta_u_exp), 4),
        "dissonance": round(sanitize_unit(obs.dissonance), 4),
        "independent_physical": True,
    }


def send_mesh_obs_ipc(
    obs: MeshObservation,
    *,
    uid: int | None = None,
    sock_path: Path | None = None,
    verify_owner: bool = True,
) -> bool:
    """Return whether the daemon acknowledged a bounded `mesh-obs` packet."""
    try:
        payload = _mesh_obs_payload(obs)
    except (TypeError, ValueError, OverflowError):
        return False
    if payload is None:
        return False
    return _send_authenticated_wall_cue_frame(
        payload, uid=uid, sock_path=sock_path, verify_owner=verify_owner
    )


def emit_hearthshell_intent(
    report: dict[str, Any],
    *,
    ts_ns: int | None = None,
    uid: int | None = None,
    sock_path: Path | None = None,
    verify_owner: bool = True,
) -> bool:
    """Emit zero-PII `PLANE_INTENT` observation for risky HearthShell clipboard findings.

    Extracts ONLY keyed `peer_hash` tokens of IOC domains/URLs; ZERO raw clipboard text leaves host!
    """
    if not isinstance(report, dict):
        return False
    tier_num = report.get("tier_num", 0)
    if isinstance(tier_num, bool) or not isinstance(tier_num, int) or tier_num < 2:
        return False
    iocs = report.get("extracted_iocs") if isinstance(report.get("extracted_iocs"), dict) else {}
    raw_targets: list[str] = []
    for key in ("domains", "urls"):
        vals = iocs.get(key)
        if isinstance(vals, (list, tuple)):
            for item in vals[:4]:
                if isinstance(item, str) and item.strip():
                    raw_targets.append(item.strip()[:256])
    now = mesh_boottime_ns() if ts_ns is None else int(ts_ns)
    e_val = 5.0 if tier_num >= 4 else (4.2 if tier_num == 3 else 3.0)
    sent = False
    for target in raw_targets[:4]:
        ph = keyed_token_u64("hs_ioc", target.lower())
        obs = MeshObservation(
            ts_ns=now,
            plane=PLANE_INTENT,
            tactic=TAC_INITIAL_ACCESS,
            e_value=e_val,
            peer_hash=ph,
            edge_kind="clipboard",
            cause_key=keyed_token_u64("hs_intent", f"{ph}:{now // 1_000_000_000}"),
        )
        sent = send_mesh_obs_ipc(obs, uid=uid, sock_path=sock_path, verify_owner=verify_owner) or sent
    return sent


def configure_monitor_mesh(
    mesh: Any,
    settings: dict[str, Any] | None,
    *,
    verifier: bool = False,
    economy: bool = False,
    monitor: Any = None,
) -> Any:
    """Sync live HearthMesh mode, dynamic AC/Battery power profile, telemetry, and wall_cue_sink."""
    del verifier
    target_monitor = monitor
    engine = mesh
    if mesh is not None and not hasattr(mesh, "set_mode") and hasattr(mesh, "mesh"):
        target_monitor = mesh
        engine = getattr(mesh, "mesh", None)
    if target_monitor is not None and getattr(target_monitor, "wall_cue_sink", None) is None:
        try:
            target_monitor.wall_cue_sink = send_wall_cue_ipc
        except (AttributeError, TypeError):
            pass
    if engine is None:
        return send_wall_cue_ipc
    if settings is None or (
        isinstance(settings, dict) and str(settings.get("mesh_mode", "")).lower() == "shadow"
    ):
        mode = "shadow"
    else:
        sens = str(settings.get("sensitivity", "") if isinstance(settings, dict) else "").lower()
        mode = "strict" if sens in ("sensitive", "high") else "adaptive"
    engine.set_mode(mode)
    power = "battery" if economy else detect_mesh_power_profile()
    engine.set_power(power)
    if hasattr(engine, "set_power_telemetry"):
        tel = read_power_telemetry()
        if economy and tel.on_ac:
            from hearth_mesh_rules import PowerTelemetry

            tel = PowerTelemetry(
                on_ac=False,
                soc_frac=tel.soc_frac,
                cpu_temp_c=tel.cpu_temp_c,
                nvme_temp_c=tel.nvme_temp_c,
                c0_piggyback=tel.c0_piggyback,
            )
        engine.set_power_telemetry(tel)
    return send_wall_cue_ipc


def strip_volatile_status(status_key: dict[str, Any]) -> dict[str, Any]:
    """Strip high-frequency mesh counters from monitor status deduplication keys."""
    mesh_snap = status_key.get("mesh")
    if isinstance(mesh_snap, dict):
        status_key["mesh"] = {
            k: v
            for k, v in mesh_snap.items()
            if k not in ("total_events", "fastpath_skipped", "cues_emitted", "coalesced_wake_bursts", "cues_clamped")
        }
    return status_key


def _execute_desktop_cue(monitor: Any, cue_kind: str, target_pid: int) -> None:
    """Execute one surgical desktop cue action on the live monitor."""
    if cue_kind == CUE_MEM_INSPECT and target_pid > 1:
        wake = getattr(monitor, "mesh_wake", None)
        if wake is not None and hasattr(wake, "wake"):
            wake.wake(target_pid)
        procs = getattr(monitor, "processes", None)
        if procs is not None and hasattr(procs, "cue_pid"):
            procs.cue_pid(target_pid)
    elif cue_kind == CUE_PROBE_SCAN and target_pid > 1:
        tasks = getattr(monitor, "tasks", None)
        if tasks is not None and hasattr(tasks, "submit"):
            try:
                proc_exe = os.readlink(f"/proc/{target_pid}/exe")
            except OSError:
                proc_exe = ""
            if proc_exe and not proc_exe.endswith(" (deleted)") and os.path.isfile(proc_exe):
                try:
                    tasks.submit(Path(proc_exe))
                except (OSError, ValueError, RuntimeError):
                    pass
    elif cue_kind == CUE_IMMUNE_PRE_SHADOW:
        if hasattr(monitor, "_preserve_bulk_dir_clean"):
            for bdir in getattr(monitor, "bulk", ())[:2]:
                monitor._preserve_bulk_dir_clean(bdir)
    elif cue_kind == CUE_DECEPTION_ARM_LURE:
        decep = getattr(monitor, "deception", None)
        if decep is not None and hasattr(decep, "poll"):
            try:
                decep.poll(time.monotonic())
            except (OSError, ValueError, RuntimeError):
                pass
    elif cue_kind == CUE_DEEP_PROBE and target_pid > 1:
        execute_deep_probe_cue(monitor, target_pid)


def _current_target(monitor, obs, probe, observed_process):
    """Revalidate the original signal after fusion and any wait for the immune lock."""
    pid, start = obs.pid, obs.start_ns
    if obs.plane == PLANE_DECEPTION:
        return recent_attributed_proc(getattr(monitor, "deception", None)) == (pid, start)
    if probe is not None:
        return probe.start == start and probe.is_current_executable(pid)
    if observed_process is not None:
        actor = observed_process()
        return actor is not None and actor[:2] == (pid, start)
    return read_proc_start_ticks(pid) == start


def dispatch_mesh_immune_response(
    monitor: Any,
    verdict: MeshVerdict | None,
    obs: MeshObservation | None,
    *,
    probe: _ProbeIdentity | None = None,
    observed_process: _ObservedProcess | None = None,
    tainted_paths: tuple[Path, ...] = (),
) -> bool:
    """Keep R3 at reversible stasis. R4 permits healing and R5 requires offline review."""
    if verdict is None or obs is None or verdict.response_level not in (3, 4):
        return False
    if verdict.rule_id == "mesh.esys_advisory_only":
        return False
    immune = getattr(monitor, "immune", None)
    mesh = getattr(monitor, "mesh", None)
    if immune is None or mesh is None or getattr(mesh, "mode", "shadow") not in ("adaptive", "strict"):
        return False
    pid = getattr(obs, "pid", 0)
    start = getattr(obs, "start_ns", 0)
    if (type(pid) is not int or pid <= 1 or pid == os.getpid()
            or type(start) is not int or start <= 0):
        return False
    try:
        self_id = importlib.import_module("self_identity")
        if self_id.is_hearthav_process(pid):
            return False
    except (ImportError, OSError):
        return False
    try:
        hearth_immune = importlib.import_module("hearth_immune")
        hi_bindings = importlib.import_module("hi_bindings")
        lineage_id = f"mesh-{pid}-{start}"
        heal = verdict.response_level == 4
        sig = hi_bindings.ThreatSignal(
            incident_id=f"{lineage_id}-{time.monotonic_ns()}",
            lineage_id=lineage_id,
            pids=(pid,),
            expected_start_ticks=start,
            score=0.96 if heal else 0.88,
            corroborated=heal,
            tainted_paths=tuple(tainted_paths),
            detector_sources=(verdict.rule_id,),
            canary_tripped=bool(heal and obs.plane == PLANE_DECEPTION and obs.verified_trap),
        )
        with get_monitor_immune_lock(monitor):
            immune = getattr(monitor, "immune", None)
            if immune is None:
                return False
            if hasattr(monitor, "_refresh_immune_esys"):
                monitor._refresh_immune_esys()
            if not _current_target(monitor, obs, probe, observed_process):
                return False
            rep = immune.handle_signal(sig)
            if hasattr(monitor, "_emit_immune_receipt"):
                monitor._emit_immune_receipt(rep, "HearthMesh", pid, hearth_immune)
        return True
    except (ImportError, OSError, ValueError, RuntimeError, TypeError):
        return False


def _confirmed_loss(versions, bound) -> bool:
    """A socket connection cannot by itself establish destructive document activity."""
    if not isinstance(versions, dict) or not isinstance(bound, tuple):
        return False
    exact = {p for p in bound if isinstance(p, Path) and p in versions}
    return len(exact) >= 2 and any(versions[path] is None for path in exact)


def dispatch_trap_immune_response(monitor: Any) -> None:
    """Handle one major alert under the monitor's immune lock.

    The authenticated local peer alone can support reversible containment.
    For a destructive response require independently observed file changes
    with still-matching copies, including a deletion. A move cannot qualify.
    """
    if monitor.immune is None or monitor.deception is None:
        return
    pid, start = recent_attributed_proc(monitor.deception) or (0, 0)
    if pid <= 1 or pid == os.getpid():
        return
    try:
        if importlib.import_module("self_identity").is_hearthav_process(pid):
            return
        hearth_immune = importlib.import_module("hearth_immune")
        hi_bindings = importlib.import_module("hi_bindings")
        monitor._refresh_immune_esys()
        incident = f"live-{pid}-{start}-{time.monotonic_ns()}"
        shadow = getattr(monitor.immune, "shadow", None)
        corroborated = False
        with ExitStack() as cleanup:
            if shadow is not None and hasattr(shadow, "bind_baseline_paths"):
                recover = getattr(getattr(monitor, "processes", None), "recovery_paths", None)
                paths = recover(monitor.burst, pid, start, time.monotonic()) if recover else {}
                if recent_attributed_proc(monitor.deception) != (pid, start):
                    return
                if hasattr(shadow, "release_baseline_bindings"):
                    cleanup.callback(shadow.release_baseline_bindings, incident)
                bound = shadow.bind_baseline_paths(paths, incident, pid)
                if recover and _confirmed_loss(paths, bound):
                    # Reading the earlier copies can outlast the attribution
                    # window. Require the very same observations afterwards.
                    current = recover(monitor.burst, pid, start, time.monotonic())
                    corroborated = isinstance(current, dict) and all(
                        p in paths and current.get(p, ...) is paths[p] for p in bound
                    )
            signal = hi_bindings.ThreatSignal(
                incident_id=incident, lineage_id=incident, pids=(pid,), score=0.95,
                expected_start_ticks=start, corroborated=corroborated, tainted_paths=(),
                detector_sources=("deception.major",), canary_tripped=corroborated,
            )
            if recent_attributed_proc(monitor.deception) == (pid, start):
                receipt = monitor.immune.handle_signal(signal)
                monitor._emit_immune_receipt(receipt, "HearthImmune", pid, hearth_immune)
    except (ImportError, OSError, ValueError, RuntimeError):
        monitor.log.emit("error", "HearthImmune", "HearthImmune active response failed.",
                         rule_id="immune.response_error")


def _deliver_wall_cue(monitor: Any, cue: CueCommand) -> None:
    wall_cues = getattr(monitor, "_wall_cues", None)
    if wall_cues is None:
        wall_cues = deque(maxlen=128)
        try:
            monitor._wall_cues = wall_cues
        except (AttributeError, TypeError):
            pass
    if hasattr(wall_cues, "append"):
        wall_cues.append(cue)
    sink = getattr(monitor, "wall_cue_sink", None)
    if callable(sink):
        try:
            sink(cue)
        except (OSError, ValueError, RuntimeError):
            pass
    else:
        log = getattr(monitor, "log", None)
        if log is not None and hasattr(log, "emit"):
            lvl = "review" if cue.cue_kind == CUE_WALL_EGRESS_HOLD else "change"
            msg = (
                f"HearthMesh issued {cue.cue_kind} (PID {cue.target_pid})"
                if cue.target_pid > 0
                else f"HearthMesh issued {cue.cue_kind}"
            )
            try:
                log.emit(lvl, "HearthWall", msg, rule_id=cue.cue_kind)
            except (OSError, ValueError, RuntimeError):
                pass


def _alert_actor(monitor, rule_id, subject, reason, context, observed_process):
    """Only use original, revalidated identities for delayed process and trap alerts."""
    if rule_id.startswith("deception."):
        pair = recent_attributed_proc(getattr(monitor, "deception", None))
        pid, start = pair or (0, 0)
        return pid, start, "", ""
    if observed_process is not None or rule_id.startswith(("process.", "mem.")):
        # A review may finish logging after the sampled process exits or execs.
        # Its display text and executable name must never supply a new actor.
        actor = observed_process() if observed_process is not None else None
        return (*actor, "") if actor and actor[2] == subject else (0, 0, "", "")
    pid = 0
    exe = ""
    if isinstance(context, dict):
        raw_pid = context.get("pid")
        if type(raw_pid) is int and raw_pid > 0:
            pid = raw_pid
        raw_exe = context.get("exe")
        if isinstance(raw_exe, str) and raw_exe.startswith("/"):
            exe = raw_exe
    return pid, 0, exe, reason


def _trusted_cue_pid(reason: Any, trusted_pid: int) -> int:
    if trusted_pid > 0 or not isinstance(reason, str):
        return trusted_pid
    m = _TRAILING_PID_RE.search(reason)
    if not m or int(m.group(1)) <= 1 or int(m.group(1)) == os.getpid():
        return trusted_pid
    cand_pid = int(m.group(1))
    try:
        return cand_pid if os.lstat(f"/proc/{cand_pid}").st_uid == os.getuid() else trusted_pid
    except OSError:
        return trusted_pid


def _tainted_persist_paths(obs: MeshObservation, subject: Any) -> tuple[Path, ...]:
    if obs.tactic != TAC_PERSISTENCE or not isinstance(subject, (str, Path)):
        return ()
    sp = Path(os.path.abspath(str(subject)))
    return (sp,) if (sp.is_absolute() and ".." not in sp.parts and not sp.is_symlink()) else ()


def dispatch_monitor_signal(
    monitor: Any,
    level: str,
    subject: Any,
    reason: str,
    rule_id: str | None,
    *,
    context: Any = None,
    allow_response: bool = True,
    observed_process: _ObservedProcess | None = None,
) -> MeshVerdict | None:
    """Bridge live monitor.py alerts into HearthMeshEngine (zero-echo on incoming `cue.*`)."""
    mesh = getattr(monitor, "mesh", None)
    if not rule_id and isinstance(context, dict):
        raw_rule = context.get("rule_id")
        if isinstance(raw_rule, str) and raw_rule:
            rule_id = raw_rule
    if mesh is None or not rule_id or (
        level not in ("review", "match", "error")
        and not (level == "change" and rule_id in _CHANGE_ALERT_RULES)
    ):
        return None
    trusted_pid, start_ticks, exe_str, reason = _alert_actor(
        monitor, rule_id, subject, reason, context, observed_process,
    )

    # Anti-echo fix: route incoming `cue.*` directives straight to desktop execution
    # WITHOUT fabricating synthetic PLANE_MEMORY/PLANE_STATIC physical observations!
    if rule_id in _DESKTOP_CUES:
        _execute_desktop_cue(monitor, rule_id, _trusted_cue_pid(reason, trusted_pid))
        return None

    factors = context.get("factors") if isinstance(context, dict) else None
    if not factors and rule_id.startswith(("sensor.", "fusion.", "protect.", "fw.", "agent.")):
        u_factors = getattr(getattr(monitor, "unified", None), "status", {}).get("factors")
        if u_factors and "fusion.ai_cadence" in u_factors:
            factors = u_factors
    obs = observation_from_alert(rule_id, str(reason or ""), pid=trusted_pid, start_ns=start_ticks, exe=exe_str, factors=factors)
    if obs is None:
        return None
    verdict = mesh.ingest(obs)
    should_freeze = obs.telemetry_loss or (obs.hard_invariant and obs.plane == PLANE_INTEGRITY) or any(
        c.cue_kind == CUE_FREEZE_LEARNERS for c in verdict.cues
    )
    if should_freeze and hasattr(monitor, "lost_evidence"):
        monitor.lost_evidence()
    if allow_response and verdict.response_level >= 3:
        tainted = _tainted_persist_paths(obs, subject)
        dispatch_mesh_immune_response(monitor, verdict, obs, observed_process=observed_process, tainted_paths=tainted)
    if verdict.cues and (observed_process is not None or obs.plane == PLANE_DECEPTION):
        if not _current_target(monitor, obs, None, observed_process):
            return verdict
    for cue in verdict.cues:
        # A trap can publish a mesh verdict before its direct recovery action.
        # Never refresh clean copies from files in the middle of that incident.
        if cue.cue_kind == CUE_IMMUNE_PRE_SHADOW and (
                verdict.response_level >= 3 or obs.plane == PLANE_DECEPTION or PLANE_DECEPTION in verdict.active_planes):
            continue
        if cue.cue_kind in _DESKTOP_CUES:
            _execute_desktop_cue(monitor, cue.cue_kind, cue.target_pid)
        elif cue.cue_kind in _WALL_CUES:
            _deliver_wall_cue(monitor, cue)
    return verdict


def status_snapshot(mesh: Any) -> dict[str, Any]:
    """Return compact redacted status dict for monitor status.json publication."""
    if mesh is None:
        return {"active": False, "mode": "off"}
    return {
        "active": mesh.mode != "off",
        "mode": mesh.mode,
        "power": mesh.power,
        **mesh.stats(),
    }


_CHECKPOINT_HEADER_FMT = "<8sIQQI"
_CHECKPOINT_HEADER_SIZE = struct.calcsize(_CHECKPOINT_HEADER_FMT)
_CHECKPOINT_HMAC_SIZE = 32
CHECKPOINT_PAYLOAD_MAX = CHECKPOINT_MAX_BYTES - _CHECKPOINT_HEADER_SIZE - _CHECKPOINT_HMAC_SIZE


def _reject_json_constant(token: str) -> Any:
    """Fail-closed JSON parser hook rejecting NaN/Infinity/-Infinity in checkpoints."""
    raise ValueError(f"Non-finite JSON constant rejected: {token}")


def encode_checkpoint_envelope(
    payload_bytes: bytes,
    key: bytes,
    *,
    boot_offset_ns: int = 0,
    now_boottime_ns: int | None = None,
) -> bytes:
    """Wrap canonical zero-PII payload bytes in the HMAC-SHA256 `HMESHV2\\0` envelope."""
    if not isinstance(key, (bytes, bytearray)) or len(key) < 16:
        raise ValueError("Checkpoint HMAC key must be >= 16 bytes")
    if len(payload_bytes) > CHECKPOINT_PAYLOAD_MAX:
        raise ValueError("Serialized checkpoint payload exceeds 32 KiB budget")
    now_ns = mesh_boottime_ns() if now_boottime_ns is None else max(1, int(now_boottime_ns))
    header = struct.pack(
        _CHECKPOINT_HEADER_FMT,
        CHECKPOINT_MAGIC,
        CHECKPOINT_VERSION,
        max(0, int(boot_offset_ns)),
        now_ns,
        len(payload_bytes),
    )
    mac = hmac.new(bytes(key), header + payload_bytes, hashlib.sha256).digest()
    return header + payload_bytes + mac


def _validate_checkpoint_inodes(inodes_raw: Any) -> bool:
    if not isinstance(inodes_raw, list) or len(inodes_raw) > 4096:
        return False
    for row in inodes_raw:
        if not isinstance(row, list) or len(row) != 7:
            return False
        ino, age_ns, src_e, ck, ev, pl, tac = row
        if (
            not isinstance(ino, int) or isinstance(ino, bool) or ino <= 0
            or not isinstance(age_ns, int) or isinstance(age_ns, bool) or age_ns < 0
            or not isinstance(src_e, int) or isinstance(src_e, bool) or src_e < 0
            or not isinstance(ck, int) or isinstance(ck, bool) or ck < 0
            or not isinstance(ev, (int, float)) or isinstance(ev, bool) or not math.isfinite(ev)
            or ev < 1.0 or ev > MAX_PLANE_E
            or pl not in ORTHOGONAL_PLANES or tac not in VALID_TACTICS
        ):
            return False
    return True


def verify_and_decode_checkpoint(
    blob: bytes,
    key: bytes,
    *,
    now_boottime_ns: int | None = None,
) -> dict[str, Any] | None:
    """Verify HMAC-SHA256, envelope bounds, JSON finiteness, and schema fail-closed."""
    if not isinstance(blob, (bytes, bytearray)) or not isinstance(key, (bytes, bytearray)) or len(key) < 16:
        return None
    raw = bytes(blob)
    if len(raw) < _CHECKPOINT_HEADER_SIZE + _CHECKPOINT_HMAC_SIZE or len(raw) > CHECKPOINT_MAX_BYTES:
        return None
    magic, ver, _boot_off, saved_bt, plen = struct.unpack(_CHECKPOINT_HEADER_FMT, raw[:_CHECKPOINT_HEADER_SIZE])
    if magic != CHECKPOINT_MAGIC or ver != CHECKPOINT_VERSION:
        return None
    if len(raw) != _CHECKPOINT_HEADER_SIZE + plen + _CHECKPOINT_HMAC_SIZE:
        return None
    body = raw[: _CHECKPOINT_HEADER_SIZE + plen]
    tag = raw[_CHECKPOINT_HEADER_SIZE + plen:]
    expected = hmac.new(bytes(key), body, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        return None
    if now_boottime_ns is not None and saved_bt > max(1, int(now_boottime_ns)) + 60_000_000_000:
        return None
    try:
        data = json.loads(
            raw[_CHECKPOINT_HEADER_SIZE : _CHECKPOINT_HEADER_SIZE + plen].decode("utf-8"),
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    entities_raw = data.get("entities", [])
    if not isinstance(entities_raw, list) or len(entities_raw) > 4096:
        return None
    for row in entities_raw:
        if not _validate_checkpoint_entity_row(row):
            return None
    if not _validate_checkpoint_inodes(data.get("inodes", [])):
        return None
    clusters_raw = data.get("clusters", [])
    if not isinstance(clusters_raw, list) or len(clusters_raw) > MAX_CLUSTER_HOT + MAX_CLUSTER_COLD:
        return None
    for row in clusters_raw:
        if not isinstance(row, list) or len(row) != 4:
            return None
        sk, age_ns, latched, recs = row
        if (
            not isinstance(sk, int) or isinstance(sk, bool) or sk <= 0
            or not isinstance(age_ns, int) or isinstance(age_ns, bool) or age_ns < 0
            or not isinstance(latched, bool)
            or not isinstance(recs, list) or len(recs) > MAX_CLUSTER_RECORDS
        ):
            return None
        for rr in recs:
            if not isinstance(rr, list) or len(rr) != 6:
                return None
            ck, pid, pl, tac, le_v, r_age = rr
            if (
                not isinstance(ck, int) or isinstance(ck, bool) or ck < 0
                or not isinstance(pid, int) or isinstance(pid, bool) or pid <= 1
                or not isinstance(r_age, int) or isinstance(r_age, bool) or r_age < 0
                or pl not in ORTHOGONAL_PLANES or tac not in VALID_TACTICS
                or not isinstance(le_v, (int, float)) or isinstance(le_v, bool) or not math.isfinite(le_v)
                or le_v < 0.0 or le_v > MAX_CLUSTER_CONTRIB_PER_PID
            ):
                return None
    calibrator_raw = data.get("calibrator", [])
    if not isinstance(calibrator_raw, list) or len(calibrator_raw) > CALIBRATOR_MAX_SLOTS:
        return None
    for row in calibrator_raw:
        if not isinstance(row, list) or len(row) != 2:
            return None
        slot, mult = row
        if (
            not isinstance(slot, int) or isinstance(slot, bool) or not (0 <= slot < CALIBRATOR_MAX_SLOTS)
            or not isinstance(mult, (int, float)) or isinstance(mult, bool) or not math.isfinite(mult)
            or mult < CALIBRATOR_MIN or mult > CALIBRATOR_MAX
        ):
            return None
    return data


def atomic_write_checkpoint(path: Path, blob: bytes) -> bool:
    """Write checkpoint atomically (`mkstemp` + `fchmod 0o600` + `fsync` + `os.replace`)."""
    target = Path(path)
    tmp_name: str | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".hmesh-", suffix=".tmp")
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(blob)
            written = 0
            while written < len(blob):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_name, target)
        tmp_name = None
        return True
    except OSError:
        if tmp_name is not None:
            with suppress(OSError):
                os.unlink(tmp_name)
        return False


def safe_read_checkpoint(path: Path) -> bytes | None:
    """Read checkpoint safely (`O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, regular, nlink=1, uid=self, <= 32 KiB)."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink != 1
            or st.st_uid != os.getuid()
            or st.st_size <= 0
            or st.st_size > CHECKPOINT_MAX_BYTES
        ):
            return None
        chunks: list[bytes] = []
        total = 0
        while total <= CHECKPOINT_MAX_BYTES:
            part = os.read(fd, CHECKPOINT_MAX_BYTES + 1 - total)
            if not part:
                break
            chunks.append(part)
            total += len(part)
        return None if total > CHECKPOINT_MAX_BYTES else b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def load_monitor_checkpoint(mesh: Any, path: Path, key: bytes) -> bool:
    """Safely load HMAC-authenticated HearthMesh checkpoint on monitor startup."""
    if mesh is None or not hasattr(mesh, "load_checkpoint_file"):
        return False
    try:
        return bool(mesh.load_checkpoint_file(path, key))
    except (OSError, ValueError, TypeError):
        return False


def maybe_save_checkpoint(
    mesh: Any,
    path: Path,
    key: bytes,
    *,
    last_saved_s: float = 0.0,
    force: bool = False,
    now_s: float | None = None,
) -> tuple[bool, float]:
    """Persist HMAC-authenticated HearthMesh checkpoint on clean shutdown or interval."""
    ts = time.clock_gettime(time.CLOCK_BOOTTIME) if now_s is None else float(now_s)
    if not force and last_saved_s > 0.0 and ts - last_saved_s < _CHECKPOINT_SAVE_INTERVAL_S:
        return False, last_saved_s
    if mesh is None or not hasattr(mesh, "save_checkpoint_file"):
        return False, last_saved_s
    try:
        ok = bool(mesh.save_checkpoint_file(path, key))
        return ok, (ts if ok else last_saved_s)
    except (OSError, ValueError, TypeError):
        return False, last_saved_s


__all__ = [
    "MeshPushWake",
    "DeepProbeBudget",
    "DeepProbeWorker",
    "keyed_token_u64",
    "read_proc_start_ticks",
    "observation_from_alert",
    "sync_learning_state",
    "send_wall_cue_ipc",
    "send_mesh_obs_ipc",
    "emit_hearthshell_intent",
    "configure_monitor_mesh",
    "strip_volatile_status",
    "dispatch_mesh_immune_response",
    "dispatch_trap_immune_response",
    "dispatch_monitor_signal",
    "handle_deep_probe_result",
    "status_snapshot",
    "load_monitor_checkpoint",
    "load_or_create_checkpoint_key",
    "maybe_save_checkpoint",
    "get_monitor_immune_lock",
    "immune_set",
    "immune_close",
    "immune_set_prefs",
    "recent_attributed_proc",
]
