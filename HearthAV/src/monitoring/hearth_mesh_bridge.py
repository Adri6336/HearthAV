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
from contextlib import suppress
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
from typing import Any

from hearth_mesh_rules import (
    CALIBRATOR_MAX, CALIBRATOR_MAX_SLOTS, CALIBRATOR_MIN, CAUSE_RING_SLOTS,
    CHECKPOINT_MAGIC, CHECKPOINT_MAX_BYTES, CHECKPOINT_VERSION,
    CUE_DECEPTION_ARM_LURE, CUE_DEEP_PROBE, CUE_FREEZE_LEARNERS,
    CUE_IMMUNE_PRE_SHADOW, CUE_MEM_INSPECT, CUE_PROBE_SCAN,
    CUE_WALL_EGRESS_HOLD, CUE_WALL_EGRESS_SCRUTINY, CUE_WALL_WATCH_IOC,
    MAX_CLUSTER_COLD, MAX_CLUSTER_CONTRIB_PER_PID, MAX_CLUSTER_HOT, MAX_CLUSTER_RECORDS, MAX_PLANE_E,
    ORTHOGONAL_PLANES, PLANE_DECEPTION, PLANE_IMMUNE, PLANE_INTEGRITY,
    PLANE_INTENT, PLANE_KERNEL, PLANE_MEMORY, PLANE_STATIC,
    TAC_CREDENTIAL, TAC_DEFENSE_EVASION, TAC_EXECUTION, TAC_IMPACT,
    TAC_INITIAL_ACCESS, TAC_PERSISTENCE, TAC_PRIV_ESC, VALID_TACTICS,
    CueCommand, MeshObservation, MeshVerdict, detect_mesh_power_profile,
    execute_deep_probe_cue, mesh_boottime_ns, read_power_telemetry,
    read_verified_proc_exe, sanitize_alert_role, sanitize_e_value,
    sanitize_unit, sanitize_unit_opt, wall_alert_evidence,
)

_TRAILING_PID_RE = re.compile(r"\(PID\s+(\d{1,7})\)\s*$")
_PROC_STAT_MAX_BYTES = 1024
_WALL_CUE_MAX_BYTES = 512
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
        self._queue: deque[tuple[int, Path, tuple[int, int]]] = deque(maxlen=self._max_queue)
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
        key = (int(st.st_dev), int(st.st_ino))
        with self._cond:
            if key in self._inflight:
                return False
            if len(self._queue) >= self._max_queue:
                self.dropped += 1
                return False
            self._inflight.add(key)
            self._queue.append((target_pid, path, key))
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
                pid, path, key = self._queue.popleft()
            try:
                tel = self._power_fn() if callable(self._power_fn) else read_power_telemetry()
                on_ac = bool(getattr(tel, "on_ac", True))
                cpu_t = float(getattr(tel, "cpu_temp_c", 45.0))
                if not self._budget.allow(on_ac=on_ac, cpu_temp_c=cpu_t):
                    continue
                fn = self._resolve_probe_fn()
                if fn is None:
                    continue
                verdict = fn(path, power="ac" if on_ac else "battery") if self._probe_fn is None else fn(path)
                self.completed += 1
                if callable(self._on_result) and isinstance(verdict, dict):
                    self._on_result(pid, path, key, verdict)
            except (OSError, ValueError, RuntimeError, TypeError):
                continue
            finally:
                with self._cond:
                    self._inflight.discard(key)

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
    art_tok = keyed_token_u64("inode", f"{dev_i}:{ino_i}")
    return MeshObservation(
        ts_ns=now,
        plane=PLANE_STATIC,
        tactic=TAC_DEFENSE_EVASION if (chameleon or tampered) else TAC_EXECUTION,
        e_value=e_deep,
        pid=max(0, int(target_pid)),
        start_ns=read_proc_start_ticks(target_pid) if target_pid > 1 else 0,
        artifact_ino=art_tok,
        cause_key=keyed_token_u64("deep", f"{dev_i}:{ino_i}"),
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
    """Return verified `(pid, starttime_ticks)` from DeceptionManager within its TTL."""
    if deception_mgr is None:
        return None
    fn = getattr(deception_mgr, "recent_attributed_proc", None)
    if callable(fn):
        return fn(now)
    return None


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
    dev_ino: tuple[int, int],
    verdict: dict[str, Any],
    *,
    sock_path: Path | None = None,
    verify_owner: bool = True,
) -> MeshVerdict | None:
    """Post a completed `DeepProbe` result back into `monitor.mesh` and `hearthd` IPC."""
    del target
    obs = _observation_from_deep_probe(target_pid, dev_ino, verdict)
    mesh = getattr(monitor, "mesh", None)
    res: MeshVerdict | None = None
    if mesh is not None and hasattr(mesh, "ingest"):
        res = mesh.ingest(obs)
        if res is not None and res.response_level >= 3:
            dispatch_mesh_immune_response(monitor, res, obs)
    send_mesh_obs_ipc(obs, sock_path=sock_path, verify_owner=verify_owner)
    return res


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
) -> MeshObservation | None:
    """Translate a HearthAV alert into a sanitized MeshObservation (zero-echo on `cue.*`)."""
    if (
        not isinstance(rule_id, str)
        or not rule_id
        or rule_id.startswith("mesh.")
        or rule_id.startswith("cue.")
    ):
        return None
    if isinstance(pid, bool) or not isinstance(pid, int):
        pid = 0
    if pid <= 0 and isinstance(reason, str):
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
        is_trap = rule_id in (
            "deception.major",
            "deception.cred_read",
            "deception.credential_read",
            "deception.canary",
            "deception.canary_mutation",
            "deception.active_trap",
        )
        return MeshObservation(
            ts_ns=now,
            plane=PLANE_DECEPTION,
            tactic=TAC_CREDENTIAL if "cred" in rule_id else TAC_IMPACT,
            e_value=8.5 if is_trap else 4.2,
            pid=pid,
            start_ns=start_ns,
            lineage_id=lineage_id,
            benign_role=role,
            hard_invariant=(rule_id in ("deception.major", "deception.canary_mutation")),
            verified_trap=is_trap,
            cause_key=keyed_token_u64("decep", f"{rule_id}:{pid}:{bucket_s}"),
        )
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
    if rule_id.startswith(("sensor.", "protect.", "fusion.")):
        tac = TAC_CREDENTIAL if "cred" in rule_id else (
            TAC_PERSISTENCE if "persist" in rule_id else (
                TAC_IMPACT if "document" in rule_id else TAC_DEFENSE_EVASION
            )
        )
        return MeshObservation(
            ts_ns=now,
            plane=PLANE_KERNEL,
            tactic=tac,
            e_value=5.0 if rule_id in ("fusion.major", "sensor.credential_egress") else 3.6,
            pid=pid,
            start_ns=start_ns,
            lineage_id=lineage_id,
            benign_role=role,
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
    return None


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
        frame = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("ascii")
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
                raw_cred = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                _, peer_uid_val, _ = struct.unpack("3i", raw_cred)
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


def send_mesh_obs_ipc(
    obs: MeshObservation,
    *,
    uid: int | None = None,
    sock_path: Path | None = None,
    verify_owner: bool = True,
) -> bool:
    """Send a zero-PII <= 512 B `mesh.obs` frame over authenticated `/run/hearthd/uid-<uid>/wall-cues`."""
    payload = {
        "kind": "mesh.obs",
        "plane": str(obs.plane)[:16],
        "tactic": str(obs.tactic)[:20],
        "e": round(sanitize_e_value(obs.e_value), 4),
        "pid": max(0, int(obs.pid or 0)),
        "start_ns": max(0, int(obs.start_ns or 0)),
        "lineage": max(0, int(obs.lineage_id or 0)),
        "ino": max(0, int(obs.artifact_ino or 0)),
        "peer_hash": max(0, int(obs.peer_hash or 0)),
        "cause_key": max(0, int(obs.cause_key or 0)),
        "edge": str(obs.edge_kind or "")[:20],
        "u": round(sanitize_unit_opt(obs.epistemic_u), 4),
        "du": round(sanitize_unit_opt(obs.delta_u_exp), 4),
        "diss": round(sanitize_unit(obs.dissonance, 0.0), 4),
        "taint": max(0, int(obs.taint_flags or 0)),
        "hard": bool(obs.hard_invariant),
        "ooe": bool(obs.out_of_envelope),
    }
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
    if not raw_targets:
        obs = MeshObservation(
            ts_ns=now,
            plane=PLANE_INTENT,
            tactic=TAC_INITIAL_ACCESS,
            e_value=e_val,
            edge_kind="clipboard",
            cause_key=keyed_token_u64("hs_intent", f"tier:{tier_num}:{now // 1_000_000_000}"),
        )
        return send_mesh_obs_ipc(obs, uid=uid, sock_path=sock_path, verify_owner=verify_owner)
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


def dispatch_mesh_immune_response(
    monitor: Any,
    verdict: MeshVerdict | None,
    obs: MeshObservation | None,
) -> bool:
    """Trigger immediate HearthImmune M2/M4 on corroborated non-E_sys R3/R4 mesh verdicts."""
    if verdict is None or obs is None or verdict.response_level < 3:
        return False
    if verdict.rule_id == "mesh.esys_advisory_only":
        return False
    immune = getattr(monitor, "immune", None)
    mesh = getattr(monitor, "mesh", None)
    if immune is None or mesh is None or getattr(mesh, "mode", "shadow") not in ("adaptive", "strict"):
        return False
    pid = int(getattr(obs, "pid", 0) or 0)
    if pid <= 1 or pid == os.getpid():
        return False
    try:
        self_id = importlib.import_module("self_identity")
        if self_id.is_hearthav_process(pid):
            return False
    except (ImportError, OSError):
        pass
    try:
        hearth_immune = importlib.import_module("hearth_immune")
        hi_bindings = importlib.import_module("hi_bindings")
        lineage_id = f"mesh-pid-{pid}"
        score = 0.96 if verdict.response_level >= 4 else 0.88
        sig = hi_bindings.ThreatSignal(
            incident_id=f"mesh-{int(time.time())}-{pid}",
            lineage_id=lineage_id,
            pids=(pid,),
            score=score,
            corroborated=True,
            tainted_paths=(),
            detector_sources=(verdict.rule_id,),
            canary_tripped=bool(obs.plane == PLANE_DECEPTION and obs.verified_trap),
        )
        with get_monitor_immune_lock(monitor):
            immune = getattr(monitor, "immune", None)
            if immune is None:
                return False
            if hasattr(monitor, "_refresh_immune_esys"):
                monitor._refresh_immune_esys()
            rep = immune.handle_signal(sig)
            if hasattr(monitor, "_emit_immune_receipt"):
                monitor._emit_immune_receipt(rep, "HearthMesh", pid, hearth_immune)
        return True
    except (ImportError, OSError, ValueError, RuntimeError, TypeError):
        return False


def dispatch_monitor_signal(
    monitor: Any,
    level: str,
    subject: Any,
    reason: str,
    rule_id: str | None,
    *,
    context: Any = None,
) -> MeshVerdict | None:
    """Bridge live monitor.py alerts into HearthMeshEngine (zero-echo on incoming `cue.*`)."""
    mesh = getattr(monitor, "mesh", None)
    if not rule_id and isinstance(context, dict):
        raw_rule = context.get("rule_id")
        if isinstance(raw_rule, str) and raw_rule:
            rule_id = raw_rule
    if mesh is None or not rule_id or level not in ("review", "match", "error"):
        return None
    trusted_pid = 0
    exe_str = ""
    if isinstance(context, dict):
        raw_pid = context.get("pid")
        if isinstance(raw_pid, int) and not isinstance(raw_pid, bool) and raw_pid > 0:
            trusted_pid = raw_pid
        raw_exe = context.get("exe")
        if isinstance(raw_exe, str) and raw_exe.startswith("/"):
            exe_str = raw_exe
    if trusted_pid <= 0 and rule_id.startswith("deception."):
        decep = getattr(monitor, "deception", None)
        if hasattr(decep, "recent_attributed_proc"):
            attr = recent_attributed_proc(decep)
            attr_pid = attr[0] if isinstance(attr, tuple) else None
        else:
            attr_pid = getattr(decep, "last_attributed_pid", None)
        if isinstance(attr_pid, int) and not isinstance(attr_pid, bool) and attr_pid > 1:
            trusted_pid = attr_pid

    # Anti-echo fix: route incoming `cue.*` directives straight to desktop execution
    # WITHOUT fabricating synthetic PLANE_MEMORY/PLANE_STATIC physical observations!
    if rule_id in _DESKTOP_CUES:
        if trusted_pid <= 0 and isinstance(reason, str):
            m = _TRAILING_PID_RE.search(reason)
            if m and int(m.group(1)) > 1:
                trusted_pid = int(m.group(1))
        _execute_desktop_cue(monitor, rule_id, trusted_pid)
        return None

    if not exe_str and rule_id.startswith(("process.", "mem.")):
        if isinstance(subject, str) and subject.startswith("/"):
            exe_str = subject
    obs = observation_from_alert(rule_id, str(reason or ""), pid=trusted_pid, exe=exe_str)
    if obs is None:
        return None
    verdict = mesh.ingest(obs)
    should_freeze = obs.telemetry_loss or (obs.hard_invariant and obs.plane == PLANE_INTEGRITY) or any(
        c.cue_kind == CUE_FREEZE_LEARNERS for c in verdict.cues
    )
    if should_freeze and hasattr(monitor, "lost_evidence"):
        monitor.lost_evidence()
    if verdict.response_level >= 3:
        dispatch_mesh_immune_response(monitor, verdict, obs)
    for cue in verdict.cues:
        if cue.cue_kind in _DESKTOP_CUES:
            _execute_desktop_cue(monitor, cue.cue_kind, cue.target_pid)
        elif cue.cue_kind in _WALL_CUES:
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
    if now_boottime_ns is not None and saved_bt > max(1, int(now_boottime_ns)) + 60_000_000_000:
        return None
    if len(raw) != _CHECKPOINT_HEADER_SIZE + plen + _CHECKPOINT_HMAC_SIZE:
        return None
    body = raw[: _CHECKPOINT_HEADER_SIZE + plen]
    tag = raw[_CHECKPOINT_HEADER_SIZE + plen:]
    expected = hmac.new(bytes(key), body, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        return None
    try:
        data = json.loads(
            raw[_CHECKPOINT_HEADER_SIZE : _CHECKPOINT_HEADER_SIZE + plen].decode("utf-8"),
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    for row in data.get("entities", ()):
        if not isinstance(row, list) or len(row) not in (6, 7):
            return None
        if len(row) == 6:
            ek, age_ns, hc, hi, dr, slots_raw = row
            esys_p = False
        else:
            ek, age_ns, hc, hi, dr, slots_raw, esys_p = row
        if (
            not isinstance(ek, int) or isinstance(ek, bool) or ek <= 0
            or not isinstance(age_ns, int) or isinstance(age_ns, bool) or age_ns < 0
            or not isinstance(hc, bool) or not isinstance(hi, bool) or not isinstance(dr, bool)
            or not isinstance(esys_p, bool)
        ):
            return None
        if not isinstance(slots_raw, list) or len(slots_raw) > CAUSE_RING_SLOTS:
            return None
        for sr in slots_raw:
            if not isinstance(sr, list) or len(sr) != 5:
                return None
            ck, pe_v, s_age, pl, tac = sr
            if (
                not isinstance(ck, int) or isinstance(ck, bool) or ck <= 0
                or not isinstance(pe_v, (int, float)) or isinstance(pe_v, bool) or not math.isfinite(pe_v)
                or pe_v < 1.0 or pe_v > MAX_PLANE_E
                or not isinstance(s_age, int) or isinstance(s_age, bool) or s_age < 0
                or pl not in ORTHOGONAL_PLANES or tac not in VALID_TACTICS
            ):
                return None
    for row in data.get("inodes", ()):
        if not isinstance(row, list) or len(row) != 7:
            return None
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
    for row in data.get("calibrator", ()):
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
        return True
    except OSError:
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
