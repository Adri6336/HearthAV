# SPDX-License-Identifier: GPL-2.0-only
"""HearthMesh v1 — Battery-Optimized Cross-Subsystem Cohesion Engine (Layer 2).

Unites HearthAV's 8 defense planes (`HearthShell`, `HearthProbe`/`HearthGate`,
`eBPF`/`hearth-fusion`, `HearthMem`, `HearthWall v2`, `Deception`, `HearthImmune`,
and `HearthBoot`/`CrossView`) with 100% algorithmic parity with the zero-unsafe
Rust core (`hearth-fusion::mesh`):
  1. 4-key Causal Tactical Evidence Graph (`CTEG`) with priority-protected NODLINK
     2-tier entity caching, strictly bounded priority-ordered latched PID index
     (`<= 256` global, `<= 16` per lineage), and 2-tier hot/cold cause-preserving
     handoff bridges with `50 ms` multi-CPU clock-skew tolerance.
  2. Unified exact-`f64` cause-sourced `OP-eFuse` (`16` CauseSlots, `<= 6` per plane,
     fail-closed admission, pure non-mutating analytical decay, live plane checks,
     unconditional `!independent_physical` anti-echo gate, and issued-nonce ring).
  3. Value-of-Information (`VoI`) dormant-until-cued attentional cascade with
     strictly monotonic `25 ms` Race-to-Idle burst coalescing, unified shared
     wakeup pool (`<= 21 wakes/min` combined normal + emergency on Battery) with
     protected emergency floor, and host-global `FreezeLearners`.
  4. Conformal-Risk-Controlled graduated response (`R0`-`R5`) with strict `Shadow`
     isolation, `E_sys` non-lockout, 3-plane compromise discount break, and
     operator-gated `hard_integrity` freeze protection.
"""

from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import struct
import threading
import time
from typing import Any

from hearth_mesh_rules import (
    AC_BUCKET_CAP,
    AC_REFILL_PER_SEC,
    BATTERY_BUCKET_CAP,
    BATTERY_REFILL_PER_SEC,
    BRIDGE_SKEW_TOLERANCE_NS,
    CAUSE_RING_SLOTS,
    COALESCE_WINDOW_NS,
    CUE_DECEPTION_ARM_LURE, CUE_DEEP_PROBE,
    CUE_ENERGY_COST, CUE_TOKEN_COST,
    CUE_FREEZE_LEARNERS,
    CUE_IMMUNE_PRE_SHADOW,
    CUE_MEM_INSPECT,
    CUE_PROBE_SCAN,
    CUE_WALL_EGRESS_HOLD,
    CUE_WALL_EGRESS_SCRUTINY,
    CUE_WALL_WATCH_IOC,
    EMERGENCY_BUCKET_CAP_AC,
    EMERGENCY_BUCKET_CAP_BATTERY,
    EMERGENCY_REFILL_AC,
    EMERGENCY_REFILL_BATTERY,
    EMERGENCY_RESERVE_FLOOR_AC,
    EMERGENCY_RESERVE_FLOOR_BATTERY,
    ENTITY_CUE_COOLDOWN_NS,
    ESYS_PROTECTED_ROLES,
    GLOBAL_FREEZE_COOLDOWN_NS,
    HOP_ATTENUATION,
    ISSUED_NONCE_RING_SIZE,
    JIT_BENIGN_ROLES,
    MAX_PLANE_E,
    MAX_SLOTS_PER_PLANE,
    ORTHOGONAL_PLANES,
    PER_PLANE_LOG_CAP,
    PLANE_DECEPTION,
    PLANE_IMMUNE,
    PLANE_INTEGRITY,
    PLANE_INTENT,
    PLANE_KERNEL,
    PLANE_MEMORY,
    PLANE_NETWORK,
    PLANE_STATIC,
    ROLE_DISCOUNT,
    TAC_CREDENTIAL,
    TAC_DEFENSE_EVASION,
    TAC_EXECUTION,
    TAC_EXFIL_C2,
    TAC_IMPACT,
    TAC_INITIAL_ACCESS,
    TAC_LATERAL,
    TAC_PERSISTENCE,
    TAC_PRIV_ESC,
    TAC_RECON,
    TAU_FAST_SECS,
    TAU_SLOW_SECS,
    TELEMETRY_LOSS_RECOVERY_NS,
    UNVERIFIED_PID_TTL_NS,
    VALID_EDGE_KINDS,
    VALID_MESH_MODES,
    VALID_POWER_PROFILES,
    VALID_TACTICS,
    CueCommand,
    MeshObservation,
    MeshVerdict,
    can_grant_esys,
    classify_verified_benign_role,
    detect_mesh_power_profile,
    find_pid_entities,
    has_strong_prior_tactic,
    mode_thresholds,
    read_verified_proc_exe,
    redact_mesh_summary,
    repoint_pid_indices,
    restore_discounted_entity_evidence,
    sanitize_alert_role,
    sanitize_e_value,
    sanitize_raw_benign_role,
    sanitize_u64,
    scoped_heal_writable,
    compute_deep_probe_voi, execute_deep_probe_cue, should_emit_deep_probe,
    should_revoke_benign_discount,
    wall_alert_evidence,
)

MAX_COLD_ENTITIES = 176
MAX_LATCH_ENTITIES = 256
MAX_PID_INDEX_COLD = 512
MAX_PID_INDEX_LATCH = 256
MAX_PIDS_PER_LATCHED_LINEAGE = 16
MAX_ESYS_EXEC_PROVENANCE = 64
MAX_NON_ESYS_EXEC_PROVENANCE = 192
MAX_EXEC_PROVENANCE = MAX_ESYS_EXEC_PROVENANCE + MAX_NON_ESYS_EXEC_PROVENANCE
INODE_BRIDGE_TTL_NS = 86_400_000_000_000
CLIPBOARD_BRIDGE_TTL_NS = 120_000_000_000
PEER_BRIDGE_TTL_NS = 300_000_000_000
_TRAILING_PID_RE = re.compile(r"\(PID\s+(\d{1,7})\)\s*$")
_PROC_STAT_MAX_BYTES = 1024
_ORDERED_PLANES: tuple[str, ...] = (
    PLANE_STATIC,
    PLANE_KERNEL,
    PLANE_MEMORY,
    PLANE_NETWORK,
    PLANE_DECEPTION,
    PLANE_INTENT,
    PLANE_IMMUNE,
    PLANE_INTEGRITY,
)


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


def parse_proc_start(started: Any) -> int:
    """Parse kernel starttime ticks/ns from bytes, str, or int into a non-negative u64."""
    if isinstance(started, int) and not isinstance(started, bool):
        return max(0, started)
    if isinstance(started, (bytes, bytearray)):
        started = started.decode("ascii", errors="ignore")
    if isinstance(started, str):
        digits = "".join(ch for ch in started if ch.isdigit())
        return int(digits) if digits else 0
    return 0


def _read_proc_start_ticks(pid: int) -> int:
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


def _read_proc_exe(pid: int) -> str:
    """Read /proc/<pid>/exe verified as a root-owned non-writable regular file."""
    return read_verified_proc_exe(pid)


@dataclass
class _CauseSlot:
    cause_key: int
    peak_e: float
    last_ts_ns: int
    seq: int
    plane: str
    tactics: set[str] = field(default_factory=set)

    def effective_e(self, now_ns: int) -> float:
        """Pure non-mutating exact-f64 dual-scale projection (100% Rust CauseSlot parity)."""
        if self.cause_key <= 0 or self.peak_e <= 1.0:
            return 1.0
        if self.last_ts_ns <= 0 or now_ns <= self.last_ts_ns:
            return max(self.peak_e, 1.0)
        dt_s = (now_ns - self.last_ts_ns) * 1e-9
        af = math.exp(-dt_s / TAU_FAST_SECS)
        asl = math.exp(-dt_s / TAU_SLOW_SECS)
        f = 1.0 + (self.peak_e - 1.0) * af
        s = 1.0 + (self.peak_e - 1.0) * asl
        val = max(f, s, 1.0)
        return 1.0 if val <= 1.05 else val


@dataclass
class _PlaneEvidence:
    """Exact-f64 unkeyed (cause_key == 0) plane accumulator."""

    fast_e: float = 1.0
    slow_e: float = 1.0
    last_ts_ns: int = 0
    tactics: set[str] = field(default_factory=set)

    def decay_to(self, now_ns: int) -> None:
        if self.last_ts_ns <= 0 or now_ns <= self.last_ts_ns:
            return
        dt_s = (now_ns - self.last_ts_ns) * 1e-9
        if dt_s > 0.0:
            af = math.exp(-dt_s / TAU_FAST_SECS)
            asl = math.exp(-dt_s / TAU_SLOW_SECS)
            self.fast_e = 1.0 + (self.fast_e - 1.0) * af
            self.slow_e = 1.0 + (self.slow_e - 1.0) * asl
            self.last_ts_ns = now_ns
            if self.fast_e <= 1.05 and self.slow_e <= 1.05:
                self.fast_e = 1.0
                self.slow_e = 1.0
                self.last_ts_ns = 0
                self.tactics.clear()

    def effective_e(self, now_ns: int) -> float:
        """Pure non-mutating analytical projection (100% parity with Rust PlaneEvidence)."""
        if self.last_ts_ns <= 0:
            return 1.0
        if now_ns <= self.last_ts_ns:
            v = max(self.fast_e, self.slow_e, 1.0)
            return 1.0 if v <= 1.05 else v
        dt_s = (now_ns - self.last_ts_ns) * 1e-9
        af = math.exp(-dt_s / TAU_FAST_SECS)
        asl = math.exp(-dt_s / TAU_SLOW_SECS)
        f = 1.0 + (self.fast_e - 1.0) * af
        s = 1.0 + (self.slow_e - 1.0) * asl
        val = max(f, s, 1.0)
        return 1.0 if val <= 1.05 else val


@dataclass
class _EntityState:
    entity_key: int
    last_seen_ns: int = 0
    last_pid: int = 0
    last_start_ns: int = 0
    latched: bool = False
    planes: dict[str, _PlaneEvidence] = field(default_factory=dict)
    cause_slots: list[_CauseSlot] = field(default_factory=list)
    cause_seq: int = 0
    last_cue_ts: dict[str, int] = field(default_factory=dict)
    peak_log_e_q: int = 0
    active_planes_cached: int = 0
    benign_role: str = ""
    hard_integrity: bool = False
    hard_canary: bool = False
    esys_protected: bool = False
    is_synthetic: bool = False
    discount_revoked: bool = False

    def latch_priority(self) -> tuple[int, int, int]:
        if self.hard_integrity or self.hard_canary:
            tier = 3
        elif self.active_planes_cached >= 2:
            tier = 2
        else:
            tier = 1
        return (tier, self.peak_log_e_q, self.last_seen_ns)

    def plane_effective_e(self, plane: str, now_ns: int) -> tuple[float, set[str]]:
        best_e = 1.0
        tactics: set[str] = set()
        pe = self.planes.get(plane)
        if pe is not None:
            ev = pe.effective_e(now_ns)
            if ev > 1.05:
                best_e = max(best_e, ev)
                if ev > 1.15:
                    tactics.update(pe.tactics)
        for slot in self.cause_slots:
            if slot.cause_key > 0 and slot.plane == plane:
                ev = slot.effective_e(now_ns)
                if ev > 1.05:
                    best_e = max(best_e, ev)
                    if ev > 1.15:
                        tactics.update(slot.tactics)
        return best_e, tactics

    def plane_dominant_cause(self, plane: str, now_ns: int) -> int:
        best_ck = 0
        best_e = 1.05
        for slot in self.cause_slots:
            if slot.cause_key > 0 and slot.plane == plane:
                ev = slot.effective_e(now_ns)
                if ev > best_e:
                    best_e = ev
                    best_ck = slot.cause_key
        return best_ck


@dataclass(frozen=True, slots=True)
class _BridgeEntry:
    src_entity: int
    ts_ns: int
    cause_key: int
    e_val: float
    plane: str
    tactic: str


class _PriorityBridgeTable:
    """Two-tier flood-protected causal bridge matching Rust PriorityBridgeTable 1:1."""

    def __init__(self, cold_cap: int, hot_cap: int, hot_thresh: float, ttl_ns: int) -> None:
        self._cold_cap = cold_cap
        self._hot_cap = hot_cap
        self._hot_thresh = hot_thresh
        self._ttl_ns = ttl_ns
        self._cold: OrderedDict[int, _BridgeEntry] = OrderedDict()
        self._hot: dict[int, _BridgeEntry] = {}

    def clear(self) -> None:
        self._cold.clear()
        self._hot.clear()

    def get(self, key: int) -> _BridgeEntry | None:
        ent = self._hot.get(key)
        if ent is not None:
            return ent
        return self._cold.get(key)

    def insert(self, key: int, entry: _BridgeEntry, now_ns: int) -> None:
        if entry.e_val >= self._hot_thresh:
            self._cold.pop(key, None)
            if key in self._hot:
                self._hot[key] = entry
                return
            if len(self._hot) >= self._hot_cap:
                victim_k: int | None = None
                victim_expired = False
                victim_e = float("inf")
                victim_ts = (1 << 64) - 1
                for k, v in self._hot.items():
                    expired = max(0, now_ns - v.ts_ns) > self._ttl_ns
                    better = (
                        (expired and not victim_expired)
                        or (
                            expired == victim_expired
                            and (
                                v.e_val < victim_e
                                or (
                                    abs(v.e_val - victim_e) <= 1e-12
                                    and (
                                        v.ts_ns < victim_ts
                                        or (v.ts_ns == victim_ts and (victim_k is None or k < victim_k))
                                    )
                                )
                            )
                        )
                    )
                    if better:
                        victim_k = k
                        victim_expired = expired
                        victim_e = v.e_val
                        victim_ts = v.ts_ns
                if victim_k is not None:
                    if victim_expired or entry.e_val >= victim_e:
                        del self._hot[victim_k]
                        self._hot[key] = entry
                    else:
                        self._cold[key] = entry
                        self._cold.move_to_end(key)
                        while len(self._cold) > self._cold_cap:
                            self._cold.popitem(last=False)
            else:
                self._hot[key] = entry
        elif key not in self._hot:
            self._cold[key] = entry
            self._cold.move_to_end(key)
            while len(self._cold) > self._cold_cap:
                self._cold.popitem(last=False)


class HearthMeshEngine:
    """Thread-safe, fixed-RAM HearthMesh v1 cross-subsystem cohesion engine."""

    def __init__(self, *, mode: str = "shadow", power: str | None = None) -> None:
        self._lock = threading.RLock()
        self._mode = mode if mode in VALID_MESH_MODES else "shadow"
        resolved_power = power if power in VALID_POWER_PROFILES else detect_mesh_power_profile()
        self._power = resolved_power
        self._cold: OrderedDict[int, _EntityState] = OrderedDict()
        self._latch: dict[int, _EntityState] = {}
        self._inode_bridge = _PriorityBridgeTable(384, 128, 3.5, INODE_BRIDGE_TTL_NS)
        self._peer_bridge = _PriorityBridgeTable(192, 64, 3.8, PEER_BRIDGE_TTL_NS)
        self._clipboard_bridge = _PriorityBridgeTable(48, 16, 3.5, CLIPBOARD_BRIDGE_TTL_NS)
        self._pid_index_cold: OrderedDict[tuple[int, int], tuple[int, bool]] = OrderedDict()
        self._pid_index_latch: dict[tuple[int, int], tuple[int, int]] = {}
        self._esys_exec_roles: OrderedDict[tuple[int, int], str] = OrderedDict()
        self._exec_roles: OrderedDict[tuple[int, int], str] = OrderedDict()
        self._pid_latch_seq: int = 0
        self._corroborated_pids: OrderedDict[tuple[int, int], int] = OrderedDict()
        self._last_global_ts: int = 0
        self._learning_frozen: bool = False
        self._hard_integrity_frozen: bool = False
        self._loss_started_ns: int = 0
        self._tokens: float = BATTERY_BUCKET_CAP if resolved_power == "battery" else AC_BUCKET_CAP
        self._emergency_tokens: float = (
            EMERGENCY_BUCKET_CAP_BATTERY if resolved_power == "battery" else EMERGENCY_BUCKET_CAP_AC
        )
        self._last_refill_ns: int = 0
        self._last_wake_burst_ns: int = 0
        self._last_global_freeze_ts: int = 0
        self._nonce_seq: int = 1
        self._issued_nonces: list[int] = [0] * ISSUED_NONCE_RING_SIZE
        self._issued_cursor: int = 0
        self._total_events: int = 0
        self._fastpath_skipped: int = 0
        self._cues_emitted: int = 0
        self._coalesced_wake_bursts: int = 0
        self._cues_clamped: int = 0

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def power(self) -> str:
        return self._power

    @property
    def learning_frozen(self) -> bool:
        return self._hard_integrity_frozen or self._learning_frozen

    def set_mode(self, mode: str) -> None:
        with self._lock:
            if mode not in VALID_MESH_MODES:
                return
            self._mode = mode
            if mode in ("off", "shadow"):
                self._clipboard_bridge.clear()
                self._corroborated_pids.clear()

    def set_power(self, power: str) -> None:
        with self._lock:
            if power not in VALID_POWER_PROFILES:
                return
            self._power = power
            cap = BATTERY_BUCKET_CAP if power == "battery" else AC_BUCKET_CAP
            ecap = EMERGENCY_BUCKET_CAP_BATTERY if power == "battery" else EMERGENCY_BUCKET_CAP_AC
            if self._tokens > cap:
                self._tokens = cap
            if self._emergency_tokens > ecap:
                self._emergency_tokens = ecap

    def resume_learning(self) -> None:
        """Resume learning after transient telemetry loss; never clears R5 hard_integrity."""
        with self._lock:
            if not self._hard_integrity_frozen:
                self._learning_frozen = False
                self._loss_started_ns = 0

    def force_resume_after_integrity_reset(self) -> None:
        """Explicit operator-authorized reset after offline recovery from an R5 compromise."""
        with self._lock:
            self._learning_frozen = False
            self._hard_integrity_frozen = False
            self._loss_started_ns = 0

    def register_exec_role(self, pid: int, start_ns: int, verified_path: str) -> None:
        """Cache verified executing-binary role for `(pid, start_ns)` and sync active entities (`RC-03`, `RC-28`, `RC-29`)."""
        if pid <= 0:
            return
        role = classify_verified_benign_role(verified_path)
        pk = (pid, start_ns)
        with self._lock:
            sk = self._synthetic_pid_key(pid, start_ns)
            ents = find_pid_entities(pid, start_ns, sk, self._pid_index_latch, self._pid_index_cold, self._latch, self._cold)
            is_esys_role = role in ESYS_PROTECTED_ROLES
            allow_esys = pid == 1 or (
                is_esys_role
                and pk not in self._corroborated_pids
                and pk not in self._exec_roles
                and all(can_grant_esys(e, pid) for e in ents)
            )
            if not role:
                self._esys_exec_roles.pop(pk, None)
                self._exec_roles.pop(pk, None)
            elif is_esys_role:
                self._exec_roles.pop(pk, None)
                if allow_esys:
                    self._esys_exec_roles[pk] = role
                    self._esys_exec_roles.move_to_end(pk)
                    while len(self._esys_exec_roles) > MAX_ESYS_EXEC_PROVENANCE:
                        self._esys_exec_roles.popitem(last=False)
                else:
                    self._esys_exec_roles.pop(pk, None)
            else:
                self._esys_exec_roles.pop(pk, None)
                self._exec_roles[pk] = role
                self._exec_roles.move_to_end(pk)
                while len(self._exec_roles) > MAX_NON_ESYS_EXEC_PROVENANCE:
                    self._exec_roles.popitem(last=False)

            new_esys = (pid == 1) or (is_esys_role and allow_esys)
            new_benign = "" if is_esys_role else role
            for ent in ents:
                if ent.last_pid == pid and ent.last_start_ns == start_ns:
                    ent.esys_protected = can_grant_esys(ent, pid) if new_esys else False
                    ent.benign_role = new_benign

    def unregister_exec_role(self, pid: int, start_ns: int) -> None:
        """Release verified executing-binary provenance on process exit (`RC-03`, `RC-29`, `RC-34`)."""
        if pid <= 0:
            return
        pk = (pid, start_ns)
        with self._lock:
            self._esys_exec_roles.pop(pk, None)
            self._exec_roles.pop(pk, None)
            if pid == 1:
                return
            sk = self._synthetic_pid_key(pid, start_ns)
            for ent in find_pid_entities(pid, start_ns, sk, self._pid_index_latch, self._pid_index_cold, self._latch, self._cold):
                if ent.last_pid == pid and ent.last_start_ns == start_ns:
                    ent.esys_protected = False
                    ent.benign_role = ""

    def _lookup_exec_role(self, pid: int, start_ns: int) -> str:
        """Look up cached verified executing-binary role, refreshing LRU recency on hit (`RC-28`, `RC-29`)."""
        if pid <= 0:
            return ""
        pk = (pid, start_ns)
        role = self._esys_exec_roles.get(pk)
        if role is not None:
            self._esys_exec_roles.move_to_end(pk)
            return role
        role = self._exec_roles.get(pk)
        if role is not None:
            self._exec_roles.move_to_end(pk)
            return role
        return ""

    def is_pid_corroborated(self, pid: int, start_ns: int = 0, now_ns: int | None = None) -> bool:
        """Return True if `(pid, start_ns)` recently achieved >= R3 multi-plane corroboration."""
        if pid <= 1 or self._mode not in ("adaptive", "strict"):
            return False
        now = now_ns if now_ns is not None else time.monotonic_ns()
        with self._lock:
            if start_ns > 0:
                key = (pid, start_ns)
                ts = self._corroborated_pids.get(key)
                if ts is None:
                    return False
                if 0 <= now - ts <= 120_000_000_000:
                    return True
                self._corroborated_pids.pop(key, None)
                return False
            for (k_pid, k_start), ts in list(self._corroborated_pids.items()):
                if k_pid != pid:
                    continue
                ttl = 120_000_000_000 if k_start > 0 else UNVERIFIED_PID_TTL_NS
                if 0 <= now - ts <= ttl:
                    return True
                self._corroborated_pids.pop((k_pid, k_start), None)
            return False

    def stats(self) -> dict[str, int | bool]:
        with self._lock:
            return {
                "total_events": self._total_events,
                "fastpath_skipped": self._fastpath_skipped,
                "cold_entities": len(self._cold),
                "latch_entities": len(self._latch),
                "cues_emitted": self._cues_emitted,
                "coalesced_wake_bursts": self._coalesced_wake_bursts,
                "cues_clamped": self._cues_clamped,
                "learning_frozen": self.learning_frozen,
            }

    def ingest_raw(self, raw: dict[str, Any]) -> MeshVerdict:
        """Fail-closed ingestion for untrusted dictionaries (drops raw secret/path fields)."""
        if not isinstance(raw, dict):
            return MeshVerdict(skipped_fastpath=True, learning_frozen=self.learning_frozen)
        plane = raw.get("plane")
        if not isinstance(plane, str) or plane not in ORTHOGONAL_PLANES:
            return MeshVerdict(skipped_fastpath=True, learning_frozen=self.learning_frozen)
        tactic = raw.get("tactic", TAC_EXECUTION)
        if not isinstance(tactic, str) or tactic not in VALID_TACTICS:
            tactic = TAC_EXECUTION
        edge = raw.get("edge_kind", "")
        if not isinstance(edge, str) or edge not in VALID_EDGE_KINDS:
            edge = ""
        pid = sanitize_u64(raw.get("pid", 0), maximum=(1 << 31) - 1)
        role = sanitize_raw_benign_role(raw.get("benign_role", ""), pid)
        obs = MeshObservation(
            ts_ns=sanitize_u64(raw.get("ts_ns", 0)),
            plane=plane,
            tactic=tactic,
            e_value=sanitize_e_value(raw.get("e_value", 1.0)),
            pid=pid,
            start_ns=sanitize_u64(raw.get("start_ns", 0)),
            lineage_id=sanitize_u64(raw.get("lineage_id", 0)),
            artifact_ino=sanitize_u64(raw.get("artifact_ino", 0)),
            peer_hash=sanitize_u64(raw.get("peer_hash", 0)),
            cause_key=sanitize_u64(raw.get("cause_key", 0)),
            edge_kind=edge,
            target_lineage=sanitize_u64(raw.get("target_lineage", 0)),
            benign_role=role,
            hard_invariant=bool(raw.get("hard_invariant", False)),
            verified_trap=bool(raw.get("verified_trap", False)),
            cue_nonce=sanitize_u64(raw.get("cue_nonce", 0)),
            independent_physical=bool(raw.get("independent_physical", True)),
            telemetry_loss=bool(raw.get("telemetry_loss", False)),
        )
        return self.ingest(obs)

    @staticmethod
    def _bridge_ts_valid(raw_ts: int, src_ts: int, ttl_ns: int) -> bool:
        return (raw_ts + BRIDGE_SKEW_TOLERANCE_NS >= src_ts) and (max(0, raw_ts - src_ts) <= ttl_ns)

    @staticmethod
    def _synthetic_pid_key(pid: int, start_ns: int) -> int:
        mask64 = 0xFFFF_FFFF_FFFF_FFFF
        h = (((pid & 0xFFFF_FFFF) * 0x9E37_79B9_7F4A_7C15) & mask64) ^ (((start_ns & mask64) * 0xBF58_476D_1CE4_E5B9) & mask64)
        h = ((h ^ (h >> 30)) * 0x94D0_49BB_1331_11EB) & mask64
        h = (h ^ (h >> 31)) & mask64
        return 0x5000_0000_0000_0000 | (h & 0x0FFF_FFFF_FFFF_FFFF)

    def _merge_entity_into(self, src: _EntityState, dst: _EntityState, raw_ts: int) -> int:
        merge_ts = max(raw_ts, src.last_seen_ns, dst.last_seen_ns, 1)
        dst.last_seen_ns = merge_ts
        if (
            src.last_pid > 0
            and src.last_pid == dst.last_pid
            and src.last_start_ns == dst.last_start_ns
            and (dst.last_pid == 1 or dst.esys_protected or (not dst.latched and dst.active_planes_cached == 0 and not dst.discount_revoked))
        ):
            dst.esys_protected = dst.esys_protected or src.esys_protected
        dst.discount_revoked = dst.discount_revoked or src.discount_revoked
        dst.hard_integrity = dst.hard_integrity or src.hard_integrity
        dst.hard_canary = dst.hard_canary or src.hard_canary
        if not dst.benign_role and src.benign_role:
            dst.benign_role = src.benign_role
        for ck, s_ts in src.last_cue_ts.items():
            dst.last_cue_ts[ck] = max(dst.last_cue_ts.get(ck, 0), s_ts)
        # Preserve unkeyed plane evidence + exact tactics (zero phantom Execution tactic!).
        for p_name, pe in src.planes.items():
            ev_val = pe.effective_e(merge_ts)
            if ev_val > 1.05:
                self._merge_plane_tactics(dst, p_name, ev_val, merge_ts, 0, set(pe.tactics))
        # Replay ALL live CauseSlots verbatim so zero causes are dropped!
        for slot in src.cause_slots:
            if slot.cause_key > 0:
                ev_val = slot.effective_e(merge_ts)
                if ev_val > 1.05:
                    self._merge_plane_tactics(dst, slot.plane, ev_val, merge_ts, slot.cause_key, set(slot.tactics))
        return merge_ts

    def _pin_latched_pid(self, pk: tuple[int, int], entity_key: int, owner_prio: tuple[int, int]) -> None:
        self._pid_latch_seq += 1
        seq = self._pid_latch_seq
        if pk in self._pid_index_latch:
            self._pid_index_latch[pk] = (entity_key, seq)
            return

        # 1. Per-lineage cap (<= 16)
        lin_count = 0
        oldest_lin: tuple[tuple[int, int], int] | None = None
        for k, (ek, s) in self._pid_index_latch.items():
            if ek == entity_key:
                lin_count += 1
                if oldest_lin is None or s < oldest_lin[1] or (s == oldest_lin[1] and k < oldest_lin[0]):
                    oldest_lin = (k, s)
        if lin_count >= MAX_PIDS_PER_LATCHED_LINEAGE and oldest_lin is not None:
            self._pid_index_latch.pop(oldest_lin[0], None)

        # 2. Strict global cap (<= 256): prune stale first, then priority -> oldest seq -> smallest pk.
        if len(self._pid_index_latch) >= MAX_PID_INDEX_LATCH:
            stale = [k for k, (ek, _) in self._pid_index_latch.items() if ek != entity_key and ek not in self._latch]
            for sk in stale:
                self._pid_index_latch.pop(sk, None)

        if len(self._pid_index_latch) >= MAX_PID_INDEX_LATCH:
            victim_k: tuple[int, int] | None = None
            victim_rank: tuple[int, int, int, tuple[int, int]] | None = None
            for k, (ek, s) in self._pid_index_latch.items():
                if ek == entity_key:
                    et, ep = owner_prio
                else:
                    owner = self._latch.get(ek)
                    if owner is not None:
                        lp = owner.latch_priority()
                        et, ep = lp[0], lp[1]
                    else:
                        et, ep = 0, 0
                rank = (et, ep, s, k)
                if victim_rank is None or rank < victim_rank:
                    victim_rank = rank
                    victim_k = k
            assert victim_rank is not None
            can_evict = owner_prio[0] > victim_rank[0] or (
                owner_prio[0] == victim_rank[0] and owner_prio[1] >= victim_rank[1]
            )
            if can_evict and victim_k is not None:
                self._pid_index_latch.pop(victim_k, None)
            else:
                return

        self._pid_index_latch[pk] = (entity_key, seq)

    def _resolve_entity_key(self, obs: MeshObservation, raw_ts: int) -> tuple[int, bool]:
        if obs.lineage_id > 0:
            if obs.pid > 0:
                pk = (obs.pid, obs.start_ns)
                latch_entry = self._pid_index_latch.get(pk)
                cold_entry = self._pid_index_cold.get(pk)
                prev_key = latch_entry[0] if latch_entry is not None else (cold_entry[0] if cold_entry is not None else None)
                if prev_key is not None and prev_key != obs.lineage_id:
                    old_ent = self._latch.pop(prev_key, None) or self._cold.pop(prev_key, None)
                    if old_ent is not None:
                        if old_ent.is_synthetic:
                            self._pid_index_latch.pop(pk, None)
                            # Enforce UNVERIFIED_PID_TTL_NS (3 s) on bare PIDs (`start_ns == 0`)
                            # before merging into a newly arriving lineage (`RC-32`).
                            bare_expired = (
                                obs.start_ns == 0
                                and old_ent.last_start_ns == 0
                                and old_ent.last_seen_ns > 0
                                and max(0, raw_ts - old_ent.last_seen_ns) > UNVERIFIED_PID_TTL_NS
                            )
                            if not bare_expired:
                                target = self._take_or_create(obs.lineage_id, raw_ts, False)
                                merge_ts = self._merge_entity_into(old_ent, target, raw_ts)
                                le, ap, _ = self._compute_fusion(target, merge_ts)
                                target.active_planes_cached = len(ap)
                                target.peak_log_e_q = max(target.peak_log_e_q, int(min(max(le, 0.0), 60.0) * 1000.0))
                                r1_thresh = mode_thresholds(self._mode)[0]
                                promote = target.latched or old_ent.latched or le >= r1_thresh or target.hard_integrity or target.hard_canary
                                self._store_entity(target, promote)
                        elif obs.start_ns > 0:
                            # Exact same `(pid, start_ns)` process incarnation under a second non-synthetic
                            # lineage ID (e.g. Graph::serial vs start^(pid<<32)): fuse into canonical prev_key (`RC-02`).
                            inc = self._latch.pop(obs.lineage_id, None) or self._cold.pop(obs.lineage_id, None)
                            promote = old_ent.latched
                            if inc is not None:
                                merge_ts = self._merge_entity_into(inc, old_ent, raw_ts)
                                le, ap, _ = self._compute_fusion(old_ent, merge_ts)
                                old_ent.active_planes_cached = len(ap)
                                old_ent.peak_log_e_q = max(old_ent.peak_log_e_q, int(min(max(le, 0.0), 60.0) * 1000.0))
                                r1_thresh = mode_thresholds(self._mode)[0]
                                promote = promote or inc.latched or le >= r1_thresh or old_ent.hard_integrity or old_ent.hard_canary
                                repoint_pid_indices(self._pid_index_cold, self._pid_index_latch, obs.lineage_id, prev_key)
                            self._store_entity(old_ent, promote)
                            self._pid_index_cold[pk] = (prev_key, False)
                            self._pid_index_cold.move_to_end(pk)
                            while len(self._pid_index_cold) > MAX_PID_INDEX_COLD:
                                self._pid_index_cold.popitem(last=False)
                            latched_ent = self._latch.get(prev_key)
                            if latched_ent is not None:
                                lp = latched_ent.latch_priority()
                                self._pin_latched_pid(pk, prev_key, (lp[0], lp[1]))
                            return prev_key, False
                        else:
                            self._store_entity(old_ent, False)
                self._pid_index_cold[pk] = (obs.lineage_id, False)
                self._pid_index_cold.move_to_end(pk)
                while len(self._pid_index_cold) > MAX_PID_INDEX_COLD:
                    self._pid_index_cold.popitem(last=False)
                latched_ent = self._latch.get(obs.lineage_id)
                if latched_ent is not None:
                    lp = latched_ent.latch_priority()
                    self._pin_latched_pid(pk, obs.lineage_id, (lp[0], lp[1]))
            return obs.lineage_id, False
        if obs.pid > 0:
            pk = (obs.pid, obs.start_ns)
            latch_entry = self._pid_index_latch.get(pk)
            if latch_entry is not None:
                existing = latch_entry[0]
                ent_ref = self._latch.get(existing)
                # Enforce UNVERIFIED_PID_TTL_NS (3 s) for bare PIDs (`start_ns == 0`) regardless
                # of `is_synthetic`, preventing recycled PIDs from inheriting stale lineages (`RC-35`).
                bare_expired = obs.start_ns == 0 and (
                    ent_ref is None
                    or ent_ref.last_seen_ns == 0
                    or ent_ref.last_pid != obs.pid
                    or ent_ref.last_start_ns != 0
                    or max(0, raw_ts - ent_ref.last_seen_ns) > UNVERIFIED_PID_TTL_NS
                )
                if bare_expired:
                    was_synth = ent_ref is not None and ent_ref.is_synthetic
                    self._pid_index_latch.pop(pk, None)
                    self._pid_index_cold.pop(pk, None)
                    if was_synth:
                        self._latch.pop(existing, None)
                        self._cold.pop(existing, None)
                else:
                    return existing, (ent_ref.is_synthetic if ent_ref is not None else False)
            cold_entry = self._pid_index_cold.get(pk)
            if cold_entry is not None:
                existing, was_synth = cold_entry
                if obs.start_ns == 0:
                    ent_ref = self._latch.get(existing) or self._cold.get(existing)
                    bare_expired = (
                        ent_ref is None
                        or ent_ref.last_seen_ns == 0
                        or ent_ref.last_pid != obs.pid
                        or ent_ref.last_start_ns != 0
                        or max(0, raw_ts - ent_ref.last_seen_ns) > UNVERIFIED_PID_TTL_NS
                    )
                    if bare_expired:
                        is_s = ent_ref is not None and ent_ref.is_synthetic
                        self._pid_index_cold.pop(pk, None)
                        if is_s:
                            self._latch.pop(existing, None)
                            self._cold.pop(existing, None)
                    else:
                        self._pid_index_cold.move_to_end(pk)
                        return existing, was_synth
                else:
                    self._pid_index_cold.move_to_end(pk)
                    return existing, was_synth
            synth = self._synthetic_pid_key(obs.pid, obs.start_ns)
            if obs.start_ns == 0:
                s_ref = self._latch.get(synth) or self._cold.get(synth)
                if (
                    s_ref is not None
                    and s_ref.is_synthetic
                    and (
                        s_ref.last_seen_ns == 0
                        or max(0, raw_ts - s_ref.last_seen_ns) > UNVERIFIED_PID_TTL_NS
                    )
                ):
                    self._latch.pop(synth, None)
                    self._cold.pop(synth, None)
            self._pid_index_cold[pk] = (synth, True)
            self._pid_index_cold.move_to_end(pk)
            while len(self._pid_index_cold) > MAX_PID_INDEX_COLD:
                self._pid_index_cold.popitem(last=False)
            return synth, True
        if obs.peer_hash > 0:
            return 0x7000_0000_0000_0000 | (obs.peer_hash & 0x0FFF_FFFF_FFFF_FFFF), False
        if obs.artifact_ino > 0:
            return 0x6000_0000_0000_0000 | (obs.artifact_ino & 0x0FFF_FFFF_FFFF_FFFF), False
        if obs.hard_invariant and obs.plane == PLANE_INTEGRITY:
            return 0x7FFF_FFFF_FFFF_FFFF, False
        return 0, False

    def _take_or_create(self, key: int, mono_ts: int, is_synth: bool) -> _EntityState:
        ent = self._latch.pop(key, None)
        if ent is not None:
            return ent
        ent = self._cold.pop(key, None)
        if ent is not None:
            return ent
        return _EntityState(entity_key=key, last_seen_ns=mono_ts, is_synthetic=is_synth)

    def _store_entity(self, ent: _EntityState, promote_latch: bool) -> None:
        if promote_latch:
            ent.latched = True
        key = ent.entity_key
        if ent.latched:
            if key not in self._latch and len(self._latch) >= MAX_LATCH_ENTITIES:
                new_prio = ent.latch_priority()
                victim_k: int | None = None
                victim_prio = (99, 999999, (1 << 64) - 1)
                for k, v in self._latch.items():
                    vp = v.latch_priority()
                    if vp < victim_prio or (vp == victim_prio and (victim_k is None or k < victim_k)):
                        victim_prio = vp
                        victim_k = k
                can_evict = new_prio[0] > victim_prio[0] or (
                    new_prio[0] == victim_prio[0] and new_prio[1] >= victim_prio[1]
                )
                if can_evict and victim_k is not None:
                    evicted = self._latch.pop(victim_k)
                    dead_pks = [pk for pk, (ek, _) in self._pid_index_latch.items() if ek == evicted.entity_key]
                    for dpk in dead_pks:
                        self._pid_index_latch.pop(dpk, None)
                else:
                    ent.latched = False
                    self._cold[key] = ent
                    self._cold.move_to_end(key)
                    while len(self._cold) > MAX_COLD_ENTITIES:
                        self._cold.popitem(last=False)
                    return
            self._latch[key] = ent
            if ent.last_pid > 0:
                lp = ent.latch_priority()
                self._pin_latched_pid((ent.last_pid, ent.last_start_ns), key, (lp[0], lp[1]))
        else:
            self._cold[key] = ent
            self._cold.move_to_end(key)
            while len(self._cold) > MAX_COLD_ENTITIES:
                self._cold.popitem(last=False)

    def _merge_plane(
        self, ent: _EntityState, plane: str, e_eff: float, mono_ts: int, cause_key: int, tactic: str
    ) -> None:
        tset = {tactic} if (math.isfinite(e_eff) and min(e_eff, MAX_PLANE_E) >= 2.2) else set()
        self._merge_plane_tactics(ent, plane, e_eff, mono_ts, cause_key, tset)

    def _merge_plane_tactics(
        self, ent: _EntityState, plane: str, e_eff: float, mono_ts: int, cause_key: int, tactics: set[str]
    ) -> None:
        if not math.isfinite(e_eff) or e_eff <= 1.0:
            return
        e_clamped = min(e_eff, MAX_PLANE_E)
        eff_tactics = set(tactics) if e_clamped >= 1.75 else set()

        if cause_key <= 0:
            pe = ent.planes.get(plane)
            if pe is None:
                pe = _PlaneEvidence()
                ent.planes[plane] = pe
            pe.decay_to(mono_ts)
            if pe.last_ts_ns == 0:
                pe.fast_e = e_clamped
                pe.slow_e = e_clamped
                pe.last_ts_ns = mono_ts
                pe.tactics = eff_tactics
            else:
                pe.fast_e = min(max(pe.fast_e, e_clamped), MAX_PLANE_E)
                pe.slow_e = min(max(pe.slow_e, e_clamped), MAX_PLANE_E)
                pe.last_ts_ns = max(pe.last_ts_ns, mono_ts)
                pe.tactics.update(eff_tactics)
            return

        found_idx: int | None = None
        for idx, slot in enumerate(ent.cause_slots):
            if slot.cause_key == cause_key:
                if slot.effective_e(mono_ts) <= 1.05:
                    # Expired slot: clear first and route through canonical quota-enforced path!
                    ent.cause_slots[idx] = _CauseSlot(0, 0.0, 0, 0, "")
                    break
                if e_clamped <= slot.peak_e:
                    return
                found_idx = idx
                break

        ent.cause_seq = (ent.cause_seq + 1) & 0xFFFF
        next_seq = ent.cause_seq

        if found_idx is not None:
            slot = ent.cause_slots[found_idx]
            # Keep on the same plane — and never downgrade a specialized physical plane
            # into generic Kernel (e.g. derived `fusion.major` sharing the same frame cause_key, RC-31).
            if slot.plane == plane or (slot.plane != PLANE_KERNEL and plane == PLANE_KERNEL):
                slot.peak_e = e_clamped
                slot.last_ts_ns = mono_ts
                slot.seq = next_seq
                slot.tactics |= eff_tactics
            else:
                # Cross-plane upgrade: check destination plane quota BEFORE evicting anything!
                dest_live = 0
                dest_victim_idx: int | None = None
                dest_victim_eff = float("inf")
                dest_victim_ts = (1 << 64) - 1
                dest_victim_seq = 0xFFFF
                for didx, dslot in enumerate(ent.cause_slots):
                    if dslot.cause_key > 0 and dslot.plane == plane:
                        eff = dslot.effective_e(mono_ts)
                        if eff > 1.05:
                            dest_live += 1
                            if eff < dest_victim_eff or (
                                abs(eff - dest_victim_eff) <= 1e-12
                                and (dslot.last_ts_ns < dest_victim_ts or (dslot.last_ts_ns == dest_victim_ts and dslot.seq < dest_victim_seq))
                            ):
                                dest_victim_idx = didx
                                dest_victim_eff = eff
                                dest_victim_ts = dslot.last_ts_ns
                                dest_victim_seq = dslot.seq
                if dest_live >= MAX_SLOTS_PER_PLANE:
                    if e_clamped > dest_victim_eff:
                        if dest_victim_idx is not None:
                            ent.cause_slots[dest_victim_idx] = _CauseSlot(0, 0.0, 0, 0, "")
                        slot.plane = plane
                        slot.peak_e = e_clamped
                        slot.last_ts_ns = mono_ts
                        slot.tactics = eff_tactics
                        slot.seq = next_seq
                    # Rejected cross-plane move fails closed as a pure no-op: keep existing
                    # cause intact on `old_plane` to preserve evidence monotonicity (`RC-30`).
                else:
                    slot.plane = plane
                    slot.peak_e = e_clamped
                    slot.last_ts_ns = mono_ts
                    slot.tactics = eff_tactics
                    slot.seq = next_seq
            return

        # Brand-new cause_key: enforce per-plane cap (<= 6) & fail-closed admission!
        plane_live = 0
        plane_victim_idx: int | None = None
        plane_victim_eff = float("inf")
        plane_victim_ts = (1 << 64) - 1
        plane_victim_seq = 0xFFFF
        empty_or_expired_idx: int | None = None

        for idx, slot in enumerate(ent.cause_slots):
            eff = slot.effective_e(mono_ts)
            if slot.cause_key <= 0 or eff <= 1.05:
                if empty_or_expired_idx is None:
                    empty_or_expired_idx = idx
                continue
            if slot.plane == plane:
                plane_live += 1
                if eff < plane_victim_eff or (
                    abs(eff - plane_victim_eff) <= 1e-12
                    and (slot.last_ts_ns < plane_victim_ts or (slot.last_ts_ns == plane_victim_ts and slot.seq < plane_victim_seq))
                ):
                    plane_victim_idx = idx
                    plane_victim_eff = eff
                    plane_victim_ts = slot.last_ts_ns
                    plane_victim_seq = slot.seq

        new_slot = _CauseSlot(cause_key, e_clamped, mono_ts, next_seq, plane, eff_tactics)

        if plane_live >= MAX_SLOTS_PER_PLANE:
            if plane_victim_idx is not None and e_clamped > plane_victim_eff:
                ent.cause_slots[plane_victim_idx] = new_slot
            return

        if empty_or_expired_idx is not None:
            ent.cause_slots[empty_or_expired_idx] = new_slot
            return

        if len(ent.cause_slots) < CAUSE_RING_SLOTS:
            ent.cause_slots.append(new_slot)
            return

        victim_idx = 0
        victim_eff = float("inf")
        victim_ts = (1 << 64) - 1
        victim_seq = 0xFFFF
        for idx, slot in enumerate(ent.cause_slots):
            eff = slot.effective_e(mono_ts)
            if eff < victim_eff or (
                abs(eff - victim_eff) <= 1e-12
                and (slot.last_ts_ns < victim_ts or (slot.last_ts_ns == victim_ts and slot.seq < victim_seq))
            ):
                victim_idx = idx
                victim_eff = eff
                victim_ts = slot.last_ts_ns
                victim_seq = slot.seq
        if e_clamped > victim_eff:
            ent.cause_slots[victim_idx] = new_slot

    def _apply_bridges(self, obs: MeshObservation, ent: _EntityState, e_eff: float, raw_ts: int, mono_ts: int) -> None:
        if obs.artifact_ino > 0 and (
            (obs.edge_kind == "file_write" and e_eff >= 2.2)
            or (obs.plane == PLANE_STATIC and e_eff >= 2.5)
        ):
            self._inode_bridge.insert(
                obs.artifact_ino,
                _BridgeEntry(ent.entity_key, raw_ts, obs.cause_key, e_eff, obs.plane, obs.tactic),
                mono_ts,
            )

        if obs.edge_kind == "clipboard" and obs.peer_hash > 0 and e_eff >= 2.5:
            self._clipboard_bridge.insert(
                obs.peer_hash,
                _BridgeEntry(ent.entity_key, raw_ts, obs.cause_key, e_eff, PLANE_INTENT, obs.tactic),
                mono_ts,
            )

        if obs.edge_kind == "inbound_srv" and obs.peer_hash > 0 and e_eff >= 3.0:
            self._peer_bridge.insert(
                obs.peer_hash,
                _BridgeEntry(ent.entity_key, raw_ts, obs.cause_key, e_eff, obs.plane, obs.tactic),
                mono_ts,
            )

        if obs.artifact_ino > 0 and obs.edge_kind == "file_read":
            src = self._inode_bridge.get(obs.artifact_ino)
            if src is not None and src.src_entity != ent.entity_key and self._bridge_ts_valid(raw_ts, src.ts_ns, INODE_BRIDGE_TTL_NS):
                self._merge_plane(ent, src.plane, 1.0 + (src.e_val - 1.0) * HOP_ATTENUATION, mono_ts, src.cause_key, src.tactic)

        if obs.peer_hash > 0 and obs.edge_kind == "clipboard_exec":
            clip = self._clipboard_bridge.get(obs.peer_hash)
            if clip is not None and self._bridge_ts_valid(raw_ts, clip.ts_ns, CLIPBOARD_BRIDGE_TTL_NS):
                self._merge_plane(ent, PLANE_INTENT, 1.0 + (clip.e_val - 1.0) * HOP_ATTENUATION, mono_ts, clip.cause_key, clip.tactic)

        if obs.peer_hash > 0 and obs.pid > 0:
            pb = self._peer_bridge.get(obs.peer_hash)
            if pb is not None and pb.src_entity != ent.entity_key and self._bridge_ts_valid(raw_ts, pb.ts_ns, PEER_BRIDGE_TTL_NS):
                self._merge_plane(ent, pb.plane, 1.0 + (pb.e_val - 1.0) * HOP_ATTENUATION, mono_ts, pb.cause_key, pb.tactic)

        if obs.edge_kind == "spawn" and obs.target_lineage > 0 and obs.target_lineage != ent.entity_key:
            parent = self._latch.get(obs.target_lineage) or self._cold.get(obs.target_lineage)
            if parent is not None:
                # Pure read of parent planes: transfer parent's OWN tactics (never child obs.tactic!).
                for p_name in _ORDERED_PLANES:
                    ev_val, ptactics = parent.plane_effective_e(p_name, mono_ts)
                    if ev_val > 1.5:
                        p_ck = parent.plane_dominant_cause(p_name, mono_ts)
                        self._merge_plane_tactics(ent, p_name, 1.0 + (ev_val - 1.0) * HOP_ATTENUATION, mono_ts, p_ck, ptactics)

    def _compute_fusion_full(self, ent: _EntityState, mono_ts: int) -> tuple[float, tuple[str, ...], int, set[str]]:
        log_sum = 0.0
        active: list[str] = []
        live_tactics: set[str] = set()
        net_c2_strong = False
        host_compromise_strong = False
        for p_name in _ORDERED_PLANES:
            ev_val, ptactics = ent.plane_effective_e(p_name, mono_ts)
            if ev_val <= 1.15:
                continue
            live_tactics.update(ptactics)
            if p_name == PLANE_NETWORK and ev_val >= 3.8 and TAC_EXFIL_C2 in ptactics:
                net_c2_strong = True
            if p_name in (PLANE_KERNEL, PLANE_MEMORY, PLANE_DECEPTION) and ev_val >= 3.8:
                host_compromise_strong = True
            lp = math.log(ev_val)
            if not (p_name == PLANE_INTEGRITY or (p_name == PLANE_DECEPTION and ent.hard_canary)):
                lp = min(lp, PER_PLANE_LOG_CAP)
            log_sum += lp
            if lp >= 0.45:
                active.append(p_name)
        n_planes = len(active)
        n_tactics = len(live_tactics)
        if n_planes >= 2 and n_tactics >= 2:
            log_sum += 0.30 * min(n_planes - 1, 3) + 0.22 * min(n_tactics - 1, 3) + (0.15 if (net_c2_strong and host_compromise_strong) else 0.0)
        return log_sum, tuple(sorted(active)), n_tactics, live_tactics

    def _compute_fusion(self, ent: _EntityState, mono_ts: int) -> tuple[float, tuple[str, ...], int]:
        log_sum, active, n_tactics, _ = self._compute_fusion_full(ent, mono_ts)
        return log_sum, active, n_tactics

    def _select_response(self, ent: _EntityState, log_e: float, active_planes: tuple[str, ...]) -> tuple[int, str]:
        r1, r2, r3, r4 = mode_thresholds(self._mode)
        if self._mode == "shadow":
            if ent.hard_integrity or log_e >= r2:
                return 2, "mesh.shadow_advisory"
            return (1, "mesh.shadow_cue") if log_e >= r1 else (0, "mesh.none")
        if ent.hard_integrity:
            return 5, "mesh.r5_crossview_offline"
        if ent.esys_protected:
            return (2, "mesh.esys_advisory_only") if log_e >= r2 else (0, "mesh.none")
        n_planes = len(active_planes)
        if log_e >= r4 and n_planes >= 2:
            return 4, "mesh.r4_corroborated_heal"
        if (log_e >= r3 and n_planes >= 2) or (ent.hard_canary and log_e >= 2.1):
            return 3, "mesh.r3_corroborated_stasis"
        if log_e >= r2:
            return 2, "mesh.r2_defensive_prep"
        if log_e >= r1:
            return 1, "mesh.r1_silent_cue"
        return 0, "mesh.none"

    def _record_nonce(self, nonce: int) -> None:
        self._issued_nonces[self._issued_cursor % ISSUED_NONCE_RING_SIZE] = nonce
        self._issued_cursor += 1

    def _is_valid_issued_nonce(self, nonce: int) -> bool:
        return nonce > 0 and nonce in self._issued_nonces

    def _refill_tokens(self, mono_ts: int) -> None:
        cap = BATTERY_BUCKET_CAP if self._power == "battery" else AC_BUCKET_CAP
        rate = BATTERY_REFILL_PER_SEC if self._power == "battery" else AC_REFILL_PER_SEC
        ecap = EMERGENCY_BUCKET_CAP_BATTERY if self._power == "battery" else EMERGENCY_BUCKET_CAP_AC
        erate = EMERGENCY_REFILL_BATTERY if self._power == "battery" else EMERGENCY_REFILL_AC
        if self._last_refill_ns == 0:
            self._last_refill_ns = mono_ts
            return
        if mono_ts <= self._last_refill_ns:
            return
        dt_s = min((mono_ts - self._last_refill_ns) * 1e-9, 120.0)
        self._tokens = min(cap, self._tokens + dt_s * rate)
        self._emergency_tokens = min(ecap, self._emergency_tokens + dt_s * erate)
        self._last_refill_ns = mono_ts

    def _try_emit_global_freeze(self, obs: MeshObservation, mono_ts: int) -> CueCommand | None:
        if self._last_global_freeze_ts > 0 and (
            mono_ts <= self._last_global_freeze_ts or mono_ts - self._last_global_freeze_ts < GLOBAL_FREEZE_COOLDOWN_NS
        ):
            self._cues_clamped += 1
            return None
        self._refill_tokens(mono_ts)
        coalesced = self._last_wake_burst_ns > 0 and (
            mono_ts <= self._last_wake_burst_ns or mono_ts - self._last_wake_burst_ns <= COALESCE_WINDOW_NS
        )
        ecost = 0.5 if coalesced else 1.0
        if self._emergency_tokens < ecost or self._tokens < ecost:
            self._cues_clamped += 1
            return None
        self._emergency_tokens -= ecost
        self._tokens -= ecost
        self._last_global_freeze_ts = max(self._last_global_freeze_ts, mono_ts)
        if not coalesced:
            self._coalesced_wake_bursts += 1
            self._last_wake_burst_ns = max(self._last_wake_burst_ns, mono_ts)
        nonce = self._nonce_seq
        self._nonce_seq += 1
        self._record_nonce(nonce)
        self._cues_emitted += 1
        return CueCommand(
            cue_kind=CUE_FREEZE_LEARNERS,
            target_pid=obs.pid,
            target_lineage=obs.lineage_id,
            target_artifact=obs.artifact_ino,
            target_peer=obs.peer_hash,
            ts_ns=mono_ts,
            origin_plane=obs.plane,
            cue_nonce=nonce,
            coalesced=coalesced,
        )

    def _try_emit_cue(
        self,
        cue_kind: str,
        log_e: float,
        ent: _EntityState,
        obs: MeshObservation,
        mono_ts: int,
        *,
        critical: bool = False,
    ) -> CueCommand | None:
        if cue_kind == CUE_FREEZE_LEARNERS:
            return self._try_emit_global_freeze(obs, mono_ts)
        last_c = ent.last_cue_ts.get(cue_kind, 0)
        if last_c > 0 and (mono_ts <= last_c or mono_ts - last_c < ENTITY_CUE_COOLDOWN_NS):
            self._cues_clamped += 1
            return None
        self._refill_tokens(mono_ts)
        coalesced = self._last_wake_burst_ns > 0 and (
            mono_ts <= self._last_wake_burst_ns or mono_ts - self._last_wake_burst_ns <= COALESCE_WINDOW_NS
        )
        if critical:
            ecost = 0.5 if coalesced else 1.0
            if self._emergency_tokens < ecost or self._tokens < ecost:
                self._cues_clamped += 1
                return None
            self._emergency_tokens -= ecost
            self._tokens -= ecost
        else:
            strict_mode = self._mode == "strict"
            if self._power == "battery":
                lam = 0.40 if strict_mode else 0.55
            else:
                lam = 0.18 if strict_mode else 0.25
            cost = CUE_ENERGY_COST.get(cue_kind, 1.0)
            voi_ok = compute_deep_probe_voi(log_e, 0.8, 0.8, self._power, strict_mode) > 0.0 if cue_kind == CUE_DEEP_PROBE else (max(0.0, log_e) * 1.15 - lam * cost > 0.0)
            if not voi_ok:
                self._cues_clamped += 1
                return None
            base_tcost = CUE_TOKEN_COST.get(cue_kind, 0.35)
            tcost = base_tcost if coalesced else max(base_tcost, 1.0)
            floor = EMERGENCY_RESERVE_FLOOR_BATTERY if self._power == "battery" else EMERGENCY_RESERVE_FLOOR_AC
            if self._tokens < tcost + floor:
                self._cues_clamped += 1
                return None
            self._tokens -= tcost
        ent.last_cue_ts[cue_kind] = max(last_c, mono_ts)
        if not coalesced:
            self._coalesced_wake_bursts += 1
            self._last_wake_burst_ns = max(self._last_wake_burst_ns, mono_ts)
        nonce = self._nonce_seq
        self._nonce_seq += 1
        self._record_nonce(nonce)
        self._cues_emitted += 1
        return CueCommand(
            cue_kind=cue_kind,
            target_pid=obs.pid,
            target_lineage=obs.lineage_id or ent.entity_key,
            target_artifact=obs.artifact_ino,
            target_peer=obs.peer_hash,
            ts_ns=mono_ts,
            origin_plane=obs.plane,
            cue_nonce=nonce,
            coalesced=coalesced,
        )

    def _emit_cues(self, obs: MeshObservation, ent: _EntityState, log_e: float, lvl: int, ent_ts: int, voi_ts: int) -> tuple[CueCommand, ...]:
        if self._mode == "off":
            return ()
        if self._is_valid_issued_nonce(obs.cue_nonce) and lvl < 3 and not ent.hard_integrity and not ent.hard_canary:
            return ()
        cues: list[CueCommand] = []
        gain = max(log_e, math.log(max(obs.e_value, 1.0)))
        r1_thresh = mode_thresholds(self._mode)[0]
        strict_mode = self._mode == "strict"

        def add(kind: str, *, critical: bool = False) -> None:
            cmd = self._try_emit_cue(kind, gain, ent, obs, voi_ts, critical=critical)
            if cmd is not None:
                cues.append(cmd)

        if obs.plane == PLANE_INTENT and obs.e_value >= 3.5 and obs.peer_hash > 0:
            add(CUE_WALL_WATCH_IOC)
        # Check LIVE analytical evidence (> 1.15) on the entity's own clock!
        mem_present = ent.plane_effective_e(PLANE_MEMORY, ent_ts)[0] > 1.15
        should_cue_mem = (
            obs.pid > 1
            and not mem_present
            and (
                (obs.plane in (PLANE_STATIC, PLANE_KERNEL) and log_e >= r1_thresh)
                or (obs.plane == PLANE_NETWORK and obs.edge_kind == "inbound_srv" and obs.e_value >= 3.8)
                or (obs.plane == PLANE_DECEPTION and obs.e_value >= 4.5)
            )
        )
        if should_cue_mem:
            add(CUE_MEM_INSPECT)
            if strict_mode and obs.plane in (PLANE_STATIC, PLANE_KERNEL):
                add(CUE_WALL_EGRESS_SCRUTINY)
        if obs.plane == PLANE_DECEPTION and obs.e_value >= 4.5 and obs.pid > 1:
            add(CUE_WALL_EGRESS_SCRUTINY)
            add(CUE_PROBE_SCAN)
        has_static = ent.plane_effective_e(PLANE_STATIC, ent_ts)[0] > 1.15
        has_decep = ent.plane_effective_e(PLANE_DECEPTION, ent_ts)[0] > 1.15
        if (has_static and has_decep and log_e >= 2.0) or (lvl >= 2 and obs.tactic == TAC_IMPACT):
            add(CUE_IMMUNE_PRE_SHADOW)
        if obs.plane == PLANE_IMMUNE and obs.e_value >= 5.0:
            if obs.pid > 1:
                add(CUE_WALL_EGRESS_HOLD, critical=True)
            if obs.artifact_ino > 0:
                add(CUE_PROBE_SCAN)
        if obs.plane == PLANE_STATIC and should_emit_deep_probe(obs, gain, 0.8, 0.8, self._power, strict_mode):
            add(CUE_DEEP_PROBE)
        return tuple(cues)

    def ingest(self, obs: MeshObservation) -> MeshVerdict:
        """Process one sanitized cross-plane observation and emit verdict + surgical cues."""
        with self._lock:
            self._total_events += 1
            if self._mode == "off":
                return MeshVerdict(skipped_fastpath=True, learning_frozen=self.learning_frozen)

            raw_ts = obs.ts_ns if obs.ts_ns > 0 else max(self._last_global_ts, 1)
            mono_ts = max(raw_ts, self._last_global_ts, 1)
            self._last_global_ts = mono_ts

            # Overflow-free transient loss recovery after 60s quiet window; NEVER auto-resume hard_integrity.
            if (
                not obs.telemetry_loss
                and not self._hard_integrity_frozen
                and self._learning_frozen
                and self._loss_started_ns > 0
                and max(0, mono_ts - self._loss_started_ns) >= TELEMETRY_LOSS_RECOVERY_NS
            ):
                self._learning_frozen = False
                self._loss_started_ns = 0

            # Strict Unconditional Anti-Echo Gate (AERS-2)
            if not obs.independent_physical:
                self._fastpath_skipped += 1
                return MeshVerdict(
                    rule_id="mesh.echo_rejected",
                    skipped_fastpath=True,
                    learning_frozen=self.learning_frozen,
                )

            global_cues: list[CueCommand] = []
            is_hard_integrity = obs.hard_invariant and obs.plane == PLANE_INTEGRITY
            if obs.telemetry_loss or is_hard_integrity:
                if is_hard_integrity:
                    self._hard_integrity_frozen = True
                else:
                    self._loss_started_ns = mono_ts
                self._learning_frozen = True
                fc = self._try_emit_global_freeze(obs, mono_ts)
                if fc is not None:
                    global_cues.append(fc)

            e_raw = sanitize_e_value(obs.e_value)
            if e_raw <= 1.25 and not obs.hard_invariant and not obs.edge_kind and not obs.telemetry_loss:
                self._fastpath_skipped += 1
                return MeshVerdict(
                    cues=tuple(global_cues),
                    skipped_fastpath=True,
                    learning_frozen=self.learning_frozen,
                )

            ekey, is_synth = self._resolve_entity_key(obs, raw_ts)
            if ekey == 0:
                skipped = len(global_cues) == 0
                if skipped:
                    self._fastpath_skipped += 1
                return MeshVerdict(
                    cues=tuple(global_cues),
                    skipped_fastpath=skipped,
                    learning_frozen=self.learning_frozen,
                )

            ent = self._take_or_create(ekey, raw_ts, is_synth)
            ent_ts = max(raw_ts, ent.last_seen_ns, 1)
            if (
                obs.pid > 0
                and obs.start_ns == 0
                and obs.lineage_id == 0
                and ent.is_synthetic
                and ent.last_start_ns == 0
                and ent.last_seen_ns > 0
                and ent_ts - ent.last_seen_ns > UNVERIFIED_PID_TTL_NS
            ):
                self._pid_index_latch.pop((obs.pid, 0), None)
                ent = _EntityState(entity_key=ekey, last_seen_ns=raw_ts, is_synthetic=True)
            inline_role = (
                obs.benign_role
                if (obs.benign_role in ROLE_DISCOUNT or obs.benign_role in ESYS_PROTECTED_ROLES)
                else ""
            )
            raw_obs_role = inline_role or (
                self._lookup_exec_role(obs.pid, obs.start_ns) if obs.pid > 0 else ""
            )
            prior_clean_esys = can_grant_esys(ent, obs.pid)
            effective_obs_role = "" if (raw_obs_role in ESYS_PROTECTED_ROLES and not prior_clean_esys) else raw_obs_role
            same_proc = (
                obs.pid == 0
                or ent.last_pid == 0
                or (obs.pid == ent.last_pid and obs.start_ns == ent.last_start_ns)
            )
            ent.last_seen_ns = ent_ts
            if obs.pid > 0:
                ent.last_pid = obs.pid
                ent.last_start_ns = obs.start_ns

            if obs.pid == 1 or effective_obs_role in ESYS_PROTECTED_ROLES:
                ent.esys_protected = True
                if effective_obs_role in ESYS_PROTECTED_ROLES:
                    ent.benign_role = ""
            elif not same_proc:
                # Different non-E_sys PID within a shared lineage never inherits parent E_sys/benign immunity;
                # `discount_revoked` stays strictly monotonic (one-way sticky) per entity lifecycle (`RC-03`).
                ent.esys_protected = False
                ent.benign_role = effective_obs_role if effective_obs_role in ROLE_DISCOUNT else ""
            elif effective_obs_role in ROLE_DISCOUNT and not ent.benign_role:
                ent.benign_role = effective_obs_role

            obs_has_role = effective_obs_role in ROLE_DISCOUNT or effective_obs_role in ESYS_PROTECTED_ROLES
            role = effective_obs_role if obs_has_role else ent.benign_role
            _, pre_active, _, pre_tactics = self._compute_fusion_full(ent, ent_ts)
            pre_planes = len(pre_active)
            is_new_plane = obs.plane not in pre_active
            kern_e, kern_tacs = ent.plane_effective_e(PLANE_KERNEL, ent_ts)
            prior_kcred = kern_e >= 2.25 and TAC_CREDENTIAL in kern_tacs
            strong_cred = role in ROLE_DISCOUNT and has_strong_prior_tactic(ent, obs.plane, TAC_CREDENTIAL, role, ent_ts)
            strong_pers = role in ROLE_DISCOUNT and has_strong_prior_tactic(ent, obs.plane, TAC_PERSISTENCE, role, ent_ts)
            third_plane_compromise = is_new_plane and pre_planes >= 2 and e_raw >= 3.5
            if not ent.discount_revoked and (
                should_revoke_benign_discount(
                    role, obs.plane, obs.tactic, e_raw, pre_tactics, pre_planes, is_new_plane, prior_kcred,
                    strong_prior_cred=strong_cred, strong_prior_persist=strong_pers,
                )
                or (third_plane_compromise and role in ROLE_DISCOUNT)
            ):
                ent.discount_revoked = True
                restore_discounted_entity_evidence(ent, role, ent_ts)
            mem_bypass = obs.plane == PLANE_MEMORY and (
                e_raw >= 7.0 or (e_raw >= 3.5 and role not in JIT_BENIGN_ROLES)
            )
            exempt = (
                obs.hard_invariant
                or obs.plane == PLANE_INTEGRITY
                or (obs.plane == PLANE_DECEPTION and obs.verified_trap)
                or role not in ROLE_DISCOUNT
                or ent.discount_revoked
                or mem_bypass
                or third_plane_compromise
            )
            allow_role_discount = (not exempt) and (obs_has_role or pre_planes < 2)
            e_eff = (1.0 + max(0.0, e_raw - 1.0) * ROLE_DISCOUNT[role]) if allow_role_discount else e_raw

            if is_hard_integrity:
                ent.hard_integrity = True
            if obs.hard_invariant and obs.plane == PLANE_DECEPTION:
                ent.hard_canary = True

            self._apply_bridges(obs, ent, e_eff, raw_ts, ent_ts)
            obs_tacs = (
                {obs.tactic}
                if math.isfinite(e_eff)
                and (
                    min(e_eff, MAX_PLANE_E) >= 2.2
                    or (allow_role_discount and e_raw >= 3.0)
                    or (e_raw >= 3.5 and obs.tactic in (TAC_CREDENTIAL, TAC_EXFIL_C2))
                )
                else set()
            )
            self._merge_plane_tactics(ent, obs.plane, e_eff, ent_ts, obs.cause_key, obs_tacs)

            log_e, active_planes, n_tactics = self._compute_fusion(ent, ent_ts)
            ent.active_planes_cached = len(active_planes)
            ent.peak_log_e_q = max(ent.peak_log_e_q, int(min(max(log_e, 0.0), 60.0) * 1000.0))
            r1_thresh = mode_thresholds(self._mode)[0]
            promote = log_e >= r1_thresh or len(active_planes) >= 2 or ent.hard_integrity or ent.hard_canary

            lvl, rule_id = self._select_response(ent, log_e, active_planes)
            if self._mode in ("adaptive", "strict") and not ent.esys_protected and lvl >= 3 and obs.pid > 1:
                ck = (obs.pid, obs.start_ns)
                self._corroborated_pids[ck] = ent_ts
                self._corroborated_pids.move_to_end(ck)
                while len(self._corroborated_pids) > 256:
                    self._corroborated_pids.popitem(last=False)

            cues = self._emit_cues(obs, ent, log_e, lvl, ent_ts, mono_ts)
            if global_cues:
                cues = tuple(global_cues) + cues
            self._store_entity(ent, promote)
            return MeshVerdict(
                response_level=lvl,
                log_e_total=round(log_e, 4),
                active_planes=active_planes,
                tactic_count=n_tactics,
                rule_id=rule_id,
                cues=cues,
                learning_frozen=self.learning_frozen,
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
) -> MeshObservation | None:
    """Translate a HearthAV alert into a sanitized MeshObservation with anti-spoofing PID parsing."""
    if not isinstance(rule_id, str) or not rule_id or rule_id.startswith("mesh."):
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
        start_ns = _read_proc_start_ticks(pid)
    target_file_denial = rule_id in (
        "protect.denied",
        "protect.quarantine",
        "protect.self_defense",
        "protect.rogue_bpf",
        "fusion.yara",
    )
    role = ""
    if not target_file_denial:
        role = sanitize_alert_role(benign_role, exe, pid, _read_proc_exe)

    now = ts_ns if ts_ns is not None else time.monotonic_ns()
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
            ts_ns=now, plane=PLANE_INTEGRITY, tactic=TAC_PRIV_ESC, e_value=15.0,
            pid=pid, start_ns=start_ns, lineage_id=lineage_id, benign_role=role,
            hard_invariant=True, cause_key=keyed_token_u64("rule", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id.startswith("deception."):
        is_trap = rule_id in ("deception.major", "deception.cred_read", "deception.canary", "deception.canary_mutation", "deception.active_trap")
        return MeshObservation(
            ts_ns=now, plane=PLANE_DECEPTION, tactic=TAC_CREDENTIAL if "cred" in rule_id else TAC_IMPACT,
            e_value=8.5 if is_trap else 4.2, pid=pid, start_ns=start_ns, lineage_id=lineage_id, benign_role=role,
            hard_invariant=(rule_id in ("deception.major", "deception.canary_mutation")),
            verified_trap=is_trap,
            cause_key=keyed_token_u64("decep", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id.startswith(("wall.", "fw.")):
        mapped = wall_alert_evidence(rule_id)
        if mapped is None:
            return None
        w_plane, w_tactic, ev, w_edge = mapped
        return MeshObservation(
            ts_ns=now, plane=w_plane, tactic=w_tactic,
            e_value=ev, pid=pid, start_ns=start_ns, lineage_id=lineage_id, benign_role=role,
            edge_kind=w_edge,
            cause_key=keyed_token_u64("wall", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id in ("protect.denied", "protect.quarantine"):
        return MeshObservation(
            ts_ns=now, plane=PLANE_STATIC, tactic=TAC_EXECUTION,
            e_value=4.6, pid=pid, start_ns=start_ns, lineage_id=lineage_id, benign_role=role,
            cause_key=keyed_token_u64("static", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id.startswith(("gate.", "script.", "file.", "fusion.yara")):
        ev = 5.4 if rule_id == "fusion.yara" else (5.0 if "denied" in rule_id else 2.8)
        return MeshObservation(
            ts_ns=now, plane=PLANE_STATIC, tactic=TAC_EXECUTION,
            e_value=ev, pid=pid, start_ns=start_ns, lineage_id=lineage_id, benign_role=role,
            cause_key=keyed_token_u64("static", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id == "sensor.memory_execution":
        return MeshObservation(
            ts_ns=now, plane=PLANE_MEMORY, tactic=TAC_DEFENSE_EVASION, e_value=5.2,
            pid=pid, start_ns=start_ns, lineage_id=lineage_id, benign_role=role,
            cause_key=keyed_token_u64("mem", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id.startswith(("sensor.", "protect.", "fusion.")):
        tac = TAC_CREDENTIAL if "cred" in rule_id else (
            TAC_PERSISTENCE if "persist" in rule_id else (
                TAC_IMPACT if "document" in rule_id else TAC_DEFENSE_EVASION
            )
        )
        return MeshObservation(
            ts_ns=now, plane=PLANE_KERNEL, tactic=tac,
            e_value=5.0 if rule_id in ("fusion.major", "sensor.credential_egress") else 3.6,
            pid=pid, start_ns=start_ns, lineage_id=lineage_id, benign_role=role,
            cause_key=keyed_token_u64("kern", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id.startswith(("process.", "mem.")):
        return MeshObservation(
            ts_ns=now, plane=PLANE_MEMORY if "mapping" in rule_id or "anonymous" in rule_id or rule_id.startswith("mem.") else PLANE_KERNEL,
            tactic=TAC_DEFENSE_EVASION, e_value=4.8, pid=pid, start_ns=start_ns, lineage_id=lineage_id, benign_role=role,
            cause_key=keyed_token_u64("mem", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id in (
        CUE_MEM_INSPECT,
        CUE_PROBE_SCAN,
        CUE_IMMUNE_PRE_SHADOW,
        CUE_DECEPTION_ARM_LURE,
    ):
        cue_map = {
            CUE_MEM_INSPECT: (PLANE_MEMORY, TAC_DEFENSE_EVASION),
            CUE_PROBE_SCAN: (PLANE_STATIC, TAC_EXECUTION),
            CUE_IMMUNE_PRE_SHADOW: (PLANE_IMMUNE, TAC_IMPACT),
            CUE_DECEPTION_ARM_LURE: (PLANE_DECEPTION, TAC_CREDENTIAL),
        }
        plane, tactic = cue_map[rule_id]
        return MeshObservation(
            ts_ns=now,
            plane=plane,
            tactic=tactic,
            e_value=3.2,
            pid=pid,
            start_ns=start_ns,
            lineage_id=lineage_id,
            benign_role=role,
            cause_key=keyed_token_u64("cue", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id.startswith("immune."):
        is_refresh = "refresh" in rule_id
        ev = 1.6 if is_refresh else (5.8 if ("frozen" in rule_id or "persist" in rule_id or "stasis" in rule_id) else 4.0)
        return MeshObservation(
            ts_ns=now, plane=PLANE_IMMUNE, tactic=TAC_PERSISTENCE if "persist" in rule_id else TAC_IMPACT,
            e_value=ev, pid=pid, start_ns=start_ns, lineage_id=lineage_id, benign_role=role,
            cause_key=keyed_token_u64("imm", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    return None


def sync_learning_state(mesh: HearthMeshEngine | None, paused: bool) -> bool:
    """Resume transient telemetry-loss freeze when recovery clears; return effective paused state.

    Never clears a `hard_integrity` (`R5`) compromise latch!
    """
    if mesh is None:
        return bool(paused)
    if not paused and mesh.learning_frozen:
        mesh.resume_learning()
    return bool(paused or mesh.learning_frozen)


_WALL_CUE_MAX_BYTES = 512
_DESKTOP_CUES = frozenset({
    CUE_MEM_INSPECT, CUE_PROBE_SCAN, CUE_IMMUNE_PRE_SHADOW, CUE_DECEPTION_ARM_LURE, CUE_DEEP_PROBE,
})


def send_wall_cue_ipc(
    cue: CueCommand,
    *,
    uid: int | None = None,
    sock_path: Path | None = None,
    verify_owner: bool = True,
) -> bool:
    """Send a bounded <=512B JSON wall cue over authenticated `/run/hearthd/uid-<uid>/wall-cues`."""
    target_uid = os.getuid() if uid is None else int(uid)
    path = Path(f"/run/hearthd/uid-{target_uid}/wall-cues") if sock_path is None else Path(sock_path)
    expected_owner: int | None = None
    if verify_owner:
        try:
            owner = pwd.getpwnam("hearthd").pw_uid
            base = path.parent.parent
            folder = path.parent
            pstat = base.lstat()
            fstat = folder.lstat()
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
    try:
        frame = json.dumps(
            {
                "kind": str(cue.cue_kind)[:48],
                "pid": max(0, int(getattr(cue, "target_pid", 0) or 0)),
                "lineage": max(0, int(lineage_val or 0)),
                "ioc": ioc_str,
                "peer_hash": peer_hash,
                "ttl_s": max(1, min(600, int(ttl_val or 60))),
            },
            separators=(",", ":"),
        ).encode("ascii")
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
            import select
            if not select.select([client], [], [], 0.2)[0]:
                return False
            reply = client.recv(64)
            return reply.strip() == b"ok"
    except OSError:
        return False


def configure_monitor_mesh(
    mesh: HearthMeshEngine | Any | None,
    settings: dict[str, Any] | None,
    *,
    verifier: bool = False,
    economy: bool = False,
    monitor: Any = None,
) -> Any:
    """Sync live HearthMesh mode, battery/AC power profile, and default authenticated wall_cue_sink."""
    target_monitor = monitor
    engine = mesh
    if mesh is not None and not isinstance(mesh, HearthMeshEngine) and hasattr(mesh, "mesh"):
        target_monitor = mesh
        engine = getattr(mesh, "mesh", None)
    if target_monitor is not None and getattr(target_monitor, "wall_cue_sink", None) is None:
        try:
            target_monitor.wall_cue_sink = send_wall_cue_ipc
        except (AttributeError, TypeError):
            pass
    if engine is None:
        return send_wall_cue_ipc
    _ = verifier
    if settings is None or (isinstance(settings, dict) and str(settings.get("mesh_mode", "")).lower() == "shadow"):
        mode = "shadow"
    else:
        sens = str(settings.get("sensitivity", "") if isinstance(settings, dict) else "").lower()
        mode = "strict" if sens in ("sensitive", "high") else "adaptive"
    engine.set_mode(mode)
    engine.set_power("battery" if economy else detect_mesh_power_profile())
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


def dispatch_monitor_signal(
    monitor: Any,
    level: str,
    subject: Any,
    reason: str,
    rule_id: str | None,
    *,
    context: Any = None,
) -> MeshVerdict | None:
    """Bridge live monitor.py alerts into HearthMeshEngine and execute safe surgical cues."""
    mesh = getattr(monitor, "mesh", None)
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
        attr_pid = getattr(getattr(monitor, "deception", None), "last_attributed_pid", None)
        if isinstance(attr_pid, int) and not isinstance(attr_pid, bool) and attr_pid > 1:
            trusted_pid = attr_pid
    # Only treat `subject` as executing binary on strictly process-scoped rules (never target-file denials!).
    if not exe_str and rule_id.startswith(("process.", "mem.")):
        if isinstance(subject, str) and subject.startswith("/"):
            exe_str = subject
    obs = observation_from_alert(rule_id, str(reason or ""), pid=trusted_pid, exe=exe_str)
    if obs is None:
        return None
    executed: set[tuple[str, int]] = set()
    if rule_id in _DESKTOP_CUES:
        _execute_desktop_cue(monitor, rule_id, obs.pid)
        executed.add((rule_id, obs.pid))
    verdict = mesh.ingest(obs)
    should_freeze = obs.telemetry_loss or (obs.hard_invariant and obs.plane == PLANE_INTEGRITY) or any(
        c.cue_kind == CUE_FREEZE_LEARNERS for c in verdict.cues
    )
    if should_freeze and hasattr(monitor, "lost_evidence"):
        monitor.lost_evidence()
    for cue in verdict.cues:
        if cue.cue_kind in _DESKTOP_CUES:
            ckey = (cue.cue_kind, cue.target_pid)
            if ckey not in executed:
                _execute_desktop_cue(monitor, cue.cue_kind, cue.target_pid)
                executed.add(ckey)
        elif cue.cue_kind in (CUE_WALL_EGRESS_SCRUTINY, CUE_WALL_EGRESS_HOLD, CUE_WALL_WATCH_IOC):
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


def status_snapshot(mesh: HearthMeshEngine | None) -> dict[str, Any]:
    """Return compact redacted status dict for monitor status.json publication."""
    if mesh is None:
        return {"active": False, "mode": "off"}
    return {
        "active": mesh.mode != "off",
        "mode": mesh.mode,
        "power": mesh.power,
        **mesh.stats(),
    }


__all__ = [
    "HearthMeshEngine",
    "MeshObservation",
    "CueCommand",
    "MeshVerdict",
    "keyed_token_u64",
    "parse_proc_start",
    "observation_from_alert",
    "sync_learning_state",
    "send_wall_cue_ipc",
    "configure_monitor_mesh",
    "scoped_heal_writable",
    "strip_volatile_status",
    "dispatch_monitor_signal",
    "status_snapshot",
    "redact_mesh_summary",
]
