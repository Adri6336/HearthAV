# SPDX-License-Identifier: GPL-2.0-only
"""HearthMesh v2 — Battery-Optimized Cross-Subsystem Cohesion Engine (Layer 2).

Unites HearthAV's 8 defense planes (`HearthShell`, `HearthProbe`/`HearthGate`,
`eBPF`/`hearth-fusion`, `HearthMem`, `HearthWall v2`, `Deception`, `HearthImmune`,
and `HearthBoot`/`CrossView`) with 100% algorithmic parity with the zero-unsafe
Rust core (`hearth-fusion::mesh`):
  1. `CTEG-2` 4-key Causal Tactical Evidence Graph + `SessionCluster` (`64` hot +
     `64` cold, `16` bounded contribution records/cluster) for multi-process AI-APT
     swarm fusion with zero build-storm false positives.
  2. `OP-eFuse v2` within-plane directional shrinkage betting e-detectors
     (`PrecedenceRecord`), exact log-sum-exp convex subset mixture across planes,
     anchor-bounded `+-15%` per-rule calibrator (frozen under `learning_frozen`),
     and Confused-Deputy capability-envelope revocation.
  3. `EVSI-Cue v2` smooth thermal/SoC/C0-piggyback governor across all 9 cues,
     taint-conditioned `Spawn` hop attenuation (`0.90` vs `0.78`), and zero-PII
     HMAC-SHA256 cross-reboot checkpoints (`<= 32 KiB`) using `CLOCK_BOOTTIME`.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
import json
import math
from pathlib import Path
import threading
from typing import Any

from hearth_mesh_bridge import (
    CHECKPOINT_PAYLOAD_MAX, DeepProbeBudget, DeepProbeWorker, MeshPushWake,
    _BOOT_SALT, atomic_write_checkpoint, configure_monitor_mesh, dispatch_mesh_immune_response,
    dispatch_monitor_signal, dispatch_trap_immune_response, emit_hearthshell_intent, encode_checkpoint_envelope,
    handle_deep_probe_result, get_monitor_immune_lock, immune_close, immune_set,
    immune_set_prefs, keyed_token_u64, load_monitor_checkpoint,
    load_or_create_checkpoint_key, maybe_save_checkpoint, observation_from_alert,
    read_proc_start_ticks, recent_attributed_proc,
    safe_read_checkpoint, send_mesh_obs_ipc, send_wall_cue_ipc, status_snapshot,
    strip_volatile_status, sync_learning_state, verify_and_decode_checkpoint,
)
from hearth_mesh_rules import (
    AC_BUCKET_CAP, AC_REFILL_PER_SEC, BATTERY_BUCKET_CAP, BATTERY_REFILL_PER_SEC,
    BETA_FWD, BETA_REV, BRIDGE_SKEW_TOLERANCE_NS, CALIBRATOR_MAX,
    CALIBRATOR_MAX_SLOTS, CALIBRATOR_MIN, CAUSE_RING_SLOTS,
    CLUSTER_HIGH_SALIENCE_TACTICS, CLUSTER_TTL_NS, COALESCE_WINDOW_NS,
    CONFUSED_DEPUTY_ROLES, CUE_DECEPTION_ARM_LURE, CUE_DEEP_PROBE,
    CUE_FREEZE_LEARNERS, CUE_IMMUNE_PRE_SHADOW, CUE_MEM_INSPECT,
    CUE_PROBE_SCAN, CUE_TOKEN_COST, CUE_WALL_EGRESS_HOLD,
    CUE_WALL_EGRESS_SCRUTINY, CUE_WALL_WATCH_IOC, EMERGENCY_BUCKET_CAP_AC,
    EMERGENCY_BUCKET_CAP_BATTERY, EMERGENCY_REFILL_AC, EMERGENCY_REFILL_BATTERY,
    EMERGENCY_RESERVE_FLOOR_AC, EMERGENCY_RESERVE_FLOOR_BATTERY,
    ENTITY_CUE_COOLDOWN_NS, ESYS_PROTECTED_ROLES, GLOBAL_FREEZE_COOLDOWN_NS,
    HOP_ATTENUATION, ISSUED_NONCE_RING_SIZE, JIT_BENIGN_ROLES,
    MAX_CLUSTER_COLD, MAX_CLUSTER_CONTRIB_PER_PID, MAX_CLUSTER_HOT,
    MAX_CLUSTER_RECORDS, MAX_PLANE_E, MAX_SLOTS_PER_PLANE, ORDERED_PLANES,
    ORTHOGONAL_PLANES, PER_PLANE_LOG_CAP, PLANE_DECEPTION, PLANE_IMMUNE,
    PLANE_INTEGRITY, PLANE_INTENT, PLANE_KERNEL, PLANE_MEMORY, PLANE_NETWORK,
    PLANE_STATIC, ROLE_DISCOUNT, TAC_CREDENTIAL, TAC_DEFENSE_EVASION,
    TAC_EXECUTION, TAC_EXFIL_C2, TAC_IMPACT, TAC_INITIAL_ACCESS, TAC_LATERAL,
    TAC_PERSISTENCE, TAC_PRIV_ESC, TAC_RECON, TAINT_IO_URING,
    TAU_DECEPTION_SLOW_SECS, TAU_FAST_SECS,
    TAU_SLOW_SECS, TELEMETRY_LOSS_RECOVERY_NS, UNVERIFIED_PID_TTL_NS,
    VALID_EDGE_KINDS, VALID_MESH_MODES, VALID_POWER_PROFILES, VALID_TACTICS,
    CueCommand, MeshObservation, MeshVerdict, PowerTelemetry, _sanitize_temp, apply_ai_cadence_boost, can_grant_esys,
    classify_verified_benign_role, compute_deep_probe_voi, compute_evsi_cue,
    convex_mixture_log_e, detect_mesh_power_profile, eval_cluster_summary,
    find_pid_entities, find_spawn_parent,
    has_strong_prior_tactic, hop_attenuation_for_taint, is_forward_tactic_pair,
    mesh_boottime_ns, mode_thresholds, read_verified_proc_exe,
    redact_mesh_summary, repoint_pid_indices, restore_discounted_entity_evidence,
    sanitize_e_value, sanitize_raw_benign_role, sanitize_u64, sanitize_unit,
    sanitize_unit_opt, scoped_heal_writable, should_emit_deep_probe,
    should_revoke_benign_discount,
)

MAX_COLD_ENTITIES = 176
MAX_LATCH_ENTITIES = 256
MAX_PID_INDEX_COLD = 512
MAX_PID_INDEX_LATCH = 256
MAX_PIDS_PER_LATCHED_LINEAGE = 16
MAX_ESYS_EXEC_PROVENANCE = 64
MAX_NON_ESYS_EXEC_PROVENANCE = 192
INODE_BRIDGE_TTL_NS = 86_400_000_000_000
CLIPBOARD_BRIDGE_TTL_NS = 120_000_000_000
PEER_BRIDGE_TTL_NS = 300_000_000_000
_ORDERED_PLANES = ORDERED_PLANES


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


def _read_proc_exe(pid: int) -> str:
    """Read /proc/<pid>/exe verified as a root-owned non-writable regular file."""
    return read_verified_proc_exe(pid)


def _dual_scale_decay(
    peak_e: float, last_ts_ns: int, now_ns: int, *, tau_slow: float = TAU_SLOW_SECS
) -> float:
    if peak_e <= 1.0:
        return 1.0
    if last_ts_ns <= 0 or now_ns <= last_ts_ns:
        return max(peak_e, 1.0)
    dt_s = (now_ns - last_ts_ns) * 1e-9
    val = max(
        1.0 + (peak_e - 1.0) * math.exp(-dt_s / TAU_FAST_SECS),
        1.0 + (peak_e - 1.0) * math.exp(-dt_s / tau_slow),
        1.0,
    )
    return 1.0 if val <= 1.05 else val


@dataclass
class _PrecedenceRecord:
    """Compact per-plane kill-chain transition tracker for OP-eFuse v2."""

    seen_tactics: set[str] = field(default_factory=set)
    last_tactic: str = ""
    last_tac_ts_ns: int = 0
    fwd_pairs: int = 0
    rev_pairs: int = 0

    def record(self, tactic: str, ts_ns: int) -> None:
        if tactic not in VALID_TACTICS or ts_ns <= 0:
            return
        if self.last_tactic and self.last_tactic != tactic and ts_ns > self.last_tac_ts_ns:
            if (ts_ns - self.last_tac_ts_ns) * 1e-9 <= TAU_SLOW_SECS:
                if is_forward_tactic_pair(self.last_tactic, tactic):
                    self.fwd_pairs = min(self.fwd_pairs + 1, 255)
                else:
                    self.rev_pairs = min(self.rev_pairs + 1, 255)
        self.seen_tactics.add(tactic)
        if ts_ns >= self.last_tac_ts_ns:
            self.last_tactic = tactic
            self.last_tac_ts_ns = ts_ns


@dataclass
class _CauseSlot:
    cause_key: int
    peak_e: float
    last_ts_ns: int
    seq: int
    plane: str
    tactics: set[str] = field(default_factory=set)
    primary_tactic: str = ""

    def effective_e(self, now_ns: int) -> float:
        if self.cause_key <= 0 or self.peak_e <= 1.0:
            return 1.0
        tau = TAU_DECEPTION_SLOW_SECS if self.plane == PLANE_DECEPTION else TAU_SLOW_SECS
        return _dual_scale_decay(self.peak_e, self.last_ts_ns, now_ns, tau_slow=tau)


@dataclass
class _PlaneEvidence:
    """Exact-f64 unkeyed (cause_key == 0) plane accumulator."""

    fast_e: float = 1.0
    slow_e: float = 1.0
    last_ts_ns: int = 0
    tactics: set[str] = field(default_factory=set)

    def decay_to(self, now_ns: int, *, tau_slow: float = TAU_SLOW_SECS) -> None:
        if self.last_ts_ns <= 0 or now_ns <= self.last_ts_ns:
            return
        dt_s = (now_ns - self.last_ts_ns) * 1e-9
        if dt_s > 0.0:
            self.fast_e = 1.0 + (self.fast_e - 1.0) * math.exp(-dt_s / TAU_FAST_SECS)
            self.slow_e = 1.0 + (self.slow_e - 1.0) * math.exp(-dt_s / tau_slow)
            self.last_ts_ns = now_ns
            if self.fast_e <= 1.05 and self.slow_e <= 1.05:
                self.fast_e = self.slow_e = 1.0
                self.last_ts_ns = 0
                self.tactics.clear()

    def effective_e(self, now_ns: int, *, tau_slow: float = TAU_SLOW_SECS) -> float:
        if self.last_ts_ns <= 0:
            return 1.0
        if now_ns <= self.last_ts_ns:
            v = max(self.fast_e, self.slow_e, 1.0)
            return 1.0 if v <= 1.05 else v
        dt_s = (now_ns - self.last_ts_ns) * 1e-9
        val = max(
            1.0 + (self.fast_e - 1.0) * math.exp(-dt_s / TAU_FAST_SECS),
            1.0 + (self.slow_e - 1.0) * math.exp(-dt_s / tau_slow),
            1.0,
        )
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
    precedence: dict[str, _PrecedenceRecord] = field(default_factory=dict)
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
        unkeyed_e = 1.0
        tactics: set[str] = set()
        pe = self.planes.get(plane)
        if pe is not None:
            tau = TAU_DECEPTION_SLOW_SECS if plane == PLANE_DECEPTION else TAU_SLOW_SECS
            ev = pe.effective_e(now_ns, tau_slow=tau)
            if ev > 1.05:
                unkeyed_e = max(unkeyed_e, ev)
                if ev > 1.15:
                    tactics.update(pe.tactics)

        # Group keyed slots by primary tactic (same-tactic bursts merge via max).
        by_tactic: dict[str, tuple[float, int]] = {}
        for slot in self.cause_slots:
            if slot.cause_key <= 0 or slot.plane != plane:
                continue
            ev = slot.effective_e(now_ns)
            if ev <= 1.05:
                continue
            if ev > 1.15:
                tactics.update(slot.tactics)
            tac = slot.primary_tactic or (next(iter(sorted(slot.tactics)), ""))
            if not tac:
                unkeyed_e = max(unkeyed_e, ev)
                continue
            prev = by_tactic.get(tac)
            if prev is None:
                by_tactic[tac] = (ev, slot.last_ts_ns)
            else:
                by_tactic[tac] = (max(prev[0], ev), min(prev[1], slot.last_ts_ns))

        if not by_tactic:
            return unkeyed_e, tactics
        if len(by_tactic) == 1:
            single_e = next(iter(by_tactic.values()))[0]
            return max(unkeyed_e, single_e), tactics

        # Within-plane directional shrinkage betting e-detector across distinct sequential tactics.
        ordered = sorted(
            ((ts_ns, tac, ev) for tac, (ev, ts_ns) in by_tactic.items()),
            key=lambda item: (item[0], item[1]),
        )
        m_val = ordered[0][2]
        prev_ts, prev_tac, _ = ordered[0]
        for ts_ns, tac, ev in ordered[1:]:
            if tac and prev_tac and tac != prev_tac and ts_ns > prev_ts and (ts_ns - prev_ts) * 1e-9 <= TAU_SLOW_SECS:
                beta = BETA_FWD if is_forward_tactic_pair(prev_tac, tac) else BETA_REV
                step = max(1.0, m_val * (1.0 + beta * (min(ev, MAX_PLANE_E) - 1.0)))
                m_val = max(step, ev)
            else:
                m_val = max(m_val, ev)
            prev_ts = max(prev_ts, ts_ns)
            prev_tac = tac
        return max(unkeyed_e, m_val), tactics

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
class _ClusterRecord:
    cause_key: int
    pid: int
    plane: str
    tactic: str
    log_e: float
    ts_ns: int


@dataclass
class _SessionCluster:
    """Bounded multi-process AI-APT swarm correlation slot (DESIGN_CONTRACT §3)."""

    session_key: int
    last_seen_ns: int = 0
    latched: bool = False
    records: list[_ClusterRecord] = field(default_factory=list)
    last_suspect_pid: int = 0
    last_suspect_start_ns: int = 0
    last_suspect_lineage: int = 0

    @staticmethod
    def _eff_log_e(rec: _ClusterRecord, now_ns: int) -> float:
        if rec.pid == 0 or rec.ts_ns <= 0 or not math.isfinite(rec.log_e) or rec.log_e <= 0.0:
            return 0.0
        if now_ns <= rec.ts_ns:
            val = min(rec.log_e, MAX_CLUSTER_CONTRIB_PER_PID)
        else:
            dt_ns = now_ns - rec.ts_ns
            if dt_ns > CLUSTER_TTL_NS:
                return 0.0
            decayed = 1.0 + max(0.0, math.exp(min(rec.log_e, MAX_CLUSTER_CONTRIB_PER_PID)) - 1.0) * math.exp(
                -(dt_ns * 1e-9) / TAU_SLOW_SECS
            )
            val = math.log(decayed) if decayed > 1.0 else 0.0
        return 0.0 if val <= 0.05 else min(val, MAX_CLUSTER_CONTRIB_PER_PID)

    def _other_pid_used(self, skip_idx: int, pid: int, ts_ns: int) -> float:
        return sum(self._eff_log_e(r, ts_ns) for j, r in enumerate(self.records) if j != skip_idx and r.pid == pid)

    def _touch_meta(self, pid: int, start_ns: int, lineage_id: int, ts_ns: int) -> None:
        self.last_seen_ns = max(self.last_seen_ns, ts_ns)
        self.last_suspect_pid, self.last_suspect_start_ns, self.last_suspect_lineage = pid, start_ns, lineage_id

    def prune(self, now_ns: int) -> None:
        self.records = [rec for rec in self.records if self._eff_log_e(rec, now_ns) > 0.05]

    def record(self, cause_key: int, pid: int, start_ns: int, lineage_id: int, plane: str, tactic: str, e_eff: float, ts_ns: int) -> None:
        self.prune(ts_ns)
        if tactic not in CLUSTER_HIGH_SALIENCE_TACTICS or not math.isfinite(e_eff) or e_eff < 2.2 or pid <= 1:
            return
        log_e = min(math.log(max(e_eff, 1.0)), MAX_CLUSTER_CONTRIB_PER_PID)
        if cause_key > 0:
            for idx, rec in enumerate(self.records):
                if rec.cause_key == cause_key:
                    capped = min(log_e, max(0.0, MAX_CLUSTER_CONTRIB_PER_PID - self._other_pid_used(idx, pid, ts_ns)))
                    if capped > rec.log_e:
                        self.records[idx] = _ClusterRecord(cause_key, pid, plane, tactic, capped, ts_ns)
                        self._touch_meta(pid, start_ns, lineage_id, ts_ns)
                    return
        room = MAX_CLUSTER_CONTRIB_PER_PID - self._other_pid_used(-1, pid, ts_ns)
        if room <= 0.02:
            for idx, rec in enumerate(self.records):
                if rec.pid == pid and rec.plane == plane and rec.tactic == tactic:
                    capped = min(log_e, max(0.0, MAX_CLUSTER_CONTRIB_PER_PID - self._other_pid_used(idx, pid, ts_ns)))
                    if capped > rec.log_e:
                        self.records[idx] = _ClusterRecord(cause_key, pid, plane, tactic, capped, ts_ns)
                        self._touch_meta(pid, start_ns, lineage_id, ts_ns)
                    return
            return
        bounded_log_e = min(log_e, room)
        entry = _ClusterRecord(cause_key, pid, plane, tactic, bounded_log_e, ts_ns)
        if len(self.records) < MAX_CLUSTER_RECORDS:
            self.records.append(entry)
        else:
            victim_idx = min(range(len(self.records)), key=lambda i: (self._eff_log_e(self.records[i], ts_ns), self.records[i].ts_ns))
            if bounded_log_e <= self._eff_log_e(self.records[victim_idx], ts_ns):
                return
            self.records[victim_idx] = entry
        self._touch_meta(pid, start_ns, lineage_id, ts_ns)

    def summary(self, now_ns: int) -> tuple[float, int, int, int, tuple[str, ...]]:
        self.prune(now_ns)
        return eval_cluster_summary(self.records, lambda r: self._eff_log_e(r, now_ns))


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
        return self._hot.get(key) or self._cold.get(key)

    def insert(self, key: int, entry: _BridgeEntry, now_ns: int) -> None:
        if entry.e_val >= self._hot_thresh:
            self._cold.pop(key, None)
            if key in self._hot or len(self._hot) < self._hot_cap:
                self._hot[key] = entry
                return
            victim_k = min(
                self._hot,
                key=lambda k: (
                    0 if max(0, now_ns - self._hot[k].ts_ns) > self._ttl_ns else 1,
                    self._hot[k].e_val,
                    self._hot[k].ts_ns,
                    k,
                ),
            )
            victim = self._hot[victim_k]
            if max(0, now_ns - victim.ts_ns) > self._ttl_ns or entry.e_val >= victim.e_val:
                del self._hot[victim_k]
                self._hot[key] = entry
                return
        elif key in self._hot:
            return
        self._cold[key] = entry
        self._cold.move_to_end(key)
        while len(self._cold) > self._cold_cap:
            self._cold.popitem(last=False)


class HearthMeshEngine:
    """Thread-safe, fixed-RAM HearthMesh v2 cross-subsystem cohesion engine."""

    def __init__(self, *, mode: str = "shadow", power: str | None = None) -> None:
        self._lock = threading.RLock()
        self._mode = mode if mode in VALID_MESH_MODES else "shadow"
        resolved_power = power if power in VALID_POWER_PROFILES else detect_mesh_power_profile()
        self._power = resolved_power
        self._telemetry = PowerTelemetry(
            on_ac=(resolved_power == "ac"),
            soc_frac=1.0 if resolved_power == "ac" else 0.80,
        )
        self._cold: OrderedDict[int, _EntityState] = OrderedDict()
        self._desktop: OrderedDict[int, _EntityState] = OrderedDict()
        self._latch: dict[int, _EntityState] = {}
        self._clusters_cold: OrderedDict[int, _SessionCluster] = OrderedDict()
        self._clusters_hot: dict[int, _SessionCluster] = {}
        self._calibrator: OrderedDict[int, float] = OrderedDict()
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

    @property
    def cluster_count(self) -> int:
        with self._lock:
            return len(self._clusters_hot) + len(self._clusters_cold)

    def power_telemetry(self) -> PowerTelemetry:
        with self._lock:
            return self._telemetry

    def set_power_telemetry(self, telemetry: PowerTelemetry) -> None:
        with self._lock:
            on_ac = bool(telemetry.on_ac)
            soc = sanitize_unit(telemetry.soc_frac, 1.0 if on_ac else 0.80)
            self._telemetry = PowerTelemetry(
                on_ac=on_ac,
                soc_frac=soc,
                cpu_temp_c=_sanitize_temp(telemetry.cpu_temp_c, 45.0, hi=120.0),
                nvme_temp_c=_sanitize_temp(telemetry.nvme_temp_c, 38.0, hi=110.0),
                c0_piggyback=bool(telemetry.c0_piggyback),
            )
            self._power = "ac" if on_ac else "battery"
            cap = BATTERY_BUCKET_CAP if not on_ac else AC_BUCKET_CAP
            ecap = EMERGENCY_BUCKET_CAP_BATTERY if not on_ac else EMERGENCY_BUCKET_CAP_AC
            self._tokens = min(self._tokens, cap)
            self._emergency_tokens = min(self._emergency_tokens, ecap)

    def set_mode(self, mode: str) -> None:
        with self._lock:
            if mode not in VALID_MESH_MODES:
                return
            self._mode = mode
            if mode in ("off", "shadow"):
                self._clipboard_bridge.clear()
                self._corroborated_pids.clear()
                if mode == "off":
                    self._clusters_hot.clear()
                    self._clusters_cold.clear()

    def set_power(self, power: str) -> None:
        with self._lock:
            if power not in VALID_POWER_PROFILES:
                return
            self._power = power
            on_ac = power == "ac"
            if self._telemetry.on_ac != on_ac:
                self._telemetry = PowerTelemetry(
                    on_ac=on_ac,
                    soc_frac=1.0 if on_ac else min(self._telemetry.soc_frac, 0.80),
                    cpu_temp_c=self._telemetry.cpu_temp_c,
                    nvme_temp_c=self._telemetry.nvme_temp_c,
                    c0_piggyback=self._telemetry.c0_piggyback,
                )
            cap = BATTERY_BUCKET_CAP if power == "battery" else AC_BUCKET_CAP
            ecap = EMERGENCY_BUCKET_CAP_BATTERY if power == "battery" else EMERGENCY_BUCKET_CAP_AC
            self._tokens = min(self._tokens, cap)
            self._emergency_tokens = min(self._emergency_tokens, ecap)

    def _update_calibrator(self, rule_slot: int, factor: float) -> float:
        slot = int(rule_slot) % CALIBRATOR_MAX_SLOTS
        if self.learning_frozen:
            return self._calibrator.get(slot, 1.0)
        cur = self._calibrator.get(slot, 1.0)
        nxt = min(max(cur * factor, CALIBRATOR_MIN), CALIBRATOR_MAX)
        self._calibrator[slot] = nxt
        self._calibrator.move_to_end(slot)
        while len(self._calibrator) > CALIBRATOR_MAX_SLOTS:
            self._calibrator.popitem(last=False)
        return nxt

    def record_benign_feedback(self, rule_slot: int, ts_ns: int = 0) -> float:
        """Anchor-bounded benign feedback (no-op whenever learning_frozen == True)."""
        del ts_ns
        with self._lock:
            return self._update_calibrator(rule_slot, 0.99)

    def record_confirmed_tp(self, rule_slot: int, ts_ns: int = 0) -> float:
        """Anchor-bounded confirmed-TP feedback (no-op whenever learning_frozen == True)."""
        del ts_ns
        with self._lock:
            return self._update_calibrator(rule_slot, 1.01)

    def rule_multiplier(self, rule_slot: int) -> float:
        with self._lock:
            slot = int(rule_slot) % CALIBRATOR_MAX_SLOTS
            return self._calibrator.get(slot, 1.0)

    def resume_learning(self) -> None:
        with self._lock:
            if not self._hard_integrity_frozen:
                self._learning_frozen = False
                self._loss_started_ns = 0

    def force_resume_after_integrity_reset(self) -> None:
        with self._lock:
            self._learning_frozen = False
            self._hard_integrity_frozen = False
            self._loss_started_ns = 0

    def register_exec_role(self, pid: int, start_ns: int, verified_path: str) -> None:
        if pid <= 0:
            return
        role = classify_verified_benign_role(verified_path)
        pk = (pid, start_ns)
        with self._lock:
            sk = self._synthetic_pid_key(pid, start_ns)
            ents = find_pid_entities(
                pid, start_ns, sk, self._pid_index_latch, self._pid_index_cold, self._latch, self._cold
            )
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
        if pid <= 0:
            return
        pk = (pid, start_ns)
        with self._lock:
            self._esys_exec_roles.pop(pk, None)
            self._exec_roles.pop(pk, None)
            if pid == 1:
                return
            sk = self._synthetic_pid_key(pid, start_ns)
            for ent in find_pid_entities(
                pid, start_ns, sk, self._pid_index_latch, self._pid_index_cold, self._latch, self._cold
            ):
                if ent.last_pid == pid and ent.last_start_ns == start_ns:
                    ent.esys_protected = False
                    ent.benign_role = ""

    def _lookup_exec_role(self, pid: int, start_ns: int) -> str:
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
        if pid <= 1 or self._mode not in ("adaptive", "strict"):
            return False
        now = now_ns if now_ns is not None else mesh_boottime_ns()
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
                "cold_entities": len(self._cold) + len(self._desktop),
                "latch_entities": len(self._latch),
                "clusters": len(self._clusters_hot) + len(self._clusters_cold),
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
        ts_ns = sanitize_u64(raw.get("ts_ns", 0))
        if self._last_global_ts > 0 and ts_ns > self._last_global_ts + 86_400_000_000_000:
            ts_ns = self._last_global_ts
        role = "" if pid != 1 else sanitize_raw_benign_role(raw.get("benign_role", ""), pid)
        ev, tf = apply_ai_cadence_boost(plane, tactic, sanitize_e_value(raw.get("e_value", 1.0)), sanitize_u64(raw.get("taint_flags", 0), maximum=0xFFFF_FFFF), raw.get("factors"))
        obs = MeshObservation(
            ts_ns=ts_ns,
            plane=plane,
            tactic=tactic,
            e_value=ev,
            pid=pid,
            start_ns=sanitize_u64(raw.get("start_ns", 0)),
            lineage_id=sanitize_u64(raw.get("lineage_id", 0)),
            artifact_ino=sanitize_u64(raw.get("artifact_ino", 0)),
            peer_hash=sanitize_u64(raw.get("peer_hash", 0)),
            cause_key=sanitize_u64(raw.get("cause_key", 0)),
            edge_kind=edge,
            target_lineage=sanitize_u64(raw.get("target_lineage", 0)),
            benign_role=role,
            hard_invariant=False,
            verified_trap=False,
            cue_nonce=sanitize_u64(raw.get("cue_nonce", 0)),
            independent_physical=bool(raw.get("independent_physical", True)),
            telemetry_loss=False,
            epistemic_u=sanitize_unit_opt(raw.get("epistemic_u", -1.0)),
            delta_u_exp=sanitize_unit_opt(raw.get("delta_u_exp", -1.0)),
            dissonance=sanitize_unit(raw.get("dissonance", 0.0), 0.0),
            session_key=sanitize_u64(raw.get("session_key", 0)),
            taint_flags=tf,
            out_of_envelope=bool(raw.get("out_of_envelope", False)),
        )
        return self.ingest(obs) if pid != 0 else self._ingest_desktop(obs)

    def _store_desktop(self, ent: _EntityState) -> None:
        if len(self._cold) + len(self._desktop) >= MAX_COLD_ENTITIES:
            if not self._desktop:
                return
            self._desktop.pop(min(self._desktop, key=lambda k: self._desktop[k].last_seen_ns), None)
        self._desktop[ent.entity_key] = ent

    def _ingest_desktop(self, obs: MeshObservation) -> MeshVerdict:
        with self._lock:
            self._total_events += 1
            if self._mode == "off":
                return MeshVerdict(skipped_fastpath=True, learning_frozen=self.learning_frozen)
            raw_ts = obs.ts_ns if obs.ts_ns > 0 else max(self._last_global_ts, 1)
            self._last_global_ts = max(raw_ts, self._last_global_ts, 1)
            if not obs.independent_physical:
                self._fastpath_skipped += 1
                return MeshVerdict(rule_id="mesh.echo_rejected", skipped_fastpath=True, learning_frozen=self.learning_frozen)
            e_raw = sanitize_e_value(obs.e_value)
            if e_raw <= 1.25 and not obs.hard_invariant and obs.edge_kind in ("", "none") and not obs.telemetry_loss and not obs.out_of_envelope:
                self._fastpath_skipped += 1
                return MeshVerdict(skipped_fastpath=True, learning_frozen=self.learning_frozen)
            ekey, _ = self._resolve_entity_key(obs, raw_ts)
            if ekey == 0:
                self._fastpath_skipped += 1
                return MeshVerdict(skipped_fastpath=True, learning_frozen=self.learning_frozen)
            ent = self._desktop.pop(ekey, None) or _EntityState(entity_key=ekey, last_seen_ns=raw_ts)
            ent_ts = max(raw_ts, ent.last_seen_ns, 1)
            role, obs_has_role, third_plane, confused_deputy, pre_lt2 = self._resolve_roles_and_revocation(obs, ent, e_raw, ent_ts)
            exempt = obs.plane == PLANE_INTEGRITY or role not in ROLE_DISCOUNT or ent.discount_revoked or third_plane
            e_base = (1.0 + max(0.0, e_raw - 1.0) * ROLE_DISCOUNT[role]) if (not exempt and (obs_has_role or pre_lt2)) else e_raw
            mult = self._calibrator.get(_ORDERED_PLANES.index(obs.plane), 1.0) if e_base > 1.0 and obs.plane in _ORDERED_PLANES else 1.0
            e_eff = (1.0 + (e_base - 1.0) * min(max(mult, CALIBRATOR_MIN), CALIBRATOR_MAX)) if e_base > 1.0 else e_base
            obs_tacs = {obs.tactic} if math.isfinite(e_eff) and min(e_eff, MAX_PLANE_E) >= 2.2 else set()
            self._merge_plane_tactics(ent, obs.plane, e_eff, ent_ts, obs.cause_key, obs_tacs, primary_tactic=obs.tactic)
            log_e, active_planes, n_tactics = self._compute_fusion(ent, ent_ts)
            lvl, rule_id = self._select_response(ent, log_e, active_planes)
            if confused_deputy and self._mode in ("adaptive", "strict") and not ent.esys_protected and lvl < 2:
                lvl, rule_id = 2, "mesh.r2_defensive_prep"
            ent.active_planes_cached = len(active_planes)
            ent.peak_log_e_q = max(ent.peak_log_e_q, int(min(max(log_e, 0.0), 60.0) * 1000.0))
            self._store_desktop(ent)
            return MeshVerdict(response_level=lvl, log_e_total=round(log_e, 4), active_planes=active_planes, tactic_count=n_tactics, rule_id=rule_id, cues=(), learning_frozen=self.learning_frozen)

    @staticmethod
    def _bridge_ts_valid(raw_ts: int, src_ts: int, ttl_ns: int) -> bool:
        return (raw_ts + BRIDGE_SKEW_TOLERANCE_NS >= src_ts) and (max(0, raw_ts - src_ts) <= ttl_ns)

    @staticmethod
    def _synthetic_pid_key(pid: int, start_ns: int) -> int:
        mask64 = 0xFFFF_FFFF_FFFF_FFFF
        h = (((pid & 0xFFFF_FFFF) * 0x9E37_79B9_7F4A_7C15) & mask64) ^ (
            ((start_ns & mask64) * 0xBF58_476D_1CE4_E5B9) & mask64
        )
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
            and (
                dst.last_pid == 1
                or dst.esys_protected
                or (not dst.latched and dst.active_planes_cached == 0 and not dst.discount_revoked)
            )
        ):
            dst.esys_protected = dst.esys_protected or src.esys_protected
        dst.discount_revoked = dst.discount_revoked or src.discount_revoked
        dst.hard_integrity = dst.hard_integrity or src.hard_integrity
        dst.hard_canary = dst.hard_canary or src.hard_canary
        if not dst.benign_role and src.benign_role:
            dst.benign_role = src.benign_role
        for ck, s_ts in src.last_cue_ts.items():
            dst.last_cue_ts[ck] = max(dst.last_cue_ts.get(ck, 0), s_ts)
        for p_name, pe in src.planes.items():
            tau = TAU_DECEPTION_SLOW_SECS if p_name == PLANE_DECEPTION else TAU_SLOW_SECS
            ev_val = pe.effective_e(merge_ts, tau_slow=tau)
            if ev_val > 1.05:
                self._merge_plane_tactics(dst, p_name, ev_val, merge_ts, 0, set(pe.tactics))
        for slot in src.cause_slots:
            if slot.cause_key > 0 and slot.effective_e(merge_ts) > 1.05:
                self._merge_plane_tactics(
                    dst, slot.plane, slot.peak_e, slot.last_ts_ns or merge_ts, slot.cause_key,
                    set(slot.tactics), primary_tactic=slot.primary_tactic,
                )
        return merge_ts

    def _pin_latched_pid(self, pk: tuple[int, int], entity_key: int, owner_prio: tuple[int, int]) -> None:
        self._pid_latch_seq += 1
        seq = self._pid_latch_seq
        if pk in self._pid_index_latch:
            self._pid_index_latch[pk] = (entity_key, seq)
            return
        lin_entries = [
            (s, k) for k, (ek, s) in self._pid_index_latch.items() if ek == entity_key
        ]
        if len(lin_entries) >= MAX_PIDS_PER_LATCHED_LINEAGE:
            self._pid_index_latch.pop(min(lin_entries)[1], None)
        if len(self._pid_index_latch) >= MAX_PID_INDEX_LATCH:
            for sk in [k for k, (ek, _) in self._pid_index_latch.items() if ek != entity_key and ek not in self._latch]:
                self._pid_index_latch.pop(sk, None)
        if len(self._pid_index_latch) >= MAX_PID_INDEX_LATCH:
            def _rank(k: tuple[int, int]) -> tuple[int, int, int, tuple[int, int]]:
                ek, s = self._pid_index_latch[k]
                if ek == entity_key:
                    return (owner_prio[0], owner_prio[1], s, k)
                owner = self._latch.get(ek)
                lp = owner.latch_priority() if owner is not None else (0, 0, 0)
                return (lp[0], lp[1], s, k)

            victim_k = min(self._pid_index_latch, key=_rank)
            vr = _rank(victim_k)
            if owner_prio[0] > vr[0] or (owner_prio[0] == vr[0] and owner_prio[1] >= vr[1]):
                self._pid_index_latch.pop(victim_k, None)
            else:
                return
        self._pid_index_latch[pk] = (entity_key, seq)

    def _resolve_entity_key(self, obs: MeshObservation, raw_ts: int) -> tuple[int, bool]:
        if obs.lineage_id > 0:
            if obs.pid > 0:
                pk = (obs.pid, obs.start_ns)
                le = self._pid_index_latch.get(pk)
                ce = self._pid_index_cold.get(pk)
                prev_key = le[0] if le is not None else (ce[0] if ce is not None else None)
                if prev_key is not None and prev_key != obs.lineage_id:
                    old_ent = self._latch.pop(prev_key, None) or self._cold.pop(prev_key, None)
                    if old_ent is not None:
                        if old_ent.is_synthetic:
                            self._pid_index_latch.pop(pk, None)
                            bare_expired = (
                                obs.start_ns == 0
                                and old_ent.last_start_ns == 0
                                and old_ent.last_seen_ns > 0
                                and max(0, raw_ts - old_ent.last_seen_ns) > UNVERIFIED_PID_TTL_NS
                            )
                            if not bare_expired:
                                target = self._take_or_create(obs.lineage_id, raw_ts, False)
                                merge_ts = self._merge_entity_into(old_ent, target, raw_ts)
                                le_val, ap, _ = self._compute_fusion(target, merge_ts)
                                target.active_planes_cached = len(ap)
                                target.peak_log_e_q = max(
                                    target.peak_log_e_q, int(min(max(le_val, 0.0), 60.0) * 1000.0)
                                )
                                promote = (
                                    target.latched
                                    or old_ent.latched
                                    or le_val >= mode_thresholds(self._mode)[0]
                                    or target.hard_integrity
                                    or target.hard_canary
                                )
                                self._store_entity(target, promote)
                        elif obs.start_ns > 0:
                            inc = self._latch.pop(obs.lineage_id, None) or self._cold.pop(obs.lineage_id, None)
                            promote = old_ent.latched
                            if inc is not None:
                                merge_ts = self._merge_entity_into(inc, old_ent, raw_ts)
                                le_val, ap, _ = self._compute_fusion(old_ent, merge_ts)
                                old_ent.active_planes_cached = len(ap)
                                old_ent.peak_log_e_q = max(
                                    old_ent.peak_log_e_q, int(min(max(le_val, 0.0), 60.0) * 1000.0)
                                )
                                promote = (
                                    promote
                                    or inc.latched
                                    or le_val >= mode_thresholds(self._mode)[0]
                                    or old_ent.hard_integrity
                                    or old_ent.hard_canary
                                )
                                repoint_pid_indices(
                                    self._pid_index_cold, self._pid_index_latch, obs.lineage_id, prev_key
                                )
                            self._store_entity(old_ent, promote)
                            self._push_pid_cold(pk, prev_key, False)
                            latched_ent = self._latch.get(prev_key)
                            if latched_ent is not None:
                                lp = latched_ent.latch_priority()
                                self._pin_latched_pid(pk, prev_key, (lp[0], lp[1]))
                            return prev_key, False
                        else:
                            self._store_entity(old_ent, False)
                self._push_pid_cold(pk, obs.lineage_id, False)
                latched_ent = self._latch.get(obs.lineage_id)
                if latched_ent is not None:
                    lp = latched_ent.latch_priority()
                    self._pin_latched_pid(pk, obs.lineage_id, (lp[0], lp[1]))
            return obs.lineage_id, False
        if obs.pid > 0:
            return self._resolve_bare_pid(obs.pid, obs.start_ns, raw_ts)
        if obs.peer_hash > 0:
            return 0x7000_0000_0000_0000 | (obs.peer_hash & 0x0FFF_FFFF_FFFF_FFFF), False
        if obs.artifact_ino > 0:
            return 0x6000_0000_0000_0000 | (obs.artifact_ino & 0x0FFF_FFFF_FFFF_FFFF), False
        if obs.hard_invariant and obs.plane == PLANE_INTEGRITY:
            return 0x7FFF_FFFF_FFFF_FFFF, False
        return 0, False

    def _push_pid_cold(self, pk: tuple[int, int], key: int, is_synth: bool) -> None:
        self._pid_index_cold[pk] = (key, is_synth)
        self._pid_index_cold.move_to_end(pk)
        while len(self._pid_index_cold) > MAX_PID_INDEX_COLD:
            self._pid_index_cold.popitem(last=False)

    def _bare_expired(self, ent_ref: _EntityState | None, pid: int, raw_ts: int) -> bool:
        return (
            ent_ref is None
            or ent_ref.last_seen_ns == 0
            or ent_ref.last_pid != pid
            or ent_ref.last_start_ns != 0
            or max(0, raw_ts - ent_ref.last_seen_ns) > UNVERIFIED_PID_TTL_NS
        )

    def _resolve_bare_pid(self, pid: int, start_ns: int, raw_ts: int) -> tuple[int, bool]:
        pk = (pid, start_ns)
        le = self._pid_index_latch.get(pk)
        if le is not None:
            existing = le[0]
            ent_ref = self._latch.get(existing)
            if start_ns == 0 and self._bare_expired(ent_ref, pid, raw_ts):
                was_synth = ent_ref is not None and ent_ref.is_synthetic
                self._pid_index_latch.pop(pk, None)
                self._pid_index_cold.pop(pk, None)
                if was_synth:
                    self._latch.pop(existing, None)
                    self._cold.pop(existing, None)
            else:
                return existing, (ent_ref.is_synthetic if ent_ref is not None else False)
        ce = self._pid_index_cold.get(pk)
        if ce is not None:
            existing, was_synth = ce
            if start_ns == 0:
                ent_ref = self._latch.get(existing) or self._cold.get(existing)
                if self._bare_expired(ent_ref, pid, raw_ts):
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
        synth = self._synthetic_pid_key(pid, start_ns)
        if start_ns == 0:
            s_ref = self._latch.get(synth) or self._cold.get(synth)
            if s_ref is not None and s_ref.is_synthetic and (
                s_ref.last_seen_ns == 0 or max(0, raw_ts - s_ref.last_seen_ns) > UNVERIFIED_PID_TTL_NS
            ):
                self._latch.pop(synth, None)
                self._cold.pop(synth, None)
        self._push_pid_cold(pk, synth, True)
        return synth, True

    def _take_or_create(self, key: int, mono_ts: int, is_synth: bool) -> _EntityState:
        ent = self._latch.pop(key, None) or self._cold.pop(key, None)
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
                victim_k = min(self._latch, key=lambda k: (self._latch[k].latch_priority(), k))
                vp = self._latch[victim_k].latch_priority()
                if new_prio[0] > vp[0] or (new_prio[0] == vp[0] and new_prio[1] >= vp[1]):
                    evicted = self._latch.pop(victim_k)
                    for dpk in [pk for pk, (ek, _) in self._pid_index_latch.items() if ek == evicted.entity_key]:
                        self._pid_index_latch.pop(dpk, None)
                else:
                    ent.latched = False
                    self._push_cold(ent)
                    return
            self._latch[key] = ent
            if ent.last_pid > 0:
                lp = ent.latch_priority()
                self._pin_latched_pid((ent.last_pid, ent.last_start_ns), key, (lp[0], lp[1]))
        else:
            self._push_cold(ent)

    def _push_cold(self, ent: _EntityState) -> None:
        while len(self._cold) + len(self._desktop) >= MAX_COLD_ENTITIES and self._desktop:
            self._desktop.pop(min(self._desktop, key=lambda k: self._desktop[k].last_seen_ns), None)
        self._cold[ent.entity_key] = ent
        self._cold.move_to_end(ent.entity_key)
        while len(self._cold) > MAX_COLD_ENTITIES:
            self._cold.popitem(last=False)

    def _merge_plane(
        self, ent: _EntityState, plane: str, e_eff: float, mono_ts: int, cause_key: int, tactic: str
    ) -> None:
        tset = {tactic} if (math.isfinite(e_eff) and min(e_eff, MAX_PLANE_E) >= 2.2) else set()
        self._merge_plane_tactics(ent, plane, e_eff, mono_ts, cause_key, tset, primary_tactic=tactic)

    def _merge_plane_tactics(
        self,
        ent: _EntityState,
        plane: str,
        e_eff: float,
        mono_ts: int,
        cause_key: int,
        tactics: set[str],
        *,
        primary_tactic: str = "",
    ) -> None:
        if not math.isfinite(e_eff) or e_eff <= 1.0:
            return
        e_clamped = min(e_eff, MAX_PLANE_E)
        eff_tactics = set(tactics) if e_clamped >= 1.75 else set()
        ptac = primary_tactic if (primary_tactic in VALID_TACTICS and e_clamped >= 1.75) else (
            next(iter(sorted(eff_tactics)), "")
        )
        if ptac:
            ent.precedence.setdefault(plane, _PrecedenceRecord()).record(ptac, mono_ts)

        if cause_key <= 0:
            pe = ent.planes.setdefault(plane, _PlaneEvidence())
            pe.decay_to(mono_ts, tau_slow=(TAU_DECEPTION_SLOW_SECS if plane == PLANE_DECEPTION else TAU_SLOW_SECS))
            if pe.last_ts_ns == 0:
                pe.fast_e = pe.slow_e = e_clamped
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
            if slot.plane == plane or (slot.plane != PLANE_KERNEL and plane == PLANE_KERNEL):
                slot.peak_e = e_clamped
                slot.last_ts_ns = mono_ts
                slot.seq = next_seq
                slot.tactics |= eff_tactics
                if ptac:
                    slot.primary_tactic = ptac
            else:
                dest_live, dest_victim = self._plane_quota_victim(ent, plane, mono_ts)
                if dest_live >= MAX_SLOTS_PER_PLANE:
                    if dest_victim is not None and e_clamped > dest_victim[1]:
                        ent.cause_slots[dest_victim[0]] = _CauseSlot(0, 0.0, 0, 0, "")
                        slot.plane, slot.peak_e, slot.last_ts_ns = plane, e_clamped, mono_ts
                        slot.tactics, slot.primary_tactic, slot.seq = eff_tactics, ptac, next_seq
                else:
                    slot.plane, slot.peak_e, slot.last_ts_ns = plane, e_clamped, mono_ts
                    slot.tactics, slot.primary_tactic, slot.seq = eff_tactics, ptac, next_seq
            return

        plane_live, plane_victim = self._plane_quota_victim(ent, plane, mono_ts)
        empty_idx = next(
            (i for i, s in enumerate(ent.cause_slots) if s.cause_key <= 0 or s.effective_e(mono_ts) <= 1.05),
            None,
        )
        new_slot = _CauseSlot(cause_key, e_clamped, mono_ts, next_seq, plane, eff_tactics, ptac)
        if plane_live >= MAX_SLOTS_PER_PLANE:
            if plane_victim is not None and e_clamped > plane_victim[1]:
                ent.cause_slots[plane_victim[0]] = new_slot
            return
        if empty_idx is not None:
            ent.cause_slots[empty_idx] = new_slot
            return
        if len(ent.cause_slots) < CAUSE_RING_SLOTS:
            ent.cause_slots.append(new_slot)
            return
        victim_idx = min(
            range(len(ent.cause_slots)),
            key=lambda i: (
                ent.cause_slots[i].effective_e(mono_ts),
                ent.cause_slots[i].last_ts_ns,
                ent.cause_slots[i].seq,
            ),
        )
        if e_clamped > ent.cause_slots[victim_idx].effective_e(mono_ts):
            ent.cause_slots[victim_idx] = new_slot

    @staticmethod
    def _plane_quota_victim(ent: _EntityState, plane: str, mono_ts: int) -> tuple[int, tuple[int, float] | None]:
        live = 0
        victim_key: tuple[float, int, int] | None = None
        victim_idx: int | None = None
        victim_eff = float("inf")
        for idx, slot in enumerate(ent.cause_slots):
            if slot.cause_key > 0 and slot.plane == plane:
                eff = slot.effective_e(mono_ts)
                if eff > 1.05:
                    live += 1
                    rk = (eff, slot.last_ts_ns, slot.seq)
                    if victim_key is None or rk < victim_key:
                        victim_key, victim_idx, victim_eff = rk, idx, eff
        return live, (None if victim_idx is None else (victim_idx, victim_eff))

    def _apply_bridges(self, obs: MeshObservation, ent: _EntityState, e_eff: float, raw_ts: int, mono_ts: int) -> None:
        hop = hop_attenuation_for_taint(obs.taint_flags)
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
            parent = find_spawn_parent(
                obs.target_lineage, ent.entity_key, self._latch, self._cold,
                self._pid_index_latch, self._pid_index_cold,
            )
            if parent is not None:
                for p_name in _ORDERED_PLANES:
                    ev_val, ptactics = parent.plane_effective_e(p_name, mono_ts)
                    if ev_val > 1.5:
                        p_ck = parent.plane_dominant_cause(p_name, mono_ts)
                        self._merge_plane_tactics(ent, p_name, 1.0 + (ev_val - 1.0) * hop, mono_ts, p_ck, ptactics)

    def _compute_fusion_full(self, ent: _EntityState, mono_ts: int) -> tuple[float, tuple[str, ...], int, set[str]]:
        plane_e: dict[str, float] = {}
        active: list[str] = []
        live_tactics: set[str] = set()
        exempt: set[str] = set()
        for p_name in _ORDERED_PLANES:
            ev_val, ptactics = ent.plane_effective_e(p_name, mono_ts)
            if ev_val <= 1.15:
                continue
            live_tactics.update(ptactics)
            plane_e[p_name] = ev_val
            is_exempt = p_name == PLANE_INTEGRITY or (p_name == PLANE_DECEPTION and ent.hard_canary)
            if is_exempt:
                exempt.add(p_name)
            lp = math.log(ev_val) if is_exempt else min(math.log(ev_val), PER_PLANE_LOG_CAP)
            if lp >= 0.45:
                active.append(p_name)
        log_e = convex_mixture_log_e(plane_e, exempt_planes=frozenset(exempt))
        return log_e, tuple(sorted(active)), len(live_tactics), live_tactics

    def _compute_fusion(self, ent: _EntityState, mono_ts: int) -> tuple[float, tuple[str, ...], int]:
        log_e, active, n_tactics, _ = self._compute_fusion_full(ent, mono_ts)
        return log_e, active, n_tactics

    @staticmethod
    def _cluster_rank(cl: _SessionCluster, now_ns: int, mode_r3: float) -> tuple[bool, bool, int, int, int]:
        expired = max(0, now_ns - cl.last_seen_ns) > CLUSTER_TTL_NS
        c_log_e, c_planes, c_tacs, c_pids, _ = cl.summary(now_ns)
        is_esc = (not expired) and c_planes >= 2 and c_tacs >= 2 and c_pids >= 2 and c_log_e >= mode_r3
        log_e_q = int(min(max(c_log_e, 0.0), 60.0) * 1_000_000.0)
        # Lowest rank evicted first: expired, non-escalated, lowest log_e, oldest ts, lowest key (`RC-03`).
        return (not expired, is_esc, log_e_q, cl.last_seen_ns, cl.session_key)

    def _insert_cluster_cold(self, cl: _SessionCluster, now_ns: int) -> None:
        sk = cl.session_key
        if sk not in self._clusters_cold and len(self._clusters_cold) >= MAX_CLUSTER_COLD:
            victim = min(
                self._clusters_cold,
                key=lambda k: (
                    max(0, now_ns - self._clusters_cold[k].last_seen_ns) <= CLUSTER_TTL_NS,
                    self._clusters_cold[k].last_seen_ns,
                    k,
                ),
            )
            self._clusters_cold.pop(victim, None)
        self._clusters_cold[sk] = cl
        self._clusters_cold.move_to_end(sk)

    def _store_cluster(self, cl: _SessionCluster, now_ns: int, mode_r3: float) -> None:
        sk = cl.session_key
        if sk <= 0:
            return
        if cl.latched:
            if sk not in self._clusters_hot and len(self._clusters_hot) >= MAX_CLUSTER_HOT:
                cand_rank = self._cluster_rank(cl, now_ns, mode_r3)
                victim = min(
                    self._clusters_hot,
                    key=lambda k: self._cluster_rank(self._clusters_hot[k], now_ns, mode_r3),
                )
                if cand_rank >= self._cluster_rank(self._clusters_hot[victim], now_ns, mode_r3):
                    self._clusters_hot.pop(victim, None)
                else:
                    self._insert_cluster_cold(cl, now_ns)
                    return
            self._clusters_cold.pop(sk, None)
            self._clusters_hot[sk] = cl
        elif sk not in self._clusters_hot:
            self._insert_cluster_cold(cl, now_ns)

    def _cluster_has_sibling_tactic(self, session_key: int, exclude_pid: int, now_ns: int) -> bool:
        sk = sanitize_u64(session_key)
        cl = self._clusters_hot.get(sk) or self._clusters_cold.get(sk) if sk else None
        return cl is not None and any(
            r.pid > 1 and r.pid != exclude_pid and r.tactic in (TAC_CREDENTIAL, TAC_PERSISTENCE)
            and cl._eff_log_e(r, now_ns) > 0.50
            for r in cl.records
        )

    def _update_session_cluster(
        self, obs: MeshObservation, ent: _EntityState, e_eff: float, ent_ts: int
    ) -> tuple[float, int, int, int, tuple[str, ...]]:
        sk = sanitize_u64(obs.session_key)
        # Never project `pid <= 1` or `esys_protected` processes into SessionCluster (`RC-02`).
        if (
            sk == 0
            or obs.tactic not in CLUSTER_HIGH_SALIENCE_TACTICS
            or e_eff < 2.2
            or obs.pid <= 1
            or ent.esys_protected
        ):
            return (0.0, 0, 0, 0, ())
        cl = self._clusters_hot.pop(sk, None) or self._clusters_cold.pop(sk, None)
        if cl is None or (cl.last_seen_ns > 0 and ent_ts - cl.last_seen_ns > CLUSTER_TTL_NS):
            cl = _SessionCluster(session_key=sk, last_seen_ns=ent_ts)
        cl.record(
            obs.cause_key, obs.pid, obs.start_ns, obs.lineage_id or ent.entity_key,
            obs.plane, obs.tactic, e_eff, ent_ts,
        )
        c_log_e, c_planes, c_tacs, c_pids, c_plane_names = cl.summary(ent_ts)
        promote = c_planes >= 2 and c_tacs >= 2 and c_pids >= 2
        cl.latched = cl.latched or promote
        r3_t = mode_thresholds(self._mode)[2]
        self._store_cluster(cl, ent_ts, r3_t)
        return (c_log_e, c_planes, c_tacs, c_pids, c_plane_names)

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
        if self._emergency_tokens < ecost:
            self._cues_clamped += 1
            return None
        self._emergency_tokens -= ecost
        self._last_global_freeze_ts = max(self._last_global_freeze_ts, mono_ts)
        if not coalesced:
            self._coalesced_wake_bursts += 1
            self._last_wake_burst_ns = max(self._last_wake_burst_ns, mono_ts)
        nonce = self._nonce_seq
        self._nonce_seq += 1
        self._record_nonce(nonce)
        self._cues_emitted += 1
        return CueCommand(
            cue_kind=CUE_FREEZE_LEARNERS, target_pid=obs.pid, target_lineage=obs.lineage_id,
            target_artifact=obs.artifact_ino, target_peer=obs.peer_hash, ts_ns=mono_ts,
            origin_plane=obs.plane, cue_nonce=nonce, coalesced=coalesced,
        )

    def _try_emit_cue(
        self,
        cue_kind: str,
        log_e: float,
        ent: _EntityState,
        obs: MeshObservation,
        mono_ts: int,
        *,
        active_planes: tuple[str, ...] = (),
        critical: bool = False,
        bypass_evsi: bool = False,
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
            # Isolated emergency bucket so normal entity churn never starves critical cues.
            ecost = 0.5 if coalesced else 1.0
            if self._emergency_tokens < ecost:
                self._cues_clamped += 1
                return None
            self._emergency_tokens -= ecost
        else:
            if not bypass_evsi:
                tel = self._telemetry
                if coalesced and not tel.c0_piggyback:
                    tel = PowerTelemetry(
                        on_ac=tel.on_ac,
                        soc_frac=tel.soc_frac,
                        cpu_temp_c=tel.cpu_temp_c,
                        nvme_temp_c=tel.nvme_temp_c,
                        c0_piggyback=True,
                    )
                evsi = compute_evsi_cue(
                    cue_kind,
                    log_e,
                    obs.e_value,
                    epistemic_u=obs.epistemic_u,
                    delta_u_exp=obs.delta_u_exp,
                    dissonance=obs.dissonance,
                    tactic=obs.tactic,
                    plane=obs.plane,
                    active_planes=active_planes,
                    power=self._power,
                    strict_mode=(self._mode == "strict"),
                    telemetry=tel,
                )
                if evsi <= 0.0:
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
            cue_kind=cue_kind, target_pid=obs.pid, target_lineage=obs.lineage_id or ent.entity_key,
            target_artifact=obs.artifact_ino, target_peer=obs.peer_hash, ts_ns=mono_ts,
            origin_plane=obs.plane, cue_nonce=nonce, coalesced=coalesced,
        )

    def _emit_cues(
        self,
        obs: MeshObservation,
        ent: _EntityState,
        log_e: float,
        lvl: int,
        ent_ts: int,
        voi_ts: int,
        active_planes: tuple[str, ...],
        *,
        confused_deputy: bool = False,
    ) -> tuple[CueCommand, ...]:
        if self._mode == "off":
            return ()
        if self._is_valid_issued_nonce(obs.cue_nonce) and lvl < 3 and not ent.hard_integrity and not ent.hard_canary:
            return ()
        cues: list[CueCommand] = []
        gain = max(log_e, math.log(max(sanitize_e_value(obs.e_value), 1.0)))
        r1_thresh = mode_thresholds(self._mode)[0]
        strict_mode = self._mode == "strict"

        def add(kind: str, *, critical: bool = False, bypass_evsi: bool = False, novel_planes: tuple[str, ...] | None = None) -> None:
            cmd = self._try_emit_cue(
                kind, gain, ent, obs, voi_ts,
                active_planes=active_planes if novel_planes is None else novel_planes,
                critical=critical, bypass_evsi=bypass_evsi,
            )
            if cmd is not None:
                cues.append(cmd)

        if confused_deputy and not ent.esys_protected and self._mode in ("adaptive", "strict"):
            add(CUE_WALL_EGRESS_SCRUTINY, bypass_evsi=True)
            if obs.pid > 1:
                add(CUE_MEM_INSPECT, bypass_evsi=True)

        if obs.plane == PLANE_INTENT and obs.e_value >= 3.5 and obs.peer_hash > 0:
            add(CUE_WALL_WATCH_IOC)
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
        e_valid_static = math.isfinite(obs.e_value) and 1.0 <= obs.e_value < 5.0
        if obs.plane == PLANE_STATIC and (e_valid_static or obs.artifact_ino > 0):
            add(CUE_DEEP_PROBE)
        return tuple(cues)

    def _resolve_roles_and_revocation(
        self,
        obs: MeshObservation,
        ent: _EntityState,
        e_raw: float,
        ent_ts: int,
    ) -> tuple[str, bool, bool, bool, bool]:
        inline_role = (
            obs.benign_role
            if (obs.benign_role in ROLE_DISCOUNT or obs.benign_role in ESYS_PROTECTED_ROLES)
            else ""
        )
        raw_obs_role = inline_role or (self._lookup_exec_role(obs.pid, obs.start_ns) if obs.pid > 0 else "")
        effective_obs_role = (
            "" if (raw_obs_role in ESYS_PROTECTED_ROLES and not can_grant_esys(ent, obs.pid)) else raw_obs_role
        )
        same_proc = (
            obs.pid == 0
            or ent.last_pid == 0
            or (obs.pid == ent.last_pid and obs.start_ns == ent.last_start_ns)
        )
        ent.last_seen_ns = ent_ts
        if obs.pid > 0:
            ent.last_pid, ent.last_start_ns = obs.pid, obs.start_ns
        if obs.pid == 1 or effective_obs_role in ESYS_PROTECTED_ROLES:
            ent.esys_protected = True
            if effective_obs_role in ESYS_PROTECTED_ROLES:
                ent.benign_role = ""
        elif not same_proc:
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
        sib_cred_pers = role in ROLE_DISCOUNT and self._cluster_has_sibling_tactic(obs.session_key, obs.pid, ent_ts)
        third_plane = is_new_plane and pre_planes >= 2 and e_raw >= 3.5

        taint_flags = sanitize_u64(obs.taint_flags, maximum=0xFFFF_FFFF)
        confused_deputy = (not ent.esys_protected) and (
            bool(obs.out_of_envelope)
            or (
                role in CONFUSED_DEPUTY_ROLES
                and (
                    ((taint_flags & TAINT_IO_URING) != 0 and e_raw >= 1.5)
                    or (obs.plane == PLANE_KERNEL and obs.tactic == TAC_CREDENTIAL and e_raw >= 3.0 and TAC_EXFIL_C2 in pre_tactics)
                )
            )
        )
        if not ent.discount_revoked and (
            confused_deputy
            or should_revoke_benign_discount(
                role, obs.plane, obs.tactic, e_raw, pre_tactics, pre_planes, is_new_plane, prior_kcred,
                strong_prior_cred=strong_cred, strong_prior_persist=strong_pers,
                sibling_cred_persist=sib_cred_pers,
            )
            or (third_plane and role in ROLE_DISCOUNT)
        ):
            ent.discount_revoked = True
            restore_discounted_entity_evidence(ent, role, ent_ts)
        return role, obs_has_role, third_plane, confused_deputy, (pre_planes < 2)

    def ingest(self, obs: MeshObservation) -> MeshVerdict:
        """Process one sanitized cross-plane observation and emit verdict + surgical cues."""
        with self._lock:
            self._total_events += 1
            if self._mode == "off":
                return MeshVerdict(skipped_fastpath=True, learning_frozen=self.learning_frozen)

            raw_ts = obs.ts_ns if obs.ts_ns > 0 else max(self._last_global_ts, 1)
            mono_ts = max(raw_ts, self._last_global_ts, 1)
            self._last_global_ts = mono_ts

            if (
                not obs.telemetry_loss
                and not self._hard_integrity_frozen
                and self._learning_frozen
                and self._loss_started_ns > 0
                and max(0, mono_ts - self._loss_started_ns) >= TELEMETRY_LOSS_RECOVERY_NS
            ):
                self._learning_frozen = False
                self._loss_started_ns = 0

            if not obs.independent_physical:
                self._fastpath_skipped += 1
                return MeshVerdict(
                    rule_id="mesh.echo_rejected", skipped_fastpath=True, learning_frozen=self.learning_frozen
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
            if (
                e_raw <= 1.25
                and not obs.hard_invariant
                and obs.edge_kind in ("", "none")
                and not obs.telemetry_loss
                and not obs.out_of_envelope
            ):
                self._fastpath_skipped += 1
                return MeshVerdict(
                    cues=tuple(global_cues), skipped_fastpath=True, learning_frozen=self.learning_frozen
                )

            ekey, is_synth = self._resolve_entity_key(obs, raw_ts)
            if ekey == 0:
                skipped = len(global_cues) == 0
                if skipped:
                    self._fastpath_skipped += 1
                return MeshVerdict(
                    cues=tuple(global_cues), skipped_fastpath=skipped, learning_frozen=self.learning_frozen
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

            role, obs_has_role, third_plane, confused_deputy, pre_lt2 = self._resolve_roles_and_revocation(
                obs, ent, e_raw, ent_ts
            )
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
                or third_plane
            )
            allow_discount = (not exempt) and (obs_has_role or pre_lt2)
            e_base = (1.0 + max(0.0, e_raw - 1.0) * ROLE_DISCOUNT[role]) if allow_discount else e_raw
            cal_exempt = (
                obs.hard_invariant
                or obs.plane == PLANE_INTEGRITY
                or (obs.plane == PLANE_DECEPTION and obs.verified_trap)
            )
            if (not cal_exempt) and e_base > 1.0 and obs.plane in _ORDERED_PLANES:
                mult = self._calibrator.get(_ORDERED_PLANES.index(obs.plane), 1.0)
                e_eff = 1.0 + (e_base - 1.0) * min(max(mult, CALIBRATOR_MIN), CALIBRATOR_MAX)
            else:
                e_eff = e_base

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
                    or (allow_discount and e_raw >= 3.0)
                    or (e_raw >= 3.5 and obs.tactic in (TAC_CREDENTIAL, TAC_EXFIL_C2))
                )
                else set()
            )
            self._merge_plane_tactics(
                ent, obs.plane, e_eff, ent_ts, obs.cause_key, obs_tacs, primary_tactic=obs.tactic
            )

            log_e, active_planes, n_tactics = self._compute_fusion(ent, ent_ts)
            c_log_e, c_planes, c_tacs, c_pids, c_plane_names = self._update_session_cluster(
                obs, ent, e_eff, ent_ts
            )
            lvl, rule_id = self._select_response(ent, log_e, active_planes)
            r1_t, _, r3_t, r4_t = mode_thresholds(self._mode)

            if (
                self._mode in ("adaptive", "strict")
                and not ent.esys_protected
                and not ent.hard_integrity
                and obs.pid > 1
                and c_planes >= 2
                and c_tacs >= 2
                and c_pids >= 2
                and c_log_e >= r3_t
            ):
                log_e = max(log_e, c_log_e)
                active_planes = tuple(sorted(set(active_planes) | set(c_plane_names)))
                n_tactics = max(n_tactics, c_tacs)
                if lvl < 3:
                    lvl, rule_id = 3, "mesh.r3_cluster_swarm"

            if (
                confused_deputy
                and self._mode in ("adaptive", "strict")
                and not ent.esys_protected
                and lvl < 2
            ):
                lvl, rule_id = 2, "mesh.r2_defensive_prep"

            ent.active_planes_cached = len(active_planes)
            ent.peak_log_e_q = max(ent.peak_log_e_q, int(min(max(log_e, 0.0), 60.0) * 1000.0))
            promote = (
                log_e >= r1_t
                or len(active_planes) >= 2
                or lvl >= 2
                or ent.hard_integrity
                or ent.hard_canary
                or confused_deputy
            )

            if self._mode in ("adaptive", "strict") and not ent.esys_protected and lvl >= 3 and obs.pid > 1:
                ck = (obs.pid, obs.start_ns)
                self._corroborated_pids[ck] = ent_ts
                self._corroborated_pids.move_to_end(ck)
                while len(self._corroborated_pids) > 256:
                    self._corroborated_pids.popitem(last=False)

            cues = self._emit_cues(
                obs, ent, log_e, lvl, ent_ts, mono_ts, active_planes,
                confused_deputy=confused_deputy,
            )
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

    def _build_checkpoint_payload(self, now_ns: int) -> bytes:
        def _adj(ts: int) -> int:
            return max(0, now_ns - ts) if ts > 0 else 0

        entities: list[list[Any]] = []
        ordered_ents = sorted(
            list(self._latch.values()) + list(self._cold.values()),
            key=lambda e: (e.latch_priority()[0], e.peak_log_e_q, e.last_seen_ns),
            reverse=True,
        )
        for ent in ordered_ents[:128]:
            slots = [
                [
                    int(s.cause_key), round(s.peak_e, 4), _adj(s.last_ts_ns), s.plane,
                    s.primary_tactic or TAC_EXECUTION, sorted(t for t in s.tactics if t in VALID_TACTICS),
                ]
                for s in ent.cause_slots
                if s.cause_key > 0 and s.plane in ORTHOGONAL_PLANES and s.effective_e(now_ns) > 1.05
            ][:CAUSE_RING_SLOTS]
            entities.append([
                int(ent.entity_key), _adj(ent.last_seen_ns), bool(ent.hard_canary),
                bool(ent.hard_integrity), bool(ent.discount_revoked), slots, bool(ent.esys_protected),
                bool(ent.entity_key in self._latch),
            ])

        inodes = [
            [int(k), _adj(v.ts_ns), int(v.src_entity), int(v.cause_key), round(v.e_val, 4), v.plane, v.tactic]
            for k, v in list(self._inode_bridge._hot.items())[:64]
            if v.plane in ORTHOGONAL_PLANES and v.tactic in VALID_TACTICS
        ]
        clusters: list[list[Any]] = []
        ordered_clusters = list(self._clusters_hot.values()) + list(self._clusters_cold.values())
        for cl in ordered_clusters[:32]:
            recs = [
                [int(r.cause_key), int(r.pid), r.plane, r.tactic, round(r.log_e, 4), _adj(r.ts_ns)]
                for r in cl.records[:MAX_CLUSTER_RECORDS]
            ]
            clusters.append([int(cl.session_key), _adj(cl.last_seen_ns), bool(cl.latched), recs])
        cal = [[int(k), round(v, 5)] for k, v in sorted(self._calibrator.items())[:CALIBRATOR_MAX_SLOTS]]

        def _encode(ent_lim: int, ino_lim: int, cl_lim: int) -> bytes:
            obj = {
                "entities": entities[:ent_lim],
                "inodes": inodes[:ino_lim],
                "clusters": clusters[:cl_lim],
                "calibrator": cal,
            }
            return json.dumps(obj, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")

        raw = _encode(len(entities), len(inodes), len(clusters))
        if len(raw) > CHECKPOINT_PAYLOAD_MAX:
            for e_l, i_l, c_l in ((64, 32, 16), (32, 16, 8), (16, 8, 4), (4, 0, 0)):
                raw = _encode(e_l, i_l, c_l)
                if len(raw) <= CHECKPOINT_PAYLOAD_MAX:
                    break
        if len(raw) > CHECKPOINT_PAYLOAD_MAX:
            raise ValueError("Checkpoint payload exceeds CHECKPOINT_PAYLOAD_MAX")
        return raw

    def export_checkpoint(self, key: bytes, *, boot_offset_ns: int = 0, now_boottime_ns: int | None = None) -> bytes:
        """Export zero-PII HMAC-SHA256 authenticated checkpoint (`<= 32 KiB`)."""
        now_ns = mesh_boottime_ns() if now_boottime_ns is None else max(1, int(now_boottime_ns))
        with self._lock:
            payload = self._build_checkpoint_payload(max(now_ns, self._last_global_ts, 1))
        return encode_checkpoint_envelope(payload, key, boot_offset_ns=boot_offset_ns, now_boottime_ns=now_ns)

    def import_checkpoint(self, blob: bytes, key: bytes, *, now_boottime_ns: int | None = None) -> bool:
        """Verify and import HMAC-SHA256 checkpoint fail-closed (no partial mutation on error)."""
        now_ns = mesh_boottime_ns() if now_boottime_ns is None else max(1, int(now_boottime_ns))
        data = verify_and_decode_checkpoint(blob, key, now_boottime_ns=now_ns)
        if data is None:
            return False
        with self._lock:
            self._last_global_ts = max(self._last_global_ts, now_ns)
            for row in data.get("entities", ()):
                if len(row) == 6:
                    ek, age_ns, hc, hi, dr, slots_raw = row
                    esys_p, was_latched = False, None
                elif len(row) == 7:
                    ek, age_ns, hc, hi, dr, slots_raw, esys_p = row
                    was_latched = None
                else:
                    ek, age_ns, hc, hi, dr, slots_raw, esys_p, was_latched = row
                ent = _EntityState(
                    entity_key=ek, last_seen_ns=max(1, now_ns - age_ns),
                    hard_canary=bool(hc), hard_integrity=bool(hi),
                    discount_revoked=bool(dr), esys_protected=bool(esys_p),
                )
                for s_idx, sr in enumerate(slots_raw):
                    if len(sr) == 5:
                        ck, pe_v, s_age, pl, tac = sr
                        extra_tacs = None
                    else:
                        ck, pe_v, s_age, pl, tac, extra_tacs = sr
                    fpe = float(pe_v)
                    tset = set(extra_tacs) if extra_tacs else ({tac} if fpe >= 2.2 else set())
                    ptac = tac if fpe >= 1.75 else ""
                    ent.cause_slots.append(_CauseSlot(ck, fpe, max(1, now_ns - s_age), s_idx + 1, pl, tset, ptac))
                le_v, ap, _ = self._compute_fusion(ent, now_ns)
                ent.active_planes_cached = len(ap)
                ent.peak_log_e_q = int(min(max(le_v, 0.0), 60.0) * 1000.0)
                if ent.hard_integrity:
                    self._hard_integrity_frozen = self._learning_frozen = True
                promote_ent = bool(was_latched) if was_latched is not None else bool(ent.hard_integrity or ent.hard_canary or len(ap) >= 2)
                self._store_entity(ent, promote_ent)
            for ino, age_ns, src_e, ck, ev, pl, tac in data.get("inodes", ()):
                self._inode_bridge.insert(ino, _BridgeEntry(int(src_e), max(1, now_ns - age_ns), int(ck), float(ev), pl, tac), now_ns)
            r3_t = mode_thresholds(self._mode)[2]
            for sk, age_ns, latched, recs_raw in data.get("clusters", ()):
                cl = _SessionCluster(session_key=sk, last_seen_ns=max(1, now_ns - age_ns), latched=bool(latched))
                for ck, pid, pl, tac, le_v, r_age in recs_raw:
                    cl.records.append(_ClusterRecord(int(ck), int(pid), pl, tac, float(le_v), max(1, now_ns - max(0, int(r_age)))))
                self._store_cluster(cl, now_ns, r3_t)
            for slot, mult in data.get("calibrator", ()):
                self._calibrator[slot] = float(mult)
        return True

    def save_checkpoint_file(self, path: Path, key: bytes, *, boot_offset_ns: int = 0) -> bool:
        """Atomically persist HMAC-authenticated checkpoint (`mkstemp` + `fsync` + `0o600` + `replace`)."""
        try:
            blob = self.export_checkpoint(key, boot_offset_ns=boot_offset_ns)
        except ValueError:
            return False
        return atomic_write_checkpoint(path, blob)

    def load_checkpoint_file(self, path: Path, key: bytes) -> bool:
        """Safely read and verify checkpoint (`O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, regular, nlink=1, uid=self)."""
        blob = safe_read_checkpoint(path)
        return False if blob is None else self.import_checkpoint(blob, key)


__all__ = [
    "HearthMeshEngine",
    "MeshObservation",
    "CueCommand",
    "MeshVerdict",
    "PowerTelemetry",
    "MeshPushWake",
    "DeepProbeBudget",
    "DeepProbeWorker",
    "keyed_token_u64",
    "parse_proc_start",
    "read_proc_start_ticks",
    "observation_from_alert",
    "sync_learning_state",
    "send_wall_cue_ipc",
    "send_mesh_obs_ipc",
    "emit_hearthshell_intent",
    "configure_monitor_mesh",
    "scoped_heal_writable",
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
    "redact_mesh_summary",
    "mesh_boottime_ns",
]
