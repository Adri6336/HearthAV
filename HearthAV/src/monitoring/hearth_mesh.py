# SPDX-License-Identifier: GPL-2.0-only
"""HearthMesh v1 — Battery-Optimized Cross-Subsystem Cohesion Engine (Layer 2).

Unites HearthAV's 8 defense planes (`HearthShell`, `HearthProbe`/`HearthGate`,
`eBPF`/`hearth-fusion`, `HearthMem`, `HearthWall v2`, `Deception`, `HearthImmune`,
and `HearthBoot`/`CrossView`) through:
  1. 4-key Causal Tactical Evidence Graph (`CTEG`) with NODLINK 2-tier flood-
     protected entity caching and 3-hop attenuated handoff bridges.
  2. Vovk-Wang Orthogonal-Plane Anytime-Valid e-Value Fusion (`OP-eFuse`) with
     zero double-counting, dual-scale continuous decay (`120 s / 24 h`, `0 Hz`
     idle timers), per-plane capping, and strict anti-echo `cue_nonce` checks.
  3. Value-of-Information (`VoI`) dormant-until-cued attentional cascade with
     `25 ms` Race-to-Idle burst coalescing and a battery-aware DoS token bucket.
  4. Conformal-Risk-Controlled graduated response (`R0`-`R5`) with strict
     `E_sys` non-lockout and instant `Shadow`/`Off` rollback.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
import hashlib
import math
import re
import threading
import time
from typing import Any

from hearth_mesh_rules import (
    AC_BUCKET_CAP,
    AC_REFILL_PER_SEC,
    BATTERY_BUCKET_CAP,
    BATTERY_REFILL_PER_SEC,
    COALESCE_WINDOW_NS,
    CUE_DECEPTION_ARM_LURE,
    CUE_ENERGY_COST,
    CUE_FREEZE_LEARNERS,
    CUE_IMMUNE_PRE_SHADOW,
    CUE_MEM_INSPECT,
    CUE_PROBE_SCAN,
    CUE_WALL_EGRESS_HOLD,
    CUE_WALL_EGRESS_SCRUTINY,
    CUE_WALL_WATCH_IOC,
    ENTITY_CUE_COOLDOWN_NS,
    ESYS_PROTECTED_ROLES,
    HOP_ATTENUATION,
    MAX_PLANE_E,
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
    R1_LOG_THRESH,
    R2_LOG_THRESH,
    R3_LOG_THRESH,
    R4_LOG_THRESH,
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
    VALID_EDGE_KINDS,
    VALID_MESH_MODES,
    VALID_POWER_PROFILES,
    VALID_TACTICS,
    CueCommand,
    MeshObservation,
    MeshVerdict,
    detect_mesh_power_profile,
    redact_mesh_summary,
    sanitize_e_value,
    sanitize_u64,
)

MAX_COLD_ENTITIES = 448
MAX_LATCH_ENTITIES = 256
MAX_INODE_BRIDGES = 512
MAX_PEER_BRIDGES = 256
MAX_CLIPBOARD_BRIDGES = 64
MAX_PID_INDEX = 768
INODE_BRIDGE_TTL_NS = 86_400_000_000_000
CLIPBOARD_BRIDGE_TTL_NS = 120_000_000_000
PEER_BRIDGE_TTL_NS = 300_000_000_000
_PID_IN_MSG_RE = re.compile(r"\(PID\s+(\d{1,7})\)")


def keyed_token_u64(namespace: str, raw_value: str) -> int:
    """Derive a non-reversible 62-bit token without retaining raw paths/IPs/PII."""
    digest = hashlib.blake2b(
        f"{namespace}:{raw_value}".encode("utf-8", errors="ignore"),
        digest_size=8,
    ).digest()
    val = int.from_bytes(digest, "little") & ((1 << 62) - 1)
    return val or 1


@dataclass
class _PlaneEvidence:
    fast_e: float = 1.0
    slow_e: float = 1.0
    last_ts_ns: int = 0
    event_count: int = 0

    def decay_to(self, now_ns: int) -> None:
        if self.last_ts_ns <= 0 or now_ns <= self.last_ts_ns:
            return
        dt_s = (now_ns - self.last_ts_ns) * 1e-9
        if dt_s > 0.0:
            af = math.exp(-dt_s / TAU_FAST_SECS)
            asl = math.exp(-dt_s / TAU_SLOW_SECS)
            self.fast_e = 1.0 + (self.fast_e - 1.0) * af
            self.slow_e = 1.0 + (self.slow_e - 1.0) * asl

    def effective_e(self, now_ns: int) -> float:
        self.decay_to(now_ns)
        return max(self.fast_e, self.slow_e, 1.0)


@dataclass
class _EntityState:
    entity_key: int
    last_seen_ns: int = 0
    latched: bool = False
    planes: dict[str, _PlaneEvidence] = field(default_factory=dict)
    tactics: set[str] = field(default_factory=set)
    cause_plane_e: OrderedDict[int, tuple[str, float]] = field(default_factory=OrderedDict)
    last_cue_ts: dict[str, int] = field(default_factory=dict)
    benign_role: str = ""
    hard_integrity: bool = False
    hard_canary: bool = False
    esys_protected: bool = False


class HearthMeshEngine:
    """Thread-safe, fixed-RAM HearthMesh v1 cross-subsystem cohesion engine."""

    def __init__(self, *, mode: str = "shadow", power: str | None = None) -> None:
        self._lock = threading.RLock()
        self._mode = mode if mode in VALID_MESH_MODES else "shadow"
        resolved_power = power if power in VALID_POWER_PROFILES else detect_mesh_power_profile()
        self._power = resolved_power
        self._cold: OrderedDict[int, _EntityState] = OrderedDict()
        self._latch: OrderedDict[int, _EntityState] = OrderedDict()
        self._inode_bridge: OrderedDict[int, tuple[int, int, float, str, str]] = OrderedDict()
        self._peer_bridge: OrderedDict[int, tuple[int, int, float, str, str]] = OrderedDict()
        self._clipboard_bridge: OrderedDict[int, tuple[int, float, str]] = OrderedDict()
        self._pid_index: OrderedDict[tuple[int, int], int] = OrderedDict()
        self._corroborated_pids: OrderedDict[int, int] = OrderedDict()
        self._last_global_ts: int = 0
        self._learning_frozen: bool = False
        self._tokens: float = BATTERY_BUCKET_CAP if resolved_power == "battery" else AC_BUCKET_CAP
        self._last_refill_ns: int = 0
        self._last_wake_burst_ns: int = 0
        self._nonce_seq: int = 1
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
        return self._learning_frozen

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
            if self._tokens > cap:
                self._tokens = cap

    def resume_learning(self) -> None:
        with self._lock:
            self._learning_frozen = False

    def is_pid_corroborated(self, pid: int, now_ns: int | None = None) -> bool:
        """Return True if PID recently achieved >= R3 multi-plane corroboration."""
        if pid <= 1:
            return False
        now = now_ns if now_ns is not None else time.monotonic_ns()
        with self._lock:
            ts = self._corroborated_pids.get(pid)
            if ts is None:
                return False
            if 0 <= now - ts <= 120_000_000_000:
                return True
            self._corroborated_pids.pop(pid, None)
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
                "learning_frozen": self._learning_frozen,
            }

    def ingest_raw(self, raw: dict[str, Any]) -> MeshVerdict:
        """Fail-closed ingestion for untrusted dictionaries (drops raw secret/path fields)."""
        if not isinstance(raw, dict):
            return MeshVerdict(skipped_fastpath=True, learning_frozen=self._learning_frozen)
        plane = raw.get("plane")
        if not isinstance(plane, str) or plane not in ORTHOGONAL_PLANES:
            return MeshVerdict(skipped_fastpath=True, learning_frozen=self._learning_frozen)
        tactic = raw.get("tactic", TAC_EXECUTION)
        if not isinstance(tactic, str) or tactic not in VALID_TACTICS:
            tactic = TAC_EXECUTION
        edge = raw.get("edge_kind", "")
        if not isinstance(edge, str) or edge not in VALID_EDGE_KINDS:
            edge = ""
        role = raw.get("benign_role", "")
        if not isinstance(role, str) or (role and role not in ROLE_DISCOUNT and role not in ESYS_PROTECTED_ROLES):
            role = ""
        obs = MeshObservation(
            ts_ns=sanitize_u64(raw.get("ts_ns", 0)),
            plane=plane,
            tactic=tactic,
            e_value=sanitize_e_value(raw.get("e_value", 1.0)),
            pid=sanitize_u64(raw.get("pid", 0), maximum=(1 << 31) - 1),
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

    def _resolve_entity_key(self, obs: MeshObservation) -> int:
        if obs.lineage_id > 0:
            if obs.pid > 0:
                self._pid_index[(obs.pid, obs.start_ns)] = obs.lineage_id
                self._pid_index.move_to_end((obs.pid, obs.start_ns))
                while len(self._pid_index) > MAX_PID_INDEX:
                    self._pid_index.popitem(last=False)
            return obs.lineage_id
        if obs.pid > 0:
            pk = (obs.pid, obs.start_ns)
            existing = self._pid_index.get(pk)
            if existing is not None:
                self._pid_index.move_to_end(pk)
                return existing
            synth = ((obs.pid & 0xFFFFFFFF) << 32) ^ (obs.start_ns & 0xFFFFFFFF) ^ 0x5A5A0001
            self._pid_index[pk] = synth
            while len(self._pid_index) > MAX_PID_INDEX:
                self._pid_index.popitem(last=False)
            return synth
        if obs.peer_hash > 0:
            return 0x7000_0000_0000_0000 | (obs.peer_hash & 0x0FFF_FFFF_FFFF_FFFF)
        if obs.artifact_ino > 0:
            return 0x6000_0000_0000_0000 | (obs.artifact_ino & 0x0FFF_FFFF_FFFF_FFFF)
        if obs.hard_invariant and obs.plane == PLANE_INTEGRITY:
            return 0x7FFF_FFFF_FFFF_FFFF
        return 0

    def _get_or_create(self, key: int, ts_ns: int) -> _EntityState:
        ent = self._latch.get(key)
        if ent is not None:
            self._latch.move_to_end(key)
            ent.last_seen_ns = max(ent.last_seen_ns, ts_ns)
            return ent
        ent = self._cold.get(key)
        if ent is not None:
            self._cold.move_to_end(key)
            ent.last_seen_ns = max(ent.last_seen_ns, ts_ns)
            return ent
        ent = _EntityState(entity_key=key, last_seen_ns=ts_ns)
        self._cold[key] = ent
        while len(self._cold) > MAX_COLD_ENTITIES:
            self._cold.popitem(last=False)
        return ent

    def _promote_latch(self, ent: _EntityState) -> None:
        if ent.latched:
            return
        ent.latched = True
        self._cold.pop(ent.entity_key, None)
        self._latch[ent.entity_key] = ent
        self._latch.move_to_end(ent.entity_key)
        while len(self._latch) > MAX_LATCH_ENTITIES:
            self._latch.popitem(last=False)

    def _merge_plane(
        self, ent: _EntityState, plane: str, e_eff: float, ts_ns: int, cause_key: int, tactic: str
    ) -> None:
        if not math.isfinite(e_eff) or e_eff <= 1.0:
            return
        e_clamped = min(e_eff, MAX_PLANE_E)
        if cause_key > 0:
            prev = ent.cause_plane_e.get(cause_key)
            if prev is not None:
                prev_plane, prev_e = prev
                if e_clamped <= prev_e:
                    return
                if prev_plane != plane and prev_plane in ent.planes:
                    old_pe = ent.planes[prev_plane]
                    if old_pe.event_count <= 1:
                        old_pe.fast_e = 1.0
                        old_pe.slow_e = 1.0
                        old_pe.event_count = 0
            ent.cause_plane_e[cause_key] = (plane, e_clamped)
            ent.cause_plane_e.move_to_end(cause_key)
            while len(ent.cause_plane_e) > 16:
                ent.cause_plane_e.popitem(last=False)

        pe = ent.planes.get(plane)
        if pe is None:
            pe = _PlaneEvidence(last_ts_ns=ts_ns)
            ent.planes[plane] = pe
        pe.decay_to(ts_ns)
        pe.last_ts_ns = max(pe.last_ts_ns, ts_ns)
        pe.event_count += 1
        pe.fast_e = min(max(pe.fast_e, e_clamped, 0.75 * pe.fast_e + 0.25 * e_clamped), MAX_PLANE_E)
        pe.slow_e = min(max(pe.slow_e, e_clamped, 0.85 * pe.slow_e + 0.15 * e_clamped), MAX_PLANE_E)
        if e_clamped >= 2.2:
            ent.tactics.add(tactic)

    def _apply_bridges(self, obs: MeshObservation, ent: _EntityState, e_eff: float, ts_ns: int) -> None:
        if obs.artifact_ino > 0 and (
            (obs.edge_kind == "file_write" and e_eff >= 2.2)
            or (obs.plane == PLANE_STATIC and e_eff >= 2.5)
        ):
            self._inode_bridge[obs.artifact_ino] = (ent.entity_key, ts_ns, e_eff, obs.plane, obs.tactic)
            self._inode_bridge.move_to_end(obs.artifact_ino)
            while len(self._inode_bridge) > MAX_INODE_BRIDGES:
                self._inode_bridge.popitem(last=False)

        if obs.edge_kind == "clipboard" and obs.peer_hash > 0 and e_eff >= 2.5:
            self._clipboard_bridge[obs.peer_hash] = (ts_ns, e_eff, obs.tactic)
            self._clipboard_bridge.move_to_end(obs.peer_hash)
            while len(self._clipboard_bridge) > MAX_CLIPBOARD_BRIDGES:
                self._clipboard_bridge.popitem(last=False)

        if obs.edge_kind == "inbound_srv" and obs.peer_hash > 0 and e_eff >= 3.0:
            self._peer_bridge[obs.peer_hash] = (ent.entity_key, ts_ns, e_eff, obs.plane, obs.tactic)
            self._peer_bridge.move_to_end(obs.peer_hash)
            while len(self._peer_bridge) > MAX_PEER_BRIDGES:
                self._peer_bridge.popitem(last=False)

        if obs.artifact_ino > 0 and obs.edge_kind == "file_read":
            src = self._inode_bridge.get(obs.artifact_ino)
            if src is not None:
                src_ent, src_ts, src_e, src_plane, src_tac = src
                if src_ent != ent.entity_key and 0 <= ts_ns - src_ts <= INODE_BRIDGE_TTL_NS:
                    self._merge_plane(ent, src_plane, 1.0 + (src_e - 1.0) * HOP_ATTENUATION, ts_ns, 0, src_tac)

        if obs.peer_hash > 0 and obs.edge_kind == "clipboard_exec":
            clip = self._clipboard_bridge.get(obs.peer_hash)
            if clip is not None and 0 <= ts_ns - clip[0] <= CLIPBOARD_BRIDGE_TTL_NS:
                self._merge_plane(ent, PLANE_INTENT, 1.0 + (clip[1] - 1.0) * HOP_ATTENUATION, ts_ns, 0, clip[2])

        if obs.peer_hash > 0 and obs.pid > 0:
            pb = self._peer_bridge.get(obs.peer_hash)
            if pb is not None:
                src_ent, src_ts, src_e, src_plane, src_tac = pb
                if src_ent != ent.entity_key and 0 <= ts_ns - src_ts <= PEER_BRIDGE_TTL_NS:
                    self._merge_plane(ent, src_plane, 1.0 + (src_e - 1.0) * HOP_ATTENUATION, ts_ns, 0, src_tac)

        if obs.edge_kind == "spawn" and obs.target_lineage > 0 and obs.target_lineage != ent.entity_key:
            parent = self._latch.get(obs.target_lineage) or self._cold.get(obs.target_lineage)
            if parent is not None:
                for p_name, pe in parent.planes.items():
                    ev_val = pe.effective_e(ts_ns)
                    if ev_val > 1.5:
                        self._merge_plane(ent, p_name, 1.0 + (ev_val - 1.0) * HOP_ATTENUATION, ts_ns, 0, obs.tactic)

    def _compute_fusion(self, ent: _EntityState, ts_ns: int) -> tuple[float, tuple[str, ...], int]:
        log_sum = 0.0
        active: list[str] = []
        for p_name, pe in ent.planes.items():
            ev_val = pe.effective_e(ts_ns)
            if ev_val <= 1.15:
                continue
            lp = math.log(ev_val)
            if not (p_name == PLANE_INTEGRITY or (p_name == PLANE_DECEPTION and ent.hard_canary)):
                lp = min(lp, PER_PLANE_LOG_CAP)
            log_sum += lp
            if lp >= 0.45:
                active.append(p_name)
        n_planes = len(active)
        n_tactics = len(ent.tactics)
        if n_planes >= 2 and n_tactics >= 2:
            log_sum += 0.30 * min(n_planes - 1, 3) + 0.22 * min(n_tactics - 1, 3)
        return log_sum, tuple(sorted(active)), n_tactics

    def _select_response(self, ent: _EntityState, log_e: float, active_planes: tuple[str, ...]) -> tuple[int, str]:
        if ent.hard_integrity:
            return 5, "mesh.r5_crossview_offline"
        if self._mode == "shadow":
            if log_e >= R2_LOG_THRESH:
                return 2, "mesh.shadow_advisory"
            return (1, "mesh.shadow_cue") if log_e >= R1_LOG_THRESH else (0, "mesh.none")
        if ent.esys_protected:
            return (2, "mesh.esys_advisory_only") if log_e >= R2_LOG_THRESH else (0, "mesh.none")
        n_planes = len(active_planes)
        if log_e >= R4_LOG_THRESH and n_planes >= 2:
            return 4, "mesh.r4_corroborated_heal"
        if (log_e >= R3_LOG_THRESH and n_planes >= 2) or (ent.hard_canary and log_e >= 2.1):
            return 3, "mesh.r3_corroborated_stasis"
        if log_e >= R2_LOG_THRESH:
            return 2, "mesh.r2_defensive_prep"
        if log_e >= R1_LOG_THRESH:
            return 1, "mesh.r1_silent_cue"
        return 0, "mesh.none"

    def _try_emit_cue(
        self,
        cue_kind: str,
        log_e: float,
        ent: _EntityState,
        obs: MeshObservation,
        ts_ns: int,
        *,
        critical: bool = False,
    ) -> CueCommand | None:
        last_c = ent.last_cue_ts.get(cue_kind, -1)
        if last_c >= 0 and 0 <= ts_ns - last_c < ENTITY_CUE_COOLDOWN_NS:
            self._cues_clamped += 1
            return None
        if not critical and cue_kind != CUE_FREEZE_LEARNERS:
            lam = 0.55 if self._power == "battery" else 0.25
            cost = CUE_ENERGY_COST.get(cue_kind, 1.0)
            if max(0.0, log_e) * 1.15 - lam * cost <= 0.0:
                self._cues_clamped += 1
                return None
            cap = BATTERY_BUCKET_CAP if self._power == "battery" else AC_BUCKET_CAP
            rate = BATTERY_REFILL_PER_SEC if self._power == "battery" else AC_REFILL_PER_SEC
            if self._last_refill_ns == 0 or ts_ns <= self._last_refill_ns:
                self._last_refill_ns = ts_ns
            else:
                dt_s = min((ts_ns - self._last_refill_ns) * 1e-9, 120.0)
                self._tokens = min(cap, self._tokens + dt_s * rate)
                self._last_refill_ns = ts_ns
            tcost = 1.0 if cue_kind in (CUE_MEM_INSPECT, CUE_PROBE_SCAN) else 0.35
            if self._tokens < tcost:
                self._cues_clamped += 1
                return None
            self._tokens -= tcost
        ent.last_cue_ts[cue_kind] = ts_ns
        coalesced = self._last_wake_burst_ns > 0 and 0 <= ts_ns - self._last_wake_burst_ns <= COALESCE_WINDOW_NS
        if not coalesced:
            self._coalesced_wake_bursts += 1
            self._last_wake_burst_ns = ts_ns
        nonce = self._nonce_seq
        self._nonce_seq += 1
        self._cues_emitted += 1
        return CueCommand(
            cue_kind=cue_kind,
            target_pid=obs.pid,
            target_lineage=obs.lineage_id or ent.entity_key,
            target_artifact=obs.artifact_ino,
            target_peer=obs.peer_hash,
            ts_ns=ts_ns,
            origin_plane=obs.plane,
            cue_nonce=nonce,
            coalesced=coalesced,
        )

    def _emit_cues(self, obs: MeshObservation, ent: _EntityState, log_e: float, lvl: int, ts_ns: int) -> tuple[CueCommand, ...]:
        if self._mode == "off" or (obs.cue_nonce > 0 and lvl < 3 and not ent.hard_integrity):
            return ()
        cues: list[CueCommand] = []
        gain = max(log_e, math.log(max(obs.e_value, 1.0)))

        def add(kind: str, *, critical: bool = False) -> None:
            cmd = self._try_emit_cue(kind, gain, ent, obs, ts_ns, critical=critical)
            if cmd is not None:
                cues.append(cmd)

        if ent.hard_integrity or self._learning_frozen:
            add(CUE_FREEZE_LEARNERS, critical=True)
        if obs.plane == PLANE_INTENT and obs.e_value >= 3.5 and obs.peer_hash > 0:
            add(CUE_WALL_WATCH_IOC)
        if (
            obs.pid > 1
            and PLANE_MEMORY not in ent.planes
            and (
                (obs.plane in (PLANE_STATIC, PLANE_KERNEL) and log_e >= R1_LOG_THRESH)
                or (obs.plane == PLANE_NETWORK and obs.edge_kind == "inbound_srv" and obs.e_value >= 3.8)
                or (obs.plane == PLANE_DECEPTION and obs.e_value >= 4.5)
            )
        ):
            add(CUE_MEM_INSPECT)
        if obs.plane == PLANE_DECEPTION and obs.e_value >= 4.5 and obs.pid > 1:
            add(CUE_WALL_EGRESS_SCRUTINY)
            add(CUE_PROBE_SCAN)
        if (PLANE_STATIC in ent.planes and PLANE_DECEPTION in ent.planes and log_e >= 2.0) or (
            lvl >= 2 and obs.tactic == TAC_IMPACT
        ):
            add(CUE_IMMUNE_PRE_SHADOW)
        if obs.plane == PLANE_IMMUNE and obs.e_value >= 5.0:
            if obs.pid > 1:
                add(CUE_WALL_EGRESS_HOLD, critical=True)
            if obs.artifact_ino > 0:
                add(CUE_PROBE_SCAN)
        return tuple(cues)

    def ingest(self, obs: MeshObservation) -> MeshVerdict:
        """Process one sanitized cross-plane observation and emit verdict + surgical cues."""
        with self._lock:
            self._total_events += 1
            if self._mode == "off":
                return MeshVerdict(skipped_fastpath=True, learning_frozen=self._learning_frozen)

            ts_ns = obs.ts_ns if obs.ts_ns > 0 else max(self._last_global_ts, 1)
            if ts_ns > self._last_global_ts:
                self._last_global_ts = ts_ns

            if obs.telemetry_loss or (obs.hard_invariant and obs.plane == PLANE_INTEGRITY):
                self._learning_frozen = True

            if obs.cue_nonce > 0 and not obs.independent_physical:
                self._fastpath_skipped += 1
                return MeshVerdict(
                    rule_id="mesh.echo_rejected",
                    skipped_fastpath=True,
                    learning_frozen=self._learning_frozen,
                )

            e_raw = sanitize_e_value(obs.e_value)
            if e_raw <= 1.25 and not obs.hard_invariant and not obs.edge_kind and not obs.telemetry_loss:
                self._fastpath_skipped += 1
                return MeshVerdict(skipped_fastpath=True, learning_frozen=self._learning_frozen)

            ekey = self._resolve_entity_key(obs)
            if ekey == 0:
                self._fastpath_skipped += 1
                return MeshVerdict(skipped_fastpath=True, learning_frozen=self._learning_frozen)

            ent = self._get_or_create(ekey, ts_ns)
            if obs.pid == 1 or obs.benign_role in ESYS_PROTECTED_ROLES:
                ent.esys_protected = True
            elif obs.benign_role and not ent.benign_role:
                ent.benign_role = obs.benign_role

            role = obs.benign_role or ent.benign_role
            if obs.hard_invariant or obs.plane == PLANE_INTEGRITY or (obs.plane == PLANE_DECEPTION and obs.verified_trap):
                e_eff = e_raw
            elif role in ROLE_DISCOUNT:
                e_eff = 1.0 + max(0.0, e_raw - 1.0) * ROLE_DISCOUNT[role]
            else:
                e_eff = e_raw

            if obs.hard_invariant and obs.plane == PLANE_INTEGRITY:
                ent.hard_integrity = True
            if obs.hard_invariant and obs.plane == PLANE_DECEPTION:
                ent.hard_canary = True

            self._apply_bridges(obs, ent, e_eff, ts_ns)
            self._merge_plane(ent, obs.plane, e_eff, ts_ns, obs.cause_key, obs.tactic)

            log_e, active_planes, n_tactics = self._compute_fusion(ent, ts_ns)
            if log_e >= R1_LOG_THRESH or ent.hard_integrity or ent.hard_canary:
                self._promote_latch(ent)

            lvl, rule_id = self._select_response(ent, log_e, active_planes)
            if lvl >= 3 and obs.pid > 1:
                self._corroborated_pids[obs.pid] = ts_ns
                self._corroborated_pids.move_to_end(obs.pid)
                while len(self._corroborated_pids) > 256:
                    self._corroborated_pids.popitem(last=False)

            cues = self._emit_cues(obs, ent, log_e, lvl, ts_ns)
            return MeshVerdict(
                response_level=lvl,
                log_e_total=round(log_e, 4),
                active_planes=active_planes,
                tactic_count=n_tactics,
                rule_id=rule_id,
                cues=cues,
                learning_frozen=self._learning_frozen,
            )


def observation_from_alert(rule_id: str, reason: str, *, pid: int = 0, ts_ns: int | None = None) -> MeshObservation | None:
    """Translate a HearthAV monitor/core/deception/immune rule into a sanitized MeshObservation."""
    if not isinstance(rule_id, str) or not rule_id or rule_id.startswith("mesh."):
        return None
    if pid <= 0 and isinstance(reason, str):
        m = _PID_IN_MSG_RE.search(reason)
        if m:
            pid = int(m.group(1))
    now = ts_ns if ts_ns is not None else time.monotonic_ns()
    if rule_id in ("coverage.telemetry_loss", "coverage.audit_loss", "coverage.cross_view"):
        return MeshObservation(
            ts_ns=now,
            plane=PLANE_INTEGRITY if rule_id == "coverage.cross_view" else PLANE_KERNEL,
            tactic=TAC_DEFENSE_EVASION,
            e_value=15.0 if rule_id == "coverage.cross_view" else 1.0,
            pid=pid,
            hard_invariant=(rule_id == "coverage.cross_view"),
            telemetry_loss=True,
        )
    if rule_id in ("protect.rogue_bpf", "protect.self_defense"):
        return MeshObservation(
            ts_ns=now, plane=PLANE_INTEGRITY, tactic=TAC_PRIV_ESC, e_value=15.0,
            pid=pid, hard_invariant=True, cause_key=keyed_token_u64("rule", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id.startswith("deception."):
        is_trap = rule_id in ("deception.major", "deception.cred_read", "deception.canary_mutation", "deception.active_trap")
        return MeshObservation(
            ts_ns=now, plane=PLANE_DECEPTION, tactic=TAC_CREDENTIAL if "cred" in rule_id else TAC_IMPACT,
            e_value=8.5 if is_trap else 4.2, pid=pid,
            hard_invariant=(rule_id in ("deception.major", "deception.canary_mutation")),
            verified_trap=is_trap,
            cause_key=keyed_token_u64("decep", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id.startswith(("wall.", "fw.")):
        inbound = rule_id.startswith("wall.inbound.")
        return MeshObservation(
            ts_ns=now, plane=PLANE_NETWORK, tactic=TAC_INITIAL_ACCESS if inbound else TAC_EXFIL_C2,
            e_value=5.2 if ("blocked" in rule_id or "isolated" in rule_id or "feed" in rule_id or inbound) else 3.4,
            pid=pid, edge_kind="inbound_srv" if inbound else "",
            cause_key=keyed_token_u64("wall", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id.startswith(("gate.", "script.", "file.", "fusion.yara")):
        return MeshObservation(
            ts_ns=now, plane=PLANE_STATIC, tactic=TAC_EXECUTION,
            e_value=5.0 if "denied" in rule_id or "yara" in rule_id else 3.8,
            pid=pid, cause_key=keyed_token_u64("static", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id.startswith(("sensor.", "protect.", "fusion.")):
        tac = TAC_CREDENTIAL if "cred" in rule_id else (
            TAC_PERSISTENCE if "persist" in rule_id else (
                TAC_IMPACT if "document" in rule_id else TAC_DEFENSE_EVASION
            )
        )
        return MeshObservation(
            ts_ns=now, plane=PLANE_KERNEL, tactic=tac,
            e_value=5.0 if rule_id in ("fusion.major", "sensor.memory_execution", "sensor.credential_egress") else 3.6,
            pid=pid, cause_key=keyed_token_u64("kern", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id.startswith(("process.", "mem.")):
        return MeshObservation(
            ts_ns=now, plane=PLANE_MEMORY if "mapping" in rule_id or "anonymous" in rule_id or rule_id.startswith("mem.") else PLANE_KERNEL,
            tactic=TAC_DEFENSE_EVASION, e_value=4.8, pid=pid,
            cause_key=keyed_token_u64("mem", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    if rule_id.startswith("immune."):
        return MeshObservation(
            ts_ns=now, plane=PLANE_IMMUNE, tactic=TAC_PERSISTENCE if "persist" in rule_id else TAC_IMPACT,
            e_value=5.8 if ("frozen" in rule_id or "persist" in rule_id) else 4.0, pid=pid,
            cause_key=keyed_token_u64("imm", f"{rule_id}:{pid}:{now // 1_000_000_000}"),
        )
    return None


def dispatch_monitor_signal(monitor: Any, level: str, subject: Any, reason: str, rule_id: str | None) -> MeshVerdict | None:
    """Bridge live monitor.py alerts into HearthMeshEngine and execute safe surgical cues."""
    mesh = getattr(monitor, "mesh", None)
    if mesh is None or not rule_id or level not in ("review", "match", "error"):
        return None
    obs = observation_from_alert(rule_id, str(reason or ""))
    if obs is None:
        return None
    verdict = mesh.ingest(obs)
    if verdict.learning_frozen and hasattr(monitor, "lost_evidence"):
        monitor.lost_evidence()
    for cue in verdict.cues:
        if cue.cue_kind == CUE_MEM_INSPECT and cue.target_pid > 1:
            procs = getattr(monitor, "processes", None)
            if procs is not None and hasattr(procs, "pending"):
                procs.pending[str(cue.target_pid)] = None
        elif cue.cue_kind == CUE_IMMUNE_PRE_SHADOW:
            if hasattr(monitor, "_preserve_bulk_dir_clean"):
                for bdir in getattr(monitor, "bulk", ())[:2]:
                    monitor._preserve_bulk_dir_clean(bdir)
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
    "observation_from_alert",
    "dispatch_monitor_signal",
    "status_snapshot",
    "redact_mesh_summary",
]
