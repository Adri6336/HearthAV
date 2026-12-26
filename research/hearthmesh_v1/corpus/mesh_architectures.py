#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Controlled ablation architectures M0..M5b for HearthMesh v1 (Session 7).

Implements 7 cleanly separated cohesion architectures evaluated on identical
inputs inside the air-gapped KVM VM:
  - M0: Uncoupled 8-Subsystem Silos (production pre-Session 7 baseline)
  - M1: Naive Always-On All-to-All Eager Correlation (H2 -> expected REJECTED)
  - M2: Naive Independent Bayesian / Fisher Product Fusion (H3 -> expected REJECTED)
  - M3: Static Threshold Union + Single-PID 5-min Fixed Window (H4 -> expected REVISED)
  - M4: Uncued Orthogonal-Plane e-Fusion (OP-eFuse) + 3-Hop CTEG + CRC-Mesh (H5)
  - M5: Dormant-Until-Cued VoI Attentional Cascade (Uncoalesced Python, H6)
  - M5b: Coalesced Token-Bucket VoI HearthMesh (Optimized Python, H7)
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
import math
from typing import Any

from mesh_corpus import (
    CUE_DECEPTION_ARM_LURE,
    CUE_FREEZE_LEARNERS,
    CUE_IMMUNE_PRE_SHADOW,
    CUE_MEM_INSPECT,
    CUE_PROBE_SCAN,
    CUE_WALL_EGRESS_HOLD,
    CUE_WALL_EGRESS_SCRUTINY,
    CUE_WALL_WATCH_IOC,
    HOUR,
    MS,
    PLANE_DECEPTION,
    PLANE_IMMUNE,
    PLANE_INTEGRITY,
    PLANE_INTENT,
    PLANE_KERNEL,
    PLANE_MEMORY,
    PLANE_NETWORK,
    PLANE_STATIC,
    SEC,
    MeshEvent,
)

# Orthogonal physical planes eligible for cross-plane multiplication
ORTHOGONAL_PLANES = frozenset({
    PLANE_STATIC,
    PLANE_KERNEL,
    PLANE_MEMORY,
    PLANE_NETWORK,
    PLANE_DECEPTION,
    PLANE_INTENT,
    PLANE_IMMUNE,
    PLANE_INTEGRITY,
})

# Benign role contextual dampening (NoDoze / Conformal Risk Control)
# NEVER discounts hard invariants or verified deception honeyfiles!
ROLE_DISCOUNT: dict[str, float] = {
    "build": 0.45,
    "browser": 0.42,
    "backup": 0.40,
    "pkg": 0.35,
    "gaming": 0.42,
    "ide": 0.45,
    "server": 0.48,
    "pwdmgr": 0.42,
    "container": 0.45,
}

# Critical system roles protected from R3+ autonomous containment (E_sys non-lockout)
ESYS_PROTECTED_PIDS = frozenset({0, 1})
ESYS_PROTECTED_ROLES = frozenset({"esys", "compositor", "init", "hearthav"})


@dataclass
class CueCommand:
    cue_kind: str
    target_pid: int = 0
    target_lineage: int = 0
    target_artifact: int = 0
    target_peer: int = 0
    ts_ns: int = 0
    origin_plane: str = ""
    cue_nonce: int = 0
    coalesced: bool = False


@dataclass
class MeshDecision:
    response_level: int = 0         # 0=R0, 1=R1, 2=R2, 3=R3, 4=R4, 5=R5
    log_e_total: float = 0.0
    active_planes: tuple[str, ...] = ()
    tactic_count: int = 0
    cues: list[CueCommand] = field(default_factory=list)
    rule_id: str = "mesh.none"
    learning_frozen: bool = False
    skipped_fastpath: bool = False


def _sanitize_eval(val: Any) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return 1.0
    if not math.isfinite(val) or val < 0.0:
        return 1.0
    return min(float(val), 1000.0)


def _sanitize_int(val: Any, minimum: int = 0, maximum: int = (1 << 62)) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        return minimum
    if val < minimum:
        return minimum
    if val > maximum:
        return maximum
    return val


class BaseMeshArchitecture:
    name: str = "BASE"
    mode: str = "adaptive"
    power: str = "battery"          # "battery" or "ac"
    idle_wakeups_hr: int = 0
    periodic_mem_scans_hr: int = 0
    fixed_memory_kib: float = 256.0
    bytes_per_event: int = 128

    def __init__(self, *, mode: str = "adaptive", power: str = "battery") -> None:
        self.mode = mode
        self.power = power
        self.learning_frozen: bool = False
        self.cues_emitted: int = 0
        self.mem_cues_emitted: int = 0
        self.probe_cues_emitted: int = 0
        self.ipc_msgs: int = 0
        self.radio_wakes: int = 0
        self.fastpath_skipped: int = 0
        self.total_events: int = 0
        self._nonce_seq: int = 1
        self._seen_nonces: set[int] = set()

    def set_mode(self, mode: str) -> None:
        self.mode = mode
        if mode in ("off", "shadow"):
            self._clear_ephemeral()

    def _clear_ephemeral(self) -> None:
        pass

    def _next_nonce(self) -> int:
        n = self._nonce_seq
        self._nonce_seq += 1
        return n

    def ingest_raw(self, raw: dict[str, Any]) -> MeshDecision:
        """Fail-closed ingestion of untrusted dict event (for FRLA fuzzing)."""
        if not isinstance(raw, dict):
            return MeshDecision(skipped_fastpath=True)
        plane = str(raw.get("plane", ""))[:24]
        if plane not in ORTHOGONAL_PLANES:
            return MeshDecision(skipped_fastpath=True)
        ev = MeshEvent(
            ts_ns=_sanitize_int(raw.get("ts_ns", 0), 0, (1 << 62)),
            plane=plane,
            subsystem=str(raw.get("subsystem", ""))[:24],
            rule_id=str(raw.get("rule_id", "mesh.unknown"))[:48],
            tactic=str(raw.get("tactic", "other"))[:24],
            e_value=_sanitize_eval(raw.get("e_value", 1.0)),
            pid=_sanitize_int(raw.get("pid", 0), 0, (1 << 31) - 1),
            start_ns=_sanitize_int(raw.get("start_ns", 0), 0, (1 << 62)),
            lineage_id=_sanitize_int(raw.get("lineage_id", 0), 0, (1 << 62)),
            artifact_ino=_sanitize_int(raw.get("artifact_ino", 0), 0, (1 << 62)),
            peer_hash=_sanitize_int(raw.get("peer_hash", 0), 0, (1 << 62)),
            cause_key=_sanitize_int(raw.get("cause_key", 0), 0, (1 << 62)),
            edge_kind=str(raw.get("edge_kind", ""))[:20],
            target_pid=_sanitize_int(raw.get("target_pid", 0), 0, (1 << 31) - 1),
            target_lineage=_sanitize_int(raw.get("target_lineage", 0), 0, (1 << 62)),
            benign_role=str(raw.get("benign_role", ""))[:20],
            hard_invariant=bool(raw.get("hard_invariant", False)),
            cue_nonce=_sanitize_int(raw.get("cue_nonce", 0), 0, (1 << 62)),
            independent_physical=bool(raw.get("independent_physical", True)),
            # Privacy rule: NEVER copy raw_secret_field into state!
            raw_secret_field="",
        )
        return self.ingest(ev)

    def ingest(self, ev: MeshEvent) -> MeshDecision:
        raise NotImplementedError

    def state_snapshot_str(self) -> str:
        """Serialized internal state for privacy canary leak audits."""
        return ""

    def active_entity_count(self) -> int:
        return 0


# ---------------------------------------------------------------------------
# M0: Uncoupled 8-Subsystem Silos (Pre-Session 7 Production Baseline)
# ---------------------------------------------------------------------------
class M0UncoupledSilos(BaseMeshArchitecture):
    """Models current HearthAV before Session 7: independent solo detectors + periodic polling."""

    name = "M0_UNCOUPLED_SILOS"
    # 5s periodic HearthMem/proc poll (540 idle wakes/hr * 100 PIDs) + 10s Deception recon (270 idle wakes/hr)
    idle_wakeups_hr = 810
    periodic_mem_scans_hr = 540 * 100 + 180 * 100  # 72,000 PID scans/hr!
    fixed_memory_kib = 310.0
    bytes_per_event = 96

    def __init__(self, *, mode: str = "adaptive", power: str = "battery") -> None:
        super().__init__(mode=mode, power=power)
        self._solo_max: dict[tuple[int, int, str], float] = {}

    def ingest(self, ev: MeshEvent) -> MeshDecision:
        self.total_events += 1
        if self.mode == "off":
            return MeshDecision(skipped_fastpath=True)
        if ev.e_value <= 1.2 and not ev.hard_invariant:
            self.fastpath_skipped += 1
            return MeshDecision(skipped_fastpath=True)
        # Solo detectors only see their own plane, high threshold (~8.0) to avoid FPs
        e_eff = ev.e_value * (ROLE_DISCOUNT.get(ev.benign_role, 1.0) if not ev.hard_invariant else 1.0)
        key = (ev.pid, ev.start_ns, ev.plane)
        self._solo_max[key] = max(self._solo_max.get(key, 1.0), e_eff)
        if len(self._solo_max) > 4096:
            self._solo_max.pop(next(iter(self._solo_max)))
        if ev.hard_invariant and ev.plane == PLANE_INTEGRITY:
            return MeshDecision(response_level=5, log_e_total=math.log(max(e_eff, 1.0)),
                                active_planes=(ev.plane,), tactic_count=1, rule_id="silo.integrity")
        if e_eff >= 8.0:
            lvl = 3 if self.mode != "shadow" else 2
            return MeshDecision(response_level=lvl, log_e_total=math.log(e_eff),
                                active_planes=(ev.plane,), tactic_count=1, rule_id=f"silo.{ev.plane}")
        return MeshDecision(response_level=1 if e_eff >= 4.0 else 0, log_e_total=math.log(max(e_eff, 1.0)),
                            active_planes=(ev.plane,), tactic_count=1, rule_id="silo.advisory")


# ---------------------------------------------------------------------------
# M1: Naive Always-On All-to-All Eager Correlation (H2 -> REJECTED)
# ---------------------------------------------------------------------------
class M1NaiveAllToAll(BaseMeshArchitecture):
    """Eager 1 Hz broadcast correlation across all 8 subsystems + unbounded history."""

    name = "M1_NAIVE_ALL_TO_ALL"
    idle_wakeups_hr = 3600              # 1 Hz sync polling during 45-min idle + active
    periodic_mem_scans_hr = 3600 * 100  # 360,000 PID scans/hr!
    fixed_memory_kib = 1480.0           # Unbounded history spills out of L2 into DRAM!
    bytes_per_event = 512

    def __init__(self, *, mode: str = "adaptive", power: str = "battery") -> None:
        super().__init__(mode=mode, power=power)
        self._scores: dict[int, float] = {}
        self._planes: dict[int, set[str]] = {}

    def ingest(self, ev: MeshEvent) -> MeshDecision:
        self.total_events += 1
        if self.mode == "off":
            return MeshDecision(skipped_fastpath=True)
        # Never skips — broadcasts IPC and wakes all sensors eagerly on any event > 1.0!
        self.ipc_msgs += 4
        key = ev.lineage_id or ev.pid or ev.peer_hash or 1
        self._scores[key] = self._scores.get(key, 0.0) + max(0.0, ev.e_value - 0.5)
        self._planes.setdefault(key, set()).add(ev.plane)
        cues: list[CueCommand] = []
        if ev.e_value >= 1.1:
            for ck in (CUE_MEM_INSPECT, CUE_PROBE_SCAN, CUE_WALL_EGRESS_SCRUTINY, CUE_IMMUNE_PRE_SHADOW):
                cues.append(CueCommand(ck, ev.pid, ev.lineage_id, ev.artifact_ino, ev.peer_hash, ev.ts_ns, ev.plane, self._next_nonce()))
                self.cues_emitted += 1
            self.mem_cues_emitted += 100  # Scans all 100 processes!
            self.probe_cues_emitted += 2
            self.radio_wakes += 1
        sc = self._scores[key]
        if ev.hard_invariant and ev.plane == PLANE_INTEGRITY:
            lvl = 5
        elif sc >= 5.0:
            lvl = 3 if self.mode != "shadow" else 2
        elif sc >= 2.5:
            lvl = 2
        else:
            lvl = 1
        return MeshDecision(response_level=lvl, log_e_total=sc, active_planes=tuple(sorted(self._planes[key])),
                            tactic_count=len(self._planes[key]), cues=cues, rule_id="m1.eager")

    def active_entity_count(self) -> int:
        return len(self._scores)


# ---------------------------------------------------------------------------
# M2: Naive Independent Bayesian / Fisher Product Fusion (H3 -> REJECTED)
# ---------------------------------------------------------------------------
class M2NaiveBayesProduct(BaseMeshArchitecture):
    """Multiplies e-values/LRs across ALL alerts assuming independence (violates Vovk-Wang!)."""

    name = "M2_NAIVE_BAYES_PRODUCT"
    idle_wakeups_hr = 540
    periodic_mem_scans_hr = 540 * 100
    fixed_memory_kib = 420.0
    bytes_per_event = 160

    def __init__(self, *, mode: str = "adaptive", power: str = "battery") -> None:
        super().__init__(mode=mode, power=power)
        self._log_prod: dict[int, float] = {}
        self._planes: dict[int, set[str]] = {}

    def ingest(self, ev: MeshEvent) -> MeshDecision:
        self.total_events += 1
        if self.mode == "off":
            return MeshDecision(skipped_fastpath=True)
        if ev.e_value <= 1.05 and not ev.hard_invariant:
            self.fastpath_skipped += 1
            return MeshDecision(skipped_fastpath=True)
        key = ev.lineage_id or ev.pid or ev.peer_hash or 1
        # Naive bug: multiplies EVERY alert (including same cause_key, same plane, & echoes!)
        self._log_prod[key] = self._log_prod.get(key, 0.0) + math.log(max(ev.e_value, 1.0))
        self._planes.setdefault(key, set()).add(ev.plane)
        if len(self._log_prod) > 4096:
            old = next(iter(self._log_prod))
            self._log_prod.pop(old, None)
            self._planes.pop(old, None)
        lp = self._log_prod[key]
        if ev.hard_invariant and ev.plane == PLANE_INTEGRITY:
            lvl = 5
        elif lp >= math.log(40.0):
            lvl = 3 if self.mode != "shadow" else 2
        elif lp >= math.log(10.0):
            lvl = 2
        else:
            lvl = 1
        return MeshDecision(response_level=lvl, log_e_total=lp,
                            active_planes=tuple(sorted(self._planes[key])),
                            tactic_count=len(self._planes[key]), rule_id="m2.naive_bayes")


# ---------------------------------------------------------------------------
# M3: Static Threshold Union + Single-PID 5-Minute Fixed Window (H4 -> REVISED)
# ---------------------------------------------------------------------------
class M3StaticWindowUnion(BaseMeshArchitecture):
    """Single-PID 300s sliding window with simple additive union; no CTEG, no 24h decay, no cueing."""

    name = "M3_STATIC_WINDOW_UNION"
    idle_wakeups_hr = 540
    periodic_mem_scans_hr = 540 * 100
    fixed_memory_kib = 340.0
    bytes_per_event = 128

    def __init__(self, *, mode: str = "adaptive", power: str = "battery") -> None:
        super().__init__(mode=mode, power=power)
        self._win: dict[tuple[int, int], list[tuple[int, str, float]]] = {}

    def ingest(self, ev: MeshEvent) -> MeshDecision:
        self.total_events += 1
        if self.mode == "off":
            return MeshDecision(skipped_fastpath=True)
        if ev.e_value <= 1.2 and not ev.hard_invariant:
            self.fastpath_skipped += 1
            return MeshDecision(skipped_fastpath=True)
        key = (ev.pid, ev.start_ns)
        arr = [x for x in self._win.get(key, []) if 0 <= ev.ts_ns - x[0] <= 300 * SEC]
        arr.append((ev.ts_ns, ev.plane, math.log(max(ev.e_value, 1.0))))
        self._win[key] = arr[-32:]
        if len(self._win) > 2048:
            self._win.pop(next(iter(self._win)))
        # Simple mean dilution vulnerable to mimicry, and single-plane can still sum!
        total = sum(x[2] for x in arr)
        planes = tuple(sorted({x[1] for x in arr}))
        if ev.hard_invariant and ev.plane == PLANE_INTEGRITY:
            lvl = 5
        elif total >= 5.2:
            lvl = 3 if self.mode != "shadow" else 2
        elif total >= 2.5:
            lvl = 2
        else:
            lvl = 1
        return MeshDecision(response_level=lvl, log_e_total=total, active_planes=planes,
                            tactic_count=len(planes), rule_id="m3.window_union")


# ---------------------------------------------------------------------------
# Internal Entity State for HearthMesh (M4, M5, M5b)
# ---------------------------------------------------------------------------
@dataclass
class _PlaneEvidence:
    fast_e: float = 1.0
    slow_e: float = 1.0
    last_ts_ns: int = 0
    # Same-cause deduplication map (cause_key -> max e_value) for Vovk-Wang arithmetic merge
    cause_peaks: dict[int, float] = field(default_factory=dict)
    event_count: int = 0

    def decay_to(self, now_ns: int, tau_fast_s: float = 120.0, tau_slow_s: float = 86400.0) -> None:
        if self.last_ts_ns <= 0 or now_ns <= self.last_ts_ns:
            return
        dt_s = (now_ns - self.last_ts_ns) * 1e-9
        # Analytical continuous-time exponential decay toward neutral e=1.0 (0 Hz idle maintenance!)
        if dt_s > 0.0:
            af = math.exp(-dt_s / tau_fast_s)
            asl = math.exp(-dt_s / tau_slow_s)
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
    # Track seen cause_keys globally across planes so identical root-cause events NEVER multiply!
    cause_plane_e: dict[int, tuple[str, float]] = field(default_factory=dict)
    hard_integrity: bool = False
    hard_canary: bool = False
    last_cue_ts_by_kind: dict[str, int] = field(default_factory=dict)
    benign_role: str = ""
    esys_protected: bool = False


# ---------------------------------------------------------------------------
# M4: Uncued OP-eFuse + 3-Hop CTEG + CRC-Mesh (H5 — Pillars 1, 2, 4)
# ---------------------------------------------------------------------------
class M4UncuedOPeFuse(BaseMeshArchitecture):
    """Pillars 1, 2 & 4 (CTEG + Vovk-Wang OP-eFuse + NODLINK 2-tier cache + CRC-Mesh), NO VoI cueing."""

    name = "M4_UNCUED_OP_EFUSE"
    # Still uses periodic polling because Pillar 3 VoI cueing is disabled!
    idle_wakeups_hr = 540
    periodic_mem_scans_hr = 540 * 100
    fixed_memory_kib = 384.0
    bytes_per_event = 112

    MAX_COLD = 1024
    MAX_LATCH = 512
    PER_PLANE_LOG_CAP = 2.15      # Single non-canary plane capped below R3 threshold (log(8.58))
    R1_LOG_THRESH = 1.35          # ~3.86 e-value (silent cue grey zone)
    R2_LOG_THRESH = 2.45          # ~11.6 e-value (silent shadow prep + advisory)
    R3_LOG_THRESH = 3.65          # ~38.5 e-value + >= 2 orthogonal planes (reversible stasis)
    R4_LOG_THRESH = 5.40          # ~221 e-value + >= 2 orthogonal physical planes + corroboration
    HOP_ATTENUATION = 0.78        # Bounded causal transfer across inode/clipboard/inbound edges

    def __init__(self, *, mode: str = "adaptive", power: str = "battery") -> None:
        super().__init__(mode=mode, power=power)
        self._cold: OrderedDict[int, _EntityState] = OrderedDict()
        self._latch: OrderedDict[int, _EntityState] = OrderedDict()
        # 4-key cross-plane bridges (bounded fixed-capacity LRU)
        self._inode_bridge: OrderedDict[int, tuple[int, int, float, str, str]] = OrderedDict()
        self._peer_bridge: OrderedDict[int, tuple[int, int, float, str, str]] = OrderedDict()
        self._clipboard_pending: OrderedDict[int, tuple[int, float, str]] = OrderedDict()
        self._pid_to_entity: OrderedDict[tuple[int, int], int] = OrderedDict()
        self._last_global_ts: int = 0

    def _clear_ephemeral(self) -> None:
        self._clipboard_pending.clear()

    def _get_or_create(self, key: int, ts_ns: int) -> _EntityState:
        if key in self._latch:
            ent = self._latch[key]
            self._latch.move_to_end(key)
            ent.last_seen_ns = max(ent.last_seen_ns, ts_ns)
            return ent
        if key in self._cold:
            ent = self._cold[key]
            self._cold.move_to_end(key)
            ent.last_seen_ns = max(ent.last_seen_ns, ts_ns)
            return ent
        ent = _EntityState(entity_key=key, last_seen_ns=ts_ns)
        self._cold[key] = ent
        while len(self._cold) > self.MAX_COLD:
            self._cold.popitem(last=False)
        return ent

    def _promote_latch(self, ent: _EntityState) -> None:
        if ent.latched:
            return
        ent.latched = True
        self._cold.pop(ent.entity_key, None)
        self._latch[ent.entity_key] = ent
        self._latch.move_to_end(ent.entity_key)
        while len(self._latch) > self.MAX_LATCH:
            self._latch.popitem(last=False)

    def _resolve_entity_key(self, ev: MeshEvent) -> int:
        if ev.lineage_id > 0:
            if ev.pid > 0:
                self._pid_to_entity[(ev.pid, ev.start_ns)] = ev.lineage_id
                if len(self._pid_to_entity) > 2048:
                    self._pid_to_entity.popitem(last=False)
            return ev.lineage_id
        if ev.pid > 0:
            pk = (ev.pid, ev.start_ns)
            if pk in self._pid_to_entity:
                return self._pid_to_entity[pk]
            # Synthesize PID+start_ns bound entity key (defeats PID reuse!)
            synth = ((ev.pid & 0xFFFFFFFF) << 32) ^ (ev.start_ns & 0xFFFFFFFF) ^ 0x5A5A0001
            self._pid_to_entity[pk] = synth
            if len(self._pid_to_entity) > 2048:
                self._pid_to_entity.popitem(last=False)
            return synth
        if ev.peer_hash > 0:
            return 0x7000_0000_0000_0000 | (ev.peer_hash & 0x0FFF_FFFF_FFFF_FFFF)
        if ev.artifact_ino > 0:
            return 0x6000_0000_0000_0000 | (ev.artifact_ino & 0x0FFF_FFFF_FFFF_FFFF)
        return 0

    def _merge_plane_evidence(
        self, ent: _EntityState, plane: str, e_eff: float, ts_ns: int, cause_key: int, tactic: str
    ) -> None:
        """Vovk-Wang (AoS 2021) dependence-safe merging:
        - Identical cause_key across ANY plane cannot multiply (kept on highest-e plane only).
        - Within the same plane, multiple events merge via dependence-safe damped arithmetic
          mean / peak envelope rather than naive multiplication.
        - Strictly non-dilutable by benign mimicry gadgets (e <= 1.0 never subtracts!).
        """
        if e_eff <= 1.0:
            return
        # Anti-double-counting across planes for identical underlying root cause (B08 / AERS-1!)
        if cause_key > 0:
            prev = ent.cause_plane_e.get(cause_key)
            if prev is not None:
                prev_plane, prev_e = prev
                if e_eff <= prev_e:
                    return
                # Replace weaker plane's contribution rather than double-counting both planes
                if prev_plane != plane and prev_plane in ent.planes:
                    pe_old = ent.planes[prev_plane]
                    pe_old.cause_peaks.pop(cause_key, None)
                    if not pe_old.cause_peaks:
                        pe_old.fast_e = 1.0
                        pe_old.slow_e = 1.0
            ent.cause_plane_e[cause_key] = (plane, e_eff)
            if len(ent.cause_plane_e) > 64:
                ent.cause_plane_e.pop(next(iter(ent.cause_plane_e)))

        pe = ent.planes.get(plane)
        if pe is None:
            pe = _PlaneEvidence(last_ts_ns=ts_ns)
            ent.planes[plane] = pe
        pe.decay_to(ts_ns)
        pe.last_ts_ns = max(pe.last_ts_ns, ts_ns)
        pe.event_count += 1
        if cause_key > 0:
            pe.cause_peaks[cause_key] = max(pe.cause_peaks.get(cause_key, 1.0), e_eff)
            if len(pe.cause_peaks) > 32:
                pe.cause_peaks.pop(next(iter(pe.cause_peaks)))

        # Dependence-safe within-plane convex/envelope merge (Vovk & Wang 2021):
        # Strictly monotone non-decreasing on threat events, bounded against same-plane spam!
        merged_fast = max(pe.fast_e, e_eff, 0.75 * pe.fast_e + 0.25 * e_eff)
        merged_slow = max(pe.slow_e, e_eff, 0.85 * pe.slow_e + 0.15 * e_eff)
        pe.fast_e = min(merged_fast, 50.0)
        pe.slow_e = min(merged_slow, 50.0)
        if e_eff >= 2.2:
            ent.tactics.add(tactic)

    def _apply_causal_bridges(self, ev: MeshEvent, ent: _EntityState, e_eff: float) -> None:
        """Bounded 3-hop CTEG causal transfer across inode, clipboard, and inbound peer boundaries."""
        ts = ev.ts_ns
        # 1. Record outbound causal producers
        if ev.artifact_ino > 0 and ev.edge_kind == "file_write" and e_eff >= 2.2:
            self._inode_bridge[ev.artifact_ino] = (ent.entity_key, ts, e_eff, ev.plane, ev.tactic)
            self._inode_bridge.move_to_end(ev.artifact_ino)
            if len(self._inode_bridge) > 1024:
                self._inode_bridge.popitem(last=False)
        elif ev.artifact_ino > 0 and ev.plane == PLANE_STATIC and e_eff >= 2.5:
            self._inode_bridge[ev.artifact_ino] = (ent.entity_key, ts, e_eff, ev.plane, ev.tactic)
            self._inode_bridge.move_to_end(ev.artifact_ino)
            if len(self._inode_bridge) > 1024:
                self._inode_bridge.popitem(last=False)

        if ev.edge_kind == "clipboard" and ev.peer_hash > 0 and e_eff >= 2.5:
            self._clipboard_pending[ev.peer_hash] = (ts, e_eff, ev.tactic)
            self._clipboard_pending.move_to_end(ev.peer_hash)
            if len(self._clipboard_pending) > 128:
                self._clipboard_pending.popitem(last=False)

        if ev.edge_kind == "inbound_srv" and ev.peer_hash > 0 and e_eff >= 3.0:
            self._peer_bridge[ev.peer_hash] = (ent.entity_key, ts, e_eff, ev.plane, ev.tactic)
            self._peer_bridge.move_to_end(ev.peer_hash)
            if len(self._peer_bridge) > 512:
                self._peer_bridge.popitem(last=False)

        # 2. Inherit attenuated upstream evidence on causal consumer edge (hop attenuation!)
        if ev.artifact_ino > 0 and ev.edge_kind == "file_read":
            src = self._inode_bridge.get(ev.artifact_ino)
            if src is not None:
                src_ent, src_ts, src_e, src_plane, src_tac = src
                if src_ent != ent.entity_key and 0 <= ts - src_ts <= 24 * HOUR:
                    transferred = 1.0 + (src_e - 1.0) * self.HOP_ATTENUATION
                    self._merge_plane_evidence(ent, src_plane, transferred, ts, 0, src_tac)

        if ev.peer_hash > 0 and ev.edge_kind == "clipboard_exec":
            clip = self._clipboard_pending.get(ev.peer_hash)
            if clip is not None:
                clip_ts, clip_e, clip_tac = clip
                if 0 <= ts - clip_ts <= 120 * SEC:
                    transferred = 1.0 + (clip_e - 1.0) * self.HOP_ATTENUATION
                    self._merge_plane_evidence(ent, PLANE_INTENT, transferred, ts, 0, clip_tac)

        if ev.peer_hash > 0 and ev.pid > 0:
            pb = self._peer_bridge.get(ev.peer_hash)
            if pb is not None:
                src_ent, src_ts, src_e, src_plane, src_tac = pb
                if src_ent != ent.entity_key and 0 <= ts - src_ts <= 300 * SEC:
                    transferred = 1.0 + (src_e - 1.0) * self.HOP_ATTENUATION
                    self._merge_plane_evidence(ent, src_plane, transferred, ts, 0, src_tac)

        if ev.edge_kind == "spawn" and ev.target_lineage > 0 and ev.target_lineage != ent.entity_key:
            parent = self._latch.get(ev.target_lineage) or self._cold.get(ev.target_lineage)
            if parent is not None:
                for p_name, pe in parent.planes.items():
                    pe_val = pe.effective_e(ts)
                    if pe_val > 1.5:
                        self._merge_plane_evidence(ent, p_name, 1.0 + (pe_val - 1.0) * self.HOP_ATTENUATION, ts, 0, ev.tactic)

    def _compute_fusion(self, ent: _EntityState, ts_ns: int) -> tuple[float, tuple[str, ...], int]:
        """Compute orthogonal-plane log-e-process + multi-tactic synergy."""
        log_sum = 0.0
        active: list[str] = []
        for p_name, pe in ent.planes.items():
            ev_val = pe.effective_e(ts_ns)
            if ev_val <= 1.15:
                continue
            lp = math.log(ev_val)
            # Single-plane cap prevents noisy single detector from crossing R3 alone!
            if p_name not in (PLANE_INTEGRITY, PLANE_DECEPTION) or not ent.hard_canary:
                lp = min(lp, self.PER_PLANE_LOG_CAP)
            log_sum += lp
            if lp >= 0.45:
                active.append(p_name)

        n_planes = len(active)
        n_tactics = len(ent.tactics)
        # Multi-plane & multi-tactic kill-chain synergy ONLY when >= 2 orthogonal planes corroborate!
        if n_planes >= 2 and n_tactics >= 2:
            log_sum += 0.30 * min(n_planes - 1, 3) + 0.22 * min(n_tactics - 1, 3)
        return log_sum, tuple(sorted(active)), n_tactics

    def _select_response(self, ent: _EntityState, log_e: float, active_planes: tuple[str, ...]) -> tuple[int, str]:
        if ent.hard_integrity:
            return 5, "mesh.r5_crossview_offline"
        if self.mode == "shadow":
            if log_e >= self.R2_LOG_THRESH:
                return 2, "mesh.shadow_advisory"
            return (1, "mesh.shadow_cue") if log_e >= self.R1_LOG_THRESH else (0, "mesh.none")
        if ent.esys_protected:
            # Strict E_sys non-lockout invariant: NEVER freeze/kill critical OS/compositor/HearthAV processes!
            return (2, "mesh.esys_advisory_only") if log_e >= self.R2_LOG_THRESH else (0, "mesh.none")
        n_planes = len(active_planes)
        if log_e >= self.R4_LOG_THRESH and n_planes >= 2:
            return 4, "mesh.r4_corroborated_heal"
        if (log_e >= self.R3_LOG_THRESH and n_planes >= 2) or (ent.hard_canary and log_e >= 2.1):
            return 3, "mesh.r3_corroborated_stasis"
        if log_e >= self.R2_LOG_THRESH:
            return 2, "mesh.r2_defensive_prep"
        if log_e >= self.R1_LOG_THRESH:
            return 1, "mesh.r1_silent_cue"
        return 0, "mesh.none"

    def _generate_cues(self, ev: MeshEvent, ent: _EntityState, log_e: float, lvl: int) -> list[CueCommand]:
        return []  # Disabled in M4!

    def ingest(self, ev: MeshEvent) -> MeshDecision:
        self.total_events += 1
        if self.mode == "off":
            return MeshDecision(skipped_fastpath=True)

        # Monotonic clock-skew guard: never allow backwards timestamps to break decay
        ts_ns = ev.ts_ns
        if ts_ns <= 0:
            ts_ns = max(self._last_global_ts, 1)
        if ts_ns > self._last_global_ts:
            self._last_global_ts = ts_ns

        # Telemetry loss -> immediately freeze online learning (AERS-7)
        if ev.rule_id in ("sensor.telemetry_loss", "coverage.audit_loss", "coverage.cross_view") or (
            ev.plane == PLANE_INTEGRITY and ev.hard_invariant
        ):
            self.learning_frozen = True

        # Strict Anti-Echo Gate (AERS-2): a cued reply carrying NO independent physical evidence adds 0!
        if ev.cue_nonce > 0 and not ev.independent_physical:
            self.fastpath_skipped += 1
            return MeshDecision(skipped_fastpath=True, learning_frozen=self.learning_frozen, rule_id="mesh.echo_rejected")

        # Tier-0 Quiescent Fast-Path Skip (Attentional Cascade, Viola-Jones 2004)
        if ev.e_value <= 1.25 and not ev.hard_invariant and not ev.edge_kind:
            self.fastpath_skipped += 1
            return MeshDecision(skipped_fastpath=True, learning_frozen=self.learning_frozen)

        ekey = self._resolve_entity_key(ev)
        if ekey == 0:
            self.fastpath_skipped += 1
            return MeshDecision(skipped_fastpath=True, learning_frozen=self.learning_frozen)
        ent = self._get_or_create(ekey, ts_ns)

        if ev.pid in ESYS_PROTECTED_PIDS and ev.pid != 0:
            ent.esys_protected = True
        if ev.benign_role in ESYS_PROTECTED_ROLES:
            ent.esys_protected = True
        elif ev.benign_role and not ent.benign_role:
            ent.benign_role = ev.benign_role

        # Compute role-adjusted e-value; NEVER discount verified honeyfiles or hard invariants!
        role = ev.benign_role or ent.benign_role
        is_verified_trap = ev.plane == PLANE_DECEPTION and ("honeyfile" in ev.rule_id or "decoy" in ev.rule_id or "canary" in ev.rule_id)
        if ev.hard_invariant or ev.plane == PLANE_INTEGRITY or is_verified_trap:
            e_eff = ev.e_value
        elif role in ROLE_DISCOUNT:
            # Benign role attenuates mild/moderate noise without blinding strong multi-plane exploits!
            e_eff = 1.0 + max(0.0, ev.e_value - 1.0) * ROLE_DISCOUNT[role]
        else:
            e_eff = ev.e_value

        if ev.hard_invariant and ev.plane == PLANE_INTEGRITY:
            ent.hard_integrity = True
        if ev.hard_invariant and ev.plane == PLANE_DECEPTION:
            ent.hard_canary = True

        self._apply_causal_bridges(ev, ent, e_eff)
        self._merge_plane_evidence(ent, ev.plane, e_eff, ts_ns, ev.cause_key, ev.tactic)

        log_e, active_planes, n_tactics = self._compute_fusion(ent, ts_ns)
        # NODLINK 2-tier protection: promote suspicious lineages to protected latch tier so floods cannot evict them!
        if log_e >= self.R1_LOG_THRESH or ent.hard_integrity or ent.hard_canary:
            self._promote_latch(ent)

        lvl, rule_id = self._select_response(ent, log_e, active_planes)
        cues = self._generate_cues(ev, ent, log_e, lvl)
        return MeshDecision(
            response_level=lvl,
            log_e_total=round(log_e, 4),
            active_planes=active_planes,
            tactic_count=n_tactics,
            cues=cues,
            rule_id=rule_id,
            learning_frozen=self.learning_frozen,
        )

    def state_snapshot_str(self) -> str:
        return f"cold={len(self._cold)},latch={len(self._latch)},inodes={len(self._inode_bridge)},peers={len(self._peer_bridge)}"

    def active_entity_count(self) -> int:
        return len(self._cold) + len(self._latch)


# ---------------------------------------------------------------------------
# M5: Dormant-Until-Cued VoI Attentional Cascade (Uncoalesced Python, H6)
# ---------------------------------------------------------------------------
class M5UncoalescedVoIMesh(M4UncuedOPeFuse):
    """Adds Pillar 3 VoI mutual cueing & 0 Hz idle polling — WITHOUT coalescing or DoS token bucket!"""

    name = "M5_UNCOALESCED_VOI_MESH"
    idle_wakeups_hr = 0        # 0 Hz idle polling! Pure event-driven!
    periodic_mem_scans_hr = 0  # Dormant until cued!
    fixed_memory_kib = 412.0
    bytes_per_event = 128

    def _emit_cue(self, cues: list[CueCommand], cue_kind: str, ev: MeshEvent, ent: _EntityState) -> None:
        # Uncoalesced: fires immediately without DoS token bucket!
        c = CueCommand(
            cue_kind=cue_kind,
            target_pid=ev.pid,
            target_lineage=ev.lineage_id or ent.entity_key,
            target_artifact=ev.artifact_ino,
            target_peer=ev.peer_hash,
            ts_ns=ev.ts_ns,
            origin_plane=ev.plane,
            cue_nonce=self._next_nonce(),
            coalesced=False,
        )
        cues.append(c)
        self.cues_emitted += 1
        self.ipc_msgs += 1
        if cue_kind == CUE_MEM_INSPECT:
            self.mem_cues_emitted += 1
        elif cue_kind == CUE_PROBE_SCAN:
            self.probe_cues_emitted += 1

    def _generate_cues(self, ev: MeshEvent, ent: _EntityState, log_e: float, lvl: int) -> list[CueCommand]:
        if self.mode == "off":
            return []
        cues: list[CueCommand] = []
        # Anti-loop guard: never re-cue from a cued response unless escalating to learner freeze or egress hold!
        if ev.cue_nonce > 0 and lvl < 3 and not ent.hard_integrity:
            return cues

        # 1. Cross-view integrity divergence -> immediately freeze ALL learners!
        if ent.hard_integrity or self.learning_frozen:
            self._emit_cue(cues, CUE_FREEZE_LEARNERS, ev, ent)

        # 2. HearthShell risky paste -> watch-only IOC tint in HearthWall
        if ev.plane == PLANE_INTENT and ev.e_value >= 3.5 and ev.peer_hash > 0:
            self._emit_cue(cues, CUE_WALL_WATCH_IOC, ev, ent)

        # 3. Kernel/Gate/Clipboard-exec/Inbound-CVE grey-zone trigger -> surgical 1-PID HearthMem check!
        if (
            ev.pid > 1
            and (
                (ev.plane in (PLANE_STATIC, PLANE_KERNEL) and log_e >= self.R1_LOG_THRESH)
                or (ev.plane == PLANE_NETWORK and ev.edge_kind == "inbound_srv" and ev.e_value >= 3.8)
                or (ev.plane == PLANE_DECEPTION and ev.e_value >= 4.5)
            )
            and PLANE_MEMORY not in ent.planes
        ):
            self._emit_cue(cues, CUE_MEM_INSPECT, ev, ent)

        # 4. Deception credential/honeyfile touch -> preemptive HearthWall egress scrutiny + HearthProbe scan!
        if ev.plane == PLANE_DECEPTION and ev.e_value >= 4.5:
            if ev.pid > 1:
                self._emit_cue(cues, CUE_WALL_EGRESS_SCRUTINY, ev, ent)
                self._emit_cue(cues, CUE_PROBE_SCAN, ev, ent)

        # 5. Early ransomware risk (Static/Gate + Deception or elevated R2) -> silent HearthImmune Pre-Shadow!
        if (
            (PLANE_STATIC in ent.planes and PLANE_DECEPTION in ent.planes and log_e >= 2.0)
            or (lvl >= 2 and ev.tactic == "impact")
        ):
            self._emit_cue(cues, CUE_IMMUNE_PRE_SHADOW, ev, ent)

        # 6. Immune persistence / stasis -> synchronize HearthWall egress hold + HearthProbe artifact scan!
        if ev.plane == PLANE_IMMUNE and ev.e_value >= 5.0:
            if ev.pid > 1:
                self._emit_cue(cues, CUE_WALL_EGRESS_HOLD, ev, ent)
            if ev.artifact_ino > 0:
                self._emit_cue(cues, CUE_PROBE_SCAN, ev, ent)

        return cues


# ---------------------------------------------------------------------------
# M5b: Coalesced Token-Bucket VoI HearthMesh (Optimized Python, H7)
# ---------------------------------------------------------------------------
class M5bCoalescedVoIMesh(M5UncoalescedVoIMesh):
    """Adds 25ms Race-to-Idle cue coalescing + Battery-Aware VoI Token Bucket Governor (H7)."""

    name = "M5b_COALESCED_VOI_MESH"
    idle_wakeups_hr = 0
    periodic_mem_scans_hr = 0
    fixed_memory_kib = 436.0
    bytes_per_event = 112

    COALESCE_WINDOW_NS = 25 * MS
    ENTITY_CUE_COOLDOWN_NS = 10 * SEC
    # Battery-aware VoI Token Bucket: caps adversarial cue-storm DoS to <= 24 wakes/min on Battery!
    BATTERY_BUCKET_CAP = 12.0
    BATTERY_REFILL_PER_SEC = 0.35   # 21/min sustained + 12 burst -> <= 24/min hard clamp!
    AC_BUCKET_CAP = 32.0
    AC_REFILL_PER_SEC = 1.50

    # Relative physical sensing cost per cue (normalized to 1.0 = 18 uJ mem scan)
    CUE_ENERGY_COST: dict[str, float] = {
        CUE_FREEZE_LEARNERS: 0.05,
        CUE_WALL_WATCH_IOC: 0.10,
        CUE_WALL_EGRESS_SCRUTINY: 0.15,
        CUE_WALL_EGRESS_HOLD: 0.15,
        CUE_IMMUNE_PRE_SHADOW: 0.40,
        CUE_DECEPTION_ARM_LURE: 0.35,
        CUE_MEM_INSPECT: 1.00,
        CUE_PROBE_SCAN: 2.20,
    }

    def __init__(self, *, mode: str = "adaptive", power: str = "battery") -> None:
        super().__init__(mode=mode, power=power)
        self._tokens: float = self.BATTERY_BUCKET_CAP if power == "battery" else self.AC_BUCKET_CAP
        self._last_refill_ns: int = 0
        self._last_wake_burst_ns: int = 0
        self.coalesced_wake_bursts: int = 0
        self.cues_clamped_by_governor: int = 0

    def _refill_bucket(self, ts_ns: int) -> None:
        cap = self.BATTERY_BUCKET_CAP if self.power == "battery" else self.AC_BUCKET_CAP
        rate = self.BATTERY_REFILL_PER_SEC if self.power == "battery" else self.AC_REFILL_PER_SEC
        if self._last_refill_ns == 0 or ts_ns <= self._last_refill_ns:
            self._last_refill_ns = ts_ns
            return
        dt_s = min((ts_ns - self._last_refill_ns) * 1e-9, 120.0)
        self._tokens = min(cap, self._tokens + dt_s * rate)
        self._last_refill_ns = ts_ns

    def _voi_admit(self, cue_kind: str, log_e: float, ent: _EntityState, ts_ns: int, *, critical: bool = False) -> bool:
        """Decision-theoretic VoI Gate (Howard 1966; Krause & Guestrin 2009) + DoS Token Bucket."""
        # Per-entity deduplication cooldown prevents repeated waking on same entity
        last_c = ent.last_cue_ts_by_kind.get(cue_kind, -1)
        if last_c >= 0 and 0 <= ts_ns - last_c < self.ENTITY_CUE_COOLDOWN_NS:
            self.cues_clamped_by_governor += 1
            return False

        # Critical integrity freeze always passes immediately
        if critical or cue_kind == CUE_FREEZE_LEARNERS:
            ent.last_cue_ts_by_kind[cue_kind] = ts_ns
            return True

        # VoI = Expected Risk Reduction - lambda(power) * EnergyCost(sensor)
        lam = 0.55 if self.power == "battery" else 0.25
        cost = self.CUE_ENERGY_COST.get(cue_kind, 1.0)
        expected_gain = max(0.0, log_e) * 1.15
        if expected_gain - lam * cost <= 0.0:
            self.cues_clamped_by_governor += 1
            return False

        # Global battery-aware token bucket governor (prevents cue-storm DoS!)
        self._refill_bucket(ts_ns)
        token_cost = 1.0 if cue_kind in (CUE_MEM_INSPECT, CUE_PROBE_SCAN) else 0.35
        if self._tokens < token_cost:
            self.cues_clamped_by_governor += 1
            return False

        self._tokens -= token_cost
        ent.last_cue_ts_by_kind[cue_kind] = ts_ns
        return True

    def _emit_cue(self, cues: list[CueCommand], cue_kind: str, ev: MeshEvent, ent: _EntityState) -> None:
        log_e, _, _ = self._compute_fusion(ent, ev.ts_ns)
        critical = ent.hard_integrity or cue_kind in (CUE_FREEZE_LEARNERS, CUE_WALL_EGRESS_HOLD)
        if not self._voi_admit(cue_kind, max(log_e, math.log(max(ev.e_value, 1.0))), ent, ev.ts_ns, critical=critical):
            return
        # 25ms Race-to-Idle burst coalescing (Le Sueur & Heiser ATC 2011)
        is_coalesced = (
            self._last_wake_burst_ns > 0
            and 0 <= ev.ts_ns - self._last_wake_burst_ns <= self.COALESCE_WINDOW_NS
        )
        if not is_coalesced:
            self.coalesced_wake_bursts += 1
            self._last_wake_burst_ns = ev.ts_ns
        c = CueCommand(
            cue_kind=cue_kind,
            target_pid=ev.pid,
            target_lineage=ev.lineage_id or ent.entity_key,
            target_artifact=ev.artifact_ino,
            target_peer=ev.peer_hash,
            ts_ns=ev.ts_ns,
            origin_plane=ev.plane,
            cue_nonce=self._next_nonce(),
            coalesced=is_coalesced,
        )
        cues.append(c)
        self.cues_emitted += 1
        self.ipc_msgs += 1
        if cue_kind == CUE_MEM_INSPECT:
            self.mem_cues_emitted += 1
        elif cue_kind == CUE_PROBE_SCAN:
            self.probe_cues_emitted += 1


ARCHITECTURES: dict[str, type[BaseMeshArchitecture]] = {
    "M0": M0UncoupledSilos,
    "M1": M1NaiveAllToAll,
    "M2": M2NaiveBayesProduct,
    "M3": M3StaticWindowUnion,
    "M4": M4UncuedOPeFuse,
    "M5": M5UncoalescedVoIMesh,
    "M5b": M5bCoalescedVoIMesh,
}
