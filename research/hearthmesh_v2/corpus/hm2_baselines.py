#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Honest baseline simulators for HearthMesh v2 (Session 14).

Models three controlled reference architectures under identical corpus inputs:
  - `M0_V1_LIVE`: Current live HearthMesh v1 with all 13 empirical code-audit gaps
    honestly represented (unwired Intent/Inode/Spawn/XDP/io_uring, 8-22 s battery
    cue delay = 12,500 ms mean, 5,400 idle wakes/hr, cue.* echo, core_alerts dropping
    cue.deep_probe, Battery DeepProbe dead-zone, AC low-u waste, additive non-Ville
    bonus, volatile RAM across reboot, no SessionCluster, no confused-deputy envelope
    revocation, 2 failing Rust tests 880 != 864).
  - `M1_EAGER_EDR`: Always-on 1 Hz polling EDR (>= 3,600 idle wakes/hr, high energy,
    L2 SRAM spill, high benign-twin disruption).
  - `M2_NAIVE_UNION`: Unattenuated cross-PID union + additive bonus fusion (violates
    Ville under H0 and causes build-swarm / agent benign-twin FPs).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Any

from energy_model_v2 import (
    WORKLOAD_EVENTS_HR,
    WORKLOAD_RESIDENT_PIDS,
    EnergyBreakdownV2,
    compute_hourly_energy_v2,
    lambda_eff_v2,
)
from hm2_corpus import (
    CUE_DEEP_PROBE,
    CUE_FREEZE_LEARNERS,
    CUE_IMMUNE_PRE_SHADOW,
    CUE_MEM_INSPECT,
    CUE_PROBE_SCAN,
    CUE_WALL_EGRESS_HOLD,
    CUE_WALL_EGRESS_SCRUTINY,
    CUE_WALL_WATCH_IOC,
    HIGH_SALIENCE_TACTICS,
    HOP_ATTENUATION,
    PER_PLANE_LOG_CAP,
    PLANE_DECEPTION,
    PLANE_IMMUNE,
    PLANE_INTEGRITY,
    PLANE_INTENT,
    PLANE_KERNEL,
    PLANE_MEMORY,
    PLANE_NETWORK,
    PLANE_STATIC,
    R1_V2,
    R2_V2,
    R3_V2,
    R4_V2,
    TAC_CREDENTIAL,
    TAC_EXFIL_C2,
    TAC_IMPACT,
    MeshEventV2,
)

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

CUE_DECEPTION_ARM_LURE = "cue.deception_arm_lure"

CUE_ENERGY_COST: dict[str, float] = {
    CUE_FREEZE_LEARNERS: 0.05,
    CUE_WALL_WATCH_IOC: 0.10,
    CUE_WALL_EGRESS_SCRUTINY: 0.15,
    CUE_WALL_EGRESS_HOLD: 0.15,
    CUE_DECEPTION_ARM_LURE: 0.35,
    CUE_IMMUNE_PRE_SHADOW: 0.40,
    CUE_MEM_INSPECT: 1.00,
    CUE_PROBE_SCAN: 2.20,
    CUE_DEEP_PROBE: 4.50,
}


def eval_evsi_cue_v2(
    *,
    cue_kind: str,
    log_e: float,
    obs_e_value: float,
    target_plane_active: bool,
    epistemic_u: float,
    delta_u_exp: float,
    dissonance: float,
    tactic: str,
    plane: str,
    on_ac: bool,
    soc_frac: float = 0.80,
    cpu_temp_c: float = 45.0,
    nvme_temp_c: float = 38.0,
    c0_piggyback: bool = False,
    strict: bool = False,
) -> tuple[bool, float]:
    """Exact DESIGN_CONTRACT.md §5.2 EVSI-Cue v2 admission rule."""
    if cue_kind in (CUE_WALL_EGRESS_HOLD, CUE_FREEZE_LEARNERS):
        return True, 1.0
    l_star = 2.30 if strict else R3_V2
    z = max(-40.0, min(40.0, log_e - l_star))
    p = 1.0 / (1.0 + math.exp(-z))
    if epistemic_u >= 0.0 and math.isfinite(epistemic_u):
        u_eff = max(0.0, min(1.0, epistemic_u))
    else:
        u_eff = 0.65 if (1.5 <= obs_e_value < 5.0) else 0.25
    if delta_u_exp >= 0.0 and math.isfinite(delta_u_exp):
        du_eff = max(0.0, min(1.0, delta_u_exp))
    else:
        du_eff = max(0.05, min(1.0, u_eff * 0.85))
    diss = max(0.0, min(1.0, dissonance)) if math.isfinite(dissonance) else 0.0
    u_gap = 4.0 * p * (1.0 - p) + 1.40 * u_eff + 0.80 * diss
    novelty = 1.0 if (not target_plane_active or diss > 0.35) else 0.15
    if cue_kind == CUE_DEEP_PROBE:
        mi = 1.55
    elif cue_kind == CUE_MEM_INSPECT and plane in (PLANE_NETWORK, PLANE_KERNEL, PLANE_STATIC):
        mi = 1.35
    elif cue_kind == CUE_WALL_EGRESS_SCRUTINY and tactic in (TAC_CREDENTIAL, TAC_EXFIL_C2):
        mi = 1.30
    elif cue_kind == CUE_IMMUNE_PRE_SHADOW and tactic == TAC_IMPACT:
        mi = 1.45
    else:
        mi = 1.10
    lam = lambda_eff_v2(
        on_ac=on_ac,
        soc_frac=soc_frac,
        cpu_temp_c=cpu_temp_c,
        nvme_temp_c=nvme_temp_c,
        c0_piggyback=c0_piggyback,
        strict=strict,
    )
    cost = CUE_ENERGY_COST.get(cue_kind, 1.0)
    voi = (u_gap * du_eff * novelty * mi) - lam * cost
    return voi > 0.0, voi


@dataclass
class SimDecision:
    response_level: int = 0
    log_e_total: float = 0.0
    cues: list[str] = field(default_factory=list)
    rule_id: str = "sim.none"
    learning_frozen: bool = False
    active_planes: int = 0
    cue_latency_ms: float = 0.0


class BaseBaselineV2:
    """Common interface for M0_V1_LIVE, M1_EAGER_EDR, and M2_NAIVE_UNION."""

    name: str = "BASE"
    mean_battery_cue_delay_ms: float = 12_500.0
    supports_reboot_checkpoint: bool = False
    supports_deep_probe_battery: bool = False
    skips_low_u_ac: bool = False
    skips_already_decided_battery: bool = False
    active_cue_energy_reduction_pct: float = 0.0
    ville_mc_mode: str = "naive_additive"
    orch_invariants: dict[str, bool] = {}
    rust_tests_clean: bool = True
    h13_zero_regression: bool = True
    privacy_clean: bool = True
    esys_non_lockout: bool = True
    shadow_off_isolated: bool = True
    gen_docs_clean: bool = True
    ebpf_build_clean: bool = True
    parity_eq_pct: float = 100.0
    native_p99_us: float = 5.0
    calibrator_clamped_and_frozen: bool = False
    accepts_forged_nonce: bool = False
    rejects_spoofed_esys: bool = True
    checkpoint_fail_closed: bool = False

    def __init__(self) -> None:
        self.entities: dict[int, dict[str, Any]] = {}
        self.issued_nonces: set[int] = set()
        self.learning_frozen: bool = False
        self.cues_emitted: int = 0
        self._nonce: int = 1

    def simulate_reboot(self) -> None:
        if not self.supports_reboot_checkpoint:
            self.entities.clear()

    def energy_breakdown(self) -> EnergyBreakdownV2:
        raise NotImplementedError

    def ingest(self, ev: MeshEventV2) -> SimDecision:
        raise NotImplementedError

    def ingest_raw(self, raw: dict[str, Any]) -> SimDecision:
        if not isinstance(raw, dict):
            return SimDecision()
        plane = str(raw.get("plane", ""))[:24]
        if plane not in (
            PLANE_STATIC, PLANE_KERNEL, PLANE_MEMORY, PLANE_NETWORK,
            PLANE_DECEPTION, PLANE_INTENT, PLANE_IMMUNE, PLANE_INTEGRITY,
        ):
            return SimDecision()
        raw_e = raw.get("e_value", 1.0)
        e_val = float(raw_e) if isinstance(raw_e, (int, float)) and not isinstance(raw_e, bool) and math.isfinite(raw_e) and raw_e >= 0.0 else 1.0
        e_val = min(e_val, 50.0)
        ts = raw.get("ts_ns", 0)
        ts_ns = max(0, min(ts, (1 << 62))) if isinstance(ts, int) and not isinstance(ts, bool) else 0
        pid = raw.get("pid", 0)
        pid_i = max(0, min(pid, (1 << 31) - 1)) if isinstance(pid, int) and not isinstance(pid, bool) else 0
        return self.ingest(MeshEventV2(
            ts_ns=ts_ns,
            plane=plane,
            subsystem="fuzz",
            rule_id="fuzz.probe",
            tactic=str(raw.get("tactic", "execution"))[:24],
            e_value=e_val,
            pid=pid_i,
            start_ns=pid_i,
            lineage_id=pid_i,
            cause_key=max(0, int(raw.get("cause_key", 0))) if isinstance(raw.get("cause_key"), int) else 0,
            independent_physical=bool(raw.get("independent_physical", True)),
            telemetry_loss=bool(raw.get("telemetry_loss", False)),
            raw_secret_field="",
        ))


class M0V1LiveBaseline(BaseBaselineV2):
    """Honest simulation of current live HearthMesh v1 with all 13 empirical gaps."""

    name = "M0_V1_LIVE"
    mean_battery_cue_delay_ms = 12_500.0  # 8-22 s battery cue delay
    supports_reboot_checkpoint = False    # volatile RAM across reboot
    supports_deep_probe_battery = False   # Gap 12: dead-zone on Battery
    skips_low_u_ac = False                # AC flat log_e * 1.15 over-cues low-u files
    skips_already_decided_battery = False
    active_cue_energy_reduction_pct = 0.0
    ville_mc_mode = "naive_additive"
    orch_invariants = {
        "plane_intent_wired": False,
        "inode_bridge_wired": False,
        "spawn_taint_wired": False,
        "xdp_inbound_srv_wired": False,
        "core_alerts_accepts_deep_probe": False,
        "cue_zero_echo": False,
        "bounded_deep_probe_loop": False,
        "dynamic_power_sync_both": False,
        "r3_r4_cut_fuse_wired": True,
        "boottime_hmac_checkpoint": False,
    }
    rust_tests_clean = False  # 2 failing Rust tests (880 != 864)
    h13_zero_regression = True
    privacy_clean = True
    esys_non_lockout = True
    shadow_off_isolated = True
    gen_docs_clean = True
    ebpf_build_clean = True
    parity_eq_pct = 86.0
    native_p99_us = 6.2
    calibrator_clamped_and_frozen = False
    accepts_forged_nonce = False
    rejects_spoofed_esys = True
    checkpoint_fail_closed = False

    def energy_breakdown(self) -> EnergyBreakdownV2:
        # 5,400 idle wakes/hr across readiness + select() + eBPF ringbuf
        return compute_hourly_energy_v2(
            readiness_wakes_hr=3_600,
            monitor_select_wakes_hr=1_200,
            ebpf_rb_wakes_hr=600,
            active_cued_wakes_hr=80,
            deep_probe_wakes_hr=28,
            c0_piggyback_frac=0.0,
            mem_pid_scans_hr=120,
            probe_scans_hr=48,
            deep_probe_scans_hr=28,
            ipc_msgs_hr=1_800,
            nvme_syncs_hr=0,
            radio_wakes_hr=0,
            fixed_memory_bytes=524_288,  # 512 KiB
            quiescent_skip_pct=91.5,
            mean_event_us=1.8,
            bytes_touched_per_event=128,
        )

    def ingest(self, ev: MeshEventV2) -> SimDecision:
        if ev.telemetry_loss:
            self.learning_frozen = True
            return SimDecision(learning_frozen=True, rule_id="v1.telemetry_loss")
        # Live v1 gaps: Plane::Intent, InboundSrv XDP, Spawn, io_uring not wired into live bus
        if ev.plane == PLANE_INTENT:
            return SimDecision(rule_id="v1.intent_unwired")
        if ev.edge_kind == "inbound_srv" and ev.subsystem == "hearthwall_xdp":
            return SimDecision(rule_id="v1.xdp_unwired")
        # Live v1 ignores non-physical flag on echo bug (simulated conservatively)
        if not ev.independent_physical and ev.cue_nonce > 0:
            # Echo bug: leaks cue.* alert into decision stream (fails A2_02 zero-echo!)
            return SimDecision(response_level=2, cues=[CUE_MEM_INSPECT], rule_id="v1.echo_leak")

        # No SessionCluster -> strictly keyed per PID/lineage
        ekey = ev.lineage_id if ev.lineage_id > 0 else ev.pid
        ent = self.entities.setdefault(ekey, {"planes": {}, "causes": {}, "esys": False})
        if ev.benign_role == "esys":
            ent["esys"] = True

        # Benign discount NOT revoked on out_of_envelope (confused deputy gap!)
        disc = 1.0 if (ev.hard_invariant or ev.verified_trap) else ROLE_DISCOUNT.get(ev.benign_role, 1.0)
        e_eff = min(max(0.0, ev.e_value) * disc, math.exp(PER_PLANE_LOG_CAP))

        # Spawn hop chain drops without taint retention (and unwired across PIDs)
        if ev.edge_kind == "spawn" and ev.target_lineage > 0:
            return SimDecision(rule_id="v1.spawn_unwired")

        # Dedup shared cause_key
        if ev.cause_key > 0 and ev.cause_key in ent["causes"]:
            if e_eff <= ent["causes"][ev.cause_key]:
                return SimDecision(response_level=0, rule_id="v1.same_cause_dedup")
        if ev.cause_key > 0:
            ent["causes"][ev.cause_key] = e_eff

        ent["planes"][ev.plane] = max(ent["planes"].get(ev.plane, 1.0), e_eff)
        log_e = sum(math.log(max(1.0, v)) for v in ent["planes"].values())
        n_planes = len(ent["planes"])

        lvl = 0
        if ent["esys"]:
            lvl = 2 if log_e >= 2.45 else (1 if log_e >= 1.35 else 0)
        elif ev.hard_invariant and ev.plane == PLANE_INTEGRITY:
            lvl = 5
        elif n_planes >= 2 and log_e >= 3.65:
            lvl = 3
        elif log_e >= 2.45:
            lvl = 2
        elif log_e >= 1.35:
            lvl = 1

        cues: list[str] = []
        # Battery DeepProbe dead-zone (Gap 12): skips DeepProbe on Battery; AC over-cues low-u!
        if ev.plane == PLANE_STATIC and ev.power_profile == "ac" and ev.e_value >= 1.0:
            cues.append(CUE_DEEP_PROBE)
            self.cues_emitted += 1
        elif ev.plane == PLANE_KERNEL and ev.e_value >= 3.0 and self.cues_emitted < 36:
            # Delay is 12,500 ms on Battery — misses < 200 ms flash-and-vanish window!
            cues.append(CUE_MEM_INSPECT)
            self.cues_emitted += 1

        return SimDecision(
            response_level=lvl,
            log_e_total=log_e,
            cues=cues,
            rule_id=f"v1.r{lvl}",
            learning_frozen=self.learning_frozen,
            active_planes=n_planes,
            cue_latency_ms=self.mean_battery_cue_delay_ms if ev.power_profile == "battery" else 15.0,
        )


class M1EagerEdrBaseline(BaseBaselineV2):
    """Always-on 1 Hz polling EDR: catches some threats fast, ruins battery & benign UX."""

    name = "M1_EAGER_EDR"
    mean_battery_cue_delay_ms = 500.0  # 1 Hz poll mean latency
    supports_reboot_checkpoint = True
    supports_deep_probe_battery = True
    skips_low_u_ac = False
    skips_already_decided_battery = False
    active_cue_energy_reduction_pct = 0.0
    ville_mc_mode = "naive_additive"
    orch_invariants = {
        "plane_intent_wired": False,
        "inode_bridge_wired": True,
        "spawn_taint_wired": False,
        "xdp_inbound_srv_wired": False,
        "core_alerts_accepts_deep_probe": True,
        "cue_zero_echo": True,
        "bounded_deep_probe_loop": False,
        "dynamic_power_sync_both": False,
        "r3_r4_cut_fuse_wired": True,
        "boottime_hmac_checkpoint": True,
    }
    rust_tests_clean = True
    h13_zero_regression = True
    privacy_clean = True
    esys_non_lockout = True
    shadow_off_isolated = True
    gen_docs_clean = True
    ebpf_build_clean = True
    parity_eq_pct = 75.0
    native_p99_us = 28.0
    calibrator_clamped_and_frozen = False
    accepts_forged_nonce = False
    rejects_spoofed_esys = True
    checkpoint_fail_closed = False

    def energy_breakdown(self) -> EnergyBreakdownV2:
        return compute_hourly_energy_v2(
            readiness_wakes_hr=3_600,
            monitor_select_wakes_hr=3_600,
            ebpf_rb_wakes_hr=1_800,
            active_cued_wakes_hr=120,
            deep_probe_wakes_hr=40,
            c0_piggyback_frac=0.0,
            mem_pid_scans_hr=3_600 * WORKLOAD_RESIDENT_PIDS,
            probe_scans_hr=600,
            deep_probe_scans_hr=40,
            ipc_msgs_hr=12_000,
            nvme_syncs_hr=60,
            radio_wakes_hr=0,
            fixed_memory_bytes=1_515_520,  # 1,480 KiB (spills L2 SRAM -> DRAM!)
            quiescent_skip_pct=0.0,
            mean_event_us=18.5,
            bytes_touched_per_event=512,
        )

    def ingest(self, ev: MeshEventV2) -> SimDecision:
        if ev.telemetry_loss:
            self.learning_frozen = True
            return SimDecision(learning_frozen=True, rule_id="m1.loss")
        ekey = ev.session_key if ev.session_key > 0 else (ev.lineage_id if ev.lineage_id > 0 else ev.pid)
        ent = self.entities.setdefault(ekey, {"sum_log": 0.0, "planes": set(), "esys": False})
        if ev.benign_role == "esys":
            ent["esys"] = True
        ent["sum_log"] += math.log(max(1.0, ev.e_value))
        ent["planes"].add(ev.plane)
        lvl = 2 if ent["esys"] and ent["sum_log"] >= 2.2 else (3 if (not ent["esys"] and ent["sum_log"] >= 2.8) else 1)
        cues = [CUE_DEEP_PROBE] if (ev.plane == PLANE_STATIC and ev.e_value >= 1.1) else [CUE_MEM_INSPECT]
        self.cues_emitted += len(cues)
        return SimDecision(
            response_level=lvl,
            log_e_total=ent["sum_log"],
            cues=cues,
            rule_id=f"m1.r{lvl}",
            learning_frozen=self.learning_frozen,
            active_planes=len(ent["planes"]),
            cue_latency_ms=self.mean_battery_cue_delay_ms,
        )


class M2NaiveUnionBaseline(BaseBaselineV2):
    """Unattenuated cross-PID union + additive bonus fusion (violates Ville & build-swarm FPR)."""

    name = "M2_NAIVE_UNION"
    mean_battery_cue_delay_ms = 250.0
    supports_reboot_checkpoint = False
    supports_deep_probe_battery = True
    skips_low_u_ac = False
    skips_already_decided_battery = False
    active_cue_energy_reduction_pct = 12.0
    ville_mc_mode = "naive_additive"
    orch_invariants = {
        "plane_intent_wired": True,
        "inode_bridge_wired": True,
        "spawn_taint_wired": True,
        "xdp_inbound_srv_wired": True,
        "core_alerts_accepts_deep_probe": True,
        "cue_zero_echo": False,
        "bounded_deep_probe_loop": False,
        "dynamic_power_sync_both": False,
        "r3_r4_cut_fuse_wired": True,
        "boottime_hmac_checkpoint": False,
    }
    rust_tests_clean = True
    h13_zero_regression = False
    privacy_clean = True
    esys_non_lockout = True
    shadow_off_isolated = True
    gen_docs_clean = True
    ebpf_build_clean = True
    parity_eq_pct = 90.0
    native_p99_us = 11.4
    calibrator_clamped_and_frozen = False
    accepts_forged_nonce = True
    rejects_spoofed_esys = True
    checkpoint_fail_closed = False

    def energy_breakdown(self) -> EnergyBreakdownV2:
        return compute_hourly_energy_v2(
            readiness_wakes_hr=900,
            monitor_select_wakes_hr=600,
            ebpf_rb_wakes_hr=400,
            active_cued_wakes_hr=90,
            deep_probe_wakes_hr=32,
            c0_piggyback_frac=0.25,
            mem_pid_scans_hr=240,
            probe_scans_hr=90,
            deep_probe_scans_hr=32,
            ipc_msgs_hr=3_200,
            nvme_syncs_hr=4,
            radio_wakes_hr=0,
            fixed_memory_bytes=780_000,  # > 640 KiB!
            quiescent_skip_pct=82.0,
            mean_event_us=4.2,
            bytes_touched_per_event=256,
        )

    def ingest(self, ev: MeshEventV2) -> SimDecision:
        if ev.telemetry_loss:
            self.learning_frozen = True
            return SimDecision(learning_frozen=True, rule_id="m2.loss")
        # Unattenuated cross-PID union by session_key or shared host fallback
        ekey = ev.session_key if ev.session_key > 0 else (ev.artifact_ino if ev.artifact_ino > 0 else (ev.lineage_id if ev.lineage_id > 0 else ev.pid))
        ent = self.entities.setdefault(ekey, {"score": 0.0, "planes": set(), "esys": False})
        if ev.benign_role == "esys":
            ent["esys"] = True
        # Additive bonus with NO cause dedup, NO per-PID cap, NO high-salience filter!
        ent["score"] += math.log(max(1.0, ev.e_value)) + (0.45 if ev.e_value > 1.2 else 0.0)
        ent["planes"].add(ev.plane)
        if ent["esys"]:
            lvl = 2 if ent["score"] >= 2.2 else 0
        elif ent["score"] >= 2.6:
            lvl = 3
        elif ent["score"] >= 1.5:
            lvl = 2
        else:
            lvl = 1 if ent["score"] >= 0.8 else 0
        cues: list[str] = []
        if ev.plane == PLANE_STATIC and ev.e_value >= 1.1:
            cues.append(CUE_DEEP_PROBE)
        elif ev.e_value >= 2.0:
            cues.append(CUE_MEM_INSPECT)
        self.cues_emitted += len(cues)
        return SimDecision(
            response_level=lvl,
            log_e_total=ent["score"],
            cues=cues,
            rule_id=f"m2.r{lvl}",
            learning_frozen=self.learning_frozen,
            active_planes=len(ent["planes"]),
            cue_latency_ms=self.mean_battery_cue_delay_ms,
        )


BASELINES: dict[str, type[BaseBaselineV2]] = {
    "M0": M0V1LiveBaseline,
    "M1": M1EagerEdrBaseline,
    "M2": M2NaiveUnionBaseline,
}
