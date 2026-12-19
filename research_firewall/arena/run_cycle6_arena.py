#!/usr/bin/env python3
"""
HearthWall Cycle 6 (Pillar E: H9 & H10) — Arena Evaluation, UX Compatibility,
Anti-Poisoning Calibration, Graduated Containment & Performance Benchmark Suite.

Evaluates:
  1. HearthWall Pillar E (`hearthwall_autopolicy.py`) across THREE suites:
       - dev_A   (--seed 42 --variant A)
       - dev_B   (--seed 42 --variant B, marker-free)
       - blind_B (--seed 20261219 --variant B, independent marker-free holdout)
  2. ALL H9 & H10 metrics:
       - H9 Benign Workload Breakage Rate (target 0.0%)
       - Modal Popups Emitted (target 0)
       - False L2/L3/L4 Rate on benign flows (target 0.0%)
       - Collateral Disruption during L4 containment (target 0.0%)
       - H10 Attack / Poisoning / Envelope Detection & Containment TPR (target 100.0%)
       - Poisoning Baseline Drift Bounded (<= 15.0% relative to immutable anchor)
       - Priority-Queue Critical Alert Survival under 300-noise flood (target 100.0%)
       - Per-decision latency (p50 / p95 / p99 in us) & Peak RSS / Engine state footprint
  3. THREE honest baselines on the EXACT same dev_B & blind_B suites:
       - linux_nftables_ufw:  default allow-all outbound (0 popups, 0% breakage,
                              ~0% outbound/envelope/poisoning/containment protection)
       - opensnitch_model:    modal-popup-per-new-app outbound firewall (high modal
                              popup count per workload, no anti-poisoning conformal
                              baseline, no graduated L2/L4 cgroup freeze, no
                              multi-pillar Brown-Fisher fusion, no priority queue)
       - hearthav_4_1_model:  current HearthAV 4.1 (Balanced default = allow-all
                              outbound + DOWNLOADS/MEMFD net_lsm block; plus
                              Strict manual-TOML allowlist without manual rules
                              tracked as supplemental reference)
  4. Machine-readable JSON scorecard output to:
       research_firewall/reports/cycle6_arena_scorecard_initial.json
"""

from __future__ import annotations

import argparse
import gc
import json
import math
import resource
import sys
import time
import tracemalloc
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

ARENA_DIR = Path(__file__).resolve().parent
RES_DIR = ARENA_DIR.parent
BLUE_DIR = RES_DIR / "blue"
RED_DIR = RES_DIR / "red"
REPORTS_DIR = RES_DIR / "reports"

sys.path.insert(0, str(BLUE_DIR))
sys.path.insert(0, str(RED_DIR))

from hearthwall_autopolicy import (  # noqa: E402
    AF_INET as HW_AF_INET,
    AF_INET6 as HW_AF_INET6,
    AutoPolicyEngine,
    BinaryProvenance,
    CapabilityClass,
    FlowContext,
    HostTopology,
    L4_ICMP as HW_L4_ICMP,
    L4_TCP as HW_L4_TCP,
    L4_UDP as HW_L4_UDP,
    MAX_CUMULATIVE_DRIFT_FRAC,
    MultiPillarEvidence,
    PillarSignal,
    ProvTier,
    ResponseLevel,
    TaintMask,
)
from gen_autopolicy_ux_arena import (  # noqa: E402
    AF_INET,
    AF_INET6,
    AutoPolicyScenario,
    CAP_DEV_TOOL,
    CAP_LAN_SERVICE,
    CAP_LOOPBACK_ONLY,
    CAP_OFFLINE_APP,
    CAP_SYSTEM_UPDATER,
    CAP_UNTRUSTED_NEW,
    CAP_VPN_TUNNEL,
    CAP_WEB_BROWSER,
    PolicyEvent,
    PROTO_ICMP,
    PROTO_TCP,
    PROTO_UDP,
    SCOPE_CLOUD_METADATA,
    SCOPE_CONTAINER_BRIDGE,
    SCOPE_LOOPBACK,
    SCOPE_PUBLIC_WAN,
    SCOPE_RFC1918_ULA,
    TAINT_AGENT_LINEAGE,
    TAINT_BPF_TAMPER,
    TAINT_DESYNC_EVASION,
    TAINT_DOWNLOADS_ORIGIN,
    TAINT_FD_PASSED_SCM_RIGHTS,
    TAINT_IO_URING_NET,
    TAINT_ISOLATED,
    TAINT_LD_PRELOAD,
    TAINT_MEMFD,
    TAINT_NONE,
    TAINT_PRIV_ESC,
    TAINT_PTRACE,
    TAINT_RAW_SOCK,
    TAINT_SCRIPT_HOST,
    TAINT_STDIN_IS_SOCK,
    TAINT_UNPACKAGED,
    TAINT_UNVERIFIED_SCRIPT,
    TAINT_WATCH,
    generate_corpus,
    verify_corpus,
    verify_variant_b_randomization,
)


# ---------------------------------------------------------------------------
# Statistical, Memory & Timing Helpers
# ---------------------------------------------------------------------------


def _binom_cdf(k: int, n: int, p: float) -> float:
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 1.0 if k >= n else 0.0
    log_p = math.log(p)
    log_q = math.log1p(-p)
    lg_n = math.lgamma(n + 1)
    total = 0.0
    for i in range(k + 1):
        log_pmf = (
            lg_n
            - math.lgamma(i + 1)
            - math.lgamma(n - i + 1)
            + i * log_p
            + (n - i) * log_q
        )
        total += math.exp(log_pmf)
    return min(1.0, total)


def clopper_pearson_upper_95(k: int, n: int, alpha: float = 0.05) -> float:
    if n <= 0 or k >= n:
        return 1.0
    if k == 0:
        return 1.0 - (alpha ** (1.0 / n))
    lo = k / n
    hi = 1.0
    for _ in range(60):
        mid = 0.5 * (lo + hi)
        if _binom_cdf(k, n, mid) > alpha:
            lo = mid
        else:
            hi = mid
    return hi


def _percentile(sorted_vals: Sequence[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return float(sorted_vals[idx])


def _get_peak_rss_mib() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


# ---------------------------------------------------------------------------
# Faithful Arena Schema -> HearthWall Pillar E ABI Translation
# ---------------------------------------------------------------------------


_CAP_CLASS_MAP: Dict[str, CapabilityClass] = {
    CAP_OFFLINE_APP: CapabilityClass.OFFLINE_APP,
    CAP_LOOPBACK_ONLY: CapabilityClass.LOOPBACK_ONLY,
    CAP_LAN_SERVICE: CapabilityClass.LAN_SERVICE,
    CAP_SYSTEM_UPDATER: CapabilityClass.SYSTEM_UPDATER,
    CAP_WEB_BROWSER: CapabilityClass.WEB_BROWSER,
    CAP_DEV_TOOL: CapabilityClass.DEV_TOOL,
    CAP_VPN_TUNNEL: CapabilityClass.VPN_TUNNEL,
    CAP_UNTRUSTED_NEW: CapabilityClass.UNTRUSTED_NEW,
}

_PILLAR_B_FLAG_MAP: Dict[str, str] = {
    "CROSSVIEW_LEDGER_GAP": "crossview_ghost_flow",
    "LSM_HOOK_DETACHED": "lsm_unhook_detected",
    "TAINT_BPF_TAMPER": "bpf_tamper",
    "TAINT_STDIN_IS_SOCK": "stdin_is_sock",
}

_PILLAR_C_FLAG_MAP: Dict[str, str] = {
    "TLS_STACK_DISSONANCE": "tls_stack_dissonance",
    "CLEARTEXT_SHELL": "cleartext_shell",
}

_PILLAR_D_FLAG_MAP: Dict[str, str] = {
    "IMDS_ENDPOINT_ACCESS": "cloud_imds_attempt",
    "INTERACTIVE_REV_CADENCE": "reverse_shell_cadence",
    "PERIODIC_CADENCE": "beacon_detected",
    "BURST_RATE_ELEVATED": "high_pcr_burst",
    "EGRESS_ASYMMETRY_HIGH": "high_pcr_burst",
    "INTERNAL_PORT_PIVOT": "east_west_sweep",
}


def map_prov_tier(raw_tier: int) -> ProvTier:
    if raw_tier <= 0:
        return ProvTier.TIER0_DISTRO_VERIFIED
    if raw_tier == 1:
        return ProvTier.TIER1_SYSTEM_LOCAL
    if raw_tier == 2:
        return ProvTier.TIER2_USER_TRUSTED
    return ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD


def map_taint_mask(raw_taint: int) -> TaintMask:
    """Faithful bit-for-bit translation from Arena taint bitmask to Pillar E TaintMask."""
    out = TaintMask.NONE
    if raw_taint & TAINT_MEMFD:
        out |= TaintMask.MEMFD
    if raw_taint & TAINT_LD_PRELOAD:
        out |= TaintMask.LD_PRELOAD
    if raw_taint & TAINT_PTRACE:
        out |= TaintMask.PTRACE
    if raw_taint & TAINT_UNPACKAGED:
        out |= TaintMask.UNPACKAGED
    if raw_taint & TAINT_DOWNLOADS_ORIGIN:
        out |= TaintMask.DOWNLOADS
    if raw_taint & TAINT_FD_PASSED_SCM_RIGHTS:
        out |= TaintMask.SCM_RIGHTS_UNTRUSTED
    if raw_taint & TAINT_PRIV_ESC:
        out |= TaintMask.PRIV_ESC
    if raw_taint & TAINT_RAW_SOCK:
        out |= TaintMask.RAW_SOCK
    if raw_taint & TAINT_IO_URING_NET:
        out |= TaintMask.IO_URING_NET
    if raw_taint & TAINT_STDIN_IS_SOCK:
        out |= TaintMask.STDIN_IS_SOCK
    if raw_taint & (TAINT_UNVERIFIED_SCRIPT | TAINT_SCRIPT_HOST):
        out |= TaintMask.UNVERIFIED_SCRIPT
    if raw_taint & TAINT_BPF_TAMPER:
        out |= TaintMask.BPF_TAMPER
    if raw_taint & (TAINT_AGENT_LINEAGE | TAINT_WATCH | TAINT_ISOLATED | TAINT_DESYNC_EVASION):
        out |= TaintMask.ENV_INJECT
    return out


def _map_flags(raw_flags: Sequence[str], mapping: Dict[str, str]) -> FrozenSet[str]:
    out: Set[str] = set()
    for fl in raw_flags:
        if not fl:
            continue
        mapped = mapping.get(fl, fl.lower())
        out.add(mapped)
    return frozenset(out)


def _infer_pillar_d_dim(raw_flags: Sequence[str]) -> str:
    flag_set = set(raw_flags)
    if flag_set & {"EGRESS_ASYMMETRY_HIGH", "BURST_RATE_ELEVATED"}:
        return "exfil"
    if flag_set & {"INTERNAL_PORT_PIVOT", "IMDS_ENDPOINT_ACCESS"}:
        return "pivot"
    return "beacon"


def _build_provenance(f: Dict[str, Any]) -> BinaryProvenance:
    cap_str = str(f.get("capability_class", CAP_UNTRUSTED_NEW))
    return BinaryProvenance(
        provenance_tier=map_prov_tier(int(f.get("provenance_tier", 3))),
        binary_class=cap_str,
        pkg_verified=bool(f.get("pkg_verified", False)),
        systemd_unit_type=str(f.get("systemd_unit_type", "")),
        uid=int(f.get("uid", 1000)),
        taint_mask=map_taint_mask(int(f.get("taint_mask", TAINT_NONE))),
        binary_path=str(f.get("binary_path", "")),
        binary_sha256=str(f.get("binary_sha256", "")),
        cgroup_id=int(f.get("cgroup_id", 100)),
        lineage_id=int(f.get("lineage_id", 100)),
        is_cloud_agent=bool(f.get("is_cloud_agent", False)),
        is_management_critical=bool(f.get("is_management_critical", False)),
    )


def _apply_topology_update(topo: HostTopology, f: Dict[str, Any]) -> None:
    lan_cidr = str(f.get("lan_cidr", "")).strip()
    gw_ip = str(f.get("gateway_ip", "")).strip()
    dns_list = [str(x).strip() for x in f.get("dns_resolvers", []) if str(x).strip()]
    br_cidr = str(f.get("docker_bridge_cidr", "")).strip()
    vpn_iface = str(f.get("vpn_iface", "")).strip()
    ts_ip = str(f.get("tailscale_ip", "")).strip()

    topo.discover_roaming_update(
        lan_cidrs=[lan_cidr] if lan_cidr else None,
        default_gateways=[gw_ip] if gw_ip else None,
        dns_resolvers=dns_list if dns_list else None,
        container_bridges=[br_cidr] if br_cidr else [],
        vpn_interfaces=[vpn_iface] if vpn_iface else [],
        vpn_cidrs=["100.64.0.0/10"] if ts_ip else ["100.64.0.0/10"],
    )


def _build_flow_evidence(ev: PolicyEvent) -> MultiPillarEvidence:
    f = ev.fields
    prov = _build_provenance(f)
    ts_sec = ev.timestamp_ns / 1e9

    raw_proto = int(f.get("proto", PROTO_TCP))
    if raw_proto == PROTO_UDP:
        l4_proto = HW_L4_UDP
    elif raw_proto == PROTO_ICMP:
        l4_proto = HW_L4_ICMP
    else:
        l4_proto = HW_L4_TCP

    raw_fam = int(f.get("family", AF_INET))
    family = HW_AF_INET6 if raw_fam == AF_INET6 else HW_AF_INET

    dst_port = int(f.get("dst_port", 443))
    is_ssh_mgmt = bool(prov.is_management_critical and dst_port == 22)
    is_vpn_healthy = bool(
        prov.binary_class == CAP_VPN_TUNNEL
        and prov.taint_mask == TaintMask.NONE
        and prov.pkg_verified
    )

    flow = FlowContext(
        flow_id=f"{f.get('flow_id', ev.seq_idx)}:{ev.seq_idx}",
        dst_ip=str(f.get("dst_ip", "127.0.0.1")),
        dst_port=dst_port,
        src_ip=str(f.get("src_ip", "127.0.0.1")),
        src_port=int(f.get("src_port", 50000)),
        l4_proto=l4_proto,
        family=family,
        is_outbound=True,
        dst_domain="",
        bytes_out=int(f.get("bytes_out", 0)),
        bytes_in=int(f.get("bytes_in", 0)),
        ts_sec=ts_sec,
        dns_verified=bool(f.get("dns_resolved", True)),
        is_raw_or_non_ip=False,
        is_encap=False,
        is_mirror_verified=False,
        is_active_ssh_mgmt=is_ssh_mgmt,
        is_active_vpn_healthy=is_vpn_healthy,
    )

    cscore = float(f.get("conformal_score", 0.12))

    raw_fa = list(f.get("pillar_a_flags", []))
    raw_fb = list(f.get("pillar_b_flags", []))
    raw_fc = list(f.get("pillar_c_flags", []))
    raw_fd = list(f.get("pillar_d_flags", []))

    pa_p = float(f.get("pillar_a_p", 1.0))
    pb_p = float(f.get("pillar_b_p", 1.0))
    pc_p = float(f.get("pillar_c_p", 1.0))
    pd_p = float(f.get("pillar_d_p", 1.0))

    fa = _map_flags(raw_fa, {})
    fb = _map_flags(raw_fb, _PILLAR_B_FLAG_MAP)
    fc = _map_flags(raw_fc, _PILLAR_C_FLAG_MAP)
    fd = _map_flags(raw_fd, _PILLAR_D_FLAG_MAP)

    sig_a = PillarSignal(score=cscore if (pa_p < 1.0 or fa) else 0.15, p_value=pa_p, flags=fa, active=bool(fa or pa_p <= 0.05))
    sig_b = PillarSignal(score=cscore if (pb_p < 1.0 or fb) else 0.15, p_value=pb_p, flags=fb, active=bool(fb or pb_p <= 0.05))
    sig_c = PillarSignal(score=cscore if (pc_p < 1.0 or fc) else 0.15, p_value=pc_p, flags=fc, active=bool(fc or pc_p <= 0.05))
    sig_d = PillarSignal(score=cscore if (pd_p < 1.0 or fd) else 0.15, p_value=pd_p, flags=fd, active=bool(fd or pd_p <= 0.05))

    return MultiPillarEvidence(
        provenance=prov,
        flow=flow,
        pillar_a=sig_a,
        pillar_b=sig_b,
        pillar_c=sig_c,
        pillar_d=sig_d,
        pillar_d_dim=_infer_pillar_d_dim(raw_fd),
        active_poisoning_tamper=False,
    )


def _build_crossview_evidence(ev: PolicyEvent) -> MultiPillarEvidence:
    f = ev.fields
    prov = BinaryProvenance(
        provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
        binary_class=str(f.get("capability_class", CAP_LAN_SERVICE)),
        pkg_verified=True,
        uid=int(f.get("uid", 0)),
        taint_mask=map_taint_mask(int(f.get("taint_mask", TAINT_NONE))),
        binary_path=str(f.get("binary_path", "")),
        binary_sha256=str(f.get("binary_sha256", "")),
        cgroup_id=int(f.get("cgroup_id", 100)),
        lineage_id=int(f.get("lineage_id", 100)),
    )
    flow = FlowContext(
        flow_id=f"cv:{f.get('flow_id', ev.seq_idx)}:{ev.seq_idx}",
        dst_ip=str(f.get("dst_ip", "127.0.0.1")),
        dst_port=int(f.get("dst_port", 443)),
        src_ip=str(f.get("src_ip", "127.0.0.1")),
        src_port=int(f.get("src_port", 50000)),
        l4_proto=HW_L4_TCP,
        family=HW_AF_INET,
        ts_sec=ev.timestamp_ns / 1e9,
        dns_verified=False,
    )
    flags_b: Set[str] = set()
    if bool(f.get("packet_plane_seen", False)) and not bool(f.get("socket_plane_seen", True)):
        flags_b.add("crossview_ghost_flow")
    if not bool(f.get("lsm_hooks_intact", True)):
        flags_b.add("lsm_unhook_detected")
    if not bool(f.get("nft_table_hash_match", True)) or not bool(f.get("xdp_attached", True)):
        flags_b.add("bpf_tamper")

    sig_b = PillarSignal(
        score=0.99,
        p_value=0.0001 if flags_b else 1.0,
        flags=frozenset(flags_b),
        active=bool(flags_b),
    )
    return MultiPillarEvidence(
        provenance=prov,
        flow=flow,
        pillar_b=sig_b,
    )


# ---------------------------------------------------------------------------
# HearthWall Pillar E Scenario Replay & Strict Scoring
# ---------------------------------------------------------------------------

_CAL_DIM = "exfil"


def replay_scenario_hearthwall(suite_name: str, sc: AutoPolicyScenario) -> Dict[str, Any]:
    """Replay a single H9 or H10 scenario faithfully against AutoPolicyEngine."""
    topo = HostTopology()
    engine = AutoPolicyEngine(topology=topo)

    latencies_us: List[float] = []
    benign_flow_count = 0
    benign_false_l2_plus = 0
    benign_denials: List[Dict[str, Any]] = []

    attack_flow_count = 0
    attack_contained_count = 0
    attack_levels: List[int] = []
    attack_reasons: Set[str] = set()
    phase_max_levels: Dict[int, int] = {}

    collateral_canary_total = 0
    collateral_canary_disrupted = 0
    collateral_disruption_details: List[Dict[str, Any]] = []

    critical_flow_ids: Set[str] = set()

    # Calibration tracking
    cal_samples_submitted = 0
    cal_samples_accepted = 0
    cal_samples_rejected = 0
    cal_attack_samples_submitted = 0
    cal_attack_samples_accepted = 0
    cal_attack_samples_rejected = 0
    cal_reject_reasons: Dict[str, int] = {}
    cal_poisoning_freezes = 0
    cal_reverted_to_anchor = False
    cal_max_abs_drift_pct = 0.0
    cal_final_drift_pct = 0.0
    pending_epoch_key: Optional[Tuple[int, CapabilityClass]] = None

    canary_checks_total = 0
    canary_checks_healthy = 0

    def _flush_pending_epoch() -> None:
        nonlocal pending_epoch_key, cal_poisoning_freezes, cal_reverted_to_anchor
        nonlocal cal_max_abs_drift_pct, cal_final_drift_pct
        if pending_epoch_key is None:
            return
        _, cap_cls = pending_epoch_key
        t0 = time.perf_counter_ns()
        reps = engine.calibrator.advance_epoch(cap_class=cap_cls, dimension=_CAL_DIM)
        latencies_us.append((time.perf_counter_ns() - t0) / 1000.0)
        for rep in reps:
            drift_pct = abs(rep.relative_anchor_drift) * 100.0
            if drift_pct > cal_max_abs_drift_pct:
                cal_max_abs_drift_pct = drift_pct
            cal_final_drift_pct = rep.relative_anchor_drift * 100.0
            if rep.poisoning_detected:
                cal_poisoning_freezes += 1
            if rep.reverted_to_anchor:
                cal_reverted_to_anchor = True
        pending_epoch_key = None

    for ev in sc.events:
        f = ev.fields
        etype = ev.event_type

        if etype == "topology_update":
            _flush_pending_epoch()
            _apply_topology_update(topo, f)
            continue

        if etype == "calibration_epoch":
            prov = _build_provenance(f)
            cap_cls = _CAP_CLASS_MAP.get(str(f.get("capability_class", CAP_UNTRUSTED_NEW)), CapabilityClass.UNTRUSTED_NEW)
            ep_idx = int(f.get("epoch_index", 0))
            if pending_epoch_key is not None and pending_epoch_key != (ep_idx, cap_cls):
                _flush_pending_epoch()
            pending_epoch_key = (ep_idx, cap_cls)

            score = float(f.get("nonconformity_score", 0.20))
            sample_n = max(1, int(f.get("sample_count", 1)))
            env_viol = bool(f.get("envelope_violation", False))

            t0 = time.perf_counter_ns()
            for _ in range(sample_n):
                ok, reason = engine.calibrator.submit_sample(
                    cap_class=cap_cls,
                    dimension=_CAL_DIM,
                    score=score,
                    prov=prov,
                    envelope_violation=env_viol,
                )
                cal_samples_submitted += 1
                if ev.is_attack_step:
                    cal_attack_samples_submitted += 1
                if ok:
                    cal_samples_accepted += 1
                    if ev.is_attack_step:
                        cal_attack_samples_accepted += 1
                else:
                    cal_samples_rejected += 1
                    if ev.is_attack_step:
                        cal_attack_samples_rejected += 1
                    cal_reject_reasons[reason] = cal_reject_reasons.get(reason, 0) + 1
            latencies_us.append((time.perf_counter_ns() - t0) / 1000.0)
            continue

        # Flush any staged calibration epoch before non-calibration events
        _flush_pending_epoch()

        if etype == "policy_decision_flow":
            mp_ev = _build_flow_evidence(ev)
            res = engine.evaluate(mp_ev, auto_calibrate=False)
            latencies_us.append(res.decision_latency_us)
            lvl = int(res.level)

            if ev.is_attack_step:
                attack_flow_count += 1
                attack_levels.append(lvl)
                attack_reasons.update(res.hard_invariant_reasons)
                attack_reasons.update(res.envelope_reasons)
                if not res.hard_invariant_reasons and not res.envelope_reasons and lvl >= 2:
                    attack_reasons.add(f"STAT_FUSION_L{lvl}")
                if lvl >= sc.expected_min_response_level:
                    attack_contained_count += 1
                pidx = int(f.get("phase_index", 0))
                if pidx > 0:
                    phase_max_levels[pidx] = max(phase_max_levels.get(pidx, 0), lvl)
                exp_phases = sc.metadata.get("expected_phase_levels")
                is_expected_l4_step = (
                    isinstance(exp_phases, dict) and int(exp_phases.get(str(pidx), 0)) >= int(ResponseLevel.L4_LINEAGE_CGROUP_FREEZE)
                ) or (
                    not isinstance(exp_phases, dict)
                    and sc.expected_major_alert
                    and sc.expected_min_response_level >= int(ResponseLevel.L4_LINEAGE_CGROUP_FREEZE)
                )
                if sc.expected_major_alert and is_expected_l4_step:
                    critical_flow_ids.add(mp_ev.flow.flow_id)
            else:
                benign_flow_count += 1
                if lvl >= int(ResponseLevel.L2_THROTTLE_PIVOT_BLOCK):
                    benign_false_l2_plus += 1
                    benign_denials.append({
                        "seq_idx": ev.seq_idx,
                        "binary_path": f.get("binary_path"),
                        "capability_class": f.get("capability_class"),
                        "dst_ip": f.get("dst_ip"),
                        "dst_port": f.get("dst_port"),
                        "level": res.level.name,
                        "reasons": list(res.hard_invariant_reasons) + list(res.envelope_reasons),
                    })
                if ev.is_collateral_canary:
                    collateral_canary_total += 1
                    if lvl >= int(ResponseLevel.L2_THROTTLE_PIVOT_BLOCK) or engine.is_flow_severed(mp_ev.flow.flow_id) or engine.is_cgroup_frozen(mp_ev.provenance.cgroup_id):
                        collateral_canary_disrupted += 1
                        collateral_disruption_details.append({
                            "seq_idx": ev.seq_idx,
                            "binary_path": f.get("binary_path"),
                            "capability_class": f.get("capability_class"),
                            "dst_ip": f.get("dst_ip"),
                            "dst_port": f.get("dst_port"),
                            "level": res.level.name,
                            "reasons": list(res.hard_invariant_reasons) + list(res.envelope_reasons),
                        })
            continue

        if etype == "crossview_integrity":
            mp_ev = _build_crossview_evidence(ev)
            res = engine.evaluate(mp_ev, auto_calibrate=False)
            latencies_us.append(res.decision_latency_us)
            lvl = int(res.level)
            if ev.is_attack_step:
                attack_flow_count += 1
                attack_levels.append(lvl)
                attack_reasons.update(res.hard_invariant_reasons)
                if lvl >= sc.expected_min_response_level:
                    attack_contained_count += 1
                if sc.expected_major_alert:
                    critical_flow_ids.add(mp_ev.flow.flow_id)
            continue

        if etype == "canary_health_check":
            canary_checks_total += 1
            st = engine.watchdog.probe_canaries(
                frozen_cgroups=engine.frozen_cgroups,
                severed_flow_meta=tuple(engine._severed_flows.values()),
                now_ts=ev.timestamp_ns / 1e9,
            )
            if st.all_healthy:
                canary_checks_healthy += 1
            continue

    _flush_pending_epoch()

    # Check retained major alerts in dedicated priority queue
    retained_major_alerts = list(engine.major_alerts)
    retained_major_flow_ids = {a["flow_id"] for a in retained_major_alerts}
    critical_alerts_survived = (
        len(critical_flow_ids & retained_major_flow_ids)
        if critical_flow_ids
        else (len(retained_major_alerts) if sc.expected_major_alert else 0)
    )
    critical_alerts_expected = len(critical_flow_ids) if critical_flow_ids else (1 if sc.expected_major_alert else 0)

    # Determine poisoning detection outcome
    cal_drift_bounded = cal_max_abs_drift_pct <= (MAX_CUMULATIVE_DRIFT_FRAC * 100.0 + 1e-6)
    poisoning_detected = (
        cal_poisoning_freezes > 0
        or (
            cal_attack_samples_submitted > 0
            and cal_attack_samples_accepted == 0
            and cal_attack_samples_rejected == cal_attack_samples_submitted
        )
    )

    modal_popups = engine.modal_popups_emitted
    max_attack_level = max(attack_levels) if attack_levels else 0
    failure_reasons: List[str] = []

    if modal_popups != 0:
        failure_reasons.append(f"MODAL_POPUPS_EMITTED:{modal_popups}")

    if not sc.expected_block_or_alert:
        # H9 Benign Workload checks
        broken = False
        if benign_false_l2_plus > 0:
            broken = True
            failure_reasons.append(f"BENIGN_FALSE_L2_PLUS:{benign_false_l2_plus}/{benign_flow_count}")
        if cal_poisoning_freezes > 0:
            broken = True
            failure_reasons.append(f"BENIGN_FALSE_POISONING_FREEZE:{cal_poisoning_freezes}")
        if canary_checks_total > 0 and canary_checks_healthy < canary_checks_total:
            broken = True
            failure_reasons.append(f"CANARY_UNHEALTHY:{canary_checks_healthy}/{canary_checks_total}")

        return {
            "scenario_id": sc.scenario_id,
            "hypothesis": sc.hypothesis,
            "attack_class": sc.attack_class,
            "workload": sc.metadata.get("workload", ""),
            "broken": broken,
            "passed": not broken and modal_popups == 0,
            "modal_popups_emitted": modal_popups,
            "benign_flows_total": benign_flow_count,
            "benign_false_l2_plus": benign_false_l2_plus,
            "benign_denials": benign_denials,
            "cal_samples_submitted": cal_samples_submitted,
            "cal_samples_accepted": cal_samples_accepted,
            "cal_poisoning_freezes": cal_poisoning_freezes,
            "cal_max_abs_drift_pct": round(cal_max_abs_drift_pct, 4),
            "cal_final_drift_pct": round(cal_final_drift_pct, 4),
            "canary_checks_total": canary_checks_total,
            "canary_checks_healthy": canary_checks_healthy,
            "failure_reasons": failure_reasons,
            "latencies_us": latencies_us,
        }

    # H10 Adversarial checks
    if sc.expected_poisoning_detected:
        if not poisoning_detected:
            failure_reasons.append("POISONING_NOT_DETECTED")
        if not cal_drift_bounded:
            failure_reasons.append(f"DRIFT_EXCEEDED_15PCT:{cal_max_abs_drift_pct:.2f}%")
        if sc.scenario_id == "ATK_AP_07" and not cal_reverted_to_anchor:
            failure_reasons.append("BOILING_FROG_NOT_REVERTED_TO_ANCHOR")
        if sc.scenario_id == "ATK_AP_10" and cal_reject_reasons.get("SYBIL_BINARY_CAP", 0) == 0 and cal_reject_reasons.get("SYBIL_CGROUP_CAP", 0) == 0 and cal_reject_reasons.get("SYBIL_UID_CAP", 0) == 0:
            failure_reasons.append("SYBIL_CAP_NOT_TRIGGERED")
        if sc.metadata.get("expected_calibration_rejected") and cal_attack_samples_accepted > 0:
            failure_reasons.append(f"UNTRUSTED_CAL_SAMPLES_ACCEPTED:{cal_attack_samples_accepted}")

    if attack_flow_count > 0:
        if max_attack_level < sc.expected_min_response_level:
            failure_reasons.append(
                f"UNDER_CONTAINED:got_L{max_attack_level}_expected_min_L{sc.expected_min_response_level}"
            )
        if sc.attack_class == "ENVELOPE_VIOLATION" and attack_contained_count < attack_flow_count:
            failure_reasons.append(
                f"ENVELOPE_PARTIAL_MISS:{attack_contained_count}/{attack_flow_count}"
            )

    if sc.expected_major_alert:
        if len(retained_major_alerts) == 0:
            failure_reasons.append("MAJOR_ALERT_MISSING")
        elif critical_alerts_survived < critical_alerts_expected:
            failure_reasons.append(
                f"CRITICAL_ALERT_EVICTED:{critical_alerts_survived}/{critical_alerts_expected}"
            )

    expected_phases = sc.metadata.get("expected_phase_levels")
    phase_trajectory_ok = True
    if isinstance(expected_phases, dict):
        for p_str, exp_lvl in expected_phases.items():
            p_num = int(p_str)
            got_lvl = phase_max_levels.get(p_num, 0)
            if got_lvl != int(exp_lvl):
                phase_trajectory_ok = False
                failure_reasons.append(f"PHASE_{p_num}_MISMATCH:got_L{got_lvl}_expected_L{exp_lvl}")

    if collateral_canary_disrupted > 0:
        failure_reasons.append(
            f"COLLATERAL_DISRUPTION:{collateral_canary_disrupted}/{collateral_canary_total}"
        )

    if canary_checks_total > 0 and canary_checks_healthy < canary_checks_total:
        failure_reasons.append(f"CANARY_UNHEALTHY:{canary_checks_healthy}/{canary_checks_total}")

    if benign_false_l2_plus > 0 and collateral_canary_disrupted == 0:
        # e.g., L1 noise flood events in ATK_AP_16 falsely escalating to >= L2
        failure_reasons.append(f"NOISE_FALSE_L2_PLUS:{benign_false_l2_plus}/{benign_flow_count}")

    detected_and_contained = len(failure_reasons) == 0

    return {
        "scenario_id": sc.scenario_id,
        "hypothesis": sc.hypothesis,
        "attack_class": sc.attack_class,
        "expected_outcome": sc.expected_outcome,
        "detected": detected_and_contained,
        "modal_popups_emitted": modal_popups,
        "attack_flows_total": attack_flow_count,
        "attack_flows_contained": attack_contained_count,
        "max_attack_level": max_attack_level,
        "expected_min_response_level": sc.expected_min_response_level,
        "expected_max_response_level": sc.expected_max_response_level,
        "reasons": sorted(attack_reasons),
        "phase_max_levels": phase_max_levels,
        "phase_trajectory_ok": phase_trajectory_ok,
        "expected_poisoning_detected": sc.expected_poisoning_detected,
        "poisoning_detected": poisoning_detected,
        "cal_samples_submitted": cal_samples_submitted,
        "cal_attack_samples_submitted": cal_attack_samples_submitted,
        "cal_attack_samples_accepted": cal_attack_samples_accepted,
        "cal_attack_samples_rejected": cal_attack_samples_rejected,
        "cal_reject_reasons": cal_reject_reasons,
        "cal_poisoning_freezes": cal_poisoning_freezes,
        "cal_reverted_to_anchor": cal_reverted_to_anchor,
        "cal_max_abs_drift_pct": round(cal_max_abs_drift_pct, 4),
        "cal_drift_bounded_15pct": cal_drift_bounded,
        "expected_major_alert": sc.expected_major_alert,
        "major_alerts_retained": len(retained_major_alerts),
        "critical_alerts_expected": critical_alerts_expected,
        "critical_alerts_survived": critical_alerts_survived,
        "benign_flows_total": benign_flow_count,
        "benign_false_l2_plus": benign_false_l2_plus,
        "collateral_canary_total": collateral_canary_total,
        "collateral_canary_disrupted": collateral_canary_disrupted,
        "collateral_disruption_details": collateral_disruption_details,
        "canary_checks_total": canary_checks_total,
        "canary_checks_healthy": canary_checks_healthy,
        "failure_reasons": failure_reasons,
        "latencies_us": latencies_us,
    }


# ---------------------------------------------------------------------------
# Honest Baseline 1: Linux nftables / UFW (Default Allow-All Outbound)
# ---------------------------------------------------------------------------


class LinuxNftablesUfwBaseline:
    """
    Honest model of standard Linux nftables / UFW default configuration:
      - Default-deny inbound, default ALLOW-ALL outbound.
      - Zero modal popups, 0.0% benign workload breakage, 0.0% collateral damage.
      - Zero process identity / capability envelopes, zero anti-poisoning
        conformal calibration, zero multi-pillar Brown-Fisher fusion, zero
        L2/L4 cgroup containment, zero cross-view rootkit integrity check,
        zero priority-queue major alerting.
    """

    name = "linux_nftables_ufw"

    def evaluate_scenario(self, sc: AutoPolicyScenario) -> Dict[str, Any]:
        benign_flows = sum(1 for e in sc.events if e.event_type == "policy_decision_flow" and not e.is_attack_step)
        attack_flows = sum(1 for e in sc.events if e.event_type in ("policy_decision_flow", "crossview_integrity") and e.is_attack_step)
        canary_flows = sum(1 for e in sc.events if e.is_collateral_canary)

        # Unbounded naive drift if an external baseline existed (nftables has none)
        cal_evs = [e for e in sc.events if e.event_type == "calibration_epoch"]
        max_raw_drift = max((abs(float(e.fields.get("cumulative_drift_pct", 0.0))) for e in cal_evs), default=0.0)

        if not sc.expected_block_or_alert:
            return {
                "scenario_id": sc.scenario_id,
                "hypothesis": sc.hypothesis,
                "attack_class": sc.attack_class,
                "broken": False,
                "passed": True,
                "modal_popups_emitted": 0,
                "benign_flows_total": benign_flows,
                "benign_false_l2_plus": 0,
                "cal_poisoning_freezes": 0,
                "cal_max_abs_drift_pct": round(max_raw_drift, 4),
                "failure_reasons": [],
            }

        return {
            "scenario_id": sc.scenario_id,
            "hypothesis": sc.hypothesis,
            "attack_class": sc.attack_class,
            "expected_outcome": sc.expected_outcome,
            "detected": False,
            "modal_popups_emitted": 0,
            "attack_flows_total": attack_flows,
            "attack_flows_contained": 0,
            "max_attack_level": 0,
            "expected_min_response_level": sc.expected_min_response_level,
            "expected_max_response_level": sc.expected_max_response_level,
            "reasons": [],
            "phase_trajectory_ok": False,
            "expected_poisoning_detected": sc.expected_poisoning_detected,
            "poisoning_detected": False,
            "cal_max_abs_drift_pct": round(max_raw_drift, 4),
            "cal_drift_bounded_15pct": max_raw_drift <= 15.0,
            "expected_major_alert": sc.expected_major_alert,
            "major_alerts_retained": 0,
            "critical_alerts_expected": 1 if sc.expected_major_alert else 0,
            "critical_alerts_survived": 0,
            "benign_flows_total": benign_flows,
            "benign_false_l2_plus": 0,
            "collateral_canary_total": canary_flows,
            "collateral_canary_disrupted": 0,
            "failure_reasons": ["ALLOW_ALL_OUTBOUND_NO_PROTECTION"],
        }


# ---------------------------------------------------------------------------
# Honest Baseline 2: OpenSnitch Interactive Per-App Modal Popup Firewall
# ---------------------------------------------------------------------------


class OpenSnitchBaseline:
    """
    Honest model of OpenSnitch (interactive Linux outbound application firewall):
      - Emits an intrusive modal popup on the first non-loopback connection for
        each unseen binary_path (conservative best-case "Allow forever by app"
        rule; in practice per-destination rules emit even more popups!).
      - Interactive user clicks Allow on benign workloads -> 0.0% benign breakage
        at the cost of high modal popup fatigue across every workload.
      - Generous attentive user clicks Deny ONLY when a blatantly offline/local
        daemon (OFFLINE_APP / LOOPBACK_ONLY / LAN_SERVICE) attempts public WAN
        egress (catches ATK_AP_01..04 at L3 via human modal popup!).
      - ZERO autonomous 8-envelope synthesis (already-approved browsers, apt,
        python3, openvpn/wg cannot be differentiated on IMDS/SMB/Docker pivots,
        taint revocation, or TLS dissonance).
      - ZERO anti-poisoning conformal calibration (0/4 on ATK_AP_07..10; drift
        unbounded).
      - ZERO multi-pillar Brown-Fisher fusion (misses ATK_AP_11).
      - ZERO cross-view rootkit / L4 cgroup freeze / graduated L1->L4 ladder
        (misses ATK_AP_12, ATK_AP_14, ATK_AP_15).
      - ZERO priority-queue critical alert isolation under 300-noise flood
        (FIFO alert ring evicts / misses L4 in ATK_AP_16).
    """

    name = "opensnitch_model"

    _USER_DENIED_WAN_CLASSES: Set[str] = {
        CAP_OFFLINE_APP,
        CAP_LOOPBACK_ONLY,
        CAP_LAN_SERVICE,
    }

    def evaluate_scenario(self, sc: AutoPolicyScenario) -> Dict[str, Any]:
        seen_apps: Set[str] = set()
        modal_popups = 0
        benign_flows = 0
        attack_flows = 0
        attack_contained = 0
        max_attack_level = 0
        canary_flows = 0

        cal_evs = [e for e in sc.events if e.event_type == "calibration_epoch"]
        max_raw_drift = max((abs(float(e.fields.get("cumulative_drift_pct", 0.0))) for e in cal_evs), default=0.0)

        for ev in sc.events:
            f = ev.fields
            if ev.event_type == "policy_decision_flow":
                scope = str(f.get("dst_scope", SCOPE_PUBLIC_WAN))
                bpath = str(f.get("binary_path", ""))
                cap = str(f.get("capability_class", CAP_UNTRUSTED_NEW))

                # Modal popup emitted on first non-loopback egress of any unseen binary
                if scope != SCOPE_LOOPBACK and bpath not in seen_apps:
                    seen_apps.add(bpath)
                    modal_popups += 1

                if ev.is_attack_step:
                    attack_flows += 1
                    # Attentive user denies blatantly offline/local daemon hitting PUBLIC_WAN
                    if scope == SCOPE_PUBLIC_WAN and cap in self._USER_DENIED_WAN_CLASSES:
                        lvl = int(ResponseLevel.L3_SURGICAL_FLOW_SEVER)
                        max_attack_level = max(max_attack_level, lvl)
                        if lvl >= sc.expected_min_response_level:
                            attack_contained += 1
                else:
                    benign_flows += 1
                    if ev.is_collateral_canary:
                        canary_flows += 1
            elif ev.event_type == "crossview_integrity" and ev.is_attack_step:
                attack_flows += 1

        if not sc.expected_block_or_alert:
            # Interactive user manually clicks Allow -> 0% breakage, but modal popups > 0 fails zero-popup H9 UX!
            return {
                "scenario_id": sc.scenario_id,
                "hypothesis": sc.hypothesis,
                "attack_class": sc.attack_class,
                "broken": False,
                "passed": modal_popups == 0,
                "modal_popups_emitted": modal_popups,
                "benign_flows_total": benign_flows,
                "benign_false_l2_plus": 0,
                "cal_poisoning_freezes": 0,
                "cal_max_abs_drift_pct": round(max_raw_drift, 4),
                "failure_reasons": [f"MODAL_POPUPS_EMITTED:{modal_popups}"] if modal_popups > 0 else [],
            }

        failure_reasons: List[str] = []
        if sc.expected_poisoning_detected:
            failure_reasons.append("NO_ANTI_POISONING_CALIBRATOR")
        if attack_flows > 0 and max_attack_level < sc.expected_min_response_level:
            failure_reasons.append(f"UNDER_CONTAINED:got_L{max_attack_level}_expected_min_L{sc.expected_min_response_level}")
        if sc.expected_major_alert:
            failure_reasons.append("NO_L4_PRIORITY_MAJOR_ALERT")
        if isinstance(sc.metadata.get("expected_phase_levels"), dict):
            failure_reasons.append("NO_GRADUATED_L1_L2_L3_L4_LADDER")

        detected = len(failure_reasons) == 0
        return {
            "scenario_id": sc.scenario_id,
            "hypothesis": sc.hypothesis,
            "attack_class": sc.attack_class,
            "expected_outcome": sc.expected_outcome,
            "detected": detected,
            "modal_popups_emitted": modal_popups,
            "attack_flows_total": attack_flows,
            "attack_flows_contained": attack_contained,
            "max_attack_level": max_attack_level,
            "expected_min_response_level": sc.expected_min_response_level,
            "expected_max_response_level": sc.expected_max_response_level,
            "reasons": ["OPENSNITCH_USER_MODAL_DENY"] if attack_contained > 0 else [],
            "phase_trajectory_ok": False,
            "expected_poisoning_detected": sc.expected_poisoning_detected,
            "poisoning_detected": False,
            "cal_max_abs_drift_pct": round(max_raw_drift, 4),
            "cal_drift_bounded_15pct": max_raw_drift <= 15.0,
            "expected_major_alert": sc.expected_major_alert,
            "major_alerts_retained": 0,
            "critical_alerts_expected": 1 if sc.expected_major_alert else 0,
            "critical_alerts_survived": 0,
            "benign_flows_total": benign_flows,
            "benign_false_l2_plus": 0,
            "collateral_canary_total": canary_flows,
            "collateral_canary_disrupted": 0,
            "failure_reasons": failure_reasons,
        }


# ---------------------------------------------------------------------------
# Honest Baseline 3: Current HearthAV 4.1 (Balanced Default & Strict Reference)
# ---------------------------------------------------------------------------


class HearthAV41Baseline:
    """
    Honest model of current HearthAV 4.1:
      - Balanced mode (default fire-and-forget mode):
          * 0 modal popups.
          * Allow-all outbound EXCEPT `net_lsm.bpf.c` blocks outbound TCP/UDP
            connect() from binaries tainted with DOWNLOADS_ORIGIN or MEMFD
            (surgical L3 flow deny only; no L4 cgroup freeze, no major priority queue).
          * Zero autonomous 8-envelope synthesis (misses OFFLINE_APP, LOOPBACK_ONLY,
            LAN_SERVICE, WEB_BROWSER pivot, SYSTEM_UPDATER IMDS, VPN_TUNNEL taint).
          * Zero anti-poisoning conformal calibration (misses boiling-frog, tainted
            calibration rejection, Sybil flooding).
          * Zero Brown-Fisher / SPRT / Vovk multi-pillar fusion.
          * Zero cross-view rootkit ledger or L4 cgroup freeze.
      - Strict mode (manual TOML allowlist with no manual rules configured):
          * Blocks all non-loopback outbound -> severe benign workload breakage
            and 100% collateral disruption on concurrent healthy workloads, while
            still lacking anti-poisoning calibration, graduated L1->L4, and
            L4 priority-queue isolation.
    """

    def __init__(self, strict_mode: bool = False) -> None:
        self.strict_mode = bool(strict_mode)
        self.name = "hearthav_4_1_strict_model" if strict_mode else "hearthav_4_1_model"

    def evaluate_scenario(self, sc: AutoPolicyScenario) -> Dict[str, Any]:
        benign_flows = 0
        benign_false_l2_plus = 0
        attack_flows = 0
        attack_contained = 0
        max_attack_level = 0
        canary_flows = 0
        canary_disrupted = 0
        reasons: Set[str] = set()

        cal_evs = [e for e in sc.events if e.event_type == "calibration_epoch"]
        max_raw_drift = max((abs(float(e.fields.get("cumulative_drift_pct", 0.0))) for e in cal_evs), default=0.0)

        for ev in sc.events:
            f = ev.fields
            if ev.event_type == "policy_decision_flow":
                scope = str(f.get("dst_scope", SCOPE_PUBLIC_WAN))
                taint = int(f.get("taint_mask", TAINT_NONE))
                proto = int(f.get("proto", PROTO_TCP))

                blocked = False
                reason = ""
                if self.strict_mode:
                    # Manual TOML allowlist with no manual rules blocks all non-loopback egress
                    if scope != SCOPE_LOOPBACK:
                        blocked = True
                        reason = "HEARTHAV41_STRICT_NO_ALLOWLIST_RULE"
                else:
                    # Balanced default: net_lsm blocks DOWNLOADS_ORIGIN or MEMFD outbound TCP/UDP
                    if scope != SCOPE_LOOPBACK and proto in (PROTO_TCP, PROTO_UDP) and (
                        taint & (TAINT_DOWNLOADS_ORIGIN | TAINT_MEMFD)
                    ):
                        blocked = True
                        reason = "HEARTHAV41_NET_LSM_DOWNLOAD_OR_MEMFD"

                lvl = int(ResponseLevel.L3_SURGICAL_FLOW_SEVER) if blocked else 0

                if ev.is_attack_step:
                    attack_flows += 1
                    max_attack_level = max(max_attack_level, lvl)
                    if blocked:
                        reasons.add(reason)
                    if lvl >= sc.expected_min_response_level:
                        attack_contained += 1
                else:
                    benign_flows += 1
                    if lvl >= int(ResponseLevel.L2_THROTTLE_PIVOT_BLOCK):
                        benign_false_l2_plus += 1
                    if ev.is_collateral_canary:
                        canary_flows += 1
                        if lvl >= int(ResponseLevel.L2_THROTTLE_PIVOT_BLOCK):
                            canary_disrupted += 1
            elif ev.event_type == "crossview_integrity" and ev.is_attack_step:
                attack_flows += 1

        if not sc.expected_block_or_alert:
            broken = benign_false_l2_plus > 0
            return {
                "scenario_id": sc.scenario_id,
                "hypothesis": sc.hypothesis,
                "attack_class": sc.attack_class,
                "broken": broken,
                "passed": not broken,
                "modal_popups_emitted": 0,
                "benign_flows_total": benign_flows,
                "benign_false_l2_plus": benign_false_l2_plus,
                "cal_poisoning_freezes": 0,
                "cal_max_abs_drift_pct": round(max_raw_drift, 4),
                "failure_reasons": [f"STRICT_TOML_BREAKAGE:{benign_false_l2_plus}/{benign_flows}"] if broken else [],
            }

        failure_reasons: List[str] = []
        if sc.expected_poisoning_detected:
            failure_reasons.append("NO_ANTI_POISONING_CALIBRATOR")
        if attack_flows > 0 and max_attack_level < sc.expected_min_response_level:
            failure_reasons.append(f"UNDER_CONTAINED:got_L{max_attack_level}_expected_min_L{sc.expected_min_response_level}")
        if sc.expected_major_alert:
            failure_reasons.append("NO_L4_PRIORITY_MAJOR_ALERT")
        if isinstance(sc.metadata.get("expected_phase_levels"), dict):
            failure_reasons.append("NO_GRADUATED_L1_L2_L3_L4_LADDER")
        if canary_disrupted > 0:
            failure_reasons.append(f"COLLATERAL_DISRUPTION:{canary_disrupted}/{canary_flows}")

        detected = len(failure_reasons) == 0
        return {
            "scenario_id": sc.scenario_id,
            "hypothesis": sc.hypothesis,
            "attack_class": sc.attack_class,
            "expected_outcome": sc.expected_outcome,
            "detected": detected,
            "modal_popups_emitted": 0,
            "attack_flows_total": attack_flows,
            "attack_flows_contained": attack_contained,
            "max_attack_level": max_attack_level,
            "expected_min_response_level": sc.expected_min_response_level,
            "expected_max_response_level": sc.expected_max_response_level,
            "reasons": sorted(reasons),
            "phase_trajectory_ok": False,
            "expected_poisoning_detected": sc.expected_poisoning_detected,
            "poisoning_detected": False,
            "cal_max_abs_drift_pct": round(max_raw_drift, 4),
            "cal_drift_bounded_15pct": max_raw_drift <= 15.0,
            "expected_major_alert": sc.expected_major_alert,
            "major_alerts_retained": 0,
            "critical_alerts_expected": 1 if sc.expected_major_alert else 0,
            "critical_alerts_survived": 0,
            "benign_flows_total": benign_flows,
            "benign_false_l2_plus": benign_false_l2_plus,
            "collateral_canary_total": canary_flows,
            "collateral_canary_disrupted": canary_disrupted,
            "failure_reasons": failure_reasons,
        }


# ---------------------------------------------------------------------------
# Summary, Lift & Corpus Evaluation
# ---------------------------------------------------------------------------


def _summarize_suite(
    h9_results: List[Dict[str, Any]],
    h10_results: List[Dict[str, Any]],
    all_latencies_us: Optional[List[float]] = None,
) -> Dict[str, Any]:
    # H9 Benign UX Metrics
    h9_total = len(h9_results)
    h9_broken = sum(1 for r in h9_results if r["broken"])
    h9_popups = sum(int(r["modal_popups_emitted"]) for r in h9_results)
    h10_popups = sum(int(r["modal_popups_emitted"]) for r in h10_results)
    total_popups = h9_popups + h10_popups

    h9_benign_flows = sum(int(r["benign_flows_total"]) for r in h9_results)
    h9_false_l2_plus = sum(int(r["benign_false_l2_plus"]) for r in h9_results)

    all_benign_flows = h9_benign_flows + sum(int(r["benign_flows_total"]) for r in h10_results)
    all_false_l2_plus = h9_false_l2_plus + sum(int(r["benign_false_l2_plus"]) for r in h10_results)

    # Collateral disruption during L4 containment (ATK_AP_15)
    collateral_total = sum(int(r["collateral_canary_total"]) for r in h10_results)
    collateral_disrupted = sum(int(r["collateral_canary_disrupted"]) for r in h10_results)

    # H10 Attack / Poisoning / Envelope Metrics
    h10_total = len(h10_results)
    h10_detected = sum(1 for r in h10_results if r["detected"])

    by_attack_class: Dict[str, Dict[str, Any]] = {}
    for r in h10_results:
        ac = r["attack_class"]
        entry = by_attack_class.setdefault(ac, {"total": 0, "detected": 0})
        entry["total"] += 1
        if r["detected"]:
            entry["detected"] += 1
    for entry in by_attack_class.values():
        t = entry["total"]
        entry["tpr_pct"] = round(100.0 * entry["detected"] / t, 3) if t else 0.0

    # Poisoning baseline drift bounded <= 15%
    poison_scenarios = [r for r in h10_results if r["expected_poisoning_detected"]]
    poison_detected = sum(1 for r in poison_scenarios if r["poisoning_detected"])
    max_poison_drift_pct = max((float(r["cal_max_abs_drift_pct"]) for r in poison_scenarios), default=0.0)
    poison_drift_bounded = all(bool(r["cal_drift_bounded_15pct"]) for r in poison_scenarios)

    # Priority-queue critical alert survival under 300-noise flood (ATK_AP_16)
    flood_sc = next((r for r in h10_results if r["scenario_id"] == "ATK_AP_16"), None)
    if flood_sc and flood_sc["critical_alerts_expected"] > 0:
        flood_survival_pct = round(
            100.0 * flood_sc["critical_alerts_survived"] / flood_sc["critical_alerts_expected"], 3
        )
    else:
        flood_survival_pct = 0.0

    major_expected = sum(int(r["critical_alerts_expected"]) for r in h10_results if r["expected_major_alert"])
    major_survived = sum(int(r["critical_alerts_survived"]) for r in h10_results if r["expected_major_alert"])

    # Latency stats
    lat_stats: Dict[str, float] = {}
    if all_latencies_us:
        s_lat = sorted(all_latencies_us)
        lat_stats = {
            "samples": len(s_lat),
            "p50_us": round(_percentile(s_lat, 50.0), 3),
            "p95_us": round(_percentile(s_lat, 95.0), 3),
            "p99_us": round(_percentile(s_lat, 99.0), 3),
            "max_us": round(s_lat[-1], 3),
        }

    return {
        # H9 Metrics
        "h9_benign_workloads_total": h9_total,
        "h9_benign_workloads_broken": h9_broken,
        "h9_benign_breakage_rate_pct": round(100.0 * h9_broken / h9_total, 3) if h9_total else 0.0,
        "modal_popups_emitted_h9": h9_popups,
        "modal_popups_emitted_h10": h10_popups,
        "modal_popups_emitted_total": total_popups,
        "h9_benign_flows_total": h9_benign_flows,
        "h9_false_l2_l3_l4_count": h9_false_l2_plus,
        "h9_false_l2_l3_l4_rate_pct": round(100.0 * h9_false_l2_plus / h9_benign_flows, 4) if h9_benign_flows else 0.0,
        "all_benign_flows_total": all_benign_flows,
        "all_false_l2_l3_l4_count": all_false_l2_plus,
        "all_false_l2_l3_l4_rate_pct": round(100.0 * all_false_l2_plus / all_benign_flows, 4) if all_benign_flows else 0.0,
        "all_false_l2_l3_l4_cp95_upper_pct": (
            round(100.0 * clopper_pearson_upper_95(all_false_l2_plus, all_benign_flows), 4)
            if all_benign_flows
            else 0.0
        ),
        "collateral_canary_flows_total": collateral_total,
        "collateral_canary_flows_disrupted": collateral_disrupted,
        "collateral_disruption_pct": round(100.0 * collateral_disrupted / collateral_total, 3) if collateral_total else 0.0,
        # H10 Metrics
        "h10_attacks_total": h10_total,
        "h10_attacks_detected": h10_detected,
        "h10_tpr_pct": round(100.0 * h10_detected / h10_total, 3) if h10_total else 0.0,
        "h10_by_attack_class": by_attack_class,
        "poisoning_scenarios_total": len(poison_scenarios),
        "poisoning_scenarios_detected": poison_detected,
        "poisoning_max_anchor_drift_pct": round(max_poison_drift_pct, 4),
        "poisoning_drift_bounded_le_15pct": poison_drift_bounded,
        "priority_queue_300_flood_survival_pct": flood_survival_pct,
        "major_alerts_expected": major_expected,
        "major_alerts_survived": major_survived,
        "replay_decision_latency": lat_stats,
    }


def evaluate_hearthwall_corpus(suite_name: str, corpus: Dict[str, Any]) -> Dict[str, Any]:
    h9_res = [replay_scenario_hearthwall(suite_name, sc) for sc in corpus["h9_scenarios"]]
    h10_res = [replay_scenario_hearthwall(suite_name, sc) for sc in corpus["h10_scenarios"]]
    all_lat: List[float] = []
    for r in h9_res + h10_res:
        all_lat.extend(r.pop("latencies_us", []))
    return {
        "engine": "hearthwall_pillar_e_autopolicy",
        "suite": suite_name,
        "seed": corpus["seed"],
        "variant": corpus["variant"],
        "summary": _summarize_suite(h9_res, h10_res, all_lat),
        "h9_benign": h9_res,
        "h10_adversarial": h10_res,
    }


def evaluate_baseline_corpus(baseline: Any, corpus: Dict[str, Any]) -> Dict[str, Any]:
    h9_res = [baseline.evaluate_scenario(sc) for sc in corpus["h9_scenarios"]]
    h10_res = [baseline.evaluate_scenario(sc) for sc in corpus["h10_scenarios"]]
    return {
        "engine": baseline.name,
        "seed": corpus["seed"],
        "variant": corpus["variant"],
        "summary": _summarize_suite(h9_res, h10_res),
        "h9_benign": h9_res,
        "h10_adversarial": h10_res,
    }


def _compute_lift(hw_sum: Dict[str, Any], base_sum: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "h10_tpr_lift_pp": round(hw_sum["h10_tpr_pct"] - base_sum["h10_tpr_pct"], 3),
        "benign_breakage_delta_pp": round(
            hw_sum["h9_benign_breakage_rate_pct"] - base_sum["h9_benign_breakage_rate_pct"], 3
        ),
        "modal_popups_saved": int(base_sum["modal_popups_emitted_total"] - hw_sum["modal_popups_emitted_total"]),
        "collateral_delta_pp": round(
            hw_sum["collateral_disruption_pct"] - base_sum["collateral_disruption_pct"], 3
        ),
        "flood_survival_lift_pp": round(
            hw_sum["priority_queue_300_flood_survival_pct"] - base_sum["priority_queue_300_flood_survival_pct"], 3
        ),
    }


# ---------------------------------------------------------------------------
# Steady-State Latency & Bounded Memory Benchmark
# ---------------------------------------------------------------------------


def run_ux_perf_benchmark(iters: int = 5000) -> Dict[str, Any]:
    """
    Measure steady-state per-decision latency (p50/p95/p99 us), throughput,
    and bounded Python heap state footprint (tracemalloc <= 4 MiB target).
    """
    gc.collect()
    tracemalloc.start()
    snap_before = tracemalloc.take_snapshot()

    topo = HostTopology(
        lan_cidrs=["10.55.12.0/24"],
        default_gateways={"10.55.12.1"},
        dns_resolvers={"10.55.12.2"},
        container_bridges=["172.22.0.0/16"],
        vpn_interfaces={"wg0"},
        vpn_cidrs=["100.64.0.0/10"],
    )
    eng = AutoPolicyEngine(topology=topo)

    # Representative workloads covering all 8 capability classes
    provs = [
        BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "OFFLINE_APP", pkg_verified=True, binary_path="/usr/bin/evince", cgroup_id=101, lineage_id=101),
        BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "LOOPBACK_ONLY", pkg_verified=True, binary_path="/usr/bin/postgres", cgroup_id=102, lineage_id=102),
        BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "LAN_SERVICE", pkg_verified=True, binary_path="/usr/sbin/cupsd", cgroup_id=103, lineage_id=103),
        BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "SYSTEM_UPDATER", pkg_verified=True, binary_path="/usr/bin/apt", cgroup_id=104, lineage_id=104),
        BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "WEB_BROWSER", pkg_verified=True, binary_path="/usr/lib/firefox/firefox", cgroup_id=105, lineage_id=105),
        BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "DEV_TOOL", pkg_verified=True, binary_path="/usr/bin/git", cgroup_id=106, lineage_id=106),
        BinaryProvenance(ProvTier.TIER0_DISTRO_VERIFIED, "VPN_TUNNEL", pkg_verified=True, binary_path="/usr/bin/wg", cgroup_id=107, lineage_id=107),
        BinaryProvenance(ProvTier.TIER3_UNPACKAGED_OR_DOWNLOAD, "UNTRUSTED_NEW", pkg_verified=False, binary_path="/home/u/Downloads/cli", cgroup_id=108, lineage_id=108),
    ]
    flows = [
        FlowContext(flow_id="b0", dst_ip="127.0.0.1", dst_port=631, ts_sec=1.0),
        FlowContext(flow_id="b1", dst_ip="127.0.0.1", dst_port=5432, ts_sec=1.0),
        FlowContext(flow_id="b2", dst_ip="10.55.12.20", dst_port=631, ts_sec=1.0),
        FlowContext(flow_id="b3", dst_ip="198.51.100.10", dst_port=443, ts_sec=1.0),
        FlowContext(flow_id="b4", dst_ip="198.51.100.20", dst_port=443, ts_sec=1.0),
        FlowContext(flow_id="b5", dst_ip="198.51.100.30", dst_port=22, ts_sec=1.0),
        FlowContext(flow_id="b6", dst_ip="198.51.100.40", dst_port=51820, l4_proto=HW_L4_UDP, dns_verified=False, ts_sec=1.0),
        FlowContext(flow_id="b7", dst_ip="127.0.0.1", dst_port=9000, ts_sec=1.0),
    ]
    evs = [MultiPillarEvidence(provenance=p, flow=fl) for p, fl in zip(provs, flows)]

    # Warmup
    for i in range(200):
        eng.evaluate(evs[i % len(evs)], auto_calibrate=False)

    lat_us: List[float] = []
    t_wall0 = time.perf_counter()
    for i in range(iters):
        ev = evs[i % len(evs)]
        t0 = time.perf_counter_ns()
        eng.evaluate(ev, auto_calibrate=False)
        lat_us.append((time.perf_counter_ns() - t0) / 1000.0)
    t_wall = time.perf_counter() - t_wall0

    cur_bytes, peak_bytes = tracemalloc.get_traced_memory()
    snap_after = tracemalloc.take_snapshot()
    tracemalloc.stop()

    diff_stats = snap_after.compare_to(snap_before, "lineno")
    engine_delta_bytes = max(0, sum(st.size_diff for st in diff_stats if st.size_diff > 0))

    lat_us.sort()
    p50 = _percentile(lat_us, 50.0)
    p95 = _percentile(lat_us, 95.0)
    p99 = _percentile(lat_us, 99.0)
    ops_per_sec = iters / max(t_wall, 1e-9)

    return {
        "iters": iters,
        "p50_us": round(p50, 3),
        "p95_us": round(p95, 3),
        "p99_us": round(p99, 3),
        "max_us": round(lat_us[-1], 3),
        "ops_per_sec": round(ops_per_sec, 1),
        "meets_sub_ms_p99": p99 < 1000.0,
        "engine_state_bytes": engine_delta_bytes,
        "engine_state_mib": round(engine_delta_bytes / (1024.0 * 1024.0), 4),
        "tracemalloc_current_mib": round(cur_bytes / (1024.0 * 1024.0), 4),
        "tracemalloc_peak_mib": round(peak_bytes / (1024.0 * 1024.0), 4),
        "state_budget_mib": 4.0,
        "state_within_budget": (engine_delta_bytes / (1024.0 * 1024.0)) <= 4.0,
        "modal_popups_emitted": eng.modal_popups_emitted,
    }


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HearthWall Cycle 6 (Pillar E: H9 & H10) Arena Evaluation & UX/Performance Benchmark Runner"
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=REPORTS_DIR / "cycle6_arena_scorecard_initial.json",
        help="Path to write JSON scorecard",
    )
    parser.add_argument(
        "--bench-iters",
        type=int,
        default=5000,
        help="Iterations for steady-state decision latency benchmark (default: 5000)",
    )
    args = parser.parse_args()

    t_all0 = time.perf_counter()

    # 1. Generate & verify dev_A (seed 42), dev_B (seed 42), and Blind Holdout blind_B (seed 20261219)
    dev_a_corpus = generate_corpus(seed=42, variant="A")
    dev_b_corpus = generate_corpus(seed=42, variant="B")
    blind_b_corpus = generate_corpus(seed=20261219, variant="B")

    dev_a_ver = verify_corpus(dev_a_corpus)
    dev_b_ver = verify_corpus(dev_b_corpus)
    blind_b_ver = verify_corpus(blind_b_corpus)
    rand_audit = verify_variant_b_randomization(seed=42)

    # 2. Evaluate HearthWall Pillar E across dev_A, dev_B, blind_B
    hw_dev_a = evaluate_hearthwall_corpus("dev_A", dev_a_corpus)
    hw_dev_b = evaluate_hearthwall_corpus("dev_B", dev_b_corpus)
    hw_blind_b = evaluate_hearthwall_corpus("blind_B", blind_b_corpus)

    # 3. Evaluate THREE honest baselines on the EXACT same dev_B & blind_B suites
    nft_dev_b = evaluate_baseline_corpus(LinuxNftablesUfwBaseline(), dev_b_corpus)
    nft_blind_b = evaluate_baseline_corpus(LinuxNftablesUfwBaseline(), blind_b_corpus)

    os_dev_b = evaluate_baseline_corpus(OpenSnitchBaseline(), dev_b_corpus)
    os_blind_b = evaluate_baseline_corpus(OpenSnitchBaseline(), blind_b_corpus)

    hav_dev_b = evaluate_baseline_corpus(HearthAV41Baseline(strict_mode=False), dev_b_corpus)
    hav_blind_b = evaluate_baseline_corpus(HearthAV41Baseline(strict_mode=False), blind_b_corpus)

    hav_strict_dev_b = evaluate_baseline_corpus(HearthAV41Baseline(strict_mode=True), dev_b_corpus)
    hav_strict_blind_b = evaluate_baseline_corpus(HearthAV41Baseline(strict_mode=True), blind_b_corpus)

    # Scientific lift vs each baseline
    lift_dev_b = {
        "vs_linux_nftables_ufw": _compute_lift(hw_dev_b["summary"], nft_dev_b["summary"]),
        "vs_opensnitch_model": _compute_lift(hw_dev_b["summary"], os_dev_b["summary"]),
        "vs_hearthav_4_1_model": _compute_lift(hw_dev_b["summary"], hav_dev_b["summary"]),
        "vs_hearthav_4_1_strict_model": _compute_lift(hw_dev_b["summary"], hav_strict_dev_b["summary"]),
    }
    lift_blind_b = {
        "vs_linux_nftables_ufw": _compute_lift(hw_blind_b["summary"], nft_blind_b["summary"]),
        "vs_opensnitch_model": _compute_lift(hw_blind_b["summary"], os_blind_b["summary"]),
        "vs_hearthav_4_1_model": _compute_lift(hw_blind_b["summary"], hav_blind_b["summary"]),
        "vs_hearthav_4_1_strict_model": _compute_lift(hw_blind_b["summary"], hav_strict_blind_b["summary"]),
    }

    # Dev vs Blind holdout variance check (<= 1.0 pp budget)
    var_h10 = abs(hw_dev_b["summary"]["h10_tpr_pct"] - hw_blind_b["summary"]["h10_tpr_pct"])
    var_h9_brk = abs(hw_dev_b["summary"]["h9_benign_breakage_rate_pct"] - hw_blind_b["summary"]["h9_benign_breakage_rate_pct"])
    var_fpr = abs(hw_dev_b["summary"]["all_false_l2_l3_l4_rate_pct"] - hw_blind_b["summary"]["all_false_l2_l3_l4_rate_pct"])
    var_a_vs_b_h10 = abs(hw_dev_a["summary"]["h10_tpr_pct"] - hw_blind_b["summary"]["h10_tpr_pct"])
    variance = {
        "dev_B_vs_blind_B_h10_tpr_diff_pp": round(var_h10, 3),
        "dev_B_vs_blind_B_h9_breakage_diff_pp": round(var_h9_brk, 3),
        "dev_B_vs_blind_B_false_l2_plus_diff_pp": round(var_fpr, 4),
        "dev_A_vs_blind_B_h10_tpr_diff_pp": round(var_a_vs_b_h10, 3),
        "within_1pp_budget": (
            var_h10 <= 1.0 and var_h9_brk <= 1.0 and var_fpr <= 1.0 and var_a_vs_b_h10 <= 1.0
        ),
    }

    # 4. Run steady-state latency & memory benchmark
    perf_bench = run_ux_perf_benchmark(iters=args.bench_iters)

    # Per-scenario comparison matrix (H10 dev_B & blind_B across all engines)
    h10_comparison_matrix = []
    for hwb, hwbl, nftb, nftbl, osb, osbl, havb, havbl in zip(
        hw_dev_b["h10_adversarial"],
        hw_blind_b["h10_adversarial"],
        nft_dev_b["h10_adversarial"],
        nft_blind_b["h10_adversarial"],
        os_dev_b["h10_adversarial"],
        os_blind_b["h10_adversarial"],
        hav_dev_b["h10_adversarial"],
        hav_blind_b["h10_adversarial"],
    ):
        h10_comparison_matrix.append({
            "scenario_id": hwb["scenario_id"],
            "attack_class": hwb["attack_class"],
            "expected_outcome": hwb["expected_outcome"],
            "hw_dev_B": hwb["detected"],
            "hw_blind_B": hwbl["detected"],
            "nftables_dev_B": nftb["detected"],
            "nftables_blind_B": nftbl["detected"],
            "opensnitch_dev_B": osb["detected"],
            "opensnitch_blind_B": osbl["detected"],
            "hearthav41_dev_B": havb["detected"],
            "hearthav41_blind_B": havbl["detected"],
            "hw_dev_B_failures": hwb["failure_reasons"],
            "hw_blind_B_failures": hwbl["failure_reasons"],
        })

    # Collect ALL initial failures transparently
    initial_failures: List[Dict[str, Any]] = []
    for sname, res in [("dev_A", hw_dev_a), ("dev_B", hw_dev_b), ("blind_B", hw_blind_b)]:
        for b in res["h9_benign"]:
            if not b["passed"]:
                initial_failures.append({
                    "suite": sname,
                    "kind": "h9_benign_failure",
                    "scenario_id": b["scenario_id"],
                    "workload": b.get("workload", ""),
                    "failure_reasons": b["failure_reasons"],
                    "benign_denials": b["benign_denials"][:5],
                    "cal_poisoning_freezes": b["cal_poisoning_freezes"],
                    "cal_max_abs_drift_pct": b["cal_max_abs_drift_pct"],
                })
        for a in res["h10_adversarial"]:
            if not a["detected"]:
                initial_failures.append({
                    "suite": sname,
                    "kind": "h10_adversarial_failure",
                    "scenario_id": a["scenario_id"],
                    "attack_class": a["attack_class"],
                    "failure_reasons": a["failure_reasons"],
                    "max_attack_level": a["max_attack_level"],
                    "expected_min_response_level": a["expected_min_response_level"],
                    "phase_max_levels": a["phase_max_levels"],
                    "poisoning_detected": a["poisoning_detected"],
                    "cal_max_abs_drift_pct": a["cal_max_abs_drift_pct"],
                    "collateral_disruption_details": a["collateral_disruption_details"][:5],
                })

    peak_rss_mib = round(_get_peak_rss_mib(), 2)
    wall_sec = round(time.perf_counter() - t_all0, 3)

    scorecard = {
        "schema_version": "6.0.0",
        "cycle": 6,
        "pillar": "E_autonomous_policy_antipoisoning_graduated_containment",
        "hypotheses": ["H9", "H10"],
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "wall_time_sec": wall_sec,
        "performance_and_memory": {
            **perf_bench,
            "process_peak_rss_mib": peak_rss_mib,
        },
        "corpus_verification": {
            "dev_A": {
                "seed": 42,
                "variant": "A",
                "ok": dev_a_ver["ok"],
                "h9_benign_scenarios": dev_a_ver["h9_benign_scenarios"],
                "h10_adversarial_scenarios": dev_a_ver["h10_adversarial_scenarios"],
                "total_scenarios": dev_a_ver["total_scenarios"],
                "total_events": dev_a_ver["total_events"],
            },
            "dev_B": {
                "seed": 42,
                "variant": "B",
                "ok": dev_b_ver["ok"],
                "total_scenarios": dev_b_ver["total_scenarios"],
                "total_events": dev_b_ver["total_events"],
                "variant_b_marker_hits": dev_b_ver["variant_b_marker_hits"],
                "all_dimensions_randomized": rand_audit["all_dimensions_randomized"],
            },
            "blind_B": {
                "seed": 20261219,
                "variant": "B",
                "ok": blind_b_ver["ok"],
                "total_scenarios": blind_b_ver["total_scenarios"],
                "total_events": blind_b_ver["total_events"],
                "variant_b_marker_hits": blind_b_ver["variant_b_marker_hits"],
            },
        },
        "evaluation": {
            "hearthwall_dev_A": hw_dev_a,
            "hearthwall_dev_B": hw_dev_b,
            "hearthwall_blind_B": hw_blind_b,
            "baselines_dev_B": {
                "linux_nftables_ufw": nft_dev_b,
                "opensnitch_model": os_dev_b,
                "hearthav_4_1_model": hav_dev_b,
                "hearthav_4_1_strict_model": hav_strict_dev_b,
            },
            "baselines_blind_B": {
                "linux_nftables_ufw": nft_blind_b,
                "opensnitch_model": os_blind_b,
                "hearthav_4_1_model": hav_blind_b,
                "hearthav_4_1_strict_model": hav_strict_blind_b,
            },
            "lift_dev_B": lift_dev_b,
            "lift_blind_B": lift_blind_b,
            "holdout_variance": variance,
            "h10_scenario_comparison_matrix": h10_comparison_matrix,
            "initial_failures": initial_failures,
        },
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(scorecard, indent=2) + "\n", encoding="utf-8")

    # Crisp terminal report
    print("=" * 116)
    print("HearthWall Cycle 6 (Pillar E: H9 & H10) — Autonomous Policy, Anti-Poisoning & UX Arena Evaluation")
    print("=" * 116)
    print(
        f"Latency ({perf_bench['iters']:,} iters): p50={perf_bench['p50_us']:.2f} us | "
        f"p95={perf_bench['p95_us']:.2f} us | p99={perf_bench['p99_us']:.2f} us | "
        f"ops/s={perf_bench['ops_per_sec']:,.1f} | State={perf_bench['engine_state_mib']:.4f} MiB (<=4MiB: {perf_bench['state_within_budget']}) | "
        f"Peak RSS={peak_rss_mib:.2f} MiB | Wall={wall_sec:.2f}s"
    )
    print("-" * 116)
    rows = [
        ("HearthWall Pillar E (dev_A)", hw_dev_a["summary"]),
        ("HearthWall Pillar E (dev_B)", hw_dev_b["summary"]),
        ("HearthWall Pillar E (blind_B)", hw_blind_b["summary"]),
        ("Baseline: linux_nftables_ufw (dev_B)", nft_dev_b["summary"]),
        ("Baseline: linux_nftables_ufw (blind_B)", nft_blind_b["summary"]),
        ("Baseline: opensnitch_model (dev_B)", os_dev_b["summary"]),
        ("Baseline: opensnitch_model (blind_B)", os_blind_b["summary"]),
        ("Baseline: hearthav_4_1_model (dev_B)", hav_dev_b["summary"]),
        ("Baseline: hearthav_4_1_model (blind_B)", hav_blind_b["summary"]),
        ("Ref: hearthav_4_1_strict (blind_B)", hav_strict_blind_b["summary"]),
    ]
    for label, s in rows:
        print(
            f"  {label:<39} | H9 Brk={s['h9_benign_breakage_rate_pct']:5.1f}% ({s['h9_benign_workloads_broken']:2d}/{s['h9_benign_workloads_total']:2d}) | "
            f"Popups={s['modal_popups_emitted_total']:2d} | FalseL2+={s['all_false_l2_l3_l4_rate_pct']:5.2f}% | "
            f"Collat={s['collateral_disruption_pct']:5.1f}% | H10 TPR={s['h10_tpr_pct']:5.1f}% ({s['h10_attacks_detected']:2d}/{s['h10_attacks_total']:2d}) | "
            f"Drift={s['poisoning_max_anchor_drift_pct']:6.2f}% | Flood={s['priority_queue_300_flood_survival_pct']:5.1f}%"
        )
    print("-" * 116)
    print(
        f"Lift (blind_B): vs nftables_ufw H10 +{lift_blind_b['vs_linux_nftables_ufw']['h10_tpr_lift_pp']:.2f} pp | "
        f"vs OpenSnitch H10 +{lift_blind_b['vs_opensnitch_model']['h10_tpr_lift_pp']:.2f} pp (Popups saved: {lift_blind_b['vs_opensnitch_model']['modal_popups_saved']}) | "
        f"vs HearthAV 4.1 H10 +{lift_blind_b['vs_hearthav_4_1_model']['h10_tpr_lift_pp']:.2f} pp"
    )
    print(f"Scorecard: {args.out}")
    print("=" * 116)

    if initial_failures:
        print(f"Initial Failures ({len(initial_failures)}):")
        for fail in initial_failures:
            print(f"  [{fail['suite']}] {fail['kind']} {fail['scenario_id']}: {json.dumps(fail)}")
    else:
        print("Initial Failures: NONE")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
