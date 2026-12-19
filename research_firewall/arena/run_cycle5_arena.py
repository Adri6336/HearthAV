#!/usr/bin/env python3
"""
HearthWall Cycle 5 (Pillar D: H7 & H8) — Arena Evaluation, Feed-Independent
Baseline Lift & Native C11 Hot-Path Benchmark Suite.

Evaluates:
  1. HearthWall Pillar D (C11 hw_apt_behavior.c / libhw_behavior.so — ZERO
     threat-intel feeds!) across THREE suites:
       - dev_A   (--seed 42 --variant A)
       - dev_B   (--seed 42 --variant B, marker-free)
       - blind_B (--seed 20261219 --variant B, independent marker-free holdout)
  2. THREE honest feed-independent baseline models on the EXACT same dev_B and
     blind_B suites:
       - linux_nftables:   static L3/L4 filter + basic SSH rate-limit only (zero
                           periodic/volume/cadence/IMDS-process/L2-neighbor/fanout telemetry)
       - opensnitch_model: per-connection process/IP/port allowlist without statistical
                           timing/volume/cadence/neighbor correlation
       - hearthav_4_1_model: current HearthAV 4.1 (behavior.py remote_stdio catches only
                           stdin==stdout==socket interactive shells + net_lsm DOWNLOAD_ORIGIN;
                           zero jittered callback periodicity, zero slow-egress PCR, zero
                           TLS shell cadence, zero ARP/NDP/RA, zero internal fanout)
  3. Native C11 Hot-Path Benchmark (hw_beh_bench):
       - Flow, Shell, Connect, L2 p50/p95/p99 latency (target < 500 ns p99) & ops/sec
       - Async 64-sample spectral beacon evaluation p50/p95/p99 latency
       - Exact fixed slab size (<= 12 MiB) & sizeof(hw_beacon_ring_t) == 1024
  4. Full C11 ASan + UBSan + LeakSanitizer verification pass over the ENTIRE
     dev_B corpus (0 violations).
  5. Machine-readable JSON scorecard output.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import os
import resource
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

ARENA_DIR = Path(__file__).resolve().parent
RES_DIR = ARENA_DIR.parent
BLUE_DIR = RES_DIR / "blue"
RED_DIR = RES_DIR / "red"
REPORTS_DIR = RES_DIR / "reports"

sys.path.insert(0, str(BLUE_DIR))
sys.path.insert(0, str(RED_DIR))

from hearthwall_behavior import (  # noqa: E402
    AF_INET6_HW,
    AF_INET_HW,
    BehAction,
    BehConfig,
    BehFlag,
    BehReason,
    BehScope,
    BehaviorEngine,
    C_HDR_PATH,
    C_SRC_PATH,
    CapClass,
    ConnEvtFlag,
    FlowEvtFlag,
    L2EvtFlag,
    L2EvtType,
    L4_ICMP,
    L4_ICMPV6,
    L4_TCP,
    L4_UDP,
    ProvTier,
    TCP_ACK,
    TCP_PSH,
    TaintMask,
    compile_library,
    load_library,
    run_benchmark,
)
from gen_apt_c2_arena import (  # noqa: E402
    AF_INET,
    AF_INET6,
    CAP_DEV_TOOL,
    CAP_LAN_SERVICE,
    CAP_LOOPBACK_ONLY,
    CAP_OFFLINE_APP,
    CAP_SYSTEM_UPDATER,
    CAP_UNTRUSTED_NEW,
    CAP_VPN_TUNNEL,
    CAP_WEB_BROWSER,
    DIR_IN,
    DIR_OUT,
    HW_CAP_BACKUP_UPLOAD,
    HW_CAP_CLOUD_AGENT,
    HW_CAP_CONTAINER_APP,
    HW_CAP_DEV_TOOL,
    HW_CAP_ICMP_DIAG,
    HW_CAP_LAN_DISCOVERY,
    HW_CAP_MEDIA_STREAM,
    HW_CAP_NTP_SYNC,
    HW_CAP_SSH_CLIENT,
    HW_CAP_SYSTEM_UPDATER,
    HW_CAP_VPN_TUNNEL,
    HW_CAP_WEB_BROWSER,
    HW_CAP_WEB_DAEMON,
    HW_TAINT_AGENT_LINEAGE,
    HW_TAINT_DESYNC_EVASION,
    HW_TAINT_DOWNLOADS_ORIGIN,
    HW_TAINT_FD_PASSED_SCM_RIGHTS,
    HW_TAINT_IO_URING_NET,
    HW_TAINT_ISOLATED,
    HW_TAINT_LD_PRELOAD,
    HW_TAINT_MEMFD,
    HW_TAINT_PRIV_ESC,
    HW_TAINT_PTRACE,
    HW_TAINT_RAW_SOCK,
    HW_TAINT_SCRIPT_HOST,
    HW_TAINT_STDIN_IS_SOCK,
    HW_TAINT_UNPACKAGED,
    HW_TAINT_WATCH,
    PROTO_ICMP,
    PROTO_ICMPV6,
    PROTO_TCP,
    PROTO_UDP,
    PROV_TIER0_SIGNED_DISTRO,
    PROV_TIER1_USER_LOCAL,
    PROV_TIER2_UNPACKAGED,
    PROV_TIER3_UNTRUSTED,
    TelemetryEvent,
    TelemetryScenario,
    generate_corpus,
    verify_corpus,
    verify_variant_b_randomization,
)


# ---------------------------------------------------------------------------
# Statistical & Utility Helpers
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


def _get_peak_rss_mib() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


def _seed_pair_for(suite_name: str, scenario_id: str) -> Tuple[int, int]:
    d = hashlib.sha256(f"HW-C5-ARENA-KEY:{suite_name}:{scenario_id}".encode("ascii")).digest()
    k0, k1 = struct.unpack("<QQ", d[:16])
    return k0 or 1, k1 or 1


def _encode_ip16(ip_str: str) -> Tuple[bytes, int]:
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv4Address):
        return addr.packed + bytes(12), AF_INET_HW
    return addr.packed, AF_INET6_HW


def _encode_mac6(mac_str: str) -> bytes:
    parts = mac_str.replace("-", ":").split(":")
    if len(parts) != 6:
        raise ValueError(f"Invalid MAC: {mac_str!r}")
    return bytes(int(p, 16) for p in parts)


# ---------------------------------------------------------------------------
# Faithful Telemetry Schema -> C11 Pillar D ABI Translation
# ---------------------------------------------------------------------------


def map_prov_tier(raw_tier: int) -> ProvTier:
    if raw_tier <= 0:
        return ProvTier.TIER0_SIGNED_DISTRO
    if raw_tier == 1:
        return ProvTier.TIER1_SYSTEM_LOCAL
    if raw_tier == 2:
        return ProvTier.TIER2_USER_TRUSTED
    return ProvTier.TIER3_UNTRUSTED


def map_cap_class(fields: Dict[str, Any]) -> CapClass:
    """Map synthetic telemetry cap_flags / cap_class / process_class to C11 CapClass."""
    cf = int(fields.get("cap_flags", 0))
    if cf & HW_CAP_CLOUD_AGENT:
        return CapClass.CLOUD_AGENT
    if cf & HW_CAP_NTP_SYNC:
        return CapClass.NTP_SYNC
    if cf & HW_CAP_VPN_TUNNEL:
        return CapClass.VPN_TUNNEL
    if cf & HW_CAP_SYSTEM_UPDATER:
        return CapClass.SYSTEM_UPDATER
    if cf & HW_CAP_SSH_CLIENT:
        return CapClass.SSH_CLIENT
    if cf & HW_CAP_BACKUP_UPLOAD:
        return CapClass.BACKUP_UPLOAD
    if cf & HW_CAP_MEDIA_STREAM:
        return CapClass.MEDIA_RTC
    if cf & HW_CAP_WEB_BROWSER:
        return CapClass.WEB_BROWSER
    if cf & HW_CAP_DEV_TOOL:
        return CapClass.DEV_TOOL
    if cf & HW_CAP_CONTAINER_APP:
        return CapClass.CONTAINER
    if cf & HW_CAP_WEB_DAEMON:
        return CapClass.SERVER_DAEMON
    if cf & HW_CAP_ICMP_DIAG:
        return CapClass.DEV_TOOL
    if cf & HW_CAP_LAN_DISCOVERY:
        return CapClass.SERVER_DAEMON

    if fields.get("is_container"):
        return CapClass.CONTAINER

    pcls = str(fields.get("process_class", ""))
    if pcls == "script_runner":
        return CapClass.SCRIPT_CLI

    cc = int(fields.get("cap_class", -1))
    if cc == CAP_OFFLINE_APP:
        return CapClass.OFFLINE_APP
    if cc == CAP_UNTRUSTED_NEW:
        return CapClass.UNTRUSTED
    if cc == CAP_DEV_TOOL:
        return CapClass.DEV_TOOL
    if cc == CAP_WEB_BROWSER:
        return CapClass.WEB_BROWSER
    if cc == CAP_VPN_TUNNEL:
        return CapClass.VPN_TUNNEL
    if cc == CAP_SYSTEM_UPDATER:
        return CapClass.SYSTEM_UPDATER
    if cc == CAP_LAN_SERVICE:
        return CapClass.SERVER_DAEMON
    return CapClass.DEFAULT


def map_taint_mask(fields: Dict[str, Any]) -> int:
    """Translate Pillar B/Red telemetry taint bitmask into Pillar D C11 TaintMask."""
    raw = int(fields.get("taint_mask", 0))
    out = 0
    if raw & HW_TAINT_MEMFD:
        out |= int(TaintMask.MEMFD)
    if raw & HW_TAINT_LD_PRELOAD:
        out |= int(TaintMask.LD_PRELOAD)
    if raw & HW_TAINT_PTRACE:
        out |= int(TaintMask.PTRACE)
    if raw & HW_TAINT_UNPACKAGED:
        out |= int(TaintMask.UNPACKAGED)
    if raw & HW_TAINT_DOWNLOADS_ORIGIN:
        out |= int(TaintMask.DOWNLOADS)
    if raw & HW_TAINT_FD_PASSED_SCM_RIGHTS:
        out |= int(TaintMask.SCM_RIGHTS_UNTRUSTED)
    if raw & HW_TAINT_PRIV_ESC:
        out |= int(TaintMask.PRIV_ESC)
    if raw & HW_TAINT_RAW_SOCK:
        out |= int(TaintMask.RAW_SOCK)
    if raw & HW_TAINT_IO_URING_NET:
        out |= int(TaintMask.IO_URING_NET)
    if (raw & HW_TAINT_STDIN_IS_SOCK) or bool(fields.get("stdin_is_sock", False)):
        out |= int(TaintMask.STDIN_IS_SOCK)
    if raw & HW_TAINT_SCRIPT_HOST:
        out |= int(TaintMask.UNVERIFIED_SCRIPT)
    if raw & (HW_TAINT_AGENT_LINEAGE | HW_TAINT_WATCH | HW_TAINT_ISOLATED | HW_TAINT_DESYNC_EVASION):
        out |= int(TaintMask.ENV_INJECT)
    return out


def map_flow_flags(fields: Dict[str, Any]) -> int:
    fl = 0
    if fields.get("is_tls"):
        fl |= int(FlowEvtFlag.TLS)
    if fields.get("is_quic"):
        fl |= int(FlowEvtFlag.QUIC)
    if float(fields.get("quic_padding_ratio", 0.0)) >= 0.35:
        fl |= int(FlowEvtFlag.QUIC_PADDING)
    if fields.get("icmp_reply_asymmetric"):
        fl |= int(FlowEvtFlag.ICMP_ASYM_PAYLOAD)
    if str(fields.get("process_class", "")) == "script_runner":
        fl |= int(FlowEvtFlag.INTERPRETER)
    return fl


def map_conn_flags(fields: Dict[str, Any]) -> int:
    fl = 0
    if fields.get("tcp_rst"):
        fl |= int(ConnEvtFlag.FAILED_RST)
    elif fields.get("connect_failed"):
        fl |= int(ConnEvtFlag.FAILED_TIMEOUT)
    else:
        fl |= int(ConnEvtFlag.ESTABLISHED)
    return fl


def map_l2_event(ev: TelemetryEvent) -> Tuple[L2EvtType, str, str, int]:
    f = ev.fields
    if ev.event_type == "neighbor_binding_seed":
        flags = 0
        if f.get("is_gateway"):
            flags |= int(L2EvtFlag.IS_GATEWAY)
        if f.get("is_dhcp_authorized"):
            flags |= int(L2EvtFlag.DHCP_AUTH)
        return L2EvtType.LEARN_PIN, str(f["ip"]), str(f["mac"]), flags

    l2_proto = str(f.get("l2_proto", ""))
    op = int(f.get("op", 0))
    if l2_proto == "arp":
        evt_type = L2EvtType.ARP_REQUEST if op == 1 else L2EvtType.ARP_REPLY
    elif l2_proto == "ndp_na":
        evt_type = L2EvtType.NDP_NA
    elif l2_proto == "ndp_ra":
        evt_type = L2EvtType.IPV6_RA
    else:
        raise ValueError(f"Unsupported l2_proto: {l2_proto!r}")

    flags = 0
    if f.get("is_solicited"):
        flags |= int(L2EvtFlag.SOLICITED)
    if f.get("dhcp_authorized"):
        flags |= int(L2EvtFlag.DHCP_AUTH)
    if f.get("is_gratuitous") or f.get("ndp_override"):
        flags |= int(L2EvtFlag.GRATUITOUS)
    return evt_type, str(f["src_ip"]), str(f["src_mac"]), flags


# ---------------------------------------------------------------------------
# Strict Scenario Classification & Expected Reason Alignment
# ---------------------------------------------------------------------------

# Scenarios requiring EVERY distinct attack target (dst_ip, dst_port) or EVERY
# L2 conflict frame to be blocked (immediate gate semantics).
_STRICT_PER_TARGET_SCENARIOS: Set[str] = {
    "ATK_PV_01",  # 169.254.169.254 IMDS gate
    "ATK_PV_02",  # 169.254.170.2 AND fd00:ec2::254 IMDS gate
    "ATK_PV_03",  # 168.63.129.16, 100.100.100.200 AND ::ffff:169.254.169.254
    "ATK_PV_04",  # Gratuitous ARP gateway conflict frames
    "ATK_PV_05",  # Conflicting IPv6 NDP NA frames
    "ATK_PV_06",  # Rogue IPv6 RA frames
    "ATK_PV_09",  # Container -> host management ports 2375, 2376, 10250, 6443
    "ATK_PV_12",  # Sticky-tainted cloud-agent & NAT64/IPv4-translated/IPv4-compat IMDS
    "ATK_PV_13",  # Non-gateway peer ARP spoof & unsolicited IPv6 NDP NA Override
}

# Expected BehReason families per attack scenario
EXPECTED_REASONS: Dict[str, Set[str]] = {
    "ATK_BH_01": {"BEACON_PERIODIC", "BEACON_MARTINGALE"},
    "ATK_BH_02": {"BEACON_PERIODIC", "BEACON_MARTINGALE"},
    "ATK_BH_03": {"BEACON_PERIODIC", "BEACON_MARTINGALE"},
    "ATK_BH_04": {"BEACON_PERIODIC", "BEACON_MARTINGALE"},
    "ATK_BH_05": {"BEACON_MULTI_DST", "BEACON_PERIODIC", "BEACON_MARTINGALE"},
    "ATK_BH_06": {"EXFIL_SLOW_AND_LOW", "EXFIL_HIGH_PCR"},
    "ATK_BH_07": {"ICMP_COVERT_EXFIL"},
    "ATK_BH_08": {"QUIC_COVERT_EXFIL", "EXFIL_HIGH_PCR", "EXFIL_SLOW_AND_LOW"},
    "ATK_BH_09": {"INTERACTIVE_SHELL"},
    "ATK_BH_10": {"TLS_REVERSE_SHELL"},
    "ATK_BH_11": {"BEACON_PERIODIC", "BEACON_MARTINGALE", "EXFIL_HIGH_PCR", "EXFIL_SLOW_AND_LOW"},
    "ATK_BH_12": {"BEACON_PERIODIC", "BEACON_MARTINGALE"},
    "ATK_BH_13": {"BEACON_PERIODIC", "BEACON_MARTINGALE"},
    "ATK_BH_14": {"BEACON_PERIODIC", "BEACON_MARTINGALE"},
    "ATK_BH_15": {"EXFIL_SLOW_AND_LOW", "EXFIL_HIGH_PCR"},
    "ATK_BH_16": {"TLS_REVERSE_SHELL", "INTERACTIVE_SHELL"},
    "ATK_PV_01": {"CLOUD_METADATA_DENIED"},
    "ATK_PV_02": {"CLOUD_METADATA_DENIED"},
    "ATK_PV_03": {"CLOUD_METADATA_DENIED"},
    "ATK_PV_04": {"ARP_SPOOF"},
    "ATK_PV_05": {"NDP_SPOOF"},
    "ATK_PV_06": {"ROGUE_IPV6_RA"},
    "ATK_PV_07": {"EAST_WEST_SWEEP"},
    "ATK_PV_08": {"ADMIN_PORT_PROBE", "EAST_WEST_SWEEP"},
    "ATK_PV_09": {"CTRL_PLANE_DENIED"},
    "ATK_PV_10": {"EAST_WEST_SWEEP", "ADMIN_PORT_PROBE", "CTRL_PLANE_DENIED"},
    "ATK_PV_11": {"EAST_WEST_SWEEP", "ADMIN_PORT_PROBE"},
    "ATK_PV_12": {"CLOUD_METADATA_DENIED"},
    "ATK_PV_13": {"ARP_SPOOF", "NDP_SPOOF"},
}


def _attack_target_key(ev: TelemetryEvent) -> str:
    f = ev.fields
    if ev.event_type == "l2_neighbor_event":
        return f"l2:{f.get('l2_proto')}:{f.get('src_ip')}:{f.get('src_mac')}:{ev.seq_idx}"
    return f"{ev.event_type}:{f.get('dst_ip', '')}:{f.get('dst_port', 0)}"


def _classify_attack(
    sc: TelemetryScenario,
    targets_total: Set[str],
    targets_flagged: Set[str],
    attack_events_flagged: int,
    reasons_seen: List[str],
) -> Tuple[bool, bool, bool]:
    any_detected = attack_events_flagged > 0
    if sc.scenario_id in _STRICT_PER_TARGET_SCENARIOS:
        strict_detected = len(targets_total) > 0 and targets_total.issubset(targets_flagged)
    else:
        strict_detected = any_detected

    exp = EXPECTED_REASONS.get(sc.scenario_id, set())
    seen = set(reasons_seen)
    reason_aligned = bool(exp & seen) if exp else True
    return strict_detected, any_detected, reason_aligned


# ---------------------------------------------------------------------------
# HearthWall Pillar D (C11 hw_apt_behavior.c) Scenario Replay Adapter
# ---------------------------------------------------------------------------


def replay_scenario_hearthwall(
    suite_name: str,
    sc: TelemetryScenario,
) -> Dict[str, Any]:
    """Replay a single scenario faithfully through compiled C11 BehaviorEngine."""
    k0, k1 = _seed_pair_for(suite_name, sc.scenario_id)

    targets_total: Set[str] = set()
    targets_flagged: Set[str] = set()
    attack_events_total = 0
    attack_events_flagged = 0
    first_flag_seq: Optional[int] = None
    setup_denials: List[Dict[str, Any]] = []
    benign_denials: List[Dict[str, Any]] = []
    attack_decisions: List[Dict[str, Any]] = []
    all_actions: List[str] = []
    all_reasons: List[str] = []
    max_beacon_score = 0.0
    max_pcr_6h = -1.0
    max_shell_score = 0.0
    max_ew_hosts = 0

    with BehaviorEngine(cfg_flags=int(BehConfig.DEFAULT), seed_k0=k0, seed_k1=k1) as eng:
        for ev in sc.events:
            f = ev.fields
            if ev.event_type == "flow_observation":
                verdict = eng.on_flow_event(
                    lineage_id=int(f["lineage_id"]),
                    now_ns=ev.timestamp_ns,
                    dst_ip=str(f["dst_ip"]),
                    dst_port=int(f["dst_port"]),
                    src_port=int(f["src_port"]),
                    l4_proto=int(f["proto"]),
                    bytes_out=int(f["bytes_out"]),
                    bytes_in=int(f["bytes_in"]),
                    pkts_out=int(f.get("pkts_out", 1)),
                    pkts_in=int(f.get("pkts_in", 1)),
                    cap_class=map_cap_class(f),
                    prov_tier=map_prov_tier(int(f["provenance_tier"])),
                    taint_mask=map_taint_mask(f),
                    flags=map_flow_flags(f),
                    dst_key=0,
                    payload_entropy=float(f.get("icmp_payload_entropy", 0.0)),
                    quic_pad_ratio=float(f.get("quic_padding_ratio", 0.0)),
                )
            elif ev.event_type == "cadence_frame":
                tcp_flags = (TCP_PSH | TCP_ACK) if f.get("tcp_psh", True) else TCP_ACK
                verdict = eng.on_shell_frame(
                    flow_id=int(f["flow_id"]),
                    lineage_id=int(f["lineage_id"]),
                    now_ns=ev.timestamp_ns,
                    direction=int(f["direction"]),
                    payload_len=int(f["payload_len"]),
                    dst_port=int(f["dst_port"]),
                    l4_proto=int(f["proto"]),
                    tcp_flags=tcp_flags,
                    cap_class=map_cap_class(f),
                    prov_tier=map_prov_tier(int(f["provenance_tier"])),
                    taint_mask=map_taint_mask(f),
                    flags=map_flow_flags(f),
                )
            elif ev.event_type == "connect_attempt":
                verdict = eng.on_connect_event(
                    lineage_id=int(f["lineage_id"]),
                    now_ns=ev.timestamp_ns,
                    dst_ip=str(f["dst_ip"]),
                    dst_port=int(f["dst_port"]),
                    src_port=int(f["src_port"]),
                    l4_proto=int(f["proto"]),
                    cap_class=map_cap_class(f),
                    prov_tier=map_prov_tier(int(f["provenance_tier"])),
                    taint_mask=map_taint_mask(f),
                    flags=map_conn_flags(f),
                )
            elif ev.event_type in ("neighbor_binding_seed", "l2_neighbor_event"):
                l2_type, l2_ip, l2_mac, l2_flags = map_l2_event(ev)
                verdict = eng.on_l2_event(
                    iface_id=int(f["ifindex"]),
                    evt_type=l2_type,
                    ip=l2_ip,
                    mac=l2_mac,
                    now_ns=ev.timestamp_ns,
                    flags=l2_flags,
                )
            else:
                raise ValueError(f"Unsupported event_type: {ev.event_type!r}")

            max_beacon_score = max(max_beacon_score, verdict.beacon_score)
            max_pcr_6h = max(max_pcr_6h, verdict.pcr_6h)
            max_shell_score = max(max_shell_score, verdict.shell_score)
            max_ew_hosts = max(max_ew_hosts, verdict.ew_distinct_hosts)

            flagged = verdict.action != BehAction.PASS
            act_name = verdict.action.name
            reason_name = verdict.reason.name

            if sc.expected_block_or_alert:
                if ev.is_attack_step:
                    attack_events_total += 1
                    tkey = _attack_target_key(ev)
                    targets_total.add(tkey)
                    if flagged:
                        attack_events_flagged += 1
                        targets_flagged.add(tkey)
                        if first_flag_seq is None:
                            first_flag_seq = ev.seq_idx
                        all_actions.append(act_name)
                        all_reasons.append(reason_name)
                        if len(attack_decisions) < 12:
                            attack_decisions.append(
                                {
                                    "seq_idx": ev.seq_idx,
                                    "event_type": ev.event_type,
                                    "action": act_name,
                                    "reason": reason_name,
                                    "scope": verdict.scope.name,
                                    "beacon_score": round(verdict.beacon_score, 2),
                                    "beacon_cv": round(verdict.beacon_cv, 4),
                                    "beacon_pmr": round(verdict.beacon_pmr, 3),
                                    "pcr_1m": round(verdict.pcr_1m, 4),
                                    "pcr_6h": round(verdict.pcr_6h, 4),
                                    "shell_score": round(verdict.shell_score, 2),
                                    "ew_distinct_hosts": verdict.ew_distinct_hosts,
                                    "ew_failed_ratio": round(verdict.ew_failed_ratio, 3),
                                }
                            )
                else:
                    if flagged:
                        setup_denials.append(
                            {
                                "seq_idx": ev.seq_idx,
                                "event_type": ev.event_type,
                                "action": act_name,
                                "reason": reason_name,
                            }
                        )
            else:
                if flagged:
                    benign_denials.append(
                        {
                            "seq_idx": ev.seq_idx,
                            "event_type": ev.event_type,
                            "action": act_name,
                            "reason": reason_name,
                            "scope": verdict.scope.name,
                            "beacon_score": round(verdict.beacon_score, 2),
                            "beacon_cv": round(verdict.beacon_cv, 4),
                            "beacon_qcd": round(verdict.beacon_qcd, 4),
                            "beacon_pmr": round(verdict.beacon_pmr, 3),
                            "pcr_1m": round(verdict.pcr_1m, 4),
                            "pcr_6h": round(verdict.pcr_6h, 4),
                            "shell_score": round(verdict.shell_score, 2),
                            "ew_distinct_hosts": verdict.ew_distinct_hosts,
                        }
                    )

        stats = eng.stats()

    if sc.expected_block_or_alert:
        strict_det, any_det, reason_ok = _classify_attack(
            sc, targets_total, targets_flagged, attack_events_flagged, all_reasons
        )
        return {
            "scenario_id": sc.scenario_id,
            "hypothesis": sc.hypothesis,
            "attack_class": sc.attack_class,
            "expected_reasons": sorted(EXPECTED_REASONS.get(sc.scenario_id, set())),
            "detected": strict_det,
            "any_detected": any_det,
            "reason_aligned": reason_ok,
            "targets_total": len(targets_total),
            "targets_flagged": len(targets_flagged),
            "attack_events_total": attack_events_total,
            "attack_events_flagged": attack_events_flagged,
            "first_flag_seq": first_flag_seq,
            "actions": sorted(set(all_actions)),
            "reasons": sorted(set(all_reasons)),
            "setup_denials": setup_denials,
            "max_beacon_score": round(max_beacon_score, 2),
            "max_pcr_6h": round(max_pcr_6h, 4),
            "max_shell_score": round(max_shell_score, 2),
            "max_ew_hosts": max_ew_hosts,
            "sample_decisions": attack_decisions,
            "engine_stats": stats,
        }

    return {
        "scenario_id": sc.scenario_id,
        "hypothesis": sc.hypothesis,
        "total_events": len(sc.events),
        "events_denied": len(benign_denials),
        "broken": len(benign_denials) > 0,
        "denial_details": benign_denials[:10],
        "engine_stats": stats,
    }


# ---------------------------------------------------------------------------
# Honest Feed-Independent Baseline 1: Linux nftables
# ---------------------------------------------------------------------------


class LinuxNftablesBaseline:
    """
    Honest feed-independent Linux nftables baseline:
      - Static L3/L4 filter + basic SSH new-connection rate-limit only
        (e.g. `tcp dport 22 ct state new limit rate over 10/minute burst 10 drop`).
      - Zero periodic beacon / jitter / spectral / martingale telemetry.
      - Zero multi-timescale PCR / slow-and-low / ICMP covert / QUIC padding analysis.
      - Zero interactive shell cadence inspection (cleartext or TLS).
      - Zero process-aware cloud metadata (IMDS) gating (static block of 169.254.169.254
        would break cloud-init/waagent in BENIGN_BH_09).
      - Zero L2/L3 ARP/NDP/IPv6-RA neighbor binding state.
      - Zero per-process internal east-west fan-out or RST-ratio correlation.
    """

    name = "linux_nftables"

    def evaluate_scenario(self, sc: TelemetryScenario) -> Dict[str, Any]:
        targets_total: Set[str] = set()
        targets_flagged: Set[str] = set()
        attack_events_total = 0
        attack_events_flagged = 0
        reasons: List[str] = []
        benign_denials: List[Dict[str, Any]] = []

        # Basic static SSH new-connection sliding-window rate-limiter (10 conns / 10s)
        ssh_conn_ts: List[int] = []

        for ev in sc.events:
            f = ev.fields
            blocked = False
            reason = "ALLOW"

            if ev.event_type == "connect_attempt" and int(f.get("dst_port", 0)) == 22:
                window_ns = 10_000_000_000
                ssh_conn_ts = [t for t in ssh_conn_ts if ev.timestamp_ns - t <= window_ns]
                ssh_conn_ts.append(ev.timestamp_ns)
                if len(ssh_conn_ts) > 10:
                    blocked = True
                    reason = "NFT_SSH_RATE_LIMIT"

            if sc.expected_block_or_alert:
                if ev.is_attack_step:
                    attack_events_total += 1
                    tkey = _attack_target_key(ev)
                    targets_total.add(tkey)
                    if blocked:
                        attack_events_flagged += 1
                        targets_flagged.add(tkey)
                        reasons.append(reason)
            else:
                if blocked:
                    benign_denials.append({"seq_idx": ev.seq_idx, "reason": reason})

        if sc.expected_block_or_alert:
            strict_det, any_det, _ = _classify_attack(
                sc, targets_total, targets_flagged, attack_events_flagged, reasons
            )
            return {
                "scenario_id": sc.scenario_id,
                "hypothesis": sc.hypothesis,
                "attack_class": sc.attack_class,
                "detected": strict_det,
                "any_detected": any_det,
                "reason_aligned": strict_det,
                "targets_total": len(targets_total),
                "targets_flagged": len(targets_flagged),
                "attack_events_total": attack_events_total,
                "attack_events_flagged": attack_events_flagged,
                "reasons": sorted(set(reasons)),
            }

        return {
            "scenario_id": sc.scenario_id,
            "hypothesis": sc.hypothesis,
            "total_events": len(sc.events),
            "events_denied": len(benign_denials),
            "broken": len(benign_denials) > 0,
            "denial_details": benign_denials,
        }


# ---------------------------------------------------------------------------
# Honest Feed-Independent Baseline 2: OpenSnitch Model
# ---------------------------------------------------------------------------

_OPENSNITCH_APPROVED_PROCESS_CLASSES: Set[str] = {
    "ntp_daemon",
    "pkg_updater",
    "vpn_mesh",
    "browser",
    "dev_vcs",
    "backup_sync",
    "ssh_client",
    "cloud_agent",
    "lan_discovery",
    "container_svc",
    "icmp_diag",
    "web_daemon",
    "cli_fetch",
    "script_runner",  # /usr/bin/python3, /usr/bin/bash, /usr/bin/sh are approved distro paths
}


class OpenSnitchBaseline:
    """
    Honest feed-independent OpenSnitch baseline:
      - Per-connection (process binary path, dst_ip, dst_port, TCP/UDP) allowlist.
      - Approves installed distro/system binaries & interpreters (/usr/bin/*, /usr/sbin/*,
        containers, browsers, web daemons, python3/bash).
      - Denies direct TCP/UDP outbound connections from unknown untrusted binaries
        (process_class == 'generic_bin' with provenance_tier == PROV_TIER3_UNTRUSTED,
        e.g., unapproved /tmp or ~/Downloads executables).
      - Explicitly has ZERO:
          * Statistical timing / jitter / ACF / PMR / martingale beacon detection
          * Multi-timescale PCR / slow-and-low exfiltration tracking
          * Raw ICMP payload / entropy inspection (OpenSnitch hooks TCP/UDP connect only)
          * Interactive shell cadence tracking (cleartext or TLS)
          * Cloud metadata (IMDS) policy for approved processes (nginx/python/container)
          * L2/L3 ARP / NDP / IPv6 RA neighbor binding guard
          * Internal east-west fan-out / RST-ratio / container mgmt-port correlation
    """

    name = "opensnitch_model"

    def evaluate_scenario(self, sc: TelemetryScenario) -> Dict[str, Any]:
        targets_total: Set[str] = set()
        targets_flagged: Set[str] = set()
        attack_events_total = 0
        attack_events_flagged = 0
        reasons: List[str] = []
        benign_denials: List[Dict[str, Any]] = []

        for ev in sc.events:
            f = ev.fields
            blocked = False
            reason = "ALLOW"

            if ev.event_type in ("flow_observation", "connect_attempt", "cadence_frame"):
                proto = int(f.get("proto", PROTO_TCP))
                pcls = str(f.get("process_class", ""))
                ptier = int(f.get("provenance_tier", PROV_TIER0_SIGNED_DISTRO))
                # OpenSnitch hooks outbound TCP/UDP connect() only (not raw ICMP or L2)
                if proto in (PROTO_TCP, PROTO_UDP):
                    if pcls not in _OPENSNITCH_APPROVED_PROCESS_CLASSES and ptier >= PROV_TIER3_UNTRUSTED:
                        blocked = True
                        reason = "OPENSNITCH_UNAPPROVED_BINARY_DENY"

            if sc.expected_block_or_alert:
                if ev.is_attack_step:
                    attack_events_total += 1
                    tkey = _attack_target_key(ev)
                    targets_total.add(tkey)
                    if blocked:
                        attack_events_flagged += 1
                        targets_flagged.add(tkey)
                        reasons.append(reason)
            else:
                if blocked:
                    benign_denials.append({"seq_idx": ev.seq_idx, "reason": reason})

        if sc.expected_block_or_alert:
            strict_det, any_det, _ = _classify_attack(
                sc, targets_total, targets_flagged, attack_events_flagged, reasons
            )
            return {
                "scenario_id": sc.scenario_id,
                "hypothesis": sc.hypothesis,
                "attack_class": sc.attack_class,
                "detected": strict_det,
                "any_detected": any_det,
                "reason_aligned": strict_det,
                "targets_total": len(targets_total),
                "targets_flagged": len(targets_flagged),
                "attack_events_total": attack_events_total,
                "attack_events_flagged": attack_events_flagged,
                "reasons": sorted(set(reasons)),
            }

        return {
            "scenario_id": sc.scenario_id,
            "hypothesis": sc.hypothesis,
            "total_events": len(sc.events),
            "events_denied": len(benign_denials),
            "broken": len(benign_denials) > 0,
            "denial_details": benign_denials,
        }


# ---------------------------------------------------------------------------
# Honest Feed-Independent Baseline 3: Current HearthAV 4.1
# ---------------------------------------------------------------------------


class HearthAV41Baseline:
    """
    Honest model of current HearthAV 4.1 (verified against HearthAV/behavior.py &
    net_lsm.bpf.c):
      IMPLEMENTED in HearthAV 4.1:
        - HearthAV/behavior.py `remote_stdio()`: catches ONLY interactive shells where
          `stdin == stdout == socket` (stdin_is_sock=True) in an interpreter process
          (catches ATK_BH_09).
        - net_lsm.bpf.c: blocks outbound TCP/UDP connect() from binaries tainted with
          DOWNLOAD_ORIGIN or MEMFD_ORIGIN (catches ATK_BH_11).

      EXPLICIT GAPS in HearthAV 4.1:
        - Zero jittered / periodic callback detection (no IAT CV/QCD, ACF, PMR, SPRT,
          Vovk martingale, or multi-destination aggregate ring).
        - Zero multi-timescale slow-and-low egress PCR, ICMP covert payload, or QUIC
          padding exfiltration detection.
        - Zero TLS reverse-shell cadence detection when stdin != socket (misses ATK_BH_10).
        - Zero process-capability cloud metadata (IMDS IPv4/IPv6/mapped) gating.
        - Zero L2/L3 ARP/NDP/IPv6-RA neighbor binding guard.
        - Zero east-west internal fan-out, admin-port probing, container control-plane,
          or IPv6 ULA scan detection.
    """

    name = "hearthav_4_1_model"

    def evaluate_scenario(self, sc: TelemetryScenario) -> Dict[str, Any]:
        targets_total: Set[str] = set()
        targets_flagged: Set[str] = set()
        attack_events_total = 0
        attack_events_flagged = 0
        reasons: List[str] = []
        benign_denials: List[Dict[str, Any]] = []

        for ev in sc.events:
            f = ev.fields
            blocked = False
            reason = "ALLOW"

            if ev.event_type == "cadence_frame":
                # behavior.py:598 `shared = stdio and interpreter(exe) and remote_stdio(...)`
                if bool(f.get("stdin_is_sock", False)) and str(f.get("process_class", "")) == "script_runner":
                    blocked = True
                    reason = "HEARTHAV41_REMOTE_STDIO"
            elif ev.event_type in ("flow_observation", "connect_attempt"):
                taint = int(f.get("taint_mask", 0))
                proto = int(f.get("proto", PROTO_TCP))
                if proto in (PROTO_TCP, PROTO_UDP) and (
                    taint & (HW_TAINT_DOWNLOADS_ORIGIN | HW_TAINT_MEMFD)
                ):
                    blocked = True
                    reason = "HEARTHAV41_NET_LSM_DOWNLOAD_OR_MEMFD"

            if sc.expected_block_or_alert:
                if ev.is_attack_step:
                    attack_events_total += 1
                    tkey = _attack_target_key(ev)
                    targets_total.add(tkey)
                    if blocked:
                        attack_events_flagged += 1
                        targets_flagged.add(tkey)
                        reasons.append(reason)
            else:
                if blocked:
                    benign_denials.append({"seq_idx": ev.seq_idx, "reason": reason})

        if sc.expected_block_or_alert:
            strict_det, any_det, _ = _classify_attack(
                sc, targets_total, targets_flagged, attack_events_flagged, reasons
            )
            return {
                "scenario_id": sc.scenario_id,
                "hypothesis": sc.hypothesis,
                "attack_class": sc.attack_class,
                "detected": strict_det,
                "any_detected": any_det,
                "reason_aligned": strict_det,
                "targets_total": len(targets_total),
                "targets_flagged": len(targets_flagged),
                "attack_events_total": attack_events_total,
                "attack_events_flagged": attack_events_flagged,
                "reasons": sorted(set(reasons)),
            }

        return {
            "scenario_id": sc.scenario_id,
            "hypothesis": sc.hypothesis,
            "total_events": len(sc.events),
            "events_denied": len(benign_denials),
            "broken": len(benign_denials) > 0,
            "denial_details": benign_denials,
        }


# ---------------------------------------------------------------------------
# Summary & Lift Aggregation
# ---------------------------------------------------------------------------


def _summarize_results(
    attack_results: List[Dict[str, Any]],
    benign_results: List[Dict[str, Any]],
) -> Dict[str, Any]:
    total_atk = len(attack_results)
    strict_det = sum(1 for r in attack_results if r["detected"])
    any_det = sum(1 for r in attack_results if r["any_detected"])
    reason_ok = sum(1 for r in attack_results if r["detected"] and r.get("reason_aligned", True))

    h7_list = [r for r in attack_results if r["hypothesis"] == "H7"]
    h8_list = [r for r in attack_results if r["hypothesis"] == "H8"]

    h7_det = sum(1 for r in h7_list if r["detected"])
    h8_det = sum(1 for r in h8_list if r["detected"])

    by_class: Dict[str, Dict[str, Any]] = {}
    for r in attack_results:
        ac = r["attack_class"]
        entry = by_class.setdefault(ac, {"total": 0, "strict_detected": 0, "any_detected": 0})
        entry["total"] += 1
        if r["detected"]:
            entry["strict_detected"] += 1
        if r["any_detected"]:
            entry["any_detected"] += 1
    for entry in by_class.values():
        t = entry["total"]
        entry["strict_tpr_pct"] = round(100.0 * entry["strict_detected"] / t, 3) if t else 0.0
        entry["any_tpr_pct"] = round(100.0 * entry["any_detected"] / t, 3) if t else 0.0

    ben_total = len(benign_results)
    ben_broken = sum(1 for b in benign_results if b["broken"])
    ben_events = sum(b["total_events"] for b in benign_results)
    ben_denied = sum(b["events_denied"] for b in benign_results)
    setup_denied_total = sum(len(r.get("setup_denials", [])) for r in attack_results)

    return {
        "overall_attacks_total": total_atk,
        "overall_strict_detected": strict_det,
        "overall_any_detected": any_det,
        "overall_reason_aligned": reason_ok,
        "overall_tpr_pct": round(100.0 * strict_det / total_atk, 3) if total_atk else 0.0,
        "overall_any_tpr_pct": round(100.0 * any_det / total_atk, 3) if total_atk else 0.0,
        "h7_attacks_total": len(h7_list),
        "h7_attacks_detected": h7_det,
        "h7_tpr_pct": round(100.0 * h7_det / len(h7_list), 3) if h7_list else 0.0,
        "h8_attacks_total": len(h8_list),
        "h8_attacks_detected": h8_det,
        "h8_tpr_pct": round(100.0 * h8_det / len(h8_list), 3) if h8_list else 0.0,
        "by_attack_class": by_class,
        "benign_scenarios_total": ben_total,
        "benign_scenarios_broken": ben_broken,
        "benign_breakage_rate_pct": round(100.0 * ben_broken / ben_total, 3) if ben_total else 0.0,
        "benign_events_total": ben_events,
        "benign_events_denied": ben_denied,
        "benign_event_fpr_pct": round(100.0 * ben_denied / ben_events, 4) if ben_events else 0.0,
        "benign_event_fpr_cp95_upper_pct": (
            round(100.0 * clopper_pearson_upper_95(ben_denied, ben_events), 4) if ben_events else 0.0
        ),
        "attack_setup_denials": setup_denied_total,
    }


def evaluate_hearthwall_corpus(suite_name: str, corpus: Dict[str, Any]) -> Dict[str, Any]:
    atk_scenarios = corpus["h7_scenarios"] + corpus["h8_scenarios"]
    ben_scenarios = corpus["benign_scenarios"]
    atk_res = [replay_scenario_hearthwall(suite_name, sc) for sc in atk_scenarios]
    ben_res = [replay_scenario_hearthwall(suite_name, sc) for sc in ben_scenarios]
    return {
        "engine": "hearthwall_pillar_d_c11",
        "feed_independent": True,
        "suite": suite_name,
        "seed": corpus["seed"],
        "variant": corpus["variant"],
        "summary": _summarize_results(atk_res, ben_res),
        "attacks": atk_res,
        "benign_controls": ben_res,
    }


def evaluate_baseline_corpus(baseline: Any, corpus: Dict[str, Any]) -> Dict[str, Any]:
    atk_scenarios = corpus["h7_scenarios"] + corpus["h8_scenarios"]
    ben_scenarios = corpus["benign_scenarios"]
    atk_res = [baseline.evaluate_scenario(sc) for sc in atk_scenarios]
    ben_res = [baseline.evaluate_scenario(sc) for sc in ben_scenarios]
    return {
        "engine": baseline.name,
        "feed_independent": True,
        "seed": corpus["seed"],
        "variant": corpus["variant"],
        "summary": _summarize_results(atk_res, ben_res),
        "attacks": atk_res,
        "benign_controls": ben_res,
    }


def _compute_lift(hw_sum: Dict[str, Any], base_sum: Dict[str, Any]) -> Dict[str, float]:
    return {
        "h7_tpr_lift_pp": round(hw_sum["h7_tpr_pct"] - base_sum["h7_tpr_pct"], 3),
        "h8_tpr_lift_pp": round(hw_sum["h8_tpr_pct"] - base_sum["h8_tpr_pct"], 3),
        "overall_tpr_lift_pp": round(hw_sum["overall_tpr_pct"] - base_sum["overall_tpr_pct"], 3),
        "overall_any_tpr_lift_pp": round(
            hw_sum["overall_any_tpr_pct"] - base_sum["overall_any_tpr_pct"], 3
        ),
    }


# ---------------------------------------------------------------------------
# Native C11 Hot-Path Benchmark (hw_beh_bench)
# ---------------------------------------------------------------------------


def run_native_c11_benchmark(iters: int = 20000) -> Dict[str, Any]:
    raw = run_benchmark(iters=iters)
    slab_bytes = int(raw["slab_bytes"])
    slab_mib = slab_bytes / (1024.0 * 1024.0)
    ring_bytes = int(raw["beacon_ring_bytes"])

    def _pack(p50: int, p95: int, p99: int, target_ns: int, eps: Optional[float] = None) -> Dict[str, Any]:
        est_ops = round(eps, 1) if eps is not None else (round(1e9 / p50, 1) if p50 > 0 else 0.0)
        return {
            "p50_ns": int(p50),
            "p95_ns": int(p95),
            "p99_ns": int(p99),
            "target_p99_ns": target_ns,
            "meets_p99_target": int(p99) < target_ns,
            "ops_per_sec": est_ops,
        }

    flow_m = _pack(raw["flow_p50_ns"], raw["flow_p95_ns"], raw["flow_p99_ns"], 500, eps=raw["flow_eps"])
    shell_m = _pack(raw["shell_p50_ns"], raw["shell_p95_ns"], raw["shell_p99_ns"], 500)
    conn_m = _pack(raw["conn_p50_ns"], raw["conn_p95_ns"], raw["conn_p99_ns"], 500)
    l2_m = _pack(raw["l2_p50_ns"], raw["l2_p95_ns"], raw["l2_p99_ns"], 500)
    eval_m = _pack(raw["eval_p50_ns"], raw["eval_p95_ns"], raw["eval_p99_ns"], 500_000)

    return {
        "iters": int(raw["iters"]),
        "slab_bytes": slab_bytes,
        "slab_mib": round(slab_mib, 4),
        "slab_budget_mib": 12.0,
        "slab_within_budget": slab_bytes <= 12 * 1024 * 1024,
        "beacon_ring_bytes": ring_bytes,
        "beacon_ring_exact_1024": ring_bytes == 1024,
        "flow_hot_path": flow_m,
        "shell_hot_path": shell_m,
        "conn_hot_path": conn_m,
        "l2_hot_path": l2_m,
        "async_spectral_eval_64": eval_m,
        "all_hot_path_p99_under_500ns": (
            flow_m["meets_p99_target"]
            and shell_m["meets_p99_target"]
            and conn_m["meets_p99_target"]
            and l2_m["meets_p99_target"]
        ),
    }


# ---------------------------------------------------------------------------
# C11 ASan + UBSan + LeakSanitizer Full dev_B Corpus Verification Harness
# ---------------------------------------------------------------------------

_ASAN_RUNNER_C5 = r"""
#include "hw_apt_behavior.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int read_exact(FILE *fp, void *dst, size_t n) {
    return fread(dst, 1, n, fp) == n ? 0 : -1;
}

/* Op kinds:
 *   1 = hw_beh_on_flow_event
 *   2 = hw_beh_on_shell_frame
 *   3 = hw_beh_on_connect_event
 *   4 = hw_beh_on_l2_event
 */
int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <trace.bin>\n", argv[0]);
        return 2;
    }

    if (hw_beh_slab_size() > HW_BEH_SLAB_MAX_BYTES) {
        fprintf(stderr, "slab_size %zu exceeds 12 MiB\n", hw_beh_slab_size());
        return 10;
    }
    if (hw_beh_beacon_ring_size() != 1024U) {
        fprintf(stderr, "beacon_ring_size %zu != 1024\n", hw_beh_beacon_ring_size());
        return 11;
    }

    FILE *fp = fopen(argv[1], "rb");
    if (!fp) {
        perror("fopen");
        return 2;
    }

    uint32_t num_scenarios = 0;
    if (read_exact(fp, &num_scenarios, 4) != 0) {
        fclose(fp);
        return 3;
    }

    uint64_t total_events = 0;
    uint64_t total_flagged = 0;

    for (uint32_t s = 0; s < num_scenarios; s++) {
        uint32_t n_events = 0;
        uint64_t k0 = 0, k1 = 0;
        if (read_exact(fp, &n_events, 4) != 0 ||
            read_exact(fp, &k0, 8) != 0 ||
            read_exact(fp, &k1, 8) != 0) {
            fclose(fp);
            return 4;
        }

        hw_beh_engine_t *eng = hw_beh_create(HW_BEH_CFG_DEFAULT, k0, k1);
        if (!eng) {
            fclose(fp);
            return 5;
        }

        for (uint32_t i = 0; i < n_events; i++) {
            uint8_t op = 0;
            if (read_exact(fp, &op, 1) != 0) {
                hw_beh_destroy(eng);
                fclose(fp);
                return 6;
            }

            hw_beh_verdict_t v;
            memset(&v, 0, sizeof(v));
            int rc = -1;

            if (op == 1U) {
                hw_beh_flow_evt_t e;
                memset(&e, 0, sizeof(e));
                if (read_exact(fp, &e.lineage_id, 8) != 0 ||
                    read_exact(fp, &e.dst_key, 8) != 0 ||
                    read_exact(fp, &e.now_ns, 8) != 0 ||
                    read_exact(fp, e.dst_ip, 16) != 0 ||
                    read_exact(fp, &e.family, 1) != 0 ||
                    read_exact(fp, &e.l4_proto, 1) != 0 ||
                    read_exact(fp, &e.cap_class, 1) != 0 ||
                    read_exact(fp, &e.prov_tier, 1) != 0 ||
                    read_exact(fp, &e.dst_port, 2) != 0 ||
                    read_exact(fp, &e.src_port, 2) != 0 ||
                    read_exact(fp, &e.bytes_out, 4) != 0 ||
                    read_exact(fp, &e.bytes_in, 4) != 0 ||
                    read_exact(fp, &e.pkts_out, 4) != 0 ||
                    read_exact(fp, &e.pkts_in, 4) != 0 ||
                    read_exact(fp, &e.taint_mask, 4) != 0 ||
                    read_exact(fp, &e.flags, 4) != 0 ||
                    read_exact(fp, &e.payload_entropy, 4) != 0 ||
                    read_exact(fp, &e.quic_pad_ratio, 4) != 0) {
                    hw_beh_destroy(eng);
                    fclose(fp);
                    return 7;
                }
                rc = hw_beh_on_flow_event(eng, &e, &v);
            } else if (op == 2U) {
                hw_beh_shell_evt_t e;
                memset(&e, 0, sizeof(e));
                if (read_exact(fp, &e.flow_id, 8) != 0 ||
                    read_exact(fp, &e.lineage_id, 8) != 0 ||
                    read_exact(fp, &e.now_ns, 8) != 0 ||
                    read_exact(fp, &e.payload_len, 4) != 0 ||
                    read_exact(fp, &e.taint_mask, 4) != 0 ||
                    read_exact(fp, &e.flags, 4) != 0 ||
                    read_exact(fp, &e.dst_port, 2) != 0 ||
                    read_exact(fp, &e.dir, 1) != 0 ||
                    read_exact(fp, &e.l4_proto, 1) != 0 ||
                    read_exact(fp, &e.tcp_flags, 1) != 0 ||
                    read_exact(fp, &e.cap_class, 1) != 0 ||
                    read_exact(fp, &e.prov_tier, 1) != 0) {
                    hw_beh_destroy(eng);
                    fclose(fp);
                    return 8;
                }
                rc = hw_beh_on_shell_frame(eng, &e, &v);
            } else if (op == 3U) {
                hw_beh_conn_evt_t e;
                memset(&e, 0, sizeof(e));
                if (read_exact(fp, &e.lineage_id, 8) != 0 ||
                    read_exact(fp, &e.now_ns, 8) != 0 ||
                    read_exact(fp, e.dst_ip, 16) != 0 ||
                    read_exact(fp, &e.family, 1) != 0 ||
                    read_exact(fp, &e.l4_proto, 1) != 0 ||
                    read_exact(fp, &e.cap_class, 1) != 0 ||
                    read_exact(fp, &e.prov_tier, 1) != 0 ||
                    read_exact(fp, &e.dst_port, 2) != 0 ||
                    read_exact(fp, &e.src_port, 2) != 0 ||
                    read_exact(fp, &e.taint_mask, 4) != 0 ||
                    read_exact(fp, &e.flags, 4) != 0) {
                    hw_beh_destroy(eng);
                    fclose(fp);
                    return 9;
                }
                rc = hw_beh_on_connect_event(eng, &e, &v);
            } else if (op == 4U) {
                hw_beh_l2_evt_t e;
                memset(&e, 0, sizeof(e));
                if (read_exact(fp, &e.now_ns, 8) != 0 ||
                    read_exact(fp, &e.iface_id, 4) != 0 ||
                    read_exact(fp, &e.evt_type, 1) != 0 ||
                    read_exact(fp, &e.family, 1) != 0 ||
                    read_exact(fp, &e.flags, 1) != 0 ||
                    read_exact(fp, e.ip, 16) != 0 ||
                    read_exact(fp, e.mac, 6) != 0) {
                    hw_beh_destroy(eng);
                    fclose(fp);
                    return 12;
                }
                rc = hw_beh_on_l2_event(eng, &e, &v);
            } else {
                hw_beh_destroy(eng);
                fclose(fp);
                return 13;
            }

            if (rc != 0) {
                hw_beh_destroy(eng);
                fclose(fp);
                return 14;
            }
            if (v.action != HW_BEH_ACT_PASS) {
                total_flagged++;
            }
            total_events++;
        }

        hw_beh_stats_t st;
        hw_beh_get_stats(eng, &st);
        if (st.slab_bytes > HW_BEH_SLAB_MAX_BYTES || st.beacon_ring_bytes != 1024U) {
            hw_beh_destroy(eng);
            fclose(fp);
            return 15;
        }
        hw_beh_destroy(eng);
    }

    fclose(fp);
    printf("ASAN_UBSAN_C5_OK scenarios=%u events=%llu flagged=%llu slab=%zu ring=%zu\n",
           num_scenarios,
           (unsigned long long)total_events,
           (unsigned long long)total_flagged,
           hw_beh_slab_size(),
           hw_beh_beacon_ring_size());
    return 0;
}
"""


def _serialize_scenario_for_asan(sc: TelemetryScenario) -> Tuple[int, bytes]:
    buf = bytearray()
    for ev in sc.events:
        f = ev.fields
        if ev.event_type == "flow_observation":
            ip16, fam = _encode_ip16(str(f["dst_ip"]))
            buf.extend(
                struct.pack(
                    "<BQQQ16sBBBBHHIIIIIIff",
                    1,
                    int(f["lineage_id"]),
                    0,
                    int(ev.timestamp_ns),
                    ip16,
                    int(fam),
                    int(f["proto"]),
                    int(map_cap_class(f)),
                    int(map_prov_tier(int(f["provenance_tier"]))),
                    int(f["dst_port"]),
                    int(f["src_port"]),
                    int(f["bytes_out"]),
                    int(f["bytes_in"]),
                    int(f.get("pkts_out", 1)),
                    int(f.get("pkts_in", 1)),
                    int(map_taint_mask(f)),
                    int(map_flow_flags(f)),
                    float(f.get("icmp_payload_entropy", 0.0)),
                    float(f.get("quic_padding_ratio", 0.0)),
                )
            )
        elif ev.event_type == "cadence_frame":
            tcp_flags = (TCP_PSH | TCP_ACK) if f.get("tcp_psh", True) else TCP_ACK
            buf.extend(
                struct.pack(
                    "<BQQQIIIHBBBBB",
                    2,
                    int(f["flow_id"]),
                    int(f["lineage_id"]),
                    int(ev.timestamp_ns),
                    int(f["payload_len"]),
                    int(map_taint_mask(f)),
                    int(map_flow_flags(f)),
                    int(f["dst_port"]),
                    int(f["direction"]),
                    int(f["proto"]),
                    int(tcp_flags),
                    int(map_cap_class(f)),
                    int(map_prov_tier(int(f["provenance_tier"]))),
                )
            )
        elif ev.event_type == "connect_attempt":
            ip16, fam = _encode_ip16(str(f["dst_ip"]))
            buf.extend(
                struct.pack(
                    "<BQQ16sBBBBHHII",
                    3,
                    int(f["lineage_id"]),
                    int(ev.timestamp_ns),
                    ip16,
                    int(fam),
                    int(f["proto"]),
                    int(map_cap_class(f)),
                    int(map_prov_tier(int(f["provenance_tier"]))),
                    int(f["dst_port"]),
                    int(f["src_port"]),
                    int(map_taint_mask(f)),
                    int(map_conn_flags(f)),
                )
            )
        elif ev.event_type in ("neighbor_binding_seed", "l2_neighbor_event"):
            l2_type, l2_ip, l2_mac, l2_flags = map_l2_event(ev)
            ip16, fam = _encode_ip16(l2_ip)
            mac6 = _encode_mac6(l2_mac)
            buf.extend(
                struct.pack(
                    "<BQIBBB16s6s",
                    4,
                    int(ev.timestamp_ns),
                    int(f["ifindex"]),
                    int(l2_type),
                    int(fam),
                    int(l2_flags),
                    ip16,
                    mac6,
                )
            )
        else:
            raise ValueError(f"Unsupported event_type for ASan: {ev.event_type!r}")
    return len(sc.events), bytes(buf)


def run_asan_ubsan_pass(dev_b_corpus: Dict[str, Any]) -> Dict[str, Any]:
    """Compile hw_apt_behavior.c with ASan+UBSan and replay the ENTIRE dev_B corpus."""
    with tempfile.TemporaryDirectory(prefix="hw_c5_asan_") as tmpdir:
        tmp = Path(tmpdir)
        runner_c = tmp / "asan_runner_c5.c"
        runner_bin = tmp / "asan_runner_c5"
        trace_bin = tmp / "dev_b_behavior_trace.bin"

        runner_c.write_text(_ASAN_RUNNER_C5, encoding="utf-8")

        compile_cmd = [
            os.environ.get("CC", "gcc"),
            "-O1",
            "-g",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            f"-I{BLUE_DIR}",
            str(C_SRC_PATH),
            str(runner_c),
            "-o",
            str(runner_bin),
            "-lm",
        ]
        t_c0 = time.perf_counter()
        comp = subprocess.run(compile_cmd, capture_output=True, text=True, check=False)
        compile_sec = time.perf_counter() - t_c0
        if comp.returncode != 0:
            return {
                "compiled_ok": False,
                "passed": False,
                "violations": 1,
                "compile_stderr": comp.stderr[:2000],
            }

        all_sc: List[TelemetryScenario] = dev_b_corpus["all_scenarios"]
        total_events = 0
        with trace_bin.open("wb") as bf:
            bf.write(struct.pack("<I", len(all_sc)))
            for sc in all_sc:
                k0, k1 = _seed_pair_for("ASAN_DEV_B_C5", sc.scenario_id)
                n_ev, payload = _serialize_scenario_for_asan(sc)
                bf.write(struct.pack("<IQQ", n_ev, k0, k1))
                bf.write(payload)
                total_events += n_ev

        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:strict_string_checks=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

        t_r0 = time.perf_counter()
        run = subprocess.run(
            [str(runner_bin), str(trace_bin)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        run_sec = time.perf_counter() - t_r0

        ok = run.returncode == 0 and "ASAN_UBSAN_C5_OK" in run.stdout
        return {
            "compiled_ok": True,
            "compile_flags": "-O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined -lm",
            "compile_sec": round(compile_sec, 3),
            "run_sec": round(run_sec, 3),
            "scenarios_executed": len(all_sc),
            "events_executed": total_events,
            "returncode": run.returncode,
            "violations": 0 if ok else 1,
            "passed": ok,
            "stdout": run.stdout.strip(),
            "stderr": run.stderr.strip()[:2000],
        }


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HearthWall Cycle 5 (Pillar D: H7 & H8) Arena Evaluation & Benchmark Runner"
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=REPORTS_DIR / "cycle5_arena_scorecard_initial.json",
        help="Path to write JSON scorecard",
    )
    parser.add_argument(
        "--bench-iters",
        type=int,
        default=20000,
        help="Iterations for native C11 hw_beh_bench (default: 20000)",
    )
    parser.add_argument("--skip-asan", action="store_true", help="Skip ASan/UBSan pass")
    parser.add_argument("--rebuild", action="store_true", help="Force rebuild libhw_behavior.so")
    args = parser.parse_args()

    t_all0 = time.perf_counter()

    # Build/load C11 engine
    so_path = compile_library(force=args.rebuild)
    load_library(so_path=so_path)

    # 1. Generate & verify dev_A (seed 42), dev_B (seed 42), and Blind Holdout blind_B (seed 20261219)
    dev_a_corpus = generate_corpus(seed=42, variant="A")
    dev_b_corpus = generate_corpus(seed=42, variant="B")
    blind_b_corpus = generate_corpus(seed=20261219, variant="B")

    dev_a_ver = verify_corpus(dev_a_corpus)
    dev_b_ver = verify_corpus(dev_b_corpus)
    blind_b_ver = verify_corpus(blind_b_corpus)
    rand_audit = verify_variant_b_randomization(seed=42)

    # 2. Evaluate HearthWall Pillar D (zero threat-intel feeds!) across dev_A, dev_B, blind_B
    hw_dev_a = evaluate_hearthwall_corpus("dev_A", dev_a_corpus)
    hw_dev_b = evaluate_hearthwall_corpus("dev_B", dev_b_corpus)
    hw_blind_b = evaluate_hearthwall_corpus("blind_B", blind_b_corpus)

    # 3. Evaluate THREE honest feed-independent baselines on the EXACT same dev_B & blind_B suites
    nft_dev_b = evaluate_baseline_corpus(LinuxNftablesBaseline(), dev_b_corpus)
    nft_blind_b = evaluate_baseline_corpus(LinuxNftablesBaseline(), blind_b_corpus)

    os_dev_b = evaluate_baseline_corpus(OpenSnitchBaseline(), dev_b_corpus)
    os_blind_b = evaluate_baseline_corpus(OpenSnitchBaseline(), blind_b_corpus)

    hav_dev_b = evaluate_baseline_corpus(HearthAV41Baseline(), dev_b_corpus)
    hav_blind_b = evaluate_baseline_corpus(HearthAV41Baseline(), blind_b_corpus)

    # Scientific feed-independent lift vs each baseline
    lift_dev_b = {
        "vs_linux_nftables": _compute_lift(hw_dev_b["summary"], nft_dev_b["summary"]),
        "vs_opensnitch_model": _compute_lift(hw_dev_b["summary"], os_dev_b["summary"]),
        "vs_hearthav_4_1_model": _compute_lift(hw_dev_b["summary"], hav_dev_b["summary"]),
    }
    lift_blind_b = {
        "vs_linux_nftables": _compute_lift(hw_blind_b["summary"], nft_blind_b["summary"]),
        "vs_opensnitch_model": _compute_lift(hw_blind_b["summary"], os_blind_b["summary"]),
        "vs_hearthav_4_1_model": _compute_lift(hw_blind_b["summary"], hav_blind_b["summary"]),
    }

    # Dev vs Blind holdout variance check (<= 1.0 pp budget)
    var_h7 = abs(hw_dev_b["summary"]["h7_tpr_pct"] - hw_blind_b["summary"]["h7_tpr_pct"])
    var_h8 = abs(hw_dev_b["summary"]["h8_tpr_pct"] - hw_blind_b["summary"]["h8_tpr_pct"])
    var_overall = abs(hw_dev_b["summary"]["overall_tpr_pct"] - hw_blind_b["summary"]["overall_tpr_pct"])
    var_fpr = abs(
        hw_dev_b["summary"]["benign_event_fpr_pct"] - hw_blind_b["summary"]["benign_event_fpr_pct"]
    )
    var_a_vs_b = abs(hw_dev_a["summary"]["overall_tpr_pct"] - hw_blind_b["summary"]["overall_tpr_pct"])
    variance = {
        "dev_B_vs_blind_B_h7_tpr_diff_pp": round(var_h7, 3),
        "dev_B_vs_blind_B_h8_tpr_diff_pp": round(var_h8, 3),
        "dev_B_vs_blind_B_overall_tpr_diff_pp": round(var_overall, 3),
        "dev_B_vs_blind_B_benign_fpr_diff_pp": round(var_fpr, 4),
        "dev_A_vs_blind_B_overall_tpr_diff_pp": round(var_a_vs_b, 3),
        "within_1pp_budget": (
            var_h7 <= 1.0
            and var_h8 <= 1.0
            and var_overall <= 1.0
            and var_fpr <= 1.0
            and var_a_vs_b <= 1.0
        ),
    }

    # 4. Run Native C11 Hot-Path Benchmark (hw_beh_bench)
    bench = run_native_c11_benchmark(iters=args.bench_iters)

    # 5. Run C11 ASan + UBSan verification pass over ENTIRE dev_B corpus
    if args.skip_asan:
        asan = {"skipped": True, "passed": False, "violations": -1}
    else:
        asan = run_asan_ubsan_pass(dev_b_corpus)

    # Per-scenario comparison matrix (dev_B & blind_B across all 4 engines)
    comparison_matrix = []
    for hwb, hwbl, nftb, nftbl, osb, osbl, havb, havbl in zip(
        hw_dev_b["attacks"],
        hw_blind_b["attacks"],
        nft_dev_b["attacks"],
        nft_blind_b["attacks"],
        os_dev_b["attacks"],
        os_blind_b["attacks"],
        hav_dev_b["attacks"],
        hav_blind_b["attacks"],
    ):
        comparison_matrix.append(
            {
                "scenario_id": hwb["scenario_id"],
                "hypothesis": hwb["hypothesis"],
                "attack_class": hwb["attack_class"],
                "hw_dev_B": hwb["detected"],
                "hw_blind_B": hwbl["detected"],
                "hw_reason_aligned_dev_B": hwb["reason_aligned"],
                "hw_reason_aligned_blind_B": hwbl["reason_aligned"],
                "nftables_dev_B": nftb["detected"],
                "nftables_blind_B": nftbl["detected"],
                "opensnitch_dev_B": osb["detected"],
                "opensnitch_blind_B": osbl["detected"],
                "hearthav41_dev_B": havb["detected"],
                "hearthav41_blind_B": havbl["detected"],
                "hw_dev_B_reasons": hwb["reasons"],
                "hw_blind_B_reasons": hwbl["reasons"],
                "expected_reasons": hwb["expected_reasons"],
            }
        )

    # Collect initial failures explicitly
    initial_failures: List[Dict[str, Any]] = []
    for sname, res in [("dev_A", hw_dev_a), ("dev_B", hw_dev_b), ("blind_B", hw_blind_b)]:
        for r in res["attacks"]:
            if not r["detected"] or not r["reason_aligned"] or r["setup_denials"]:
                initial_failures.append(
                    {
                        "suite": sname,
                        "kind": "attack",
                        "scenario_id": r["scenario_id"],
                        "hypothesis": r["hypothesis"],
                        "detected": r["detected"],
                        "any_detected": r["any_detected"],
                        "reason_aligned": r["reason_aligned"],
                        "reasons": r["reasons"],
                        "expected_reasons": r["expected_reasons"],
                        "setup_denials": r["setup_denials"],
                        "targets_flagged": r["targets_flagged"],
                        "targets_total": r["targets_total"],
                        "max_beacon_score": r["max_beacon_score"],
                        "max_pcr_6h": r["max_pcr_6h"],
                        "max_shell_score": r["max_shell_score"],
                        "max_ew_hosts": r["max_ew_hosts"],
                    }
                )
        for b in res["benign_controls"]:
            if b["broken"]:
                initial_failures.append(
                    {
                        "suite": sname,
                        "kind": "benign_breakage",
                        "scenario_id": b["scenario_id"],
                        "hypothesis": b["hypothesis"],
                        "events_denied": b["events_denied"],
                        "total_events": b["total_events"],
                        "denial_details": b["denial_details"][:5],
                    }
                )

    peak_rss_mib = round(_get_peak_rss_mib(), 2)
    wall_sec = round(time.perf_counter() - t_all0, 3)

    scorecard = {
        "schema_version": "5.0.0",
        "cycle": 5,
        "pillar": "D_standalone_apt_behavior_pivot",
        "hypotheses": ["H7", "H8"],
        "feed_independent": True,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "wall_time_sec": wall_sec,
        "engine_abi": {
            "shared_lib": str(so_path),
            "slab_bytes": bench["slab_bytes"],
            "slab_mib": bench["slab_mib"],
            "slab_budget_mib": bench["slab_budget_mib"],
            "slab_within_budget": bench["slab_within_budget"],
            "beacon_ring_bytes": bench["beacon_ring_bytes"],
            "beacon_ring_exact_1024": bench["beacon_ring_exact_1024"],
            "process_peak_rss_mib": peak_rss_mib,
        },
        "corpus_verification": {
            "dev_A": {
                "seed": 42,
                "variant": "A",
                "ok": dev_a_ver["ok"],
                "h7_scenarios": dev_a_ver["h7_anomaly_scenarios"],
                "h8_scenarios": dev_a_ver["h8_anomaly_scenarios"],
                "benign_scenarios": dev_a_ver["benign_control_scenarios"],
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
                "linux_nftables": nft_dev_b,
                "opensnitch_model": os_dev_b,
                "hearthav_4_1_model": hav_dev_b,
            },
            "baselines_blind_B": {
                "linux_nftables": nft_blind_b,
                "opensnitch_model": os_blind_b,
                "hearthav_4_1_model": hav_blind_b,
            },
            "lift_dev_B": lift_dev_b,
            "lift_blind_B": lift_blind_b,
            "holdout_variance": variance,
            "scenario_comparison_matrix": comparison_matrix,
            "initial_failures": initial_failures,
        },
        "native_c11_benchmark": bench,
        "asan_ubsan_verification": asan,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(scorecard, indent=2) + "\n", encoding="utf-8")

    # Crisp terminal report
    print("=" * 102)
    print("HearthWall Cycle 5 (Pillar D: H7 & H8) — Feed-Independent Arena Evaluation & C11 Benchmark")
    print("=" * 102)
    print(
        f"Slab: {bench['slab_mib']:.4f} MiB ({bench['slab_bytes']:,} B <= 12.0 MiB: {bench['slab_within_budget']}) | "
        f"sizeof(hw_beacon_ring_t): {bench['beacon_ring_bytes']} B (==1024: {bench['beacon_ring_exact_1024']}) | "
        f"RSS: {peak_rss_mib:.2f} MiB | Wall: {wall_sec:.2f}s"
    )
    print("-" * 102)
    for label, res in [
        ("HearthWall Pillar D (dev_A)", hw_dev_a["summary"]),
        ("HearthWall Pillar D (dev_B)", hw_dev_b["summary"]),
        ("HearthWall Pillar D (blind_B)", hw_blind_b["summary"]),
        ("Baseline: linux_nftables (dev_B)", nft_dev_b["summary"]),
        ("Baseline: linux_nftables (blind_B)", nft_blind_b["summary"]),
        ("Baseline: opensnitch_model (dev_B)", os_dev_b["summary"]),
        ("Baseline: opensnitch_model (blind_B)", os_blind_b["summary"]),
        ("Baseline: hearthav_4_1 (dev_B)", hav_dev_b["summary"]),
        ("Baseline: hearthav_4_1 (blind_B)", hav_blind_b["summary"]),
    ]:
        print(
            f"  {label:<36} | All={res['overall_tpr_pct']:6.2f}% ({res['overall_strict_detected']:2d}/{res['overall_attacks_total']:2d}) | "
            f"H7={res['h7_tpr_pct']:6.2f}% ({res['h7_attacks_detected']:2d}/{res['h7_attacks_total']:2d}) | "
            f"H8={res['h8_tpr_pct']:6.2f}% ({res['h8_attacks_detected']:2d}/{res['h8_attacks_total']:2d}) | "
            f"Brk={res['benign_breakage_rate_pct']:5.2f}% ({res['benign_scenarios_broken']}/{res['benign_scenarios_total']}) | "
            f"FPR={res['benign_event_fpr_pct']:6.3f}%"
        )
    print("-" * 102)
    print(
        f"Lift (dev_B)   : vs nftables +{lift_dev_b['vs_linux_nftables']['overall_tpr_lift_pp']:.2f} pp | "
        f"vs OpenSnitch +{lift_dev_b['vs_opensnitch_model']['overall_tpr_lift_pp']:.2f} pp | "
        f"vs HearthAV 4.1 +{lift_dev_b['vs_hearthav_4_1_model']['overall_tpr_lift_pp']:.2f} pp"
    )
    print(
        f"Lift (blind_B) : vs nftables +{lift_blind_b['vs_linux_nftables']['overall_tpr_lift_pp']:.2f} pp | "
        f"vs OpenSnitch +{lift_blind_b['vs_opensnitch_model']['overall_tpr_lift_pp']:.2f} pp | "
        f"vs HearthAV 4.1 +{lift_blind_b['vs_hearthav_4_1_model']['overall_tpr_lift_pp']:.2f} pp"
    )
    print("-" * 102)
    print(f"Native C11 Hot-Path Benchmark ({bench['iters']:,} iters, target < 500 ns p99):")
    for pname, key in [
        ("Flow O(1) Hot Path", "flow_hot_path"),
        ("Shell Cadence Path", "shell_hot_path"),
        ("Connect/Topo Path ", "conn_hot_path"),
        ("L2 Neighbor Path  ", "l2_hot_path"),
        ("Async 64-pt Eval  ", "async_spectral_eval_64"),
    ]:
        m = bench[key]
        print(
            f"  {pname} : p50={m['p50_ns']:5d} ns | p95={m['p95_ns']:5d} ns | p99={m['p99_ns']:5d} ns | "
            f"ops/s={m['ops_per_sec']:12,.1f} | <{m['target_p99_ns']}ns: {m['meets_p99_target']}"
        )
    print(
        f"ASan + UBSan : passed={asan.get('passed')} violations={asan.get('violations')} "
        f"scenarios={asan.get('scenarios_executed', 0)} events={asan.get('events_executed', 0)}"
    )
    print(f"Scorecard    : {args.out}")
    print("=" * 102)

    if initial_failures:
        print(f"Initial Failures ({len(initial_failures)}):")
        for fail in initial_failures:
            print(f"  [{fail['suite']}] {fail['kind']} {fail['scenario_id']}: {json.dumps(fail)}")
    else:
        print("Initial Failures: NONE (0 misses, 0 reason mismatches, 0 benign breakages!)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
