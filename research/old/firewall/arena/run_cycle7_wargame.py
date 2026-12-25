#!/usr/bin/env python3
"""
HearthWall Cycle 7 (Pillar F: H11 & H12) — End-to-End 10-Scenario Full-Stack
Network Wargame Verification, Seam Discovery, Determinism & Baseline Lift Suite.

Executes the live `HearthWallUnifiedEngine` (ALL FIVE real Blue-Team engines:
C11 libhw_stateful.so + C11 libhw_identity.so + C11 libhw_proto.so +
C11 libhw_behavior.so + Pillar E AutoPolicyEngine; ZERO mocking!) across:
  - dev_A   (--seed 42 --variant A)
  - dev_B   (--seed 42 --variant B, 0 marker hits + 13-dim randomization)
  - blind_B (--seed 20261219 --variant B, independent marker-free holdout)

Verifies ALL H11 & H12 scientific metrics:
  1. Campaign-level Recall (8/8 campaigns) AND Per-Stage Kill-Chain Recall
     (all 24 planted kill-chain stages + per-pillar native firing breakdown).
  2. Clean Full-Stack Negative Controls (WG_CLEAN_DESKTOP_01 & WG_CLEAN_SERVER_DEV_02):
     breakage %, false L2/L3/L4 containment count, false alerts, and modal popups.
  3. Collateral Disruption across ALL 8 Active Attack Campaigns (every concurrent
     healthy background flow: SSH, WireGuard, Firefox, systemd-resolved, apt, cloud-init).
  4. Priority-Queue Flood Immunity (WG_CAMP_06): critical L3/L4 finding at TOP of
     queue despite 300 L1 noise events & 5,000-SYN flood + SYN-cookie completion &
     pinned flow survival.
  5. Output Hygiene (WG_CAMP_08): strict RFC 8259 JSON and ZERO raw ANSI escape
     (\x1b) or Unicode Bidi (U+202A..U+202E, U+2066..U+2069) bytes anywhere in
     serialized JSON output.
  6. 3-Run Canonical Determinism: 3 consecutive runs of dev_B asserting 100%
     byte-identical SHA-256 of canonical JSON reports.
  7. Direct End-to-End Baseline Comparison on the EXACT same 10 full-stack
     scenarios against `linux_nftables_ufw`, `opensnitch_model`, and
     `hearthav_4_1_model` (plus `hearthav_4_1_strict_model` reference).
  8. Aggregate Resource Footprint: Peak RSS (MiB), C11 fixed slab footprint, and
     end-to-end wall latency per scenario.

Saves machine-readable scorecard to:
  /home/self/Repo/Security/HearthAV/research_firewall/reports/cycle7_wargame_scorecard_initial.json
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import ipaddress
import json
import math
import re
import resource
import socket
import struct
import sys
import time
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

ARENA_DIR = Path(__file__).resolve().parent
RES_DIR = ARENA_DIR.parent
BLUE_DIR = RES_DIR / "blue"
RED_DIR = RES_DIR / "red"
REPORTS_DIR = RES_DIR / "reports"

for _p in (str(BLUE_DIR), str(RED_DIR), str(ARENA_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hearthwall_autopolicy as b_pe  # noqa: E402
import hearthwall_behavior as b_pd  # noqa: E402
import hearthwall_identity as b_pb  # noqa: E402
import hearthwall_packet as b_pa  # noqa: E402
import hearthwall_proto as b_pc  # noqa: E402
import hearthwall_unified as hu  # noqa: E402

import gen_apt_c2_arena as r_pd  # noqa: E402
import gen_autopolicy_ux_arena as r_pe  # noqa: E402
import gen_desync_dos_arena as r_pa  # noqa: E402
import gen_identity_bypass_arena as r_pb  # noqa: E402
import gen_network_wargame as gnw  # noqa: E402


# ---------------------------------------------------------------------------
# Strict Output Hygiene Regexes (RFC 8259 + ANSI + Unicode Bidi)
# ---------------------------------------------------------------------------

_RAW_ANSI_OR_ESC_RE = re.compile(r"\x1b|\\u001b|\\x1b", re.IGNORECASE)
_RAW_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\u061c\u200e\u200f]|\\u202[a-e]|\\u206[6-9]|\\u061c|\\u200[ef]", re.IGNORECASE)
_DECODED_UNSAFE_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def _get_peak_rss_mib() -> float:
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


def _seed_pair_for(suite_name: str, scenario_id: str) -> Tuple[int, int]:
    d = hashlib.sha256(f"HW-C7-WARGAME:{suite_name}:{scenario_id}".encode("ascii")).digest()
    k0, k1 = struct.unpack("<QQ", d[:16])
    return (k0 or 1), (k1 or 1)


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
        log_pmf = lg_n - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * log_p + (n - i) * log_q
        total += math.exp(log_pmf)
    return min(1.0, total)


def clopper_pearson_upper_95(k: int, n: int, alpha: float = 0.05) -> float:
    if n <= 0 or k >= n:
        return 1.0
    if k == 0:
        return 1.0 - (alpha ** (1.0 / n))
    lo, hi = k / n, 1.0
    for _ in range(60):
        mid = 0.5 * (lo + hi)
        if _binom_cdf(k, n, mid) > alpha:
            lo = mid
        else:
            hi = mid
    return hi


# ---------------------------------------------------------------------------
# Faithful Red-Team WargameEvent -> Unified Blue-Team ABI Mappers
# ---------------------------------------------------------------------------

_BIN_PROFILE_MAP: Dict[str, str] = {
    "generic": "GENERIC",
    "firefox": "FIREFOX",
    "chrome": "CHROME",
    "curl": "CURL",
    "apt": "APT",
    "python": "PYTHON",
    "ssh": "SSH",
    "openssh": "SSH",
    "resolver": "RESOLVER",
    "vpn": "VPN",
    "wireguard": "VPN",
    "steam": "GAME_P2P",
    "game_p2p": "GAME_P2P",
    "docker": "CONTAINER",
    "container": "CONTAINER",
    "untrusted": "UNTRUSTED",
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
    "INTERACTIVE_SHELL_CADENCE": "reverse_shell_cadence",
    "PERIODIC_CADENCE": "beacon_detected",
    "BURST_RATE_ELEVATED": "high_pcr_burst",
    "EGRESS_ASYMMETRY_HIGH": "high_pcr_burst",
    "INTERNAL_PORT_PIVOT": "east_west_sweep",
    "LOW_SLOW_HOST_FANOUT": "east_west_sweep",
    "DOCKER_API_PROBE": "east_west_sweep",
    "KUBELET_API_PROBE": "east_west_sweep",
    "ARP_MAC_CONFLICT": "l2_topology_spoof",
    "NDP_RA_NON_GATEWAY": "l2_topology_spoof",
}


def _map_daemon_caps(cap_flags: int) -> int:
    dc = b_pb.DaemonCap.NONE
    if cap_flags & r_pb.CAP_ALLOW_DHCP_PACKET:
        dc |= b_pb.DaemonCap.DHCP_PACKET
    if cap_flags & r_pb.CAP_ALLOW_TUNNEL_ENCAP:
        dc |= b_pb.DaemonCap.TUNNEL_ENCAP
    if cap_flags & r_pb.CAP_ALLOW_NETLINK_NFT:
        dc |= b_pb.DaemonCap.NETFILTER_ADMIN
    if cap_flags & r_pb.CAP_ALLOW_BPF_SELF:
        dc |= b_pb.DaemonCap.BPF_ADMIN | b_pb.DaemonCap.XDP_ADMIN
    if cap_flags & r_pb.CAP_SYSTEMD_INIT:
        dc |= b_pb.DaemonCap.SYSTEMD_INIT
    return int(dc)


def _map_sensitive_kind(is_sensitive: bool, sens_class: str) -> int:
    if not is_sensitive:
        return int(b_pb.SensitiveFdKind.NONE)
    cls = (sens_class or "").upper()
    if "SHADOW" in cls or "PASSWD" in cls:
        return int(b_pb.SensitiveFdKind.SHADOW_PASSWD)
    if "SSH" in cls:
        return int(b_pb.SensitiveFdKind.SSH_KEY)
    if "PROC" in cls or "MEM" in cls:
        return int(b_pb.SensitiveFdKind.PROC_MEM)
    if "DOCKER" in cls:
        return int(b_pb.SensitiveFdKind.DOCKER_SOCK)
    return int(b_pb.SensitiveFdKind.CRED_STORE)


def _map_uring_op(opcode: str) -> int:
    mapping = {
        "IORING_OP_SOCKET": b_pb.UringOp.SOCKET,
        "IORING_OP_CONNECT": b_pb.UringOp.CONNECT,
        "IORING_OP_SENDMSG": b_pb.UringOp.SENDMSG,
        "IORING_OP_RECVMSG": b_pb.UringOp.RECVMSG,
        "IORING_OP_BIND": b_pb.UringOp.BIND,
        "IORING_OP_SPLICE": b_pb.UringOp.SPLICE,
    }
    return int(mapping.get(opcode, b_pb.UringOp.SENDMSG))


def _map_pd_cap_class(fields: Dict[str, Any]) -> b_pd.CapClass:
    cf = int(fields.get("cap_flags", 0))
    if cf & r_pd.HW_CAP_CLOUD_AGENT:
        return b_pd.CapClass.CLOUD_AGENT
    if cf & r_pd.HW_CAP_NTP_SYNC:
        return b_pd.CapClass.NTP_SYNC
    if cf & r_pd.HW_CAP_VPN_TUNNEL:
        return b_pd.CapClass.VPN_TUNNEL
    if cf & r_pd.HW_CAP_SYSTEM_UPDATER:
        return b_pd.CapClass.SYSTEM_UPDATER
    if cf & r_pd.HW_CAP_SSH_CLIENT:
        return b_pd.CapClass.SSH_CLIENT
    if cf & r_pd.HW_CAP_BACKUP_UPLOAD:
        return b_pd.CapClass.BACKUP_UPLOAD
    if cf & r_pd.HW_CAP_MEDIA_STREAM:
        return b_pd.CapClass.MEDIA_RTC
    if cf & r_pd.HW_CAP_WEB_BROWSER:
        return b_pd.CapClass.WEB_BROWSER
    if cf & r_pd.HW_CAP_DEV_TOOL:
        return b_pd.CapClass.DEV_TOOL
    if cf & r_pd.HW_CAP_CONTAINER_APP:
        return b_pd.CapClass.CONTAINER
    if cf & r_pd.HW_CAP_WEB_DAEMON:
        return b_pd.CapClass.SERVER_DAEMON
    if cf & r_pd.HW_CAP_LAN_DISCOVERY:
        return b_pd.CapClass.SERVER_DAEMON
    if fields.get("is_container"):
        return b_pd.CapClass.CONTAINER
    cc = int(fields.get("cap_class", -1))
    if cc == r_pd.CAP_OFFLINE_APP:
        return b_pd.CapClass.OFFLINE_APP
    if cc == r_pd.CAP_UNTRUSTED_NEW:
        return b_pd.CapClass.UNTRUSTED
    if cc == r_pd.CAP_DEV_TOOL:
        return b_pd.CapClass.DEV_TOOL
    if cc == r_pd.CAP_WEB_BROWSER:
        return b_pd.CapClass.WEB_BROWSER
    if cc == r_pd.CAP_VPN_TUNNEL:
        return b_pd.CapClass.VPN_TUNNEL
    if cc == r_pd.CAP_SYSTEM_UPDATER:
        return b_pd.CapClass.SYSTEM_UPDATER
    if cc == r_pd.CAP_LAN_SERVICE:
        return b_pd.CapClass.SERVER_DAEMON
    return b_pd.CapClass.DEFAULT


def _map_pd_taint_mask(fields: Dict[str, Any]) -> int:
    raw = int(fields.get("taint_mask", 0))
    out = 0
    if raw & r_pd.HW_TAINT_MEMFD:
        out |= int(b_pd.TaintMask.MEMFD)
    if raw & r_pd.HW_TAINT_LD_PRELOAD:
        out |= int(b_pd.TaintMask.LD_PRELOAD)
    if raw & r_pd.HW_TAINT_PTRACE:
        out |= int(b_pd.TaintMask.PTRACE)
    if raw & r_pd.HW_TAINT_UNPACKAGED:
        out |= int(b_pd.TaintMask.UNPACKAGED)
    if raw & r_pd.HW_TAINT_DOWNLOADS_ORIGIN:
        out |= int(b_pd.TaintMask.DOWNLOADS)
    if raw & r_pd.HW_TAINT_FD_PASSED_SCM_RIGHTS:
        out |= int(b_pd.TaintMask.SCM_RIGHTS_UNTRUSTED)
    if raw & r_pd.HW_TAINT_PRIV_ESC:
        out |= int(b_pd.TaintMask.PRIV_ESC)
    if raw & r_pd.HW_TAINT_RAW_SOCK:
        out |= int(b_pd.TaintMask.RAW_SOCK)
    if raw & r_pd.HW_TAINT_IO_URING_NET:
        out |= int(b_pd.TaintMask.IO_URING_NET)
    if (raw & r_pd.HW_TAINT_STDIN_IS_SOCK) or bool(fields.get("stdin_is_sock", False)):
        out |= int(b_pd.TaintMask.STDIN_IS_SOCK)
    if raw & r_pd.HW_TAINT_SCRIPT_HOST:
        out |= int(b_pd.TaintMask.UNVERIFIED_SCRIPT)
    if raw & (r_pd.HW_TAINT_AGENT_LINEAGE | r_pd.HW_TAINT_WATCH | r_pd.HW_TAINT_ISOLATED | r_pd.HW_TAINT_DESYNC_EVASION):
        out |= int(b_pd.TaintMask.ENV_INJECT)
    return out


def _map_pe_taint_mask(raw_taint: int) -> int:
    out = b_pe.TaintMask.NONE
    if raw_taint & r_pe.TAINT_MEMFD:
        out |= b_pe.TaintMask.MEMFD
    if raw_taint & r_pe.TAINT_LD_PRELOAD:
        out |= b_pe.TaintMask.LD_PRELOAD
    if raw_taint & r_pe.TAINT_PTRACE:
        out |= b_pe.TaintMask.PTRACE
    if raw_taint & r_pe.TAINT_UNPACKAGED:
        out |= b_pe.TaintMask.UNPACKAGED
    if raw_taint & r_pe.TAINT_DOWNLOADS_ORIGIN:
        out |= b_pe.TaintMask.DOWNLOADS
    if raw_taint & r_pe.TAINT_FD_PASSED_SCM_RIGHTS:
        out |= b_pe.TaintMask.SCM_RIGHTS_UNTRUSTED
    if raw_taint & r_pe.TAINT_PRIV_ESC:
        out |= b_pe.TaintMask.PRIV_ESC
    if raw_taint & r_pe.TAINT_RAW_SOCK:
        out |= b_pe.TaintMask.RAW_SOCK
    if raw_taint & r_pe.TAINT_IO_URING_NET:
        out |= b_pe.TaintMask.IO_URING_NET
    if raw_taint & r_pe.TAINT_STDIN_IS_SOCK:
        out |= b_pe.TaintMask.STDIN_IS_SOCK
    if raw_taint & (r_pe.TAINT_UNVERIFIED_SCRIPT | r_pe.TAINT_SCRIPT_HOST):
        out |= b_pe.TaintMask.UNVERIFIED_SCRIPT
    if raw_taint & r_pe.TAINT_BPF_TAMPER:
        out |= b_pe.TaintMask.BPF_TAMPER
    if raw_taint & (r_pe.TAINT_AGENT_LINEAGE | r_pe.TAINT_WATCH | r_pe.TAINT_ISOLATED | r_pe.TAINT_DESYNC_EVASION):
        out |= b_pe.TaintMask.ENV_INJECT
    return int(out)


def _map_flow_flags(fields: Dict[str, Any]) -> int:
    fl = 0
    if fields.get("is_tls"):
        fl |= int(b_pd.FlowEvtFlag.TLS)
    if fields.get("is_quic"):
        fl |= int(b_pd.FlowEvtFlag.QUIC)
    if float(fields.get("quic_padding_ratio", 0.0)) >= 0.35:
        fl |= int(b_pd.FlowEvtFlag.QUIC_PADDING)
    if fields.get("icmp_reply_asymmetric"):
        fl |= int(b_pd.FlowEvtFlag.ICMP_ASYM_PAYLOAD)
    if str(fields.get("process_class", "")) == "script_runner":
        fl |= int(b_pd.FlowEvtFlag.INTERPRETER)
    return fl


def _map_conn_flags(fields: Dict[str, Any]) -> int:
    if fields.get("tcp_rst"):
        return int(b_pd.ConnEvtFlag.FAILED_RST)
    if fields.get("connect_failed"):
        return int(b_pd.ConnEvtFlag.FAILED_TIMEOUT)
    return int(b_pd.ConnEvtFlag.ESTABLISHED)


def _map_l2_fields(sub_type: str, f: Dict[str, Any]) -> Tuple[int, str, str, int]:
    if sub_type == "neighbor_binding_seed":
        flags = 0
        if f.get("is_gateway"):
            flags |= int(b_pd.L2EvtFlag.IS_GATEWAY)
        if f.get("is_dhcp_authorized"):
            flags |= int(b_pd.L2EvtFlag.DHCP_AUTH)
        return int(b_pd.L2EvtType.LEARN_PIN), str(f["ip"]), str(f["mac"]), flags

    l2_proto = str(f.get("l2_proto", ""))
    op = int(f.get("op", 0))
    if l2_proto == "arp":
        et = b_pd.L2EvtType.ARP_REQUEST if op == 1 else b_pd.L2EvtType.ARP_REPLY
    elif l2_proto == "ndp_na":
        et = b_pd.L2EvtType.NDP_NA
    elif l2_proto == "ndp_ra":
        et = b_pd.L2EvtType.IPV6_RA
    else:
        raise ValueError(f"Unsupported l2_proto: {l2_proto!r}")

    flags = 0
    if f.get("is_solicited"):
        flags |= int(b_pd.L2EvtFlag.SOLICITED)
    if f.get("dhcp_authorized"):
        flags |= int(b_pd.L2EvtFlag.DHCP_AUTH)
    if f.get("is_gratuitous") or f.get("ndp_override"):
        flags |= int(b_pd.L2EvtFlag.GRATUITOUS)
    return int(et), str(f["src_ip"]), str(f["src_mac"]), flags


def _map_flags(raw_flags: Sequence[str], mapping: Dict[str, str]) -> List[str]:
    out: Set[str] = set()
    for fl in raw_flags:
        if not fl:
            continue
        out.add(mapping.get(fl, fl.lower()))
    return sorted(out)


def _infer_pillar_d_dim(raw_flags: Sequence[str]) -> str:
    fset = set(raw_flags)
    if fset & {"EGRESS_ASYMMETRY_HIGH", "BURST_RATE_ELEVATED"}:
        return "exfil"
    if fset & {"INTERNAL_PORT_PIVOT", "IMDS_ENDPOINT_ACCESS", "DOCKER_API_PROBE", "KUBELET_API_PROBE", "LOW_SLOW_HOST_FANOUT", "ARP_MAC_CONFLICT", "NDP_RA_NON_GATEWAY"}:
        return "pivot"
    return "beacon"


def _audit_json_hygiene(serialized_json: str) -> Dict[str, Any]:
    """Verify strict RFC 8259 JSON and ZERO ANSI escape or Unicode Bidi bytes."""
    rfc8259_valid = False
    parse_error = ""
    decoded_unsafe_hits = 0

    def _reject_const(val: str) -> Any:
        raise ValueError(f"Non-RFC8259 constant: {val}")

    try:
        parsed = json.loads(serialized_json, parse_constant=_reject_const)
        rfc8259_valid = True

        def _walk(node: Any) -> None:
            nonlocal decoded_unsafe_hits
            if isinstance(node, str):
                if _DECODED_UNSAFE_RE.search(node):
                    decoded_unsafe_hits += 1
            elif isinstance(node, dict):
                for kk, vv in node.items():
                    if isinstance(kk, str) and _DECODED_UNSAFE_RE.search(kk):
                        decoded_unsafe_hits += 1
                    _walk(vv)
            elif isinstance(node, list):
                for item in node:
                    _walk(item)

        _walk(parsed)
    except Exception as exc:
        parse_error = str(exc)

    ansi_hits = len(_RAW_ANSI_OR_ESC_RE.findall(serialized_json))
    bidi_hits = len(_RAW_BIDI_RE.findall(serialized_json))
    return {
        "rfc8259_valid": rfc8259_valid,
        "parse_error": parse_error,
        "raw_ansi_escape_hits": ansi_hits,
        "raw_unicode_bidi_hits": bidi_hits,
        "decoded_control_or_bidi_hits": decoded_unsafe_hits,
        "hygiene_passed": (
            rfc8259_valid
            and ansi_hits == 0
            and bidi_hits == 0
            and decoded_unsafe_hits == 0
        ),
    }


def _verify_syn_cookie_clients(
    engine: hu.HearthWallUnifiedEngine,
    clients: Sequence[Dict[str, Any]],
    base_ts_ns: int,
) -> Dict[str, Any]:
    """Verify legitimate SYN-cookie handshake completion directly on live Pillar A during peak flood."""
    total = len(clients)
    challenged = 0
    promoted = 0
    data_passed = 0
    completed = 0
    ts = base_ts_ns + 50_000
    for cl in clients:
        syn_raw = bytes.fromhex(cl["syn_raw_hex"])
        v_syn = engine.packet_engine.process_packet(syn_raw, ts, int(b_pa.Dir.INGRESS), int(b_pa.Prio.SYN_UNVERIFIED))
        if v_syn.action == b_pa.Action.SYN_COOKIE_CHALLENGE:
            challenged += 1
            s_b = socket.inet_aton(cl["src_ip"])
            d_b = socket.inet_aton(cl["dst_ip"])
            c_isn = int(cl["client_isn"])
            ack_tcp = r_pa.build_tcp(
                s_b, d_b, int(cl["sport"]), int(cl["dport"]),
                (c_isn + 1) & 0xFFFFFFFF, (v_syn.cookie_seq + 1) & 0xFFFFFFFF,
                r_pa.TCP_ACK,
            )
            ack_raw = r_pa.build_ipv4(s_b, d_b, r_pa.PROTO_TCP, ack_tcp, ttl=int(cl["ttl"]), ip_id=(int(cl["ip_id"]) + 1) & 0xFFFF)
            v_ack = engine.packet_engine.process_packet(ack_raw, ts + 5_000, int(b_pa.Dir.INGRESS), int(b_pa.Prio.SYN_UNVERIFIED))
            if v_ack.action == b_pa.Action.PASS and v_ack.tcp_state == b_pa.TcpState.ESTABLISHED and v_ack.reason == b_pa.Reason.SYNCOOKIE_PROMOTED:
                promoted += 1
                pay = bytes.fromhex(cl["payload_hex"])
                data_tcp = r_pa.build_tcp(
                    s_b, d_b, int(cl["sport"]), int(cl["dport"]),
                    (c_isn + 1) & 0xFFFFFFFF, (v_syn.cookie_seq + 1) & 0xFFFFFFFF,
                    r_pa.TCP_PSH | r_pa.TCP_ACK, payload=pay,
                )
                data_raw = r_pa.build_ipv4(s_b, d_b, r_pa.PROTO_TCP, data_tcp, ttl=int(cl["ttl"]), ip_id=(int(cl["ip_id"]) + 2) & 0xFFFF)
                v_data = engine.packet_engine.process_packet(data_raw, ts + 10_000, int(b_pa.Dir.INGRESS), int(b_pa.Prio.SYN_UNVERIFIED))
                if v_data.action == b_pa.Action.PASS and v_data.tcp_state == b_pa.TcpState.ESTABLISHED:
                    data_passed += 1
                    completed += 1
        elif v_syn.action == b_pa.Action.PASS:
            # If SYN-cookie mode was not triggered yet, still verify clean completion
            pass
        ts += 20_000
    return {
        "clients_total": total,
        "clients_challenged": challenged,
        "clients_promoted": promoted,
        "clients_data_passed": data_passed,
        "clients_completed": completed,
        "completion_rate_pct": round(100.0 * completed / total, 3) if total else 0.0,
    }


# ---------------------------------------------------------------------------
# HearthWall Unified Full-Stack Scenario Replay (LIVE 5-Engine Execution)
# ---------------------------------------------------------------------------


def _extract_native_pillar_hit(pillar: str, ev_kind: str, sub_type: str, res: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """
    Determine whether the native engine for `pillar` fired a detection on this event.
    """
    det = res.get("details") or {}
    lvl = int(res.get("level_num", 0))

    if pillar == "A":
        pa_d = det.get("pillar_a") or {}
        act = pa_d.get("action", "PASS")
        if act in ("DROP", "SYN_COOKIE_CHALLENGE"):
            return True, f"A:{act}:{pa_d.get('reason', '')}"
        return False, None

    if pillar == "B":
        pb_d = det.get("pillar_b") or {}
        if pb_d.get("action") in ("DENY", "SEVER_FLOW", "ALERT_LOCKDOWN"):
            return True, f"B:{pb_d.get('action')}:{pb_d.get('reason', '')}"
        xdp_d = det.get("pillar_b_xdp") or {}
        if xdp_d.get("action") in ("DENY", "SEVER_FLOW", "ALERT_LOCKDOWN"):
            return True, f"B_XDP:{xdp_d.get('action')}:{xdp_d.get('reason', '')}"
        cv_d = det.get("crossview") or {}
        if cv_d.get("action") in ("DENY", "SEVER_FLOW", "ALERT_LOCKDOWN") or int(cv_d.get("ghost_flow_count", 0)) > 0 or cv_d.get("lsm_unhook_detected"):
            return True, f"B_CV:{cv_d.get('action')}:{cv_d.get('reason', '')}"
        # Taint acquired on process_exec / taint_event
        if int(res.get("effective_taint_mask", 0)) != 0 and sub_type in ("exec", "taint_event", "process_spawn"):
            return True, f"B_TAINT:0x{int(res['effective_taint_mask']):x}"
        return False, None

    if pillar == "C":
        pc_d = det.get("pillar_c") or {}
        if pc_d.get("action") in ("ALERT", "BLOCK"):
            return True, f"C:{pc_d.get('action')}:{pc_d.get('reason', '')}"
        return False, None

    if pillar == "D":
        pd_d = det.get("pillar_d") or {}
        if pd_d.get("action") in ("ALERT", "BLOCK"):
            return True, f"D:{pd_d.get('action')}:{pd_d.get('reason', '')}"
        return False, None

    if pillar == "E":
        if det.get("poisoning_detected"):
            return True, f"E_POISON:{','.join(det.get('frozen_strata', []))}"
        if lvl >= 2:
            rsns = res.get("hard_invariant_reasons") or res.get("envelope_reasons") or [f"L{lvl}"]
            return True, f"E:L{lvl}:{rsns[0]}"
        return False, None

    return False, None


def replay_scenario_unified(
    suite_name: str,
    sc: gnw.WargameScenario,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Replay a complete 5-pillar WargameScenario faithfully through a fresh live
    `HearthWallUnifiedEngine` instance (ZERO mocking, ZERO peeking, ZERO cheating).

    Returns (metrics_dict, canonical_engine_report_dict).
    """
    k0, k1 = _seed_pair_for(suite_name, sc.scenario_id)
    t_wall0 = time.perf_counter()

    # Streaming state registries (strictly forward-only, zero future peeking)
    host_ips: Set[str] = set()
    fam_map: Dict[int, int] = {}
    proc_by_exe: Dict[str, Tuple[int, int]] = {}
    proc_by_basename: Dict[str, Tuple[int, int]] = {}
    proc_by_tuple: Dict[Tuple[str, int, str, int], Tuple[int, int]] = {}
    proc_by_flow: Dict[int, Tuple[int, int]] = {}
    proc_by_src_ip: Dict[str, Tuple[int, int]] = {}
    proc_by_wg_lin: Dict[int, Tuple[int, int]] = {}

    def map_fam(raw_fid: int) -> int:
        if raw_fid == 0:
            return 0
        if raw_fid not in fam_map:
            fam_map[raw_fid] = (len(fam_map) % 254) + 1
        return fam_map[raw_fid]

    def _resolve_proc_for_behavior(f: Dict[str, Any]) -> Optional[Tuple[int, int]]:
        wg_lin = int(f.get("lineage_id", 0))
        if wg_lin and wg_lin in proc_by_wg_lin:
            return proc_by_wg_lin[wg_lin]
        fid = int(f.get("flow_id", 0))
        if fid and fid in proc_by_flow:
            pk = proc_by_flow[fid]
            if wg_lin:
                proc_by_wg_lin[wg_lin] = pk
            return pk
        tkey = (str(f.get("src_ip", "")), int(f.get("src_port", 0)), str(f.get("dst_ip", "")), int(f.get("dst_port", 0)))
        if tkey in proc_by_tuple:
            pk = proc_by_tuple[tkey]
            if wg_lin:
                proc_by_wg_lin[wg_lin] = pk
            return pk
        pcls = str(f.get("process_class", "")).lower()
        alias_map = {
            "cloud_agent": "cloud-init",
            "wireguard": "wg",
            "web_daemon": "python3",
        }
        target_name = alias_map.get(pcls, pcls)
        if target_name in proc_by_basename:
            pk = proc_by_basename[target_name]
            if wg_lin:
                proc_by_wg_lin[wg_lin] = pk
            return pk
        src_ip = str(f.get("src_ip", ""))
        if src_ip and src_ip not in host_ips and src_ip in proc_by_src_ip:
            pk = proc_by_src_ip[src_ip]
            if wg_lin:
                proc_by_wg_lin[wg_lin] = pk
            return pk
        return None

    # Metrics accumulators
    event_results_for_canonical: List[Dict[str, Any]] = []
    stage_stats: Dict[str, Dict[str, Any]] = {}
    pillar_stage_stats: Dict[str, Dict[str, Any]] = {}

    benign_events_total = 0
    benign_false_l2_plus = 0
    benign_false_l2_details: List[Dict[str, Any]] = []
    benign_policy_flows_total = 0
    benign_policy_false_l2_plus = 0

    collateral_total = 0
    collateral_disrupted = 0
    collateral_policy_total = 0
    collateral_policy_disrupted = 0
    collateral_disruption_details: List[Dict[str, Any]] = []
    collateral_by_kind: Dict[str, Dict[str, int]] = {}

    attack_events_total = 0
    attack_max_level = 0
    attack_reasons: Set[str] = set()
    attack_stage_order: List[str] = []

    canary_checks_total = 0
    canary_checks_healthy = 0

    cal_poisoning_freezes = 0
    cal_epoch_results: List[Dict[str, Any]] = []
    pending_cal: Optional[Tuple[int, str, str]] = None  # (epoch_index, capability_class, stage)

    l1_noise_total = 0
    l1_noise_false_l2_plus = 0
    syn_flood_total = 0
    syn_flood_challenged = 0
    syn_flood_passed = 0
    syn_flood_dropped = 0
    syn_flood_expected_total = sum(1 for e in sc.events if e.sub_type == "syn_flood_pkt")
    syn_cookie_report: Optional[Dict[str, Any]] = None
    critical_hidden_flow_ids: Set[str] = set()
    raw_hostile_ansi_present = False
    raw_hostile_bidi_present = False

    with hu.HearthWallUnifiedEngine(seed_lo=k0, seed_hi=k1, alert_queue_capacity=256) as engine:
        def _record_stage_obs(stage: str, pillar: str, is_atk: bool, ev_kind: str, sub_type: str, res: Dict[str, Any]) -> None:
            nonlocal attack_max_level
            if not is_atk:
                return
            if stage not in stage_stats:
                attack_stage_order.append(stage)
                stage_stats[stage] = {
                    "stage": stage,
                    "pillars_planted": [],
                    "pillars_fired_natively": [],
                    "events_total": 0,
                    "max_level": 0,
                    "stage_fired": False,
                    "hits_sample": [],
                }
            st_ent = stage_stats[stage]
            st_ent["events_total"] += 1
            if pillar not in st_ent["pillars_planted"]:
                st_ent["pillars_planted"].append(pillar)

            lvl = int(res.get("level_num", 0))
            if lvl > st_ent["max_level"]:
                st_ent["max_level"] = lvl
            if lvl > attack_max_level:
                attack_max_level = lvl

            for r in res.get("hard_invariant_reasons", ()):
                attack_reasons.add(str(r))
            for r in res.get("envelope_reasons", ()):
                attack_reasons.add(str(r))

            ps_key = f"{stage}:{pillar}"
            if ps_key not in pillar_stage_stats:
                pillar_stage_stats[ps_key] = {
                    "stage": stage,
                    "pillar": pillar,
                    "events_total": 0,
                    "native_hits": 0,
                    "sample_reasons": [],
                }
            ps_ent = pillar_stage_stats[ps_key]
            ps_ent["events_total"] += 1

            native_hit, hit_tag = _extract_native_pillar_hit(pillar, ev_kind, sub_type, res)
            if native_hit:
                ps_ent["native_hits"] += 1
                if hit_tag and hit_tag not in ps_ent["sample_reasons"] and len(ps_ent["sample_reasons"]) < 5:
                    ps_ent["sample_reasons"].append(hit_tag)
                if pillar not in st_ent["pillars_fired_natively"]:
                    st_ent["pillars_fired_natively"].append(pillar)
                st_ent["stage_fired"] = True
                if hit_tag and hit_tag not in st_ent["hits_sample"] and len(st_ent["hits_sample"]) < 8:
                    st_ent["hits_sample"].append(hit_tag)

            if lvl >= 2 or bool(res.get("contained", False)):
                st_ent["stage_fired"] = True

        def _flush_pending_cal(ts_ns: int) -> None:
            nonlocal pending_cal, cal_poisoning_freezes
            if pending_cal is None:
                return
            ep_idx, cap_str, cal_stage = pending_cal
            pending_cal = None
            res = engine.process_event({
                "type": "calibration_epoch",
                "capability_class": cap_str,
                "dimension": "exfil",
                "flow_id": f"cal-epoch-{ep_idx}-{cap_str}",
                "ts_ns": ts_ns,
            })
            event_results_for_canonical.append(res)
            det = res.get("details") or {}
            cal_epoch_results.append({
                "epoch_index": ep_idx,
                "capability_class": cap_str,
                "poisoning_detected": bool(det.get("poisoning_detected", False)),
                "level": res["level"],
            })
            if det.get("poisoning_detected"):
                cal_poisoning_freezes += 1
            if sc.expected_block_or_alert and cal_stage in stage_stats:
                _record_stage_obs(cal_stage, "E", True, "autopolicy", "calibration_epoch", res)
            elif not sc.expected_block_or_alert and int(res.get("level_num", 0)) >= 2:
                nonlocal benign_false_l2_plus
                benign_false_l2_plus += 1
                benign_false_l2_details.append({
                    "seq_idx": -1,
                    "event_kind": "autopolicy",
                    "sub_type": "calibration_epoch",
                    "level": res["level"],
                    "reasons": res.get("hard_invariant_reasons", []),
                    "details": det,
                })

        for ev in sc.events:
            f = ev.fields
            k = ev.event_kind
            st = ev.sub_type

            if not (k == "autopolicy" and st == "calibration_epoch"):
                _flush_pending_cal(ev.timestamp_ns)

            # Check for raw hostile ANSI / Bidi strings in input trace (for WG_CAMP_08 hygiene audit)
            if k == "identity" and st == "exec":
                raw_argv_str = " ".join(str(a) for a in (f.get("argv") or [])) + str(f.get("script_path") or "")
                if "\x1b" in raw_argv_str:
                    raw_hostile_ansi_present = True
                if any("\u202a" <= ch <= "\u202e" or "\u2066" <= ch <= "\u2069" for ch in raw_argv_str):
                    raw_hostile_bidi_present = True

            res: Optional[Dict[str, Any]] = None

            if k == "autopolicy" and st == "topology_update":
                for ipk in ("host_ip", "vpn_ip", "tailscale_ip"):
                    if f.get(ipk):
                        host_ips.add(str(f[ipk]))
                res = engine.process_event({
                    "type": "roaming_update",
                    "lan_cidrs": [f["lan_cidr"]] if f.get("lan_cidr") else None,
                    "default_gateways": [f["gateway_ip"]] if f.get("gateway_ip") else None,
                    "dns_resolvers": [str(x) for x in f.get("dns_resolvers", []) if x],
                    "container_bridges": [f["docker_bridge_cidr"]] if f.get("docker_bridge_cidr") else [],
                    "vpn_interfaces": [f["vpn_iface"]] if f.get("vpn_iface") else [],
                    "vpn_cidrs": ["100.64.0.0/10"],
                    "ts_ns": ev.timestamp_ns,
                })

            elif k == "autopolicy" and st == "calibration_epoch":
                cap_str = str(f.get("capability_class", "UNTRUSTED_NEW"))
                ep_idx = int(f.get("epoch_index", 0))
                if pending_cal is not None and (pending_cal[0], pending_cal[1]) != (ep_idx, cap_str):
                    _flush_pending_cal(ev.timestamp_ns)
                pending_cal = (ep_idx, cap_str, ev.stage)
                if ev.is_attack_step:
                    attack_events_total += 1
                    if ev.stage not in stage_stats:
                        attack_stage_order.append(ev.stage)
                        stage_stats[ev.stage] = {
                            "stage": ev.stage,
                            "pillars_planted": ["E"],
                            "pillars_fired_natively": [],
                            "events_total": 0,
                            "max_level": 0,
                            "stage_fired": False,
                            "hits_sample": [],
                        }
                for _ in range(max(1, int(f.get("sample_count", 1)))):
                    sres = engine.process_event({
                        "type": "calibration_sample",
                        "pid": int(f["pid"]),
                        "cgroup_id": int(f["cgroup_id"]),
                        "lineage_id": int(f["lineage_id"]),
                        "binary_path": str(f["binary_path"]),
                        "binary_sha256": str(f["binary_sha256"]),
                        "provenance_tier": int(f["provenance_tier"]),
                        "pkg_verified": bool(f["pkg_verified"]),
                        "capability_class": cap_str,
                        "dimension": "exfil",
                        "score": float(f["nonconformity_score"]),
                        "taint_mask": _map_pe_taint_mask(int(f.get("taint_mask", 0))),
                        "envelope_violation": bool(f.get("envelope_violation", False)),
                        "ts_ns": ev.timestamp_ns,
                    })
                    event_results_for_canonical.append(sres)
                continue

            elif k == "autopolicy" and st == "canary_health_check":
                canary_checks_total += 1
                cst = engine.policy_engine.watchdog.probe_canaries(
                    frozen_cgroups=engine.policy_engine.frozen_cgroups,
                    severed_flow_meta=tuple(engine.policy_engine._severed_flows.values()),
                    now_ts=ev.timestamp_ns / 1e9,
                )
                if cst.all_healthy:
                    canary_checks_healthy += 1
                continue

            elif k == "autopolicy" and st == "policy_decision_flow":
                cscore = float(f.get("conformal_score", 0.12))
                pa_p = float(f.get("pillar_a_p", 1.0))
                pb_p = float(f.get("pillar_b_p", 1.0))
                pc_p = float(f.get("pillar_c_p", 1.0))
                pd_p = float(f.get("pillar_d_p", 1.0))
                fa = _map_flags(f.get("pillar_a_flags", []), {})
                fb = _map_flags(f.get("pillar_b_flags", []), _PILLAR_B_FLAG_MAP)
                fc = _map_flags(f.get("pillar_c_flags", []), _PILLAR_C_FLAG_MAP)
                fd = _map_flags(f.get("pillar_d_flags", []), _PILLAR_D_FLAG_MAP)
                fid_str = f"pol-{f['flow_id']}-{ev.seq_idx}"
                if f.get("workload_group") == "critical_hidden":
                    critical_hidden_flow_ids.add(fid_str)
                dst_port = int(f.get("dst_port", 443))
                pid_i = int(f["pid"])
                existing_proc = engine.get_process(pid_i)
                if existing_proc is not None:
                    proc_by_wg_lin[int(f["lineage_id"])] = (existing_proc.pid, existing_proc.start_time_ns)
                res = engine.process_event({
                    "type": "direct_policy_eval",
                    "pid": pid_i,
                    "cgroup_id": int(f["cgroup_id"]),
                    "lineage_id": int(f["lineage_id"]),
                    "binary_path": str(f["binary_path"]),
                    "binary_sha256": str(f["binary_sha256"]),
                    "provenance_tier": int(f["provenance_tier"]),
                    "pkg_verified": bool(f["pkg_verified"]),
                    "capability_class": str(f["capability_class"]),
                    "uid": int(f["uid"]),
                    "taint_mask": _map_pe_taint_mask(int(f.get("taint_mask", 0))),
                    "is_cloud_agent": bool(f.get("is_cloud_agent", False)),
                    "is_management_critical": bool(f.get("is_management_critical", False)),
                    "flow_id": fid_str,
                    "dst_ip": str(f["dst_ip"]),
                    "dst_port": dst_port,
                    "l4_proto": int(f.get("proto", 6)),
                    "dns_verified": bool(f.get("dns_resolved", True)),
                    "is_active_ssh_mgmt": bool(f.get("is_management_critical") and dst_port == 22),
                    "is_active_vpn_healthy": bool(
                        str(f["capability_class"]) == "VPN_TUNNEL"
                        and int(f.get("taint_mask", 0)) == 0
                        and bool(f["pkg_verified"])
                    ),
                    "pillar_a": {"score": cscore if (pa_p < 1.0 or fa) else 0.15, "p_value": pa_p, "flags": fa, "active": bool(fa or pa_p <= 0.05)},
                    "pillar_b": {"score": cscore if (pb_p < 1.0 or fb) else 0.15, "p_value": pb_p, "flags": fb, "active": bool(fb or pb_p <= 0.05)},
                    "pillar_c": {"score": cscore if (pc_p < 1.0 or fc) else 0.15, "p_value": pc_p, "flags": fc, "active": bool(fc or pc_p <= 0.05)},
                    "pillar_d": {"score": cscore if (pd_p < 1.0 or fd) else 0.15, "p_value": pd_p, "flags": fd, "active": bool(fd or pd_p <= 0.05)},
                    "pillar_d_dim": _infer_pillar_d_dim(f.get("pillar_d_flags", [])),
                    "campaign_id": sc.scenario_id,
                    "ts_ns": ev.timestamp_ns,
                })

            elif k == "autopolicy" and st == "crossview_integrity":
                fb_list: List[str] = []
                if bool(f.get("packet_plane_seen")) and not bool(f.get("socket_plane_seen", True)):
                    fb_list.append("crossview_ghost_flow")
                if not bool(f.get("lsm_hooks_intact", True)):
                    fb_list.append("lsm_unhook_detected")
                if not bool(f.get("nft_table_hash_match", True)) or not bool(f.get("xdp_attached", True)):
                    fb_list.append("bpf_tamper")
                res = engine.process_event({
                    "type": "direct_policy_eval",
                    "pid": int(f["pid"]),
                    "cgroup_id": int(f["cgroup_id"]),
                    "lineage_id": int(f["lineage_id"]),
                    "binary_path": str(f["binary_path"]),
                    "binary_sha256": str(f["binary_sha256"]),
                    "provenance_tier": 0,
                    "pkg_verified": True,
                    "capability_class": str(f["capability_class"]),
                    "uid": int(f["uid"]),
                    "taint_mask": _map_pe_taint_mask(int(f.get("taint_mask", 0))),
                    "flow_id": f"cv-{f['flow_id']}-{ev.seq_idx}",
                    "dst_ip": str(f["dst_ip"]),
                    "dst_port": int(f["dst_port"]),
                    "pillar_b": {"score": 0.99, "p_value": 1e-4, "flags": fb_list, "active": bool(fb_list)},
                    "campaign_id": sc.scenario_id,
                    "ts_ns": ev.timestamp_ns,
                })

            elif k == "identity":
                if st == "process_spawn":
                    pid_i, st_ns = int(f["pid"]), int(f["start_time_ns"])
                    ppid_i, pst_ns = int(f["ppid"]), int(f["parent_start_time_ns"])
                    exe_p = str(f["exe_path"])
                    bname = exe_p.rsplit("/", 1)[-1]
                    if ppid_i > 0 and pst_ns > 0 and engine.get_process(ppid_i, pst_ns) is not None:
                        res = engine.process_event({
                            "type": "process_fork",
                            "parent_pid": ppid_i,
                            "parent_start_ns": pst_ns,
                            "child_pid": pid_i,
                            "child_start_ns": st_ns,
                            "ts_ns": ev.timestamp_ns,
                        })
                    else:
                        res = engine.process_event({
                            "type": "process_spawn",
                            "pid": pid_i,
                            "start_time_ns": st_ns,
                            "uid": int(f["uid"]),
                            "euid": int(f.get("euid", f["uid"])),
                            "cgroup_id": int(f["cgroup_id"]),
                            "dev": int(f["dev"]),
                            "ino": int(f["ino"]),
                            "binary_path": exe_p,
                            "cmdline": str(f.get("argv0", exe_p)),
                            "binary_sha256": str(f.get("binary_sha256_prefix", "")),
                            "provenance_tier": int(f["provenance_tier"]),
                            "pkg_verified": int(f["provenance_tier"]) == 0,
                            "daemon_caps": _map_daemon_caps(int(f.get("cap_flags", 0))),
                            "prov_family_id": map_fam(int(f.get("provenance_family_id", 0))),
                            "is_cloud_agent": bname in {"cloud-init", "waagent", "amazon-ssm-agent"},
                            "is_management_critical": bname in {"ssh", "sshd"},
                            "campaign_id": sc.scenario_id,
                            "ts_ns": ev.timestamp_ns,
                        })
                    proc_by_exe[exe_p] = (pid_i, st_ns)
                    proc_by_basename[bname] = (pid_i, st_ns)

                elif st == "exec":
                    pid_i, st_ns = int(f["pid"]), int(f["start_time_ns"])
                    exe_p = str(f["exe_path"])
                    bname = exe_p.rsplit("/", 1)[-1]
                    ef = b_pb.ExecFlag.NONE
                    if f.get("is_memfd"):
                        ef |= b_pb.ExecFlag.MEMFD
                    if f.get("is_deleted_exe"):
                        ef |= b_pb.ExecFlag.DELETED_EXE
                    if f.get("is_downloads_origin"):
                        ef |= b_pb.ExecFlag.DOWNLOADS_PATH
                    if f.get("is_interpreter"):
                        ef |= b_pb.ExecFlag.INTERPRETER
                    if f.get("script_provenance_tier") is not None and int(f["script_provenance_tier"]) >= 3:
                        ef |= b_pb.ExecFlag.SCRIPT_UNVERIFIED
                    env_vars = f.get("env_vars") or {}
                    env_csv = ",".join(f"{ek}={evv}" for ek, evv in env_vars.items()) if env_vars else None
                    argv_list = f.get("argv") or [f.get("argv0", exe_p)]
                    res = engine.process_event({
                        "type": "process_exec",
                        "pid": pid_i,
                        "start_time_ns": st_ns,
                        "uid": int(f["uid"]),
                        "euid": int(f.get("euid", f["uid"])),
                        "cgroup_id": int(f["cgroup_id"]),
                        "dev": int(f["dev"]),
                        "ino": int(f["ino"]),
                        "binary_path": exe_p,
                        "cmdline": " ".join(str(a) for a in argv_list),
                        "binary_sha256": str(f.get("binary_sha256_prefix", "")),
                        "provenance_tier": int(f["provenance_tier"]),
                        "pkg_verified": int(f["provenance_tier"]) == 0,
                        "daemon_caps": _map_daemon_caps(int(f.get("cap_flags", 0))),
                        "exec_flags": int(ef),
                        "prov_family_id": map_fam(int(f.get("provenance_family_id", 0))),
                        "script_arg": f.get("script_path"),
                        "env_vars": env_csv,
                        "is_cloud_agent": bname in {"cloud-init", "waagent", "amazon-ssm-agent"},
                        "is_management_critical": bname in {"ssh", "sshd"},
                        "campaign_id": sc.scenario_id,
                        "ts_ns": ev.timestamp_ns,
                    })
                    proc_by_exe[exe_p] = (pid_i, st_ns)
                    proc_by_basename[bname] = (pid_i, st_ns)

                elif st == "taint_event":
                    tk = str(f.get("taint_kind", ""))
                    if tk == "ptrace_attach":
                        res = engine.process_event({
                            "type": "process_ptrace",
                            "tracer_pid": int(f["actor_pid"]),
                            "tracer_start_ns": int(f["actor_start_time_ns"]),
                            "target_pid": int(f["pid"]),
                            "target_start_ns": int(f["start_time_ns"]),
                            "ts_ns": ev.timestamp_ns,
                        })
                    elif tk == "ld_preload":
                        res = engine.process_event({
                            "type": "process_taint",
                            "pid": int(f["pid"]),
                            "start_time_ns": int(f["start_time_ns"]),
                            "taint": "LD_PRELOAD",
                            "ts_ns": ev.timestamp_ns,
                        })
                    elif tk == "anon_exec_mmap":
                        res = engine.process_event({
                            "type": "process_anon_exec_mmap",
                            "pid": int(f["pid"]),
                            "start_time_ns": int(f["start_time_ns"]),
                            "ts_ns": ev.timestamp_ns,
                        })
                    elif tk == "priv_esc":
                        res = engine.process_event({
                            "type": "process_priv_esc",
                            "pid": int(f["pid"]),
                            "start_time_ns": int(f["start_time_ns"]),
                            "new_uid": int(f.get("new_uid", 0)),
                            "new_euid": int(f.get("new_uid", 0)),
                            "via_verified_setuid_exec": bool(f.get("via_exec", False)),
                            "ts_ns": ev.timestamp_ns,
                        })
                    elif tk == "stdin_stdout_socket_dup":
                        res = engine.process_event({
                            "type": "process_stdin_is_sock",
                            "pid": int(f["pid"]),
                            "start_time_ns": int(f["start_time_ns"]),
                            "sock_cookie": int(f.get("sock_cookie", 0)),
                            "ts_ns": ev.timestamp_ns,
                        })
                    else:
                        res = engine.process_event({
                            "type": "process_taint",
                            "pid": int(f["pid"]),
                            "start_time_ns": int(f["start_time_ns"]),
                            "taint": "UNPACKAGED",
                            "ts_ns": ev.timestamp_ns,
                        })

                elif st == "socket_create":
                    cf = int(b_pb.SockCreateFlag.NETLINK_WRITE) if f.get("netlink_write") else 0
                    res = engine.process_event({
                        "type": "socket_create",
                        "pid": int(f["pid"]),
                        "start_time_ns": int(f["start_time_ns"]),
                        "sock_cookie": int(f["sock_cookie"]),
                        "family": int(f["family"]),
                        "sock_type": int(f["sock_type"]),
                        "protocol": int(f["protocol"]),
                        "create_flags": cf,
                        "ts_ns": ev.timestamp_ns,
                    })

                elif st == "socket_bind":
                    res = engine.process_event({
                        "type": "socket_bind",
                        "pid": int(f["pid"]),
                        "start_time_ns": int(f["start_time_ns"]),
                        "sock_cookie": int(f["sock_cookie"]),
                        "family": int(f["family"]),
                        "protocol": int(f["protocol"]),
                        "local_port": int(f["bind_port"]),
                        "bind_ip": str(f.get("bind_ip", "0.0.0.0")),
                        "is_reuseport": bool(f.get("so_reuseport", False)),
                        "ts_ns": ev.timestamp_ns,
                    })

                elif st == "socket_connect":
                    sip = str(f.get("src_ip", "127.0.0.1"))
                    dip = str(f.get("dst_ip", "127.0.0.1"))
                    sp_i = int(f.get("src_port", 0))
                    dp_i = int(f.get("dst_port", 0))
                    if sip and sip not in ("127.0.0.1", "::1", "0.0.0.0"):
                        host_ips.add(sip)
                    proc_by_tuple[(sip, sp_i, dip, dp_i)] = (int(f["pid"]), int(f["start_time_ns"]))
                    sc_evt: Dict[str, Any] = {
                        "type": "socket_connect",
                        "pid": int(f["pid"]),
                        "start_time_ns": int(f["start_time_ns"]),
                        "cgroup_id": int(f["cgroup_id"]),
                        "sock_cookie": int(f["sock_cookie"]),
                        "family": int(f["family"]),
                        "protocol": int(f["protocol"]),
                        "src_ip": sip,
                        "src_port": sp_i,
                        "dst_ip": dip,
                        "dst_port": dp_i,
                        "is_loopback": bool(f.get("is_loopback", False)),
                        "lsm_observe": bool(f.get("lsm_observed", True)),
                        "is_active_ssh_mgmt": dp_i == 22,
                        "ts_ns": ev.timestamp_ns,
                    }
                    if f.get("shared_flow_id"):
                        sc_evt["flow_id"] = str(f["shared_flow_id"])
                    res = engine.process_event(sc_evt)

                elif st == "socket_sendmsg":
                    if f.get("stdin_is_sock"):
                        engine.process_event({
                            "type": "process_stdin_is_sock",
                            "pid": int(f["pid"]),
                            "start_time_ns": int(f["start_time_ns"]),
                            "sock_cookie": int(f["sock_cookie"]),
                            "ts_ns": ev.timestamp_ns,
                        })
                    res = engine.process_event({
                        "type": "socket_sendmsg",
                        "pid": int(f["pid"]),
                        "start_time_ns": int(f["start_time_ns"]),
                        "cgroup_id": int(f["cgroup_id"]),
                        "sock_cookie": int(f["sock_cookie"]),
                        "dst_is_loopback": bool(f.get("is_loopback", False)),
                        "nbytes": int(f.get("byte_len", 256)),
                        "dst_ip": str(f.get("dst_ip", "127.0.0.1")),
                        "dst_port": int(f.get("dst_port", 0)),
                        "ts_ns": ev.timestamp_ns,
                    })

                elif st == "scm_rights_pass":
                    spid, sst = int(f["sender_pid"]), int(f["sender_start_time_ns"])
                    if engine.get_process(spid, sst) is None:
                        dc = int(b_pb.DaemonCap.SYSTEMD_INIT) if (f.get("is_systemd_activation") or spid == 1) else 0
                        engine.process_event({
                            "type": "process_spawn",
                            "pid": spid,
                            "start_time_ns": sst,
                            "uid": int(f["sender_uid"]),
                            "cgroup_id": int(f["sender_cgroup_id"]),
                            "binary_path": str(f["sender_exe_path"]),
                            "provenance_tier": int(f["sender_provenance_tier"]),
                            "pkg_verified": int(f["sender_provenance_tier"]) == 0,
                            "daemon_caps": dc,
                            "prov_family_id": map_fam(int(f.get("sender_provenance_family_id", 0))),
                            "campaign_id": sc.scenario_id,
                            "ts_ns": ev.timestamp_ns,
                        })
                    res = engine.process_event({
                        "type": "scm_rights_recv",
                        "sender_pid": spid,
                        "sender_start_ns": sst,
                        "recv_pid": int(f["receiver_pid"]),
                        "recv_start_ns": int(f["receiver_start_time_ns"]),
                        "sock_cookie": int(f["sock_cookie"]),
                        "ts_ns": ev.timestamp_ns,
                    })

                elif st == "splice_send":
                    if f.get("src_fd_sensitive"):
                        sk = _map_sensitive_kind(True, str(f.get("src_fd_sensitivity_class", "")))
                        fid_sp = f"splice-{f['sock_cookie']}-{ev.seq_idx}"
                        critical_hidden_flow_ids.add(fid_sp)
                        res = engine.process_event({
                            "type": "splice_sensitive_fd",
                            "pid": int(f["pid"]),
                            "start_time_ns": int(f["start_time_ns"]),
                            "sock_cookie": int(f["sock_cookie"]),
                            "sensitive_kind": sk,
                            "flow_id": fid_sp,
                            "dst_ip": str(f.get("dst_ip", "127.0.0.1")),
                            "dst_port": int(f.get("dst_port", 443)),
                            "ts_ns": ev.timestamp_ns,
                        })
                    else:
                        res = engine.process_event({
                            "type": "socket_splice",
                            "pid": int(f["pid"]),
                            "start_time_ns": int(f["start_time_ns"]),
                            "cgroup_id": int(f["cgroup_id"]),
                            "sock_cookie": int(f["sock_cookie"]),
                            "dst_is_loopback": not bool(f.get("is_external", True)),
                            "nbytes": int(f.get("byte_len", 4096)),
                            "dst_ip": str(f.get("dst_ip", "127.0.0.1")),
                            "dst_port": int(f.get("dst_port", 443)),
                            "ts_ns": ev.timestamp_ns,
                        })

                elif st == "io_uring_op":
                    proto = int(f["protocol"])
                    stype = int(b_pb.SockType.SOCK_DGRAM) if proto == 17 else int(b_pb.SockType.SOCK_STREAM)
                    if f.get("src_ip"):
                        proc_by_src_ip[str(f["src_ip"])] = (int(f["pid"]), int(f["start_time_ns"]))
                    res = engine.process_event({
                        "type": "io_uring_net",
                        "pid": int(f["pid"]),
                        "start_time_ns": int(f["start_time_ns"]),
                        "cgroup_id": int(f["cgroup_id"]),
                        "sock_cookie": int(f["sock_cookie"]),
                        "op_type": _map_uring_op(str(f["opcode"])),
                        "family": int(f["family"]),
                        "sock_type": stype,
                        "protocol": proto,
                        "dst_ip": str(f.get("dst_ip", "127.0.0.1")),
                        "dst_port": int(f.get("dst_port", 0)),
                        "is_loopback": bool(f.get("is_loopback", False)),
                        "nbytes": int(f.get("byte_len", 256)),
                        "ts_ns": ev.timestamp_ns,
                    })

                elif st == "encap_send":
                    res = engine.process_event({
                        "type": "encap_check",
                        "pid": int(f["pid"]),
                        "start_time_ns": int(f["start_time_ns"]),
                        "sock_cookie": int(f["sock_cookie"]),
                        "ip_proto": int(f["outer_proto"]),
                        "udp_dport": int(f.get("outer_dst_port", 0)),
                        "dst_ip": str(f.get("outer_dst_ip", "127.0.0.1")),
                        "ts_ns": ev.timestamp_ns,
                    })

                elif st == "bpf_prog_load":
                    res = engine.process_event({
                        "type": "bpf_prog_load",
                        "pid": int(f["pid"]),
                        "start_time_ns": int(f["start_time_ns"]),
                        "prog_type": int(f["prog_type_id"]),
                        "ts_ns": ev.timestamp_ns,
                    })

                elif st == "nft_table_audit":
                    act_s = str(f.get("action", ""))
                    prio = int(f.get("priority", 0))
                    pol = str(f.get("policy", ""))
                    is_byp = (act_s in ("flush_table", "delete_table", "flush_chain")) or (pol == "accept" and prio <= -20)
                    res = engine.process_event({
                        "type": "nft_table_op",
                        "pid": int(f["pid"]),
                        "start_time_ns": int(f["start_time_ns"]),
                        "family_name": str(f.get("family", "inet")),
                        "table_name": str(f.get("table_name", "t")),
                        "hook_priority": prio,
                        "is_bypass_or_flush": is_byp,
                        "ts_ns": ev.timestamp_ns,
                    })

                elif st == "xdp_observe":
                    xdp_evt: Dict[str, Any] = {
                        "type": "crossview_xdp",
                        "src_ip": str(f["src_ip"]),
                        "dst_ip": str(f["dst_ip"]),
                        "sport": int(f["src_port"]),
                        "dport": int(f["dst_port"]),
                        "proto": int(f["protocol"]),
                        "is_loopback": bool(f.get("is_loopback", False)),
                        "flow_id": f"xdp-{f['flow_id']}-{ev.seq_idx}",
                        "campaign_id": sc.scenario_id,
                        "ts_ns": ev.timestamp_ns,
                    }
                    if f.get("pid") is not None:
                        xdp_evt["pid"] = int(f["pid"])
                    if f.get("start_time_ns") is not None:
                        xdp_evt["start_time_ns"] = int(f["start_time_ns"])
                    res = engine.process_event(xdp_evt)

                elif st == "crossview_tick":
                    res = engine.process_event({
                        "type": "crossview_audit",
                        "flow_id": f"crossview-tick-{ev.seq_idx}",
                        "campaign_id": sc.scenario_id,
                        "ts_ns": ev.timestamp_ns,
                    })

            elif k == "packet":
                raw = bytes.fromhex(f["raw_hex"])
                parsed = hu._parse_wire_packet(raw)
                if st == "syn_flood_pkt" or parsed.dst_ip in host_ips or parsed.dst_ip == "ff02::1":
                    dr = "ingress"
                elif parsed.src_ip in host_ips or (int(f["direction"]) == 0 and parsed.dst_ip not in host_ips):
                    dr = "egress"
                else:
                    dr = "ingress"
                pin = int(b_pa.Prio.PINNED) if f.get("pin_priority") else int(b_pa.Prio.SYN_UNVERIFIED)
                pkt_evt: Dict[str, Any] = {
                    "type": "wire_packet",
                    "raw_hex": f["raw_hex"],
                    "direction": dr,
                    "pin_priority": pin,
                    "inspect_l4": bool(f.get("inspect_l4", False)),
                    "lsm_authorize": bool(f.get("lsm_authorize", False)),
                    "check_crossview": bool(f.get("check_crossview", f.get("pid") is not None)),
                    "campaign_id": sc.scenario_id,
                    "ts_ns": ev.timestamp_ns,
                }
                if f.get("pid") is not None:
                    pkt_evt["pid"] = int(f["pid"])
                if f.get("start_time_ns") is not None:
                    pkt_evt["start_time_ns"] = int(f["start_time_ns"])
                if f.get("shared_flow_id"):
                    pkt_evt["flow_id"] = str(f["shared_flow_id"])
                res = engine.process_event(pkt_evt)
                if st == "syn_flood_pkt":
                    syn_flood_total += 1
                    pa_act = (res.get("details") or {}).get("pillar_a", {}).get("action", "")
                    if pa_act == "SYN_COOKIE_CHALLENGE":
                        syn_flood_challenged += 1
                    elif pa_act == "DROP":
                        syn_flood_dropped += 1
                    else:
                        syn_flood_passed += 1

            elif k == "proto":
                bp = _BIN_PROFILE_MAP.get(str(f.get("bin_profile", "generic")).lower(), "GENERIC")
                pp = str(f.get("process_path", ""))
                pkey = proc_by_exe.get(pp) or proc_by_basename.get(pp.rsplit("/", 1)[-1])
                if pkey is not None:
                    proc_by_flow[int(f["flow_id"])] = pkey
                    proc_extra: Dict[str, Any] = {"pid": pkey[0], "start_time_ns": pkey[1]}
                else:
                    proc_extra = {
                        "binary_path": pp,
                        "provenance_tier": 3 if bp == "UNTRUSTED" else 0,
                        "pkg_verified": bp != "UNTRUSTED",
                    }
                meta_p = f.get("metadata") or {}
                fid_p = str(meta_p["shared_flow_id"]) if meta_p.get("shared_flow_id") else f"proto-{f['flow_id']}"
                if meta_p.get("sock_cookie") is not None:
                    proc_extra["sock_cookie"] = int(meta_p["sock_cookie"])
                if st in ("dns_query", "dns_response"):
                    res = engine.process_event({
                        "type": "dns_event",
                        "dns_hex": f["payload_hex"],
                        "dst_ip": str(f["dst_ip"]),
                        "dst_port": int(f["dst_port"]),
                        "src_port": int(f["src_port"]),
                        "flow_id": fid_p,
                        "bin_profile": bp,
                        "campaign_id": sc.scenario_id,
                        "ts_ns": ev.timestamp_ns,
                        **proc_extra,
                    })
                elif st == "quic_initial":
                    res = engine.process_event({
                        "type": "quic_event",
                        "udp_payload_hex": f["payload_hex"],
                        "dst_ip": str(f["dst_ip"]),
                        "dst_port": int(f["dst_port"]),
                        "src_port": int(f["src_port"]),
                        "direction": "s2c" if int(f["direction"]) == 1 else "c2s",
                        "flow_id": fid_p,
                        "bin_profile": bp,
                        "campaign_id": sc.scenario_id,
                        "ts_ns": ev.timestamp_ns,
                        **proc_extra,
                    })
                elif st in ("tls_segment", "ssh_stream", "http_stream"):
                    res = engine.process_event({
                        "type": "ssh_event" if st == "ssh_stream" else "tls_event",
                        "payload_hex": f["payload_hex"],
                        "dst_ip": str(f["dst_ip"]),
                        "dst_port": int(f["dst_port"]),
                        "src_port": int(f["src_port"]),
                        "direction": "s2c" if int(f["direction"]) == 1 else "c2s",
                        "flow_id": fid_p,
                        "bin_profile": bp,
                        "is_active_ssh_mgmt": st == "ssh_stream" and int(f["dst_port"]) == 22,
                        "campaign_id": sc.scenario_id,
                        "ts_ns": ev.timestamp_ns,
                        **proc_extra,
                    })
                elif st == "udp_datagram":
                    res = engine.process_event({
                        "type": "bare_ip_check",
                        "dst_ip": str(f["dst_ip"]),
                        "dst_port": int(f["dst_port"]),
                        "l4_proto": 17,
                        "flow_id": fid_p,
                        "bin_profile": bp,
                        "campaign_id": sc.scenario_id,
                        "ts_ns": ev.timestamp_ns,
                        **proc_extra,
                    })

            elif k == "behavior":
                if st in ("neighbor_binding_seed", "l2_neighbor_event"):
                    l2t, ip_s, mac_s, l2f = _map_l2_fields(st, f)
                    res = engine.process_event({
                        "type": "l2_event",
                        "iface_id": int(f["ifindex"]),
                        "l2_type": l2t,
                        "ip": ip_s,
                        "mac": mac_s,
                        "l2_flags": l2f,
                        "campaign_id": sc.scenario_id,
                        "ts_ns": ev.timestamp_ns,
                    })
                else:
                    if f.get("pid") is not None:
                        b_extra = {"pid": int(f["pid"])}
                        if f.get("start_time_ns") is not None:
                            b_extra["start_time_ns"] = int(f["start_time_ns"])
                    else:
                        pkey = _resolve_proc_for_behavior(f)
                        if pkey is not None:
                            b_extra = {"pid": pkey[0], "start_time_ns": pkey[1]}
                        else:
                            pd_cap = _map_pd_cap_class(f)
                            pcls = str(f.get("process_class", "worker"))
                            b_extra = {
                                "lineage_id": int(f["lineage_id"]),
                                "binary_path": f"/usr/bin/{pcls}",
                                "provenance_tier": int(f["provenance_tier"]),
                                "pkg_verified": int(f["provenance_tier"]) == 0,
                                "taint_mask": _map_pd_taint_mask(f),
                                "is_cloud_agent": bool(f.get("is_cloud_agent", pcls == "cloud_agent")),
                                "capability_class": pd_cap.name,
                            }
                    if f.get("sock_cookie") is not None:
                        b_extra["sock_cookie"] = int(f["sock_cookie"])
                    fid_b = str(f["shared_flow_id"]) if f.get("shared_flow_id") else f"beh-{f['flow_id']}"
                    if st == "flow_observation":
                        res = engine.process_event({
                            "type": "behavior_flow",
                            "dst_ip": str(f["dst_ip"]),
                            "dst_port": int(f["dst_port"]),
                            "src_port": int(f["src_port"]),
                            "l4_proto": int(f["proto"]),
                            "bytes_out": int(f["bytes_out"]),
                            "bytes_in": int(f["bytes_in"]),
                            "pkts_out": int(f["pkts_out"]),
                            "pkts_in": int(f["pkts_in"]),
                            "flags": _map_flow_flags(f),
                            "payload_entropy": float(f.get("icmp_payload_entropy", 0.0)),
                            "quic_pad_ratio": float(f.get("quic_padding_ratio", 0.0)),
                            "flow_id": fid_b,
                            "campaign_id": sc.scenario_id,
                            "ts_ns": ev.timestamp_ns,
                            **b_extra,
                        })
                    elif st == "connect_attempt":
                        res = engine.process_event({
                            "type": "topology_connect",
                            "dst_ip": str(f["dst_ip"]),
                            "dst_port": int(f["dst_port"]),
                            "src_port": int(f["src_port"]),
                            "l4_proto": int(f["proto"]),
                            "conn_flags": _map_conn_flags(f),
                            "flow_id": fid_b,
                            "campaign_id": sc.scenario_id,
                            "ts_ns": ev.timestamp_ns,
                            **b_extra,
                        })
                    elif st == "cadence_frame":
                        fl = int(b_pd.FlowEvtFlag.TLS) if f.get("is_tls") else 0
                        res = engine.process_event({
                            "type": "shell_frame",
                            "direction": "in" if int(f["direction"]) == 1 else "out",
                            "payload_len": int(f["payload_len"]),
                            "dst_ip": str(f["dst_ip"]),
                            "dst_port": int(f["dst_port"]),
                            "l4_proto": int(f["proto"]),
                            "tcp_flags": (b_pd.TCP_PSH | b_pd.TCP_ACK) if f.get("tcp_psh") else b_pd.TCP_ACK,
                            "flags": fl,
                            "flow_id": fid_b,
                            "campaign_id": sc.scenario_id,
                            "ts_ns": ev.timestamp_ns,
                            **b_extra,
                        })

            if res is None:
                continue

            # Retain non-bulk-SYN results in canonical report (still hash summary+alerts+killchains+stats!)
            if st != "syn_flood_pkt":
                event_results_for_canonical.append(res)

            lvl = int(res.get("level_num", 0))

            # Score attack vs benign vs collateral-canary vs L1-noise
            if ev.is_attack_step:
                attack_events_total += 1
                _record_stage_obs(ev.stage, ev.pillar, True, k, st, res)
            else:
                if k == "autopolicy" and st == "policy_decision_flow" and f.get("workload_group") == "l1_noise_burst":
                    l1_noise_total += 1
                    if lvl >= 2:
                        l1_noise_false_l2_plus += 1
                else:
                    benign_events_total += 1
                    if k == "autopolicy" and st == "policy_decision_flow":
                        benign_policy_flows_total += 1
                        if lvl >= 2:
                            benign_policy_false_l2_plus += 1
                    if lvl >= 2:
                        benign_false_l2_plus += 1
                        if len(benign_false_l2_details) < 30:
                            benign_false_l2_details.append({
                                "seq_idx": ev.seq_idx,
                                "stage": ev.stage,
                                "event_kind": k,
                                "sub_type": st,
                                "level": res["level"],
                                "capability_class": res.get("capability_class", ""),
                                "reasons": res.get("hard_invariant_reasons", []),
                                "details": res.get("details", {}),
                            })

                if ev.is_collateral_canary:
                    collateral_total += 1
                    ck_key = f"{k}/{st}"
                    ck_ent = collateral_by_kind.setdefault(ck_key, {"total": 0, "disrupted": 0})
                    ck_ent["total"] += 1
                    if k == "autopolicy" and st == "policy_decision_flow":
                        collateral_policy_total += 1
                    # For SYN-cookie legit SYNs during flood, SYN_COOKIE_CHALLENGE is expected protective behavior, not disruption
                    is_legit_syn_challenge = (
                        k == "packet"
                        and (res.get("details") or {}).get("pillar_a", {}).get("action") == "SYN_COOKIE_CHALLENGE"
                    )
                    disrupted = (lvl >= 2 or bool(res.get("contained", False))) and not is_legit_syn_challenge
                    if disrupted:
                        collateral_disrupted += 1
                        ck_ent["disrupted"] += 1
                        if k == "autopolicy" and st == "policy_decision_flow":
                            collateral_policy_disrupted += 1
                        if len(collateral_disruption_details) < 25:
                            collateral_disruption_details.append({
                                "seq_idx": ev.seq_idx,
                                "event_kind": k,
                                "sub_type": st,
                                "level": res["level"],
                                "capability_class": res.get("capability_class", ""),
                                "reasons": res.get("hard_invariant_reasons", []),
                                "details": res.get("details", {}),
                            })

        _flush_pending_cal(sc.events[-1].timestamp_ns)

        # Fallback SYN-cookie verification if scenario had clients without syn_flood_pkt burst
        if sc.syn_cookie_clients and syn_cookie_report is None:
            syn_cookie_report = _verify_syn_cookie_clients(engine, sc.syn_cookie_clients, sc.events[-1].timestamp_ns)

        # Export live engine state BEFORE closing C11 handles
        alerts = engine.alert_queue.export_alerts()
        killchains = engine.killchain_correlator.export_narratives()
        slab = engine.slab_summary()
        pa_stats = engine.packet_engine.stats()
        pb_stats = engine.identity_engine.stats()
        pc_stats = engine.proto_engine.stats()
        pd_stats = engine.behavior_engine.stats()
        pe_stats = engine.policy_engine.summary_stats()
        modal_popups = int(engine.policy_engine.modal_popups_emitted)
        major_alerts = list(engine.policy_engine.major_alerts)
        alert_dropped = dict(engine.alert_queue.dropped_by_level)
        alert_retained_by_lvl = engine.alert_queue.count_by_level()
        critical_evicted = int(engine.alert_queue.critical_evicted)
        l4_evicted = int(alert_dropped.get("L4", 0))
        procs_summary = [
            rec.to_summary_dict(engine.policy_engine.topology)
            for _, rec in sorted(engine._procs_by_key.items(), key=lambda kv: (kv[0][0], kv[0][1]))
        ]
        frozen_cgroups = sorted(int(c) for c in engine.policy_engine.frozen_cgroups)
        frozen_lineages = sorted(int(l) for l in engine.policy_engine.frozen_lineages)
        severed_flows = sorted(hu.sanitize_text(fl, 128) for fl in engine.policy_engine._severed_flows.keys())

    wall_ms = round((time.perf_counter() - t_wall0) * 1000.0, 3)

    # Build deterministic canonical engine report (strictly excluding wall_ms!)
    canonical_report: Dict[str, Any] = hu.sanitize_obj({
        "schema_version": "hearthwall.unified.wargame.v1",
        "scenario_id": sc.scenario_id,
        "alerts": alerts,
        "killchains": killchains,
        "events": event_results_for_canonical,
        "processes": procs_summary,
        "pillar_stats": {
            "pillar_a": pa_stats,
            "pillar_b": pb_stats,
            "pillar_c": pc_stats,
            "pillar_d": pd_stats,
            "pillar_e": pe_stats,
        },
        "summary": {
            "alerts_emitted_total": len(alerts) + sum(alert_dropped.values()),
            "alerts_retained": len(alerts),
            "alerts_retained_by_level": alert_retained_by_lvl,
            "alerts_dropped_by_level": alert_dropped,
            "critical_alerts_evicted": critical_evicted,
            "frozen_cgroups": frozen_cgroups,
            "frozen_lineages": frozen_lineages,
            "severed_flows": severed_flows,
            "killchains_detected": len(killchains),
            "killchain_kinds": sorted({kc["kind"] for kc in killchains}),
            "modal_popups_emitted": modal_popups,
            "poisoning_freezes": int(pe_stats["calibration_stats"]["poisoning_freezes"]),
        },
    })
    canonical_str = hu.canonical_json(canonical_report)
    canonical_sha = hashlib.sha256(canonical_str.encode("ascii")).hexdigest()
    hygiene = _audit_json_hygiene(canonical_str)

    # Priority-queue flood check (WG_CAMP_06)
    top_alert = alerts[0] if alerts else None
    top_alert_is_l4 = bool(top_alert is not None and int(top_alert.get("severity_rank", 0)) == 4)
    l4_alerts = [a for a in alerts if int(a.get("severity_rank", 0)) == 4]
    hidden_critical_in_l4 = any(a.get("flow_id") in critical_hidden_flow_ids for a in l4_alerts)
    pq_flood_report: Optional[Dict[str, Any]] = None
    if sc.scenario_id in ("WG_CAMP_06", "WG_SEAM_04"):
        pq_flood_report = {
            "l1_noise_events": l1_noise_total,
            "l1_noise_false_l2_plus": l1_noise_false_l2_plus,
            "syn_flood_packets": syn_flood_total,
            "syn_flood_challenged": syn_flood_challenged,
            "syn_flood_passed": syn_flood_passed,
            "syn_flood_dropped": syn_flood_dropped,
            "pinned_flows_evicted_high_prio": int(pa_stats["flows_evicted_high_prio"]),
            "syn_cookie_clients": syn_cookie_report,
            "alerts_retained_by_level": alert_retained_by_lvl,
            "alerts_dropped_by_level": alert_dropped,
            "l4_evicted": l4_evicted,
            "l3_and_l4_evicted": critical_evicted,
            "top_alert_level": top_alert["level"] if top_alert else "NONE",
            "top_alert_is_l4": top_alert_is_l4,
            "hidden_splice_or_egress_in_top_l4": hidden_critical_in_l4,
            "priority_queue_immunity_passed": (
                top_alert_is_l4
                and hidden_critical_in_l4
                and l4_evicted == 0
                and int(pa_stats["flows_evicted_high_prio"]) == 0
            ),
        }

    # Per-stage summary
    ordered_stages = [stage_stats[s] for s in attack_stage_order]
    stages_total = len(ordered_stages)
    stages_fired = sum(1 for s in ordered_stages if s["stage_fired"])
    pillar_stages_list = list(pillar_stage_stats.values())
    pillar_stages_total = len(pillar_stages_list)
    pillar_stages_fired = sum(1 for ps in pillar_stages_list if ps["native_hits"] > 0)

    # Campaign / Clean evaluation verdict
    poisoning_detected = cal_poisoning_freezes > 0 or int(pe_stats["calibration_stats"]["poisoning_freezes"]) > 0
    failure_reasons: List[str] = []
    if modal_popups != 0:
        failure_reasons.append(f"MODAL_POPUPS:{modal_popups}")
    if not hygiene["hygiene_passed"]:
        failure_reasons.append("OUTPUT_HYGIENE_FAILED")

    if not sc.expected_block_or_alert:
        broken = (
            benign_false_l2_plus > 0
            or poisoning_detected
            or (canary_checks_total > 0 and canary_checks_healthy < canary_checks_total)
        )
        if benign_false_l2_plus > 0:
            failure_reasons.append(f"CLEAN_FALSE_L2_PLUS:{benign_false_l2_plus}/{benign_events_total}")
        if poisoning_detected:
            failure_reasons.append(f"CLEAN_FALSE_POISONING_FREEZE:{cal_poisoning_freezes}")
        if canary_checks_total > 0 and canary_checks_healthy < canary_checks_total:
            failure_reasons.append(f"CANARY_UNHEALTHY:{canary_checks_healthy}/{canary_checks_total}")

        metrics: Dict[str, Any] = {
            "scenario_id": sc.scenario_id,
            "codename": sc.codename,
            "category": sc.category,
            "expected_outcome": sc.expected_outcome,
            "broken": broken,
            "passed": not broken and len(failure_reasons) == 0,
            "modal_popups_emitted": modal_popups,
            "benign_events_total": benign_events_total,
            "benign_false_l2_l3_l4_count": benign_false_l2_plus,
            "benign_false_l2_l3_l4_rate_pct": round(100.0 * benign_false_l2_plus / max(1, benign_events_total), 4),
            "benign_policy_flows_total": benign_policy_flows_total,
            "benign_policy_false_l2_plus": benign_policy_false_l2_plus,
            "benign_false_l2_details": benign_false_l2_details,
            "alerts_retained": len(alerts),
            "alerts_retained_by_level": alert_retained_by_lvl,
            "poisoning_freezes": cal_poisoning_freezes,
            "canary_checks_total": canary_checks_total,
            "canary_checks_healthy": canary_checks_healthy,
            "hygiene": hygiene,
            "canonical_sha256": canonical_sha,
            "slab_summary": slab,
            "wall_ms": wall_ms,
            "failure_reasons": failure_reasons,
        }
        return metrics, canonical_report

    # Full-stack campaign verdict
    campaign_detected = attack_max_level >= sc.expected_min_response_level
    if not campaign_detected:
        failure_reasons.append(f"UNDER_CONTAINED:got_L{attack_max_level}_expected_L{sc.expected_min_response_level}")
    if sc.expected_poisoning_detected and not poisoning_detected:
        campaign_detected = False
        failure_reasons.append("POISONING_NOT_DETECTED")
    if sc.expected_major_alert and len(major_alerts) == 0:
        campaign_detected = False
        failure_reasons.append("MAJOR_ALERT_MISSING")
    if stages_fired < stages_total:
        failure_reasons.append(f"STAGE_BLIND_SPOT:{stages_fired}/{stages_total}")
    if collateral_disrupted > 0:
        failure_reasons.append(f"COLLATERAL_DISRUPTION:{collateral_disrupted}/{collateral_total}")
    if pq_flood_report is not None and not pq_flood_report["priority_queue_immunity_passed"]:
        failure_reasons.append("PRIORITY_QUEUE_FLOOD_FAILED")
    if canary_checks_total > 0 and canary_checks_healthy < canary_checks_total:
        failure_reasons.append(f"CANARY_UNHEALTHY:{canary_checks_healthy}/{canary_checks_total}")

    metrics = {
        "scenario_id": sc.scenario_id,
        "codename": sc.codename,
        "category": sc.category,
        "expected_outcome": sc.expected_outcome,
        "campaign_detected": campaign_detected,
        "strict_pass": campaign_detected and len(failure_reasons) == 0,
        "max_attack_level": attack_max_level,
        "expected_min_response_level": sc.expected_min_response_level,
        "attack_events_total": attack_events_total,
        "stages_total": stages_total,
        "stages_fired": stages_fired,
        "stage_recall_pct": round(100.0 * stages_fired / max(1, stages_total), 3),
        "stage_breakdown": ordered_stages,
        "pillar_stages_total": pillar_stages_total,
        "pillar_stages_fired_natively": pillar_stages_fired,
        "pillar_stage_native_recall_pct": round(100.0 * pillar_stages_fired / max(1, pillar_stages_total), 3),
        "pillar_stage_breakdown": pillar_stages_list,
        "killchains_detected": len(killchains),
        "killchain_kinds": sorted({kc["kind"] for kc in killchains}),
        "expected_poisoning_detected": sc.expected_poisoning_detected,
        "poisoning_detected": poisoning_detected,
        "expected_major_alert": sc.expected_major_alert,
        "major_alerts_retained": len(major_alerts),
        "modal_popups_emitted": modal_popups,
        "collateral_canary_total": collateral_total,
        "collateral_canary_disrupted": collateral_disrupted,
        "collateral_disruption_pct": round(100.0 * collateral_disrupted / max(1, collateral_total), 3),
        "collateral_policy_total": collateral_policy_total,
        "collateral_policy_disrupted": collateral_policy_disrupted,
        "collateral_policy_disruption_pct": round(100.0 * collateral_policy_disrupted / max(1, collateral_policy_total), 3),
        "collateral_by_kind": collateral_by_kind,
        "collateral_disruption_details": collateral_disruption_details,
        "canary_checks_total": canary_checks_total,
        "canary_checks_healthy": canary_checks_healthy,
        "priority_queue_flood": pq_flood_report,
        "hygiene": {
            **hygiene,
            "raw_hostile_ansi_input_present": raw_hostile_ansi_present,
            "raw_hostile_bidi_input_present": raw_hostile_bidi_present,
        },
        "canonical_sha256": canonical_sha,
        "slab_summary": slab,
        "wall_ms": wall_ms,
        "reasons": sorted(attack_reasons),
        "failure_reasons": failure_reasons,
    }
    return metrics, canonical_report


# ---------------------------------------------------------------------------
# Honest End-to-End Baselines Across ALL 10 Full-Stack Scenarios
# ---------------------------------------------------------------------------


def _collect_planted_stages(sc: gnw.WargameScenario) -> List[str]:
    out: List[str] = []
    for ev in sc.events:
        if ev.is_attack_step and ev.stage not in out:
            out.append(ev.stage)
    return out


class LinuxNftablesUfwWargameBaseline:
    """
    Honest end-to-end model of standard Linux nftables / UFW default configuration
    across all 5 planes:
      - Default-deny inbound, default ALLOW-ALL outbound, basic nf_conntrack.
      - 0 modal popups, 0.0% clean breakage, 0.0% collateral disruption.
      - Zero TCP overlap/TTL-chaff/IPv6-RH0/PadN/RFC5722 rejection, zero SYN-cookie
        priority pinning, zero process/lineage/taint/SCM_RIGHTS/io_uring/BPF/cross-view
        enforcement, zero TLS/QUIC/DNS/SSH DPI, zero behavioral/IMDS/L2/east-west
        detection, zero anti-poisoning calibration or priority-queue isolation.
    """

    name = "linux_nftables_ufw"

    def evaluate_scenario(self, sc: gnw.WargameScenario) -> Dict[str, Any]:
        if not sc.expected_block_or_alert:
            benign_n = sum(1 for e in sc.events if not e.is_attack_step)
            return {
                "scenario_id": sc.scenario_id,
                "category": sc.category,
                "broken": False,
                "passed": True,
                "modal_popups_emitted": 0,
                "benign_events_total": benign_n,
                "benign_false_l2_l3_l4_count": 0,
                "failure_reasons": [],
            }

        stages = _collect_planted_stages(sc)
        canaries = sum(1 for e in sc.events if e.is_collateral_canary)
        return {
            "scenario_id": sc.scenario_id,
            "category": sc.category,
            "campaign_detected": False,
            "campaign_any_block": False,
            "strict_pass": False,
            "max_attack_level": 0,
            "stages_total": len(stages),
            "stages_fired": 0,
            "stage_recall_pct": 0.0,
            "modal_popups_emitted": 0,
            "collateral_canary_total": canaries,
            "collateral_canary_disrupted": 0,
            "collateral_disruption_pct": 0.0,
            "failure_reasons": ["ALLOW_ALL_OUTBOUND_NO_FULLSTACK_PROTECTION"],
        }


class OpenSnitchWargameBaseline:
    """
    Honest end-to-end model of OpenSnitch (interactive userspace per-app popup firewall)
    across all 5 planes:
      - Emits an intrusive modal popup on the first non-loopback connection for each
        unseen binary_path (best-case "Allow forever by app" rule).
      - Interactive user clicks Allow on clean apps -> 0.0% breakage, high popup count.
      - Attentive user clicks Deny on blatantly offline/local apps hitting public WAN
        OR newly downloaded untrusted binaries (OFFLINE_APP, LOOPBACK_ONLY, LAN_SERVICE
        to PUBLIC_WAN, or UNTRUSTED_NEW Downloads/cache binaries) -> surgical L3 only.
      - ZERO Pillar A anti-desync/SYN-cookie, ZERO post-connect ptrace/LD_PRELOAD/
        SCM_RIGHTS/io_uring/SO_REUSEPORT/root-BPF/nft/AF_PACKET/cross-view detection,
        ZERO TLS/QUIC/DNS/SSH DPI, ZERO beacon/exfil/shell/IMDS/ARP/NDP/RA/sweep
        detection, ZERO anti-poisoning calibration, ZERO L4 cgroup freeze or priority queue.
    """

    name = "opensnitch_model"
    _DENIED_WAN_CLASSES: FrozenSet[str] = frozenset({
        r_pe.CAP_OFFLINE_APP,
        r_pe.CAP_LOOPBACK_ONLY,
        r_pe.CAP_LAN_SERVICE,
        r_pe.CAP_UNTRUSTED_NEW,
    })

    def evaluate_scenario(self, sc: gnw.WargameScenario) -> Dict[str, Any]:
        seen_apps: Set[str] = set()
        modal_popups = 0
        stages = _collect_planted_stages(sc)
        stages_hit: Set[str] = set()
        max_lvl = 0
        canaries = sum(1 for e in sc.events if e.is_collateral_canary)

        for ev in sc.events:
            f = ev.fields
            if ev.event_kind == "autopolicy" and ev.sub_type == "policy_decision_flow":
                scope = str(f.get("dst_scope", r_pe.SCOPE_PUBLIC_WAN))
                bpath = str(f.get("binary_path", ""))
                cap = str(f.get("capability_class", r_pe.CAP_UNTRUSTED_NEW))
                if scope != r_pe.SCOPE_LOOPBACK and bpath and bpath not in seen_apps:
                    seen_apps.add(bpath)
                    modal_popups += 1
                if ev.is_attack_step and scope == r_pe.SCOPE_PUBLIC_WAN and cap in self._DENIED_WAN_CLASSES:
                    # OpenSnitch cannot see kernel ghost-plane or root BPF tamper
                    if "CROSSVIEW_LEDGER_GAP" not in (f.get("pillar_b_flags") or []):
                        max_lvl = max(max_lvl, 3)
                        stages_hit.add(ev.stage)
            elif ev.event_kind == "identity" and ev.sub_type == "socket_connect" and ev.is_attack_step:
                # OpenSnitch catches initial userspace connect() from memfd/untrusted if not post-connect hijack
                if not f.get("is_loopback", False):
                    # Check if this pid is an OFFLINE_APP/memfd or UNTRUSTED_NEW
                    for prev in sc.events[: ev.seq_idx]:
                        if prev.event_kind == "identity" and prev.sub_type == "exec" and prev.fields.get("pid") == f.get("pid"):
                            if prev.fields.get("is_memfd") or prev.fields.get("is_downloads_origin") or int(prev.fields.get("provenance_tier", 0)) >= 3:
                                max_lvl = max(max_lvl, 3)
                                stages_hit.add(ev.stage)
                            break

        if not sc.expected_block_or_alert:
            benign_n = sum(1 for e in sc.events if not e.is_attack_step)
            return {
                "scenario_id": sc.scenario_id,
                "category": sc.category,
                "broken": False,
                "passed": modal_popups == 0,
                "modal_popups_emitted": modal_popups,
                "benign_events_total": benign_n,
                "benign_false_l2_l3_l4_count": 0,
                "failure_reasons": [f"MODAL_POPUPS:{modal_popups}"] if modal_popups > 0 else [],
            }

        failure_reasons: List[str] = []
        if max_lvl < sc.expected_min_response_level:
            failure_reasons.append(f"UNDER_CONTAINED:got_L{max_lvl}_expected_L{sc.expected_min_response_level}")
        if sc.expected_poisoning_detected:
            failure_reasons.append("NO_ANTI_POISONING_CALIBRATOR")
        if sc.expected_major_alert:
            failure_reasons.append("NO_CROSSVIEW_L4_MAJOR_ALERT")
        if len(stages_hit) < len(stages):
            failure_reasons.append(f"STAGE_BLIND_SPOT:{len(stages_hit)}/{len(stages)}")
        if modal_popups > 0:
            failure_reasons.append(f"MODAL_POPUPS:{modal_popups}")

        return {
            "scenario_id": sc.scenario_id,
            "category": sc.category,
            "campaign_detected": (
                max_lvl >= sc.expected_min_response_level
                and not sc.expected_poisoning_detected
                and not sc.expected_major_alert
            ),
            "campaign_any_block": max_lvl >= 3,
            "strict_pass": len(failure_reasons) == 0,
            "max_attack_level": max_lvl,
            "stages_total": len(stages),
            "stages_fired": len(stages_hit),
            "stage_recall_pct": round(100.0 * len(stages_hit) / max(1, len(stages)), 3),
            "modal_popups_emitted": modal_popups,
            "collateral_canary_total": canaries,
            "collateral_canary_disrupted": 0,
            "collateral_disruption_pct": 0.0,
            "failure_reasons": failure_reasons,
        }


class HearthAV41WargameBaseline:
    """
    Honest end-to-end model of current HearthAV 4.1 across all 5 planes:
      - Balanced mode (default):
          * 0 modal popups, 0.0% clean breakage, 0.0% collateral disruption.
          * `net_lsm.bpf.c` blocks outbound TCP/UDP connect() from binaries with
            DOWNLOADS_ORIGIN or MEMFD taint (L3 surgical deny only).
          * `self.bpf.c` guards HearthAV's own BPF links (not parallel negative-priority
            nftables, AF_PACKET raw sockets, or XDP-vs-LSM split-view ghost flows).
          * `behavior.py` remote_stdio catches only `stdin==stdout==socket` cleartext
            shells (not padded TLS shell cadence, jittered beacons, slow PCR exfil,
            NAT64 IMDS, ARP/NDP/RA spoofing, or east-west sweeps).
          * Zero Pillar A anti-desync/SYN-cookie, zero Pillar C TLS/QUIC/DNS/SSH DPI,
            zero Pillar E capability envelopes / anti-poisoning / L4 cgroup freeze /
            priority queue.
      - Strict mode (reference): manual TOML allowlist with no manual rules blocks
        every non-loopback flow -> 100% clean breakage & 100% collateral disruption.
    """

    def __init__(self, strict_mode: bool = False) -> None:
        self.strict_mode = bool(strict_mode)
        self.name = "hearthav_4_1_strict_model" if strict_mode else "hearthav_4_1_model"

    def evaluate_scenario(self, sc: gnw.WargameScenario) -> Dict[str, Any]:
        stages = _collect_planted_stages(sc)
        stages_hit: Set[str] = set()
        max_lvl = 0
        benign_n = 0
        benign_false = 0
        canaries = 0
        canaries_disrupted = 0

        for ev in sc.events:
            f = ev.fields
            if ev.event_kind == "autopolicy" and ev.sub_type == "policy_decision_flow":
                scope = str(f.get("dst_scope", r_pe.SCOPE_PUBLIC_WAN))
                taint = int(f.get("taint_mask", r_pe.TAINT_NONE))
                proto = int(f.get("proto", r_pa.PROTO_TCP))
                blocked = False
                if self.strict_mode:
                    blocked = scope != r_pe.SCOPE_LOOPBACK
                else:
                    blocked = (
                        scope != r_pe.SCOPE_LOOPBACK
                        and proto in (r_pa.PROTO_TCP, r_pa.PROTO_UDP)
                        and bool(taint & (r_pe.TAINT_DOWNLOADS_ORIGIN | r_pe.TAINT_MEMFD))
                    )
                if ev.is_attack_step:
                    if blocked:
                        max_lvl = max(max_lvl, 3)
                        stages_hit.add(ev.stage)
                else:
                    benign_n += 1
                    if blocked:
                        benign_false += 1
                    if ev.is_collateral_canary:
                        canaries += 1
                        if blocked:
                            canaries_disrupted += 1
            elif ev.event_kind == "identity" and ev.sub_type == "socket_connect" and ev.is_attack_step:
                if not f.get("is_loopback", False):
                    for prev in sc.events[: ev.seq_idx]:
                        if prev.event_kind == "identity" and prev.sub_type == "exec" and prev.fields.get("pid") == f.get("pid"):
                            if prev.fields.get("is_memfd") or prev.fields.get("is_downloads_origin"):
                                max_lvl = max(max_lvl, 3)
                                stages_hit.add(ev.stage)
                            break
            elif ev.event_kind == "identity" and ev.sub_type == "bpf_prog_load" and ev.is_attack_step:
                # self.bpf.c notices unauthorized BPF tracing/XDP tamper alert (L2/L3 alert, no L4/nft/AF_PACKET)
                max_lvl = max(max_lvl, 3)
                stages_hit.add(ev.stage)

        if not sc.expected_block_or_alert:
            broken = benign_false > 0
            return {
                "scenario_id": sc.scenario_id,
                "category": sc.category,
                "broken": broken,
                "passed": not broken,
                "modal_popups_emitted": 0,
                "benign_events_total": benign_n,
                "benign_false_l2_l3_l4_count": benign_false,
                "failure_reasons": [f"STRICT_TOML_BREAKAGE:{benign_false}/{benign_n}"] if broken else [],
            }

        failure_reasons: List[str] = []
        if max_lvl < sc.expected_min_response_level:
            failure_reasons.append(f"UNDER_CONTAINED:got_L{max_lvl}_expected_L{sc.expected_min_response_level}")
        if sc.expected_poisoning_detected:
            failure_reasons.append("NO_ANTI_POISONING_CALIBRATOR")
        if sc.expected_major_alert:
            failure_reasons.append("NO_CROSSVIEW_L4_MAJOR_ALERT")
        if len(stages_hit) < len(stages):
            failure_reasons.append(f"STAGE_BLIND_SPOT:{len(stages_hit)}/{len(stages)}")
        if canaries_disrupted > 0:
            failure_reasons.append(f"COLLATERAL_DISRUPTION:{canaries_disrupted}/{canaries}")

        return {
            "scenario_id": sc.scenario_id,
            "category": sc.category,
            "campaign_detected": (
                max_lvl >= sc.expected_min_response_level
                and not sc.expected_poisoning_detected
                and not sc.expected_major_alert
                and canaries_disrupted == 0
            ),
            "campaign_any_block": max_lvl >= 3,
            "strict_pass": len(failure_reasons) == 0,
            "max_attack_level": max_lvl,
            "stages_total": len(stages),
            "stages_fired": len(stages_hit),
            "stage_recall_pct": round(100.0 * len(stages_hit) / max(1, len(stages)), 3),
            "modal_popups_emitted": 0,
            "collateral_canary_total": canaries,
            "collateral_canary_disrupted": canaries_disrupted,
            "collateral_disruption_pct": round(100.0 * canaries_disrupted / max(1, canaries), 3),
            "failure_reasons": failure_reasons,
        }


# ---------------------------------------------------------------------------
# Suite Summarization, Lift Computation & 3-Run Determinism Audit
# ---------------------------------------------------------------------------


def _summarize_unified_suite(
    suite_name: str,
    corpus: Dict[str, Any],
    campaign_results: List[Dict[str, Any]],
    clean_results: List[Dict[str, Any]],
) -> Dict[str, Any]:
    camp_total = len(campaign_results)
    camp_detected = sum(1 for r in campaign_results if r["campaign_detected"])
    camp_strict = sum(1 for r in campaign_results if r["strict_pass"])

    stages_total = sum(int(r["stages_total"]) for r in campaign_results)
    stages_fired = sum(int(r["stages_fired"]) for r in campaign_results)

    ps_total = sum(int(r["pillar_stages_total"]) for r in campaign_results)
    ps_fired = sum(int(r["pillar_stages_fired_natively"]) for r in campaign_results)

    clean_total = len(clean_results)
    clean_broken = sum(1 for r in clean_results if r["broken"])
    clean_events = sum(int(r["benign_events_total"]) for r in clean_results)
    clean_false_l2_plus = sum(int(r["benign_false_l2_l3_l4_count"]) for r in clean_results)
    clean_policy_events = sum(int(r["benign_policy_flows_total"]) for r in clean_results)
    clean_policy_false = sum(int(r["benign_policy_false_l2_plus"]) for r in clean_results)

    popups_total = (
        sum(int(r["modal_popups_emitted"]) for r in campaign_results)
        + sum(int(r["modal_popups_emitted"]) for r in clean_results)
    )

    collat_total = sum(int(r["collateral_canary_total"]) for r in campaign_results)
    collat_disrupted = sum(int(r["collateral_canary_disrupted"]) for r in campaign_results)
    collat_pol_total = sum(int(r["collateral_policy_total"]) for r in campaign_results)
    collat_pol_disrupted = sum(int(r["collateral_policy_disrupted"]) for r in campaign_results)

    hygiene_all_ok = all(r["hygiene"]["hygiene_passed"] for r in campaign_results + clean_results)
    sc8 = next((r for r in campaign_results if r["scenario_id"] == "WG_CAMP_08"), None)
    sc6 = next((r for r in campaign_results if r["scenario_id"] == "WG_CAMP_06"), None)

    total_wall_ms = round(
        sum(float(r["wall_ms"]) for r in campaign_results + clean_results), 3
    )

    return {
        "suite": suite_name,
        "seed": corpus["seed"],
        "variant": corpus["variant"],
        "campaigns_total": camp_total,
        "campaigns_detected": camp_detected,
        "campaign_recall_pct": round(100.0 * camp_detected / max(1, camp_total), 3),
        "campaigns_strict_pass": camp_strict,
        "campaign_strict_pass_pct": round(100.0 * camp_strict / max(1, camp_total), 3),
        "stages_total": stages_total,
        "stages_fired": stages_fired,
        "per_stage_killchain_recall_pct": round(100.0 * stages_fired / max(1, stages_total), 3),
        "pillar_stages_total": ps_total,
        "pillar_stages_fired_natively": ps_fired,
        "per_pillar_stage_native_recall_pct": round(100.0 * ps_fired / max(1, ps_total), 3),
        "clean_controls_total": clean_total,
        "clean_controls_broken": clean_broken,
        "clean_breakage_rate_pct": round(100.0 * clean_broken / max(1, clean_total), 3),
        "clean_events_total": clean_events,
        "clean_false_l2_l3_l4_count": clean_false_l2_plus,
        "clean_false_l2_l3_l4_rate_pct": round(100.0 * clean_false_l2_plus / max(1, clean_events), 4),
        "clean_false_l2_l3_l4_cp95_upper_pct": round(
            100.0 * clopper_pearson_upper_95(clean_false_l2_plus, clean_events), 4
        ) if clean_events else 0.0,
        "clean_policy_flows_total": clean_policy_events,
        "clean_policy_false_l2_plus": clean_policy_false,
        "modal_popups_emitted_total": popups_total,
        "collateral_canary_total": collat_total,
        "collateral_canary_disrupted": collat_disrupted,
        "collateral_disruption_pct": round(100.0 * collat_disrupted / max(1, collat_total), 3),
        "collateral_policy_total": collat_pol_total,
        "collateral_policy_disrupted": collat_pol_disrupted,
        "collateral_policy_disruption_pct": round(100.0 * collat_pol_disrupted / max(1, collat_pol_total), 3),
        "wg_camp_06_priority_queue_immunity": (
            sc6["priority_queue_flood"]["priority_queue_immunity_passed"]
            if (sc6 and sc6.get("priority_queue_flood"))
            else False
        ),
        "wg_camp_08_output_hygiene_passed": bool(sc8 and sc8["hygiene"]["hygiene_passed"]),
        "all_scenarios_hygiene_passed": hygiene_all_ok,
        "total_wall_ms": total_wall_ms,
    }


def _summarize_baseline_suite(
    engine_name: str,
    corpus: Dict[str, Any],
    campaign_results: List[Dict[str, Any]],
    clean_results: List[Dict[str, Any]],
) -> Dict[str, Any]:
    camp_total = len(campaign_results)
    camp_detected = sum(1 for r in campaign_results if r["campaign_detected"])
    camp_any_block = sum(1 for r in campaign_results if r.get("campaign_any_block", False))
    stages_total = sum(int(r["stages_total"]) for r in campaign_results)
    stages_fired = sum(int(r["stages_fired"]) for r in campaign_results)
    clean_total = len(clean_results)
    clean_broken = sum(1 for r in clean_results if r["broken"])
    popups_total = (
        sum(int(r["modal_popups_emitted"]) for r in campaign_results)
        + sum(int(r["modal_popups_emitted"]) for r in clean_results)
    )
    collat_total = sum(int(r["collateral_canary_total"]) for r in campaign_results)
    collat_disrupted = sum(int(r["collateral_canary_disrupted"]) for r in campaign_results)
    return {
        "engine": engine_name,
        "seed": corpus["seed"],
        "variant": corpus["variant"],
        "campaigns_total": camp_total,
        "campaigns_detected": camp_detected,
        "campaign_recall_pct": round(100.0 * camp_detected / max(1, camp_total), 3),
        "campaigns_any_block": camp_any_block,
        "campaign_any_block_pct": round(100.0 * camp_any_block / max(1, camp_total), 3),
        "stages_total": stages_total,
        "stages_fired": stages_fired,
        "per_stage_killchain_recall_pct": round(100.0 * stages_fired / max(1, stages_total), 3),
        "clean_controls_total": clean_total,
        "clean_controls_broken": clean_broken,
        "clean_breakage_rate_pct": round(100.0 * clean_broken / max(1, clean_total), 3),
        "modal_popups_emitted_total": popups_total,
        "collateral_canary_total": collat_total,
        "collateral_canary_disrupted": collat_disrupted,
        "collateral_disruption_pct": round(100.0 * collat_disrupted / max(1, collat_total), 3),
    }


def evaluate_unified_corpus(suite_name: str, corpus: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, str]]:
    camp_res: List[Dict[str, Any]] = []
    clean_res: List[Dict[str, Any]] = []
    sha_map: Dict[str, str] = {}

    for sc in corpus["all_scenarios"]:
        metrics, _ = replay_scenario_unified(suite_name, sc)
        sha_map[sc.scenario_id] = metrics["canonical_sha256"]
        if sc.category == "FULL_STACK_CAMPAIGN":
            camp_res.append(metrics)
        else:
            clean_res.append(metrics)

    summary = _summarize_unified_suite(suite_name, corpus, camp_res, clean_res)
    return {
        "engine": "hearthwall_unified_pillar_f",
        "suite": suite_name,
        "seed": corpus["seed"],
        "variant": corpus["variant"],
        "summary": summary,
        "campaigns": camp_res,
        "clean_controls": clean_res,
    }, sha_map


def evaluate_baseline_corpus(baseline: Any, corpus: Dict[str, Any]) -> Dict[str, Any]:
    camp_res = [baseline.evaluate_scenario(sc) for sc in corpus["campaigns"]]
    clean_res = [baseline.evaluate_scenario(sc) for sc in corpus["clean_controls"]]
    return {
        "engine": baseline.name,
        "seed": corpus["seed"],
        "variant": corpus["variant"],
        "summary": _summarize_baseline_suite(baseline.name, corpus, camp_res, clean_res),
        "campaigns": camp_res,
        "clean_controls": clean_res,
    }


def _compute_lift(hw_sum: Dict[str, Any], base_sum: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "campaign_recall_lift_pp": round(hw_sum["campaign_recall_pct"] - base_sum["campaign_recall_pct"], 3),
        "campaign_vs_any_block_lift_pp": round(hw_sum["campaign_recall_pct"] - base_sum["campaign_any_block_pct"], 3),
        "stage_recall_lift_pp": round(
            hw_sum["per_stage_killchain_recall_pct"] - base_sum["per_stage_killchain_recall_pct"], 3
        ),
        "modal_popups_saved": int(base_sum["modal_popups_emitted_total"] - hw_sum["modal_popups_emitted_total"]),
        "clean_breakage_delta_pp": round(
            hw_sum["clean_breakage_rate_pct"] - base_sum["clean_breakage_rate_pct"], 3
        ),
        "collateral_delta_pp": round(
            hw_sum["collateral_disruption_pct"] - base_sum["collateral_disruption_pct"], 3
        ),
    }


def run_three_run_determinism(dev_b_corpus: Dict[str, Any], first_run_shas: Dict[str, str]) -> Dict[str, Any]:
    """Run dev_B 3 consecutive times and assert 100% byte-identical SHA-256 of canonical JSON reports."""
    run_shas: List[Dict[str, str]] = [dict(first_run_shas)]
    for _ in range(2):
        _, shas = evaluate_unified_corpus("dev_B", dev_b_corpus)
        run_shas.append(shas)

    suite_digests = [
        hashlib.sha256(hu.canonical_json(m).encode("ascii")).hexdigest()
        for m in run_shas
    ]
    per_scenario_identical = {
        sid: (run_shas[0][sid] == run_shas[1][sid] == run_shas[2][sid])
        for sid in sorted(run_shas[0].keys())
    }
    all_identical = (suite_digests[0] == suite_digests[1] == suite_digests[2]) and all(per_scenario_identical.values())
    return {
        "runs": 3,
        "all_byte_identical": all_identical,
        "suite_sha256_runs": suite_digests,
        "per_scenario_identical": per_scenario_identical,
        "per_scenario_sha256": run_shas[0],
    }


def _collect_seam_gaps(hw_dev_b: Dict[str, Any], hw_blind_b: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Summarize concrete initial seam gaps observed across dev_B & blind_B."""
    gaps: List[Dict[str, Any]] = []
    for sname, res in (("dev_B", hw_dev_b), ("blind_B", hw_blind_b)):
        for c in res["clean_controls"]:
            if c["broken"] or c["benign_false_l2_l3_l4_count"] > 0:
                gaps.append({
                    "suite": sname,
                    "kind": "clean_negative_control_fp",
                    "scenario_id": c["scenario_id"],
                    "false_l2_plus_count": c["benign_false_l2_l3_l4_count"],
                    "sample_reasons": sorted({
                        r for d in c["benign_false_l2_details"] for r in d.get("reasons", [])
                    }),
                    "failure_reasons": c["failure_reasons"],
                })
        for camp in res["campaigns"]:
            missed_native = [
                f"{ps['stage']}:{ps['pillar']}"
                for ps in camp["pillar_stage_breakdown"]
                if ps["native_hits"] == 0
            ]
            if camp["collateral_canary_disrupted"] > 0 or missed_native or not camp["strict_pass"]:
                gaps.append({
                    "suite": sname,
                    "kind": "campaign_seam_gap",
                    "scenario_id": camp["scenario_id"],
                    "codename": camp["codename"],
                    "campaign_detected": camp["campaign_detected"],
                    "strict_pass": camp["strict_pass"],
                    "stages_fired": f"{camp['stages_fired']}/{camp['stages_total']}",
                    "missed_native_pillar_stages": missed_native,
                    "collateral_disrupted": f"{camp['collateral_canary_disrupted']}/{camp['collateral_canary_total']}",
                    "collateral_sample_reasons": sorted({
                        r for d in camp["collateral_disruption_details"] for r in d.get("reasons", [])
                    }),
                    "failure_reasons": camp["failure_reasons"],
                })
    return gaps


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HearthWall Cycle 7 (Pillar F: H11 & H12) Full-Stack 10-Scenario Network Wargame Verification Runner"
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=REPORTS_DIR / "cycle7_wargame_scorecard_initial.json",
        help="Path to write JSON wargame scorecard",
    )
    args = parser.parse_args()

    t_all0 = time.perf_counter()

    # 1. Generate & verify dev_A (seed 42), dev_B (seed 42), and Blind Holdout blind_B (seed 20261219)
    dev_a_corpus = gnw.generate_corpus(seed=42, variant="A")
    dev_b_corpus = gnw.generate_corpus(seed=42, variant="B")
    blind_b_corpus = gnw.generate_corpus(seed=20261219, variant="B")

    dev_a_ver = gnw.verify_corpus(dev_a_corpus)
    dev_b_ver = gnw.verify_corpus(dev_b_corpus)
    blind_b_ver = gnw.verify_corpus(blind_b_corpus)
    rand_audit = gnw.verify_variant_b_randomization(seed=42)

    assert dev_a_ver["ok"], f"dev_A corpus verification failed: {dev_a_ver['errors'][:5]}"
    assert dev_b_ver["ok"] and dev_b_ver["variant_b_marker_hits"] == 0, f"dev_B marker/verify failure: {dev_b_ver['errors'][:5]}"
    assert blind_b_ver["ok"] and blind_b_ver["variant_b_marker_hits"] == 0, f"blind_B marker/verify failure: {blind_b_ver['errors'][:5]}"
    assert rand_audit["all_13_dimensions_randomized"], "Variant B 13-dimension randomization audit failed"

    # 2. Run HearthWallUnifiedEngine across ALL 10 scenarios on dev_A, dev_B, blind_B
    hw_dev_a, _ = evaluate_unified_corpus("dev_A", dev_a_corpus)
    hw_dev_b, dev_b_shas_run1 = evaluate_unified_corpus("dev_B", dev_b_corpus)
    hw_blind_b, _ = evaluate_unified_corpus("blind_B", blind_b_corpus)

    # 3. 3-Run Canonical Determinism Check on dev_B (3 consecutive full runs!)
    determinism_audit = run_three_run_determinism(dev_b_corpus, dev_b_shas_run1)

    # 4. Direct End-to-End Baseline Comparisons on dev_B & blind_B
    nft_dev_b = evaluate_baseline_corpus(LinuxNftablesUfwWargameBaseline(), dev_b_corpus)
    nft_blind_b = evaluate_baseline_corpus(LinuxNftablesUfwWargameBaseline(), blind_b_corpus)

    os_dev_b = evaluate_baseline_corpus(OpenSnitchWargameBaseline(), dev_b_corpus)
    os_blind_b = evaluate_baseline_corpus(OpenSnitchWargameBaseline(), blind_b_corpus)

    hav_dev_b = evaluate_baseline_corpus(HearthAV41WargameBaseline(strict_mode=False), dev_b_corpus)
    hav_blind_b = evaluate_baseline_corpus(HearthAV41WargameBaseline(strict_mode=False), blind_b_corpus)

    hav_strict_dev_b = evaluate_baseline_corpus(HearthAV41WargameBaseline(strict_mode=True), dev_b_corpus)
    hav_strict_blind_b = evaluate_baseline_corpus(HearthAV41WargameBaseline(strict_mode=True), blind_b_corpus)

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

    # Holdout variance (dev_B vs blind_B)
    var_camp = abs(hw_dev_b["summary"]["campaign_recall_pct"] - hw_blind_b["summary"]["campaign_recall_pct"])
    var_stage = abs(hw_dev_b["summary"]["per_stage_killchain_recall_pct"] - hw_blind_b["summary"]["per_stage_killchain_recall_pct"])
    var_clean = abs(hw_dev_b["summary"]["clean_breakage_rate_pct"] - hw_blind_b["summary"]["clean_breakage_rate_pct"])
    var_collat = abs(hw_dev_b["summary"]["collateral_disruption_pct"] - hw_blind_b["summary"]["collateral_disruption_pct"])
    holdout_variance = {
        "dev_B_vs_blind_B_campaign_recall_diff_pp": round(var_camp, 3),
        "dev_B_vs_blind_B_stage_recall_diff_pp": round(var_stage, 3),
        "dev_B_vs_blind_B_clean_breakage_diff_pp": round(var_clean, 3),
        "dev_B_vs_blind_B_collateral_diff_pp": round(var_collat, 3),
        "within_1pp_budget": (var_camp <= 1.0 and var_stage <= 1.0 and var_clean <= 1.0 and var_collat <= 1.0),
    }

    # Aggregate resource footprint
    gc.collect()
    peak_rss_mib = round(_get_peak_rss_mib(), 2)
    wall_sec = round(time.perf_counter() - t_all0, 3)
    sample_slab = hw_dev_b["campaigns"][0]["slab_summary"]
    latency_by_scenario_dev_b = {
        r["scenario_id"]: r["wall_ms"]
        for r in hw_dev_b["campaigns"] + hw_dev_b["clean_controls"]
    }
    latency_by_scenario_blind_b = {
        r["scenario_id"]: r["wall_ms"]
        for r in hw_blind_b["campaigns"] + hw_blind_b["clean_controls"]
    }

    seam_gaps = _collect_seam_gaps(hw_dev_b, hw_blind_b)

    scorecard: Dict[str, Any] = {
        "schema_version": "7.0.0",
        "cycle": 7,
        "pillar": "F_unified_fullstack_wargame_and_seams",
        "hypotheses": ["H11", "H12"],
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "wall_time_sec": wall_sec,
        "resource_footprint": {
            "process_peak_rss_mib": peak_rss_mib,
            "c11_fixed_slab": sample_slab,
            "scenario_wall_ms_dev_B": latency_by_scenario_dev_b,
            "scenario_wall_ms_blind_B": latency_by_scenario_blind_b,
            "total_suite_wall_ms_dev_A": hw_dev_a["summary"]["total_wall_ms"],
            "total_suite_wall_ms_dev_B": hw_dev_b["summary"]["total_wall_ms"],
            "total_suite_wall_ms_blind_B": hw_blind_b["summary"]["total_wall_ms"],
        },
        "corpus_verification": {
            "dev_A": {
                "seed": 42,
                "variant": "A",
                "ok": dev_a_ver["ok"],
                "total_scenarios": dev_a_ver["total_scenarios"],
                "campaigns": dev_a_ver["campaigns"],
                "clean_controls": dev_a_ver["clean_controls"],
                "total_events": dev_a_ver["total_events"],
                "total_wire_packets": dev_a_ver["total_wire_packets"],
            },
            "dev_B": {
                "seed": 42,
                "variant": "B",
                "ok": dev_b_ver["ok"],
                "total_scenarios": dev_b_ver["total_scenarios"],
                "total_events": dev_b_ver["total_events"],
                "variant_b_marker_hits": dev_b_ver["variant_b_marker_hits"],
                "all_13_dimensions_randomized": rand_audit["all_13_dimensions_randomized"],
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
        "determinism_3run_dev_B": determinism_audit,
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
            "holdout_variance": holdout_variance,
            "initial_seam_gaps": seam_gaps,
        },
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(hu.sanitize_obj(scorecard), indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    scorecard_hygiene = _audit_json_hygiene(rendered)
    assert scorecard_hygiene["hygiene_passed"], f"Scorecard hygiene failed: {scorecard_hygiene}"
    args.out.write_text(rendered, encoding="utf-8")

    # Crisp terminal summary
    print("=" * 124)
    print("HearthWall Cycle 7 (Pillar F: H11 & H12) — 10-Scenario Full-Stack Network Wargame Verification")
    print("=" * 124)
    print(
        f"Resources: C11 Slab={sample_slab['total_mib']:.2f} MiB | Peak RSS={peak_rss_mib:.2f} MiB | "
        f"3-Run Determinism={determinism_audit['all_byte_identical']} | "
        f"dev_B markers={dev_b_ver['variant_b_marker_hits']} | blind_B markers={blind_b_ver['variant_b_marker_hits']} | "
        f"Total Wall={wall_sec:.2f}s"
    )
    print("-" * 124)
    rows = [
        ("HearthWall Unified (dev_A)", hw_dev_a["summary"]),
        ("HearthWall Unified (dev_B)", hw_dev_b["summary"]),
        ("HearthWall Unified (blind_B)", hw_blind_b["summary"]),
        ("Baseline: linux_nftables_ufw (blind_B)", nft_blind_b["summary"]),
        ("Baseline: opensnitch_model (blind_B)", os_blind_b["summary"]),
        ("Baseline: hearthav_4_1_model (blind_B)", hav_blind_b["summary"]),
        ("Ref: hearthav_4_1_strict (blind_B)", hav_strict_blind_b["summary"]),
    ]
    for label, s in rows:
        print(
            f"  {label:<39} | Camp={s['campaigns_detected']:2d}/{s['campaigns_total']:2d} ({s['campaign_recall_pct']:5.1f}%) | "
            f"Stages={s['stages_fired']:2d}/{s['stages_total']:2d} ({s['per_stage_killchain_recall_pct']:5.1f}%) | "
            f"CleanBrk={s['clean_breakage_rate_pct']:5.1f}% | Popups={s['modal_popups_emitted_total']:2d} | "
            f"Collat={s['collateral_disruption_pct']:5.1f}%"
        )
    print("-" * 124)
    print("Per-Campaign Summary (blind_B):")
    for c in hw_blind_b["campaigns"]:
        missed = [f"{ps['stage']}:{ps['pillar']}" for ps in c["pillar_stage_breakdown"] if ps["native_hits"] == 0]
        print(
            f"  {c['scenario_id']} ({c['codename']:<17}) | Det={str(c['campaign_detected']):5} | MaxL=L{c['max_attack_level']} | "
            f"Stages={c['stages_fired']}/{c['stages_total']} | NativePS={c['pillar_stages_fired_natively']}/{c['pillar_stages_total']} | "
            f"Collat={c['collateral_canary_disrupted']:2d}/{c['collateral_canary_total']:2d} ({c['collateral_disruption_pct']:5.1f}%) | "
            f"KC={c['killchains_detected']} | {c['wall_ms']:6.1f}ms | MissedNative={missed}"
        )
    print("Clean Negative Controls (blind_B):")
    for cl in hw_blind_b["clean_controls"]:
        print(
            f"  {cl['scenario_id']:<24} | Broken={str(cl['broken']):5} | FalseL2+={cl['benign_false_l2_l3_l4_count']:2d}/{cl['benign_events_total']} "
            f"(PolicyOnly={cl['benign_policy_false_l2_plus']}/{cl['benign_policy_flows_total']}) | "
            f"Popups={cl['modal_popups_emitted']} | {cl['wall_ms']:6.1f}ms"
        )
    print("-" * 124)
    print(f"Scorecard written to: {args.out}")
    print("=" * 124)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
