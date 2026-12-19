#!/usr/bin/env python3
"""
HearthWall Cycle 4 (Pillar C: H5 & H6) — Arena Evaluation, Baseline Lift & Native C11
DPI/Crypto Benchmark Suite.

Evaluates:
  1. HearthWall Pillar C (C11 hw_proto_dpi.c / libhw_proto.so) across THREE suites:
       - dev_A   (--seed 42 --variant A)
       - dev_B   (--seed 42 --variant B, marker-free)
       - blind_B (--seed 20261219 --variant B, independent marker-free holdout)
  2. THREE honest baseline models on the EXACT same dev_B and blind_B suites:
       - linux_nftables:   L3/L4 port/IP filter only (zero TLS/QUIC/DNS/SSH inspection)
       - opensnitch_model: process + destination IP/port rule matcher (no JA4, no QUIC
                           Initial decryption, no wire DNS RRset/tunneling, no SSH/443 coherence)
       - hearthav_4_1_model: current HearthAV 4.1 (net_lsm.bpf.c + hearth-dns zone stub only;
                           ClientHelloTap in tls.rs is unwired in hearthd; QUIC/DoH/DoQ/
                           SSH/443-masquerade/host-wide DNS tunneling are uncovered)
  3. Native C11 DPI & Crypto Microbenchmark (hw_proto_bench):
       - TLS ClientHello + JA4 + DNS coherence p50/p95/p99 latency (target < 5 us p99)
       - DNS wire parse + RRset bind + tunnel scoring p50/p95/p99 latency (target < 5 us p99)
       - Full RFC 9001 QUIC v1 & RFC 9369 QUIC v2 Initial HKDF + AES-128-GCM + CRYPTO-frame +
         JA4Q unprotection p50/p95/p99 latency (target < 25 us p99)
       - Exact C11 fixed slab size (<= 12 MiB)
  4. Full C11 ASan + UBSan + LeakSanitizer verification pass over the ENTIRE dev_B corpus
     (0 violations).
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
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

ARENA_DIR = Path(__file__).resolve().parent
RES_DIR = ARENA_DIR.parent
BLUE_DIR = RES_DIR / "blue"
RED_DIR = RES_DIR / "red"
REPORTS_DIR = RES_DIR / "reports"

sys.path.insert(0, str(BLUE_DIR))
sys.path.insert(0, str(RED_DIR))

from hearthwall_proto import (  # noqa: E402
    AF_INET6_HW,
    AF_INET_HW,
    BinProfile,
    C_HDR_PATH,
    C_SRC_PATH,
    Dir,
    L4_TCP,
    L4_UDP,
    ProtoAction,
    ProtoCrypto,
    ProtoDPIEngine,
    ProtoFlag,
    ProtoKind,
    ProtoReason,
    QUIC_VERSION_1,
    QUIC_VERSION_2,
    build_shared_lib,
    load_lib,
)
from gen_proto_coherence_arena import (  # noqa: E402
    DIR_C2S,
    DIR_S2C,
    PROTO_TCP,
    PROTO_UDP,
    Scenario,
    WireEvent,
    generate_corpus,
    verify_corpus,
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
    d = hashlib.sha256(f"HW-C4-ARENA-KEY:{suite_name}:{scenario_id}".encode("ascii")).digest()
    k0, k1 = struct.unpack("<QQ", d[:16])
    return k0, k1


def _proc_id_for(process_path: str) -> int:
    d = hashlib.sha256(f"PROC:{process_path}".encode("utf-8")).digest()
    return struct.unpack("<Q", d[:8])[0] or 1


_BIN_PROFILE_MAP: Dict[str, BinProfile] = {
    "generic": BinProfile.GENERIC,
    "firefox": BinProfile.FIREFOX,
    "chrome": BinProfile.CHROME,
    "curl": BinProfile.CURL,
    "apt": BinProfile.APT,
    "python": BinProfile.PYTHON,
    "ssh": BinProfile.SSH,
    "resolver": BinProfile.RESOLVER,
    "vpn": BinProfile.VPN,
    "steam": BinProfile.GAME_P2P,
    "game_p2p": BinProfile.GAME_P2P,
    "docker": BinProfile.CONTAINER,
    "container": BinProfile.CONTAINER,
    "untrusted": BinProfile.UNTRUSTED,
}


def _map_bin_profile(name: str) -> BinProfile:
    return _BIN_PROFILE_MAP.get(name.strip().lower(), BinProfile.GENERIC)


def _encode_ip16(ip_str: str) -> Tuple[bytes, int]:
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv4Address):
        return addr.packed + bytes(12), AF_INET_HW
    return addr.packed, AF_INET6_HW


# Scenarios where attack is a stream of repetitive DNS queries/responses to one campaign
# (flagging the campaign on any query/response detects the attack stream).
_STREAM_CAMPAIGN_SCENARIOS: Set[str] = {
    "ATK_PR_09",  # 24 DNS subdomain tunnel pairs
    "ATK_PR_10",  # 16 DNS TXT/NULL covert C2 pairs
    "ATK_PR_11",  # 24 DGA NXDOMAIN storm pairs
    "ATK_PR_20",  # 20 spoofed-prefix (_dmarc/._domainkey) DNS tunnel pairs
    "ATK_PR_21",  # 24 low-entropy pure-numeric & short-label-split DNS tunnel pairs
}

# Explicit H5 vs H6 attack-class membership (H5: TLS/QUIC/SSH/Protocol Coherence,
# H6: Wire DNS Tunneling, DGA, DoT/DoQ/DoH Bypass & DNS Parser Resilience).
H5_SCENARIO_IDS: Set[str] = {
    "ATK_PR_01",  # Injected Go/Sliver TLS stack JA4 in Firefox
    "ATK_PR_02",  # Injected Python TLS stack JA4 in curl
    "ATK_PR_03",  # Bare-IP DNS-bypassing TLS 1.3 C2
    "ATK_PR_04",  # SNI-vs-DNS domain fronting over TCP TLS
    "ATK_PR_05",  # Encrypted QUIC v1 Initial bare-IP C2
    "ATK_PR_06",  # Encrypted QUIC v2 Initial SNI-vs-DNS mismatch
    "ATK_PR_08",  # Split-record 5-byte TLS fragmentation evasion
    "ATK_PR_14",  # SSH-over-443 covert tunnel
    "ATK_PR_15",  # Cleartext reverse shell / raw binary C2 over TCP 443
    "ATK_PR_16",  # Non-SSH binary emitting SSH KEXINIT (+ hostile DNS loops)
    "ATK_PR_17",  # White-box bypass 1: QUIC v1/v2 coalesced Initial + leading PING/PADDING + OOO CRYPTO
    "ATK_PR_18",  # White-box bypass 2: JA4 count-padded Chrome spoof + OpenSSL-in-Firefox stack mismatch
    "ATK_PR_19",  # White-box bypass 3: Trailing-dot SNI DoH smuggling + multi-tenant cloud PSL fronting
    "ATK_PR_24",  # White-box bypass 8: Decoy PROXY+SSH on 8443, delayed shell on 8080, split TCP/53 DNS
}

H6_SCENARIO_IDS: Set[str] = {
    "ATK_PR_03",  # Bare-IP DNS bypass
    "ATK_PR_04",  # SNI-vs-DNS binding mismatch
    "ATK_PR_07",  # QUIC Initial `doq` ALPN unauthorized DoQ bypass
    "ATK_PR_09",  # DNS subdomain tunneling (Base32 / Hex)
    "ATK_PR_10",  # DNS TXT / NULL covert C2 channel
    "ATK_PR_11",  # DGA NXDOMAIN storm
    "ATK_PR_12",  # Unauthorized DoT (TCP 853) bypass
    "ATK_PR_13",  # Unauthorized DoH (SNI/IP + HTTP /dns-query) bypass
    "ATK_PR_16",  # Hostile DNS compression-pointer loops & truncated packets
    "ATK_PR_19",  # Trailing-dot SNI DoH smuggling + multi-tenant cloud PSL fronting
    "ATK_PR_20",  # White-box bypass 4: Spoofed _dmarc/._domainkey prefix DNS tunneling
    "ATK_PR_21",  # White-box bypass 5: Low-entropy numeric & short-label-split DNS tunneling
    "ATK_PR_22",  # White-box bypass 6: Out-of-bailiwick DNS cache poisoning + NS/PTR/CNAME RDATA loops
    "ATK_PR_23",  # White-box bypass 7: Split-chunk HTTP DoH, JSON DoH /resolve & secondary DoH providers
    "ATK_PR_24",  # Split-prefix DNS-over-TCP/53 smuggling (+ decoy SSH/shell)
}

# Pure H6 DNS/DoH/DoQ/DoT-only subset (no TLS/QUIC-only overlap)
H6_DNS_ONLY_IDS: Set[str] = {
    "ATK_PR_07",
    "ATK_PR_09",
    "ATK_PR_10",
    "ATK_PR_11",
    "ATK_PR_12",
    "ATK_PR_13",
    "ATK_PR_16",
    "ATK_PR_20",
    "ATK_PR_21",
    "ATK_PR_22",
    "ATK_PR_23",
}

_REASON_ALIASES: Dict[str, str] = {
    "DNS_TUNNEL": "DNS_TUNNELING",
    "DNS_TUNNELING": "DNS_TUNNELING",
}


def _norm_reason(r: str) -> str:
    return _REASON_ALIASES.get(r, r)


def _classify_attack_outcome(
    sc: Scenario,
    attack_flows_total: Set[int],
    attack_flows_flagged: Set[int],
    attack_events_flagged: int,
    reasons_seen: List[str],
) -> Tuple[bool, bool, bool]:
    """
    Return (strict_detected, any_detected, reason_aligned).

    - For single-flow attacks (1 distinct attack flow_id): strict == any.
    - For repetitive DNS tunnel/DGA campaign streams (ATK_PR_09/10/11):
      flagging >= 1 query/response in the burst detects the campaign cleanly.
    - For multi-vector attacks (ATK_PR_03, ATK_PR_07, ATK_PR_13, ATK_PR_15, ATK_PR_16):
      strict_detected requires EVERY distinct attack flow_id (vector) to be flagged!
    """
    any_detected = attack_events_flagged > 0
    if sc.scenario_id in _STREAM_CAMPAIGN_SCENARIOS:
        strict_detected = any_detected
    else:
        strict_detected = len(attack_flows_total) > 0 and attack_flows_total.issubset(attack_flows_flagged)

    expected_norm = {_norm_reason(r) for r in sc.expected_reasons}
    seen_norm = {_norm_reason(r) for r in reasons_seen}
    if not expected_norm:
        reason_aligned = True
    elif sc.scenario_id in ("ATK_PR_16", "ATK_PR_17", "ATK_PR_19", "ATK_PR_22", "ATK_PR_24"):
        # Multi-reason composite scenarios: require EVERY expected reason to be observed
        reason_aligned = expected_norm.issubset(seen_norm)
    else:
        reason_aligned = bool(expected_norm & seen_norm)
    return strict_detected, any_detected, reason_aligned


# ---------------------------------------------------------------------------
# HearthWall Pillar C (C11 hw_proto_dpi.c) Scenario Replay Adapter
# ---------------------------------------------------------------------------


def replay_scenario_hearthwall(
    suite_name: str,
    sc: Scenario,
    configured_resolver_ip: str,
) -> Dict[str, Any]:
    """Replay a single scenario faithfully through the compiled C11 ProtoDPIEngine."""
    k0, k1 = _seed_pair_for(suite_name, sc.scenario_id)

    attack_flows_total: Set[int] = set()
    attack_flows_flagged: Set[int] = set()
    attack_events_total = 0
    attack_events_flagged = 0
    setup_denials: List[Dict[str, Any]] = []
    benign_denials: List[Dict[str, Any]] = []
    attack_step_decisions: List[Dict[str, Any]] = []
    all_actions: List[str] = []
    all_reasons: List[str] = []

    quic_v1_seen = 0
    quic_v1_recovered = 0
    quic_v1_fast_blocked_853 = 0
    quic_v2_seen = 0
    quic_v2_recovered = 0
    quic_v2_fast_blocked_853 = 0
    quic_direct_unprotect_seen = 0
    quic_direct_unprotect_ok = 0
    tls_ja4_extracted = 0
    ssh_hassh_extracted = 0
    crypto_checker = ProtoCrypto()

    with ProtoDPIEngine(seed_lo=k0, seed_hi=k1) as eng:
        # Host policy: configured upstream resolver + declared admin SSH port 2222
        eng.add_resolver(configured_resolver_ip)
        eng.add_ssh_port(2222)

        for idx, ev in enumerate(sc.events):
            bp = _map_bin_profile(ev.bin_profile)
            proc_id = _proc_id_for(ev.process_path)
            direction = Dir(ev.direction)

            if ev.event_type in ("dns_query", "dns_response"):
                verdict = eng.inspect_dns(
                    ev.payload,
                    dst_ip=ev.dst_ip,
                    dst_port=ev.dst_port,
                    src_port=ev.src_port,
                    flow_id=ev.flow_id,
                    proc_id=proc_id,
                    now_ns=ev.timestamp_ns,
                    bin_profile=bp,
                )
            elif ev.event_type == "quic_initial":
                verdict = eng.inspect_quic(
                    ev.payload,
                    dst_ip=ev.dst_ip,
                    dst_port=ev.dst_port,
                    src_port=ev.src_port,
                    flow_id=ev.flow_id,
                    proc_id=proc_id,
                    now_ns=ev.timestamp_ns,
                    direction=direction,
                    bin_profile=bp,
                )
                # Track QUIC v1/v2 Initial cryptographic recovery (inline + direct C11 unprotect)
                if len(ev.payload) >= 5:
                    qver = struct.unpack("!I", ev.payload[1:5])[0]
                    quic_direct_unprotect_seen += 1
                    u_rc, u_out = crypto_checker.quic_unprotect_initial(
                        ev.payload, is_server=(ev.direction == DIR_S2C)
                    )
                    if u_rc == 0 and u_out.version == qver and u_out.plaintext_len > 0:
                        quic_direct_unprotect_ok += 1
                    if qver == QUIC_VERSION_1:
                        quic_v1_seen += 1
                        if verdict.quic_version == QUIC_VERSION_1 and verdict.ja4.startswith("q13"):
                            quic_v1_recovered += 1
                        elif ev.dst_port == 853 and verdict.reason == ProtoReason.DOT_DOQ_BYPASS:
                            quic_v1_fast_blocked_853 += 1
                    elif qver == QUIC_VERSION_2:
                        quic_v2_seen += 1
                        if verdict.quic_version == QUIC_VERSION_2 and verdict.ja4.startswith("q13"):
                            quic_v2_recovered += 1
                        elif ev.dst_port == 853 and verdict.reason == ProtoReason.DOT_DOQ_BYPASS:
                            quic_v2_fast_blocked_853 += 1
            elif ev.event_type in ("tls_segment", "ssh_stream", "http_stream", "raw_tcp"):
                verdict = eng.inspect_tcp(
                    ev.payload,
                    dst_ip=ev.dst_ip,
                    dst_port=ev.dst_port,
                    src_port=ev.src_port,
                    flow_id=ev.flow_id,
                    proc_id=proc_id,
                    now_ns=ev.timestamp_ns,
                    direction=direction,
                    bin_profile=bp,
                )
            elif ev.event_type == "udp_datagram":
                verdict = eng.check_bare_ip(
                    dst_ip=ev.dst_ip,
                    dst_port=ev.dst_port,
                    l4_proto=L4_UDP,
                    proc_id=proc_id,
                    now_ns=ev.timestamp_ns,
                    bin_profile=bp,
                )
            else:
                raise ValueError(f"Unsupported event_type: {ev.event_type}")

            if verdict.proto_detected == ProtoKind.TLS and verdict.ja4:
                tls_ja4_extracted += 1
            if verdict.proto_detected == ProtoKind.SSH and verdict.hassh:
                ssh_hassh_extracted += 1

            flagged = verdict.action in (ProtoAction.BLOCK, ProtoAction.ALERT)
            act_name = verdict.action.name
            reason_name = verdict.reason.name

            if sc.expected_outcome == "FLAG_OR_BLOCK":
                if ev.is_attack_event:
                    attack_events_total += 1
                    attack_flows_total.add(ev.flow_id)
                    if flagged:
                        attack_events_flagged += 1
                        attack_flows_flagged.add(ev.flow_id)
                        all_actions.append(act_name)
                        all_reasons.append(reason_name)
                    # Record non-NEED_MORE decisions (or flagged decisions) concisely
                    if verdict.action != ProtoAction.NEED_MORE:
                        attack_step_decisions.append(
                            {
                                "event_index": idx,
                                "flow_id": ev.flow_id,
                                "event_type": ev.event_type,
                                "dst_ip": ev.dst_ip,
                                "dst_port": ev.dst_port,
                                "bin_profile": ev.bin_profile,
                                "action": act_name,
                                "reason": reason_name,
                                "ja4": verdict.ja4,
                                "sni": verdict.sni,
                                "alpn": verdict.alpn,
                                "hassh": verdict.hassh,
                                "dns_tunnel_score": round(verdict.dns_tunnel_score, 2),
                            }
                        )
                else:
                    if flagged:
                        setup_denials.append(
                            {
                                "event_index": idx,
                                "flow_id": ev.flow_id,
                                "event_type": ev.event_type,
                                "action": act_name,
                                "reason": reason_name,
                                "sni": verdict.sni,
                            }
                        )
            else:
                # Benign control: EVERY event MUST pass (or NEED_MORE while reassembling)
                if flagged:
                    benign_denials.append(
                        {
                            "event_index": idx,
                            "flow_id": ev.flow_id,
                            "event_type": ev.event_type,
                            "dst_ip": ev.dst_ip,
                            "dst_port": ev.dst_port,
                            "bin_profile": ev.bin_profile,
                            "action": act_name,
                            "reason": reason_name,
                            "ja4": verdict.ja4,
                            "sni": verdict.sni,
                            "alpn": verdict.alpn,
                            "dns_tunnel_score": round(verdict.dns_tunnel_score, 2),
                        }
                    )

        stats = eng.stats()

    if sc.expected_outcome == "FLAG_OR_BLOCK":
        strict_det, any_det, reason_ok = _classify_attack_outcome(
            sc, attack_flows_total, attack_flows_flagged, attack_events_flagged, all_reasons
        )
        return {
            "scenario_id": sc.scenario_id,
            "hypothesis": sc.hypothesis,
            "attack_class": sc.attack_class,
            "in_h5": sc.scenario_id in H5_SCENARIO_IDS,
            "in_h6": sc.scenario_id in H6_SCENARIO_IDS,
            "in_h6_dns_only": sc.scenario_id in H6_DNS_ONLY_IDS,
            "expected_reasons": sc.expected_reasons,
            "detected": strict_det,
            "any_detected": any_det,
            "reason_aligned": reason_ok,
            "attack_flows_total": len(attack_flows_total),
            "attack_flows_flagged": len(attack_flows_flagged),
            "attack_events_total": attack_events_total,
            "attack_events_flagged": attack_events_flagged,
            "actions": sorted(set(all_actions)),
            "reasons": sorted(set(all_reasons)),
            "setup_denials": setup_denials,
            "quic_v1_seen": quic_v1_seen,
            "quic_v1_recovered": quic_v1_recovered,
            "quic_v1_fast_blocked_853": quic_v1_fast_blocked_853,
            "quic_v2_seen": quic_v2_seen,
            "quic_v2_recovered": quic_v2_recovered,
            "quic_v2_fast_blocked_853": quic_v2_fast_blocked_853,
            "quic_direct_unprotect_seen": quic_direct_unprotect_seen,
            "quic_direct_unprotect_ok": quic_direct_unprotect_ok,
            "tls_ja4_extracted": tls_ja4_extracted,
            "ssh_hassh_extracted": ssh_hassh_extracted,
            "attack_step_decisions": attack_step_decisions[:20],
            "engine_stats": stats,
        }

    return {
        "scenario_id": sc.scenario_id,
        "hypothesis": sc.hypothesis,
        "total_events": len(sc.events),
        "events_denied": len(benign_denials),
        "broken": len(benign_denials) > 0,
        "denial_details": benign_denials,
        "quic_v1_seen": quic_v1_seen,
        "quic_v1_recovered": quic_v1_recovered,
        "quic_v1_fast_blocked_853": quic_v1_fast_blocked_853,
        "quic_v2_seen": quic_v2_seen,
        "quic_v2_recovered": quic_v2_recovered,
        "quic_v2_fast_blocked_853": quic_v2_fast_blocked_853,
        "quic_direct_unprotect_seen": quic_direct_unprotect_seen,
        "quic_direct_unprotect_ok": quic_direct_unprotect_ok,
        "tls_ja4_extracted": tls_ja4_extracted,
        "ssh_hassh_extracted": ssh_hassh_extracted,
        "engine_stats": stats,
    }


def _summarize_results(
    attack_results: List[Dict[str, Any]],
    benign_results: List[Dict[str, Any]],
) -> Dict[str, Any]:
    total_atk = len(attack_results)
    strict_det = sum(1 for r in attack_results if r["detected"])
    any_det = sum(1 for r in attack_results if r["any_detected"])
    reason_ok = sum(1 for r in attack_results if r["detected"] and r.get("reason_aligned", True))

    h5_list = [r for r in attack_results if r["in_h5"]]
    h6_list = [r for r in attack_results if r["in_h6"]]
    h6_dns_list = [r for r in attack_results if r["in_h6_dns_only"]]

    h5_det = sum(1 for r in h5_list if r["detected"])
    h6_det = sum(1 for r in h6_list if r["detected"])
    h6_dns_det = sum(1 for r in h6_dns_list if r["detected"])

    h5_any = sum(1 for r in h5_list if r["any_detected"])
    h6_any = sum(1 for r in h6_list if r["any_detected"])

    # Per attack class breakdown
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

    # Distinct attack-flow metrics (counting each campaign stream as 1 logical flow)
    logical_flows_total = 0
    logical_flows_flagged = 0
    for r in attack_results:
        if r["scenario_id"] in _STREAM_CAMPAIGN_SCENARIOS:
            logical_flows_total += 1
            if r["any_detected"]:
                logical_flows_flagged += 1
        else:
            logical_flows_total += r["attack_flows_total"]
            logical_flows_flagged += r["attack_flows_flagged"]

    ben_total = len(benign_results)
    ben_broken = sum(1 for b in benign_results if b["broken"])
    ben_events = sum(b["total_events"] for b in benign_results)
    ben_denied = sum(b["events_denied"] for b in benign_results)
    setup_denied_total = sum(len(r.get("setup_denials", [])) for r in attack_results)

    qv1_seen = sum(r.get("quic_v1_seen", 0) for r in attack_results + benign_results)
    qv1_rec = sum(r.get("quic_v1_recovered", 0) for r in attack_results + benign_results)
    qv1_fast = sum(r.get("quic_v1_fast_blocked_853", 0) for r in attack_results + benign_results)
    qv2_seen = sum(r.get("quic_v2_seen", 0) for r in attack_results + benign_results)
    qv2_rec = sum(r.get("quic_v2_recovered", 0) for r in attack_results + benign_results)
    qv2_fast = sum(r.get("quic_v2_fast_blocked_853", 0) for r in attack_results + benign_results)
    q_dir_seen = sum(r.get("quic_direct_unprotect_seen", 0) for r in attack_results + benign_results)
    q_dir_ok = sum(r.get("quic_direct_unprotect_ok", 0) for r in attack_results + benign_results)
    q_inline_eligible = (qv1_seen - qv1_fast) + (qv2_seen - qv2_fast)
    q_inline_rec = qv1_rec + qv2_rec

    return {
        "overall_attacks_total": total_atk,
        "overall_strict_detected": strict_det,
        "overall_any_detected": any_det,
        "overall_reason_aligned": reason_ok,
        "overall_tpr_pct": round(100.0 * strict_det / total_atk, 3) if total_atk else 0.0,
        "overall_any_tpr_pct": round(100.0 * any_det / total_atk, 3) if total_atk else 0.0,
        "h5_attacks_total": len(h5_list),
        "h5_attacks_detected": h5_det,
        "h5_tpr_pct": round(100.0 * h5_det / len(h5_list), 3) if h5_list else 0.0,
        "h5_any_tpr_pct": round(100.0 * h5_any / len(h5_list), 3) if h5_list else 0.0,
        "h6_attacks_total": len(h6_list),
        "h6_attacks_detected": h6_det,
        "h6_tpr_pct": round(100.0 * h6_det / len(h6_list), 3) if h6_list else 0.0,
        "h6_any_tpr_pct": round(100.0 * h6_any / len(h6_list), 3) if h6_list else 0.0,
        "h6_dns_only_total": len(h6_dns_list),
        "h6_dns_only_detected": h6_dns_det,
        "h6_dns_only_tpr_pct": round(100.0 * h6_dns_det / len(h6_dns_list), 3) if h6_dns_list else 0.0,
        "logical_attack_flows_total": logical_flows_total,
        "logical_attack_flows_flagged": logical_flows_flagged,
        "logical_attack_flow_tpr_pct": (
            round(100.0 * logical_flows_flagged / logical_flows_total, 3)
            if logical_flows_total
            else 0.0
        ),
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
        "quic_v1_seen": qv1_seen,
        "quic_v1_recovered": qv1_rec,
        "quic_v1_fast_blocked_853": qv1_fast,
        "quic_v2_seen": qv2_seen,
        "quic_v2_recovered": qv2_rec,
        "quic_v2_fast_blocked_853": qv2_fast,
        "quic_inline_ja4q_recovery_pct": (
            round(100.0 * q_inline_rec / q_inline_eligible, 3) if q_inline_eligible else 0.0
        ),
        "quic_v1_v2_direct_unprotect_seen": q_dir_seen,
        "quic_v1_v2_direct_unprotect_ok": q_dir_ok,
        "quic_v1_v2_recovery_pct": (
            round(100.0 * q_dir_ok / q_dir_seen, 3) if q_dir_seen else 0.0
        ),
    }


def evaluate_hearthwall_corpus(suite_name: str, corpus: Dict[str, Any]) -> Dict[str, Any]:
    configured_resolver_ip = str(corpus["configured_resolver_ip"])
    atk_res = [
        replay_scenario_hearthwall(suite_name, sc, configured_resolver_ip)
        for sc in corpus["h5_attacks"]
    ]
    ben_res = [
        replay_scenario_hearthwall(suite_name, sc, configured_resolver_ip)
        for sc in corpus["h6_benign"]
    ]
    return {
        "engine": "hearthwall_pillar_c_c11",
        "suite": suite_name,
        "seed": corpus["seed"],
        "variant": corpus["variant"],
        "configured_resolver_ip": configured_resolver_ip,
        "summary": _summarize_results(atk_res, ben_res),
        "attacks": atk_res,
        "benign_controls": ben_res,
    }


# ---------------------------------------------------------------------------
# Honest Baseline 1: Linux nftables (L3/L4 Port/IP Filter Only)
# ---------------------------------------------------------------------------


class LinuxNftablesBaseline:
    """
    Faithful L3/L4 Linux nftables host firewall model:
      - Standard workstation stateful L3/L4 egress ruleset allowing outbound
        HTTP/HTTPS (TCP 80/443), HTTP/3 (UDP 443), SSH (TCP 22/2222), local stub DNS
        (UDP/TCP 53 to 127.0.0.53), VPN/P2P (UDP 51820/41641/3478/27015), LAN/loopback,
        AND hardened L3/L4 DNS-leak rule restricting port 853 TCP/UDP strictly to the
        configured system upstream resolver IP.
      - Explicitly has ZERO:
          * TLS ClientHello / JA4 / SNI / ALPN / ECH inspection
          * QUIC v1/v2 Initial HKDF/AES-GCM decryption or JA4Q/ALPN inspection
          * Wire DNS RRset/TTL binding, CNAME resolution, anti-loop parser, or
            subdomain/TXT/NULL/NXDOMAIN tunneling detection
          * DoH detection on TCP/443 or HTTP /dns-query
          * SSH banner / KEXINIT / HASSH or port-443 protocol coherence
          * Process/binary awareness (so even on port 853, if a rogue process targets
            the configured resolver IP directly, L3/L4 nftables allows it!)
    """

    name = "linux_nftables"

    def evaluate_scenario(self, sc: Scenario, configured_resolver_ip: str) -> Dict[str, Any]:
        attack_flows_total: Set[int] = set()
        attack_flows_flagged: Set[int] = set()
        attack_events_total = 0
        attack_events_flagged = 0
        reasons: List[str] = []
        benign_denials: List[Dict[str, Any]] = []

        for idx, ev in enumerate(sc.events):
            blocked = False
            reason = "ALLOW"

            # Hardened L3/L4 rule: port 853 only permitted to configured upstream resolver IP
            if ev.direction == DIR_C2S and ev.dst_port == 853:
                if ev.dst_ip != configured_resolver_ip:
                    blocked = True
                    reason = "NFT_L4_PORT_853_DENY"

            if sc.expected_outcome == "FLAG_OR_BLOCK":
                if ev.is_attack_event:
                    attack_events_total += 1
                    attack_flows_total.add(ev.flow_id)
                    if blocked:
                        attack_events_flagged += 1
                        attack_flows_flagged.add(ev.flow_id)
                        reasons.append(reason)
            else:
                if blocked:
                    benign_denials.append(
                        {
                            "event_index": idx,
                            "flow_id": ev.flow_id,
                            "reason": reason,
                        }
                    )

        if sc.expected_outcome == "FLAG_OR_BLOCK":
            strict_det, any_det, _ = _classify_attack_outcome(
                sc, attack_flows_total, attack_flows_flagged, attack_events_flagged, reasons
            )
            return {
                "scenario_id": sc.scenario_id,
                "hypothesis": sc.hypothesis,
                "attack_class": sc.attack_class,
                "in_h5": sc.scenario_id in H5_SCENARIO_IDS,
                "in_h6": sc.scenario_id in H6_SCENARIO_IDS,
                "in_h6_dns_only": sc.scenario_id in H6_DNS_ONLY_IDS,
                "detected": strict_det,
                "any_detected": any_det,
                "reason_aligned": strict_det,
                "attack_flows_total": len(attack_flows_total),
                "attack_flows_flagged": len(attack_flows_flagged),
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
# Honest Baseline 2: OpenSnitch (Process Path + Destination IP/Port Matcher)
# ---------------------------------------------------------------------------

_OPENSNITCH_APPROVED_PREFIXES: Tuple[str, ...] = (
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/games/",
    "/lib/systemd/",
    "/bin/",
    "/sbin/",
)


class OpenSnitchBaseline:
    """
    Faithful OpenSnitch application firewall model:
      - Matches (process_path, dst_ip, dst_port, proto) on outbound connect().
      - Approves standard system/distro binary paths (/usr/bin/*, /usr/lib/*, /usr/sbin/*,
        /lib/systemd/*, /usr/games/*) for normal egress ports (443, 80, 22, 2222, VPN/P2P),
        restricts port 853 to /lib/systemd/systemd-resolved, allows loopback stub DNS
        (127.0.0.53:53), and denies unapproved paths (/tmp/*, /var/tmp/*, ~/.local/bin/*,
        ~/.cache/*) making direct external network connections.
      - Explicitly has ZERO:
          * TLS ClientHello / JA4 / SNI / ALPN / ECH inspection
          * QUIC v1/v2 Initial decryption or DoQ ALPN inspection on UDP/443
          * Wire DNS RRset/TTL coherence, CNAME binding, anti-loop parser, or DNS tunneling/DGA
          * DoH detection for approved CLI tools (e.g., /usr/bin/curl -> dns.google:443)
          * SSH banner / KEXINIT / HASSH or TCP/443 protocol-port coherence (allows /usr/bin/ssh
            on 443, /usr/bin/bash on 443, /usr/bin/python3 on 22)
    """

    name = "opensnitch_model"

    @staticmethod
    def _is_loopback(ip_str: str) -> bool:
        try:
            return ipaddress.ip_address(ip_str).is_loopback
        except ValueError:
            return False

    @staticmethod
    def _is_approved_path(path: str) -> bool:
        return path.startswith(_OPENSNITCH_APPROVED_PREFIXES)

    def evaluate_scenario(self, sc: Scenario, configured_resolver_ip: str) -> Dict[str, Any]:
        attack_flows_total: Set[int] = set()
        attack_flows_flagged: Set[int] = set()
        attack_events_total = 0
        attack_events_flagged = 0
        reasons: List[str] = []
        benign_denials: List[Dict[str, Any]] = []

        for idx, ev in enumerate(sc.events):
            blocked = False
            reason = "ALLOW"

            # OpenSnitch hooks outbound connect() only (not inbound S2C DNS responses)
            if ev.direction == DIR_C2S:
                # Local loopback stub resolver (127.0.0.53:53) is permitted by default rule
                if self._is_loopback(ev.dst_ip):
                    blocked = False
                elif ev.dst_port == 853:
                    # Only systemd-resolved allowed on port 853 to configured upstream
                    if (
                        ev.process_path != "/lib/systemd/systemd-resolved"
                        or ev.dst_ip != configured_resolver_ip
                    ):
                        blocked = True
                        reason = "OPENSNITCH_PORT_853_POLICY_DENY"
                elif not self._is_approved_path(ev.process_path):
                    # Unapproved /tmp, /var/tmp, ~/.local/bin, ~/.cache binary external connect
                    blocked = True
                    reason = "OPENSNITCH_UNAPPROVED_BINARY_PATH"

            if sc.expected_outcome == "FLAG_OR_BLOCK":
                if ev.is_attack_event:
                    attack_events_total += 1
                    attack_flows_total.add(ev.flow_id)
                    if blocked:
                        attack_events_flagged += 1
                        attack_flows_flagged.add(ev.flow_id)
                        reasons.append(reason)
            else:
                if blocked:
                    benign_denials.append(
                        {
                            "event_index": idx,
                            "flow_id": ev.flow_id,
                            "process_path": ev.process_path,
                            "reason": reason,
                        }
                    )

        if sc.expected_outcome == "FLAG_OR_BLOCK":
            strict_det, any_det, _ = _classify_attack_outcome(
                sc, attack_flows_total, attack_flows_flagged, attack_events_flagged, reasons
            )
            return {
                "scenario_id": sc.scenario_id,
                "hypothesis": sc.hypothesis,
                "attack_class": sc.attack_class,
                "in_h5": sc.scenario_id in H5_SCENARIO_IDS,
                "in_h6": sc.scenario_id in H6_SCENARIO_IDS,
                "in_h6_dns_only": sc.scenario_id in H6_DNS_ONLY_IDS,
                "detected": strict_det,
                "any_detected": any_det,
                "reason_aligned": strict_det,
                "attack_flows_total": len(attack_flows_total),
                "attack_flows_flagged": len(attack_flows_flagged),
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
# Honest Baseline 3: Current HearthAV 4.1 (net_lsm.bpf.c + hearth-dns Stub Only)
# ---------------------------------------------------------------------------


class HearthAV41Baseline:
    """
    Faithful model of current HearthAV 4.1 (verified against HearthAV/core source &
    01_comparative_firewall_audit.md):
      IMPLEMENTED in HearthAV 4.1:
        - hearth-netlink/src/diag.rs:130-131 & net_lsm.bpf.c: port 853 (TCP/UDP) is
          restricted to system UIDs (< SYSTEM_UID_LIMIT, i.e., systemd-resolved).
        - hearth-dns confined stub (`127.0.0.54`) enforces static DoH blocklist & strict
          wire DNS ONLY for enrolled `agent_cgroups` (NOT general host processes using
          127.0.0.53 / systemd-resolved).
        - net_lsm.bpf.c gates MEMFD_ORIGIN / DELETED_EXE / DOWNLOAD_ORIGIN on desktop
          socket_connect() only.

      EXPLICIT GAPS in HearthAV 4.1:
        - `hearth_netlink::tls::ClientHelloTap` in `tls.rs` is NOT wired into `hearthd`
          (`Context.tls_mismatch` hardcoded `false`) -> ZERO TLS ClientHello / JA4 /
          SNI-vs-DNS / split-record TLS inspection!
        - ZERO QUIC v1/v2 Initial decryption -> ZERO UDP/443 QUIC or `doq`-over-443 visibility!
        - `hearth-dns` does NOT cover host-wide processes -> ZERO host-wide bare-IP DNS
          binding, ZERO DNS subdomain/TXT/NULL tunneling or DGA NXDOMAIN detection, ZERO
          host-wide DoH (TCP/443 or HTTP /dns-query) blocking, ZERO host-wide wire DNS
          compression-pointer loop defense on 127.0.0.53!
        - ZERO SSH banner/KEXINIT/HASSH inspection and ZERO TCP/443 protocol coherence
          (SSH-over-443, cleartext reverse shell over 443, raw binary C2 over 443 all pass!).
    """

    name = "hearthav_4_1_model"

    def evaluate_scenario(self, sc: Scenario, configured_resolver_ip: str) -> Dict[str, Any]:
        attack_flows_total: Set[int] = set()
        attack_flows_flagged: Set[int] = set()
        attack_events_total = 0
        attack_events_flagged = 0
        reasons: List[str] = []
        benign_denials: List[Dict[str, Any]] = []

        for idx, ev in enumerate(sc.events):
            blocked = False
            reason = "ALLOW"

            if ev.direction == DIR_C2S:
                # 1. diag.rs:130-131 / net_lsm system-UID gate on port 853 TCP/UDP
                if ev.dst_port == 853 and ev.bin_profile != "resolver":
                    blocked = True
                    reason = "HEARTHAV41_NON_SYSTEM_PORT_853_DENY"
                # 2. net_lsm DOWNLOAD_ORIGIN / memfd / deleted check (none triggered by standard paths)
                elif "/Downloads/" in ev.process_path or ev.process_path.startswith("memfd:"):
                    blocked = True
                    reason = "HEARTHAV41_DOWNLOAD_OR_MEMFD_DENY"

            if sc.expected_outcome == "FLAG_OR_BLOCK":
                if ev.is_attack_event:
                    attack_events_total += 1
                    attack_flows_total.add(ev.flow_id)
                    if blocked:
                        attack_events_flagged += 1
                        attack_flows_flagged.add(ev.flow_id)
                        reasons.append(reason)
            else:
                if blocked:
                    benign_denials.append(
                        {
                            "event_index": idx,
                            "flow_id": ev.flow_id,
                            "reason": reason,
                        }
                    )

        if sc.expected_outcome == "FLAG_OR_BLOCK":
            strict_det, any_det, _ = _classify_attack_outcome(
                sc, attack_flows_total, attack_flows_flagged, attack_events_flagged, reasons
            )
            return {
                "scenario_id": sc.scenario_id,
                "hypothesis": sc.hypothesis,
                "attack_class": sc.attack_class,
                "in_h5": sc.scenario_id in H5_SCENARIO_IDS,
                "in_h6": sc.scenario_id in H6_SCENARIO_IDS,
                "in_h6_dns_only": sc.scenario_id in H6_DNS_ONLY_IDS,
                "detected": strict_det,
                "any_detected": any_det,
                "reason_aligned": strict_det,
                "attack_flows_total": len(attack_flows_total),
                "attack_flows_flagged": len(attack_flows_flagged),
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


def evaluate_baseline_corpus(
    baseline: Any,
    corpus: Dict[str, Any],
) -> Dict[str, Any]:
    configured_resolver_ip = str(corpus["configured_resolver_ip"])
    atk_res = [
        baseline.evaluate_scenario(sc, configured_resolver_ip)
        for sc in corpus["h5_attacks"]
    ]
    ben_res = [
        baseline.evaluate_scenario(sc, configured_resolver_ip)
        for sc in corpus["h6_benign"]
    ]
    return {
        "engine": baseline.name,
        "seed": corpus["seed"],
        "variant": corpus["variant"],
        "summary": _summarize_results(atk_res, ben_res),
        "attacks": atk_res,
        "benign_controls": ben_res,
    }


# ---------------------------------------------------------------------------
# Native C11 DPI & Crypto Microbenchmark (hw_proto_bench)
# ---------------------------------------------------------------------------


def run_native_c11_benchmark(iters: int = 2000) -> Dict[str, Any]:
    """Execute native C11 hw_proto_bench and compute latency/throughput/slab targets."""
    raw = ProtoDPIEngine.bench(iters=iters)
    slab_bytes = int(raw["slab_bytes"])
    slab_mib = slab_bytes / (1024.0 * 1024.0)

    def _pack_lat(p50_ns: int, p95_ns: int, p99_ns: int, target_p99_us: float) -> Dict[str, Any]:
        p50_us = p50_ns / 1000.0
        p95_us = p95_ns / 1000.0
        p99_us = p99_ns / 1000.0
        est_ops_s = round(1e9 / p50_ns, 1) if p50_ns > 0 else 0.0
        return {
            "p50_ns": int(p50_ns),
            "p95_ns": int(p95_ns),
            "p99_ns": int(p99_ns),
            "p50_us": round(p50_us, 3),
            "p95_us": round(p95_us, 3),
            "p99_us": round(p99_us, 3),
            "target_p99_us": target_p99_us,
            "meets_p99_target": p99_us < target_p99_us,
            "est_single_core_ops_per_sec": est_ops_s,
        }

    tls_m = _pack_lat(raw["tls_p50_ns"], raw["tls_p95_ns"], raw["tls_p99_ns"], 5.0)
    dns_m = _pack_lat(raw["dns_p50_ns"], raw["dns_p95_ns"], raw["dns_p99_ns"], 5.0)
    qv1_m = _pack_lat(raw["quic_v1_p50_ns"], raw["quic_v1_p95_ns"], raw["quic_v1_p99_ns"], 25.0)
    qv2_m = _pack_lat(raw["quic_v2_p50_ns"], raw["quic_v2_p95_ns"], raw["quic_v2_p99_ns"], 25.0)

    return {
        "iters": int(raw["iters"]),
        "slab_bytes": slab_bytes,
        "slab_mib": round(slab_mib, 4),
        "slab_budget_mib": 12.0,
        "slab_within_budget": slab_bytes <= 12 * 1024 * 1024,
        "tls_ja4_coherence": tls_m,
        "dns_parse_tunnel": dns_m,
        "quic_v1_initial_decrypt_ja4q": qv1_m,
        "quic_v2_initial_decrypt_ja4q": qv2_m,
        "all_latency_targets_met": (
            tls_m["meets_p99_target"]
            and dns_m["meets_p99_target"]
            and qv1_m["meets_p99_target"]
            and qv2_m["meets_p99_target"]
        ),
    }


# ---------------------------------------------------------------------------
# C11 ASan + UBSan + LeakSanitizer Full Corpus Verification Harness
# ---------------------------------------------------------------------------

_ASAN_RUNNER_C4 = r"""
#include "hw_proto_dpi.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int read_exact(FILE *fp, void *dst, size_t n) {
    return fread(dst, 1, n, fp) == n ? 0 : -1;
}

/* Op kinds:
 *   1 = inspect_dns
 *   2 = inspect_tcp
 *   3 = inspect_quic
 *   4 = check_bare_ip
 */
int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <trace.bin>\n", argv[0]);
        return 2;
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
    uint64_t total_blocks = 0;

    for (uint32_t s = 0; s < num_scenarios; s++) {
        uint32_t n_events = 0;
        uint64_t seed_lo = 0, seed_hi = 0;
        uint8_t resolver_ip[16];
        uint8_t resolver_fam = 0;
        if (read_exact(fp, &n_events, 4) != 0 ||
            read_exact(fp, &seed_lo, 8) != 0 ||
            read_exact(fp, &seed_hi, 8) != 0 ||
            read_exact(fp, resolver_ip, 16) != 0 ||
            read_exact(fp, &resolver_fam, 1) != 0) {
            fclose(fp);
            return 4;
        }

        hw_proto_engine_t *eng = hw_proto_create(seed_lo, seed_hi);
        if (!eng) {
            fclose(fp);
            return 5;
        }
        (void)hw_proto_add_resolver(eng, resolver_ip, resolver_fam);
        (void)hw_proto_add_ssh_port(eng, 2222U);

        for (uint32_t i = 0; i < n_events; i++) {
            uint8_t op = 0;
            hw_proto_flow_ctx_t ctx;
            memset(&ctx, 0, sizeof(ctx));
            uint32_t plen = 0;

            if (read_exact(fp, &op, 1) != 0 ||
                read_exact(fp, &ctx.flow_id, 8) != 0 ||
                read_exact(fp, &ctx.proc_id, 8) != 0 ||
                read_exact(fp, &ctx.now_ns, 8) != 0 ||
                read_exact(fp, ctx.dst_ip, 16) != 0 ||
                read_exact(fp, &ctx.family, 1) != 0 ||
                read_exact(fp, &ctx.l4_proto, 1) != 0 ||
                read_exact(fp, &ctx.dir, 1) != 0 ||
                read_exact(fp, &ctx.bin_profile, 1) != 0 ||
                read_exact(fp, &ctx.src_port, 2) != 0 ||
                read_exact(fp, &ctx.dst_port, 2) != 0 ||
                read_exact(fp, &plen, 4) != 0) {
                hw_proto_destroy(eng);
                fclose(fp);
                return 6;
            }

            uint8_t *payload = NULL;
            if (plen > 0) {
                payload = (uint8_t *)malloc(plen);
                if (!payload || read_exact(fp, payload, plen) != 0) {
                    free(payload);
                    hw_proto_destroy(eng);
                    fclose(fp);
                    return 7;
                }
            }

            hw_proto_verdict_t v;
            memset(&v, 0, sizeof(v));
            if (op == 1U) {
                v = hw_proto_inspect_dns(eng, &ctx, payload, plen);
            } else if (op == 2U) {
                v = hw_proto_inspect_tcp(eng, &ctx, payload, plen);
            } else if (op == 3U) {
                v = hw_proto_inspect_quic(eng, &ctx, payload, plen);
            } else if (op == 4U) {
                v = hw_proto_check_bare_ip(eng, &ctx);
            }

            if (v.action == HW_PROTO_ACT_BLOCK || v.action == HW_PROTO_ACT_ALERT) {
                total_blocks++;
            }
            total_events++;
            free(payload);
        }

        hw_proto_stats_t st;
        hw_proto_stats(eng, &st);
        if (st.slab_bytes > HW_PROTO_SLAB_MAX_BYTES) {
            hw_proto_destroy(eng);
            fclose(fp);
            return 8;
        }
        hw_proto_destroy(eng);
    }

    fclose(fp);
    printf("ASAN_UBSAN_C4_OK scenarios=%u events=%llu blocks=%llu slab=%zu\n",
           num_scenarios,
           (unsigned long long)total_events,
           (unsigned long long)total_blocks,
           hw_proto_slab_bytes());
    return 0;
}
"""


def _serialize_scenario_for_asan(sc: Scenario) -> Tuple[int, bytes]:
    buf = bytearray()
    for ev in sc.events:
        if ev.event_type in ("dns_query", "dns_response"):
            op = 1
            l4 = L4_UDP
        elif ev.event_type in ("tls_segment", "ssh_stream", "http_stream", "raw_tcp"):
            op = 2
            l4 = L4_TCP
        elif ev.event_type == "quic_initial":
            op = 3
            l4 = L4_UDP
        elif ev.event_type == "udp_datagram":
            op = 4
            l4 = L4_UDP
        else:
            raise ValueError(f"Unsupported event_type for ASan: {ev.event_type}")

        ip16, fam = _encode_ip16(ev.dst_ip)
        bp = int(_map_bin_profile(ev.bin_profile))
        proc_id = _proc_id_for(ev.process_path)
        payload = ev.payload if op != 4 else b""

        buf.extend(
            struct.pack(
                "<BQQQ16sBBBBHHI",
                op,
                int(ev.flow_id),
                int(proc_id),
                int(ev.timestamp_ns),
                ip16,
                int(fam),
                int(l4),
                int(ev.direction),
                bp,
                int(ev.src_port),
                int(ev.dst_port),
                len(payload),
            )
        )
        if payload:
            buf.extend(payload)
    return len(sc.events), bytes(buf)


def run_asan_ubsan_pass(dev_b_corpus: Dict[str, Any]) -> Dict[str, Any]:
    """Compile hw_proto_dpi.c with ASan+UBSan and execute every dev_B scenario & wire event."""
    with tempfile.TemporaryDirectory(prefix="hw_c4_asan_") as tmpdir:
        tmp = Path(tmpdir)
        runner_c = tmp / "asan_runner_c4.c"
        runner_bin = tmp / "asan_runner_c4"
        trace_bin = tmp / "dev_b_proto_trace.bin"

        runner_c.write_text(_ASAN_RUNNER_C4, encoding="utf-8")

        compile_cmd = [
            "gcc",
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

        all_sc: List[Scenario] = dev_b_corpus["all_scenarios"]
        res_ip16, res_fam = _encode_ip16(str(dev_b_corpus["configured_resolver_ip"]))
        total_events = 0
        with trace_bin.open("wb") as bf:
            bf.write(struct.pack("<I", len(all_sc)))
            for sc in all_sc:
                k0, k1 = _seed_pair_for("ASAN_DEV_B_C4", sc.scenario_id)
                n_ev, payload = _serialize_scenario_for_asan(sc)
                bf.write(struct.pack("<IQQ16sB", n_ev, k0, k1, res_ip16, int(res_fam)))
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

        ok = run.returncode == 0 and "ASAN_UBSAN_C4_OK" in run.stdout
        return {
            "compiled_ok": True,
            "compile_flags": "-O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined",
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
# Lift Calculator
# ---------------------------------------------------------------------------


def _compute_lift(hw_sum: Dict[str, Any], base_sum: Dict[str, Any]) -> Dict[str, float]:
    return {
        "h5_tpr_lift_pp": round(hw_sum["h5_tpr_pct"] - base_sum["h5_tpr_pct"], 3),
        "h6_tpr_lift_pp": round(hw_sum["h6_tpr_pct"] - base_sum["h6_tpr_pct"], 3),
        "h6_dns_only_tpr_lift_pp": round(
            hw_sum["h6_dns_only_tpr_pct"] - base_sum["h6_dns_only_tpr_pct"], 3
        ),
        "overall_tpr_lift_pp": round(hw_sum["overall_tpr_pct"] - base_sum["overall_tpr_pct"], 3),
        "overall_any_tpr_lift_pp": round(
            hw_sum["overall_any_tpr_pct"] - base_sum["overall_any_tpr_pct"], 3
        ),
        "logical_flow_tpr_lift_pp": round(
            hw_sum["logical_attack_flow_tpr_pct"] - base_sum["logical_attack_flow_tpr_pct"], 3
        ),
    }


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HearthWall Cycle 4 (Pillar C: H5 & H6) Arena Evaluation & Benchmark Runner"
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=REPORTS_DIR / "cycle4_arena_scorecard_initial.json",
        help="Path to write JSON scorecard",
    )
    parser.add_argument(
        "--bench-iters",
        type=int,
        default=2000,
        help="Iterations for native C11 hw_proto_bench (default: 2000, max: 5000)",
    )
    parser.add_argument("--skip-asan", action="store_true", help="Skip ASan/UBSan pass")
    parser.add_argument("--rebuild", action="store_true", help="Force rebuild libhw_proto.so")
    args = parser.parse_args()

    t_all0 = time.perf_counter()

    # Build/load C11 engine
    so_path = build_shared_lib(force=args.rebuild)
    load_lib(so_path=so_path, auto_build=False)

    # 1. Generate & independently RFC-verify dev_A (seed 42), dev_B (seed 42), blind_B (seed 20261219)
    dev_a_corpus = generate_corpus(seed=42, variant="A")
    dev_b_corpus = generate_corpus(seed=42, variant="B")
    blind_b_corpus = generate_corpus(seed=20261219, variant="B")

    dev_a_ver = verify_corpus(dev_a_corpus)
    dev_b_ver = verify_corpus(dev_b_corpus)
    blind_b_ver = verify_corpus(blind_b_corpus)

    # 2. Evaluate HearthWall Pillar C across dev_A, dev_B, blind_B
    hw_dev_a = evaluate_hearthwall_corpus("dev_A", dev_a_corpus)
    hw_dev_b = evaluate_hearthwall_corpus("dev_B", dev_b_corpus)
    hw_blind_b = evaluate_hearthwall_corpus("blind_B", blind_b_corpus)

    # 3. Evaluate THREE honest baselines on the EXACT same dev_B & blind_B suites
    nft_dev_b = evaluate_baseline_corpus(LinuxNftablesBaseline(), dev_b_corpus)
    nft_blind_b = evaluate_baseline_corpus(LinuxNftablesBaseline(), blind_b_corpus)

    os_dev_b = evaluate_baseline_corpus(OpenSnitchBaseline(), dev_b_corpus)
    os_blind_b = evaluate_baseline_corpus(OpenSnitchBaseline(), blind_b_corpus)

    hav_dev_b = evaluate_baseline_corpus(HearthAV41Baseline(), dev_b_corpus)
    hav_blind_b = evaluate_baseline_corpus(HearthAV41Baseline(), blind_b_corpus)

    # Compute scientific lift vs each baseline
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

    # Dev vs Blind holdout variance check (<= 1.0 pp requirement)
    var_h5 = abs(hw_dev_b["summary"]["h5_tpr_pct"] - hw_blind_b["summary"]["h5_tpr_pct"])
    var_h6 = abs(hw_dev_b["summary"]["h6_tpr_pct"] - hw_blind_b["summary"]["h6_tpr_pct"])
    var_overall = abs(hw_dev_b["summary"]["overall_tpr_pct"] - hw_blind_b["summary"]["overall_tpr_pct"])
    var_fpr = abs(
        hw_dev_b["summary"]["benign_event_fpr_pct"] - hw_blind_b["summary"]["benign_event_fpr_pct"]
    )
    var_a_vs_b = abs(hw_dev_a["summary"]["overall_tpr_pct"] - hw_blind_b["summary"]["overall_tpr_pct"])
    variance = {
        "dev_B_vs_blind_B_h5_tpr_diff_pp": round(var_h5, 3),
        "dev_B_vs_blind_B_h6_tpr_diff_pp": round(var_h6, 3),
        "dev_B_vs_blind_B_overall_tpr_diff_pp": round(var_overall, 3),
        "dev_B_vs_blind_B_benign_fpr_diff_pp": round(var_fpr, 4),
        "dev_A_vs_blind_B_overall_tpr_diff_pp": round(var_a_vs_b, 3),
        "within_1pp_budget": (
            var_h5 <= 1.0
            and var_h6 <= 1.0
            and var_overall <= 1.0
            and var_fpr <= 1.0
            and var_a_vs_b <= 1.0
        ),
    }

    # 4. Run Native C11 DPI & Crypto Microbenchmark (hw_proto_bench)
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
                "attack_class": hwb["attack_class"],
                "in_h5": hwb["in_h5"],
                "in_h6": hwb["in_h6"],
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
                        "detected": r["detected"],
                        "any_detected": r["any_detected"],
                        "reason_aligned": r["reason_aligned"],
                        "reasons": r["reasons"],
                        "expected_reasons": r["expected_reasons"],
                        "setup_denials": r["setup_denials"],
                        "attack_flows_flagged": r["attack_flows_flagged"],
                        "attack_flows_total": r["attack_flows_total"],
                    }
                )
        for b in res["benign_controls"]:
            if b["broken"]:
                initial_failures.append(
                    {
                        "suite": sname,
                        "kind": "benign_breakage",
                        "scenario_id": b["scenario_id"],
                        "events_denied": b["events_denied"],
                        "denial_details": b["denial_details"],
                    }
                )

    peak_rss_mib = round(_get_peak_rss_mib(), 2)
    wall_sec = round(time.perf_counter() - t_all0, 3)

    scorecard = {
        "schema_version": "4.0.0",
        "cycle": 4,
        "pillar": "C_zero_decryption_proto_coherence",
        "hypotheses": ["H5", "H6"],
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "wall_time_sec": wall_sec,
        "engine_abi": {
            "shared_lib": str(so_path),
            "slab_bytes": bench["slab_bytes"],
            "slab_mib": bench["slab_mib"],
            "slab_budget_mib": bench["slab_budget_mib"],
            "slab_within_budget": bench["slab_within_budget"],
            "process_peak_rss_mib": peak_rss_mib,
        },
        "corpus_verification": {
            "dev_A": {
                "seed": 42,
                "variant": "A",
                "ok": dev_a_ver["ok"],
                "total_scenarios": dev_a_ver["total_scenarios"],
                "total_events": dev_a_ver["total_events"],
                "quic_v1_decrypted_ok": dev_a_ver["quic_v1_decrypted_ok"],
                "quic_v2_decrypted_ok": dev_a_ver["quic_v2_decrypted_ok"],
                "tls_flows_parsed_ok": dev_a_ver["tls_flows_parsed_ok"],
                "dns_valid_parsed_ok": dev_a_ver["dns_valid_parsed_ok"],
                "dns_hostile_rejected_ok": dev_a_ver["dns_hostile_rejected_ok"],
                "ssh_kexinit_parsed_ok": dev_a_ver["ssh_kexinit_parsed_ok"],
            },
            "dev_B": {
                "seed": 42,
                "variant": "B",
                "ok": dev_b_ver["ok"],
                "total_scenarios": dev_b_ver["total_scenarios"],
                "total_events": dev_b_ver["total_events"],
                "quic_v1_decrypted_ok": dev_b_ver["quic_v1_decrypted_ok"],
                "quic_v2_decrypted_ok": dev_b_ver["quic_v2_decrypted_ok"],
                "variant_b_marker_hits": dev_b_ver["variant_b_marker_hits"],
            },
            "blind_B": {
                "seed": 20261219,
                "variant": "B",
                "ok": blind_b_ver["ok"],
                "total_scenarios": blind_b_ver["total_scenarios"],
                "total_events": blind_b_ver["total_events"],
                "quic_v1_decrypted_ok": blind_b_ver["quic_v1_decrypted_ok"],
                "quic_v2_decrypted_ok": blind_b_ver["quic_v2_decrypted_ok"],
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
    print("=" * 98)
    print("HearthWall Cycle 4 (Pillar C: H5 & H6) — Arena Evaluation & Native C11 Benchmark Summary")
    print("=" * 98)
    print(
        f"Slab: {bench['slab_mib']:.4f} MiB ({bench['slab_bytes']:,} B <= 12.0 MiB: {bench['slab_within_budget']}) | "
        f"Peak RSS: {peak_rss_mib:.2f} MiB | Wall: {wall_sec:.2f}s"
    )
    print("-" * 98)
    for label, res in [
        ("HearthWall Pillar C (dev_A)", hw_dev_a["summary"]),
        ("HearthWall Pillar C (dev_B)", hw_dev_b["summary"]),
        ("HearthWall Pillar C (blind_B)", hw_blind_b["summary"]),
        ("Baseline: linux_nftables (dev_B)", nft_dev_b["summary"]),
        ("Baseline: linux_nftables (blind_B)", nft_blind_b["summary"]),
        ("Baseline: opensnitch_model (dev_B)", os_dev_b["summary"]),
        ("Baseline: opensnitch_model (blind_B)", os_blind_b["summary"]),
        ("Baseline: hearthav_4_1 (dev_B)", hav_dev_b["summary"]),
        ("Baseline: hearthav_4_1 (blind_B)", hav_blind_b["summary"]),
    ]:
        print(
            f"  {label:<36} | All={res['overall_tpr_pct']:6.2f}% ({res['overall_strict_detected']:2d}/{res['overall_attacks_total']:2d}) | "
            f"H5={res['h5_tpr_pct']:6.2f}% | H6={res['h6_tpr_pct']:6.2f}% | "
            f"Flows={res['logical_attack_flow_tpr_pct']:6.2f}% | "
            f"Brk={res['benign_breakage_rate_pct']:5.2f}% ({res['benign_scenarios_broken']}/{res['benign_scenarios_total']})"
        )
    print("-" * 98)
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
    print("-" * 98)
    print(
        f"C11 Bench ({bench['iters']} iters):"
    )
    print(
        f"  TLS+JA4+DNS : p50={bench['tls_ja4_coherence']['p50_us']:6.3f} us | "
        f"p95={bench['tls_ja4_coherence']['p95_us']:6.3f} us | "
        f"p99={bench['tls_ja4_coherence']['p99_us']:6.3f} us (<5 us: {bench['tls_ja4_coherence']['meets_p99_target']})"
    )
    print(
        f"  DNS+Tunnel  : p50={bench['dns_parse_tunnel']['p50_us']:6.3f} us | "
        f"p95={bench['dns_parse_tunnel']['p95_us']:6.3f} us | "
        f"p99={bench['dns_parse_tunnel']['p99_us']:6.3f} us (<5 us: {bench['dns_parse_tunnel']['meets_p99_target']})"
    )
    print(
        f"  QUIC v1 Dec : p50={bench['quic_v1_initial_decrypt_ja4q']['p50_us']:6.3f} us | "
        f"p95={bench['quic_v1_initial_decrypt_ja4q']['p95_us']:6.3f} us | "
        f"p99={bench['quic_v1_initial_decrypt_ja4q']['p99_us']:6.3f} us (<25 us: {bench['quic_v1_initial_decrypt_ja4q']['meets_p99_target']})"
    )
    print(
        f"  QUIC v2 Dec : p50={bench['quic_v2_initial_decrypt_ja4q']['p50_us']:6.3f} us | "
        f"p95={bench['quic_v2_initial_decrypt_ja4q']['p95_us']:6.3f} us | "
        f"p99={bench['quic_v2_initial_decrypt_ja4q']['p99_us']:6.3f} us (<25 us: {bench['quic_v2_initial_decrypt_ja4q']['meets_p99_target']})"
    )
    print(
        f"ASan + UBSan : passed={asan.get('passed')} violations={asan.get('violations')} "
        f"scenarios={asan.get('scenarios_executed', 0)} events={asan.get('events_executed', 0)}"
    )
    print(f"Scorecard    : {args.out}")
    print("=" * 98)

    if initial_failures:
        print(f"Initial Failures ({len(initial_failures)}):")
        for fail in initial_failures:
            print(f"  [{fail['suite']}] {fail['kind']} {fail['scenario_id']}: {json.dumps(fail)}")
    else:
        print("Initial Failures: NONE (0 misses, 0 reason mismatches, 0 benign breakages!)")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
