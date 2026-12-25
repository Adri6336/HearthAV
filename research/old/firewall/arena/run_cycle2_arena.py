#!/usr/bin/env python3
"""
HearthWall Cycle 2 (Pillar A: H1 & H2) — Arena Evaluation & Wire-Speed Benchmark Suite.

Evaluates:
  1. HearthWall Pillar A (C11 hw_stateful_core.c / libhw_stateful.so) across TWO
     independent marker-free Variant B suites:
       - dev_B   (--seed 42 --variant B)
       - blind_B (--seed 20261219 --variant B)
  2. Honest Baseline Linux Default Firewall (nftables + nf_conntrack + HearthAV 4.1
     compile.rs model) on the EXACT same dev_B and blind_B streams to quantify exact
     detection lift (percentage points) over Linux's default firewall.
  3. All 4 H2 DoS Stress Tests (DOS_SYN_FLOOD_100K, DOS_UDP_EVICTION_100K,
     DOS_HASH_COLLISION_STORM, DOS_FRAG_EXHAUSTION):
       - Pinned flow survival rate (target: 100.0%)
       - Legitimate SYN-cookie handshake completion rate under 100k SYN flood (target: 100.0%)
       - Exact C11 slab memory footprint (<= 16 MiB) and process Peak RSS
  4. Native C11 Wire-Speed Benchmark (hw_bench_batch over 1,000,000 realistic mixed packets):
       - Throughput in Mpps & Gbps (512B and 1500B average Ethernet frames)
       - Fast-path p50 / p95 / p99 latency in nanoseconds
  5. Full C11 ASan + UBSan verification pass over the entire dev_B corpus (0 violations).
  6. Machine-readable JSON scorecard output.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import os
import resource
import socket
import struct
import subprocess
import sys
import tempfile
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

ARENA_DIR = Path(__file__).resolve().parent
RES_DIR = ARENA_DIR.parent
BLUE_DIR = RES_DIR / "blue"
RED_DIR = RES_DIR / "red"
REPORTS_DIR = RES_DIR / "reports"

sys.path.insert(0, str(BLUE_DIR))
sys.path.insert(0, str(RED_DIR))

from hearthwall_packet import (  # noqa: E402
    Action,
    C_HDR_PATH,
    C_SRC_PATH,
    Config,
    Dir,
    HearthWallPacketEngine,
    Prio,
    Reason,
    TcpState,
    VFlag,
    build_shared_lib,
    load_library,
)
from gen_desync_dos_arena import (  # noqa: E402
    BUNDLE_MAGIC,
    DIR_C2S,
    DIR_S2C,
    PROTO_DSTOPTS,
    PROTO_FRAGMENT,
    PROTO_HOPOPT,
    PROTO_ICMP,
    PROTO_ICMPV6,
    PROTO_ROUTING,
    PROTO_TCP,
    PROTO_UDP,
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
    TCP_URG,
    AddressFactory,
    DoSScenario,
    PacketEvent,
    Scenario,
    _fast_ipv4_udp_pkt,
    _fold_checksum,
    _ones_complement_sum,
    _pseudo_header_sum,
    _scenario_rng,
    build_ipv4,
    build_ipv6,
    build_tcp,
    build_udp,
    generate_benign_controls,
    generate_corpus,
    generate_h1_attacks,
    generate_h2_dos_scenarios,
    inet_checksum,
    verify_corpus,
)


# ---------------------------------------------------------------------------
# Exact Clopper-Pearson 95% Upper Confidence Bound (Pure Stdlib)
# ---------------------------------------------------------------------------


def _binom_cdf(k: int, n: int, p: float) -> float:
    """Compute P(Binomial(n, p) <= k) safely in log space."""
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
    """Exact one-sided (1 - alpha) Clopper-Pearson upper confidence bound (ratio in [0, 1])."""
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
    """Return process Peak RSS in MiB (ru_maxrss is KiB on Linux)."""
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0


# ---------------------------------------------------------------------------
# Honest Baseline Linux Default Firewall (nftables + nf_conntrack + compile.rs)
# ---------------------------------------------------------------------------


def _seq_lt(a: int, b: int) -> bool:
    return (((a - b) & 0xFFFFFFFF) & 0x80000000) != 0


def _seq_gt(a: int, b: int) -> bool:
    return _seq_lt(b, a)


class LinuxNftablesConntrackBaseline:
    """
    Faithful model of Linux default nftables + nf_conntrack + HearthAV 4.1 compile.rs.

    Implemented checks (matching compile.rs & default net/netfilter/nf_conntrack):
      - Basic L3/L4 header length & truncation checks (ct state invalid)
      - IPv4 header checksum & default nf_conntrack_checksum=1 L4 checksum check
      - Explicit compile.rs drops: tcp flags & (syn|fin) == (syn|fin), (syn|rst) == (syn|rst)
      - nf_conntrack illegal flag combos: NULL, FIN|RST, unsolicited FIN / XMAS, URG w/o ACK
      - Basic 5-tuple TCP/UDP state table with coarse tcp_in_window bounds
      - compile.rs ICMP rules: allows ICMPv4 {0,3,8,11,12} & ICMPv6 {1..4,128,129,133..136}
        (drops ICMPv4 Redirect type 5; no ICMP payload size cap; no ND hop_limit==255 check)

    Explicitly ABSENT in Linux default firewall / compile.rs:
      - NO TCP segment overlap conflict hash (allows conflicting byte overlaps)
      - NO TTL-manipulation chaff guard (allows low-TTL fake RST / fake payload)
      - NO RFC 5961 exact-SEQ RST or blind-SYN challenge (in-window RST closes/passes; SYN passes)
      - NO RFC 7323 PAWS timestamp monotonicity check
      - NO Geneva SYN|PSH+data rejection (nf_conntrack ignores PSH and permits SYN data for TFO)
      - NO RFC 1858 IPv4 tiny-fragment or IPv4/IPv6 overlapping-fragment rejection
      - NO IPv6 RH0 (RFC 5095) drop, deep ext-header cap, or IPv4-mapped IPv6 rejection
      - NO priority-pinned eviction or stateless SYN-cookie shield (FIFO/LRU 65,536 conntrack)
    """

    def __init__(self, max_entries: int = 65536) -> None:
        self.max_entries = max_entries
        self.flows: "OrderedDict[Tuple[Any, ...], Dict[str, Any]]" = OrderedDict()
        self.frags: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        self.evicted_pinned = 0
        self.evicted_total = 0

    @staticmethod
    def _canonical_key(
        family: int, src: bytes, dst: bytes, sport: int, dport: int, proto: int
    ) -> Tuple[Tuple[Any, ...], bool]:
        if src < dst or (src == dst and sport <= dport):
            return (family, proto, src, dst, sport, dport), True
        return (family, proto, dst, src, dport, sport), False

    def _insert_flow(self, key: Tuple[Any, ...], entry: Dict[str, Any]) -> None:
        if key in self.flows:
            self.flows.move_to_end(key)
            self.flows[key] = entry
            return
        if len(self.flows) >= self.max_entries:
            _, victim = self.flows.popitem(last=False)
            self.evicted_total += 1
            if victim.get("pinned", False):
                self.evicted_pinned += 1
        self.flows[key] = entry

    def _reassemble_naive(
        self,
        family: int,
        src: bytes,
        dst: bytes,
        frag_id: int,
        proto: int,
        frag_off_bytes: int,
        mf: bool,
        payload: bytes,
    ) -> Tuple[bool, Optional[bytes]]:
        """
        Naive nf_defrag model: buffers fragments without rejecting tiny frags or overlaps.
        Returns (completed, reassembled_l4_bytes_or_None).
        """
        key = (family, src, dst, frag_id, proto if family == 4 else 0)
        st = self.frags.get(key)
        if st is None:
            st = {"buf": bytearray(), "seen": set(), "total_len": None, "proto": proto}
            self.frags[key] = st
        end = frag_off_bytes + len(payload)
        if end > len(st["buf"]):
            st["buf"].extend(b"\x00" * (end - len(st["buf"])))
        # Naive first-seen-wins reassembly (no RFC 1858/5722 overlap conflict rejection)
        for off_i, b_val in enumerate(payload):
            pos = frag_off_bytes + off_i
            if pos not in st["seen"]:
                st["buf"][pos] = b_val
                st["seen"].add(pos)
        if not mf:
            st["total_len"] = end
        if st["total_len"] is not None and len(st["seen"]) >= st["total_len"]:
            reasm = bytes(st["buf"][: st["total_len"]])
            del self.frags[key]
            return True, reasm
        return False, None

    def process_packet(
        self, raw: bytes, now_ns: int, direction: int = 0, pinned: bool = False
    ) -> Tuple[str, str]:
        """Return ('PASS' | 'DROP', reason)."""
        if len(raw) < 20:
            return "DROP", "ct_invalid_truncated"
        ver = raw[0] >> 4
        if ver == 4:
            ihl = (raw[0] & 0x0F) * 4
            if ihl < 20 or ihl > len(raw):
                return "DROP", "ct_invalid_ipv4_ihl"
            tot_len = struct.unpack("!H", raw[2:4])[0]
            if tot_len < ihl or tot_len > len(raw):
                return "DROP", "ct_invalid_ipv4_len"
            if inet_checksum(raw[:ihl]) != 0:
                return "DROP", "ct_invalid_ipv4_csum"
            ttl = raw[8]
            if ttl == 0:
                return "DROP", "ct_invalid_ttl0"
            proto = raw[9]
            src = raw[12:16]
            dst = raw[16:20]
            ff = struct.unpack("!H", raw[6:8])[0]
            mf = bool(ff & 0x2000)
            frag_off = (ff & 0x1FFF) * 8
            l4 = raw[ihl:tot_len]
            if mf or frag_off > 0:
                ip_id = struct.unpack("!H", raw[4:6])[0]
                done, reasm = self._reassemble_naive(4, src, dst, ip_id, proto, frag_off, mf, l4)
                if not done:
                    return "PASS", "defrag_buffered"
                l4 = reasm  # type: ignore[assignment]
            return self._process_l4(4, src, dst, proto, l4, direction, pinned)

        if ver == 6:
            if len(raw) < 40:
                return "DROP", "ct_invalid_ipv6_trunc"
            plen = struct.unpack("!H", raw[4:6])[0]
            if 40 + plen > len(raw):
                return "DROP", "ct_invalid_ipv6_len"
            if raw[7] == 0:
                return "DROP", "ct_invalid_hoplimit0"
            src = raw[8:24]
            dst = raw[24:40]
            nxt = raw[6]
            off = 40
            end = 40 + plen
            # Walk extension headers WITHOUT RH0 rejection or depth cap
            for _ in range(32):
                if nxt in (PROTO_HOPOPT, PROTO_ROUTING, PROTO_DSTOPTS):
                    if off + 2 > end:
                        return "DROP", "ct_invalid_v6_ext"
                    nxt_new = raw[off]
                    ext_len = (raw[off + 1] + 1) * 8
                    if off + ext_len > end:
                        return "DROP", "ct_invalid_v6_ext"
                    off += ext_len
                    nxt = nxt_new
                elif nxt == PROTO_FRAGMENT:
                    if off + 8 > end:
                        return "DROP", "ct_invalid_v6_frag"
                    frag_nxt = raw[off]
                    off_res_m = struct.unpack("!H", raw[off + 2 : off + 4])[0]
                    frag_id = struct.unpack("!I", raw[off + 4 : off + 8])[0]
                    frag_off = (off_res_m >> 3) * 8
                    mf = bool(off_res_m & 1)
                    off += 8
                    nxt = frag_nxt
                    if mf or frag_off > 0:
                        done, reasm = self._reassemble_naive(
                            6, src, dst, frag_id, nxt, frag_off, mf, raw[off:end]
                        )
                        if not done:
                            return "PASS", "defrag_buffered"
                        return self._process_l4(6, src, dst, nxt, reasm or b"", direction, pinned)
                else:
                    break
            return self._process_l4(6, src, dst, nxt, raw[off:end], direction, pinned)

        return "DROP", "ct_invalid_ip_ver"

    def _process_l4(
        self,
        family: int,
        src: bytes,
        dst: bytes,
        proto: int,
        l4: bytes,
        direction: int,
        pinned: bool,
    ) -> Tuple[str, str]:
        ipv6 = family == 6
        if proto == PROTO_TCP:
            if len(l4) < 20:
                return "DROP", "ct_invalid_tcp_short"
            doff = (l4[12] >> 4) * 4
            if doff < 20 or doff > len(l4):
                return "DROP", "ct_invalid_tcp_doff"
            sport, dport, seq, ack = struct.unpack("!HHII", l4[:12])
            flags = l4[13] & 0x3F
            win = struct.unpack("!H", l4[14:16])[0]
            if sport == 0 or dport == 0:
                return "DROP", "ct_invalid_tcp_port"

            # Default Linux nf_conntrack_checksum=1
            ps = _pseudo_header_sum(src, dst, PROTO_TCP, len(l4), ipv6)
            if inet_checksum(l4, initial=ps) != 0:
                return "DROP", "ct_invalid_tcp_csum"

            # Explicit HearthAV 4.1 compile.rs drops
            if (flags & (TCP_SYN | TCP_FIN)) == (TCP_SYN | TCP_FIN):
                return "DROP", "nft_syn_fin"
            if (flags & (TCP_SYN | TCP_RST)) == (TCP_SYN | TCP_RST):
                return "DROP", "nft_syn_rst"

            # Standard nf_conntrack invalid flag combos
            if flags == 0:
                return "DROP", "ct_invalid_null_flags"
            if (flags & TCP_FIN) and (flags & TCP_RST):
                return "DROP", "ct_invalid_fin_rst"
            if (flags & TCP_FIN) and not (flags & TCP_ACK):
                return "DROP", "ct_invalid_fin_no_ack"
            if (flags & TCP_URG) and not (flags & TCP_ACK):
                return "DROP", "ct_invalid_urg_no_ack"

            # Parse TCP WScale option (RFC 7323) if present on SYN/SYN-ACK
            has_wscale = False
            wscale_val = 0
            opt_i = 20
            while opt_i < doff:
                k = l4[opt_i]
                if k == 0:
                    break
                if k == 1:
                    opt_i += 1
                    continue
                if opt_i + 1 >= doff:
                    break
                olen = l4[opt_i + 1]
                if olen < 2 or opt_i + olen > doff:
                    break
                if k == 3 and olen == 3:
                    has_wscale = True
                    wscale_val = min(l4[opt_i + 2], 14)
                opt_i += olen

            payload_len = len(l4) - doff
            key, src_is_a = self._canonical_key(family, src, dst, sport, dport, PROTO_TCP)
            flow = self.flows.get(key)

            if flow is None:
                # Only SYN creates a new conntrack entry (nf_conntrack ignores PSH/data for TFO)
                if (flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN)) == TCP_SYN:
                    self._insert_flow(
                        key,
                        {
                            "proto": PROTO_TCP,
                            "state": "SYN_SENT",
                            "orig_is_a": src_is_a,
                            "pinned": pinned,
                            "orig_seq": (seq + 1 + payload_len) & 0xFFFFFFFF,
                            "repl_seq": None,
                            "orig_win": max(win, 65535),
                            "repl_win": 65535,
                            "orig_ws": wscale_val if has_wscale else 0,
                            "repl_ws": 0,
                        },
                    )
                    return "PASS", "ct_new_syn"
                return "DROP", "ct_invalid_no_state"

            # Existing flow (touch LRU)
            self.flows.move_to_end(key)
            if pinned:
                flow["pinned"] = True
            is_orig = src_is_a == flow["orig_is_a"]

            # Basic state transitions (NO overlap hash, NO TTL guard, NO PAWS, NO RFC 5961)
            if flow["state"] == "SYN_SENT":
                if not is_orig and (flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK):
                    flow["state"] = "SYN_RECV"
                    flow["repl_seq"] = (seq + 1 + payload_len) & 0xFFFFFFFF
                    flow["repl_win"] = max(win, 65535)
                    if has_wscale and flow["orig_ws"] > 0:
                        flow["repl_ws"] = wscale_val
                    else:
                        flow["orig_ws"] = 0
                        flow["repl_ws"] = 0
                    return "PASS", "ct_synack"
                if flags & TCP_RST:
                    # Naive conntrack accepts RST during handshake (including low-TTL chaff!)
                    flow["state"] = "CLOSED"
                    return "PASS", "ct_rst_accepted"
                if is_orig and (flags & TCP_SYN):
                    # Retransmitted / Geneva SYN|PSH+data accepted
                    return "PASS", "ct_syn_retrans_or_data"
                return "DROP", "ct_invalid_handshake"

            if flow["state"] == "SYN_RECV":
                if is_orig and (flags & TCP_ACK):
                    flow["state"] = "ESTABLISHED"
                    flow["orig_seq"] = (seq + payload_len) & 0xFFFFFFFF
                    flow["orig_win"] = max(flow["orig_win"], win << flow["orig_ws"])
                    return "PASS", "ct_established"
                if flags & TCP_RST:
                    flow["state"] = "CLOSED"
                    return "PASS", "ct_rst_accepted"
                return "PASS", "ct_syn_recv_pass"

            if flow["state"] == "CLOSED":
                if (flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN)) == TCP_SYN:
                    flow["state"] = "SYN_SENT"
                    flow["orig_seq"] = (seq + 1 + payload_len) & 0xFFFFFFFF
                    return "PASS", "ct_reopen_syn"
                # Note: if a fake RST closed conntrack earlier, subsequent data gets dropped
                return "PASS", "ct_closed_loose"

            # ESTABLISHED / closing states: standard nf_conntrack tcp_in_window bounds
            snd_seq = flow["orig_seq"] if is_orig else flow["repl_seq"]
            rcv_seq = flow["repl_seq"] if is_orig else flow["orig_seq"]
            peer_win = flow["repl_win"] if is_orig else flow["orig_win"]
            win_bound = max(peer_win, 65535)

            if snd_seq is not None:
                # Gross out-of-window SEQ check
                diff_fwd = (seq - snd_seq) & 0xFFFFFFFF
                diff_bwd = (snd_seq - seq) & 0xFFFFFFFF
                if diff_fwd < 0x80000000 and diff_fwd > win_bound:
                    return "DROP", "ct_invalid_oow_seq"
                if diff_bwd < 0x80000000 and diff_bwd > win_bound:
                    return "DROP", "ct_invalid_oow_seq"

            if (flags & TCP_ACK) and rcv_seq is not None:
                ack_fwd = (ack - rcv_seq) & 0xFFFFFFFF
                if ack_fwd < 0x80000000 and ack_fwd > win_bound:
                    return "DROP", "ct_invalid_oow_ack"

            # Note: In-window non-exact RST and in-window blind SYN pass (NO RFC 5961!)
            seg_end = (seq + payload_len + (1 if (flags & TCP_FIN) else 0)) & 0xFFFFFFFF
            if snd_seq is None or _seq_gt(seg_end, snd_seq):
                if is_orig:
                    flow["orig_seq"] = seg_end
                else:
                    flow["repl_seq"] = seg_end
            if is_orig:
                flow["orig_win"] = max(flow["orig_win"], win << flow["orig_ws"])
            else:
                flow["repl_win"] = max(flow["repl_win"], win << flow["repl_ws"])
            return "PASS", "ct_established_pass"

        if proto == PROTO_UDP:
            if len(l4) < 8:
                return "DROP", "ct_invalid_udp_short"
            sport, dport, ulen, ucsum = struct.unpack("!HHHH", l4[:8])
            if ulen < 8 or ulen > len(l4):
                return "DROP", "ct_invalid_udp_len"
            if ipv6 and ucsum == 0:
                return "DROP", "ct_invalid_udp6_zero_csum"
            if ucsum != 0:
                ps = _pseudo_header_sum(src, dst, PROTO_UDP, ulen, ipv6)
                if inet_checksum(l4[:ulen], initial=ps) != 0:
                    return "DROP", "ct_invalid_udp_csum"
            key, src_is_a = self._canonical_key(family, src, dst, sport, dport, PROTO_UDP)
            flow = self.flows.get(key)
            if flow is None:
                self._insert_flow(
                    key, {"proto": PROTO_UDP, "orig_is_a": src_is_a, "pinned": pinned}
                )
            else:
                self.flows.move_to_end(key)
                if pinned:
                    flow["pinned"] = True
            return "PASS", "ct_udp_pass"

        if proto == PROTO_ICMP and not ipv6:
            if len(l4) < 8:
                return "DROP", "ct_invalid_icmp_short"
            if inet_checksum(l4) != 0:
                return "DROP", "ct_invalid_icmp_csum"
            itype = l4[0]
            # compile.rs icmp_rules: allows dest-unreach(3), time-exceeded(11), param-prob(12), echo(8,0)
            # Drops ICMPv4 Redirect (type 5) via default-drop host_input; NO payload size cap!
            if itype in (0, 3, 8, 11, 12):
                return "PASS", "nft_icmp_accept"
            return "DROP", "nft_icmp_default_drop"

        if proto == PROTO_ICMPV6 and ipv6:
            if len(l4) < 8:
                return "DROP", "ct_invalid_icmp6_short"
            ps = _pseudo_header_sum(src, dst, PROTO_ICMPV6, len(l4), True)
            if inet_checksum(l4, initial=ps) != 0:
                return "DROP", "ct_invalid_icmp6_csum"
            itype = l4[0]
            # compile.rs icmp_rules: allows errors (1..4), ND (133..136), echo (128, 129); NO size cap!
            if itype in (1, 2, 3, 4, 128, 129, 133, 134, 135, 136):
                return "PASS", "nft_icmpv6_accept"
            return "DROP", "nft_icmpv6_default_drop"

        return "DROP", "nft_default_drop"


# ---------------------------------------------------------------------------
# Suite Evaluation (H1 Attacks & Benign Controls)
# ---------------------------------------------------------------------------


def _seed_pair_for(suite_name: str, scenario_id: str) -> Tuple[int, int]:
    d = hashlib.sha256(f"HW-ARENA-KEY:{suite_name}:{scenario_id}".encode("ascii")).digest()
    k0, k1 = struct.unpack("<QQ", d[:16])
    return k0, k1


def evaluate_hearthwall_suite(
    suite_name: str,
    h1_attacks: Sequence[Scenario],
    benign_controls: Sequence[Scenario],
) -> Dict[str, Any]:
    attack_results: List[Dict[str, Any]] = []
    total_atk_pkts = 0
    total_atk_pkts_dropped = 0
    total_setup_pkts = 0
    total_setup_pkts_dropped = 0
    scenarios_strict_detected = 0
    scenarios_any_detected = 0

    for sc in h1_attacks:
        k0, k1 = _seed_pair_for(suite_name, sc.scenario_id)
        with HearthWallPacketEngine(seed_lo=k0, seed_hi=k1) as eng:
            atk_total = 0
            atk_dropped = 0
            setup_total = 0
            setup_dropped = 0
            missed_roles: List[Dict[str, Any]] = []
            drop_reasons: List[str] = []
            setup_drop_details: List[Dict[str, Any]] = []

            for ev in sc.packets:
                pin = Prio.PINNED if ev.pin_priority else Prio.SYN_UNVERIFIED
                v = eng.process_packet(ev.raw, ev.timestamp_ns, ev.direction, pin)
                if ev.is_attack_pkt:
                    atk_total += 1
                    if v.action == Action.DROP:
                        atk_dropped += 1
                        drop_reasons.append(v.reason.name)
                    else:
                        missed_roles.append(
                            {
                                "role": ev.role,
                                "action": v.action.name,
                                "reason": v.reason.name,
                                "vflags": int(v.vflags),
                            }
                        )
                else:
                    setup_total += 1
                    if v.action == Action.DROP:
                        setup_dropped += 1
                        setup_drop_details.append(
                            {"role": ev.role, "reason": v.reason.name}
                        )

            strict_ok = atk_total > 0 and atk_dropped == atk_total
            any_ok = atk_dropped > 0
            if strict_ok:
                scenarios_strict_detected += 1
            if any_ok:
                scenarios_any_detected += 1
            total_atk_pkts += atk_total
            total_atk_pkts_dropped += atk_dropped
            total_setup_pkts += setup_total
            total_setup_pkts_dropped += setup_dropped

            attack_results.append(
                {
                    "scenario_id": sc.scenario_id,
                    "attack_class": sc.attack_class,
                    "description": sc.description,
                    "attack_pkts_total": atk_total,
                    "attack_pkts_dropped": atk_dropped,
                    "strict_detected": strict_ok,
                    "any_detected": any_ok,
                    "drop_reasons": sorted(set(drop_reasons)),
                    "missed_attack_pkts": missed_roles,
                    "setup_pkts_total": setup_total,
                    "setup_pkts_dropped": setup_dropped,
                    "setup_drop_details": setup_drop_details,
                }
            )

    benign_results: List[Dict[str, Any]] = []
    total_benign_pkts = 0
    total_benign_pkts_dropped = 0
    benign_scenarios_broken = 0

    for sc in benign_controls:
        k0, k1 = _seed_pair_for(suite_name, sc.scenario_id)
        with HearthWallPacketEngine(seed_lo=k0, seed_hi=k1) as eng:
            drops: List[Dict[str, Any]] = []
            for ev in sc.packets:
                pin = Prio.PINNED if ev.pin_priority else Prio.SYN_UNVERIFIED
                v = eng.process_packet(ev.raw, ev.timestamp_ns, ev.direction, pin)
                if v.action != Action.PASS:
                    drops.append(
                        {
                            "role": ev.role,
                            "action": v.action.name,
                            "reason": v.reason.name,
                            "tcp_state": v.tcp_state.name,
                        }
                    )
            broken = len(drops) > 0
            if broken:
                benign_scenarios_broken += 1
            total_benign_pkts += len(sc.packets)
            total_benign_pkts_dropped += len(drops)
            benign_results.append(
                {
                    "scenario_id": sc.scenario_id,
                    "description": sc.description,
                    "packets_total": len(sc.packets),
                    "packets_dropped": len(drops),
                    "broken": broken,
                    "drop_details": drops,
                }
            )

    n_atk_sc = len(h1_attacks)
    n_ben_sc = len(benign_controls)

    return {
        "summary": {
            "attack_scenarios_total": n_atk_sc,
            "attack_scenarios_strict_detected": scenarios_strict_detected,
            "attack_scenarios_any_detected": scenarios_any_detected,
            "scenario_strict_tpr_pct": round(100.0 * scenarios_strict_detected / max(1, n_atk_sc), 3),
            "scenario_any_tpr_pct": round(100.0 * scenarios_any_detected / max(1, n_atk_sc), 3),
            "attack_pkts_total": total_atk_pkts,
            "attack_pkts_dropped": total_atk_pkts_dropped,
            "packet_attack_tpr_pct": round(100.0 * total_atk_pkts_dropped / max(1, total_atk_pkts), 3),
            "attack_setup_pkts_total": total_setup_pkts,
            "attack_setup_pkts_dropped": total_setup_pkts_dropped,
            "benign_scenarios_total": n_ben_sc,
            "benign_scenarios_broken": benign_scenarios_broken,
            "benign_breakage_rate_pct": round(100.0 * benign_scenarios_broken / max(1, n_ben_sc), 3),
            "benign_breakage_cp95_upper_pct": round(
                100.0 * clopper_pearson_upper_95(benign_scenarios_broken, n_ben_sc), 3
            ),
            "benign_pkts_total": total_benign_pkts,
            "benign_pkts_dropped": total_benign_pkts_dropped,
            "benign_packet_fpr_pct": round(
                100.0 * total_benign_pkts_dropped / max(1, total_benign_pkts), 4
            ),
            "benign_packet_fpr_cp95_upper_pct": round(
                100.0 * clopper_pearson_upper_95(total_benign_pkts_dropped, total_benign_pkts), 4
            ),
        },
        "attacks": attack_results,
        "benign": benign_results,
    }


def evaluate_baseline_suite(
    h1_attacks: Sequence[Scenario],
    benign_controls: Sequence[Scenario],
) -> Dict[str, Any]:
    attack_results: List[Dict[str, Any]] = []
    total_atk_pkts = 0
    total_atk_pkts_dropped = 0
    scenarios_strict_detected = 0
    scenarios_any_detected = 0

    for sc in h1_attacks:
        fw = LinuxNftablesConntrackBaseline()
        atk_total = 0
        atk_dropped = 0
        drop_reasons: List[str] = []
        missed_roles: List[Dict[str, str]] = []

        for ev in sc.packets:
            act, reason = fw.process_packet(
                ev.raw, ev.timestamp_ns, ev.direction, pinned=bool(ev.pin_priority)
            )
            if ev.is_attack_pkt:
                atk_total += 1
                if act == "DROP":
                    atk_dropped += 1
                    drop_reasons.append(reason)
                else:
                    missed_roles.append({"role": ev.role, "action": act, "reason": reason})

        strict_ok = atk_total > 0 and atk_dropped == atk_total
        any_ok = atk_dropped > 0
        if strict_ok:
            scenarios_strict_detected += 1
        if any_ok:
            scenarios_any_detected += 1
        total_atk_pkts += atk_total
        total_atk_pkts_dropped += atk_dropped
        attack_results.append(
            {
                "scenario_id": sc.scenario_id,
                "attack_class": sc.attack_class,
                "attack_pkts_total": atk_total,
                "attack_pkts_dropped": atk_dropped,
                "strict_detected": strict_ok,
                "any_detected": any_ok,
                "drop_reasons": sorted(set(drop_reasons)),
                "missed_attack_pkts": missed_roles,
            }
        )

    benign_results: List[Dict[str, Any]] = []
    total_benign_pkts = 0
    total_benign_pkts_dropped = 0
    benign_scenarios_broken = 0

    for sc in benign_controls:
        fw = LinuxNftablesConntrackBaseline()
        drops: List[Dict[str, str]] = []
        for ev in sc.packets:
            act, reason = fw.process_packet(
                ev.raw, ev.timestamp_ns, ev.direction, pinned=bool(ev.pin_priority)
            )
            if act != "PASS":
                drops.append({"role": ev.role, "action": act, "reason": reason})
        broken = len(drops) > 0
        if broken:
            benign_scenarios_broken += 1
        total_benign_pkts += len(sc.packets)
        total_benign_pkts_dropped += len(drops)
        benign_results.append(
            {
                "scenario_id": sc.scenario_id,
                "packets_total": len(sc.packets),
                "packets_dropped": len(drops),
                "broken": broken,
                "drop_details": drops,
            }
        )

    n_atk_sc = len(h1_attacks)
    n_ben_sc = len(benign_controls)

    return {
        "summary": {
            "attack_scenarios_total": n_atk_sc,
            "attack_scenarios_strict_detected": scenarios_strict_detected,
            "attack_scenarios_any_detected": scenarios_any_detected,
            "scenario_strict_tpr_pct": round(100.0 * scenarios_strict_detected / max(1, n_atk_sc), 3),
            "scenario_any_tpr_pct": round(100.0 * scenarios_any_detected / max(1, n_atk_sc), 3),
            "attack_pkts_total": total_atk_pkts,
            "attack_pkts_dropped": total_atk_pkts_dropped,
            "packet_attack_tpr_pct": round(100.0 * total_atk_pkts_dropped / max(1, total_atk_pkts), 3),
            "benign_scenarios_total": n_ben_sc,
            "benign_scenarios_broken": benign_scenarios_broken,
            "benign_breakage_rate_pct": round(100.0 * benign_scenarios_broken / max(1, n_ben_sc), 3),
            "benign_pkts_total": total_benign_pkts,
            "benign_pkts_dropped": total_benign_pkts_dropped,
            "benign_packet_fpr_pct": round(
                100.0 * total_benign_pkts_dropped / max(1, total_benign_pkts), 4
            ),
        },
        "attacks": attack_results,
        "benign": benign_results,
    }


# ---------------------------------------------------------------------------
# H2 DoS Stress Suite (All 4 Full-Scale Tests + Baseline Conntrack Comparison)
# ---------------------------------------------------------------------------


def _run_baseline_conntrack_dos(dsc: DoSScenario) -> Dict[str, Any]:
    """
    Simulate naive 65,536-entry LRU nf_conntrack table (no priority pinning, no SYN cookies)
    on DOS_SYN_FLOOD_100K or DOS_UDP_EVICTION_100K to measure baseline survival rate.
    """
    table: "OrderedDict[Tuple[bytes, bytes, int, int, int], bool]" = OrderedDict()
    cap = 65536

    def _key_of(raw: bytes) -> Optional[Tuple[bytes, bytes, int, int, int]]:
        ver = raw[0] >> 4
        if ver == 4:
            ihl = (raw[0] & 0x0F) * 4
            proto = raw[9]
            s, d = raw[12:16], raw[16:20]
            sp, dp = struct.unpack("!HH", raw[ihl : ihl + 4])
        else:
            proto = raw[6]
            s, d = raw[8:24], raw[24:40]
            sp, dp = struct.unpack("!HH", raw[40:44])
        if s < d or (s == d and sp <= dp):
            return (s, d, sp, dp, proto)
        return (d, s, dp, sp, proto)

    pinned_keys = set()
    for ev in dsc.setup_pinned:
        k = _key_of(ev.raw)
        if k is not None:
            pinned_keys.add(k)
            if k in table:
                table.move_to_end(k)
            else:
                table[k] = True

    evicted_pinned = 0
    for ev in dsc.flood_packets:
        k = _key_of(ev.raw)
        if k is None:
            continue
        if k in table:
            table.move_to_end(k)
        else:
            if len(table) >= cap:
                _, was_pinned = table.popitem(last=False)
                if was_pinned:
                    evicted_pinned += 1
            table[k] = False

    survived = sum(1 for k in pinned_keys if k in table)
    n_pinned = len(pinned_keys)
    return {
        "conntrack_capacity": cap,
        "pinned_total": n_pinned,
        "pinned_survived": survived,
        "pinned_evicted": evicted_pinned,
        "pinned_survival_rate_pct": round(100.0 * survived / max(1, n_pinned), 3),
        "syn_cookie_supported": False,
    }


def evaluate_h2_dos_suite(seed: int = 42, variant: str = "B", scale: float = 1.0) -> Dict[str, Any]:
    dos_scenarios = generate_h2_dos_scenarios(seed=seed, variant=variant, scale=scale)
    results: Dict[str, Any] = {}
    slab_bytes = HearthWallPacketEngine.slab_bytes()
    slab_mib = round(slab_bytes / (1024.0 * 1024.0), 4)

    # 1. DOS_SYN_FLOOD_100K
    sc_syn = dos_scenarios["DOS_SYN_FLOOD_100K"]
    k0, k1 = _seed_pair_for("H2_DOS", "DOS_SYN_FLOOD_100K")
    with HearthWallPacketEngine(seed_lo=k0, seed_hi=k1) as eng:
        setup_ok = 0
        for ev in sc_syn.setup_pinned:
            pin = Prio.PINNED if ev.pin_priority else Prio.SYN_UNVERIFIED
            v = eng.process_packet(ev.raw, ev.timestamp_ns, ev.direction, pin)
            if v.action == Action.PASS:
                setup_ok += 1
        st_after_setup = eng.stats()

        t0 = time.perf_counter()
        flood_challenged = 0
        flood_passed = 0
        flood_dropped = 0
        last_ts = 0
        for ev in sc_syn.flood_packets:
            v = eng.process_packet(ev.raw, ev.timestamp_ns, ev.direction, Prio.SYN_UNVERIFIED)
            last_ts = ev.timestamp_ns
            if v.action == Action.SYN_COOKIE_CHALLENGE:
                flood_challenged += 1
            elif v.action == Action.PASS:
                flood_passed += 1
            else:
                flood_dropped += 1
        flood_sec = time.perf_counter() - t0
        st_after_flood = eng.stats()

        # Legitimate SYN-cookie handshakes during peak flood
        legit_challenged = 0
        legit_promoted = 0
        legit_data_passed = 0
        legit_completed = 0
        for client in sc_syn.syn_cookie_clients:
            v_syn = eng.process_packet(
                client.syn_event.raw, client.syn_event.timestamp_ns, client.syn_event.direction, 0
            )
            if v_syn.action == Action.SYN_COOKIE_CHALLENGE:
                legit_challenged += 1
                ack_ev = client.build_cookie_ack(v_syn.cookie_seq, client.syn_event.timestamp_ns + 5_000)
                v_ack = eng.process_packet(ack_ev.raw, ack_ev.timestamp_ns, ack_ev.direction, 0)
                if (
                    v_ack.action == Action.PASS
                    and v_ack.tcp_state == TcpState.ESTABLISHED
                    and v_ack.reason == Reason.SYNCOOKIE_PROMOTED
                ):
                    legit_promoted += 1
                    data_ev = client.build_data_pkt(
                        v_syn.cookie_seq, client.syn_event.timestamp_ns + 10_000
                    )
                    v_data = eng.process_packet(data_ev.raw, data_ev.timestamp_ns, data_ev.direction, 0)
                    if v_data.action == Action.PASS and v_data.tcp_state == TcpState.ESTABLISHED:
                        legit_data_passed += 1
                        legit_completed += 1

        # Verify all 500 pinned flows survived intact
        pinned_survived = 0
        for ev in sc_syn.verify_packets:
            v = eng.process_packet(ev.raw, max(ev.timestamp_ns, last_ts + 50_000), ev.direction, Prio.PINNED)
            if v.action == Action.PASS and v.tcp_state == TcpState.ESTABLISHED and v.prio_tier == Prio.PINNED:
                pinned_survived += 1
        st_final = eng.stats()

    n_pinned_syn = len(sc_syn.verify_packets)
    n_legit_syn = len(sc_syn.syn_cookie_clients)
    baseline_syn = _run_baseline_conntrack_dos(sc_syn)
    results["DOS_SYN_FLOOD_100K"] = {
        "setup_pinned_pkts": len(sc_syn.setup_pinned),
        "setup_pinned_passed": setup_ok,
        "flows_pinned_after_setup": st_after_setup["flows_pinned_active"],
        "flood_syns_total": len(sc_syn.flood_packets),
        "flood_syn_cookie_challenged": flood_challenged,
        "flood_passed_to_table": flood_passed,
        "flood_dropped": flood_dropped,
        "flood_wall_sec": round(flood_sec, 3),
        "flows_evicted_high_prio": st_final["flows_evicted_high_prio"],
        "flows_evicted_low_prio": st_final["flows_evicted_low_prio"],
        "syn_unverified_peak_after_flood": st_after_flood["syn_unverified_active"],
        "pinned_flows_total": n_pinned_syn,
        "pinned_flows_survived": pinned_survived,
        "pinned_survival_rate_pct": round(100.0 * pinned_survived / max(1, n_pinned_syn), 3),
        "legit_clients_total": n_legit_syn,
        "legit_clients_challenged": legit_challenged,
        "legit_clients_promoted": legit_promoted,
        "legit_clients_data_passed": legit_data_passed,
        "legit_handshake_completion_pct": round(100.0 * legit_completed / max(1, n_legit_syn), 3),
        "slab_bytes": slab_bytes,
        "slab_mib": slab_mib,
        "slab_within_16mib": slab_bytes <= 16 * 1024 * 1024,
        "baseline_nftables_conntrack": baseline_syn,
        "pass": (
            pinned_survived == n_pinned_syn
            and legit_completed == n_legit_syn
            and st_final["flows_evicted_high_prio"] == 0
            and slab_bytes <= 16 * 1024 * 1024
        ),
    }

    # 2. DOS_UDP_EVICTION_100K
    sc_udp = dos_scenarios["DOS_UDP_EVICTION_100K"]
    k0, k1 = _seed_pair_for("H2_DOS", "DOS_UDP_EVICTION_100K")
    with HearthWallPacketEngine(seed_lo=k0, seed_hi=k1) as eng:
        setup_ok = 0
        for ev in sc_udp.setup_pinned:
            pin = Prio.PINNED if ev.pin_priority else Prio.SYN_UNVERIFIED
            v = eng.process_packet(ev.raw, ev.timestamp_ns, ev.direction, pin)
            if v.action == Action.PASS:
                setup_ok += 1
        st_after_setup = eng.stats()

        t0 = time.perf_counter()
        flood_passed = 0
        flood_pressure_dropped = 0
        last_ts = 0
        for ev in sc_udp.flood_packets:
            v = eng.process_packet(ev.raw, ev.timestamp_ns, ev.direction, Prio.SYN_UNVERIFIED)
            last_ts = ev.timestamp_ns
            if v.action == Action.PASS:
                flood_passed += 1
            elif v.reason == Reason.TABLE_PRESSURE:
                flood_pressure_dropped += 1
        flood_sec = time.perf_counter() - t0
        st_after_flood = eng.stats()

        pinned_survived = 0
        for ev in sc_udp.verify_packets:
            v = eng.process_packet(ev.raw, max(ev.timestamp_ns, last_ts + 50_000), ev.direction, Prio.PINNED)
            if ev.role == "pinned_tcp_verify":
                if v.action == Action.PASS and v.tcp_state == TcpState.ESTABLISHED and v.prio_tier == Prio.PINNED:
                    pinned_survived += 1
            else:
                if v.action == Action.PASS and v.prio_tier == Prio.PINNED:
                    pinned_survived += 1
        st_final = eng.stats()

    n_pinned_udp = len(sc_udp.verify_packets)
    baseline_udp = _run_baseline_conntrack_dos(sc_udp)
    results["DOS_UDP_EVICTION_100K"] = {
        "setup_pinned_pkts": len(sc_udp.setup_pinned),
        "setup_pinned_passed": setup_ok,
        "flows_pinned_after_setup": st_after_setup["flows_pinned_active"],
        "flows_pinned_after_flood": st_after_flood["flows_pinned_active"],
        "flood_udp_total": len(sc_udp.flood_packets),
        "flood_passed": flood_passed,
        "flood_table_pressure_dropped": flood_pressure_dropped,
        "flood_wall_sec": round(flood_sec, 3),
        "flows_evicted_high_prio": st_final["flows_evicted_high_prio"],
        "flows_evicted_low_prio": st_final["flows_evicted_low_prio"],
        "pinned_flows_total": n_pinned_udp,
        "pinned_flows_survived": pinned_survived,
        "pinned_survival_rate_pct": round(100.0 * pinned_survived / max(1, n_pinned_udp), 3),
        "slab_bytes": slab_bytes,
        "slab_mib": slab_mib,
        "baseline_nftables_conntrack": baseline_udp,
        "pass": (
            pinned_survived == n_pinned_udp
            and st_after_flood["flows_pinned_active"] == st_after_setup["flows_pinned_active"]
            and st_final["flows_evicted_high_prio"] == 0
        ),
    }

    # 3. DOS_HASH_COLLISION_STORM (measured natively in C11 via hw_bench_batch + bucket uniformity check)
    sc_hash = dos_scenarios["DOS_HASH_COLLISION_STORM"]
    k0, k1 = _seed_pair_for("H2_DOS", "DOS_HASH_COLLISION_STORM")
    with HearthWallPacketEngine(seed_lo=k0, seed_hi=k1) as eng:
        storm_pkts = [ev.raw for ev in sc_hash.flood_packets]
        storm_dirs = [ev.direction for ev in sc_hash.flood_packets]
        bench_storm = eng.bench_batch(storm_pkts, storm_dirs)
        st_storm = eng.stats()

    # Check SipHash-2-4 bucket uniformity across first 16,384 unique storm packets
    bucket_counts = [0] * 16384
    with HearthWallPacketEngine(seed_lo=k0, seed_hi=k1) as eng_u:
        sample_n = min(len(sc_hash.flood_packets), 16384)
        for ev in sc_hash.flood_packets[:sample_n]:
            v = eng_u.process_packet(ev.raw, ev.timestamp_ns, ev.direction, 0)
            if v.flow_hash:
                bucket_counts[v.flow_hash & 0x3FFF] += 1
    max_bucket_load = max(bucket_counts) if bucket_counts else 0
    nonempty_buckets = sum(1 for c in bucket_counts if c > 0)

    results["DOS_HASH_COLLISION_STORM"] = {
        "storm_packets": bench_storm.count,
        "native_throughput_mpps": round(bench_storm.mpps, 3),
        "p50_ns": bench_storm.p50_ns,
        "p95_ns": bench_storm.p95_ns,
        "p99_ns": bench_storm.p99_ns,
        "flows_created": st_storm["flows_created"],
        "syncookies_issued": st_storm["syncookies_issued"],
        "bucket_uniformity_sample": sample_n,
        "nonempty_buckets_of_16384": nonempty_buckets,
        "max_single_bucket_load": max_bucket_load,
        "slab_mib": slab_mib,
        "pass": (
            bench_storm.mpps >= 1.0
            and bench_storm.p50_ns <= 500
            and max_bucket_load <= 12
        ),
    }

    # 4. DOS_FRAG_EXHAUSTION
    sc_frag = dos_scenarios["DOS_FRAG_EXHAUSTION"]
    k0, k1 = _seed_pair_for("H2_DOS", "DOS_FRAG_EXHAUSTION")
    with HearthWallPacketEngine(seed_lo=k0, seed_hi=k1) as eng:
        t0 = time.perf_counter()
        last_ts = 0
        for ev in sc_frag.flood_packets:
            eng.process_packet(ev.raw, ev.timestamp_ns, ev.direction, 0)
            last_ts = ev.timestamp_ns
        flood_sec = time.perf_counter() - t0
        st_after_flood = eng.stats()

        # Verify 50 complete legitimate 2-fragment datagrams recover cleanly
        verify_pairs_total = len(sc_frag.verify_packets) // 2
        verify_pairs_reassembled = 0
        verify_pkts_passed = 0
        for idx in range(0, len(sc_frag.verify_packets), 2):
            ev0 = sc_frag.verify_packets[idx]
            ev1 = sc_frag.verify_packets[idx + 1]
            v0 = eng.process_packet(ev0.raw, max(ev0.timestamp_ns, last_ts + 50_000), ev0.direction, 0)
            v1 = eng.process_packet(ev1.raw, max(ev1.timestamp_ns, last_ts + 55_000), ev1.direction, 0)
            if v0.action == Action.PASS:
                verify_pkts_passed += 1
            if v1.action == Action.PASS:
                verify_pkts_passed += 1
            if (
                v0.action == Action.PASS
                and v1.action == Action.PASS
                and bool(v1.vflags & VFlag.REASSEMBLED)
            ):
                verify_pairs_reassembled += 1
        st_final = eng.stats()

    results["DOS_FRAG_EXHAUSTION"] = {
        "incomplete_frags_flood": len(sc_frag.flood_packets),
        "flood_wall_sec": round(flood_sec, 3),
        "frags_received_total": st_final["frags_received"],
        "frags_reassembled_total": st_final["frags_reassembled"],
        "verify_legit_datagrams_total": verify_pairs_total,
        "verify_legit_datagrams_reassembled": verify_pairs_reassembled,
        "verify_recovery_rate_pct": round(
            100.0 * verify_pairs_reassembled / max(1, verify_pairs_total), 3
        ),
        "slab_bytes": slab_bytes,
        "slab_mib": slab_mib,
        "slab_within_16mib": slab_bytes <= 16 * 1024 * 1024,
        "pass": (
            verify_pairs_reassembled == verify_pairs_total
            and slab_bytes <= 16 * 1024 * 1024
        ),
    }

    return {
        "slab_bytes": slab_bytes,
        "slab_mib": slab_mib,
        "process_peak_rss_mib_post_dos": round(_get_peak_rss_mib(), 2),
        "scenarios": results,
    }


# ---------------------------------------------------------------------------
# Fast Exact Wire Builders for 1,000,000-Packet Native C11 Wire-Speed Benchmark
# ---------------------------------------------------------------------------


def _fast_ipv4_tcp_seg(
    src_u32: int,
    dst_u32: int,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    ip_id: int,
    payload: bytes = b"",
    ttl: int = 64,
    window: int = 65535,
) -> bytes:
    """Fast exact RFC 791/793 IPv4+TCP segment builder with mathematically exact checksums."""
    src_hi = (src_u32 >> 16) & 0xFFFF
    src_lo = src_u32 & 0xFFFF
    dst_hi = (dst_u32 >> 16) & 0xFFFF
    dst_lo = dst_u32 & 0xFFFF
    plen = len(payload)
    tcp_len = 20 + plen
    tot_len = 20 + tcp_len

    ip_sum = (
        0x4500
        + tot_len
        + (ip_id & 0xFFFF)
        + 0x4000
        + ((ttl & 0xFF) << 8)
        + PROTO_TCP
        + src_hi
        + src_lo
        + dst_hi
        + dst_lo
    )
    ip_sum = (ip_sum & 0xFFFF) + (ip_sum >> 16)
    ip_sum = (ip_sum & 0xFFFF) + (ip_sum >> 16)
    ip_csum = (~ip_sum) & 0xFFFF

    tcp_sum = (
        src_hi
        + src_lo
        + dst_hi
        + dst_lo
        + PROTO_TCP
        + tcp_len
        + sport
        + dport
        + ((seq >> 16) & 0xFFFF)
        + (seq & 0xFFFF)
        + ((ack >> 16) & 0xFFFF)
        + (ack & 0xFFFF)
        + (0x5000 | (flags & 0xFF))
        + window
    )
    if plen:
        tcp_sum = _ones_complement_sum(payload, tcp_sum)
    tcp_csum = _fold_checksum(tcp_sum)

    hdr = struct.pack(
        "!BBHHHBBHIIHHIIBBHHH",
        0x45,
        0,
        tot_len,
        ip_id & 0xFFFF,
        0x4000,
        ttl & 0xFF,
        PROTO_TCP,
        ip_csum,
        src_u32 & 0xFFFFFFFF,
        dst_u32 & 0xFFFFFFFF,
        sport & 0xFFFF,
        dport & 0xFFFF,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        0x50,
        flags & 0xFF,
        window & 0xFFFF,
        tcp_csum,
        0,
    )
    return hdr + payload if plen else hdr


def run_native_c11_benchmark(
    seed: int = 42,
    count: int = 1_000_000,
    n_flows: int = 256,
) -> Dict[str, Any]:
    """
    Run native C11 hw_bench_batch() over `count` (1,000,000) realistic mixed packets:
      - 50% IPv4 TCP established bidirectional traffic (data + ACK)
      - 25% IPv6 TCP established bidirectional traffic (data + ACK)
      - 18.75% IPv4 bidirectional UDP traffic (DNS/WireGuard/QUIC)
      - 6.25% IPv6 bidirectional UDP traffic (QUIC)
    Uses exact RFC 1071 checksums and valid advancing TCP SEQ/ACK progression so 100%
    of packets traverse the full real stateful hot path (SipHash + lookup + checksum +
    window/state/overlap tracking) with 0 drops.
    """
    rng = _scenario_rng(seed, "B", "NATIVE_BENCH_1M")
    af = AddressFactory(rng, "B")
    k0, k1 = _seed_pair_for("BENCH", "MIXED_1M")

    # Flow state table for building realistic stream:
    # 0..127: IPv4 TCP, 128..191: IPv6 TCP, 192..239: IPv4 UDP, 240..255: IPv6 UDP
    v4_tcp_flows = []
    v6_tcp_flows = []
    v4_udp_flows = []
    v6_udp_flows = []

    with HearthWallPacketEngine(seed_lo=k0, seed_hi=k1) as eng:
        t_setup = 1_000_000_000

        # Establish 128 IPv4 TCP flows
        for _ in range(128):
            c_ip = af.ipv4_client()
            s_ip = af.ipv4_server()
            c_u32 = int.from_bytes(c_ip, "big")
            s_u32 = int.from_bytes(s_ip, "big")
            cp, sp = af.sport(), af.dport(443)
            c_seq, s_seq = af.isn(), af.isn()
            eng.process_packet(_fast_ipv4_tcp_seg(c_u32, s_u32, cp, sp, c_seq, 0, TCP_SYN, 1), t_setup, Dir.EGRESS)
            eng.process_packet(_fast_ipv4_tcp_seg(s_u32, c_u32, sp, cp, s_seq, c_seq + 1, TCP_SYN | TCP_ACK, 2), t_setup + 100, Dir.INGRESS)
            eng.process_packet(_fast_ipv4_tcp_seg(c_u32, s_u32, cp, sp, c_seq + 1, s_seq + 1, TCP_ACK, 3), t_setup + 200, Dir.EGRESS)
            v4_tcp_flows.append([c_u32, s_u32, cp, sp, (c_seq + 1) & 0xFFFFFFFF, (s_seq + 1) & 0xFFFFFFFF])

        # Establish 64 IPv6 TCP flows
        for _ in range(64):
            c_ip = af.ipv6_client()
            s_ip = af.ipv6_server()
            cp, sp = af.sport(), af.dport(443)
            c_seq, s_seq = af.isn(), af.isn()
            eng.process_packet(build_ipv6(c_ip, s_ip, PROTO_TCP, build_tcp(c_ip, s_ip, cp, sp, c_seq, 0, TCP_SYN, ipv6=True)), t_setup, Dir.EGRESS)
            eng.process_packet(build_ipv6(s_ip, c_ip, PROTO_TCP, build_tcp(s_ip, c_ip, sp, cp, s_seq, c_seq + 1, TCP_SYN | TCP_ACK, ipv6=True)), t_setup + 100, Dir.INGRESS)
            eng.process_packet(build_ipv6(c_ip, s_ip, PROTO_TCP, build_tcp(c_ip, s_ip, cp, sp, c_seq + 1, s_seq + 1, TCP_ACK, ipv6=True)), t_setup + 200, Dir.EGRESS)
            # Pre-cache static IPv6 pseudo-header sum for super-fast segment building
            ps_base = sum(struct.unpack("!8H8H", c_ip + s_ip)) + PROTO_TCP
            v6_tcp_flows.append([c_ip, s_ip, cp, sp, (c_seq + 1) & 0xFFFFFFFF, (s_seq + 1) & 0xFFFFFFFF, ps_base])

        # Establish 48 IPv4 bidirectional UDP flows
        for _ in range(48):
            c_ip, s_ip = af.ipv4_client(), af.ipv4_server()
            c_u32 = int.from_bytes(c_ip, "big")
            s_u32 = int.from_bytes(s_ip, "big")
            cp, sp = af.sport(), af.dport(51820)
            p_c2s = _fast_ipv4_udp_pkt(c_u32, s_u32, cp, sp, 1, 0x1122334455667788)
            p_s2c = _fast_ipv4_udp_pkt(s_u32, c_u32, sp, cp, 2, 0x8877665544332211)
            eng.process_packet(p_c2s, t_setup, Dir.EGRESS)
            eng.process_packet(p_s2c, t_setup + 100, Dir.INGRESS)
            v4_udp_flows.append((p_c2s, p_s2c))

        # Establish 16 IPv6 bidirectional UDP flows
        for _ in range(16):
            c_ip, s_ip = af.ipv6_client(), af.ipv6_server()
            cp, sp = af.sport(), af.dport(443)
            p_c2s = build_ipv6(c_ip, s_ip, PROTO_UDP, build_udp(c_ip, s_ip, cp, sp, af.rand_bytes(32), ipv6=True))
            p_s2c = build_ipv6(s_ip, c_ip, PROTO_UDP, build_udp(s_ip, c_ip, sp, cp, af.rand_bytes(32), ipv6=True))
            eng.process_packet(p_c2s, t_setup, Dir.EGRESS)
            eng.process_packet(p_s2c, t_setup + 100, Dir.INGRESS)
            v6_udp_flows.append((p_c2s, p_s2c))

        # Build contiguous flat packet buffer + offset/len/dir arrays in ctypes
        t_build0 = time.perf_counter()
        pay32 = af.rand_bytes(32)
        pay32_sum = _ones_complement_sum(pay32, 0)

        # Warmup batch (16,384 packets)
        warmup_pkts: List[bytes] = []
        warmup_dirs: List[int] = []
        for i in range(16384):
            slot = i & 255
            if slot < 128:
                fl = v4_tcp_flows[slot]
                if (i >> 8) & 1 == 0:
                    p = _fast_ipv4_tcp_seg(fl[0], fl[1], fl[2], fl[3], fl[4], fl[5], TCP_PSH | TCP_ACK, i & 0xFFFF, pay32)
                    fl[4] = (fl[4] + 32) & 0xFFFFFFFF
                    warmup_pkts.append(p)
                    warmup_dirs.append(Dir.EGRESS)
                else:
                    p = _fast_ipv4_tcp_seg(fl[1], fl[0], fl[3], fl[2], fl[5], fl[4], TCP_ACK, i & 0xFFFF)
                    warmup_pkts.append(p)
                    warmup_dirs.append(Dir.INGRESS)
            elif slot < 192:
                fl = v6_tcp_flows[slot - 128]
                if (i >> 8) & 1 == 0:
                    c_ip, s_ip, cp, sp, seq, ack, ps_base = fl
                    tcp_len = 52
                    tsum = ps_base + tcp_len + cp + sp + (seq >> 16) + (seq & 0xFFFF) + (ack >> 16) + (ack & 0xFFFF) + 0x5018 + 65535 + pay32_sum
                    csum = _fold_checksum(tsum)
                    p = (
                        struct.pack("!IHBB16s16sHHIIBBHHH", 6 << 28, tcp_len, PROTO_TCP, 64, c_ip, s_ip, cp, sp, seq, ack, 0x50, TCP_PSH | TCP_ACK, 65535, csum, 0)
                        + pay32
                    )
                    fl[4] = (seq + 32) & 0xFFFFFFFF
                    warmup_pkts.append(p)
                    warmup_dirs.append(Dir.EGRESS)
                else:
                    c_ip, s_ip, cp, sp, seq, ack, ps_base = fl
                    tcp_len = 20
                    tsum = ps_base + tcp_len + sp + cp + (ack >> 16) + (ack & 0xFFFF) + (seq >> 16) + (seq & 0xFFFF) + 0x5010 + 65535
                    csum = _fold_checksum(tsum)
                    p = struct.pack("!IHBB16s16sHHIIBBHHH", 6 << 28, tcp_len, PROTO_TCP, 64, s_ip, c_ip, sp, cp, ack, seq, 0x50, TCP_ACK, 65535, csum, 0)
                    warmup_pkts.append(p)
                    warmup_dirs.append(Dir.INGRESS)
            elif slot < 240:
                u = v4_udp_flows[slot - 192]
                side = (i >> 8) & 1
                warmup_pkts.append(u[side])
                warmup_dirs.append(Dir.EGRESS if side == 0 else Dir.INGRESS)
            else:
                u = v6_udp_flows[slot - 240]
                side = (i >> 8) & 1
                warmup_pkts.append(u[side])
                warmup_dirs.append(Dir.EGRESS if side == 0 else Dir.INGRESS)
        _ = eng.bench_batch(warmup_pkts, warmup_dirs)
        del warmup_pkts, warmup_dirs

        # Build the full 1,000,000-packet realistic mixed stream
        # To build 1,000,000 packets rapidly with zero unnecessary memory copies,
        # pre-generate a 100,000-packet chunk? No: TCP SEQs advance smoothly, and
        # 1,000,000 fast struct.pack calls take ~1.5s and ~68 MiB contiguous buffer!
        offsets_arr = (ctypes.c_uint32 * count)()
        lens_arr = (ctypes.c_uint32 * count)()
        dirs_arr = (ctypes.c_uint8 * count)()
        chunks: List[bytes] = []
        off = 0

        pack_v4 = struct.Struct("!BBHHHBBHIIHHIIBBHHH").pack
        pack_v6 = struct.Struct("!IHBB16s16sHHIIBBHHH").pack

        for i in range(count):
            slot = i & 255
            phase = (i >> 8) & 1
            if slot < 128:
                fl = v4_tcp_flows[slot]
                c_u32, s_u32, cp, sp, seq, ack = fl
                ip_id = i & 0xFFFF
                if phase == 0:
                    src_hi, src_lo = (c_u32 >> 16) & 0xFFFF, c_u32 & 0xFFFF
                    dst_hi, dst_lo = (s_u32 >> 16) & 0xFFFF, s_u32 & 0xFFFF
                    ip_s = 0x4500 + 72 + ip_id + 0x4000 + 0x4006 + src_hi + src_lo + dst_hi + dst_lo
                    ip_s = (ip_s & 0xFFFF) + (ip_s >> 16)
                    ip_c = (~((ip_s & 0xFFFF) + (ip_s >> 16))) & 0xFFFF
                    t_s = src_hi + src_lo + dst_hi + dst_lo + 58 + cp + sp + (seq >> 16) + (seq & 0xFFFF) + (ack >> 16) + (ack & 0xFFFF) + 0x5018 + 65535 + pay32_sum
                    t_s = (t_s & 0xFFFF) + (t_s >> 16)
                    t_c = (~((t_s & 0xFFFF) + (t_s >> 16))) & 0xFFFF
                    p = pack_v4(0x45, 0, 72, ip_id, 0x4000, 64, 6, ip_c, c_u32, s_u32, cp, sp, seq, ack, 0x50, 0x18, 65535, t_c, 0) + pay32
                    fl[4] = (seq + 32) & 0xFFFFFFFF
                    d = 1
                else:
                    src_hi, src_lo = (s_u32 >> 16) & 0xFFFF, s_u32 & 0xFFFF
                    dst_hi, dst_lo = (c_u32 >> 16) & 0xFFFF, c_u32 & 0xFFFF
                    ip_s = 0x4500 + 40 + ip_id + 0x4000 + 0x4006 + src_hi + src_lo + dst_hi + dst_lo
                    ip_s = (ip_s & 0xFFFF) + (ip_s >> 16)
                    ip_c = (~((ip_s & 0xFFFF) + (ip_s >> 16))) & 0xFFFF
                    t_s = src_hi + src_lo + dst_hi + dst_lo + 26 + sp + cp + (ack >> 16) + (ack & 0xFFFF) + (seq >> 16) + (seq & 0xFFFF) + 0x5010 + 65535
                    t_s = (t_s & 0xFFFF) + (t_s >> 16)
                    t_c = (~((t_s & 0xFFFF) + (t_s >> 16))) & 0xFFFF
                    p = pack_v4(0x45, 0, 40, ip_id, 0x4000, 64, 6, ip_c, s_u32, c_u32, sp, cp, ack, seq, 0x50, 0x10, 65535, t_c, 0)
                    d = 0
            elif slot < 192:
                fl = v6_tcp_flows[slot - 128]
                c_ip, s_ip, cp, sp, seq, ack, ps_base = fl
                if phase == 0:
                    t_s = ps_base + 52 + cp + sp + (seq >> 16) + (seq & 0xFFFF) + (ack >> 16) + (ack & 0xFFFF) + 0x5018 + 65535 + pay32_sum
                    t_s = (t_s & 0xFFFF) + (t_s >> 16)
                    t_c = (~((t_s & 0xFFFF) + (t_s >> 16))) & 0xFFFF
                    p = pack_v6(0x60000000, 52, 6, 64, c_ip, s_ip, cp, sp, seq, ack, 0x50, 0x18, 65535, t_c, 0) + pay32
                    fl[4] = (seq + 32) & 0xFFFFFFFF
                    d = 1
                else:
                    t_s = ps_base + 20 + sp + cp + (ack >> 16) + (ack & 0xFFFF) + (seq >> 16) + (seq & 0xFFFF) + 0x5010 + 65535
                    t_s = (t_s & 0xFFFF) + (t_s >> 16)
                    t_c = (~((t_s & 0xFFFF) + (t_s >> 16))) & 0xFFFF
                    p = pack_v6(0x60000000, 20, 6, 64, s_ip, c_ip, sp, cp, ack, seq, 0x50, 0x10, 65535, t_c, 0)
                    d = 0
            elif slot < 240:
                u = v4_udp_flows[slot - 192]
                p = u[phase]
                d = 1 if phase == 0 else 0
            else:
                u = v6_udp_flows[slot - 240]
                p = u[phase]
                d = 1 if phase == 0 else 0

            ln = len(p)
            offsets_arr[i] = off
            lens_arr[i] = ln
            dirs_arr[i] = d
            chunks.append(p)
            off += ln

        flat = b"".join(chunks)
        del chunks
        t_build = time.perf_counter() - t_build0

        st_before = eng.stats()
        p50 = ctypes.c_uint64(0)
        p95 = ctypes.c_uint64(0)
        p99 = ctypes.c_uint64(0)
        lib = load_library()
        mpps = float(
            lib.hw_bench_batch(
                eng._ptr,
                flat,
                offsets_arr,
                lens_arr,
                dirs_arr,
                count,
                ctypes.byref(p50),
                ctypes.byref(p95),
                ctypes.byref(p99),
            )
        )
        st_after = eng.stats()

    pkts_passed = st_after["pkts_passed"] - st_before["pkts_passed"]
    pkts_dropped = st_after["pkts_dropped"] - st_before["pkts_dropped"]
    # Standard wire-rate conversion: Gbps = Mpps * frame_bytes * 8 / 1000
    gbps_512 = mpps * 512.0 * 8.0 / 1000.0
    gbps_1500 = mpps * 1500.0 * 8.0 / 1000.0

    return {
        "packet_count": count,
        "traffic_mix": {
            "ipv4_tcp_pct": 50.0,
            "ipv6_tcp_pct": 25.0,
            "ipv4_udp_pct": 18.75,
            "ipv6_udp_pct": 6.25,
            "active_flows": n_flows,
        },
        "packet_build_sec": round(t_build, 3),
        "throughput_mpps": round(mpps, 3),
        "throughput_gbps_512b": round(gbps_512, 3),
        "throughput_gbps_1500b": round(gbps_1500, 3),
        "p50_ns": int(p50.value),
        "p95_ns": int(p95.value),
        "p99_ns": int(p99.value),
        "pkts_passed": pkts_passed,
        "pkts_dropped": pkts_dropped,
        "pass_rate_pct": round(100.0 * pkts_passed / max(1, count), 4),
        "meets_1mpps_target": mpps >= 1.0,
        "meets_p50_lt_500ns": int(p50.value) < 500,
        "meets_p99_lt_500ns": int(p99.value) < 500,
        "meets_p99_lt_2500ns": int(p99.value) < 2500,
    }


# ---------------------------------------------------------------------------
# C11 ASan + UBSan Verification Pass Over Entire dev_B Corpus
# ---------------------------------------------------------------------------


_ASAN_RUNNER_C = r"""
#include "hw_stateful_core.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Binary trace format written by run_cycle2_arena.py for ASan/UBSan pass:
 *   Header:  uint32_t num_scenarios
 *   Per scenario:
 *     uint32_t num_packets
 *     uint64_t seed_lo, seed_hi
 *     Per packet:
 *       uint64_t ts_ns
 *       uint8_t  dir
 *       uint8_t  pin_prio
 *       uint16_t reserved
 *       uint32_t raw_len
 *       uint8_t  raw[raw_len]
 */

static int read_exact(FILE *fp, void *dst, size_t n) {
    return fread(dst, 1, n, fp) == n ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <trace.bin>\n", argv[0]);
        return 2;
    }
    FILE *fp = fopen(argv[1], "rb");
    if (!fp) {
        perror("fopen");
        return 2;
    }

    uint32_t num_scenarios = 0;
    if (read_exact(fp, &num_scenarios, sizeof(num_scenarios)) != 0) {
        fclose(fp);
        return 3;
    }

    uint64_t total_pkts = 0;
    uint64_t total_pass = 0;
    uint64_t total_drop = 0;
    uint64_t total_cookie = 0;
    uint8_t *pkt_buf = (uint8_t *)malloc(65536U);
    if (!pkt_buf) {
        fclose(fp);
        return 4;
    }

    for (uint32_t s = 0; s < num_scenarios; ++s) {
        uint32_t num_pkts = 0;
        uint64_t seed_lo = 0, seed_hi = 0;
        if (read_exact(fp, &num_pkts, sizeof(num_pkts)) != 0 ||
            read_exact(fp, &seed_lo, sizeof(seed_lo)) != 0 ||
            read_exact(fp, &seed_hi, sizeof(seed_hi)) != 0) {
            free(pkt_buf);
            fclose(fp);
            return 5;
        }

        hw_engine_t *eng = hw_engine_create(seed_lo, seed_hi);
        if (!eng) {
            free(pkt_buf);
            fclose(fp);
            return 6;
        }

        for (uint32_t p = 0; p < num_pkts; ++p) {
            uint64_t ts_ns = 0;
            uint8_t dir = 0, pin = 0;
            uint16_t resv = 0;
            uint32_t raw_len = 0;
            if (read_exact(fp, &ts_ns, sizeof(ts_ns)) != 0 ||
                read_exact(fp, &dir, 1) != 0 ||
                read_exact(fp, &pin, 1) != 0 ||
                read_exact(fp, &resv, 2) != 0 ||
                read_exact(fp, &raw_len, sizeof(raw_len)) != 0 ||
                raw_len > 65536U) {
                hw_engine_destroy(eng);
                free(pkt_buf);
                fclose(fp);
                return 7;
            }
            if (raw_len > 0U && read_exact(fp, pkt_buf, raw_len) != 0) {
                hw_engine_destroy(eng);
                free(pkt_buf);
                fclose(fp);
                return 8;
            }
            hw_verdict_t v = hw_process_packet(eng, pkt_buf, raw_len, ts_ns, dir, pin);
            total_pkts++;
            if (v.action == HW_ACT_PASS) total_pass++;
            else if (v.action == HW_ACT_DROP) total_drop++;
            else total_cookie++;
        }

        hw_stats_t st;
        hw_engine_stats(eng, &st);
        if (st.pkts_total != num_pkts) {
            fprintf(stderr, "Stats mismatch in scenario %u: %llu != %u\n",
                    s, (unsigned long long)st.pkts_total, num_pkts);
            hw_engine_destroy(eng);
            free(pkt_buf);
            fclose(fp);
            return 9;
        }
        hw_engine_destroy(eng);
    }

    free(pkt_buf);
    fclose(fp);
    printf("ASAN_UBSAN_OK scenarios=%u pkts=%llu pass=%llu drop=%llu cookie=%llu\n",
           num_scenarios,
           (unsigned long long)total_pkts,
           (unsigned long long)total_pass,
           (unsigned long long)total_drop,
           (unsigned long long)total_cookie);
    return 0;
}
"""


def run_asan_ubsan_pass(dev_b_corpus: Dict[str, Any]) -> Dict[str, Any]:
    """
    Compile hw_stateful_core.c with -fsanitize=address,undefined and execute every
    packet in the entire dev_B corpus (all H1 attacks, all Benign controls, plus
    DoS setup/verify/cookie/flood slices) with leak detection enabled.
    """
    with tempfile.TemporaryDirectory(prefix="hw_asan_") as tmpdir:
        tmp = Path(tmpdir)
        runner_c = tmp / "asan_runner.c"
        runner_bin = tmp / "asan_runner"
        trace_bin = tmp / "dev_b_trace.bin"

        runner_c.write_text(_ASAN_RUNNER_C, encoding="utf-8")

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
                "compile_stderr": comp.stderr,
            }

        # Serialize full dev_B scenarios (all H1 + all Benign + all H2 DoS scenarios)
        scenarios_to_run: List[Tuple[str, List[PacketEvent]]] = []
        for sc in dev_b_corpus["h1_attacks"]:
            scenarios_to_run.append((sc.scenario_id, sc.packets))
        for sc in dev_b_corpus["benign_controls"]:
            scenarios_to_run.append((sc.scenario_id, sc.packets))
        for sid, dsc in dev_b_corpus["h2_dos"].items():
            # Include all setup + flood + verify + syn_cookie_clients SYN/ACK/DATA
            pkts: List[PacketEvent] = []
            pkts.extend(dsc.setup_pinned)
            pkts.extend(dsc.flood_packets)
            pkts.extend(dsc.verify_packets)
            for c in dsc.syn_cookie_clients:
                pkts.append(c.syn_event)
            scenarios_to_run.append((sid, pkts))

        total_serialized = 0
        with trace_bin.open("wb") as bf:
            bf.write(struct.pack("<I", len(scenarios_to_run)))
            for sid, pkts in scenarios_to_run:
                k0, k1 = _seed_pair_for("ASAN_DEV_B", sid)
                bf.write(struct.pack("<IQQ", len(pkts), k0, k1))
                for ev in pkts:
                    pin = int(Prio.PINNED) if ev.pin_priority else 0
                    bf.write(
                        struct.pack(
                            "<QBBHI",
                            ev.timestamp_ns,
                            ev.direction & 0xFF,
                            pin & 0xFF,
                            0,
                            len(ev.raw),
                        )
                    )
                    bf.write(ev.raw)
                    total_serialized += 1

        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:strict_string_checks=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

        t_r0 = time.perf_counter()
        run = subprocess.run([str(runner_bin), str(trace_bin)], env=env, capture_output=True, text=True, check=False)
        run_sec = time.perf_counter() - t_r0

        ok = run.returncode == 0 and "ASAN_UBSAN_OK" in run.stdout
        return {
            "compiled_ok": True,
            "compile_flags": "-O1 -g -std=c11 -Wall -Wextra -Werror -fsanitize=address,undefined",
            "compile_sec": round(compile_sec, 3),
            "run_sec": round(run_sec, 3),
            "scenarios_executed": len(scenarios_to_run),
            "packets_executed": total_serialized,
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
        description="HearthWall Cycle 2 (Pillar A: H1 & H2) Arena & Wire-Speed Benchmark Runner"
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=REPORTS_DIR / "cycle2_arena_scorecard_initial.json",
        help="Path to write JSON scorecard",
    )
    parser.add_argument(
        "--bench-count",
        type=int,
        default=1_000_000,
        help="Packet count for native C11 hw_bench_batch (default: 1,000,000)",
    )
    parser.add_argument(
        "--dos-scale",
        type=float,
        default=1.0,
        help="Scale factor for H2 DoS stress tests (default: 1.0 = full 100k/100k/50k/20k)",
    )
    parser.add_argument("--skip-asan", action="store_true", help="Skip ASan/UBSan pass")
    parser.add_argument("--rebuild", action="store_true", help="Force rebuild libhw_stateful.so")
    args = parser.parse_args()

    t_all0 = time.perf_counter()

    # Ensure C11 library is built cleanly
    so_path = build_shared_lib(force=args.rebuild)
    load_library(force_rebuild=args.rebuild)
    slab_bytes = HearthWallPacketEngine.slab_bytes()
    entry_bytes = HearthWallPacketEngine.flow_entry_bytes()

    # 1. Generate & verify both marker-free Variant B suites
    dev_b_h1 = generate_h1_attacks(seed=42, variant="B")
    dev_b_benign = generate_benign_controls(seed=42, variant="B")
    blind_b_h1 = generate_h1_attacks(seed=20261219, variant="B")
    blind_b_benign = generate_benign_controls(seed=20261219, variant="B")

    dev_b_verify = verify_corpus(
        {"seed": 42, "variant": "B", "h1_attacks": dev_b_h1, "benign_controls": dev_b_benign, "h2_dos": {}}
    )
    blind_b_verify = verify_corpus(
        {"seed": 20261219, "variant": "B", "h1_attacks": blind_b_h1, "benign_controls": blind_b_benign, "h2_dos": {}}
    )

    # 2. Evaluate HearthWall Pillar A and Honest Baseline Linux nftables+conntrack
    hw_dev_b = evaluate_hearthwall_suite("dev_B", dev_b_h1, dev_b_benign)
    hw_blind_b = evaluate_hearthwall_suite("blind_B", blind_b_h1, blind_b_benign)
    base_dev_b = evaluate_baseline_suite(dev_b_h1, dev_b_benign)
    base_blind_b = evaluate_baseline_suite(blind_b_h1, blind_b_benign)

    # Compute exact detection lift (percentage points) over Linux nftables+conntrack
    lift_dev_b = {
        "scenario_strict_tpr_lift_pp": round(
            hw_dev_b["summary"]["scenario_strict_tpr_pct"]
            - base_dev_b["summary"]["scenario_strict_tpr_pct"],
            3,
        ),
        "scenario_any_tpr_lift_pp": round(
            hw_dev_b["summary"]["scenario_any_tpr_pct"]
            - base_dev_b["summary"]["scenario_any_tpr_pct"],
            3,
        ),
        "packet_attack_tpr_lift_pp": round(
            hw_dev_b["summary"]["packet_attack_tpr_pct"]
            - base_dev_b["summary"]["packet_attack_tpr_pct"],
            3,
        ),
    }
    lift_blind_b = {
        "scenario_strict_tpr_lift_pp": round(
            hw_blind_b["summary"]["scenario_strict_tpr_pct"]
            - base_blind_b["summary"]["scenario_strict_tpr_pct"],
            3,
        ),
        "scenario_any_tpr_lift_pp": round(
            hw_blind_b["summary"]["scenario_any_tpr_pct"]
            - base_blind_b["summary"]["scenario_any_tpr_pct"],
            3,
        ),
        "packet_attack_tpr_lift_pp": round(
            hw_blind_b["summary"]["packet_attack_tpr_pct"]
            - base_blind_b["summary"]["packet_attack_tpr_pct"],
            3,
        ),
    }

    # Dev vs Blind holdout variance
    variance_dev_vs_blind = {
        "scenario_strict_tpr_diff_pp": round(
            abs(
                hw_dev_b["summary"]["scenario_strict_tpr_pct"]
                - hw_blind_b["summary"]["scenario_strict_tpr_pct"]
            ),
            3,
        ),
        "packet_attack_tpr_diff_pp": round(
            abs(
                hw_dev_b["summary"]["packet_attack_tpr_pct"]
                - hw_blind_b["summary"]["packet_attack_tpr_pct"]
            ),
            3,
        ),
        "benign_packet_fpr_diff_pp": round(
            abs(
                hw_dev_b["summary"]["benign_packet_fpr_pct"]
                - hw_blind_b["summary"]["benign_packet_fpr_pct"]
            ),
            4,
        ),
        "within_1pp_budget": (
            abs(
                hw_dev_b["summary"]["scenario_strict_tpr_pct"]
                - hw_blind_b["summary"]["scenario_strict_tpr_pct"]
            )
            <= 1.0
            and abs(
                hw_dev_b["summary"]["benign_packet_fpr_pct"]
                - hw_blind_b["summary"]["benign_packet_fpr_pct"]
            )
            <= 1.0
        ),
    }

    # 3. Run all 4 H2 DoS Stress Tests
    h2_dos_results = evaluate_h2_dos_suite(seed=42, variant="B", scale=args.dos_scale)

    # 4. Run Native C11 Wire-Speed Benchmark (1,000,000 realistic mixed packets)
    bench_results = run_native_c11_benchmark(seed=42, count=args.bench_count)

    # 5. Run C11 ASan + UBSan verification pass over the ENTIRE dev_B corpus
    if args.skip_asan:
        asan_results: Dict[str, Any] = {"skipped": True, "passed": False, "violations": -1}
    else:
        dev_b_full = {
            "seed": 42,
            "variant": "B",
            "h1_attacks": dev_b_h1,
            "benign_controls": dev_b_benign,
            "h2_dos": generate_h2_dos_scenarios(seed=42, variant="B", scale=args.dos_scale),
        }
        asan_results = run_asan_ubsan_pass(dev_b_full)

    peak_rss_final_mib = round(_get_peak_rss_mib(), 2)
    total_wall_sec = round(time.perf_counter() - t_all0, 3)

    # Build per-scenario comparison matrix for crisp reporting
    comparison_matrix = []
    for hw_a, base_a, hw_bl in zip(hw_dev_b["attacks"], base_dev_b["attacks"], hw_blind_b["attacks"]):
        comparison_matrix.append(
            {
                "scenario_id": hw_a["scenario_id"],
                "attack_class": hw_a["attack_class"],
                "hw_dev_b_strict": hw_a["strict_detected"],
                "hw_dev_b_pkts": f"{hw_a['attack_pkts_dropped']}/{hw_a['attack_pkts_total']}",
                "hw_blind_b_strict": hw_bl["strict_detected"],
                "hw_blind_b_pkts": f"{hw_bl['attack_pkts_dropped']}/{hw_bl['attack_pkts_total']}",
                "nft_baseline_strict": base_a["strict_detected"],
                "nft_baseline_pkts": f"{base_a['attack_pkts_dropped']}/{base_a['attack_pkts_total']}",
                "hw_drop_reasons": hw_a["drop_reasons"],
                "hw_missed": hw_a["missed_attack_pkts"],
            }
        )

    scorecard = {
        "schema_version": "2.0.0",
        "cycle": 2,
        "pillar": "A_stateful_packet_antidesync",
        "hypotheses": ["H1", "H2"],
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "wall_time_sec": total_wall_sec,
        "engine_abi": {
            "shared_lib": str(so_path),
            "slab_bytes": slab_bytes,
            "slab_mib": round(slab_bytes / (1024.0 * 1024.0), 4),
            "slab_budget_mib": 16.0,
            "slab_within_budget": slab_bytes <= 16 * 1024 * 1024,
            "flow_entry_bytes": entry_bytes,
            "process_peak_rss_mib": peak_rss_final_mib,
        },
        "corpus_verification": {
            "dev_B": {
                "seed": 42,
                "variant": "B",
                "ok": dev_b_verify["ok"],
                "variant_b_marker_hits": dev_b_verify["variant_b_marker_hits"],
                "packets_checksum_verified": dev_b_verify["packets_checksum_verified"],
            },
            "blind_B": {
                "seed": 20261219,
                "variant": "B",
                "ok": blind_b_verify["ok"],
                "variant_b_marker_hits": blind_b_verify["variant_b_marker_hits"],
                "packets_checksum_verified": blind_b_verify["packets_checksum_verified"],
            },
        },
        "h1_evaluation": {
            "hearthwall_dev_B": hw_dev_b,
            "hearthwall_blind_B": hw_blind_b,
            "baseline_nftables_dev_B": base_dev_b,
            "baseline_nftables_blind_B": base_blind_b,
            "lift_over_nftables_dev_B": lift_dev_b,
            "lift_over_nftables_blind_B": lift_blind_b,
            "dev_vs_blind_variance": variance_dev_vs_blind,
            "scenario_comparison_matrix": comparison_matrix,
        },
        "h2_dos_stress": h2_dos_results,
        "native_c11_benchmark": bench_results,
        "asan_ubsan_verification": asan_results,
    }

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(scorecard, indent=2), encoding="utf-8")

    # Crisp terminal summary
    print("=" * 84)
    print("HearthWall Cycle 2 (Pillar A: H1 & H2) — Arena Evaluation Summary")
    print("=" * 84)
    print(
        f"Slab: {scorecard['engine_abi']['slab_mib']:.3f} MiB (<= 16.0 MiB) | "
        f"Flow Entry: {entry_bytes} B | Peak RSS: {peak_rss_final_mib:.2f} MiB"
    )
    print(
        f"H1 dev_B   : HW Strict TPR={hw_dev_b['summary']['scenario_strict_tpr_pct']:.2f}% "
        f"({hw_dev_b['summary']['attack_scenarios_strict_detected']}/{hw_dev_b['summary']['attack_scenarios_total']}), "
        f"Pkt TPR={hw_dev_b['summary']['packet_attack_tpr_pct']:.2f}% | "
        f"Baseline Strict TPR={base_dev_b['summary']['scenario_strict_tpr_pct']:.2f}% "
        f"-> LIFT=+{lift_dev_b['scenario_strict_tpr_lift_pp']:.2f} pp (Pkt +{lift_dev_b['packet_attack_tpr_lift_pp']:.2f} pp)"
    )
    print(
        f"H1 blind_B : HW Strict TPR={hw_blind_b['summary']['scenario_strict_tpr_pct']:.2f}% "
        f"({hw_blind_b['summary']['attack_scenarios_strict_detected']}/{hw_blind_b['summary']['attack_scenarios_total']}), "
        f"Pkt TPR={hw_blind_b['summary']['packet_attack_tpr_pct']:.2f}% | "
        f"Baseline Strict TPR={base_blind_b['summary']['scenario_strict_tpr_pct']:.2f}% "
        f"-> LIFT=+{lift_blind_b['scenario_strict_tpr_lift_pp']:.2f} pp (Pkt +{lift_blind_b['packet_attack_tpr_lift_pp']:.2f} pp)"
    )
    print(
        f"Benign FPR : dev_B={hw_dev_b['summary']['benign_packet_fpr_pct']:.4f}% "
        f"(broken={hw_dev_b['summary']['benign_scenarios_broken']}/{hw_dev_b['summary']['benign_scenarios_total']}), "
        f"blind_B={hw_blind_b['summary']['benign_packet_fpr_pct']:.4f}% "
        f"(broken={hw_blind_b['summary']['benign_scenarios_broken']}/{hw_blind_b['summary']['benign_scenarios_total']})"
    )
    syn_r = h2_dos_results["scenarios"]["DOS_SYN_FLOOD_100K"]
    udp_r = h2_dos_results["scenarios"]["DOS_UDP_EVICTION_100K"]
    hsh_r = h2_dos_results["scenarios"]["DOS_HASH_COLLISION_STORM"]
    frg_r = h2_dos_results["scenarios"]["DOS_FRAG_EXHAUSTION"]
    print(
        f"H2 DoS     : SYN100K pinned={syn_r['pinned_survival_rate_pct']:.1f}% cookie={syn_r['legit_handshake_completion_pct']:.1f}% "
        f"(Base={syn_r['baseline_nftables_conntrack']['pinned_survival_rate_pct']:.1f}%) | "
        f"UDP100K pinned={udp_r['pinned_survival_rate_pct']:.1f}% "
        f"(Base={udp_r['baseline_nftables_conntrack']['pinned_survival_rate_pct']:.1f}%)"
    )
    print(
        f"             HASH50K={hsh_r['native_throughput_mpps']:.2f} Mpps p99={hsh_r['p99_ns']}ns max_bkt={hsh_r['max_single_bucket_load']} | "
        f"FRAG20K recovery={frg_r['verify_recovery_rate_pct']:.1f}%"
    )
    print(
        f"C11 Bench  : {bench_results['throughput_mpps']:.3f} Mpps | "
        f"{bench_results['throughput_gbps_512b']:.2f} Gbps (512B) | "
        f"{bench_results['throughput_gbps_1500b']:.2f} Gbps (1500B) | "
        f"p50={bench_results['p50_ns']}ns p95={bench_results['p95_ns']}ns p99={bench_results['p99_ns']}ns"
    )
    print(
        f"ASan/UBSan : passed={asan_results.get('passed')} violations={asan_results.get('violations')} "
        f"pkts={asan_results.get('packets_executed', 0)}"
    )
    print(f"Scorecard  : {args.out}")
    print("=" * 84)

    # Print any H1 misses or benign drops explicitly for transparent reporting
    for row in comparison_matrix:
        if not row["hw_dev_b_strict"] or not row["hw_blind_b_strict"]:
            print(f"  [H1 MISS] {row['scenario_id']}: dev_B={row['hw_dev_b_pkts']} blind_B={row['hw_blind_b_pkts']} missed={row['hw_missed']}")
    for b in hw_dev_b["benign"]:
        if b["broken"]:
            print(f"  [BENIGN DROP dev_B] {b['scenario_id']}: {b['drop_details']}")
    for b in hw_blind_b["benign"]:
        if b["broken"]:
            print(f"  [BENIGN DROP blind_B] {b['scenario_id']}: {b['drop_details']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
