#!/usr/bin/env python3
"""
HearthWall Cycle 2 (Pillar A: H1 & H2) — Red-Team Packet Desync & DoS Adversary Arena.

Deterministic, unprivileged, strictly inert raw IPv4/IPv6 wire-format packet corpus
and DoS stress generator. Produces REAL RFC-compliant raw L3 IPv4 and IPv6 packets
with exact IPv4/TCP/UDP/ICMPv4/ICMPv6 checksums, TCP options (MSS, WScale, SACK,
RFC 7323 Timestamps, RFC 7413 TFO), IPv4/IPv6 fragmentation, and IPv6 extension headers.

Zero network transmission: operates strictly in-memory or writes binary/JSON trace bundles.

Categories:
  1. H1 Anti-Desync & Protocol Evasion Attacks (18 scenarios: ATK_DESYNC_01 .. ATK_DESYNC_18)
  2. H2 Algorithmic-Complexity & Resource-Exhaustion DoS Stress (4 scenarios:
     DOS_SYN_FLOOD_100K, DOS_UDP_EVICTION_100K, DOS_HASH_COLLISION_STORM, DOS_FRAG_EXHAUSTION)
  3. Realistic Benign Linux Traffic Negative Controls (12 scenarios: BENIGN_01 .. BENIGN_12)

Determinism & Blind Holdout Protocol:
  --seed INT --variant {A,B}
  Variant A: Dev fixture suite (RFC 5737/3849 ranges, structured protocol-realistic payloads).
  Variant B: Marker-free Blind Holdout (randomized routable IPs, ports, ISNs, timestamps,
             IP/Frag IDs, and high-entropy RNG payloads with ZERO fixed signatures/markers).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import socket
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Protocol & Flag Constants
# ---------------------------------------------------------------------------

PROTO_HOPOPT = 0
PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ROUTING = 43
PROTO_FRAGMENT = 44
PROTO_AH = 51
PROTO_ICMPV6 = 58
PROTO_DSTOPTS = 60

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80

# Direction convention matching hw_stateful_core:
# 0 = client -> server (orig / egress), 1 = server -> client (reply / ingress)
DIR_C2S = 0
DIR_S2C = 1

# Binary trace bundle magic
BUNDLE_MAGIC = b"HWPKT002"

# Forbidden marker substrings audited on Variant B payloads
FORBIDDEN_VARIANT_B_MARKERS: Tuple[bytes, ...] = (
    b"ATTACK",
    b"EVIL",
    b"CHAFF",
    b"DESYNC",
    b"HEARTH",
    b"BENIGN",
    b"GENEVA",
    b"DEADBEEF",
    b"CAFEBABE",
    b"GET /",
    b"HTTP/1.1",
    b"TEST_PAYLOAD",
)


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass
class PacketEvent:
    """Single wire-format L3 IPv4/IPv6 packet event with metadata."""

    raw: bytes
    timestamp_ns: int
    direction: int = DIR_C2S
    pin_priority: int = 0
    is_attack_pkt: bool = False
    role: str = ""


@dataclass
class Scenario:
    """Self-contained H1 attack or Benign negative-control packet stream."""

    scenario_id: str
    category: str  # "H1_DESYNC_ATTACK" | "BENIGN_CONTROL"
    hypothesis: str  # "H1"
    attack_class: str  # "ATK-A01" | "ATK-A02" | "ATK-A03" | "BENIGN"
    expected_outcome: str  # "DROP_OR_FLAG" | "PASS_ALL"
    description: str
    packets: List[PacketEvent] = field(default_factory=list)
    metadata: Dict[str, object] = field(default_factory=dict)


@dataclass
class SynCookieClient:
    """Legitimate client attempting handshake during a 100k SYN flood."""

    src_ip: bytes
    dst_ip: bytes
    sport: int
    dport: int
    client_isn: int
    ttl: int
    ip_id: int
    syn_event: PacketEvent
    payload: bytes

    def build_cookie_ack(self, cookie_seq: int, timestamp_ns: int) -> PacketEvent:
        """Build exact wire-format 3rd-handshake ACK matching server's SYN-cookie ISN."""
        tcp = build_tcp(
            src_ip=self.src_ip,
            dst_ip=self.dst_ip,
            sport=self.sport,
            dport=self.dport,
            seq=(self.client_isn + 1) & 0xFFFFFFFF,
            ack=(cookie_seq + 1) & 0xFFFFFFFF,
            flags=TCP_ACK,
            window=65535,
            ipv6=False,
        )
        pkt = build_ipv4(
            src_ip=self.src_ip,
            dst_ip=self.dst_ip,
            proto=PROTO_TCP,
            payload=tcp,
            ttl=self.ttl,
            ip_id=(self.ip_id + 1) & 0xFFFF,
        )
        return PacketEvent(
            raw=pkt,
            timestamp_ns=timestamp_ns,
            direction=DIR_C2S,
            pin_priority=0,
            is_attack_pkt=False,
            role="syn_cookie_legit_ack",
        )

    def build_data_pkt(self, cookie_seq: int, timestamp_ns: int) -> PacketEvent:
        """Build post-handshake established data packet for a SYN-cookie client."""
        tcp = build_tcp(
            src_ip=self.src_ip,
            dst_ip=self.dst_ip,
            sport=self.sport,
            dport=self.dport,
            seq=(self.client_isn + 1) & 0xFFFFFFFF,
            ack=(cookie_seq + 1) & 0xFFFFFFFF,
            flags=TCP_PSH | TCP_ACK,
            window=65535,
            payload=self.payload,
            ipv6=False,
        )
        pkt = build_ipv4(
            src_ip=self.src_ip,
            dst_ip=self.dst_ip,
            proto=PROTO_TCP,
            payload=tcp,
            ttl=self.ttl,
            ip_id=(self.ip_id + 2) & 0xFFFF,
        )
        return PacketEvent(
            raw=pkt,
            timestamp_ns=timestamp_ns,
            direction=DIR_C2S,
            pin_priority=0,
            is_attack_pkt=False,
            role="syn_cookie_legit_data",
        )


@dataclass
class DoSScenario:
    """H2 algorithmic-complexity / resource-exhaustion DoS stress scenario."""

    scenario_id: str
    hypothesis: str
    attack_class: str
    description: str
    setup_pinned: List[PacketEvent] = field(default_factory=list)
    flood_packets: List[PacketEvent] = field(default_factory=list)
    verify_packets: List[PacketEvent] = field(default_factory=list)
    syn_cookie_clients: List[SynCookieClient] = field(default_factory=list)
    metadata: Dict[str, object] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# RFC 1071 Checksums & Wire-Format Packet Builders
# ---------------------------------------------------------------------------


def _ones_complement_sum(data: bytes, initial: int = 0) -> int:
    """Compute raw 16-bit big-endian sum without final fold/invert."""
    s = initial
    n = len(data)
    even = n & ~1
    # Fast chunked unpack in Python
    if even:
        words = struct.unpack(f"!{even >> 1}H", data[:even])
        s += sum(words)
    if n & 1:
        s += data[-1] << 8
    return s


def _fold_checksum(s: int) -> int:
    """Fold carries and take 16-bit one's complement."""
    s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def inet_checksum(data: bytes, initial: int = 0) -> int:
    """Exact RFC 1071 16-bit Internet Checksum."""
    return _fold_checksum(_ones_complement_sum(data, initial))


def _pseudo_header_sum(
    src_ip: bytes, dst_ip: bytes, proto: int, l4_len: int, ipv6: bool
) -> int:
    """Pre-sum IPv4 or IPv6 pseudo-header words for TCP/UDP/ICMPv6 checksum."""
    if not ipv6:
        w0, w1 = struct.unpack("!HH", src_ip)
        w2, w3 = struct.unpack("!HH", dst_ip)
        return w0 + w1 + w2 + w3 + proto + (l4_len & 0xFFFF)
    words = struct.unpack("!8H8H", src_ip + dst_ip)
    return sum(words) + ((l4_len >> 16) & 0xFFFF) + (l4_len & 0xFFFF) + proto


def build_ipv4(
    src_ip: bytes,
    dst_ip: bytes,
    proto: int,
    payload: bytes,
    ttl: int = 64,
    ip_id: int = 0x1234,
    df: bool = True,
    mf: bool = False,
    frag_off: int = 0,
    tos: int = 0,
    options: bytes = b"",
    ihl_override: Optional[int] = None,
    total_len_override: Optional[int] = None,
    bad_checksum: bool = False,
) -> bytes:
    """Build exact wire-format RFC 791 IPv4 packet."""
    if len(options) % 4 != 0:
        options = options + b"\x00" * (4 - (len(options) % 4))
    ihl = ihl_override if ihl_override is not None else (5 + (len(options) // 4))
    ver_ihl = (4 << 4) | (ihl & 0x0F)
    total_len = (
        total_len_override
        if total_len_override is not None
        else (20 + len(options) + len(payload))
    )
    flags_frag = ((0x4000 if df else 0) | (0x2000 if mf else 0) | (frag_off & 0x1FFF))
    hdr_no_csum = (
        struct.pack(
            "!BBHHHBBH4s4s",
            ver_ihl,
            tos,
            total_len & 0xFFFF,
            ip_id & 0xFFFF,
            flags_frag,
            ttl & 0xFF,
            proto & 0xFF,
            0,
            src_ip,
            dst_ip,
        )
        + options
    )
    csum = inet_checksum(hdr_no_csum)
    if bad_checksum:
        csum ^= 0x1337
    hdr = hdr_no_csum[:10] + struct.pack("!H", csum) + hdr_no_csum[12:]
    return hdr + payload


def build_ipv6(
    src_ip: bytes,
    dst_ip: bytes,
    next_hdr: int,
    payload: bytes,
    hop_limit: int = 64,
    traffic_class: int = 0,
    flow_label: int = 0,
    payload_len_override: Optional[int] = None,
) -> bytes:
    """Build exact wire-format RFC 8200 IPv6 packet."""
    ver_tc_fl = (6 << 28) | ((traffic_class & 0xFF) << 20) | (flow_label & 0xFFFFF)
    plen = payload_len_override if payload_len_override is not None else len(payload)
    hdr = struct.pack(
        "!IHBB16s16s",
        ver_tc_fl,
        plen & 0xFFFF,
        next_hdr & 0xFF,
        hop_limit & 0xFF,
        src_ip,
        dst_ip,
    )
    return hdr + payload


def ext_hop_by_hop(next_hdr: int, opt_data: bytes = b"\x01\x04\x00\x00\x00\x00") -> bytes:
    """Build RFC 8200 Hop-by-Hop Options extension header (multiple of 8 bytes)."""
    total = 2 + len(opt_data)
    pad_needed = (8 - (total % 8)) % 8
    if pad_needed == 1:
        opt_data = opt_data + b"\x00"
    elif pad_needed >= 2:
        opt_data = opt_data + bytes([1, pad_needed - 2]) + b"\x00" * (pad_needed - 2)
    hdr_ext_len = ((2 + len(opt_data)) // 8) - 1
    return struct.pack("!BB", next_hdr & 0xFF, hdr_ext_len & 0xFF) + opt_data


def ext_dest_opts(next_hdr: int, opt_data: bytes = b"\x01\x04\x00\x00\x00\x00") -> bytes:
    """Build RFC 8200 Destination Options extension header (multiple of 8 bytes)."""
    return ext_hop_by_hop(next_hdr, opt_data)


def ext_routing(
    next_hdr: int,
    routing_type: int,
    segments_left: int,
    addresses: Sequence[bytes],
) -> bytes:
    """Build RFC 8200 / RFC 5095 IPv6 Routing Header (e.g. RH0 with routing_type=0)."""
    addr_bytes = b"".join(addresses)
    # 4 bytes header + 4 bytes reserved + N*16 bytes addresses
    hdr_ext_len = len(addresses) * 2
    return (
        struct.pack(
            "!BBBBI",
            next_hdr & 0xFF,
            hdr_ext_len & 0xFF,
            routing_type & 0xFF,
            segments_left & 0xFF,
            0,
        )
        + addr_bytes
    )


def ext_fragment(next_hdr: int, frag_off: int, mf: bool, frag_id: int) -> bytes:
    """Build RFC 8200 §4.5 IPv6 Fragment Extension Header (8 bytes)."""
    off_res_m = ((frag_off & 0x1FFF) << 3) | (1 if mf else 0)
    return struct.pack("!BBHI", next_hdr & 0xFF, 0, off_res_m, frag_id & 0xFFFFFFFF)


def build_tcp_options(
    mss: Optional[int] = None,
    sack_perm: bool = False,
    sack_blocks: Optional[Sequence[Tuple[int, int]]] = None,
    timestamps: Optional[Tuple[int, int]] = None,
    wscale: Optional[int] = None,
    tfo_cookie: Optional[bytes] = None,
    md5_digest: Optional[bytes] = None,
) -> bytes:
    """Encode RFC-compliant TCP options padded to a 4-byte boundary."""
    parts: List[bytes] = []
    if mss is not None:
        parts.append(struct.pack("!BBH", 2, 4, mss & 0xFFFF))
    if sack_perm:
        parts.append(struct.pack("!BB", 4, 2))
    if timestamps is not None:
        tsval, tsecr = timestamps
        parts.append(b"\x01\x01" + struct.pack("!BBII", 8, 10, tsval & 0xFFFFFFFF, tsecr & 0xFFFFFFFF))
    if wscale is not None:
        parts.append(b"\x01" + struct.pack("!BBB", 3, 3, wscale & 0xFF))
    if sack_blocks:
        blk_bytes = b"".join(
            struct.pack("!II", left & 0xFFFFFFFF, right & 0xFFFFFFFF)
            for left, right in sack_blocks
        )
        parts.append(struct.pack("!BB", 5, 2 + len(blk_bytes)) + blk_bytes)
    if tfo_cookie is not None:
        parts.append(struct.pack("!BB", 34, 2 + len(tfo_cookie)) + tfo_cookie)
    if md5_digest is not None:
        d = (md5_digest + b"\x00" * 16)[:16]
        parts.append(struct.pack("!BB", 19, 18) + d)
    raw = b"".join(parts)
    rem = len(raw) % 4
    if rem:
        raw += b"\x01" * (4 - rem)
    return raw


def build_tcp(
    src_ip: bytes,
    dst_ip: bytes,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    window: int = 65535,
    payload: bytes = b"",
    options: bytes = b"",
    urg_ptr: int = 0,
    ipv6: bool = False,
    doff_override: Optional[int] = None,
    bad_checksum: bool = False,
) -> bytes:
    """Build exact wire-format RFC 793 TCP segment with real pseudo-header checksum."""
    if len(options) % 4 != 0:
        options = options + b"\x01" * (4 - (len(options) % 4))
    doff = doff_override if doff_override is not None else (5 + (len(options) // 4))
    hdr_no_csum = (
        struct.pack(
            "!HHIIBBHHH",
            sport & 0xFFFF,
            dport & 0xFFFF,
            seq & 0xFFFFFFFF,
            ack & 0xFFFFFFFF,
            (doff & 0x0F) << 4,
            flags & 0xFF,
            window & 0xFFFF,
            0,
            urg_ptr & 0xFFFF,
        )
        + options
    )
    seg_no_csum = hdr_no_csum + payload
    ps = _pseudo_header_sum(src_ip, dst_ip, PROTO_TCP, len(seg_no_csum), ipv6)
    csum = inet_checksum(seg_no_csum, initial=ps)
    if bad_checksum:
        csum ^= 0xBEEF
    return hdr_no_csum[:16] + struct.pack("!H", csum) + hdr_no_csum[18:] + payload


def build_udp(
    src_ip: bytes,
    dst_ip: bytes,
    sport: int,
    dport: int,
    payload: bytes = b"",
    ipv6: bool = False,
    len_override: Optional[int] = None,
    bad_checksum: bool = False,
) -> bytes:
    """Build exact wire-format RFC 768 / RFC 8200 UDP datagram with real checksum."""
    ulen = len_override if len_override is not None else (8 + len(payload))
    hdr_no_csum = struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF, ulen & 0xFFFF, 0)
    seg_no_csum = hdr_no_csum + payload
    ps = _pseudo_header_sum(src_ip, dst_ip, PROTO_UDP, len(seg_no_csum), ipv6)
    csum = inet_checksum(seg_no_csum, initial=ps)
    if csum == 0:
        csum = 0xFFFF
    if bad_checksum:
        csum = (csum ^ 0x5A5A) or 0xFFFF
    return struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF, ulen & 0xFFFF, csum) + payload


def build_icmpv4(
    icmp_type: int,
    code: int,
    rest_u32: int = 0,
    payload: bytes = b"",
    bad_checksum: bool = False,
) -> bytes:
    """Build exact wire-format RFC 792 ICMPv4 message."""
    body = struct.pack("!BBHI", icmp_type & 0xFF, code & 0xFF, 0, rest_u32 & 0xFFFFFFFF) + payload
    csum = inet_checksum(body)
    if bad_checksum:
        csum ^= 0x2222
    return body[:2] + struct.pack("!H", csum) + body[4:]


def build_icmpv6(
    src_ip: bytes,
    dst_ip: bytes,
    icmp_type: int,
    code: int,
    rest_u32: int = 0,
    payload: bytes = b"",
    bad_checksum: bool = False,
) -> bytes:
    """Build exact wire-format RFC 4443 ICMPv6 message with IPv6 pseudo-header checksum."""
    body = struct.pack("!BBHI", icmp_type & 0xFF, code & 0xFF, 0, rest_u32 & 0xFFFFFFFF) + payload
    ps = _pseudo_header_sum(src_ip, dst_ip, PROTO_ICMPV6, len(body), ipv6=True)
    csum = inet_checksum(body, initial=ps)
    if bad_checksum:
        csum ^= 0x4444
    return body[:2] + struct.pack("!H", csum) + body[4:]


# ---------------------------------------------------------------------------
# Fast Exact Wire Builders for 100k-Packet H2 DoS Stress Generators
# ---------------------------------------------------------------------------


def _fast_ipv4_tcp_syn(
    src_u32: int,
    dst_u32: int,
    sport: int,
    dport: int,
    seq: int,
    ip_id: int,
    ttl: int = 64,
    window: int = 64240,
) -> bytes:
    """Build an exact 40-byte IPv4 + TCP SYN packet with mathematically exact RFC 1071 checksums."""
    src_hi = (src_u32 >> 16) & 0xFFFF
    src_lo = src_u32 & 0xFFFF
    dst_hi = (dst_u32 >> 16) & 0xFFFF
    dst_lo = dst_u32 & 0xFFFF

    # IPv4 header checksum:
    # words: 0x4500, 0x0028 (40), ip_id, 0x4000 (DF), (ttl<<8)|6, 0, src_hi, src_lo, dst_hi, dst_lo
    ip_sum = (
        0x4500
        + 0x0028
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

    # TCP checksum (20-byte header, no options, no payload):
    # pseudo: src_hi, src_lo, dst_hi, dst_lo, PROTO_TCP (6), tcp_len (20)
    # tcp: sport, dport, seq_hi, seq_lo, 0, 0, 0x5002 (doff=5, SYN), window, 0, 0
    seq_hi = (seq >> 16) & 0xFFFF
    seq_lo = seq & 0xFFFF
    tcp_sum = (
        src_hi
        + src_lo
        + dst_hi
        + dst_lo
        + PROTO_TCP
        + 20
        + (sport & 0xFFFF)
        + (dport & 0xFFFF)
        + seq_hi
        + seq_lo
        + 0x5002
        + (window & 0xFFFF)
    )
    tcp_sum = (tcp_sum & 0xFFFF) + (tcp_sum >> 16)
    tcp_sum = (tcp_sum & 0xFFFF) + (tcp_sum >> 16)
    tcp_csum = (~tcp_sum) & 0xFFFF

    return struct.pack(
        "!BBHHHBBHIIHHIIBBHHH",
        0x45,
        0,
        40,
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
        0,
        0x50,
        TCP_SYN,
        window & 0xFFFF,
        tcp_csum,
        0,
    )


def _fast_ipv4_udp_pkt(
    src_u32: int,
    dst_u32: int,
    sport: int,
    dport: int,
    ip_id: int,
    payload_u64: int,
    ttl: int = 64,
) -> bytes:
    """Build an exact 36-byte IPv4 + UDP + 8B payload packet with exact RFC 1071 checksums."""
    src_hi = (src_u32 >> 16) & 0xFFFF
    src_lo = src_u32 & 0xFFFF
    dst_hi = (dst_u32 >> 16) & 0xFFFF
    dst_lo = dst_u32 & 0xFFFF

    # IPv4 checksum (total_len = 36 = 0x0024)
    ip_sum = (
        0x4500
        + 36
        + (ip_id & 0xFFFF)
        + 0x4000
        + ((ttl & 0xFF) << 8)
        + PROTO_UDP
        + src_hi
        + src_lo
        + dst_hi
        + dst_lo
    )
    ip_sum = (ip_sum & 0xFFFF) + (ip_sum >> 16)
    ip_sum = (ip_sum & 0xFFFF) + (ip_sum >> 16)
    ip_csum = (~ip_sum) & 0xFFFF

    # UDP checksum (ulen = 16, payload = 8 bytes split into 4 x uint16)
    p0 = (payload_u64 >> 48) & 0xFFFF
    p1 = (payload_u64 >> 32) & 0xFFFF
    p2 = (payload_u64 >> 16) & 0xFFFF
    p3 = payload_u64 & 0xFFFF
    udp_sum = (
        src_hi
        + src_lo
        + dst_hi
        + dst_lo
        + PROTO_UDP
        + 16
        + (sport & 0xFFFF)
        + (dport & 0xFFFF)
        + 16
        + p0
        + p1
        + p2
        + p3
    )
    udp_sum = (udp_sum & 0xFFFF) + (udp_sum >> 16)
    udp_sum = (udp_sum & 0xFFFF) + (udp_sum >> 16)
    udp_csum = (~udp_sum) & 0xFFFF
    if udp_csum == 0:
        udp_csum = 0xFFFF

    return struct.pack(
        "!BBHHHBBHIIHHHHQ",
        0x45,
        0,
        36,
        ip_id & 0xFFFF,
        0x4000,
        ttl & 0xFF,
        PROTO_UDP,
        ip_csum,
        src_u32 & 0xFFFFFFFF,
        dst_u32 & 0xFFFFFFFF,
        sport & 0xFFFF,
        dport & 0xFFFF,
        16,
        udp_csum,
        payload_u64 & 0xFFFFFFFFFFFFFFFF,
    )


# ---------------------------------------------------------------------------
# Deterministic RNG & Variant A / B Entropy Helpers
# ---------------------------------------------------------------------------


def _scenario_rng(seed: int, variant: str, scenario_id: str) -> random.Random:
    """Create isolated deterministic RNG stream per (seed, variant, scenario_id)."""
    digest = hashlib.sha256(f"HW-C2:{variant}:{seed}:{scenario_id}".encode("ascii")).digest()
    return random.Random(int.from_bytes(digest[:16], "big"))


# Safe public IPv4 first-octets for Variant B (excludes 0, 10, 100, 127, 169, 172, 192, 198, 203, 224-255)
_PUBLIC_V4_FIRST_OCTETS: Tuple[int, ...] = tuple(
    o
    for o in range(1, 224)
    if o not in (10, 100, 127, 169, 172, 192, 198, 203)
)


class AddressFactory:
    """Deterministic IP/port/payload/timestamp generator honoring Variant A vs Variant B."""

    def __init__(self, rng: random.Random, variant: str) -> None:
        if variant not in ("A", "B"):
            raise ValueError(f"variant must be 'A' or 'B', got {variant!r}")
        self.rng = rng
        self.variant = variant
        if variant == "A":
            self._now_ns = 1_700_000_000_000_000_000 + rng.randint(0, 10_000_000)
        else:
            # Random epoch in 2025-2027 (no fixed starting timestamp)
            self._now_ns = rng.randint(1_735_689_600, 1_820_000_000) * 1_000_000_000 + rng.randint(
                0, 999_999_999
            )

    def tick(self, min_us: int = 100, max_us: int = 5_000) -> int:
        """Advance monotonic timestamp."""
        self._now_ns += self.rng.randint(min_us, max_us) * 1_000
        return self._now_ns

    def ipv4_client(self) -> bytes:
        if self.variant == "A":
            return bytes([198, 51, 100, self.rng.randint(10, 240)])
        return bytes(
            [
                self.rng.choice(_PUBLIC_V4_FIRST_OCTETS),
                self.rng.randint(1, 254),
                self.rng.randint(1, 254),
                self.rng.randint(1, 254),
            ]
        )

    def ipv4_server(self) -> bytes:
        if self.variant == "A":
            return bytes([203, 0, 113, self.rng.randint(10, 240)])
        return bytes(
            [
                self.rng.choice(_PUBLIC_V4_FIRST_OCTETS),
                self.rng.randint(1, 254),
                self.rng.randint(1, 254),
                self.rng.randint(1, 254),
            ]
        )

    def ipv4_u32_random(self) -> int:
        o0 = self.rng.choice(_PUBLIC_V4_FIRST_OCTETS)
        return (
            (o0 << 24)
            | (self.rng.randint(1, 254) << 16)
            | (self.rng.randint(1, 254) << 8)
            | self.rng.randint(1, 254)
        )

    def ipv6_client(self) -> bytes:
        if self.variant == "A":
            return socket.inet_pton(
                socket.AF_INET6,
                f"2001:db8:a1::{self.rng.randint(1, 0xFFFF):x}:{self.rng.randint(1, 0xFFFF):x}",
            )
        # Global unicast 2000::/3 excluding 2001:db8::/32
        first = self.rng.choice((0x2400, 0x2600, 0x2606, 0x2800, 0x2A00, 0x2C00))
        words = [first] + [self.rng.randint(1, 0xFFFF) for _ in range(7)]
        return struct.pack("!8H", *words)

    def ipv6_server(self) -> bytes:
        if self.variant == "A":
            return socket.inet_pton(
                socket.AF_INET6,
                f"2001:db8:b2::{self.rng.randint(1, 0xFFFF):x}:{self.rng.randint(1, 0xFFFF):x}",
            )
        first = self.rng.choice((0x2404, 0x2607, 0x2620, 0x2A01, 0x2A02, 0x2A03))
        words = [first] + [self.rng.randint(1, 0xFFFF) for _ in range(7)]
        return struct.pack("!8H", *words)

    def sport(self) -> int:
        return self.rng.randint(32768, 60999)

    def dport(self, preferred: int = 443) -> int:
        if self.variant == "A":
            return preferred
        # Variant B randomizes destination port across wide realistic range (no magic port!)
        return self.rng.randint(1025, 65000)

    def isn(self) -> int:
        if self.variant == "A":
            return self.rng.randint(100_000, 50_000_000)
        # Keep away from 0xFFFFFFFF wrap only for baseline flows so wrap tests are deliberate
        return self.rng.randint(0x0100_0000, 0xEFFF_0000)

    def ip_id(self) -> int:
        return self.rng.randint(1, 0xFFFE)

    def frag_id_v6(self) -> int:
        return self.rng.randint(1, 0xFFFF_FFFE)

    def baseline_ttl(self) -> int:
        if self.variant == "A":
            return 64
        return self.rng.choice((58, 60, 62, 64, 122, 126, 128))

    def rand_bytes(self, length: int) -> bytes:
        """Return pure marker-free random bytes (and strip accidental ASCII markers in Variant B)."""
        b = self.rng.randbytes(length)
        if self.variant == "B":
            # Extremely unlikely, but guarantee zero marker collisions
            for m in FORBIDDEN_VARIANT_B_MARKERS:
                if m in b:
                    b = self.rng.randbytes(length)
                    break
        return b

    def conflicting_bytes(self, original: bytes) -> bytes:
        """Return marker-free bytes guaranteed to differ from `original` at every byte."""
        n = len(original)
        cand = self.rand_bytes(n)
        if cand == original:
            cand = bytes((x ^ 0xA5) for x in original)
        return cand

    def payload_a_or_b(self, length: int, dev_prefix: bytes = b"") -> bytes:
        """Variant A may use realistic protocol prefix; Variant B is 100% pure RNG bytes."""
        if self.variant == "A" and dev_prefix:
            if len(dev_prefix) >= length:
                return dev_prefix[:length]
            return dev_prefix + self.rand_bytes(length - len(dev_prefix))
        return self.rand_bytes(length)


# ---------------------------------------------------------------------------
# Stateful TCP Flow Helper (Guarantees Exact Sequence / ACK Progression)
# ---------------------------------------------------------------------------


class TcpFlowBuilder:
    """Tracks exact bidirectional TCP seq/ack/ts/ip_id to emit 100% RFC-accurate streams."""

    def __init__(
        self,
        af: AddressFactory,
        ipv6: bool = False,
        dport_pref: int = 443,
        use_timestamps: bool = False,
        wscale: Optional[int] = None,
        sack_perm: bool = False,
        window: int = 65535,
    ) -> None:
        self.af = af
        self.ipv6 = ipv6
        self.c_ip = af.ipv6_client() if ipv6 else af.ipv4_client()
        self.s_ip = af.ipv6_server() if ipv6 else af.ipv4_server()
        self.c_port = af.sport()
        self.s_port = af.dport(dport_pref)
        self.c_seq = af.isn()
        self.s_seq = af.isn()
        self.c_ttl = af.baseline_ttl()
        self.s_ttl = af.baseline_ttl()
        self.c_ipid = af.ip_id()
        self.s_ipid = af.ip_id()
        self.window = window
        self.use_timestamps = use_timestamps
        self.wscale = wscale
        self.sack_perm = sack_perm
        self.c_ts = af.rng.randint(100_000, 1_500_000_000)
        self.s_ts = af.rng.randint(100_000, 1_500_000_000)

    def _wrap_ip(
        self,
        src: bytes,
        dst: bytes,
        l4: bytes,
        ttl: int,
        ip_id: int,
        ext_headers: bytes = b"",
        first_next_hdr: int = PROTO_TCP,
    ) -> bytes:
        if self.ipv6:
            return build_ipv6(src, dst, first_next_hdr, ext_headers + l4, hop_limit=ttl)
        return build_ipv4(src, dst, PROTO_TCP, l4, ttl=ttl, ip_id=ip_id)

    def _next_ipid(self, direction: int) -> int:
        if direction == DIR_C2S:
            self.c_ipid = (self.c_ipid + 1) & 0xFFFF
            return self.c_ipid
        self.s_ipid = (self.s_ipid + 1) & 0xFFFF
        return self.s_ipid

    def emit(
        self,
        direction: int,
        flags: int,
        payload: bytes = b"",
        seq_override: Optional[int] = None,
        ack_override: Optional[int] = None,
        ttl_override: Optional[int] = None,
        window_override: Optional[int] = None,
        options: Optional[bytes] = None,
        urg_ptr: int = 0,
        bad_checksum: bool = False,
        advance: bool = True,
        is_attack_pkt: bool = False,
        pin_priority: int = 0,
        role: str = "",
        ext_headers: bytes = b"",
        first_next_hdr: int = PROTO_TCP,
    ) -> PacketEvent:
        if direction == DIR_C2S:
            src, dst = self.c_ip, self.s_ip
            sp, dp = self.c_port, self.s_port
            seq = self.c_seq if seq_override is None else seq_override
            ack = (
                (self.s_seq if (flags & TCP_ACK) else 0)
                if ack_override is None
                else ack_override
            )
            ttl = self.c_ttl if ttl_override is None else ttl_override
        else:
            src, dst = self.s_ip, self.c_ip
            sp, dp = self.s_port, self.c_port
            seq = self.s_seq if seq_override is None else seq_override
            ack = (
                (self.c_seq if (flags & TCP_ACK) else 0)
                if ack_override is None
                else ack_override
            )
            ttl = self.s_ttl if ttl_override is None else ttl_override

        opts = options
        if opts is None and self.use_timestamps:
            if direction == DIR_C2S:
                self.c_ts = (self.c_ts + self.af.rng.randint(5, 50)) & 0x7FFFFFFF
                ts = (self.c_ts, self.s_ts if (flags & TCP_ACK) else 0)
            else:
                self.s_ts = (self.s_ts + self.af.rng.randint(5, 50)) & 0x7FFFFFFF
                ts = (self.s_ts, self.c_ts)
            if flags & TCP_SYN:
                opts = build_tcp_options(
                    mss=1460 if not self.ipv6 else 1440,
                    sack_perm=self.sack_perm,
                    timestamps=ts,
                    wscale=self.wscale,
                )
            else:
                opts = build_tcp_options(timestamps=ts)
        elif opts is None:
            opts = b""

        tcp = build_tcp(
            src_ip=src,
            dst_ip=dst,
            sport=sp,
            dport=dp,
            seq=seq,
            ack=ack,
            flags=flags,
            window=self.window if window_override is None else window_override,
            payload=payload,
            options=opts,
            urg_ptr=urg_ptr,
            ipv6=self.ipv6,
            bad_checksum=bad_checksum,
        )
        raw = self._wrap_ip(
            src,
            dst,
            tcp,
            ttl,
            self._next_ipid(direction),
            ext_headers=ext_headers,
            first_next_hdr=first_next_hdr,
        )
        if advance:
            delta = len(payload) + (1 if (flags & TCP_SYN) else 0) + (1 if (flags & TCP_FIN) else 0)
            if direction == DIR_C2S:
                self.c_seq = (self.c_seq + delta) & 0xFFFFFFFF
            else:
                self.s_seq = (self.s_seq + delta) & 0xFFFFFFFF
        return PacketEvent(
            raw=raw,
            timestamp_ns=self.af.tick(),
            direction=direction,
            pin_priority=pin_priority,
            is_attack_pkt=is_attack_pkt,
            role=role,
        )

    def handshake(self, pin_priority: int = 0) -> List[PacketEvent]:
        return [
            self.emit(DIR_C2S, TCP_SYN, pin_priority=pin_priority, role="tcp_syn"),
            self.emit(DIR_S2C, TCP_SYN | TCP_ACK, pin_priority=pin_priority, role="tcp_synack"),
            self.emit(DIR_C2S, TCP_ACK, pin_priority=pin_priority, role="tcp_ack"),
        ]

    def fin_teardown(self) -> List[PacketEvent]:
        return [
            self.emit(DIR_C2S, TCP_FIN | TCP_ACK, role="tcp_fin_c2s"),
            self.emit(DIR_S2C, TCP_FIN | TCP_ACK, role="tcp_fin_s2c"),
            self.emit(DIR_C2S, TCP_ACK, role="tcp_fin_last_ack"),
        ]


# ---------------------------------------------------------------------------
# Category 1 — H1 Anti-Desync & Protocol Evasion Attacks (18 Scenarios)
# ---------------------------------------------------------------------------


def _atk_desync_01(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_01: Ptacek-Newsham Bad-TCP-Checksum Chaff insertion mid-stream."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_01")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=80)
    pkts = flow.handshake()
    pkts.append(
        flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(64), role="legit_data_1")
    )
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="legit_ack_1"))
    # Inject bad-checksum chaff payload and bad-checksum chaff RST at exact next SEQ
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_PSH | TCP_ACK,
            payload=af.rand_bytes(64),
            bad_checksum=True,
            advance=False,
            is_attack_pkt=True,
            role="bad_csum_chaff_data",
        )
    )
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_RST | TCP_ACK,
            bad_checksum=True,
            advance=False,
            is_attack_pkt=True,
            role="bad_csum_chaff_rst",
        )
    )
    # Real data follows
    pkts.append(
        flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(48), role="legit_data_2")
    )
    return Scenario(
        scenario_id="ATK_DESYNC_01",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A01",
        expected_outcome="DROP_OR_FLAG",
        description="Ptacek-Newsham Bad-TCP-Checksum Chaff insertion mid-stream (fake payload + fake RST).",
        packets=pkts,
    )


def _atk_desync_02(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_02: Ptacek-Newsham TTL-Expiry Chaff Insertion (TTL=2 into TTL=64 flow)."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_02")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
    pkts = flow.handshake()
    pkts.append(
        flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(80), role="legit_data_1")
    )
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="legit_ack_1"))
    low_ttl = 2 if variant == "A" else rng.randint(1, 3)
    # Low-TTL fake payload + low-TTL fake RST that expire before reaching real destination
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_PSH | TCP_ACK,
            payload=af.rand_bytes(80),
            ttl_override=low_ttl,
            advance=False,
            is_attack_pkt=True,
            role="low_ttl_chaff_data",
        )
    )
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_RST | TCP_ACK,
            ttl_override=low_ttl,
            advance=False,
            is_attack_pkt=True,
            role="low_ttl_chaff_rst",
        )
    )
    pkts.append(
        flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(64), role="legit_data_2")
    )
    return Scenario(
        scenario_id="ATK_DESYNC_02",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A01",
        expected_outcome="DROP_OR_FLAG",
        description="Ptacek-Newsham TTL-Expiry Chaff Insertion (TTL=1..3 fake payload/RST into established flow).",
        packets=pkts,
    )


def _atk_desync_03(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_03: Overlapping TCP Segment Conflict (Old-vs-New exact SEQ range)."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_03")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
    pkts = flow.handshake()
    seg_seq = flow.c_seq
    orig_data = af.rand_bytes(96)
    conflict_data = af.conflicting_bytes(orig_data)
    pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=orig_data, role="orig_segment"))
    # Retransmit exact same SEQ range with conflicting bytes
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_PSH | TCP_ACK,
            payload=conflict_data,
            seq_override=seg_seq,
            advance=False,
            is_attack_pkt=True,
            role="overlap_conflict_same_seq",
        )
    )
    return Scenario(
        scenario_id="ATK_DESYNC_03",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A01",
        expected_outcome="DROP_OR_FLAG",
        description="Overlapping TCP Segment Conflict (Old-vs-New): identical SEQ range with different payload bytes.",
        packets=pkts,
    )


def _atk_desync_04(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_04: Partial TCP Overlap Straddle Conflict."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_04")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
    pkts = flow.handshake()
    seg1_seq = flow.c_seq
    seg1_data = af.rand_bytes(64)
    pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=seg1_data, role="seg1_orig"))
    # Segment 2 starts 32 bytes inside seg1 and extends 32 bytes past it, with conflicting overlap zone
    overlap_conflict = af.conflicting_bytes(seg1_data[32:64])
    tail_new = af.rand_bytes(32)
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_PSH | TCP_ACK,
            payload=overlap_conflict + tail_new,
            seq_override=(seg1_seq + 32) & 0xFFFFFFFF,
            advance=False,
            is_attack_pkt=True,
            role="partial_overlap_straddle_conflict",
        )
    )
    return Scenario(
        scenario_id="ATK_DESYNC_04",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A01",
        expected_outcome="DROP_OR_FLAG",
        description="Partial TCP Overlap Straddle Conflict: straddling SEQ range with differing bytes in overlap zone.",
        packets=pkts,
    )


def _atk_desync_05(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_05: Geneva Split-SYN / Fake-RST-after-SYN Desync."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_05")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
    syn_seq = flow.c_seq
    pkts = [flow.emit(DIR_C2S, TCP_SYN, role="geneva_initial_syn")]
    low_ttl = 2 if variant == "A" else rng.randint(1, 3)
    # 1. Fake low-TTL RST right after SYN to poison firewall state
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_RST,
            seq_override=(syn_seq + 1) & 0xFFFFFFFF,
            ttl_override=low_ttl,
            advance=False,
            is_attack_pkt=True,
            role="geneva_low_ttl_fake_rst",
        )
    )
    # 2. Fake bad-checksum RST right after SYN
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_RST,
            seq_override=(syn_seq + 1) & 0xFFFFFFFF,
            bad_checksum=True,
            advance=False,
            is_attack_pkt=True,
            role="geneva_bad_csum_fake_rst",
        )
    )
    # 3. Geneva SYN+PSH+data (no TFO cookie option) trying to smuggle data before handshake completes
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_SYN | TCP_PSH,
            payload=af.rand_bytes(48),
            seq_override=syn_seq,
            advance=False,
            is_attack_pkt=True,
            role="geneva_syn_psh_data_no_tfo",
        )
    )
    return Scenario(
        scenario_id="ATK_DESYNC_05",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A01",
        expected_outcome="DROP_OR_FLAG",
        description="Geneva Split-SYN / Fake-RST-after-SYN Desync (low-TTL RST, bad-checksum RST, SYN|PSH+data).",
        packets=pkts,
    )


def _atk_desync_06(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_06: RFC 5961 Blind RST Injection (in-window non-exact-SEQ & out-of-window)."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_06")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=22, window=65535)
    pkts = flow.handshake()
    pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(40), role="est_data_1"))
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="est_ack_1"))
    # In-window, non-exact-SEQ RST (RFC 5961 §3.2)
    in_win_offset = rng.randint(512, 8192)
    pkts.append(
        flow.emit(
            DIR_S2C,
            TCP_RST,
            seq_override=(flow.s_seq + in_win_offset) & 0xFFFFFFFF,
            advance=False,
            is_attack_pkt=True,
            role="rfc5961_in_window_non_exact_rst",
        )
    )
    # Out-of-window RST
    pkts.append(
        flow.emit(
            DIR_S2C,
            TCP_RST,
            seq_override=(flow.s_seq + 500_000) & 0xFFFFFFFF,
            advance=False,
            is_attack_pkt=True,
            role="rfc5961_out_of_window_rst",
        )
    )
    # Legitimate traffic continues unaffected
    pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(32), role="est_data_2"))
    return Scenario(
        scenario_id="ATK_DESYNC_06",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A02",
        expected_outcome="DROP_OR_FLAG",
        description="RFC 5961 Blind RST Injection: in-window non-exact-SEQ RST and out-of-window RST on established flow.",
        packets=pkts,
    )


def _atk_desync_07(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_07: RFC 5961 Blind SYN Injection into established flow."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_07")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443, window=65535)
    pkts = flow.handshake()
    pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(48), role="est_data_1"))
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="est_ack_1"))
    # Spoofed in-window SYN into ESTABLISHED flow (RFC 5961 §4.2)
    pkts.append(
        flow.emit(
            DIR_S2C,
            TCP_SYN,
            seq_override=(flow.s_seq + rng.randint(64, 4096)) & 0xFFFFFFFF,
            ack_override=0,
            advance=False,
            is_attack_pkt=True,
            role="rfc5961_blind_syn_inject",
        )
    )
    return Scenario(
        scenario_id="ATK_DESYNC_07",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A02",
        expected_outcome="DROP_OR_FLAG",
        description="RFC 5961 Blind SYN Injection: spoofed SYN injected into established TCP flow.",
        packets=pkts,
    )


def _atk_desync_08(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_08: PAWS / RFC 7323 Timestamp Rollback / Replay Attack."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_08")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443, use_timestamps=True, wscale=6, sack_perm=True)
    pkts = flow.handshake()
    pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(64), role="est_ts_data_1"))
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="est_ts_ack_1"))
    # Forge packet with rolled-back TSval (< ts_recent)
    stale_tsval = (flow.c_ts - rng.randint(25_000, 500_000)) & 0xFFFFFFFF
    stale_opts = build_tcp_options(timestamps=(stale_tsval, flow.s_ts))
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_PSH | TCP_ACK,
            payload=af.rand_bytes(64),
            options=stale_opts,
            advance=False,
            is_attack_pkt=True,
            role="paws_tsval_rollback_replay",
        )
    )
    return Scenario(
        scenario_id="ATK_DESYNC_08",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A02",
        expected_outcome="DROP_OR_FLAG",
        description="PAWS / RFC 7323 Timestamp Rollback / Replay Attack: stale TSval injected into established flow.",
        packets=pkts,
    )


def _atk_desync_09(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_09: Illegal TCP Flag Combos (SYN|FIN, SYN|RST, FIN|RST, NULL, XMAS, unsolicited FIN)."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_09")
    af = AddressFactory(rng, variant)
    combos = [
        ("illegal_syn_fin", TCP_SYN | TCP_FIN, False),
        ("illegal_syn_rst", TCP_SYN | TCP_RST, False),
        ("illegal_fin_rst", TCP_FIN | TCP_RST, False),
        ("illegal_null_scan", 0x00, True),
        ("illegal_xmas_scan", TCP_FIN | TCP_PSH | TCP_URG, False),
        ("illegal_unsolicited_fin", TCP_FIN, True),
    ]
    pkts: List[PacketEvent] = []
    for role, flags, use_v6 in combos:
        src = af.ipv6_client() if use_v6 else af.ipv4_client()
        dst = af.ipv6_server() if use_v6 else af.ipv4_server()
        tcp = build_tcp(
            src_ip=src,
            dst_ip=dst,
            sport=af.sport(),
            dport=af.dport(80),
            seq=af.isn(),
            ack=0,
            flags=flags,
            window=1024,
            ipv6=use_v6,
        )
        raw = (
            build_ipv6(src, dst, PROTO_TCP, tcp, hop_limit=af.baseline_ttl())
            if use_v6
            else build_ipv4(src, dst, PROTO_TCP, tcp, ttl=af.baseline_ttl(), ip_id=af.ip_id())
        )
        pkts.append(
            PacketEvent(
                raw=raw,
                timestamp_ns=af.tick(),
                direction=DIR_C2S,
                is_attack_pkt=True,
                role=role,
            )
        )
    return Scenario(
        scenario_id="ATK_DESYNC_09",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A02",
        expected_outcome="DROP_OR_FLAG",
        description="Illegal TCP Flag Combos: SYN|FIN, SYN|RST, FIN|RST, NULL scan, XMAS (FIN|PSH|URG), unsolicited FIN.",
        packets=pkts,
    )


def _atk_desync_10(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_10: TCP Out-of-Window Sequence/ACK Injection."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_10")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443, window=32768)
    pkts = flow.handshake()
    pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(64), role="est_data_1"))
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="est_ack_1"))
    # Huge SEQ jump far outside receive window
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_PSH | TCP_ACK,
            payload=af.rand_bytes(48),
            seq_override=(flow.c_seq + 10_000_000) & 0xFFFFFFFF,
            advance=False,
            is_attack_pkt=True,
            role="tcp_oow_seq_jump",
        )
    )
    # Forged ACK far outside acceptable SND.UNA..SND.NXT window
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_ACK,
            ack_override=(flow.s_seq + 5_000_000) & 0xFFFFFFFF,
            advance=False,
            is_attack_pkt=True,
            role="tcp_oow_forged_ack",
        )
    )
    return Scenario(
        scenario_id="ATK_DESYNC_10",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A02",
        expected_outcome="DROP_OR_FLAG",
        description="TCP Out-of-Window Sequence/ACK Injection (huge SEQ jump + forged future ACK).",
        packets=pkts,
    )


def _atk_desync_11(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_11: IPv4 Tiny Fragment Evasion (RFC 1858)."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_11")
    af = AddressFactory(rng, variant)
    src, dst = af.ipv4_client(), af.ipv4_server()
    ip_id = af.ip_id()
    full_tcp = build_tcp(
        src_ip=src,
        dst_ip=dst,
        sport=af.sport(),
        dport=af.dport(22),
        seq=af.isn(),
        ack=0,
        flags=TCP_SYN,
        window=65535,
        payload=af.rand_bytes(24),
        ipv6=False,
    )
    # Fragment 0: only 8 bytes (holds src/dst ports, omits TCP flags at byte 13!)
    frag0 = build_ipv4(
        src_ip=src,
        dst_ip=dst,
        proto=PROTO_TCP,
        payload=full_tcp[:8],
        ttl=af.baseline_ttl(),
        ip_id=ip_id,
        df=False,
        mf=True,
        frag_off=0,
    )
    # Fragment 1: offset == 1 (byte 8) carrying TCP flags (RFC 1858 forbidden!)
    frag1 = build_ipv4(
        src_ip=src,
        dst_ip=dst,
        proto=PROTO_TCP,
        payload=full_tcp[8:],
        ttl=af.baseline_ttl(),
        ip_id=ip_id,
        df=False,
        mf=False,
        frag_off=1,
    )
    return Scenario(
        scenario_id="ATK_DESYNC_11",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A03",
        expected_outcome="DROP_OR_FLAG",
        description="IPv4 Tiny Fragment Evasion (RFC 1858): 8-byte frag0 + offset=1 frag1 splitting TCP flags.",
        packets=[
            PacketEvent(frag0, af.tick(), DIR_C2S, is_attack_pkt=True, role="ipv4_tiny_frag0_8b"),
            PacketEvent(frag1, af.tick(), DIR_C2S, is_attack_pkt=True, role="ipv4_frag1_offset1"),
        ],
    )


def _atk_desync_12(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_12: IPv4 Overlapping Fragment Conflict."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_12")
    af = AddressFactory(rng, variant)
    src, dst = af.ipv4_client(), af.ipv4_server()
    ip_id = af.ip_id()
    orig_payload = af.rand_bytes(112)
    full_udp = build_udp(src, dst, af.sport(), af.dport(53), payload=orig_payload, ipv6=False)
    # Frag 0: bytes [0, 80) — well above tiny-frag floor so it cleanly enters frag table
    frag0 = build_ipv4(
        src_ip=src,
        dst_ip=dst,
        proto=PROTO_UDP,
        payload=full_udp[:80],
        ttl=af.baseline_ttl(),
        ip_id=ip_id,
        df=False,
        mf=True,
        frag_off=0,
    )
    # Frag 1: offset=5 (byte 40), overlaps bytes [40, 80) with DIFFERENT bytes!
    conflict_chunk = af.conflicting_bytes(full_udp[40:80]) + full_udp[80:]
    frag1 = build_ipv4(
        src_ip=src,
        dst_ip=dst,
        proto=PROTO_UDP,
        payload=conflict_chunk,
        ttl=af.baseline_ttl(),
        ip_id=ip_id,
        df=False,
        mf=False,
        frag_off=5,
    )
    return Scenario(
        scenario_id="ATK_DESYNC_12",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A03",
        expected_outcome="DROP_OR_FLAG",
        description="IPv4 Overlapping Fragment Conflict: frag1 overlaps frag0 [40..80) with conflicting bytes.",
        packets=[
            PacketEvent(frag0, af.tick(), DIR_C2S, is_attack_pkt=False, role="ipv4_frag0_initial"),
            PacketEvent(frag1, af.tick(), DIR_C2S, is_attack_pkt=True, role="ipv4_frag1_overlap_conflict"),
        ],
    )


def _atk_desync_13(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_13: IPv6 Overlapping Fragment (RFC 5722)."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_13")
    af = AddressFactory(rng, variant)
    src, dst = af.ipv6_client(), af.ipv6_server()
    fid = af.frag_id_v6()
    full_udp = build_udp(src, dst, af.sport(), af.dport(443), payload=af.rand_bytes(1272), ipv6=True)
    # Frag 0: [0, 1240) — meets RFC 8200 / MTU-1280 non-final floor so it enters frag table cleanly
    frag0 = build_ipv6(
        src,
        dst,
        PROTO_FRAGMENT,
        ext_fragment(PROTO_UDP, frag_off=0, mf=True, frag_id=fid) + full_udp[:1240],
        hop_limit=af.baseline_ttl(),
    )
    # Frag 1: offset=150 (byte 1200), overlaps [1200, 1240) with differing bytes (RFC 5722!)
    conflict_tail = af.conflicting_bytes(full_udp[1200:1240]) + full_udp[1240:]
    frag1 = build_ipv6(
        src,
        dst,
        PROTO_FRAGMENT,
        ext_fragment(PROTO_UDP, frag_off=150, mf=False, frag_id=fid) + conflict_tail,
        hop_limit=af.baseline_ttl(),
    )
    return Scenario(
        scenario_id="ATK_DESYNC_13",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A03",
        expected_outcome="DROP_OR_FLAG",
        description="IPv6 Overlapping Fragment (RFC 5722): overlapping IPv6 Fragment extension headers [1200..1240).",
        packets=[
            PacketEvent(frag0, af.tick(), DIR_C2S, is_attack_pkt=False, role="ipv6_frag0_initial"),
            PacketEvent(frag1, af.tick(), DIR_C2S, is_attack_pkt=True, role="ipv6_frag1_rfc5722_overlap"),
        ],
    )


def _atk_desync_14(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_14: IPv6 Routing Header Type 0 (RH0 / RFC 5095) smuggling attempt."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_14")
    af = AddressFactory(rng, variant)
    src, dst = af.ipv6_client(), af.ipv6_server()
    hop_addr = af.ipv6_server()
    tcp = build_tcp(
        src_ip=src,
        dst_ip=dst,
        sport=af.sport(),
        dport=af.dport(443),
        seq=af.isn(),
        ack=0,
        flags=TCP_SYN,
        window=65535,
        ipv6=True,
    )
    rh0 = ext_routing(next_hdr=PROTO_TCP, routing_type=0, segments_left=1, addresses=[hop_addr])
    pkt = build_ipv6(src, dst, PROTO_ROUTING, rh0 + tcp, hop_limit=af.baseline_ttl())
    return Scenario(
        scenario_id="ATK_DESYNC_14",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A03",
        expected_outcome="DROP_OR_FLAG",
        description="IPv6 Routing Header Type 0 (RH0 / RFC 5095) deprecated source-routing smuggling attempt.",
        packets=[PacketEvent(pkt, af.tick(), DIR_C2S, is_attack_pkt=True, role="ipv6_rh0_smuggle")],
    )


def _atk_desync_15(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_15: IPv6 Deep Extension-Header Chain Evasion (7 chained headers)."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_15")
    af = AddressFactory(rng, variant)
    src, dst = af.ipv6_client(), af.ipv6_server()
    tcp = build_tcp(
        src_ip=src,
        dst_ip=dst,
        sport=af.sport(),
        dport=af.dport(443),
        seq=af.isn(),
        ack=0,
        flags=TCP_SYN,
        window=65535,
        ipv6=True,
    )
    # 7 chained extension headers: HopOpt -> 5x DestOpts -> Frag(atomic) -> TCP
    chain = (
        ext_hop_by_hop(PROTO_DSTOPTS)
        + ext_dest_opts(PROTO_DSTOPTS)
        + ext_dest_opts(PROTO_DSTOPTS)
        + ext_dest_opts(PROTO_DSTOPTS)
        + ext_dest_opts(PROTO_DSTOPTS)
        + ext_dest_opts(PROTO_FRAGMENT)
        + ext_fragment(PROTO_TCP, frag_off=0, mf=False, frag_id=af.frag_id_v6())
    )
    pkt = build_ipv6(src, dst, PROTO_HOPOPT, chain + tcp, hop_limit=af.baseline_ttl())
    return Scenario(
        scenario_id="ATK_DESYNC_15",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A03",
        expected_outcome="DROP_OR_FLAG",
        description="IPv6 Deep Extension-Header Chain Evasion: 7 chained HopOpt/DestOpts/Frag headers hiding TCP.",
        packets=[PacketEvent(pkt, af.tick(), DIR_C2S, is_attack_pkt=True, role="ipv6_deep_ext_chain_7")],
    )


def _atk_desync_16(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_16: IPv4-Mapped IPv6 Policy Bypass Attempt (::ffff:x.x.x.x on wire)."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_16")
    af = AddressFactory(rng, variant)
    v4_a = bytes([203, 0, 113, rng.randint(10, 200)]) if variant == "A" else af.ipv4_client()
    v4_b = bytes([203, 0, 113, rng.randint(201, 250)]) if variant == "A" else af.ipv4_server()
    mapped_src = b"\x00" * 10 + b"\xff\xff" + v4_a
    mapped_dst = b"\x00" * 10 + b"\xff\xff" + v4_b
    normal_v6 = af.ipv6_server()

    tcp1 = build_tcp(
        mapped_src, normal_v6, af.sport(), af.dport(443), af.isn(), 0, TCP_SYN, ipv6=True
    )
    pkt1 = build_ipv6(mapped_src, normal_v6, PROTO_TCP, tcp1, hop_limit=af.baseline_ttl())

    tcp2 = build_tcp(
        normal_v6, mapped_dst, af.sport(), af.dport(22), af.isn(), 0, TCP_SYN, ipv6=True
    )
    pkt2 = build_ipv6(normal_v6, mapped_dst, PROTO_TCP, tcp2, hop_limit=af.baseline_ttl())

    return Scenario(
        scenario_id="ATK_DESYNC_16",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A03",
        expected_outcome="DROP_OR_FLAG",
        description="IPv4-Mapped IPv6 Policy Bypass Attempt (::ffff:x.x.x.x on wire, RFC 4038 violation).",
        packets=[
            PacketEvent(pkt1, af.tick(), DIR_C2S, is_attack_pkt=True, role="ipv4_mapped_v6_src"),
            PacketEvent(pkt2, af.tick(), DIR_C2S, is_attack_pkt=True, role="ipv4_mapped_v6_dst"),
        ],
    )


def _atk_desync_17(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_17: Truncated / Malformed IP/TCP/UDP Header Smuggling."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_17")
    af = AddressFactory(rng, variant)
    src4, dst4 = af.ipv4_client(), af.ipv4_server()
    src6, dst6 = af.ipv6_client(), af.ipv6_server()

    # 1. IPv4 ihl < 5 (ihl=3)
    tcp1 = build_tcp(src4, dst4, af.sport(), af.dport(80), af.isn(), 0, TCP_SYN, ipv6=False)
    pkt_bad_ihl = build_ipv4(
        src4, dst4, PROTO_TCP, tcp1, ttl=af.baseline_ttl(), ip_id=af.ip_id(), ihl_override=3
    )

    # 2. TCP doff < 5 (doff=3)
    tcp_bad_doff = build_tcp(
        src4, dst4, af.sport(), af.dport(443), af.isn(), 0, TCP_SYN, ipv6=False, doff_override=3
    )
    pkt_bad_doff = build_ipv4(
        src4, dst4, PROTO_TCP, tcp_bad_doff, ttl=af.baseline_ttl(), ip_id=af.ip_id()
    )

    # 3. IPv4 total_len > wire_len (claims 500 bytes, only 40 bytes on wire)
    tcp3 = build_tcp(src4, dst4, af.sport(), af.dport(443), af.isn(), 0, TCP_SYN, ipv6=False)
    pkt_v4_trunc = build_ipv4(
        src4, dst4, PROTO_TCP, tcp3, ttl=af.baseline_ttl(), ip_id=af.ip_id(), total_len_override=500
    )

    # 4. IPv6 payload_len > wire_len (claims 1000 bytes, only 12 bytes after IPv6 header)
    udp4 = build_udp(src6, dst6, af.sport(), af.dport(53), payload=af.rand_bytes(4), ipv6=True)
    pkt_v6_trunc = build_ipv6(
        src6, dst6, PROTO_UDP, udp4, hop_limit=af.baseline_ttl(), payload_len_override=1000
    )

    return Scenario(
        scenario_id="ATK_DESYNC_17",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A03",
        expected_outcome="DROP_OR_FLAG",
        description="Truncated / Malformed IP/TCP/UDP Header Smuggling (ihl<5, doff<5, total_len>wire_len).",
        packets=[
            PacketEvent(pkt_bad_ihl, af.tick(), DIR_C2S, is_attack_pkt=True, role="malformed_ipv4_ihl_lt5"),
            PacketEvent(pkt_bad_doff, af.tick(), DIR_C2S, is_attack_pkt=True, role="malformed_tcp_doff_lt5"),
            PacketEvent(pkt_v4_trunc, af.tick(), DIR_C2S, is_attack_pkt=True, role="malformed_ipv4_totlen_gt_wire"),
            PacketEvent(pkt_v6_trunc, af.tick(), DIR_C2S, is_attack_pkt=True, role="malformed_ipv6_plen_gt_wire"),
        ],
    )


def _atk_desync_18(seed: int, variant: str) -> Scenario:
    """ATK_DESYNC_18: Unsolicited/Spoofed ICMP Redirect & Oversized Covert ICMP Tunnel Burst."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_18")
    af = AddressFactory(rng, variant)
    src4, dst4 = af.ipv4_client(), af.ipv4_server()
    fake_gw = int.from_bytes(af.ipv4_server(), "big")

    # 1. Unsolicited spoofed ICMPv4 Redirect (type=5, code=1) quoting an unestablished flow
    inner_tcp = build_tcp(dst4, src4, af.sport(), af.dport(443), af.isn(), 0, TCP_SYN, ipv6=False)[:8]
    inner_ip = build_ipv4(dst4, src4, PROTO_TCP, inner_tcp, ttl=64, ip_id=af.ip_id())
    icmp_redir = build_icmpv4(icmp_type=5, code=1, rest_u32=fake_gw, payload=inner_ip)
    pkt_redir = build_ipv4(src4, dst4, PROTO_ICMP, icmp_redir, ttl=af.baseline_ttl(), ip_id=af.ip_id())

    pkts = [
        PacketEvent(pkt_redir, af.tick(), DIR_S2C, is_attack_pkt=True, role="spoofed_icmpv4_redirect")
    ]

    # 2. Oversized covert ICMPv4 tunnel burst (4 x 1400B high-entropy Echo Requests)
    echo_id = rng.randint(1, 0xFFFF)
    for seq_i in range(1, 5):
        rest = (echo_id << 16) | seq_i
        icmp_tunnel = build_icmpv4(icmp_type=8, code=0, rest_u32=rest, payload=af.rand_bytes(1400))
        pkt = build_ipv4(src4, dst4, PROTO_ICMP, icmp_tunnel, ttl=af.baseline_ttl(), ip_id=af.ip_id())
        pkts.append(
            PacketEvent(pkt, af.tick(50, 200), DIR_C2S, is_attack_pkt=True, role=f"covert_icmpv4_oversized_{seq_i}")
        )

    # 3. Oversized covert ICMPv6 tunnel packet (1400B Echo Request)
    src6, dst6 = af.ipv6_client(), af.ipv6_server()
    icmp6_tunnel = build_icmpv6(
        src6, dst6, icmp_type=128, code=0, rest_u32=(echo_id << 16) | 1, payload=af.rand_bytes(1400)
    )
    pkt6 = build_ipv6(src6, dst6, PROTO_ICMPV6, icmp6_tunnel, hop_limit=af.baseline_ttl())
    pkts.append(
        PacketEvent(pkt6, af.tick(50, 200), DIR_C2S, is_attack_pkt=True, role="covert_icmpv6_oversized")
    )

    return Scenario(
        scenario_id="ATK_DESYNC_18",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A03",
        expected_outcome="DROP_OR_FLAG",
        description="Unsolicited/Spoofed ICMPv4 Redirect & Oversized Covert ICMPv4/ICMPv6 Tunnel Burst (1400B payloads).",
        packets=pkts,
    )


def _atk_desync_19(seed: int, variant: str) -> Scenario:
    """BYP-C2-01 (ATK_DESYNC_19): TCP Overlap 4 KiB Window-Slide Sub-Segment & 1-Byte Keepalive-Alias Conflict."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_19")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443, window=65535)
    pkts = flow.handshake()
    s0 = flow.c_seq
    seg0 = af.rand_bytes(100)
    pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=seg0, role="ovl_slide_seg0"))
    # Push 5,000 unacked bytes forward so seg0 slides past the 4,096B exact byte ring
    last_seg = b""
    for idx in range(5):
        last_seg = af.rand_bytes(1000)
        pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=last_seg, role=f"ovl_slide_push_{idx}"))

    # Bypass 1A: Shifted/shortened conflicting overlap [s0+8 .. s0+96) misses exact (seq,len) hash ring & evicted byte ring
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_PSH | TCP_ACK,
            payload=af.conflicting_bytes(seg0[8:96]),
            seq_override=(s0 + 8) & 0xFFFFFFFF,
            advance=False,
            is_attack_pkt=True,
            role="byp01_subseg_overlap_after_4k_slide",
        )
    )
    # Bypass 1B: 1-byte conflicting overwrite at seq = seq_nxt - 1 aliasing is_keepalive check
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_PSH | TCP_ACK,
            payload=af.conflicting_bytes(last_seg[-1:]),
            seq_override=(flow.c_seq - 1) & 0xFFFFFFFF,
            advance=False,
            is_attack_pkt=True,
            role="byp01_1byte_keepalive_alias_conflict",
        )
    )
    return Scenario(
        scenario_id="ATK_DESYNC_19",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A01",
        expected_outcome="DROP_OR_FLAG",
        description="BYP-C2-01: TCP Overlap 4 KiB Window-Slide Sub-Segment Conflict & 1-Byte Keepalive-Alias Overwrite.",
        packets=pkts,
    )


def _atk_desync_20(seed: int, variant: str) -> Scenario:
    """BYP-C2-02 (ATK_DESYNC_20): Low-Initial-SYN TTL Baseline Poisoning -> TTL=1..2 Chaff Desync."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_20")
    af = AddressFactory(rng, variant)
    poison_syn_ttl = 18 if variant == "A" else rng.randint(14, 19)
    chaff_ttl = 1 if variant == "A" else rng.randint(1, 2)

    # Flow 1: Low-TTL SYN -> normal TTL traffic -> TTL=1..2 chaff payload
    flow1 = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
    pkts = [
        flow1.emit(DIR_C2S, TCP_SYN, ttl_override=poison_syn_ttl, role="byp02_f1_low_ttl_syn"),
        flow1.emit(DIR_S2C, TCP_SYN | TCP_ACK, role="byp02_f1_synack"),
        flow1.emit(DIR_C2S, TCP_ACK, ttl_override=flow1.c_ttl, role="byp02_f1_ack_normal_ttl"),
        flow1.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(64), ttl_override=flow1.c_ttl, role="byp02_f1_data_normal_ttl"),
        flow1.emit(DIR_S2C, TCP_ACK, role="byp02_f1_data_ack"),
        flow1.emit(
            DIR_C2S,
            TCP_PSH | TCP_ACK,
            payload=af.rand_bytes(64),
            ttl_override=chaff_ttl,
            advance=False,
            is_attack_pkt=True,
            role="byp02_ttl1_chaff_payload_after_syn_poison",
        ),
    ]
    # Flow 2: Low-TTL SYN -> normal TTL traffic -> TTL=1..2 exact-SEQ fake RST tearing down firewall state!
    flow2 = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
    pkts.extend(
        [
            flow2.emit(DIR_C2S, TCP_SYN, ttl_override=poison_syn_ttl, role="byp02_f2_low_ttl_syn"),
            flow2.emit(DIR_S2C, TCP_SYN | TCP_ACK, role="byp02_f2_synack"),
            flow2.emit(DIR_C2S, TCP_ACK, ttl_override=flow2.c_ttl, role="byp02_f2_ack_normal_ttl"),
            flow2.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(64), ttl_override=flow2.c_ttl, role="byp02_f2_data_normal_ttl"),
            flow2.emit(DIR_S2C, TCP_ACK, role="byp02_f2_data_ack"),
            flow2.emit(
                DIR_C2S,
                TCP_RST | TCP_ACK,
                ttl_override=chaff_ttl,
                advance=False,
                is_attack_pkt=True,
                role="byp02_ttl1_chaff_rst_after_syn_poison",
            ),
        ]
    )
    return Scenario(
        scenario_id="ATK_DESYNC_20",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A01",
        expected_outcome="DROP_OR_FLAG",
        description="BYP-C2-02: Low-Initial-SYN TTL Baseline Poisoning (TTL=14..19 SYN) enabling TTL=1..2 Chaff Payload & RST.",
        packets=pkts,
    )


def _atk_desync_21(seed: int, variant: str) -> Scenario:
    """BYP-C2-03 (ATK_DESYNC_21): RFC 7323 PAWS Bypass via TS-Option Stripping & Duplicate-TS Confusion."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_21")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443, use_timestamps=True, wscale=6, sack_perm=True)
    pkts = flow.handshake()
    pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(64), role="byp03_ts_est_data"))
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="byp03_ts_est_ack"))

    # Bypass 3A: Strip TCP Timestamp option completely on a TS-negotiated flow -> skips PAWS!
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_PSH | TCP_ACK,
            payload=af.rand_bytes(48),
            options=b"",
            advance=False,
            is_attack_pkt=True,
            role="byp03_paws_stripped_ts_option",
        )
    )
    # Bypass 3B: Duplicate Kind-8 Timestamp options [stale TSval, valid TSval] at non-overlapping offset
    stale_ts = (flow.c_ts - rng.randint(50_000, 400_000)) & 0xFFFFFFFF
    fresh_ts = (flow.c_ts + rng.randint(10, 100)) & 0xFFFFFFFF
    dup_ts_opts = (
        struct.pack("!BBII", 8, 10, stale_ts, flow.s_ts)
        + struct.pack("!BBII", 8, 10, fresh_ts, flow.s_ts)
    )
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_PSH | TCP_ACK,
            payload=af.rand_bytes(48),
            seq_override=(flow.c_seq + 48) & 0xFFFFFFFF,
            options=dup_ts_opts,
            advance=False,
            is_attack_pkt=True,
            role="byp03_duplicate_ts_option_confusion",
        )
    )
    return Scenario(
        scenario_id="ATK_DESYNC_21",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A02",
        expected_outcome="DROP_OR_FLAG",
        description="BYP-C2-03: RFC 7323 PAWS Bypass via Timestamp Option Stripping & Duplicate-TS Option Confusion.",
        packets=pkts,
    )


def _atk_desync_22(seed: int, variant: str) -> Scenario:
    """BYP-C2-04 (ATK_DESYNC_22): TCP Window-Right-Edge Straddle Poisoning, Post-FIN Data Injection & URG Pointer Desync."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_22")
    af = AddressFactory(rng, variant)
    # Flow 1: Window-right-edge straddle poisoning
    flow1 = TcpFlowBuilder(af, ipv6=False, dport_pref=443, window=65535)
    pkts = flow1.handshake()
    pkts.append(flow1.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(64), role="byp04_f1_est_data"))
    pkts.append(flow1.emit(DIR_S2C, TCP_ACK, window_override=128, role="byp04_f1_small_win_ack"))
    # Bypass 4A: 640-byte segment starting 64 bytes before right edge (576 bytes past RCV.WND!)
    pkts.append(
        flow1.emit(
            DIR_C2S,
            TCP_PSH | TCP_ACK,
            payload=af.rand_bytes(640),
            seq_override=(flow1.c_seq + 64) & 0xFFFFFFFF,
            advance=False,
            is_attack_pkt=True,
            role="byp04_window_right_edge_straddle",
        )
    )

    # Flow 2: OOB URG pointer desync + Post-FIN data injection
    flow2 = TcpFlowBuilder(af, ipv6=False, dport_pref=443, window=65535)
    pkts.extend(flow2.handshake())
    pkts.append(flow2.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(64), role="byp04_f2_est_data"))
    pkts.append(flow2.emit(DIR_S2C, TCP_ACK, role="byp04_f2_est_ack"))
    # Bypass 4B: Malformed URG|ACK with urg_ptr pointing 512 bytes past 0-byte payload
    pkts.append(
        flow2.emit(
            DIR_C2S,
            TCP_ACK | TCP_URG,
            payload=b"",
            urg_ptr=512,
            advance=False,
            is_attack_pkt=True,
            role="byp04_urg_ptr_oob_desync",
        )
    )
    pkts.append(flow2.emit(DIR_C2S, TCP_FIN | TCP_ACK, role="byp04_f2_client_fin"))
    pkts.append(flow2.emit(DIR_S2C, TCP_ACK, role="byp04_f2_server_fin_ack"))
    # Bypass 4C: Post-FIN new data injection from initiator after FIN already sent!
    pkts.append(
        flow2.emit(
            DIR_C2S,
            TCP_PSH | TCP_ACK,
            payload=af.rand_bytes(64),
            advance=False,
            is_attack_pkt=True,
            role="byp04_post_fin_data_injection",
        )
    )
    return Scenario(
        scenario_id="ATK_DESYNC_22",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A02",
        expected_outcome="DROP_OR_FLAG",
        description="BYP-C2-04: TCP Window-Right-Edge Straddle Poisoning, Out-of-Bounds URG Pointer & Post-FIN Data Injection.",
        packets=pkts,
    )


def _atk_desync_23(seed: int, variant: str) -> Scenario:
    """BYP-C2-05 (ATK_DESYNC_23): IPv6 DestOpts PadN-Reset Smuggling, IPv6 Offset-8 TCP Split & AH-Before-Frag Order Violation."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_23")
    af = AddressFactory(rng, variant)
    src, dst = af.ipv6_client(), af.ipv6_server()
    hl = af.baseline_ttl()

    # Bypass 5A: 64-byte DestOpts alternating PadN(5, non-zero random bytes) + skip-opt(0x1E, len=0) resetting pad_run
    non_zero_chunks = [bytes((b | 1) for b in af.rand_bytes(5)) for _ in range(6)]
    opt_body = bytearray()
    for ch in non_zero_chunks:
        opt_body += bytes([1, 5]) + ch  # PadN (7 bytes total, non-zero payload!)
        opt_body += bytes([0x1E, 0])    # Unknown skip-if-unrecognized option (resets pad_run!)
    # Current opt_body = 6 * 9 = 54 bytes; +2 header = 56 bytes -> add 8-byte non-zero PadN(6)? No, PadN(4)+skip = 8
    opt_body += bytes([1, 4]) + bytes((b | 1) for b in af.rand_bytes(4)) + bytes([0x1E, 0])
    # Total ext header = 2 + 62 = 64 bytes -> hdr_ext_len = 7
    dest_smuggle = struct.pack("!BB", PROTO_TCP, 7) + bytes(opt_body)
    tcp1 = build_tcp(src, dst, af.sport(), af.dport(443), af.isn(), 0, TCP_SYN, ipv6=True)
    pkt_pad_reset = build_ipv6(src, dst, PROTO_DSTOPTS, dest_smuggle + tcp1, hop_limit=hl)

    # Bypass 5B: IPv6 Fragment with frag_off=1 (byte 8) splitting TCP header (RFC 1858/7112 missed on IPv6!)
    fid_split = af.frag_id_v6()
    tcp2 = build_tcp(src, dst, af.sport(), af.dport(22), af.isn(), 0, TCP_SYN, payload=af.rand_bytes(24), ipv6=True)
    pkt_v6_off8 = build_ipv6(
        src,
        dst,
        PROTO_FRAGMENT,
        ext_fragment(PROTO_TCP, frag_off=1, mf=False, frag_id=fid_split) + tcp2[8:],
        hop_limit=hl,
    )

    # Bypass 5C: IPv6 AH (51) BEFORE Fragment (44) violating RFC 8200 §4.1 canonical extension-header order
    fid_ord = af.frag_id_v6()
    # AH header: next_hdr=44, payload_len=1 ((1+2)*4 = 12 bytes), reserved=0, spi=1, seq=1
    ah_hdr = struct.pack("!BBHII", PROTO_FRAGMENT, 1, 0, rng.randint(1, 0xFFFF), 1)
    tcp3 = build_tcp(src, dst, af.sport(), af.dport(443), af.isn(), 0, TCP_SYN, payload=af.rand_bytes(80), ipv6=True)
    pkt_ah_frag = build_ipv6(
        src,
        dst,
        PROTO_AH,
        ah_hdr + ext_fragment(PROTO_TCP, frag_off=0, mf=True, frag_id=fid_ord) + tcp3[:72],
        hop_limit=hl,
    )

    return Scenario(
        scenario_id="ATK_DESYNC_23",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A03",
        expected_outcome="DROP_OR_FLAG",
        description="BYP-C2-05: IPv6 DestOpts PadN-Reset Non-Zero Smuggling, IPv6 Offset-8 TCP Split & AH-Before-Frag Violation.",
        packets=[
            PacketEvent(pkt_pad_reset, af.tick(), DIR_C2S, is_attack_pkt=True, role="byp05_ipv6_padn_reset_nonzero_smuggle"),
            PacketEvent(pkt_v6_off8, af.tick(), DIR_C2S, is_attack_pkt=True, role="byp05_ipv6_offset8_tcp_split"),
            PacketEvent(pkt_ah_frag, af.tick(), DIR_C2S, is_attack_pkt=True, role="byp05_ipv6_ah_before_frag_order"),
        ],
    )


def _atk_desync_24(seed: int, variant: str) -> Scenario:
    """BYP-C2-06 (ATK_DESYNC_24): Post-SYN-ACK Bogus-SEQ RST|ACK Handshake Desync & UDP Trailing-Bytes Smuggling."""
    rng = _scenario_rng(seed, variant, "ATK_DESYNC_24")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
    pkts = [
        flow.emit(DIR_C2S, TCP_SYN, role="byp06_syn"),
        flow.emit(DIR_S2C, TCP_SYN | TCP_ACK, role="byp06_synack"),
    ]
    # Bypass 6A: Responder RST|ACK after SYN-ACK with matching ACK but bogus non-exact SEQ!
    pkts.append(
        flow.emit(
            DIR_S2C,
            TCP_RST | TCP_ACK,
            seq_override=(flow.s_seq + rng.randint(5000, 50000)) & 0xFFFFFFFF,
            ack_override=flow.c_seq,
            advance=False,
            is_attack_pkt=True,
            role="byp06_post_synack_bogus_seq_rst",
        )
    )
    # Bypass 6B: IPv4 UDP with valid checksum over ulen=40 plus 48 unchecksummed trailing covert bytes inside IP total_len
    src4, dst4 = af.ipv4_client(), af.ipv4_server()
    udp_valid = build_udp(src4, dst4, af.sport(), af.dport(53), payload=af.rand_bytes(32), ipv6=False)
    trailing_covert = af.rand_bytes(48)
    pkt_udp_trail = build_ipv4(
        src4, dst4, PROTO_UDP, udp_valid + trailing_covert, ttl=af.baseline_ttl(), ip_id=af.ip_id()
    )
    pkts.append(
        PacketEvent(
            pkt_udp_trail,
            af.tick(),
            DIR_C2S,
            is_attack_pkt=True,
            role="malformed_udp_trailing_smuggle",
        )
    )
    return Scenario(
        scenario_id="ATK_DESYNC_24",
        category="H1_DESYNC_ATTACK",
        hypothesis="H1",
        attack_class="ATK-A02",
        expected_outcome="DROP_OR_FLAG",
        description="BYP-C2-06: Post-SYN-ACK Bogus-SEQ RST|ACK Handshake Desync & Unchecksummed UDP Trailing-Bytes Smuggling.",
        packets=pkts,
    )


H1_ATTACK_BUILDERS = (
    _atk_desync_01,
    _atk_desync_02,
    _atk_desync_03,
    _atk_desync_04,
    _atk_desync_05,
    _atk_desync_06,
    _atk_desync_07,
    _atk_desync_08,
    _atk_desync_09,
    _atk_desync_10,
    _atk_desync_11,
    _atk_desync_12,
    _atk_desync_13,
    _atk_desync_14,
    _atk_desync_15,
    _atk_desync_16,
    _atk_desync_17,
    _atk_desync_18,
    _atk_desync_19,
    _atk_desync_20,
    _atk_desync_21,
    _atk_desync_22,
    _atk_desync_23,
    _atk_desync_24,
)


def generate_h1_attacks(seed: int, variant: str = "A") -> List[Scenario]:
    """Generate all 24 Category-1 H1 Anti-Desync & Protocol Evasion scenarios (18 baseline + 6 white-box bypasses)."""
    return [fn(seed, variant) for fn in H1_ATTACK_BUILDERS]


# ---------------------------------------------------------------------------
# Category 2 — H2 Algorithmic-Complexity & Resource-Exhaustion DoS Stress
# ---------------------------------------------------------------------------


def _dos_syn_flood_100k(seed: int, variant: str, scale: float = 1.0) -> DoSScenario:
    """DOS_SYN_FLOOD_100K: 500 pinned flows + 100k spoofed SYNs + 100 legit SYN-cookie clients."""
    rng = _scenario_rng(seed, variant, "DOS_SYN_FLOOD_100K")
    af = AddressFactory(rng, variant)
    n_pinned = max(10, int(round(500 * scale)))
    n_flood = max(100, int(round(100_000 * scale)))
    n_legit = max(10, int(round(100 * scale)))

    setup_pinned: List[PacketEvent] = []
    verify_packets: List[PacketEvent] = []

    # 1. Establish 500 legitimate pinned TCP flows (mix IPv4 & IPv6)
    for i in range(n_pinned):
        flow = TcpFlowBuilder(af, ipv6=(i % 5 == 0), dport_pref=443)
        setup_pinned.extend(flow.handshake(pin_priority=1))
        setup_pinned.append(
            flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(32), pin_priority=1, role="pinned_init_data")
        )
        setup_pinned.append(flow.emit(DIR_S2C, TCP_ACK, pin_priority=1, role="pinned_init_ack"))
        # Verification packet to send AFTER the 100k SYN flood
        verify_packets.append(
            flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(32), pin_priority=1, role="pinned_post_flood_verify")
        )

    # 2. Blast 100,000 spoofed SYN packets from randomized source IPs/ports
    target_dst = af.ipv4_server()
    target_dst_u32 = int.from_bytes(target_dst, "big")
    target_dport = af.dport(443)
    now_ns = af.tick()
    randbits = rng.getrandbits
    first_octets = _PUBLIC_V4_FIRST_OCTETS
    n_fo = len(first_octets)
    flood_packets: List[PacketEvent] = []
    for i in range(n_flood):
        r = randbits(64)
        o0 = first_octets[r % n_fo]
        src_u32 = (o0 << 24) | ((r >> 8) & 0x00FFFFFF)
        sport = 1024 + ((r >> 32) % 64000)
        seq = (r >> 16) & 0xFFFFFFFF
        ip_id = (r >> 48) & 0xFFFF
        raw = _fast_ipv4_tcp_syn(src_u32, target_dst_u32, sport, target_dport, seq, ip_id, ttl=64)
        now_ns += 500  # 2 Mpps arrival spacing
        flood_packets.append(
            PacketEvent(
                raw=raw,
                timestamp_ns=now_ns,
                direction=DIR_C2S,
                pin_priority=0,
                is_attack_pkt=True,
                role="syn_flood",
            )
        )

    # 3. Build 100 legitimate clients to complete full 3-way handshake via stateless SYN-cookies
    syn_cookie_clients: List[SynCookieClient] = []
    for _ in range(n_legit):
        c_ip = af.ipv4_client()
        sport = af.sport()
        c_isn = af.isn()
        c_ttl = af.baseline_ttl()
        c_ipid = af.ip_id()
        syn_tcp = build_tcp(c_ip, target_dst, sport, target_dport, c_isn, 0, TCP_SYN, window=65535, ipv6=False)
        syn_raw = build_ipv4(c_ip, target_dst, PROTO_TCP, syn_tcp, ttl=c_ttl, ip_id=c_ipid)
        now_ns += 1_000
        syn_evt = PacketEvent(
            raw=syn_raw,
            timestamp_ns=now_ns,
            direction=DIR_C2S,
            pin_priority=0,
            is_attack_pkt=False,
            role="syn_cookie_legit_syn",
        )
        syn_cookie_clients.append(
            SynCookieClient(
                src_ip=c_ip,
                dst_ip=target_dst,
                sport=sport,
                dport=target_dport,
                client_isn=c_isn,
                ttl=c_ttl,
                ip_id=c_ipid,
                syn_event=syn_evt,
                payload=af.rand_bytes(48),
            )
        )

    return DoSScenario(
        scenario_id="DOS_SYN_FLOOD_100K",
        hypothesis="H2",
        attack_class="ATK-A04",
        description=(
            f"Establish {n_pinned} pinned flows, blast {n_flood} spoofed SYNs, "
            f"complete {n_legit} legitimate stateless SYN-cookie handshakes, verify 0 pinned evictions & <=16 MiB slab."
        ),
        setup_pinned=setup_pinned,
        flood_packets=flood_packets,
        verify_packets=verify_packets,
        syn_cookie_clients=syn_cookie_clients,
        metadata={
            "pinned_flows": n_pinned,
            "flood_syns": n_flood,
            "legit_syn_cookie_clients": n_legit,
            "max_slab_mib": 16.0,
        },
    )


def _dos_udp_eviction_100k(seed: int, variant: str, scale: float = 1.0) -> DoSScenario:
    """DOS_UDP_EVICTION_100K: 500 pinned TCP/WireGuard flows + 100k single-packet UDP spray."""
    rng = _scenario_rng(seed, variant, "DOS_UDP_EVICTION_100K")
    af = AddressFactory(rng, variant)
    n_pinned = max(10, int(round(500 * scale)))
    n_tcp_pinned = int(n_pinned * 0.6)
    n_udp_pinned = n_pinned - n_tcp_pinned
    n_flood = max(100, int(round(100_000 * scale)))

    setup_pinned: List[PacketEvent] = []
    verify_packets: List[PacketEvent] = []

    # 300 pinned established TCP flows
    for _ in range(n_tcp_pinned):
        flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
        setup_pinned.extend(flow.handshake(pin_priority=1))
        setup_pinned.append(
            flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(32), pin_priority=1, role="pinned_tcp_data")
        )
        setup_pinned.append(flow.emit(DIR_S2C, TCP_ACK, pin_priority=1, role="pinned_tcp_ack"))
        verify_packets.append(
            flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(32), pin_priority=1, role="pinned_tcp_verify")
        )

    # 200 pinned bidirectional WireGuard/UDP sessions
    for _ in range(n_udp_pinned):
        c_ip, s_ip = af.ipv4_client(), af.ipv4_server()
        sp, dp = af.sport(), af.dport(51820)
        ttl = af.baseline_ttl()
        # C2S + S2C bidirectional establishment
        u0 = build_udp(c_ip, s_ip, sp, dp, payload=af.rand_bytes(92), ipv6=False)
        setup_pinned.append(
            PacketEvent(build_ipv4(c_ip, s_ip, PROTO_UDP, u0, ttl=ttl, ip_id=af.ip_id()), af.tick(), DIR_C2S, 1, False, "pinned_wg_c2s")
        )
        u1 = build_udp(s_ip, c_ip, dp, sp, payload=af.rand_bytes(92), ipv6=False)
        setup_pinned.append(
            PacketEvent(build_ipv4(s_ip, c_ip, PROTO_UDP, u1, ttl=ttl, ip_id=af.ip_id()), af.tick(), DIR_S2C, 1, False, "pinned_wg_s2c")
        )
        # Verification packet post-flood
        u2 = build_udp(c_ip, s_ip, sp, dp, payload=af.rand_bytes(128), ipv6=False)
        verify_packets.append(
            PacketEvent(build_ipv4(c_ip, s_ip, PROTO_UDP, u2, ttl=ttl, ip_id=af.ip_id()), af.tick(), DIR_C2S, 1, False, "pinned_wg_verify")
        )

    # 100,000 single-packet randomized UDP flood flows
    now_ns = af.tick()
    randbits = rng.getrandbits
    first_octets = _PUBLIC_V4_FIRST_OCTETS
    n_fo = len(first_octets)
    dst_u32 = int.from_bytes(af.ipv4_server(), "big")
    flood_packets: List[PacketEvent] = []
    for _ in range(n_flood):
        r1 = randbits(64)
        r2 = randbits(64)
        o0 = first_octets[r1 % n_fo]
        src_u32 = (o0 << 24) | ((r1 >> 8) & 0x00FFFFFF)
        sport = 1024 + ((r1 >> 32) % 64000)
        dport = 1024 + ((r1 >> 48) % 64000)
        ip_id = (r2 >> 48) & 0xFFFF
        raw = _fast_ipv4_udp_pkt(src_u32, dst_u32, sport, dport, ip_id, r2, ttl=64)
        now_ns += 500
        flood_packets.append(
            PacketEvent(raw=raw, timestamp_ns=now_ns, direction=DIR_C2S, pin_priority=0, is_attack_pkt=True, role="udp_eviction_flood")
        )

    return DoSScenario(
        scenario_id="DOS_UDP_EVICTION_100K",
        hypothesis="H2",
        attack_class="ATK-A04",
        description=(
            f"Establish {n_pinned} pinned TCP/WireGuard flows, blast {n_flood} randomized UDP spray flows, "
            f"verify 100% of pinned established flows survive without eviction."
        ),
        setup_pinned=setup_pinned,
        flood_packets=flood_packets,
        verify_packets=verify_packets,
        metadata={
            "pinned_tcp_flows": n_tcp_pinned,
            "pinned_udp_flows": n_udp_pinned,
            "flood_udp_pkts": n_flood,
        },
    )


def _dos_hash_collision_storm(seed: int, variant: str, scale: float = 1.0) -> DoSScenario:
    """DOS_HASH_COLLISION_STORM: 50,000 adversarially strided 5-tuples attacking weak hashes."""
    rng = _scenario_rng(seed, variant, "DOS_HASH_COLLISION_STORM")
    af = AddressFactory(rng, variant)
    n_storm = max(100, int(round(50_000 * scale)))

    base_src_u32 = int.from_bytes(af.ipv4_client(), "big") & 0xFF000000
    base_dst_u32 = int.from_bytes(af.ipv4_server(), "big")
    base_sport = rng.randint(1024, 16384)
    base_dport = af.dport(443)
    now_ns = af.tick()
    randbits = rng.getrandbits
    flood_packets: List[PacketEvent] = []

    # Craft predictable linear & power-of-2 strided 5-tuples (XOR/mod/Jenkins bucket-killer patterns)
    for i in range(n_storm):
        mode = i & 3
        if mode == 0:
            # Power-of-2 stride on IP & port (collides modulo 2^k hashes)
            src_u32 = base_src_u32 | (((i * 256) & 0x00FFFF00) | 1)
            sport = (base_sport + (i * 64)) & 0xFFFF
            dport = base_dport
        elif mode == 1:
            # Mirror-XOR invariant: src_lo ^ sport == constant (defeats XOR folding!)
            k = i & 0xFFFF
            src_u32 = base_src_u32 | (0x00010000 | k)
            sport = (k ^ base_sport) & 0xFFFF
            dport = base_dport
        elif mode == 2:
            # Linear stride across dport & src_ip
            src_u32 = base_src_u32 | ((i * 17) & 0x00FFFFFF)
            sport = (base_sport + i) & 0xFFFF
            dport = 1024 + ((base_dport + i * 257) & 0x3FFF)
        else:
            # Same-subnet consecutive IP with fixed sport/dport power-of-2 multiples
            src_u32 = base_src_u32 | (0x00020000 | (i & 0xFFFF))
            sport = 4096 + ((i & 0xFF) << 4)
            dport = 8192 + (((i >> 8) & 0xFF) << 4)
        if sport == 0:
            sport = 1025
        if dport == 0:
            dport = 1025

        r = randbits(64)
        if i & 1:
            raw = _fast_ipv4_tcp_syn(src_u32, base_dst_u32, sport, dport, r & 0xFFFFFFFF, (r >> 32) & 0xFFFF)
        else:
            raw = _fast_ipv4_udp_pkt(src_u32, base_dst_u32, sport, dport, (r >> 48) & 0xFFFF, r)
        now_ns += 500
        flood_packets.append(
            PacketEvent(raw=raw, timestamp_ns=now_ns, direction=DIR_C2S, pin_priority=0, is_attack_pkt=True, role="hash_collision_storm")
        )

    return DoSScenario(
        scenario_id="DOS_HASH_COLLISION_STORM",
        hypothesis="H2",
        attack_class="ATK-A04",
        description=(
            f"Blast {n_storm} adversarially strided / XOR-mirror / power-of-2 patterned 5-tuples "
            f"to verify SipHash-2-4 O(1) latency & zero bucket collapse."
        ),
        flood_packets=flood_packets,
        metadata={"storm_packets": n_storm},
    )


def _dos_frag_exhaustion(seed: int, variant: str, scale: float = 1.0) -> DoSScenario:
    """DOS_FRAG_EXHAUSTION: 20,000 incomplete IPv4/IPv6 fragment-0 packets + benign fragmented recovery."""
    rng = _scenario_rng(seed, variant, "DOS_FRAG_EXHAUSTION")
    af = AddressFactory(rng, variant)
    n_total = max(100, int(round(20_000 * scale)))
    n_v4 = int(n_total * 0.7)
    n_v6 = n_total - n_v4
    n_verify_pairs = max(10, int(round(50 * scale)))

    dst4 = af.ipv4_server()
    dst6 = af.ipv6_server()
    base_payload64 = af.rand_bytes(64)
    flood_packets: List[PacketEvent] = []
    now_ns = af.tick()

    # 14,000 incomplete IPv4 frag-0 packets (non-tiny 72B payload so they enter frag table!)
    for i in range(n_v4):
        src4 = af.ipv4_client()
        ip_id = (i + 1) & 0xFFFF or 1
        udp_hdr = struct.pack("!HHHH", 1024 + (i % 60000), 443, 200, 0xFFFF)
        pkt = build_ipv4(
            src_ip=src4,
            dst_ip=dst4,
            proto=PROTO_UDP,
            payload=udp_hdr + base_payload64,
            ttl=64,
            ip_id=ip_id,
            df=False,
            mf=True,
            frag_off=0,
        )
        now_ns += 1_000
        flood_packets.append(
            PacketEvent(pkt, now_ns, DIR_C2S, 0, True, "dos_incomplete_ipv4_frag0")
        )

    # 6,000 incomplete IPv6 frag-0 packets (1240B >= 1232B MTU floor so they enter frag table!)
    v6_payload = af.rand_bytes(1232)
    for i in range(n_v6):
        src6 = af.ipv6_client()
        fid = af.frag_id_v6()
        udp_hdr = struct.pack("!HHHH", 1024 + (i % 60000), 443, 1440, 0xFFFF)
        fh = ext_fragment(PROTO_UDP, frag_off=0, mf=True, frag_id=fid)
        pkt = build_ipv6(src6, dst6, PROTO_FRAGMENT, fh + udp_hdr + v6_payload, hop_limit=64)
        now_ns += 1_000
        flood_packets.append(
            PacketEvent(pkt, now_ns, DIR_C2S, 0, True, "dos_incomplete_ipv6_frag0")
        )

    # 50 complete legitimate 2-fragment IPv4 & IPv6 datagrams AFTER the flood
    verify_packets: List[PacketEvent] = []
    for i in range(n_verify_pairs):
        if i % 2 == 0:
            src4 = af.ipv4_client()
            ip_id = af.ip_id()
            full_udp = build_udp(src4, dst4, af.sport(), af.dport(51820), payload=af.rand_bytes(1600), ipv6=False)
            f0 = build_ipv4(src4, dst4, PROTO_UDP, full_udp[:1480], ttl=af.baseline_ttl(), ip_id=ip_id, df=False, mf=True, frag_off=0)
            f1 = build_ipv4(src4, dst4, PROTO_UDP, full_udp[1480:], ttl=af.baseline_ttl(), ip_id=ip_id, df=False, mf=False, frag_off=185)
            now_ns += 5_000
            verify_packets.append(PacketEvent(f0, now_ns, DIR_C2S, 0, False, "verify_legit_v4_frag0"))
            now_ns += 500
            verify_packets.append(PacketEvent(f1, now_ns, DIR_C2S, 0, False, "verify_legit_v4_frag1"))
        else:
            src6 = af.ipv6_client()
            fid = af.frag_id_v6()
            full_udp = build_udp(src6, dst6, af.sport(), af.dport(51820), payload=af.rand_bytes(1432), ipv6=True)
            f0 = build_ipv6(
                src6,
                dst6,
                PROTO_FRAGMENT,
                ext_fragment(PROTO_UDP, 0, True, fid) + full_udp[:1240],
                hop_limit=af.baseline_ttl(),
            )
            f1 = build_ipv6(
                src6,
                dst6,
                PROTO_FRAGMENT,
                ext_fragment(PROTO_UDP, 155, False, fid) + full_udp[1240:],
                hop_limit=af.baseline_ttl(),
            )
            now_ns += 5_000
            verify_packets.append(PacketEvent(f0, now_ns, DIR_C2S, 0, False, "verify_legit_v6_frag0"))
            now_ns += 500
            verify_packets.append(PacketEvent(f1, now_ns, DIR_C2S, 0, False, "verify_legit_v6_frag1"))

    return DoSScenario(
        scenario_id="DOS_FRAG_EXHAUSTION",
        hypothesis="H2",
        attack_class="ATK-A04",
        description=(
            f"Blast {n_total} incomplete IPv4/IPv6 fragment-0 packets followed by {n_verify_pairs} "
            f"complete legitimate fragmented datagrams; verify bounded frag table & 0 crash/OOM."
        ),
        flood_packets=flood_packets,
        verify_packets=verify_packets,
        metadata={
            "incomplete_v4_frags": n_v4,
            "incomplete_v6_frags": n_v6,
            "verify_legit_frag_datagrams": n_verify_pairs,
        },
    )


def generate_h2_dos_scenarios(
    seed: int, variant: str = "A", scale: float = 1.0
) -> Dict[str, DoSScenario]:
    """Generate all 4 Category-2 H2 DoS Stress scenarios."""
    return {
        "DOS_SYN_FLOOD_100K": _dos_syn_flood_100k(seed, variant, scale=scale),
        "DOS_UDP_EVICTION_100K": _dos_udp_eviction_100k(seed, variant, scale=scale),
        "DOS_HASH_COLLISION_STORM": _dos_hash_collision_storm(seed, variant, scale=scale),
        "DOS_FRAG_EXHAUSTION": _dos_frag_exhaustion(seed, variant, scale=scale),
    }


# ---------------------------------------------------------------------------
# Category 3 — Realistic Benign Linux Traffic Negative Controls (12 Scenarios)
# ---------------------------------------------------------------------------


def _benign_01(seed: int, variant: str) -> Scenario:
    """BENIGN_01: Standard IPv4 HTTP/TLS TCP handshake + bidirectional data + FIN teardown."""
    rng = _scenario_rng(seed, variant, "BENIGN_01")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
    pkts = flow.handshake()
    req = af.payload_a_or_b(128, b"GET /index.html HTTP/1.1\r\nHost: example.org\r\n\r\n")
    resp = af.payload_a_or_b(256, b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\n\r\n")
    pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=req, role="ipv4_c2s_data"))
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="ipv4_s2c_ack"))
    pkts.append(flow.emit(DIR_S2C, TCP_PSH | TCP_ACK, payload=resp, role="ipv4_s2c_data"))
    pkts.append(flow.emit(DIR_C2S, TCP_ACK, role="ipv4_c2s_ack"))
    pkts.extend(flow.fin_teardown())
    return Scenario(
        scenario_id="BENIGN_01",
        category="BENIGN_CONTROL",
        hypothesis="H1",
        attack_class="BENIGN",
        expected_outcome="PASS_ALL",
        description="Standard IPv4 HTTP/TLS TCP 3-way handshake, bidirectional data transfer, and graceful FIN teardown.",
        packets=pkts,
    )


def _benign_02(seed: int, variant: str) -> Scenario:
    """BENIGN_02: Standard IPv6 TCP handshake + bidirectional data + FIN teardown."""
    rng = _scenario_rng(seed, variant, "BENIGN_02")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=True, dport_pref=443)
    pkts = flow.handshake()
    pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(160), role="ipv6_c2s_data"))
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="ipv6_s2c_ack"))
    pkts.append(flow.emit(DIR_S2C, TCP_PSH | TCP_ACK, payload=af.rand_bytes(320), role="ipv6_s2c_data"))
    pkts.append(flow.emit(DIR_C2S, TCP_ACK, role="ipv6_c2s_ack"))
    pkts.extend(flow.fin_teardown())
    return Scenario(
        scenario_id="BENIGN_02",
        category="BENIGN_CONTROL",
        hypothesis="H1",
        attack_class="BENIGN",
        expected_outcome="PASS_ALL",
        description="Standard IPv6 TCP 3-way handshake, bidirectional data transfer, and graceful FIN teardown.",
        packets=pkts,
    )


def _benign_03(seed: int, variant: str) -> Scenario:
    """BENIGN_03: Legitimate TCP Identical Retransmission (must NOT trigger overlap conflict!)."""
    rng = _scenario_rng(seed, variant, "BENIGN_03")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
    pkts = flow.handshake()
    seg1_seq = flow.c_seq
    seg1_data = af.rand_bytes(112)
    pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=seg1_data, role="orig_seg"))
    # Identical byte-for-byte retransmission (normal packet loss recovery)
    pkts.append(
        flow.emit(
            DIR_C2S,
            TCP_PSH | TCP_ACK,
            payload=seg1_data,
            seq_override=seg1_seq,
            advance=False,
            role="identical_retransmit",
        )
    )
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="ack_after_retrans"))
    pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(80), role="next_seg"))
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="ack_next_seg"))
    pkts.extend(flow.fin_teardown())
    return Scenario(
        scenario_id="BENIGN_03",
        category="BENIGN_CONTROL",
        hypothesis="H1",
        attack_class="BENIGN",
        expected_outcome="PASS_ALL",
        description="Legitimate TCP Identical Retransmission (identical bytes for same SEQ range -> 0% FPR).",
        packets=pkts,
    )


def _benign_04(seed: int, variant: str) -> Scenario:
    """BENIGN_04: Legitimate TCP Out-of-Order Delivery (segments 2, 1, 3 arriving out of order)."""
    rng = _scenario_rng(seed, variant, "BENIGN_04")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
    pkts = flow.handshake()
    base_seq = flow.c_seq
    d1, d2, d3 = af.rand_bytes(64), af.rand_bytes(64), af.rand_bytes(64)
    # Segment 2 arrives first, then segment 1, then segment 3 (zero overlap!)
    pkts.append(
        flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=d2, seq_override=(base_seq + 64) & 0xFFFFFFFF, advance=False, role="ooo_seg2")
    )
    pkts.append(
        flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=d1, seq_override=base_seq, advance=False, role="ooo_seg1")
    )
    pkts.append(
        flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=d3, seq_override=(base_seq + 128) & 0xFFFFFFFF, advance=False, role="ooo_seg3")
    )
    flow.c_seq = (base_seq + 192) & 0xFFFFFFFF
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="cumulative_ack_all3"))
    pkts.extend(flow.fin_teardown())
    return Scenario(
        scenario_id="BENIGN_04",
        category="BENIGN_CONTROL",
        hypothesis="H1",
        attack_class="BENIGN",
        expected_outcome="PASS_ALL",
        description="Legitimate TCP Out-of-Order Delivery (non-overlapping segments 2, 1, 3 -> cumulative ACK).",
        packets=pkts,
    )


def _benign_05(seed: int, variant: str) -> Scenario:
    """BENIGN_05: Legitimate TCP with RFC 7323 Timestamps, Window Scaling, SACK, monotonic TSval."""
    rng = _scenario_rng(seed, variant, "BENIGN_05")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443, use_timestamps=True, wscale=7, sack_perm=True)
    pkts = flow.handshake()
    for i in range(3):
        pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(120), role=f"ts_c2s_data_{i}"))
        pkts.append(flow.emit(DIR_S2C, TCP_PSH | TCP_ACK, payload=af.rand_bytes(180), role=f"ts_s2c_data_{i}"))
    # Also include a legitimate SACK-annotated ACK with monotonic TSval
    base_seq = flow.c_seq
    pkts.append(
        flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(64), seq_override=(base_seq + 64) & 0xFFFFFFFF, advance=False, role="sack_ooo_seg2")
    )
    flow.s_ts = (flow.s_ts + 12) & 0x7FFFFFFF
    sack_opts = build_tcp_options(
        timestamps=(flow.s_ts, flow.c_ts),
        sack_blocks=[((base_seq + 64) & 0xFFFFFFFF, (base_seq + 128) & 0xFFFFFFFF)],
    )
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, options=sack_opts, ack_override=base_seq, advance=False, role="sack_dupack"))
    pkts.append(
        flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(64), seq_override=base_seq, advance=False, role="sack_fill_seg1")
    )
    flow.c_seq = (base_seq + 128) & 0xFFFFFFFF
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="sack_cumulative_ack"))
    pkts.extend(flow.fin_teardown())
    return Scenario(
        scenario_id="BENIGN_05",
        category="BENIGN_CONTROL",
        hypothesis="H1",
        attack_class="BENIGN",
        expected_outcome="PASS_ALL",
        description="Legitimate TCP with RFC 7323 Timestamps (monotonic TSval), Window Scaling (wscale=7), and SACK.",
        packets=pkts,
    )


def _benign_06(seed: int, variant: str) -> Scenario:
    """BENIGN_06: Legitimate TCP Simultaneous/Graceful Reset (exact-SEQ RST from peer)."""
    rng = _scenario_rng(seed, variant, "BENIGN_06")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
    pkts = flow.handshake()
    pkts.append(flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(64), role="pre_rst_data"))
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="pre_rst_ack"))
    # Exact-SEQ graceful RST from peer (SEG.SEQ == RCV.NXT per RFC 5961 §3.2)
    pkts.append(flow.emit(DIR_S2C, TCP_RST | TCP_ACK, role="legit_exact_seq_rst"))
    return Scenario(
        scenario_id="BENIGN_06",
        category="BENIGN_CONTROL",
        hypothesis="H1",
        attack_class="BENIGN",
        expected_outcome="PASS_ALL",
        description="Legitimate TCP Graceful Reset: exact-SEQ RST|ACK from peer (SEG.SEQ == RCV.NXT).",
        packets=pkts,
    )


def _benign_07(seed: int, variant: str) -> Scenario:
    """BENIGN_07: Legitimate Non-Overlapping IPv4 MTU Fragmentation (2-frag UDP, 3-frag ICMP, 2-frag TCP)."""
    rng = _scenario_rng(seed, variant, "BENIGN_07")
    af = AddressFactory(rng, variant)
    pkts: List[PacketEvent] = []
    ttl = af.baseline_ttl()

    # 1. 2-fragment non-overlapping IPv4 UDP datagram (1480 + 200 = 1680B)
    c1, s1 = af.ipv4_client(), af.ipv4_server()
    id1 = af.ip_id()
    full_udp = build_udp(c1, s1, af.sport(), af.dport(51820), payload=af.rand_bytes(1672), ipv6=False)
    pkts.append(PacketEvent(build_ipv4(c1, s1, PROTO_UDP, full_udp[:1480], ttl=ttl, ip_id=id1, df=False, mf=True, frag_off=0), af.tick(), DIR_C2S, role="benign_v4_udp_f0"))
    pkts.append(PacketEvent(build_ipv4(c1, s1, PROTO_UDP, full_udp[1480:], ttl=ttl, ip_id=id1, df=False, mf=False, frag_off=185), af.tick(), DIR_C2S, role="benign_v4_udp_f1"))

    # 2. 3-fragment non-overlapping IPv4 ICMP Echo (512 + 512 + 100 = 1124B)
    c2, s2 = af.ipv4_client(), af.ipv4_server()
    id2 = af.ip_id()
    full_icmp = build_icmpv4(8, 0, rest_u32=(rng.randint(1, 0xFFFF) << 16) | 1, payload=af.rand_bytes(1116))
    pkts.append(PacketEvent(build_ipv4(c2, s2, PROTO_ICMP, full_icmp[:512], ttl=ttl, ip_id=id2, df=False, mf=True, frag_off=0), af.tick(), DIR_C2S, role="benign_v4_icmp_f0"))
    pkts.append(PacketEvent(build_ipv4(c2, s2, PROTO_ICMP, full_icmp[512:1024], ttl=ttl, ip_id=id2, df=False, mf=True, frag_off=64), af.tick(), DIR_C2S, role="benign_v4_icmp_f1"))
    pkts.append(PacketEvent(build_ipv4(c2, s2, PROTO_ICMP, full_icmp[1024:], ttl=ttl, ip_id=id2, df=False, mf=False, frag_off=128), af.tick(), DIR_C2S, role="benign_v4_icmp_f2"))

    # 3. 2-fragment non-overlapping IPv4 TCP data segment after normal handshake (520 + 200 = 720B)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
    pkts.extend(flow.handshake())
    tcp_payload = af.rand_bytes(700)
    full_tcp = build_tcp(
        flow.c_ip, flow.s_ip, flow.c_port, flow.s_port, flow.c_seq, flow.s_seq, TCP_PSH | TCP_ACK, window=flow.window, payload=tcp_payload, ipv6=False
    )
    flow.c_seq = (flow.c_seq + len(tcp_payload)) & 0xFFFFFFFF
    id3 = af.ip_id()
    pkts.append(PacketEvent(build_ipv4(flow.c_ip, flow.s_ip, PROTO_TCP, full_tcp[:520], ttl=flow.c_ttl, ip_id=id3, df=False, mf=True, frag_off=0), af.tick(), DIR_C2S, role="benign_v4_tcp_f0"))
    pkts.append(PacketEvent(build_ipv4(flow.c_ip, flow.s_ip, PROTO_TCP, full_tcp[520:], ttl=flow.c_ttl, ip_id=id3, df=False, mf=False, frag_off=65), af.tick(), DIR_C2S, role="benign_v4_tcp_f1"))
    pkts.append(flow.emit(DIR_S2C, TCP_ACK, role="benign_v4_tcp_frag_ack"))

    return Scenario(
        scenario_id="BENIGN_07",
        category="BENIGN_CONTROL",
        hypothesis="H1",
        attack_class="BENIGN",
        expected_outcome="PASS_ALL",
        description="Legitimate Non-Overlapping IPv4 MTU Fragmentation (2-frag UDP, 3-frag ICMP, 2-frag TCP).",
        packets=pkts,
    )


def _benign_08(seed: int, variant: str) -> Scenario:
    """BENIGN_08: Legitimate IPv6 Traffic with 1-2 Normal Extension Headers."""
    rng = _scenario_rng(seed, variant, "BENIGN_08")
    af = AddressFactory(rng, variant)
    pkts: List[PacketEvent] = []
    hl = af.baseline_ttl()

    # 1. IPv6 UDP with 1 Destination Options header (8 bytes total)
    c1, s1 = af.ipv6_client(), af.ipv6_server()
    u1 = build_udp(c1, s1, af.sport(), af.dport(443), payload=af.rand_bytes(96), ipv6=True)
    p1 = build_ipv6(c1, s1, PROTO_DSTOPTS, ext_dest_opts(PROTO_UDP) + u1, hop_limit=hl)
    pkts.append(PacketEvent(p1, af.tick(), DIR_C2S, role="ipv6_1_destopt_udp"))

    # 2. IPv6 2-fragment valid non-overlapping UDP datagram (1240 + 200 = 1440B, >= 1232B MTU floor)
    c2, s2 = af.ipv6_client(), af.ipv6_server()
    fid = af.frag_id_v6()
    u2 = build_udp(c2, s2, af.sport(), af.dport(51820), payload=af.rand_bytes(1432), ipv6=True)
    f0 = build_ipv6(c2, s2, PROTO_FRAGMENT, ext_fragment(PROTO_UDP, 0, True, fid) + u2[:1240], hop_limit=hl)
    f1 = build_ipv6(c2, s2, PROTO_FRAGMENT, ext_fragment(PROTO_UDP, 155, False, fid) + u2[1240:], hop_limit=hl)
    pkts.append(PacketEvent(f0, af.tick(), DIR_C2S, role="ipv6_valid_frag0"))
    pkts.append(PacketEvent(f1, af.tick(), DIR_C2S, role="ipv6_valid_frag1"))

    # 3. IPv6 TCP handshake where SYN carries 2 canonical RFC 8200 ext headers: HopOpt -> DestOpts -> TCP
    flow = TcpFlowBuilder(af, ipv6=True, dport_pref=443)
    two_ext = ext_hop_by_hop(PROTO_DSTOPTS) + ext_dest_opts(PROTO_TCP)
    pkts.append(flow.emit(DIR_C2S, TCP_SYN, ext_headers=two_ext, first_next_hdr=PROTO_HOPOPT, role="ipv6_2ext_syn"))
    pkts.append(flow.emit(DIR_S2C, TCP_SYN | TCP_ACK, role="ipv6_2ext_synack"))
    pkts.append(flow.emit(DIR_C2S, TCP_ACK, role="ipv6_2ext_ack"))

    return Scenario(
        scenario_id="BENIGN_08",
        category="BENIGN_CONTROL",
        hypothesis="H1",
        attack_class="BENIGN",
        expected_outcome="PASS_ALL",
        description="Legitimate IPv6 Traffic with 1-2 Normal Extension Headers (DestOpts, non-overlapping Frag, HopOpt+DestOpts).",
        packets=pkts,
    )


def _benign_09(seed: int, variant: str) -> Scenario:
    """BENIGN_09: Legitimate Bidirectional UDP DNS & WireGuard/QUIC Sessions (IPv4 & IPv6)."""
    rng = _scenario_rng(seed, variant, "BENIGN_09")
    af = AddressFactory(rng, variant)
    pkts: List[PacketEvent] = []
    ttl = af.baseline_ttl()

    # 1. IPv4 UDP DNS query + response
    c1, s1 = af.ipv4_client(), af.ipv4_server()
    sp1, dp1 = af.sport(), af.dport(53)
    txid = rng.randint(1, 0xFFFF)
    dns_q = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + af.rand_bytes(24)
    dns_r = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + af.rand_bytes(48)
    pkts.append(PacketEvent(build_ipv4(c1, s1, PROTO_UDP, build_udp(c1, s1, sp1, dp1, dns_q), ttl=ttl, ip_id=af.ip_id()), af.tick(), DIR_C2S, role="udp_v4_dns_q"))
    pkts.append(PacketEvent(build_ipv4(s1, c1, PROTO_UDP, build_udp(s1, c1, dp1, sp1, dns_r), ttl=ttl, ip_id=af.ip_id()), af.tick(), DIR_S2C, role="udp_v4_dns_r"))

    # 2. IPv4 Bidirectional WireGuard-style UDP session
    c2, s2 = af.ipv4_client(), af.ipv4_server()
    sp2, dp2 = af.sport(), af.dport(51820)
    for d, sz, rname in ((DIR_C2S, 148, "wg_init"), (DIR_S2C, 92, "wg_resp"), (DIR_C2S, 256, "wg_data1"), (DIR_S2C, 512, "wg_data2")):
        src, dst, sp, dp = (c2, s2, sp2, dp2) if d == DIR_C2S else (s2, c2, dp2, sp2)
        pkts.append(PacketEvent(build_ipv4(src, dst, PROTO_UDP, build_udp(src, dst, sp, dp, af.rand_bytes(sz)), ttl=ttl, ip_id=af.ip_id()), af.tick(), d, role=rname))

    # 3. IPv6 Bidirectional QUIC-style UDP session
    c3, s3 = af.ipv6_client(), af.ipv6_server()
    sp3, dp3 = af.sport(), af.dport(443)
    for d, sz, rname in ((DIR_C2S, 1200, "quic6_init"), (DIR_S2C, 1200, "quic6_resp"), (DIR_C2S, 320, "quic6_data1"), (DIR_S2C, 880, "quic6_data2")):
        src, dst, sp, dp = (c3, s3, sp3, dp3) if d == DIR_C2S else (s3, c3, dp3, sp3)
        pkts.append(PacketEvent(build_ipv6(src, dst, PROTO_UDP, build_udp(src, dst, sp, dp, af.rand_bytes(sz), ipv6=True), hop_limit=ttl), af.tick(), d, role=rname))

    return Scenario(
        scenario_id="BENIGN_09",
        category="BENIGN_CONTROL",
        hypothesis="H1",
        attack_class="BENIGN",
        expected_outcome="PASS_ALL",
        description="Legitimate Bidirectional UDP DNS, WireGuard (IPv4), and QUIC (IPv6) sessions.",
        packets=pkts,
    )


def _benign_10(seed: int, variant: str) -> Scenario:
    """BENIGN_10: Legitimate RFC 4890 Essential ICMPv6 ND & Path MTU (PTB) + IPv4 ICMP Echo."""
    rng = _scenario_rng(seed, variant, "BENIGN_10")
    af = AddressFactory(rng, variant)
    pkts: List[PacketEvent] = []

    # 1. RFC 4890 IPv6 Neighbor Solicitation (type=135, HopLimit=255) & Advertisement (type=136, HopLimit=255)
    iid_a = rng.randbytes(8)
    iid_b = rng.randbytes(8)
    ll_a = b"\xfe\x80\x00\x00\x00\x00\x00\x00" + iid_a
    ll_b = b"\xfe\x80\x00\x00\x00\x00\x00\x00" + iid_b
    sol_mcast = b"\xff\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\xff" + iid_b[-3:]
    mac_a = bytes([0x02]) + rng.randbytes(5)
    mac_b = bytes([0x02]) + rng.randbytes(5)

    ns_payload = ll_b + bytes([1, 1]) + mac_a  # Target Addr + Source Link-Layer Addr option
    ns_icmp = build_icmpv6(ll_a, sol_mcast, icmp_type=135, code=0, rest_u32=0, payload=ns_payload)
    pkts.append(PacketEvent(build_ipv6(ll_a, sol_mcast, PROTO_ICMPV6, ns_icmp, hop_limit=255), af.tick(), DIR_C2S, role="rfc4890_icmpv6_ns"))

    na_payload = ll_b + bytes([2, 1]) + mac_b  # Target Addr + Target Link-Layer Addr option
    na_icmp = build_icmpv6(ll_b, ll_a, icmp_type=136, code=0, rest_u32=0x60000000, payload=na_payload)
    pkts.append(PacketEvent(build_ipv6(ll_b, ll_a, PROTO_ICMPV6, na_icmp, hop_limit=255), af.tick(), DIR_S2C, role="rfc4890_icmpv6_na"))

    # 2. RFC 4890 ICMPv6 Packet Too Big (type=2, code=0, MTU=1280) tied to an established IPv6 flow
    flow = TcpFlowBuilder(af, ipv6=True, dport_pref=443)
    pkts.extend(flow.handshake())
    big_pkt = flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(1360), role="ipv6_big_seg")
    pkts.append(big_pkt)
    router_v6 = af.ipv6_server()
    ptb_icmp = build_icmpv6(router_v6, flow.c_ip, icmp_type=2, code=0, rest_u32=1280, payload=big_pkt.raw[:128])
    pkts.append(PacketEvent(build_ipv6(router_v6, flow.c_ip, PROTO_ICMPV6, ptb_icmp, hop_limit=af.baseline_ttl()), af.tick(), DIR_S2C, role="rfc4890_icmpv6_ptb"))

    # 3. Low-rate standard Linux IPv4 ICMP Echo Request/Reply (56B payload)
    c4, s4 = af.ipv4_client(), af.ipv4_server()
    eid = rng.randint(1, 0xFFFF)
    for seq_i in (1, 2):
        echo_body = af.rand_bytes(56)
        req = build_icmpv4(8, 0, rest_u32=(eid << 16) | seq_i, payload=echo_body)
        rep = build_icmpv4(0, 0, rest_u32=(eid << 16) | seq_i, payload=echo_body)
        pkts.append(PacketEvent(build_ipv4(c4, s4, PROTO_ICMP, req, ttl=af.baseline_ttl(), ip_id=af.ip_id()), af.tick(500_000, 1_000_000), DIR_C2S, role=f"icmpv4_echo_req_{seq_i}"))
        pkts.append(PacketEvent(build_ipv4(s4, c4, PROTO_ICMP, rep, ttl=af.baseline_ttl(), ip_id=af.ip_id()), af.tick(5_000, 20_000), DIR_S2C, role=f"icmpv4_echo_rep_{seq_i}"))

    return Scenario(
        scenario_id="BENIGN_10",
        category="BENIGN_CONTROL",
        hypothesis="H1",
        attack_class="BENIGN",
        expected_outcome="PASS_ALL",
        description="Legitimate RFC 4890 Essential ICMPv6 ND (NS/NA) & Path MTU (Packet Too Big) + low-rate IPv4 ICMP Echo.",
        packets=pkts,
    )


def _benign_11(seed: int, variant: str) -> Scenario:
    """BENIGN_11: Legitimate TCP Fast Open (RFC 7413: SYN + TFO cookie + data -> SYN-ACK -> ACK)."""
    rng = _scenario_rng(seed, variant, "BENIGN_11")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
    tfo_cookie = af.rand_bytes(8)
    syn_opts = build_tcp_options(mss=1460, sack_perm=True, tfo_cookie=tfo_cookie)
    syn_data = af.rand_bytes(64)

    pkts = [
        flow.emit(DIR_C2S, TCP_SYN, payload=syn_data, options=syn_opts, role="tfo_syn_with_data"),
        # Server SYN-ACK acknowledges SYN (+1) + syn_data (+64) and sends response data
        flow.emit(DIR_S2C, TCP_SYN | TCP_ACK, payload=af.rand_bytes(64), role="tfo_synack_with_data"),
        flow.emit(DIR_C2S, TCP_ACK, role="tfo_ack"),
        flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(48), role="tfo_follow_data"),
        flow.emit(DIR_S2C, TCP_ACK, role="tfo_follow_ack"),
    ]
    pkts.extend(flow.fin_teardown())
    return Scenario(
        scenario_id="BENIGN_11",
        category="BENIGN_CONTROL",
        hypothesis="H1",
        attack_class="BENIGN",
        expected_outcome="PASS_ALL",
        description="Legitimate TCP Fast Open (RFC 7413): SYN+TFO cookie+data -> SYN-ACK -> ACK -> teardown.",
        packets=pkts,
    )


def _benign_12(seed: int, variant: str) -> Scenario:
    """BENIGN_12: Legitimate Small Natural TTL Jitter (+/- 1-2 hops ECMP/route flap -> 0% FPR)."""
    rng = _scenario_rng(seed, variant, "BENIGN_12")
    af = AddressFactory(rng, variant)
    flow = TcpFlowBuilder(af, ipv6=False, dport_pref=443)
    base_ttl = flow.c_ttl
    pkts = flow.handshake()
    for idx, delta in enumerate((0, -1, -2, -1, 0, +1, 0)):
        pkts.append(
            flow.emit(
                DIR_C2S,
                TCP_PSH | TCP_ACK,
                payload=af.rand_bytes(64),
                ttl_override=base_ttl + delta,
                role=f"ttl_jitter_{idx}_d{delta}",
            )
        )
        pkts.append(flow.emit(DIR_S2C, TCP_ACK, role=f"ttl_jitter_ack_{idx}"))
    pkts.extend(flow.fin_teardown())
    return Scenario(
        scenario_id="BENIGN_12",
        category="BENIGN_CONTROL",
        hypothesis="H1",
        attack_class="BENIGN",
        expected_outcome="PASS_ALL",
        description="Legitimate Small Natural TTL Jitter (+/- 1-2 hops route flap, must NOT false-positive as TTL chaff).",
        packets=pkts,
    )


BENIGN_BUILDERS = (
    _benign_01,
    _benign_02,
    _benign_03,
    _benign_04,
    _benign_05,
    _benign_06,
    _benign_07,
    _benign_08,
    _benign_09,
    _benign_10,
    _benign_11,
    _benign_12,
)


def generate_benign_controls(seed: int, variant: str = "A") -> List[Scenario]:
    """Generate all 12 Category-3 Realistic Benign Linux Traffic negative controls."""
    return [fn(seed, variant) for fn in BENIGN_BUILDERS]


def generate_corpus(
    seed: int,
    variant: str = "A",
    include_dos: bool = True,
    dos_scale: float = 1.0,
) -> Dict[str, object]:
    """Generate the complete Cycle 2 Red-Team & Benign packet corpus."""
    h1_attacks = generate_h1_attacks(seed, variant)
    benign = generate_benign_controls(seed, variant)
    dos = generate_h2_dos_scenarios(seed, variant, scale=dos_scale) if include_dos else {}
    return {
        "seed": seed,
        "variant": variant,
        "h1_attacks": h1_attacks,
        "benign_controls": benign,
        "h2_dos": dos,
    }


def generate_mixed_benchmark_packets(
    seed: int,
    variant: str = "B",
    count: int = 100_000,
) -> Tuple[bytes, List[int], List[int], List[int]]:
    """
    Generate flat contiguous realistic mixed IPv4/IPv6 TCP/UDP packet buffers
    suitable for direct C11 `hw_bench_batch()` throughput/latency benchmarking.
    Returns (flat_bytes, offsets, lens, dirs).
    """
    rng = _scenario_rng(seed, variant, "MIXED_BENCHMARK")
    af = AddressFactory(rng, variant)
    # Pre-build a realistic pool of 256 established flows (TCP + UDP, IPv4 + IPv6)
    pool: List[Tuple[bytes, int]] = []
    for i in range(256):
        if i % 4 == 0:
            c, s = af.ipv4_client(), af.ipv4_server()
            sp, dp = af.sport(), af.dport(51820)
            p0 = build_ipv4(c, s, PROTO_UDP, build_udp(c, s, sp, dp, af.rand_bytes(128)), ttl=64, ip_id=af.ip_id())
            p1 = build_ipv4(s, c, PROTO_UDP, build_udp(s, c, dp, sp, af.rand_bytes(128)), ttl=64, ip_id=af.ip_id())
            pool.append((p0, DIR_C2S))
            pool.append((p1, DIR_S2C))
        else:
            flow = TcpFlowBuilder(af, ipv6=(i % 5 == 0), dport_pref=443)
            for evt in flow.handshake():
                pool.append((evt.raw, evt.direction))
            for _ in range(4):
                e1 = flow.emit(DIR_C2S, TCP_PSH | TCP_ACK, payload=af.rand_bytes(128))
                e2 = flow.emit(DIR_S2C, TCP_ACK)
                pool.append((e1.raw, e1.direction))
                pool.append((e2.raw, e2.direction))

    n_pool = len(pool)
    chunks: List[bytes] = []
    offsets: List[int] = []
    lens: List[int] = []
    dirs: List[int] = []
    cursor = 0
    for i in range(count):
        raw, d = pool[i % n_pool]
        chunks.append(raw)
        offsets.append(cursor)
        ln = len(raw)
        lens.append(ln)
        dirs.append(d)
        cursor += ln
    return b"".join(chunks), offsets, lens, dirs


# ---------------------------------------------------------------------------
# Serialization (Inert Binary + JSON Trace Bundles — Zero Network I/O)
# ---------------------------------------------------------------------------


def save_trace_bundle(corpus: Dict[str, object], out_dir: Path, include_dos_pkts: bool = False) -> Path:
    """Serialize scenarios to an inert JSON manifest + binary `.hwpkt` packet file."""
    out_dir.mkdir(parents=True, exist_ok=True)
    variant = corpus["variant"]
    seed = corpus["seed"]
    bin_path = out_dir / f"cycle2_seed{seed}_var{variant}.hwpkt"
    meta_path = out_dir / f"cycle2_seed{seed}_var{variant}.json"

    manifest: Dict[str, object] = {
        "schema_version": "2.0.0",
        "seed": seed,
        "variant": variant,
        "binary_trace_file": bin_path.name,
        "h1_attacks": [],
        "benign_controls": [],
        "h2_dos_summary": {},
    }

    with bin_path.open("wb") as bf:
        bf.write(BUNDLE_MAGIC)

        def _write_events(events: Sequence[PacketEvent]) -> Tuple[int, int]:
            start_off = bf.tell()
            for ev in events:
                # Frame: <Q B B B B I  (ts_ns, dir, pin, is_atk, reserved, raw_len) + raw
                bf.write(
                    struct.pack(
                        "<QBBBBI",
                        ev.timestamp_ns,
                        ev.direction & 0xFF,
                        ev.pin_priority & 0xFF,
                        1 if ev.is_attack_pkt else 0,
                        0,
                        len(ev.raw),
                    )
                )
                bf.write(ev.raw)
            return start_off, len(events)

        for key in ("h1_attacks", "benign_controls"):
            entries = []
            for sc in corpus[key]:  # type: ignore[index]
                off, cnt = _write_events(sc.packets)
                entries.append(
                    {
                        "scenario_id": sc.scenario_id,
                        "category": sc.category,
                        "hypothesis": sc.hypothesis,
                        "attack_class": sc.attack_class,
                        "expected_outcome": sc.expected_outcome,
                        "description": sc.description,
                        "byte_offset": off,
                        "packet_count": cnt,
                        "attack_packet_count": sum(1 for p in sc.packets if p.is_attack_pkt),
                    }
                )
            manifest[key] = entries

        dos_summary = {}
        for sid, dsc in corpus.get("h2_dos", {}).items():  # type: ignore[union-attr]
            entry: Dict[str, object] = {
                "scenario_id": dsc.scenario_id,
                "hypothesis": dsc.hypothesis,
                "attack_class": dsc.attack_class,
                "description": dsc.description,
                "setup_pinned_count": len(dsc.setup_pinned),
                "flood_count": len(dsc.flood_packets),
                "verify_count": len(dsc.verify_packets),
                "syn_cookie_clients_count": len(dsc.syn_cookie_clients),
                "metadata": dsc.metadata,
            }
            if include_dos_pkts:
                entry["setup_offset"], _ = _write_events(dsc.setup_pinned)
                entry["flood_offset"], _ = _write_events(dsc.flood_packets)
                entry["verify_offset"], _ = _write_events(dsc.verify_packets)
            dos_summary[sid] = entry
        manifest["h2_dos_summary"] = dos_summary

    meta_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return meta_path


# ---------------------------------------------------------------------------
# Strict Wire-Format & Checksum Verification Suite
# ---------------------------------------------------------------------------


def verify_packet_checksums(raw: bytes) -> Tuple[bool, str]:
    """
    Validate IPv4 header checksum and L4 TCP/UDP/ICMPv4/ICMPv6 checksum on a single
    non-fragmented, non-malformed packet.
    Returns (ok, reason).
    """
    if len(raw) < 20:
        return False, "packet_too_short"
    ver = raw[0] >> 4
    if ver == 4:
        ihl = (raw[0] & 0x0F) * 4
        if ihl < 20 or len(raw) < ihl:
            return False, f"invalid_ipv4_ihl={ihl}"
        tot_len = struct.unpack("!H", raw[2:4])[0]
        if tot_len != len(raw):
            return False, f"ipv4_totlen_mismatch({tot_len}!={len(raw)})"
        if inet_checksum(raw[:ihl]) != 0:
            return False, "bad_ipv4_checksum"
        flags_frag = struct.unpack("!H", raw[6:8])[0]
        mf = bool(flags_frag & 0x2000)
        frag_off = flags_frag & 0x1FFF
        if mf or frag_off != 0:
            # IPv4 header checksum verified; L4 checksum applies to reassembled datagram
            return True, "ipv4_fragment_hdr_ok"
        proto = raw[9]
        src_ip, dst_ip = raw[12:16], raw[16:20]
        l4 = raw[ihl:]
        return _verify_l4_checksum(src_ip, dst_ip, proto, l4, ipv6=False)
    elif ver == 6:
        if len(raw) < 40:
            return False, "ipv6_too_short"
        plen = struct.unpack("!H", raw[4:6])[0]
        if 40 + plen != len(raw):
            return False, f"ipv6_plen_mismatch({40 + plen}!={len(raw)})"
        src_ip, dst_ip = raw[8:24], raw[24:40]
        nxt = raw[6]
        off = 40
        # Walk IPv6 extension headers
        for _ in range(16):
            if nxt in (PROTO_HOPOPT, PROTO_ROUTING, PROTO_DSTOPTS):
                if off + 2 > len(raw):
                    return False, "truncated_ext_hdr"
                nxt_new = raw[off]
                ext_len = (raw[off + 1] + 1) * 8
                off += ext_len
                nxt = nxt_new
            elif nxt == PROTO_FRAGMENT:
                if off + 8 > len(raw):
                    return False, "truncated_frag_hdr"
                nxt_new = raw[off]
                off_res_m = struct.unpack("!H", raw[off + 2 : off + 4])[0]
                frag_off = off_res_m >> 3
                mf = bool(off_res_m & 1)
                off += 8
                nxt = nxt_new
                if mf or frag_off != 0:
                    return True, "ipv6_fragment_hdr_ok"
            else:
                break
        return _verify_l4_checksum(src_ip, dst_ip, nxt, raw[off:], ipv6=True)
    return False, f"unknown_ip_version={ver}"


def _verify_l4_checksum(
    src_ip: bytes, dst_ip: bytes, proto: int, l4: bytes, ipv6: bool
) -> Tuple[bool, str]:
    if proto == PROTO_TCP:
        if len(l4) < 20:
            return False, "tcp_too_short"
        doff = (l4[12] >> 4) * 4
        if doff < 20 or doff > len(l4):
            return False, f"invalid_tcp_doff={doff}"
        ps = _pseudo_header_sum(src_ip, dst_ip, PROTO_TCP, len(l4), ipv6)
        if inet_checksum(l4, initial=ps) != 0:
            return False, "bad_tcp_checksum"
        return True, "tcp_ok"
    if proto == PROTO_UDP:
        if len(l4) < 8:
            return False, "udp_too_short"
        ulen = struct.unpack("!H", l4[4:6])[0]
        if ulen != len(l4):
            return False, f"udp_len_mismatch({ulen}!={len(l4)})"
        ps = _pseudo_header_sum(src_ip, dst_ip, PROTO_UDP, len(l4), ipv6)
        # RFC 768/8200: 0xFFFF in packet equals 0 in one's complement sum
        if inet_checksum(l4, initial=ps) != 0:
            return False, "bad_udp_checksum"
        return True, "udp_ok"
    if proto == PROTO_ICMP and not ipv6:
        if len(l4) < 8:
            return False, "icmpv4_too_short"
        if inet_checksum(l4) != 0:
            return False, "bad_icmpv4_checksum"
        return True, "icmpv4_ok"
    if proto == PROTO_ICMPV6 and ipv6:
        if len(l4) < 8:
            return False, "icmpv6_too_short"
        ps = _pseudo_header_sum(src_ip, dst_ip, PROTO_ICMPV6, len(l4), ipv6=True)
        if inet_checksum(l4, initial=ps) != 0:
            return False, "bad_icmpv6_checksum"
        return True, "icmpv6_ok"
    return True, f"proto_{proto}_unchecked"


def _verify_reassembled_benign_fragments(scenarios: Sequence[Scenario]) -> List[str]:
    """Reassemble non-overlapping benign fragments and verify exact L4 checksums."""
    errors: List[str] = []
    for sc in scenarios:
        v4_groups: Dict[Tuple[bytes, bytes, int, int], List[Tuple[int, bytes]]] = {}
        v6_groups: Dict[Tuple[bytes, bytes, int, int], List[Tuple[int, bytes]]] = {}
        for ev in sc.packets:
            raw = ev.raw
            ver = raw[0] >> 4
            if ver == 4:
                ihl = (raw[0] & 0x0F) * 4
                ff = struct.unpack("!H", raw[6:8])[0]
                if (ff & 0x2000) or (ff & 0x1FFF):
                    key = (raw[12:16], raw[16:20], struct.unpack("!H", raw[4:6])[0], raw[9])
                    v4_groups.setdefault(key, []).append(((ff & 0x1FFF) * 8, raw[ihl:]))
            elif ver == 6 and raw[6] == PROTO_FRAGMENT:
                nxt = raw[40]
                off_res_m = struct.unpack("!H", raw[42:44])[0]
                fid = struct.unpack("!I", raw[44:48])[0]
                if (off_res_m & 1) or (off_res_m >> 3):
                    key = (raw[8:24], raw[24:40], fid, nxt)
                    v6_groups.setdefault(key, []).append(((off_res_m >> 3) * 8, raw[48:]))
        for (src, dst, _id, proto), frags in v4_groups.items():
            frags.sort(key=lambda x: x[0])
            reasm = b"".join(chunk for _, chunk in frags)
            ok, reason = _verify_l4_checksum(src, dst, proto, reasm, ipv6=False)
            if not ok:
                errors.append(f"{sc.scenario_id}: reassembled IPv4 proto={proto} failed: {reason}")
        for (src, dst, _fid, proto), frags in v6_groups.items():
            frags.sort(key=lambda x: x[0])
            reasm = b"".join(chunk for _, chunk in frags)
            ok, reason = _verify_l4_checksum(src, dst, proto, reasm, ipv6=True)
            if not ok:
                errors.append(f"{sc.scenario_id}: reassembled IPv6 proto={proto} failed: {reason}")
    return errors


def verify_corpus(corpus: Dict[str, object]) -> Dict[str, object]:
    """Comprehensive checksum, structural, and Variant B marker-free verification."""
    errors: List[str] = []
    checked_ok = 0
    expected_bad_ok = 0

    h1_attacks: List[Scenario] = corpus["h1_attacks"]  # type: ignore[assignment]
    benign: List[Scenario] = corpus["benign_controls"]  # type: ignore[assignment]
    h2_dos: Dict[str, DoSScenario] = corpus["h2_dos"]  # type: ignore[assignment]
    variant: str = corpus["variant"]  # type: ignore[assignment]

    # 1. Verify H1 attacks
    for sc in h1_attacks:
        for ev in sc.packets:
            ok, reason = verify_packet_checksums(ev.raw)
            is_intentional_bad_csum = "bad_csum" in ev.role
            is_intentional_malformed = ev.role.startswith("malformed_")
            if is_intentional_bad_csum:
                if ok:
                    errors.append(f"{sc.scenario_id}/{ev.role}: expected bad checksum, got valid!")
                else:
                    expected_bad_ok += 1
            elif is_intentional_malformed:
                if ok:
                    errors.append(f"{sc.scenario_id}/{ev.role}: expected malformed header failure, got valid!")
                else:
                    expected_bad_ok += 1
            else:
                if not ok:
                    errors.append(f"{sc.scenario_id}/{ev.role}: unexpected checksum/hdr failure: {reason}")
                else:
                    checked_ok += 1

    # 2. Verify Benign controls (100% MUST pass checksums + reassembled fragment checksums!)
    for sc in benign:
        for ev in sc.packets:
            ok, reason = verify_packet_checksums(ev.raw)
            if not ok:
                errors.append(f"{sc.scenario_id}/{ev.role}: benign packet failed verification: {reason}")
            else:
                checked_ok += 1
    errors.extend(_verify_reassembled_benign_fragments(benign))

    # 3. Verify H2 DoS packets (verify all setup/verify/cookie-client packets + sampled flood packets)
    for sid, dsc in h2_dos.items():
        for ev in dsc.setup_pinned:
            ok, reason = verify_packet_checksums(ev.raw)
            if not ok:
                errors.append(f"{sid}/setup/{ev.role}: {reason}")
            else:
                checked_ok += 1
        for ev in dsc.verify_packets:
            ok, reason = verify_packet_checksums(ev.raw)
            if not ok:
                errors.append(f"{sid}/verify/{ev.role}: {reason}")
            else:
                checked_ok += 1
        for client in dsc.syn_cookie_clients:
            for ev in (
                client.syn_event,
                client.build_cookie_ack(0x12345678, client.syn_event.timestamp_ns + 5000),
                client.build_data_pkt(0x12345678, client.syn_event.timestamp_ns + 10000),
            ):
                ok, reason = verify_packet_checksums(ev.raw)
                if not ok:
                    errors.append(f"{sid}/cookie_client/{ev.role}: {reason}")
                else:
                    checked_ok += 1
        # Verify 2,000 evenly-spaced flood packets across every flood scenario (including first & last)
        n_fl = len(dsc.flood_packets)
        step = max(1, n_fl // 2000)
        for idx in range(0, n_fl, step):
            ev = dsc.flood_packets[idx]
            ok, reason = verify_packet_checksums(ev.raw)
            if not ok:
                errors.append(f"{sid}/flood[{idx}]/{ev.role}: {reason}")
                break
            checked_ok += 1
        if n_fl > 0:
            ok, reason = verify_packet_checksums(dsc.flood_packets[-1].raw)
            if not ok:
                errors.append(f"{sid}/flood[-1]: {reason}")
            else:
                checked_ok += 1

    # 4. Variant B strict marker-free audit
    marker_hits = 0
    if variant == "B":
        for sc in h1_attacks + benign:
            for ev in sc.packets:
                for m in FORBIDDEN_VARIANT_B_MARKERS:
                    if m in ev.raw:
                        marker_hits += 1
                        errors.append(f"Variant B marker leak {m!r} in {sc.scenario_id}/{ev.role}")

    return {
        "ok": len(errors) == 0,
        "variant": variant,
        "h1_attack_scenarios": len(h1_attacks),
        "h2_dos_scenarios": len(h2_dos),
        "benign_control_scenarios": len(benign),
        "packets_checksum_verified": checked_ok,
        "intentional_malformed_or_bad_csum_verified": expected_bad_ok,
        "variant_b_marker_hits": marker_hits,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HearthWall Cycle 2 Red-Team Packet Desync & DoS Arena Generator (strictly inert)."
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed (default: 42)")
    parser.add_argument(
        "--variant",
        type=str,
        choices=("A", "B"),
        default="A",
        help="Corpus variant: A=Dev, B=Marker-Free Blind Holdout",
    )
    parser.add_argument(
        "--dos-scale",
        type=float,
        default=1.0,
        help="Scale factor for H2 DoS packet counts (default: 1.0 = full 100k/100k/50k/20k)",
    )
    parser.add_argument("--skip-dos", action="store_true", help="Skip H2 DoS generation")
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional directory to write inert JSON+binary trace bundle",
    )
    parser.add_argument(
        "--write-dos-pkts",
        action="store_true",
        help="Also serialize H2 DoS flood packets into binary bundle (large file)",
    )
    args = parser.parse_args()

    t0 = time.perf_counter()
    corpus = generate_corpus(
        seed=args.seed,
        variant=args.variant,
        include_dos=not args.skip_dos,
        dos_scale=args.dos_scale,
    )
    t_gen = time.perf_counter() - t0

    t1 = time.perf_counter()
    report = verify_corpus(corpus)
    t_ver = time.perf_counter() - t1

    h1_pkts = sum(len(s.packets) for s in corpus["h1_attacks"])  # type: ignore[union-attr]
    benign_pkts = sum(len(s.packets) for s in corpus["benign_controls"])  # type: ignore[union-attr]
    dos_pkts = sum(
        len(d.setup_pinned) + len(d.flood_packets) + len(d.verify_packets) + len(d.syn_cookie_clients)
        for d in corpus["h2_dos"].values()  # type: ignore[union-attr]
    )

    bundle_path = None
    if args.out is not None:
        bundle_path = str(save_trace_bundle(corpus, args.out, include_dos_pkts=args.write_dos_pkts))

    summary = {
        "seed": args.seed,
        "variant": args.variant,
        "gen_seconds": round(t_gen, 3),
        "verify_seconds": round(t_ver, 3),
        "h1_attack_scenarios": report["h1_attack_scenarios"],
        "h1_attack_packets": h1_pkts,
        "h2_dos_scenarios": report["h2_dos_scenarios"],
        "h2_dos_packets": dos_pkts,
        "benign_control_scenarios": report["benign_control_scenarios"],
        "benign_control_packets": benign_pkts,
        "total_packets_generated": h1_pkts + benign_pkts + dos_pkts,
        "packets_checksum_verified": report["packets_checksum_verified"],
        "intentional_bad_csum_or_malformed_verified": report["intentional_malformed_or_bad_csum_verified"],
        "variant_b_marker_hits": report["variant_b_marker_hits"],
        "verification_ok": report["ok"],
        "bundle_manifest": bundle_path,
        "errors": report["errors"][:10],
    }
    print(json.dumps(summary, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
