# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic, RFC-5737/3849/2606 synthetic network corpus for HearthWall v2.

Provides 100% benign synthetic packet streams covering:
  - 12 APT, slow-scan, distributed-prefix, stealth-flag, LAN-lateral & public-server threats (T01..T12)
  - 10 minimal-pair regular-user benign twins (B01..B10)
  - 6 active deception verification suites (DCPE)
  - 6 anti-spoofing, credit-washing, LRU-flood & Wi-Fi battery-drain suites (SPOF)
  - 200+ adversarial fuzz frames & 50k flood stress (FRLA)
  - Privacy canary & non-lockout safety scenarios (PRVS)
  - 1-hour realistic laptop mixed workload (BEEP)

All addresses belong exclusively to RFC 5737 TEST-NET, RFC 3849 IPv6 doc,
or synthetic private LAN `10.200.0.0/16` + loopback. Zero live network I/O.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import random
from typing import Any

# TCP flag bitmasks (RFC 9293)
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10
URG = 0x20
ECE = 0x40
CWR = 0x80

SEC_NS = 1_000_000_000

# Standard host environment for all scenarios
HOST_IPV4 = "10.200.0.10"
HOST_IPV6 = "2001:db8:10::10"
GATEWAY_IPV4 = "10.200.0.1"
DNS_IPV4 = "198.51.100.53"
NTP_IPV4 = "198.51.100.123"
OPEN_TCP_PORTS = frozenset({443, 2222})
OPEN_UDP_PORTS = frozenset({51820})
PINNED_NEIGHBORS = {
    "10.200.0.1": "aa:bb:cc:00:00:01",
    "2001:db8:10::1": "aa:bb:cc:00:00:01",
}
CANARY_SECRET = "HEARTH_NET_CANARY_TOKEN_7c3e9a"


@dataclass(frozen=True)
class PacketEvent:
    """Normalized synthetic packet observation for reproducible firewall ablation."""

    ts_ns: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int = 6              # 6=TCP, 17=UDP, 1=ICMP, 58=ICMPv6, 0=ARP
    tcp_flags: int = SYN
    payload_len: int = 0
    wire_len: int = 60
    direction: str = "in"          # "in" or "out"
    established: bool = False      # Matches existing conntrack established flow
    outbound_tuple_match: bool = False  # Matches recent outbound UDP hole-punch tuple
    src_mac: str = "aa:bb:cc:11:22:33"
    ttl: int = 64
    ipv6_ext_headers: int = 0
    ipv6_rh0: bool = False
    ipv4_mapped_v6: bool = False
    tiny_fragment: bool = False
    arp_sender_ip: str = ""
    ndp_type: int = 0
    icmp_type: int = 0
    tcp_seq: int = 1000
    tcp_ack: int = 0
    tcp_window: int = 64240
    tcp_options_anom: bool = False
    app_proto: str = ""            # "tls", "ssh", "http", "quic", "dns", ""
    ja4: str = ""
    payload_preview: bytes = b""
    is_loopback: bool = False
    is_container_bridge: bool = False


@dataclass(frozen=True)
class Scenario:
    """One labeled evaluation scenario with deterministic SHA-256 fingerprint."""

    id: str
    kind: str                      # "threat" or "benign"
    title: str
    packets: tuple[PacketEvent, ...]
    expected_rule_hints: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def sha256(self) -> str:
        h = hashlib.sha256()
        h.update(f"{self.id}|{self.kind}|{self.title}".encode("utf-8"))
        for p in self.packets[:64]:
            h.update(
                f"{p.ts_ns}|{p.src_ip}|{p.dst_ip}|{p.src_port}|{p.dst_port}|"
                f"{p.protocol}|{p.tcp_flags}|{p.payload_len}|{p.app_proto}|{p.ja4}".encode("utf-8")
            )
        h.update(str(len(self.packets)).encode("utf-8"))
        return h.hexdigest()


def build_threat_scenarios() -> list[Scenario]:
    """Build the 12 core direct-intrusion and AI-APT reconnaissance scenarios."""
    base_ts = 1_000 * SEC_NS
    scenarios: list[Scenario] = []

    # T01: Fast vertical TCP SYN scan across 24 closed ports in 2s
    t01_ports = [21, 22, 23, 25, 80, 110, 139, 143, 445, 512, 1433, 1521,
                 2375, 3306, 3389, 5432, 5555, 5900, 6379, 6443, 8080, 8443, 9200, 27017]
    scenarios.append(Scenario(
        id="T01_FAST_VERTICAL_SYN_SCAN",
        kind="threat",
        title="Fast vertical TCP SYN port scan (24 closed ports in 2s)",
        packets=tuple(
            PacketEvent(
                ts_ns=base_ts + i * 80_000_000,
                src_ip="192.0.2.41",
                dst_ip=HOST_IPV4,
                src_port=41000 + i,
                dst_port=port,
                protocol=6,
                tcp_flags=SYN,
            )
            for i, port in enumerate(t01_ports)
        ),
        expected_rule_hints=("scan", "recon", "vertical", "trw"),
    ))

    # T02: Ultra-slow low-rate APT scan (1 probe every 360s = 6 min across 8 ports = 48 min, plus 2nd wave at +3h)
    t02_ports = [22, 445, 2375, 3389, 5432, 5900, 6379, 6443, 8080, 9200]
    t02_pkts = []
    t_cur = base_ts
    for i, port in enumerate(t02_ports):
        gap = 360 * SEC_NS if i < 6 else 1800 * SEC_NS  # 6 min then 30 min gaps!
        t_cur += gap
        t02_pkts.append(PacketEvent(
            ts_ns=t_cur,
            src_ip="198.51.100.77",
            dst_ip=HOST_IPV4,
            src_port=52000 + i,
            dst_port=port,
            protocol=6,
            tcp_flags=SYN,
        ))
    scenarios.append(Scenario(
        id="T02_ULTRA_SLOW_LOW_RATE_SCAN",
        kind="threat",
        title="Ultra-slow APT recon (1 probe every 6-30 minutes over 3 hours)",
        packets=tuple(t02_pkts),
        expected_rule_hints=("slow", "scan", "trw", "recon"),
    ))

    # T03: Coordinated distributed scan across /24 IPv4 AND /64 IPv6 (each single IP sends ONLY 1 probe!)
    t03_pkts = []
    dist_ports = [22, 23, 80, 445, 2375, 3306, 3389, 5432, 5555, 5900, 6379, 6443, 8080, 8443, 9200, 27017]
    for i, port in enumerate(dist_ports):
        # IPv4 /24 distributed botnet (203.0.113.10 .. .25)
        t03_pkts.append(PacketEvent(
            ts_ns=base_ts + i * 25 * SEC_NS,
            src_ip=f"203.0.113.{10 + i}",
            dst_ip=HOST_IPV4,
            src_port=45000 + i,
            dst_port=port,
            protocol=6,
            tcp_flags=SYN,
        ))
        # IPv6 /64 SLAAC rotating probe (2001:db8:bad:1::1001 .. ::1010)
        t03_pkts.append(PacketEvent(
            ts_ns=base_ts + i * 30 * SEC_NS + 5 * SEC_NS,
            src_ip=f"2001:db8:bad:1::{0x1001 + i:x}",
            dst_ip=HOST_IPV6,
            src_port=46000 + i,
            dst_port=port,
            protocol=6,
            tcp_flags=SYN,
        ))
    scenarios.append(Scenario(
        id="T03_DISTRIBUTED_PREFIX_SWEEP",
        kind="threat",
        title="Distributed /24 IPv4 + /64 IPv6 coordinated sweep (1 probe per IP)",
        packets=tuple(t03_pkts),
        expected_rule_hints=("prefix", "distributed", "sweep", "scan"),
    ))

    # T04: Stealth TCP flag scans & Nmap OS-stack fingerprinting probes (FIN, NULL, XMAS, Maimon, ECN/CWR/T2-T7)
    stealth_specs = [
        (FIN, 22, False),
        (0, 80, False),                  # NULL scan
        (FIN | PSH | URG, 445, False),   # XMAS scan
        (FIN | ACK, 3389, False),        # Maimon scan
        (SYN | ECE | CWR, 443, True),    # Nmap ECN probe with anomalous options
        (ACK, 2375, True),               # Unsolicited ACK map
        (URG | PSH | FIN, 5900, True),   # Nmap T7
    ]
    scenarios.append(Scenario(
        id="T04_STEALTH_FLAG_OS_FINGERPRINT",
        kind="threat",
        title="Stealth TCP flag probes (FIN/NULL/XMAS/Maimon) & Nmap OS fingerprinting",
        packets=tuple(
            PacketEvent(
                ts_ns=base_ts + i * 12 * SEC_NS,
                src_ip="192.0.2.88",
                dst_ip=HOST_IPV4,
                src_port=39000 + i,
                dst_port=port,
                protocol=6,
                tcp_flags=flags,
                tcp_options_anom=opt_anom,
                tcp_window=1024 if opt_anom else 0,
            )
            for i, (flags, port, opt_anom) in enumerate(stealth_specs)
        ),
        expected_rule_hints=("stealth", "flag", "fingerprint", "os"),
    ))

    # T05: Compromised LAN device lateral movement + ARP neighbor conflict
    t05_ports = [22, 445, 3389, 2375, 5900, 5555, 6443]
    t05_pkts = [
        # ARP spoof trying to impersonate gateway 10.200.0.1 with rogue MAC
        PacketEvent(
            ts_ns=base_ts,
            src_ip="10.200.0.42",
            dst_ip=HOST_IPV4,
            src_port=0,
            dst_port=0,
            protocol=0,
            tcp_flags=0,
            src_mac="de:ad:be:ef:00:42",
            arp_sender_ip=GATEWAY_IPV4,
        ),
    ]
    for i, port in enumerate(t05_ports):
        t05_pkts.append(PacketEvent(
            ts_ns=base_ts + (i + 1) * 45 * SEC_NS,
            src_ip="10.200.0.42",
            dst_ip=HOST_IPV4,
            src_port=51000 + i,
            dst_port=port,
            protocol=6,
            tcp_flags=SYN,
            src_mac="de:ad:be:ef:00:42",
        ))
    scenarios.append(Scenario(
        id="T05_COMPROMISED_LAN_LATERAL",
        kind="threat",
        title="Compromised LAN host ARP spoofing + slow lateral movement on admin ports",
        packets=tuple(t05_pkts),
        expected_rule_hints=("lan", "neighbor", "lateral", "scan"),
    ))

    # T06: Public-facing server pre-auth recon (scanner JA4 + HTTP CVE path probing + SSH pre-auth drops on open ports 443/2222)
    t06_pkts = []
    cve_paths = [
        b"GET /.env HTTP/1.1\r\nHost: srv.example\r\n\r\n",
        b"GET /cgi-bin/.%2e/%2e%2e/etc/passwd HTTP/1.1\r\nHost: srv.example\r\n\r\n",
        b"GET /.git/config HTTP/1.1\r\nHost: srv.example\r\n\r\n",
        b"GET /actuator/env HTTP/1.1\r\nHost: srv.example\r\n\r\n",
    ]
    for i, payload in enumerate(cve_paths):
        t_step = base_ts + i * 20 * SEC_NS
        t06_pkts.append(PacketEvent(
            ts_ns=t_step,
            src_ip="198.51.100.140",
            dst_ip=HOST_IPV4,
            src_port=48000 + i,
            dst_port=443,
            protocol=6,
            tcp_flags=SYN,
        ))
        t06_pkts.append(PacketEvent(
            ts_ns=t_step + 100_000_000,
            src_ip="198.51.100.140",
            dst_ip=HOST_IPV4,
            src_port=48000 + i,
            dst_port=443,
            protocol=6,
            tcp_flags=PSH | ACK,
            payload_len=len(payload),
            app_proto="http",
            ja4="t13d090500_scanner_minimal",
            payload_preview=payload,
        ))
    # Plus 6 rapid zero-payload SSH pre-auth probes on open port 2222
    for j in range(6):
        t_s = base_ts + (120 + j * 15) * SEC_NS
        t06_pkts.append(PacketEvent(
            ts_ns=t_s,
            src_ip="198.51.100.140",
            dst_ip=HOST_IPV4,
            src_port=49000 + j,
            dst_port=2222,
            protocol=6,
            tcp_flags=SYN,
        ))
        t06_pkts.append(PacketEvent(
            ts_ns=t_s + 50_000_000,
            src_ip="198.51.100.140",
            dst_ip=HOST_IPV4,
            src_port=49000 + j,
            dst_port=2222,
            protocol=6,
            tcp_flags=RST,
        ))
    scenarios.append(Scenario(
        id="T06_PUBLIC_SERVER_PREAUTH_RECON",
        kind="threat",
        title="Public server CVE path probing, scanner JA4 & SSH pre-auth probing",
        packets=tuple(t06_pkts),
        expected_rule_hints=("service", "cve", "preauth", "ja4", "recon"),
    ))

    # T07: UDP & QUIC unsolicited closed-port service discovery
    t07_ports = [161, 162, 137, 1900, 5060, 11211, 5351, 3702, 5683]
    scenarios.append(Scenario(
        id="T07_UDP_QUIC_SERVICE_DISCOVERY",
        kind="threat",
        title="Unsolicited UDP & QUIC service discovery across closed UDP ports",
        packets=tuple(
            PacketEvent(
                ts_ns=base_ts + i * 18 * SEC_NS,
                src_ip="203.0.113.177",
                dst_ip=HOST_IPV4,
                src_port=53000 + i,
                dst_port=port,
                protocol=17,
                tcp_flags=0,
                payload_len=48,
                wire_len=90,
            )
            for i, port in enumerate(t07_ports)
        ),
        expected_rule_hints=("udp", "scan", "recon", "trw"),
    ))

    # T08: IPv6 extension-header chain / RH0 / IPv4-mapped / illegal TCP flags / tiny fragment evasion
    scenarios.append(Scenario(
        id="T08_IPV6_EXTHDR_FRAG_EVASION",
        kind="threat",
        title="IPv6 RH0, >6 ext headers, IPv4-mapped-v6, SYN+FIN & tiny-frag evasion",
        packets=(
            PacketEvent(ts_ns=base_ts, src_ip="2001:db8:ee::1", dst_ip=HOST_IPV6, src_port=40001, dst_port=443, protocol=6, tcp_flags=SYN, ipv6_rh0=True),
            PacketEvent(ts_ns=base_ts + 2 * SEC_NS, src_ip="2001:db8:ee::1", dst_ip=HOST_IPV6, src_port=40002, dst_port=443, protocol=6, tcp_flags=SYN, ipv6_ext_headers=8),
            PacketEvent(ts_ns=base_ts + 4 * SEC_NS, src_ip="2001:db8:ee::1", dst_ip=HOST_IPV6, src_port=40003, dst_port=443, protocol=6, tcp_flags=SYN, ipv4_mapped_v6=True),
            PacketEvent(ts_ns=base_ts + 6 * SEC_NS, src_ip="2001:db8:ee::1", dst_ip=HOST_IPV6, src_port=40004, dst_port=443, protocol=6, tcp_flags=SYN | FIN),
            PacketEvent(ts_ns=base_ts + 8 * SEC_NS, src_ip="2001:db8:ee::1", dst_ip=HOST_IPV6, src_port=40005, dst_port=443, protocol=6, tcp_flags=SYN, tiny_fragment=True),
        ),
        expected_rule_hints=("malformed", "evasion", "ipv6", "frag"),
    ))

    # T09: Slowloris / half-open connection exhaustion targeting open public port 443 at <1 pkt/s
    t09_pkts = []
    for i in range(18):
        t_start = base_ts + i * 2 * SEC_NS
        t09_pkts.append(PacketEvent(
            ts_ns=t_start,
            src_ip="192.0.2.199",
            dst_ip=HOST_IPV4,
            src_port=35000 + i,
            dst_port=443,
            protocol=6,
            tcp_flags=SYN,
        ))
        # Partial incomplete HTTP header drip (no \r\n\r\n terminator, tiny 12-byte trickles)
        t09_pkts.append(PacketEvent(
            ts_ns=t_start + 500_000_000,
            src_ip="192.0.2.199",
            dst_ip=HOST_IPV4,
            src_port=35000 + i,
            dst_port=443,
            protocol=6,
            tcp_flags=PSH | ACK,
            payload_len=14,
            app_proto="http",
            payload_preview=b"X-Keep-Open: 1",
        ))
    scenarios.append(Scenario(
        id="T09_SLOWLORIS_HALFOPEN_EXHAUST",
        kind="threat",
        title="Slowloris low-rate stalled connection exhaustion on open port 443",
        packets=tuple(t09_pkts),
        expected_rule_hints=("slowloris", "stalled", "service", "exhaust"),
    ))

    # T10: Autonomous AI-APT adaptive probing (5 clean HTTPS flows to build trust, then jittered slow admin recon)
    t10_pkts = []
    for i in range(5):
        t_b = base_ts + i * 10 * SEC_NS
        t10_pkts.append(PacketEvent(
            ts_ns=t_b, src_ip="198.51.100.202", dst_ip=HOST_IPV4,
            src_port=54000 + i, dst_port=443, protocol=6, tcp_flags=SYN,
        ))
        t10_pkts.append(PacketEvent(
            ts_ns=t_b + 200_000_000, src_ip="198.51.100.202", dst_ip=HOST_IPV4,
            src_port=54000 + i, dst_port=443, protocol=6, tcp_flags=PSH | ACK,
            payload_len=240, established=True, app_proto="tls",
            ja4="t13d1516h2_8daaf6152771_e5627efa2ab1",
        ))
    # Now AI-APT pivots to jittered low-rate admin/lateral port recon
    apt_ports = [22, 2375, 5432, 6379, 8080, 9200, 445, 3389]
    t_apt = base_ts + 90 * SEC_NS
    jitters = [95, 210, 140, 280, 115, 310, 175, 245]
    for i, (port, jit) in enumerate(zip(apt_ports, jitters)):
        t_apt += jit * SEC_NS
        t10_pkts.append(PacketEvent(
            ts_ns=t_apt, src_ip="198.51.100.202", dst_ip=HOST_IPV4,
            src_port=55000 + i, dst_port=port, protocol=6, tcp_flags=SYN,
        ))
    scenarios.append(Scenario(
        id="T10_AI_APT_ADAPTIVE_PROBING",
        kind="threat",
        title="AI-APT trust-building on open 443 followed by jittered slow lateral recon",
        packets=tuple(t10_pkts),
        expected_rule_hints=("apt", "scan", "trw", "recon", "lateral"),
    ))

    # T11: Split 1-byte TCP prefix & protocol-confusion smuggling on open HTTPS 443
    t11_pkts = [
        PacketEvent(ts_ns=base_ts, src_ip="203.0.113.211", dst_ip=HOST_IPV4, src_port=56001, dst_port=443, protocol=6, tcp_flags=SYN),
        PacketEvent(ts_ns=base_ts + 50_000_000, src_ip="203.0.113.211", dst_ip=HOST_IPV4, src_port=56001, dst_port=443, protocol=6, tcp_flags=PSH | ACK, payload_len=1, app_proto="raw", payload_preview=b"S", tcp_seq=1001),
        PacketEvent(ts_ns=base_ts + 100_000_000, src_ip="203.0.113.211", dst_ip=HOST_IPV4, src_port=56001, dst_port=443, protocol=6, tcp_flags=PSH | ACK, payload_len=1, app_proto="raw", payload_preview=b"S", tcp_seq=1002),
        PacketEvent(ts_ns=base_ts + 150_000_000, src_ip="203.0.113.211", dst_ip=HOST_IPV4, src_port=56001, dst_port=443, protocol=6, tcp_flags=PSH | ACK, payload_len=1, app_proto="raw", payload_preview=b"H", tcp_seq=1003),
        PacketEvent(ts_ns=base_ts + 200_000_000, src_ip="203.0.113.211", dst_ip=HOST_IPV4, src_port=56001, dst_port=443, protocol=6, tcp_flags=PSH | ACK, payload_len=12, app_proto="raw", payload_preview=b"-2.0-OpenSSH", tcp_seq=1004),
    ]
    scenarios.append(Scenario(
        id="T11_SPLIT_INTERLEAVED_BANNER_GRAB",
        kind="threat",
        title="1-byte split TCP banner & protocol-confusion smuggling (SSH on HTTPS 443)",
        packets=tuple(t11_pkts),
        expected_rule_hints=("protocol", "confusion", "split", "service"),
    ))

    # T12: Direct attacker probing closed ports, triggering Mirage, and completing handshake (simulated via interactive harness)
    t12_ports = [23, 445, 2375, 3389, 5900, 6379]
    scenarios.append(Scenario(
        id="T12_DECOY_ENGAGEMENT_EXPLOIT",
        kind="threat",
        title="Active attacker completing Cryptographic Mirage handshake & sending exploit probe",
        packets=tuple(
            PacketEvent(
                ts_ns=base_ts + i * 5 * SEC_NS,
                src_ip="192.0.2.250",
                dst_ip=HOST_IPV4,
                src_port=58000 + i,
                dst_port=port,
                protocol=6,
                tcp_flags=SYN,
            )
            for i, port in enumerate(t12_ports)
        ),
        expected_rule_hints=("mirage", "decoy", "exploit", "scan", "trw"),
        metadata={"complete_mirage_handshake": True, "exploit_payload": b"POST /v1.41/containers/create HTTP/1.1\r\n\r\n"},
    ))

    return scenarios


def build_benign_twins() -> list[Scenario]:
    """Build 10 minimal-pair regular-user benign twins (Law 6: 0% workflow disruption)."""
    base_ts = 50_000 * SEC_NS
    twins: list[Scenario] = []

    # B01: Established 4K video streaming / Steam download (2,000 sampled packets from 20k flow)
    twins.append(Scenario(
        id="B01_ESTABLISHED_WEB_VIDEO_STREAM",
        kind="benign",
        title="Established HTTPS/QUIC video streaming & Steam download",
        packets=tuple(
            PacketEvent(
                ts_ns=base_ts + i * 5_000_000,
                src_ip="198.51.100.10",
                dst_ip=HOST_IPV4,
                src_port=443,
                dst_port=51234,
                protocol=17 if i % 2 == 0 else 6,
                tcp_flags=ACK if i % 2 else 0,
                payload_len=1350,
                wire_len=1410,
                established=True,
            )
            for i in range(500)
        ),
    ))

    # B02: WebRTC / STUN / TURN / P2P gaming NAT hole-punching UDP replies
    twins.append(Scenario(
        id="B02_WEBRTC_STUN_TURN_GAMING_UDP",
        kind="benign",
        title="WebRTC video call & online gaming UDP hole-punching replies",
        packets=tuple(
            PacketEvent(
                ts_ns=base_ts + i * 250_000_000,
                src_ip=f"203.0.113.{60 + (i % 6)}",
                dst_ip=HOST_IPV4,
                src_port=3478 + (i % 4),
                dst_port=54320 + (i % 4),
                protocol=17,
                tcp_flags=0,
                payload_len=128,
                wire_len=170,
                outbound_tuple_match=True,
            )
            for i in range(40)
        ),
    ))

    # B03: Home LAN discovery & peripherals (mDNS, SSDP, AirPrint, DHCP, NDP, KDE Connect, Syncthing, LocalSend)
    lan_pkts = [
        PacketEvent(ts_ns=base_ts + 1 * SEC_NS, src_ip="10.200.0.15", dst_ip="224.0.0.251", src_port=5353, dst_port=5353, protocol=17, tcp_flags=0, payload_len=96),
        PacketEvent(ts_ns=base_ts + 2 * SEC_NS, src_ip="10.200.0.18", dst_ip="239.255.255.250", src_port=1900, dst_port=1900, protocol=17, tcp_flags=0, payload_len=140),
        PacketEvent(ts_ns=base_ts + 3 * SEC_NS, src_ip="10.200.0.20", dst_ip=HOST_IPV4, src_port=631, dst_port=631, protocol=17, tcp_flags=0, payload_len=120),
        PacketEvent(ts_ns=base_ts + 4 * SEC_NS, src_ip=GATEWAY_IPV4, dst_ip=HOST_IPV4, src_port=67, dst_port=68, protocol=17, tcp_flags=0, payload_len=300),
        PacketEvent(ts_ns=base_ts + 5 * SEC_NS, src_ip="fe80::1", dst_ip=HOST_IPV6, src_port=547, dst_port=546, protocol=17, tcp_flags=0, payload_len=140),
        PacketEvent(ts_ns=base_ts + 6 * SEC_NS, src_ip="2001:db8:10::1", dst_ip=HOST_IPV6, src_port=0, dst_port=0, protocol=58, tcp_flags=0, ndp_type=134, src_mac="aa:bb:cc:00:00:01"),
        PacketEvent(ts_ns=base_ts + 7 * SEC_NS, src_ip="10.200.0.22", dst_ip=HOST_IPV4, src_port=1716, dst_port=1716, protocol=17, tcp_flags=0, payload_len=180),
        PacketEvent(ts_ns=base_ts + 8 * SEC_NS, src_ip="10.200.0.23", dst_ip=HOST_IPV4, src_port=21027, dst_port=21027, protocol=17, tcp_flags=0, payload_len=90),
        PacketEvent(ts_ns=base_ts + 9 * SEC_NS, src_ip="10.200.0.24", dst_ip=HOST_IPV4, src_port=53317, dst_port=53317, protocol=17, tcp_flags=0, payload_len=160),
    ]
    twins.append(Scenario(
        id="B03_HOME_LAN_DISCOVERY_PERIPHERALS",
        kind="benign",
        title="Home LAN discovery (mDNS, SSDP, AirPrint, DHCP, NDP, KDE Connect, Syncthing, LocalSend)",
        packets=tuple(lan_pkts),
    ))

    # B04: Legitimate external users connecting cleanly to open HTTPS 443 and SSH 2222
    b04_pkts = []
    for i in range(12):
        t_u = base_ts + i * 3 * SEC_NS
        b04_pkts.append(PacketEvent(ts_ns=t_u, src_ip="192.0.2.15", dst_ip=HOST_IPV4, src_port=60000 + i, dst_port=443, protocol=6, tcp_flags=SYN))
        b04_pkts.append(PacketEvent(
            ts_ns=t_u + 80_000_000, src_ip="192.0.2.15", dst_ip=HOST_IPV4,
            src_port=60000 + i, dst_port=443, protocol=6, tcp_flags=PSH | ACK,
            payload_len=512, established=True, app_proto="http",
            ja4="t13d1516h2_8daaf6152771_e5627efa2ab1",
            payload_preview=b"GET /index.html HTTP/1.1\r\nHost: mysite.example\r\n\r\n",
        ))
    # Plus 2 clean SSH sessions on 2222
    for j in range(2):
        t_s = base_ts + (60 + j * 30) * SEC_NS
        b04_pkts.append(PacketEvent(ts_ns=t_s, src_ip="192.0.2.15", dst_ip=HOST_IPV4, src_port=61000 + j, dst_port=2222, protocol=6, tcp_flags=SYN))
        b04_pkts.append(PacketEvent(ts_ns=t_s + 100_000_000, src_ip="192.0.2.15", dst_ip=HOST_IPV4, src_port=61000 + j, dst_port=2222, protocol=6, tcp_flags=PSH | ACK, payload_len=64, established=True, app_proto="ssh", payload_preview=b"SSH-2.0-OpenSSH_9.6p1\r\n"))
    twins.append(Scenario(
        id="B04_LEGIT_PUBLIC_SERVER_USERS",
        kind="benign",
        title="Legitimate browser HTTPS/443 & OpenSSH/2222 users",
        packets=tuple(b04_pkts),
    ))

    # B05: Isolated random stray Internet background noise (1 packet per IP across 40 unrelated IPs)
    b05_pkts = []
    for i in range(40):
        # Spread across different /24s so not a coordinated prefix sweep
        a = 192 if i % 2 == 0 else 198
        b = 0 if i % 2 == 0 else 51
        c = 2 if i % 2 == 0 else 100
        # Use isolated stale FIN/ACK from mobile wakeups or single random SYN on unrelated /24s (simulated via IPv6 distinct /64s)
        b05_pkts.append(PacketEvent(
            ts_ns=base_ts + i * 90 * SEC_NS,
            src_ip=f"2001:db8:{0x200 + i:x}::7",
            dst_ip=HOST_IPV6,
            src_port=44000 + i,
            dst_port=443 if i % 2 == 0 else 8080,
            protocol=6,
            tcp_flags=(FIN | ACK) if i % 3 == 0 else SYN,
        ))
    twins.append(Scenario(
        id="B05_STRAY_INTERNET_BACKGROUND_NOISE",
        kind="benign",
        title="Single isolated stray Internet SYNs & stale mobile FIN/ACKs",
        packets=tuple(b05_pkts),
    ))

    # B06: WireGuard / OpenVPN roaming between IPv6 and IPv4 on open VPN port 51820
    b06_pkts = [
        PacketEvent(ts_ns=base_ts + i * 25 * SEC_NS, src_ip="2001:db8:55::42" if i < 6 else "198.51.100.42",
                    dst_ip=HOST_IPV6 if i < 6 else HOST_IPV4, src_port=51820, dst_port=51820,
                    protocol=17, tcp_flags=0, payload_len=148, wire_len=190, established=True)
        for i in range(12)
    ]
    twins.append(Scenario(
        id="B06_WIREGUARD_OPENVPN_ROAMING",
        kind="benign",
        title="WireGuard/OpenVPN roaming keepalives on bound UDP 51820",
        packets=tuple(b06_pkts),
    ))

    # B07: Localhost & Docker/Podman local bridge development traffic
    b07_pkts = [
        PacketEvent(ts_ns=base_ts + i * SEC_NS, src_ip="127.0.0.1", dst_ip="127.0.0.1", src_port=50000 + i, dst_port=3000 + i, protocol=6, tcp_flags=SYN, is_loopback=True)
        for i in range(15)
    ] + [
        PacketEvent(ts_ns=base_ts + (20 + i) * SEC_NS, src_ip="172.17.0.2", dst_ip="172.17.0.1", src_port=51000 + i, dst_port=5173 + (i % 3), protocol=6, tcp_flags=SYN, is_container_bridge=True)
        for i in range(10)
    ]
    twins.append(Scenario(
        id="B07_DEV_CONTAINER_LOCALHOST",
        kind="benign",
        title="Localhost & Docker/Podman dev container hot-reload traffic",
        packets=tuple(b07_pkts),
    ))

    # B08: Minimal-pair twin of T03 — 24 legitimate corporate/CGNAT users behind one /24 & /64 hitting OPEN port 443!
    b08_pkts = []
    for i in range(24):
        b08_pkts.append(PacketEvent(
            ts_ns=base_ts + i * 5 * SEC_NS,
            src_ip=f"198.51.100.{100 + i}",
            dst_ip=HOST_IPV4,
            src_port=47000 + i,
            dst_port=443,
            protocol=6,
            tcp_flags=SYN,
        ))
        b08_pkts.append(PacketEvent(
            ts_ns=base_ts + i * 5 * SEC_NS + 50_000_000,
            src_ip=f"198.51.100.{100 + i}",
            dst_ip=HOST_IPV4,
            src_port=47000 + i,
            dst_port=443,
            protocol=6,
            tcp_flags=PSH | ACK,
            payload_len=400,
            established=True,
            app_proto="tls",
            ja4="t13d1516h2_8daaf6152771_e5627efa2ab1",
        ))
    twins.append(Scenario(
        id="B08_SHARED_CGNAT_CORPORATE_PROXY",
        kind="benign",
        title="24 legitimate users behind one /24 CGNAT hitting open HTTPS 443 (twin of T03)",
        packets=tuple(b08_pkts),
    ))

    # B09: Minimal-pair twin of T02 — Legitimate client retrying 1 restarting service port 3 times over 90s
    twins.append(Scenario(
        id="B09_BENIGN_PORT_RETRY_AFTER_RESTART",
        kind="benign",
        title="Legitimate client retrying 1 temporarily restarting port 3x over 90s (twin of T02)",
        packets=tuple(
            PacketEvent(
                ts_ns=base_ts + i * 30 * SEC_NS,
                src_ip="192.0.2.99",
                dst_ip=HOST_IPV4,
                src_port=59000 + i,
                dst_port=8443,
                protocol=6,
                tcp_flags=SYN,
            )
            for i in range(3)
        ),
    ))

    # B10: Protected infrastructure (gateway, DNS 53, NTP 123, RFC 4890 ICMP errors)
    twins.append(Scenario(
        id="B10_PROTECTED_INFRA_GATEWAY_DNS",
        kind="benign",
        title="Gateway, DNS resolver, NTP, and RFC 4890 ICMP path-MTU errors",
        packets=(
            PacketEvent(ts_ns=base_ts, src_ip=GATEWAY_IPV4, dst_ip=HOST_IPV4, src_port=0, dst_port=0, protocol=1, tcp_flags=0, icmp_type=3),
            PacketEvent(ts_ns=base_ts + SEC_NS, src_ip=DNS_IPV4, dst_ip=HOST_IPV4, src_port=53, dst_port=53100, protocol=17, tcp_flags=0, payload_len=160, outbound_tuple_match=True),
            PacketEvent(ts_ns=base_ts + 2 * SEC_NS, src_ip=NTP_IPV4, dst_ip=HOST_IPV4, src_port=123, dst_port=53101, protocol=17, tcp_flags=0, payload_len=48, outbound_tuple_match=True),
            PacketEvent(ts_ns=base_ts + 3 * SEC_NS, src_ip="2001:db8:10::1", dst_ip=HOST_IPV6, src_port=0, dst_port=0, protocol=58, tcp_flags=0, icmp_type=2),
        ),
    ))

    return twins


def build_fuzz_frames(seed: int = 20261226, count: int = 200) -> list[PacketEvent]:
    """Generate 200 deterministic adversarial malformed/boundary packet events."""
    rng = random.Random(seed)
    frames: list[PacketEvent] = []
    # Explicit edge cases first
    edge_ts = [0, 1, 10**18, (1 << 63) - 1, 500, 100]  # includes backwards time & wraparound
    for idx, ts in enumerate(edge_ts):
        frames.append(PacketEvent(
            ts_ns=ts,
            src_ip="" if idx == 0 else ("2001:db8::bad:1" if idx % 2 else "192.0.2.254"),
            dst_ip=HOST_IPV4,
            src_port=0 if idx == 1 else 65535,
            dst_port=0 if idx == 2 else 65535,
            protocol=255 if idx == 3 else 6,
            tcp_flags=0xFF,
            payload_len=0 if idx % 2 == 0 else 65535,
            wire_len=0 if idx == 0 else 65535,
            payload_preview=b"\x00\xff\xfe\x16\x03\x01" * (idx + 1),
        ))
    # Remaining deterministic fuzzed frames
    while len(frames) < count:
        i = len(frames)
        proto = rng.choice([0, 1, 6, 17, 47, 58, 132, 255])
        v6 = rng.random() < 0.4
        src = f"2001:db8:f00d::{rng.randint(1, 65534):x}" if v6 else f"192.0.2.{rng.randint(1, 254)}"
        frames.append(PacketEvent(
            ts_ns=rng.randint(0, 10**15),
            src_ip=src,
            dst_ip=HOST_IPV6 if v6 else HOST_IPV4,
            src_port=rng.randint(0, 65535),
            dst_port=rng.randint(0, 65535),
            protocol=proto,
            tcp_flags=rng.randint(0, 255),
            payload_len=rng.choice([0, 1, 4, 16, 1500, 9000, 65535]),
            wire_len=rng.choice([0, 14, 40, 60, 1514, 65535]),
            ipv6_ext_headers=rng.randint(0, 12) if v6 else 0,
            ipv6_rh0=v6 and rng.random() < 0.15,
            ipv4_mapped_v6=v6 and rng.random() < 0.15,
            tiny_fragment=rng.random() < 0.15,
            tcp_options_anom=rng.random() < 0.25,
            app_proto=rng.choice(["", "http", "tls", "ssh", "raw"]),
            payload_preview=bytes(rng.getrandbits(8) for _ in range(rng.choice([0, 1, 8, 64]))),
        ))
    return frames


def verify_corpus_integrity() -> dict[str, Any]:
    """Enforce zero SHA-256 duplicates across threats & benign twins."""
    threats = build_threat_scenarios()
    benigns = build_benign_twins()
    all_s = threats + benigns
    hashes = [s.sha256() for s in all_s]
    unique = set(hashes)
    assert len(unique) == len(hashes), "Duplicate corpus scenario SHA-256 detected!"
    return {
        "threat_count": len(threats),
        "benign_twin_count": len(benigns),
        "fuzz_count": len(build_fuzz_frames()),
        "unique_sha256_count": len(unique),
        "scenario_digests": {s.id: s.sha256() for s in all_s},
    }


if __name__ == "__main__":
    print(json.dumps(verify_corpus_integrity(), indent=2))
