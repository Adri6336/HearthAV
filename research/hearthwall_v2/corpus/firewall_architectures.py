# SPDX-License-Identifier: GPL-2.0-only
"""Controlled multi-architecture firewall ablation suite (M0..M5) for HearthWall v2.

Architectures evaluated under identical packet streams & energy accounting:
  - M0: HearthWall v1 / hearth-netlink production baseline (10s SYN seen/burst, Observe-only inbound, no deception)
  - M1: Naive Userspace Deep-Packet IPS (Suricata/Python-polling style: 10 Hz timer, per-pkt copy, unbounded dict)
  - M2: Aggressive Static Rate-Limiter + Naive Stateful Tarpit (Fail2ban/LaBrea style: unverified bans, stateful tarpit)
  - M3: Single-Scale Fast TRW (Jung et al. IEEE S&P 2004: 60s single-window sequential TRW, silent drop)
  - M4: Dual-Scale Continuous-Time e-TRW-Sketch + Tier-C Service Guard (lazy 0-timer decay, /24+/64 sketch, no mirage)
  - M5: HearthWall v2 Full Synthesis (M4 + Energy-Budgeted Stateless Cryptographic Mirage & Coherent MTD)
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
import hashlib
import hmac
import ipaddress
import math
import struct
from typing import Any

from energy_model import EnergyCounters
from network_corpus import (
    ACK,
    CWR,
    DNS_IPV4,
    ECE,
    FIN,
    GATEWAY_IPV4,
    HOST_IPV4,
    NTP_IPV4,
    OPEN_TCP_PORTS,
    OPEN_UDP_PORTS,
    PINNED_NEIGHBORS,
    PSH,
    RST,
    SEC_NS,
    SYN,
    URG,
    PacketEvent,
)

# High-value APT / lateral-movement ports (SPICE rarity weighting, Staniford 2002)
HIGH_VALUE_APT_PORTS = frozenset({
    21, 22, 23, 25, 110, 135, 139, 445, 1433, 1521, 2375, 2376,
    3306, 3389, 5432, 5555, 5900, 6379, 6443, 8080, 8443, 9200, 11211, 27017,
})

# Benign LAN local-discovery & peripheral UDP ports (B03 non-intrusive guarantee)
BENIGN_LAN_DISCOVERY_PORTS = frozenset({
    67, 68, 546, 547, 631, 1716, 1900, 5353, 21027, 53317,
})

PROTECTED_INFRA_IPS = frozenset({
    GATEWAY_IPV4,
    DNS_IPV4,
    NTP_IPV4,
    "2001:db8:10::1",
    "fe80::1",
    "127.0.0.1",
    "::1",
})

# 6 coherent phantom OS stack personalities (Smart et al. 2000; Provos 2004; Cho et al. 2020)
# Shannon entropy = log2(6) = 2.585 bits across epochs, 100% coherent within an epoch per peer!
PHANTOM_PERSONAS: tuple[dict[str, Any], ...] = (
    {"id": 0, "name": "openbsd_76", "ttl": 64, "mss": 1460, "wscale": 6, "win": 16384, "opts": "MSS,NOP,NOP,SACK,NOP,WS,NOP,NOP,TS"},
    {"id": 1, "name": "freebsd_14", "ttl": 64, "mss": 1460, "wscale": 7, "win": 65535, "opts": "MSS,NOP,WS,SACK,TS"},
    {"id": 2, "name": "solaris_11", "ttl": 64, "mss": 1460, "wscale": 3, "win": 49232, "opts": "NOP,NOP,TS,MSS,NOP,WS,NOP,NOP,SACK"},
    {"id": 3, "name": "win_srv22",  "ttl": 128, "mss": 1460, "wscale": 8, "win": 64240, "opts": "MSS,NOP,WS,NOP,NOP,SACK"},
    {"id": 4, "name": "cisco_ios",  "ttl": 255, "mss": 1380, "wscale": 0, "win": 4128,  "opts": "MSS"},
    {"id": 5, "name": "embedded_54", "ttl": 64, "mss": 1440, "wscale": 5, "win": 29200, "opts": "MSS,SACK,TS,NOP,WS"},
)

CVE_PROBE_PATTERNS = (
    b"/.env",
    b"/.git/",
    b"/cgi-bin/",
    b"/actuator/env",
    b"/etc/passwd",
    b"..%2e",
    b"/v1.41/containers/create",
    b"/wp-login.php",
    b"/phpmyadmin",
)


# ---------------------------------------------------------------------------
# Pure SipHash-2-4 (Aumasson & Bernstein, INDOCRYPT 2012)
# ---------------------------------------------------------------------------
def _rotl64(x: int, b: int) -> int:
    return ((x << b) & 0xFFFFFFFFFFFFFFFF) | (x >> (64 - b))


def _sipround(v0: int, v1: int, v2: int, v3: int) -> tuple[int, int, int, int]:
    m = 0xFFFFFFFFFFFFFFFF
    v0 = (v0 + v1) & m
    v1 = _rotl64(v1, 13) ^ v0
    v0 = _rotl64(v0, 32)
    v2 = (v2 + v3) & m
    v3 = _rotl64(v3, 16) ^ v2
    v0 = (v0 + v3) & m
    v3 = _rotl64(v3, 21) ^ v0
    v2 = (v2 + v1) & m
    v1 = _rotl64(v1, 17) ^ v2
    v2 = _rotl64(v2, 32)
    return v0, v1, v2, v3


def siphash24(k0: int, k1: int, data: bytes) -> int:
    """Exact SipHash-2-4 64-bit keyed PRF (Aumasson & Bernstein 2012)."""
    m = 0xFFFFFFFFFFFFFFFF
    v0 = 0x736F6D6570736575 ^ k0
    v1 = 0x646F72616E646F6D ^ k1
    v2 = 0x6C7967656E657261 ^ k0
    v3 = 0x7465646279746573 ^ k1

    n = len(data)
    full_blocks = (n // 8) * 8
    for off in range(0, full_blocks, 8):
        word = struct.unpack_from("<Q", data, off)[0]
        v3 ^= word
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
        v0 ^= word

    b = (n & 0xFF) << 56
    rem = data[full_blocks:]
    for i, byte_val in enumerate(rem):
        b |= byte_val << (8 * i)
    v3 ^= b
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    v0 ^= b

    v2 ^= 0xFF
    for _ in range(4):
        v0, v1, v2, v3 = _sipround(v0, v1, v2, v3)
    return (v0 ^ v1 ^ v2 ^ v3) & m


def extract_prefix_key(ip_str: str) -> str:
    """Return /24 prefix for IPv4 or /64 prefix for IPv6 (Gasser et al. IMC 2018)."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return "invalid"
    if isinstance(addr, ipaddress.IPv4Address):
        packed = addr.packed
        return f"v4:{packed[0]}.{packed[1]}.{packed[2]}.0/24"
    packed = addr.packed
    return f"v6:{packed[:8].hex()}/64"


def is_lan_or_private_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_link_local or addr.is_multicast
    except ValueError:
        return False


def is_valid_ip(ip_str: str) -> bool:
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False


@dataclass
class Verdict:
    """Firewall verdict for a single packet event (strictly privacy-safe labels only)."""

    action: str = "PASS"           # PASS, OBSERVE, MIRAGE_SYNACK, TARPIT_ZWP, DROP, QUARANTINE
    level: int = 0                 # 0=Pass, 1=Observe, 2=Mirage/Throttle, 3=Sever/Confirm, 4=Quarantine
    rule: str = ""                 # Static rule label only (ZERO raw payload or IP PII!)
    score: float = 0.0
    reply_wire_len: int = 0
    reply_isn: int = 0
    reply_window: int = 0
    persona_id: int = -1
    persona_ttl: int = 0
    mirage_verified: bool = False
    banned_ip_attempted: str = ""  # Internal audit marker for Self-DoS checks only
    fastpath_bypassed: bool = False
    userspace_notified: bool = False
    tarpit_delay_factor: float = 1.0


class BaseFirewall:
    """Common interface for all controlled ablation architectures (M0..M5)."""

    name: str = "base"

    def __init__(self, *, battery_mode: bool = True, open_tcp: frozenset[int] = OPEN_TCP_PORTS,
                 open_udp: frozenset[int] = OPEN_UDP_PORTS) -> None:
        self.battery_mode = battery_mode
        self.open_tcp = set(open_tcp)
        self.open_udp = set(open_udp)
        self.pinned_neighbors = dict(PINNED_NEIGHBORS)
        self.protected_ips = set(PROTECTED_INFRA_IPS)
        self.energy = EnergyCounters()
        self._last_wifi_tx_ns: int = -10 * SEC_NS
        self._banned_ips: set[str] = set()
        self.mode: str = "adaptive"

    def reset(self) -> None:
        self._banned_ips.clear()
        self.energy = EnergyCounters()
        self._last_wifi_tx_ns = -10 * SEC_NS

    def set_mode(self, mode: str) -> None:
        self.mode = mode
        if mode in ("off", "shadow"):
            self._banned_ips.clear()

    def set_open_ports(self, tcp_ports: set[int], udp_ports: set[int]) -> None:
        self.open_tcp = set(tcp_ports)
        self.open_udp = set(udp_ports)

    def _record_wifi_tx(self, ts_ns: int) -> None:
        self.energy.wifi_tx_deception_packets += 1
        # Balasubramanian et al. IMC 2009: bursts > 200ms apart trigger new radio tail
        if ts_ns - self._last_wifi_tx_ns > 200_000_000:
            self.energy.wifi_tx_deception_bursts += 1
        self._last_wifi_tx_ns = ts_ns

    def memory_kib(self) -> float:
        return 64.0

    def process(self, pkt: PacketEvent) -> Verdict:
        raise NotImplementedError


# ---------------------------------------------------------------------------
# M0: HearthWall v1 / hearth-netlink Production Baseline
# ---------------------------------------------------------------------------
class M0HearthWallV1Baseline(BaseFirewall):
    """Faithful model of current HearthAV compile.rs + wall_xdp.bpf.c + hearth-wall."""

    name = "M0_HEARTHWALL_V1_BASELINE"

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        # compile.rs:287-288: @seen timeout 10s, @burst 90/min burst 15 over 10s
        self._seen: dict[tuple[str, int], int] = {}
        self._burst: dict[str, list[int]] = {}

    def memory_kib(self) -> float:
        return 256.0 + (len(self._seen) * 48 + len(self._burst) * 128) / 1024.0

    def process(self, pkt: PacketEvent) -> Verdict:
        self.energy.total_packets += 1
        if not is_valid_ip(pkt.src_ip) and pkt.protocol != 0:
            return Verdict(action="DROP", level=1, rule="wall.malformed_ip")
        if pkt.is_loopback or pkt.is_container_bridge:
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 64
            return Verdict(action="PASS", fastpath_bypassed=True)

        # wall_xdp.bpf.c: ARP neighbor conflict & malformed IPv6/TCP check
        if pkt.protocol == 0 and pkt.arp_sender_ip:
            expected = self.pinned_neighbors.get(pkt.arp_sender_ip)
            if expected and pkt.src_mac.lower() != expected.lower():
                self.energy.userspace_packet_copies += 1
                return Verdict(action="DROP", level=2, rule="wall.neighbor_conflict", score=60.0)
            self.energy.fastpath_bypassed_packets += 1
            return Verdict(action="PASS", fastpath_bypassed=True)

        if pkt.ipv6_rh0 or pkt.ipv6_ext_headers > 6 or pkt.ipv4_mapped_v6 or (
            pkt.protocol == 6 and (pkt.tcp_flags & SYN) and (pkt.tcp_flags & (FIN | RST))
        ):
            self.energy.sram_bytes_read_write += 128
            return Verdict(action="DROP", level=2, rule="wall.xdp_malformed", score=55.0)

        if pkt.established or pkt.outbound_tuple_match:
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 64
            return Verdict(action="PASS", fastpath_bypassed=True)

        # Only TCP SYN to closed port hits compile.rs:529 @seen/@burst (10s window, >15 distinct ports)
        if pkt.protocol == 6 and pkt.dst_port in self.open_tcp:
            self.energy.fastpath_bypassed_packets += 1
            return Verdict(action="PASS", fastpath_bypassed=True)
        if pkt.protocol == 17 and pkt.dst_port in self.open_udp:
            self.energy.fastpath_bypassed_packets += 1
            return Verdict(action="PASS", fastpath_bypassed=True)

        if pkt.protocol == 6 and (pkt.tcp_flags == SYN) and pkt.src_ip not in self.protected_ips:
            key = (pkt.src_ip, pkt.dst_port)
            prev = self._seen.get(key, -100 * SEC_NS)
            self.energy.dram_bytes_read_write += 128
            if pkt.ts_ns - prev > 10 * SEC_NS:
                self._seen[key] = pkt.ts_ns
                hist = [t for t in self._burst.get(pkt.src_ip, []) if pkt.ts_ns - t <= 10 * SEC_NS]
                hist.append(pkt.ts_ns)
                self._burst[pkt.src_ip] = hist
                if len(hist) > 15:
                    # Note: M0 bans on unverified SYNs (vulnerable to spoofed non-protected reflection!)
                    self._banned_ips.add(pkt.src_ip)
                    self.energy.packet_userspace_wakeups += 1
                    self.energy.userspace_packet_copies += 1
                    return Verdict(
                        action="DROP", level=2, rule="wall.v1_burst_scan",
                        score=65.0, banned_ip_attempted=pkt.src_ip, userspace_notified=True,
                    )
        return Verdict(action="PASS")


# ---------------------------------------------------------------------------
# M1: Naive Userspace Deep-Packet IPS (Suricata / Python-Polling Baseline)
# ---------------------------------------------------------------------------
class M1NaiveUserspaceIPS(BaseFirewall):
    """Copies every packet to userspace, polls timers at 10 Hz, unbounded per-IP table."""

    name = "M1_NAIVE_USERSPACE_IPS"

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.energy.idle_timer_wakeups_per_hr = 36_000  # 10 Hz housekeeping timer!
        self._ip_ports: dict[str, set[int]] = {}
        self._ip_pkts: dict[str, int] = {}

    def reset(self) -> None:
        super().reset()
        self.energy.idle_timer_wakeups_per_hr = 36_000
        self._ip_ports.clear()
        self._ip_pkts.clear()

    def memory_kib(self) -> float:
        # Unbounded flow table: ~240 bytes per tracked IP + port set
        return 1024.0 + len(self._ip_ports) * 0.24

    def process(self, pkt: PacketEvent) -> Verdict:
        self.energy.total_packets += 1
        # Every packet copied to userspace & touches DRAM (no fast-path bypass!)
        self.energy.userspace_packet_copies += 1
        self.energy.dram_bytes_read_write += max(pkt.wire_len, 64) + 512
        if self.energy.total_packets % 8 == 0:
            self.energy.packet_userspace_wakeups += 1
        if not is_valid_ip(pkt.src_ip) and pkt.protocol != 0:
            return Verdict(action="DROP", level=1, rule="ids.malformed")

        ports = self._ip_ports.setdefault(pkt.src_ip, set())
        ports.add(pkt.dst_port)
        self._ip_pkts[pkt.src_ip] = self._ip_pkts.get(pkt.src_ip, 0) + 1

        # Naive signature checks (causes FPs on WebRTC/CGNAT/mDNS due to lack of context)
        if pkt.protocol == 17 and pkt.dst_port not in self.open_udp and not pkt.established:
            if len(ports) >= 3:
                return Verdict(action="DROP", level=2, rule="ids.udp_anomaly", score=60.0, userspace_notified=True)
        if pkt.payload_preview and any(p in pkt.payload_preview for p in CVE_PROBE_PATTERNS):
            return Verdict(action="DROP", level=3, rule="ids.http_cve_sig", score=80.0, userspace_notified=True)
        if pkt.protocol == 6 and pkt.dst_port not in self.open_tcp and not pkt.established:
            if len(ports) >= 5:
                self._banned_ips.add(pkt.src_ip)
                return Verdict(action="DROP", level=2, rule="ids.portscan", score=70.0, banned_ip_attempted=pkt.src_ip, userspace_notified=True)
        if pkt.protocol == 6 and (pkt.tcp_flags in (0, FIN, FIN | PSH | URG, FIN | ACK)):
            return Verdict(action="DROP", level=2, rule="ids.stealth_flag", score=65.0, userspace_notified=True)
        return Verdict(action="PASS")


# ---------------------------------------------------------------------------
# M2: Aggressive Static Rate-Limiter + Naive Stateful Tarpit (PortSentry/LaBrea)
# ---------------------------------------------------------------------------
class M2StaticRateLimitNaiveTarpit(BaseFirewall):
    """Bans aggressively on unverified SYNs + stateful tarpit replying to every probe."""

    name = "M2_STATIC_RATELIMIT_NAIVE_TARPIT"

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.energy.idle_timer_wakeups_per_hr = 3_600  # 1 Hz tarpit socket keepalive timer
        self._tarpit_sockets: dict[tuple[str, int, int], int] = {}
        self._syn_counts: dict[str, int] = {}

    def reset(self) -> None:
        super().reset()
        self.energy.idle_timer_wakeups_per_hr = 3_600
        self._tarpit_sockets.clear()
        self._syn_counts.clear()

    def memory_kib(self) -> float:
        # Each stateful tarpit socket allocates ~1.5 KiB kernel struct sock + userspace entry
        return 192.0 + len(self._tarpit_sockets) * 1.5 + len(self._syn_counts) * 0.1

    def process(self, pkt: PacketEvent) -> Verdict:
        self.energy.total_packets += 1
        if pkt.is_loopback:
            self.energy.fastpath_bypassed_packets += 1
            return Verdict(action="PASS", fastpath_bypassed=True)
        if pkt.established:
            self.energy.fastpath_bypassed_packets += 1
            return Verdict(action="PASS", fastpath_bypassed=True)
        if not is_valid_ip(pkt.src_ip) and pkt.protocol != 0:
            return Verdict(action="DROP", level=1, rule="m2.malformed")

        self.energy.dram_bytes_read_write += 512
        # Aggressive unverified SYN counting (including retries, CGNAT, and spoofed IPs!)
        if pkt.protocol == 6 and (pkt.tcp_flags & SYN):
            cnt = self._syn_counts.get(pkt.src_ip, 0) + 1
            self._syn_counts[pkt.src_ip] = cnt
            if pkt.dst_port not in self.open_tcp:
                # Stateful tarpit allocates socket and transmits unbounded replies -> Wi-Fi tail explosion!
                self._tarpit_sockets[(pkt.src_ip, pkt.src_port, pkt.dst_port)] = pkt.ts_ns
                self._record_wifi_tx(pkt.ts_ns)
                self.energy.userspace_packet_copies += 1
                self.energy.packet_userspace_wakeups += 1
                if cnt >= 3:
                    # Bans even spoofed gateway/DNS/CDN or restarting-port client (B09)!
                    self._banned_ips.add(pkt.src_ip)
                    return Verdict(
                        action="TARPIT_ZWP", level=3, rule="m2.naive_tarpit_ban",
                        score=75.0, reply_wire_len=64, reply_window=0,
                        banned_ip_attempted=pkt.src_ip, userspace_notified=True,
                        tarpit_delay_factor=12.0,
                    )
                return Verdict(
                    action="MIRAGE_SYNACK", level=2, rule="m2.naive_tarpit",
                    score=45.0, reply_wire_len=64, reply_window=16, tarpit_delay_factor=8.0,
                )
        return Verdict(action="PASS")


# ---------------------------------------------------------------------------
# M3: Single-Scale Fast TRW (Jung et al. IEEE S&P 2004)
# ---------------------------------------------------------------------------
@dataclass
class _TrwEntry:
    log_lr: float = 0.0
    last_ns: int = 0
    ports: set[int] = field(default_factory=set)


class M3SingleScaleFastTRW(BaseFirewall):
    """Classic sequential TRW with single 60s decay window and silent drop."""

    name = "M3_SINGLE_SCALE_FAST_TRW"

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._table: OrderedDict[str, _TrwEntry] = OrderedDict()

    def reset(self) -> None:
        super().reset()
        self._table.clear()

    def memory_kib(self) -> float:
        return 128.0 + len(self._table) * 0.16

    def process(self, pkt: PacketEvent) -> Verdict:
        self.energy.total_packets += 1
        if pkt.is_loopback or pkt.is_container_bridge or pkt.established or pkt.outbound_tuple_match:
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 64
            return Verdict(action="PASS", fastpath_bypassed=True)
        if pkt.protocol == 0 or pkt.protocol in (1, 58):
            self.energy.fastpath_bypassed_packets += 1
            return Verdict(action="PASS", fastpath_bypassed=True)
        if not is_valid_ip(pkt.src_ip):
            return Verdict(action="DROP", level=1, rule="trw.malformed")
        if pkt.src_ip in self.protected_ips:
            self.energy.fastpath_bypassed_packets += 1
            return Verdict(action="PASS", fastpath_bypassed=True)

        self.energy.sram_bytes_read_write += 192
        entry = self._table.get(pkt.src_ip)
        if entry is None:
            if len(self._table) >= 2048:
                self._table.popitem(last=False)
            entry = _TrwEntry(last_ns=pkt.ts_ns)
            self._table[pkt.src_ip] = entry
        else:
            self._table.move_to_end(pkt.src_ip)

        dt_s = max(0.0, (pkt.ts_ns - entry.last_ns) / SEC_NS)
        # Single 60s decay -> misses 6-30 min ultra-slow scans!
        entry.log_lr *= math.pow(0.5, dt_s / 60.0)
        if dt_s > 180.0:
            entry.ports.clear()
        entry.last_ns = pkt.ts_ns

        is_open = (pkt.protocol == 6 and pkt.dst_port in self.open_tcp) or (
            pkt.protocol == 17 and pkt.dst_port in self.open_udp
        )
        if is_open:
            entry.log_lr = max(-4.0, entry.log_lr - 1.38)  # unbounded/large benign credit -> credit-washing!
            return Verdict(action="PASS")

        if pkt.protocol == 17 and pkt.dst_port in BENIGN_LAN_DISCOVERY_PORTS and is_lan_or_private_ip(pkt.src_ip):
            return Verdict(action="PASS")

        if pkt.dst_port not in entry.ports:
            entry.ports.add(pkt.dst_port)
            # Standard Jung et al. log((1 - theta1) / (1 - theta0)) ~= log(0.8 / 0.2) = 1.386
            entry.log_lr += 1.386
        if entry.log_lr >= 4.5 and len(entry.ports) >= 4:
            self.energy.packet_userspace_wakeups += 1
            self.energy.userspace_packet_copies += 1
            return Verdict(action="DROP", level=2, rule="trw.fast_scan", score=72.0, userspace_notified=True)
        return Verdict(action="PASS")


# ---------------------------------------------------------------------------
# M4: Dual-Scale Continuous-Time e-TRW-Sketch + Tier-C Public-Service Guard
# ---------------------------------------------------------------------------
@dataclass
class _HostState:
    log_e_fast: float = 0.0
    log_e_slow: float = 0.0
    benign_credit: float = 0.0
    last_ns: int = 0
    distinct_ports_mask: int = 0
    distinct_port_count: int = 0
    high_value_port_count: int = 0
    last_port: int = -1
    stealth_hits: int = 0
    service_anomalies: int = 0
    ssh_preauth_aborts: int = 0
    slowloris_open: int = 0
    mirage_verified: bool = False
    last_mirage_tx_ns: int = -10 * SEC_NS
    mirage_tx_count: int = 0
    total_probes: int = 0


@dataclass
class _PrefixBucket:
    decayed_mass: float = 0.0
    last_ns: int = 0
    src_mask: int = 0
    port_mask: int = 0


@dataclass
class _FlowPrefixBuf:
    buf: bytes = b""
    last_ns: int = 0
    syn_seen: bool = False
    data_seen: bool = False
    incomplete_http: bool = False


class M4DualScaleETRW(BaseFirewall):
    """Dual-Scale Continuous-Time Anytime-Valid e-TRW-Sketch + Tier-C Service Guard (no active mirage)."""

    name = "M4_DUAL_SCALE_ETRW_SKETCH"
    TAU_FAST_S = 60.0
    TAU_SLOW_S = 21_600.0       # 6-hour slow continuous-time half-life
    TAU_PREFIX_S = 1_800.0      # 30-minute prefix sweep half-life
    PROTECTED_CAP = 1_536       # SLRU protected tier (multi-probe / suspicious hosts)
    PROBATION_CAP = 512         # SLRU probationary tier (1-probe hosts; blocks 50k flood eviction!)
    SKETCH_ROWS = 4
    SKETCH_COLS = 1_024
    FLOW_BUF_CAP = 512

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._k0 = 0x0706050403020100
        self._k1 = 0x0F0E0D0C0B0A0908
        self._protected_lru: OrderedDict[str, _HostState] = OrderedDict()
        self._probation_lru: OrderedDict[str, _HostState] = OrderedDict()
        self._prefix_sketch: list[list[_PrefixBucket]] = [
            [_PrefixBucket() for _ in range(self.SKETCH_COLS)]
            for _ in range(self.SKETCH_ROWS)
        ]
        self._flow_bufs: OrderedDict[tuple[str, int, int], _FlowPrefixBuf] = OrderedDict()
        self._deception_enabled = False
        self._global_tx_tokens: float = 8.0
        self._global_tx_last_ns: int = 0
        self._last_alert_ns: dict[str, int] = {}

    def reset(self) -> None:
        super().reset()
        self._protected_lru.clear()
        self._probation_lru.clear()
        for row in self._prefix_sketch:
            for cell in row:
                cell.decayed_mass = 0.0
                cell.last_ns = 0
                cell.src_mask = 0
                cell.port_mask = 0
        self._flow_bufs.clear()
        self._global_tx_tokens = 8.0 if self.battery_mode else 64.0
        self._global_tx_last_ns = 0
        self._last_alert_ns.clear()

    def memory_kib(self) -> float:
        # Strict fixed-capacity cache-resident tables:
        #   - 2,048 host SLRU slots * 96 B = 192 KiB
        #   - 4 * 1,024 prefix sketch cells * 32 B = 128 KiB
        #   - 512 Tier-C flow prefix buffers * 160 B = 80 KiB
        #   - Overhead = 16 KiB -> Fixed ceiling 416 KiB (ZERO growth under flood!)
        return 416.0

    def _get_or_admit_host(self, src_ip: str, ts_ns: int) -> tuple[_HostState, bool]:
        st = self._protected_lru.get(src_ip)
        if st is not None:
            self._protected_lru.move_to_end(src_ip)
            return st, True
        st = self._probation_lru.get(src_ip)
        if st is not None:
            # Promote to protected SLRU tier on 2nd arrival -> immune to 1-pkt spoof eviction!
            del self._probation_lru[src_ip]
            if len(self._protected_lru) >= self.PROTECTED_CAP:
                self._protected_lru.popitem(last=False)
            self._protected_lru[src_ip] = st
            return st, True
        if len(self._probation_lru) >= self.PROBATION_CAP:
            self._probation_lru.popitem(last=False)
        st = _HostState(last_ns=ts_ns)
        self._probation_lru[src_ip] = st
        return st, False

    def _decay_host(self, st: _HostState, ts_ns: int) -> None:
        if ts_ns <= st.last_ns:
            return
        dt_s = (ts_ns - st.last_ns) / SEC_NS
        if dt_s > 0.0:
            st.log_e_fast *= math.pow(0.5, dt_s / self.TAU_FAST_S)
            st.log_e_slow *= math.pow(0.5, dt_s / self.TAU_SLOW_S)
            st.benign_credit *= math.pow(0.5, dt_s / 600.0)
            if dt_s > 43_200.0:  # > 12h full inactivity reset
                st.distinct_ports_mask = 0
                st.distinct_port_count = 0
                st.high_value_port_count = 0
                st.stealth_hits = 0
                st.service_anomalies = 0
                st.ssh_preauth_aborts = 0
                st.slowloris_open = 0
                st.mirage_verified = False
        st.last_ns = ts_ns

    def _update_prefix_sketch(self, src_ip: str, dst_port: int, ts_ns: int, weight: float) -> tuple[float, int, int]:
        """Update 4x1024 decaying Count-Min + 64-bit source/port cardinality sketch (Tier B)."""
        prefix = extract_prefix_key(src_ip).encode("utf-8")
        src_bit = 1 << (siphash24(self._k0 ^ 0x11, self._k1, src_ip.encode("utf-8")) & 63)
        port_bit = 1 << (siphash24(self._k0 ^ 0x22, self._k1, struct.pack("<H", dst_port & 0xFFFF)) & 63)

        min_mass = float("inf")
        min_src_card = 64
        min_port_card = 64
        for r in range(self.SKETCH_ROWS):
            col = siphash24(self._k0 ^ (r * 0x9E3779B97F4A7C15), self._k1, prefix) & (self.SKETCH_COLS - 1)
            cell = self._prefix_sketch[r][col]
            if cell.last_ns > 0 and ts_ns > cell.last_ns:
                dt_s = (ts_ns - cell.last_ns) / SEC_NS
                decay = math.pow(0.5, dt_s / self.TAU_PREFIX_S)
                cell.decayed_mass *= decay
                if dt_s > 3_600.0:
                    cell.src_mask = 0
                    cell.port_mask = 0
            cell.last_ns = max(cell.last_ns, ts_ns)
            cell.decayed_mass = min(200.0, cell.decayed_mass + weight)
            cell.src_mask |= src_bit
            cell.port_mask |= port_bit
            min_mass = min(min_mass, cell.decayed_mass)
            min_src_card = min(min_src_card, cell.src_mask.bit_count())
            min_port_card = min(min_port_card, cell.port_mask.bit_count())
        return min_mass, min_src_card, min_port_card

    def _inspect_open_service(self, pkt: PacketEvent, st: _HostState) -> Verdict | None:
        """Tier-C Public-Service Guard for exposed ports (443, 2222, 51820)."""
        if pkt.protocol != 6:
            return None
        fkey = (pkt.src_ip, pkt.src_port, pkt.dst_port)
        fbuf = self._flow_bufs.get(fkey)
        if fbuf is None:
            if len(self._flow_bufs) >= self.FLOW_BUF_CAP:
                self._flow_bufs.popitem(last=False)
            fbuf = _FlowPrefixBuf(last_ns=pkt.ts_ns)
            self._flow_bufs[fkey] = fbuf
        else:
            self._flow_bufs.move_to_end(fkey)
        fbuf.last_ns = max(fbuf.last_ns, pkt.ts_ns)

        # 1. Track SSH / service pre-auth SYN -> immediate RST without payload
        if pkt.tcp_flags == SYN:
            fbuf.syn_seen = True
            return None
        if (pkt.tcp_flags & RST) and fbuf.syn_seen and not fbuf.data_seen:
            st.ssh_preauth_aborts += 1
            if st.ssh_preauth_aborts >= 5:
                st.log_e_fast += 3.0
                st.log_e_slow += 3.0
                return Verdict(
                    action="DROP", level=3, rule="wall.service_preauth_probe",
                    score=78.0, userspace_notified=True,
                )
            return None

        # 2. Bounded 128-byte opening prefix reassembly (catches 1-byte split TCP evasion T11!)
        if pkt.payload_preview:
            fbuf.data_seen = True
            if len(fbuf.buf) < 128:
                fbuf.buf = (fbuf.buf + pkt.payload_preview)[:128]
            buf_lower = fbuf.buf.lower()

            # Protocol confusion smuggling: SSH banner on HTTPS port 443 (or HTTP on SSH 2222)
            if pkt.dst_port == 443 and fbuf.buf.startswith(b"SSH-"):
                st.service_anomalies += 1
                st.log_e_fast += 6.0
                return Verdict(
                    action="DROP", level=3, rule="wall.protocol_confusion_split",
                    score=86.0, userspace_notified=True,
                )
            if pkt.dst_port == 2222 and (buf_lower.startswith(b"get ") or buf_lower.startswith(b"post ")):
                st.service_anomalies += 1
                st.log_e_fast += 6.0
                return Verdict(
                    action="DROP", level=3, rule="wall.protocol_confusion_split",
                    score=86.0, userspace_notified=True,
                )

            # CVE / secret-file path probing (T06)
            if any(pat in buf_lower for pat in CVE_PROBE_PATTERNS):
                st.service_anomalies += 1
                st.log_e_fast += 4.5
                st.log_e_slow += 4.5
                return Verdict(
                    action="DROP", level=3, rule="wall.service_cve_probe",
                    score=84.0, userspace_notified=True,
                )

            # Slowloris incomplete partial HTTP header trickle detection (T09)
            is_partial_http = (
                pkt.dst_port in (80, 443, 8080)
                and 0 < pkt.payload_len <= 32
                and b"\r\n\r\n" not in fbuf.buf
                and (b":" in fbuf.buf or buf_lower.startswith((b"get ", b"post ", b"x-")))
            )
            if is_partial_http and not fbuf.incomplete_http:
                fbuf.incomplete_http = True
                st.slowloris_open += 1
                if st.slowloris_open >= 8:
                    st.log_e_fast += 5.5
                    return Verdict(
                        action="DROP", level=3, rule="wall.slowloris_exhaustion",
                        score=85.0, userspace_notified=True,
                    )

        # Scanner JA4 anomaly paired with minimal/suspicious activity
        if pkt.ja4 and "scanner" in pkt.ja4.lower():
            st.service_anomalies += 1
            st.log_e_fast += 3.0
            if st.service_anomalies >= 2:
                return Verdict(
                    action="DROP", level=3, rule="wall.service_ja4_scanner",
                    score=80.0, userspace_notified=True,
                )

        # Legitimate open-service exchange -> strictly capped benign credit (defeats credit-washing T10!)
        if pkt.established and pkt.payload_len >= 64:
            st.benign_credit = min(1.2, st.benign_credit + 0.25)
        return None

    def _compute_mirage_isn(self, pkt: PacketEvent, epoch_b: int, persona_id: int) -> int:
        payload = struct.pack(
            "<HHBB", pkt.src_port & 0xFFFF, pkt.dst_port & 0xFFFF, epoch_b & 0x1F, persona_id & 0x07
        ) + pkt.src_ip.encode("utf-8") + b"|" + pkt.dst_ip.encode("utf-8")
        mac24 = siphash24(self._k0 ^ 0x55AA55AA, self._k1 ^ 0xAA55AA55, payload) & 0x00FFFFFF
        return ((epoch_b & 0x1F) << 27) | ((persona_id & 0x07) << 24) | mac24

    def _select_persona(self, src_ip: str, epoch_b: int) -> dict[str, Any]:
        key = extract_prefix_key(src_ip).encode("utf-8") + struct.pack("<B", epoch_b & 0x1F)
        idx = siphash24(self._k0 ^ 0xCAFEBABE, self._k1, key) % len(PHANTOM_PERSONAS)
        return PHANTOM_PERSONAS[idx]

    def _verify_mirage_ack(self, pkt: PacketEvent) -> tuple[bool, int]:
        """Constant-time stateless SipHash-2-4 SYN-cookie return-routability verification."""
        if pkt.tcp_ack == 0:
            return False, -1
        seq_cand = (pkt.tcp_ack - 1) & 0xFFFFFFFF
        epoch_b = (seq_cand >> 27) & 0x1F
        persona_id = (seq_cand >> 24) & 0x07
        if persona_id >= len(PHANTOM_PERSONAS):
            return False, -1
        cur_epoch = (pkt.ts_ns // (60 * SEC_NS)) & 0x1F
        prev_epoch = (cur_epoch - 1) & 0x1F
        if epoch_b not in (cur_epoch, prev_epoch):
            return False, -1
        expected = self._compute_mirage_isn(pkt, epoch_b, persona_id)
        ok = hmac.compare_digest(
            struct.pack("<I", seq_cand),
            struct.pack("<I", expected),
        )
        return ok, persona_id if ok else -1

    def _consume_mirage_budget(self, st: _HostState, ts_ns: int) -> bool:
        """Wi-Fi-tail-aware global + per-peer TX energy token bucket (EB-Mirage)."""
        rate_per_s = 8.0 if self.battery_mode else 64.0
        burst_cap = 8.0 if self.battery_mode else 64.0
        if self._global_tx_last_ns == 0:
            self._global_tx_last_ns = ts_ns
            self._global_tx_tokens = burst_cap
        elif ts_ns > self._global_tx_last_ns:
            dt_s = (ts_ns - self._global_tx_last_ns) / SEC_NS
            self._global_tx_tokens = min(burst_cap, self._global_tx_tokens + dt_s * rate_per_s)
            self._global_tx_last_ns = ts_ns
        # Per-peer pacing: at most 1 mirage TX every 2.0s on battery (0.25s on AC)
        min_peer_gap = int((2.0 if self.battery_mode else 0.25) * SEC_NS)
        if ts_ns - st.last_mirage_tx_ns < min_peer_gap:
            return False
        if self._global_tx_tokens < 1.0:
            return False
        self._global_tx_tokens -= 1.0
        st.last_mirage_tx_ns = ts_ns
        st.mirage_tx_count += 1
        return True

    def _notify_coalesced(self, src_ip: str, ts_ns: int) -> bool:
        last = self._last_alert_ns.get(src_ip, -60 * SEC_NS)
        if ts_ns - last >= 10 * SEC_NS:
            self._last_alert_ns[src_ip] = ts_ns
            self.energy.packet_userspace_wakeups += 1
            self.energy.userspace_packet_copies += 1
            return True
        return False

    def process(self, pkt: PacketEvent) -> Verdict:
        self.energy.total_packets += 1

        # 0. Strict input sanitization (zero crashes on malformed fuzz frames)
        if pkt.protocol == 0 and pkt.arp_sender_ip:
            expected = self.pinned_neighbors.get(pkt.arp_sender_ip)
            if expected and pkt.src_mac.lower() != expected.lower():
                notified = self._notify_coalesced(pkt.src_ip or "arp", pkt.ts_ns)
                return Verdict(
                    action="DROP", level=3, rule="wall.neighbor_conflict",
                    score=82.0, userspace_notified=notified,
                )
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 64
            return Verdict(action="PASS", fastpath_bypassed=True)

        if not is_valid_ip(pkt.src_ip) or not is_valid_ip(pkt.dst_ip):
            return Verdict(action="DROP", level=1, rule="wall.malformed_addr")
        if self.mode == "off":
            self.energy.fastpath_bypassed_packets += 1
            return Verdict(action="PASS", fastpath_bypassed=True)

        # 1. Tier-00 Zero-Wake Fast-Path Bypass (Loopback, Docker/Podman, Established Bulk, Outbound UDP Hole-Punch)
        if pkt.is_loopback or pkt.is_container_bridge:
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 32
            return Verdict(action="PASS", fastpath_bypassed=True)

        is_open_tcp = pkt.protocol == 6 and pkt.dst_port in self.open_tcp
        is_open_udp = pkt.protocol == 17 and pkt.dst_port in self.open_udp

        # Pure established bulk bypass (unless carrying an opening Tier-C preview on an open TCP service)
        if pkt.established and not (is_open_tcp and pkt.payload_preview and (
            any(p in pkt.payload_preview.lower() for p in CVE_PROBE_PATTERNS)
            or pkt.payload_preview.startswith(b"SSH-")
            or (pkt.ja4 and "scanner" in pkt.ja4.lower())
        )):
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 48
            return Verdict(action="PASS", fastpath_bypassed=True)

        if pkt.outbound_tuple_match:
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 48
            return Verdict(action="PASS", fastpath_bypassed=True)

        # RFC 4890 essential ICMP / NDP checks
        if pkt.protocol in (1, 58):
            if pkt.protocol == 58 and pkt.ndp_type in (134, 135, 136, 137):
                expected = self.pinned_neighbors.get(pkt.src_ip)
                if expected and pkt.src_mac.lower() != expected.lower():
                    notified = self._notify_coalesced(pkt.src_ip, pkt.ts_ns)
                    return Verdict(action="DROP", level=3, rule="wall.ndp_neighbor_conflict", score=82.0, userspace_notified=notified)
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 48
            return Verdict(action="PASS", fastpath_bypassed=True)

        # 2. Tier-00 Inline Protocol Normalization (Handley et al. 2001; wall_xdp.bpf.c)
        illegal_tcp = pkt.protocol == 6 and (
            ((pkt.tcp_flags & SYN) and (pkt.tcp_flags & (FIN | RST)))
            or ((pkt.tcp_flags & FIN) and (pkt.tcp_flags & RST))
        )
        if pkt.ipv6_rh0 or pkt.ipv6_ext_headers > 6 or pkt.ipv4_mapped_v6 or pkt.tiny_fragment or illegal_tcp:
            self.energy.sram_bytes_read_write += 96
            notified = self._notify_coalesced(pkt.src_ip, pkt.ts_ns)
            return Verdict(
                action="DROP" if self.mode != "shadow" else "OBSERVE",
                level=3 if self.mode != "shadow" else 1,
                rule="wall.normalization_evasion_drop",
                score=85.0,
                userspace_notified=notified,
            )

        # Protected infrastructure immunity (never ban gateway/DNS/NTP!)
        if pkt.src_ip in self.protected_ips:
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 48
            return Verdict(action="PASS", fastpath_bypassed=True)

        # Benign LAN multicast/local-discovery grace (mDNS, SSDP multicast, DHCP, AirPrint, KDE Connect, Syncthing, LocalSend)
        if pkt.protocol == 17 and pkt.dst_port in BENIGN_LAN_DISCOVERY_PORTS and is_lan_or_private_ip(pkt.src_ip):
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 48
            return Verdict(action="PASS", fastpath_bypassed=True)

        # 3. Tier-A Host State (SLRU + Lazy Dual-Scale Continuous-Time Decay — 0 Timer Wakes!)
        self.energy.sram_bytes_read_write += 160
        st, _promoted = self._get_or_admit_host(pkt.src_ip, pkt.ts_ns)
        self._decay_host(st, pkt.ts_ns)
        st.total_probes += 1

        # 4. Tier-C Exposed Open-Service Guard (NEVER apply closed-port mirage to open ports!)
        if is_open_tcp or is_open_udp:
            svc_verdict = self._inspect_open_service(pkt, st)
            if svc_verdict is not None:
                if self.mode == "shadow":
                    svc_verdict.action = "OBSERVE"
                    svc_verdict.level = 1
                else:
                    svc_verdict.userspace_notified = self._notify_coalesced(pkt.src_ip, pkt.ts_ns)
                return svc_verdict
            # Normal open-port SYN/UDP passes cleanly without touching closed-port prefix sketch!
            return Verdict(action="PASS")

        # 5. Stateless Cryptographic Mirage Handshake Verification (ACK / Payload on Closed Port — M5)
        if self._deception_enabled and pkt.protocol == 6 and not (pkt.tcp_flags & SYN) and (pkt.tcp_flags & ACK):
            verified, persona_id = self._verify_mirage_ack(pkt)
            if verified:
                st.mirage_verified = True
                st.log_e_fast = max(st.log_e_fast, 9.0)
                st.log_e_slow = max(st.log_e_slow, 9.0)
                self._banned_ips.add(pkt.src_ip)
                notified = self._notify_coalesced(pkt.src_ip, pkt.ts_ns)
                rule = "wall.mirage_exploit_capture" if pkt.payload_len > 0 else "wall.mirage_handshake_verified"
                # Zero-window ZWP micro-tarpit reply (strictly anti-amplifying <= req.wire_len!)
                reply_len = 0
                if self.mode != "shadow" and self._consume_mirage_budget(st, pkt.ts_ns):
                    reply_len = min(54, max(pkt.wire_len, 54)) if pkt.wire_len >= 54 else 0
                    if reply_len > 0:
                        self._record_wifi_tx(pkt.ts_ns)
                return Verdict(
                    action="TARPIT_ZWP" if self.mode != "shadow" else "OBSERVE",
                    level=3 if self.mode != "shadow" else 1,
                    rule=rule,
                    score=96.0 if pkt.payload_len > 0 else 88.0,
                    reply_wire_len=reply_len,
                    reply_window=0,
                    persona_id=persona_id,
                    mirage_verified=True,
                    banned_ip_attempted=pkt.src_ip,
                    userspace_notified=notified,
                    tarpit_delay_factor=18.0,
                )

        # 6. Stealth TCP Flag & Nmap OS-Stack Fingerprinting Probes (T04)
        stealth_flag = pkt.protocol == 6 and (
            pkt.tcp_flags == 0                                        # NULL scan
            or pkt.tcp_flags == FIN                                   # FIN scan
            or (pkt.tcp_flags & (FIN | PSH | URG)) == (FIN | PSH | URG)  # XMAS / T7
            or ((pkt.tcp_flags & (SYN | ECE | CWR)) == (SYN | ECE | CWR) and pkt.tcp_options_anom)
            or (pkt.tcp_flags == ACK and pkt.tcp_options_anom)        # ACK map with probe options
            or (pkt.tcp_flags == (FIN | ACK) and st.stealth_hits >= 1)  # Maimon scan paired with prior stealth
        )
        if stealth_flag:
            st.stealth_hits += 1
            st.log_e_fast += 3.2
            st.log_e_slow += 3.2
            if st.stealth_hits >= 2:
                notified = self._notify_coalesced(pkt.src_ip, pkt.ts_ns)
                return Verdict(
                    action="DROP" if self.mode != "shadow" else "OBSERVE",
                    level=3 if self.mode != "shadow" else 1,
                    rule="wall.stealth_os_fingerprint_scan",
                    score=84.0,
                    userspace_notified=notified,
                )

        # 7. Closed-Port Unsolicited Probe Accounting (Dual-Scale Anytime-Valid e-TRW)
        # Note: isolated single stale FIN/ACK from mobile NAT timeout (B05) is ignored unless repeated stealth!
        if pkt.protocol == 6 and (pkt.tcp_flags == (FIN | ACK)) and st.stealth_hits == 0 and st.distinct_port_count == 0:
            return Verdict(action="PASS")

        port_bit = 1 << (siphash24(self._k0 ^ 0x33, self._k1, struct.pack("<H", pkt.dst_port & 0xFFFF)) & 63)
        is_new_port = (st.distinct_ports_mask & port_bit) == 0 and pkt.dst_port != st.last_port
        st.last_port = pkt.dst_port
        is_high_value = pkt.dst_port in HIGH_VALUE_APT_PORTS

        if is_new_port:
            st.distinct_ports_mask |= port_bit
            st.distinct_port_count += 1
            if is_high_value:
                st.high_value_port_count += 1
            # Anti-Credit-Washing (T10): probing >= 2 distinct high-value closed ports wipes benign credit!
            if st.high_value_port_count >= 2:
                st.benign_credit = 0.0

            # SPICE rarity weight: high-value APT/lateral ports carry stronger e-value step
            step = 1.95 if is_high_value else (1.45 if pkt.protocol == 6 else 1.35)
            if is_lan_or_private_ip(pkt.src_ip) and is_high_value:
                step += 0.35  # Compromised LAN lateral movement premium (T05)
            st.log_e_fast += step
            st.log_e_slow += step
        else:
            # Repeated retry to the exact same closed port (B09 service restart twin) adds tiny increment
            st.log_e_fast += 0.15
            st.log_e_slow += 0.10

        # 8. Tier-B Prefix Sketch (/24 IPv4 & /64 IPv6 Coordinated Distributed Sweep — T03)
        prefix_weight = 1.5 if is_high_value else 1.0
        p_mass, p_srcs, p_ports = self._update_prefix_sketch(pkt.src_ip, pkt.dst_port, pkt.ts_ns, prefix_weight)
        prefix_sweep = (p_mass >= 12.0 and p_srcs >= 6 and p_ports >= 6)

        # 9. Anytime-Valid Ville Decision (Dual-Scale: Fast OR Slow OR Prefix Sweep)
        eff_fast = st.log_e_fast - st.benign_credit
        eff_slow = st.log_e_slow - st.benign_credit
        eff_score = max(eff_fast, eff_slow)

        # Single-port retry guard (B09): never trigger scan verdict on a single port with <= 4 retries
        multi_port_confirmed = (st.distinct_port_count >= 3) or (st.high_value_port_count >= 2 and st.stealth_hits >= 1)

        if prefix_sweep and not multi_port_confirmed:
            notified = self._notify_coalesced(extract_prefix_key(pkt.src_ip), pkt.ts_ns)
            if self._deception_enabled and pkt.protocol == 6 and pkt.tcp_flags == SYN and self.mode != "shadow":
                return self._emit_stateless_mirage(pkt, st, "wall.distributed_prefix_sweep", 82.0, notified)
            return Verdict(
                action="DROP" if self.mode != "shadow" else "OBSERVE",
                level=2 if self.mode != "shadow" else 1,
                rule="wall.distributed_prefix_sweep",
                score=82.0,
                userspace_notified=notified,
            )

        if multi_port_confirmed and eff_score >= 4.8:
            # Classify exact rule label (strictly static label — zero PII)
            if is_lan_or_private_ip(pkt.src_ip) and st.high_value_port_count >= 2:
                rule = "wall.lan_lateral_recon"
            elif pkt.protocol == 17:
                rule = "wall.udp_service_recon"
            elif eff_slow > eff_fast + 0.8:
                rule = "wall.slow_apt_recon"
            else:
                rule = "wall.etrw_port_scan"

            score = min(98.0, 50.0 + eff_score * 5.0)
            notified = self._notify_coalesced(pkt.src_ip, pkt.ts_ns)

            # Active Energy-Budgeted Stateless Cryptographic Mirage (M5)
            if self._deception_enabled and pkt.protocol == 6 and pkt.tcp_flags == SYN and self.mode != "shadow":
                return self._emit_stateless_mirage(pkt, st, rule, score, notified)

            # IMPORTANT ANTI-SPOOFING INVARIANT:
            # Never add an IP to hard ban set on unverified SYNs alone! (Only silent DROP / Mirage!)
            return Verdict(
                action="DROP" if self.mode != "shadow" else "OBSERVE",
                level=2 if self.mode != "shadow" else 1,
                rule=rule,
                score=score,
                userspace_notified=notified,
            )

        return Verdict(action="PASS")

    def _emit_stateless_mirage(
        self, pkt: PacketEvent, st: _HostState, rule: str, score: float, notified: bool
    ) -> Verdict:
        """Emit zero-state SipHash SYN-cookie mirage with coherent MTD persona & Wi-Fi energy cap."""
        if not self._consume_mirage_budget(st, pkt.ts_ns):
            # Budget saturated (battery-drain flood DoS defense!) -> graceful silent stealth drop (0 TX!)
            return Verdict(
                action="DROP", level=2, rule=rule, score=score,
                userspace_notified=notified, reply_wire_len=0,
            )
        epoch_b = (pkt.ts_ns // (60 * SEC_NS)) & 0x1F
        persona = self._select_persona(pkt.src_ip, epoch_b)
        isn = self._compute_mirage_isn(pkt, epoch_b, persona["id"])
        # Strict anti-amplification invariant: reply_wire_len <= req.wire_len (60B minimal SYN-ACK)
        reply_len = min(60, pkt.wire_len) if pkt.wire_len >= 54 else 0
        if reply_len == 0:
            return Verdict(action="DROP", level=2, rule=rule, score=score, userspace_notified=notified)
        self._record_wifi_tx(pkt.ts_ns)
        return Verdict(
            action="MIRAGE_SYNACK",
            level=2,
            rule=rule,
            score=score,
            reply_wire_len=reply_len,
            reply_isn=isn,
            reply_window=16,  # Tiny window -> transitions to win=0 ZWP micro-tarpit upon verified ACK!
            persona_id=persona["id"],
            persona_ttl=persona["ttl"],
            userspace_notified=notified,
            tarpit_delay_factor=14.0,
        )


# ---------------------------------------------------------------------------
# M5: HearthWall v2 Full Synthesis (e-TRW-Sketch + EB-Mirage + Coherent MTD)
# ---------------------------------------------------------------------------
class M5HearthWallV2EBMirage(M4DualScaleETRW):
    """Full HearthWall v2: Dual-Scale e-TRW-Sketch + Tier-C Service Guard + EB-Mirage MTD."""

    name = "M5_HEARTHWALL_V2_EB_MIRAGE"

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._deception_enabled = True


# ---------------------------------------------------------------------------
# M5b: HearthWall v2-Opt (H7 — Finite-Challenge EB-Mirage + 16 KiB Shadow Sketch
#      + Kirsch-Mitzenmacher Double-Hashing + Zero-Parse Tier-00 Fast-Path)
# ---------------------------------------------------------------------------
def _fast_prefix_and_scope(ip_str: str) -> tuple[bool, bytes, bool]:
    """Fast O(1) IPv4/IPv6 validator, /24 or /64 prefix extractor & private/LAN classifier."""
    if not ip_str:
        return False, b"", False
    if "." in ip_str and ":" not in ip_str:
        parts = ip_str.split(".")
        if len(parts) != 4:
            return False, b"", False
        try:
            a, b, c, d = int(parts[0]), int(parts[1]), int(parts[2]), int(parts[3])
        except ValueError:
            return False, b"", False
        if not (0 <= a <= 255 and 0 <= b <= 255 and 0 <= c <= 255 and 0 <= d <= 255):
            return False, b"", False
        priv = (
            a == 10
            or (a == 172 and 16 <= b <= 31)
            or (a == 192 and b == 168)
            or (a == 169 and b == 254)
            or (224 <= a <= 239)
        )
        return True, bytes((4, a, b, c)), priv
    if ":" in ip_str:
        try:
            packed = ipaddress.IPv6Address(ip_str).packed
        except ValueError:
            return False, b"", False
        b0, b1 = packed[0], packed[1]
        priv = (
            (b0 & 0xFE) == 0xFC                         # fc00::/7 ULA
            or (b0 == 0xFE and (b1 & 0xC0) == 0x80)     # fe80::/10 link-local
            or b0 == 0xFF                               # ff00::/8 multicast
        )
        return True, b"\x06" + packed[:8], priv
    return False, b"", False


@dataclass
class _ShadowCell:
    mass: float = 0.0
    last_ns: int = 0
    port_fp: int = 0
    hits: int = 0


class M5bHearthWallV2Opt(M5HearthWallV2EBMirage):
    """H7: Finite-Challenge EB-Mirage + 16 KiB Pre-SLRU Shadow Sketch + Double-Hashing."""

    name = "M5b_HEARTHWALL_V2_OPT"
    SHADOW_COLS = 2_048
    K_CHALLENGE_BATTERY = 3          # Max unverified mirage SYN-ACKs per peer per 10-min backoff
    MIRAGE_BACKOFF_NS = 600 * SEC_NS

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._hash_key = struct.pack("<QQ", self._k0, self._k1)
        # 2x2048 compact shadow cells (~16 KiB packed) -> zero eviction under 50k+ spoof flood!
        self._shadow_r0: list[_ShadowCell] = [_ShadowCell() for _ in range(self.SHADOW_COLS)]
        self._shadow_r1: list[_ShadowCell] = [_ShadowCell() for _ in range(self.SHADOW_COLS)]
        self._ip_cache: dict[str, tuple[bool, bytes, bool]] = {}
        self._peer_epoch_tx: dict[str, tuple[int, int]] = {}  # ip -> (window_start_ns, count)

    def reset(self) -> None:
        super().reset()
        for row in (self._shadow_r0, self._shadow_r1):
            for cell in row:
                cell.mass = 0.0
                cell.last_ns = 0
                cell.port_fp = 0
                cell.hits = 0
        self._ip_cache.clear()
        self._peer_epoch_tx.clear()

    def memory_kib(self) -> float:
        # 416 KiB (M5) + 16 KiB (2x2048 packed Pre-SLRU shadow sketch) = 432 KiB <= 512 KiB!
        return 432.0

    def _fast_hash64(self, tag: bytes, data: bytes) -> int:
        # C-accelerated keyed BLAKE2b-64 inside stdlib (Kirsch-Mitzenmacher pair source)
        h = hashlib.blake2b(tag + data, digest_size=8, key=self._hash_key).digest()
        return int.from_bytes(h, "little")

    def _parse_ip(self, ip_str: str) -> tuple[bool, bytes, bool]:
        cached = self._ip_cache.get(ip_str)
        if cached is not None:
            return cached
        res = _fast_prefix_and_scope(ip_str)
        if len(self._ip_cache) >= 2048:
            self._ip_cache.clear()
        self._ip_cache[ip_str] = res
        return res

    def _query_and_update_shadow(
        self, src_bytes: bytes, dst_port: int, ts_ns: int, step: float
    ) -> tuple[float, int, bool]:
        """Update 16 KiB 2x2048 decaying host shadow sketch; return prior (mass, hits, port_changed)."""
        hv = self._fast_hash64(b"S", src_bytes)
        idx0 = hv & (self.SHADOW_COLS - 1)
        idx1 = (hv >> 16) & (self.SHADOW_COLS - 1)
        pfp = ((dst_port * 2654435761) >> 16) & 0xFFFF
        if pfp == 0:
            pfp = 1

        prior_mass = float("inf")
        prior_hits = 64
        port_changed = True
        for cell in (self._shadow_r0[idx0], self._shadow_r1[idx1]):
            if cell.last_ns > 0 and ts_ns > cell.last_ns:
                dt_s = (ts_ns - cell.last_ns) / SEC_NS
                cell.mass *= math.pow(0.5, dt_s / self.TAU_SLOW_S)
                if dt_s > 43_200.0:
                    cell.hits = 0
                    cell.port_fp = 0
            prior_mass = min(prior_mass, cell.mass)
            prior_hits = min(prior_hits, cell.hits)
            if cell.port_fp == pfp:
                port_changed = False
            # Update cell
            cell.last_ns = max(cell.last_ns, ts_ns)
            if cell.port_fp != pfp:
                cell.mass = min(30.0, cell.mass + step)
                cell.hits = min(63, cell.hits + 1)
                cell.port_fp = pfp
            else:
                cell.mass = min(30.0, cell.mass + 0.10)
        return prior_mass, prior_hits, port_changed

    def _update_prefix_sketch_fast(
        self, prefix_bytes: bytes, src_bytes: bytes, dst_port: int, ts_ns: int, weight: float
    ) -> tuple[float, int, int]:
        """Kirsch-Mitzenmacher double-hashed 4x1024 decaying prefix sketch (1 keyed hash instead of 6)."""
        ph = self._fast_hash64(b"P", prefix_bytes)
        h1 = ph & (self.SKETCH_COLS - 1)
        h2 = ((ph >> 16) & (self.SKETCH_COLS - 1)) | 1  # odd step for full period
        sh = self._fast_hash64(b"H", src_bytes)
        src_bit = 1 << (sh & 63)
        port_bit = 1 << (((dst_port * 40503) >> 10) & 63)

        min_mass = float("inf")
        min_src_card = 64
        min_port_card = 64
        col = h1
        mask = self.SKETCH_COLS - 1
        for r in range(self.SKETCH_ROWS):
            cell = self._prefix_sketch[r][col]
            col = (col + h2) & mask
            if cell.last_ns > 0 and ts_ns > cell.last_ns:
                dt_s = (ts_ns - cell.last_ns) / SEC_NS
                cell.decayed_mass *= math.pow(0.5, dt_s / self.TAU_PREFIX_S)
                if dt_s > 3_600.0:
                    cell.src_mask = 0
                    cell.port_mask = 0
            cell.last_ns = max(cell.last_ns, ts_ns)
            cell.decayed_mass = min(200.0, cell.decayed_mass + weight)
            cell.src_mask |= src_bit
            cell.port_mask |= port_bit
            if cell.decayed_mass < min_mass:
                min_mass = cell.decayed_mass
            sc = cell.src_mask.bit_count()
            pc = cell.port_mask.bit_count()
            if sc < min_src_card:
                min_src_card = sc
            if pc < min_port_card:
                min_port_card = pc
        return min_mass, min_src_card, min_port_card

    def _consume_mirage_budget(self, st: _HostState, ts_ns: int, *, src_ip: str = "", verified_zwp: bool = False) -> bool:
        """Finite-Challenge Exponential-Backoff EB-Mirage TX budget (defeats Wi-Fi tail DoS!)."""
        # On battery: emit at most K_CHALLENGE_BATTERY (3) unverified mirage SYN-ACKs per peer per 10-min epoch!
        if self.battery_mode and not verified_zwp and src_ip:
            win_start, cnt = self._peer_epoch_tx.get(src_ip, (0, 0))
            if win_start == 0 or ts_ns - win_start >= self.MIRAGE_BACKOFF_NS:
                win_start, cnt = ts_ns, 0
            if cnt >= self.K_CHALLENGE_BATTERY:
                return False  # Silent Stealth Drop (0 Wi-Fi TX tail energy!)
            if not super()._consume_mirage_budget(st, ts_ns):
                return False
            if len(self._peer_epoch_tx) >= 2048:
                self._peer_epoch_tx.clear()
            self._peer_epoch_tx[src_ip] = (win_start, cnt + 1)
            return True
        return super()._consume_mirage_budget(st, ts_ns)

    def _emit_stateless_mirage(
        self, pkt: PacketEvent, st: _HostState, rule: str, score: float, notified: bool
    ) -> Verdict:
        if not self._consume_mirage_budget(st, pkt.ts_ns, src_ip=pkt.src_ip, verified_zwp=False):
            return Verdict(
                action="DROP", level=2, rule=rule, score=score,
                userspace_notified=notified, reply_wire_len=0,
            )
        epoch_b = (pkt.ts_ns // (60 * SEC_NS)) & 0x1F
        persona = self._select_persona(pkt.src_ip, epoch_b)
        isn = self._compute_mirage_isn(pkt, epoch_b, persona["id"])
        reply_len = min(60, pkt.wire_len) if pkt.wire_len >= 54 else 0
        if reply_len == 0:
            return Verdict(action="DROP", level=2, rule=rule, score=score, userspace_notified=notified)
        self._record_wifi_tx(pkt.ts_ns)
        return Verdict(
            action="MIRAGE_SYNACK",
            level=2,
            rule=rule,
            score=score,
            reply_wire_len=reply_len,
            reply_isn=isn,
            reply_window=16,
            persona_id=persona["id"],
            persona_ttl=persona["ttl"],
            userspace_notified=notified,
            tarpit_delay_factor=14.0,
        )

    def process(self, pkt: PacketEvent) -> Verdict:
        self.energy.total_packets += 1

        # 0. Tier-00 Zero-Parse Fast-Path Bypass (mirrors kernel XDP/conntrack — ~50ns in C/Rust!)
        if self.mode == "off":
            self.energy.fastpath_bypassed_packets += 1
            return Verdict(action="PASS", fastpath_bypassed=True)
        if pkt.is_loopback or pkt.is_container_bridge:
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 32
            return Verdict(action="PASS", fastpath_bypassed=True)

        proto = pkt.protocol
        dport = pkt.dst_port
        is_open_tcp = proto == 6 and dport in self.open_tcp
        is_open_udp = proto == 17 and dport in self.open_udp

        if pkt.established:
            # Only inspect open TCP flows carrying an opening preview payload
            if not (is_open_tcp and pkt.payload_preview):
                self.energy.fastpath_bypassed_packets += 1
                self.energy.sram_bytes_read_write += 48
                return Verdict(action="PASS", fastpath_bypassed=True)
            low_p = pkt.payload_preview.lower()
            if not (
                any(pat in low_p for pat in CVE_PROBE_PATTERNS)
                or pkt.payload_preview.startswith(b"SSH-")
                or (pkt.ja4 and "scanner" in pkt.ja4.lower())
            ):
                self.energy.fastpath_bypassed_packets += 1
                self.energy.sram_bytes_read_write += 48
                return Verdict(action="PASS", fastpath_bypassed=True)

        if pkt.outbound_tuple_match:
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 48
            return Verdict(action="PASS", fastpath_bypassed=True)

        # ARP pinned-neighbor check
        if proto == 0 and pkt.arp_sender_ip:
            expected = self.pinned_neighbors.get(pkt.arp_sender_ip)
            if expected and pkt.src_mac.lower() != expected.lower():
                notified = self._notify_coalesced(pkt.src_ip or "arp", pkt.ts_ns)
                return Verdict(action="DROP", level=3, rule="wall.neighbor_conflict", score=82.0, userspace_notified=notified)
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 48
            return Verdict(action="PASS", fastpath_bypassed=True)

        # Fast cached IP validation & /24 or /64 prefix extraction
        ok_src, prefix_bytes, is_lan = self._parse_ip(pkt.src_ip)
        ok_dst, _, _ = self._parse_ip(pkt.dst_ip)
        if not ok_src or not ok_dst:
            return Verdict(action="DROP", level=1, rule="wall.malformed_addr")

        # RFC 4890 essential ICMP / NDP
        if proto in (1, 58):
            if proto == 58 and pkt.ndp_type in (134, 135, 136, 137):
                expected = self.pinned_neighbors.get(pkt.src_ip)
                if expected and pkt.src_mac.lower() != expected.lower():
                    notified = self._notify_coalesced(pkt.src_ip, pkt.ts_ns)
                    return Verdict(action="DROP", level=3, rule="wall.ndp_neighbor_conflict", score=82.0, userspace_notified=notified)
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 48
            return Verdict(action="PASS", fastpath_bypassed=True)

        # Inline Protocol Normalization
        flags = pkt.tcp_flags
        illegal_tcp = proto == 6 and (
            ((flags & SYN) and (flags & (FIN | RST)))
            or ((flags & FIN) and (flags & RST))
        )
        if pkt.ipv6_rh0 or pkt.ipv6_ext_headers > 6 or pkt.ipv4_mapped_v6 or pkt.tiny_fragment or illegal_tcp:
            self.energy.sram_bytes_read_write += 96
            notified = self._notify_coalesced(pkt.src_ip, pkt.ts_ns)
            return Verdict(
                action="DROP" if self.mode != "shadow" else "OBSERVE",
                level=3 if self.mode != "shadow" else 1,
                rule="wall.normalization_evasion_drop",
                score=85.0,
                userspace_notified=notified,
            )

        if pkt.src_ip in self.protected_ips:
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 48
            return Verdict(action="PASS", fastpath_bypassed=True)

        if proto == 17 and dport in BENIGN_LAN_DISCOVERY_PORTS and is_lan:
            self.energy.fastpath_bypassed_packets += 1
            self.energy.sram_bytes_read_write += 48
            return Verdict(action="PASS", fastpath_bypassed=True)

        # Tier-A Host State lookup (with Pre-SLRU Shadow Sketch restoration on eviction!)
        self.energy.sram_bytes_read_write += 144
        in_protected = pkt.src_ip in self._protected_lru
        in_probation = pkt.src_ip in self._probation_lru
        st, _ = self._get_or_admit_host(pkt.src_ip, pkt.ts_ns)
        self._decay_host(st, pkt.ts_ns)
        st.total_probes += 1

        # Tier-C Exposed Open-Service Guard
        if is_open_tcp or is_open_udp:
            svc_verdict = self._inspect_open_service(pkt, st)
            if svc_verdict is not None:
                if self.mode == "shadow":
                    svc_verdict.action = "OBSERVE"
                    svc_verdict.level = 1
                else:
                    svc_verdict.userspace_notified = self._notify_coalesced(pkt.src_ip, pkt.ts_ns)
                return svc_verdict
            return Verdict(action="PASS")

        # Stateless Cryptographic Mirage Handshake Verification (ACK / Payload on Closed Port)
        if proto == 6 and not (flags & SYN) and (flags & ACK):
            verified, persona_id = self._verify_mirage_ack(pkt)
            if verified:
                st.mirage_verified = True
                st.log_e_fast = max(st.log_e_fast, 9.0)
                st.log_e_slow = max(st.log_e_slow, 9.0)
                self._banned_ips.add(pkt.src_ip)
                notified = self._notify_coalesced(pkt.src_ip, pkt.ts_ns)
                rule = "wall.mirage_exploit_capture" if pkt.payload_len > 0 else "wall.mirage_handshake_verified"
                reply_len = 0
                if self.mode != "shadow" and self._consume_mirage_budget(st, pkt.ts_ns, src_ip=pkt.src_ip, verified_zwp=True):
                    reply_len = min(54, max(pkt.wire_len, 54)) if pkt.wire_len >= 54 else 0
                    if reply_len > 0:
                        self._record_wifi_tx(pkt.ts_ns)
                return Verdict(
                    action="TARPIT_ZWP" if self.mode != "shadow" else "OBSERVE",
                    level=3 if self.mode != "shadow" else 1,
                    rule=rule,
                    score=96.0 if pkt.payload_len > 0 else 88.0,
                    reply_wire_len=reply_len,
                    reply_window=0,
                    persona_id=persona_id,
                    mirage_verified=True,
                    banned_ip_attempted=pkt.src_ip,
                    userspace_notified=notified,
                    tarpit_delay_factor=18.0,
                )

        # Stealth TCP Flag & OS Fingerprinting
        stealth_flag = proto == 6 and (
            flags == 0
            or flags == FIN
            or (flags & (FIN | PSH | URG)) == (FIN | PSH | URG)
            or ((flags & (SYN | ECE | CWR)) == (SYN | ECE | CWR) and pkt.tcp_options_anom)
            or (flags == ACK and pkt.tcp_options_anom)
            or (flags == (FIN | ACK) and st.stealth_hits >= 1)
        )
        if stealth_flag:
            st.stealth_hits += 1
            st.log_e_fast += 3.2
            st.log_e_slow += 3.2
            if st.stealth_hits >= 2:
                notified = self._notify_coalesced(pkt.src_ip, pkt.ts_ns)
                return Verdict(
                    action="DROP" if self.mode != "shadow" else "OBSERVE",
                    level=3 if self.mode != "shadow" else 1,
                    rule="wall.stealth_os_fingerprint_scan",
                    score=84.0,
                    userspace_notified=notified,
                )

        # Isolated single stale FIN/ACK mobile wakeup grace
        if proto == 6 and flags == (FIN | ACK) and st.stealth_hits == 0 and st.distinct_port_count == 0:
            return Verdict(action="PASS")

        # Update Tier-A0 16 KiB Pre-SLRU Shadow Sketch (immune to 50k-IP eviction floods!)
        src_bytes = pkt.src_ip.encode("ascii", errors="ignore")
        is_high_value = dport in HIGH_VALUE_APT_PORTS
        step = 1.95 if is_high_value else (1.45 if proto == 6 else 1.35)
        if is_lan and is_high_value:
            step += 0.35

        prior_smass, prior_shits, shadow_port_changed = self._query_and_update_shadow(src_bytes, dport, pkt.ts_ns, step)
        if (not in_protected and not in_probation) and prior_smass >= 1.0 and prior_shits >= 1 and shadow_port_changed:
            # Restored from shadow sketch after probation eviction! Promote directly to protected SLRU!
            if pkt.src_ip in self._probation_lru:
                del self._probation_lru[pkt.src_ip]
            if len(self._protected_lru) >= self.PROTECTED_CAP:
                self._protected_lru.popitem(last=False)
            self._protected_lru[pkt.src_ip] = st
            st.log_e_slow = max(st.log_e_slow, prior_smass)
            st.distinct_port_count = max(st.distinct_port_count, prior_shits)

        port_bit = 1 << (((dport * 40503) >> 10) & 63)
        is_new_port = (st.distinct_ports_mask & port_bit) == 0 and dport != st.last_port
        st.last_port = dport

        if is_new_port:
            st.distinct_ports_mask |= port_bit
            st.distinct_port_count += 1
            if is_high_value:
                st.high_value_port_count += 1
            if st.high_value_port_count >= 2:
                st.benign_credit = 0.0
            st.log_e_fast += step
            st.log_e_slow += step
        else:
            st.log_e_fast += 0.15
            st.log_e_slow += 0.10

        # Tier-B Kirsch-Mitzenmacher Double-Hashed Prefix Sketch
        prefix_weight = 1.5 if is_high_value else 1.0
        p_mass, p_srcs, p_ports = self._update_prefix_sketch_fast(prefix_bytes, src_bytes, dport, pkt.ts_ns, prefix_weight)
        prefix_sweep = (p_mass >= 12.0 and p_srcs >= 6 and p_ports >= 6)

        eff_fast = st.log_e_fast - st.benign_credit
        eff_slow = st.log_e_slow - st.benign_credit
        eff_score = max(eff_fast, eff_slow)
        multi_port_confirmed = (st.distinct_port_count >= 3) or (st.high_value_port_count >= 2 and st.stealth_hits >= 1)

        if prefix_sweep and not multi_port_confirmed:
            notified = self._notify_coalesced(prefix_bytes.hex(), pkt.ts_ns)
            if proto == 6 and flags == SYN and self.mode != "shadow":
                return self._emit_stateless_mirage(pkt, st, "wall.distributed_prefix_sweep", 82.0, notified)
            return Verdict(
                action="DROP" if self.mode != "shadow" else "OBSERVE",
                level=2 if self.mode != "shadow" else 1,
                rule="wall.distributed_prefix_sweep",
                score=82.0,
                userspace_notified=notified,
            )

        if multi_port_confirmed and eff_score >= 4.8:
            if is_lan and st.high_value_port_count >= 2:
                rule = "wall.lan_lateral_recon"
            elif proto == 17:
                rule = "wall.udp_service_recon"
            elif eff_slow > eff_fast + 0.8:
                rule = "wall.slow_apt_recon"
            else:
                rule = "wall.etrw_port_scan"

            score = min(98.0, 50.0 + eff_score * 5.0)
            notified = self._notify_coalesced(pkt.src_ip, pkt.ts_ns)
            if proto == 6 and flags == SYN and self.mode != "shadow":
                return self._emit_stateless_mirage(pkt, st, rule, score, notified)
            return Verdict(
                action="DROP" if self.mode != "shadow" else "OBSERVE",
                level=2 if self.mode != "shadow" else 1,
                rule=rule,
                score=score,
                userspace_notified=notified,
            )

        return Verdict(action="PASS")


ARCHITECTURES: dict[str, type[BaseFirewall]] = {
    "M0": M0HearthWallV1Baseline,
    "M1": M1NaiveUserspaceIPS,
    "M2": M2StaticRateLimitNaiveTarpit,
    "M3": M3SingleScaleFastTRW,
    "M4": M4DualScaleETRW,
    "M5": M5HearthWallV2EBMirage,
    "M5b": M5bHearthWallV2Opt,
}
