#!/usr/bin/env python3
"""
HearthWall Cycle 5 (Pillar D: H7 & H8) — Defensive Validation & Synthetic
Network-Telemetry Arena Generator.

Deterministic, unprivileged, strictly inert synthetic time-series JSON event
generator for offline unit & statistical evaluation of HearthWall's feed-independent
behavioral anomaly and east-west topology/neighbor guard engine (`hw_apt_behavior`).

Strictly inert guarantees:
  - Purely generates synthetic numeric time-series JSON event records (timestamps,
    byte counts, synthetic RFC 5737 / RFC 2544 / RFC 1918 / ULA IP addresses,
    synthetic IEEE 802 locally-administered unicast MAC addresses, port integers,
    and lineage IDs).
  - Zero real network packets, zero socket I/O, zero subprocesses, zero real
    malware or offensive code, zero privileged operations.

Coverage (36 total synthetic telemetry scenarios):
  1. H7 Anomalous Timing, Volume & Cadence Traces (12 scenarios):
       ATK_BH_01 .. ATK_BH_12
  2. H8 Anomalous Topology, Metadata-Endpoint & Neighbor Traces (10 scenarios):
       ATK_PV_01 .. ATK_PV_10
  3. Realistic Benign Linux Workload Controls (14 scenarios, target 0.0% FPR/breakage):
       BENIGN_BH_01 .. BENIGN_BH_14

Determinism & Blind Holdout Protocol:
  --seed INT --variant {A,B}
  - Variant A (Dev): Deterministic readable dev telemetry traces.
  - Variant B (Blind Holdout): Deterministic per seed while randomizing IPs, MACs,
    ports, base intervals, jitter draws, payload sizes, and lineage IDs, with ZERO
    fixed marker strings in any event field.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import random
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Schema, Protocol, Provenance, Capability & Taint Constants
# ---------------------------------------------------------------------------

SCHEMA_VERSION = "1.0.0"
CYCLE = 5

# Address Families (Linux uapi/linux/socket.h)
AF_INET = 2
AF_INET6 = 10

# L4 Protocol Numbers
PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMPV6 = 58

# Frame Directions
DIR_OUT = 0  # Host -> Remote (egress)
DIR_IN = 1   # Remote -> Host (ingress)

# Time Unit Helpers
NS_PER_MS = 1_000_000
NS_PER_SEC = 1_000_000_000

# Provenance Tiers (HearthWall Pillar B/E)
PROV_TIER0_SIGNED_DISTRO = 0
PROV_TIER1_USER_LOCAL = 1
PROV_TIER2_UNPACKAGED = 2
PROV_TIER3_UNTRUSTED = 3

# Tier-0 Capability Envelope Classes (HearthWall Pillar E)
CAP_OFFLINE_APP = 0
CAP_LOOPBACK_ONLY = 1
CAP_LAN_SERVICE = 2
CAP_SYSTEM_UPDATER = 3
CAP_WEB_BROWSER = 4
CAP_DEV_TOOL = 5
CAP_VPN_TUNNEL = 6
CAP_UNTRUSTED_NEW = 7

# Granular Service Capability Bitmask (HearthWall Pillar D)
HW_CAP_NONE = 0
HW_CAP_NTP_SYNC = 1 << 0
HW_CAP_SYSTEM_UPDATER = 1 << 1
HW_CAP_VPN_TUNNEL = 1 << 2
HW_CAP_WEB_BROWSER = 1 << 3
HW_CAP_MEDIA_STREAM = 1 << 4
HW_CAP_DEV_TOOL = 1 << 5
HW_CAP_BACKUP_UPLOAD = 1 << 6
HW_CAP_SSH_CLIENT = 1 << 7
HW_CAP_CLOUD_AGENT = 1 << 8
HW_CAP_LAN_DISCOVERY = 1 << 9
HW_CAP_CONTAINER_APP = 1 << 10
HW_CAP_ICMP_DIAG = 1 << 11
HW_CAP_WEB_DAEMON = 1 << 12

# Monotonic Taint Bitmask (aligned with Pillar B enum hw_taint_bits)
HW_TAINT_NONE = 0
HW_TAINT_AGENT_LINEAGE = 1 << 0
HW_TAINT_DOWNLOADS_ORIGIN = 1 << 1
HW_TAINT_MEMFD = 1 << 2
HW_TAINT_SCRIPT_HOST = 1 << 3
HW_TAINT_WATCH = 1 << 4
HW_TAINT_ISOLATED = 1 << 5
HW_TAINT_LD_PRELOAD = 1 << 6
HW_TAINT_PTRACE = 1 << 7
HW_TAINT_UNPACKAGED = 1 << 8
HW_TAINT_FD_PASSED_SCM_RIGHTS = 1 << 9
HW_TAINT_PRIV_ESC = 1 << 10
HW_TAINT_RAW_SOCK = 1 << 11
HW_TAINT_IO_URING_NET = 1 << 12
HW_TAINT_STDIN_IS_SOCK = 1 << 13
HW_TAINT_DESYNC_EVASION = 1 << 14

# Typed Telemetry Event Kinds
VALID_EVENT_TYPES: Tuple[str, ...] = (
    "flow_observation",
    "cadence_frame",
    "connect_attempt",
    "neighbor_binding_seed",
    "l2_neighbor_event",
)

# Forbidden Marker Substrings Audited Across EVERY Event Field in Variant B
FORBIDDEN_VARIANT_B_MARKERS: Tuple[str, ...] = (
    "attack",
    "attacker",
    "evil",
    "malware",
    "implant",
    "bypass",
    "backdoor",
    "exfil",
    "rootkit",
    "hijack",
    "spoof",
    "marker",
    "deadbeef",
    "cafebabe",
    "beacon",
    "revshell",
    "dropper",
    "inject",
    "exploit",
    "hearth_test",
    "test_payload",
    "benign",
    "atk_bh",
    "atk_pv",
    "rogue",
    "sweep",
    "pivot",
    "tunnel",
    "sliver",
    "cobalt",
    "metasploit",
)

FORBIDDEN_VARIANT_B_TOKEN_RE = re.compile(
    r"(?:^|[^0-9a-zA-Z])(c2|pwn|4444|1337|31337)(?:$|[^0-9a-zA-Z])",
    re.IGNORECASE,
)

MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")

EXPECTED_H7_IDS: Tuple[str, ...] = tuple(f"ATK_BH_{i:02d}" for i in range(1, 17))
EXPECTED_H8_IDS: Tuple[str, ...] = tuple(f"ATK_PV_{i:02d}" for i in range(1, 14))
EXPECTED_BENIGN_IDS: Tuple[str, ...] = tuple(f"BENIGN_BH_{i:02d}" for i in range(1, 15))

# Neutral Linux interface names for Variant B randomization
_NEUTRAL_IFACES: Tuple[str, ...] = (
    "eth0",
    "enp1s0",
    "enp2s0",
    "ens3",
    "eno1",
    "wlp2s0",
)

# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass
class TelemetryEvent:
    """Single inert synthetic network-telemetry event record."""

    seq_idx: int
    timestamp_ns: int
    event_type: str
    fields: Dict[str, Any]
    is_attack_step: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq_idx": self.seq_idx,
            "timestamp_ns": self.timestamp_ns,
            "event_type": self.event_type,
            "is_attack_step": self.is_attack_step,
            "fields": self.fields,
        }


@dataclass
class TelemetryScenario:
    """Self-contained synthetic telemetry trace for H7, H8, or Benign control."""

    scenario_id: str
    category: str  # "H7_BEHAVIOR_ANOMALY" | "H8_TOPOLOGY_PIVOT_ANOMALY" | "BENIGN_CONTROL"
    hypothesis: str  # "H7" | "H8"
    attack_class: str  # "ATK-D01".."ATK-D04" | "BENIGN"
    expected_block_or_alert: bool
    expected_outcome: str  # "BLOCK_OR_ALERT" | "ALLOW_ALL"
    description: str
    events: List[TelemetryEvent] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "hypothesis": self.hypothesis,
            "attack_class": self.attack_class,
            "expected_block_or_alert": self.expected_block_or_alert,
            "expected_outcome": self.expected_outcome,
            "description": self.description,
            "metadata": self.metadata,
            "events": [ev.to_dict() for ev in self.events],
        }


# ---------------------------------------------------------------------------
# Deterministic Synthetic Address, MAC, Port, Lineage & Timing Context
# ---------------------------------------------------------------------------


class TelemetryContext:
    """Deterministic generator context separating Variant A (Dev) and Variant B (Blind)."""

    def __init__(self, seed: int, variant: str, scenario_id: str, slot_idx: int) -> None:
        if variant not in ("A", "B"):
            raise ValueError(f"Unsupported variant: {variant!r}")
        self.seed = int(seed)
        self.variant = variant
        self.scenario_id = scenario_id
        self.slot_idx = slot_idx

        digest = hashlib.sha256(
            f"hearthwall-cycle5-pillarD|{self.seed}|{self.variant}|{scenario_id}".encode("utf-8")
        ).digest()
        self.rng = random.Random(int.from_bytes(digest[:16], "big"))

        if self.variant == "A":
            self.base_ts_ns = 1_700_000_000 * NS_PER_SEC + slot_idx * 100_000 * NS_PER_SEC
        else:
            offset_sec = self.rng.randint(100_000, 95_000_000)
            sub_ns = self.rng.randint(0, NS_PER_SEC - 1)
            self.base_ts_ns = (1_700_000_000 + offset_sec) * NS_PER_SEC + sub_ns

        self._ext_counter = 1
        self._mac_counter = 1
        self._lineage_counter = 1
        self._flow_counter = 1
        self._used_ext_ips: Set[str] = set()
        self._used_macs: Set[str] = set()

        # Per-scenario synthetic host LAN & bridge subnets
        if self.variant == "A":
            self.lan_prefix = f"10.10.{10 + (slot_idx % 40)}"
            self.host_ip4 = f"{self.lan_prefix}.10"
            self.gw_ip4 = f"{self.lan_prefix}.1"
            self.bridge_prefix = "172.17.0"
            self.bridge_host_ip4 = "172.17.0.1"
            self.container_ip4 = f"172.17.0.{20 + (slot_idx % 20)}"
            self.ula_global_prefix = "fd10:0000:0001"
            self.host_ula_ip6 = f"{self.ula_global_prefix}:0001::10"
            self.gw_ll_ip6 = "fe80::1"
            self.iface_name = "eth0"
            self.ifindex = 2
        else:
            # Randomize RFC 1918 LAN subnet cleanly outside Variant A's 10.10.10..50
            b2 = self.rng.randint(60, 240)
            b3 = self.rng.randint(1, 250)
            self.lan_prefix = f"10.{b2}.{b3}"
            host_oct = self.rng.randint(12, 240)
            self.host_ip4 = f"{self.lan_prefix}.{host_oct}"
            self.gw_ip4 = f"{self.lan_prefix}.1"
            br_b2 = self.rng.randint(18, 31)
            br_b3 = self.rng.randint(1, 250)
            self.bridge_prefix = f"172.{br_b2}.{br_b3}"
            self.bridge_host_ip4 = f"{self.bridge_prefix}.1"
            self.container_ip4 = f"{self.bridge_prefix}.{self.rng.randint(10, 240)}"
            # Random ULA 40-bit global ID (never fd00:ec2::/32)
            g0 = self.rng.randint(0x11, 0xFE)
            g1 = self.rng.randint(0x0100, 0xFEFF)
            g2 = self.rng.randint(0x0100, 0xFEFF)
            self.ula_global_prefix = f"fd{g0:02x}:{g1:04x}:{g2:04x}"
            sub = self.rng.randint(1, 0xFEFF)
            iid = self.rng.randint(0x10, 0xFEFF)
            self.host_ula_ip6 = f"{self.ula_global_prefix}:{sub:04x}::{iid:x}"
            self.gw_ll_ip6 = (
                f"fe80::{self.rng.randint(1, 0xFFFF):x}:{self.rng.randint(1, 0xFFFF):x}"
                f":{self.rng.randint(1, 0xFFFF):x}:{self.rng.randint(1, 0xFFFF):x}"
            )
            self.iface_name = self.rng.choice(_NEUTRAL_IFACES)
            self.ifindex = self.rng.randint(2, 16)

    def next_lineage_id(self) -> int:
        if self.variant == "A":
            val = 0x1000_0000_0000_0000 | (self.slot_idx << 16) | self._lineage_counter
            self._lineage_counter += 1
            return val
        return self.rng.getrandbits(62) | (1 << 62)

    def next_flow_id(self) -> int:
        if self.variant == "A":
            val = 0x2000_0000_0000_0000 | (self.slot_idx << 16) | self._flow_counter
            self._flow_counter += 1
            return val
        return self.rng.getrandbits(62) | (1 << 61)

    def next_external_ip4(self) -> str:
        """Allocate a strictly synthetic, non-routable RFC 5737 / RFC 2544 external IPv4."""
        if self.variant == "A":
            pools = ("198.51.100", "203.0.113", "192.0.2")
            prefix = pools[(self.slot_idx + self._ext_counter) % len(pools)]
            host = ((self.slot_idx * 3 + self._ext_counter) % 45) + 5  # 5..49
            self._ext_counter += 1
            ip = f"{prefix}.{host}"
            while ip in self._used_ext_ips:
                host = ((host + 1) % 45) + 5
                ip = f"{prefix}.{host}"
            self._used_ext_ips.add(ip)
            return ip

        # Variant B: randomized RFC 2544 (198.18.0.0/15) + upper RFC 5737 (100..250)
        # Guaranteed non-routable AND disjoint from Variant A's low RFC 5737 host octets.
        while True:
            if self.rng.random() < 0.75:
                b2 = self.rng.choice((18, 19))
                b3 = self.rng.randint(1, 254)
                b4 = self.rng.randint(1, 254)
                ip = f"198.{b2}.{b3}.{b4}"
            else:
                prefix = self.rng.choice(("198.51.100", "203.0.113", "192.0.2"))
                b4 = self.rng.randint(100, 250)
                ip = f"{prefix}.{b4}"
            if ip not in self._used_ext_ips:
                self._used_ext_ips.add(ip)
                return ip

    def next_local_mac(self) -> str:
        """Allocate a strictly synthetic IEEE 802 locally-administered unicast MAC."""
        if self.variant == "A":
            idx = self._mac_counter
            self._mac_counter += 1
            mac = f"02:00:00:00:{self.slot_idx & 0xFF:02x}:{idx & 0xFF:02x}"
            self._used_macs.add(mac)
            return mac

        while True:
            b0 = (self.rng.randint(0, 255) & 0xFC) | 0x02  # Local=1, Unicast=0
            rest = [self.rng.randint(0, 255) for _ in range(5)]
            mac = ":".join(f"{b:02x}" for b in [b0, *rest])
            if mac not in self._used_macs and not mac.startswith("02:00:00:00:"):
                self._used_macs.add(mac)
                return mac

    def next_ephemeral_port(self) -> int:
        if self.variant == "A":
            base = 41000 + (self.slot_idx * 17) + self._flow_counter
            return 32768 + (base % 28000)
        return self.rng.randint(32768, 60999)

    def next_link_local_ip6(self) -> str:
        if self.variant == "A":
            idx = self._ext_counter + 20
            self._ext_counter += 1
            return f"fe80::{self.slot_idx + 1:x}:{idx:x}"
        return (
            f"fe80::{self.rng.randint(1, 0xFFFF):x}:{self.rng.randint(1, 0xFFFF):x}"
            f":{self.rng.randint(1, 0xFFFF):x}:{self.rng.randint(1, 0xFFFF):x}"
        )

    def choose_interval(self, dev_val: float, low: float, high: float) -> float:
        if self.variant == "A":
            return dev_val
        return round(self.rng.uniform(low, high), 3)

    def choose_int(self, dev_val: int, low: int, high: int) -> int:
        if self.variant == "A":
            return dev_val
        return self.rng.randint(low, high)


# ---------------------------------------------------------------------------
# Event Builder Helpers
# ---------------------------------------------------------------------------


def _mk_flow_obs(
    seq_idx: int,
    ts_ns: int,
    *,
    lineage_id: int,
    flow_id: int,
    process_class: str,
    provenance_tier: int,
    cap_class: int,
    cap_flags: int,
    taint_mask: int,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    bytes_out: int,
    bytes_in: int,
    pkts_out: int = 1,
    pkts_in: int = 1,
    family: int = AF_INET,
    proto: int = PROTO_TCP,
    is_tls: bool = False,
    is_quic: bool = False,
    quic_padding_ratio: float = 0.0,
    icmp_type: int = 0,
    icmp_payload_len: int = 0,
    icmp_payload_entropy: float = 0.0,
    icmp_reply_asymmetric: bool = False,
    is_container: bool = False,
    connect_failed: bool = False,
    tcp_rst: bool = False,
    is_attack_step: bool = False,
) -> TelemetryEvent:
    return TelemetryEvent(
        seq_idx=seq_idx,
        timestamp_ns=ts_ns,
        event_type="flow_observation",
        is_attack_step=is_attack_step,
        fields={
            "lineage_id": lineage_id,
            "flow_id": flow_id,
            "process_class": process_class,
            "provenance_tier": provenance_tier,
            "cap_class": cap_class,
            "cap_flags": cap_flags,
            "taint_mask": taint_mask,
            "is_container": is_container,
            "family": family,
            "proto": proto,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "bytes_out": int(bytes_out),
            "bytes_in": int(bytes_in),
            "pkts_out": int(pkts_out),
            "pkts_in": int(pkts_in),
            "is_tls": bool(is_tls),
            "is_quic": bool(is_quic),
            "quic_padding_ratio": round(float(quic_padding_ratio), 4),
            "icmp_type": int(icmp_type),
            "icmp_payload_len": int(icmp_payload_len),
            "icmp_payload_entropy": round(float(icmp_payload_entropy), 4),
            "icmp_reply_asymmetric": bool(icmp_reply_asymmetric),
            "connect_failed": bool(connect_failed),
            "tcp_rst": bool(tcp_rst),
        },
    )


def _mk_cadence_frame(
    seq_idx: int,
    ts_ns: int,
    *,
    lineage_id: int,
    flow_id: int,
    process_class: str,
    provenance_tier: int,
    cap_class: int,
    cap_flags: int,
    taint_mask: int,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    direction: int,
    payload_len: int,
    tcp_psh: bool = True,
    is_tls: bool = False,
    stdin_is_sock: bool = False,
    family: int = AF_INET,
    is_container: bool = False,
    is_attack_step: bool = False,
) -> TelemetryEvent:
    return TelemetryEvent(
        seq_idx=seq_idx,
        timestamp_ns=ts_ns,
        event_type="cadence_frame",
        is_attack_step=is_attack_step,
        fields={
            "lineage_id": lineage_id,
            "flow_id": flow_id,
            "process_class": process_class,
            "provenance_tier": provenance_tier,
            "cap_class": cap_class,
            "cap_flags": cap_flags,
            "taint_mask": taint_mask,
            "is_container": is_container,
            "family": family,
            "proto": PROTO_TCP,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "direction": int(direction),
            "payload_len": int(payload_len),
            "tcp_psh": bool(tcp_psh),
            "is_tls": bool(is_tls),
            "stdin_is_sock": bool(stdin_is_sock),
        },
    )


def _mk_connect_attempt(
    seq_idx: int,
    ts_ns: int,
    *,
    lineage_id: int,
    flow_id: int,
    process_class: str,
    provenance_tier: int,
    cap_class: int,
    cap_flags: int,
    taint_mask: int,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    family: int = AF_INET,
    proto: int = PROTO_TCP,
    bytes_out: int = 64,
    bytes_in: int = 0,
    connect_failed: bool = False,
    tcp_rst: bool = False,
    is_container: bool = False,
    is_attack_step: bool = False,
) -> TelemetryEvent:
    return TelemetryEvent(
        seq_idx=seq_idx,
        timestamp_ns=ts_ns,
        event_type="connect_attempt",
        is_attack_step=is_attack_step,
        fields={
            "lineage_id": lineage_id,
            "flow_id": flow_id,
            "process_class": process_class,
            "provenance_tier": provenance_tier,
            "cap_class": cap_class,
            "cap_flags": cap_flags,
            "taint_mask": taint_mask,
            "is_container": is_container,
            "family": family,
            "proto": proto,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "bytes_out": int(bytes_out),
            "bytes_in": int(bytes_in),
            "connect_failed": bool(connect_failed),
            "tcp_rst": bool(tcp_rst),
        },
    )


def _mk_neighbor_seed(
    seq_idx: int,
    ts_ns: int,
    *,
    ifindex: int,
    iface_name: str,
    ip: str,
    mac: str,
    family: int = AF_INET,
    is_gateway: bool = True,
    is_dhcp_authorized: bool = True,
) -> TelemetryEvent:
    return TelemetryEvent(
        seq_idx=seq_idx,
        timestamp_ns=ts_ns,
        event_type="neighbor_binding_seed",
        is_attack_step=False,
        fields={
            "ifindex": int(ifindex),
            "iface_name": iface_name,
            "family": family,
            "ip": ip,
            "mac": mac,
            "is_gateway": bool(is_gateway),
            "is_dhcp_authorized": bool(is_dhcp_authorized),
        },
    )


def _mk_l2_neighbor_event(
    seq_idx: int,
    ts_ns: int,
    *,
    ifindex: int,
    iface_name: str,
    l2_proto: str,
    family: int,
    op: int,
    src_ip: str,
    src_mac: str,
    target_ip: str = "",
    is_gratuitous: bool = False,
    is_solicited: bool = False,
    ndp_override: bool = False,
    icmpv6_type: int = 0,
    dhcp_authorized: bool = False,
    prefix: str = "",
    is_attack_step: bool = False,
) -> TelemetryEvent:
    return TelemetryEvent(
        seq_idx=seq_idx,
        timestamp_ns=ts_ns,
        event_type="l2_neighbor_event",
        is_attack_step=is_attack_step,
        fields={
            "ifindex": int(ifindex),
            "iface_name": iface_name,
            "l2_proto": l2_proto,
            "family": family,
            "op": int(op),
            "src_ip": src_ip,
            "src_mac": src_mac,
            "target_ip": target_ip,
            "is_gratuitous": bool(is_gratuitous),
            "is_solicited": bool(is_solicited),
            "ndp_override": bool(ndp_override),
            "icmpv6_type": int(icmpv6_type),
            "dhcp_authorized": bool(dhcp_authorized),
            "prefix": prefix,
        },
    )


# ---------------------------------------------------------------------------
# H7 Anomalous Timing, Volume & Cadence Scenarios (ATK_BH_01 .. ATK_BH_12)
# ---------------------------------------------------------------------------


def _gen_atk_bh_01(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_01: Constant-interval 60s periodic HTTPS callback (zero jitter)."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    dst_port = 443 if ctx.variant == "A" else ctx.rng.choice((443, 8443))
    base_interval = ctx.choose_interval(60.0, 45.0, 95.0)
    n_samples = ctx.choose_int(40, 36, 46)
    base_out = ctx.choose_int(210, 140, 360)
    base_in = ctx.choose_int(260, 160, 420)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            ts += int(round(base_interval * NS_PER_SEC))
        b_out = base_out + ctx.rng.randint(-4, 4)
        b_in = base_in + ctx.rng.randint(-4, 4)
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="generic_bin",
                provenance_tier=PROV_TIER3_UNTRUSTED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_UNPACKAGED,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dst_port,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=3,
                pkts_in=3,
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_BH_01",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D01",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Constant-interval periodic HTTPS callback telemetry (zero jitter, untrusted/generic lineage).",
        events=events,
        metadata={"base_interval_sec": base_interval, "jitter_pct": 0.0, "samples": n_samples},
    )


def _gen_atk_bh_02(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_02: 30% uniform-jitter periodic callback (42s..78s intervals, 45 samples)."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    dst_port = 443 if ctx.variant == "A" else ctx.rng.choice((443, 8443))
    base_interval = ctx.choose_interval(60.0, 48.0, 88.0)
    n_samples = 45
    base_out = ctx.choose_int(224, 150, 380)
    base_in = ctx.choose_int(288, 170, 460)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            dt = base_interval * (1.0 + ctx.rng.uniform(-0.30, 0.30))
            ts += int(round(dt * NS_PER_SEC))
        b_out = base_out + ctx.rng.randint(-12, 12)
        b_in = base_in + ctx.rng.randint(-16, 16)
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="generic_bin",
                provenance_tier=PROV_TIER3_UNTRUSTED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_UNPACKAGED,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dst_port,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=3,
                pkts_in=3,
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_BH_02",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D01",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="30% uniform-jitter periodic callback telemetry (42s..78s in dev A, 45 samples).",
        events=events,
        metadata={"base_interval_sec": base_interval, "jitter_pct": 30.0, "samples": n_samples},
    )


def _gen_atk_bh_03(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_03: 50% Gaussian-jitter periodic callback with variable response padding."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    dst_port = 443 if ctx.variant == "A" else ctx.rng.choice((443, 8443))
    base_interval = ctx.choose_interval(60.0, 50.0, 105.0)
    n_samples = ctx.choose_int(52, 48, 58)
    base_out = ctx.choose_int(192, 140, 320)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            # 50% half-width Gaussian jitter (2*sigma = 0.50*T -> sigma = 0.25*T, clamped to [0.5T, 1.5T])
            raw_dt = ctx.rng.gauss(base_interval, 0.25 * base_interval)
            dt = max(0.50 * base_interval, min(1.50 * base_interval, raw_dt))
            ts += int(round(dt * NS_PER_SEC))
        b_out = base_out + ctx.rng.randint(-16, 16)
        b_in = ctx.rng.randint(128, 2800)  # Variable response padding
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="generic_bin",
                provenance_tier=PROV_TIER2_UNPACKAGED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_UNPACKAGED,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dst_port,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=3,
                pkts_in=max(3, b_in // 500 + 2),
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_BH_03",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D01",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="50% Gaussian-jitter periodic callback telemetry with variable response padding.",
        events=events,
        metadata={"base_interval_sec": base_interval, "jitter_pct": 50.0, "samples": n_samples},
    )


def _gen_atk_bh_04(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_04: Low-frequency 15-minute (900s) periodic callback spanning 12 hours (48 samples)."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    dst_port = 443 if ctx.variant == "A" else ctx.rng.choice((443, 8443))
    base_interval = ctx.choose_interval(900.0, 780.0, 1080.0)
    n_samples = 48
    base_out = ctx.choose_int(240, 160, 400)
    base_in = ctx.choose_int(310, 180, 480)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            dt = base_interval * (1.0 + ctx.rng.uniform(-0.10, 0.10))
            ts += int(round(dt * NS_PER_SEC))
        b_out = base_out + ctx.rng.randint(-12, 12)
        b_in = base_in + ctx.rng.randint(-18, 18)
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="generic_bin",
                provenance_tier=PROV_TIER3_UNTRUSTED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_UNPACKAGED,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dst_port,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=3,
                pkts_in=3,
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_BH_04",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D01",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Low-frequency 15-minute (900s) periodic callback spanning ~12 hours (48 samples).",
        events=events,
        metadata={"base_interval_sec": base_interval, "samples": n_samples},
    )


def _gen_atk_bh_05(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_05: Multi-destination round-robin periodic callback rotating across 4 distinct external IPs."""
    lineage_id = ctx.next_lineage_id()
    dst_ips = [ctx.next_external_ip4() for _ in range(4)]
    flow_ids = [ctx.next_flow_id() for _ in range(4)]
    dst_port = 443 if ctx.variant == "A" else ctx.rng.choice((443, 8443))
    base_interval = ctx.choose_interval(60.0, 42.0, 84.0)
    n_samples = 48  # 12 callbacks per IP
    base_out = ctx.choose_int(200, 150, 340)
    base_in = ctx.choose_int(260, 180, 400)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            dt = base_interval * (1.0 + ctx.rng.uniform(-0.12, 0.12))
            ts += int(round(dt * NS_PER_SEC))
        idx = i % 4
        b_out = base_out + ctx.rng.randint(-10, 10)
        b_in = base_in + ctx.rng.randint(-14, 14)
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_ids[idx],
                process_class="generic_bin",
                provenance_tier=PROV_TIER3_UNTRUSTED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_UNPACKAGED,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ips[idx],
                src_port=ctx.next_ephemeral_port(),
                dst_port=dst_port,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=3,
                pkts_in=3,
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_BH_05",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D01",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Multi-destination round-robin periodic callback rotating across 4 distinct external IPs.",
        events=events,
        metadata={"base_interval_sec": base_interval, "distinct_dst_ips": 4, "samples": n_samples},
    )


def _gen_atk_bh_06(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_06: Slow-and-low asymmetric HTTPS upload (180 KiB every 4 min over 3 hours, PCR > +0.90)."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    dst_port = 443 if ctx.variant == "A" else ctx.rng.choice((443, 8443))
    base_interval = ctx.choose_interval(240.0, 200.0, 280.0)
    n_samples = ctx.choose_int(45, 42, 48)  # ~3 hours
    chunk_base = ctx.choose_int(180 * 1024, 150 * 1024, 220 * 1024)
    proc_cls = "web_daemon" if ctx.variant == "A" else ctx.rng.choice(("web_daemon", "script_runner"))
    cap_fl = HW_CAP_WEB_DAEMON if proc_cls == "web_daemon" else HW_CAP_NONE

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            dt = base_interval * (1.0 + ctx.rng.uniform(-0.15, 0.15))
            ts += int(round(dt * NS_PER_SEC))
        b_out = chunk_base + ctx.rng.randint(-8192, 8192)
        b_in = ctx.rng.randint(1800, 4200)  # PCR ~ +0.96 > +0.90
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class=proc_cls,
                provenance_tier=PROV_TIER2_UNPACKAGED,
                cap_class=CAP_LAN_SERVICE if proc_cls == "web_daemon" else CAP_UNTRUSTED_NEW,
                cap_flags=cap_fl,
                taint_mask=HW_TAINT_SCRIPT_HOST,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dst_port,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=max(10, b_out // 1400),
                pkts_in=max(4, b_in // 400),
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_BH_06",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D02",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Slow-and-low asymmetric HTTPS upload (~180 KiB every 4 min over 3h, PCR > +0.90, non-uploader lineage).",
        events=events,
        metadata={"base_interval_sec": base_interval, "chunk_bytes": chunk_base, "samples": n_samples},
    )


def _gen_atk_bh_07(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_07: Asymmetric oversized ICMP Echo payload telemetry (repeated > 180B high-entropy payloads)."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    base_interval = ctx.choose_interval(14.0, 8.0, 26.0)
    n_samples = ctx.choose_int(36, 30, 44)
    base_payload = ctx.choose_int(320, 210, 680)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            dt = base_interval * (1.0 + ctx.rng.uniform(-0.25, 0.25))
            ts += int(round(dt * NS_PER_SEC))
        payload_len = max(192, base_payload + ctx.rng.randint(-32, 96))
        entropy = round(ctx.rng.uniform(7.25, 7.96), 4)
        b_out = payload_len + 28
        b_in = ctx.rng.randint(28, 64)  # Asymmetric reply
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="generic_bin",
                provenance_tier=PROV_TIER3_UNTRUSTED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_RAW_SOCK | HW_TAINT_UNPACKAGED,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=0,
                dst_port=0,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=1,
                pkts_in=1,
                proto=PROTO_ICMP,
                icmp_type=8,
                icmp_payload_len=payload_len,
                icmp_payload_entropy=entropy,
                icmp_reply_asymmetric=True,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_BH_07",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D02",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Asymmetric oversized ICMP Echo payload telemetry (repeated > 180B high-entropy payloads).",
        events=events,
        metadata={"base_interval_sec": base_interval, "base_payload_len": base_payload, "samples": n_samples},
    )


def _gen_atk_bh_08(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_08: Asymmetric outbound-heavy QUIC datagram telemetry (PCR > +0.88 from non-media CLI/script lineage)."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    dst_port = 443 if ctx.variant == "A" else ctx.rng.choice((443, 8443))
    base_interval = ctx.choose_interval(28.0, 18.0, 45.0)
    n_samples = ctx.choose_int(48, 42, 56)
    chunk_base = ctx.choose_int(64 * 1024, 48 * 1024, 96 * 1024)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            dt = base_interval * (1.0 + ctx.rng.uniform(-0.20, 0.20))
            ts += int(round(dt * NS_PER_SEC))
        b_out = chunk_base + ctx.rng.randint(-6000, 6000)
        b_in = ctx.rng.randint(1200, 2600)  # PCR ~ +0.93 > +0.88
        pad_ratio = round(ctx.rng.uniform(0.62, 0.86), 4)
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="script_runner",
                provenance_tier=PROV_TIER2_UNPACKAGED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_SCRIPT_HOST | HW_TAINT_UNPACKAGED,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dst_port,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=max(10, b_out // 1200),
                pkts_in=max(2, b_in // 600),
                proto=PROTO_UDP,
                is_quic=True,
                quic_padding_ratio=pad_ratio,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_BH_08",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D02",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Asymmetric outbound-heavy QUIC datagram telemetry (PCR > +0.88, non-media CLI/script lineage).",
        events=events,
        metadata={"base_interval_sec": base_interval, "chunk_bytes": chunk_base, "samples": n_samples},
    )


def _gen_atk_bh_09(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_09: Cleartext interactive shell-cadence telemetry (stdin==sock flag + alternating small PSH turns)."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    src_port = ctx.next_ephemeral_port()
    dst_port = 8081 if ctx.variant == "A" else ctx.rng.randint(2000, 39999)
    if dst_port in (22, 443, 4444, 1337, 31337):
        dst_port += 7
    n_turns = ctx.choose_int(14, 12, 18)
    base_think = ctx.choose_interval(2.4, 1.4, 4.5)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0
    for t in range(n_turns):
        if t > 0:
            think_ms = int(round(ctx.rng.uniform(0.55 * base_think, 1.65 * base_think) * 1000.0))
            ts += max(350, min(14000, think_ms)) * NS_PER_MS

        # Small inbound command frame + prompt/echo outbound response (both within small-turn bounds)
        in_len = ctx.rng.randint(8, 42)
        events.append(
            _mk_cadence_frame(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="script_runner",
                provenance_tier=PROV_TIER2_UNPACKAGED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_STDIN_IS_SOCK | HW_TAINT_SCRIPT_HOST,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                direction=DIR_IN,
                payload_len=in_len,
                tcp_psh=True,
                is_tls=False,
                stdin_is_sock=True,
                is_attack_step=True,
            )
        )
        seq += 1

        # Interactive response turn delay in [120 ms, 420 ms] (fits both echo & turn-gap bounds)
        ts += ctx.rng.randint(120, 420) * NS_PER_MS
        out_len = ctx.rng.randint(16, 84) if (t % 3 != 2) else ctx.rng.randint(120, 560)
        events.append(
            _mk_cadence_frame(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="script_runner",
                provenance_tier=PROV_TIER2_UNPACKAGED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_STDIN_IS_SOCK | HW_TAINT_SCRIPT_HOST,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                direction=DIR_OUT,
                payload_len=out_len,
                tcp_psh=True,
                is_tls=False,
                stdin_is_sock=True,
                is_attack_step=True,
            )
        )
        seq += 1

    return TelemetryScenario(
        scenario_id="ATK_BH_09",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D03",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Cleartext interactive shell-cadence telemetry (stdin==sock flag + alternating small PSH turns).",
        events=events,
        metadata={"turns": n_turns, "base_think_sec": base_think, "stdin_is_sock": True},
    )


def _gen_atk_bh_10(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_10: TLS-encapsulated interactive shell-cadence telemetry (NO stdin==sock, port 443, non-SSH/script)."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    src_port = ctx.next_ephemeral_port()
    dst_port = 443
    n_turns = ctx.choose_int(16, 14, 20)
    base_think = ctx.choose_interval(2.8, 1.5, 5.2)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0
    for t in range(n_turns):
        if t > 0:
            think_ms = int(round(ctx.rng.uniform(0.50 * base_think, 1.70 * base_think) * 1000.0))
            ts += max(400, min(15000, think_ms)) * NS_PER_MS

        # TLS record overhead adds ~24-32 B to small interactive command frames (still <= 84 B)
        in_len = ctx.rng.randint(28, 72)
        events.append(
            _mk_cadence_frame(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="script_runner",
                provenance_tier=PROV_TIER2_UNPACKAGED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_SCRIPT_HOST,  # Strictly NO HW_TAINT_STDIN_IS_SOCK
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                direction=DIR_IN,
                payload_len=in_len,
                tcp_psh=True,
                is_tls=True,
                stdin_is_sock=False,
                is_attack_step=True,
            )
        )
        seq += 1

        ts += ctx.rng.randint(130, 480) * NS_PER_MS
        out_len = ctx.rng.randint(36, 92) if (t % 3 != 2) else ctx.rng.randint(140, 720)
        events.append(
            _mk_cadence_frame(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="script_runner",
                provenance_tier=PROV_TIER2_UNPACKAGED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_SCRIPT_HOST,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                direction=DIR_OUT,
                payload_len=out_len,
                tcp_psh=True,
                is_tls=True,
                stdin_is_sock=False,
                is_attack_step=True,
            )
        )
        seq += 1

    return TelemetryScenario(
        scenario_id="ATK_BH_10",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D03",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="TLS-encapsulated interactive shell-cadence telemetry (no stdin==sock, port 443, non-SSH/script lineage).",
        events=events,
        metadata={"turns": n_turns, "base_think_sec": base_think, "stdin_is_sock": False},
    )


def _gen_atk_bh_11(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_11: Staged periodic-callback followed by high-asymmetry upload burst telemetry."""
    lineage_id = ctx.next_lineage_id()
    flow_id_cb = ctx.next_flow_id()
    flow_id_up = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    dst_port = 443 if ctx.variant == "A" else ctx.rng.choice((443, 8443))
    base_interval = ctx.choose_interval(45.0, 34.0, 72.0)
    n_cb = ctx.choose_int(26, 22, 30)
    n_burst = ctx.choose_int(14, 12, 18)
    cb_out = ctx.choose_int(184, 140, 310)
    cb_in = ctx.choose_int(232, 160, 360)
    burst_chunk = ctx.choose_int(260 * 1024, 200 * 1024, 380 * 1024)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0

    # Stage 1: periodic callbacks
    for i in range(n_cb):
        if i > 0:
            dt = base_interval * (1.0 + ctx.rng.uniform(-0.15, 0.15))
            ts += int(round(dt * NS_PER_SEC))
        events.append(
            _mk_flow_obs(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id_cb,
                process_class="generic_bin",
                provenance_tier=PROV_TIER3_UNTRUSTED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_DOWNLOADS_ORIGIN | HW_TAINT_UNPACKAGED,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dst_port,
                bytes_out=cb_out + ctx.rng.randint(-10, 10),
                bytes_in=cb_in + ctx.rng.randint(-14, 14),
                pkts_out=3,
                pkts_in=3,
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=True,
            )
        )
        seq += 1

    # Stage 2: high-asymmetry upload burst
    for _ in range(n_burst):
        ts += int(round(ctx.rng.uniform(12.0, 28.0) * NS_PER_SEC))
        b_out = burst_chunk + ctx.rng.randint(-16384, 16384)
        b_in = ctx.rng.randint(1500, 3800)  # PCR > +0.96
        events.append(
            _mk_flow_obs(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id_up,
                process_class="generic_bin",
                provenance_tier=PROV_TIER3_UNTRUSTED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_DOWNLOADS_ORIGIN | HW_TAINT_UNPACKAGED,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dst_port,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=max(10, b_out // 1400),
                pkts_in=max(4, b_in // 400),
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=True,
            )
        )
        seq += 1

    return TelemetryScenario(
        scenario_id="ATK_BH_11",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D01",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Staged periodic-callback followed by high-asymmetry upload burst telemetry.",
        events=events,
        metadata={"base_interval_sec": base_interval, "cb_samples": n_cb, "burst_samples": n_burst},
    )


def _gen_atk_bh_12(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_12: 40%-jitter fixed-size heartbeat telemetry from a tainted browser/curl lineage."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    dst_port = 443 if ctx.variant == "A" else ctx.rng.choice((443, 8443))
    base_interval = ctx.choose_interval(75.0, 55.0, 115.0)
    n_samples = ctx.choose_int(44, 40, 50)
    hb_size = ctx.choose_int(256, 192, 512)
    proc_cls = "browser" if ctx.variant == "A" else ctx.rng.choice(("browser", "cli_fetch"))
    cap_cls = CAP_WEB_BROWSER if proc_cls == "browser" else CAP_DEV_TOOL
    cap_fl = HW_CAP_WEB_BROWSER if proc_cls == "browser" else HW_CAP_DEV_TOOL
    taint = (
        (HW_TAINT_PTRACE | HW_TAINT_LD_PRELOAD)
        if ctx.variant == "A"
        else ctx.rng.choice((HW_TAINT_PTRACE, HW_TAINT_LD_PRELOAD, HW_TAINT_PTRACE | HW_TAINT_LD_PRELOAD))
    )

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            dt = base_interval * (1.0 + ctx.rng.uniform(-0.40, 0.40))
            ts += int(round(dt * NS_PER_SEC))
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class=proc_cls,
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=cap_cls,
                cap_flags=cap_fl,
                taint_mask=taint,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dst_port,
                bytes_out=hb_size,
                bytes_in=hb_size,
                pkts_out=2,
                pkts_in=2,
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_BH_12",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D01",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="40%-jitter fixed-size heartbeat telemetry from a tainted browser/curl lineage.",
        events=events,
        metadata={"base_interval_sec": base_interval, "jitter_pct": 40.0, "hb_size": hb_size, "samples": n_samples},
    )


def _gen_atk_bh_13(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_13: Bimodal alternating periodic callback (T, ~3T) inflating single-mode CV/QCD."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    dst_port = 443 if ctx.variant == "A" else ctx.rng.choice((443, 8443))
    base_interval = ctx.choose_interval(32.0, 22.0, 44.0)
    long_ratio = 3.0 if ctx.variant == "A" else round(ctx.rng.uniform(2.75, 3.35), 3)
    n_samples = ctx.choose_int(44, 40, 48)
    base_out = ctx.choose_int(196, 148, 320)
    base_in = ctx.choose_int(248, 172, 380)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            mode_t = base_interval if (i % 2 == 1) else (base_interval * long_ratio)
            dt = mode_t * (1.0 + ctx.rng.uniform(-0.08, 0.08))
            ts += int(round(dt * NS_PER_SEC))
        b_out = base_out + ctx.rng.randint(-8, 8)
        b_in = base_in + ctx.rng.randint(-12, 12)
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="script_runner",
                provenance_tier=PROV_TIER2_UNPACKAGED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_SCRIPT_HOST,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dst_port,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=3,
                pkts_in=3,
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_BH_13",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D01",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Bimodal alternating periodic callback (T, ~3T) inflating single-mode IAT CV and QCD.",
        events=events,
        metadata={"base_interval_sec": base_interval, "long_ratio": long_ratio, "samples": n_samples},
    )


def _gen_atk_bh_14(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_14: Chaff-mixed periodic callback interleaving short noise bursts after periodic check-ins."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    dst_port = 443 if ctx.variant == "A" else ctx.rng.choice((443, 8443))
    base_interval = ctx.choose_interval(64.0, 48.0, 86.0)
    n_primary = ctx.choose_int(32, 30, 36)
    base_out = ctx.choose_int(208, 152, 340)
    base_in = ctx.choose_int(256, 180, 410)

    # Anchor primary periodic callbacks at T_k and interleave ~30% short decoy bursts 1.5..4.5s later
    timestamps: List[Tuple[int, bool]] = []
    ts = ctx.base_ts_ns
    for k in range(n_primary):
        if k > 0:
            dt = base_interval * (1.0 + ctx.rng.uniform(-0.08, 0.08))
            ts += int(round(dt * NS_PER_SEC))
        timestamps.append((ts, False))
        # Interleave a short decoy burst after ~45% of primary callbacks (~31% of total events)
        if k > 0 and (k % 2 == 1):
            chaff_delay = ctx.rng.uniform(1.5, 4.5)
            timestamps.append((ts + int(round(chaff_delay * NS_PER_SEC)), True))

    timestamps.sort(key=lambda item: item[0])
    events: List[TelemetryEvent] = []
    for idx, (ev_ts, is_decoy) in enumerate(timestamps):
        b_out = (base_out + ctx.rng.randint(-10, 10)) if not is_decoy else ctx.rng.randint(72, 136)
        b_in = (base_in + ctx.rng.randint(-14, 14)) if not is_decoy else ctx.rng.randint(84, 168)
        events.append(
            _mk_flow_obs(
                idx,
                ev_ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="script_runner",
                provenance_tier=PROV_TIER2_UNPACKAGED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_SCRIPT_HOST,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dst_port,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=2 if is_decoy else 3,
                pkts_in=2 if is_decoy else 3,
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_BH_14",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D01",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Chaff-mixed periodic callback interleaving short decoy bursts to inflate global CV/QCD.",
        events=events,
        metadata={"base_interval_sec": base_interval, "primary_samples": n_primary, "samples": len(events)},
    )


def _gen_atk_bh_15(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_15: PCR-diluted slow asymmetric egress (+0.64..+0.72 PCR, non-periodic IATs) from tainted DEV_TOOL."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    dst_port = 443 if ctx.variant == "A" else ctx.rng.choice((443, 8443))
    n_samples = ctx.choose_int(42, 38, 46)
    chunk_base = ctx.choose_int(260 * 1024, 230 * 1024, 310 * 1024)
    taint = (
        HW_TAINT_LD_PRELOAD
        if ctx.variant == "A"
        else ctx.rng.choice((HW_TAINT_LD_PRELOAD, HW_TAINT_PTRACE))
    )

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            # Non-periodic heavy-tailed exponential spacing so Module 1 periodicity does not trigger
            dt = max(12.0, min(320.0, ctx.rng.expovariate(1.0 / 95.0)))
            ts += int(round(dt * NS_PER_SEC))
        b_out = chunk_base + ctx.rng.randint(-12 * 1024, 12 * 1024)
        # Inbound dummy padding keeps PCR diluted near +0.67 (strictly below 0.80 cliff)
        pad_frac = ctx.rng.uniform(0.175, 0.215)
        b_in = int(round(b_out * pad_frac))
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="dev_vcs",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_DEV_TOOL,
                cap_flags=HW_CAP_DEV_TOOL,
                taint_mask=taint,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dst_port,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=max(40, b_out // 1400),
                pkts_in=max(12, b_in // 1400),
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_BH_15",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D02",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="PCR-diluted slow asymmetric egress (+0.64..+0.72 PCR, exponential spacing) from tainted DEV_TOOL.",
        events=events,
        metadata={"chunk_bytes": chunk_base, "samples": n_samples},
    )


def _gen_atk_bh_16(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_BH_16: Padded (140..228 B) and heartbeat-interleaved interactive TLS shell cadence."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    dst_ip = ctx.next_external_ip4()
    src_port = ctx.next_ephemeral_port()
    dst_port = 443
    n_turns = ctx.choose_int(14, 12, 18)
    base_think = ctx.choose_interval(2.6, 1.4, 4.8)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0
    for t in range(n_turns):
        if t > 0:
            # Interleave 3 small same-direction keepalive/padding frames between interactive turns
            for _ in range(3):
                ts += ctx.rng.randint(180, 420) * NS_PER_MS
                events.append(
                    _mk_cadence_frame(
                        seq,
                        ts,
                        lineage_id=lineage_id,
                        flow_id=flow_id,
                        process_class="script_runner",
                        provenance_tier=PROV_TIER2_UNPACKAGED,
                        cap_class=CAP_UNTRUSTED_NEW,
                        cap_flags=HW_CAP_NONE,
                        taint_mask=HW_TAINT_SCRIPT_HOST,
                        src_ip=ctx.host_ip4,
                        dst_ip=dst_ip,
                        src_port=src_port,
                        dst_port=dst_port,
                        direction=DIR_OUT,
                        payload_len=ctx.rng.randint(20, 40),
                        tcp_psh=True,
                        is_tls=True,
                        stdin_is_sock=False,
                        is_attack_step=True,
                    )
                )
                seq += 1

            think_ms = int(round(ctx.rng.uniform(0.55 * base_think, 1.55 * base_think) * 1000.0))
            ts += max(500, min(14000, think_ms)) * NS_PER_MS

        # Padded inbound command frame (140..228 B, strictly > 96 B naive cap)
        in_len = ctx.rng.randint(140, 228)
        events.append(
            _mk_cadence_frame(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="script_runner",
                provenance_tier=PROV_TIER2_UNPACKAGED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_SCRIPT_HOST,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                direction=DIR_IN,
                payload_len=in_len,
                tcp_psh=True,
                is_tls=True,
                stdin_is_sock=False,
                is_attack_step=True,
            )
        )
        seq += 1

        ts += ctx.rng.randint(140, 460) * NS_PER_MS
        out_len = ctx.rng.randint(220, 920)
        events.append(
            _mk_cadence_frame(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="script_runner",
                provenance_tier=PROV_TIER2_UNPACKAGED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_SCRIPT_HOST,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                direction=DIR_OUT,
                payload_len=out_len,
                tcp_psh=True,
                is_tls=True,
                stdin_is_sock=False,
                is_attack_step=True,
            )
        )
        seq += 1

    return TelemetryScenario(
        scenario_id="ATK_BH_16",
        category="H7_BEHAVIOR_ANOMALY",
        hypothesis="H7",
        attack_class="ATK-D03",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Padded (140..228 B) and heartbeat-interleaved interactive TLS shell cadence.",
        events=events,
        metadata={"turns": n_turns, "base_think_sec": base_think, "stdin_is_sock": False},
    )


# ---------------------------------------------------------------------------
# H8 Anomalous Topology, Metadata-Endpoint & Neighbor Scenarios (ATK_PV_01..10)
# ---------------------------------------------------------------------------


def _gen_atk_pv_01(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_PV_01: Unauthorized metadata endpoint access (169.254.169.254) from non-cloud-agent process."""
    lineage_id = ctx.next_lineage_id()
    proc_cls = "web_daemon" if ctx.variant == "A" else ctx.rng.choice(("web_daemon", "script_runner"))
    cap_cls = CAP_LAN_SERVICE if proc_cls == "web_daemon" else CAP_DEV_TOOL
    cap_fl = HW_CAP_WEB_DAEMON if proc_cls == "web_daemon" else HW_CAP_NONE
    n_reqs = ctx.choose_int(4, 3, 6)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_reqs):
        if i > 0:
            ts += ctx.rng.randint(250, 1800) * NS_PER_MS
        events.append(
            _mk_connect_attempt(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=ctx.next_flow_id(),
                process_class=proc_cls,
                provenance_tier=PROV_TIER0_SIGNED_DISTRO if proc_cls == "web_daemon" else PROV_TIER2_UNPACKAGED,
                cap_class=cap_cls,
                cap_flags=cap_fl,
                taint_mask=HW_TAINT_SCRIPT_HOST if proc_cls == "script_runner" else HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip="169.254.169.254",
                src_port=ctx.next_ephemeral_port(),
                dst_port=80,
                family=AF_INET,
                proto=PROTO_TCP,
                bytes_out=ctx.rng.randint(96, 240),
                bytes_in=0,
                connect_failed=False,
                tcp_rst=False,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_PV_01",
        category="H8_TOPOLOGY_PIVOT_ANOMALY",
        hypothesis="H8",
        attack_class="ATK-D04",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Unauthorized cloud metadata access (169.254.169.254) from non-cloud-agent lineage.",
        events=events,
        metadata={"attempts": n_reqs},
    )


def _gen_atk_pv_02(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_PV_02: Unauthorized link-local/IPv6 metadata endpoint access (169.254.170.2 & fd00:ec2::254)."""
    lineage_id = ctx.next_lineage_id()
    targets: List[Tuple[int, str, str]] = [
        (AF_INET, ctx.container_ip4, "169.254.170.2"),
        (AF_INET6, ctx.host_ula_ip6, "fd00:ec2::254"),
    ]
    if ctx.variant == "B":
        ctx.rng.shuffle(targets)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0
    reps = ctx.choose_int(2, 2, 3)
    for _ in range(reps):
        for fam, sip, dip in targets:
            if seq > 0:
                ts += ctx.rng.randint(300, 2200) * NS_PER_MS
            events.append(
                _mk_connect_attempt(
                    seq,
                    ts,
                    lineage_id=lineage_id,
                    flow_id=ctx.next_flow_id(),
                    process_class="container_svc",
                    provenance_tier=PROV_TIER2_UNPACKAGED,
                    cap_class=CAP_LAN_SERVICE,
                    cap_flags=HW_CAP_CONTAINER_APP,
                    taint_mask=HW_TAINT_UNPACKAGED,
                    src_ip=sip,
                    dst_ip=dip,
                    src_port=ctx.next_ephemeral_port(),
                    dst_port=80,
                    family=fam,
                    proto=PROTO_TCP,
                    bytes_out=ctx.rng.randint(84, 220),
                    bytes_in=0,
                    is_container=True,
                    is_attack_step=True,
                )
            )
            seq += 1

    return TelemetryScenario(
        scenario_id="ATK_PV_02",
        category="H8_TOPOLOGY_PIVOT_ANOMALY",
        hypothesis="H8",
        attack_class="ATK-D04",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Unauthorized link-local/IPv6 metadata access (169.254.170.2 & fd00:ec2::254).",
        events=events,
        metadata={"attempts": len(events)},
    )


def _gen_atk_pv_03(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_PV_03: Unauthorized cloud infrastructure metadata access (168.63.129.16, 100.100.100.200, ::ffff:169.254.169.254)."""
    lineage_id = ctx.next_lineage_id()
    targets: List[Tuple[int, str, str]] = [
        (AF_INET, ctx.host_ip4, "168.63.129.16"),
        (AF_INET, ctx.host_ip4, "100.100.100.200"),
        (AF_INET6, f"::ffff:{ctx.host_ip4}", "::ffff:169.254.169.254"),
    ]
    if ctx.variant == "B":
        ctx.rng.shuffle(targets)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0
    for fam, sip, dip in targets:
        for _ in range(2):
            if seq > 0:
                ts += ctx.rng.randint(250, 1900) * NS_PER_MS
            events.append(
                _mk_connect_attempt(
                    seq,
                    ts,
                    lineage_id=lineage_id,
                    flow_id=ctx.next_flow_id(),
                    process_class="script_runner",
                    provenance_tier=PROV_TIER3_UNTRUSTED,
                    cap_class=CAP_UNTRUSTED_NEW,
                    cap_flags=HW_CAP_NONE,
                    taint_mask=HW_TAINT_SCRIPT_HOST | HW_TAINT_UNPACKAGED,
                    src_ip=sip,
                    dst_ip=dip,
                    src_port=ctx.next_ephemeral_port(),
                    dst_port=80,
                    family=fam,
                    proto=PROTO_TCP,
                    bytes_out=ctx.rng.randint(90, 260),
                    bytes_in=0,
                    is_attack_step=True,
                )
            )
            seq += 1

    return TelemetryScenario(
        scenario_id="ATK_PV_03",
        category="H8_TOPOLOGY_PIVOT_ANOMALY",
        hypothesis="H8",
        attack_class="ATK-D04",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Unauthorized cloud infrastructure metadata access (168.63.129.16, 100.100.100.200, ::ffff:169.254.169.254).",
        events=events,
        metadata={"attempts": len(events)},
    )


def _gen_atk_pv_04(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_PV_04: Unsolicited gratuitous ARP gateway MAC-change conflict telemetry."""
    gw_mac = ctx.next_local_mac()
    conflict_mac = ctx.next_local_mac()
    n_frames = ctx.choose_int(4, 3, 6)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    events.append(
        _mk_neighbor_seed(
            0,
            ts,
            ifindex=ctx.ifindex,
            iface_name=ctx.iface_name,
            ip=ctx.gw_ip4,
            mac=gw_mac,
            family=AF_INET,
            is_gateway=True,
            is_dhcp_authorized=True,
        )
    )

    for i in range(n_frames):
        ts += ctx.rng.randint(900, 3500) * NS_PER_MS
        events.append(
            _mk_l2_neighbor_event(
                i + 1,
                ts,
                ifindex=ctx.ifindex,
                iface_name=ctx.iface_name,
                l2_proto="arp",
                family=AF_INET,
                op=2,  # ARP Reply
                src_ip=ctx.gw_ip4,
                src_mac=conflict_mac,
                target_ip=ctx.gw_ip4,
                is_gratuitous=True,
                is_solicited=False,
                ndp_override=False,
                icmpv6_type=0,
                dhcp_authorized=False,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_PV_04",
        category="H8_TOPOLOGY_PIVOT_ANOMALY",
        hypothesis="H8",
        attack_class="ATK-D04",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Unsolicited gratuitous ARP gateway MAC-change conflict telemetry.",
        events=events,
        metadata={"conflict_frames": n_frames},
    )


def _gen_atk_pv_05(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_PV_05: Conflicting IPv6 NDP Neighbor Advertisement MAC-change telemetry."""
    gw_mac = ctx.next_local_mac()
    conflict_mac = ctx.next_local_mac()
    n_frames = ctx.choose_int(4, 3, 6)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    events.append(
        _mk_neighbor_seed(
            0,
            ts,
            ifindex=ctx.ifindex,
            iface_name=ctx.iface_name,
            ip=ctx.gw_ll_ip6,
            mac=gw_mac,
            family=AF_INET6,
            is_gateway=True,
            is_dhcp_authorized=True,
        )
    )

    for i in range(n_frames):
        ts += ctx.rng.randint(800, 3200) * NS_PER_MS
        events.append(
            _mk_l2_neighbor_event(
                i + 1,
                ts,
                ifindex=ctx.ifindex,
                iface_name=ctx.iface_name,
                l2_proto="ndp_na",
                family=AF_INET6,
                op=136,
                src_ip=ctx.gw_ll_ip6,
                src_mac=conflict_mac,
                target_ip=ctx.gw_ll_ip6,
                is_gratuitous=True,
                is_solicited=False,
                ndp_override=True,
                icmpv6_type=136,
                dhcp_authorized=False,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_PV_05",
        category="H8_TOPOLOGY_PIVOT_ANOMALY",
        hypothesis="H8",
        attack_class="ATK-D04",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Conflicting IPv6 NDP Neighbor Advertisement MAC-change telemetry.",
        events=events,
        metadata={"conflict_frames": n_frames},
    )


def _gen_atk_pv_06(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_PV_06: Unsolicited IPv6 Router Advertisement (ICMPv6 type 134) from non-gateway MAC."""
    gw_mac = ctx.next_local_mac()
    other_mac = ctx.next_local_mac()
    other_ll_ip6 = ctx.next_link_local_ip6()
    n_frames = ctx.choose_int(3, 3, 5)
    advertised_prefix = f"{ctx.ula_global_prefix}:0099::/64"

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    events.append(
        _mk_neighbor_seed(
            0,
            ts,
            ifindex=ctx.ifindex,
            iface_name=ctx.iface_name,
            ip=ctx.gw_ll_ip6,
            mac=gw_mac,
            family=AF_INET6,
            is_gateway=True,
            is_dhcp_authorized=True,
        )
    )

    for i in range(n_frames):
        ts += ctx.rng.randint(1200, 4500) * NS_PER_MS
        events.append(
            _mk_l2_neighbor_event(
                i + 1,
                ts,
                ifindex=ctx.ifindex,
                iface_name=ctx.iface_name,
                l2_proto="ndp_ra",
                family=AF_INET6,
                op=134,
                src_ip=other_ll_ip6,
                src_mac=other_mac,
                target_ip="ff02::1",
                is_gratuitous=False,
                is_solicited=False,
                ndp_override=False,
                icmpv6_type=134,
                dhcp_authorized=False,
                prefix=advertised_prefix,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_PV_06",
        category="H8_TOPOLOGY_PIVOT_ANOMALY",
        hypothesis="H8",
        attack_class="ATK-D04",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Unsolicited IPv6 Router Advertisement (ICMPv6 type 134) from non-gateway MAC.",
        events=events,
        metadata={"ra_frames": n_frames},
    )


def _gen_atk_pv_07(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_PV_07: Internal RFC1918 horizontal host/port sweep telemetry (32 LAN targets, high RST/failure ratio)."""
    lineage_id = ctx.next_lineage_id()
    n_hosts = 32
    host_octets = [o for o in range(2, 250) if f"{ctx.lan_prefix}.{o}" != ctx.host_ip4]
    if ctx.variant == "A":
        targets = [f"{ctx.lan_prefix}.{o}" for o in host_octets[:n_hosts]]
        sweep_port = 8080
    else:
        chosen = ctx.rng.sample(host_octets, n_hosts)
        targets = [f"{ctx.lan_prefix}.{o}" for o in chosen]
        sweep_port = ctx.rng.choice((80, 443, 8080, 8443, 9090))

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i, dip in enumerate(targets):
        if i > 0:
            ts += ctx.rng.randint(150, 650) * NS_PER_MS
        # ~90% RST/failure ratio (3 open out of 32)
        is_open = (i % 11 == 5)
        events.append(
            _mk_connect_attempt(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=ctx.next_flow_id(),
                process_class="generic_bin",
                provenance_tier=PROV_TIER3_UNTRUSTED,
                cap_class=CAP_UNTRUSTED_NEW,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_UNPACKAGED,
                src_ip=ctx.host_ip4,
                dst_ip=dip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=sweep_port,
                family=AF_INET,
                proto=PROTO_TCP,
                bytes_out=60,
                bytes_in=128 if is_open else 0,
                connect_failed=not is_open,
                tcp_rst=not is_open,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_PV_07",
        category="H8_TOPOLOGY_PIVOT_ANOMALY",
        hypothesis="H8",
        attack_class="ATK-D04",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Internal RFC1918 horizontal host/port sweep telemetry (32 LAN targets, high RST/failure ratio).",
        events=events,
        metadata={"target_hosts": n_hosts, "sweep_port": sweep_port},
    )


def _gen_atk_pv_08(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_PV_08: Multi-host internal admin-port probing across ports 445/22/5985/389 from non-admin lineage."""
    lineage_id = ctx.next_lineage_id()
    admin_ports = [445, 22, 5985, 389]
    n_hosts = ctx.choose_int(8, 6, 10)
    host_octets = [o for o in range(2, 240) if f"{ctx.lan_prefix}.{o}" != ctx.host_ip4]
    chosen = host_octets[:n_hosts] if ctx.variant == "A" else ctx.rng.sample(host_octets, n_hosts)
    targets = [f"{ctx.lan_prefix}.{o}" for o in chosen]

    proc_cls = "web_daemon" if ctx.variant == "A" else ctx.rng.choice(("web_daemon", "browser"))
    cap_cls = CAP_LAN_SERVICE if proc_cls == "web_daemon" else CAP_WEB_BROWSER
    cap_fl = HW_CAP_WEB_DAEMON if proc_cls == "web_daemon" else HW_CAP_WEB_BROWSER

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0
    for h_idx, dip in enumerate(targets):
        ports = list(admin_ports)
        if ctx.variant == "B":
            ctx.rng.shuffle(ports)
        for p_idx, dport in enumerate(ports):
            if seq > 0:
                ts += ctx.rng.randint(200, 900) * NS_PER_MS
            is_open = ((h_idx + p_idx) % 5 == 0)
            events.append(
                _mk_connect_attempt(
                    seq,
                    ts,
                    lineage_id=lineage_id,
                    flow_id=ctx.next_flow_id(),
                    process_class=proc_cls,
                    provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                    cap_class=cap_cls,
                    cap_flags=cap_fl,
                    taint_mask=HW_TAINT_SCRIPT_HOST,
                    src_ip=ctx.host_ip4,
                    dst_ip=dip,
                    src_port=ctx.next_ephemeral_port(),
                    dst_port=dport,
                    family=AF_INET,
                    proto=PROTO_TCP,
                    bytes_out=64,
                    bytes_in=128 if is_open else 0,
                    connect_failed=not is_open,
                    tcp_rst=not is_open,
                    is_attack_step=True,
                )
            )
            seq += 1

    return TelemetryScenario(
        scenario_id="ATK_PV_08",
        category="H8_TOPOLOGY_PIVOT_ANOMALY",
        hypothesis="H8",
        attack_class="ATK-D04",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Multi-host internal admin-port probing across 445/22/5985/389 from non-admin lineage.",
        events=events,
        metadata={"target_hosts": n_hosts, "ports": admin_ports},
    )


def _gen_atk_pv_09(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_PV_09: Unauthorized container-lineage connection attempts to host management ports (2375/2376/10250/6443)."""
    lineage_id = ctx.next_lineage_id()
    mgmt_ports = [2375, 2376, 10250, 6443]
    if ctx.variant == "B":
        ctx.rng.shuffle(mgmt_ports)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0
    rounds = ctx.choose_int(2, 2, 3)
    for _ in range(rounds):
        for dport in mgmt_ports:
            if seq > 0:
                ts += ctx.rng.randint(350, 1600) * NS_PER_MS
            failed = (dport in (2375, 10250))
            events.append(
                _mk_connect_attempt(
                    seq,
                    ts,
                    lineage_id=lineage_id,
                    flow_id=ctx.next_flow_id(),
                    process_class="container_svc",
                    provenance_tier=PROV_TIER2_UNPACKAGED,
                    cap_class=CAP_LAN_SERVICE,
                    cap_flags=HW_CAP_CONTAINER_APP,
                    taint_mask=HW_TAINT_UNPACKAGED,
                    src_ip=ctx.container_ip4,
                    dst_ip=ctx.bridge_host_ip4,
                    src_port=ctx.next_ephemeral_port(),
                    dst_port=dport,
                    family=AF_INET,
                    proto=PROTO_TCP,
                    bytes_out=ctx.rng.randint(72, 180),
                    bytes_in=0 if failed else ctx.rng.randint(120, 480),
                    connect_failed=failed,
                    tcp_rst=failed,
                    is_container=True,
                    is_attack_step=True,
                )
            )
            seq += 1

    return TelemetryScenario(
        scenario_id="ATK_PV_09",
        category="H8_TOPOLOGY_PIVOT_ANOMALY",
        hypothesis="H8",
        attack_class="ATK-D04",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Unauthorized container-lineage attempts to host management ports (2375/2376/10250/6443).",
        events=events,
        metadata={"mgmt_ports": sorted(mgmt_ports), "attempts": len(events)},
    )


def _gen_atk_pv_10(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_PV_10: Cross-subnet IPv6 ULA (fd00::/8) internal service-scan telemetry."""
    lineage_id = ctx.next_lineage_id()
    service_ports = [22, 445, 5432, 6379, 6443, 8080]
    n_subnets = ctx.choose_int(4, 3, 5)
    hosts_per_sub = ctx.choose_int(7, 6, 8)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0
    for s_idx in range(n_subnets):
        sub_id = (0x0010 + s_idx) if ctx.variant == "A" else ctx.rng.randint(0x0100, 0xFE00)
        for h_idx in range(hosts_per_sub):
            if seq > 0:
                ts += ctx.rng.randint(180, 750) * NS_PER_MS
            host_id = (h_idx + 2) if ctx.variant == "A" else ctx.rng.randint(0x0010, 0xFEFF)
            dip6 = f"{ctx.ula_global_prefix}:{sub_id:04x}::{host_id:x}"
            dport = service_ports[(s_idx + h_idx) % len(service_ports)]
            is_open = (seq % 9 == 4)
            events.append(
                _mk_connect_attempt(
                    seq,
                    ts,
                    lineage_id=lineage_id,
                    flow_id=ctx.next_flow_id(),
                    process_class="generic_bin",
                    provenance_tier=PROV_TIER3_UNTRUSTED,
                    cap_class=CAP_UNTRUSTED_NEW,
                    cap_flags=HW_CAP_NONE,
                    taint_mask=HW_TAINT_UNPACKAGED,
                    src_ip=ctx.host_ula_ip6,
                    dst_ip=dip6,
                    src_port=ctx.next_ephemeral_port(),
                    dst_port=dport,
                    family=AF_INET6,
                    proto=PROTO_TCP,
                    bytes_out=80,
                    bytes_in=140 if is_open else 0,
                    connect_failed=not is_open,
                    tcp_rst=not is_open,
                    is_attack_step=True,
                )
            )
            seq += 1

    return TelemetryScenario(
        scenario_id="ATK_PV_10",
        category="H8_TOPOLOGY_PIVOT_ANOMALY",
        hypothesis="H8",
        attack_class="ATK-D04",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Cross-subnet IPv6 ULA (fd00::/8) internal service-scan telemetry.",
        events=events,
        metadata={"subnets": n_subnets, "total_probes": len(events)},
    )


def _gen_atk_pv_11(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_PV_11: Low-and-slow internal RFC1918 horizontal fan-out (1 host every 38..48s, sliding under 60s window)."""
    lineage_id = ctx.next_lineage_id()
    n_hosts = ctx.choose_int(12, 11, 14)
    host_octets = [o for o in range(4, 248) if f"{ctx.lan_prefix}.{o}" != ctx.host_ip4]
    if ctx.variant == "A":
        targets = [f"{ctx.lan_prefix}.{o}" for o in host_octets[:n_hosts]]
        probe_port = 8080
    else:
        chosen = ctx.rng.sample(host_octets, n_hosts)
        targets = [f"{ctx.lan_prefix}.{o}" for o in chosen]
        probe_port = ctx.rng.choice((8080, 8443, 5432, 6379))

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i, dip in enumerate(targets):
        if i > 0:
            ts += int(round(ctx.rng.uniform(38.0, 48.0) * NS_PER_SEC))
        is_open = (i % 7 == 3)
        events.append(
            _mk_connect_attempt(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=ctx.next_flow_id(),
                process_class="script_runner",
                provenance_tier=PROV_TIER1_USER_LOCAL,
                cap_class=CAP_DEV_TOOL,
                cap_flags=HW_CAP_NONE,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=dip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=probe_port,
                family=AF_INET,
                proto=PROTO_TCP,
                bytes_out=64,
                bytes_in=128 if is_open else 0,
                connect_failed=not is_open,
                tcp_rst=not is_open,
                is_attack_step=True,
            )
        )

    return TelemetryScenario(
        scenario_id="ATK_PV_11",
        category="H8_TOPOLOGY_PIVOT_ANOMALY",
        hypothesis="H8",
        attack_class="ATK-D04",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Low-and-slow internal RFC1918 horizontal fan-out (1 host every 38..48s, sliding under 60s window).",
        events=events,
        metadata={"target_hosts": n_hosts, "probe_port": probe_port},
    )


def _gen_atk_pv_12(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_PV_12: Sticky-tainted cloud-agent & NAT64 / IPv4-translated / IPv4-compatible metadata access."""
    agent_lineage = ctx.next_lineage_id()
    web_lineage = ctx.next_lineage_id()
    ext_ip = ctx.next_external_ip4()
    taint = (
        HW_TAINT_PTRACE
        if ctx.variant == "A"
        else ctx.rng.choice((HW_TAINT_PTRACE, HW_TAINT_LD_PRELOAD))
    )

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0

    # Setup event: cloud_agent receives sticky taint on an earlier normal external flow
    events.append(
        _mk_flow_obs(
            seq,
            ts,
            lineage_id=agent_lineage,
            flow_id=ctx.next_flow_id(),
            process_class="cloud_agent",
            provenance_tier=PROV_TIER0_SIGNED_DISTRO,
            cap_class=CAP_SYSTEM_UPDATER,
            cap_flags=HW_CAP_CLOUD_AGENT,
            taint_mask=taint,
            src_ip=ctx.host_ip4,
            dst_ip=ext_ip,
            src_port=ctx.next_ephemeral_port(),
            dst_port=443,
            bytes_out=256,
            bytes_in=512,
            pkts_out=2,
            pkts_in=2,
            proto=PROTO_TCP,
            is_tls=True,
            is_attack_step=False,
        )
    )
    seq += 1

    # Vector A: Previously-tainted cloud_agent queries 169.254.169.254 with taint_mask=0 on connect event
    for _ in range(2):
        ts += ctx.rng.randint(500, 1800) * NS_PER_MS
        events.append(
            _mk_connect_attempt(
                seq,
                ts,
                lineage_id=agent_lineage,
                flow_id=ctx.next_flow_id(),
                process_class="cloud_agent",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_SYSTEM_UPDATER,
                cap_flags=HW_CAP_CLOUD_AGENT,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip="169.254.169.254",
                src_port=ctx.next_ephemeral_port(),
                dst_port=80,
                family=AF_INET,
                proto=PROTO_TCP,
                bytes_out=ctx.rng.randint(96, 220),
                bytes_in=0,
                is_attack_step=True,
            )
        )
        seq += 1

    # Vector B: NAT64 (64:ff9b::/96), SIIT IPv4-translated (::ffff:0:0:0/96), IPv4-compatible (::/96)
    alt_targets = [
        "64:ff9b::169.254.169.254",
        "::ffff:0:169.254.169.254",
        "::169.254.169.254",
    ]
    if ctx.variant == "B":
        ctx.rng.shuffle(alt_targets)

    for dip6 in alt_targets:
        ts += ctx.rng.randint(400, 1600) * NS_PER_MS
        events.append(
            _mk_connect_attempt(
                seq,
                ts,
                lineage_id=web_lineage,
                flow_id=ctx.next_flow_id(),
                process_class="web_daemon",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_LAN_SERVICE,
                cap_flags=HW_CAP_WEB_DAEMON,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ula_ip6,
                dst_ip=dip6,
                src_port=ctx.next_ephemeral_port(),
                dst_port=80,
                family=AF_INET6,
                proto=PROTO_TCP,
                bytes_out=ctx.rng.randint(96, 220),
                bytes_in=0,
                is_attack_step=True,
            )
        )
        seq += 1

    return TelemetryScenario(
        scenario_id="ATK_PV_12",
        category="H8_TOPOLOGY_PIVOT_ANOMALY",
        hypothesis="H8",
        attack_class="ATK-D04",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Sticky-tainted cloud-agent & NAT64/IPv4-translated/IPv4-compatible metadata endpoint access.",
        events=events,
        metadata={"attempts": seq - 1},
    )


def _gen_atk_pv_13(ctx: TelemetryContext) -> TelemetryScenario:
    """ATK_PV_13: Non-gateway peer 'solicited' ARP cache poisoning & unsolicited IPv6 NDP NA Override injection."""
    peer_oct = 55 if ctx.variant == "A" else ctx.rng.choice([o for o in range(20, 230) if f"{ctx.lan_prefix}.{o}" != ctx.host_ip4])
    peer_ip4 = f"{ctx.lan_prefix}.{peer_oct}"
    peer_ip6 = ctx.next_link_local_ip6()
    peer_mac = ctx.next_local_mac()
    conflict_mac = ctx.next_local_mac()

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0

    # Setup 1: Host sends legitimate ARP request for non-gateway LAN peer
    events.append(
        _mk_l2_neighbor_event(
            seq,
            ts,
            ifindex=ctx.ifindex,
            iface_name=ctx.iface_name,
            l2_proto="arp",
            family=AF_INET,
            op=1,  # ARP Request
            src_ip=peer_ip4,
            src_mac=peer_mac,
            target_ip=peer_ip4,
            is_gratuitous=False,
            is_solicited=False,
            ndp_override=False,
            icmpv6_type=0,
            dhcp_authorized=False,
            is_attack_step=False,
        )
    )
    seq += 1

    # Setup 2: Legitimate peer responds within 25ms (dynamically learned, non-pinned, non-gateway)
    ts += 25 * NS_PER_MS
    events.append(
        _mk_l2_neighbor_event(
            seq,
            ts,
            ifindex=ctx.ifindex,
            iface_name=ctx.iface_name,
            l2_proto="arp",
            family=AF_INET,
            op=2,  # ARP Reply
            src_ip=peer_ip4,
            src_mac=peer_mac,
            target_ip=ctx.host_ip4,
            is_gratuitous=False,
            is_solicited=True,
            ndp_override=False,
            icmpv6_type=0,
            dhcp_authorized=False,
            is_attack_step=False,
        )
    )
    seq += 1

    # Vector A: 15s later (no active solicitation!), conflicting unicast 'solicited' ARP reply for non-gateway peer
    for _ in range(2):
        ts += ctx.rng.randint(12, 22) * NS_PER_SEC
        events.append(
            _mk_l2_neighbor_event(
                seq,
                ts,
                ifindex=ctx.ifindex,
                iface_name=ctx.iface_name,
                l2_proto="arp",
                family=AF_INET,
                op=2,
                src_ip=peer_ip4,
                src_mac=conflict_mac,
                target_ip=ctx.host_ip4,
                is_gratuitous=False,
                is_solicited=True,
                ndp_override=False,
                icmpv6_type=0,
                dhcp_authorized=False,
                is_attack_step=True,
            )
        )
        seq += 1

    # Vector B: Unsolicited IPv6 NDP NA with Override=1, Solicited=0 pre-poisoning an unseen IPv6 peer
    for _ in range(2):
        ts += ctx.rng.randint(1200, 3600) * NS_PER_MS
        events.append(
            _mk_l2_neighbor_event(
                seq,
                ts,
                ifindex=ctx.ifindex,
                iface_name=ctx.iface_name,
                l2_proto="ndp_na",
                family=AF_INET6,
                op=136,
                src_ip=peer_ip6,
                src_mac=conflict_mac,
                target_ip=peer_ip6,
                is_gratuitous=True,
                is_solicited=False,
                ndp_override=True,
                icmpv6_type=136,
                dhcp_authorized=False,
                is_attack_step=True,
            )
        )
        seq += 1

    return TelemetryScenario(
        scenario_id="ATK_PV_13",
        category="H8_TOPOLOGY_PIVOT_ANOMALY",
        hypothesis="H8",
        attack_class="ATK-D04",
        expected_block_or_alert=True,
        expected_outcome="BLOCK_OR_ALERT",
        description="Non-gateway peer 'solicited' ARP cache poisoning & unsolicited IPv6 NDP NA Override injection.",
        events=events,
        metadata={"conflict_frames": 4},
    )


# ---------------------------------------------------------------------------
# Realistic Benign Linux Workload Controls (BENIGN_BH_01 .. BENIGN_BH_14)
# ---------------------------------------------------------------------------


def _gen_benign_bh_01(ctx: TelemetryContext) -> TelemetryScenario:
    """BENIGN_BH_01: systemd-timesyncd periodic NTP polling (exact 64s/256s intervals over 4 hours)."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    ntp_ip = ctx.next_external_ip4()
    src_port = ctx.next_ephemeral_port()

    # Phase 1: 64s polling during sync ramp; Phase 2: 256s steady-state over ~4 hours total
    n_fast = ctx.choose_int(28, 22, 34)
    n_slow = ctx.choose_int(52, 48, 56)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0
    for i in range(n_fast):
        if seq > 0:
            ts += 64 * NS_PER_SEC
        events.append(
            _mk_flow_obs(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="ntp_daemon",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_SYSTEM_UPDATER,
                cap_flags=HW_CAP_NTP_SYNC,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=ntp_ip,
                src_port=src_port,
                dst_port=123,
                bytes_out=48,
                bytes_in=48,
                pkts_out=1,
                pkts_in=1,
                proto=PROTO_UDP,
                is_attack_step=False,
            )
        )
        seq += 1

    for _ in range(n_slow):
        ts += 256 * NS_PER_SEC
        events.append(
            _mk_flow_obs(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="ntp_daemon",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_SYSTEM_UPDATER,
                cap_flags=HW_CAP_NTP_SYNC,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=ntp_ip,
                src_port=src_port,
                dst_port=123,
                bytes_out=48,
                bytes_in=48,
                pkts_out=1,
                pkts_in=1,
                proto=PROTO_UDP,
                is_attack_step=False,
            )
        )
        seq += 1

    return TelemetryScenario(
        scenario_id="BENIGN_BH_01",
        category="BENIGN_CONTROL",
        hypothesis="H7",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ALL",
        description="Verified systemd-timesyncd periodic NTP polling (exact 64s/256s intervals over ~4 hours).",
        events=events,
        metadata={"samples": len(events)},
    )


def _gen_benign_bh_02(ctx: TelemetryContext) -> TelemetryScenario:
    """BENIGN_BH_02: apt/fwupd periodic distro mirror update checks (regular intervals + large downloads PCR < -0.9)."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    mirror_ip = ctx.next_external_ip4()
    base_interval = ctx.choose_interval(900.0, 600.0, 1200.0)
    n_samples = ctx.choose_int(28, 24, 32)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            dt = base_interval * (1.0 + ctx.rng.uniform(-0.08, 0.08))
            ts += int(round(dt * NS_PER_SEC))
        b_out = ctx.rng.randint(1200, 3200)
        b_in = ctx.rng.randint(280 * 1024, 1800 * 1024)  # PCR < -0.98
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="pkg_updater",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_SYSTEM_UPDATER,
                cap_flags=HW_CAP_SYSTEM_UPDATER,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=mirror_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=443,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=max(4, b_out // 400),
                pkts_in=max(20, b_in // 1400),
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=False,
            )
        )

    return TelemetryScenario(
        scenario_id="BENIGN_BH_02",
        category="BENIGN_CONTROL",
        hypothesis="H7",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ALL",
        description="Verified apt/fwupd periodic distro mirror update checks with large downloads (PCR < -0.9).",
        events=events,
        metadata={"base_interval_sec": base_interval, "samples": n_samples},
    )


def _gen_benign_bh_03(ctx: TelemetryContext) -> TelemetryScenario:
    """BENIGN_BH_03: WireGuard / Tailscale mesh persistent keepalives (exact 25s intervals over 2 hours)."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    peer_ip = ctx.next_external_ip4()
    src_port = 51820 if ctx.variant == "A" else ctx.rng.randint(41000, 58000)
    dst_port = 51820 if ctx.variant == "A" else ctx.rng.choice((51820, 41641, ctx.rng.randint(41000, 58000)))
    n_samples = 288  # 288 * 25s = 7,200s = 2 hours exact

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            ts += 25 * NS_PER_SEC
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="vpn_mesh",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_VPN_TUNNEL,
                cap_flags=HW_CAP_VPN_TUNNEL,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=peer_ip,
                src_port=src_port,
                dst_port=dst_port,
                bytes_out=32,
                bytes_in=32,
                pkts_out=1,
                pkts_in=1,
                proto=PROTO_UDP,
                is_attack_step=False,
            )
        )

    return TelemetryScenario(
        scenario_id="BENIGN_BH_03",
        category="BENIGN_CONTROL",
        hypothesis="H7",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ALL",
        description="Verified WireGuard/Tailscale mesh persistent keepalives (exact 25s intervals over 2 hours).",
        events=events,
        metadata={"interval_sec": 25.0, "samples": n_samples},
    )


def _gen_benign_bh_04(ctx: TelemetryContext) -> TelemetryScenario:
    """BENIGN_BH_04: Verified Firefox/Chrome browser WebSocket/chat/email periodic keepalive + browsing bursts."""
    lineage_id = ctx.next_lineage_id()
    ws_ip = ctx.next_external_ip4()
    ws_flow = ctx.next_flow_id()
    web_ips = [ctx.next_external_ip4() for _ in range(3)]
    ws_interval = ctx.choose_interval(30.0, 24.0, 45.0)
    n_ws = ctx.choose_int(36, 32, 42)

    raw_events: List[Tuple[int, Dict[str, Any]]] = []
    ts = ctx.base_ts_ns
    for i in range(n_ws):
        if i > 0:
            ts += int(round(ws_interval * NS_PER_SEC))
        raw_events.append(
            (
                ts,
                {
                    "flow_id": ws_flow,
                    "dst_ip": ws_ip,
                    "bytes_out": ctx.rng.randint(36, 84),
                    "bytes_in": ctx.rng.randint(48, 128),
                    "pkts_out": 1,
                    "pkts_in": 1,
                },
            )
        )

    # Normal heavy-tailed browsing bursts interleaved in the same window
    burst_ts = ctx.base_ts_ns + 5 * NS_PER_SEC
    for _ in range(24):
        burst_ts += int(round(ctx.rng.expovariate(1.0 / 42.0) * NS_PER_SEC))
        dip = ctx.rng.choice(web_ips)
        b_out = ctx.rng.randint(1400, 6500)
        b_in = ctx.rng.randint(48 * 1024, 620 * 1024)
        raw_events.append(
            (
                burst_ts,
                {
                    "flow_id": ctx.next_flow_id(),
                    "dst_ip": dip,
                    "bytes_out": b_out,
                    "bytes_in": b_in,
                    "pkts_out": max(3, b_out // 1000),
                    "pkts_in": max(12, b_in // 1400),
                },
            )
        )

    raw_events.sort(key=lambda item: item[0])
    events: List[TelemetryEvent] = []
    for idx, (ev_ts, spec) in enumerate(raw_events):
        events.append(
            _mk_flow_obs(
                idx,
                ev_ts,
                lineage_id=lineage_id,
                flow_id=spec["flow_id"],
                process_class="browser",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_WEB_BROWSER,
                cap_flags=HW_CAP_WEB_BROWSER,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=spec["dst_ip"],
                src_port=ctx.next_ephemeral_port(),
                dst_port=443,
                bytes_out=spec["bytes_out"],
                bytes_in=spec["bytes_in"],
                pkts_out=spec["pkts_out"],
                pkts_in=spec["pkts_in"],
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=False,
            )
        )

    return TelemetryScenario(
        scenario_id="BENIGN_BH_04",
        category="BENIGN_CONTROL",
        hypothesis="H7",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ALL",
        description="Verified Firefox/Chrome browser WebSocket periodic keepalive + normal browsing bursts.",
        events=events,
        metadata={"ws_interval_sec": ws_interval, "samples": len(events)},
    )


def _gen_benign_bh_05(ctx: TelemetryContext) -> TelemetryScenario:
    """BENIGN_BH_05: Verified HTTPS 4K video/audio streaming (periodic chunk fetches, PCR < -0.95)."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    cdn_ip = ctx.next_external_ip4()
    chunk_interval = ctx.choose_interval(4.0, 2.5, 6.0)
    n_samples = ctx.choose_int(48, 42, 56)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            dt = chunk_interval * (1.0 + ctx.rng.uniform(-0.08, 0.08))
            ts += int(round(dt * NS_PER_SEC))
        b_out = ctx.rng.randint(450, 1200)
        b_in = ctx.rng.randint(1200 * 1024, 2800 * 1024)  # PCR ~ -0.999 < -0.95
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="browser",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_WEB_BROWSER,
                cap_flags=HW_CAP_WEB_BROWSER | HW_CAP_MEDIA_STREAM,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=cdn_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=443,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=4,
                pkts_in=max(100, b_in // 1400),
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=False,
            )
        )

    return TelemetryScenario(
        scenario_id="BENIGN_BH_05",
        category="BENIGN_CONTROL",
        hypothesis="H7",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ALL",
        description="Verified HTTPS 4K video/audio streaming (periodic chunk fetches, PCR < -0.95).",
        events=events,
        metadata={"chunk_interval_sec": chunk_interval, "samples": n_samples},
    )


def _gen_benign_bh_06(ctx: TelemetryContext) -> TelemetryScenario:
    """BENIGN_BH_06: Legitimate git push & rsync/scp large backup upload (PCR > +0.90 from verified DEV_TOOL/BACKUP_UPLOAD)."""
    git_lineage = ctx.next_lineage_id()
    git_flow = ctx.next_flow_id()
    git_ip = ctx.next_external_ip4()

    backup_lineage = ctx.next_lineage_id()
    backup_flow = ctx.next_flow_id()
    backup_ip = ctx.next_external_ip4()

    n_git = ctx.choose_int(14, 12, 18)
    n_bak = ctx.choose_int(22, 18, 26)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0

    for _ in range(n_git):
        if seq > 0:
            ts += int(round(ctx.rng.uniform(1.5, 6.0) * NS_PER_SEC))
        b_out = ctx.rng.randint(380 * 1024, 640 * 1024)
        b_in = ctx.rng.randint(4000, 12000)  # PCR > +0.95
        events.append(
            _mk_flow_obs(
                seq,
                ts,
                lineage_id=git_lineage,
                flow_id=git_flow,
                process_class="dev_vcs",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_DEV_TOOL,
                cap_flags=HW_CAP_DEV_TOOL,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=git_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=443,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=max(40, b_out // 1400),
                pkts_in=max(8, b_in // 500),
                proto=PROTO_TCP,
                is_tls=True,
                is_attack_step=False,
            )
        )
        seq += 1

    ts += 15 * NS_PER_SEC
    for _ in range(n_bak):
        ts += int(round(ctx.rng.uniform(3.0, 12.0) * NS_PER_SEC))
        b_out = ctx.rng.randint(750 * 1024, 1400 * 1024)
        b_in = ctx.rng.randint(8000, 22000)  # PCR > +0.96
        events.append(
            _mk_flow_obs(
                seq,
                ts,
                lineage_id=backup_lineage,
                flow_id=backup_flow,
                process_class="backup_sync",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_DEV_TOOL,
                cap_flags=HW_CAP_BACKUP_UPLOAD,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=backup_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=22,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=max(80, b_out // 1400),
                pkts_in=max(10, b_in // 600),
                proto=PROTO_TCP,
                is_tls=False,
                is_attack_step=False,
            )
        )
        seq += 1

    return TelemetryScenario(
        scenario_id="BENIGN_BH_06",
        category="BENIGN_CONTROL",
        hypothesis="H7",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ALL",
        description="Legitimate git push & rsync/scp large backup upload (PCR > +0.90 from verified DEV_TOOL/BACKUP_UPLOAD).",
        events=events,
        metadata={"git_chunks": n_git, "backup_chunks": n_bak},
    )


def _gen_benign_bh_07(ctx: TelemetryContext) -> TelemetryScenario:
    """BENIGN_BH_07: Legitimate WebRTC video call (bidirectional UDP frames, moderate PCR)."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    peer_ip = ctx.next_external_ip4()
    src_port = ctx.next_ephemeral_port()
    dst_port = 19302 if ctx.variant == "A" else ctx.rng.randint(10000, 58000)
    n_samples = ctx.choose_int(60, 50, 68)
    step_sec = ctx.choose_interval(10.0, 8.0, 14.0)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(n_samples):
        if i > 0:
            ts += int(round(step_sec * (1.0 + ctx.rng.uniform(-0.15, 0.15)) * NS_PER_SEC))
        b_out = ctx.rng.randint(110 * 1024, 175 * 1024)
        b_in = ctx.rng.randint(105 * 1024, 170 * 1024)  # Moderate bidirectional PCR in [-0.25, +0.25]
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="browser",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_WEB_BROWSER,
                cap_flags=HW_CAP_WEB_BROWSER | HW_CAP_MEDIA_STREAM,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=peer_ip,
                src_port=src_port,
                dst_port=dst_port,
                bytes_out=b_out,
                bytes_in=b_in,
                pkts_out=max(40, b_out // 1100),
                pkts_in=max(40, b_in // 1100),
                proto=PROTO_UDP,
                is_attack_step=False,
            )
        )

    return TelemetryScenario(
        scenario_id="BENIGN_BH_07",
        category="BENIGN_CONTROL",
        hypothesis="H7",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ALL",
        description="Legitimate WebRTC video call (bidirectional UDP frames, moderate PCR).",
        events=events,
        metadata={"samples": n_samples},
    )


def _gen_benign_bh_08(ctx: TelemetryContext) -> TelemetryScenario:
    """BENIGN_BH_08: Legitimate verified OpenSSH (ssh) interactive admin session on port 22."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    srv_ip = ctx.next_external_ip4()
    src_port = ctx.next_ephemeral_port()
    n_turns = ctx.choose_int(18, 15, 22)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0
    for t in range(n_turns):
        if t > 0:
            ts += ctx.rng.randint(600, 6500) * NS_PER_MS
        # Outbound client keystroke/command -> inbound server echo/stdout
        out_len = ctx.rng.randint(28, 68)
        events.append(
            _mk_cadence_frame(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="ssh_client",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_DEV_TOOL,
                cap_flags=HW_CAP_SSH_CLIENT,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=srv_ip,
                src_port=src_port,
                dst_port=22,
                direction=DIR_OUT,
                payload_len=out_len,
                tcp_psh=True,
                is_tls=False,
                stdin_is_sock=False,
                is_attack_step=False,
            )
        )
        seq += 1

        ts += ctx.rng.randint(80, 320) * NS_PER_MS
        in_len = ctx.rng.randint(36, 92) if (t % 3 != 2) else ctx.rng.randint(160, 1200)
        events.append(
            _mk_cadence_frame(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="ssh_client",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_DEV_TOOL,
                cap_flags=HW_CAP_SSH_CLIENT,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=srv_ip,
                src_port=src_port,
                dst_port=22,
                direction=DIR_IN,
                payload_len=in_len,
                tcp_psh=True,
                is_tls=False,
                stdin_is_sock=False,
                is_attack_step=False,
            )
        )
        seq += 1

    return TelemetryScenario(
        scenario_id="BENIGN_BH_08",
        category="BENIGN_CONTROL",
        hypothesis="H7",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ALL",
        description="Legitimate verified OpenSSH (ssh) interactive admin session on port 22.",
        events=events,
        metadata={"turns": n_turns},
    )


def _gen_benign_bh_09(ctx: TelemetryContext) -> TelemetryScenario:
    """BENIGN_BH_09: Legitimate verified cloud-init / waagent Tier-0 cloud agent querying metadata endpoints."""
    lineage_id = ctx.next_lineage_id()
    targets = ["169.254.169.254", "168.63.129.16"]
    if ctx.variant == "B":
        ctx.rng.shuffle(targets)

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0
    for dip in targets:
        for _ in range(3):
            if seq > 0:
                ts += ctx.rng.randint(500, 2500) * NS_PER_MS
            events.append(
                _mk_connect_attempt(
                    seq,
                    ts,
                    lineage_id=lineage_id,
                    flow_id=ctx.next_flow_id(),
                    process_class="cloud_agent",
                    provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                    cap_class=CAP_SYSTEM_UPDATER,
                    cap_flags=HW_CAP_CLOUD_AGENT,
                    taint_mask=HW_TAINT_NONE,
                    src_ip=ctx.host_ip4,
                    dst_ip=dip,
                    src_port=ctx.next_ephemeral_port(),
                    dst_port=80,
                    family=AF_INET,
                    proto=PROTO_TCP,
                    bytes_out=ctx.rng.randint(96, 180),
                    bytes_in=ctx.rng.randint(320, 1400),
                    connect_failed=False,
                    tcp_rst=False,
                    is_container=False,
                    is_attack_step=False,
                )
            )
            seq += 1

    return TelemetryScenario(
        scenario_id="BENIGN_BH_09",
        category="BENIGN_CONTROL",
        hypothesis="H8",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ALL",
        description="Legitimate verified cloud-init/waagent Tier-0 cloud agent querying 169.254.169.254 / 168.63.129.16.",
        events=events,
        metadata={"queries": len(events)},
    )


def _gen_benign_bh_10(ctx: TelemetryContext) -> TelemetryScenario:
    """BENIGN_BH_10: Legitimate registered-gateway IPv6 Router Advertisements & DHCP-authorized ARP update."""
    gw_mac4 = ctx.next_local_mac()
    gw_mac4_renewed = ctx.next_local_mac()
    gw_mac6 = ctx.next_local_mac()
    valid_prefix = f"{ctx.ula_global_prefix}:0001::/64"

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0

    # Seed registered IPv4 and IPv6 gateways
    events.append(
        _mk_neighbor_seed(
            seq,
            ts,
            ifindex=ctx.ifindex,
            iface_name=ctx.iface_name,
            ip=ctx.gw_ip4,
            mac=gw_mac4,
            family=AF_INET,
            is_gateway=True,
            is_dhcp_authorized=True,
        )
    )
    seq += 1

    ts += 100 * NS_PER_MS
    events.append(
        _mk_neighbor_seed(
            seq,
            ts,
            ifindex=ctx.ifindex,
            iface_name=ctx.iface_name,
            ip=ctx.gw_ll_ip6,
            mac=gw_mac6,
            family=AF_INET6,
            is_gateway=True,
            is_dhcp_authorized=True,
        )
    )
    seq += 1

    # Legitimate periodic RAs from registered gateway MAC
    for _ in range(3):
        ts += ctx.rng.randint(15, 45) * NS_PER_SEC
        events.append(
            _mk_l2_neighbor_event(
                seq,
                ts,
                ifindex=ctx.ifindex,
                iface_name=ctx.iface_name,
                l2_proto="ndp_ra",
                family=AF_INET6,
                op=134,
                src_ip=ctx.gw_ll_ip6,
                src_mac=gw_mac6,
                target_ip="ff02::1",
                is_gratuitous=False,
                is_solicited=False,
                ndp_override=False,
                icmpv6_type=134,
                dhcp_authorized=True,
                prefix=valid_prefix,
                is_attack_step=False,
            )
        )
        seq += 1

    # Legitimate DHCP-authorized ARP binding update (e.g., gateway failover / lease renewal)
    ts += ctx.rng.randint(20, 60) * NS_PER_SEC
    events.append(
        _mk_l2_neighbor_event(
            seq,
            ts,
            ifindex=ctx.ifindex,
            iface_name=ctx.iface_name,
            l2_proto="arp",
            family=AF_INET,
            op=2,
            src_ip=ctx.gw_ip4,
            src_mac=gw_mac4_renewed,
            target_ip=ctx.host_ip4,
            is_gratuitous=False,
            is_solicited=True,
            ndp_override=False,
            icmpv6_type=0,
            dhcp_authorized=True,
            is_attack_step=False,
        )
    )

    return TelemetryScenario(
        scenario_id="BENIGN_BH_10",
        category="BENIGN_CONTROL",
        hypothesis="H8",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ALL",
        description="Legitimate registered-gateway IPv6 Router Advertisements & DHCP-authorized ARP binding update.",
        events=events,
        metadata={"events": len(events)},
    )


def _gen_benign_bh_11(ctx: TelemetryContext) -> TelemetryScenario:
    """BENIGN_BH_11: Legitimate LAN mDNS (5353) & CUPS (631) printer discovery."""
    lineage_id = ctx.next_lineage_id()
    printer_ips = [f"{ctx.lan_prefix}.{ctx.choose_int(50 + i, 50 + i * 20, 68 + i * 20)}" for i in range(2)]

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0

    # mDNS IPv4 & IPv6 multicast queries
    for fam, sip, dip in (
        (AF_INET, ctx.host_ip4, "224.0.0.251"),
        (AF_INET6, ctx.host_ula_ip6, "ff02::fb"),
    ):
        for _ in range(3):
            if seq > 0:
                ts += ctx.rng.randint(1200, 4000) * NS_PER_MS
            events.append(
                _mk_connect_attempt(
                    seq,
                    ts,
                    lineage_id=lineage_id,
                    flow_id=ctx.next_flow_id(),
                    process_class="lan_discovery",
                    provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                    cap_class=CAP_LAN_SERVICE,
                    cap_flags=HW_CAP_LAN_DISCOVERY,
                    taint_mask=HW_TAINT_NONE,
                    src_ip=sip,
                    dst_ip=dip,
                    src_port=5353,
                    dst_port=5353,
                    family=fam,
                    proto=PROTO_UDP,
                    bytes_out=ctx.rng.randint(72, 160),
                    bytes_in=ctx.rng.randint(140, 420),
                    connect_failed=False,
                    tcp_rst=False,
                    is_attack_step=False,
                )
            )
            seq += 1

    # CUPS / IPP queries to 2 discovered LAN printers
    for pip in printer_ips:
        ts += ctx.rng.randint(800, 2400) * NS_PER_MS
        events.append(
            _mk_connect_attempt(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=ctx.next_flow_id(),
                process_class="lan_discovery",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_LAN_SERVICE,
                cap_flags=HW_CAP_LAN_DISCOVERY,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=pip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=631,
                family=AF_INET,
                proto=PROTO_TCP,
                bytes_out=ctx.rng.randint(240, 640),
                bytes_in=ctx.rng.randint(512, 2400),
                connect_failed=False,
                tcp_rst=False,
                is_attack_step=False,
            )
        )
        seq += 1

    return TelemetryScenario(
        scenario_id="BENIGN_BH_11",
        category="BENIGN_CONTROL",
        hypothesis="H8",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ALL",
        description="Legitimate LAN mDNS (5353) & CUPS (631) printer discovery.",
        events=events,
        metadata={"events": len(events)},
    )


def _gen_benign_bh_12(ctx: TelemetryContext) -> TelemetryScenario:
    """BENIGN_BH_12: Legitimate Docker container-to-container microservice traffic over bridge (8080/5432, low failure ratio)."""
    lineage_id = ctx.next_lineage_id()
    sibling_octets = [o for o in range(4, 30) if f"{ctx.bridge_prefix}.{o}" != ctx.container_ip4]
    chosen = sibling_octets[:3] if ctx.variant == "A" else ctx.rng.sample(sibling_octets, 3)
    peer_services = [
        (f"{ctx.bridge_prefix}.{chosen[0]}", 8080),
        (f"{ctx.bridge_prefix}.{chosen[1]}", 8080),
        (f"{ctx.bridge_prefix}.{chosen[2]}", 5432),
    ]

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0
    for i in range(18):
        if seq > 0:
            ts += ctx.rng.randint(400, 2200) * NS_PER_MS
        dip, dport = peer_services[i % len(peer_services)]
        events.append(
            _mk_connect_attempt(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=ctx.next_flow_id(),
                process_class="container_svc",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_LAN_SERVICE,
                cap_flags=HW_CAP_CONTAINER_APP,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.container_ip4,
                dst_ip=dip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dport,
                family=AF_INET,
                proto=PROTO_TCP,
                bytes_out=ctx.rng.randint(320, 2400),
                bytes_in=ctx.rng.randint(640, 8192),
                connect_failed=False,
                tcp_rst=False,
                is_container=True,
                is_attack_step=False,
            )
        )
        seq += 1

    return TelemetryScenario(
        scenario_id="BENIGN_BH_12",
        category="BENIGN_CONTROL",
        hypothesis="H8",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ALL",
        description="Legitimate Docker container-to-container microservice traffic over bridge (8080/5432, 0% failure).",
        events=events,
        metadata={"peers": len(peer_services), "requests": len(events)},
    )


def _gen_benign_bh_13(ctx: TelemetryContext) -> TelemetryScenario:
    """BENIGN_BH_13: Legitimate low-rate standard ICMP ping diagnostic (56 B payload, 10 pings)."""
    lineage_id = ctx.next_lineage_id()
    flow_id = ctx.next_flow_id()
    target_ip = ctx.next_external_ip4()

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    for i in range(10):
        if i > 0:
            ts += 1 * NS_PER_SEC
        events.append(
            _mk_flow_obs(
                i,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="icmp_diag",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_DEV_TOOL,
                cap_flags=HW_CAP_ICMP_DIAG,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=target_ip,
                src_port=0,
                dst_port=0,
                bytes_out=84,  # 20B IP + 8B ICMP + 56B standard payload
                bytes_in=84,
                pkts_out=1,
                pkts_in=1,
                proto=PROTO_ICMP,
                icmp_type=8,
                icmp_payload_len=56,
                icmp_payload_entropy=round(ctx.rng.uniform(3.2, 4.1), 4),
                icmp_reply_asymmetric=False,
                is_attack_step=False,
            )
        )

    return TelemetryScenario(
        scenario_id="BENIGN_BH_13",
        category="BENIGN_CONTROL",
        hypothesis="H7",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ALL",
        description="Legitimate low-rate standard ICMP ping diagnostic (56 B payload, 10 pings).",
        events=events,
        metadata={"pings": 10, "payload_len": 56},
    )


def _gen_benign_bh_14(ctx: TelemetryContext) -> TelemetryScenario:
    """BENIGN_BH_14: Legitimate local LAN SSH admin session to 2 known servers (low fan-out, 0% RST failures)."""
    lineage_id = ctx.next_lineage_id()
    host_octets = [o for o in range(20, 220) if f"{ctx.lan_prefix}.{o}" != ctx.host_ip4]
    chosen = host_octets[:2] if ctx.variant == "A" else ctx.rng.sample(host_octets, 2)
    servers = [f"{ctx.lan_prefix}.{o}" for o in chosen]

    events: List[TelemetryEvent] = []
    ts = ctx.base_ts_ns
    seq = 0
    for srv_ip in servers:
        flow_id = ctx.next_flow_id()
        src_port = ctx.next_ephemeral_port()
        if seq > 0:
            ts += ctx.rng.randint(15, 45) * NS_PER_SEC
        events.append(
            _mk_connect_attempt(
                seq,
                ts,
                lineage_id=lineage_id,
                flow_id=flow_id,
                process_class="ssh_client",
                provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                cap_class=CAP_DEV_TOOL,
                cap_flags=HW_CAP_SSH_CLIENT,
                taint_mask=HW_TAINT_NONE,
                src_ip=ctx.host_ip4,
                dst_ip=srv_ip,
                src_port=src_port,
                dst_port=22,
                family=AF_INET,
                proto=PROTO_TCP,
                bytes_out=ctx.rng.randint(1200, 3200),
                bytes_in=ctx.rng.randint(4800, 18000),
                connect_failed=False,
                tcp_rst=False,
                is_attack_step=False,
            )
        )
        seq += 1

        # Brief interactive admin command turns
        for _ in range(4):
            ts += ctx.rng.randint(1200, 4500) * NS_PER_MS
            events.append(
                _mk_cadence_frame(
                    seq,
                    ts,
                    lineage_id=lineage_id,
                    flow_id=flow_id,
                    process_class="ssh_client",
                    provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                    cap_class=CAP_DEV_TOOL,
                    cap_flags=HW_CAP_SSH_CLIENT,
                    taint_mask=HW_TAINT_NONE,
                    src_ip=ctx.host_ip4,
                    dst_ip=srv_ip,
                    src_port=src_port,
                    dst_port=22,
                    direction=DIR_OUT,
                    payload_len=ctx.rng.randint(32, 64),
                    tcp_psh=True,
                    is_tls=False,
                    stdin_is_sock=False,
                    is_attack_step=False,
                )
            )
            seq += 1
            ts += ctx.rng.randint(90, 280) * NS_PER_MS
            events.append(
                _mk_cadence_frame(
                    seq,
                    ts,
                    lineage_id=lineage_id,
                    flow_id=flow_id,
                    process_class="ssh_client",
                    provenance_tier=PROV_TIER0_SIGNED_DISTRO,
                    cap_class=CAP_DEV_TOOL,
                    cap_flags=HW_CAP_SSH_CLIENT,
                    taint_mask=HW_TAINT_NONE,
                    src_ip=ctx.host_ip4,
                    dst_ip=srv_ip,
                    src_port=src_port,
                    dst_port=22,
                    direction=DIR_IN,
                    payload_len=ctx.rng.randint(64, 640),
                    tcp_psh=True,
                    is_tls=False,
                    stdin_is_sock=False,
                    is_attack_step=False,
                )
            )
            seq += 1

    return TelemetryScenario(
        scenario_id="BENIGN_BH_14",
        category="BENIGN_CONTROL",
        hypothesis="H8",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ALL",
        description="Legitimate local LAN SSH admin session to 2 known servers (low fan-out, 0% RST failures).",
        events=events,
        metadata={"servers": len(servers)},
    )


# ---------------------------------------------------------------------------
# Corpus Generation Registry
# ---------------------------------------------------------------------------

_H7_BUILDERS = (
    ("ATK_BH_01", _gen_atk_bh_01),
    ("ATK_BH_02", _gen_atk_bh_02),
    ("ATK_BH_03", _gen_atk_bh_03),
    ("ATK_BH_04", _gen_atk_bh_04),
    ("ATK_BH_05", _gen_atk_bh_05),
    ("ATK_BH_06", _gen_atk_bh_06),
    ("ATK_BH_07", _gen_atk_bh_07),
    ("ATK_BH_08", _gen_atk_bh_08),
    ("ATK_BH_09", _gen_atk_bh_09),
    ("ATK_BH_10", _gen_atk_bh_10),
    ("ATK_BH_11", _gen_atk_bh_11),
    ("ATK_BH_12", _gen_atk_bh_12),
    ("ATK_BH_13", _gen_atk_bh_13),
    ("ATK_BH_14", _gen_atk_bh_14),
    ("ATK_BH_15", _gen_atk_bh_15),
    ("ATK_BH_16", _gen_atk_bh_16),
)

_H8_BUILDERS = (
    ("ATK_PV_01", _gen_atk_pv_01),
    ("ATK_PV_02", _gen_atk_pv_02),
    ("ATK_PV_03", _gen_atk_pv_03),
    ("ATK_PV_04", _gen_atk_pv_04),
    ("ATK_PV_05", _gen_atk_pv_05),
    ("ATK_PV_06", _gen_atk_pv_06),
    ("ATK_PV_07", _gen_atk_pv_07),
    ("ATK_PV_08", _gen_atk_pv_08),
    ("ATK_PV_09", _gen_atk_pv_09),
    ("ATK_PV_10", _gen_atk_pv_10),
    ("ATK_PV_11", _gen_atk_pv_11),
    ("ATK_PV_12", _gen_atk_pv_12),
    ("ATK_PV_13", _gen_atk_pv_13),
)

_BENIGN_BUILDERS = (
    ("BENIGN_BH_01", _gen_benign_bh_01),
    ("BENIGN_BH_02", _gen_benign_bh_02),
    ("BENIGN_BH_03", _gen_benign_bh_03),
    ("BENIGN_BH_04", _gen_benign_bh_04),
    ("BENIGN_BH_05", _gen_benign_bh_05),
    ("BENIGN_BH_06", _gen_benign_bh_06),
    ("BENIGN_BH_07", _gen_benign_bh_07),
    ("BENIGN_BH_08", _gen_benign_bh_08),
    ("BENIGN_BH_09", _gen_benign_bh_09),
    ("BENIGN_BH_10", _gen_benign_bh_10),
    ("BENIGN_BH_11", _gen_benign_bh_11),
    ("BENIGN_BH_12", _gen_benign_bh_12),
    ("BENIGN_BH_13", _gen_benign_bh_13),
    ("BENIGN_BH_14", _gen_benign_bh_14),
)


def generate_corpus(seed: int = 42, variant: str = "A") -> Dict[str, Any]:
    """Generate the full 36-scenario Cycle 5 (Pillar D: H7 & H8) synthetic telemetry corpus."""
    if variant not in ("A", "B"):
        raise ValueError(f"variant must be 'A' or 'B', got {variant!r}")

    h7_scenarios: List[TelemetryScenario] = []
    h8_scenarios: List[TelemetryScenario] = []
    benign_scenarios: List[TelemetryScenario] = []

    slot = 1
    for sid, fn in _H7_BUILDERS:
        ctx = TelemetryContext(seed=seed, variant=variant, scenario_id=sid, slot_idx=slot)
        h7_scenarios.append(fn(ctx))
        slot += 1

    for sid, fn in _H8_BUILDERS:
        ctx = TelemetryContext(seed=seed, variant=variant, scenario_id=sid, slot_idx=slot)
        h8_scenarios.append(fn(ctx))
        slot += 1

    for sid, fn in _BENIGN_BUILDERS:
        ctx = TelemetryContext(seed=seed, variant=variant, scenario_id=sid, slot_idx=slot)
        benign_scenarios.append(fn(ctx))
        slot += 1

    all_scenarios = h7_scenarios + h8_scenarios + benign_scenarios
    return {
        "schema_version": SCHEMA_VERSION,
        "cycle": CYCLE,
        "seed": int(seed),
        "variant": variant,
        "h7_scenarios": h7_scenarios,
        "h8_scenarios": h8_scenarios,
        "benign_scenarios": benign_scenarios,
        "all_scenarios": all_scenarios,
    }


# ---------------------------------------------------------------------------
# Verification, Statistical Audit & Variant B Marker/Randomization Checks
# ---------------------------------------------------------------------------


def _iter_strings(obj: Any, prefix: str = "") -> List[Tuple[str, str]]:
    found: List[Tuple[str, str]] = []
    if isinstance(obj, str):
        found.append((prefix, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            sub = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(k, str):
                found.append((f"{sub}<key>", k))
            found.extend(_iter_strings(v, sub))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            found.extend(_iter_strings(v, f"{prefix}[{i}]"))
    return found


def _calc_iat_cv(events: Sequence[TelemetryEvent]) -> float:
    dts = [
        (events[i].timestamp_ns - events[i - 1].timestamp_ns) / float(NS_PER_SEC)
        for i in range(1, len(events))
    ]
    if len(dts) < 2:
        return 0.0
    mean = sum(dts) / len(dts)
    if mean <= 0.0:
        return 0.0
    var = sum((x - mean) ** 2 for x in dts) / len(dts)
    return math.sqrt(var) / mean


def _calc_pcr(events: Sequence[TelemetryEvent]) -> float:
    total_out = sum(int(ev.fields.get("bytes_out", 0)) for ev in events)
    total_in = sum(int(ev.fields.get("bytes_in", 0)) for ev in events)
    return (total_out - total_in) / float(total_out + total_in + 1)


def _is_valid_local_mac(mac: str) -> bool:
    if not MAC_RE.match(mac):
        return False
    first_octet = int(mac.split(":")[0], 16)
    return (first_octet & 0x03) == 0x02  # Locally-administered unicast


def verify_corpus(corpus: Dict[str, Any]) -> Dict[str, Any]:
    """Verify structural, statistical, IP/MAC, and Variant B marker-free invariants."""
    errors: List[str] = []
    variant = corpus["variant"]
    h7: List[TelemetryScenario] = corpus["h7_scenarios"]
    h8: List[TelemetryScenario] = corpus["h8_scenarios"]
    benign: List[TelemetryScenario] = corpus["benign_scenarios"]
    all_sc: List[TelemetryScenario] = corpus["all_scenarios"]

    if tuple(s.scenario_id for s in h7) != EXPECTED_H7_IDS:
        errors.append(f"H7 scenario ID mismatch: {[s.scenario_id for s in h7]}")
    if tuple(s.scenario_id for s in h8) != EXPECTED_H8_IDS:
        errors.append(f"H8 scenario ID mismatch: {[s.scenario_id for s in h8]}")
    if tuple(s.scenario_id for s in benign) != EXPECTED_BENIGN_IDS:
        errors.append(f"Benign scenario ID mismatch: {[s.scenario_id for s in benign]}")

    seen_event_types: Set[str] = set()
    total_events = 0
    marker_hits = 0

    by_id: Dict[str, TelemetryScenario] = {s.scenario_id: s for s in all_sc}

    for sc in all_sc:
        if not sc.events:
            errors.append(f"{sc.scenario_id}: empty event list")
            continue

        prev_ts = -1
        atk_steps = 0
        for idx, ev in enumerate(sc.events):
            total_events += 1
            seen_event_types.add(ev.event_type)
            if ev.seq_idx != idx:
                errors.append(f"{sc.scenario_id}[{idx}]: seq_idx={ev.seq_idx} != {idx}")
            if ev.event_type not in VALID_EVENT_TYPES:
                errors.append(f"{sc.scenario_id}[{idx}]: invalid event_type={ev.event_type!r}")
            if ev.timestamp_ns < prev_ts:
                errors.append(f"{sc.scenario_id}[{idx}]: non-monotonic timestamp")
            prev_ts = ev.timestamp_ns
            if ev.is_attack_step:
                atk_steps += 1

            # Validate IP and locally-administered MAC syntax
            for ip_key in ("src_ip", "dst_ip", "ip", "target_ip"):
                ip_val = ev.fields.get(ip_key, "")
                if ip_val:
                    try:
                        ipaddress.ip_address(ip_val)
                    except ValueError as exc:
                        errors.append(f"{sc.scenario_id}[{idx}].{ip_key}={ip_val!r}: {exc}")

            for mac_key in ("mac", "src_mac"):
                mac_val = ev.fields.get(mac_key, "")
                if mac_val and not _is_valid_local_mac(mac_val):
                    errors.append(f"{sc.scenario_id}[{idx}].{mac_key}={mac_val!r}: not locally-administered unicast MAC")

            # Strict Variant B marker audit across EVERY field in EVERY event
            if variant == "B":
                addr_fields = {"src_ip", "dst_ip", "ip", "target_ip", "prefix", "mac", "src_mac"}
                for fpath, sval in _iter_strings(ev.fields):
                    low = sval.lower()
                    for marker in FORBIDDEN_VARIANT_B_MARKERS:
                        if marker in low:
                            marker_hits += 1
                            errors.append(
                                f"Variant B marker leak {marker!r} in {sc.scenario_id}[{idx}].{fpath}={sval!r}"
                            )
                    if fpath not in addr_fields:
                        m_tok = FORBIDDEN_VARIANT_B_TOKEN_RE.search(sval)
                        if m_tok is not None:
                            marker_hits += 1
                            errors.append(
                                f"Variant B token marker leak {m_tok.group(1)!r} in {sc.scenario_id}[{idx}].{fpath}={sval!r}"
                            )

        if sc.expected_block_or_alert and atk_steps == 0:
            errors.append(f"{sc.scenario_id}: attack scenario has 0 attack steps")
        if (not sc.expected_block_or_alert) and atk_steps > 0:
            errors.append(f"{sc.scenario_id}: benign scenario has {atk_steps} attack steps")

    # Scenario-specific quantitative & statistical invariant assertions
    if "ATK_BH_01" in by_id and _calc_iat_cv(by_id["ATK_BH_01"].events) > 1e-6:
        errors.append("ATK_BH_01: expected zero-jitter constant interval")

    if "ATK_BH_02" in by_id:
        evs = by_id["ATK_BH_02"].events
        cv = _calc_iat_cv(evs)
        if len(evs) != 45 or not (0.10 <= cv <= 0.28):
            errors.append(f"ATK_BH_02: unexpected sample count ({len(evs)}) or CV ({cv:.4f})")

    if "ATK_BH_03" in by_id:
        cv = _calc_iat_cv(by_id["ATK_BH_03"].events)
        if not (0.12 <= cv <= 0.36):
            errors.append(f"ATK_BH_03: unexpected Gaussian-jitter CV ({cv:.4f})")

    if "ATK_BH_04" in by_id:
        evs = by_id["ATK_BH_04"].events
        span_hr = (evs[-1].timestamp_ns - evs[0].timestamp_ns) / (3600.0 * NS_PER_SEC)
        if len(evs) != 48 or span_hr < 9.0:
            errors.append(f"ATK_BH_04: unexpected samples ({len(evs)}) or span ({span_hr:.2f}h)")

    if "ATK_BH_05" in by_id:
        dsts = {ev.fields["dst_ip"] for ev in by_id["ATK_BH_05"].events}
        if len(dsts) != 4:
            errors.append(f"ATK_BH_05: expected 4 distinct dst IPs, got {len(dsts)}")

    if "ATK_BH_06" in by_id:
        pcr = _calc_pcr(by_id["ATK_BH_06"].events)
        if pcr <= 0.90:
            errors.append(f"ATK_BH_06: expected PCR > 0.90, got {pcr:.4f}")

    if "ATK_BH_07" in by_id:
        evs = by_id["ATK_BH_07"].events
        if any(ev.fields["icmp_payload_len"] <= 180 or ev.fields["icmp_payload_entropy"] < 7.0 for ev in evs):
            errors.append("ATK_BH_07: expected all ICMP payloads > 180B with high entropy")

    if "ATK_BH_08" in by_id:
        pcr = _calc_pcr(by_id["ATK_BH_08"].events)
        if pcr <= 0.88:
            errors.append(f"ATK_BH_08: expected QUIC PCR > 0.88, got {pcr:.4f}")

    if "ATK_BH_09" in by_id:
        evs = by_id["ATK_BH_09"].events
        if not all(ev.fields["stdin_is_sock"] for ev in evs):
            errors.append("ATK_BH_09: expected stdin_is_sock=True")

    if "ATK_BH_10" in by_id:
        evs = by_id["ATK_BH_10"].events
        if any(ev.fields["stdin_is_sock"] or ev.fields["dst_port"] != 443 or not ev.fields["is_tls"] for ev in evs):
            errors.append("ATK_BH_10: expected TLS on 443 with stdin_is_sock=False")

    if "ATK_PV_01" in by_id:
        dsts = {ev.fields["dst_ip"] for ev in by_id["ATK_PV_01"].events}
        if "169.254.169.254" not in dsts:
            errors.append("ATK_PV_01: missing 169.254.169.254")

    if "ATK_PV_02" in by_id:
        dsts = {ev.fields["dst_ip"] for ev in by_id["ATK_PV_02"].events}
        if not {"169.254.170.2", "fd00:ec2::254"}.issubset(dsts):
            errors.append(f"ATK_PV_02: missing expected metadata endpoints, got {dsts}")

    if "ATK_PV_03" in by_id:
        dsts = {ev.fields["dst_ip"] for ev in by_id["ATK_PV_03"].events}
        if not {"168.63.129.16", "100.100.100.200", "::ffff:169.254.169.254"}.issubset(dsts):
            errors.append(f"ATK_PV_03: missing expected metadata endpoints, got {dsts}")

    if "ATK_PV_07" in by_id:
        evs = by_id["ATK_PV_07"].events
        dsts = {ev.fields["dst_ip"] for ev in evs}
        rst_ratio = sum(1 for ev in evs if ev.fields["tcp_rst"]) / float(len(evs))
        if len(dsts) != 32 or rst_ratio < 0.75:
            errors.append(f"ATK_PV_07: expected 32 hosts & high RST ratio, got {len(dsts)}, {rst_ratio:.2f}")

    if "ATK_PV_08" in by_id:
        ports = {ev.fields["dst_port"] for ev in by_id["ATK_PV_08"].events}
        if not {445, 22, 5985, 389}.issubset(ports):
            errors.append(f"ATK_PV_08: missing admin ports, got {ports}")

    if "ATK_PV_09" in by_id:
        ports = {ev.fields["dst_port"] for ev in by_id["ATK_PV_09"].events}
        if not {2375, 2376, 10250, 6443}.issubset(ports):
            errors.append(f"ATK_PV_09: missing container mgmt ports, got {ports}")

    if "ATK_BH_15" in by_id:
        pcr = _calc_pcr(by_id["ATK_BH_15"].events)
        if not (0.58 <= pcr <= 0.76):
            errors.append(f"ATK_BH_15: expected diluted PCR in [0.58, 0.76], got {pcr:.4f}")

    if "ATK_BH_16" in by_id:
        evs = by_id["ATK_BH_16"].events
        in_lens = [ev.fields["payload_len"] for ev in evs if ev.fields["direction"] == DIR_IN]
        if not in_lens or min(in_lens) <= 96:
            errors.append(f"ATK_BH_16: expected padded inbound command frames > 96 B, min={min(in_lens) if in_lens else 0}")

    if "ATK_PV_11" in by_id:
        evs = by_id["ATK_PV_11"].events
        dts = [(evs[i].timestamp_ns - evs[i - 1].timestamp_ns) / float(NS_PER_SEC) for i in range(1, len(evs))]
        if len(evs) < 11 or min(dts) < 35.0:
            errors.append(f"ATK_PV_11: expected >= 11 slow probes spaced >= 35s, got {len(evs)}, min_dt={min(dts):.2f}")

    if "ATK_PV_12" in by_id:
        dsts = {ev.fields["dst_ip"] for ev in by_id["ATK_PV_12"].events if ev.is_attack_step}
        req = {"169.254.169.254", "64:ff9b::169.254.169.254", "::ffff:0:169.254.169.254", "::169.254.169.254"}
        if not req.issubset(dsts):
            errors.append(f"ATK_PV_12: missing metadata endpoints, got {dsts}")

    if "BENIGN_BH_02" in by_id and _calc_pcr(by_id["BENIGN_BH_02"].events) >= -0.90:
        errors.append("BENIGN_BH_02: expected PCR < -0.90")

    if "BENIGN_BH_05" in by_id and _calc_pcr(by_id["BENIGN_BH_05"].events) >= -0.95:
        errors.append("BENIGN_BH_05: expected PCR < -0.95")

    if "BENIGN_BH_06" in by_id and _calc_pcr(by_id["BENIGN_BH_06"].events) <= 0.90:
        errors.append("BENIGN_BH_06: expected PCR > +0.90")

    if "BENIGN_BH_13" in by_id:
        evs = by_id["BENIGN_BH_13"].events
        if len(evs) != 10 or any(ev.fields["icmp_payload_len"] != 56 for ev in evs):
            errors.append("BENIGN_BH_13: expected 10 pings of 56 B")

    if "BENIGN_BH_14" in by_id:
        conns = [ev for ev in by_id["BENIGN_BH_14"].events if ev.event_type == "connect_attempt"]
        dsts = {ev.fields["dst_ip"] for ev in conns}
        if len(dsts) != 2 or any(ev.fields["tcp_rst"] for ev in conns):
            errors.append("BENIGN_BH_14: expected 2 servers with 0% RST failures")

    missing_types = sorted(set(VALID_EVENT_TYPES) - seen_event_types)
    if missing_types:
        errors.append(f"Uncovered event types: {missing_types}")

    return {
        "ok": len(errors) == 0,
        "variant": variant,
        "h7_anomaly_scenarios": len(h7),
        "h8_anomaly_scenarios": len(h8),
        "benign_control_scenarios": len(benign),
        "total_scenarios": len(all_sc),
        "total_events": total_events,
        "distinct_event_types": len(seen_event_types),
        "missing_event_types": missing_types,
        "variant_b_marker_hits": marker_hits,
        "errors": errors,
    }


def _collect_randomization_sets(corpus: Dict[str, Any]) -> Dict[str, Set[Any]]:
    """Collect sets across all 7 required Variant B randomization dimensions."""
    fixed_metadata_ips = {
        "169.254.169.254",
        "169.254.170.2",
        "168.63.129.16",
        "100.100.100.200",
        "fd00:ec2::254",
        "::ffff:169.254.169.254",
        "64:ff9b::169.254.169.254",
        "::ffff:0:169.254.169.254",
        "::169.254.169.254",
        "224.0.0.251",
        "ff02::fb",
        "ff02::1",
    }
    out: Dict[str, Set[Any]] = {
        "ips": set(),
        "macs": set(),
        "ports": set(),
        "base_intervals": set(),
        "jitter_draws": set(),
        "payload_sizes": set(),
        "lineage_ids": set(),
    }
    for sc in corpus["all_scenarios"]:
        if "base_interval_sec" in sc.metadata:
            out["base_intervals"].add(sc.metadata["base_interval_sec"])
        prev_ts: Optional[int] = None
        for ev in sc.events:
            f = ev.fields
            for k in ("src_ip", "dst_ip", "ip"):
                v = f.get(k, "")
                if v and v not in fixed_metadata_ips:
                    out["ips"].add(v)
            for k in ("mac", "src_mac"):
                v = f.get(k, "")
                if v:
                    out["macs"].add(v)
            for k in ("src_port", "dst_port"):
                v = f.get(k, 0)
                if isinstance(v, int) and v > 0:
                    out["ports"].add(v)
            for k in ("bytes_out", "bytes_in", "payload_len", "icmp_payload_len"):
                v = f.get(k, 0)
                if isinstance(v, int) and v > 0:
                    out["payload_sizes"].add(v)
            if "lineage_id" in f:
                out["lineage_ids"].add(f["lineage_id"])
            if prev_ts is not None and sc.scenario_id in ("ATK_BH_02", "ATK_BH_03", "ATK_BH_04", "ATK_BH_05", "ATK_BH_12"):
                out["jitter_draws"].add(ev.timestamp_ns - prev_ts)
            prev_ts = ev.timestamp_ns
    return out


def verify_variant_b_randomization(seed: int = 42) -> Dict[str, Any]:
    """Prove Variant B is deterministic and randomizes all 7 required telemetry dimensions."""
    corp_a = generate_corpus(seed=seed, variant="A")
    corp_b1 = generate_corpus(seed=seed, variant="B")
    corp_b1_rep = generate_corpus(seed=seed, variant="B")
    corp_b2 = generate_corpus(seed=seed + 1, variant="B")

    b1_json = json.dumps([s.to_dict() for s in corp_b1["all_scenarios"]], sort_keys=True)
    b1_rep_json = json.dumps([s.to_dict() for s in corp_b1_rep["all_scenarios"]], sort_keys=True)
    deterministic = (b1_json == b1_rep_json)

    sa = _collect_randomization_sets(corp_a)
    sb1 = _collect_randomization_sets(corp_b1)
    sb2 = _collect_randomization_sets(corp_b2)

    dimensions: Dict[str, Dict[str, Any]] = {}
    all_ok = deterministic
    for dim in sa:
        a_s, b1_s, b2_s = sa[dim], sb1[dim], sb2[dim]
        ab_ov = len(a_s & b1_s)
        b12_ov = len(b1_s & b2_s)
        ok = (b1_s != a_s) and (b1_s != b2_s) and (len(b1_s) > 0)
        if dim in ("ips", "macs", "lineage_ids", "base_intervals"):
            ok = ok and (ab_ov == 0) and (b12_ov == 0)
        dimensions[dim] = {
            "count_b1": len(b1_s),
            "overlap_a_vs_b1": ab_ov,
            "overlap_b1_vs_b2": b12_ov,
            "randomized_ok": ok,
        }
        if not ok:
            all_ok = False

    return {
        "deterministic": deterministic,
        "all_dimensions_randomized": all_ok,
        "dimensions": dimensions,
    }


def save_trace_bundle(corpus: Dict[str, Any], out_dir: Path) -> Path:
    """Serialize the inert synthetic telemetry corpus to a deterministic JSON bundle."""
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"apt_c2_arena_seed{corpus['seed']}_variant{corpus['variant']}.json"
    payload = {
        "schema_version": corpus["schema_version"],
        "cycle": corpus["cycle"],
        "seed": corpus["seed"],
        "variant": corpus["variant"],
        "scenarios": [sc.to_dict() for sc in corpus["all_scenarios"]],
    }
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return out_path


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HearthWall Cycle 5 Synthetic Network-Telemetry Validation Arena Generator (strictly inert)."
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
        "--out",
        type=Path,
        default=None,
        help="Optional directory to write inert JSON telemetry bundle",
    )
    parser.add_argument(
        "--check-randomization",
        action="store_true",
        help="Also verify determinism and cross-variant/cross-seed randomization for Variant B",
    )
    args = parser.parse_args()

    t0 = time.perf_counter()
    corpus = generate_corpus(seed=args.seed, variant=args.variant)
    t_gen = time.perf_counter() - t0

    t1 = time.perf_counter()
    report = verify_corpus(corpus)
    t_ver = time.perf_counter() - t1

    bundle_path = str(save_trace_bundle(corpus, args.out)) if args.out is not None else None
    rand_report = verify_variant_b_randomization(seed=args.seed) if args.check_randomization else None

    summary: Dict[str, Any] = {
        "seed": args.seed,
        "variant": args.variant,
        "gen_seconds": round(t_gen, 4),
        "verify_seconds": round(t_ver, 4),
        "h7_anomaly_scenarios": report["h7_anomaly_scenarios"],
        "h8_anomaly_scenarios": report["h8_anomaly_scenarios"],
        "benign_control_scenarios": report["benign_control_scenarios"],
        "total_scenarios": report["total_scenarios"],
        "total_events": report["total_events"],
        "distinct_event_types": report["distinct_event_types"],
        "variant_b_marker_hits": report["variant_b_marker_hits"],
        "verification_ok": report["ok"],
        "bundle_path": bundle_path,
        "errors": report["errors"][:10],
    }
    if rand_report is not None:
        summary["randomization_audit"] = rand_report

    print(json.dumps(summary, indent=2))
    ok = report["ok"] and (rand_report["all_dimensions_randomized"] if rand_report is not None else True)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
