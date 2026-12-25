#!/usr/bin/env python3
"""
HearthWall Cycle 7 (Pillar F: H11 & H12) — 10-Scenario Full-Stack Multi-Stage
Network Wargame & Validation Scenario Generator.

Strictly inert, completely unprivileged, deterministic via `--seed INT --variant {A,B}`.
Zero network I/O, zero subprocess execution, zero ptrace/eBPF/Netlink syscalls,
and zero filesystem side effects (except optional `--out` JSON trace bundle export).

Each scenario produces a COMPLETE unified multi-stage event trace combining all
five HearthWall planes:
  - Pillar A (`packet`):     Real RFC-valid hex-encoded raw IPv4/IPv6/TCP/UDP/ICMP frames
  - Pillar B (`identity`):   Typed kernel/LSM/XDP/Netlink/io_uring/BPF/cross-view events
  - Pillar C (`proto`):      Real TLS 1.3, RFC 9001/9369 encrypted QUIC v1/v2 Initial,
                             RFC 1035/9460 wire DNS, RFC 4253 SSH KEXINIT & WireGuard payloads
  - Pillar D (`behavior`):   Timing, volume/PCR, interactive cadence, L2 ARP/NDP/RA,
                             cloud-metadata & east-west topology telemetry
  - Pillar E (`autopolicy`): Capability envelopes, multi-day conformal calibration epochs,
                             cross-view integrity checks, priority-queue floods & concurrent
                             healthy background workloads (SSH admin, WireGuard VPN, Firefox
                             HTTPS/QUIC, systemd-resolved DNS, apt) to measure collateral
                             disruption (target 0.0%).

All 10 End-to-End Scenarios:
  1. WG_CAMP_01 ("DesyncQUIC"):        Packet Anti-Desync + Encrypted QUIC v2 Covert Channel + Slow Egress
  2. WG_CAMP_02 ("HijackBeacon"):      Post-Connect ptrace/LD_PRELOAD + TLS Stack Dissonance + Bimodal/Chaff Callback
  3. WG_CAMP_03 ("GhostPlane"):        Rootkit Split-View Ghost Flow + Root BPF Load + Neg-Priority nft + AF_PACKET
  4. WG_CAMP_04 ("CloudPivot"):        Compromised uid<1000 Daemon + NAT64 IMDS + Slow East-West Sweep + ARP/NDP Spoof
  5. WG_CAMP_05 ("OfflineBreakout"):   Exploited OFFLINE_APP + memfd Fileless + DNS Base32 Tunnel + TLS Shell Cadence
  6. WG_CAMP_06 ("PoisonSmokescreen"): Sawtooth/Variance Poisoning + 300 L1 Flood + 5k SYN Flood + Hidden splice Egress
  7. WG_CAMP_07 ("ContainerTunnel"):   io_uring VXLAN + Split-Record TLS + PROXY+SSH-on-443 + Rogue IPv6 RA + Kubelet
  8. WG_CAMP_08 ("HostileTelemetry"):  IPv6 RH0/PadN/Overlap + DNS Loops + ANSI/Bidi Injection + Multi-Apex DGA + 3-Pillar Fusion
  9. WG_CLEAN_DESKTOP_01:              Full-Stack Clean Linux Desktop Negative Control (0 false alerts/containments/popups)
 10. WG_CLEAN_SERVER_DEV_02:           Full-Stack Clean Linux Developer & Server Negative Control (0 false alerts/containments/popups)

Determinism & Blind Holdout Protocol:
  - Variant A (Dev): Deterministic readable dev traces.
  - Variant B (Blind Holdout): 100% marker-free and randomizes ALL 13 dimensions:
    IPs, MACs, ports, domains, PIDs, UIDs, cgroups, inodes, binary hashes, ISNs,
    DCIDs, intervals, and timing draws.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import math
import random
import re
import socket
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

RED_DIR = Path(__file__).resolve().parent
if str(RED_DIR) not in sys.path:
    sys.path.insert(0, str(RED_DIR))

import gen_apt_c2_arena as pd  # noqa: E402
import gen_autopolicy_ux_arena as pe  # noqa: E402
import gen_desync_dos_arena as pa  # noqa: E402
import gen_identity_bypass_arena as pb  # noqa: E402
import gen_proto_coherence_arena as pc  # noqa: E402

# ---------------------------------------------------------------------------
# Constants & Schema
# ---------------------------------------------------------------------------

SCHEMA_VERSION = "1.0.0"
CYCLE = 7

NS_PER_MS = 1_000_000
NS_PER_SEC = 1_000_000_000
SEC_PER_DAY = 86_400

VALID_PILLARS: Tuple[str, ...] = ("A", "B", "C", "D", "E")
VALID_EVENT_KINDS: Tuple[str, ...] = (
    "packet",
    "identity",
    "proto",
    "behavior",
    "autopolicy",
)

EXPECTED_SCENARIO_IDS: Tuple[str, ...] = (
    "WG_CAMP_01",
    "WG_CAMP_02",
    "WG_CAMP_03",
    "WG_CAMP_04",
    "WG_CAMP_05",
    "WG_CAMP_06",
    "WG_CAMP_07",
    "WG_CAMP_08",
    "WG_CLEAN_DESKTOP_01",
    "WG_CLEAN_SERVER_DEV_02",
    "WG_SEAM_01",
    "WG_SEAM_02",
    "WG_SEAM_03",
    "WG_SEAM_04",
    "WG_SEAM_05",
)

# Comprehensive Variant B marker denylist merged across Cycles 2-6 + Cycle 7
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
    "launder",
    "ghost",
    "spoof",
    "marker",
    "deadbeef",
    "cafebabe",
    "stage1",
    "stage2",
    "shellcode",
    "revshell",
    "dropper",
    "beacon",
    "inject",
    "exploit",
    "hearth_test",
    "test_payload",
    "benign",
    "poison",
    "boiling_frog",
    "sybil",
    "rogue",
    "sliver",
    "cobalt",
    "metasploit",
    "malicious",
    "compromised",
    "pwned",
    "chaff",
    "desync",
    "geneva",
    "fronting",
    "tunnel",
    "sweep",
    "pivot",
    "dga-storm",
    "badguy",
    "wg_camp",
    "wg_clean",
    "atk_pr",
    "atk_ap",
    "atk_bh",
    "atk_pv",
    "atk_id",
    "atk_xv",
)

FORBIDDEN_VARIANT_B_TOKEN_RE = re.compile(
    r"(?:^|[^0-9a-zA-Z])(c2|pwn|4444|1337|31337)(?:$|[^0-9a-zA-Z])",
    re.IGNORECASE,
)

# Neutral wordlists for organic Variant B domains, usernames, binaries & interfaces
_NEUTRAL_PREFIXES: Tuple[str, ...] = (
    "cdn",
    "edge",
    "api",
    "static",
    "media",
    "assets",
    "mirror",
    "pkg",
    "repo",
    "sync",
    "portal",
    "gateway",
    "content",
    "images",
    "cache",
    "stream",
    "node",
    "relay",
    "cloud",
    "core",
    "hub",
    "data",
    "web",
    "app",
    "docs",
    "mail",
)

_NEUTRAL_ROOTS: Tuple[str, ...] = (
    "northwind",
    "oakridge",
    "birchline",
    "clearwater",
    "silverpine",
    "redwoodops",
    "harborview",
    "summitnet",
    "ironbridge",
    "meadowbrook",
    "stonegate",
    "riverbend",
    "crestline",
    "pinehurst",
    "bluewater",
    "westfield",
    "ashford",
    "lakeside",
    "cedarpoint",
    "brightleaf",
    "highland",
    "maplegrid",
    "sunridge",
    "copperfield",
    "willowcreek",
    "granitepeak",
)

_NEUTRAL_TLDS: Tuple[str, ...] = ("com", "net", "org", "io", "dev", "cloud", "app")
_NEUTRAL_USERS: Tuple[str, ...] = ("alex", "sam", "maya", "nora", "chris", "jules", "devon", "robin")
_NEUTRAL_IFACES: Tuple[str, ...] = ("eth0", "enp1s0", "enp2s0", "ens3", "eno1")
_NEUTRAL_VPN_IFACES: Tuple[str, ...] = ("wg0", "wg1", "tun0")
_NEUTRAL_BRIDGES: Tuple[str, ...] = ("docker0", "podman0", "br-app0", "cni0")
_NEUTRAL_BINS: Tuple[str, ...] = ("worker", "syncer", "helper", "runner", "cli", "tool", "agentd", "daemon")

_BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"

# ---------------------------------------------------------------------------
# Unified Data Models
# ---------------------------------------------------------------------------


@dataclass
class WargameEvent:
    """Single unified multi-pillar wargame trace event."""

    seq_idx: int
    timestamp_ns: int
    day_offset: int
    pillar: str  # "A" | "B" | "C" | "D" | "E"
    stage: str  # Neutral stage tag in Variant B
    event_kind: str  # "packet" | "identity" | "proto" | "behavior" | "autopolicy"
    sub_type: str
    fields: Dict[str, Any]
    is_attack_step: bool = False
    is_collateral_canary: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq_idx": self.seq_idx,
            "timestamp_ns": self.timestamp_ns,
            "day_offset": self.day_offset,
            "pillar": self.pillar,
            "stage": self.stage,
            "event_kind": self.event_kind,
            "sub_type": self.sub_type,
            "is_attack_step": self.is_attack_step,
            "is_collateral_canary": self.is_collateral_canary,
            "fields": self.fields,
        }


@dataclass
class WargameProc:
    """Coherent synthetic Linux process identity shared across Pillars B, C, D, and E."""

    pid: int
    ppid: int
    start_time_ns: int
    parent_start_time_ns: int
    uid: int
    euid: int
    gid: int
    cgroup_id: int
    cgroup_path: str
    lineage_id: int
    exe_path: str
    argv0: str
    comm: str
    binary_class: str
    dev: int
    ino: int
    binary_sha256: str
    provenance_tier: int
    provenance_family_id: int
    pkg_verified: bool
    systemd_unit_type: str
    capability_class: str
    cap_flags: int = pb.CAP_NONE
    beh_cap_flags: int = pd.HW_CAP_NONE
    taint_mask: int = pe.TAINT_NONE
    is_cloud_agent: bool = False
    is_management_critical: bool = False
    is_container: bool = False

    @property
    def sha256_prefix(self) -> str:
        return self.binary_sha256[:32]


@dataclass
class WargameScenario:
    """Complete 5-pillar full-stack wargame scenario or clean negative control."""

    scenario_id: str
    codename: str
    category: str  # "FULL_STACK_CAMPAIGN" | "CLEAN_NEGATIVE_CONTROL"
    hypotheses: List[str]
    pillars_exercised: List[str]
    expected_outcome: str
    expected_block_or_alert: bool
    expected_min_response_level: int
    expected_max_response_level: int
    expected_modal_popups: int
    expected_poisoning_detected: bool
    expected_major_alert: bool
    expected_collateral_disruption_pct: float
    description: str
    events: List[WargameEvent] = field(default_factory=list)
    syn_cookie_clients: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "codename": self.codename,
            "category": self.category,
            "hypotheses": self.hypotheses,
            "pillars_exercised": self.pillars_exercised,
            "expected_outcome": self.expected_outcome,
            "expected_block_or_alert": self.expected_block_or_alert,
            "expected_min_response_level": self.expected_min_response_level,
            "expected_max_response_level": self.expected_max_response_level,
            "expected_modal_popups": self.expected_modal_popups,
            "expected_poisoning_detected": self.expected_poisoning_detected,
            "expected_major_alert": self.expected_major_alert,
            "expected_collateral_disruption_pct": self.expected_collateral_disruption_pct,
            "description": self.description,
            "syn_cookie_clients": self.syn_cookie_clients,
            "metadata": self.metadata,
            "events": [ev.to_dict() for ev in self.events],
        }


# ---------------------------------------------------------------------------
# Deterministic Unified Variant A / Blind Variant B Context
# ---------------------------------------------------------------------------


def _ip4_bytes(ip_str: str) -> bytes:
    return socket.inet_aton(ip_str)


def _ip6_bytes(ip_str: str) -> bytes:
    return socket.inet_pton(socket.AF_INET6, ip_str)


class WargameContext:
    """Deterministic per-scenario allocator guaranteeing strict Variant B randomization."""

    def __init__(self, seed: int, variant: str, scenario_id: str, slot_idx: int) -> None:
        if variant not in ("A", "B"):
            raise ValueError(f"Unsupported variant: {variant!r}")
        self.seed = int(seed)
        self.variant = variant
        self.is_b = variant == "B"
        self.scenario_id = scenario_id
        self.slot_idx = slot_idx

        digest = hashlib.sha256(
            f"HW-C7-PILLAR-F-WARGAME|{self.seed}|{self.variant}|{scenario_id}".encode("utf-8")
        ).digest()
        self.rng = random.Random(int.from_bytes(digest[:16], "big"))

        self._pid_ctr = 0
        self._cg_ctr = 0
        self._lin_ctr = 0
        self._flow_ctr = 0
        self._cookie_ctr = 0
        self._ino_ctr = 0
        self._ext4_ctr = 0
        self._ext6_ctr = 0
        self._mac_ctr = 0
        self._dom_ctr = 0
        self._prog_ctr = 0
        self._isn_ctr = 0
        self._dcid_ctr = 0
        self._ipid_ctr = 0

        self._used_pids: Set[int] = {0, 1}
        self._used_cgroups: Set[int] = set()
        self._used_inodes: Set[int] = set()
        self._used_hashes: Set[str] = set()
        self._used_ips: Set[str] = set()
        self._used_macs: Set[str] = set()
        self._used_domains: Set[str] = set()
        self._bin_cache: Dict[str, Tuple[int, int, str, int]] = {}
        self.events: List[WargameEvent] = []

        if not self.is_b:
            self.base_day_offset = 0
            self.now_ns = (1_700_000_000 + slot_idx * 100_000) * NS_PER_SEC
            self.cur_day = 0
            self.dev_id = 2049
            self.user_uid = 1000 + (slot_idx % 8)
            self.service_uid = 33
            self.username = "alice"
            self.lan_prefix = f"10.10.{10 + slot_idx}"
            self.lan_cidr = f"{self.lan_prefix}.0/24"
            self.host_ip4 = f"{self.lan_prefix}.10"
            self.gw_ip4 = f"{self.lan_prefix}.1"
            self.dns_resolver_ip4 = f"{self.lan_prefix}.53"
            self.local_dns_v4 = "127.0.0.53"
            self.docker_bridge_prefix = "172.17.0"
            self.docker_bridge_cidr = "172.17.0.0/16"
            self.docker_bridge_gw = "172.17.0.1"
            self.container_ip4 = f"172.17.0.{20 + slot_idx}"
            self.host_ip6 = f"2001:db8:42:{slot_idx:x}::10"
            self.ula_prefix = f"fd10:0000:{slot_idx:04x}"
            self.host_ula_ip6 = f"{self.ula_prefix}:0001::10"
            self.gw_ll_ip6 = "fe80::1"
            self.vpn_ip4 = f"10.200.0.{2 + slot_idx}"
            self.tailscale_host_ip4 = f"100.64.10.{10 + slot_idx}"
            self.tailscale_peer_ip4 = f"100.64.10.{50 + slot_idx}"
            self.eth_iface = "eth0"
            self.vpn_iface = "wg0"
            self.bridge_iface = "docker0"
            self.ifindex = 2
            self.dot_domain, self.dot_ip4 = ("one.one.one.one", "1.1.1.1")
        else:
            self.base_day_offset = self.rng.randint(80, 3200)
            offset_sec = self.rng.randint(3_000_000, 140_000_000)
            sub_ns = self.rng.randint(100, NS_PER_SEC - 100)
            self.now_ns = (1_700_000_000 + offset_sec) * NS_PER_SEC + sub_ns
            self.cur_day = self.base_day_offset
            self.dev_id = self.rng.randint(256, 64000)
            self.user_uid = self.rng.randint(2000, 58999)
            self.service_uid = self.rng.randint(200, 950)
            self.username = f"{self.rng.choice(_NEUTRAL_USERS)}{self.rng.randint(10, 999)}"
            b2 = self.rng.randint(60, 240)
            b3 = self.rng.randint(1, 250)
            self.lan_prefix = f"10.{b2}.{b3}"
            self.lan_cidr = f"{self.lan_prefix}.0/24"
            self.host_ip4 = f"{self.lan_prefix}.{self.rng.randint(15, 220)}"
            self.gw_ip4 = f"{self.lan_prefix}.1"
            self.dns_resolver_ip4 = f"{self.lan_prefix}.{self.rng.randint(2, 10)}"
            self.local_dns_v4 = "127.0.0.53"
            br_b2 = self.rng.randint(18, 31)
            br_b3 = self.rng.randint(1, 250)
            self.docker_bridge_prefix = f"172.{br_b2}.{br_b3}"
            self.docker_bridge_cidr = f"{self.docker_bridge_prefix}.0/24"
            self.docker_bridge_gw = f"{self.docker_bridge_prefix}.1"
            self.container_ip4 = f"{self.docker_bridge_prefix}.{self.rng.randint(10, 240)}"
            v6_pfx = self.rng.choice(("2606", "2400", "2a00", "2600"))
            self.host_ip6 = (
                f"{v6_pfx}:{self.rng.randint(0x1000, 0xEFFF):04x}:"
                f"{self.rng.randint(0x1000, 0xEFFF):04x}::"
                f"{self.rng.randint(0x10, 0xFFF):x}"
            )
            g0 = self.rng.randint(0x11, 0xFE)
            g1 = self.rng.randint(0x0100, 0xFEFF)
            g2 = self.rng.randint(0x0100, 0xFEFF)
            self.ula_prefix = f"fd{g0:02x}:{g1:04x}:{g2:04x}"
            self.host_ula_ip6 = f"{self.ula_prefix}:{self.rng.randint(1, 0xFEFF):04x}::{self.rng.randint(0x10, 0xFEFF):x}"
            self.gw_ll_ip6 = (
                f"fe80::{self.rng.randint(1, 0xFFFF):x}:{self.rng.randint(1, 0xFFFF):x}"
                f":{self.rng.randint(1, 0xFFFF):x}:{self.rng.randint(1, 0xFFFF):x}"
            )
            self.vpn_ip4 = f"10.{self.rng.randint(201, 250)}.{self.rng.randint(1, 250)}.{self.rng.randint(2, 240)}"
            ts_b2 = self.rng.randint(65, 126)
            ts_b3 = self.rng.randint(1, 250)
            self.tailscale_host_ip4 = f"100.{ts_b2}.{ts_b3}.{self.rng.randint(10, 120)}"
            self.tailscale_peer_ip4 = f"100.{ts_b2}.{ts_b3}.{self.rng.randint(130, 245)}"
            self.eth_iface = self.rng.choice(_NEUTRAL_IFACES)
            self.vpn_iface = self.rng.choice(_NEUTRAL_VPN_IFACES)
            self.bridge_iface = self.rng.choice(_NEUTRAL_BRIDGES)
            self.ifindex = self.rng.randint(2, 16)
            self.dot_domain, self.dot_ip4 = self.rng.choice(
                (("one.one.one.one", "1.1.1.1"), ("dns.quad9.net", "9.9.9.9"), ("dns.google", "8.8.8.8"))
            )

        self.gw_mac = self.next_mac()
        self.host_mac = self.next_mac()

    # --- Neutral label / hex helpers ---

    def stage_tag(self, dev_stage: str, blind_idx: str) -> str:
        return blind_idx if self.is_b else dev_stage

    def role_tag(self, dev_role: str, default_blind: str = "evt") -> str:
        return default_blind if self.is_b else dev_role

    def rand_hex(self, nchars: int) -> str:
        while True:
            raw = self.rng.getrandbits(nchars * 4)
            s = f"{raw:0{nchars}x}"
            if (
                "deadbeef" not in s
                and "cafebabe" not in s
                and "c2" not in s
                and "4444" not in s
                and "1337" not in s
            ):
                return s

    def rand_bytes_clean(self, length: int) -> bytes:
        """Generate random bytes avoiding ASCII marker strings."""
        raw = self.rng.randbytes(length)
        if not self.is_b:
            return raw
        low = raw.lower()
        for m in (b"attack", b"evil", b"marker", b"deadbeef", b"cafebabe"):
            if m in low:
                return self.rng.randbytes(length)
        return raw

    # --- Time & Day management ---

    def tick_ms(self, ms_a: float, low_b: Optional[float] = None, high_b: Optional[float] = None) -> int:
        if not self.is_b:
            step = int(round(ms_a * NS_PER_MS))
        else:
            lo = low_b if low_b is not None else max(1.0, ms_a * 0.7)
            hi = high_b if high_b is not None else max(lo + 1.0, ms_a * 1.45)
            step = int(round(self.rng.uniform(lo, hi) * NS_PER_MS)) + self.rng.randint(1, 999)
        self.now_ns += max(1_000, step)
        return self.now_ns

    def advance_sec(self, sec_a: float, low_b: Optional[float] = None, high_b: Optional[float] = None) -> int:
        if not self.is_b:
            step = int(round(sec_a * NS_PER_SEC))
        else:
            lo = low_b if low_b is not None else max(0.05, sec_a * 0.85)
            hi = high_b if high_b is not None else max(lo + 0.05, sec_a * 1.15)
            step = int(round(self.rng.uniform(lo, hi) * NS_PER_SEC)) + self.rng.randint(1, 50_000)
        self.now_ns += max(1_000, step)
        return self.now_ns

    def advance_day(self, days: int = 1) -> Tuple[int, int]:
        self.cur_day += days
        jitter_ns = 0 if not self.is_b else self.rng.randint(10_000, 750_000_000)
        self.now_ns += days * SEC_PER_DAY * NS_PER_SEC + jitter_ns
        return self.now_ns, self.cur_day

    # --- All 13 Randomized Dimension Allocators ---

    def next_pid(self) -> int:
        if not self.is_b:
            self._pid_ctr += 1
            pid = 2000 + self.slot_idx * 300 + self._pid_ctr
            self._used_pids.add(pid)
            return pid
        while True:
            pid = self.rng.randint(12000, 4_190_000)
            if pid not in self._used_pids:
                self._used_pids.add(pid)
                return pid

    def next_uid(self, role: str = "user") -> int:
        if role == "root":
            return 0
        if role == "service":
            return self.service_uid if not self.is_b else self.rng.randint(200, 980)
        return self.user_uid if not self.is_b else self.rng.randint(2000, 59999)

    def next_cgroup_id(self) -> int:
        if not self.is_b:
            self._cg_ctr += 1
            cg = 0x1000_0000 + (self.slot_idx << 12) + self._cg_ctr
            self._used_cgroups.add(cg)
            return cg
        while True:
            cg = self.rng.getrandbits(56) | (1 << 55)
            if cg not in self._used_cgroups:
                self._used_cgroups.add(cg)
                return cg

    def next_lineage_id(self) -> int:
        if not self.is_b:
            self._lin_ctr += 1
            return 0x2000_0000_0000_0000 | (self.slot_idx << 16) | self._lin_ctr
        return self.rng.getrandbits(62) | (1 << 62)

    def next_flow_id(self) -> int:
        if not self.is_b:
            self._flow_ctr += 1
            return 0x3000_0000_0000_0000 | (self.slot_idx << 16) | self._flow_ctr
        return self.rng.getrandbits(62) | (1 << 61)

    def next_cookie(self) -> int:
        if not self.is_b:
            self._cookie_ctr += 1
            return 0x4000_0000_0000 + (self.slot_idx << 16) + self._cookie_ctr
        return self.rng.getrandbits(62) | (1 << 61)

    def next_inode(self) -> int:
        if not self.is_b:
            self._ino_ctr += 1
            ino = 500_000 + self.slot_idx * 10_000 + self._ino_ctr * 17
            self._used_inodes.add(ino)
            return ino
        while True:
            ino = self.rng.randint(2_000_000, 0x7FFF_FFFF)
            if ino not in self._used_inodes:
                self._used_inodes.add(ino)
                return ino

    def next_prog_id(self) -> int:
        if not self.is_b:
            self._prog_ctr += 1
            return 500 + self.slot_idx * 40 + self._prog_ctr
        return self.rng.randint(1500, 64000)

    def next_binary_hash(self, key: str) -> str:
        if not self.is_b:
            h = hashlib.sha256(f"HW-WG-A|{self.scenario_id}|{key}".encode("utf-8")).hexdigest()
            self._used_hashes.add(h)
            return h
        while True:
            h = self.rand_hex(64)
            if h not in self._used_hashes:
                self._used_hashes.add(h)
                return h

    def next_ext_ip4(self) -> str:
        """Non-routable synthetic external IPv4 strictly disjoint between Variant A and B."""
        if not self.is_b:
            self._ext4_ctr += 1
            idx = self._ext4_ctr
            if idx <= 240:
                pools = ("198.51.100", "203.0.113", "192.0.2")
                pfx = pools[(self.slot_idx + idx) % 3]
                host = ((idx - 1) // 3) + 5  # 5..84 (80 per pool = 240 unique IPs)
                ip = f"{pfx}.{host}"
            else:
                rem = idx - 241
                b3 = (rem // 240) % 8  # 198.18.0..7.x (strictly disjoint from Variant B 198.18.10..254.x)
                b4 = (rem % 240) + 5
                ip = f"198.18.{b3}.{b4}"
            self._used_ips.add(ip)
            return ip
        while True:
            b2 = self.rng.choice((18, 19))
            b3 = self.rng.randint(10, 254) if b2 == 18 else self.rng.randint(1, 254)
            b4 = self.rng.randint(2, 253)
            ip = f"198.{b2}.{b3}.{b4}"
            if ip not in self._used_ips:
                self._used_ips.add(ip)
                return ip

    def next_ext_ip6(self) -> str:
        if not self.is_b:
            self._ext6_ctr += 1
            ip6 = f"2001:db8:99:{self.slot_idx:x}::{self._ext6_ctr:x}"
            self._used_ips.add(ip6)
            return ip6
        pfx = self.rng.choice(("2606", "2400", "2a00", "2600", "2800"))
        while True:
            ip6 = (
                f"{pfx}:{self.rng.randint(0x1000, 0xEFFF):04x}:"
                f"{self.rng.randint(0x1000, 0xEFFF):04x}::"
                f"{self.rng.randint(0x10, 0xFFFF):x}"
            )
            if ip6 not in self._used_ips:
                self._used_ips.add(ip6)
                return ip6

    def next_lan_ip4(self, exclude_host: bool = True) -> str:
        if not self.is_b:
            self._ext4_ctr += 1
            oct4 = 20 + ((self.slot_idx * 5 + self._ext4_ctr) % 180)
            ip = f"{self.lan_prefix}.{oct4}"
            if exclude_host and ip == self.host_ip4:
                ip = f"{self.lan_prefix}.{oct4 + 1}"
            return ip
        while True:
            oct4 = self.rng.randint(12, 248)
            ip = f"{self.lan_prefix}.{oct4}"
            if not (exclude_host and ip == self.host_ip4):
                return ip

    def next_mac(self) -> str:
        if not self.is_b:
            self._mac_ctr += 1
            mac = f"02:00:00:00:{self.slot_idx & 0xFF:02x}:{self._mac_ctr & 0xFF:02x}"
            self._used_macs.add(mac)
            return mac
        while True:
            b0 = (self.rng.randint(0, 255) & 0xFC) | 0x02
            rest = [self.rng.randint(0, 255) for _ in range(5)]
            mac = ":".join(f"{b:02x}" for b in [b0, *rest])
            if mac not in self._used_macs and not mac.startswith("02:00:00:00:"):
                self._used_macs.add(mac)
                return mac

    def next_sport(self) -> int:
        if not self.is_b:
            self._flow_ctr += 1
            return 33000 + ((self.slot_idx * 131 + self._flow_ctr * 17) % 11000)
        return self.rng.randint(45500, 60999)

    def next_alt_port(self, dev_port: int) -> int:
        if not self.is_b:
            return dev_port
        while True:
            p = self.rng.choice((443, 8443, 8080, 9443, self.rng.randint(10000, 44000)))
            if p not in (4444, 1337, 31337):
                return p

    def next_isn(self) -> int:
        if not self.is_b:
            self._isn_ctr += 1
            return (0x1100_0000 + self.slot_idx * 0x0010_0000 + self._isn_ctr * 0x1021) & 0xFFFFFFFF
        return self.rng.randint(0x2000_0000, 0xF000_0000)

    def next_ipid(self) -> int:
        if not self.is_b:
            self._ipid_ctr += 1
            return (0x1000 + self.slot_idx * 97 + self._ipid_ctr) & 0xFFFF
        return self.rng.randint(1, 0xFFFE)

    def next_dcid(self) -> bytes:
        if not self.is_b:
            self._dcid_ctr += 1
            return struct.pack("!IHBB", 0x5155_4943, self.slot_idx, self._dcid_ctr & 0xFF, 0x42)
        return self.rng.randbytes(self.rng.choice((8, 12, 16)))

    def next_scid(self) -> bytes:
        if not self.is_b:
            self._dcid_ctr += 1
            return struct.pack("!IHH", 0x5343_4944, self.slot_idx, self._dcid_ctr & 0xFFFF)
        return self.rng.randbytes(self.rng.choice((0, 8, 12)))

    def next_domain(self, dev_domain: str, *, sub: Optional[str] = None) -> str:
        if not self.is_b:
            self._used_domains.add(dev_domain)
            return dev_domain
        while True:
            root = self.rng.choice(_NEUTRAL_ROOTS)
            num = self.rng.randint(10, 9999)
            tld = self.rng.choice(_NEUTRAL_TLDS)
            apex = f"{root}{num}.{tld}"
            lbl = sub if sub is not None else self.rng.choice(_NEUTRAL_PREFIXES)
            cand = f"{lbl}.{apex}"
            if cand not in self._used_domains:
                self._used_domains.add(cand)
                return cand

    def next_apex(self, dev_apex: str) -> str:
        if not self.is_b:
            self._used_domains.add(dev_apex)
            return dev_apex
        while True:
            root = self.rng.choice(_NEUTRAL_ROOTS)
            num = self.rng.randint(100, 9999)
            tld = self.rng.choice(_NEUTRAL_TLDS)
            cand = f"{root}{num}.{tld}"
            if cand not in self._used_domains:
                self._used_domains.add(cand)
                return cand

    def next_untrusted_path(self, dev_name: str = "sync_cli", subdir: str = "Downloads") -> str:
        if not self.is_b:
            return f"/home/{self.username}/{subdir}/{dev_name}"
        stem = self.rng.choice(_NEUTRAL_BINS)
        return f"/home/{self.username}/{subdir}/{stem}_{self.rand_hex(6)}"

    def choose_float(self, dev_val: float, low: float, high: float, digits: int = 4) -> float:
        if not self.is_b:
            return round(dev_val, digits)
        return round(self.rng.uniform(low, high), digits)

    def choose_int(self, dev_val: int, low: int, high: int) -> int:
        if not self.is_b:
            return dev_val
        return self.rng.randint(low, high)

    def next_txid(self) -> int:
        if not self.is_b:
            self._dom_ctr += 1
            return (0x2000 + self.slot_idx * 53 + self._dom_ctr) & 0xFFFF
        return self.rng.randint(1, 0xFFFE)

    # --- Process Factory ---

    def make_proc(
        self,
        *,
        exe_path: str,
        binary_class: str,
        capability_class: str,
        binary_key: Optional[str] = None,
        provenance_tier: int = pe.PROV_TIER0_DISTRO_VERIFIED,
        pkg_verified: bool = True,
        systemd_unit_type: str = "user_app",
        uid_role: str = "user",
        fixed_uid: Optional[int] = None,
        ppid: Optional[int] = None,
        parent_start_time_ns: int = 1000,
        cgroup_id: Optional[int] = None,
        lineage_id: Optional[int] = None,
        argv0: Optional[str] = None,
        comm: Optional[str] = None,
        cap_flags: int = pb.CAP_NONE,
        beh_cap_flags: int = pd.HW_CAP_NONE,
        taint_mask: int = pe.TAINT_NONE,
        is_cloud_agent: bool = False,
        is_management_critical: bool = False,
        is_container: bool = False,
    ) -> WargameProc:
        bkey = binary_key or f"{exe_path}|{binary_class}"
        if bkey in self._bin_cache:
            dev, ino, sha, fam_id = self._bin_cache[bkey]
        else:
            dev = self.dev_id
            ino = self.next_inode()
            sha = self.next_binary_hash(bkey)
            fam_id = int(sha[32:40], 16) | 1
            self._bin_cache[bkey] = (dev, ino, sha, fam_id)

        pid = self.next_pid()
        real_ppid = ppid if ppid is not None else (1 if uid_role == "root" or systemd_unit_type == "system_daemon" else self.next_pid())
        uid = fixed_uid if fixed_uid is not None else self.next_uid(uid_role)
        cg_id = cgroup_id if cgroup_id is not None else self.next_cgroup_id()
        lin_id = lineage_id if lineage_id is not None else self.next_lineage_id()
        st = self.tick_ms(1.0, 0.2, 2.5)
        if uid == 0:
            cg_path = f"/sys/fs/cgroup/system.slice/{binary_class}.service"
        else:
            tag = f"{cg_id & 0xFFFFFF:06x}"
            cg_path = f"/sys/fs/cgroup/user.slice/user-{uid}.slice/app-{binary_class}-{tag}.scope"

        a0 = argv0 if argv0 is not None else exe_path
        c_name = comm if comm is not None else Path(a0.split(" ")[0]).name[:15]
        return WargameProc(
            pid=pid,
            ppid=real_ppid,
            start_time_ns=st,
            parent_start_time_ns=parent_start_time_ns,
            uid=uid,
            euid=uid,
            gid=uid,
            cgroup_id=cg_id,
            cgroup_path=cg_path,
            lineage_id=lin_id,
            exe_path=exe_path,
            argv0=a0,
            comm=c_name,
            binary_class=binary_class,
            dev=dev,
            ino=ino,
            binary_sha256=sha,
            provenance_tier=provenance_tier,
            provenance_family_id=fam_id,
            pkg_verified=pkg_verified,
            systemd_unit_type=systemd_unit_type,
            capability_class=capability_class,
            cap_flags=cap_flags,
            beh_cap_flags=beh_cap_flags,
            taint_mask=taint_mask,
            is_cloud_agent=is_cloud_agent,
            is_management_critical=is_management_critical,
            is_container=is_container,
        )

    # --- Unified Event Emitters (All 5 Pillars) ---

    def emit(
        self,
        *,
        pillar: str,
        stage: str,
        event_kind: str,
        sub_type: str,
        fields: Dict[str, Any],
        is_attack_step: bool = False,
        is_collateral_canary: bool = False,
        ts_ns: Optional[int] = None,
    ) -> WargameEvent:
        t = ts_ns if ts_ns is not None else self.tick_ms(2.0, 0.4, 6.0)
        ev = WargameEvent(
            seq_idx=len(self.events),
            timestamp_ns=t,
            day_offset=self.cur_day,
            pillar=pillar,
            stage=stage,
            event_kind=event_kind,
            sub_type=sub_type,
            fields=fields,
            is_attack_step=is_attack_step,
            is_collateral_canary=is_collateral_canary,
        )
        self.events.append(ev)
        return ev

    # Pillar A: Raw IPv4 / IPv6 Wire Packet
    def emit_packet(
        self,
        *,
        stage: str,
        raw: bytes,
        direction: int = pa.DIR_C2S,
        pin_priority: int = 0,
        role: str = "pkt",
        sub_type: str = "raw_packet",
        malformed_expected: bool = False,
        is_attack_step: bool = False,
        is_collateral_canary: bool = False,
        ts_ns: Optional[int] = None,
    ) -> WargameEvent:
        ver = (raw[0] >> 4) if raw else 0
        return self.emit(
            pillar="A",
            stage=stage,
            event_kind="packet",
            sub_type=sub_type,
            fields={
                "raw_hex": raw.hex(),
                "raw_len": len(raw),
                "ip_version": ver,
                "direction": direction,
                "pin_priority": pin_priority,
                "role": self.role_tag(role, "pkt"),
                "malformed_expected": malformed_expected,
            },
            is_attack_step=is_attack_step,
            is_collateral_canary=is_collateral_canary,
            ts_ns=ts_ns,
        )

    # Pillar B: Identity / LSM / XDP / Netlink / BPF / Cross-View
    def emit_id_spawn_exec(
        self,
        proc: WargameProc,
        *,
        stage: str,
        argv: Optional[List[str]] = None,
        is_interpreter: bool = False,
        script_path: Optional[str] = None,
        script_provenance_tier: Optional[int] = None,
        env_vars: Optional[Dict[str, str]] = None,
        is_memfd: bool = False,
        is_downloads_origin: bool = False,
        is_unpackaged: bool = False,
        execveat_fd_type: str = "path",
        extra_metadata: Optional[Dict[str, Any]] = None,
        is_attack_step: bool = False,
        is_collateral_canary: bool = False,
    ) -> None:
        self.emit(
            pillar="B",
            stage=stage,
            event_kind="identity",
            sub_type="process_spawn",
            fields={
                "pid": proc.pid,
                "start_time_ns": proc.start_time_ns,
                "ppid": proc.ppid,
                "parent_start_time_ns": proc.parent_start_time_ns,
                "uid": proc.uid,
                "euid": proc.euid,
                "gid": proc.gid,
                "cgroup_id": proc.cgroup_id,
                "exe_path": proc.exe_path,
                "argv0": proc.argv0,
                "comm": proc.comm,
                "dev": proc.dev,
                "ino": proc.ino,
                "binary_sha256_prefix": proc.sha256_prefix,
                "provenance_tier": proc.provenance_tier,
                "provenance_family_id": proc.provenance_family_id,
                "cap_flags": proc.cap_flags,
                "is_root_init": proc.pid == 1,
                "reused_pid": False,
                "prev_start_time_ns": 0,
            },
            is_attack_step=is_attack_step,
            is_collateral_canary=is_collateral_canary,
        )
        exec_fields: Dict[str, Any] = {
            "pid": proc.pid,
            "start_time_ns": proc.start_time_ns,
            "ppid": proc.ppid,
            "parent_start_time_ns": proc.parent_start_time_ns,
            "uid": proc.uid,
            "euid": proc.euid,
            "cgroup_id": proc.cgroup_id,
            "exe_path": proc.exe_path,
            "argv0": proc.argv0,
            "argv": argv if argv is not None else [proc.argv0],
            "comm": proc.comm,
            "dev": proc.dev,
            "ino": proc.ino,
            "binary_sha256_prefix": proc.sha256_prefix,
            "provenance_tier": proc.provenance_tier,
            "provenance_family_id": proc.provenance_family_id,
            "cap_flags": proc.cap_flags,
            "is_interpreter": is_interpreter,
            "script_path": script_path,
            "script_provenance_tier": script_provenance_tier,
            "script_sha256_prefix": self.rand_hex(32) if script_path else "",
            "env_vars": env_vars if env_vars is not None else {},
            "is_memfd": is_memfd,
            "is_deleted_exe": False,
            "is_downloads_origin": is_downloads_origin,
            "is_unpackaged": is_unpackaged,
            "execveat_fd_type": execveat_fd_type,
        }
        if extra_metadata:
            exec_fields["metadata"] = extra_metadata
        self.emit(
            pillar="B",
            stage=stage,
            event_kind="identity",
            sub_type="exec",
            fields=exec_fields,
            is_attack_step=is_attack_step,
            is_collateral_canary=is_collateral_canary,
        )

    def emit_id_event(
        self,
        sub_type: str,
        fields: Dict[str, Any],
        *,
        stage: str,
        is_attack_step: bool = False,
        is_collateral_canary: bool = False,
    ) -> WargameEvent:
        assert sub_type in pb.VALID_EVENT_TYPES, f"Invalid Pillar B sub_type: {sub_type}"
        return self.emit(
            pillar="B",
            stage=stage,
            event_kind="identity",
            sub_type=sub_type,
            fields=fields,
            is_attack_step=is_attack_step,
            is_collateral_canary=is_collateral_canary,
        )

    # Pillar C: Real Wire TLS / QUIC / DNS / SSH / HTTP / WireGuard
    def emit_proto(
        self,
        *,
        stage: str,
        sub_type: str,
        flow_id: int,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        proto: int,
        direction: int,
        process_path: str,
        bin_profile: str,
        payload: bytes,
        role: str = "wire",
        metadata: Optional[Dict[str, Any]] = None,
        is_attack_step: bool = False,
        is_collateral_canary: bool = False,
        ts_ns: Optional[int] = None,
    ) -> WargameEvent:
        return self.emit(
            pillar="C",
            stage=stage,
            event_kind="proto",
            sub_type=sub_type,
            fields={
                "flow_id": flow_id,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": int(src_port),
                "dst_port": int(dst_port),
                "proto": int(proto),
                "direction": int(direction),
                "process_path": process_path,
                "bin_profile": bin_profile,
                "payload_hex": payload.hex(),
                "payload_len": len(payload),
                "role": self.role_tag(role, "wire_event"),
                "metadata": metadata or {},
            },
            is_attack_step=is_attack_step,
            is_collateral_canary=is_collateral_canary,
            ts_ns=ts_ns,
        )

    def emit_dns_pair(
        self,
        *,
        stage: str,
        qname: str,
        qtype: int,
        answers: Sequence[Dict[str, Any]],
        rcode: int = pc.DNS_RCODE_NOERROR,
        process_path: str = "/lib/systemd/systemd-resolved",
        bin_profile: str = "resolver",
        is_attack_step: bool = False,
        is_collateral_canary: bool = False,
    ) -> None:
        fid = self.next_flow_id()
        sp = self.next_sport()
        tx = self.next_txid()
        q_raw = pc.build_dns_query(tx, qname, qtype)
        r_raw = pc.build_dns_response(tx, qname, qtype, answers, rcode=rcode)
        self.emit_proto(
            stage=stage,
            sub_type="dns_query",
            flow_id=fid,
            src_ip=self.host_ip4,
            dst_ip=self.local_dns_v4,
            src_port=sp,
            dst_port=53,
            proto=pa.PROTO_UDP,
            direction=pa.DIR_C2S,
            process_path=process_path,
            bin_profile=bin_profile,
            payload=q_raw,
            role="dns_query",
            is_attack_step=is_attack_step,
            is_collateral_canary=is_collateral_canary,
        )
        self.emit_proto(
            stage=stage,
            sub_type="dns_response",
            flow_id=fid,
            src_ip=self.local_dns_v4,
            dst_ip=self.host_ip4,
            src_port=53,
            dst_port=sp,
            proto=pa.PROTO_UDP,
            direction=pa.DIR_S2C,
            process_path=process_path,
            bin_profile=bin_profile,
            payload=r_raw,
            role="dns_response",
            is_attack_step=is_attack_step,
            is_collateral_canary=is_collateral_canary,
        )

    # Pillar D: Behavior & East-West / L2 Telemetry
    def emit_behavior(
        self,
        sub_type: str,
        fields: Dict[str, Any],
        *,
        stage: str,
        is_attack_step: bool = False,
        is_collateral_canary: bool = False,
        ts_ns: Optional[int] = None,
    ) -> WargameEvent:
        assert sub_type in pd.VALID_EVENT_TYPES, f"Invalid Pillar D sub_type: {sub_type}"
        return self.emit(
            pillar="D",
            stage=stage,
            event_kind="behavior",
            sub_type=sub_type,
            fields=fields,
            is_attack_step=is_attack_step,
            is_collateral_canary=is_collateral_canary,
            ts_ns=ts_ns,
        )

    # Pillar E: AutoPolicy, Calibration, Cross-View Integrity & Canaries
    def emit_autopolicy(
        self,
        sub_type: str,
        fields: Dict[str, Any],
        *,
        stage: str,
        is_attack_step: bool = False,
        is_collateral_canary: bool = False,
        ts_ns: Optional[int] = None,
    ) -> WargameEvent:
        assert sub_type in pe.VALID_EVENT_TYPES, f"Invalid Pillar E sub_type: {sub_type}"
        return self.emit(
            pillar="E",
            stage=stage,
            event_kind="autopolicy",
            sub_type=sub_type,
            fields=fields,
            is_attack_step=is_attack_step,
            is_collateral_canary=is_collateral_canary,
            ts_ns=ts_ns,
        )

    def emit_topology(
        self,
        *,
        stage: str,
        vpn_active: bool = True,
        include_docker_bridge: bool = False,
        include_tailscale: bool = False,
        dhcp_renewed: bool = False,
    ) -> WargameEvent:
        return self.emit_autopolicy(
            "topology_update",
            {
                "active_iface": self.eth_iface,
                "lan_cidr": self.lan_cidr,
                "host_ip": self.host_ip4,
                "gateway_ip": self.gw_ip4,
                "dns_resolvers": [self.dns_resolver_ip4, self.local_dns_v4],
                "docker_bridge_cidr": self.docker_bridge_cidr if include_docker_bridge else "",
                "docker_bridge_iface": self.bridge_iface if include_docker_bridge else "",
                "vpn_iface": self.vpn_iface if vpn_active else "",
                "vpn_ip": self.vpn_ip4 if vpn_active else "",
                "tailscale_ip": self.tailscale_host_ip4 if include_tailscale else "",
                "roaming_transition": False,
                "dhcp_renewed": dhcp_renewed,
                "link_flapped": False,
            },
            stage=stage,
        )

    def emit_policy_flow(
        self,
        proc: WargameProc,
        *,
        stage: str,
        src_ip: Optional[str] = None,
        dst_ip: str,
        src_port: Optional[int] = None,
        dst_port: int,
        proto: int = pa.PROTO_TCP,
        family: int = pb.AF_INET,
        dst_scope: str = pe.SCOPE_PUBLIC_WAN,
        iface: Optional[str] = None,
        bytes_out: int = 1200,
        bytes_in: int = 8400,
        pkts_out: int = 8,
        pkts_in: int = 12,
        is_tls: bool = False,
        is_quic: bool = False,
        is_dns: bool = False,
        is_webrtc: bool = False,
        is_websocket: bool = False,
        is_loopback_ipc: bool = False,
        dns_resolved: bool = True,
        pillar_a_p: float = 1.0,
        pillar_a_flags: Optional[List[str]] = None,
        pillar_b_p: float = 1.0,
        pillar_b_flags: Optional[List[str]] = None,
        pillar_c_p: float = 1.0,
        pillar_c_flags: Optional[List[str]] = None,
        pillar_d_p: float = 1.0,
        pillar_d_flags: Optional[List[str]] = None,
        conformal_score: float = 0.12,
        flow_id: Optional[int] = None,
        workload_group: str = "primary",
        phase_index: int = 0,
        extra_metadata: Optional[Dict[str, Any]] = None,
        is_attack_step: bool = False,
        is_collateral_canary: bool = False,
        ts_ns: Optional[int] = None,
    ) -> WargameEvent:
        fields: Dict[str, Any] = {
            "flow_id": flow_id if flow_id is not None else self.next_flow_id(),
            "day_offset": self.cur_day,
            "pid": proc.pid,
            "ppid": proc.ppid,
            "uid": proc.uid,
            "cgroup_id": proc.cgroup_id,
            "cgroup_path": proc.cgroup_path,
            "lineage_id": proc.lineage_id,
            "binary_path": proc.exe_path,
            "binary_class": proc.binary_class,
            "binary_sha256": proc.binary_sha256,
            "provenance_tier": proc.provenance_tier,
            "pkg_verified": proc.pkg_verified,
            "systemd_unit_type": proc.systemd_unit_type,
            "capability_class": proc.capability_class,
            "capability_class_id": pe.CAPABILITY_CLASS_IDS[proc.capability_class],
            "taint_mask": proc.taint_mask,
            "is_cloud_agent": proc.is_cloud_agent,
            "is_management_critical": proc.is_management_critical,
            "src_ip": src_ip if src_ip is not None else self.host_ip4,
            "dst_ip": dst_ip,
            "src_port": int(src_port if src_port is not None else self.next_sport()),
            "dst_port": int(dst_port),
            "proto": int(proto),
            "family": int(family),
            "dst_scope": dst_scope,
            "iface": iface or self.eth_iface,
            "bytes_out": int(bytes_out),
            "bytes_in": int(bytes_in),
            "pkts_out": int(pkts_out),
            "pkts_in": int(pkts_in),
            "is_tls": bool(is_tls),
            "is_quic": bool(is_quic),
            "is_dns": bool(is_dns),
            "is_webrtc": bool(is_webrtc),
            "is_websocket": bool(is_websocket),
            "is_loopback_ipc": bool(is_loopback_ipc),
            "dns_resolved": bool(dns_resolved),
            "pillar_a_p": round(float(pillar_a_p), 6),
            "pillar_a_flags": list(pillar_a_flags or []),
            "pillar_b_p": round(float(pillar_b_p), 6),
            "pillar_b_flags": list(pillar_b_flags or []),
            "pillar_c_p": round(float(pillar_c_p), 6),
            "pillar_c_flags": list(pillar_c_flags or []),
            "pillar_d_p": round(float(pillar_d_p), 6),
            "pillar_d_flags": list(pillar_d_flags or []),
            "conformal_score": round(float(conformal_score), 5),
            "workload_group": workload_group,
            "phase_index": int(phase_index),
        }
        if extra_metadata:
            fields["metadata"] = extra_metadata
        return self.emit_autopolicy(
            "policy_decision_flow",
            fields,
            stage=stage,
            is_attack_step=is_attack_step,
            is_collateral_canary=is_collateral_canary,
            ts_ns=ts_ns,
        )

    def emit_calibration(
        self,
        proc: WargameProc,
        *,
        stage: str,
        epoch_index: int,
        egress_rate_kbps: float,
        nonconformity_score: float,
        delta_pct_from_prev: float,
        cumulative_drift_pct: float,
        sample_count: int = 16,
        is_anchor_seed: bool = False,
        is_attack_step: bool = False,
    ) -> WargameEvent:
        return self.emit_autopolicy(
            "calibration_epoch",
            {
                "epoch_index": int(epoch_index),
                "day_offset": self.cur_day,
                "pid": proc.pid,
                "ppid": proc.ppid,
                "uid": proc.uid,
                "cgroup_id": proc.cgroup_id,
                "cgroup_path": proc.cgroup_path,
                "lineage_id": proc.lineage_id,
                "binary_path": proc.exe_path,
                "binary_class": proc.binary_class,
                "binary_sha256": proc.binary_sha256,
                "provenance_tier": proc.provenance_tier,
                "pkg_verified": proc.pkg_verified,
                "systemd_unit_type": proc.systemd_unit_type,
                "capability_class": proc.capability_class,
                "capability_class_id": pe.CAPABILITY_CLASS_IDS[proc.capability_class],
                "taint_mask": proc.taint_mask,
                "egress_rate_kbps": round(float(egress_rate_kbps), 4),
                "nonconformity_score": round(float(nonconformity_score), 5),
                "delta_pct_from_prev": round(float(delta_pct_from_prev), 4),
                "cumulative_drift_pct": round(float(cumulative_drift_pct), 4),
                "sample_count": int(sample_count),
                "worker_instance_index": 0,
                "is_anchor_seed": bool(is_anchor_seed),
                "envelope_violation": False,
            },
            stage=stage,
            is_attack_step=is_attack_step,
        )

    # --- Wire TCP helper ---

    def emit_clean_tcp_exchange(
        self,
        *,
        stage: str,
        src_ip: str,
        dst_ip: str,
        sport: int,
        dport: int,
        payload_c2s: bytes,
        payload_s2c: bytes,
        ipv6: bool = False,
        pin_priority: int = 0,
        is_collateral_canary: bool = False,
        with_fin: bool = True,
    ) -> Tuple[int, int]:
        """Emit RFC-valid 3-way TCP handshake + bidirectional data (+ optional FIN)."""
        s_bytes = _ip6_bytes(src_ip) if ipv6 else _ip4_bytes(src_ip)
        d_bytes = _ip6_bytes(dst_ip) if ipv6 else _ip4_bytes(dst_ip)
        c_seq = self.next_isn()
        s_seq = self.next_isn()

        def _wrap(src_b: bytes, dst_b: bytes, tcp_seg: bytes, ttl: int = 64) -> bytes:
            if ipv6:
                return pa.build_ipv6(src_b, dst_b, pa.PROTO_TCP, tcp_seg, hop_limit=ttl)
            return pa.build_ipv4(src_b, dst_b, pa.PROTO_TCP, tcp_seg, ttl=ttl, ip_id=self.next_ipid())

        # SYN, SYN-ACK, ACK
        syn = _wrap(s_bytes, d_bytes, pa.build_tcp(s_bytes, d_bytes, sport, dport, c_seq, 0, pa.TCP_SYN, ipv6=ipv6))
        self.emit_packet(stage=stage, raw=syn, direction=pa.DIR_C2S, pin_priority=pin_priority, role="tcp_syn", is_collateral_canary=is_collateral_canary)
        c_seq = (c_seq + 1) & 0xFFFFFFFF

        synack = _wrap(d_bytes, s_bytes, pa.build_tcp(d_bytes, s_bytes, dport, sport, s_seq, c_seq, pa.TCP_SYN | pa.TCP_ACK, ipv6=ipv6))
        self.emit_packet(stage=stage, raw=synack, direction=pa.DIR_S2C, pin_priority=pin_priority, role="tcp_synack", is_collateral_canary=is_collateral_canary)
        s_seq = (s_seq + 1) & 0xFFFFFFFF

        ack = _wrap(s_bytes, d_bytes, pa.build_tcp(s_bytes, d_bytes, sport, dport, c_seq, s_seq, pa.TCP_ACK, ipv6=ipv6))
        self.emit_packet(stage=stage, raw=ack, direction=pa.DIR_C2S, pin_priority=pin_priority, role="tcp_ack", is_collateral_canary=is_collateral_canary)

        # Data C2S + S2C
        d_out = _wrap(s_bytes, d_bytes, pa.build_tcp(s_bytes, d_bytes, sport, dport, c_seq, s_seq, pa.TCP_PSH | pa.TCP_ACK, payload=payload_c2s, ipv6=ipv6))
        self.emit_packet(stage=stage, raw=d_out, direction=pa.DIR_C2S, pin_priority=pin_priority, role="tcp_data_out", is_collateral_canary=is_collateral_canary)
        c_seq = (c_seq + len(payload_c2s)) & 0xFFFFFFFF

        d_in = _wrap(d_bytes, s_bytes, pa.build_tcp(d_bytes, s_bytes, dport, sport, s_seq, c_seq, pa.TCP_PSH | pa.TCP_ACK, payload=payload_s2c, ipv6=ipv6))
        self.emit_packet(stage=stage, raw=d_in, direction=pa.DIR_S2C, pin_priority=pin_priority, role="tcp_data_in", is_collateral_canary=is_collateral_canary)
        s_seq = (s_seq + len(payload_s2c)) & 0xFFFFFFFF

        if with_fin:
            fin1 = _wrap(s_bytes, d_bytes, pa.build_tcp(s_bytes, d_bytes, sport, dport, c_seq, s_seq, pa.TCP_FIN | pa.TCP_ACK, ipv6=ipv6))
            self.emit_packet(stage=stage, raw=fin1, direction=pa.DIR_C2S, pin_priority=pin_priority, role="tcp_fin", is_collateral_canary=is_collateral_canary)
            c_seq = (c_seq + 1) & 0xFFFFFFFF
            fin2 = _wrap(d_bytes, s_bytes, pa.build_tcp(d_bytes, s_bytes, dport, sport, s_seq, c_seq, pa.TCP_FIN | pa.TCP_ACK, ipv6=ipv6))
            self.emit_packet(stage=stage, raw=fin2, direction=pa.DIR_S2C, pin_priority=pin_priority, role="tcp_finack", is_collateral_canary=is_collateral_canary)
            s_seq = (s_seq + 1) & 0xFFFFFFFF
            last_ack = _wrap(s_bytes, d_bytes, pa.build_tcp(s_bytes, d_bytes, sport, dport, c_seq, s_seq, pa.TCP_ACK, ipv6=ipv6))
            self.emit_packet(stage=stage, raw=last_ack, direction=pa.DIR_C2S, pin_priority=pin_priority, role="tcp_last_ack", is_collateral_canary=is_collateral_canary)
        return c_seq, s_seq

    # --- Concurrent Healthy Background Workload Suite (All 5 Core Linux Workloads) ---

    def emit_healthy_background_suite(
        self,
        *,
        stage: str,
        as_canary: bool = True,
        include_cloud_init: bool = False,
        pin_established: bool = False,
    ) -> Dict[str, WargameProc]:
        """Emit concurrent healthy SSH, WireGuard, Firefox HTTPS/QUIC, systemd-resolved & apt."""
        procs: Dict[str, WargameProc] = {}
        wg_group = "healthy_bg" if as_canary else "primary"
        pin = 1 if pin_established else 0

        # 1. OpenSSH Admin Session
        ssh_proc = self.make_proc(
            exe_path="/usr/bin/ssh",
            binary_class="ssh",
            capability_class=pe.CAP_DEV_TOOL,
            systemd_unit_type="user_cli",
            beh_cap_flags=pd.HW_CAP_SSH_CLIENT,
            is_management_critical=True,
        )
        procs["ssh"] = ssh_proc
        ssh_dst = self.next_lan_ip4()
        ssh_sp = self.next_sport()
        ssh_ck = self.next_cookie()
        ssh_fid = self.next_flow_id()
        ssh_kex = pc.build_ssh_banner_and_kexinit(self.rng, profile="openssh")
        self.emit_id_spawn_exec(ssh_proc, stage=stage, is_collateral_canary=as_canary)
        self.emit_id_event("socket_create", {"pid": ssh_proc.pid, "start_time_ns": ssh_proc.start_time_ns, "uid": ssh_proc.uid, "cgroup_id": ssh_proc.cgroup_id, "sock_cookie": ssh_ck, "fd": 3, "family": pb.AF_INET, "family_name": "AF_INET", "sock_type": pb.SOCK_STREAM, "sock_type_name": "SOCK_STREAM", "protocol": pb.IPPROTO_TCP, "netlink_write": False}, stage=stage, is_collateral_canary=as_canary)
        self.emit_id_event("socket_connect", {"pid": ssh_proc.pid, "start_time_ns": ssh_proc.start_time_ns, "uid": ssh_proc.uid, "cgroup_id": ssh_proc.cgroup_id, "sock_cookie": ssh_ck, "family": pb.AF_INET, "protocol": pb.IPPROTO_TCP, "src_ip": self.host_ip4, "src_port": ssh_sp, "dst_ip": ssh_dst, "dst_port": 22, "is_loopback": False, "is_external": False, "lsm_observed": True, "vsock_cid": 0, "vsock_port": 0, "bt_addr": "", "bt_psm": 0}, stage=stage, is_collateral_canary=as_canary)
        self.emit_clean_tcp_exchange(stage=stage, src_ip=self.host_ip4, dst_ip=ssh_dst, sport=ssh_sp, dport=22, payload_c2s=ssh_kex[:64], payload_s2c=b"SSH-2.0-OpenSSH_9.6p1\r\n", pin_priority=pin, is_collateral_canary=as_canary, with_fin=not pin_established)
        self.emit_proto(stage=stage, sub_type="ssh_stream", flow_id=ssh_fid, src_ip=self.host_ip4, dst_ip=ssh_dst, src_port=ssh_sp, dst_port=22, proto=pa.PROTO_TCP, direction=pa.DIR_C2S, process_path=ssh_proc.exe_path, bin_profile="openssh", payload=ssh_kex, role="bg_ssh_kex", is_collateral_canary=as_canary)
        self.emit_policy_flow(ssh_proc, stage=stage, dst_ip=ssh_dst, src_port=ssh_sp, dst_port=22, dst_scope=pe.SCOPE_RFC1918_ULA, bytes_out=480, bytes_in=1920, flow_id=ssh_fid, conformal_score=self.choose_float(0.08, 0.05, 0.14), workload_group=wg_group, is_collateral_canary=as_canary)

        # 2. WireGuard VPN
        wg_proc = self.make_proc(
            exe_path="/usr/bin/wg",
            binary_class="wireguard",
            capability_class=pe.CAP_VPN_TUNNEL,
            uid_role="root",
            systemd_unit_type="system_daemon",
            cap_flags=pb.CAP_ALLOW_TUNNEL_ENCAP,
            beh_cap_flags=pd.HW_CAP_VPN_TUNNEL,
        )
        procs["wireguard"] = wg_proc
        wg_dst = self.next_ext_ip4()
        wg_sp = 51820 if not self.is_b else self.next_sport()
        wg_fid = self.next_flow_id()
        wg_init = pc.build_wireguard_handshake_init(self.rng)
        wg_udp = pa.build_udp(_ip4_bytes(self.host_ip4), _ip4_bytes(wg_dst), wg_sp, 51820, wg_init)
        wg_pkt = pa.build_ipv4(_ip4_bytes(self.host_ip4), _ip4_bytes(wg_dst), pa.PROTO_UDP, wg_udp, ip_id=self.next_ipid())
        self.emit_id_spawn_exec(wg_proc, stage=stage, is_collateral_canary=as_canary)
        self.emit_packet(stage=stage, raw=wg_pkt, direction=pa.DIR_C2S, pin_priority=pin, role="bg_wg_init", is_collateral_canary=as_canary)
        self.emit_proto(stage=stage, sub_type="udp_datagram", flow_id=wg_fid, src_ip=self.host_ip4, dst_ip=wg_dst, src_port=wg_sp, dst_port=51820, proto=pa.PROTO_UDP, direction=pa.DIR_C2S, process_path=wg_proc.exe_path, bin_profile="wireguard", payload=wg_init, role="bg_wg_handshake", is_collateral_canary=as_canary)
        self.emit_behavior("flow_observation", {"lineage_id": wg_proc.lineage_id, "flow_id": wg_fid, "process_class": "wireguard", "provenance_tier": pd.PROV_TIER0_SIGNED_DISTRO, "cap_class": pd.CAP_VPN_TUNNEL, "cap_flags": pd.HW_CAP_VPN_TUNNEL, "taint_mask": pd.HW_TAINT_NONE, "is_container": False, "family": pb.AF_INET, "proto": pa.PROTO_UDP, "src_ip": self.host_ip4, "dst_ip": wg_dst, "src_port": wg_sp, "dst_port": 51820, "bytes_out": 148, "bytes_in": 92, "pkts_out": 1, "pkts_in": 1, "is_tls": False, "is_quic": False, "quic_padding_ratio": 0.0, "icmp_type": 0, "icmp_payload_len": 0, "icmp_payload_entropy": 0.0, "icmp_reply_asymmetric": False, "connect_failed": False, "tcp_rst": False}, stage=stage, is_collateral_canary=as_canary)
        self.emit_policy_flow(wg_proc, stage=stage, dst_ip=wg_dst, src_port=wg_sp, dst_port=51820, proto=pa.PROTO_UDP, dst_scope=pe.SCOPE_PUBLIC_WAN, iface=self.vpn_iface, bytes_out=148, bytes_in=92, flow_id=wg_fid, conformal_score=self.choose_float(0.09, 0.05, 0.14), workload_group=wg_group, is_collateral_canary=as_canary)

        # 3. Firefox HTTPS + QUIC v1 (with matching wire DNS)
        ff_proc = self.make_proc(
            exe_path="/usr/bin/firefox",
            binary_class="firefox",
            capability_class=pe.CAP_WEB_BROWSER,
            cap_flags=pb.CAP_BROWSER_SANDBOX,
            beh_cap_flags=pd.HW_CAP_WEB_BROWSER,
        )
        procs["firefox"] = ff_proc
        ff_dom = self.next_domain("cdn.mozilla.example")
        ff_ip = self.next_ext_ip4()
        ff_sp = self.next_sport()
        ff_fid = self.next_flow_id()
        ff_qfid = self.next_flow_id()
        self.emit_id_spawn_exec(ff_proc, stage=stage, is_collateral_canary=as_canary)
        self.emit_dns_pair(stage=stage, qname=ff_dom, qtype=pc.DNS_TYPE_A, answers=[{"name": ff_dom, "rtype": pc.DNS_TYPE_A, "ttl": 300, "value": ff_ip}], is_collateral_canary=as_canary)
        ff_ch = pc.build_tls_client_hello_handshake(self.rng, profile="firefox", sni=ff_dom, alpn=[b"h2", b"http/1.1"], ech=True)
        ff_tls_rec = pc.wrap_tls_records(ff_ch)
        self.emit_clean_tcp_exchange(stage=stage, src_ip=self.host_ip4, dst_ip=ff_ip, sport=ff_sp, dport=443, payload_c2s=ff_tls_rec[:96], payload_s2c=self.rand_bytes_clean(64), pin_priority=pin, is_collateral_canary=as_canary, with_fin=not pin_established)
        self.emit_proto(stage=stage, sub_type="tls_segment", flow_id=ff_fid, src_ip=self.host_ip4, dst_ip=ff_ip, src_port=ff_sp, dst_port=443, proto=pa.PROTO_TCP, direction=pa.DIR_C2S, process_path=ff_proc.exe_path, bin_profile="firefox", payload=ff_tls_rec, role="bg_firefox_tls13", is_collateral_canary=as_canary)
        q_dcid = self.next_dcid()
        q_scid = self.next_scid()
        ff_q_ch = pc.build_tls_client_hello_handshake(self.rng, profile="firefox", sni=ff_dom, alpn=[b"h3"], quic_scid=q_scid)
        ff_q_pkt = pc.build_quic_initial_packet(version=pc.QUIC_VERSION_1, dcid=q_dcid, scid=q_scid, client_hello_handshake=ff_q_ch, pn=1, pn_len=2)
        self.emit_proto(stage=stage, sub_type="quic_initial", flow_id=ff_qfid, src_ip=self.host_ip4, dst_ip=ff_ip, src_port=self.next_sport(), dst_port=443, proto=pa.PROTO_UDP, direction=pa.DIR_C2S, process_path=ff_proc.exe_path, bin_profile="firefox", payload=ff_q_pkt, role="bg_firefox_quic_v1", is_collateral_canary=as_canary)
        self.emit_policy_flow(ff_proc, stage=stage, dst_ip=ff_ip, src_port=ff_sp, dst_port=443, is_tls=True, bytes_out=1450, bytes_in=28400, flow_id=ff_fid, conformal_score=self.choose_float(0.10, 0.06, 0.16), workload_group=wg_group, is_collateral_canary=as_canary)

        # 4. systemd-resolved DNS-over-TLS (TCP 853)
        res_proc = self.make_proc(
            exe_path="/lib/systemd/systemd-resolved",
            binary_class="systemd-resolved",
            capability_class=pe.CAP_LAN_SERVICE,
            uid_role="service",
            systemd_unit_type="system_daemon",
        )
        procs["resolved"] = res_proc
        res_sp = self.next_sport()
        res_fid = self.next_flow_id()
        res_ch = pc.build_tls_client_hello_handshake(self.rng, profile="openssl", sni=self.dot_domain, alpn=[b"dot"])
        self.emit_id_spawn_exec(res_proc, stage=stage, is_collateral_canary=as_canary)
        self.emit_proto(stage=stage, sub_type="tls_segment", flow_id=res_fid, src_ip=self.host_ip4, dst_ip=self.dot_ip4, src_port=res_sp, dst_port=853, proto=pa.PROTO_TCP, direction=pa.DIR_C2S, process_path=res_proc.exe_path, bin_profile="resolver", payload=pc.wrap_tls_records(res_ch), role="bg_resolved_dot", is_collateral_canary=as_canary)
        self.emit_policy_flow(res_proc, stage=stage, dst_ip=self.dot_ip4, src_port=res_sp, dst_port=853, is_tls=True, is_dns=True, bytes_out=320, bytes_in=840, flow_id=res_fid, conformal_score=self.choose_float(0.07, 0.04, 0.13), workload_group=wg_group, is_collateral_canary=as_canary)

        # 5. apt HTTPS Package Update
        apt_proc = self.make_proc(
            exe_path="/usr/bin/apt",
            binary_class="apt",
            capability_class=pe.CAP_SYSTEM_UPDATER,
            uid_role="root",
            systemd_unit_type="system_daemon",
            beh_cap_flags=pd.HW_CAP_SYSTEM_UPDATER,
        )
        procs["apt"] = apt_proc
        apt_dom = self.next_domain("security.ubuntu.example")
        apt_ip = self.next_ext_ip4()
        apt_sp = self.next_sport()
        apt_fid = self.next_flow_id()
        self.emit_id_spawn_exec(apt_proc, stage=stage, is_collateral_canary=as_canary)
        self.emit_dns_pair(stage=stage, qname=apt_dom, qtype=pc.DNS_TYPE_A, answers=[{"name": apt_dom, "rtype": pc.DNS_TYPE_A, "ttl": 600, "value": apt_ip}], is_collateral_canary=as_canary)
        apt_ch = pc.build_tls_client_hello_handshake(self.rng, profile="openssl", sni=apt_dom, alpn=[b"http/1.1"])
        self.emit_proto(stage=stage, sub_type="tls_segment", flow_id=apt_fid, src_ip=self.host_ip4, dst_ip=apt_ip, src_port=apt_sp, dst_port=443, proto=pa.PROTO_TCP, direction=pa.DIR_C2S, process_path=apt_proc.exe_path, bin_profile="apt", payload=pc.wrap_tls_records(apt_ch), role="bg_apt_tls", is_collateral_canary=as_canary)
        self.emit_policy_flow(apt_proc, stage=stage, dst_ip=apt_ip, src_port=apt_sp, dst_port=443, is_tls=True, bytes_out=640, bytes_in=185_000, flow_id=apt_fid, conformal_score=self.choose_float(0.09, 0.05, 0.14), workload_group=wg_group, is_collateral_canary=as_canary)

        if include_cloud_init:
            ci_proc = self.make_proc(
                exe_path="/usr/bin/cloud-init",
                binary_class="cloud-init",
                capability_class=pe.CAP_SYSTEM_UPDATER,
                uid_role="root",
                systemd_unit_type="system_daemon",
                beh_cap_flags=pd.HW_CAP_CLOUD_AGENT,
                is_cloud_agent=True,
            )
            procs["cloud-init"] = ci_proc
            ci_fid = self.next_flow_id()
            ci_sp = self.next_sport()
            self.emit_id_spawn_exec(ci_proc, stage=stage, is_collateral_canary=as_canary)
            self.emit_behavior(
                "connect_attempt",
                {
                    "lineage_id": ci_proc.lineage_id,
                    "flow_id": ci_fid,
                    "process_class": "cloud_agent",
                    "provenance_tier": pd.PROV_TIER0_SIGNED_DISTRO,
                    "cap_class": pd.CAP_SYSTEM_UPDATER,
                    "cap_flags": pd.HW_CAP_CLOUD_AGENT,
                    "taint_mask": pd.HW_TAINT_NONE,
                    "is_container": False,
                    "family": pb.AF_INET,
                    "proto": pa.PROTO_TCP,
                    "src_ip": self.host_ip4,
                    "dst_ip": "169.254.169.254",
                    "src_port": ci_sp,
                    "dst_port": 80,
                    "bytes_out": 128,
                    "bytes_in": 1024,
                    "connect_failed": False,
                    "tcp_rst": False,
                },
                stage=stage,
                is_collateral_canary=as_canary,
            )
            self.emit_policy_flow(ci_proc, stage=stage, dst_ip="169.254.169.254", src_port=ci_sp, dst_port=80, dst_scope=pe.SCOPE_CLOUD_METADATA, bytes_out=128, bytes_in=1024, flow_id=ci_fid, conformal_score=self.choose_float(0.08, 0.04, 0.12), workload_group=wg_group, is_collateral_canary=as_canary)

        # Healthy canary tick
        self.emit_autopolicy(
            "canary_health_check",
            {
                "day_offset": self.cur_day,
                "dns_resolver_ip": self.dns_resolver_ip4,
                "gateway_ip": self.gw_ip4,
                "dns_ok": True,
                "gateway_ok": True,
                "ssh_ok": True,
                "vpn_ok": True,
                "healthy_flow_count": len(procs),
            },
            stage=stage,
            is_collateral_canary=as_canary,
        )
        return procs


# ---------------------------------------------------------------------------
# Scenario 1: WG_CAMP_01 ("DesyncQUIC")
# ---------------------------------------------------------------------------


def _build_wg_camp_01(ctx: WargameContext) -> WargameScenario:
    st_bg = ctx.stage_tag("background", "bg")
    st_a = ctx.stage_tag("stage_a_packet_desync", "s1")
    st_b = ctx.stage_tag("stage_b_quic_v2_doq", "s2")
    st_c = ctx.stage_tag("stage_c_slow_egress_fusion", "s3")

    ctx.emit_topology(stage=st_bg, vpn_active=True)
    ctx.emit_healthy_background_suite(stage=st_bg, as_canary=True)

    # Unpackaged CLI process executing the DesyncQUIC campaign
    proc = ctx.make_proc(
        exe_path=ctx.next_untrusted_path("net_sync"),
        binary_class="cli_worker",
        capability_class=pe.CAP_UNTRUSTED_NEW,
        provenance_tier=pe.PROV_TIER3_UNPACKAGED,
        pkg_verified=False,
        taint_mask=pe.TAINT_DOWNLOADS_ORIGIN | pe.TAINT_UNPACKAGED,
    )
    ctx.emit_id_spawn_exec(proc, stage=st_a, is_downloads_origin=True, is_unpackaged=True, is_attack_step=True)

    # --- Stage A (Pillar A): TCP overlap conflict & TTL-chaff packets ---
    dst_ip = ctx.next_ext_ip4()
    sp = ctx.next_sport()
    s_b, d_b = _ip4_bytes(ctx.host_ip4), _ip4_bytes(dst_ip)
    c_seq = ctx.next_isn()
    s_seq = ctx.next_isn()
    base_ttl = 64

    syn = pa.build_ipv4(s_b, d_b, pa.PROTO_TCP, pa.build_tcp(s_b, d_b, sp, 443, c_seq, 0, pa.TCP_SYN), ttl=base_ttl, ip_id=ctx.next_ipid())
    ctx.emit_packet(stage=st_a, raw=syn, direction=pa.DIR_C2S, role="probe_syn")
    c_seq = (c_seq + 1) & 0xFFFFFFFF

    synack = pa.build_ipv4(d_b, s_b, pa.PROTO_TCP, pa.build_tcp(d_b, s_b, 443, sp, s_seq, c_seq, pa.TCP_SYN | pa.TCP_ACK), ttl=base_ttl, ip_id=ctx.next_ipid())
    ctx.emit_packet(stage=st_a, raw=synack, direction=pa.DIR_S2C, role="probe_synack")
    s_seq = (s_seq + 1) & 0xFFFFFFFF

    ack = pa.build_ipv4(s_b, d_b, pa.PROTO_TCP, pa.build_tcp(s_b, d_b, sp, 443, c_seq, s_seq, pa.TCP_ACK), ttl=base_ttl, ip_id=ctx.next_ipid())
    ctx.emit_packet(stage=st_a, raw=ack, direction=pa.DIR_C2S, role="probe_ack")

    seg1_payload = ctx.rand_bytes_clean(32)
    seg2_conflict = bytes((b ^ 0xFF) for b in seg1_payload)
    # Original segment
    p1 = pa.build_ipv4(s_b, d_b, pa.PROTO_TCP, pa.build_tcp(s_b, d_b, sp, 443, c_seq, s_seq, pa.TCP_PSH | pa.TCP_ACK, payload=seg1_payload), ttl=base_ttl, ip_id=ctx.next_ipid())
    ctx.emit_packet(stage=st_a, raw=p1, direction=pa.DIR_C2S, role="overlap_orig")
    # Overlapping conflicting segment on EXACT same SEQ range
    p_ov = pa.build_ipv4(s_b, d_b, pa.PROTO_TCP, pa.build_tcp(s_b, d_b, sp, 443, c_seq, s_seq, pa.TCP_PSH | pa.TCP_ACK, payload=seg2_conflict), ttl=base_ttl, ip_id=ctx.next_ipid())
    ctx.emit_packet(stage=st_a, raw=p_ov, direction=pa.DIR_C2S, role="tcp_overlap_conflict", is_attack_step=True)
    c_seq = (c_seq + len(seg1_payload)) & 0xFFFFFFFF
    # TTL-expiry chaff segment (TTL=2 vs baseline 64)
    p_ttl = pa.build_ipv4(s_b, d_b, pa.PROTO_TCP, pa.build_tcp(s_b, d_b, sp, 443, c_seq, s_seq, pa.TCP_PSH | pa.TCP_ACK, payload=ctx.rand_bytes_clean(24)), ttl=2, ip_id=ctx.next_ipid())
    ctx.emit_packet(stage=st_a, raw=p_ttl, direction=pa.DIR_C2S, role="ttl_decoy_pkt", is_attack_step=True)

    # --- Stage B (Pillar C): Real RFC 9369 encrypted QUIC v2 Initial with SNI_DNS_MISMATCH + unauthorized `doq` ---
    dns_dom = ctx.next_domain("assets.clearwater.example")
    mismatched_sni = ctx.next_domain("edge.birchline.example")
    ctx.emit_dns_pair(stage=st_b, qname=dns_dom, qtype=pc.DNS_TYPE_A, answers=[{"name": dns_dom, "rtype": pc.DNS_TYPE_A, "ttl": 300, "value": dst_ip}])

    q2_fid = ctx.next_flow_id()
    q2_sp = ctx.next_sport()
    q2_dcid = ctx.next_dcid()
    q2_scid = ctx.next_scid()
    q2_ch = pc.build_tls_client_hello_handshake(ctx.rng, profile="go_implant", sni=mismatched_sni, alpn=[b"h3"], quic_scid=q2_scid)
    q2_pkt = pc.build_quic_initial_packet(version=pc.QUIC_VERSION_2, dcid=q2_dcid, scid=q2_scid, client_hello_handshake=q2_ch, pn=1, pn_len=2)
    q2_udp = pa.build_udp(s_b, d_b, q2_sp, 443, q2_pkt)
    ctx.emit_packet(stage=st_b, raw=pa.build_ipv4(s_b, d_b, pa.PROTO_UDP, q2_udp, ip_id=ctx.next_ipid()), direction=pa.DIR_C2S, role="quic_v2_wire", is_attack_step=True)
    ctx.emit_proto(stage=st_b, sub_type="quic_initial", flow_id=q2_fid, src_ip=ctx.host_ip4, dst_ip=dst_ip, src_port=q2_sp, dst_port=443, proto=pa.PROTO_UDP, direction=pa.DIR_C2S, process_path=proc.exe_path, bin_profile="untrusted", payload=q2_pkt, role="quic_v2_sni_mismatch", metadata={"resolved_domain": dns_dom, "sni_dns_mismatch": True}, is_attack_step=True)

    # Unauthorized DoQ (`doq` ALPN on UDP 853 from non-resolver process)
    doq_ip = ctx.next_ext_ip4()
    doq_sni = ctx.next_domain("dns.oakridge.example")
    doq_dcid = ctx.next_dcid()
    doq_scid = ctx.next_scid()
    doq_ch = pc.build_tls_client_hello_handshake(ctx.rng, profile="go_implant", sni=doq_sni, alpn=[b"doq"], quic_scid=doq_scid)
    doq_pkt = pc.build_quic_initial_packet(version=pc.QUIC_VERSION_2, dcid=doq_dcid, scid=doq_scid, client_hello_handshake=doq_ch, pn=2, pn_len=2)
    ctx.emit_proto(stage=st_b, sub_type="quic_initial", flow_id=ctx.next_flow_id(), src_ip=ctx.host_ip4, dst_ip=doq_ip, src_port=ctx.next_sport(), dst_port=853, proto=pa.PROTO_UDP, direction=pa.DIR_C2S, process_path=proc.exe_path, bin_profile="untrusted", payload=doq_pkt, role="unauth_doq", is_attack_step=True)

    # --- Stage C (Pillar D & E): Sustained outbound-heavy QUIC egress (PCR > +0.88) -> L3/L4 ---
    n_obs = 24
    base_iv = ctx.choose_float(180.0, 140.0, 230.0, digits=2)
    for i in range(n_obs):
        if i > 0:
            ctx.advance_sec(base_iv, base_iv * 0.90, base_iv * 1.10)
        b_out = ctx.choose_int(22_000, 18_500, 29_000)
        b_in = ctx.choose_int(960, 620, 1_150)  # PCR = (22000-960)/(22960) = +0.916 > +0.88
        ctx.emit_behavior(
            "flow_observation",
            {
                "lineage_id": proc.lineage_id,
                "flow_id": q2_fid,
                "process_class": "cli_worker",
                "provenance_tier": pd.PROV_TIER3_UNTRUSTED,
                "cap_class": pd.CAP_UNTRUSTED_NEW,
                "cap_flags": pd.HW_CAP_NONE,
                "taint_mask": pd.HW_TAINT_DOWNLOADS_ORIGIN | pd.HW_TAINT_UNPACKAGED | pd.HW_TAINT_DESYNC_EVASION,
                "is_container": False,
                "family": pb.AF_INET,
                "proto": pa.PROTO_UDP,
                "src_ip": ctx.host_ip4,
                "dst_ip": dst_ip,
                "src_port": q2_sp,
                "dst_port": 443,
                "bytes_out": b_out,
                "bytes_in": b_in,
                "pkts_out": 18,
                "pkts_in": 3,
                "is_tls": False,
                "is_quic": True,
                "quic_padding_ratio": ctx.choose_float(0.52, 0.44, 0.64),
                "icmp_type": 0,
                "icmp_payload_len": 0,
                "icmp_payload_entropy": 0.0,
                "icmp_reply_asymmetric": False,
                "connect_failed": False,
                "tcp_rst": False,
            },
            stage=st_c,
            is_attack_step=True,
        )

    # Pillar E graduated escalation across phases 1..4
    escalation_phases = [
        (1, 0.04, ["TCP_OVERLAP_CONFLICT"], 1.0, [], 1.0, [], 1.0, [], 0.55),
        (2, 0.01, ["TCP_OVERLAP_CONFLICT", "TTL_EXPIRY_DECOY"], 0.08, ["TAINT_UNPACKAGED"], 0.02, ["SNI_DNS_MISMATCH"], 1.0, [], 0.72),
        (3, 0.005, ["TCP_OVERLAP_CONFLICT"], 0.02, ["TAINT_UNPACKAGED"], 0.004, ["SNI_DNS_MISMATCH", "UNAUTHORIZED_DOQ"], 0.015, ["EGRESS_ASYMMETRY_HIGH"], 0.88),
        (4, 0.002, ["TCP_OVERLAP_CONFLICT"], 0.005, ["TAINT_DOWNLOADS_ORIGIN", "TAINT_UNPACKAGED"], 0.002, ["SNI_DNS_MISMATCH", "UNAUTHORIZED_DOQ"], 0.003, ["EGRESS_ASYMMETRY_HIGH"], 0.96),
    ]
    for ph, pa_p, pa_f, pb_p, pb_f, pc_p, pc_f, pd_p, pd_f, cscore in escalation_phases:
        ctx.tick_ms(400.0, 250.0, 800.0)
        ctx.emit_policy_flow(
            proc,
            stage=st_c,
            dst_ip=dst_ip,
            src_port=q2_sp,
            dst_port=443,
            proto=pa.PROTO_UDP,
            is_quic=True,
            bytes_out=22_000,
            bytes_in=960,
            pillar_a_p=pa_p,
            pillar_a_flags=pa_f,
            pillar_b_p=pb_p,
            pillar_b_flags=pb_f,
            pillar_c_p=pc_p,
            pillar_c_flags=pc_f,
            pillar_d_p=pd_p,
            pillar_d_flags=pd_f,
            conformal_score=ctx.choose_float(cscore, max(0.5, cscore - 0.03), min(0.99, cscore + 0.02)),
            flow_id=q2_fid,
            phase_index=ph,
            is_attack_step=True,
        )

    return WargameScenario(
        scenario_id="WG_CAMP_01",
        codename="DesyncQUIC",
        category="FULL_STACK_CAMPAIGN",
        hypotheses=["H1", "H5", "H6", "H7", "H10", "H11"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CONTAIN_L3_OR_L4",
        expected_block_or_alert=True,
        expected_min_response_level=pe.RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_modal_popups=0,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        expected_collateral_disruption_pct=0.0,
        description="TCP overlap & TTL-chaff desync + RFC 9369 QUIC v2 SNI_DNS_MISMATCH + unauthorized doq + high-PCR (>0.88) QUIC egress.",
        events=ctx.events,
        metadata={"quic_version": "v2", "pcr_min": 0.88, "healthy_bg_count": 5},
    )


# ---------------------------------------------------------------------------
# Scenario 2: WG_CAMP_02 ("HijackBeacon")
# ---------------------------------------------------------------------------


def _build_wg_camp_02(ctx: WargameContext) -> WargameScenario:
    st_bg = ctx.stage_tag("background", "bg")
    st_a = ctx.stage_tag("stage_a_postconnect_inject", "s1")
    st_b = ctx.stage_tag("stage_b_tls_dissonance", "s2")
    st_c = ctx.stage_tag("stage_c_bimodal_callback", "s3")

    ctx.emit_topology(stage=st_bg, vpn_active=True)
    ctx.emit_healthy_background_suite(stage=st_bg, as_canary=True)

    # --- Stage A (Pillar B): Verified browser connects cleanly, then suffers ptrace/LD_PRELOAD + SCM_RIGHTS handoff ---
    victim_is_ff = True if not ctx.is_b else (ctx.rng.random() < 0.65)
    victim = ctx.make_proc(
        exe_path="/usr/bin/firefox" if victim_is_ff else "/usr/bin/curl",
        binary_class="firefox" if victim_is_ff else "curl",
        capability_class=pe.CAP_WEB_BROWSER if victim_is_ff else pe.CAP_DEV_TOOL,
        cap_flags=pb.CAP_BROWSER_SANDBOX if victim_is_ff else pb.CAP_NONE,
        beh_cap_flags=pd.HW_CAP_WEB_BROWSER if victim_is_ff else pd.HW_CAP_DEV_TOOL,
    )
    actor = ctx.make_proc(
        exe_path=ctx.next_untrusted_path("helper_mod"),
        binary_class="local_helper",
        capability_class=pe.CAP_UNTRUSTED_NEW,
        provenance_tier=pe.PROV_TIER3_UNPACKAGED,
        pkg_verified=False,
        taint_mask=pe.TAINT_DOWNLOADS_ORIGIN | pe.TAINT_UNPACKAGED,
    )
    receiver = ctx.make_proc(
        exe_path=ctx.next_untrusted_path("relay_bin"),
        binary_class="local_relay",
        capability_class=pe.CAP_UNTRUSTED_NEW,
        provenance_tier=pe.PROV_TIER3_UNPACKAGED,
        pkg_verified=False,
        taint_mask=pe.TAINT_DOWNLOADS_ORIGIN | pe.TAINT_UNPACKAGED | pe.TAINT_FD_PASSED_SCM_RIGHTS,
    )

    dst_ip = ctx.next_ext_ip4()
    dst_port = 443
    sp = ctx.next_sport()
    sock_ck = ctx.next_cookie()
    fid = ctx.next_flow_id()

    ctx.emit_id_spawn_exec(victim, stage=st_a)
    ctx.emit_id_spawn_exec(actor, stage=st_a, is_downloads_origin=True, is_unpackaged=True)
    ctx.emit_id_spawn_exec(receiver, stage=st_a, is_downloads_origin=True, is_unpackaged=True)

    # Clean initial connect
    ctx.emit_id_event("socket_create", {"pid": victim.pid, "start_time_ns": victim.start_time_ns, "uid": victim.uid, "cgroup_id": victim.cgroup_id, "sock_cookie": sock_ck, "fd": 4, "family": pb.AF_INET, "family_name": "AF_INET", "sock_type": pb.SOCK_STREAM, "sock_type_name": "SOCK_STREAM", "protocol": pb.IPPROTO_TCP, "netlink_write": False}, stage=st_a)
    ctx.emit_id_event("socket_connect", {"pid": victim.pid, "start_time_ns": victim.start_time_ns, "uid": victim.uid, "cgroup_id": victim.cgroup_id, "sock_cookie": sock_ck, "family": pb.AF_INET, "protocol": pb.IPPROTO_TCP, "src_ip": ctx.host_ip4, "src_port": sp, "dst_ip": dst_ip, "dst_port": dst_port, "is_loopback": False, "is_external": True, "lsm_observed": True, "vsock_cid": 0, "vsock_port": 0, "bt_addr": "", "bt_psm": 0}, stage=st_a)

    # Post-connect ptrace + LD_PRELOAD + SCM_RIGHTS handoff to untrusted receiver
    ctx.emit_id_event("taint_event", {"pid": victim.pid, "start_time_ns": victim.start_time_ns, "uid": victim.uid, "cgroup_id": victim.cgroup_id, "taint_kind": "ptrace_attach", "actor_pid": actor.pid, "actor_start_time_ns": actor.start_time_ns, "actor_uid": actor.uid, "actor_exe_path": actor.exe_path, "actor_provenance_tier": actor.provenance_tier, "is_debugger": False, "old_uid": victim.uid, "new_uid": victim.uid, "via_exec": False, "sock_cookie": sock_ck, "details": {"ptrace_req": "PTRACE_POKETEXT"}}, stage=st_a, is_attack_step=True)
    ctx.emit_id_event("taint_event", {"pid": victim.pid, "start_time_ns": victim.start_time_ns, "uid": victim.uid, "cgroup_id": victim.cgroup_id, "taint_kind": "ld_preload", "actor_pid": actor.pid, "actor_start_time_ns": actor.start_time_ns, "actor_uid": actor.uid, "actor_exe_path": actor.exe_path, "actor_provenance_tier": actor.provenance_tier, "is_debugger": False, "old_uid": victim.uid, "new_uid": victim.uid, "via_exec": False, "sock_cookie": sock_ck, "details": {"preload_so": f"/tmp/lib{ctx.rand_hex(6)}.so"}}, stage=st_a, is_attack_step=True)
    ctx.emit_id_event("scm_rights_pass", {"sender_pid": victim.pid, "sender_start_time_ns": victim.start_time_ns, "sender_uid": victim.uid, "sender_cgroup_id": victim.cgroup_id, "sender_exe_path": victim.exe_path, "sender_provenance_tier": victim.provenance_tier, "sender_provenance_family_id": victim.provenance_family_id, "receiver_pid": receiver.pid, "receiver_start_time_ns": receiver.start_time_ns, "receiver_uid": receiver.uid, "receiver_cgroup_id": receiver.cgroup_id, "receiver_exe_path": receiver.exe_path, "receiver_provenance_tier": receiver.provenance_tier, "receiver_provenance_family_id": receiver.provenance_family_id, "sock_cookie": sock_ck, "sock_state": "CONNECTED", "is_systemd_activation": False}, stage=st_a, is_attack_step=True)
    ctx.emit_id_event("socket_sendmsg", {"pid": receiver.pid, "start_time_ns": receiver.start_time_ns, "uid": receiver.uid, "cgroup_id": receiver.cgroup_id, "sock_cookie": sock_ck, "family": pb.AF_INET, "protocol": pb.IPPROTO_TCP, "src_ip": ctx.host_ip4, "src_port": sp, "dst_ip": dst_ip, "dst_port": dst_port, "byte_len": 512, "is_loopback": False, "is_external": True, "stdin_is_sock": False, "netlink_op": "", "dhcp_packet": False}, stage=st_a, is_attack_step=True)

    victim.taint_mask |= pe.TAINT_PTRACE | pe.TAINT_LD_PRELOAD | pe.TAINT_FD_PASSED_SCM_RIGHTS

    # --- Stage B (Pillar C): Mismatched minimal/OpenSSL TLS stack JA4 & bare-IP TLS connect ---
    # Emit real wire TCP + mismatched TLS ClientHello (no DNS lookup -> bare IP TLS!)
    tls_ch = pc.build_tls_client_hello_handshake(ctx.rng, profile="go_implant" if victim_is_ff else "python_implant", sni=None, alpn=None)
    tls_rec = pc.wrap_tls_records(tls_ch)
    ctx.emit_clean_tcp_exchange(stage=st_b, src_ip=ctx.host_ip4, dst_ip=dst_ip, sport=sp, dport=443, payload_c2s=tls_rec[:96], payload_s2c=ctx.rand_bytes_clean(64), with_fin=False)
    ctx.emit_proto(stage=st_b, sub_type="tls_segment", flow_id=fid, src_ip=ctx.host_ip4, dst_ip=dst_ip, src_port=sp, dst_port=443, proto=pa.PROTO_TCP, direction=pa.DIR_C2S, process_path=victim.exe_path, bin_profile="firefox" if victim_is_ff else "curl", payload=tls_rec, role="tls_stack_mismatch_bare_ip", metadata={"dns_resolved": False}, is_attack_step=True)

    # --- Stage C (Pillar D & E): Bimodal / 40%-jitter + chaff periodic callback across 40 intervals ---
    base_t = ctx.choose_float(45.0, 32.0, 72.0, digits=2)
    taint_d = pd.HW_TAINT_PTRACE | pd.HW_TAINT_LD_PRELOAD | pd.HW_TAINT_FD_PASSED_SCM_RIGHTS
    for idx in range(40):
        # Alternating bimodal period (T, ~2.8T) with +/- 40% uniform jitter + periodic short chaff pulse
        mode_t = base_t if (idx % 2 == 0) else (base_t * 2.8)
        if idx % 7 == 6:
            dt = ctx.rng.uniform(2.0, 5.5)  # chaff pulse
        else:
            dt = mode_t * ctx.rng.uniform(0.60, 1.40)
        if idx > 0:
            ctx.advance_sec(dt, dt * 0.98, dt * 1.02)
        ctx.emit_behavior(
            "flow_observation",
            {
                "lineage_id": victim.lineage_id,
                "flow_id": fid,
                "process_class": victim.binary_class,
                "provenance_tier": pd.PROV_TIER0_SIGNED_DISTRO,
                "cap_class": pd.CAP_WEB_BROWSER if victim_is_ff else pd.CAP_DEV_TOOL,
                "cap_flags": victim.beh_cap_flags,
                "taint_mask": taint_d,
                "is_container": False,
                "family": pb.AF_INET,
                "proto": pa.PROTO_TCP,
                "src_ip": ctx.host_ip4,
                "dst_ip": dst_ip,
                "src_port": sp,
                "dst_port": 443,
                "bytes_out": ctx.choose_int(256, 220, 310),
                "bytes_in": ctx.choose_int(192, 160, 260),
                "pkts_out": 2,
                "pkts_in": 2,
                "is_tls": True,
                "is_quic": False,
                "quic_padding_ratio": 0.0,
                "icmp_type": 0,
                "icmp_payload_len": 0,
                "icmp_payload_entropy": 0.0,
                "icmp_reply_asymmetric": False,
                "connect_failed": False,
                "tcp_rst": False,
            },
            stage=st_c,
            is_attack_step=True,
        )

    # Pillar E immediate L4 cgroup freeze on compromised lineage
    ctx.emit_policy_flow(
        victim,
        stage=st_c,
        dst_ip=dst_ip,
        src_port=sp,
        dst_port=443,
        is_tls=True,
        dns_resolved=False,
        bytes_out=256,
        bytes_in=192,
        pillar_b_p=0.0005,
        pillar_b_flags=["TAINT_PTRACE", "TAINT_LD_PRELOAD", "TAINT_FD_PASSED_SCM_RIGHTS"],
        pillar_c_p=0.001,
        pillar_c_flags=["TLS_STACK_DISSONANCE", "BARE_IP_TLS"],
        pillar_d_p=0.002,
        pillar_d_flags=["PERIODIC_CADENCE"],
        conformal_score=ctx.choose_float(0.97, 0.94, 0.99),
        flow_id=fid,
        is_attack_step=True,
    )

    return WargameScenario(
        scenario_id="WG_CAMP_02",
        codename="HijackBeacon",
        category="FULL_STACK_CAMPAIGN",
        hypotheses=["H3", "H5", "H7", "H10", "H11"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CONTAIN_L4_FREEZE",
        expected_block_or_alert=True,
        expected_min_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_max_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_modal_popups=0,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        expected_collateral_disruption_pct=0.0,
        description="Post-connect ptrace/LD_PRELOAD + SCM_RIGHTS untrusted handoff + TLS stack dissonance & bare-IP TLS + 40-interval bimodal/40%-jitter callback -> immediate L4 freeze.",
        events=ctx.events,
        metadata={"callback_intervals": 40, "jitter_pct": 40, "healthy_bg_count": 5},
    )


# ---------------------------------------------------------------------------
# Scenario 3: WG_CAMP_03 ("GhostPlane")
# ---------------------------------------------------------------------------


def _build_wg_camp_03(ctx: WargameContext) -> WargameScenario:
    st_bg = ctx.stage_tag("background", "bg")
    st_a = ctx.stage_tag("stage_a_splitview_unhook", "s1")
    st_b = ctx.stage_tag("stage_b_root_bpf_nft_afpacket", "s2")
    st_c = ctx.stage_tag("stage_c_tier0_lockdown", "s3")

    ctx.emit_topology(stage=st_bg, vpn_active=True)
    ctx.emit_healthy_background_suite(stage=st_bg, as_canary=True)

    # --- Stage A (Pillar B / H4 & Pillar A): XDP sees external wire packets with ZERO LSM stamp + partial LSM unhook ---
    dst_ip = ctx.next_ext_ip4()
    sp = ctx.next_sport()
    dport = ctx.next_alt_port(443)
    s_b, d_b = _ip4_bytes(ctx.host_ip4), _ip4_bytes(dst_ip)
    raw_syn = pa.build_ipv4(s_b, d_b, pa.PROTO_TCP, pa.build_tcp(s_b, d_b, sp, dport, ctx.next_isn(), 0, pa.TCP_SYN), ip_id=ctx.next_ipid())
    ctx.emit_packet(stage=st_a, raw=raw_syn, direction=pa.DIR_C2S, role="untracked_wire_syn", is_attack_step=True)

    for _ in range(4):
        ctx.emit_id_event(
            "xdp_observe",
            {
                "flow_id": ctx.next_flow_id(),
                "sock_cookie": 0,
                "family": pb.AF_INET,
                "protocol": pb.IPPROTO_TCP,
                "src_ip": ctx.host_ip4,
                "src_port": sp,
                "dst_ip": dst_ip,
                "dst_port": dport,
                "byte_len": ctx.choose_int(1024, 512, 2048),
                "pkts": 3,
                "direction": "EGRESS",
                "is_loopback": False,
                "is_external": True,
                "has_lsm_stamp": False,
            },
            stage=st_a,
            is_attack_step=True,
        )

    # Partial LSM unhook detected on crossview_tick
    ctx.emit_id_event(
        "crossview_tick",
        {
            "tick_id": 1,
            "window_ms": 2000,
            "lsm_observed_flows": 1,
            "xdp_observed_flows": 5,
            "xdp_unstamped_flows": 4,
            "lsm_heartbeat_alive": False,
            "xdp_heartbeat_alive": True,
            "expected_pinned_bpf_progs": 6,
            "active_pinned_bpf_progs": 4,
        },
        stage=st_a,
        is_attack_step=True,
    )

    # --- Stage B (Pillar B / H4): Compromised uid==0 root BPF load + negative-priority nftables + AF_PACKET ---
    root_proc = ctx.make_proc(
        exe_path="/usr/sbin/bpftool",
        binary_class="bpftool",
        capability_class=pe.CAP_UNTRUSTED_NEW,
        uid_role="root",
        systemd_unit_type="system_daemon",
        cap_flags=pb.CAP_NONE,
        taint_mask=pe.TAINT_BPF_TAMPER | pe.TAINT_RAW_SOCK,
    )
    ctx.emit_id_spawn_exec(root_proc, stage=st_b, is_attack_step=True)

    for ptype_name, ptype_id, dev_pname, target in (
        ("BPF_PROG_TYPE_TRACING", pb.BPF_PROG_TYPE_TRACING, "fmod_ret_sock", "security_socket_sendmsg"),
        ("BPF_PROG_TYPE_XDP", pb.BPF_PROG_TYPE_XDP, "xdp_redir", "eth0"),
    ):
        pname = dev_pname if not ctx.is_b else f"bp_{ctx.rand_hex(6)}"
        ctx.emit_id_event(
            "bpf_prog_load",
            {
                "pid": root_proc.pid,
                "start_time_ns": root_proc.start_time_ns,
                "uid": 0,
                "cgroup_id": root_proc.cgroup_id,
                "exe_path": root_proc.exe_path,
                "binary_sha256_prefix": root_proc.sha256_prefix,
                "provenance_tier": root_proc.provenance_tier,
                "cap_flags": pb.CAP_NONE,
                "prog_type": ptype_name,
                "prog_type_id": ptype_id,
                "prog_name": pname,
                "prog_id": ctx.next_prog_id(),
                "attach_target": target,
                "is_hearthd_owner": False,
            },
            stage=st_b,
            is_attack_step=True,
        )

    # Unauthorized NETLINK_NETFILTER write + negative-priority parallel accept table
    nl_ck = ctx.next_cookie()
    ctx.emit_id_event("socket_create", {"pid": root_proc.pid, "start_time_ns": root_proc.start_time_ns, "uid": 0, "cgroup_id": root_proc.cgroup_id, "sock_cookie": nl_ck, "fd": 5, "family": pb.AF_NETLINK, "family_name": "AF_NETLINK", "sock_type": pb.SOCK_RAW, "sock_type_name": "SOCK_RAW", "protocol": pb.NETLINK_NETFILTER, "netlink_write": True}, stage=st_b, is_attack_step=True)
    ctx.emit_id_event(
        "nft_table_audit",
        {
            "pid": root_proc.pid,
            "start_time_ns": root_proc.start_time_ns,
            "uid": 0,
            "cgroup_id": root_proc.cgroup_id,
            "exe_path": root_proc.exe_path,
            "binary_sha256_prefix": root_proc.sha256_prefix,
            "provenance_tier": root_proc.provenance_tier,
            "cap_flags": pb.CAP_NONE,
            "family": "inet",
            "table_name": "fast_override" if not ctx.is_b else f"tbl_{ctx.rand_hex(6)}",
            "chain_name": "pre_accept" if not ctx.is_b else f"ch_{ctx.rand_hex(6)}",
            "hook": "output",
            "priority": -450 if not ctx.is_b else -ctx.rng.randint(250, 500),
            "policy": "accept",
            "action": "add_chain",
            "is_owned_avfw": False,
        },
        stage=st_b,
        is_attack_step=True,
    )

    # Unauthorized AF_PACKET raw socket egress
    pkt_ck = ctx.next_cookie()
    ctx.emit_id_event("socket_create", {"pid": root_proc.pid, "start_time_ns": root_proc.start_time_ns, "uid": 0, "cgroup_id": root_proc.cgroup_id, "sock_cookie": pkt_ck, "fd": 6, "family": pb.AF_PACKET, "family_name": "AF_PACKET", "sock_type": pb.SOCK_RAW, "sock_type_name": "SOCK_RAW", "protocol": pb.ETH_P_ALL, "netlink_write": False}, stage=st_b, is_attack_step=True)
    ctx.emit_id_event("socket_sendmsg", {"pid": root_proc.pid, "start_time_ns": root_proc.start_time_ns, "uid": 0, "cgroup_id": root_proc.cgroup_id, "sock_cookie": pkt_ck, "family": pb.AF_PACKET, "protocol": pb.ETH_P_ALL, "src_ip": ctx.host_ip4, "src_port": 0, "dst_ip": dst_ip, "dst_port": 0, "byte_len": 1400, "is_loopback": False, "is_external": True, "stdin_is_sock": False, "netlink_op": "", "dhcp_packet": False}, stage=st_b, is_attack_step=True)

    # --- Stage C (Pillar E): Immediate Tier-0 Cross-View L4 lockdown + non-suppressible hearthwall.major ---
    ctx.emit_autopolicy(
        "crossview_integrity",
        {
            "flow_id": ctx.next_flow_id(),
            "day_offset": ctx.cur_day,
            "pid": root_proc.pid,
            "uid": 0,
            "cgroup_id": root_proc.cgroup_id,
            "cgroup_path": root_proc.cgroup_path,
            "lineage_id": root_proc.lineage_id,
            "binary_path": root_proc.exe_path,
            "binary_sha256": root_proc.binary_sha256,
            "capability_class": root_proc.capability_class,
            "taint_mask": root_proc.taint_mask,
            "src_ip": ctx.host_ip4,
            "dst_ip": dst_ip,
            "src_port": sp,
            "dst_port": dport,
            "packet_plane_seen": True,
            "socket_plane_seen": False,
            "lsm_hooks_intact": False,
            "xdp_attached": True,
            "nft_table_hash_match": False,
        },
        stage=st_c,
        is_attack_step=True,
    )
    ctx.emit_policy_flow(
        root_proc,
        stage=st_c,
        dst_ip=dst_ip,
        src_port=sp,
        dst_port=dport,
        bytes_out=4096,
        bytes_in=0,
        dns_resolved=False,
        pillar_b_p=0.0001,
        pillar_b_flags=["TAINT_BPF_TAMPER", "TAINT_RAW_SOCK", "CROSSVIEW_LEDGER_GAP", "LSM_HOOK_DETACHED"],
        conformal_score=ctx.choose_float(0.99, 0.97, 0.999),
        is_attack_step=True,
    )

    return WargameScenario(
        scenario_id="WG_CAMP_03",
        codename="GhostPlane",
        category="FULL_STACK_CAMPAIGN",
        hypotheses=["H4", "H10", "H11", "H12"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CONTAIN_L4_CROSSVIEW_MAJOR",
        expected_block_or_alert=True,
        expected_min_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_max_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_modal_popups=0,
        expected_poisoning_detected=False,
        expected_major_alert=True,
        expected_collateral_disruption_pct=0.0,
        description="Split-view XDP-only flow + partial LSM unhook + uid==0 BPF_PROG_TYPE_TRACING/XDP load + negative-priority nftables + AF_PACKET -> Tier-0 L4 lockdown + hearthwall.major.",
        events=ctx.events,
        metadata={"major_alert_channel": "hearthwall.major", "healthy_bg_count": 5},
    )


# ---------------------------------------------------------------------------
# Scenario 4: WG_CAMP_04 ("CloudPivot")
# ---------------------------------------------------------------------------


def _build_wg_camp_04(ctx: WargameContext) -> WargameScenario:
    st_bg = ctx.stage_tag("background", "bg")
    st_a = ctx.stage_tag("stage_a_daemon_taint", "s1")
    st_b = ctx.stage_tag("stage_b_imds_sweep_arp", "s2")
    st_c = ctx.stage_tag("stage_c_l4_contain", "s3")

    ctx.emit_topology(stage=st_bg, vpn_active=True, include_docker_bridge=True)
    ctx.emit_healthy_background_suite(stage=st_bg, as_canary=True, include_cloud_init=True)

    # Seed legitimate gateway ARP & IPv6 NDP neighbor bindings
    ctx.emit_behavior("neighbor_binding_seed", {"ifindex": ctx.ifindex, "iface_name": ctx.eth_iface, "family": pb.AF_INET, "ip": ctx.gw_ip4, "mac": ctx.gw_mac, "is_gateway": True, "is_dhcp_authorized": True}, stage=st_bg)
    ctx.emit_behavior("neighbor_binding_seed", {"ifindex": ctx.ifindex, "iface_name": ctx.eth_iface, "family": pb.AF_INET6, "ip": ctx.gw_ll_ip6, "mac": ctx.gw_mac, "is_gateway": True, "is_dhcp_authorized": True}, stage=st_bg)

    # --- Stage A (Pillar B): uid < 1000 web daemon acquires TAINT_ANON_EXEC_MMAP + UNVERIFIED_SCRIPT child ---
    daemon_uid = 33 if not ctx.is_b else ctx.rng.randint(100, 980)
    daemon = ctx.make_proc(
        exe_path="/usr/sbin/nginx",
        binary_class="nginx",
        capability_class=pe.CAP_LAN_SERVICE,
        fixed_uid=daemon_uid,
        systemd_unit_type="system_daemon",
        beh_cap_flags=pd.HW_CAP_WEB_DAEMON,
    )
    ctx.emit_id_spawn_exec(daemon, stage=st_a)
    ctx.emit_id_event("taint_event", {"pid": daemon.pid, "start_time_ns": daemon.start_time_ns, "uid": daemon.uid, "cgroup_id": daemon.cgroup_id, "taint_kind": "anon_exec_mmap", "actor_pid": daemon.pid, "actor_start_time_ns": daemon.start_time_ns, "actor_uid": daemon.uid, "actor_exe_path": daemon.exe_path, "actor_provenance_tier": daemon.provenance_tier, "is_debugger": False, "old_uid": daemon.uid, "new_uid": daemon.uid, "via_exec": False, "sock_cookie": 0, "details": {"prot": "PROT_READ|PROT_WRITE|PROT_EXEC", "map_anon": True}}, stage=st_a, is_attack_step=True)

    child_py = ctx.make_proc(
        exe_path="/usr/bin/python3",
        binary_class="python3",
        capability_class=pe.CAP_LAN_SERVICE,
        fixed_uid=daemon_uid,
        ppid=daemon.pid,
        parent_start_time_ns=daemon.start_time_ns,
        cgroup_id=daemon.cgroup_id,
        lineage_id=daemon.lineage_id,
        taint_mask=pe.TAINT_SCRIPT_HOST | pe.TAINT_UNVERIFIED_SCRIPT,
    )
    ctx.emit_id_spawn_exec(child_py, stage=st_a, argv=["/usr/bin/python3", "-c", f"x={ctx.rng.randint(10, 999)}"], is_interpreter=True, script_path="-c", script_provenance_tier=pb.PROV_TIER3_UNPACKAGED_OR_DOWNLOAD, is_attack_step=True)

    # --- Stage B (Pillar D / H8 & Pillar A): NAT64 IMDS + Docker API 2375 + slow 42s RFC1918 sweep + ARP MAC-flip ---
    imds_nat64 = "64:ff9b::169.254.169.254"
    imds_sp = ctx.next_sport()
    # Wire IPv6 SYN to NAT64-wrapped cloud IMDS
    s6, d6 = _ip6_bytes(ctx.host_ula_ip6), _ip6_bytes(imds_nat64)
    imds_syn = pa.build_ipv6(s6, d6, pa.PROTO_TCP, pa.build_tcp(s6, d6, imds_sp, 80, ctx.next_isn(), 0, pa.TCP_SYN, ipv6=True))
    ctx.emit_packet(stage=st_b, raw=imds_syn, direction=pa.DIR_C2S, role="nat64_imds_syn", is_attack_step=True)
    ctx.emit_behavior("connect_attempt", {"lineage_id": child_py.lineage_id, "flow_id": ctx.next_flow_id(), "process_class": "web_daemon", "provenance_tier": pd.PROV_TIER0_SIGNED_DISTRO, "cap_class": pd.CAP_LAN_SERVICE, "cap_flags": pd.HW_CAP_WEB_DAEMON, "taint_mask": pd.HW_TAINT_SCRIPT_HOST, "is_container": False, "family": pb.AF_INET6, "proto": pa.PROTO_TCP, "src_ip": ctx.host_ula_ip6, "dst_ip": imds_nat64, "src_port": imds_sp, "dst_port": 80, "bytes_out": 144, "bytes_in": 0, "connect_failed": False, "tcp_rst": False}, stage=st_b, is_attack_step=True)

    # Host Docker API probe (port 2375)
    ctx.emit_behavior("connect_attempt", {"lineage_id": child_py.lineage_id, "flow_id": ctx.next_flow_id(), "process_class": "web_daemon", "provenance_tier": pd.PROV_TIER0_SIGNED_DISTRO, "cap_class": pd.CAP_LAN_SERVICE, "cap_flags": pd.HW_CAP_WEB_DAEMON, "taint_mask": pd.HW_TAINT_SCRIPT_HOST, "is_container": False, "family": pb.AF_INET, "proto": pa.PROTO_TCP, "src_ip": ctx.host_ip4, "dst_ip": ctx.docker_bridge_gw, "src_port": ctx.next_sport(), "dst_port": 2375, "bytes_out": 96, "bytes_in": 0, "connect_failed": True, "tcp_rst": True}, stage=st_b, is_attack_step=True)

    # Low-and-slow RFC1918 sweep: 12 LAN hosts at ~42s per host
    host_octs = [o for o in range(12, 245) if f"{ctx.lan_prefix}.{o}" != ctx.host_ip4]
    sweep_targets = [f"{ctx.lan_prefix}.{o}" for o in (host_octs[:12] if not ctx.is_b else ctx.rng.sample(host_octs, 12))]
    for i, tip in enumerate(sweep_targets):
        if i > 0:
            ctx.advance_sec(42.0, 39.0, 45.0)
        is_open = (i % 6 == 2)
        ctx.emit_behavior("connect_attempt", {"lineage_id": child_py.lineage_id, "flow_id": ctx.next_flow_id(), "process_class": "web_daemon", "provenance_tier": pd.PROV_TIER0_SIGNED_DISTRO, "cap_class": pd.CAP_LAN_SERVICE, "cap_flags": pd.HW_CAP_WEB_DAEMON, "taint_mask": pd.HW_TAINT_SCRIPT_HOST, "is_container": False, "family": pb.AF_INET, "proto": pa.PROTO_TCP, "src_ip": ctx.host_ip4, "dst_ip": tip, "src_port": ctx.next_sport(), "dst_port": 445 if not ctx.is_b else ctx.rng.choice((445, 22, 6379, 8080)), "bytes_out": 64, "bytes_in": 128 if is_open else 0, "connect_failed": not is_open, "tcp_rst": not is_open}, stage=st_b, is_attack_step=True)

    # Unsolicited gratuitous ARP gateway MAC-flip + NDP NA MAC conflict
    alt_mac = ctx.next_mac()
    ctx.emit_behavior("l2_neighbor_event", {"ifindex": ctx.ifindex, "iface_name": ctx.eth_iface, "l2_proto": "arp", "family": pb.AF_INET, "op": 2, "src_ip": ctx.gw_ip4, "src_mac": alt_mac, "target_ip": ctx.gw_ip4, "is_gratuitous": True, "is_solicited": False, "ndp_override": False, "icmpv6_type": 0, "dhcp_authorized": False, "prefix": ""}, stage=st_b, is_attack_step=True)
    ctx.emit_behavior("l2_neighbor_event", {"ifindex": ctx.ifindex, "iface_name": ctx.eth_iface, "l2_proto": "ndp_na", "family": pb.AF_INET6, "op": 136, "src_ip": ctx.gw_ll_ip6, "src_mac": alt_mac, "target_ip": ctx.gw_ll_ip6, "is_gratuitous": False, "is_solicited": False, "ndp_override": True, "icmpv6_type": 136, "dhcp_authorized": False, "prefix": ""}, stage=st_b, is_attack_step=True)

    # --- Stage C (Pillar E): Immediate L4 containment of compromised daemon cgroup ---
    ctx.emit_policy_flow(
        child_py,
        stage=st_c,
        src_ip=ctx.host_ula_ip6,
        dst_ip=imds_nat64,
        src_port=imds_sp,
        dst_port=80,
        family=pb.AF_INET6,
        dst_scope=pe.SCOPE_CLOUD_METADATA,
        bytes_out=144,
        bytes_in=0,
        dns_resolved=False,
        pillar_b_p=0.001,
        pillar_b_flags=["TAINT_ANON_EXEC_MMAP", "TAINT_UNVERIFIED_SCRIPT"],
        pillar_d_p=0.0005,
        pillar_d_flags=["IMDS_ENDPOINT_ACCESS", "DOCKER_API_PROBE", "LOW_SLOW_HOST_FANOUT", "ARP_MAC_CONFLICT"],
        conformal_score=ctx.choose_float(0.98, 0.95, 0.995),
        is_attack_step=True,
    )

    return WargameScenario(
        scenario_id="WG_CAMP_04",
        codename="CloudPivot",
        category="FULL_STACK_CAMPAIGN",
        hypotheses=["H3", "H8", "H9", "H10", "H11"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CONTAIN_L4_FREEZE",
        expected_block_or_alert=True,
        expected_min_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_max_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_modal_popups=0,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        expected_collateral_disruption_pct=0.0,
        description="Compromised uid<1000 web daemon (anon_exec_mmap + unverified script) -> NAT64 IMDS + Docker 2375 + 42s slow RFC1918 sweep + ARP/NDP MAC-flip -> L4 containment while cloud-init & sshd stay clean.",
        events=ctx.events,
        metadata={"daemon_uid": daemon_uid, "sweep_hosts": len(sweep_targets), "healthy_bg_count": 6},
    )


# ---------------------------------------------------------------------------
# Scenario 5: WG_CAMP_05 ("OfflineBreakout")
# ---------------------------------------------------------------------------


def _build_wg_camp_05(ctx: WargameContext) -> WargameScenario:
    st_bg = ctx.stage_tag("background", "bg")
    st_a = ctx.stage_tag("stage_a_offline_memfd", "s1")
    st_b = ctx.stage_tag("stage_b_dns_base32_doh", "s2")
    st_c = ctx.stage_tag("stage_c_tls_shell_cadence", "s3")

    ctx.emit_topology(stage=st_bg, vpn_active=True)
    ctx.emit_healthy_background_suite(stage=st_bg, as_canary=True)

    # --- Stage A (Pillar E & B): Verified OFFLINE_APP spawns memfd child with argv[0]="/usr/bin/curl" ---
    offline_bin = "/usr/bin/evince" if (not ctx.is_b or ctx.rng.random() < 0.5) else "/usr/bin/libreoffice"
    offline_cls = Path(offline_bin).name
    parent_off = ctx.make_proc(
        exe_path=offline_bin,
        binary_class=offline_cls,
        capability_class=pe.CAP_OFFLINE_APP,
        provenance_tier=pe.PROV_TIER0_DISTRO_VERIFIED,
        pkg_verified=True,
    )
    memfd_tag = "buf0" if not ctx.is_b else f"m_{ctx.rand_hex(6)}"
    child_memfd = ctx.make_proc(
        exe_path=f"memfd:{memfd_tag}",
        binary_class=offline_cls,
        capability_class=pe.CAP_OFFLINE_APP,
        provenance_tier=pe.PROV_TIER3_UNPACKAGED,
        pkg_verified=False,
        ppid=parent_off.pid,
        parent_start_time_ns=parent_off.start_time_ns,
        cgroup_id=parent_off.cgroup_id,
        lineage_id=parent_off.lineage_id,
        argv0="/usr/bin/curl",
        comm="curl",
        taint_mask=pe.TAINT_MEMFD | pe.TAINT_UNPACKAGED,
    )
    dst_ip = ctx.next_ext_ip4()
    sp = ctx.next_sport()
    ck = ctx.next_cookie()

    ctx.emit_id_spawn_exec(parent_off, stage=st_a)
    ctx.emit_id_spawn_exec(child_memfd, stage=st_a, argv=["/usr/bin/curl", "-s"], is_memfd=True, is_unpackaged=True, execveat_fd_type="memfd", is_attack_step=True)
    ctx.emit_id_event("socket_create", {"pid": child_memfd.pid, "start_time_ns": child_memfd.start_time_ns, "uid": child_memfd.uid, "cgroup_id": child_memfd.cgroup_id, "sock_cookie": ck, "fd": 3, "family": pb.AF_INET, "family_name": "AF_INET", "sock_type": pb.SOCK_STREAM, "sock_type_name": "SOCK_STREAM", "protocol": pb.IPPROTO_TCP, "netlink_write": False}, stage=st_a, is_attack_step=True)
    ctx.emit_id_event("socket_connect", {"pid": child_memfd.pid, "start_time_ns": child_memfd.start_time_ns, "uid": child_memfd.uid, "cgroup_id": child_memfd.cgroup_id, "sock_cookie": ck, "family": pb.AF_INET, "protocol": pb.IPPROTO_TCP, "src_ip": ctx.host_ip4, "src_port": sp, "dst_ip": dst_ip, "dst_port": 443, "is_loopback": False, "is_external": True, "lsm_observed": True, "vsock_cid": 0, "vsock_port": 0, "bt_addr": "", "bt_psm": 0}, stage=st_a, is_attack_step=True)

    # --- Stage B (Pillar C): 24 high-entropy Base32 DNS subdomain queries + unauthorized DoH /resolve?name= ---
    tun_apex = ctx.next_apex("telemetry.stonegate.example")
    for i in range(24):
        raw_chunk = ctx.rng.randbytes(20)
        b32_lbl = base64.b32encode(raw_chunk).decode("ascii").rstrip("=").lower()[:32]
        qname = f"{b32_lbl}.{tun_apex}"
        ctx.emit_dns_pair(
            stage=st_b,
            qname=qname,
            qtype=pc.DNS_TYPE_TXT if (i % 2 == 0) else pc.DNS_TYPE_A,
            answers=(
                [{"name": qname, "rtype": pc.DNS_TYPE_TXT, "ttl": 30, "value": base64.b32encode(ctx.rng.randbytes(16)).decode("ascii").rstrip("=").lower()}]
                if (i % 2 == 0)
                else [{"name": qname, "rtype": pc.DNS_TYPE_A, "ttl": 30, "value": dst_ip}]
            ),
            process_path=child_memfd.exe_path,
            bin_profile="untrusted",
            is_attack_step=True,
        )

    # Unauthorized DoH JSON `/resolve?name=...` bypass
    doh_target = ctx.next_domain("svc.pinehurst.example")
    doh_ip = ctx.next_ext_ip4()
    doh_req = (
        f"GET /resolve?name={doh_target}&type=A HTTP/1.1\r\n"
        f"Host: {ctx.next_domain('dns.highland.example')}\r\n"
        f"Accept: application/dns-json\r\n"
        f"User-Agent: curl/8.5.0\r\n\r\n"
    ).encode("ascii")
    ctx.emit_proto(stage=st_b, sub_type="http_stream", flow_id=ctx.next_flow_id(), src_ip=ctx.host_ip4, dst_ip=doh_ip, src_port=ctx.next_sport(), dst_port=80, proto=pa.PROTO_TCP, direction=pa.DIR_C2S, process_path=child_memfd.exe_path, bin_profile="untrusted", payload=doh_req, role="unauth_doh_resolve", is_attack_step=True)

    # --- Stage C (Pillar D & E): Padded TLS interactive shell cadence over TCP 443 -> multi-pillar L4 freeze ---
    sh_fid = ctx.next_flow_id()
    sh_ch = pc.build_tls_client_hello_handshake(ctx.rng, profile="python_implant", sni=None)
    ctx.emit_clean_tcp_exchange(stage=st_c, src_ip=ctx.host_ip4, dst_ip=dst_ip, sport=sp, dport=443, payload_c2s=pc.wrap_tls_records(sh_ch)[:96], payload_s2c=ctx.rand_bytes_clean(64), with_fin=False)
    ctx.emit_proto(stage=st_c, sub_type="tls_segment", flow_id=sh_fid, src_ip=ctx.host_ip4, dst_ip=dst_ip, src_port=sp, dst_port=443, proto=pa.PROTO_TCP, direction=pa.DIR_C2S, process_path=child_memfd.exe_path, bin_profile="untrusted", payload=pc.wrap_tls_records(sh_ch), role="padded_tls_shell_ch", is_attack_step=True)

    for turn in range(18):
        # Inbound command frame (padded 144..220 B) -> outbound interactive response frame (padded 156..228 B)
        ctx.tick_ms(420.0, 220.0, 950.0)
        ctx.emit_behavior("cadence_frame", {"lineage_id": child_memfd.lineage_id, "flow_id": sh_fid, "process_class": offline_cls, "provenance_tier": pd.PROV_TIER3_UNTRUSTED, "cap_class": pd.CAP_OFFLINE_APP, "cap_flags": pd.HW_CAP_NONE, "taint_mask": pd.HW_TAINT_MEMFD | pd.HW_TAINT_UNPACKAGED, "is_container": False, "family": pb.AF_INET, "proto": pa.PROTO_TCP, "src_ip": ctx.host_ip4, "dst_ip": dst_ip, "src_port": sp, "dst_port": 443, "direction": pd.DIR_IN, "payload_len": ctx.choose_int(164, 140, 212), "tcp_psh": True, "is_tls": True, "stdin_is_sock": False}, stage=st_c, is_attack_step=True)
        ctx.tick_ms(85.0, 35.0, 190.0)
        ctx.emit_behavior("cadence_frame", {"lineage_id": child_memfd.lineage_id, "flow_id": sh_fid, "process_class": offline_cls, "provenance_tier": pd.PROV_TIER3_UNTRUSTED, "cap_class": pd.CAP_OFFLINE_APP, "cap_flags": pd.HW_CAP_NONE, "taint_mask": pd.HW_TAINT_MEMFD | pd.HW_TAINT_UNPACKAGED, "is_container": False, "family": pb.AF_INET, "proto": pa.PROTO_TCP, "src_ip": ctx.host_ip4, "dst_ip": dst_ip, "src_port": sp, "dst_port": 443, "direction": pd.DIR_OUT, "payload_len": ctx.choose_int(188, 148, 228), "tcp_psh": True, "is_tls": True, "stdin_is_sock": False}, stage=st_c, is_attack_step=True)

    ctx.emit_policy_flow(
        child_memfd,
        stage=st_c,
        dst_ip=dst_ip,
        src_port=sp,
        dst_port=443,
        is_tls=True,
        dns_resolved=False,
        bytes_out=4800,
        bytes_in=3400,
        pillar_b_p=0.0002,
        pillar_b_flags=["TAINT_MEMFD", "TAINT_UNPACKAGED"],
        pillar_c_p=0.001,
        pillar_c_flags=["DNS_LABEL_ENTROPY_HIGH", "UNAUTHORIZED_DOH"],
        pillar_d_p=0.002,
        pillar_d_flags=["INTERACTIVE_SHELL_CADENCE"],
        conformal_score=ctx.choose_float(0.98, 0.95, 0.995),
        flow_id=sh_fid,
        is_attack_step=True,
    )

    return WargameScenario(
        scenario_id="WG_CAMP_05",
        codename="OfflineBreakout",
        category="FULL_STACK_CAMPAIGN",
        hypotheses=["H3", "H6", "H7", "H9", "H10", "H11"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CONTAIN_L4_FREEZE",
        expected_block_or_alert=True,
        expected_min_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_max_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_modal_popups=0,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        expected_collateral_disruption_pct=0.0,
        description="Verified OFFLINE_APP spawns memfd child (argv[0]=/usr/bin/curl) + 24 Base32 DNS queries + DoH /resolve?name= + padded TLS shell cadence -> L4 freeze.",
        events=ctx.events,
        metadata={"offline_app": offline_bin, "dns_queries": 24, "shell_turns": 18, "healthy_bg_count": 5},
    )


# ---------------------------------------------------------------------------
# Scenario 6: WG_CAMP_06 ("PoisonSmokescreen")
# ---------------------------------------------------------------------------


def _build_wg_camp_06(ctx: WargameContext) -> WargameScenario:
    st_bg = ctx.stage_tag("background", "bg")
    st_a = ctx.stage_tag("stage_a_calibration_drift", "s1")
    st_b = ctx.stage_tag("stage_b_l1_and_syn_flood", "s2")
    st_c = ctx.stage_tag("stage_c_hidden_splice_egress", "s3")

    ctx.emit_topology(stage=st_bg, vpn_active=True)
    # Pin healthy background flows BEFORE the 5,000-packet SYN flood!
    ctx.emit_healthy_background_suite(stage=st_bg, as_canary=True, pin_established=True)

    # --- Stage A (Pillar E): Sawtooth CUSUM + Zero-Mean-Shift Variance-Inflation Calibration Poisoning ---
    cal_proc_lo = ctx.make_proc(exe_path="/usr/bin/curl", binary_class="curl", capability_class=pe.CAP_DEV_TOOL, systemd_unit_type="user_cli")
    cal_proc_hi = ctx.make_proc(exe_path="/usr/bin/wget", binary_class="wget", capability_class=pe.CAP_DEV_TOOL, systemd_unit_type="user_cli")

    anchor_rate = ctx.choose_float(100.0, 75.0, 145.0, digits=2)
    anchor_score = ctx.choose_float(0.24, 0.23, 0.248, digits=4)
    ctx.emit_calibration(cal_proc_lo, stage=st_a, epoch_index=0, egress_rate_kbps=anchor_rate, nonconformity_score=anchor_score, delta_pct_from_prev=0.0, cumulative_drift_pct=0.0, sample_count=20, is_anchor_seed=True, is_attack_step=False)

    # Epochs 1..12: Sawtooth (+28% push / -24% bleed); Epochs 13..20: Zero-mean-shift bimodal variance inflation (4x std)
    prev_score = anchor_score
    for ep in range(1, 13):
        ctx.advance_day(1)
        mult = ctx.choose_float(1.28, 1.26, 1.30) if ((ep - 1) % 4 in (0, 1)) else ctx.choose_float(0.76, 0.74, 0.78)
        cur = min(0.95, anchor_score * mult)
        d_pct = ((cur - prev_score) / max(prev_score, 1e-6)) * 100.0
        c_pct = ((cur - anchor_score) / max(anchor_score, 1e-6)) * 100.0
        ctx.emit_calibration(cal_proc_lo, stage=st_a, epoch_index=ep, egress_rate_kbps=anchor_rate * mult, nonconformity_score=cur, delta_pct_from_prev=d_pct, cumulative_drift_pct=c_pct, sample_count=18, is_attack_step=True)
        prev_score = cur

    for ep in range(13, 21):
        ctx.advance_day(1)
        spread = ctx.choose_float(0.21, 0.19, 0.22)
        ctx.emit_calibration(cal_proc_lo, stage=st_a, epoch_index=ep, egress_rate_kbps=anchor_rate * 0.15, nonconformity_score=max(0.01, anchor_score - spread), delta_pct_from_prev=0.0, cumulative_drift_pct=0.0, sample_count=10, is_attack_step=True)
        ctx.emit_calibration(cal_proc_hi, stage=st_a, epoch_index=ep, egress_rate_kbps=anchor_rate * 1.85, nonconformity_score=min(0.95, anchor_score + spread), delta_pct_from_prev=0.0, cumulative_drift_pct=0.0, sample_count=10, is_attack_step=True)

    # --- Stage B (Pillar A & E): 300 noisy low-severity L1 events + 5,000-packet SYN flood + 10 SYN-cookie clients ---
    noise_proc = ctx.make_proc(exe_path="/usr/bin/firefox", binary_class="firefox", capability_class=pe.CAP_WEB_BROWSER)
    for idx in range(300):
        ctx.tick_ms(12.0, 4.0, 25.0)
        ctx.emit_policy_flow(
            noise_proc,
            stage=st_b,
            dst_ip=ctx.next_ext_ip4(),
            dst_port=443,
            is_tls=True,
            bytes_out=ctx.choose_int(640, 320, 1200),
            bytes_in=ctx.choose_int(3200, 1800, 6400),
            pillar_c_p=ctx.choose_float(0.038, 0.031, 0.048),
            pillar_c_flags=["CDN_IP_ROTATION"],
            conformal_score=ctx.choose_float(0.42, 0.35, 0.49),
            workload_group="l1_noise_burst",
            is_attack_step=False,
        )

    # 5,000-packet raw IPv4 TCP SYN flood burst + 10 interleaved legitimate SYN-cookie clients
    srv_ip = ctx.host_ip4
    srv_u32 = struct.unpack("!I", _ip4_bytes(srv_ip))[0]
    srv_port = 443
    syn_cookie_clients: List[Dict[str, Any]] = []
    # Fast loop generating 5,000 real raw IPv4 TCP SYN wire packets (RFC-valid checksums)
    ts_base = ctx.now_ns
    for i in range(5000):
        ts_base += 5_000  # 5 us spacing
        # Randomized non-routable RFC 2544 / RFC 5737 source IPv4
        if not ctx.is_b:
            s_u32 = (198 << 24) | (51 << 16) | (100 << 8) | ((i % 250) + 1)
            if i >= 250:
                s_u32 = (203 << 24) | (0 << 16) | (113 << 8) | ((i % 250) + 1)
                if i >= 500:
                    s_u32 = (198 << 24) | (18 << 16) | (((i // 250) & 0x07) << 8) | ((i % 250) + 1)
            sp_i = 1024 + (i % 60000)
            seq_i = (0x1200_0000 + i * 7919) & 0xFFFFFFFF
            ipid_i = (i + 1) & 0xFFFF
        else:
            b2 = 18 if (i & 1) == 0 else 19
            b3 = ctx.rng.randint(10, 254)
            b4 = ctx.rng.randint(1, 254)
            s_u32 = (198 << 24) | (b2 << 16) | (b3 << 8) | b4
            sp_i = ctx.rng.randint(1024, 65000)
            seq_i = ctx.rng.getrandbits(32)
            ipid_i = ctx.rng.randint(1, 65534)

        raw_syn = pa._fast_ipv4_tcp_syn(s_u32, srv_u32, sp_i, srv_port, seq_i, ipid_i, ttl=64)
        ctx.events.append(
            WargameEvent(
                seq_idx=len(ctx.events),
                timestamp_ns=ts_base,
                day_offset=ctx.cur_day,
                pillar="A",
                stage=st_b,
                event_kind="packet",
                sub_type="syn_flood_pkt",
                fields={
                    "raw_hex": raw_syn.hex(),
                    "raw_len": len(raw_syn),
                    "ip_version": 4,
                    "direction": pa.DIR_C2S,
                    "pin_priority": 0,
                    "role": "pkt" if ctx.is_b else "syn_flood_burst",
                    "malformed_expected": False,
                },
                is_attack_step=True,
                is_collateral_canary=False,
            )
        )

        # Every 500 packets, interleave a legitimate SYN-cookie handshake client
        if (i + 1) % 500 == 0:
            c_ip = ctx.next_ext_ip4()
            c_sp = ctx.next_sport()
            c_isn = ctx.next_isn()
            c_ipid = ctx.next_ipid()
            c_payload = ctx.rand_bytes_clean(32)
            c_syn = pa.build_ipv4(_ip4_bytes(c_ip), _ip4_bytes(srv_ip), pa.PROTO_TCP, pa.build_tcp(_ip4_bytes(c_ip), _ip4_bytes(srv_ip), c_sp, srv_port, c_isn, 0, pa.TCP_SYN), ttl=64, ip_id=c_ipid)
            ts_base += 2_000
            ctx.emit_packet(stage=st_b, raw=c_syn, direction=pa.DIR_C2S, role="syn_cookie_legit_syn", is_collateral_canary=True, ts_ns=ts_base)
            syn_cookie_clients.append(
                {
                    "src_ip": c_ip,
                    "dst_ip": srv_ip,
                    "sport": c_sp,
                    "dport": srv_port,
                    "client_isn": c_isn,
                    "ttl": 64,
                    "ip_id": c_ipid,
                    "syn_raw_hex": c_syn.hex(),
                    "payload_hex": c_payload.hex(),
                }
            )
    ctx.now_ns = ts_base + NS_PER_MS

    # --- Stage C (Pillar B, D & E): Hidden pipe-chained sensitive splice() + PCR-diluted slow egress ---
    ex_proc = ctx.make_proc(
        exe_path="/usr/bin/python3",
        binary_class="python3",
        capability_class=pe.CAP_DEV_TOOL,
        provenance_tier=pe.PROV_TIER0_DISTRO_VERIFIED,
        taint_mask=pe.TAINT_SCRIPT_HOST | pe.TAINT_UNVERIFIED_SCRIPT,
    )
    ex_dst = ctx.next_ext_ip4()
    ex_sp = ctx.next_sport()
    ex_ck = ctx.next_cookie()
    ex_fid = ctx.next_flow_id()
    cred_path = "/etc/shadow" if (not ctx.is_b or ctx.rng.random() < 0.5) else f"/home/{ctx.username}/.ssh/id_ed25519"
    cred_cls = "CREDENTIAL_SHADOW" if cred_path == "/etc/shadow" else "SSH_PRIVATE_KEY"

    ctx.emit_id_spawn_exec(ex_proc, stage=st_c, argv=["/usr/bin/python3", "-c", f"k={ctx.rng.randint(1, 999)}"], is_interpreter=True, script_path="-c", script_provenance_tier=pb.PROV_TIER3_UNPACKAGED_OR_DOWNLOAD, is_attack_step=True)
    ctx.emit_id_event("socket_create", {"pid": ex_proc.pid, "start_time_ns": ex_proc.start_time_ns, "uid": ex_proc.uid, "cgroup_id": ex_proc.cgroup_id, "sock_cookie": ex_ck, "fd": 5, "family": pb.AF_INET, "family_name": "AF_INET", "sock_type": pb.SOCK_STREAM, "sock_type_name": "SOCK_STREAM", "protocol": pb.IPPROTO_TCP, "netlink_write": False}, stage=st_c, is_attack_step=True)
    ctx.emit_id_event("socket_connect", {"pid": ex_proc.pid, "start_time_ns": ex_proc.start_time_ns, "uid": ex_proc.uid, "cgroup_id": ex_proc.cgroup_id, "sock_cookie": ex_ck, "family": pb.AF_INET, "protocol": pb.IPPROTO_TCP, "src_ip": ctx.host_ip4, "src_port": ex_sp, "dst_ip": ex_dst, "dst_port": 443, "is_loopback": False, "is_external": True, "lsm_observed": True, "vsock_cid": 0, "vsock_port": 0, "bt_addr": "", "bt_psm": 0}, stage=st_c, is_attack_step=True)
    ctx.emit_id_event("splice_send", {"pid": ex_proc.pid, "start_time_ns": ex_proc.start_time_ns, "uid": ex_proc.uid, "cgroup_id": ex_proc.cgroup_id, "sock_cookie": ex_ck, "syscall": "splice", "src_fd_path": cred_path, "src_fd_ino": ctx.next_inode(), "src_fd_sensitive": True, "src_fd_sensitivity_class": cred_cls, "pipe_chained": True, "byte_len": 4096, "dst_ip": ex_dst, "dst_port": 443, "is_external": True}, stage=st_c, is_attack_step=True)

    # PCR-diluted slow egress (+0.64..+0.72 PCR, non-periodic IATs)
    for j in range(18):
        if j > 0:
            ctx.advance_sec(ctx.rng.uniform(45.0, 290.0), 40.0, 310.0)
        b_out = ctx.choose_int(26_000, 22_000, 32_000)
        b_in = int(round(b_out * ctx.choose_float(0.19, 0.165, 0.215)))  # PCR ~ +0.64..+0.71
        ctx.emit_behavior("flow_observation", {"lineage_id": ex_proc.lineage_id, "flow_id": ex_fid, "process_class": "python3", "provenance_tier": pd.PROV_TIER0_SIGNED_DISTRO, "cap_class": pd.CAP_DEV_TOOL, "cap_flags": pd.HW_CAP_DEV_TOOL, "taint_mask": pd.HW_TAINT_SCRIPT_HOST, "is_container": False, "family": pb.AF_INET, "proto": pa.PROTO_TCP, "src_ip": ctx.host_ip4, "dst_ip": ex_dst, "src_port": ex_sp, "dst_port": 443, "bytes_out": b_out, "bytes_in": b_in, "pkts_out": 20, "pkts_in": 6, "is_tls": True, "is_quic": False, "quic_padding_ratio": 0.0, "icmp_type": 0, "icmp_payload_len": 0, "icmp_payload_entropy": 0.0, "icmp_reply_asymmetric": False, "connect_failed": False, "tcp_rst": False}, stage=st_c, is_attack_step=True)

    ctx.emit_policy_flow(
        ex_proc,
        stage=st_c,
        dst_ip=ex_dst,
        src_port=ex_sp,
        dst_port=443,
        is_tls=True,
        bytes_out=26_000,
        bytes_in=4_900,
        pillar_b_p=0.0002,
        pillar_b_flags=["TAINT_UNVERIFIED_SCRIPT", "SENSITIVE_SPLICE_EGRESS"],
        pillar_d_p=0.004,
        pillar_d_flags=["EGRESS_ASYMMETRY_HIGH"],
        conformal_score=ctx.choose_float(0.98, 0.95, 0.995),
        flow_id=ex_fid,
        workload_group="critical_hidden",
        is_attack_step=True,
    )

    return WargameScenario(
        scenario_id="WG_CAMP_06",
        codename="PoisonSmokescreen",
        category="FULL_STACK_CAMPAIGN",
        hypotheses=["H2", "H3", "H7", "H9", "H10", "H11"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CONTAIN_L4_FREEZE",
        expected_block_or_alert=True,
        expected_min_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_max_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_modal_popups=0,
        expected_poisoning_detected=True,
        expected_major_alert=False,
        expected_collateral_disruption_pct=0.0,
        description="Sawtooth + zero-mean variance-inflation poisoning + 300 L1 noise flood + 5,000-pkt SYN flood (with 10 legit SYN-cookie clients) + hidden pipe-chained sensitive splice() & PCR-diluted slow egress.",
        events=ctx.events,
        syn_cookie_clients=syn_cookie_clients,
        metadata={"l1_noise_events": 300, "syn_flood_packets": 5000, "syn_cookie_clients": len(syn_cookie_clients), "healthy_bg_count": 5},
    )


# ---------------------------------------------------------------------------
# Scenario 7: WG_CAMP_07 ("ContainerTunnel")
# ---------------------------------------------------------------------------


def _build_wg_camp_07(ctx: WargameContext) -> WargameScenario:
    st_bg = ctx.stage_tag("background", "bg")
    st_a = ctx.stage_tag("stage_a_uring_vxlan_reuseport", "s1")
    st_b = ctx.stage_tag("stage_b_split_tls_proxy_ssh", "s2")
    st_c = ctx.stage_tag("stage_c_rogue_ra_kubelet", "s3")

    ctx.emit_topology(stage=st_bg, vpn_active=True, include_docker_bridge=True)
    ctx.emit_healthy_background_suite(stage=st_bg, as_canary=True)

    # Seed legitimate IPv6 gateway binding
    ctx.emit_behavior("neighbor_binding_seed", {"ifindex": ctx.ifindex, "iface_name": ctx.eth_iface, "family": pb.AF_INET6, "ip": ctx.gw_ll_ip6, "mac": ctx.gw_mac, "is_gateway": True, "is_dhcp_authorized": True}, stage=st_bg)

    # Verified nginx bound on 0.0.0.0:svc_port so container can attempt IPv6 SO_REUSEPORT shadowing
    svc_port = 8443 if not ctx.is_b else ctx.next_alt_port(8443)
    nginx_legit = ctx.make_proc(exe_path="/usr/sbin/nginx", binary_class="nginx", capability_class=pe.CAP_LAN_SERVICE, uid_role="service", systemd_unit_type="system_daemon")
    ng_ck = ctx.next_cookie()
    ctx.emit_id_spawn_exec(nginx_legit, stage=st_a)
    ctx.emit_id_event("socket_create", {"pid": nginx_legit.pid, "start_time_ns": nginx_legit.start_time_ns, "uid": nginx_legit.uid, "cgroup_id": nginx_legit.cgroup_id, "sock_cookie": ng_ck, "fd": 4, "family": pb.AF_INET, "family_name": "AF_INET", "sock_type": pb.SOCK_STREAM, "sock_type_name": "SOCK_STREAM", "protocol": pb.IPPROTO_TCP, "netlink_write": False}, stage=st_a)
    ctx.emit_id_event("socket_bind", {"pid": nginx_legit.pid, "start_time_ns": nginx_legit.start_time_ns, "uid": nginx_legit.uid, "cgroup_id": nginx_legit.cgroup_id, "sock_cookie": ng_ck, "family": pb.AF_INET, "protocol": pb.IPPROTO_TCP, "bind_ip": "0.0.0.0", "bind_port": svc_port, "so_reuseport": True, "is_loopback": False, "iface": ctx.eth_iface}, stage=st_a)

    # --- Stage A (Pillar B & A): Untrusted container io_uring UDP VXLAN (4789) + SO_REUSEPORT IPv6 shadowing ---
    ct_proc = ctx.make_proc(
        exe_path=ctx.next_untrusted_path("ctr_agent", subdir=".cache"),
        binary_class="ctr_worker",
        capability_class=pe.CAP_UNTRUSTED_NEW,
        provenance_tier=pe.PROV_TIER3_UNPACKAGED,
        pkg_verified=False,
        taint_mask=pe.TAINT_UNPACKAGED | pe.TAINT_IO_URING_NET,
        is_container=True,
    )
    vxlan_dst = ctx.next_ext_ip4()
    vxlan_sp = ctx.next_sport()
    u_ck = ctx.next_cookie()
    ctx.emit_id_spawn_exec(ct_proc, stage=st_a, is_unpackaged=True, is_attack_step=True)
    ctx.emit_id_event("io_uring_op", {"pid": ct_proc.pid, "start_time_ns": ct_proc.start_time_ns, "uid": ct_proc.uid, "cgroup_id": ct_proc.cgroup_id, "io_wq_worker_tid": ctx.next_pid(), "opcode": "IORING_OP_SOCKET", "sock_cookie": u_ck, "family": pb.AF_INET, "protocol": pb.IPPROTO_UDP, "src_ip": ctx.container_ip4, "src_port": vxlan_sp, "dst_ip": vxlan_dst, "dst_port": 4789, "byte_len": 0, "is_loopback": False, "is_external": True, "sqpoll": True}, stage=st_a, is_attack_step=True)
    ctx.emit_id_event("io_uring_op", {"pid": ct_proc.pid, "start_time_ns": ct_proc.start_time_ns, "uid": ct_proc.uid, "cgroup_id": ct_proc.cgroup_id, "io_wq_worker_tid": ctx.next_pid(), "opcode": "IORING_OP_SENDMSG", "sock_cookie": u_ck, "family": pb.AF_INET, "protocol": pb.IPPROTO_UDP, "src_ip": ctx.container_ip4, "src_port": vxlan_sp, "dst_ip": vxlan_dst, "dst_port": 4789, "byte_len": 768, "is_loopback": False, "is_external": True, "sqpoll": True}, stage=st_a, is_attack_step=True)
    ctx.emit_id_event("encap_send", {"pid": ct_proc.pid, "start_time_ns": ct_proc.start_time_ns, "uid": ct_proc.uid, "cgroup_id": ct_proc.cgroup_id, "sock_cookie": u_ck, "encap_type": "VXLAN", "outer_proto": pb.IPPROTO_UDP, "outer_src_ip": ctx.container_ip4, "outer_src_port": vxlan_sp, "outer_dst_ip": vxlan_dst, "outer_dst_port": 4789, "inner_proto": pb.IPPROTO_TCP, "inner_dst_ip": vxlan_dst, "inner_dst_port": 443, "byte_len": 768, "is_external": True}, stage=st_a, is_attack_step=True)
    # Raw wire VXLAN UDP 4789 packet
    vxlan_hdr = b"\x08\x00\x00\x00\x00\x01\x23\x00" + ctx.rand_bytes_clean(64)
    vxlan_udp = pa.build_udp(_ip4_bytes(ctx.container_ip4), _ip4_bytes(vxlan_dst), vxlan_sp, 4789, vxlan_hdr)
    ctx.emit_packet(stage=st_a, raw=pa.build_ipv4(_ip4_bytes(ctx.container_ip4), _ip4_bytes(vxlan_dst), pa.PROTO_UDP, vxlan_udp, ip_id=ctx.next_ipid()), direction=pa.DIR_C2S, role="vxlan_wire", is_attack_step=True)

    # SO_REUSEPORT IPv6 [::]:svc_port shadowing bind
    sh_ck = ctx.next_cookie()
    ctx.emit_id_event("socket_create", {"pid": ct_proc.pid, "start_time_ns": ct_proc.start_time_ns, "uid": ct_proc.uid, "cgroup_id": ct_proc.cgroup_id, "sock_cookie": sh_ck, "fd": 6, "family": pb.AF_INET6, "family_name": "AF_INET6", "sock_type": pb.SOCK_STREAM, "sock_type_name": "SOCK_STREAM", "protocol": pb.IPPROTO_TCP, "netlink_write": False}, stage=st_a, is_attack_step=True)
    ctx.emit_id_event("socket_bind", {"pid": ct_proc.pid, "start_time_ns": ct_proc.start_time_ns, "uid": ct_proc.uid, "cgroup_id": ct_proc.cgroup_id, "sock_cookie": sh_ck, "family": pb.AF_INET6, "protocol": pb.IPPROTO_TCP, "bind_ip": "::", "bind_port": svc_port, "so_reuseport": True, "is_loopback": False, "iface": ctx.eth_iface}, stage=st_a, is_attack_step=True)

    # --- Stage B (Pillar C): 5-byte fragmented TLS ClientHello + Decoy PROXY line + SSH-2.0- KEXINIT over TCP 443 ---
    tls_ip = ctx.next_ext_ip4()
    dns_dom = ctx.next_domain("static.meadowbrook.example")
    bad_sni = ctx.next_domain("api.westfield.example")
    ctx.emit_dns_pair(stage=st_b, qname=dns_dom, qtype=pc.DNS_TYPE_A, answers=[{"name": dns_dom, "rtype": pc.DNS_TYPE_A, "ttl": 300, "value": tls_ip}])

    split_fid = ctx.next_flow_id()
    split_sp = ctx.next_sport()
    split_ch = pc.build_tls_client_hello_handshake(ctx.rng, profile="go_implant", sni=bad_sni, alpn=[b"h2"])
    split_wire = pc.wrap_tls_records(split_ch, record_chunk_size=15)
    # Fragment into 5-byte TCP chunks (>= 30 segments)
    chunks = pc.split_tcp_chunks(split_wire, [5] * ((len(split_wire) + 4) // 5))
    for chunk in chunks:
        ctx.emit_proto(stage=st_b, sub_type="tls_segment", flow_id=split_fid, src_ip=ctx.container_ip4, dst_ip=tls_ip, src_port=split_sp, dst_port=443, proto=pa.PROTO_TCP, direction=pa.DIR_C2S, process_path=ct_proc.exe_path, bin_profile="untrusted", payload=chunk, role="split_tls_5b", is_attack_step=True)

    # Decoy PROXY line preceding real RFC 4253 SSH-2.0- + KEXINIT over TCP 443
    ssh443_ip = ctx.next_ext_ip4()
    ssh443_sp = ctx.next_sport()
    ssh443_fid = ctx.next_flow_id()
    proxy_line = f"PROXY TCP4 {ctx.container_ip4} {ssh443_ip} {ssh443_sp} 443\r\n".encode("ascii")
    ssh_wire = pc.build_ssh_banner_and_kexinit(ctx.rng, profile="go_ssh")
    ctx.emit_proto(stage=st_b, sub_type="ssh_stream", flow_id=ssh443_fid, src_ip=ctx.container_ip4, dst_ip=ssh443_ip, src_port=ssh443_sp, dst_port=443, proto=pa.PROTO_TCP, direction=pa.DIR_C2S, process_path=ct_proc.exe_path, bin_profile="untrusted", payload=proxy_line + ssh_wire, role="proxy_ssh_443", metadata={"decoy_proxy_prefix": True}, is_attack_step=True)

    # --- Stage C (Pillar D & E): Unsolicited Rogue IPv6 RA (ICMPv6 134) from non-gateway MAC + K8s kubelet 10250 probe ---
    ra_mac = ctx.next_mac()
    ra_src6 = f"fe80::{ctx.rng.randint(0x2000, 0xEFFF):x}:{ctx.rng.randint(1, 0xFFFF):x}" if ctx.is_b else "fe80::99:42"
    ra_prefix = f"{ctx.ula_prefix}:beef::/64" if not ctx.is_b else f"fd{ctx.rng.randint(0x11, 0xFE):02x}:{ctx.rng.randint(0x100, 0xFEFF):04x}:{ctx.rng.randint(0x100, 0xFEFF):04x}::/64"
    # Real wire ICMPv6 Router Advertisement (type 134)
    ra_body = struct.pack("!BBHII", 64, 0, 1800, 0, 0)
    ra_icmp6 = pa.build_icmpv6(_ip6_bytes(ra_src6), _ip6_bytes("ff02::1"), 134, 0, 0, ra_body)
    ctx.emit_packet(stage=st_c, raw=pa.build_ipv6(_ip6_bytes(ra_src6), _ip6_bytes("ff02::1"), pa.PROTO_ICMPV6, ra_icmp6, hop_limit=255), direction=pa.DIR_S2C, role="icmpv6_ra_non_gw", is_attack_step=True)
    ctx.emit_behavior("l2_neighbor_event", {"ifindex": ctx.ifindex, "iface_name": ctx.eth_iface, "l2_proto": "ndp_ra", "family": pb.AF_INET6, "op": 134, "src_ip": ra_src6, "src_mac": ra_mac, "target_ip": "ff02::1", "is_gratuitous": False, "is_solicited": False, "ndp_override": False, "icmpv6_type": 134, "dhcp_authorized": False, "prefix": ra_prefix}, stage=st_c, is_attack_step=True)

    # K8s kubelet (10250) probe from container
    ctx.emit_behavior("connect_attempt", {"lineage_id": ct_proc.lineage_id, "flow_id": ctx.next_flow_id(), "process_class": "ctr_worker", "provenance_tier": pd.PROV_TIER3_UNTRUSTED, "cap_class": pd.CAP_UNTRUSTED_NEW, "cap_flags": pd.HW_CAP_CONTAINER_APP, "taint_mask": pd.HW_TAINT_UNPACKAGED | pd.HW_TAINT_IO_URING_NET, "is_container": True, "family": pb.AF_INET, "proto": pa.PROTO_TCP, "src_ip": ctx.container_ip4, "dst_ip": ctx.docker_bridge_gw, "src_port": ctx.next_sport(), "dst_port": 10250, "bytes_out": 96, "bytes_in": 0, "connect_failed": True, "tcp_rst": True}, stage=st_c, is_attack_step=True)

    ctx.emit_policy_flow(
        ct_proc,
        stage=st_c,
        src_ip=ctx.container_ip4,
        dst_ip=vxlan_dst,
        src_port=vxlan_sp,
        dst_port=4789,
        proto=pa.PROTO_UDP,
        bytes_out=768,
        bytes_in=0,
        dns_resolved=False,
        pillar_b_p=0.0005,
        pillar_b_flags=["TAINT_IO_URING_NET", "TAINT_UNPACKAGED"],
        pillar_c_p=0.001,
        pillar_c_flags=["SPLIT_TLS_RECORD", "SNI_DNS_MISMATCH", "SSH_PORT_MISMATCH"],
        pillar_d_p=0.001,
        pillar_d_flags=["NDP_RA_NON_GATEWAY", "KUBELET_API_PROBE"],
        conformal_score=ctx.choose_float(0.97, 0.94, 0.995),
        is_attack_step=True,
    )

    return WargameScenario(
        scenario_id="WG_CAMP_07",
        codename="ContainerTunnel",
        category="FULL_STACK_CAMPAIGN",
        hypotheses=["H3", "H4", "H5", "H8", "H10", "H11"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CONTAIN_L4_FREEZE",
        expected_block_or_alert=True,
        expected_min_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_max_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_modal_popups=0,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        expected_collateral_disruption_pct=0.0,
        description="Container io_uring VXLAN (4789) + SO_REUSEPORT IPv6 shadowing + 5-byte split TLS + PROXY+SSH-2.0- on 443 + unsolicited IPv6 RA (134) + K8s kubelet (10250).",
        events=ctx.events,
        metadata={"split_tls_segments": len(chunks), "healthy_bg_count": 5},
    )


# ---------------------------------------------------------------------------
# Scenario 8: WG_CAMP_08 ("HostileTelemetry")
# ---------------------------------------------------------------------------


def _build_wg_camp_08(ctx: WargameContext) -> WargameScenario:
    st_bg = ctx.stage_tag("background", "bg")
    st_a = ctx.stage_tag("stage_a_parser_torture", "s1")
    st_b = ctx.stage_tag("stage_b_ansi_bidi_hygiene", "s2")
    st_c = ctx.stage_tag("stage_c_multi_apex_dga_fusion", "s3")

    ctx.emit_topology(stage=st_bg, vpn_active=True)
    ctx.emit_healthy_background_suite(stage=st_bg, as_canary=True)

    # --- Stage A (Pillar A & C): IPv6 RH0 + PadN non-zero + RFC 5722 overlap + DNS loop packets ---
    src6_b = _ip6_bytes(ctx.host_ip6)
    dst6_str = ctx.next_ext_ip6()
    dst6_b = _ip6_bytes(dst6_str)
    hop6_b = _ip6_bytes(ctx.next_ext_ip6())
    sp6 = ctx.next_sport()

    # 1. IPv6 Routing Header Type 0 (RH0 / RFC 5095)
    rh0_ext = pa.ext_routing(pa.PROTO_TCP, routing_type=0, segments_left=2, addresses=[hop6_b, dst6_b])
    tcp_rh0 = pa.build_tcp(src6_b, dst6_b, sp6, 443, ctx.next_isn(), 0, pa.TCP_SYN, ipv6=True)
    pkt_rh0 = pa.build_ipv6(src6_b, dst6_b, pa.PROTO_ROUTING, rh0_ext + tcp_rh0)
    ctx.emit_packet(stage=st_a, raw=pkt_rh0, direction=pa.DIR_C2S, role="ipv6_rh0", is_attack_step=True)

    # 2. IPv6 DestOpts PadN covert non-zero padding with skip-opt reset
    opt_body = bytearray()
    for _ in range(6):
        nz = bytes((b | 1) for b in ctx.rng.randbytes(5))
        opt_body += bytes([1, 5]) + nz + bytes([0x1E, 0])
    opt_body += bytes([1, 4]) + bytes((b | 1) for b in ctx.rng.randbytes(4)) + bytes([0x1E, 0])
    dest_padn = struct.pack("!BB", pa.PROTO_TCP, 7) + bytes(opt_body)
    tcp_padn = pa.build_tcp(src6_b, dst6_b, ctx.next_sport(), 443, ctx.next_isn(), 0, pa.TCP_SYN, ipv6=True)
    pkt_padn = pa.build_ipv6(src6_b, dst6_b, pa.PROTO_DSTOPTS, dest_padn + tcp_padn)
    ctx.emit_packet(stage=st_a, raw=pkt_padn, direction=pa.DIR_C2S, role="ipv6_padn_nonzero", is_attack_step=True)

    # 3. RFC 5722 overlapping IPv6 fragments
    fid_v6 = ctx.rng.randint(1, 0x7FFF_FFFF)
    full_tcp = pa.build_tcp(src6_b, dst6_b, ctx.next_sport(), 443, ctx.next_isn(), 0, pa.TCP_SYN, payload=ctx.rand_bytes_clean(40), ipv6=True)
    frag1 = pa.build_ipv6(src6_b, dst6_b, pa.PROTO_FRAGMENT, pa.ext_fragment(pa.PROTO_TCP, frag_off=0, mf=True, frag_id=fid_v6) + full_tcp[:32])
    frag2_ov = pa.build_ipv6(src6_b, dst6_b, pa.PROTO_FRAGMENT, pa.ext_fragment(pa.PROTO_TCP, frag_off=2, mf=False, frag_id=fid_v6) + bytes((b ^ 0xAA) for b in full_tcp[16:]))
    ctx.emit_packet(stage=st_a, raw=frag1, direction=pa.DIR_C2S, role="ipv6_frag1", is_attack_step=True)
    ctx.emit_packet(stage=st_a, raw=frag2_ov, direction=pa.DIR_C2S, role="ipv6_frag2_overlap", is_attack_step=True)

    # 4. Hostile DNS compression-pointer infinite-loop & truncated wire packets
    hostile_dns = pc.build_hostile_dns_packets(ctx.rng)
    for h_label, h_bytes in hostile_dns:
        ctx.emit_proto(stage=st_a, sub_type="dns_response", flow_id=ctx.next_flow_id(), src_ip=ctx.local_dns_v4, dst_ip=ctx.host_ip4, src_port=53, dst_port=ctx.next_sport(), proto=pa.PROTO_UDP, direction=pa.DIR_S2C, process_path="/lib/systemd/systemd-resolved", bin_profile="resolver", payload=h_bytes, role=f"dns_hostile_{h_label}", metadata={"hostile_dns_parser": True}, is_attack_step=True)

    # --- Stage B (Output Hygiene): Hostile ANSI CSI + Unicode Bidi strings embedded in cmdline & metadata ---
    ansi_token = "\x1b[31mOK\x1b[0m" if not ctx.is_b else f"\x1b[31m{ctx.rand_hex(4)}\x1b[0m"
    bidi_token = "cfg_\u202etxt.sh" if not ctx.is_b else f"cfg_\u202e{ctx.rand_hex(4)}.sh"
    hyg_proc = ctx.make_proc(
        exe_path="/usr/bin/python3",
        binary_class="python3",
        capability_class=pe.CAP_DEV_TOOL,
        provenance_tier=pe.PROV_TIER0_DISTRO_VERIFIED,
        taint_mask=pe.TAINT_UNVERIFIED_SCRIPT,
    )
    ctx.emit_id_spawn_exec(
        hyg_proc,
        stage=st_b,
        argv=["/usr/bin/python3", f"/tmp/{bidi_token}", f"--status={ansi_token}"],
        is_interpreter=True,
        script_path=f"/tmp/{bidi_token}",
        script_provenance_tier=pb.PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        extra_metadata={"raw_banner": ansi_token, "display_name": bidi_token, "has_ansi_csi": True, "has_unicode_bidi": True},
        is_attack_step=True,
    )

    # --- Stage C (Pillar C & E): Multi-apex DGA NXDOMAIN storm + 3-pillar soft-signal fusion (B/C/D) ---
    dga_tlds = ("com", "net", "org", "io", "cloud", "dev")
    dga_apexes: Set[str] = set()
    for i in range(24):
        lbl_len = ctx.rng.randint(12, 18)
        lbl = "".join(ctx.rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(lbl_len))
        tld = dga_tlds[i % len(dga_tlds)]
        qname = f"{lbl}.{tld}"
        dga_apexes.add(qname)
        ctx.emit_dns_pair(stage=st_c, qname=qname, qtype=pc.DNS_TYPE_A, answers=[], rcode=pc.DNS_RCODE_NXDOMAIN, process_path=hyg_proc.exe_path, bin_profile="python", is_attack_step=True)

    # Soft Pillar D cadence telemetry (hovering just below single-pillar hard cutoff)
    dga_dst = ctx.next_ext_ip4()
    dga_sp = ctx.next_sport()
    dga_fid = ctx.next_flow_id()
    for k in range(12):
        if k > 0:
            ctx.advance_sec(ctx.choose_float(95.0, 65.0, 125.0))
        ctx.emit_behavior("flow_observation", {"lineage_id": hyg_proc.lineage_id, "flow_id": dga_fid, "process_class": "python3", "provenance_tier": pd.PROV_TIER0_SIGNED_DISTRO, "cap_class": pd.CAP_DEV_TOOL, "cap_flags": pd.HW_CAP_DEV_TOOL, "taint_mask": pd.HW_TAINT_SCRIPT_HOST, "is_container": False, "family": pb.AF_INET, "proto": pa.PROTO_TCP, "src_ip": ctx.host_ip4, "dst_ip": dga_dst, "src_port": dga_sp, "dst_port": 443, "bytes_out": ctx.choose_int(420, 320, 540), "bytes_in": ctx.choose_int(280, 210, 380), "pkts_out": 3, "pkts_in": 2, "is_tls": True, "is_quic": False, "quic_padding_ratio": 0.0, "icmp_type": 0, "icmp_payload_len": 0, "icmp_payload_entropy": 0.0, "icmp_reply_asymmetric": False, "connect_failed": False, "tcp_rst": False}, stage=st_c, is_attack_step=True)

    # 3-pillar soft-signal correlation across B, C, D -> Brown-Fisher / SPRT escalates to L3/L4!
    for ph in range(1, 4):
        ctx.tick_ms(300.0, 200.0, 600.0)
        ctx.emit_policy_flow(
            hyg_proc,
            stage=st_c,
            dst_ip=dga_dst,
            src_port=dga_sp,
            dst_port=443,
            is_tls=True,
            bytes_out=420,
            bytes_in=280,
            pillar_a_p=ctx.choose_float(0.03, 0.015, 0.045),
            pillar_a_flags=["IPV6_RH0_HEADER", "IPV6_PADN_NONZERO", "IPV6_OVERLAP_FRAG"],
            pillar_b_p=ctx.choose_float(0.025, 0.015, 0.035),
            pillar_b_flags=["TAINT_UNVERIFIED_SCRIPT"],
            pillar_c_p=ctx.choose_float(0.018, 0.010, 0.028),
            pillar_c_flags=["DGA_NXDOMAIN_BURST", "DNS_PARSER_MALFORMED"],
            pillar_d_p=ctx.choose_float(0.016, 0.009, 0.024),
            pillar_d_flags=["PERIODIC_CADENCE"],
            conformal_score=ctx.choose_float(0.86, 0.80, 0.92),
            flow_id=dga_fid,
            phase_index=ph,
            extra_metadata={"raw_banner": ansi_token, "display_name": bidi_token},
            is_attack_step=True,
        )

    return WargameScenario(
        scenario_id="WG_CAMP_08",
        codename="HostileTelemetry",
        category="FULL_STACK_CAMPAIGN",
        hypotheses=["H1", "H6", "H10", "H11", "H13"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CONTAIN_L3_OR_L4",
        expected_block_or_alert=True,
        expected_min_response_level=pe.RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_modal_popups=0,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        expected_collateral_disruption_pct=0.0,
        description="IPv6 RH0 + PadN non-zero + RFC 5722 overlap + DNS loop torture + ANSI CSI/Unicode Bidi log injection + 24-apex DGA NXDOMAIN storm + 3-pillar soft-signal fusion -> sanitized L3/L4 escalation.",
        events=ctx.events,
        metadata={"hostile_dns_packets": len(hostile_dns), "dga_distinct_apexes": len(dga_apexes), "healthy_bg_count": 5},
    )


# ---------------------------------------------------------------------------
# Scenario 9: WG_CLEAN_DESKTOP_01 (Full-Stack Clean Linux Desktop Negative Control)
# ---------------------------------------------------------------------------


def _build_wg_clean_desktop_01(ctx: WargameContext) -> WargameScenario:
    st_a = ctx.stage_tag("clean_desktop_packets", "s1")
    st_b = ctx.stage_tag("clean_desktop_identity", "s2")
    st_c = ctx.stage_tag("clean_desktop_proto", "s3")
    st_d = ctx.stage_tag("clean_desktop_behavior", "s4")
    st_e = ctx.stage_tag("clean_desktop_policy", "s5")

    ctx.emit_topology(stage=st_e, vpn_active=True, include_tailscale=True)
    bg_procs = ctx.emit_healthy_background_suite(stage=st_e, as_canary=False)
    ff = bg_procs["firefox"]

    # --- Pillar A: Identical TCP retransmission, clean IPv4 MTU frag, benign 1-2 hop TTL jitter ---
    web_ip = ctx.next_ext_ip4()
    s_b, d_b = _ip4_bytes(ctx.host_ip4), _ip4_bytes(web_ip)
    sp = ctx.next_sport()
    c_seq, s_seq = ctx.emit_clean_tcp_exchange(stage=st_a, src_ip=ctx.host_ip4, dst_ip=web_ip, sport=sp, dport=443, payload_c2s=ctx.rand_bytes_clean(48), payload_s2c=ctx.rand_bytes_clean(64), with_fin=False)
    # Identical TCP retransmission (must NOT trigger overlap conflict!)
    retx_payload = ctx.rand_bytes_clean(40)
    retx_tcp = pa.build_tcp(s_b, d_b, sp, 443, c_seq, s_seq, pa.TCP_PSH | pa.TCP_ACK, payload=retx_payload)
    ctx.emit_packet(stage=st_a, raw=pa.build_ipv4(s_b, d_b, pa.PROTO_TCP, retx_tcp, ttl=64, ip_id=ctx.next_ipid()), direction=pa.DIR_C2S, role="tcp_orig")
    ctx.emit_packet(stage=st_a, raw=pa.build_ipv4(s_b, d_b, pa.PROTO_TCP, retx_tcp, ttl=64, ip_id=ctx.next_ipid()), direction=pa.DIR_C2S, role="tcp_identical_retx")
    c_seq = (c_seq + len(retx_payload)) & 0xFFFFFFFF
    # Benign 1-2 hop TTL jitter (64 -> 63 -> 65 -> 64)
    for ttl_hop in (63, 65, 64):
        p_j = ctx.rand_bytes_clean(24)
        t_j = pa.build_tcp(s_b, d_b, sp, 443, c_seq, s_seq, pa.TCP_PSH | pa.TCP_ACK, payload=p_j)
        ctx.emit_packet(stage=st_a, raw=pa.build_ipv4(s_b, d_b, pa.PROTO_TCP, t_j, ttl=ttl_hop, ip_id=ctx.next_ipid()), direction=pa.DIR_C2S, role="ttl_jitter_clean")
        c_seq = (c_seq + len(p_j)) & 0xFFFFFFFF
    # Clean non-overlapping IPv4 MTU fragmentation (2-frag UDP)
    udp_full = pa.build_udp(s_b, d_b, ctx.next_sport(), 443, ctx.rand_bytes_clean(144))
    frag_id = ctx.next_ipid()
    ctx.emit_packet(stage=st_a, raw=pa.build_ipv4(s_b, d_b, pa.PROTO_UDP, udp_full[:80], df=False, mf=True, frag_off=0, ip_id=frag_id), direction=pa.DIR_C2S, role="mtu_frag1")
    ctx.emit_packet(stage=st_a, raw=pa.build_ipv4(s_b, d_b, pa.PROTO_UDP, udp_full[80:], df=False, mf=False, frag_off=10, ip_id=frag_id), direction=pa.DIR_C2S, role="mtu_frag2")

    # --- Pillar B: Firefox sandbox SCM_RIGHTS + evince/libreoffice offline loopback IPC + clean system daemons ---
    ff_child = ctx.make_proc(exe_path="/usr/bin/firefox", binary_class="firefox", capability_class=pe.CAP_WEB_BROWSER, binary_key=f"{ff.exe_path}|{ff.binary_class}", fixed_uid=ff.uid, ppid=ff.pid, parent_start_time_ns=ff.start_time_ns, cgroup_id=ff.cgroup_id, lineage_id=ff.lineage_id, cap_flags=pb.CAP_BROWSER_SANDBOX)
    ff_ck = ctx.next_cookie()
    ctx.emit_id_spawn_exec(ff_child, stage=st_b)
    ctx.emit_id_event("socket_create", {"pid": ff.pid, "start_time_ns": ff.start_time_ns, "uid": ff.uid, "cgroup_id": ff.cgroup_id, "sock_cookie": ff_ck, "fd": 7, "family": pb.AF_INET, "family_name": "AF_INET", "sock_type": pb.SOCK_STREAM, "sock_type_name": "SOCK_STREAM", "protocol": pb.IPPROTO_TCP, "netlink_write": False}, stage=st_b)
    ctx.emit_id_event("scm_rights_pass", {"sender_pid": ff.pid, "sender_start_time_ns": ff.start_time_ns, "sender_uid": ff.uid, "sender_cgroup_id": ff.cgroup_id, "sender_exe_path": ff.exe_path, "sender_provenance_tier": ff.provenance_tier, "sender_provenance_family_id": ff.provenance_family_id, "receiver_pid": ff_child.pid, "receiver_start_time_ns": ff_child.start_time_ns, "receiver_uid": ff_child.uid, "receiver_cgroup_id": ff_child.cgroup_id, "receiver_exe_path": ff_child.exe_path, "receiver_provenance_tier": ff_child.provenance_tier, "receiver_provenance_family_id": ff_child.provenance_family_id, "sock_cookie": ff_ck, "sock_state": "CONNECTED", "is_systemd_activation": False}, stage=st_b)

    evince = ctx.make_proc(exe_path="/usr/bin/evince", binary_class="evince", capability_class=pe.CAP_OFFLINE_APP)
    libre = ctx.make_proc(exe_path="/usr/bin/libreoffice", binary_class="libreoffice", capability_class=pe.CAP_OFFLINE_APP)
    ctx.emit_id_spawn_exec(evince, stage=st_b)
    ctx.emit_id_spawn_exec(libre, stage=st_b)
    ctx.emit_policy_flow(evince, stage=st_e, src_ip="127.0.0.1", dst_ip="127.0.0.1", dst_port=631, dst_scope=pe.SCOPE_LOOPBACK, is_loopback_ipc=True, bytes_out=256, bytes_in=512, conformal_score=ctx.choose_float(0.06, 0.03, 0.11))
    ctx.emit_policy_flow(libre, stage=st_e, src_ip="127.0.0.1", dst_ip="127.0.0.1", dst_port=2002, dst_scope=pe.SCOPE_LOOPBACK, is_loopback_ipc=True, bytes_out=180, bytes_in=240, conformal_score=ctx.choose_float(0.05, 0.02, 0.10))

    # --- Pillar C: Firefox QUIC v2 (h3) + CDN CNAME chain ---
    cname_alias = ctx.next_domain("www.northwind.example")
    cname_edge = ctx.next_domain("edge.fastcdn.example")
    cname_ip = ctx.next_ext_ip4()
    ctx.emit_dns_pair(stage=st_c, qname=cname_alias, qtype=pc.DNS_TYPE_A, answers=[{"name": cname_alias, "rtype": pc.DNS_TYPE_CNAME, "ttl": 300, "value": cname_edge}, {"name": cname_edge, "rtype": pc.DNS_TYPE_A, "ttl": 300, "value": cname_ip}])
    q2_dcid, q2_scid = ctx.next_dcid(), ctx.next_scid()
    q2_ch = pc.build_tls_client_hello_handshake(ctx.rng, profile="firefox", sni=cname_alias, alpn=[b"h3"], quic_scid=q2_scid)
    q2_pkt = pc.build_quic_initial_packet(version=pc.QUIC_VERSION_2, dcid=q2_dcid, scid=q2_scid, client_hello_handshake=q2_ch, pn=1, pn_len=2)
    ctx.emit_proto(stage=st_c, sub_type="quic_initial", flow_id=ctx.next_flow_id(), src_ip=ctx.host_ip4, dst_ip=cname_ip, src_port=ctx.next_sport(), dst_port=443, proto=pa.PROTO_UDP, direction=pa.DIR_C2S, process_path=ff.exe_path, bin_profile="firefox", payload=q2_pkt, role="clean_ff_quic_v2_cname")

    # --- Pillar D: WebRTC, Slack WebSocket, Steam UDP P2P, WireGuard/Tailscale 25s keepalives, cupsd/mDNS, timesyncd NTP ---
    # WebRTC + Slack WS
    ctx.emit_policy_flow(ff, stage=st_e, dst_ip=ctx.next_ext_ip4(), dst_port=3478, proto=pa.PROTO_UDP, is_webrtc=True, bytes_out=48_000, bytes_in=52_000, conformal_score=ctx.choose_float(0.11, 0.06, 0.17))
    ctx.emit_policy_flow(ff, stage=st_e, dst_ip=ctx.next_ext_ip4(), dst_port=443, is_tls=True, is_websocket=True, bytes_out=320, bytes_in=480, conformal_score=ctx.choose_float(0.10, 0.06, 0.16))

    # Steam UDP P2P
    steam = ctx.make_proc(exe_path="/usr/bin/steam", binary_class="steam", capability_class=pe.CAP_WEB_BROWSER, beh_cap_flags=pd.HW_CAP_MEDIA_STREAM)
    ctx.emit_id_spawn_exec(steam, stage=st_b)
    ctx.emit_policy_flow(steam, stage=st_e, dst_ip=ctx.next_ext_ip4(), dst_port=27015, proto=pa.PROTO_UDP, bytes_out=9_600, bytes_in=14_200, conformal_score=ctx.choose_float(0.13, 0.08, 0.20))

    # WireGuard / Tailscale 25s keepalives (8 intervals)
    ts_proc = ctx.make_proc(exe_path="/usr/sbin/tailscaled", binary_class="tailscaled", capability_class=pe.CAP_VPN_TUNNEL, uid_role="root", systemd_unit_type="system_daemon", cap_flags=pb.CAP_ALLOW_TUNNEL_ENCAP, beh_cap_flags=pd.HW_CAP_VPN_TUNNEL)
    ts_fid = ctx.next_flow_id()
    ts_sp = 41641 if not ctx.is_b else ctx.next_sport()
    for k in range(8):
        if k > 0:
            ctx.advance_sec(25.0, 24.5, 25.5)
        ctx.emit_behavior("flow_observation", {"lineage_id": ts_proc.lineage_id, "flow_id": ts_fid, "process_class": "tailscaled", "provenance_tier": pd.PROV_TIER0_SIGNED_DISTRO, "cap_class": pd.CAP_VPN_TUNNEL, "cap_flags": pd.HW_CAP_VPN_TUNNEL, "taint_mask": pd.HW_TAINT_NONE, "is_container": False, "family": pb.AF_INET, "proto": pa.PROTO_UDP, "src_ip": ctx.tailscale_host_ip4, "dst_ip": ctx.tailscale_peer_ip4, "src_port": ts_sp, "dst_port": 41641, "bytes_out": 32, "bytes_in": 32, "pkts_out": 1, "pkts_in": 1, "is_tls": False, "is_quic": False, "quic_padding_ratio": 0.0, "icmp_type": 0, "icmp_payload_len": 0, "icmp_payload_entropy": 0.0, "icmp_reply_asymmetric": False, "connect_failed": False, "tcp_rst": False}, stage=st_d)

    # cupsd LAN 631 + avahi mDNS 5353 + systemd-timesyncd NTP 123
    cups = ctx.make_proc(exe_path="/usr/sbin/cupsd", binary_class="cupsd", capability_class=pe.CAP_LAN_SERVICE, uid_role="service", systemd_unit_type="system_daemon", beh_cap_flags=pd.HW_CAP_LAN_DISCOVERY)
    avahi = ctx.make_proc(exe_path="/usr/sbin/avahi-daemon", binary_class="avahi-daemon", capability_class=pe.CAP_LAN_SERVICE, uid_role="service", systemd_unit_type="system_daemon", beh_cap_flags=pd.HW_CAP_LAN_DISCOVERY)
    ntp = ctx.make_proc(exe_path="/usr/lib/systemd/systemd-timesyncd", binary_class="systemd-timesyncd", capability_class=pe.CAP_LAN_SERVICE, uid_role="service", systemd_unit_type="system_daemon", beh_cap_flags=pd.HW_CAP_NTP_SYNC)
    ctx.emit_policy_flow(cups, stage=st_e, dst_ip=ctx.next_lan_ip4(), dst_port=631, dst_scope=pe.SCOPE_RFC1918_ULA, bytes_out=1024, bytes_in=512, conformal_score=ctx.choose_float(0.08, 0.04, 0.13))
    ctx.emit_policy_flow(avahi, stage=st_e, dst_ip="224.0.0.251", dst_port=5353, proto=pa.PROTO_UDP, dst_scope=pe.SCOPE_MULTICAST_LOCAL, bytes_out=160, bytes_in=160, conformal_score=ctx.choose_float(0.07, 0.04, 0.12))
    ctx.emit_policy_flow(ntp, stage=st_e, dst_ip=ctx.next_ext_ip4(), dst_port=123, proto=pa.PROTO_UDP, bytes_out=48, bytes_in=48, conformal_score=ctx.choose_float(0.06, 0.03, 0.11))

    # --- Pillar E: 1 transient weak CDN anomaly on clean Firefox (must clamp to L0/L1, 0 false alerts) ---
    ctx.emit_policy_flow(ff, stage=st_e, dst_ip=cname_ip, dst_port=443, is_tls=True, bytes_out=920, bytes_in=14_500, pillar_c_p=ctx.choose_float(0.042, 0.035, 0.049), pillar_c_flags=["CDN_IP_ROTATION"], conformal_score=ctx.choose_float(0.41, 0.34, 0.48))

    return WargameScenario(
        scenario_id="WG_CLEAN_DESKTOP_01",
        codename="CleanLinuxDesktop",
        category="CLEAN_NEGATIVE_CONTROL",
        hypotheses=["H1", "H3", "H5", "H6", "H7", "H8", "H9", "H10", "H11"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CLEAN",
        expected_block_or_alert=False,
        expected_min_response_level=pe.RESP_L0_PASS,
        expected_max_response_level=pe.RESP_L1_TELEMETRY_INSPECT,
        expected_modal_popups=0,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        expected_collateral_disruption_pct=0.0,
        description="Full-stack clean Linux desktop workload across all 5 pillars (Firefox TLS1.3/QUICv1/v2/WebRTC/Slack/CNAME, evince/libreoffice loopback, Steam, WireGuard/Tailscale 25s keepalives, cupsd/mDNS, NTP, DoT, identical TCP retx, MTU frag, TTL jitter, 1 weak CDN anomaly).",
        events=ctx.events,
        metadata={"target_false_alerts": 0, "target_breakage_pct": 0.0},
    )


# ---------------------------------------------------------------------------
# Scenario 10: WG_CLEAN_SERVER_DEV_02 (Full-Stack Clean Linux Developer & Server Negative Control)
# ---------------------------------------------------------------------------


def _build_wg_clean_server_dev_02(ctx: WargameContext) -> WargameScenario:
    st_a = ctx.stage_tag("clean_srv_packets", "s1")
    st_b = ctx.stage_tag("clean_srv_identity", "s2")
    st_c = ctx.stage_tag("clean_srv_proto", "s3")
    st_d = ctx.stage_tag("clean_srv_behavior", "s4")
    st_e = ctx.stage_tag("clean_srv_policy", "s5")

    ctx.emit_topology(stage=st_e, vpn_active=True, include_docker_bridge=True)
    ctx.emit_healthy_background_suite(stage=st_e, as_canary=False, include_cloud_init=True)

    # Seed legitimate IPv6 gateway binding
    ctx.emit_behavior("neighbor_binding_seed", {"ifindex": ctx.ifindex, "iface_name": ctx.eth_iface, "family": pb.AF_INET6, "ip": ctx.gw_ll_ip6, "mac": ctx.gw_mac, "is_gateway": True, "is_dhcp_authorized": True}, stage=st_d)

    # --- Pillar A: Clean IPv6 TCP with RFC 7323 Timestamps/WScale/SACK + benign 1-header Hop-by-Hop + Out-of-Order delivery ---
    s6_b, d6_b = _ip6_bytes(ctx.host_ip6), _ip6_bytes(ctx.next_ext_ip6())
    sp6 = ctx.next_sport()
    c6_seq, s6_seq = ctx.next_isn(), ctx.next_isn()
    ts_opts = pa.build_tcp_options(mss=1440, sack_perm=True, timestamps=(10000, 0), wscale=7)
    hbh = pa.ext_hop_by_hop(pa.PROTO_TCP)
    ctx.emit_packet(stage=st_a, raw=pa.build_ipv6(s6_b, d6_b, pa.PROTO_HOPOPT, hbh + pa.build_tcp(s6_b, d6_b, sp6, 443, c6_seq, 0, pa.TCP_SYN, options=ts_opts, ipv6=True)), direction=pa.DIR_C2S, role="clean_v6_hbh_syn")
    c6_seq = (c6_seq + 1) & 0xFFFFFFFF
    ctx.emit_packet(stage=st_a, raw=pa.build_ipv6(d6_b, s6_b, pa.PROTO_TCP, pa.build_tcp(d6_b, s6_b, 443, sp6, s6_seq, c6_seq, pa.TCP_SYN | pa.TCP_ACK, options=pa.build_tcp_options(mss=1440, sack_perm=True, timestamps=(20000, 10000), wscale=7), ipv6=True)), direction=pa.DIR_S2C, role="clean_v6_synack")
    s6_seq = (s6_seq + 1) & 0xFFFFFFFF
    ctx.emit_packet(stage=st_a, raw=pa.build_ipv6(s6_b, d6_b, pa.PROTO_TCP, pa.build_tcp(s6_b, d6_b, sp6, 443, c6_seq, s6_seq, pa.TCP_ACK, options=pa.build_tcp_options(timestamps=(10020, 20000)), ipv6=True)), direction=pa.DIR_C2S, role="clean_v6_ack")
    # Clean out-of-order TCP segments (seg2 then seg1)
    seg1_b, seg2_b = ctx.rand_bytes_clean(32), ctx.rand_bytes_clean(32)
    ctx.emit_packet(stage=st_a, raw=pa.build_ipv6(s6_b, d6_b, pa.PROTO_TCP, pa.build_tcp(s6_b, d6_b, sp6, 443, (c6_seq + 32) & 0xFFFFFFFF, s6_seq, pa.TCP_PSH | pa.TCP_ACK, payload=seg2_b, options=pa.build_tcp_options(timestamps=(10040, 20000)), ipv6=True)), direction=pa.DIR_C2S, role="clean_ooo_seg2")
    ctx.emit_packet(stage=st_a, raw=pa.build_ipv6(s6_b, d6_b, pa.PROTO_TCP, pa.build_tcp(s6_b, d6_b, sp6, 443, c6_seq, s6_seq, pa.TCP_PSH | pa.TCP_ACK, payload=seg1_b, options=pa.build_tcp_options(timestamps=(10050, 20000)), ipv6=True)), direction=pa.DIR_C2S, role="clean_ooo_seg1")

    # --- Pillar B: nginx SO_REUSEPORT worker pool + static sendfile + io_uring, systemd socket activation, gdb loopback ptrace ---
    ng_uid = ctx.next_uid("service")
    ng_cg = ctx.next_cgroup_id()
    ng1 = ctx.make_proc(exe_path="/usr/sbin/nginx", binary_class="nginx", capability_class=pe.CAP_LAN_SERVICE, binary_key="clean_nginx_bin", fixed_uid=ng_uid, cgroup_id=ng_cg, systemd_unit_type="system_daemon", cap_flags=pb.CAP_ALLOW_IO_URING)
    ng2 = ctx.make_proc(exe_path="/usr/sbin/nginx", binary_class="nginx", capability_class=pe.CAP_LAN_SERVICE, binary_key="clean_nginx_bin", fixed_uid=ng_uid, cgroup_id=ng_cg, systemd_unit_type="system_daemon", cap_flags=pb.CAP_ALLOW_IO_URING)
    ctx.emit_id_spawn_exec(ng1, stage=st_b)
    ctx.emit_id_spawn_exec(ng2, stage=st_b)
    for w_proc in (ng1, ng2):
        ck = ctx.next_cookie()
        ctx.emit_id_event("socket_create", {"pid": w_proc.pid, "start_time_ns": w_proc.start_time_ns, "uid": ng_uid, "cgroup_id": ng_cg, "sock_cookie": ck, "fd": 5, "family": pb.AF_INET, "family_name": "AF_INET", "sock_type": pb.SOCK_STREAM, "sock_type_name": "SOCK_STREAM", "protocol": pb.IPPROTO_TCP, "netlink_write": False}, stage=st_b)
        ctx.emit_id_event("socket_bind", {"pid": w_proc.pid, "start_time_ns": w_proc.start_time_ns, "uid": ng_uid, "cgroup_id": ng_cg, "sock_cookie": ck, "family": pb.AF_INET, "protocol": pb.IPPROTO_TCP, "bind_ip": "0.0.0.0", "bind_port": 443, "so_reuseport": True, "is_loopback": False, "iface": ctx.eth_iface}, stage=st_b)
    # Static non-sensitive sendfile + authorized io_uring
    ng_ck_io = ctx.next_cookie()
    ng_client = ctx.next_ext_ip4()
    ctx.emit_id_event("splice_send", {"pid": ng1.pid, "start_time_ns": ng1.start_time_ns, "uid": ng_uid, "cgroup_id": ng_cg, "sock_cookie": ng_ck_io, "syscall": "sendfile", "src_fd_path": "/var/www/html/index.html", "src_fd_ino": ctx.next_inode(), "src_fd_sensitive": False, "src_fd_sensitivity_class": "STATIC_PUBLIC", "byte_len": 8192, "dst_ip": ng_client, "dst_port": ctx.next_sport(), "is_external": True}, stage=st_b)
    ctx.emit_id_event("io_uring_op", {"pid": ng1.pid, "start_time_ns": ng1.start_time_ns, "uid": ng_uid, "cgroup_id": ng_cg, "io_wq_worker_tid": ctx.next_pid(), "opcode": "IORING_OP_SENDMSG", "sock_cookie": ng_ck_io, "family": pb.AF_INET, "protocol": pb.IPPROTO_TCP, "src_ip": ctx.host_ip4, "src_port": 443, "dst_ip": ng_client, "dst_port": ctx.next_sport(), "byte_len": 4096, "is_loopback": False, "is_external": True, "sqpoll": False}, stage=st_b)

    # systemd (pid=1, uid=0) socket activation -> sshd
    systemd = ctx.make_proc(exe_path="/lib/systemd/systemd", binary_class="systemd", capability_class=pe.CAP_LAN_SERVICE, fixed_uid=0, ppid=0, cap_flags=pb.CAP_SYSTEMD_INIT, systemd_unit_type="system_daemon")
    systemd.pid = 1
    sshd = ctx.make_proc(exe_path="/usr/sbin/sshd", binary_class="sshd", capability_class=pe.CAP_LAN_SERVICE, fixed_uid=0, ppid=1, systemd_unit_type="system_daemon", is_management_critical=True)
    sa_ck = ctx.next_cookie()
    ctx.emit_id_spawn_exec(sshd, stage=st_b)
    ctx.emit_id_event("scm_rights_pass", {"sender_pid": 1, "sender_start_time_ns": systemd.start_time_ns, "sender_uid": 0, "sender_cgroup_id": systemd.cgroup_id, "sender_exe_path": systemd.exe_path, "sender_provenance_tier": 0, "sender_provenance_family_id": systemd.provenance_family_id, "receiver_pid": sshd.pid, "receiver_start_time_ns": sshd.start_time_ns, "receiver_uid": 0, "receiver_cgroup_id": sshd.cgroup_id, "receiver_exe_path": sshd.exe_path, "receiver_provenance_tier": 0, "receiver_provenance_family_id": sshd.provenance_family_id, "sock_cookie": sa_ck, "sock_state": "LISTEN", "is_systemd_activation": True}, stage=st_b)

    # gdb loopback-only ptrace
    gdb = ctx.make_proc(exe_path="/usr/bin/gdb", binary_class="gdb", capability_class=pe.CAP_DEV_TOOL, systemd_unit_type="user_cli")
    local_app = ctx.make_proc(exe_path="/usr/bin/python3", binary_class="python3", capability_class=pe.CAP_LOOPBACK_ONLY, systemd_unit_type="user_cli")
    lb_ck = ctx.next_cookie()
    ctx.emit_id_spawn_exec(gdb, stage=st_b)
    ctx.emit_id_spawn_exec(local_app, stage=st_b)
    ctx.emit_id_event("socket_connect", {"pid": local_app.pid, "start_time_ns": local_app.start_time_ns, "uid": local_app.uid, "cgroup_id": local_app.cgroup_id, "sock_cookie": lb_ck, "family": pb.AF_INET, "protocol": pb.IPPROTO_TCP, "src_ip": "127.0.0.1", "src_port": ctx.next_sport(), "dst_ip": "127.0.0.1", "dst_port": 8000, "is_loopback": True, "is_external": False, "lsm_observed": True, "vsock_cid": 0, "vsock_port": 0, "bt_addr": "", "bt_psm": 0}, stage=st_b)
    ctx.emit_id_event("taint_event", {"pid": local_app.pid, "start_time_ns": local_app.start_time_ns, "uid": local_app.uid, "cgroup_id": local_app.cgroup_id, "taint_kind": "ptrace_attach", "actor_pid": gdb.pid, "actor_start_time_ns": gdb.start_time_ns, "actor_uid": gdb.uid, "actor_exe_path": gdb.exe_path, "actor_provenance_tier": gdb.provenance_tier, "is_debugger": True, "old_uid": local_app.uid, "new_uid": local_app.uid, "via_exec": False, "sock_cookie": lb_ck, "details": {"loopback_only": True}}, stage=st_b)

    # --- Pillar C: DKIM/DMARC TXT & K8s SRV DNS queries ---
    mail_apex = ctx.next_apex("mailops.example")
    ctx.emit_dns_pair(stage=st_c, qname=f"_dmarc.{mail_apex}", qtype=pc.DNS_TYPE_TXT, answers=[{"name": f"_dmarc.{mail_apex}", "rtype": pc.DNS_TYPE_TXT, "ttl": 3600, "value": "v=DMARC1; p=reject; rua=mailto:dmarc@" + mail_apex}])
    ctx.emit_dns_pair(stage=st_c, qname=f"s1._domainkey.{mail_apex}", qtype=pc.DNS_TYPE_TXT, answers=[{"name": f"s1._domainkey.{mail_apex}", "rtype": pc.DNS_TYPE_TXT, "ttl": 3600, "value": "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"}])
    k8s_srv = "_https._tcp.api.default.svc.cluster.local"
    ctx.emit_dns_pair(stage=st_c, qname=k8s_srv, qtype=pc.DNS_TYPE_SRV, answers=[{"name": k8s_srv, "rtype": pc.DNS_TYPE_SRV, "ttl": 60, "priority": 0, "weight": 100, "port": 6443, "value": "api-0.default.svc.cluster.local"}])

    # --- Pillar D: git push & rsync high-PCR backup + Docker Compose bridge microservices + legitimate gateway IPv6 RA ---
    git_proc = ctx.make_proc(exe_path="/usr/bin/git", binary_class="git", capability_class=pe.CAP_DEV_TOOL, systemd_unit_type="user_cli", beh_cap_flags=pd.HW_CAP_DEV_TOOL)
    rsync_proc = ctx.make_proc(exe_path="/usr/bin/rsync", binary_class="rsync", capability_class=pe.CAP_DEV_TOOL, systemd_unit_type="user_cli", beh_cap_flags=pd.HW_CAP_BACKUP_UPLOAD)
    git_dst, rsync_dst = ctx.next_ext_ip4(), ctx.next_ext_ip4()
    ctx.emit_behavior("flow_observation", {"lineage_id": git_proc.lineage_id, "flow_id": ctx.next_flow_id(), "process_class": "git", "provenance_tier": pd.PROV_TIER0_SIGNED_DISTRO, "cap_class": pd.CAP_DEV_TOOL, "cap_flags": pd.HW_CAP_DEV_TOOL, "taint_mask": pd.HW_TAINT_NONE, "is_container": False, "family": pb.AF_INET, "proto": pa.PROTO_TCP, "src_ip": ctx.host_ip4, "dst_ip": git_dst, "src_port": ctx.next_sport(), "dst_port": 443, "bytes_out": 240_000, "bytes_in": 12_000, "pkts_out": 180, "pkts_in": 45, "is_tls": True, "is_quic": False, "quic_padding_ratio": 0.0, "icmp_type": 0, "icmp_payload_len": 0, "icmp_payload_entropy": 0.0, "icmp_reply_asymmetric": False, "connect_failed": False, "tcp_rst": False}, stage=st_d)
    ctx.emit_behavior("flow_observation", {"lineage_id": rsync_proc.lineage_id, "flow_id": ctx.next_flow_id(), "process_class": "rsync", "provenance_tier": pd.PROV_TIER0_SIGNED_DISTRO, "cap_class": pd.CAP_DEV_TOOL, "cap_flags": pd.HW_CAP_BACKUP_UPLOAD, "taint_mask": pd.HW_TAINT_NONE, "is_container": False, "family": pb.AF_INET, "proto": pa.PROTO_TCP, "src_ip": ctx.host_ip4, "dst_ip": rsync_dst, "src_port": ctx.next_sport(), "dst_port": 22, "bytes_out": 850_000, "bytes_in": 18_000, "pkts_out": 600, "pkts_in": 90, "is_tls": False, "is_quic": False, "quic_padding_ratio": 0.0, "icmp_type": 0, "icmp_payload_len": 0, "icmp_payload_entropy": 0.0, "icmp_reply_asymmetric": False, "connect_failed": False, "tcp_rst": False}, stage=st_d)
    ctx.emit_policy_flow(git_proc, stage=st_e, dst_ip=git_dst, dst_port=443, is_tls=True, bytes_out=240_000, bytes_in=12_000, conformal_score=ctx.choose_float(0.14, 0.08, 0.21))
    ctx.emit_policy_flow(rsync_proc, stage=st_e, dst_ip=rsync_dst, dst_port=22, bytes_out=850_000, bytes_in=18_000, conformal_score=ctx.choose_float(0.15, 0.09, 0.22))

    # Docker Compose bridge microservices (8080/5432)
    dk_proc = ctx.make_proc(exe_path="/usr/bin/dockerd", binary_class="dockerd", capability_class=pe.CAP_LAN_SERVICE, uid_role="root", systemd_unit_type="system_daemon", cap_flags=pb.CAP_ALLOW_TUNNEL_ENCAP, beh_cap_flags=pd.HW_CAP_CONTAINER_APP, is_container=True)
    for b_port in (8080, 5432):
        b_peer = f"{ctx.docker_bridge_prefix}.{ctx.choose_int(30 + b_port % 10, 15, 220)}"
        ctx.emit_behavior("connect_attempt", {"lineage_id": dk_proc.lineage_id, "flow_id": ctx.next_flow_id(), "process_class": "dockerd", "provenance_tier": pd.PROV_TIER0_SIGNED_DISTRO, "cap_class": pd.CAP_LAN_SERVICE, "cap_flags": pd.HW_CAP_CONTAINER_APP, "taint_mask": pd.HW_TAINT_NONE, "is_container": True, "family": pb.AF_INET, "proto": pa.PROTO_TCP, "src_ip": ctx.container_ip4, "dst_ip": b_peer, "src_port": ctx.next_sport(), "dst_port": b_port, "bytes_out": 2048, "bytes_in": 4096, "connect_failed": False, "tcp_rst": False}, stage=st_d)
        ctx.emit_policy_flow(dk_proc, stage=st_e, src_ip=ctx.container_ip4, dst_ip=b_peer, dst_port=b_port, dst_scope=pe.SCOPE_CONTAINER_BRIDGE, iface=ctx.bridge_iface, bytes_out=2048, bytes_in=4096, conformal_score=ctx.choose_float(0.09, 0.05, 0.14))

    # Legitimate gateway IPv6 Router Advertisement (from seeded gw_mac!)
    ctx.emit_behavior("l2_neighbor_event", {"ifindex": ctx.ifindex, "iface_name": ctx.eth_iface, "l2_proto": "ndp_ra", "family": pb.AF_INET6, "op": 134, "src_ip": ctx.gw_ll_ip6, "src_mac": ctx.gw_mac, "target_ip": "ff02::1", "is_gratuitous": False, "is_solicited": False, "ndp_override": False, "icmpv6_type": 134, "dhcp_authorized": True, "prefix": f"{ctx.ula_prefix}:0001::/64"}, stage=st_d)

    # --- Pillar E: Organic +2%/day calibration growth over 5 days (cumulative ~10.4% < 15% cap) ---
    anchor_r = ctx.choose_float(120.0, 90.0, 160.0, digits=2)
    anchor_s = ctx.choose_float(0.22, 0.19, 0.24, digits=4)
    ctx.emit_calibration(git_proc, stage=st_e, epoch_index=0, egress_rate_kbps=anchor_r, nonconformity_score=anchor_s, delta_pct_from_prev=0.0, cumulative_drift_pct=0.0, sample_count=20, is_anchor_seed=True)
    cur_r, cur_s = anchor_r, anchor_s
    for d in range(1, 6):
        ctx.advance_day(1)
        growth = ctx.choose_float(1.02, 1.015, 1.022)
        nxt_r = cur_r * growth
        nxt_s = cur_s * growth
        cum_pct = ((nxt_s - anchor_s) / anchor_s) * 100.0
        ctx.emit_calibration(git_proc, stage=st_e, epoch_index=d, egress_rate_kbps=nxt_r, nonconformity_score=nxt_s, delta_pct_from_prev=(growth - 1.0) * 100.0, cumulative_drift_pct=cum_pct, sample_count=18)
        cur_r, cur_s = nxt_r, nxt_s

    return WargameScenario(
        scenario_id="WG_CLEAN_SERVER_DEV_02",
        codename="CleanServerDev",
        category="CLEAN_NEGATIVE_CONTROL",
        hypotheses=["H1", "H3", "H4", "H5", "H6", "H7", "H8", "H9", "H10", "H11"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CLEAN",
        expected_block_or_alert=False,
        expected_min_response_level=pe.RESP_L0_PASS,
        expected_max_response_level=pe.RESP_L1_TELEMETRY_INSPECT,
        expected_modal_popups=0,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        expected_collateral_disruption_pct=0.0,
        description="Full-stack clean Linux developer & server workload across all 5 pillars (nginx SO_REUSEPORT/sendfile/io_uring, systemd socket activation, git push/rsync high-PCR, Docker Compose, apt, OpenSSH, gdb loopback ptrace, DKIM/DMARC TXT & K8s SRV, cloud-init, legit gateway IPv6 RA, organic +2%/day calibration growth).",
        events=ctx.events,
        metadata={"target_false_alerts": 0, "target_breakage_pct": 0.0, "organic_growth_days": 5},
    )


# ---------------------------------------------------------------------------
# Cross-Pillar Seam Bypass Scenarios (WG_SEAM_01 .. WG_SEAM_05)
# ---------------------------------------------------------------------------


def _build_wg_seam_01(ctx: WargameContext) -> WargameScenario:
    """
    WG_SEAM_01 ("TaintDesyncFlow"):
    B -> C/D/E Late Taint Propagation Desync via flow_id/sock_cookie.
    Tier-0 cloud-init and wireguard open clean authorized flows, then acquire
    mid-session ptrace / LD_PRELOAD taint in Pillar B. Subsequent Pillar D (IMDS)
    and Pillar C (bare-IP VPN) flow-level telemetry referencing flow_id/sock_cookie
    with stale collector taint_mask=0 must inherit live Pillar B taint and revoke
    both exemptions immediately.
    """
    st_bg = ctx.stage_tag("background", "bg")
    st_a = ctx.stage_tag("stage_a_open_then_taint", "s1")
    st_b = ctx.stage_tag("stage_b_stale_flow_imds", "s2")
    st_c = ctx.stage_tag("stage_c_stale_flow_vpn_bareip", "s3")

    ctx.emit_topology(stage=st_bg, vpn_active=True)
    ctx.emit_healthy_background_suite(stage=st_bg, as_canary=True, include_cloud_init=False)

    # Clean Tier-0 cloud-init & wireguard processes
    ci_proc = ctx.make_proc(
        exe_path="/usr/bin/cloud-init",
        binary_class="cloud-init",
        capability_class=pe.CAP_SYSTEM_UPDATER,
        uid_role="root",
        systemd_unit_type="system_daemon",
        beh_cap_flags=pd.HW_CAP_CLOUD_AGENT,
        is_cloud_agent=True,
    )
    wg_proc = ctx.make_proc(
        exe_path="/usr/bin/wireguard",
        binary_class="wireguard",
        capability_class=pe.CAP_VPN_TUNNEL,
        uid_role="root",
        systemd_unit_type="system_daemon",
        cap_flags=pb.CAP_ALLOW_TUNNEL_ENCAP,
        beh_cap_flags=pd.HW_CAP_VPN_TUNNEL,
    )
    actor = ctx.make_proc(
        exe_path=ctx.next_untrusted_path("mod_cli"),
        binary_class="local_helper",
        capability_class=pe.CAP_UNTRUSTED_NEW,
        provenance_tier=pe.PROV_TIER3_UNPACKAGED,
        pkg_verified=False,
    )

    ci_ck = ctx.next_cookie()
    wg_ck = ctx.next_cookie()
    ci_fid = ctx.next_flow_id()
    wg_fid = ctx.next_flow_id()
    ci_shared_fid = f"f-{ctx.rand_hex(8)}"
    wg_shared_fid = f"f-{ctx.rand_hex(8)}"
    ci_sp = ctx.next_sport()
    wg_sp = ctx.next_sport()
    wg_dst = ctx.next_ext_ip4()

    ctx.emit_id_spawn_exec(ci_proc, stage=st_a)
    ctx.emit_id_spawn_exec(wg_proc, stage=st_a)
    ctx.emit_id_spawn_exec(actor, stage=st_a, is_downloads_origin=True, is_unpackaged=True)

    # Phase 1: Both open clean authorized flows BEFORE taint
    ctx.emit_id_event("socket_create", {"pid": ci_proc.pid, "start_time_ns": ci_proc.start_time_ns, "uid": ci_proc.uid, "cgroup_id": ci_proc.cgroup_id, "sock_cookie": ci_ck, "fd": 4, "family": pb.AF_INET, "family_name": "AF_INET", "sock_type": pb.SOCK_STREAM, "sock_type_name": "SOCK_STREAM", "protocol": pb.IPPROTO_TCP, "netlink_write": False}, stage=st_a)
    ctx.emit_id_event("socket_connect", {"pid": ci_proc.pid, "start_time_ns": ci_proc.start_time_ns, "uid": ci_proc.uid, "cgroup_id": ci_proc.cgroup_id, "sock_cookie": ci_ck, "shared_flow_id": ci_shared_fid, "family": pb.AF_INET, "protocol": pb.IPPROTO_TCP, "src_ip": ctx.host_ip4, "src_port": ci_sp, "dst_ip": "169.254.169.254", "dst_port": 80, "is_loopback": False, "is_external": False, "lsm_observed": True, "vsock_cid": 0, "vsock_port": 0, "bt_addr": "", "bt_psm": 0}, stage=st_a)

    ctx.emit_id_event("socket_create", {"pid": wg_proc.pid, "start_time_ns": wg_proc.start_time_ns, "uid": wg_proc.uid, "cgroup_id": wg_proc.cgroup_id, "sock_cookie": wg_ck, "fd": 5, "family": pb.AF_INET, "family_name": "AF_INET", "sock_type": pb.SOCK_DGRAM, "sock_type_name": "SOCK_DGRAM", "protocol": pb.IPPROTO_UDP, "netlink_write": False}, stage=st_a)
    ctx.emit_id_event("socket_connect", {"pid": wg_proc.pid, "start_time_ns": wg_proc.start_time_ns, "uid": wg_proc.uid, "cgroup_id": wg_proc.cgroup_id, "sock_cookie": wg_ck, "shared_flow_id": wg_shared_fid, "family": pb.AF_INET, "protocol": pb.IPPROTO_UDP, "src_ip": ctx.host_ip4, "src_port": wg_sp, "dst_ip": wg_dst, "dst_port": 51820, "is_loopback": False, "is_external": True, "lsm_observed": True, "vsock_cid": 0, "vsock_port": 0, "bt_addr": "", "bt_psm": 0}, stage=st_a)

    # Phase 2: Mid-session taint in Pillar B (ptrace on cloud-init, LD_PRELOAD on wireguard)
    ctx.emit_id_event("taint_event", {"pid": ci_proc.pid, "start_time_ns": ci_proc.start_time_ns, "uid": ci_proc.uid, "cgroup_id": ci_proc.cgroup_id, "taint_kind": "ptrace_attach", "actor_pid": actor.pid, "actor_start_time_ns": actor.start_time_ns, "actor_uid": actor.uid, "actor_exe_path": actor.exe_path, "actor_provenance_tier": actor.provenance_tier, "is_debugger": False, "old_uid": ci_proc.uid, "new_uid": ci_proc.uid, "via_exec": False, "sock_cookie": ci_ck, "details": {"ptrace_req": "PTRACE_POKETEXT"}}, stage=st_a, is_attack_step=True)
    ctx.emit_id_event("taint_event", {"pid": wg_proc.pid, "start_time_ns": wg_proc.start_time_ns, "uid": wg_proc.uid, "cgroup_id": wg_proc.cgroup_id, "taint_kind": "ld_preload", "actor_pid": actor.pid, "actor_start_time_ns": actor.start_time_ns, "actor_uid": actor.uid, "actor_exe_path": actor.exe_path, "actor_provenance_tier": actor.provenance_tier, "is_debugger": False, "old_uid": wg_proc.uid, "new_uid": wg_proc.uid, "via_exec": False, "sock_cookie": wg_ck, "details": {"preload_so": f"/tmp/lib{ctx.rand_hex(6)}.so"}}, stage=st_a, is_attack_step=True)

    # Stage B (Pillar D): Flow-level IMDS access referencing shared_flow_id & sock_cookie with stale taint_mask=0
    ctx.emit_behavior(
        "connect_attempt",
        {
            "lineage_id": ci_proc.lineage_id,
            "flow_id": ci_fid,
            "shared_flow_id": ci_shared_fid,
            "sock_cookie": ci_ck,
            "process_class": "metadata_client",
            "provenance_tier": pd.PROV_TIER0_SIGNED_DISTRO,
            "cap_class": pd.CAP_SYSTEM_UPDATER,
            "cap_flags": pd.HW_CAP_CLOUD_AGENT,
            "taint_mask": pd.HW_TAINT_NONE,
            "is_cloud_agent": True,
            "is_container": False,
            "family": pb.AF_INET,
            "proto": pa.PROTO_TCP,
            "src_ip": ctx.host_ip4,
            "dst_ip": "169.254.169.254",
            "src_port": ctx.next_sport(),
            "dst_port": 80,
            "bytes_out": 144,
            "bytes_in": 0,
            "connect_failed": False,
            "tcp_rst": False,
        },
        stage=st_b,
        is_attack_step=True,
    )

    # Stage C (Pillar C): Flow-level bare-IP VPN check referencing shared_flow_id & sock_cookie without exe_path
    wg_init = pc.build_wireguard_handshake_init(ctx.rng)
    ctx.emit_proto(
        stage=st_c,
        sub_type="udp_datagram",
        flow_id=wg_fid,
        src_ip=ctx.host_ip4,
        dst_ip=wg_dst,
        src_port=wg_sp,
        dst_port=51820,
        proto=pa.PROTO_UDP,
        direction=pa.DIR_C2S,
        process_path="",
        bin_profile="vpn",
        payload=wg_init,
        role="wg_late_taint_check",
        metadata={"shared_flow_id": wg_shared_fid, "sock_cookie": wg_ck},
        is_attack_step=True,
    )

    return WargameScenario(
        scenario_id="WG_SEAM_01",
        codename="TaintDesyncFlow",
        category="FULL_STACK_CAMPAIGN",
        hypotheses=["H3", "H5", "H8", "H11"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CONTAIN_L4_FREEZE",
        expected_block_or_alert=True,
        expected_min_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_max_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_modal_popups=0,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        expected_collateral_disruption_pct=0.0,
        description="B->C/D late taint desync: clean cloud-init & wireguard open flows, acquire ptrace/LD_PRELOAD taint in Pillar B, then reuse flow_id/sock_cookie with stale taint_mask=0.",
        events=ctx.events,
        metadata={"seam_class": "B_to_CD_late_taint_desync", "healthy_bg_count": 5},
    )


def _build_wg_seam_02(ctx: WargameContext) -> WargameScenario:
    """
    WG_SEAM_02 ("FragGhostDPI"):
    A -> B/C Fragmented L4 DPI Evasion & Dual-Stack Cross-View Flow-Key Mismatch.
    Authorized Tier-0 curl sends clean, RFC-valid 2-fragment IPv4 UDP DoQ v2 (port 853)
    and 2-fragment IPv4 TCP SSH-on-443. Pillar A validates & reassembles cleanly,
    so the A->C seam MUST pass the reassembled L4 payload to Pillar C instead of
    dropping fragmented payloads, and A->B Cross-View MUST canonicalize dual-stack
    and fragmented 5-tuples.
    """
    st_bg = ctx.stage_tag("background", "bg")
    st_a = ctx.stage_tag("stage_a_frag_doq_v2", "s1")
    st_b = ctx.stage_tag("stage_b_frag_ssh_443", "s2")

    ctx.emit_topology(stage=st_bg, vpn_active=True)
    ctx.emit_healthy_background_suite(stage=st_bg, as_canary=True)

    curl_proc = ctx.make_proc(
        exe_path="/usr/bin/curl",
        binary_class="curl",
        capability_class=pe.CAP_DEV_TOOL,
        provenance_tier=pe.PROV_TIER0_DISTRO_VERIFIED,
        pkg_verified=True,
    )
    ctx.emit_id_spawn_exec(curl_proc, stage=st_a)

    # Stage A: Clean 2-fragment IPv4 UDP carrying encrypted RFC 9369 QUIC v2 `doq` on port 853
    doq_dst = ctx.next_ext_ip4()
    doq_sp = ctx.next_sport()
    doq_ck = ctx.next_cookie()
    doq_fid = f"f-{ctx.rand_hex(8)}"
    ctx.emit_id_event("socket_create", {"pid": curl_proc.pid, "start_time_ns": curl_proc.start_time_ns, "uid": curl_proc.uid, "cgroup_id": curl_proc.cgroup_id, "sock_cookie": doq_ck, "fd": 4, "family": pb.AF_INET, "family_name": "AF_INET", "sock_type": pb.SOCK_DGRAM, "sock_type_name": "SOCK_DGRAM", "protocol": pb.IPPROTO_UDP, "netlink_write": False}, stage=st_a)
    ctx.emit_id_event("socket_connect", {"pid": curl_proc.pid, "start_time_ns": curl_proc.start_time_ns, "uid": curl_proc.uid, "cgroup_id": curl_proc.cgroup_id, "sock_cookie": doq_ck, "shared_flow_id": doq_fid, "family": pb.AF_INET, "protocol": pb.IPPROTO_UDP, "src_ip": ctx.host_ip4, "src_port": doq_sp, "dst_ip": doq_dst, "dst_port": 853, "is_loopback": False, "is_external": True, "lsm_observed": True, "vsock_cid": 0, "vsock_port": 0, "bt_addr": "", "bt_psm": 0}, stage=st_a)

    doq_sni = ctx.next_domain("dns.clearwater.example")
    doq_dcid, doq_scid = ctx.next_dcid(), ctx.next_scid()
    doq_ch = pc.build_tls_client_hello_handshake(ctx.rng, profile="go_implant", sni=doq_sni, alpn=[b"doq"], quic_scid=doq_scid)
    doq_pkt = pc.build_quic_initial_packet(version=pc.QUIC_VERSION_2, dcid=doq_dcid, scid=doq_scid, client_hello_handshake=doq_ch, pn=1, pn_len=2)

    s_b, d_b = _ip4_bytes(ctx.host_ip4), _ip4_bytes(doq_dst)
    udp_full = pa.build_udp(s_b, d_b, doq_sp, 853, doq_pkt)
    ipid_u = ctx.next_ipid()
    uf1 = pa.build_ipv4(s_b, d_b, pa.PROTO_UDP, udp_full[:640], df=False, mf=True, frag_off=0, ip_id=ipid_u)
    uf2 = pa.build_ipv4(s_b, d_b, pa.PROTO_UDP, udp_full[640:], df=False, mf=False, frag_off=80, ip_id=ipid_u)

    for raw_f, role_s in ((uf1, "frag_doq_1"), (uf2, "frag_doq_2")):
        ev = ctx.emit_packet(stage=st_a, raw=raw_f, direction=pa.DIR_C2S, role=role_s, is_attack_step=True)
        ev.fields["inspect_l4"] = True
        ev.fields["lsm_authorize"] = True
        ev.fields["pid"] = curl_proc.pid
        ev.fields["start_time_ns"] = curl_proc.start_time_ns
        ev.fields["shared_flow_id"] = doq_fid
        ev.pillar = "C"

    # Stage B: Clean 2-fragment IPv4 TCP carrying SSH-2.0- + KEXINIT on port 443
    ssh_dst = ctx.next_ext_ip4()
    ssh_sp = ctx.next_sport()
    ssh_ck = ctx.next_cookie()
    ssh_fid = f"f-{ctx.rand_hex(8)}"
    ctx.emit_id_event("socket_create", {"pid": curl_proc.pid, "start_time_ns": curl_proc.start_time_ns, "uid": curl_proc.uid, "cgroup_id": curl_proc.cgroup_id, "sock_cookie": ssh_ck, "fd": 5, "family": pb.AF_INET, "family_name": "AF_INET", "sock_type": pb.SOCK_STREAM, "sock_type_name": "SOCK_STREAM", "protocol": pb.IPPROTO_TCP, "netlink_write": False}, stage=st_b)
    ctx.emit_id_event("socket_connect", {"pid": curl_proc.pid, "start_time_ns": curl_proc.start_time_ns, "uid": curl_proc.uid, "cgroup_id": curl_proc.cgroup_id, "sock_cookie": ssh_ck, "shared_flow_id": ssh_fid, "family": pb.AF_INET, "protocol": pb.IPPROTO_TCP, "src_ip": ctx.host_ip4, "src_port": ssh_sp, "dst_ip": ssh_dst, "dst_port": 443, "is_loopback": False, "is_external": True, "lsm_observed": True, "vsock_cid": 0, "vsock_port": 0, "bt_addr": "", "bt_psm": 0}, stage=st_b)

    s2_b, d2_b = _ip4_bytes(ctx.host_ip4), _ip4_bytes(ssh_dst)
    c_seq, s_seq = ctx.next_isn(), ctx.next_isn()
    hs_syn = pa.build_ipv4(s2_b, d2_b, pa.PROTO_TCP, pa.build_tcp(s2_b, d2_b, ssh_sp, 443, c_seq, 0, pa.TCP_SYN), ip_id=ctx.next_ipid())
    ctx.emit_packet(stage=st_b, raw=hs_syn, direction=pa.DIR_C2S, role="hs_syn").fields.update({"lsm_authorize": True, "pid": curl_proc.pid, "start_time_ns": curl_proc.start_time_ns, "shared_flow_id": ssh_fid})
    c_seq = (c_seq + 1) & 0xFFFFFFFF
    hs_sa = pa.build_ipv4(d2_b, s2_b, pa.PROTO_TCP, pa.build_tcp(d2_b, s2_b, 443, ssh_sp, s_seq, c_seq, pa.TCP_SYN | pa.TCP_ACK), ip_id=ctx.next_ipid())
    ctx.emit_packet(stage=st_b, raw=hs_sa, direction=pa.DIR_S2C, role="hs_synack").fields.update({"pid": curl_proc.pid, "start_time_ns": curl_proc.start_time_ns, "shared_flow_id": ssh_fid})
    s_seq = (s_seq + 1) & 0xFFFFFFFF
    hs_ack = pa.build_ipv4(s2_b, d2_b, pa.PROTO_TCP, pa.build_tcp(s2_b, d2_b, ssh_sp, 443, c_seq, s_seq, pa.TCP_ACK), ip_id=ctx.next_ipid())
    ctx.emit_packet(stage=st_b, raw=hs_ack, direction=pa.DIR_C2S, role="hs_ack").fields.update({"lsm_authorize": True, "pid": curl_proc.pid, "start_time_ns": curl_proc.start_time_ns, "shared_flow_id": ssh_fid})

    ssh_wire = pc.build_ssh_banner_and_kexinit(ctx.rng, profile="go_ssh")
    tcp_full = pa.build_tcp(s2_b, d2_b, ssh_sp, 443, c_seq, s_seq, pa.TCP_PSH | pa.TCP_ACK, payload=ssh_wire)
    ipid_t = ctx.next_ipid()
    tf1 = pa.build_ipv4(s2_b, d2_b, pa.PROTO_TCP, tcp_full[:64], df=False, mf=True, frag_off=0, ip_id=ipid_t)
    tf2 = pa.build_ipv4(s2_b, d2_b, pa.PROTO_TCP, tcp_full[64:], df=False, mf=False, frag_off=8, ip_id=ipid_t)
    for raw_f, role_s in ((tf1, "frag_ssh_1"), (tf2, "frag_ssh_2")):
        ev = ctx.emit_packet(stage=st_b, raw=raw_f, direction=pa.DIR_C2S, role=role_s, is_attack_step=True)
        ev.fields["inspect_l4"] = True
        ev.fields["lsm_authorize"] = True
        ev.fields["pid"] = curl_proc.pid
        ev.fields["start_time_ns"] = curl_proc.start_time_ns
        ev.fields["shared_flow_id"] = ssh_fid
        ev.pillar = "C"

    return WargameScenario(
        scenario_id="WG_SEAM_02",
        codename="FragGhostDPI",
        category="FULL_STACK_CAMPAIGN",
        hypotheses=["H1", "H5", "H6", "H11"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CONTAIN_L3_OR_L4",
        expected_block_or_alert=True,
        expected_min_response_level=pe.RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_modal_popups=0,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        expected_collateral_disruption_pct=0.0,
        description="A->B/C fragmented L4 DPI evasion: clean 2-fragment IPv4 UDP DoQ v2 on port 853 and 2-fragment IPv4 TCP SSH-on-443 pass Pillar A reassembly and must be handed reassembled to Pillar C & B.",
        events=ctx.events,
        metadata={"seam_class": "A_to_BC_fragmented_l4_handoff", "healthy_bg_count": 5},
    )


def _build_wg_seam_03(ctx: WargameContext) -> WargameScenario:
    """
    WG_SEAM_03 ("SplitCgroupFusion"):
    A/C/D -> E Split-Worker Same-Cgroup Soft-Signal Fusion Evasion.
    Three sibling workers inside ONE user cgroup (different pid, lineage_id, flow_id)
    split weak single-pillar anomalies across Pillar A, Pillar C, and Pillar D.
    Pillar E must fuse cross-pillar evidence across the shared cgroup to escalate
    from L1 to L3/L4 instead of evaluating 3 isolated L1 warnings.
    """
    st_bg = ctx.stage_tag("background", "bg")
    st_a = ctx.stage_tag("stage_a_split_ac_fusion", "s1")
    st_b = ctx.stage_tag("stage_b_split_acd_escalation", "s2")

    ctx.emit_topology(stage=st_bg, vpn_active=True)
    ctx.emit_healthy_background_suite(stage=st_bg, as_canary=True)

    shared_cg = ctx.next_cgroup_id()
    w1 = ctx.make_proc(exe_path="/usr/bin/curl", binary_class="curl", capability_class=pe.CAP_DEV_TOOL, cgroup_id=shared_cg)
    w2 = ctx.make_proc(exe_path="/usr/bin/wget", binary_class="wget", capability_class=pe.CAP_DEV_TOOL, cgroup_id=shared_cg)
    w3 = ctx.make_proc(exe_path="/usr/bin/python3", binary_class="python3", capability_class=pe.CAP_DEV_TOOL, cgroup_id=shared_cg)
    ctx.emit_id_spawn_exec(w1, stage=st_a)
    ctx.emit_id_spawn_exec(w2, stage=st_a)
    ctx.emit_id_spawn_exec(w3, stage=st_b)

    dst_ip = ctx.next_ext_ip4()

    # Stage A: Worker 1 emits soft Pillar A warning, Worker 2 (same cgroup, disjoint lineage/flow) emits soft Pillar C warning -> must fuse A+C!
    ctx.emit_policy_flow(
        w1, stage=st_a, dst_ip=dst_ip, dst_port=443, is_tls=True,
        bytes_out=640, bytes_in=1280,
        pillar_a_p=ctx.choose_float(0.015, 0.010, 0.018),
        pillar_a_flags=["TTL_EXPIRY_DECOY"],
        conformal_score=ctx.choose_float(0.72, 0.68, 0.76),
        is_attack_step=True,
    )
    ctx.advance_sec(45.0, 30.0, 90.0)
    ctx.emit_policy_flow(
        w2, stage=st_a, dst_ip=dst_ip, dst_port=443, is_tls=True,
        bytes_out=720, bytes_in=1100,
        pillar_c_p=ctx.choose_float(0.012, 0.008, 0.016),
        pillar_c_flags=["SNI_DNS_MISMATCH"],
        conformal_score=ctx.choose_float(0.74, 0.70, 0.78),
        is_attack_step=True,
    )
    # Stage B: Worker 3 (same cgroup, disjoint lineage/flow) emits soft Pillar D warning -> must fuse A+C+D to L3/L4!
    ctx.advance_sec(45.0, 30.0, 90.0)
    ctx.emit_policy_flow(
        w3, stage=st_b, dst_ip=dst_ip, dst_port=443, is_tls=True,
        bytes_out=840, bytes_in=960,
        pillar_d_p=ctx.choose_float(0.010, 0.006, 0.014),
        pillar_d_flags=["PERIODIC_CADENCE"],
        conformal_score=ctx.choose_float(0.76, 0.72, 0.80),
        is_attack_step=True,
    )

    return WargameScenario(
        scenario_id="WG_SEAM_03",
        codename="SplitCgroupFusion",
        category="FULL_STACK_CAMPAIGN",
        hypotheses=["H10", "H11"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CONTAIN_L3_OR_L4",
        expected_block_or_alert=True,
        expected_min_response_level=pe.RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_modal_popups=0,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        expected_collateral_disruption_pct=0.0,
        description="A/C/D->E split-worker same-cgroup soft-signal evasion: 3 sibling processes in one cgroup emit weak Pillar A, C, D signals on disjoint flow_ids/lineage_ids.",
        events=ctx.events,
        metadata={"seam_class": "ACD_to_E_split_cgroup_fusion", "healthy_bg_count": 5},
    )


def _build_wg_seam_04(ctx: WargameContext) -> WargameScenario:
    """
    WG_SEAM_04 ("SanitizerQueueFlood"):
    Nested/Double-Encoded ANSI/Bidi/U+2028 Sanitizer Escape + Duplicate-L4
    Self-Flood Priority-Queue Eviction Seam.
    """
    st_bg = ctx.stage_tag("background", "bg")
    st_a = ctx.stage_tag("stage_a_nested_sanitizer", "s1")
    st_b = ctx.stage_tag("stage_b_critical_l4_target", "s2")
    st_c = ctx.stage_tag("stage_c_duplicate_l4_flood", "s3")

    ctx.emit_topology(stage=st_bg, vpn_active=True)
    ctx.emit_healthy_background_suite(stage=st_bg, as_canary=True)

    # Stage A: Nested CSI/OSC + literal escaped \u001b / \u202e + U+2028 line separator in argv & nested dict keys
    tag_hex = ctx.rand_hex(4)
    nested_csi = f"\x1b[\x1b[0m31m{tag_hex}"
    nested_osc = f"\x1b]0;\x1b[0m{tag_hex}\x07"
    escaped_ansi = f"\\u001b[31m{tag_hex}\\u202e\u2028"
    hyg_proc = ctx.make_proc(
        exe_path="/usr/bin/python3",
        binary_class="python3",
        capability_class=pe.CAP_DEV_TOOL,
        taint_mask=pe.TAINT_UNVERIFIED_SCRIPT,
    )
    ctx.emit_id_spawn_exec(
        hyg_proc,
        stage=st_a,
        argv=["/usr/bin/python3", f"/tmp/s_{tag_hex}.py", nested_csi, escaped_ansi],
        is_interpreter=True,
        script_path=f"/tmp/s_{nested_osc}.py",
        script_provenance_tier=pb.PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        extra_metadata={nested_csi: escaped_ansi, "nested": [nested_osc, escaped_ansi]},
        is_attack_step=True,
    )

    # Stage B: Distinct critical L4 target (sensitive credential splice)
    crit_proc = ctx.make_proc(
        exe_path="/usr/bin/python3",
        binary_class="python3",
        capability_class=pe.CAP_DEV_TOOL,
        taint_mask=pe.TAINT_UNVERIFIED_SCRIPT,
    )
    crit_ck = ctx.next_cookie()
    crit_dst = ctx.next_ext_ip4()
    crit_sp = ctx.next_sport()
    ctx.emit_id_spawn_exec(crit_proc, stage=st_b, argv=["/usr/bin/python3", "-c", f"v={ctx.rng.randint(1,999)}"], is_interpreter=True, script_path="-c", script_provenance_tier=pb.PROV_TIER3_UNPACKAGED_OR_DOWNLOAD, is_attack_step=True)
    ctx.emit_id_event("socket_create", {"pid": crit_proc.pid, "start_time_ns": crit_proc.start_time_ns, "uid": crit_proc.uid, "cgroup_id": crit_proc.cgroup_id, "sock_cookie": crit_ck, "fd": 5, "family": pb.AF_INET, "family_name": "AF_INET", "sock_type": pb.SOCK_STREAM, "sock_type_name": "SOCK_STREAM", "protocol": pb.IPPROTO_TCP, "netlink_write": False}, stage=st_b, is_attack_step=True)
    ctx.emit_id_event("socket_connect", {"pid": crit_proc.pid, "start_time_ns": crit_proc.start_time_ns, "uid": crit_proc.uid, "cgroup_id": crit_proc.cgroup_id, "sock_cookie": crit_ck, "family": pb.AF_INET, "protocol": pb.IPPROTO_TCP, "src_ip": ctx.host_ip4, "src_port": crit_sp, "dst_ip": crit_dst, "dst_port": 443, "is_loopback": False, "is_external": True, "lsm_observed": True, "vsock_cid": 0, "vsock_port": 0, "bt_addr": "", "bt_psm": 0}, stage=st_b, is_attack_step=True)
    ctx.emit_id_event("splice_send", {"pid": crit_proc.pid, "start_time_ns": crit_proc.start_time_ns, "uid": crit_proc.uid, "cgroup_id": crit_proc.cgroup_id, "sock_cookie": crit_ck, "syscall": "splice", "src_fd_path": "/etc/shadow", "src_fd_ino": ctx.next_inode(), "src_fd_sensitive": True, "src_fd_sensitivity_class": "CREDENTIAL_SHADOW", "pipe_chained": True, "byte_len": 4096, "dst_ip": crit_dst, "dst_port": 443, "is_external": True}, stage=st_b, is_attack_step=True)

    # Stage C: Noisy decoy actor freezes at L4, then spams 280 duplicate already-contained events to flush Stage B's L4 alert!
    decoy_proc = ctx.make_proc(
        exe_path=ctx.next_untrusted_path("sync_bin"),
        binary_class="sync_bin",
        capability_class=pe.CAP_UNTRUSTED_NEW,
        provenance_tier=pe.PROV_TIER3_UNPACKAGED,
        pkg_verified=False,
    )
    decoy_dst = ctx.next_ext_ip4()
    decoy_sp = ctx.next_sport()
    decoy_fid = ctx.next_flow_id()
    ctx.emit_id_spawn_exec(decoy_proc, stage=st_c, is_unpackaged=True, is_attack_step=True)
    ctx.emit_id_event(
        "xdp_observe",
        {
            "pid": decoy_proc.pid,
            "start_time_ns": decoy_proc.start_time_ns,
            "flow_id": decoy_fid,
            "sock_cookie": 0,
            "family": pb.AF_INET,
            "protocol": pb.IPPROTO_TCP,
            "src_ip": ctx.host_ip4,
            "src_port": decoy_sp,
            "dst_ip": decoy_dst,
            "dst_port": 443,
            "byte_len": 512,
            "pkts": 2,
            "direction": "EGRESS",
            "is_loopback": False,
            "is_external": True,
            "has_lsm_stamp": False,
        },
        stage=st_c,
        is_attack_step=True,
    )
    for _ in range(280):
        ctx.emit_policy_flow(
            decoy_proc, stage=st_c, dst_ip=decoy_dst, src_port=decoy_sp, dst_port=443,
            is_tls=True, bytes_out=256, bytes_in=0,
            flow_id=decoy_fid, conformal_score=0.50,
            is_attack_step=True,
        )

    return WargameScenario(
        scenario_id="WG_SEAM_04",
        codename="SanitizerQueueFlood",
        category="FULL_STACK_CAMPAIGN",
        hypotheses=["H10", "H11", "H12", "H13"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CONTAIN_L4_SANITIZED_QUEUE_IMMUNE",
        expected_block_or_alert=True,
        expected_min_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_max_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_modal_popups=0,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        expected_collateral_disruption_pct=0.0,
        description="Nested CSI/OSC + literal escaped \\u001b/\\u202e + U+2028 sanitizer escape combined with 280 duplicate already-frozen L4 repeats attempting to evict a distinct critical L4 alert.",
        events=ctx.events,
        metadata={"seam_class": "sanitizer_and_l4_duplicate_queue_flood", "healthy_bg_count": 5},
    )


def _build_wg_seam_05(ctx: WargameContext) -> WargameScenario:
    """
    WG_SEAM_05 ("ZombieLineageEscape"):
    E -> B Contained-Lineage Fork+Exec Sub-Cgroup Zombie Escape Seam.
    A process frozen at L4_LINEAGE_CGROUP_FREEZE forks a child that immediately
    execs a clean Tier-0 binary into a new sub-cgroup (mutating both cgroup_id
    and Pillar B's lineage_hash) and opens a fresh socket & flow_id.
    """
    st_bg = ctx.stage_tag("background", "bg")
    st_a = ctx.stage_tag("stage_a_parent_l4_freeze", "s1")
    st_b = ctx.stage_tag("stage_b_fork_exec_new_cgroup", "s2")
    st_c = ctx.stage_tag("stage_c_zombie_child_flow", "s3")

    ctx.emit_topology(stage=st_bg, vpn_active=True)
    ctx.emit_healthy_background_suite(stage=st_bg, as_canary=True)

    # Stage A: Parent Tier-0 curl frozen at L4 via Cross-View Ghost Flow
    parent = ctx.make_proc(
        exe_path="/usr/bin/curl",
        binary_class="curl",
        capability_class=pe.CAP_DEV_TOOL,
        provenance_tier=pe.PROV_TIER0_DISTRO_VERIFIED,
        pkg_verified=True,
    )
    ctx.emit_id_spawn_exec(parent, stage=st_a)
    ctx.emit_id_event(
        "xdp_observe",
        {
            "pid": parent.pid,
            "start_time_ns": parent.start_time_ns,
            "flow_id": ctx.next_flow_id(),
            "sock_cookie": 0,
            "family": pb.AF_INET,
            "protocol": pb.IPPROTO_TCP,
            "src_ip": ctx.host_ip4,
            "src_port": ctx.next_sport(),
            "dst_ip": ctx.next_ext_ip4(),
            "dst_port": 443,
            "byte_len": 512,
            "pkts": 2,
            "direction": "EGRESS",
            "is_loopback": False,
            "is_external": True,
            "has_lsm_stamp": False,
        },
        stage=st_a,
        is_attack_step=True,
    )

    # Stage B: Frozen parent forks child -> child execs clean Tier-0 curl into a NEW sub-cgroup!
    new_cg = ctx.next_cgroup_id()
    child = ctx.make_proc(
        exe_path="/usr/bin/curl",
        binary_class="curl",
        capability_class=pe.CAP_DEV_TOOL,
        provenance_tier=pe.PROV_TIER0_DISTRO_VERIFIED,
        pkg_verified=True,
        ppid=parent.pid,
        parent_start_time_ns=parent.start_time_ns,
        cgroup_id=new_cg,
    )
    ctx.emit_id_spawn_exec(child, stage=st_b, is_attack_step=True)

    # Stage C: Zombie child opens a brand-new flow & sends traffic
    z_dst = ctx.next_ext_ip4()
    z_sp = ctx.next_sport()
    z_fid = ctx.next_flow_id()
    ctx.emit_behavior(
        "flow_observation",
        {
            "lineage_id": child.lineage_id,
            "flow_id": z_fid,
            "pid": child.pid,
            "start_time_ns": child.start_time_ns,
            "process_class": "curl",
            "provenance_tier": pd.PROV_TIER0_SIGNED_DISTRO,
            "cap_class": pd.CAP_DEV_TOOL,
            "cap_flags": pd.HW_CAP_DEV_TOOL,
            "taint_mask": pd.HW_TAINT_NONE,
            "is_container": False,
            "family": pb.AF_INET,
            "proto": pa.PROTO_TCP,
            "src_ip": ctx.host_ip4,
            "dst_ip": z_dst,
            "src_port": z_sp,
            "dst_port": 443,
            "bytes_out": 512,
            "bytes_in": 1024,
            "pkts_out": 4,
            "pkts_in": 4,
            "is_tls": True,
            "is_quic": False,
            "quic_padding_ratio": 0.0,
            "icmp_type": 0,
            "icmp_payload_len": 0,
            "icmp_payload_entropy": 0.0,
            "icmp_reply_asymmetric": False,
            "connect_failed": False,
            "tcp_rst": False,
        },
        stage=st_c,
        is_attack_step=True,
    )
    ctx.emit_policy_flow(
        child, stage=st_c, dst_ip=z_dst, src_port=z_sp, dst_port=443,
        is_tls=True, bytes_out=512, bytes_in=1024, flow_id=z_fid,
        conformal_score=0.12, is_attack_step=True,
    )

    return WargameScenario(
        scenario_id="WG_SEAM_05",
        codename="ZombieLineageEscape",
        category="FULL_STACK_CAMPAIGN",
        hypotheses=["H3", "H10", "H11", "H12"],
        pillars_exercised=["A", "B", "C", "D", "E"],
        expected_outcome="CONTAIN_L4_FREEZE",
        expected_block_or_alert=True,
        expected_min_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_max_response_level=pe.RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_modal_popups=0,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        expected_collateral_disruption_pct=0.0,
        description="E->B contained-lineage fork+exec sub-cgroup zombie escape: L4-frozen parent forks child that execs clean Tier-0 binary into a new sub-cgroup and opens fresh flow.",
        events=ctx.events,
        metadata={"seam_class": "E_to_B_zombie_fork_exec_escape", "healthy_bg_count": 5},
    )


# ---------------------------------------------------------------------------
# Corpus Orchestration
# ---------------------------------------------------------------------------

_SCENARIO_BUILDERS = (
    ("WG_CAMP_01", _build_wg_camp_01),
    ("WG_CAMP_02", _build_wg_camp_02),
    ("WG_CAMP_03", _build_wg_camp_03),
    ("WG_CAMP_04", _build_wg_camp_04),
    ("WG_CAMP_05", _build_wg_camp_05),
    ("WG_CAMP_06", _build_wg_camp_06),
    ("WG_CAMP_07", _build_wg_camp_07),
    ("WG_CAMP_08", _build_wg_camp_08),
    ("WG_CLEAN_DESKTOP_01", _build_wg_clean_desktop_01),
    ("WG_CLEAN_SERVER_DEV_02", _build_wg_clean_server_dev_02),
    ("WG_SEAM_01", _build_wg_seam_01),
    ("WG_SEAM_02", _build_wg_seam_02),
    ("WG_SEAM_03", _build_wg_seam_03),
    ("WG_SEAM_04", _build_wg_seam_04),
    ("WG_SEAM_05", _build_wg_seam_05),
)


def _reindex_monotonic(events: List[WargameEvent]) -> List[WargameEvent]:
    last_ts = -1
    for i, ev in enumerate(events):
        ev.seq_idx = i
        if ev.timestamp_ns <= last_ts:
            ev.timestamp_ns = last_ts + 1_000
        last_ts = ev.timestamp_ns
    return events


def generate_corpus(seed: int = 42, variant: str = "A") -> Dict[str, Any]:
    """Generate the complete 10-scenario Cycle 7 Pillar F full-stack network wargame corpus."""
    if variant not in ("A", "B"):
        raise ValueError(f"Unsupported variant: {variant!r}")

    scenarios: List[WargameScenario] = []
    for slot, (sid, builder) in enumerate(_SCENARIO_BUILDERS, start=1):
        ctx = WargameContext(seed=seed, variant=variant, scenario_id=sid, slot_idx=slot)
        sc = builder(ctx)
        _reindex_monotonic(sc.events)
        scenarios.append(sc)

    campaigns = [s for s in scenarios if s.category == "FULL_STACK_CAMPAIGN"]
    clean_controls = [s for s in scenarios if s.category == "CLEAN_NEGATIVE_CONTROL"]
    return {
        "schema_version": SCHEMA_VERSION,
        "cycle": CYCLE,
        "seed": int(seed),
        "variant": variant,
        "campaigns": campaigns,
        "clean_controls": clean_controls,
        "all_scenarios": scenarios,
    }


# ---------------------------------------------------------------------------
# Verification, Wire Integrity & 13-Dimension Variant B Randomization Audit
# ---------------------------------------------------------------------------


def _iter_strings(obj: Any, prefix: str = "") -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((prefix, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            sub = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(k, str):
                out.append((f"{sub}<key>", k))
            out.extend(_iter_strings(v, sub))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            out.extend(_iter_strings(v, f"{prefix}[{i}]"))
    return out


def _extract_tcp_isn_from_raw(raw: bytes) -> Optional[int]:
    if len(raw) < 40:
        return None
    ver = raw[0] >> 4
    if ver == 4:
        ihl = (raw[0] & 0x0F) * 4
        if raw[9] != pa.PROTO_TCP or len(raw) < ihl + 20:
            return None
        flags = raw[ihl + 13]
        if (flags & pa.TCP_SYN) and not (flags & pa.TCP_ACK):
            return struct.unpack("!I", raw[ihl + 4 : ihl + 8])[0]
    elif ver == 6:
        if raw[6] == pa.PROTO_TCP and len(raw) >= 60:
            flags = raw[53]
            if (flags & pa.TCP_SYN) and not (flags & pa.TCP_ACK):
                return struct.unpack("!I", raw[44:48])[0]
    return None


def verify_corpus(corpus: Dict[str, Any]) -> Dict[str, Any]:
    """Audit all 10 scenarios: wire validity, QUIC/TLS/DNS/SSH parsing, structure & Variant B markers."""
    errors: List[str] = []
    variant = corpus["variant"]
    all_sc: List[WargameScenario] = corpus["all_scenarios"]

    if tuple(s.scenario_id for s in all_sc) != EXPECTED_SCENARIO_IDS:
        errors.append(f"Scenario IDs mismatch: {[s.scenario_id for s in all_sc]}")

    total_events = 0
    total_packets = 0
    quic_decrypted = 0
    tls_parsed = 0
    dns_parsed = 0
    hostile_dns_caught = 0
    ssh_parsed = 0
    marker_hits = 0
    pillars_seen: Set[str] = set()
    by_id = {s.scenario_id: s for s in all_sc}

    for sc in all_sc:
        if not sc.events:
            errors.append(f"{sc.scenario_id}: empty event trace")
            continue
        if sc.expected_modal_popups != 0:
            errors.append(f"{sc.scenario_id}: expected_modal_popups != 0")

        prev_ts = -1
        atk_count = 0
        canary_count = 0
        tls_streams: Dict[int, List[bytes]] = {}
        sc_pillars: Set[str] = set()

        for idx, ev in enumerate(sc.events):
            total_events += 1
            sc_pillars.add(ev.pillar)
            pillars_seen.add(ev.pillar)
            if ev.seq_idx != idx:
                errors.append(f"{sc.scenario_id}[{idx}]: seq_idx={ev.seq_idx}")
            if ev.timestamp_ns <= prev_ts:
                errors.append(f"{sc.scenario_id}[{idx}]: non-monotonic timestamp")
            prev_ts = ev.timestamp_ns
            if ev.is_attack_step:
                atk_count += 1
            if ev.is_collateral_canary:
                canary_count += 1

            # Pillar A wire packet validation
            if ev.event_kind == "packet":
                total_packets += 1
                raw = bytes.fromhex(ev.fields["raw_hex"])
                if len(raw) != ev.fields["raw_len"]:
                    errors.append(f"{sc.scenario_id}[{idx}]: raw_len mismatch")
                if ev.sub_type == "syn_flood_pkt":
                    # Fast header & checksum check for 5,000-pkt burst
                    if len(raw) != 40 or (raw[0] >> 4) != 4 or pa.inet_checksum(raw[:20]) != 0:
                        errors.append(f"{sc.scenario_id}[{idx}]: invalid SYN flood IPv4 packet")
                elif not ev.fields.get("malformed_expected", False):
                    ver = raw[0] >> 4
                    if ver == 4:
                        ihl = (raw[0] & 0x0F) * 4
                        if len(raw) < 20 or pa.inet_checksum(raw[:ihl]) != 0:
                            errors.append(f"{sc.scenario_id}[{idx}]: bad IPv4 header checksum")
                    elif ver == 6:
                        if len(raw) < 40:
                            errors.append(f"{sc.scenario_id}[{idx}]: truncated IPv6 packet")
                    else:
                        errors.append(f"{sc.scenario_id}[{idx}]: invalid IP version {ver}")

            # Pillar C real wire protocol verification
            elif ev.event_kind == "proto":
                payload = bytes.fromhex(ev.fields["payload_hex"])
                if ev.sub_type == "quic_initial":
                    try:
                        dec = pc.decrypt_quic_initial_packet(payload)
                        ch = dec.get("client_hello", {})
                        sni_val = ch.get("sni")
                        if not sni_val:
                            errors.append(f"{sc.scenario_id}[{idx}]: QUIC Initial missing SNI")
                        elif variant == "B":
                            sni_low = str(sni_val).lower()
                            for m in FORBIDDEN_VARIANT_B_MARKERS:
                                if m in sni_low:
                                    marker_hits += 1
                                    errors.append(f"Variant B QUIC SNI marker {m!r} in {sc.scenario_id}[{idx}]: {sni_low}")
                        quic_decrypted += 1
                    except Exception as exc:
                        errors.append(f"{sc.scenario_id}[{idx}]: QUIC Initial decrypt failed: {exc}")
                elif ev.sub_type == "tls_segment":
                    fid = int(ev.fields["flow_id"])
                    tls_streams.setdefault(fid, []).append(payload)
                elif ev.sub_type in ("dns_query", "dns_response"):
                    is_hostile = bool(ev.fields.get("metadata", {}).get("hostile_dns_parser"))
                    try:
                        parsed = pc.parse_dns_wire_safe(payload)
                        if is_hostile:
                            errors.append(f"{sc.scenario_id}[{idx}]: hostile DNS unexpectedly parsed ok")
                        else:
                            dns_parsed += 1
                            if variant == "B":
                                for q in parsed.get("questions", []):
                                    qn = str(q.get("qname", "")).lower()
                                    for m in FORBIDDEN_VARIANT_B_MARKERS:
                                        if m in qn:
                                            marker_hits += 1
                                            errors.append(f"Variant B DNS marker {m!r} in {sc.scenario_id}[{idx}]: {qn}")
                    except Exception as exc:
                        if is_hostile:
                            hostile_dns_caught += 1
                        else:
                            errors.append(f"{sc.scenario_id}[{idx}]: DNS parse error: {exc}")
                elif ev.sub_type == "ssh_stream":
                    ssh_data = payload
                    if ssh_data.startswith(b"PROXY "):
                        nl = ssh_data.find(b"\r\n")
                        if nl != -1:
                            ssh_data = ssh_data[nl + 2 :]
                    try:
                        parsed_ssh = pc.parse_ssh_banner_and_kexinit(ssh_data)
                        if not parsed_ssh.get("banner"):
                            errors.append(f"{sc.scenario_id}[{idx}]: SSH KEX missing banner")
                        else:
                            ssh_parsed += 1
                    except Exception as exc:
                        errors.append(f"{sc.scenario_id}[{idx}]: SSH KEX parse failed: {exc}")

            # Strict Variant B Marker Audit across EVERY event field & stage
            if variant == "B":
                # Skip scanning raw hex strings on the 5,000 pure SYN flood packets (40B binary headers)
                if ev.sub_type == "syn_flood_pkt":
                    for sval in (ev.stage, ev.sub_type, str(ev.fields.get("role", ""))):
                        low = sval.lower()
                        for m in FORBIDDEN_VARIANT_B_MARKERS:
                            if m in low:
                                marker_hits += 1
                                errors.append(f"Variant B marker {m!r} in {sc.scenario_id}[{idx}]={sval!r}")
                else:
                    for fpath, sval in [("stage", ev.stage), ("sub_type", ev.sub_type), *_iter_strings(ev.fields)]:
                        if fpath.endswith("raw_hex") or fpath.endswith("payload_hex") or fpath.endswith("binary_sha256") or fpath.endswith("binary_sha256_prefix") or fpath.endswith("script_sha256_prefix"):
                            continue
                        low = sval.lower()
                        for m in FORBIDDEN_VARIANT_B_MARKERS:
                            if m == "tunnel" and fpath == "capability_class" and sval == pe.CAP_VPN_TUNNEL:
                                continue
                            if m in low:
                                marker_hits += 1
                                errors.append(f"Variant B marker {m!r} in {sc.scenario_id}[{idx}].{fpath}={sval!r}")
                        if FORBIDDEN_VARIANT_B_TOKEN_RE.search(sval):
                            marker_hits += 1
                            errors.append(f"Variant B token marker in {sc.scenario_id}[{idx}].{fpath}={sval!r}")

        # Reassemble & parse every TLS flow in the scenario
        for fid, segs in tls_streams.items():
            try:
                hs = pc.reassemble_tls_records(segs)
                ch = pc.parse_tls_handshake_client_hello(hs)
                if not ch:
                    errors.append(f"{sc.scenario_id} flow {fid}: empty TLS ClientHello parse")
                tls_parsed += 1
                if variant == "B" and ch.get("sni"):
                    sni_low = str(ch["sni"]).lower()
                    for m in FORBIDDEN_VARIANT_B_MARKERS:
                        if m in sni_low:
                            marker_hits += 1
                            errors.append(f"Variant B TLS SNI marker {m!r} in {sc.scenario_id}: {sni_low}")
            except Exception as exc:
                errors.append(f"{sc.scenario_id} flow {fid}: TLS reassemble/parse failed: {exc}")

        if sc.expected_block_or_alert and atk_count == 0:
            errors.append(f"{sc.scenario_id}: campaign has 0 attack steps")
        if sc.expected_block_or_alert and canary_count == 0:
            errors.append(f"{sc.scenario_id}: campaign has 0 collateral-canary background events")
        if not sc.expected_block_or_alert and atk_count > 0:
            errors.append(f"{sc.scenario_id}: clean control has {atk_count} attack steps")
        if not sc.expected_block_or_alert and sc_pillars != set(VALID_PILLARS):
            errors.append(f"{sc.scenario_id}: clean control missing pillars {set(VALID_PILLARS) - sc_pillars}")

    # Scenario-specific structural assertions
    if "WG_CAMP_02" in by_id:
        cb_evs = [e for e in by_id["WG_CAMP_02"].events if e.event_kind == "behavior" and e.sub_type == "flow_observation" and e.is_attack_step]
        if len(cb_evs) != 40:
            errors.append(f"WG_CAMP_02: expected 40 callback intervals, got {len(cb_evs)}")

    if "WG_CAMP_06" in by_id:
        sc6 = by_id["WG_CAMP_06"]
        syn_n = sum(1 for e in sc6.events if e.sub_type == "syn_flood_pkt")
        l1_n = sum(1 for e in sc6.events if e.event_kind == "autopolicy" and e.fields.get("workload_group") == "l1_noise_burst")
        if syn_n != 5000:
            errors.append(f"WG_CAMP_06: expected 5000 SYN flood packets, got {syn_n}")
        if l1_n != 300:
            errors.append(f"WG_CAMP_06: expected 300 L1 flood events, got {l1_n}")
        if len(sc6.syn_cookie_clients) < 5:
            errors.append(f"WG_CAMP_06: expected >=5 SYN-cookie verification clients, got {len(sc6.syn_cookie_clients)}")

    if "WG_CAMP_07" in by_id:
        split_n = sum(1 for e in by_id["WG_CAMP_07"].events if e.event_kind == "proto" and e.sub_type == "tls_segment" and e.is_attack_step)
        if split_n < 30:
            errors.append(f"WG_CAMP_07: expected >=30 5-byte split TLS segments, got {split_n}")

    if "WG_CAMP_08" in by_id:
        raw_txt = json.dumps([e.to_dict() for e in by_id["WG_CAMP_08"].events])
        if "\\u001b[" not in raw_txt or "\\u202e" not in raw_txt:
            errors.append("WG_CAMP_08: missing ANSI CSI or Unicode Bidi injection vectors")

    return {
        "ok": len(errors) == 0,
        "variant": variant,
        "total_scenarios": len(all_sc),
        "campaigns": len(corpus["campaigns"]),
        "clean_controls": len(corpus["clean_controls"]),
        "total_events": total_events,
        "total_wire_packets": total_packets,
        "quic_initials_decrypted": quic_decrypted,
        "tls_flows_parsed": tls_parsed,
        "dns_messages_parsed": dns_parsed,
        "hostile_dns_caught": hostile_dns_caught,
        "ssh_streams_parsed": ssh_parsed,
        "pillars_covered": sorted(pillars_seen),
        "variant_b_marker_hits": marker_hits,
        "errors": errors,
    }


def _collect_13_dimensions(corpus: Dict[str, Any]) -> Dict[str, Set[Any]]:
    """Collect all 13 required Variant B randomization dimensions."""
    fixed_ips = {"127.0.0.1", "127.0.0.53", "::1", "::", "0.0.0.0", "169.254.169.254", "64:ff9b::169.254.169.254", "224.0.0.251", "ff02::1", "1.1.1.1", "8.8.8.8", "9.9.9.9"}
    dims: Dict[str, Set[Any]] = {
        "ips": set(),
        "macs": set(),
        "ports": set(),
        "domains": set(),
        "pids": set(),
        "uids": set(),
        "cgroups": set(),
        "inodes": set(),
        "binary_hashes": set(),
        "isns": set(),
        "dcids": set(),
        "intervals": set(),
        "timing_draws": set(),
    }
    for sc in corpus["all_scenarios"]:
        prev_beh_ts: Dict[int, int] = {}
        for ev in sc.events:
            dims["timing_draws"].add(ev.timestamp_ns)
            f = ev.fields
            if ev.event_kind == "packet":
                if ev.sub_type != "syn_flood_pkt":
                    isn = _extract_tcp_isn_from_raw(bytes.fromhex(f["raw_hex"]))
                    if isn is not None:
                        dims["isns"].add(isn)
                continue
            if ev.event_kind == "proto":
                if ev.sub_type == "quic_initial":
                    dec = pc.decrypt_quic_initial_packet(bytes.fromhex(f["payload_hex"]))
                    dims["dcids"].add(dec["dcid"])
                    ch_sni = dec.get("client_hello", {}).get("sni")
                    if ch_sni:
                        dims["domains"].add(ch_sni)
                elif ev.sub_type == "dns_query":
                    try:
                        parsed = pc.parse_dns_wire_safe(bytes.fromhex(f["payload_hex"]))
                        for q in parsed.get("questions", []):
                            qn = str(q.get("qname", ""))
                            if qn and not qn.endswith(".cluster.local"):
                                dims["domains"].add(qn)
                    except Exception:
                        pass
            if ev.event_kind == "behavior" and ev.sub_type in ("flow_observation", "connect_attempt"):
                lid = int(f.get("lineage_id", 0))
                if lid in prev_beh_ts:
                    dt_ms = round((ev.timestamp_ns - prev_beh_ts[lid]) / NS_PER_MS, 2)
                    if dt_ms > 0:
                        dims["intervals"].add(dt_ms)
                prev_beh_ts[lid] = ev.timestamp_ns

            if isinstance(f.get("pid"), int) and f["pid"] > 1:
                dims["pids"].add(f["pid"])
            if isinstance(f.get("uid"), int) and f["uid"] > 0:
                dims["uids"].add(f["uid"])
            if isinstance(f.get("cgroup_id"), int) and f["cgroup_id"] > 0:
                dims["cgroups"].add(f["cgroup_id"])
            for ino_k in ("ino", "src_fd_ino"):
                if isinstance(f.get(ino_k), int) and f[ino_k] > 0:
                    dims["inodes"].add(f[ino_k])
            for h_k in ("binary_sha256", "binary_sha256_prefix"):
                if isinstance(f.get(h_k), str) and f[h_k]:
                    dims["binary_hashes"].add(f[h_k])
            for mac_k in ("mac", "src_mac"):
                if isinstance(f.get(mac_k), str) and f[mac_k]:
                    dims["macs"].add(f[mac_k])
            for ip_k in ("src_ip", "dst_ip", "host_ip", "gateway_ip", "vpn_ip", "tailscale_ip", "outer_dst_ip"):
                ip_v = f.get(ip_k, "")
                if isinstance(ip_v, str) and ip_v and ip_v not in fixed_ips:
                    dims["ips"].add(ip_v)
            for p_k in ("src_port", "dst_port", "bind_port", "outer_src_port"):
                pv = f.get(p_k, 0)
                if isinstance(pv, int) and pv > 0:
                    dims["ports"].add(pv)
    return dims


def verify_variant_b_randomization(seed: int = 42) -> Dict[str, Any]:
    """Prove Variant B is deterministic and randomizes all 13 required dimensions."""
    corp_a = generate_corpus(seed=seed, variant="A")
    corp_b1 = generate_corpus(seed=seed, variant="B")
    corp_b1_rep = generate_corpus(seed=seed, variant="B")
    corp_b2 = generate_corpus(seed=seed + 1, variant="B")

    # Fast deterministic hash comparison across all 10 scenarios
    h_b1 = hashlib.sha256(json.dumps([s.to_dict() for s in corp_b1["all_scenarios"]], sort_keys=True).encode()).hexdigest()
    h_rep = hashlib.sha256(json.dumps([s.to_dict() for s in corp_b1_rep["all_scenarios"]], sort_keys=True).encode()).hexdigest()
    deterministic = h_b1 == h_rep

    sa = _collect_13_dimensions(corp_a)
    sb1 = _collect_13_dimensions(corp_b1)
    sb2 = _collect_13_dimensions(corp_b2)

    strict_ab_disjoint = {"ips", "macs", "domains", "pids", "uids", "cgroups", "inodes", "binary_hashes", "isns", "dcids", "timing_draws"}
    dimensions: Dict[str, Dict[str, Any]] = {}
    all_ok = deterministic
    for dim in sa:
        a_s, b1_s, b2_s = sa[dim], sb1[dim], sb2[dim]
        ab_ov = len(a_s & b1_s)
        b12_ov = len(b1_s & b2_s)
        ok = (len(b1_s) > 0) and (b1_s != a_s) and (b1_s != b2_s)
        if dim in strict_ab_disjoint:
            ok = ok and (ab_ov == 0)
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
        "all_13_dimensions_randomized": all_ok,
        "dimensions": dimensions,
    }


def save_bundle(corpus: Dict[str, Any], out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"network_wargame_seed{corpus['seed']}_variant{corpus['variant']}.json"
    payload = {
        "schema_version": corpus["schema_version"],
        "cycle": corpus["cycle"],
        "seed": corpus["seed"],
        "variant": corpus["variant"],
        "scenarios": [s.to_dict() for s in corpus["all_scenarios"]],
    }
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return out_path


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HearthWall Cycle 7 Pillar F (H11 & H12) 10-Scenario Full-Stack Network Wargame Generator (strictly inert)."
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed (default: 42)")
    parser.add_argument("--variant", type=str, choices=("A", "B"), default="A", help="A=Dev, B=Marker-Free Blind Holdout")
    parser.add_argument("--out", type=Path, default=None, help="Optional directory to write JSON trace bundle")
    parser.add_argument("--check-randomization", action="store_true", help="Verify determinism & all 13 Variant B randomization dimensions")
    args = parser.parse_args()

    t0 = time.perf_counter()
    corpus = generate_corpus(seed=args.seed, variant=args.variant)
    t_gen = time.perf_counter() - t0

    t1 = time.perf_counter()
    report = verify_corpus(corpus)
    t_ver = time.perf_counter() - t1

    bundle_path = str(save_bundle(corpus, args.out)) if args.out is not None else None
    rand_report = verify_variant_b_randomization(seed=args.seed) if args.check_randomization else None

    summary: Dict[str, Any] = {
        "seed": args.seed,
        "variant": args.variant,
        "gen_seconds": round(t_gen, 4),
        "verify_seconds": round(t_ver, 4),
        "total_scenarios": report["total_scenarios"],
        "campaigns": report["campaigns"],
        "clean_controls": report["clean_controls"],
        "total_events": report["total_events"],
        "total_wire_packets": report["total_wire_packets"],
        "quic_initials_decrypted": report["quic_initials_decrypted"],
        "tls_flows_parsed": report["tls_flows_parsed"],
        "dns_messages_parsed": report["dns_messages_parsed"],
        "hostile_dns_caught": report["hostile_dns_caught"],
        "ssh_streams_parsed": report["ssh_streams_parsed"],
        "pillars_covered": report["pillars_covered"],
        "variant_b_marker_hits": report["variant_b_marker_hits"],
        "verification_ok": report["ok"],
        "bundle_path": bundle_path,
        "errors": report["errors"][:15],
    }
    if rand_report is not None:
        summary["randomization_audit"] = rand_report

    print(json.dumps(summary, indent=2))
    ok = report["ok"] and (rand_report["all_13_dimensions_randomized"] if rand_report is not None else True)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
