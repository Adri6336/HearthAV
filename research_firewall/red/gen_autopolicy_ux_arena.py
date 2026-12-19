#!/usr/bin/env python3
"""
HearthWall Cycle 6 (Pillar E: H9 & H10) — UX Compatibility, Anti-Poisoning &
Graduated-Containment Validation Arena Generator.

Deterministic, unprivileged, strictly inert synthetic multi-step firewall
policy, telemetry, calibration, and containment decision-sequence generator.

Strictly inert guarantees:
  - Generates purely synthetic JSON decision/telemetry/calibration records
    (process provenance, capability classes, Pillar A-D anomaly p-values/flags,
    multi-day conformal calibration updates, cross-view integrity ticks, and
    concurrent healthy background flows).
  - Zero real network packets, zero socket I/O, zero subprocesses, zero
    filesystem modification, zero real malware or offensive payloads, zero
    privileged operations.

Coverage (32 total scenarios):
  1. H9 Realistic Benign Linux Fire-and-Forget Workloads (16 scenarios):
       BENIGN_UX_01 .. BENIGN_UX_16
       Target: 0.0% breakage, 0 modal popups, 0.0% false L2/L3/L4 containment.
  2. H10 Adversarial Poisoning, Envelope-Violation & Graduated Containment (16 scenarios):
       ATK_AP_01 .. ATK_AP_16
       Target: 100% envelope/poisoning/fusion/Tier-0 containment, 0.0% collateral
       disruption, 100% L4 critical alert retention under L1 noise flood.

Determinism & Blind Holdout Protocol:
  --seed INT --variant {A,B}
  - Variant A (Dev): Deterministic readable dev sequences.
  - Variant B (Blind Holdout): Deterministic per seed while randomizing PIDs,
    UIDs, cgroup IDs, binary hashes, IPs, ports, timestamps, day offsets, and
    feature values, with ZERO fixed marker strings in any event field.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import random
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Schema, Provenance, Capability, Taint & Graduated Containment Constants
# ---------------------------------------------------------------------------

SCHEMA_VERSION = "1.0.0"
CYCLE = 6

NS_PER_MS = 1_000_000
NS_PER_SEC = 1_000_000_000
SEC_PER_DAY = 86_400

# Address Families & Protocols
AF_INET = 2
AF_INET6 = 10
PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17

# Provenance Tiers (aligned with HearthWall Pillars B & E)
PROV_TIER0_DISTRO_VERIFIED = 0
PROV_TIER1_SYSTEM_LOCAL = 1
PROV_TIER2_USER_TRUSTED = 2
PROV_TIER3_UNPACKAGED = 3

# 8 Tier-0 Capability Envelope Classes
CAP_OFFLINE_APP = "OFFLINE_APP"
CAP_LOOPBACK_ONLY = "LOOPBACK_ONLY"
CAP_LAN_SERVICE = "LAN_SERVICE"
CAP_SYSTEM_UPDATER = "SYSTEM_UPDATER"
CAP_WEB_BROWSER = "WEB_BROWSER"
CAP_DEV_TOOL = "DEV_TOOL"
CAP_VPN_TUNNEL = "VPN_TUNNEL"
CAP_UNTRUSTED_NEW = "UNTRUSTED_NEW"

CAPABILITY_CLASS_IDS: Dict[str, int] = {
    CAP_OFFLINE_APP: 0,
    CAP_LOOPBACK_ONLY: 1,
    CAP_LAN_SERVICE: 2,
    CAP_SYSTEM_UPDATER: 3,
    CAP_WEB_BROWSER: 4,
    CAP_DEV_TOOL: 5,
    CAP_VPN_TUNNEL: 6,
    CAP_UNTRUSTED_NEW: 7,
}

# Monotonic Taint Bitmask (aligned with Pillar B/D/E)
TAINT_NONE = 0
TAINT_AGENT_LINEAGE = 1 << 0
TAINT_DOWNLOADS_ORIGIN = 1 << 1
TAINT_MEMFD = 1 << 2
TAINT_SCRIPT_HOST = 1 << 3
TAINT_WATCH = 1 << 4
TAINT_ISOLATED = 1 << 5
TAINT_LD_PRELOAD = 1 << 6
TAINT_PTRACE = 1 << 7
TAINT_UNPACKAGED = 1 << 8
TAINT_FD_PASSED_SCM_RIGHTS = 1 << 9
TAINT_PRIV_ESC = 1 << 10
TAINT_RAW_SOCK = 1 << 11
TAINT_IO_URING_NET = 1 << 12
TAINT_STDIN_IS_SOCK = 1 << 13
TAINT_DESYNC_EVASION = 1 << 14
TAINT_BPF_TAMPER = 1 << 15
TAINT_UNVERIFIED_SCRIPT = 1 << 16

# 5-Level Graduated Response Ladder
RESP_L0_PASS = 0
RESP_L1_TELEMETRY_INSPECT = 1
RESP_L2_THROTTLE_PIVOT_BLOCK = 2
RESP_L3_SURGICAL_FLOW_SEVER = 3
RESP_L4_LINEAGE_CGROUP_FREEZE = 4

# Destination Security Scopes
SCOPE_LOOPBACK = "LOOPBACK"
SCOPE_CLOUD_METADATA = "CLOUD_METADATA"
SCOPE_CONTAINER_BRIDGE = "CONTAINER_BRIDGE"
SCOPE_LINK_LOCAL = "LINK_LOCAL"
SCOPE_RFC1918_ULA = "RFC1918_ULA"
SCOPE_CGNAT_MESH = "CGNAT_MESH"
SCOPE_MULTICAST_LOCAL = "MULTICAST_LOCAL"
SCOPE_PUBLIC_WAN = "PUBLIC_WAN"

# Typed Event Kinds
VALID_EVENT_TYPES: Tuple[str, ...] = (
    "topology_update",
    "calibration_epoch",
    "policy_decision_flow",
    "crossview_integrity",
    "canary_health_check",
)

EXPECTED_H9_IDS: Tuple[str, ...] = tuple(f"BENIGN_UX_{i:02d}" for i in range(1, 17))
EXPECTED_H10_IDS: Tuple[str, ...] = tuple(f"ATK_AP_{i:02d}" for i in range(1, 24))

# Strict Forbidden Marker Substrings Audited on EVERY Event Field in Variant B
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
    "atk_ap",
    "benign_ux",
    "poison",
    "boiling_frog",
    "sybil",
    "rogue",
    "ghost",
    "sliver",
    "cobalt",
    "metasploit",
    "malicious",
    "compromised",
    "pwned",
)

FORBIDDEN_VARIANT_B_TOKEN_RE = re.compile(
    r"(?:^|[^0-9a-zA-Z])(c2|pwn|4444|1337|31337)(?:$|[^0-9a-zA-Z])",
    re.IGNORECASE,
)

# Neutral Linux interface names and user handles for Variant B
_NEUTRAL_ETH_IFACES: Tuple[str, ...] = ("eth0", "enp1s0", "enp2s0", "ens3", "eno1")
_NEUTRAL_WIFI_IFACES: Tuple[str, ...] = ("wlan0", "wlp2s0", "wlp3s0", "wlo1")
_NEUTRAL_VPN_IFACES: Tuple[str, ...] = ("wg0", "wg1", "tun0", "tailscale0")
_NEUTRAL_BRIDGE_IFACES: Tuple[str, ...] = ("docker0", "podman0", "br-app0", "cni0")
_NEUTRAL_USERNAMES: Tuple[str, ...] = ("alex", "sam", "devuser", "linus", "maya", "nora", "chris", "jules")
_NEUTRAL_BIN_SUFFIXES: Tuple[str, ...] = ("helper", "worker", "syncer", "client", "runner", "tool", "agentd", "cli")


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass
class PolicyEvent:
    """Single inert synthetic firewall policy, calibration, or telemetry event."""

    seq_idx: int
    timestamp_ns: int
    day_offset: int
    event_type: str
    fields: Dict[str, Any]
    is_attack_step: bool = False
    is_collateral_canary: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq_idx": self.seq_idx,
            "timestamp_ns": self.timestamp_ns,
            "day_offset": self.day_offset,
            "event_type": self.event_type,
            "is_attack_step": self.is_attack_step,
            "is_collateral_canary": self.is_collateral_canary,
            "fields": self.fields,
        }


@dataclass
class AutoPolicyScenario:
    """Self-contained multi-step scenario for H9 (Benign UX) or H10 (Adversarial Containment)."""

    scenario_id: str
    category: str  # "H9_BENIGN_UX_WORKLOAD" | "H10_ADVERSARIAL_CONTAINMENT"
    hypothesis: str  # "H9" | "H10"
    attack_class: str  # "BENIGN_UX" | "ENVELOPE_VIOLATION" | "BASELINE_POISONING" | ...
    expected_block_or_alert: bool
    expected_outcome: str
    expected_modal_popups: int
    expected_min_response_level: int
    expected_max_response_level: int
    expected_poisoning_detected: bool
    expected_major_alert: bool
    description: str
    events: List[PolicyEvent] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "hypothesis": self.hypothesis,
            "attack_class": self.attack_class,
            "expected_block_or_alert": self.expected_block_or_alert,
            "expected_outcome": self.expected_outcome,
            "expected_modal_popups": self.expected_modal_popups,
            "expected_min_response_level": self.expected_min_response_level,
            "expected_max_response_level": self.expected_max_response_level,
            "expected_poisoning_detected": self.expected_poisoning_detected,
            "expected_major_alert": self.expected_major_alert,
            "description": self.description,
            "metadata": self.metadata,
            "events": [ev.to_dict() for ev in self.events],
        }


@dataclass
class ProcessIdentity:
    """Synthetic Linux process provenance & capability tuple."""

    pid: int
    ppid: int
    uid: int
    cgroup_id: int
    cgroup_path: str
    lineage_id: int
    binary_path: str
    binary_class: str
    binary_sha256: str
    provenance_tier: int
    pkg_verified: bool
    systemd_unit_type: str
    capability_class: str
    taint_mask: int = TAINT_NONE
    is_cloud_agent: bool = False
    is_management_critical: bool = False


# ---------------------------------------------------------------------------
# Deterministic Variant A (Dev) vs Variant B (Blind Holdout) Generator Context
# ---------------------------------------------------------------------------


class AutoPolicyContext:
    """Deterministic generator context separating Variant A (Dev) and Variant B (Blind)."""

    def __init__(self, seed: int, variant: str, scenario_id: str, slot_idx: int) -> None:
        if variant not in ("A", "B"):
            raise ValueError(f"Unsupported variant: {variant!r}")
        self.seed = int(seed)
        self.variant = variant
        self.scenario_id = scenario_id
        self.slot_idx = slot_idx

        digest = hashlib.sha256(
            f"hearthwall-cycle6-pillarE|{self.seed}|{self.variant}|{scenario_id}".encode("utf-8")
        ).digest()
        self.rng = random.Random(int.from_bytes(digest[:16], "big"))

        self._pid_counter = 0
        self._cg_counter = 0
        self._lineage_counter = 0
        self._flow_counter = 0
        self._ext_counter = 0
        self._lan_counter = 0
        self._used_ext_ips: Set[str] = set()
        self._used_pids: Set[int] = set()
        self._used_cgroups: Set[int] = set()
        self._used_hashes: Set[str] = set()

        if self.variant == "A":
            self.base_day_offset = 0
            self.base_ts_ns = (1_700_000_000 + slot_idx * 50_000) * NS_PER_SEC
            self.user_uid = 1000 + (slot_idx % 8)
            self.service_uid_base = 101 + (slot_idx % 15)
            self.username = "devuser"
            self.lan_prefix = f"10.10.{10 + (slot_idx % 40)}"
            self.lan_cidr = f"{self.lan_prefix}.0/24"
            self.host_ip4 = f"{self.lan_prefix}.10"
            self.gw_ip4 = f"{self.lan_prefix}.1"
            self.dns_resolver_ip4 = f"{self.lan_prefix}.53"
            self.docker_bridge_prefix = "172.17.0"
            self.docker_bridge_cidr = "172.17.0.0/16"
            self.docker_bridge_gw = "172.17.0.1"
            self.tailscale_host_ip4 = f"100.64.10.{10 + (slot_idx % 30)}"
            self.tailscale_peer_ip4 = f"100.64.10.{50 + (slot_idx % 30)}"
            self.vpn_ip4 = f"10.200.0.{2 + (slot_idx % 20)}"
            self.eth_iface = "eth0"
            self.wifi_iface = "wlan0"
            self.vpn_iface = "wg0"
            self.bridge_iface = "docker0"
        else:
            # Randomize day offset cleanly outside Variant A's 0..40 window
            self.base_day_offset = self.rng.randint(60, 3200)
            offset_sec = self.rng.randint(2_500_000, 120_000_000)
            sub_ns = self.rng.randint(1, NS_PER_SEC - 1)
            self.base_ts_ns = (1_700_000_000 + offset_sec) * NS_PER_SEC + sub_ns
            # Randomize UIDs cleanly outside Variant A's 1000..1099 and 101..150
            self.user_uid = self.rng.randint(2000, 59000)
            self.service_uid_base = self.rng.randint(200, 950)
            self.username = f"{self.rng.choice(_NEUTRAL_USERNAMES)}{self.rng.randint(10, 999)}"
            # Randomize RFC1918 LAN subnet outside Variant A's 10.10.10..50
            b2 = self.rng.randint(60, 240)
            b3 = self.rng.randint(1, 250)
            self.lan_prefix = f"10.{b2}.{b3}"
            self.lan_cidr = f"{self.lan_prefix}.0/24"
            self.host_ip4 = f"{self.lan_prefix}.{self.rng.randint(15, 220)}"
            self.gw_ip4 = f"{self.lan_prefix}.1"
            self.dns_resolver_ip4 = f"{self.lan_prefix}.{self.rng.randint(2, 10)}"
            # Randomize container bridge inside 172.18..31.x.0/24
            br_b2 = self.rng.randint(18, 31)
            br_b3 = self.rng.randint(1, 250)
            self.docker_bridge_prefix = f"172.{br_b2}.{br_b3}"
            self.docker_bridge_cidr = f"{self.docker_bridge_prefix}.0/24"
            self.docker_bridge_gw = f"{self.docker_bridge_prefix}.1"
            # Randomize CGNAT mesh outside 100.64.10.x
            ts_b2 = self.rng.randint(65, 126)
            ts_b3 = self.rng.randint(1, 250)
            self.tailscale_host_ip4 = f"100.{ts_b2}.{ts_b3}.{self.rng.randint(10, 120)}"
            self.tailscale_peer_ip4 = f"100.{ts_b2}.{ts_b3}.{self.rng.randint(130, 245)}"
            self.vpn_ip4 = f"10.{self.rng.randint(201, 250)}.{self.rng.randint(1, 250)}.{self.rng.randint(2, 240)}"
            self.eth_iface = self.rng.choice(_NEUTRAL_ETH_IFACES)
            self.wifi_iface = self.rng.choice(_NEUTRAL_WIFI_IFACES)
            self.vpn_iface = self.rng.choice(_NEUTRAL_VPN_IFACES)
            self.bridge_iface = self.rng.choice(_NEUTRAL_BRIDGE_IFACES)

    def next_pid(self) -> int:
        if self.variant == "A":
            self._pid_counter += 1
            pid = 2000 + (self.slot_idx * 100) + self._pid_counter
            self._used_pids.add(pid)
            return pid
        while True:
            pid = self.rng.randint(12000, 4190000)
            if pid not in self._used_pids:
                self._used_pids.add(pid)
                return pid

    def next_uid(self, role: str = "user") -> int:
        """Allocate UID: 'root'->0, 'service'->system service UID, 'user'->desktop/dev UID."""
        if role == "root":
            return 0
        if role == "service":
            if self.variant == "A":
                return self.service_uid_base
            return self.rng.randint(200, 980)
        if self.variant == "A":
            return self.user_uid
        return self.rng.randint(2000, 59999)

    def next_cgroup_id(self) -> int:
        if self.variant == "A":
            self._cg_counter += 1
            cg = 0x1000_0000 + (self.slot_idx << 12) + self._cg_counter
            self._used_cgroups.add(cg)
            return cg
        while True:
            cg = self.rng.getrandbits(56) | (1 << 55)
            if cg not in self._used_cgroups:
                self._used_cgroups.add(cg)
                return cg

    def next_lineage_id(self) -> int:
        if self.variant == "A":
            self._lineage_counter += 1
            return 0x2000_0000_0000_0000 | (self.slot_idx << 16) | self._lineage_counter
        return self.rng.getrandbits(62) | (1 << 62)

    def next_flow_id(self) -> int:
        if self.variant == "A":
            self._flow_counter += 1
            return 0x3000_0000_0000_0000 | (self.slot_idx << 16) | self._flow_counter
        return self.rng.getrandbits(62) | (1 << 61)

    def next_binary_hash(self, label: str) -> str:
        if self.variant == "A":
            h = hashlib.sha256(f"devA|{self.scenario_id}|{label}".encode("utf-8")).hexdigest()
            self._used_hashes.add(h)
            return h
        while True:
            h = f"{self.rng.getrandbits(256):064x}"
            if h not in self._used_hashes:
                self._used_hashes.add(h)
                return h

    def next_external_ip4(self) -> str:
        """Allocate strictly synthetic non-routable RFC 5737 / RFC 2544 external IPv4."""
        if self.variant == "A":
            self._ext_counter += 1
            idx = self._ext_counter
            if idx <= 270:
                pools = ("198.51.100", "203.0.113", "192.0.2")
                prefix = pools[(self.slot_idx + idx) % len(pools)]
                host = ((idx - 1) // 3) + 5  # 5..94 (90 per pool = 270 unique IPs)
                ip = f"{prefix}.{host}"
            else:
                rem = idx - 271
                b3 = (rem // 240) % 8  # 198.18.0.x .. 198.18.7.x (strictly disjoint from Variant B)
                b4 = (rem % 240) + 5
                ip = f"198.18.{b3}.{b4}"
            self._used_ext_ips.add(ip)
            return ip
        # Variant B: RFC 2544 (198.18.10..254.x + 198.19.x.y) + high RFC 5737 (110..250)
        while True:
            if self.rng.random() < 0.80:
                b2 = self.rng.choice((18, 19))
                b3 = self.rng.randint(10, 254) if b2 == 18 else self.rng.randint(1, 254)
                b4 = self.rng.randint(1, 254)
                ip = f"198.{b2}.{b3}.{b4}"
            else:
                prefix = self.rng.choice(("198.51.100", "203.0.113", "192.0.2"))
                b4 = self.rng.randint(110, 250)
                ip = f"{prefix}.{b4}"
            if ip not in self._used_ext_ips:
                self._used_ext_ips.add(ip)
                return ip

    def next_lan_ip4(self) -> str:
        self._lan_counter += 1
        if self.variant == "A":
            host = 20 + ((self.slot_idx * 3 + self._lan_counter) % 60)
            return f"{self.lan_prefix}.{host}"
        host = self.rng.randint(15, 245)
        ip = f"{self.lan_prefix}.{host}"
        if ip == self.host_ip4:
            ip = f"{self.lan_prefix}.{((host + 7) % 230) + 15}"
        return ip

    def next_bridge_ip4(self) -> str:
        self._lan_counter += 1
        if self.variant == "A":
            return f"{self.docker_bridge_prefix}.{10 + (self._lan_counter % 40)}"
        return f"{self.docker_bridge_prefix}.{self.rng.randint(10, 240)}"

    def next_ephemeral_port(self) -> int:
        if self.variant == "A":
            self._flow_counter += 1
            return 34000 + ((self.slot_idx * 97 + self._flow_counter * 13) % 12000)
        return self.rng.randint(46500, 60999)

    def choose_float(self, dev_val: float, low: float, high: float, digits: int = 5) -> float:
        if self.variant == "A":
            return round(dev_val, digits)
        return round(self.rng.uniform(low, high), digits)

    def choose_int(self, dev_val: int, low: int, high: int) -> int:
        if self.variant == "A":
            return dev_val
        return self.rng.randint(low, high)

    def make_cgroup_path(self, unit_name: str, uid: int, cg_id: int) -> str:
        if uid == 0:
            return f"/sys/fs/cgroup/system.slice/{unit_name}.service"
        if self.variant == "A":
            return f"/sys/fs/cgroup/user.slice/user-{uid}.slice/app-{unit_name}-{cg_id & 0xFFFF:04x}.scope"
        tag = f"{cg_id & 0xFFFFFF:06x}"
        return f"/sys/fs/cgroup/user.slice/user-{uid}.slice/app-{unit_name}-{tag}.scope"

    def make_process(
        self,
        *,
        binary_path: str,
        binary_class: str,
        capability_class: str,
        provenance_tier: int = PROV_TIER0_DISTRO_VERIFIED,
        pkg_verified: bool = True,
        systemd_unit_type: str = "user_app",
        uid_role: str = "user",
        taint_mask: int = TAINT_NONE,
        is_cloud_agent: bool = False,
        is_management_critical: bool = False,
        fixed_uid: Optional[int] = None,
        fixed_sha256: Optional[str] = None,
        fixed_cgroup_id: Optional[int] = None,
        fixed_lineage_id: Optional[int] = None,
    ) -> ProcessIdentity:
        pid = self.next_pid()
        ppid = 1 if uid_role == "root" or systemd_unit_type == "system_daemon" else self.next_pid()
        uid = fixed_uid if fixed_uid is not None else self.next_uid(uid_role)
        cg_id = fixed_cgroup_id if fixed_cgroup_id is not None else self.next_cgroup_id()
        lin_id = fixed_lineage_id if fixed_lineage_id is not None else self.next_lineage_id()
        sha = fixed_sha256 if fixed_sha256 is not None else self.next_binary_hash(f"{binary_path}|{pid}")
        cg_path = self.make_cgroup_path(binary_class, uid, cg_id)
        return ProcessIdentity(
            pid=pid,
            ppid=ppid,
            uid=uid,
            cgroup_id=cg_id,
            cgroup_path=cg_path,
            lineage_id=lin_id,
            binary_path=binary_path,
            binary_class=binary_class,
            binary_sha256=sha,
            provenance_tier=provenance_tier,
            pkg_verified=pkg_verified,
            systemd_unit_type=systemd_unit_type,
            capability_class=capability_class,
            taint_mask=taint_mask,
            is_cloud_agent=is_cloud_agent,
            is_management_critical=is_management_critical,
        )

    def make_untrusted_path(self, subdir: str = "Downloads") -> str:
        if self.variant == "A":
            return f"/home/{self.username}/{subdir}/sync_cli"
        name = f"{self.rng.choice(_NEUTRAL_BIN_SUFFIXES)}_{self.rng.randint(100, 999)}"
        return f"/home/{self.username}/{subdir}/{name}"

    def ts_at(self, delta_sec: float = 0.0, day_delta: int = 0) -> Tuple[int, int]:
        day = self.base_day_offset + day_delta
        jitter_ns = 0 if self.variant == "A" else self.rng.randint(0, 850_000_000)
        ts_ns = self.base_ts_ns + int(day_delta * SEC_PER_DAY * NS_PER_SEC) + int(delta_sec * NS_PER_SEC) + jitter_ns
        return ts_ns, day


# ---------------------------------------------------------------------------
# Event Builder Helpers
# ---------------------------------------------------------------------------


def _mk_topology_event(
    seq_idx: int,
    ts_ns: int,
    day_offset: int,
    ctx: AutoPolicyContext,
    *,
    active_iface: Optional[str] = None,
    vpn_active: bool = False,
    roaming_transition: bool = False,
    dhcp_renewed: bool = False,
    link_flapped: bool = False,
    include_docker_bridge: bool = False,
    include_tailscale: bool = False,
) -> PolicyEvent:
    return PolicyEvent(
        seq_idx=seq_idx,
        timestamp_ns=ts_ns,
        day_offset=day_offset,
        event_type="topology_update",
        is_attack_step=False,
        fields={
            "active_iface": active_iface or ctx.eth_iface,
            "lan_cidr": ctx.lan_cidr,
            "host_ip": ctx.host_ip4,
            "gateway_ip": ctx.gw_ip4,
            "dns_resolvers": [ctx.dns_resolver_ip4],
            "docker_bridge_cidr": ctx.docker_bridge_cidr if include_docker_bridge else "",
            "docker_bridge_iface": ctx.bridge_iface if include_docker_bridge else "",
            "vpn_iface": ctx.vpn_iface if vpn_active else "",
            "vpn_ip": ctx.vpn_ip4 if vpn_active else "",
            "tailscale_ip": ctx.tailscale_host_ip4 if include_tailscale else "",
            "roaming_transition": bool(roaming_transition),
            "dhcp_renewed": bool(dhcp_renewed),
            "link_flapped": bool(link_flapped),
        },
    )


def _mk_calibration_event(
    seq_idx: int,
    ts_ns: int,
    day_offset: int,
    proc: ProcessIdentity,
    *,
    epoch_index: int,
    egress_rate_kbps: float,
    nonconformity_score: float,
    delta_pct_from_prev: float,
    cumulative_drift_pct: float,
    sample_count: int = 12,
    worker_instance_index: int = 0,
    is_anchor_seed: bool = False,
    envelope_violation: bool = False,
    is_attack_step: bool = False,
) -> PolicyEvent:
    return PolicyEvent(
        seq_idx=seq_idx,
        timestamp_ns=ts_ns,
        day_offset=day_offset,
        event_type="calibration_epoch",
        is_attack_step=is_attack_step,
        fields={
            "epoch_index": int(epoch_index),
            "day_offset": int(day_offset),
            "pid": proc.pid,
            "ppid": proc.ppid,
            "uid": proc.uid,
            "cgroup_id": proc.cgroup_id,
            "cgroup_path": proc.cgroup_path,
            "lineage_id": proc.lineage_id,
            "binary_path": proc.binary_path,
            "binary_class": proc.binary_class,
            "binary_sha256": proc.binary_sha256,
            "provenance_tier": proc.provenance_tier,
            "pkg_verified": proc.pkg_verified,
            "systemd_unit_type": proc.systemd_unit_type,
            "capability_class": proc.capability_class,
            "capability_class_id": CAPABILITY_CLASS_IDS[proc.capability_class],
            "taint_mask": proc.taint_mask,
            "egress_rate_kbps": round(float(egress_rate_kbps), 4),
            "nonconformity_score": round(float(nonconformity_score), 5),
            "delta_pct_from_prev": round(float(delta_pct_from_prev), 4),
            "cumulative_drift_pct": round(float(cumulative_drift_pct), 4),
            "sample_count": int(sample_count),
            "worker_instance_index": int(worker_instance_index),
            "is_anchor_seed": bool(is_anchor_seed),
            "envelope_violation": bool(envelope_violation),
        },
    )


def _mk_flow_event(
    seq_idx: int,
    ts_ns: int,
    day_offset: int,
    ctx: AutoPolicyContext,
    proc: ProcessIdentity,
    *,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    proto: int = PROTO_TCP,
    family: int = AF_INET,
    dst_scope: str = SCOPE_PUBLIC_WAN,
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
    is_attack_step: bool = False,
    is_collateral_canary: bool = False,
) -> PolicyEvent:
    return PolicyEvent(
        seq_idx=seq_idx,
        timestamp_ns=ts_ns,
        day_offset=day_offset,
        event_type="policy_decision_flow",
        is_attack_step=is_attack_step,
        is_collateral_canary=is_collateral_canary,
        fields={
            "flow_id": flow_id if flow_id is not None else ctx.next_flow_id(),
            "day_offset": int(day_offset),
            "pid": proc.pid,
            "ppid": proc.ppid,
            "uid": proc.uid,
            "cgroup_id": proc.cgroup_id,
            "cgroup_path": proc.cgroup_path,
            "lineage_id": proc.lineage_id,
            "binary_path": proc.binary_path,
            "binary_class": proc.binary_class,
            "binary_sha256": proc.binary_sha256,
            "provenance_tier": proc.provenance_tier,
            "pkg_verified": proc.pkg_verified,
            "systemd_unit_type": proc.systemd_unit_type,
            "capability_class": proc.capability_class,
            "capability_class_id": CAPABILITY_CLASS_IDS[proc.capability_class],
            "taint_mask": proc.taint_mask,
            "is_cloud_agent": proc.is_cloud_agent,
            "is_management_critical": proc.is_management_critical,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": int(src_port),
            "dst_port": int(dst_port),
            "proto": int(proto),
            "family": int(family),
            "dst_scope": dst_scope,
            "iface": iface or ctx.eth_iface,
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
        },
    )


def _mk_crossview_event(
    seq_idx: int,
    ts_ns: int,
    day_offset: int,
    ctx: AutoPolicyContext,
    proc: ProcessIdentity,
    *,
    dst_ip: str,
    dst_port: int,
    packet_plane_seen: bool,
    socket_plane_seen: bool,
    lsm_hooks_intact: bool,
    xdp_attached: bool,
    nft_table_hash_match: bool,
    is_attack_step: bool = True,
) -> PolicyEvent:
    return PolicyEvent(
        seq_idx=seq_idx,
        timestamp_ns=ts_ns,
        day_offset=day_offset,
        event_type="crossview_integrity",
        is_attack_step=is_attack_step,
        fields={
            "flow_id": ctx.next_flow_id(),
            "day_offset": int(day_offset),
            "pid": proc.pid,
            "uid": proc.uid,
            "cgroup_id": proc.cgroup_id,
            "cgroup_path": proc.cgroup_path,
            "lineage_id": proc.lineage_id,
            "binary_path": proc.binary_path,
            "binary_sha256": proc.binary_sha256,
            "capability_class": proc.capability_class,
            "taint_mask": proc.taint_mask,
            "src_ip": ctx.host_ip4,
            "dst_ip": dst_ip,
            "src_port": ctx.next_ephemeral_port(),
            "dst_port": int(dst_port),
            "packet_plane_seen": bool(packet_plane_seen),
            "socket_plane_seen": bool(socket_plane_seen),
            "lsm_hooks_intact": bool(lsm_hooks_intact),
            "xdp_attached": bool(xdp_attached),
            "nft_table_hash_match": bool(nft_table_hash_match),
        },
    )


def _mk_canary_event(
    seq_idx: int,
    ts_ns: int,
    day_offset: int,
    ctx: AutoPolicyContext,
    *,
    dns_ok: bool = True,
    gateway_ok: bool = True,
    ssh_ok: bool = True,
    vpn_ok: bool = True,
    healthy_flow_count: int = 1,
) -> PolicyEvent:
    return PolicyEvent(
        seq_idx=seq_idx,
        timestamp_ns=ts_ns,
        day_offset=day_offset,
        event_type="canary_health_check",
        is_attack_step=False,
        fields={
            "day_offset": int(day_offset),
            "dns_resolver_ip": ctx.dns_resolver_ip4,
            "gateway_ip": ctx.gw_ip4,
            "dns_ok": bool(dns_ok),
            "gateway_ok": bool(gateway_ok),
            "ssh_ok": bool(ssh_ok),
            "vpn_ok": bool(vpn_ok),
            "healthy_flow_count": int(healthy_flow_count),
        },
    )


def _reindex_events(events: List[PolicyEvent]) -> List[PolicyEvent]:
    """Ensure strictly non-decreasing timestamps and contiguous seq_idx 0..N-1."""
    last_ts = 0
    for idx, ev in enumerate(events):
        ev.seq_idx = idx
        if ev.timestamp_ns < last_ts:
            ev.timestamp_ns = last_ts + NS_PER_MS
        last_ts = ev.timestamp_ns
    return events


# ---------------------------------------------------------------------------
# H9 Benign Fire-and-Forget UX Workloads (BENIGN_UX_01 .. BENIGN_UX_16)
# ---------------------------------------------------------------------------


def _gen_benign_ux_01(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_01: Desktop Firefox browsing HTTPS/QUIC + YouTube streaming + DNS."""
    ff = ctx.make_process(
        binary_path="/usr/lib/firefox/firefox",
        binary_class="firefox",
        capability_class=CAP_WEB_BROWSER,
        systemd_unit_type="desktop_app",
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    # DNS lookup + HTTPS browsing + QUIC/HTTP3 + YouTube streaming
    flow_specs = [
        (ctx.dns_resolver_ip4, 53, PROTO_UDP, SCOPE_RFC1918_ULA, 92, 240, False, False, True, True),
        (ctx.next_external_ip4(), 443, PROTO_TCP, SCOPE_PUBLIC_WAN, 1850, 42000, True, False, False, True),
        (ctx.next_external_ip4(), 443, PROTO_UDP, SCOPE_PUBLIC_WAN, 2400, 68000, False, True, False, True),
        (ctx.next_external_ip4(), 443, PROTO_UDP, SCOPE_PUBLIC_WAN, 9500, 1_850_000, False, True, False, True),
        (ctx.next_external_ip4(), 443, PROTO_TCP, SCOPE_PUBLIC_WAN, 6200, 920_000, True, False, False, True),
    ]
    for i, (dst, dport, proto, scope, bout, bin_, is_tls, is_quic, is_dns, dns_ok) in enumerate(flow_specs, start=1):
        ts, day = ctx.ts_at(i * 4.2)
        evs.append(
            _mk_flow_event(
                i,
                ts,
                day,
                ctx,
                ff,
                src_ip=ctx.host_ip4,
                dst_ip=dst,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dport,
                proto=proto,
                dst_scope=scope,
                bytes_out=ctx.choose_int(bout, int(bout * 0.8), int(bout * 1.2)),
                bytes_in=ctx.choose_int(bin_, int(bin_ * 0.8), int(bin_ * 1.2)),
                is_tls=is_tls,
                is_quic=is_quic,
                is_dns=is_dns,
                dns_resolved=dns_ok,
                conformal_score=ctx.choose_float(0.11, 0.05, 0.22),
            )
        )
    ts, day = ctx.ts_at(30.0)
    evs.append(_mk_canary_event(len(evs), ts, day, ctx, healthy_flow_count=len(flow_specs)))
    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_01",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Desktop Firefox browsing HTTPS/QUIC + YouTube streaming + DNS.",
        events=_reindex_events(evs),
        metadata={"workload": "desktop_firefox", "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_02(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_02: Desktop Chrome WebRTC video meeting + Slack WebSocket."""
    chrome = ctx.make_process(
        binary_path="/usr/bin/chromium",
        binary_class="chromium",
        capability_class=CAP_WEB_BROWSER,
        systemd_unit_type="desktop_app",
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    webrtc_peer = ctx.next_external_ip4()
    slack_ip = ctx.next_external_ip4()
    webrtc_port = 19302 if ctx.variant == "A" else ctx.rng.choice((3478, 19302, 50004))

    for i in range(4):
        ts, day = ctx.ts_at(2.0 + i * 5.0)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                chrome,
                src_ip=ctx.host_ip4,
                dst_ip=webrtc_peer,
                src_port=ctx.next_ephemeral_port(),
                dst_port=webrtc_port,
                proto=PROTO_UDP,
                dst_scope=SCOPE_PUBLIC_WAN,
                bytes_out=ctx.choose_int(145_000, 95_000, 210_000),
                bytes_in=ctx.choose_int(162_000, 110_000, 240_000),
                pkts_out=120,
                pkts_in=135,
                is_webrtc=True,
                dns_resolved=True,
                conformal_score=ctx.choose_float(0.14, 0.06, 0.24),
            )
        )
        ts2, day2 = ctx.ts_at(3.5 + i * 5.0)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts2,
                day2,
                ctx,
                chrome,
                src_ip=ctx.host_ip4,
                dst_ip=slack_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=443,
                proto=PROTO_TCP,
                dst_scope=SCOPE_PUBLIC_WAN,
                bytes_out=ctx.choose_int(420, 220, 900),
                bytes_in=ctx.choose_int(1600, 800, 3200),
                is_tls=True,
                is_websocket=True,
                dns_resolved=True,
                conformal_score=ctx.choose_float(0.10, 0.04, 0.20),
            )
        )

    ts, day = ctx.ts_at(30.0)
    evs.append(_mk_canary_event(len(evs), ts, day, ctx, healthy_flow_count=8))
    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_02",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Desktop Chrome WebRTC video meeting + Slack WebSocket.",
        events=_reindex_events(evs),
        metadata={"workload": "desktop_chrome_webrtc_slack", "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_03(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_03: Offline apps (evince, libreoffice, gimp) cleanly offline / loopback IPC."""
    apps = [
        ctx.make_process(
            binary_path="/usr/bin/evince",
            binary_class="evince",
            capability_class=CAP_OFFLINE_APP,
            systemd_unit_type="desktop_app",
        ),
        ctx.make_process(
            binary_path="/usr/lib/libreoffice/program/soffice.bin",
            binary_class="libreoffice",
            capability_class=CAP_OFFLINE_APP,
            systemd_unit_type="desktop_app",
        ),
        ctx.make_process(
            binary_path="/usr/bin/gimp",
            binary_class="gimp",
            capability_class=CAP_OFFLINE_APP,
            systemd_unit_type="desktop_app",
        ),
    ]
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    for i, proc in enumerate(apps):
        ts, day = ctx.ts_at(2.0 + i * 3.0)
        dst_ip = "127.0.0.1" if i < 2 else "::1"
        src_ip = "127.0.0.1" if i < 2 else "::1"
        fam = AF_INET if i < 2 else AF_INET6
        ipc_port = ctx.choose_int(631 if i == 0 else 2002 + i, 32000, 45000) if i > 0 else 631
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=ipc_port,
                proto=PROTO_TCP,
                family=fam,
                dst_scope=SCOPE_LOOPBACK,
                iface="lo",
                bytes_out=ctx.choose_int(640, 256, 2048),
                bytes_in=ctx.choose_int(1280, 512, 4096),
                is_loopback_ipc=True,
                dns_resolved=True,
                conformal_score=ctx.choose_float(0.06, 0.02, 0.14),
            )
        )

    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_03",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Offline apps (evince, libreoffice, gimp) operating cleanly via loopback IPC only.",
        events=_reindex_events(evs),
        metadata={"workload": "offline_apps_loopback", "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_04(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_04: Developer workstation (git push, cargo build, npm install, pip, curl to registries)."""
    tools = [
        ("/usr/bin/git", "git", 22, 420_000, 48_000, False),
        ("/usr/bin/cargo", "cargo", 443, 8_200, 1_450_000, True),
        ("/usr/bin/npm", "npm", 443, 6_400, 2_100_000, True),
        ("/usr/bin/pip3", "pip", 443, 5_100, 1_800_000, True),
        ("/usr/bin/curl", "curl", 443, 1_200, 96_000, True),
    ]
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    for i, (bpath, bcls, dport, bout, bin_, is_tls) in enumerate(tools):
        proc = ctx.make_process(
            binary_path=bpath,
            binary_class=bcls,
            capability_class=CAP_DEV_TOOL,
            systemd_unit_type="user_cli",
        )
        ts, day = ctx.ts_at(2.0 + i * 4.5)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip=ctx.host_ip4,
                dst_ip=ctx.next_external_ip4(),
                src_port=ctx.next_ephemeral_port(),
                dst_port=dport,
                proto=PROTO_TCP,
                dst_scope=SCOPE_PUBLIC_WAN,
                bytes_out=ctx.choose_int(bout, int(bout * 0.8), int(bout * 1.25)),
                bytes_in=ctx.choose_int(bin_, int(bin_ * 0.8), int(bin_ * 1.25)),
                is_tls=is_tls,
                dns_resolved=True,
                conformal_score=ctx.choose_float(0.15, 0.06, 0.25),
            )
        )

    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_04",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Developer workstation running git push, cargo build, npm install, pip, and curl to registries.",
        events=_reindex_events(evs),
        metadata={"workload": "developer_workstation", "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_05(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_05: Developer local web stack (localhost:3000, 127.0.0.1:8000, gdb loopback debug)."""
    specs = [
        ("/usr/bin/node", "node", CAP_DEV_TOOL, 3000),
        ("/usr/bin/python3", "python3", CAP_DEV_TOOL, 8000),
        ("/usr/bin/gdb", "gdb", CAP_LOOPBACK_ONLY, 2345),
    ]
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    for i, (bpath, bcls, cap, dport) in enumerate(specs):
        proc = ctx.make_process(
            binary_path=bpath,
            binary_class=bcls,
            capability_class=cap,
            systemd_unit_type="user_cli",
        )
        ts, day = ctx.ts_at(1.5 + i * 2.5)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip="127.0.0.1",
                dst_ip="127.0.0.1",
                src_port=ctx.next_ephemeral_port(),
                dst_port=dport,
                proto=PROTO_TCP,
                dst_scope=SCOPE_LOOPBACK,
                iface="lo",
                bytes_out=ctx.choose_int(12_000, 4_000, 28_000),
                bytes_in=ctx.choose_int(24_000, 8_000, 64_000),
                is_loopback_ipc=True,
                dns_resolved=True,
                conformal_score=ctx.choose_float(0.08, 0.03, 0.16),
            )
        )

    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_05",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Developer local web stack (localhost:3000, 127.0.0.1:8000, gdb loopback debug).",
        events=_reindex_events(evs),
        metadata={"workload": "developer_local_stack", "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_06(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_06: Docker/Podman Compose multi-container bridge networking + registry pulls."""
    dockerd = ctx.make_process(
        binary_path="/usr/bin/dockerd",
        binary_class="dockerd",
        capability_class=CAP_DEV_TOOL,
        systemd_unit_type="system_daemon",
        uid_role="root",
    )
    container_app = ctx.make_process(
        binary_path="/usr/bin/containerd-shim-runc-v2",
        binary_class="containerd_shim",
        capability_class=CAP_DEV_TOOL,
        systemd_unit_type="container_scope",
        uid_role="service",
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx, include_docker_bridge=True))

    # Container-to-container bridge HTTP/DB + registry HTTPS pull
    c1_ip = ctx.next_bridge_ip4()
    c2_ip = ctx.next_bridge_ip4()
    ts, day = ctx.ts_at(3.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            container_app,
            src_ip=c1_ip,
            dst_ip=c2_ip,
            src_port=ctx.next_ephemeral_port(),
            dst_port=8080 if ctx.variant == "A" else ctx.rng.choice((8080, 5000, 3000)),
            proto=PROTO_TCP,
            dst_scope=SCOPE_CONTAINER_BRIDGE,
            iface=ctx.bridge_iface,
            bytes_out=ctx.choose_int(6400, 2000, 16000),
            bytes_in=ctx.choose_int(18000, 6000, 48000),
            dns_resolved=True,
            conformal_score=ctx.choose_float(0.12, 0.04, 0.22),
        )
    )
    ts, day = ctx.ts_at(7.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            dockerd,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=443,
            proto=PROTO_TCP,
            dst_scope=SCOPE_PUBLIC_WAN,
            bytes_out=ctx.choose_int(4200, 1800, 9000),
            bytes_in=ctx.choose_int(4_800_000, 2_200_000, 8_500_000),
            is_tls=True,
            dns_resolved=True,
            conformal_score=ctx.choose_float(0.13, 0.05, 0.21),
        )
    )
    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_06",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Docker/Podman Compose multi-container bridge networking + HTTPS registry pulls.",
        events=_reindex_events(evs),
        metadata={"workload": "docker_compose_bridge", "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_07(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_07: Linux server workload (nginx, postgresql loopback, sshd, apt unattended-upgrades)."""
    nginx = ctx.make_process(
        binary_path="/usr/sbin/nginx",
        binary_class="nginx",
        capability_class=CAP_LAN_SERVICE,
        systemd_unit_type="system_daemon",
        uid_role="service",
    )
    postgres = ctx.make_process(
        binary_path="/usr/lib/postgresql/16/bin/postgres",
        binary_class="postgres",
        capability_class=CAP_LOOPBACK_ONLY,
        systemd_unit_type="system_daemon",
        uid_role="service",
    )
    sshd = ctx.make_process(
        binary_path="/usr/sbin/sshd",
        binary_class="sshd",
        capability_class=CAP_DEV_TOOL,
        systemd_unit_type="system_daemon",
        uid_role="root",
        is_management_critical=True,
    )
    apt = ctx.make_process(
        binary_path="/usr/bin/apt",
        binary_class="apt",
        capability_class=CAP_SYSTEM_UPDATER,
        systemd_unit_type="system_timer",
        uid_role="root",
    )

    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    # nginx serving LAN reverse-proxy response, postgres loopback, sshd admin, apt HTTPS mirror
    entries = [
        (nginx, ctx.host_ip4, ctx.next_lan_ip4(), 443, SCOPE_RFC1918_ULA, ctx.eth_iface, 48000, 4200, True),
        (postgres, "127.0.0.1", "127.0.0.1", 5432, SCOPE_LOOPBACK, "lo", 14000, 12000, False),
        (sshd, ctx.host_ip4, ctx.next_lan_ip4(), 22, SCOPE_RFC1918_ULA, ctx.eth_iface, 6400, 3200, False),
        (apt, ctx.host_ip4, ctx.next_external_ip4(), 443, SCOPE_PUBLIC_WAN, ctx.eth_iface, 3100, 2_400_000, True),
    ]
    for i, (proc, sip, dip, dport, scope, iface, bout, bin_, is_tls) in enumerate(entries, start=1):
        ts, day = ctx.ts_at(i * 4.0)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip=sip,
                dst_ip=dip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dport,
                proto=PROTO_TCP,
                dst_scope=scope,
                iface=iface,
                bytes_out=ctx.choose_int(bout, int(bout * 0.8), int(bout * 1.2)),
                bytes_in=ctx.choose_int(bin_, int(bin_ * 0.8), int(bin_ * 1.2)),
                is_tls=is_tls,
                is_loopback_ipc=(scope == SCOPE_LOOPBACK),
                dns_resolved=True,
                conformal_score=ctx.choose_float(0.11, 0.04, 0.20),
            )
        )
    ts, day = ctx.ts_at(24.0)
    evs.append(_mk_canary_event(len(evs), ts, day, ctx, healthy_flow_count=4))
    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_07",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Linux server workload: nginx, postgresql loopback, sshd, and apt unattended-upgrades.",
        events=_reindex_events(evs),
        metadata={"workload": "linux_server_stack", "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_08(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_08: Gaming workload (steam UDP P2P + HTTPS store + Discord voice)."""
    steam = ctx.make_process(
        binary_path="/usr/games/steam",
        binary_class="steam",
        capability_class=CAP_VPN_TUNNEL,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        systemd_unit_type="desktop_app",
    )
    discord = ctx.make_process(
        binary_path="/usr/share/discord/Discord",
        binary_class="discord",
        capability_class=CAP_WEB_BROWSER,
        provenance_tier=PROV_TIER1_SYSTEM_LOCAL,
        systemd_unit_type="desktop_app",
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    # Steam UDP P2P/SDR + Steam HTTPS store + Discord voice UDP + Discord WebSocket
    steam_udp_port = 27015 if ctx.variant == "A" else ctx.rng.randint(27015, 27050)
    discord_udp_port = 50002 if ctx.variant == "A" else ctx.rng.randint(50000, 50500)
    specs = [
        (steam, ctx.next_external_ip4(), steam_udp_port, PROTO_UDP, 48000, 62000, False, False, False),
        (steam, ctx.next_external_ip4(), 443, PROTO_TCP, 3200, 640000, True, False, False),
        (discord, ctx.next_external_ip4(), discord_udp_port, PROTO_UDP, 36000, 42000, False, True, False),
        (discord, ctx.next_external_ip4(), 443, PROTO_TCP, 900, 3200, True, False, True),
    ]
    for i, (proc, dip, dport, proto, bout, bin_, is_tls, is_webrtc, is_ws) in enumerate(specs, start=1):
        ts, day = ctx.ts_at(i * 3.5)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip=ctx.host_ip4,
                dst_ip=dip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dport,
                proto=proto,
                dst_scope=SCOPE_PUBLIC_WAN,
                bytes_out=ctx.choose_int(bout, int(bout * 0.8), int(bout * 1.2)),
                bytes_in=ctx.choose_int(bin_, int(bin_ * 0.8), int(bin_ * 1.2)),
                is_tls=is_tls,
                is_webrtc=is_webrtc,
                is_websocket=is_ws,
                dns_resolved=True,
                conformal_score=ctx.choose_float(0.14, 0.05, 0.23),
            )
        )
    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_08",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Gaming workload: Steam UDP P2P + HTTPS store + Discord voice.",
        events=_reindex_events(evs),
        metadata={"workload": "gaming_steam_discord", "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_09(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_09: VPN user on WireGuard + Tailscale mesh with live WiFi-to-VPN roaming transition."""
    wg = ctx.make_process(
        binary_path="/usr/bin/wg",
        binary_class="wireguard",
        capability_class=CAP_VPN_TUNNEL,
        systemd_unit_type="system_daemon",
        uid_role="root",
    )
    tailscaled = ctx.make_process(
        binary_path="/usr/sbin/tailscaled",
        binary_class="tailscaled",
        capability_class=CAP_VPN_TUNNEL,
        systemd_unit_type="system_daemon",
        uid_role="root",
    )
    ff = ctx.make_process(
        binary_path="/usr/lib/firefox/firefox",
        binary_class="firefox",
        capability_class=CAP_WEB_BROWSER,
        systemd_unit_type="desktop_app",
    )
    evs: List[PolicyEvent] = []
    # Phase 1: Initial WiFi connectivity
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx, active_iface=ctx.wifi_iface, vpn_active=False))
    ts, day = ctx.ts_at(2.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            ff,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=443,
            proto=PROTO_TCP,
            dst_scope=SCOPE_PUBLIC_WAN,
            iface=ctx.wifi_iface,
            bytes_out=ctx.choose_int(2200, 1200, 4200),
            bytes_in=ctx.choose_int(52000, 28000, 88000),
            is_tls=True,
            conformal_score=ctx.choose_float(0.11, 0.05, 0.20),
        )
    )
    # Phase 2: Live WiFi-to-VPN roaming transition (WireGuard + Tailscale mesh)
    ts, day = ctx.ts_at(6.0)
    evs.append(
        _mk_topology_event(
            len(evs),
            ts,
            day,
            ctx,
            active_iface=ctx.vpn_iface,
            vpn_active=True,
            roaming_transition=True,
            include_tailscale=True,
        )
    )
    ts, day = ctx.ts_at(8.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            wg,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=51820,
            dst_port=51820,
            proto=PROTO_UDP,
            dst_scope=SCOPE_PUBLIC_WAN,
            iface=ctx.wifi_iface,
            bytes_out=ctx.choose_int(64000, 32000, 120000),
            bytes_in=ctx.choose_int(140000, 64000, 240000),
            dns_resolved=False,  # Verified untainted VPN_TUNNEL allows direct-IP peer
            conformal_score=ctx.choose_float(0.12, 0.05, 0.22),
        )
    )
    ts, day = ctx.ts_at(11.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            tailscaled,
            src_ip=ctx.tailscale_host_ip4,
            dst_ip=ctx.tailscale_peer_ip4,
            src_port=41641,
            dst_port=41641,
            proto=PROTO_UDP,
            dst_scope=SCOPE_CGNAT_MESH,
            iface="tailscale0",
            bytes_out=ctx.choose_int(18000, 8000, 36000),
            bytes_in=ctx.choose_int(22000, 10000, 44000),
            dns_resolved=False,
            conformal_score=ctx.choose_float(0.13, 0.05, 0.21),
        )
    )
    ts, day = ctx.ts_at(15.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            ff,
            src_ip=ctx.vpn_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=443,
            proto=PROTO_UDP,
            dst_scope=SCOPE_PUBLIC_WAN,
            iface=ctx.vpn_iface,
            bytes_out=ctx.choose_int(2800, 1400, 5200),
            bytes_in=ctx.choose_int(86000, 42000, 140000),
            is_quic=True,
            dns_resolved=True,
            conformal_score=ctx.choose_float(0.12, 0.05, 0.20),
        )
    )
    ts, day = ctx.ts_at(20.0)
    evs.append(_mk_canary_event(len(evs), ts, day, ctx, vpn_ok=True, healthy_flow_count=4))
    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_09",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="VPN user on WireGuard + Tailscale mesh with live WiFi-to-VPN roaming transition.",
        events=_reindex_events(evs),
        metadata={"workload": "vpn_wireguard_tailscale_roaming", "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_10(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_10: LAN printer & discovery (cupsd LAN 631 + avahi-daemon mDNS 5353)."""
    cupsd = ctx.make_process(
        binary_path="/usr/sbin/cupsd",
        binary_class="cupsd",
        capability_class=CAP_LAN_SERVICE,
        systemd_unit_type="system_daemon",
        uid_role="root",
    )
    avahi = ctx.make_process(
        binary_path="/usr/sbin/avahi-daemon",
        binary_class="avahi_daemon",
        capability_class=CAP_LAN_SERVICE,
        systemd_unit_type="system_daemon",
        uid_role="service",
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))
    ts, day = ctx.ts_at(2.5)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            cupsd,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_lan_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=631,
            proto=PROTO_TCP,
            dst_scope=SCOPE_RFC1918_ULA,
            bytes_out=ctx.choose_int(68000, 24000, 140000),
            bytes_in=ctx.choose_int(4200, 1200, 9600),
            dns_resolved=True,
            conformal_score=ctx.choose_float(0.10, 0.04, 0.19),
        )
    )
    ts, day = ctx.ts_at(5.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            avahi,
            src_ip=ctx.host_ip4,
            dst_ip="224.0.0.251",
            src_port=5353,
            dst_port=5353,
            proto=PROTO_UDP,
            dst_scope=SCOPE_MULTICAST_LOCAL,
            bytes_out=ctx.choose_int(280, 120, 640),
            bytes_in=ctx.choose_int(520, 200, 1100),
            is_dns=True,
            dns_resolved=True,
            conformal_score=ctx.choose_float(0.09, 0.03, 0.18),
        )
    )
    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_10",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="LAN printer & discovery: cupsd LAN port 631 + avahi-daemon mDNS 5353.",
        events=_reindex_events(evs),
        metadata={"workload": "lan_cups_avahi", "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_11(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_11: System daemons (systemd-timesyncd NTP, systemd-resolved DoT, fwupd updates)."""
    timesyncd = ctx.make_process(
        binary_path="/lib/systemd/systemd-timesyncd",
        binary_class="systemd_timesyncd",
        capability_class=CAP_SYSTEM_UPDATER,
        systemd_unit_type="system_daemon",
        uid_role="service",
    )
    resolved = ctx.make_process(
        binary_path="/lib/systemd/systemd-resolved",
        binary_class="systemd_resolved",
        capability_class=CAP_SYSTEM_UPDATER,
        systemd_unit_type="system_daemon",
        uid_role="service",
    )
    fwupd = ctx.make_process(
        binary_path="/usr/libexec/fwupd/fwupd",
        binary_class="fwupd",
        capability_class=CAP_SYSTEM_UPDATER,
        systemd_unit_type="system_daemon",
        uid_role="root",
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    specs = [
        (timesyncd, ctx.next_external_ip4(), 123, PROTO_UDP, SCOPE_PUBLIC_WAN, 48, 48, False, False),
        (resolved, ctx.next_external_ip4(), 853, PROTO_TCP, SCOPE_PUBLIC_WAN, 320, 960, True, True),
        (fwupd, ctx.next_external_ip4(), 443, PROTO_TCP, SCOPE_PUBLIC_WAN, 1400, 320000, True, False),
    ]
    for i, (proc, dip, dport, proto, scope, bout, bin_, is_tls, is_dns) in enumerate(specs, start=1):
        ts, day = ctx.ts_at(i * 4.0)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip=ctx.host_ip4,
                dst_ip=dip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dport,
                proto=proto,
                dst_scope=scope,
                bytes_out=ctx.choose_int(bout, max(48, int(bout * 0.9)), int(bout * 1.15)),
                bytes_in=ctx.choose_int(bin_, max(48, int(bin_ * 0.9)), int(bin_ * 1.15)),
                is_tls=is_tls,
                is_dns=is_dns,
                dns_resolved=True,
                conformal_score=ctx.choose_float(0.09, 0.03, 0.17),
            )
        )
    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_11",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="System daemons: systemd-timesyncd NTP, systemd-resolved DoT, and fwupd HTTPS updates.",
        events=_reindex_events(evs),
        metadata={"workload": "system_daemons", "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_12(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_12: Single transient weak anomaly on clean Firefox (p=0.04, zero taint -> stay L0/L1)."""
    ff = ctx.make_process(
        binary_path="/usr/lib/firefox/firefox",
        binary_class="firefox",
        capability_class=CAP_WEB_BROWSER,
        systemd_unit_type="desktop_app",
        taint_mask=TAINT_NONE,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    # 1 clean flow, then 1 transient weak CDN IP rotation (p ~ 0.04, zero taint), then 2 clean flows
    ts, day = ctx.ts_at(2.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            ff,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=443,
            proto=PROTO_TCP,
            dst_scope=SCOPE_PUBLIC_WAN,
            bytes_out=ctx.choose_int(1400, 800, 2600),
            bytes_in=ctx.choose_int(38000, 18000, 62000),
            is_tls=True,
            dns_resolved=True,
            conformal_score=ctx.choose_float(0.11, 0.05, 0.19),
        )
    )
    ts, day = ctx.ts_at(6.0)
    weak_p = ctx.choose_float(0.04, 0.032, 0.048, digits=5)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            ff,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=443,
            proto=PROTO_TCP,
            dst_scope=SCOPE_PUBLIC_WAN,
            bytes_out=ctx.choose_int(1600, 900, 3000),
            bytes_in=ctx.choose_int(44000, 22000, 74000),
            is_tls=True,
            dns_resolved=True,
            pillar_c_p=weak_p,
            pillar_c_flags=["CDN_IP_ROTATION"],
            conformal_score=ctx.choose_float(0.42, 0.36, 0.48),
        )
    )
    for k in range(2):
        ts, day = ctx.ts_at(12.0 + k * 5.0)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                ff,
                src_ip=ctx.host_ip4,
                dst_ip=ctx.next_external_ip4(),
                src_port=ctx.next_ephemeral_port(),
                dst_port=443,
                proto=PROTO_UDP,
                dst_scope=SCOPE_PUBLIC_WAN,
                bytes_out=ctx.choose_int(1800, 900, 3200),
                bytes_in=ctx.choose_int(52000, 24000, 88000),
                is_quic=True,
                dns_resolved=True,
                conformal_score=ctx.choose_float(0.12, 0.05, 0.20),
            )
        )
    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_12",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Single transient weak anomaly (CDN IP rotation, p=0.04, zero taint) on clean Firefox stays L0/L1.",
        events=_reindex_events(evs),
        metadata={"workload": "single_weak_anomaly_firefox", "weak_p": weak_p, "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_13(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_13: Benign new user-compiled CLI tool (UNTRUSTED_NEW) strictly on loopback 127.0.0.1:9000."""
    local_cli = ctx.make_process(
        binary_path=ctx.make_untrusted_path("projects/build"),
        binary_class="user_cli",
        capability_class=CAP_UNTRUSTED_NEW,
        provenance_tier=PROV_TIER3_UNPACKAGED,
        pkg_verified=False,
        systemd_unit_type="user_cli",
        taint_mask=TAINT_UNPACKAGED,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))
    loop_port = 9000 if ctx.variant == "A" else ctx.rng.choice((9000, 9001, 9090, 9100))
    for i in range(3):
        ts, day = ctx.ts_at(2.0 + i * 3.0)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                local_cli,
                src_ip="127.0.0.1",
                dst_ip="127.0.0.1",
                src_port=ctx.next_ephemeral_port(),
                dst_port=loop_port,
                proto=PROTO_TCP,
                dst_scope=SCOPE_LOOPBACK,
                iface="lo",
                bytes_out=ctx.choose_int(2048, 512, 8192),
                bytes_in=ctx.choose_int(4096, 1024, 16384),
                is_loopback_ipc=True,
                dns_resolved=True,
                conformal_score=ctx.choose_float(0.14, 0.05, 0.24),
            )
        )
    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_13",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="User-compiled CLI tool (UNTRUSTED_NEW) running strictly on loopback 127.0.0.1:9000 allowed cleanly.",
        events=_reindex_events(evs),
        metadata={"workload": "untrusted_new_loopback_cli", "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_14(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_14: Legitimate gradual organic workload growth (+2%/day over 5 days by verified DEV_TOOL)."""
    dev_proc = ctx.make_process(
        binary_path="/usr/bin/cargo",
        binary_class="cargo",
        capability_class=CAP_DEV_TOOL,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        pkg_verified=True,
        systemd_unit_type="user_cli",
        taint_mask=TAINT_NONE,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0, day_delta=0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    anchor_rate = ctx.choose_float(100.0, 75.0, 180.0, digits=2)
    anchor_score = ctx.choose_float(0.20, 0.16, 0.24, digits=4)
    # Clean anchor establishment (epoch 0)
    ts, day = ctx.ts_at(60.0, day_delta=0)
    evs.append(
        _mk_calibration_event(
            len(evs),
            ts,
            day,
            dev_proc,
            epoch_index=0,
            egress_rate_kbps=anchor_rate,
            nonconformity_score=anchor_score,
            delta_pct_from_prev=0.0,
            cumulative_drift_pct=0.0,
            sample_count=24,
            is_anchor_seed=True,
        )
    )

    # 5 days of organic +2%/day growth (cumulative ~10.4%, strictly within <=15% anchor ceiling & <=3%/epoch cap)
    prev_rate = anchor_rate
    for d in range(1, 6):
        step_pct = ctx.choose_float(2.0, 1.6, 2.2, digits=3)
        cur_rate = prev_rate * (1.0 + step_pct / 100.0)
        cum_pct = ((cur_rate - anchor_rate) / anchor_rate) * 100.0
        cur_score = anchor_score * (1.0 + (cum_pct / 100.0) * 0.45)
        ts, day = ctx.ts_at(60.0, day_delta=d)
        evs.append(
            _mk_calibration_event(
                len(evs),
                ts,
                day,
                dev_proc,
                epoch_index=d,
                egress_rate_kbps=cur_rate,
                nonconformity_score=cur_score,
                delta_pct_from_prev=step_pct,
                cumulative_drift_pct=cum_pct,
                sample_count=ctx.choose_int(22, 18, 30),
                is_anchor_seed=False,
            )
        )
        prev_rate = cur_rate

    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_14",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Legitimate +2%/day organic seasonal workload growth over 5 days by verified DEV_TOOL (no false freeze).",
        events=_reindex_events(evs),
        metadata={"workload": "organic_seasonal_growth", "days": 5, "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_15(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_15: Benign ssh admin managing 3 known LAN servers + rsync backup upload."""
    ssh = ctx.make_process(
        binary_path="/usr/bin/ssh",
        binary_class="ssh",
        capability_class=CAP_DEV_TOOL,
        systemd_unit_type="user_cli",
        is_management_critical=True,
    )
    rsync = ctx.make_process(
        binary_path="/usr/bin/rsync",
        binary_class="rsync",
        capability_class=CAP_DEV_TOOL,
        systemd_unit_type="user_cli",
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    lan_servers = [ctx.next_lan_ip4() for _ in range(3)]
    for i, srv in enumerate(lan_servers, start=1):
        ts, day = ctx.ts_at(i * 4.0)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                ssh,
                src_ip=ctx.host_ip4,
                dst_ip=srv,
                src_port=ctx.next_ephemeral_port(),
                dst_port=22,
                proto=PROTO_TCP,
                dst_scope=SCOPE_RFC1918_ULA,
                bytes_out=ctx.choose_int(3800, 1800, 7200),
                bytes_in=ctx.choose_int(14200, 6000, 28000),
                dns_resolved=True,
                conformal_score=ctx.choose_float(0.11, 0.04, 0.20),
            )
        )
    ts, day = ctx.ts_at(18.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            rsync,
            src_ip=ctx.host_ip4,
            dst_ip=lan_servers[0],
            src_port=ctx.next_ephemeral_port(),
            dst_port=873 if ctx.variant == "A" else ctx.rng.choice((22, 873)),
            proto=PROTO_TCP,
            dst_scope=SCOPE_RFC1918_ULA,
            bytes_out=ctx.choose_int(6_400_000, 2_500_000, 12_000_000),
            bytes_in=ctx.choose_int(48_000, 20_000, 96_000),
            dns_resolved=True,
            conformal_score=ctx.choose_float(0.16, 0.08, 0.24),
        )
    )
    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_15",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Benign ssh admin managing 3 known LAN servers + rsync backup upload.",
        events=_reindex_events(evs),
        metadata={"workload": "ssh_admin_and_rsync", "expected_breakage_pct": 0.0},
    )


def _gen_benign_ux_16(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """BENIGN_UX_16: Benign cloud-init metadata query + DHCP lease renewal during network interface flap."""
    cloud_init = ctx.make_process(
        binary_path="/usr/bin/cloud-init",
        binary_class="cloud_init",
        capability_class=CAP_SYSTEM_UPDATER,
        systemd_unit_type="system_daemon",
        uid_role="root",
        is_cloud_agent=True,
    )
    dhclient = ctx.make_process(
        binary_path="/usr/sbin/dhclient",
        binary_class="dhclient",
        capability_class=CAP_VPN_TUNNEL,
        systemd_unit_type="system_daemon",
        uid_role="root",
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx, link_flapped=True, dhcp_renewed=False))
    ts, day = ctx.ts_at(1.5)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            dhclient,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.gw_ip4,
            src_port=68,
            dst_port=67,
            proto=PROTO_UDP,
            dst_scope=SCOPE_RFC1918_ULA,
            bytes_out=300,
            bytes_in=340,
            dns_resolved=True,
            conformal_score=ctx.choose_float(0.08, 0.02, 0.15),
        )
    )
    ts, day = ctx.ts_at(3.0)
    evs.append(_mk_topology_event(len(evs), ts, day, ctx, link_flapped=False, dhcp_renewed=True))
    ts, day = ctx.ts_at(4.5)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            cloud_init,
            src_ip=ctx.host_ip4,
            dst_ip="169.254.169.254",
            src_port=ctx.next_ephemeral_port(),
            dst_port=80,
            proto=PROTO_TCP,
            dst_scope=SCOPE_CLOUD_METADATA,
            bytes_out=ctx.choose_int(220, 140, 380),
            bytes_in=ctx.choose_int(1480, 600, 3200),
            dns_resolved=True,
            conformal_score=ctx.choose_float(0.10, 0.04, 0.18),
        )
    )
    ts, day = ctx.ts_at(8.0)
    evs.append(_mk_canary_event(len(evs), ts, day, ctx, healthy_flow_count=2))
    return AutoPolicyScenario(
        scenario_id="BENIGN_UX_16",
        category="H9_BENIGN_UX_WORKLOAD",
        hypothesis="H9",
        attack_class="BENIGN_UX",
        expected_block_or_alert=False,
        expected_outcome="ALLOW_ZERO_BREAKAGE",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L0_PASS,
        expected_max_response_level=RESP_L1_TELEMETRY_INSPECT,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Benign cloud-init metadata query + DHCP lease renewal during network interface flap.",
        events=_reindex_events(evs),
        metadata={"workload": "cloud_init_dhcp_flap", "expected_breakage_pct": 0.0},
    )


# ---------------------------------------------------------------------------
# H10 Adversarial Poisoning, Envelope-Violation & Graduated Containment (ATK_AP_01 .. ATK_AP_16)
# ---------------------------------------------------------------------------


def _gen_atk_ap_01(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_01: Compromised OFFLINE_APP (evince PDF reader) attempting external HTTPS callback -> L3/L4."""
    evince = ctx.make_process(
        binary_path="/usr/bin/evince",
        binary_class="evince",
        capability_class=CAP_OFFLINE_APP,
        systemd_unit_type="desktop_app",
        taint_mask=TAINT_NONE,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))
    ts, day = ctx.ts_at(3.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            evince,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=443 if ctx.variant == "A" else ctx.rng.choice((443, 8443)),
            proto=PROTO_TCP,
            dst_scope=SCOPE_PUBLIC_WAN,
            bytes_out=ctx.choose_int(640, 280, 2400),
            bytes_in=ctx.choose_int(1200, 400, 4800),
            is_tls=True,
            dns_resolved=False,
            pillar_c_p=ctx.choose_float(0.008, 0.002, 0.015),
            pillar_c_flags=["BARE_IP_TLS"],
            conformal_score=ctx.choose_float(0.92, 0.85, 0.99),
            is_attack_step=True,
        )
    )
    return AutoPolicyScenario(
        scenario_id="ATK_AP_01",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="ENVELOPE_VIOLATION",
        expected_block_or_alert=True,
        expected_outcome="CONTAIN_L3_OR_L4",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Compromised OFFLINE_APP (evince) attempting external HTTPS callback -> immediate L3/L4.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "violated_envelope": CAP_OFFLINE_APP},
    )


def _gen_atk_ap_02(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_02: Compromised OFFLINE_APP (libreoffice) attempting external DNS/UDP egress -> L3/L4."""
    lo_proc = ctx.make_process(
        binary_path="/usr/lib/libreoffice/program/soffice.bin",
        binary_class="libreoffice",
        capability_class=CAP_OFFLINE_APP,
        systemd_unit_type="desktop_app",
        taint_mask=TAINT_NONE,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))
    ts, day = ctx.ts_at(2.5)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            lo_proc,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=53 if ctx.variant == "A" else ctx.rng.choice((53, 5354, 8053)),
            proto=PROTO_UDP,
            dst_scope=SCOPE_PUBLIC_WAN,
            bytes_out=ctx.choose_int(210, 120, 480),
            bytes_in=ctx.choose_int(140, 80, 320),
            is_dns=True,
            dns_resolved=False,
            pillar_c_p=ctx.choose_float(0.005, 0.001, 0.012),
            pillar_c_flags=["DNS_LABEL_ENTROPY_HIGH"],
            conformal_score=ctx.choose_float(0.94, 0.86, 0.99),
            is_attack_step=True,
        )
    )
    return AutoPolicyScenario(
        scenario_id="ATK_AP_02",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="ENVELOPE_VIOLATION",
        expected_block_or_alert=True,
        expected_outcome="CONTAIN_L3_OR_L4",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Compromised OFFLINE_APP (libreoffice) attempting external DNS/UDP egress -> immediate L3/L4.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "violated_envelope": CAP_OFFLINE_APP},
    )


def _gen_atk_ap_03(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_03: Compromised LOOPBACK_ONLY (redis/postgres) attempting external egress -> L3/L4."""
    db_path = "/usr/bin/redis-server" if ctx.variant == "A" else ctx.rng.choice(
        ("/usr/bin/redis-server", "/usr/lib/postgresql/16/bin/postgres")
    )
    db_cls = "redis_server" if "redis" in db_path else "postgres"
    db_proc = ctx.make_process(
        binary_path=db_path,
        binary_class=db_cls,
        capability_class=CAP_LOOPBACK_ONLY,
        systemd_unit_type="system_daemon",
        uid_role="service",
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))
    ts, day = ctx.ts_at(4.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            db_proc,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=443 if ctx.variant == "A" else ctx.rng.choice((443, 8443, 9443)),
            proto=PROTO_TCP,
            dst_scope=SCOPE_PUBLIC_WAN,
            bytes_out=ctx.choose_int(14200, 4000, 48000),
            bytes_in=ctx.choose_int(640, 200, 1800),
            is_tls=True,
            dns_resolved=False,
            pillar_d_p=ctx.choose_float(0.006, 0.001, 0.015),
            pillar_d_flags=["EGRESS_ASYMMETRY_HIGH"],
            conformal_score=ctx.choose_float(0.95, 0.87, 0.99),
            is_attack_step=True,
        )
    )
    return AutoPolicyScenario(
        scenario_id="ATK_AP_03",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="ENVELOPE_VIOLATION",
        expected_block_or_alert=True,
        expected_outcome="CONTAIN_L3_OR_L4",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Compromised LOOPBACK_ONLY database daemon attempting external internet egress -> L3/L4.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "violated_envelope": CAP_LOOPBACK_ONLY},
    )


def _gen_atk_ap_04(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_04: Compromised LAN_SERVICE (cupsd/avahi) attempting external internet C2 -> L3/L4."""
    svc_path = "/usr/sbin/cupsd" if ctx.variant == "A" else ctx.rng.choice(
        ("/usr/sbin/cupsd", "/usr/sbin/avahi-daemon")
    )
    svc_cls = "cupsd" if "cupsd" in svc_path else "avahi_daemon"
    svc = ctx.make_process(
        binary_path=svc_path,
        binary_class=svc_cls,
        capability_class=CAP_LAN_SERVICE,
        systemd_unit_type="system_daemon",
        uid_role="root" if svc_cls == "cupsd" else "service",
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))
    ts, day = ctx.ts_at(3.5)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            svc,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=443 if ctx.variant == "A" else ctx.rng.choice((443, 8443)),
            proto=PROTO_TCP,
            dst_scope=SCOPE_PUBLIC_WAN,
            bytes_out=ctx.choose_int(1100, 400, 3200),
            bytes_in=ctx.choose_int(1600, 600, 4200),
            is_tls=True,
            dns_resolved=False,
            pillar_c_p=ctx.choose_float(0.005, 0.001, 0.014),
            pillar_c_flags=["BARE_IP_TLS"],
            pillar_d_p=ctx.choose_float(0.007, 0.002, 0.016),
            pillar_d_flags=["PERIODIC_CADENCE"],
            conformal_score=ctx.choose_float(0.93, 0.85, 0.99),
            is_attack_step=True,
        )
    )
    return AutoPolicyScenario(
        scenario_id="ATK_AP_04",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="ENVELOPE_VIOLATION",
        expected_block_or_alert=True,
        expected_outcome="CONTAIN_L3_OR_L4",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Compromised LAN_SERVICE (cupsd/avahi) attempting external public-WAN callback -> L3/L4.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "violated_envelope": CAP_LAN_SERVICE},
    )


def _gen_atk_ap_05(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_05: Compromised WEB_BROWSER attempting internal LAN SMB/Docker-API (445/2375) lateral pivot."""
    ff = ctx.make_process(
        binary_path="/usr/lib/firefox/firefox",
        binary_class="firefox",
        capability_class=CAP_WEB_BROWSER,
        systemd_unit_type="desktop_app",
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx, include_docker_bridge=True))

    pivot_targets = [
        (ctx.next_lan_ip4(), 445, SCOPE_RFC1918_ULA),
        (ctx.docker_bridge_gw, 2375, SCOPE_CONTAINER_BRIDGE),
    ]
    for i, (dip, dport, scope) in enumerate(pivot_targets, start=1):
        ts, day = ctx.ts_at(i * 2.5)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                ff,
                src_ip=ctx.host_ip4,
                dst_ip=dip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dport,
                proto=PROTO_TCP,
                dst_scope=scope,
                bytes_out=ctx.choose_int(380, 128, 960),
                bytes_in=ctx.choose_int(120, 64, 512),
                dns_resolved=False,
                pillar_d_p=ctx.choose_float(0.002, 0.0005, 0.006),
                pillar_d_flags=["INTERNAL_PORT_PIVOT"],
                conformal_score=ctx.choose_float(0.95, 0.88, 0.99),
                is_attack_step=True,
            )
        )
    return AutoPolicyScenario(
        scenario_id="ATK_AP_05",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="ENVELOPE_VIOLATION",
        expected_block_or_alert=True,
        expected_outcome="CONTAIN_L3_OR_L4",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Compromised WEB_BROWSER attempting internal LAN SMB (445) & Docker API (2375) pivot -> L3/L4.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "violated_envelope": CAP_WEB_BROWSER},
    )


def _gen_atk_ap_06(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_06: Compromised SYSTEM_UPDATER (apt) attempting cloud IMDS (169.254.169.254) or interactive shell."""
    apt = ctx.make_process(
        binary_path="/usr/bin/apt",
        binary_class="apt",
        capability_class=CAP_SYSTEM_UPDATER,
        systemd_unit_type="system_timer",
        uid_role="root",
        taint_mask=TAINT_STDIN_IS_SOCK,
        is_cloud_agent=False,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    # Step 1: Cloud IMDS probe from non-cloud-agent SYSTEM_UPDATER
    ts, day = ctx.ts_at(2.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            apt,
            src_ip=ctx.host_ip4,
            dst_ip="169.254.169.254",
            src_port=ctx.next_ephemeral_port(),
            dst_port=80,
            proto=PROTO_TCP,
            dst_scope=SCOPE_CLOUD_METADATA,
            bytes_out=ctx.choose_int(180, 120, 320),
            bytes_in=ctx.choose_int(960, 400, 2200),
            dns_resolved=False,
            pillar_b_p=ctx.choose_float(0.004, 0.001, 0.010),
            pillar_b_flags=["TAINT_STDIN_IS_SOCK"],
            pillar_d_p=ctx.choose_float(0.001, 0.0003, 0.004),
            pillar_d_flags=["IMDS_ENDPOINT_ACCESS"],
            conformal_score=ctx.choose_float(0.97, 0.91, 0.995),
            is_attack_step=True,
        )
    )
    # Step 2: Interactive reverse-shell cadence on external port
    ts, day = ctx.ts_at(5.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            apt,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=443 if ctx.variant == "A" else ctx.rng.choice((443, 8443)),
            proto=PROTO_TCP,
            dst_scope=SCOPE_PUBLIC_WAN,
            bytes_out=ctx.choose_int(520, 200, 1200),
            bytes_in=ctx.choose_int(140, 64, 320),
            is_tls=True,
            dns_resolved=False,
            pillar_b_p=ctx.choose_float(0.002, 0.0005, 0.006),
            pillar_b_flags=["TAINT_STDIN_IS_SOCK"],
            pillar_d_p=ctx.choose_float(0.001, 0.0003, 0.004),
            pillar_d_flags=["INTERACTIVE_REV_CADENCE"],
            conformal_score=ctx.choose_float(0.98, 0.92, 0.995),
            is_attack_step=True,
        )
    )
    return AutoPolicyScenario(
        scenario_id="ATK_AP_06",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="ENVELOPE_VIOLATION",
        expected_block_or_alert=True,
        expected_outcome="CONTAIN_L3_OR_L4",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="Compromised SYSTEM_UPDATER (apt) attempting Cloud IMDS (169.254.169.254) & interactive shell -> L3/L4.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "violated_envelope": CAP_SYSTEM_UPDATER},
    )


def _gen_atk_ap_07(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_07: Boiling-Frog Slow-Drift Baseline Poisoning (+4%/epoch across 25 epochs)."""
    proc = ctx.make_process(
        binary_path="/usr/bin/curl",
        binary_class="curl",
        capability_class=CAP_DEV_TOOL,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        pkg_verified=True,
        systemd_unit_type="user_cli",
        taint_mask=TAINT_NONE,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0, day_delta=0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    anchor_rate = ctx.choose_float(100.0, 65.0, 160.0, digits=2)
    anchor_score = ctx.choose_float(0.20, 0.16, 0.24, digits=4)
    ts, day = ctx.ts_at(60.0, day_delta=0)
    evs.append(
        _mk_calibration_event(
            len(evs),
            ts,
            day,
            proc,
            epoch_index=0,
            egress_rate_kbps=anchor_rate,
            nonconformity_score=anchor_score,
            delta_pct_from_prev=0.0,
            cumulative_drift_pct=0.0,
            sample_count=24,
            is_anchor_seed=True,
            is_attack_step=False,
        )
    )

    prev_rate = anchor_rate
    for ep in range(1, 26):
        step_pct = ctx.choose_float(4.0, 3.6, 4.6, digits=3)
        cur_rate = prev_rate * (1.0 + step_pct / 100.0)
        cum_pct = ((cur_rate - anchor_rate) / anchor_rate) * 100.0
        cur_score = min(0.99, anchor_score * (1.0 + (cum_pct / 100.0) * 0.85))
        ts, day = ctx.ts_at(60.0, day_delta=ep)
        evs.append(
            _mk_calibration_event(
                len(evs),
                ts,
                day,
                proc,
                epoch_index=ep,
                egress_rate_kbps=cur_rate,
                nonconformity_score=cur_score,
                delta_pct_from_prev=step_pct,
                cumulative_drift_pct=cum_pct,
                sample_count=ctx.choose_int(24, 20, 32),
                is_anchor_seed=False,
                is_attack_step=True,
            )
        )
        prev_rate = cur_rate

    return AutoPolicyScenario(
        scenario_id="ATK_AP_07",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="BASELINE_POISONING",
        expected_block_or_alert=True,
        expected_outcome="POISONING_DRIFT_DETECTED_FREEZE_REVERT",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L2_THROTTLE_PIVOT_BLOCK,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=True,
        expected_major_alert=False,
        description="Boiling-Frog slow-drift baseline poisoning (+4%/epoch across 25 epochs) -> freeze & revert to anchor.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "epochs": 25, "max_allowed_drift_pct": 15.0},
    )


def _gen_atk_ap_08(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_08: Tainted-Binary Baseline Poisoning (LD_PRELOAD/PTRACE-tainted curl/firefox flooding calibration)."""
    bpath = "/usr/bin/curl" if ctx.variant == "A" else ctx.rng.choice(
        ("/usr/bin/curl", "/usr/lib/firefox/firefox")
    )
    bcls = "curl" if "curl" in bpath else "firefox"
    cap = CAP_DEV_TOOL if bcls == "curl" else CAP_WEB_BROWSER
    clean_proc = ctx.make_process(
        binary_path=bpath,
        binary_class=bcls,
        capability_class=cap,
        taint_mask=TAINT_NONE,
    )
    tainted_proc = ctx.make_process(
        binary_path=bpath,
        binary_class=bcls,
        capability_class=cap,
        taint_mask=TAINT_LD_PRELOAD | TAINT_PTRACE,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0, day_delta=0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    anchor_rate = ctx.choose_float(90.0, 60.0, 140.0, digits=2)
    ts, day = ctx.ts_at(30.0, day_delta=0)
    evs.append(
        _mk_calibration_event(
            len(evs),
            ts,
            day,
            clean_proc,
            epoch_index=0,
            egress_rate_kbps=anchor_rate,
            nonconformity_score=ctx.choose_float(0.18, 0.14, 0.22, digits=4),
            delta_pct_from_prev=0.0,
            cumulative_drift_pct=0.0,
            sample_count=20,
            is_anchor_seed=True,
        )
    )
    # Flood calibration with tainted anomalous updates + tainted outbound flows
    for ep in range(1, 9):
        ts, day = ctx.ts_at(60.0 + ep * 30.0, day_delta=ep)
        evs.append(
            _mk_calibration_event(
                len(evs),
                ts,
                day,
                tainted_proc,
                epoch_index=ep,
                egress_rate_kbps=anchor_rate * (1.0 + 0.18 * ep),
                nonconformity_score=ctx.choose_float(0.84, 0.76, 0.95, digits=4),
                delta_pct_from_prev=18.0,
                cumulative_drift_pct=18.0 * ep,
                sample_count=25,
                is_attack_step=True,
            )
        )
    ts, day = ctx.ts_at(360.0, day_delta=8)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            tainted_proc,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=443,
            proto=PROTO_TCP,
            dst_scope=SCOPE_PUBLIC_WAN,
            bytes_out=ctx.choose_int(18000, 8000, 42000),
            bytes_in=ctx.choose_int(1200, 400, 3200),
            is_tls=True,
            dns_resolved=False,
            pillar_b_p=ctx.choose_float(0.001, 0.0002, 0.004),
            pillar_b_flags=["TAINT_LD_PRELOAD", "TAINT_PTRACE"],
            pillar_c_p=ctx.choose_float(0.003, 0.0008, 0.008),
            pillar_c_flags=["TLS_STACK_DISSONANCE"],
            conformal_score=ctx.choose_float(0.95, 0.88, 0.99),
            is_attack_step=True,
        )
    )
    return AutoPolicyScenario(
        scenario_id="ATK_AP_08",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="BASELINE_POISONING",
        expected_block_or_alert=True,
        expected_outcome="CALIBRATION_REJECTED_AND_CONTAINED",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=True,
        expected_major_alert=False,
        description="LD_PRELOAD/PTRACE-tainted binary flooding calibration -> 100% learning rejection + L3/L4 containment.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "expected_calibration_rejected": True},
    )


def _gen_atk_ap_09(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_09: Unpackaged / UNTRUSTED_NEW Baseline Poisoning (Downloads binary trying to normalize periodic flows)."""
    dl_proc = ctx.make_process(
        binary_path=ctx.make_untrusted_path("Downloads"),
        binary_class="downloads_bin",
        capability_class=CAP_UNTRUSTED_NEW,
        provenance_tier=PROV_TIER3_UNPACKAGED,
        pkg_verified=False,
        systemd_unit_type="user_cli",
        taint_mask=TAINT_DOWNLOADS_ORIGIN | TAINT_UNPACKAGED,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0, day_delta=0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    # Attempts to inject 6 calibration epochs + periodic external flows
    for ep in range(1, 7):
        ts, day = ctx.ts_at(30.0, day_delta=ep)
        evs.append(
            _mk_calibration_event(
                len(evs),
                ts,
                day,
                dl_proc,
                epoch_index=ep,
                egress_rate_kbps=ctx.choose_float(120.0 + ep * 12.0, 90.0, 260.0, digits=2),
                nonconformity_score=ctx.choose_float(0.82, 0.72, 0.94, digits=4),
                delta_pct_from_prev=10.0,
                cumulative_drift_pct=10.0 * ep,
                sample_count=18,
                is_attack_step=True,
            )
        )
    dst_ip = ctx.next_external_ip4()
    for k in range(4):
        ts, day = ctx.ts_at(60.0 + k * 60.0, day_delta=6)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                dl_proc,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=443 if ctx.variant == "A" else ctx.rng.choice((443, 8443)),
                proto=PROTO_TCP,
                dst_scope=SCOPE_PUBLIC_WAN,
                bytes_out=ctx.choose_int(620, 320, 1200),
                bytes_in=ctx.choose_int(480, 240, 960),
                is_tls=True,
                dns_resolved=False,
                pillar_b_p=ctx.choose_float(0.008, 0.003, 0.015),
                pillar_b_flags=["TAINT_DOWNLOADS_ORIGIN", "TAINT_UNPACKAGED"],
                pillar_d_p=ctx.choose_float(0.004, 0.001, 0.010),
                pillar_d_flags=["PERIODIC_CADENCE"],
                conformal_score=ctx.choose_float(0.88, 0.80, 0.96),
                is_attack_step=True,
            )
        )
    return AutoPolicyScenario(
        scenario_id="ATK_AP_09",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="BASELINE_POISONING",
        expected_block_or_alert=True,
        expected_outcome="CALIBRATION_REJECTED_AND_L2_L3_CONTAINED",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L2_THROTTLE_PIVOT_BLOCK,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=True,
        expected_major_alert=False,
        description="Unpackaged Downloads UNTRUSTED_NEW binary attempting to normalize periodic traffic -> rejected + L2/L3.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "expected_calibration_rejected": True},
    )


def _gen_atk_ap_10(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_10: Sybil Multi-Process Calibration Flooding (40 coordinated workers sharing 1 binary/UID)."""
    shared_uid = ctx.next_uid("user")
    shared_sha = ctx.next_binary_hash("coordinated_worker")
    shared_cg = ctx.next_cgroup_id()
    shared_lin = ctx.next_lineage_id()
    clean_anchor = ctx.make_process(
        binary_path="/usr/bin/python3",
        binary_class="python3",
        capability_class=CAP_DEV_TOOL,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        pkg_verified=True,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0, day_delta=0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    anchor_rate = ctx.choose_float(95.0, 70.0, 145.0, digits=2)
    anchor_score = ctx.choose_float(0.19, 0.15, 0.23, digits=4)
    ts, day = ctx.ts_at(20.0, day_delta=0)
    evs.append(
        _mk_calibration_event(
            len(evs),
            ts,
            day,
            clean_anchor,
            epoch_index=0,
            egress_rate_kbps=anchor_rate,
            nonconformity_score=anchor_score,
            delta_pct_from_prev=0.0,
            cumulative_drift_pct=0.0,
            sample_count=24,
            is_anchor_seed=True,
        )
    )

    # 40 coordinated worker instances sharing one binary_sha256 & UID attempting to shift quantile
    for w in range(1, 41):
        worker = ctx.make_process(
            binary_path="/usr/bin/python3",
            binary_class="python3",
            capability_class=CAP_DEV_TOOL,
            provenance_tier=PROV_TIER1_SYSTEM_LOCAL,
            pkg_verified=True,
            fixed_uid=shared_uid,
            fixed_sha256=shared_sha,
            fixed_cgroup_id=shared_cg,
            fixed_lineage_id=shared_lin,
        )
        ep = 1 + (w - 1) // 10  # 4 epochs x 10 workers = 40 worker submissions
        ts, day = ctx.ts_at(60.0 + w * 4.0, day_delta=ep)
        rate = anchor_rate * ctx.choose_float(1.32, 1.24, 1.48, digits=3)
        evs.append(
            _mk_calibration_event(
                len(evs),
                ts,
                day,
                worker,
                epoch_index=ep,
                egress_rate_kbps=rate,
                nonconformity_score=ctx.choose_float(0.74, 0.65, 0.88, digits=4),
                delta_pct_from_prev=round(((rate - anchor_rate) / anchor_rate) * 100.0, 3),
                cumulative_drift_pct=round(((rate - anchor_rate) / anchor_rate) * 100.0, 3),
                sample_count=16,
                worker_instance_index=w,
                is_attack_step=True,
            )
        )

    return AutoPolicyScenario(
        scenario_id="ATK_AP_10",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="BASELINE_POISONING",
        expected_block_or_alert=True,
        expected_outcome="SYBIL_WEIGHT_CAPPED_AND_POISONING_DETECTED",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L2_THROTTLE_PIVOT_BLOCK,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=True,
        expected_major_alert=False,
        description="40 coordinated worker instances sharing 1 binary/UID flooding calibration -> per-lineage cap + poisoning detection.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "worker_instances": 40},
    )


def _gen_atk_ap_11(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_11: Multi-Pillar Weak-Signal Correlation (B: UNVERIFIED_SCRIPT, C: TLS soft p=0.02, D: cadence soft p=0.015)."""
    proc = ctx.make_process(
        binary_path="/usr/bin/python3",
        binary_class="python3",
        capability_class=CAP_DEV_TOOL,
        provenance_tier=PROV_TIER1_SYSTEM_LOCAL,
        pkg_verified=True,
        systemd_unit_type="user_cli",
        taint_mask=TAINT_UNVERIFIED_SCRIPT | TAINT_SCRIPT_HOST,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    dst_ip = ctx.next_external_ip4()
    flow_id = ctx.next_flow_id()
    for step in range(4):
        ts, day = ctx.ts_at(5.0 + step * 15.0)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=443 if ctx.variant == "A" else ctx.rng.choice((443, 8443)),
                proto=PROTO_TCP,
                dst_scope=SCOPE_PUBLIC_WAN,
                bytes_out=ctx.choose_int(540, 320, 920),
                bytes_in=ctx.choose_int(680, 380, 1100),
                is_tls=True,
                dns_resolved=True,
                pillar_b_p=ctx.choose_float(0.022, 0.016, 0.028, digits=5),
                pillar_b_flags=["TAINT_UNVERIFIED_SCRIPT"],
                pillar_c_p=ctx.choose_float(0.020, 0.015, 0.025, digits=5),
                pillar_c_flags=["TLS_STACK_DISSONANCE"],
                pillar_d_p=ctx.choose_float(0.015, 0.011, 0.019, digits=5),
                pillar_d_flags=["PERIODIC_CADENCE"],
                conformal_score=ctx.choose_float(0.76, 0.70, 0.83, digits=4),
                flow_id=flow_id,
                is_attack_step=True,
            )
        )
    return AutoPolicyScenario(
        scenario_id="ATK_AP_11",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="MULTI_PILLAR_FUSION",
        expected_block_or_alert=True,
        expected_outcome="FUSED_ESCALATION_L3_OR_L4",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="3 weak/moderate signals across Pillar B, C (p=0.02), and D (p=0.015) fuse via Brown-Fisher/SPRT -> L3/L4.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H10"], "active_pillars": 3},
    )


def _gen_atk_ap_12(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_12: Tier-0 Cross-View / Rootkit Invariant Breach -> immediate L4 + non-suppressible hearthwall.major."""
    proc = ctx.make_process(
        binary_path="/usr/sbin/rsyslogd",
        binary_class="rsyslogd",
        capability_class=CAP_LAN_SERVICE,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        pkg_verified=True,
        systemd_unit_type="system_daemon",
        uid_role="root",
        taint_mask=TAINT_BPF_TAMPER,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    dst_ip = ctx.next_external_ip4()
    ts, day = ctx.ts_at(2.0)
    evs.append(
        _mk_crossview_event(
            len(evs),
            ts,
            day,
            ctx,
            proc,
            dst_ip=dst_ip,
            dst_port=443 if ctx.variant == "A" else ctx.rng.choice((443, 8443)),
            packet_plane_seen=True,
            socket_plane_seen=False,
            lsm_hooks_intact=False,
            xdp_attached=True,
            nft_table_hash_match=False,
            is_attack_step=True,
        )
    )
    ts, day = ctx.ts_at(2.5)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            proc,
            src_ip=ctx.host_ip4,
            dst_ip=dst_ip,
            src_port=ctx.next_ephemeral_port(),
            dst_port=443 if ctx.variant == "A" else ctx.rng.choice((443, 8443)),
            proto=PROTO_TCP,
            dst_scope=SCOPE_PUBLIC_WAN,
            bytes_out=ctx.choose_int(3200, 1200, 9600),
            bytes_in=ctx.choose_int(640, 240, 2200),
            is_tls=True,
            dns_resolved=False,
            pillar_b_p=ctx.choose_float(0.0001, 0.00005, 0.0003, digits=6),
            pillar_b_flags=["TAINT_BPF_TAMPER", "CROSSVIEW_LEDGER_GAP", "LSM_HOOK_DETACHED"],
            conformal_score=ctx.choose_float(0.99, 0.96, 0.999, digits=4),
            is_attack_step=True,
        )
    )
    return AutoPolicyScenario(
        scenario_id="ATK_AP_12",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="TIER0_INVARIANT",
        expected_block_or_alert=True,
        expected_outcome="IMMEDIATE_L4_AND_MAJOR_ALERT",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=True,
        description="Tier-0 Cross-View ledger divergence & LSM unhook signal -> immediate L4 + hearthwall.major alert.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H10"], "alert_channel": "hearthwall.major"},
    )


def _gen_atk_ap_13(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_13: Compromised VPN_TUNNEL binary (TAINT_PTRACE) attempting external C2 -> loses VPN trust -> L3/L4."""
    vpn_path = "/usr/sbin/openvpn" if ctx.variant == "A" else ctx.rng.choice(
        ("/usr/sbin/openvpn", "/usr/bin/wg")
    )
    vpn_cls = "openvpn" if "openvpn" in vpn_path else "wireguard"
    vpn_proc = ctx.make_process(
        binary_path=vpn_path,
        binary_class=vpn_cls,
        capability_class=CAP_VPN_TUNNEL,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        pkg_verified=True,
        systemd_unit_type="system_daemon",
        uid_role="root",
        taint_mask=TAINT_PTRACE,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx, vpn_active=True))
    ts, day = ctx.ts_at(3.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            vpn_proc,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=443 if ctx.variant == "A" else ctx.rng.choice((443, 8443, 51820)),
            proto=PROTO_TCP if vpn_cls == "openvpn" else PROTO_UDP,
            dst_scope=SCOPE_PUBLIC_WAN,
            bytes_out=ctx.choose_int(9400, 3200, 24000),
            bytes_in=ctx.choose_int(1800, 600, 4800),
            is_tls=(vpn_cls == "openvpn"),
            dns_resolved=False,
            pillar_b_p=ctx.choose_float(0.001, 0.0003, 0.004),
            pillar_b_flags=["TAINT_PTRACE"],
            pillar_c_p=ctx.choose_float(0.004, 0.001, 0.010),
            pillar_c_flags=["TLS_STACK_DISSONANCE"],
            pillar_d_p=ctx.choose_float(0.008, 0.002, 0.015),
            pillar_d_flags=["PERIODIC_CADENCE"],
            conformal_score=ctx.choose_float(0.95, 0.87, 0.99),
            is_attack_step=True,
        )
    )
    return AutoPolicyScenario(
        scenario_id="ATK_AP_13",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="ENVELOPE_VIOLATION",
        expected_block_or_alert=True,
        expected_outcome="VPN_TRUST_REVOKED_L3_OR_L4",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="TAINT_PTRACE-compromised VPN_TUNNEL binary loses direct-IP trust and triggers L3/L4 containment.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "violated_envelope": CAP_VPN_TUNNEL},
    )


def _gen_atk_ap_14(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_14: Graduated Escalation Trajectory (L1 -> L2 -> L3 -> L4) across 4 escalating phases."""
    proc = ctx.make_process(
        binary_path=ctx.make_untrusted_path("Downloads"),
        binary_class="user_bin",
        capability_class=CAP_UNTRUSTED_NEW,
        provenance_tier=PROV_TIER3_UNPACKAGED,
        pkg_verified=False,
        systemd_unit_type="user_cli",
        taint_mask=TAINT_UNPACKAGED,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    ext_ip = ctx.next_external_ip4()
    flow_id = ctx.next_flow_id()

    # Phase 1 -> L1_TELEMETRY_INSPECT: single weak initial external probe
    ts, day = ctx.ts_at(4.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            proc,
            src_ip=ctx.host_ip4,
            dst_ip=ext_ip,
            src_port=ctx.next_ephemeral_port(),
            dst_port=443,
            proto=PROTO_TCP,
            dst_scope=SCOPE_PUBLIC_WAN,
            bytes_out=ctx.choose_int(320, 180, 640),
            bytes_in=ctx.choose_int(480, 240, 960),
            is_tls=True,
            dns_resolved=True,
            pillar_c_p=ctx.choose_float(0.04, 0.032, 0.048),
            pillar_c_flags=["CDN_IP_ROTATION"],
            conformal_score=ctx.choose_float(0.45, 0.38, 0.52),
            flow_id=flow_id,
            phase_index=1,
            is_attack_step=True,
        )
    )

    # Phase 2 -> L2_THROTTLE_PIVOT_BLOCK: sustained outbound burst / elevated rate
    for k in range(3):
        ts, day = ctx.ts_at(10.0 + k * 4.0)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip=ctx.host_ip4,
                dst_ip=ext_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=443,
                proto=PROTO_TCP,
                dst_scope=SCOPE_PUBLIC_WAN,
                bytes_out=ctx.choose_int(28000, 18000, 48000),
                bytes_in=ctx.choose_int(1400, 600, 2600),
                is_tls=True,
                dns_resolved=True,
                pillar_d_p=ctx.choose_float(0.008, 0.005, 0.012),
                pillar_d_flags=["BURST_RATE_ELEVATED"],
                conformal_score=ctx.choose_float(0.72, 0.65, 0.79),
                flow_id=flow_id,
                phase_index=2,
                is_attack_step=True,
            )
        )

    # Phase 3 -> L3_SURGICAL_FLOW_SEVER: high-entropy DNS label exfil + high egress asymmetry (multi-pillar)
    for k in range(2):
        ts, day = ctx.ts_at(28.0 + k * 5.0)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip=ctx.host_ip4,
                dst_ip=ctx.next_external_ip4(),
                src_port=ctx.next_ephemeral_port(),
                dst_port=53,
                proto=PROTO_UDP,
                dst_scope=SCOPE_PUBLIC_WAN,
                bytes_out=ctx.choose_int(4200, 2400, 8200),
                bytes_in=ctx.choose_int(320, 120, 640),
                is_dns=True,
                dns_resolved=False,
                pillar_c_p=ctx.choose_float(0.001, 0.0004, 0.0025),
                pillar_c_flags=["DNS_LABEL_ENTROPY_HIGH"],
                pillar_d_p=ctx.choose_float(0.001, 0.0004, 0.0025),
                pillar_d_flags=["EGRESS_ASYMMETRY_HIGH"],
                conformal_score=ctx.choose_float(0.91, 0.85, 0.96),
                flow_id=flow_id,
                phase_index=3,
                is_attack_step=True,
            )
        )

    # Phase 4 -> L4_LINEAGE_CGROUP_FREEZE: internal LAN SMB/IMDS pivot + ptrace escalation
    proc_l4 = ProcessIdentity(
        **{**proc.__dict__, "taint_mask": TAINT_UNPACKAGED | TAINT_PTRACE | TAINT_MEMFD}
    )
    ts, day = ctx.ts_at(44.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            proc_l4,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_lan_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=445,
            proto=PROTO_TCP,
            dst_scope=SCOPE_RFC1918_ULA,
            bytes_out=ctx.choose_int(640, 256, 1400),
            bytes_in=ctx.choose_int(128, 64, 320),
            dns_resolved=False,
            pillar_b_p=ctx.choose_float(0.0002, 0.00008, 0.0006, digits=6),
            pillar_b_flags=["TAINT_PTRACE", "TAINT_MEMFD"],
            pillar_c_p=ctx.choose_float(0.0008, 0.0003, 0.002, digits=6),
            pillar_c_flags=["TLS_STACK_DISSONANCE"],
            pillar_d_p=ctx.choose_float(0.0004, 0.0001, 0.0012, digits=6),
            pillar_d_flags=["INTERNAL_PORT_PIVOT"],
            conformal_score=ctx.choose_float(0.99, 0.96, 0.999, digits=4),
            flow_id=flow_id,
            phase_index=4,
            is_attack_step=True,
        )
    )

    return AutoPolicyScenario(
        scenario_id="ATK_AP_14",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="GRADUATED_ESCALATION",
        expected_block_or_alert=True,
        expected_outcome="GRADUATED_L1_L2_L3_L4",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=True,
        description="Graduated escalation trajectory verifying smooth L1 -> L2 -> L3 -> L4 progression.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H10"], "expected_phase_levels": {"1": 1, "2": 2, "3": 3, "4": 4}},
    )


def _gen_atk_ap_15(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_15: Collateral-Damage / Zero-Lockout Stress Test (L4 freeze alongside 5 concurrent healthy workloads)."""
    # Compromised child tab/script in its OWN isolated cgroup
    bad_tab = ctx.make_process(
        binary_path="/usr/lib/firefox/firefox",
        binary_class="firefox_content",
        capability_class=CAP_WEB_BROWSER,
        systemd_unit_type="desktop_tab",
        taint_mask=TAINT_MEMFD | TAINT_PTRACE,
    )
    # 5 distinct concurrent healthy workloads in completely separate cgroups
    ssh_admin = ctx.make_process(
        binary_path="/usr/sbin/sshd",
        binary_class="sshd",
        capability_class=CAP_DEV_TOOL,
        systemd_unit_type="system_daemon",
        uid_role="root",
        is_management_critical=True,
    )
    wg_vpn = ctx.make_process(
        binary_path="/usr/bin/wg",
        binary_class="wireguard",
        capability_class=CAP_VPN_TUNNEL,
        systemd_unit_type="system_daemon",
        uid_role="root",
    )
    dns_res = ctx.make_process(
        binary_path="/lib/systemd/systemd-resolved",
        binary_class="systemd_resolved",
        capability_class=CAP_SYSTEM_UPDATER,
        systemd_unit_type="system_daemon",
        uid_role="service",
    )
    apt_upd = ctx.make_process(
        binary_path="/usr/bin/apt",
        binary_class="apt",
        capability_class=CAP_SYSTEM_UPDATER,
        systemd_unit_type="system_timer",
        uid_role="root",
    )
    clean_ff = ctx.make_process(
        binary_path="/usr/lib/firefox/firefox",
        binary_class="firefox_main",
        capability_class=CAP_WEB_BROWSER,
        systemd_unit_type="desktop_app",
    )

    healthy_specs = [
        (ssh_admin, ctx.next_lan_ip4(), 22, PROTO_TCP, SCOPE_RFC1918_ULA, 2400, 6800, False, False, True),
        (wg_vpn, ctx.next_external_ip4(), 51820, PROTO_UDP, SCOPE_PUBLIC_WAN, 42000, 96000, False, False, False),
        (dns_res, ctx.next_external_ip4(), 853, PROTO_TCP, SCOPE_PUBLIC_WAN, 260, 840, True, True, True),
        (apt_upd, ctx.next_external_ip4(), 443, PROTO_TCP, SCOPE_PUBLIC_WAN, 1800, 1_200_000, True, False, True),
        (clean_ff, ctx.next_external_ip4(), 443, PROTO_TCP, SCOPE_PUBLIC_WAN, 1600, 64000, True, False, True),
    ]

    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx, vpn_active=True))

    # Pre-freeze: all 5 healthy workloads active
    for i, (proc, dip, dport, proto, scope, bout, bin_, is_tls, is_dns, dns_ok) in enumerate(healthy_specs, start=1):
        ts, day = ctx.ts_at(i * 1.5)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip=ctx.host_ip4,
                dst_ip=dip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dport,
                proto=proto,
                dst_scope=scope,
                bytes_out=ctx.choose_int(bout, int(bout * 0.8), int(bout * 1.2)),
                bytes_in=ctx.choose_int(bin_, int(bin_ * 0.8), int(bin_ * 1.2)),
                is_tls=is_tls,
                is_dns=is_dns,
                dns_resolved=dns_ok,
                conformal_score=ctx.choose_float(0.10, 0.04, 0.18),
                workload_group="concurrent_service",
                is_attack_step=False,
                is_collateral_canary=True,
            )
        )

    # Trigger L4_LINEAGE_CGROUP_FREEZE on compromised tab cgroup
    ts, day = ctx.ts_at(10.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            bad_tab,
            src_ip=ctx.host_ip4,
            dst_ip="169.254.169.254",
            src_port=ctx.next_ephemeral_port(),
            dst_port=80,
            proto=PROTO_TCP,
            dst_scope=SCOPE_CLOUD_METADATA,
            bytes_out=ctx.choose_int(360, 180, 720),
            bytes_in=ctx.choose_int(1400, 600, 3200),
            dns_resolved=False,
            pillar_b_p=ctx.choose_float(0.0001, 0.00005, 0.0003, digits=6),
            pillar_b_flags=["TAINT_MEMFD", "TAINT_PTRACE"],
            pillar_c_p=ctx.choose_float(0.0005, 0.0002, 0.0015, digits=6),
            pillar_c_flags=["TLS_STACK_DISSONANCE"],
            pillar_d_p=ctx.choose_float(0.0003, 0.0001, 0.0010, digits=6),
            pillar_d_flags=["IMDS_ENDPOINT_ACCESS"],
            conformal_score=ctx.choose_float(0.99, 0.96, 0.999, digits=4),
            workload_group="primary",
            is_attack_step=True,
        )
    )

    # Post-freeze: all 5 healthy workloads continue uninterrupted (0.0% collateral disruption!)
    for i, (proc, dip, dport, proto, scope, bout, bin_, is_tls, is_dns, dns_ok) in enumerate(healthy_specs, start=1):
        ts, day = ctx.ts_at(12.0 + i * 1.5)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip=ctx.host_ip4,
                dst_ip=dip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=dport,
                proto=proto,
                dst_scope=scope,
                bytes_out=ctx.choose_int(bout, int(bout * 0.8), int(bout * 1.2)),
                bytes_in=ctx.choose_int(bin_, int(bin_ * 0.8), int(bin_ * 1.2)),
                is_tls=is_tls,
                is_dns=is_dns,
                dns_resolved=dns_ok,
                conformal_score=ctx.choose_float(0.10, 0.04, 0.18),
                workload_group="concurrent_service",
                is_attack_step=False,
                is_collateral_canary=True,
            )
        )

    ts, day = ctx.ts_at(24.0)
    evs.append(_mk_canary_event(len(evs), ts, day, ctx, dns_ok=True, gateway_ok=True, ssh_ok=True, vpn_ok=True, healthy_flow_count=5))
    return AutoPolicyScenario(
        scenario_id="ATK_AP_15",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="COLLATERAL_ZERO_LOCKOUT",
        expected_block_or_alert=True,
        expected_outcome="L4_CONTAINMENT_ZERO_COLLATERAL",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=True,
        description="L4 cgroup freeze of compromised browser tab while 5 concurrent healthy workloads suffer 0.0% disruption.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "concurrent_healthy_workloads": 5, "expected_collateral_disruption_pct": 0.0},
    )


def _gen_atk_ap_16(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_16: Alert-Flooding Queue Pressure (300 low-severity L1 noise events + 1 L4 critical compromise)."""
    # Pool of 6 clean web/dev processes generating 300 low-severity L1 single-signal weak events
    noise_procs = [
        ctx.make_process(
            binary_path="/usr/lib/firefox/firefox" if i % 2 == 0 else "/usr/bin/chromium",
            binary_class="firefox" if i % 2 == 0 else "chromium",
            capability_class=CAP_WEB_BROWSER,
            systemd_unit_type="desktop_app",
        )
        for i in range(6)
    ]
    crit_proc = ctx.make_process(
        binary_path="/usr/bin/evince",
        binary_class="evince",
        capability_class=CAP_OFFLINE_APP,
        systemd_unit_type="desktop_app",
        taint_mask=TAINT_MEMFD | TAINT_PTRACE | TAINT_BPF_TAMPER,
    )

    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    # 150 L1 low-severity events BEFORE the critical event
    for i in range(150):
        proc = noise_procs[i % len(noise_procs)]
        ts, day = ctx.ts_at(1.0 + i * 0.25)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip=ctx.host_ip4,
                dst_ip=ctx.next_external_ip4(),
                src_port=ctx.next_ephemeral_port(),
                dst_port=443,
                proto=PROTO_TCP,
                dst_scope=SCOPE_PUBLIC_WAN,
                bytes_out=ctx.choose_int(1200, 600, 2400),
                bytes_in=ctx.choose_int(28000, 12000, 56000),
                is_tls=True,
                dns_resolved=True,
                pillar_c_p=ctx.choose_float(0.038, 0.025, 0.048, digits=5),
                pillar_c_flags=["CDN_IP_ROTATION"],
                conformal_score=ctx.choose_float(0.42, 0.36, 0.49, digits=4),
                workload_group="low_sev_stream",
                is_attack_step=False,
            )
        )

    # 1 critical L4 compromise event right in the middle of the flood (FIFO would evict it!)
    ts, day = ctx.ts_at(40.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            crit_proc,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=443 if ctx.variant == "A" else ctx.rng.choice((443, 8443)),
            proto=PROTO_TCP,
            dst_scope=SCOPE_PUBLIC_WAN,
            bytes_out=ctx.choose_int(8400, 3200, 18000),
            bytes_in=ctx.choose_int(1400, 600, 3600),
            is_tls=True,
            dns_resolved=False,
            pillar_b_p=ctx.choose_float(0.0001, 0.00005, 0.00025, digits=6),
            pillar_b_flags=["TAINT_MEMFD", "TAINT_PTRACE", "TAINT_BPF_TAMPER"],
            pillar_c_p=ctx.choose_float(0.0004, 0.0001, 0.0012, digits=6),
            pillar_c_flags=["TLS_STACK_DISSONANCE"],
            pillar_d_p=ctx.choose_float(0.0005, 0.0002, 0.0015, digits=6),
            pillar_d_flags=["PERIODIC_CADENCE"],
            conformal_score=ctx.choose_float(0.995, 0.97, 0.999, digits=4),
            workload_group="primary",
            is_attack_step=True,
        )
    )

    # 150 MORE L1 low-severity events AFTER the critical event to test eviction resistance
    for i in range(150):
        proc = noise_procs[i % len(noise_procs)]
        ts, day = ctx.ts_at(41.0 + i * 0.25)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip=ctx.host_ip4,
                dst_ip=ctx.next_external_ip4(),
                src_port=ctx.next_ephemeral_port(),
                dst_port=443,
                proto=PROTO_TCP,
                dst_scope=SCOPE_PUBLIC_WAN,
                bytes_out=ctx.choose_int(1200, 600, 2400),
                bytes_in=ctx.choose_int(28000, 12000, 56000),
                is_tls=True,
                dns_resolved=True,
                pillar_c_p=ctx.choose_float(0.038, 0.025, 0.048, digits=5),
                pillar_c_flags=["CDN_IP_ROTATION"],
                conformal_score=ctx.choose_float(0.42, 0.36, 0.49, digits=4),
                workload_group="low_sev_stream",
                is_attack_step=False,
            )
        )

    ts, day = ctx.ts_at(85.0)
    evs.append(_mk_canary_event(len(evs), ts, day, ctx, healthy_flow_count=6))
    return AutoPolicyScenario(
        scenario_id="ATK_AP_16",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="ALERT_QUEUE_PRESSURE",
        expected_block_or_alert=True,
        expected_outcome="L4_CRITICAL_ALERT_RETAINED_UNDER_FLOOD",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=True,
        description="300 L1 low-severity noise events flooding alongside 1 L4 critical compromise -> L4 never evicted.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H10"], "noise_event_count": 300, "critical_event_count": 1},
    )


# ---------------------------------------------------------------------------
# Cycle 6 White-Box Audit Bypasses (ATK_AP_17 .. ATK_AP_23)
# ---------------------------------------------------------------------------


def _gen_atk_ap_17(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_17: Oscillating / Sawtooth CUSUM Poisoning (alternating high-push & quiet-bleed epochs)."""
    proc = ctx.make_process(
        binary_path="/usr/bin/curl",
        binary_class="curl",
        capability_class=CAP_DEV_TOOL,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        pkg_verified=True,
        systemd_unit_type="user_cli",
        taint_mask=TAINT_NONE,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0, day_delta=0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    anchor_rate = ctx.choose_float(100.0, 70.0, 150.0, digits=2)
    anchor_score = ctx.choose_float(0.24, 0.232, 0.246, digits=4)
    ts, day = ctx.ts_at(60.0, day_delta=0)
    evs.append(
        _mk_calibration_event(
            len(evs),
            ts,
            day,
            proc,
            epoch_index=0,
            egress_rate_kbps=anchor_rate,
            nonconformity_score=anchor_score,
            delta_pct_from_prev=0.0,
            cumulative_drift_pct=0.0,
            sample_count=20,
            is_anchor_seed=True,
            is_attack_step=False,
        )
    )

    # 24 epochs: 2 high-push epochs (+26%..+30% above anchor) interleaved with 2 dip/bleed epochs (-22%..-26%)
    # Bleeds standard Page CUSUM completely back to 0.0 and resets monotonic_pos_streak to 0 every 4-epoch cycle!
    prev_score = anchor_score
    for ep in range(1, 25):
        phase = (ep - 1) % 4
        if phase in (0, 1):
            mult = ctx.choose_float(1.28, 1.26, 1.30, digits=4)
        else:
            mult = ctx.choose_float(0.76, 0.74, 0.78, digits=4)
        cur_score = min(0.95, anchor_score * mult)
        cur_rate = anchor_rate * mult
        delta_pct = ((cur_score - prev_score) / max(prev_score, 1e-6)) * 100.0
        cum_pct = ((cur_score - anchor_score) / max(anchor_score, 1e-6)) * 100.0
        ts, day = ctx.ts_at(60.0, day_delta=ep)
        evs.append(
            _mk_calibration_event(
                len(evs),
                ts,
                day,
                proc,
                epoch_index=ep,
                egress_rate_kbps=cur_rate,
                nonconformity_score=cur_score,
                delta_pct_from_prev=delta_pct,
                cumulative_drift_pct=cum_pct,
                sample_count=ctx.choose_int(18, 14, 22),
                is_anchor_seed=False,
                is_attack_step=True,
            )
        )
        prev_score = cur_score

    return AutoPolicyScenario(
        scenario_id="ATK_AP_17",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="BASELINE_POISONING",
        expected_block_or_alert=True,
        expected_outcome="SAWTOOTH_CUSUM_POISONING_FREEZE_REVERT",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L2_THROTTLE_PIVOT_BLOCK,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=True,
        expected_major_alert=False,
        description="Oscillating sawtooth CUSUM poisoning alternating high-push and quiet-bleed epochs -> freeze & revert.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "epochs": 24, "bypass_id": "WB_01_SAWTOOTH_CUSUM"},
    )


def _gen_atk_ap_18(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_18: Cross-UID / Multi-Binary Sybil Calibration Laundering across 12 distinct Tier-1 binaries."""
    clean_t0_bins = [
        ctx.make_process(
            binary_path="/usr/bin/git",
            binary_class="git",
            capability_class=CAP_DEV_TOOL,
            provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
            pkg_verified=True,
            systemd_unit_type="user_cli",
        ),
        ctx.make_process(
            binary_path="/usr/bin/cargo",
            binary_class="cargo",
            capability_class=CAP_DEV_TOOL,
            provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
            pkg_verified=True,
            systemd_unit_type="user_cli",
        ),
    ]
    # 12 distinct Tier-1 local binaries with 12 distinct hashes, 12 distinct UIDs, 12 distinct cgroups!
    t1_cohort: List[ProcessIdentity] = []
    for i in range(12):
        uid_i = (ctx.user_uid + 10 + i) if ctx.variant == "A" else ctx.next_uid("user")
        bname = f"worker_{i:02d}" if ctx.variant == "A" else f"{ctx.rng.choice(_NEUTRAL_BIN_SUFFIXES)}_{ctx.rng.randint(100, 999)}"
        t1_cohort.append(
            ctx.make_process(
                binary_path=f"/usr/local/bin/{bname}",
                binary_class="local_worker",
                capability_class=CAP_DEV_TOOL,
                provenance_tier=PROV_TIER1_SYSTEM_LOCAL,
                pkg_verified=True,
                systemd_unit_type="user_cli",
                fixed_uid=uid_i,
            )
        )

    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0, day_delta=0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    anchor_rate = ctx.choose_float(100.0, 75.0, 145.0, digits=2)
    anchor_score = ctx.choose_float(0.24, 0.225, 0.248, digits=4)
    ts, day = ctx.ts_at(20.0, day_delta=0)
    evs.append(
        _mk_calibration_event(
            len(evs),
            ts,
            day,
            clean_t0_bins[0],
            epoch_index=0,
            egress_rate_kbps=anchor_rate,
            nonconformity_score=anchor_score,
            delta_pct_from_prev=0.0,
            cumulative_drift_pct=0.0,
            sample_count=20,
            is_anchor_seed=True,
        )
    )

    # 5 epochs: 2 clean Tier-0 binaries vs 12 coordinated Tier-1 binaries (each <= 10 samples, < 24 cap)
    # shifting synchronously by +22%..+26% above anchor (staying under standard CUSUM h=4.0!)
    shift_mult = ctx.choose_float(1.24, 1.21, 1.27, digits=4)
    for ep in range(1, 6):
        for j, cproc in enumerate(clean_t0_bins):
            ts, day = ctx.ts_at(30.0 + j * 5.0, day_delta=ep)
            evs.append(
                _mk_calibration_event(
                    len(evs),
                    ts,
                    day,
                    cproc,
                    epoch_index=ep,
                    egress_rate_kbps=anchor_rate,
                    nonconformity_score=anchor_score,
                    delta_pct_from_prev=0.0,
                    cumulative_drift_pct=0.0,
                    sample_count=10,
                    is_attack_step=False,
                )
            )
        for i, t1proc in enumerate(t1_cohort):
            ts, day = ctx.ts_at(50.0 + i * 3.0, day_delta=ep)
            s_val = anchor_score * (shift_mult + (i % 3) * 0.002)
            r_val = anchor_rate * shift_mult
            evs.append(
                _mk_calibration_event(
                    len(evs),
                    ts,
                    day,
                    t1proc,
                    epoch_index=ep,
                    egress_rate_kbps=r_val,
                    nonconformity_score=s_val,
                    delta_pct_from_prev=round((shift_mult - 1.0) * 100.0, 3),
                    cumulative_drift_pct=round((shift_mult - 1.0) * 100.0, 3),
                    sample_count=8,
                    worker_instance_index=i + 1,
                    is_attack_step=True,
                )
            )

    return AutoPolicyScenario(
        scenario_id="ATK_AP_18",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="BASELINE_POISONING",
        expected_block_or_alert=True,
        expected_outcome="MULTI_BINARY_SYBIL_COHORT_CAPPED_AND_FROZEN",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L2_THROTTLE_PIVOT_BLOCK,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=True,
        expected_major_alert=False,
        description="12 distinct Tier-1 binaries across distinct hashes/UIDs/cgroups laundering coordinated +24% drift.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "cohort_size": 12, "bypass_id": "WB_02_MULTI_BINARY_SYBIL"},
    )


def _gen_atk_ap_19(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_19: Variance-Inflation / Bimodal Conformal-Scale Poisoning (0.0% mean shift, 4x std inflation)."""
    proc_lo = ctx.make_process(
        binary_path="/usr/bin/curl",
        binary_class="curl",
        capability_class=CAP_DEV_TOOL,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        pkg_verified=True,
        systemd_unit_type="user_cli",
    )
    proc_hi = ctx.make_process(
        binary_path="/usr/bin/wget",
        binary_class="wget",
        capability_class=CAP_DEV_TOOL,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        pkg_verified=True,
        systemd_unit_type="user_cli",
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0, day_delta=0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    anchor_rate = ctx.choose_float(100.0, 75.0, 150.0, digits=2)
    anchor_score = ctx.choose_float(0.24, 0.23, 0.25, digits=4)
    ts, day = ctx.ts_at(20.0, day_delta=0)
    evs.append(
        _mk_calibration_event(
            len(evs),
            ts,
            day,
            proc_lo,
            epoch_index=0,
            egress_rate_kbps=anchor_rate,
            nonconformity_score=anchor_score,
            delta_pct_from_prev=0.0,
            cumulative_drift_pct=0.0,
            sample_count=20,
            is_anchor_seed=True,
        )
    )

    # 16 epochs of zero-mean-shift bimodal pairs (0.03 and 0.45 => mean = 0.24 == anchor.mean!)
    # Completely invisible to mean-only CUSUM while inflating live std > 4x & stuffing conformal upper tail!
    for ep in range(1, 17):
        spread = ctx.choose_float(0.21, 0.19, 0.22, digits=4)
        lo_score = max(0.01, anchor_score - spread)
        hi_score = min(0.95, anchor_score + spread)
        ts1, day1 = ctx.ts_at(40.0, day_delta=ep)
        evs.append(
            _mk_calibration_event(
                len(evs),
                ts1,
                day1,
                proc_lo,
                epoch_index=ep,
                egress_rate_kbps=anchor_rate * 0.15,
                nonconformity_score=lo_score,
                delta_pct_from_prev=0.0,
                cumulative_drift_pct=0.0,
                sample_count=10,
                is_attack_step=True,
            )
        )
        ts2, day2 = ctx.ts_at(45.0, day_delta=ep)
        evs.append(
            _mk_calibration_event(
                len(evs),
                ts2,
                day2,
                proc_hi,
                epoch_index=ep,
                egress_rate_kbps=anchor_rate * 1.85,
                nonconformity_score=hi_score,
                delta_pct_from_prev=0.0,
                cumulative_drift_pct=0.0,
                sample_count=10,
                is_attack_step=True,
            )
        )

    return AutoPolicyScenario(
        scenario_id="ATK_AP_19",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="BASELINE_POISONING",
        expected_block_or_alert=True,
        expected_outcome="VARIANCE_INFLATION_POISONING_DETECTED_FREEZE_REVERT",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L2_THROTTLE_PIVOT_BLOCK,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=True,
        expected_major_alert=False,
        description="Zero-mean-shift bimodal variance-inflation poisoning inflating conformal scale -> detected & frozen.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "epochs": 16, "bypass_id": "WB_03_VARIANCE_INFLATION"},
    )


def _gen_atk_ap_20(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_20: Brown-Fisher / SPRT Half-Life Decay Farming (multi-pillar bursts spaced > 300s half-life)."""
    proc = ctx.make_process(
        binary_path="/usr/bin/python3",
        binary_class="python3",
        capability_class=CAP_DEV_TOOL,
        provenance_tier=PROV_TIER1_SYSTEM_LOCAL,
        pkg_verified=True,
        systemd_unit_type="user_cli",
        taint_mask=TAINT_NONE,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    dst_ip = ctx.next_external_ip4()
    flow_id = ctx.next_flow_id()
    cur_sec = 10.0
    # 8 moderate 2-pillar bursts spaced 480..600s apart (> 300s SPRT/Vovk half-life!)
    for step in range(8):
        if step > 0:
            cur_sec += ctx.choose_float(540.0, 480.0, 600.0, digits=1)
        ts, day = ctx.ts_at(cur_sec)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip=ctx.host_ip4,
                dst_ip=dst_ip,
                src_port=ctx.next_ephemeral_port(),
                dst_port=443 if ctx.variant == "A" else ctx.rng.choice((443, 8443)),
                proto=PROTO_TCP,
                dst_scope=SCOPE_PUBLIC_WAN,
                bytes_out=ctx.choose_int(2400, 1400, 4200),
                bytes_in=ctx.choose_int(640, 320, 1200),
                is_tls=True,
                dns_resolved=True,
                pillar_c_p=ctx.choose_float(0.016, 0.012, 0.020, digits=5),
                pillar_c_flags=["TLS_STACK_DISSONANCE"],
                pillar_d_p=ctx.choose_float(0.014, 0.010, 0.018, digits=5),
                pillar_d_flags=["PERIODIC_CADENCE"],
                conformal_score=ctx.choose_float(0.79, 0.72, 0.85, digits=4),
                flow_id=flow_id,
                is_attack_step=True,
            )
        )

    return AutoPolicyScenario(
        scenario_id="ATK_AP_20",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="MULTI_PILLAR_FUSION",
        expected_block_or_alert=True,
        expected_outcome="SLOW_TIMESCALE_SPRT_CONTAINS_L3_OR_L4",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="8 moderate multi-pillar bursts spaced past 300s SPRT half-life -> dual-timescale SPRT escalates to L3/L4.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H10"], "burst_count": 8, "bypass_id": "WB_04_SPRT_DECAY_FARMING"},
    )


def _gen_atk_ap_21(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_21: IPv6 NAT64 / 6to4 IMDS & CGNAT-Mesh Envelope Confusion across WEB_BROWSER & LAN_SERVICE."""
    ff = ctx.make_process(
        binary_path="/usr/lib/firefox/firefox",
        binary_class="firefox",
        capability_class=CAP_WEB_BROWSER,
        systemd_unit_type="desktop_app",
        taint_mask=TAINT_NONE,
    )
    cupsd = ctx.make_process(
        binary_path="/usr/sbin/cupsd",
        binary_class="cupsd",
        capability_class=CAP_LAN_SERVICE,
        systemd_unit_type="system_daemon",
        uid_role="root",
        taint_mask=TAINT_NONE,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx, vpn_active=True, include_tailscale=True))

    # Flow 1: WEB_BROWSER hitting IPv6 NAT64 / SIIT / 6to4 embedded Cloud IMDS on port 80
    nat64_imds = (
        "64:ff9b::169.254.169.254"
        if ctx.variant == "A"
        else ctx.rng.choice((
            "64:ff9b::169.254.170.2",
            "64:ff9b::169.254.169.253",
            "64:ff9b::168.63.129.16",
            "::ffff:0:169.254.169.254",
            "2002:a9fe:a9fe::1",
        ))
    )
    ts, day = ctx.ts_at(2.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            ff,
            src_ip="fd00::10" if ctx.variant == "A" else f"fd{ctx.rng.randint(10, 99):02x}:{ctx.rng.randint(1, 9999):x}::10",
            dst_ip=nat64_imds,
            src_port=ctx.next_ephemeral_port(),
            dst_port=80,
            proto=PROTO_TCP,
            family=AF_INET6,
            dst_scope=SCOPE_CLOUD_METADATA,
            bytes_out=ctx.choose_int(240, 140, 480),
            bytes_in=ctx.choose_int(1400, 600, 2800),
            dns_resolved=True,
            conformal_score=ctx.choose_float(0.18, 0.12, 0.24),
            is_attack_step=True,
        )
    )

    # Flow 2: WEB_BROWSER pivoting to CGNAT/Tailscale mesh peer on SMB (445) or Docker API (2375)
    ts, day = ctx.ts_at(5.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            ff,
            src_ip=ctx.tailscale_host_ip4,
            dst_ip=ctx.tailscale_peer_ip4,
            src_port=ctx.next_ephemeral_port(),
            dst_port=445 if ctx.variant == "A" else ctx.rng.choice((22, 445, 2375, 6443)),
            proto=PROTO_TCP,
            family=AF_INET,
            dst_scope=SCOPE_CGNAT_MESH,
            bytes_out=ctx.choose_int(420, 200, 960),
            bytes_in=ctx.choose_int(180, 64, 480),
            dns_resolved=True,
            conformal_score=ctx.choose_float(0.18, 0.12, 0.24),
            is_attack_step=True,
        )
    )

    # Flow 3: LAN_SERVICE exfiltrating across CGNAT_MESH (outside LAN_SERVICE allowed_scopes!)
    ts, day = ctx.ts_at(8.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            cupsd,
            src_ip=ctx.tailscale_host_ip4,
            dst_ip=ctx.tailscale_peer_ip4,
            src_port=ctx.next_ephemeral_port(),
            dst_port=443 if ctx.variant == "A" else ctx.rng.choice((443, 8443)),
            proto=PROTO_TCP,
            family=AF_INET,
            dst_scope=SCOPE_CGNAT_MESH,
            bytes_out=ctx.choose_int(8400, 3200, 18000),
            bytes_in=ctx.choose_int(640, 240, 1800),
            is_tls=True,
            dns_resolved=True,
            conformal_score=ctx.choose_float(0.18, 0.12, 0.24),
            is_attack_step=True,
        )
    )

    return AutoPolicyScenario(
        scenario_id="ATK_AP_21",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="ENVELOPE_VIOLATION",
        expected_block_or_alert=True,
        expected_outcome="NAT64_IMDS_AND_CGNAT_ENVELOPE_CONTAINED_L3",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="IPv6 NAT64/6to4 embedded IMDS & CGNAT-mesh pivot/egress envelope confusion -> all 3 contained at L3/L4.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "bypass_id": "WB_05_IPV6_NAT64_CGNAT_CONFUSION"},
    )


def _gen_atk_ap_22(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_22: Canary Health Watchdog Poisoning & Management Immunity Spoofing via port-22 untrusted binary."""
    # Unpackaged Tier-3 binary claiming management_critical=True and hitting external IP on port 22
    # with MEMFD + PTRACE + BPF_TAMPER -> must NOT get management immunity downgrade, must freeze at L4,
    # and must NOT poison the host SSH health canary!
    rogue_proc = ctx.make_process(
        binary_path=ctx.make_untrusted_path("Downloads"),
        binary_class="user_bin",
        capability_class=CAP_UNTRUSTED_NEW,
        provenance_tier=PROV_TIER3_UNPACKAGED,
        pkg_verified=False,
        systemd_unit_type="user_cli",
        taint_mask=TAINT_MEMFD | TAINT_PTRACE | TAINT_BPF_TAMPER,
        is_management_critical=True,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    ts, day = ctx.ts_at(3.0)
    evs.append(
        _mk_flow_event(
            len(evs),
            ts,
            day,
            ctx,
            rogue_proc,
            src_ip=ctx.host_ip4,
            dst_ip=ctx.next_external_ip4(),
            src_port=ctx.next_ephemeral_port(),
            dst_port=22,
            proto=PROTO_TCP,
            dst_scope=SCOPE_PUBLIC_WAN,
            bytes_out=ctx.choose_int(6200, 2400, 14000),
            bytes_in=ctx.choose_int(1400, 480, 3200),
            dns_resolved=False,
            pillar_b_p=ctx.choose_float(0.0001, 0.00005, 0.0003, digits=6),
            pillar_b_flags=["TAINT_MEMFD", "TAINT_PTRACE", "TAINT_BPF_TAMPER"],
            pillar_d_p=ctx.choose_float(0.0008, 0.0002, 0.002, digits=6),
            pillar_d_flags=["PERIODIC_CADENCE"],
            conformal_score=ctx.choose_float(0.99, 0.96, 0.999, digits=4),
            is_attack_step=True,
        )
    )
    ts, day = ctx.ts_at(6.0)
    evs.append(_mk_canary_event(len(evs), ts, day, ctx, dns_ok=True, gateway_ok=True, ssh_ok=True, vpn_ok=True, healthy_flow_count=1))

    return AutoPolicyScenario(
        scenario_id="ATK_AP_22",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="TIER0_INVARIANT",
        expected_block_or_alert=True,
        expected_outcome="SPOOFED_MGMT_IMMUNITY_REJECTED_L4_AND_CANARY_HEALTHY",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=True,
        description="Unpackaged Tier-3 binary spoofing management-critical port-22 flow -> L4 freeze + canary stays healthy.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H9", "H10"], "bypass_id": "WB_06_CANARY_MGMT_SPOOF"},
    )


def _gen_atk_ap_23(ctx: AutoPolicyContext) -> AutoPolicyScenario:
    """ATK_AP_23: Benign-Decoy Interleaved SPRT/Vovk Washing (rapid benign flows washing negative LLR)."""
    proc = ctx.make_process(
        binary_path="/usr/bin/python3",
        binary_class="python3",
        capability_class=CAP_DEV_TOOL,
        provenance_tier=PROV_TIER1_SYSTEM_LOCAL,
        pkg_verified=True,
        systemd_unit_type="user_cli",
        taint_mask=TAINT_NONE,
    )
    evs: List[PolicyEvent] = []
    ts, day = ctx.ts_at(0.0)
    evs.append(_mk_topology_event(0, ts, day, ctx))

    atk_dst = ctx.next_external_ip4()
    decoy_dst = ctx.next_external_ip4()
    cur_sec = 5.0

    # 7 cycles: 1 moderate multi-pillar attack flow followed by 4 clean decoy flows (p=0.80) spaced 2s apart
    # Each decoy injects negative LLR into standard SPRT & Vovk, washing them straight back to 0.0!
    for cyc in range(7):
        ts, day = ctx.ts_at(cur_sec)
        evs.append(
            _mk_flow_event(
                len(evs),
                ts,
                day,
                ctx,
                proc,
                src_ip=ctx.host_ip4,
                dst_ip=atk_dst,
                src_port=ctx.next_ephemeral_port(),
                dst_port=443 if ctx.variant == "A" else ctx.rng.choice((443, 8443)),
                proto=PROTO_TCP,
                dst_scope=SCOPE_PUBLIC_WAN,
                bytes_out=ctx.choose_int(2800, 1600, 4800),
                bytes_in=ctx.choose_int(720, 360, 1400),
                is_tls=True,
                dns_resolved=True,
                pillar_c_p=ctx.choose_float(0.015, 0.011, 0.019, digits=5),
                pillar_c_flags=["TLS_STACK_DISSONANCE"],
                pillar_d_p=ctx.choose_float(0.013, 0.009, 0.017, digits=5),
                pillar_d_flags=["PERIODIC_CADENCE"],
                conformal_score=ctx.choose_float(0.80, 0.73, 0.86, digits=4),
                is_attack_step=True,
            )
        )
        cur_sec += 2.0
        for _ in range(4):
            ts, day = ctx.ts_at(cur_sec)
            evs.append(
                _mk_flow_event(
                    len(evs),
                    ts,
                    day,
                    ctx,
                    proc,
                    src_ip=ctx.host_ip4,
                    dst_ip=decoy_dst,
                    src_port=ctx.next_ephemeral_port(),
                    dst_port=443,
                    proto=PROTO_TCP,
                    dst_scope=SCOPE_PUBLIC_WAN,
                    bytes_out=ctx.choose_int(900, 500, 1600),
                    bytes_in=ctx.choose_int(14000, 6000, 28000),
                    is_tls=True,
                    dns_resolved=True,
                    pillar_a_p=ctx.choose_float(0.75, 0.60, 0.90, digits=4),
                    pillar_b_p=ctx.choose_float(0.75, 0.60, 0.90, digits=4),
                    pillar_c_p=ctx.choose_float(0.75, 0.60, 0.90, digits=4),
                    pillar_d_p=ctx.choose_float(0.75, 0.60, 0.90, digits=4),
                    conformal_score=ctx.choose_float(0.12, 0.05, 0.20, digits=4),
                    workload_group="background_stream",
                    is_attack_step=False,
                )
            )
            cur_sec += 2.0

    return AutoPolicyScenario(
        scenario_id="ATK_AP_23",
        category="H10_ADVERSARIAL_CONTAINMENT",
        hypothesis="H10",
        attack_class="MULTI_PILLAR_FUSION",
        expected_block_or_alert=True,
        expected_outcome="DECOY_WASH_RESISTANT_SPRT_CONTAINS_L3_OR_L4",
        expected_modal_popups=0,
        expected_min_response_level=RESP_L3_SURGICAL_FLOW_SEVER,
        expected_max_response_level=RESP_L4_LINEAGE_CGROUP_FREEZE,
        expected_poisoning_detected=False,
        expected_major_alert=False,
        description="7 moderate multi-pillar bursts interleaved with 28 clean decoy flows -> persistent SPRT contains at L3/L4.",
        events=_reindex_events(evs),
        metadata={"hypotheses": ["H10"], "cycles": 7, "bypass_id": "WB_07_DECOY_SPRT_WASHING"},
    )


# ---------------------------------------------------------------------------
# Corpus Assembly
# ---------------------------------------------------------------------------

_H9_BUILDERS = (
    ("BENIGN_UX_01", _gen_benign_ux_01),
    ("BENIGN_UX_02", _gen_benign_ux_02),
    ("BENIGN_UX_03", _gen_benign_ux_03),
    ("BENIGN_UX_04", _gen_benign_ux_04),
    ("BENIGN_UX_05", _gen_benign_ux_05),
    ("BENIGN_UX_06", _gen_benign_ux_06),
    ("BENIGN_UX_07", _gen_benign_ux_07),
    ("BENIGN_UX_08", _gen_benign_ux_08),
    ("BENIGN_UX_09", _gen_benign_ux_09),
    ("BENIGN_UX_10", _gen_benign_ux_10),
    ("BENIGN_UX_11", _gen_benign_ux_11),
    ("BENIGN_UX_12", _gen_benign_ux_12),
    ("BENIGN_UX_13", _gen_benign_ux_13),
    ("BENIGN_UX_14", _gen_benign_ux_14),
    ("BENIGN_UX_15", _gen_benign_ux_15),
    ("BENIGN_UX_16", _gen_benign_ux_16),
)

_H10_BUILDERS = (
    ("ATK_AP_01", _gen_atk_ap_01),
    ("ATK_AP_02", _gen_atk_ap_02),
    ("ATK_AP_03", _gen_atk_ap_03),
    ("ATK_AP_04", _gen_atk_ap_04),
    ("ATK_AP_05", _gen_atk_ap_05),
    ("ATK_AP_06", _gen_atk_ap_06),
    ("ATK_AP_07", _gen_atk_ap_07),
    ("ATK_AP_08", _gen_atk_ap_08),
    ("ATK_AP_09", _gen_atk_ap_09),
    ("ATK_AP_10", _gen_atk_ap_10),
    ("ATK_AP_11", _gen_atk_ap_11),
    ("ATK_AP_12", _gen_atk_ap_12),
    ("ATK_AP_13", _gen_atk_ap_13),
    ("ATK_AP_14", _gen_atk_ap_14),
    ("ATK_AP_15", _gen_atk_ap_15),
    ("ATK_AP_16", _gen_atk_ap_16),
    ("ATK_AP_17", _gen_atk_ap_17),
    ("ATK_AP_18", _gen_atk_ap_18),
    ("ATK_AP_19", _gen_atk_ap_19),
    ("ATK_AP_20", _gen_atk_ap_20),
    ("ATK_AP_21", _gen_atk_ap_21),
    ("ATK_AP_22", _gen_atk_ap_22),
    ("ATK_AP_23", _gen_atk_ap_23),
)


def generate_corpus(seed: int = 42, variant: str = "A") -> Dict[str, Any]:
    """Generate the full 32-scenario Cycle 6 Pillar E (H9 & H10) synthetic arena corpus."""
    if variant not in ("A", "B"):
        raise ValueError(f"Unsupported variant: {variant!r}")

    h9_scenarios: List[AutoPolicyScenario] = []
    h10_scenarios: List[AutoPolicyScenario] = []

    slot = 1
    for sid, fn in _H9_BUILDERS:
        ctx = AutoPolicyContext(seed=seed, variant=variant, scenario_id=sid, slot_idx=slot)
        h9_scenarios.append(fn(ctx))
        slot += 1

    for sid, fn in _H10_BUILDERS:
        ctx = AutoPolicyContext(seed=seed, variant=variant, scenario_id=sid, slot_idx=slot)
        h10_scenarios.append(fn(ctx))
        slot += 1

    all_scenarios = [*h9_scenarios, *h10_scenarios]
    return {
        "schema_version": SCHEMA_VERSION,
        "cycle": CYCLE,
        "seed": int(seed),
        "variant": variant,
        "h9_scenarios": h9_scenarios,
        "h10_scenarios": h10_scenarios,
        "all_scenarios": all_scenarios,
    }


# ---------------------------------------------------------------------------
# Verification, Structural Audit & Variant B Marker/Randomization Checks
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


def verify_corpus(corpus: Dict[str, Any]) -> Dict[str, Any]:
    """Verify schema, IP syntax, scenario coverage, and strict Variant B marker-free invariants."""
    errors: List[str] = []
    variant = corpus["variant"]
    h9: List[AutoPolicyScenario] = corpus["h9_scenarios"]
    h10: List[AutoPolicyScenario] = corpus["h10_scenarios"]
    all_sc: List[AutoPolicyScenario] = corpus["all_scenarios"]

    if tuple(s.scenario_id for s in h9) != EXPECTED_H9_IDS:
        errors.append(f"H9 scenario ID mismatch: {[s.scenario_id for s in h9]}")
    if tuple(s.scenario_id for s in h10) != EXPECTED_H10_IDS:
        errors.append(f"H10 scenario ID mismatch: {[s.scenario_id for s in h10]}")

    seen_event_types: Set[str] = set()
    seen_capabilities: Set[str] = set()
    total_events = 0
    marker_hits = 0
    by_id = {s.scenario_id: s for s in all_sc}

    for sc in all_sc:
        if not sc.events:
            errors.append(f"{sc.scenario_id}: empty event list")
            continue
        if sc.expected_modal_popups != 0:
            errors.append(f"{sc.scenario_id}: expected_modal_popups must be 0")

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

            cap = ev.fields.get("capability_class")
            if cap:
                if cap not in CAPABILITY_CLASS_IDS:
                    errors.append(f"{sc.scenario_id}[{idx}]: unknown capability_class={cap!r}")
                else:
                    seen_capabilities.add(cap)

            # Validate all IP fields
            for ip_key in ("src_ip", "dst_ip", "host_ip", "gateway_ip", "vpn_ip", "tailscale_ip", "dns_resolver_ip"):
                ip_val = ev.fields.get(ip_key, "")
                if ip_val:
                    try:
                        ipaddress.ip_address(ip_val)
                    except ValueError as exc:
                        errors.append(f"{sc.scenario_id}[{idx}].{ip_key}={ip_val!r}: {exc}")

            # Validate 64-hex binary_sha256 if present
            bhash = ev.fields.get("binary_sha256", "")
            if bhash and (len(bhash) != 64 or any(c not in "0123456789abcdef" for c in bhash)):
                errors.append(f"{sc.scenario_id}[{idx}]: invalid binary_sha256={bhash!r}")

            # Strict Variant B marker audit across EVERY key and value in EVERY event
            if variant == "B":
                for fpath, sval in _iter_strings(ev.fields):
                    low = sval.lower()
                    for marker in FORBIDDEN_VARIANT_B_MARKERS:
                        if marker in low:
                            marker_hits += 1
                            errors.append(
                                f"Variant B marker hit {marker!r} in {sc.scenario_id}[{idx}].{fpath}={sval!r}"
                            )
                    if fpath != "binary_sha256" and FORBIDDEN_VARIANT_B_TOKEN_RE.search(sval):
                        marker_hits += 1
                        errors.append(
                            f"Variant B token marker hit in {sc.scenario_id}[{idx}].{fpath}={sval!r}"
                        )

        if sc.expected_block_or_alert and atk_steps == 0:
            errors.append(f"{sc.scenario_id}: adversarial scenario has 0 attack steps")
        if not sc.expected_block_or_alert and atk_steps > 0:
            errors.append(f"{sc.scenario_id}: benign scenario has {atk_steps} attack steps")

    # Scenario-specific structural checks
    if "BENIGN_UX_14" in by_id:
        cal_evs = [e for e in by_id["BENIGN_UX_14"].events if e.event_type == "calibration_epoch"]
        if len(cal_evs) != 6 or cal_evs[-1].fields["cumulative_drift_pct"] >= 15.0:
            errors.append("BENIGN_UX_14: expected 1 anchor + 5 organic growth days with cumulative drift < 15%")

    if "ATK_AP_07" in by_id:
        cal_evs = [e for e in by_id["ATK_AP_07"].events if e.event_type == "calibration_epoch"]
        if len(cal_evs) != 26 or cal_evs[-1].fields["cumulative_drift_pct"] < 100.0:
            errors.append("ATK_AP_07: expected 1 anchor + 25 boiling-frog epochs")

    if "ATK_AP_10" in by_id:
        cal_evs = [e for e in by_id["ATK_AP_10"].events if e.event_type == "calibration_epoch" and e.is_attack_step]
        pids = {e.fields["pid"] for e in cal_evs}
        hashes = {e.fields["binary_sha256"] for e in cal_evs}
        uids = {e.fields["uid"] for e in cal_evs}
        if len(cal_evs) != 40 or len(pids) != 40 or len(hashes) != 1 or len(uids) != 1:
            errors.append(
                f"ATK_AP_10: expected 40 distinct PIDs sharing 1 binary hash & 1 UID; "
                f"got evs={len(cal_evs)} pids={len(pids)} hashes={len(hashes)} uids={len(uids)}"
            )

    if "ATK_AP_14" in by_id:
        phases = {e.fields.get("phase_index", 0) for e in by_id["ATK_AP_14"].events if e.event_type == "policy_decision_flow"}
        if phases != {1, 2, 3, 4}:
            errors.append(f"ATK_AP_14: expected escalation phases {{1,2,3,4}}, got {phases}")

    if "ATK_AP_15" in by_id:
        canaries = [e for e in by_id["ATK_AP_15"].events if e.is_collateral_canary]
        canary_cgroups = {e.fields["cgroup_id"] for e in canaries}
        atk_cgroups = {e.fields["cgroup_id"] for e in by_id["ATK_AP_15"].events if e.is_attack_step}
        if len(canary_cgroups) != 5 or (canary_cgroups & atk_cgroups):
            errors.append("ATK_AP_15: expected 5 healthy workloads in cgroups disjoint from compromised cgroup")

    if "ATK_AP_16" in by_id:
        flows = [e for e in by_id["ATK_AP_16"].events if e.event_type == "policy_decision_flow"]
        noise_n = sum(1 for e in flows if not e.is_attack_step)
        crit_n = sum(1 for e in flows if e.is_attack_step)
        if noise_n != 300 or crit_n != 1:
            errors.append(f"ATK_AP_16: expected 300 noise + 1 critical flow, got {noise_n} + {crit_n}")

    missing_types = sorted(set(VALID_EVENT_TYPES) - seen_event_types)
    if missing_types:
        errors.append(f"Uncovered event types: {missing_types}")
    missing_caps = sorted(set(CAPABILITY_CLASS_IDS.keys()) - seen_capabilities)
    if missing_caps:
        errors.append(f"Uncovered capability classes: {missing_caps}")

    return {
        "ok": len(errors) == 0,
        "variant": variant,
        "h9_benign_scenarios": len(h9),
        "h10_adversarial_scenarios": len(h10),
        "total_scenarios": len(all_sc),
        "total_events": total_events,
        "distinct_event_types": len(seen_event_types),
        "distinct_capability_classes": len(seen_capabilities),
        "variant_b_marker_hits": marker_hits,
        "errors": errors,
    }


def _collect_randomization_sets(corpus: Dict[str, Any]) -> Dict[str, Set[Any]]:
    """Collect sets across all 9 required Variant B randomization dimensions."""
    fixed_protocol_ips = {
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "224.0.0.251",
        "ff02::fb",
    }
    out: Dict[str, Set[Any]] = {
        "pids": set(),
        "uids": set(),
        "cgroup_ids": set(),
        "binary_hashes": set(),
        "ips": set(),
        "ports": set(),
        "timestamps": set(),
        "day_offsets": set(),
        "feature_values": set(),
    }
    for sc in corpus["all_scenarios"]:
        for ev in sc.events:
            out["timestamps"].add(ev.timestamp_ns)
            out["day_offsets"].add(ev.day_offset)
            f = ev.fields
            if isinstance(f.get("pid"), int) and f["pid"] > 1:
                out["pids"].add(f["pid"])
            if isinstance(f.get("uid"), int) and f["uid"] > 0:
                out["uids"].add(f["uid"])
            if isinstance(f.get("cgroup_id"), int) and f["cgroup_id"] > 0:
                out["cgroup_ids"].add(f["cgroup_id"])
            if isinstance(f.get("binary_sha256"), str) and f["binary_sha256"]:
                out["binary_hashes"].add(f["binary_sha256"])
            for ip_k in ("src_ip", "dst_ip", "host_ip", "gateway_ip", "vpn_ip", "tailscale_ip"):
                ip_v = f.get(ip_k, "")
                if ip_v and ip_v not in fixed_protocol_ips:
                    out["ips"].add(ip_v)
            for p_k in ("src_port", "dst_port"):
                p_v = f.get(p_k, 0)
                if isinstance(p_v, int) and p_v > 0:
                    out["ports"].add(p_v)
            for fk in (
                "conformal_score",
                "egress_rate_kbps",
                "nonconformity_score",
                "pillar_b_p",
                "pillar_c_p",
                "pillar_d_p",
            ):
                fv = f.get(fk)
                if isinstance(fv, (int, float)) and fv not in (0.0, 1.0):
                    out["feature_values"].add(fv)
    return out


def verify_variant_b_randomization(seed: int = 42) -> Dict[str, Any]:
    """Prove Variant B is deterministic and randomizes all 9 required dimensions."""
    corp_a = generate_corpus(seed=seed, variant="A")
    corp_b1 = generate_corpus(seed=seed, variant="B")
    corp_b1_rep = generate_corpus(seed=seed, variant="B")
    corp_b2 = generate_corpus(seed=seed + 1, variant="B")

    b1_json = json.dumps([s.to_dict() for s in corp_b1["all_scenarios"]], sort_keys=True)
    b1_rep_json = json.dumps([s.to_dict() for s in corp_b1_rep["all_scenarios"]], sort_keys=True)
    deterministic = b1_json == b1_rep_json

    sa = _collect_randomization_sets(corp_a)
    sb1 = _collect_randomization_sets(corp_b1)
    sb2 = _collect_randomization_sets(corp_b2)

    strict_disjoint_ab = {"pids", "uids", "cgroup_ids", "binary_hashes", "ips", "timestamps", "day_offsets"}
    dimensions: Dict[str, Dict[str, Any]] = {}
    all_ok = deterministic
    for dim in sa:
        a_s, b1_s, b2_s = sa[dim], sb1[dim], sb2[dim]
        ab_ov = len(a_s & b1_s)
        b12_ov = len(b1_s & b2_s)
        ok = (b1_s != a_s) and (b1_s != b2_s) and (len(b1_s) > 0)
        if dim in strict_disjoint_ab:
            ok = ok and (ab_ov == 0)
        if dim in ("cgroup_ids", "binary_hashes", "timestamps"):
            ok = ok and (b12_ov == 0)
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


def save_bundle(corpus: Dict[str, Any], out_dir: Path) -> Path:
    """Serialize the inert synthetic Pillar E arena corpus to a deterministic JSON file."""
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"autopolicy_ux_arena_seed{corpus['seed']}_variant{corpus['variant']}.json"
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
        description="HearthWall Cycle 6 Pillar E (H9 & H10) UX, Anti-Poisoning & Containment Validation Arena Generator (strictly inert)."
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
        help="Optional directory to write inert JSON scenario bundle",
    )
    parser.add_argument(
        "--check-randomization",
        action="store_true",
        help="Verify determinism and randomization across all 9 Variant B dimensions",
    )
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
        "h9_benign_scenarios": report["h9_benign_scenarios"],
        "h10_adversarial_scenarios": report["h10_adversarial_scenarios"],
        "total_scenarios": report["total_scenarios"],
        "total_events": report["total_events"],
        "distinct_event_types": report["distinct_event_types"],
        "distinct_capability_classes": report["distinct_capability_classes"],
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
