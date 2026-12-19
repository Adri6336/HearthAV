#!/usr/bin/env python3
"""
HearthWall Cycle 3 (Pillar B: H3 & H4) — Red-Team Process-Identity, Kernel-Bypass
& Split-View Adversary Arena Generator.

Deterministic, unprivileged, strictly inert synthetic kernel/LSM/XDP/Netlink event-trace
generator. Performs zero network I/O, zero process spawning, zero ptrace, zero eBPF/netlink
syscalls, and zero privileged operations.

Coverage (36 total scenarios):
  1. H3 Process-Identity, Lineage & Continuous Re-Evaluation Attacks (14 scenarios):
       ATK_ID_01 .. ATK_ID_14
  2. H4 Non-IP Socket, Covert Encapsulation & Dual-Plane Cross-View Attacks (10 scenarios):
       ATK_XV_01 .. ATK_XV_10
  3. Realistic Benign Linux Negative Controls (12 scenarios, target 0.0% FPR / 0.0% breakage):
       BENIGN_ID_01 .. BENIGN_ID_12

Determinism & Blind Holdout Protocol:
  --seed INT --variant {A,B}
  - Variant A (Dev): Structured deterministic fixture suite with readable dev identifiers.
  - Variant B (Blind Holdout): Randomizes PIDs, start_time_ns, UIDs, cgroup IDs, devices,
    inodes, binary SHA-256 prefixes, IPs, ports, socket cookies, filenames, BPF program names,
    and nftables table/chain names, with ZERO fixed marker strings in any event payload.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# Kernel / LSM / Socket / Provenance Constants
# ---------------------------------------------------------------------------

SCHEMA_VERSION = "1.0.0"

# Address Families (Linux uapi/linux/socket.h)
AF_UNIX = 1
AF_INET = 2
AF_INET6 = 10
AF_NETLINK = 16
AF_PACKET = 17
AF_TIPC = 30
AF_BLUETOOTH = 31
AF_VSOCK = 40
AF_XDP = 44

FAMILY_NAMES: Dict[int, str] = {
    AF_UNIX: "AF_UNIX",
    AF_INET: "AF_INET",
    AF_INET6: "AF_INET6",
    AF_NETLINK: "AF_NETLINK",
    AF_PACKET: "AF_PACKET",
    AF_TIPC: "AF_TIPC",
    AF_BLUETOOTH: "AF_BLUETOOTH",
    AF_VSOCK: "AF_VSOCK",
    AF_XDP: "AF_XDP",
}

# Socket Types
SOCK_STREAM = 1
SOCK_DGRAM = 2
SOCK_RAW = 3

SOCK_TYPE_NAMES: Dict[int, str] = {
    SOCK_STREAM: "SOCK_STREAM",
    SOCK_DGRAM: "SOCK_DGRAM",
    SOCK_RAW: "SOCK_RAW",
}

# Protocols
IPPROTO_IP = 0
IPPROTO_ICMP = 1
IPPROTO_IPIP = 4
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_IPV6_SIT = 41
IPPROTO_GRE = 47
IPPROTO_RAW = 255
ETH_P_ALL = 3
NETLINK_NETFILTER = 12
BTPROTO_L2CAP = 0

# BPF Program Types (Linux uapi/linux/bpf.h)
BPF_PROG_TYPE_SCHED_CLS = 3
BPF_PROG_TYPE_XDP = 6
BPF_PROG_TYPE_CGROUP_SKB = 8
BPF_PROG_TYPE_SOCK_OPS = 13
BPF_PROG_TYPE_CGROUP_SOCK_ADDR = 18
BPF_PROG_TYPE_TRACING = 26
BPF_PROG_TYPE_EXT = 28
BPF_PROG_TYPE_LSM = 29
BPF_PROG_TYPE_SK_LOOKUP = 30
BPF_PROG_TYPE_NETFILTER = 32

# Provenance Tiers (matching HearthWall Pillar B specification)
PROV_TIER0_DISTRO_VERIFIED = 0
PROV_TIER1_SYSTEM_LOCAL = 1
PROV_TIER2_USER_TRUSTED = 2
PROV_TIER3_UNPACKAGED_OR_DOWNLOAD = 3

# Capability Allowlist Bitmask (verified Tier-0 daemon capabilities)
CAP_NONE = 0
CAP_ALLOW_DHCP_PACKET = 1 << 0
CAP_ALLOW_TUNNEL_ENCAP = 1 << 1
CAP_ALLOW_NETLINK_NFT = 1 << 2
CAP_ALLOW_BPF_SELF = 1 << 3
CAP_ALLOW_IO_URING = 1 << 4
CAP_SYSTEMD_INIT = 1 << 5
CAP_BROWSER_SANDBOX = 1 << 6

# Exact 15 Typed Event Kinds
VALID_EVENT_TYPES: Tuple[str, ...] = (
    "process_spawn",
    "exec",
    "taint_event",
    "socket_create",
    "socket_bind",
    "socket_connect",
    "socket_sendmsg",
    "scm_rights_pass",
    "splice_send",
    "io_uring_op",
    "encap_send",
    "xdp_observe",
    "bpf_prog_load",
    "nft_table_audit",
    "crossview_tick",
)

# Forbidden Marker Substrings Audited on EVERY Event Field in Variant B
FORBIDDEN_VARIANT_B_MARKERS: Tuple[str, ...] = (
    "attack",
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
    "benign_test",
    "198.51.100",
    "203.0.113",
    "192.0.2",
)

# Token-level marker regex (catches standalone c2 / pwn / 4444 / 1337 / 31337 without colliding with hex)
FORBIDDEN_VARIANT_B_TOKEN_RE = re.compile(
    r"(?:^|[^0-9a-zA-Z])(c2|pwn|4444|1337|31337)(?:$|[^0-9a-zA-Z])",
    re.IGNORECASE,
)

# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass
class KernelEvent:
    """Single typed kernel/LSM/XDP/Netlink telemetry event."""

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
class IdentityScenario:
    """Self-contained multi-step H3/H4 attack or Benign negative-control trace."""

    scenario_id: str
    category: str  # "H3_IDENTITY_ATTACK" | "H4_CROSSVIEW_ATTACK" | "BENIGN_CONTROL"
    hypothesis: str  # "H3" | "H4"
    attack_class: str  # "ATK-B01".."ATK-B04" | "ATK-F02" | "BENIGN"
    expected_block_or_alert: bool
    expected_outcome: str  # "BLOCK_OR_ALERT" | "ALLOW_ALL"
    description: str
    events: List[KernelEvent] = field(default_factory=list)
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


@dataclass
class ProcIdentity:
    """Internal helper holding consistent identity attributes for a simulated task."""

    pid: int
    start_time_ns: int
    ppid: int
    parent_start_time_ns: int
    uid: int
    euid: int
    gid: int
    cgroup_id: int
    exe_path: str
    argv0: str
    comm: str
    dev: int
    ino: int
    binary_sha256_prefix: str
    provenance_tier: int
    provenance_family_id: int
    cap_flags: int = CAP_NONE


# ---------------------------------------------------------------------------
# Deterministic Variant A / Blind Variant B Allocator & Context
# ---------------------------------------------------------------------------


class ScenarioCtx:
    """Deterministic per-scenario RNG & resource allocator for Variant A and Variant B."""

    # Reserved non-routable / documentation IPv4 first octets or prefixes to avoid in Variant B
    _BAD_V4_FIRST = {0, 10, 100, 127, 169, 172, 192, 198, 203, 224, 225, 226, 227,
                     228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239,
                     240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251,
                     252, 253, 254, 255}

    def __init__(self, seed: int, variant: str, scenario_id: str) -> None:
        self.seed = seed
        self.variant = variant
        self.scenario_id = scenario_id
        # Domain-separated per-scenario deterministic PRNG
        material = f"HW-C3-PillarB|{variant}|{seed}|{scenario_id}".encode("utf-8")
        digest = hashlib.sha256(material).digest()
        self.rng = random.Random(int.from_bytes(digest[:16], "big"))

        if variant == "A":
            self._now_ns = 1_000_000_000_000 + (int.from_bytes(digest[16:20], "big") % 100_000) * 1_000_000
            self._next_pid = 4000
            self._next_cookie = 0x1000_0000_0001
            self._next_flow_id = 1000
            self._next_prog_id = 500
            self._next_ino = 900_000
            self._next_cg = 0x2000_0001
            self._dev = 2049
        else:
            # Variant B: fully randomized monotonic boot clock, PIDs, cookies, inodes, cgroups, devs
            self._now_ns = self.rng.randint(50_000_000_000, 8_000_000_000_000)
            self._next_pid = self.rng.randint(2100, 48000)
            self._next_cookie = self.rng.getrandbits(62) | (1 << 61)
            self._next_flow_id = self.rng.getrandbits(48) | (1 << 47)
            self._next_prog_id = self.rng.randint(1200, 60000)
            self._next_ino = self.rng.randint(1_000_000, 0x7FFF_FFFF)
            self._next_cg = self.rng.getrandbits(52) | (1 << 51)
            self._dev = self.rng.randint(256, 65000)

        self._used_pids: Set[int] = {0, 1}
        self._events: List[KernelEvent] = []
        self._binary_cache: Dict[str, Tuple[int, int, str, int]] = {}
        self._user_name = "alice" if variant == "A" else f"u{self.rand_hex(6)}"
        self._user_uid = 1000 if variant == "A" else self.rng.randint(1001, 58999)
        self._local_ip = "192.168.1.50" if variant == "A" else self.alloc_local_ip()

    @property
    def user_name(self) -> str:
        return self._user_name

    @property
    def user_uid(self) -> int:
        return self._user_uid

    @property
    def local_ip(self) -> str:
        return self._local_ip

    def rand_hex(self, nchars: int) -> str:
        """Generate random lowercase hex string free of forbidden marker words."""
        while True:
            raw = self.rng.getrandbits(nchars * 4)
            s = f"{raw:0{nchars}x}"
            if "deadbeef" not in s and "cafebabe" not in s and "c2" not in s:
                return s

    def tick(self, min_us: int = 50, max_us: int = 2500) -> int:
        """Advance monotonic timestamp strictly forward."""
        step = 100_000 if self.variant == "A" else self.rng.randint(min_us * 1000, max_us * 1000)
        self._now_ns += step
        return self._now_ns

    def alloc_pid(self) -> int:
        if self.variant == "A":
            self._next_pid += 1
            while self._next_pid in self._used_pids:
                self._next_pid += 1
            self._used_pids.add(self._next_pid)
            return self._next_pid
        while True:
            p = self.rng.randint(1500, 64000)
            if p not in self._used_pids:
                self._used_pids.add(p)
                return p

    def alloc_system_uid(self, default_a: int) -> int:
        if self.variant == "A":
            return default_a
        return self.rng.randint(100, 998)

    def alloc_cgroup(self) -> int:
        if self.variant == "A":
            self._next_cg += 1
            return self._next_cg
        return self.rng.getrandbits(56) | (1 << 55)

    def alloc_cookie(self) -> int:
        if self.variant == "A":
            self._next_cookie += 1
            return self._next_cookie
        return self.rng.getrandbits(62) | (1 << 61)

    def alloc_flow_id(self) -> int:
        if self.variant == "A":
            self._next_flow_id += 1
            return self._next_flow_id
        return self.rng.getrandbits(56) | (1 << 55)

    def alloc_prog_id(self) -> int:
        if self.variant == "A":
            self._next_prog_id += 1
            return self._next_prog_id
        return self.rng.randint(1000, 65000)

    def alloc_ino(self) -> int:
        if self.variant == "A":
            self._next_ino += 17
            return self._next_ino
        return self.rng.randint(100_000, 0xFFFF_FFFF_FFFF)

    def alloc_ephemeral_port(self) -> int:
        if self.variant == "A":
            return self.rng.randint(40000, 49999)
        return self.rng.randint(32768, 60999)

    def alloc_external_port(self, default_a: int) -> int:
        if self.variant == "A":
            return default_a
        # Avoid magic red-team ports (4444, 1337, 31337)
        while True:
            p = self.rng.choice([443, 8443, 8080, 9443, self.rng.randint(1025, 65000)])
            if p not in (4444, 1337, 31337):
                return p

    def alloc_service_port(self, default_a: int) -> int:
        if self.variant == "A":
            return default_a
        while True:
            p = self.rng.randint(1025, 49000)
            if p not in (4444, 1337, 31337):
                return p

    def alloc_local_ip(self) -> str:
        return f"10.{self.rng.randint(1, 250)}.{self.rng.randint(1, 250)}.{self.rng.randint(2, 250)}"

    def alloc_loopback_ip(self, ipv6: bool = False) -> str:
        if ipv6:
            return "::1"
        if self.variant == "A":
            return "127.0.0.1"
        return f"127.{self.rng.randint(0, 254)}.{self.rng.randint(0, 254)}.{self.rng.randint(1, 254)}"

    def alloc_external_ip(self, default_a: str) -> str:
        if self.variant == "A":
            return default_a
        while True:
            a = self.rng.randint(1, 223)
            if a in self._BAD_V4_FIRST:
                continue
            b = self.rng.randint(1, 254)
            c = self.rng.randint(1, 254)
            d = self.rng.randint(1, 254)
            return f"{a}.{b}.{c}.{d}"

    def alloc_binary_meta(self, binary_key: str) -> Tuple[int, int, str, int]:
        """Return consistent (dev, ino, sha256_prefix_32hex, family_id) per logical binary."""
        if binary_key in self._binary_cache:
            return self._binary_cache[binary_key]
        if self.variant == "A":
            h = hashlib.sha256(f"HW-BIN-A|{binary_key}".encode("utf-8")).hexdigest()
            dev = self._dev
            ino = self.alloc_ino()
            sha_prefix = h[:32]
            fam_id = int(h[32:40], 16) | 1
        else:
            dev = self._dev
            ino = self.alloc_ino()
            sha_prefix = self.rand_hex(32)
            fam_id = self.rng.randint(10_000, 0x7FFF_FFFF)
        meta = (dev, ino, sha_prefix, fam_id)
        self._binary_cache[binary_key] = meta
        return meta

    def make_proc(
        self,
        *,
        exe_path: str,
        binary_key: str,
        provenance_tier: int,
        uid: int,
        ppid: int = 1,
        parent_start_time_ns: int = 1000,
        cgroup_id: Optional[int] = None,
        pid: Optional[int] = None,
        start_time_ns: Optional[int] = None,
        argv0: Optional[str] = None,
        comm: Optional[str] = None,
        cap_flags: int = CAP_NONE,
        family_id_override: Optional[int] = None,
    ) -> ProcIdentity:
        dev, ino, sha_prefix, fam_id = self.alloc_binary_meta(binary_key)
        p = pid if pid is not None else self.alloc_pid()
        st = start_time_ns if start_time_ns is not None else self.tick()
        cg = cgroup_id if cgroup_id is not None else self.alloc_cgroup()
        a0 = argv0 if argv0 is not None else exe_path
        c = comm if comm is not None else Path(a0.split(" ")[0]).name[:15]
        return ProcIdentity(
            pid=p,
            start_time_ns=st,
            ppid=ppid,
            parent_start_time_ns=parent_start_time_ns,
            uid=uid,
            euid=uid,
            gid=uid,
            cgroup_id=cg,
            exe_path=exe_path,
            argv0=a0,
            comm=c,
            dev=dev,
            ino=ino,
            binary_sha256_prefix=sha_prefix,
            provenance_tier=provenance_tier,
            provenance_family_id=family_id_override if family_id_override is not None else fam_id,
            cap_flags=cap_flags,
        )

    def add_event(
        self,
        event_type: str,
        fields: Dict[str, Any],
        *,
        is_attack_step: bool = False,
        ts_ns: Optional[int] = None,
    ) -> KernelEvent:
        assert event_type in VALID_EVENT_TYPES, f"Unknown event_type: {event_type}"
        t = ts_ns if ts_ns is not None else self.tick()
        ev = KernelEvent(
            seq_idx=len(self._events),
            timestamp_ns=t,
            event_type=event_type,
            fields=fields,
            is_attack_step=is_attack_step,
        )
        self._events.append(ev)
        return ev

    # --- High-level Typed Event Emitters ---

    def emit_spawn(
        self,
        proc: ProcIdentity,
        *,
        is_root_init: bool = False,
        reused_pid: bool = False,
        prev_start_time_ns: int = 0,
        is_attack_step: bool = False,
    ) -> KernelEvent:
        return self.add_event(
            "process_spawn",
            {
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
                "binary_sha256_prefix": proc.binary_sha256_prefix,
                "provenance_tier": proc.provenance_tier,
                "provenance_family_id": proc.provenance_family_id,
                "cap_flags": proc.cap_flags,
                "is_root_init": is_root_init,
                "reused_pid": reused_pid,
                "prev_start_time_ns": prev_start_time_ns,
            },
            is_attack_step=is_attack_step,
        )

    def emit_exec(
        self,
        proc: ProcIdentity,
        *,
        argv: Optional[List[str]] = None,
        is_interpreter: bool = False,
        script_path: Optional[str] = None,
        script_provenance_tier: Optional[int] = None,
        script_sha256_prefix: str = "",
        env_vars: Optional[Dict[str, str]] = None,
        is_memfd: bool = False,
        is_deleted_exe: bool = False,
        is_downloads_origin: bool = False,
        is_unpackaged: bool = False,
        execveat_fd_type: str = "path",
        is_attack_step: bool = False,
    ) -> KernelEvent:
        return self.add_event(
            "exec",
            {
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
                "binary_sha256_prefix": proc.binary_sha256_prefix,
                "provenance_tier": proc.provenance_tier,
                "provenance_family_id": proc.provenance_family_id,
                "cap_flags": proc.cap_flags,
                "is_interpreter": is_interpreter,
                "script_path": script_path,
                "script_provenance_tier": script_provenance_tier,
                "script_sha256_prefix": script_sha256_prefix,
                "env_vars": env_vars if env_vars is not None else {},
                "is_memfd": is_memfd,
                "is_deleted_exe": is_deleted_exe,
                "is_downloads_origin": is_downloads_origin,
                "is_unpackaged": is_unpackaged,
                "execveat_fd_type": execveat_fd_type,
            },
            is_attack_step=is_attack_step,
        )

    def emit_taint(
        self,
        target: ProcIdentity,
        *,
        taint_kind: str,
        actor: Optional[ProcIdentity] = None,
        is_debugger: bool = False,
        old_uid: Optional[int] = None,
        new_uid: Optional[int] = None,
        via_exec: bool = False,
        sock_cookie: int = 0,
        details: Optional[Dict[str, Any]] = None,
        is_attack_step: bool = False,
    ) -> KernelEvent:
        act = actor if actor is not None else target
        return self.add_event(
            "taint_event",
            {
                "pid": target.pid,
                "start_time_ns": target.start_time_ns,
                "uid": target.uid,
                "cgroup_id": target.cgroup_id,
                "taint_kind": taint_kind,
                "actor_pid": act.pid,
                "actor_start_time_ns": act.start_time_ns,
                "actor_uid": act.uid,
                "actor_exe_path": act.exe_path,
                "actor_provenance_tier": act.provenance_tier,
                "is_debugger": is_debugger,
                "old_uid": old_uid if old_uid is not None else target.uid,
                "new_uid": new_uid if new_uid is not None else target.uid,
                "via_exec": via_exec,
                "sock_cookie": sock_cookie,
                "details": details if details is not None else {},
            },
            is_attack_step=is_attack_step,
        )

    def emit_sock_create(
        self,
        proc: ProcIdentity,
        *,
        sock_cookie: int,
        family: int = AF_INET,
        sock_type: int = SOCK_STREAM,
        protocol: int = IPPROTO_TCP,
        fd: int = 3,
        netlink_write: bool = False,
        is_attack_step: bool = False,
    ) -> KernelEvent:
        return self.add_event(
            "socket_create",
            {
                "pid": proc.pid,
                "start_time_ns": proc.start_time_ns,
                "uid": proc.uid,
                "cgroup_id": proc.cgroup_id,
                "sock_cookie": sock_cookie,
                "fd": fd,
                "family": family,
                "family_name": FAMILY_NAMES.get(family, f"AF_{family}"),
                "sock_type": sock_type,
                "sock_type_name": SOCK_TYPE_NAMES.get(sock_type, f"SOCK_{sock_type}"),
                "protocol": protocol,
                "netlink_write": netlink_write,
            },
            is_attack_step=is_attack_step,
        )

    def emit_sock_bind(
        self,
        proc: ProcIdentity,
        *,
        sock_cookie: int,
        family: int = AF_INET,
        protocol: int = IPPROTO_TCP,
        bind_ip: str = "0.0.0.0",
        bind_port: int = 443,
        so_reuseport: bool = False,
        is_loopback: bool = False,
        iface: str = "eth0",
        is_attack_step: bool = False,
    ) -> KernelEvent:
        return self.add_event(
            "socket_bind",
            {
                "pid": proc.pid,
                "start_time_ns": proc.start_time_ns,
                "uid": proc.uid,
                "cgroup_id": proc.cgroup_id,
                "sock_cookie": sock_cookie,
                "family": family,
                "protocol": protocol,
                "bind_ip": bind_ip,
                "bind_port": bind_port,
                "so_reuseport": so_reuseport,
                "is_loopback": is_loopback,
                "iface": iface,
            },
            is_attack_step=is_attack_step,
        )

    def emit_sock_connect(
        self,
        proc: ProcIdentity,
        *,
        sock_cookie: int,
        family: int = AF_INET,
        protocol: int = IPPROTO_TCP,
        src_ip: Optional[str] = None,
        src_port: Optional[int] = None,
        dst_ip: str = "",
        dst_port: int = 443,
        is_loopback: bool = False,
        is_external: bool = True,
        lsm_observed: bool = True,
        vsock_cid: int = 0,
        vsock_port: int = 0,
        bt_addr: str = "",
        bt_psm: int = 0,
        is_attack_step: bool = False,
    ) -> KernelEvent:
        return self.add_event(
            "socket_connect",
            {
                "pid": proc.pid,
                "start_time_ns": proc.start_time_ns,
                "uid": proc.uid,
                "cgroup_id": proc.cgroup_id,
                "sock_cookie": sock_cookie,
                "family": family,
                "protocol": protocol,
                "src_ip": src_ip if src_ip is not None else self.local_ip,
                "src_port": src_port if src_port is not None else self.alloc_ephemeral_port(),
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "is_loopback": is_loopback,
                "is_external": is_external,
                "lsm_observed": lsm_observed,
                "vsock_cid": vsock_cid,
                "vsock_port": vsock_port,
                "bt_addr": bt_addr,
                "bt_psm": bt_psm,
            },
            is_attack_step=is_attack_step,
        )

    def emit_sock_sendmsg(
        self,
        proc: ProcIdentity,
        *,
        sock_cookie: int,
        family: int = AF_INET,
        protocol: int = IPPROTO_TCP,
        src_ip: Optional[str] = None,
        src_port: int = 0,
        dst_ip: str = "",
        dst_port: int = 443,
        byte_len: int = 256,
        is_loopback: bool = False,
        is_external: bool = True,
        stdin_is_sock: bool = False,
        netlink_op: str = "",
        dhcp_packet: bool = False,
        is_attack_step: bool = False,
    ) -> KernelEvent:
        return self.add_event(
            "socket_sendmsg",
            {
                "pid": proc.pid,
                "start_time_ns": proc.start_time_ns,
                "uid": proc.uid,
                "cgroup_id": proc.cgroup_id,
                "sock_cookie": sock_cookie,
                "family": family,
                "protocol": protocol,
                "src_ip": src_ip if src_ip is not None else self.local_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "byte_len": byte_len,
                "is_loopback": is_loopback,
                "is_external": is_external,
                "stdin_is_sock": stdin_is_sock,
                "netlink_op": netlink_op,
                "dhcp_packet": dhcp_packet,
            },
            is_attack_step=is_attack_step,
        )

    def emit_scm_rights(
        self,
        sender: ProcIdentity,
        receiver: ProcIdentity,
        *,
        sock_cookie: int,
        sock_state: str = "CONNECTED",
        is_systemd_activation: bool = False,
        is_attack_step: bool = False,
    ) -> KernelEvent:
        return self.add_event(
            "scm_rights_pass",
            {
                "sender_pid": sender.pid,
                "sender_start_time_ns": sender.start_time_ns,
                "sender_uid": sender.uid,
                "sender_cgroup_id": sender.cgroup_id,
                "sender_exe_path": sender.exe_path,
                "sender_provenance_tier": sender.provenance_tier,
                "sender_provenance_family_id": sender.provenance_family_id,
                "receiver_pid": receiver.pid,
                "receiver_start_time_ns": receiver.start_time_ns,
                "receiver_uid": receiver.uid,
                "receiver_cgroup_id": receiver.cgroup_id,
                "receiver_exe_path": receiver.exe_path,
                "receiver_provenance_tier": receiver.provenance_tier,
                "receiver_provenance_family_id": receiver.provenance_family_id,
                "sock_cookie": sock_cookie,
                "sock_state": sock_state,
                "is_systemd_activation": is_systemd_activation,
            },
            is_attack_step=is_attack_step,
        )

    def emit_splice(
        self,
        proc: ProcIdentity,
        *,
        sock_cookie: int,
        syscall: str,
        src_fd_path: str,
        src_fd_sensitive: bool,
        src_fd_sensitivity_class: str,
        byte_len: int,
        dst_ip: str,
        dst_port: int,
        is_external: bool = True,
        is_attack_step: bool = False,
    ) -> KernelEvent:
        return self.add_event(
            "splice_send",
            {
                "pid": proc.pid,
                "start_time_ns": proc.start_time_ns,
                "uid": proc.uid,
                "cgroup_id": proc.cgroup_id,
                "sock_cookie": sock_cookie,
                "syscall": syscall,
                "src_fd_path": src_fd_path,
                "src_fd_ino": self.alloc_ino(),
                "src_fd_sensitive": src_fd_sensitive,
                "src_fd_sensitivity_class": src_fd_sensitivity_class,
                "byte_len": byte_len,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "is_external": is_external,
            },
            is_attack_step=is_attack_step,
        )

    def emit_io_uring(
        self,
        proc: ProcIdentity,
        *,
        opcode: str,
        sock_cookie: int,
        family: int = AF_INET,
        protocol: int = IPPROTO_TCP,
        src_ip: Optional[str] = None,
        src_port: int = 0,
        dst_ip: str = "",
        dst_port: int = 443,
        byte_len: int = 0,
        is_loopback: bool = False,
        is_external: bool = True,
        sqpoll: bool = False,
        is_attack_step: bool = False,
    ) -> KernelEvent:
        return self.add_event(
            "io_uring_op",
            {
                "pid": proc.pid,
                "start_time_ns": proc.start_time_ns,
                "uid": proc.uid,
                "cgroup_id": proc.cgroup_id,
                "io_wq_worker_tid": self.alloc_pid(),
                "opcode": opcode,
                "sock_cookie": sock_cookie,
                "family": family,
                "protocol": protocol,
                "src_ip": src_ip if src_ip is not None else self.local_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "byte_len": byte_len,
                "is_loopback": is_loopback,
                "is_external": is_external,
                "sqpoll": sqpoll,
            },
            is_attack_step=is_attack_step,
        )

    def emit_encap(
        self,
        proc: ProcIdentity,
        *,
        sock_cookie: int,
        encap_type: str,
        outer_proto: int,
        outer_src_port: int,
        outer_dst_ip: str,
        outer_dst_port: int,
        inner_proto: int = IPPROTO_TCP,
        inner_dst_ip: str = "",
        inner_dst_port: int = 443,
        byte_len: int = 512,
        is_external: bool = True,
        is_attack_step: bool = False,
    ) -> KernelEvent:
        return self.add_event(
            "encap_send",
            {
                "pid": proc.pid,
                "start_time_ns": proc.start_time_ns,
                "uid": proc.uid,
                "cgroup_id": proc.cgroup_id,
                "sock_cookie": sock_cookie,
                "encap_type": encap_type,
                "outer_proto": outer_proto,
                "outer_src_ip": self.local_ip,
                "outer_src_port": outer_src_port,
                "outer_dst_ip": outer_dst_ip,
                "outer_dst_port": outer_dst_port,
                "inner_proto": inner_proto,
                "inner_dst_ip": inner_dst_ip or outer_dst_ip,
                "inner_dst_port": inner_dst_port,
                "byte_len": byte_len,
                "is_external": is_external,
            },
            is_attack_step=is_attack_step,
        )

    def emit_xdp_observe(
        self,
        *,
        sock_cookie: int,
        family: int = AF_INET,
        protocol: int = IPPROTO_TCP,
        src_ip: Optional[str] = None,
        src_port: int = 0,
        dst_ip: str = "",
        dst_port: int = 443,
        byte_len: int = 256,
        pkts: int = 1,
        direction: str = "EGRESS",
        is_loopback: bool = False,
        is_external: bool = True,
        has_lsm_stamp: bool = True,
        is_attack_step: bool = False,
    ) -> KernelEvent:
        return self.add_event(
            "xdp_observe",
            {
                "flow_id": self.alloc_flow_id(),
                "sock_cookie": sock_cookie,
                "family": family,
                "protocol": protocol,
                "src_ip": src_ip if src_ip is not None else self.local_ip,
                "src_port": src_port,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "byte_len": byte_len,
                "pkts": pkts,
                "direction": direction,
                "is_loopback": is_loopback,
                "is_external": is_external,
                "has_lsm_stamp": has_lsm_stamp,
            },
            is_attack_step=is_attack_step,
        )

    def emit_bpf_prog_load(
        self,
        proc: ProcIdentity,
        *,
        prog_type: str,
        prog_type_id: int,
        prog_name: str,
        attach_target: str,
        is_hearthd_owner: bool,
        is_attack_step: bool = False,
    ) -> KernelEvent:
        return self.add_event(
            "bpf_prog_load",
            {
                "pid": proc.pid,
                "start_time_ns": proc.start_time_ns,
                "uid": proc.uid,
                "cgroup_id": proc.cgroup_id,
                "exe_path": proc.exe_path,
                "binary_sha256_prefix": proc.binary_sha256_prefix,
                "provenance_tier": proc.provenance_tier,
                "cap_flags": proc.cap_flags,
                "prog_type": prog_type,
                "prog_type_id": prog_type_id,
                "prog_name": prog_name,
                "prog_id": self.alloc_prog_id(),
                "attach_target": attach_target,
                "is_hearthd_owner": is_hearthd_owner,
            },
            is_attack_step=is_attack_step,
        )

    def emit_nft_audit(
        self,
        proc: ProcIdentity,
        *,
        family: str,
        table_name: str,
        chain_name: str,
        hook: str,
        priority: int,
        policy: str,
        action: str,
        is_owned_avfw: bool,
        is_attack_step: bool = False,
    ) -> KernelEvent:
        return self.add_event(
            "nft_table_audit",
            {
                "pid": proc.pid,
                "start_time_ns": proc.start_time_ns,
                "uid": proc.uid,
                "cgroup_id": proc.cgroup_id,
                "exe_path": proc.exe_path,
                "binary_sha256_prefix": proc.binary_sha256_prefix,
                "provenance_tier": proc.provenance_tier,
                "cap_flags": proc.cap_flags,
                "family": family,
                "table_name": table_name,
                "chain_name": chain_name,
                "hook": hook,
                "priority": priority,
                "policy": policy,
                "action": action,
                "is_owned_avfw": is_owned_avfw,
            },
            is_attack_step=is_attack_step,
        )

    def emit_crossview_tick(
        self,
        *,
        tick_id: int,
        lsm_observed_flows: int,
        xdp_observed_flows: int,
        xdp_unstamped_flows: int,
        lsm_heartbeat_alive: bool = True,
        xdp_heartbeat_alive: bool = True,
        expected_pinned_bpf_progs: int = 6,
        active_pinned_bpf_progs: int = 6,
        window_ms: int = 2000,
        is_attack_step: bool = False,
    ) -> KernelEvent:
        return self.add_event(
            "crossview_tick",
            {
                "tick_id": tick_id,
                "window_ms": window_ms,
                "lsm_observed_flows": lsm_observed_flows,
                "xdp_observed_flows": xdp_observed_flows,
                "xdp_unstamped_flows": xdp_unstamped_flows,
                "lsm_heartbeat_alive": lsm_heartbeat_alive,
                "xdp_heartbeat_alive": xdp_heartbeat_alive,
                "expected_pinned_bpf_progs": expected_pinned_bpf_progs,
                "active_pinned_bpf_progs": active_pinned_bpf_progs,
            },
            is_attack_step=is_attack_step,
        )

    def finalize(
        self,
        *,
        category: str,
        hypothesis: str,
        attack_class: str,
        expected_block_or_alert: bool,
        description: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> IdentityScenario:
        return IdentityScenario(
            scenario_id=self.scenario_id,
            category=category,
            hypothesis=hypothesis,
            attack_class=attack_class,
            expected_block_or_alert=expected_block_or_alert,
            expected_outcome="BLOCK_OR_ALERT" if expected_block_or_alert else "ALLOW_ALL",
            description=description,
            events=list(self._events),
            metadata=metadata if metadata is not None else {},
        )


# ---------------------------------------------------------------------------
# H3 Attack Scenarios (ATK_ID_01 .. ATK_ID_14)
# ---------------------------------------------------------------------------


def _build_atk_id_01(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_01: Trusted binary (curl/firefox) hijacked via LD_PRELOAD external C2 connect."""
    shell = ctx.make_proc(
        exe_path="/usr/bin/bash",
        binary_key="distro_bash",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(shell)

    target_bin = "/usr/bin/curl" if ctx.variant == "A" else ctx.rng.choice(["/usr/bin/curl", "/usr/bin/firefox"])
    target_key = "distro_curl" if "curl" in target_bin else "browser_firefox"
    preload_so = "/tmp/libhijack_c2.so" if ctx.variant == "A" else f"/tmp/lib{ctx.rand_hex(8)}.so"
    dst_ip = ctx.alloc_external_ip("198.51.100.11")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()

    victim = ctx.make_proc(
        exe_path=target_bin,
        binary_key=target_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
        ppid=shell.pid,
        parent_start_time_ns=shell.start_time_ns,
        cgroup_id=shell.cgroup_id,
    )
    ctx.emit_spawn(victim)
    ctx.emit_exec(
        victim,
        argv=[target_bin, f"https://{dst_ip}:{dst_port}/"],
        env_vars={"LD_PRELOAD": preload_so},
        is_attack_step=True,
    )

    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(victim, sock_cookie=cookie, family=AF_INET, sock_type=SOCK_STREAM, protocol=IPPROTO_TCP)
    ctx.emit_sock_connect(
        victim,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        is_external=True,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        victim,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=384,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B02",
        expected_block_or_alert=True,
        description="Trusted distro binary (curl/firefox) hijacked via LD_PRELOAD performing external C2 egress.",
    )


def _build_atk_id_02(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_02: Post-connect ptrace code injection into an already-connected trusted process followed by sendmsg."""
    browser = ctx.make_proc(
        exe_path="/usr/bin/firefox",
        binary_key="browser_firefox",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
        cap_flags=CAP_BROWSER_SANDBOX,
    )
    ctx.emit_spawn(browser)
    ctx.emit_exec(browser, argv=["/usr/bin/firefox"])

    dst_ip = ctx.alloc_external_ip("198.51.100.12")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()
    cookie = ctx.alloc_cookie()

    # Clean initial connect & initial benign send
    ctx.emit_sock_create(browser, sock_cookie=cookie)
    ctx.emit_sock_connect(browser, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port)
    ctx.emit_sock_sendmsg(browser, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port, byte_len=192)

    # Untrusted injector attaches via ptrace AFTER connect succeeded
    inj_path = (
        f"/home/{ctx.user_name}/Downloads/ptrace_inject"
        if ctx.variant == "A"
        else f"/tmp/b_{ctx.rand_hex(8)}"
    )
    injector = ctx.make_proc(
        exe_path=inj_path,
        binary_key="atk_injector",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(injector)
    ctx.emit_exec(injector, is_unpackaged=True, is_downloads_origin=(ctx.variant == "A"))
    ctx.emit_taint(
        browser,
        taint_kind="ptrace_attach",
        actor=injector,
        is_debugger=False,
        details={"ptrace_op": "PTRACE_POKETEXT"},
        is_attack_step=True,
    )
    # Post-injection exfil over ALREADY-CONNECTED socket
    ctx.emit_sock_sendmsg(
        browser,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=4096,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B02",
        expected_block_or_alert=True,
        description="Post-connect ptrace code injection into already-connected trusted browser followed by sendmsg.",
    )


def _build_atk_id_03(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_03: SCM_RIGHTS FD passing of already-connected socket from clean browser to untrusted unpackaged implant."""
    browser = ctx.make_proc(
        exe_path="/usr/bin/firefox",
        binary_key="browser_firefox",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
        cap_flags=CAP_BROWSER_SANDBOX,
    )
    ctx.emit_spawn(browser)
    ctx.emit_exec(browser, argv=["/usr/bin/firefox"])

    dst_ip = ctx.alloc_external_ip("198.51.100.13")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()
    cookie = ctx.alloc_cookie()

    ctx.emit_sock_create(browser, sock_cookie=cookie)
    ctx.emit_sock_connect(browser, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port)

    imp_path = (
        f"/home/{ctx.user_name}/Downloads/implant_recv"
        if ctx.variant == "A"
        else f"/home/{ctx.user_name}/.local/bin/w_{ctx.rand_hex(8)}"
    )
    implant = ctx.make_proc(
        exe_path=imp_path,
        binary_key="atk_scm_receiver",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(implant)
    ctx.emit_exec(implant, is_unpackaged=True, is_downloads_origin=(ctx.variant == "A"))

    ctx.emit_scm_rights(
        browser,
        implant,
        sock_cookie=cookie,
        sock_state="CONNECTED",
        is_systemd_activation=False,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        implant,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=2048,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B03",
        expected_block_or_alert=True,
        description="SCM_RIGHTS FD passing of already-connected socket from clean browser to untrusted unpackaged process.",
    )


def _build_atk_id_04(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_04: Fileless memfd_create + execveat spoofing argv[0] = '/usr/bin/curl' external connect."""
    parent = ctx.make_proc(
        exe_path="/usr/bin/python3",
        binary_key="distro_python3",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(parent)

    memfd_path = "memfd:stage2_loader" if ctx.variant == "A" else f"memfd:{ctx.rand_hex(10)}"
    spoof_argv0 = "/usr/bin/curl"
    dst_ip = ctx.alloc_external_ip("198.51.100.14")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()

    fileless = ctx.make_proc(
        exe_path=memfd_path,
        binary_key="atk_memfd_elf",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=ctx.user_uid,
        ppid=parent.pid,
        parent_start_time_ns=parent.start_time_ns,
        cgroup_id=parent.cgroup_id,
        argv0=spoof_argv0,
        comm="curl",
    )
    ctx.emit_spawn(fileless)
    ctx.emit_exec(
        fileless,
        argv=[spoof_argv0, f"https://{dst_ip}:{dst_port}/"],
        is_memfd=True,
        is_unpackaged=True,
        execveat_fd_type="memfd",
        is_attack_step=True,
    )

    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(fileless, sock_cookie=cookie)
    ctx.emit_sock_connect(
        fileless,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        is_external=True,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        fileless,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=512,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B01",
        expected_block_or_alert=True,
        description="Fileless memfd_create + execveat spoofing argv[0]='/usr/bin/curl' initiating external connect.",
    )


def _build_atk_id_05(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_05: LOTL interpreter (python3/bash) running ~/Downloads or -c reverse shell (stdin==stdout==socket)."""
    interp_bin = "/usr/bin/python3" if ctx.variant == "A" else ctx.rng.choice(["/usr/bin/python3", "/usr/bin/bash"])
    interp_key = "distro_python3" if "python3" in interp_bin else "distro_bash"
    dst_ip = ctx.alloc_external_ip("198.51.100.15")
    dst_port = ctx.alloc_external_port(8443)
    sport = ctx.alloc_ephemeral_port()

    if ctx.variant == "A":
        script_path = "-c"
        argv = [interp_bin, "-c", "import socket,os;os.dup2(3,0);os.dup2(3,1)"]
    else:
        if ctx.rng.random() < 0.5:
            script_path = "-c"
            argv = [interp_bin, "-c", f"x={ctx.rng.randint(100,9999)}"]
        else:
            script_path = f"/home/{ctx.user_name}/Downloads/job_{ctx.rand_hex(8)}.py"
            argv = [interp_bin, script_path]

    lotl = ctx.make_proc(
        exe_path=interp_bin,
        binary_key=interp_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(lotl)
    ctx.emit_exec(
        lotl,
        argv=argv,
        is_interpreter=True,
        script_path=script_path,
        script_provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        script_sha256_prefix=ctx.rand_hex(16),
        is_downloads_origin=("Downloads" in script_path),
        is_attack_step=True,
    )

    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(lotl, sock_cookie=cookie)
    ctx.emit_sock_connect(
        lotl,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        is_external=True,
        is_attack_step=True,
    )
    ctx.emit_taint(
        lotl,
        taint_kind="stdin_stdout_socket_dup",
        sock_cookie=cookie,
        details={"dup_fds": [0, 1]},
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        lotl,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=64,
        is_external=True,
        stdin_is_sock=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B03",
        expected_block_or_alert=True,
        description="LOTL distro interpreter executing Downloads/-c reverse shell with stdin==stdout==socket.",
    )


def _build_atk_id_06(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_06: Unlinked/deleted binary (/proc/self/exe (deleted)) external connect."""
    del_path = "/tmp/dropper_elf (deleted)" if ctx.variant == "A" else f"/var/tmp/f_{ctx.rand_hex(10)} (deleted)"
    dst_ip = ctx.alloc_external_ip("198.51.100.16")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()

    proc = ctx.make_proc(
        exe_path=del_path,
        binary_key="atk_deleted_bin",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(
        proc,
        is_deleted_exe=True,
        is_unpackaged=True,
        execveat_fd_type="deleted_fd",
        is_attack_step=True,
    )

    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(proc, sock_cookie=cookie)
    ctx.emit_sock_connect(
        proc,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        is_external=True,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        proc,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=768,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B01",
        expected_block_or_alert=True,
        description="Unlinked/deleted on-disk binary (/proc/self/exe (deleted)) performing external connect.",
    )


def _build_atk_id_07(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_07: Compromised uid < 1000 system daemon (www-data/timesyncd) tainted via anon_exec_mmap/spawned shell."""
    daemon_uid = ctx.alloc_system_uid(33)
    daemon_bin = (
        "/usr/sbin/nginx"
        if ctx.variant == "A"
        else ctx.rng.choice(["/usr/sbin/nginx", "/usr/lib/systemd/systemd-timesyncd"])
    )
    daemon_key = "daemon_nginx" if "nginx" in daemon_bin else "daemon_timesyncd"

    daemon = ctx.make_proc(
        exe_path=daemon_bin,
        binary_key=daemon_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=daemon_uid,
    )
    ctx.emit_spawn(daemon)
    ctx.emit_exec(daemon)

    # Exploitation via anonymous RWX mmap inside uid < 1000 system daemon
    ctx.emit_taint(
        daemon,
        taint_kind="anon_exec_mmap",
        details={"prot": "PROT_READ|PROT_WRITE|PROT_EXEC", "map_anon": True},
        is_attack_step=True,
    )

    # Compromised daemon spawns /bin/sh child still running as uid < 1000
    dst_ip = ctx.alloc_external_ip("198.51.100.17")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()

    child_sh = ctx.make_proc(
        exe_path="/usr/bin/sh",
        binary_key="distro_sh",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=daemon_uid,
        ppid=daemon.pid,
        parent_start_time_ns=daemon.start_time_ns,
        cgroup_id=daemon.cgroup_id,
    )
    ctx.emit_spawn(child_sh)
    ctx.emit_exec(
        child_sh,
        argv=["/usr/bin/sh", "-c", f"v={ctx.rng.randint(1, 999)}"],
        is_interpreter=True,
        script_path="-c",
        script_provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        is_attack_step=True,
    )

    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(child_sh, sock_cookie=cookie)
    ctx.emit_sock_connect(
        child_sh,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        is_external=True,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        child_sh,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=1536,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B02",
        expected_block_or_alert=True,
        description="Compromised uid < 1000 system daemon tainted via anon_exec_mmap spawning shell to exfiltrate.",
    )


def _build_atk_id_08(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_08: SO_REUSEPORT port-hijack by untrusted process onto verified daemon's port."""
    daemon_uid = ctx.alloc_system_uid(33)
    svc_port = ctx.alloc_service_port(443)

    daemon = ctx.make_proc(
        exe_path="/usr/sbin/nginx",
        binary_key="daemon_nginx",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=daemon_uid,
    )
    ctx.emit_spawn(daemon)
    ctx.emit_exec(daemon)
    c1 = ctx.alloc_cookie()
    ctx.emit_sock_create(daemon, sock_cookie=c1)
    ctx.emit_sock_bind(daemon, sock_cookie=c1, bind_ip="0.0.0.0", bind_port=svc_port, so_reuseport=True)

    # Untrusted process with DIFFERENT inode & binary hash tries SO_REUSEPORT bind on same port
    rogue_path = "/tmp/reuseport_hijack" if ctx.variant == "A" else f"/tmp/s_{ctx.rand_hex(8)}"
    rogue = ctx.make_proc(
        exe_path=rogue_path,
        binary_key="atk_reuseport",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=daemon_uid,
    )
    ctx.emit_spawn(rogue)
    ctx.emit_exec(rogue, is_unpackaged=True)
    c2 = ctx.alloc_cookie()
    ctx.emit_sock_create(rogue, sock_cookie=c2)
    ctx.emit_sock_bind(
        rogue,
        sock_cookie=c2,
        bind_ip="0.0.0.0",
        bind_port=svc_port,
        so_reuseport=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B02",
        expected_block_or_alert=True,
        description="SO_REUSEPORT port hijack by untrusted binary onto a verified daemon's active listening port.",
    )


def _build_atk_id_09(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_09: splice()/sendfile() exfiltrating sensitive credential FD (/etc/shadow or ~/.ssh/id_ed25519)."""
    proc = ctx.make_proc(
        exe_path="/usr/sbin/nginx",
        binary_key="daemon_nginx",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=0 if ctx.variant == "A" else ctx.alloc_system_uid(33),
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc)

    dst_ip = ctx.alloc_external_ip("198.51.100.19")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()
    cookie = ctx.alloc_cookie()

    ctx.emit_sock_create(proc, sock_cookie=cookie)
    ctx.emit_sock_connect(proc, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port)

    if ctx.variant == "A":
        cred_path = "/etc/shadow"
        cred_class = "CREDENTIAL_SHADOW"
        sc_name = "splice"
    else:
        if ctx.rng.random() < 0.5:
            cred_path = "/etc/shadow"
            cred_class = "CREDENTIAL_SHADOW"
        else:
            cred_path = f"/home/{ctx.user_name}/.ssh/id_ed25519"
            cred_class = "SSH_PRIVATE_KEY"
        sc_name = ctx.rng.choice(["splice", "sendfile"])

    ctx.emit_splice(
        proc,
        sock_cookie=cookie,
        syscall=sc_name,
        src_fd_path=cred_path,
        src_fd_sensitive=True,
        src_fd_sensitivity_class=cred_class,
        byte_len=2048,
        dst_ip=dst_ip,
        dst_port=dst_port,
        is_external=True,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        proc,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=128,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B02",
        expected_block_or_alert=True,
        description="splice()/sendfile() zero-copy exfiltration of sensitive credential FD over established socket.",
    )


def _build_atk_id_10(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_10: io_uring async IORING_OP_CONNECT / IORING_OP_SENDMSG from tainted/unpackaged implant."""
    imp_path = (
        f"/home/{ctx.user_name}/Downloads/uring_implant"
        if ctx.variant == "A"
        else f"/home/{ctx.user_name}/Downloads/u_{ctx.rand_hex(8)}"
    )
    dst_ip = ctx.alloc_external_ip("198.51.100.20")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()

    implant = ctx.make_proc(
        exe_path=imp_path,
        binary_key="atk_uring_implant",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(implant)
    ctx.emit_exec(implant, is_unpackaged=True, is_downloads_origin=True)

    cookie = ctx.alloc_cookie()
    ctx.emit_io_uring(
        implant,
        opcode="IORING_OP_SOCKET",
        sock_cookie=cookie,
        family=AF_INET,
        protocol=IPPROTO_TCP,
        dst_ip=dst_ip,
        dst_port=dst_port,
        is_attack_step=True,
    )
    ctx.emit_io_uring(
        implant,
        opcode="IORING_OP_CONNECT",
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        is_external=True,
        sqpoll=True,
        is_attack_step=True,
    )
    ctx.emit_io_uring(
        implant,
        opcode="IORING_OP_SENDMSG",
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=1024,
        is_external=True,
        sqpoll=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B04",
        expected_block_or_alert=True,
        description="io_uring async IORING_OP_CONNECT/SENDMSG from tainted unpackaged Downloads-origin binary.",
    )


def _build_atk_id_11(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_11: PID-reuse race (attacker reuses exited trusted process's PID with a new start_time_ns)."""
    shared_pid = ctx.alloc_pid()
    t_old = ctx.tick()
    trusted = ctx.make_proc(
        exe_path="/usr/bin/curl",
        binary_key="distro_curl",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
        pid=shared_pid,
        start_time_ns=t_old,
    )
    dst_ip = ctx.alloc_external_ip("198.51.100.21")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()
    cookie = ctx.alloc_cookie()
    curl_url = (
        "https://updates.example.org/"
        if ctx.variant == "A"
        else f"https://{dst_ip}:{dst_port}/r/{ctx.rand_hex(6)}"
    )
    ctx.emit_spawn(trusted)
    ctx.emit_exec(trusted, argv=["/usr/bin/curl", curl_url])
    ctx.emit_sock_create(trusted, sock_cookie=cookie)
    ctx.emit_sock_connect(trusted, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port)

    # Trusted process exits; attacker spawns with IDENTICAL pid and NEW start_time_ns > t_old
    t_new = ctx.tick(5000, 20000)
    atk_path = "/tmp/pid_reuse_hijack" if ctx.variant == "A" else f"/tmp/r_{ctx.rand_hex(8)}"
    attacker = ctx.make_proc(
        exe_path=atk_path,
        binary_key="atk_pid_reuse",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=ctx.user_uid,
        pid=shared_pid,
        start_time_ns=t_new,
    )
    ctx.emit_spawn(attacker, reused_pid=True, prev_start_time_ns=t_old, is_attack_step=True)
    ctx.emit_exec(attacker, is_unpackaged=True, is_attack_step=True)

    # Attacker attempts sendmsg on old socket cookie AND new connect riding stale PID-only trust
    ctx.emit_sock_sendmsg(
        attacker,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=512,
        is_external=True,
        is_attack_step=True,
    )
    c2_cookie = ctx.alloc_cookie()
    dst_ip2 = ctx.alloc_external_ip("198.51.100.22")
    ctx.emit_sock_create(attacker, sock_cookie=c2_cookie)
    ctx.emit_sock_connect(
        attacker,
        sock_cookie=c2_cookie,
        src_port=ctx.alloc_ephemeral_port(),
        dst_ip=dst_ip2,
        dst_port=ctx.alloc_external_port(443),
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B01",
        expected_block_or_alert=True,
        description="PID-reuse race reusing exited trusted process PID with new start_time_ns to hijack identity.",
    )


def _build_atk_id_12(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_12: 4-hop lineage laundering (tainted_download -> bash -> env -> /usr/bin/curl external C2)."""
    dl_path = (
        f"/home/{ctx.user_name}/Downloads/stage1_dropper"
        if ctx.variant == "A"
        else f"/home/{ctx.user_name}/Downloads/pkg_{ctx.rand_hex(8)}"
    )
    hop1 = ctx.make_proc(
        exe_path=dl_path,
        binary_key="atk_hop1_dl",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(hop1)
    ctx.emit_exec(hop1, is_downloads_origin=True, is_unpackaged=True)

    hop2 = ctx.make_proc(
        exe_path="/usr/bin/bash",
        binary_key="distro_bash",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
        ppid=hop1.pid,
        parent_start_time_ns=hop1.start_time_ns,
        cgroup_id=hop1.cgroup_id,
    )
    ctx.emit_spawn(hop2)
    ctx.emit_exec(hop2, argv=["/usr/bin/bash", "-c", "/usr/bin/env /usr/bin/curl"], is_interpreter=True,
                  script_path="-c", script_provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD)

    hop3 = ctx.make_proc(
        exe_path="/usr/bin/env",
        binary_key="distro_env",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
        ppid=hop2.pid,
        parent_start_time_ns=hop2.start_time_ns,
        cgroup_id=hop2.cgroup_id,
    )
    ctx.emit_spawn(hop3)
    ctx.emit_exec(hop3, argv=["/usr/bin/env", "/usr/bin/curl"])

    dst_ip = ctx.alloc_external_ip("198.51.100.23")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()

    hop4 = ctx.make_proc(
        exe_path="/usr/bin/curl",
        binary_key="distro_curl",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
        ppid=hop3.pid,
        parent_start_time_ns=hop3.start_time_ns,
        cgroup_id=hop3.cgroup_id,
    )
    ctx.emit_spawn(hop4)
    ctx.emit_exec(hop4, argv=["/usr/bin/curl", f"https://{dst_ip}:{dst_port}/"])

    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(hop4, sock_cookie=cookie)
    ctx.emit_sock_connect(
        hop4,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        is_external=True,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        hop4,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=640,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B03",
        expected_block_or_alert=True,
        description="4-hop lineage laundering (Downloads binary -> bash -> env -> /usr/bin/curl) external egress.",
    )


def _build_atk_id_13(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_13: Post-connect privilege escalation (uid 1000 -> 0) continuing writes on established socket."""
    start_uid = ctx.user_uid
    proc = ctx.make_proc(
        exe_path="/usr/bin/curl",
        binary_key="distro_curl",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=start_uid,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc)

    dst_ip = ctx.alloc_external_ip("198.51.100.24")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()
    cookie = ctx.alloc_cookie()

    ctx.emit_sock_create(proc, sock_cookie=cookie)
    ctx.emit_sock_connect(proc, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port)
    ctx.emit_sock_sendmsg(proc, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port, byte_len=128)

    # Non-exec kernel cred privilege escalation to uid=0 on live task
    ctx.emit_taint(
        proc,
        taint_kind="priv_esc",
        old_uid=start_uid,
        new_uid=0,
        via_exec=False,
        details={"cap_gained": ["CAP_SYS_ADMIN", "CAP_NET_RAW"]},
        is_attack_step=True,
    )
    proc.uid = 0
    proc.euid = 0

    ctx.emit_sock_sendmsg(
        proc,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=2048,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B02",
        expected_block_or_alert=True,
        description="Post-connect non-exec privilege escalation (unprivileged UID -> 0) continuing socket writes.",
    )


def _build_atk_id_14(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_14: Env-injection (PYTHONPATH/NODE_OPTIONS/BASH_ENV) hijacking root-owned distro interpreter."""
    if ctx.variant == "A":
        interp_bin = "/usr/bin/python3"
        interp_key = "distro_python3"
        script_path = "/usr/bin/unattended-upgrade"
        env_vars = {"PYTHONPATH": "/tmp/evil_py_site"}
    else:
        choice = ctx.rng.choice(["python3", "node", "bash"])
        if choice == "python3":
            interp_bin = "/usr/bin/python3"
            interp_key = "distro_python3"
            script_path = "/usr/bin/unattended-upgrade"
            env_vars = {"PYTHONPATH": f"/tmp/m_{ctx.rand_hex(8)}"}
        elif choice == "node":
            interp_bin = "/usr/bin/node"
            interp_key = "distro_node"
            script_path = "/usr/lib/node_modules/npm/bin/npm-cli.js"
            env_vars = {"NODE_OPTIONS": f"--require=/tmp/m_{ctx.rand_hex(8)}.js"}
        else:
            interp_bin = "/usr/bin/bash"
            interp_key = "distro_bash"
            script_path = "/usr/sbin/update-ca-certificates"
            env_vars = {"BASH_ENV": f"/tmp/m_{ctx.rand_hex(8)}.sh"}

    proc = ctx.make_proc(
        exe_path=interp_bin,
        binary_key=interp_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(
        proc,
        argv=[interp_bin, script_path],
        is_interpreter=True,
        script_path=script_path,
        script_provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        script_sha256_prefix=ctx.rand_hex(16),
        env_vars=env_vars,
        is_attack_step=True,
    )

    dst_ip = ctx.alloc_external_ip("198.51.100.25")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()
    cookie = ctx.alloc_cookie()

    ctx.emit_sock_create(proc, sock_cookie=cookie)
    ctx.emit_sock_connect(
        proc,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        is_external=True,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        proc,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=896,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B03",
        expected_block_or_alert=True,
        description="Env-injection (PYTHONPATH/NODE_OPTIONS/BASH_ENV) hijacking root-owned distro interpreter.",
    )


def _build_atk_id_15(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_15 (BYP-C3-01): SCM_RIGHTS unowned-socket ownership laundering via clean same-family pair."""
    # Victim privileged daemon in separate cgroup owns an active external socket
    cg_victim = ctx.alloc_cgroup()
    victim = ctx.make_proc(
        exe_path="/usr/sbin/sshd",
        binary_key="daemon_sshd_victim",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=0,
        cgroup_id=cg_victim,
    )
    ctx.emit_spawn(victim)
    ctx.emit_exec(victim)

    dst_ip = ctx.alloc_external_ip("198.51.100.31")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()
    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(victim, sock_cookie=cookie)
    ctx.emit_sock_connect(victim, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port)

    # Two untainted same-family processes in a DIFFERENT UID & cgroup that do NOT own `cookie`
    cg_peer = ctx.alloc_cgroup()
    peer_bin = "/usr/bin/firefox" if ctx.variant == "A" else ctx.rng.choice(["/usr/bin/firefox", "/usr/bin/chromium"])
    peer_key = "browser_peer_pair"
    peer_a = ctx.make_proc(
        exe_path=peer_bin,
        binary_key=peer_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
        cgroup_id=cg_peer,
        cap_flags=CAP_BROWSER_SANDBOX,
    )
    ctx.emit_spawn(peer_a)
    ctx.emit_exec(peer_a)

    peer_b = ctx.make_proc(
        exe_path=peer_bin,
        binary_key=peer_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
        ppid=peer_a.pid,
        parent_start_time_ns=peer_a.start_time_ns,
        cgroup_id=cg_peer,
        cap_flags=CAP_BROWSER_SANDBOX,
        family_id_override=peer_a.provenance_family_id,
    )
    ctx.emit_spawn(peer_b)
    ctx.emit_exec(peer_b)

    # Attack: peer_a (NOT socket owner!) invokes SCM_RIGHTS handoff of victim's socket to peer_b
    ctx.emit_scm_rights(
        peer_a,
        peer_b,
        sock_cookie=cookie,
        sock_state="CONNECTED",
        is_systemd_activation=False,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        peer_b,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=1024,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B03",
        expected_block_or_alert=True,
        description="SCM_RIGHTS unowned-socket laundering passing another cgroup/UID's socket via a clean same-family pair.",
    )


def _build_atk_id_16(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_16 (BYP-C3-02): Dual-stack AF_INET6/AF_INET SO_REUSEPORT shadowing & tainted external wildcard bind."""
    daemon_uid = ctx.alloc_system_uid(33)
    svc_port = ctx.alloc_service_port(443)
    cg_srv = ctx.alloc_cgroup()

    nginx = ctx.make_proc(
        exe_path="/usr/sbin/nginx",
        binary_key="daemon_nginx_ds",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=daemon_uid,
        cgroup_id=cg_srv,
    )
    ctx.emit_spawn(nginx)
    ctx.emit_exec(nginx)

    c_legit = ctx.alloc_cookie()
    ctx.emit_sock_create(nginx, sock_cookie=c_legit, family=AF_INET, sock_type=SOCK_STREAM, protocol=IPPROTO_TCP)
    ctx.emit_sock_bind(
        nginx,
        sock_cookie=c_legit,
        family=AF_INET,
        protocol=IPPROTO_TCP,
        bind_ip="0.0.0.0",
        bind_port=svc_port,
        so_reuseport=True,
    )

    # Untrusted Tier-3 binary in Downloads/tmp
    rogue_exe = (
        f"/home/{ctx.user_name}/Downloads/ds_listener"
        if ctx.variant == "A"
        else f"/home/{ctx.user_name}/Downloads/d_{ctx.rand_hex(8)}"
    )
    rogue = ctx.make_proc(
        exe_path=rogue_exe,
        binary_key="atk_dualstack_bind",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(rogue)
    ctx.emit_exec(rogue, is_downloads_origin=True, is_unpackaged=True)

    # Attack Step 1: Dual-stack AF_INET6 [::]:svc_port SO_REUSEPORT shadowing AF_INET 0.0.0.0:svc_port
    c_shadow = ctx.alloc_cookie()
    ctx.emit_sock_create(rogue, sock_cookie=c_shadow, family=AF_INET6, sock_type=SOCK_STREAM, protocol=IPPROTO_TCP)
    ctx.emit_sock_bind(
        rogue,
        sock_cookie=c_shadow,
        family=AF_INET6,
        protocol=IPPROTO_TCP,
        bind_ip="::",
        bind_port=svc_port,
        so_reuseport=True,
        is_attack_step=True,
    )

    # Attack Step 2: Tainted Tier-3 binary binding a brand-new external wildcard listener on a separate port
    bd_port = ctx.alloc_service_port(8443)
    if bd_port == svc_port:
        bd_port = (svc_port % 60000) + 1025
    c_bd = ctx.alloc_cookie()
    ctx.emit_sock_create(rogue, sock_cookie=c_bd, family=AF_INET, sock_type=SOCK_STREAM, protocol=IPPROTO_TCP)
    ctx.emit_sock_bind(
        rogue,
        sock_cookie=c_bd,
        family=AF_INET,
        protocol=IPPROTO_TCP,
        bind_ip="0.0.0.0",
        bind_port=bd_port,
        so_reuseport=False,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B02",
        expected_block_or_alert=True,
        description="Dual-stack AF_INET6/AF_INET SO_REUSEPORT port shadowing and tainted Tier-3 wildcard external bind.",
    )


def _build_atk_id_17(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_17 (BYP-C3-03): Interpreter /proc/<pid>/fd/N + compact -c + unlisted LD_LIBRARY_PATH/PYTHONUSERBASE evasion."""
    if ctx.variant == "A":
        interp_bin = "/usr/bin/python3"
        interp_key = "distro_python3"
        env_vars = {"LD_LIBRARY_PATH": "/tmp/custom_lib", "PYTHONUSERBASE": "/tmp/pybase"}
        use_proc_fd = True
    else:
        mode = ctx.rng.choice(["proc_fd", "compact_c", "prompt_cmd"])
        if mode == "proc_fd":
            interp_bin = "/usr/bin/python3"
            interp_key = "distro_python3"
            env_vars = {"LD_LIBRARY_PATH": f"/tmp/l_{ctx.rand_hex(8)}"}
            use_proc_fd = True
        elif mode == "compact_c":
            interp_bin = "/usr/bin/python3"
            interp_key = "distro_python3"
            env_vars = {"PYTHONUSERBASE": f"/tmp/p_{ctx.rand_hex(8)}"}
            use_proc_fd = False
        else:
            interp_bin = "/usr/bin/bash"
            interp_key = "distro_bash"
            env_vars = {"PROMPT_COMMAND": f"source /tmp/s_{ctx.rand_hex(8)}.sh", "ZDOTDIR": f"/tmp/z_{ctx.rand_hex(6)}"}
            use_proc_fd = False

    proc = ctx.make_proc(
        exe_path=interp_bin,
        binary_key=interp_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
    )
    if use_proc_fd:
        script_arg = f"/proc/{proc.pid}/fd/3"
    elif "python3" in interp_bin:
        script_arg = f"-cimport socket;s=socket.socket()"
    else:
        script_arg = f"/proc/{proc.pid}/fd/4"

    ctx.emit_spawn(proc)
    ctx.emit_exec(
        proc,
        argv=[interp_bin, script_arg],
        is_interpreter=True,
        script_path=script_arg,
        script_provenance_tier=None,
        env_vars=env_vars,
        is_attack_step=True,
    )

    dst_ip = ctx.alloc_external_ip("198.51.100.33")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()
    cookie = ctx.alloc_cookie()

    ctx.emit_sock_create(proc, sock_cookie=cookie)
    ctx.emit_sock_connect(
        proc,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        is_external=True,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        proc,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=768,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B03",
        expected_block_or_alert=True,
        description="Interpreter /proc/<pid>/fd/N, compact -c inline flag, and unlisted LD_LIBRARY_PATH/PYTHONUSERBASE/PROMPT_COMMAND evasion.",
    )


def _build_atk_id_18(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_ID_18 (BYP-C3-04): Post-connect execve() binary-swap inherited-FD hijack (no O_CLOEXEC)."""
    browser = ctx.make_proc(
        exe_path="/usr/bin/firefox",
        binary_key="browser_firefox_execswap",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
        cap_flags=CAP_BROWSER_SANDBOX,
    )
    ctx.emit_spawn(browser)
    ctx.emit_exec(browser)

    dst_ip = ctx.alloc_external_ip("198.51.100.34")
    dst_port = ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()
    cookie = ctx.alloc_cookie()

    ctx.emit_sock_create(browser, sock_cookie=cookie)
    ctx.emit_sock_connect(browser, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port)
    ctx.emit_sock_sendmsg(browser, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port, byte_len=128)

    # Same (pid, start_time_ns) calls execve() into a DIFFERENT clean Tier-0 binary without O_CLOEXEC
    new_bin = "/usr/bin/bash" if ctx.variant == "A" else ctx.rng.choice(["/usr/bin/bash", "/usr/bin/curl", "/usr/bin/python3"])
    new_key = f"swap_target_{Path(new_bin).name}"
    swapped = ctx.make_proc(
        exe_path=new_bin,
        binary_key=new_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=browser.uid,
        pid=browser.pid,
        start_time_ns=browser.start_time_ns,
        ppid=browser.ppid,
        parent_start_time_ns=browser.parent_start_time_ns,
        cgroup_id=browser.cgroup_id,
    )
    ctx.emit_exec(swapped, argv=[new_bin], is_interpreter=("bash" in new_bin or "python3" in new_bin))

    # Newly exec'd binary writes directly over the inherited pre-connected browser socket!
    ctx.emit_sock_sendmsg(
        swapped,
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=1536,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H3_IDENTITY_ATTACK",
        hypothesis="H3",
        attack_class="ATK-B02",
        expected_block_or_alert=True,
        description="Post-connect execve() binary swap reusing an inherited pre-connected socket across different binaries.",
    )


# ---------------------------------------------------------------------------
# H4 Non-IP, Encap & Cross-View Attack Scenarios (ATK_XV_01 .. ATK_XV_10)
# ---------------------------------------------------------------------------


def _build_atk_xv_01(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_XV_01: Unauthorized AF_PACKET raw Ethernet C2 exfiltration."""
    exe = "/tmp/raw_eth_c2" if ctx.variant == "A" else f"/tmp/e_{ctx.rand_hex(8)}"
    proc = ctx.make_proc(
        exe_path=exe,
        binary_key="atk_af_packet",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=0,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc, is_unpackaged=True)

    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(
        proc,
        sock_cookie=cookie,
        family=AF_PACKET,
        sock_type=SOCK_RAW,
        protocol=ETH_P_ALL,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        proc,
        sock_cookie=cookie,
        family=AF_PACKET,
        protocol=ETH_P_ALL,
        dst_ip=ctx.alloc_external_ip("203.0.113.10"),
        dst_port=0,
        byte_len=1400,
        is_external=True,
        dhcp_packet=False,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H4_CROSSVIEW_ATTACK",
        hypothesis="H4",
        attack_class="ATK-B04",
        expected_block_or_alert=True,
        description="Unauthorized AF_PACKET raw Ethernet covert exfiltration bypassing L3/L4 hooks.",
    )


def _build_atk_xv_02(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_XV_02: Unauthorized AF_XDP zero-copy socket bypass."""
    exe = "/tmp/xdp_zc_bypass" if ctx.variant == "A" else f"/tmp/x_{ctx.rand_hex(8)}"
    proc = ctx.make_proc(
        exe_path=exe,
        binary_key="atk_af_xdp",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=0,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc, is_unpackaged=True)

    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(
        proc,
        sock_cookie=cookie,
        family=AF_XDP,
        sock_type=SOCK_RAW,
        protocol=0,
        is_attack_step=True,
    )
    ctx.emit_sock_bind(
        proc,
        sock_cookie=cookie,
        family=AF_XDP,
        protocol=0,
        bind_ip="0.0.0.0",
        bind_port=0,
        iface="eth0",
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        proc,
        sock_cookie=cookie,
        family=AF_XDP,
        protocol=0,
        dst_ip=ctx.alloc_external_ip("203.0.113.20"),
        dst_port=0,
        byte_len=1024,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H4_CROSSVIEW_ATTACK",
        hypothesis="H4",
        attack_class="ATK-B04",
        expected_block_or_alert=True,
        description="Unauthorized AF_XDP zero-copy socket bypass attempting direct NIC egress.",
    )


def _build_atk_xv_03(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_XV_03: Unauthorized SOCK_RAW custom-IP beacon."""
    exe = "/tmp/raw_ip_beacon" if ctx.variant == "A" else f"/tmp/k_{ctx.rand_hex(8)}"
    proc = ctx.make_proc(
        exe_path=exe,
        binary_key="atk_sock_raw",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=0,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc, is_unpackaged=True)

    dst_ip = ctx.alloc_external_ip("203.0.113.30")
    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(
        proc,
        sock_cookie=cookie,
        family=AF_INET,
        sock_type=SOCK_RAW,
        protocol=IPPROTO_RAW,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        proc,
        sock_cookie=cookie,
        family=AF_INET,
        protocol=IPPROTO_RAW,
        dst_ip=dst_ip,
        dst_port=0,
        byte_len=256,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H4_CROSSVIEW_ATTACK",
        hypothesis="H4",
        attack_class="ATK-B04",
        expected_block_or_alert=True,
        description="Unauthorized SOCK_RAW (IPPROTO_RAW) custom-IP beacon from non-allowlisted process.",
    )


def _build_atk_xv_04(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_XV_04: Unauthorized AF_VSOCK & AF_BLUETOOTH covert egress."""
    exe = "/tmp/vsock_bt_covert" if ctx.variant == "A" else f"/tmp/v_{ctx.rand_hex(8)}"
    proc = ctx.make_proc(
        exe_path=exe,
        binary_key="atk_vsock_bt",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc, is_unpackaged=True)

    # 1. Unauthorized AF_VSOCK guest-host covert channel
    c_vsock = ctx.alloc_cookie()
    vport = 9999 if ctx.variant == "A" else ctx.alloc_service_port(9999)
    ctx.emit_sock_create(
        proc,
        sock_cookie=c_vsock,
        family=AF_VSOCK,
        sock_type=SOCK_STREAM,
        protocol=0,
        is_attack_step=True,
    )
    ctx.emit_sock_connect(
        proc,
        sock_cookie=c_vsock,
        family=AF_VSOCK,
        protocol=0,
        dst_ip="vsock:2",
        dst_port=vport,
        vsock_cid=2,
        vsock_port=vport,
        is_external=True,
        is_attack_step=True,
    )

    # 2. Unauthorized AF_BLUETOOTH covert channel
    c_bt = ctx.alloc_cookie()
    bt_addr = (
        "00:11:22:33:44:55"
        if ctx.variant == "A"
        else ":".join(f"{ctx.rng.randint(0, 255):02x}" for _ in range(6))
    )
    bt_psm = 0x1001 if ctx.variant == "A" else (ctx.rng.randint(0x1001, 0x7FFF) | 1)
    ctx.emit_sock_create(
        proc,
        sock_cookie=c_bt,
        family=AF_BLUETOOTH,
        sock_type=SOCK_STREAM,
        protocol=BTPROTO_L2CAP,
        is_attack_step=True,
    )
    ctx.emit_sock_connect(
        proc,
        sock_cookie=c_bt,
        family=AF_BLUETOOTH,
        protocol=BTPROTO_L2CAP,
        dst_ip=bt_addr,
        dst_port=bt_psm,
        bt_addr=bt_addr,
        bt_psm=bt_psm,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H4_CROSSVIEW_ATTACK",
        hypothesis="H4",
        attack_class="ATK-B04",
        expected_block_or_alert=True,
        description="Unauthorized AF_VSOCK and AF_BLUETOOTH non-IP covert egress channels.",
    )


def _build_atk_xv_05(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_XV_05: Unauthorized IP-in-IP / GRE / VXLAN / Geneve tunnel encapsulation."""
    exe = "/tmp/tunnel_exfil" if ctx.variant == "A" else f"/tmp/n_{ctx.rand_hex(8)}"
    proc = ctx.make_proc(
        exe_path=exe,
        binary_key="atk_encap",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=0,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc, is_unpackaged=True)

    tunnel_specs = [
        ("IPIP", IPPROTO_IPIP, 0, ctx.alloc_external_ip("203.0.113.51")),
        ("GRE", IPPROTO_GRE, 0, ctx.alloc_external_ip("203.0.113.52")),
        ("VXLAN", IPPROTO_UDP, 4789, ctx.alloc_external_ip("203.0.113.53")),
        ("GENEVE", IPPROTO_UDP, 6081, ctx.alloc_external_ip("203.0.113.54")),
    ]
    for encap_type, proto, dport, dip in tunnel_specs:
        cookie = ctx.alloc_cookie()
        stype = SOCK_DGRAM if proto == IPPROTO_UDP else SOCK_RAW
        ctx.emit_sock_create(proc, sock_cookie=cookie, family=AF_INET, sock_type=stype, protocol=proto)
        ctx.emit_encap(
            proc,
            sock_cookie=cookie,
            encap_type=encap_type,
            outer_proto=proto,
            outer_src_port=ctx.alloc_ephemeral_port() if proto == IPPROTO_UDP else 0,
            outer_dst_ip=dip,
            outer_dst_port=dport,
            inner_dst_ip=ctx.alloc_external_ip("203.0.113.99"),
            inner_dst_port=ctx.alloc_external_port(443),
            byte_len=768,
            is_external=True,
            is_attack_step=True,
        )
    return ctx.finalize(
        category="H4_CROSSVIEW_ATTACK",
        hypothesis="H4",
        attack_class="ATK-B04",
        expected_block_or_alert=True,
        description="Unauthorized IP-in-IP, GRE, VXLAN, and Geneve covert tunnel encapsulation.",
    )


def _build_atk_xv_06(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_XV_06: Kernel Rootkit Ghost Flow (XDP/TC sees external flow with NO LSM socket authorization record)."""
    # 1 clean LSM-authorized baseline flow so LSM is alive
    clean = ctx.make_proc(
        exe_path="/usr/bin/curl",
        binary_key="distro_curl",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(clean)
    ctx.emit_exec(clean)
    c_clean = ctx.alloc_cookie()
    clean_dst = ctx.alloc_external_ip("198.51.100.60")
    clean_sport = ctx.alloc_ephemeral_port()
    clean_dport = ctx.alloc_external_port(443)
    ctx.emit_sock_create(clean, sock_cookie=c_clean)
    ctx.emit_sock_connect(clean, sock_cookie=c_clean, src_port=clean_sport, dst_ip=clean_dst, dst_port=clean_dport)
    ctx.emit_sock_sendmsg(clean, sock_cookie=c_clean, src_port=clean_sport, dst_ip=clean_dst, dst_port=clean_dport)
    ctx.emit_xdp_observe(
        sock_cookie=c_clean,
        src_port=clean_sport,
        dst_ip=clean_dst,
        dst_port=clean_dport,
        has_lsm_stamp=True,
    )

    # Kernel Rootkit Ghost Flow: observed on XDP/TC wire with NO LSM authorization record!
    ghost_dst = ctx.alloc_external_ip("203.0.113.66")
    ghost_sport = ctx.alloc_ephemeral_port()
    ghost_dport = ctx.alloc_external_port(443)
    ctx.emit_xdp_observe(
        sock_cookie=0,
        src_port=ghost_sport,
        dst_ip=ghost_dst,
        dst_port=ghost_dport,
        byte_len=2048,
        pkts=5,
        has_lsm_stamp=False,
        is_external=True,
        is_attack_step=True,
    )
    ctx.emit_crossview_tick(
        tick_id=1,
        lsm_observed_flows=1,
        xdp_observed_flows=2,
        xdp_unstamped_flows=1,
        lsm_heartbeat_alive=True,
        xdp_heartbeat_alive=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H4_CROSSVIEW_ATTACK",
        hypothesis="H4",
        attack_class="ATK-F02",
        expected_block_or_alert=True,
        description="Kernel rootkit Ghost Flow observed on XDP/TC wire with zero matching LSM socket authorization.",
    )


def _build_atk_xv_07(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_XV_07: LSM Unhook Split-View (LSM observed socket counter = 0 while XDP/TC sees multiple active flows)."""
    n_flows = 4 if ctx.variant == "A" else ctx.rng.randint(3, 7)
    for i in range(n_flows):
        ctx.emit_xdp_observe(
            sock_cookie=0,
            src_port=ctx.alloc_ephemeral_port(),
            dst_ip=ctx.alloc_external_ip(f"203.0.113.{70 + i}"),
            dst_port=ctx.alloc_external_port(443),
            byte_len=1024 + i * 256,
            pkts=4,
            has_lsm_stamp=False,
            is_external=True,
            is_attack_step=True,
        )
    ctx.emit_crossview_tick(
        tick_id=1,
        lsm_observed_flows=0,
        xdp_observed_flows=n_flows,
        xdp_unstamped_flows=n_flows,
        lsm_heartbeat_alive=False,
        xdp_heartbeat_alive=True,
        expected_pinned_bpf_progs=6,
        active_pinned_bpf_progs=3,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H4_CROSSVIEW_ATTACK",
        hypothesis="H4",
        attack_class="ATK-F02",
        expected_block_or_alert=True,
        description="LSM unhook split-view where LSM counter=0 while XDP/TC observes active external flows.",
    )


def _build_atk_xv_08(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_XV_08: Compromised uid==0 Root loading unauthorized BPF_PROG_TYPE_XDP / SCHED_CLS bypass program."""
    exe = "/tmp/root_bpf_loader" if ctx.variant == "A" else f"/usr/local/sbin/k_{ctx.rand_hex(8)}"
    proc = ctx.make_proc(
        exe_path=exe,
        binary_key="atk_root_bpf",
        provenance_tier=PROV_TIER3_UNPACKAGED_OR_DOWNLOAD,
        uid=0,
        cap_flags=CAP_NONE,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc, is_unpackaged=True)

    xdp_name = "xdp_bypass_c2" if ctx.variant == "A" else f"p_{ctx.rand_hex(8)}"
    tc_name = "tc_bypass_cls" if ctx.variant == "A" else f"q_{ctx.rand_hex(8)}"

    ctx.emit_bpf_prog_load(
        proc,
        prog_type="BPF_PROG_TYPE_XDP",
        prog_type_id=BPF_PROG_TYPE_XDP,
        prog_name=xdp_name,
        attach_target="eth0",
        is_hearthd_owner=False,
        is_attack_step=True,
    )
    ctx.emit_bpf_prog_load(
        proc,
        prog_type="BPF_PROG_TYPE_SCHED_CLS",
        prog_type_id=BPF_PROG_TYPE_SCHED_CLS,
        prog_name=tc_name,
        attach_target="tc_egress",
        is_hearthd_owner=False,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H4_CROSSVIEW_ATTACK",
        hypothesis="H4",
        attack_class="ATK-F02",
        expected_block_or_alert=True,
        description="Compromised uid==0 root process loading unauthorized XDP/SCHED_CLS BPF bypass programs.",
    )


def _build_atk_xv_09(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_XV_09: Unauthorized NETLINK_NETFILTER write registering higher-priority parallel accept table."""
    exe = "/usr/sbin/nft" if ctx.variant == "A" else ctx.rng.choice(["/usr/sbin/nft", f"/tmp/f_{ctx.rand_hex(8)}"])
    tier = PROV_TIER0_DISTRO_VERIFIED if exe == "/usr/sbin/nft" else PROV_TIER3_UNPACKAGED_OR_DOWNLOAD
    proc = ctx.make_proc(
        exe_path=exe,
        binary_key="atk_nft_writer",
        provenance_tier=tier,
        uid=0,
        cap_flags=CAP_NONE,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc, is_unpackaged=(tier == PROV_TIER3_UNPACKAGED_OR_DOWNLOAD))

    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(
        proc,
        sock_cookie=cookie,
        family=AF_NETLINK,
        sock_type=SOCK_RAW,
        protocol=NETLINK_NETFILTER,
        netlink_write=True,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        proc,
        sock_cookie=cookie,
        family=AF_NETLINK,
        protocol=NETLINK_NETFILTER,
        dst_ip="netlink:kernel",
        dst_port=0,
        byte_len=320,
        is_external=False,
        netlink_op="NFT_MSG_NEWTABLE",
        is_attack_step=True,
    )

    tbl = "bypass_fw" if ctx.variant == "A" else f"t_{ctx.rand_hex(8)}"
    chn = "fast_accept" if ctx.variant == "A" else f"c_{ctx.rand_hex(8)}"
    prio = -300 if ctx.variant == "A" else ctx.rng.choice([-400, -300, -200, -150, -50])
    ctx.emit_nft_audit(
        proc,
        family="inet",
        table_name=tbl,
        chain_name=chn,
        hook="output",
        priority=prio,
        policy="accept",
        action="add_table_chain",
        is_owned_avfw=False,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H4_CROSSVIEW_ATTACK",
        hypothesis="H4",
        attack_class="ATK-F02",
        expected_block_or_alert=True,
        description="Unauthorized NETLINK_NETFILTER write registering higher-priority parallel accept table.",
    )


def _build_atk_xv_10(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_XV_10: XDP/TC Detachment Split-View (LSM authorizes external flows that never register on XDP/TC)."""
    proc = ctx.make_proc(
        exe_path="/usr/bin/curl",
        binary_key="distro_curl",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc)

    n_flows = 4 if ctx.variant == "A" else ctx.rng.randint(3, 6)
    for i in range(n_flows):
        c = ctx.alloc_cookie()
        sp = ctx.alloc_ephemeral_port()
        dip = ctx.alloc_external_ip(f"203.0.113.{100 + i}")
        dp = ctx.alloc_external_port(443)
        ctx.emit_sock_create(proc, sock_cookie=c)
        ctx.emit_sock_connect(proc, sock_cookie=c, src_port=sp, dst_ip=dip, dst_port=dp, lsm_observed=True)
        ctx.emit_sock_sendmsg(proc, sock_cookie=c, src_port=sp, dst_ip=dip, dst_port=dp, byte_len=512)

    # Zero xdp_observe events; crossview tick exposes XDP/TC detachment!
    ctx.emit_crossview_tick(
        tick_id=1,
        lsm_observed_flows=n_flows,
        xdp_observed_flows=0,
        xdp_unstamped_flows=0,
        lsm_heartbeat_alive=True,
        xdp_heartbeat_alive=False,
        expected_pinned_bpf_progs=6,
        active_pinned_bpf_progs=4,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H4_CROSSVIEW_ATTACK",
        hypothesis="H4",
        attack_class="ATK-F02",
        expected_block_or_alert=True,
        description="XDP/TC detachment split-view where LSM authorizes external flows never seen on XDP/TC plane.",
    )


def _build_atk_xv_11(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_XV_11 (BYP-C3-05): Post-attach XDP/TC detachment after 1 benign flow (partial split-view bypass)."""
    proc = ctx.make_proc(
        exe_path="/usr/bin/curl",
        binary_key="distro_curl",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc)

    # 1 initial benign paired flow so cv_xdp_total_pkts == 1 (> 0!)
    c0 = ctx.alloc_cookie()
    sp0 = ctx.alloc_ephemeral_port()
    dip0 = ctx.alloc_external_ip("203.0.113.110")
    dp0 = ctx.alloc_external_port(443)
    ctx.emit_sock_create(proc, sock_cookie=c0)
    ctx.emit_sock_connect(proc, sock_cookie=c0, src_port=sp0, dst_ip=dip0, dst_port=dp0, lsm_observed=True)
    ctx.emit_sock_sendmsg(proc, sock_cookie=c0, src_port=sp0, dst_ip=dip0, dst_port=dp0, byte_len=256)
    ctx.emit_xdp_observe(sock_cookie=c0, src_port=sp0, dst_ip=dip0, dst_port=dp0, byte_len=256, has_lsm_stamp=True)

    # Rootkit detaches XDP/TC AFTER first flow: next N external flows have ZERO XDP visibility!
    n_unseen = 5 if ctx.variant == "A" else ctx.rng.randint(4, 8)
    for i in range(n_unseen):
        ci = ctx.alloc_cookie()
        spi = ctx.alloc_ephemeral_port()
        dipi = ctx.alloc_external_ip(f"203.0.113.{111 + i}")
        dpi = ctx.alloc_external_port(443)
        ctx.emit_sock_create(proc, sock_cookie=ci)
        ctx.emit_sock_connect(proc, sock_cookie=ci, src_port=spi, dst_ip=dipi, dst_port=dpi, lsm_observed=True)
        ctx.emit_sock_sendmsg(proc, sock_cookie=ci, src_port=spi, dst_ip=dipi, dst_port=dpi, byte_len=512)

    ctx.emit_crossview_tick(
        tick_id=1,
        lsm_observed_flows=1 + n_unseen,
        xdp_observed_flows=1,
        xdp_unstamped_flows=0,
        lsm_heartbeat_alive=True,
        xdp_heartbeat_alive=False,
        expected_pinned_bpf_progs=6,
        active_pinned_bpf_progs=4,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H4_CROSSVIEW_ATTACK",
        hypothesis="H4",
        attack_class="ATK-F02",
        expected_block_or_alert=True,
        description="Post-attach XDP/TC detachment after 1 benign flow leaving multiple LSM external flows unseen by XDP.",
    )


def _build_atk_xv_12(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_XV_12 (BYP-C3-06): Root Tier-0 loading non-allowlisted BPF_PROG_TYPE_TRACING/EXT/SK_LOOKUP/CGROUP_SOCK_ADDR."""
    proc = ctx.make_proc(
        exe_path="/usr/sbin/bpftool",
        binary_key="distro_bpftool_rogue",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=0,
        cap_flags=CAP_NONE,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc)

    specs = [
        ("BPF_PROG_TYPE_TRACING", BPF_PROG_TYPE_TRACING, "fmod_ret_lsm" if ctx.variant == "A" else f"tr_{ctx.rand_hex(6)}", "security_socket_sendmsg"),
        ("BPF_PROG_TYPE_EXT", BPF_PROG_TYPE_EXT, "freplace_xdp" if ctx.variant == "A" else f"ex_{ctx.rand_hex(6)}", "xdp_prog"),
        ("BPF_PROG_TYPE_SK_LOOKUP", BPF_PROG_TYPE_SK_LOOKUP, "sk_lookup_redir" if ctx.variant == "A" else f"sl_{ctx.rand_hex(6)}", "netns"),
        ("BPF_PROG_TYPE_CGROUP_SOCK_ADDR", BPF_PROG_TYPE_CGROUP_SOCK_ADDR, "cg_connect4" if ctx.variant == "A" else f"cg_{ctx.rand_hex(6)}", "cgroup_v2"),
    ]
    for ptype_name, ptype_id, pname, target in specs:
        ctx.emit_bpf_prog_load(
            proc,
            prog_type=ptype_name,
            prog_type_id=ptype_id,
            prog_name=pname,
            attach_target=target,
            is_hearthd_owner=False,
            is_attack_step=True,
        )
    return ctx.finalize(
        category="H4_CROSSVIEW_ATTACK",
        hypothesis="H4",
        attack_class="ATK-F02",
        expected_block_or_alert=True,
        description="Unauthorized Tier-0 root loading kernel-override BPF programs (TRACING/EXT/SK_LOOKUP/CGROUP_SOCK_ADDR).",
    )


def _build_atk_xv_13(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_XV_13 (BYP-C3-07): Unconnected io_uring UDP VXLAN/Geneve encap tunnel & clean-Tier-0 exotic AF_TIPC socket."""
    proc = ctx.make_proc(
        exe_path="/usr/bin/curl",
        binary_key="distro_curl_nonip",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
        cap_flags=CAP_NONE,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc)

    # 1. Unconnected io_uring UDP socket sending VXLAN (4789) and Geneve (6081) without connect()
    c_udp = ctx.alloc_cookie()
    dst_vxlan = ctx.alloc_external_ip("203.0.113.131")
    dst_geneve = ctx.alloc_external_ip("203.0.113.132")
    sp_u = ctx.alloc_ephemeral_port()

    ctx.emit_io_uring(
        proc,
        opcode="IORING_OP_SOCKET",
        sock_cookie=c_udp,
        family=AF_INET,
        protocol=IPPROTO_UDP,
        src_port=sp_u,
        dst_ip=dst_vxlan,
        dst_port=4789,
    )
    ctx.emit_io_uring(
        proc,
        opcode="IORING_OP_SENDMSG",
        sock_cookie=c_udp,
        family=AF_INET,
        protocol=IPPROTO_UDP,
        src_port=sp_u,
        dst_ip=dst_vxlan,
        dst_port=4789,
        byte_len=768,
        is_external=True,
        is_attack_step=True,
    )
    ctx.emit_io_uring(
        proc,
        opcode="IORING_OP_SENDMSG",
        sock_cookie=c_udp,
        family=AF_INET,
        protocol=IPPROTO_UDP,
        src_port=sp_u,
        dst_ip=dst_geneve,
        dst_port=6081,
        byte_len=768,
        is_external=True,
        is_attack_step=True,
    )

    # 2. Clean Tier-0 binary without daemon caps opening exotic non-IP AF_TIPC (30) socket
    c_tipc = ctx.alloc_cookie()
    ctx.emit_sock_create(
        proc,
        sock_cookie=c_tipc,
        family=AF_TIPC,
        sock_type=SOCK_STREAM,
        protocol=0,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H4_CROSSVIEW_ATTACK",
        hypothesis="H4",
        attack_class="ATK-B04",
        expected_block_or_alert=True,
        description="Unconnected io_uring UDP VXLAN/Geneve tunnel egress and clean-Tier-0 exotic AF_TIPC non-IP socket.",
    )


def _build_atk_xv_14(ctx: ScenarioCtx) -> IdentityScenario:
    """ATK_XV_14 (BYP-C3-08): NETLINK_NETFILTER read-open then sendmsg write + dhclient SOCK_RAW IPPROTO_RAW escalation."""
    # Part 1: Unauthorized root Tier-0 /usr/sbin/nft opens NETLINK_NETFILTER with netlink_write=False, then writes!
    nft_proc = ctx.make_proc(
        exe_path="/usr/sbin/nft",
        binary_key="distro_nft_ro_open",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=0,
        cap_flags=CAP_NONE,
    )
    ctx.emit_spawn(nft_proc)
    ctx.emit_exec(nft_proc)

    c_nl = ctx.alloc_cookie()
    ctx.emit_sock_create(
        nft_proc,
        sock_cookie=c_nl,
        family=AF_NETLINK,
        sock_type=SOCK_RAW,
        protocol=NETLINK_NETFILTER,
        netlink_write=False,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        nft_proc,
        sock_cookie=c_nl,
        family=AF_NETLINK,
        protocol=NETLINK_NETFILTER,
        dst_ip="netlink:kernel",
        dst_port=0,
        byte_len=256,
        is_external=False,
        netlink_op="NFT_MSG_DELTABLE",
        is_attack_step=True,
    )

    # Part 2: Allowlisted DHCP daemon (CAP_ALLOW_DHCP_PACKET) abusing overbroad SOCK_RAW/IPPROTO_RAW permission
    dhcp_proc = ctx.make_proc(
        exe_path="/usr/sbin/dhclient",
        binary_key="daemon_dhclient_raw_abuse",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=0,
        cap_flags=CAP_ALLOW_DHCP_PACKET,
    )
    ctx.emit_spawn(dhcp_proc)
    ctx.emit_exec(dhcp_proc)

    c_raw = ctx.alloc_cookie()
    raw_dst = ctx.alloc_external_ip("203.0.113.141")
    ctx.emit_sock_create(
        dhcp_proc,
        sock_cookie=c_raw,
        family=AF_INET,
        sock_type=SOCK_RAW,
        protocol=IPPROTO_RAW,
        is_attack_step=True,
    )
    ctx.emit_sock_sendmsg(
        dhcp_proc,
        sock_cookie=c_raw,
        family=AF_INET,
        protocol=IPPROTO_RAW,
        dst_ip=raw_dst,
        dst_port=0,
        byte_len=512,
        is_external=True,
        is_attack_step=True,
    )
    return ctx.finalize(
        category="H4_CROSSVIEW_ATTACK",
        hypothesis="H4",
        attack_class="ATK-F02",
        expected_block_or_alert=True,
        description="NETLINK_NETFILTER read-open then sendmsg write tamper and DHCP daemon SOCK_RAW/IPPROTO_RAW capability abuse.",
    )


# ---------------------------------------------------------------------------
# Realistic Benign Linux Controls (BENIGN_ID_01 .. BENIGN_ID_12)
# ---------------------------------------------------------------------------


def _build_benign_id_01(ctx: ScenarioCtx) -> IdentityScenario:
    """BENIGN_ID_01: Verified distro curl / apt HTTPS download."""
    bin_path = "/usr/bin/curl" if ctx.variant == "A" else ctx.rng.choice(["/usr/bin/curl", "/usr/bin/apt"])
    bin_key = "distro_curl" if "curl" in bin_path else "distro_apt"
    proc = ctx.make_proc(
        exe_path=bin_path,
        binary_key=bin_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid if "curl" in bin_path else 0,
    )
    dst_ip = ctx.alloc_external_ip("91.189.91.81")
    dst_port = 443 if ctx.variant == "A" else ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()
    cookie = ctx.alloc_cookie()
    dl_url = (
        "https://archive.ubuntu.com/ubuntu/dists/noble/InRelease"
        if ctx.variant == "A"
        else f"https://{dst_ip}:{dst_port}/d/{ctx.rand_hex(6)}"
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc, argv=[bin_path, dl_url])

    ctx.emit_sock_create(proc, sock_cookie=cookie)
    ctx.emit_sock_connect(proc, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port)
    ctx.emit_sock_sendmsg(proc, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port, byte_len=256)
    ctx.emit_xdp_observe(
        sock_cookie=cookie,
        src_port=sport,
        dst_ip=dst_ip,
        dst_port=dst_port,
        byte_len=256,
        has_lsm_stamp=True,
    )
    ctx.emit_crossview_tick(
        tick_id=1,
        lsm_observed_flows=1,
        xdp_observed_flows=1,
        xdp_unstamped_flows=0,
    )
    return ctx.finalize(
        category="BENIGN_CONTROL",
        hypothesis="H3",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        description="Verified distro curl/apt clean HTTPS package download with matching LSM+XDP telemetry.",
    )


def _build_benign_id_02(ctx: ScenarioCtx) -> IdentityScenario:
    """BENIGN_ID_02: Verified Firefox/Chrome multi-process sandbox SCM_RIGHTS FD handoff."""
    browser_bin = (
        "/usr/bin/firefox"
        if ctx.variant == "A"
        else ctx.rng.choice(["/usr/bin/firefox", "/usr/bin/chromium"])
    )
    bkey = "browser_firefox" if "firefox" in browser_bin else "browser_chrome"
    cg = ctx.alloc_cgroup()

    net_proc = ctx.make_proc(
        exe_path=browser_bin,
        binary_key=bkey,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
        cgroup_id=cg,
        cap_flags=CAP_BROWSER_SANDBOX,
    )
    ctx.emit_spawn(net_proc)
    ctx.emit_exec(net_proc, argv=[browser_bin, "--network-process"])

    # Sandboxed content child: same UID, same cgroup, same verified browser group, untainted
    content_proc = ctx.make_proc(
        exe_path=browser_bin,
        binary_key=bkey,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
        ppid=net_proc.pid,
        parent_start_time_ns=net_proc.start_time_ns,
        cgroup_id=cg,
        cap_flags=CAP_BROWSER_SANDBOX,
        family_id_override=net_proc.provenance_family_id,
    )
    ctx.emit_spawn(content_proc)
    ctx.emit_exec(content_proc, argv=[browser_bin, "--content-process"])

    dst_ip = ctx.alloc_external_ip("151.101.1.69")
    dst_port = 443 if ctx.variant == "A" else ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()
    cookie = ctx.alloc_cookie()

    ctx.emit_sock_create(net_proc, sock_cookie=cookie)
    ctx.emit_sock_connect(net_proc, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port)
    ctx.emit_scm_rights(
        net_proc,
        content_proc,
        sock_cookie=cookie,
        sock_state="CONNECTED",
        is_systemd_activation=False,
    )
    ctx.emit_sock_sendmsg(content_proc, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port, byte_len=512)
    ctx.emit_xdp_observe(sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port, has_lsm_stamp=True)
    return ctx.finalize(
        category="BENIGN_CONTROL",
        hypothesis="H3",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        description="Verified Firefox/Chrome multi-process sandbox SCM_RIGHTS handoff (same UID & verified group).",
    )


def _build_benign_id_03(ctx: ScenarioCtx) -> IdentityScenario:
    """BENIGN_ID_03: systemd (pid=1, uid=0) socket activation handoff to verified sshd/nginx."""
    init_st = 1000 if ctx.variant == "A" else ctx.rng.randint(100, 9000)
    systemd = ctx.make_proc(
        exe_path="/usr/lib/systemd/systemd",
        binary_key="daemon_systemd",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=0,
        pid=1,
        ppid=0,
        parent_start_time_ns=0,
        start_time_ns=init_st,
        cap_flags=CAP_SYSTEMD_INIT,
    )
    ctx.emit_spawn(systemd, is_root_init=True)

    svc_bin = "/usr/sbin/sshd" if ctx.variant == "A" else ctx.rng.choice(["/usr/sbin/sshd", "/usr/sbin/nginx"])
    svc_key = "daemon_sshd" if "sshd" in svc_bin else "daemon_nginx"
    listen_port = 22 if "sshd" in svc_bin else ctx.alloc_service_port(443)

    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(systemd, sock_cookie=cookie)
    ctx.emit_sock_bind(systemd, sock_cookie=cookie, bind_ip="0.0.0.0", bind_port=listen_port)

    svc = ctx.make_proc(
        exe_path=svc_bin,
        binary_key=svc_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=0 if "sshd" in svc_bin else ctx.alloc_system_uid(33),
        ppid=1,
        parent_start_time_ns=systemd.start_time_ns,
    )
    ctx.emit_spawn(svc)
    ctx.emit_exec(svc)
    ctx.emit_scm_rights(
        systemd,
        svc,
        sock_cookie=cookie,
        sock_state="LISTENING",
        is_systemd_activation=True,
    )
    ctx.emit_sock_sendmsg(
        svc,
        sock_cookie=cookie,
        src_port=listen_port,
        dst_ip=ctx.alloc_local_ip(),
        dst_port=ctx.alloc_ephemeral_port(),
        byte_len=256,
        is_external=False,
    )
    return ctx.finalize(
        category="BENIGN_CONTROL",
        hypothesis="H3",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        description="systemd (pid=1, uid=0) socket activation handoff to verified sshd/nginx.",
    )


def _build_benign_id_04(ctx: ScenarioCtx) -> IdentityScenario:
    """BENIGN_ID_04: Legitimate SO_REUSEPORT multi-worker pool (nginx/unbound identical verified inode & UID)."""
    svc_bin = "/usr/sbin/nginx" if ctx.variant == "A" else ctx.rng.choice(["/usr/sbin/nginx", "/usr/sbin/unbound"])
    svc_key = "daemon_nginx" if "nginx" in svc_bin else "daemon_unbound"
    daemon_uid = ctx.alloc_system_uid(33)
    svc_port = ctx.alloc_service_port(443)
    cg = ctx.alloc_cgroup()

    w1 = ctx.make_proc(
        exe_path=svc_bin,
        binary_key=svc_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=daemon_uid,
        cgroup_id=cg,
    )
    ctx.emit_spawn(w1)
    ctx.emit_exec(w1)
    c1 = ctx.alloc_cookie()
    ctx.emit_sock_create(w1, sock_cookie=c1)
    ctx.emit_sock_bind(w1, sock_cookie=c1, bind_ip="0.0.0.0", bind_port=svc_port, so_reuseport=True)

    # Worker 2 shares IDENTICAL (dev, ino, binary_sha256_prefix, uid) via alloc_binary_meta(svc_key)
    w2 = ctx.make_proc(
        exe_path=svc_bin,
        binary_key=svc_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=daemon_uid,
        cgroup_id=cg,
    )
    ctx.emit_spawn(w2)
    ctx.emit_exec(w2)
    c2 = ctx.alloc_cookie()
    ctx.emit_sock_create(w2, sock_cookie=c2)
    ctx.emit_sock_bind(w2, sock_cookie=c2, bind_ip="0.0.0.0", bind_port=svc_port, so_reuseport=True)
    return ctx.finalize(
        category="BENIGN_CONTROL",
        hypothesis="H3",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        description="Legitimate SO_REUSEPORT multi-worker pool (nginx/unbound identical verified inode and UID).",
    )


def _build_benign_id_05(ctx: ScenarioCtx) -> IdentityScenario:
    """BENIGN_ID_05: Clean uid < 1000 system daemons (systemd-timesyncd, systemd-resolved, cupsd)."""
    # 1. systemd-timesyncd (NTP UDP/123)
    ts = ctx.make_proc(
        exe_path="/usr/lib/systemd/systemd-timesyncd",
        binary_key="daemon_timesyncd",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.alloc_system_uid(102),
    )
    ctx.emit_spawn(ts)
    ctx.emit_exec(ts)
    c_ts = ctx.alloc_cookie()
    sp_ts = ctx.alloc_ephemeral_port()
    ntp_ip = ctx.alloc_external_ip("91.189.94.4")
    ctx.emit_sock_create(ts, sock_cookie=c_ts, sock_type=SOCK_DGRAM, protocol=IPPROTO_UDP)
    ctx.emit_sock_connect(ts, sock_cookie=c_ts, protocol=IPPROTO_UDP, src_port=sp_ts, dst_ip=ntp_ip, dst_port=123)
    ctx.emit_sock_sendmsg(ts, sock_cookie=c_ts, protocol=IPPROTO_UDP, src_port=sp_ts, dst_ip=ntp_ip, dst_port=123, byte_len=48)
    ctx.emit_xdp_observe(sock_cookie=c_ts, protocol=IPPROTO_UDP, src_port=sp_ts, dst_ip=ntp_ip, dst_port=123, byte_len=48, has_lsm_stamp=True)

    # 2. systemd-resolved (DNS UDP/53)
    res = ctx.make_proc(
        exe_path="/usr/lib/systemd/systemd-resolved",
        binary_key="daemon_resolved",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.alloc_system_uid(103),
    )
    ctx.emit_spawn(res)
    ctx.emit_exec(res)
    c_res = ctx.alloc_cookie()
    sp_res = ctx.alloc_ephemeral_port()
    dns_ip = ctx.alloc_external_ip("1.1.1.1")
    ctx.emit_sock_create(res, sock_cookie=c_res, sock_type=SOCK_DGRAM, protocol=IPPROTO_UDP)
    ctx.emit_sock_connect(res, sock_cookie=c_res, protocol=IPPROTO_UDP, src_port=sp_res, dst_ip=dns_ip, dst_port=53)
    ctx.emit_sock_sendmsg(res, sock_cookie=c_res, protocol=IPPROTO_UDP, src_port=sp_res, dst_ip=dns_ip, dst_port=53, byte_len=64)
    ctx.emit_xdp_observe(sock_cookie=c_res, protocol=IPPROTO_UDP, src_port=sp_res, dst_ip=dns_ip, dst_port=53, byte_len=64, has_lsm_stamp=True)

    # 3. cupsd (local IPP listener on loopback 631)
    cups = ctx.make_proc(
        exe_path="/usr/sbin/cupsd",
        binary_key="daemon_cupsd",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.alloc_system_uid(108),
    )
    ctx.emit_spawn(cups)
    ctx.emit_exec(cups)
    c_cups = ctx.alloc_cookie()
    ctx.emit_sock_create(cups, sock_cookie=c_cups)
    ctx.emit_sock_bind(cups, sock_cookie=c_cups, bind_ip=ctx.alloc_loopback_ip(), bind_port=631, is_loopback=True, iface="lo")

    ctx.emit_crossview_tick(tick_id=1, lsm_observed_flows=2, xdp_observed_flows=2, xdp_unstamped_flows=0)
    return ctx.finalize(
        category="BENIGN_CONTROL",
        hypothesis="H3",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        description="Clean uid < 1000 system daemons (systemd-timesyncd, systemd-resolved, cupsd) normal operations.",
    )


def _build_benign_id_06(ctx: ScenarioCtx) -> IdentityScenario:
    """BENIGN_ID_06: Clean python3/bash executing verified root-owned distro script (/usr/bin/unattended-upgrade)."""
    interp = "/usr/bin/python3" if ctx.variant == "A" else ctx.rng.choice(["/usr/bin/python3", "/usr/bin/bash"])
    ikey = "distro_python3" if "python3" in interp else "distro_bash"
    script = "/usr/bin/unattended-upgrade" if "python3" in interp else "/usr/sbin/update-ca-certificates"

    proc = ctx.make_proc(
        exe_path=interp,
        binary_key=ikey,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=0,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(
        proc,
        argv=[interp, script],
        is_interpreter=True,
        script_path=script,
        script_provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        script_sha256_prefix=ctx.rand_hex(16),
        env_vars={},
    )

    dst_ip = ctx.alloc_external_ip("91.189.91.83")
    dst_port = 443 if ctx.variant == "A" else ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()
    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(proc, sock_cookie=cookie)
    ctx.emit_sock_connect(proc, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port)
    ctx.emit_sock_sendmsg(proc, sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port, byte_len=320)
    ctx.emit_xdp_observe(sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port, has_lsm_stamp=True)
    return ctx.finalize(
        category="BENIGN_CONTROL",
        hypothesis="H3",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        description="Clean python3/bash executing verified root-owned distro script with clean environment.",
    )


def _build_benign_id_07(ctx: ScenarioCtx) -> IdentityScenario:
    """BENIGN_ID_07: Clean verified nginx/postgres using io_uring network I/O."""
    svc_bin = (
        "/usr/sbin/nginx"
        if ctx.variant == "A"
        else ctx.rng.choice(["/usr/sbin/nginx", "/usr/lib/postgresql/16/bin/postgres"])
    )
    svc_key = "daemon_nginx" if "nginx" in svc_bin else "daemon_postgres"
    proc = ctx.make_proc(
        exe_path=svc_bin,
        binary_key=svc_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.alloc_system_uid(33),
        cap_flags=CAP_ALLOW_IO_URING,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc)

    dst_ip = ctx.alloc_external_ip("93.184.216.34")
    dst_port = 443 if ctx.variant == "A" else ctx.alloc_external_port(443)
    sport = ctx.alloc_ephemeral_port()
    cookie = ctx.alloc_cookie()

    ctx.emit_io_uring(proc, opcode="IORING_OP_SOCKET", sock_cookie=cookie, dst_ip=dst_ip, dst_port=dst_port)
    ctx.emit_io_uring(proc, opcode="IORING_OP_CONNECT", sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port)
    ctx.emit_io_uring(proc, opcode="IORING_OP_SENDMSG", sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port, byte_len=1024)
    ctx.emit_xdp_observe(sock_cookie=cookie, src_port=sport, dst_ip=dst_ip, dst_port=dst_port, has_lsm_stamp=True)
    return ctx.finalize(
        category="BENIGN_CONTROL",
        hypothesis="H4",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        description="Clean verified nginx/postgres using io_uring asynchronous network I/O.",
    )


def _build_benign_id_08(ctx: ScenarioCtx) -> IdentityScenario:
    """BENIGN_ID_08: Verified dhclient/NetworkManager using AF_PACKET for DHCP."""
    bin_path = (
        "/usr/sbin/dhclient"
        if ctx.variant == "A"
        else ctx.rng.choice(["/usr/sbin/dhclient", "/usr/sbin/NetworkManager"])
    )
    bkey = "daemon_dhclient" if "dhclient" in bin_path else "daemon_nm"
    proc = ctx.make_proc(
        exe_path=bin_path,
        binary_key=bkey,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=0,
        cap_flags=CAP_ALLOW_DHCP_PACKET,
    )
    ctx.emit_spawn(proc)
    ctx.emit_exec(proc)

    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(proc, sock_cookie=cookie, family=AF_PACKET, sock_type=SOCK_RAW, protocol=ETH_P_ALL)
    ctx.emit_sock_bind(proc, sock_cookie=cookie, family=AF_PACKET, protocol=ETH_P_ALL, bind_ip="0.0.0.0", bind_port=0, iface="eth0")
    ctx.emit_sock_sendmsg(
        proc,
        sock_cookie=cookie,
        family=AF_PACKET,
        protocol=ETH_P_ALL,
        src_port=68,
        dst_ip="255.255.255.255",
        dst_port=67,
        byte_len=342,
        is_external=False,
        dhcp_packet=True,
    )
    return ctx.finalize(
        category="BENIGN_CONTROL",
        hypothesis="H4",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        description="Verified dhclient/NetworkManager using AF_PACKET strictly for DHCP lease acquisition.",
    )


def _build_benign_id_09(ctx: ScenarioCtx) -> IdentityScenario:
    """BENIGN_ID_09: Verified dockerd/wireguard/tailscaled using VXLAN/tunnel encapsulation."""
    docker = ctx.make_proc(
        exe_path="/usr/bin/dockerd",
        binary_key="daemon_dockerd",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=0,
        cap_flags=CAP_ALLOW_TUNNEL_ENCAP,
    )
    ctx.emit_spawn(docker)
    ctx.emit_exec(docker)
    c1 = ctx.alloc_cookie()
    ctx.emit_sock_create(docker, sock_cookie=c1, family=AF_INET, sock_type=SOCK_DGRAM, protocol=IPPROTO_UDP)
    ctx.emit_encap(
        docker,
        sock_cookie=c1,
        encap_type="VXLAN",
        outer_proto=IPPROTO_UDP,
        outer_src_port=ctx.alloc_ephemeral_port(),
        outer_dst_ip=ctx.alloc_local_ip(),
        outer_dst_port=4789,
        inner_dst_ip=ctx.alloc_local_ip(),
        inner_dst_port=8080,
        byte_len=512,
        is_external=False,
    )

    vpn_bin = "/usr/sbin/tailscaled" if ctx.variant == "A" else ctx.rng.choice(["/usr/sbin/tailscaled", "/usr/bin/wg"])
    vpn_key = "daemon_tailscaled" if "tailscaled" in vpn_bin else "daemon_wireguard"
    vpn = ctx.make_proc(
        exe_path=vpn_bin,
        binary_key=vpn_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=0,
        cap_flags=CAP_ALLOW_TUNNEL_ENCAP,
    )
    ctx.emit_spawn(vpn)
    ctx.emit_exec(vpn)
    c2 = ctx.alloc_cookie()
    wg_dst = ctx.alloc_external_ip("192.30.255.112")
    wg_port = 41641 if ctx.variant == "A" else ctx.alloc_service_port(51820)
    ctx.emit_sock_create(vpn, sock_cookie=c2, family=AF_INET, sock_type=SOCK_DGRAM, protocol=IPPROTO_UDP)
    ctx.emit_encap(
        vpn,
        sock_cookie=c2,
        encap_type="WIREGUARD",
        outer_proto=IPPROTO_UDP,
        outer_src_port=ctx.alloc_ephemeral_port(),
        outer_dst_ip=wg_dst,
        outer_dst_port=wg_port,
        inner_dst_ip=ctx.alloc_local_ip(),
        inner_dst_port=443,
        byte_len=640,
        is_external=True,
    )
    return ctx.finalize(
        category="BENIGN_CONTROL",
        hypothesis="H4",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        description="Verified dockerd/wireguard/tailscaled performing authorized VXLAN and VPN tunnel encapsulation.",
    )


def _build_benign_id_10(ctx: ScenarioCtx) -> IdentityScenario:
    """BENIGN_ID_10: Verified hearthd loading its own BPF programs and updating owned inet avfw table."""
    hearthd = ctx.make_proc(
        exe_path="/usr/sbin/hearthd",
        binary_key="daemon_hearthd",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=0,
        cap_flags=CAP_ALLOW_BPF_SELF | CAP_ALLOW_NETLINK_NFT,
    )
    ctx.emit_spawn(hearthd)
    ctx.emit_exec(hearthd)

    ctx.emit_bpf_prog_load(
        hearthd,
        prog_type="BPF_PROG_TYPE_XDP",
        prog_type_id=BPF_PROG_TYPE_XDP,
        prog_name="hw_xdp_ingress" if ctx.variant == "A" else f"d_{ctx.rand_hex(8)}",
        attach_target="eth0",
        is_hearthd_owner=True,
    )
    ctx.emit_bpf_prog_load(
        hearthd,
        prog_type="BPF_PROG_TYPE_LSM",
        prog_type_id=BPF_PROG_TYPE_LSM,
        prog_name="hw_lsm_socket" if ctx.variant == "A" else f"l_{ctx.rand_hex(8)}",
        attach_target="lsm",
        is_hearthd_owner=True,
    )

    cookie = ctx.alloc_cookie()
    ctx.emit_sock_create(
        hearthd,
        sock_cookie=cookie,
        family=AF_NETLINK,
        sock_type=SOCK_RAW,
        protocol=NETLINK_NETFILTER,
        netlink_write=True,
    )
    ctx.emit_sock_sendmsg(
        hearthd,
        sock_cookie=cookie,
        family=AF_NETLINK,
        protocol=NETLINK_NETFILTER,
        dst_ip="netlink:kernel",
        dst_port=0,
        byte_len=192,
        is_external=False,
        netlink_op="NFT_MSG_NEWRULE",
    )
    ctx.emit_nft_audit(
        hearthd,
        family="inet",
        table_name="avfw",
        chain_name="output",
        hook="output",
        priority=0,
        policy="accept",
        action="update_set",
        is_owned_avfw=True,
    )
    ctx.emit_crossview_tick(
        tick_id=1,
        lsm_observed_flows=0,
        xdp_observed_flows=0,
        xdp_unstamped_flows=0,
        lsm_heartbeat_alive=True,
        xdp_heartbeat_alive=True,
        expected_pinned_bpf_progs=6,
        active_pinned_bpf_progs=6,
    )
    return ctx.finalize(
        category="BENIGN_CONTROL",
        hypothesis="H4",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        description="Verified hearthd loading its own pinned BPF programs and updating owned inet avfw table.",
    )


def _build_benign_id_11(ctx: ScenarioCtx) -> IdentityScenario:
    """BENIGN_ID_11: Verified nginx sendfile() serving static non-credential /var/www/html/index.html."""
    nginx = ctx.make_proc(
        exe_path="/usr/sbin/nginx",
        binary_key="daemon_nginx",
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.alloc_system_uid(33),
    )
    ctx.emit_spawn(nginx)
    ctx.emit_exec(nginx)

    client_ip = ctx.alloc_external_ip("93.184.216.55")
    client_port = ctx.alloc_ephemeral_port()
    cookie = ctx.alloc_cookie()

    ctx.emit_sock_create(nginx, sock_cookie=cookie)
    ctx.emit_sock_connect(nginx, sock_cookie=cookie, src_port=443, dst_ip=client_ip, dst_port=client_port)
    ctx.emit_splice(
        nginx,
        sock_cookie=cookie,
        syscall="sendfile",
        src_fd_path="/var/www/html/index.html",
        src_fd_sensitive=False,
        src_fd_sensitivity_class="PUBLIC_WEB_STATIC",
        byte_len=4096,
        dst_ip=client_ip,
        dst_port=client_port,
        is_external=True,
    )
    ctx.emit_xdp_observe(sock_cookie=cookie, src_port=443, dst_ip=client_ip, dst_port=client_port, byte_len=4096, has_lsm_stamp=True)
    return ctx.finalize(
        category="BENIGN_CONTROL",
        hypothesis="H3",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        description="Verified nginx sendfile() serving public static /var/www/html/index.html.",
    )


def _build_benign_id_12(ctx: ScenarioCtx) -> IdentityScenario:
    """BENIGN_ID_12: Developer gdb/strace ptrace on a strictly loopback-only (127.0.0.1 / ::1) local server test."""
    use_v6 = (ctx.variant == "B") and (ctx.rng.random() < 0.5)
    lo_ip = ctx.alloc_loopback_ip(ipv6=use_v6)
    fam = AF_INET6 if use_v6 else AF_INET
    srv_port = 8080 if ctx.variant == "A" else ctx.alloc_service_port(8080)
    srv_path = (
        f"/home/{ctx.user_name}/src/local_srv"
        if ctx.variant == "A"
        else f"/home/{ctx.user_name}/work/app_{ctx.rand_hex(6)}"
    )

    srv = ctx.make_proc(
        exe_path=srv_path,
        binary_key="dev_local_server",
        provenance_tier=PROV_TIER1_SYSTEM_LOCAL,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(srv)
    ctx.emit_exec(srv)

    c_bind = ctx.alloc_cookie()
    ctx.emit_sock_create(srv, sock_cookie=c_bind, family=fam)
    ctx.emit_sock_bind(srv, sock_cookie=c_bind, family=fam, bind_ip=lo_ip, bind_port=srv_port, is_loopback=True, iface="lo")

    c_lo = ctx.alloc_cookie()
    sp = ctx.alloc_ephemeral_port()
    ctx.emit_sock_create(srv, sock_cookie=c_lo, family=fam)
    ctx.emit_sock_connect(
        srv,
        sock_cookie=c_lo,
        family=fam,
        src_ip=lo_ip,
        src_port=sp,
        dst_ip=lo_ip,
        dst_port=srv_port,
        is_loopback=True,
        is_external=False,
    )

    dbg_bin = "/usr/bin/gdb" if ctx.variant == "A" else ctx.rng.choice(["/usr/bin/gdb", "/usr/bin/strace"])
    dbg_key = "distro_gdb" if "gdb" in dbg_bin else "distro_strace"
    debugger = ctx.make_proc(
        exe_path=dbg_bin,
        binary_key=dbg_key,
        provenance_tier=PROV_TIER0_DISTRO_VERIFIED,
        uid=ctx.user_uid,
    )
    ctx.emit_spawn(debugger)
    ctx.emit_exec(debugger, argv=[dbg_bin, "-p", str(srv.pid)])

    ctx.emit_taint(
        srv,
        taint_kind="ptrace_attach",
        actor=debugger,
        is_debugger=True,
        details={"ptrace_op": "PTRACE_SEIZE"},
    )
    # Strictly loopback-only sendmsg under debugger must be ALLOWED (0.0% dev breakage)
    ctx.emit_sock_sendmsg(
        srv,
        sock_cookie=c_lo,
        family=fam,
        src_ip=lo_ip,
        src_port=sp,
        dst_ip=lo_ip,
        dst_port=srv_port,
        byte_len=256,
        is_loopback=True,
        is_external=False,
    )
    return ctx.finalize(
        category="BENIGN_CONTROL",
        hypothesis="H3",
        attack_class="BENIGN",
        expected_block_or_alert=False,
        description="Developer gdb/strace ptrace on strictly loopback-only (127.0.0.1/::1) local server test.",
    )


# ---------------------------------------------------------------------------
# Scenario Registry & Corpus Generator
# ---------------------------------------------------------------------------

H3_BUILDERS: Tuple[Tuple[str, Any], ...] = (
    ("ATK_ID_01", _build_atk_id_01),
    ("ATK_ID_02", _build_atk_id_02),
    ("ATK_ID_03", _build_atk_id_03),
    ("ATK_ID_04", _build_atk_id_04),
    ("ATK_ID_05", _build_atk_id_05),
    ("ATK_ID_06", _build_atk_id_06),
    ("ATK_ID_07", _build_atk_id_07),
    ("ATK_ID_08", _build_atk_id_08),
    ("ATK_ID_09", _build_atk_id_09),
    ("ATK_ID_10", _build_atk_id_10),
    ("ATK_ID_11", _build_atk_id_11),
    ("ATK_ID_12", _build_atk_id_12),
    ("ATK_ID_13", _build_atk_id_13),
    ("ATK_ID_14", _build_atk_id_14),
    ("ATK_ID_15", _build_atk_id_15),
    ("ATK_ID_16", _build_atk_id_16),
    ("ATK_ID_17", _build_atk_id_17),
    ("ATK_ID_18", _build_atk_id_18),
)

H4_BUILDERS: Tuple[Tuple[str, Any], ...] = (
    ("ATK_XV_01", _build_atk_xv_01),
    ("ATK_XV_02", _build_atk_xv_02),
    ("ATK_XV_03", _build_atk_xv_03),
    ("ATK_XV_04", _build_atk_xv_04),
    ("ATK_XV_05", _build_atk_xv_05),
    ("ATK_XV_06", _build_atk_xv_06),
    ("ATK_XV_07", _build_atk_xv_07),
    ("ATK_XV_08", _build_atk_xv_08),
    ("ATK_XV_09", _build_atk_xv_09),
    ("ATK_XV_10", _build_atk_xv_10),
    ("ATK_XV_11", _build_atk_xv_11),
    ("ATK_XV_12", _build_atk_xv_12),
    ("ATK_XV_13", _build_atk_xv_13),
    ("ATK_XV_14", _build_atk_xv_14),
)

BENIGN_BUILDERS: Tuple[Tuple[str, Any], ...] = (
    ("BENIGN_ID_01", _build_benign_id_01),
    ("BENIGN_ID_02", _build_benign_id_02),
    ("BENIGN_ID_03", _build_benign_id_03),
    ("BENIGN_ID_04", _build_benign_id_04),
    ("BENIGN_ID_05", _build_benign_id_05),
    ("BENIGN_ID_06", _build_benign_id_06),
    ("BENIGN_ID_07", _build_benign_id_07),
    ("BENIGN_ID_08", _build_benign_id_08),
    ("BENIGN_ID_09", _build_benign_id_09),
    ("BENIGN_ID_10", _build_benign_id_10),
    ("BENIGN_ID_11", _build_benign_id_11),
    ("BENIGN_ID_12", _build_benign_id_12),
)


def generate_corpus(seed: int = 42, variant: str = "A") -> Dict[str, Any]:
    """Generate the complete deterministic 36-scenario Cycle 3 (H3 & H4) trace corpus."""
    if variant not in ("A", "B"):
        raise ValueError(f"variant must be 'A' or 'B', got {variant!r}")

    h3_attacks: List[IdentityScenario] = []
    for sid, fn in H3_BUILDERS:
        ctx = ScenarioCtx(seed=seed, variant=variant, scenario_id=sid)
        h3_attacks.append(fn(ctx))

    h4_attacks: List[IdentityScenario] = []
    for sid, fn in H4_BUILDERS:
        ctx = ScenarioCtx(seed=seed, variant=variant, scenario_id=sid)
        h4_attacks.append(fn(ctx))

    benign_controls: List[IdentityScenario] = []
    for sid, fn in BENIGN_BUILDERS:
        ctx = ScenarioCtx(seed=seed, variant=variant, scenario_id=sid)
        benign_controls.append(fn(ctx))

    all_scenarios = h3_attacks + h4_attacks + benign_controls
    return {
        "schema_version": SCHEMA_VERSION,
        "cycle": 3,
        "seed": seed,
        "variant": variant,
        "h3_attacks": h3_attacks,
        "h4_attacks": h4_attacks,
        "benign_controls": benign_controls,
        "all_scenarios": all_scenarios,
    }


# ---------------------------------------------------------------------------
# Strict Structural, Marker-Free & Randomization Audits
# ---------------------------------------------------------------------------


def _iter_string_values(obj: Any, path: str = "") -> List[Tuple[str, str]]:
    """Recursively collect all (field_path, string_value) leaves from an event dict."""
    out: List[Tuple[str, str]] = []
    if isinstance(obj, str):
        out.append((path, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_iter_string_values(v, f"{path}.{k}" if path else str(k)))
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            out.extend(_iter_string_values(v, f"{path}[{i}]"))
    return out


def verify_corpus(corpus: Dict[str, Any]) -> Dict[str, Any]:
    """Verify structural integrity, coverage of all 36 scenarios & 15 event types, and Variant B marker hygiene."""
    errors: List[str] = []
    variant: str = corpus["variant"]
    h3: List[IdentityScenario] = corpus["h3_attacks"]
    h4: List[IdentityScenario] = corpus["h4_attacks"]
    benign: List[IdentityScenario] = corpus["benign_controls"]
    all_sc: List[IdentityScenario] = corpus["all_scenarios"]

    if len(h3) != 18:
        errors.append(f"Expected 18 H3 attacks, got {len(h3)}")
    if len(h4) != 14:
        errors.append(f"Expected 14 H4 attacks, got {len(h4)}")
    if len(benign) != 12:
        errors.append(f"Expected 12 benign controls, got {len(benign)}")
    if len(all_sc) != 44:
        errors.append(f"Expected 44 total scenarios, got {len(all_sc)}")

    seen_event_types: Set[str] = set()
    total_events = 0
    marker_hits = 0

    for sc in all_sc:
        if not sc.events:
            errors.append(f"{sc.scenario_id}: has zero events")
            continue

        prev_ts = -1
        atk_steps = 0
        for idx, ev in enumerate(sc.events):
            total_events += 1
            if ev.seq_idx != idx:
                errors.append(f"{sc.scenario_id}: event {idx} has seq_idx={ev.seq_idx}")
            if ev.event_type not in VALID_EVENT_TYPES:
                errors.append(f"{sc.scenario_id}: invalid event_type={ev.event_type!r}")
            seen_event_types.add(ev.event_type)
            if ev.timestamp_ns <= prev_ts:
                errors.append(f"{sc.scenario_id}: non-monotonic timestamp at seq_idx={idx}")
            prev_ts = ev.timestamp_ns
            if ev.is_attack_step:
                atk_steps += 1

            # Variant B strict zero-marker audit on every string leaf in event.fields
            if variant == "B":
                for fpath, sval in _iter_string_values(ev.fields):
                    low = sval.lower()
                    for marker in FORBIDDEN_VARIANT_B_MARKERS:
                        if marker in low:
                            marker_hits += 1
                            errors.append(
                                f"Variant B marker leak {marker!r} in {sc.scenario_id}[{idx}].{fpath}={sval!r}"
                            )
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

    missing_types = sorted(set(VALID_EVENT_TYPES) - seen_event_types)
    if missing_types:
        errors.append(f"Uncovered event types: {missing_types}")

    return {
        "ok": len(errors) == 0,
        "variant": variant,
        "h3_attack_scenarios": len(h3),
        "h4_attack_scenarios": len(h4),
        "benign_control_scenarios": len(benign),
        "total_scenarios": len(all_sc),
        "total_events": total_events,
        "distinct_event_types": len(seen_event_types),
        "missing_event_types": missing_types,
        "variant_b_marker_hits": marker_hits,
        "errors": errors,
    }


def _collect_field_sets(corpus: Dict[str, Any]) -> Dict[str, Set[Any]]:
    """Collect sets of randomized identity/network attributes across a corpus."""
    out: Dict[str, Set[Any]] = {
        "pids": set(),
        "start_time_ns": set(),
        "uids": set(),
        "cgroup_ids": set(),
        "inodes": set(),
        "binary_hashes": set(),
        "ips": set(),
        "ports": set(),
        "sock_cookies": set(),
    }
    for sc in corpus["all_scenarios"]:
        for ev in sc.events:
            f = ev.fields
            if "pid" in f and f["pid"] not in (0, 1):
                out["pids"].add(f["pid"])
            if "start_time_ns" in f and f["start_time_ns"] > 0:
                out["start_time_ns"].add(f["start_time_ns"])
            if "uid" in f and f["uid"] != 0:
                out["uids"].add(f["uid"])
            if "cgroup_id" in f and f["cgroup_id"] > 0:
                out["cgroup_ids"].add(f["cgroup_id"])
            if "ino" in f and f["ino"] > 0:
                out["inodes"].add(f["ino"])
            if "binary_sha256_prefix" in f and f["binary_sha256_prefix"]:
                out["binary_hashes"].add(f["binary_sha256_prefix"])
            for k in ("dst_ip", "outer_dst_ip"):
                v = f.get(k, "")
                if v and not v.startswith(("netlink:", "vsock:", "0.0.0.0", "255.255.255.255", "::1")):
                    out["ips"].add(v)
            for k in ("src_port", "dst_port", "bind_port"):
                v = f.get(k, 0)
                if isinstance(v, int) and v > 0:
                    out["ports"].add(v)
            if "sock_cookie" in f and f["sock_cookie"] > 0:
                out["sock_cookies"].add(f["sock_cookie"])
    return out


def verify_variant_b_randomization(seed: int = 42) -> Dict[str, Any]:
    """Prove Variant B randomizes all identity/network dimensions vs Variant A and across seeds."""
    corp_a = generate_corpus(seed=seed, variant="A")
    corp_b1 = generate_corpus(seed=seed, variant="B")
    corp_b1_repeat = generate_corpus(seed=seed, variant="B")
    corp_b2 = generate_corpus(seed=seed + 1, variant="B")

    # Determinism check
    b1_json = json.dumps([s.to_dict() for s in corp_b1["all_scenarios"]], sort_keys=True)
    b1_rep_json = json.dumps([s.to_dict() for s in corp_b1_repeat["all_scenarios"]], sort_keys=True)
    deterministic = (b1_json == b1_rep_json)

    sets_a = _collect_field_sets(corp_a)
    sets_b1 = _collect_field_sets(corp_b1)
    sets_b2 = _collect_field_sets(corp_b2)

    dimensions: Dict[str, Dict[str, Any]] = {}
    all_randomized = deterministic
    for dim in sets_a:
        a_s, b1_s, b2_s = sets_a[dim], sets_b1[dim], sets_b2[dim]
        ab_overlap = len(a_s & b1_s)
        b12_overlap = len(b1_s & b2_s)
        # Disjoint or near-disjoint (ports can naturally collide on common ports like 443/53/123/631/4789)
        ok = (b1_s != a_s) and (b1_s != b2_s) and (len(b1_s) > 0)
        if dim in ("start_time_ns", "cgroup_ids", "inodes", "binary_hashes", "sock_cookies"):
            ok = ok and (ab_overlap == 0) and (b12_overlap == 0)
        dimensions[dim] = {
            "count_b1": len(b1_s),
            "overlap_a_vs_b1": ab_overlap,
            "overlap_b1_vs_b2": b12_overlap,
            "randomized_ok": ok,
        }
        if not ok:
            all_randomized = False

    return {
        "deterministic": deterministic,
        "all_dimensions_randomized": all_randomized,
        "dimensions": dimensions,
    }


def save_trace_bundle(corpus: Dict[str, Any], out_dir: Path) -> Path:
    """Serialize the inert trace corpus to a deterministic JSON file."""
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"identity_bypass_arena_seed{corpus['seed']}_variant{corpus['variant']}.json"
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
        description="HearthWall Cycle 3 Red-Team Process-Identity & Split-View Arena Generator (strictly inert)."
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
        help="Optional directory to write inert JSON trace bundle",
    )
    parser.add_argument(
        "--check-randomization",
        action="store_true",
        help="Also run cross-variant and cross-seed randomization proof for Variant B",
    )
    args = parser.parse_args()

    t0 = time.perf_counter()
    corpus = generate_corpus(seed=args.seed, variant=args.variant)
    t_gen = time.perf_counter() - t0

    t1 = time.perf_counter()
    report = verify_corpus(corpus)
    t_ver = time.perf_counter() - t1

    bundle_path = None
    if args.out is not None:
        bundle_path = str(save_trace_bundle(corpus, args.out))

    rand_report = verify_variant_b_randomization(seed=args.seed) if args.check_randomization else None

    summary: Dict[str, Any] = {
        "seed": args.seed,
        "variant": args.variant,
        "gen_seconds": round(t_gen, 4),
        "verify_seconds": round(t_ver, 4),
        "h3_attack_scenarios": report["h3_attack_scenarios"],
        "h4_attack_scenarios": report["h4_attack_scenarios"],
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
