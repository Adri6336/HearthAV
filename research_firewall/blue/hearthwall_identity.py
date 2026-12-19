#!/usr/bin/env python3
"""
HearthWall Pillar B — ctypes Wrapper, Compiler Helper & CLI for libhw_identity.so
(C11 Process-Lineage Cryptographic Socket Identity & Dual-Plane Cross-View Engine, H3 & H4).
"""

from __future__ import annotations

import argparse
import ctypes
import dataclasses
import enum
import hashlib
import ipaddress
import json
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Dict, Optional, Tuple, Union

BLUE_DIR = Path(__file__).resolve().parent
C_SRC_PATH = BLUE_DIR / "hw_identity_engine.c"
C_HDR_PATH = BLUE_DIR / "hw_identity_engine.h"
SO_PATH = BLUE_DIR / "libhw_identity.so"

HW_SK_MAGIC = 0x4857534B


class ProvTier(enum.IntEnum):
    TIER0_DISTRO_VERIFIED = 0
    TIER1_SYSTEM_LOCAL = 1
    TIER2_USER_TRUSTED = 2
    TIER3_UNPACKAGED_OR_DOWNLOAD = 3


class Taint(enum.IntFlag):
    NONE = 0
    MEMFD = 1 << 0
    LD_PRELOAD = 1 << 1
    PTRACE = 1 << 2
    UNPACKAGED = 1 << 3
    DOWNLOADS = 1 << 4
    SCM_RIGHTS_UNTRUSTED = 1 << 5
    PRIV_ESC = 1 << 6
    RAW_SOCK = 1 << 7
    IO_URING_NET = 1 << 8
    STDIN_IS_SOCK = 1 << 9
    DELETED_EXE = 1 << 10
    ENV_INJECT = 1 << 11
    ANON_EXEC_MMAP = 1 << 12
    UNVERIFIED_SCRIPT = 1 << 13
    BPF_TAMPER = 1 << 14
    ALL_15 = (1 << 15) - 1


class CapClass(enum.IntEnum):
    DEFAULT = 0
    OFFLINE_APP = 1
    LOOPBACK_ONLY = 2
    LAN_SERVICE = 3
    SYSTEM_UPDATER = 4
    WEB_BROWSER = 5
    DEV_TOOL = 6
    VPN_TUNNEL = 7
    SYSTEM_DAEMON = 8
    SYSTEMD = 9
    HEARTHD = 10


class DaemonCap(enum.IntFlag):
    NONE = 0
    DHCP_PACKET = 1 << 0
    NETFILTER_ADMIN = 1 << 1
    TUNNEL_ENCAP = 1 << 2
    RAW_PING = 1 << 3
    VSOCK_HYPERVISOR = 1 << 4
    BLUETOOTH = 1 << 5
    XDP_ADMIN = 1 << 6
    BPF_ADMIN = 1 << 7
    SYSTEMD_INIT = 1 << 8


class ExecFlag(enum.IntFlag):
    NONE = 0
    MEMFD = 1 << 0
    DELETED_EXE = 1 << 1
    DOWNLOADS_PATH = 1 << 2
    TMP_OR_SHM_PATH = 1 << 3
    LD_PRELOAD = 1 << 4
    ENV_INJECT = 1 << 5
    INTERPRETER = 1 << 6
    SCRIPT_INLINE_STDIN = 1 << 7
    SCRIPT_UNVERIFIED = 1 << 8
    STDIN_IS_SOCK = 1 << 9
    ANON_EXEC_MMAP = 1 << 10


class SockCreateFlag(enum.IntFlag):
    NONE = 0
    IP_HDRINCL = 1 << 0
    NETLINK_WRITE = 1 << 1
    LISTENING = 1 << 2


class SockFlag(enum.IntFlag):
    VALID = 1 << 0
    REVOKED = 1 << 1
    CONNECTED = 1 << 2
    LISTENING = 1 << 3
    REUSEPORT = 1 << 4
    DST_EXTERNAL = 1 << 5
    SENSITIVE_SPLICE = 1 << 6
    NEEDS_REEVAL = 1 << 7


class Family(enum.IntEnum):
    AF_UNIX = 1
    AF_INET = 2
    AF_INET6 = 10
    AF_NETLINK = 16
    AF_PACKET = 17
    AF_BLUETOOTH = 31
    AF_VSOCK = 40
    AF_XDP = 44


class SockType(enum.IntEnum):
    SOCK_STREAM = 1
    SOCK_DGRAM = 2
    SOCK_RAW = 3
    SOCK_SEQPACKET = 5


class Proto(enum.IntEnum):
    ICMP = 1
    IPIP = 4
    TCP = 6
    UDP = 17
    IPV6_SIT = 41
    GRE = 47
    ESP = 50
    ICMPV6 = 58
    RAW = 255


class NetlinkProto(enum.IntEnum):
    ROUTE = 0
    SOCK_DIAG = 4
    XFRM = 6
    AUDIT = 9
    NETFILTER = 12


class UringOp(enum.IntEnum):
    SOCKET = 0
    CONNECT = 1
    SENDMSG = 2
    RECVMSG = 3
    BIND = 4
    SPLICE = 5


class BpfProgType(enum.IntEnum):
    UNSPEC = 0
    SOCKET_FILTER = 1
    KPROBE = 2
    SCHED_CLS = 3
    SCHED_ACT = 4
    TRACEPOINT = 5
    XDP = 6
    PERF_EVENT = 7
    CGROUP_SKB = 8
    CGROUP_SOCK = 9
    LWT_IN = 10
    LWT_OUT = 11
    LWT_XMIT = 12
    SOCK_OPS = 13
    SK_SKB = 14
    CGROUP_DEVICE = 15
    SK_MSG = 16
    RAW_TRACEPOINT = 17
    CGROUP_SOCK_ADDR = 18
    LWT_SEG6LOCAL = 19
    SK_REUSEPORT = 20
    FLOW_DISSECTOR = 22
    CGROUP_SYSCTL = 23
    RAW_TRACEPOINT_WRITABLE = 24
    CGROUP_SOCKOPT = 25
    TRACING = 26
    STRUCT_OPS = 27
    EXT = 28
    LSM = 29
    SK_LOOKUP = 30
    SYSCALL = 31
    NETFILTER = 32


class SensitiveFdKind(enum.IntEnum):
    NONE = 0
    SHADOW_PASSWD = 1
    SSH_KEY = 2
    PROC_MEM = 3
    CRED_STORE = 4
    DOCKER_SOCK = 5


class Action(enum.IntEnum):
    ALLOW = 0
    DENY = 1
    SEVER_FLOW = 2
    ALERT_LOCKDOWN = 3


class Reason(enum.IntEnum):
    OK = 0
    LOOPBACK_DEBUG_EXEMPT = 1
    SCM_RIGHTS_ALLOWED_SYSTEMD = 2
    SCM_RIGHTS_ALLOWED_FAMILY = 3
    REUSEPORT_ALLOWED = 4

    UNKNOWN_TASK = 100
    UNKNOWN_SOCKET = 101
    PID_REUSE_MISMATCH = 102
    OWNER_MISMATCH = 103
    CGROUP_MISMATCH = 104
    SOCKET_REVOKED = 105
    EPOCH_STALE_REVOKED = 106
    OFFLINE_CAP_VIOLATION = 107
    PORT_IN_USE = 108
    REUSEPORT_HIJACK = 109
    SENSITIVE_SPLICE = 110
    TABLE_FULL = 111

    TAINT_MEMFD = 200
    TAINT_LD_PRELOAD = 201
    TAINT_PTRACE = 202
    TAINT_UNPACKAGED = 203
    TAINT_DOWNLOADS = 204
    SCM_RIGHTS_UNTRUSTED = 205
    TAINT_PRIV_ESC = 206
    TAINT_RAW_SOCK = 207
    TAINT_STDIN_IS_SOCK = 208
    TAINT_DELETED_EXE = 209
    TAINT_ENV_INJECT = 210
    TAINT_ANON_EXEC_MMAP = 211
    TAINT_UNVERIFIED_SCRIPT = 212
    TAINT_BPF_TAMPER = 213
    LINEAGE_TAINTED = 214
    PROVENANCE_TIER3_DENIED = 215

    NONIP_AF_PACKET_DENIED = 300
    NONIP_AF_XDP_DENIED = 301
    NONIP_SOCK_RAW_DENIED = 302
    NONIP_AF_VSOCK_DENIED = 303
    NONIP_AF_BLUETOOTH_DENIED = 304
    NETLINK_NETFILTER_DENIED = 305
    NETLINK_DENIED = 306
    NONIP_OTHER_DENIED = 307
    ENCAP_DENIED = 308

    CROSSVIEW_GHOST_FLOW = 400
    CROSSVIEW_LSM_UNHOOK = 401
    CROSSVIEW_XDP_DETACH = 402
    BPF_PROG_LOAD_DENIED = 403
    NFT_TABLE_TAMPER = 404


# =========================================================================
# C ABI Structures
# =========================================================================


class _HwSockIdentityC(ctypes.Structure):
    _fields_ = [
        ("sock_cookie", ctypes.c_uint64),
        ("owner_start_ns", ctypes.c_uint64),
        ("cgroup_id", ctypes.c_uint64),
        ("owner_pid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("ino", ctypes.c_uint64),
        ("dev", ctypes.c_uint32),
        ("taint_bitmask", ctypes.c_uint32),
        ("binary_sha256_prefix", ctypes.c_uint8 * 16),
        ("parent_lineage_hash", ctypes.c_uint64),
        ("interpreter_script_hash", ctypes.c_uint64),
        ("last_checked_epoch", ctypes.c_uint64),
        ("sock_gen_epoch", ctypes.c_uint32),
        ("bound_policy_epoch", ctypes.c_uint32),
        ("creator_lineage_hash", ctypes.c_uint64),
        ("magic", ctypes.c_uint32),
        ("family", ctypes.c_uint16),
        ("sock_type", ctypes.c_uint16),
        ("protocol", ctypes.c_uint16),
        ("dst_port", ctypes.c_uint16),
        ("local_port", ctypes.c_uint16),
        ("provenance_tier", ctypes.c_uint8),
        ("cap_class", ctypes.c_uint8),
        ("resp_level", ctypes.c_uint8),
        ("flags", ctypes.c_uint8),
        ("prov_family_id", ctypes.c_uint8),
        ("io_uring_bound", ctypes.c_uint8),
        ("last_reason", ctypes.c_uint32),
    ]


assert ctypes.sizeof(_HwSockIdentityC) == 128, (
    f"Expected 128B ABI, got {ctypes.sizeof(_HwSockIdentityC)}"
)


class _HwExecInfoC(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("euid", ctypes.c_uint32),
        ("dev", ctypes.c_uint32),
        ("start_time_ns", ctypes.c_uint64),
        ("cgroup_id", ctypes.c_uint64),
        ("ino", ctypes.c_uint64),
        ("binary_sha256_prefix", ctypes.c_uint8 * 16),
        ("interpreter_script_hash", ctypes.c_uint64),
        ("daemon_caps", ctypes.c_uint32),
        ("exec_flags", ctypes.c_uint32),
        ("provenance_tier", ctypes.c_uint8),
        ("cap_class", ctypes.c_uint8),
        ("prov_family_id", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8),
    ]


class _HwIdVerdictC(ctypes.Structure):
    _fields_ = [
        ("action", ctypes.c_uint8),
        ("provenance_tier", ctypes.c_uint8),
        ("fast_path", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8),
        ("reason", ctypes.c_uint32),
        ("effective_taint", ctypes.c_uint32),
        ("sock_gen_epoch", ctypes.c_uint32),
        ("task_gen_epoch", ctypes.c_uint64),
        ("lineage_hash", ctypes.c_uint64),
    ]


class _HwCrossViewReportC(ctypes.Structure):
    _fields_ = [
        ("action", ctypes.c_uint8),
        ("lsm_unhook_detected", ctypes.c_uint8),
        ("xdp_detach_detected", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8),
        ("reason", ctypes.c_uint32),
        ("xdp_total_pkts", ctypes.c_uint64),
        ("xdp_external_flows", ctypes.c_uint64),
        ("lsm_total_ops", ctypes.c_uint64),
        ("lsm_external_flows", ctypes.c_uint64),
        ("ghost_flow_count", ctypes.c_uint64),
        ("unseen_by_xdp_count", ctypes.c_uint64),
        ("bpf_tamper_count", ctypes.c_uint64),
        ("nft_tamper_count", ctypes.c_uint64),
    ]


class _HwIdStatsC(ctypes.Structure):
    _fields_ = [
        ("tasks_active", ctypes.c_uint64),
        ("sockets_active", ctypes.c_uint64),
        ("ports_bound", ctypes.c_uint64),
        ("sendmsg_total", ctypes.c_uint64),
        ("sendmsg_fast_path", ctypes.c_uint64),
        ("sendmsg_slow_path", ctypes.c_uint64),
        ("flows_severed", ctypes.c_uint64),
        ("denials_total", ctypes.c_uint64),
        ("scm_rights_allowed", ctypes.c_uint64),
        ("scm_rights_severed", ctypes.c_uint64),
        ("reuseport_allowed", ctypes.c_uint64),
        ("reuseport_hijacks", ctypes.c_uint64),
        ("nonip_denials", ctypes.c_uint64),
        ("encap_denials", ctypes.c_uint64),
        ("io_uring_ops", ctypes.c_uint64),
        ("io_uring_denials", ctypes.c_uint64),
        ("crossview_ghost_flows", ctypes.c_uint64),
        ("bpf_tamper_denials", ctypes.c_uint64),
        ("nft_tamper_denials", ctypes.c_uint64),
        ("slab_bytes", ctypes.c_uint64),
    ]


@dataclasses.dataclass(frozen=True)
class Verdict:
    action: Action
    reason: Reason
    provenance_tier: ProvTier
    fast_path: bool
    effective_taint: Taint
    sock_gen_epoch: int
    task_gen_epoch: int
    lineage_hash: int

    @property
    def allowed(self) -> bool:
        return self.action == Action.ALLOW

    @property
    def denied(self) -> bool:
        return self.action != Action.ALLOW

    @property
    def severed(self) -> bool:
        return self.action == Action.SEVER_FLOW


@dataclasses.dataclass(frozen=True)
class SockIdentity:
    sock_cookie: int
    owner_pid: int
    owner_start_ns: int
    cgroup_id: int
    uid: int
    dev: int
    ino: int
    taint_bitmask: Taint
    binary_sha256_prefix: bytes
    parent_lineage_hash: int
    creator_lineage_hash: int
    interpreter_script_hash: int
    last_checked_epoch: int
    sock_gen_epoch: int
    bound_policy_epoch: int
    magic: int
    family: int
    sock_type: int
    protocol: int
    dst_port: int
    local_port: int
    provenance_tier: ProvTier
    cap_class: CapClass
    resp_level: int
    flags: SockFlag
    prov_family_id: int
    io_uring_bound: bool
    last_reason: Reason


@dataclasses.dataclass(frozen=True)
class CrossViewReport:
    action: Action
    reason: Reason
    lsm_unhook_detected: bool
    xdp_detach_detected: bool
    xdp_total_pkts: int
    xdp_external_flows: int
    lsm_total_ops: int
    lsm_external_flows: int
    ghost_flow_count: int
    unseen_by_xdp_count: int
    bpf_tamper_count: int
    nft_tamper_count: int


@dataclasses.dataclass(frozen=True)
class BenchResult:
    iterations: int
    ops_per_sec: float
    p50_ns: int
    p95_ns: int
    p99_ns: int


@dataclasses.dataclass(frozen=True)
class ExecInfo:
    pid: int
    start_time_ns: int
    uid: int = 1000
    euid: Optional[int] = None
    cgroup_id: int = 100
    dev: int = 1
    ino: int = 1000
    binary_sha256_prefix: bytes = b"\x11" * 16
    interpreter_script_hash: int = 0
    daemon_caps: DaemonCap = DaemonCap.NONE
    exec_flags: ExecFlag = ExecFlag.NONE
    provenance_tier: ProvTier = ProvTier.TIER0_DISTRO_VERIFIED
    cap_class: CapClass = CapClass.DEFAULT
    prov_family_id: int = 0

    def to_c(self) -> _HwExecInfoC:
        if len(self.binary_sha256_prefix) != 16:
            raise ValueError("binary_sha256_prefix must be exactly 16 bytes")
        sha_arr = (ctypes.c_uint8 * 16)(*self.binary_sha256_prefix)
        return _HwExecInfoC(
            pid=self.pid,
            uid=self.uid,
            euid=self.uid if self.euid is None else self.euid,
            dev=self.dev,
            start_time_ns=self.start_time_ns,
            cgroup_id=self.cgroup_id,
            ino=self.ino,
            binary_sha256_prefix=sha_arr,
            interpreter_script_hash=self.interpreter_script_hash,
            daemon_caps=int(self.daemon_caps),
            exec_flags=int(self.exec_flags),
            provenance_tier=int(self.provenance_tier),
            cap_class=int(self.cap_class),
            prov_family_id=self.prov_family_id,
            reserved=0,
        )


def sha256_prefix(tag: str) -> bytes:
    """Deterministic 16-byte SHA-256 prefix helper for tests & CLI."""
    return hashlib.sha256(tag.encode("utf-8")).digest()[:16]


def _encode_ip(ip: Optional[Union[str, bytes]]) -> Tuple[Optional[ctypes.Array], int]:
    if ip is None:
        return None, 0
    if isinstance(ip, bytes):
        if len(ip) == 4:
            return (ctypes.c_uint8 * 4)(*ip), Family.AF_INET
        if len(ip) == 16:
            return (ctypes.c_uint8 * 16)(*ip), Family.AF_INET6
        raise ValueError(f"Expected 4 or 16 bytes for IP, got {len(ip)}")
    addr = ipaddress.ip_address(ip)
    raw = addr.packed
    if isinstance(addr, ipaddress.IPv4Address):
        return (ctypes.c_uint8 * 4)(*raw), Family.AF_INET
    return (ctypes.c_uint8 * 16)(*raw), Family.AF_INET6


def _verdict_from_c(vc: _HwIdVerdictC) -> Verdict:
    return Verdict(
        action=Action(vc.action),
        reason=Reason(vc.reason),
        provenance_tier=ProvTier(vc.provenance_tier),
        fast_path=bool(vc.fast_path),
        effective_taint=Taint(vc.effective_taint),
        sock_gen_epoch=int(vc.sock_gen_epoch),
        task_gen_epoch=int(vc.task_gen_epoch),
        lineage_hash=int(vc.lineage_hash),
    )


def build_shared_lib(force: bool = False, out_path: Path = SO_PATH) -> Path:
    """Compile hw_identity_engine.c into libhw_identity.so with strict C11 flags."""
    needs_build = force or not out_path.exists()
    if not needs_build:
        so_mtime = out_path.stat().st_mtime
        if C_SRC_PATH.stat().st_mtime > so_mtime or C_HDR_PATH.stat().st_mtime > so_mtime:
            needs_build = True
    if needs_build:
        cmd = [
            "gcc",
            "-O3",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fPIC",
            "-shared",
            str(C_SRC_PATH),
            "-o",
            str(out_path),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"Failed to compile {out_path}:\n{res.stderr}")
    return out_path


_LIB_CACHE: Optional[ctypes.CDLL] = None


def load_lib(force_rebuild: bool = False) -> ctypes.CDLL:
    global _LIB_CACHE
    if _LIB_CACHE is not None and not force_rebuild:
        return _LIB_CACHE

    so_path = build_shared_lib(force=force_rebuild)
    lib = ctypes.CDLL(str(so_path))

    # Lifecycle & introspection
    lib.hw_id_engine_create.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
    lib.hw_id_engine_create.restype = ctypes.c_void_p

    lib.hw_id_engine_destroy.argtypes = [ctypes.c_void_p]
    lib.hw_id_engine_destroy.restype = None

    lib.hw_id_engine_stats.argtypes = [ctypes.c_void_p, ctypes.POINTER(_HwIdStatsC)]
    lib.hw_id_engine_stats.restype = None

    lib.hw_id_engine_slab_bytes.argtypes = []
    lib.hw_id_engine_slab_bytes.restype = ctypes.c_size_t

    lib.hw_id_sock_identity_bytes.argtypes = []
    lib.hw_id_sock_identity_bytes.restype = ctypes.c_size_t

    lib.hw_id_bump_policy_epoch.argtypes = [ctypes.c_void_p]
    lib.hw_id_bump_policy_epoch.restype = None

    lib.hw_id_set_hearthd_identity.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.hw_id_set_hearthd_identity.restype = ctypes.c_int

    lib.hw_id_get_sock_identity.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint64,
        ctypes.POINTER(_HwSockIdentityC),
    ]
    lib.hw_id_get_sock_identity.restype = ctypes.c_int

    lib.hw_id_get_task_state.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.hw_id_get_task_state.restype = ctypes.c_int

    # Lineage & post-connect events
    lib.hw_id_classify_interpreter_env.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
    ]
    lib.hw_id_classify_interpreter_env.restype = ctypes.c_uint32

    lib.hw_id_register_task.argtypes = [ctypes.c_void_p, ctypes.POINTER(_HwExecInfoC)]
    lib.hw_id_register_task.restype = ctypes.c_int

    lib.hw_id_on_fork.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint32,
        ctypes.c_uint64,
    ]
    lib.hw_id_on_fork.restype = ctypes.c_int

    lib.hw_id_on_exec.argtypes = [ctypes.c_void_p, ctypes.POINTER(_HwExecInfoC)]
    lib.hw_id_on_exec.restype = ctypes.c_int

    lib.hw_id_on_exit.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint64]
    lib.hw_id_on_exit.restype = ctypes.c_int

    lib.hw_id_on_ptrace.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint32,
        ctypes.c_uint64,
    ]
    lib.hw_id_on_ptrace.restype = ctypes.c_int

    lib.hw_id_on_priv_esc.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_uint8,
    ]
    lib.hw_id_on_priv_esc.restype = ctypes.c_int

    lib.hw_id_on_anon_exec_mmap.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
    ]
    lib.hw_id_on_anon_exec_mmap.restype = ctypes.c_int

    lib.hw_id_on_taint_add.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint32,
    ]
    lib.hw_id_on_taint_add.restype = ctypes.c_int

    lib.hw_id_on_stdin_is_sock.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint64,
    ]
    lib.hw_id_on_stdin_is_sock.restype = ctypes.c_int

    lib.hw_id_on_scm_rights_recv.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint64,
    ]
    lib.hw_id_on_scm_rights_recv.restype = _HwIdVerdictC

    lib.hw_id_on_splice_from_sensitive_fd.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint8,
    ]
    lib.hw_id_on_splice_from_sensitive_fd.restype = _HwIdVerdictC

    lib.hw_id_on_socket_close.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    lib.hw_id_on_socket_close.restype = ctypes.c_int

    # Socket hot path
    lib.hw_id_check_socket_create.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.c_uint32,
    ]
    lib.hw_id_check_socket_create.restype = _HwIdVerdictC

    lib.hw_id_check_bind.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint8,
    ]
    lib.hw_id_check_bind.restype = _HwIdVerdictC

    lib.hw_id_check_connect.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.c_uint8,
    ]
    lib.hw_id_check_connect.restype = _HwIdVerdictC

    for fn_name in ("hw_id_check_sendmsg", "hw_id_check_recvmsg", "hw_id_check_splice"):
        fn = getattr(lib, fn_name)
        fn.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_uint8,
            ctypes.c_uint32,
        ]
        fn.restype = _HwIdVerdictC

    lib.hw_id_check_io_uring_net.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint8,
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint16,
        ctypes.c_uint8,
        ctypes.c_uint32,
    ]
    lib.hw_id_check_io_uring_net.restype = _HwIdVerdictC

    lib.hw_id_check_encap.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint16,
        ctypes.c_uint16,
    ]
    lib.hw_id_check_encap.restype = _HwIdVerdictC

    # Cross-view & self-defense
    lib.hw_id_xdp_observe_flow.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.c_uint8,
        ctypes.c_uint64,
    ]
    lib.hw_id_xdp_observe_flow.restype = _HwIdVerdictC

    lib.hw_id_lsm_observe_flow.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint16,
        ctypes.c_uint16,
        ctypes.c_uint64,
        ctypes.c_uint8,
        ctypes.c_uint64,
    ]
    lib.hw_id_lsm_observe_flow.restype = _HwIdVerdictC

    lib.hw_id_audit_crossview.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    lib.hw_id_audit_crossview.restype = _HwCrossViewReportC

    lib.hw_id_reset_crossview.argtypes = [ctypes.c_void_p]
    lib.hw_id_reset_crossview.restype = None

    lib.hw_id_check_bpf_load.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint32,
    ]
    lib.hw_id_check_bpf_load.restype = _HwIdVerdictC

    lib.hw_id_check_nft_table.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_int32,
        ctypes.c_uint8,
    ]
    lib.hw_id_check_nft_table.restype = _HwIdVerdictC

    # Benchmark & helpers
    lib.hw_id_bench_sendmsg.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.hw_id_bench_sendmsg.restype = ctypes.c_double

    lib.hw_id_siphash24.argtypes = [
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_char_p,
        ctypes.c_size_t,
    ]
    lib.hw_id_siphash24.restype = ctypes.c_uint64

    lib.hw_id_action_name.argtypes = [ctypes.c_uint8]
    lib.hw_id_action_name.restype = ctypes.c_char_p

    lib.hw_id_reason_name.argtypes = [ctypes.c_uint32]
    lib.hw_id_reason_name.restype = ctypes.c_char_p

    _LIB_CACHE = lib
    return lib


class IdentityEngine:
    """High-level Pythonic handle around libhw_identity.so fixed-slab engine."""

    def __init__(
        self,
        seed_lo: Optional[int] = None,
        seed_hi: Optional[int] = None,
        force_rebuild: bool = False,
    ) -> None:
        self._lib = load_lib(force_rebuild=force_rebuild)
        s_lo = secrets.randbits(64) if seed_lo is None else (seed_lo & 0xFFFFFFFFFFFFFFFF)
        s_hi = secrets.randbits(64) if seed_hi is None else (seed_hi & 0xFFFFFFFFFFFFFFFF)
        self._handle = self._lib.hw_id_engine_create(s_lo, s_hi)
        if not self._handle:
            raise MemoryError("hw_id_engine_create returned NULL")

    def close(self) -> None:
        if getattr(self, "_handle", None):
            self._lib.hw_id_engine_destroy(self._handle)
            self._handle = None

    def __del__(self) -> None:
        self.close()

    def __enter__(self) -> "IdentityEngine":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    @property
    def slab_bytes(self) -> int:
        return int(self._lib.hw_id_engine_slab_bytes())

    @property
    def sock_identity_bytes(self) -> int:
        return int(self._lib.hw_id_sock_identity_bytes())

    def stats(self) -> Dict[str, int]:
        st = _HwIdStatsC()
        self._lib.hw_id_engine_stats(self._handle, ctypes.byref(st))
        return {name: int(getattr(st, name)) for name, _ in _HwIdStatsC._fields_}

    def bump_policy_epoch(self) -> None:
        self._lib.hw_id_bump_policy_epoch(self._handle)

    def set_hearthd_identity(
        self,
        pid: int,
        start_time_ns: int,
        uid: int,
        dev: int,
        ino: int,
        sha16: bytes,
    ) -> None:
        if len(sha16) != 16:
            raise ValueError("sha16 must be 16 bytes")
        arr = (ctypes.c_uint8 * 16)(*sha16)
        rc = self._lib.hw_id_set_hearthd_identity(
            self._handle, pid, start_time_ns, uid, dev, ino, arr
        )
        if rc != 0:
            raise RuntimeError("hw_id_set_hearthd_identity failed")

    def classify_interpreter_env(
        self,
        binary_name: str,
        script_arg_or_path: Optional[str] = None,
        env_vars_csv: Optional[str] = None,
    ) -> ExecFlag:
        flags = self._lib.hw_id_classify_interpreter_env(
            binary_name.encode("utf-8") if binary_name else None,
            script_arg_or_path.encode("utf-8") if script_arg_or_path else None,
            env_vars_csv.encode("utf-8") if env_vars_csv else None,
        )
        return ExecFlag(flags)

    def register_task(self, info: ExecInfo) -> int:
        cinfo = info.to_c()
        return int(self._lib.hw_id_register_task(self._handle, ctypes.byref(cinfo)))

    def on_fork(
        self,
        parent_pid: int,
        parent_start_ns: int,
        child_pid: int,
        child_start_ns: int,
    ) -> int:
        return int(
            self._lib.hw_id_on_fork(
                self._handle, parent_pid, parent_start_ns, child_pid, child_start_ns
            )
        )

    def on_exec(self, info: ExecInfo) -> int:
        cinfo = info.to_c()
        return int(self._lib.hw_id_on_exec(self._handle, ctypes.byref(cinfo)))

    def on_exit(self, pid: int, start_time_ns: int) -> int:
        return int(self._lib.hw_id_on_exit(self._handle, pid, start_time_ns))

    def on_ptrace(
        self,
        tracer_pid: int,
        tracer_start_ns: int,
        target_pid: int,
        target_start_ns: int,
    ) -> int:
        return int(
            self._lib.hw_id_on_ptrace(
                self._handle, tracer_pid, tracer_start_ns, target_pid, target_start_ns
            )
        )

    def on_priv_esc(
        self,
        pid: int,
        start_time_ns: int,
        new_uid: int = 0,
        new_euid: int = 0,
        via_verified_setuid_exec: bool = False,
    ) -> int:
        return int(
            self._lib.hw_id_on_priv_esc(
                self._handle,
                pid,
                start_time_ns,
                new_uid,
                new_euid,
                1 if via_verified_setuid_exec else 0,
            )
        )

    def on_anon_exec_mmap(self, pid: int, start_time_ns: int) -> int:
        return int(self._lib.hw_id_on_anon_exec_mmap(self._handle, pid, start_time_ns))

    def on_taint_add(self, pid: int, start_time_ns: int, taint: Taint) -> int:
        return int(self._lib.hw_id_on_taint_add(self._handle, pid, start_time_ns, int(taint)))

    def on_stdin_is_sock(self, pid: int, start_time_ns: int, sock_cookie: int) -> int:
        return int(
            self._lib.hw_id_on_stdin_is_sock(self._handle, pid, start_time_ns, sock_cookie)
        )

    def on_scm_rights_recv(
        self,
        sender_pid: int,
        sender_start_ns: int,
        recv_pid: int,
        recv_start_ns: int,
        sock_cookie: int,
    ) -> Verdict:
        vc = self._lib.hw_id_on_scm_rights_recv(
            self._handle, sender_pid, sender_start_ns, recv_pid, recv_start_ns, sock_cookie
        )
        return _verdict_from_c(vc)

    def on_splice_from_sensitive_fd(
        self,
        pid: int,
        start_time_ns: int,
        sock_cookie: int,
        sensitive_kind: SensitiveFdKind,
    ) -> Verdict:
        vc = self._lib.hw_id_on_splice_from_sensitive_fd(
            self._handle, pid, start_time_ns, sock_cookie, int(sensitive_kind)
        )
        return _verdict_from_c(vc)

    def on_socket_close(self, sock_cookie: int) -> int:
        return int(self._lib.hw_id_on_socket_close(self._handle, sock_cookie))

    def get_sock_identity(self, sock_cookie: int) -> Optional[SockIdentity]:
        sc = _HwSockIdentityC()
        rc = self._lib.hw_id_get_sock_identity(self._handle, sock_cookie, ctypes.byref(sc))
        if rc != 0:
            return None
        return SockIdentity(
            sock_cookie=int(sc.sock_cookie),
            owner_pid=int(sc.owner_pid),
            owner_start_ns=int(sc.owner_start_ns),
            cgroup_id=int(sc.cgroup_id),
            uid=int(sc.uid),
            dev=int(sc.dev),
            ino=int(sc.ino),
            taint_bitmask=Taint(sc.taint_bitmask),
            binary_sha256_prefix=bytes(sc.binary_sha256_prefix),
            parent_lineage_hash=int(sc.parent_lineage_hash),
            creator_lineage_hash=int(sc.creator_lineage_hash),
            interpreter_script_hash=int(sc.interpreter_script_hash),
            last_checked_epoch=int(sc.last_checked_epoch),
            sock_gen_epoch=int(sc.sock_gen_epoch),
            bound_policy_epoch=int(sc.bound_policy_epoch),
            magic=int(sc.magic),
            family=int(sc.family),
            sock_type=int(sc.sock_type),
            protocol=int(sc.protocol),
            dst_port=int(sc.dst_port),
            local_port=int(sc.local_port),
            provenance_tier=ProvTier(sc.provenance_tier),
            cap_class=CapClass(sc.cap_class),
            resp_level=int(sc.resp_level),
            flags=SockFlag(sc.flags),
            prov_family_id=int(sc.prov_family_id),
            io_uring_bound=bool(sc.io_uring_bound),
            last_reason=Reason(sc.last_reason),
        )

    def get_task_state(self, pid: int, start_time_ns: int) -> Optional[Dict[str, int]]:
        lh = ctypes.c_uint64()
        ge = ctypes.c_uint64()
        tm = ctypes.c_uint32()
        at = ctypes.c_uint32()
        rc = self._lib.hw_id_get_task_state(
            self._handle,
            pid,
            start_time_ns,
            ctypes.byref(lh),
            ctypes.byref(ge),
            ctypes.byref(tm),
            ctypes.byref(at),
        )
        if rc != 0:
            return None
        return {
            "lineage_hash": int(lh.value),
            "gen_epoch": int(ge.value),
            "taint_mask": Taint(tm.value),
            "ancestor_taint": Taint(at.value),
        }

    def check_socket_create(
        self,
        pid: int,
        start_time_ns: int,
        sock_cookie: int,
        family: int = Family.AF_INET,
        sock_type: int = SockType.SOCK_STREAM,
        protocol: int = Proto.TCP,
        create_flags: SockCreateFlag = SockCreateFlag.NONE,
    ) -> Verdict:
        vc = self._lib.hw_id_check_socket_create(
            self._handle,
            pid,
            start_time_ns,
            sock_cookie,
            int(family),
            int(sock_type),
            int(protocol),
            int(create_flags),
        )
        return _verdict_from_c(vc)

    def check_bind(
        self,
        pid: int,
        start_time_ns: int,
        sock_cookie: int,
        family: int,
        protocol: int,
        local_port: int,
        bind_ip: Optional[Union[str, bytes]] = None,
        is_reuseport: bool = False,
    ) -> Verdict:
        ip_arr, _ = _encode_ip(bind_ip)
        vc = self._lib.hw_id_check_bind(
            self._handle,
            pid,
            start_time_ns,
            sock_cookie,
            int(family),
            int(protocol),
            local_port,
            ip_arr,
            1 if is_reuseport else 0,
        )
        return _verdict_from_c(vc)

    def check_connect(
        self,
        pid: int,
        start_time_ns: int,
        cgroup_id: int,
        sock_cookie: int,
        dst_ip: Optional[Union[str, bytes]] = None,
        dst_port: int = 443,
        dst_family: int = 0,
        is_loopback_hint: bool = False,
    ) -> Verdict:
        ip_arr, inferred_fam = _encode_ip(dst_ip)
        fam = dst_family if dst_family != 0 else inferred_fam
        vc = self._lib.hw_id_check_connect(
            self._handle,
            pid,
            start_time_ns,
            cgroup_id,
            sock_cookie,
            ip_arr,
            int(fam),
            dst_port,
            1 if is_loopback_hint else 0,
        )
        return _verdict_from_c(vc)

    def check_sendmsg(
        self,
        pid: int,
        start_time_ns: int,
        cgroup_id: int,
        sock_cookie: int,
        dst_is_loopback: bool = False,
        nbytes: int = 256,
    ) -> Verdict:
        vc = self._lib.hw_id_check_sendmsg(
            self._handle,
            pid,
            start_time_ns,
            cgroup_id,
            sock_cookie,
            1 if dst_is_loopback else 0,
            nbytes,
        )
        return _verdict_from_c(vc)

    def check_recvmsg(
        self,
        pid: int,
        start_time_ns: int,
        cgroup_id: int,
        sock_cookie: int,
        dst_is_loopback: bool = False,
        nbytes: int = 256,
    ) -> Verdict:
        vc = self._lib.hw_id_check_recvmsg(
            self._handle,
            pid,
            start_time_ns,
            cgroup_id,
            sock_cookie,
            1 if dst_is_loopback else 0,
            nbytes,
        )
        return _verdict_from_c(vc)

    def check_splice(
        self,
        pid: int,
        start_time_ns: int,
        cgroup_id: int,
        sock_cookie: int,
        dst_is_loopback: bool = False,
        nbytes: int = 4096,
    ) -> Verdict:
        vc = self._lib.hw_id_check_splice(
            self._handle,
            pid,
            start_time_ns,
            cgroup_id,
            sock_cookie,
            1 if dst_is_loopback else 0,
            nbytes,
        )
        return _verdict_from_c(vc)

    def check_io_uring_net(
        self,
        pid: int,
        start_time_ns: int,
        cgroup_id: int,
        sock_cookie: int,
        op_type: UringOp,
        family: int = Family.AF_INET,
        sock_type: int = SockType.SOCK_STREAM,
        protocol: int = Proto.TCP,
        dst_ip: Optional[Union[str, bytes]] = None,
        dst_port: int = 443,
        is_loopback: bool = False,
        nbytes: int = 256,
    ) -> Verdict:
        ip_arr, inferred_fam = _encode_ip(dst_ip)
        fam = inferred_fam if (dst_ip is not None and family == 0) else family
        vc = self._lib.hw_id_check_io_uring_net(
            self._handle,
            pid,
            start_time_ns,
            cgroup_id,
            sock_cookie,
            int(op_type),
            int(fam),
            int(sock_type),
            int(protocol),
            ip_arr,
            dst_port,
            1 if is_loopback else 0,
            nbytes,
        )
        return _verdict_from_c(vc)

    def check_encap(
        self,
        pid: int,
        start_time_ns: int,
        sock_cookie: int,
        ip_proto: int,
        udp_dport: int = 0,
    ) -> Verdict:
        vc = self._lib.hw_id_check_encap(
            self._handle, pid, start_time_ns, sock_cookie, int(ip_proto), udp_dport
        )
        return _verdict_from_c(vc)

    def xdp_observe_flow(
        self,
        src_ip: Union[str, bytes],
        dst_ip: Union[str, bytes],
        sport: int,
        dport: int,
        proto: int = Proto.TCP,
        is_loopback: bool = False,
        now_ns: int = 1_000_000_000,
    ) -> Verdict:
        s_arr, s_fam = _encode_ip(src_ip)
        d_arr, d_fam = _encode_ip(dst_ip)
        fam = s_fam or d_fam or Family.AF_INET
        vc = self._lib.hw_id_xdp_observe_flow(
            self._handle,
            int(fam),
            int(proto),
            s_arr,
            d_arr,
            sport,
            dport,
            1 if is_loopback else 0,
            now_ns,
        )
        return _verdict_from_c(vc)

    def lsm_observe_flow(
        self,
        src_ip: Union[str, bytes],
        dst_ip: Union[str, bytes],
        sport: int,
        dport: int,
        sock_cookie: int = 1,
        proto: int = Proto.TCP,
        is_loopback: bool = False,
        now_ns: int = 1_000_000_000,
    ) -> Verdict:
        s_arr, s_fam = _encode_ip(src_ip)
        d_arr, d_fam = _encode_ip(dst_ip)
        fam = s_fam or d_fam or Family.AF_INET
        vc = self._lib.hw_id_lsm_observe_flow(
            self._handle,
            int(fam),
            int(proto),
            s_arr,
            d_arr,
            sport,
            dport,
            sock_cookie,
            1 if is_loopback else 0,
            now_ns,
        )
        return _verdict_from_c(vc)

    def audit_crossview(self, now_ns: int = 2_000_000_000) -> CrossViewReport:
        r = self._lib.hw_id_audit_crossview(self._handle, now_ns)
        return CrossViewReport(
            action=Action(r.action),
            reason=Reason(r.reason),
            lsm_unhook_detected=bool(r.lsm_unhook_detected),
            xdp_detach_detected=bool(r.xdp_detach_detected),
            xdp_total_pkts=int(r.xdp_total_pkts),
            xdp_external_flows=int(r.xdp_external_flows),
            lsm_total_ops=int(r.lsm_total_ops),
            lsm_external_flows=int(r.lsm_external_flows),
            ghost_flow_count=int(r.ghost_flow_count),
            unseen_by_xdp_count=int(r.unseen_by_xdp_count),
            bpf_tamper_count=int(r.bpf_tamper_count),
            nft_tamper_count=int(r.nft_tamper_count),
        )

    def reset_crossview(self) -> None:
        self._lib.hw_id_reset_crossview(self._handle)

    def check_bpf_load(
        self, pid: int, start_time_ns: int, prog_type: BpfProgType
    ) -> Verdict:
        vc = self._lib.hw_id_check_bpf_load(
            self._handle, pid, start_time_ns, int(prog_type)
        )
        return _verdict_from_c(vc)

    def check_nft_table(
        self,
        pid: int,
        start_time_ns: int,
        family_name: str,
        table_name: str,
        hook_priority: int,
        is_bypass_or_flush: bool = False,
    ) -> Verdict:
        vc = self._lib.hw_id_check_nft_table(
            self._handle,
            pid,
            start_time_ns,
            family_name.encode("utf-8"),
            table_name.encode("utf-8"),
            hook_priority,
            1 if is_bypass_or_flush else 0,
        )
        return _verdict_from_c(vc)

    def bench_sendmsg(
        self,
        pid: int,
        start_time_ns: int,
        cgroup_id: int,
        sock_cookie: int,
        iterations: int = 200_000,
    ) -> BenchResult:
        p50 = ctypes.c_uint64()
        p95 = ctypes.c_uint64()
        p99 = ctypes.c_uint64()
        ops = self._lib.hw_id_bench_sendmsg(
            self._handle,
            pid,
            start_time_ns,
            cgroup_id,
            sock_cookie,
            iterations,
            ctypes.byref(p50),
            ctypes.byref(p95),
            ctypes.byref(p99),
        )
        return BenchResult(
            iterations=iterations,
            ops_per_sec=float(ops),
            p50_ns=int(p50.value),
            p95_ns=int(p95.value),
            p99_ns=int(p99.value),
        )


def _cli_main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthWall Pillar B — Process-Lineage Identity & Cross-View Engine CLI"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build", help="Compile libhw_identity.so")
    p_build.add_argument("--force", action="store_true")

    sub.add_parser("abi", help="Print ABI sizes and memory slab budget")

    p_bench = sub.add_parser("bench", help="Run native C11 sendmsg O(1) fast-path benchmark")
    p_bench.add_argument("-n", "--iterations", type=int, default=500_000)

    args = parser.parse_args(argv)

    if args.cmd == "build":
        so = build_shared_lib(force=args.force)
        print(f"Built {so}")
        return 0

    if args.cmd == "abi":
        with IdentityEngine() as eng:
            info = {
                "hw_sock_identity_bytes": eng.sock_identity_bytes,
                "slab_bytes": eng.slab_bytes,
                "slab_mib": round(eng.slab_bytes / (1024 * 1024), 3),
                "max_budget_mib": 12.0,
            }
            print(json.dumps(info, indent=2))
        return 0

    if args.cmd == "bench":
        with IdentityEngine(seed_lo=0x1122334455667788, seed_hi=0x99AABBCCDDEEFF00) as eng:
            eng.register_task(
                ExecInfo(
                    pid=4242,
                    start_time_ns=1_000_000_000,
                    uid=1000,
                    cgroup_id=777,
                    dev=1,
                    ino=9001,
                    binary_sha256_prefix=sha256_prefix("/usr/bin/firefox"),
                    provenance_tier=ProvTier.TIER0_DISTRO_VERIFIED,
                    cap_class=CapClass.WEB_BROWSER,
                )
            )
            eng.check_socket_create(4242, 1_000_000_000, 0xCAFE0001)
            eng.check_connect(4242, 1_000_000_000, 777, 0xCAFE0001, "93.184.216.34", 443)
            res = eng.bench_sendmsg(4242, 1_000_000_000, 777, 0xCAFE0001, args.iterations)
            print(
                json.dumps(
                    {
                        "iterations": res.iterations,
                        "ops_per_sec": round(res.ops_per_sec, 1),
                        "mops_per_sec": round(res.ops_per_sec / 1e6, 3),
                        "p50_ns": res.p50_ns,
                        "p95_ns": res.p95_ns,
                        "p99_ns": res.p99_ns,
                        "target_p99_ns": 200,
                        "sla_pass": res.p99_ns < 200,
                    },
                    indent=2,
                )
            )
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(_cli_main())
