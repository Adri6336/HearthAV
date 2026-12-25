#!/usr/bin/env python3
"""
HearthWall Pillar D — ctypes Wrapper, Build Helper & CLI for libhw_behavior.so
(Feed-Independent Statistical Traffic-Anomaly & Network-Topology Guard Engine, H7 & H8).
"""

from __future__ import annotations

import argparse
import ctypes
import dataclasses
import enum
import ipaddress
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict, Optional, Tuple, Union

BLUE_DIR = Path(__file__).resolve().parent
C_SRC_PATH = BLUE_DIR / "hw_apt_behavior.c"
C_HDR_PATH = BLUE_DIR / "hw_apt_behavior.h"
SO_PATH = BLUE_DIR / "libhw_behavior.so"

AF_INET_HW = 2
AF_INET6_HW = 10

L4_ICMP = 1
L4_TCP = 6
L4_UDP = 17
L4_ICMPV6 = 58

DIR_OUT = 0
DIR_IN = 1

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10


class ProvTier(enum.IntEnum):
    TIER0_SIGNED_DISTRO = 0
    TIER1_SYSTEM_LOCAL = 1
    TIER2_USER_TRUSTED = 2
    TIER3_UNTRUSTED = 3


class CapClass(enum.IntEnum):
    DEFAULT = 0
    OFFLINE_APP = 1
    NTP_SYNC = 2
    VPN_TUNNEL = 3
    SYSTEM_UPDATER = 4
    WEB_BROWSER = 5
    MAIL_CHAT = 6
    DEV_TOOL = 7
    BACKUP_UPLOAD = 8
    MEDIA_RTC = 9
    SSH_CLIENT = 10
    CLOUD_AGENT = 11
    SERVER_DAEMON = 12
    CONTAINER = 13
    SCRIPT_CLI = 14
    UNTRUSTED = 15


class TaintMask(enum.IntFlag):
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


class BehConfig(enum.IntFlag):
    ENABLE_BEACON = 1 << 0
    ENABLE_EXFIL = 1 << 1
    ENABLE_SHELL = 1 << 2
    ENABLE_TOPOLOGY = 1 << 3
    DEFAULT = ENABLE_BEACON | ENABLE_EXFIL | ENABLE_SHELL | ENABLE_TOPOLOGY


class BehAction(enum.IntEnum):
    PASS = 0
    ALERT = 1
    THROTTLE = 2
    BLOCK = 3


class BehReason(enum.IntEnum):
    OK = 0

    BEACON_PERIODIC = 100
    BEACON_MULTI_DST = 101
    BEACON_MARTINGALE = 102

    EXFIL_HIGH_PCR = 200
    EXFIL_SLOW_AND_LOW = 201
    ICMP_COVERT_EXFIL = 202
    QUIC_COVERT_EXFIL = 203

    INTERACTIVE_SHELL = 300
    TLS_REVERSE_SHELL = 301

    CLOUD_METADATA_DENIED = 400
    ARP_SPOOF = 401
    NDP_SPOOF = 402
    ROGUE_IPV6_RA = 403
    EAST_WEST_SWEEP = 404
    ADMIN_PORT_PROBE = 405
    CTRL_PLANE_DENIED = 406


class BehScope(enum.IntEnum):
    PUBLIC_WAN = 0
    LOOPBACK = 1
    CLOUD_METADATA = 2
    LINK_LOCAL = 3
    INTERNAL_LAN = 4
    CGNAT_MESH = 5
    MULTICAST = 6


class BehFlag(enum.IntFlag):
    BENIGN_EXEMPT = 1 << 0
    AGGREGATE_RING = 1 << 1
    PAIR_RING = 1 << 2
    SPECTRAL_EVALUATED = 1 << 3
    PCR_TRIGGER = 1 << 4
    ICMP_ASYM = 1 << 5
    QUIC_PADDING = 1 << 6
    SHELL_TLS = 1 << 7
    SHELL_STDIN_SOCK = 1 << 8
    IPV4_MAPPED = 1 << 9
    CTRL_PLANE_PORT = 1 << 10
    ADMIN_PORT = 1 << 11
    GATEWAY_PROTECTED = 1 << 12


class FlowEvtFlag(enum.IntFlag):
    NONE = 0
    DEFER_SPECTRAL = 1 << 0
    FORCE_EVAL = 1 << 1
    QUIC = 1 << 2
    QUIC_PADDING = 1 << 3
    ICMP_ASYM_PAYLOAD = 1 << 4
    WEBSOCKET = 1 << 5
    TLS = 1 << 6
    INTERPRETER = 1 << 7


class ConnEvtFlag(enum.IntFlag):
    NONE = 0
    FAILED_RST = 1 << 0
    FAILED_TIMEOUT = 1 << 1
    ESTABLISHED = 1 << 2
    KNOWN_PEER = 1 << 3


class L2EvtType(enum.IntEnum):
    LEARN_PIN = 0
    ARP_REQUEST = 1
    ARP_REPLY = 2
    NDP_NA = 3
    IPV6_RA = 4


class L2EvtFlag(enum.IntFlag):
    NONE = 0
    IS_GATEWAY = 1 << 0
    SOLICITED = 1 << 1
    DHCP_AUTH = 1 << 2
    GRATUITOUS = 1 << 3


# =========================================================================
# ctypes C11 ABI Structures
# =========================================================================

class _FlowEvtC(ctypes.Structure):
    _fields_ = [
        ("lineage_id", ctypes.c_uint64),
        ("dst_key", ctypes.c_uint64),
        ("now_ns", ctypes.c_uint64),
        ("dst_ip", ctypes.c_uint8 * 16),
        ("family", ctypes.c_uint8),
        ("l4_proto", ctypes.c_uint8),
        ("cap_class", ctypes.c_uint8),
        ("prov_tier", ctypes.c_uint8),
        ("dst_port", ctypes.c_uint16),
        ("src_port", ctypes.c_uint16),
        ("bytes_out", ctypes.c_uint32),
        ("bytes_in", ctypes.c_uint32),
        ("pkts_out", ctypes.c_uint32),
        ("pkts_in", ctypes.c_uint32),
        ("taint_mask", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("payload_entropy", ctypes.c_float),
        ("quic_pad_ratio", ctypes.c_float),
    ]


class _ShellEvtC(ctypes.Structure):
    _fields_ = [
        ("flow_id", ctypes.c_uint64),
        ("lineage_id", ctypes.c_uint64),
        ("now_ns", ctypes.c_uint64),
        ("payload_len", ctypes.c_uint32),
        ("taint_mask", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("dst_port", ctypes.c_uint16),
        ("dir", ctypes.c_uint8),
        ("l4_proto", ctypes.c_uint8),
        ("tcp_flags", ctypes.c_uint8),
        ("cap_class", ctypes.c_uint8),
        ("prov_tier", ctypes.c_uint8),
        ("pad0", ctypes.c_uint8),
    ]


class _ConnEvtC(ctypes.Structure):
    _fields_ = [
        ("lineage_id", ctypes.c_uint64),
        ("now_ns", ctypes.c_uint64),
        ("dst_ip", ctypes.c_uint8 * 16),
        ("family", ctypes.c_uint8),
        ("l4_proto", ctypes.c_uint8),
        ("cap_class", ctypes.c_uint8),
        ("prov_tier", ctypes.c_uint8),
        ("dst_port", ctypes.c_uint16),
        ("src_port", ctypes.c_uint16),
        ("taint_mask", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
    ]


class _L2EvtC(ctypes.Structure):
    _fields_ = [
        ("now_ns", ctypes.c_uint64),
        ("iface_id", ctypes.c_uint32),
        ("evt_type", ctypes.c_uint8),
        ("family", ctypes.c_uint8),
        ("flags", ctypes.c_uint8),
        ("pad0", ctypes.c_uint8),
        ("ip", ctypes.c_uint8 * 16),
        ("mac", ctypes.c_uint8 * 6),
        ("pad1", ctypes.c_uint8 * 2),
    ]


class _VerdictC(ctypes.Structure):
    _fields_ = [
        ("action", ctypes.c_uint8),
        ("scope", ctypes.c_uint8),
        ("reason", ctypes.c_uint16),
        ("flags", ctypes.c_uint32),
        ("beacon_cv", ctypes.c_float),
        ("beacon_qcd", ctypes.c_float),
        ("beacon_acf", ctypes.c_float),
        ("beacon_pmr", ctypes.c_float),
        ("beacon_size_cv", ctypes.c_float),
        ("beacon_sprt_llr", ctypes.c_float),
        ("beacon_martingale", ctypes.c_float),
        ("beacon_pvalue", ctypes.c_float),
        ("beacon_score", ctypes.c_float),
        ("pcr_1m", ctypes.c_float),
        ("pcr_15m", ctypes.c_float),
        ("pcr_6h", ctypes.c_float),
        ("out_bytes_1m", ctypes.c_uint64),
        ("out_bytes_15m", ctypes.c_uint64),
        ("out_bytes_6h", ctypes.c_uint64),
        ("shell_alt_turns", ctypes.c_uint32),
        ("shell_think_gaps", ctypes.c_uint32),
        ("shell_score", ctypes.c_float),
        ("ew_distinct_hosts", ctypes.c_uint32),
        ("ew_distinct_ports", ctypes.c_uint32),
        ("ew_distinct_pairs", ctypes.c_uint32),
        ("ew_failed_ratio", ctypes.c_float),
        ("l2_flap_count", ctypes.c_uint32),
    ]


class _StatsC(ctypes.Structure):
    _fields_ = [
        ("flow_events_total", ctypes.c_uint64),
        ("beacon_evals_total", ctypes.c_uint64),
        ("beacon_alerts", ctypes.c_uint64),
        ("beacon_blocks", ctypes.c_uint64),
        ("exfil_alerts", ctypes.c_uint64),
        ("exfil_blocks", ctypes.c_uint64),
        ("icmp_covert_blocks", ctypes.c_uint64),
        ("quic_covert_blocks", ctypes.c_uint64),
        ("shell_frames_total", ctypes.c_uint64),
        ("shell_alerts", ctypes.c_uint64),
        ("shell_blocks", ctypes.c_uint64),
        ("conn_events_total", ctypes.c_uint64),
        ("metadata_blocks", ctypes.c_uint64),
        ("east_west_blocks", ctypes.c_uint64),
        ("ctrl_plane_blocks", ctypes.c_uint64),
        ("l2_events_total", ctypes.c_uint64),
        ("arp_spoof_blocks", ctypes.c_uint64),
        ("ndp_spoof_blocks", ctypes.c_uint64),
        ("rogue_ra_blocks", ctypes.c_uint64),
        ("slab_bytes", ctypes.c_uint64),
        ("beacon_ring_bytes", ctypes.c_uint64),
    ]


class _BenchResC(ctypes.Structure):
    _fields_ = [
        ("iters", ctypes.c_uint32),
        ("pad0", ctypes.c_uint32),
        ("slab_bytes", ctypes.c_uint64),
        ("beacon_ring_bytes", ctypes.c_uint64),
        ("flow_p50_ns", ctypes.c_uint64),
        ("flow_p95_ns", ctypes.c_uint64),
        ("flow_p99_ns", ctypes.c_uint64),
        ("flow_eps", ctypes.c_double),
        ("shell_p50_ns", ctypes.c_uint64),
        ("shell_p95_ns", ctypes.c_uint64),
        ("shell_p99_ns", ctypes.c_uint64),
        ("conn_p50_ns", ctypes.c_uint64),
        ("conn_p95_ns", ctypes.c_uint64),
        ("conn_p99_ns", ctypes.c_uint64),
        ("l2_p50_ns", ctypes.c_uint64),
        ("l2_p95_ns", ctypes.c_uint64),
        ("l2_p99_ns", ctypes.c_uint64),
        ("eval_p50_ns", ctypes.c_uint64),
        ("eval_p95_ns", ctypes.c_uint64),
        ("eval_p99_ns", ctypes.c_uint64),
    ]


@dataclasses.dataclass
class BehVerdict:
    action: BehAction
    scope: BehScope
    reason: BehReason
    flags: BehFlag
    beacon_cv: float
    beacon_qcd: float
    beacon_acf: float
    beacon_pmr: float
    beacon_size_cv: float
    beacon_sprt_llr: float
    beacon_martingale: float
    beacon_pvalue: float
    beacon_score: float
    pcr_1m: float
    pcr_15m: float
    pcr_6h: float
    out_bytes_1m: int
    out_bytes_15m: int
    out_bytes_6h: int
    shell_alt_turns: int
    shell_think_gaps: int
    shell_score: float
    ew_distinct_hosts: int
    ew_distinct_ports: int
    ew_distinct_pairs: int
    ew_failed_ratio: float
    l2_flap_count: int

    @classmethod
    def from_c(cls, v: _VerdictC) -> "BehVerdict":
        return cls(
            action=BehAction(v.action),
            scope=BehScope(v.scope),
            reason=BehReason(v.reason),
            flags=BehFlag(v.flags),
            beacon_cv=float(v.beacon_cv),
            beacon_qcd=float(v.beacon_qcd),
            beacon_acf=float(v.beacon_acf),
            beacon_pmr=float(v.beacon_pmr),
            beacon_size_cv=float(v.beacon_size_cv),
            beacon_sprt_llr=float(v.beacon_sprt_llr),
            beacon_martingale=float(v.beacon_martingale),
            beacon_pvalue=float(v.beacon_pvalue),
            beacon_score=float(v.beacon_score),
            pcr_1m=float(v.pcr_1m),
            pcr_15m=float(v.pcr_15m),
            pcr_6h=float(v.pcr_6h),
            out_bytes_1m=int(v.out_bytes_1m),
            out_bytes_15m=int(v.out_bytes_15m),
            out_bytes_6h=int(v.out_bytes_6h),
            shell_alt_turns=int(v.shell_alt_turns),
            shell_think_gaps=int(v.shell_think_gaps),
            shell_score=float(v.shell_score),
            ew_distinct_hosts=int(v.ew_distinct_hosts),
            ew_distinct_ports=int(v.ew_distinct_ports),
            ew_distinct_pairs=int(v.ew_distinct_pairs),
            ew_failed_ratio=float(v.ew_failed_ratio),
            l2_flap_count=int(v.l2_flap_count),
        )


# =========================================================================
# Encoding & Compiler Helpers
# =========================================================================

def encode_ip(ip: Union[str, bytes, ipaddress.IPv4Address, ipaddress.IPv6Address]) -> Tuple[int, ctypes.Array]:
    """Encode IPv4/IPv6 string or object into (family, uint8[16])."""
    buf = (ctypes.c_uint8 * 16)()
    if isinstance(ip, bytes):
        if len(ip) == 4:
            for i in range(4):
                buf[i] = ip[i]
            return AF_INET_HW, buf
        if len(ip) == 16:
            for i in range(16):
                buf[i] = ip[i]
            return AF_INET6_HW, buf
        raise ValueError(f"Expected 4 or 16 bytes for IP, got {len(ip)}")

    addr = ipaddress.ip_address(ip) if isinstance(ip, str) else ip
    packed = addr.packed
    if addr.version == 4:
        for i in range(4):
            buf[i] = packed[i]
        return AF_INET_HW, buf
    for i in range(16):
        buf[i] = packed[i]
    return AF_INET6_HW, buf


def encode_mac(mac: Union[str, bytes]) -> ctypes.Array:
    """Encode MAC string ('aa:bb:cc:dd:ee:ff') or 6 bytes into uint8[6]."""
    buf = (ctypes.c_uint8 * 6)()
    if isinstance(mac, str):
        parts = mac.replace("-", ":").split(":")
        if len(parts) != 6:
            raise ValueError(f"Invalid MAC address: {mac}")
        raw = bytes(int(p, 16) for p in parts)
    else:
        if len(mac) != 6:
            raise ValueError(f"Expected 6 MAC bytes, got {len(mac)}")
        raw = mac
    for i in range(6):
        buf[i] = raw[i]
    return buf


def compile_library(
    force: bool = False,
    sanitizers: bool = False,
    out_path: Optional[Path] = None,
) -> Path:
    """Compile hw_apt_behavior.c into libhw_behavior.so using strict C11 flags."""
    target = Path(out_path) if out_path else SO_PATH
    if not force and not sanitizers and target.exists():
        src_mtime = max(C_SRC_PATH.stat().st_mtime, C_HDR_PATH.stat().st_mtime)
        if target.stat().st_mtime >= src_mtime:
            return target

    cmd = [
        os.environ.get("CC", "gcc"),
        "-O3" if not sanitizers else "-O1",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fPIC",
        "-shared",
    ]
    if sanitizers:
        cmd.extend(["-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"])
    cmd.extend([str(C_SRC_PATH), "-o", str(target), "-lm"])

    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"Compilation failed ({' '.join(cmd)}):\n{res.stderr}")
    return target


_LIB_CACHE: Optional[ctypes.CDLL] = None


def load_library(so_path: Optional[Path] = None) -> ctypes.CDLL:
    """Load and bind libhw_behavior.so with exact C11 function signatures."""
    global _LIB_CACHE
    if so_path is None and _LIB_CACHE is not None:
        return _LIB_CACHE

    path = Path(so_path) if so_path else compile_library(force=False)
    lib = ctypes.CDLL(str(path))

    lib.hw_beh_create.argtypes = [ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint64]
    lib.hw_beh_create.restype = ctypes.c_void_p

    lib.hw_beh_destroy.argtypes = [ctypes.c_void_p]
    lib.hw_beh_destroy.restype = None

    lib.hw_beh_reset.argtypes = [ctypes.c_void_p]
    lib.hw_beh_reset.restype = None

    lib.hw_beh_slab_size.argtypes = []
    lib.hw_beh_slab_size.restype = ctypes.c_size_t

    lib.hw_beh_beacon_ring_size.argtypes = []
    lib.hw_beh_beacon_ring_size.restype = ctypes.c_size_t

    lib.hw_beh_get_stats.argtypes = [ctypes.c_void_p, ctypes.POINTER(_StatsC)]
    lib.hw_beh_get_stats.restype = None

    lib.hw_beh_classify_ip.argtypes = [ctypes.c_uint8, ctypes.POINTER(ctypes.c_uint8)]
    lib.hw_beh_classify_ip.restype = ctypes.c_uint8

    lib.hw_beh_on_flow_event.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_FlowEvtC),
        ctypes.POINTER(_VerdictC),
    ]
    lib.hw_beh_on_flow_event.restype = ctypes.c_int

    lib.hw_beh_eval_beacon.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_uint8,
        ctypes.POINTER(_VerdictC),
    ]
    lib.hw_beh_eval_beacon.restype = ctypes.c_int

    lib.hw_beh_query_exfil.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.POINTER(_VerdictC),
    ]
    lib.hw_beh_query_exfil.restype = ctypes.c_int

    lib.hw_beh_on_shell_frame.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_ShellEvtC),
        ctypes.POINTER(_VerdictC),
    ]
    lib.hw_beh_on_shell_frame.restype = ctypes.c_int

    lib.hw_beh_on_connect_event.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_ConnEvtC),
        ctypes.POINTER(_VerdictC),
    ]
    lib.hw_beh_on_connect_event.restype = ctypes.c_int

    lib.hw_beh_on_l2_event.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_L2EvtC),
        ctypes.POINTER(_VerdictC),
    ]
    lib.hw_beh_on_l2_event.restype = ctypes.c_int

    lib.hw_beh_bench.argtypes = [ctypes.c_uint32, ctypes.POINTER(_BenchResC)]
    lib.hw_beh_bench.restype = ctypes.c_int

    if so_path is None:
        _LIB_CACHE = lib
    return lib


# =========================================================================
# High-Level Python Wrapper
# =========================================================================

class BehaviorEngine:
    """Managed Python interface to HearthWall Pillar D (libhw_behavior.so)."""

    def __init__(
        self,
        cfg_flags: int = int(BehConfig.DEFAULT),
        seed_k0: int = 0x517CC1B727220A95,
        seed_k1: int = 0x9E3779B97F4A7C15,
        so_path: Optional[Path] = None,
    ) -> None:
        self._lib = load_library(so_path)
        self._handle = self._lib.hw_beh_create(
            ctypes.c_uint32(int(cfg_flags)),
            ctypes.c_uint64(seed_k0),
            ctypes.c_uint64(seed_k1),
        )
        if not self._handle:
            raise MemoryError("hw_beh_create returned NULL")

    def close(self) -> None:
        if getattr(self, "_handle", None):
            self._lib.hw_beh_destroy(self._handle)
            self._handle = None

    def __enter__(self) -> "BehaviorEngine":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def reset(self) -> None:
        self._lib.hw_beh_reset(self._handle)

    @property
    def slab_bytes(self) -> int:
        return int(self._lib.hw_beh_slab_size())

    @property
    def beacon_ring_bytes(self) -> int:
        return int(self._lib.hw_beh_beacon_ring_size())

    def stats(self) -> Dict[str, int]:
        st = _StatsC()
        self._lib.hw_beh_get_stats(self._handle, ctypes.byref(st))
        return {name: int(getattr(st, name)) for name, _ in _StatsC._fields_}

    def classify_ip(self, ip: Union[str, bytes]) -> BehScope:
        fam, buf = encode_ip(ip)
        return BehScope(self._lib.hw_beh_classify_ip(fam, buf))

    def on_flow_event(
        self,
        lineage_id: int,
        now_ns: int,
        dst_ip: Union[str, bytes] = "198.51.100.10",
        dst_port: int = 443,
        src_port: int = 50000,
        l4_proto: int = L4_TCP,
        bytes_out: int = 128,
        bytes_in: int = 128,
        pkts_out: int = 1,
        pkts_in: int = 1,
        cap_class: int = CapClass.DEFAULT,
        prov_tier: int = ProvTier.TIER2_USER_TRUSTED,
        taint_mask: int = TaintMask.NONE,
        flags: int = FlowEvtFlag.NONE,
        dst_key: int = 0,
        payload_entropy: float = 0.0,
        quic_pad_ratio: float = 0.0,
    ) -> BehVerdict:
        fam, ip_buf = encode_ip(dst_ip)
        evt = _FlowEvtC(
            lineage_id=lineage_id,
            dst_key=dst_key,
            now_ns=now_ns,
            dst_ip=ip_buf,
            family=fam,
            l4_proto=l4_proto,
            cap_class=int(cap_class),
            prov_tier=int(prov_tier),
            dst_port=dst_port,
            src_port=src_port,
            bytes_out=bytes_out,
            bytes_in=bytes_in,
            pkts_out=pkts_out,
            pkts_in=pkts_in,
            taint_mask=int(taint_mask),
            flags=int(flags),
            payload_entropy=float(payload_entropy),
            quic_pad_ratio=float(quic_pad_ratio),
        )
        verdict = _VerdictC()
        rc = self._lib.hw_beh_on_flow_event(
            self._handle, ctypes.byref(evt), ctypes.byref(verdict)
        )
        if rc != 0:
            raise RuntimeError(f"hw_beh_on_flow_event failed: {rc}")
        return BehVerdict.from_c(verdict)

    def eval_beacon(
        self,
        lineage_id: int,
        dst_key: int = 0,
        is_aggregate: bool = False,
    ) -> Optional[BehVerdict]:
        verdict = _VerdictC()
        rc = self._lib.hw_beh_eval_beacon(
            self._handle,
            ctypes.c_uint64(lineage_id),
            ctypes.c_uint64(dst_key),
            ctypes.c_uint8(1 if is_aggregate else 0),
            ctypes.byref(verdict),
        )
        if rc == 1:
            return None
        if rc != 0:
            raise RuntimeError(f"hw_beh_eval_beacon failed: {rc}")
        return BehVerdict.from_c(verdict)

    def query_exfil(self, lineage_id: int, now_ns: int) -> Optional[BehVerdict]:
        verdict = _VerdictC()
        rc = self._lib.hw_beh_query_exfil(
            self._handle,
            ctypes.c_uint64(lineage_id),
            ctypes.c_uint64(now_ns),
            ctypes.byref(verdict),
        )
        if rc == 1:
            return None
        if rc != 0:
            raise RuntimeError(f"hw_beh_query_exfil failed: {rc}")
        return BehVerdict.from_c(verdict)

    def on_shell_frame(
        self,
        flow_id: int,
        lineage_id: int,
        now_ns: int,
        direction: int,
        payload_len: int,
        dst_port: int = 443,
        l4_proto: int = L4_TCP,
        tcp_flags: int = TCP_PSH | TCP_ACK,
        cap_class: int = CapClass.SCRIPT_CLI,
        prov_tier: int = ProvTier.TIER2_USER_TRUSTED,
        taint_mask: int = TaintMask.NONE,
        flags: int = FlowEvtFlag.NONE,
    ) -> BehVerdict:
        evt = _ShellEvtC(
            flow_id=flow_id,
            lineage_id=lineage_id,
            now_ns=now_ns,
            payload_len=payload_len,
            taint_mask=int(taint_mask),
            flags=int(flags),
            dst_port=dst_port,
            dir=direction,
            l4_proto=l4_proto,
            tcp_flags=tcp_flags,
            cap_class=int(cap_class),
            prov_tier=int(prov_tier),
            pad0=0,
        )
        verdict = _VerdictC()
        rc = self._lib.hw_beh_on_shell_frame(
            self._handle, ctypes.byref(evt), ctypes.byref(verdict)
        )
        if rc != 0:
            raise RuntimeError(f"hw_beh_on_shell_frame failed: {rc}")
        return BehVerdict.from_c(verdict)

    def on_connect_event(
        self,
        lineage_id: int,
        now_ns: int,
        dst_ip: Union[str, bytes],
        dst_port: int,
        src_port: int = 50000,
        l4_proto: int = L4_TCP,
        cap_class: int = CapClass.DEFAULT,
        prov_tier: int = ProvTier.TIER2_USER_TRUSTED,
        taint_mask: int = TaintMask.NONE,
        flags: int = ConnEvtFlag.ESTABLISHED,
    ) -> BehVerdict:
        fam, ip_buf = encode_ip(dst_ip)
        evt = _ConnEvtC(
            lineage_id=lineage_id,
            now_ns=now_ns,
            dst_ip=ip_buf,
            family=fam,
            l4_proto=l4_proto,
            cap_class=int(cap_class),
            prov_tier=int(prov_tier),
            dst_port=dst_port,
            src_port=src_port,
            taint_mask=int(taint_mask),
            flags=int(flags),
        )
        verdict = _VerdictC()
        rc = self._lib.hw_beh_on_connect_event(
            self._handle, ctypes.byref(evt), ctypes.byref(verdict)
        )
        if rc != 0:
            raise RuntimeError(f"hw_beh_on_connect_event failed: {rc}")
        return BehVerdict.from_c(verdict)

    def on_l2_event(
        self,
        iface_id: int,
        evt_type: L2EvtType,
        ip: Union[str, bytes],
        mac: Union[str, bytes],
        now_ns: int,
        flags: int = L2EvtFlag.NONE,
    ) -> BehVerdict:
        fam, ip_buf = encode_ip(ip)
        mac_buf = encode_mac(mac)
        evt = _L2EvtC(
            now_ns=now_ns,
            iface_id=iface_id,
            evt_type=int(evt_type),
            family=fam,
            flags=int(flags),
            pad0=0,
            ip=ip_buf,
            mac=mac_buf,
            pad1=(ctypes.c_uint8 * 2)(0, 0),
        )
        verdict = _VerdictC()
        rc = self._lib.hw_beh_on_l2_event(
            self._handle, ctypes.byref(evt), ctypes.byref(verdict)
        )
        if rc != 0:
            raise RuntimeError(f"hw_beh_on_l2_event failed: {rc}")
        return BehVerdict.from_c(verdict)


def run_benchmark(iters: int = 20000, so_path: Optional[Path] = None) -> Dict[str, Union[int, float]]:
    lib = load_library(so_path)
    res = _BenchResC()
    rc = lib.hw_beh_bench(ctypes.c_uint32(iters), ctypes.byref(res))
    if rc != 0:
        raise RuntimeError(f"hw_beh_bench failed: {rc}")
    return {
        "iters": int(res.iters),
        "slab_bytes": int(res.slab_bytes),
        "slab_mib": round(res.slab_bytes / (1024.0 * 1024.0), 3),
        "beacon_ring_bytes": int(res.beacon_ring_bytes),
        "flow_p50_ns": int(res.flow_p50_ns),
        "flow_p95_ns": int(res.flow_p95_ns),
        "flow_p99_ns": int(res.flow_p99_ns),
        "flow_eps": round(float(res.flow_eps), 1),
        "shell_p50_ns": int(res.shell_p50_ns),
        "shell_p95_ns": int(res.shell_p95_ns),
        "shell_p99_ns": int(res.shell_p99_ns),
        "conn_p50_ns": int(res.conn_p50_ns),
        "conn_p95_ns": int(res.conn_p95_ns),
        "conn_p99_ns": int(res.conn_p99_ns),
        "l2_p50_ns": int(res.l2_p50_ns),
        "l2_p95_ns": int(res.l2_p95_ns),
        "l2_p99_ns": int(res.l2_p99_ns),
        "eval_p50_ns": int(res.eval_p50_ns),
        "eval_p95_ns": int(res.eval_p95_ns),
        "eval_p99_ns": int(res.eval_p99_ns),
    }


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthWall Pillar D (hw_apt_behavior) build, classify & benchmark CLI"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build", help="Compile libhw_behavior.so")
    p_build.add_argument("--force", action="store_true")
    p_build.add_argument("--sanitizers", action="store_true")

    p_bench = sub.add_parser("bench", help="Run native C11 benchmark")
    p_bench.add_argument("--iters", type=int, default=20000)

    p_cls = sub.add_parser("classify", help="Classify an IPv4/IPv6 address scope")
    p_cls.add_argument("ip")

    sub.add_parser("info", help="Print compiled ABI slab & ring sizes")

    args = parser.parse_args(argv)

    if args.cmd == "build":
        so = compile_library(force=args.force, sanitizers=args.sanitizers)
        print(json.dumps({"compiled": str(so), "sanitizers": args.sanitizers}, indent=2))
        return 0

    if args.cmd == "bench":
        print(json.dumps(run_benchmark(iters=args.iters), indent=2))
        return 0

    if args.cmd == "classify":
        with BehaviorEngine() as eng:
            sc = eng.classify_ip(args.ip)
            print(json.dumps({"ip": args.ip, "scope": sc.name, "scope_id": int(sc)}, indent=2))
        return 0

    if args.cmd == "info":
        with BehaviorEngine() as eng:
            print(
                json.dumps(
                    {
                        "library": str(SO_PATH),
                        "slab_bytes": eng.slab_bytes,
                        "slab_mib": round(eng.slab_bytes / (1024.0 * 1024.0), 3),
                        "beacon_ring_bytes": eng.beacon_ring_bytes,
                    },
                    indent=2,
                )
            )
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
