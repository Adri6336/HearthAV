#!/usr/bin/env python3
"""
HearthWall Pillar A — ctypes Wrapper, Build Helper, Wire Packet Builders & CLI
for libhw_stateful.so (C11 Stateful Packet & Anti-Desync Engine, H1 & H2).
"""

from __future__ import annotations

import argparse
import ctypes
import dataclasses
import enum
import ipaddress
import os
import secrets
import socket
import struct
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

BLUE_DIR = Path(__file__).resolve().parent
C_SRC_PATH = BLUE_DIR / "hw_stateful_core.c"
C_HDR_PATH = BLUE_DIR / "hw_stateful_core.h"
SO_PATH = BLUE_DIR / "libhw_stateful.so"


class Dir(enum.IntEnum):
    INGRESS = 0
    EGRESS = 1
    FLAG_ETHERNET = 0x80


class Prio(enum.IntEnum):
    SYN_UNVERIFIED = 0
    NEW_UDP = 1
    ESTABLISHED = 2
    PINNED = 3


class TcpState(enum.IntEnum):
    CLOSED = 0
    LISTEN = 1
    SYN_SENT = 2
    SYN_RECV = 3
    ESTABLISHED = 4
    FIN_WAIT_1 = 5
    FIN_WAIT_2 = 6
    CLOSE_WAIT = 7
    CLOSING = 8
    LAST_ACK = 9
    TIME_WAIT = 10


class Action(enum.IntEnum):
    PASS = 0
    DROP = 1
    SYN_COOKIE_CHALLENGE = 2


class VFlag(enum.IntFlag):
    REASSEMBLED = 1 << 0
    FRAG_INCOMPLETE = 1 << 1
    BENIGN_RETRANS = 1 << 2
    SYNCOOKIE_MODE = 1 << 3
    IPV4_MAPPED_V6 = 1 << 4
    PINNED = 1 << 5


class Config(enum.IntFlag):
    STRICT_IP_CSUM = 1 << 0
    STRICT_L4_CSUM = 1 << 1
    DROP_ATOMIC_FRAG = 1 << 2
    FORCE_SYNCOOKIE = 1 << 3
    DROP_V4MAPPED_V6 = 1 << 4
    DEFAULT = STRICT_IP_CSUM | STRICT_L4_CSUM | DROP_ATOMIC_FRAG | DROP_V4MAPPED_V6


class Reason(enum.IntEnum):
    OK = 0
    BENIGN_RETRANS = 1
    FRAG_BUFFERED = 2
    SYNCOOKIE_CHALLENGE = 3
    SYNCOOKIE_PROMOTED = 4

    IP_TRUNCATED = 100
    IP_BAD_VERSION = 101
    IP_BAD_IHL = 102
    IP_BAD_LEN = 103
    IP_BAD_CHECKSUM = 104
    IP_BAD_TTL = 105
    FRAG_TINY = 110
    FRAG_OVERLAP = 111
    FRAG_TOO_MANY = 112
    FRAG_OVERSIZE = 113
    FRAG_MALFORMED = 114
    FRAG_POISONED = 115
    FRAG_TABLE_FULL = 116
    IPV6_RH0 = 120
    IPV6_EXT_TOO_DEEP = 121
    IPV6_EXT_LOOP = 122
    IPV6_EXT_ORDER = 123
    IPV6_EXT_MALFORMED = 124
    IPV6_ATOMIC_FRAG = 125
    IPV6_PAD_ABUSE = 126
    IPV6_V4MAPPED = 127

    TCP_BAD_OFFSET = 200
    TCP_BAD_PORT = 201
    TCP_BAD_CHECKSUM = 202
    TCP_BAD_FLAGS = 203
    TCP_BAD_OPTIONS = 204
    TCP_SYN_DATA = 205
    TCP_NO_STATE = 206
    TCP_STATE_VIOLATION = 207
    TCP_BAD_ACK = 208
    TCP_OUT_OF_WINDOW = 209
    TCP_PAWS_FAIL = 210
    RFC5961_RST_INJECT = 211
    RFC5961_SYN_INJECT = 212
    TCP_OVERLAP_CONFLICT = 213
    TTL_CHAFF = 214
    TCP_MD5_CHAFF = 215
    TCP_ZWP_ABUSE = 216
    TCP_DESYNC = 217
    SYNCOOKIE_INVALID = 218

    UDP_BAD_LEN = 300
    UDP_BAD_PORT = 301
    UDP_BAD_CHECKSUM = 302
    ICMP_BAD_LEN = 310
    ICMP_BAD_CHECKSUM = 311
    ICMP_REDIRECT = 312
    ICMP_OVERSIZED = 313
    ICMP_UNSOLICITED_ERR = 314
    ICMP_INVALID = 315
    TABLE_PRESSURE = 320


class _HwVerdictC(ctypes.Structure):
    _fields_ = [
        ("action", ctypes.c_uint8),
        ("tcp_state", ctypes.c_uint8),
        ("prio_tier", ctypes.c_uint8),
        ("vflags", ctypes.c_uint8),
        ("reason", ctypes.c_uint16),
        ("reserved", ctypes.c_uint16),
        ("cookie_seq", ctypes.c_uint32),
        ("flow_idx", ctypes.c_uint32),
        ("flow_hash", ctypes.c_uint64),
    ]


class _HwStatsC(ctypes.Structure):
    _fields_ = [
        ("pkts_total", ctypes.c_uint64),
        ("pkts_passed", ctypes.c_uint64),
        ("pkts_dropped", ctypes.c_uint64),
        ("pkts_syn_cookie_challenge", ctypes.c_uint64),
        ("flows_active", ctypes.c_uint64),
        ("flows_created", ctypes.c_uint64),
        ("flows_evicted_low_prio", ctypes.c_uint64),
        ("flows_evicted_high_prio", ctypes.c_uint64),
        ("flows_pinned_active", ctypes.c_uint64),
        ("syn_unverified_active", ctypes.c_uint64),
        ("syncookies_issued", ctypes.c_uint64),
        ("syncookies_validated", ctypes.c_uint64),
        ("syncookies_rejected", ctypes.c_uint64),
        ("frags_received", ctypes.c_uint64),
        ("frags_reassembled", ctypes.c_uint64),
        ("frags_dropped_overlap", ctypes.c_uint64),
        ("frags_dropped_tiny", ctypes.c_uint64),
        ("frags_dropped_other", ctypes.c_uint64),
        ("ipv6_ext_dropped", ctypes.c_uint64),
        ("tcp_bad_checksum", ctypes.c_uint64),
        ("tcp_bad_flags", ctypes.c_uint64),
        ("tcp_overlap_conflicts", ctypes.c_uint64),
        ("tcp_benign_retrans", ctypes.c_uint64),
        ("tcp_rfc5961_rst_blocked", ctypes.c_uint64),
        ("tcp_paws_failed", ctypes.c_uint64),
        ("tcp_ttl_chaff", ctypes.c_uint64),
        ("tcp_md5_chaff", ctypes.c_uint64),
        ("table_pressure_drops", ctypes.c_uint64),
        ("slab_bytes", ctypes.c_uint64),
    ]


@dataclasses.dataclass(frozen=True)
class Verdict:
    action: Action
    tcp_state: TcpState
    prio_tier: Prio
    vflags: VFlag
    reason: Reason
    cookie_seq: int
    flow_idx: int
    flow_hash: int

    @property
    def passed(self) -> bool:
        return self.action == Action.PASS

    @property
    def dropped(self) -> bool:
        return self.action == Action.DROP

    @property
    def is_syn_cookie(self) -> bool:
        return self.action == Action.SYN_COOKIE_CHALLENGE


@dataclasses.dataclass(frozen=True)
class BenchResult:
    count: int
    mpps: float
    p50_ns: int
    p95_ns: int
    p99_ns: int


def build_shared_lib(force: bool = False, out_path: Path = SO_PATH) -> Path:
    """Compile hw_stateful_core.c into libhw_stateful.so with strict C11 flags."""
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


def load_library(force_rebuild: bool = False) -> ctypes.CDLL:
    global _LIB_CACHE
    if _LIB_CACHE is not None and not force_rebuild:
        return _LIB_CACHE

    so = build_shared_lib(force=force_rebuild)
    lib = ctypes.CDLL(str(so))

    lib.hw_engine_create.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
    lib.hw_engine_create.restype = ctypes.c_void_p

    lib.hw_engine_destroy.argtypes = [ctypes.c_void_p]
    lib.hw_engine_destroy.restype = None

    lib.hw_engine_set_config.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    lib.hw_engine_set_config.restype = None

    lib.hw_process_packet.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint8,
        ctypes.c_uint8,
    ]
    lib.hw_process_packet.restype = _HwVerdictC

    lib.hw_engine_stats.argtypes = [ctypes.c_void_p, ctypes.POINTER(_HwStatsC)]
    lib.hw_engine_stats.restype = None

    lib.hw_engine_slab_bytes.argtypes = []
    lib.hw_engine_slab_bytes.restype = ctypes.c_size_t

    lib.hw_flow_entry_bytes.argtypes = []
    lib.hw_flow_entry_bytes.restype = ctypes.c_size_t

    lib.hw_bench_batch.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.hw_bench_batch.restype = ctypes.c_double

    lib.hw_siphash24.argtypes = [
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.c_char_p,
        ctypes.c_size_t,
    ]
    lib.hw_siphash24.restype = ctypes.c_uint64

    lib.hw_action_name.argtypes = [ctypes.c_uint8]
    lib.hw_action_name.restype = ctypes.c_char_p

    lib.hw_reason_name.argtypes = [ctypes.c_uint16]
    lib.hw_reason_name.restype = ctypes.c_char_p

    _LIB_CACHE = lib
    return lib


class HearthWallPacketEngine:
    """High-level Python interface to the compiled C11 stateful packet engine."""

    def __init__(
        self,
        seed_lo: Optional[int] = None,
        seed_hi: Optional[int] = None,
        config: Config = Config.DEFAULT,
    ) -> None:
        self._lib = load_library()
        if seed_lo is None:
            seed_lo = secrets.randbits(64)
        if seed_hi is None:
            seed_hi = secrets.randbits(64)
        self.seed_lo = seed_lo
        self.seed_hi = seed_hi
        self._ptr = self._lib.hw_engine_create(seed_lo, seed_hi)
        if not self._ptr:
            raise MemoryError("hw_engine_create() failed to allocate fixed slab")
        if config != Config.DEFAULT:
            self.set_config(config)

    def close(self) -> None:
        if getattr(self, "_ptr", None):
            self._lib.hw_engine_destroy(self._ptr)
            self._ptr = None

    def __del__(self) -> None:
        self.close()

    def __enter__(self) -> "HearthWallPacketEngine":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def set_config(self, config: int) -> None:
        self._lib.hw_engine_set_config(self._ptr, int(config))

    def process_packet(
        self,
        pkt: bytes,
        now_ns: int = 1_000_000_000,
        direction: int = Dir.INGRESS,
        pin_priority: int = Prio.SYN_UNVERIFIED,
    ) -> Verdict:
        raw = self._lib.hw_process_packet(
            self._ptr,
            pkt,
            len(pkt),
            int(now_ns),
            int(direction),
            int(pin_priority),
        )
        return Verdict(
            action=Action(raw.action),
            tcp_state=TcpState(raw.tcp_state),
            prio_tier=Prio(raw.prio_tier),
            vflags=VFlag(raw.vflags),
            reason=Reason(raw.reason),
            cookie_seq=raw.cookie_seq,
            flow_idx=raw.flow_idx,
            flow_hash=raw.flow_hash,
        )

    def stats(self) -> Dict[str, int]:
        st = _HwStatsC()
        self._lib.hw_engine_stats(self._ptr, ctypes.byref(st))
        return {name: int(getattr(st, name)) for name, _ in _HwStatsC._fields_}

    def bench_batch(
        self,
        packets: Sequence[bytes],
        dirs: Optional[Sequence[int]] = None,
    ) -> BenchResult:
        count = len(packets)
        if count == 0:
            return BenchResult(0, 0.0, 0, 0, 0)
        if dirs is None:
            dirs = [Dir.INGRESS] * count
        if len(dirs) != count:
            raise ValueError("dirs length must match packets length")

        offsets_arr = (ctypes.c_uint32 * count)()
        lens_arr = (ctypes.c_uint32 * count)()
        dirs_arr = (ctypes.c_uint8 * count)()

        chunks: List[bytes] = []
        off = 0
        for i, p in enumerate(packets):
            offsets_arr[i] = off
            lens_arr[i] = len(p)
            dirs_arr[i] = int(dirs[i])
            chunks.append(p)
            off += len(p)
        flat = b"".join(chunks)

        p50 = ctypes.c_uint64(0)
        p95 = ctypes.c_uint64(0)
        p99 = ctypes.c_uint64(0)
        mpps = self._lib.hw_bench_batch(
            self._ptr,
            flat,
            offsets_arr,
            lens_arr,
            dirs_arr,
            count,
            ctypes.byref(p50),
            ctypes.byref(p95),
            ctypes.byref(p99),
        )
        return BenchResult(
            count=count,
            mpps=float(mpps),
            p50_ns=int(p50.value),
            p95_ns=int(p95.value),
            p99_ns=int(p99.value),
        )

    @staticmethod
    def slab_bytes() -> int:
        return int(load_library().hw_engine_slab_bytes())

    @staticmethod
    def flow_entry_bytes() -> int:
        return int(load_library().hw_flow_entry_bytes())

    @staticmethod
    def siphash24(k0: int, k1: int, data: bytes) -> int:
        return int(load_library().hw_siphash24(k0, k1, data, len(data)))


# =============================================================================
# RFC-Strict Wire Packet Construction Helpers (Zero External Dependencies)
# =============================================================================

TH_FIN = 0x01
TH_SYN = 0x02
TH_RST = 0x04
TH_PSH = 0x08
TH_ACK = 0x10
TH_URG = 0x20


def inet_checksum(data: bytes) -> int:
    if len(data) & 1:
        data = data + b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _l4_pseudo_checksum(
    src_bytes: bytes, dst_bytes: bytes, proto: int, l4_bytes: bytes
) -> int:
    if len(src_bytes) == 4:
        pseudo = src_bytes + dst_bytes + struct.pack("!BBH", 0, proto, len(l4_bytes))
    else:
        pseudo = src_bytes + dst_bytes + struct.pack("!IHBB", len(l4_bytes), 0, 0, proto)
    return inet_checksum(pseudo + l4_bytes)


def build_tcp_options(
    mss: Optional[int] = None,
    wscale: Optional[int] = None,
    sack_perm: bool = False,
    ts: Optional[Tuple[int, int]] = None,
    md5_sig: Optional[bytes] = None,
    tfo_cookie: Optional[bytes] = None,
) -> bytes:
    opts = bytearray()
    if mss is not None:
        opts += struct.pack("!BBH", 2, 4, mss)
    if sack_perm:
        opts += struct.pack("!BB", 4, 2)
    if ts is not None:
        opts += struct.pack("!BBII", 8, 10, ts[0] & 0xFFFFFFFF, ts[1] & 0xFFFFFFFF)
    if wscale is not None:
        opts += struct.pack("!BBB", 3, 3, wscale & 0xFF)
    if md5_sig is not None:
        sig = (md5_sig + b"\x00" * 16)[:16]
        opts += struct.pack("!BB", 19, 18) + sig
    if tfo_cookie is not None:
        opts += struct.pack("!BB", 34, 2 + len(tfo_cookie)) + tfo_cookie
    while len(opts) % 4 != 0:
        opts.append(1)  # NOP padding
    return bytes(opts)


def build_ipv4_packet(
    src_ip: str,
    dst_ip: str,
    proto: int,
    payload: bytes,
    ttl: int = 64,
    ip_id: int = 0x1234,
    df: bool = True,
    mf: bool = False,
    frag_off_bytes: int = 0,
    bad_ip_csum: bool = False,
    ip_options: bytes = b"",
) -> bytes:
    src_b = socket.inet_aton(src_ip)
    dst_b = socket.inet_aton(dst_ip)
    if len(ip_options) % 4 != 0:
        ip_options = ip_options + b"\x00" * (4 - (len(ip_options) % 4))
    ihl = 5 + len(ip_options) // 4
    total_len = ihl * 4 + len(payload)
    flags_frag = (0x4000 if df else 0) | (0x2000 if mf else 0) | ((frag_off_bytes // 8) & 0x1FFF)
    hdr_zero = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | ihl,
        0,
        total_len,
        ip_id & 0xFFFF,
        flags_frag,
        ttl & 0xFF,
        proto & 0xFF,
        0,
        src_b,
        dst_b,
    ) + ip_options
    csum = inet_checksum(hdr_zero)
    if bad_ip_csum:
        csum ^= 0xFFFF
    hdr = hdr_zero[:10] + struct.pack("!H", csum) + hdr_zero[12:]
    return hdr + payload


def build_ipv6_packet(
    src_ip: str,
    dst_ip: str,
    next_hdr: int,
    payload: bytes,
    hop_limit: int = 64,
    ext_headers: Sequence[Tuple[int, bytes]] = (),
) -> bytes:
    src_b = ipaddress.IPv6Address(src_ip).packed
    dst_b = ipaddress.IPv6Address(dst_ip).packed

    chain = bytearray()
    if ext_headers:
        first_nh = ext_headers[0][0]
        for idx, (_eh_type, eh_body) in enumerate(ext_headers):
            nxt = ext_headers[idx + 1][0] if idx + 1 < len(ext_headers) else next_hdr
            chain += bytes([nxt]) + eh_body[1:]
        top_nh = first_nh
    else:
        top_nh = next_hdr

    full_pay = bytes(chain) + payload
    hdr = struct.pack("!IHBB", 6 << 28, len(full_pay), top_nh & 0xFF, hop_limit & 0xFF) + src_b + dst_b
    return hdr + full_pay


def build_tcp_segment(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    window: int = 65535,
    payload: bytes = b"",
    options: bytes = b"",
    bad_tcp_csum: bool = False,
) -> bytes:
    if len(options) % 4 != 0:
        options = options + b"\x01" * (4 - (len(options) % 4))
    doff = 5 + len(options) // 4
    tcp_zero = (
        struct.pack(
            "!HHIIBBHHH",
            sport & 0xFFFF,
            dport & 0xFFFF,
            seq & 0xFFFFFFFF,
            ack & 0xFFFFFFFF,
            (doff << 4) & 0xFF,
            flags & 0xFF,
            window & 0xFFFF,
            0,
            0,
        )
        + options
        + payload
    )
    addr_src = ipaddress.ip_address(src_ip).packed
    addr_dst = ipaddress.ip_address(dst_ip).packed
    csum = _l4_pseudo_checksum(addr_src, addr_dst, 6, tcp_zero)
    if bad_tcp_csum:
        csum ^= 0x00FF
    return tcp_zero[:16] + struct.pack("!H", csum) + tcp_zero[18:]


def build_ipv4_tcp(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    window: int = 65535,
    payload: bytes = b"",
    options: bytes = b"",
    ttl: int = 64,
    bad_tcp_csum: bool = False,
    bad_ip_csum: bool = False,
) -> bytes:
    seg = build_tcp_segment(
        src_ip, dst_ip, sport, dport, seq, ack, flags, window, payload, options, bad_tcp_csum
    )
    return build_ipv4_packet(src_ip, dst_ip, 6, seg, ttl=ttl, bad_ip_csum=bad_ip_csum)


def build_ipv6_tcp(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    window: int = 65535,
    payload: bytes = b"",
    options: bytes = b"",
    hop_limit: int = 64,
    bad_tcp_csum: bool = False,
    ext_headers: Sequence[Tuple[int, bytes]] = (),
) -> bytes:
    seg = build_tcp_segment(
        src_ip, dst_ip, sport, dport, seq, ack, flags, window, payload, options, bad_tcp_csum
    )
    return build_ipv6_packet(src_ip, dst_ip, 6, seg, hop_limit=hop_limit, ext_headers=ext_headers)


def build_udp_datagram(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes = b"",
    bad_udp_csum: bool = False,
    zero_csum: bool = False,
) -> bytes:
    ulen = 8 + len(payload)
    udp_zero = struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF, ulen, 0) + payload
    if zero_csum:
        csum = 0
    else:
        addr_src = ipaddress.ip_address(src_ip).packed
        addr_dst = ipaddress.ip_address(dst_ip).packed
        csum = _l4_pseudo_checksum(addr_src, addr_dst, 17, udp_zero)
        if csum == 0:
            csum = 0xFFFF
        if bad_udp_csum:
            csum ^= 0x00FF
    return struct.pack("!HHHH", sport & 0xFFFF, dport & 0xFFFF, ulen, csum) + payload


def build_ipv4_udp(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes = b"",
    ttl: int = 64,
    bad_udp_csum: bool = False,
    zero_csum: bool = False,
) -> bytes:
    dgram = build_udp_datagram(src_ip, dst_ip, sport, dport, payload, bad_udp_csum, zero_csum)
    return build_ipv4_packet(src_ip, dst_ip, 17, dgram, ttl=ttl)


def build_ipv6_udp(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes = b"",
    hop_limit: int = 64,
    bad_udp_csum: bool = False,
    zero_csum: bool = False,
    ext_headers: Sequence[Tuple[int, bytes]] = (),
) -> bytes:
    dgram = build_udp_datagram(src_ip, dst_ip, sport, dport, payload, bad_udp_csum, zero_csum)
    return build_ipv6_packet(src_ip, dst_ip, 17, dgram, hop_limit=hop_limit, ext_headers=ext_headers)


def build_icmpv4(
    src_ip: str,
    dst_ip: str,
    icmp_type: int,
    code: int = 0,
    rest: bytes = b"\x00\x00\x00\x00",
    payload: bytes = b"",
    ttl: int = 64,
    bad_csum: bool = False,
) -> bytes:
    body = struct.pack("!BBH", icmp_type, code, 0) + rest[:4].ljust(4, b"\x00") + payload
    csum = inet_checksum(body)
    if bad_csum:
        csum ^= 0x00FF
    icmp = body[:2] + struct.pack("!H", csum) + body[4:]
    return build_ipv4_packet(src_ip, dst_ip, 1, icmp, ttl=ttl)


def build_icmpv6(
    src_ip: str,
    dst_ip: str,
    icmp_type: int,
    code: int = 0,
    rest: bytes = b"\x00\x00\x00\x00",
    payload: bytes = b"",
    hop_limit: int = 64,
    bad_csum: bool = False,
) -> bytes:
    body = struct.pack("!BBH", icmp_type, code, 0) + rest[:4].ljust(4, b"\x00") + payload
    addr_src = ipaddress.IPv6Address(src_ip).packed
    addr_dst = ipaddress.IPv6Address(dst_ip).packed
    csum = _l4_pseudo_checksum(addr_src, addr_dst, 58, body)
    if bad_csum:
        csum ^= 0x00FF
    icmp = body[:2] + struct.pack("!H", csum) + body[4:]
    return build_ipv6_packet(src_ip, dst_ip, 58, icmp, hop_limit=hop_limit)


def _run_cli_bench(count: int) -> None:
    with HearthWallPacketEngine(seed_lo=0x1122334455667788, seed_hi=0x99AABBCCDDEEFF00) as eng:
        # Establish 64 flows first, then stream established packets for steady-state fast-path Mpps
        pkts: List[bytes] = []
        dirs: List[int] = []
        n_flows = 64
        seqs = [1000] * n_flows
        acks = [5000] * n_flows

        t = 1_000_000_000
        for i in range(n_flows):
            cip = f"10.0.{i // 256}.{i % 256 + 1}"
            sip = "198.51.100.10"
            cp = 20000 + i
            sp = 443
            eng.process_packet(build_ipv4_tcp(cip, sip, cp, sp, seqs[i], 0, TH_SYN), t, Dir.EGRESS)
            eng.process_packet(build_ipv4_tcp(sip, cip, sp, cp, acks[i], seqs[i] + 1, TH_SYN | TH_ACK), t + 100, Dir.INGRESS)
            eng.process_packet(build_ipv4_tcp(cip, sip, cp, sp, seqs[i] + 1, acks[i] + 1, TH_ACK), t + 200, Dir.EGRESS)
            seqs[i] += 1
            acks[i] += 1

        payload = b"A" * 32
        for k in range(count):
            i = k & (n_flows - 1)
            cip = f"10.0.{i // 256}.{i % 256 + 1}"
            sip = "198.51.100.10"
            cp = 20000 + i
            sp = 443
            if (k & 1) == 0:
                pkts.append(build_ipv4_tcp(cip, sip, cp, sp, seqs[i], acks[i], TH_ACK | TH_PSH, payload=payload))
                dirs.append(Dir.EGRESS)
                seqs[i] += len(payload)
            else:
                pkts.append(build_ipv4_tcp(sip, cip, sp, cp, acks[i], seqs[i], TH_ACK))
                dirs.append(Dir.INGRESS)

        res = eng.bench_batch(pkts, dirs)
        st = eng.stats()
        print(
            f"[HearthWall C11 Bench] count={res.count} | throughput={res.mpps:.3f} Mpps | "
            f"p50={res.p50_ns} ns | p95={res.p95_ns} ns | p99={res.p99_ns} ns | "
            f"passed={st['pkts_passed']} dropped={st['pkts_dropped']} | "
            f"slab={st['slab_bytes'] / (1024 * 1024):.2f} MiB"
        )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="HearthWall Pillar A C11 Stateful Packet Engine CLI")
    parser.add_argument("--build", action="store_true", help="Force rebuild libhw_stateful.so")
    parser.add_argument("--info", action="store_true", help="Print fixed-slab ABI sizes")
    parser.add_argument("--bench", type=int, metavar="N", help="Run native C11 batch benchmark on N packets")
    args = parser.parse_args(argv)

    if args.build:
        so = build_shared_lib(force=True)
        print(f"Built {so}")
    if args.info:
        slab = HearthWallPacketEngine.slab_bytes()
        entry = HearthWallPacketEngine.flow_entry_bytes()
        print(f"hw_engine_slab_bytes = {slab} ({slab / (1024 * 1024):.3f} MiB <= 16.000 MiB)")
        print(f"hw_flow_entry_bytes  = {entry} bytes (<= 192 bytes)")
    if args.bench:
        _run_cli_bench(args.bench)
    if not (args.build or args.info or args.bench):
        parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
