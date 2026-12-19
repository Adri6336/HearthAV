#!/usr/bin/env python3
"""
HearthWall Pillar C — ctypes Wrapper, Build Helper, Wire Builders & CLI
for libhw_proto.so (Zero-Decryption Protocol Coherence & Cryptographic DPI Engine, H5 & H6).
"""

from __future__ import annotations

import argparse
import ctypes
import dataclasses
import enum
import ipaddress
import json
import os
import secrets
import struct
import subprocess
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

BLUE_DIR = Path(__file__).resolve().parent
C_SRC_PATH = BLUE_DIR / "hw_proto_dpi.c"
C_HDR_PATH = BLUE_DIR / "hw_proto_dpi.h"
SO_PATH = BLUE_DIR / "libhw_proto.so"

QUIC_VERSION_1 = 0x00000001
QUIC_VERSION_2 = 0x6B3343CF

AF_INET_HW = 2
AF_INET6_HW = 10
L4_TCP = 6
L4_UDP = 17


class Dir(enum.IntEnum):
    C2S = 0
    S2C = 1


class BinProfile(enum.IntEnum):
    GENERIC = 0
    FIREFOX = 1
    CHROME = 2
    CURL = 3
    APT = 4
    PYTHON = 5
    SSH = 6
    RESOLVER = 7
    VPN = 8
    GAME_P2P = 9
    CONTAINER = 10
    UNTRUSTED = 11


class ProtoConfig(enum.IntFlag):
    ALLOW_BROWSER_DOH = 1 << 0
    ENFORCE_DNS_BINDING = 1 << 1
    ENFORCE_STACK_COH = 1 << 2
    ENFORCE_DOH_DOT_DOQ = 1 << 3
    STRICT_NONBROWSER_ECH = 1 << 4
    DEFAULT = (
        ALLOW_BROWSER_DOH
        | ENFORCE_DNS_BINDING
        | ENFORCE_STACK_COH
        | ENFORCE_DOH_DOT_DOQ
    )


class ProtoAction(enum.IntEnum):
    PASS = 0
    ALERT = 1
    BLOCK = 2
    NEED_MORE = 3


class ProtoKind(enum.IntEnum):
    NONE = 0
    TLS = 1
    QUIC_V1 = 2
    QUIC_V2 = 3
    DNS = 4
    SSH = 5
    HTTP = 6
    RAW = 7


class ProtoReason(enum.IntEnum):
    OK = 0
    NEED_MORE = 1

    TLS_MALFORMED = 100
    TLS_STACK_DISSONANCE = 101
    UNAUTH_ECH = 102
    QUIC_MALFORMED = 110
    QUIC_AUTH_FAIL = 111
    DOQ_BYPASS = 112

    DNS_MALFORMED = 200
    DNS_BYPASS_BARE_IP = 201
    SNI_DNS_MISMATCH = 202
    DNS_TUNNEL = 203
    DNS_DGA_NXDOMAIN = 204
    DOT_DOQ_BYPASS = 205
    DOH_BYPASS = 206

    PROTO_PORT_MISMATCH = 300
    SSH_STACK_DISSONANCE = 301
    SSH_MALFORMED = 302


class ProtoFlag(enum.IntFlag):
    GREASE_PRESENT = 1 << 0
    ECH_PRESENT = 1 << 1
    DNS_MATCHED = 1 << 2
    DNS_CNAME_MATCH = 1 << 3
    DNS_EXEMPT_IP = 1 << 4
    DNS_EXEMPT_BIN = 1 << 5
    DNS_BENIGN_EXEMPT = 1 << 6
    QUIC_COALESCED = 1 << 7
    QUIC_PADDING_HIGH = 1 << 8
    CLEARTEXT_SHELL = 1 << 9
    SERVER_HELLO = 1 << 10
    JA4_PIN_MISMATCH = 1 << 11
    DOH_ENDPOINT = 1 << 12
    DOQ_ALPN = 1 << 13
    SSH_KEX_PARSED = 1 << 14


# =========================================================================
# ctypes C Structure Definitions (exact ABI match to hw_proto_dpi.h)
# =========================================================================


class CFlowCtx(ctypes.Structure):
    _fields_ = [
        ("flow_id", ctypes.c_uint64),
        ("proc_id", ctypes.c_uint64),
        ("now_ns", ctypes.c_uint64),
        ("dst_ip", ctypes.c_uint8 * 16),
        ("family", ctypes.c_uint8),
        ("l4_proto", ctypes.c_uint8),
        ("dir", ctypes.c_uint8),
        ("bin_profile", ctypes.c_uint8),
        ("src_port", ctypes.c_uint16),
        ("dst_port", ctypes.c_uint16),
    ]


class CVerdict(ctypes.Structure):
    _fields_ = [
        ("action", ctypes.c_uint8),
        ("proto_detected", ctypes.c_uint8),
        ("reason", ctypes.c_uint16),
        ("flags", ctypes.c_uint32),
        ("tls_version", ctypes.c_uint16),
        ("cipher_count", ctypes.c_uint16),
        ("ext_count", ctypes.c_uint16),
        ("dns_qtype", ctypes.c_uint16),
        ("dns_rcode", ctypes.c_uint8),
        ("dns_answer_count", ctypes.c_uint8),
        ("quic_pn_len", ctypes.c_uint8),
        ("pad0", ctypes.c_uint8),
        ("quic_version", ctypes.c_uint32),
        ("quic_pn", ctypes.c_uint32),
        ("dns_entropy", ctypes.c_float),
        ("dns_tunnel_score", ctypes.c_float),
        ("dns_unique_subs", ctypes.c_uint32),
        ("dns_nxdomain_count", ctypes.c_uint32),
        ("ja4", ctypes.c_char * 48),
        ("sni", ctypes.c_char * 256),
        ("alpn", ctypes.c_char * 32),
        ("hassh", ctypes.c_char * 40),
        ("ssh_banner", ctypes.c_char * 96),
    ]


class CQuicInitialOut(ctypes.Structure):
    _fields_ = [
        ("version", ctypes.c_uint32),
        ("pn", ctypes.c_uint32),
        ("pn_len", ctypes.c_uint8),
        ("dcid_len", ctypes.c_uint8),
        ("scid_len", ctypes.c_uint8),
        ("unprotected_first", ctypes.c_uint8),
        ("dcid", ctypes.c_uint8 * 20),
        ("scid", ctypes.c_uint8 * 20),
        ("pkt_consumed", ctypes.c_uint32),
        ("plaintext_len", ctypes.c_uint32),
        ("padding_bytes", ctypes.c_uint32),
        ("crypto_offset", ctypes.c_uint32),
        ("crypto_len", ctypes.c_uint32),
        ("plaintext", ctypes.c_uint8 * 2048),
    ]


class CStats(ctypes.Structure):
    _fields_ = [
        ("tcp_chunks_total", ctypes.c_uint64),
        ("tls_client_hellos", ctypes.c_uint64),
        ("tls_server_hellos", ctypes.c_uint64),
        ("tls_stack_dissonance", ctypes.c_uint64),
        ("quic_initials_ok", ctypes.c_uint64),
        ("quic_initials_auth_fail", ctypes.c_uint64),
        ("quic_v1_ok", ctypes.c_uint64),
        ("quic_v2_ok", ctypes.c_uint64),
        ("dns_msgs_total", ctypes.c_uint64),
        ("dns_malformed", ctypes.c_uint64),
        ("dns_rrset_bindings", ctypes.c_uint64),
        ("dns_tunnels_flagged", ctypes.c_uint64),
        ("dns_bare_ip_flagged", ctypes.c_uint64),
        ("sni_dns_mismatches", ctypes.c_uint64),
        ("doh_dot_doq_blocked", ctypes.c_uint64),
        ("ssh_kex_parsed", ctypes.c_uint64),
        ("ssh_dissonance", ctypes.c_uint64),
        ("proto_port_mismatches", ctypes.c_uint64),
        ("slab_bytes", ctypes.c_uint64),
    ]


class CBenchRes(ctypes.Structure):
    _fields_ = [
        ("iters", ctypes.c_uint32),
        ("pad0", ctypes.c_uint32),
        ("slab_bytes", ctypes.c_uint64),
        ("tls_p50_ns", ctypes.c_uint64),
        ("tls_p95_ns", ctypes.c_uint64),
        ("tls_p99_ns", ctypes.c_uint64),
        ("dns_p50_ns", ctypes.c_uint64),
        ("dns_p95_ns", ctypes.c_uint64),
        ("dns_p99_ns", ctypes.c_uint64),
        ("quic_v1_p50_ns", ctypes.c_uint64),
        ("quic_v1_p95_ns", ctypes.c_uint64),
        ("quic_v1_p99_ns", ctypes.c_uint64),
        ("quic_v2_p50_ns", ctypes.c_uint64),
        ("quic_v2_p95_ns", ctypes.c_uint64),
        ("quic_v2_p99_ns", ctypes.c_uint64),
    ]


@dataclasses.dataclass
class ProtoVerdict:
    action: ProtoAction
    proto_detected: ProtoKind
    reason: ProtoReason
    flags: ProtoFlag
    tls_version: int
    cipher_count: int
    ext_count: int
    dns_qtype: int
    dns_rcode: int
    dns_answer_count: int
    quic_pn_len: int
    quic_version: int
    quic_pn: int
    dns_entropy: float
    dns_tunnel_score: float
    dns_unique_subs: int
    dns_nxdomain_count: int
    ja4: str
    sni: str
    alpn: str
    hassh: str
    ssh_banner: str

    @classmethod
    def from_c(cls, cv: CVerdict) -> "ProtoVerdict":
        return cls(
            action=ProtoAction(cv.action),
            proto_detected=ProtoKind(cv.proto_detected),
            reason=ProtoReason(cv.reason),
            flags=ProtoFlag(cv.flags),
            tls_version=int(cv.tls_version),
            cipher_count=int(cv.cipher_count),
            ext_count=int(cv.ext_count),
            dns_qtype=int(cv.dns_qtype),
            dns_rcode=int(cv.dns_rcode),
            dns_answer_count=int(cv.dns_answer_count),
            quic_pn_len=int(cv.quic_pn_len),
            quic_version=int(cv.quic_version),
            quic_pn=int(cv.quic_pn),
            dns_entropy=float(cv.dns_entropy),
            dns_tunnel_score=float(cv.dns_tunnel_score),
            dns_unique_subs=int(cv.dns_unique_subs),
            dns_nxdomain_count=int(cv.dns_nxdomain_count),
            ja4=cv.ja4.decode("ascii", errors="replace"),
            sni=cv.sni.decode("ascii", errors="replace"),
            alpn=cv.alpn.decode("ascii", errors="replace"),
            hassh=cv.hassh.decode("ascii", errors="replace"),
            ssh_banner=cv.ssh_banner.decode("ascii", errors="replace"),
        )


# =========================================================================
# Build & Library Loader
# =========================================================================


def build_shared_lib(force: bool = False, sanitize: bool = False, out_path: Optional[Path] = None) -> Path:
    target = out_path if out_path is not None else SO_PATH
    if not force and target.exists():
        src_mtime = max(C_SRC_PATH.stat().st_mtime, C_HDR_PATH.stat().st_mtime)
        if target.stat().st_mtime >= src_mtime:
            return target

    cmd = [
        "gcc",
        "-O3" if not sanitize else "-O1",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fPIC",
        "-shared",
    ]
    if sanitize:
        cmd += ["-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    cmd += [str(C_SRC_PATH), "-o", str(target)]

    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Failed to compile {C_SRC_PATH}:\n{res.stderr}\n{res.stdout}")
    return target


_LIB_CACHE: Optional[ctypes.CDLL] = None


def load_lib(so_path: Optional[Path] = None, auto_build: bool = True) -> ctypes.CDLL:
    global _LIB_CACHE
    if so_path is None and _LIB_CACHE is not None:
        return _LIB_CACHE

    path = so_path if so_path is not None else SO_PATH
    if auto_build and so_path is None:
        path = build_shared_lib(force=False)

    lib = ctypes.CDLL(str(path))
    _bind_signatures(lib)
    if so_path is None:
        _LIB_CACHE = lib
    return lib


def _bind_signatures(lib: ctypes.CDLL) -> None:
    u8p = ctypes.POINTER(ctypes.c_uint8)
    cp = ctypes.c_char_p
    vp = ctypes.c_void_p

    # Crypto primitives
    lib.hw_sha256.argtypes = [u8p, ctypes.c_size_t, u8p]
    lib.hw_sha256.restype = None

    lib.hw_hmac_sha256.argtypes = [u8p, ctypes.c_size_t, u8p, ctypes.c_size_t, u8p]
    lib.hw_hmac_sha256.restype = None

    lib.hw_hkdf_extract.argtypes = [u8p, ctypes.c_size_t, u8p, ctypes.c_size_t, u8p]
    lib.hw_hkdf_extract.restype = None

    lib.hw_hkdf_expand.argtypes = [u8p, u8p, ctypes.c_size_t, u8p, ctypes.c_size_t]
    lib.hw_hkdf_expand.restype = ctypes.c_int

    lib.hw_hkdf_expand_label.argtypes = [u8p, cp, ctypes.c_size_t, u8p, ctypes.c_size_t, u8p, ctypes.c_size_t]
    lib.hw_hkdf_expand_label.restype = ctypes.c_int

    lib.hw_aes128_ecb_encrypt.argtypes = [u8p, u8p, u8p]
    lib.hw_aes128_ecb_encrypt.restype = None

    lib.hw_aes128_gcm_encrypt.argtypes = [u8p, u8p, u8p, ctypes.c_size_t, u8p, ctypes.c_size_t, u8p, u8p]
    lib.hw_aes128_gcm_encrypt.restype = ctypes.c_int

    lib.hw_aes128_gcm_decrypt.argtypes = [u8p, u8p, u8p, ctypes.c_size_t, u8p, ctypes.c_size_t, u8p, u8p]
    lib.hw_aes128_gcm_decrypt.restype = ctypes.c_int

    lib.hw_quic_derive_initial_keys.argtypes = [
        ctypes.c_uint32, u8p, ctypes.c_size_t, ctypes.c_uint8, u8p, u8p, u8p
    ]
    lib.hw_quic_derive_initial_keys.restype = ctypes.c_int

    lib.hw_quic_unprotect_initial.argtypes = [u8p, ctypes.c_size_t, ctypes.c_uint8, ctypes.POINTER(CQuicInitialOut)]
    lib.hw_quic_unprotect_initial.restype = ctypes.c_int

    # Engine lifecycle & config
    lib.hw_proto_create.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
    lib.hw_proto_create.restype = vp

    lib.hw_proto_destroy.argtypes = [vp]
    lib.hw_proto_destroy.restype = None

    lib.hw_proto_reset.argtypes = [vp]
    lib.hw_proto_reset.restype = None

    lib.hw_proto_set_config.argtypes = [vp, ctypes.c_uint32]
    lib.hw_proto_set_config.restype = None

    lib.hw_proto_add_resolver.argtypes = [vp, u8p, ctypes.c_uint8]
    lib.hw_proto_add_resolver.restype = ctypes.c_int

    lib.hw_proto_add_ssh_port.argtypes = [vp, ctypes.c_uint16]
    lib.hw_proto_add_ssh_port.restype = ctypes.c_int

    lib.hw_proto_add_ja4_pin.argtypes = [vp, ctypes.c_uint8, cp]
    lib.hw_proto_add_ja4_pin.restype = ctypes.c_int

    lib.hw_proto_add_doh_domain.argtypes = [vp, cp]
    lib.hw_proto_add_doh_domain.restype = ctypes.c_int

    # Inspection
    lib.hw_proto_inspect_tcp.argtypes = [vp, ctypes.POINTER(CFlowCtx), u8p, ctypes.c_uint32]
    lib.hw_proto_inspect_tcp.restype = CVerdict

    lib.hw_proto_inspect_quic.argtypes = [vp, ctypes.POINTER(CFlowCtx), u8p, ctypes.c_uint32]
    lib.hw_proto_inspect_quic.restype = CVerdict

    lib.hw_proto_inspect_dns.argtypes = [vp, ctypes.POINTER(CFlowCtx), u8p, ctypes.c_uint32]
    lib.hw_proto_inspect_dns.restype = CVerdict

    lib.hw_proto_check_bare_ip.argtypes = [vp, ctypes.POINTER(CFlowCtx)]
    lib.hw_proto_check_bare_ip.restype = CVerdict

    lib.hw_proto_dns_lookup.argtypes = [vp, u8p, ctypes.c_uint8, cp, ctypes.c_uint64]
    lib.hw_proto_dns_lookup.restype = ctypes.c_int

    # Introspection & benchmark
    lib.hw_proto_stats.argtypes = [vp, ctypes.POINTER(CStats)]
    lib.hw_proto_stats.restype = None

    lib.hw_proto_slab_bytes.argtypes = []
    lib.hw_proto_slab_bytes.restype = ctypes.c_size_t

    lib.hw_proto_bench.argtypes = [ctypes.POINTER(CBenchRes), ctypes.c_uint32]
    lib.hw_proto_bench.restype = ctypes.c_int

    lib.hw_proto_action_name.argtypes = [ctypes.c_uint8]
    lib.hw_proto_action_name.restype = cp

    lib.hw_proto_reason_name.argtypes = [ctypes.c_uint16]
    lib.hw_proto_reason_name.restype = cp

    lib.hw_proto_bin_name.argtypes = [ctypes.c_uint8]
    lib.hw_proto_bin_name.restype = cp


def _as_u8p(data: bytes) -> ctypes.POINTER(ctypes.c_uint8):
    if not data:
        return ctypes.POINTER(ctypes.c_uint8)()
    arr = (ctypes.c_uint8 * len(data)).from_buffer_copy(data)
    return ctypes.cast(arr, ctypes.POINTER(ctypes.c_uint8))


def _encode_ip(ip_str: str) -> Tuple[bytes, int]:
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv4Address):
        return addr.packed + bytes(12), AF_INET_HW
    return addr.packed, AF_INET6_HW


# =========================================================================
# Direct Crypto Wrappers (RFC Test Vector Verification)
# =========================================================================


class ProtoCrypto:
    def __init__(self, lib: Optional[ctypes.CDLL] = None):
        self.lib = lib or load_lib()

    def sha256(self, data: bytes) -> bytes:
        out = (ctypes.c_uint8 * 32)()
        self.lib.hw_sha256(_as_u8p(data), len(data), out)
        return bytes(out)

    def hmac_sha256(self, key: bytes, data: bytes) -> bytes:
        out = (ctypes.c_uint8 * 32)()
        self.lib.hw_hmac_sha256(_as_u8p(key), len(key), _as_u8p(data), len(data), out)
        return bytes(out)

    def hkdf_extract(self, salt: bytes, ikm: bytes) -> bytes:
        out = (ctypes.c_uint8 * 32)()
        self.lib.hw_hkdf_extract(_as_u8p(salt), len(salt), _as_u8p(ikm), len(ikm), out)
        return bytes(out)

    def hkdf_expand(self, prk: bytes, info: bytes, length: int) -> bytes:
        out = (ctypes.c_uint8 * length)()
        rc = self.lib.hw_hkdf_expand(_as_u8p(prk), _as_u8p(info), len(info), out, length)
        if rc != 0:
            raise ValueError("hw_hkdf_expand failed")
        return bytes(out)

    def hkdf_expand_label(self, secret: bytes, label: str, context: bytes, length: int) -> bytes:
        out = (ctypes.c_uint8 * length)()
        lb = label.encode("ascii")
        rc = self.lib.hw_hkdf_expand_label(
            _as_u8p(secret), lb, len(lb), _as_u8p(context), len(context), out, length
        )
        if rc != 0:
            raise ValueError("hw_hkdf_expand_label failed")
        return bytes(out)

    def aes128_ecb_encrypt(self, key16: bytes, block16: bytes) -> bytes:
        assert len(key16) == 16 and len(block16) == 16
        out = (ctypes.c_uint8 * 16)()
        self.lib.hw_aes128_ecb_encrypt(_as_u8p(key16), _as_u8p(block16), out)
        return bytes(out)

    def aes128_gcm_encrypt(self, key16: bytes, nonce12: bytes, aad: bytes, pt: bytes) -> Tuple[bytes, bytes]:
        ct = (ctypes.c_uint8 * max(1, len(pt)))()
        tag = (ctypes.c_uint8 * 16)()
        rc = self.lib.hw_aes128_gcm_encrypt(
            _as_u8p(key16), _as_u8p(nonce12), _as_u8p(aad), len(aad),
            _as_u8p(pt), len(pt), ct, tag
        )
        if rc != 0:
            raise ValueError("hw_aes128_gcm_encrypt failed")
        return bytes(ct[: len(pt)]), bytes(tag)

    def aes128_gcm_decrypt(
        self, key16: bytes, nonce12: bytes, aad: bytes, ct: bytes, tag16: bytes
    ) -> Optional[bytes]:
        pt = (ctypes.c_uint8 * max(1, len(ct)))()
        rc = self.lib.hw_aes128_gcm_decrypt(
            _as_u8p(key16), _as_u8p(nonce12), _as_u8p(aad), len(aad),
            _as_u8p(ct), len(ct), _as_u8p(tag16), pt
        )
        if rc != 0:
            return None
        return bytes(pt[: len(ct)])

    def quic_derive_initial_keys(
        self, version: int, dcid: bytes, is_server: bool = False
    ) -> Tuple[bytes, bytes, bytes]:
        key = (ctypes.c_uint8 * 16)()
        iv = (ctypes.c_uint8 * 12)()
        hp = (ctypes.c_uint8 * 16)()
        rc = self.lib.hw_quic_derive_initial_keys(
            version, _as_u8p(dcid), len(dcid), 1 if is_server else 0, key, iv, hp
        )
        if rc != 0:
            raise ValueError(f"hw_quic_derive_initial_keys failed for version {version:#x}")
        return bytes(key), bytes(iv), bytes(hp)

    def quic_unprotect_initial(
        self, pkt: bytes, is_server: bool = False
    ) -> Tuple[int, CQuicInitialOut]:
        out = CQuicInitialOut()
        rc = self.lib.hw_quic_unprotect_initial(
            _as_u8p(pkt), len(pkt), 1 if is_server else 0, ctypes.byref(out)
        )
        return int(rc), out


# =========================================================================
# High-Level Protocol Coherence Engine Wrapper
# =========================================================================


class ProtoDPIEngine:
    def __init__(
        self,
        seed_lo: Optional[int] = None,
        seed_hi: Optional[int] = None,
        lib: Optional[ctypes.CDLL] = None,
    ):
        self.lib = lib or load_lib()
        s0 = seed_lo if seed_lo is not None else secrets.randbits(64)
        s1 = seed_hi if seed_hi is not None else secrets.randbits(64)
        self._eng = self.lib.hw_proto_create(s0, s1)
        if not self._eng:
            raise MemoryError("hw_proto_create returned NULL")

    def close(self) -> None:
        if getattr(self, "_eng", None):
            self.lib.hw_proto_destroy(self._eng)
            self._eng = None

    def __del__(self) -> None:
        self.close()

    def __enter__(self) -> "ProtoDPIEngine":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def reset(self) -> None:
        self.lib.hw_proto_reset(self._eng)

    def set_config(self, cfg: int) -> None:
        self.lib.hw_proto_set_config(self._eng, int(cfg))

    def add_resolver(self, ip_str: str) -> None:
        ip_b, fam = _encode_ip(ip_str)
        if self.lib.hw_proto_add_resolver(self._eng, _as_u8p(ip_b), fam) != 0:
            raise ValueError(f"Failed to add resolver {ip_str}")

    def add_ssh_port(self, port: int) -> None:
        if self.lib.hw_proto_add_ssh_port(self._eng, int(port)) != 0:
            raise ValueError(f"Failed to add SSH port {port}")

    def add_ja4_pin(self, bin_profile: BinProfile, ja4: str) -> None:
        if self.lib.hw_proto_add_ja4_pin(self._eng, int(bin_profile), ja4.encode("ascii")) != 0:
            raise ValueError(f"Failed to add JA4 pin {ja4}")

    def add_doh_domain(self, domain: str) -> None:
        if self.lib.hw_proto_add_doh_domain(self._eng, domain.encode("ascii")) != 0:
            raise ValueError(f"Failed to add DoH domain {domain}")

    @staticmethod
    def _make_ctx(
        dst_ip: str = "93.184.216.34",
        dst_port: int = 443,
        src_port: int = 54321,
        flow_id: int = 1,
        proc_id: int = 1000,
        now_ns: int = 1_000_000_000_000,
        l4_proto: int = L4_TCP,
        direction: Dir = Dir.C2S,
        bin_profile: BinProfile = BinProfile.FIREFOX,
    ) -> CFlowCtx:
        ip_b, fam = _encode_ip(dst_ip)
        ctx = CFlowCtx()
        ctx.flow_id = flow_id
        ctx.proc_id = proc_id
        ctx.now_ns = now_ns
        for i in range(16):
            ctx.dst_ip[i] = ip_b[i]
        ctx.family = fam
        ctx.l4_proto = l4_proto
        ctx.dir = int(direction)
        ctx.bin_profile = int(bin_profile)
        ctx.src_port = src_port
        ctx.dst_port = dst_port
        return ctx

    def inspect_tcp(
        self,
        payload: bytes,
        *,
        dst_ip: str = "93.184.216.34",
        dst_port: int = 443,
        src_port: int = 54321,
        flow_id: int = 1,
        proc_id: int = 1000,
        now_ns: int = 1_000_000_000_000,
        direction: Dir = Dir.C2S,
        bin_profile: BinProfile = BinProfile.FIREFOX,
    ) -> ProtoVerdict:
        ctx = self._make_ctx(
            dst_ip=dst_ip, dst_port=dst_port, src_port=src_port,
            flow_id=flow_id, proc_id=proc_id, now_ns=now_ns,
            l4_proto=L4_TCP, direction=direction, bin_profile=bin_profile,
        )
        cv = self.lib.hw_proto_inspect_tcp(self._eng, ctypes.byref(ctx), _as_u8p(payload), len(payload))
        return ProtoVerdict.from_c(cv)

    def inspect_quic(
        self,
        udp_payload: bytes,
        *,
        dst_ip: str = "93.184.216.34",
        dst_port: int = 443,
        src_port: int = 54321,
        flow_id: int = 1,
        proc_id: int = 1000,
        now_ns: int = 1_000_000_000_000,
        direction: Dir = Dir.C2S,
        bin_profile: BinProfile = BinProfile.FIREFOX,
    ) -> ProtoVerdict:
        ctx = self._make_ctx(
            dst_ip=dst_ip, dst_port=dst_port, src_port=src_port,
            flow_id=flow_id, proc_id=proc_id, now_ns=now_ns,
            l4_proto=L4_UDP, direction=direction, bin_profile=bin_profile,
        )
        cv = self.lib.hw_proto_inspect_quic(
            self._eng, ctypes.byref(ctx), _as_u8p(udp_payload), len(udp_payload)
        )
        return ProtoVerdict.from_c(cv)

    def inspect_dns(
        self,
        dns_msg: bytes,
        *,
        dst_ip: str = "127.0.0.53",
        dst_port: int = 53,
        src_port: int = 53000,
        flow_id: int = 1,
        proc_id: int = 1000,
        now_ns: int = 1_000_000_000_000,
        bin_profile: BinProfile = BinProfile.RESOLVER,
    ) -> ProtoVerdict:
        ctx = self._make_ctx(
            dst_ip=dst_ip, dst_port=dst_port, src_port=src_port,
            flow_id=flow_id, proc_id=proc_id, now_ns=now_ns,
            l4_proto=L4_UDP, direction=Dir.C2S, bin_profile=bin_profile,
        )
        cv = self.lib.hw_proto_inspect_dns(
            self._eng, ctypes.byref(ctx), _as_u8p(dns_msg), len(dns_msg)
        )
        return ProtoVerdict.from_c(cv)

    def check_bare_ip(
        self,
        *,
        dst_ip: str,
        dst_port: int = 443,
        l4_proto: int = L4_TCP,
        proc_id: int = 1000,
        now_ns: int = 1_000_000_000_000,
        bin_profile: BinProfile = BinProfile.CURL,
    ) -> ProtoVerdict:
        ctx = self._make_ctx(
            dst_ip=dst_ip, dst_port=dst_port, proc_id=proc_id,
            now_ns=now_ns, l4_proto=l4_proto, bin_profile=bin_profile,
        )
        cv = self.lib.hw_proto_check_bare_ip(self._eng, ctypes.byref(ctx))
        return ProtoVerdict.from_c(cv)

    def dns_lookup(self, ip_str: str, sni: Optional[str], now_ns: int) -> int:
        ip_b, fam = _encode_ip(ip_str)
        sni_b = sni.encode("ascii") if sni is not None else None
        return int(self.lib.hw_proto_dns_lookup(self._eng, _as_u8p(ip_b), fam, sni_b, now_ns))

    def stats(self) -> Dict[str, int]:
        st = CStats()
        self.lib.hw_proto_stats(self._eng, ctypes.byref(st))
        return {name: int(getattr(st, name)) for name, _ in CStats._fields_}

    @classmethod
    def slab_bytes(cls, lib: Optional[ctypes.CDLL] = None) -> int:
        l = lib or load_lib()
        return int(l.hw_proto_slab_bytes())

    @classmethod
    def bench(cls, iters: int = 1000, lib: Optional[ctypes.CDLL] = None) -> Dict[str, int]:
        l = lib or load_lib()
        res = CBenchRes()
        rc = l.hw_proto_bench(ctypes.byref(res), iters)
        if rc != 0:
            raise RuntimeError("hw_proto_bench failed")
        return {name: int(getattr(res, name)) for name, _ in CBenchRes._fields_ if name != "pad0"}


# =========================================================================
# Wire-Level Protocol Builders (TLS, QUIC v1/v2, DNS, SSH)
# =========================================================================


def _tls_ext(ext_id: int, data: bytes) -> bytes:
    return struct.pack("!HH", ext_id, len(data)) + data


def build_tls_client_hello_handshake(
    *,
    sni: Optional[str] = "www.example.com",
    ciphers: Optional[Sequence[int]] = None,
    alpns: Optional[Sequence[str]] = ("h2", "http/1.1"),
    versions: Optional[Sequence[int]] = (0x0304, 0x0303),
    sigalgs: Optional[Sequence[int]] = (0x0403, 0x0804, 0x0401, 0x0503),
    include_grease: bool = False,
    include_ech: bool = False,
    include_nss_exts: bool = True,
    include_quic_tp: bool = False,
    extra_exts: Optional[Sequence[Tuple[int, bytes]]] = None,
    legacy_version: int = 0x0303,
) -> bytes:
    """Build raw TLS ClientHello handshake message (starting at 0x01 || len24)."""
    if ciphers is None:
        ciphers = [0x1301, 0x1303, 0x1302, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030, 0x009C]
    cs_list = list(ciphers)
    if include_grease:
        cs_list = [0x2A2A] + cs_list

    body = bytearray()
    body += struct.pack("!H", legacy_version)
    body += bytes(range(32))  # client random
    body += bytes([32]) + bytes([0xAA] * 32)  # session_id
    body += struct.pack("!H", len(cs_list) * 2)
    for c in cs_list:
        body += struct.pack("!H", c)
    body += b"\x01\x00"  # compression methods: null

    exts = bytearray()
    if include_grease:
        exts += _tls_ext(0x0A0A, b"")

    if sni is not None:
        sb = sni.encode("ascii")
        sni_entry = b"\x00" + struct.pack("!H", len(sb)) + sb
        exts += _tls_ext(0x0000, struct.pack("!H", len(sni_entry)) + sni_entry)

    if include_nss_exts:
        exts += _tls_ext(0x0017, b"")  # extended_master_secret
        exts += _tls_ext(0xFF01, b"\x00")  # renegotiation_info
        exts += _tls_ext(0x001C, struct.pack("!H", 16385))  # record_size_limit

    # supported_groups (0x000a) & ec_point_formats (0x000b) & session_ticket (0x0023)
    exts += _tls_ext(0x000A, struct.pack("!HHH", 4, 0x001D, 0x0017))
    exts += _tls_ext(0x000B, b"\x01\x00")
    exts += _tls_ext(0x0023, b"")

    if alpns:
        ab = bytearray()
        for a in alpns:
            eb = a.encode("ascii")
            ab += bytes([len(eb)]) + eb
        exts += _tls_ext(0x0010, struct.pack("!H", len(ab)) + bytes(ab))

    if sigalgs:
        sb = b"".join(struct.pack("!H", s) for s in sigalgs)
        exts += _tls_ext(0x000D, struct.pack("!H", len(sb)) + sb)

    if versions:
        vl = list(versions)
        if include_grease:
            vl = [0x4A4A] + vl
        vb = b"".join(struct.pack("!H", v) for v in vl)
        exts += _tls_ext(0x002B, bytes([len(vb)]) + vb)

    exts += _tls_ext(0x002D, b"\x01\x01")  # psk_key_exchange_modes
    exts += _tls_ext(0x0033, b"\x00\x00")  # key_share placeholder

    if include_quic_tp:
        exts += _tls_ext(0x0039, b"\x01\x02\x40\x64")

    if include_ech:
        exts += _tls_ext(0xFE0D, b"\x00\x01\x00\x01\x00\x01\x01\x00")

    if extra_exts:
        for eid, edata in extra_exts:
            exts += _tls_ext(eid, edata)

    if include_grease:
        exts += _tls_ext(0xFAFA, b"\x00")

    body += struct.pack("!H", len(exts)) + bytes(exts)
    return b"\x01" + struct.pack("!I", len(body))[1:] + bytes(body)


def wrap_tls_records(handshake: bytes, max_record_len: int = 16384, rec_ver: int = 0x0301) -> bytes:
    """Wrap a TLS handshake message in one or more 0x16 TLS records."""
    out = bytearray()
    for i in range(0, len(handshake), max_record_len):
        chunk = handshake[i : i + max_record_len]
        out += struct.pack("!BHH", 22, rec_ver, len(chunk)) + chunk
    return bytes(out)


def build_tls_server_hello_record(
    *,
    chosen_cipher: int = 0x1301,
    version: int = 0x0304,
    alpn: Optional[str] = "h2",
) -> bytes:
    body = bytearray()
    body += struct.pack("!H", 0x0303)
    body += bytes([0x55] * 32)
    body += bytes([32]) + bytes([0xBB] * 32)
    body += struct.pack("!HB", chosen_cipher, 0)
    exts = bytearray()
    exts += _tls_ext(0x002B, struct.pack("!H", version))
    exts += _tls_ext(0x0033, b"\x00\x1d\x00\x04\x01\x02\x03\x04")
    if alpn:
        ab = alpn.encode("ascii")
        exts += _tls_ext(0x0010, struct.pack("!HB", len(ab) + 1, len(ab)) + ab)
    body += struct.pack("!H", len(exts)) + bytes(exts)
    hs = b"\x02" + struct.pack("!I", len(body))[1:] + bytes(body)
    return wrap_tls_records(hs, rec_ver=0x0303)


def _encode_quic_varint(val: int) -> bytes:
    if val < 64:
        return bytes([val])
    if val < 16384:
        return struct.pack("!H", 0x4000 | val)
    if val < (1 << 30):
        return struct.pack("!I", 0x80000000 | val)
    return struct.pack("!Q", 0xC000000000000000 | val)


def build_quic_initial_packet(
    crypto_payload: bytes,
    *,
    version: int = QUIC_VERSION_1,
    dcid: bytes = bytes.fromhex("8394c8f03e515708"),
    scid: bytes = b"",
    token: bytes = b"",
    pn: int = 2,
    pn_len: int = 2,
    crypto_offset: int = 0,
    min_udp_len: int = 1200,
    is_server: bool = False,
    trailing_coalesced: bytes = b"",
    crypto: Optional[ProtoCrypto] = None,
) -> bytes:
    """Build a real RFC 9001 (v1) or RFC 9369 (v2) protected QUIC Initial packet."""
    cr = crypto or ProtoCrypto()
    key, iv, hp = cr.quic_derive_initial_keys(version, dcid, is_server=is_server)

    # Frame: CRYPTO(0x06) || offset || length || crypto_payload
    pt = bytearray()
    pt += b"\x06"
    pt += _encode_quic_varint(crypto_offset)
    pt += _encode_quic_varint(len(crypto_payload))
    pt += crypto_payload

    # Build header prefix (before payload length)
    ptype_bits = 0x10 if version == QUIC_VERSION_2 else 0x00
    first_unprot = 0xC0 | ptype_bits | ((pn_len - 1) & 0x03)
    hdr_pre = bytearray()
    hdr_pre.append(first_unprot)
    hdr_pre += struct.pack("!I", version)
    hdr_pre.append(len(dcid))
    hdr_pre += dcid
    hdr_pre.append(len(scid))
    hdr_pre += scid
    hdr_pre += _encode_quic_varint(len(token)) + token

    # Pad plaintext so total packet reaches min_udp_len (and >= 20 bytes after pn_offset)
    est_hdr = len(hdr_pre) + 2 + pn_len
    min_pt = max(20 - pn_len, min_udp_len - est_hdr - 16)
    if len(pt) < min_pt:
        pt += bytes(min_pt - len(pt))

    payload_len = pn_len + len(pt) + 16
    hdr = bytes(hdr_pre) + _encode_quic_varint(payload_len)
    pn_offset = len(hdr)
    pn_bytes = pn.to_bytes(pn_len, "big")
    aad = hdr + pn_bytes

    nonce = bytearray(iv)
    pn_be4 = struct.pack("!I", pn)
    for i in range(4):
        nonce[8 + i] ^= pn_be4[i]

    ct, tag = cr.aes128_gcm_encrypt(key, bytes(nonce), aad, bytes(pt))
    pkt = bytearray(aad + ct + tag)

    # Apply header protection mask
    sample = bytes(pkt[pn_offset + 4 : pn_offset + 20])
    mask = cr.aes128_ecb_encrypt(hp, sample)
    pkt[0] ^= mask[0] & 0x0F
    for i in range(pn_len):
        pkt[pn_offset + i] ^= mask[1 + i]

    return bytes(pkt) + trailing_coalesced


def _dns_encode_name(name: str) -> bytes:
    name = name.rstrip(".")
    if not name:
        return b"\x00"
    out = bytearray()
    for lbl in name.split("."):
        b = lbl.encode("ascii")
        out.append(len(b))
        out += b
    out.append(0)
    return bytes(out)


def build_dns_query(qname: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    q = _dns_encode_name(qname) + struct.pack("!HH", qtype, 1)
    return hdr + q


def build_dns_response(
    qname: str,
    answers: Sequence[Tuple[str, int, int, bytes]],
    *,
    qtype: int = 1,
    rcode: int = 0,
    txid: int = 0x1234,
) -> bytes:
    """
    Build wire DNS response.
    Each answer tuple is (owner_name, rtype, ttl, rdata_bytes).
    Helper rdata builders:
      - A (1): ipaddress.IPv4Address("1.2.3.4").packed
      - AAAA (28): ipaddress.IPv6Address("...").packed
      - CNAME (5): _dns_encode_name("target.example.com")
      - TXT (16): bytes([len(s)]) + s.encode()
    """
    flags = 0x8180 | (rcode & 0x0F)
    hdr = struct.pack("!HHHHHH", txid, flags, 1, len(answers), 0, 0)
    q = _dns_encode_name(qname) + struct.pack("!HH", qtype, 1)
    ans = bytearray()
    for owner, rtype, ttl, rdata in answers:
        ans += _dns_encode_name(owner)
        ans += struct.pack("!HHIH", rtype, 1, ttl, len(rdata))
        ans += rdata
    return hdr + q + bytes(ans)


def dns_rdata_cname(target: str) -> bytes:
    return _dns_encode_name(target)


def dns_rdata_txt(text: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(text), 255):
        chunk = text[i : i + 255]
        out.append(len(chunk))
        out += chunk
    return bytes(out)


def dns_rdata_https_hints(ipv4s: Sequence[str] = (), ipv6s: Sequence[str] = ()) -> bytes:
    out = bytearray()
    out += struct.pack("!H", 1)  # SvcPriority=1 (ServiceMode)
    out += b"\x00"  # TargetName = "."
    if ipv4s:
        raw4 = b"".join(ipaddress.IPv4Address(ip).packed for ip in ipv4s)
        out += struct.pack("!HH", 4, len(raw4)) + raw4
    if ipv6s:
        raw6 = b"".join(ipaddress.IPv6Address(ip).packed for ip in ipv6s)
        out += struct.pack("!HH", 6, len(raw6)) + raw6
    return bytes(out)


def build_ssh_kexinit_stream(
    *,
    banner: str = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13",
    kex: str = "curve25519-sha256,ecdh-sha2-nistp256",
    hostkey: str = "ssh-ed25519,rsa-sha2-512",
    enc_c2s: str = "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com",
    enc_s2c: str = "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com",
    mac_c2s: str = "umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
    mac_s2c: str = "umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com",
    comp_c2s: str = "none,zlib@openssh.com",
    comp_s2c: str = "none,zlib@openssh.com",
) -> bytes:
    def nl(s: str) -> bytes:
        b = s.encode("ascii")
        return struct.pack("!I", len(b)) + b

    payload = bytearray()
    payload.append(20)  # SSH_MSG_KEXINIT
    payload += bytes(range(16))  # cookie
    for field in (kex, hostkey, enc_c2s, enc_s2c, mac_c2s, mac_s2c, comp_c2s, comp_s2c, "", ""):
        payload += nl(field)
    payload += b"\x00" + struct.pack("!I", 0)  # first_kex_packet_follows + reserved

    # Align binary packet to 8-byte block with >= 4 bytes padding
    pad_len = 8 - ((len(payload) + 5) % 8)
    if pad_len < 4:
        pad_len += 8
    pkt_len = 1 + len(payload) + pad_len
    pkt = struct.pack("!IB", pkt_len, pad_len) + bytes(payload) + bytes(pad_len)
    return (banner + "\r\n").encode("ascii") + pkt


# =========================================================================
# CLI Entrypoint
# =========================================================================


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthWall Pillar C — Zero-Decryption Protocol Coherence Engine CLI"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build", help="Compile libhw_proto.so")
    p_build.add_argument("--force", action="store_true")
    p_build.add_argument("--sanitize", action="store_true", help="Build with ASan + UBSan")

    p_bench = sub.add_parser("bench", help="Run native C11 TLS/DNS/QUIC-v1/QUIC-v2 benchmark")
    p_bench.add_argument("--iters", type=int, default=1000)

    sub.add_parser("info", help="Print engine slab size and ABI info")

    args = parser.parse_args(argv)

    if args.cmd == "build":
        out = build_shared_lib(force=args.force, sanitize=args.sanitize)
        print(f"Built {out}")
        return 0

    if args.cmd == "info":
        slab = ProtoDPIEngine.slab_bytes()
        print(
            json.dumps(
                {
                    "library": str(SO_PATH),
                    "slab_bytes": slab,
                    "slab_mib": round(slab / (1024 * 1024), 3),
                    "slab_limit_mib": 12.0,
                    "within_budget": slab <= 12 * 1024 * 1024,
                },
                indent=2,
            )
        )
        return 0

    if args.cmd == "bench":
        res = ProtoDPIEngine.bench(iters=args.iters)
        res["slab_mib"] = round(res["slab_bytes"] / (1024 * 1024), 3)
        print(json.dumps(res, indent=2))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
