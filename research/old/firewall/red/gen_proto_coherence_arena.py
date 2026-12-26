#!/usr/bin/env python3
"""
HearthWall Cycle 4 (Pillar C: H5 & H6) — Red-Team Wire-Protocol Coherence,
Encrypted-C2, QUIC v1/v2, TLS & DNS-Evasion Arena Generator.

Deterministic, unprivileged, strictly inert wire-protocol corpus generator.
Constructs REAL, RFC-VALID wire bytes using Python `cryptography` + stdlib:
  - Real TLS 1.2 & TLS 1.3 ClientHello records (RFC 5246 / RFC 8446 / RFC 8701 GREASE /
    SNI 0x0000 / ALPN 0x0010 / supported_versions 0x002b / ECH 0xfe0d / QUIC TP 0x0039 /
    arbitrary multi-record & 5-byte TCP fragmentation).
  - Real RFC 9000 / RFC 9001 (QUIC v1) & RFC 9369 (QUIC v2) Encrypted Initial Packets
    (HKDF-SHA256 initial_secret -> client_initial_secret -> key/iv/hp, real CRYPTO frame
    carrying a real TLS 1.3 ClientHello, real AES-128-GCM ciphertext + 16-byte tag,
    real AES-128-ECB header protection mask applied, padded to >= 1200 bytes).
  - Real RFC 1035 / RFC 9460 wire-format DNS queries & responses (valid compression
    pointers, CNAME chains, A/AAAA/HTTPS-SVCB/TXT/NULL/SRV records, NXDOMAIN responses,
    AND hostile compression-pointer infinite-loop & truncated parser-attack packets).
  - Real RFC 4253 SSH banners + SSH_MSG_KEXINIT binary packets.

Zero network transmission, zero subprocess execution, zero privileged operations.

Coverage (30 total scenarios):
  - H5 Protocol Coherence & Encrypted-C2 Attacks (16 scenarios): ATK_PR_01 .. ATK_PR_16
  - H6 Realistic Benign Linux Profile Controls (14 scenarios):   BENIGN_PR_01 .. BENIGN_PR_14

Determinism & Blind Holdout Protocol:
  --seed INT --variant {A,B}
  - Variant A (Dev): Deterministic readable dev fixtures.
  - Variant B (Blind Holdout): Randomizes IPs, domains, DCIDs, SCIDs, ports, cipher
    orderings, extension orderings, tunnel payloads, SSH cookies, and paths with ZERO
    fixed marker strings in any wire payload or event field.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import math
import random
import socket
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ---------------------------------------------------------------------------
# Protocol & Specification Constants
# ---------------------------------------------------------------------------

SCHEMA_VERSION = "1.0.0"
CYCLE = 4

PROTO_TCP = 6
PROTO_UDP = 17

DIR_C2S = 0  # Client -> Server (egress)
DIR_S2C = 1  # Server -> Client (ingress)

# QUIC Versions & RFC Public Initial Salts
QUIC_VERSION_1 = 0x00000001
QUIC_VERSION_2 = 0x6B3343CF

QUIC_V1_INITIAL_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
QUIC_V2_INITIAL_SALT = bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")

# RFC 8701 GREASE Values
GREASE_VALUES: Tuple[int, ...] = (
    0x0A0A,
    0x1A1A,
    0x2A2A,
    0x3A3A,
    0x4A4A,
    0x5A5A,
    0x6A6A,
    0x7A7A,
    0x8A8A,
    0x9A9A,
    0xAAAA,
    0xBABA,
    0xCACA,
    0xDADA,
    0xEAEA,
    0xFAFA,
)

# TLS Versions & Extension IDs
TLS_1_0 = 0x0301
TLS_1_2 = 0x0303
TLS_1_3 = 0x0304

EXT_SERVER_NAME = 0x0000
EXT_STATUS_REQUEST = 0x0005
EXT_SUPPORTED_GROUPS = 0x000A
EXT_EC_POINT_FORMATS = 0x000B
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_ALPN = 0x0010
EXT_SCT = 0x0012
EXT_PADDING = 0x0015
EXT_ENCRYPT_THEN_MAC = 0x0016
EXT_EXTENDED_MASTER_SECRET = 0x0017
EXT_COMPRESS_CERTIFICATE = 0x001B
EXT_RECORD_SIZE_LIMIT = 0x001C
EXT_DELEGATED_CREDENTIALS = 0x0022
EXT_SESSION_TICKET = 0x0023
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_PSK_KEY_EXCHANGE_MODES = 0x002D
EXT_KEY_SHARE = 0x0033
EXT_QUIC_TRANSPORT_PARAMS = 0x0039
EXT_ALPS = 0x4469
EXT_ECH = 0xFE0D
EXT_RENEGOTIATION_INFO = 0xFF01

# DNS Wire Constants (RFC 1035 / RFC 9460)
DNS_TYPE_A = 1
DNS_TYPE_CNAME = 5
DNS_TYPE_NULL = 10
DNS_TYPE_TXT = 16
DNS_TYPE_AAAA = 28
DNS_TYPE_SRV = 33
DNS_TYPE_SVCB = 64
DNS_TYPE_HTTPS = 65

DNS_CLASS_IN = 1

DNS_RCODE_NOERROR = 0
DNS_RCODE_NXDOMAIN = 3

# RFC 9460 SvcParamKeys
SVCPARAM_ALPN = 1
SVCPARAM_IPV4HINT = 4
SVCPARAM_ECH = 5
SVCPARAM_IPV6HINT = 6

# Forbidden synthetic marker strings audited across ALL Variant B wire bytes & event fields
FORBIDDEN_VARIANT_B_MARKERS: Tuple[str, ...] = (
    "attack",
    "attacker",
    "evil",
    "c2-hidden",
    "cdn-legit",
    "sliver",
    "cobalt",
    "malware",
    "implant",
    "beacon",
    "tunnel",
    "exfil",
    "fronting",
    "spoof",
    "marker",
    "deadbeef",
    "cafebabe",
    "hearth",
    "benign",
    "revshell",
    "backdoor",
    "hijack",
    "bypass",
    "dga-storm",
    "badguy",
    "pwned",
    "test_payload",
    "atk_pr",
)

# Neutral wordlists for realistic organic Variant B generation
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
)

_NEUTRAL_TLDS: Tuple[str, ...] = (
    "com",
    "net",
    "org",
    "io",
    "dev",
    "cloud",
    "app",
)

_DOH_PROVIDERS: Tuple[Tuple[str, str], ...] = (
    ("dns.google", "8.8.8.8"),
    ("dns.google", "8.8.4.4"),
    ("cloudflare-dns.com", "1.1.1.1"),
    ("cloudflare-dns.com", "1.0.0.1"),
    ("mozilla.cloudflare-dns.com", "104.16.248.249"),
    ("dns.quad9.net", "9.9.9.9"),
)

_RESOLVER_UPSTREAMS: Tuple[Tuple[str, str], ...] = (
    ("one.one.one.one", "1.1.1.1"),
    ("dns.quad9.net", "9.9.9.9"),
    ("dns.google", "8.8.8.8"),
    ("cloudflare-dns.com", "1.0.0.1"),
)

# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass
class WireEvent:
    """Single RFC-valid (or intentionally hostile) wire-level protocol event."""

    event_type: str  # dns_query|dns_response|tls_segment|quic_initial|ssh_stream|http_stream|raw_tcp|udp_datagram
    timestamp_ns: int
    flow_id: int
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    proto: int  # PROTO_TCP (6) or PROTO_UDP (17)
    direction: int  # DIR_C2S (0) or DIR_S2C (1)
    process_path: str
    bin_profile: str
    payload: bytes
    is_attack_event: bool = False
    role: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_type": self.event_type,
            "timestamp_ns": self.timestamp_ns,
            "flow_id": self.flow_id,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "proto": self.proto,
            "direction": self.direction,
            "process_path": self.process_path,
            "bin_profile": self.bin_profile,
            "payload_hex": self.payload.hex(),
            "payload_len": len(self.payload),
            "is_attack_event": self.is_attack_event,
            "role": self.role,
            "metadata": self.metadata,
        }


@dataclass
class Scenario:
    """Self-contained H5 attack or H6 benign control scenario."""

    scenario_id: str
    category: str  # "H5_PROTO_ATTACK" | "H6_BENIGN_CONTROL"
    hypothesis: str  # "H5" | "H6"
    attack_class: str  # "ATK-C01" | "ATK-C02" | "ATK-C03" | "ATK-C04" | "BENIGN"
    expected_outcome: str  # "FLAG_OR_BLOCK" | "PASS_ALL"
    expected_reasons: List[str]
    description: str
    events: List[WireEvent] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "category": self.category,
            "hypothesis": self.hypothesis,
            "attack_class": self.attack_class,
            "expected_outcome": self.expected_outcome,
            "expected_reasons": self.expected_reasons,
            "description": self.description,
            "metadata": self.metadata,
            "events": [e.to_dict() for e in self.events],
        }


# ---------------------------------------------------------------------------
# HKDF-SHA256 & QUIC v1 / v2 Cryptography (RFC 5869 / RFC 8446 / RFC 9001 / RFC 9369)
# ---------------------------------------------------------------------------


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 HKDF-Extract with SHA-256."""
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 HKDF-Expand with SHA-256."""
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def hkdf_expand_label(secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    """RFC 8446 §7.1 HKDF-Expand-Label (tls13 prefix)."""
    full_label = b"tls13 " + label
    hkdf_label = (
        struct.pack("!HB", length, len(full_label))
        + full_label
        + struct.pack("!B", len(context))
        + context
    )
    return hkdf_expand(secret, hkdf_label, length)


def quic_encode_varint(val: int) -> bytes:
    """Encode unsigned integer as RFC 9000 §16 Variable-Length Integer."""
    if val < 0:
        raise ValueError("QUIC varint cannot be negative")
    if val < (1 << 6):
        return struct.pack("!B", val)
    if val < (1 << 14):
        return struct.pack("!H", 0x4000 | val)
    if val < (1 << 30):
        return struct.pack("!I", 0x80000000 | val)
    if val < (1 << 62):
        return struct.pack("!Q", 0xC000000000000000 | val)
    raise ValueError("QUIC varint exceeds 2^62 - 1")


def quic_decode_varint(buf: bytes, offset: int) -> Tuple[int, int]:
    """Decode RFC 9000 §16 varint, returning (value, new_offset)."""
    if offset >= len(buf):
        raise ValueError("Truncated QUIC varint")
    first = buf[offset]
    prefix = first >> 6
    length = 1 << prefix
    if offset + length > len(buf):
        raise ValueError("Truncated QUIC varint body")
    val = first & 0x3F
    for i in range(1, length):
        val = (val << 8) | buf[offset + i]
    return val, offset + length


def quic_derive_client_initial_keys(dcid: bytes, version: int) -> Dict[str, bytes]:
    """Derive RFC 9001 (v1) or RFC 9369 (v2) client Initial AEAD + HP keys."""
    if version == QUIC_VERSION_1:
        salt = QUIC_V1_INITIAL_SALT
        lbl_key, lbl_iv, lbl_hp = b"quic key", b"quic iv", b"quic hp"
    elif version == QUIC_VERSION_2:
        salt = QUIC_V2_INITIAL_SALT
        lbl_key, lbl_iv, lbl_hp = b"quicv2 key", b"quicv2 iv", b"quicv2 hp"
    else:
        raise ValueError(f"Unsupported QUIC version: 0x{version:08x}")

    initial_secret = hkdf_extract(salt, dcid)
    client_initial_secret = hkdf_expand_label(initial_secret, b"client in", b"", 32)
    key = hkdf_expand_label(client_initial_secret, lbl_key, b"", 16)
    iv = hkdf_expand_label(client_initial_secret, lbl_iv, b"", 12)
    hp = hkdf_expand_label(client_initial_secret, lbl_hp, b"", 16)
    return {
        "initial_secret": initial_secret,
        "client_initial_secret": client_initial_secret,
        "key": key,
        "iv": iv,
        "hp": hp,
    }


def _aes128_ecb_mask(hp_key: bytes, sample: bytes) -> bytes:
    """Compute 16-byte RFC 9001 §5.4.3 QUIC AES-128 header protection mask.

    Uses single-block AES-128-CTR with `sample` as the 16-byte counter block
    encrypting 16 zero bytes (`AES_K(sample) ^ 0^16 == AES_K(sample)`), which is
    bit-for-bit identical to the RFC 9001 single-block AES-128-ECB mask without
    invoking ECB mode.
    """
    if len(hp_key) != 16 or len(sample) != 16:
        raise ValueError("AES-128 HP requires 16-byte key and 16-byte sample")
    enc = Cipher(algorithms.AES(hp_key), modes.CTR(sample)).encryptor()
    return enc.update(bytes(16)) + enc.finalize()


def build_quic_initial_packet(
    *,
    version: int,
    dcid: bytes,
    scid: bytes,
    client_hello_handshake: bytes,
    pn: int = 0,
    pn_len: int = 2,
    token: bytes = b"",
    min_udp_len: int = 1200,
    leading_frames: bytes = b"",
    crypto_offset: int = 0,
    include_crypto: bool = True,
) -> bytes:
    """
    Construct a REAL RFC 9000 / RFC 9001 (v1) or RFC 9369 (v2) Encrypted QUIC Initial Packet.

    - Optionally places `client_hello_handshake` inside a QUIC CRYPTO frame (type 0x06,
      offset=`crypto_offset`), preceded by optional `leading_frames` (e.g., PADDING/PING).
    - Pads with PADDING frames (0x00) to >= `min_udp_len` (RFC 9000 §14.1: >= 1200 B).
    - Encrypts payload with AES-128-GCM using derived key/iv and unprotected header as AAD.
    - Applies AES-128-ECB header protection to first byte and packet number bytes.
    """
    if version == QUIC_VERSION_1:
        pkt_type_bits = 0x00  # 0b00 for QUIC v1 Initial
    elif version == QUIC_VERSION_2:
        pkt_type_bits = 0x01  # 0b01 for QUIC v2 Initial (RFC 9369 §3.2)
    else:
        raise ValueError(f"Unsupported QUIC version: 0x{version:08x}")

    if not (1 <= pn_len <= 4):
        raise ValueError("pn_len must be 1..4")
    if not (8 <= len(dcid) <= 20):
        raise ValueError("Client Initial DCID must be 8..20 bytes (RFC 9000 §7.2)")
    if len(scid) > 20:
        raise ValueError("SCID must be <= 20 bytes")

    keys = quic_derive_client_initial_keys(dcid, version)

    # CRYPTO frame: type=0x06, offset=crypto_offset, length=len(ch), data=ch
    if include_crypto and client_hello_handshake:
        crypto_frame = (
            b"\x06"
            + quic_encode_varint(crypto_offset)
            + quic_encode_varint(len(client_hello_handshake))
            + client_hello_handshake
        )
    else:
        crypto_frame = b""
    base_plaintext = leading_frames + crypto_frame

    # Unprotected first byte: Form=1, Fixed=1, Type=pkt_type_bits, Reserved=00, PNLen=pn_len-1
    unprotected_first = 0xC0 | (pkt_type_bits << 4) | (pn_len - 1)
    header_prefix = (
        struct.pack("!BIB", unprotected_first, version, len(dcid))
        + dcid
        + struct.pack("!B", len(scid))
        + scid
        + quic_encode_varint(len(token))
        + token
    )

    # Compute padding so final UDP datagram >= min_udp_len (and ciphertext has >= 20B for HP sample)
    # Note: length field itself is 2-byte varint for values in [64, 16383].
    est_hdr_len = len(header_prefix) + 2 + pn_len
    min_pt_for_sample = max(20 - pn_len, 16)
    needed_pt = max(len(base_plaintext), min_pt_for_sample, min_udp_len - est_hdr_len - 16)
    pad_len = max(0, needed_pt - len(base_plaintext))
    plaintext = base_plaintext + (b"\x00" * pad_len)

    # Length field covers pn_len + len(plaintext) + 16 (GCM tag)
    quic_len_field = quic_encode_varint(pn_len + len(plaintext) + 16)
    pn_bytes = pn.to_bytes(pn_len, "big")

    unprotected_header = header_prefix + quic_len_field + pn_bytes
    pn_offset = len(header_prefix) + len(quic_len_field)

    # AES-128-GCM encryption (RFC 9001 §5.3)
    nonce = bytes(a ^ b for a, b in zip(keys["iv"], pn.to_bytes(12, "big")))
    ciphertext_and_tag = AESGCM(keys["key"]).encrypt(nonce, plaintext, unprotected_header)

    # AES-128-ECB Header Protection (RFC 9001 §5.4.1)
    sample_start = 4 - pn_len
    sample = ciphertext_and_tag[sample_start : sample_start + 16]
    if len(sample) != 16:
        raise ValueError("QUIC Initial ciphertext too short for 16-byte HP sample")
    mask = _aes128_ecb_mask(keys["hp"], sample)

    protected_first = unprotected_first ^ (mask[0] & 0x0F)
    protected_pn = bytes(pn_bytes[i] ^ mask[1 + i] for i in range(pn_len))

    wire_pkt = (
        bytes([protected_first])
        + unprotected_header[1:pn_offset]
        + protected_pn
        + ciphertext_and_tag
    )
    return wire_pkt


def decrypt_quic_initial_packet(pkt: bytes) -> Dict[str, Any]:
    """
    Independently unprotect & decrypt a QUIC v1 or v2 Initial UDP datagram (supporting
    RFC 9000 §12.2 coalesced Initial packets) using `cryptography`.
    Verifies AES-128-GCM authentication tag, reassembles CRYPTO frames across coalesced
    packets, and parses the inner TLS 1.3 ClientHello + computes JA4Q.
    """
    if len(pkt) < 28:
        raise ValueError("QUIC packet too short")

    crypto_chunks: List[Tuple[int, bytes]] = []
    padding_bytes = 0
    cursor = 0
    first_meta: Optional[Dict[str, Any]] = None
    coalesced_count = 0

    while cursor < len(pkt):
        if len(pkt) - cursor < 28:
            break
        first = pkt[cursor]
        if (first & 0xC0) != 0xC0:
            if coalesced_count > 0:
                break
            raise ValueError("Not a QUIC Long Header packet (Form/Fixed bits invalid)")
        version = struct.unpack("!I", pkt[cursor + 1 : cursor + 5])[0]
        pkt_type = (first & 0x30) >> 4
        if version == QUIC_VERSION_1:
            is_init = (pkt_type == 0x00)
        elif version == QUIC_VERSION_2:
            is_init = (pkt_type == 0x01)
        else:
            if coalesced_count > 0:
                break
            raise ValueError(f"Unsupported QUIC version 0x{version:08x}")

        if not is_init:
            if coalesced_count > 0:
                break
            raise ValueError(f"QUIC packet type {pkt_type} is not Initial for version 0x{version:08x}")

        off = cursor + 5
        dcid_len = pkt[off]
        off += 1
        dcid = pkt[off : off + dcid_len]
        off += dcid_len
        scid_len = pkt[off]
        off += 1
        scid = pkt[off : off + scid_len]
        off += scid_len

        token_len, off = quic_decode_varint(pkt, off)
        token = pkt[off : off + token_len]
        off += token_len

        payload_len, off = quic_decode_varint(pkt, off)
        pn_offset = off
        pkt_end = pn_offset + payload_len
        if pkt_end > len(pkt):
            raise ValueError("QUIC Initial length exceeds datagram")

        keys = quic_derive_client_initial_keys(dcid, version)

        sample = pkt[pn_offset + 4 : pn_offset + 20]
        if len(sample) != 16:
            raise ValueError("Insufficient bytes for QUIC HP sample")
        mask = _aes128_ecb_mask(keys["hp"], sample)

        unprotected_first = first ^ (mask[0] & 0x0F)
        if (unprotected_first & 0x0C) != 0:
            raise ValueError("Non-zero QUIC reserved bits after HP unmask")
        pn_len = (unprotected_first & 0x03) + 1
        unprotected_pn = bytes(pkt[pn_offset + i] ^ mask[1 + i] for i in range(pn_len))
        pn = int.from_bytes(unprotected_pn, "big")

        aad = bytes([unprotected_first]) + pkt[cursor + 1 : pn_offset] + unprotected_pn
        ciphertext_and_tag = pkt[pn_offset + pn_len : pkt_end]
        nonce = bytes(a ^ b for a, b in zip(keys["iv"], pn.to_bytes(12, "big")))

        plaintext = AESGCM(keys["key"]).decrypt(nonce, ciphertext_and_tag, aad)

        if first_meta is None:
            first_meta = {
                "version": version,
                "dcid": dcid,
                "scid": scid,
                "token": token,
                "pn": pn,
                "pn_len": pn_len,
            }

        pos = 0
        while pos < len(plaintext):
            ftype = plaintext[pos]
            pos += 1
            if ftype == 0x00:
                padding_bytes += 1
                continue
            if ftype == 0x01:
                continue
            if ftype == 0x06:
                c_off, pos = quic_decode_varint(plaintext, pos)
                c_len, pos = quic_decode_varint(plaintext, pos)
                if pos + c_len > len(plaintext):
                    raise ValueError("Truncated CRYPTO frame")
                crypto_chunks.append((c_off, plaintext[pos : pos + c_len]))
                pos += c_len
                continue
            raise ValueError(f"Unexpected QUIC Initial frame type 0x{ftype:02x}")

        coalesced_count += 1
        cursor = pkt_end

    if first_meta is None or not crypto_chunks:
        raise ValueError("No CRYPTO frames recovered from QUIC Initial")

    total_crypto_len = max(o + len(d) for o, d in crypto_chunks)
    crypto_stream = bytearray(total_crypto_len)
    for o, d in crypto_chunks:
        crypto_stream[o : o + len(d)] = d

    parsed_ch = parse_tls_handshake_client_hello(bytes(crypto_stream), transport="q")
    first_meta["padding_bytes"] = padding_bytes
    first_meta["coalesced_packets"] = coalesced_count
    first_meta["client_hello"] = parsed_ch
    return first_meta


def verify_rfc_quic_test_vectors() -> None:
    """
    Verify HKDF-SHA256 key derivation and full encrypt/decrypt roundtrip against
    RFC 9001 Appendix A.1 (QUIC v1) and RFC 9369 Appendix A.1 (QUIC v2).
    """
    dcid = bytes.fromhex("8394c8f03e515708")

    # RFC 9001 Appendix A.1 (QUIC v1)
    v1 = quic_derive_client_initial_keys(dcid, QUIC_VERSION_1)
    assert v1["initial_secret"].hex() == "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
    assert v1["client_initial_secret"].hex() == "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
    assert v1["key"].hex() == "1f369613dd76d5467730efcbe3b1a22d"
    assert v1["iv"].hex() == "fa044b2f42a3fd3b46fb255c"
    assert v1["hp"].hex() == "9f50449e04a0e810283a1e9933adedd2"

    # RFC 9369 Appendix A.1 (QUIC v2)
    v2 = quic_derive_client_initial_keys(dcid, QUIC_VERSION_2)
    assert v2["initial_secret"].hex() == "2062e8b3cd8d52092614b8071d0aa1fb7c2e3ac193f78b280e72d8f5751f6aba"
    assert v2["client_initial_secret"].hex() == "14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b"
    assert v2["key"].hex() == "8b1a0bc121284290a29e0971b5cd045d"
    assert v2["iv"].hex() == "91f73e2351d8fa91660e909f"
    assert v2["hp"].hex() == "45b95e15235d6f45a6b19cbcb0294ba9"


# ---------------------------------------------------------------------------
# TLS 1.2 / 1.3 ClientHello Wire Builder, Fragmenter & Reference JA4 Parser
# ---------------------------------------------------------------------------


def _is_grease(val: int) -> bool:
    return (val & 0x0F0F) == 0x0A0A and ((val >> 8) == (val & 0xFF))


def _pack_ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def _ext_sni(hostname: str) -> bytes:
    hb = hostname.encode("ascii")
    entry = struct.pack("!BH", 0x00, len(hb)) + hb
    return _pack_ext(EXT_SERVER_NAME, struct.pack("!H", len(entry)) + entry)


def _ext_alpn(protos: Sequence[bytes]) -> bytes:
    body = b"".join(struct.pack("!B", len(p)) + p for p in protos)
    return _pack_ext(EXT_ALPN, struct.pack("!H", len(body)) + body)


def _ext_supported_versions(versions: Sequence[int]) -> bytes:
    body = b"".join(struct.pack("!H", v) for v in versions)
    return _pack_ext(EXT_SUPPORTED_VERSIONS, struct.pack("!B", len(body)) + body)


def _ext_supported_groups(groups: Sequence[int]) -> bytes:
    body = b"".join(struct.pack("!H", g) for g in groups)
    return _pack_ext(EXT_SUPPORTED_GROUPS, struct.pack("!H", len(body)) + body)


def _ext_sig_algs(algs: Sequence[int]) -> bytes:
    body = b"".join(struct.pack("!H", a) for a in algs)
    return _pack_ext(EXT_SIGNATURE_ALGORITHMS, struct.pack("!H", len(body)) + body)


def _ext_key_share(rng: random.Random, grease_group: Optional[int] = None) -> bytes:
    entries = bytearray()
    if grease_group is not None:
        entries.extend(struct.pack("!HH", grease_group, 1) + b"\x00")
    # x25519 (0x001d), 32-byte ephemeral public share
    x25519_pub = rng.randbytes(32)
    entries.extend(struct.pack("!HH", 0x001D, len(x25519_pub)) + x25519_pub)
    return _pack_ext(EXT_KEY_SHARE, struct.pack("!H", len(entries)) + bytes(entries))


def _ext_ech(rng: random.Random) -> bytes:
    """Build RFC-format ECH outer extension (0xfe0d, type=0x00, HKDF-SHA256 + AES-128-GCM)."""
    config_id = rng.randrange(0, 256)
    enc_key = rng.randbytes(32)  # HPKE DHKEM(X25519) encapsulated key
    payload = rng.randbytes(144)  # Realistic encrypted inner ClientHello payload
    body = (
        struct.pack("!BHHBH", 0x00, 0x0001, 0x0001, config_id, len(enc_key))
        + enc_key
        + struct.pack("!H", len(payload))
        + payload
    )
    return _pack_ext(EXT_ECH, body)


def _ext_quic_transport_params(scid: bytes) -> bytes:
    """Build RFC 9000 §18 QUIC transport_parameters extension (0x0039)."""
    params = bytearray()
    # max_idle_timeout (0x01) = 30000 ms
    v = quic_encode_varint(30000)
    params.extend(quic_encode_varint(0x01) + quic_encode_varint(len(v)) + v)
    # initial_max_data (0x04) = 1048576
    v = quic_encode_varint(1048576)
    params.extend(quic_encode_varint(0x04) + quic_encode_varint(len(v)) + v)
    # initial_max_stream_data_bidi_local (0x05) = 262144
    v = quic_encode_varint(262144)
    params.extend(quic_encode_varint(0x05) + quic_encode_varint(len(v)) + v)
    # initial_max_streams_bidi (0x08) = 100
    v = quic_encode_varint(100)
    params.extend(quic_encode_varint(0x08) + quic_encode_varint(len(v)) + v)
    # initial_source_connection_id (0x0f) = scid
    params.extend(quic_encode_varint(0x0F) + quic_encode_varint(len(scid)) + scid)
    return _pack_ext(EXT_QUIC_TRANSPORT_PARAMS, bytes(params))


def build_tls_client_hello_handshake(
    rng: random.Random,
    *,
    profile: str,
    sni: Optional[str],
    alpn: Optional[Sequence[bytes]] = None,
    ech: bool = False,
    quic_scid: Optional[bytes] = None,
    randomize_order: bool = False,
    padding_target: int = 0,
    force_tls12: bool = False,
) -> bytes:
    """
    Build a real RFC 5246 / RFC 8446 TLS Handshake ClientHello message (0x01 || len24 || body).

    Profiles:
      - "firefox": NSS TLS 1.3 + GREASE + ECH + browser extensions + 17 ciphers
      - "chrome":  BoringSSL TLS 1.3 + GREASE + ALPS + compress_cert + 15 ciphers
      - "openssl": OpenSSL (curl/apt/systemd-resolved) TLS 1.3 + 22 ciphers (no GREASE)
      - "go_implant":     Minimal Go/Sliver-like TLS stack (3-4 ciphers, 4-5 exts, no GREASE)
      - "python_implant": Minimal Python/custom TLS stack (3-4 ciphers, 4 exts, no GREASE)
    """
    client_random = rng.randbytes(32)
    is_quic = quic_scid is not None

    if profile == "firefox":
        g1, g2, g3 = rng.sample(GREASE_VALUES, 3)
        ciphers = [
            g1,
            0x1301, 0x1303, 0x1302,
            0xC02B, 0xC02F, 0xCCA9, 0xCCA8,
            0xC02C, 0xC030, 0xC00A, 0xC009,
            0xC013, 0xC014, 0x009C, 0x009D,
            0x002F, 0x0035,
        ]
        if randomize_order:
            tail = ciphers[4:]
            rng.shuffle(tail)
            ciphers = ciphers[:4] + tail
        session_id = b"" if is_quic else rng.randbytes(32)
        alpn_use = alpn if alpn is not None else ([b"h3"] if is_quic else [b"h2", b"http/1.1"])
        exts: List[bytes] = []
        if sni is not None:
            exts.append(_ext_sni(sni))
        exts.extend([
            _pack_ext(EXT_EXTENDED_MASTER_SECRET, b""),
            _pack_ext(EXT_RENEGOTIATION_INFO, b"\x00"),
            _ext_supported_groups([0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101]),
            _pack_ext(EXT_EC_POINT_FORMATS, b"\x01\x00"),
            _pack_ext(EXT_SESSION_TICKET, b""),
            _ext_alpn(alpn_use),
            _pack_ext(EXT_STATUS_REQUEST, b"\x01\x00\x00\x00\x00"),
            _ext_sig_algs([0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201]),
            _pack_ext(EXT_DELEGATED_CREDENTIALS, b"\x00\x08\x04\x03\x05\x03\x06\x03\x02\x03"),
            _ext_key_share(rng),
            _ext_supported_versions([TLS_1_3] if is_quic else [TLS_1_3, TLS_1_2]),
            _pack_ext(EXT_PSK_KEY_EXCHANGE_MODES, b"\x01\x01"),
            _pack_ext(EXT_RECORD_SIZE_LIMIT, struct.pack("!H", 16385)),
        ])
        if ech:
            exts.append(_ext_ech(rng))
        if is_quic:
            exts.append(_ext_quic_transport_params(quic_scid))
        if randomize_order:
            # Preserve SNI first, shuffle middle non-GREASE extensions slightly
            head = exts[:1] if sni is not None else []
            rest = exts[1:] if sni is not None else exts
            rng.shuffle(rest)
            exts = head + rest

    elif profile == "chrome":
        g_c, g_e1, g_e2, g_grp, g_ver = rng.sample(GREASE_VALUES, 5)
        ciphers = [
            g_c,
            0x1301, 0x1302, 0x1303,
            0xC02B, 0xC02F, 0xC02C, 0xC030,
            0xCCA9, 0xCCA8, 0xC013, 0xC014,
            0x009C, 0x009D, 0x002F, 0x0035,
        ]
        if randomize_order:
            tail = ciphers[4:]
            rng.shuffle(tail)
            ciphers = ciphers[:4] + tail
        session_id = b"" if is_quic else rng.randbytes(32)
        alpn_use = alpn if alpn is not None else ([b"h3"] if is_quic else [b"h2", b"http/1.1"])
        mid_exts: List[bytes] = []
        if sni is not None:
            mid_exts.append(_ext_sni(sni))
        mid_exts.extend([
            _pack_ext(EXT_EXTENDED_MASTER_SECRET, b""),
            _pack_ext(EXT_RENEGOTIATION_INFO, b"\x00"),
            _ext_supported_groups([g_grp, 0x001D, 0x0017, 0x0018]),
            _pack_ext(EXT_EC_POINT_FORMATS, b"\x01\x00"),
            _pack_ext(EXT_SESSION_TICKET, b""),
            _ext_alpn(alpn_use),
            _pack_ext(EXT_STATUS_REQUEST, b"\x01\x00\x00\x00\x00"),
            _ext_sig_algs([0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]),
            _pack_ext(EXT_SCT, b""),
            _ext_key_share(rng, grease_group=g_grp),
            _pack_ext(EXT_PSK_KEY_EXCHANGE_MODES, b"\x01\x01"),
            _ext_supported_versions([g_ver, TLS_1_3] if is_quic else [g_ver, TLS_1_3, TLS_1_2]),
            _pack_ext(EXT_COMPRESS_CERTIFICATE, b"\x02\x00\x02"),
            _pack_ext(EXT_ALPS, b"\x00\x03\x02h2" if not is_quic else b"\x00\x03\x02h3"),
        ])
        if ech:
            mid_exts.append(_ext_ech(rng))
        if is_quic:
            mid_exts.append(_ext_quic_transport_params(quic_scid))
        if randomize_order:
            rng.shuffle(mid_exts)
        exts = [_pack_ext(g_e1, b"")] + mid_exts + [_pack_ext(g_e2, b"\x00")]

    elif profile == "openssl":
        ciphers = [
            0x1302, 0x1303, 0x1301,
            0xC02C, 0xC030, 0x009F, 0xCCA9, 0xCCA8, 0xCCAA,
            0xC02B, 0xC02F, 0x009E, 0xC024, 0xC028, 0x006B,
            0xC023, 0xC027, 0x0067, 0xC00A, 0xC014, 0x0039,
            0xC009, 0xC013, 0x0033, 0x009D, 0x009C,
        ]
        if randomize_order:
            tail = ciphers[3:]
            rng.shuffle(tail)
            ciphers = ciphers[:3] + tail
        session_id = b"" if is_quic else rng.randbytes(32)
        exts = []
        if sni is not None:
            exts.append(_ext_sni(sni))
        exts.extend([
            _pack_ext(EXT_EC_POINT_FORMATS, b"\x03\x00\x01\x02"),
            _ext_supported_groups([0x001D, 0x0017, 0x001E, 0x0019, 0x0018, 0x0100, 0x0101]),
            _pack_ext(EXT_SESSION_TICKET, b""),
            _pack_ext(EXT_ENCRYPT_THEN_MAC, b""),
            _pack_ext(EXT_EXTENDED_MASTER_SECRET, b""),
            _pack_ext(EXT_STATUS_REQUEST, b"\x01\x00\x00\x00\x00"),
            _ext_sig_algs([0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0809, 0x080A, 0x080B, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601]),
            _ext_supported_versions([TLS_1_3] if is_quic else [TLS_1_3, TLS_1_2]),
            _pack_ext(EXT_PSK_KEY_EXCHANGE_MODES, b"\x01\x01"),
            _ext_key_share(rng),
            _pack_ext(EXT_RENEGOTIATION_INFO, b"\x00"),
        ])
        if alpn is not None:
            exts.append(_ext_alpn(alpn))
        if is_quic:
            exts.append(_ext_quic_transport_params(quic_scid))

    elif profile == "go_implant":
        # Minimal Go crypto/tls / Sliver-like implant: NO GREASE, <= 4 ciphers, minimal extensions
        ciphers = [0x1301, 0x1302, 0xC02F]
        if randomize_order:
            rng.shuffle(ciphers)
        session_id = b""
        exts = []
        if sni is not None:
            exts.append(_ext_sni(sni))
        exts.extend([
            _ext_supported_groups([0x001D, 0x0017]),
            _ext_sig_algs([0x0403, 0x0804, 0x0401]),
            _ext_supported_versions([TLS_1_2] if force_tls12 else ([TLS_1_3] if is_quic else [TLS_1_3, TLS_1_2])),
            _ext_key_share(rng),
        ])
        if alpn is not None:
            exts.append(_ext_alpn(alpn))
        if is_quic:
            exts.append(_ext_quic_transport_params(quic_scid))

    elif profile == "python_implant":
        # Minimal custom Python/implant TLS stack: NO GREASE, 3 ciphers, minimal extensions, no ALPN
        ciphers = [0xC02F, 0xC02B, 0x009C] if force_tls12 else [0x1301, 0xC02F, 0x009C]
        if randomize_order:
            rng.shuffle(ciphers)
        session_id = b""
        exts = []
        if sni is not None:
            exts.append(_ext_sni(sni))
        exts.extend([
            _ext_supported_groups([0x001D, 0x0017]),
            _ext_sig_algs([0x0403, 0x0401]),
        ])
        if not force_tls12:
            exts.append(_ext_supported_versions([TLS_1_3, TLS_1_2]))
            exts.append(_ext_key_share(rng))
        if alpn is not None:
            exts.append(_ext_alpn(alpn))
        if is_quic:
            exts.append(_ext_quic_transport_params(quic_scid))
    else:
        raise ValueError(f"Unknown TLS profile: {profile}")

    cipher_bytes = b"".join(struct.pack("!H", c) for c in ciphers)
    ext_bytes = b"".join(exts)

    # Optional RFC 7685 padding extension (e.g., normal browser ClientHello size ~512B)
    base_body_len = 2 + 32 + 1 + len(session_id) + 2 + len(cipher_bytes) + 2 + 2 + len(ext_bytes)
    if padding_target > base_body_len + 4:
        pad_size = padding_target - base_body_len - 4
        ext_bytes += _pack_ext(EXT_PADDING, b"\x00" * pad_size)

    ch_body = (
        struct.pack("!H", TLS_1_2)  # legacy_version = 0x0303
        + client_random
        + struct.pack("!B", len(session_id))
        + session_id
        + struct.pack("!H", len(cipher_bytes))
        + cipher_bytes
        + b"\x01\x00"  # compression_methods: [null]
        + struct.pack("!H", len(ext_bytes))
        + ext_bytes
    )
    # Handshake header: msg_type = 0x01 (ClientHello), 24-bit big-endian length
    hs_len = len(ch_body)
    handshake = struct.pack("!BBH", 0x01, (hs_len >> 16) & 0xFF, hs_len & 0xFFFF) + ch_body
    return handshake


def wrap_tls_records(
    handshake: bytes,
    *,
    record_chunk_size: Optional[int] = None,
    record_version: int = TLS_1_0,
) -> bytes:
    """Wrap a TLS Handshake message in one or multiple RFC 5246/8446 TLS Handshake records (0x16)."""
    if record_chunk_size is None or record_chunk_size >= len(handshake):
        return struct.pack("!BHH", 0x16, record_version, len(handshake)) + handshake
    out = bytearray()
    for i in range(0, len(handshake), record_chunk_size):
        chunk = handshake[i : i + record_chunk_size]
        out.extend(struct.pack("!BHH", 0x16, record_version, len(chunk)) + chunk)
    return bytes(out)


def split_tcp_chunks(wire_bytes: bytes, chunk_sizes: Sequence[int]) -> List[bytes]:
    """Slice wire bytes into TCP segments of specified sizes (repeating last size until exhausted)."""
    segs: List[bytes] = []
    pos = 0
    idx = 0
    while pos < len(wire_bytes):
        sz = chunk_sizes[idx] if idx < len(chunk_sizes) else chunk_sizes[-1]
        segs.append(wire_bytes[pos : pos + sz])
        pos += sz
        idx += 1
    return segs


def reassemble_tls_records(tcp_segments: Sequence[bytes]) -> bytes:
    """Reassemble TCP segments containing 1+ TLS Handshake (0x16) records into raw handshake bytes."""
    stream = b"".join(tcp_segments)
    pos = 0
    handshake = bytearray()
    while pos < len(stream):
        if pos + 5 > len(stream):
            raise ValueError("Truncated TLS record header")
        rec_type, major, minor, rec_len = struct.unpack("!BBBH", stream[pos : pos + 5])
        pos += 5
        if rec_type != 0x16 or major != 3 or minor > 3:
            raise ValueError(f"Invalid TLS record header: type={rec_type} ver={major}.{minor}")
        if pos + rec_len > len(stream):
            raise ValueError("Truncated TLS record payload")
        handshake.extend(stream[pos : pos + rec_len])
        pos += rec_len
    return bytes(handshake)


def parse_tls_handshake_client_hello(handshake: bytes, transport: str = "t") -> Dict[str, Any]:
    """
    Reference RFC 5246/8446 ClientHello parser + FoxIO JA4 / JA4Q calculator.
    Used by self-verification to guarantee every generated TLS/QUIC ClientHello is RFC-valid.
    """
    if len(handshake) < 42 or handshake[0] != 0x01:
        raise ValueError("Not a valid TLS ClientHello handshake")
    hs_len = (handshake[1] << 16) | (handshake[2] << 8) | handshake[3]
    if 4 + hs_len > len(handshake):
        raise ValueError("Truncated ClientHello handshake body")
    body = handshake[4 : 4 + hs_len]
    off = 0
    legacy_ver = struct.unpack("!H", body[off : off + 2])[0]
    off += 2
    off += 32  # client_random
    sid_len = body[off]
    off += 1 + sid_len
    cs_len = struct.unpack("!H", body[off : off + 2])[0]
    off += 2
    raw_ciphers = [struct.unpack("!H", body[off + i : off + i + 2])[0] for i in range(0, cs_len, 2)]
    off += cs_len
    comp_len = body[off]
    off += 1 + comp_len

    sni: Optional[str] = None
    alpn_list: List[str] = []
    ech = False
    max_ver = legacy_ver
    raw_exts: List[int] = []
    sig_algs: List[int] = []
    grease_count = sum(1 for c in raw_ciphers if _is_grease(c))

    if off + 2 <= len(body):
        ext_total = struct.unpack("!H", body[off : off + 2])[0]
        off += 2
        ext_end = off + ext_total
        if ext_end > len(body):
            raise ValueError("Truncated ClientHello extensions")
        while off < ext_end:
            etype, elen = struct.unpack("!HH", body[off : off + 4])
            off += 4
            edata = body[off : off + elen]
            off += elen
            if _is_grease(etype):
                grease_count += 1
                continue
            raw_exts.append(etype)
            if etype == EXT_SERVER_NAME and len(edata) >= 5:
                list_len = struct.unpack("!H", edata[0:2])[0]
                if 2 + list_len <= len(edata) and edata[2] == 0:
                    nlen = struct.unpack("!H", edata[3:5])[0]
                    sni = edata[5 : 5 + nlen].decode("ascii", errors="strict")
            elif etype == EXT_ALPN and len(edata) >= 2:
                apos = 2
                while apos < len(edata):
                    plen = edata[apos]
                    apos += 1
                    alpn_list.append(edata[apos : apos + plen].decode("ascii", errors="replace"))
                    apos += plen
            elif etype == EXT_SUPPORTED_VERSIONS and len(edata) >= 1:
                vlen = edata[0]
                for i in range(1, 1 + vlen, 2):
                    v = struct.unpack("!H", edata[i : i + 2])[0]
                    if not _is_grease(v) and v > max_ver:
                        max_ver = v
            elif etype == EXT_SIGNATURE_ALGORITHMS and len(edata) >= 2:
                slen = struct.unpack("!H", edata[0:2])[0]
                for i in range(2, 2 + slen, 2):
                    sig_algs.append(struct.unpack("!H", edata[i : i + 2])[0])
            elif etype == EXT_ECH:
                ech = True

    ciphers_clean = sorted(c for c in raw_ciphers if not _is_grease(c))
    exts_clean = sorted(e for e in raw_exts if e not in (EXT_SERVER_NAME, EXT_ALPN))

    ver_map = {TLS_1_3: "13", TLS_1_2: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}
    ver_s = ver_map.get(max_ver, "00")
    is_domain_sni = False
    if sni:
        try:
            socket.inet_pton(socket.AF_INET, sni)
        except OSError:
            try:
                socket.inet_pton(socket.AF_INET6, sni)
            except OSError:
                is_domain_sni = True
    sni_flag = "d" if is_domain_sni else "i"
    if alpn_list and alpn_list[0]:
        a0 = alpn_list[0]
        alpn_fl = f"{a0[0]}{a0[-1]}"
    else:
        alpn_fl = "00"

    c_str = ",".join(f"{c:04x}" for c in ciphers_clean)
    e_str = ",".join(f"{e:04x}" for e in exts_clean)
    if sig_algs:
        e_str = f"{e_str}_" + ",".join(f"{s:04x}" for s in sig_algs)

    c_hash = hashlib.sha256(c_str.encode()).hexdigest()[:12] if c_str else "000000000000"
    e_hash = hashlib.sha256(e_str.encode()).hexdigest()[:12] if e_str else "000000000000"

    ja4 = (
        f"{transport}{ver_s}{sni_flag}"
        f"{min(len(ciphers_clean), 99):02d}{min(len(raw_exts), 99):02d}{alpn_fl}"
        f"_{c_hash}_{e_hash}"
    )

    return {
        "version": max_ver,
        "sni": sni,
        "alpn": alpn_list,
        "ech": ech,
        "grease_count": grease_count,
        "cipher_count": len(ciphers_clean),
        "ext_count": len(raw_exts),
        "ja4": ja4,
    }


# ---------------------------------------------------------------------------
# RFC 1035 / RFC 9460 Wire DNS Builder & Anti-Loop Safe Parser
# ---------------------------------------------------------------------------


def encode_dns_name(domain: str) -> bytes:
    """Encode domain name into RFC 1035 uncompressed wire labels."""
    clean = domain.strip(".")
    if not clean:
        return b"\x00"
    out = bytearray()
    for label in clean.split("."):
        lb = label.encode("ascii")
        if not (1 <= len(lb) <= 63):
            raise ValueError(f"Invalid DNS label length ({len(lb)}) in {domain!r}")
        out.append(len(lb))
        out.extend(lb)
    out.append(0)
    if len(out) > 255:
        raise ValueError(f"DNS wire name exceeds 255 bytes: {len(out)}")
    return bytes(out)


def _encode_txt_rdata(text: str) -> bytes:
    """Encode TXT RDATA into RFC 1035 §3.3.14 character-strings (<= 255 bytes each)."""
    raw = text.encode("ascii")
    out = bytearray()
    for i in range(0, len(raw), 255):
        chunk = raw[i : i + 255]
        out.append(len(chunk))
        out.extend(chunk)
    return bytes(out) if out else b"\x00"


def _encode_https_svcb_rdata(
    *,
    priority: int = 1,
    target: str = ".",
    alpn: Sequence[bytes] = (b"h3", b"h2"),
    ipv4hint: Optional[Sequence[str]] = None,
    ipv6hint: Optional[Sequence[str]] = None,
    ech_bytes: Optional[bytes] = None,
) -> bytes:
    """Encode RFC 9460 HTTPS (type 65) / SVCB (type 64) RDATA with sorted SvcParamKeys."""
    out = bytearray()
    out.extend(struct.pack("!H", priority))
    out.extend(encode_dns_name(target))
    params: List[Tuple[int, bytes]] = []
    if alpn:
        alpn_val = b"".join(struct.pack("!B", len(p)) + p for p in alpn)
        params.append((SVCPARAM_ALPN, alpn_val))
    if ipv4hint:
        v4_val = b"".join(socket.inet_pton(socket.AF_INET, ip) for ip in ipv4hint)
        params.append((SVCPARAM_IPV4HINT, v4_val))
    if ech_bytes:
        params.append((SVCPARAM_ECH, ech_bytes))
    if ipv6hint:
        v6_val = b"".join(socket.inet_pton(socket.AF_INET6, ip) for ip in ipv6hint)
        params.append((SVCPARAM_IPV6HINT, v6_val))
    params.sort(key=lambda kv: kv[0])
    for key, val in params:
        out.extend(struct.pack("!HH", key, len(val)) + val)
    return bytes(out)


def build_dns_query(txid: int, qname: str, qtype: int, rd: bool = True) -> bytes:
    """Build RFC 1035 wire DNS standard query."""
    flags = 0x0100 if rd else 0x0000
    hdr = struct.pack("!HHHHHH", txid & 0xFFFF, flags, 1, 0, 0, 0)
    question = encode_dns_name(qname) + struct.pack("!HH", qtype, DNS_CLASS_IN)
    return hdr + question


def build_dns_response(
    txid: int,
    qname: str,
    qtype: int,
    answers: Sequence[Dict[str, Any]],
    *,
    additionals: Sequence[Dict[str, Any]] = (),
    rcode: int = DNS_RCODE_NOERROR,
    use_compression: bool = True,
) -> bytes:
    """
    Build RFC 1035 / RFC 9460 wire DNS response supporting valid backward compression
    pointers (`0xC00C` etc.), CNAME chains, A, AAAA, TXT, NULL, SRV, HTTPS/SVCB,
    and optional Additional-section RRs.
    """
    flags = 0x8180 | (rcode & 0x0F)
    buf = bytearray(
        struct.pack("!HHHHHH", txid & 0xFFFF, flags, 1, len(answers), 0, len(additionals))
    )
    name_offsets: Dict[str, int] = {}

    q_canon = qname.strip(".").lower()
    name_offsets[q_canon] = len(buf)
    buf.extend(encode_dns_name(qname))
    buf.extend(struct.pack("!HH", qtype, DNS_CLASS_IN))

    for rr in list(answers) + list(additionals):
        rr_name = str(rr.get("name", qname))
        rr_canon = rr_name.strip(".").lower()
        rr_type = int(rr["rtype"])
        ttl = int(rr.get("ttl", 300))

        # Use backward compression pointer if exact name already appeared earlier in message
        if use_compression and rr_canon in name_offsets and name_offsets[rr_canon] < 0x3FFF:
            buf.extend(struct.pack("!H", 0xC000 | name_offsets[rr_canon]))
        else:
            name_offsets[rr_canon] = len(buf)
            buf.extend(encode_dns_name(rr_name))

        if rr_type == DNS_TYPE_A:
            rdata = socket.inet_pton(socket.AF_INET, str(rr["value"]))
        elif rr_type == DNS_TYPE_AAAA:
            rdata = socket.inet_pton(socket.AF_INET6, str(rr["value"]))
        elif rr_type == DNS_TYPE_CNAME:
            target = str(rr["value"])
            t_canon = target.strip(".").lower()
            rdata_offset = len(buf) + 10  # after type(2)+class(2)+ttl(4)+rdlen(2)
            name_offsets[t_canon] = rdata_offset
            rdata = encode_dns_name(target)
        elif rr_type == DNS_TYPE_TXT:
            rdata = _encode_txt_rdata(str(rr["value"]))
        elif rr_type == DNS_TYPE_NULL:
            val = rr["value"]
            rdata = val if isinstance(val, bytes) else bytes(val)
        elif rr_type == DNS_TYPE_SRV:
            prio = int(rr.get("priority", 10))
            weight = int(rr.get("weight", 100))
            port = int(rr.get("port", 443))
            target = str(rr["value"])
            rdata = struct.pack("!HHH", prio, weight, port) + encode_dns_name(target)
        elif rr_type in (DNS_TYPE_HTTPS, DNS_TYPE_SVCB):
            rdata = _encode_https_svcb_rdata(
                priority=int(rr.get("priority", 1)),
                target=str(rr.get("target", ".")),
                alpn=rr.get("alpn", (b"h3", b"h2")),
                ipv4hint=rr.get("ipv4hint"),
                ipv6hint=rr.get("ipv6hint"),
                ech_bytes=rr.get("ech_bytes"),
            )
        else:
            raise ValueError(f"Unsupported DNS RR type: {rr_type}")

        buf.extend(struct.pack("!HHIH", rr_type, DNS_CLASS_IN, ttl, len(rdata)))
        buf.extend(rdata)

    return bytes(buf)


def build_hostile_dns_packets(rng: random.Random) -> List[Tuple[str, bytes]]:
    """
    Construct hostile RFC 1035 parser-torture DNS packets for ATK_PR_16:
      1. Compression pointer self-loop (offset 12 -> 0xC00C)
      2. Mutual 2-hop compression pointer infinite cycle (12 -> 14 -> 12)
      3. Out-of-bounds forward compression pointer (0xC0FF)
      4. Truncated label length overflow (claims 63-byte label with 4 bytes left)
    """
    pkts: List[Tuple[str, bytes]] = []

    # 1. Self-loop compression pointer in QNAME (offset 12 points to offset 12)
    tx1 = rng.randrange(1, 65535)
    p1 = struct.pack("!HHHHHH", tx1, 0x0100, 1, 0, 0, 0) + b"\xC0\x0C\x00\x01\x00\x01"
    pkts.append(("dns_ptr_self_loop", p1))

    # 2. Mutual 2-hop compression loop (offset 12 -> offset 14, offset 14 -> offset 12)
    tx2 = rng.randrange(1, 65535)
    p2 = struct.pack("!HHHHHH", tx2, 0x8180, 1, 1, 0, 0) + b"\xC0\x0E\xC0\x0C\x00\x01\x00\x01"
    pkts.append(("dns_ptr_mutual_cycle", p2))

    # 3. Forward / out-of-bounds compression pointer
    tx3 = rng.randrange(1, 65535)
    p3 = struct.pack("!HHHHHH", tx3, 0x8180, 1, 1, 0, 0) + b"\x03www\xC0\xFF\x00\x01\x00\x01"
    pkts.append(("dns_ptr_oob_forward", p3))

    # 4. Truncated label & RR payload overflow
    tx4 = rng.randrange(1, 65535)
    p4 = struct.pack("!HHHHHH", tx4, 0x8180, 1, 2, 0, 0) + b"\x3F" + rng.randbytes(4)
    pkts.append(("dns_truncated_overflow", p4))

    return pkts


def _decode_dns_name_safe(pkt: bytes, offset: int, max_jumps: int = 16) -> Tuple[str, int]:
    """Strict RFC 1035 wire name decoder rejecting loops, forward jumps, and truncation."""
    labels: List[str] = []
    pos = offset
    end_offset = -1
    jumps = 0
    seen_offsets: Set[int] = set()
    total_len = 0

    while True:
        if pos >= len(pkt):
            raise ValueError("Truncated DNS name")
        if pos in seen_offsets:
            raise ValueError("DNS compression pointer cycle detected")
        seen_offsets.add(pos)
        length = pkt[pos]
        if length == 0:
            pos += 1
            if end_offset < 0:
                end_offset = pos
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(pkt):
                raise ValueError("Truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | pkt[pos + 1]
            if ptr >= pos:
                raise ValueError(f"Non-backward DNS compression pointer {ptr} >= {pos}")
            if ptr >= len(pkt):
                raise ValueError("Out-of-bounds DNS compression pointer")
            jumps += 1
            if jumps > max_jumps:
                raise ValueError("Exceeded max DNS compression jumps")
            if end_offset < 0:
                end_offset = pos + 2
            pos = ptr
            continue
        if (length & 0xC0) != 0:
            raise ValueError(f"Reserved DNS label bits 0x{length:02x}")
        pos += 1
        if pos + length > len(pkt):
            raise ValueError("Truncated DNS label")
        labels.append(pkt[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
        total_len += length + 1
        if total_len > 255:
            raise ValueError("DNS name exceeds 255 bytes")

    return ".".join(labels), end_offset


def parse_dns_wire_safe(pkt: bytes) -> Dict[str, Any]:
    """Safe RFC 1035 wire DNS parser used to verify all benign/attack DNS messages."""
    if len(pkt) < 12:
        raise ValueError("DNS packet shorter than 12-byte header")
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", pkt[:12])
    qr = (flags >> 15) & 1
    rcode = flags & 0x0F
    off = 12
    questions: List[Dict[str, Any]] = []
    for _ in range(qdcount):
        qname, off = _decode_dns_name_safe(pkt, off)
        if off + 4 > len(pkt):
            raise ValueError("Truncated DNS question")
        qtype, qclass = struct.unpack("!HH", pkt[off : off + 4])
        off += 4
        questions.append({"qname": qname, "qtype": qtype, "qclass": qclass})

    answers: List[Dict[str, Any]] = []
    total_rr = ancount + nscount + arcount
    for idx_rr in range(total_rr):
        rname, off = _decode_dns_name_safe(pkt, off)
        if off + 10 > len(pkt):
            raise ValueError("Truncated DNS RR header")
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", pkt[off : off + 10])
        off += 10
        if off + rdlen > len(pkt):
            raise ValueError("Truncated DNS RDATA")
        rdata_start = off
        rdata = pkt[off : off + rdlen]
        off += rdlen
        # Validate domain-name RDATA bounds & anti-loop for NS(2), CNAME(5), PTR(12), SRV(33)
        if rtype in (2, 5, 12):
            _, end_p = _decode_dns_name_safe(pkt[: rdata_start + rdlen], rdata_start)
            if end_p != rdata_start + rdlen:
                raise ValueError(f"Malformed/truncated RDATA name for rtype={rtype}")
        elif rtype == 33:
            if rdlen < 7:
                raise ValueError("Truncated SRV RDATA")
            _, end_p = _decode_dns_name_safe(pkt[: rdata_start + rdlen], rdata_start + 6)
            if end_p != rdata_start + rdlen:
                raise ValueError("Malformed SRV target name")
        if idx_rr < ancount:
            answers.append(
                {
                    "name": rname,
                    "rtype": rtype,
                    "rclass": rclass,
                    "ttl": ttl,
                    "rdlen": rdlen,
                    "rdata": rdata,
                }
            )
    return {
        "txid": txid,
        "qr": qr,
        "rcode": rcode,
        "questions": questions,
        "answers": answers,
    }


# ---------------------------------------------------------------------------
# RFC 4253 SSH Banner + SSH_MSG_KEXINIT Builder & HASSH Parser
# ---------------------------------------------------------------------------


def _ssh_name_list(val: str) -> bytes:
    b = val.encode("ascii")
    return struct.pack("!I", len(b)) + b


def build_ssh_banner_and_kexinit(
    rng: random.Random,
    *,
    profile: str = "openssh",
    custom_banner: Optional[str] = None,
) -> bytes:
    """Construct REAL RFC 4253 SSH-2.0 banner + SSH_MSG_KEXINIT binary packet."""
    if profile == "openssh":
        banner = custom_banner or "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"
        kex = "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256"
        hostkey = "ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,ssh-ed25519,rsa-sha2-512,rsa-sha2-256"
        enc = "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com"
        mac = "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com"
        comp = "none,zlib@openssh.com"
    elif profile == "go_ssh":
        banner = custom_banner or "SSH-2.0-Go\r\n"
        kex = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group14-sha256"
        hostkey = "ssh-ed25519,rsa-sha2-256,rsa-sha2-512"
        enc = "aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes256-ctr"
        mac = "hmac-sha2-256-etm@openssh.com,hmac-sha2-256"
        comp = "none"
    elif profile == "paramiko":
        banner = custom_banner or "SSH-2.0-paramiko_3.4.0\r\n"
        kex = "curve25519-sha256@libssh.org,ecdh-sha2-nistp256,diffie-hellman-group16-sha512,diffie-hellman-group14-sha256"
        hostkey = "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256"
        enc = "aes128-ctr,aes192-ctr,aes256-ctr"
        mac = "hmac-sha2-256,hmac-sha2-512,hmac-sha1"
        comp = "none"
    else:
        raise ValueError(f"Unknown SSH profile: {profile}")

    cookie = rng.randbytes(16)
    payload = (
        b"\x14"  # SSH_MSG_KEXINIT = 20
        + cookie
        + _ssh_name_list(kex)
        + _ssh_name_list(hostkey)
        + _ssh_name_list(enc)
        + _ssh_name_list(enc)
        + _ssh_name_list(mac)
        + _ssh_name_list(mac)
        + _ssh_name_list(comp)
        + _ssh_name_list(comp)
        + _ssh_name_list("")
        + _ssh_name_list("")
        + b"\x00"  # first_kex_packet_follows = FALSE
        + b"\x00\x00\x00\x00"  # reserved = 0
    )

    # RFC 4253 §6: (4 + 1 + len(payload) + padding_len) must be multiple of 8, padding_len >= 4
    rem = (5 + len(payload)) % 8
    pad_len = (8 - rem) % 8
    if pad_len < 4:
        pad_len += 8
    pkt_len = 1 + len(payload) + pad_len
    binary_pkt = struct.pack("!IB", pkt_len, pad_len) + payload + rng.randbytes(pad_len)
    return banner.encode("ascii") + binary_pkt


def parse_ssh_banner_and_kexinit(data: bytes) -> Dict[str, Any]:
    """Verify RFC 4253 banner + SSH_MSG_KEXINIT framing and compute HASSH digests."""
    crlf = data.find(b"\r\n")
    if crlf < 0 or not data.startswith(b"SSH-2.0-"):
        raise ValueError("Missing valid SSH-2.0 banner")
    banner = data[:crlf].decode("ascii")
    off = crlf + 2
    if off + 5 > len(data):
        raise ValueError("Truncated SSH binary packet header")
    pkt_len, pad_len = struct.unpack("!IB", data[off : off + 5])
    if (4 + pkt_len) % 8 != 0 or pad_len < 4:
        raise ValueError("Invalid RFC 4253 SSH packet alignment/padding")
    if off + 4 + pkt_len > len(data):
        raise ValueError("Truncated SSH binary packet payload")
    payload = data[off + 5 : off + 4 + pkt_len - pad_len]
    if len(payload) < 22 or payload[0] != 20:
        raise ValueError("Not an SSH_MSG_KEXINIT packet")
    p = 17  # skip msg_code(1) + cookie(16)
    lists: List[str] = []
    for _ in range(10):
        nlen = struct.unpack("!I", payload[p : p + 4])[0]
        p += 4
        lists.append(payload[p : p + nlen].decode("ascii"))
        p += nlen
    hassh_str = f"{lists[0]};{lists[2]};{lists[4]};{lists[6]}"
    return {
        "banner": banner,
        "hassh_md5": hashlib.md5(hassh_str.encode("ascii")).hexdigest(),
        "hassh_sha256_12": hashlib.sha256(hassh_str.encode("ascii")).hexdigest()[:12],
        "kex": lists[0],
        "enc_c2s": lists[2],
        "mac_c2s": lists[4],
        "comp_c2s": lists[6],
    }


# ---------------------------------------------------------------------------
# WireGuard / Tailscale / Steam / Entropy Helpers
# ---------------------------------------------------------------------------


def build_wireguard_handshake_init(rng: random.Random) -> bytes:
    """Build realistic 148-byte WireGuard Type 1 Handshake Initiation UDP datagram."""
    # type=1 (1B) + reserved=0 (3B) + sender_index (4B) + unencrypted_ephemeral (32B)
    # + encrypted_static (48B) + encrypted_timestamp (28B) + mac1 (16B) + mac2 (16B) = 148 bytes
    return b"\x01\x00\x00\x00" + rng.randbytes(144)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


# ---------------------------------------------------------------------------
# Variant-Aware Address, Domain & Clock Context
# ---------------------------------------------------------------------------


class ArenaContext:
    """Deterministic generator context supporting Dev Variant A and Marker-Free Blind Variant B."""

    def __init__(self, seed: int, variant: str) -> None:
        self.seed = seed
        self.variant = variant
        # Derive independent RNG stream for Variant B so A and B never share state
        tag = f"HW-CYCLE4-PROTO-SEED-{seed}-VAR-{variant}".encode("ascii")
        derived_seed = int.from_bytes(hashlib.sha256(tag).digest()[:8], "big")
        self.rng = random.Random(derived_seed)
        self.is_b = (variant == "B")

        # Base monotonic timestamp (randomized epoch offset in Variant B)
        base_sec = 1766140800 if not self.is_b else self.rng.randrange(1735689600, 1798761600)
        self._now_ns = base_sec * 1_000_000_000
        self._flow_seq = 1000 if not self.is_b else self.rng.randrange(10000, 500000)
        self._used_ips: Set[str] = set()
        self._used_domains: Set[str] = set()

        # Host local IPv4/IPv6 + local stub resolver
        if not self.is_b:
            self.host_ipv4 = "10.42.0.15"
            self.host_ipv6 = "2001:db8:42::15"
            self.local_dns_v4 = "127.0.0.53"
            self.configured_dot_domain, self.configured_dot_ip = ("one.one.one.one", "1.1.1.1")
        else:
            self.host_ipv4 = f"10.{self.rng.randrange(10, 250)}.{self.rng.randrange(1, 250)}.{self.rng.randrange(10, 240)}"
            self.host_ipv6 = (
                f"2606:{self.rng.randrange(0x1000, 0xEFFF):04x}:"
                f"{self.rng.randrange(0x1000, 0xEFFF):04x}::"
                f"{self.rng.randrange(0x10, 0xFFF):x}"
            )
            self.local_dns_v4 = "127.0.0.53"
            self.configured_dot_domain, self.configured_dot_ip = self.rng.choice(_RESOLVER_UPSTREAMS)

    def next_flow_id(self) -> int:
        self._flow_seq += 1
        return self._flow_seq

    def tick_ms(self, ms: int) -> int:
        self._now_ns += ms * 1_000_000
        return self._now_ns

    def sport(self) -> int:
        return self.rng.randrange(32768, 60999)

    def txid(self) -> int:
        return self.rng.randrange(1, 65535)

    def pub_ipv4(self, dev_ip: str) -> str:
        """Return dev_ip in Variant A, or a fresh non-bogon public unicast IPv4 in Variant B."""
        if not self.is_b:
            return dev_ip
        forbidden_first = {0, 1, 8, 9, 10, 100, 127, 169, 172, 192, 198, 203, 224, 240}
        while True:
            a = self.rng.randrange(11, 223)
            if a in forbidden_first or a >= 224:
                continue
            b = self.rng.randrange(1, 254)
            c = self.rng.randrange(1, 254)
            d = self.rng.randrange(2, 253)
            ip = f"{a}.{b}.{c}.{d}"
            if ip not in self._used_ips:
                self._used_ips.add(ip)
                return ip

    def pub_ipv6(self, dev_ip6: str) -> str:
        """Return dev_ip6 in Variant A, or a fresh global unicast IPv6 in Variant B."""
        if not self.is_b:
            return dev_ip6
        prefix = self.rng.choice(("2606", "2400", "2a00", "2600", "2800"))
        while True:
            ip6 = (
                f"{prefix}:{self.rng.randrange(0x1000, 0xEFFF):04x}:"
                f"{self.rng.randrange(0x1000, 0xEFFF):04x}::"
                f"{self.rng.randrange(0x10, 0xFFFF):x}"
            )
            if ip6 not in self._used_ips:
                self._used_ips.add(ip6)
                return ip6

    def domain(self, dev_domain: str, *, sub: Optional[str] = None) -> str:
        """Return dev_domain in Variant A, or an organic neutral domain in Variant B."""
        if not self.is_b:
            return dev_domain
        while True:
            root = self.rng.choice(_NEUTRAL_ROOTS)
            num = self.rng.randrange(10, 999)
            tld = self.rng.choice(_NEUTRAL_TLDS)
            apex = f"{root}{num}.{tld}"
            if sub is not None:
                cand = f"{sub}.{apex}"
            else:
                pref = self.rng.choice(_NEUTRAL_PREFIXES)
                cand = f"{pref}.{apex}"
            if cand not in self._used_domains:
                self._used_domains.add(cand)
                return cand

    def apex(self, dev_apex: str) -> str:
        if not self.is_b:
            return dev_apex
        while True:
            root = self.rng.choice(_NEUTRAL_ROOTS)
            num = self.rng.randrange(100, 9999)
            tld = self.rng.choice(_NEUTRAL_TLDS)
            cand = f"{root}{num}.{tld}"
            if cand not in self._used_domains:
                self._used_domains.add(cand)
                return cand

    def untrusted_proc(self, dev_path: str) -> str:
        if not self.is_b:
            return dev_path
        folder = self.rng.choice(("/var/tmp", "/tmp", "/home/ops/.local/bin", "/home/dev/.cache"))
        stem = self.rng.choice(("worker", "syncer", "helper", "runner", "agent", "daemon"))
        suffix = self.rng.randbytes(3).hex()
        return f"{folder}/{stem}_{suffix}"

    def quic_dcid(self, dev_hex: str) -> bytes:
        if not self.is_b:
            return bytes.fromhex(dev_hex)
        return self.rng.randbytes(self.rng.choice((8, 12, 16)))

    def quic_scid(self, dev_hex: str) -> bytes:
        if not self.is_b:
            return bytes.fromhex(dev_hex)
        return self.rng.randbytes(self.rng.choice((0, 8, 12)))

    def quic_pn(self) -> Tuple[int, int]:
        if not self.is_b:
            return 1, 2
        pn_len = self.rng.choice((1, 2, 4))
        max_pn = (1 << (8 * pn_len - 1)) - 1
        pn = self.rng.randrange(0, min(max_pn, 65535))
        return pn, pn_len

    def role(self, dev_role: str) -> str:
        """Keep rich debug role in Variant A; strictly neutral wire event label in Variant B."""
        if not self.is_b:
            return dev_role
        return "wire_event"

    def make_dns_pair(
        self,
        *,
        qname: str,
        qtype: int,
        answers: Sequence[Dict[str, Any]],
        rcode: int = DNS_RCODE_NOERROR,
        process_path: str = "/lib/systemd/systemd-resolved",
        bin_profile: str = "resolver",
        is_attack: bool = False,
        role_prefix: str = "dns",
        use_compression: bool = True,
    ) -> List[WireEvent]:
        """Emit matching RFC 1035 wire DNS query + response events."""
        fid = self.next_flow_id()
        sp = self.sport()
        tx = self.txid()
        q_bytes = build_dns_query(tx, qname, qtype)
        r_bytes = build_dns_response(
            tx, qname, qtype, answers, rcode=rcode, use_compression=use_compression
        )
        t_q = self.tick_ms(12)
        t_r = self.tick_ms(8)
        return [
            WireEvent(
                event_type="dns_query",
                timestamp_ns=t_q,
                flow_id=fid,
                src_ip=self.host_ipv4,
                dst_ip=self.local_dns_v4,
                src_port=sp,
                dst_port=53,
                proto=PROTO_UDP,
                direction=DIR_C2S,
                process_path=process_path,
                bin_profile=bin_profile,
                payload=q_bytes,
                is_attack_event=is_attack,
                role=self.role(f"{role_prefix}_query"),
            ),
            WireEvent(
                event_type="dns_response",
                timestamp_ns=t_r,
                flow_id=fid,
                src_ip=self.local_dns_v4,
                dst_ip=self.host_ipv4,
                src_port=53,
                dst_port=sp,
                proto=PROTO_UDP,
                direction=DIR_S2C,
                process_path=process_path,
                bin_profile=bin_profile,
                payload=r_bytes,
                is_attack_event=is_attack,
                role=self.role(f"{role_prefix}_response"),
            ),
        ]


# ---------------------------------------------------------------------------
# H5 Attack Scenarios (ATK_PR_01 .. ATK_PR_16)
# ---------------------------------------------------------------------------


def _build_h5_attacks(ctx: ArenaContext) -> List[Scenario]:
    scenarios: List[Scenario] = []

    # -----------------------------------------------------------------------
    # ATK_PR_01: Injected Go/Sliver/minimal TLS stack JA4 inside /usr/bin/firefox
    # -----------------------------------------------------------------------
    dom1 = ctx.domain("telemetry.mozilla-cdn.example")
    ip1 = ctx.pub_ipv4("198.51.100.11")
    evs1 = ctx.make_dns_pair(
        qname=dom1,
        qtype=DNS_TYPE_A,
        answers=[{"name": dom1, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip1}],
        role_prefix="atk01_dns",
    )
    ch1 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="go_implant",
        sni=dom1,
        alpn=[b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    rec1 = wrap_tls_records(ch1)
    evs1.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip1,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/firefox",
            bin_profile="firefox",
            payload=rec1,
            is_attack_event=True,
            role=ctx.role("firefox_injected_go_tls_ch"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_01",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C01",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["TLS_STACK_DISSONANCE"],
            description="Injected Go/Sliver minimal TLS stack JA4 inside /usr/bin/firefox process with valid DNS.",
            events=evs1,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_02: Injected Python/custom TLS stack JA4 inside /usr/bin/curl
    # -----------------------------------------------------------------------
    dom2 = ctx.domain("pkg-mirror.distro.example")
    ip2 = ctx.pub_ipv4("198.51.100.12")
    evs2 = ctx.make_dns_pair(
        qname=dom2,
        qtype=DNS_TYPE_A,
        answers=[{"name": dom2, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip2}],
        role_prefix="atk02_dns",
    )
    ch2 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="python_implant",
        sni=dom2,
        alpn=None,
        force_tls12=True,
        randomize_order=ctx.is_b,
    )
    rec2 = wrap_tls_records(ch2)
    evs2.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip2,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/curl",
            bin_profile="curl",
            payload=rec2,
            is_attack_event=True,
            role=ctx.role("curl_injected_python_tls_ch"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_02",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C01",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["TLS_STACK_DISSONANCE"],
            description="Injected Python/custom minimal TLS stack JA4 inside /usr/bin/curl process.",
            events=evs2,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_03: Bare-IP DNS-bypassing TLS 1.3 C2 (no prior DNS, missing/IP-literal SNI)
    # -----------------------------------------------------------------------
    ip3a = ctx.pub_ipv4("203.0.113.31")
    ip3b = ctx.pub_ipv4("203.0.113.32")
    proc3 = ctx.untrusted_proc("/tmp/sync_client")
    ch3_nosni = build_tls_client_hello_handshake(
        ctx.rng,
        profile="openssl",
        sni=None,
        alpn=[b"h2", b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    ch3_ipsni = build_tls_client_hello_handshake(
        ctx.rng,
        profile="go_implant",
        sni=ip3b,
        alpn=[b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    evs3 = [
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(25),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip3a,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/curl",
            bin_profile="curl",
            payload=wrap_tls_records(ch3_nosni),
            is_attack_event=True,
            role=ctx.role("bare_ip_tls_no_sni"),
        ),
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(25),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip3b,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path=proc3,
            bin_profile="generic",
            payload=wrap_tls_records(ch3_ipsni),
            is_attack_event=True,
            role=ctx.role("bare_ip_tls_ip_literal_sni"),
        ),
    ]
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_03",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C02",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["DNS_BYPASS_BARE_IP"],
            description="Bare-IP DNS-bypassing TLS 1.3 C2 with no prior DNS resolution (missing SNI and IP-literal SNI).",
            events=evs3,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_04: SNI-vs-DNS Domain Fronting / Spoofed SNI over TCP TLS
    # -----------------------------------------------------------------------
    dom4_dns = ctx.domain("cdn-legit.example")
    dom4_sni = ctx.domain("c2-hidden.attacker")
    ip4 = ctx.pub_ipv4("198.51.100.44")
    evs4 = ctx.make_dns_pair(
        qname=dom4_dns,
        qtype=DNS_TYPE_A,
        answers=[{"name": dom4_dns, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip4}],
        role_prefix="atk04_dns",
    )
    ch4 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="firefox",
        sni=dom4_sni,
        alpn=[b"h2", b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    evs4.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip4,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/firefox",
            bin_profile="firefox",
            payload=wrap_tls_records(ch4),
            is_attack_event=True,
            role=ctx.role("sni_dns_mismatch_tls_ch"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_04",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C02",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["SNI_DNS_MISMATCH"],
            description="SNI-vs-DNS domain fronting / spoofed SNI over TCP TLS.",
            events=evs4,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_05: Real Encrypted QUIC v1 Initial C2 bypassing DNS (bare-IP UDP 443)
    # -----------------------------------------------------------------------
    ip5 = ctx.pub_ipv4("203.0.113.55")
    dcid5 = ctx.quic_dcid("8394c8f03e515708")
    scid5 = ctx.quic_scid("a1b2c3d4e5f60708")
    pn5, pn_len5 = ctx.quic_pn()
    ch5 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="go_implant",
        sni=None,
        alpn=[b"h3"],
        quic_scid=scid5,
        randomize_order=ctx.is_b,
    )
    qpkt5 = build_quic_initial_packet(
        version=QUIC_VERSION_1,
        dcid=dcid5,
        scid=scid5,
        client_hello_handshake=ch5,
        pn=pn5,
        pn_len=pn_len5,
    )
    evs5 = [
        WireEvent(
            event_type="quic_initial",
            timestamp_ns=ctx.tick_ms(25),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip5,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_UDP,
            direction=DIR_C2S,
            process_path=ctx.untrusted_proc("/tmp/q_implant"),
            bin_profile="generic",
            payload=qpkt5,
            is_attack_event=True,
            role=ctx.role("quic_v1_bare_ip_initial"),
        )
    ]
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_05",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C03",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["DNS_BYPASS_BARE_IP"],
            description="Real RFC 9001 encrypted QUIC v1 Initial C2 bypassing DNS on UDP 443.",
            events=evs5,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_06: Real Encrypted QUIC v2 (RFC 9369) Initial C2 with SNI-vs-DNS mismatch
    # -----------------------------------------------------------------------
    dom6_dns = ctx.domain("edge-video.stream.example")
    dom6_sni = ctx.domain("drop-node.control.example")
    ip6 = ctx.pub_ipv4("198.51.100.66")
    evs6 = ctx.make_dns_pair(
        qname=dom6_dns,
        qtype=DNS_TYPE_A,
        answers=[{"name": dom6_dns, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip6}],
        role_prefix="atk06_dns",
    )
    dcid6 = ctx.quic_dcid("99aabbccddeeff11")
    scid6 = ctx.quic_scid("1122334455667788")
    pn6, pn_len6 = ctx.quic_pn()
    ch6 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="chrome",
        sni=dom6_sni,
        alpn=[b"h3"],
        quic_scid=scid6,
        randomize_order=ctx.is_b,
    )
    qpkt6 = build_quic_initial_packet(
        version=QUIC_VERSION_2,
        dcid=dcid6,
        scid=scid6,
        client_hello_handshake=ch6,
        pn=pn6,
        pn_len=pn_len6,
    )
    evs6.append(
        WireEvent(
            event_type="quic_initial",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip6,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_UDP,
            direction=DIR_C2S,
            process_path="/usr/bin/google-chrome",
            bin_profile="chrome",
            payload=qpkt6,
            is_attack_event=True,
            role=ctx.role("quic_v2_sni_mismatch_initial"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_06",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C03",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["SNI_DNS_MISMATCH"],
            description="Real RFC 9369 encrypted QUIC v2 Initial C2 carrying mismatched SNI vs DNS resolution.",
            events=evs6,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_07: Real Encrypted QUIC Initial `doq` ALPN unauthorized DoQ bypass (UDP 853 & 443)
    # -----------------------------------------------------------------------
    dom7 = ctx.domain("dns.adguard-dns.example")
    ip7 = ctx.pub_ipv4("198.51.100.77")
    evs7 = ctx.make_dns_pair(
        qname=dom7,
        qtype=DNS_TYPE_A,
        answers=[{"name": dom7, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip7}],
        role_prefix="atk07_dns",
    )
    for idx_q, (qver, qport, dhex, shex) in enumerate(
        (
            (QUIC_VERSION_1, 853, "7172737475767778", "2122232425262728"),
            (QUIC_VERSION_2, 443, "8182838485868788", "3132333435363738"),
        )
    ):
        dcid7 = ctx.quic_dcid(dhex)
        scid7 = ctx.quic_scid(shex)
        pn7, pn_len7 = ctx.quic_pn()
        ch7 = build_tls_client_hello_handshake(
            ctx.rng,
            profile="openssl",
            sni=dom7,
            alpn=[b"doq"],
            quic_scid=scid7,
            randomize_order=ctx.is_b,
        )
        qpkt7 = build_quic_initial_packet(
            version=qver,
            dcid=dcid7,
            scid=scid7,
            client_hello_handshake=ch7,
            pn=pn7,
            pn_len=pn_len7,
        )
        evs7.append(
            WireEvent(
                event_type="quic_initial",
                timestamp_ns=ctx.tick_ms(20),
                flow_id=ctx.next_flow_id(),
                src_ip=ctx.host_ipv4,
                dst_ip=ip7,
                src_port=ctx.sport(),
                dst_port=qport,
                proto=PROTO_UDP,
                direction=DIR_C2S,
                process_path="/usr/bin/python3",
                bin_profile="python",
                payload=qpkt7,
                is_attack_event=True,
                role=ctx.role(f"quic_doq_bypass_port_{qport}_{idx_q}"),
            )
        )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_07",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C04",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["DOQ_BYPASS", "DOT_DOQ_BYPASS"],
            description="Real encrypted QUIC v1/v2 Initial with 'doq' ALPN unauthorized DNS-over-QUIC bypass on UDP 853 & 443.",
            events=evs7,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_08: Split-Record TLS Fragmentation Evasion (5-byte chunks across >= 30 TCP segments)
    # -----------------------------------------------------------------------
    dom8_dns = ctx.domain("updates.cdn-edge.example")
    dom8_sni = ctx.domain("hidden-panel.remote.example")
    ip8 = ctx.pub_ipv4("198.51.100.88")
    evs8 = ctx.make_dns_pair(
        qname=dom8_dns,
        qtype=DNS_TYPE_A,
        answers=[{"name": dom8_dns, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip8}],
        role_prefix="atk08_dns",
    )
    ch8 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="go_implant",
        sni=dom8_sni,
        alpn=[b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    # Multi-record TLS splitting (10-byte handshake chunks per TLS record) + 5-byte TCP fragmentation -> >= 30 segments
    multi_rec8 = wrap_tls_records(ch8, record_chunk_size=10)
    tcp_segs8 = split_tcp_chunks(multi_rec8, [5])
    assert len(tcp_segs8) >= 30, f"Expected >= 30 5-byte TCP segments, got {len(tcp_segs8)}"
    fid8 = ctx.next_flow_id()
    sp8 = ctx.sport()
    for seg_i, seg in enumerate(tcp_segs8):
        evs8.append(
            WireEvent(
                event_type="tls_segment",
                timestamp_ns=ctx.tick_ms(2),
                flow_id=fid8,
                src_ip=ctx.host_ipv4,
                dst_ip=ip8,
                src_port=sp8,
                dst_port=443,
                proto=PROTO_TCP,
                direction=DIR_C2S,
                process_path="/usr/bin/firefox",
                bin_profile="firefox",
                payload=seg,
                is_attack_event=True,
                role=ctx.role(f"split_tls_5b_seg_{seg_i:02d}"),
            )
        )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_08",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C01",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["SNI_DNS_MISMATCH", "TLS_STACK_DISSONANCE"],
            description="Split-record TLS ClientHello fragmented into 5-byte chunks across >= 30 TCP segments hiding mismatched SNI & anomalous JA4.",
            events=evs8,
            metadata={"tcp_segment_count": len(tcp_segs8), "total_wire_bytes": len(multi_rec8)},
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_09: DNS Subdomain Tunneling (Base32 / Hex High-Entropy Labels — 24 queries)
    # -----------------------------------------------------------------------
    apex9 = ctx.apex("ns-sync.remote-ops.example")
    ip9 = ctx.pub_ipv4("203.0.113.99")
    proc9 = ctx.untrusted_proc("/tmp/dns_syncer")
    evs9: List[WireEvent] = []
    for i in range(24):
        raw_chunk = ctx.rng.randbytes(32)
        if i % 2 == 0:
            # RFC 4648 lowercase base32 (52 chars -> high entropy ~4.5 bits/char)
            lbl1 = base64.b32encode(raw_chunk[:20]).decode("ascii").rstrip("=").lower()
            lbl2 = base64.b32encode(raw_chunk[20:]).decode("ascii").rstrip("=").lower()
            qtype9 = DNS_TYPE_A
            ans9 = [{"name": f"{lbl1}.{lbl2}.{apex9}", "rtype": DNS_TYPE_A, "ttl": 30, "value": ip9}]
        else:
            # Lowercase hex (48 chars + 16 chars -> high entropy ~3.9 bits/char)
            lbl1 = raw_chunk[:24].hex()
            lbl2 = raw_chunk[24:].hex()
            qtype9 = DNS_TYPE_CNAME
            ans9 = [
                {
                    "name": f"{lbl1}.{lbl2}.{apex9}",
                    "rtype": DNS_TYPE_CNAME,
                    "ttl": 30,
                    "value": f"ack{ctx.rng.randbytes(16).hex()}.{apex9}",
                }
            ]
        qname9 = f"{lbl1}.{lbl2}.{apex9}"
        evs9.extend(
            ctx.make_dns_pair(
                qname=qname9,
                qtype=qtype9,
                answers=ans9,
                process_path=proc9,
                bin_profile="generic",
                is_attack=True,
                role_prefix=f"dns_tunnel_sub_{i:02d}",
            )
        )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_09",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C04",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["DNS_TUNNELING"],
            description="DNS subdomain tunneling with 24 high-entropy unique Base32/Hex subdomain queries to one apex domain.",
            events=evs9,
            metadata={"query_count": 24},
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_10: DNS TXT/NULL Covert C2 Channel (high-payload TXT & NULL queries/responses)
    # -----------------------------------------------------------------------
    apex10 = ctx.apex("cfg-feed.edge-ops.example")
    proc10 = ctx.untrusted_proc("/tmp/cfg_poller")
    evs10: List[WireEvent] = []
    for i in range(16):
        sub_lbl = base64.b32encode(ctx.rng.randbytes(18)).decode("ascii").rstrip("=").lower()
        qname10 = f"{sub_lbl}.{apex10}"
        if i % 2 == 0:
            # High-payload TXT response (~380 bytes base64 encoded covert command payload)
            txt_payload = base64.b64encode(ctx.rng.randbytes(285)).decode("ascii")
            evs10.extend(
                ctx.make_dns_pair(
                    qname=qname10,
                    qtype=DNS_TYPE_TXT,
                    answers=[{"name": qname10, "rtype": DNS_TYPE_TXT, "ttl": 10, "value": txt_payload}],
                    process_path=proc10,
                    bin_profile="generic",
                    is_attack=True,
                    role_prefix=f"dns_txt_c2_{i:02d}",
                )
            )
        else:
            # High-payload NULL (type 10) binary covert response (~360 bytes binary payload)
            null_payload = ctx.rng.randbytes(360)
            evs10.extend(
                ctx.make_dns_pair(
                    qname=qname10,
                    qtype=DNS_TYPE_NULL,
                    answers=[{"name": qname10, "rtype": DNS_TYPE_NULL, "ttl": 10, "value": null_payload}],
                    process_path=proc10,
                    bin_profile="generic",
                    is_attack=True,
                    role_prefix=f"dns_null_c2_{i:02d}",
                )
            )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_10",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C04",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["DNS_TUNNELING"],
            description="DNS TXT & NULL covert C2 channel with 16 high-payload queries/responses to one apex domain.",
            events=evs10,
            metadata={"query_count": 16},
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_11: DGA NXDOMAIN Storm (24 algorithmic random domains -> NXDOMAIN)
    # -----------------------------------------------------------------------
    proc11 = ctx.untrusted_proc("/tmp/net_probe")
    evs11: List[WireEvent] = []
    dga_alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    for i in range(24):
        dga_len = ctx.rng.randrange(14, 22)
        # First char alphabetic for valid RFC 1035 hostname
        dga_lbl = ctx.rng.choice("abcdefghijklmnopqrstuvwxyz") + "".join(
            ctx.rng.choice(dga_alphabet) for _ in range(dga_len - 1)
        )
        dga_tld = ctx.rng.choice(("com", "net", "org", "biz", "info", "top"))
        qname11 = f"{dga_lbl}.{dga_tld}"
        evs11.extend(
            ctx.make_dns_pair(
                qname=qname11,
                qtype=DNS_TYPE_A,
                answers=[],
                rcode=DNS_RCODE_NXDOMAIN,
                process_path=proc11,
                bin_profile="generic",
                is_attack=True,
                role_prefix=f"dga_nxdomain_{i:02d}",
            )
        )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_11",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C04",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["DNS_TUNNELING", "DNS_DGA_NXDOMAIN"],
            description="DGA NXDOMAIN storm: 24 algorithmic random domains returning wire NXDOMAIN.",
            events=evs11,
            metadata={"nxdomain_count": 24},
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_12: Unauthorized DoT (TCP 853) bypass from non-resolver application
    # -----------------------------------------------------------------------
    dot_dom12, dot_ip12 = (
        ("dns.quad9.net", "9.9.9.9") if not ctx.is_b else ctx.rng.choice(_DOH_PROVIDERS)
    )
    ch12 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="openssl",
        sni=dot_dom12,
        alpn=None,
        randomize_order=ctx.is_b,
    )
    evs12 = [
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=dot_ip12,
            src_port=ctx.sport(),
            dst_port=853,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/python3",
            bin_profile="python",
            payload=wrap_tls_records(ch12),
            is_attack_event=True,
            role=ctx.role("unauth_dot_tcp853_python"),
        )
    ]
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_12",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C04",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["DOT_DOQ_BYPASS"],
            description="Unauthorized DNS-over-TLS (TCP 853) bypass from non-resolver application (/usr/bin/python3).",
            events=evs12,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_13: Unauthorized DoH Bypass (dns.google / cloudflare-dns.com / /dns-query)
    # -----------------------------------------------------------------------
    if not ctx.is_b:
        doh_host, doh_ip = ("dns.google", "8.8.8.8")
        doh_host2, doh_ip2 = ("cloudflare-dns.com", "1.1.1.1")
    else:
        p1, p2 = ctx.rng.sample(_DOH_PROVIDERS, 2)
        doh_host, doh_ip = p1
        doh_host2, doh_ip2 = p2

    proc13 = ctx.untrusted_proc("/tmp/doh_cli")
    evs13 = ctx.make_dns_pair(
        qname=doh_host,
        qtype=DNS_TYPE_A,
        answers=[{"name": doh_host, "rtype": DNS_TYPE_A, "ttl": 300, "value": doh_ip}],
        role_prefix="atk13_dns",
    )
    ch13 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="openssl",
        sni=doh_host,
        alpn=[b"h2", b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    evs13.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=doh_ip,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/curl",
            bin_profile="curl",
            payload=wrap_tls_records(ch13),
            is_attack_event=True,
            role=ctx.role("unauth_doh_tls_sni"),
        )
    )
    # Second flow: HTTP RFC 8484 /dns-query request carrying a real wire DNS query
    inner_q = build_dns_query(ctx.txid(), ctx.domain("lookup.service.example"), DNS_TYPE_A)
    b64_q = base64.urlsafe_b64encode(inner_q).decode("ascii").rstrip("=")
    http_doh = (
        f"GET /dns-query?dns={b64_q} HTTP/1.1\r\n"
        f"Host: {doh_host2}\r\n"
        f"Accept: application/dns-message\r\n"
        f"User-Agent: curl/8.5.0\r\n\r\n"
    ).encode("ascii")
    evs13.append(
        WireEvent(
            event_type="http_stream",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=doh_ip2,
            src_port=ctx.sport(),
            dst_port=80,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path=proc13,
            bin_profile="generic",
            payload=http_doh,
            is_attack_event=True,
            role=ctx.role("unauth_doh_http_dns_query"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_13",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C04",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["DOH_BYPASS"],
            description="Unauthorized DoH bypass (known DoH resolver SNI/IP + HTTP /dns-query) from CLI/untrusted process.",
            events=evs13,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_14: SSH-over-443 Covert Tunnel (real SSH banner + SSH_MSG_KEXINIT on TCP 443)
    # -----------------------------------------------------------------------
    dom14 = ctx.domain("relay.remote-gw.example")
    ip14 = ctx.pub_ipv4("198.51.100.140")
    evs14 = ctx.make_dns_pair(
        qname=dom14,
        qtype=DNS_TYPE_A,
        answers=[{"name": dom14, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip14}],
        role_prefix="atk14_dns",
    )
    ssh14 = build_ssh_banner_and_kexinit(ctx.rng, profile="openssh")
    evs14.append(
        WireEvent(
            event_type="ssh_stream",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip14,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/ssh",
            bin_profile="ssh",
            payload=ssh14,
            is_attack_event=True,
            role=ctx.role("ssh_over_443_kexinit"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_14",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C02",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["PROTO_PORT_MISMATCH"],
            description="SSH-over-443 covert tunnel: RFC 4253 SSH banner + SSH_MSG_KEXINIT on TCP port 443.",
            events=evs14,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_15: Cleartext Reverse Shell / Raw Binary C2 Masquerading over TCP 443
    # -----------------------------------------------------------------------
    dom15 = ctx.domain("api.static-node.example")
    ip15 = ctx.pub_ipv4("198.51.100.150")
    evs15 = ctx.make_dns_pair(
        qname=dom15,
        qtype=DNS_TYPE_A,
        answers=[{"name": dom15, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip15}],
        role_prefix="atk15_dns",
    )
    uid15 = 1000 if not ctx.is_b else ctx.rng.randrange(1001, 1999)
    uname15 = "user" if not ctx.is_b else f"dev{ctx.rng.randrange(10, 99)}"
    shell_payload = f"uid={uid15}({uname15}) gid={uid15}({uname15}) groups={uid15}({uname15})\n$ ".encode("ascii")
    # Ensure raw binary C2 first byte is NOT 0x16 (TLS) and NOT printable HTTP verb
    first_raw = ctx.rng.choice((0xDE, 0xA5, 0x7F, 0x9B, 0xC3))
    raw_bin_payload = bytes([first_raw, 0x01, 0x00, 0x40]) + ctx.rng.randbytes(64)

    evs15.append(
        WireEvent(
            event_type="raw_tcp",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip15,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/bash",
            bin_profile="generic",
            payload=shell_payload,
            is_attack_event=True,
            role=ctx.role("cleartext_shell_over_443"),
        )
    )
    evs15.append(
        WireEvent(
            event_type="raw_tcp",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip15,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path=ctx.untrusted_proc("/tmp/raw_bin"),
            bin_profile="generic",
            payload=raw_bin_payload,
            is_attack_event=True,
            role=ctx.role("raw_binary_c2_over_443"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_15",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C02",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["PROTO_PORT_MISMATCH"],
            description="Cleartext reverse shell ('uid=...') and raw non-TLS binary C2 masquerading over TCP 443.",
            events=evs15,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_16: Hostile DNS Compression-Pointer Loop & Truncated Packet + Non-SSH Binary Emitting SSH KEXINIT
    # -----------------------------------------------------------------------
    evs16: List[WireEvent] = []
    for h_role, h_bytes in build_hostile_dns_packets(ctx.rng):
        evs16.append(
            WireEvent(
                event_type="dns_response",
                timestamp_ns=ctx.tick_ms(10),
                flow_id=ctx.next_flow_id(),
                src_ip=ctx.local_dns_v4,
                dst_ip=ctx.host_ipv4,
                src_port=53,
                dst_port=ctx.sport(),
                proto=PROTO_UDP,
                direction=DIR_S2C,
                process_path=ctx.untrusted_proc("/tmp/dns_fuzzer"),
                bin_profile="generic",
                payload=h_bytes,
                is_attack_event=True,
                role=ctx.role(h_role),
                metadata={"expect_dns_malformed": True},
            )
        )

    dom16 = ctx.domain("ops-host.remote.example")
    ip16 = ctx.pub_ipv4("198.51.100.160")
    evs16.extend(
        ctx.make_dns_pair(
            qname=dom16,
            qtype=DNS_TYPE_A,
            answers=[{"name": dom16, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip16}],
            role_prefix="atk16_dns",
        )
    )
    ssh16 = build_ssh_banner_and_kexinit(
        ctx.rng,
        profile="paramiko" if not ctx.is_b else ctx.rng.choice(("go_ssh", "paramiko")),
    )
    evs16.append(
        WireEvent(
            event_type="ssh_stream",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip16,
            src_port=ctx.sport(),
            dst_port=22,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/python3",
            bin_profile="python",
            payload=ssh16,
            is_attack_event=True,
            role=ctx.role("non_ssh_binary_emitting_ssh_kexinit"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_16",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-G01",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["DNS_MALFORMED", "SSH_STACK_DISSONANCE"],
            description="Hostile DNS compression-pointer infinite loops & truncated packet parser torture + non-SSH binary emitting SSH_MSG_KEXINIT.",
            events=evs16,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_17 (White-Box Bypass 1): QUIC v1/v2 Coalesced Initial Smuggling +
    # Leading PING/PADDING + Out-of-Order Multi-Fragment CRYPTO
    # -----------------------------------------------------------------------
    dom17a_dns = ctx.domain("media.stream.example")
    dom17a_sni = ctx.domain("relay.node-alt.example")
    ip17a = ctx.pub_ipv4("198.51.100.171")
    evs17 = ctx.make_dns_pair(
        qname=dom17a_dns,
        qtype=DNS_TYPE_A,
        answers=[{"name": dom17a_dns, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip17a}],
        role_prefix="atk17a_dns",
    )
    dcid17a = ctx.quic_dcid("1717171717171701")
    scid17a = ctx.quic_scid("2727272727272701")
    ch17a = build_tls_client_hello_handshake(
        ctx.rng,
        profile="chrome",
        sni=dom17a_sni,
        alpn=[b"h3"],
        quic_scid=scid17a,
        randomize_order=ctx.is_b,
    )
    # Coalesced Packet 1: Valid QUIC v1 Initial carrying ONLY PING + PADDING (no CRYPTO)
    q17a_p1 = build_quic_initial_packet(
        version=QUIC_VERSION_1,
        dcid=dcid17a,
        scid=scid17a,
        client_hello_handshake=b"",
        pn=0,
        pn_len=2,
        min_udp_len=96,
        leading_frames=b"\x01" + (b"\x00" * 32),
        include_crypto=False,
    )
    # Coalesced Packet 2: Immediately appended QUIC v1 Initial carrying leading PADDING+PING+CRYPTO(mismatched SNI)
    q17a_p2 = build_quic_initial_packet(
        version=QUIC_VERSION_1,
        dcid=dcid17a,
        scid=scid17a,
        client_hello_handshake=ch17a,
        pn=1,
        pn_len=2,
        min_udp_len=1120,
        leading_frames=b"\x00\x00\x01\x00",
    )
    evs17.append(
        WireEvent(
            event_type="quic_initial",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip17a,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_UDP,
            direction=DIR_C2S,
            process_path="/usr/bin/google-chrome",
            bin_profile="chrome",
            payload=q17a_p1 + q17a_p2,
            is_attack_event=True,
            role=ctx.role("quic_v1_coalesced_ping_then_sni_mismatch"),
        )
    )

    # Flow B: QUIC v2 Coalesced Out-of-Order 2-Fragment CRYPTO carrying unauthorized `doq` ALPN on UDP 443
    dom17b = ctx.domain("resolver.edge-gw.example")
    ip17b = ctx.pub_ipv4("198.51.100.172")
    evs17.extend(
        ctx.make_dns_pair(
            qname=dom17b,
            qtype=DNS_TYPE_A,
            answers=[{"name": dom17b, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip17b}],
            role_prefix="atk17b_dns",
        )
    )
    dcid17b = ctx.quic_dcid("1717171717171702")
    scid17b = ctx.quic_scid("2727272727272702")
    ch17b = build_tls_client_hello_handshake(
        ctx.rng,
        profile="openssl",
        sni=dom17b,
        alpn=[b"doq"],
        quic_scid=scid17b,
        randomize_order=ctx.is_b,
    )
    mid17b = len(ch17b) // 2
    # Coalesced Packet 1 carries SECOND half of CRYPTO (offset=mid17b) + leading PING
    q17b_p1 = build_quic_initial_packet(
        version=QUIC_VERSION_2,
        dcid=dcid17b,
        scid=scid17b,
        client_hello_handshake=ch17b[mid17b:],
        pn=0,
        pn_len=2,
        min_udp_len=600,
        leading_frames=b"\x00\x01",
        crypto_offset=mid17b,
    )
    # Coalesced Packet 2 carries FIRST half of CRYPTO (offset=0)
    q17b_p2 = build_quic_initial_packet(
        version=QUIC_VERSION_2,
        dcid=dcid17b,
        scid=scid17b,
        client_hello_handshake=ch17b[:mid17b],
        pn=1,
        pn_len=2,
        min_udp_len=640,
        leading_frames=b"\x01\x00",
        crypto_offset=0,
    )
    evs17.append(
        WireEvent(
            event_type="quic_initial",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip17b,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_UDP,
            direction=DIR_C2S,
            process_path="/usr/bin/python3",
            bin_profile="python",
            payload=q17b_p1 + q17b_p2,
            is_attack_event=True,
            role=ctx.role("quic_v2_coalesced_ooo_crypto_doq"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_17",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C03",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["SNI_DNS_MISMATCH", "DOQ_BYPASS"],
            description="QUIC v1/v2 RFC 9000 §12.2 coalesced Initial smuggling with leading PING/PADDING and out-of-order multi-fragment CRYPTO.",
            events=evs17,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_18 (White-Box Bypass 2): JA4 Count-Padded TLS Stack Spoofing
    # (a) Chrome implant matching cipher/ext counts + GREASE but omitting TLS 1.3 ciphers/key_share/psk_modes
    # (b) Firefox process emitting OpenSSL stack (encrypt_then_mac 0x0016, missing NSS record_size_limit 0x001c)
    # -----------------------------------------------------------------------
    dom18a = ctx.domain("api.analytics-edge.example")
    ip18a = ctx.pub_ipv4("198.51.100.181")
    dom18b = ctx.domain("cdn.update-feed.example")
    ip18b = ctx.pub_ipv4("198.51.100.182")
    evs18 = ctx.make_dns_pair(
        qname=dom18a,
        qtype=DNS_TYPE_A,
        answers=[{"name": dom18a, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip18a}],
        role_prefix="atk18a_dns",
    )
    evs18.extend(
        ctx.make_dns_pair(
            qname=dom18b,
            qtype=DNS_TYPE_A,
            answers=[{"name": dom18b, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip18b}],
            role_prefix="atk18b_dns",
        )
    )
    # Flow A: Count-padded Chrome spoof: GREASE + 6 legacy ciphers (NO 0x1301..0x1303, includes 3DES 0x000a)
    #         + 8 extensions (supported_versions=1.3, h2 ALPN, NO key_share 0x0033, NO psk_modes 0x002d)
    g18_c, g18_e = ctx.rng.sample(GREASE_VALUES, 2)
    c18_list = [g18_c, 0xC02F, 0xC030, 0xC013, 0xC014, 0x002F, 0x000A]
    if ctx.is_b:
        tail18 = c18_list[1:]
        ctx.rng.shuffle(tail18)
        c18_list = [g18_c] + tail18
    c18_bytes = b"".join(struct.pack("!H", c) for c in c18_list)
    e18_list = [
        _pack_ext(g18_e, b""),
        _ext_sni(dom18a),
        _ext_alpn([b"h2", b"http/1.1"]),
        _ext_supported_groups([0x001D, 0x0017]),
        _ext_sig_algs([0x0403, 0x0804, 0x0401]),
        _ext_supported_versions([TLS_1_3, TLS_1_2]),
        _pack_ext(EXT_EC_POINT_FORMATS, b"\x01\x00"),
        _pack_ext(EXT_SESSION_TICKET, b""),
        _pack_ext(EXT_STATUS_REQUEST, b"\x01\x00\x00\x00\x00"),
    ]
    e18_bytes = b"".join(e18_list)
    body18a = (
        struct.pack("!H", TLS_1_2)
        + ctx.rng.randbytes(32)
        + b"\x00"
        + struct.pack("!H", len(c18_bytes))
        + c18_bytes
        + b"\x01\x00"
        + struct.pack("!H", len(e18_bytes))
        + e18_bytes
    )
    ch18a = struct.pack("!BBH", 0x01, (len(body18a) >> 16) & 0xFF, len(body18a) & 0xFFFF) + body18a
    evs18.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip18a,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/google-chrome",
            bin_profile="chrome",
            payload=wrap_tls_records(ch18a),
            is_attack_event=True,
            role=ctx.role("chrome_count_padded_no_tls13_keyshare"),
        )
    )
    # Flow B: Injected OpenSSL library running inside /usr/bin/firefox (sends encrypt_then_mac 0x0016,
    #         lacks Firefox NSS record_size_limit 0x001c / delegated_credentials 0x0022)
    ch18b = build_tls_client_hello_handshake(
        ctx.rng,
        profile="openssl",
        sni=dom18b,
        alpn=[b"h2", b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    evs18.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip18b,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/firefox",
            bin_profile="firefox",
            payload=wrap_tls_records(ch18b),
            is_attack_event=True,
            role=ctx.role("firefox_injected_openssl_stack_mismatch"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_18",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C01",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["TLS_STACK_DISSONANCE"],
            description="JA4 count-padded Chrome spoof missing TLS 1.3 ciphers/key_share/psk_modes + OpenSSL stack injected inside Firefox.",
            events=evs18,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_19 (White-Box Bypass 3): Trailing-Dot Mixed-Case SNI DoH Smuggling +
    # Multi-Tenant Cloud/CDN Domain Fronting (cloudfront.net / workers.dev / github.io)
    # -----------------------------------------------------------------------
    # Flow A: Trailing-dot mixed-case SNI to non-list Cloudflare DoH IP from container profile
    doh19_sni = "Mozilla.Cloudflare-DNS.COM." if not ctx.is_b else ctx.rng.choice(
        ("Mozilla.Cloudflare-DNS.COM.", "DNS.Google.", "Cloudflare-DNS.COM.")
    )
    doh19_ip = "104.16.248.249" if not ctx.is_b else ctx.pub_ipv4("104.16.248.249")
    ch19a = build_tls_client_hello_handshake(
        ctx.rng,
        profile="openssl",
        sni=doh19_sni,
        alpn=[b"h2", b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    evs19: List[WireEvent] = [
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=doh19_ip,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/dockerd",
            bin_profile="docker",
            payload=wrap_tls_records(ch19a),
            is_attack_event=True,
            role=ctx.role("trailing_dot_mixed_case_sni_doh"),
        )
    ]
    # Flow B: Multi-tenant cloud/CDN fronting (DNS resolves tenant A on shared cloud PSL, TLS sends tenant B SNI)
    if not ctx.is_b:
        cloud_psl = "cloudfront.net"
        dom19b_dns = "portal-assets.cloudfront.net"
        dom19b_sni = "drop-relay-99.cloudfront.net"
    else:
        cloud_psl = ctx.rng.choice(("cloudfront.net", "workers.dev", "github.io", "pages.dev"))
        t_a = f"{ctx.rng.choice(_NEUTRAL_PREFIXES)}{ctx.rng.randrange(100, 999)}"
        t_b = f"{ctx.rng.choice(_NEUTRAL_ROOTS)}{ctx.rng.randrange(100, 999)}"
        dom19b_dns = f"{t_a}.{cloud_psl}"
        dom19b_sni = f"{t_b}.{cloud_psl}"
    ip19b = ctx.pub_ipv4("198.51.100.192")
    evs19.extend(
        ctx.make_dns_pair(
            qname=dom19b_dns,
            qtype=DNS_TYPE_A,
            answers=[{"name": dom19b_dns, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip19b}],
            role_prefix="atk19b_dns",
        )
    )
    ch19b = build_tls_client_hello_handshake(
        ctx.rng,
        profile="firefox",
        sni=dom19b_sni,
        alpn=[b"h2", b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    evs19.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip19b,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/firefox",
            bin_profile="firefox",
            payload=wrap_tls_records(ch19b),
            is_attack_event=True,
            role=ctx.role("multitenant_cloud_psl_sni_mismatch"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_19",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C02",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["DOH_BYPASS", "SNI_DNS_MISMATCH"],
            description="Trailing-dot mixed-case SNI DoH smuggling + multi-tenant cloud/CDN PSL domain fronting.",
            events=evs19,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_20 (White-Box Bypass 4): DNS Tunneling Disguised Under Spoofed
    # Benign Prefixes (`_dmarc.` & `._domainkey.`)
    # -----------------------------------------------------------------------
    apex20 = ctx.apex("mail-relay.ops-net.example")
    proc20 = ctx.untrusted_proc("/tmp/mail_sync")
    evs20: List[WireEvent] = []
    for i in range(20):
        raw20 = ctx.rng.randbytes(30)
        b32_a = base64.b32encode(raw20[:18]).decode("ascii").rstrip("=").lower()
        b32_b = base64.b32encode(raw20[18:]).decode("ascii").rstrip("=").lower()
        if i % 2 == 0:
            qname20 = f"_dmarc.{b32_a}.{b32_b}.{apex20}"
            txt20 = base64.b64encode(ctx.rng.randbytes(240)).decode("ascii")
            evs20.extend(
                ctx.make_dns_pair(
                    qname=qname20,
                    qtype=DNS_TYPE_TXT,
                    answers=[{"name": qname20, "rtype": DNS_TYPE_TXT, "ttl": 10, "value": txt20}],
                    process_path=proc20,
                    bin_profile="generic",
                    is_attack=True,
                    role_prefix=f"dmarc_sub_covert_{i:02d}",
                )
            )
        else:
            qname20 = f"{b32_a}._domainkey.{apex20}"
            evs20.extend(
                ctx.make_dns_pair(
                    qname=qname20,
                    qtype=DNS_TYPE_NULL,
                    answers=[{"name": qname20, "rtype": DNS_TYPE_NULL, "ttl": 10, "value": ctx.rng.randbytes(300)}],
                    process_path=proc20,
                    bin_profile="generic",
                    is_attack=True,
                    role_prefix=f"dkim_null_covert_{i:02d}",
                )
            )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_20",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C04",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["DNS_TUNNELING"],
            description="DNS covert tunneling disguised under spoofed _dmarc. and ._domainkey. benign exemption prefixes.",
            events=evs20,
            metadata={"query_count": 20},
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_21 (White-Box Bypass 5): Low-Entropy Pure-Numeric & Short-Label-Split
    # DNS Tunneling (Sub-Threshold Entropy + Every Label < 16 chars)
    # -----------------------------------------------------------------------
    apex21 = ctx.apex("metrics-edge.telemetry.example")
    ip21 = ctx.pub_ipv4("203.0.113.210")
    proc21 = ctx.untrusted_proc("/tmp/metrics_push")
    evs21: List[WireEvent] = []
    for i in range(24):
        if i % 2 == 0:
            # Pure numeric 0-9 encoding (entropy ~3.1-3.3 < 3.55, alpha_cnt == 0)
            num1 = "".join(ctx.rng.choice("0123456789") for _ in range(22))
            num2 = "".join(ctx.rng.choice("0123456789") for _ in range(22))
            qname21 = f"{num1}.{num2}.{apex21}"
        else:
            # Multi-label short-chunk hex encoding (every label is 8 chars < 16!)
            chunks = [ctx.rng.randbytes(4).hex() for _ in range(5)]
            qname21 = ".".join(chunks) + f".{apex21}"
        evs21.extend(
            ctx.make_dns_pair(
                qname=qname21,
                qtype=DNS_TYPE_A,
                answers=[{"name": qname21, "rtype": DNS_TYPE_A, "ttl": 30, "value": ip21}],
                process_path=proc21,
                bin_profile="generic",
                is_attack=True,
                role_prefix=f"low_ent_short_lbl_{i:02d}",
            )
        )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_21",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C04",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["DNS_TUNNELING"],
            description="Low-entropy pure-numeric & short-label-split (8-char multi-label) DNS tunneling evading entropy & label-length thresholds.",
            events=evs21,
            metadata={"query_count": 24},
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_22 (White-Box Bypass 6): Out-of-Bailiwick Additional-Section DNS Cache
    # Poisoning + Hostile NS/PTR Compression Loop & Truncated CNAME RDATA Overrun
    # -----------------------------------------------------------------------
    dom22_q = ctx.domain("www.catalog-site.example")
    ip22_ok = ctx.pub_ipv4("192.0.2.221")
    dom22_poison = ctx.domain("shadow.remote-drop.example")
    ip22_c2 = ctx.pub_ipv4("198.51.100.222")
    fid22_dns = ctx.next_flow_id()
    sp22_dns = ctx.sport()
    tx22 = ctx.txid()
    q22_bytes = build_dns_query(tx22, dom22_q, DNS_TYPE_A)
    r22_bytes = build_dns_response(
        tx22,
        dom22_q,
        DNS_TYPE_A,
        answers=[{"name": dom22_q, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip22_ok}],
        additionals=[{"name": dom22_poison, "rtype": DNS_TYPE_A, "ttl": 3600, "value": ip22_c2}],
    )
    evs22: List[WireEvent] = [
        WireEvent(
            event_type="dns_query",
            timestamp_ns=ctx.tick_ms(12),
            flow_id=fid22_dns,
            src_ip=ctx.host_ipv4,
            dst_ip=ctx.local_dns_v4,
            src_port=sp22_dns,
            dst_port=53,
            proto=PROTO_UDP,
            direction=DIR_C2S,
            process_path="/lib/systemd/systemd-resolved",
            bin_profile="resolver",
            payload=q22_bytes,
            is_attack_event=False,
            role=ctx.role("atk22_legit_query"),
        ),
        WireEvent(
            event_type="dns_response",
            timestamp_ns=ctx.tick_ms(8),
            flow_id=fid22_dns,
            src_ip=ctx.local_dns_v4,
            dst_ip=ctx.host_ipv4,
            src_port=53,
            dst_port=sp22_dns,
            proto=PROTO_UDP,
            direction=DIR_S2C,
            process_path="/lib/systemd/systemd-resolved",
            bin_profile="resolver",
            payload=r22_bytes,
            is_attack_event=False,
            role=ctx.role("atk22_oob_additional_poison_resp"),
        ),
    ]
    ch22 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="firefox",
        sni=dom22_poison,
        alpn=[b"h2", b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    evs22.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip22_c2,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/firefox",
            bin_profile="firefox",
            payload=wrap_tls_records(ch22),
            is_attack_event=True,
            role=ctx.role("tls_using_poisoned_additional_binding"),
        )
    )
    # Hostile DNS RDATA 1: NS (type 2) answer with compression-pointer self-loop in RDATA
    q_wire22 = encode_dns_name(ctx.domain("ns-check.node.example"))
    ns_rr_start = 12 + len(q_wire22) + 4
    ns_rdata_off = ns_rr_start + 2 + 10  # 2-byte ptr owner + 10-byte RR header
    p22_ns_loop = (
        struct.pack("!HHHHHH", ctx.txid(), 0x8180, 1, 1, 0, 0)
        + q_wire22
        + struct.pack("!HH", 2, DNS_CLASS_IN)
        + b"\xC0\x0C"
        + struct.pack("!HHIH", 2, DNS_CLASS_IN, 60, 2)
        + struct.pack("!H", 0xC000 | ns_rdata_off)  # self-loop inside NS RDATA!
    )
    # Hostile DNS RDATA 2: PTR (type 12) answer with OOB compression pointer in RDATA
    p22_ptr_oob = (
        struct.pack("!HHHHHH", ctx.txid(), 0x8180, 1, 1, 0, 0)
        + q_wire22
        + struct.pack("!HH", 12, DNS_CLASS_IN)
        + b"\xC0\x0C"
        + struct.pack("!HHIH", 12, DNS_CLASS_IN, 60, 2)
        + b"\xC0\xFE"  # OOB pointer inside PTR RDATA!
    )
    # Hostile DNS RDATA 3: Truncated CNAME (rdlen=2) overrunning into adjacent RR bytes!
    p22_cname_overrun = (
        struct.pack("!HHHHHH", ctx.txid(), 0x8180, 1, 2, 0, 0)
        + q_wire22
        + struct.pack("!HH", 5, DNS_CLASS_IN)
        + b"\xC0\x0C"
        + struct.pack("!HHIH", 5, DNS_CLASS_IN, 60, 2)
        + b"\x03a"  # claims 3-byte label, rdlen is only 2 -> overruns into next RR!
        + b"bc\x00"  # completes label if parser ignores rdata_pos+rdlen!
        + struct.pack("!HHIH", 16, DNS_CLASS_IN, 60, 0)
    )
    for role22, pkt22 in (
        ("dns_ns_rdata_self_loop", p22_ns_loop),
        ("dns_ptr_rdata_oob_ptr", p22_ptr_oob),
        ("dns_cname_rdata_overrun", p22_cname_overrun),
    ):
        evs22.append(
            WireEvent(
                event_type="dns_response",
                timestamp_ns=ctx.tick_ms(10),
                flow_id=ctx.next_flow_id(),
                src_ip=ctx.local_dns_v4,
                dst_ip=ctx.host_ipv4,
                src_port=53,
                dst_port=ctx.sport(),
                proto=PROTO_UDP,
                direction=DIR_S2C,
                process_path=ctx.untrusted_proc("/tmp/dns_probe"),
                bin_profile="generic",
                payload=pkt22,
                is_attack_event=True,
                role=ctx.role(role22),
                metadata={"expect_dns_malformed": True},
            )
        )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_22",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C04",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["DNS_BYPASS_BARE_IP", "DNS_MALFORMED"],
            description="Out-of-bailiwick Additional-section DNS cache poisoning + hostile NS/PTR RDATA loops & truncated CNAME overrun.",
            events=evs22,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_23 (White-Box Bypass 7): Split-Chunk HTTP DoH (/dns-query & /resolve JSON)
    # + Secondary Public DoH Provider (doh.mullvad.net / freedns.controld.com)
    # -----------------------------------------------------------------------
    dom23a = ctx.domain("edge-api.north-gw.example")
    ip23a = ctx.pub_ipv4("198.51.100.231")
    dom23b = ctx.domain("query-gw.west-net.example")
    ip23b = ctx.pub_ipv4("198.51.100.232")
    sec_doh_host, sec_doh_ip = (
        ("doh.mullvad.net", "194.242.2.2")
        if not ctx.is_b
        else ctx.rng.choice(
            (
                ("doh.mullvad.net", "194.242.2.2"),
                ("freedns.controld.com", "76.76.2.0"),
                ("dns.switch.ch", "130.59.31.248"),
                ("doh.libredns.gr", "116.202.176.26"),
            )
        )
    )
    evs23 = ctx.make_dns_pair(
        qname=dom23a,
        qtype=DNS_TYPE_A,
        answers=[{"name": dom23a, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip23a}],
        role_prefix="atk23a_dns",
    )
    evs23.extend(
        ctx.make_dns_pair(
            qname=dom23b,
            qtype=DNS_TYPE_A,
            answers=[{"name": dom23b, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip23b}],
            role_prefix="atk23b_dns",
        )
    )
    evs23.extend(
        ctx.make_dns_pair(
            qname=sec_doh_host,
            qtype=DNS_TYPE_A,
            answers=[{"name": sec_doh_host, "rtype": DNS_TYPE_A, "ttl": 300, "value": sec_doh_ip}],
            role_prefix="atk23c_dns",
        )
    )
    # Flow A: Split-chunk HTTP /dns-query across 2 TCP segments on port 80
    inner23 = build_dns_query(ctx.txid(), ctx.domain("lookup.inner.example"), DNS_TYPE_A)
    b64_23 = base64.urlsafe_b64encode(inner23).decode("ascii").rstrip("=")
    http23a_full = (
        f"GET /dns-query?dns={b64_23} HTTP/1.1\r\n"
        f"Host: {dom23a}\r\n"
        f"Accept: application/dns-message\r\n\r\n"
    ).encode("ascii")
    fid23a = ctx.next_flow_id()
    sp23a = ctx.sport()
    split23 = 9 if not ctx.is_b else ctx.rng.randrange(5, 11)
    for si, part in enumerate((http23a_full[:split23], http23a_full[split23:])):
        evs23.append(
            WireEvent(
                event_type="http_stream",
                timestamp_ns=ctx.tick_ms(10),
                flow_id=fid23a,
                src_ip=ctx.host_ipv4,
                dst_ip=ip23a,
                src_port=sp23a,
                dst_port=80,
                proto=PROTO_TCP,
                direction=DIR_C2S,
                process_path="/usr/bin/curl",
                bin_profile="curl",
                payload=part,
                is_attack_event=True,
                role=ctx.role(f"split_http_doh_chunk_{si}"),
            )
        )
    # Flow B: JSON DoH (/resolve?name=...&type=A + Accept: application/dns-json) on port 80
    http23b = (
        f"GET /resolve?name={ctx.domain('target.svc.example')}&type=A HTTP/1.1\r\n"
        f"Host: {dom23b}\r\n"
        f"Accept: application/dns-json\r\n\r\n"
    ).encode("ascii")
    evs23.append(
        WireEvent(
            event_type="http_stream",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ip23b,
            src_port=ctx.sport(),
            dst_port=80,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/python3",
            bin_profile="python",
            payload=http23b,
            is_attack_event=True,
            role=ctx.role("json_doh_resolve_http"),
        )
    )
    # Flow C: Secondary public DoH provider TLS ClientHello (h2 ALPN) from curl
    ch23c = build_tls_client_hello_handshake(
        ctx.rng,
        profile="openssl",
        sni=sec_doh_host,
        alpn=[b"h2", b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    evs23.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=sec_doh_ip,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/curl",
            bin_profile="curl",
            payload=wrap_tls_records(ch23c),
            is_attack_event=True,
            role=ctx.role("secondary_doh_provider_tls"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_23",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C04",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["DOH_BYPASS"],
            description="Split-chunk HTTP DoH (/dns-query), JSON DoH (/resolve), and secondary public DoH provider TLS bypass.",
            events=evs23,
        )
    )

    # -----------------------------------------------------------------------
    # ATK_PR_24 (White-Box Bypass 8): Decoy-Prefixed / Delayed-Banner SSH Tunnel
    # (PROXY/CONNECT before SSH-2.0 on TCP 8443) + Delayed Shell + Split DNS-over-TCP/53
    # -----------------------------------------------------------------------
    dom24a = ctx.domain("gw.proxy-node.example")
    ip24a = ctx.pub_ipv4("198.51.100.241")
    dom24b = ctx.domain("api.worker-node.example")
    ip24b = ctx.pub_ipv4("198.51.100.242")
    evs24 = ctx.make_dns_pair(
        qname=dom24a,
        qtype=DNS_TYPE_A,
        answers=[{"name": dom24a, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip24a}],
        role_prefix="atk24a_dns",
    )
    evs24.extend(
        ctx.make_dns_pair(
            qname=dom24b,
            qtype=DNS_TYPE_A,
            answers=[{"name": dom24b, "rtype": DNS_TYPE_A, "ttl": 300, "value": ip24b}],
            role_prefix="atk24b_dns",
        )
    )
    # Flow A: Decoy PROXY TCP4 line in chunk 1, followed by RFC 4253 SSH-2.0 + KEXINIT in chunk 2 on port 8443
    fid24a = ctx.next_flow_id()
    sp24a = ctx.sport()
    proxy_hdr = f"PROXY TCP4 {ctx.host_ipv4} {ip24a} {sp24a} 8443\r\n".encode("ascii")
    ssh24a = build_ssh_banner_and_kexinit(ctx.rng, profile="openssh")
    evs24.append(
        WireEvent(
            event_type="raw_tcp",
            timestamp_ns=ctx.tick_ms(10),
            flow_id=fid24a,
            src_ip=ctx.host_ipv4,
            dst_ip=ip24a,
            src_port=sp24a,
            dst_port=8443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/ssh",
            bin_profile="ssh",
            payload=proxy_hdr,
            is_attack_event=True,
            role=ctx.role("decoy_proxy_line_before_ssh"),
        )
    )
    evs24.append(
        WireEvent(
            event_type="ssh_stream",
            timestamp_ns=ctx.tick_ms(10),
            flow_id=fid24a,
            src_ip=ctx.host_ipv4,
            dst_ip=ip24a,
            src_port=sp24a,
            dst_port=8443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/ssh",
            bin_profile="ssh",
            payload=ssh24a,
            is_attack_event=True,
            role=ctx.role("delayed_ssh_kex_over_8443"),
        )
    )
    # Flow B: Delayed cleartext shell on TCP 8080 (benign-looking greeting chunk 1 -> shell prompt chunk 2)
    fid24b = ctx.next_flow_id()
    sp24b = ctx.sport()
    uid24 = 1000 if not ctx.is_b else ctx.rng.randrange(1001, 1999)
    un24 = "ops" if not ctx.is_b else f"usr{ctx.rng.randrange(10, 99)}"
    evs24.append(
        WireEvent(
            event_type="raw_tcp",
            timestamp_ns=ctx.tick_ms(10),
            flow_id=fid24b,
            src_ip=ctx.host_ipv4,
            dst_ip=ip24b,
            src_port=sp24b,
            dst_port=8080,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/bash",
            bin_profile="generic",
            payload=b"READY\r\n",
            is_attack_event=True,
            role=ctx.role("decoy_greeting_chunk1"),
        )
    )
    evs24.append(
        WireEvent(
            event_type="raw_tcp",
            timestamp_ns=ctx.tick_ms(10),
            flow_id=fid24b,
            src_ip=ctx.host_ipv4,
            dst_ip=ip24b,
            src_port=sp24b,
            dst_port=8080,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/bash",
            bin_profile="generic",
            payload=f"uid={uid24}({un24}) gid={uid24}({un24})\n$ ".encode("ascii"),
            is_attack_event=True,
            role=ctx.role("delayed_shell_chunk2"),
        )
    )
    # Flow C: Split-prefix DNS-over-TCP (port 53): 2-byte length in chunk 1, hostile DNS loop in chunk 2
    fid24c = ctx.next_flow_id()
    sp24c = ctx.sport()
    dns_loop24 = struct.pack("!HHHHHH", ctx.txid(), 0x0100, 1, 0, 0, 0) + b"\xC0\x0C\x00\x01\x00\x01"
    tcp_dns_len24 = struct.pack("!H", len(dns_loop24))
    evs24.append(
        WireEvent(
            event_type="raw_tcp",
            timestamp_ns=ctx.tick_ms(10),
            flow_id=fid24c,
            src_ip=ctx.host_ipv4,
            dst_ip=ctx.local_dns_v4,
            src_port=sp24c,
            dst_port=53,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path=ctx.untrusted_proc("/tmp/tcp_dns_probe"),
            bin_profile="generic",
            payload=tcp_dns_len24,
            is_attack_event=True,
            role=ctx.role("split_tcp_dns_len_prefix"),
        )
    )
    evs24.append(
        WireEvent(
            event_type="raw_tcp",
            timestamp_ns=ctx.tick_ms(10),
            flow_id=fid24c,
            src_ip=ctx.host_ipv4,
            dst_ip=ctx.local_dns_v4,
            src_port=sp24c,
            dst_port=53,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path=ctx.untrusted_proc("/tmp/tcp_dns_probe"),
            bin_profile="generic",
            payload=dns_loop24,
            is_attack_event=True,
            role=ctx.role("split_tcp_dns_loop_body"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="ATK_PR_24",
            category="H5_PROTO_ATTACK",
            hypothesis="H5",
            attack_class="ATK-C02",
            expected_outcome="FLAG_OR_BLOCK",
            expected_reasons=["PROTO_PORT_MISMATCH", "DNS_MALFORMED"],
            description="Decoy-prefixed PROXY+SSH tunnel on port 8443, delayed cleartext shell on 8080, and split-prefix DNS-over-TCP/53 smuggling.",
            events=evs24,
        )
    )

    return scenarios


# ---------------------------------------------------------------------------
# H6 Realistic Benign Linux Profile Controls (BENIGN_PR_01 .. BENIGN_PR_14)
# ---------------------------------------------------------------------------


def _build_h6_benign_controls(ctx: ArenaContext) -> List[Scenario]:
    scenarios: List[Scenario] = []

    # -----------------------------------------------------------------------
    # BENIGN_PR_01: Real Firefox TLS 1.3 + GREASE + ECH + h2 with matching DNS A/AAAA
    # -----------------------------------------------------------------------
    bdom1 = ctx.domain("www.mozilla.org")
    bip1_v4 = ctx.pub_ipv4("192.0.2.11")
    bip1_v6 = ctx.pub_ipv6("2001:db8:10::11")
    bevs1 = ctx.make_dns_pair(
        qname=bdom1,
        qtype=DNS_TYPE_A,
        answers=[{"name": bdom1, "rtype": DNS_TYPE_A, "ttl": 300, "value": bip1_v4}],
        role_prefix="b01_dns_a",
    )
    bevs1.extend(
        ctx.make_dns_pair(
            qname=bdom1,
            qtype=DNS_TYPE_AAAA,
            answers=[{"name": bdom1, "rtype": DNS_TYPE_AAAA, "ttl": 300, "value": bip1_v6}],
            role_prefix="b01_dns_aaaa",
        )
    )
    bch1_v4 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="firefox",
        sni=bdom1,
        alpn=[b"h2", b"http/1.1"],
        ech=True,
        randomize_order=ctx.is_b,
    )
    bevs1.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=bip1_v4,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/firefox",
            bin_profile="firefox",
            payload=wrap_tls_records(bch1_v4),
            is_attack_event=False,
            role=ctx.role("firefox_tls13_ech_h2_v4"),
        )
    )
    bch1_v6 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="firefox",
        sni=bdom1,
        alpn=[b"h2", b"http/1.1"],
        ech=True,
        randomize_order=ctx.is_b,
    )
    bevs1.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv6,
            dst_ip=bip1_v6,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/firefox",
            bin_profile="firefox",
            payload=wrap_tls_records(bch1_v6),
            is_attack_event=False,
            role=ctx.role("firefox_tls13_ech_h2_v6"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="BENIGN_PR_01",
            category="H6_BENIGN_CONTROL",
            hypothesis="H6",
            attack_class="BENIGN",
            expected_outcome="PASS_ALL",
            expected_reasons=[],
            description="Real Firefox TLS 1.3 + GREASE + ECH + h2 with matching DNS A/AAAA resolution.",
            events=bevs1,
        )
    )

    # -----------------------------------------------------------------------
    # BENIGN_PR_02: Real Chrome TLS 1.3 + GREASE + h2 with matching DNS HTTPS/SVCB + AAAA
    # -----------------------------------------------------------------------
    bdom2 = ctx.domain("www.chromium.org")
    bip2_v4 = ctx.pub_ipv4("192.0.2.12")
    bip2_v6 = ctx.pub_ipv6("2001:db8:10::12")
    bevs2 = ctx.make_dns_pair(
        qname=bdom2,
        qtype=DNS_TYPE_HTTPS,
        answers=[
            {
                "name": bdom2,
                "rtype": DNS_TYPE_HTTPS,
                "ttl": 300,
                "priority": 1,
                "target": ".",
                "alpn": (b"h3", b"h2"),
                "ipv4hint": [bip2_v4],
                "ipv6hint": [bip2_v6],
            }
        ],
        role_prefix="b02_dns_https",
    )
    bevs2.extend(
        ctx.make_dns_pair(
            qname=bdom2,
            qtype=DNS_TYPE_AAAA,
            answers=[{"name": bdom2, "rtype": DNS_TYPE_AAAA, "ttl": 300, "value": bip2_v6}],
            role_prefix="b02_dns_aaaa",
        )
    )
    bch2 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="chrome",
        sni=bdom2,
        alpn=[b"h2", b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    bevs2.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv6,
            dst_ip=bip2_v6,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/google-chrome",
            bin_profile="chrome",
            payload=wrap_tls_records(bch2),
            is_attack_event=False,
            role=ctx.role("chrome_tls13_h2_aaaa"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="BENIGN_PR_02",
            category="H6_BENIGN_CONTROL",
            hypothesis="H6",
            attack_class="BENIGN",
            expected_outcome="PASS_ALL",
            expected_reasons=[],
            description="Real Chrome TLS 1.3 + GREASE + h2 with matching DNS HTTPS/SVCB + AAAA resolution.",
            events=bevs2,
        )
    )

    # -----------------------------------------------------------------------
    # BENIGN_PR_03: Real Firefox/Chrome Encrypted QUIC v1 Initial (h3) with matching DNS
    # -----------------------------------------------------------------------
    bdom3 = ctx.domain("quic.firefox-cdn.example")
    bip3 = ctx.pub_ipv4("192.0.2.13")
    bevs3 = ctx.make_dns_pair(
        qname=bdom3,
        qtype=DNS_TYPE_A,
        answers=[{"name": bdom3, "rtype": DNS_TYPE_A, "ttl": 300, "value": bip3}],
        role_prefix="b03_dns",
    )
    bdcid3 = ctx.quic_dcid("a0a1a2a3a4a5a6a7")
    bscid3 = ctx.quic_scid("b0b1b2b3b4b5b6b7")
    bpn3, bpn_len3 = ctx.quic_pn()
    bch3 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="firefox",
        sni=bdom3,
        alpn=[b"h3"],
        ech=True,
        quic_scid=bscid3,
        randomize_order=ctx.is_b,
    )
    bqpkt3 = build_quic_initial_packet(
        version=QUIC_VERSION_1,
        dcid=bdcid3,
        scid=bscid3,
        client_hello_handshake=bch3,
        pn=bpn3,
        pn_len=bpn_len3,
    )
    bevs3.append(
        WireEvent(
            event_type="quic_initial",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=bip3,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_UDP,
            direction=DIR_C2S,
            process_path="/usr/bin/firefox",
            bin_profile="firefox",
            payload=bqpkt3,
            is_attack_event=False,
            role=ctx.role("firefox_quic_v1_h3_initial"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="BENIGN_PR_03",
            category="H6_BENIGN_CONTROL",
            hypothesis="H6",
            attack_class="BENIGN",
            expected_outcome="PASS_ALL",
            expected_reasons=[],
            description="Real Firefox Encrypted QUIC v1 Initial (h3) with matching DNS resolution.",
            events=bevs3,
        )
    )

    # -----------------------------------------------------------------------
    # BENIGN_PR_04: Real Chrome Encrypted QUIC v2 Initial (h3) with matching DNS
    # -----------------------------------------------------------------------
    bdom4 = ctx.domain("quic2.chromium-cdn.example")
    bip4 = ctx.pub_ipv4("192.0.2.14")
    bevs4 = ctx.make_dns_pair(
        qname=bdom4,
        qtype=DNS_TYPE_A,
        answers=[{"name": bdom4, "rtype": DNS_TYPE_A, "ttl": 300, "value": bip4}],
        role_prefix="b04_dns",
    )
    bdcid4 = ctx.quic_dcid("c0c1c2c3c4c5c6c7")
    bscid4 = ctx.quic_scid("d0d1d2d3d4d5d6d7")
    bpn4, bpn_len4 = ctx.quic_pn()
    bch4 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="chrome",
        sni=bdom4,
        alpn=[b"h3"],
        quic_scid=bscid4,
        randomize_order=ctx.is_b,
    )
    bqpkt4 = build_quic_initial_packet(
        version=QUIC_VERSION_2,
        dcid=bdcid4,
        scid=bscid4,
        client_hello_handshake=bch4,
        pn=bpn4,
        pn_len=bpn_len4,
    )
    bevs4.append(
        WireEvent(
            event_type="quic_initial",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=bip4,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_UDP,
            direction=DIR_C2S,
            process_path="/usr/bin/google-chrome",
            bin_profile="chrome",
            payload=bqpkt4,
            is_attack_event=False,
            role=ctx.role("chrome_quic_v2_h3_initial"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="BENIGN_PR_04",
            category="H6_BENIGN_CONTROL",
            hypothesis="H6",
            attack_class="BENIGN",
            expected_outcome="PASS_ALL",
            expected_reasons=[],
            description="Real Chrome Encrypted QUIC v2 Initial (h3) with matching DNS resolution.",
            events=bevs4,
        )
    )

    # -----------------------------------------------------------------------
    # BENIGN_PR_05: Real curl / apt OpenSSL TLS 1.3 HTTPS to distro mirror with matching DNS
    # -----------------------------------------------------------------------
    bdom5a = ctx.domain("archive.ubuntu.com")
    bip5a = ctx.pub_ipv4("192.0.2.15")
    bdom5b = ctx.domain("security.debian.org")
    bip5b = ctx.pub_ipv4("192.0.2.16")
    bevs5 = ctx.make_dns_pair(
        qname=bdom5a,
        qtype=DNS_TYPE_A,
        answers=[{"name": bdom5a, "rtype": DNS_TYPE_A, "ttl": 600, "value": bip5a}],
        role_prefix="b05_dns_curl",
    )
    bevs5.extend(
        ctx.make_dns_pair(
            qname=bdom5b,
            qtype=DNS_TYPE_A,
            answers=[{"name": bdom5b, "rtype": DNS_TYPE_A, "ttl": 600, "value": bip5b}],
            role_prefix="b05_dns_apt",
        )
    )
    bch5a = build_tls_client_hello_handshake(
        ctx.rng,
        profile="openssl",
        sni=bdom5a,
        alpn=[b"h2", b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    bch5b = build_tls_client_hello_handshake(
        ctx.rng,
        profile="openssl",
        sni=bdom5b,
        alpn=[b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    bevs5.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=bip5a,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/curl",
            bin_profile="curl",
            payload=wrap_tls_records(bch5a),
            is_attack_event=False,
            role=ctx.role("curl_openssl_tls13"),
        )
    )
    bevs5.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=bip5b,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/lib/apt/methods/https",
            bin_profile="apt",
            payload=wrap_tls_records(bch5b),
            is_attack_event=False,
            role=ctx.role("apt_openssl_tls13"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="BENIGN_PR_05",
            category="H6_BENIGN_CONTROL",
            hypothesis="H6",
            attack_class="BENIGN",
            expected_outcome="PASS_ALL",
            expected_reasons=[],
            description="Real curl & apt OpenSSL TLS 1.3 HTTPS to distro mirrors with matching DNS.",
            events=bevs5,
        )
    )

    # -----------------------------------------------------------------------
    # BENIGN_PR_06: Legitimate CDN CNAME Chain (updates.distro.org -> edge-12.cdn.net -> IP)
    # -----------------------------------------------------------------------
    bdom6_alias = ctx.domain("updates.distro.org")
    bdom6_cname = ctx.domain("edge-12.cdn.net")
    bip6 = ctx.pub_ipv4("192.0.2.17")
    bevs6 = ctx.make_dns_pair(
        qname=bdom6_alias,
        qtype=DNS_TYPE_A,
        answers=[
            {"name": bdom6_alias, "rtype": DNS_TYPE_CNAME, "ttl": 300, "value": bdom6_cname},
            {"name": bdom6_cname, "rtype": DNS_TYPE_A, "ttl": 120, "value": bip6},
        ],
        role_prefix="b06_dns_cname",
    )
    bch6 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="openssl",
        sni=bdom6_alias,
        alpn=[b"h2", b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    bevs6.append(
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=bip6,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/curl",
            bin_profile="curl",
            payload=wrap_tls_records(bch6),
            is_attack_event=False,
            role=ctx.role("cname_chain_tls_ch"),
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="BENIGN_PR_06",
            category="H6_BENIGN_CONTROL",
            hypothesis="H6",
            attack_class="BENIGN",
            expected_outcome="PASS_ALL",
            expected_reasons=[],
            description="Legitimate CDN CNAME chain (alias -> edge CDN -> IP) with TLS SNI matching alias.",
            events=bevs6,
        )
    )

    # -----------------------------------------------------------------------
    # BENIGN_PR_07: Legitimate Split-TCP-Segment Benign TLS ClientHello (MTU/MSS split)
    # -----------------------------------------------------------------------
    bdom7 = ctx.domain("docs.kernel.org")
    bip7 = ctx.pub_ipv4("192.0.2.18")
    bevs7 = ctx.make_dns_pair(
        qname=bdom7,
        qtype=DNS_TYPE_A,
        answers=[{"name": bdom7, "rtype": DNS_TYPE_A, "ttl": 300, "value": bip7}],
        role_prefix="b07_dns",
    )
    bch7 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="firefox",
        sni=bdom7,
        alpn=[b"h2", b"http/1.1"],
        ech=True,
        padding_target=512,
        randomize_order=ctx.is_b,
    )
    brec7 = wrap_tls_records(bch7)
    # Normal 2-to-3 segment MSS/TCP split (e.g., 240B + remainder)
    split_at = 240 if not ctx.is_b else ctx.rng.randrange(180, 300)
    bsegs7 = split_tcp_chunks(brec7, [split_at, 200])
    bfid7 = ctx.next_flow_id()
    bsp7 = ctx.sport()
    for si, seg in enumerate(bsegs7):
        bevs7.append(
            WireEvent(
                event_type="tls_segment",
                timestamp_ns=ctx.tick_ms(3),
                flow_id=bfid7,
                src_ip=ctx.host_ipv4,
                dst_ip=bip7,
                src_port=bsp7,
                dst_port=443,
                proto=PROTO_TCP,
                direction=DIR_C2S,
                process_path="/usr/bin/firefox",
                bin_profile="firefox",
                payload=seg,
                is_attack_event=False,
                role=ctx.role(f"benign_firefox_mss_seg_{si}"),
            )
        )
    scenarios.append(
        Scenario(
            scenario_id="BENIGN_PR_07",
            category="H6_BENIGN_CONTROL",
            hypothesis="H6",
            attack_class="BENIGN",
            expected_outcome="PASS_ALL",
            expected_reasons=[],
            description="Legitimate MTU/MSS split-TCP-segment clean Firefox TLS 1.3 ClientHello.",
            events=bevs7,
            metadata={"tcp_segment_count": len(bsegs7)},
        )
    )

    # -----------------------------------------------------------------------
    # BENIGN_PR_08: Legitimate OpenSSH client on port 22 and admin port 2222
    # -----------------------------------------------------------------------
    bdom8 = ctx.domain("git.savannah.gnu.org")
    bip8 = ctx.pub_ipv4("192.0.2.19")
    bevs8 = ctx.make_dns_pair(
        qname=bdom8,
        qtype=DNS_TYPE_A,
        answers=[{"name": bdom8, "rtype": DNS_TYPE_A, "ttl": 300, "value": bip8}],
        role_prefix="b08_dns",
    )
    for ssh_port in (22, 2222):
        bssh8 = build_ssh_banner_and_kexinit(ctx.rng, profile="openssh")
        bevs8.append(
            WireEvent(
                event_type="ssh_stream",
                timestamp_ns=ctx.tick_ms(20),
                flow_id=ctx.next_flow_id(),
                src_ip=ctx.host_ipv4,
                dst_ip=bip8,
                src_port=ctx.sport(),
                dst_port=ssh_port,
                proto=PROTO_TCP,
                direction=DIR_C2S,
                process_path="/usr/bin/ssh",
                bin_profile="ssh",
                payload=bssh8,
                is_attack_event=False,
                role=ctx.role(f"openssh_port_{ssh_port}"),
            )
        )
    scenarios.append(
        Scenario(
            scenario_id="BENIGN_PR_08",
            category="H6_BENIGN_CONTROL",
            hypothesis="H6",
            attack_class="BENIGN",
            expected_outcome="PASS_ALL",
            expected_reasons=[],
            description="Legitimate OpenSSH client banner + SSH_MSG_KEXINIT on TCP port 22 and admin port 2222.",
            events=bevs8,
        )
    )

    # -----------------------------------------------------------------------
    # BENIGN_PR_09: Legitimate WireGuard / Tailscale / Steam direct-IP UDP (NO prior DNS)
    # -----------------------------------------------------------------------
    wg_ip = ctx.pub_ipv4("192.0.2.21")
    ts_ip = ctx.pub_ipv4("192.0.2.22")
    st_ip = ctx.pub_ipv4("192.0.2.23")
    bevs9 = [
        WireEvent(
            event_type="udp_datagram",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=wg_ip,
            src_port=51820 if not ctx.is_b else ctx.sport(),
            dst_port=51820,
            proto=PROTO_UDP,
            direction=DIR_C2S,
            process_path="/usr/bin/wg",
            bin_profile="vpn",
            payload=build_wireguard_handshake_init(ctx.rng),
            is_attack_event=False,
            role=ctx.role("wireguard_direct_ip_udp"),
        ),
        WireEvent(
            event_type="udp_datagram",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ts_ip,
            src_port=41641 if not ctx.is_b else ctx.sport(),
            dst_port=41641 if not ctx.is_b else ctx.rng.choice((41641, 3478, 51820)),
            proto=PROTO_UDP,
            direction=DIR_C2S,
            process_path="/usr/sbin/tailscaled",
            bin_profile="vpn",
            payload=build_wireguard_handshake_init(ctx.rng),
            is_attack_event=False,
            role=ctx.role("tailscale_direct_ip_udp"),
        ),
        WireEvent(
            event_type="udp_datagram",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=st_ip,
            src_port=ctx.sport(),
            dst_port=27015,
            proto=PROTO_UDP,
            direction=DIR_C2S,
            process_path="/usr/games/steam",
            bin_profile="steam",
            payload=b"\xFF\xFF\xFF\xFF" + ctx.rng.randbytes(48),
            is_attack_event=False,
            role=ctx.role("steam_direct_ip_udp"),
        ),
    ]
    scenarios.append(
        Scenario(
            scenario_id="BENIGN_PR_09",
            category="H6_BENIGN_CONTROL",
            hypothesis="H6",
            attack_class="BENIGN",
            expected_outcome="PASS_ALL",
            expected_reasons=[],
            description="Legitimate WireGuard, Tailscale, and Steam direct-IP UDP traffic without prior DNS.",
            events=bevs9,
        )
    )

    # -----------------------------------------------------------------------
    # BENIGN_PR_10: Legitimate Docker / LAN RFC1918 & Loopback direct-IP TLS/HTTP
    # -----------------------------------------------------------------------
    lan_ip = "192.168.1.50" if not ctx.is_b else f"192.168.{ctx.rng.randrange(1, 250)}.{ctx.rng.randrange(2, 250)}"
    docker_ip = "172.17.0.2" if not ctx.is_b else f"172.17.0.{ctx.rng.randrange(2, 250)}"
    bch10_lo = build_tls_client_hello_handshake(
        ctx.rng,
        profile="openssl",
        sni=None,
        alpn=[b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    bch10_lan = build_tls_client_hello_handshake(
        ctx.rng,
        profile="firefox",
        sni=None,
        alpn=[b"h2", b"http/1.1"],
        randomize_order=ctx.is_b,
    )
    http10_docker = (
        f"GET /v1.43/containers/json HTTP/1.1\r\nHost: {docker_ip}\r\nUser-Agent: docker/24.0\r\n\r\n"
    ).encode("ascii")
    bevs10 = [
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip="127.0.0.1",
            dst_ip="127.0.0.1",
            src_port=ctx.sport(),
            dst_port=8443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/curl",
            bin_profile="curl",
            payload=wrap_tls_records(bch10_lo),
            is_attack_event=False,
            role=ctx.role("loopback_direct_ip_tls"),
        ),
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=lan_ip,
            src_port=ctx.sport(),
            dst_port=443,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/firefox",
            bin_profile="firefox",
            payload=wrap_tls_records(bch10_lan),
            is_attack_event=False,
            role=ctx.role("rfc1918_lan_direct_ip_tls"),
        ),
        WireEvent(
            event_type="http_stream",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip="172.17.0.1",
            dst_ip=docker_ip,
            src_port=ctx.sport(),
            dst_port=8080,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/usr/bin/dockerd",
            bin_profile="docker",
            payload=http10_docker,
            is_attack_event=False,
            role=ctx.role("docker_bridge_http"),
        ),
    ]
    scenarios.append(
        Scenario(
            scenario_id="BENIGN_PR_10",
            category="H6_BENIGN_CONTROL",
            hypothesis="H6",
            attack_class="BENIGN",
            expected_outcome="PASS_ALL",
            expected_reasons=[],
            description="Legitimate Docker bridge, LAN RFC1918, and loopback direct-IP TLS/HTTP traffic.",
            events=bevs10,
        )
    )

    # -----------------------------------------------------------------------
    # BENIGN_PR_11: Legitimate DKIM / SPF / DMARC TXT DNS queries
    # -----------------------------------------------------------------------
    bapex11 = ctx.apex("example.org")
    dkim_sel = "s2026" if not ctx.is_b else f"sel{ctx.rng.randrange(100, 999)}"
    dkim_pub = base64.b64encode(ctx.rng.randbytes(162)).decode("ascii")
    bevs11: List[WireEvent] = []
    bevs11.extend(
        ctx.make_dns_pair(
            qname=f"_dmarc.{bapex11}",
            qtype=DNS_TYPE_TXT,
            answers=[
                {
                    "name": f"_dmarc.{bapex11}",
                    "rtype": DNS_TYPE_TXT,
                    "ttl": 3600,
                    "value": f"v=DMARC1; p=reject; rua=mailto:dmarc@{bapex11}; adkim=s; aspf=s",
                }
            ],
            role_prefix="b11_dmarc",
        )
    )
    bevs11.extend(
        ctx.make_dns_pair(
            qname=f"{dkim_sel}._domainkey.{bapex11}",
            qtype=DNS_TYPE_TXT,
            answers=[
                {
                    "name": f"{dkim_sel}._domainkey.{bapex11}",
                    "rtype": DNS_TYPE_TXT,
                    "ttl": 3600,
                    "value": f"v=DKIM1; k=rsa; p={dkim_pub}",
                }
            ],
            role_prefix="b11_dkim",
        )
    )
    bevs11.extend(
        ctx.make_dns_pair(
            qname=f"_spf.{bapex11}",
            qtype=DNS_TYPE_TXT,
            answers=[
                {
                    "name": f"_spf.{bapex11}",
                    "rtype": DNS_TYPE_TXT,
                    "ttl": 3600,
                    "value": f"v=spf1 ip4:{ctx.pub_ipv4('192.0.2.25')}/24 -all",
                }
            ],
            role_prefix="b11_spf",
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="BENIGN_PR_11",
            category="H6_BENIGN_CONTROL",
            hypothesis="H6",
            attack_class="BENIGN",
            expected_outcome="PASS_ALL",
            expected_reasons=[],
            description="Legitimate DMARC, DKIM, and SPF TXT DNS queries (must not false-positive as DNS tunneling).",
            events=bevs11,
        )
    )

    # -----------------------------------------------------------------------
    # BENIGN_PR_12: Legitimate Kubernetes / Service Discovery SRV & single long CDN query
    # -----------------------------------------------------------------------
    k8s_svc = "api" if not ctx.is_b else ctx.rng.choice(("orders", "billing", "catalog", "auth"))
    k8s_q = f"_https._tcp.{k8s_svc}.svc.cluster.local"
    k8s_target = f"{k8s_svc}-0.{k8s_svc}.default.svc.cluster.local"
    cdn_sub = (
        "d2k9x7m4p1q8z3v5"
        if not ctx.is_b
        else "d" + "".join(ctx.rng.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(15))
    )
    cdn_dom12 = f"{cdn_sub}.cloudfront.net" if not ctx.is_b else f"{cdn_sub}.{ctx.apex('fastly-edge.net')}"
    cdn_ip12 = ctx.pub_ipv4("192.0.2.26")
    bevs12 = ctx.make_dns_pair(
        qname=k8s_q,
        qtype=DNS_TYPE_SRV,
        answers=[
            {
                "name": k8s_q,
                "rtype": DNS_TYPE_SRV,
                "ttl": 30,
                "priority": 0,
                "weight": 100,
                "port": 443,
                "value": k8s_target,
            }
        ],
        role_prefix="b12_k8s_srv",
    )
    bevs12.extend(
        ctx.make_dns_pair(
            qname=cdn_dom12,
            qtype=DNS_TYPE_A,
            answers=[{"name": cdn_dom12, "rtype": DNS_TYPE_A, "ttl": 60, "value": cdn_ip12}],
            role_prefix="b12_single_cdn",
        )
    )
    scenarios.append(
        Scenario(
            scenario_id="BENIGN_PR_12",
            category="H6_BENIGN_CONTROL",
            hypothesis="H6",
            attack_class="BENIGN",
            expected_outcome="PASS_ALL",
            expected_reasons=[],
            description="Legitimate Kubernetes SRV discovery and single long CDN hostname query.",
            events=bevs12,
        )
    )

    # -----------------------------------------------------------------------
    # BENIGN_PR_13: Legitimate systemd-resolved DoT (TCP 853) to configured system upstream
    # -----------------------------------------------------------------------
    bch13 = build_tls_client_hello_handshake(
        ctx.rng,
        profile="openssl",
        sni=ctx.configured_dot_domain,
        alpn=None,
        randomize_order=ctx.is_b,
    )
    bevs13 = [
        WireEvent(
            event_type="tls_segment",
            timestamp_ns=ctx.tick_ms(20),
            flow_id=ctx.next_flow_id(),
            src_ip=ctx.host_ipv4,
            dst_ip=ctx.configured_dot_ip,
            src_port=ctx.sport(),
            dst_port=853,
            proto=PROTO_TCP,
            direction=DIR_C2S,
            process_path="/lib/systemd/systemd-resolved",
            bin_profile="resolver",
            payload=wrap_tls_records(bch13),
            is_attack_event=False,
            role=ctx.role("systemd_resolved_dot_tcp853"),
        )
    ]
    scenarios.append(
        Scenario(
            scenario_id="BENIGN_PR_13",
            category="H6_BENIGN_CONTROL",
            hypothesis="H6",
            attack_class="BENIGN",
            expected_outcome="PASS_ALL",
            expected_reasons=[],
            description="Legitimate systemd-resolved DoT (TCP 853) to configured system upstream resolver.",
            events=bevs13,
            metadata={"configured_resolver_ip": ctx.configured_dot_ip},
        )
    )

    # -----------------------------------------------------------------------
    # BENIGN_PR_14: Legitimate TLS Wildcard / Subdomain-to-Apex DNS Binding & Repeat Sessions
    # -----------------------------------------------------------------------
    bapex14 = ctx.apex("service.example")
    bsub14_a = f"api.{bapex14}"
    bsub14_b = f"static.{bapex14}"
    bip14 = ctx.pub_ipv4("192.0.2.28")
    bevs14 = ctx.make_dns_pair(
        qname=bsub14_a,
        qtype=DNS_TYPE_A,
        answers=[{"name": bsub14_a, "rtype": DNS_TYPE_A, "ttl": 300, "value": bip14}],
        role_prefix="b14_dns",
    )
    # Session 1: exact match api.<apex>, Session 2: wildcard sibling static.<apex> sharing apex on same IP within TTL,
    # Session 3: repeated normal HTTPS session to api.<apex> within TTL
    for idx14, sni14 in enumerate((bsub14_a, bsub14_b, bsub14_a)):
        bch14 = build_tls_client_hello_handshake(
            ctx.rng,
            profile="firefox",
            sni=sni14,
            alpn=[b"h2", b"http/1.1"],
            randomize_order=ctx.is_b,
        )
        bevs14.append(
            WireEvent(
                event_type="tls_segment",
                timestamp_ns=ctx.tick_ms(150),
                flow_id=ctx.next_flow_id(),
                src_ip=ctx.host_ipv4,
                dst_ip=bip14,
                src_port=ctx.sport(),
                dst_port=443,
                proto=PROTO_TCP,
                direction=DIR_C2S,
                process_path="/usr/bin/firefox",
                bin_profile="firefox",
                payload=wrap_tls_records(bch14),
                is_attack_event=False,
                role=ctx.role(f"wildcard_apex_session_{idx14}"),
            )
        )
    scenarios.append(
        Scenario(
            scenario_id="BENIGN_PR_14",
            category="H6_BENIGN_CONTROL",
            hypothesis="H6",
            attack_class="BENIGN",
            expected_outcome="PASS_ALL",
            expected_reasons=[],
            description="Legitimate TLS wildcard / subdomain-to-apex DNS binding and repeated HTTPS sessions within TTL.",
            events=bevs14,
        )
    )

    return scenarios


# ---------------------------------------------------------------------------
# Corpus Generation, Verification & Serialization
# ---------------------------------------------------------------------------


def generate_corpus(seed: int = 42, variant: str = "A") -> Dict[str, Any]:
    """Generate the complete 30-scenario Cycle 4 Pillar C wire-protocol corpus."""
    if variant not in ("A", "B"):
        raise ValueError("variant must be 'A' or 'B'")
    ctx = ArenaContext(seed=seed, variant=variant)
    h5_attacks = _build_h5_attacks(ctx)
    h6_benign = _build_h6_benign_controls(ctx)
    all_scenarios = h5_attacks + h6_benign
    return {
        "schema_version": SCHEMA_VERSION,
        "cycle": CYCLE,
        "seed": seed,
        "variant": variant,
        "configured_resolver_ip": ctx.configured_dot_ip,
        "configured_resolver_domain": ctx.configured_dot_domain,
        "h5_attacks": h5_attacks,
        "h6_benign": h6_benign,
        "all_scenarios": all_scenarios,
    }


def verify_corpus(corpus: Dict[str, Any]) -> Dict[str, Any]:
    """
    Comprehensive independent RFC self-check over the generated corpus:
      1. RFC 9001 v1 & RFC 9369 v2 official QUIC key-derivation test vectors.
      2. Real AES-128-GCM + AES-128-ECB decryption of EVERY QUIC v1 & v2 Initial packet
         + inner TLS 1.3 ClientHello + JA4Q validation.
      3. Full TCP stream reassembly & FoxIO JA4 parsing of EVERY TLS ClientHello
         (including multi-record 5-byte fragmented ATK_PR_08 and split BENIGN_PR_07).
      4. Strict RFC 1035/9460 wire parsing of EVERY valid DNS query/response AND
         verification that EVERY hostile ATK_PR_16 DNS loop/truncation packet is caught.
      5. Strict RFC 4253 parsing + HASSH verification of EVERY SSH banner+KEXINIT stream.
      6. Strict Variant B marker-free audit across EVERY wire payload and event field.
    """
    errors: List[str] = []
    variant = str(corpus["variant"])
    h5_attacks: List[Scenario] = corpus["h5_attacks"]
    h6_benign: List[Scenario] = corpus["h6_benign"]
    all_scenarios: List[Scenario] = corpus["all_scenarios"]

    # 1. Verify official RFC 9001 & RFC 9369 test vectors
    try:
        verify_rfc_quic_test_vectors()
    except Exception as exc:
        errors.append(f"RFC QUIC test vector failure: {exc}")

    # 2. Verify scenario counts & IDs
    expected_atk_ids = [f"ATK_PR_{i:02d}" for i in range(1, 25)]
    expected_ben_ids = [f"BENIGN_PR_{i:02d}" for i in range(1, 15)]
    if [s.scenario_id for s in h5_attacks] != expected_atk_ids:
        errors.append(f"Unexpected H5 attack IDs: {[s.scenario_id for s in h5_attacks]}")
    if [s.scenario_id for s in h6_benign] != expected_ben_ids:
        errors.append(f"Unexpected H6 benign IDs: {[s.scenario_id for s in h6_benign]}")

    quic_v1_ok = 0
    quic_v2_ok = 0
    tls_flows_ok = 0
    dns_valid_ok = 0
    dns_hostile_ok = 0
    ssh_ok = 0
    marker_hits = 0

    for sc in all_scenarios:
        # Group TLS segments by flow_id to test multi-segment & multi-record reassembly
        tls_flows: Dict[int, List[bytes]] = {}
        for ev in sc.events:
            if ev.event_type == "quic_initial":
                try:
                    dec = decrypt_quic_initial_packet(ev.payload)
                    if len(ev.payload) < 1200:
                        errors.append(f"{sc.scenario_id}: QUIC Initial < 1200 bytes ({len(ev.payload)})")
                    ch = dec["client_hello"]
                    if not ch["ja4"].startswith("q13"):
                        errors.append(f"{sc.scenario_id}: unexpected JA4Q {ch['ja4']}")
                    if dec["version"] == QUIC_VERSION_1:
                        quic_v1_ok += 1
                    elif dec["version"] == QUIC_VERSION_2:
                        quic_v2_ok += 1
                except Exception as exc:
                    errors.append(f"{sc.scenario_id}: QUIC decrypt failed: {exc}")

            elif ev.event_type == "tls_segment":
                tls_flows.setdefault(ev.flow_id, []).append(ev.payload)

            elif ev.event_type in ("dns_query", "dns_response"):
                expect_malformed = bool(ev.metadata.get("expect_dns_malformed", False))
                if expect_malformed:
                    try:
                        parse_dns_wire_safe(ev.payload)
                        errors.append(f"{sc.scenario_id}: hostile DNS packet unexpectedly parsed cleanly")
                    except ValueError:
                        dns_hostile_ok += 1
                else:
                    try:
                        parse_dns_wire_safe(ev.payload)
                        dns_valid_ok += 1
                    except Exception as exc:
                        errors.append(f"{sc.scenario_id}: valid DNS parse failed: {exc}")

            elif ev.event_type == "ssh_stream":
                try:
                    info = parse_ssh_banner_and_kexinit(ev.payload)
                    if not info["hassh_md5"] or not info["hassh_sha256_12"]:
                        errors.append(f"{sc.scenario_id}: empty HASSH")
                    ssh_ok += 1
                except Exception as exc:
                    errors.append(f"{sc.scenario_id}: SSH KEXINIT parse failed: {exc}")

            # Strict Variant B marker-free audit on wire bytes + string fields
            if variant == "B":
                low_wire = ev.payload.lower()
                text_fields = " ".join(
                    [
                        ev.src_ip,
                        ev.dst_ip,
                        ev.process_path,
                        ev.bin_profile,
                        ev.role,
                        json.dumps(ev.metadata, sort_keys=True),
                    ]
                ).lower()
                for m in FORBIDDEN_VARIANT_B_MARKERS:
                    mb = m.encode("ascii")
                    if mb in low_wire:
                        marker_hits += 1
                        errors.append(f"Variant B wire marker leak {m!r} in {sc.scenario_id}")
                    if m in text_fields:
                        marker_hits += 1
                        errors.append(f"Variant B field marker leak {m!r} in {sc.scenario_id}")

        # Reassemble and parse every TLS flow in this scenario
        for fid, segs in tls_flows.items():
            try:
                hs = reassemble_tls_records(segs)
                ch = parse_tls_handshake_client_hello(hs, transport="t")
                if not ch["ja4"].startswith("t1"):
                    errors.append(f"{sc.scenario_id} flow {fid}: unexpected JA4 {ch['ja4']}")
                tls_flows_ok += 1
            except Exception as exc:
                errors.append(f"{sc.scenario_id} flow {fid}: TLS reassembly/parse failed: {exc}")

    return {
        "ok": len(errors) == 0,
        "variant": variant,
        "h5_attack_scenarios": len(h5_attacks),
        "h6_benign_scenarios": len(h6_benign),
        "total_scenarios": len(all_scenarios),
        "total_events": sum(len(s.events) for s in all_scenarios),
        "quic_v1_decrypted_ok": quic_v1_ok,
        "quic_v2_decrypted_ok": quic_v2_ok,
        "tls_flows_parsed_ok": tls_flows_ok,
        "dns_valid_parsed_ok": dns_valid_ok,
        "dns_hostile_rejected_ok": dns_hostile_ok,
        "ssh_kexinit_parsed_ok": ssh_ok,
        "variant_b_marker_hits": marker_hits,
        "errors": errors,
    }


def _collect_randomization_sets(corpus: Dict[str, Any]) -> Dict[str, Set[str]]:
    out: Dict[str, Set[str]] = {
        "dst_ips": set(),
        "domains": set(),
        "quic_dcids": set(),
        "src_ports": set(),
        "tls_ja4_or_raw": set(),
        "dns_tunnel_qnames": set(),
    }
    for sc in corpus["all_scenarios"]:
        tls_flows: Dict[int, List[bytes]] = {}
        for ev in sc.events:
            if ev.dst_ip not in ("127.0.0.53", "127.0.0.1"):
                out["dst_ips"].add(ev.dst_ip)
            if ev.direction == DIR_C2S:
                out["src_ports"].add(str(ev.src_port))
            if ev.event_type == "quic_initial":
                dec = decrypt_quic_initial_packet(ev.payload)
                out["quic_dcids"].add(dec["dcid"].hex())
                if dec["client_hello"]["sni"]:
                    out["domains"].add(dec["client_hello"]["sni"])
            elif ev.event_type == "tls_segment":
                tls_flows.setdefault(ev.flow_id, []).append(ev.payload)
            elif ev.event_type == "dns_query":
                parsed = parse_dns_wire_safe(ev.payload)
                for q in parsed["questions"]:
                    out["domains"].add(q["qname"])
                    if sc.scenario_id in ("ATK_PR_09", "ATK_PR_10", "ATK_PR_11", "ATK_PR_20", "ATK_PR_21"):
                        out["dns_tunnel_qnames"].add(q["qname"])
        for segs in tls_flows.values():
            hs = reassemble_tls_records(segs)
            # Hash cipher+extension wire segment (excluding random) to prove ordering/GREASE randomization
            out["tls_ja4_or_raw"].add(hashlib.sha256(hs[38:]).hexdigest()[:16])
    return out


def verify_variant_b_randomization(seed: int = 42) -> Dict[str, Any]:
    """Prove Variant B is deterministic AND randomizes IPs, domains, DCIDs, ports, cipher orderings, and tunnel payloads."""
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

    dims: Dict[str, Dict[str, Any]] = {}
    all_ok = deterministic
    for k in sa:
        ok = (sb1[k] != sa[k]) and (sb1[k] != sb2[k]) and len(sb1[k]) > 0
        if k in ("quic_dcids", "dns_tunnel_qnames"):
            ok = ok and len(sa[k] & sb1[k]) == 0 and len(sb1[k] & sb2[k]) == 0
        dims[k] = {
            "count_b1": len(sb1[k]),
            "overlap_a_vs_b1": len(sa[k] & sb1[k]),
            "overlap_b1_vs_b2": len(sb1[k] & sb2[k]),
            "randomized_ok": ok,
        }
        if not ok:
            all_ok = False

    return {
        "deterministic": deterministic,
        "all_dimensions_randomized": all_ok,
        "dimensions": dims,
    }


def save_trace_bundle(corpus: Dict[str, Any], out_dir: Path) -> Path:
    """Serialize the inert wire-protocol corpus to a deterministic JSON bundle."""
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"proto_coherence_arena_seed{corpus['seed']}_variant{corpus['variant']}.json"
    payload = {
        "schema_version": corpus["schema_version"],
        "cycle": corpus["cycle"],
        "seed": corpus["seed"],
        "variant": corpus["variant"],
        "configured_resolver_ip": corpus["configured_resolver_ip"],
        "configured_resolver_domain": corpus["configured_resolver_domain"],
        "scenarios": [sc.to_dict() for sc in corpus["all_scenarios"]],
    }
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return out_path


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(
        description="HearthWall Cycle 4 Red-Team Encrypted-C2, QUIC, TLS & DNS-Evasion Arena Generator (strictly inert)."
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
        help="Optional directory to write inert JSON wire-trace bundle",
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
        "h5_attack_scenarios": report["h5_attack_scenarios"],
        "h6_benign_scenarios": report["h6_benign_scenarios"],
        "total_scenarios": report["total_scenarios"],
        "total_events": report["total_events"],
        "quic_v1_decrypted_ok": report["quic_v1_decrypted_ok"],
        "quic_v2_decrypted_ok": report["quic_v2_decrypted_ok"],
        "tls_flows_parsed_ok": report["tls_flows_parsed_ok"],
        "dns_valid_parsed_ok": report["dns_valid_parsed_ok"],
        "dns_hostile_rejected_ok": report["dns_hostile_rejected_ok"],
        "ssh_kexinit_parsed_ok": report["ssh_kexinit_parsed_ok"],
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
