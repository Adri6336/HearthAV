#!/usr/bin/env python3
"""
HearthBoot Pillar A (H1): Cryptographic TPM 2.0 Measured Boot, UKI Anti-Rollback,
Salted Parameter Encryption, Phase-0 PCR 11 Hardware Latch, Epoch-HOTP Anti-Spoofing,
3-Tier Zero-Brick Watchdog Engine, and UKI / hearth-recovery Hardening Verifier.

Zero external dependencies (Python 3.10+ standard library only).

Implements:
  - Pure-Python NIST P-256 (secp256r1) ECDH & ECDSA-SHA256 + HKDF-SHA256 +
    HMAC-SHA256-CTR authenticated session encryption.
  - Cryptographically faithful Software TPM 2.0 Simulator & Policy Engine
    (`SoftwareTPM2`) with SHA-256 PCR bank (`PCR_new = SHA256(PCR_old || digest)`),
    `PolicyPCR`, `PolicyNV(NV_MIN_VER <= UKI_SVN)`, `PolicyAuthorize`, monotonic
    NV counters (`NV_MIN_VER`, `NV_SCAN_EPOCH`), SRK-salted `TPMA_SESSION_ENCRYPT`
    with bus-sniffing observer (`TPMBusTap`), `TPM2_Unseal`, and `TPM2_Quote`.
  - UEFI Secure Boot Profiles A (Custom PK/KEK/db) & B (Shim+MOK + PCR 14),
    immutable `.cmdline`, dual stub-level + Phase-0 `BootNext` clearing (surviving
    broken non-clearing UEFI firmware quirks), and `kexec` hijack rejection.
  - `HearthBootSupervisor`: Phase-0 pre-disk attestation, PCR 0/2/7 firmware drift
    escalation (`TPM_FIRMWARE_PCR_DRIFT_ESCALATE`), Epoch-bound RFC 4226 HOTP +
    Sealed Canary + 5x5 Identicon + 3-word SAS (immune to RTC rollback), explicit
    `bytearray` secret zeroization, irreversible Phase-0 `PCR 11` hardware latch
    (`HEARTHBOOT_PHASE0_LATCH`), and Phase-2 ephemeral session signing.
  - `ZeroBrickWatchdogController`: 3-Tier watchdog (UEFI 60s, HW `iTCO_wdt` 90s
    progress-gated, global `CLOCK_BOOTTIME` 900s) guaranteeing clean return to
    `BootOrder[0]` without boot loops.
  - `HearthBootUKIVerifier`: Guardian UKI kernel `.config` / `.cmdline` / A/B slot
    hardening validator + `hearth-recovery.service` / `main.rs` (`H-01`/`H-02`/`H-03`)
    audit and concrete verified patch specification generator.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple


# =============================================================================
# Constants (Matching HAB2-DOC-03 §2.3 & Architecture Blueprint)
# =============================================================================

SRK_HANDLE = 0x81000001
GUARDIAN_AK_HANDLE = 0x81000040
PROOF_SEED_HANDLE = 0x81000041
LSK_HANDLE = 0x81000042

NV_MIN_VER_INDEX = 0x01500010
NV_SCAN_EPOCH_INDEX = 0x01500011

TPM2_GENERATED_VALUE = 0xFF544347
TPM2_ST_ATTEST_QUOTE = 0x8018

POLICY_REF_DEFAULT = b"HearthBoot-v1"
PHASE0_LATCH_LABEL = b"HEARTHBOOT_PHASE0_LATCH"
PHASE0_LATCH_DIGEST = hashlib.sha256(PHASE0_LATCH_LABEL).digest()

ZERO_PCR = b"\x00" * 32

# Deterministic 64-word PGP/SAS wordlist for 3-word visual verification
SAS_WORDLIST: Tuple[str, ...] = (
    "amber", "anchor", "aspen", "atlas", "beacon", "birch", "canyon", "cedar",
    "cobalt", "comet", "copper", "coral", "delta", "ember", "falcon", "flint",
    "glacier", "granite", "harbor", "hazel", "horizon", "ivory", "jasper", "juniper",
    "kelvin", "lantern", "larch", "linen", "marble", "meadow", "mercury", "nebula",
    "oak", "obsidian", "olive", "onyx", "orchid", "osprey", "pebble", "phoenix",
    "pine", "prism", "quartz", "raven", "redwood", "ridge", "river", "saffron",
    "sequoia", "shadow", "sierra", "silver", "slate", "solstice", "spruce", "summit",
    "timber", "topaz", "trident", "tundra", "umbra", "velvet", "willow", "zephyr",
)


# =============================================================================
# Strict RFC 8259 JSON & Secret Zeroization Helpers
# =============================================================================

def _sanitize_str_rfc8259(s: str) -> str:
    out: List[str] = []
    for ch in s:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            out.append(f"\\x{cp & 0xFF:02x}")
        elif cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    return "".join(out)


def _sanitize_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return _sanitize_str_rfc8259(obj)
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, bytearray):
        return bytes(obj).hex()
    if isinstance(obj, dict):
        return {_sanitize_str_rfc8259(str(k)): _sanitize_obj(v) for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_obj(x) for x in obj]
    return obj


def canonical_json_bytes(obj: Any) -> bytes:
    """Canonical, deterministic, strict RFC 8259 JSON bytes."""
    clean = _sanitize_obj(obj)
    return json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def strict_json_dumps(obj: Any, indent: Optional[int] = 2) -> str:
    clean = _sanitize_obj(obj)
    return json.dumps(clean, sort_keys=True, indent=indent, ensure_ascii=True, allow_nan=False)


def explicit_zeroize(buf: bytearray) -> None:
    """Explicitly overwrite a mutable secret buffer in-place with zero bytes."""
    for i in range(len(buf)):
        buf[i] = 0
    if any(b != 0 for b in buf):
        raise RuntimeError("explicit_zeroize verification failed")


# =============================================================================
# Pure-Python Cryptography: HKDF-SHA256, HMAC-CTR AEAD, NIST P-256 ECDH/ECDSA
# =============================================================================

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length < 0 or length > 255 * 32:
        raise ValueError("Invalid HKDF length")
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def _hmac_ctr_keystream(key: bytes, nonce: bytes, length: int, label: bytes = b"TPM2-ENC") -> bytes:
    out = bytearray()
    blk = 0
    while len(out) < length:
        out.extend(hmac.new(key, label + nonce + struct.pack(">I", blk), hashlib.sha256).digest())
        blk += 1
    return bytes(out[:length])


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"", nonce: Optional[bytes] = None) -> Tuple[bytes, bytes, bytes]:
    """Encrypt-then-MAC using HKDF-separated HMAC-CTR + HMAC-SHA256."""
    if nonce is None:
        nonce = secrets.token_bytes(16)
    k_enc = hkdf_sha256(key, nonce, b"aead-enc", 32)
    k_mac = hkdf_sha256(key, nonce, b"aead-mac", 32)
    ks = _hmac_ctr_keystream(k_enc, nonce, len(plaintext))
    ct = bytes(a ^ b for a, b in zip(plaintext, ks))
    tag = hmac.new(k_mac, aad + nonce + struct.pack(">Q", len(ct)) + ct, hashlib.sha256).digest()
    return nonce, ct, tag


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytearray:
    """Verify MAC and decrypt into mutable bytearray (caller should zeroize)."""
    k_enc = hkdf_sha256(key, nonce, b"aead-enc", 32)
    k_mac = hkdf_sha256(key, nonce, b"aead-mac", 32)
    expected_tag = hmac.new(k_mac, aad + nonce + struct.pack(">Q", len(ciphertext)) + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("AEAD authentication tag mismatch")
    ks = _hmac_ctr_keystream(k_enc, nonce, len(ciphertext))
    return bytearray(a ^ b for a, b in zip(ciphertext, ks))


# --- NIST P-256 (secp256r1) Pure-Python Implementation ---

_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
_P256_G = (_P256_GX, _P256_GY)

Point = Optional[Tuple[int, int]]


def _p256_is_on_curve(pt: Point) -> bool:
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < _P256_P and 0 <= y < _P256_P):
        return False
    return (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P == 0


def _p256_jac_double(X1: int, Y1: int, Z1: int) -> Tuple[int, int, int]:
    if Y1 == 0 or Z1 == 0:
        return (0, 1, 0)
    p = _P256_P
    Y1sq = (Y1 * Y1) % p
    S = (4 * X1 * Y1sq) % p
    Z1sq = (Z1 * Z1) % p
    M = (3 * (X1 - Z1sq) * (X1 + Z1sq)) % p
    X3 = (M * M - 2 * S) % p
    Y3 = (M * (S - X3) - 8 * Y1sq * Y1sq) % p
    Z3 = (2 * Y1 * Z1) % p
    return (X3, Y3, Z3)


def _p256_jac_add(P1: Tuple[int, int, int], P2: Tuple[int, int, int]) -> Tuple[int, int, int]:
    X1, Y1, Z1 = P1
    X2, Y2, Z2 = P2
    if Z1 == 0:
        return P2
    if Z2 == 0:
        return P1
    p = _P256_P
    Z1sq = (Z1 * Z1) % p
    Z2sq = (Z2 * Z2) % p
    U1 = (X1 * Z2sq) % p
    U2 = (X2 * Z1sq) % p
    S1 = (Y1 * Z2 * Z2sq) % p
    S2 = (Y2 * Z1 * Z1sq) % p
    if U1 == U2:
        if S1 != S2:
            return (0, 1, 0)
        return _p256_jac_double(X1, Y1, Z1)
    H = (U2 - U1) % p
    R = (S2 - S1) % p
    Hsq = (H * H) % p
    Hcu = (H * Hsq) % p
    U1Hsq = (U1 * Hsq) % p
    X3 = (R * R - Hcu - 2 * U1Hsq) % p
    Y3 = (R * (U1Hsq - X3) - S1 * Hcu) % p
    Z3 = (H * Z1 * Z2) % p
    return (X3, Y3, Z3)


def _p256_from_jac(P: Tuple[int, int, int]) -> Point:
    X, Y, Z = P
    if Z == 0:
        return None
    p = _P256_P
    zinv = pow(Z, p - 2, p)
    zinv2 = (zinv * zinv) % p
    zinv3 = (zinv2 * zinv) % p
    return ((X * zinv2) % p, (Y * zinv3) % p)


def p256_scalar_mul(k: int, pt: Point = _P256_G) -> Point:
    k = k % _P256_N
    if k == 0 or pt is None:
        return None
    R = (0, 1, 0)
    Q = (pt[0], pt[1], 1)
    while k > 0:
        if k & 1:
            R = _p256_jac_add(R, Q)
        Q = _p256_jac_double(*Q)
        k >>= 1
    return _p256_from_jac(R)


def p256_point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    return _p256_from_jac(_p256_jac_add((p1[0], p1[1], 1), (p2[0], p2[1], 1)))


def p256_encode_pub(pub: Tuple[int, int]) -> bytes:
    return b"\x04" + pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big")


def p256_decode_pub(raw: bytes) -> Tuple[int, int]:
    if len(raw) != 65 or raw[0] != 0x04:
        raise ValueError("Invalid uncompressed P-256 public key")
    pt = (int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:65], "big"))
    if not _p256_is_on_curve(pt):
        raise ValueError("Point not on NIST P-256 curve")
    return pt


@dataclass
class P256KeyPair:
    private_int: int
    public_point: Tuple[int, int]

    @classmethod
    def generate(cls) -> "P256KeyPair":
        while True:
            d = int.from_bytes(secrets.token_bytes(32), "big")
            if 1 <= d < _P256_N:
                pub = p256_scalar_mul(d, _P256_G)
                assert pub is not None
                return cls(private_int=d, public_point=pub)

    @classmethod
    def from_seed(cls, seed: bytes) -> "P256KeyPair":
        ctr = 0
        while True:
            digest = hashlib.sha256(seed + struct.pack(">I", ctr)).digest()
            d = int.from_bytes(digest, "big") % _P256_N
            if 1 <= d < _P256_N:
                pub = p256_scalar_mul(d, _P256_G)
                assert pub is not None
                return cls(private_int=d, public_point=pub)
            ctr += 1

    @property
    def public_bytes(self) -> bytes:
        return p256_encode_pub(self.public_point)

    def ecdh_shared_secret(self, peer_pub_bytes: bytes) -> bytes:
        peer = p256_decode_pub(peer_pub_bytes)
        shared = p256_scalar_mul(self.private_int, peer)
        if shared is None:
            raise ValueError("ECDH produced point at infinity")
        return shared[0].to_bytes(32, "big")

    def sign(self, message: bytes) -> bytes:
        """Deterministic RFC 6979-inspired ECDSA-P256-SHA256 signature (64 bytes r||s)."""
        z = int.from_bytes(hashlib.sha256(message).digest(), "big")
        d_bytes = self.private_int.to_bytes(32, "big")
        ctr = 0
        while True:
            k_bytes = hmac.new(d_bytes, message + b"ecdsa-k" + struct.pack(">I", ctr), hashlib.sha256).digest()
            k = int.from_bytes(k_bytes, "big") % _P256_N
            ctr += 1
            if not (1 <= k < _P256_N):
                continue
            R = p256_scalar_mul(k, _P256_G)
            if R is None:
                continue
            r = R[0] % _P256_N
            if r == 0:
                continue
            k_inv = pow(k, _P256_N - 2, _P256_N)
            s = (k_inv * (z + r * self.private_int)) % _P256_N
            if s == 0:
                continue
            # Low-S normalization
            if s > _P256_N // 2:
                s = _P256_N - s
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    def zeroize(self) -> None:
        self.private_int = 0


def p256_verify(pub_bytes: bytes, message: bytes, sig: bytes) -> bool:
    """Verify 64-byte raw (r||s) ECDSA-P256-SHA256 signature."""
    if len(sig) != 64:
        return False
    try:
        Q = p256_decode_pub(pub_bytes)
    except ValueError:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if not (1 <= r < _P256_N and 1 <= s < _P256_N):
        return False
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, _P256_N - 2, _P256_N)
    u1 = (z * w) % _P256_N
    u2 = (r * w) % _P256_N
    P = p256_point_add(p256_scalar_mul(u1, _P256_G), p256_scalar_mul(u2, Q))
    if P is None:
        return False
    return (P[0] % _P256_N) == r


# =============================================================================
# Anti-Spoofing Proof Derivations (RFC 4226 HOTP, TOTP, Canary, Identicon, SAS)
# =============================================================================

def compute_rfc4226_hotp(key: bytes, counter: int, digits: int = 6, digest_name: str = "sha256") -> str:
    """RFC 4226 dynamic truncation HOTP bound strictly to monotonic counter."""
    if counter < 0:
        raise ValueError("HOTP counter must be non-negative")
    msg = struct.pack(">Q", counter)
    mac = hmac.new(key, msg, digest_name).digest()
    offset = mac[-1] & 0x0F
    code_int = (
        ((mac[offset] & 0x7F) << 24)
        | (mac[offset + 1] << 16)
        | (mac[offset + 2] << 8)
        | mac[offset + 3]
    )
    return f"{code_int % (10 ** digits):0{digits}d}"


def compute_rfc6238_totp(key: bytes, unix_ts: int, step: int = 30, digits: int = 6) -> str:
    """RFC 6238 TOTP (displayed alongside Epoch-HOTP; never sole anti-replay anchor)."""
    return compute_rfc4226_hotp(key, max(0, int(unix_ts) // step), digits=digits, digest_name="sha256")


def render_identicon_5x5(seed_bytes: bytes) -> List[str]:
    """Deterministic symmetric 5x5 geometric visual identicon."""
    bits = hashlib.sha256(b"identicon:" + seed_bytes).digest()
    rows: List[str] = []
    idx = 0
    for _r in range(5):
        half = []
        for _c in range(3):
            bit = (bits[idx // 8] >> (idx % 8)) & 1
            half.append("#" if bit else ".")
            idx += 1
        row = half + [half[1], half[0]]
        rows.append(" ".join(row))
    return rows


def derive_sas_words(seed_bytes: bytes) -> Tuple[str, str, str]:
    h = hashlib.sha256(b"sas-words:" + seed_bytes).digest()
    return (
        SAS_WORDLIST[h[0] % len(SAS_WORDLIST)],
        SAS_WORDLIST[h[1] % len(SAS_WORDLIST)],
        SAS_WORDLIST[h[2] % len(SAS_WORDLIST)],
    )


def seal_personal_canary(proof_seed: bytes, phrase: str) -> Dict[str, str]:
    """Encrypt user's personal canary phrase at enrollment using K_canary."""
    k_canary = hkdf_sha256(proof_seed, POLICY_REF_DEFAULT, b"sealed-canary", 32)
    nonce, ct, tag = aead_encrypt(k_canary, phrase.encode("utf-8"), aad=b"hearthboot-canary-v1")
    return {"nonce_hex": nonce.hex(), "ct_hex": ct.hex(), "tag_hex": tag.hex()}


def unseal_personal_canary(proof_seed: bytes, sealed_blob: Dict[str, str]) -> str:
    k_canary = hkdf_sha256(proof_seed, POLICY_REF_DEFAULT, b"sealed-canary", 32)
    pt = aead_decrypt(
        k_canary,
        bytes.fromhex(sealed_blob["nonce_hex"]),
        bytes.fromhex(sealed_blob["ct_hex"]),
        bytes.fromhex(sealed_blob["tag_hex"]),
        aad=b"hearthboot-canary-v1",
    )
    try:
        return pt.decode("utf-8")
    finally:
        explicit_zeroize(pt)


# =============================================================================
# Software TPM 2.0 Simulator & Policy Engine
# =============================================================================

class TPM2Error(Exception):
    """Base TPM 2.0 error."""


class TPM2PolicyFailError(TPM2Error):
    """Raised when TPM policy digest does not match object's authPolicy."""


class TPM2PolicyNVError(TPM2PolicyFailError):
    """Raised when TPM2_PolicyNV comparison fails (e.g. UKI downgrade)."""


class TPM2PolicyAuthorizeError(TPM2PolicyFailError):
    """Raised when TPM2_PolicyAuthorize signature or sub-policy check fails."""


class TPM2SessionSecurityError(TPM2Error):
    """Raised when mandatory TPMA_SESSION_ENCRYPT is missing."""


class TPM2SessionReplayError(TPM2SessionSecurityError):
    """Raised when a stale/replayed session caller nonce or consumed session is reused."""


@dataclass
class TPMBusFrame:
    direction: str  # "HOST->TPM" or "TPM->HOST"
    command: str
    encrypted: bool
    wire_bytes: bytes


class TPMBusTap:
    """Simulates a passive LPC/SPI logic-analyzer sniffing the discrete TPM bus."""

    def __init__(self) -> None:
        self.frames: List[TPMBusFrame] = []

    def record(self, direction: str, command: str, encrypted: bool, wire_bytes: bytes) -> None:
        self.frames.append(TPMBusFrame(direction, command, encrypted, wire_bytes))

    def contains_secret_plaintext(self, secret: bytes) -> bool:
        """Return True if any frame on the bus exposed `secret` in plaintext."""
        if not secret:
            return False
        return any(secret in f.wire_bytes for f in self.frames)

    def clear(self) -> None:
        self.frames.clear()


@dataclass
class TPM2PolicySession:
    session_handle: int
    session_type: str  # "POLICY" or "HMAC"
    encrypt_response: bool  # TPMA_SESSION_ENCRYPT
    session_key: bytes  # Shared symmetric session key derived via SRK ECDH
    policy_digest: bytes = field(default_factory=lambda: ZERO_PCR)
    active: bool = True
    nonce_caller: bytes = b""
    nonce_tpm: bytes = b""
    unseal_count: int = 0

    def zeroize(self) -> None:
        self.active = False
        self.session_key = b""


@dataclass
class _SealedObject:
    handle: int
    secret: bytes
    auth_policy: bytes
    user_with_auth: bool = False
    require_encrypted_session: bool = True


@dataclass
class _RestrictedKeyObject:
    handle: int
    keypair: P256KeyPair
    auth_policy: bytes
    restricted: bool = True


@dataclass
class _NVCounterObject:
    index: int
    value: int
    write_policy: Optional[bytes] = None  # None means owner/enrollment writeable


def compute_pcr_composite(pcrs_map: Dict[int, bytes], pcr_indices: Sequence[int]) -> bytes:
    """SHA-256 over concatenated SHA-256 PCR values in canonical sorted index order."""
    h = hashlib.sha256()
    for idx in sorted(set(pcr_indices)):
        h.update(pcrs_map[idx])
    return h.digest()


def _policy_extend_pcr(cur_digest: bytes, pcr_indices: Sequence[int], pcr_composite: bytes) -> bytes:
    sel_bytes = b",".join(str(i).encode("ascii") for i in sorted(set(pcr_indices)))
    return hashlib.sha256(cur_digest + b"TPM2_CC_PolicyPCR" + sel_bytes + pcr_composite).digest()


def _policy_extend_nv(cur_digest: bytes, nv_index: int, operand_b_u64: int, operation: str) -> bytes:
    args_hash = hashlib.sha256(
        struct.pack(">IQ", nv_index, operand_b_u64) + operation.encode("ascii")
    ).digest()
    return hashlib.sha256(cur_digest + b"TPM2_CC_PolicyNV" + args_hash).digest()


def _policy_authorize_digest(key_sign_pub: bytes, policy_ref: bytes) -> bytes:
    """TPM 2.0 Part 3 §23.16 PolicyAuthorize replaces policyDigest with H(0^32 || CC || keyName || ref)."""
    key_name = hashlib.sha256(key_sign_pub).digest()
    d1 = hashlib.sha256(ZERO_PCR + b"TPM2_CC_PolicyAuthorize" + key_name).digest()
    return hashlib.sha256(d1 + policy_ref).digest()


def compute_subpolicy_digest(
    pcr4_digest: bytes,
    pcr11_digest: bytes,
    uki_svn: int,
    nv_min_ver_index: int = NV_MIN_VER_INDEX,
) -> bytes:
    """Compute canonical per-release SubPolicy_V = PolicyPCR({4,11}) || PolicyNV(NV_MIN_VER <= UKI_SVN)."""
    d = ZERO_PCR
    comp = compute_pcr_composite({4: pcr4_digest, 11: pcr11_digest}, [4, 11])
    d = _policy_extend_pcr(d, [4, 11], comp)
    d = _policy_extend_nv(d, nv_min_ver_index, uki_svn, "UNSIGNED_LE")
    return d


def compute_guardian_policy_digest(
    policy_authority_pub: bytes,
    platform_pcrs: Dict[int, bytes],
    platform_pcr_indices: Sequence[int],
    policy_ref: bytes = POLICY_REF_DEFAULT,
) -> bytes:
    """
    Compute immutable root GuardianPolicy:
      PolicyAuthorize(authority_pub, policy_ref) -> PolicyPCR({0, 2, 7, 8, 9 [, 14]})
    Because PolicyAuthorize resets policyDigest to an invariant anchor derived only from
    authority_pub + policy_ref, chaining PolicyPCR({0,2,7,8,9[,14]}) immediately afterward
    binds BOTH the signed per-release SubPolicy_V (PCR 4/11 + NV_MIN_VER <= UKI_SVN)
    AND the enrolled platform PCRs without requiring re-enrollment on UKI upgrades!
    """
    d = _policy_authorize_digest(policy_authority_pub, policy_ref)
    comp = compute_pcr_composite(platform_pcrs, platform_pcr_indices)
    d = _policy_extend_pcr(d, platform_pcr_indices, comp)
    return d


class SoftwareTPM2:
    """
    Cryptographically faithful Software TPM 2.0 Simulator (SHA-256 PCR bank).
    """

    def __init__(self, bus_tap: Optional[TPMBusTap] = None) -> None:
        self.bus_tap = bus_tap if bus_tap is not None else TPMBusTap()
        self.pcrs: Dict[int, bytes] = {i: ZERO_PCR for i in range(24)}
        self.reset_count: int = 0
        self.srk: P256KeyPair = P256KeyPair.generate()
        self._sealed_objects: Dict[int, _SealedObject] = {}
        self._keys: Dict[int, _RestrictedKeyObject] = {}
        self._nv_counters: Dict[int, _NVCounterObject] = {}
        self._sessions: Dict[int, TPM2PolicySession] = {}
        self._next_session_handle: int = 0x03000001
        self._seen_caller_nonces: Set[bytes] = set()
        self._hmac_verify_keys: Dict[bytes, bytes] = {}  # Optional HMAC policy key registry

    # --- Startup & PCR Bank ---

    def startup_clear(self) -> None:
        """Simulates hardware cold reset (TPM2_Startup(CLEAR)): zeroes all 24 SHA-256 PCRs."""
        for i in range(24):
            self.pcrs[i] = ZERO_PCR
        self.reset_count += 1
        self._sessions.clear()
        self.bus_tap.record("HOST->TPM", "TPM2_Startup(CLEAR)", False, b"TPM2_Startup_CLEAR")

    def pcr_extend(self, pcr_index: int, digest: bytes) -> bytes:
        """SHA-256 PCR extend: PCR_new = SHA256(PCR_old || digest)."""
        if not (0 <= pcr_index < 24):
            raise ValueError(f"Invalid PCR index: {pcr_index}")
        if len(digest) != 32:
            raise ValueError("PCR extend requires 32-byte SHA-256 digest")
        new_val = hashlib.sha256(self.pcrs[pcr_index] + digest).digest()
        self.pcrs[pcr_index] = new_val
        self.bus_tap.record("HOST->TPM", f"TPM2_PCR_Extend({pcr_index})", False, struct.pack(">I", pcr_index) + digest)
        return new_val

    def pcr_read(self, pcr_indices: Sequence[int]) -> Dict[int, bytes]:
        return {i: self.pcrs[i] for i in sorted(set(pcr_indices))}

    def get_random(self, num_bytes: int) -> bytes:
        val = secrets.token_bytes(num_bytes)
        self.bus_tap.record("TPM->HOST", "TPM2_GetRandom", False, val)
        return val

    # --- Object & NV Provisioning ---

    def define_nv_counter(self, nv_index: int, initial_value: int = 0, write_policy: Optional[bytes] = None) -> None:
        if initial_value < 0:
            raise ValueError("NV counter cannot be negative")
        self._nv_counters[nv_index] = _NVCounterObject(index=nv_index, value=initial_value, write_policy=write_policy)

    def nv_read(self, nv_index: int) -> int:
        if nv_index not in self._nv_counters:
            raise TPM2Error(f"NV index 0x{nv_index:08x} not defined")
        val = self._nv_counters[nv_index].value
        self.bus_tap.record("TPM->HOST", f"TPM2_NV_Read(0x{nv_index:08x})", False, struct.pack(">Q", val))
        return val

    def nv_increment(self, nv_index: int, session: Optional[TPM2PolicySession] = None, owner_override: bool = False) -> int:
        if nv_index not in self._nv_counters:
            raise TPM2Error(f"NV index 0x{nv_index:08x} not defined")
        nv = self._nv_counters[nv_index]
        if nv.write_policy is not None and not owner_override:
            if session is None or not session.active:
                raise TPM2PolicyFailError(f"Policy session required to increment NV 0x{nv_index:08x}")
            if not hmac.compare_digest(session.policy_digest, nv.write_policy):
                raise TPM2PolicyFailError(f"NV 0x{nv_index:08x} write policy mismatch")
        nv.value += 1
        self.bus_tap.record("HOST->TPM", f"TPM2_NV_Increment(0x{nv_index:08x})", False, struct.pack(">IQ", nv_index, nv.value))
        return nv.value

    def seal_data(
        self,
        handle: int,
        secret: bytes,
        auth_policy: bytes,
        require_encrypted_session: bool = True,
    ) -> None:
        self._sealed_objects[handle] = _SealedObject(
            handle=handle,
            secret=bytes(secret),
            auth_policy=bytes(auth_policy),
            require_encrypted_session=bool(require_encrypted_session),
        )

    def create_restricted_ak(self, handle: int, auth_policy: bytes) -> bytes:
        kp = P256KeyPair.generate()
        self._keys[handle] = _RestrictedKeyObject(handle=handle, keypair=kp, auth_policy=bytes(auth_policy), restricted=True)
        return kp.public_bytes

    def get_public_key(self, handle: int) -> bytes:
        if handle == SRK_HANDLE:
            return self.srk.public_bytes
        if handle in self._keys:
            return self._keys[handle].keypair.public_bytes
        raise TPM2Error(f"Key handle 0x{handle:08x} not found")

    # --- SRK-Salted Parameter Encryption Session ---

    def start_auth_session(
        self,
        tpm_key_handle: int = SRK_HANDLE,
        session_type: str = "POLICY",
        encrypt_response: bool = True,
        nonce_caller: Optional[bytes] = None,
    ) -> Tuple[TPM2PolicySession, bytes]:
        """
        Establish an SRK-salted session using ephemeral P-256 ECDH:
        Host generates ephemeral keypair, sends pubkey + fresh nonce_caller to TPM (over bus),
        both sides compute shared secret with SRK and derive session_key via HKDF-SHA256.
        Replayed or weak (<16B) caller nonces are rejected fail-closed.
        """
        if tpm_key_handle != SRK_HANDLE:
            raise TPM2Error("Salted sessions must bind to SRK_HANDLE (0x81000001)")
        if nonce_caller is None:
            nonce_caller = secrets.token_bytes(32)
        else:
            nonce_caller = bytes(nonce_caller)
            if len(nonce_caller) < 16:
                raise TPM2SessionReplayError("TPM_SESSION_NONCE_WEAK: caller nonce must be >= 16 bytes")
        if nonce_caller in self._seen_caller_nonces:
            raise TPM2SessionReplayError("TPM_SESSION_NONCE_REPLAY_REJECTED: stale/replayed caller nonce rejected")
        if len(self._seen_caller_nonces) >= 4096:
            # Retain bounded anti-replay cache without unbounded RAM growth
            self._seen_caller_nonces.clear()
        self._seen_caller_nonces.add(nonce_caller)

        host_eph = P256KeyPair.generate()
        nonce_tpm = secrets.token_bytes(32)

        # Over the wire: only host_eph.public_bytes + nonces travel (never the shared secret!)
        self.bus_tap.record(
            "HOST->TPM",
            "TPM2_StartAuthSession",
            False,
            host_eph.public_bytes + nonce_caller,
        )
        self.bus_tap.record("TPM->HOST", "TPM2_StartAuthSession_Resp", False, nonce_tpm)

        # TPM side computes ECDH(srk_priv, host_eph_pub)
        shared_tpm = self.srk.ecdh_shared_secret(host_eph.public_bytes)
        # Host side computes ECDH(host_eph_priv, srk_pub)
        shared_host = host_eph.ecdh_shared_secret(self.srk.public_bytes)
        assert hmac.compare_digest(shared_tpm, shared_host)
        host_eph.zeroize()

        session_key = hkdf_sha256(
            shared_tpm,
            salt=nonce_caller + nonce_tpm,
            info=b"TPM2-SRK-Salted-Session-v1",
            length=32,
        )
        handle = self._next_session_handle
        self._next_session_handle += 1
        sess = TPM2PolicySession(
            session_handle=handle,
            session_type=session_type,
            encrypt_response=encrypt_response,
            session_key=session_key,
            policy_digest=ZERO_PCR,
            active=True,
            nonce_caller=nonce_caller,
            nonce_tpm=nonce_tpm,
        )
        self._sessions[handle] = sess
        return sess, session_key

    def flush_session(self, session: TPM2PolicySession) -> None:
        self._sessions.pop(session.session_handle, None)
        session.zeroize()

    # --- TPM 2.0 Policy Commands ---

    def policy_pcr(
        self,
        session: TPM2PolicySession,
        pcr_indices: Sequence[int],
        expected_digest: Optional[bytes] = None,
    ) -> bytes:
        if not session.active:
            raise TPM2PolicyFailError("Inactive policy session")
        actual_composite = compute_pcr_composite(self.pcrs, pcr_indices)
        if expected_digest is not None and not hmac.compare_digest(actual_composite, expected_digest):
            raise TPM2PolicyFailError(
                f"TPM2_PolicyPCR mismatch on PCRs {sorted(set(pcr_indices))}: "
                f"actual={actual_composite.hex()[:16]}.. expected={expected_digest.hex()[:16]}.."
            )
        session.policy_digest = _policy_extend_pcr(session.policy_digest, pcr_indices, actual_composite)
        return session.policy_digest

    def policy_nv(
        self,
        session: TPM2PolicySession,
        nv_index: int,
        operand_b_u64: int,
        operation: str = "UNSIGNED_LE",
    ) -> bytes:
        """
        TPM 2.0 Part 3 §23.11: checks NV_contents <op> operandB.
        For anti-rollback: operation='UNSIGNED_LE' verifies NV_MIN_VER <= UKI_SVN.
        """
        if not session.active:
            raise TPM2PolicyFailError("Inactive policy session")
        if nv_index not in self._nv_counters:
            raise TPM2PolicyNVError(f"NV index 0x{nv_index:08x} undefined")
        nv_val = self._nv_counters[nv_index].value
        ok = False
        if operation == "UNSIGNED_LE":
            ok = nv_val <= operand_b_u64
        elif operation == "UNSIGNED_GE":
            ok = nv_val >= operand_b_u64
        elif operation == "EQ":
            ok = nv_val == operand_b_u64
        else:
            raise ValueError(f"Unsupported PolicyNV op: {operation}")

        if not ok:
            raise TPM2PolicyNVError(
                f"TPM2_PolicyNV failed on 0x{nv_index:08x}: NV({nv_val}) {operation} operand({operand_b_u64}) is False"
            )
        session.policy_digest = _policy_extend_nv(session.policy_digest, nv_index, operand_b_u64, operation)
        return session.policy_digest

    def policy_authorize(
        self,
        session: TPM2PolicySession,
        approved_policy: bytes,
        policy_ref: bytes,
        key_sign_pub: bytes,
        signature: bytes,
        alg: str = "ECDSA-P256-SHA256",
        hmac_key: Optional[bytes] = None,
    ) -> bytes:
        """
        TPM 2.0 Part 3 §23.16 PolicyAuthorize:
        Verifies signature over SHA256(approved_policy || policy_ref), confirms
        session.policy_digest == approved_policy, and replaces session.policy_digest
        with the invariant authorized policy anchor.
        """
        if not session.active:
            raise TPM2PolicyAuthorizeError("Inactive policy session")
        if not hmac.compare_digest(session.policy_digest, approved_policy):
            raise TPM2PolicyAuthorizeError("Current session policyDigest != approvedPolicy")

        msg = hashlib.sha256(approved_policy + policy_ref).digest()
        sig_ok = False
        if alg == "ECDSA-P256-SHA256":
            sig_ok = p256_verify(key_sign_pub, msg, signature)
        elif alg == "HMAC-SHA256" and hmac_key is not None:
            expected = hmac.new(hmac_key, msg, hashlib.sha256).digest()
            sig_ok = hmac.compare_digest(expected, signature)
        else:
            raise TPM2PolicyAuthorizeError(f"Unsupported PolicyAuthorize algorithm: {alg}")

        if not sig_ok:
            raise TPM2PolicyAuthorizeError("PolicyAuthorize signature verification failed")

        session.policy_digest = _policy_authorize_digest(key_sign_pub, policy_ref)
        return session.policy_digest

    # --- Privileged Commands (Unseal & Quote) ---

    def unseal(
        self,
        handle: int,
        session: TPM2PolicySession,
        require_encrypted: bool = True,
    ) -> Dict[str, Any]:
        """
        TPM2_Unseal with mandatory SRK-salted TPMA_SESSION_ENCRYPT bus encryption.
        Returns encrypted envelope (caller decrypts using host-held session_key).
        """
        if handle not in self._sealed_objects:
            raise TPM2Error(f"Sealed handle 0x{handle:08x} not found")
        if not session.active:
            raise TPM2PolicyFailError("Session inactive")
        if session.unseal_count > 0:
            raise TPM2SessionReplayError("TPM_SESSION_NONCE_REPLAY_REJECTED: session unseal replay denied")

        obj = self._sealed_objects[handle]
        if (require_encrypted or obj.require_encrypted_session) and not session.encrypt_response:
            raise TPM2SessionSecurityError(
                "TPM_UNENCRYPTED_UNSEAL_REJECTED: TPMA_SESSION_ENCRYPT is mandatory at TPM object policy level"
            )

        if not hmac.compare_digest(session.policy_digest, obj.auth_policy):
            raise TPM2PolicyFailError(
                f"TPM2_Unseal policy mismatch for handle 0x{handle:08x}"
            )
        session.unseal_count += 1

        if session.encrypt_response:
            nonce, ct, tag = aead_encrypt(
                session.session_key,
                obj.secret,
                aad=struct.pack(">II", handle, session.session_handle),
            )
            # Only ciphertext + nonce + tag cross the LPC/SPI bus!
            self.bus_tap.record("TPM->HOST", f"TPM2_Unseal(0x{handle:08x})", True, nonce + ct + tag)
            return {
                "encrypted": True,
                "handle": handle,
                "session_handle": session.session_handle,
                "nonce": nonce,
                "ciphertext": ct,
                "tag": tag,
            }
        else:
            self.bus_tap.record("TPM->HOST", f"TPM2_Unseal(0x{handle:08x})", False, obj.secret)
            return {"encrypted": False, "handle": handle, "plaintext": obj.secret}

    def quote(
        self,
        ak_handle: int,
        session: TPM2PolicySession,
        qualifying_data: bytes,
        pcr_indices: Sequence[int],
    ) -> Dict[str, Any]:
        """TPM2_Quote signed by restricted Guardian AK, gated by authPolicy."""
        if ak_handle not in self._keys:
            raise TPM2Error(f"AK handle 0x{ak_handle:08x} not found")
        if not session.active:
            raise TPM2PolicyFailError("Session inactive")
        ak = self._keys[ak_handle]
        if not hmac.compare_digest(session.policy_digest, ak.auth_policy):
            raise TPM2PolicyFailError(f"TPM2_Quote policy mismatch for AK 0x{ak_handle:08x}")

        indices = sorted(set(pcr_indices))
        pcr_comp = compute_pcr_composite(self.pcrs, indices)
        attest_struct = {
            "magic": f"0x{TPM2_GENERATED_VALUE:08x}",
            "type": f"0x{TPM2_ST_ATTEST_QUOTE:04x}",
            "ak_pub_sha256": hashlib.sha256(ak.keypair.public_bytes).hexdigest(),
            "qualifying_data_hex": qualifying_data.hex(),
            "reset_count": self.reset_count,
            "pcr_indices": indices,
            "pcr_digest_hex": pcr_comp.hex(),
        }
        attest_bytes = canonical_json_bytes(attest_struct)
        sig = ak.keypair.sign(attest_bytes)
        self.bus_tap.record("TPM->HOST", f"TPM2_Quote(0x{ak_handle:08x})", False, attest_bytes + sig)
        return {
            "attest": attest_struct,
            "attest_bytes_hex": attest_bytes.hex(),
            "signature_hex": sig.hex(),
            "ak_pub_hex": ak.keypair.public_bytes.hex(),
        }

    @staticmethod
    def verify_quote(quote_bundle: Dict[str, Any], expected_ak_pub: bytes, expected_qualifying_data: bytes) -> bool:
        try:
            attest_bytes = bytes.fromhex(quote_bundle["attest_bytes_hex"])
            sig = bytes.fromhex(quote_bundle["signature_hex"])
            if not p256_verify(expected_ak_pub, attest_bytes, sig):
                return False
            attest = json.loads(attest_bytes.decode("utf-8"))
            if attest.get("magic") != f"0x{TPM2_GENERATED_VALUE:08x}":
                return False
            if attest.get("qualifying_data_hex") != expected_qualifying_data.hex():
                return False
            return True
        except Exception:
            return False


# =============================================================================
# UEFI Secure Boot & Guardian UKI Model (Profiles A & B + BootNext Quirk)
# =============================================================================

@dataclass
class GuardianUKI:
    slot: str  # "a" or "b"
    svn: int
    osrel: str
    cmdline: str
    linux_blob: bytes
    initrd_blob: bytes
    uname: str
    sbat: str
    pcrpkey_bytes: bytes
    pcrsig_json: bytes
    authenticode_sig: bytes
    signer_pub_bytes: bytes

    def authenticode_digest(self) -> bytes:
        h = hashlib.sha256()
        h.update(self.osrel.encode("utf-8"))
        h.update(self.cmdline.encode("utf-8"))
        h.update(self.linux_blob)
        h.update(self.initrd_blob)
        h.update(self.uname.encode("utf-8"))
        h.update(self.sbat.encode("utf-8"))
        h.update(self.pcrpkey_bytes)
        return h.digest()

    def expected_pcr11_phase0(self) -> bytes:
        """Exact PCR 11 measurement performed by systemd-stub / HearthBoot stub."""
        pcr11 = ZERO_PCR
        sections = [
            b".linux:" + hashlib.sha256(self.linux_blob).digest(),
            b".osrel:" + hashlib.sha256(self.osrel.encode("utf-8")).digest(),
            b".cmdline:" + hashlib.sha256(self.cmdline.encode("utf-8")).digest(),
            b".initrd:" + hashlib.sha256(self.initrd_blob).digest(),
            b".uname:" + hashlib.sha256(self.uname.encode("utf-8")).digest(),
            b".sbat:" + hashlib.sha256(self.sbat.encode("utf-8")).digest(),
        ]
        for sec in sections:
            pcr11 = hashlib.sha256(pcr11 + hashlib.sha256(sec).digest()).digest()
        return pcr11


def build_signed_uki(
    slot: str,
    svn: int,
    signer_key: P256KeyPair,
    policy_authority_key: P256KeyPair,
    profile: str = "A",
    shim_digest: Optional[bytes] = None,
    cmdline: Optional[str] = None,
    linux_blob: Optional[bytes] = None,
    initrd_blob: Optional[bytes] = None,
    uname: str = "6.12.10-hearthboot",
    sbat: str = "sbat,1,SBAT Version,sbat,1\nhearthboot,1,HearthAV,hearthboot,1.0,https://hearthav.local\n",
) -> GuardianUKI:
    """Build an Authenticode + .pcrsig signed Guardian UKI."""
    if cmdline is None:
        cmdline = (
            "ro quiet lockdown=confidentiality oops=panic panic=5 "
            "rd.lvm=0 rd.md=0 rd.dm=0 rd.luks=0 noresume noswap "
            "init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 "
            "intel_iommu=on amd_iommu=on iommu.strict=1 mitigations=auto"
        )
    if linux_blob is None:
        linux_blob = f"HEARTHBOOT_MONOLITHIC_KERNEL_SVN_{svn}".encode("utf-8")
    if initrd_blob is None:
        initrd_blob = f"HEARTHBOOT_GUARDIAN_INITRD_SVN_{svn}".encode("utf-8")
    osrel = f'NAME="HearthBoot Guardian"\nVERSION_ID="1.0"\nUKI_SVN={svn}\n'

    temp_uki = GuardianUKI(
        slot=slot,
        svn=svn,
        osrel=osrel,
        cmdline=cmdline,
        linux_blob=linux_blob,
        initrd_blob=initrd_blob,
        uname=uname,
        sbat=sbat,
        pcrpkey_bytes=policy_authority_key.public_bytes,
        pcrsig_json=b"",
        authenticode_sig=b"",
        signer_pub_bytes=signer_key.public_bytes,
    )
    auth_dig = temp_uki.authenticode_digest()
    auth_sig = signer_key.sign(auth_dig)

    # Expected PCR 4: Profile A = extend(0, auth_dig); Profile B = extend(extend(0, shim_digest), auth_dig)
    pcr4 = ZERO_PCR
    if profile.upper() == "B":
        s_dig = shim_digest if shim_digest is not None else hashlib.sha256(b"shimx64.efi-signed-v1").digest()
        pcr4 = hashlib.sha256(pcr4 + s_dig).digest()
    pcr4 = hashlib.sha256(pcr4 + auth_dig).digest()

    pcr11 = temp_uki.expected_pcr11_phase0()
    subpolicy = compute_subpolicy_digest(pcr4, pcr11, svn, NV_MIN_VER_INDEX)
    auth_msg = hashlib.sha256(subpolicy + POLICY_REF_DEFAULT).digest()
    pcrsig_sig = policy_authority_key.sign(auth_msg)

    pcrsig_payload = canonical_json_bytes({
        "schema": "hearthboot-pcrsig-v1",
        "uki_svn": svn,
        "profile": profile.upper(),
        "alg": "ECDSA-P256-SHA256",
        "policy_ref": POLICY_REF_DEFAULT.decode("ascii"),
        "expected_pcr4_hex": pcr4.hex(),
        "expected_pcr11_hex": pcr11.hex(),
        "approved_subpolicy_hex": subpolicy.hex(),
        "signature_hex": pcrsig_sig.hex(),
    })

    temp_uki.pcrsig_json = pcrsig_payload
    temp_uki.authenticode_sig = auth_sig
    return temp_uki


class SecureBootError(Exception):
    """Raised when UEFI Secure Boot or stub verification fails."""


class UEFIFirmware:
    """
    Simulated UEFI 2.7+ Firmware with Secure Boot Profiles A & B, BootNext quirk
    simulation, and hardware-faithful TPM 2.0 PCR measurements.
    """

    def __init__(
        self,
        tpm: SoftwareTPM2,
        profile: str = "A",
        firmware_image: bytes = b"UEFI-CRTM-DXE-v2.7.1",
        oprom_image: bytes = b"PCIe-GPU-OpROM-v1.0",
        db_pubkeys: Optional[List[bytes]] = None,
        dbx_digests: Optional[Set[bytes]] = None,
        mok_pubkeys: Optional[List[bytes]] = None,
        shim_image: bytes = b"shimx64.efi-signed-v1",
        secure_boot_enabled: bool = True,
        non_clearing_bootnext_quirk: bool = False,
    ) -> None:
        self.tpm = tpm
        self.profile = profile.upper()
        self.firmware_image = firmware_image
        self.oprom_image = oprom_image
        self.db_pubkeys: List[bytes] = list(db_pubkeys or [])
        self.dbx_digests: Set[bytes] = set(dbx_digests or set())
        self.mok_pubkeys: List[bytes] = list(mok_pubkeys or [])
        self.shim_image = shim_image
        self.shim_digest = hashlib.sha256(shim_image).digest()
        self.secure_boot_enabled = secure_boot_enabled
        self.non_clearing_bootnext_quirk = non_clearing_bootnext_quirk

        # UEFI NVRAM boot variables
        self.boot_order: List[str] = ["0001", "0002"]  # 0001 = Normal Linux OS, 0002 = HearthBoot Guardian
        self.boot_entries: Dict[str, str] = {
            "0001": r"\EFI\ubuntu\shimx64.efi",
            "0002": r"\EFI\HearthBoot\hearthboot-a.efi",
        }
        self.boot_next: Optional[str] = None
        self.uefi_wdt_seconds: int = 0
        self.hardware_rtc_unix: int = 1797574400  # 2026-12-18

    def arm_boot_next(self, boot_id: str = "0002") -> None:
        if boot_id not in self.boot_entries:
            raise ValueError(f"Unknown UEFI Boot entry: {boot_id}")
        self.boot_next = boot_id

    def clear_boot_next(self) -> bool:
        existed = self.boot_next is not None
        self.boot_next = None
        return existed

    def _measure_platform_early(self) -> None:
        """Measure PCR 0 (firmware), PCR 2 (OpROMs), PCR 7 (Secure Boot state)."""
        self.tpm.pcr_extend(0, hashlib.sha256(self.firmware_image).digest())
        self.tpm.pcr_extend(2, hashlib.sha256(self.oprom_image).digest())

        sb_state = canonical_json_bytes({
            "secure_boot": 1 if self.secure_boot_enabled else 0,
            "profile": self.profile,
            "db": sorted(k.hex() for k in self.db_pubkeys),
            "dbx": sorted(d.hex() for d in self.dbx_digests),
        })
        self.tpm.pcr_extend(7, hashlib.sha256(sb_state).digest())

    def _verify_uki_secure_boot(self, uki: GuardianUKI) -> None:
        if not self.secure_boot_enabled:
            raise SecureBootError("UEFI Secure Boot is disabled; refusing Guardian boot")
        auth_dig = uki.authenticode_digest()
        if auth_dig in self.dbx_digests:
            raise SecureBootError("UKI Authenticode digest is revoked in dbx")

        if self.profile == "A":
            if uki.signer_pub_bytes not in self.db_pubkeys:
                raise SecureBootError("Profile A: UKI signer not enrolled in custom db")
            if not p256_verify(uki.signer_pub_bytes, auth_dig, uki.authenticode_sig):
                raise SecureBootError("Profile A: UKI Authenticode signature invalid")
        elif self.profile == "B":
            if uki.signer_pub_bytes not in self.mok_pubkeys:
                raise SecureBootError("Profile B: UKI signer not enrolled in MokList")
            if not p256_verify(uki.signer_pub_bytes, auth_dig, uki.authenticode_sig):
                raise SecureBootError("Profile B: UKI Authenticode signature invalid")
        else:
            raise SecureBootError(f"Unknown Secure Boot profile: {self.profile}")

    def cold_boot_normal_os(self, grub_cmdline: str = "root=/dev/nvme0n1p2 quiet") -> Dict[str, Any]:
        """Simulates normal Linux OS boot (via GRUB -> kernel + external initrd)."""
        self.tpm.startup_clear()
        if not self.non_clearing_bootnext_quirk:
            self.boot_next = None
        self._measure_platform_early()
        self.tpm.pcr_extend(4, hashlib.sha256(b"grubx64.efi").digest())
        self.tpm.pcr_extend(8, hashlib.sha256(grub_cmdline.encode("utf-8")).digest())
        self.tpm.pcr_extend(9, hashlib.sha256(b"external-distro-initrd.img").digest())
        if self.profile == "B":
            mok_state = canonical_json_bytes({"mok_list": sorted(k.hex() for k in self.mok_pubkeys), "mok_sb_state": 1})
            self.tpm.pcr_extend(14, hashlib.sha256(mok_state).digest())
        return {"booted_target": self.boot_order[0], "mode": "normal_os", "boot_next": self.boot_next}

    def cold_boot_guardian_uki(
        self,
        uki: GuardianUKI,
        external_load_options: Optional[str] = None,
        disable_stub_bootnext_clear: bool = False,
        expected_slot: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Simulates ACPI/EFI cold reset into Guardian UKI:
          1. TPM2_Startup(CLEAR)
          2. Firmware consumes BootNext (unless non_clearing_bootnext_quirk=True)
          3. Arms Tier-1 UEFI Boot Services WDT (60s)
          4. Measures PCR 0, 2, 7; verifies Secure Boot (Profile A or B)
          5. Measures PCR 4 (and PCR 14 for Profile B); leaves PCR 8 & 9 all-zero
          6. UKI stub rejects external LoadOptions under Secure Boot
          7. UKI stub defensively clears BootNext (<5 ms) before ExitBootServices()
          8. UKI stub measures UKI sections into PCR 11
        """
        t0 = time.monotonic()
        self.tpm.startup_clear()

        if not self.non_clearing_bootnext_quirk:
            self.boot_next = None

        # Tier-1 UEFI Boot Services Watchdog
        self.uefi_wdt_seconds = 60

        self._measure_platform_early()
        self._verify_uki_secure_boot(uki)

        auth_dig = uki.authenticode_digest()
        if self.profile == "B":
            self.tpm.pcr_extend(4, self.shim_digest)
            mok_state = canonical_json_bytes({"mok_list": sorted(k.hex() for k in self.mok_pubkeys), "mok_sb_state": 1})
            self.tpm.pcr_extend(14, hashlib.sha256(mok_state).digest())
        self.tpm.pcr_extend(4, auth_dig)

        # UKI Stub: hard-reject ANY external LoadOptions (immutable .cmdline invariant!)
        if external_load_options is not None and external_load_options.strip():
            raise SecureBootError("UKI_LOAD_OPTIONS_REJECTED: External UEFI LoadOptions forbidden for immutable Guardian UKI")

        # UKI Stub: enforce A/B slot consistency (blocks silent A/B slot swaps)
        if expected_slot is not None and uki.slot.lower() != expected_slot.lower():
            raise SecureBootError(
                f"UKI_AB_SLOT_SWAP_REJECTED: Expected ESP slot '{expected_slot.lower()}' but UKI declares slot '{uki.slot.lower()}'"
            )

        # UKI Stub: enforce immutable .cmdline contains zero forbidden debug/shell tokens
        for tok in uki.cmdline.split():
            for forb in FORBIDDEN_CMDLINE_PREFIXES:
                if tok == forb or (forb.endswith("=") and tok.startswith(forb)):
                    raise SecureBootError(f"UKI_CMDLINE_FORBIDDEN_TOKEN: Forbidden kernel parameter '{tok}' in UKI .cmdline")

        # UKI Stub: defensive BootNext clear BEFORE ExitBootServices()
        stub_cleared = False
        if not disable_stub_bootnext_clear:
            stub_cleared = self.clear_boot_next()

        # UKI Stub: measure UKI PE sections into PCR 11
        sections = [
            b".linux:" + hashlib.sha256(uki.linux_blob).digest(),
            b".osrel:" + hashlib.sha256(uki.osrel.encode("utf-8")).digest(),
            b".cmdline:" + hashlib.sha256(uki.cmdline.encode("utf-8")).digest(),
            b".initrd:" + hashlib.sha256(uki.initrd_blob).digest(),
            b".uname:" + hashlib.sha256(uki.uname.encode("utf-8")).digest(),
            b".sbat:" + hashlib.sha256(uki.sbat.encode("utf-8")).digest(),
        ]
        for sec in sections:
            self.tpm.pcr_extend(11, hashlib.sha256(sec).digest())

        stub_ms = (time.monotonic() - t0) * 1000.0
        return {
            "booted_target": "guardian_uki",
            "profile": self.profile,
            "uki_svn": uki.svn,
            "uefi_wdt_armed_s": self.uefi_wdt_seconds,
            "stub_cleared_bootnext": stub_cleared,
            "boot_next_after_stub": self.boot_next,
            "stub_latency_ms": round(stub_ms, 3),
        }

    def simulate_kexec_pivot(self, uki: GuardianUKI) -> Dict[str, Any]:
        """
        Simulates a compromised live OS invoking kexec into a real Guardian UKI
        WITHOUT a hardware cold reset: TPM2_Startup(CLEAR) NEVER runs, so PCR 4, 8, 9
        still contain the live OS's measurements!
        """
        sections = [
            b".linux:" + hashlib.sha256(uki.linux_blob).digest(),
            b".osrel:" + hashlib.sha256(uki.osrel.encode("utf-8")).digest(),
            b".cmdline:" + hashlib.sha256(uki.cmdline.encode("utf-8")).digest(),
            b".initrd:" + hashlib.sha256(uki.initrd_blob).digest(),
            b".uname:" + hashlib.sha256(uki.uname.encode("utf-8")).digest(),
            b".sbat:" + hashlib.sha256(uki.sbat.encode("utf-8")).digest(),
        ]
        for sec in sections:
            self.tpm.pcr_extend(11, hashlib.sha256(sec).digest())
        return {"booted_target": "kexec_hijack", "tpm_reset": False}


# =============================================================================
# 3-Tier Zero-Brick Watchdog Controller
# =============================================================================

@dataclass
class WatchdogEvent:
    tier: str
    reason: str
    elapsed_s: float
    reset_triggered: bool
    next_boot_target: str


class ZeroBrickWatchdogController:
    """
    Implements HearthBoot's 3-Tier Zero-Brick Watchdog Architecture (§1.3):
      - Tier 1: UEFI Boot Services WDT (60s)
      - Tier 2: Linux HW WDT (/dev/watchdog0, iTCO_wdt/sp5100_tco/wdat_wdt, 90s, NOWAYOUT)
                fed ONLY when forward progress counter strictly advances!
      - Tier 3: Global CLOCK_BOOTTIME ceiling (900s unattended; paused in interactive prompt)
    """

    def __init__(
        self,
        firmware: UEFIFirmware,
        hw_wdt_available: bool = True,
        hw_wdt_driver: str = "iTCO_wdt",
        tier1_timeout_s: float = 60.0,
        tier2_timeout_s: float = 90.0,
        tier3_timeout_s: float = 900.0,
    ) -> None:
        self.firmware = firmware
        self.hw_wdt_available = hw_wdt_available
        self.hw_wdt_driver = hw_wdt_driver if hw_wdt_available else "none"
        self.tier1_timeout_s = tier1_timeout_s
        self.tier2_timeout_s = tier2_timeout_s
        self.tier3_timeout_s = tier3_timeout_s

        self.boot_time_s: float = 0.0
        self.last_progress_counter: int = 0
        self.last_hw_pet_s: float = 0.0
        self.interactive_paused: bool = False
        self.unattended_elapsed_s: float = 0.0
        self.tier2_armed: bool = False
        self.warnings: List[str] = []
        self.events: List[WatchdogEvent] = []

    def arm_tier2_hw_wdt(self) -> Dict[str, Any]:
        self.tier2_armed = True
        self.last_hw_pet_s = self.boot_time_s
        if not self.hw_wdt_available:
            self.warnings.append("wdt_unavailable")
            return {
                "hw_wdt_available": False,
                "fallback": "panic=5+oops=panic+CLOCK_BOOTTIME+nmi_watchdog",
                "warning": "wdt_unavailable",
            }
        return {
            "hw_wdt_available": True,
            "driver": self.hw_wdt_driver,
            "timeout_s": self.tier2_timeout_s,
            "nowayout": True,
        }

    def report_progress(self, progress_counter: int) -> bool:
        """Feed Tier-2 HW WDT ONLY if progress_counter strictly advanced."""
        if progress_counter > self.last_progress_counter:
            self.last_progress_counter = progress_counter
            self.last_hw_pet_s = self.boot_time_s
            return True
        return False

    def advance_clock(self, delta_s: float, progress_counter: Optional[int] = None) -> Optional[WatchdogEvent]:
        """Advance simulated CLOCK_BOOTTIME and evaluate Tier 2 & Tier 3 ceilings."""
        if delta_s < 0:
            raise ValueError("CLOCK_BOOTTIME is monotonic")
        self.boot_time_s += delta_s
        if not self.interactive_paused:
            self.unattended_elapsed_s += delta_s

        if progress_counter is not None:
            self.report_progress(progress_counter)

        # Tier 2: HW WDT starvation (deadlock / hang)
        since_pet = self.boot_time_s - self.last_hw_pet_s
        if self.tier2_armed and since_pet >= self.tier2_timeout_s and not self.interactive_paused:
            next_target = self.firmware.boot_next or self.firmware.boot_order[0]
            self.firmware.cold_boot_normal_os()
            ev = WatchdogEvent(
                tier="TIER2_HW_WDT" if self.hw_wdt_available else "TIER2_SOFT_PANIC_FALLBACK",
                reason=f"Supervisor/worker deadlock: no forward progress for {since_pet:.1f}s (>= {self.tier2_timeout_s:.1f}s)",
                elapsed_s=round(since_pet, 3),
                reset_triggered=True,
                next_boot_target=next_target,
            )
            self.events.append(ev)
            return ev

        # Tier 3: Global CLOCK_BOOTTIME wall-clock ceiling
        if not self.interactive_paused and self.unattended_elapsed_s >= self.tier3_timeout_s:
            next_target = self.firmware.boot_next or self.firmware.boot_order[0]
            self.firmware.cold_boot_normal_os()
            ev = WatchdogEvent(
                tier="TIER3_CLOCK_BOOTTIME",
                reason=f"INCOMPLETE_GAP: global wall-clock ceiling {self.tier3_timeout_s:.1f}s reached",
                elapsed_s=round(self.unattended_elapsed_s, 3),
                reset_triggered=True,
                next_boot_target=next_target,
            )
            self.events.append(ev)
            return ev

        return None


# =============================================================================
# HearthBoot Enrollment & Pre-OS Supervisor State Machine
# =============================================================================

@dataclass
class EnrollmentState:
    profile: str
    platform_pcr_indices: Tuple[int, ...]
    enrolled_platform_pcrs: Dict[int, bytes]
    guardian_policy_digest: bytes
    policy_authority_pub: bytes
    guardian_ak_pub: bytes
    sealed_canary_blob: Dict[str, str]
    # Phone/Paper-card user copy of K_hotp (provisioned locally once at enrollment via QR/paper)
    user_k_hotp: bytes
    user_k_totp: bytes
    initial_min_ver: int
    last_observed_rtc_unix: int = 0


def enroll_hearthboot(
    tpm: SoftwareTPM2,
    firmware: UEFIFirmware,
    policy_authority_key: P256KeyPair,
    initial_uki: GuardianUKI,
    personal_canary_phrase: str = "copper-owl-lantern",
) -> EnrollmentState:
    """
    Performs local zero-cloud HearthBoot enrollment:
      1. Boots initial Guardian UKI to capture exact platform PCRs {0,2,7,8,9[,14]}.
      2. Computes immutable GuardianPolicy root digest.
      3. Provisions NV_MIN_VER = initial_uki.svn and NV_SCAN_EPOCH = 0.
      4. Generates 256-bit ProofSeed inside TPM, seals to GuardianPolicy, seals personal canary.
      5. Creates restricted Guardian AK bound to GuardianPolicy.
    """
    firmware.cold_boot_guardian_uki(initial_uki)
    platform_indices = (0, 2, 7, 8, 9, 14) if firmware.profile == "B" else (0, 2, 7, 8, 9)
    enrolled_pcrs = tpm.pcr_read(platform_indices)

    guardian_policy = compute_guardian_policy_digest(
        policy_authority_pub=policy_authority_key.public_bytes,
        platform_pcrs=enrolled_pcrs,
        platform_pcr_indices=platform_indices,
        policy_ref=POLICY_REF_DEFAULT,
    )

    tpm.define_nv_counter(NV_MIN_VER_INDEX, initial_value=initial_uki.svn, write_policy=guardian_policy)
    tpm.define_nv_counter(NV_SCAN_EPOCH_INDEX, initial_value=0, write_policy=guardian_policy)

    proof_seed = bytearray(tpm.get_random(32))
    try:
        tpm.seal_data(PROOF_SEED_HANDLE, bytes(proof_seed), guardian_policy)
        ak_pub = tpm.create_restricted_ak(GUARDIAN_AK_HANDLE, guardian_policy)
        sealed_canary = seal_personal_canary(bytes(proof_seed), personal_canary_phrase)
        user_k_hotp = hkdf_sha256(bytes(proof_seed), POLICY_REF_DEFAULT, b"epoch-hotp", 32)
        user_k_totp = hkdf_sha256(bytes(proof_seed), POLICY_REF_DEFAULT, b"rtc-totp", 32)
    finally:
        explicit_zeroize(proof_seed)

    return EnrollmentState(
        profile=firmware.profile,
        platform_pcr_indices=platform_indices,
        enrolled_platform_pcrs=enrolled_pcrs,
        guardian_policy_digest=guardian_policy,
        policy_authority_pub=policy_authority_key.public_bytes,
        guardian_ak_pub=ak_pub,
        sealed_canary_blob=sealed_canary,
        user_k_hotp=user_k_hotp,
        user_k_totp=user_k_totp,
        initial_min_ver=initial_uki.svn,
        last_observed_rtc_unix=int(firmware.hardware_rtc_unix),
    )


class HearthBootSupervisor:
    """
    HearthBoot Pre-OS Supervisor State Machine:
      Phase 0 (Pre-Disk-Touch) -> PCR 11 Hardware Latch -> Phase 1 (Disk Inspect) -> Phase 2 (Finalize).
    """

    def __init__(
        self,
        tpm: SoftwareTPM2,
        firmware: UEFIFirmware,
        enrollment: EnrollmentState,
        watchdog: Optional[ZeroBrickWatchdogController] = None,
    ) -> None:
        self.tpm = tpm
        self.firmware = firmware
        self.enrollment = enrollment
        self.watchdog = watchdog or ZeroBrickWatchdogController(firmware)
        self.phase: str = "INIT"
        self._tpm_closed: bool = False
        self._ephemeral_key: Optional[P256KeyPair] = None
        self._phase0_quote: Optional[Dict[str, Any]] = None
        self._epoch: Optional[int] = None
        self._boot_nonce: Optional[bytes] = None
        self.proof_seed_zeroized: bool = False

    def _check_platform_firmware_drift(self) -> Optional[Dict[str, Any]]:
        """
        Fail-closed check for unexpected PCR 0 / 2 / 7 (and PCR 14 on Profile B) drift.
        Emits TPM_FIRMWARE_PCR_DRIFT_ESCALATE with external-hardware escalation banner.
        """
        drifted: List[Dict[str, Any]] = []
        check_pcrs = [0, 2, 7] + ([14] if self.enrollment.profile == "B" else [])
        current = self.tpm.pcr_read(check_pcrs)
        for idx in check_pcrs:
            expected = self.enrollment.enrolled_platform_pcrs.get(idx)
            actual = current[idx]
            if expected is not None and not hmac.compare_digest(actual, expected):
                drifted.append({
                    "pcr": idx,
                    "expected_hex": expected.hex(),
                    "actual_hex": actual.hex(),
                })
        if drifted:
            banner = (
                "======================================================================\n"
                "  [CRITICAL] TPM_FIRMWARE_PCR_DRIFT_ESCALATE\n"
                "  Platform firmware / OpROM / Secure Boot PCRs changed unexpectedly!\n"
                "  DO NOT ENTER YOUR LUKS PASSPHRASE ON THIS MACHINE.\n"
                "  Power off immediately and inspect using external write-protected\n"
                "  recovery media on SEPARATE TRUSTED HARDWARE.\n"
                "======================================================================"
            )
            return {
                "status": "ESCALATE",
                "code": "TPM_FIRMWARE_PCR_DRIFT_ESCALATE",
                "drifted_pcrs": drifted,
                "escalation_banner": banner,
                "luks_prompt_allowed": False,
                "silent_bypass": False,
            }
        return None

    def _build_pcrsig_escalation_response(self, reason: str) -> Dict[str, Any]:
        banner = (
            "======================================================================\n"
            "  [CRITICAL] TPM_PCRSIG_CORRUPT_FAIL_CLOSED\n"
            "  Guardian UKI .pcrsig policy authorization failed cryptographic check!\n"
            "  DO NOT ENTER YOUR LUKS PASSPHRASE ON THIS MACHINE.\n"
            "  Power off immediately and inspect using external write-protected\n"
            "  recovery media on SEPARATE TRUSTED HARDWARE.\n"
            "======================================================================"
        )
        return {
            "status": "DENIED",
            "code": "PCRSIG_CORRUPT_OR_INVALID",
            "summary": reason,
            "escalation_banner": banner,
            "luks_prompt_allowed": False,
            "silent_bypass": False,
        }

    def _parse_and_validate_pcrsig(self, uki: GuardianUKI) -> Dict[str, Any]:
        try:
            doc = json.loads(uki.pcrsig_json.decode("utf-8"))
        except Exception as exc:
            raise TPM2PolicyAuthorizeError(f"PCRSIG_CORRUPT_OR_INVALID: JSON parse failed ({exc})") from exc
        if not isinstance(doc, dict) or doc.get("schema") != "hearthboot-pcrsig-v1":
            raise TPM2PolicyAuthorizeError("PCRSIG_CORRUPT_OR_INVALID: invalid schema")
        required = ("uki_svn", "expected_pcr4_hex", "expected_pcr11_hex", "approved_subpolicy_hex", "signature_hex", "policy_ref")
        for k in required:
            if k not in doc:
                raise TPM2PolicyAuthorizeError(f"PCRSIG_CORRUPT_OR_INVALID: missing field {k}")
        if int(doc["uki_svn"]) != uki.svn:
            raise TPM2PolicyAuthorizeError("PCRSIG_CORRUPT_OR_INVALID: UKI SVN mismatch")
        return doc

    def run_phase0(
        self,
        uki: GuardianUKI,
        require_encrypted_unseal: bool = True,
        upgrade_nv_min_ver: bool = False,
    ) -> Dict[str, Any]:
        """
        Execute Guardian Phase 0 (strictly before reading any target disk byte):
          1. Defensive Phase-0 BootNext clear (second layer after stub clear).
          2. Arm Tier-2 HW watchdog.
          3. Check PCR 0/2/7 firmware drift -> fail-closed escalation if drifted.
          4. Parse & validate .pcrsig; open SRK-salted encrypted policy session.
          5. Evaluate PolicyPCR({4,11}) -> PolicyNV(NV_MIN_VER <= UKI_SVN) ->
             PolicyAuthorize -> PolicyPCR({0,2,7,8,9[,14]}).
          6. Unseal ProofSeed (encrypted on bus!), increment NV_SCAN_EPOCH,
             derive Epoch-HOTP + RTC-TOTP + Sealed Canary + Identicon + SAS,
             and IMMEDIATELY zeroize ProofSeed.
          7. Generate ephemeral session keypair + boot_nonce + TPM2_Quote(GuardianAK).
          8. Execute IRREVERSIBLE Phase-0 PCR 11 Hardware Latch & close TPM handle.
        """
        t0 = time.monotonic()
        self.phase = "PHASE0_STARTING"

        # 1. Phase-0 defensive BootNext clear
        phase0_cleared_bootnext = self.firmware.clear_boot_next()

        # 2. Arm Tier-2 HW WDT
        wdt_info = self.watchdog.arm_tier2_hw_wdt()

        # 3. Check PCR 0/2/7 firmware drift (NEVER silently bypass!)
        drift = self._check_platform_firmware_drift()
        if drift is not None:
            self.phase = "ESCALATED_FIRMWARE_DRIFT"
            return drift

        # 4. Validate PCR 8 == 0 and PCR 9 == 0 (anti-GRUB / anti-kexec fast check)
        pcr89 = self.tpm.pcr_read([8, 9])
        if pcr89[8] != ZERO_PCR or pcr89[9] != ZERO_PCR:
            self.phase = "PHASE0_FAILED"
            return {
                "status": "DENIED",
                "code": "TPM_PCR89_NONZERO_KEXEC_OR_GRUB",
                "summary": "PCR 8/9 non-zero: refusing unseal (possible kexec hijack or GRUB intermediary)",
                "luks_prompt_allowed": False,
            }

        # 5. Parse .pcrsig
        try:
            pcrsig = self._parse_and_validate_pcrsig(uki)
        except TPM2PolicyAuthorizeError as exc:
            self.phase = "PHASE0_FAILED"
            return self._build_pcrsig_escalation_response(str(exc))

        # 6. Start SRK-salted policy session & satisfy GuardianPolicy
        session, host_session_key = self.tpm.start_auth_session(
            tpm_key_handle=SRK_HANDLE,
            session_type="POLICY",
            encrypt_response=require_encrypted_unseal,
        )
        proof_seed_buf = bytearray()
        try:
            exp_pcr4 = bytes.fromhex(pcrsig["expected_pcr4_hex"])
            exp_pcr11 = bytes.fromhex(pcrsig["expected_pcr11_hex"])
            approved_sub = bytes.fromhex(pcrsig["approved_subpolicy_hex"])
            pcrsig_sig = bytes.fromhex(pcrsig["signature_hex"])
            policy_ref = pcrsig["policy_ref"].encode("ascii")

            # Verify SubPolicy_V: PolicyPCR({4,11}) + PolicyNV(NV_MIN_VER <= UKI_SVN)
            exp_comp_4_11 = compute_pcr_composite({4: exp_pcr4, 11: exp_pcr11}, [4, 11])
            self.tpm.policy_pcr(session, [4, 11], expected_digest=exp_comp_4_11)
            self.tpm.policy_nv(session, NV_MIN_VER_INDEX, uki.svn, operation="UNSIGNED_LE")

            # PolicyAuthorize collapses SubPolicy_V to invariant authority anchor
            self.tpm.policy_authorize(
                session=session,
                approved_policy=approved_sub,
                policy_ref=policy_ref,
                key_sign_pub=self.enrollment.policy_authority_pub,
                signature=pcrsig_sig,
                alg="ECDSA-P256-SHA256",
            )

            # Bind enrolled platform PCRs {0, 2, 7, 8, 9 [, 14]}
            platform_comp = compute_pcr_composite(
                self.enrollment.enrolled_platform_pcrs,
                self.enrollment.platform_pcr_indices,
            )
            self.tpm.policy_pcr(session, self.enrollment.platform_pcr_indices, expected_digest=platform_comp)

            # 7. Salted Encrypted Unseal of ProofSeed
            unseal_env = self.tpm.unseal(PROOF_SEED_HANDLE, session, require_encrypted=True)
            proof_seed_buf = aead_decrypt(
                host_session_key,
                unseal_env["nonce"],
                unseal_env["ciphertext"],
                unseal_env["tag"],
                aad=struct.pack(">II", PROOF_SEED_HANDLE, session.session_handle),
            )

            # 8. Optional atomic anti-rollback ratchet on verified UKI upgrade
            if upgrade_nv_min_ver:
                while self.tpm.nv_read(NV_MIN_VER_INDEX) < uki.svn:
                    self.tpm.nv_increment(NV_MIN_VER_INDEX, session=session)

            # 9. Increment hardware monotonic NV_SCAN_EPOCH
            epoch = self.tpm.nv_increment(NV_SCAN_EPOCH_INDEX, session=session)
            self._epoch = epoch

            # 10. Derive all local user anti-spoofing proofs from ProofSeed
            k_hotp = hkdf_sha256(bytes(proof_seed_buf), POLICY_REF_DEFAULT, b"epoch-hotp", 32)
            k_totp = hkdf_sha256(bytes(proof_seed_buf), POLICY_REF_DEFAULT, b"rtc-totp", 32)
            epoch_hotp = compute_rfc4226_hotp(k_hotp, counter=epoch, digits=6)
            rtc_totp = compute_rfc6238_totp(k_totp, unix_ts=self.firmware.hardware_rtc_unix, digits=6)
            personal_canary = unseal_personal_canary(bytes(proof_seed_buf), self.enrollment.sealed_canary_blob)

            boot_nonce = bytes(a ^ b for a, b in zip(self.tpm.get_random(32), secrets.token_bytes(32)))
            self._boot_nonce = boot_nonce
            sas_seed = hkdf_sha256(bytes(proof_seed_buf), struct.pack(">Q", epoch) + boot_nonce, b"sas-identicon", 32)
            identicon = render_identicon_5x5(sas_seed)
            sas_words = derive_sas_words(sas_seed)

            # 11. Immediately zeroize ProofSeed BEFORE Phase 1 / LUKS prompt!
            explicit_zeroize(proof_seed_buf)
            self.proof_seed_zeroized = True

            # 12. Generate ephemeral session keypair & hardware TPM2_Quote(GuardianAK)
            self._ephemeral_key = P256KeyPair.generate()
            qualifying_data = hashlib.sha256(
                b"HearthBoot-Session-v1"
                + struct.pack(">Q", epoch)
                + boot_nonce
                + self._ephemeral_key.public_bytes
            ).digest()
            quote_bundle = self.tpm.quote(
                ak_handle=GUARDIAN_AK_HANDLE,
                session=session,
                qualifying_data=qualifying_data,
                pcr_indices=list(self.enrollment.platform_pcr_indices) + [4, 11],
            )
            self._phase0_quote = quote_bundle

        except TPM2PolicyNVError as exc:
            if proof_seed_buf:
                explicit_zeroize(proof_seed_buf)
            self.phase = "PHASE0_FAILED"
            return {
                "status": "DENIED",
                "code": "TPM_ANTI_ROLLBACK_NV_MIN_VER_VIOLATION",
                "summary": str(exc),
                "nv_min_ver": self.tpm.nv_read(NV_MIN_VER_INDEX),
                "uki_svn": uki.svn,
                "luks_prompt_allowed": False,
            }
        except TPM2PolicyAuthorizeError as exc:
            if proof_seed_buf:
                explicit_zeroize(proof_seed_buf)
            self.phase = "PHASE0_FAILED"
            return self._build_pcrsig_escalation_response(str(exc))
        except (TPM2PolicyFailError, TPM2SessionSecurityError, TPM2Error, ValueError) as exc:
            if proof_seed_buf:
                explicit_zeroize(proof_seed_buf)
            self.phase = "PHASE0_FAILED"
            return {
                "status": "DENIED",
                "code": "TPM_PHASE0_ATTESTATION_DENIED",
                "summary": str(exc),
                "luks_prompt_allowed": False,
            }
        finally:
            self.tpm.flush_session(session)

        # 13. IRREVERSIBLE PHASE-0 PCR 11 HARDWARE LATCH (BEFORE TOUCHING ANY DISK BYTE!)
        pcr11_post_latch = self.tpm.pcr_extend(11, PHASE0_LATCH_DIGEST)
        self._tpm_closed = True
        self.phase = "PHASE1_DISK_INSPECT_LATCHED"

        # Explicit RTC rollback telemetry (non-blocking: monotonic NV_SCAN_EPOCH HOTP defeats replay!)
        current_rtc = int(self.firmware.hardware_rtc_unix)
        prior_rtc = int(self.enrollment.last_observed_rtc_unix)
        rtc_regression_detected = prior_rtc > 0 and current_rtc < prior_rtc
        if current_rtc > prior_rtc:
            self.enrollment.last_observed_rtc_unix = current_rtc

        latency_ms = (time.monotonic() - t0) * 1000.0
        return {
            "status": "ATTESTED_AND_LATCHED",
            "phase": self.phase,
            "profile": self.enrollment.profile,
            "uki_svn": uki.svn,
            "nv_min_ver": self.tpm.nv_read(NV_MIN_VER_INDEX),
            "scan_epoch": epoch,
            "epoch_hotp": epoch_hotp,
            "rtc_totp": rtc_totp,
            "hardware_rtc_unix": current_rtc,
            "prior_observed_rtc_unix": prior_rtc,
            "rtc_regression_detected": rtc_regression_detected,
            "personal_canary": personal_canary,
            "identicon_5x5": identicon,
            "sas_words": list(sas_words),
            "boot_nonce_hex": boot_nonce.hex(),
            "ephemeral_pub_hex": self._ephemeral_key.public_bytes.hex(),
            "phase0_quote": quote_bundle,
            "pcr11_post_latch_hex": pcr11_post_latch.hex(),
            "proof_seed_zeroized": self.proof_seed_zeroized,
            "phase0_cleared_bootnext": phase0_cleared_bootnext,
            "boot_next_current": self.firmware.boot_next,
            "watchdog": wdt_info,
            "phase0_latency_ms": round(latency_ms, 3),
            "luks_prompt_allowed": True,
        }

    def finalize_phase2(self, report_payload: Dict[str, Any], verdict: str) -> Dict[str, Any]:
        """
        Phase 2: sign canonical report with ephemeral key, attach Phase-0 TPM2_Quote,
        zeroize ephemeral private key, and enforce Critical Verdict Hold policy.
        """
        if self.phase != "PHASE1_DISK_INSPECT_LATCHED" or self._ephemeral_key is None:
            raise RuntimeError("Phase 2 requires completed Phase 0 latch")
        assert self._epoch is not None and self._boot_nonce is not None and self._phase0_quote is not None

        report_hash = hashlib.sha256(canonical_json_bytes(report_payload)).digest()
        sign_msg = report_hash + struct.pack(">Q", self._epoch) + self._boot_nonce + verdict.encode("ascii")
        sig = self._ephemeral_key.sign(sign_msg)
        eph_pub = self._ephemeral_key.public_bytes
        self._ephemeral_key.zeroize()
        self._ephemeral_key = None
        self.phase = "PHASE2_FINALIZED"

        hold_required = verdict in ("CRITICAL_COMPROMISE", "HIGH_RISK")
        return {
            "schema": "hearthboot-phase2-bundle-v1",
            "scan_epoch": self._epoch,
            "boot_nonce_hex": self._boot_nonce.hex(),
            "verdict": verdict,
            "report_sha256": report_hash.hex(),
            "ephemeral_pub_hex": eph_pub.hex(),
            "ephemeral_sig_hex": sig.hex(),
            "phase0_quote": self._phase0_quote,
            "critical_verdict_hold": hold_required,
            "next_action": "HOLD_CONSOLE_WAIT_USER" if hold_required else "COLD_RESET_TO_NORMAL_OS",
        }

    @staticmethod
    def verify_phase2_bundle(bundle: Dict[str, Any], report_payload: Dict[str, Any], guardian_ak_pub: bytes) -> bool:
        """Offline/live verifier for a Phase-2 signed HearthBoot bundle."""
        try:
            report_hash = hashlib.sha256(canonical_json_bytes(report_payload)).digest()
            if report_hash.hex() != bundle["report_sha256"]:
                return False
            epoch = int(bundle["scan_epoch"])
            boot_nonce = bytes.fromhex(bundle["boot_nonce_hex"])
            eph_pub = bytes.fromhex(bundle["ephemeral_pub_hex"])
            eph_sig = bytes.fromhex(bundle["ephemeral_sig_hex"])
            verdict = str(bundle["verdict"])

            # 1. Verify Phase-0 hardware TPM2_Quote bound to (epoch, boot_nonce, eph_pub)
            expected_qd = hashlib.sha256(
                b"HearthBoot-Session-v1" + struct.pack(">Q", epoch) + boot_nonce + eph_pub
            ).digest()
            if not SoftwareTPM2.verify_quote(bundle["phase0_quote"], guardian_ak_pub, expected_qd):
                return False

            # 2. Verify ephemeral signature over report_hash || epoch || boot_nonce || verdict
            sign_msg = report_hash + struct.pack(">Q", epoch) + boot_nonce + verdict.encode("ascii")
            return p256_verify(eph_pub, sign_msg, eph_sig)
        except Exception:
            return False


# =============================================================================
# Guardian UKI Hardening & hearth-recovery Policy Verifier (H-01 / H-02 / H-03)
# =============================================================================

REQUIRED_KERNEL_DISABLED: Tuple[str, ...] = (
    "CONFIG_EXT4_FS",
    "CONFIG_EXT2_FS",
    "CONFIG_EXT3_FS",
    "CONFIG_VFAT_FS",
    "CONFIG_FAT_FS",
    "CONFIG_BTRFS_FS",
    "CONFIG_XFS_FS",
    "CONFIG_NTFS3_FS",
    "CONFIG_FUSE_FS",
    "CONFIG_MODULES",
    "CONFIG_NET",
    "CONFIG_KEXEC",
    "CONFIG_KEXEC_FILE",
    "CONFIG_HIBERNATION",
    "CONFIG_SWAP",
    "CONFIG_DEVMEM",
    "CONFIG_BPF_SYSCALL",
    "CONFIG_IO_URING",
)

REQUIRED_KERNEL_ENABLED: Tuple[str, ...] = (
    "CONFIG_TCG_TPM",
    "CONFIG_WATCHDOG",
    "CONFIG_WATCHDOG_NOWAYOUT",
    "CONFIG_SECURITY_LANDLOCK",
    "CONFIG_SECCOMP_FILTER",
    "CONFIG_SECURITY_LOCKDOWN_LSM",
)

REQUIRED_CMDLINE_TOKENS: Tuple[str, ...] = (
    "ro",
    "lockdown=confidentiality",
    "oops=panic",
    "panic=5",
    "rd.lvm=0",
    "rd.md=0",
    "rd.dm=0",
    "rd.luks=0",
    "noresume",
    "noswap",
    "init_on_alloc=1",
    "init_on_free=1",
    "iommu.strict=1",
)

FORBIDDEN_CMDLINE_PREFIXES: Tuple[str, ...] = (
    "init=",
    "rdinit=",
    "rd.break",
    "rd.break=",
    "rd.shell",
    "break=",
    "emergency",
    "rescue",
    "systemd.unit=emergency.target",
    "systemd.unit=rescue.target",
    "hearth.safemode=1",
    "avfw.safemode=1",
    "lockdown=none",
    "nokaslr",
    "module.sig_enforce=0",
    "apparmor=0",
    "selinux=0",
    "systemd.debug-shell=1",
    "single",
)


class HearthBootUKIVerifier:
    """
    Validates Guardian UKI kernel `.config` / build manifests against mandatory
    hardening invariants AND audits `hearth-recovery.service` + `main.rs` (H-01/H-02/H-03).
    """

    @staticmethod
    def parse_kconfig(config_text: str) -> Dict[str, str]:
        """Parse Linux kernel .config lines (`CONFIG_X=y/n/m` and `# CONFIG_X is not set`)."""
        cfg: Dict[str, str] = {}
        for raw_line in config_text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            m_not = re.match(r"^#\s*(CONFIG_[A-Z0-9_]+)\s+is not set$", line)
            if m_not:
                cfg[m_not.group(1)] = "n"
                continue
            if line.startswith("#"):
                continue
            if "=" in line:
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip()
        return cfg

    @classmethod
    def verify_uki_manifest(cls, manifest: Dict[str, Any]) -> Dict[str, Any]:
        """
        Validate a Guardian UKI build manifest:
          - `kconfig_text` or `kconfig` dict
          - `cmdline` string
          - `ab_slots`: dict with `active_slot`, `standby_slot`, `uki_svn`, `prev_svn`
          - `sections`: list/set of PE sections (`.osrel`, `.cmdline`, `.linux`, `.initrd`, `.uname`, `.sbat`, `.pcrpkey`, `.pcrsig`)
        """
        violations: List[Dict[str, Any]] = []

        # 1. Kernel config invariants
        if "kconfig" in manifest and isinstance(manifest["kconfig"], dict):
            kcfg = {str(k): str(v) for k, v in manifest["kconfig"].items()}
        else:
            kcfg = cls.parse_kconfig(str(manifest.get("kconfig_text", "")))

        for sym in REQUIRED_KERNEL_DISABLED:
            val = kcfg.get(sym)
            if val != "n":
                violations.append({
                    "code": "UKI_KCONFIG_MUST_BE_DISABLED",
                    "severity": "CRITICAL_COMPROMISE" if sym in ("CONFIG_EXT4_FS", "CONFIG_VFAT_FS", "CONFIG_MODULES", "CONFIG_NET", "CONFIG_KEXEC") else "HIGH_RISK",
                    "symbol": sym,
                    "expected": "n",
                    "actual": val if val is not None else "MISSING",
                })

        for sym in REQUIRED_KERNEL_ENABLED:
            val = kcfg.get(sym)
            if val != "y":
                violations.append({
                    "code": "UKI_KCONFIG_MUST_BE_ENABLED",
                    "severity": "HIGH_RISK",
                    "symbol": sym,
                    "expected": "y",
                    "actual": val if val is not None else "MISSING",
                })

        # 2. Immutable .cmdline invariants
        cmdline = str(manifest.get("cmdline", ""))
        tokens = cmdline.split()
        token_set = set(tokens)
        for req in REQUIRED_CMDLINE_TOKENS:
            if req not in token_set:
                violations.append({
                    "code": "UKI_CMDLINE_MISSING_HARDENING",
                    "severity": "HIGH_RISK",
                    "token": req,
                })
        for tok in tokens:
            for forb in FORBIDDEN_CMDLINE_PREFIXES:
                if tok == forb or (forb.endswith("=") and tok.startswith(forb)):
                    violations.append({
                        "code": "UKI_CMDLINE_FORBIDDEN_TOKEN",
                        "severity": "CRITICAL_COMPROMISE",
                        "token": tok,
                    })

        # 3. Required UAPI UKI PE/COFF sections
        required_sections = {".osrel", ".cmdline", ".linux", ".initrd", ".uname", ".sbat", ".pcrpkey", ".pcrsig"}
        present_sections = set(manifest.get("sections", []))
        missing_secs = sorted(required_sections - present_sections)
        if missing_secs:
            violations.append({
                "code": "UKI_MISSING_PE_SECTIONS",
                "severity": "HIGH_RISK",
                "missing_sections": missing_secs,
            })

        # 4. A/B ESP Slot layout & monotonic SVN
        ab = manifest.get("ab_slots", {})
        if isinstance(ab, dict):
            active_path = str(ab.get("active_path", "")).replace("/", "\\")
            standby_path = str(ab.get("standby_path", "")).replace("/", "\\")
            valid_paths = {r"\EFI\HearthBoot\hearthboot-a.efi", r"\EFI\HearthBoot\hearthboot-b.efi"}
            if active_path not in valid_paths or standby_path not in valid_paths or active_path == standby_path:
                violations.append({
                    "code": "UKI_INVALID_AB_SLOT_LAYOUT",
                    "severity": "HIGH_RISK",
                    "active_path": active_path,
                    "standby_path": standby_path,
                })
            svn = int(ab.get("uki_svn", 0))
            min_svn = int(ab.get("nv_min_ver", 1))
            if svn < min_svn or svn < 1:
                violations.append({
                    "code": "UKI_SVN_ROLLBACK_IN_MANIFEST",
                    "severity": "CRITICAL_COMPROMISE",
                    "uki_svn": svn,
                    "nv_min_ver": min_svn,
                })
        else:
            violations.append({"code": "UKI_MISSING_AB_SLOTS", "severity": "HIGH_RISK"})

        return {
            "compliant": len(violations) == 0,
            "violation_count": len(violations),
            "violations": violations,
        }

    @classmethod
    def audit_hearth_recovery_sources(
        cls,
        service_path: Optional[str] = None,
        main_rs_path: Optional[str] = None,
        service_text: Optional[str] = None,
        main_rs_text: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Audits `HearthAV/core/system/hearth-recovery.service` and
        `HearthAV/core/bins/hearth-recovery/src/main.rs` for audit defects H-01, H-02, H-03,
        and generates a concrete verified patch specification.
        """
        if service_text is None and service_path is not None:
            service_text = Path(service_path).read_text(encoding="utf-8")
        if main_rs_text is None and main_rs_path is not None:
            main_rs_text = Path(main_rs_path).read_text(encoding="utf-8")

        findings: List[Dict[str, Any]] = []

        # H-01: ConditionPathExists=/etc/hearthd/firewall bypasses managed-mode failsafe
        if service_text is not None:
            has_cond = bool(re.search(r"^\s*ConditionPathExists\s*=\s*/etc/hearthd/firewall\s*$", service_text, re.M))
            if has_cond:
                findings.append({
                    "id": "H-01",
                    "code": "HEARTH_RECOVERY_CONDITION_BYPASS",
                    "severity": "CRITICAL_COMPROMISE",
                    "file": service_path or "hearth-recovery.service",
                    "summary": (
                        "ConditionPathExists=/etc/hearthd/firewall causes systemd to skip "
                        "hearth-recovery.service entirely if /etc/hearthd/firewall is deleted "
                        "offline, bypassing managed-mode failsafe enforcement in main.rs."
                    ),
                    "remediation": (
                        "Remove ConditionPathExists=/etc/hearthd/firewall from [Unit] so "
                        "hearth-recovery always starts and decides fail-closed based on "
                        "/etc/hearthd/managed, managed_boot_enabled(), and /etc/hearthd/firewall."
                    ),
                })

        # H-02: symlink_metadata -> read_to_string TOCTOU on /etc/hearthd/firewall
        if main_rs_text is not None:
            has_sym_meta = 'symlink_metadata("/etc/hearthd/firewall")' in main_rs_text
            has_path_read = 'read_to_string("/etc/hearthd/firewall")' in main_rs_text
            has_nofollow_fd = ("O_NOFOLLOW" in main_rs_text) and ("take(" in main_rs_text or "Read::take" in main_rs_text)
            if has_sym_meta and has_path_read and not has_nofollow_fd:
                findings.append({
                    "id": "H-02",
                    "code": "HEARTH_RECOVERY_FIREWALL_TOCTOU",
                    "severity": "HIGH_RISK",
                    "file": main_rs_path or "hearth-recovery/src/main.rs",
                    "summary": (
                        "Validates /etc/hearthd/firewall via symlink_metadata() and then "
                        "reopens by path string via read_to_string() without O_NOFOLLOW FD "
                        "pinning, fstat() re-verification, or bounded take(4097) read."
                    ),
                    "remediation": (
                        "Open /etc/hearthd/firewall once with OpenOptions::custom_flags(O_NOFOLLOW | O_CLOEXEC), "
                        "validate file.metadata() (uid==0, mode&0o022==0, is_file(), len<=4096) on the open FD, "
                        "and read with file.take(4097) enforcing <= 4096 bytes."
                    ),
                })

            # H-03: Unverified /proc/cmdline PROC_SUPER_MAGIC
            if 'read_to_string("/proc/cmdline")' in main_rs_text and "PROC_SUPER_MAGIC" not in main_rs_text:
                findings.append({
                    "id": "H-03",
                    "code": "HEARTH_RECOVERY_UNVERIFIED_PROC_CMDLINE",
                    "severity": "MEDIUM_SUSPICIOUS",
                    "file": main_rs_path or "hearth-recovery/src/main.rs",
                    "summary": (
                        "Reads /proc/cmdline without verifying PROC_SUPER_MAGIC; bootloader "
                        "cmdline tampering can also inject hearth.safemode=1 unless Pillar A "
                        "boot-chain verification protects bootloader configs."
                    ),
                })

        patch_spec = {
            "H-01_hearth_recovery_service_diff": (
                "--- a/HearthAV/core/system/hearth-recovery.service\n"
                "+++ b/HearthAV/core/system/hearth-recovery.service\n"
                "@@ -1,6 +1,6 @@\n"
                " [Unit]\n"
                " Description=HearthAV recovery of last confirmed firewall\n"
                " After=local-fs.target\n"
                "-ConditionPathExists=/etc/hearthd/firewall\n"
                "+ConditionPathExists=|/etc/hearthd/managed\n"
                "+ConditionPathExists=|/etc/hearthd/firewall\n"
                "+# Or omit ConditionPathExists entirely so managed_boot_enabled() always runs fail-closed.\n"
            ),
            "H-01_recommended_strict_unit_rule": (
                "Remove ConditionPathExists=/etc/hearthd/firewall unconditionally so systemd "
                "always invokes /usr/lib/hearthav-core/hearth-recovery even if both /etc/hearthd/firewall "
                "and /etc/hearthd/managed were deleted while managed_boot_enabled() links persist."
            ),
            "H-02_main_rs_pinned_open_spec": (
                "use std::fs::OpenOptions;\n"
                "use std::io::Read;\n"
                "use std::os::unix::fs::OpenOptionsExt;\n"
                "let file = match OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(\"/etc/hearthd/firewall\") {\n"
                "    Ok(f) => f,\n"
                "    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),\n"
                "    Err(e) => return Err(e.into()),\n"
                "};\n"
                "let config = file.metadata()?;\n"
                "if config.uid() != 0 || config.mode() & 0o022 != 0 || !config.is_file() || config.len() > 4096 {\n"
                "    return Err(\"unsafe recovery configuration\".into());\n"
                "}\n"
                "let mut content = String::new();\n"
                "file.take(4097).read_to_string(&mut content)?;\n"
                "if content.len() > 4096 { return Err(\"unsafe recovery configuration\".into()); }\n"
            ),
        }

        return {
            "audit_pass": len([f for f in findings if f["id"] in ("H-01", "H-02")]) == 0,
            "finding_count": len(findings),
            "findings": findings,
            "patch_specification": patch_spec,
        }


# =============================================================================
# CLI Entry Point
# =============================================================================

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthBoot Pillar A (H1) TPM 2.0 Protocol & UKI / hearth-recovery Verifier"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_hr = sub.add_parser("audit-hearth-recovery", help="Audit hearth-recovery.service and main.rs for H-01/H-02/H-03")
    p_hr.add_argument("--service", required=True, help="Path to hearth-recovery.service")
    p_hr.add_argument("--main-rs", required=True, help="Path to hearth-recovery/src/main.rs")

    p_uki = sub.add_parser("verify-uki", help="Verify a Guardian UKI JSON manifest")
    p_uki.add_argument("--manifest", required=True, help="Path to UKI JSON manifest")

    args = parser.parse_args(argv)
    if args.cmd == "audit-hearth-recovery":
        res = HearthBootUKIVerifier.audit_hearth_recovery_sources(
            service_path=args.service, main_rs_path=args.main_rs
        )
        print(strict_json_dumps(res))
        return 0 if res["audit_pass"] else 1
    elif args.cmd == "verify-uki":
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        res = HearthBootUKIVerifier.verify_uki_manifest(manifest)
        print(strict_json_dumps(res))
        return 0 if res["compliant"] else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
