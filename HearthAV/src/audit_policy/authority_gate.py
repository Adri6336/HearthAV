# SPDX-License-Identifier: GPL-2.0-only
"""Physical-touch hardware authority gate (FIDO2 OpenSSH SSHSIG + local-console Polkit fallback).

Pure Layer-1 stdlib leaf with zero imports from other HearthAV runtime modules,
zero background polling (0 Hz idle), and zero external Python dependencies.
Provides domain-separated, boot-bound, CLOCK_BOOTTIME-expiring challenge verification
for `sk-ssh-ed25519@openssh.com` hardware security keys with strict RFC 8032 Ed25519
signature verification, mandatory User Presence (UP) / optional User Verification (UV),
atomic monotonic signature counter enforcement, single-use nonce consumption, on-demand
HID FIDO Usage Page (0xF1D0) probing, and fail-closed non-cached local-console Polkit
fallback when no hardware key is enrolled.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager, suppress
from dataclasses import dataclass
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Mapping

CHALLENGE_PREFIX = "hearth-authority-v1"
SSHSIG_NAMESPACE = "hearthav-authority-v1"
SSHSIG_HASH_ALG = "sha512"
SK_ED25519_KEY_TYPE = "sk-ssh-ed25519@openssh.com"
FIDO_FLAG_UP = 0x01
FIDO_FLAG_UV = 0x04
FIDO_HID_USAGE_PAGE = b"\x06\xd0\xf1"

MAX_TTL_SECONDS = 120
MAX_TTL_NS = MAX_TTL_SECONDS * 1_000_000_000
MAX_SSHSIG_BYTES = 8192
MAX_STATE_BYTES = 65536
MAX_CONSUMED_NONCES = 512

AUTHORITY_CONFIG_NAME = "authority.json"
AUTHORITY_STATE_NAME = "authority-state.json"
AUTHORITY_SENTINEL_NAME = "authority.enrolled"
AUTHORITY_LOCK_NAME = "authority.lock"
SYSTEM_AUTHORITY_PUB_PATH = Path("/etc/hearthd/authority.sk.pub")
LEGACY_SYSTEM_AUTHORITY_PUB_PATH = Path("/etc/hearthd/authority.pub")
POLKIT_POLICY_PATH = Path("/usr/share/polkit-1/actions/org.hearthav.authority.policy")
PKCHECK_PATH = Path("/usr/bin/pkcheck")
_BOOT_ID_PATH = Path("/proc/sys/kernel/random/boot_id")
_SYSTEMD_SESSIONS_DIR = Path("/run/systemd/sessions")

VALID_DOMAINS: frozenset[str] = frozenset({"mcp", "cli", "gui", "immune", "unlock", "ssh_migrate"})
POLKIT_ACTIONS: dict[str, str] = {
    "mcp": "org.hearthav.authority.decision",
    "cli": "org.hearthav.authority.decision",
    "immune": "org.hearthav.authority.immune",
    "unlock": "org.hearthav.authority.unlock",
}

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_BOOT_ID_RE = re.compile(r"^[A-Za-z0-9-]{4,64}$")
_REMOTE_SESSION_ENVS = ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Strict Ed25519 Verification (Zero External Deps)
# ---------------------------------------------------------------------------
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_D2 = (2 * _D) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)
_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_BY = (4 * pow(5, _P - 2, _P)) % _P
_IDENTITY = (0, 1, 1, 0)
_BASE = (_BX, _BY, 1, (_BX * _BY) % _P)


def _ed_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    p = _P
    a = ((y1 - x1) * (y2 - x2)) % p
    b = ((y1 + x1) * (y2 + x2)) % p
    c = (_D2 * t1 * t2) % p
    d = (2 * z1 * z2) % p
    e = (b - a) % p
    f = (d - c) % p
    g = (d + c) % p
    h = (b + a) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed_double(pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _ = pt
    p = _P
    a = (x1 * x1) % p
    b = (y1 * y1) % p
    c = (2 * z1 * z1) % p
    h = (a + b) % p
    x1y1 = (x1 + y1) % p
    e = (h - (x1y1 * x1y1)) % p
    g = (a - b) % p
    f = (c + g) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed_neg(pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x, y, z, t = pt
    return ((-x) % _P, y, z, (-t) % _P)


def _ed_is_identity(pt: tuple[int, int, int, int]) -> bool:
    return (pt[0] % _P) == 0 and ((pt[1] - pt[2]) % _P) == 0


def _ed_eq(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    p = _P
    return ((p1[0] * p2[2] - p2[0] * p1[2]) % p == 0) and (
        (p1[1] * p2[2] - p2[1] * p1[2]) % p == 0
    )


def _ed_is_small_order(pt: tuple[int, int, int, int]) -> bool:
    q = _ed_double(_ed_double(_ed_double(pt)))
    return _ed_is_identity(q)


def _ed_decode_point(raw: bytes) -> tuple[int, int, int, int] | None:
    """Strictly decode a canonical 32-byte compressed Edwards25519 point."""
    if len(raw) != 32:
        return None
    p = _P
    val = int.from_bytes(raw, "little")
    sign = val >> 255
    y = val & ((1 << 255) - 1)
    if y >= p:
        return None
    y2 = (y * y) % p
    u = (y2 - 1) % p
    v = (_D * y2 + 1) % p
    v3 = (v * v * v) % p
    v7 = (v3 * v3 * v) % p
    x = (u * v3 * pow((u * v7) % p, (p - 5) // 8, p)) % p
    vx2 = (v * x * x) % p
    if vx2 == u:
        pass
    elif vx2 == (-u) % p:
        x = (x * _SQRT_M1) % p
    else:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = p - x
    return (x, y, 1, (x * y) % p)


_BASE_2 = _ed_double(_BASE)
_BASE_ROW = (_IDENTITY, _BASE, _BASE_2, _ed_add(_BASE_2, _BASE))


def _ed_double_scalarmult(
    s: int, p1: tuple[int, int, int, int], k: int, p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    """Compute [s]p1 + [k]p2 via 2-bit windowed Shamir with deferred T coordinate."""
    p = _P
    d2 = _D2
    if p1 is _BASE:
        row1 = _BASE_ROW
    else:
        p1_2 = _ed_double(p1)
        row1 = (_IDENTITY, p1, p1_2, _ed_add(p1_2, p1))
    p2_2 = _ed_double(p2)
    row2 = (_IDENTITY, p2, p2_2, _ed_add(p2_2, p2))
    tbl: list[tuple[int, int, int, int]] = []
    for i, a_pt in enumerate(row1):
        for j, b_pt in enumerate(row2):
            pt = _ed_add(a_pt, b_pt) if (i and j) else (a_pt if i else b_pt)
            tx, ty, tz, tt = pt
            tbl.append(((ty - tx) % p, (ty + tx) % p, (2 * tz) % p, (d2 * tt) % p))

    qx, qy, qz = 0, 1, 1
    e, h = 0, 1
    bits = max(s.bit_length(), k.bit_length())
    shift = ((bits + 1) // 2) * 2 - 2
    while shift >= 0:
        # Doubling 1 (deferred T: doubling does not read T).
        a = (qx * qx) % p
        b = (qy * qy) % p
        c = (2 * qz * qz) % p
        h = (a + b) % p
        xy = (qx + qy) % p
        e = (h - xy * xy) % p
        g = (a - b) % p
        f = (c + g) % p
        qx, qy, qz = (e * f) % p, (g * h) % p, (f * g) % p

        # Doubling 2 (T = (e * h) % p computed only when adding or on loop exit).
        a = (qx * qx) % p
        b = (qy * qy) % p
        c = (2 * qz * qz) % p
        h = (a + b) % p
        xy = (qx + qy) % p
        e = (h - xy * xy) % p
        g = (a - b) % p
        f = (c + g) % p
        qx, qy, qz = (e * f) % p, (g * h) % p, (f * g) % p

        idx = (((s >> shift) & 3) << 2) | ((k >> shift) & 3)
        if idx:
            qt = (e * h) % p
            ymx, ypx, z2, d2t = tbl[idx]
            a = ((qy - qx) * ymx) % p
            b = ((qy + qx) * ypx) % p
            c = (qt * d2t) % p
            d = (qz * z2) % p
            e = (b - a) % p
            f = (d - c) % p
            g = (d + c) % p
            h = (b + a) % p
            qx, qy, qz = (e * f) % p, (g * h) % p, (f * g) % p
        shift -= 2
    return (qx, qy, qz, (e * h) % p)


def _ed25519_verify_strict(pub32: bytes, msg: bytes, sig64: bytes) -> bool:
    """Strict RFC 8032 Ed25519 verification rejecting small-order keys/R and non-canonical S."""
    if len(pub32) != 32 or len(sig64) != 64:
        return False
    s_scalar = int.from_bytes(sig64[32:], "little")
    if s_scalar >= _L:
        return False
    pt_a = _ed_decode_point(pub32)
    if pt_a is None or _ed_is_small_order(pt_a):
        return False
    pt_r = _ed_decode_point(sig64[:32])
    if pt_r is None or _ed_is_small_order(pt_r):
        return False
    k_scalar = int.from_bytes(hashlib.sha512(sig64[:32] + pub32 + msg).digest(), "little") % _L
    lhs = _ed_double_scalarmult(s_scalar, _BASE, k_scalar, _ed_neg(pt_a))
    return _ed_eq(lhs, pt_r)


def _is_weak_ed25519_pubkey(pub32: bytes) -> bool:
    pt = _ed_decode_point(pub32)
    return pt is None or _ed_is_small_order(pt)


# ---------------------------------------------------------------------------
# OpenSSH Wire Encoding & SSHSIG Parsing (`sk-ssh-ed25519@openssh.com`)
# ---------------------------------------------------------------------------
def _ssh_str(raw: bytes) -> bytes:
    return struct.pack(">I", len(raw)) + raw


def _read_ssh_str(buf: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(buf):
        raise ValueError("Truncated SSH wire string length")
    (length,) = struct.unpack_from(">I", buf, offset)
    offset += 4
    if length > len(buf) - offset:
        raise ValueError("Truncated SSH wire string payload")
    return buf[offset : offset + length], offset + length


@dataclass(frozen=True)
class SkPublicKey:
    """Parsed OpenSSH `sk-ssh-ed25519@openssh.com` FIDO2 public key."""

    key_bytes: bytes
    application: str
    raw_blob: bytes
    verify_required: bool = True
    comment: str = ""

    @property
    def sha256_hex(self) -> str:
        return hashlib.sha256(self.raw_blob).hexdigest()

    @property
    def openssh_line(self) -> str:
        b64 = base64.b64encode(self.raw_blob).decode("ascii")
        suffix = f" {self.comment}" if self.comment else ""
        return f"{SK_ED25519_KEY_TYPE} {b64}{suffix}"


@dataclass(frozen=True)
class ParsedSshSig:
    """Parsed OpenSSH `SSHSIG` v1 signature for `sk-ssh-ed25519@openssh.com`."""

    pubkey: SkPublicKey
    namespace: str
    hash_alg: str
    raw_signature: bytes
    flags: int
    counter: int


def parse_sk_pubkey_blob(blob: bytes, *, verify_required: bool = True, comment: str = "") -> SkPublicKey:
    """Parse an OpenSSH binary public key blob for `sk-ssh-ed25519@openssh.com`."""
    if not isinstance(blob, (bytes, bytearray)) or not (48 <= len(blob) <= 1024):
        raise ValueError("Invalid SK public key blob size")
    raw = bytes(blob)
    key_type, off = _read_ssh_str(raw, 0)
    if key_type != SK_ED25519_KEY_TYPE.encode("ascii"):
        raise ValueError("Unsupported SSH key type; expected sk-ssh-ed25519@openssh.com")
    pub32, off = _read_ssh_str(raw, off)
    if len(pub32) != 32 or _is_weak_ed25519_pubkey(pub32):
        raise ValueError("Invalid or weak Ed25519-SK public key")
    app_bytes, off = _read_ssh_str(raw, off)
    if off != len(raw):
        raise ValueError("Trailing bytes in SK public key blob")
    try:
        app = app_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("Non-ASCII FIDO2 application string") from exc
    if not app or len(app) > 255 or any(ord(ch) < 32 or ord(ch) == 127 for ch in app):
        raise ValueError("Invalid FIDO2 application string")
    return SkPublicKey(
        key_bytes=pub32,
        application=app,
        raw_blob=raw,
        verify_required=bool(verify_required),
        comment=comment,
    )


def parse_sk_pubkey(line: str, *, verify_required: bool = True) -> SkPublicKey:
    """Parse an OpenSSH `.pub` line for `sk-ssh-ed25519@openssh.com`."""
    if not isinstance(line, str) or len(line) > 2048:
        raise ValueError("Invalid public key line")
    parts = line.strip().split(None, 2)
    if len(parts) < 2 or parts[0] != SK_ED25519_KEY_TYPE:
        raise ValueError("Expected sk-ssh-ed25519@openssh.com public key")
    try:
        blob = base64.b64decode(parts[1].encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError("Malformed base64 in SK public key") from exc
    comment = parts[2].strip()[:128] if len(parts) == 3 else ""
    return parse_sk_pubkey_blob(blob, verify_required=verify_required, comment=comment)


def parse_sshsig(armored: str) -> ParsedSshSig:
    """Parse an ASCII-armored OpenSSH `SSHSIG` v1 blob for `sk-ssh-ed25519@openssh.com`."""
    if not isinstance(armored, str) or not armored or len(armored) > MAX_SSHSIG_BYTES:
        raise ValueError("Invalid or oversized SSHSIG armor")
    lines = [ln.strip() for ln in armored.strip().splitlines() if ln.strip()]
    if len(lines) < 3:
        raise ValueError("Truncated SSHSIG armor")
    if lines[0] != "-----BEGIN SSH SIGNATURE-----" or lines[-1] != "-----END SSH SIGNATURE-----":
        raise ValueError("Invalid SSHSIG armor delimiters")
    b64_body = "".join(lines[1:-1])
    try:
        raw = base64.b64decode(b64_body.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise ValueError("Malformed base64 in SSHSIG") from exc

    if len(raw) < 10 or raw[:6] != b"SSHSIG":
        raise ValueError("Missing SSHSIG magic header")
    (version,) = struct.unpack_from(">I", raw, 6)
    if version != 1:
        raise ValueError(f"Unsupported SSHSIG version: {version}")
    off = 10
    pub_blob, off = _read_ssh_str(raw, off)
    ns_bytes, off = _read_ssh_str(raw, off)
    reserved, off = _read_ssh_str(raw, off)
    hash_alg_bytes, off = _read_ssh_str(raw, off)
    sig_blob, off = _read_ssh_str(raw, off)
    if off != len(raw):
        raise ValueError("Trailing bytes in SSHSIG envelope")
    if reserved != b"":
        raise ValueError("Non-empty reserved field in SSHSIG v1")
    try:
        namespace = ns_bytes.decode("ascii")
        hash_alg = hash_alg_bytes.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError("Non-ASCII SSHSIG metadata") from exc
    if not namespace or len(namespace) > 128:
        raise ValueError("Invalid SSHSIG namespace")
    if hash_alg != SSHSIG_HASH_ALG:
        raise ValueError("Unsupported SSHSIG hash algorithm; expected sha512")

    pubkey = parse_sk_pubkey_blob(pub_blob)

    sig_type, soff = _read_ssh_str(sig_blob, 0)
    if sig_type != SK_ED25519_KEY_TYPE.encode("ascii"):
        raise ValueError("Unsupported SSHSIG signature type; expected sk-ssh-ed25519@openssh.com")
    raw_sig, soff = _read_ssh_str(sig_blob, soff)
    if len(raw_sig) != 64:
        raise ValueError("Invalid Ed25519 signature length")
    if soff + 5 != len(sig_blob):
        raise ValueError("Invalid FIDO2 SK flags/counter trailer in signature blob")
    flags = sig_blob[soff]
    (counter,) = struct.unpack_from(">I", sig_blob, soff + 1)

    return ParsedSshSig(
        pubkey=pubkey,
        namespace=namespace,
        hash_alg=hash_alg,
        raw_signature=raw_sig,
        flags=flags,
        counter=counter,
    )


def build_sshsig_signed_data(message: bytes, namespace: str = SSHSIG_NAMESPACE) -> bytes:
    """Construct the canonical OpenSSH `PROTOCOL.sshsig` pre-hash message envelope."""
    return (
        b"SSHSIG"
        + _ssh_str(namespace.encode("ascii"))
        + _ssh_str(b"")
        + _ssh_str(SSHSIG_HASH_ALG.encode("ascii"))
        + _ssh_str(hashlib.sha512(message).digest())
    )


def build_sk_auth_message(
    application: str, flags: int, counter: int, signed_data: bytes
) -> bytes:
    """Construct the exact 69-byte FIDO2 Ed25519 authenticator message per OpenSSH PROTOCOL.u2f."""
    return (
        hashlib.sha256(application.encode("ascii")).digest()
        + bytes([flags & 0xFF])
        + struct.pack(">I", counter & 0xFFFFFFFF)
        + hashlib.sha256(signed_data).digest()
    )


def verify_sshsig_crypto(
    message: bytes,
    parsed: ParsedSshSig,
    expected_pubkey: SkPublicKey,
    *,
    expected_namespace: str = SSHSIG_NAMESPACE,
    require_uv: bool | None = None,
) -> tuple[bool, str]:
    """Verify SK-Ed25519 SSHSIG cryptographic binding, UP physical touch, and optional UV."""
    if parsed.namespace != expected_namespace:
        return False, "namespace_mismatch"
    if parsed.hash_alg != SSHSIG_HASH_ALG:
        return False, "hash_alg_mismatch"
    if not hmac.compare_digest(parsed.pubkey.key_bytes, expected_pubkey.key_bytes):
        return False, "pubkey_mismatch"
    if parsed.pubkey.application != expected_pubkey.application:
        return False, "application_mismatch"
    if (parsed.flags & FIDO_FLAG_UP) == 0:
        return False, "user_presence_missing"
    need_uv = expected_pubkey.verify_required if require_uv is None else bool(require_uv)
    if need_uv and (parsed.flags & FIDO_FLAG_UV) == 0:
        return False, "user_verification_missing"
    signed_data = build_sshsig_signed_data(message, expected_namespace)
    auth_msg = build_sk_auth_message(
        expected_pubkey.application, parsed.flags, parsed.counter, signed_data
    )
    if not _ed25519_verify_strict(expected_pubkey.key_bytes, auth_msg, parsed.raw_signature):
        return False, "invalid_signature"
    return True, "ok"


# ---------------------------------------------------------------------------
# Boot-Bound Canonical Challenge (`hearth-authority-v1`)
# ---------------------------------------------------------------------------
def read_boot_id() -> str:
    """Read kernel boot UUID from `/proc/sys/kernel/random/boot_id`."""
    try:
        raw = _BOOT_ID_PATH.read_text(encoding="ascii").strip().lower()
        return raw if _BOOT_ID_RE.fullmatch(raw) else ""
    except OSError:
        return ""


def boottime_ns() -> int:
    """Read monotonic suspend-aware `CLOCK_BOOTTIME` in nanoseconds."""
    try:
        return int(time.clock_gettime_ns(time.CLOCK_BOOTTIME))
    except (AttributeError, OSError):
        return int(time.monotonic_ns())


def target_digest(*parts: Any) -> str:
    """Compute a deterministic domain-separated SHA-256 hex target binding digest."""
    encoded = json.dumps(list(parts), ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


@dataclass(frozen=True)
class AuthorityChallenge:
    """Canonical domain-separated physical-touch authority challenge."""

    boot_id: str
    domain: str
    action: str
    target_digest: str
    nonce: str
    exp_boot_ns: int

    @property
    def text(self) -> str:
        return (
            f"{CHALLENGE_PREFIX}|{self.boot_id}|{self.domain}|{self.action}"
            f"|{self.target_digest}|{self.nonce}|{self.exp_boot_ns}"
        )

    @property
    def wire_bytes(self) -> bytes:
        return self.text.encode("ascii")


def build_challenge(
    domain: str,
    action: str,
    digest: str,
    *,
    ttl_seconds: int = 60,
    boot_id: str | None = None,
    nonce: str | None = None,
    now_boot_ns: int | None = None,
) -> AuthorityChallenge:
    """Build a boot-bound, CLOCK_BOOTTIME-expiring canonical authority challenge (<= 120 s)."""
    if domain not in VALID_DOMAINS:
        raise ValueError(f"Unsupported authority domain: {domain!r}")
    if not isinstance(action, str) or not _TOKEN_RE.fullmatch(action):
        raise ValueError("Invalid authority action")
    if not isinstance(digest, str) or not _HEX64_RE.fullmatch(digest):
        raise ValueError("target_digest must be a 64-character lowercase hex SHA-256")
    if type(ttl_seconds) is not int or not (1 <= ttl_seconds <= MAX_TTL_SECONDS):
        raise ValueError(f"ttl_seconds must be an integer in 1..={MAX_TTL_SECONDS}")
    bid = read_boot_id() if boot_id is None else str(boot_id).strip().lower()
    if not _BOOT_ID_RE.fullmatch(bid):
        raise ValueError("Unable to read valid kernel boot_id")
    tok = secrets.token_hex(16) if nonce is None else str(nonce)
    if not _NONCE_RE.fullmatch(tok):
        raise ValueError("Invalid authority nonce")
    now_ns = boottime_ns() if now_boot_ns is None else int(now_boot_ns)
    if now_ns < 0:
        raise ValueError("Invalid CLOCK_BOOTTIME")
    return AuthorityChallenge(
        boot_id=bid,
        domain=domain,
        action=action,
        target_digest=digest,
        nonce=tok,
        exp_boot_ns=now_ns + ttl_seconds * 1_000_000_000,
    )


def parse_challenge(raw: str) -> AuthorityChallenge:
    """Strictly parse and round-trip validate a canonical `hearth-authority-v1` challenge."""
    if not isinstance(raw, str) or not (32 <= len(raw) <= 512) or not raw.isascii():
        raise ValueError("Invalid challenge string")
    parts = raw.split("|")
    if len(parts) != 7 or parts[0] != CHALLENGE_PREFIX:
        raise ValueError("Malformed authority challenge")
    _, bid, domain, action, digest, nonce, exp_raw = parts
    if (
        not _BOOT_ID_RE.fullmatch(bid)
        or domain not in VALID_DOMAINS
        or not _TOKEN_RE.fullmatch(action)
        or not _HEX64_RE.fullmatch(digest)
        or not _NONCE_RE.fullmatch(nonce)
        or not exp_raw.isdecimal()
    ):
        raise ValueError("Invalid authority challenge fields")
    exp_ns = int(exp_raw)
    ch = AuthorityChallenge(
        boot_id=bid,
        domain=domain,
        action=action,
        target_digest=digest,
        nonce=nonce,
        exp_boot_ns=exp_ns,
    )
    if ch.text != raw:
        raise ValueError("Non-canonical authority challenge")
    return ch


# ---------------------------------------------------------------------------
# On-Demand HID FIDO2 Probe (0 Hz Idle — Never Background-Polled)
# ---------------------------------------------------------------------------
def detect_fido2_devices(sysfs_hidraw: Path = Path("/sys/class/hidraw")) -> list[dict[str, Any]]:
    """On-demand sysfs scan for FIDO/CTAP HID Usage Page 0xF1D0 (`\\x06\\xd0\\xf1`) tokens."""
    found: list[dict[str, Any]] = []
    if not sysfs_hidraw.is_dir():
        return found
    try:
        entries = sorted(os.scandir(sysfs_hidraw), key=lambda e: e.name)
    except OSError:
        return found
    for entry in entries:
        if not entry.name.startswith("hidraw"):
            continue
        desc_path = Path(entry.path) / "device" / "report_descriptor"
        try:
            fd = os.open(desc_path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
            try:
                desc = os.read(fd, 4096)
            finally:
                os.close(fd)
        except OSError:
            continue
        if FIDO_HID_USAGE_PAGE not in desc:
            continue
        product = ""
        uevent_path = Path(entry.path) / "device" / "uevent"
        with suppress(OSError):
            for line in uevent_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("HID_NAME="):
                    product = line.split("=", 1)[1].strip()[:96]
                    break
        found.append({
            "hidraw": entry.name,
            "product": product or "FIDO2 Security Key",
            "fido_usage_page": True,
        })
    return found


# ---------------------------------------------------------------------------
# Local-Console Polkit Fallback (Non-Cached, 3-Tuple PID+StartTicks+UID)
# ---------------------------------------------------------------------------
def _proc_start_ticks(pid: int) -> int | None:
    """Read Linux `/proc/<pid>/stat` field 22 (`starttime`) for PID-reuse-safe 3-tuple binding."""
    if type(pid) is not int or pid <= 0:
        return None
    try:
        raw = Path(f"/proc/{pid}/stat").read_bytes()
    except OSError:
        return None
    rparen = raw.rfind(b")")
    if rparen < 0:
        return None
    fields = raw[rparen + 2 :].split()
    if len(fields) <= 19:
        return None
    try:
        return int(fields[19])
    except ValueError:
        return None


_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _verify_systemd_session(
    sid: str,
    sessions_dir: Path | None = None,
    *,
    target_uid: int | None = None,
) -> tuple[bool, str]:
    base = _SYSTEMD_SESSIONS_DIR if sessions_dir is None else sessions_dir
    if not _SESSION_ID_RE.fullmatch(sid) or sid in (".", ".."):
        return False, "remote_session_denied"
    try:
        fd = os.open(str(base / sid), os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or (base == _SYSTEMD_SESSIONS_DIR and st.st_uid != 0):
                return False, "unverified_systemd_session"
            if st.st_size > 16384:
                return False, "unverified_systemd_session"
            raw_bytes = _read_bounded_fd(fd, 16384)
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return False, "unverified_systemd_session"
    raw = raw_bytes.decode("utf-8", errors="replace")
    meta = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line and not line.startswith("#"))
    if meta.get("REMOTE", "").strip() != "no":
        return False, "remote_session_denied"
    if meta.get("STATE", "").strip() != "active":
        return False, "inactive_session_denied"
    expected_uid = os.getuid() if target_uid is None else int(target_uid)
    if "UID" in meta and meta["UID"].strip() != str(expected_uid):
        return False, "session_uid_mismatch"
    if "CLASS" in meta and meta["CLASS"].strip() != "user":
        return False, "non_user_session_denied"
    return True, "ok"


def _has_local_console_session(
    env: Mapping[str, str],
    *,
    _sessions_dir: Path | None = None,
    target_pid: int | None = None,
    target_uid: int | None = None,
) -> tuple[bool, str]:
    for key in _REMOTE_SESSION_ENVS:
        if env.get(key):
            return False, "remote_session_denied"
    sdir = _SYSTEMD_SESSIONS_DIR if _sessions_dir is None else _sessions_dir
    env_sid = env.get("XDG_SESSION_ID", "")
    if sdir.is_dir():
        pid_key = "self" if target_pid is None else str(int(target_pid))
        proc_sid = ""
        with suppress(OSError):
            proc_sid = Path(f"/proc/{pid_key}/sessionid").read_text(encoding="ascii").strip()
        if proc_sid.isdecimal() and proc_sid != "4294967295":
            if env_sid and env_sid != proc_sid:
                return False, "remote_session_denied"
            if (sdir / proc_sid).exists() or _sessions_dir is None:
                return _verify_systemd_session(proc_sid, sdir, target_uid=target_uid)
        if _sessions_dir is None:
            return False, "unverified_systemd_session"
        if env_sid:
            return _verify_systemd_session(env_sid, sdir, target_uid=target_uid)
        return False, "unverified_systemd_session"
    if env_sid:
        return _verify_systemd_session(env_sid, sdir, target_uid=target_uid)
    has_display = bool(env.get("WAYLAND_DISPLAY") or env.get("DISPLAY"))
    if has_display or env.get("XDG_SEAT", "").startswith("seat"):
        return True, "ok"
    try:
        if sys.stdin is not None and sys.stdin.isatty():
            tty_name = os.ttyname(sys.stdin.fileno())
            if tty_name.startswith("/dev/tty") and tty_name[8:].isdecimal():
                return True, "ok"
    except (OSError, ValueError, AttributeError):
        pass
    return False, "no_local_console_session"


def _is_verified_system_binary(path: Path) -> bool:
    try:
        st = path.stat()
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o022):
        return False
    root_uids = {0}
    with suppress(OSError):
        if os.stat("/usr/bin").st_uid == 65534:
            root_uids.add(65534)
    return st.st_uid in root_uids


@dataclass(frozen=True)
class GateResult:
    """Structured authorization decision returned by `AuthorityGate`."""

    ok: bool
    method: str
    reason: str
    domain: str
    action: str
    counter: int | None = None
    flags: int | None = None
    nonce: str | None = None


def verify_polkit_local_console(
    action_id: str,
    *,
    domain: str = "mcp",
    action: str = "",
    pid: int | None = None,
    uid: int | None = None,
    start_ticks: int | None = None,
    env: Mapping[str, str] | None = None,
    runner: Callable[..., Any] | None = None,
    pkcheck_path: Path = PKCHECK_PATH,
) -> GateResult:
    """Authorize via non-cached Polkit `pkcheck` using a PID-reuse-safe 3-tuple."""
    if action_id not in POLKIT_ACTIONS.values():
        return GateResult(False, "polkit", "invalid_action_id", domain, action)
    cur_env = os.environ if env is None else env
    target_pid = os.getpid() if pid is None else int(pid)
    target_uid = os.getuid() if uid is None else int(uid)
    local_ok, local_reason = _has_local_console_session(
        cur_env, target_pid=target_pid, target_uid=target_uid
    )
    if not local_ok:
        return GateResult(False, "polkit", local_reason, domain, action)

    ticks = _proc_start_ticks(target_pid) if start_ticks is None else int(start_ticks)
    if target_pid <= 0 or ticks is None or ticks < 0 or target_uid < 0:
        return GateResult(False, "polkit", "process_identity_unavailable", domain, action)

    if runner is None and not _is_verified_system_binary(pkcheck_path):
        return GateResult(False, "polkit", "pkcheck_unavailable", domain, action)

    cmd = [
        str(pkcheck_path),
        "--action-id",
        action_id,
        "--process",
        f"{target_pid},{ticks},{target_uid}",
        "--allow-user-interaction",
    ]
    exec_fn = subprocess.run if runner is None else runner
    extra_kw: dict[str, Any] = (
        {"env": {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}, "cwd": "/"}
        if runner is None
        else {}
    )
    try:
        proc = exec_fn(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            **extra_kw,
        )
    except (OSError, subprocess.SubprocessError):
        return GateResult(False, "polkit", "pkcheck_failed", domain, action)
    if getattr(proc, "returncode", 1) == 0:
        return GateResult(True, "polkit", "authorized", domain, action)
    return GateResult(False, "polkit", "polkit_denied", domain, action)


# ---------------------------------------------------------------------------
# Private Atomic State Helpers & AuthorityGate
# ---------------------------------------------------------------------------
def _read_bounded_fd(fd: int, limit: int) -> bytes:
    """Read up to *limit* bytes in a loop, raising ValueError if exceeded."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(65536, limit + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ValueError("Authority file exceeds size limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _ensure_private_dir(path: Path) -> Path:
    path = Path(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o077):
        raise ValueError("Authority state directory must be a private 0700 directory owned by user")
    return path


def _read_private_json(path: Path) -> dict[str, Any] | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return None
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink != 1
            or st.st_uid != os.getuid()
            or (st.st_mode & 0o077)
            or st.st_size > MAX_STATE_BYTES
        ):
            raise ValueError("Unsafe authority state file permissions or link count")
        raw = _read_bounded_fd(fd, MAX_STATE_BYTES)
    finally:
        os.close(fd)
    data = json.loads(raw.decode("ascii"))
    if not isinstance(data, dict):
        raise ValueError("Authority state must be a JSON object")
    return data


def _write_private_json(path: Path, data: dict[str, Any]) -> None:
    parent = _ensure_private_dir(path.parent)
    encoded = json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
    if len(encoded) > MAX_STATE_BYTES:
        raise ValueError("Authority state exceeds size limit")
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(dir=parent, prefix=f"{path.name}.tmp-", delete=False) as tmp:
            tmp_path = Path(tmp.name)
            os.fchmod(tmp.fileno(), 0o600)
            tmp.write(encoded)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
        dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if tmp_path is not None:
            with suppress(OSError):
                tmp_path.unlink()


def _read_root_anchor_key(anchor_path: Path | None) -> SkPublicKey | None:
    """Load root-owned `/etc/hearthd/authority.pub` if present; raise on unsafe permissions/tamper."""
    if anchor_path is None or not os.path.lexists(anchor_path):
        return None
    fd = os.open(anchor_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if (
            not stat.S_ISREG(st.st_mode)
            or st.st_nlink != 1
            or st.st_uid != 0
            or (st.st_mode & 0o022)
            or st.st_size > MAX_STATE_BYTES
        ):
            raise ValueError("Unsafe root authority anchor file")
        raw = _read_bounded_fd(fd, MAX_STATE_BYTES)
    finally:
        os.close(fd)
    for line in raw.decode("ascii").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            return parse_sk_pubkey(stripped, verify_required=True)
    raise ValueError("Empty root authority anchor")


def parse_touch_proof_json(raw: str | None) -> dict[str, str] | None:
    """Parse a CLI/JSON `--touch-proof` payload containing `challenge` and `signature`."""
    if raw is None:
        return None
    if not isinstance(raw, str) or len(raw) > 16384:
        raise ValueError("touch_proof payload invalid or too large")
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("touch_proof must be a JSON object")
    ch = obj.get("challenge")
    sig = obj.get("signature")
    if not isinstance(ch, str) or not ch or not isinstance(sig, str) or not sig:
        raise ValueError("touch_proof requires non-empty 'challenge' and 'signature' strings")
    return {"challenge": ch, "signature": sig}


def interactive_prompt_signer(challenge: AuthorityChallenge) -> str | None:
    """Prompt an interactive TTY operator for an armored SSHSIG assertion."""
    import sys

    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        return None
    sys.stderr.write(
        "FIDO2 physical-touch challenge (sign with namespace "
        f"{SSHSIG_NAMESPACE}):\n{challenge.text}\n"
        "Paste armored SSH SIGNATURE (ends with '-----END SSH SIGNATURE-----'):\n"
    )
    sys.stderr.flush()
    lines: list[str] = []
    total = 0
    while total < 16384:
        line = sys.stdin.readline()
        if not line:
            break
        total += len(line)
        lines.append(line)
        if line.strip() == "-----END SSH SIGNATURE-----":
            break
    sig = "".join(lines).strip()
    return sig or None


class AuthorityGate:
    """Enforces physical-touch FIDO2 proofs with fail-closed local-console Polkit fallback."""

    def __init__(
        self,
        state_dir: Path,
        *,
        pkcheck_runner: Callable[..., Any] | None = None,
        env: Mapping[str, str] | None = None,
        boot_id_provider: Callable[[], str] = read_boot_id,
        clock_ns_provider: Callable[[], int] = boottime_ns,
        sysfs_hidraw: Path = Path("/sys/class/hidraw"),
        system_anchor_path: Path | None = SYSTEM_AUTHORITY_PUB_PATH,
    ) -> None:
        self.state_dir = Path(state_dir)
        self._pkcheck_runner = pkcheck_runner
        self._env = env
        self._boot_id_provider = boot_id_provider
        self._clock_ns_provider = clock_ns_provider
        self._sysfs_hidraw = Path(sysfs_hidraw)
        self._system_anchor_path = Path(system_anchor_path) if system_anchor_path is not None else None

    @property
    def config_path(self) -> Path:
        return self.state_dir / AUTHORITY_CONFIG_NAME

    @property
    def state_path(self) -> Path:
        return self.state_dir / AUTHORITY_STATE_NAME

    @property
    def sentinel_path(self) -> Path:
        return self.state_dir / AUTHORITY_SENTINEL_NAME

    @property
    def lock_path(self) -> Path:
        return self.state_dir / AUTHORITY_LOCK_NAME

    @contextmanager
    def _locked(self):
        _ensure_private_dir(self.state_dir)
        fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_nlink != 1:
                raise ValueError("Unsafe authority lock file")
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            with suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def _anchor_candidates(self) -> tuple[Path, ...]:
        if self._system_anchor_path is None:
            return ()
        if self._system_anchor_path == SYSTEM_AUTHORITY_PUB_PATH:
            return (SYSTEM_AUTHORITY_PUB_PATH, LEGACY_SYSTEM_AUTHORITY_PUB_PATH)
        return (self._system_anchor_path,)

    def has_system_anchor(self) -> bool:
        """Return True iff root-owned `/etc/hearthd/authority.sk.pub` (or legacy `.pub`) exists."""
        return any(os.path.lexists(p) for p in self._anchor_candidates())

    def has_enrollment_marker(self) -> bool:
        """Return True iff the enrollment sentinel or anti-rollback state file exists."""
        return os.path.lexists(self.sentinel_path) or os.path.lexists(self.state_path)

    def _missing_after_enrollment(self) -> bool:
        return (
            not self.has_system_anchor()
            and not os.path.lexists(self.config_path)
            and self.has_enrollment_marker()
        )

    def has_enrolled_file(self) -> bool:
        """Return True iff root anchor, `authority.json`, or prior enrollment marker exists."""
        return (
            self.has_system_anchor()
            or os.path.lexists(self.config_path)
            or self.has_enrollment_marker()
        )

    def load_enrolled_key(self) -> SkPublicKey | None:
        """Load enrolled FIDO2 key, preferring root-owned anchor over user state; raises on tamper."""
        present = [p for p in self._anchor_candidates() if os.path.lexists(p)]
        if present:
            keys = [_read_root_anchor_key(p) for p in present]
            if len(keys) > 1 and keys[0] is not None and keys[1] is not None and keys[0].sha256_hex != keys[1].sha256_hex:
                raise ValueError("Conflicting system authority anchors")
            return keys[0]
        if not os.path.lexists(self.config_path):
            if self.has_enrollment_marker():
                raise ValueError("missing_after_enrollment")
            return None
        doc = _read_private_json(self.config_path)
        if doc is None:
            return None
        if doc.get("v") != 1 or doc.get("enrolled") is not True:
            raise ValueError("Invalid authority.json schema")
        pub_line = doc.get("public_key")
        verify_req = doc.get("verify_required", True)
        if not isinstance(pub_line, str) or type(verify_req) is not bool:
            raise ValueError("Invalid enrolled FIDO2 key metadata")
        parsed = parse_sk_pubkey(pub_line, verify_required=verify_req)
        expected_sha = doc.get("pubkey_sha256")
        if not isinstance(expected_sha, str) or not hmac.compare_digest(expected_sha, parsed.sha256_hex):
            raise ValueError("Enrolled FIDO2 public key digest mismatch")
        if os.path.lexists(self.sentinel_path):
            sentinel = _read_private_json(self.sentinel_path)
            if not isinstance(sentinel, dict) or sentinel.get("enrolled") is not True:
                raise ValueError("Invalid authority.enrolled sentinel")
            sentinel_sha = sentinel.get("pubkey_sha256")
            if not isinstance(sentinel_sha, str) or not hmac.compare_digest(sentinel_sha, parsed.sha256_hex):
                raise ValueError("Enrolled FIDO2 sentinel key mismatch")
        return parsed

    def _refuse_enrollment_overwrite(self, new_sha: str) -> None:
        checked = False
        for marker_path in (self.sentinel_path, self.config_path):
            if not os.path.lexists(marker_path):
                continue
            checked = True
            existing = _read_private_json(marker_path)
            ex_sha = existing.get("pubkey_sha256") if isinstance(existing, dict) else None
            if not isinstance(ex_sha, str) or not hmac.compare_digest(ex_sha, new_sha):
                raise PermissionError("Cannot overwrite enrolled authority key without explicit rotation")
        if not checked and os.path.lexists(self.state_path):
            existing = _read_private_json(self.state_path)
            ex_sha = existing.get("pubkey_sha256") if isinstance(existing, dict) else None
            if not isinstance(ex_sha, str) or not hmac.compare_digest(ex_sha, new_sha):
                raise PermissionError("Cannot overwrite enrolled authority state without explicit rotation")

    def enroll_fido2(
        self,
        pubkey_line: str,
        *,
        verify_required: bool = True,
        initial_counter: int = 0,
        allow_rotate: bool = False,
    ) -> dict[str, Any]:
        """Enroll a FIDO2 `sk-ssh-ed25519@openssh.com` key atomically into private state."""
        parsed = parse_sk_pubkey(pubkey_line, verify_required=bool(verify_required))
        if type(initial_counter) is not int or initial_counter < 0 or initial_counter >= (1 << 32):
            raise ValueError("Invalid initial_counter")
        if self.has_system_anchor():
            present = [p for p in self._anchor_candidates() if os.path.lexists(p)]
            anchors = [_read_root_anchor_key(p) for p in present]
            if (
                len(anchors) > 1
                and anchors[0] is not None
                and anchors[1] is not None
                and anchors[0].sha256_hex != anchors[1].sha256_hex
            ):
                raise PermissionError("Conflicting root-anchored system authority keys")
            anchor = anchors[0] if anchors else None
            if anchor is None or not hmac.compare_digest(anchor.sha256_hex, parsed.sha256_hex):
                raise PermissionError("Cannot override root-anchored system authority key")
        with self._locked():
            if not allow_rotate:
                self._refuse_enrollment_overwrite(parsed.sha256_hex)
            cfg = {
                "v": 1,
                "enrolled": True,
                "key_type": SK_ED25519_KEY_TYPE,
                "public_key": parsed.openssh_line,
                "pubkey_sha256": parsed.sha256_hex,
                "application": parsed.application,
                "verify_required": parsed.verify_required,
                "enrolled_at": int(time.time()),
            }
            _write_private_json(self.config_path, cfg)
            bid = self._boot_id_provider()
            now_ns = self._clock_ns_provider()
            last_counter = initial_counter
            consumed_nonces: dict[str, int] = {}
            existing = _read_private_json(self.state_path)
            if isinstance(existing, dict) and existing.get("pubkey_sha256") == parsed.sha256_hex:
                ex_ctr = existing.get("last_counter")
                if type(ex_ctr) is int and ex_ctr >= 0:
                    last_counter = max(ex_ctr, initial_counter)
                if existing.get("boot_id") == bid:
                    ex_nonces = existing.get("consumed_nonces")
                    if isinstance(ex_nonces, dict):
                        consumed_nonces = {
                            str(k): int(v)
                            for k, v in ex_nonces.items()
                            if isinstance(k, str) and type(v) is int and v > now_ns
                        }
            state = {
                "v": 1,
                "boot_id": bid,
                "pubkey_sha256": parsed.sha256_hex,
                "last_counter": last_counter,
                "consumed_nonces": consumed_nonces,
            }
            _write_private_json(self.state_path, state)
            _write_private_json(
                self.sentinel_path,
                {
                    "v": 1,
                    "enrolled": True,
                    "pubkey_sha256": parsed.sha256_hex,
                    "enrolled_at": cfg["enrolled_at"],
                },
            )
        return cfg

    def status(self, *, probe_hardware: bool = True) -> dict[str, Any]:
        """Return authority posture without background polling."""
        enrolled = False
        config_error = None
        pubkey_sha = None
        verify_req = None
        application = None
        last_counter = None
        missing_after_enroll = self._missing_after_enrollment()
        if self.has_enrolled_file():
            try:
                key = self.load_enrolled_key()
                if key is not None:
                    enrolled = True
                    pubkey_sha = key.sha256_hex
                    verify_req = key.verify_required
                    application = key.application
                st = _read_private_json(self.state_path)
                if isinstance(st, dict) and type(st.get("last_counter")) is int:
                    last_counter = st["last_counter"]
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                config_error = str(exc)
        mode = "fido2" if enrolled else ("fail_closed" if config_error else "polkit_fallback")
        devices = detect_fido2_devices(self._sysfs_hidraw) if probe_hardware else []
        return {
            "enrolled": enrolled,
            "system_anchor_present": self.has_system_anchor(),
            "config_error": config_error,
            "mode": mode,
            "status": "missing_after_enrollment" if missing_after_enroll else mode,
            "pubkey_sha256": pubkey_sha,
            "application": application,
            "verify_required": verify_req,
            "last_counter": last_counter,
            "fido2_devices": devices,
            "polkit_policy_installed": POLKIT_POLICY_PATH.is_file(),
            "pkcheck_available": _is_verified_system_binary(PKCHECK_PATH),
        }

    def create_challenge(
        self, domain: str, action: str, digest: str, *, ttl_seconds: int = 60
    ) -> AuthorityChallenge:
        return build_challenge(
            domain,
            action,
            digest,
            ttl_seconds=ttl_seconds,
            boot_id=self._boot_id_provider(),
            now_boot_ns=self._clock_ns_provider(),
        )

    def verify_fido2_proof(
        self,
        challenge: AuthorityChallenge | str,
        sshsig_armored: str,
        *,
        expected_domain: str,
        expected_action: str,
        expected_target_digest: str,
        consume: bool = True,
    ) -> GateResult:
        """Strictly verify a FIDO2 SSHSIG assertion with monotonic counter & single-use nonce."""
        try:
            enrolled = self.load_enrolled_key()
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            reason = (
                "missing_after_enrollment"
                if str(exc) == "missing_after_enrollment"
                else "authority_config_corrupt"
            )
            return GateResult(False, "fido2", reason, expected_domain, expected_action)
        if enrolled is None:
            return GateResult(False, "fido2", "not_enrolled", expected_domain, expected_action)

        try:
            ch = parse_challenge(challenge) if isinstance(challenge, str) else parse_challenge(challenge.text)
        except (AttributeError, ValueError):
            return GateResult(False, "fido2", "invalid_challenge", expected_domain, expected_action)

        cur_bid = self._boot_id_provider()
        now_ns = self._clock_ns_provider()
        if not cur_bid or not hmac.compare_digest(ch.boot_id, cur_bid):
            return GateResult(False, "fido2", "boot_id_mismatch", expected_domain, expected_action)
        if ch.domain != expected_domain or ch.action != expected_action:
            return GateResult(False, "fido2", "domain_or_action_mismatch", expected_domain, expected_action)
        if not hmac.compare_digest(ch.target_digest, expected_target_digest):
            return GateResult(False, "fido2", "target_digest_mismatch", expected_domain, expected_action)
        if ch.exp_boot_ns <= now_ns or ch.exp_boot_ns - now_ns > MAX_TTL_NS:
            return GateResult(False, "fido2", "challenge_expired", expected_domain, expected_action)

        try:
            parsed = parse_sshsig(sshsig_armored)
        except ValueError:
            return GateResult(False, "fido2", "malformed_sshsig", expected_domain, expected_action)

        crypto_ok, crypto_reason = verify_sshsig_crypto(ch.wire_bytes, parsed, enrolled)
        if not crypto_ok:
            return GateResult(False, "fido2", crypto_reason, expected_domain, expected_action)

        try:
            with self._locked():
                state = _read_private_json(self.state_path)
                if state is None:
                    return GateResult(
                        False, "fido2", "authority_state_missing", expected_domain, expected_action
                    )
                raw_ctr = state.get("last_counter")
                if type(raw_ctr) is not int or raw_ctr < 0:
                    return GateResult(False, "fido2", "authority_state_corrupt", expected_domain, expected_action)
                state_sha = state.get("pubkey_sha256")
                if not isinstance(state_sha, str) or not hmac.compare_digest(state_sha, enrolled.sha256_hex):
                    return GateResult(
                        False, "fido2", "authority_state_key_mismatch", expected_domain, expected_action
                    )
                last_counter = raw_ctr
                raw_nonces = state.get("consumed_nonces", {})
                if not isinstance(raw_nonces, dict):
                    return GateResult(False, "fido2", "authority_state_corrupt", expected_domain, expected_action)
                if state.get("boot_id") == cur_bid:
                    nonces = {
                        str(k): int(v)
                        for k, v in raw_nonces.items()
                        if isinstance(k, str) and type(v) is int and v > now_ns
                    }
                else:
                    nonces = {}

                if parsed.counter <= last_counter:
                    return GateResult(
                        False, "fido2", "counter_rollback_or_replay", expected_domain, expected_action
                    )
                if ch.nonce in nonces:
                    return GateResult(False, "fido2", "nonce_replayed", expected_domain, expected_action)

                if consume:
                    if len(nonces) >= MAX_CONSUMED_NONCES:
                        oldest = sorted(nonces.items(), key=lambda kv: kv[1])[: len(nonces) - MAX_CONSUMED_NONCES + 1]
                        for old_k, _ in oldest:
                            nonces.pop(old_k, None)
                    nonces[ch.nonce] = ch.exp_boot_ns
                    _write_private_json(
                        self.state_path,
                        {
                            "v": 1,
                            "boot_id": cur_bid,
                            "pubkey_sha256": enrolled.sha256_hex,
                            "last_counter": parsed.counter,
                            "consumed_nonces": nonces,
                        },
                    )
        except (OSError, ValueError, json.JSONDecodeError):
            return GateResult(False, "fido2", "authority_state_error", expected_domain, expected_action)

        return GateResult(
            True,
            "fido2",
            "authorized",
            expected_domain,
            expected_action,
            counter=parsed.counter,
            flags=parsed.flags,
            nonce=ch.nonce,
        )

    def authorize(
        self,
        domain: str,
        action: str,
        digest: str,
        *,
        proof: Mapping[str, Any] | None = None,
        prompt_signer: Callable[[AuthorityChallenge], str | None] | None = None,
        allow_polkit_fallback: bool = True,
        consume: bool = True,
    ) -> GateResult:
        """Authorize a sensitive action: FIDO2 if enrolled (never downgraded!), else local Polkit."""
        if domain not in VALID_DOMAINS:
            return GateResult(False, "none", "invalid_domain", domain, action)

        # Fail closed if authority.json, sentinel, state, or root anchor exists: NEVER downgrade to Polkit!
        if self.has_enrolled_file():
            try:
                enrolled = self.load_enrolled_key()
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                reason = (
                    "missing_after_enrollment"
                    if str(exc) == "missing_after_enrollment"
                    else "authority_config_corrupt"
                )
                return GateResult(False, "fido2", reason, domain, action)
            if enrolled is None:
                reason = (
                    "missing_after_enrollment"
                    if self._missing_after_enrollment()
                    else "authority_config_corrupt"
                )
                return GateResult(False, "fido2", reason, domain, action)

            if isinstance(proof, Mapping):
                ch_raw = proof.get("challenge")
                sig_raw = proof.get("signature")
                if not isinstance(ch_raw, str) or not isinstance(sig_raw, str):
                    return GateResult(False, "fido2", "missing_fido2_proof", domain, action)
                return self.verify_fido2_proof(
                    ch_raw,
                    sig_raw,
                    expected_domain=domain,
                    expected_action=action,
                    expected_target_digest=digest,
                    consume=consume,
                )

            if prompt_signer is not None:
                try:
                    ch = self.create_challenge(domain, action, digest)
                    sig_raw = prompt_signer(ch)
                except (OSError, ValueError):
                    return GateResult(False, "fido2", "fido2_sign_failed", domain, action)
                if not isinstance(sig_raw, str) or not sig_raw:
                    return GateResult(False, "fido2", "fido2_sign_cancelled", domain, action)
                return self.verify_fido2_proof(
                    ch,
                    sig_raw,
                    expected_domain=domain,
                    expected_action=action,
                    expected_target_digest=digest,
                    consume=consume,
                )
            return GateResult(False, "fido2", "physical_touch_required", domain, action)

        # No FIDO2 key enrolled: fall back to non-cached local-console Polkit if permitted.
        if not allow_polkit_fallback:
            return GateResult(False, "none", "polkit_fallback_disabled", domain, action)
        action_id = POLKIT_ACTIONS.get(domain)
        if not action_id:
            return GateResult(False, "polkit", "no_polkit_action_for_domain", domain, action)
        return verify_polkit_local_console(
            action_id,
            domain=domain,
            action=action,
            env=self._env,
            runner=self._pkcheck_runner,
        )
