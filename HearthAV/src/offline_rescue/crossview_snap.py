#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""
HearthAV Live-to-Offline Cross-View Snapshot Bridge (`hearthboot-live-snap-v1`).

Zero external dependencies (Python 3.10+ standard library only).

Collects a canonical, read-only, O_NOFOLLOW-pinned Tier A live-OS filesystem
snapshot signed with HMAC-SHA256-LSK and hash-chained across rotations
(`prev_snap_sha256`, monotonic `snap_seq`), supporting both:
  - Periodic live mode (`quiesced=False`)
  - Shutdown hook mode (`quiesced=True`, e.g., `systemd-shutdown` after sync)

Wire-compatible 100% directly with:
  - `research/old/offline_boot/blue/hearthboot_crossview.py` (`verify_live_snapshot`
    and `triangulate_crossview`)
  - Future Phase 3 Rust `hearth-crossview` crate.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

import tpm2_lsk


# =============================================================================
# Schema Constants & Tier A Scope (Aligned with hearthboot_crossview.py)
# =============================================================================

SNAPSHOT_SCHEMA = "hearthboot-live-snap-v1"
DEFAULT_SIG_ALG = "HMAC-SHA256-LSK"
DEFAULT_KEY_HANDLE = "software-lsk-v1"
GENESIS_HASH = "0" * 64
DEFAULT_BOOT_ID = "00000000-0000-0000-0000-000000000000"

DIR_OPEN_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
PIN_OPEN_FLAGS = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC

MAX_FILE_HASH_BYTES = 32 * 1024 * 1024  # 32 MiB per Tier A file
MAX_TOTAL_HASH_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB aggregate budget
MAX_ENTRIES = 120_000
MAX_DIR_DEPTH = 128

EFI_GLOBAL_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
EFI_IMAGE_SECURITY_DB_GUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
BASELINE_LIVE_CLAIM_KEYS: Tuple[str, ...] = (
    "efi_secure_boot",
    "efi_pk_sha256",
    "efi_db_sha256",
    "efi_boot_order",
    "luks_active_keyslots",
)
_SAFE_DEV_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_LUKS_MAGIC_PRIMARY = b"LUKS\xba\xbe"
_LUKS1_KEY_ENABLED = 0x00AC71F3
_LUKS2_MIN_HDR_SIZE = 16 * 1024
_LUKS2_MAX_HDR_SIZE = 4 * 1024 * 1024

# Tier A high-value system, boot, and persistence prefixes/exact paths
TIER_A_PREFIXES: Tuple[str, ...] = (
    "/boot/",
    "/efi/",
    "/etc/ld.so.conf.d/",
    "/etc/sudoers.d/",
    "/etc/pam.d/",
    "/etc/ssh/sshd_config.d/",
    "/etc/systemd/system/",
    "/etc/systemd/system-generators/",
    "/usr/lib/systemd/system/",
    "/usr/lib/systemd/system-generators/",
    "/lib/systemd/system/",
    "/etc/init.d/",
    "/etc/cron.d/",
    "/etc/cron.hourly/",
    "/etc/cron.daily/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/var/spool/cron/",
    "/var/lib/dpkg/",
    "/etc/modules-load.d/",
    "/etc/modprobe.d/",
    "/etc/udev/rules.d/",
    "/etc/apt/apt.conf.d/",
    "/etc/update-motd.d/",
    "/etc/NetworkManager/dispatcher.d/",
    "/etc/binfmt.d/",
    "/etc/profile.d/",
    "/lib/modules/",
    "/usr/lib/modules/",
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
    "/usr/lib/x86_64-linux-gnu/security/",
    "/usr/lib/aarch64-linux-gnu/security/",
    "/usr/lib64/security/",
    "/lib/x86_64-linux-gnu/",
    "/lib/aarch64-linux-gnu/",
    "/usr/lib/x86_64-linux-gnu/",
    "/usr/lib/aarch64-linux-gnu/",
    "/usr/lib/",
    "/lib/",
    "/usr/lib64/",
    "/lib64/",
    "/usr/local/lib/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
)

TIER_A_EXACT_PATHS: Tuple[str, ...] = (
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    "/etc/environment",
    "/etc/sudoers",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/ssh/sshd_config",
    "/etc/crontab",
    "/etc/modules",
    "/etc/fstab",
    "/etc/crypttab",
    "/etc/rc.local",
)

TIER_B_VOLATILE_PREFIXES: Tuple[str, ...] = (
    "/var/log/",
    "/var/cache/",
    "/var/tmp/",
    "/tmp/",
    "/run/",
    "/proc/",
    "/sys/",
    "/dev/",
)

TIER_B_VOLATILE_EXACT: Set[str] = {
    "/var/lib/systemd/random-seed",
}

USRMERGE_TOP_DIRS: Set[str] = {"/bin", "/sbin", "/lib", "/lib64", "/lib32", "/libx32"}

# Unicode Bidirectional override / isolate / directional mark characters (RFC 8259 / Trojan Source)
BIDI_CONTROLS = frozenset(
    "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"
)

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


# =============================================================================
# Strict RFC 8259 Byte-Safe Path & JSON Sanitization Helpers
# =============================================================================

def has_bidi(text: str) -> bool:
    """Return True if text contains any Unicode Bidi override or control character."""
    return any(ch in BIDI_CONTROLS for ch in text)


def detect_bidi_codepoints(text: str) -> List[str]:
    """Return sorted unique U+XXXX codepoints for any Bidi controls found in text."""
    return sorted({f"U+{ord(ch):04X}" for ch in text if ch in BIDI_CONTROLS})


def sanitize_str_rfc8259(s: str) -> str:
    """
    Sanitize a Python string (possibly containing surrogateescape non-UTF-8
    POSIX filename bytes or C0/C1 control characters) into strict RFC 8259
    UTF-8 safe text:
      - Zero lone UTF-16 surrogates (0xD800..0xDFFF -> \\xHH)
      - All C0 (0x00..0x1F), DEL (0x7F), and C1 (0x80..0x9F) escaped as \\uHHHH
      - Preserves legitimate international UTF-8 (CJK, accented Latin, etc.)
      - Idempotent on already-sanitized strings and 100% parity with
        `hearthboot_crossview.sanitize_str_rfc8259`.
    """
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


def _contains_lone_surrogate(obj: Any) -> bool:
    """Detect lone UTF-16 surrogates anywhere in a decoded JSON structure."""
    if isinstance(obj, str):
        return any(0xD800 <= ord(ch) <= 0xDFFF for ch in obj)
    if isinstance(obj, dict):
        return any(_contains_lone_surrogate(k) or _contains_lone_surrogate(v) for k, v in obj.items())
    if isinstance(obj, list):
        return any(_contains_lone_surrogate(item) for item in obj)
    return False


def _sanitize_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return sanitize_str_rfc8259(obj)
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj).hex()
    if isinstance(obj, dict):
        return {
            sanitize_str_rfc8259(str(k)): _sanitize_obj(v)
            for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(obj, (list, tuple)):
        return [_sanitize_obj(x) for x in obj]
    return obj


def canonical_json_bytes(obj: Any) -> bytes:
    """
    Deterministic RFC 8259 canonical JSON bytes (sorted keys, compact
    separators, ASCII-escaped, NaN/Infinity forbidden, zero lone surrogates).
    Bit-for-bit identical to `hearthboot_crossview.canonical_json_bytes`.
    """
    clean = _sanitize_obj(obj)
    return json.dumps(
        clean,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def is_esp_random_seed(path: str) -> bool:
    """Case-insensitive FAT32 ESP loader/random-seed exclusion check."""
    norm = path.replace("\\", "/").lower().strip("/")
    return norm.endswith("loader/random-seed")


def canonicalize_path(path: str, usrmerge: bool = False) -> str:
    """Normalize a POSIX path to canonical leading-slash RFC 8259 safe form."""
    p = sanitize_str_rfc8259(path)
    while "//" in p:
        p = p.replace("//", "/")
    if not p.startswith("/"):
        p = "/" + p
    if len(p) > 1 and p.endswith("/"):
        p = p.rstrip("/")
    if usrmerge:
        for short, full in (
            ("/bin/", "/usr/bin/"),
            ("/sbin/", "/usr/sbin/"),
            ("/lib/", "/usr/lib/"),
            ("/lib64/", "/usr/lib64/"),
            ("/lib32/", "/usr/lib32/"),
            ("/libx32/", "/usr/libx32/"),
        ):
            if p.startswith(short):
                p = full + p[len(short):]
                break
    return p


def is_tier_a_path(path: str) -> bool:
    """Return True if a canonical POSIX path falls inside Tier A monitored scope."""
    p = canonicalize_path(path, usrmerge=False)
    if is_esp_random_seed(p) or p in TIER_B_VOLATILE_EXACT:
        return False
    for vp in TIER_B_VOLATILE_PREFIXES:
        if p.startswith(vp):
            return False
    if "/.cache/" in p:
        return False
    if p in TIER_A_EXACT_PATHS:
        return True
    for tp in TIER_A_PREFIXES:
        if p.startswith(tp):
            return True
    return False


def _minimal_prefix_roots(prefixes: Sequence[str]) -> List[str]:
    """Deduplicate overlapping directory prefixes so each directory is walked once."""
    normed = sorted({canonicalize_path(p) + "/" for p in prefixes if p})
    minimal: List[str] = []
    for p in normed:
        if not any(p.startswith(existing) for existing in minimal):
            minimal.append(p)
    return minimal


def compute_xattr_sha256(xattrs_hex: Optional[Dict[str, str]]) -> Optional[str]:
    """
    Deterministic SHA-256 over canonical sorted xattr {name: hex_value} map.
    Matches `hearthboot_crossview.compute_xattr_sha256` bit-for-bit.
    """
    if not xattrs_hex:
        return None
    canon = {sanitize_str_rfc8259(str(k)): str(v).lower() for k, v in sorted(xattrs_hex.items())}
    return hashlib.sha256(canonical_json_bytes(canon)).hexdigest()


def compute_snapshot_digest(snapshot: Dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest of a snapshot excluding 'signature'."""
    body = {k: v for k, v in snapshot.items() if k != "signature"}
    return hashlib.sha256(canonical_json_bytes(body)).hexdigest()


def _inode_type_str(mode: int) -> str:
    ft = stat.S_IFMT(mode)
    return {
        stat.S_IFREG: "reg",
        stat.S_IFDIR: "dir",
        stat.S_IFLNK: "lnk",
        stat.S_IFCHR: "chr",
        stat.S_IFBLK: "blk",
        stat.S_IFIFO: "fifo",
        stat.S_IFSOCK: "sock",
    }.get(ft, "unk")


# =============================================================================
# Safe Read-Only Key Loading & O_NOFOLLOW Filesystem Helpers
# =============================================================================

def load_lsk_key(key_file: Union[str, Path]) -> bytes:
    """
    Load an HMAC-SHA256-LSK signing/verification key from a regular file using
    O_NOFOLLOW. Supports either:
      - 64-char ASCII hex key (with optional trailing newline) -> decoded 32 bytes
      - Raw key bytes (16..4096 bytes)
    """
    path = Path(key_file)
    fd = os.open(path, PIN_OPEN_FLAGS)
    try:
        st = os.fstat(fd)
        bad_mode = (st.st_mode & 0o077) if os.geteuid() == 0 else (st.st_mode & 0o022)
        if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or bad_mode
                or (os.geteuid() == 0 and st.st_uid != 0) or st.st_size == 0 or st.st_size > 4096):
            raise ValueError(f"Invalid LSK key file type, owner, mode, or size: {path}")
        with open(f"/proc/self/fd/{fd}", "rb") as stream:
            raw = stream.read(4097)
    finally:
        os.close(fd)

    if len(raw) > 4096:
        raise ValueError("LSK key file exceeds 4096 byte limit")
    stripped = raw.strip()
    if len(stripped) == 64 and re.fullmatch(rb"[0-9a-fA-F]{64}", stripped):
        return bytes.fromhex(stripped.decode("ascii"))
    if len(raw) < 16:
        raise ValueError("LSK key must be at least 16 bytes")
    return raw


def _open_subpath_nofollow(root_fd: int, rel_parts: Sequence[str]) -> Tuple[int, Optional[str]]:
    """
    Walk directory components under `root_fd` strictly with O_NOFOLLOW.
    Returns `(dir_fd, None)` on success, or `(-1, reason)` if missing/symlink/error.
    Caller owns returned fd when >= 0.
    """
    cur_fd = os.dup(root_fd)
    try:
        for idx, part in enumerate(rel_parts):
            try:
                nxt = os.open(part, DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                os.close(cur_fd)
                return -1, "missing"
            except OSError as exc:
                os.close(cur_fd)
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    return -1, f"symlink_or_notdir:/{'/'.join(rel_parts[: idx + 1])}"
                return -1, f"open_error:/{'/'.join(rel_parts[: idx + 1])}"
            os.close(cur_fd)
            cur_fd = nxt
        return cur_fd, None
    except Exception:
        os.close(cur_fd)
        raise


def _read_small_file_under_root(root_fd: int, rel_path: str, max_bytes: int = 65536) -> Optional[bytes]:
    """Read a small regular file under root_fd strictly with O_NOFOLLOW."""
    parts = [p for p in rel_path.strip("/").split("/") if p]
    if not parts:
        return None
    dir_fd, err = _open_subpath_nofollow(root_fd, parts[:-1])
    if dir_fd < 0 or err is not None:
        return None
    try:
        pin = os.open(parts[-1], PIN_OPEN_FLAGS, dir_fd=dir_fd)
        try:
            st = os.fstat(pin)
            if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                return None
            with open(f"/proc/self/fd/{pin}", "rb") as stream:
                data = stream.read(max_bytes + 1)
            if len(data) > max_bytes:
                return None
            return data
        finally:
            os.close(pin)
    except OSError:
        return None
    finally:
        os.close(dir_fd)


def _read_virtual_small_under_root(root_fd: int, rel_path: str, max_bytes: int = 4096) -> Optional[bytes]:
    """Read a small virtual/procfs/sysfs file under root_fd with O_NOFOLLOW | O_NONBLOCK."""
    parts = [p for p in rel_path.strip("/").split("/") if p]
    if not parts:
        return None
    dir_fd, err = _open_subpath_nofollow(root_fd, parts[:-1])
    if dir_fd < 0 or err is not None:
        return None
    try:
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return None
            with os.fdopen(fd, "rb") as stream:
                fd = -1
                data = stream.read(max_bytes + 1)
            if len(data) > max_bytes:
                return None
            return data
        finally:
            if fd >= 0:
                os.close(fd)
    except OSError:
        return None
    finally:
        os.close(dir_fd)


def _parse_luks_header_keyslots(head: bytes, read_full_fn: Any) -> List[int]:
    """Parse active LUKS1 or LUKS2 keyslot IDs from a read-only header buffer."""
    if len(head) < 8 or head[:6] != _LUKS_MAGIC_PRIMARY:
        return []
    (version,) = struct.unpack_from(">H", head, 6)
    slots: Set[int] = set()
    if version == 1:
        if len(head) < 592:
            return []
        for idx in range(8):
            (active,) = struct.unpack_from(">I", head, 0xD0 + idx * 48)
            if active == _LUKS1_KEY_ENABLED:
                slots.add(idx)
        return sorted(slots)
    if version == 2:
        if len(head) < 4096:
            return []
        (hdr_size,) = struct.unpack_from(">Q", head, 0x08)
        if (
            hdr_size < _LUKS2_MIN_HDR_SIZE
            or hdr_size > _LUKS2_MAX_HDR_SIZE
            or (hdr_size & (hdr_size - 1)) != 0
        ):
            return []
        raw_hdr = read_full_fn(hdr_size)
        if not raw_hdr or len(raw_hdr) < 4096:
            return []
        json_area = raw_hdr[4096:]
        nul_pos = json_area.find(b"\x00")
        json_bytes = json_area[:nul_pos] if nul_pos >= 0 else json_area
        try:
            meta = json.loads(json_bytes.decode("utf-8", "strict"))
        except Exception:
            return []
        ks = meta.get("keyslots") if isinstance(meta, dict) else None
        if isinstance(ks, dict):
            for k in ks.keys():
                try:
                    sid = int(str(k))
                    if sid >= 0:
                        slots.add(sid)
                except ValueError:
                    continue
        return sorted(slots)
    return []


def _read_luks_device_keyslots(root_fd: int, dev_name: str) -> List[int]:
    """Safely read LUKS1/LUKS2 active keyslots from `dev/<dev_name>` under `root_fd`."""
    if not _SAFE_DEV_NAME_RE.fullmatch(dev_name):
        return []
    dev_dir_fd, err = _open_subpath_nofollow(root_fd, ("dev",))
    if dev_dir_fd < 0 or err is not None:
        return []
    fd = -1
    try:
        fd = os.open(dev_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dev_dir_fd)
        st = os.fstat(fd)
        if not (stat.S_ISBLK(st.st_mode) or stat.S_ISREG(st.st_mode)):
            return []
        head = os.pread(fd, 4096, 0)
        return _parse_luks_header_keyslots(
            head,
            lambda n: os.pread(fd, min(int(n), _LUKS2_MAX_HDR_SIZE), 0),
        )
    except OSError:
        return []
    finally:
        if fd >= 0:
            os.close(fd)
        os.close(dev_dir_fd)


def _collect_luks_active_keyslots(root_fd: int) -> List[int]:
    """
    Collect active LUKS1/LUKS2 keyslot indices strictly read-only from sysfs/dev
    under `root_fd`. Prefers real `sys/devices/virtual/block/<dm>` directories
    (avoiding O_NOFOLLOW failures on `/sys/block/dm-*` symlinks) and falls back
    to `sys/block/<dm>` for synthetic layouts.
    """
    slots: Set[int] = set()
    search_bases: List[Tuple[str, ...]] = []
    virt_fd, v_err = _open_subpath_nofollow(root_fd, ("sys", "devices", "virtual", "block"))
    if virt_fd >= 0 and v_err is None:
        search_bases.append(("sys", "devices", "virtual", "block"))
        os.close(virt_fd)
    blk_fd, b_err = _open_subpath_nofollow(root_fd, ("sys", "block"))
    if blk_fd >= 0 and b_err is None:
        search_bases.append(("sys", "block"))
        os.close(blk_fd)
    if not search_bases:
        return []

    seen_dm: Set[str] = set()
    for base_parts in search_bases:
        base_fd, err = _open_subpath_nofollow(root_fd, base_parts)
        if base_fd < 0 or err is not None:
            continue
        try:
            try:
                with os.scandir(base_fd) as it:
                    dm_names = sorted(
                        e.name for e in it if e.name.startswith("dm-") and _SAFE_DEV_NAME_RE.fullmatch(e.name)
                    )
            except OSError:
                continue
        finally:
            os.close(base_fd)

        base_str = "/".join(base_parts)
        for dm_name in dm_names:
            if dm_name in seen_dm:
                continue
            dm_uuid = _read_virtual_small_under_root(root_fd, f"{base_str}/{dm_name}/dm/uuid", max_bytes=256)
            if not dm_uuid:
                continue
            seen_dm.add(dm_name)
            if not (dm_uuid.startswith(b"CRYPT-LUKS1-") or dm_uuid.startswith(b"CRYPT-LUKS2-")):
                continue
            slaves_fd, s_err = _open_subpath_nofollow(root_fd, (*base_parts, dm_name, "slaves"))
            if slaves_fd < 0 or s_err is not None:
                continue
            try:
                with os.scandir(slaves_fd) as sit:
                    slave_names = sorted(e.name for e in sit if _SAFE_DEV_NAME_RE.fullmatch(e.name))
            except OSError:
                slave_names = []
            finally:
                os.close(slaves_fd)
            for slave in slave_names:
                for sid in _read_luks_device_keyslots(root_fd, slave):
                    slots.add(sid)
    return sorted(slots)


def _collect_default_live_claims(root_fd: int) -> Dict[str, Any]:
    """Collect lightweight, read-only live OS claims from root_fd when available."""
    claims: Dict[str, Any] = {}
    accounts_raw = _read_small_file_under_root(root_fd, "etc/passwd", max_bytes=1024 * 1024)
    if accounts_raw is not None:
        uid0: List[str] = []
        for line in accounts_raw.splitlines():
            fields = line.split(b":")
            if len(fields) >= 3 and fields[2].strip() == b"0":
                uid0.append(sanitize_str_rfc8259(os.fsdecode(fields[0])))
        claims["uid0_accounts"] = sorted(uid0)

    sb_raw = _read_virtual_small_under_root(
        root_fd,
        f"sys/firmware/efi/efivars/SecureBoot-{EFI_GLOBAL_GUID}",
        max_bytes=64,
    )
    if sb_raw is not None and len(sb_raw) == 5 and sb_raw[4] in (0, 1):
        claims["efi_secure_boot"] = int(sb_raw[4])

    pk_raw = _read_virtual_small_under_root(
        root_fd,
        f"sys/firmware/efi/efivars/PK-{EFI_GLOBAL_GUID}",
        max_bytes=262144,
    )
    if pk_raw is not None and len(pk_raw) > 4:
        claims["efi_pk_sha256"] = hashlib.sha256(pk_raw[4:]).hexdigest()

    db_raw = _read_virtual_small_under_root(
        root_fd,
        f"sys/firmware/efi/efivars/db-{EFI_IMAGE_SECURITY_DB_GUID}",
        max_bytes=262144,
    )
    if db_raw is None:
        db_raw = _read_virtual_small_under_root(
            root_fd,
            f"sys/firmware/efi/efivars/db-{EFI_GLOBAL_GUID}",
            max_bytes=262144,
        )
    if db_raw is not None and len(db_raw) > 4:
        claims["efi_db_sha256"] = hashlib.sha256(db_raw[4:]).hexdigest()

    bo_raw = _read_virtual_small_under_root(
        root_fd,
        f"sys/firmware/efi/efivars/BootOrder-{EFI_GLOBAL_GUID}",
        max_bytes=4096,
    )
    if bo_raw is not None and len(bo_raw) > 4:
        bo_payload = bo_raw[4:]
        if len(bo_payload) >= 2 and (len(bo_payload) % 2) == 0:
            claims["efi_boot_order"] = [
                f"{struct.unpack_from('<H', bo_payload, i)[0]:04X}"
                for i in range(0, len(bo_payload), 2)
            ]

    claims["luks_active_keyslots"] = _collect_luks_active_keyslots(root_fd)

    return claims


def _detect_usrmerge(root_fd: int) -> bool:
    for name in ("bin", "sbin", "lib", "lib64"):
        try:
            st = os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                return True
        except OSError:
            continue
    return False


def _read_xattrs_from_fd(fd: int) -> Dict[str, str]:
    """Read all extended attributes from an open regular file descriptor."""
    xattrs_hex: Dict[str, str] = {}
    if not hasattr(os, "listxattr") or not hasattr(os, "getxattr"):
        return xattrs_hex
    try:
        names = os.listxattr(fd)
    except OSError:
        return xattrs_hex
    for name in sorted(names):
        try:
            val = os.getxattr(fd, name)
            xattrs_hex[sanitize_str_rfc8259(str(name))] = val.hex()
        except OSError:
            continue
    return xattrs_hex


# =============================================================================
# Core O_NOFOLLOW Tier A Collector, Signer & Verifier
# =============================================================================

class _LiveTierACollector:
    def __init__(
        self,
        root_fd: int,
        *,
        tier_a_only: bool = True,
        max_file_bytes: int = MAX_FILE_HASH_BYTES,
        max_total_bytes: int = MAX_TOTAL_HASH_BYTES,
        max_entries: int = MAX_ENTRIES,
        extra_prefixes: Optional[Sequence[str]] = None,
        extra_exact_paths: Optional[Sequence[str]] = None,
    ) -> None:
        self.root_fd = root_fd
        self.tier_a_only = tier_a_only
        self.max_file_bytes = max_file_bytes
        self.remaining_bytes = max_total_bytes
        self.max_entries = max_entries
        self.extra_prefixes = tuple(extra_prefixes or ())
        self.extra_exact_paths = tuple(extra_exact_paths or ())

        self.entries_by_path: Dict[str, Dict[str, Any]] = {}
        self.raw_key_by_path: Dict[str, bytes] = {}
        self.gaps: Set[str] = set()
        self.bidi_detections: Set[str] = set()
        self.seen_dir_inodes: Set[Tuple[int, int]] = set()
        self.count = 0

    def _record_bidi(self, raw_text: str, safe_path: str) -> None:
        if has_bidi(raw_text):
            self.bidi_detections.add(safe_path)
            self.gaps.add("bidi:" + safe_path)

    def _inspect_entry(self, parent_fd: int, entry_name: str, raw_full_path: str) -> None:
        safe_path = canonicalize_path(raw_full_path, usrmerge=False)
        if is_esp_random_seed(safe_path) or safe_path in TIER_B_VOLATILE_EXACT:
            return
        if any(safe_path.startswith(vp) for vp in TIER_B_VOLATILE_PREFIXES) or "/.cache/" in safe_path:
            return

        if self.count >= self.max_entries:
            self.gaps.add("entry_limit_exceeded")
            return

        raw_bytes = os.fsencode(raw_full_path)
        self._record_bidi(raw_full_path, safe_path)

        try:
            st = os.stat(entry_name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            return
        except OSError:
            self.gaps.add("stat_error:" + safe_path)
            return

        if stat.S_ISDIR(st.st_mode):
            return

        prev_raw = self.raw_key_by_path.get(safe_path)
        if prev_raw is not None and prev_raw != raw_bytes:
            self.gaps.add("path_collision:" + safe_path)
            return
        if safe_path in self.entries_by_path:
            return

        self.count += 1
        self.raw_key_by_path[safe_path] = raw_bytes
        ftype = _inode_type_str(st.st_mode)
        sha256_hex: Optional[str] = None
        xattrs_hex: Dict[str, str] = {}
        link_target: Optional[str] = None

        if stat.S_ISLNK(st.st_mode):
            try:
                raw_target = os.readlink(entry_name, dir_fd=parent_fd)
                self._record_bidi(raw_target, safe_path)
                link_target = sanitize_str_rfc8259(raw_target)
            except OSError:
                self.gaps.add("readlink_error:" + safe_path)
        elif stat.S_ISREG(st.st_mode):
            if st.st_size > self.max_file_bytes:
                self.gaps.add("oversize:" + safe_path)
            elif st.st_size > self.remaining_bytes:
                self.gaps.add("byte_budget_exceeded:" + safe_path)
            else:
                pin = -1
                try:
                    pin = os.open(entry_name, PIN_OPEN_FLAGS, dir_fd=parent_fd)
                    pin_st = os.fstat(pin)
                    if not stat.S_ISREG(pin_st.st_mode) or not os.path.samestat(st, pin_st):
                        self.gaps.add("unstable:" + safe_path)
                    else:
                        h = hashlib.sha256()
                        read_bytes = 0
                        with open(f"/proc/self/fd/{pin}", "rb") as stream:
                            while True:
                                chunk = stream.read(65536)
                                if not chunk:
                                    break
                                read_bytes += len(chunk)
                                if read_bytes > self.max_file_bytes:
                                    raise ValueError("file grew past max_file_bytes")
                                h.update(chunk)
                            xattrs_hex = _read_xattrs_from_fd(stream.fileno())
                            after_st = os.fstat(stream.fileno())
                        if read_bytes != st.st_size or after_st.st_ctime_ns != st.st_ctime_ns:
                            self.gaps.add("unstable:" + safe_path)
                            st = after_st
                        self.remaining_bytes = max(0, self.remaining_bytes - read_bytes)
                        sha256_hex = h.hexdigest()
                except (OSError, ValueError):
                    self.gaps.add("read_error:" + safe_path)
                finally:
                    if pin >= 0:
                        os.close(pin)
        else:
            # Special file (FIFO, device, socket) - NEVER open; record metadata + gap.
            self.gaps.add("special_file:" + safe_path)

        rec: Dict[str, Any] = {
            "vol": "root",
            "path": safe_path,
            "ino": int(st.st_ino),
            "type": ftype,
            "size": int(st.st_size),
            "mode": f"0{st.st_mode:o}",
            "uid": int(st.st_uid),
            "gid": int(st.st_gid),
            "mtime_ns": int(st.st_mtime_ns),
            "ctime_ns": int(st.st_ctime_ns),
            "sha256": sha256_hex,
            "xattr_sha256": compute_xattr_sha256(xattrs_hex),
            "xattrs_hex": xattrs_hex,
        }
        if link_target is not None:
            rec["link_target"] = link_target
        self.entries_by_path[safe_path] = rec

    def _walk_dir(self, start_fd: int, start_raw_path: str, initial_depth: int = 0) -> None:
        stack: List[Tuple[int, str, int]] = [(start_fd, start_raw_path.rstrip("/"), initial_depth)]
        while stack:
            cur_fd, cur_raw_dir, depth = stack.pop()
            try:
                if depth > MAX_DIR_DEPTH:
                    self.gaps.add("depth_limit:" + canonicalize_path(cur_raw_dir or "/"))
                    continue
                try:
                    dir_st = os.fstat(cur_fd)
                except OSError:
                    continue
                dir_key = (dir_st.st_dev, dir_st.st_ino)
                if dir_key in self.seen_dir_inodes:
                    continue
                self.seen_dir_inodes.add(dir_key)

                try:
                    with os.scandir(cur_fd) as it:
                        children = sorted(it, key=lambda e: os.fsencode(e.name))
                except OSError:
                    self.gaps.add("scandir_error:" + canonicalize_path(cur_raw_dir or "/"))
                    continue

                for child in children:
                    if self.count >= self.max_entries:
                        self.gaps.add("entry_limit_exceeded")
                        break
                    child_raw_path = f"{cur_raw_dir}/{child.name}"
                    safe_child = canonicalize_path(child_raw_path, usrmerge=False)
                    if is_esp_random_seed(safe_child) or safe_child in TIER_B_VOLATILE_EXACT:
                        continue
                    if any(safe_child.startswith(vp) for vp in TIER_B_VOLATILE_PREFIXES) or "/.cache/" in safe_child:
                        continue
                    self._record_bidi(child_raw_path, safe_child)
                    try:
                        st = os.stat(child.name, dir_fd=cur_fd, follow_symlinks=False)
                    except OSError:
                        self.gaps.add("stat_error:" + safe_child)
                        continue
                    if stat.S_ISDIR(st.st_mode):
                        try:
                            sub_fd = os.open(child.name, DIR_OPEN_FLAGS, dir_fd=cur_fd)
                            stack.append((sub_fd, child_raw_path, depth + 1))
                        except OSError:
                            self.gaps.add("open_dir_error:" + safe_child)
                    else:
                        self._inspect_entry(cur_fd, child.name, child_raw_path)
            finally:
                os.close(cur_fd)

    def _is_usrmerge_dir_symlink(self, clean_dir: str) -> bool:
        if clean_dir not in USRMERGE_TOP_DIRS:
            return False
        name = clean_dir.lstrip("/")
        try:
            return os.readlink(name, dir_fd=self.root_fd) in (f"usr/{name}", f"/usr/{name}")
        except OSError:
            return False

    def collect(self) -> Tuple[List[Dict[str, Any]], List[str], List[str]]:
        if not self.tier_a_only:
            self._walk_dir(os.dup(self.root_fd), "", 0)
        else:
            exact_paths = sorted(set(TIER_A_EXACT_PATHS) | set(self.extra_exact_paths))
            for exact in exact_paths:
                parts = [p for p in exact.strip("/").split("/") if p]
                if not parts:
                    continue
                parent_fd, err = _open_subpath_nofollow(self.root_fd, parts[:-1])
                if parent_fd < 0:
                    if err and err != "missing":
                        self.gaps.add(err)
                    continue
                try:
                    self._inspect_entry(parent_fd, parts[-1], "/" + "/".join(parts))
                finally:
                    os.close(parent_fd)

            prefixes = _minimal_prefix_roots(list(TIER_A_PREFIXES) + list(self.extra_prefixes))
            for pref in prefixes:
                clean_dir = pref.rstrip("/")
                parts = [p for p in clean_dir.strip("/").split("/") if p]
                if not parts:
                    continue
                dir_fd, err = _open_subpath_nofollow(self.root_fd, parts)
                if dir_fd >= 0:
                    self._walk_dir(dir_fd, clean_dir, len(parts))
                elif err and err != "missing" and not self._is_usrmerge_dir_symlink(clean_dir):
                    self.gaps.add(err)

        inventory = sorted(self.entries_by_path.values(), key=lambda e: (e["vol"], e["path"]))
        return inventory, sorted(self.gaps), sorted(self.bidi_detections)


def sign_live_snapshot(
    snapshot_body: Dict[str, Any],
    signing_key: bytes,
    *,
    alg: str = DEFAULT_SIG_ALG,
    key_handle: str = DEFAULT_KEY_HANDLE,
) -> Dict[str, Any]:
    """
    Sign a `hearthboot-live-snap-v1` document using HMAC-SHA256-LSK (or HMAC-SHA256).
    Returns a new signed dict without mutating `snapshot_body`.
    """
    if alg not in ("HMAC-SHA256-LSK", "HMAC-SHA256"):
        raise ValueError(f"Unsupported signing algorithm: {alg}")
    if not isinstance(signing_key, (bytes, bytearray)) or len(signing_key) == 0:
        raise ValueError("signing_key must be non-empty bytes")
    body = {k: v for k, v in snapshot_body.items() if k != "signature"}
    body["sig_alg"] = alg
    payload = canonical_json_bytes(body)
    sig_hex = hmac.new(bytes(signing_key), payload, hashlib.sha256).hexdigest()
    signed = dict(body)
    signed["signature"] = {
        "alg": alg,
        "key_handle": str(key_handle),
        "sig_hex": sig_hex,
    }
    return signed


def sign_live_snapshot_tpm2(
    snapshot_body: Dict[str, Any],
    *,
    alg: str = DEFAULT_SIG_ALG,
    tpm_device: str = tpm2_lsk.DEFAULT_TPM_DEVICE,
    tpm_handle: int = tpm2_lsk.LSK_HANDLE,
    tpm_auth: bytes = b"",
    tpm_transport: Optional[tpm2_lsk.TpmTransport] = None,
) -> Dict[str, Any]:
    """
    Sign a `hearthboot-live-snap-v1` document inside TPM 2.0 hardware using
    `TPM2_HMAC_Start`/`SequenceUpdate`/`SequenceComplete` on `tpm_handle`.
    Sets `tpm_backed=True` and `signature.key_handle=f"0x{tpm_handle:08x}"`.
    """
    if alg not in ("HMAC-SHA256-LSK", "HMAC-SHA256"):
        raise ValueError(f"Unsupported signing algorithm: {alg}")
    body = {k: v for k, v in snapshot_body.items() if k != "signature"}
    body["sig_alg"] = alg
    body["tpm_backed"] = True
    payload = canonical_json_bytes(body)
    sig_hex, err = tpm2_lsk.try_sign_hmac_tpm2(
        payload,
        device_path=tpm_device,
        handle=tpm_handle,
        auth=tpm_auth,
        transport=tpm_transport,
    )
    if sig_hex is None:
        raise tpm2_lsk.Tpm2Error(err or "TPM2 HMAC signing failed")
    signed = dict(body)
    signed["signature"] = {
        "alg": alg,
        "key_handle": f"0x{tpm_handle:08x}",
        "sig_hex": sig_hex,
    }
    return signed


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-RFC-8259 JSON constant forbidden: {token}")


def _has_valid_baseline_live_claim(claims: Any) -> bool:
    """Return True when `live_claims` contains at least one valid firmware/LUKS baseline claim."""
    if not isinstance(claims, dict) or not claims:
        return False
    sb = claims.get("efi_secure_boot")
    if isinstance(sb, int) and not isinstance(sb, bool) and sb in (0, 1):
        return True
    luks = claims.get("luks_active_keyslots")
    if isinstance(luks, list) and all(isinstance(x, int) and not isinstance(x, bool) and x >= 0 for x in luks):
        return True
    for hash_key in ("efi_pk_sha256", "efi_db_sha256"):
        val = claims.get(hash_key)
        if isinstance(val, str) and bool(val.strip()):
            return True
    bo = claims.get("efi_boot_order")
    if isinstance(bo, list) and len(bo) > 0 and all(isinstance(x, str) for x in bo):
        return True
    return False


def verify_live_snapshot(
    raw_or_dict: Any,
    verify_key: Optional[bytes] = None,
    prev_snapshot_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Strict fail-closed verification of a `hearthboot-live-snap-v1` snapshot.

    Validates:
      1. Strict RFC 8259 UTF-8 JSON parsing (no NaN/Infinity, zero lone surrogates)
      2. Structural schema (`schema == "hearthboot-live-snap-v1"`, required fields/types)
      3. Cryptographic HMAC-SHA256-LSK / HMAC-SHA256 signature (`CV_SNAPSHOT_SIG_INVALID`)
      4. Monotonic `snap_seq`, hash-chain `prev_snap_sha256`, and non-decreasing
         `utc_epoch_ns` against `prev_snapshot_meta`
      5. Internal causal sanity (no entry `ctime_ns > utc_epoch_ns`)
    """
    findings: List[Dict[str, Any]] = []

    def _fail(
        code: str,
        severity: str,
        summary: str,
        evidence: Dict[str, Any],
        aliases: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        findings.append({
            "code": code,
            "aliases": list(aliases or []),
            "severity": severity,
            "category": "cross_view_snapshot",
            "summary": summary,
            "evidence": evidence,
        })
        return {
            "valid": False,
            "snapshot": None,
            "snap_sha256": None,
            "findings": findings,
        }

    # 1. Strict RFC 8259 parse
    if isinstance(raw_or_dict, (bytes, bytearray)):
        try:
            text = bytes(raw_or_dict).decode("utf-8", "strict")
            doc = json.loads(text, parse_constant=_reject_json_constant)
        except Exception as exc:
            return _fail(
                "CV_SNAPSHOT_MALFORMED",
                "HIGH_RISK",
                f"Snapshot JSON decode error: {exc}",
                {"error": str(exc)},
                ["CV_SNAPSHOT_CHAIN_BROKEN"],
            )
    elif isinstance(raw_or_dict, str):
        try:
            raw_or_dict.encode("utf-8", "strict")
            doc = json.loads(raw_or_dict, parse_constant=_reject_json_constant)
        except Exception as exc:
            return _fail(
                "CV_SNAPSHOT_MALFORMED",
                "HIGH_RISK",
                f"Snapshot JSON decode error: {exc}",
                {"error": str(exc)},
                ["CV_SNAPSHOT_CHAIN_BROKEN"],
            )
    elif isinstance(raw_or_dict, dict):
        doc = raw_or_dict
    else:
        return _fail(
            "CV_SNAPSHOT_MALFORMED",
            "HIGH_RISK",
            "Snapshot must be JSON bytes, str, or dict",
            {"type": type(raw_or_dict).__name__},
            ["CV_SNAPSHOT_CHAIN_BROKEN"],
        )

    if _contains_lone_surrogate(doc):
        return _fail(
            "CV_SNAPSHOT_MALFORMED",
            "HIGH_RISK",
            "Snapshot contains forbidden lone UTF-16 surrogates (RFC 8259 violation)",
            {"reason": "lone_surrogate"},
            ["CV_SNAPSHOT_CHAIN_BROKEN"],
        )

    # 2. Structural schema validation
    if not isinstance(doc, dict) or doc.get("schema") != SNAPSHOT_SCHEMA:
        return _fail(
            "CV_SNAPSHOT_MALFORMED",
            "HIGH_RISK",
            f"Invalid or missing snapshot schema (expected {SNAPSHOT_SCHEMA})",
            {"schema": doc.get("schema") if isinstance(doc, dict) else None},
            ["CV_SNAPSHOT_CHAIN_BROKEN"],
        )

    required_fields: Tuple[Tuple[str, type], ...] = (
        ("snap_seq", int),
        ("prev_snap_sha256", str),
        ("utc_epoch_ns", int),
        ("quiesced", bool),
        ("tier_a_inventory", list),
        ("signature", dict),
    )
    for fname, ftype in required_fields:
        val = doc.get(fname)
        if val is None or not isinstance(val, ftype) or (ftype is int and isinstance(val, bool)):
            return _fail(
                "CV_SNAPSHOT_MALFORMED",
                "HIGH_RISK",
                f"Snapshot field '{fname}' missing or wrong type (expected {ftype.__name__})",
                {"field": fname, "actual_type": type(val).__name__},
                ["CV_SNAPSHOT_CHAIN_BROKEN"],
            )

    if doc["snap_seq"] < 0 or doc["utc_epoch_ns"] < 0:
        return _fail(
            "CV_SNAPSHOT_MALFORMED",
            "HIGH_RISK",
            "Negative snap_seq or utc_epoch_ns",
            {"snap_seq": doc["snap_seq"], "utc_epoch_ns": doc["utc_epoch_ns"]},
        )

    prev_hex = doc["prev_snap_sha256"]
    if not _HEX64_RE.fullmatch(prev_hex):
        return _fail(
            "CV_SNAPSHOT_MALFORMED",
            "HIGH_RISK",
            "Malformed prev_snap_sha256 hex digest",
            {"prev_snap_sha256": sanitize_str_rfc8259(prev_hex[:80])},
        )

    for idx, item in enumerate(doc["tier_a_inventory"]):
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            return _fail(
                "CV_SNAPSHOT_MALFORMED",
                "HIGH_RISK",
                f"Malformed tier_a_inventory entry at index {idx}",
                {"index": idx},
            )

    # 3. Cryptographic signature verification
    sig_obj = doc["signature"]
    alg = sig_obj.get("alg")
    sig_hex = sig_obj.get("sig_hex")
    if not isinstance(alg, str) or not isinstance(sig_hex, str) or not sig_hex:
        return _fail(
            "CV_SNAPSHOT_SIG_INVALID",
            "CRITICAL_COMPROMISE",
            "Missing signature alg or sig_hex",
            {"signature": sig_obj},
            ["CV_SNAPSHOT_CHAIN_BROKEN"],
        )

    if "sig_alg" in doc and doc["sig_alg"] != alg:
        return _fail(
            "CV_SNAPSHOT_SIG_INVALID",
            "CRITICAL_COMPROMISE",
            "Mismatched top-level sig_alg and signature.alg",
            {"sig_alg": doc["sig_alg"], "signature_alg": alg},
            ["CV_SNAPSHOT_CHAIN_BROKEN"],
        )

    body = {k: v for k, v in doc.items() if k != "signature"}
    payload_bytes = canonical_json_bytes(body)
    snap_sha256 = hashlib.sha256(payload_bytes).hexdigest()

    if alg not in ("HMAC-SHA256", "HMAC-SHA256-LSK"):
        return _fail("CV_SNAPSHOT_SIG_INVALID", "CRITICAL_COMPROMISE",
                     f"Unsupported snapshot signature algorithm ({alg})",
                     {"alg": alg, "snap_seq": doc["snap_seq"], "snap_sha256": snap_sha256}, ["CV_SNAPSHOT_CHAIN_BROKEN"])
    if verify_key is not None:
        sig_ok = False
        try:
            if isinstance(verify_key, (bytes, bytearray)):
                expected = hmac.new(bytes(verify_key), payload_bytes, hashlib.sha256).digest()
                sig_ok = hmac.compare_digest(expected, bytes.fromhex(sig_hex))
        except Exception:
            sig_ok = False
        if not sig_ok:
            return _fail("CV_SNAPSHOT_SIG_INVALID", "CRITICAL_COMPROMISE",
                         f"Live snapshot cryptographic signature verification failed ({alg})",
                         {"alg": alg, "snap_seq": doc["snap_seq"], "snap_sha256": snap_sha256}, ["CV_SNAPSHOT_CHAIN_BROKEN"])
    else:
        return _fail("CV_SNAPSHOT_SIG_UNVERIFIED", "HIGH_RISK",
                     f"Live snapshot claims signature ({alg}) but no verification key was supplied",
                     {"alg": alg, "snap_seq": doc["snap_seq"], "snap_sha256": snap_sha256}, ["CV_SNAPSHOT_CHAIN_BROKEN"])

    # 4. Hash-chain, sequence, and timestamp monotonicity checks
    if prev_snapshot_meta is not None:
        prev_seq = prev_snapshot_meta.get("snap_seq")
        if prev_seq is not None and int(doc["snap_seq"]) <= int(prev_seq):
            findings.append({
                "code": "CV_SNAPSHOT_SEQ_ROLLBACK",
                "aliases": ["CV_SNAPSHOT_CHAIN_BROKEN"],
                "severity": "HIGH_RISK",
                "category": "cross_view_snapshot",
                "summary": f"Live snapshot sequence rolled back or replayed: current={doc['snap_seq']} <= previous={prev_seq}",
                "evidence": {"current_seq": doc["snap_seq"], "previous_seq": int(prev_seq)},
            })

        expected_prev_hash = prev_snapshot_meta.get("snap_sha256")
        if expected_prev_hash is not None and doc["prev_snap_sha256"].lower() != str(expected_prev_hash).lower():
            findings.append({
                "code": "CV_SNAPSHOT_CHAIN_BROKEN",
                "aliases": [],
                "severity": "HIGH_RISK",
                "category": "cross_view_snapshot",
                "summary": "Live snapshot hash chain broken: prev_snap_sha256 does not match prior snapshot digest",
                "evidence": {
                    "claimed_prev_sha256": doc["prev_snap_sha256"].lower(),
                    "expected_prev_sha256": str(expected_prev_hash).lower(),
                    "snap_seq": doc["snap_seq"],
                },
            })

        prev_ts = prev_snapshot_meta.get("utc_epoch_ns")
        if prev_ts is not None and int(prev_ts) > 0 and int(doc["utc_epoch_ns"]) < int(prev_ts):
            findings.append({
                "code": "CV_SNAPSHOT_TIMESTAMP_ROLLBACK",
                "aliases": [],
                "severity": "CRITICAL_COMPROMISE",
                "category": "cross_view_snapshot",
                "summary": f"Live snapshot timestamp T_snap rolled back ({doc['utc_epoch_ns']} < {int(prev_ts)})",
                "evidence": {
                    "t_snap_ns": int(doc["utc_epoch_ns"]),
                    "prev_utc_epoch_ns": int(prev_ts),
                    "snap_seq": doc["snap_seq"],
                },
            })

    # 5. Internal causal timestamp sanity: no file inside V_live can have ctime_ns > T_snap
    t_snap_doc = int(doc["utc_epoch_ns"])
    if t_snap_doc > 0:
        future_entries = [
            str(it.get("path", ""))
            for it in doc["tier_a_inventory"]
            if isinstance(it.get("ctime_ns"), int)
            and not isinstance(it.get("ctime_ns"), bool)
            and int(it["ctime_ns"]) > t_snap_doc
        ]
        if future_entries:
            findings.append({
                "code": "CV_SNAPSHOT_TIMESTAMP_STALE",
                "aliases": [],
                "severity": "CRITICAL_COMPROMISE",
                "category": "cross_view_snapshot",
                "summary": f"Live snapshot T_snap ({t_snap_doc}) predates {len(future_entries)} entry ctime(s)",
                "evidence": {
                    "t_snap_ns": t_snap_doc,
                    "future_entry_count": len(future_entries),
                    "sample_paths": future_entries[:8],
                },
            })

    # 6. Baseline firmware/LUKS live_claims integrity check (prevents drift suppression via live_claims={})
    live_claims_obj = doc.get("live_claims")
    if not _has_valid_baseline_live_claim(live_claims_obj):
        present_keys = sorted(live_claims_obj.keys()) if isinstance(live_claims_obj, dict) else []
        findings.append({
            "code": "CV_FIRMWARE_CLAIM_MISSING",
            "aliases": ["CV_FIRMWARE_BOOT_DRIFT"],
            "severity": "HIGH_RISK",
            "category": "cross_view_snapshot",
            "summary": "Live snapshot live_claims is empty or missing baseline firmware/LUKS claims",
            "evidence": {
                "present_keys": present_keys,
                "expected_any_of": list(BASELINE_LIVE_CLAIM_KEYS),
            },
        })

    return {
        "valid": len(findings) == 0,
        "snapshot": doc,
        "snap_sha256": snap_sha256,
        "findings": findings,
    }


def load_previous_snapshot_meta(
    prev_path: Union[str, Path],
    verify_key: Optional[bytes] = None,
) -> Dict[str, Any]:
    """Load and verify a prior snapshot file to extract chain metadata."""
    path = Path(prev_path)
    fd = os.open(path, PIN_OPEN_FLAGS)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 64 * 1024 * 1024:
            raise ValueError(f"Invalid previous snapshot file: {path}")
        with open(f"/proc/self/fd/{fd}", "rb") as stream:
            raw = stream.read(64 * 1024 * 1024 + 1)
    finally:
        os.close(fd)

    res = verify_live_snapshot(raw, verify_key=verify_key)
    if not res["valid"] or res["snapshot"] is None or res["snap_sha256"] is None:
        codes = [f["code"] for f in res["findings"]]
        raise ValueError(f"Previous snapshot verification failed: {codes}")

    doc = res["snapshot"]
    return {
        "snap_seq": int(doc["snap_seq"]),
        "snap_sha256": str(res["snap_sha256"]),
        "utc_epoch_ns": int(doc["utc_epoch_ns"]),
    }


def write_snapshot_atomic(
    snapshot: Dict[str, Any],
    out_path: Union[str, Path],
    *,
    mode: int = 0o600,
    ring_dir: Optional[Union[str, Path]] = None,
    keep_ring: int = 8,
) -> bytes:
    """
    Atomically write a canonical RFC 8259 JSON snapshot to `out_path` with
    fchmod + fsync + os.replace + parent-dir fsync. Optionally archive a
    monotonic copy into `ring_dir` (retaining the latest `keep_ring` files).
    """
    raw = canonical_json_bytes(snapshot) + b"\n"
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)

    def _atomic_write(dest: Path, data: bytes) -> None:
        tmp_path: Optional[str] = None
        try:
            with tempfile.NamedTemporaryFile(mode="wb", dir=dest.parent, prefix=".cvsnap.", delete=False) as tf:
                tmp_path = tf.name
                tf.write(data)
                tf.flush()
                os.fchmod(tf.fileno(), mode)
                os.fsync(tf.fileno())
            os.replace(tmp_path, dest)
            tmp_path = None
            dfd = os.open(dest.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        finally:
            if tmp_path is not None:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    _atomic_write(target, raw)

    if ring_dir is not None and keep_ring > 0:
        rdir = Path(ring_dir)
        rdir.mkdir(parents=True, exist_ok=True)
        seq = int(snapshot.get("snap_seq", 0))
        slot_path = rdir / f"snap_{seq:08d}.json"
        _atomic_write(slot_path, raw)
        archived = sorted(rdir.glob("snap_*.json"))
        if len(archived) > keep_ring:
            for old in archived[: len(archived) - keep_ring]:
                try:
                    old.unlink()
                except OSError:
                    pass

    return raw


def collect_live_snapshot(
    root: Union[str, Path] = "/",
    signing_key: Optional[bytes] = None,
    *,
    quiesced: bool = False,
    sync_fs: bool = False,
    prev_snapshot: Optional[Union[Dict[str, Any], str, Path]] = None,
    snap_seq: Optional[int] = None,
    prev_snap_sha256: Optional[str] = None,
    utc_epoch_ns: Optional[int] = None,
    ledger_seq: int = 0,
    ledger_head: str = GENESIS_HASH,
    machine_id_hash: Optional[str] = None,
    boot_id: Optional[str] = None,
    kernel_release: Optional[str] = None,
    live_claims: Optional[Dict[str, Any]] = None,
    sig_alg: str = DEFAULT_SIG_ALG,
    key_handle: str = DEFAULT_KEY_HANDLE,
    tpm_backed: bool = False,
    require_tpm: bool = False,
    tpm_device: str = tpm2_lsk.DEFAULT_TPM_DEVICE,
    tpm_handle: int = tpm2_lsk.LSK_HANDLE,
    tpm_transport: Optional[tpm2_lsk.TpmTransport] = None,
    tier_a_only: bool = True,
    extra_prefixes: Optional[Sequence[str]] = None,
    extra_exact_paths: Optional[Sequence[str]] = None,
    max_file_bytes: int = MAX_FILE_HASH_BYTES,
    max_total_bytes: int = MAX_TOTAL_HASH_BYTES,
    max_entries: int = MAX_ENTRIES,
) -> Dict[str, Any]:
    """
    Collect a canonical, read-only, O_NOFOLLOW-pinned `hearthboot-live-snap-v1`
    Tier A live-OS view snapshot.

    If `signing_key` is provided (bytes), returns a signed snapshot dictionary
    with `signature = {"alg": sig_alg, "key_handle": key_handle, "sig_hex": ...}`.
    If `prev_snapshot` is provided (either a previous snapshot dict, a prior
    metadata dict with `snap_seq`/`snap_sha256`, or a Path to a previous snapshot
    file), automatically increments `snap_seq` and sets `prev_snap_sha256`.
    """
    if quiesced and sync_fs and hasattr(os, "sync"):
        os.sync()

    # Resolve hash-chain predecessor metadata
    prev_meta: Optional[Dict[str, Any]] = None
    if isinstance(prev_snapshot, (str, Path)):
        prev_meta = load_previous_snapshot_meta(prev_snapshot, verify_key=signing_key)
    elif isinstance(prev_snapshot, dict):
        if prev_snapshot.get("schema") == SNAPSHOT_SCHEMA:
            prev_meta = {
                "snap_seq": int(prev_snapshot["snap_seq"]),
                "snap_sha256": compute_snapshot_digest(prev_snapshot),
                "utc_epoch_ns": int(prev_snapshot.get("utc_epoch_ns", 0)),
            }
        elif "snap_seq" in prev_snapshot and "snap_sha256" in prev_snapshot:
            prev_meta = {
                "snap_seq": int(prev_snapshot["snap_seq"]),
                "snap_sha256": str(prev_snapshot["snap_sha256"]).lower(),
                "utc_epoch_ns": int(prev_snapshot.get("utc_epoch_ns", 0)),
            }
        else:
            raise ValueError("Invalid prev_snapshot dict: missing schema or snap_seq/snap_sha256")

    resolved_seq = snap_seq if snap_seq is not None else ((prev_meta["snap_seq"] + 1) if prev_meta else 1)
    resolved_prev_hash = (
        str(prev_snap_sha256).lower()
        if prev_snap_sha256 is not None
        else (prev_meta["snap_sha256"] if prev_meta else GENESIS_HASH)
    )
    if resolved_seq < 1:
        raise ValueError("snap_seq must be >= 1")
    if not _HEX64_RE.fullmatch(resolved_prev_hash):
        raise ValueError("prev_snap_sha256 must be a 64-character hex digest")

    root_path = Path(root)
    root_fd = os.open(root_path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        usrmerge = _detect_usrmerge(root_fd)

        if machine_id_hash is None:
            mid = _read_small_file_under_root(root_fd, "etc/machine-id", max_bytes=128)
            machine_id_hash = hashlib.sha256(mid.strip()).hexdigest() if mid and mid.strip() else GENESIS_HASH

        if boot_id is None:
            bid = _read_virtual_small_under_root(root_fd, "proc/sys/kernel/random/boot_id", max_bytes=128)
            boot_id = sanitize_str_rfc8259(bid.strip().decode("ascii", "replace")) if bid and bid.strip() else DEFAULT_BOOT_ID

        if kernel_release is None:
            try:
                kernel_release = sanitize_str_rfc8259(os.uname().release)
            except OSError:
                kernel_release = "unknown"

        claims = dict(live_claims) if live_claims is not None else _collect_default_live_claims(root_fd)

        collector = _LiveTierACollector(
            root_fd,
            tier_a_only=tier_a_only,
            max_file_bytes=max_file_bytes,
            max_total_bytes=max_total_bytes,
            max_entries=max_entries,
            extra_prefixes=extra_prefixes,
            extra_exact_paths=extra_exact_paths,
        )
        inventory, gaps, bidi_detections = collector.collect()
    finally:
        os.close(root_fd)

    # Capture timestamp AFTER scanning so normal live files satisfy ctime_ns <= utc_epoch_ns
    if utc_epoch_ns is None:
        now_ns = time.time_ns()
        if prev_meta is not None and int(prev_meta.get("utc_epoch_ns", 0)) > now_ns:
            now_ns = int(prev_meta["utc_epoch_ns"])
        utc_epoch_ns = now_ns

    captured_unix = int(utc_epoch_ns) // 1_000_000_000
    captured_utc = datetime.fromtimestamp(captured_unix, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    doc: Dict[str, Any] = {
        "schema": SNAPSHOT_SCHEMA,
        "format": SNAPSHOT_SCHEMA,
        "machine_id_hash": str(machine_id_hash).lower(),
        "boot_id": sanitize_str_rfc8259(str(boot_id)),
        "snap_seq": int(resolved_seq),
        "prev_snap_sha256": resolved_prev_hash,
        "ledger_seq": int(ledger_seq),
        "ledger_head": str(ledger_head).lower(),
        "utc_epoch_ns": int(utc_epoch_ns),
        "captured_utc": captured_utc,
        "captured_unix": captured_unix,
        "quiesced": bool(quiesced),
        "kernel_release": sanitize_str_rfc8259(str(kernel_release)),
        "usrmerge": bool(usrmerge),
        "live_claims": claims,
        "sig_alg": sig_alg,
        "tpm_backed": bool(tpm_backed),
        "gaps": gaps,
        "bidi_detections": bidi_detections,
        "tier_a_inventory": inventory,
    }

    # Honor explicit signing_key ahead of hardware TPM 2.0 LSK unless require_tpm=True
    # (which explicitly demands hardware TPM signing and fails closed if unavailable).
    if require_tpm or (signing_key is None and tpm_transport is not None):
        try:
            return sign_live_snapshot_tpm2(
                doc,
                alg=sig_alg,
                tpm_device=tpm_device,
                tpm_handle=tpm_handle,
                tpm_transport=tpm_transport,
            )
        except tpm2_lsk.Tpm2Error as exc:
            if require_tpm:
                raise RuntimeError(f"TPM2 LSK signing required (--require-tpm) but unavailable: {exc}") from exc

    if signing_key is not None:
        doc["tpm_backed"] = False
        return sign_live_snapshot(doc, signing_key, alg=sig_alg, key_handle=key_handle)
    doc["sig_alg"] = "NONE"
    doc["tpm_backed"] = False
    return doc


# =============================================================================
# CLI Entry Point
# =============================================================================

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="HearthAV Live-to-Offline Cross-View Snapshot Bridge (hearthboot-live-snap-v1)"
    )
    parser.add_argument("--root", default="/", help="Root filesystem directory to inspect (default: /)")
    parser.add_argument("--out", help="Output path for signed snapshot JSON (or '-' for stdout)")
    parser.add_argument("--key-file", help="Path to HMAC-SHA256-LSK key file (64-hex or >=16 raw bytes)")
    parser.add_argument("--quiesced", action="store_true", help="Mark snapshot as quiesced (systemd-shutdown hook)")
    parser.add_argument("--sync", action="store_true", help="Call os.sync() before quiesced capture")
    parser.add_argument("--prev", help="Explicit previous snapshot JSON path for hash chaining")
    parser.add_argument("--ring-dir", help="Optional directory for rotated snap_XXXXXXXX.json archive ring")
    parser.add_argument("--keep-ring", type=int, default=8, help="Number of rotated snapshots to keep in --ring-dir")
    parser.add_argument("--key-handle", default=DEFAULT_KEY_HANDLE, help="Key handle label stored in signature")
    parser.add_argument("--require-tpm", action="store_true", help="Fail closed unless hardware TPM 2.0 LSK signs the snapshot")
    parser.add_argument("--tpm-device", default=tpm2_lsk.DEFAULT_TPM_DEVICE, help="TPM 2.0 device path (default: /dev/tpmrm0)")
    parser.add_argument("--tpm-handle", default=f"0x{tpm2_lsk.LSK_HANDLE:08x}", help="Provisioned TPM 2.0 LSK persistent handle (default: 0x81000042)")
    parser.add_argument("--all-files", action="store_true", help="Walk entire --root instead of Tier A paths only")
    parser.add_argument("--verify", metavar="FILE", help="Verify an existing snapshot JSON file and print JSON report")
    args = parser.parse_args(argv)

    key_bytes = load_lsk_key(args.key_file) if args.key_file else None
    tpm_handle_int = int(str(args.tpm_handle), 0)

    if args.verify:
        prev_meta = load_previous_snapshot_meta(args.prev, verify_key=key_bytes) if args.prev else None
        vfd = os.open(args.verify, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            vst = os.fstat(vfd)
            if not stat.S_ISREG(vst.st_mode) or vst.st_size > 32 * 1024**2:
                raise ValueError("Invalid or oversized snapshot file")
            with os.fdopen(vfd, "rb") as vf:
                vfd = -1
                raw = vf.read(32 * 1024**2 + 1)
            if len(raw) > 32 * 1024**2:
                raise ValueError("Snapshot exceeds 32 MiB limit")
        finally:
            if vfd >= 0:
                os.close(vfd)
        result = verify_live_snapshot(raw, verify_key=key_bytes, prev_snapshot_meta=prev_meta)
        summary = {
            "valid": result["valid"],
            "snap_sha256": result["snap_sha256"],
            "snap_seq": result["snapshot"]["snap_seq"] if result["snapshot"] else None,
            "quiesced": result["snapshot"]["quiesced"] if result["snapshot"] else None,
            "entry_count": len(result["snapshot"]["tier_a_inventory"]) if result["snapshot"] else 0,
            "findings": result["findings"],
        }
        sys.stdout.buffer.write(canonical_json_bytes(summary) + b"\n")
        return 0 if result["valid"] else 1

    if not args.out:
        parser.error("--out is required unless --verify is specified")
    if key_bytes is None and not args.require_tpm:
        # Allow TPM2-only signing when --key-file is omitted by failing closed if TPM2 is unavailable
        args.require_tpm = True

    prev_source: Optional[Path] = None
    if args.prev:
        prev_source = Path(args.prev)
    elif args.out != "-" and os.path.lexists(args.out):
        prev_source = Path(args.out)

    snap = collect_live_snapshot(
        root=args.root,
        signing_key=key_bytes,
        quiesced=args.quiesced,
        sync_fs=args.sync,
        prev_snapshot=prev_source,
        key_handle=args.key_handle,
        require_tpm=args.require_tpm,
        tpm_device=args.tpm_device,
        tpm_handle=tpm_handle_int,
        tier_a_only=not args.all_files,
    )

    if args.out == "-":
        sys.stdout.buffer.write(canonical_json_bytes(snap) + b"\n")
    else:
        write_snapshot_atomic(
            snap,
            args.out,
            ring_dir=args.ring_dir,
            keep_ring=args.keep_ring,
        )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"crossview_snap error: {sanitize_str_rfc8259(str(exc))}", file=sys.stderr)
        sys.exit(2)
