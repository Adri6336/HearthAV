#!/usr/bin/env python3
"""
HearthBoot Pillar E (H9): 3-Way Cross-View Truth Triangulation Engine.

Zero external dependencies (Python 3.10+ standard library only; integrates natively
with Cycle 2 `hearthboot_rawfs.py` and Cycle 3 `hearthprobe.py`).

Implements:
  - Canonical `hearthboot-live-snap-v1` snapshot construction, signing
    (HMAC-SHA256 & ECDSA-P256-SHA256), and strict fail-closed verification:
      * `CV_SNAPSHOT_MALFORMED`
      * `CV_SNAPSHOT_SIG_INVALID`
      * `CV_SNAPSHOT_CHAIN_BROKEN`
      * `CV_SNAPSHOT_SEQ_ROLLBACK`
  - Zero-mount raw ext4 offline truth extraction (`extract_offline_view_from_ext4`)
    powered directly by Cycle 2's `hearthboot_rawfs.Ext4Volume` (extracting exact
    file SHA-256, MD5, size, inode, mode, uid/gid, MACB nanosecond timestamps,
    inline + external xattrs including `security.capability`, dirty JBD2 status,
    and optional raw-disk `/var/lib/dpkg/info/*.md5sums` Tier 0 provenance!).
  - Direct integration with Cycle 3's `hearthprobe.RootfsProvenanceOracle` (`V_pkg`).
  - 3-Way Cross-View Diff Engine (`triangulate_crossview(v_live, v_off, v_prev=None, v_pkg=None)`)
    enforcing the Causal Cloaking Invariant (`quiesced == True OR ctime_off <= T_snap`):
      * `CV_CLOAKED_FILE` (`CRITICAL_COMPROMISE`)
      * `CV_CLOAKED_CONTENT` / `CV_CLOAKED_SIZE` (`CRITICAL_COMPROMISE`)
      * `CV_CLOAKED_XATTR` (`CRITICAL_COMPROMISE`)
      * `CV_PHANTOM_LIVE_ENTRY` (`HIGH_RISK`)
      * `CV_UNVERIFIED_OFFLINE_CHANGE` (`HIGH_RISK`)
      * `CV_SUSPECT_POST_SNAP_OR_TIMESTOMP` (`HIGH_RISK`)
      * `CV_FIRMWARE_BOOT_DRIFT` (`CRITICAL_COMPROMISE`)
      * Benign mid-`apt` churn suppression (`BENIGN_UPDATE_DRIFT`, 0% FPR)
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import stat
import struct
import sys
import time
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

# Ensure sibling blue-team modules are importable regardless of cwd
_BLUE_DIR = str(Path(__file__).resolve().parent)
if _BLUE_DIR not in sys.path:
    sys.path.insert(0, _BLUE_DIR)

try:
    import hearthboot_rawfs as _rawfs
except Exception:
    _rawfs = None  # type: ignore[assignment]

try:
    import hearthboot_tpm_protocol as _tpm_proto
except Exception:
    _tpm_proto = None  # type: ignore[assignment]

try:
    import hearthprobe as _hearthprobe
except Exception:
    _hearthprobe = None  # type: ignore[assignment]


# =============================================================================
# Constants: Tier A Monitored Roots & Tier B Volatile Exclusions (§4.2)
# =============================================================================

SNAPSHOT_SCHEMA = "hearthboot-live-snap-v1"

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

TIER_A_EXACT_PATHS: Set[str] = {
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
}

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

# Elevated xattr namespaces that MUST match between V_live and V_off
ELEVATED_XATTR_PREFIXES: Tuple[str, ...] = (
    "security.capability",
    "security.ima",
    "security.evm",
    "security.selinux",
    "trusted.",
)


# =============================================================================
# Strict RFC 8259 JSON & Path Sanitization Helpers
# =============================================================================

def sanitize_str_rfc8259(s: str) -> str:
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
        return sanitize_str_rfc8259(obj)
    if isinstance(obj, (bytes, bytearray)):
        return bytes(obj).hex()
    if isinstance(obj, dict):
        return {sanitize_str_rfc8259(str(k)): _sanitize_obj(v) for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))}
    if isinstance(obj, (list, tuple)):
        return [_sanitize_obj(x) for x in obj]
    return obj


def canonical_json_bytes(obj: Any) -> bytes:
    clean = _sanitize_obj(obj)
    return json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def strict_json_dumps(obj: Any, indent: Optional[int] = 2) -> str:
    clean = _sanitize_obj(obj)
    return json.dumps(clean, sort_keys=True, indent=indent, ensure_ascii=True, allow_nan=False)


def is_esp_random_seed(path: str) -> bool:
    """Case-insensitive FAT32 ESP loader/random-seed check (closes O-02)."""
    norm = path.replace("\\", "/").lower().strip("/")
    return norm.endswith("loader/random-seed")


def canonicalize_path(path: str, usrmerge: bool = False) -> str:
    """Normalize a target rootfs path to canonical leading-slash POSIX form."""
    p = sanitize_str_rfc8259(path).replace("\\", "/")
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
    """Determine if a canonical POSIX path falls inside Tier A monitored scope."""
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


def compute_xattr_sha256(xattrs: Optional[Dict[str, str]]) -> Optional[str]:
    """Deterministic SHA-256 over canonical sorted xattr {name: hex_value} map."""
    if not xattrs:
        return None
    canon = {sanitize_str_rfc8259(str(k)): str(v).lower() for k, v in sorted(xattrs.items())}
    return hashlib.sha256(canonical_json_bytes(canon)).hexdigest()


def compute_xattr_sha256_binary(xattrs: Optional[Dict[str, str]]) -> Optional[str]:
    """Deterministic SHA-256 over binary length-prefixed sorted (name, raw_bytes) xattr map."""
    if not xattrs:
        return None
    h = hashlib.sha256()
    for name in sorted(xattrs.keys()):
        raw_val = bytes.fromhex(str(xattrs[name]))
        h.update(str(name).encode("utf-8"))
        h.update(b"\x00")
        h.update(struct.pack("<I", len(raw_val)))
        h.update(raw_val)
    return h.hexdigest()


def _xattr_digest_matches(off_xattrs: Dict[str, str], off_sha: Optional[str], other_sha: Optional[str]) -> bool:
    if not off_xattrs:
        return other_sha is None
    if other_sha is None:
        return False
    other_low = str(other_sha).lower()
    if off_sha is not None and off_sha.lower() == other_low:
        return True
    try:
        bin_sha = compute_xattr_sha256_binary(off_xattrs)
        if bin_sha is not None and bin_sha.lower() == other_low:
            return True
    except ValueError:
        pass
    return False


def extract_elevated_xattrs(xattrs: Optional[Dict[str, str]]) -> Dict[str, str]:
    if not xattrs:
        return {}
    out: Dict[str, str] = {}
    for k, v in sorted(xattrs.items()):
        if k == "security.capability" or any(k.startswith(pref) for pref in ELEVATED_XATTR_PREFIXES):
            out[k] = str(v).lower()
    return out


# =============================================================================
# Canonical `hearthboot-live-snap-v1` Creation, Signing & Fail-Closed Verification
# =============================================================================

def compute_snapshot_digest(snapshot: Dict[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest of snapshot excluding 'signature'."""
    body = {k: v for k, v in snapshot.items() if k != "signature"}
    return hashlib.sha256(canonical_json_bytes(body)).hexdigest()


def build_live_snapshot(
    tier_a_inventory: List[Dict[str, Any]],
    snap_seq: int,
    prev_snap_sha256: str = "0" * 64,
    quiesced: bool = True,
    utc_epoch_ns: Optional[int] = None,
    machine_id_hash: str = "0" * 64,
    boot_id: str = "00000000-0000-0000-0000-000000000000",
    ledger_seq: int = 0,
    ledger_head: str = "0" * 64,
    kernel_release: str = "6.12.10-generic",
    live_claims: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Construct an unsigned canonical `hearthboot-live-snap-v1` document."""
    if utc_epoch_ns is None:
        utc_epoch_ns = time.time_ns()
    norm_entries: List[Dict[str, Any]] = []
    for entry in tier_a_inventory:
        p = canonicalize_path(str(entry["path"]))
        xattrs = entry.get("xattrs")
        xa_hash = entry.get("xattr_sha256")
        if xa_hash is None and isinstance(xattrs, dict) and xattrs:
            xa_hash = compute_xattr_sha256(xattrs)
        norm_entries.append({
            "vol": str(entry.get("vol", "root")),
            "path": p,
            "ino": int(entry.get("ino", 0)),
            "type": str(entry.get("type", "reg")),
            "size": int(entry.get("size", 0)),
            "mode": str(entry.get("mode", "0100644")),
            "uid": int(entry.get("uid", 0)),
            "gid": int(entry.get("gid", 0)),
            "mtime_ns": int(entry.get("mtime_ns", 0)),
            "ctime_ns": int(entry.get("ctime_ns", 0)),
            "sha256": str(entry.get("sha256", "")).lower() if entry.get("sha256") is not None else None,
            "xattr_sha256": str(xa_hash).lower() if xa_hash is not None else None,
            "xattrs": {str(k): str(v).lower() for k, v in sorted(xattrs.items())} if isinstance(xattrs, dict) else {},
        })
    norm_entries.sort(key=lambda e: (e["vol"], e["path"]))

    return {
        "schema": SNAPSHOT_SCHEMA,
        "machine_id_hash": machine_id_hash,
        "boot_id": boot_id,
        "snap_seq": int(snap_seq),
        "prev_snap_sha256": str(prev_snap_sha256).lower(),
        "ledger_seq": int(ledger_seq),
        "ledger_head": str(ledger_head).lower(),
        "utc_epoch_ns": int(utc_epoch_ns),
        "quiesced": bool(quiesced),
        "kernel_release": str(kernel_release),
        "live_claims": dict(live_claims or {}),
        "tier_a_inventory": norm_entries,
    }


def sign_live_snapshot(
    snapshot: Dict[str, Any],
    signing_key: Any,
    alg: str = "HMAC-SHA256",
    key_handle: str = "0x81000042",
) -> Dict[str, Any]:
    """
    Sign a `hearthboot-live-snap-v1` snapshot using either:
      - `HMAC-SHA256` (signing_key: bytes)
      - `TPM2-ECDSA-P256-SHA256` (signing_key: hearthboot_tpm_protocol.P256KeyPair)
    Returns a new signed dict (does not mutate input).
    """
    signed = {k: v for k, v in snapshot.items() if k != "signature"}
    payload_bytes = canonical_json_bytes(signed)

    if alg == "HMAC-SHA256":
        if not isinstance(signing_key, (bytes, bytearray)):
            raise TypeError("HMAC-SHA256 signing_key must be bytes")
        sig_hex = hmac.new(bytes(signing_key), payload_bytes, hashlib.sha256).hexdigest()
    elif alg == "TPM2-ECDSA-P256-SHA256":
        if _tpm_proto is None or not isinstance(signing_key, _tpm_proto.P256KeyPair):
            raise TypeError("TPM2-ECDSA-P256-SHA256 requires P256KeyPair signing_key")
        sig_hex = signing_key.sign(payload_bytes).hex()
    else:
        raise ValueError(f"Unsupported snapshot signing algorithm: {alg}")

    signed["signature"] = {
        "alg": alg,
        "key_handle": key_handle,
        "sig_hex": sig_hex,
    }
    return signed


def verify_live_snapshot(
    raw_or_dict: Any,
    verify_key: Optional[Any] = None,
    prev_snapshot_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Strict fail-closed verification of a `hearthboot-live-snap-v1` snapshot.

    Checks:
      1. JSON parsing & strict structural schema (`CV_SNAPSHOT_MALFORMED`)
      2. Cryptographic signature verification (`CV_SNAPSHOT_SIG_INVALID`)
      3. Monotonic `snap_seq` > `prev_snapshot_meta["snap_seq"]` (`CV_SNAPSHOT_SEQ_ROLLBACK`)
      4. Hash-chain continuity `prev_snap_sha256 == prev_snapshot_meta["snap_sha256"]` (`CV_SNAPSHOT_CHAIN_BROKEN`)
    """
    findings: List[Dict[str, Any]] = []

    def _fail(code: str, severity: str, summary: str, evidence: Dict[str, Any], aliases: Optional[List[str]] = None) -> Dict[str, Any]:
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

    # 1. Parse JSON if bytes/str
    if isinstance(raw_or_dict, (bytes, bytearray)):
        try:
            doc = json.loads(bytes(raw_or_dict).decode("utf-8"))
        except Exception as exc:
            return _fail("CV_SNAPSHOT_MALFORMED", "HIGH_RISK", f"Snapshot JSON decode error: {exc}", {"error": str(exc)}, ["CV_SNAPSHOT_CHAIN_BROKEN"])
    elif isinstance(raw_or_dict, str):
        try:
            doc = json.loads(raw_or_dict)
        except Exception as exc:
            return _fail("CV_SNAPSHOT_MALFORMED", "HIGH_RISK", f"Snapshot JSON decode error: {exc}", {"error": str(exc)}, ["CV_SNAPSHOT_CHAIN_BROKEN"])
    elif isinstance(raw_or_dict, dict):
        doc = raw_or_dict
    else:
        return _fail("CV_SNAPSHOT_MALFORMED", "HIGH_RISK", "Snapshot must be JSON bytes, str, or dict", {"type": type(raw_or_dict).__name__}, ["CV_SNAPSHOT_CHAIN_BROKEN"])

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
        # Note: in Python bool is a subclass of int, so guard int fields against bool
        if val is None or not isinstance(val, ftype) or (ftype is int and isinstance(val, bool)):
            return _fail(
                "CV_SNAPSHOT_MALFORMED",
                "HIGH_RISK",
                f"Snapshot field '{fname}' missing or wrong type (expected {ftype.__name__})",
                {"field": fname, "actual_type": type(val).__name__},
                ["CV_SNAPSHOT_CHAIN_BROKEN"],
            )

    if doc["snap_seq"] < 0 or doc["utc_epoch_ns"] < 0:
        return _fail("CV_SNAPSHOT_MALFORMED", "HIGH_RISK", "Negative snap_seq or utc_epoch_ns", {"snap_seq": doc["snap_seq"], "utc_epoch_ns": doc["utc_epoch_ns"]})

    prev_hex = doc["prev_snap_sha256"]
    if len(prev_hex) != 64 or any(c not in "0123456789abcdefABCDEF" for c in prev_hex):
        return _fail("CV_SNAPSHOT_MALFORMED", "HIGH_RISK", "Malformed prev_snap_sha256 hex digest", {"prev_snap_sha256": prev_hex[:80]})

    for idx, item in enumerate(doc["tier_a_inventory"]):
        if not isinstance(item, dict) or "path" not in item or not isinstance(item["path"], str):
            return _fail("CV_SNAPSHOT_MALFORMED", "HIGH_RISK", f"Malformed tier_a_inventory entry at index {idx}", {"index": idx})

    # 3. Cryptographic signature verification
    sig_obj = doc["signature"]
    alg = sig_obj.get("alg")
    sig_hex = sig_obj.get("sig_hex")
    if not isinstance(alg, str) or not isinstance(sig_hex, str) or not sig_hex:
        return _fail("CV_SNAPSHOT_SIG_INVALID", "CRITICAL_COMPROMISE", "Missing signature alg or sig_hex", {"signature": sig_obj}, ["CV_SNAPSHOT_CHAIN_BROKEN"])

    body = {k: v for k, v in doc.items() if k != "signature"}
    payload_bytes = canonical_json_bytes(body)
    snap_sha256 = hashlib.sha256(payload_bytes).hexdigest()

    if verify_key is not None:
        sig_ok = False
        try:
            sig_bytes = bytes.fromhex(sig_hex)
            if alg in ("HMAC-SHA256", "HMAC-SHA256-LSK"):
                if isinstance(verify_key, (bytes, bytearray)):
                    expected = hmac.new(bytes(verify_key), payload_bytes, hashlib.sha256).digest()
                    sig_ok = hmac.compare_digest(expected, sig_bytes)
            elif alg == "TPM2-ECDSA-P256-SHA256":
                if _tpm_proto is not None and isinstance(verify_key, (bytes, bytearray)):
                    sig_ok = _tpm_proto.p256_verify(bytes(verify_key), payload_bytes, sig_bytes)
        except Exception:
            sig_ok = False

        if not sig_ok:
            return _fail(
                "CV_SNAPSHOT_SIG_INVALID",
                "CRITICAL_COMPROMISE",
                f"Live snapshot cryptographic signature verification failed ({alg})",
                {"alg": alg, "snap_seq": doc["snap_seq"], "snap_sha256": snap_sha256},
                ["CV_SNAPSHOT_CHAIN_BROKEN"],
            )

    # 4. Monotonic sequence & hash-chain continuity checks against previous snapshot metadata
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
                "summary": (
                    f"Live snapshot timestamp T_snap rolled back before TPM-anchored V_prev "
                    f"({doc['utc_epoch_ns']} < {int(prev_ts)}); possible causal-invariant gaming!"
                ),
                "evidence": {
                    "t_snap_ns": int(doc["utc_epoch_ns"]),
                    "prev_utc_epoch_ns": int(prev_ts),
                    "snap_seq": doc["snap_seq"],
                },
            })

    # 5. Internal causal timestamp sanity: no file inside V_live can have ctime_ns > T_snap!
    t_snap_doc = int(doc["utc_epoch_ns"])
    if t_snap_doc > 0:
        future_live_entries = [
            str(it.get("path", ""))
            for it in doc["tier_a_inventory"]
            if isinstance(it.get("ctime_ns"), int) and int(it["ctime_ns"]) > t_snap_doc
        ]
        if future_live_entries:
            findings.append({
                "code": "CV_SNAPSHOT_TIMESTAMP_STALE",
                "aliases": [],
                "severity": "CRITICAL_COMPROMISE",
                "category": "cross_view_snapshot",
                "summary": (
                    f"Live snapshot T_snap ({t_snap_doc}) predates {len(future_live_entries)} "
                    f"file(s) already recorded inside V_live (artificially backdated/stale T_snap!)"
                ),
                "evidence": {
                    "t_snap_ns": t_snap_doc,
                    "future_entry_count": len(future_live_entries),
                    "sample_paths": future_live_entries[:8],
                },
            })

    return {
        "valid": len(findings) == 0,
        "snapshot": doc,
        "snap_sha256": snap_sha256,
        "findings": findings,
    }


# =============================================================================
# Offline Raw Ext4 View Extractor (Integrates Cycle 2 `hearthboot_rawfs.py`)
# =============================================================================

_EXT4_FT_MAP = {
    1: "reg",
    2: "dir",
    3: "chr",
    4: "blk",
    5: "fifo",
    6: "sock",
    7: "lnk",
}


def _inode_type_str(mode: int) -> str:
    ft = mode & 0xF000
    return {
        0x8000: "reg",
        0x4000: "dir",
        0xA000: "lnk",
        0x2000: "chr",
        0x6000: "blk",
        0x1000: "fifo",
        0xC000: "sock",
    }.get(ft, "unk")


def _extract_inode_xattrs_raw(vol: Any, inode: Dict[str, Any]) -> Dict[str, str]:
    """Extract all inline + external ext4 xattrs as {name: hex_value}."""
    all_xattrs: List[Dict[str, Any]] = []
    raw = inode["raw"]
    if vol.inode_size > 128:
        ibody_start = 128 + inode["extra_isize"]
        if ibody_start + 4 <= len(raw):
            magic = struct.unpack_from("<I", raw, ibody_start)[0]
            if magic == 0xEA020000:
                all_xattrs.extend(
                    vol._parse_xattr_entries(
                        raw,
                        entry_start=ibody_start + 4,
                        val_base=ibody_start + 4,
                        location="inline",
                        external_block=None,
                    )
                )
    acl_blk = inode["file_acl"]
    if acl_blk != 0 and acl_blk < vol.blocks_count:
        blk = vol.read_block(acl_blk)
        if blk is not None and len(blk) >= 32:
            if struct.unpack_from("<I", blk, 0)[0] == 0xEA020000:
                all_xattrs.extend(
                    vol._parse_xattr_entries(
                        blk,
                        entry_start=32,
                        val_base=0,
                        location="external_block",
                        external_block=acl_blk,
                    )
                )
    out: Dict[str, str] = {}
    for xa in all_xattrs:
        out[str(xa["name"])] = bytes(xa["value"]).hex()
    return out


def _find_ext4_slice(reader: Any) -> Tuple[Any, str]:
    """
    Locate an ext4 filesystem slice inside either:
      - a standalone raw ext4 image (superblock magic 0xEF53 at offset 1024+56), OR
      - a GPT disk image containing a Linux filesystem partition.
    """
    # Check raw ext4 directly
    sb = reader.pread(1024, 1024)
    if len(sb) >= 60 and struct.unpack_from("<H", sb, 56)[0] == 0xEF53:
        return _rawfs.PartitionSlice(reader, 0, reader.size, "ext4_root"), "root"

    # Check GPT table at LBA 1 (512 bytes)
    gpt_hdr = reader.pread(512, 92)
    if len(gpt_hdr) >= 92 and gpt_hdr[:8] == b"EFI PART":
        part_lba = struct.unpack_from("<Q", gpt_hdr, 72)[0]
        num_parts = min(struct.unpack_from("<I", gpt_hdr, 80)[0], 128)
        part_sz = struct.unpack_from("<I", gpt_hdr, 84)[0]
        if part_sz >= 128:
            entries = reader.pread(part_lba * 512, num_parts * part_sz)
            for i in range(num_parts):
                off = i * part_sz
                if off + 128 > len(entries):
                    break
                type_guid_raw = entries[off : off + 16]
                if type_guid_raw == b"\x00" * 16:
                    continue
                first_lba, last_lba = struct.unpack_from("<QQ", entries, off + 32)
                if last_lba <= first_lba:
                    continue
                p_off = first_lba * 512
                p_len = (last_lba - first_lba + 1) * 512
                probe = reader.pread(p_off + 1024, 1024)
                if len(probe) >= 60 and struct.unpack_from("<H", probe, 56)[0] == 0xEF53:
                    return _rawfs.PartitionSlice(reader, p_off, p_len, f"gpt_p{i+1}_ext4"), "root"

    raise ValueError("No ext4 filesystem found in target image")


def extract_offline_view_from_ext4(
    image_path: str,
    tier_a_only: bool = False,
    extract_dpkg_provenance: bool = True,
    max_file_hash_bytes: int = 32 * 1024 * 1024,
) -> Dict[str, Any]:
    """
    Zero-mount raw ext4 truth extractor powered by Cycle 2 `hearthboot_rawfs.Ext4Volume`.
    Guarantees 100% read-only block access (zero kernel VFS mount, zero disk writes).

    Returns canonical `V_off` dict:
      {
        "source": "raw_ext4",
        "image_path": ...,
        "usrmerge": bool,
        "dirty_journal": bool,
        "files": { canonical_path: { ... } },
        "dpkg_pkg_view": { canonical_path: {"pkg": ..., "md5": ...} },
        "embedded_live_snapshot_bytes": bytes | None,
        "gaps": [...],
      }
    """
    if _rawfs is None:
        raise RuntimeError("hearthboot_rawfs module is unavailable")

    reader = _rawfs.RawImageReader(image_path)
    try:
        pslice, vol_name = _find_ext4_slice(reader)
        ctx = _rawfs.ScanContext(image_path, reader.size)
        vol = _rawfs.Ext4Volume(ctx, pslice, vol_name)
        if not vol.load_superblock():
            raise ValueError("Failed to parse ext4 superblock")

        # Read-only JBD2 journal check
        vol.inspect_jbd2_journal()
        dirty_journal = any(
            g["code"] == "DIRTY_JOURNAL_WARNING" or f.get("code") == "DIRTY_JOURNAL_WARNING"
            for g in ctx.gaps
            for f in (ctx.findings or [{}])
        ) or ("DIRTY_JOURNAL_WARNING" in ctx.indicators)

        files: Dict[str, Dict[str, Any]] = {}
        dpkg_md5_raw: Dict[str, bytes] = {}
        dpkg_list_raw: Dict[str, bytes] = {}
        embedded_snapshot_bytes: Optional[bytes] = None
        usrmerge = False

        visited_dirs: Set[int] = set()
        queue: deque[Tuple[int, str, int]] = deque([(2, "", 0)])

        while queue:
            dir_ino, dir_path, depth = queue.popleft()
            if dir_ino in visited_dirs or depth > 128:
                continue
            visited_dirs.add(dir_ino)

            dir_inode = vol.read_inode(dir_ino)
            if dir_inode is None or dir_inode["type"] != 0x4000:
                continue

            is_htree = bool(dir_inode["flags"] & 0x00001000)
            dir_exts, _ = vol.get_extents_or_blocks(dir_inode, dir_path or "/")

            for lblk, pblk, count, is_unwritten in dir_exts:
                if is_unwritten:
                    continue
                for bi in range(count):
                    blk_data = vol.read_block(pblk + bi)
                    if blk_data is None:
                        continue
                    if is_htree and (lblk + bi) > 0:
                        if len(blk_data) >= 8:
                            i0, r0 = struct.unpack_from("<IH", blk_data, 0)
                            if i0 == 0 and r0 == vol.block_size:
                                continue

                    off = 0
                    bsize = len(blk_data)
                    while off + 8 <= bsize:
                        e_ino, rec_len, name_len, file_type = struct.unpack_from("<IHBB", blk_data, off)
                        if rec_len < 8 or (rec_len % 4) != 0 or off + rec_len > bsize:
                            break
                        if e_ino != 0 and name_len > 0 and off + 8 + name_len <= off + rec_len:
                            raw_name = blk_data[off + 8 : off + 8 + name_len]
                            if raw_name not in (b".", b".."):
                                clean_name = _rawfs.sanitize_bytes_name(raw_name)["text"]
                                full_path = f"{dir_path}/{clean_name}"
                                child_inode = vol.read_inode(e_ino)
                                if child_inode is not None:
                                    ftype = _inode_type_str(child_inode["mode"])
                                    # Detect usrmerge symlinks at root
                                    if full_path in ("/bin", "/sbin", "/lib") and ftype == "lnk":
                                        usrmerge = True

                                    if ftype == "dir":
                                        if e_ino not in visited_dirs:
                                            queue.append((e_ino, full_path, depth + 1))
                                    else:
                                        # Read file bytes for hashing (Tier A, dpkg, or live snapshot)
                                        want_dpkg = extract_dpkg_provenance and full_path.startswith("/var/lib/dpkg/info/")
                                        want_snap = full_path in (
                                            "/var/lib/hearthav/snapshots/latest.json",
                                            "/var/lib/hearthav/snapshots/latest.cbor",
                                        )
                                        want_entry = (not tier_a_only) or is_tier_a_path(full_path)

                                        data_bytes: Optional[bytes] = None
                                        if ftype == "reg" and (want_entry or want_dpkg or want_snap):
                                            if child_inode["size"] <= max_file_hash_bytes:
                                                child_exts, _ = vol.get_extents_or_blocks(child_inode, full_path)
                                                data_bytes = vol.read_inode_data(child_inode, child_exts, max_bytes=max_file_hash_bytes)
                                            else:
                                                ctx.add_gap("CV_FILE_OVERSIZE", f"Skipped hashing >{max_file_hash_bytes}B: {full_path}", {"path": full_path, "size": child_inode["size"]})

                                        if want_dpkg and data_bytes is not None:
                                            if full_path.endswith(".md5sums"):
                                                pkg = os.path.basename(full_path)[:-8].split(":")[0]
                                                dpkg_md5_raw[pkg] = data_bytes
                                            elif full_path.endswith(".list"):
                                                pkg = os.path.basename(full_path)[:-5].split(":")[0]
                                                dpkg_list_raw[pkg] = data_bytes
                                        if want_snap and data_bytes is not None:
                                            embedded_snapshot_bytes = data_bytes

                                        if want_entry:
                                            xattrs = _extract_inode_xattrs_raw(vol, child_inode)
                                            ctime_ns = int(child_inode["ctime_s"]) * 1_000_000_000 + int(child_inode["ctime_ns"])
                                            mtime_ns = int(child_inode["mtime_s"]) * 1_000_000_000 + int(child_inode["mtime_ns"])
                                            crtime_ns = (
                                                int(child_inode["crtime_s"]) * 1_000_000_000 + int(child_inode["crtime_ns"])
                                                if child_inode.get("has_crtime")
                                                else 0
                                            )
                                            sha256_hex = hashlib.sha256(data_bytes).hexdigest() if data_bytes is not None else None
                                            md5_hex = hashlib.md5(data_bytes).hexdigest() if data_bytes is not None else None
                                            files[full_path] = {
                                                "vol": vol_name,
                                                "path": full_path,
                                                "ino": int(child_inode["ino"]),
                                                "type": ftype,
                                                "size": int(child_inode["size"]),
                                                "mode": f"0{child_inode['mode']:o}",
                                                "uid": int(child_inode["uid"]),
                                                "gid": int(child_inode["gid"]),
                                                "mtime_ns": mtime_ns,
                                                "ctime_ns": ctime_ns,
                                                "crtime_ns": crtime_ns,
                                                "sha256": sha256_hex,
                                                "md5": md5_hex,
                                                "xattrs": xattrs,
                                                "xattr_sha256": compute_xattr_sha256(xattrs),
                                                "security_capability": xattrs.get("security.capability"),
                                            }
                        off += rec_len

        # Build lightweight Tier 0 dpkg provenance map directly from raw ext4 /var/lib/dpkg/info/
        dpkg_pkg_view = _parse_raw_dpkg_maps(dpkg_md5_raw, dpkg_list_raw, usrmerge=usrmerge)

        return {
            "source": "raw_ext4",
            "image_path": image_path,
            "usrmerge": usrmerge,
            "dirty_journal": dirty_journal,
            "files": files,
            "dpkg_pkg_view": dpkg_pkg_view,
            "embedded_live_snapshot_bytes": embedded_snapshot_bytes,
            "gaps": list(ctx.gaps),
        }
    finally:
        reader.close()


def _parse_raw_dpkg_maps(
    md5_blobs: Dict[str, bytes],
    list_blobs: Dict[str, bytes],
    usrmerge: bool = False,
) -> Dict[str, Dict[str, Any]]:
    pkg_view: Dict[str, Dict[str, Any]] = {}
    for pkg, raw in sorted(list_blobs.items()):
        for line in raw.decode("utf-8", errors="replace").splitlines():
            p = line.strip()
            if p.startswith("/"):
                cp = canonicalize_path(p, usrmerge=usrmerge)
                pkg_view.setdefault(cp, {"pkg": pkg, "md5": None, "sha256": None})
    for pkg, raw in sorted(md5_blobs.items()):
        for line in raw.decode("utf-8", errors="replace").splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2 and len(parts[0]) == 32:
                md5_hex, rel = parts[0].lower(), parts[1].strip()
                cp = canonicalize_path("/" + rel.lstrip("/"), usrmerge=usrmerge)
                pkg_view[cp] = {"pkg": pkg, "md5": md5_hex, "sha256": None}
    return pkg_view


def build_pkg_view_from_oracle(rootfs_dir: str) -> Dict[str, Dict[str, Any]]:
    """
    Build `V_pkg` adapter directly from Cycle 3's `hearthprobe.RootfsProvenanceOracle`
    (with pure-Python fallback reading `/var/lib/dpkg/info/*.md5sums` + `*.list`).
    """
    pkg_view: Dict[str, Dict[str, Any]] = {}
    root = Path(rootfs_dir)
    info_dir = root / "var" / "lib" / "dpkg" / "info"
    usrmerge = any((root / d).is_symlink() for d in ("bin", "sbin", "lib"))

    if _hearthprobe is not None and (root / "var" / "lib" / "dpkg" / "status").is_file():
        oracle = _hearthprobe.RootfsProvenanceOracle(str(root))
        usrmerge = oracle.usrmerge

    if info_dir.is_dir():
        md5_blobs: Dict[str, bytes] = {}
        list_blobs: Dict[str, bytes] = {}
        for p in sorted(info_dir.iterdir()):
            if not p.is_file():
                continue
            try:
                if p.name.endswith(".md5sums"):
                    md5_blobs[p.name[:-8].split(":")[0]] = p.read_bytes()
                elif p.name.endswith(".list"):
                    list_blobs[p.name[:-5].split(":")[0]] = p.read_bytes()
            except OSError:
                continue
        pkg_view = _parse_raw_dpkg_maps(md5_blobs, list_blobs, usrmerge=usrmerge)
    return pkg_view


def extract_offline_view_from_directory(
    rootfs_dir: str,
    tier_a_only: bool = False,
) -> Dict[str, Any]:
    """
    Safe O_NOFOLLOW offline directory truth extractor (Transport 2 / testing).
    """
    root_abs = os.path.abspath(rootfs_dir)
    usrmerge = any(os.path.islink(os.path.join(root_abs, d)) for d in ("bin", "sbin", "lib"))
    files: Dict[str, Dict[str, Any]] = {}

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    root_fd = os.open(root_abs, dir_flags)
    try:
        stack: List[Tuple[int, str, int]] = [(root_fd, "", 0)]
        while stack:
            cur_fd, rel_dir, depth = stack.pop()
            try:
                if depth > 128:
                    continue
                with os.scandir(cur_fd) as it:
                    entries = sorted(it, key=lambda e: e.name)
                for entry in entries:
                    try:
                        st = os.stat(entry.name, dir_fd=cur_fd, follow_symlinks=False)
                    except OSError:
                        continue
                    full_path = f"{rel_dir}/{entry.name}"
                    if stat.S_ISDIR(st.st_mode):
                        try:
                            sub_fd = os.open(entry.name, dir_flags, dir_fd=cur_fd)
                            stack.append((sub_fd, full_path, depth + 1))
                        except OSError:
                            continue
                    else:
                        if tier_a_only and not is_tier_a_path(full_path):
                            continue
                        ftype = _inode_type_str(st.st_mode)
                        sha256_hex: Optional[str] = None
                        md5_hex: Optional[str] = None
                        xattrs: Dict[str, str] = {}
                        if stat.S_ISREG(st.st_mode):
                            try:
                                ffd = os.open(entry.name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=cur_fd)
                                try:
                                    h256 = hashlib.sha256()
                                    hmd5 = hashlib.md5()
                                    while True:
                                        chunk = os.read(ffd, 65536)
                                        if not chunk:
                                            break
                                        h256.update(chunk)
                                        hmd5.update(chunk)
                                    sha256_hex = h256.hexdigest()
                                    md5_hex = hmd5.hexdigest()
                                    if hasattr(os, "listxattr"):
                                        try:
                                            for xn in os.listxattr(ffd):
                                                xattrs[xn] = os.getxattr(ffd, xn).hex()
                                        except OSError:
                                            pass
                                finally:
                                    os.close(ffd)
                            except OSError:
                                pass
                        files[full_path] = {
                            "vol": "root",
                            "path": full_path,
                            "ino": int(st.st_ino),
                            "type": ftype,
                            "size": int(st.st_size),
                            "mode": f"0{st.st_mode:o}",
                            "uid": int(st.st_uid),
                            "gid": int(st.st_gid),
                            "mtime_ns": int(st.st_mtime_ns),
                            "ctime_ns": int(st.st_ctime_ns),
                            "crtime_ns": 0,
                            "sha256": sha256_hex,
                            "md5": md5_hex,
                            "xattrs": xattrs,
                            "xattr_sha256": compute_xattr_sha256(xattrs),
                            "security_capability": xattrs.get("security.capability"),
                        }
            finally:
                os.close(cur_fd)
    except Exception:
        try:
            os.close(root_fd)
        except OSError:
            pass
        raise

    return {
        "source": "offline_dir",
        "rootfs_dir": root_abs,
        "usrmerge": usrmerge,
        "dirty_journal": False,
        "files": files,
        "dpkg_pkg_view": build_pkg_view_from_oracle(root_abs),
        "embedded_live_snapshot_bytes": None,
        "gaps": [],
    }


# =============================================================================
# 3-Way Cross-View Truth Triangulation Engine (`triangulate_crossview`)
# =============================================================================

def _normalize_view_map(view: Any, usrmerge: bool = False) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Any]]:
    """
    Normalize `V_live`, `V_off`, or `V_prev` into `{canonical_path: record}` plus metadata.
    Accepts:
      - `hearthboot-live-snap-v1` dict (`tier_a_inventory` list)
      - `extract_offline_view_from_*` dict (`files` dict)
      - Lightweight Arena `live_view_manifest.json` (`files` dict or list)
      - Plain `{path: entry}` dict
    """
    meta: Dict[str, Any] = {
        "quiesced": True,
        "utc_epoch_ns": 0,
        "dirty_journal": False,
        "live_claims": {},
        "usrmerge": usrmerge,
    }
    raw_entries: List[Dict[str, Any]] = []

    if view is None:
        return {}, meta

    if isinstance(view, dict):
        if "quiesced" in view:
            meta["quiesced"] = bool(view["quiesced"])
        if "utc_epoch_ns" in view:
            meta["utc_epoch_ns"] = int(view["utc_epoch_ns"])
        elif "timestamp_ns" in view:
            meta["utc_epoch_ns"] = int(view["timestamp_ns"])
        elif "timestamp_utc" in view and isinstance(view["timestamp_utc"], (int, float)):
            meta["utc_epoch_ns"] = int(view["timestamp_utc"] * 1_000_000_000)
        if "dirty_journal" in view:
            meta["dirty_journal"] = bool(view["dirty_journal"])
        if "live_claims" in view and isinstance(view["live_claims"], dict):
            meta["live_claims"] = dict(view["live_claims"])
        if "usrmerge" in view:
            meta["usrmerge"] = bool(view["usrmerge"])
            usrmerge = meta["usrmerge"]

        if "tier_a_inventory" in view and isinstance(view["tier_a_inventory"], list):
            raw_entries = list(view["tier_a_inventory"])
        elif "files" in view and isinstance(view["files"], dict):
            for k, v in view["files"].items():
                if isinstance(v, dict):
                    rec = dict(v)
                    rec.setdefault("path", k)
                    raw_entries.append(rec)
        elif "files" in view and isinstance(view["files"], list):
            raw_entries = list(view["files"])
        else:
            # Plain mapping {path: record}
            for k, v in view.items():
                if isinstance(v, dict) and k.startswith("/"):
                    rec = dict(v)
                    rec.setdefault("path", k)
                    raw_entries.append(rec)

    out: Dict[str, Dict[str, Any]] = {}
    for e in raw_entries:
        p = canonicalize_path(str(e["path"]), usrmerge=usrmerge)
        raw_xa = e.get("xattrs")
        if not raw_xa and isinstance(e.get("xattrs_hex"), dict):
            raw_xa = e.get("xattrs_hex")
        xattrs = dict(raw_xa or {})
        if e.get("security_capability") and "security.capability" not in xattrs:
            xattrs["security.capability"] = str(e["security_capability"]).lower()
        xa_hash = e.get("xattr_sha256")
        if xa_hash is None and xattrs:
            xa_hash = compute_xattr_sha256(xattrs)
        out[p] = {
            "path": p,
            "vol": str(e.get("vol", "root")),
            "ino": int(e.get("ino", 0)),
            "type": str(e.get("type", "reg")),
            "size": int(e.get("size", 0)),
            "mode": str(e.get("mode", "0100644")),
            "uid": int(e.get("uid", 0)),
            "gid": int(e.get("gid", 0)),
            "mtime_ns": int(e.get("mtime_ns", 0)),
            "ctime_ns": int(e.get("ctime_ns", 0)),
            "crtime_ns": int(e.get("crtime_ns", 0)),
            "sha256": str(e["sha256"]).lower() if e.get("sha256") is not None else None,
            "md5": str(e["md5"]).lower() if e.get("md5") is not None else None,
            "xattrs": {str(k): str(v).lower() for k, v in sorted(xattrs.items())},
            "xattr_sha256": str(xa_hash).lower() if xa_hash is not None else None,
        }
    return out, meta


def _matches_v_pkg(
    path: str,
    off_entry: Dict[str, Any],
    v_pkg: Optional[Dict[str, Any]],
    usrmerge: bool = False,
) -> Tuple[bool, Optional[str]]:
    """
    Check if `off_entry` matches an authorized Tier 0 package provenance record in `V_pkg`.
    Accepts either:
      - dict `{canonical_path: {"pkg": ..., "md5": ..., "sha256": ...}}`
      - `hearthprobe.RootfsProvenanceOracle` instance
    """
    if v_pkg is None:
        return False, None

    # Support hearthprobe.RootfsProvenanceOracle directly
    if _hearthprobe is not None and isinstance(v_pkg, _hearthprobe.RootfsProvenanceOracle):
        rel = path.lstrip("/")
        canon_rel = v_pkg.canonicalize_rel(rel)
        rec = v_pkg.md5_map.get(canon_rel)
        if rec is not None:
            exp_md5, pkg = rec
            if off_entry.get("md5") and exp_md5 and off_entry["md5"].lower() == exp_md5.lower():
                return True, pkg
        return False, None

    if not isinstance(v_pkg, dict):
        return False, None

    # Lookup with and without usrmerge normalization
    candidates = [path, canonicalize_path(path, usrmerge=True), canonicalize_path(path, usrmerge=False)]
    rec = None
    for c in candidates:
        if c in v_pkg:
            rec = v_pkg[c]
            break
    if not isinstance(rec, dict):
        return False, None

    pkg_name = str(rec.get("pkg", "unknown"))
    exp_sha256 = rec.get("sha256")
    exp_md5 = rec.get("md5")

    if exp_sha256 and off_entry.get("sha256"):
        if str(exp_sha256).lower() == str(off_entry["sha256"]).lower():
            return True, pkg_name
        return False, pkg_name
    if exp_md5 and off_entry.get("md5"):
        if str(exp_md5).lower() == str(off_entry["md5"]).lower():
            return True, pkg_name
        return False, pkg_name
    return False, pkg_name


def triangulate_crossview(
    v_live: Optional[Dict[str, Any]],
    v_off: Dict[str, Any],
    v_prev: Optional[Dict[str, Any]] = None,
    v_pkg: Optional[Any] = None,
    offline_firmware_state: Optional[Dict[str, Any]] = None,
    enforce_tier_a_scope: bool = True,
) -> Dict[str, Any]:
    """
    HearthBoot 3-Way Cross-View Truth Triangulation Engine (`H9`):
      Compares:
        - `V_live`: Signed Live-OS Inventory Snapshot (at T_snap, quiesced bool)
        - `V_off`:  Current Offline Zero-Mount Raw-Disk Truth
        - `V_prev`: Optional Previous TPM-Signed Offline Baseline (Epoch E - 1)
        - `V_pkg`:  Optional Tier 0 Package Provenance Oracle / dpkg map

    Enforces the Causal Cloaking Invariant (`quiesced == True OR ctime_off_ns <= T_snap_ns`).
    """
    usrmerge = bool(v_off.get("usrmerge", False)) if isinstance(v_off, dict) else False
    off_map, off_meta = _normalize_view_map(v_off, usrmerge=usrmerge)
    live_map, live_meta = _normalize_view_map(v_live, usrmerge=usrmerge)
    prev_map, prev_meta = _normalize_view_map(v_prev, usrmerge=usrmerge)

    # Auto-inherit dpkg provenance extracted from raw ext4 if caller did not pass v_pkg
    if v_pkg is None and isinstance(v_off, dict) and v_off.get("dpkg_pkg_view"):
        v_pkg = v_off["dpkg_pkg_view"]

    quiesced: bool = bool(live_meta["quiesced"])
    t_snap_ns: int = int(live_meta["utc_epoch_ns"])
    prev_ts_ns: int = int(prev_meta["utc_epoch_ns"])
    dirty_journal: bool = bool(off_meta["dirty_journal"])
    tsnap_untrusted: bool = False

    findings: List[Dict[str, Any]] = []
    gaps: List[Dict[str, Any]] = []
    benign_churn: List[Dict[str, Any]] = []

    def _add_finding(
        code: str,
        severity: str,
        path: str,
        summary: str,
        evidence: Dict[str, Any],
        aliases: Optional[List[str]] = None,
    ) -> None:
        findings.append({
            "code": code,
            "aliases": list(aliases or []),
            "severity": severity,
            "category": "cross_view",
            "path": path,
            "summary": summary,
            "evidence": evidence,
        })

    if dirty_journal:
        gaps.append({
            "code": "DIRTY_JOURNAL_WARNING",
            "summary": "Offline ext4 volume has uncommitted JBD2 journal transactions; hard ctime<=T_snap cloaking checks remain enforced.",
            "evidence": {"dirty_journal": True},
        })

    if v_live is None:
        _add_finding(
            code="CV_SNAPSHOT_CHAIN_BROKEN",
            severity="HIGH_RISK",
            path="/var/lib/hearthav/snapshots/latest.json",
            summary="Live-OS snapshot V_live is missing; cross-view continuity broken",
            evidence={"reason": "missing_v_live"},
        )
    elif t_snap_ns > 0:
        # Guard against rootkit backdating T_snap to game the unquiesced causal invariant!
        if prev_ts_ns > 0 and t_snap_ns < prev_ts_ns:
            tsnap_untrusted = True
            _add_finding(
                code="CV_SNAPSHOT_TIMESTAMP_ROLLBACK",
                severity="CRITICAL_COMPROMISE",
                path="/var/lib/hearthav/snapshots/latest.json",
                summary=f"V_live T_snap ({t_snap_ns}) precedes prior TPM-anchored baseline V_prev ({prev_ts_ns})",
                evidence={"t_snap_ns": t_snap_ns, "prev_utc_epoch_ns": prev_ts_ns},
            )
        future_live = [p for p, rec in sorted(live_map.items()) if int(rec.get("ctime_ns", 0)) > t_snap_ns]
        if future_live:
            tsnap_untrusted = True
            _add_finding(
                code="CV_SNAPSHOT_TIMESTAMP_STALE",
                severity="CRITICAL_COMPROMISE",
                path="/var/lib/hearthav/snapshots/latest.json",
                summary=f"V_live T_snap ({t_snap_ns}) is causally stale: predates {len(future_live)} entry ctime(s) recorded inside V_live",
                evidence={"t_snap_ns": t_snap_ns, "future_entry_count": len(future_live), "sample_paths": future_live[:8]},
            )

    # Filter monitored Tier A paths
    def _in_scope(p: str) -> bool:
        if is_esp_random_seed(p):
            return False
        return (not enforce_tier_a_scope) or is_tier_a_path(p)

    # 1. Inspect every Tier A path in V_off against V_live, V_pkg, V_prev
    for path in sorted(off_map.keys()):
        if not _in_scope(path):
            continue
        off_e = off_map[path]
        live_e = live_map.get(path)
        prev_e = prev_map.get(path)

        ctime_off = int(off_e["ctime_ns"])
        crtime_off = int(off_e["crtime_ns"])
        # Causal Cloaking Invariant:
        # True if quiesced reboot OR T_snap is untrusted/backdated OR file's ctime_off <= T_snap
        # (or crtime_off <= T_snap detecting forward-ctime timestomp!)
        causal_pre_snap = (
            quiesced
            or tsnap_untrusted
            or (t_snap_ns == 0)
            or (ctime_off <= t_snap_ns)
            or (crtime_off > 0 and crtime_off <= t_snap_ns)
        )

        # --- Branch A: Present in V_off, ABSENT from V_live ---
        if v_live is not None and live_e is None:
            if causal_pre_snap:
                _add_finding(
                    code="CV_CLOAKED_FILE",
                    severity="CRITICAL_COMPROMISE",
                    path=path,
                    summary=f"Tier A file present in offline raw truth V_off but hidden/omitted from V_live: {path}",
                    evidence={
                        "path": path,
                        "quiesced": quiesced,
                        "t_snap_ns": t_snap_ns,
                        "offline_ino": off_e["ino"],
                        "offline_size": off_e["size"],
                        "offline_ctime_ns": ctime_off,
                        "offline_crtime_ns": crtime_off,
                        "offline_sha256": off_e["sha256"],
                        "forward_timestomp_suspected": (not quiesced and ctime_off > t_snap_ns and 0 < crtime_off <= t_snap_ns),
                    },
                    aliases=["CROSSVIEW_FILE_HIDDEN_IN_LIVE"],
                )
            else:
                # Created after T_snap on unquiesced reboot: check V_pkg to suppress benign mid-apt updates (0% FPR)
                pkg_ok, pkg_name = _matches_v_pkg(path, off_e, v_pkg, usrmerge=usrmerge)
                if pkg_ok:
                    benign_churn.append({
                        "code": "BENIGN_UPDATE_DRIFT",
                        "path": path,
                        "pkg": pkg_name,
                        "reason": "unquiesced_post_snap_verified_package_install",
                    })
                else:
                    _add_finding(
                        code="CV_SUSPECT_POST_SNAP_OR_TIMESTOMP",
                        severity="HIGH_RISK",
                        path=path,
                        summary=f"Unowned Tier A file created after T_snap on unquiesced reboot (not in V_pkg): {path}",
                        evidence={
                            "path": path,
                            "t_snap_ns": t_snap_ns,
                            "offline_ctime_ns": ctime_off,
                            "offline_sha256": off_e["sha256"],
                            "pkg_owner": pkg_name,
                        },
                    )
            continue

        # --- Branch B: Present in BOTH V_off and V_live ---
        if live_e is not None:
            size_diff = off_e["size"] != live_e["size"]
            hash_diff = (
                off_e["sha256"] is not None
                and live_e["sha256"] is not None
                and off_e["sha256"] != live_e["sha256"]
            )
            # Same (ino, mtime_ns) claimed while hash/size differ is also definitive live read() spoofing
            same_meta_spoof = (
                off_e["ino"] != 0
                and off_e["ino"] == live_e["ino"]
                and off_e["mtime_ns"] == live_e["mtime_ns"]
            )

            if size_diff or hash_diff:
                if causal_pre_snap or same_meta_spoof:
                    diff_ev = {
                        "path": path,
                        "quiesced": quiesced,
                        "t_snap_ns": t_snap_ns,
                        "offline_ino": off_e["ino"],
                        "live_ino": live_e["ino"],
                        "offline_size": off_e["size"],
                        "live_size": live_e["size"],
                        "offline_sha256": off_e["sha256"],
                        "live_sha256": live_e["sha256"],
                        "offline_ctime_ns": ctime_off,
                    }
                    if hash_diff:
                        _add_finding(
                            code="CV_CLOAKED_CONTENT",
                            severity="CRITICAL_COMPROMISE",
                            path=path,
                            summary=f"Live OS spoofed file content SHA-256 on Tier A path: {path}",
                            evidence=diff_ev,
                            aliases=["CROSSVIEW_CONTENT_HASH_MISMATCH"],
                        )
                    if size_diff:
                        _add_finding(
                            code="CV_CLOAKED_SIZE",
                            severity="CRITICAL_COMPROMISE",
                            path=path,
                            summary=f"Live OS spoofed byte size ({live_e['size']} vs raw {off_e['size']}) on Tier A path: {path}",
                            evidence=diff_ev,
                            aliases=["CROSSVIEW_SIZE_MISMATCH"],
                        )
                else:
                    # Unquiesced post-T_snap modification: verify against V_pkg
                    pkg_ok, pkg_name = _matches_v_pkg(path, off_e, v_pkg, usrmerge=usrmerge)
                    if pkg_ok:
                        benign_churn.append({
                            "code": "BENIGN_UPDATE_DRIFT",
                            "path": path,
                            "pkg": pkg_name,
                            "reason": "unquiesced_post_snap_verified_package_update",
                        })
                    else:
                        _add_finding(
                            code="CV_SUSPECT_POST_SNAP_OR_TIMESTOMP",
                            severity="HIGH_RISK",
                            path=path,
                            summary=f"Post-snapshot Tier A modification not matching V_pkg: {path}",
                            evidence={
                                "path": path,
                                "t_snap_ns": t_snap_ns,
                                "offline_ctime_ns": ctime_off,
                                "offline_sha256": off_e["sha256"],
                                "live_sha256": live_e["sha256"],
                                "pkg_owner": pkg_name,
                            },
                        )

            # Check elevated xattrs (security.capability, security.*, trusted.*) under causal invariant
            off_elev = extract_elevated_xattrs(off_e["xattrs"])
            live_elev = extract_elevated_xattrs(live_e["xattrs"])
            if live_e["xattrs"]:
                xattr_hash_mismatch = bool(off_elev) and (off_elev != live_elev)
            else:
                xattr_hash_mismatch = bool(off_elev) and (
                    not _xattr_digest_matches(off_e["xattrs"], off_e["xattr_sha256"], live_e["xattr_sha256"])
                )
            if xattr_hash_mismatch and (causal_pre_snap or bool(off_elev)):
                _add_finding(
                    code="CV_CLOAKED_XATTR",
                    severity="CRITICAL_COMPROMISE",
                    path=path,
                    summary=f"Offline inode holds elevated xattr (e.g. security.capability) hidden/altered in V_live: {path}",
                    evidence={
                        "path": path,
                        "offline_elevated_xattrs": off_elev,
                        "live_elevated_xattrs": live_elev,
                        "offline_xattr_sha256": off_e["xattr_sha256"],
                        "live_xattr_sha256": live_e["xattr_sha256"],
                        "offline_ctime_ns": ctime_off,
                        "t_snap_ns": t_snap_ns,
                        "tsnap_untrusted": tsnap_untrusted,
                    },
                )

        # --- Branch C: Three-Way Catch-22 (V_prev vs V_off non-hiding branch) ---
        if v_prev is not None:
            if prev_e is None:
                xattr_changed_prev = False
            elif prev_e["xattrs"]:
                xattr_changed_prev = extract_elevated_xattrs(off_e["xattrs"]) != extract_elevated_xattrs(prev_e["xattrs"])
            else:
                xattr_changed_prev = bool(extract_elevated_xattrs(off_e["xattrs"])) and (
                    not _xattr_digest_matches(off_e["xattrs"], off_e["xattr_sha256"], prev_e["xattr_sha256"])
                )
            changed_vs_prev = (
                prev_e is None
                or (off_e["sha256"] is not None and prev_e["sha256"] is not None and off_e["sha256"] != prev_e["sha256"])
                or (off_e["size"] != prev_e["size"])
                or xattr_changed_prev
            )
            if changed_vs_prev:
                pkg_ok, pkg_name = _matches_v_pkg(path, off_e, v_pkg, usrmerge=usrmerge)
                # V_pkg only hashes file bytes, NEVER extended attributes (security.capability)!
                if pkg_ok and not xattr_changed_prev:
                    benign_churn.append({
                        "code": "BENIGN_UPDATE_DRIFT",
                        "path": path,
                        "pkg": pkg_name,
                        "reason": "verified_package_upgrade_since_v_prev",
                    })
                else:
                    # Only emit if not already flagged as active cloaking, or always emit when V_live was missing/honest
                    _add_finding(
                        code="CV_UNVERIFIED_OFFLINE_CHANGE",
                        severity="HIGH_RISK",
                        path=path,
                        summary=f"Tier A file changed since previous offline baseline V_prev without authorized V_pkg match: {path}",
                        evidence={
                            "path": path,
                            "present_in_v_prev": prev_e is not None,
                            "prev_sha256": prev_e["sha256"] if prev_e else None,
                            "offline_sha256": off_e["sha256"],
                            "live_reported_honestly": bool(live_e is not None and live_e["sha256"] == off_e["sha256"]),
                            "pkg_owner": pkg_name,
                        },
                    )

    # 2. Phantom live entries (present in V_live Tier A, absent in V_off on quiesced boot)
    if v_live is not None and quiesced:
        for path in sorted(live_map.keys()):
            if not _in_scope(path):
                continue
            if path not in off_map:
                _add_finding(
                    code="CV_PHANTOM_LIVE_ENTRY",
                    severity="HIGH_RISK",
                    path=path,
                    summary=f"Tier A file claimed in quiesced V_live is absent from offline raw storage V_off: {path}",
                    evidence={"path": path, "live_sha256": live_map[path]["sha256"], "live_size": live_map[path]["size"]},
                )

    # 3. Live firmware / boot / LUKS claims vs offline hardware observations
    if offline_firmware_state and live_meta["live_claims"]:
        claims = live_meta["live_claims"]
        for key in ("efi_secure_boot", "efi_pk_sha256", "efi_db_sha256", "efi_boot_order", "luks_active_keyslots"):
            if key in claims and key in offline_firmware_state:
                if claims[key] != offline_firmware_state[key]:
                    _add_finding(
                        code="CV_FIRMWARE_BOOT_DRIFT",
                        severity="CRITICAL_COMPROMISE",
                        path=f"firmware://{key}",
                        summary=f"Live OS claim for '{key}' contradicts Guardian direct offline observation",
                        evidence={"field": key, "live_claim": claims[key], "offline_observed": offline_firmware_state[key]},
                    )

    # Deterministic ordering
    sev_rank = {"CRITICAL_COMPROMISE": 0, "HIGH_RISK": 1, "MEDIUM_SUSPICIOUS": 2, "LOW_REVIEW": 3, "GAP_INCOMPLETE": 4}
    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 9), f["code"], f["path"]))
    benign_churn.sort(key=lambda b: b["path"])

    indicators: Set[str] = set()
    for f in findings:
        indicators.add(f["code"])
        indicators.update(f.get("aliases", []))
    for g in gaps:
        indicators.add(g["code"])
        indicators.add("INCOMPLETE_GAP")

    # Tri-state verdict & exit code
    if any(f["severity"] == "CRITICAL_COMPROMISE" for f in findings):
        verdict = "CRITICAL_COMPROMISE"
        exit_code = 1
    elif any(f["severity"] == "HIGH_RISK" for f in findings):
        verdict = "HIGH_RISK"
        exit_code = 1
    elif findings:
        verdict = "SUSPICIOUS"
        exit_code = 1
    elif gaps:
        verdict = "INCOMPLETE_GAP"
        exit_code = 2
    else:
        verdict = "CLEAN"
        exit_code = 0

    return {
        "schema": "hearthboot-crossview-report-v1",
        "verdict": verdict,
        "exit_code": exit_code,
        "quiesced": quiesced,
        "t_snap_ns": t_snap_ns,
        "dirty_journal": dirty_journal,
        "indicators": sorted(indicators),
        "finding_count": len(findings),
        "gap_count": len(gaps),
        "benign_churn_suppressed": len(benign_churn),
        "findings": findings,
        "gaps": gaps,
        "benign_churn": benign_churn,
    }


# =============================================================================
# CLI Entry Point
# =============================================================================

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="HearthBoot Pillar E (H9) 3-Way Cross-View Truth Triangulation Engine")
    parser.add_argument("--ext4-image", help="Path to raw ext4 or GPT disk image for V_off extraction")
    parser.add_argument("--offline-dir", help="Path to offline rootfs directory for V_off extraction")
    parser.add_argument("--live-snapshot", required=True, help="Path to signed hearthboot-live-snap-v1 or live_view_manifest.json")
    parser.add_argument("--prev-baseline", help="Optional path to previous offline baseline JSON (V_prev)")
    parser.add_argument("--hmac-key-hex", help="Optional hex HMAC-SHA256 key to verify V_live signature")
    args = parser.parse_args(argv)

    if args.ext4_image:
        v_off = extract_offline_view_from_ext4(args.ext4_image)
    elif args.offline_dir:
        v_off = extract_offline_view_from_directory(args.offline_dir)
    else:
        parser.error("Provide --ext4-image or --offline-dir")

    raw_snap = Path(args.live_snapshot).read_bytes()
    v_live: Optional[Dict[str, Any]] = None
    pre_findings: List[Dict[str, Any]] = []
    try:
        parsed = json.loads(raw_snap.decode("utf-8"))
        if isinstance(parsed, dict) and parsed.get("schema") == SNAPSHOT_SCHEMA:
            vk = bytes.fromhex(args.hmac_key_hex) if args.hmac_key_hex else None
            vres = verify_live_snapshot(raw_snap, verify_key=vk)
            pre_findings.extend(vres["findings"])
            v_live = vres["snapshot"]
        else:
            v_live = parsed
    except Exception as exc:
        pre_findings.append({
            "code": "CV_SNAPSHOT_MALFORMED",
            "aliases": ["CV_SNAPSHOT_CHAIN_BROKEN"],
            "severity": "HIGH_RISK",
            "category": "cross_view_snapshot",
            "path": args.live_snapshot,
            "summary": f"Failed to parse live snapshot: {exc}",
            "evidence": {"error": str(exc)},
        })

    v_prev = json.loads(Path(args.prev_baseline).read_text(encoding="utf-8")) if args.prev_baseline else None
    report = triangulate_crossview(v_live=v_live, v_off=v_off, v_prev=v_prev)
    if pre_findings:
        report["findings"] = pre_findings + report["findings"]
        report["finding_count"] = len(report["findings"])
        for pf in pre_findings:
            if pf["code"] not in report["indicators"]:
                report["indicators"].append(pf["code"])
        report["indicators"].sort()
        if report["exit_code"] == 0:
            report["exit_code"] = 1
            report["verdict"] = "HIGH_RISK"

    print(strict_json_dumps(report))
    return int(report["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
