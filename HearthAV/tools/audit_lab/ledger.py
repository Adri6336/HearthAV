#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Tamper-evident append-only SAV-Audit JSONL ledger with SHA-256 Merkle tree.

Implements hash-chained entries with domain-separated binary SHA-256 Merkle
roots (Crosby & Wallach, USENIX Security 2009), symlink-safe bounded reads,
crash-safe atomic updates (mkstemp + fsync + os.replace), and sequential
regression monitoring via stats.sequential_regression_edetector.

Pure Python 3 standard library — zero external dependencies.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import math
import os
import stat
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import schema, stats

GENESIS_HASH = "0" * 64
_LOWER_HEX = frozenset("0123456789abcdef")

REQUIRED_LEDGER_KEYS: tuple[str, ...] = (
    "seq",
    "ts_utc",
    "git_sha",
    "bundle_id",
    "bundle_sha256",
    "tier",
    "metrics_snapshot",
    "prev_hash",
    "entry_hash",
    "merkle_root",
)

__all__ = [
    "GENESIS_HASH",
    "REQUIRED_LEDGER_KEYS",
    "append_entry",
    "compute_merkle_root",
    "sav_audit_status",
    "verify_ledger",
]


def _canonical_json(obj: Any) -> str:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_lower_hex64(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in _LOWER_HEX for ch in value)
    )


def _is_finite_real(value: Any) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(float(value))
    )


def compute_merkle_root(leaves: Sequence[str]) -> str:
    """Compute domain-separated binary SHA-256 Merkle root over leaf strings.

    Leaf digest: H(0x00 || utf8(leaf))
    Node digest: H(0x01 || left || right), duplicating the final odd node.
    """
    if not leaves:
        return _sha256_hex(b"")
    level: list[bytes] = []
    for leaf in leaves:
        if not isinstance(leaf, str):
            raise ValueError("Merkle leaves must be strings")
        level.append(hashlib.sha256(b"\x00" + leaf.encode("utf-8")).digest())
    while len(level) > 1:
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            next_level.append(hashlib.sha256(b"\x01" + left + right).digest())
        level = next_level
    return level[0].hex()


def _entry_digest(entry: Mapping[str, Any]) -> str:
    payload = {k: v for k, v in entry.items() if k not in ("entry_hash", "merkle_root")}
    return _sha256_hex(_canonical_json(payload).encode("utf-8"))


def _extract_metrics_snapshot(bundle: Mapping[str, Any]) -> dict[str, float]:
    """Extract finite measured (u < 1.0) metric values from an audit bundle."""
    snapshot: dict[str, float] = {}
    metrics = bundle.get("metrics")
    if not isinstance(metrics, list):
        raise ValueError("bundle['metrics'] must be a list")
    for entry in metrics:
        if not isinstance(entry, Mapping):
            raise ValueError("each bundle metric must be an object")
        mid = entry.get("id")
        if not isinstance(mid, str) or not mid.strip():
            raise ValueError("metric entry missing valid string id")
        raw_u = entry.get("epistemic_u")
        raw_val = entry.get("value")
        if not _is_finite_real(raw_u) or not _is_finite_real(raw_val):
            raise ValueError(f"{mid}: non-finite or boolean numeric value in bundle")
        if float(raw_u) < 1.0:
            snapshot[mid] = float(raw_val)
    return dict(sorted(snapshot.items()))


def _read_ledger_bytes(ledger_path: Path, max_bytes: int) -> bytes:
    """Read ledger strictly rejecting symlinks, non-regular files, and oversize."""
    flags = os.O_RDONLY | os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    fd = os.open(os.fspath(ledger_path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Ledger is not a regular file: {ledger_path}")
        if st.st_size > max_bytes:
            raise ValueError(
                f"Ledger size {st.st_size} exceeds max_bytes={max_bytes}"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, (max_bytes + 1) - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Ledger exceeds max_bytes={max_bytes}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    """Crash-safe atomic write via mkstemp in target.parent + fsync + replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=".ledger.", suffix=".tmp", dir=os.fspath(target.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(os.fspath(tmp_path), os.fspath(target))
        dir_fd = os.open(os.fspath(target.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        if fd >= 0:
            os.close(fd)
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def _validate_record_shape(rec: Any, idx: int) -> list[str]:
    if not isinstance(rec, Mapping):
        return [f"line {idx}: ledger record must be a JSON object"]
    errs: list[str] = []
    for key in REQUIRED_LEDGER_KEYS:
        if key not in rec:
            errs.append(f"line {idx}: missing field '{key}'")
    if errs:
        return errs
    seq = rec["seq"]
    if isinstance(seq, bool) or not isinstance(seq, int) or seq != idx:
        errs.append(f"line {idx}: expected seq={idx}, got {seq!r}")
    if not isinstance(rec["ts_utc"], str) or not rec["ts_utc"].strip():
        errs.append(f"line {idx}: invalid ts_utc")
    if not isinstance(rec["git_sha"], str):
        errs.append(f"line {idx}: invalid git_sha")
    if not isinstance(rec["bundle_id"], str) or not rec["bundle_id"].strip():
        errs.append(f"line {idx}: invalid bundle_id")
    if not _is_lower_hex64(rec["bundle_sha256"]):
        errs.append(f"line {idx}: invalid bundle_sha256")
    if not isinstance(rec["tier"], str):
        errs.append(f"line {idx}: invalid tier")
    snap = rec["metrics_snapshot"]
    if not isinstance(snap, Mapping):
        errs.append(f"line {idx}: metrics_snapshot must be an object")
    else:
        for mk, mv in snap.items():
            if not isinstance(mk, str) or not _is_finite_real(mv):
                errs.append(f"line {idx}: invalid snapshot entry {mk!r}={mv!r}")
    for hkey in ("prev_hash", "entry_hash", "merkle_root"):
        if not _is_lower_hex64(rec[hkey]):
            errs.append(f"line {idx}: invalid {hkey}")
    return errs


def _load_and_verify_lines(
    ledger_path: Path, max_bytes: int, max_lines: int
) -> tuple[list[dict[str, Any]], list[str], str, str]:
    """Read, parse, and cryptographically verify every record in ledger_path."""
    path = Path(ledger_path)
    if not os.path.lexists(path):
        return [], [f"Ledger does not exist: {path}"], "", ""
    if path.is_symlink():
        return [], [f"Refusing symlink ledger: {path}"], "", ""
    try:
        raw = _read_ledger_bytes(path, max_bytes)
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return [], [str(exc)], "", ""

    if not text:
        return [], ["Ledger file is empty"], "", ""
    lines = text.splitlines()
    if len(lines) > max_lines:
        return [], [f"Ledger line count {len(lines)} exceeds max_lines={max_lines}"], "", ""

    records: list[dict[str, Any]] = []
    leaves: list[str] = []
    errors: list[str] = []
    expected_prev = GENESIS_HASH

    for idx, line in enumerate(lines):
        if not line.strip():
            errors.append(f"line {idx}: empty line not permitted in ledger")
            continue
        try:
            rec = schema.parse_bounded_json_text(line, max_depth=16)
        except (ValueError, json.JSONDecodeError) as exc:
            errors.append(f"line {idx}: invalid JSON ({exc})")
            continue
        shape_errs = _validate_record_shape(rec, idx)
        if shape_errs:
            errors.extend(shape_errs)
            continue
        if rec["prev_hash"] != expected_prev:
            errors.append(
                f"line {idx}: prev_hash mismatch (got {rec['prev_hash']}, expected {expected_prev})"
            )
        actual_hash = _entry_digest(rec)
        if rec["entry_hash"] != actual_hash:
            errors.append(
                f"line {idx}: entry_hash tampered (got {rec['entry_hash']}, expected {actual_hash})"
            )
        leaves.append(rec["entry_hash"])
        actual_root = compute_merkle_root(leaves)
        if rec["merkle_root"] != actual_root:
            errors.append(
                f"line {idx}: merkle_root mismatch (got {rec['merkle_root']}, expected {actual_root})"
            )
        expected_prev = rec["entry_hash"]
        records.append(dict(rec))

    last_root = compute_merkle_root(leaves) if leaves else ""
    last_hash = leaves[-1] if leaves else ""
    return records, errors, last_root, last_hash


def verify_ledger(
    ledger_path: Path, *, max_bytes: int = 16 * 1024 * 1024, max_lines: int = 50000
) -> dict[str, Any]:
    """Cryptographically verify the entire append-only hash-chain and Merkle log."""
    if max_bytes < 1 or max_lines < 1:
        raise ValueError("max_bytes and max_lines must be >= 1")
    records, errors, last_root, last_hash = _load_and_verify_lines(
        Path(ledger_path), max_bytes, max_lines
    )
    return {
        "valid": not errors and bool(records),
        "entries": len(records),
        "merkle_root": last_root,
        "last_entry_hash": last_hash,
        "errors": errors,
    }


def append_entry(
    ledger_path: Path, bundle: Mapping[str, Any], *, git_sha: str = ""
) -> dict[str, Any]:
    """Validate and atomically append a hash-chained Merkle record to ledger_path."""
    path = Path(ledger_path)
    if path.is_symlink():
        raise ValueError(f"Refusing to append to symlink ledger: {path}")
    if not isinstance(bundle, Mapping):
        raise ValueError("bundle must be a mapping")
    bundle_id = bundle.get("bundle_id")
    if not isinstance(bundle_id, str) or not bundle_id.strip():
        raise ValueError("bundle missing non-empty 'bundle_id'")
    repro_hash = bundle.get("reproducibility_hash")
    if not isinstance(repro_hash, str) or not repro_hash.strip():
        raise ValueError("bundle missing non-empty 'reproducibility_hash'")

    snapshot = _extract_metrics_snapshot(bundle)
    bundle_sha = _sha256_hex(_canonical_json(bundle).encode("utf-8"))
    tier = str(bundle.get("tier", bundle.get("audit_mode", "unspecified")))

    existing_bytes = b""
    existing_leaves: list[str] = []
    prev_hash = GENESIS_HASH
    seq = 0

    if os.path.lexists(path):
        records, errs, _, last_hash = _load_and_verify_lines(
            path, max_bytes=16 * 1024 * 1024, max_lines=50000
        )
        if errs:
            raise ValueError(f"Cannot append to invalid ledger: {'; '.join(errs[:3])}")
        existing_bytes = _read_ledger_bytes(path, 16 * 1024 * 1024)
        if existing_bytes and not existing_bytes.endswith(b"\n"):
            existing_bytes += b"\n"
        existing_leaves = [r["entry_hash"] for r in records]
        prev_hash = last_hash
        seq = len(records)

    entry: dict[str, Any] = {
        "seq": seq,
        "ts_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "git_sha": str(git_sha),
        "bundle_id": bundle_id.strip(),
        "bundle_sha256": bundle_sha,
        "tier": tier,
        "metrics_snapshot": snapshot,
        "prev_hash": prev_hash,
    }
    entry_hash = _entry_digest(entry)
    entry["entry_hash"] = entry_hash
    entry["merkle_root"] = compute_merkle_root(existing_leaves + [entry_hash])

    line_bytes = (_canonical_json(entry) + "\n").encode("utf-8")
    _atomic_write_bytes(path, existing_bytes + line_bytes)
    return entry


def sav_audit_status(
    ledger_path: Path, baselines: Mapping[str, float] | None = None
) -> dict[str, Any]:
    """Verify ledger integrity and run sequential regression e-detectors on history."""
    records, errors, last_root, last_hash = _load_and_verify_lines(
        Path(ledger_path), max_bytes=16 * 1024 * 1024, max_lines=50000
    )
    if errors or not records:
        return {
            "ledger_valid": False,
            "entries": len(records),
            "merkle_root": last_root,
            "last_entry_hash": last_hash,
            "alerts": [],
            "metrics": {},
            "errors": errors,
        }

    series_by_metric: dict[str, list[float]] = {}
    for rec in records:
        for mid, val in rec["metrics_snapshot"].items():
            series_by_metric.setdefault(mid, []).append(float(val))

    per_metric: dict[str, dict[str, Any]] = {}
    alerts: list[str] = []
    for mid, values in sorted(series_by_metric.items()):
        if any(not (0.0 <= v <= 1.0) for v in values):
            per_metric[mid] = {"status": "skipped_non_unit_scale", "n": len(values)}
            continue
        mu0 = (
            float(baselines[mid])
            if baselines is not None and mid in baselines
            else values[0]
        )
        if not (0.0 < mu0 <= 1.0):
            per_metric[mid] = {"status": "skipped_zero_baseline", "n": len(values)}
            continue
        det = stats.sequential_regression_edetector(values, baseline_mu0=mu0)
        det["status"] = "alarm" if det["alarm_triggered"] else "ok"
        per_metric[mid] = det
        if det["alarm_triggered"]:
            alerts.append(mid)

    return {
        "ledger_valid": True,
        "entries": len(records),
        "merkle_root": last_root,
        "last_entry_hash": last_hash,
        "alerts": sorted(alerts),
        "metrics": per_metric,
        "errors": [],
    }
