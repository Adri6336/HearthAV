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
import fcntl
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
    Node digest: H(0x01 || left || right), promoting an unpaired odd node
    directly upward without duplicating it (RFC 6962 / CVE-2012-2459 safe).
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
            if idx + 1 < len(level):
                next_level.append(
                    hashlib.sha256(b"\x01" + level[idx] + level[idx + 1]).digest()
                )
            else:
                next_level.append(level[idx])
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


def _parse_utc_ts(value: Any) -> _dt.datetime | None:
    """Strictly parse an ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ or +00:00)."""
    if not isinstance(value, str) or not value or value != value.strip() or "T" not in value:
        return None
    norm = value[:-1] + "+00:00" if value.endswith("Z") else value
    if not norm.endswith("+00:00"):
        return None
    try:
        dt = _dt.datetime.fromisoformat(norm)
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() != _dt.timedelta(0):
        return None
    return dt


def _is_valid_git_sha(value: Any) -> bool:
    """True iff value is empty or lowercase hex (1..64 chars, no control/whitespace chars)."""
    return isinstance(value, str) and (
        value == "" or (1 <= len(value) <= 64 and all(ch in _LOWER_HEX for ch in value))
    )


def _load_catalog_map() -> dict[str, Mapping[str, Any]]:
    """Load canonical catalog metrics keyed by ID; empty mapping if unreadable."""
    try:
        catalog = schema.load_catalog()
    except (OSError, ValueError):
        return {}
    return {
        str(m["id"]): m
        for m in catalog.get("metrics", [])
        if isinstance(m, Mapping) and isinstance(m.get("id"), str)
    }


def _unit_scale_metric_ids() -> frozenset[str]:
    """Derive unit-scale [0, 1] metric IDs from canonical catalog units."""
    cat_map = _load_catalog_map()
    out: set[str] = set()
    for mid, m in cat_map.items():
        units = str(m.get("units", "")).lower()
        if any(
            tok in units for tok in ("[0,1]", "fraction", "probability", "auc", "scalar [0,1]")
        ):
            out.add(mid)
    return frozenset(out)


def _validate_record_shape(
    rec: Any, idx: int, known_ids: frozenset[str] | None = None
) -> list[str]:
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
    if _parse_utc_ts(rec["ts_utc"]) is None:
        errs.append(f"line {idx}: invalid UTC ISO-8601 ts_utc {rec['ts_utc']!r}")
    if not _is_valid_git_sha(rec["git_sha"]):
        errs.append(f"line {idx}: invalid git_sha")
    if not schema._is_clean_ascii_str(rec["bundle_id"]):
        errs.append(f"line {idx}: invalid bundle_id")
    if not _is_lower_hex64(rec["bundle_sha256"]):
        errs.append(f"line {idx}: invalid bundle_sha256")
    if not schema._is_clean_ascii_str(rec["tier"]):
        errs.append(f"line {idx}: invalid tier")
    snap = rec["metrics_snapshot"]
    if not isinstance(snap, Mapping):
        errs.append(f"line {idx}: metrics_snapshot must be an object")
    else:
        valid_ids = frozenset(_load_catalog_map()) if known_ids is None else known_ids
        for mk, mv in snap.items():
            if not isinstance(mk, str) or mk not in valid_ids or not _is_finite_real(mv):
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
    prev_ts: _dt.datetime | None = None
    prev_ts_raw = ""
    known_ids = frozenset(_load_catalog_map())

    for idx, line in enumerate(lines):
        if not line.strip():
            errors.append(f"line {idx}: empty line not permitted in ledger")
            continue
        try:
            rec = schema.parse_bounded_json_text(line, max_depth=16)
        except (ValueError, json.JSONDecodeError) as exc:
            errors.append(f"line {idx}: invalid JSON ({exc})")
            continue
        shape_errs = _validate_record_shape(rec, idx, known_ids)
        if shape_errs:
            errors.extend(shape_errs)
            continue
        cur_ts = _parse_utc_ts(rec["ts_utc"])
        if cur_ts is not None and prev_ts is not None and cur_ts < prev_ts:
            errors.append(
                f"line {idx}: timestamp rollback ({rec['ts_utc']} < {prev_ts_raw})"
            )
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
        if cur_ts is not None:
            prev_ts = cur_ts
            prev_ts_raw = rec["ts_utc"]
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


def _validate_partial_metric_entry(entry: Mapping[str, Any], cat_metric: Mapping[str, Any]) -> None:
    """Enforce semantic invariants on minimal/partial bundle metric entries."""
    mid = str(cat_metric["id"])
    raw_u, raw_val = entry.get("epistemic_u"), entry.get("value")
    if not _is_finite_real(raw_u) or not _is_finite_real(raw_val):
        raise ValueError(f"{mid}: non-finite or boolean numeric value in bundle")
    u, val = float(raw_u), float(raw_val)
    if not (0.0 <= u <= 1.0):
        raise ValueError(f"{mid}: epistemic_u={u} outside [0, 1]")

    lo = hi = val
    has_lo, has_hi = "ci_low" in entry, "ci_high" in entry
    if has_lo:
        if not _is_finite_real(entry["ci_low"]):
            raise ValueError(f"{mid}: ci_low must be a finite real number (not bool)")
        lo = float(entry["ci_low"])
    if has_hi:
        if not _is_finite_real(entry["ci_high"]):
            raise ValueError(f"{mid}: ci_high must be a finite real number (not bool)")
        hi = float(entry["ci_high"])
    if has_lo and has_hi and not (lo <= val <= hi):
        raise ValueError(f"{mid}: CI ordering violated ({lo} <= {val} <= {hi})")
    if (has_lo and lo > val) or (has_hi and val > hi):
        raise ValueError(f"{mid}: CI ordering violated ({lo} <= {val} <= {hi})")

    n_val: int | None = None
    if "sample_size" in entry:
        raw_n = entry["sample_size"]
        if isinstance(raw_n, bool) or not isinstance(raw_n, int) or raw_n < 0:
            raise ValueError(f"{mid}: sample_size must be a non-negative integer (not bool)")
        n_val = raw_n
        if n_val == 0 and u < 1.0:
            raise ValueError(f"{mid}: sample_size=0 cannot claim epistemic_u < 1.0 (got {u})")

    if "is_veto" in entry:
        if not isinstance(entry["is_veto"], bool):
            raise ValueError(f"{mid}: is_veto must be a boolean")
        if entry["is_veto"] != bool(cat_metric.get("is_veto")):
            raise ValueError(
                f"{mid}: is_veto flag ({entry['is_veto']}) contradicts catalog ({cat_metric.get('is_veto')})"
            )
    if "veto_pass" in entry:
        if not isinstance(entry["veto_pass"], bool):
            raise ValueError(f"{mid}: veto_pass must be a boolean")
        if (
            entry["veto_pass"] is True
            and bool(cat_metric.get("is_veto"))
            and (u < 1.0 or (n_val is not None and n_val > 0))
        ):
            contra = schema._check_veto_contradiction(mid, cat_metric, val, lo, hi)
            if contra:
                raise ValueError("; ".join(contra))


def _validate_bundle_for_append(bundle: Mapping[str, Any]) -> tuple[str, str, dict[str, float]]:
    """Validate required schema invariants before appending a bundle via API."""
    if not isinstance(bundle, Mapping):
        raise ValueError("bundle must be a mapping")
    bundle_id = bundle.get("bundle_id")
    if not schema._is_clean_ascii_str(bundle_id):
        raise ValueError("bundle missing valid printable-ASCII 'bundle_id'")
    repro_hash = bundle.get("reproducibility_hash")
    if not schema._is_hex64(repro_hash):
        raise ValueError("bundle 'reproducibility_hash' must be lowercase 64-char hex")
    if "tier" in bundle:
        raw_tier = bundle["tier"]
    elif "audit_mode" in bundle:
        raw_tier = bundle["audit_mode"]
    else:
        raw_tier = "unspecified"
    if not schema._is_clean_ascii_str(raw_tier):
        raise ValueError("bundle 'tier' must be a non-empty printable-ASCII string")

    snapshot = _extract_metrics_snapshot(bundle)
    catalog = schema.load_catalog()
    cat_map = {
        str(m["id"]): m
        for m in catalog.get("metrics", [])
        if isinstance(m, Mapping) and isinstance(m.get("id"), str)
    }
    entries = bundle.get("metrics", [])
    req_keys = set(schema.REQUIRED_EVIDENCE_KEYS)
    if entries and all(isinstance(e, Mapping) and req_keys.issubset(e.keys()) for e in entries):
        errs = schema.validate_evidence_bundle(bundle, catalog, strict_external=True)
        if errs:
            raise ValueError(f"Bundle failed schema validation: {'; '.join(errs[:5])}")
        return str(bundle_id), str(raw_tier), snapshot

    seen_ids: set[str] = set()
    for entry in entries:
        mid = entry.get("id")
        if not isinstance(mid, str) or mid in seen_ids:
            raise ValueError(f"duplicate or invalid metric ID in bundle: {mid!r}")
        seen_ids.add(mid)
        cat_metric = cat_map.get(mid)
        if cat_metric is None:
            raise ValueError(f"unknown metric ID not in catalog: {mid!r}")
        _validate_partial_metric_entry(entry, cat_metric)
        u_val = float(entry["epistemic_u"])
        if entry.get("oracle_trust_boundary") == "same_process_self_report" and u_val < 0.50:
            raise ValueError(f"{mid}: same_process_self_report oracle must carry epistemic_u >= 0.50")
        if entry.get("is_veto") is True and entry.get("veto_pass") is False and u_val >= 1.0:
            raise ValueError(f"{mid}: cannot hide veto_pass=False failure behind epistemic_u=1.0")
        if mid in schema.EXTERNAL_REQUIRED_METRICS and u_val < 0.50 and not schema._has_valid_external_attestation(entry):
            raise ValueError(f"{mid}: external-required metric cannot claim epistemic_u < 0.50 without attestation")
        min_u = schema.PARTIAL_EXTERNAL_MIN_U.get(mid)
        if min_u is not None and u_val < min_u and not schema._has_valid_external_attestation(entry):
            raise ValueError(f"{mid}: partial-external metric cannot claim epistemic_u < {min_u} without attestation")
    return str(bundle_id), str(raw_tier), snapshot


def _has_symlink_component(path: Path) -> bool:
    """Return True if ``path`` or any user-space ancestor directory is a symlink."""
    abs_path = Path(os.path.abspath(path))
    skip = (Path("/var/run"), Path("/bin"), Path("/sbin"), Path("/lib"), Path("/lib64"))
    if path.is_symlink() or abs_path.is_symlink():
        return True
    for parent in abs_path.parents:
        if parent in skip or parent == Path("/"):
            continue
        if parent.is_symlink():
            return True
    return False


def append_entry(
    ledger_path: Path, bundle: Mapping[str, Any], *, git_sha: str = ""
) -> dict[str, Any]:
    """Validate and atomically append a hash-chained Merkle record to ledger_path."""
    path = Path(ledger_path)
    if _has_symlink_component(path):
        raise ValueError(f"Refusing to append to symlink ledger path: {path}")
    if not _is_valid_git_sha(git_sha):
        raise ValueError(f"Invalid git_sha for ledger entry: {git_sha!r}")
    bundle_id, tier, snapshot = _validate_bundle_for_append(bundle)
    bundle_sha = _sha256_hex(_canonical_json(bundle).encode("utf-8"))

    ts_str = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    now_ts = _parse_utc_ts(ts_str)
    existing_bytes = b""
    existing_leaves: list[str] = []
    prev_hash = GENESIS_HASH
    seq = 0

    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.parent / f".{path.name}.lock"
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        if os.path.lexists(path):
            existing_bytes = _read_ledger_bytes(path, 16 * 1024 * 1024)
            records, errs, _, last_hash = _load_and_verify_lines(
                path, max_bytes=16 * 1024 * 1024, max_lines=50000
            )
            if errs:
                raise ValueError(f"Cannot append to invalid ledger: {'; '.join(errs[:3])}")
            last_ts = _parse_utc_ts(records[-1]["ts_utc"]) if records else None
            if last_ts is not None and now_ts is not None and now_ts < last_ts:
                raise ValueError(
                    f"Cannot append: existing ledger last ts_utc ({records[-1]['ts_utc']}) is in the future relative to {ts_str}"
                )
            if existing_bytes and not existing_bytes.endswith(b"\n"):
                existing_bytes += b"\n"
            existing_leaves = [r["entry_hash"] for r in records]
            prev_hash = last_hash
            seq = len(records)

        entry: dict[str, Any] = {
            "seq": seq,
            "ts_utc": ts_str,
            "git_sha": str(git_sha),
            "bundle_id": bundle_id,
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
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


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

    known_ids = frozenset(_load_catalog_map())
    unit_scale_ids = _unit_scale_metric_ids()
    series_by_metric: dict[str, list[float]] = {}
    for rec in records:
        for mid, val in rec["metrics_snapshot"].items():
            series_by_metric.setdefault(mid, []).append(float(val))

    per_metric: dict[str, dict[str, Any]] = {}
    alerts: list[str] = []
    for mid, values in sorted(series_by_metric.items()):
        if mid not in known_ids:
            per_metric[mid] = {"status": "unknown_metric_id", "n": len(values)}
            alerts.append(mid)
            continue
        anomalies = [
            {"index": i, "value": v}
            for i, v in enumerate(values)
            if not (0.0 <= v <= 1.0)
        ]
        if anomalies and mid not in unit_scale_ids:
            per_metric[mid] = {"status": "skipped_non_unit_scale", "n": len(values)}
            continue
        series = [max(0.0, min(1.0, v)) for v in values] if anomalies else values
        raw_mu0 = (
            float(baselines[mid])
            if baselines is not None and mid in baselines
            else series[0]
        )
        mu0 = max(1e-6, min(1.0, raw_mu0)) if anomalies else raw_mu0
        if not (0.0 < mu0 <= 1.0):
            per_metric[mid] = {"status": "skipped_zero_baseline", "n": len(values)}
            continue
        det = stats.sequential_regression_edetector(series, baseline_mu0=mu0)
        if anomalies:
            det["anomalies"] = anomalies
            det["anomaly_count"] = len(anomalies)
            det["status"] = "alarm" if det["alarm_triggered"] else "out_of_range_anomaly"
            per_metric[mid] = det
            alerts.append(mid)
        else:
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
