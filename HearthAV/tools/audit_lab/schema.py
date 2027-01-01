#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Catalog validator, bounded JSON reader & Axiom A1-A10 evidence enforcer.

Validates the canonical 72-metric (12 domains x 6) catalog packaged alongside
this module, provides symlink-safe/depth-bounded/finite-only JSON loading, and
enforces Metrological Axioms A1-A10 fail-closed on submitted audit bundles.

Pure Python 3 standard library — zero external dependencies.
"""
from __future__ import annotations

import datetime as _dt
import json
import math
import os
import stat
from pathlib import Path
from typing import Any, Mapping

CATALOG_PATH = Path(__file__).resolve().parent / "catalog.json"

EXTERNAL_REQUIRED_METRICS: frozenset[str] = frozenset(
    {"AM-11", "AM-50", "AM-53", "AM-56", "AM-72"}
)
PARTIAL_EXTERNAL_MIN_U: dict[str, float] = {
    "AM-07": 0.50,
    "AM-65": 0.50,
}

REQUIRED_METRIC_KEYS: tuple[str, ...] = (
    "id",
    "symbol",
    "name",
    "domain_id",
    "domain_name",
    "scale",
    "units",
    "direction",
    "is_veto",
    "formula_plain",
    "oracle",
    "oracle_trust_boundary",
    "null_hypothesis",
    "falsifier",
    "uncertainty_method",
    "min_sample_guidance",
    "target_gate",
    "veto_floor",
    "goodhart_risk",
    "coupled_counter_metrics",
    "hearthav_surfaces",
)

VALID_DIRECTIONS: frozenset[str] = frozenset(
    {"higher_is_better", "lower_is_better", "exact_zero", "bounded_interval"}
)
VALID_SCALES: frozenset[str] = frozenset(
    {"Nominal", "Ordinal", "Interval", "Ratio", "Absolute"}
)

REQUIRED_EVIDENCE_KEYS: tuple[str, ...] = (
    "id",
    "domain_id",
    "oracle_id",
    "oracle_trust_boundary",
    "falsifier_h0",
    "sample_size",
    "value",
    "ci_low",
    "ci_high",
    "epistemic_u",
    "is_veto",
    "target_pass",
    "veto_pass",
    "reproducibility_hash",
)

_ATTESTATION_STR_KEYS: tuple[str, ...] = (
    "study_id",
    "method",
    "completed_date",
    "reviewer",
)

# Verified numeric veto floors derived from catalog.json for exact contradiction checks.
# AM-08 uses 'point_zero' so an observed disruption (> 0) fails while k=0 with a
# positive finite-sample Clopper-Pearson upper CI is not falsely rejected.
_EXACT_NUMERIC_VETO_FLOORS: dict[str, tuple[str, float]] = {
    "AM-01": ("<=", 0.01),
    "AM-02": (">=", 0.90),
    "AM-06": (">=", 0.99),
    "AM-07": (">=", 0.50),
    "AM-08": ("point_zero", 0.0),
    "AM-12": (">=", 0.85),
    "AM-13": ("<=", 0.05),
    "AM-19": ("<=", 0.01),
    "AM-22": (">=", 0.90),
    "AM-23": ("<=", 250.0),
    "AM-25": ("<=", 200.0),
    "AM-29": ("<=", 0.05),
    "AM-37": (">=", 0.95),
    "AM-42": ("==", 1.00),
    "AM-61": ("==", 1.00),
}

_EXTRA_TRUST_BOUNDARIES: frozenset[str] = frozenset({
    "same_process_self_report",
    "kvm_automated_oracle",
    "kvm_external_oracle",
    "automated_partial_oracle",
})

_HEX_CHARS = frozenset("0123456789abcdef")

__all__ = [
    "CATALOG_PATH",
    "EXTERNAL_REQUIRED_METRICS",
    "PARTIAL_EXTERNAL_MIN_U",
    "REQUIRED_EVIDENCE_KEYS",
    "REQUIRED_METRIC_KEYS",
    "VALID_DIRECTIONS",
    "VALID_SCALES",
    "load_catalog",
    "read_bounded_json",
    "validate_catalog",
    "validate_evidence_bundle",
]


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token}")


def _reject_non_finite_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite JSON float rejected: {token}")
    return val


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _check_json_depth(text: str, max_depth: int) -> None:
    """Iteratively verify JSON container nesting depth without recursion."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds max_depth={max_depth}")
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                raise ValueError("Unbalanced closing bracket in JSON")


def _read_regular_bytes(path: Path, max_bytes: int) -> bytes:
    """Read a regular non-symlink file with O_NOFOLLOW and strict byte cap."""
    flags = os.O_RDONLY | os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    fd = os.open(os.fspath(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular file: {path}")
        if st.st_size > max_bytes:
            raise ValueError(
                f"File {path} size {st.st_size} exceeds max_bytes={max_bytes}"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = (max_bytes + 1) - total
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"File {path} exceeds max_bytes={max_bytes}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def parse_bounded_json_text(text: str, *, max_depth: int = 32) -> Any:
    """Validate depth and parse JSON rejecting duplicate keys, NaN/Inf, and float overflow."""
    if max_depth < 1:
        raise ValueError("max_depth must be >= 1")
    _check_json_depth(text, max_depth)
    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_float=_reject_non_finite_float,
        parse_constant=_reject_json_constant,
    )


def read_bounded_json(
    path: Path, max_bytes: int = 4 * 1024 * 1024, max_depth: int = 32
) -> Any:
    """Safely load JSON with O_NOFOLLOW, regular-file check, byte & depth caps."""
    if max_bytes < 1:
        raise ValueError("max_bytes must be >= 1")
    raw = _read_regular_bytes(Path(path), max_bytes)
    text = raw.decode("utf-8")
    return parse_bounded_json_text(text, max_depth=max_depth)


def load_catalog(path: Path | None = None) -> dict[str, Any]:
    """Load canonical 72-metric catalog JSON from disk safely."""
    target = CATALOG_PATH if path is None else Path(path)
    data = read_bounded_json(target, max_bytes=2 * 1024 * 1024, max_depth=16)
    if not isinstance(data, dict):
        raise ValueError("Catalog root must be a JSON object")
    return data


def _is_clean_ascii_str(value: Any) -> bool:
    """True iff value is a non-empty stripped printable ASCII str with no control chars."""
    if not isinstance(value, str) or not value or value != value.strip():
        return False
    return all(32 <= ord(ch) <= 126 for ch in value)


def _is_iso_date(value: Any) -> bool:
    """True iff value is a strict non-future YYYY-MM-DD calendar date (UTC)."""
    if not _is_clean_ascii_str(value) or len(value) != 10:
        return False
    try:
        dt = _dt.date.fromisoformat(value)
    except ValueError:
        return False
    return dt <= _dt.datetime.now(_dt.timezone.utc).date()


def _is_hex64(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in _HEX_CHARS for ch in value)
    )


def _is_finite_real(value: Any) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(float(value))
    )


def _has_valid_external_attestation(entry: Mapping[str, Any]) -> bool:
    att = entry.get("external_study_attestation")
    if not isinstance(att, Mapping):
        return False
    for key in _ATTESTATION_STR_KEYS:
        if not _is_clean_ascii_str(att.get(key)):
            return False
    if not _is_iso_date(att.get("completed_date")):
        return False
    return _is_hex64(att.get("artifact_sha256"))


def validate_catalog(catalog: Mapping[str, Any]) -> list[str]:
    """Verify structural integrity of the 12-domain x 6-metric (72 total) catalog."""
    errors: list[str] = []
    if not isinstance(catalog, Mapping):
        return ["Catalog must be a JSON object"]
    domains = catalog.get("domains", [])
    metrics = catalog.get("metrics", [])
    if not isinstance(domains, list) or len(domains) != 12:
        errors.append(f"Expected 12 domains, got {len(domains) if isinstance(domains, list) else type(domains).__name__}")
        return errors
    if not isinstance(metrics, list) or len(metrics) != 72:
        errors.append(f"Expected 72 metrics, got {len(metrics) if isinstance(metrics, list) else type(metrics).__name__}")
        return errors

    domain_ids = [d.get("id") if isinstance(d, Mapping) else None for d in domains]
    if len(set(domain_ids)) != len(domain_ids) or any(not _is_clean_ascii_str(d) for d in domain_ids):
        errors.append("Duplicate or invalid domain IDs found")

    seen_ids: set[str] = set()
    seen_symbols: set[str] = set()
    per_domain: dict[str, int] = {str(d): 0 for d in domain_ids if isinstance(d, str)}

    for idx, m in enumerate(metrics):
        if not isinstance(m, Mapping):
            errors.append(f"<idx:{idx}>: metric entry must be an object")
            continue
        mid = str(m.get("id", f"<idx:{idx}>"))
        for key in REQUIRED_METRIC_KEYS:
            if key not in m:
                errors.append(f"{mid}: missing required key '{key}'")
            elif m[key] in ("", None, []):
                errors.append(f"{mid}: empty required key '{key}'")
        if mid in seen_ids:
            errors.append(f"Duplicate metric id: {mid}")
        seen_ids.add(mid)
        sym = str(m.get("symbol", ""))
        if sym in seen_symbols:
            errors.append(f"Duplicate metric symbol: {sym}")
        seen_symbols.add(sym)
        if m.get("direction") not in VALID_DIRECTIONS:
            errors.append(f"{mid}: invalid direction '{m.get('direction')}'")
        if m.get("scale") not in VALID_SCALES:
            errors.append(f"{mid}: invalid scale '{m.get('scale')}'")
        if not isinstance(m.get("is_veto"), bool):
            errors.append(f"{mid}: is_veto must be boolean")
        did = str(m.get("domain_id", ""))
        if did not in per_domain:
            errors.append(f"{mid}: unknown domain_id '{did}'")
        else:
            per_domain[did] += 1

    expected_ids = {f"AM-{i:02d}" for i in range(1, 73)}
    if seen_ids != expected_ids:
        missing = sorted(expected_ids - seen_ids)
        extra = sorted(seen_ids - expected_ids)
        errors.append(f"Metric ID set mismatch: missing={missing}, extra={extra}")

    for did, count in sorted(per_domain.items()):
        if count != 6:
            errors.append(f"Domain {did}: expected 6 metrics, got {count}")

    for m in metrics:
        if not isinstance(m, Mapping):
            continue
        refs = m.get("coupled_counter_metrics", [])
        if not isinstance(refs, list):
            errors.append(f"{m.get('id')}: coupled_counter_metrics must be a list")
            continue
        for ref in refs:
            if ref not in expected_ids:
                errors.append(f"{m['id']}: invalid counter-metric ref '{ref}'")

    return errors


def _check_veto_contradiction(
    mid: str,
    cat_metric: Mapping[str, Any],
    val: float,
    lo: float,
    hi: float,
) -> list[str]:
    """Detect veto_pass=True claims that contradict exact_zero or numeric floors."""
    errs: list[str] = []
    if cat_metric.get("direction") == "exact_zero" and (hi > 0.0 or val > 0.0 or lo < 0.0 or val < 0.0):
        errs.append(
            f"{mid}: veto_pass=True contradicts exact_zero (value={val}, ci_low={lo}, ci_high={hi})"
        )
        return errs
    rule = _EXACT_NUMERIC_VETO_FLOORS.get(mid)
    if rule is None:
        return errs
    op, floor = rule
    tol = 1e-9
    if op == "<=" and hi > floor + tol:
        errs.append(
            f"{mid}: veto_pass=True contradicts floor <= {floor} (ci_high={hi})"
        )
    elif op == ">=" and lo < floor - tol:
        errs.append(
            f"{mid}: veto_pass=True contradicts floor >= {floor} (ci_low={lo})"
        )
    elif op == "==" and (abs(val - floor) > tol or lo < floor - tol):
        errs.append(
            f"{mid}: veto_pass=True contradicts floor == {floor} (value={val}, ci_low={lo})"
        )
    elif op == "point_zero" and (val != 0.0 or lo < 0.0):
        errs.append(
            f"{mid}: veto_pass=True contradicts zero observed rate (value={val}, ci_low={lo})"
        )
    return errs


def _validate_single_entry(
    idx: int,
    entry: Any,
    catalog_map: Mapping[str, Mapping[str, Any]],
    valid_boundaries: frozenset[str],
    seen: set[str],
    *,
    strict_external: bool,
) -> list[str]:
    if not isinstance(entry, Mapping):
        return [f"<idx:{idx}>: metric entry must be an object"]

    raw_id = entry.get("id")
    mid = raw_id if _is_clean_ascii_str(raw_id) else f"<idx:{idx}>"
    errors: list[str] = []

    for key in REQUIRED_EVIDENCE_KEYS:
        if key not in entry:
            errors.append(f"{mid}: missing evidence key '{key}'")

    str_keys = ("id", "domain_id", "oracle_id", "oracle_trust_boundary", "falsifier_h0", "reproducibility_hash")
    for key in str_keys:
        if key in entry and not _is_clean_ascii_str(entry[key]):
            errors.append(f"{mid}: invalid or non-ASCII/empty string for '{key}'")

    if "reproducibility_hash" in entry and not _is_hex64(entry["reproducibility_hash"]):
        errors.append(f"{mid}: 'reproducibility_hash' must be lowercase 64-char hex")

    if (
        "oracle_trust_boundary" in entry
        and _is_clean_ascii_str(entry["oracle_trust_boundary"])
        and entry["oracle_trust_boundary"] not in valid_boundaries
    ):
        errors.append(f"{mid}: unknown oracle_trust_boundary '{entry['oracle_trust_boundary']}'")

    if not _is_clean_ascii_str(raw_id):
        return errors

    cat_metric = catalog_map.get(raw_id)
    if cat_metric is None:
        errors.append(f"{mid}: unknown metric ID not in catalog")
    if raw_id in seen:
        errors.append(f"{mid}: duplicate evidence entry")
    seen.add(raw_id)

    for bkey in ("is_veto", "target_pass", "veto_pass"):
        if bkey in entry and not isinstance(entry[bkey], bool):
            errors.append(f"{mid}: '{bkey}' must be a boolean")

    if cat_metric is not None:
        if entry.get("domain_id") != cat_metric.get("domain_id"):
            errors.append(
                f"{mid}: domain_id mismatch (got '{entry.get('domain_id')}', expected '{cat_metric.get('domain_id')}')"
            )
        if isinstance(entry.get("is_veto"), bool) and entry["is_veto"] != cat_metric.get("is_veto"):
            errors.append(
                f"{mid}: is_veto flag ({entry['is_veto']}) contradicts catalog ({cat_metric.get('is_veto')})"
            )
        cat_boundary = cat_metric.get("oracle_trust_boundary")
        ent_boundary = entry.get("oracle_trust_boundary")
        if (
            isinstance(cat_boundary, str) and cat_boundary == "same_process_self_report"
            and isinstance(ent_boundary, str) and ent_boundary != cat_boundary
        ):
            errors.append(f"{mid}: cannot weaken oracle_trust_boundary from '{cat_boundary}' to '{ent_boundary}'")

    raw_n = entry.get("sample_size")
    if isinstance(raw_n, bool) or not isinstance(raw_n, int) or raw_n < 0:
        errors.append(f"{mid}: sample_size must be a non-negative integer (not bool)")
        n_valid: int | None = None
    else:
        n_valid = raw_n

    nums: dict[str, float] = {}
    for nkey in ("value", "ci_low", "ci_high", "epistemic_u"):
        if nkey not in entry:
            continue
        if not _is_finite_real(entry[nkey]):
            errors.append(f"{mid}: '{nkey}' must be a finite real number (not bool)")
        else:
            nums[nkey] = float(entry[nkey])

    if len(nums) < 4:
        return errors

    val, lo, hi, u = nums["value"], nums["ci_low"], nums["ci_high"], nums["epistemic_u"]
    if not (0.0 <= u <= 1.0):
        errors.append(f"{mid}: epistemic_u={u} outside [0, 1]")
    if not (lo <= val <= hi):
        errors.append(f"{mid}: CI ordering violated ({lo} <= {val} <= {hi})")
    if entry.get("oracle_trust_boundary") == "same_process_self_report" and u < 0.50:
        errors.append(f"{mid}: same_process_self_report oracle must carry epistemic_u >= 0.50")
    if n_valid == 0 and u < 1.0:
        errors.append(f"{mid}: sample_size=0 cannot claim epistemic_u < 1.0 (got {u})")
    if (
        entry.get("is_veto") is True
        and entry.get("veto_pass") is False
        and u >= 1.0
    ):
        errors.append(
            f"{mid}: cannot hide veto_pass=False failure behind epistemic_u=1.0"
        )

    if strict_external:
        if raw_id in EXTERNAL_REQUIRED_METRICS and u < 0.50 and not _has_valid_external_attestation(entry):
            errors.append(
                f"{mid}: external-required metric cannot claim epistemic_u < 0.50 without valid external_study_attestation"
            )
        min_u = PARTIAL_EXTERNAL_MIN_U.get(raw_id)
        if min_u is not None and u < min_u and not _has_valid_external_attestation(entry):
            errors.append(
                f"{mid}: partial-external metric cannot claim epistemic_u < {min_u} without valid external_study_attestation"
            )

    if (
        cat_metric is not None
        and entry.get("is_veto") is True
        and entry.get("veto_pass") is True
        and (u < 1.0 or (n_valid is not None and n_valid > 0))
    ):
        errors.extend(_check_veto_contradiction(mid, cat_metric, val, lo, hi))

    return errors


def validate_evidence_bundle(
    bundle: Mapping[str, Any],
    catalog: Mapping[str, Any],
    *,
    strict_external: bool = True,
) -> list[str]:
    """Enforce Metrological Axioms A1-A10 fail-closed on an audit evidence bundle."""
    if not isinstance(bundle, Mapping):
        return ["Bundle must be a JSON object"]
    if not isinstance(catalog, Mapping):
        return ["Catalog must be a JSON object"]

    errors: list[str] = []
    if not _is_clean_ascii_str(bundle.get("bundle_id")):
        errors.append("Bundle missing non-empty ASCII 'bundle_id'")
    if not _is_clean_ascii_str(bundle.get("reproducibility_hash")) or not _is_hex64(bundle.get("reproducibility_hash")):
        errors.append("Bundle 'reproducibility_hash' must be lowercase 64-char hex")

    entries = bundle.get("metrics")
    if not isinstance(entries, list) or not entries:
        errors.append("Bundle 'metrics' must be a non-empty list")
        return errors

    catalog_map: dict[str, Mapping[str, Any]] = {}
    for m in catalog.get("metrics", []):
        if isinstance(m, Mapping) and isinstance(m.get("id"), str):
            catalog_map[m["id"]] = m
    valid_boundaries = frozenset(
        str(m.get("oracle_trust_boundary"))
        for m in catalog_map.values()
        if isinstance(m.get("oracle_trust_boundary"), str) and m.get("oracle_trust_boundary")
    ) | _EXTRA_TRUST_BOUNDARIES

    seen: set[str] = set()
    for idx, entry in enumerate(entries):
        errors.extend(
            _validate_single_entry(
                idx, entry, catalog_map, valid_boundaries, seen, strict_external=strict_external
            )
        )
    return errors
