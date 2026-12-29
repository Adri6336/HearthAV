#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Merge completed P1-P8 external study results into a HearthAudit evidence bundle.

Enforces Axiom A1-A10 fail-closed validation (strict_external=True), skips entries
whose status is not "COMPLETED", recomputes AM-70 (OICA), dual-scope verdict
aggregation, and reproducibility SHA-256, and optionally appends to an RFC 6962
Merkle SAV-Audit ledger and renders a sanitized Elder Markdown report.

Pure Python 3 stdlib only. Zero eval, exec, shell=True, or pickle.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, Mapping, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[2]
_TOOLS_DIR = _REPO_ROOT / "HearthAV" / "tools"
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from audit_lab import ledger, runner, schema, stats  # noqa: E402

_ALLOWED_ENTRY_KEYS: frozenset[str] = frozenset(schema.REQUIRED_EVIDENCE_KEYS) | frozenset(
    {"external_study_attestation", "evidence_note", "details"}
)


def _atomic_write_text(target: Path, text: str) -> None:
    """Atomically write UTF-8 text to target, refusing symlinks."""
    dest = Path(target)
    if dest.is_symlink():
        raise ValueError(f"Refusing to write to symlink: {dest}")
    if dest.exists() and not dest.is_file():
        raise ValueError(f"Refusing to write to non-regular path: {dest}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    data = text.encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".merge_ext.", suffix=".tmp", dir=os.fspath(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.fsync(fd)
        os.close(fd)
        fd = -1
        if dest.is_symlink():
            raise ValueError(f"Refusing to replace symlink: {dest}")
        os.replace(os.fspath(tmp_path), os.fspath(dest))
        dir_fd = os.open(os.fspath(dest.parent), os.O_RDONLY)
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


def merge_bundles(
    base_bundle: Mapping[str, Any],
    external_patch: Mapping[str, Any],
    catalog: Mapping[str, Any],
) -> tuple[dict[str, Any], list[str], list[str]]:
    """Merge COMPLETED entries from external_patch into base_bundle and validate."""
    cat_map = {
        str(m["id"]): m
        for m in catalog.get("metrics", [])
        if isinstance(m, Mapping) and isinstance(m.get("id"), str)
    }
    base_metrics = base_bundle.get("metrics")
    if not isinstance(base_metrics, list) or not base_metrics:
        raise ValueError("Base bundle 'metrics' must be a non-empty list")

    ext_metrics = external_patch.get("metrics")
    if not isinstance(ext_metrics, list):
        raise ValueError("External patch 'metrics' must be a list")

    by_id: dict[str, dict[str, Any]] = {}
    for entry in base_metrics:
        if isinstance(entry, Mapping) and isinstance(entry.get("id"), str):
            by_id[entry["id"]] = dict(entry)

    applied_ids: list[str] = []
    skipped_ids: list[str] = []
    for raw in ext_metrics:
        if not isinstance(raw, Mapping):
            raise ValueError("External patch metric entry must be a JSON object")
        mid = raw.get("id")
        if not isinstance(mid, str) or mid not in cat_map:
            raise ValueError(f"Unknown metric ID in external patch: {mid!r}")
        status = str(raw.get("status", "PENDING_EXECUTION")).strip().upper()
        if status != "COMPLETED":
            skipped_ids.append(mid)
            continue
        cleaned = {k: v for k, v in raw.items() if k in _ALLOWED_ENTRY_KEYS}
        by_id[mid] = cleaned
        applied_ids.append(mid)

    measured_for_oica = {
        mid: entry
        for mid, entry in by_id.items()
        if mid != "AM-70"
        and isinstance(entry.get("epistemic_u"), (int, float))
        and not isinstance(entry.get("epistemic_u"), bool)
        and float(entry["epistemic_u"]) < 1.0
    }
    if "AM-70" in cat_map:
        by_id["AM-70"] = runner._compute_am70_oica(measured_for_oica, cat_map["AM-70"])

    all_entries = [
        by_id[m["id"]] if m["id"] in by_id else runner._unmeasured_entry(m)
        for m in catalog["metrics"]
    ]
    schema_errors = schema.validate_evidence_bundle(
        {
            "bundle_id": str(base_bundle.get("bundle_id", "merged-bundle")) + "-merged",
            "reproducibility_hash": "0" * 64,
            "metrics": all_entries,
        },
        catalog,
        strict_external=True,
    )

    measured_count = sum(
        1
        for entry in all_entries
        if isinstance(entry.get("epistemic_u"), (int, float))
        and not isinstance(entry.get("epistemic_u"), bool)
        and float(entry["epistemic_u"]) < 1.0
    )
    agg = stats.dual_scope_aggregate(all_entries) if not schema_errors else {
        "global_72_verdict": "SCHEMA_INVALID",
        "automated_scope_verdict": "SCHEMA_INVALID",
        "mean_epistemic_u": 1.0,
        "automated_mean_epistemic_u": 1.0,
        "veto_failures": [],
    }
    now_utc = _dt.datetime.now(_dt.timezone.utc)
    repro_payload = {
        "base_hash": str(base_bundle.get("reproducibility_hash", "")),
        "applied_ids": sorted(applied_ids),
        "metrics": {e["id"]: str(e.get("reproducibility_hash", "")) for e in all_entries},
    }
    merged: dict[str, Any] = {
        "schema_version": 1,
        "bundle_id": f"{base_bundle.get('bundle_id', 'hearthaudit')}-merged-{now_utc.strftime('%Y%m%dT%H%M%SZ')}",
        "generated_at_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tier": "S2" if applied_ids else str(base_bundle.get("tier", "S1")),
        "selected_domains": list(runner.ALL_DOMAINS),
        "base_bundle_id": str(base_bundle.get("bundle_id", "")),
        "applied_external_metrics": sorted(applied_ids),
        "skipped_pending_metrics": sorted(skipped_ids),
        "reproducibility_hash": hashlib.sha256(
            json.dumps(repro_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "metrics": all_entries,
        "measured_count": measured_count,
        "total_metrics": len(all_entries),
        "coverage_pct": round(measured_count / max(1, len(all_entries)) * 100.0, 2),
        "elder_btfr": base_bundle.get("elder_btfr"),
        "architecture_health": base_bundle.get("architecture_health"),
        "known_open_divergences": base_bundle.get("known_open_divergences", []),
        "meta_audit_summary": base_bundle.get("meta_audit_summary"),
        "verdict_summary": agg,
        "global_72_verdict": agg["global_72_verdict"],
        "automated_scope_verdict": agg["automated_scope_verdict"],
        "mean_epistemic_u": agg["mean_epistemic_u"],
        "automated_mean_epistemic_u": agg["automated_mean_epistemic_u"],
        "schema_errors": schema_errors,
    }
    return merged, sorted(applied_ids), sorted(skipped_ids)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for merging completed external evidence into a base bundle."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, help="Path to base HearthAudit JSON bundle.")
    parser.add_argument("--external", required=True, help="Path to filled external_evidence_patch JSON.")
    parser.add_argument("--out", required=True, help="Destination path for merged 72-metric JSON bundle.")
    parser.add_argument("--ledger", default=None, help="Optional SAV-Audit JSONL ledger to append on pass.")
    parser.add_argument("--elder-report", default=None, help="Optional sanitized Elder Markdown output path.")
    parser.add_argument("--git-sha", default="", help="Optional git commit SHA recorded in ledger.")
    parser.add_argument("--write-on-fail", action="store_true", help="Write diagnostic output even on validation failure.")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable summary JSON to stdout.")
    args = parser.parse_args(argv)

    try:
        base_obj = schema.read_bounded_json(Path(args.base), max_bytes=16 * 1024 * 1024, max_depth=32)
        ext_obj = schema.read_bounded_json(Path(args.external), max_bytes=16 * 1024 * 1024, max_depth=32)
        if not isinstance(base_obj, Mapping) or not isinstance(ext_obj, Mapping):
            raise ValueError("Both --base and --external must be JSON objects")
        catalog = schema.load_catalog()
        merged, applied, skipped = merge_bundles(base_obj, ext_obj, catalog)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"merge_external_evidence error: {exc}", file=sys.stderr)
        return 1

    schema_errors = merged["schema_errors"]
    veto_failures = list(merged["verdict_summary"].get("veto_failures", []))
    falsified = (
        merged["global_72_verdict"] == "FALSIFIED"
        or merged["automated_scope_verdict"] == "FALSIFIED"
        or bool(veto_failures)
    )
    ok = (not schema_errors) and (not falsified)

    if ok or args.write_on_fail:
        _atomic_write_text(Path(args.out), json.dumps(merged, indent=2) + "\n")
    if ok and args.elder_report:
        _atomic_write_text(Path(args.elder_report), runner.render_elder_report(merged))
    if ok and args.ledger:
        ledger.append_entry(Path(args.ledger), merged, git_sha=args.git_sha)

    summary = {
        "ok": ok,
        "bundle_id": merged["bundle_id"],
        "applied_count": len(applied),
        "applied_external_metrics": applied,
        "skipped_pending_count": len(skipped),
        "measured_count": merged["measured_count"],
        "coverage_pct": merged["coverage_pct"],
        "global_72_verdict": merged["global_72_verdict"],
        "automated_scope_verdict": merged["automated_scope_verdict"],
        "schema_errors": schema_errors,
        "veto_failures": veto_failures,
        "wrote_output": bool(ok or args.write_on_fail),
    }
    if args.json:
        sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    else:
        status = "OK" if ok else "FAIL"
        print(
            f"merge_external_evidence: {status} applied={len(applied)} skipped={len(skipped)} "
            f"measured={merged['measured_count']}/72 schema_errors={len(schema_errors)} "
            f"veto_failures={len(veto_failures)}"
        )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
