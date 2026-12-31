"""Independently grade matched HearthAudit runs without executing either historical product."""

from __future__ import annotations

import json
import re
from statistics import median
import sys

from snapshots import ANCHOR, HELPERS, METHOD, ORDER, ROOT, SIDES, git, identify, require

sys.path.insert(0, str(ROOT / "HearthAV/tools"))
from audit_lab import runner, schema, stats

STATIC = {f"AM-{n}" for n in (38, 41, 61, 63, 64, 66, 70)}
LIVE = {f"AM-{n:02}" for n in (8, 9, 10, 13, 15, 16, 17, 18, 19, 20, 21, 22, 23,
                               39, 42, 46, 51, 52, 55, 57, 58, 59, 60, 65)}
EXPECTED = {"S0": STATIC, "S1": STATIC | LIVE}
CASES = ("nested_quotes_96k", "nested_parens_96k", "unicode_combining_128k",
         "redos_slashes_128k", "deep_braces_128k")
VERDICTS = ("global_72_verdict", "automated_scope_verdict")
TIMINGS = {"AM-23", "AM-51", "AM-65"}


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def check_parser(row):
    details = row["details"]
    cases = details["cases"]
    require([c["bomb"] for c in cases] == list(CASES) and row["sample_size"] == len(CASES),
            "different AM-23 inputs")
    require(all(("error" in c and set(c) == {"bomb", "error"}) or
                (set(c) == {"bomb", "timeout", "ms"} and type(c["timeout"]) is bool)
                for c in cases), "incomplete AM-23 case")
    crashes = sum("error" in c for c in cases)
    timeouts = sum(c.get("timeout") is True for c in cases)
    require((crashes, timeouts) == (details["crashes"], details["timeouts"]), "AM-23 failures")
    elapsed = [c["ms"] for c in cases if "error" not in c]
    peak = max(elapsed, default=9999.0)
    require(all(type(t) in (float, int) and t >= 0 for t in elapsed)
            and details["max_ms"] == peak and abs(peak - row["value"]) <= .000501,
            "AM-23 maximum inconsistent with cases")
    for key, limit in (("target_pass", 100), ("veto_pass", 250)):
        require(row[key] is (not (crashes or timeouts) and row["value"] <= limit),
                "AM-23 threshold mismatch")


def validate_run(observation, tier, catalog):
    bundle = observation["bundle"]
    errors = schema.validate_evidence_bundle(bundle, catalog, strict_external=True)
    require(not errors and bundle["schema_errors"] == [], f"invalid bundle {errors[:2]}")
    domains = sorted(runner.AUTOMATED_DOMAINS) if tier == "S1" else ["D11"]
    require(bundle["schema_version"] == 1 and bundle["tier"] == tier and bundle["selected_domains"] == domains
            and bundle["routing"] is None and bundle["meta_audit_summary"] is None,
            "selective or wrong-tier run")
    metrics = bundle["metrics"]
    require([r["id"] for r in metrics] == [r["id"] for r in catalog["metrics"]]
            and bundle["total_metrics"] == len(metrics) == 72, "different catalogue")
    measured = {r["id"]: r for r in metrics if r["sample_size"] > 0}
    require(measured.keys() == EXPECTED[tier] and bundle["measured_count"] == len(measured)
            and bundle["coverage_pct"] == round(100 * len(measured) / 72, 2), "coverage drift")
    for row in metrics:
        mid = row["id"]
        require(runner._repro_hash(mid, row["details"]) == row["reproducibility_hash"],
                f"changed details for {mid}")
        if mid not in measured:
            require(row["oracle_id"] == "unmeasured" and row["epistemic_u"] == 1
                    and row["target_pass"] is False, "unsupported credit")
    if tier == "S1":
        check_parser(measured["AM-23"])
        require(measured["AM-13"]["sample_size"] == METHOD["mc_trials"]
                and measured["AM-51"]["sample_size"] == METHOD["tail_samples"], "sampling drift")
    live = [r for mid, r in measured.items() if mid in LIVE]
    require(bundle["probe_total"] == len(live) and bundle["probe_pass"] ==
            sum(r["target_pass"] and r["veto_pass"] for r in live), "wrong probe totals")
    summary = stats.dual_scope_aggregate(metrics)
    require(encode(summary) == encode(bundle["verdict_summary"])
            and all(bundle[k] == summary[k] for k in VERDICTS), "changed audit verdict")
    failed = bool(summary["veto_failures"]) or any(summary[k] == "FALSIFIED" for k in VERDICTS)
    require(type(observation["exit"]) is int and observation["exit"] == int(failed),
            "unexpected audit exit")
    return measured


def validate_metadata(meta, before, after):
    expected = identify(before, after)
    require(all(encode(meta[k]) == encode(v) for k, v in expected.items()), "source or protocol drift")
    native = meta["native_sha256"]
    require(set(native) == set(HELPERS) and all(re.fullmatch("[0-9a-f]{64}", v) for v in native.values()),
            "missing native identities")
    require(all(isinstance(meta["host"][k], str) and meta["host"][k]
                for k in ("system", "kernel", "machine", "python", "compiler")), "missing environment")


def validate(data, before, after):
    validate_metadata(data["metadata"], before, after)
    controls = data["rv_a_05"]
    require(set(controls) == set(SIDES) and set(controls.values()) <= {"PASS", "FAIL"},
            "incomplete scanner controls")
    git("diff", "--quiet", "--no-ext-diff", ANCHOR, "--", "HearthAV/tools/audit_lab")
    catalog = schema.load_catalog()
    results = {tier: {s: [] for s in SIDES} for tier in EXPECTED}
    schedule = [(tier, i, s) for tier, order in (("S0", (SIDES,)), ("S1", ORDER))
                for i, block in enumerate(order, 1) for s in block]
    observations = data["observations"]
    require(len(observations) == len(schedule), "incomplete paired runs")
    seen = set()
    for row, (tier, block, side) in zip(observations, schedule):
        rev = before if side == "before" else after
        require(row["commit"] == rev and row["side"] == side and type(row["block"]) is int
                and row["block"] == block, "mismatched run order or revision")
        measured = validate_run(row, tier, catalog)
        if tier == "S1":
            key = tuple(measured[k]["reproducibility_hash"] for k in sorted(TIMINGS))
            require(key not in seen, "duplicate timing observations")
            seen.add(key)
        results[tier][side].append((row["bundle"], measured))
    return results


def metric_pair(sides, mid):
    left, right = [[m[mid] for _, m in sides[s]] for s in SIDES]

    def describe(rows):
        values = [r["value"] for r in rows]
        return {"range": [min(values), max(values)], "median": round(median(values), 7),
                "samples": sorted({r["sample_size"] for r in rows}),
                "misses": [i for i, r in enumerate(rows, 1) if not r["target_pass"]],
                "vetoes": [i for i, r in enumerate(rows, 1) if not r["veto_pass"]]}

    delta = [round(b["value"] - a["value"], 6) for a, b in zip(left, right)]
    return {"before": describe(left), "after": describe(right), "median_paired_delta": round(median(delta), 7),
            "changed_pairs": sum(bool(d) for d in delta)}


def summarize(data, before, after):
    results = validate(data, before, after)
    issues = ["RV-A-05"] if data["rv_a_05"]["after"] == "FAIL" else []
    report = {"metadata": data["metadata"], "rv_a_05": data["rv_a_05"], "review": issues}
    for tier, sides in results.items():
        metrics = {mid: metric_pair(sides, mid) for mid in sorted(EXPECTED[tier])}
        all_ids = {m["id"] for m in sides["before"][0][0]["metrics"]}
        report[tier] = {
            "runs_per_side": len(sides["before"]), "metrics": metrics,
            "unmeasured": sorted(all_ids - metrics.keys()),
            "verdicts": {s: {v: [b[v] for b, _ in rows] for v in VERDICTS}
                         for s, rows in sides.items()},
            "privileged_loc": {s: rows[0][0]["architecture_health"]["tcb"]["privileged_kernel_total_loc"]
                               for s, rows in sides.items()},
        }
        for mid, pair in metrics.items():
            if pair["after"]["vetoes"]:
                issues.append(f"{tier} {mid} veto")
            if set(pair["after"]["misses"]) - set(pair["before"]["misses"]):
                issues.append(f"{tier} {mid} lost target")
    return report
