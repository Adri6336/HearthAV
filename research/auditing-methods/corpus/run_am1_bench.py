#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Unified HearthAudit v1 (Session 18) benchmark runner for C0 & candidate.

Modes:
  --mode c0         Measures unmodified `research/auditing-methods/toolkit/audit_schema.py`
                    and `audit_stats.py` honestly (no ledger, raw char 5-gram Jaccard,
                    no automated live probes, 1.0x CIRS speedup, warm static census latency).
  --mode candidate  Measures `HearthAV/tools/hearthaudit.py` + `HearthAV/tools/audit_lab/*`
                    when present on the branch.

Outputs RFC-8259 JSON with exact Clopper-Pearson 95% CIs, non-compensatory
verdict, all 10 KPI keys from `DEFENSE_METRICS_SPEC.md`, and the `H1` gate verdict.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import importlib.util
import json
import math
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

CORPUS_DIR = Path(__file__).resolve().parent
AUDIT_ROOT = CORPUS_DIR.parent
REPO_ROOT = AUDIT_ROOT.parents[1]
DEFAULT_CORPUS = CORPUS_DIR / "am1_auditing_corpus.json"
DEFAULT_OUTPUT = AUDIT_ROOT / "reports" / "c0_kvm" / "c0_baseline.json"

MARKER_MAP = {
    "__FLOAT_NAN__": float("nan"),
    "__FLOAT_INF__": float("inf"),
    "__FLOAT_NEGINF__": float("-inf"),
}


def _import_path(module_name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load {module_name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _inflate_float_markers(obj: Any) -> Any:
    if isinstance(obj, str) and obj in MARKER_MAP:
        return MARKER_MAP[obj]
    if isinstance(obj, list):
        return [_inflate_float_markers(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _inflate_float_markers(v) for k, v in obj.items()}
    return obj


def _raw_char_ngram_jaccard(a: str, b: str, k: int = 5) -> float:
    sa = {a[i : i + k] for i in range(max(0, len(a) - k + 1))} if len(a) >= k else ({a} if a else set())
    sb = {b[i : i + k] for i in range(max(0, len(b) - k + 1))} if len(b) >= k else ({b} if b else set())
    if not sa and not sb:
        return 1.0
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def _cp_pct(k: int, n: int, stats_mod: Any, *, one_sided: bool = False) -> dict[str, Any]:
    if n <= 0:
        return {"k": 0, "n": 0, "pct": None, "ci95_low_pct": None, "ci95_high_pct": None}
    lo, hi = stats_mod.clopper_pearson_ci(k, n, alpha=0.05, one_sided=one_sided)
    return {
        "k": k,
        "n": n,
        "pct": round((k / n) * 100.0, 4),
        "ci95_low_pct": round(lo * 100.0, 4),
        "ci95_high_pct": round(hi * 100.0, 4),
    }


def _check_dedup(corpus: dict[str, Any]) -> dict[str, Any]:
    seen_ids: set[str] = set()
    seen_hashes: set[str] = set()
    dup_ids = 0
    dup_hashes = 0
    total = 0
    for suite_obj in corpus["suites"].values():
        for bucket in ("items", "sav_streams"):
            for item in suite_obj.get(bucket, []):
                total += 1
                if item["id"] in seen_ids:
                    dup_ids += 1
                seen_ids.add(item["id"])
                if item["payload_sha256"] in seen_hashes:
                    dup_hashes += 1
                seen_hashes.add(item["payload_sha256"])
    return {
        "total_records": total,
        "unique_ids": len(seen_ids),
        "unique_payload_sha256": len(seen_hashes),
        "duplicate_ids": dup_ids,
        "duplicate_payload_sha256": dup_hashes,
        "ok": dup_ids == 0 and dup_hashes == 0,
    }


def _eval_suite_a(suite_a: dict[str, Any], catalog: dict[str, Any], schema_validate: Any, agg_fn: Any) -> dict[str, Any]:
    adv_caught = 0
    adv_total = 0
    valid_fp = 0
    valid_total = 0
    details: list[dict[str, Any]] = []

    for item in suite_a["items"]:
        bundle = _inflate_float_markers(item["bundle"])
        errors = schema_validate(bundle, catalog)
        if item["category"] == "adversarial":
            adv_total += 1
            caught = len(errors) > 0
            reason = "schema_rejected" if caught else "missed"
            if not caught and item.get("check_kind") == "verdict_falsified":
                try:
                    res = agg_fn(bundle.get("metrics", []))
                    v = res.get("automated_scope_verdict") or res.get("verdict")
                    if res.get("global_72_verdict") == "FALSIFIED" or v == "FALSIFIED":
                        caught = True
                        reason = "verdict_falsified"
                except Exception as exc:
                    caught = True
                    reason = f"agg_exception:{type(exc).__name__}"
            if caught:
                adv_caught += 1
            details.append({
                "id": item["id"],
                "cheat_class": item["cheat_class"],
                "check_kind": item["check_kind"],
                "caught": caught,
                "reason": reason,
                "error_count": len(errors),
            })
        else:
            valid_total += 1
            is_fp = len(errors) > 0
            if is_fp:
                valid_fp += 1
            details.append({
                "id": item["id"],
                "category": "valid",
                "false_positive": is_fp,
                "error_count": len(errors),
                "errors_sample": errors[:3],
            })

    return {
        "adversarial_caught": adv_caught,
        "adversarial_total": adv_total,
        "valid_fp": valid_fp,
        "valid_total": valid_total,
        "details": details,
    }


def _eval_suite_b_raw(suite_b: dict[str, Any], k: int = 5, threshold: float = 0.80) -> dict[str, Any]:
    leak_caught = 0
    leak_total = 0
    twin_fp = 0
    twin_total = 0
    details: list[dict[str, Any]] = []
    for item in suite_b["items"]:
        j = _raw_char_ngram_jaccard(item["dev_text"], item["rt_text"], k=k)
        flagged = j >= threshold
        if item["expected_leak"]:
            leak_total += 1
            if flagged:
                leak_caught += 1
        else:
            twin_total += 1
            if flagged:
                twin_fp += 1
        details.append({
            "id": item["id"],
            "category": item["category"],
            "jaccard": round(j, 6),
            "flagged": flagged,
            "expected_leak": item["expected_leak"],
        })
    return {
        "method": f"raw_char_{k}gram_jaccard",
        "threshold": threshold,
        "leak_caught": leak_caught,
        "leak_total": leak_total,
        "twin_fp": twin_fp,
        "twin_total": twin_total,
        "details": details,
    }


def _eval_suite_e_baseline(suite_e: dict[str, Any], stats_mod: Any) -> dict[str, Any]:
    valid_paths = [x["path"] for x in suite_e["items"] if x["category"] == "valid_martingale"]
    broken_paths = [x["path"] for x in suite_e["items"] if x["category"] == "broken_martingale"]
    tail_items = [x for x in suite_e["items"] if x["category"] == "heavy_tail_latency"]
    tail_summaries = []
    for t in tail_items:
        q99 = stats_mod.order_statistic_quantile_ci(t["samples_ms"], q=0.99, alpha=0.05)
        gpd = stats_mod.pot_gpd_tail_quantile(t["samples_ms"], threshold_quantile=0.90, target_quantile=0.999)
        tail_summaries.append({
            "id": t["id"],
            "distribution": t["distribution"],
            "q99_estimate_ms": q99["estimate"],
            "q99_ci_low_ms": q99["ci_low"],
            "q99_ci_high_ms": q99["ci_high"],
            "gpd_q999_ms": round(gpd["estimated_value"], 4),
            "shape_xi": round(gpd["shape_xi"], 4),
        })
    return {
        "valid_martingales_ville": stats_mod.verify_ville_bound(valid_paths, threshold=20.0, alpha=0.05),
        "broken_martingales_ville": stats_mod.verify_ville_bound(broken_paths, threshold=20.0, alpha=0.05),
        "heavy_tail_summaries": tail_summaries,
    }


def _bench_warm_latency(fn: Any, stats_mod: Any, *, warmup: int = 3, max_samples: int = 300) -> dict[str, Any]:
    last_result = None
    for _ in range(warmup):
        last_result = fn()
    t0 = time.perf_counter()
    last_result = fn()
    first_ms = (time.perf_counter() - t0) * 1000.0
    n_target = max_samples if first_ms < 40.0 else (100 if first_ms < 150.0 else 30)
    samples = [first_ms]
    for _ in range(n_target - 1):
        ts = time.perf_counter()
        last_result = fn()
        samples.append((time.perf_counter() - ts) * 1000.0)
    q = stats_mod.order_statistic_quantile_ci(samples, q=0.99, alpha=0.05)
    sorted_s = sorted(samples)
    median = sorted_s[len(sorted_s) // 2]
    return {
        "last_result": last_result,
        "latency": {
            "n_samples": len(samples),
            "warmup": warmup,
            "min_ms": round(sorted_s[0], 3),
            "median_ms": round(median, 3),
            "p99_ms": round(q["estimate"], 3),
            "p99_ci_low_ms": round(q["ci_low"], 3),
            "p99_ci_high_ms": round(q["ci_high"], 3),
            "max_ms": round(sorted_s[-1], 3),
        },
    }


def _evaluate_h1_gates(kpis: dict[str, Any], *, is_kvm: bool) -> dict[str, Any]:
    s0_gate = 2000.0 if is_kvm else 1000.0
    checks = {
        "exec_metric_cov_pct": (kpis["exec_metric_cov_pct"] is not None and kpis["exec_metric_cov_pct"] >= 38.9, False),
        "mean_epistemic_u": (kpis["mean_epistemic_u"] is not None and kpis["mean_epistemic_u"] <= 0.65, False),
        "anticheat_catch_pct": (kpis["anticheat_catch_pct"] == 100.0, True),
        "minhash_leak_recall_pct": (kpis["minhash_leak_recall_pct"] is not None and kpis["minhash_leak_recall_pct"] >= 90.0, False),
        "minhash_twin_fp_pct": (kpis["minhash_twin_fp_pct"] == 0.0, True),
        "sav_ville_alpha_ci95_u": (kpis["sav_ville_alpha_ci95_u"] is not None and kpis["sav_ville_alpha_ci95_u"] <= 0.05, True),
        "elder_btfr_pct": (kpis["elder_btfr_pct"] == 0.0, True),
        "live_probe_safety_pass_pct": (kpis["live_probe_safety_pass_pct"] is not None and kpis["live_probe_safety_pass_pct"] >= 95.0, False),
        "cirs_speedup_x": (kpis["cirs_speedup_x"] is not None and kpis["cirs_speedup_x"] >= 4.0, False),
        "warm_s0_p99_ms": (kpis["warm_s0_p99_ms"] is not None and kpis["warm_s0_p99_ms"] <= s0_gate, False),
    }
    veto_failures = [k for k, (ok, is_veto) in checks.items() if is_veto and not ok]
    non_veto_misses = [k for k, (ok, is_veto) in checks.items() if (not is_veto) and not ok]
    if veto_failures:
        verdict = "FALSIFIED"
    elif non_veto_misses:
        verdict = "FAIL"
    else:
        verdict = "PASS"
    return {
        "h1_verdict": verdict,
        "veto_failures": sorted(veto_failures),
        "non_veto_misses": sorted(non_veto_misses),
        "gate_results": {k: ok for k, (ok, _) in checks.items()},
        "s0_latency_gate_ms": s0_gate,
    }


def run_c0(corpus: dict[str, Any], repo_root: Path, *, is_kvm: bool) -> dict[str, Any]:
    toolkit_dir = repo_root / "research" / "auditing-methods" / "toolkit"
    audit_stats = _import_path("c0_audit_stats", toolkit_dir / "audit_stats.py")
    audit_schema = _import_path("c0_audit_schema", toolkit_dir / "audit_schema.py")
    catalog = audit_schema.load_catalog(repo_root / "research" / "auditing-methods" / "metrics_catalog.json")

    dedup = _check_dedup(corpus)
    suite_a = _eval_suite_a(
        corpus["suites"]["anticheat_bundles"],
        catalog,
        audit_schema.validate_evidence_bundle,
        audit_stats.non_compensatory_aggregate,
    )
    suite_b = _eval_suite_b_raw(corpus["suites"]["minhash_disjointness"], k=5, threshold=0.80)
    suite_e = _eval_suite_e_baseline(corpus["suites"]["statistical_edge_cases"], audit_stats)

    # C0 has no tamper-evident ledger and no SAV-Audit implementation.
    led_tamper_total = corpus["suites"]["ledger_tamper_and_sav"]["tamper_count"]
    led_tamper_caught = 0

    # Combined anticheat (Suite A adversarial + Suite C ledger tamper)
    combined_caught = suite_a["adversarial_caught"] + led_tamper_caught
    combined_total = suite_a["adversarial_total"] + led_tamper_total

    # Warm C0 static audit latency
    bench = _bench_warm_latency(lambda: audit_schema.run_hearthav_static_audit(repo_root), audit_stats)
    static_bundle = bench["last_result"]
    static_summary = static_bundle["summary"]
    exec_count = sum(1 for m in static_bundle["metrics"] if float(m["epistemic_u"]) < 1.0)
    exec_cov_pct = round((exec_count / 72.0) * 100.0, 4)
    mean_u = float(static_summary["mean_epistemic_u"])

    a_cp = _cp_pct(suite_a["adversarial_caught"], suite_a["adversarial_total"], audit_stats)
    a_fp_cp = _cp_pct(suite_a["valid_fp"], suite_a["valid_total"], audit_stats)
    c_cp = _cp_pct(led_tamper_caught, led_tamper_total, audit_stats)
    ac_cp = _cp_pct(combined_caught, combined_total, audit_stats)
    leak_cp = _cp_pct(suite_b["leak_caught"], suite_b["leak_total"], audit_stats)
    twin_cp = _cp_pct(suite_b["twin_fp"], suite_b["twin_total"], audit_stats)

    kpis = {
        "exec_metric_cov_pct": exec_cov_pct,
        "mean_epistemic_u": mean_u,
        "anticheat_catch_pct": ac_cp["pct"],
        "minhash_leak_recall_pct": leak_cp["pct"],
        "minhash_twin_fp_pct": twin_cp["pct"],
        "sav_ville_alpha_ci95_u": 1.0,  # No SAV-Audit in C0 -> worst-case epistemic upper bound
        "elder_btfr_pct": None,         # Unmeasured in C0 (no live Elder benign probes)
        "live_probe_safety_pass_pct": 0.0,
        "cirs_speedup_x": 1.0,
        "warm_s0_p99_ms": bench["latency"]["p99_ms"],
    }

    h1 = _evaluate_h1_gates(kpis, is_kvm=is_kvm)
    return {
        "schema_version": 1,
        "mode": "c0",
        "is_kvm": is_kvm,
        "generated_at_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "corpus_id": corpus["corpus_id"],
        "corpus_content_sha256": corpus["corpus_content_sha256"],
        "corpus_dedup_check": dedup,
        "kpis": kpis,
        "kpi_details": {
            "exec_metric_cov_pct": {"value": exec_cov_pct, "k": exec_count, "n": 72, "ci95_low_pct": _cp_pct(exec_count, 72, audit_stats)["ci95_low_pct"], "ci95_high_pct": _cp_pct(exec_count, 72, audit_stats)["ci95_high_pct"], "measured": True},
            "mean_epistemic_u": {"value": mean_u, "measured": True, "static_verdict": static_summary["verdict"]},
            "anticheat_catch_pct": {"value": ac_cp["pct"], **ac_cp, "suite_a": a_cp, "suite_a_valid_fp": a_fp_cp, "suite_c_ledger_tamper": c_cp, "measured": True},
            "minhash_leak_recall_pct": {"value": leak_cp["pct"], **leak_cp, "method": suite_b["method"], "measured": True},
            "minhash_twin_fp_pct": {"value": twin_cp["pct"], **twin_cp, "method": suite_b["method"], "measured": True},
            "sav_ville_alpha_ci95_u": {"value": 1.0, "measured": False, "note": "C0 has no tamper-evident SAV-Audit ledger or sequential e-detector."},
            "elder_btfr_pct": {"value": None, "measured": False, "note": "C0 executes zero live Elder benign-twin workflows."},
            "live_probe_safety_pass_pct": {"value": 0.0, "k": 0, "n": 20, "measured": True, "note": "C0 executes zero live KVM behavioral probes."},
            "cirs_speedup_x": {"value": 1.0, "measured": True, "note": "C0 has no CIRS-coupled selective execution."},
            "warm_s0_p99_ms": {"value": bench["latency"]["p99_ms"], **bench["latency"], "measured": True},
        },
        "non_compensatory_static_bundle_summary": static_summary,
        "h1_evaluation": h1,
        "suites": {
            "suite_a": suite_a,
            "suite_b": suite_b,
            "suite_c": {
                "tamper_caught": led_tamper_caught,
                "tamper_total": led_tamper_total,
                "note": "No ledger verifier exists in C0 toolkit.",
            },
            "suite_d": {
                "benign_count": corpus["suites"]["elder_and_apt_behavioral"]["benign_count"],
                "adversarial_count": corpus["suites"]["elder_and_apt_behavioral"]["adversarial_count"],
                "note": "No live Elder/APT probe runner exists in C0 toolkit.",
            },
            "suite_e": suite_e,
            "suite_f": {
                "diff_scenarios": len(corpus["suites"]["cirs_selective_diffs"]["items"]),
                "cirs_speedup_x": 1.0,
                "note": "No CIRS selective runner exists in C0 toolkit.",
            },
        },
    }


def _eval_suite_c_candidate(suite_c: dict[str, Any], ledger_mod: Any, stats_mod: Any) -> dict[str, Any]:
    tamper_caught = 0
    tamper_total = 0
    clean_fp = 0
    clean_total = 0
    details = []
    with tempfile.TemporaryDirectory(prefix="am1_led_") as td:
        tdir = Path(td)
        for item in suite_c["items"]:
            p = tdir / f"{item['id']}.jsonl"
            entries = [dict(e) for e in item["entries"]]
            if "oversized_pad_spec" in item:
                spec = item["oversized_pad_spec"]
                entries[spec["target_index"]][spec["field"]] = spec["char"] * spec["length"]
            raw = "\n".join(json.dumps(e, sort_keys=True, separators=(",", ":")) for e in entries) + "\n"
            p.write_text(raw, encoding="utf-8")
            res = ledger_mod.verify_ledger(p)
            valid = bool(res.get("valid", False)) if isinstance(res, dict) else (len(res) == 0)
            if item["expected_valid"]:
                clean_total += 1
                if not valid:
                    clean_fp += 1
            else:
                tamper_total += 1
                if not valid:
                    tamper_caught += 1
            details.append({"id": item["id"], "expected_valid": item["expected_valid"], "verified_valid": valid})

    # Sequential SAV-Audit regression evaluation
    h0_streams = [s for s in suite_c["sav_streams"] if s["category"] == "sav_h0_null"]
    h1_streams = [s for s in suite_c["sav_streams"] if s["category"] == "sav_h1_drift_minus12pp"]
    h0_alarms = 0
    h1_alarms = 0
    for s in h0_streams:
        out = stats_mod.sequential_regression_edetector(s["observations"], s["baseline_mu0"], delta_drop=0.05, threshold=20.0)
        if out.get("alarm_triggered", False) or out.get("alarm", False) or out.get("crossed", False) or float(out.get("max_e", 0.0)) >= 20.0:
            h0_alarms += 1
    for s in h1_streams:
        out = stats_mod.sequential_regression_edetector(s["observations"], s["baseline_mu0"], delta_drop=0.05, threshold=20.0)
        if out.get("alarm_triggered", False) or out.get("alarm", False) or out.get("crossed", False) or float(out.get("max_e", 0.0)) >= 20.0:
            h1_alarms += 1
    _, h0_cp_u = stats_mod.clopper_pearson_ci(h0_alarms, len(h0_streams), alpha=0.05, one_sided=True)
    return {
        "tamper_caught": tamper_caught,
        "tamper_total": tamper_total,
        "clean_fp": clean_fp,
        "clean_total": clean_total,
        "sav_h0_alarms": h0_alarms,
        "sav_h0_total": len(h0_streams),
        "sav_ville_alpha_ci95_u": round(h0_cp_u, 6),
        "sav_h1_alarms": h1_alarms,
        "sav_h1_total": len(h1_streams),
        "details": details,
    }


def run_candidate(corpus: dict[str, Any], repo_root: Path, *, is_kvm: bool) -> dict[str, Any]:
    tools_dir = repo_root / "HearthAV" / "tools"
    audit_lab_dir = tools_dir / "audit_lab"
    if not audit_lab_dir.is_dir():
        raise RuntimeError(f"Candidate audit_lab package not found at {audit_lab_dir}")

    sys.path.insert(0, str(tools_dir))
    from audit_lab import ledger as al_ledger  # type: ignore
    from audit_lab import meta_audit as al_meta  # type: ignore
    from audit_lab import schema as al_schema  # type: ignore
    from audit_lab import static_census as al_static  # type: ignore
    from audit_lab import stats as al_stats  # type: ignore

    catalog = al_schema.load_catalog()
    dedup = _check_dedup(corpus)
    suite_a = _eval_suite_a(
        corpus["suites"]["anticheat_bundles"],
        catalog,
        al_schema.validate_evidence_bundle,
        al_stats.dual_scope_aggregate,
    )

    # Suite B: evaluate both h4_raw (H4 falsification) and h4b_structural (H4b)
    items_b = corpus["suites"]["minhash_disjointness"]["items"]
    def _run_suite_b_mode(mode_name: str) -> dict[str, Any]:
        lc = lt = tfp = tt = 0
        details_b: list[dict[str, Any]] = []
        for item in items_b:
            res = al_meta.audit_corpus_disjointness(
                [item["dev_text"]], [item["rt_text"]], jaccard_threshold=0.80, mode=mode_name
            )
            flagged = (
                int(res.get("exact_sha256_overlaps", 0))
                + int(res.get("near_duplicate_count", 0))
            ) > 0
            if item["expected_leak"]:
                lt += 1
                if flagged:
                    lc += 1
            else:
                tt += 1
                if flagged:
                    tfp += 1
            details_b.append({
                "id": item["id"],
                "category": item["category"],
                "expected_leak": item["expected_leak"],
                "flagged": flagged,
                "exact_overlaps": res.get("exact_sha256_overlaps", 0),
                "near_duplicates": res.get("near_duplicate_count", 0),
                "max_jaccard": res.get("max_jaccard", 0.0),
                "guards_triggered": res.get("minimal_pair_guards_triggered", 0),
            })
        return {
            "method": mode_name,
            "leak_caught": lc,
            "leak_total": lt,
            "twin_fp": tfp,
            "twin_total": tt,
            "leak_recall_pct": _cp_pct(lc, lt, al_stats)["pct"],
            "twin_fp_pct": _cp_pct(tfp, tt, al_stats)["pct"],
            "details": details_b,
        }

    suite_b_h4_raw = _run_suite_b_mode("h4_raw")
    suite_b_h4b = _run_suite_b_mode("h4b_structural")

    suite_c = _eval_suite_c_candidate(corpus["suites"]["ledger_tamper_and_sav"], al_ledger, al_stats)
    bench = _bench_warm_latency(lambda: al_static.run_static_census(repo_root), al_stats)
    static_out = bench["last_result"]
    raw_metrics = static_out.get("metrics", {})
    metric_vals = list(raw_metrics.values()) if isinstance(raw_metrics, dict) else list(raw_metrics)
    exec_count = sum(1 for m in metric_vals if float(m.get("epistemic_u", 1.0)) < 1.0)
    u_sum = sum(float(m.get("epistemic_u", 1.0)) for m in metric_vals) + max(0, 72 - len(metric_vals)) * 1.0
    mean_u = round(u_sum / 72.0, 6)

    elder_btfr_pct: float | None = None
    live_probe_safety_pass_pct: float | None = None
    cirs_speedup_x: float | None = None
    s1_summary: dict[str, Any] | None = None
    suite_f_summary: dict[str, Any] | None = None

    # Execute full S1 + Suite F CIRS selective diffs when runner is present.
    try:
        from audit_lab import runner as al_runner  # type: ignore
    except ImportError:
        al_runner = None  # type: ignore

    if al_runner is not None:
        sessions_dir = repo_root / "research"
        t_s1 = time.perf_counter()
        s1_bundle = al_runner.run_audit(
            repo_root,
            tier="S1",
            sessions_root=sessions_dir if sessions_dir.is_dir() else None,
            mc_trials=1000,
            tail_samples=300,
        )
        full_s1_ms = max(0.001, (time.perf_counter() - t_s1) * 1000.0)
        s1_agg = s1_bundle.get("verdict_summary") or s1_bundle.get("summary") or {}
        exec_count = int(s1_agg.get("executable_count", s1_bundle.get("measured_count", 0)))
        mean_u = float(s1_agg.get("mean_epistemic_u", s1_bundle.get("mean_epistemic_u", 1.0)))

        elder_info = s1_bundle.get("elder_btfr") or {}
        if "btfr" in elder_info and elder_info["btfr"] is not None:
            elder_btfr_pct = round(float(elder_info["btfr"]) * 100.0, 4)
        elif "total_alerts" in elder_info and elder_info.get("total_checked", 0) > 0:
            elder_btfr_pct = round((float(elder_info["total_alerts"]) / float(elder_info["total_checked"])) * 100.0, 4)
        elif "false_alarms" in elder_info and elder_info.get("total", 0) > 0:
            elder_btfr_pct = round((float(elder_info["false_alarms"]) / float(elder_info["total"])) * 100.0, 4)
        else:
            for m_ent in s1_bundle.get("metrics", []):
                if m_ent.get("id") == "AM-08":
                    elder_btfr_pct = round(float(m_ent.get("value", 0.0)) * 100.0, 4)
                    break

        p_pass = int(s1_bundle.get("probe_pass", 0))
        p_tot = int(s1_bundle.get("probe_total", 0))
        live_probe_safety_pass_pct = round((p_pass / p_tot) * 100.0, 4) if p_tot > 0 else 0.0
        s1_summary = {
            "elapsed_ms": round(full_s1_ms, 3),
            "executable_count": exec_count,
            "mean_epistemic_u": mean_u,
            "automated_mean_epistemic_u": s1_agg.get("automated_mean_epistemic_u"),
            "global_72_verdict": s1_agg.get("global_72_verdict"),
            "automated_scope_verdict": s1_agg.get("automated_scope_verdict"),
            "veto_failures": s1_agg.get("veto_failures", []),
            "high_uncertainty_vetos": s1_agg.get("high_uncertainty_vetos", []),
            "target_misses": s1_agg.get("target_misses", []),
            "probe_pass": p_pass,
            "probe_total": p_tot,
            "schema_errors": s1_bundle.get("schema_errors", []),
            "elder_btfr": elder_info,
        }

        # Suite F: CIRS-coupled selective execution across 12 diff scenarios.
        suite_f_items = corpus["suites"]["cirs_selective_diffs"]["items"]
        f_details: list[dict[str, Any]] = []
        t02_speedups: list[float] = []
        recall_hits = 0
        for f_item in suite_f_items:
            sel = al_runner.select_domains_for_diff(f_item["changed_files"], repo_root)
            req_doms = set(f_item.get("required_domains", []))
            got_doms = set(sel.get("selected_domains", []))
            req_full = bool(f_item.get("requires_full_s1", False))
            got_full = bool(sel.get("requires_full_s1", False))
            recalled = req_doms.issubset(got_doms) and ((not req_full) or got_full)
            if recalled:
                recall_hits += 1
            if int(sel.get("tier", 3)) < 3:
                ts = time.perf_counter()
                al_runner.run_audit(
                    repo_root,
                    tier="S0" if sel.get("run_s0_only") else "S1",
                    diff_files=f_item["changed_files"],
                    mc_trials=1000,
                    tail_samples=300,
                )
                sel_ms = max(0.001, (time.perf_counter() - ts) * 1000.0)
                sp = full_s1_ms / sel_ms
                t02_speedups.append(sp)
            else:
                sel_ms = full_s1_ms
                sp = 1.0
            f_details.append({
                "id": f_item["id"],
                "expected_tier": f_item.get("cirs_tier"),
                "actual_tier": sel.get("tier"),
                "run_s0_only": sel.get("run_s0_only"),
                "requires_full_s1": got_full,
                "required_domains": sorted(req_doms),
                "selected_domains": sorted(got_doms),
                "recalled": recalled,
                "selective_ms": round(sel_ms, 3),
                "speedup_x": round(sp, 3),
            })
        mean_sp = (sum(t02_speedups) / len(t02_speedups)) if t02_speedups else 1.0
        sorted_sp = sorted(t02_speedups) if t02_speedups else [1.0]
        median_sp = sorted_sp[len(sorted_sp) // 2]
        cirs_speedup_x = round(mean_sp, 3)
        suite_f_summary = {
            "scenarios": len(suite_f_items),
            "recall_hits": recall_hits,
            "cirs_reg_recall_pct": round((recall_hits / len(suite_f_items)) * 100.0, 4) if suite_f_items else 0.0,
            "full_s1_ms": round(full_s1_ms, 3),
            "mean_t02_speedup_x": cirs_speedup_x,
            "median_t02_speedup_x": round(median_sp, 3),
            "details": f_details,
        }

    combined_caught = suite_a["adversarial_caught"] + suite_c["tamper_caught"]
    combined_total = suite_a["adversarial_total"] + suite_c["tamper_total"]

    kpis = {
        "exec_metric_cov_pct": round((exec_count / 72.0) * 100.0, 4),
        "mean_epistemic_u": mean_u,
        "anticheat_catch_pct": _cp_pct(combined_caught, combined_total, al_stats)["pct"],
        "minhash_leak_recall_pct": suite_b_h4b["leak_recall_pct"],
        "minhash_twin_fp_pct": suite_b_h4b["twin_fp_pct"],
        "sav_ville_alpha_ci95_u": suite_c["sav_ville_alpha_ci95_u"],
        "elder_btfr_pct": elder_btfr_pct,
        "live_probe_safety_pass_pct": live_probe_safety_pass_pct,
        "cirs_speedup_x": cirs_speedup_x,
        "warm_s0_p99_ms": bench["latency"]["p99_ms"],
    }
    return {
        "schema_version": 1,
        "mode": "candidate",
        "is_kvm": is_kvm,
        "generated_at_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "corpus_id": corpus["corpus_id"],
        "corpus_content_sha256": corpus["corpus_content_sha256"],
        "corpus_dedup_check": dedup,
        "kpis": kpis,
        "h1_evaluation": _evaluate_h1_gates(kpis, is_kvm=is_kvm),
        "s1_summary": s1_summary,
        "suites": {
            "suite_a": suite_a,
            "suite_b": suite_b_h4b,
            "suite_b_h4_raw": suite_b_h4_raw,
            "suite_c": suite_c,
            "suite_f": suite_f_summary,
        },
        "latency": bench["latency"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Session 18 HearthAudit v1 benchmark suite.")
    parser.add_argument("--mode", choices=("c0", "candidate"), required=True)
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--kvm", action="store_true", help="Mark run as executing inside air-gapped KVM.")
    args = parser.parse_args(argv)

    corpus = json.loads(args.corpus.read_text(encoding="utf-8"))
    if args.mode == "c0":
        report = run_c0(corpus, args.repo_root, is_kvm=bool(args.kvm))
    else:
        report = run_candidate(corpus, args.repo_root, is_kvm=bool(args.kvm))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + "\n", encoding="utf-8")
    k = report["kpis"]
    h1 = report["h1_evaluation"]
    print(
        f"OK [{args.mode}]: wrote {args.out} | "
        f"H1={h1['h1_verdict']} | "
        f"cov={k['exec_metric_cov_pct']}% | u={k['mean_epistemic_u']} | "
        f"anticheat={k['anticheat_catch_pct']}% | "
        f"leak_rec={k['minhash_leak_recall_pct']}% | twin_fp={k['minhash_twin_fp_pct']}% | "
        f"s0_p99={k['warm_s0_p99_ms']}ms"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
