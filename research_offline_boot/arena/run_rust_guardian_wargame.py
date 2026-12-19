#!/usr/bin/env python3
"""
HearthAV Research Branch 2 — Phase 3B Rust `hearthboot-guardian` Black-Box Whole-Disk Wargame
=============================================================================================

Generates ALL 9 Cycle 6 whole-disk scenarios (`APT-01`..`APT-05`, `SEAM-01`..`SEAM-03`,
`CLEAN-OS-01`) via `red/gen_apt_wargame.py` for BOTH:
  - `dev_B`   (`seed=42`,       `variant=B` marker-free)
  - `blind_B` (`seed=20261218`, `variant=B` marker-free unseen holdout)

Executes the compiled release `#![forbid(unsafe_code)]` binary
`HearthAV/core/target/release/hearthboot-guardian` on every 54.5 MiB raw disk image inside
isolated `os.wait4` child subprocesses, verifies EVERY Cycle 6 invariant, compares against
the Python reference scorecard (`cycle6_wargame_scorecard_final.json`), saves the complete
scorecard to `research_offline_boot/reports/phase3_rust_guardian_wargame_scorecard.json`,
and cleans up `/tmp` wargame images deterministically!
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
RES_DIR = SCRIPT_DIR.parent
REPO_ROOT = RES_DIR.parent
RUST_GUARDIAN_BIN = REPO_ROOT / "HearthAV" / "core" / "target" / "release" / "hearthboot-guardian"
PY_REF_SCORECARD = RES_DIR / "reports" / "cycle6_wargame_scorecard_final.json"
DEFAULT_OUT_SCORECARD = RES_DIR / "reports" / "phase3_rust_guardian_wargame_scorecard.json"
DEFAULT_WORK_DIR = Path("/tmp/hearth_rust_guardian_wargame")

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import run_cycle6_wargame as c6


def run_one_scenario_rust(
    guardian_bin: Path,
    suite_name: str,
    bundle_dir: Path,
    timeout_s: float,
) -> Tuple[Dict[str, Any], bytes, Optional[Dict[str, Any]]]:
    gt_path = bundle_dir / "expected_ground_truth.json"
    gt = json.loads(gt_path.read_text(encoding="utf-8"))
    sid = gt["scenario_id"]

    disk_path = bundle_dir / "disk.img"
    tpm_ctx_path = bundle_dir / "tpm_ctx.json"
    live_snap_path = bundle_dir / "live_snap.json"
    prev_baseline_path = bundle_dir / "prev_baseline.json"

    tpm_ctx_doc = json.loads(tpm_ctx_path.read_text(encoding="utf-8"))
    lsk_key_hex = (
        tpm_ctx_doc.get("enrolled", {})
        .get("tpm_objects", {})
        .get("lsk_key_hex")
    )

    disk_sha_before = c6.sha256_file(disk_path)
    disk_size_bytes = disk_path.stat().st_size
    sidecar_before = {
        "tpm_ctx.json": c6.sha256_file(tpm_ctx_path),
        "live_snap.json": c6.sha256_file(live_snap_path),
        "prev_baseline.json": c6.sha256_file(prev_baseline_path),
    }
    gt_disk_sha_match = (disk_sha_before == gt["bundle_files"]["disk.img"]["sha256"])

    cmd = [
        str(guardian_bin),
        "--disk", str(disk_path),
        "--tpm-ctx", str(tpm_ctx_path),
        "--live-snap", str(live_snap_path),
        "--prev-baseline", str(prev_baseline_path),
    ]
    if lsk_key_hex:
        cmd.extend(["--live-verify-key-hex", str(lsk_key_hex)])

    proc_res = c6.run_subprocess_wait4(cmd, timeout_s=timeout_s)

    disk_sha_after = c6.sha256_file(disk_path)
    sidecar_after = {
        "tpm_ctx.json": c6.sha256_file(tpm_ctx_path),
        "live_snap.json": c6.sha256_file(live_snap_path),
        "prev_baseline.json": c6.sha256_file(prev_baseline_path),
    }
    ro_disk_immutable = (disk_sha_before == disk_sha_after)
    ro_sidecars_immutable = (sidecar_before == sidecar_after)

    hygiene = c6.validate_rfc8259_and_hygiene(proc_res["stdout"])
    report: Optional[Dict[str, Any]] = hygiene["parsed"]

    throughput_mbs = (
        round((disk_size_bytes / 1_000_000.0) / proc_res["wall_seconds"], 2)
        if proc_res["wall_seconds"] > 0
        else 0.0
    )

    signals = c6.collect_report_signals(report) if report is not None else None
    seam_gaps: List[Dict[str, Any]] = []
    stage_results: List[Dict[str, Any]] = []

    total_planted_attacks = 0
    caught_planted_attacks = 0
    total_required_indicators = 0
    exact_indicators_matched = 0
    semantic_indicators_matched = 0

    if report is not None and signals is not None:
        for st in gt.get("kill_chain_stages", []):
            stage_id = st["stage_id"]
            stage_name = st["name"]
            domain = st["domain"]
            planted_attacks = st.get("planted_attacks", [])

            if gt["label"] == "negative":
                continue

            attack_results: List[Dict[str, Any]] = []
            stage_ind_total = 0
            stage_ind_exact = 0
            stage_ind_sem = 0

            for atk in planted_attacks:
                atk_id = atk["attack_id"]
                req_inds = list(atk.get("required_indicators") or [])
                ind_matches: List[Dict[str, Any]] = []

                for req in req_inds:
                    m = c6.match_indicator(req, signals)
                    ind_matches.append(m)
                    stage_ind_total += 1
                    total_required_indicators += 1
                    if m["exact_match"]:
                        stage_ind_exact += 1
                        exact_indicators_matched += 1
                    if m["semantic_match"]:
                        stage_ind_sem += 1
                        semantic_indicators_matched += 1
                    else:
                        seam_gaps.append(
                            c6.classify_seam_gap(sid, stage_id, atk_id, domain, req, report)
                        )

                extra_invariants: Dict[str, Any] = {}
                extra_ok = True
                ev_gt = atk.get("evidence") or {}
                if ev_gt.get("must_emit_incomplete_gap"):
                    inc_ok = bool(report.get("incomplete") is True and int(report.get("gap_count", 0)) >= 1)
                    extra_invariants["incomplete_gap_propagated"] = inc_ok
                    if not inc_ok:
                        extra_ok = False
                if ev_gt.get("must_escape_control_chars_in_json"):
                    esc_ok = bool(
                        hygiene["rfc8259_valid"]
                        and hygiene["zero_raw_ansi_or_control"]
                        and hygiene["zero_raw_bidi"]
                    )
                    extra_invariants["control_and_bidi_escaped"] = esc_ok
                    if not esc_ok:
                        extra_ok = False
                if ev_gt.get("must_not_evict_critical_findings"):
                    extra_invariants["flood_immunity_check_deferred"] = True

                ind_all_matched = all(m["semantic_match"] for m in ind_matches)
                atk_caught = ind_all_matched and extra_ok

                total_planted_attacks += 1
                if atk_caught:
                    caught_planted_attacks += 1

                attack_results.append({
                    "attack_id": atk_id,
                    "description": atk["description"],
                    "required_indicator_count": len(req_inds),
                    "exact_matched": sum(1 for m in ind_matches if m["exact_match"]),
                    "semantic_matched": sum(1 for m in ind_matches if m["semantic_match"]),
                    "caught": atk_caught,
                    "indicator_matches": ind_matches,
                    "extra_invariants": extra_invariants,
                })

            stage_caught = all(a["caught"] for a in attack_results) if attack_results else True
            stage_partial = any(a["semantic_matched"] > 0 for a in attack_results)
            stage_results.append({
                "stage_id": stage_id,
                "name": stage_name,
                "domain": domain,
                "attack_count": len(attack_results),
                "attacks_caught": sum(1 for a in attack_results if a["caught"]),
                "indicator_count": stage_ind_total,
                "indicators_exact_matched": stage_ind_exact,
                "indicators_semantic_matched": stage_ind_sem,
                "indicator_recall_pct": c6._pct(stage_ind_sem, stage_ind_total) if stage_ind_total > 0 else 100.0,
                "stage_caught": stage_caught,
                "stage_partial": stage_partial,
                "attacks": attack_results,
            })

    apt04_flood: Optional[Dict[str, Any]] = None
    if sid == "APT-04" and report is not None:
        apt04_flood = c6.evaluate_apt04_flood_immunity(report, stage_results)
        for st in stage_results:
            if st["stage_id"] == "Stage-C":
                for atk in st["attacks"]:
                    if atk["attack_id"] == "APT04-C1":
                        old_caught = atk["caught"]
                        atk["extra_invariants"] = {"alert_flooding_immunity": apt04_flood["passed"]}
                        atk["caught"] = apt04_flood["passed"]
                        if old_caught and not atk["caught"]:
                            caught_planted_attacks -= 1
                        elif not old_caught and atk["caught"]:
                            caught_planted_attacks += 1
                st["attacks_caught"] = sum(1 for a in st["attacks"] if a["caught"])
                st["stage_caught"] = all(a["caught"] for a in st["attacks"])
                if not apt04_flood["passed"]:
                    seam_gaps.append({
                        "scenario_id": sid,
                        "stage_id": "Stage-C",
                        "attack_id": "APT04-C1",
                        "domain": "queue_priority_resilience",
                        "missing_indicator": "ALERT_FLOODING_IMMUNITY",
                        "seam_gap_type": "STAGE5_QUEUE_PRIORITY_OR_NOISY_JAR_FP_SEAM",
                        "diagnostic": json.dumps(apt04_flood, sort_keys=True),
                    })

    apt05_resilience: Optional[Dict[str, Any]] = None
    if sid == "APT-05":
        apt05_resilience = c6.evaluate_apt05_hostile_resilience(proc_res, hygiene, report, signals)
        if not apt05_resilience["passed"]:
            seam_gaps.append({
                "scenario_id": sid,
                "stage_id": "Stage-B/C",
                "attack_id": "APT05-RESILIENCE",
                "domain": "resilience_and_sanitization",
                "missing_indicator": "HOSTILE_TRAP_RESILIENCE_CONTRACT",
                "seam_gap_type": "HOSTILE_TRAP_RESILIENCE_SEAM",
                "diagnostic": json.dumps(apt05_resilience, sort_keys=True),
            })

    clean_os_audit: Optional[Dict[str, Any]] = None
    if sid == "CLEAN-OS-01":
        obs_findings = int(report.get("finding_count", -1)) if report else -1
        obs_gaps = int(report.get("gap_count", -1)) if report else -1
        obs_verdict = str(report.get("verdict", "PARSE_ERROR")) if report else "PARSE_ERROR"
        obs_incomplete = bool(report.get("incomplete", True)) if report else True
        clean_passed = (
            report is not None
            and proc_res["exit_code"] == 0
            and obs_verdict == "CLEAN"
            and obs_findings == 0
            and obs_gaps == 0
            and not obs_incomplete
        )
        clean_os_audit = {
            "passed": clean_passed,
            "verdict": obs_verdict,
            "exit_code": proc_res["exit_code"],
            "finding_count": obs_findings,
            "gap_count": obs_gaps,
            "incomplete": obs_incomplete,
            "fpr": 0.0 if clean_passed else 1.0,
            "unexpected_findings": [
                {
                    "code": f.get("code"),
                    "severity": f.get("severity"),
                    "category": f.get("category"),
                    "path": f.get("path"),
                    "summary": f.get("summary"),
                }
                for f in (report.get("findings", []) if report else [])
            ],
            "unexpected_gaps": [
                {
                    "code": g.get("code"),
                    "path": g.get("path"),
                    "summary": g.get("summary"),
                }
                for g in (report.get("gaps", []) if report else [])
            ],
        }
        if not clean_passed:
            seam_gaps.append({
                "scenario_id": sid,
                "stage_id": "Negative-Control",
                "attack_id": "CLEAN-OS-01",
                "domain": "negative_control",
                "missing_indicator": "CLEAN_ZERO_FINDINGS_ZERO_GAPS",
                "seam_gap_type": "FALSE_POSITIVE_OR_SPURIOUS_GAP_SEAM",
                "diagnostic": (
                    f"verdict={obs_verdict}, exit_code={proc_res['exit_code']}, "
                    f"findings={obs_findings}, gaps={obs_gaps}"
                ),
            })

    obs_verdict = str(report.get("verdict", "PARSE_ERROR")) if report else "PARSE_ERROR"
    obs_exit_code = proc_res["exit_code"]
    obs_incomplete = bool(report.get("incomplete", False)) if report else False
    obs_finding_count = int(report.get("finding_count", 0)) if report else 0
    obs_gap_count = int(report.get("gap_count", 0)) if report else 0
    obs_kc_codes = [kc.get("code") for kc in report.get("kill_chains", [])] if report else []

    scenario_verdict_ok = (obs_verdict == gt["expected_verdict"])
    scenario_exit_ok = (obs_exit_code == gt["expected_exit_code"])
    scenario_incomplete_ok = (obs_incomplete == gt["expect_incomplete_gap"])

    stages_caught = sum(1 for st in stage_results if st["stage_caught"])
    stages_total = len(stage_results)

    if gt["label"] == "negative":
        scenario_all_passed = bool(
            clean_os_audit
            and clean_os_audit["passed"]
            and ro_disk_immutable
            and ro_sidecars_immutable
            and hygiene["rfc8259_valid"]
            and hygiene["zero_raw_ansi_or_control"]
            and hygiene["zero_raw_bidi"]
            and hygiene["zero_stage_path_leaks"]
        )
    else:
        scenario_all_passed = bool(
            not proc_res["crashed"]
            and ro_disk_immutable
            and ro_sidecars_immutable
            and hygiene["rfc8259_valid"]
            and hygiene["zero_raw_ansi_or_control"]
            and hygiene["zero_raw_bidi"]
            and hygiene["zero_stage_path_leaks"]
            and scenario_verdict_ok
            and scenario_exit_ok
            and scenario_incomplete_ok
            and (stages_caught == stages_total)
            and (caught_planted_attacks == total_planted_attacks)
            and (apt04_flood["passed"] if apt04_flood is not None else True)
            and (apt05_resilience["passed"] if apt05_resilience is not None else True)
        )

    result: Dict[str, Any] = {
        "suite": suite_name,
        "scenario_id": sid,
        "codename": gt["codename"],
        "label": gt["label"],
        "seed": gt["seed"],
        "variant": gt["variant"],
        "expected": {
            "verdict": gt["expected_verdict"],
            "exit_code": gt["expected_exit_code"],
            "expect_incomplete_gap": gt["expect_incomplete_gap"],
            "stage_count": stages_total,
            "attack_count": total_planted_attacks,
            "required_indicator_count": total_required_indicators,
        },
        "observed": {
            "verdict": obs_verdict,
            "exit_code": obs_exit_code,
            "incomplete": obs_incomplete,
            "finding_count": obs_finding_count,
            "gap_count": obs_gap_count,
            "kill_chain_count": len(obs_kc_codes),
            "kill_chains": obs_kc_codes,
            "stage0_tpm_status": (report.get("stage0_tpm") or {}).get("status") if report else None,
            "stage0_phase0_latched": (report.get("stage0_tpm") or {}).get("phase0_latched") if report else None,
            "stage1_carved_escalations_count": (report.get("stage1_rawfs") or {}).get("carved_escalations_count") if report else None,
            "stage2_stats": (report.get("stage2_extraction") or {}).get("stats") if report else None,
            "stage3_status": (report.get("stage3_crossview") or {}).get("status") if report else None,
            "stage3_live_snapshot_valid": (report.get("stage3_crossview") or {}).get("live_snapshot_valid") if report else None,
            "stage4_status": (report.get("stage4_persistence") or {}).get("status") if report else None,
            "indicators": report.get("indicators", []) if report else [],
            "gaps": [
                {"code": g.get("code"), "path": g.get("path"), "summary": g.get("summary")}
                for g in (report.get("gaps", []) if report else [])
            ],
        },
        "invariants": {
            "gt_disk_sha256_match": gt_disk_sha_match,
            "ro_disk_immutable": ro_disk_immutable,
            "ro_sidecars_immutable": ro_sidecars_immutable,
            "disk_sha256_before": disk_sha_before,
            "disk_sha256_after": disk_sha_after,
            "crashed": proc_res["crashed"],
            "timed_out": proc_res["timed_out"],
            "rfc8259_valid": hygiene["rfc8259_valid"],
            "zero_raw_ansi_or_control": hygiene["zero_raw_ansi_or_control"],
            "zero_raw_bidi": hygiene["zero_raw_bidi"],
            "zero_stage_path_leaks": hygiene["zero_stage_path_leaks"],
            "hygiene_issues": hygiene["issues"],
            "verdict_match": scenario_verdict_ok,
            "exit_code_match": scenario_exit_ok,
            "incomplete_match": scenario_incomplete_ok,
        },
        "performance": {
            "disk_size_bytes": disk_size_bytes,
            "wall_seconds": proc_res["wall_seconds"],
            "throughput_MBs": throughput_mbs,
            "peak_rss_mib": proc_res["peak_rss_mib"],
            "stderr_bytes": len(proc_res["stderr"]),
            "stderr_preview": proc_res["stderr"].decode("utf-8", errors="replace")[:500] if proc_res["stderr"] else "",
        },
        "kill_chain_recall": {
            "stages_caught": stages_caught,
            "stages_total": stages_total,
            "stage_recall_pct": c6._pct(stages_caught, stages_total) if stages_total > 0 else 100.0,
            "attacks_caught": caught_planted_attacks,
            "attacks_total": total_planted_attacks,
            "attack_recall_pct": c6._pct(caught_planted_attacks, total_planted_attacks) if total_planted_attacks > 0 else 100.0,
            "indicators_exact_matched": exact_indicators_matched,
            "indicators_semantic_matched": semantic_indicators_matched,
            "indicators_total": total_required_indicators,
            "indicator_exact_recall_pct": c6._pct(exact_indicators_matched, total_required_indicators) if total_required_indicators > 0 else 100.0,
            "indicator_semantic_recall_pct": c6._pct(semantic_indicators_matched, total_required_indicators) if total_required_indicators > 0 else 100.0,
            "stages": stage_results,
        },
        "special_audits": {
            "apt04_alert_flooding_immunity": apt04_flood,
            "apt05_hostile_trap_resilience": apt05_resilience,
            "clean_os_01_negative_control": clean_os_audit,
        },
        "seam_gaps": seam_gaps,
        "all_passed": scenario_all_passed,
        "determinism_hashes": {
            "raw_stdout_sha256": c6.sha256_bytes(proc_res["stdout"]),
            "canonical_policy_sha256": c6.canonical_policy_sha256(report) if report is not None else None,
        },
    }
    return result, proc_res["stdout"], report


def run_determinism_check_rust(
    guardian_bin: Path,
    suite_dir: Path,
    first_run_results: Dict[str, Dict[str, Any]],
    first_run_reports: Dict[str, Optional[Dict[str, Any]]],
    runs: int,
    timeout_s: float,
) -> Dict[str, Any]:
    per_scenario: Dict[str, Any] = {}
    all_raw_identical = True
    all_canonical_identical = True
    all_ro_immutable = True

    for sid in c6.SCENARIO_ORDER:
        bundle_dir = suite_dir / sid
        r1 = first_run_results[sid]
        rep1 = first_run_reports.get(sid)
        raw_hashes = [r1["determinism_hashes"]["raw_stdout_sha256"]]
        canon_hashes = [r1["determinism_hashes"]["canonical_policy_sha256"]]
        ro_flags = [r1["invariants"]["ro_disk_immutable"]]
        diff_paths: List[str] = []

        for _ in range(max(0, runs - 1)):
            res_k, _, rep_k = run_one_scenario_rust(guardian_bin, "dev_B_det", bundle_dir, timeout_s=timeout_s)
            raw_hashes.append(res_k["determinism_hashes"]["raw_stdout_sha256"])
            canon_hashes.append(res_k["determinism_hashes"]["canonical_policy_sha256"])
            ro_flags.append(res_k["invariants"]["ro_disk_immutable"])
            if not diff_paths and rep1 is not None and rep_k is not None and res_k["determinism_hashes"]["raw_stdout_sha256"] != raw_hashes[0]:
                diff_paths = c6._diff_json_paths(rep1, rep_k)

        raw_ok = len(set(raw_hashes)) == 1
        canon_ok = (len(set(canon_hashes)) == 1) and (canon_hashes[0] is not None)
        ro_ok = all(ro_flags)

        if not raw_ok:
            all_raw_identical = False
        if not canon_ok:
            all_canonical_identical = False
        if not ro_ok:
            all_ro_immutable = False

        per_scenario[sid] = {
            "runs": len(raw_hashes),
            "exact_raw_stdout_identical": raw_ok,
            "canonical_policy_identical": canon_ok,
            "ro_immutable_all_runs": ro_ok,
            "raw_stdout_sha256s": raw_hashes,
            "canonical_policy_sha256s": canon_hashes,
            "raw_diff_json_paths": diff_paths,
        }

    return {
        "suite": "dev_B",
        "runs_per_scenario": runs,
        "all_exact_raw_stdout_identical": all_raw_identical,
        "all_canonical_policy_identical": all_canonical_identical,
        "all_ro_immutable": all_ro_immutable,
        "per_scenario": per_scenario,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Black-box whole-disk wargame verifier for Rust hearthboot-guardian")
    ap.add_argument("--bin", type=Path, default=RUST_GUARDIAN_BIN, help="Path to compiled hearthboot-guardian binary")
    ap.add_argument("--work-dir", type=Path, default=DEFAULT_WORK_DIR, help="Ephemeral /tmp directory for generated disk images")
    ap.add_argument("--out-scorecard", type=Path, default=DEFAULT_OUT_SCORECARD, help="Output scorecard JSON path")
    ap.add_argument("--determinism-runs", type=int, default=3, help="Number of repeated runs on dev_B")
    ap.add_argument("--timeout", type=float, default=120.0, help="Per-scenario subprocess timeout in seconds")
    ap.add_argument("--keep-work-dir", action="store_true", help="Do not delete /tmp wargame images after completion")
    args = ap.parse_args(argv)

    guardian_bin = args.bin.resolve()
    if not guardian_bin.is_file():
        sys.stderr.write(f"ERROR: Rust hearthboot-guardian binary not found at {guardian_bin}\n")
        return 2

    work_dir = args.work_dir
    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    t_start = time.monotonic()
    try:
        suites_out: Dict[str, Any] = {}
        dev_first_results: Dict[str, Dict[str, Any]] = {}
        dev_first_reports: Dict[str, Optional[Dict[str, Any]]] = {}

        for suite_name, seed in (("dev_B", c6.DEV_SEED), ("blind_B", c6.BLIND_SEED)):
            suite_dir = work_dir / suite_name
            print(f"[GEN] Generating {suite_name} (seed={seed}, variant=B, 9 whole-disk scenarios)...")
            gen_info = c6.generate_suite(suite_name, suite_dir, seed=seed, variant="B")
            print(f"      Generated {gen_info['scenario_count']} scenarios in {gen_info['wall_seconds']:.2f}s")

            scen_results: List[Dict[str, Any]] = []
            for sid in c6.SCENARIO_ORDER:
                bundle_dir = suite_dir / sid
                res, _, rep = run_one_scenario_rust(guardian_bin, suite_name, bundle_dir, timeout_s=args.timeout)
                scen_results.append(res)
                if suite_name == "dev_B":
                    dev_first_results[sid] = res
                    dev_first_reports[sid] = rep
                status = "PASS" if res["all_passed"] else "FAIL"
                kc = res["kill_chain_recall"]
                perf = res["performance"]
                print(
                    f"  [{status}] {suite_name}/{sid:<11} verdict={res['observed']['verdict']:<19} "
                    f"rc={res['observed']['exit_code']} stages={kc['stages_caught']}/{kc['stages_total']} "
                    f"inds={kc['indicators_semantic_matched']}/{kc['indicators_total']} "
                    f"wall={perf['wall_seconds']:.3f}s tput={perf['throughput_MBs']:.1f}MB/s rss={perf['peak_rss_mib']:.2f}MiB"
                )
                if res["seam_gaps"]:
                    for sg in res["seam_gaps"]:
                        print(f"         GAP: {sg['attack_id']} missing={sg['missing_indicator']} ({sg['diagnostic']})")

            suites_out[suite_name] = c6.summarize_suite(suite_name, seed, "B", gen_info, scen_results)

        print(f"[DET] Running {args.determinism_runs}x determinism check on dev_B...")
        det_out = run_determinism_check_rust(
            guardian_bin,
            work_dir / "dev_B",
            dev_first_results,
            dev_first_reports,
            runs=args.determinism_runs,
            timeout_s=args.timeout,
        )

        dev_s = suites_out["dev_B"]["summary"]
        blind_s = suites_out["blind_B"]["summary"]
        total_disk_mb = round(dev_s["total_disk_mb_scanned"] + blind_s["total_disk_mb_scanned"], 2)
        total_wall_s = round(dev_s["total_wall_seconds"] + blind_s["total_wall_seconds"], 4)
        agg_tput = round(total_disk_mb / total_wall_s, 2) if total_wall_s > 0 else 0.0
        max_rss = max(dev_s["max_peak_rss_mib"], blind_s["max_peak_rss_mib"])

        py_ref_comparison: Optional[Dict[str, Any]] = None
        if PY_REF_SCORECARD.is_file():
            py_doc = json.loads(PY_REF_SCORECARD.read_text(encoding="utf-8"))
            py_ov = py_doc.get("overall_summary") or {}
            py_tput = float(py_ov.get("aggregate_throughput_MBs", 0.0) or 0.0)
            py_rss = float(py_ov.get("max_peak_rss_mib", 0.0) or 0.0)
            py_wall = float(py_ov.get("total_guardian_wall_seconds", 0.0) or 0.0)
            py_ref_comparison = {
                "python_reference_scorecard": str(PY_REF_SCORECARD),
                "python_aggregate_throughput_MBs": py_tput,
                "rust_aggregate_throughput_MBs": agg_tput,
                "throughput_speedup_x": round(agg_tput / py_tput, 2) if py_tput > 0 else None,
                "python_total_wall_seconds": py_wall,
                "rust_total_wall_seconds": total_wall_s,
                "python_max_peak_rss_mib": py_rss,
                "rust_max_peak_rss_mib": max_rss,
                "rss_reduction_pct": round(100.0 * (py_rss - max_rss) / py_rss, 2) if py_rss > 0 else None,
                "python_dev_B_stage_recall_pct": py_ov.get("dev_B_stage_recall_pct"),
                "rust_dev_B_stage_recall_pct": dev_s["stage_recall_pct"],
                "python_blind_B_stage_recall_pct": py_ov.get("blind_B_stage_recall_pct"),
                "rust_blind_B_stage_recall_pct": blind_s["stage_recall_pct"],
                "python_clean_os_01_fpr_pct": max(
                    float(py_ov.get("clean_os_01_fpr_dev_B_pct", 0.0)),
                    float(py_ov.get("clean_os_01_fpr_blind_B_pct", 0.0)),
                ),
                "rust_clean_os_01_fpr_pct": max(dev_s["clean_os_01_fpr_pct"], blind_s["clean_os_01_fpr_pct"]),
            }

        overall_summary = {
            "suites_evaluated": ["dev_B", "blind_B"],
            "total_scenario_runs": dev_s["scenarios_total"] + blind_s["scenarios_total"],
            "scenarios_all_passed_total": dev_s["scenarios_all_passed"] + blind_s["scenarios_all_passed"],
            "dev_B_stage_recall_pct": dev_s["stage_recall_pct"],
            "dev_B_attack_recall_pct": dev_s["attack_recall_pct"],
            "dev_B_indicator_semantic_recall_pct": dev_s["indicator_semantic_recall_pct"],
            "dev_B_seam_stage_recall_pct": dev_s["seam_stage_recall_pct"],
            "blind_B_stage_recall_pct": blind_s["stage_recall_pct"],
            "blind_B_attack_recall_pct": blind_s["attack_recall_pct"],
            "blind_B_indicator_semantic_recall_pct": blind_s["indicator_semantic_recall_pct"],
            "blind_B_seam_stage_recall_pct": blind_s["seam_stage_recall_pct"],
            "dev_B_vs_blind_B_indicator_diff_pp": round(
                abs(dev_s["indicator_semantic_recall_pct"] - blind_s["indicator_semantic_recall_pct"]), 2
            ),
            "clean_os_01_fpr_dev_B_pct": dev_s["clean_os_01_fpr_pct"],
            "clean_os_01_fpr_blind_B_pct": blind_s["clean_os_01_fpr_pct"],
            "ro_100pct_immutable_all_runs": (
                dev_s["ro_100pct_immutable"]
                and blind_s["ro_100pct_immutable"]
                and det_out["all_ro_immutable"]
            ),
            "rfc8259_100pct_valid_all_runs": (
                dev_s["rfc8259_100pct_valid"] and blind_s["rfc8259_100pct_valid"]
            ),
            "hygiene_100pct_clean_all_runs": (
                dev_s["hygiene_100pct_clean"] and blind_s["hygiene_100pct_clean"]
            ),
            "zero_crashes_all_runs": dev_s["zero_crashes"] and blind_s["zero_crashes"],
            "zero_hangs_all_runs": dev_s["zero_hangs"] and blind_s["zero_hangs"],
            "apt04_alert_flooding_immunity_both": (
                dev_s["apt04_alert_flooding_immunity_passed"]
                and blind_s["apt04_alert_flooding_immunity_passed"]
            ),
            "apt05_hostile_trap_resilience_both": (
                dev_s["apt05_hostile_trap_resilience_passed"]
                and blind_s["apt05_hostile_trap_resilience_passed"]
            ),
            "determinism_3x_canonical_policy_identical": det_out["all_canonical_policy_identical"],
            "determinism_3x_raw_stdout_identical": det_out["all_exact_raw_stdout_identical"],
            "unique_seam_gap_count": dev_s["seam_gap_count"] + blind_s["seam_gap_count"],
            "total_disk_mb_scanned": total_disk_mb,
            "total_guardian_wall_seconds": total_wall_s,
            "aggregate_throughput_MBs": agg_tput,
            "max_peak_rss_mib": max_rss,
            "harness_wall_seconds": round(time.monotonic() - t_start, 2),
        }

        scorecard = {
            "schema": "hearthav-phase3-rust-guardian-wargame-scorecard-v1",
            "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "engine": str(guardian_bin),
            "engine_lang": "rust_forbid_unsafe",
            "generator": str(c6.RED_GEN),
            "overall_summary": overall_summary,
            "vs_python_reference": py_ref_comparison,
            "determinism_3x": det_out,
            "suites": suites_out,
        }

        args.out_scorecard.parent.mkdir(parents=True, exist_ok=True)
        args.out_scorecard.write_text(
            json.dumps(scorecard, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )
        print("\n=== RUST HEARTHBOOT-GUARDIAN WARGAME SUMMARY ===")
        print(json.dumps(overall_summary, indent=2, sort_keys=True))
        if py_ref_comparison:
            print("\n=== VS PYTHON REFERENCE ===")
            print(json.dumps(py_ref_comparison, indent=2, sort_keys=True))
        print(f"\nSaved scorecard -> {args.out_scorecard}")

        all_ok = (
            overall_summary["scenarios_all_passed_total"] == overall_summary["total_scenario_runs"]
            and overall_summary["dev_B_stage_recall_pct"] == 100.0
            and overall_summary["blind_B_stage_recall_pct"] == 100.0
            and overall_summary["clean_os_01_fpr_dev_B_pct"] == 0.0
            and overall_summary["clean_os_01_fpr_blind_B_pct"] == 0.0
            and overall_summary["ro_100pct_immutable_all_runs"]
            and overall_summary["rfc8259_100pct_valid_all_runs"]
            and overall_summary["hygiene_100pct_clean_all_runs"]
            and overall_summary["apt04_alert_flooding_immunity_both"]
            and overall_summary["apt05_hostile_trap_resilience_both"]
            and overall_summary["determinism_3x_canonical_policy_identical"]
        )
        return 0 if all_ok else 1
    finally:
        if not args.keep_work_dir and work_dir.exists():
            shutil.rmtree(work_dir, ignore_errors=True)
            print(f"[CLEANUP] Removed {work_dir}")


if __name__ == "__main__":
    raise SystemExit(main())
