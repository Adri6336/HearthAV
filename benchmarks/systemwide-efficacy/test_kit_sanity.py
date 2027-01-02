#!/usr/bin/python3 -B
# SPDX-License-Identifier: GPL-2.0-only
"""Fast offline sanity tests for the Systemwide Efficacy Test Kit (does NOT run efficacy tests)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import unittest

KIT_DIR = Path(__file__).resolve().parent
REPO_ROOT = KIT_DIR.parents[1]
TOOLS_DIR = REPO_ROOT / "HearthAV" / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from audit_lab import ledger, schema  # noqa: E402

_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
_LOCKED_SEVEN = {"AM-07", "AM-11", "AM-50", "AM-53", "AM-56", "AM-65", "AM-72"}


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-IB", str(script), *args],
        cwd=os.fspath(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _mock_base_bundle(catalog: dict) -> dict:
    entries = []
    for m in catalog["metrics"]:
        is_am38 = m["id"] == "AM-38"
        entries.append({
            "id": m["id"],
            "domain_id": m["domain_id"],
            "oracle_id": "mock_static" if is_am38 else "unmeasured",
            "oracle_trust_boundary": m["oracle_trust_boundary"],
            "falsifier_h0": m["null_hypothesis"],
            "sample_size": 27 if is_am38 else 0,
            "value": 1.0 if is_am38 else 0.0,
            "ci_low": 1.0 if is_am38 else 0.0,
            "ci_high": 1.0 if is_am38 else 0.0,
            "epistemic_u": 0.0 if is_am38 else 1.0,
            "is_veto": bool(m["is_veto"]),
            "target_pass": is_am38,
            "veto_pass": True,
            "reproducibility_hash": "a" * 64,
        })
    return {
        "schema_version": 1,
        "bundle_id": "mock-s1-base",
        "tier": "S1",
        "reproducibility_hash": "b" * 64,
        "metrics": entries,
    }


class TestSystemwideEfficacyKitSanity(unittest.TestCase):
    """Verify scripts, configs, templates, merge fail-closed logic, and Markdown links."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = schema.load_catalog()
        cls.cat_map = {m["id"]: m for m in cls.catalog["metrics"]}

    def test_orchestrator_plan_and_dry_run_do_not_execute_or_pollute(self) -> None:
        results_dir = KIT_DIR / "results"
        ledger_dir = KIT_DIR / "ledger"
        before_results = sorted(p.name for p in results_dir.iterdir())
        before_ledger = sorted(p.name for p in ledger_dir.iterdir())
        self.assertIn(".gitkeep", before_results)
        self.assertIn(".gitkeep", before_ledger)

        runner_py = KIT_DIR / "run_systemwide_efficacy.py"
        plan = _run_py(runner_py, "--plan", "--json")
        self.assertEqual(plan.returncode, 0, plan.stderr)
        plan_obj = json.loads(plan.stdout)
        self.assertFalse(plan_obj["executed"])
        self.assertEqual(plan_obj["mode"], "plan")

        dry = _run_py(runner_py, "--dry-run", "--stage", "all", "--json")
        self.assertEqual(dry.returncode, 0, dry.stderr)
        dry_obj = json.loads(dry.stdout)
        self.assertFalse(dry_obj["executed"])
        self.assertEqual(dry_obj["mode"], "dry-run")
        self.assertEqual(len(dry_obj["stages"]), 11)
        bench = next(st for st in dry_obj["stages"] if st["id"] == "benchmarks")
        cmds = {c["name"]: c["argv"] for c in bench["commands"]}
        for name in ("rapid_process", "response_timing"):
            self.assertEqual(cmds[name][-1], "--run")

        self.assertEqual(sorted(p.name for p in results_dir.iterdir()), before_results)
        self.assertEqual(sorted(p.name for p in ledger_dir.iterdir()), before_ledger)

    def test_successful_help_screen_is_not_a_measurement(self) -> None:
        run = runpy.run_path(str(KIT_DIR / "run_systemwide_efficacy.py"))["_execute_command"]
        with tempfile.TemporaryDirectory() as directory:
            for name in ("rapid_process", "response_timing"):
                argv = [sys.executable, "-IB", str(REPO_ROOT / "benchmarks" / f"{name}.py")]
                result = run({"name": name, "argv": argv}, Path(directory), 15)
                self.assertEqual(result["returncode"], 0)
                self.assertFalse(result["ok"])
                self.assertIn("evidence_error", result)

    def test_timing_reports_require_measurements(self) -> None:
        parse = runpy.run_path(str(KIT_DIR / "run_systemwide_efficacy.py"))["_timing_result"]
        zero = {"trials": 10, "probed": 0}
        self.assertEqual(parse("rapid_process", json.dumps(zero)), zero)
        measured = {"trials": 10, "probed": 9, "probe_median_ms": 2.5}
        self.assertEqual(parse("rapid_process", json.dumps(measured)), measured)
        timing = {"verified": True, "elapsed_ms": {"response_to_completion": 71.3}}
        self.assertEqual(parse("response_timing", json.dumps(timing))["response_to_completion_ms"], 71.3)
        for name in ("rapid_process", "response_timing"):
            for bad in (None, {}, {"trials": 2, "probed": 3}, {"trials": 10, "probed": 9},
                        dict(timing, verified=False), dict(timing, elapsed_ms={"response_to_completion": True}),
                        dict(measured, probe_median_ms=-1), dict(measured, probe_median_ms=float("inf"))):
                with self.subTest(name=name, bad=bad), self.assertRaises(ValueError):
                    parse(name, json.dumps(bad))

    def test_hearthaudit_entry_help(self) -> None:
        proc = _run_py(KIT_DIR / "hearthaudit_entry.py", "--help")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("hearthaudit", proc.stdout.lower())

    def test_configs_strict_json_and_all_11_stages(self) -> None:
        cfg = schema.read_bounded_json(KIT_DIR / "config" / "run_config.example.json")
        manifest = schema.read_bounded_json(KIT_DIR / "config" / "stages_manifest.json")
        self.assertIsInstance(cfg, dict)
        self.assertEqual(cfg["enable_kvm"], False)
        self.assertEqual(cfg["enable_rust"], False)
        stage_ids = [s["id"] for s in manifest["stages"]]
        self.assertEqual(len(stage_ids), 11)
        self.assertEqual(len(set(stage_ids)), 11)

    def test_external_patch_template_matches_catalog_and_locks(self) -> None:
        patch_doc = schema.read_bounded_json(KIT_DIR / "templates" / "external_evidence_patch.template.json")
        entries = patch_doc["metrics"]
        self.assertEqual(len(entries), 43)
        seen_ids = set()
        for entry in entries:
            mid = entry["id"]
            seen_ids.add(mid)
            cat_m = self.cat_map[mid]
            self.assertEqual(entry["status"], "PENDING_EXECUTION")
            self.assertEqual(entry["domain_id"], cat_m["domain_id"])
            self.assertEqual(entry["is_veto"], bool(cat_m["is_veto"]))
            self.assertEqual(entry["falsifier_h0"], cat_m["null_hypothesis"])
            self.assertEqual(entry["oracle_trust_boundary"], cat_m["oracle_trust_boundary"])
            if mid in _LOCKED_SEVEN:
                self.assertIn("external_study_attestation", entry, mid)
        self.assertTrue(_LOCKED_SEVEN.issubset(seen_ids))

    def test_merge_external_evidence_fail_closed_and_happy_path(self) -> None:
        merger = KIT_DIR / "merge_external_evidence.py"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            base_path = root / "base.json"
            base_path.write_text(json.dumps(_mock_base_bundle(self.catalog)), encoding="utf-8")

            # 1. All PENDING_EXECUTION entries are safely skipped.
            pend_out = root / "merged_pend.json"
            res_p = _run_py(
                merger, "--base", str(base_path),
                "--external", str(KIT_DIR / "templates" / "external_evidence_patch.template.json"),
                "--out", str(pend_out), "--json",
            )
            self.assertEqual(res_p.returncode, 0, res_p.stderr)
            p_obj = json.loads(res_p.stdout)
            self.assertEqual(p_obj["applied_count"], 0)
            self.assertEqual(p_obj["skipped_pending_count"], 43)

            # 2. COMPLETED AM-50 without valid attestation must fail closed (exit 1).
            bad_patch = root / "bad_patch.json"
            am50 = self.cat_map["AM-50"]
            bad_patch.write_text(json.dumps({
                "metrics": [{
                    "status": "COMPLETED",
                    "id": "AM-50",
                    "domain_id": am50["domain_id"],
                    "oracle_id": "rapl_test",
                    "oracle_trust_boundary": am50["oracle_trust_boundary"],
                    "falsifier_h0": am50["null_hypothesis"],
                    "sample_size": 30,
                    "value": 0.1,
                    "ci_low": 0.05,
                    "ci_high": 0.15,
                    "epistemic_u": 0.1,
                    "is_veto": False,
                    "target_pass": True,
                    "veto_pass": True,
                    "reproducibility_hash": "c" * 64,
                }]
            }), encoding="utf-8")
            bad_out = root / "bad_out.json"
            res_bad = _run_py(merger, "--base", str(base_path), "--external", str(bad_patch), "--out", str(bad_out), "--json")
            self.assertEqual(res_bad.returncode, 1)
            self.assertFalse(bad_out.exists())

            # 3. COMPLETED AM-50 with valid attestation succeeds, recomputes AM-70, appends ledger & renders report.
            good_patch = root / "good_patch.json"
            good_entry = json.loads(bad_patch.read_text(encoding="utf-8"))["metrics"][0]
            good_entry["external_study_attestation"] = {
                "study_id": "p4-mock-study",
                "method": "P4_ABBA_RAPL",
                "completed_date": "2026-01-15",
                "reviewer": "indep-reviewer-1",
                "artifact_sha256": "d" * 64,
            }
            good_patch.write_text(json.dumps({"metrics": [good_entry]}), encoding="utf-8")
            good_out = root / "good_out.json"
            lpath = root / "sav.jsonl"
            elder_md = root / "elder.md"
            res_ok = _run_py(
                merger, "--base", str(base_path), "--external", str(good_patch),
                "--out", str(good_out), "--ledger", str(lpath), "--elder-report", str(elder_md), "--json",
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
            ok_obj = json.loads(res_ok.stdout)
            self.assertEqual(ok_obj["applied_external_metrics"], ["AM-50"])
            self.assertTrue(ledger.verify_ledger(lpath)["valid"])
            self.assertIn("HearthAV Safety Check Summary", elder_md.read_text(encoding="utf-8"))

    def test_rollout_template_matches_live_generator(self) -> None:
        live = _run_py(REPO_ROOT / "benchmarks" / "rollout.py", "--template")
        self.assertEqual(live.returncode, 0, live.stderr)
        expected = json.loads(live.stdout)
        actual = schema.read_bounded_json(KIT_DIR / "templates" / "rollout_evidence.template.json")
        self.assertEqual(actual, expected)

    def test_all_local_markdown_links_resolve(self) -> None:
        broken: list[tuple[str, str]] = []
        for md in sorted(KIT_DIR.rglob("*.md")):
            text = md.read_text(encoding="utf-8")
            for match in _LINK_RE.finditer(text):
                raw = match.group(1).split("#")[0].strip()
                if not raw or raw.startswith(("http://", "https://", "mailto:")):
                    continue
                target = (md.parent / raw).resolve()
                if not target.exists():
                    broken.append((md.relative_to(REPO_ROOT).as_posix(), raw))
        self.assertEqual(broken, [], f"Broken markdown links in kit: {broken}")


if __name__ == "__main__":
    unittest.main()
