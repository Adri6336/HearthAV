#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests for the zero-dependency scientific auditing toolkit & catalog."""
from __future__ import annotations

import copy
import math
import os
import random
import re
import sys
import unittest
from pathlib import Path

TOOLKIT_DIR = Path(__file__).resolve().parent
AUDIT_ROOT = TOOLKIT_DIR.parent
REPO_ROOT = AUDIT_ROOT.parent.parent
sys.path.insert(0, str(TOOLKIT_DIR))

import audit_schema  # noqa: E402
import audit_stats  # noqa: E402


class TestStatisticalMetrology(unittest.TestCase):
    """Validate exact finite-sample and decision-theoretic statistical primitives."""

    def test_clopper_pearson_zero_failures_exact(self) -> None:
        lo59, hi59 = audit_stats.clopper_pearson_ci(0, 59, alpha=0.05, one_sided=True)
        self.assertEqual(lo59, 0.0)
        self.assertAlmostEqual(hi59, 1.0 - 0.05 ** (1.0 / 59.0), places=9)
        self.assertLess(hi59, 0.05)

        lo299, hi299 = audit_stats.clopper_pearson_ci(0, 299, alpha=0.05, one_sided=True)
        self.assertEqual(lo299, 0.0)
        self.assertAlmostEqual(hi299, 1.0 - 0.05 ** (1.0 / 299.0), places=9)
        self.assertLess(hi299, 0.01)

    def test_clopper_pearson_symmetric_and_all_success(self) -> None:
        lo, hi = audit_stats.clopper_pearson_ci(50, 100, alpha=0.05)
        self.assertAlmostEqual(lo + hi, 1.0, places=9)
        self.assertAlmostEqual(lo, 0.398321, places=4)
        self.assertAlmostEqual(hi, 0.601679, places=4)

        lo_all, hi_all = audit_stats.clopper_pearson_ci(100, 100, alpha=0.05, one_sided=False)
        self.assertAlmostEqual(lo_all, 0.025 ** (1.0 / 100.0), places=9)
        self.assertEqual(hi_all, 1.0)

    def test_wilson_and_rule_of_three(self) -> None:
        lo, hi = audit_stats.wilson_ci(0, 100, alpha=0.05)
        self.assertEqual(lo, 0.0)
        self.assertGreater(hi, 0.03)
        self.assertLess(hi, 0.045)
        self.assertAlmostEqual(audit_stats.rule_of_three_upper(300, 0.05), -math.log(0.05) / 300, places=9)

    def test_sample_size_formulas(self) -> None:
        self.assertEqual(audit_stats.required_sample_size_zero_failures(0.05, 0.05), 59)
        self.assertEqual(audit_stats.required_sample_size_zero_failures(0.01, 0.05), 299)
        self.assertEqual(audit_stats.required_sample_size_zero_failures(0.001, 0.05), 2995)
        n_prop = audit_stats.required_sample_size_proportion(0.85, 0.95, alpha=0.05, power=0.80)
        self.assertGreater(n_prop, 50)
        self.assertLess(n_prop, 120)

    def test_base_rate_ppv_axelsson(self) -> None:
        ppv_balanced = audit_stats.base_rate_ppv(0.99, 0.001, 0.50)
        ppv_desktop = audit_stats.base_rate_ppv(0.99, 0.001, 1e-5)
        self.assertGreater(ppv_balanced, 0.998)
        self.assertLess(ppv_desktop, 0.01)

        fpr_cap = audit_stats.max_fpr_for_target_ppv(0.99, 1e-5, 0.50)
        self.assertAlmostEqual(audit_stats.base_rate_ppv(0.99, fpr_cap, 1e-5), 0.50, places=9)

        loss_good = audit_stats.expected_decision_utility(0.99, 1e-6, 1e-4, 1000.0, 1.0)
        loss_noop = audit_stats.expected_decision_utility(0.0, 0.0, 1e-4, 1000.0, 1.0)
        self.assertLess(loss_good, loss_noop)

    def test_ville_bound_valid_vs_broken(self) -> None:
        rng = random.Random(42)
        # Valid martingale E[X] = 1: Bernoulli(0.5) * 2
        good_paths = []
        for _ in range(1500):
            e = 1.0
            path = []
            for _ in range(40):
                e *= 2.0 if rng.random() < 0.5 else 0.0
                path.append(e)
            good_paths.append(path)
        res_good = audit_stats.verify_ville_bound(good_paths, threshold=20.0, alpha=0.05)
        self.assertTrue(res_good["point_passes"])

        # Broken process with E[X] = 1.25 > 1 violates Ville bound reliably.
        bad_paths = [[1.25 ** t for t in range(1, 30)] for _ in range(200)]
        res_bad = audit_stats.verify_ville_bound(bad_paths, threshold=20.0, alpha=0.05)
        self.assertFalse(res_bad["point_passes"])
        self.assertEqual(res_bad["empirical_alpha_hat"], 1.0)

    def test_calibration_and_subjective_logic(self) -> None:
        probs = [0.0, 1.0, 0.0, 1.0]
        labels = [0, 1, 0, 1]
        self.assertEqual(audit_stats.brier_score(probs, labels), 0.0)
        self.assertEqual(audit_stats.expected_calibration_error(probs, labels), 0.0)
        self.assertAlmostEqual(audit_stats.brier_score([0.5, 0.5], [0, 1]), 0.25, places=9)

        sl_conflict = audit_stats.subjective_logic_metrics(0.45, 0.45, 0.10, 0.5)
        self.assertAlmostEqual(sl_conflict["dissonance"], 0.90, places=9)
        self.assertAlmostEqual(sl_conflict["projected_probability"], 0.50, places=9)

        sl_vacuous = audit_stats.subjective_logic_metrics(0.0, 0.0, 1.0, 0.2)
        self.assertEqual(sl_vacuous["dissonance"], 0.0)
        self.assertAlmostEqual(sl_vacuous["projected_probability"], 0.2, places=9)

        with self.assertRaises(ValueError):
            audit_stats.subjective_logic_metrics(0.6, 0.6, 0.0, 0.5)

    def test_good_turing_and_chao1(self) -> None:
        # 3 singletons, 1 doubleton, 1 count=5 => N=10, f1=3, f2=1
        counts = {"a": 1, "b": 1, "c": 1, "d": 2, "e": 5}
        self.assertAlmostEqual(audit_stats.good_turing_unseen_prob(counts), 0.3, places=9)
        self.assertAlmostEqual(audit_stats.chao1_unseen_lower_bound(counts), 4.5, places=9)
        # Saturated: zero singletons
        sat = {"a": 10, "b": 12}
        self.assertEqual(audit_stats.good_turing_unseen_prob(sat), 0.0)
        self.assertEqual(audit_stats.chao1_unseen_lower_bound(sat), 0.0)

    def test_order_stat_and_pot_gpd(self) -> None:
        rng = random.Random(123)
        samples = [rng.expovariate(1.0) for _ in range(500)]
        oq = audit_stats.order_statistic_quantile_ci(samples, q=0.95, alpha=0.05)
        self.assertTrue(oq["upper_bounded"])
        self.assertLessEqual(oq["ci_low"], oq["estimate"])
        self.assertLessEqual(oq["estimate"], oq["ci_high"])

        gpd = audit_stats.pot_gpd_tail_quantile(samples, 0.90, 0.999)
        # Theoretical Exp(1) 99.9th quantile = ln(1000) ≈ 6.9078
        self.assertEqual(gpd["degenerate"], 0.0)
        self.assertGreater(gpd["estimated_value"], 4.0)
        self.assertLess(gpd["estimated_value"], 12.0)

    def test_mcnemar_and_kappa(self) -> None:
        self.assertAlmostEqual(audit_stats.mcnemar_exact_pvalue(6, 0), 0.03125, places=9)
        self.assertEqual(audit_stats.mcnemar_exact_pvalue(5, 5), 1.0)
        self.assertAlmostEqual(audit_stats.cohens_kappa([[20, 0], [0, 30]]), 1.0, places=9)
        self.assertAlmostEqual(audit_stats.cohens_kappa([[10, 10], [10, 10]]), 0.0, places=9)

    def test_non_compensatory_veto_overrides_perfect_average(self) -> None:
        items = [
            {
                "id": f"AM-{i:02d}",
                "domain_id": f"D{((i - 1) // 6) + 1}",
                "direction": "higher_is_better",
                "is_veto": i == 1,
                "value": 0.0 if i == 1 else 1.0,
                "ci_low": 0.0 if i == 1 else 1.0,
                "ci_high": 0.0 if i == 1 else 1.0,
                "epistemic_u": 0.0,
                "target_pass": i != 1,
                "veto_pass": i != 1,
            }
            for i in range(1, 73)
        ]
        res = audit_stats.non_compensatory_aggregate(items)
        self.assertEqual(res["verdict"], "FALSIFIED")
        self.assertEqual(res["veto_failures"], ["AM-01"])
        self.assertAlmostEqual(audit_stats.anti_goodhart_divergence(1.0, 0.82), 0.18, places=9)

    def test_epistemic_inconclusive_verdict(self) -> None:
        items = [
            {
                "id": "AM-01",
                "domain_id": "D1",
                "direction": "lower_is_better",
                "is_veto": True,
                "value": 0.0,
                "ci_low": 0.0,
                "ci_high": 0.0,
                "epistemic_u": 1.0,
                "target_pass": False,
                "veto_pass": True,
            }
        ]
        res = audit_stats.non_compensatory_aggregate(items)
        self.assertEqual(res["verdict"], "EPISTEMICALLY_INCONCLUSIVE")


class TestCatalogSchemaAndLiveAudit(unittest.TestCase):
    """Validate 72-metric catalog, axiom enforcement, static baseline & markdown links."""

    def test_catalog_structural_integrity(self) -> None:
        catalog = audit_schema.load_catalog()
        errors = audit_schema.validate_catalog(catalog)
        self.assertEqual(errors, [], f"Catalog validation errors: {errors}")

    def test_evidence_bundle_rejects_bad_axioms(self) -> None:
        catalog = audit_schema.load_catalog()
        bad_bundle = {
            "bundle_id": "bad-test",
            "reproducibility_hash": "abc123",
            "metrics": [
                {
                    "id": "AM-01",
                    "domain_id": "D1",
                    "oracle_id": "self",
                    "oracle_trust_boundary": "same_process_self_report",
                    "falsifier_h0": "H0: drops >= 1%",
                    "sample_size": 10,
                    "value": 0.5,
                    "ci_low": 0.6,  # Invalid CI ordering!
                    "ci_high": 0.4,
                    "epistemic_u": 0.0,  # Self-report cannot claim u < 0.50!
                    "is_veto": True,
                    "target_pass": False,
                    "veto_pass": False,
                    "reproducibility_hash": "abc123",
                }
            ],
        }
        errs = audit_schema.validate_evidence_bundle(bad_bundle, catalog)
        self.assertTrue(any("CI ordering" in e for e in errs))
        self.assertTrue(any("same_process_self_report" in e for e in errs))

    def test_live_hearthav_static_audit(self) -> None:
        catalog = audit_schema.load_catalog()
        bundle = audit_schema.run_hearthav_static_audit(REPO_ROOT)
        errs = audit_schema.validate_evidence_bundle(bundle, catalog)
        self.assertEqual(errs, [], f"Live static audit bundle invalid: {errs}")
        # Static-only audit MUST be epistemically inconclusive (never falsely VERIFIED).
        self.assertEqual(bundle["summary"]["verdict"], "EPISTEMICALLY_INCONCLUSIVE")
        self.assertEqual(bundle["summary"]["veto_failures"], [])
        self.assertEqual(len(bundle["metrics"]), 72)

    def test_markdown_links_inside_auditing_methods(self) -> None:
        link_re = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
        broken: list[tuple[str, str]] = []
        checked = 0
        for md in sorted(AUDIT_ROOT.glob("*.md")):
            text = md.read_text(encoding="utf-8")
            for match in link_re.finditer(text):
                target = match.group(1).split("#")[0].strip()
                if not target or target.startswith(("http://", "https://", "mailto:")):
                    continue
                checked += 1
                resolved = Path(os.path.normpath(md.parent / target))
                if not resolved.exists():
                    broken.append((md.name, target))
        self.assertGreater(checked, 40)
        self.assertEqual(broken, [], f"Broken markdown links: {broken}")

    def test_catalog_and_markdown_exact_parity(self) -> None:
        catalog = copy.deepcopy(audit_schema.load_catalog())
        md_text = (AUDIT_ROOT / "CORE_METRICS_CATALOG.md").read_text(encoding="utf-8")
        for m in catalog["metrics"]:
            self.assertIn(f"### `{m['id']}` · `{m['symbol']}`", md_text)

    def test_audit_lab_catalog_exact_parity(self) -> None:
        import json

        ref_path = AUDIT_ROOT / "metrics_catalog.json"
        prod_path = REPO_ROOT / "HearthAV" / "tools" / "audit_lab" / "catalog.json"
        ref_data = json.loads(ref_path.read_text(encoding="utf-8"))
        prod_data = json.loads(prod_path.read_text(encoding="utf-8"))
        self.assertEqual(prod_data, ref_data, "HearthAV/tools/audit_lab/catalog.json drifted from metrics_catalog.json")


if __name__ == "__main__":
    unittest.main()
