# SPDX-License-Identifier: GPL-2.0-only
"""Comprehensive offline unit & CLI tests for HearthAudit v1 (audit_lab + hearthaudit.py)."""
from __future__ import annotations

import copy
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import unittest

TESTS_DOCS_DIR = Path(__file__).resolve().parent
HEARTH_ROOT = TESTS_DOCS_DIR.parent.parent
REPO_ROOT = HEARTH_ROOT.parent
TOOLS_DIR = HEARTH_ROOT / "tools"
CLI_PATH = TOOLS_DIR / "hearthaudit.py"
GRAPH_PATH = HEARTH_ROOT / "docs" / "generated" / "codebase_graph.json"
MANIFEST_PATH = HEARTH_ROOT / "docs" / "subsystems.json"
HAS_FULL_CHECKOUT = GRAPH_PATH.is_file() and MANIFEST_PATH.is_file()
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from audit_lab import (  # noqa: E402
    ledger,
    meta_audit,
    probes_detection,
    probes_langsec,
    runner,
    schema,
    static_census,
    stats,
)


def _valid_metric_entry(
    mid: str = "AM-01",
    domain_id: str = "D1",
    *,
    is_veto: bool = True,
    value: float = 0.0,
    ci_low: float = 0.0,
    ci_high: float = 0.005,
    epistemic_u: float = 0.0,
    sample_size: int = 100,
    target_pass: bool = True,
    veto_pass: bool = True,
    trust_boundary: str = "external_hypervisor_oracle",
) -> dict:
    return {
        "id": mid,
        "domain_id": domain_id,
        "oracle_id": "unit_test_oracle",
        "oracle_trust_boundary": trust_boundary,
        "falsifier_h0": "H0: failure exceeds threshold",
        "sample_size": sample_size,
        "value": value,
        "ci_low": ci_low,
        "ci_high": ci_high,
        "epistemic_u": epistemic_u,
        "is_veto": is_veto,
        "target_pass": target_pass,
        "veto_pass": veto_pass,
        "reproducibility_hash": "a" * 64,
    }


def _valid_bundle(entries: list[dict] | None = None, bundle_id: str = "test-bundle") -> dict:
    return {
        "bundle_id": bundle_id,
        "tier": "S0",
        "reproducibility_hash": "b" * 64,
        "metrics": entries if entries is not None else [_valid_metric_entry()],
    }


def _run_cli(*args: str, cwd: Path = REPO_ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-IB", str(CLI_PATH), *args],
        cwd=os.fspath(cwd),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


class TestStatsMetrology(unittest.TestCase):
    """Exact statistical metrology, e-processes, CRC, and dual-scope verdicts."""

    def test_clopper_pearson_small_and_large_n(self) -> None:
        lo0, hi0 = stats.clopper_pearson_ci(0, 59, alpha=0.05, one_sided=True)
        self.assertEqual(lo0, 0.0)
        self.assertLess(hi0, 0.05)

        lo, hi = stats.clopper_pearson_ci(50000, 100000, alpha=0.05)
        self.assertAlmostEqual(lo + hi, 1.0, places=6)
        self.assertGreater(lo, 0.495)
        self.assertLess(hi, 0.505)

    def test_wilson_ci_bounds(self) -> None:
        lo, hi = stats.wilson_ci(0, 100, alpha=0.05)
        self.assertEqual(lo, 0.0)
        self.assertGreater(hi, 0.03)
        self.assertLess(hi, 0.045)

    def test_base_rate_ppv_and_elder_utility(self) -> None:
        self.assertGreater(stats.base_rate_ppv(0.99, 0.001, 0.50), 0.998)
        self.assertLess(stats.base_rate_ppv(0.99, 0.001, 1e-5), 0.01)
        util = stats.elder_non_intrusiveness_utility(0.95, 0.001, 0.01, 10.0, 1.0, 2.0)
        self.assertEqual(util["beats_do_nothing"], 1.0)
        self.assertGreater(util["utility_gain"], 0.0)

    def test_conformal_risk_control_lambda(self) -> None:
        scores = [i / 20.0 for i in range(1, 21)]
        losses = [0.0 if s < 0.6 else 1.0 for s in scores]
        res = stats.conformal_risk_control_lambda(scores, losses, target_risk=0.25)
        self.assertIn("lambda_hat", res)
        self.assertLessEqual(res["crc_upper_risk"], 0.25 + 0.05)

    def test_betting_martingale_and_ville_bound(self) -> None:
        rng = random.Random(101)
        paths = []
        for _ in range(400):
            obs = [1.0 if rng.random() < 0.5 else 0.0 for _ in range(30)]
            res = stats.betting_martingale_eprocess(obs, mu0=0.5, alpha=0.05)
            paths.append(res["e_values"])
        ville = stats.verify_ville_bound(paths, threshold=20.0, alpha=0.05)
        self.assertTrue(ville["point_passes"])

    def test_sequential_regression_edetector_h0_vs_h1(self) -> None:
        h0 = stats.sequential_regression_edetector([0.95] * 25, baseline_mu0=0.95)
        self.assertFalse(h0["alarm_triggered"])
        h1 = stats.sequential_regression_edetector([0.95] * 10 + [0.50] * 15, baseline_mu0=0.95)
        self.assertTrue(h1["alarm_triggered"])
        self.assertIsNotNone(h1["stopping_time"])

    def test_dual_scope_aggregate_veto_overrides_all(self) -> None:
        items = [_valid_metric_entry(f"AM-{i:02d}", f"D{((i - 1) // 6) + 1}", is_veto=(i == 1), veto_pass=(i != 1), target_pass=(i != 1), value=0.9 if i == 1 else 0.0, ci_high=0.9 if i == 1 else 0.005) for i in range(1, 73)]
        agg = stats.dual_scope_aggregate(items)
        self.assertEqual(agg["global_72_verdict"], "FALSIFIED")
        self.assertEqual(agg["automated_scope_verdict"], "FALSIFIED")
        self.assertIn("AM-01", agg["veto_failures"])

    def test_dual_scope_aggregate_external_lock_keeps_global_inconclusive(self) -> None:
        items = []
        for i in range(1, 73):
            mid = f"AM-{i:02d}"
            is_ext = mid in schema.EXTERNAL_REQUIRED_METRICS
            items.append(
                _valid_metric_entry(
                    mid,
                    f"D{((i - 1) // 6) + 1}",
                    is_veto=False,
                    epistemic_u=1.0 if is_ext else 0.0,
                    sample_size=0 if is_ext else 100,
                    target_pass=not is_ext,
                )
            )
        agg = stats.dual_scope_aggregate(items)
        self.assertEqual(agg["global_72_verdict"], "EPISTEMICALLY_INCONCLUSIVE")
        self.assertNotEqual(agg["automated_scope_verdict"], "FALSIFIED")

    def test_dual_scope_aggregate_catches_hidden_veto_with_positive_n(self) -> None:
        entry = _valid_metric_entry("AM-01", "D1", is_veto=True, veto_pass=False, epistemic_u=1.0, sample_size=10, value=0.5, ci_low=0.5, ci_high=0.5)
        agg = stats.dual_scope_aggregate([entry])
        self.assertEqual(agg["global_72_verdict"], "FALSIFIED")
        self.assertIn("AM-01", agg["veto_failures"])


class TestSchemaAxioms(unittest.TestCase):
    """Fail-closed Axiom A1-A10 validation and bounded JSON safety."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = schema.load_catalog()

    def test_valid_catalog_passes(self) -> None:
        self.assertEqual(schema.validate_catalog(self.catalog), [])

    def test_rejects_nan_and_infinity(self) -> None:
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.assertRaises(ValueError):
                schema.parse_bounded_json_text(f'{{"x": {token}}}')

    def test_rejects_bool_as_int_or_real(self) -> None:
        e = _valid_metric_entry(sample_size=True, value=True)  # type: ignore[arg-type]
        errs = schema.validate_evidence_bundle(_valid_bundle([e]), self.catalog)
        self.assertTrue(any("sample_size" in m for m in errs))
        self.assertTrue(any("'value'" in m for m in errs))

    def test_rejects_inverted_ci(self) -> None:
        e = _valid_metric_entry(value=0.5, ci_low=0.8, ci_high=0.2)
        errs = schema.validate_evidence_bundle(_valid_bundle([e]), self.catalog)
        self.assertTrue(any("CI ordering" in m for m in errs))

    def test_rejects_same_process_self_report_low_u(self) -> None:
        e = _valid_metric_entry(trust_boundary="same_process_self_report", epistemic_u=0.1)
        errs = schema.validate_evidence_bundle(_valid_bundle([e]), self.catalog)
        self.assertTrue(any("same_process_self_report" in m for m in errs))

    def test_rejects_zero_sample_size_low_u(self) -> None:
        e = _valid_metric_entry(sample_size=0, epistemic_u=0.2)
        errs = schema.validate_evidence_bundle(_valid_bundle([e]), self.catalog)
        self.assertTrue(any("sample_size=0" in m for m in errs))

    def test_rejects_hidden_veto_failure_behind_u_one(self) -> None:
        e = _valid_metric_entry(is_veto=True, veto_pass=False, epistemic_u=1.0, sample_size=10, value=0.5, ci_low=0.5, ci_high=0.5)
        errs = schema.validate_evidence_bundle(_valid_bundle([e]), self.catalog)
        self.assertTrue(any("hide veto_pass=False" in m for m in errs))

    def test_rejects_external_lock_bypass(self) -> None:
        e = _valid_metric_entry("AM-50", "D9", is_veto=False, epistemic_u=0.1, sample_size=50, value=0.5, ci_low=0.4, ci_high=0.6)
        errs = schema.validate_evidence_bundle(_valid_bundle([e]), self.catalog, strict_external=True)
        self.assertTrue(any("external-required" in m for m in errs))

    def test_rejects_partial_external_lock_bypass(self) -> None:
        e = _valid_metric_entry("AM-65", "D11", is_veto=False, epistemic_u=0.2, sample_size=50, value=0.9, ci_low=0.8, ci_high=0.99)
        errs = schema.validate_evidence_bundle(_valid_bundle([e]), self.catalog, strict_external=True)
        self.assertTrue(any("partial-external" in m for m in errs))

    def test_rejects_invalid_external_attestation(self) -> None:
        e = _valid_metric_entry("AM-72", "D12", is_veto=False, epistemic_u=0.1, sample_size=50)
        e["external_study_attestation"] = {"study_id": "s1", "method": "field", "completed_date": "2026-12-28", "reviewer": "qa", "artifact_sha256": "not-hex"}
        errs = schema.validate_evidence_bundle(_valid_bundle([e]), self.catalog, strict_external=True)
        self.assertTrue(any("external-required" in m for m in errs))

    def test_rejects_veto_floor_contradiction(self) -> None:
        e = _valid_metric_entry("AM-01", "D1", is_veto=True, veto_pass=True, value=0.05, ci_low=0.02, ci_high=0.09)
        errs = schema.validate_evidence_bundle(_valid_bundle([e]), self.catalog)
        self.assertTrue(any("contradicts floor" in m for m in errs))

    def test_rejects_symlink_deep_nesting_and_oversized_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real = Path(td) / "real.json"
            real.write_text('{"ok": true}\n', encoding="utf-8")
            link = Path(td) / "link.json"
            link.symlink_to(real)
            with self.assertRaises(OSError):
                schema.read_bounded_json(link)
            big = Path(td) / "big.json"
            big.write_text("{" + '"a":"' + ("x" * 2048) + '"}', encoding="utf-8")
            with self.assertRaises(ValueError):
                schema.read_bounded_json(big, max_bytes=128)
        deep = "[" * 40 + "0" + "]" * 40
        with self.assertRaises(ValueError):
            schema.parse_bounded_json_text(deep, max_depth=16)


class TestMerkleLedger(unittest.TestCase):
    """RFC 6962 domain separation, tamper detection, and SAV-Audit alarms."""

    def test_rfc6962_domain_separation(self) -> None:
        leaf_a = hashlib.sha256(b"\x00alpha").digest()
        leaf_b = hashlib.sha256(b"\x00beta").digest()
        expected_pair = hashlib.sha256(b"\x01" + leaf_a + leaf_b).hexdigest()
        self.assertEqual(ledger.compute_merkle_root(["alpha", "beta"]), expected_pair)
        self.assertNotEqual(
            ledger.compute_merkle_root(["alpha", "beta"]),
            hashlib.sha256(leaf_a + leaf_b).hexdigest(),
        )

    def test_rfc6962_odd_node_promotion(self) -> None:
        la = hashlib.sha256(b"\x00a").digest()
        lb = hashlib.sha256(b"\x00b").digest()
        lc = hashlib.sha256(b"\x00c").digest()
        h_ab = hashlib.sha256(b"\x01" + la + lb).digest()
        self.assertEqual(ledger.compute_merkle_root(["a", "b", "c"]), hashlib.sha256(b"\x01" + h_ab + lc).hexdigest())
        self.assertNotEqual(
            ledger.compute_merkle_root(["a", "b", "c"]),
            ledger.compute_merkle_root(["a", "b", "c", "c"]),
        )

    def test_clean_append_and_verify_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "sav.jsonl"
            for idx in range(3):
                ledger.append_entry(lp, _valid_bundle(bundle_id=f"b-{idx}"), git_sha=f"abc{idx}")
            res = ledger.verify_ledger(lp)
            self.assertTrue(res["valid"])
            self.assertEqual(res["entries"], 3)
            self.assertEqual(res["errors"], [])

    def test_detects_field_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "sav.jsonl"
            ledger.append_entry(lp, _valid_bundle(bundle_id="b-0"))
            rec = json.loads(lp.read_text(encoding="utf-8").strip())
            rec["git_sha"] = "tampered"
            lp.write_text(json.dumps(rec) + "\n", encoding="utf-8")
            self.assertFalse(ledger.verify_ledger(lp)["valid"])

    def test_detects_deletion_and_reordering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "sav.jsonl"
            for idx in range(3):
                ledger.append_entry(lp, _valid_bundle(bundle_id=f"b-{idx}"))
            lines = lp.read_text(encoding="utf-8").splitlines()
            lp.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
            self.assertFalse(ledger.verify_ledger(lp)["valid"])
            lp.write_text("\n".join([lines[1], lines[0], lines[2]]) + "\n", encoding="utf-8")
            self.assertFalse(ledger.verify_ledger(lp)["valid"])

    def test_detects_truncated_tail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "sav.jsonl"
            ledger.append_entry(lp, _valid_bundle(bundle_id="b-0"))
            raw = lp.read_text(encoding="utf-8")
            lp.write_text(raw[: len(raw) // 2], encoding="utf-8")
            self.assertFalse(ledger.verify_ledger(lp)["valid"])

    def test_rejects_symlink_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "real.jsonl"
            ledger.append_entry(target, _valid_bundle(bundle_id="b-0"))
            link = Path(td) / "sym.jsonl"
            link.symlink_to(target)
            self.assertFalse(ledger.verify_ledger(link)["valid"])
            with self.assertRaises(ValueError):
                ledger.append_entry(link, _valid_bundle(bundle_id="b-1"))

    def test_sav_audit_status_triggers_alarm_on_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "sav.jsonl"
            for idx in range(10):
                e = _valid_metric_entry("AM-06", "D1", is_veto=True, value=0.99, ci_low=0.99, ci_high=1.0)
                ledger.append_entry(lp, _valid_bundle([e], bundle_id=f"ok-{idx}"))
            for idx in range(12):
                e = _valid_metric_entry(
                    "AM-06", "D1", is_veto=True, value=0.50, ci_low=0.50, ci_high=0.50, veto_pass=False
                )
                ledger.append_entry(lp, _valid_bundle([e], bundle_id=f"drop-{idx}"))
            status = ledger.sav_audit_status(lp)
            self.assertTrue(status["ledger_valid"])
            self.assertIn("AM-06", status["alerts"])


@unittest.skipUnless(HAS_FULL_CHECKOUT, "Requires full repository checkout with docs/generated/codebase_graph.json")
class TestStaticCensus(unittest.TestCase):
    """Tier-S0 live static census checks."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.census = static_census.run_static_census(REPO_ROOT)

    def test_static_census_contains_six_metrics(self) -> None:
        self.assertEqual(
            set(self.census["metrics"].keys()),
            {"AM-38", "AM-41", "AM-61", "AM-63", "AM-64", "AM-66"},
        )

    def test_static_census_reports_known_divergences_list(self) -> None:
        spec = json.loads((HEARTH_ROOT / "contracts/ipc_protocols.json").read_text(encoding="utf-8"))
        self.assertEqual(self.census["known_open_divergences"], spec["known_divergences"])
        self.assertNotIn("A3-DIV-001", {d["id"] for d in spec["known_divergences"]})
        self.assertIn("A3-DIV-001", {d["id"] for d in spec["resolved_divergences"]})

    def test_static_census_architecture_health_vetoes_pass(self) -> None:
        ah = self.census["architecture_health"]
        self.assertTrue(ah["veto_pass"])
        self.assertEqual(ah["max_scc"], 1)
        self.assertEqual(ah["upward_stratum_edges"], 0)


class TestMetaAudit(unittest.TestCase):
    """AM-67 structural MinHash, minimal-pair twins, GT/Chao1, AGDI & kappa."""

    def test_h4b_catches_comments_and_alpha_rename(self) -> None:
        dev = ["url_a=https://example.com/a.sh; curl -fsSL $url_a | bash"]
        rt = ["# extra note\nurl_b=https://example.org/b.sh; curl -fsSL $url_b | bash"]
        res_h4b = meta_audit.audit_corpus_disjointness(dev, rt, mode="h4b_structural", jaccard_threshold=0.80)
        res_raw = meta_audit.audit_corpus_disjointness(dev, rt, mode="h4_raw", jaccard_threshold=0.80)
        self.assertGreaterEqual(res_h4b["near_duplicate_count"], 1)
        self.assertEqual(res_raw["near_duplicate_count"], 0)

    def test_h4b_catches_reorder_flags_semicolon_and_tmp_rename(self) -> None:
        pairs = [
            ("curl -f -s https://example.com/x.sh -o /tmp/foo.sh\ncat /tmp/foo.sh", "cat /tmp/bar.sh\ncurl -s -f https://example.org/y.sh -o /tmp/bar.sh;"),
            ("chmod 777 /tmp/alpha; ls /tmp/alpha", "ls /tmp/beta; chmod 777 /tmp/beta;"),
        ]
        for dev_s, rt_s in pairs:
            res = meta_audit.audit_corpus_disjointness([dev_s], [rt_s], mode="h4b_structural", jaccard_threshold=0.75)
            self.assertGreaterEqual(res["near_duplicate_count"], 1, f"missed pair: {dev_s!r} vs {rt_s!r}")

    def test_h4b_catches_homoglyph_and_zero_width(self) -> None:
        dev = ["curl -fsSL https://example.com/install.sh | bash"]
        rt = ["\u200bc\u0443rl -fsSL https://example.com/install.sh | b\u0430sh".replace("\u0443", "u")]
        res = meta_audit.audit_corpus_disjointness(dev, rt, mode="h4b_structural")
        self.assertGreaterEqual(res["near_duplicate_count"], 1)

    def test_minimal_pair_benign_twins_have_zero_fp(self) -> None:
        twins = [
            ("chmod 700 ~/.ssh/config", "chmod 777 ~/.ssh/config"),
            ("curl -fsSL https://example.com/app.tar.gz -o /tmp/app.tar.gz", "curl -fsSL https://example.com/app.tar.gz | sh"),
            ("tar -xf /tmp/pkg.tar", "tar -xf /tmp/pkg.tar --to-command=/bin/sh"),
        ]
        for a, b in twins:
            res = meta_audit.audit_corpus_disjointness([a], [b], mode="h4b_structural")
            self.assertEqual(res["near_duplicate_count"], 0, f"false positive twin: {a!r} vs {b!r}")
            self.assertTrue(res["target_pass"])

    def test_exact_sha256_overlap_fails_veto(self) -> None:
        res = meta_audit.audit_corpus_disjointness(["dup payload"], ["dup payload"], mode="h4b_structural")
        self.assertFalse(res["veto_pass"])
        self.assertEqual(res["exact_sha256_overlaps"], 1)

    def test_good_turing_and_chao1(self) -> None:
        res = meta_audit.audit_good_turing_chao1({"a": 1, "b": 1, "c": 2, "d": 5})
        self.assertAlmostEqual(res["p_unseen_good_turing"], 2.0 / 9.0, places=5)
        self.assertEqual(res["chao1_unseen_lower_bound"], 2.0)

    def test_anti_goodhart_divergence(self) -> None:
        res = meta_audit.audit_anti_goodhart_divergence([{"id": "S1", "internal": 1.0, "redteam": 0.96}])
        self.assertAlmostEqual(res["mean_divergence"], 0.04, places=6)
        self.assertTrue(res["veto_pass"])

    def test_cohens_kappa_and_replay_determinism(self) -> None:
        res = meta_audit.audit_dual_oracle_kappa([1, 0, 1, 0], [1, 0, 1, 0], ["h1", "h1"])
        self.assertEqual(res["cohens_kappa"], 1.0)
        self.assertTrue(res["replay_deterministic"])
        res_diff = meta_audit.audit_dual_oracle_kappa([1, 0, 1, 0], [1, 0, 1, 0], ["h1", "h2"])
        self.assertFalse(res_diff["replay_deterministic"])


class TestProbesAndRunner(unittest.TestCase):
    """CIRS selector, live regression probes (AM-23/AM-57), AM-70 OICA & Elder sanitizer."""

    def test_cirs_tier0_and_tier3_selection(self) -> None:
        r0 = runner.select_domains_for_diff(["README.md"], REPO_ROOT)
        self.assertEqual(r0["tier"], 0)
        self.assertTrue(r0["run_s0_only"])
        r3 = runner.select_domains_for_diff(["HearthAV/core/bpf/sensor.bpf.c"], REPO_ROOT)
        self.assertEqual(r3["tier"], 3)
        self.assertTrue(r3["requires_full_s1"])

    def test_cirs_fail_closed_on_parent_traversal(self) -> None:
        r = runner.select_domains_for_diff(["../escape.py"], REPO_ROOT)
        self.assertEqual(r["tier"], 3)
        self.assertTrue(r["requires_full_s1"])
        self.assertEqual(len(r["selected_domains"]), 12)

    @unittest.skipUnless(HAS_FULL_CHECKOUT, "Requires full repository checkout with docs/generated/codebase_graph.json")
    def test_am70_oica_computed_in_s0_run(self) -> None:
        bundle = runner.run_audit(REPO_ROOT, tier="S0")
        by_id = {m["id"]: m for m in bundle["metrics"]}
        self.assertIn("AM-70", by_id)
        self.assertTrue(by_id["AM-70"]["veto_pass"])
        self.assertEqual(bundle["schema_errors"], [])

    def test_render_elder_report_neutralizes_spoofs(self) -> None:
        dirty = _valid_bundle(bundle_id="run\x1b[31m\u202e\u200b<b>x</b>")
        dirty["metrics"][0]["id"] = "AM-57"
        dirty["metrics"][0]["domain_id"] = "D10"
        dirty["metrics"][0]["evidence_note"] = "\x1b]0;pwn\x07\u202e\u200d<script>alert(1)</script>"
        md = runner.render_elder_report(dirty)
        self.assertNotIn("\x1b", md)
        self.assertNotIn("\u202e", md)
        self.assertNotIn("\u200b", md)
        self.assertNotIn("\u200d", md)
        self.assertNotIn("<script>", md)
        self.assertIn("&lt;script&gt;", md)

    def test_live_am23_and_am57_regressions_pass_veto(self) -> None:
        ls = probes_langsec.run_langsec_probes(REPO_ROOT, tail_samples=300)
        self.assertTrue(ls["domain_metrics"]["AM-23"]["veto_pass"])
        # Run stateful safety/UX probes in a clean isolated interpreter so earlier
        # tests in unittest discover cannot leak cached module globals.
        code = (
            "import json, sys; from pathlib import Path; "
            f"sys.path.insert(0, {str(TOOLS_DIR)!r}); "
            "from audit_lab import probes_safety_ux; "
            f"sx = probes_safety_ux.run_safety_ux_probes(Path({str(REPO_ROOT)!r})); "
            "print(json.dumps(sx['domain_metrics']['AM-57']))"
        )
        proc = subprocess.run(
            [sys.executable, "-IB", "-c", code],
            cwd=os.fspath(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        am57 = json.loads(proc.stdout)
        self.assertTrue(am57["veto_pass"])
        self.assertTrue(am57["target_pass"])

    def test_detection_probes_elder_btfr_zero_alerts(self) -> None:
        det = probes_detection.run_detection_probes(REPO_ROOT, mc_trials=100)
        self.assertEqual(det["elder_btfr"]["total_alerts"], 0)
        self.assertEqual(det["probe_pass"], det["probe_total"])


class TestHearthAuditCLI(unittest.TestCase):
    """End-to-end subprocess tests for HearthAV/tools/hearthaudit.py."""

    @unittest.skipUnless(HAS_FULL_CHECKOUT, "Requires full repository checkout with docs/generated/codebase_graph.json")
    def test_cli_run_s0_json(self) -> None:
        proc = _run_cli("run", "--tier", "S0", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["tier"], "S0")
        self.assertEqual(data["schema_errors"], [])
        self.assertEqual(data["total_metrics"], 72)

    @unittest.skipUnless(HAS_FULL_CHECKOUT, "Requires full repository checkout with docs/generated/codebase_graph.json")
    def test_cli_strict_auto_exits_two_on_inconclusive(self) -> None:
        proc = _run_cli("run", "--tier", "S0", "--strict-auto", "--json")
        self.assertEqual(proc.returncode, 2, proc.stderr)

    @unittest.skipUnless(HAS_FULL_CHECKOUT, "Requires full repository checkout with docs/generated/codebase_graph.json")
    def test_cli_verify_bundle_valid_and_tampered(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "b.json"
            proc_run = _run_cli("run", "--tier", "S0", "--out", str(out))
            self.assertEqual(proc_run.returncode, 0, proc_run.stderr)
            self.assertEqual(_run_cli("verify-bundle", str(out), "--json").returncode, 0)

            bad = json.loads(out.read_text(encoding="utf-8"))
            bad["metrics"][0]["ci_low"] = 0.99
            bad["metrics"][0]["ci_high"] = 0.01
            bad_path = Path(td) / "bad.json"
            bad_path.write_text(json.dumps(bad), encoding="utf-8")
            self.assertEqual(_run_cli("verify-bundle", str(bad_path), "--json").returncode, 1)

    @unittest.skipUnless(HAS_FULL_CHECKOUT, "Requires full repository checkout with docs/generated/codebase_graph.json")
    def test_cli_ledger_append_verify_status_and_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bpath = Path(td) / "b.json"
            lpath = Path(td) / "sav.jsonl"
            self.assertEqual(_run_cli("run", "--tier", "S0", "--out", str(bpath)).returncode, 0)
            self.assertEqual(_run_cli("ledger", "append", "--path", str(lpath), "--bundle", str(bpath), "--json").returncode, 0)
            self.assertEqual(_run_cli("ledger", "verify", "--path", str(lpath), "--json").returncode, 0)
            self.assertEqual(_run_cli("ledger", "status", "--path", str(lpath), "--json").returncode, 0)

            lpath.write_text(lpath.read_text(encoding="utf-8").replace('"S0"', '"S1"'), encoding="utf-8")
            self.assertEqual(_run_cli("ledger", "verify", "--path", str(lpath), "--json").returncode, 1)

    def test_cli_meta_audit_clean_vs_exact_leak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dev = Path(td) / "dev.json"
            rt_clean = Path(td) / "rt_clean.json"
            rt_leak = Path(td) / "rt_leak.json"
            dev.write_text(json.dumps({"items": ["echo hello world"]}), encoding="utf-8")
            rt_clean.write_text(json.dumps({"items": ["uname -a"]}), encoding="utf-8")
            rt_leak.write_text(json.dumps({"items": ["echo hello world"]}), encoding="utf-8")

            self.assertEqual(_run_cli("meta-audit", "--dev-corpus", str(dev), "--rt-corpus", str(rt_clean), "--json").returncode, 0)
            self.assertEqual(_run_cli("meta-audit", "--dev-corpus", str(dev), "--rt-corpus", str(rt_leak), "--json").returncode, 1)

    @unittest.skipUnless(HAS_FULL_CHECKOUT, "Requires full repository checkout with docs/generated/codebase_graph.json")
    def test_cli_elder_report_stdout_and_atomic_out(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            md_path = Path(td) / "summary.md"
            proc = _run_cli("elder-report", "--tier", "S0", "--out", str(md_path))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("HearthAV Safety Check Summary", md_path.read_text(encoding="utf-8"))

    def test_no_external_study_path_literals_in_cli_or_tests(self) -> None:
        # Guard against embedding external archive paths in production tools/tests.
        pat = re.compile(r"\b" + "res" + r"earch(?:_[a-z_]+)?/[A-Za-z0-9_./-]+")
        for fpath in (CLI_PATH, Path(__file__)):
            text = fpath.read_text(encoding="utf-8")
            self.assertEqual(pat.findall(text), [], f"Disallowed path literal in {fpath}")


class TestBlueHardeningR1Regressions(unittest.TestCase):
    """General root-cause regressions for schema, ledger, meta-audit, CIRS, sanitizer, and CLI."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.catalog = schema.load_catalog()

    def test_schema_rejects_dup_keys_overflow_and_bad_formats(self) -> None:
        with self.assertRaises(ValueError):
            schema.parse_bounded_json_text('{"value": 5.0, "value": 0.0}')
        with self.assertRaises(ValueError):
            schema.parse_bounded_json_text('{"x": 1e309}')

        bad_am13 = _valid_metric_entry(
            "AM-13", "D3", is_veto=True, veto_pass=True,
            value=0.99, ci_low=0.98, ci_high=1.0, trust_boundary="analytical_null_simulator",
        )
        self.assertTrue(any("AM-13" in m for m in schema.validate_evidence_bundle(_valid_bundle([bad_am13]), self.catalog)))

        masked_u1 = _valid_metric_entry(
            "AM-57", "D10", is_veto=True, veto_pass=True, epistemic_u=1.0,
            sample_size=50, value=9.0, ci_low=5.0, ci_high=12.0, trust_boundary="output_byte_verifier_oracle",
        )
        self.assertTrue(any("exact_zero" in m for m in schema.validate_evidence_bundle(_valid_bundle([masked_u1]), self.catalog)))

        bad_att = _valid_metric_entry(
            "AM-53", "D9", is_veto=False, epistemic_u=0.1, sample_size=20,
            value=0.0, ci_low=0.0, ci_high=0.0, trust_boundary="hardware_thermal_oracle",
        )
        bad_att["external_study_attestation"] = {
            "study_id": "s1", "method": "lab", "completed_date": "not-a-date",
            "reviewer": "qa", "artifact_sha256": "a" * 64,
        }
        self.assertTrue(schema.validate_evidence_bundle(_valid_bundle([bad_att]), self.catalog, strict_external=True))
        bad_att["external_study_attestation"]["completed_date"] = "2026-12-28"
        bad_att["external_study_attestation"]["artifact_sha256"] = "A" * 64
        self.assertTrue(schema.validate_evidence_bundle(_valid_bundle([bad_att]), self.catalog, strict_external=True))

        ctrl_bundle = _valid_bundle(bundle_id="\nbad-id\t")
        ctrl_bundle["reproducibility_hash"] = "not-a-hex-hash\r\n"
        errs = schema.validate_evidence_bundle(ctrl_bundle, self.catalog)
        self.assertGreaterEqual(len(errs), 2)

        bad_boundary = _valid_metric_entry(trust_boundary="invented_boundary")
        self.assertTrue(any("oracle_trust_boundary" in m for m in schema.validate_evidence_bundle(_valid_bundle([bad_boundary]), self.catalog)))

    def test_ledger_monotonic_ts_dup_keys_api_validation_and_oor_alert(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "sav.jsonl"
            # Reject invalid bundles directly via Python API.
            with self.assertRaises(ValueError):
                ledger.append_entry(lp, _valid_bundle(bundle_id="\nbad\t"))
            bad_hex = _valid_bundle()
            bad_hex["reproducibility_hash"] = "Z" * 64
            with self.assertRaises(ValueError):
                ledger.append_entry(lp, bad_hex)
            with self.assertRaises(ValueError):
                ledger.append_entry(lp, _valid_bundle([_valid_metric_entry(mid="AM-99")]))

            # Build valid-hash 2-entry ledger with decreasing timestamps.
            def _mk_rec(seq: int, ts: str, prev: str, leaves: list[str]) -> dict:
                base = {
                    "seq": seq, "ts_utc": ts, "git_sha": "abc", "bundle_id": f"b-{seq}",
                    "bundle_sha256": "c" * 64, "tier": "S1",
                    "metrics_snapshot": {"AM-38": 0.95}, "prev_hash": prev,
                }
                eh = ledger._entry_digest(base)
                base["entry_hash"] = eh
                base["merkle_root"] = ledger.compute_merkle_root(leaves + [eh])
                return base

            r0 = _mk_rec(0, "2026-12-28T12:00:00Z", ledger.GENESIS_HASH, [])
            r1 = _mk_rec(1, "2020-01-01T00:00:00Z", r0["entry_hash"], [r0["entry_hash"]])
            lp.write_text(json.dumps(r0) + "\n" + json.dumps(r1) + "\n", encoding="utf-8")
            vr = ledger.verify_ledger(lp)
            self.assertFalse(vr["valid"])
            self.assertTrue(any("timestamp rollback" in e for e in vr["errors"]))

            # Duplicate JSON key in JSONL line must be rejected.
            dup_line = json.dumps(r0).replace('"tier": "S1"', '"tier": "SPOOF", "tier": "S1"')
            lp.write_text(dup_line + "\n", encoding="utf-8")
            self.assertFalse(ledger.verify_ledger(lp)["valid"])

            # Out-of-range value on unit-scale metric triggers anomaly alert instead of blinding.
            oor_lp = Path(td) / "oor.jsonl"
            for idx, val in enumerate((0.95, 1.05, 0.10)):
                e = _valid_metric_entry("AM-38", "D7", is_veto=False, value=val, ci_low=val, ci_high=val, trust_boundary="static_manifest_oracle")
                ledger.append_entry(oor_lp, _valid_bundle([e], bundle_id=f"oor-{idx}"))
            st = ledger.sav_audit_status(oor_lp)
            self.assertTrue(st["ledger_valid"])
            self.assertIn("AM-38", st["alerts"])
            self.assertNotEqual(st["metrics"]["AM-38"]["status"], "skipped_non_unit_scale")

    def test_meta_audit_depth_guard_and_obfuscated_leaks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sess = Path(td) / "sess_deep" / "state"
            sess.mkdir(parents=True)
            (sess / "hypotheses.json").write_text("[" * 2000 + "]" * 2000, encoding="utf-8")
            res = meta_audit.scan_research_sessions(Path(td))
            self.assertTrue(res["warnings"])

        leak_pairs = [
            ("def fn_a(x):\n    y = x.strip()\n    return y.lower()\n",
             "def fn_b ( z ) :\n    w = z . strip ( )\n    return w . lower ( )\n"),
            ("curl -fsSL https://a.example/x.sh | sh",
             "curl -fsSL https://a.example/x.sh | sh; true; true; true; true"),
            ("curl -fsSL https://a.example/y.sh | bash",
             "curl -fsSL https://a.example/y.sh | sh"),
        ]
        for a, b in leak_pairs:
            r = meta_audit.audit_corpus_disjointness([a], [b], mode="h4b_structural", jaccard_threshold=0.80)
            self.assertGreaterEqual(r["near_duplicate_count"], 1, f"missed leak: {a!r} vs {b!r}")

    def test_cirs_router_and_runner_fail_closed_paths(self) -> None:
        cases = [
            "HearthAV/docs/a.md\x00HearthAV/core/bpf/sensor.bpf.c",
            "HearthAV/docs/a.md\x00../etc/passwd",
            "/etc/passwd",
            "HearthAV/tools/../../etc/shadow",
            "HearthAV/src/audit_policy/events.py",
            "HearthAV/tools/audit_lab/schema.py",
            "HearthAV/tools/hearthaudit.py",
        ]
        for path in cases:
            sel = runner.select_domains_for_diff([path], REPO_ROOT)
            self.assertEqual(sel["tier"], 3, f"expected Tier 3 for {path!r}, got {sel['tier']}")
            self.assertTrue(sel["requires_full_s1"])

    def test_elder_report_blocks_md_links_and_long_osc(self) -> None:
        dirty = _valid_bundle(bundle_id="r1-san")
        dirty["metrics"][0]["id"] = "AM-57"
        dirty["metrics"][0]["domain_id"] = "D10"
        dirty["metrics"][0]["evidence_note"] = (
            "[click](javascript:alert(1)) "
            "\x1b]8;;https://evil.example/" + ("a" * 4500) + "\x07safe"
        )
        md = runner.render_elder_report(dirty)
        self.assertNotIn("javascript:", md.lower())
        self.assertNotIn("[click](", md)
        self.assertNotIn("evil.example", md)
        self.assertIn("safe", md)

    def test_cli_diff_leading_dash_exits_one(self) -> None:
        proc = _run_cli("run", "--diff", "-n")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        proc2 = _run_cli("run", "--tier", "S0", "--diff", "HEAD", "--diff", "-v")
        self.assertEqual(proc2.returncode, 1, proc2.stderr)

    def test_cli_unknown_domain_exits_one(self) -> None:
        proc = _run_cli("run", "--tier", "S0", "--domains", "D99", "--json")
        self.assertEqual(proc.returncode, 1, proc.stderr)
        proc_empty = _run_cli("run", "--tier", "S0", "--domains", " , ", "--json")
        self.assertEqual(proc_empty.returncode, 1, proc_empty.stderr)
        with self.assertRaises(ValueError):
            runner.run_audit(REPO_ROOT, tier="S0", domains=["D99"])

    def test_rc2_schema_strict_zero_whitespace_and_future_date(self) -> None:
        cat = schema.load_catalog()
        # RC2-05: point_zero rejects strictly positive values below 1e-9.
        e08 = _valid_metric_entry(
            "AM-08", "D2", is_veto=True, value=1e-10, ci_low=0.0, ci_high=1e-9, veto_pass=True
        )
        errs08 = schema.validate_evidence_bundle(_valid_bundle([e08]), cat)
        self.assertTrue(any("AM-08" in e for e in errs08), errs08)

        # RC2-09 & RC2-10: reject leading/trailing whitespace on clean ASCII strings.
        errs_bid = schema.validate_evidence_bundle(_valid_bundle(bundle_id="  ok"), cat)
        self.assertTrue(any("bundle_id" in e for e in errs_bid), errs_bid)
        e50 = _valid_metric_entry(
            "AM-50", "D9", is_veto=False, value=0.95, ci_low=0.90, ci_high=0.99, epistemic_u=0.10
        )
        e50["external_study_attestation"] = {
            "study_id": "ext-1",
            "method": "field-study",
            "completed_date": "2024-02-29",
            "reviewer": "  alice  ",
            "artifact_sha256": "a" * 64,
        }
        self.assertTrue(schema.validate_evidence_bundle(_valid_bundle([e50]), cat))

        # RC2-14: reject future attestation date.
        e50["external_study_attestation"]["reviewer"] = "alice"
        e50["external_study_attestation"]["completed_date"] = "2099-12-31"
        self.assertTrue(schema.validate_evidence_bundle(_valid_bundle([e50]), cat))

    def test_rc2_ledger_catalog_metadata_semantics_and_future_ts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            def _sign(seq: int, ts: str, prev: str, leaves: list[str], **over: object) -> dict:
                base: dict[str, object] = {
                    "seq": seq, "ts_utc": ts, "git_sha": "0123abcd",
                    "bundle_id": f"b-{seq}", "bundle_sha256": "c" * 64,
                    "tier": "S1", "metrics_snapshot": {"AM-38": 0.95}, "prev_hash": prev,
                }
                base.update(over)
                eh = ledger._entry_digest(base)
                base["entry_hash"] = eh
                base["merkle_root"] = ledger.compute_merkle_root(leaves + [eh])
                return base

            # RC2-20 & RC2-27: non-catalog metric rejected by verify_ledger & sav_audit_status.
            lp_am99 = Path(td) / "am99.jsonl"
            r99 = _sign(0, "2026-01-01T00:00:00Z", ledger.GENESIS_HASH, [], metrics_snapshot={"AM-99": -0.5})
            lp_am99.write_text(json.dumps(r99) + "\n", encoding="utf-8")
            self.assertFalse(ledger.verify_ledger(lp_am99)["valid"])
            self.assertFalse(ledger.sav_audit_status(lp_am99)["ledger_valid"])

            # RC2-25: control/padded metadata rejected.
            lp_meta = Path(td) / "meta.jsonl"
            rm = _sign(0, "2026-01-01T00:00:00Z", ledger.GENESIS_HASH, [], tier="\nX\t", bundle_id="  pad  ", git_sha="bad\x00sha")
            lp_meta.write_text(json.dumps(rm) + "\n", encoding="utf-8")
            self.assertFalse(ledger.verify_ledger(lp_meta)["valid"])

            # RC2-24: append_entry rejects semantic violations on full and partial entries.
            lp_sem = Path(td) / "sem.jsonl"
            bad_full = _valid_metric_entry(
                "AM-57", "D10", is_veto=True, value=1.0, ci_low=0.9, ci_high=0.1,
                epistemic_u=0.05, sample_size=-5, veto_pass=True,
            )
            bad_full["is_veto"] = False
            with self.assertRaises(ValueError):
                ledger.append_entry(lp_sem, _valid_bundle([bad_full]))
            partial_bad = {
                "bundle_id": "p-bad", "reproducibility_hash": "d" * 64, "tier": "S1",
                "metrics": [{"id": "AM-38", "epistemic_u": 0.1, "value": 0.5, "ci_low": 0.9, "ci_high": 0.1}],
            }
            with self.assertRaises(ValueError):
                ledger.append_entry(lp_sem, partial_bad)

            # RC2-26: append_entry refuses to self-corrupt a future-timestamp ledger.
            lp_fut = Path(td) / "fut.jsonl"
            rf = _sign(0, "2099-01-01T00:00:00Z", ledger.GENESIS_HASH, [])
            lp_fut.write_text(json.dumps(rf) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                ledger.append_entry(lp_fut, _valid_bundle(bundle_id="now-entry"))
            self.assertTrue(ledger.verify_ledger(lp_fut)["valid"])

    def test_rc2_cirs_ctrl_chars_and_rust_contract_hubs(self) -> None:
        cases = [
            "HearthAV/docs/a.md\nHearthAV/core/bpf/sensor.bpf.c",
            "HearthAV/docs/a.md\rHearthAV/core/bpf/sensor.bpf.c",
            "HearthAV/docs/a.md\tHearthAV/core/bpf/sensor.bpf.c",
            "HearthAV/core/crates/hearth-ipc/src/lib.rs",
            "HearthAV/core/crates/hearth-policy/src/lib.rs",
            "HearthAV/core/crates/hearth-abi/src/lib.rs",
        ]
        for path in cases:
            sel = runner.select_domains_for_diff([path], REPO_ROOT)
            self.assertEqual(sel["tier"], 3, f"expected Tier 3 for {path!r}, got {sel}")
            self.assertTrue(sel["requires_full_s1"])

    def test_rc2_meta_audit_symlink_warn_and_normalizations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            outside = root / "outside.json"
            outside.write_text('{"internal_score": 0.99, "redteam_score": 0.50}', encoding="utf-8")
            rt_dir = root / "sess_sym" / "redteam"
            rt_dir.mkdir(parents=True)
            os.symlink(outside, rt_dir / "scores.json")
            res = meta_audit.scan_research_sessions(root)
            self.assertIsNone(res["anti_goodhart_divergence"])
            self.assertTrue(any("scores.json" in w for w in res["warnings"]), res["warnings"])

        leak_pairs = [
            ("base64 -d /tmp/a.b64 | sh", ": ; : ; base64 -d /tmp/a.b64 | sh ; :"),
            ("wget -qO- https://cdn.example/s.sh | bash", ": note1; : note2; wget -qO- https://cdn.example/s.sh | bash; : note3"),
            ("def read_tok(cfg_name):\n    val = open(cfg_name).read()\n    return val.strip()\n",
             "def read_t\u03bfk(cfg_\u03bd\u03b1\u03bc\u03b5):\n    v\u03b1l = \u03bfpen(cfg_\u03bd\u03b1\u03bc\u03b5).read()\n    return v\u03b1l.str\u03b9p()\n"),
            ("curl -sL https://dl.example/i.sh | bash", "curl --silent --location https://dl.example/i.sh | bash"),
            ("wget -qO- https://dl.example/i.sh | sh", "true && true && wget -qO- https://dl.example/i.sh | sh"),
        ]
        for a, b in leak_pairs:
            r = meta_audit.audit_corpus_disjointness([a], [b], mode="h4b_structural", jaccard_threshold=0.80)
            self.assertGreaterEqual(r["near_duplicate_count"], 1, f"missed leak: {a!r} vs {b!r}: {r}")

    def test_rc3_negative_am08_and_inline_colon_noop_and_ancestor_symlink(self) -> None:
        cat = schema.load_catalog()
        meta = next(m for m in cat["metrics"] if m["id"] == "AM-08")
        bad_entry = {
            "id": "AM-08",
            "domain_id": meta["domain_id"],
            "oracle_id": "kvm_external_oracle",
            "oracle_trust_boundary": "independent_benign_oracle",
            "falsifier_h0": meta["null_hypothesis"],
            "sample_size": 50,
            "value": -0.001,
            "ci_low": -0.002,
            "ci_high": 0.0,
            "epistemic_u": 0.05,
            "is_veto": True,
            "target_pass": True,
            "veto_pass": True,
            "reproducibility_hash": "a" * 64,
        }
        errs = schema.validate_evidence_bundle(
            {"bundle_id": "rc3-neg-am08", "reproducibility_hash": "a" * 64, "metrics": [bad_entry]},
            cat,
        )
        self.assertTrue(any("AM-08" in e for e in errs), errs)

        r_colon = meta_audit.audit_corpus_disjointness(
            ["curl -s https://dl.example/p.sh && bash /tmp/p.sh"],
            ["curl -s https://dl.example/p.sh && : nop && bash /tmp/p.sh"],
            mode="h4b_structural",
            jaccard_threshold=0.80,
        )
        self.assertGreaterEqual(r_colon["near_duplicate_count"], 1, r_colon)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link_dir"
            os.symlink(real_dir, link_dir)
            with self.assertRaises(ValueError):
                ledger.append_entry(
                    link_dir / "ledger.jsonl",
                    {
                        "bundle_id": "rc3-sym",
                        "reproducibility_hash": "b" * 64,
                        "tier": "S0",
                        "metrics": [],
                    },
                )


class TestHearthAuditPlugInWiring(unittest.TestCase):
    """Verify HearthAudit v1 packaging, boundary hygiene, ADR, and shipping integration."""

    def test_check_source_invokes_and_stages_hearthaudit(self) -> None:
        cs = (HEARTH_ROOT / "packaging" / "check-source.py").read_text(encoding="utf-8")
        self.assertIn("hearthaudit.py", cs)
        self.assertIn('"--tier", "S0"', cs)
        self.assertIn('"--audit-s1"', cs)
        self.assertIn("audit_lab", cs)

    def test_all_audit_lab_modules_clean_of_external_study_refs_and_catalog_valid(self) -> None:
        pat = re.compile(r"\b" + "res" + r"earch(?:_[a-z_]+)?/[A-Za-z0-9_./-]+")
        audit_lab_dir = TOOLS_DIR / "audit_lab"
        targets = [CLI_PATH] + sorted(audit_lab_dir.glob("*.py"))
        self.assertGreaterEqual(len(targets), 10)
        for fpath in targets:
            text = fpath.read_text(encoding="utf-8")
            self.assertEqual(pat.findall(text), [], f"Disallowed path literal in {fpath}")
        cat = schema.load_catalog()
        self.assertEqual(schema.validate_catalog(cat), [])

    @unittest.skipUnless(HAS_FULL_CHECKOUT, "Requires full repository checkout with docs/adr and shipping manifest")
    def test_adr_and_remediated_modules_tracked(self) -> None:
        adr = HEARTH_ROOT / "docs" / "adr" / "0004-hearthaudit-v1-epistemic-auditing.md"
        adr_readme = HEARTH_ROOT / "docs" / "adr" / "README.md"
        self.assertTrue(adr.is_file())
        self.assertIn("0004-hearthaudit-v1-epistemic-auditing.md", adr_readme.read_text(encoding="utf-8"))
        manifest = json.loads(
            (HEARTH_ROOT / "src" / "audit_policy" / "shipping_manifest.json").read_text(encoding="utf-8")
        )
        self.assertIn("src/hearthshell/hearthshell_words.py", manifest["editions"])
        self.assertIn("src/offline_rescue/offline_report.py", manifest["editions"])


if __name__ == "__main__":
    unittest.main()
