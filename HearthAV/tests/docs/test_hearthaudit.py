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
    trust_boundary: str = "kernel_ringbuf_counter",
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

    def test_odd_leaf_duplication(self) -> None:
        la = hashlib.sha256(b"\x00a").digest()
        lb = hashlib.sha256(b"\x00b").digest()
        lc = hashlib.sha256(b"\x00c").digest()
        h_ab = hashlib.sha256(b"\x01" + la + lb).digest()
        h_cc = hashlib.sha256(b"\x01" + lc + lc).digest()
        self.assertEqual(ledger.compute_merkle_root(["a", "b", "c"]), hashlib.sha256(b"\x01" + h_ab + h_cc).hexdigest())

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
                e = _valid_metric_entry("AM-06", "D1", is_veto=True, value=0.50, ci_low=0.50, ci_high=0.50)
                ledger.append_entry(lp, _valid_bundle([e], bundle_id=f"drop-{idx}"))
            status = ledger.sav_audit_status(lp)
            self.assertTrue(status["ledger_valid"])
            self.assertIn("AM-06", status["alerts"])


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
        self.assertIsInstance(self.census["known_open_divergences"], list)
        self.assertGreaterEqual(len(self.census["known_open_divergences"]), 1)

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

    def test_cli_run_s0_json(self) -> None:
        proc = _run_cli("run", "--tier", "S0", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["tier"], "S0")
        self.assertEqual(data["schema_errors"], [])
        self.assertEqual(data["total_metrics"], 72)

    def test_cli_strict_auto_exits_two_on_inconclusive(self) -> None:
        proc = _run_cli("run", "--tier", "S0", "--strict-auto", "--json")
        self.assertEqual(proc.returncode, 2, proc.stderr)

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


if __name__ == "__main__":
    unittest.main()
