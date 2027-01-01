# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests for Tier C audit_lab, hearthscale, contracts, and arch tooling fixes."""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
sys.path.insert(0, str(_paths.HEARTH_ROOT / "tools"))
from arch import cache_store, extract_py, extract_rust
from audit_lab import ledger, schema, stats
import hearthscale


class TestTierCToolingRegressions(unittest.TestCase):
    """Offline deterministic regressions covering Tier C6 tooling and audit soundness."""

    def test_dual_scope_aggregate_never_verifies_when_external_metrics_omitted(self) -> None:
        only_auto = [{
            "id": "AM-66",
            "domain_id": "D11",
            "is_veto": True,
            "veto_pass": True,
            "target_pass": True,
            "epistemic_u": 0.05,
            "value": 1.0,
            "ci_low": 0.99,
            "ci_high": 1.0,
            "sample_size": 100,
        }]
        agg = stats.dual_scope_aggregate(only_auto)
        self.assertEqual(agg["global_72_verdict"], "EPISTEMICALLY_INCONCLUSIVE")

    def test_schema_rejects_weakening_same_process_self_report_boundary(self) -> None:
        cat_map = {
            "AM-66": {
                "id": "AM-66",
                "domain_id": "D11",
                "is_veto": True,
                "oracle_trust_boundary": "same_process_self_report",
            }
        }
        entry = {
            "id": "AM-66",
            "domain_id": "D11",
            "oracle_id": "fake",
            "oracle_trust_boundary": "external_hypervisor_oracle",
            "falsifier_h0": "H0: test",
            "sample_size": 10,
            "value": 1.0,
            "ci_low": 1.0,
            "ci_high": 1.0,
            "epistemic_u": 0.1,
            "is_veto": True,
            "target_pass": True,
            "veto_pass": True,
            "reproducibility_hash": "a" * 64,
        }
        errs = schema._validate_single_entry(0, entry, cat_map, {"external_hypervisor_oracle", "same_process_self_report"}, set(), strict_external=True)
        self.assertTrue(any("oracle_trust_boundary" in e for e in errs))

    def test_ledger_rejects_duplicate_and_external_partial_entries(self) -> None:
        bundle = {
            "bundle_id": "dup-test",
            "reproducibility_hash": "b" * 64,
            "metrics": [
                {"id": "AM-66", "value": 1.0, "epistemic_u": 0.05},
                {"id": "AM-66", "value": 1.0, "epistemic_u": 0.05},
            ],
        }
        with self.assertRaises(ValueError):
            ledger._validate_bundle_for_append(bundle)
        ext_id = sorted(schema.EXTERNAL_REQUIRED_METRICS)[0]
        ext_bundle = {
            "bundle_id": "ext-test",
            "reproducibility_hash": "c" * 64,
            "metrics": [{"id": ext_id, "value": 0.0, "epistemic_u": 0.1}],
        }
        with self.assertRaises(ValueError):
            ledger._validate_bundle_for_append(ext_bundle)

    def test_hearthscale_rejects_option_injection_and_bad_diff_rev(self) -> None:
        with self.assertRaises(ValueError):
            hearthscale._resolve_diff_files("--output=/tmp/pwn", None)
        with self.assertRaises(ValueError):
            hearthscale._resolve_diff_files("definitely-nonexistent-rev-999999", None)

    def test_cache_store_depth_and_extract_py_nested_and_extract_rust_comment_bypass(self) -> None:
        nested_with_strings = b'{"a":"x",' * 40 + b'1' + b'}' * 40
        self.assertTrue(cache_store._json_depth_exceeds(nested_with_strings, max_depth=32))
        deep_in_str = b'{"k":"' + b"[" * 50 + b'"}'
        self.assertFalse(cache_store._json_depth_exceeds(deep_in_str, max_depth=32))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            nested = root / "src" / "monitoring" / "sub"
            nested.mkdir(parents=True)
            (nested / "hidden.py").write_text('"""x"""\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                extract_py._discover_python_lists(root)
            rs_dir = root / "rs"
            rs_dir.mkdir()
            (rs_dir / "mod.rs").write_text("// #[cfg(test)]\nmod tests;\n", encoding="utf-8")
            (rs_dir / "tests.rs").write_text("pub fn f() { x.unwrap(); }\n", encoding="utf-8")
            self.assertFalse(extract_rust._has_gated_mod_tests_decl(rs_dir / "tests.rs"))


if __name__ == "__main__":
    unittest.main()
