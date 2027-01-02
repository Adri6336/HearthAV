# SPDX-License-Identifier: GPL-2.0-only
"""Unit and backtest suite for HearthScale v1 CLI and arch governance tools."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
TOOLS_DIR = REPO_ROOT / "HearthAV" / "tools"
CLI = TOOLS_DIR / "hearthscale.py"
GRAPH_PATH = REPO_ROOT / "HearthAV" / "docs" / "generated" / "codebase_graph.json"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from arch import cirs_router, context_slicer, debt_thermostat, rc_compiler


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(CLI), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


class HearthScaleToolsTests(unittest.TestCase):
    """Verify every hearthscale.py subcommand, helper, and honesty invariant."""

    @classmethod
    def setUpClass(cls) -> None:
        if not GRAPH_PATH.is_file():
            raise unittest.SkipTest("Running outside full repository checkout (no docs/generated/codebase_graph.json).")
        cls.graph = json.loads(GRAPH_PATH.read_text(encoding="utf-8"))
        cls.manifest = cirs_router.load_manifest_safe(REPO_ROOT, cls.graph)

    def test_route_tiers_0_1_2_3(self) -> None:
        r0 = cirs_router.route_files(["HearthAV/docs/adr/README.md"], self.graph, self.manifest)
        self.assertEqual(r0["tier"], 0)
        self.assertFalse(r0["adr_required"])

        r1 = cirs_router.route_files(["HearthAV/src/desktop_ui/desktop_themes.py"], self.graph, self.manifest)
        self.assertEqual(r1["tier"], 1)

        r2 = cirs_router.route_files(
            ["HearthAV/src/desktop_ui/desktop_themes.py", "HearthAV/src/monitoring/mem_inspector_rules.py"],
            self.graph,
            self.manifest,
        )
        self.assertEqual(r2["tier"], 2)

        r3_bpf = cirs_router.route_files(["HearthAV/core/bpf/include/hearth_abi.h"], self.graph, self.manifest)
        self.assertEqual(r3_bpf["tier"], 3)
        self.assertTrue(r3_bpf["adr_required"])
        self.assertTrue(r3_bpf["redteam_required"])

        r3_blast = cirs_router.route_files(["HearthAV/src/scanning/scanner.py"], self.graph, self.manifest)
        self.assertEqual(r3_blast["tier"], 3)
        self.assertTrue(r3_blast["high_blast_hits"])

        proc = _run_cli("route", "--files", "HearthAV/src/audit_policy/guard.py", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["tier"], 3)

    def test_sentinel_always_exits_zero_and_emits_parity_warning(self) -> None:
        proc = _run_cli("sentinel", "--files", "HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["advisory_only"])
        self.assertEqual(payload["exit_code"], 0)
        notes = " ".join(w["note"] for w in payload["parity_warnings"])
        self.assertIn("hearth_mesh.py", notes)

        # Missing git repo must still exit 0 and never raise.
        with tempfile.TemporaryDirectory() as tmp:
            res = cirs_router.sentinel_advise(
                ["HearthAV/src/monitoring/hearth_mesh.py"], Path(tmp), graph=self.graph, manifest=self.manifest,
            )
            self.assertEqual(res["exit_code"], 0)
            self.assertFalse(res["git_available"])

    def test_context_slicer_compression_and_markdown(self) -> None:
        bench = context_slicer.benchmark_context_packs(REPO_ROOT, self.graph, self.manifest)
        self.assertEqual(bench["sampled_units"], 12)
        self.assertGreaterEqual(bench["mean_compression_factor_vs_prod"], 30.0)
        self.assertEqual(bench["direct_contract_coverage_pct"], 100.0)
        self.assertTrue(bench["h10_pass"])

        pack = context_slicer.build_context_pack(["preferences_store"], REPO_ROOT, self.graph, self.manifest)
        self.assertEqual(pack["direct_contract_coverage_pct"], 100.0)
        md = context_slicer.render_context_markdown(pack)
        self.assertIn("# HearthScale Task-Scoped Context Pack", md)

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "ctx.md"
            proc = _run_cli("context", "state_fs", "--format", "md", "--out", str(out_file))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(out_file.is_file())
            self.assertIn("state_fs", out_file.read_text(encoding="utf-8"))

    def test_thermostat_live_and_no_git_fallback(self) -> None:
        proc = _run_cli("thermostat", "--top", "5", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(len(data["top_hotspots"]), 5)
        # Coverage improvements may shrink these queues. Enforce the upper
        # limits and compare actual membership to the governed exceptions.
        budgets = self.manifest["architecture_budgets"]
        for category, maximum in (("untested", 30), ("orphan", 1)):
            with self.subTest(category=category):
                names = [row["module"] for row in data[f"{category}_modules"]]
                self.assertEqual(data[f"{category}_count"], len(names))
                self.assertLessEqual(len(names), maximum)
                self.assertCountEqual(names, budgets[f"legacy_py_{category}_modules"])
                self.assertNotIn("check-source.py", names)
        self.assertIn("refactor_ratio_pct", data["refactor_telemetry"])

        with tempfile.TemporaryDirectory() as tmp:
            fallback = debt_thermostat.compute_thermostat(Path(tmp), self.graph, top=3, manifest=self.manifest)
            self.assertFalse(fallback["git_available"])
            self.assertEqual(fallback["ranking_mode"], "static-fallback-no-git")
            self.assertEqual(len(fallback["top_hotspots"]), 3)

    def test_rc_compiler_tracks_all_classes_honestly(self) -> None:
        proc = _run_cli("rc-compile", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout)
        self.assertTrue(res["all_required_enforced"])
        self.assertEqual(res["counts"]["failed"], 0)
        by_id = {r["id"]: r for r in res["rules"]}
        self.assertEqual(by_id["RC-HS1-07"]["status"], "enforced")
        self.assertEqual(by_id["RC-HS1-07"]["enforcement"], "blocking")
        self.assertEqual(by_id["RC-HS1-01"]["status"], "enforced")

    def test_hygiene_is_strictly_read_only(self) -> None:
        proc = _run_cli("hygiene", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["read_only"])
        self.assertIn("merged_branches", data)
        self.assertIn("active_branches", data)

    def test_audit_and_backtest_honesty(self) -> None:
        audit_proc = _run_cli("audit", "--json")
        self.assertEqual(audit_proc.returncode, 0, audit_proc.stderr)
        audit = json.loads(audit_proc.stdout)
        self.assertTrue(audit["veto_pass"])
        self.assertEqual(audit["max_scc"], 1)
        self.assertEqual(audit["upward_stratum_edges"], 0)
        self.assertLessEqual(audit["pc_sub_pct"], 37.5)
        self.assertTrue(audit["tcb"]["within_freeze"])
        self.assertEqual(audit["abi"]["active_core_covered"], 33)

        bt_proc = _run_cli("backtest", "--json")
        self.assertEqual(bt_proc.returncode, 0, bt_proc.stderr)
        bt = json.loads(bt_proc.stdout)
        rs = bt["router_and_sentinel"]
        ctx = bt["context_packs"]
        self.assertTrue(ctx["h10_pass"])
        if rs.get("git_available"):
            self.assertEqual(rs["xlang_recall_pct"], 100.0)
            self.assertGreaterEqual(rs["hr_recall_pct"], 90.0)
            self.assertGreaterEqual(rs["fast_path_t01_pct"], 0.0)
            self.assertLessEqual(rs["fast_path_t01_pct"], 100.0)
            self.assertGreaterEqual(rs["sentinel_hit_at_3_pct"], 0.0)
            self.assertLessEqual(rs["sentinel_hit_at_3_pct"], 100.0)
            # H12 blocking gate (<60%) must remain honestly False so Sentinel stays advisory-only.
            self.assertFalse(rs["h12_blocking_pass"])
            self.assertEqual(rs["h12_blocking_pass"], rs["sentinel_prec_at_3_pct"] >= 60.0)
            self.assertEqual(rs["h12b_advisory_pass"], rs["sentinel_hit_at_3_pct"] >= 25.0)
            # Verify H11 verdict matches its exact mathematical acceptance predicate.
            expected_h11 = (
                rs["hr_recall_pct"] >= 90.0
                and rs["xlang_recall_pct"] == 100.0
                and rs["fast_path_t01_pct"] >= 25.0
            )
            self.assertEqual(rs["h11_pass"], expected_h11)

        # Missing git repo must degrade gracefully without crashing.
        with tempfile.TemporaryDirectory() as tmp:
            empty_bt = cirs_router.backtest_router_and_sentinel(Path(tmp), self.graph, self.manifest)
            self.assertFalse(empty_bt["git_available"])
            self.assertFalse(empty_bt["h11_pass"])

    def test_backtest_h11_fast_path_boundary_transitions(self) -> None:
        from unittest.mock import patch

        train = [
            {"sha": f"t{i}", "date": "2026-01-01", "files": ["HearthAV/docs/adr/README.md"]}
            for i in range(9)
        ]
        # 13 total commits -> split = int(13 * 0.70) = 9 train, 4 test.
        # Case A: 1/4 = 25.0% fast-path (exact threshold) -> h11_pass True.
        test_pass = [
            {"sha": "p0", "date": "2026-02-01", "files": ["HearthAV/docs/adr/README.md"]},
            {"sha": "p1", "date": "2026-02-02", "files": ["HearthAV/core/bpf/include/hearth_abi.h"]},
            {"sha": "p2", "date": "2026-02-03", "files": ["HearthAV/core/bpf/include/hearth_abi.h"]},
            {"sha": "p3", "date": "2026-02-04", "files": ["HearthAV/core/bpf/include/hearth_abi.h"]},
        ]
        # Case B: 0/4 = 0.0% fast-path (below 25.0%) -> h11_pass False.
        test_fail = [
            {"sha": f"f{i}", "date": f"2026-02-0{i + 1}", "files": ["HearthAV/core/bpf/include/hearth_abi.h"]}
            for i in range(4)
        ]
        with patch.object(cirs_router, "_git_commits", return_value=(True, train + test_pass)):
            res_pass = cirs_router.backtest_router_and_sentinel(REPO_ROOT, self.graph, self.manifest)
        self.assertEqual(res_pass["fast_path_t01_pct"], 25.0)
        self.assertEqual(res_pass["hr_recall_pct"], 100.0)
        self.assertEqual(res_pass["xlang_recall_pct"], 100.0)
        self.assertTrue(res_pass["h11_pass"])

        with patch.object(cirs_router, "_git_commits", return_value=(True, train + test_fail)):
            res_fail = cirs_router.backtest_router_and_sentinel(REPO_ROOT, self.graph, self.manifest)
        self.assertEqual(res_fail["fast_path_t01_pct"], 0.0)
        self.assertEqual(res_fail["hr_recall_pct"], 100.0)
        self.assertEqual(res_fail["xlang_recall_pct"], 100.0)
        self.assertFalse(res_fail["h11_pass"])

    def test_module_and_function_size_budgets(self) -> None:
        files = [
            CLI,
            TOOLS_DIR / "arch" / "cirs_router.py",
            TOOLS_DIR / "arch" / "context_slicer.py",
            TOOLS_DIR / "arch" / "debt_thermostat.py",
            TOOLS_DIR / "arch" / "rc_compiler.py",
        ]
        import ast

        for path in files:
            src = path.read_text(encoding="utf-8")
            loc = len(src.splitlines())
            self.assertLess(loc, 500, f"{path} exceeded 500 LOC ({loc})")
            tree = ast.parse(src, filename=str(path))
            self.assertTrue(ast.get_docstring(tree), f"Missing docstring in {path}")
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn_loc = (node.end_lineno or node.lineno) - node.lineno + 1
                    self.assertLess(fn_loc, 100, f"{path.name}:{node.name} exceeded 100 LOC ({fn_loc})")


if __name__ == "__main__":
    unittest.main()
