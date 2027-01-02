# SPDX-License-Identifier: GPL-2.0-only
"""Integration & parity checks for HearthProbe Deep v1 (Stream C).

Verifies:
  1. Python <-> Rust parity for HearthMesh `CUE_DEEP_PROBE` / `last_cue_ts[9]`.
  2. Structural safety invariants across `hearth-probe/src/deep/*.rs`.
  3. `hearthav deep-probe` CLI validation, JSON, and plain-English rendering.
  4. Registration in `subsystems.json`, `guard.SOURCES`, `recovery.RUNTIME`, and
     `build-setup.py` / `portable.sources()`.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import re
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401

import guard
import hearth_mesh_rules as rules
import recovery

ROOT = Path(__file__).resolve().parents[2]


def _load_hearthav_cli() -> types.ModuleType:
    """Load the extensionless `HearthAV/hearthav` script as a module."""
    cli_path = ROOT / "hearthav"
    loader = importlib.machinery.SourceFileLoader("hearthav_cli_testmod", str(cli_path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestHearthProbeDeepIntegration(unittest.TestCase):
    def test_rust_mesh_mirror_parity(self) -> None:
        efuse_rs = (ROOT / "core/crates/hearth-fusion/src/mesh/efuse.rs").read_text(encoding="utf-8")
        voi_rs = (ROOT / "core/crates/hearth-fusion/src/mesh/voi.rs").read_text(encoding="utf-8")
        mod_rs = (ROOT / "core/crates/hearth-fusion/src/mesh/mod.rs").read_text(encoding="utf-8")

        self.assertIn("pub last_cue_ts: [u64; 9],", efuse_rs)
        self.assertIn("last_cue_ts: [0; 9],", efuse_rs)

        self.assertIn("DeepProbe = 8,", voi_rs)
        self.assertIn('Self::DeepProbe => "cue.deep_probe",', voi_rs)
        self.assertIn("Self::DeepProbe => 4.50,", voi_rs)
        self.assertIn("Self::DeepProbe => 1.50,", voi_rs)
        self.assertIn("pub deep_cues_emitted: u64,", voi_rs)
        self.assertIn("pub fn try_emit_deep_cue(", voi_rs)
        self.assertEqual(rules.CUE_DEEP_PROBE, "cue.deep_probe")
        self.assertEqual(rules.CUE_ENERGY_COST[rules.CUE_DEEP_PROBE], 4.50)
        self.assertEqual(rules.CUE_TOKEN_COST[rules.CUE_DEEP_PROBE], 1.50)

        self.assertIn('"cue.deep_probe",', mod_rs)
        self.assertIn("for idx in 0..9 {", mod_rs)

    def test_rust_hearth_probe_deep_module_structure_and_safety(self) -> None:
        lib_rs = (ROOT / "core/crates/hearth-probe/src/lib.rs").read_text(encoding="utf-8")
        self.assertIn("pub mod deep;", lib_rs)
        deep_dir = ROOT / "core/crates/hearth-probe/src/deep"
        expected = ("mod.rs", "stream.rs", "pelt.rs", "infotheory.rs", "ml_artifacts.rs", "ml_gguf.rs", "ml_keras_onnx.rs", "subjective.rs", "tests.rs")
        for fname in expected:
            fpath = deep_dir / fname
            self.assertTrue(fpath.is_file(), f"missing {fpath}")
            src = fpath.read_text(encoding="utf-8")
            self.assertLessEqual(len(src.splitlines()), 500, f"{fname} exceeds 500 LOC")
            code_only = "\n".join(line for line in src.splitlines() if not line.lstrip().startswith("//"))
            self.assertIsNone(re.search(r"\bunsafe\b", code_only), f"{fname} must not use unsafe")
            if fname != "tests.rs":
                self.assertNotIn(".unwrap(", code_only, f"{fname} must not call unwrap()")
                self.assertNotIn(".expect(", code_only, f"{fname} must not call expect()")

    def test_shipping_and_subsystem_registration(self) -> None:
        modules = ("hearthprobe_deep", "hearthprobe_deep_rules", "hearthprobe_deep_stream")
        py_names = tuple(f"{m}.py" for m in modules)

        manifest = json.loads((ROOT / "docs/subsystems.json").read_text(encoding="utf-8"))
        scan_sub = next(s for s in manifest["subsystems"] if s["id"] == "scanning_engines")
        for m in modules:
            self.assertIn(m, scan_sub["py_modules"])
        # Keep scanning_engines.py_modules alphabetically sorted
        self.assertEqual(scan_sub["py_modules"], sorted(scan_sub["py_modules"]))

        for name in py_names:
            self.assertIn(f"{guard.LIB}/{name}", guard.SOURCES)
            self.assertIn(name, recovery.RUNTIME)

        sys.path.insert(0, str(ROOT / "packaging"))
        import portable
        port_srcs = portable.sources()
        for name in py_names:
            self.assertIn(name, port_srcs)

    def test_cli_deep_probe_errors_and_output_modes(self) -> None:
        cli = _load_hearthav_cli()

        # Missing path returns exit code 2
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc_missing = cli.run_deep_probe(["/nonexistent/hearthav_deep_probe_missing.bin"])
        self.assertEqual(rc_missing, 2)

        with tempfile.NamedTemporaryFile(suffix=".bin") as tmp:
            tmp.write(b"benign synthetic test bytes")
            tmp.flush()

            # Out-of-range budget returns exit code 2
            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc_bad = cli.run_deep_probe([tmp.name, "--budget-ms", "99999"])
            self.assertEqual(rc_bad, 2)

            fake_mod = types.ModuleType("hearthprobe_deep")
            fake_mod.deep_probe_file = lambda path, budget_ms=None, power="auto": {
                "risk_score_100": 42.5,
                "opinion": {"b": 0.40, "d": 0.35, "u": 0.25},
                "dissonance": 0.12,
                "coverage_ratio": 0.875,
                "e_deep": 1.65,
                "microvm_recommended": True,
                "summary": "Synthetic grey-zone artifact\x1b[31m!",
                "questions": [("What is it?", "A synthetic test file.")],
                "findings": ["ml.pickle.global_import"],
            }

            with mock.patch.dict(sys.modules, {"hearthprobe_deep": fake_mod}):
                out_json = io.StringIO()
                with redirect_stdout(out_json):
                    rc_j = cli.run_deep_probe([tmp.name, "--json", "--budget-ms", "150", "--power", "battery"])
                self.assertEqual(rc_j, 0)
                parsed = json.loads(out_json.getvalue())
                self.assertEqual(parsed["risk_score_100"], 42.5)
                self.assertEqual(parsed["coverage_pct"], 87.5)
                self.assertTrue(parsed["microvm_recommended"])
                self.assertNotIn("\x1b", parsed["summary"])

                out_txt = io.StringIO()
                with redirect_stdout(out_txt):
                    rc_t = cli.run_deep_probe([tmp.name, "--power", "ac"])
                self.assertEqual(rc_t, 0)
                text = out_txt.getvalue()
                self.assertIn("Risk 42.5/100", text)
                self.assertIn("Coverage 87.5%", text)
                self.assertIn("MicroVM", text)
                self.assertNotIn("\x1b", text)

    def test_multilingual_docs_not_chameleon_and_mixed_binary_still_caught(self) -> None:
        import hashlib
        import hearthprobe_deep

        samples = (
            ("report.csv", ("姓名,城市,部门,备注\n张伟,北京,研发部,负责后端系统开发与维护\n李娜,上海,产品部,用户增长与体验优化\n" * 40).encode("utf-8")),
            ("notes.md", ("# プロジェクト概要\n\nこのドキュメントでは、日々の業務手順と会議メモをまとめています。\n- 設計書の確認とレビュー\n" * 40).encode("utf-8")),
            ("bom.csv", b"\xef\xbb\xbf" + ("姓名,城市,金额\n张伟,北京,100\n" * 80).encode("utf-8")),
            ("u16.md", b"\xff\xfe" + ("# 日本語タイトル\nテスト文書です。\n" * 60).encode("utf-16-le")),
        )
        with tempfile.TemporaryDirectory() as td:
            for name, raw in samples:
                p = Path(td) / name
                p.write_bytes(raw)
                res = hearthprobe_deep.deep_probe_file(p)
                with self.subTest(name=name):
                    self.assertFalse(res["chameleon"], res)
                    self.assertEqual(res["tier"], "T0", res)
                    self.assertNotIn("nature:chameleon_masquerade", res["findings"])
                    self.assertNotIn("quarantine", res["plain_english"].lower())

            evil = Path(td) / "mixed.md"
            evil.write_bytes(b"# Hello\n" * 600 + b"".join(hashlib.sha256(str(i).encode()).digest() for i in range(400)))
            ev_res = hearthprobe_deep.deep_probe_file(evil)
            self.assertTrue(ev_res["chameleon"], ev_res)
            self.assertIn("nature:chameleon_masquerade", ev_res["findings"])

    def test_line_count_budgets(self) -> None:
        hm_loc = len((ROOT / "src/monitoring/hearth_mesh.py").read_text(encoding="utf-8").splitlines())
        gd_loc = len((ROOT / "src/audit_policy/guard.py").read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(hm_loc, 1999)
        self.assertLessEqual(gd_loc, 1995)


if __name__ == "__main__":
    unittest.main()
