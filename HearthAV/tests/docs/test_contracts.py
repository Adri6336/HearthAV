# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests for the single-source ABI and wire-protocol contract toolchain."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "HearthAV" / "tools"))

import hearth_contracts as hc  # noqa: E402


class TestContractsLive(unittest.TestCase):
    """Verify the live repository passes every contract check with zero drift."""

    def test_check_all_passes_with_c_verify(self) -> None:
        summary = hc.check_all(REPO_ROOT, verify_c=True)
        self.assertTrue(summary["ok"])
        self.assertTrue(summary["c_verified"])
        cov = summary["coverage"]
        self.assertEqual(cov["active_core_covered"], 32)
        self.assertEqual(cov["active_core_total"], 32)
        self.assertEqual(cov["overall_covered"], 32)
        self.assertEqual(cov["overall_total"], 38)
        self.assertEqual(cov["legacy_excluded"], 6)

    def test_generated_artifacts_match_renderers(self) -> None:
        hc.check_generated_parity(REPO_ROOT)

    def test_layouts_have_expected_key_offsets(self) -> None:
        bpf_spec, native_spec, _ = hc.load_specs(REPO_ROOT)
        bpf = hc.compute_layouts(bpf_spec)
        native = hc.compute_layouts(native_spec)

        frame_offs = {f.name: f.offset for f in bpf["frame"].fields}
        self.assertEqual(bpf["frame"].size, 128)
        self.assertEqual(frame_offs["generation"], 88)
        self.assertEqual(frame_offs["ip"], 104)
        self.assertEqual(frame_offs["reason"], 124)

        pol_offs = {f.name: f.offset for f in bpf["policy"].fields}
        self.assertEqual(bpf["policy"].size, 1072)
        self.assertEqual(pol_offs["readers"], 144)
        self.assertEqual(pol_offs["grants"], 784)
        self.assertEqual(pol_offs["restorer"], 1040)
        self.assertEqual(pol_offs["home_ino"], 1056)

        self.assertEqual(native["hs_landlock_path_beneath_attr"].size, 12)
        self.assertTrue(native["hs_landlock_path_beneath_attr"].packed)
        self.assertEqual(native["hs_scan_result_t"].size, 3480)
        self.assertEqual(native["hi_copy_result_t"].size, 160)


class TestContractsNegative(unittest.TestCase):
    """Negative tests confirming drift detectors fail closed on subtle mutations."""

    def _copy_fixture(self, tmp: Path) -> None:
        needed = [
            "HearthAV/contracts/bpf_abi.json",
            "HearthAV/contracts/native_ffi.json",
            "HearthAV/contracts/ipc_protocols.json",
            "HearthAV/contracts/generated/abi_check.c",
            "HearthAV/contracts/generated/py_ffi_manifest.json",
            "HearthAV/core/crates/hearth-abi/src/contracts.rs",
            "HearthAV/core/crates/hearth-fusion/src/mesh/voi.rs",
            "HearthAV/core/crates/hearth-fusion/src/mesh/efuse.rs",
            "HearthAV/core/bins/hearthd/src/defenses.rs",
            "HearthAV/core/bins/hearthd/src/wall.rs",
            "HearthAV/core/bins/hearthd/src/gate.rs",
            "HearthAV/src/hearthshell/hearthshell_lex.py",
            "HearthAV/src/hearthshell/hearthshell_atlas.py",
            "HearthAV/src/hearthshell/hearthshell_sandbox_worker.py",
            "HearthAV/src/immune/hi_bindings.py",
            "HearthAV/src/monitoring/hearth_mesh_rules.py",
            "HearthAV/src/monitoring/hearth_mesh_bridge.py",
            "HearthAV/src/audit_policy/core_alerts.py",
            "HearthAV/src/audit_policy/preferences_store.py",
        ]
        for rel in needed:
            dst = tmp / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / rel, dst)

    def test_detects_four_byte_size_drift(self) -> None:
        bpf_spec, _, _ = hc.load_specs(REPO_ROOT)
        mutated = copy.deepcopy(bpf_spec)
        for s in mutated["structs"]:
            if s["name"] == "wake_state":
                s["expected_size"] = 12
                break
        with self.assertRaisesRegex(hc.ContractError, "wake_state.*12"):
            hc.compute_layouts(mutated)

    def test_detects_field_offset_swap_in_generated_rust(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            self._copy_fixture(tmp)
            target = tmp / "HearthAV/core/crates/hearth-abi/src/contracts.rs"
            text = target.read_text(encoding="utf-8")
            swapped = text.replace(
                "offset_of!(RateBucket, count) == 8",
                "offset_of!(RateBucket, count) == 12",
                1,
            )
            self.assertNotEqual(text, swapped)
            target.write_text(swapped, encoding="utf-8")
            with self.assertRaisesRegex(hc.ContractError, "contracts\\.rs"):
                hc.check_generated_parity(tmp)

    def test_detects_missing_enum_variant_in_python(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            self._copy_fixture(tmp)
            rules = tmp / "HearthAV/src/monitoring/hearth_mesh_rules.py"
            txt = rules.read_text(encoding="utf-8")
            rules.write_text(txt.replace("    CUE_DEEP_PROBE,\n", "", 1), encoding="utf-8")
            _, _, ipc_spec = hc.load_specs(tmp)
            with self.assertRaisesRegex(hc.ContractError, "MESH_CUE_CATALOG"):
                hc.check_ipc_protocols(tmp, ipc_spec)

    def test_detects_missing_preferences_store_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            self._copy_fixture(tmp)
            prefs = tmp / "HearthAV/src/audit_policy/preferences_store.py"
            txt = prefs.read_text(encoding="utf-8")
            prefs.write_text(txt.replace("    deep_review=True,\n", "", 1), encoding="utf-8")
            _, _, ipc_spec = hc.load_specs(tmp)
            with self.assertRaisesRegex(hc.ContractError, "DEFAULTS keys drift"):
                hc.check_ipc_protocols(tmp, ipc_spec)

    def test_detects_wrong_ctypes_sizeof_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            self._copy_fixture(tmp)
            hi = tmp / "HearthAV/src/immune/hi_bindings.py"
            txt = hi.read_text(encoding="utf-8")
            hi.write_text(
                txt.replace("if ctypes.sizeof(HIKillResult) != 24:", "if ctypes.sizeof(HIKillResult) != 28:", 1),
                encoding="utf-8",
            )
            _, native_spec, _ = hc.load_specs(tmp)
            with self.assertRaisesRegex(hc.ContractError, "HIKillResult.*28"):
                hc.check_python_ffi(tmp, native_spec)

    def test_py_ffi_manifest_contains_all_active_modules(self) -> None:
        manifest = json.loads(
            (REPO_ROOT / "HearthAV/contracts/generated/py_ffi_manifest.json").read_text(encoding="utf-8")
        )
        mods = set(manifest["modules"].keys())
        self.assertIn("HearthAV/src/hearthshell/hearthshell_lex.py", mods)
        self.assertIn("HearthAV/src/hearthshell/hearthshell_atlas.py", mods)
        self.assertIn("HearthAV/src/hearthshell/hearthshell_sandbox_worker.py", mods)
        self.assertIn("HearthAV/src/immune/hi_bindings.py", mods)


if __name__ == "__main__":
    unittest.main()
