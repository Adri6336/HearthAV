# SPDX-License-Identifier: GPL-2.0-only
"""Unit tests for the single-source ABI and wire-protocol contract toolchain."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "HearthAV" / "tools"))

import hearth_contracts as hc  # noqa: E402
import gen_docs  # noqa: E402


class TestContractsLive(unittest.TestCase):
    """Verify the live repository passes every contract check with zero drift."""

    def test_doc_cache_hashes_each_checker_text_input(self) -> None:
        """Catch newly introduced dependencies, including literal paths outside the specs."""
        reads = set()
        read_text = Path.read_text

        def remember(path, *args, **kwargs):
            reads.add(path)
            return read_text(path, *args, **kwargs)

        with tempfile.TemporaryDirectory() as tmp:
            cache = gen_docs.cache_store.CacheStore(Path(tmp) / "cache.json", gen_docs.ANALYZER_VERSION)
            with patch.object(cache, "hash_file", wraps=cache.hash_file) as hashed, \
                    patch.object(Path, "read_text", remember), patch.object(shutil, "which", return_value=None):
                self.assertEqual(gen_docs._check_contracts_cached(cache), [])
            self.assertIn(REPO_ROOT / "HearthAV/contracts/ipc_protocols.json", reads)
            self.assertIn(REPO_ROOT / "HearthAV/core/bins/hearthd/src/mesh_orch.rs", reads)
            self.assertFalse(reads.difference(call.args[0] for call in hashed.call_args_list))

    def test_check_all_passes_with_c_verify(self) -> None:
        summary = hc.check_all(REPO_ROOT, verify_c=True)
        self.assertTrue(summary["ok"])
        self.assertTrue(summary["c_verified"])
        cov = summary["coverage"]
        self.assertEqual(cov["active_core_covered"], 33)
        self.assertEqual(cov["active_core_total"], 33)
        self.assertEqual(cov["overall_covered"], 33)
        self.assertEqual(cov["overall_total"], 39)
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
            "HearthAV/core/bins/hearthd/src/mesh_orch.rs",
            "HearthAV/core/bins/hearthd/src/gate.rs",
            "HearthAV/core/bins/hearthd/src/service.rs",
            "HearthAV/core/bins/hearth-ctl/src/defenses.rs",
            "HearthAV/core/bins/hearth-ctl/src/main.rs",
            "HearthAV/core/bins/hearth-feedd/src/main.rs",
            "HearthAV/core/crates/hearth-contain/src/job.rs",
            "HearthAV/core/crates/hearth-ipc/src/gate.rs",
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

    def test_warm_check_follows_declared_enum_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            self._copy_fixture(root)
            product = root / "HearthAV"
            (product / "tools").mkdir()
            shutil.copy2(hc.__file__, product / "tools")
            for folder in ("core/bpf", "native", "confinement"):
                for path in (REPO_ROOT / "HearthAV" / folder).rglob("*"):
                    if path.suffix in (".c", ".h") and path.is_file():
                        target = root / path.relative_to(REPO_ROOT)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(path, target)

            def check():
                cache = gen_docs.cache_store.CacheStore(root / "cache.json", gen_docs.ANALYZER_VERSION)
                with patch.object(gen_docs, "REPO_ROOT", root), patch.object(gen_docs, "HEARTH_ROOT", product), \
                        patch.object(shutil, "which", return_value=None):
                    errors = gen_docs._check_contracts_cached(cache)
                cache.save()
                return errors

            self.assertEqual(check(), [])
            with patch.object(hc, "check_all", side_effect=AssertionError("expected a cache hit")):
                self.assertEqual(check(), [])
            spec = product / "contracts/ipc_protocols.json"
            ipc = json.loads(spec.read_bytes())

            def check_edit(name):
                enum = ipc["enums"][name]
                path = root / enum["rust_source"]
                before = path.read_bytes()
                wire = b'=> "' + enum["variants"][0]["wire"].encode() + b'"'
                after = before.replace(wire, wire[:-2] + b'!"', 1)
                self.assertNotEqual(before, after)
                st = path.stat()
                path.write_bytes(after)
                os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
                self.assertIn(f"Rust enum {name} wire strings drift", " ".join(check()))
                path.write_bytes(before)
                self.assertEqual(check(), [])

            check_edit("CueKind")
            check_edit("Plane")
            literal = product / "core/bins/hearthd/src/defenses.rs"
            literal.unlink()
            self.assertIn(str(literal), " ".join(check()))
            shutil.copy2(REPO_ROOT / literal.relative_to(root), literal)
            self.assertEqual(check(), [])
            cue = ipc["enums"]["CueKind"]
            moved = product / "moved.rs"
            (root / cue["rust_source"]).rename(moved)
            cue["rust_source"] = "HearthAV/moved.rs"
            spec.write_text(json.dumps(ipc))
            self.assertEqual(check(), [])
            check_edit("CueKind")
            moved.unlink()
            self.assertIn("Missing contract source", " ".join(check()))
            cue["rust_source"] = "HearthAV/../external.rs"
            spec.write_text(json.dumps(ipc))
            self.assertIn("Invalid contract source path", " ".join(check()))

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

    def test_detects_desktop_observation_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            self._copy_fixture(root)
            _, _, spec = hc.load_specs(root)
            protocol = spec["protocols"]["mesh-obs"]
            py = root / protocol["python_source"]
            rs = root / protocol["rust_source"]
            for target, old, new in (
                (py, '"type_tag": "mesh-obs"', '"type_tag": "mesh.obs"'),
                (py, '"artifact_ino": obs.artifact_ino', '"ino": obs.artifact_ino'),
                (py, '"plane": plane,', '"plane": obs.plane,'),
                (py, 'plane, tactic = pair', 'tactic, plane = pair'),
                (py, '.get((obs.plane, obs.tactic))', '.get((obs.tactic, obs.plane))'),
                (py, '"artifact_ino": obs.artifact_ino', '"artifact_ino": obs.peer_hash'),
                (py, '"independent_physical": True,', '"independent_physical": False,'),
                (py, '("static", "execution"): (0, 2)', '("static", "execution"): (0, 1)'),
                (py, '"tactic": tactic,', '"tactic": tactic, "pid": obs.pid,'),
                (py, '_WALL_CUE_MAX_BYTES = 512', '_WALL_CUE_MAX_BYTES = 511'),
                (rs, 'f.type_tag != "mesh-obs"', 'f.type_tag != "mesh.obs"'),
                (rs, 'MAX_MESH_OBS_BYTES: usize = 512', 'MAX_MESH_OBS_BYTES: usize = 513'),
                (rs, 'artifact_ino: u64,', 'artifact_ino: u32,'),
                (rs, 'artifact_ino: u64,', '#[serde(rename = "ino")] artifact_ino: u64,'),
                (py, 'if pair is None:\n        return None', 'if pair is None:\n        return {}'),
            ):
                with self.subTest(old=old):
                    src = target.read_text(encoding="utf-8")
                    self.assertIn(old, src)
                    target.write_text(src.replace(old, new), encoding="utf-8")
                    try:
                        with self.assertRaisesRegex(hc.ContractError, "mesh-obs"):
                            hc.check_mesh_observation(root, spec)
                    finally:
                        target.write_text(src, encoding="utf-8")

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
