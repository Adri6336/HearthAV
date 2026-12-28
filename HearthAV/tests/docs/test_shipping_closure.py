# SPDX-License-Identifier: GPL-2.0-only
"""Tests for decentralized manifests, shipping closure, SHA-256 self-check, and worker preloads."""
from __future__ import annotations

import ast
import copy
import errno
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import guard
import recovery
from tools import gen_docs, python_graph
from tools.arch import cached_graph, manifest_loader, shipping_closure
from tools.shipments import audit_shipments, python_shipments

SHIP_PATH = ROOT / shipping_closure.MANIFEST_REL
COMPILED_MANIFEST = ROOT / "docs" / "subsystems.json"
SPLIT_DIR = ROOT / "docs" / "subsystems"


class ShippingClosureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.manifest = manifest_loader.load_manifest(ROOT)
        cls.ship_data = shipping_closure.load_shipping_manifest_file(SHIP_PATH)
        cls.shipments = python_shipments(ROOT)
        cls.sources = cached_graph.cached_source_index(
            ROOT, cls.manifest, cls.shipments, python_graph, cache=None
        )

    def test_compiled_manifest_matches_split_directory(self):
        self.assertTrue(SPLIT_DIR.is_dir())
        sub_files = sorted(
            p.name for p in SPLIT_DIR.iterdir()
            if p.is_file() and p.suffix == ".json" and not p.name.startswith(".")
        )
        self.assertIn("_governance.json", sub_files)
        self.assertEqual(len(sub_files), 1 + len(self.manifest["subsystems"]))
        if COMPILED_MANIFEST.is_file():
            expected = manifest_loader.render_compiled_manifest(self.manifest)
            self.assertEqual(COMPILED_MANIFEST.read_text(encoding="utf-8"), expected)

    def test_live_polyglot_ratchets_populated_and_d_gates_deferred(self):
        sb = self.manifest["size_budgets"]
        ab = self.manifest["architecture_budgets"]
        self.assertEqual(sb["max_py_cog_c"], 50)
        self.assertEqual(sb["max_py_nesting"], 5)
        self.assertEqual(sb["max_rust_fn_loc"], 300)
        self.assertEqual(sb["max_rust_unsafe_tokens"], 165)
        self.assertEqual(sb["max_rust_unwrap_tokens"], 280)
        self.assertEqual(sb["max_c_file_loc"], 1500)
        self.assertEqual(sb["max_sh_file_loc"], 500)
        self.assertIn("packaging/installer/lib_seal_lease.sh", sb["legacy_sh_file_caps"])
        self.assertTrue(ab["forbid_new_py_orphans"])
        self.assertTrue(ab["forbid_new_py_untested"])
        self.assertIsInstance(ab["legacy_py_orphan_modules"], list)
        self.assertIsInstance(ab["legacy_py_untested_modules"], list)
        # Stream D enabled these 4 DAG/TCB freeze gates in C4 (H5c 12-unit 4-stratum DAG).
        self.assertEqual(ab["max_subsystem_scc"], 1)
        self.assertEqual(ab["max_subsystem_pc_pct"], 37.5)
        self.assertTrue(ab["forbid_upward_stratum_edges"])
        self.assertIsInstance(ab["max_privileged_kernel_loc"], int)
        self.assertGreater(ab["max_privileged_kernel_loc"], 0)
        self.assertEqual(
            ab["legacy_bpf_freeze_caps"],
            {
                "confinement/lsm/gate.bpf.c": 1110,
                "confinement/sensor/sensor.bpf.c": 724,
            },
        )

    def test_five_edition_parity_and_sha256_integrity(self):
        computed = shipping_closure.compute_shipping_manifest(self.manifest, self.sources)
        self.assertEqual(computed["sha256"], self.ship_data["sha256"])
        self.assertEqual(shipping_closure.verify_shipping_parity(computed, self.shipments), [])
        audit_shipments(self.sources, self.shipments)
        # shipping_manifest.json itself is integrity-tracked by guard.SOURCES.
        self.assertEqual(guard.SOURCES[f"{guard.LIB}/shipping_manifest.json"], "shipping_manifest.json")
        self.assertEqual(tuple(self.ship_data["shell_modules"]), guard.SHELL_MODULES)
        self.assertEqual(tuple(self.ship_data["immune_modules"]), guard.IMMUNE_MODULES)
        self.assertEqual(tuple(self.ship_data["offline_runtime_py"]), recovery.RUNTIME)
        self.assertEqual(
            shipping_closure.verify_worker_preloads(ROOT / shipping_closure.WORKER_REL, self.ship_data["worker_preloads"]),
            [],
        )

    def test_tampered_manifest_rejected(self):
        bad = copy.deepcopy(self.ship_data)
        bad["desktop_py"] = list(bad["desktop_py"]) + ["tampered_mod.py"]
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            shipping_closure.verify_shipping_manifest(bad)

    def test_guard_and_recovery_reject_symlink_tamper_and_oversize(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real.json"
            real.write_bytes(SHIP_PATH.read_bytes())

            link = root / "link.json"
            link.symlink_to(real)
            for mod in (guard, recovery):
                with self.assertRaises(OSError) as ctx:
                    mod._load_shipping_manifest((link,))
                self.assertEqual(ctx.exception.errno, errno.ELOOP)

            dangling = root / "dangling.json"
            dangling.symlink_to(root / "missing.json")
            for mod in (guard, recovery):
                with self.assertRaises(OSError) as ctx:
                    mod._load_shipping_manifest((dangling,))
                self.assertEqual(ctx.exception.errno, errno.ELOOP)

            tampered = root / "tampered.json"
            obj = json.loads(SHIP_PATH.read_text(encoding="utf-8"))
            obj["portable_py"] = []
            tampered.write_text(json.dumps(obj), encoding="utf-8")
            for mod in (guard, recovery):
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    mod._load_shipping_manifest((tampered,))

            oversize = root / "oversize.json"
            oversize.write_bytes(b" " * (shipping_closure.MAX_MANIFEST_BYTES + 1))
            for mod in (guard, recovery):
                with self.assertRaisesRegex(ValueError, "Invalid shipping manifest"):
                    mod._load_shipping_manifest((oversize,))

    def test_guard_has_zero_local_python_imports(self):
        guard_path = ROOT / "src" / "audit_policy" / "guard.py"
        tree = ast.parse(guard_path.read_text(encoding="utf-8"), filename=str(guard_path))
        local_stems: set[str] = set()
        for sub in self.manifest["subsystems"]:
            local_stems.update(sub["py_modules"])
        local_stems.discard("guard")
        stdlib = set(sys.stdlib_module_names)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    self.assertIn(top, stdlib, f"Non-stdlib import in guard.py: {top}")
                    self.assertNotIn(top, local_stems, f"Local import in guard.py: {top}")
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0, "Relative import forbidden in guard.py")
                top = (node.module or "").split(".", 1)[0]
                self.assertIn(top, stdlib, f"Non-stdlib from-import in guard.py: {top}")
                self.assertNotIn(top, local_stems, f"Local from-import in guard.py: {top}")

    def test_omitting_dynamic_root_fails_parity(self):
        broken = copy.deepcopy(self.manifest)
        roots = broken["shipping_editions"]["editions"]["desktop"]["dynamic_roots"]
        removed = roots.pop()
        computed = shipping_closure.compute_shipping_manifest(broken, self.sources)
        errs = shipping_closure.verify_shipping_parity(computed, self.shipments)
        self.assertTrue(any(removed in e for e in errs), errs)

    def test_missing_or_late_worker_preload_fails(self):
        worker_path = ROOT / shipping_closure.WORKER_REL
        errs = shipping_closure.verify_worker_preloads(worker_path, ["nonexistent_preload_mod"])
        self.assertTrue(any("nonexistent_preload_mod" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as tmp:
            late = Path(tmp) / "late_worker.py"
            late.write_text(
                "def _preload_hearthshell_modules():\n"
                "    import mod_a\n"
                "def _main():\n"
                "    lib.hs_engage_phase2_confinement(1, 1, None)\n"
                "    _preload_hearthshell_modules()\n",
                encoding="utf-8",
            )
            late_errs = shipping_closure.verify_worker_preloads(late, ["mod_a"])
            self.assertTrue(any("must execute before" in e for e in late_errs), late_errs)

    def test_synthetic_module_requires_single_manifest_entry(self):
        synth_manifest = copy.deepcopy(self.manifest)
        # Register synthetic leaf in ONLY one manifest entry (scanning_engines.py_modules).
        scan_sub = next(s for s in synth_manifest["subsystems"] if s["id"] == "scanning_engines")
        synth_mod = "src/scanning/synth_leaf_demo.py"
        scan_sub["py_modules"].append("synth_leaf_demo")
        synth_sources = copy.deepcopy(self.sources)
        synth_sources[synth_mod] = {"owner": "scanning_engines", "role": "runtime", "references": []}
        synth_sources["src/scanning/scanner.py"]["references"].append(
            {"target": synth_mod, "kind": "module", "line": 1}
        )
        computed = shipping_closure.compute_shipping_manifest(synth_manifest, synth_sources)
        self.assertIn(synth_mod, computed["editions"])
        self.assertEqual(
            set(computed["editions"][synth_mod].keys()),
            {"desktop", "portable", "setup", "offline", "rescue"},
        )
        self.assertIn("synth_leaf_demo.py", computed["desktop_py"])
        self.assertIn("synth_leaf_demo.py", computed["portable_py"])
        self.assertIn("synth_leaf_demo.py", computed["offline_runtime_py"])
        self.assertIn("synth_leaf_demo.py", computed["rescue_py"])
        audit_shipments(synth_sources, computed["editions"])


if __name__ == "__main__":
    unittest.main()
