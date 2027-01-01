# SPDX-License-Identifier: GPL-2.0-only
"""Cross-check the static Python shipment ledger against the actual local staging code."""
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import guard
import portable
import recovery
import scanner
from tools.shipments import audit_shipments, python_shipments


class PythonShipments(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = python_shipments(ROOT)

    def shipped(self, edition):
        return {name: paths[edition] for name, paths in self.inventory.items() if edition in paths}

    def check_stage(self, directory, edition, prefix=""):
        staged = {prefix + str(p.relative_to(directory)): p.read_bytes()
                  for p in directory.rglob("*") if p.suffix == ".py" or p.name == "hearthav"}
        expected = self.shipped(edition)
        self.assertEqual(set(staged), set(expected.values()))
        for source, target in expected.items():
            with self.subTest(source=source):
                self.assertEqual(staged[target], (ROOT / source).read_bytes())

    def test_desktop_and_portable(self):
        self.assertEqual(self.shipped("desktop"), {
            _paths.source_path(name).relative_to(ROOT).as_posix(): "/" + target for target, name in guard.SOURCES.items()
            if target.endswith(".py") or target == guard.LIB + "/hearthav"
        })
        with tempfile.TemporaryDirectory() as tmp:
            portable.stage(Path(tmp))
            self.check_stage(Path(tmp), "portable")

    def test_setup_bundle_inventory(self):
        with patch.object(sys, "path", sys.path.copy()):
            desktop_sources = runpy.run_path(str(ROOT / "packaging/build-setup.py"))["desktop_sources"]
            bundled = {name for name in desktop_sources() if name.endswith(".py") or name == "hearthav"}
        self.assertEqual(set(self.shipped("setup").values()), bundled)
        self.assertIn("src/setup/gate_eligibility.py", self.shipped("setup"))
        self.assertNotIn("src/setup/gate_eligibility.py", self.shipped("portable"))

    def test_only_desktop_preflight_can_be_missing_from_offline_scanners(self):
        ref = {"kind": "deferred", "target": "scan_preflight.py", "line": 7}
        sources = {"scanner.py": {"references": [ref]}}
        files = {"scanner.py": {"offline": "runtime/scanner.py", "rescue": "scanner.py"}}
        audit_shipments(sources, files)
        ref["kind"] = "module"
        with self.assertRaisesRegex(ValueError, "scanner.py:7.*offline.*rescue"):
            audit_shipments(sources, files)
        ref.update(kind="deferred", target="scan_files.py")
        with self.assertRaisesRegex(ValueError, "scan_files.py missing"):
            audit_shipments(sources, files)
        ref.update(target="scan_preflight.py")
        files["scanner.py"]["portable"] = "scanner.py"
        with self.assertRaisesRegex(ValueError, "portable"):
            audit_shipments(sources, files)

    def test_distinct_sources_cannot_share_an_installed_path(self):
        files = {path: {"rescue": "main.py"} for path in ("boot/main.py", "live/main.py")}
        with self.assertRaisesRegex(ValueError, "both install as main.py"):
            audit_shipments({p: {"references": []} for p in files}, files)

    def test_offline_with_runtime(self):
        def stage(command, **kwargs):
            if command[0] == "sh":
                Path(command[1]).with_name("hearth-engine").write_bytes(b"fixture")
            else:
                self.assertEqual(command[0], "/usr/bin/dpkg-deb")
                self.check_stage(Path(command[-2]), "offline", "/")

        with tempfile.TemporaryDirectory() as tmp, patch.object(sys, "path", sys.path.copy()), \
                patch.object(subprocess, "check_output", return_value="amd64"), \
                patch.object(subprocess, "run", side_effect=stage) as run:
            build = runpy.run_path(str(ROOT / "packaging/build-offline.py"))["build"]
            build(Path(tmp) / "fixture.deb", headers=Path(tmp))
            self.assertEqual(run.call_count, 2)
        for name in recovery.RUNTIME:
            key = _paths.source_path(name).relative_to(ROOT).as_posix()
            self.assertTrue(self.inventory[key]["offline"].endswith("/runtime/" + name))

    def test_rescue_live_payload(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(sys, "path", sys.path.copy()), \
                patch.object(scanner, "inspect_static", return_value=[]):
            root = Path(tmp)
            for stem in ("main", "daily", "bytecode"):
                (root / f"{stem}.cvd").write_bytes(b"fixture")
            stage = runpy.run_path(str(ROOT / "packaging/build-rescue.py"))["stage"]
            stage(root, root)
            self.check_stage(root / "app", "rescue", "/usr/lib/hearthav-rescue/")
            self.assertNotIn("src/audit_policy/guard.py", self.shipped("rescue"))
