# SPDX-License-Identifier: GPL-2.0-only
"""Cross-check the static Python shipment ledger against the actual local staging code."""
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import guard
import portable
import recovery
import scanner
from tools.shipments import python_shipments

ROOT = Path(__file__).resolve().parent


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
            name: "/" + target for target, name in guard.SOURCES.items()
            if target.endswith(".py") or target == guard.LIB + "/hearthav"
        })
        with tempfile.TemporaryDirectory() as tmp:
            portable.stage(Path(tmp))
            self.check_stage(Path(tmp), "portable")

    def test_offline_with_runtime(self):
        def stage(command, **kwargs):
            if command[0] == "sh":
                Path(command[1]).with_name("hearth-engine").write_bytes(b"fixture")
            else:
                self.assertEqual(command[0], "dpkg-deb")
                self.check_stage(Path(command[-2]), "offline", "/")

        with tempfile.TemporaryDirectory() as tmp, patch.object(sys, "path", sys.path.copy()), \
                patch.object(subprocess, "check_output", return_value="amd64"), \
                patch.object(subprocess, "run", side_effect=stage) as run:
            build = runpy.run_path(str(ROOT / "build-offline.py"))["build"]
            build(Path(tmp) / "fixture.deb", headers=Path(tmp))
            self.assertEqual(run.call_count, 2)
        for name in recovery.RUNTIME:
            self.assertTrue(self.inventory[name]["offline"].endswith("/runtime/" + name))

    def test_rescue_live_payload(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(sys, "path", sys.path.copy()), \
                patch.object(scanner, "inspect_static", return_value=[]):
            root = Path(tmp)
            for stem in ("main", "daily", "bytecode"):
                (root / f"{stem}.cvd").write_bytes(b"fixture")
            stage = runpy.run_path(str(ROOT / "build-rescue.py"))["stage"]
            stage(root, root)
            self.check_stage(root / "app", "rescue", "/usr/lib/hearthav-rescue/")
            self.assertNotIn("guard.py", self.shipped("rescue"))
