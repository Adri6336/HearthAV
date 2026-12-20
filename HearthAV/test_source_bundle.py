# SPDX-License-Identifier: GPL-2.0-only
"""The source launcher must not silently select an older adjacent installer."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import portable


class SourceBundle(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)
        self.source = self.home / "Hearth AV"
        self.bundle = self.home / "HearthAV-Setup.run"
        portable.stage(self.source)
        for name in ("install.sh", "setup_desktop.py", "setup_ui.py", "setup_core.py",
                     "steam.py", "freshclam_status.py", "build-setup.py"):
            shutil.copyfile(ROOT / name, self.source / name)
        subprocess.run([sys.executable, "-IB", self.source / "build-setup.py", self.bundle],
                       check=True, cwd="/", env={"HOME": str(self.home)})

    def launch(self, script=None):
        return subprocess.run(["/bin/sh", script or self.source / "install.sh", "--version"],
                              capture_output=True, env={"HOME": str(self.home)}, cwd="/", timeout=15)

    def test_current_bundle_and_stale_checkout(self):
        direct = self.launch(self.bundle)
        self.assertEqual(direct.returncode, 0, direct.stderr)
        self.assertTrue(direct.stdout.startswith(b"HearthAV "))
        matched = self.launch()
        self.assertEqual(matched.returncode, 0, matched.stderr)
        self.assertEqual(matched.stdout, direct.stdout)
        with (self.source / "scanner.py").open("a") as source:
            source.write("\n# newer scanner\n")
        stale = self.launch()
        self.assertNotEqual(stale.returncode, 0)
        self.assertIn(b"build-release.sh", stale.stderr)
        self.assertEqual(self.launch(self.bundle).stdout, direct.stdout)

    def test_legacy_and_unreadable_archives_cannot_run(self):
        with zipfile.ZipFile(self.bundle, "a") as legacy:
            legacy.comment = b""
        self.assertNotEqual(self.launch().returncode, 0)
        self.bundle.write_bytes(b"#!/bin/sh\necho unexpected\n")
        damaged = self.launch()
        self.assertNotEqual(damaged.returncode, 0)
        self.assertNotIn(b"unexpected", damaged.stdout)
        self.assertNotIn(b"Traceback", damaged.stderr)
