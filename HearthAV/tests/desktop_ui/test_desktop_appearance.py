# SPDX-License-Identifier: GPL-2.0-only
"""Run the GTK review on an explicit test display, in an isolated subprocess per layout."""
import os
from pathlib import Path
import subprocess
import sys
import unittest


@unittest.skipUnless(os.environ.get("HEARTHAV_GTK_TESTS") == "1", "requires an isolated GTK test display")
class DesktopAppearance(unittest.TestCase):
    def check_ui(self, *args):
        try:
            import gi
            gi.require_foreign("cairo")
        except ImportError:
            extra = []
        else:
            extra = ["--contrast"]
        result = subprocess.run(
            [sys.executable, "-IB", Path(__file__).with_name("appearance_review.py"), *extra, *args],
            env={**os.environ, "G_DEBUG": "fatal-criticals"},
            capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse("Gtk-WARNING" in result.stderr, result.stderr)
        self.assertEqual(result.stdout.count("reopen OK"), 7)
        if extra:
            self.assertEqual(result.stdout.count("16 rendered labels"), 7)
            self.assertEqual(result.stdout.count("4 offline labels"), 7)
            self.assertEqual(result.stdout.count("2 selected alert counts"), 7)
        self.assertIn("failure recovery OK", result.stdout)

    def test_normal(self):
        self.check_ui()

    def test_compact(self):
        self.check_ui("--size", "800", "600")

    def test_large_text(self):
        self.check_ui("--scale", "1.25")

    def test_large_text_large_window(self):
        self.check_ui("--scale", "1.5", "--size", "1280", "800")

    def test_wide(self):
        self.check_ui("--size", "1440", "900")
