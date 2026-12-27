# SPDX-License-Identifier: GPL-2.0-only
"""Run the GTK review on an explicit test display, in an isolated subprocess per layout."""
import os
from pathlib import Path
import subprocess
import sys
import unittest


@unittest.skipUnless(os.environ.get("HEARTHAV_GTK_TESTS") == "1", "requires an isolated GTK test display")
class DesktopAppearance(unittest.TestCase):
    def run_review(self, script, *args):
        try:
            import gi
            gi.require_foreign("cairo")
        except ImportError:
            extra = []
        else:
            extra = ["--contrast"]
        result = subprocess.run(
            [sys.executable, "-IB", Path(__file__).with_name(script), *extra, *args],
            env={**os.environ, "G_DEBUG": "fatal-criticals"},
            capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse("Gtk-WARNING" in result.stderr, result.stderr)
        self.assertNotIn("Traceback", result.stderr, result.stderr)
        return result.stdout, bool(extra)

    def check_ui(self, *args):
        output, contrast = self.run_review("appearance_review.py", *args)
        self.assertEqual(output.count("reopen OK"), 7)
        if contrast:
            self.assertEqual(output.count("16 rendered labels"), 7)
            self.assertEqual(output.count("4 offline labels"), 7)
            self.assertEqual(output.count("2 selected alert counts"), 7)
        self.assertIn("failure recovery OK", output)

    def test_inspector(self):
        output, contrast = self.run_review("inspector_review.py")
        self.assertIn("standalone theme refresh, fallback and pagination OK", output)
        self.assertIn("compact and large text OK", output)
        self.assertEqual(output.count("6 verdicts and confirmations OK"), 7)
        if contrast:
            self.assertEqual(output.count("82 labels, minimum"), 7)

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
