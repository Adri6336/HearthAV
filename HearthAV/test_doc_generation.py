# SPDX-License-Identifier: GPL-2.0-only
"""Verify auto-generated architecture/security docs remain in sync with live code."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parent
GEN_DOCS = ROOT / "tools" / "gen_docs.py"
MANIFEST = ROOT / "docs" / "subsystems.json"


class AutoDocumentationDrift(unittest.TestCase):
    def test_generated_docs_and_links_are_fresh(self):
        if not GEN_DOCS.is_file() or not MANIFEST.is_file():
            self.skipTest("Running outside full repository checkout (no docs/tools tree).")
        res = subprocess.run(
            [sys.executable, "-IB", str(GEN_DOCS), "--check"],
            cwd=ROOT.parent,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, msg=f"{res.stdout}\n{res.stderr}")
        self.assertIn("0 broken", res.stdout)


if __name__ == "__main__":
    unittest.main()
