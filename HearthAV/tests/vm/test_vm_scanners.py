# SPDX-License-Identifier: GPL-2.0-only
"""Keep the offline service fixtures aligned with the installed scanner."""
import json
from pathlib import Path
import runpy
import tempfile
import unittest

from .quarantine import check_full_engine


HERE = Path(__file__).resolve().parent
BASE = [b"/usr/lib/hearthav/hearth-engine", b"/tmp/hearthav-fixture"]


class GuestScanners(unittest.TestCase):
    def test_full_worker_modes(self):
        check_full_engine(BASE, live_channel=False)
        check_full_engine(BASE + [b"--monitor", b"9"], live_channel=True)
        for live in (False, True):
            for options in ([b"--daily-hash"], [b"--daily-pattern"], [b"--allow-community-db"],
                            [b"--monitor", b"2"], [b"--monitor", b"x"], [b"--monitor", b"2147483648"],
                            [b"--monitor", b"8", b"--daily-hash"], [] if live else [b"--monitor", b"9"]):
                with self.subTest(options=options, live=live), self.assertRaises(RuntimeError):
                    check_full_engine(BASE + options, live_channel=live)

    @unittest.skipUnless((HERE.parents[1]/"src").is_dir(), "Requires the domain source tree")
    def test_watchdog_stages_installed_desktop(self):
        with tempfile.TemporaryDirectory() as directory:
            lib = Path(directory)
            runpy.run_path(str(HERE/"check-watchdog.py"))["stage_modules"](lib)
            manifest = json.loads((lib/"shipping_manifest.json").read_text(encoding="ascii"))
            self.assertEqual({p.name for p in lib.glob("*.py")}, set(manifest["desktop_py"]) - {"hearthav"})
            self.assertTrue({"monitor.py", "guard.py", "response.py"} <= set(manifest["desktop_py"]))
            self.assertFalse((lib/"hearthav").exists())
