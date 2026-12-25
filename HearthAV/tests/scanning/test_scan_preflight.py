# SPDX-License-Identifier: GPL-2.0-only
"""Desktop preflight must stay independent of response and optional for offline scans."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import guard
import portable
import recovery
import scan_preflight
import scanner


class ScanPreflight(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_use_explicit_state_and_ignore_untrusted_heartbeat(self):
        path = self.root / "status.json"
        report = dict(pid=os.getpid(), phase="Monitoring", updated=time.time())
        path.write_text(json.dumps(report))
        path.chmod(0o600)
        with patch.object(scanner, "STATE", self.root), \
                patch.object(scan_preflight, "memory_headroom", return_value=0) as estimate:
            with self.assertRaisesRegex(RuntimeError, "memory"):
                scanner.check_manual_memory()
            estimate.assert_called_once_with(manual=True)
            estimate.reset_mock()
            os.link(path, self.root / "other")
            scanner.check_manual_memory()
            estimate.assert_not_called()

    def test_missing_process_is_inactive(self):
        path = self.root / "status.json"
        path.write_text(json.dumps(dict(pid=42, updated=time.time(), active=True)))
        path.chmod(0o600)
        with patch.object(os, "kill", side_effect=ProcessLookupError) as probe:
            self.assertFalse(scan_preflight.monitor_status(self.root)["active"])
            probe.assert_called_once_with(42, 0)

    def test_staged_scanner_imports(self):
        self.assertEqual(guard.SOURCES[guard.LIB + "/scan_preflight.py"], "scan_preflight.py")
        desktop = self.root / "desktop"
        portable.stage(desktop)
        offline = self.root / "offline"
        offline.mkdir()
        self.assertNotIn("scan_preflight.py", recovery.RUNTIME)
        for name in recovery.RUNTIME:
            shutil.copyfile(_paths.source_path(name), offline / name)
        code = """import sys
sys.path.insert(0, sys.argv[1])
import scanner
assert "scan_preflight" not in sys.modules
if sys.argv[2] == "desktop":
    scanner.check_manual_memory()
    assert "scan_preflight" in sys.modules
else:
    scanner._load_probe()
    assert "guard" not in sys.modules
assert not {"events", "response", "notify", "voices"} & sys.modules.keys()
"""
        for folder in (desktop, offline):
            with self.subTest(edition=folder.name):
                run = subprocess.run([sys.executable, "-IBS", "-c", code, folder, folder.name],
                                     env={"HOME": str(self.root)}, cwd="/", capture_output=True,
                                     text=True, timeout=15)
                self.assertEqual(run.returncode, 0, run.stderr)
