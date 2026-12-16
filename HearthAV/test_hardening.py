#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
import os
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_mcp
import guard
import monitor


class Hardening(unittest.TestCase):
    def test_snapshot_during_checks(self):
        tasks = monitor.Queue()
        worker = monitor.Scans(tasks, lambda *a: True)
        def run():
            for i in range(5000):
                worker.check(i, None)
        with patch.object(monitor, "inspect_file", return_value=([("review","test")], "", (1,))):
            thread = threading.Thread(target=run)
            thread.start()
            while thread.is_alive():
                worker.invalidate()
                counts = worker.summary()[0]
                self.assertGreaterEqual(counts.get("checked",0), counts.get("review",0))
                time.sleep(.0001)
            thread.join()
        self.assertEqual(worker.summary()[0], {"checked":5000, "review":5000})

    def test_drops(self):
        tasks = monitor.Queue()
        for i in range(25005):
            tasks.submit(i, True)
        self.assertEqual(tasks.load(), (0, 25000))
        self.assertEqual((tasks.take_drops(), tasks.take_drops()), (5, 0))

    def test_health_owner(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(guard, "RUNTIME", Path(tmp)/"health"), \
             patch.object(guard.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())):
            guard.atomic(guard.RUNTIME, dict(healthy=True, checked_at=time.time()), 0o644)
            self.assertTrue(guard.health()["healthy"])
            guard.RUNTIME.chmod(0o666)
            self.assertFalse(guard.health()["healthy"])
            guard.RUNTIME.chmod(0o644)
            Path(tmp).chmod(0o777)
            self.assertFalse(guard.health()["healthy"])

    def test_private_decisions(self):
        with self.assertRaises(ValueError):
            audit_mcp.Server(True, True)


if __name__ == "__main__":
    unittest.main()
