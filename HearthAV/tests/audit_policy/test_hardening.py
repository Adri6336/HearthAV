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
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit_mcp
import guard
import monitor
import notify


class Hardening(unittest.TestCase):
    def test_live_review_can_advance_sampling_without_displacing_periodic_work(self):
        with tempfile.TemporaryDirectory() as folder:
            service = monitor.Monitor(Mock(), [Path(folder)], [], [])
            self.addCleanup(service.watches.close)
            service.processes.check = Mock(return_value=4)
            service.sample_processes(10)
            sample = Path(folder)/"inert.py"
            sample.write_bytes(b"key4.db requests.post(")
            release = threading.Event()
            with patch.object(monitor, "digest", side_effect=lambda *_: release.wait(3)):
                service.quick.start()
                try:
                    service.quick.submit(sample)
                    self.assertTrue(service.quick.urgent.wait(2))
                    service.sample_processes(10.1)
                    self.assertEqual(service.processes.check.call_count, 2)
                    for _ in range(100):
                        service.quick.urgent.set()
                        service.sample_processes(10.2)
                    self.assertEqual(service.processes.check.call_count, 2)
                    service.sample_processes(13)
                    self.assertEqual(service.processes.check.call_count, 3)
                finally:
                    service.quick.stop = True
                    release.set()
                    service.quick.join(3)

    def test_extra_checks_respect_controls(self):
        service = monitor.Monitor(Mock(), [], [], [])
        self.addCleanup(service.watches.close)
        service.processes.check = Mock()
        service.process_at = 200
        for key in ("economy", "deep_review", "watch_processes"):
            service.settings = monitor.preferences.DEFAULTS.copy()
            service.power["economy"] = key == "economy"
            if key != "economy":
                service.settings[key] = False
            service.quick.urgent.set()
            service.sample_processes(100)
        service.processes.check.assert_not_called()

    def test_snapshot_during_checks(self):
        tasks = monitor.Queue()
        worker = monitor.Scans(tasks, lambda *a: True)

        def run():
            for i in range(5000):
                worker.check(i, None)

        with patch.object(monitor, "inspect_file", return_value=([("review", "test")], "", (1,))):
            thread = threading.Thread(target=run)
            thread.start()
            while thread.is_alive():
                worker.invalidate()
                counts = worker.summary()[0]
                self.assertGreaterEqual(counts.get("checked", 0), counts.get("review", 0))
                time.sleep(0.0001)
            thread.join()
        self.assertEqual(worker.summary()[0], {"checked": 5000, "review": 5000})

    def test_drops(self):
        tasks = monitor.Queue()
        for i in range(25005):
            tasks.submit(i, True)
        self.assertEqual(tasks.load(), (0, 25000))
        self.assertEqual((tasks.take_drops(), tasks.take_drops()), (5, 0))

    def test_health_owner(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            guard, "RUNTIME", Path(tmp) / "health"
        ), patch.object(guard.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=os.getuid())):
            guard.atomic(guard.RUNTIME, dict(healthy=True, checked_at=time.time()), 0o644)
            self.assertTrue(guard.health()["healthy"])
            guard.RUNTIME.chmod(0o666)
            self.assertFalse(guard.health()["healthy"])
            guard.RUNTIME.chmod(0o644)
            Path(tmp).chmod(0o777)
            self.assertFalse(guard.health()["healthy"])

    def test_only_initial_checkpoint_deferred(self):
        health = dict(healthy=True, checked_at=100, unit_checks_pending=True)
        status = dict(
            pid=17, started=100, updated=100, audit=dict(valid=False, issue="checkpoint_unavailable")
        )
        with patch.object(notify, "send", return_value=True) as send:
            notify.alarms({}, health, status, 105)
            send.assert_not_called()
            self.assertTrue(notify.issues(health, status, 105))
            notify.alarms({}, health, status, 126)
            send.assert_called_once()
            status["audit"]["issue"] = "checkpoint_mismatch"
            notify.alarms({}, health, status, 105)
            self.assertEqual(send.call_count, 2)
            status["audit"] = None
            notify.alarms({}, health, status, 105)
            self.assertEqual(send.call_count, 3)

    def test_shutdown_is_not_failure(self):
        issues = ["monitor_inactive", "updates_inactive", "guard_override"]
        with patch.object(guard.subprocess, "run") as run:
            for state in ("running", "degraded", "", "initializing"):
                run.return_value.stdout = state
                self.assertEqual(guard.during_shutdown(issues, []), issues)
            run.return_value.stdout = "stopping\n"
            self.assertEqual(guard.during_shutdown(issues, []), ["guard_override"])
            self.assertEqual(
                guard.during_shutdown(issues, ["updates_inactive"]),
                ["updates_inactive", "guard_override"],
            )
            run.side_effect = OSError()
            self.assertEqual(guard.during_shutdown(issues, []), issues)

    def test_private_decisions(self):
        with self.assertRaises(ValueError):
            audit_mcp.Server(True, True)


if __name__ == "__main__":
    unittest.main()
