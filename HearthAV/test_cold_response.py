#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Cold response integration on disposable files. All native verdicts here are fixtures."""
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guard
import notify
import response
import scanner
import test_response


class Cold(unittest.TestCase):
    def replace(self, obj, key, **kwargs):
        change = patch.object(obj, key, **kwargs)
        self.addCleanup(change.stop)
        return change.start()

    def setUp(self):
        test_response.Responses.setUp(self)
        now = int(time.time())
        self.health = dict(healthy=True, unit_checks_pending=False, checked_at=now)
        self.monitor = dict(pid=123, updated=now, engine="1.5.5", db_time=now, database=42,
                            protections=self.config, audit=dict(valid=True))
        self.replace(guard, "health", return_value=self.health)
        self.verify = self.replace(guard, "verify", return_value=dict(ok=True, manifest="installed"))
        self.replace(notify, "load", return_value=self.monitor)
        self.replace(notify, "MANAGED", new=True)
        self.replace(scanner, "database_stamp", return_value=("stable",))
        self.candidate = self.replace(scanner, "daily_candidate", return_value=True)
        self.fast = self.replace(scanner, "DailyEngine")
        self.full = self.replace(scanner, "Engine")
        for factory in (self.fast, self.full):
            worker = Mock(info=dict(db_time=now, database=42), db=("stable",))
            worker.proc.poll.return_value = None
            worker.sock.fileno.return_value = 5
            worker.scan.return_value = ("match", self.rule)
            factory.return_value.__enter__.return_value = worker
        self.worker = self.fast.return_value.__enter__.return_value
        self.normal = self.full.return_value.__enter__.return_value

    def test_exact_match_reauthenticated_in_transaction(self):
        self.assertEqual(response.run(), 0)
        self.fast.assert_called_once()
        self.full.assert_not_called()
        self.worker.scan.assert_called_once()
        self.assertGreaterEqual(self.worker.current.call_count, 3)
        self.assertFalse(self.path.exists())
        self.assertTrue(self.log.integrity()["valid"])

    def test_unsupported_uses_full_worker(self):
        self.candidate.return_value = False
        self.assertEqual(response.run(), 0)
        self.fast.assert_not_called()
        self.normal.scan.assert_called_once()
        self.assertFalse(self.path.exists())

    def test_missed_verdict_requires_full_rescan(self):
        self.worker.scan.return_value = None
        self.normal.scan.return_value = ("match", self.rule + ".Other")
        self.assertEqual(response.run(), 2)
        self.worker.scan.assert_called_once()
        self.normal.scan.assert_called_once()
        self.assertTrue(self.path.exists())

    def test_narrow_worker_failure_before_fallback(self):
        self.worker.scan.side_effect = RuntimeError("lost worker")
        def full_scan(fd):
            self.fast.return_value.__exit__.assert_called_once()
            return "match", self.rule
        self.normal.scan.side_effect = full_scan
        self.assertEqual(response.run(), 0)
        self.assertFalse(self.path.exists())

    def test_guard_failure_does_not_launch_any_engine(self):
        self.verify.return_value = dict(ok=False)
        self.assertEqual(response.run(), 2)
        self.fast.assert_not_called()
        self.full.assert_not_called()
        self.assertTrue(self.path.exists())

    def test_manifest_change_during_narrow_scan_blocks_action(self):
        def change(fd):
            self.verify.return_value = dict(ok=True, manifest="changed")
            return "match", self.rule
        self.worker.scan.side_effect = change
        self.assertEqual(response.run(), 2)
        self.full.assert_not_called()
        self.assertTrue(self.path.exists())

    def test_rotation_after_fallback_blocks_action(self):
        self.worker.supports.return_value = False
        def change(fd):
            self.monitor["database"] += 1
            return "match", self.rule
        self.normal.scan.side_effect = change
        self.assertEqual(response.run(), 2)
        self.assertTrue(self.path.exists())

    def test_no_restart_on_late_authorization_failure(self):
        self.worker.current.side_effect = [None, None, ValueError("database replaced")]
        self.assertEqual(response.run(), 2)
        self.full.assert_not_called()
        self.assertTrue(self.path.exists())
        self.assertTrue(self.log.integrity()["valid"])

    def test_on_demand_relay_never_starts_a_warm_job(self):
        self.replace(notify, "ON_DEMAND", new=True)
        launch = self.replace(notify, "launch")
        relay = notify.WarmRelay()
        self.assertEqual(relay.check({}, self.health, self.monitor, int(time.time())), (False, None))
        self.assertTrue(relay.opted_in)
        launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
