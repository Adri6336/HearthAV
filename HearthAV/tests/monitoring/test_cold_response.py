#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Cold response integration on disposable files. All native verdicts here are fixtures."""
from pathlib import Path
import hashlib
import sys
import time
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import guard
import notify
import preferences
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
        self.monitor = dict(pid=123, updated=now, phase="Monitoring", engine="1.5.5", db_time=now, database=42,
                            protections=self.config, audit=dict(valid=True))
        self.replace(guard, "health", return_value=self.health)
        self.verify = self.replace(guard, "verify", return_value=dict(ok=True, manifest="installed"))
        self.replace(notify, "load", return_value=self.monitor)
        self.replace(notify, "MANAGED", new=True)
        self.replace(scanner, "database_stamp", return_value=("stable",))
        self.candidate = self.replace(scanner, "daily_candidate", return_value=True)
        self.pattern_candidate = self.replace(scanner, "daily_pattern_candidate", return_value=False)
        self.fast = self.replace(scanner, "DailyEngine")
        self.pattern = self.replace(scanner, "DailyPatternEngine")
        self.full = self.replace(scanner, "Engine")
        for factory in (self.fast, self.pattern, self.full):
            worker = Mock(info=dict(db_time=now, database=42), db=("stable",))
            worker.proc.poll.return_value = None
            worker.sock.fileno.return_value = 5
            worker.scan.return_value = ("match", self.rule)
            factory.return_value.__enter__.return_value = worker
        self.worker = self.fast.return_value.__enter__.return_value
        self.pattern_worker = self.pattern.return_value.__enter__.return_value
        self.normal = self.full.return_value.__enter__.return_value

    def add_request(self, name):
        path = self.path.with_name(name)
        content = ("inert " + name).encode()
        path.write_bytes(content)
        path.chmod(0o600)
        digest = hashlib.sha256(content).hexdigest()
        self.log.emit("match", path, self.rule, digest)
        self.assertTrue(response.request(self.log, path, digest, self.rule, self.config))
        return path, digest

    def test_pause_requires_full_worker_for_hash_and_pattern_candidates(self):
        self.config.update(pause_process=True)
        preferences.save(self.config, self.log)
        for is_hash in (True, False):
            self.candidate.return_value = is_hash
            self.pattern_candidate.return_value = True
            path, _ = self.add_request(f"combined-{is_hash}")
            ident = self.log.recent(with_ids=True)[0][5]
            with self.subTest(is_hash=is_hash), response.OnDemand() as job:
                response.handle(self.log, job, ident)
            self.assertFalse(path.exists())
        self.assertEqual(self.normal.scan.call_count, 2)
        self.fast.assert_not_called()
        self.pattern.assert_not_called()

    def test_incomplete_daily_confirmation_requires_full_check(self):
        original = scanner.inspect_file
        def independent(path, engine):
            findings, sha, tag = original(path, engine)
            if engine is self.worker:
                findings.append(("review", "Result / incomplete: coverage"))
            return findings, sha, tag

        self.normal.scan.return_value = None
        with patch.object(scanner, "inspect_file", side_effect=independent):
            self.assertEqual(response.run(), 2)
        self.worker.scan.assert_called_once()
        self.normal.scan.assert_called_once()
        self.assertTrue(self.path.exists())
        self.assertTrue(self.log.integrity()["valid"])

    def test_pattern_selection_repeated_for_each_file(self):
        self.candidate.return_value = False
        self.pattern_candidate.return_value = True
        second, digest = self.add_request("second")
        self.assertEqual(response.run(), 0)
        self.fast.assert_not_called()
        self.full.assert_not_called()
        self.pattern.assert_called_once()
        self.assertEqual(self.pattern_worker.supports.call_args_list,
                         [call(self.sha, self.rule), call(digest, self.rule)])
        self.assertEqual(self.pattern_worker.scan.call_count, 2)
        self.assertGreaterEqual(self.pattern_worker.current.call_count, 6)
        self.assertFalse(self.path.exists() or second.exists())
        self.assertTrue(self.log.integrity()["valid"])

    def test_mixed_batch_retires_each_family_before_switch(self):
        self.candidate.side_effect = [True, False, True]
        self.pattern_candidate.return_value = True
        second, sha2 = self.add_request("second")
        third, sha3 = self.add_request("third")
        def pattern():
            self.fast.return_value.__exit__.assert_called_once()
            return self.pattern.return_value
        def fast():
            if self.fast.call_count == 2:
                self.pattern.return_value.__exit__.assert_called_once()
            return self.fast.return_value
        self.pattern.side_effect = pattern
        self.fast.side_effect = fast
        self.assertEqual(response.run(), 0)
        self.assertEqual(self.fast.call_count, 2)
        self.pattern.assert_called_once()
        self.pattern_worker.supports.assert_called_once_with(sha2, self.rule)
        self.assertEqual(self.worker.supports.call_args_list,
                         [call(self.sha, self.rule), call(sha3, self.rule)])
        self.full.assert_not_called()
        self.assertFalse(any(p.exists() for p in (self.path, second, third)))

    def test_change_while_switching_workers_aborts(self):
        self.candidate.side_effect = [True, False]
        self.pattern_candidate.return_value = True
        second, _ = self.add_request("second")
        def withdraw(*args):
            self.health["healthy"] = False
            return False
        self.fast.return_value.__exit__.side_effect = withdraw
        with self.assertRaisesRegex(ValueError, "Unverified response queue"):
            response.run()
        self.pattern.assert_not_called()
        self.full.assert_not_called()
        self.assertFalse(self.path.exists())
        self.assertTrue(second.exists())

    def test_different_pattern_requires_complete_rescan(self):
        self.candidate.return_value = False
        self.pattern_candidate.return_value = True
        self.pattern_worker.scan.return_value = ("match", self.rule + ".Other")
        self.normal.scan.return_value = None
        self.assertEqual(response.run(), 2)
        self.pattern_worker.scan.assert_called_once()
        self.pattern.return_value.__exit__.assert_called_once()
        self.normal.scan.assert_called_once()
        self.assertTrue(self.path.exists())

    def test_pattern_late_authorization_failure_cannot_fall_back(self):
        self.candidate.return_value = False
        self.pattern_candidate.return_value = True
        self.pattern_worker.current.side_effect = [None, None, ValueError("replaced")]
        self.assertEqual(response.run(), 2)
        self.pattern_worker.scan.assert_called_once()
        self.full.assert_not_called()
        self.assertTrue(self.path.exists())
        self.assertTrue(self.log.integrity()["valid"])

    def test_exact_match_reauthenticated_in_transaction(self):
        self.assertEqual(response.run(), 0)
        self.fast.assert_called_once()
        self.pattern_candidate.assert_not_called()
        self.pattern.assert_not_called()
        self.full.assert_not_called()
        self.worker.scan.assert_called_once()
        self.assertGreaterEqual(self.worker.current.call_count, 3)
        self.assertFalse(self.path.exists())
        self.assertTrue(self.log.integrity()["valid"])

    def test_unsupported_uses_full_worker(self):
        self.candidate.return_value = False
        self.assertEqual(response.run(), 0)
        self.fast.assert_not_called()
        self.pattern.assert_not_called()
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

    def test_monitor_phase_required_before_loading_verifier(self):
        self.monitor.pop("phase")
        for phase in (None, "Loading signatures", "Scanner stopped", "other"):
            with self.subTest(phase=phase):
                if phase:
                    self.monitor["phase"] = phase
                with response.OnDemand() as job, self.assertRaisesRegex(ValueError, "Unverified on-demand"):
                    response.handle(self.log, job, self.ident)
                self.assertTrue(self.path.exists())
        self.assertEqual(response.pending(self.log, response.LIMIT), [self.ident])
        self.fast.assert_not_called()
        self.full.assert_not_called()

    def test_monitor_reload_during_independent_scan_prevents_move(self):
        def change(fd):
            self.monitor["phase"] = "Loading signatures"
            return "match", self.rule

        self.worker.scan.side_effect = change
        self.assertEqual(response.run(), 2)
        self.assertTrue(self.path.exists())
        self.assertTrue(self.log.integrity()["valid"])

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
