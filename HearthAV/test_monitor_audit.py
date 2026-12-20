# SPDX-License-Identifier: GPL-2.0-only
"""Monitor safety and recovery with inert temporary files and simulated workers."""
import hashlib
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import inspection
import monitor


class Preview(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "note"
        self.path.write_bytes(b"appointment at noon")
        self.sha = hashlib.sha256(self.path.read_bytes()).hexdigest()
        self.emit = Mock()
        self.quick = monitor.EarlyReview(self.emit)

    def test_rule_failure_preserves_review_and_later_work(self):
        with patch.object(monitor, "rules", side_effect=[RuntimeError("private detail"), ["second"]]), \
             patch.object(monitor.hearthprobe, "inspect_bytes", return_value=["other review"]):
            self.quick.inspect(self.path)
            self.quick.inspect(self.path)
        self.emit.assert_any_call("error", self.path, inspection.RULES_FAILED)
        self.emit.assert_any_call("review", self.path, "other review", self.sha)
        self.emit.assert_any_call("review", self.path, "second", self.sha)
        self.assertEqual(self.emit.call_count, 3)
        self.assertNotIn("private detail", str(self.emit.call_args_list))

    def test_directory_failure_preserves_earlier_review(self):
        with patch.object(monitor, "rules", return_value=["independent"]), \
             patch.object(inspection, "archive_stores", side_effect=RuntimeError("private member")):
            self.quick.inspect(self.path)
        self.emit.assert_any_call("error", self.path, inspection.ARCHIVE_PARTIAL)
        self.emit.assert_any_call("review", self.path, "independent", self.sha)
        self.assertNotIn("private member", str(self.emit.call_args_list))

    def test_only_unknown_fast_results_restore_small_file_preview(self):
        self.quick.fast_enabled = True
        self.quick.fast = Mock()
        self.quick.fast.check.side_effect = [None, OSError("worker unavailable"), True, False]
        with patch.object(monitor, "rules", return_value=[]), \
             patch.object(monitor.hearthprobe, "inspect_bytes", return_value=["preview"]) as preview:
            for expected in (1, 2, 2, 2):
                self.quick.inspect(self.path)
                self.assertEqual(preview.call_count, expected)
        self.emit.assert_any_call("review", self.path, "preview", self.sha)
        self.emit.assert_any_call("review", self.path, monitor.core_alerts.UNIFIED["fusion.yara"], self.sha)
        self.emit.assert_any_call("error", "HearthAV", monitor.core_alerts.UNIFIED["coverage.fast_scan"])


class Learning(unittest.TestCase):
    def test_only_monitoring_workers_can_train_on_a_recent_report(self):
        session = monitor.Monitor(Mock(), roots=[], bulk=[], startup=(), processes=False)
        self.addCleanup(session.watches.close)
        session.integrity = {"valid": True}
        session.unified.status = {}
        session.worker.phase = "Monitoring"
        session.worker.is_alive = Mock(return_value=True)
        session.quick.is_alive = Mock(return_value=True)
        report = dict(engine="test", signatures=3, database=42, db_time=int(time.time()))

        def refresh(changes=None):
            session.refresh_learning(report | (changes or {}), periodic=False)
            return session.profile.paused

        self.assertFalse(refresh())
        for obj, field, value in (
                (session.worker, "phase", "Loading signatures"),
                (session.worker, "phase", "Scanner stopped"),
                (session.worker, "fatal", "stopped"),
                (session.worker, "is_alive", lambda: False),
                (session.quick, "is_alive", lambda: False),
                (session.worker, "last_progress", time.monotonic() - 181),
                (session, "stop", True)):
            with self.subTest(field=field, value=value), patch.object(obj, field, value):
                self.assertTrue(refresh())
                session.profile.score("file", field, [0.] * 12, True, "balanced")
                self.assertEqual(session.profile.models["file"].samples, 0)
            self.assertFalse(refresh())
        for metadata in (dict(signatures=0), dict(database=0), dict(db_time=None),
                         dict(db_time=time.time()+3700), dict(on_demand=True)):
            with self.subTest(metadata=metadata):
                self.assertTrue(refresh(metadata))
        self.assertFalse(refresh())
        session.profile.score("file", "recovered", [0.] * 12, True, "balanced")
        self.assertEqual(session.profile.models["file"].samples, 1)


class CachedInspection(unittest.TestCase):
    def setUp(self):
        self.session = monitor.Monitor(Mock(), roots=[], bulk=[], startup=(), processes=False)
        self.addCleanup(self.session.watches.close)
        self.path = Path("ordinary-note")
        self.tag = (12, 23, 53, 90, 754)
        self.worker = self.session.worker

    def change(self, **changes):
        snapshot = (dict(valid=True), self.session.settings | changes)
        with patch.object(monitor.preferences, "snapshot", return_value=snapshot), \
             patch.object(monitor.preferences, "battery", return_value=False):
            self.session.configure()

    def test_results_follow_inspection_preferences_only(self):
        with patch.object(monitor, "inspect_file", return_value=([], "", self.tag)) as inspect:
            self.change(deep_review=False)
            self.worker.check(self.path, Mock())
            self.assertFalse(inspect.call_args.kwargs["deep"])
            self.change(energy="economy", process_seconds=10, bash_inspector=True)
            self.assertTrue(self.worker.cached(self.path, self.tag))
            for settings in (dict(deep_review=True), dict(sensitivity="cautious"), dict(learn=False), dict(learn=True)):
                self.change(**settings)
                with self.subTest(change=settings):
                    self.assertFalse(self.worker.cached(self.path, self.tag))
                self.worker.check(self.path, Mock())
                self.assertTrue(self.worker.cached(self.path, self.tag))

    def test_in_flight_result_cannot_repopulate_invalidated_cache(self):
        for invalidate in (self.worker.invalidate, lambda: self.change(deep_review=True)):
            self.change(deep_review=False)

            def inspect(*args, **kwargs):
                self.assertFalse(kwargs["deep"])
                invalidate()
                return [], "", self.tag

            with self.subTest(invalidate=invalidate), patch.object(monitor, "inspect_file", side_effect=inspect):
                self.worker.check(self.path, Mock())
                self.assertFalse(self.worker.cached(self.path, self.tag))
