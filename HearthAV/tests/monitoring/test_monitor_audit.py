# SPDX-License-Identifier: GPL-2.0-only
"""Monitor safety and recovery with inert temporary files and simulated workers."""
import hashlib
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import inspection
import monitor
import monitor_cache
import scanner


class SessionStop(unittest.TestCase):
    def test_worker_start_timeout_identifies_the_phase_and_reaps_the_child(self):
        db = [(base + ".cvd", scanner.stamp(Path(__file__).stat())) for base in ("main", "daily", "bytecode")]
        for daily, seconds in ((False, 120), (True, 15), (False, 540)):
            with self.subTest(daily=daily, seconds=seconds):
                child = Mock()
                child.poll.return_value = None
                with patch.object(scanner, "database_stamp", return_value=db), \
                        patch.object(scanner.subprocess, "Popen", return_value=child), \
                        patch.object(scanner, "_load_probe"), \
                        patch.object(scanner.Engine, "_daily", daily), \
                        patch.object(scanner.Engine, "receive", side_effect=TimeoutError("timed out")), \
                        self.assertRaisesRegex(TimeoutError, f"ClamAV startup timed out after {seconds} s"):
                    scanner.Engine(startup_timeout=120 if daily else seconds)
                child.terminate.assert_called_once()
                child.wait.assert_called_once_with(timeout=2)

    def test_non_scanning_response_import_defers_probe_until_worker_start(self):
        source = Path(__file__).resolve().parents[1]
        code = """import sys
sys.path.insert(0, sys.argv[1])
import _paths
import response, scanner
assert "hearthprobe" not in sys.modules
probe = scanner._load_probe()
assert probe is sys.modules["hearthprobe"] and callable(probe.inspect_fd)
"""
        result = subprocess.run([sys.executable, "-IBS", "-c", code, source],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_probe_load_overlaps_worker_and_stays_inside_deadline(self):
        db = [(base+".cvd", scanner.stamp(Path(__file__).stat())) for base in ("main", "daily", "bytecode")]
        for failure in (ImportError, TimeoutError):
            with self.subTest(failure=failure):
                child = Mock()
                child.poll.return_value = None
                clock = [500]
                def load():
                    spawn.assert_called_once()
                    if failure is ImportError:
                        raise ImportError("inspection module unavailable")
                    clock[0] += 31
                with patch.object(scanner, "database_stamp", return_value=db), \
                        patch.object(scanner.subprocess, "Popen", return_value=child) as spawn, \
                        patch.object(scanner.time, "monotonic", side_effect=lambda: clock[0]), \
                        patch.object(scanner, "_load_probe", side_effect=load), \
                        patch.object(scanner.Engine, "receive", side_effect=AssertionError("premature readiness")), \
                        self.assertRaises(RuntimeError if failure is ImportError else TimeoutError):
                    scanner.Engine(startup_timeout=30)
                child.terminate.assert_called_once()
                child.wait.assert_called_once_with(timeout=2)

    def test_requested_shutdown_during_loading_is_separate_from_failure(self):
        tasks = monitor.Queue()
        emit = Mock()
        worker = monitor.Scans(tasks, emit)
        def loading(*, startup_check, live=False):
            startup_check()
            tasks.finish()
            startup_check()
            raise AssertionError("Requested shutdown was ignored")
        with patch.object(monitor, "use_fast_background", return_value=False), \
                patch.object(monitor, "Engine", side_effect=loading):
            worker.run()
        emit.assert_not_called()
        self.assertFalse(worker.fatal)
        self.assertTrue(tasks.stop)

    def test_interrupted_native_startup_reaps_the_owned_child(self):
        child = Mock()
        child.poll.return_value = None
        db = [(base+".cvd", scanner.stamp(Path(__file__).stat())) for base in ("main", "daily", "bytecode")]
        with patch.object(scanner, "database_stamp", return_value=db), \
                patch.object(scanner.subprocess, "Popen", return_value=child), \
                patch("select.select", return_value=([], [], [])), \
                self.assertRaises(InterruptedError):
            scanner.Engine(startup_check=Mock(side_effect=InterruptedError))
        child.terminate.assert_called_once()
        child.wait.assert_called_once_with(timeout=2)

    def test_unsolicited_worker_exit_remains_a_failure(self):
        tasks = monitor.Queue()
        emit = Mock()
        worker = monitor.Scans(tasks, emit)
        with patch.object(monitor, "use_fast_background", return_value=False), \
                patch.object(monitor, "Engine", side_effect=RuntimeError("worker exited")):
            worker.run()
        emit.assert_called_once_with("error", "ClamAV", "worker exited")
        self.assertTrue(worker.fatal)


class DefinitionPolling(unittest.TestCase):
    """Exercise actual worker scheduling with a fixed monotonic clock."""

    def run_schedule(self, times, changes, *, busy=False):
        tasks = monitor.Queue()
        emit = Mock()
        worker = monitor.Scans(tasks, emit)
        worker.profile = Mock()
        polls, opened, work = [], [], []
        clock = SimpleNamespace(now=0.)
        clock.monotonic = lambda: clock.now
        times = iter(times)

        def stamp():
            return next((stamp for at, stamp in reversed(changes) if clock.now >= at), "initial")

        def load(*, startup_check, live=False):
            startup_check()
            db = stamp()
            opened.append((clock.now, db))
            if db is None:
                raise RuntimeError("Missing ClamAV definitions")
            return nullcontext(SimpleNamespace(db=db, info={"database": 42}, cancel=lambda: None))

        def poll():
            polls.append(clock.now)
            return stamp()

        def advance():
            work.append((clock.now, worker.generation, "note" in worker.cache))
            worker.cache["note"] = ("initial",)
            try:
                clock.now = next(times)
            except StopIteration:
                tasks.finish()
                return None
            return Path("example") if busy else None

        tasks.next = advance
        worker.check = Mock()
        with patch.object(monitor, "use_fast_background", return_value=False), \
                patch.object(monitor, "time", clock), patch.object(monitor, "Engine", side_effect=load), \
                patch.object(monitor, "database_stamp", side_effect=poll):
            worker.run()
        return worker, emit, polls, opened, work

    def test_replacement_checked_promptly_on_existing_idle_and_busy_wakes(self):
        for busy in (False, True):
            with self.subTest(busy=busy):
                times = [1, 5, 14.999, 15, 20, 29.999, 30, 31, 45]
                # Several updates in a single interval should load the last set once.
                changes = [(16, "one"), (18, "two"), (21, "final")]
                worker, emit, polls, opened, work = self.run_schedule(times, changes, busy=busy)
                self.assertEqual(polls, [15, 30, 45])
                self.assertEqual(opened, [(0, "initial"), (30, "final")])
                self.assertEqual([t for t, g, cached in work if not cached], [0, 30])
                self.assertEqual(worker.profile.pause.call_count, 2)
                self.assertEqual(worker.check.call_count, len(times) if busy else 0)
                self.assertEqual(worker.summary()[2], 2)
                emit.assert_not_called()

    def test_long_file_checks_once_then_reschedules_from_actual_wake(self):
        worker, emit, polls, opened, work = self.run_schedule([95, 96, 109, 110, 111], [], busy=True)
        self.assertEqual(polls, [95, 110])
        self.assertEqual(opened, [(0, "initial")])
        self.assertEqual(worker.generation, 1)
        self.assertTrue(all(cached for _, _, cached in work[1:]))
        emit.assert_not_called()

    def test_update_during_next_interval_cannot_be_missed(self):
        worker, emit, polls, opened, _ = self.run_schedule([15, 16, 29, 30], [(1, "new"), (16, "last")])
        self.assertEqual(polls, [15, 30])
        self.assertEqual(opened, [(0, "initial"), (15, "new"), (30, "last")])
        self.assertEqual(worker.generation, 3)
        emit.assert_not_called()

    def test_missing_database_keeps_failure_visible(self):
        worker, emit, _, opened, _ = self.run_schedule([1, 15, 20], [(10, None), (16, "restored")])
        self.assertEqual(opened, [(0, "initial"), (15, None)])
        self.assertEqual(worker.phase, "Scanner stopped")
        self.assertEqual(worker.generation, 1)
        emit.assert_called_once_with("error", "ClamAV", "Missing ClamAV definitions")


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

    def test_verified_inventory_supersedes_only_broad_name_hints(self):
        with patch.object(monitor, "rules", return_value=[inspection.ARCHIVE_NAMES, "independent"]), \
             patch.object(inspection, "archive_stores", side_effect=[True, False]):
            self.quick.inspect(self.path)
            self.emit.assert_any_call("review", self.path, inspection.ARCHIVE_STORES, self.sha)
            self.emit.assert_any_call("review", self.path, "independent", self.sha)
            self.assertEqual(self.emit.call_count, 2)
            self.emit.reset_mock()
            self.quick.inspect(self.path)
        self.emit.assert_any_call("review", self.path, inspection.ARCHIVE_NAMES, self.sha)
        self.emit.assert_any_call("review", self.path, "independent", self.sha)
        self.assertEqual(self.emit.call_count, 2)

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


class ProbeCacheIsolation(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "note.txt"
        self.data = b"ordinary note"
        self.path.write_bytes(self.data)
        self.stamp = scanner.stamp(self.path.stat())
        self.cache = monitor.ProbeCache(ttl=5)
        self.engine = Mock()
        self.engine.scan.return_value = None

    def test_import_leaves_hearthprobe_unchanged(self):
        code = """import sys
sys.path.insert(0, sys.argv[1])
import _paths
import hearthprobe
original = hearthprobe.inspect_fd
import monitor
assert hearthprobe.inspect_fd is original
"""
        subprocess.run([sys.executable, "-IBS", "-c", code, Path(__file__).resolve().parents[1]],
                       check=True, timeout=15)

    def test_nested_independent_scan_ignores_monitor_cache(self):
        self.cache.put(self.path, self.stamp, [inspection.PROBE_UNKNOWN], ["capped"], data=self.data)
        emit = Mock()
        worker = monitor.Scans(None, emit, probe_cache=self.cache)
        inner = Mock()
        inner.scan.return_value = None
        independent = []

        def rescan(fd):
            independent.append(scanner.inspect_file(self.path, inner)[0])

        self.engine.scan.side_effect = rescan
        worker.check(self.path, self.engine)
        self.assertEqual(independent, [[]])
        emit.assert_any_call("review", self.path, inspection.PROBE_UNKNOWN, hashlib.sha256(self.data).hexdigest())
        emit.assert_any_call("limit", self.path, inspection.PROBE_PARTIAL, hashlib.sha256(self.data).hexdigest())

    def test_cached_preview_keeps_parser_limits_and_independent_signature(self):
        quick = monitor.EarlyReview(Mock(), probe_cache=self.cache)
        self.engine.scan.return_value = ("match", "ClamAV · Inert")
        with patch.object(monitor.hearthprobe, "scan_bytes",
                          return_value={"limits": ["capped"], "detected": False}) as parse:
            quick.inspect(self.path)
            cached = scanner.inspect_file(self.path, self.engine, probe_cache=self.cache)
            parse.assert_called_once()
            fresh = scanner.inspect_file(self.path, self.engine)
        self.assertEqual(cached, fresh)
        self.assertEqual(cached[0], [("limit", inspection.PROBE_PARTIAL), self.engine.scan.return_value])
        self.assertEqual(self.engine.scan.call_count, 2)

    def test_archive_preview_stays_out_of_cache(self):
        self.path.write_bytes(b"PK\x03\x04")
        quick = monitor.EarlyReview(Mock(), probe_cache=self.cache)
        with patch.object(monitor.hearthprobe, "scan_bytes",
                          return_value={"limits": [], "detected": False}) as parse:
            quick.inspect(self.path)
            parse.assert_called_once()
        self.assertIsNone(self.cache.get(self.path, scanner.stamp(self.path.stat()), data=b"PK\x03\x04"))

    def test_identical_metadata_different_content_repeats_the_parser(self):
        previous = b"x" * len(self.data)
        self.cache.put(self.path, self.stamp, (), data=previous)
        with patch.object(monitor.hearthprobe, "inspect_fd", return_value=[inspection.PROBE_UNKNOWN]) as parse:
            hits, digest, tag = scanner.inspect_file(self.path, self.engine, probe_cache=self.cache)
        parse.assert_called_once()
        self.engine.scan.assert_called_once()
        self.assertIn(("review", inspection.PROBE_UNKNOWN), hits)
        self.assertEqual(digest, hashlib.sha256(self.data).hexdigest())
        self.assertEqual(tag, self.stamp)

    def test_expired_or_sampled_inputs_still_run_the_parser(self):
        cases = ((6, self.data, None), (1, self.data, inspection.SCRIPT_GAP), (1, self.data[:3], None))
        for age, content, gap in cases:
            with self.subTest(age=age, size=len(content), gap=gap), patch.object(monitor_cache, "time") as clock, \
                    patch.object(scanner, "_samples", return_value=(self.data, content, gap)), \
                    patch.object(monitor.hearthprobe, "inspect_fd", return_value=[]) as probe:
                clock.monotonic.side_effect = [0, age]
                self.cache.put(self.path, self.stamp, [inspection.PROBE_UNKNOWN], data=self.data)
                hits, _, _ = scanner.inspect_file(self.path, self.engine, probe_cache=self.cache)
                self.assertEqual(hits, [("limit", gap)] if gap else [])
                probe.assert_called_once()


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

    def test_standalone_clean_check_does_not_need_a_queue(self):
        worker = monitor.Scans(None, Mock())
        with patch.object(monitor, "inspect_file", return_value=([], "", self.tag)):
            worker.check(self.path, Mock())
        self.assertTrue(worker.cached(self.path, self.tag))
        self.assertEqual(worker.summary()[0], {"checked": 1})

    def test_failed_live_promotion_preserves_both_queues_and_the_retry(self):
        tasks = monitor.Queue()
        pending = (Path("small"), Path("large"))
        tasks.submit(pending[0], True)
        self.assertEqual(tasks.next(), pending[0])
        tasks.submit(pending[0], sweep_tag=self.tag)
        tasks.submit(pending[1], size=1024**2)
        for i in range(25000):
            tasks.submit(i, True)
        for path in pending:
            tasks.submit(path, True)
        self.assertEqual(tasks.take_drops(), 2)
        self.assertEqual(tasks.load(), (2, 25003))
        tasks.complete_sweep(pending[0], self.tag)
        self.assertEqual(list(tasks.backlog), [pending[0]])
        self.assertEqual(list(tasks.large), [pending[1]])
        self.assertEqual(tasks.next(), 0)
        tasks.submit(pending[0], True)
        self.assertEqual(tasks.load(), (1, 25002))
        self.assertIn(pending[0], tasks.live)
        self.assertNotIn(pending[0], tasks.backlog)
        self.assertEqual(tasks.take_drops(), 0)

    def test_results_follow_inspection_preferences_only(self):
        with patch.object(monitor, "inspect_file", return_value=([], "", self.tag)) as inspect:
            self.change(deep_review=False)
            self.worker.check(self.path, Mock())
            self.assertFalse(inspect.call_args.kwargs["deep"])
            self.change(energy="economy", process_seconds=10, bash_inspector=True)
            self.assertTrue(self.worker.cached(self.path, self.tag))
            for settings in (dict(deep_review=True), dict(sensitivity="cautious"), dict(learn=False),
                             dict(learn=True), dict(auto_quarantine=True), dict(pause_process=True)):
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

    def test_only_the_overlapping_sweep_of_a_complete_stable_file_is_redundant(self):
        for case in ("stable", "large", "different", "live", "explicit", "prior", "invalidate",
                     "partial", "error", "untagged", "response"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                path = root / "note.txt"
                with path.open("wb") as f:
                    f.truncate(1024**2 if case == "large" else 16)
                identity = scanner.stamp(path.stat())
                tasks = self.session.tasks = monitor.Queue()
                worker = self.session.worker = monitor.Scans(tasks, Mock())
                tasks.submit(path, True)
                self.assertEqual(tasks.next(), path)

                def inspect(*args, **kwargs):
                    if case == "prior":
                        tasks.submit(path)
                    if case == "different":
                        path.write_bytes(b"a different note")
                    list(self.session.sweep([root], []))
                    self.assertEqual(tasks.load(), (1, 2))
                    if case == "invalidate":
                        worker.invalidate()
                    if case in ("live", "explicit"):
                        tasks.submit(path, case == "live")
                    if case == "response":
                        worker.responder = Mock()
                        return [("match", "test control")], "a"*64, identity
                    findings = {"partial": [("limit", "limit")], "error": [("error", "error")]}
                    return findings.get(case, []), "", None if case == "untagged" else identity

                # A mature timestamp is eligible for a sweep cache hit. Same-tick
                # writes exercise the separate guard below.
                age = 0.0 if case == "different" else 2.0
                with patch.object(monitor.time, "time", return_value=identity[4] / 1e9 + age), \
                        patch.object(monitor, "inspect_file", side_effect=inspect):
                    worker.check(path, Mock())
                if case in ("stable", "large"):
                    self.assertEqual(tasks.load(), (0, 1))
                else:
                    self.assertEqual(tasks.load()[1], 2)
                    self.assertEqual(tasks.next(), path)

    def test_invalid_stamp_cannot_cancel_the_next_scan(self):
        for tag in (None, (1,), (1, 2, 3, 4, None, 6), (1, 2, 3, 4, 0, 6)):
            with self.subTest(tag=tag):
                self.assertFalse(monitor.settled_stamp(tag, 1234))

    def test_recent_or_future_stamp_keeps_the_retry_even_after_a_slow_inspection(self):
        tag = (2, 3, 16, 10_000_000_000, 10_000_000_000, 0o100644)
        for start in (8.0, 10.0, 10.99, 11.0):
            with self.subTest(start=start):
                tasks = monitor.Queue()
                worker = monitor.Scans(tasks, Mock())
                tasks.submit(self.path, True)
                self.assertEqual(tasks.next(), self.path)
                tasks.submit(self.path, sweep_tag=tag)
                with patch.object(monitor.time, "time", return_value=start) as clock:
                    def inspect(*args, **kwargs):
                        clock.return_value = 50.0
                        return [], "", tag
                    with patch.object(monitor, "inspect_file", side_effect=inspect):
                        worker.check(self.path, Mock())
                self.assertEqual(worker.cached(self.path, tag), start >= 11.0)
                self.assertEqual(tasks.load()[1], 1 if start >= 11.0 else 2)


class FolderRecovery(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.base = Path(work.name)
        self.content = self.base / "Downloads"
        self.bulk = self.base / "Documents"
        self.session = monitor.Monitor(Mock(), [self.content], [self.bulk], (), processes=False)
        self.addCleanup(lambda: self.session.watches.close())

    def walk(self):
        session = self.session
        list(session.sweep(session.roots, session.bulk))
        session.watch_checked = not session.coverage_errors

    def test_removed_root_schedules_prompt_reconciliation_and_pauses_learning(self):
        self.content.mkdir()
        self.walk()
        session = self.session
        self.assertIn(self.content, session.watches.paths.values())
        session.profile.pause(False)
        self.content.rmdir()
        session.handle()
        self.assertNotIn(self.content, session.watches.paths.values())
        self.assertFalse(session.watch_checked)
        self.assertTrue(session.profile.paused)
        self.assertLessEqual(session.reset_at, time.monotonic()+5)
        self.assertTrue(session.coverage_errors)

    def test_moved_root_accelerates_an_existing_reset_without_delaying_an_earlier_one(self):
        session = self.session
        self.content.mkdir()
        self.walk()
        now = time.monotonic()
        session.reset_at = now + 44
        self.content.rename(self.base / "old")
        session.handle()
        self.assertLessEqual(session.reset_at, now+5)
        session.reset_at = now
        with patch.object(session.watches, "read", return_value=[(self.content, monitor.bh.MOVE_SELF)]):
            session.handle()
        self.assertEqual(session.reset_at, now)

    def test_new_optional_roots_get_watches_with_distinct_scan_scopes(self):
        session = self.session
        self.walk()
        self.assertFalse(session.watches.paths)
        self.assertFalse(session.coverage_errors)
        self.content.mkdir()
        self.bulk.mkdir()
        for root in (self.content, self.bulk):
            (root / "note.txt").write_text("test")
        session.recheck_roots(15.)
        session.recheck_roots(16.)
        self.assertEqual(len(session.sweeps), 1)
        while session.sweeps:
            list(session.sweeps.popleft())
        self.assertEqual(set(session.watches.paths.values()), {self.bulk, self.content})
        self.assertEqual(session.tasks.load(), (1, 1))
        self.assertEqual(session.tasks.next(), self.content / "note.txt")
        session.recheck_roots(60.)
        self.assertFalse(session.sweeps)

    def test_absent_and_linked_roots_do_not_force_repeat_tree_walks(self):
        self.walk()
        self.content.symlink_to(self.base, target_is_directory=True)
        for at in range(35):
            self.session.recheck_roots(float(at))
        self.assertFalse(self.session.sweeps)
        self.assertFalse(self.session.watches.paths)
        self.assertEqual(self.session.tasks.load(), (0, 0))
