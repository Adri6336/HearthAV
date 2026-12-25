#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Inert lifecycle controls. Worker actions, services and delivery are simulated."""
from contextlib import closing, contextmanager, ExitStack, redirect_stdout
import io
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import events
import guard
import ledger
import monitor
import notify
import response
import scan_preflight
import scanner
import voices


class Retirement(unittest.TestCase):
    def overlap(self, *, changed, cancel=False):
        queue = monitor.Queue()
        recorded = Mock()
        wake = threading.Event()
        worker = monitor.Scans(queue, recorded, wake.set)
        helper_waiting = threading.Event()
        release = threading.Event()
        resumed = threading.Event()
        active, launches, finished = [], [], []
        first, live, later = map(Path, ("first", "live", "later"))
        queue.submit(first)

        @contextmanager
        def engine(*, startup_check, live):
            startup_check()
            launches.append(len(finished))
            info = dict(engine="fixture", signatures=4, database=42, db_time=int(time.time()),
                        landlock=3, live_channel=len(launches) == 1)
            yield SimpleNamespace(db=stamp(), info=info, priority=SimpleNamespace(info=info), cancel=release.set)
            finished.append("closed")

        def stamp():
            return "updated" if changed and helper_waiting.is_set() else "original"

        def inspect(path, engine, observer=None, *, deep=True, triage=None, probe_cache=None):
            if path == first:
                queue.submit(live, live=True, size=12)
                if not helper_waiting.wait(3):
                    raise AssertionError("Helper did not claim the live item")
                if not changed:
                    raise RuntimeError("Interrupted primary")
            elif path == live:
                helper_waiting.set()
                if not release.wait(5):
                    raise AssertionError("Helper was not released")
                finished.append("evidence")
                return [("review", "Earlier observation")], "", (2,)
            elif path == later:
                resumed.set()
            return [], "", (1,)

        assist = worker.assist

        def observe(engine, done):
            active.append(done)
            assist(engine, done)

        with patch.object(monitor, "Engine", side_effect=engine), patch.object(worker, "assist", side_effect=observe), \
                patch.object(monitor, "database_stamp", side_effect=stamp), patch.object(monitor, "inspect_file", inspect), \
                patch.object(monitor, "use_fast_background", return_value=False), \
                patch.object(response, "headroom", return_value=2 << 30), \
                patch.multiple(monitor, DEFINITION_POLL_SECONDS=0, LIVE_WAIT_SECONDS=0):
            worker.start()
            try:
                self.assertTrue(helper_waiting.wait(3))
                self.assertTrue(active[0].wait(3))  # Primary exited the loop and is awaiting the helper.
                self.assertEqual(launches, [0])
                self.assertEqual(queue.load(), (0, 1))
                self.assertEqual(worker.phase, notify.LOADING)
                self.assertTrue(wake.is_set())
                self.assert_loading(worker)
                if cancel:
                    queue.finish()
                else:
                    queue.submit(later, live=True, size=12)
                    release.set()
                    self.assertTrue(resumed.wait(3))
                    self.assertEqual(worker.phase, "Monitoring")
            finally:
                queue.finish()
                release.set()
                worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertFalse(worker.fatal)
        self.assertEqual(launches, [0] if cancel else [0, 2])
        self.assertEqual(finished[:2], ["evidence", "closed"])
        self.assertEqual(worker.generation, 2 if changed and not cancel else 1)
        self.assertEqual(queue.load(), (0, 0))
        self.assertIsNone(queue.cancel)
        recorded.assert_any_call("review", live, "Earlier observation", "")
        self.assertEqual(worker.counts["unknown"], int(not changed))

    def assert_loading(self, worker):
        now = int(time.time())
        session = SimpleNamespace(stop=False, worker=worker, quick=Mock(), stalled=lambda: False)
        self.assertFalse(monitor.Monitor.engine_running(session, worker.info))
        health = dict(healthy=True, checked_at=now)
        status = dict(active=True, pid=42, updated=now, phase=worker.phase, audit={"valid": True},
                      loading_since=worker.last_progress, **worker.info)
        self.assertEqual(notify.issues(health, status, now), notify.LOADING)
        with patch.object(scan_preflight, "monitor_status", return_value=status), \
                patch.object(scan_preflight, "memory_headroom", return_value=1536 << 20), \
                self.assertRaisesRegex(RuntimeError, "memory"):
            scanner.check_manual_memory()

    def test_primary_failure_while_live_check_finishes(self):
        self.overlap(changed=False)

    def test_new_definitions_while_live_check_finishes(self):
        self.overlap(changed=True)

    def test_stop_while_live_check_finishes(self):
        self.overlap(changed=True, cancel=True)

    def test_serial_replacement_reports_loading_before_the_previous_engine_closes(self):
        queue = monitor.Queue()
        wake = Mock()
        worker = monitor.Scans(queue, Mock(), wake)
        phases = []

        @contextmanager
        def engine(**kwargs):
            yield SimpleNamespace(info={"database": 42}, db="original", cancel=lambda: None)
            phases.append(worker.phase)
            queue.finish()

        with patch.object(monitor, "Engine", side_effect=engine), patch.object(response, "headroom", return_value=0), \
                patch.object(monitor, "use_fast_background", return_value=False), \
                patch.object(monitor, "DEFINITION_POLL_SECONDS", 0), \
                patch.object(monitor, "database_stamp", return_value="replacement"):
            worker.run()
        self.assertEqual(phases, [notify.LOADING])
        wake.assert_called_once_with()
        self.assertFalse(worker.fatal)


class Private(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        enter = self.stack.enter_context
        self.home = Path(enter(tempfile.TemporaryDirectory()))
        self.state = self.home / "state"
        enter(patch.dict(os.environ, {"HOME": str(self.home)}, clear=True))
        enter(patch.multiple(scanner, HOME=self.home, STATE=self.state))
        for module in (events, monitor, notify, monitor.preferences):
            enter(patch.object(module, "STATE", self.state))
        enter(patch.object(guard, "local_anchor", return_value=None))
        enter(patch.object(guard, "heartbeat", return_value={"boot_id": "fixture", "monotonic": 90.}))
        enter(patch.object(guard, "managed_generation", return_value=None))
        enter(patch.object(monitor.bh, "_startup_snapshot", return_value={}))
        enter(patch.object(monitor.bh, "Watches", side_effect=lambda: Mock(paths={})))
        enter(patch.object(monitor.preferences, "private_json", side_effect=FileNotFoundError))
        enter(patch.object(monitor.preferences, "battery", return_value=False))

    def unavailable(self, action):
        add = ledger.add

        def write(db, kind, *args, **fields):
            if kind == action:
                raise sqlite3.OperationalError("storage unavailable")
            return add(db, kind, *args, **fields)

        return patch.object(ledger, "add", side_effect=write)


class Session(Private):
    def setUp(self):
        super().setUp()
        self.create = monitor.Monitor
        self.sessions = []
        events.prepare()
        events.save("status.json", dict(pid=42, phase="Monitoring", updated=int(time.time())))

    def session(self, log=None):
        if log is None:
            log = events.Log()
        self.addCleanup(log.close)
        session = self.create(log, roots=[], bulk=[], startup=(), processes=False)
        self.sessions.append(session)
        session.worker.run = Mock()
        session.quick.run = Mock()
        session.reviews.start = Mock()
        session.reviews.close = Mock()
        session.checkpoint_model = Mock()
        session.start_traps = lambda: setattr(session, "stop", True)
        return session

    def stopped(self, session):
        self.assertTrue(session.stop and session.tasks.stop and session.quick.stop)
        self.assertFalse(session.worker.is_alive() or session.quick.is_alive())
        session.watches.close.assert_called_once()
        session.reviews.close.assert_called_once()
        report = events.load("status.json")
        self.assertEqual((report["pid"], report["phase"]), (0, "Stopped"))

    def test_stop_during_setup_skips_the_remaining_producers(self):
        for point, workers in (("initial", 0), ("preferences", 0), ("wake", 0), ("primary", 1), ("early", 2)):
            session = self.session()
            session.start_traps = Mock()

            def stop(*_):
                session.stop = True

            if point == "initial":
                stop()
            elif point == "preferences":
                session.refresh_preferences = stop
            elif point == "wake":
                session.reviews.start = stop
            else:
                thread = session.worker if point == "primary" else session.quick
                start = thread.start

                def start_then_stop():
                    start()
                    stop()

                thread.start = start_then_stop
            with self.subTest(point=point):
                session.run()
                self.stopped(session)
                session.start_traps.assert_not_called()
                self.assertEqual(session.worker.run.call_count, int(workers >= 1))
                self.assertEqual(session.quick.run.call_count, int(workers == 2))
                actions = session.log.db.execute(
                    "SELECT action FROM activity WHERE actor='monitor' ORDER BY seq DESC LIMIT 2")
                self.assertEqual([row[0] for row in actions], ["monitor_stopped", "monitor_started"])

    def test_secondary_start_failure_releases_the_primary(self):
        session = self.session()
        active = threading.Event()
        release = threading.Event()

        def running():
            with session.tasks.serving(SimpleNamespace(cancel=release.set)):
                active.set()
                release.wait(5)

        def unavailable():
            self.assertTrue(active.wait(2))
            raise RuntimeError("No early review thread")

        session.worker.run = running
        session.quick.start = unavailable
        try:
            with self.assertRaisesRegex(RuntimeError, "No early review thread"):
                session.run()
            self.assertTrue(release.is_set())
            self.stopped(session)
            session.checkpoint_model.assert_not_called()
        finally:
            release.set()
            if session.worker.ident is not None:
                session.worker.join(2)

    def test_unopened_session_preserves_the_previous_model(self):
        session = self.session()
        with self.unavailable("monitor_started"), self.assertRaisesRegex(sqlite3.OperationalError, "storage"):
            session.run()
        session.worker.run.assert_not_called()
        session.quick.run.assert_not_called()
        session.checkpoint_model.assert_not_called()
        self.stopped(session)

    def test_unavailable_journal_does_not_leave_a_live_report(self):
        session = self.session()
        with self.unavailable("monitor_stopped"), self.assertRaisesRegex(sqlite3.OperationalError, "storage"):
            session.run()
        self.stopped(session)
        self.assertTrue(session.log.integrity()["valid"])

    def test_shutdown_write_error_does_not_replace_a_primary_failure(self):
        session = self.session()
        session.start_traps = Mock(side_effect=RuntimeError("Interrupted startup"))
        with self.unavailable("monitor_stopped"), self.assertRaisesRegex(RuntimeError, "Interrupted startup") as caught:
            session.run()
        self.assertIsInstance(caught.exception.__cause__, sqlite3.OperationalError)
        self.stopped(session)

    def test_no_writable_channel_retains_both_shutdown_errors_and_the_first_failure(self):
        session = self.session()
        session.start_traps = Mock(side_effect=RuntimeError("Interrupted startup"))
        with self.unavailable("monitor_stopped"), patch.object(events, "save", side_effect=OSError("status unavailable")), \
                self.assertRaisesRegex(RuntimeError, "Interrupted startup") as caught:
            session.run()
        last = caught.exception.__cause__
        self.assertIsInstance(last, OSError)
        self.assertIsInstance(last.__context__, sqlite3.OperationalError)
        self.assertTrue(session.tasks.stop and session.quick.stop)
        session.watches.close.assert_called_once()
        self.assertTrue(session.log.integrity()["valid"])

    def test_normal_stop_and_restart_close_private_history(self):
        with patch.object(guard, "reader_launcher", return_value=None), patch.object(monitor.signal, "signal"), \
                patch.object(monitor, "Monitor", side_effect=self.session):
            for _ in range(2):
                monitor.serve()
                session = self.sessions[-1]
                self.stopped(session)
                with self.assertRaises(sqlite3.ProgrammingError):
                    session.log.db.execute("SELECT 1")
        with closing(events.Log()) as log:
            self.assertTrue(log.integrity()["valid"])
            actions = log.db.execute("SELECT action FROM activity WHERE actor='monitor' ORDER BY seq")
            self.assertEqual([row[0] for row in actions], ["monitor_started", "monitor_stopped"] * 2)

    def test_service_constructor_failure_closes_history_without_allocating_a_watch(self):
        held = []

        def build(log):
            held.append(log)
            self.addCleanup(log.close)
            return self.create(log, roots=[], bulk=[], startup=(), processes=False)

        with patch.object(guard, "reader_launcher", return_value=None), patch.object(monitor, "Monitor", build), \
                patch.object(monitor.bh, "_startup_snapshot", side_effect=OSError("startup unavailable")), \
                self.assertRaisesRegex(OSError, "startup unavailable"):
            monitor.serve()
        monitor.bh.Watches.assert_not_called()
        with self.assertRaises(sqlite3.ProgrammingError):
            held[0].db.execute("SELECT 1")

    def test_denied_stop_handler_releases_the_unstarted_session(self):
        for index, broken_status in ((0, False), (1, False), (1, True)):
            error = OSError("Registration unavailable") if index else ValueError("Unsupported")
            with self.subTest(index=index, broken_status=broken_status), ExitStack() as stack:
                enter = stack.enter_context
                enter(patch.object(guard, "reader_launcher", return_value=None))
                enter(patch.object(monitor, "Monitor", side_effect=self.session))
                register = enter(patch.object(monitor.signal, "signal", side_effect=[None] * index + [error]))
                if broken_status:
                    enter(patch.object(events, "save", side_effect=OSError("Status unavailable")))
                with self.assertRaises(type(error)) as failed:
                    monitor.serve()
                self.assertIs(failed.exception, error)
                self.assertEqual(register.call_count, index + 1)
                session = self.sessions[-1]
                session.worker.run.assert_not_called()
                session.quick.run.assert_not_called()
                session.checkpoint_model.assert_not_called()
                if broken_status:
                    session.watches.close.assert_called_once_with()
                    self.assertEqual(str(error.__cause__), "Status unavailable")
                else:
                    self.stopped(session)
                with self.assertRaises(sqlite3.ProgrammingError):
                    session.log.db.execute("SELECT 1")
        with closing(events.Log()) as log:
            self.assertIsNone(log.db.execute("SELECT 1 FROM activity WHERE actor='monitor'").fetchone())

    def test_service_callback_stops_startup_but_direct_run_needs_no_handlers(self):
        registered = []

        def register(sig, handler):
            registered.append(sig)
            if sig == monitor.signal.SIGTERM:
                handler(sig, None)

        with patch.object(guard, "reader_launcher", return_value=None), patch.object(monitor, "Monitor", self.session), \
                patch.object(monitor.signal, "signal", side_effect=register):
            monitor.serve()
            stopped = self.sessions[-1]
            self.stopped(stopped)
            stopped.worker.run.assert_not_called()
            stopped.quick.run.assert_not_called()
            direct = self.session()
            direct.run()
            self.stopped(direct)
            direct.worker.run.assert_called_once_with()
            direct.quick.run.assert_called_once_with()
        self.assertEqual(registered, [monitor.signal.SIGINT, monitor.signal.SIGTERM])

    def test_late_producer_keeps_history_until_its_final_operation(self):
        def build(log):
            session = self.session(log)
            session.worker.is_alive = Mock(return_value=True)
            return session

        with patch.object(guard, "reader_launcher", return_value=None), patch.object(monitor.signal, "signal"), \
                patch.object(monitor, "Monitor", side_effect=build):
            monitor.serve()
        log = self.sessions[-1].log
        with patch.object(log, "_send"):
            log.emit("review", "fixture", "Late evidence")
            log.drain_notices()
        self.assertEqual(log.recent()[0][3], "Late evidence")
        self.assertTrue(log.integrity()["valid"])


class WatchRetirement(unittest.TestCase):
    def test_failed_watch_recreation_cannot_close_the_old_number_twice(self):
        for error in (None, OSError("close interrupted")):
            with self.subTest(error=error), patch.object(os, "close", side_effect=[error, None]) as close:
                watch = object.__new__(monitor.bh.Watches)
                watch.fd = 5005
                if error is None:
                    watch.close()
                else:
                    with self.assertRaises(OSError):
                        watch.close()
                # A failed replacement leaves the previous watcher in the
                # monitor object, so final shutdown reaches it a second time.
                watch.close()
                close.assert_called_once_with(5005)


class OptionalSound(Private):
    def test_healthy_preview_and_disabled_inputs_keep_the_same_launch_contract(self):
        callback = Mock()
        with patch.object(voices.threading, "Thread") as thread, patch.object(voices.os, "geteuid", return_value=1000):
            self.assertIsNone(voices.play("invalid cue", preview=True, callback=callback))
            thread.assert_not_called()
            handle = voices.play("review", preview=True, callback=callback)
            self.assertIsInstance(handle, voices.Preview)
            thread.assert_called_once_with(target=voices._emit, args=("review", handle, callback), daemon=True)
            thread.return_value.start.assert_called_once_with()
            callback.assert_not_called()

    def test_visual_failures_retry_and_success_advances_despite_unavailable_audio(self):
        with closing(events.Log()) as log:
            log.emit("match", self.home / "private-note", "Synthetic finding")
        cursor = {}
        with patch.object(voices.os, "geteuid", return_value=1000), \
                patch.object(threading.Thread, "start", side_effect=RuntimeError("No audio thread")), \
                patch.object(notify.subprocess, "run", side_effect=[OSError("Busy"), None]) as send, \
                redirect_stdout(io.StringIO()):
            notify.findings(cursor)
            self.assertFalse(cursor)
            notify.findings(cursor)
            self.assertEqual(cursor["event_id"], 1)
            notify.findings(cursor)
        self.assertEqual(send.call_count, 2)
        self.assertNotIn("private-note", str(send.call_args_list))
        self.assertNotIn("Synthetic finding", str(send.call_args_list))

    def test_visual_review_acknowledgement_survives_audio_failure(self):
        child = Mock(stdout=io.BytesIO())
        with patch.object(voices.os, "geteuid", return_value=1000), \
                patch.object(threading.Thread, "start", side_effect=OSError("No audio thread")), \
                patch.object(notify, "review_jobs", {}), patch.object(notify.subprocess, "Popen", return_value=child), \
                patch.object(notify.select, "select", return_value=([child.stdout], [], [])), \
                patch.object(notify.os, "read", return_value=b"1"), patch.object(child.stdout, "fileno", return_value=55):
            self.assertTrue(notify.review_notice())
            self.assertIs(notify.review_jobs["Review activity"], child)
        child.kill.assert_not_called()

    def test_unavailable_preview_finishes_once_and_scan_result_still_renders(self):
        import desktop
        complete = Mock()
        scope = Mock(selection=("light", "review"), handle=None)
        window = Mock(closed=False, busy=False, actions=[], testing=False, home_scan=False)
        with patch.object(voices.os, "geteuid", return_value=1000), \
                patch.object(threading.Thread, "start", side_effect=RuntimeError("No audio thread")), \
                patch.object(desktop.alloy, "activity"):
            desktop.alloy.Scope.play(scope, complete)
            desktop.Window.done(window, 2, "HearthAV · " + scanner.LOW_SCAN_MEMORY)
        complete.assert_called_once_with(False)
        self.assertIsNone(scope.handle)
        window.result.set_text.assert_called_once_with(scanner.LOW_SCAN_MEMORY)


class ManualStartup(Private):
    def setUp(self):
        super().setUp()
        import desktop
        self.start = desktop.Window.start
        self.window = Mock(job=None, busy=False, offline_busy=False, actions=[Mock()])
        self.cue = self.stack.enter_context(patch.object(voices, "play"))
        self.activity = self.stack.enter_context(patch.object(desktop.alloy, "activity"))
        self.launch = self.stack.enter_context(patch.object(desktop.subprocess, "Popen"))

    def idle(self):
        self.assertIsNone(self.window.job)
        self.window.read.assert_not_called()
        self.window.cancel.show.assert_not_called()
        self.window.actions[0].set_sensitive.assert_not_called()
        self.cue.assert_not_called()
        self.activity.assert_not_called()

    def test_no_child_without_a_reader(self):
        for action, failure in (("scan", RuntimeError("Thread unavailable")), ("self-test", OSError("Busy"))):
            with self.subTest(action=action), patch.object(threading.Thread, "start", side_effect=failure):
                self.start(self.window, action)
                self.launch.assert_not_called()
                self.idle()
                self.assertIn("try again", self.window.result.set_text.call_args[0][0])

    def test_delayed_reader_from_a_failed_launch_cannot_claim_a_retry(self):
        readers = []
        child = Mock()
        self.launch.side_effect = [OSError("Launch interrupted"), child]
        path = str(self.home / "document")
        with patch.object(threading.Thread, "start", autospec=True, side_effect=readers.append):
            self.start(self.window, "self-test")
            self.idle()
            self.assertIn("Launch interrupted", self.window.result.set_text.call_args[0][0])
            self.start(self.window, "scan", path)
        self.assertIs(self.window.job, child)
        self.assertEqual(self.launch.call_count, 2)
        self.assertEqual(self.launch.call_args[0][0][1:], ["scan", path])
        self.window.cancel.show.assert_called_once_with()
        self.window.actions[0].set_sensitive.assert_called_once_with(False)
        self.activity.assert_called_once_with(self.window.spinner, True)
        self.cue.assert_called_once_with("scan-start")
        self.assertEqual(len(readers), 2)
        for index, reader in enumerate(readers):
            reader.start()
            reader.join(2)
            self.assertFalse(reader.is_alive())
            if not index:
                self.window.read.assert_not_called()
        self.window.read.assert_called_once_with(child)


if __name__ == "__main__":
    unittest.main()
