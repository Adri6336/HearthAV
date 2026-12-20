#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Inert lifecycle controls. Worker actions, services and delivery are simulated."""
from contextlib import closing, contextmanager, ExitStack, redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import runpy
import sqlite3
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import events
import guard
import ledger
import monitor
import notify
import response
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

        def inspect(path, engine):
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
        with patch.object(events, "monitor_status", return_value=status), \
                patch.object(response, "manual_headroom", return_value=1536 << 20), \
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
