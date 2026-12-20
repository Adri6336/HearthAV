# SPDX-License-Identifier: GPL-2.0-only
"""Private log, no desktop or external notification calls."""
from contextlib import ExitStack
import subprocess
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

import desktop
import events
import scanner
import voices


class ManualCapacity(unittest.TestCase):
    def test_low_memory_message_survives_manual_and_test_completion(self):
        for testing in (False, True):
            window = Mock(closed=False, busy=False, actions=[], testing=testing, home_scan=False)
            with self.subTest(testing=testing), patch.object(voices, "play") as cue, \
                    patch.object(desktop.alloy, "activity"):
                desktop.Window.done(window, 2, "HearthAV · " + scanner.LOW_SCAN_MEMORY)
                window.result.set_text.assert_called_once_with(scanner.LOW_SCAN_MEMORY)
                window.review_scan.set_visible.assert_called_once_with(False)
                self.assertIsNone(window.job)
                cue.assert_called_once_with("test-failed" if testing else "incomplete")


class DirectDelivery(unittest.TestCase):
    def setUp(self):
        stack = self.stack = ExitStack()
        self.addCleanup(stack.close)
        self.home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        state = self.home / ".local/state/hearthav"
        stack.enter_context(patch.multiple(scanner, HOME=self.home, STATE=state))
        stack.enter_context(patch.object(events, "STATE", state))
        self.voice = stack.enter_context(patch.object(voices, "play"))
        self.send = stack.enter_context(patch.object(events.subprocess, "run"))
        self.now = stack.enter_context(patch.object(events, "time"))
        self.now.time.return_value = time.time()
        self.now.monotonic.return_value = 1.
        exists = Path.exists
        stack.enter_context(patch.object(Path, "exists",
                                        lambda p: str(p) == "/usr/bin/notify-send" or exists(p)))

    def logger(self, **kw):
        self.log = events.Log(desktop=True, **kw)
        self.addCleanup(self.log.close)

    def emit(self, name="private-note", **kwargs):
        return self.log.emit("match", self.home / name, "Inert control", "0" * 64, **kwargs)

    def test_failed_send_does_not_start_the_successful_duplicate_cooldown(self):
        self.logger()
        failures = (subprocess.CalledProcessError(1, "notify-send"),
                    subprocess.TimeoutExpired("notify-send", 3), OSError("unavailable"))
        self.send.side_effect = [*failures, None, None]
        for elapsed, expected in ((1, 1), (2, 1), (11, 2), (21, 3), (31, 4), (76, 4), (3630, 4), (3631, 5)):
            self.now.monotonic.return_value = elapsed
            self.assertTrue(self.emit())
            self.assertEqual(self.send.call_count, expected)
        self.assertTrue(self.send.call_args.kwargs["check"])
        self.assertEqual(self.voice.call_count, 2)
        self.assertEqual(len(self.log.recent()), 1)
        self.assertTrue(self.log.integrity()["valid"])

    def test_successful_aggregation_uses_elapsed_time_not_wall_clock(self):
        self.logger()
        self.emit()
        self.now.time.return_value += 7200
        self.emit("another-note")
        self.assertEqual(self.send.call_count, 1)
        self.now.time.return_value -= 14400
        self.now.monotonic.return_value += 45
        self.emit("third-note")
        self.assertEqual(self.send.call_count, 2)

    def test_preview_alert_uses_only_the_fixed_interactive_title(self):
        self.logger()
        with patch("notify.PREVIEW", True), patch("notify.review_notice", return_value=True) as interactive:
            self.assertTrue(self.emit())
            interactive.assert_called_once_with("Possible threat")
            self.send.assert_not_called()
            self.voice.assert_called_once_with("match")

    def test_voice_unavailable_does_not_hide_visual_warning(self):
        self.logger()
        self.voice.side_effect = RuntimeError("No threads")
        self.assertTrue(self.emit())
        self.send.assert_called_once()
        command = self.send.call_args.args[0]
        self.assertEqual(command[command.index("-t") + 1], "0")
        self.assertNotIn("private-note", str(command))

    def test_unavailable_sender_thread_preserves_a_bounded_direct_attempt(self):
        self.logger(background=True)
        with patch.object(threading.Thread, "start", side_effect=RuntimeError("No threads")):
            self.emit()
            self.emit()
        self.log.drain_notices()
        self.send.assert_called_once()
        self.assertEqual(self.send.call_args.kwargs["timeout"], 3)
        self.assertFalse(self.log.delivering)

    def test_direct_background_sender_does_not_block_independent_notices(self):
        self.logger(background=True)
        started = {key: threading.Event() for key in ("review", "match", "major")}
        release = threading.Event()
        timeouts = []

        def slow(argv, **kw):
            title = argv[-2]
            kind = "review" if "review" in title else "major" if "intrusion" in title else "match"
            started[kind].set()
            if not release.wait(4):
                timeouts.append(kind)

        self.send.side_effect = slow
        try:
            self.log.emit("review", self.home, "Synthetic")
            self.assertTrue(started["review"].wait(1))
            for _ in range(12):
                self.log.emit("review", self.home, "Synthetic")
                self.emit()
                self.emit(name="trap", rule_id="deception.major")
            self.assertTrue(started["major"].wait(1))
            self.assertTrue(started["match"].wait(1))
            self.assertEqual(self.send.call_count, 3)
            self.assertEqual(len(self.log.delivering), 3)
            self.assertEqual(len(self.log.recent()), 3)
            self.assertTrue(self.log.integrity()["valid"])
        finally:
            release.set()
            self.log.drain_notices()
        self.assertFalse(timeouts)
        self.assertFalse(self.log.delivering)

    def test_failed_background_delivery_reopens_only_after_cooldown(self):
        self.logger(background=True)
        self.send.side_effect = [OSError("display busy"), None]
        for delay, calls in ((0, 1), (4, 1), (5, 2), (3604, 2)):
            self.now.monotonic.return_value = delay
            self.emit()
            self.log.drain_notices()
            self.assertEqual(self.send.call_count, calls)
        self.assertFalse(self.log.failed or self.log.delivering)

    def shutdown(self, **flags):
        window = Mock(gnome_watch=None, inspector=None, log=self.log, closed=False,
                      busy=flags.get("busy", False), loading=flags.get("loading", False))
        with patch.object(desktop.GLib, "source_remove"), patch.object(desktop.Gtk, "main_level", return_value=0):
            desktop.Window.shutdown(window)
        self.assertTrue(window.closed)

    def test_window_close_owns_the_database_lock_only_for_sqlite(self):
        self.logger()
        drain = self.log.drain_notices
        db = self.log.db

        def checked_drain():
            # Fail deterministically before a non-reentrant reacquisition.
            self.assertFalse(self.log.lock.locked())
            drain()

        def checked_close():
            self.assertTrue(self.log.lock.locked())
            db.close()

        with patch.object(self.log, "drain_notices", side_effect=checked_drain) as notices, \
                patch.object(self.log, "db", close=Mock(side_effect=checked_close)) as watched:
            self.shutdown()
            notices.assert_called_once()
            watched.close.assert_called_once()

    def test_in_flight_notice_can_finish_while_window_closes(self):
        self.logger(background=True)
        started, release = threading.Event(), threading.Event()

        def slow(*args, **kwargs):
            started.set()
            release.wait(4)

        self.send.side_effect = slow
        self.emit()
        self.assertTrue(started.wait(2))
        sender, = self.log.delivering.values()
        join = sender.join
        drain = self.log.drain_notices

        def finish():
            self.assertFalse(self.log.lock.locked())
            release.set()
            join(2)
            self.assertFalse(sender.is_alive())

        def checked_drain():
            self.assertFalse(self.log.lock.locked())
            drain()

        try:
            with patch.object(self.log, "drain_notices", side_effect=checked_drain), \
                    patch.object(sender, "join", side_effect=finish) as joined:
                self.shutdown()
                joined.assert_called_once()
        finally:
            release.set()
            join(2)
        self.assertFalse(self.log.delivering)

    def test_window_leaves_an_active_reader_or_writer_its_connection(self):
        self.logger()
        for flags in (dict(busy=True), dict(loading=True), dict(busy=True, loading=True)):
            self.shutdown(**flags)
            self.assertTrue(self.log.integrity()["valid"])
