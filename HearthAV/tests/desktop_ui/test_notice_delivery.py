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

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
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

    def test_window_always_closes_log_even_when_busy_or_loading(self):
        import sqlite3
        for flags in (dict(busy=True), dict(loading=True), dict(busy=True, loading=True)):
            with self.subTest(**flags):
                log = events.Log(desktop=True)
                self.log = log
                self.shutdown(**flags)
                with self.assertRaises(sqlite3.ProgrammingError):
                    log.db.execute("SELECT 1")

    def test_sqlite_busy_timeout_pid_and_change_dedup_and_quiet_notices(self):
        self.logger()
        timeout_ms = self.log.db.execute("PRAGMA busy_timeout").fetchone()[0]
        self.assertEqual(timeout_ms, 15000)
        # ADR-0018: per-PID distinctness within the 60s runtime window, repeating same PID coalesces
        self.log.emit("review", "/usr/bin/app", "Program running from a temporary directory (PID 101)")
        self.log.emit("review", "/usr/bin/app", "Program running from a temporary directory (PID 202)")
        self.log.emit("review", "/usr/bin/app", "Program running from a temporary directory (PID 101)")
        self.assertEqual(len(self.log.recent()), 2)
        # Routine change events deduplicate within 1h (including across +120s) and do not spam popups
        self.send.reset_mock()
        self.voice.reset_mock()
        self.log.emit("change", "System activity", "A scheduled task started. Check whether you recognize it.",
                      rule_id="journal.timer_started")
        self.log.emit("change", "System activity", "A scheduled task started. Check whether you recognize it.",
                      rule_id="journal.timer_started")
        self.log.emit("change", "Firewall", "Your network changed. HearthAV updated its firewall checks.",
                      rule_id="fw.network_refresh")
        self.log.emit("change", "/home/u/ext", "Browser extension code added or changed",
                      rule_id="browser.extension_change")
        self.log.emit("change", "System activity", "An administrator session started. Check whether you expected it.",
                      rule_id="journal.privileged_session")
        self.log.emit("change", "HearthAV", "HearthAV archived old activity history and started learning again. Protection is still running.",
                      rule_id="coverage.learning_expired")
        self.send.assert_not_called()
        self.voice.assert_not_called()
        # 2 distinct PID process alerts + 5 distinct change events (duplicate timer_started coalesced!)
        self.assertEqual(len(self.log.recent()), 7)
        # Routine change still coalesces after +120s (< 3600s dedup window)
        self.now.time.return_value += 120
        self.log.emit("change", "System activity", "A scheduled task started. Check whether you recognize it.",
                      rule_id="journal.timer_started")
        self.assertEqual(len(self.log.recent()), 7)
        # Accurate titles never mislabel browser/firewall/journal as Startup settings changed
        self.assertEqual(events.notice_title("change", "browser.extension_change"), "Browser extension updated")
        self.assertEqual(events.notice_title("change", "fw.network_refresh"), "Firewall status changed")
        self.assertEqual(events.notice_title("change", "journal.timer_started"), "System activity logged")
        self.assertEqual(events.notice_title("change", "journal.privileged_session"), "System activity logged")
        self.assertEqual(events.notice_title("change", "coverage.learning_expired"), "System activity logged")
        self.assertEqual(events.notice_title("change", "startup.changed"), "Startup settings changed")
        # After 1 hour (+3601s total from first emission), routine change records again
        self.now.time.return_value += 3481
        self.log.emit("change", "System activity", "A scheduled task started. Check whether you recognize it.",
                      rule_id="journal.timer_started")
        self.assertEqual(len(self.log.recent()), 8)

    def test_active_review_notice_does_not_fall_through_to_notify_send(self):
        import notify
        self.logger()
        active_proc = Mock()
        active_proc.poll.return_value = None
        with patch.object(notify, "PREVIEW", True), \
                patch.object(notify, "review_jobs", {"Possible threat": active_proc}), \
                patch.object(notify.subprocess, "run") as notify_fallback:
            self.assertTrue(notify.send(True, "Possible threat", "body"))
            notify_fallback.assert_not_called()
            self.assertTrue(self.emit())
            self.send.assert_not_called()

    def test_notify_findings_cooldown_and_recovery_guide_critical_only(self):
        import notify
        self.logger()
        self.log.desktop = False
        self.log.emit("review", self.home / "a", "Synthetic 1")
        cursor = {}
        with patch.object(notify, "STATE", events.STATE), \
                patch.object(notify, "send", return_value=True) as send:
            notify.findings(cursor)
            self.assertEqual(send.call_count, 1)
            # Second non-critical review within 180s is throttled
            self.log.emit("review", self.home / "b", "Synthetic 2")
            notify.findings(cursor)
            self.assertEqual(send.call_count, 1)
            # Critical match delivers immediately despite cooldown!
            self.log.emit("match", self.home / "c", "ClamAV · Test", "1" * 64)
            notify.findings(cursor)
            self.assertEqual(send.call_count, 2)
            self.assertTrue(send.call_args.args[0])
        # Verify non-critical review_action omits "Open recovery guide"
        import inspect
        src = inspect.getsource(notify.review_action)
        self.assertIn('if critical else ["review", "View activity"]', src)

    def test_quarantine_and_dismiss_clear_alarm_and_keep_quarantined_visible(self):
        self.logger()
        self.log.desktop = False
        sha = "a" * 64
        self.log.emit("match", self.home / "evil.bin", "ClamAV · Test.Malware", sha)
        self.assertEqual(self.log.attention_counts(), {"match": 1})
        self.assertEqual(self.log.open_match_rule(0), "clamav.match")
        # Quarantine via activity record immediately clears red alarm while keeping item visible
        self.log.record("quarantined", "gui", event_id=1)
        self.assertEqual(self.log.attention_counts(), {})
        self.assertIsNone(self.log.open_match_rule(0))
        self.assertEqual(self.log.recent(attention_only=True), [])
        all_rows = self.log.recent(with_ids=True)
        self.assertEqual(len(all_rows), 1)
        self.assertTrue(all_rows[0][6]["quarantined"])
        # Dismissing another alert clears it cleanly without breaking ledger integrity
        self.log.emit("review", self.home / "adv.txt", "Synthetic advisory", "b" * 64)
        self.assertEqual(self.log.attention_counts(), {"review": 1})
        self.log.dismiss(2, actor="gui")
        self.assertEqual(self.log.attention_counts(), {})
        self.assertEqual(self.log.recent(attention_only=True), [])
        self.assertEqual(len(self.log.recent()), 1)  # Quarantined item remains; dismissed hidden
        self.assertTrue(self.log.integrity()["valid"])

    def test_dismiss_major_alert_handles_none_records_and_clears_all_open_traps(self):
        self.logger()
        self.log.desktop = False
        for i in range(3):
            self.log.emit("match", f"trap-{i}", "Major intrusion", rule_id="deception.major")
        self.assertEqual(len(self.log.open_events_for_rule("deception.major")), 3)
        window = Mock(records=None, log=self.log, _last_status_data={"pid": 1234, "deception": {"major_count": 3}})
        window.confirm.return_value = True
        captured = {}
        window.background.side_effect = lambda fn: captured.setdefault("msg", fn())
        desktop.Window.dismiss_major_alert(window)
        self.assertIn("3", captured["msg"])
        self.assertEqual(self.log.open_events_for_rule("deception.major"), [])
        self.assertEqual(self.log.attention_counts(), {})
        self.assertIsNone(self.log.open_match_rule(0))

    def test_voices_calm_sound_level_preference(self):
        with tempfile.TemporaryDirectory() as tmp:
            lvl_path = Path(tmp) / "sound-level"
            with patch.object(voices, "LEVEL_CHOICE", lvl_path):
                self.assertEqual(voices.selected_level(), "all")
                self.assertTrue(voices.cue_allowed("advisory"))
                voices.choose_level("critical")
                self.assertEqual(voices.selected_level(), "critical")
                self.assertTrue(voices.cue_allowed("match"))
                self.assertTrue(voices.cue_allowed("intrusion"))
                self.assertFalse(voices.cue_allowed("advisory"))
                self.assertFalse(voices.cue_allowed("review"))
                self.assertTrue(voices.cue_allowed("advisory", preview=True))
                voices.choose_level("silent")
                self.assertFalse(voices.cue_allowed("match"))
                self.assertTrue(voices.cue_allowed("match", preview=True))

    def test_window_read_try_finally_and_calm_sampling_done(self):
        # Broken stdout stream still calls done() via try/finally
        bad_stream = Mock()
        bad_stream.__enter__ = Mock(return_value=bad_stream)
        bad_stream.__exit__ = Mock(return_value=False)
        bad_stream.__iter__ = Mock(side_effect=OSError("broken pipe"))
        job = Mock(stdout=bad_stream)
        job.wait.return_value = 2
        window = Mock(closed=False, busy=False, actions=[], testing=False, home_scan=False)
        with patch.object(desktop.GLib, "idle_add", side_effect=lambda fn, *a: fn(*a)):
            desktop.Window.read(window, job)
        window.done.assert_called_once()
        # Exit 0 with bounded-budget sampling renders calm "No threats found" badge
        with patch.object(voices, "play"), patch.object(desktop.alloy, "activity"), \
                patch.object(desktop, "status_tag") as tag:
            desktop.Window.done(
                window, 0,
                "Checked 12 files · Threats: 0 · Needs review: 0 · Sampled (size/archive budget): 2 · Errors: 0",
            )
        tag.assert_called_once_with(window.scan_badge, "No threats found", "safe")
        self.assertIn("sampled", window.result.set_text.call_args.args[0].lower())
