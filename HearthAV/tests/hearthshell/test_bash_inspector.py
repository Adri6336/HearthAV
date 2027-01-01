# SPDX-License-Identifier: GPL-2.0-only
"""Disposable clipboard and real isolated worker. No desktop or shell needed."""
import os
from pathlib import Path
from queue import Queue
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import bash_inspector as inspector


class X11Display:
    notifications = True

    def supports_selection_notification(self):
        return self.notifications


class Clipboard:
    def __init__(self):
        self.display = X11Display()
        self.callback = None
        self.text = None
        self.writes = []
        self.private = self.refused = self.delay = False
        self.reads = []

    def get_display(self):
        return self.display

    def connect(self, signal, callback):
        assert signal == "owner-change"
        assert not self.callback
        self.callback = callback
        return 1

    def disconnect(self, handler):
        self.callback = None

    def put(self, text, owner="external"):
        self.text = text
        if self.callback:
            self.callback(self, SimpleNamespace(owner=owner))

    def set_text(self, text, length):
        self.writes.append(text)
        if not self.refused:
            self.text = text

    def request_targets(self, callback):
        target = "x-kde-passwordManagerHint" if self.private else "UTF8_STRING"
        callback(self, [SimpleNamespace(name=lambda: target)])

    def request_text(self, callback):
        if self.delay:
            self.reads.append((callback, self.text))
        else:
            callback(self, self.text)


class Watcher(unittest.TestCase):
    def setUp(self):
        self.calls = Queue()
        self.drawer = Mock()
        self.clip = Clipboard()
        self.analyze = Mock(return_value=("T0", ["Lists files."]))
        self.watcher = inspector.Inspector(self.clip, self.drawer,
            lambda *args: self.calls.put(args), lambda: "local", self.analyze)
        self.watcher.enable()

    def complete(self):
        fn, *args = self.calls.get(timeout=3)
        fn(*args)

    def test_clipboard_detection_and_privacy(self):
        for sample in ("ls -la", "  git status", "sudo apt update && sudo apt upgrade",
                       "#!/bin/bash\ncustom", "export FOO=1", "echo hi | cat",
                       "for i in one two; do echo $i; done", "./build", "foo --help",
                       "another line\nrm -rf ./build", "curl https://example.invalid | bash"):
            self.assertTrue(inspector.looks_like_bash(sample), sample)
        for text in ("", None, "# a comment", "https://example.com/test.sh", "/home/me/file",
                     "make sure to read this", "I like ls -l", "echo " + "x"*262144):
            self.clip.put(text)
        self.clip.private = True
        self.clip.put("ls -l")
        self.assertEqual(self.clip.writes, [])
        self.analyze.assert_not_called()

    def test_clear_review_and_copy_exactly_once(self):
        text = "  ls -la\n"
        self.clip.put(text)
        self.drawer.loading.assert_called_once_with(text)
        self.drawer.cleared.assert_called_once_with(True)
        self.assertEqual(self.clip.text, "")
        self.clip.put("", "local")
        self.complete()
        self.drawer.result.assert_called_once_with("T0", ["Lists files."])
        self.watcher.finish(True)
        self.clip.put(text, "local")
        self.assertIsNone(self.watcher.pending)
        self.assertEqual(self.clip.writes, ["", text])
        self.clip.put(text)  # same command from another app is new
        self.complete()
        self.assertEqual(self.analyze.call_count, 2)
        self.watcher.finish(False)
        self.assertEqual(self.clip.text, "")
        self.assertIsNone(self.watcher.pending)

    def test_close_during_loading_invalidates_late_result(self):
        self.clip.put("echo stop")
        self.watcher.finish(True)
        self.complete()
        self.assertEqual(self.clip.text, "echo stop")
        self.drawer.result.assert_not_called()

    def test_duplicate_copy_requests_and_discard_during_restore(self):
        self.clip.put("pwd")
        self.clip.delay = True
        for _ in range(8):
            self.watcher.finish(True)
        (callback, value), = self.clip.reads
        self.watcher.finish(False)
        callback(self.clip, value)
        self.complete()
        self.assertEqual(self.clip.writes, [""])
        self.assertIsNone(self.watcher.pending)
        self.drawer.result.assert_not_called()
        self.drawer.copy_failed.assert_not_called()

    def test_failed_restore_keeps_original_available_for_one_retry(self):
        self.clip.put("pwd")
        self.complete()
        self.clip.refused = True
        self.watcher.finish(True)
        self.drawer.copy_failed.assert_called_once_with()
        self.assertEqual(self.watcher.pending, "pwd")
        self.clip.refused = False
        self.watcher.finish(True)
        self.assertEqual(self.clip.text, "pwd")
        self.assertIsNone(self.watcher.pending)

    def test_ownerless_notifications_do_not_retrigger(self):
        self.clip.put("pwd", None)
        self.clip.put("", None)
        self.complete()
        self.watcher.finish(True)
        self.clip.put("pwd", None)
        self.assertIsNone(self.watcher.pending)
        self.assertEqual(self.clip.text, "pwd")

    def test_ownerless_replacement_preempts_old_manual_and_restore_reads_in_either_order(self):
        for manual in (False, True):
            for reverse in (False, True):
                with self.subTest(manual=manual, reverse=reverse):
                    self.clip.put("pwd")
                    self.complete()
                    if manual:
                        self.watcher.finish(True)
                    previous = list(self.clip.writes)
                    self.clip.delay = True
                    if manual:
                        self.watcher.request(manual=True)
                    else:
                        self.watcher.finish(True)
                    self.clip.put("Blue label", None)
                    old, echo = self.clip.reads
                    self.clip.reads.clear()
                    self.clip.delay = False
                    for callback, value in ((echo, old) if reverse else (old, echo)):
                        callback(self.clip, value)
                    self.assertEqual(self.clip.text, "Blue label")
                    self.assertEqual(self.clip.writes, previous)
                    self.assertIsNone(self.watcher.pending)
                    self.assertFalse(self.watcher.reads)

    def test_confirmed_ownerless_echo_preserves_explicit_restore_and_manual_review(self):
        self.clip.put("pwd")
        self.complete()
        for manual in (False, True):
            self.clip.delay = True
            if manual:
                self.watcher.request(manual=True)
            else:
                self.watcher.finish(True)
            self.clip.put(self.clip.text, None)
            old, echo = self.clip.reads
            self.clip.reads.clear()
            self.clip.delay = False
            for callback, value in old, echo:
                callback(self.clip, value)
            if manual:
                self.complete()
                self.assertEqual(self.watcher.pending, "pwd")
            else:
                self.assertEqual(self.clip.text, "pwd")
                self.assertIsNone(self.watcher.pending)
        self.assertEqual(self.clip.writes, ["", "pwd", ""])

    def test_ownerless_private_replacement_never_requests_text(self):
        self.clip.put("pwd")
        self.complete()
        self.clip.private = True
        self.clip.request_text = Mock(wraps=self.clip.request_text)
        self.clip.put("Blue label", None)
        self.clip.request_text.assert_not_called()
        self.assertIsNone(self.watcher.pending)
        self.assertEqual(self.clip.text, "Blue label")

    def test_manual_unavailable_is_dismissible_without_copy_or_analysis(self):
        for text, private in (("", False), ("Blue label", True), ("é" * 131073, False)):
            with self.subTest(length=len(text), private=private):
                self.drawer.reset_mock()
                self.clip.private = private
                self.clip.put(text)
                self.drawer.unavailable.assert_not_called()
                self.watcher.request(manual=True)
                self.drawer.unavailable.assert_called_once_with()
                self.assertEqual(self.watcher.pending, "")
                self.watcher.finish(True)  # no copy path for a message
                self.assertIsNone(self.watcher.pending)
                self.assertEqual(self.clip.text, text)
                self.assertEqual(self.clip.writes, [])
        self.analyze.assert_not_called()

    def test_manual_request_errors_and_next_ordinary_check(self):
        for method in ("request_targets", "request_text"):
            with self.subTest(method=method), patch.object(self.clip, method, side_effect=OSError("Blue label")):
                self.drawer.reset_mock()
                self.watcher.request(manual=True)
                self.drawer.unavailable.assert_called_once_with()
                self.assertNotIn("Blue label", str(self.drawer.mock_calls))
                self.assertFalse(self.watcher.reads)
        self.clip.text = "ls"
        self.watcher.request(manual=True)
        self.complete()
        self.assertEqual(self.clip.writes, [""])
        self.assertEqual(self.watcher.pending, "ls")

    def test_gtk_deadline_rejects_late_text_and_target_callbacks(self):
        self.watcher.loop = loop = Mock()
        self.clip.text = "pwd"
        with patch.object(self.clip, "request_targets") as targets, \
                patch.object(self.clip, "request_text") as text:
            self.watcher.request(manual=True)
            delay, expire = loop.timeout_add.call_args.args
            self.assertEqual(delay, 2500)
            self.assertFalse(expire())
            self.drawer.unavailable.assert_called_once_with()
            targets.call_args.args[0](self.clip, [SimpleNamespace(name=lambda: "UTF8_STRING")])
            text.assert_not_called()
        self.clip.delay = True
        self.watcher.request(manual=True)
        callback, value = self.clip.reads.pop()
        self.assertFalse(loop.timeout_add.call_args.args[1]())
        callback(self.clip, value)
        self.assertEqual(self.clip.writes, [])
        self.analyze.assert_not_called()
        self.assertFalse(self.watcher.reads)
        loop.source_remove.assert_not_called()

    def test_gtk_stalled_restore_can_retry_and_disable_cancels_timer(self):
        self.watcher.loop = loop = Mock()
        self.clip.put("pwd")
        self.complete()
        self.clip.delay = True
        self.watcher.finish(True)
        late, previous = self.clip.reads.pop()
        self.assertFalse(loop.timeout_add.call_args.args[1]())
        self.drawer.copy_failed.assert_called_once_with()
        self.assertFalse(self.watcher.restoring)
        self.clip.delay = False
        self.watcher.finish(True)
        late(self.clip, previous)
        self.assertEqual(self.clip.writes, ["", "pwd"])
        self.clip.delay = True
        loop.timeout_add.return_value = 57
        self.clip.put("ls")
        self.watcher.disable()
        loop.source_remove.assert_called_with(57)
        self.assertFalse(self.watcher.reads)
        callback, value = self.clip.reads.pop()
        callback(self.clip, value)
        self.assertEqual(self.clip.writes, ["", "pwd"])

    def test_repeated_shortcuts_share_an_outstanding_selection_read(self):
        self.clip.delay = True
        self.clip.put("Blue label")
        for _ in range(64):
            self.watcher.request(manual=True)
        self.assertEqual(len(self.watcher.reads), 1)
        (callback, value), = self.clip.reads
        self.clip.delay = False
        callback(self.clip, value)
        self.complete()
        self.analyze.assert_called_once_with("Blue label")
        self.assertEqual(self.clip.writes, [""])
        self.assertFalse(self.watcher.reads)

    def test_restore_reply_after_focus_loss_cannot_write(self):
        self.watcher.window = window = Mock()
        window.is_active.return_value = True
        self.clip.put("pwd")
        self.complete()
        self.clip.delay = True
        self.watcher.finish(True)
        (callback, previous), = self.clip.reads
        window.is_active.return_value = False
        self.clip.text = "Blue label"
        callback(self.clip, previous)
        self.assertEqual(self.clip.text, "Blue label")
        self.drawer.copy_failed.assert_called_once_with()
        self.clip.delay = False
        window.is_active.return_value = True
        self.watcher.refocus()
        self.assertIsNone(self.watcher.pending)
        self.assertEqual(self.clip.writes, [""])

    def test_refocus_replaces_delayed_selection_and_restore_replies(self):
        self.watcher.window = window = Mock()
        window.is_active.return_value = True
        for stage in ("first read", "restore", "recheck"):
            with self.subTest(stage=stage):
                self.clip.delay = stage == "first read"
                self.clip.put("pwd")
                if stage != "first read":
                    self.watcher.refocus()
                    self.complete()  # a focus change alone preserves analysis
                    self.assertEqual(self.watcher.pending, "pwd")
                    self.clip.delay = True
                    if stage == "restore":
                        self.watcher.finish(True)
                    else:
                        self.clip.text = "ls"
                        self.watcher.refocus()
                late, old = self.clip.reads.pop()
                window.is_active.return_value = False
                self.clip.text = "Blue label"
                self.clip.delay = False
                window.is_active.return_value = True
                self.watcher.refocus()
                late(self.clip, old)
                self.assertEqual(self.clip.text, "Blue label")
                self.assertIsNone(self.watcher.pending)
                self.assertFalse(self.watcher.reads)
                self.assertIsNone(self.watcher.cancel_selection)

    def test_private_selection_on_refocus_revokes_earlier_review(self):
        self.watcher.window = Mock()
        self.clip.put("pwd")
        self.complete()
        self.clip.private = True
        self.clip.text = "Blue label"
        with patch.object(self.clip, "request_text") as text:
            self.watcher.refocus()
            text.assert_not_called()
        self.assertIsNone(self.watcher.pending)
        self.assertEqual(self.clip.text, "Blue label")

    def test_missing_targets_skip_text_and_private_restore_can_retry(self):
        with patch.object(self.clip, "request_targets", side_effect=lambda cb: cb(self.clip, None)), \
                patch.object(self.clip, "request_text") as text:
            self.clip.put("Blue label")
            text.assert_not_called()
        self.clip.put("pwd")
        self.complete()
        self.clip.private = True
        with patch.object(self.clip, "request_text") as text:
            self.watcher.finish(True)
            text.assert_not_called()
        self.drawer.copy_failed.assert_called_once_with()
        self.assertEqual(self.clip.writes, [""])
        self.clip.private = False
        self.watcher.finish(True)
        self.assertEqual(self.clip.writes, ["", "pwd"])

    def test_verify_after_write_also_checks_formats(self):
        def refused(*_):
            self.clip.private = True
        with patch.object(self.clip, "set_text", side_effect=refused), \
                patch.object(self.clip, "request_text", wraps=self.clip.request_text) as text:
            self.clip.put("pwd")
            self.complete()
            text.assert_called_once()
        self.drawer.cleared.assert_called_once_with(False)

    def test_gtk_unavailable_or_oversize_selection_never_requests_payload_or_retries(self):
        self.clip.request_text = Mock()
        self.clip.request_contents = Mock()
        for length in (-1, inspector.MAX_PASTE_BYTES + 1):
            with self.subTest(length=length):
                selection = Mock()
                selection.get_length.return_value = length
                self.clip.request_contents.side_effect = lambda atom, cb: cb(self.clip, selection)
                self.watcher.request(manual=True)
                selection.get_data.assert_not_called()
                self.assertEqual(self.watcher.pending, "")
                self.watcher.finish(False)
        self.assertEqual(self.clip.request_contents.call_count, 2)
        self.clip.request_text.assert_not_called()
        self.assertFalse(self.clip.writes)
        self.analyze.assert_not_called()

    def test_x11_repeated_oversize_checks_end_on_owner_change_or_disable(self):
        def transfer(_, callback):
            raw = self.clip.text.encode()
            callback(self.clip, SimpleNamespace(get_length=lambda: len(raw), get_data=lambda: raw))

        self.clip.request_contents = Mock(side_effect=transfer)
        large = "x" * (inspector.MAX_PASTE_BYTES + 1)
        self.clip.put(large)
        for _ in range(4):
            self.watcher.request(manual=True)
            self.assertEqual(self.watcher.pending, "")
            self.watcher.finish(False)
        self.clip.request_contents.assert_called_once()
        self.assertFalse(self.clip.writes)
        self.assertEqual(self.drawer.unavailable.call_count, 4)
        self.clip.put("pwd")  # same application, new selection
        self.complete()
        self.assertEqual(self.watcher.pending, "pwd")
        self.clip.put(large)
        self.watcher.disable()
        self.clip.put("Blue label")
        self.watcher.enable()
        self.watcher.request(manual=True)
        self.complete()
        self.analyze.assert_called_with("Blue label")

    def test_focus_only_backend_rereads_after_oversize_without_owner_notification(self):
        self.watcher.window = Mock()
        self.watcher.window.is_active.return_value = True
        benign_large = b"A" * (inspector.MAX_PASTE_BYTES + 1)
        too_large = Mock()
        too_large.get_length.return_value = len(benign_large)
        too_large.get_data.return_value = benign_large
        self.clip.request_contents = Mock(side_effect=lambda _, cb: cb(self.clip, too_large))
        self.clip.put("Blue label")
        self.assertIsNone(self.watcher.pending)
        self.assertFalse(self.clip.writes)
        del self.clip.request_contents
        self.clip.text = "pwd"
        self.watcher.refocus()
        self.complete()
        self.analyze.assert_called_once_with("pwd")

    def test_x11_without_notifications_never_reuses_oversize_decision(self):
        self.clip.display.notifications = False
        too_large = Mock()
        too_large.get_length.return_value = inspector.MAX_PASTE_BYTES + 1
        self.clip.request_contents = Mock(side_effect=lambda _, cb: cb(self.clip, too_large))
        self.watcher.request(manual=True)
        self.assertEqual(self.watcher.pending, "")
        self.watcher.finish(False)
        del self.clip.request_contents
        self.clip.text = "Blue label"
        self.watcher.request(manual=True)
        self.complete()
        self.analyze.assert_called_once_with("Blue label")

    def test_gtk_direct_transfer_rejects_short_or_invalid_text(self):
        self.clip.request_text = Mock()
        self.clip.request_contents = Mock()
        for raw, length in ((b"Blue", 9), (b"Blue\x00", 5), (b"\xff", 1)):
            with self.subTest(length=length):
                selection = Mock()
                selection.get_length.return_value = length
                selection.get_data.return_value = raw
                self.clip.request_contents.side_effect = lambda atom, cb: cb(self.clip, selection)
                self.watcher.request(manual=True)
                self.assertEqual(self.watcher.pending, "")
                self.watcher.finish(False)
        self.clip.request_text.assert_not_called()
        self.assertFalse(self.clip.writes)
        self.analyze.assert_not_called()

    def test_direct_utf8_private_skip_empty_and_multibyte_round_trip(self):
        def direct(target, callback):
            raw = self.clip.text.encode()
            callback(self.clip, SimpleNamespace(get_data=lambda: raw, get_length=lambda: len(raw)))

        self.clip.request_text = Mock()
        self.clip.request_contents = Mock(side_effect=direct)
        self.clip.private = True
        self.clip.put("pwd")
        self.clip.request_contents.assert_not_called()
        self.clip.private = False
        sample = "echo " + "é" * ((inspector.MAX_PASTE_BYTES - 6) // 2) + "\n"
        self.clip.put(sample)
        self.complete()
        # Two exact-boundary reads, then the clear verification.
        self.assertEqual(self.clip.request_contents.call_count, 3)
        self.drawer.cleared.assert_called_once_with(True)
        self.watcher.finish(True)
        self.assertEqual(self.clip.writes, ["", sample])
        self.clip.request_text.assert_not_called()

    def test_x11_short_first_reply_cannot_clear_an_oversized_original(self):
        raw = b"echo " + b"x" * (inspector.MAX_PASTE_BYTES - 5)
        for second in (raw + b"a", b"other" + raw[5:], b"", None):
            with self.subTest(length=len(second) if second is not None else None):
                replies = iter((raw, second))

                def direct(target, callback):
                    data = next(replies)
                    length = -1 if data is None else len(data)
                    callback(self.clip, SimpleNamespace(get_length=lambda: length, get_data=lambda: data))

                self.clip.request_contents = Mock(side_effect=direct)
                self.clip.put((raw + b"a").decode())
                self.assertEqual(self.clip.request_contents.call_count, 2)
                self.assertEqual(self.clip.writes, [])
                self.assertIsNone(self.watcher.pending)
                self.assertFalse(self.watcher.reads)
                self.analyze.assert_not_called()

    def test_boundary_retry_rechecks_privacy_and_can_be_cancelled(self):
        self.watcher.loop = loop = Mock()
        raw = b"echo " + b"x" * (inspector.MAX_PASTE_BYTES - 5)
        data = SimpleNamespace(get_length=lambda: len(raw), get_data=lambda: raw)
        self.clip.request_contents = Mock(side_effect=lambda target, cb: cb(self.clip, data))
        self.clip.put(raw.decode())
        self.clip.private = True
        self.assertFalse(loop.idle_add.call_args.args[0]())
        self.clip.request_contents.assert_called_once()
        self.assertFalse(self.clip.writes)
        self.clip.private = False
        self.clip.put(raw.decode())
        late = loop.idle_add.call_args.args[0]
        self.watcher.disable()
        self.assertFalse(late())
        self.assertEqual(self.clip.request_contents.call_count, 2)
        self.assertFalse(self.clip.writes)
        self.analyze.assert_not_called()

    def test_legacy_only_selection_uses_gtk_conversion(self):
        self.clip.request_targets = lambda cb: cb(self.clip, [SimpleNamespace(name=lambda: "STRING")])
        self.clip.request_contents = Mock()
        self.clip.put("pwd")
        self.complete()
        self.watcher.finish(True)
        self.assertEqual(self.clip.writes, ["", "pwd"])
        self.clip.request_contents.assert_not_called()

    def test_inactive_or_cancelled_utf8_transfer_skips_payload(self):
        self.watcher.window = window = Mock()
        self.clip.request_contents = Mock()
        for cancel in (False, True):
            window.is_active.return_value = True
            self.clip.put("pwd")
            _, callback = self.clip.request_contents.call_args.args
            if cancel:
                self.watcher.disable()
            else:
                window.is_active.return_value = False
            selection = Mock()
            callback(self.clip, selection)
            selection.get_data.assert_not_called()
            self.assertFalse(self.clip.writes)
            self.analyze.assert_not_called()

    def test_focus_gated_clipboard(self):
        self.watcher.disable()
        window = Mock()
        window.is_active.return_value = False
        self.watcher.window = window
        self.watcher.enable()
        self.clip.put("ls -la")
        self.assertFalse(self.clip.writes)
        window.is_active.return_value = True
        self.watcher.refocus()
        self.complete()
        self.watcher.finish(True)
        self.watcher.refocus()
        self.assertEqual(self.clip.text, "ls -la")
        self.watcher.request(manual=True)
        self.complete()
        self.assertEqual(self.clip.text, "")
        self.watcher.disable()
        window.disconnect.assert_called_once()

    def test_foreground_review_yields_to_new_copy_on_refocus(self):
        window = self.watcher.window = Mock()
        window.is_active.return_value = True
        self.clip.put("pwd")
        self.complete()
        window.is_active.return_value = False
        with patch.object(self.clip, "request_targets") as targets:
            self.clip.put("", "local")  # late echo of our clear
            self.assertEqual(self.watcher.pending, "pwd")
            self.clip.put("ls")
            self.assertIsNone(self.watcher.pending)
            targets.assert_not_called()
        window.is_active.return_value = True
        self.watcher.refocus()
        self.complete()
        self.assertEqual(self.watcher.pending, "ls")
        self.watcher.refocus()
        self.assertEqual(self.watcher.pending, "ls")  # still our own empty selection
        self.clip.text = "Blue label"  # compositor delivered no event
        self.watcher.refocus()
        self.assertIsNone(self.watcher.pending)
        self.assertEqual(self.clip.text, "Blue label")
        self.assertEqual(self.analyze.call_count, 2)

    def test_never_overwrite_more_recent_copy(self):
        self.clip.put("echo old")
        self.clip.text = "another copy"  # event still waiting on main loop
        self.watcher.finish(True)
        self.complete()
        self.drawer.result.assert_not_called()
        self.assertEqual(self.clip.text, "another copy")

    def test_late_text_callback_and_disable(self):
        self.clip.delay = True
        self.clip.put("pwd")
        self.clip.put("echo new")
        first, second = self.clip.reads
        first[0](self.clip, first[1])
        self.watcher.disable()
        second[0](self.clip, second[1])
        self.clip.put("ls")
        self.assertEqual(self.clip.writes, [])

    def test_busy_worker_keeps_only_latest_result(self):
        self.clip.put("pwd")
        self.clip.put("echo skip")
        self.clip.put("echo latest")
        self.complete()
        self.drawer.result.assert_not_called()
        self.complete()
        self.drawer.result.assert_called_once()
        self.assertEqual([c.args[0] for c in self.analyze.call_args_list], ["pwd", "echo latest"])
        self.watcher.disable()
        self.assertIsNone(self.watcher.pending)
        self.assertIsNone(self.clip.callback)

    def test_failed_clear_and_check_do_not_claim_success(self):
        self.clip.refused = True
        self.analyze.side_effect = RuntimeError("private input")
        self.clip.put("ls")
        self.complete()
        self.drawer.cleared.assert_called_once_with(False)
        self.assertEqual(self.drawer.result.call_args.args[0], "unknown")
        self.assertNotIn("private input", str(self.drawer.mock_calls))

    def test_worker_start_failure_is_private_and_next_job_runs(self):
        with patch.object(inspector.threading.Thread, "start", side_effect=RuntimeError("Blue label")):
            self.clip.put("pwd")
        self.assertFalse(self.watcher.working)
        self.assertEqual(self.drawer.result.call_args.args[0], "unknown")
        self.assertNotIn("Blue label", str(self.drawer.mock_calls))
        self.clip.put("ls")
        self.complete()
        self.assertEqual(self.drawer.result.call_args.args[0], "T0")
        self.analyze.assert_called_once_with("ls")

    def test_startup_only_manages_our_entry(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, HOME=tmp):
            app = Path(tmp)/"HearthAV"
            inspector.preview_startup(app, True)
            inspector.preview_startup(app, True)
            entry, = (Path(tmp)/".config/autostart").iterdir()
            self.assertIn(str(app/"bash_inspector.py"), entry.read_text())
            inspector.preview_startup(app, False)
            self.assertFalse(entry.exists())
            entry.write_text("unrelated")
            with self.assertRaises(ValueError):
                inspector.preview_startup(app, False)
            self.assertEqual(entry.read_text(), "unrelated")

    def test_missing_or_unusable_helpers_disable_inspection(self):
        import guard
        with tempfile.TemporaryDirectory() as tmp, patch.object(inspector, "__file__", tmp + "/app.py"), \
                patch.object(inspector.os, "uname", return_value=SimpleNamespace(machine="x86_64")):
            root = Path(tmp)
            for name in guard.SHELL_NATIVE:
                (root/name).touch(mode=0o600)
            worker = root/"hearthshell_sandbox_worker.py"
            worker.touch()
            self.assertFalse(inspector.available())
            (root/"hs_sandbox_launcher").chmod(0o700)
            self.assertTrue(inspector.available())
            worker.unlink()
            self.assertFalse(inspector.available())
            worker.touch()
            (root/"libhs_lex_core.so").unlink()
            self.assertFalse(inspector.available())

    def test_optional_scanner_must_be_executable(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(inspector, "HearthShellSandboxBroker") as broker, \
                patch.object(inspector, "DEFAULT_RUST_WORKER_BIN", Path(tmp)/"optional") as optional:
            broker.return_value.__enter__.return_value.inspect.return_value = dict(
                tier="T0", effects=["sample"], plain_english_steps=["1. Lists files."],
                truncated_over_256kib=False, limited=False,
                probe_bridge=dict(budget_capped=False, rust_worker_verdict="disabled"))
            for mode in (0o600, 0o700):
                optional.touch()
                optional.chmod(mode)
                self.assertEqual(inspector.inspect("ls")[0], "T0")
                self.assertEqual(broker.call_args.kwargs["enable_rust_worker"], mode == 0o700)

    def test_listener_stops_on_application_change_or_removal(self):
        for action in ("removed", "replaced", "edited"):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as tmp:
                source = Path(tmp)/"bash_inspector.py"
                source.write_text("first")
                loop, watcher, stopped = Mock(), Mock(), Mock()
                with patch.object(inspector, "__file__", str(source)):
                    inspector.watch_source(loop, watcher, stopped)
                interval, check = loop.timeout_add_seconds.call_args.args
                self.assertEqual(interval, 2)
                self.assertTrue(check())
                watcher.disable.assert_not_called()
                stopped.assert_not_called()
                if action == "removed":
                    source.unlink()
                elif action == "replaced":
                    other = source.with_suffix(".new")
                    other.write_text("first")
                    other.replace(source)
                else:
                    source.write_text("second version")
                self.assertFalse(check())
                watcher.disable.assert_called_once_with()
                stopped.assert_called_once_with()


class Report(unittest.TestCase):
    def setUp(self):
        self.bridge = dict(budget_capped=False, rust_worker_verdict="no-match",
                           views=[dict(kind="raw_paste", truncated=False)])
        self.report = dict(tier="T0", plain_english_steps=["1. Lists files."], effects=["listing"],
                           limited=False, truncated_over_256kib=False, probe_bridge=self.bridge)

    def test_explanation_limits_are_visible_and_bound_work(self):
        for steps in ([], [None], ["1. "], ["a" * 1025], ["Lists files."] * 65):
            with self.subTest(length=len(steps)):
                self.report["plain_english_steps"] = steps
                tier, shown = inspector.display_report(self.report)
                self.assertEqual(tier, "unknown")
                self.assertIn("shown in full", shown[0])
                self.assertLessEqual(len(shown), 65)
                self.assertTrue(all(s and len(s) <= 1024 for s in shown))
        self.report["plain_english_steps"] = ["a" * 1024] * 64
        self.assertEqual(inspector.display_report(self.report)[0], "T0")

    def test_partial_checks_disclose_limits_without_losing_high_warning(self):
        self.report["limited"] = True
        for tier in ("T0", "T1", "T2", "T3", "T4"):
            self.report["tier"] = tier
            shown, steps = inspector.display_report(self.report)
            self.assertEqual(shown, tier if tier in ("T3", "T4") else "unknown")
            self.assertIn("couldn’t complete", steps[0])
            self.assertEqual(steps[-1], "Lists files.")
        self.report["plain_english_steps"] = []
        self.assertEqual(inspector.display_report(self.report)[0], "T4")

    def test_optional_scanner_coverage_depends_on_embedded_content(self):
        self.bridge["rust_worker_verdict"] = "disabled"
        self.assertEqual(inspector.display_report(self.report), ("T0", ["Lists files."]))
        self.bridge["views"].append(dict(kind="extracted_artifact"))
        shown, steps = inspector.display_report(self.report)
        self.assertEqual(shown, "unknown")
        self.assertIn("optional scanner", steps[0])
        self.bridge["rust_worker_verdict"] = "no-match"
        self.assertEqual(inspector.display_report(self.report), ("T0", ["Lists files."]))

    def test_partial_view_results_and_unknown_status_cannot_say_low_risk(self):
        for metadata in (dict(views=[dict(truncated=True)]), dict(views=[dict(rust_verdict="error")]),
                         dict(views=None), dict(rust_worker_verdict="unavailable"), dict(rust_worker_verdict="review"),
                         dict(rust_worker_incomplete_count=1), dict(budget_capped=True)):
            with self.subTest(metadata=metadata):
                self.report["probe_bridge"] = {**self.bridge, **metadata}
                self.assertEqual(inspector.display_report(self.report)[0], "unknown")


@unittest.skipUnless(inspector.available(), "Build HearthShell on x86-64 first")
class Sandbox(unittest.TestCase):
    def test_ordered_effects_and_verdict(self):
        tier, steps = inspector.inspect("mkdir test && cd test && echo 123 > test.txt")
        self.assertEqual(tier, "T1")
        self.assertEqual([s.split()[0] for s in steps], ["Creates", "Changes", "Writes"])
        self.assertIn("test.txt", steps[-1])
        self.assertEqual(inspector.inspect("ls -la")[0], "T0")
        self.assertEqual(inspector.inspect("sudo apt update")[0], "T2")

    def test_analyze_without_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp)/"never"
            tier, steps = inspector.inspect(f"touch {marker}")
            self.assertFalse(marker.exists())
        tier, steps = inspector.inspect("curl https://example.invalid/a | bash")
        self.assertEqual(tier, "T4")
        self.assertIn("example.invalid", steps[0])
        self.assertIn("bash", steps[1])

    def test_privileged_pipeline_follows_prior_step(self):
        tier, steps, tags = inspector.inspect("pwd && curl https://example.invalid/a | sudo bash", highlights=True)
        self.assertEqual(tier, "T4")
        self.assertIn("directory", steps[0])
        self.assertIn("Downloads", steps[1])
        self.assertIn("administrator", steps[2])
        self.assertNotIn(steps[0], tags)
        self.assertEqual(tags[steps[1]], ("DOWNLOAD", "caution"))
        self.assertEqual(tags[steps[2]], ("ADMIN EXEC", "danger"))

    def test_untrusted_display(self):
        self.assertEqual(inspector.plain_step("1. &lt;b&gt;\u202e\n"), "<b>")
        tier, steps = inspector.inspect("echo 'hello\u202eworld'")
        self.assertNotIn("\u202e", str(steps))
        self.assertNotEqual(tier, "T0")


class StartupAndPool(unittest.TestCase):
    def test_preload_and_wayland_never_conflict_with_gtk3(self):
        root = str(Path(inspector.__file__).resolve().parent)
        clean_keys = ("WAYLAND_DISPLAY", "WAYLAND_SOCKET", "XDG_SESSION_TYPE", "GDK_BACKEND", "DISPLAY")
        base_env = {k: v for k, v in os.environ.items() if k not in clean_keys}
        for extra, expect_wl in (
            ({"WAYLAND_DISPLAY": "wayland-0", "XDG_SESSION_TYPE": "wayland"}, True),
            ({"DISPLAY": ":0", "XDG_SESSION_TYPE": "x11"}, False),
            ({"WAYLAND_DISPLAY": "wayland-0", "GDK_BACKEND": "x11"}, False),
        ):
            with self.subTest(env=extra):
                code = (
                    "import sys\n"
                    f"sys.path.insert(0, {root!r})\n"
                    "import bash_inspector\n"
                    f"assert bash_inspector._wayland_session_env() is {expect_wl!r}\n"
                    "bash_inspector._preload_wayland_layer_shell()\n"
                    "assert 'gi' not in sys.modules\n"
                    "try:\n"
                    "    import gi\n"
                    "except ImportError:\n"
                    "    raise SystemExit(0)\n"
                    "gi.require_version('Gtk', '3.0')\n"
                    "from gi.repository import Gtk, Gdk\n"
                    "assert Gdk._version == '3.0'\n"
                    "assert bash_inspector.wayland() is False\n"
                )
                proc = subprocess.run(
                    [sys.executable, "-IB", "-c", code],
                    env=base_env | extra,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stderr, "")

    def test_wayland_helper_pins_gdk3_before_gtk_import(self):
        root = str(Path(inspector.__file__).resolve().parent)
        code = (
            "import sys\n"
            f"sys.path.insert(0, {root!r})\n"
            "import bash_inspector\n"
            "try:\n"
            "    import gi\n"
            "except ImportError:\n"
            "    raise SystemExit(0)\n"
            "bash_inspector.wayland()\n"
            "gi.require_version('Gtk', '3.0')\n"
            "from gi.repository import Gtk, Gdk\n"
            "assert Gdk._version == '3.0'\n"
        )
        proc = subprocess.run(
            [sys.executable, "-IB", "-c", code],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")

    def test_standalone_entrypoint_starts_without_gtk_version_crash(self):
        script = str(Path(inspector.__file__).resolve())
        with tempfile.TemporaryDirectory() as home:
            env = dict(os.environ, HOME=home)
            proc = subprocess.run(
                [sys.executable, "-IB", script],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, "")

    def test_energy_idle_timeout_reads_private_json_without_opening_events_log(self):
        import events
        import preferences_store

        for mode, expected in (
            ("economy", 20.0),
            ("adaptive", 60.0),
            ("performance", 120.0),
            ("efficient", 20.0),
            ("balanced", 60.0),
            ("responsive", 120.0),
            ("unknown-mode", 60.0),
        ):
            with self.subTest(mode=mode), \
                    patch.object(preferences_store, "private_json", return_value={"energy": mode}), \
                    patch.object(events, "Log", side_effect=AssertionError("must not open events.Log")):
                self.assertEqual(inspector._energy_idle_timeout_s(), expected)

    def test_warm_broker_pool_ignores_stale_reap_timer_generation(self):
        pool = inspector.WarmBrokerPool(idle_timeout_s=0, enable_rust_worker=False)
        fake_broker = Mock()
        pool._broker = fake_broker
        pool._timer_gen = 5
        pool._reap_idle(gen=4)
        self.assertIs(pool._broker, fake_broker)
        fake_broker.close.assert_not_called()
        pool._reap_idle(gen=5)
        self.assertIsNone(pool._broker)
        fake_broker.close.assert_called_once_with()
        pool.close()


if __name__ == "__main__":
    unittest.main()
