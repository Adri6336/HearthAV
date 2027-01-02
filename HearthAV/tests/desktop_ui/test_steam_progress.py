# SPDX-License-Identifier: GPL-2.0-only
"""SteamOS progress controls with no tools, services or desktop session."""
from contextlib import ExitStack
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import steam


class SteamProgress(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        enter = stack.enter_context
        home = Path(enter(tempfile.TemporaryDirectory()))
        enter(patch.dict(os.environ, HOME=str(home), WAYLAND_DISPLAY="wayland-0", clear=True))
        enter(patch.object(steam, "_is_socket_nofollow", return_value=True))
        enter(patch.object(steam, "_is_dir_nofollow", return_value=True))
        real_lexists = os.path.lexists
        enter(patch.object(
            os.path, "lexists",
            side_effect=lambda p: str(p).endswith("/wayland-0") or real_lexists(p),
        ))
        self.image = "a" * 64
        (home / "image.id").write_text(self.image)
        db = home / "lists"
        db.mkdir()
        enter(patch.multiple(steam, DATABASE=db, __file__=str(home / "steam.py")))
        self.daily = db / "daily.cvd"
        for item in (self.daily, db / "main.cld", db / "bytecode.cvd"):
            item.write_bytes(b"x")
        os.utime(self.daily, (steam.time.time() - 48 * 3600,) * 2)
        self.open = enter(patch.object(subprocess, "Popen"))
        self.run = enter(patch.object(subprocess, "run"))
        self.notice = enter(patch.object(steam, "notify"))
        self.window = self.open.return_value
        self.window.stdin = io.BytesIO()
        self.busy = subprocess.TimeoutExpired(["zenity"], 0.15)
        self.window.wait.side_effect = [self.busy, 0]

    def test_window_lifetime_matches_the_update_and_current_reopen_is_quiet(self):
        def invoke(args, **kwargs):
            if "/usr/bin/freshclam" in args:
                self.assertFalse(self.window.stdin.closed)
                self.assertEqual(args, steam.updater(self.image))
                self.assertEqual(kwargs, {"check": True, "timeout": 600})
                self.daily.write_bytes(b"fresh")
            else:
                self.assertIn("--network=none", args)
                self.assertTrue(self.window.stdin.closed)
                self.assertEqual(self.window.wait.call_count, 2)

        self.run.side_effect = invoke
        steam.launch()
        self.open.assert_called_once()
        options = self.open.call_args.args[0]
        self.assertEqual(options[0], "/usr/bin/zenity")
        for option in ("--progress", "--no-cancel", "--pulsate", "--auto-close"):
            self.assertIn(option, options)
        self.assertIn("--timeout=610", options)
        self.assertNotIn("--auto-kill", options)
        self.assertEqual(self.open.call_args.kwargs["stdin"], subprocess.PIPE)
        self.assertFalse(steam.needs_update())
        steam.launch()
        self.open.assert_called_once()
        self.assertEqual(self.run.call_count, 3)
        self.notice.assert_not_called()
        self.window.kill.assert_not_called()

    def test_timeout_reaps_unresponsive_window_before_warning_and_offline_gui(self):
        self.daily.unlink()
        self.window.wait.side_effect = [self.busy, self.busy, -9]
        self.run.side_effect = [subprocess.TimeoutExpired(["updater"], 600), None]

        def warning(message, error):
            self.assertTrue(error)
            self.assertIn("missing", message)
            self.assertIn("reopen", message)
            self.assertTrue(self.window.stdin.closed)
            self.window.kill.assert_called_once_with()
            self.assertEqual(self.window.wait.call_count, 3)
            self.assertEqual(self.run.call_count, 1)

        self.notice.side_effect = warning
        self.assertEqual(steam.main(), 0)
        self.notice.assert_called_once()
        self.assertIn("--network=none", self.run.call_args.args[0])
        for call in self.window.wait.call_args_list:
            self.assertLessEqual(call.kwargs["timeout"], 2)

    def test_missing_or_failed_window_falls_back_once_and_still_updates(self):
        for failure in (FileNotFoundError(), PermissionError(), subprocess.SubprocessError(), 0, 1):
            with self.subTest(failure=failure):
                self.notice.reset_mock()
                self.run.reset_mock()
                self.open.side_effect = failure if isinstance(failure, Exception) else None
                self.window.stdin = io.BytesIO()
                self.window.wait.side_effect = None
                self.window.wait.return_value = failure
                steam.refresh(self.image)
                self.notice.assert_called_once()
                self.assertIn("Updating", self.notice.call_args.args[0])
                self.run.assert_called_once_with(steam.updater(self.image), check=True, timeout=600)
                if isinstance(failure, int):
                    self.assertTrue(self.window.stdin.closed)

    def test_failed_startup_probe_closes_window_before_passive_fallback(self):
        self.window.wait.side_effect = [OSError(), 1]

        def fallback(text):
            self.assertTrue(self.window.stdin.closed)
            self.assertEqual(self.window.wait.call_count, 2)
            self.run.assert_not_called()

        self.notice.side_effect = fallback
        steam.refresh(self.image)
        self.notice.assert_called_once()
        self.run.assert_called_once()

    def test_interrupted_startup_still_closes_and_reaps_the_dialog(self):
        self.window.wait.side_effect = [KeyboardInterrupt(), 0]
        with self.assertRaises(KeyboardInterrupt):
            steam.refresh(self.image)
        self.assertTrue(self.window.stdin.closed)
        self.assertEqual(self.window.wait.call_count, 2)
        self.run.assert_not_called()

    def test_exit_during_forced_cleanup_preserves_updater_error(self):
        error = FileNotFoundError(2, "unavailable", steam.PODMAN)
        self.run.side_effect = error
        self.window.wait.side_effect = [self.busy, self.busy, 0]
        self.window.kill.side_effect = ProcessLookupError()
        with self.assertRaises(FileNotFoundError) as caught:
            steam.refresh(self.image)
        self.assertIs(caught.exception, error)
        self.assertTrue(self.window.stdin.closed)
        self.assertEqual(self.window.wait.call_count, 3)

    def test_closing_the_dialog_during_update_does_not_hide_failure(self):
        self.window.stdin = Mock()
        self.window.stdin.close.side_effect = BrokenPipeError()
        self.window.wait.side_effect = [self.busy, 1]
        self.run.side_effect = [subprocess.CalledProcessError(1, ["updater"]), None]
        self.assertEqual(steam.main(), 0)
        self.notice.assert_called_once()
        self.assertTrue(self.notice.call_args.args[1])
        self.assertIn("couldn’t confirm", self.notice.call_args.args[0])
        self.assertEqual(self.window.wait.call_count, 2)
        self.assertIn("--network=none", self.run.call_args.args[0])

    def test_updater_exceptions_keep_their_original_meaning(self):
        for error in (KeyboardInterrupt(), FileNotFoundError(2, "unavailable", steam.PODMAN)):
            with self.subTest(error=error):
                self.window.stdin = io.BytesIO()
                self.window.wait.side_effect = [self.busy, 0]
                self.run.side_effect = error
                with self.assertRaises(type(error)) as caught:
                    steam.refresh(self.image)
                self.assertIs(caught.exception, error)
                self.assertTrue(self.window.stdin.closed)
                self.notice.assert_not_called()
