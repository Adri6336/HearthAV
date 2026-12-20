# SPDX-License-Identifier: GPL-2.0-only
"""SteamOS launch and recovery using a private home, inert files and modeled tools."""
from contextlib import ExitStack, redirect_stderr
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import steam

KDE = "/usr/bin/kdialog"
ZEN = "/usr/bin/zenity"
IMAGE = "a" * 64


class Launcher(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        enter = stack.enter_context
        self.home = Path(enter(tempfile.TemporaryDirectory())) / "Test User"
        self.home.mkdir()
        enter(patch.dict(os.environ, HOME=str(self.home), DISPLAY=":2.0", clear=True))
        self.app = self.home / "app"
        self.app.mkdir()
        self.image = self.app / "image.id"
        self.image.write_text(IMAGE)
        self.db = self.home / "lists"
        self.db.mkdir()
        self.files = [self.db / name for name in ("main.cvd", "bytecode.cld", "daily.cvd")]
        for item in self.files:
            item.write_bytes(b"x")
        enter(patch.multiple(steam, __file__=str(self.app / "steam.py"), DATABASE=self.db))
        enter(patch.object(os, "uname", return_value=SimpleNamespace(nodename="fixture")))
        self.socket = enter(patch.object(Path, "is_socket", return_value=False))
        self.dialogs = {KDE, ZEN}
        original = Path.is_file

        def is_file(path):
            if path.is_relative_to(self.home):
                return original(path)
            self.assertIn(str(path), (KDE, ZEN))
            return str(path) in self.dialogs

        enter(patch.object(Path, "is_file", is_file))
        self.run = enter(patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=0)))

    def test_failed_optional_progress_still_allows_update_and_open(self):
        self.files[0].unlink()

        def reply(args, **kwargs):
            if args[0] == KDE:
                raise PermissionError()
            if args[0] == ZEN:
                raise subprocess.TimeoutExpired(args, kwargs["timeout"])
            if "/usr/bin/freshclam" in args:
                self.files[0].write_bytes(b"restored")
            return SimpleNamespace(returncode=0)

        self.run.side_effect = reply
        with redirect_stderr(io.StringIO()) as err:
            steam.launch()
        calls = [call.args[0] for call in self.run.call_args_list]
        self.assertEqual([cmd[0] for cmd in calls], [KDE, ZEN, steam.PODMAN, steam.PODMAN])
        self.assertIn("Updating", err.getvalue())
        self.assertIn("/usr/bin/freshclam", calls[2])
        self.assertIn("--network=none", calls[3])

    def test_error_notice_uses_first_working_dialog_or_stderr(self):
        for available, codes, expected in (({KDE, ZEN}, [0], [KDE]), ({ZEN}, [0], [ZEN]),
                                           ({KDE, ZEN}, [1, 0], [KDE, ZEN]),
                                           ({KDE, ZEN}, [1, 1], [KDE, ZEN]), (set(), [], [])):
            with self.subTest(available=available, codes=codes):
                self.dialogs = available
                self.run.reset_mock()
                self.run.side_effect = [SimpleNamespace(returncode=code) for code in codes]
                with redirect_stderr(io.StringIO()) as err:
                    steam.notify("Open failed", True)
                self.assertEqual([c.args[0][0] for c in self.run.call_args_list], expected)
                for call in self.run.call_args_list:
                    self.assertIn("--error", call.args[0])
                    self.assertIn("Open failed", call.args[0])
                    self.assertIsNone(call.kwargs.get("timeout"))
                self.assertEqual(err.getvalue(), "" if 0 in codes else "Open failed\n")
