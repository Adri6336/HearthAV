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

    def test_missing_display_or_image_never_starts_an_update(self):
        self.files[0].unlink()
        for display, image, expected in (("", IMAGE, "Desktop Mode"), (":2", "", "setup"),
                                         (":2", None, "setup")):
            with self.subTest(display=display, image=image), patch.dict(os.environ, DISPLAY=display):
                self.run.reset_mock()
                if image is None:
                    self.image.unlink()
                else:
                    self.image.write_text(image)
                with self.assertRaisesRegex(ValueError, expected):
                    steam.launch()
                self.run.assert_not_called()

    def test_unavailable_podman_and_scanner_exit_have_clear_recovery(self):
        errors = ((FileNotFoundError(2, "missing", steam.PODMAN), "Podman"),
                  (PermissionError(13, "unavailable", steam.PODMAN), "Podman"),
                  (subprocess.CalledProcessError(125, [steam.PODMAN]), "setup"))
        for problem, expected in errors:
            with self.subTest(problem=problem), patch.object(steam, "notify") as notify:
                self.run.side_effect = problem
                self.assertEqual(steam.main(), 1)
                notify.assert_called_once()
                self.assertIn(expected, notify.call_args.args[0])
                self.assertNotIn("connection", notify.call_args.args[0])
                self.assertTrue(notify.call_args.args[1])
                self.run.side_effect = None
                self.assertEqual(steam.main(), 0)
                notify.assert_called_once()

    def test_offline_display_selection_and_updater_have_separate_mounts(self):
        auth = self.home / ".Xauthority"
        auth.write_text("fixture")
        for wayland in (True, False):
            with self.subTest(wayland=wayland), patch.dict(os.environ, WAYLAND_DISPLAY="wayland-3"):
                self.run.reset_mock()
                self.socket.return_value = wayland
                self.image.write_text("sha256:" + IMAGE + "\n")
                steam.launch()
                self.run.assert_called_once()
                gui = self.run.call_args.args[0]
                self.assertEqual(gui[-3:], ["sha256:" + IMAGE, steam.APP + "/hearthav", "gui"])
                self.assertIn("--network=none", gui)
                expected = [f"{self.app}:{steam.APP}:ro", f"{self.db}:/var/lib/clamav:ro",
                            f"{self.home}:{self.home}:rw"]
                if wayland:
                    expected += [f"/run/user/{os.getuid()}/wayland-3:/tmp/wayland-3:ro"]
                    self.assertIn("GDK_BACKEND=wayland", gui)
                    self.assertNotIn("DISPLAY", gui)
                else:
                    expected += ["/tmp/.X11-unix/X2:/tmp/.X11-unix/X2:ro", f"{auth}:/tmp/hearth-auth:ro"]
                    self.assertIn("GDK_BACKEND=x11", gui)
                    self.assertNotIn("WAYLAND_DISPLAY", gui)
                update = steam.updater(IMAGE)
                self.assertNotIn("--network=none", update)
                for command, mounts in ((gui, expected), (update, [f"{self.db}:/var/lib/clamav:rw"])):
                    self.assertEqual(command[:7], [steam.PODMAN, "run", "--rm", "--pull=never",
                                     "--userns=keep-id", "--cap-drop=all", "--security-opt=no-new-privileges"])
                    self.assertEqual([command[i + 1] for i, arg in enumerate(command) if arg == "-v"], mounts)
