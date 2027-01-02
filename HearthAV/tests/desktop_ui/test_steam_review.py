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

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import guard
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
        self.socket = enter(patch.object(
            steam, "_is_socket_nofollow",
            side_effect=lambda p: str(p) == "/tmp/.X11-unix/X2",
        ))
        enter(patch.object(steam, "_is_dir_nofollow", return_value=True))
        real_lexists = os.path.lexists
        self.lexists = enter(patch.object(
            os.path, "lexists",
            side_effect=lambda p: str(p) in ("/tmp/.X11-unix/X2", f"/run/user/{os.getuid()}/wayland-3") or real_lexists(p),
        ))
        self.dialogs = {KDE, ZEN}
        original = Path.is_file

        def is_file(path):
            if path.is_relative_to(self.home):
                return original(path)
            self.assertIn(str(path), (KDE, ZEN))
            return str(path) in self.dialogs

        enter(patch.object(Path, "is_file", is_file))
        enter(patch.object(subprocess, "Popen", side_effect=FileNotFoundError))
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
                    if call.args[0][0] == ZEN:
                        self.assertIn("--text=Open failed", call.args[0])
                    else:
                        self.assertIn("Open failed", call.args[0])
                    self.assertIsNone(call.kwargs.get("timeout"))
                self.assertEqual(err.getvalue(), "" if 0 in codes else "Open failed\n")

    def test_zenity_notify_preserves_leading_dashes_in_single_text_arg(self):
        self.dialogs = {ZEN}
        self.run.reset_mock()
        self.run.side_effect = [SimpleNamespace(returncode=0)]
        msg = "--window-icon=evil"
        steam.notify(msg, True)
        self.run.assert_called_once()
        argv = self.run.call_args.args[0]
        self.assertEqual(argv[0], ZEN)
        self.assertIn(f"--text={msg}", argv)
        self.assertNotIn("--", argv)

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
                self.socket.side_effect = (
                    (lambda p: Path(p).name == "wayland-3")
                    if wayland else (lambda p: str(p) == "/tmp/.X11-unix/X2")
                )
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

    def test_successful_updater_still_missing_or_empty_then_repaired(self):
        for item in self.files:
            for empty in (True, False):
                with self.subTest(item=item, empty=empty), patch.object(steam, "notify") as notify:
                    for path in self.files:
                        path.write_bytes(b"x")
                    if empty:
                        item.write_bytes(b"")
                    else:
                        item.unlink()
                    self.run.reset_mock()
                    steam.launch()
                    self.assertEqual(self.run.call_count, 2)
                    self.assertIn("/usr/bin/freshclam", self.run.call_args_list[0].args[0])
                    self.assertIn("--network=none", self.run.call_args.args[0])
                    self.assertEqual(notify.call_count, 2)
                    self.assertIn("missing", notify.call_args.args[0])
                    self.assertTrue(notify.call_args.args[1])
                    self.assertTrue(steam.needs_update())
                    item.write_bytes(b"restored")
                    self.run.reset_mock()
                    notify.reset_mock()
                    steam.launch()
                    self.run.assert_called_once()
                    notify.assert_not_called()

    def test_one_day_refresh_is_separate_from_setup_age_warning(self):
        now = 1760000000
        for age in (-3601, -3600, -1, 0, 86399, 86400, 72 * 3600 - 1, 72 * 3600):
            with self.subTest(age=age), patch.object(steam, "notify") as notify, \
                    patch.object(steam.time, "time", return_value=now):
                os.utime(self.files[-1], (now - age,) * 2)
                due = not 0 <= age < 86400
                self.assertEqual(steam.needs_update(), due)
                self.run.reset_mock()
                steam.launch()
                self.assertEqual(self.run.call_count, 1 + int(due))
                self.assertIn("--network=none", self.run.call_args.args[0])
                errors = [call.args[0] for call in notify.call_args_list if call.args[1:] == (True,)]
                self.assertEqual(bool(errors), bool(guard.definitions(self.db)))
                if errors:
                    self.assertIn("clock", errors[0])

    def test_offline_update_failure_keeps_history_access_and_retries_on_reopen(self):
        for missing in (True, False):
            for failure in (subprocess.TimeoutExpired([], 600), subprocess.CalledProcessError(1, [])):
                with self.subTest(missing=missing, failure=failure), patch.object(steam, "notify") as notify:
                    item = self.files[-1]
                    item.write_bytes(b"x")
                    if missing:
                        item.unlink()
                    else:
                        os.utime(item, (steam.time.time() - 2 * 86400,) * 2)
                    self.run.reset_mock()
                    self.run.side_effect = [failure, SimpleNamespace(returncode=0)]
                    self.assertEqual(steam.main(), 0)
                    self.assertEqual(self.run.call_args_list[0].kwargs["timeout"], 600)
                    self.assertIn("--network=none", self.run.call_args.args[0])
                    self.assertTrue(notify.call_args.args[1])
                    message = notify.call_args.args[0]
                    self.assertIn("reopen", message)
                    self.assertEqual("missing" in message, missing)
                    self.assertTrue(steam.needs_update())

                    def repaired(args, **kwargs):
                        if "/usr/bin/freshclam" in args:
                            item.write_bytes(b"new")
                        return SimpleNamespace(returncode=0)

                    self.run.side_effect = repaired
                    notify.reset_mock()
                    self.assertEqual(steam.main(), 0)
                    notify.assert_called_once()
                    self.assertFalse(steam.needs_update())


class SteamSetup(unittest.TestCase):
    def test_missing_build_id_stops_before_download_and_preserves_prior_install(self):
        import test_guided_recovery as guided
        trial = guided.GuidedRecovery()
        for installed in (False, True):
            with self.subTest(installed=installed), trial.fixture("steam", installed=installed):
                prior = trial.app / "image.id"
                if installed:
                    prior.write_text("b" * 64)
                    (trial.app / "steam.py").write_bytes(b"old launcher")
                for output in (None, "", "incomplete"):
                    with self.subTest(output=output):
                        def interrupted_build(args, **kwargs):
                            result = trial.reply(args, **kwargs)
                            if args[1] == "build":
                                handoff = args[args.index("--iidfile") + 1]
                                if output is None:
                                    handoff.unlink()
                                else:
                                    handoff.write_text(output)
                            return result

                        with patch.object(subprocess, "run", side_effect=interrupted_build):
                            code, text = trial.perform()
                        self.assertEqual(code, 1)
                        self.assertIn("Podman", text.split("Setup stopped.")[-1])
                        self.assertNotIn(".hearthav-", text)
                        self.assertNotIn("threat", trial.guide.step.call_args.args[0])
                        self.assertEqual([args[1] for args in trial.commands], ["build"])
                        self.assertFalse(steam.DATABASE.exists())
                        if installed:
                            trial.previous_intact()
                            self.assertEqual(prior.read_text(), "b" * 64)
                            self.assertEqual((trial.app / "steam.py").read_bytes(), b"old launcher")
                        else:
                            self.assertFalse(trial.app.exists() or trial.menu.exists())
                self.assertEqual(trial.perform()[0], 0)
                self.assertEqual(prior.read_text(), IMAGE)
                self.assertTrue(steam.DATABASE.is_dir())
                self.assertFalse(trial.unit.exists())

    def test_steam_preview_and_terminal_confirmation_disclose_home_access(self):
        from contextlib import redirect_stdout
        import setup_desktop as setup
        import test_guided_recovery as guided
        trial = guided.GuidedRecovery()
        preflight, supported = setup.preflight, setup.supported
        with trial.fixture("steam", installed=False), ExitStack() as stack:
            enter = stack.enter_context
            enter(patch.multiple(setup, preflight=preflight, supported=supported))
            info = dict(ID="steamos", ID_LIKE="arch", PRETTY_NAME="SteamOS fixture")
            enter(patch.object(setup.platform, "freedesktop_os_release", return_value=info))
            enter(patch.object(setup.setup_stage, "scanner_platform", return_value=dict(
                architecture=True, python_compatible=True, sqlite_compatible=True, landlock_abi=7)))
            enter(patch.object(setup.guard, "managed_generation", return_value=None))
            exists, lexists = Path.exists, os.path.lexists
            enter(patch.object(Path, "exists", lambda p: str(p) != "/run/ostree-booted" and exists(p)))
            enter(patch.object(os.path, "lexists", lambda p: str(p) not in (
                "/usr/lib/hearthav", "/usr/bin/hearthav") and lexists(p)))
            trial.guide.message.side_effect = None
            trial.guide.message.return_value = False  # Decline the install after reading the plan.
            preview = SimpleNamespace(check=True, remove=False)
            setup.executable.return_value = False
            self.assertEqual(setup.execute(trial.guide, preview), 1)
            self.assertIn("SteamOS needs Podman", trial.guide.message.call_args.args[0])
            setup.executable.side_effect = lambda path: path == steam.PODMAN
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(setup.execute(trial.guide, preview), 0)
            self.assertIn("No changes made", out.getvalue())
            self.assertEqual(trial.perform(unified=True)[0], 1)
            code, plan = trial.perform()
            self.assertEqual(code, 0)
            for text in (out.getvalue(), plan):
                for detail in ("SteamOS fixture", "Podman", "home folder", "read and change",
                               "quarantine", "offline", "online", "System monitoring is unavailable"):
                    self.assertIn(detail, text)
            subprocess.run.assert_not_called()
            subprocess.check_output.assert_not_called()
            trial.launch.assert_not_called()
            setup.admin_core.assert_not_called()
            self.assertFalse(any(p.exists() for p in (trial.app, trial.menu, trial.unit, steam.DATABASE)))

    def test_setup_requires_complete_lists_even_when_offline_launcher_can_reopen(self):
        import setup_desktop as setup
        import test_guided_recovery as guided
        trial = guided.GuidedRecovery()
        definitions = guard.definitions
        with trial.fixture("steam", installed=False), ExitStack() as stack:
            enter = stack.enter_context
            enter(patch.object(guard, "definitions", definitions))
            enter(patch.object(steam, "__file__", str(trial.app / "steam.py")))
            enter(patch.dict(os.environ, WAYLAND_DISPLAY="wayland-0"))
            enter(patch.object(steam, "_is_socket_nofollow", return_value=True))
            enter(patch.object(steam, "_is_dir_nofollow", return_value=True))
            real_lexists = os.path.lexists
            enter(patch.object(
                os.path, "lexists",
                side_effect=lambda p: str(p).endswith("/wayland-0") or real_lexists(p),
            ))
            notice = enter(patch.object(steam, "notify"))
            self.assertEqual(trial.perform()[0], 1)  # Updater exited zero but left an empty folder.
            self.assertFalse(trial.app.exists() or trial.menu.exists())
            for name in ("main.cvd", "bytecode.cld", "daily.cld"):
                (steam.DATABASE / name).write_bytes(b"x")
            code, text = trial.perform()
            self.assertEqual(code, 0)
            self.assertIn("Background checks are off", text)
            self.assertEqual(trial.menu.read_text(), setup.shortcut(True))
            self.assertEqual((trial.app / "steam.py").read_bytes(), _paths.source_path("steam.py").read_bytes())
            paths = [trial.app / "image.id", trial.app / "steam.py", trial.menu]
            prior = [(p.stat().st_ino, p.read_bytes()) for p in paths]
            item = steam.DATABASE / "bytecode.cld"
            item.unlink()
            trial.failure = "run"
            self.assertEqual(trial.perform()[0], 1)
            self.assertEqual([(p.stat().st_ino, p.read_bytes()) for p in paths], prior)
            trial.failure = None
            trial.commands.clear()
            with patch.object(subprocess, "Popen", side_effect=FileNotFoundError):
                self.assertEqual(steam.main(), 0)
            self.assertIn("missing", notice.call_args.args[0])
            self.assertIn("/usr/bin/freshclam", trial.commands[0])
            self.assertIn("--network=none", trial.commands[-1])
            self.assertIn(IMAGE, trial.commands[-1])
            item.write_bytes(b"repaired")
            notice.reset_mock()
            trial.commands.clear()
            with patch.object(subprocess, "Popen", side_effect=AssertionError("Unexpected progress")):
                self.assertEqual(steam.main(), 0)
            self.assertEqual(len(trial.commands), 1)
            notice.assert_not_called()
            self.assertEqual(trial.perform()[0], 0)
            self.assertEqual(trial.perform(remove=True)[0], 0)
            self.assertFalse(trial.app.exists() or trial.menu.exists() or trial.unit.exists())
            self.assertEqual(definitions(steam.DATABASE), [])
            self.assertEqual(trial.perform()[0], 0)
            setup.admin_core.assert_not_called()
            trial.launch.assert_not_called()
