# SPDX-License-Identifier: GPL-2.0-only
"""Exercise real Linux filename codecs with synthetic homes and no desktop services."""
from contextlib import ExitStack
import io
import locale
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401


def entry_bytes(app, steam):
    """The pre-existing desktop file format, assembled independently of the installer."""
    path = os.fsencode(app)
    command = (b'/usr/bin/python3 -IB "' + path + b'/steam.py"' if steam else b'"' + path + b'/hearthav" gui')
    return (b"[Desktop Entry]\nType=Application\nName=HearthAV\nComment=Scan files and review warnings\n"
            b"Exec=" + command + b"\nIcon=" + path + b"/system/hearthav.svg\nTerminal=false\nCategories=System;Security;\n")


def entry_case(action, steam):
    import bash_inspector
    import deception
    import setup_desktop as setup

    home = Path.home()
    assert home == Path.cwd() and os.fsencode(home.name) == "Château Pré".encode()
    assert sys.getfilesystemencoding() == ("utf-8" if sys.flags.utf8_mode else "ascii")
    app, menu = setup.APP, setup.SHORTCUT
    icon = home / "Desktop/HearthAV.desktop"
    startup = home / ".config/autostart/hearthav-bash-inspector.desktop"
    legacy = entry_bytes(app, steam)
    autostart = (b'[Desktop Entry]\nType=Application\nName=HearthAV Bash inspector\n'
                 b'Exec=/usr/bin/python3 -IB "' + os.fsencode(app) + b'/bash_inspector.py"\nTerminal=false\n')
    case = unittest.TestCase()
    guide = Mock()
    with ExitStack() as stack:
        enter = stack.enter_context
        enter(patch.object(subprocess, "run", side_effect=AssertionError("Unexpected command")))
        enter(patch.object(subprocess, "Popen", side_effect=AssertionError("Unexpected process")))
        enter(patch.multiple(setup.core, BIN=home / "core", CONFIG=home / "etc", FILES=(), owned=Mock(return_value=False)))
        enter(patch.object(setup, "check_monitor_idle"))
        enter(patch.object(deception, "provision"))
        enter(patch.object(deception, "cleanup"))
        if action == "create":
            icon.parent.mkdir(mode=0o700)
            menu.parent.mkdir(mode=0o700, parents=True)
            (home / "Bureau").mkdir()
            (home / ".config").mkdir(mode=0o700)
            (home / ".config/user-dirs.dirs").write_bytes(b'XDG_DESKTOP_DIR="$HOME/Bureau"\n')
            with tempfile.TemporaryDirectory(dir=app.parent) as tmp:
                work = Path(tmp)
                staged = work / "new"
                staged.mkdir()
                (staged / setup.MARKER).write_bytes(setup.STAMP.encode())
                (staged / "hearthav").write_bytes(b"fixture\n")
                if not steam:
                    # Simulate a failure after the temporary home received the shortcut.
                    with patch.object(setup, "admin_core", side_effect=ValueError("fixture decline")), \
                            case.assertRaisesRegex(ValueError, "fixture decline"):
                        setup.publish(guide, work, staged, steam, setup.Options(),
                                      setup.Options(unified=True, desktop=True))
                    assert not any(os.path.lexists(path) for path in (app, menu, icon))
                setup.publish(guide, work, staged, steam, setup.Options(), setup.Options(desktop=True))
            bash_inspector.preview_startup(app, True)
            with case.assertRaises(FileExistsError):
                setup.change_icon(True, steam)
        assert icon.read_bytes() == menu.read_bytes() == legacy
        assert icon.stat().st_mode & 0o777 == 0o700
        assert startup.read_bytes() == autostart
        assert setup.existing() and setup.icon_is_steam() == steam
        assert setup.current_options(True) == setup.Options(desktop=True)
        if action == "remove":
            for path, data in ((icon, legacy), (menu, legacy), (startup, autostart)):
                edited = data.replace(b"\n", b"\r\n")
                path.write_bytes(edited)
                with case.assertRaises(ValueError):
                    setup.remove(guide, setup.current_options(True))
                assert path.read_bytes() == edited
                path.write_bytes(data)
            (home / ".config/user-dirs.dirs").write_bytes(b'XDG_DESKTOP_DIR="$HOME/Escritorio"\n')
            setup.remove(guide, setup.current_options(True))
            assert not any(os.path.lexists(path) for path in (app, menu, icon, startup, home / "Escritorio"))
            assert not list((home / "Bureau").iterdir())


def invalid_case():
    import bash_inspector
    import setup_desktop as setup

    home = Path.home()
    assert home == Path.cwd() and os.fsencode(home.name) == b"Home-\xff"
    case = unittest.TestCase()
    info = dict(architecture=True, python_compatible=True, sqlite_compatible=True, landlock_abi=4)
    with patch.object(setup, "install") as install, patch.object(setup.guard, "managed_generation", return_value=None), \
            patch.object(setup.platform, "freedesktop_os_release", return_value={"ID": "ubuntu"}), \
            patch.object(setup.setup_stage, "scanner_platform", return_value=info), \
            patch.object(os.path, "lexists", return_value=False), patch.object(Path, "exists", return_value=False), \
            patch.object(subprocess, "run", side_effect=AssertionError("Unexpected command")):
        with case.assertRaisesRegex(ValueError, "UTF-8"):
            setup.main(setup.Guide(True), Mock(check=False, remove=False, finish_activation=False))
        install.assert_not_called()
    assert not list(home.iterdir())
    (home / "Desktop").mkdir()
    with case.assertRaisesRegex(ValueError, "UTF-8"):
        setup.change_icon(True, False)
    with case.assertRaisesRegex(ValueError, "UTF-8"):
        bash_inspector.preview_startup(setup.APP, True)
    assert list(home.rglob("*")) == [home / "Desktop"]


def output_case():
    import setup_desktop as setup

    case = unittest.TestCase()
    assert Path.home() == Path.cwd()
    with io.TextIOWrapper(io.BytesIO(), encoding="ascii", errors="strict") as stream, \
            patch.object(sys, "stdout", stream):
        guide = setup.Guide(True)
        guide.message("Édition locale")
        guide.step("Checking…")
        assert stream.buffer.getvalue() == b"\\xc9dition locale\nChecking\\u2026\n"
        assert stream.errors == "strict"
    snapshot = dict(proc_self_fd=True, seccomp_mode=0, memory={"visible_cgroup_max_mib": None, "available_mib": 4096})
    platform = dict(architecture=True, python_compatible=True, sqlite_compatible=True, landlock_abi=4)
    release = {"ID": "steamos", "PRETTY_NAME": "Édition locale"}
    with patch.object(sys, "argv", ["setup_desktop.py", "--check"]), \
            patch.object(setup.platform, "freedesktop_os_release", return_value=release), \
            patch.object(setup.guard, "managed_generation", return_value=None), \
            patch.object(setup.setup_stage, "scanner_platform", return_value=platform), \
            patch.object(setup.setup_stage, "runtime_snapshot", return_value=snapshot), \
            patch.object(os.path, "lexists", return_value=False), patch.object(Path, "exists", return_value=False), \
            patch.object(Path, "is_file", new=lambda path: str(path) == setup.steam.PODMAN), \
            patch.object(os, "access", return_value=True), \
            patch.object(subprocess, "run", side_effect=AssertionError("Unexpected command")), \
            case.assertRaises(SystemExit) as preview:
        runpy.run_path(str(_paths.source_path("setup_desktop.py")), run_name="__main__")
    assert preview.exception.code == 0 and not list(Path.home().iterdir())
    expected = "Édition locale".encode() if sys.flags.utf8_mode else b"\\xc9dition locale"
    progress = "Checking…".encode() if sys.flags.utf8_mode else b"Checking\\u2026"
    for name in ("zenity", "kdialog"):
        guide = setup.Guide(True)
        guide.ui = "/usr/bin/" + name
        commands = []
        pipe = io.BytesIO()

        def run(command):
            commands.append([os.fsencode(part) for part in command])
            return Mock(returncode=0)

        with patch.object(subprocess, "run", new=run), patch.object(subprocess, "Popen") as popen:
            popen.return_value.stdin = io.TextIOWrapper(pipe, encoding=locale.getpreferredencoding(False))
            assert guide.message("Édition locale", action="Install HearthAV")
            assert expected in commands[0] and b"Cancel" in commands[0]
            guide.step("Checking…")
            if name == "zenity":
                assert pipe.getvalue() == b"# " + progress + b"\n"
            else:
                assert progress in commands[1]
            guide.finish()
            popen.return_value.stdin.close()


class SetupLocales(unittest.TestCase):
    def child(self, home, mode, call):
        result = subprocess.run([sys.executable, "-IBS", "-X", f"utf8={mode}", "-c",
                                 "import sys; sys.path.insert(0, sys.argv[1]); import test_setup_locales as t; t." + call,
                                 str(Path(__file__).resolve().parent)], cwd=home, env={"HOME": str(home), "LC_ALL": "C", "PATH": "/usr/bin:/bin"},
                                timeout=15, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        return result

    def test_legacy_entries_retry_and_removal_across_locales(self):
        for steam in (False, True):
            for mode in (0, 1):
                with self.subTest(steam=steam, utf8=mode), tempfile.TemporaryDirectory() as root:
                    home = Path(root) / os.fsdecode("Château Pré".encode())
                    home.mkdir(mode=0o700)
                    self.child(home, mode, f"entry_case('create', {steam})")
                    self.child(home, 1 - mode, f"entry_case('remove', {steam})")

    def test_unrepresentable_name_stops_before_changing_the_home(self):
        for mode in (0, 1):
            with self.subTest(utf8=mode), tempfile.TemporaryDirectory() as root:
                home = Path(root) / os.fsdecode(b"Home-\xff")
                home.mkdir(mode=0o700)
                self.child(home, mode, "invalid_case()")

    def test_preview_and_fallback_dialog_text(self):
        for mode in (0, 1):
            with self.subTest(utf8=mode), tempfile.TemporaryDirectory() as root:
                result = self.child(Path(root), mode, "output_case()")
                label = "Édition locale".encode() if mode else b"\\xc9dition locale"
                self.assertIn(b" for " + label, result.stdout)
                self.assertIn(b"Preview only. No changes made.", result.stdout)
                self.assertFalse(result.stderr)
