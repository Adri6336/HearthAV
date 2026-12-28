# SPDX-License-Identifier: GPL-2.0-only
"""Private guided installations with inert files and modeled command replies."""
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import errno
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import core_alerts
import deception
import freshclam_status as fresh
import setup_desktop as setup


class GuidedRecovery(unittest.TestCase):
    @contextmanager
    def fixture(self, kind="apt", *, installed=True, legacy=True, options=None):
        """Use the real plan, option, service-file, publication and removal code."""
        with ExitStack() as stack:
            enter = stack.enter_context
            home = self.home = Path(enter(tempfile.TemporaryDirectory()))
            enter(patch.dict(os.environ, HOME=str(home), XDG_CONFIG_HOME=str(home / ".config")))
            stack.callback(os.umask, os.umask(0o077))
            self.kind = kind
            self.app = home / ".local/share/hearthav-desktop"
            self.menu = home / ".local/share/applications/hearthav-desktop.desktop"
            self.unit = setup.unit_path()
            self.icon = setup.desktop_path()
            self.icon.parent.mkdir()
            self.state = home / ".local/state/hearthav-desktop"
            self.state.mkdir(parents=True)
            self.retained = {}
            for path in (home / "notes.txt", self.state / "history", self.state / "settings",
                         self.state / "quarantine/item"):
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(b"Private fixture " + path.name.encode())
                self.retained[path] = (path.stat().st_ino, path.read_bytes())
            self.guide = Mock(ui=False, wizard=False)
            self.guide.maintenance.return_value = "update"
            self.guide.message.side_effect = lambda *a, **k: k.get("action") != "Open HearthAV"
            self.commands = []
            self.initial = options or setup.Options(kind != "steam", kind != "steam", True)
            self.core = installed and self.initial.unified
            self.running = installed and self.initial.watch
            self.version = setup.WATCH_VERSIONS[int(legacy)]
            self.missing = set()
            self.competing = False
            self.failure = None
            self.status = dict(mode="lsm", partial=False, control=False)
            enter(patch.multiple(setup, APP=self.app, SHORTCUT=self.menu, preflight=Mock(return_value=(kind, "Test")),
                                 supported=Mock(return_value=kind != "steam"), executable=Mock(return_value=True),
                                 admin_core=Mock(side_effect=self.admin), check_monitor_idle=Mock(),
                                 apply_protection=Mock()))
            enter(patch.multiple(setup.core, owned=Mock(side_effect=lambda uid: self.core),
                                 BIN=home / "bin", CONFIG=home / "etc", FILES=()))
            enter(patch.object(setup.platform, "machine", return_value="x86_64"))
            enter(patch.object(setup.steam, "DATABASE", home / "definitions"))
            enter(patch.object(setup.setup_stage, "stage", side_effect=self.stage))
            enter(patch.object(setup.setup_stage, "runtime_snapshot", return_value=dict(
                proc_self_fd=True, seccomp_mode=2, memory=dict(available_mib=4096, visible_cgroup_max_mib=None))))
            enter(patch.object(setup.guard, "definitions", return_value=[]))
            enter(patch.object(setup.setup_apt, "command", return_value=[setup.setup_apt.APT, "-o", "Dir::Etc::sourceparts=-"]))
            enter(patch.object(core_alerts, "current_status", return_value=self.status))
            enter(patch.multiple(deception, provision=Mock(), cleanup=Mock()))
            enter(patch.dict(sys.modules, {"bash_inspector": Mock()}))
            enter(patch.object(subprocess, "run", side_effect=self.reply))
            enter(patch.object(subprocess, "check_output", side_effect=self.user_service))
            self.launch = enter(patch.object(subprocess, "Popen", side_effect=AssertionError("Unexpected launch")))
            enter(patch.object(time, "sleep", side_effect=AssertionError("Unexpected wait")))
            if installed:
                self.stage(self.app)
                (self.app / "hearthav").write_bytes(b"previous app")
                (self.app / setup.MARKER).write_bytes(setup.STAMP.encode())
                self.menu.parent.mkdir()
                self.menu.write_bytes(setup.shortcut(kind == "steam").encode())
                if self.initial.desktop:
                    setup.change_icon(True, kind == "steam")
                if self.initial.watch:
                    self.unit.parent.mkdir(parents=True)
                    self.unit.write_text(self.version)
                    self.monitor_report()
                self.assertEqual(setup.current_options(setup.existing()), self.initial)
            yield
            for path, expected in self.retained.items():
                self.assertEqual((path.stat().st_ino, path.read_bytes()), expected)
            self.assertFalse(list(self.app.parent.glob(".hearthav-*")))

    @staticmethod
    def stage(app):
        (app / "system").mkdir(parents=True)
        (app / "hearthav").write_bytes(b"replacement app")
        (app / "system/hearthav.svg").write_bytes(b"icon fixture")

    def monitor_report(self, **updates):
        report = dict(phase="Monitoring", pid=52, engine="test", signatures=17,
                      database=6, db_time=time.time(), updated=time.time(), landlock=4,
                      watches=4, pending=0, startup=1, checked_processes=0, coverage_errors=0,
                      audit={"valid": True}, counts={})
        (self.state / "status.json").write_text(json.dumps(report | updates))

    def admin(self, guide, enable, wall="off", gate="off"):
        self.assertEqual((wall, gate), ("off", "off"))
        if self.failure == "core":
            raise ValueError("fixture core failure")
        self.core = enable

    def user_service(self, args, **kwargs):
        self.assertEqual(args[:2], [setup.SYSTEMCTL, "--user"])
        if "MainPID" in args:
            return b"52" if self.running else b"0"
        self.assertIn("show", args)
        return (f"Id={setup.UNIT}\nLoadState=loaded\nFragmentPath={self.unit}\nDropInPaths=\n"
                f"UnitFileState={'enabled' if self.running else 'disabled'}\n"
                f"ActiveState={'active' if self.running else 'inactive'}\n").encode()

    def reply(self, args, **kwargs):
        # No command from these scenarios may reach the host.
        if args[0] in ("/usr/bin/dpkg-query", "/usr/bin/rpm"):
            apt = self.kind == "apt"
            self.assertEqual(args[0], "/usr/bin/dpkg-query" if apt else "/usr/bin/rpm")
            if self.kind == "dnf-el10":
                self.assertNotIn("gtk-layer-shell", args)
            arch = "amd64" if apt else "x86_64"
            names = args[3 if apt else 4:]
            self.assertEqual(tuple(names[:len(setup.PACKAGES[self.kind])]), setup.PACKAGES[self.kind])
            text = "".join(f"{p}\t{arch}\tinstalled\n" for p in names if p not in self.missing)
            if apt:
                text += "".join(f"{p}\t{arch}\thalf-configured\n" for p in self.missing)
            else:
                text += "".join(f"package {p} is not installed\n" for p in self.missing)
            return SimpleNamespace(stdout=text, stderr="", returncode=0 if apt else len(self.missing))
        if args[:2] == [setup.SYSTEMCTL, "--system"]:
            text = []
            for unit in fresh.UNITS:
                enabled = self.competing or unit == setup.UPDATER
                state = "failed" if self.competing and unit == setup.ONCE else "active" if enabled else "inactive"
                text.append(f"Id={unit}\nLoadState=loaded\nUnitFileState={'enabled' if enabled else 'disabled'}"
                            f"\nActiveState={state}")
            return SimpleNamespace(stdout="\n\n".join(text), returncode=0)
        self.assertTrue(kwargs["check"])
        self.commands.append(args)
        if args[0] in ("/usr/bin/sudo", "/usr/bin/pkexec"):
            cmd = args[2:] if args[0] == "/usr/bin/sudo" else args[1:]
            if cmd[0] in ("/usr/bin/apt-get", "/usr/bin/dnf"):
                if cmd[0] == setup.setup_apt.APT:
                    self.assertIn("Dir::Etc::sourceparts=-", cmd)
                if "install" in cmd:
                    packages = cmd[cmd.index("install") + 1:]
                    expected = self.missing | ({"libclamav-dev", "clamav-freshclam"} if self.kind == "apt" else set())
                    self.assertCountEqual(packages, expected)
                    if self.failure == "packages":
                        self.missing.discard("gcc")
                        self.competing = self.kind == "apt"
                        raise subprocess.CalledProcessError(1, cmd)
                    self.missing.clear()
            else:
                self.assertEqual(cmd[0], setup.SYSTEMCTL)
                if self.failure == "packages":
                    self.assertIn(cmd[1:], (["stop", setup.TIMER], ["disable", setup.TIMER],
                                            ["disable", setup.ONCE]))
                    if cmd[1:] == ["disable", setup.ONCE]:
                        self.competing = False
                    return SimpleNamespace(returncode=0)
                if self.failure == "updater":
                    raise subprocess.CalledProcessError(1, cmd)
                if self.failure in ("scanner", "core") and cmd[1:] in (
                        ["enable", setup.TIMER], ["start", setup.TIMER], ["enable", setup.ONCE]):
                    if cmd[1:] == ["enable", setup.ONCE]:
                        self.competing = True
                    return SimpleNamespace(returncode=0)
                self.assertEqual(cmd, ([setup.SYSTEMCTL, "disable", "--now", setup.TIMER, setup.ONCE]
                                       if self.competing else [setup.SYSTEMCTL, "start", setup.UPDATER]))
                self.competing = False
        elif args[:2] == [setup.SYSTEMCTL, "--user"]:
            if args[2] == "is-active":
                self.assertTrue(self.running)
            elif args[2] != "daemon-reload":
                self.running = args[2] == "enable"
                self.monitor_report(**({} if self.running else {"phase": "Stopped", "pid": 0}))
        elif args[0] == setup.steam.PODMAN:
            self.assertEqual(self.kind, "steam")
            if args[1] == "build":
                args[args.index("--iidfile") + 1].write_text("a" * 64)
            if self.failure == args[1] or (self.failure == "scanner" and setup.CHECK in args):
                raise subprocess.CalledProcessError(1, args)
        else:
            self.assertTrue(Path(args[0]).name == "build.sh" or setup.CHECK in args)
            if self.failure == "scanner" and setup.CHECK in args:
                raise subprocess.CalledProcessError(1, args)
        return SimpleNamespace(returncode=0)

    def perform(self, *, remove=False, **kwargs):
        self.guide.message.reset_mock()
        self.commands.clear()
        with redirect_stdout(io.StringIO()) as out:
            code = setup.execute(self.guide, SimpleNamespace(remove=remove, check=False, **kwargs))
        return code, out.getvalue() + "\n".join(call.args[0] for call in self.guide.message.call_args_list)

    def previous_intact(self):
        self.assertEqual((self.app / "hearthav").read_bytes(), b"previous app")
        self.assertEqual(setup.current_options(setup.existing()), self.initial)
        self.assertEqual(self.running, self.initial.watch)
        if self.initial.watch:
            self.assertEqual(self.unit.read_bytes(), self.version.encode())
        if self.initial.desktop:
            self.assertEqual(self.icon.read_bytes(), self.menu.read_bytes())

    def test_partial_native_transactions_recheck_remaining_work_and_preserve_choices(self):
        for kind in ("apt", "dnf", "dnf-el10"):
            for legacy in (True, False):
                with self.subTest(kind=kind, legacy=legacy), self.fixture(kind, legacy=legacy):
                    dev = "libclamav-dev" if kind == "apt" else "clamav-devel"
                    self.missing = {"gcc", dev}
                    self.failure = "packages"
                    code, text = self.perform()
                    self.assertEqual(code, 1)
                    self.assertIn("software manager", text)
                    self.assertIn("may keep packages", text)
                    self.assertNotIn("passed its test", text)
                    self.assertEqual(self.missing, {dev})
                    self.previous_intact()
                    if kind == "apt":
                        self.assertFalse(self.competing)
                        # A competing scheduler may appear again between attempts.
                        self.competing = True
                        self.failure = "updater"
                        code, text = self.perform()
                        self.assertEqual(code, 1)
                        self.assertIn("FreshClam services", text)
                        self.assertFalse(self.missing)
                        self.previous_intact()
                    self.failure = "scanner"
                    code, text = self.perform()
                    self.assertEqual(code, 1)
                    self.assertIn("scanner test failed", text)
                    self.assertEqual(self.competing, kind == "apt")
                    self.assertFalse(self.missing)
                    self.previous_intact()
                    self.failure = "core"
                    self.assertEqual(self.perform()[0], 1)
                    self.previous_intact()
                    self.failure = None
                    code, text = self.perform()
                    self.assertEqual(code, 0)
                    self.assertFalse(self.competing)
                    self.assertIn("passed its test", text)
                    self.assertEqual(setup.current_options(setup.existing()), self.initial)
                    self.assertEqual(self.unit.read_bytes(), setup.WATCH.encode())
                    self.assertEqual((self.app / "hearthav").read_bytes(), b"replacement app")
                    self.assertTrue(self.running)
                    self.assertEqual(self.perform(remove=True)[0], 0)
                    self.assertFalse(setup.existing() or self.running or self.core)
                    self.assertEqual(self.perform(scanner_only=True)[0], 0)
                    self.assertEqual(setup.current_options(setup.existing()), setup.Options())

    def test_failed_steam_build_and_updater_allow_repair_and_reinstall(self):
        with self.fixture("steam"):
            for failure in ("build", "run"):
                self.failure = failure
                self.assertEqual(self.perform()[0], 1)
                self.previous_intact()
                self.assertTrue(all(args[0] == setup.steam.PODMAN for args in self.commands))
            self.failure = None
            self.assertEqual(self.perform()[0], 0)
            self.assertEqual(setup.current_options(setup.existing()), self.initial)
            self.assertEqual(self.perform(remove=True)[0], 0)
            self.assertTrue(setup.steam.DATABASE.is_dir())
            self.assertEqual(self.perform()[0], 0)
            self.assertEqual(setup.current_options(setup.existing()), setup.Options())

    def test_short_entry_writes_restore_previous_choice_and_allow_retry(self):
        original = Path.open
        for upgrade in (False, True):
            for role in ("icon", "unit"):
                for fault in ("space", "short", "miscount"):
                    with self.subTest(upgrade=upgrade, role=role, fault=fault), self.fixture(
                            installed=upgrade, options=setup.Options(True, True, False)):
                        self.guide.ui = self.guide.wizard = True

                        def choose(name, steam, available, options, *args, **kwargs):
                            options.desktop = True
                            return True

                        self.guide.configure.side_effect = choose
                        target = self.icon if role == "icon" else self.unit
                        writes = []

                        def opened(path, mode="r", *args, **kwargs):
                            out = original(path, mode, *args, **kwargs)
                            if path == target and "x" in mode and not writes:
                                write = out.write

                                def full(data):
                                    writes.append(path)
                                    count = write(data[:3])
                                    if fault == "space":
                                        raise OSError(errno.ENOSPC, "Full home")
                                    return count if fault == "short" else len(data)
                                out.write = full
                            return out

                        with patch.object(Path, "open", new=opened):
                            code, text = self.perform()
                        self.assertEqual(writes, [target])
                        self.assertEqual(code, 1)
                        self.assertNotIn("passed its test", text)
                        self.assertFalse(self.icon.exists())
                        if upgrade:
                            self.previous_intact()
                        else:
                            self.assertFalse(setup.existing() or self.unit.exists())
                        self.assertEqual(self.perform()[0], 0)
                        self.assertEqual(setup.current_options(setup.existing()), setup.Options(True, True, True))
                        self.assertEqual(self.unit.read_bytes(), setup.WATCH.encode())
                        self.assertEqual(self.icon.stat().st_mode & 0o777, 0o700)

    def test_failed_icon_write_preserves_an_independent_edit_or_replacement(self):
        for change in ("none", "edit", "replace"):
            with self.subTest(change=change), self.fixture(installed=False):
                def interrupt(*args, **kwargs):
                    if change == "replace":
                        self.icon.unlink()
                    if change != "none":
                        self.icon.write_bytes(b"personal entry")
                    raise OSError(errno.EDQUOT, "No quota")

                with patch.object(os, "fchmod", side_effect=interrupt), \
                        patch.object(Path, "chmod", side_effect=interrupt), self.assertRaises(OSError):
                    setup.change_icon(True, False)
                if change == "none":
                    self.assertFalse(self.icon.exists())
                    setup.change_icon(True, False)
                else:
                    self.assertEqual(self.icon.read_bytes(), b"personal entry")
                    with self.assertRaises(FileExistsError):
                        setup.change_icon(True, False)

    def test_interrupted_deletion_retains_ownership_for_retry_and_reinstall(self):
        for target in ("hearthav", "system/hearthav.svg", "menu", "system", setup.MARKER, "."):
            with self.subTest(target=target), self.fixture():
                entry = self.menu if target == "menu" else self.app / target
                method = "rmdir" if entry.is_dir() else "unlink"
                original = getattr(Path, method)

                def interrupt(path, *args, **kwargs):
                    if path == entry:
                        raise OSError(errno.EIO, "Interrupted removal")
                    return original(path, *args, **kwargs)

                with patch.object(Path, method, new=interrupt):
                    code, text = self.perform(remove=True)
                self.assertEqual(code, 1)
                self.assertNotIn("was removed", text)
                self.assertTrue(setup.existing())
                self.assertEqual((self.app / setup.MARKER).read_bytes(), setup.STAMP.encode())
                self.assertEqual(self.perform(remove=True)[0], 0)
                self.assertFalse(setup.existing() or self.running or self.core)
                self.assertEqual(self.perform(scanner_only=True)[0], 0)
                self.assertEqual(setup.current_options(setup.existing()), setup.Options())

    def test_interrupted_removal_never_claims_a_new_or_repopulated_directory(self):
        for replace in (True, False):
            with self.subTest(replace=replace), self.fixture():
                original = Path.rmdir
                independent = self.app / "personal.txt"

                def change(path):
                    if path != self.app:
                        return original(path)
                    if replace:
                        self.app.rename(self.home / "earlier")
                        self.app.mkdir()
                    else:
                        independent.write_bytes(b"user document")
                    raise OSError(errno.ENOTEMPTY, "Independent change")

                with patch.object(Path, "rmdir", new=change):
                    self.assertEqual(self.perform(remove=True)[0], 1)
                self.assertFalse((self.app / setup.MARKER).exists())
                self.assertEqual(self.perform(remove=True)[0], 1)
                if not replace:
                    self.assertEqual(independent.read_bytes(), b"user document")

    def test_removal_does_not_restore_an_independently_removed_marker(self):
        with self.fixture():
            marker = self.app / setup.MARKER
            original = Path.rmdir

            def change(path):
                if path == self.app / "system":
                    marker.unlink()
                return original(path)

            with patch.object(Path, "rmdir", new=change):
                self.assertEqual(self.perform(remove=True)[0], 1)
            self.assertFalse(marker.exists())

    def test_fallback_dialogs_can_keep_all_four_previous_choices(self):
        for tool in ("zenity", "kdialog"):
            for unified in (True, False):
                for watch in (True, False):
                    current = setup.Options(unified, watch, True)
                    guide = setup.Guide(True)
                    guide.ui = "/usr/bin/" + tool
                    commands = []

                    def select_first(args, **kwargs):
                        commands.append(args)
                        return SimpleNamespace(returncode=0, stdout=args[6 if tool == "zenity" else 5])

                    with self.subTest(tool=tool, choice=current), patch.object(
                            subprocess, "run", side_effect=select_first):
                        self.assertEqual(guide.edition(current), current)
                        names = commands[0][6:] if tool == "zenity" else commands[0][5::2]
                        self.assertEqual(len(set(names)), 4)
                        self.assertTrue(any(name.startswith("File scanner") and "with sign-in" in name
                                            for name in names))
            with patch.object(subprocess, "run", return_value=SimpleNamespace(returncode=1, stdout="")):
                self.assertIsNone(guide.edition(setup.Options(False, True)))

    def test_failed_downgrade_describes_the_plan_not_a_completed_change(self):
        with self.fixture():
            self.missing = {"gcc"}
            self.failure = "packages"
            code, text = self.perform(scanner_only=True)
            self.assertEqual(code, 1)
            self.assertNotIn("Background checks are off", text)
            self.assertIn("will turn off sign-in checks", text)
            self.previous_intact()
            self.failure = None
            self.assertEqual(self.perform(scanner_only=True)[0], 0)
            self.assertEqual(setup.current_options(setup.existing()), setup.Options(desktop=True))

    def test_failed_disable_restores_only_a_confirmed_active_unchanged_unit(self):
        # A failing command can have taken effect, failed before any change,
        # or left state unknown. Only the first case with exact evidence is restored.
        for remove in (False, True):
            for case in ("legacy", "current", "before", "unknown-before", "unknown-after",
                         "disabled-before", "partial", "other-unit", "drop-in", "edited", "replaced", "removed",
                         "restore-failed"):
                with self.subTest(case=case, remove=remove), self.fixture(legacy=case != "current"):
                    attempts = []
                    queries = []
                    if case == "disabled-before":
                        self.running = False

                    def state(args, **kwargs):
                        if "MainPID" in args:
                            return b"52" if self.running else b"0"
                        self.assertIn("show", args)
                        self.assertEqual(args[-1], setup.UNIT)
                        self.assertLessEqual(kwargs["timeout"], 10)
                        queries.append(self.running)
                        if case == "unknown-before" and len(queries) == 1:
                            raise subprocess.TimeoutExpired(args, 10)
                        if case == "unknown-after" and len(queries) == 2:
                            return b"UnitFileState=disabled\n"
                        enabled = self.running or case == "partial"
                        path = self.home / "elsewhere" if case == "other-unit" else self.unit
                        return (f"Id={setup.UNIT}\nLoadState=loaded\nFragmentPath={path}\n"
                                f"DropInPaths={'other.conf' if case == 'drop-in' else ''}\n"
                                f"UnitFileState={'enabled' if enabled else 'disabled'}\n"
                                f"ActiveState={'active' if self.running else 'inactive'}\n").encode()

                    def stop(args, **kwargs):
                        if args[:2] == [setup.SYSTEMCTL, "--user"]:
                            attempts.append(args[2])
                            if case == "restore-failed" and args[2] == "enable":
                                raise subprocess.CalledProcessError(1, args)
                        if args[:3] != [setup.SYSTEMCTL, "--user", "disable"]:
                            return self.reply(args, **kwargs)
                        if case != "before":
                            self.reply(args, **kwargs)
                        if case == "edited":
                            self.unit.write_bytes(b"local edits")
                        if case == "replaced":
                            self.unit.rename(self.home / "old")
                            self.unit.write_text(self.version)
                        if case == "removed":
                            self.unit.unlink()
                        raise subprocess.CalledProcessError(1, args)

                    with patch.object(subprocess, "run", side_effect=stop), \
                            patch.object(subprocess, "check_output", side_effect=state):
                        code, text = self.perform(remove=remove)
                    self.assertEqual(code, 1)
                    self.assertEqual((self.app / "hearthav").read_bytes(), b"previous app")
                    self.assertEqual(self.unit.exists(), case != "removed")
                    if case == "edited":
                        self.assertEqual(self.unit.read_bytes(), b"local edits")
                    if case in ("legacy", "current"):
                        self.previous_intact()
                        self.assertEqual(attempts.count("enable"), 1)
                        self.assertIn("restarted", text)
                        self.assertEqual(self.perform(remove=remove)[0], 0)
                    elif case == "restore-failed":
                        self.assertEqual(attempts.count("enable"), 1)
                        self.assertFalse(self.running)
                        self.assertIn("restore background checks", text)
                        self.assertNotIn("restarted", text)
                    else:
                        self.assertNotIn("enable", attempts)
                        # An unverified initial state must not stop any service.
                        self.assertEqual(self.running, case in ("before", "unknown-before", "other-unit", "drop-in"))
                        self.assertNotIn("restarted", text)

    def test_terminal_completion_checks_current_coverage_after_core_step(self):
        for condition in ("ready", "stopped", "stale", "pid", "missing", "query", "malformed", "errors",
                          "limited", "traps", "browser", "config", "locations", "partial-core", "no-core"):
            with self.subTest(condition=condition), self.fixture():
                def apply_condition():
                    if condition == "missing":
                        (self.state / "status.json").unlink()
                    elif condition == "query":
                        subprocess.check_output.side_effect = subprocess.TimeoutExpired("show", 10)
                    elif condition == "partial-core":
                        self.status["partial"] = True
                    elif condition == "no-core":
                        self.status["mode"] = "unavailable"
                    else:
                        updates = {"stopped": dict(phase="Stopped", pid=0), "pid": dict(pid=53),
                                   "stale": dict(updated=time.time()-35), "errors": dict(coverage_errors=2),
                                   "limited": dict(on_demand=True), "malformed": dict(counts=[]),
                                   "traps": dict(deception={"coverage_incomplete": True}),
                                   "browser": dict(browser={"gaps": 1}), "config": dict(config_error=True),
                                   "locations": dict(xdg_changed=True)}
                        self.monitor_report(**updates.get(condition, {}))

                real_watch = setup.watch

                def watch_then_degrade(enabled, *a, **kw):
                    real_watch(enabled, *a, **kw)
                    if enabled:
                        apply_condition()

                def finish(guide, enable, wall, gate):
                    self.admin(guide, enable, wall, gate)
                    if condition in ("partial-core", "no-core"):
                        apply_condition()

                setup.admin_core.side_effect = finish
                with patch.object(setup, "watch", side_effect=watch_then_degrade), \
                        patch.object(sys, "stdin", SimpleNamespace(isatty=lambda: True)), \
                        patch("builtins.input", return_value="yes"), redirect_stdout(io.StringIO()) as out, \
                        redirect_stderr(io.StringIO()) as err:
                    code = setup.execute(setup.Guide(True), SimpleNamespace(check=False, remove=False))
                text = out.getvalue() + err.getvalue()
                self.assertEqual(code, 0)
                self.assertTrue(setup.existing())
                self.assertEqual((self.app / "hearthav").read_bytes(), b"replacement app")
                self.assertIn("HearthAV was installed", text)
                self.assertEqual("WARNING" in text, condition != "ready")
                self.assertEqual("Background checks are running" in text,
                                 condition in ("ready", "partial-core", "no-core"))
                if condition != "ready":
                    self.assertIn("Advanced", text)
                if condition in ("partial-core", "no-core"):
                    self.assertNotIn("Kernel monitoring is running", text)

    def test_manual_only_and_network_only_completion_keep_their_scope(self):
        with self.fixture(), patch.object(setup, "running_watch", side_effect=AssertionError("Watch is off")):
            self.status.update(mode="cgroup", partial=False)
            for options in (setup.Options(), setup.Options(unified=True)):
                text, warning = setup.completion(options)
                self.assertFalse(warning)
                self.assertIn("Background checks are off", text)
                self.assertEqual("limited network monitoring only" in text, options.unified)
            self.status.update(partial=True)
            text, warning = setup.completion(setup.Options(unified=True))
            self.assertTrue(warning)
            self.assertIn("coverage is incomplete", text)

    def test_wizard_plays_orbit_once_after_fresh_success_only(self):
        for kind in ("apt", "steam"):
            libs = {"gi": Mock(), "gi.repository": Mock(), "alloy": Mock(), "voices": Mock()}
            with self.subTest(kind=kind), self.fixture(kind, installed=False), patch.dict(sys.modules, libs):
                page = runpy.run_path(str(_paths.source_path("setup_ui.py")))["Wizard"]
                play = libs["voices"].play
                self.guide.wizard = self.guide.ui = True
                wizard = Mock()
                wizard.ask.side_effect = lambda draw: draw()
                self.guide.message.side_effect = lambda *args, **kwargs: page.message(wizard, *args, **kwargs)
                self.failure = "scanner"
                self.assertEqual(self.perform()[0], 1)
                play.assert_called_once_with("test-failed")
                play.reset_mock()
                self.failure = None
                self.assertEqual(self.perform()[0], 0)
                play.assert_called_once_with("install-ready")
                self.assertTrue(setup.existing())
                play.reset_mock()
                self.assertEqual(self.perform()[0], 0)
                play.assert_called_once_with("setup-ready")

    def test_terminal_install_chime_requires_clean_fresh_success(self):
        with self.fixture(installed=False), patch.object(setup.voices, "play") as play, \
                patch.object(sys, "stdin", SimpleNamespace(isatty=lambda: True)), \
                patch("builtins.input", return_value="yes"), redirect_stdout(io.StringIO()):
            args = SimpleNamespace(check=False, remove=False)
            self.status["partial"] = True
            self.assertEqual(setup.execute(setup.Guide(True), args), 0)
            play.assert_not_called()
            self.status["partial"] = False
            self.assertEqual(setup.execute(setup.Guide(True), args), 0)
            play.assert_not_called()
            self.assertEqual(setup.execute(setup.Guide(True), SimpleNamespace(remove=True, check=False)), 0)
            play.assert_not_called()
            self.assertEqual(setup.execute(setup.Guide(True), args), 0)
            play.assert_called_once_with("install-ready")

    def test_source_terminal_defers_install_chime_until_wrapper_draws_100(self):
        with self.fixture(installed=False), patch.object(setup.voices, "play") as play, \
                patch.object(sys, "stdin", SimpleNamespace(isatty=lambda: True)), \
                patch("builtins.input", return_value="yes"), redirect_stdout(io.StringIO()):
            args = SimpleNamespace(check=False, remove=False)
            chime = self.home / "chime"
            # Warnings suppress both early chime and deferred handoff file.
            self.status["partial"] = True
            with patch.dict(os.environ, HEARTH_SOURCE_INSTALL="1", HEARTH_CHIME_FILE=str(chime)):
                self.assertEqual(setup.execute(setup.Guide(True), args), 0)
            play.assert_not_called()
            self.assertFalse(chime.exists())
            # Update does not write chime file or play Orbit.
            self.status["partial"] = False
            with patch.dict(os.environ, HEARTH_SOURCE_INSTALL="1", HEARTH_CHIME_FILE=str(chime)):
                self.assertEqual(setup.execute(setup.Guide(True), args), 0)
            play.assert_not_called()
            self.assertFalse(chime.exists())
            # Clean fresh install writes chime handoff and suppresses early 94% playback.
            self.assertEqual(setup.execute(setup.Guide(True), SimpleNamespace(remove=True, check=False)), 0)
            with patch.dict(os.environ, HEARTH_SOURCE_INSTALL="1", HEARTH_CHIME_FILE=str(chime)):
                self.assertEqual(setup.execute(setup.Guide(True), args), 0)
            play.assert_not_called()
            self.assertEqual(chime.read_text(encoding="ascii"), "install-ready\n")
            # Relative or pre-existing chime path refuses overwrite and falls back safely.
            self.assertEqual(setup.execute(setup.Guide(True), SimpleNamespace(remove=True, check=False)), 0)
            with patch.dict(os.environ, HEARTH_SOURCE_INSTALL="1", HEARTH_CHIME_FILE="relative/chime"):
                self.assertEqual(setup.execute(setup.Guide(True), args), 0)
            play.assert_called_once_with("install-ready")
            play.reset_mock()
            self.assertEqual(setup.execute(setup.Guide(True), SimpleNamespace(remove=True, check=False)), 0)
            with patch.dict(os.environ, HEARTH_SOURCE_INSTALL="1", HEARTH_CHIME_FILE=str(chime)):
                self.assertEqual(setup.execute(setup.Guide(True), args), 0)
            play.assert_called_once_with("install-ready")

    def test_wizard_does_not_announce_ready_when_coverage_is_uncertain(self):
        libs = {"gi": Mock(), "gi.repository": Mock(), "alloy": Mock(), "voices": Mock()}
        with self.fixture(), patch.dict(sys.modules, libs):
            page = runpy.run_path(str(_paths.source_path("setup_ui.py")))["Wizard"]
            play = libs["voices"].play
            self.guide.wizard = self.guide.ui = True
            wizard = Mock()
            wizard.ask.side_effect = lambda draw: draw()
            self.guide.message.side_effect = lambda *args, **kwargs: page.message(wizard, *args, **kwargs)
            self.status["partial"] = True
            self.assertEqual(self.perform()[0], 0)
            play.assert_called_once_with("incomplete")
            self.assertEqual(wizard.page.call_args.args[0], "HearthAV is installed")
            play.reset_mock()
            self.status["partial"] = False
            self.assertEqual(self.perform()[0], 0)
            play.assert_called_once_with("setup-ready")
            self.assertEqual(wizard.page.call_args.args[0], "HearthAV is ready")

    def test_failed_requested_launch_keeps_the_committed_app_and_separate_diagnostic(self):
        for kind in ("apt", "steam"):
            with self.subTest(kind=kind), self.fixture(kind):
                self.guide.ui = self.guide.wizard = True
                self.guide.message.side_effect = None
                self.guide.message.return_value = True
                self.launch.side_effect = OSError(errno.ENOMEM, "Launch failed")
                code, text = self.perform()
                self.assertEqual(code, 1)
                self.launch.assert_called_once()
                self.assertTrue(setup.existing())
                self.assertEqual(setup.current_options(True), self.initial)
                self.assertEqual((self.app / "hearthav").read_bytes(), b"replacement app")
                self.assertIn("applications menu", text)
                self.assertNotIn("Setup stopped", text)
                self.assertNotIn("may keep packages", text)
                last = self.guide.message.call_args
                self.assertIn("HearthAV was installed", last.args[0])
                self.assertTrue(last.kwargs["attention"] and last.kwargs["error"])
                self.guide.message.side_effect = lambda *a, **k: k.get("action") != "Open HearthAV"
                self.assertEqual(self.perform()[0], 0)
                self.launch.assert_called_once()

    def test_each_saved_combination_survives_an_interrupted_package_and_retry(self):
        for kind in ("apt", "dnf", "dnf-el10"):
            for mask in range(8):
                prior = setup.Options(*(bool(mask & bit) for bit in (1, 2, 4)))
                with self.subTest(kind=kind, prior=prior), self.fixture(kind, options=prior):
                    self.missing = {"gcc"}
                    self.failure = "packages"
                    self.assertEqual(self.perform()[0], 1)
                    self.previous_intact()
                    self.failure = None
                    code, text = self.perform()
                    self.assertEqual(code, 0)
                    self.assertNotIn("WARNING", text)
                    self.assertEqual(setup.current_options(setup.existing()), prior)
                    self.assertEqual(self.running, prior.watch)
                    self.assertEqual(self.core, prior.unified)
                    self.assertFalse(any("gcc" in command for command in self.commands))
                    self.assertTrue(any("clamav-freshclam" in command for command in self.commands))
                    self.assertEqual("Background checks are running" in text, prior.watch)

    def test_noninteractive_preview_and_unconfirmed_update_never_claim_commit(self):
        with self.fixture(), patch.object(sys, "stdin", SimpleNamespace(isatty=lambda: False)):
            self.missing = {"gcc"}
            for check in (True, False):
                with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                    code = setup.execute(setup.Guide(True), SimpleNamespace(
                        check=check, remove=False, scanner_only=True))
                text = out.getvalue() + err.getvalue()
                self.assertEqual(code, 0 if check else 1)
                self.assertIn("Preview only" if check else "Open a terminal", text)
                self.assertIn("will turn off sign-in checks", text)
                self.assertNotIn("HearthAV was installed", text)
                self.assertFalse(self.commands)
                self.previous_intact()


class SupportCalloutTests(unittest.TestCase):
    URLS = (
        "https://github.com/sponsors/Adri6336",
        "https://buymeacoffee.com/spacecowgoesmoo",
        "https://cash.app/$TechPriest49",
        "https://give.rainn.org/donate",
    )

    def test_support_text_plain_and_osc8(self):
        import setup_plan

        plain = setup_plan.support_text(clickable=False)
        self.assertTrue(plain.isascii())
        self.assertIn(setup_plan.SUPPORT_HEADING, plain)
        self.assertIn(setup_plan.SUPPORT_CTA, plain)
        for url in self.URLS:
            self.assertIn(url, plain)
            self.assertNotIn(url + ".", plain)
            self.assertNotIn("\x1b]", plain)

        osc8 = setup_plan.support_text(clickable=True)
        for label, url in setup_plan.SUPPORT_LINKS:
            self.assertIn(f"\x1b]8;;{url}\x1b\\{label}\x1b]8;;\x1b\\", osc8)
            self.assertIn(f"\x1b]8;;{url}\x1b\\{url}\x1b]8;;\x1b\\", osc8)

    def test_support_pango_lines_and_alloy_css(self):
        # Run real PyGObject checks in a clean interpreter because earlier tests mock sys.modules["gi"].
        check = (
            "import re, sys, xml.etree.ElementTree as ET\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "import _paths, alloy, setup_plan, gi\n"
            "gi.require_version('Gtk', '3.0')\n"
            "gi.require_version('Pango', '1.0')\n"
            "from gi.repository import Gtk, Pango\n"
            "lines = setup_plan.support_pango_lines()\n"
            "assert len(lines) == 2, lines\n"
            "hrefs = []\n"
            "for line in lines:\n"
            "    root = ET.fromstring(f'<r>{line}</r>')\n"
            "    hrefs.extend(el.attrib['href'] for el in root.iter('a'))\n"
            "    stripped = re.sub(r'</?a(?:\\s+[^>]*)?>', '', line)\n"
            "    ok, _a, _t, _c = Pango.parse_markup(stripped, -1, '\\x00')\n"
            "    assert ok, line\n"
            "expected = (\n"
            "    'https://github.com/sponsors/Adri6336',\n"
            "    'https://buymeacoffee.com/spacecowgoesmoo',\n"
            "    'https://cash.app/$TechPriest49',\n"
            "    'https://give.rainn.org/donate',\n"
            ")\n"
            "assert tuple(hrefs) == expected, hrefs\n"
            "provider = Gtk.CssProvider()\n"
            "errors = []\n"
            "provider.connect('parsing-error', lambda _p, _s, err: errors.append(str(err)))\n"
            "provider.load_from_data(alloy.STYLE)\n"
            "assert errors == [], errors\n"
        )
        proc = subprocess.run(
            [sys.executable, "-IB", "-c", check, str(Path(__file__).resolve().parents[1])],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_wizard_message_shows_support_card_only_on_success(self):
        import setup_plan

        libs = {"gi": Mock(), "gi.repository": Mock(), "alloy": Mock(), "voices": Mock()}
        with patch.dict(sys.modules, libs):
            ns = runpy.run_path(str(_paths.source_path("setup_ui.py")))
            page = ns["Wizard"]
            sentinel_card = object()
            ns["_support_card"].__globals__["_support_card"] = lambda: sentinel_card
            cases = (
                (dict(action="Open HearthAV", error=False, attention=False), True),
                (dict(action="Open HearthAV", error=False, attention=True), True),
                (dict(action="Open HearthAV", error=True, attention=False), False),
                (dict(action="Remove HearthAV", error=False, attention=False), False),
                (dict(action=None, error=False, attention=False), False),
                (dict(action=None, error=False, attention=False, support=True), True),
            )
            for kwargs, expected in cases:
                with self.subTest(kwargs=kwargs):
                    wizard = Mock()
                    wizard.ask.side_effect = lambda draw: draw()
                    wizard.log_lines = []
                    buf = io.StringIO()
                    with redirect_stdout(buf):
                        page.message(wizard, "Done.", **kwargs)
                    added = [call.args[0] for call in wizard.body.add.call_args_list]
                    self.assertEqual(sentinel_card in added, expected)
                    self.assertEqual(setup_plan.SUPPORT_HEADING in buf.getvalue(), expected)

    def test_guide_message_support_in_terminal_and_fallback_dialogs(self):
        import setup_plan

        for support, error, expected in ((True, False, True), (False, False, False), (True, True, False)):
            with self.subTest(support=support, error=error):
                guide = setup_plan.Guide(True)
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    guide.message("Installed.", error=error, support=support)
                combined = out.getvalue() + err.getvalue()
                self.assertEqual(setup_plan.SUPPORT_HEADING in combined, expected)
                for url in self.URLS:
                    self.assertEqual(url in combined, expected)

        for binary in ("/usr/bin/zenity", "/usr/bin/kdialog"):
            guide = setup_plan.Guide(True)
            guide.ui = binary
            with patch.object(subprocess, "run", return_value=Mock(returncode=0)) as mock_run, \
                    redirect_stdout(io.StringIO()):
                guide.message("Installed.", support=True)
            cmd = mock_run.call_args.args[0]
            dialog_body = next(part for part in cmd if "Installed." in part)
            for url in self.URLS:
                self.assertIn(url, dialog_body)

    def test_install_shell_support_callout_preserves_cash_app_url(self):
        repo_root = Path(__file__).resolve().parents[3]
        for p in _paths.installer_script_paths(repo_root):
            syntax = subprocess.run(["/bin/bash", "-n", str(p)], capture_output=True, text=True)
            self.assertEqual(syntax.returncode, 0, f"{p}: {syntax.stderr}")
        text = _paths.read_installer_lib("lib_tui.sh", repo_root)
        start = text.index("print_support_callout() {")
        depth = 0
        end = len(text)
        for idx in range(text.index("{", start), len(text)):
            if text[idx] == "{":
                depth += 1
            elif text[idx] == "}":
                depth -= 1
                if depth == 0:
                    end = idx + 1
                    break
        fn_body = text[start:end]
        run = subprocess.run(
            ["/bin/bash", "-eu", "-c", fn_body + "\nprint_support_callout\n"],
            capture_output=True,
            text=True,
            env={"PATH": "/usr/bin:/bin", "TERM": "dumb"},
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("Ways to give", run.stdout)
        self.assertIn("Cash App ($TechPriest49)", run.stdout)
        for url in self.URLS:
            self.assertIn(url, run.stdout)
        self.assertNotIn("\x1b]", run.stdout)

    def test_luna_open_modal_and_deb_installer_include_support_notice(self):
        import installer_tui
        import installer_tui_compositor as comp
        import installer_tui_term as term
        import installer_tui_wm as wm

        modal = installer_tui._build_confirm_modal("open", "")
        self.assertEqual(modal["buttons"], ("Open HearthAV", "Later"))
        self.assertEqual(modal["tone"], "ok")
        self.assertEqual(tuple(i["url"] for i in modal["links"]), self.URLS)
        self.assertIn("free, open-source Linux security", " ".join(modal["cta_lines"]))

        grid = comp.CellGrid(116, 34)
        caps = term.TerminalCaps(
            interactive=True,
            term="xterm-256color",
            colorterm="truecolor",
            color_tier="truecolor",
            unicode_ok=True,
            render_tier="T4",
        )
        view = {"mode": "install", "percent": 100, "headline": "HearthAV installation complete",
                "steps": [{"title": f"Step {n}", "status": "ok"} for n in range(1, 7)]}
        hits = comp.paint_luna_frame(grid, view, caps=caps, modal=modal)
        link_hits = [h for h in hits if h.kind == "modal_link"]
        self.assertEqual(tuple(h.target for h in link_hits), self.URLS)
        self.assertIn("modal_ok", {h.kind for h in hits})
        self.assertIn("modal_cancel", {h.kind for h in hits})

        mgr = wm.WindowManager()
        mgr.hit_regions = hits
        first = link_hits[0]
        ev = wm.InputEvent(kind="mouse", button=0, x=first.x0, y=first.y0, pressed=True)
        self.assertEqual(mgr.handle_mouse(ev, cols=116, rows=34), ("modal_link", self.URLS[0]))

        with patch.object(installer_tui.subprocess, "Popen") as popen:
            ok, msg = installer_tui._open_support_url("https://evil.example/phish")
            self.assertFalse(ok)
            popen.assert_not_called()
            with patch.dict(os.environ, {"DISPLAY": ":0"}), \
                    patch.object(installer_tui.shutil, "which", return_value="/usr/bin/xdg-open"):
                ok, msg = installer_tui._open_support_url(self.URLS[0])
            self.assertTrue(ok)
            self.assertIn("GitHub Sponsors", msg)
            popen.assert_called_once()
            self.assertEqual(popen.call_args.args[0], ["/usr/bin/xdg-open", self.URLS[0]])

        inst_path = Path(__file__).resolve().parents[2] / "packaging" / "installer.py"
        inst_src = inst_path.read_text(encoding="utf-8")
        self.assertIn("setup_plan.support_text(clickable=setup_plan.terminal_links_ok(sys.stdout))", inst_src)
