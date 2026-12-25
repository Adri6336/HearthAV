# SPDX-License-Identifier: GPL-2.0-only
"""Model desktop folder choices in disposable homes without starting a monitor or desktop."""
from collections import Counter
from contextlib import ExitStack, redirect_stdout
import io
import os
from pathlib import Path
import runpy
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import events
import guard
import monitor
import preferences
import scanner
import web_reputation


class FolderScope(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        enter = stack.enter_context
        self.home = Path(enter(tempfile.TemporaryDirectory()))
        self.config = self.home / ".config/user-dirs.dirs"
        self.config.parent.mkdir()
        self.state = self.home / ".local/state/hearthav"
        self.state.mkdir(parents=True, mode=0o700)
        self.bin = self.home / ".local/bin"
        self.bin.mkdir()
        self.names = dict(DOWNLOAD="Téléchargements", DESKTOP="Bureau",
                          DOCUMENTS="Mes documents", PICTURES="Images")
        self.base = dict(DOWNLOAD="Downloads", DESKTOP="Desktop", DOCUMENTS="Documents", PICTURES="Pictures")
        enter(patch.dict(os.environ, HOME=str(self.home), XDG_CONFIG_HOME=str(self.config.parent),
                         GDK_BACKEND="none", DBUS_SESSION_BUS_ADDRESS="disabled:", NO_AT_BRIDGE="1"))
        os.environ.pop("DISPLAY", None)
        os.environ.pop("WAYLAND_DISPLAY", None)
        for module in (events, audit, scanner, preferences, monitor):
            enter(patch.object(module, "STATE", self.state))
        enter(patch.object(scanner, "HOME", self.home))
        enter(patch.object(guard, "managed_generation", return_value=None))
        enter(patch.object(guard, "heartbeat", return_value={}))
        enter(patch.object(guard, "LSM", False))
        enter(patch.object(audit, "downloads_policy", return_value="unconfigured"))
        enter(patch.object(web_reputation, "summary", return_value="fixture"))
        enter(patch.object(preferences, "battery", return_value=False))
        enter(patch.object(preferences, "snapshot", return_value=({"valid": True}, preferences.DEFAULTS.copy())))
        def watches():
            paths = {}

            def add(path, ref):
                index = len(paths) + 1
                paths[index] = path
                return index

            return Mock(paths=paths, add=add)

        enter(patch.object(monitor.bh, "Watches", side_effect=watches))
        enter(patch.object(monitor.bh, "_startup_snapshot", return_value={}))
        self.cli = runpy.run_path(str(ROOT / "hearthav"))["show_status"]

    def folders(self, names, *, absolute=False):
        prefix = os.fsencode(self.home) if absolute else b"$HOME"
        data = b"".join(b"XDG_" + key.encode() + b'_DIR="' + prefix + b'/' + name.encode() + b'"\n'
                        for key, name in names.items())
        self.config.write_bytes(data)
        self.config.chmod(0o600)
        return [self.home / os.fsdecode(name.encode()) for name in names.values()]

    def session(self):
        instance = monitor.Monitor(Mock(), processes=False, deception_enabled=False)
        instance.worker.phase = "Monitoring"
        instance.worker.info = dict(engine="1.5.5", database=7, signatures=20, landlock=4, db_time=time.time())
        return instance

    def report(self, instance, changed):
        instance.configure()
        instance.publish()
        self.assertIs(instance.xdg_changed, changed)
        self.assertIs(audit.heartbeat()["folder_locations_changed"], changed)
        data = events.load("status.json", private_limit=65536) | {"active": True}
        with patch.object(events, "status", return_value=data), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(self.cli(), 2 if changed else 0)
            self.assertEqual("Folder locations changed" in out.getvalue(), changed)
            for path in instance.roots + instance.bulk:
                self.assertIn(scanner.safe(path), out.getvalue())
            return events.display_status()

    def test_default_and_localized_content_and_bulk_lists(self):
        for names, absolute in ((self.base, False), (self.names, False), (self.names, True)):
            with self.subTest(names=names, absolute=absolute):
                paths = ([self.home / folder for folder in self.base.values()]
                         if names is self.base else self.folders(names, absolute=absolute))
                content, bulk = paths[:2] + [self.bin], paths[2:]
                for path in content + bulk:
                    path.mkdir(exist_ok=True)
                    (path / "notes.txt").write_bytes(b"Library timetable.\n")
                session = self.session()
                self.assertEqual(session.roots, content)
                self.assertEqual(session.bulk, bulk)
                self.assertEqual(scanner.downloads_target(self.home), content[0])
                self.assertEqual(scanner.documents_target(self.home), bulk[0])
                list(session.sweep(session.roots, session.bulk))
                self.assertEqual(set(session.tasks.backlog), {path / "notes.txt" for path in content})
                self.assertEqual(set(session.root_watches), set(content + bulk))
                self.assertEqual(self.report(session, False)["watches"], len(content + bulk))
                # Managed enrollment and the literal Downloads policy stay narrower.
                self.assertEqual(session.roots_watched(), names is self.base)
                self.assertEqual(monitor.literal_downloads(), names is self.base)

    def test_changed_preference_requires_review_until_restored_or_restarted(self):
        for key, replacement in (("DOWNLOAD", "Arrivées"), ("DESKTOP", "Bureau 2"), ("DOCUMENTS", "文書")):
            with self.subTest(key=key):
                original = self.folders(self.names)
                first = self.session()
                self.report(first, False)
                current = self.folders(self.names | {key: replacement})
                report = self.report(first, True)
                self.assertEqual(report["folders"], list(map(str, original[:2] + [self.bin])))
                self.assertEqual(report["bulk"], list(map(str, original[2:])))
                self.assertEqual(scanner.desktop_dirs(), current[:2] + [self.bin])
                second = self.session()
                self.assertEqual(second.bulk, current[2:])
                self.report(second, False)
                self.folders(self.names)
                self.report(first, False)

    def test_relocated_settings_and_explicit_scans_across_service_contexts(self):
        alternate = self.home / "Private settings"
        alternate.mkdir()
        alternate_file = alternate / "user-dirs.dirs"
        alternate_file.write_bytes(b'XDG_DOWNLOAD_DIR="$HOME/Other downloads"\n'
                                   b'XDG_DESKTOP_DIR="$HOME/Other desktop"\n')
        other = self.home / "Other downloads"
        for path in [other, self.bin, *(self.home / name for name in (*self.names.values(), *self.base.values()))]:
            path.mkdir(exist_ok=True)
            (path / "note.txt").write_bytes(b"Timetable\n")
        scan = runpy.run_path(str(ROOT / "hearthav"))["scan_paths"]

        def checked(paths):
            with patch.object(scanner, "Engine") as engine, \
                    patch.object(scanner, "inspect_file", return_value=([], "", None)) as inspect, \
                    redirect_stdout(io.StringIO()) as output:
                engine.return_value.__enter__.return_value.info = {"db_time": time.time()}
                self.assertEqual(scan(paths, Mock(), Counter()), 0)
                self.assertNotIn(str(self.home), output.getvalue())
                return [call.args[0].parent for call in inspect.call_args_list]

        for names in (self.base, self.names):
            if names is self.names:
                self.folders(names)
            expected = [self.home / name for name in names.values()]
            content = expected[:2] + [self.bin]
            for boot in (False, True):
                with self.subTest(boot=boot, names=names), patch.dict(os.environ, XDG_CONFIG_HOME=str(alternate)):
                    if boot:
                        os.environ.pop("XDG_CONFIG_HOME")
                        os.environ["HEARTHAV_BOOT"] = "1"
                    else:
                        os.environ.pop("HEARTHAV_BOOT", None)
                    # Exercise the production defaults without starting processes or traps.
                    monitor_session = monitor.Monitor(Mock())
                    self.assertEqual(monitor_session.roots, content)
                    self.assertEqual(monitor_session.bulk, expected[2:])
                    self.assertEqual(monitor_session.processes.downloads, expected[:1])
                    before = alternate_file.read_bytes()
                    alternate_file.write_bytes(before.replace(b"Other desktop", b"Bureau 2"))
                    monitor_session.configure()
                    self.assertFalse(monitor_session.xdg_changed)
                    alternate_file.write_bytes(before)
                    os.environ.pop("HEARTHAV_BOOT", None)
                    os.environ["XDG_CONFIG_HOME"] = str(alternate)
                    self.assertEqual(checked([]), content)
                    self.assertEqual(checked([other]), [other])

    def test_scan_help_explains_default_and_explicit_scope(self):
        main = runpy.run_path(str(ROOT / "hearthav"))["main"]
        with patch.object(sys, "argv", ["hearthav", "scan", "--help"]), patch.object(os, "umask"), \
                patch.dict(os.environ, COLUMNS="88"), redirect_stdout(io.StringIO()) as output, \
                self.assertRaises(SystemExit) as exit_code:
            main()
        self.assertEqual(exit_code.exception.code, 0)
        text = " ".join(output.getvalue().split())
        for part in ("~/.config/user-dirs.dirs", "XDG_CONFIG_HOME", "~/Downloads", "~/Desktop",
                     "~/.local/bin", "filesystem root", "file or folder"):
            self.assertIn(part, text)

    def test_quick_guide_and_accessible_hint_explain_custom_folders(self):
        try:
            import desktop
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")
        window = Mock(actions=[])
        labels = Mock(side_effect=lambda *a, **k: Mock())
        with patch.multiple(desktop, Gtk=Mock(), alloy=Mock(), box=Mock(), card=Mock(return_value=(Mock(), Mock())),
                            label=labels, button=Mock(), style=lambda widget, *_: widget, scroll=Mock(), put=Mock()):
            desktop.Window.overview(window)
            hint = window.actions[0].get_accessible().set_description.call_args_list[0].args[0]
            self.assertIn("Quick guide", hint)
            self.assertIn("~/.local/bin", hint)
            desktop.Window.guide(window)
        advice = next(call.args[0] for call in labels.call_args_list if call.args and "Quick scan " in call.args[0])
        for part in ("~/.config/user-dirs.dirs", "XDG_CONFIG_HOME", "~/Downloads", "~/Desktop",
                     "filesystem root", "Scan a folder"):
            self.assertIn(part, advice)

    def test_read_only_folder_selection_does_not_grant_action_authority(self):
        paths = self.folders(self.names)
        self.config.chmod(0o666)
        self.assertEqual(scanner.desktop_dirs(), paths[:2] + [self.bin])
        self.assertIsNone(scanner.response_root())
        with self.assertRaises(ValueError):
            scanner.documents_target(self.home)
        self.config.chmod(0o600)
        self.config.write_bytes(self.config.read_bytes() + b'XDG_DOWNLOAD_DIR="$HOME/Inbox"\n')
        self.assertIsNone(scanner.response_root())
        self.config.write_bytes(b'XDG_DOWNLOAD_DIR="$HOME"\nXDG_DESKTOP_DIR="$HOME"\nXDG_DOCUMENTS_DIR="$HOME"\n')
        self.assertEqual(scanner.desktop_dirs(), [self.bin])
        self.assertEqual(scanner.xdg_dirs("Documents", "Pictures"), [self.home / "Pictures"])
        self.assertIsNone(scanner.response_root())
        self.config.write_bytes(b"\xff")
        self.assertEqual(scanner.desktop_dirs(), [self.home / "Downloads", self.home / "Desktop", self.bin])
        self.assertIsNone(scanner.response_root())

    def test_changed_folders_are_visible_without_masking_higher_priority_alerts(self):
        try:
            import desktop
        except (ImportError, ValueError):
            self.skipTest("GTK 3 bindings unavailable")
        session = self.session()
        self.folders(self.names)
        data = self.report(session, True)
        window = Mock(closed=False, stopping=False, watch_ready=False, scan_attention=False)
        window.watcher.pid = os.getpid()
        window.safe_list.get_active.return_value = window.limits.get_active.return_value = False
        window.zone_warning.get_visible.return_value = False

        def render(status):
            desktop.Window.apply_status(window, (False, False), None, [], status, "portable", False)
            return window.title_line.set_text.call_args.args[0]

        with patch.object(desktop.voices, "play") as play:
            self.assertEqual(render(data), "Folder locations changed")
            self.assertIn("earlier targets", window.scope.set_text.call_args.args[0])
            self.assertIn("Scan new folders manually", window.hero_hint.set_text.call_args.args[0])
            self.assertIn("Critical", render(data | {"deception": {"major_alert": True}}))
            self.assertIn("Critical", render(data | {"audit": {"valid": False}}))
            play.assert_not_called()
            self.config.unlink()
            self.assertEqual(render(self.report(session, False)), "Background checks are on")
            play.assert_called_once_with("activate")
            window.scan_attention = True
            self.assertEqual(render(self.report(session, False)), "Check your last scan")
            self.assertEqual(render(data), "Folder locations changed")
            self.assertIn("Critical", render(data | {"audit": {"valid": False}}))

    def test_cli_scan_lease_engine_restart_sampling_exit_and_alerts_polish(self):
        import self_identity
        cli = runpy.run_path(str(ROOT / "hearthav"))
        a = self.home / "a.txt"
        b = self.home / "b.txt"
        a.write_text("alpha")
        b.write_text("beta")
        lease_active_during_scan = []

        def inspect_with_recovery(path, engine):
            lease_active_during_scan.append(self_identity.has_active_scan_lease(self.state))
            if path == a:
                raise RuntimeError("transient worker timeout")
            return [("limit", scanner.inspection.OVERSIZE)], "", None

        with patch.object(scanner, "Engine") as factory, \
                patch.object(scanner, "inspect_file", side_effect=inspect_with_recovery), \
                redirect_stdout(io.StringIO()) as out:
            factory.return_value.__enter__.return_value.info = {"db_time": time.time()}
            counts = Counter()
            rc = cli["scan_paths"]([a, b], Mock(), counts)
        self.assertEqual(rc, 2)  # 1 hard error on a.txt
        self.assertEqual(factory.call_count, 2)  # Engine restarted and scanned b.txt!
        self.assertEqual(counts["checked"], 1)
        self.assertEqual(counts["sampled"], 1)
        self.assertEqual(counts["error"], 1)
        self.assertTrue(all(lease_active_during_scan))
        self.assertFalse(self_identity.has_active_scan_lease(self.state))
        self.assertIn("Sampled (size/archive budget): 1", out.getvalue())

        # Pure bounded-budget sampling exits 0, while locked archive exits 2
        with patch.object(scanner, "Engine") as factory, \
                patch.object(scanner, "inspect_file", return_value=([("limit", scanner.inspection.OVERSIZE)], "", None)), \
                redirect_stdout(io.StringIO()):
            factory.return_value.__enter__.return_value.info = {"db_time": time.time()}
            self.assertEqual(cli["scan_paths"]([b], Mock(), Counter()), 0)
        with patch.object(scanner, "Engine") as factory, \
                patch.object(scanner, "inspect_file", return_value=([("limit", scanner.inspection.ARCHIVE_LOCKED)], "", None)), \
                redirect_stdout(io.StringIO()):
            factory.return_value.__enter__.return_value.info = {"db_time": time.time()}
            self.assertEqual(cli["scan_paths"]([b], Mock(), Counter()), 2)

        # hearthav alerts hides limits by default, shows #id + rule_id + hint
        log = events.Log()
        self.addCleanup(log.close)
        log.emit("limit", b, scanner.inspection.OVERSIZE)
        log.emit("review", a, "Document name with a second, executable extension", "a" * 64)
        with patch.object(sys, "argv", ["hearthav", "alerts"]), patch.object(os, "umask"), \
                redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli["main"](), 0)
        alerts_out = out.getvalue()
        self.assertIn("#2", alerts_out)
        self.assertIn("file.double_extension", alerts_out)
        self.assertNotIn("#1", alerts_out)
        self.assertIn("hearthav audit get", alerts_out)
        with patch.object(sys, "argv", ["hearthav", "alerts", "--include-limits"]), patch.object(os, "umask"), \
                redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli["main"](), 0)
        self.assertIn("#1", out.getvalue())

        # hearthav self-test prints immediate loading message and final summary
        with patch.object(sys, "argv", ["hearthav", "self-test"]), patch.object(os, "umask"), \
                patch.object(scanner, "test_engine") as test_fn, \
                redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli["main"](), 0)
        test_fn.assert_called_once()
        self.assertIn("Loading ClamAV threat definitions", out.getvalue())
        self.assertIn("Self-test passed", out.getvalue())
