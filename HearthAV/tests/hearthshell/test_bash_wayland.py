# SPDX-License-Identifier: GPL-2.0-only
"""Wayland and GNOME protocol tests with no connection to the user's desktop."""
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
import zipfile

from gi.repository import GLib

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import bash_gnome
import bash_inspector
import bash_wayland as wl
from bash_wayland import uint, string


def packet(obj, op, data):
    return uint(obj, ((len(data) + 8) << 16) | op) + data


class DataControl(unittest.TestCase):
    def setUp(self):
        self.socket = Mock()
        self.outbound = []
        self.content = b"ls -la\n"

        def send(packets, ancillary):
            data, = packets
            self.outbound.append(data)
            if ancillary:
                os.write(ancillary[0][2][0], self.content)
            return len(data)

        self.socket.sendmsg.side_effect = send
        r, w = os.pipe()
        self.socket.fileno.return_value = r
        self.addCleanup(os.close, r)
        self.addCleanup(os.close, w)
        self.changed, self.lost = Mock(), Mock()

    def connection(self, manager):
        events = packet(wl.REGISTRY, 0, uint(12) + string("wl_seat") + uint(8))
        if manager:
            events += packet(wl.REGISTRY, 0, uint(35) + string(manager) + uint(1))
        events += packet(wl.SYNC, 0, uint(20))
        self.socket.recvmsg.return_value = (events, [], 0, None)
        with patch.dict(os.environ, WAYLAND_DISPLAY="/fake/display"), patch.object(
                wl.socket, "socket", return_value=self.socket):
            clip = wl.Clipboard()
        self.addCleanup(clip.close)
        return clip

    def offer(self, clip, oid=100, types=("text/plain",), selection=1):
        clip.event(wl.DEVICE, 0, uint(oid))
        for mime in types:
            clip.event(oid, 0, string(mime))
        clip.event(wl.DEVICE, selection, uint(oid))

    def drain(self, clip):
        limit = time.monotonic() + 1
        while clip.transfers and time.monotonic() < limit:
            GLib.MainContext.default().iteration(False)
        self.assertFalse(clip.transfers)

    def start(self, manager=wl.MANAGERS[0]):
        clip = self.connection(manager)
        clip.subscribe(self.changed, self.lost)
        self.assertIn(packet(wl.REGISTRY, 0, uint(35) + string(manager) + uint(1, wl.MANAGER)),
                      self.outbound)
        self.offer(clip, 98)
        clip.event(clip.initial, 0, uint(1000))
        self.offer(clip, 99, selection=3)
        self.assertNotIn(99, clip.offers)
        self.changed.assert_not_called()
        return clip

    def test_ext_startup_primary_and_regular_copy(self):
        clip = self.start()
        self.offer(clip)
        self.changed.assert_called_once()
        done = Mock()
        clip.read(bash_inspector.PRIVATE_TARGETS, done)
        self.drain(clip)
        done.assert_called_once_with("ls -la\n")
        self.assertNotIn(98, clip.offers)

    def test_wlr_private_and_non_text_never_requested(self):
        clip = self.start(wl.MANAGERS[1])
        for types in [("text/plain", "x-kde-passwordManagerHint"), ("image/png",)]:
            self.offer(clip, 102, types)
            count = len(self.outbound)
            done = Mock()
            clip.read(bash_inspector.PRIVATE_TARGETS, done)
            done.assert_called_once_with(None)
            self.assertEqual(count, len(self.outbound))

    def test_writes_require_confirmation_and_skip_echo(self):
        clip = self.start()
        done = Mock()
        clip.write("ls -la\n", done)
        done.assert_not_called()
        sync, marker, *_ = clip.pending
        self.offer(clip, 102, ("text/plain", marker))
        clip.event(sync, 0, uint(2))
        done.assert_called_once_with(True)
        self.changed.assert_not_called()
        source, = clip.sources
        r, w = os.pipe()
        with os.fdopen(r, "rb") as reader:
            clip.fds.append(w)
            clip.event(source, 0, string("text/plain"))
            self.drain(clip)
            self.assertEqual(reader.read(), self.content)
        clip.event(source, 1, b"")
        self.assertFalse(clip.sources)

    def test_failed_clear_or_new_copy(self):
        clip = self.start()
        failed, stale = Mock(), Mock()
        clip.write("", failed)
        clip.event(clip.pending[0], 0, uint(1))
        failed.assert_called_once_with(False)
        clip.write("", stale)
        self.offer(clip)
        self.changed.assert_called_once()
        stale.assert_not_called()
        self.assertIsNone(clip.pending)

    def test_unconfirmed_write_expires_without_replaying_a_late_selection(self):
        clip = self.start()
        done, old, current = Mock(), Mock(), Mock()
        with patch.object(GLib, "timeout_add", return_value=42) as timer:
            clip.write("pwd", done)
            sync, marker, *_ = clip.pending
            clip.read(set(), old)
            clip.read(set(), current)
            delay, expire, *args = timer.call_args.args
            self.assertEqual(delay, 2500)
            self.assertFalse(expire(*args))
        self.assertIsNone(clip.pending)
        done.assert_called_once_with(False)
        old.assert_not_called()
        current.assert_called_once_with(None)
        self.offer(clip, 103, ("text/plain", marker))
        clip.event(sync, 0, uint(2))
        self.changed.assert_not_called()
        self.offer(clip, 104)
        self.changed.assert_called_once_with()

    def test_replacement_and_close_revoke_outstanding_confirmations(self):
        clip = self.start(wl.MANAGERS[1])
        stale, waiting = Mock(), Mock()
        with patch.object(GLib, "source_remove", wraps=GLib.source_remove) as remove:
            clip.write("", stale)
            first = clip.pending[3]
            clip.read(set(), waiting)
            self.offer(clip)
            remove.assert_any_call(first)
            clip.write("", stale)
            second = clip.pending[3]
            clip.read(set(), waiting)
            clip.close()
            remove.assert_any_call(second)
        self.assertIsNone(clip.pending)
        stale.assert_not_called()
        waiting.assert_not_called()

    def test_rejected_sends_and_failed_pipe_recover_without_retaining_text(self):
        clip = self.start()
        self.offer(clip)
        with patch.object(clip, "send", side_effect=OSError("unavailable")):
            for _ in range(10):
                done = Mock()
                clip.write("Blue label", done)
                done.assert_called_once_with(False)
                self.assertIsNone(clip.pending)
        self.assertFalse(clip.sources)
        with patch.object(wl.os, "pipe2", side_effect=OSError("unavailable")):
            done = Mock()
            clip.read(set(), done)
            done.assert_called_once_with(None)
        self.assertFalse(clip.transfers)
        recovered = Mock()
        clip.read(set(), recovered)
        self.drain(clip)
        recovered.assert_called_once_with("ls -la\n")

    def test_failed_read_setup_closes_both_pipe_ends(self):
        clip = self.start()
        self.offer(clip)
        done = Mock()
        r, w = os.pipe2(os.O_CLOEXEC)
        with patch.object(os, "pipe2", return_value=(r, w)), \
                patch.object(os, "set_blocking", side_effect=OSError("unavailable")):
            clip.read(set(), done)
        for fd in r, w:
            with self.assertRaises(OSError):
                os.fstat(fd)
        done.assert_called_once_with(None)
        self.assertFalse(clip.transfers)
        self.assertIsNone(clip.reader)

    def test_failed_outgoing_deadline_releases_watch_and_descriptor(self):
        clip = self.start()
        clip.write("pwd", Mock())
        self.offer(clip, 102, ("text/plain", clip.pending[1]))
        source, = clip.sources
        r, w = os.pipe2(os.O_CLOEXEC)
        self.addCleanup(os.close, r)
        clip.fds.append(w)
        with patch.object(GLib, "io_add_watch", return_value=43), \
                patch.object(GLib, "timeout_add", side_effect=GLib.Error("unavailable")), \
                patch.object(GLib, "source_remove") as remove:
            clip.event(source, 0, string("text/plain"))
        remove.assert_called_once_with(43)
        with self.assertRaises(OSError):
            os.fstat(w)
        self.assertFalse(clip.transfers)
        self.assertEqual(os.read(r, 1), b"")
        self.lost.assert_not_called()

    def test_disable_revokes_read_and_closes_pipe(self):
        clip = self.start()
        self.offer(clip)
        done = Mock()
        clip.read(bash_inspector.PRIVATE_TARGETS, done)
        clip.close()
        done.assert_not_called()
        self.assertFalse(clip.transfers)
        self.assertFalse(clip.sources)

    def test_missing_protocol_does_not_subscribe(self):
        clip = self.connection(None)
        self.assertIsNone(clip.manager())
        with self.assertRaises(OSError):
            clip.subscribe(self.changed, self.lost)
        self.assertEqual(len(self.outbound), 2)

    def test_failed_registry_handshake_closes_socket_and_preserves_error(self):
        for method in (self.socket.connect, self.socket.recvmsg):
            with self.subTest(method=method), patch.dict(os.environ, WAYLAND_DISPLAY="/fake/display"), \
                    patch.object(wl.socket, "socket", return_value=self.socket):
                self.socket.reset_mock(side_effect=True)
                self.socket.sendmsg.side_effect = lambda packets, _: len(packets[0])
                method.side_effect = OSError("connection unavailable")
                with self.assertRaisesRegex(OSError, "connection unavailable"):
                    wl.Clipboard()
                self.socket.close.assert_called_once_with()

    def test_disconnect_before_subscribe_allows_foreground_fallback(self):
        clip = self.connection(wl.MANAGERS[1])
        self.socket.sendmsg.side_effect = OSError("seat unavailable")
        import bash_drawer
        with patch.object(bash_drawer, "Drawer") as panel, self.assertRaisesRegex(OSError, "seat unavailable"):
            bash_inspector.create(background=clip, lost=self.lost)
        panel.return_value.destroy.assert_called_once_with()
        self.socket.close.assert_called_once_with()
        self.assertIsNone(clip.watch)
        self.lost.assert_not_called()


class ExtensionUpgrade(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        home = Path(folder.name)
        self.target = home / ".local/share/gnome-shell/extensions" / bash_gnome.UUID
        self.js = self.target / "extension.js"
        self.meta = self.target / "metadata.json"
        for change in (
            patch.dict(os.environ, HOME=str(home)),
            patch.object(bash_gnome, "directory", return_value=self.target),
            patch.object(bash_gnome, "shell_version", return_value=46),
        ):
            change.start()
            self.addCleanup(change.stop)

    def legacy(self, preview=True, version=3):
        self.target.mkdir(parents=True, mode=0o700)
        home = self.target.parents[4]
        for parent in (home, *self.target.parents[:4], self.target):
            parent.chmod(0o700)
        self.js.write_text(f"const PREVIEW = {json.dumps(preview)};\n// old script\n")
        self.meta.write_text(json.dumps(dict(uuid=bash_gnome.UUID, version=version, name="HearthAV Bash inspector")))
        self.js.chmod(0o600)
        self.meta.chmod(0o600)

    def test_update_in_place_and_repeat_without_changing_enablement(self):
        self.legacy()
        with patch.object(bash_gnome, "_enable") as enable:
            note, warning = bash_gnome.refresh(preview=True)
            self.assertFalse(warning)
            self.assertIn("updated", note)
            self.assertIn("Sign out", note)
            self.assertIn("export default class", self.js.read_text())
            self.assertIn("const PREVIEW = true;", self.js.read_text())
            meta = json.loads(self.meta.read_text())
            self.assertEqual(meta["version"], bash_gnome.VERSION)
            self.assertEqual(meta["shell-version"], ["45", "46", "47", "48", "49"])
            before = self.js.stat().st_ino
            self.assertIn("current", bash_gnome.refresh(preview=True)[0])
            self.assertEqual(self.js.stat().st_ino, before)
            enable.assert_not_called()
        with patch.object(bash_gnome, "shell_version", return_value=42), \
             patch.object(bash_gnome, "_enable", return_value=False):
            note, warning = bash_gnome.refresh(preview=True, enable=True)
            self.assertTrue(warning)
            self.assertIn("GNOME Extensions", note)
            self.assertIn("function init()", self.js.read_text())
            self.assertEqual(json.loads(self.meta.read_text())["shell-version"], ["42"])

    def test_missing_extension_is_left_alone_unless_requested(self):
        with patch.object(subprocess, "run") as run, patch.object(bash_gnome, "_enable", return_value=True) as enable:
            self.assertEqual(bash_gnome.refresh(preview=True), ("", False))
            run.assert_not_called()
            enable.assert_not_called()
            run.return_value.returncode = 0
            self.assertIn("installed", bash_gnome.refresh(preview=True, enable=True, add=True)[0])
            enable.assert_called_once_with()
            self.assertEqual(run.call_args.args[0][:2], ["/usr/bin/gnome-extensions", "install"])

    def test_reject_foreign_newer_linked_and_unexpected_files(self):
        self.legacy(preview=False)
        managed = self.js.read_bytes()
        with self.assertRaises(ValueError):
            bash_gnome.refresh(preview=True)
        self.assertEqual(self.js.read_bytes(), managed)
        self.js.write_text("const PREVIEW = true;\n")
        old = json.loads(self.meta.read_text())
        for edits in (dict(version=bash_gnome.VERSION + 1), dict(uuid="foreign"), dict(version=True)):
            self.meta.write_text(json.dumps(old | edits))
            with self.assertRaises(ValueError):
                bash_gnome.refresh(preview=True)
        self.meta.write_text(json.dumps(old))
        linked = self.target.parent / "linked"
        self.js.rename(linked)
        self.js.symlink_to(linked)
        with self.assertRaises((ValueError, OSError)):
            bash_gnome.refresh(preview=True)
        self.assertTrue(self.js.is_symlink())
        self.js.unlink()
        linked.rename(self.js)
        (self.target / "other").touch()
        with self.assertRaises(ValueError):
            bash_gnome.refresh(preview=True)
        self.assertEqual(self.js.read_text(), "const PREVIEW = true;\n")

    def test_partial_failure_restores_the_old_script(self):
        self.legacy()
        before = self.js.read_bytes(), self.meta.read_bytes()
        replace = os.replace

        def publish(src, dst):
            if dst == self.meta:
                raise OSError("no space")
            replace(src, dst)

        with patch.object(os, "replace", side_effect=publish), self.assertRaises(OSError):
            bash_gnome.refresh(preview=True)
        self.assertEqual((self.js.read_bytes(), self.meta.read_bytes()), before)
        self.assertEqual(list(self.target.parent.iterdir()), [self.target])

    def test_enable_only_our_uuid_and_respect_global_settings(self):
        settings = Mock()
        settings.get_boolean.return_value = True
        keys = {"enabled-extensions": ["kept"], "disabled-extensions": ["off", bash_gnome.UUID]}
        settings.get_strv.side_effect = keys.__getitem__
        settings.set_strv.side_effect = lambda key, values: keys.update({key: values}) or True
        with patch.object(bash_gnome, "Gio") as gio:
            gio.Settings.new_full.return_value = settings
            self.assertFalse(bash_gnome._enable())
            settings.set_strv.assert_not_called()
            settings.get_boolean.return_value = False
            self.assertTrue(bash_gnome._enable())
            self.assertTrue(bash_gnome._enable())
        self.assertEqual(settings.set_strv.call_count, 2)
        self.assertEqual(keys, {"enabled-extensions": ["kept", bash_gnome.UUID], "disabled-extensions": ["off"]})


class Gnome(unittest.TestCase):
    def bridge(self):
        clip = bash_gnome.Clipboard.__new__(bash_gnome.Clipboard)
        clip.serial, clip.sending = 1, False
        clip.pending = clip.queued = clip.value = clip.bus = None
        clip.changed, clip.lost, clip.input, clip.output = Mock(), Mock(), Mock(), Mock()
        clip.cancel = bash_gnome.Gio.Cancellable()
        self.addCleanup(clip.close)
        return clip

    def test_gnome_and_inspector_agree_on_private_formats_and_paste_limit(self):
        clip = self.bridge()
        private = {"x-kde-passwordmanagerhint", "application/x-kde-passwordmanagerhint",
                   "x-gnome-privacy-scope", "application/x-keepassxc", "application/x-copyq-ignore"}
        self.assertEqual(bash_inspector.PRIVATE_TARGETS, private)
        with patch.object(clip, "receive"), patch.object(clip, "send") as send:
            clip.subscribe(Mock(), Mock())
        send.assert_called_once_with(["ready", sorted(private), bash_inspector.MAX_PASTE_BYTES])

    def test_serializes_output_and_only_sends_current_decision(self):
        clip = self.bridge()
        clip.write("", Mock())
        for serial in (2, 3):
            clip.event(serial, "Blue label")
            clip.write("", Mock())
        clip.output.write_all_async.assert_called_once()
        clip.sent(clip.output, None)
        self.assertEqual(clip.output.write_all_async.call_count, 2)
        data = clip.output.write_all_async.call_args.args[0]
        self.assertEqual(json.loads(data), ["write", 3, ""])
        clip.event(4, "Green label")
        clip.write("", Mock())
        clip.close()
        clip.sent(clip.output, None)
        self.assertEqual(clip.output.write_all_async.call_count, 2)

    @patch.object(GLib, "timeout_add", return_value=42)
    def test_expired_confirmation_releases_only_latest_read_and_skips_late_echo(self, timer):
        clip = self.bridge()
        done, old, current = Mock(), Mock(), Mock()
        clip.write("pwd", done)
        clip.read(set(), old)
        clip.read(set(), current)
        delay, expire = timer.call_args.args
        self.assertEqual(delay, 2500)
        self.assertFalse(expire())
        done.assert_called_once_with(False)
        old.assert_not_called()
        current.assert_called_once_with(None)
        self.assertIsNone(clip.pending)
        clip.event(2, "pwd", True)
        clip.changed.assert_not_called()
        self.assertIsNone(clip.value)
        clip.event(3, "Blue label")
        clip.changed.assert_called_once_with()

    def test_cancelled_or_disconnected_bridge_cannot_resume(self):
        clip = self.bridge()
        clip.write("", Mock())
        clip.input.read_line_finish_utf8.return_value = (None, 0)
        clip.received(clip.input, None)
        self.assertIsNone(clip.pending)
        self.assertTrue(clip.cancel.is_cancelled())
        clip.input.read_line_finish_utf8.return_value = ('[2, "Blue label"]', 17)
        clip.received(clip.input, None)
        clip.changed.assert_not_called()
        clip.lost.assert_called_once_with()
        clip.input.read_line_async.assert_not_called()

    def test_failed_output_cancels_confirmation(self):
        clip = self.bridge()
        clip.output.write_all_async.side_effect = GLib.Error("unavailable")
        clip.write("", Mock())
        self.assertTrue(clip.cancel.is_cancelled())
        self.assertIsNone(clip.pending)
        clip.lost.assert_called_once_with()


    @patch.object(bash_gnome, "HERE", Path("/usr/lib/hearthav"))
    @patch.object(bash_gnome, "bundle")
    @patch.object(bash_gnome.subprocess, "run")
    @patch.object(bash_gnome.subprocess, "check_output")
    def test_setup_reports_missing_components_and_unrecognized_version(self, version, run, bundle):
        for failure in (FileNotFoundError(), subprocess.TimeoutExpired("version", 5)):
            version.side_effect = failure
            with self.assertRaisesRegex(ValueError, "GNOME Shell"):
                bash_gnome.install()
        version.side_effect = None
        version.return_value = "GNOME Shell unknown"
        with self.assertRaisesRegex(ValueError, "GNOME Shell version"):
            bash_gnome.install()
        bundle.assert_not_called()
        run.assert_not_called()
        version.return_value = "GNOME Shell 46.3"
        run.side_effect = FileNotFoundError()
        with self.assertRaisesRegex(ValueError, "gnome-extensions"):
            bash_gnome.install()
        self.assertEqual(bundle.call_args.args[1:], (46, False))

    def test_console_reuses_log_for_opt_out_check(self):
        import preferences_store
        controller, stopped, log = Mock(), Mock(), Mock()
        with patch("gi.repository.Gio.File.new_for_path"), \
                patch.object(preferences_store, "read", return_value={"bash_inspector": False}) as read, \
                patch("bash_inspector.threading.Thread", side_effect=lambda target, **kw: Mock(start=target)), \
                patch.object(GLib, "idle_add", side_effect=lambda fn, value: fn(value)):
            bash_inspector.watch_consent(controller, stopped, log)
        read.assert_called_once_with(log)
        controller.disable.assert_called_once()
        stopped.assert_called_once()

    def test_unavailable_consent_monitor_or_thread_stops_listener(self):
        for missing_monitor in (True, False):
            with self.subTest(monitor=missing_monitor), patch("gi.repository.Gio.File.new_for_path") as file, \
                    patch("bash_inspector.threading.Thread") as thread, patch.object(GLib, "idle_add") as idle:
                clip, panel, stopped = Mock(), Mock(), Mock()
                watcher = bash_inspector.Inspector(clip, panel, Mock(), owner=Mock())
                watcher.enable()
                if missing_monitor:
                    file.return_value.monitor_file.side_effect = GLib.Error("unavailable")
                else:
                    thread.return_value.start.side_effect = RuntimeError("capacity")
                bash_inspector.watch_consent(watcher, stopped)
                self.assertEqual(idle.call_args.kwargs["priority"], GLib.PRIORITY_HIGH)
                stop, *args = idle.call_args.args
                self.assertFalse(stop(*args))
                stopped.assert_called_once_with()
                clip.disconnect.assert_called_once_with(clip.connect.return_value)
                self.assertIsNone(watcher.monitor)
                if not missing_monitor:
                    monitor = file.return_value.monitor_file.return_value
                    monitor.cancel.assert_called_once_with()
                    monitor.connect.call_args.args[1]()  # delayed event after shutdown
                    thread.assert_called_once()

    def test_bundle_pins_shell_version_and_install_location(self):
        for version, preview, expected in [
            (42, True, ["42"]),
            (45, False, ["45", "46", "47", "48", "49"]),
            (49, True, ["45", "46", "47", "48", "49"]),
            (51, True, ["45", "46", "47", "48", "49", "51"]),
        ]:
            data = io.BytesIO()
            bash_gnome.bundle(data, version, preview)
            with zipfile.ZipFile(data) as bundle:
                metadata = json.loads(bundle.read("metadata.json"))
                script = bundle.read("extension.js").decode()
            self.assertEqual(metadata["shell-version"], expected)
            self.assertEqual(metadata["version"], 4)
            self.assertEqual("export default" in script, version >= 45)
            self.assertEqual("imports.gi" in script, version < 45)
            self.assertEqual("const PREVIEW = true;" in script, preview)

    @patch.object(bash_inspector, "wayland", return_value=True)
    @patch.object(bash_gnome, "installed", return_value=True)
    def test_installed_extension_is_distinct_from_connected_helper(self, installed, wayland):
        import desktop
        window = Mock(gnome_active=False, gnome_setup=True, data_control=False)
        status = desktop.Window.inspector_info(window)
        self.assertNotIn("are active", status)
        self.assertIn("reinstall", status)
        self.assertIn("Ctrl+K", status)
        window.gnome_active = True
        self.assertIn("are active", desktop.Window.inspector_info(window))
        installed.assert_called_once()

    @unittest.skipUnless(shutil.which("gjs"), "Requires the GNOME JavaScript interpreter")
    def test_extension_requires_positive_wayland_session(self):
        # Run the bundled entry point without GNOME, a display, or a real
        # settings file. No selection object or helper launcher is provided.
        data = io.BytesIO()
        bash_gnome.bundle(data, 51, True)
        with zipfile.ZipFile(data) as bundle:
            script = bundle.read("extension.js").decode()
        body = "\n".join(line for line in script.splitlines() if not line.startswith("import "))
        fixture = """
            class Extension {}
            let session, started, watched;
            const GLib = {
                get_home_dir: () => '/empty',
                getenv: name => name === 'XDG_SESSION_TYPE' ? session : null,
            };
            const Gio = {
                File: {new_for_path: () => ({monitor_file: () => {
                    watched++;
                    return {connect() {}, cancel() {}};
                }})},
                FileMonitorFlags: {NONE: 0},
            };
            const St = {ClipboardType: {CLIPBOARD: 1}};
            const Meta = {SelectionType: {SELECTION_CLIPBOARD: 1},
                          WindowType: {NORMAL: 0, UTILITY: 1, TOOLTIP: 2}};
        """
        cases = """
            const placement = new InspectorExtension();
            placement._child = {get_identifier: () => '23'};
            placement._place({
                get_pid: () => 23, get_window_type: () => Meta.WindowType.TOOLTIP,
                make_above() {throw new Error('Tooltip treated as a drawer');},
            });
            let placed = 0;
            placement._place({
                get_pid: () => 23, get_window_type: () => Meta.WindowType.NORMAL, make_above() {}, connect() {},
                get_work_area_current_monitor: () => ({x: -1600, y: 32, width: 1600, height: 868}),
                get_frame_rect: () => ({width: 418, height: 300}),
                move_resize_frame: (user, x, y, w, h) => {
                    placed++;
                    if (x !== -418 || y !== 32 || w !== 418 || h !== 868)
                        throw new Error('Drawer does not span the monitor work area');
                },
            });
            if (placed !== 1)
                throw new Error('Drawer was not positioned');
            for (const support of [true, false, null]) {
                if (support === null)
                    delete Meta.is_wayland_compositor;
                else
                    Meta.is_wayland_compositor = () => support;
                for (session of ['wayland', 'x11', null, '']) {
                    started = watched = 0;
                    const bridge = new InspectorExtension();
                    bridge._start = () => started++;
                    bridge.enable();
                    const expected = Number(support === null ? session === 'wayland' : support);
                    if (started !== expected || watched !== expected)
                        throw new Error('Incorrect session selection');
                    bridge.disable();
                }
            }
        """
        with tempfile.TemporaryDirectory() as home:
            result = subprocess.run([shutil.which("gjs"), "-c",
                                     fixture + body.replace("export default ", "") + cases],
                                    env={"HOME": home}, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_only_latest_owner_can_authorize_write(self):
        with patch.object(bash_gnome.Clipboard, "__init__", return_value=None):
            clip = bash_gnome.Clipboard()
        clip.serial, clip.pending = 0, None
        clip.changed, clip.send = Mock(), Mock()
        clip.event(2, "ls -la")
        self.assertIsNone(clip.value)
        done = Mock()
        clip.write("", done)
        clip.send.assert_called_once_with(["write", 2, ""])
        clip.event(3, "another copy")
        clip.event(2, "", True)
        done.assert_not_called()
        self.assertEqual(clip.serial, 3)
        self.assertEqual(clip.changed.call_count, 2)

    def test_close_during_clear_waits_for_ack(self):
        with patch.object(bash_gnome.Clipboard, "__init__", return_value=None):
            clip = bash_gnome.Clipboard()
        clip.serial, clip.pending = 2, None
        clip.changed, clip.send = Mock(), Mock()
        done, read = Mock(), Mock()
        clip.write("", done)
        clip.read(set(), read)
        read.assert_not_called()
        clip.event(3, "", True)
        done.assert_called_once_with(True)
        read.assert_called_once_with("")
        clip.changed.assert_not_called()


if __name__ == "__main__":
    unittest.main()
