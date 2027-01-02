# SPDX-License-Identifier: GPL-2.0-only
"""Unprivileged Rescue tests. All partitions, mounts and firmware variables are fixtures."""
from contextlib import ExitStack
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import offline_report as reports
from boot_rescue.offline_boot import host, premount

with patch.dict(sys.modules, premount=premount):
    from boot_rescue.rescue import controller as live

REQUEST = "1"*32
PART = "b181271c-57ed-4f81-93c1-fca40d655868"
CERT = "a"*64
DATA = dict(format=reports.FORMAT, origin="rescue", request=REQUEST, status="cancelled",
            device="/dev/vda2", started_utc="", finished_utc="", message="Stopped by request.")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Entry(unittest.TestCase):
    def test_account_scoped_recognition_does_not_trust_target_homes(self):
        account = SimpleNamespace(pw_dir="/home/qa", pw_uid=1000, pw_gid=1001)
        with tempfile.TemporaryDirectory() as root, patch.object(host, "EFI", Path(root)), \
                patch.object(host.pwd, "getpwuid", return_value=account), \
                patch.object(subprocess, "check_output", side_effect=["/dev/vda1", PART]):
            (Path(root)/"SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c").write_bytes(bytes(5))
            config = host.rescue_entry(REQUEST, CERT, 1000).decode()
        self.assertNotIn("/home/qa", config)
        pin = config.split("hearthav.account=")[1].split()[0]
        session = live.Session(Mock(), (REQUEST, PART, CERT), pin)
        index = {"desktop": {"scanner.py": [CERT, ["expected"]]}, "runtime": {}}
        walk = live.RescueWalk([Mock()], session, {}, index)
        key = "root/home/qa/.local/share/hearthav-desktop/scanner.py"
        st = SimpleNamespace(st_uid=1000, st_gid=1001, st_mode=0o100644, st_nlink=1)
        signals = [("review", "expected")]
        with patch.object(os, "listxattr", return_value=[]):
            self.assertEqual(walk.recognized(5, key, st, CERT, signals), "sources")
            for change in (dict(st_uid=0), dict(st_gid=1000), dict(st_mode=0o100755), dict(st_nlink=2)):
                other = SimpleNamespace(**(vars(st) | change))
                self.assertIsNone(walk.recognized(5, key, other, CERT, signals))
            self.assertIsNone(walk.recognized(5, key.replace("/qa/", "/other/"), st, CERT, signals))
            self.assertIsNone(walk.recognized(5, key, st, "c"*64, signals))
            for kind in ("match", "error", "limit", "review"):
                self.assertIsNone(walk.recognized(5, key, st, CERT, signals + [(kind, "extra")]))
            session.destination = ("b"*32, PART, CERT)
            self.assertIsNone(walk.recognized(5, key, st, CERT, signals))
            session.destination = None
            self.assertIsNone(walk.recognized(5, key, st, CERT, signals))

    def test_core_requires_exact_program_mode_identity_and_complete_result(self):
        index = {"desktop": {}, "runtime": {}, "core": {"hearthd": [CERT, ["expected"]]}}
        walk = live.RescueWalk([Mock()], live.Session(Mock(), None), {}, index)
        st = SimpleNamespace(st_uid=0, st_gid=0, st_mode=0o100755, st_nlink=1)
        signals = [("review", "expected")]
        key = "root/usr/lib/hearthav-core/hearthd"
        with patch.object(os, "listxattr", return_value=[]) as attrs:
            self.assertEqual(walk.recognized(5, key, st, CERT, signals), "sources")
            for mode in (0o100644, 0o100775, 0o104755):
                other = SimpleNamespace(**(vars(st) | dict(st_mode=mode)))
                self.assertIsNone(walk.recognized(5, key, other, CERT, signals))
            self.assertIsNone(walk.recognized(5, key, st, CERT, signals + [("match", "test")]))
            self.assertIsNone(walk.recognized(5, key, st, CERT, signals + [("limit", "partial")]))
            self.assertIsNone(walk.recognized(5, key, st, "c"*64, signals))
            attrs.return_value = ["security.capability"]
            self.assertIsNone(walk.recognized(5, key, st, CERT, signals))

    def test_standalone_or_exactly_one_handoff(self):
        self.assertIsNone(live.boot(["boot=live", "quiet"]))
        args = ["hearthav.rescue="+REQUEST, "hearthav.esp="+PART, "hearthav.cert="+CERT]
        self.assertEqual(live.boot(args), (REQUEST, PART, CERT))
        for bad in (args[1:], args[:2], args+args[:1], args[:2]+["hearthav.cert=../file"],
                    ["hearthav.rescue="+REQUEST+"1", *args[1:]]):
            with self.assertRaises(ValueError):
                live.boot(bad)
        with self.assertRaises(ValueError):
            host.slot("../other")

    def test_desktop_arguments_match_broker(self):
        with tempfile.TemporaryDirectory() as root, patch.object(host, "EFI", Path(root)), \
                patch.object(subprocess, "check_output", side_effect=["/dev/vda1\n", PART+"\n"]):
            secure = Path(root)/"SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
            secure.write_bytes(bytes(4)+b"\1")
            with self.assertRaisesRegex(ValueError, "Secure Boot"):
                host.rescue_entry(REQUEST, CERT)
            secure.write_bytes(bytes(5))
            config = host.rescue_entry(REQUEST, CERT).decode()
            self.assertIn("linux /EFI/hearthav-rescue.efi\n", config)
            self.assertIn("initrd /EFI/hearthav-offline.img\n", config)
            options = config.split("options ", 1)[1].split()
            self.assertIn("boot=live", options)
            self.assertIn("nonetworking", options)
            self.assertIn("nopersistence", options)
            self.assertEqual(live.boot(options), (REQUEST, PART, CERT))

    def test_unique_return_device_only(self):
        with patch.object(live, "partitions", return_value=["/dev/vda1", "/dev/vdb1"]), \
                patch.object(live, "probe", return_value=PART), patch.object(live.scan, "run") as run:
            with self.assertRaisesRegex(ValueError, "uniquely"):
                live.deliver((REQUEST, PART, CERT), json.dumps(DATA).encode())
            run.assert_not_called()

    def test_inventory_disallows_loop_and_unsupported_filesystems(self):
        self.assertTrue(all("loop" not in p and p.startswith("/dev/") for p in live.partitions()))
        with patch.object(live, "partitions", return_value=["/dev/vda1", "/dev/vda2"]), \
                patch.object(live.scan, "source", side_effect=[(1,2,3), ValueError("busy")]), \
                patch.object(live, "probe", return_value="vfat"):
            self.assertFalse(live.devices())

    def test_never_dispatch_unknown_drive_or_invalid_lv(self):
        session = live.Session(Mock(), None)
        session.inputs = {"/dev/vda2": ((1,2,3), "crypto_LUKS", 10)}
        for args in (("/dev/vda3", "data/root"), ("/dev/vda2", "--system"), ("/dev/vda2", "foo/../bar")):
            with self.assertRaisesRegex(ValueError, "selection"):
                session.scan(*args)

    def test_failed_or_stopped_is_not_complete(self):
        session = live.Session(SimpleNamespace(stdin=io.BytesIO()), (REQUEST, PART, CERT))
        session.inputs = {"/dev/vda2": ((1,2,3), "crypto_LUKS", 10)}
        for reason, status in (("Cancelled", "cancelled"), ("Missing device", "failed")):
            with patch.object(session, "inspect", side_effect=ValueError(reason)):
                session.scan("/dev/vda2", "data/root")
            doc = reports.decode(session.doc, REQUEST)
            self.assertEqual(doc["status"], status)
            self.assertEqual(doc["origin"], "rescue")
            self.assertNotIn("submitted", doc)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL 3 needed")
class Handoff(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.esp = self.root/"efi"
        (self.esp/"EFI").mkdir(parents=True)
        self.key = self.root/"private"
        stack.enter_context(patch.multiple(host, KEY=self.key, ESP=self.esp, digest=digest, check_esp=Mock()))
        self.slot = host.slot(REQUEST)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=test",
                        "-keyout", self.key, "-out", self.slot], stderr=subprocess.DEVNULL, check=True)
        self.slot.chmod(0o600)
        self.data = dict(request=REQUEST, cert=digest(self.slot), key=digest(self.key), rescue=True)
        self.destination = (REQUEST, PART, self.data["cert"])
        # Stand in for a FAT mount without any privileges. Exercise the actual
        # sealing, request validation and desktop decryption code.
        real_read = reports.read
        real_esp_read = host.read_esp_slot
        stack.enter_context(patch.object(reports, "read", lambda p, size, uid: real_read(p, size, os.getuid())))
        stack.enter_context(patch.object(
            host, "read_esp_slot", lambda p, limit=host.MAX_SEALED, owner=0: real_esp_read(p, limit, os.getuid())))
        stack.enter_context(patch.object(live, "partitions", return_value=["/dev/vda1"]))
        stack.enter_context(patch.object(live, "probe", side_effect=lambda _, field="": PART if field else "vfat"))
        stack.enter_context(patch.object(live.scan, "source", return_value=(self.esp.stat().st_dev,)))
        stack.enter_context(patch.object(live.scan, "tool", return_value="/usr/bin/openssl"))
        stack.enter_context(patch.object(live.scan, "unmount"))
        self.mount = stack.enter_context(patch.object(live.scan, "run"))
        folder = stack.enter_context(patch.object(live.tempfile, "TemporaryDirectory"))
        folder.return_value.__enter__.return_value = self.esp

    def test_receipt_private_while_crossing_esp(self):
        with self.assertRaises(FileNotFoundError):
            host.rescue_result(self.data)
        raw = json.dumps(DATA).encode()
        live.deliver(self.destination, raw)
        self.assertNotIn(b"Stopped by request.", self.slot.read_bytes())
        self.assertEqual(host.rescue_result(self.data), raw)
        self.assertEqual(self.data["sealed"], digest(self.slot))
        with self.assertRaisesRegex(ValueError, "slot changed"):
            live.deliver(self.destination, raw)

    def test_umask_0022_esp_cms_report_succeeds_while_writable_and_symlinks_fail_closed(self):
        raw = json.dumps(DATA).encode()
        live.deliver(self.destination, raw)
        for allowed_mode in (0o644, 0o755, 0o600):
            with self.subTest(mode=oct(allowed_mode)):
                self.slot.chmod(allowed_mode)
                self.assertEqual(host.rescue_result(self.data), raw)
        for unsafe_mode in (0o666, 0o664, 0o620, 0o777):
            with self.subTest(unsafe_mode=oct(unsafe_mode)):
                self.slot.chmod(unsafe_mode)
                with self.assertRaises(ValueError):
                    host.rescue_result(self.data)
        self.slot.chmod(0o644)
        real_copy = self.root / "real.cms"
        real_copy.write_bytes(self.slot.read_bytes())
        self.slot.unlink()
        self.slot.symlink_to(real_copy)
        with self.assertRaises(OSError):
            host.rescue_result(self.data)

    def test_unmounted_esp_in_collect_retries_without_destroying_latest_report(self):
        receipt = dict(self.data, boot="initial", uid=1000)
        with patch.object(host, "directory"), patch.object(host, "BOOT_ID") as boot, \
                patch.object(host, "store") as store, patch.object(host, "cleanup") as cleanup, \
                patch.object(host, "check_esp", side_effect=host.EspNotMountedError("not mounted")):
            boot.read_text.return_value = "next"
            with self.assertRaises(host.EspNotMountedError):
                host.collect(receipt)
            store.assert_not_called()
            cleanup.assert_not_called()

    def test_reject_changed_slot_before_remount(self):
        self.slot.write_bytes(b"foreign")
        with self.assertRaisesRegex(ValueError, "slot changed"):
            live.deliver(self.destination, json.dumps(DATA).encode())
        self.assertEqual(self.slot.read_bytes(), b"foreign")
        self.assertEqual(self.mount.call_count, 1)
        self.assertIn("ro,", self.mount.call_args.args[6])

    def test_reject_different_request_and_malformed_cms(self):
        with self.assertRaises(ValueError):
            live.deliver(self.destination, json.dumps(dict(DATA, request="0"*32)).encode())
        self.mount.assert_not_called()
        self.slot.write_bytes(b"incomplete")
        with self.assertRaises(subprocess.CalledProcessError):
            host.rescue_result(self.data)

    def test_deliver_flushes_dir_remounts_ro_and_syncs_before_reboot(self):
        raw = json.dumps(DATA).encode()
        events = []
        self.mount.side_effect = lambda *args: events.append(("mount", args))
        with patch.object(live, "_fsync_dir", side_effect=lambda p: events.append(("fsync_dir", p))), \
                patch.object(live.scan, "unmount", side_effect=lambda p: events.append(("unmount", p))), \
                patch.object(live.os, "sync", side_effect=lambda: events.append(("sync", None))):
            live.deliver(self.destination, raw)
        # Expect: ro mount -> remount,rw -> fsync EFI dir -> remount,ro -> unmount -> os.sync()
        kinds = [k for k, _ in events]
        self.assertEqual(kinds, ["mount", "mount", "fsync_dir", "mount", "unmount", "sync"])
        self.assertIn("ro,", events[0][1][6])
        self.assertIn("remount,rw,", events[1][1][4])
        self.assertEqual(events[2][1], self.slot.parent)
        self.assertIn("remount,ro,", events[3][1][4])

        # Verify reboot/poweroff calls os.sync() before systemctl --no-block.
        for action in ("reboot", "poweroff"):
            with self.subTest(action=action):
                order = []
                ui = SimpleNamespace(
                    stdin=io.BytesIO(),
                    stdout=io.BytesIO(f"{action}\n".encode("ascii")),
                )
                session = live.Session(ui, self.destination)
                with patch.object(session, "refresh"), \
                        patch.object(live.os, "sync", side_effect=lambda: order.append("sync")), \
                        patch.object(live.scan, "tool", return_value="/usr/bin/systemctl"), \
                        patch.object(live.subprocess, "run",
                                     side_effect=lambda argv, **kw: order.append(("run", argv))):
                    session.run()
                self.assertEqual(order, ["sync", ("run", ["/usr/bin/systemctl", "--no-block", action])])

    def test_stopped_midway_rescue_save_and_host_collect_end_to_end(self):
        # Reproduce steps 1-4: Rescue scan -> stop midway with partial counts -> save report ->
        # host.collect() on next boot -> verify latest.json decodes and temporary ESP files clean up.
        state = self.root / "state"
        user_dir = state / "1000"
        user_dir.mkdir(parents=True)
        (self.esp / "loader/entries").mkdir(parents=True)
        conf = self.esp / "loader/entries" / host.ENTRY
        image = self.esp / "EFI/hearthav-offline.img"
        kernel = self.esp / "EFI/hearthav-rescue.efi"
        for f, payload in ((conf, b"entry\n"), (image, b"initrd\n"), (kernel, b"vmlinuz\n")):
            f.write_bytes(payload)
            f.chmod(0o600)
        pending = state / "pending.json"
        ready = user_dir / "ready.json"
        ready.write_text('{"request":"' + REQUEST + '","rescue":true}')
        receipt = dict(
            uid=1000, request=REQUEST, boot="boot-1", created=1, rescue=True,
            config=digest(conf), image=digest(image), kernel=digest(kernel),
            key=digest(self.key), cert=digest(self.slot),
        )
        pending.write_text(json.dumps(receipt))

        # Build a partial cancelled scan report via Session.scan() when stopped midway.
        scan_root = self.root / "target"
        scan_root.mkdir()
        (scan_root / "a.txt").write_bytes(b"inert-a")
        (scan_root / "b.txt").write_bytes(b"inert-b")
        (self.root / "reference.json").write_text("{}")
        (self.root / "sources.json").write_text('{"desktop":{},"runtime":{}}')
        info = dict(engine="1.4.2", signatures=100, database=5, landlock=3, db_time=2_000_000_000)

        ui = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(b"save\nreboot\n"))
        session = live.Session(ui, self.destination)
        session.inputs = {"/dev/nvme0n1p3": ((1, 2, 3), "ext4", 100)}

        def open_target(scope, *_):
            fd = os.open(scan_root, live.scan.DIR)
            scope.callback(os.close, fd)
            return fd

        def submit_and_stop(walk, fd, key, st):
            walk.complete(fd, key, st, "", [("review", "Synthetic partial review")])
            live.scan.cancel()

        with patch.object(live, "HERE", self.root), patch.object(live, "probe", return_value="ext4"), \
                patch.object(live.scan, "CANCELLED", False), \
                patch.object(live.scan.time, "time", return_value=2_000_000_000), \
                patch.object(live.scan, "source", return_value=(1, 2, 3)), \
                patch.object(live.scan, "isolated_lvm", return_value="autoactivation_disabled"), \
                patch.object(live.scan, "new_mapping", return_value=("mapped", 2)), \
                patch.object(live.scan, "scan_folder", return_value=self.root), \
                patch.object(live.scan, "mount", side_effect=open_target), \
                patch.object(premount, "worker_count", return_value=1), \
                patch.object(premount, "start_workers", return_value=(info, [Mock()])), \
                patch.object(premount.OfflineWalk, "submit", new=submit_and_stop):
            session.scan("/dev/nvme0n1p3", "auto")

        self.assertIsNotNone(session.doc)
        partial_doc = reports.decode(session.doc, REQUEST)
        self.assertEqual(partial_doc["status"], "cancelled")
        self.assertIs(partial_doc["partial"], True)
        self.assertIs(partial_doc["incomplete"], True)
        self.assertEqual(partial_doc["submitted"], 1)
        self.assertEqual(partial_doc["reviews"], 1)
        self.assertIn("partial", reports.verdict(partial_doc))

        # Deliver (save report) from Rescue session.
        with patch.object(live.os, "sync"):
            live.deliver(self.destination, session.doc)

        # Next boot on host: host.collect() decrypts report, stores latest.json, cleans up ESP & receipt.
        def fake_store(path, data, uid=0):
            path.write_bytes(data)

        with patch.multiple(host, STATE=state, PENDING=pending, CONF=conf, IMAGE=image, KERNEL=kernel), \
                patch.object(host, "directory"), \
                patch.object(host, "BOOT_ID", SimpleNamespace(read_text=lambda: "boot-2\n")), \
                patch.object(host, "store", side_effect=fake_store):
            host.collect(receipt)

        latest = user_dir / "latest.json"
        self.assertTrue(latest.is_file())
        collected = reports.decode(latest.read_bytes(), REQUEST)
        self.assertEqual(collected["status"], "cancelled")
        self.assertIs(collected["partial"], True)
        self.assertEqual(collected["origin"], "rescue")
        self.assertEqual(collected["submitted"], 1)
        self.assertEqual(collected["reviews"], 1)
        for stale in (conf, image, kernel, self.key, self.slot, pending, ready):
            self.assertFalse(stale.exists(), f"Expected {stale} to be cleaned up")


class RescueRuntimeAndBuild(unittest.TestCase):
    def test_clamav_1_4_lts_does_not_poison_rescue_scan_as_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            root = home / "root"
            root.mkdir()
            (root / "hello.txt").write_bytes(b"inert")
            (home / "reference.json").write_text("{}")
            (home / "sources.json").write_text('{"desktop":{},"runtime":{}}')
            info_14 = dict(engine="1.4.2", signatures=100, database=5, landlock=3, db_time=2_000_000_000)
            session = live.Session(Mock(), None)
            session.inputs = {"/dev/vda2": ((1, 2, 3), "ext4", 10)}
            session.send = Mock()
            session.next_update = session.start = 0

            def open_root(scope, *_):
                fd = os.open(root, live.scan.DIR)
                scope.callback(os.close, fd)
                return fd

            def complete(walk, fd, key, st):
                walk.complete(fd, key, st, "", [])

            with patch.object(live, "HERE", home), patch.object(live, "probe", return_value="ext4"), \
                    patch.object(live.scan, "CANCELLED", False), \
                    patch.object(live.scan.time, "time", return_value=2_000_000_000), \
                    patch.object(live.scan, "source", return_value=(1, 2, 3)), \
                    patch.object(live.scan, "isolated_lvm", return_value="autoactivation_disabled"), \
                    patch.object(live.scan, "new_mapping", return_value=("mapped", 2)), \
                    patch.object(live.scan, "scan_folder", return_value=home), \
                    patch.object(live.scan, "mount", side_effect=open_root), \
                    patch.object(premount, "worker_count", return_value=1), \
                    patch.object(premount, "start_workers", return_value=(info_14, [Mock()])), \
                    patch.object(premount.OfflineWalk, "submit", new=complete):
                result = session.inspect("/dev/vda2", "auto")
            self.assertEqual(result["status"], "complete")
            self.assertEqual(result["gaps"], 0)
            self.assertFalse(result["incomplete"])
            self.assertIs(result["scanner"]["nested_review_callback"], False)
            self.assertIn("LTS", result["scanner"]["engine_note"])

    def test_controller_accepts_auto_lv_and_passes_display_name(self):
        session = live.Session(SimpleNamespace(stdin=io.BytesIO()), (REQUEST, PART, CERT))
        session.inputs = {"/dev/nvme0n1p3": ((1, 2, 3), "crypto_LUKS", 100)}
        with patch.object(session, "inspect", side_effect=ValueError("Cancelled")) as inspect_mock:
            session.scan("/dev/nvme0n1p3", "auto")
        inspect_mock.assert_called_once_with("/dev/nvme0n1p3", "auto")

    def load_rescue_app(self, name="app.py"):
        import importlib.util
        app_path = Path(__file__).resolve().parents[2] / "boot_rescue" / "rescue" / name
        spec = importlib.util.spec_from_file_location("rescue_app_fixture", app_path)
        mod = importlib.util.module_from_spec(spec)
        repo = Mock()
        repo.Gtk.Orientation.VERTICAL = 1
        repo.Gtk.Orientation.HORIZONTAL = 0
        with patch.dict(sys.modules, {"gi": Mock(repository=repo), "gi.repository": repo,
                                      "alloy": Mock(), "voices": Mock()}):
            spec.loader.exec_module(mod)
        return mod

    def test_unlock_completion_does_not_wait_for_an_idle_display(self):
        mod = self.load_rescue_app("unlock_ui.py")
        dialog = Mock(busy=False)
        dialog.entry.get_text.return_value = "fixture"
        with patch.object(mod, "unlock_attempt", return_value=0), \
                patch.object(mod.threading, "Thread") as thread:
            mod.UnlockDialog.submit(dialog)
            thread.call_args.kwargs["target"]()
        mod.GLib.idle_add.assert_called_once_with(dialog.done, 0, priority=mod.GLib.PRIORITY_DEFAULT)

    def test_broker_events_do_not_wait_for_an_idle_display(self):
        mod = self.load_rescue_app()
        app = mod.Rescue.__new__(mod.Rescue)
        stream = io.BytesIO(b'{"event":"starting"}\n{"event":"result"}\n')
        with patch.object(sys, "stdin", SimpleNamespace(buffer=stream)):
            app.listen()
        self.assertEqual(mod.GLib.idle_add.call_args_list, [
            call(app.event, {"event": "starting"}, priority=mod.GLib.PRIORITY_DEFAULT),
            call(app.event, {"event": "result"}, priority=mod.GLib.PRIORITY_DEFAULT),
            call(mod.Gtk.main_quit, priority=mod.GLib.PRIORITY_DEFAULT),
        ])

    def test_rescue_app_zero_monitor_and_error_event_handling(self):
        mod = self.load_rescue_app()
        # Verify zero-monitor guard in source and error event behavior on Rescue instance.
        src = Path(mod.__file__).read_text(encoding="utf-8")
        self.assertIn("monitor.get_geometry().width if monitor is not None else 1280", src)
        app = mod.Rescue.__new__(mod.Rescue)
        app.busy = True
        app.saving = True
        app.bar = Mock()
        app.stage = Mock()
        app.note = Mock()
        app.footer = Mock()
        app.saved_text = Mock()
        app.controls = Mock()
        app.event({"event": "error", "message": "Disk unlock was cancelled."})
        self.assertFalse(app.busy)
        self.assertFalse(app.saving)
        app.bar.set_fraction.assert_called_once_with(0.0)
        app.bar.set_text.assert_called_once_with("Stopped")
        app.stage.set_text.assert_called_once_with("Scan could not finish")
        app.note.set_text.assert_called_once_with("Disk unlock was cancelled.")
        app.footer.set_text.assert_called_once_with("Disk unlock was cancelled.")
        app.controls.assert_called_once()

    def test_build_rescue_staging_uses_cache_dir_and_copies_cert_when_present(self):
        import importlib.util
        root = Path(__file__).resolve().parents[2]
        spec = importlib.util.spec_from_file_location("build_rescue_test", root / "packaging/build-rescue.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "cache"
            with patch.dict(os.environ, {"XDG_CACHE_HOME": str(cache)}):
                parent = mod._staging_parent()
            self.assertEqual(parent, cache / "hearthav-rescue-build")
            self.assertTrue(parent.is_dir())
            defs = Path(tmp) / "defs"
            defs.mkdir()
            for stem in ("main", "daily", "bytecode"):
                (defs / f"{stem}.cvd").write_bytes(b"db")
            cert = Path(tmp) / "clamav.crt"
            cert.write_bytes(b"CERT")
            kit = Path(tmp) / "kit"
            kit.mkdir()
            with patch.object(mod, "CLAMAV_CERT", cert):
                mod.stage(kit, defs)
            self.assertEqual((kit / "certs" / "clamav.crt").read_bytes(), b"CERT")

    def test_build_offline_and_build_release_require_rescue_not_barebones(self):
        root = Path(__file__).resolve().parents[2]
        offline_src = (root / "packaging/build-offline.py").read_text(encoding="utf-8")
        depends_lines = [line for line in offline_src.splitlines() if line.startswith("Depends:")]
        self.assertEqual(len(depends_lines), 1)
        self.assertNotIn("initramfs-tools", depends_lines[0])
        self.assertNotIn("dmsetup", depends_lines[0])
        self.assertNotIn("libclamav", depends_lines[0])
        self.assertNotIn("clamav-freshclam", depends_lines[0])
        self.assertIn("openssl", depends_lines[0])
        self.assertIn("pkexec", depends_lines[0])
        release_src = (root.parent / "build-release.sh").read_text(encoding="utf-8")
        self.assertIn("dist-all-in-one/HearthAV-Rescue-amd64.deb", release_src)
        self.assertIn("--rescue \"$rescue_deb\"", release_src)
        self.assertIn("HearthAV-Offline-amd64.deb HearthAV-Rescue-amd64.deb", release_src)
        self.assertIn(":!HearthAV/docs/archive", release_src)
        self.assertNotIn("test_modules", release_src)
        self.assertNotIn("research/", release_src)

    def test_rescue_base_masks_generators_and_storage_daemons_in_proper_directories(self):
        base_sh = (Path(__file__).resolve().parents[2] / "boot_rescue" / "rescue" / "base.sh").read_text(encoding="utf-8")
        # Generators must be masked in /etc/systemd/system-generators/, never /etc/systemd/system/.
        self.assertIn("mkdir -p /etc/systemd/system-generators", base_sh)
        self.assertIn('ln -sf /dev/null "/etc/systemd/system-generators/$gen"', base_sh)
        self.assertIn("systemd-gpt-auto-generator", base_sh)
        self.assertIn("systemd-cryptsetup-generator", base_sh)
        for storage_unit in ("dm-event.socket", "dm-event.service",
                             "lvm2-lvmpolld.socket", "lvm2-lvmpolld.service",
                             "lvm2-monitor.service", "lvm2-pvscan@.service"):
            self.assertIn(storage_unit, base_sh)
        # Ensure systemd-gpt-auto-generator is no longer listed in the /etc/systemd/system/ unit loop.
        unit_loop = base_sh.split("for unit in ", 1)[1].split("done", 1)[0]
        self.assertNotIn("systemd-gpt-auto-generator", unit_loop)
        # Verify shell syntax with /bin/sh -n.
        res = subprocess.run(["/bin/sh", "-n", str(Path(__file__).resolve().parents[2] / "boot_rescue" / "rescue" / "base.sh")],
                             capture_output=True)
        self.assertEqual(res.returncode, 0, res.stderr.decode(errors="replace"))

    def test_automounted_esp_is_triggered_or_retries_without_destroying_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            esp_dir = Path(tmp) / "autofs_esp"
            esp_dir.mkdir()
            # 1. autofs transitions to vfat on directory open -> discover_esp() returns it.
            states = iter(["autofs", "vfat"])
            with patch.object(host, "ESP", host.DEFAULT_ESP), \
                    patch.object(host, "ESP_CANDIDATES", (esp_dir,)), \
                    patch.object(host.subprocess, "check_output", side_effect=OSError("no bootctl")), \
                    patch.object(host.os.path, "ismount", return_value=True), \
                    patch.object(host, "directory"), \
                    patch.object(host, "_esp_fstype", side_effect=lambda _: next(states)):
                self.assertEqual(host.discover_esp(), esp_dir)

            # 2. If ESP stays autofs, check_esp() raises retryable EspNotMountedError (not ValueError),
            # so host.collect() leaves pending.json and latest.json intact.
            receipt = dict(request=REQUEST, cert=CERT, key=CERT, rescue=True, boot="initial", uid=1000)
            with patch.object(host, "ESP", host.DEFAULT_ESP), \
                    patch.object(host, "discover_esp", return_value=esp_dir), \
                    patch.object(host.os.path, "ismount", return_value=True), \
                    patch.object(host, "_esp_fstype", return_value="autofs"), \
                    patch.object(host, "directory"), \
                    patch.object(host, "BOOT_ID", SimpleNamespace(read_text=lambda: "next")), \
                    patch.object(host, "store") as store, \
                    patch.object(host, "cleanup") as cleanup:
                with self.assertRaises(host.EspNotMountedError):
                    host.check_esp()
                with self.assertRaises(host.EspNotMountedError):
                    host.collect(receipt)
                store.assert_not_called()
                cleanup.assert_not_called()

            # 3. Non-FAT mount (e.g. ext4) still fails closed with ValueError.
            with patch.object(host, "ESP", host.DEFAULT_ESP), \
                    patch.object(host, "discover_esp", return_value=esp_dir), \
                    patch.object(host.os.path, "ismount", return_value=True), \
                    patch.object(host, "_esp_fstype", return_value="ext4"):
                with self.assertRaisesRegex(ValueError, "FAT"):
                    host.check_esp()


if __name__ == "__main__":
    unittest.main()
