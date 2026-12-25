# SPDX-License-Identifier: GPL-2.0-only
"""Unprivileged tests. No physical disks, boot settings, system services or sound devices."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch, Mock
import wave

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import offline_report as reports
from boot_rescue.offline_boot import host, premount
import notify
import voices


class Audio(unittest.TestCase):
    def test_recovery_tones_only_follow_confirmed_transitions(self):
        health = dict(healthy=True, checked_at=150, unit_checks_pending=False)
        status = dict(pid=1100, phase="Monitoring", engine="1.5", db_time=140, updated=149, audit={"valid": True})
        cursor = dict(title="Scanner heartbeat missing")
        with patch.object(voices, "play") as play:
            notify.alarms(cursor, health, status, 150)
            notify.alarms(cursor, health, status, 150)
            play.assert_called_once_with("resumed")
            play.reset_mock()
            notify.alarms(dict(title="Check signature updates"), health, status, 150)
            play.assert_called_once_with("updated")
            play.reset_mock()
            notify.alarms(dict(title="Scanner heartbeat missing"),
                          dict(health, unit_checks_pending=True), status, 150)
            play.assert_not_called()

    def test_both_banks_include_every_notification(self):
        digests = set()
        for voice in ("light", "alloy"):
            for key in voices.CUES:
                raw = voices.audio(voice, key)
                with wave.open(io.BytesIO(raw)) as stream:
                    self.assertEqual(stream.getparams()[:3], (2, 2, 22050))
                    self.assertLess(stream.getnframes(), 3 * 22050)
                    self.assertEqual(stream.readframes(1), bytes(4))
                digests.add(hashlib.sha256(raw).digest())
        self.assertEqual(len(digests), 42)
        with self.assertRaises(ValueError):
            voices.audio("light", "../intrusion")

    def test_mute_persists_and_suppresses_player(self):
        with tempfile.TemporaryDirectory() as d, patch.object(voices, "CHOICE", Path(d)/"settings/sound"):
            self.assertEqual(voices.selected(), "light")
            voices.choose("alloy")
            self.assertEqual(voices.selected(), "alloy")
            with self.assertRaises(ValueError):
                voices.choose("unrecognized")
            voices.choose("off")
            with patch.object(subprocess, "Popen") as player:
                voices._emit("intrusion", False, None)
                player.assert_not_called()
            voices.CHOICE.unlink()
            voices.CHOICE.symlink_to("/dev/null")
            self.assertEqual(voices.selected(), "off")

    def test_no_sound_dependency_for_scanning(self):
        with patch.object(voices, "BUNDLE", Path("/missing-audio")), patch.object(voices, "selected", return_value="light"):
            result = Mock()
            voices._emit("match", False, result)
            result.assert_called_once_with(False)
            self.assertIsNone(voices.waveform("light", "match"))

    def test_setup_plays_the_reviewed_full_orbit_with_room_for_device_startup(self):
        with patch.object(voices, "selected", return_value="light"), patch.object(os, "access", return_value=True), \
                patch.object(subprocess, "Popen") as spawn:
            spawn.return_value.returncode = 0
            voices._emit("install-ready", None, None)
            spawn.assert_called_once()
            play = spawn.return_value.communicate
            play.assert_called_once()
            raw, = play.call_args.args
            self.assertEqual(hashlib.sha256(raw).hexdigest(),
                             "5c1f6ddd73c7e558901bf59f3754d41afd1f370274ef922efc3e4899be02d8d7")
            with wave.open(io.BytesIO(raw)) as stream:
                self.assertEqual(stream.getparams()[:4], (2, 2, 22050, 128552))
            self.assertGreaterEqual(play.call_args.kwargs["timeout"], 8)
        self.assertNotIn("install-ready", voices.CUES)
        with patch.object(voices.threading, "Thread") as thread:
            voices.play("install-ready", preview=True)
            thread.assert_not_called()
            voices.play("install-ready")
            self.assertFalse(thread.call_args.kwargs["daemon"])
            voices.play("setup-ready")
            self.assertTrue(thread.call_args.kwargs["daemon"])

    def test_install_sound_is_optional_and_never_restarts_after_late_failure(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(voices, "selected", return_value="off") as bank, \
                patch.object(os, "access", return_value=True), patch.object(subprocess, "Popen") as spawn:
            voices._emit("install-ready", None, None)
            bank.return_value = "light"
            with patch.object(voices, "ORBIT", Path(tmp)/"orbit.wav"):
                voices._emit("install-ready", None, None)
                voices.ORBIT.write_bytes(bytes(voices.ORBIT_BYTES))
                voices._emit("install-ready", None, None)
            spawn.assert_not_called()
            spawn.return_value.returncode = 1
            with patch.object(time, "monotonic", side_effect=[2, 7]):
                voices._emit("install-ready", None, None)
            spawn.assert_called_once()

    def test_preview_matches_kit_activation_traces(self):
        # The rendered heights are normalized independently of the stereo peak.
        for bank, seconds, peak, digest in (
            ("light", 1.3676, -16.6, "7cc998f1419ad64f7ee2186f9a635f4739e0819809d7d568594664190bd3fd47"),
            ("alloy", 1.1450, -15.8, "b7278ce45e10361d4468103053e47144d07af11dd6e33cebaf38f3c1a22f134c"),
        ):
            bars, duration, level = voices.waveform(bank, "activate")
            self.assertEqual(len(bars), 240)
            self.assertEqual(hashlib.sha256(bytes(bars)).hexdigest(), digest)
            self.assertEqual(round(duration, 4), seconds)
            self.assertEqual(round(level, 1), peak)
        self.assertIsNone(voices.waveform("off", "activate"))
        with patch.object(voices, "audio", return_value=b"bad"):
            self.assertIsNone(voices.waveform("light", "activate"))

    def test_stopping_a_preview_only_cancels_its_player(self):
        preview = voices.Preview()
        player = Mock()
        with patch.object(voices, "_playing", (1, player, preview)):
            voices.Preview().stop()
            player.terminate.assert_not_called()
            preview.stop()
            player.terminate.assert_called_once()
        with patch.object(voices, "selected", return_value="light"), patch.object(os, "access", return_value=True), \
                patch.object(subprocess, "Popen") as spawn:
            voices._emit("activate", preview, None)
            spawn.assert_not_called()

    def test_real_alert_takes_precedence_over_a_preview(self):
        preview = voices.Preview()
        player = Mock()
        player.poll.return_value = None
        with patch.object(voices, "selected", return_value="light"), patch.object(os, "access", return_value=True), \
                patch.object(subprocess, "Popen") as spawn, patch.object(voices, "_playing", (2, player, None)):
            voices._emit("intrusion", preview, None)
            spawn.assert_not_called()
            player.terminate.assert_not_called()
            voices._playing = (6, player, preview)
            spawn.return_value.returncode = 0
            voices._emit("review", None, None)
            player.terminate.assert_called_once()
            spawn.assert_called_once()
            preview.stop()
            spawn.return_value.terminate.assert_not_called()


def result(**overrides):
    doc = dict.fromkeys(reports.COUNTS, 0)
    doc.update(format=reports.FORMAT, status="complete", request="a"*32, started_utc="2026",
               finished_utc="2026", device="/dev/dm-0", message="", submitted=4, regular=4,
               incomplete=False, first_matches=[], first_reviews=[], first_gaps=[],
               scanner=dict(landlock=3, signatures=100, database=5, db_time=321, engine="1.5"))
    doc.update(overrides)
    return json.dumps(doc).encode()


class Reports(unittest.TestCase):
    def test_mixed_verdict_never_omits_gaps(self):
        item = dict(path="root/a\n\u202e.txt", reason="Example <b>")
        doc = reports.decode(result(matches=1, gaps=1, incomplete=True, first_matches=[item], first_gaps=[item]))
        self.assertIn("Possible threats", reports.verdict(doc))
        self.assertIn("incomplete", reports.verdict(doc))
        self.assertEqual(reports.text(item["path"]), "root/a??.txt")
        for status in ("failed", "cancelled", "skipped"):
            self.assertNotIn("No warnings", reports.verdict(reports.decode(result(status=status))))

    def test_untrusted_payload_and_wrong_request(self):
        for invalid in (result(gaps=1), result(submitted=True), result(matches=1), result(submitted=0),
                        result(first_reviews=["bad"]), result(status="unknown"), result(submitted=5),
                        result(gaps=1, incomplete=True, first_gaps=[dict(path=[], reason="bad")])):
            with self.assertRaises(ValueError):
                reports.decode(invalid)
        with self.assertRaises(ValueError):
            reports.decode(result(), "b"*32)

    def test_no_symlinks_fifos_or_public_reports(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"result"
            path.write_bytes(result())
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                reports.read(path, reports.MAX_REPORT, os.getuid())
            path.chmod(0o600)
            self.assertEqual(reports.read(path, reports.MAX_REPORT, os.getuid()), result())
            path.unlink()
            os.mkfifo(path, 0o600)
            with self.assertRaises(ValueError):
                reports.read(path, 80, os.getuid())
            path.unlink()
            path.symlink_to("/dev/null")
            with self.assertRaises(OSError):
                reports.read(path, 80, os.getuid())

    def test_premount_console_and_cancel(self):
        console = premount.Console()
        text = "\n".join(console.frame("Scanning", {"submitted": 7201, "matches": 4}, "Press Q"))
        self.assertIn("7,201", text)
        self.assertIn("Read-only", text)
        self.assertIn("Ar Lorg Dóchais", text)
        with patch.object(console, "key", return_value=b"q"), patch.object(premount.scan, "CANCELLED", False):
            with self.assertRaisesRegex(ValueError, "Cancelled"):
                console.progress({})

    def test_cancel_during_large_file_waits_for_reply_before_unmount(self):
        ui, channel = premount.Console(), Mock()
        channel.gettimeout.return_value = 120
        channel.recv.return_value = b'["",[]]'
        scan = premount.scan
        with patch.object(scan, "CANCELLED", False), patch.object(scan.socket, "send_fds") as send, \
                patch.object(ui, "key", side_effect=[b"", b"q"]), patch.object(ui, "draw") as draw, \
                patch.object(scan.select, "select", side_effect=[([], [], []), ([], [], []), ([channel], [], [])]):
            reply = scan.inspect(channel, 10, "root/test", pulse=lambda: ui.waiting({"submitted": 32}))
            self.assertEqual(reply, ["", []])
            send.assert_called_once()
            channel.recv.assert_called_once()
            self.assertEqual(draw.call_args_list[0].args[0], "Inspecting the system drive")
            self.assertEqual(draw.call_args.args[0], "Stopping the scan")
            with self.assertRaisesRegex(ValueError, "Cancelled"):
                scan.checkpoint()

    def test_interruption_keeps_last_findings_without_an_all_clear(self):
        ui = premount.Console()
        self.assertNotIn("partial", ui.interrupted(ValueError("Cancelled")))
        ui.info = json.loads(result())["scanner"]
        walk = premount.scan.Walk(Mock())
        with patch.object(ui, "key", return_value=b""), patch.object(ui, "draw"):
            ui.progress(walk.d)
        # A reply can arrive between the last redraw and the cancellation checkpoint.
        walk.d.update(submitted=1, regular=1)
        walk.record("matches", "root/root/test", "Test marker")
        for exc, status in [(ValueError("Cancelled"), "cancelled"), (OSError("error"), "failed")]:
            doc = reports.decode(result(**ui.interrupted(exc)))
            self.assertEqual(doc["status"], status)
            self.assertTrue(doc["partial"] and doc["incomplete"])
            self.assertEqual(doc["submitted"], 1)
            self.assertEqual(doc["first_matches"][0]["path"], "root/root/test")
            self.assertIn("threats", reports.verdict(doc))

    def test_partial_counts_are_validated(self):
        for props in (dict(status="skipped"), dict(status="complete"), dict(matches=1),
                      dict(incomplete=False), dict(submitted=-1), dict(partial="true")):
            with self.assertRaises(ValueError):
                reports.decode(result(**(dict(status="cancelled", incomplete=True, partial=True) | props)))
        doc = reports.decode(result(status="cancelled", partial=True, incomplete=True, submitted=0))
        self.assertIn("partial", reports.verdict(doc))

    def test_console_ticks_do_not_extend_scan_timeout(self):
        channel = Mock()
        channel.gettimeout.return_value = 120
        scan = premount.scan
        with patch.object(scan.socket, "send_fds"), patch.object(scan.time, "monotonic", side_effect=[0, 1, 121]), \
                patch.object(scan.select, "select", return_value=([], [], [])):
            with self.assertRaisesRegex(ValueError, "timed out"):
                scan.inspect(channel, 10, "root/test", pulse=Mock())
            channel.recv.assert_not_called()


class Startup(unittest.TestCase):
    def test_barebones_prepare_rejected_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "Barebones"):
            host.authorized("prepare", "-", 1000)
        with self.assertRaisesRegex(ValueError, "Barebones"):
            host.prepare(1000, rescue=False)

    def test_auth_and_receipt_gate_rescue_reboot(self):
        req = "a" * 32
        data = dict(uid=1000, request=req, boot="normal", image="image", created=time.time(),
                    config=hashlib.sha256(b"config").hexdigest(), rescue=True,
                    key="k" * 64, kernel="n" * 64, cert="c" * 64)
        with tempfile.TemporaryDirectory() as tmp:
            esp = Path(tmp)
            with patch.object(host, "pending", return_value=data), patch.object(host, "BOOT_ID") as boot, \
                    patch.object(host, "preflight_rescue", return_value=esp), \
                    patch.object(host, "rescue_entry", return_value=b"config"), \
                    patch.object(subprocess, "run") as cmd, patch.object(host, "digest") as digest:
                boot.read_text.return_value = "normal"
                for uid, request in [(1001, req), (1000, "b" * 32)]:
                    with self.assertRaises(ValueError):
                        host.authorized("restart", request, uid)
                digest.return_value = "modified"
                with self.assertRaises(ValueError):
                    host.authorized("restart", req, 1000)
                for stamp in [time.time() - 86401, time.time() + 60]:
                    data["created"] = stamp
                    with self.assertRaisesRegex(ValueError, "expired"):
                        host.authorized("restart", req, 1000)
                data["created"] = time.time()
                # Legacy non-rescue receipts must also fail closed on restart.
                legacy = dict(data, rescue=False)
                with patch.object(host, "pending", return_value=legacy), \
                        self.assertRaisesRegex(ValueError, "Barebones"):
                    host.authorized("restart", req, 1000)
                cmd.assert_not_called()
                digest.side_effect = [data["key"], data["kernel"], data["cert"], data["config"], data["image"]]
                host.authorized("restart", req, 1000)
                self.assertEqual(cmd.call_args.args[0], ["/usr/bin/systemctl", "reboot",
                                                        "--boot-loader-entry=hearthav-offline.conf"])

    def test_preflight_rescue_checks_only_rescue_requirements_and_handles_missing_secure_boot(self):
        with tempfile.TemporaryDirectory() as path:
            base = Path(path)
            esp = base / "esp"
            efi = base / "efivars"
            rescue_dir = base / "rescue"
            for folder in (esp / "loader/entries", esp / "EFI", efi, rescue_dir):
                folder.mkdir(parents=True)
            (rescue_dir / "vmlinuz").write_bytes(b"k" * 1024)
            (rescue_dir / "initrd.img").write_bytes(b"i" * 2048)

            def variable(key):
                if key == "LoaderEntrySelected":
                    return "Pop_OS-current.conf"
                return {"LoaderInfo": "systemd-boot 255"}[key]

            with patch.multiple(host, ESP=esp, EFI=efi, RESCUE=rescue_dir), \
                    patch.object(host, "check_esp", return_value=esp), \
                    patch.object(host, "directory"), \
                    patch.object(host, "efivar", side_effect=variable), \
                    patch.object(host.shutil, "disk_usage", return_value=Mock(free=20 * 1024**2)):
                # Missing SecureBoot-* efivar must NOT crash; 20 MiB free > image + 16 MiB margin passes!
                self.assertEqual(host.preflight_rescue(), esp)
                # Secure Boot enabled must fail closed.
                sb = efi / host.SECURE_BOOT_VAR
                sb.write_bytes(b"\x06\x00\x00\x00\x01")
                with self.assertRaisesRegex(ValueError, "Secure Boot"):
                    host.preflight_rescue()
                sb.write_bytes(b"\x06\x00\x00\x00\x00")
                self.assertEqual(host.preflight_rescue(), esp)
                # Existing LoaderEntryOneShot-* blocks staging.
                once = efi / "LoaderEntryOneShot-test"
                once.touch()
                with self.assertRaisesRegex(ValueError, "already scheduled"):
                    host.preflight_rescue()
                once.unlink()
                # Insufficient ESP space (< image sizes + 16 MiB) fails clearly.
                with patch.object(host.shutil, "disk_usage", return_value=Mock(free=10 * 1024**2)), \
                        self.assertRaisesRegex(ValueError, "Not enough EFI space"):
                    host.preflight_rescue()
                # Missing Rescue image fails with actionable message.
                (rescue_dir / "initrd.img").unlink()
                with self.assertRaisesRegex(ValueError, "Rescue image is missing"):
                    host.preflight_rescue()

    def test_check_esp_raises_retryable_oserror_when_unmounted(self):
        with tempfile.TemporaryDirectory() as tmp:
            esp = Path(tmp) / "unmounted-esp"
            esp.mkdir()
            with patch.object(host, "ESP", esp), patch.object(host.os.path, "ismount", return_value=False):
                with self.assertRaises(host.EspNotMountedError) as ctx:
                    host.check_esp()
                self.assertIsInstance(ctx.exception, OSError)

    def test_prepare_rescue_rollback_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            esp = base / "esp"
            rescue_dir = base / "rescue"
            for folder in (esp / "loader/entries", esp / "EFI", rescue_dir):
                folder.mkdir(parents=True)
            (rescue_dir / "vmlinuz").write_bytes(b"kernel-bytes")
            (rescue_dir / "initrd.img").write_bytes(b"initrd-bytes")
            key_target = base / "rescue.key"

            def fake_payload(work, _request, esp=None):
                (work / "key").write_bytes(b"privkey")
                (work / "cert").write_bytes(b"pubcert")
                return dict(
                    rescue=True,
                    kernel=hashlib.sha256(b"kernel-bytes").hexdigest(),
                    cert=hashlib.sha256(b"pubcert").hexdigest(),
                    key=hashlib.sha256(b"privkey").hexdigest(),
                )

            conf = esp / "loader/entries" / host.ENTRY
            image = esp / "EFI/hearthav-offline.img"
            kernel = esp / "EFI/hearthav-rescue.efi"
            with patch.multiple(host, STATE=base, PENDING=base / "pending", ESP=esp,
                                RESCUE=rescue_dir, KEY=key_target), \
                    patch.object(host, "directory"), \
                    patch.object(host, "preflight_rescue", return_value=esp), \
                    patch.object(host, "rescue_payload", side_effect=fake_payload), \
                    patch.object(host, "rescue_entry", return_value=b"config"), \
                    patch.object(host, "digest", side_effect=lambda f: hashlib.sha256(f.read_bytes()).hexdigest()), \
                    patch.object(host.shutil, "disk_usage", return_value=Mock(free=10**9)), \
                    patch.object(host, "store", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    host.prepare(1000)
                self.assertFalse(image.exists())
                self.assertFalse(conf.exists())
                self.assertFalse(kernel.exists())
                self.assertFalse(key_target.exists())
                image.write_bytes(b"unrelated")
                with self.assertRaises(ValueError):
                    host.prepare(1000)
                self.assertEqual(image.read_bytes(), b"unrelated")

    def test_import_on_next_boot_only_and_cleanup_after_save(self):
        receipt = dict(boot="initial", request="a"*32, uid=1000)
        with patch.object(host, "directory"), patch.object(host, "BOOT_ID") as boot, \
                patch.object(host, "store") as store, patch.object(host, "cleanup") as cleanup, \
                patch.object(reports, "read", return_value=result()) as read:
            boot.read_text.return_value = "initial"
            host.collect(receipt)
            read.assert_not_called()
            boot.read_text.return_value = "returned"
            host.collect(receipt)
            self.assertEqual(store.call_count, 2)
            self.assertEqual(store.call_args_list[0].args, (host.STATE/"1000/latest.json", result(), 1000))
            saved = json.loads(store.call_args.args[1])
            self.assertTrue(saved["collected"])
            cleanup.assert_called_once_with(receipt)
            store.reset_mock()
            host.collect(saved)
            store.assert_not_called()
            read.return_value = result(request="b"*32)
            host.collect(receipt)
            self.assertEqual(reports.decode(store.call_args_list[0].args[1])["status"], "skipped")
            cleanup.reset_mock()
            store.side_effect = OSError("full")
            with self.assertRaises(OSError):
                host.collect(receipt)
            cleanup.assert_not_called()

    def test_no_cleanup_of_changed_efi_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"entry"
            path.write_bytes(b"administrator changed this")
            with patch.object(host, "directory"), patch.object(host, "check_esp"), \
                    patch.object(host, "CONF", path), patch.object(host, "digest", return_value="bad"):
                with self.assertRaises(ValueError):
                    host.cleanup(dict(uid=1000, config="expected"))
            self.assertTrue(path.exists())


class PaperSurface(unittest.TestCase):
    def test_paper_child_windows_have_opaque_cream_fill_for_partial_redraws(self):
        # .paper paints its chamfered cream fill via background-image on a
        # windowless GtkBox; child GdkWindows (GtkStack / GtkViewport) need an
        # opaque background-color so partial redraws (e.g. toggling CheckButton)
        # do not bleed the striped #hearth/#setup wallpaper through.
        alloy_src = (Path(__file__).resolve().parents[2] / "src/desktop_ui/alloy.py").read_text()
        self.assertIn("#hearth .paper stack, #hearth .paper viewport, #setup .paper viewport {", alloy_src)
        self.assertIn("background-color:#fffaf4;", alloy_src)
        self.assertIn("#setup .paper > scrolledwindow {", alloy_src)
        try:
            import alloy
            import gi
            gi.require_version("Gtk", "3.0")
            from gi.repository import Gtk
        except (ImportError, ValueError):
            return
        provider = Gtk.CssProvider()
        self.assertTrue(provider.load_from_data(alloy.STYLE))


if __name__ == "__main__":
    unittest.main()
