# SPDX-License-Identifier: GPL-2.0-only
"""Unprivileged Rescue tests. All partitions, mounts and firmware variables are fixtures."""
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import offline_report as reports
from offline_boot import host, premount

with patch.dict(sys.modules, premount=premount):
    from rescue import controller as live

REQUEST = "1"*32
PART = "b181271c-57ed-4f81-93c1-fca40d655868"
CERT = "a"*64
DATA = dict(format=reports.FORMAT, origin="rescue", request=REQUEST, status="cancelled",
            device="/dev/vda2", started_utc="", finished_utc="", message="Stopped by request.")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Entry(unittest.TestCase):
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
        session = live.Session(Mock(), (REQUEST, PART, CERT))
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
        stack.enter_context(patch.object(reports, "read", lambda p, size, uid: real_read(p, size, os.getuid())))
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


if __name__ == "__main__":
    unittest.main()
