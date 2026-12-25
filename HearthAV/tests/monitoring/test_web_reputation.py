#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import web_reputation as web

ASSETS = HERE/"system/firefox"


def openssl(*args):
    return subprocess.check_output(["/usr/bin/openssl", *args], stderr=subprocess.DEVNULL)


def frame(payload):
    return struct.pack("=I", len(payload)) + payload


class SiteList(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        for stub in (patch.object(web, "ROOT", self.root), patch.object(web, "OWNER", os.getuid()),
                     patch.object(web.time, "time", return_value=10000)):
            stub.start()
            self.addCleanup(stub.stop)
        self.addCleanup(web._current.cache_clear)
        self.seed = self.root/"key"
        openssl("genpkey", "-algorithm", "Ed25519", "-out", self.seed)
        public = openssl("pkey", "-in", self.seed, "-pubout", "-outform", "DER")
        self.pin = self.root/web.AUTHORITY
        self.active = self.root/web.CURRENT
        self.active.parent.mkdir(parents=True)
        self.pin.parent.mkdir(parents=True)
        for directory in self.root.rglob("*"):
            if directory.is_dir():
                directory.chmod(0o755)
        self.authority = b"guest license-accepted " + public[-32:].hex().encode() + b"\n"
        self.pin.write_bytes(self.authority)
        self.pin.chmod(0o644)
        self.entries = sorted(hashlib.sha256(line).hexdigest() for line in (
            b"host bad.invalid", b"host xn--bcher-kva.invalid",
            b"url https://shared.invalid/login", b"url https://shared.invalid/a%2Fb"))
        self.valid = self.sign()

    def sign(self, number=3, issued=10000, expires=10100, source="guest", entries=None):
        if entries is None:
            entries = self.entries
        message = self.root/"body"
        body = f"hearth-web-v1 {source} {number} {issued} {expires}\n"
        data = (body + "".join(e + "\n" for e in entries)).encode()
        message.write_bytes(data)
        return openssl("pkeyutl", "-sign", "-rawin", "-inkey", self.seed, "-in", message) + data

    def snapshot(self):
        output = io.BytesIO()
        self.assertEqual(web.native(io.BytesIO(frame(b'"snapshot"')), output), 0)
        encoded = output.getvalue()
        self.assertEqual(frame(encoded[4:]), encoded)
        self.assertLess(len(encoded), 1024*1024)
        return encoded[4:]

    def test_age_and_cache_revalidation(self):
        self.assertEqual(web.status(), {"state": "offline"})
        self.assertIn("offline", web.summary())
        web.install(self.valid, enroll=True)
        with patch.object(web, "verify", wraps=web.verify) as verify:
            self.assertIn("unconfirmed", web.summary())
            self.assertEqual(web.status()["count"], 4)
            self.assertNotIn("entries", web.status())
            self.assertEqual(json.loads(self.snapshot())["entries"], self.entries)
            web.time.time.return_value = 10100
            self.assertEqual(web.status()["state"], "expired")
            self.assertNotIn("entries", json.loads(self.snapshot()))
            web.time.time.return_value = 9999
            self.assertEqual(web.status()["state"], "invalid")
            self.assertEqual(verify.call_count, 1)

    def test_verifier_failure_is_not_missing_enrollment_and_recovers(self):
        web.install(self.valid, enroll=True)
        for problem in (FileNotFoundError("verifier"), subprocess.TimeoutExpired("fixture", 10)):
            with self.subTest(error=type(problem).__name__), \
                 patch.object(web.generation, "verify_signature", side_effect=problem):
                self.assertEqual(web.status(), {"state": "invalid"})
                self.assertNotIn("entries", json.loads(self.snapshot()))
                self.assertIn("verifier", web.summary())
        self.assertEqual(web.status()["state"], "ready")
        self.assertEqual(json.loads(self.snapshot())["entries"], self.entries)

    def test_local_guidance_and_empty_correction(self):
        self.assertIn("setup", web.summary())
        web.install(self.valid, enroll=True)
        self.assertIn("unconfirmed", web.summary())
        web.install(self.sign(number=4, entries=[]))
        report = json.loads(self.snapshot())
        self.assertEqual((report["state"], report["generation"], report["entries"]), ("ready", 4, []))
        self.assertIn("empty", web.summary())
        self.assertIn("unavailable", web.summary())
        web.time.time.return_value = report["expires"]
        self.assertIn("refresh", web.summary())
        self.assertNotIn("administrator", web.summary())
        self.assertIn("administrator", web.summary(managed=True))
        self.assertNotIn("entries", json.loads(self.snapshot()))

    def test_update_guidance_when_the_existing_list_is_missing(self):
        from contextlib import redirect_stderr
        from types import SimpleNamespace
        error = io.StringIO()
        with patch.object(web.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(self.valid))), redirect_stderr(error):
            self.assertEqual(web.main(["update"]), 2)
        self.assertIn("restore", error.getvalue().lower())
        self.assertNotIn(str(self.root), error.getvalue())
        self.assertFalse(self.active.exists())

    def test_native_disconnect_reports_failed_delivery(self):
        class Interrupted(io.BytesIO):
            def write(self, data):
                raise BrokenPipeError("fixture disconnected")

        class Short(io.BytesIO):
            def write(self, data):
                return super().write(data[:8])

        for sink in (Interrupted(), Short()):
            with self.subTest(sink=type(sink).__name__):
                self.assertEqual(web.native(io.BytesIO(frame(b'"snapshot"')), sink), 2)

    def test_replacement_and_correction(self):
        web.install(self.valid, enroll=True)
        for stale in [self.valid, self.sign(number=2), self.sign(number=4, issued=9999)]:
            with self.assertRaises(ValueError):
                web.install(stale)
            self.assertEqual(self.active.read_bytes(), self.valid)
        with self.assertRaises(ValueError):
            web.install(self.valid, enroll=True)
        web.time.time.return_value = 10100
        # The last state still prevents replay when it no longer serves lookups.
        with self.assertRaises(ValueError):
            web.install(self.sign(2, 10100, 10200))
        web.install(self.sign(4, 10100, 10200, entries=[]))
        self.assertEqual(json.loads(self.snapshot())["entries"], [])
        self.assertEqual(web.status()["generation"], 4)
        self.active.unlink()
        with self.assertRaises(FileNotFoundError):
            web.install(self.sign(5, 10100, 10200))

    def test_bad_snapshots_do_not_replace_good_state(self):
        web.install(self.valid, enroll=True)
        for item in (b"", self.valid[:-1], b"x"*(web.MAX_BYTES+1),
                     self.valid.replace(b"guest", b"other"), self.sign(source="other"),
                     self.sign(number=4, expires=10000), self.sign(number=4, issued=10001),
                     self.sign(number=4, expires=10000+web.MAX_AGE+1),
                     self.sign(number=4, entries=["z"*64]),
                     self.sign(number=4, entries=["a"*64]*2),
                     self.sign(number=4, entries=self.entries[::-1]),
                     self.sign(number=4, entries=[f"{i:064x}" for i in range(web.MAX_ENTRIES+1)])):
            with self.assertRaises(ValueError):
                web.install(item)
            self.assertEqual(self.active.read_bytes(), self.valid)
        with patch.object(web.os, "replace", side_effect=OSError("no space")):
            with self.assertRaises(OSError):
                web.install(self.sign(number=5))
        self.assertEqual(list(self.active.parent.iterdir()), [self.active])
        self.assertEqual(self.active.read_bytes(), self.valid)

    def test_untrusted_authority_and_disk_state(self):
        web.install(self.valid, enroll=True)
        self.assertEqual(web.status()["state"], "ready")
        self.pin.write_bytes(self.authority.replace(b"license-accepted", b"unknown"))
        self.assertEqual(web.status()["state"], "invalid")
        self.pin.write_bytes(self.authority)
        self.active.chmod(0o666)
        self.assertEqual(web.status()["state"], "invalid")
        self.active.chmod(0o644)
        self.active.parent.chmod(0o777)
        self.assertEqual(web.status()["state"], "invalid")
        self.active.parent.chmod(0o755)
        self.active.write_bytes(self.valid[:80] + b"changed\n")
        self.assertEqual(web.status()["state"], "invalid")
        self.active.unlink()
        self.active.symlink_to(self.pin)
        self.assertEqual(web.status()["state"], "invalid")
        with self.assertRaises(ValueError):
            web.install(self.valid, enroll=True)

    def test_native_endpoint_has_no_generic_request_surface(self):
        for raw in (frame(b'"https://bad.invalid"'), frame(b'"enroll"'), frame(b'"snapshot"')[:-1],
                    b"\xff"*4, frame(b'"snapshoX"')):
            output = io.BytesIO()
            self.assertNotEqual(web.native(io.BytesIO(raw), output), 0)
            self.assertEqual(output.getvalue(), b"")
        web.install(self.sign(entries=[f"{i:064x}" for i in range(web.MAX_ENTRIES)]), enroll=True)
        self.assertEqual(len(json.loads(self.snapshot())["entries"]), web.MAX_ENTRIES)

    def test_extension_inventory(self):
        manifest = json.loads((ASSETS/"manifest.json").read_text())
        host = json.loads((ASSETS/"hearthav.web.json").read_text())
        self.assertEqual(host["allowed_extensions"], [manifest["browser_specific_settings"]["gecko"]["id"]])
        self.assertEqual(Path(host["path"]).name, "hearth-web")
        self.assertEqual(set(manifest["permissions"]),
                         {"http://*/*", "https://*/*", "webRequest", "webRequestBlocking", "nativeMessaging"})

    @unittest.skipUnless(shutil.which("node"), "Optional Node.js Firefox listener replay")
    def test_redirects_offline_and_privacy(self):
        web.install(self.valid, enroll=True)
        subprocess.run(["node", ASSETS/"test.js"], input=self.snapshot(), check=True, timeout=10)


if __name__ == "__main__":
    unittest.main()
