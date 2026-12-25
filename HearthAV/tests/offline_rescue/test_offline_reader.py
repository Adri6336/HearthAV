#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Regression tests with synthetic reader responses. No mounts or privileges needed."""
import io
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import offline


class OfflineReader(unittest.TestCase):
    root = SimpleNamespace(st_dev=81, st_ino=2)
    path = "etc/sudoers"
    key = "root/" + path
    digest = offline.sha(b"fixture")
    header = "HAVR1 81 2 65534 1\n"
    row = f"{path} 81 21 {stat.S_IFREG | 0o440} 0 0 7 3 9 4 2 {digest} -\n"

    def setUp(self):
        self.file = SimpleNamespace(st_dev=81, st_ino=21, st_mode=stat.S_IFREG | 0o440,
                                    st_uid=0, st_gid=0, st_size=7, st_nlink=1,
                                    st_mtime_ns=3000000009, st_ctime_ns=4000000002)

    def records(self, row=None, header=None):
        return offline.parse_reader(((header or self.header) + (row or self.row)).encode(), self.root)

    def manifest(self, digest):
        return dict(format="hearthav-offline-v1", entries={self.key: offline.sha(digest.encode())},
                    gaps=[], protected_files={self.key: dict(sha256=digest, bytes=7)})

    def test_normal_fingerprint_and_audit_output(self):
        survey = offline.Survey(self.records())
        with patch.object(offline.os, "stat", return_value=self.file):
            survey.visit(5, "sudoers", self.key, 81)
        self.assertFalse(survey.protected or survey.gaps)
        self.assertEqual(survey.verified[self.key], dict(sha256=self.digest, bytes=7))
        value = [self.file.st_mode, 0, 0, self.digest, ""]
        self.assertEqual(survey.entries[self.key], offline.sha(offline.encode(value)))

    def test_versions_and_capabilities(self):
        for name in ["etc/sudoers.d/README", "boot/vmlinuz-7.2.15-76070215-generic",
                     "boot/System.map-6.16.3-76061603-generic"]:
            row = self.row.replace(self.path, name).replace(" -", " " + self.digest)
            self.assertEqual(self.records(row)[name][2], self.digest)

    def test_reject_unexpected_paths(self):
        for name in ["etc/shadow", "etc/sudoers.d/other", "/etc/sudoers", "boot/vmlinuz-current",
                     "boot/vmlinuz-1/../../etc/shadow", "boot/System.map-2" + "a"*128]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.records(self.row.replace(self.path, name))

    def test_separate_boot(self):
        boot = SimpleNamespace(st_dev=99, st_ino=2)
        row = self.row.replace(self.path, "boot/vmlinuz-7").replace(" 81 ", " 99 ")
        raw = ("BOOT 99 2\n"+self.header+row).encode()
        self.assertIn("boot/vmlinuz-7", offline.parse_reader(raw, self.root, boot))
        for corrupt in [raw.replace(b"BOOT 99", b"BOOT 98"), raw.replace(b" 99 21", b" 81 21"),
                        raw.replace(b"boot/vmlinuz-7", b"etc/sudoers")]:
            with self.assertRaises(ValueError):
                offline.parse_reader(corrupt, self.root, boot)

    def test_protocol_integrity(self):
        for header in ["HAVR1 82 2 65534 1\n", "HAVR1 81 5 65534 1\n", "HAVR1 81 2 0 1\n",
                       "HAVR1 81 2 65534 2\n", "HAVR2 81 2 65534 1\n"]:
            with self.subTest(header=header), self.assertRaises(ValueError):
                self.records(header=header)
        with self.assertRaises(ValueError):
            self.records(self.row*2, "HAVR1 81 2 65534 2\n")
        for row in [self.row.rstrip(), self.row + "extra\n", self.row.replace(self.digest, "f"*63),
                    self.row.replace(" -", " xyz"), self.row.replace(" 81 ", " 82 "),
                    self.row.replace(" 7 ", " 0 "), self.row.replace(" 9 ", " 1000000000 ")]:
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.records(row)

    def test_reject_identity_changes_and_links(self):
        record = self.records()[self.path]
        offline.check_identity(self.file, record)
        for name, value in [("st_mtime_ns", 0), ("st_ctime_ns", 0), ("st_nlink", 2),
                            ("st_mode", stat.S_IFLNK | 0o777), ("st_ino", 22), ("st_size", 8)]:
            with self.subTest(field=name), patch.object(self.file, name, value), self.assertRaises(ValueError):
                offline.check_identity(self.file, record)

    def test_no_unprivileged_fallback(self):
        with patch.object(offline.os, "stat", return_value=self.file), self.assertRaises(ValueError):
            offline.Survey({}).visit(5, "sudoers", self.key, 81)
        with patch.object(offline.os, "fstat", return_value=self.root), \
             patch.object(offline, "trusted_reader"), patch.object(offline.subprocess, "run") as run:
            run.return_value = SimpleNamespace(returncode=2, stdout=(self.header+self.row).encode())
            with self.assertRaises(ValueError):
                offline.protected_files(Path("/mnt/system"), 5, 6)
            self.assertIs(run.call_args.kwargs["stdin"], offline.subprocess.DEVNULL)
            self.assertEqual(run.call_args.args[0][:3], ["/usr/bin/sudo", "-k", "--"])

    def test_untrusted_helper_never_invoked(self):
        with patch.object(offline.os, "fstat", return_value=self.root), \
             patch.object(offline, "trusted_reader", side_effect=ValueError), \
             patch.object(offline.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                offline.protected_files(Path("/mnt/system"), 5, 6)
            run.assert_not_called()

    def test_reader_trust_conditions(self):
        reader = Path("/reader")
        parent = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        self.file.st_mode = stat.S_IFREG | 0o755
        def check():
            with patch.object(Path, "lstat", side_effect=[parent, self.file]):
                offline.trusted_reader(reader, {82})
        check()
        for obj, name, value in [(parent, "st_mode", stat.S_IFDIR | 0o777), (parent, "st_uid", 1),
                                 (self.file, "st_uid", 1), (self.file, "st_nlink", 2),
                                 (self.file, "st_dev", 82), (self.file, "st_mode", stat.S_IFREG | 0o4755)]:
            with patch.object(obj, name, value), self.assertRaises(ValueError):
                check()

    def test_protected_baseline_validation(self):
        doc = self.manifest(self.digest)
        raw = offline.encode(doc)
        self.assertEqual(offline.baseline(raw, offline.sha(raw)), doc)
        for values in [dict(bytes=True), dict(bytes=0), dict(sha256="bad")]:
            changed = self.manifest(self.digest)
            changed["protected_files"][self.key].update(values)
            raw = offline.encode(changed)
            with self.assertRaises(ValueError):
                offline.baseline(raw, offline.sha(raw))

    def test_invalid_digest_and_downgrade_stop_before_mount_access(self):
        raw = offline.encode(self.manifest(self.digest))
        args = ["offline.py", "check", "--root", "/mnt/system", "--esp", "/mnt/esp", "--sha256"]
        for options in [[offline.sha(raw)], ["0"*64, "--protected"]]:
            with patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(raw))), \
                 patch.object(sys, "argv", args+options), patch.object(offline.os, "getuid", return_value=1000), \
                 patch.object(offline.os, "geteuid", return_value=1000), patch.object(offline, "open_volume") as vol:
                with self.assertRaises(ValueError):
                    offline.main()
                vol.assert_not_called()

    def test_legacy_gap_needs_a_fresh_reference(self):
        before = dict(entries={self.key: "0"*64}, gaps=[self.key])
        report, code = offline.compare(before, self.manifest(self.digest))
        self.assertEqual((code, report["changes"], report["incomplete"]), (2, 0, True))
        self.assertEqual(report["newly_verified"], [self.key])

    def test_protected_content_changes(self):
        doc = self.manifest(self.digest)
        self.assertEqual(offline.compare(doc, doc)[1], 0)
        report, code = offline.compare(doc, self.manifest(offline.sha(b"changed")))
        self.assertEqual((code, report["changes"], report["protected_content_changes"]), (1, 1, [self.key]))


if __name__ == "__main__":
    unittest.main()
