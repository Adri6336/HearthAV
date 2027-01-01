#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Independent daily rescan checks. Synthetic metadata is never fed to ClamAV."""
import gzip
import hashlib
import os
from pathlib import Path
import statistics
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import scanner as s

DATA = b"inert"
SHA = hashlib.sha256(DATA).hexdigest()
RULE = "ClamAV · Inert.Test"
ROW = SHA.encode() + b":5:Inert.Test:90\n"


def block(name, body):
    header = bytearray(512)
    header[:len(name)] = name
    size = ("%o" % len(body)).encode()
    header[124:124+len(size)] = size
    header[148:154] = ("%06o" % (sum(header) + 256)).encode()
    return bytes(header) + body + bytes(-len(body) % 512)


def archive(created, *, row=ROW, expected=ROW):
    header = b"ClamAV-VDB:date:2:1:90:x:x:dummy:%d\n" % created
    # A synthetic manifest marker only exercises the bounded preflight parser.
    info = header + b"daily.hsb:%d:%s\nDSIG:fixture\n" % (
        len(expected), hashlib.sha256(expected).hexdigest().encode())
    return bytes(512) + block(b"daily.info", info) + block(b"daily.hsb", row)


class Daily(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / "inert"
        self.path.write_bytes(DATA)
        self.cld = self.root / "daily.cld"
        self.now = int(time.time())
        self.cld.write_bytes(archive(self.now))
        self.cld.chmod(0o600)

    def records(self, data):
        self.cld.write_bytes(data)
        with s.regular(self.cld) as fd:
            return s._daily_records(fd, len(data))

    def test_sha256_length_label_and_version_are_all_required(self):
        version, created, feature, data = self.records(archive(self.now))
        self.assertEqual((version, created, feature), (2, self.now, 90))
        self.assertTrue(s._exact_record(data, SHA, RULE, size=5, feature=90))
        for sha, rule, size, level in [(SHA, RULE, 6, 90), (SHA, RULE, 5, 89),
                                      ("f" * 64, RULE, 5, 90), (SHA, RULE + "2", 5, 90)]:
            self.assertFalse(s._exact_record(data, sha, rule, size=size, feature=level))

    def test_old_hashes_duplicates_and_wildcards_do_not_qualify(self):
        for row in (ROW[32:], ROW[24:], ROW + ROW, ROW.replace(b":5:", b":*:"),
                    ROW.replace(b":5:", b":0:"), ROW.replace(b":90", b":90:92")):
            self.assertFalse(s._exact_record(b"\n" + row, SHA, RULE))
        for category in ("Heuristics.", "PUA."):
            row = ROW.replace(b"Inert", category.encode() + b"Inert")
            self.assertFalse(s._exact_record(b"\n" + row, SHA, RULE.replace("Inert", category+"Inert")))

    def test_corrupt_truncated_unusual_or_duplicate_members_are_ineligible(self):
        good = archive(self.now)
        for candidate in (good[:-1], good[:520], good + block(b"daily.hsb", ROW),
                          good + block(b"../extra", b""), good + block(b"second.info", b""),
                          good.replace(b"DSIG:", b"xxIG:"), good.replace(b"daily.hsb", b"daily.hdb"),
                          archive(self.now, row=ROW.replace(b"Test", b"Best"))):
            with self.assertRaises(ValueError):
                self.records(candidate)

    def test_compressed_daily_archive(self):
        cvd = self.cld.with_suffix(".cvd")
        self.cld.rename(cvd)
        data = archive(self.now)
        compressed = data[:512] + gzip.compress(data[512:])
        with patch.object(s, "DAILY", self.cld):
            for content, okay in ((compressed, True), (compressed[:-2], False),
                                  (compressed + gzip.compress(b"trailing"), False)):
                cvd.write_bytes(content)
                identity = ((), s.stamp(cvd.stat()), cvd.name)
                with patch.object(s, "_daily_identity", return_value=identity):
                    self.assertEqual(s.daily_candidate(SHA, RULE), okay)
            self.cld.touch()
            with self.assertRaises(ValueError):
                s._daily_path()

    def test_preflight_never_authenticates_a_database(self):
        # Even plausible table data cannot replace the native signed load.
        ident = ((), s.stamp(self.cld.stat()))
        with patch.object(s, "DAILY", self.cld), patch.object(s, "_daily_identity", return_value=ident), \
             patch.object(s.Engine, "__init__", side_effect=RuntimeError("native rejection")):
            self.assertTrue(s.daily_candidate(SHA, RULE))
            with self.assertRaises(RuntimeError):
                s.DailyEngine()

    def test_worker_protocol_and_database_version_cannot_be_substituted(self):
        db = tuple((name, s.stamp(Path(__file__).stat())) for name in ("daily.cld", "main.cvd", "bytecode.cvd"))
        snapshot = ((), 2, self.now, 90, b"\n" + ROW)
        with patch.object(s, "_daily_snapshot", return_value=snapshot), \
             patch.object(s, "database_stamp", return_value=db), \
             patch.object(s.subprocess, "Popen") as launch, patch.object(s.Engine, "receive") as receive:
            for reply in (f"READY 1.5.5 123 2 {self.now} 10",
                          f"READY-HSB 1.4.2 123 2 {self.now} 10 235",
                          f"READY-HSB 1.5.5 123 2 {self.now} 10 89",
                          f"READY-HSB 1.5.5 123 4 {self.now} 10 235"):
                receive.return_value = reply
                with self.assertRaises((ValueError, RuntimeError)):
                    s.DailyEngine()
                self.assertEqual(launch.call_args.args[0][-1], "--daily-hash")
            receive.return_value = f"READY-HSB 1.5.5 123 2 {self.now} 10 235"
            with self.assertRaises(RuntimeError):
                s.Engine()
            self.assertNotIn("--daily-hash", launch.call_args.args[0])

    def test_stale_or_replaced_archive(self):
        def identity():
            return (), s.stamp(self.cld.stat()), self.cld.name

        self.cld.write_bytes(archive(0))
        with patch.object(s, "DAILY", self.cld), patch.object(s, "_daily_identity", identity):
            self.assertFalse(s.daily_candidate(SHA, RULE))
            self.cld.write_bytes(archive(self.now))
            self.assertTrue(s.daily_candidate(SHA, RULE))
            # Replace the open archive after parsing. Distinct inodes make
            # the test independent of the filesystem's timestamp resolution.
            other = self.root / "replacement"
            other.write_bytes(self.cld.read_bytes())
            other.chmod(0o600)
            parse = s._daily_records

            def replace_after_read(*args):
                result = parse(*args)
                other.replace(self.cld)
                return result

            with patch.object(s, "_daily_records", replace_after_read):
                self.assertFalse(s.daily_candidate(SHA, RULE))
            self.assertFalse(other.exists())

    def test_unsafe_owner_permissions_symlink_and_hardlink(self):
        original = Path.lstat
        # Model the trusted ancestors explicitly. Never change host permissions.
        def lstat(path):
            if path in self.cld.parents:
                return self.root.stat()
            return original(path)

        with patch.object(s, "DAILY", self.cld), patch.object(s, "database_directory", return_value=self.root), \
             patch.object(s, "_daily_owners", return_value=(os.getuid(), os.getuid())), \
             patch.object(Path, "lstat", lstat):
            self.assertEqual(s._daily_identity()[1], s.stamp(self.cld.stat()))
            with patch.object(s, "_daily_owners", return_value=(-2, -3)), self.assertRaises(ValueError):
                s._daily_identity()
            self.cld.chmod(0o620)
            with self.assertRaises(ValueError):
                s._daily_identity()
            self.cld.chmod(0o600)
            self.cld.with_suffix(".cvd").touch()
            with self.assertRaises(ValueError):
                s._daily_identity()
            self.cld.with_suffix(".cvd").unlink()
            os.link(self.cld, self.root / "copy")
            with self.assertRaises(ValueError):
                s._daily_identity()
            self.cld.unlink()
            self.cld.symlink_to(self.path)
            with self.assertRaises(ValueError):
                s._daily_identity()

    def test_unmatched_digest_or_unconfirmed_result_never_promoted(self):
        engine = s.DailyEngine.__new__(s.DailyEngine)
        engine.records, engine.feature = b"\n" + ROW, 90
        engine.current = Mock()
        with s.regular(self.path) as fd, patch.object(s.Engine, "scan") as scan:
            for result in (None, ("review", RULE), ("error", RULE), ("match", RULE + "2")):
                scan.return_value = result
                self.assertIsNone(engine.scan(fd))
            scan.return_value = ("match", RULE)
            self.assertEqual(engine.scan(fd), ("match", RULE))
            self.path.write_bytes(b"other")
            self.assertIsNone(engine.scan(fd))

    def test_expiry_and_definition_swap_after_worker_start(self):
        engine = s.DailyEngine.__new__(s.DailyEngine)
        engine.proc, engine.sock = Mock(), Mock()
        engine.proc.poll.return_value, engine.sock.fileno.return_value = None, 8
        engine.info, engine.db, engine.identity = {"db_time": self.now}, ("fixture",), 1
        with patch.object(s, "_daily_identity", return_value=1) as identity, \
             patch.object(s, "database_stamp", return_value=engine.db) as stamp:
            engine.current()
            identity.return_value = 2
            with self.assertRaises(ValueError):
                engine.current()
            identity.return_value, stamp.return_value = 1, ("changed",)
            with self.assertRaises(ValueError):
                engine.current()
            stamp.return_value, engine.info["db_time"] = engine.db, 0
            with self.assertRaises(ValueError):
                engine.current()


def live():
    """Explicit, non-executable EICAR test. No response requests or live services."""
    fixture = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
               b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    with tempfile.TemporaryDirectory() as temporary:
        positive = Path(temporary) / "fixture"
        negative = Path(temporary) / "control"
        positive.write_bytes(fixture)
        negative.write_bytes(DATA)
        positive.chmod(0o600)
        expected = hashlib.sha256(fixture).hexdigest()
        timings = []
        for _ in range(5):
            start = time.monotonic()
            with s.DailyEngine() as engine:
                results, sha, tag = s.inspect_file(positive, engine)
                if (sha != expected or not tag or len(results) != 1 or results[0][0] != "match"
                        or not engine.supports(sha, results[0][1]) or "eicar" not in results[0][1].lower()):
                    raise RuntimeError("Expected an official, exact EICAR match")
                if s.inspect_file(negative, engine)[0]:
                    raise RuntimeError("Unexpected control result")
                engine.current()
            timings.append(round((time.monotonic() - start) * 1000, 2))
        print("Official daily verification (ms)", timings, "median", statistics.median(timings))


if __name__ == "__main__":
    if sys.argv[1:] == ["--live"]:
        live()
    else:
        unittest.main()
