#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""ZIP metadata reviews. All members are synthetic labels, never read from user paths."""
import hashlib
import io
import os
from pathlib import Path
import random
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import zipfile

SSH = "example/.ssh/id_ed25519"
AWS = "example/.aws/credentials"
GIT = "example/.git-credentials"
PAIR = ("example/profile/key4.db", "example/profile/logins.json")
POSITIVE = [SSH, AWS, *PAIR]
MIXED_POSITIVE = POSITIVE + [f"example/notes/item-{n}.txt" for n in range(16)]
CONTROL = [*PAIR] + [f"example/notes/item-{n}.txt" for n in range(18)]
LABEL = b"Inert HearthAV test label. No credentials.\n"


def archive(paths, *, compression=zipfile.ZIP_STORED, label=LABEL, comment=b""):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as stream:
        stream.comment = comment
        for path in paths:
            entry = zipfile.ZipInfo(path)
            entry.compress_type = compression
            entry.external_attr = (0o40700 << 16 | 0x10) if path.endswith("/") else 0o100600 << 16
            stream.writestr(entry, b"" if path.endswith("/") else label)
    return data.getvalue()


def fixture(which, path):
    if not path.is_absolute():
        raise SystemExit("Use one new absolute file path.")
    data = archive(POSITIVE if which == "--fixture" else CONTROL)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
    print(hashlib.sha256(data).hexdigest())


if __name__ == "__main__" and len(sys.argv) == 3 and sys.argv[1] in ("--fixture", "--control"):
    # The stand-alone VM helper needs only the standard library.
    fixture(sys.argv[1], Path(sys.argv[2]))
    sys.exit(0)


sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import events
import inspection as i
import monitor
import preferences
import scanner


def detects(data):
    return i.archive_stores(-1, len(data), data)


class ArchiveStores(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / "unnamed"

    def test_families_not_marker_content_or_digests(self):
        digests = set()
        for n in range(5):
            paths = [f"batch-{n}/" + name for name in reversed(POSITIVE)]
            data = archive(paths, label=f"only a harmless label {n}".encode(),
                           compression=zipfile.ZIP_DEFLATED, comment=b"example")
            digests.add(hashlib.sha256(data).digest())
            self.assertTrue(detects(data))
        self.assertEqual(len(digests), 5)
        self.assertFalse(detects(archive(["notes"], label=" ".join(POSITIVE).encode())))
        self.assertFalse(detects(archive(POSITIVE, label=b"")))

    def test_browser_pair_and_private_key_anchors(self):
        for names in ([SSH, AWS, GIT], [AWS, GIT, *PAIR],
                      [SSH, ".config/git/credentials", "test/.pypirc"],
                      ["example/", "example/.ssh/", SSH, AWS, GIT]):
            with self.subTest(names=names):
                self.assertTrue(detects(archive(names)))
        for names in ([SSH, AWS], [SSH, AWS, PAIR[0]],
                      [SSH, AWS, PAIR[0], "other/logins.json"],
                      [GIT, AWS, "test/.pypirc"], [SSH + ".pub", AWS, GIT],
                      ["id_ed25519", AWS, GIT], [SSH, GIT, ".config/git/credentials"]):
            with self.subTest(names=names):
                self.assertFalse(detects(archive(names)))

    def test_backup_controls_and_mixed_collections(self):
        # Single-family or under-threshold backups stay quiet; dummy filler
        # files cannot dilute a >=3-family credential exfiltration bundle.
        for names in ([f"copy-{n}/" + SSH for n in range(12)] + [AWS],
                      [".ssh/id_rsa", ".ssh/id_ecdsa", SSH, ".ssh/known_hosts", ".ssh/config"],
                      [*PAIR, "example/profile/cookies.sqlite", "example/profile/places.sqlite"],
                      ["project/.npmrc", "project/example.pub", "project/.gitignore", "README.md"]):
            with self.subTest(names=names):
                self.assertFalse(detects(archive(names)))
        # Multi-family credential bundles (SSH + AWS + browser/git) are caught
        # even when padded with unrelated dummy files (anti-dilution hardening).
        self.assertTrue(detects(archive(MIXED_POSITIVE)))
        self.assertFalse(detects(archive(CONTROL)))
        self.assertEqual(len(MIXED_POSITIVE), len(CONTROL))
        boundary = [SSH, GIT, AWS, "one", "two", "three"]
        self.assertTrue(detects(archive(boundary)))
        self.assertTrue(detects(archive([*boundary, "four"])))

    def test_all_family_combinations_and_metadata_noise(self):
        groups = ([SSH], [AWS], [GIT], ["sample/.pypirc"], PAIR)
        for mask in range(1 << len(groups)):
            files = [name for bit, names in enumerate(groups) if mask & (1 << bit)
                     for name in names]
            expect = mask.bit_count() >= 3 and bool(mask & 0b10001)
            filler = [f"doc-{j}" for j in range(len(files))]
            with self.subTest(mask=mask):
                self.assertEqual(detects(archive(files)), expect)
                self.assertEqual(detects(archive(files + filler)), expect)
                self.assertEqual(detects(archive(files + filler + ["one-more"])), expect)

    def test_unsupported_or_ambiguous_names_and_limits(self):
        for name in ("a/../notes", "/absolute", "a//b", r"a\b", "./label", "x" * 1025):
            self.assertFalse(detects(archive([*POSITIVE, name])))
        self.assertFalse(detects(archive(POSITIVE, comment=b"a" * 4097)))
        self.assertTrue(detects(archive(POSITIVE, comment=b"a" * 4096)))
        # Default entry budget (4096) comfortably handles typical multi-hundred-entry jars/wheels/docs
        self.assertGreaterEqual(i._ZIP_ENTRIES, 4096)
        self.assertTrue(detects(archive([*POSITIVE, *[f"dir-{n}/" for n in range(100)]])))
        with patch.object(i, "_ZIP_ENTRIES", 64), patch.object(i, "_ZIP_RESIDENT_ENTRIES", 64):
            folders = [f"dir-{n}/" for n in range(61)]
            self.assertFalse(detects(archive([*POSITIVE, *folders])))
            self.assertTrue(detects(archive([*POSITIVE, *folders[1:]])))

    def test_complete_sample_extends_entry_budget_without_more_reads(self):
        with patch.object(i, "_ZIP_ENTRIES", 32), patch.object(i, "_ZIP_RESIDENT_ENTRIES", 64):
            for count in (32, 33, 64, 65):
                names = [f"unit-{n}/page.xml" for n in range(count)]
                for important in (False, True):
                    if important:
                        names[:len(POSITIVE)] = POSITIVE
                    data = archive(names, compression=zipfile.ZIP_DEFLATED)
                    with self.subTest(count=count, important=important):
                        with patch.object(os, "pread", side_effect=AssertionError("extra I/O")):
                            self.assertEqual(i.archive_inventory(-1, len(data), data),
                                             (important, False) if count <= 64 else None)
                        self.target.write_bytes(data)
                        with self.target.open("rb") as file, patch.object(os, "pread", wraps=os.pread) as read:
                            self.assertEqual(i.archive_inventory(file.fileno(), len(data), data[:16]),
                                             (important, False) if count <= 32 else None)
                            self.assertLessEqual(read.call_count, 34 if count <= 32 else 1)
                            self.assertLessEqual(sum(call.args[1] for call in read.call_args_list), 103382)

    def test_malformed_structures_never_create_evidence(self):
        raw = archive(POSITIVE)
        directory = raw.find(b"PK\x01\x02")
        end = len(raw) - 22
        for index in range(len(raw)):
            self.assertFalse(detects(raw[:index]))
        for pos, value in ((0, 0), (6, 1), (14, 1), (30, 0), (28, 1), (directory, 0),
                           (directory + 8, 1), (directory + 10, 99), (directory + 28, 255),
                           (directory + 34, 1), (directory + 41, 0xa1), (directory + 42, 2),
                           (end + 4, 1), (end + 8, 1), (end + 12, 0), (end + 16, 1)):
            changed = bytearray(raw)
            changed[pos] = value
            with self.subTest(offset=pos):
                self.assertFalse(detects(changed))
        # Matching local and directory names are insufficient for duplicate paths.
        duplicate = archive([SSH, GIT, AWS, "leaf1", "leaf2"]).replace(b"leaf2", b"leaf1")
        self.assertFalse(detects(duplicate))
        second = raw.find(b"PK\x01\x02", directory + 4)
        corrupt = bytearray(raw)
        struct.pack_into("<I", corrupt, second + 42, 0)
        self.assertFalse(detects(corrupt))

    def test_metadata_mutation_bounds(self):
        # Arbitrary bytes inside data or comments cannot prove a member exists.
        # With a complete sample, every access must stay inside that sample.
        rng = random.Random(19)
        with patch.object(os, "pread", side_effect=AssertionError("outside sample")):
            for paths in (POSITIVE, MIXED_POSITIVE, CONTROL):
                raw = archive(paths, comment=b"metadata")
                for _ in range(2048):
                    altered = bytearray(raw)
                    for _ in range(rng.randint(1, 4)):
                        altered[rng.randrange(len(altered))] = rng.randrange(256)
                    self.assertIs(type(detects(altered)), bool)

    def test_independent_verdict_and_ledger_privacy(self):
        data = archive(POSITIVE)
        self.target.write_bytes(data)
        result = ("match", "ClamAV · Inert.Test")
        engine = SimpleNamespace(scan=Mock(return_value=result))
        observer = Mock(return_value=None)
        hits, sha, tag = scanner.inspect_file(self.target, engine, observer)
        self.assertEqual(hits, [("review", i.ARCHIVE_STORES), result])
        self.assertEqual(sha, hashlib.sha256(data).hexdigest())
        self.assertEqual(tag, scanner.stamp(self.target.stat()))
        self.assertFalse(observer.call_args.args[-1])
        engine.scan.assert_called_once()
        self.assertEqual(audit.SIGNALS[i.ARCHIVE_STORES], "archive.private_stores")
        self.assertNotIn("example", str(hits))

    def test_pinned_large_input_read_limits_and_no_extraction(self):
        payload = archive(POSITIVE, label=b"Q" * (scanner.ARCHIVE_BUDGET // len(POSITIVE) + 1000))
        self.target.write_bytes(payload)
        with self.target.open("rb") as stream, patch.object(zipfile, "ZipFile", side_effect=AssertionError), \
             patch.object(os, "pread", wraps=os.pread) as read:
            stream.seek(7)
            self.target.unlink()
            self.target.write_bytes(b"empty")
            hits = scanner.inspect_static(self.target, stream.fileno(), os.fstat(stream.fileno()))
            self.assertEqual(stream.tell(), 7)
            self.assertEqual(hits, [("review", i.ARCHIVE_STORES), ("limit", i.PROBE_OVERSIZE)])
            self.assertLessEqual(len(read.call_args_list), 1 + 2 + i._ZIP_ENTRIES)
            self.assertLessEqual(sum(c.args[1] for c in read.call_args_list),
                                 scanner.SAMPLE + 65536 + 4118 + 65536 + 32 * (30 + 1024))
            self.assertEqual(list(self.root.iterdir()), [self.target])

    def test_short_metadata_read_preserves_signature(self):
        data = archive(POSITIVE, label=b"Q" * (scanner.ARCHIVE_BUDGET // len(POSITIVE) + 1000))
        self.target.write_bytes(data)
        outcome = ("match", "ClamAV · Inert.Test")
        engine = SimpleNamespace(scan=Mock(return_value=outcome))
        original = os.pread

        def short(fd, length, offset):
            return b"" if length == 4118 else original(fd, length, offset)

        with patch.object(os, "pread", side_effect=short):
            hits, _, _ = scanner.inspect_file(self.target, engine)
        self.assertEqual(hits, [("limit", i.ARCHIVE_PARTIAL), outcome])
        self.assertEqual(audit.SIGNALS[i.ARCHIVE_PARTIAL], "coverage.archive_directory")
        engine.scan.assert_called_once()

    def test_early_and_full_reviews_deduplicate_without_action(self):
        data = archive(POSITIVE)
        self.target.write_bytes(data)
        with patch.object(events, "STATE", self.root / "state"):
            log = events.Log()
            self.addCleanup(log.db.close)
            early = monitor.EarlyReview(log.emit)
            worker = monitor.Scans(None, log.emit)
            worker.settings = dict(preferences.DEFAULTS, auto_quarantine=True, pause_process=True)
            worker.responder = log
            with patch.object(monitor.response, "request") as request, \
                 patch.object(os, "pread", wraps=os.pread) as read:
                early.inspect(self.target)
                self.assertTrue(early.urgent.is_set())
                self.assertEqual(len(read.call_args_list), 1)
                worker.check(self.target, SimpleNamespace(scan=lambda fd: None))
                request.assert_not_called()
            row, = log.recent()
            self.assertEqual(row[1:5], ("review", str(self.target), i.ARCHIVE_STORES,
                                         hashlib.sha256(data).hexdigest()))
            self.assertTrue(log.integrity()["valid"])
            self.assertEqual(self.target.read_bytes(), data)

    def test_early_skips_prefix_and_stale_identity(self):
        data = archive(POSITIVE)
        self.target.write_bytes(data + bytes(scanner.SAMPLE))
        emit = Mock()
        early = monitor.EarlyReview(emit)
        with patch.object(os, "pread", wraps=os.pread) as read:
            early.inspect(self.target)
            self.assertEqual(len(read.call_args_list), 1)
        emit.assert_not_called()
        self.target.write_bytes(data)

        def replace(*args):
            new = self.root / "next"
            new.write_bytes(b"ordinary")
            new.replace(self.target)
            return True

        with patch.object(i, "archive_stores", side_effect=replace):
            early.inspect(self.target)
        emit.assert_not_called()


if __name__ == "__main__":
    unittest.main()
