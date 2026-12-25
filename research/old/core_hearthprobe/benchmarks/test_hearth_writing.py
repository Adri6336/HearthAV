#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Positive accounting controls for the writing harness with inert stand-ins."""
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hearth_writing as bench


class History:
    """Retain one row per simulated finding and revision, in memory only."""
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE events(level,reason,revision,UNIQUE(level,reason,revision))")

    def emit(self, level, path, reason, revision):
        self.db.execute("INSERT OR IGNORE INTO events VALUES(?,?,?)", (level, reason, revision))
        return True

    def integrity(self):
        return {"valid": True}

    def recent(self, count):
        return list(self.db.execute("SELECT level FROM events LIMIT ?", (count,)))


def scanner(calls=1):
    def inspect_file(path, reader):
        with path.open("rb") as doc:
            for _ in range(calls):
                reader.scan(doc.fileno())
            revision = doc.read()
        findings = [("review", "Proofread private example"), ("review", "Review edits"),
                    ("limit", "Incomplete example")]
        return findings, revision, path.stat().st_size

    return SimpleNamespace(inspect_file=inspect_file, stamp=lambda info: info.st_size,
                           incomplete=lambda findings: any(level == "limit" for level, _ in findings))


class WritingTests(unittest.TestCase):
    def test_corpus(self):
        info = bench.validate()
        self.assertEqual(info["discovery"], dict(seed=20261220, files=96, crc32="6282d12b",
                                                 version_bytes=[51719, 51719]))
        self.assertEqual(info["holdout"], dict(seed=20261221, files=144, crc32="e0febcdb",
                                               version_bytes=[76187, 76187]))

    def test_no_descriptor_or_extra_calls_invalidate_measurement(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/"Agenda.txt"
            path.write_bytes(b"Bring a notebook.")
            for count in (0, 2):
                with self.subTest(count=count), self.assertRaisesRegex(ValueError, "Incomplete file check"):
                    bench.check_file(scanner(count), path, b"Bring a notebook.")
            with self.assertRaisesRegex(ValueError, "Unexpected descriptor bytes"):
                bench.check_file(scanner(), path, b"Bring two notebooks.")

    def test_review_and_gap_counts_survive_repetition(self):
        log = History()
        self.addCleanup(log.db.close)
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)/"Private notes.txt"
            pair = [b"Tea at noon.", b"Tea at one."]
            files = [(("Example", "office", path.name), path, pair)]
            for revision, new, stored in ((0, 3, 3), (0, 0, 3), (1, 3, 6)):
                path.write_bytes(pair[revision])
                _, row = bench.measure(scanner(), lambda level, _: (None, level), log, files, revision)
                self.assertEqual((row["new_rows"], row["stored_rows"]), (new, stored))
                self.assertEqual((row["review_requests"], row["all_requests"]), (2, 3))
                self.assertEqual((row["affected_files"], row["affected_projects"]), (1, 1))
                self.assertEqual(row["requests_by_family_rule"], {"office/review": 2, "office/limit": 1})
                self.assertEqual(row["file_counts"], dict(review=1, limit=1, error=0, match=0, gap=1))
                for private in (root, path.name, "private example", "Tea at"):
                    self.assertNotIn(private, json.dumps(row))


if __name__ == "__main__":
    unittest.main()
