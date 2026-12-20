#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Benign path events and in-memory procfs fixtures. No live process reads."""
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import behavior as b
import inspection
import preferences


class DocumentWindows(unittest.TestCase):
    def setUp(self):
        self.reviews = []
        self.watch = b.Changes(lambda *args: self.reviews.append(args))

    def test_repeated_saves_preserve_distinct_count_at_every_setting(self):
        for threshold in preferences.CHOICES["burst_count"]:
            for copies in (0, 301):
                with self.subTest(threshold=threshold, copies=copies):
                    reviews = []
                    watch = b.Changes(lambda *args: reviews.append(args[-1]))
                    watch.threshold = threshold
                    files = [Path(f"report{n}.txt") for n in range(threshold)]
                    for path in files[:-1]:
                        watch.record(path, 0, b.CLOSE_WRITE)
                    for _ in range(copies):
                        watch.record(files[-2], 2, b.CLOSE_WRITE)
                    watch.record(files[-1], 9, b.CLOSE_WRITE)
                    short = [s for s in reviews if s.startswith(f"At least {threshold} documents changed")]
                    self.assertEqual(len(short), 1)
                    self.assertEqual(reviews.count(inspection.SLOW_RANSOMWARE), int(threshold >= 45))

    def test_duplicate_refresh_and_inclusive_expiry(self):
        self.watch.threshold = 3
        for name, at in (("old", 0), ("kept", 0), ("kept", 1), ("new", 11)):
            self.watch.record(Path(name + ".md"), at, b.CLOSE_WRITE)
        self.assertFalse(self.reviews)
        self.watch.record(Path("final.md"), 11, b.MOVED_TO)
        self.assertEqual(len(self.reviews), 1)
        for n in range(400):
            self.watch.record(Path("final.md"), 11.1, b.CLOSE_WRITE)
        self.assertEqual(len(self.reviews), 1)

    def test_fast_distinct_counters_expire_and_stay_bounded(self):
        for i in range(4):
            path = Path(f"report{i}.txt.note")
            self.watch.record(path, 0 if not i else 2.1, b.CLOSE_WRITE)
            self.watch.record(path, 2.1 if i else 0, b.MOVED_TO)
        self.assertFalse(self.reviews)
        self.watch.record(Path("extra.txt.note"), 4.1, b.MOVED_TO)
        self.assertEqual(self.reviews[-1][-1], inspection.EXTENSION_RUSH)
        for i in range(600):
            self.watch.record(Path(f"page{i}.md"), 5, b.DELETE)
        self.assertFalse(any(s == inspection.DESTRUCTIVE_RUSH for _, _, s in self.reviews))
        self.watch.record(Path("book.pdf"), 5, b.DELETE)
        self.assertEqual(self.reviews[-1][-1], inspection.DESTRUCTIVE_RUSH)
        self.assertLessEqual(len(self.watch.recent), 300)
        self.assertLessEqual(len(self.watch.fast), 128)
        self.assertLessEqual(len(self.watch.slow), 512)

    def test_fast_eviction_drops_obsolete_suffix(self):
        self.watch.record(Path("old.pdf"), 3, b.DELETE)
        for i in range(128):
            self.watch.record(Path(f"page{i}.txt.tag{i}"), 3, b.MOVED_TO)
        for i in range(8):
            self.watch.record(Path(f"page{i}.md"), 3, b.MOVED_FROM)
        self.assertFalse(self.reviews)
        self.watch.record(Path("second.txt"), 3, b.MOVED_FROM)
        self.assertEqual(self.reviews[-1][-1], inspection.DESTRUCTIVE_RUSH)


if __name__ == "__main__":
    unittest.main()
