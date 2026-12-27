#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Benign path events and in-memory procfs fixtures. No live process reads."""
import io
import os
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import adaptive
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


class ProcessTelemetry(unittest.TestCase):
    ID = ("23", b"901", "/usr/bin/example")
    MAP = b"7f001000-7f002000 r-xp 00000000 08:01 123 /usr/bin/example\n"
    IO = b"rchar: 123\nwchar: 456\nsyscr: 2\n"

    def setUp(self):
        self.reviews = []
        self.p = b.Processes(lambda *args, **_kw: self.reviews.append(args), [])
        self.p.baseline = adaptive.Baseline()

    def probe(self, counters=IO, maps=MAP, threads=b"1", hits=None):
        paths = []

        def reading(path, mode):
            name = path.split("/")[-1]
            paths.append(name)
            data = {"maps": maps, "io": counters,
                    "stat": b"(fixture) " + b"0 " * 17 + threads + b" 0 " + self.ID[1]}[name]
            if data is None:
                raise PermissionError("fixture")
            return io.BytesIO(data)

        with patch("builtins.open", new=reading), \
             patch.object(b, "fd_observations", return_value=({}, False)) as fds, \
             patch.object(b.os, "readlink", return_value=self.ID[2]), \
             patch.object(b.os, "stat", return_value=SimpleNamespace(st_uid=os.getuid())), \
             patch.object(b, "mapping_rules", return_value=hits or set()):
            self.p.inspect_mappings({self.ID})
        return paths, fds.call_count

    def test_complete_observation_can_train(self):
        paths, calls = self.probe(b"rchar: 0\nwchar: 0\n")
        self.assertEqual((paths.count("io"), calls), (1, 1))
        self.assertEqual(self.p.baseline.models["process"].samples, 1)
        self.assertFalse(self.p.stats["unavailable"] or self.p.stats["partial"] or self.reviews)

    def test_missing_counters_do_not_train_or_stop_independent_checks(self):
        for counters in (None, b"", b"rchar: 123\n", b"wchar: 456\n",
                         b"rchar: -5\nwchar: 1\n", b"rchar: reading\nwchar: 1\n",
                         self.IO + b"rchar: 4\n", self.IO + b" " * 2048,
                         b"rchar: 18446744073709551616\nwchar: 1\n"):
            with self.subTest(counters=counters and counters[:48]):
                before = self.p.stats["unavailable"]
                paths, calls = self.probe(counters)
                self.assertEqual((paths.count("io"), calls), (1, 1))
                self.assertEqual(self.p.stats["unavailable"], before + 1)
                self.assertFalse(self.p.baseline.seen)
                self.assertEqual(self.p.baseline.models["process"].samples, 0)

    def test_disabled_learning_avoids_io_reads(self):
        self.p.baseline = None
        paths, calls = self.probe(None)
        self.assertNotIn("io", paths)
        self.assertEqual(calls, 1)
        self.assertEqual(self.p.stats["unavailable"], 0)

    def test_deltas_resume_only_from_complete_counters(self):
        score = self.p.baseline = Mock()
        score.score.return_value = False
        self.probe()
        self.probe(None)
        self.probe(b"rchar: 222\nwchar: 600\n")
        self.assertEqual(score.score.call_count, 1)
        self.probe(b"rchar: 232\nwchar: 615\n")
        self.assertEqual(score.score.call_count, 2)
        self.assertEqual(score.score.call_args.args[2][7:9], [adaptive.scale(10), adaptive.scale(15)])
        self.probe(b"rchar: 233\nwchar: 1\n")
        self.assertEqual(score.score.call_count, 2)
        self.assertEqual(self.p.stats["unavailable"], 2)

    def test_missing_pass_does_not_inflate_next_delta(self):
        self.p.baseline = Mock()
        self.p.baseline.score.return_value = False
        self.probe()
        self.probe(maps=None)
        self.probe(b"rchar: 7000\nwchar: 7100\n")
        self.assertEqual(self.p.baseline.score.call_count, 1)
        self.probe(b"rchar: 7000\nwchar: 7101\n")
        self.assertEqual(self.p.baseline.score.call_args.args[2][7:9], [0., adaptive.scale(1)])

    def test_first_complete_map_after_partial_does_not_imply_new_code(self):
        self.p.baseline = Mock()
        self.p.baseline.score.return_value = False
        self.probe(maps=b"")
        self.probe()
        self.assertEqual(self.p.baseline.score.call_count, 1)
        self.assertEqual(self.p.baseline.score.call_args.args[2][11], 0.)

    def test_invalid_threads_exclude_observation(self):
        for count in (b"-1", b"0", b"unknown"):
            with self.subTest(count=count):
                self.probe(threads=count)
                self.assertFalse(self.p.baseline.seen)
        self.assertEqual(self.p.stats["unavailable"], 3)

    def test_missing_mapping_rows_are_partial_and_preserve_independent_checks(self):
        for data in (b"", b"7f001000-7f002000 r-xp", self.MAP + b"x" * b.MAP_LIMIT):
            with self.subTest(size=len(data)):
                _, calls = self.probe(maps=data)
                self.assertEqual(calls, 1)
                self.assertFalse(self.p.baseline.seen)
        self.assertEqual(self.p.stats["partial"], 3)

    def test_partial_map_does_not_repeat_previous_observation(self):
        self.probe(hits={"fixture review"})
        self.probe(maps=b"")
        self.probe(hits={"fixture review"})
        self.assertEqual(len(self.reviews), 1)
        self.probe()
        self.probe(hits={"fixture review"})
        self.assertEqual(len(self.reviews), 2)


def measure():
    """One opt-in CPU replay. Use fresh processes in alternating order for pairs."""
    import json
    import tempfile
    import time
    import events
    from test_adaptive_restart import process, routine

    def timed(count, callback):
        start = time.process_time_ns()
        callback(count)
        return round((time.process_time_ns() - start) / count / 1000, 3)

    result = {}
    for name, distinct, mask in (("repeat", 12, b.CLOSE_WRITE), ("bulk", 4000, b.CLOSE_WRITE),
                                 ("cleanup", 4000, b.DELETE)):
        def changes(count):
            watch = b.Changes(lambda *args: None)
            paths = [Path(f"note{i}.txt" if i % 2 == 0 else f"note{i}.md") for i in range(distinct)]
            for i in range(count):
                watch.record(paths[i % distinct], i * .0001, mask)

        result[name] = timed(4000, changes)

    vectors = [routine(i) for i in range(32)]
    for name, train in (("inference", False), ("learn", True)):
        def score(count):
            now = [1.]
            with patch.object(adaptive.time, "monotonic", lambda: now[0]):
                profile = adaptive.Baseline()
                for i in range(count):
                    if i % 16 == 0:
                        now[0] += 60
                    profile.score("file", i, vectors[i % 32], train or i < 192, "balanced")

        result[name] = timed(2400, score)

    def reading(path, mode):
        return io.BytesIO(ProcessTelemetry.IO if path.endswith("/io") else b"(fixture) " + b"0 " * 17 + b"1 0 901")

    user = SimpleNamespace(st_uid=os.getuid())
    with patch("builtins.open", new=reading), \
         patch.object(b, "fd_observations", new=lambda *args: ({}, False)), \
         patch.object(b.os, "readlink", new=lambda name: ProcessTelemetry.ID[2]), \
         patch.object(b.os, "stat", new=lambda *args: user):
        for name, enabled in (("process_on", True), ("process_off", False)):
            def dynamic(count):
                p = b.Processes(lambda *args: None, [])
                p.baseline = adaptive.Baseline() if enabled else None
                for _ in range(count):
                    p.dynamic(ProcessTelemetry.ID, ProcessTelemetry.MAP, set())

            result[name] = timed(2000, dynamic)

    now = [1.]
    with tempfile.TemporaryDirectory() as tmp, patch.object(events, "STATE", Path(tmp)), \
         patch.object(adaptive.time, "monotonic", lambda: now[0]):
        profile = adaptive.Baseline()
        for i in range(200):
            profile.models["file"].observe(vectors[i % 32], True, "balanced")
            profile.models["process"].observe(process(i), True, "balanced")
        for model in profile.models.values():
            model.age = 1800.
        profile.checkpoint(True)

        def save(count):
            for _ in range(count):
                now[0] += 60
                profile.checkpoint(True)

        result["save"] = timed(80, save)
        raw = (Path(tmp) / adaptive.MODEL).read_bytes()
        result["bytes"] = len(raw)

        def reload(count):
            for _ in range(count):
                adaptive.Baseline.from_disk(json.loads(raw))

        result["reload"] = timed(80, reload)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    if sys.argv[1:] == ["--measure"]:
        measure()
    else:
        unittest.main()
