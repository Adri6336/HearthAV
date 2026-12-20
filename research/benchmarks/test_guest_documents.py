#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Test guest accounting in isolation. Never import HearthAV or start a real monitor."""
from collections import Counter
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guest_documents as bench


def snapshot(**changes):
    fields = dict(active=True, coverage_incomplete=False, sensitivity="balanced",
                  event_overflows=0, total_signals=0, major_count=0, armed_cold_files=48,
                  attribution_timeouts=0, requested_listeners=0, active_listeners=0,
                  active_pillars=[], private_field="PRIVATE-MARKER")
    fields.update(changes)
    return fields


class Journal:
    """One synthetic entry per rule for deduplication checks."""
    def __init__(self, *, desktop):
        if desktop:
            raise AssertionError
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE events(rule_id TEXT PRIMARY KEY, level TEXT)")

    def integrity(self):
        return {"valid": True}

    def emit(self, level, path, reason, rule_id):
        self.db.execute("INSERT OR IGNORE INTO events VALUES(?,?)", (rule_id, level))

    def recent(self, limit):
        return list(self.db.execute("SELECT 0,level,'PRIVATE-MARKER' FROM events LIMIT ?", (limit,)))

    def close(self):
        self.db.close()


class Simulated:
    """One pipe readiness event represents six observations and two major requests."""
    def __init__(self, emit, *, active_sockets):
        if active_sockets:
            raise AssertionError
        self.emit = emit
        self.read, self.write = os.pipe()
        self.done = False
        self.ready = False

    def refresh_cold_pool(self, now, *, force):
        self.ready = force

    def summary(self):
        if self.done:
            return snapshot(total_signals=6, major_count=2, active_pillars=["cold_real"],
                            attribution_timeouts=1)
        return snapshot(active=self.ready)

    def select_fds(self):
        os.write(self.write, b".")
        return [self.read]

    def poll(self):
        if not self.done and bench.select.select([self.read], [], [], 0)[0]:
            os.read(self.read, 1)
            for _ in range(4):
                self.emit("review", "PRIVATE-MARKER", "PRIVATE-MARKER", rule_id="deception.cold_sweep")
            for _ in range(2):
                self.emit("match", "PRIVATE-MARKER", "PRIVATE-MARKER", rule_id="deception.major")
            self.done = True

    def close(self):
        os.close(self.read)
        os.close(self.write)


def mock_component(source, home, n, reads, ready, finished):
    # Every dependency in the child is inert, including the event source.
    modules = {"scanner": SimpleNamespace(HOME=home), "events": SimpleNamespace(STATE=home/"state", Log=Journal),
               "deception": SimpleNamespace(DeceptionManager=Simulated)}
    with patch.dict(sys.modules, modules), patch.object(bench, "guest"), patch.object(bench, "QUIET", .01):
        return bench.production(source, home, n, reads, ready, finished)


class GuestDocuments(unittest.TestCase):
    def test_guest_guard(self):
        for uid, vm, valid in ((0, b"kvm", False), (1000, b"none", False),
                               (1000, b"qemu", True), (1000, b"kvm", True)):
            with self.subTest(uid=uid, vm=vm), patch.object(os, "getuid", return_value=uid), \
                    patch.object(os, "geteuid", return_value=uid), patch.object(
                        bench.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=vm)):
                if valid:
                    bench.guest()
                else:
                    with self.assertRaises(bench.Invalid):
                        bench.guest()

    def test_work_stays_in_prepared_list(self):
        for partition, counts in (("discovery", (0, 1, 12, 96, 96)), ("validation", (0, 1, 20, 144, 144))):
            for task, expected in zip(bench.TASKS, counts):
                with self.subTest(partition=partition, task=task), tempfile.TemporaryDirectory() as tmp:
                    home = Path(tmp)
                    documents, reads = bench.prepare(home, partition, task)
                    self.assertEqual(reads, expected)
                    self.assertTrue(all(len(data) == 2048 for _, data, _ in documents))
                    extra = home/"Documents"/"Unrelated note.txt"
                    extra.write_text("A note outside the workload.")
                    with patch.object(os, "open", wraps=os.open) as opened:
                        self.assertEqual(bench.work(documents, reads, task), expected)
                    self.assertEqual([call.args[0] for call in opened.call_args_list],
                                     [row[0] for row in documents[:expected]])

    def test_changed_input_aborts_before_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            documents, count = bench.prepare(Path(tmp), "discovery", "lookup")
            documents[0][0].write_text("New schedule.")
            with patch.object(os, "open") as opened, self.assertRaisesRegex(bench.Invalid, "document_changed"):
                bench.work(documents, count, "lookup")
            opened.assert_not_called()

    def test_missing_status_and_gaps_are_not_quiet(self):
        for changes in (dict(active=False), dict(event_overflows=1), dict(total_signals=None),
                        dict(coverage_incomplete=True), dict(requested_listeners=1), dict(active_listeners=1)):
            fake = SimpleNamespace(summary=lambda: snapshot(**changes))
            with self.subTest(**changes), self.assertRaises(bench.Invalid):
                bench.status(fake)

    def test_legacy_status_remains_unscored(self):
        legacy = snapshot()
        for field in ("coverage_incomplete", "attribution_timeouts", "event_overflows", "requested_listeners"):
            del legacy[field]
        with self.assertRaisesRegex(bench.Invalid, "coverage"):
            bench.status(SimpleNamespace(summary=lambda: legacy))

    def test_summary_does_not_count_observations_as_files(self):
        activity = dict(rows=2, reviews=1, urgent=1)
        for n, reads, expected in ((144, 144, [48, 48]), (96, 12, [0, 12])):
            result = bench.summarize(n, reads, snapshot(), snapshot(total_signals=8, major_count=None),
                                     Counter(document=8, major=1), Counter(document=1, major=1), activity)
            self.assertEqual(result["overlap"], expected)
            self.assertIsNone(result["counter_major"])
            self.assertEqual(result["major_requests"], 1)
            self.assertEqual(result["issues"], [])

    def test_counter_and_history_mismatches(self):
        row = bench.summarize(96, 96, snapshot(), snapshot(major_count=1),
                              Counter(), Counter(document=1), dict(rows=0, urgent=0, reviews=0))
        self.assertEqual(set(row["issues"]), {"major_mismatch", "history_mismatch",
                                              "activity_mismatch", "no_signal_with_exposure"})

    def test_component_mock_and_private_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = bench.trial(Path(tmp), Path(tmp), "discovery", "catalog", mock_component)
        self.assertNotIn("invalid", result)
        self.assertEqual(result["issues"], [])
        self.assertEqual((result["signals"], result["document_reviews"], result["major_requests"]), (6, 4, 2))
        self.assertEqual((result["unique_document"], result["unique_major"]), (1, 1))
        self.assertEqual(result["activity"], dict(rows=2, urgent=1, reviews=1))
        self.assertEqual(result["attribution_timeouts"], 1)
        self.assertIsNone(result["notifications_observed"])
        for marker in ("PRIVATE-MARKER", tmp, "Minutes", "Volume"):
            self.assertNotIn(marker, json.dumps(result))

    def test_child_error_redacted(self):
        def failure(*args):
            raise RuntimeError("PRIVATE-MARKER")
        with tempfile.TemporaryDirectory() as tmp:
            result = bench.trial(Path(tmp), Path(tmp), "discovery", "lookup", failure)
        self.assertEqual(result["invalid"], "component_error")
        self.assertNotIn("PRIVATE-MARKER", json.dumps(result))

    def test_child_timeout_is_bounded(self):
        def delayed(*args):
            time.sleep(5)
        with tempfile.TemporaryDirectory() as tmp, patch.object(bench, "DEADLINE", .05):
            with self.assertRaisesRegex(bench.Invalid, "trial_timeout"):
                bench.trial(Path(tmp), Path(tmp), "discovery", "lookup", delayed)


if __name__ == "__main__":
    unittest.main()
