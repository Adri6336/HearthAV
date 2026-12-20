#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic local extension trees, with no browser, network or browsing data."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import browser as b
import events
import preferences


class Coverage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.ext = self.home / ".config/chromium/Default/Extensions/example/1"
        self.ext.mkdir(parents=True)
        self.state = self.home / "state"
        self.state.mkdir(mode=0o700)
        for module in (events, preferences):
            hook = patch.object(module, "STATE", self.state)
            hook.start()
            self.addCleanup(hook.stop)
        self.messages, self.scans = [], []
        self.watch = self.observer()

    def observer(self):
        return b.Browser(lambda *args: self.messages.append(args),
                         lambda *args: self.scans.append(args), self.home)

    def populate(self, count=32):
        paths = [self.ext / f"item-{n}.js" for n in range(count)]
        for path in paths:
            path.write_text("// local fixture")
        return paths

    def collect(self):
        list(self.watch.check())
        return self.watch.status

    def deny(self, folder):
        original = b.pinned

        def access(path):
            if path == folder:
                raise PermissionError("temporary fixture error")
            return original(path)

        return patch.object(b, "pinned", new=access)

    def changes(self):
        return [row[1] for row in self.messages if row[0] == "change"]

    def finish(self, now, economy=True):
        for _ in range(30):
            if self.watch.iterator is None:
                return
            self.watch.step(True, now, economy)
        self.fail("Fixture walk did not complete")

    def test_reset_and_reenable_invalidate_previous_state(self):
        paths = self.populate(48)
        self.collect()
        for action in ("reset", "off"):
            with self.subTest(action=action):
                self.scans.clear()
                if action == "reset":
                    self.watch.reset()
                    self.assertEqual(self.watch.status["state"], "pending")
                else:
                    self.watch.step(False, 10, True)
                    self.assertEqual(self.watch.status["state"], "off")
                with patch.object(b.time, "monotonic", return_value=10.):
                    self.watch.step(True, 20, True)
                    self.assertIsNotNone(self.watch.iterator)
                    self.assertEqual(self.watch.status, dict(state="pending", files=0, gaps=0))
                    self.finish(21)
                self.assertEqual(self.watch.status["state"], "observed")
                self.assertCountEqual([row[0] for row in self.scans], paths)
                self.assertFalse(self.changes())
                self.assertEqual(self.watch.next_at, 321)
                self.watch.step(True, 320, True)
                self.assertIsNone(self.watch.iterator)

    def test_report_known_gap_before_long_walk_completes(self):
        self.populate(48)
        self.collect()
        original = b.regular
        attempts = []

        def access(path):
            attempts.append(path)
            if len(attempts) == 1:
                raise PermissionError("fixture")
            return original(path)

        with patch.object(b, "regular", new=access), patch.object(b.time, "monotonic", return_value=10.):
            self.watch.step(True, 20, True)
            self.assertIsNotNone(self.watch.iterator)
            self.assertTrue(attempts)
            self.assertEqual(self.watch.status, dict(state="partial", files=len(attempts)-1, gaps=1))
            self.watch.reset()
            self.assertEqual(self.watch.status["gaps"], 1)
            self.watch.step(True, 21, True)
            self.finish(22)
        self.assertEqual(self.watch.status["state"], "observed")
        self.assertEqual(self.watch.status["gaps"], 0)

    def test_disable_mid_walk_releases_iterator_and_resumes_from_start(self):
        self.populate(48)
        self.collect()
        with patch.object(b.time, "monotonic", return_value=10.):
            self.watch.step(True, 30, True)
            self.assertIsNotNone(self.watch.iterator)
            self.assertEqual(self.watch.status["state"], "observed")
            self.watch.step(False, 31, True)
            self.assertIsNone(self.watch.iterator)
            self.scans.clear()
            self.watch.step(True, 32, True)
            self.finish(33)
        self.assertEqual(len(self.scans), 48)
        self.assertFalse(self.changes())

    def test_restore_skipped_subtree_without_false_changes(self):
        paths = self.populate()
        self.collect()
        self.scans.clear()
        with self.deny(self.ext):
            report = self.collect()
        self.assertEqual((report["state"], report["files"], report["gaps"]), ("partial", 0, 1))
        self.assertFalse(self.scans)
        self.assertEqual(self.collect()["files"], len(paths))
        self.assertFalse(self.changes())
        self.assertCountEqual([row[0] for row in self.scans], paths)
        self.scans.clear()
        self.collect()
        self.assertFalse(self.scans)

    def test_partial_walk_retains_unseen_and_updates_seen_across_restart(self):
        paths = self.populate(4)
        other = self.ext.parent / "second" / "more.js"
        other.parent.mkdir()
        other.write_text("// initial")
        self.collect()
        other.write_text("// new revision")
        with self.deny(self.ext):
            self.assertEqual(self.collect()["files"], 1)
            self.assertEqual(self.collect()["files"], 1)
        self.assertEqual(self.changes(), [other])
        stored = json.loads((self.state / b.CHECKPOINT).read_bytes())
        self.assertEqual(len(stored), 5)
        self.assertNotIn("example", json.dumps(stored))
        self.watch = self.observer()
        paths[0].write_text("// changed during the gap")
        paths[1].unlink()
        self.assertEqual(self.collect()["files"], 4)
        self.assertEqual(self.changes(), [other, paths[0]])
        self.assertEqual(len(self.watch.checkpoint), 4)

    def test_failed_first_walk_does_not_establish_an_empty_reference(self):
        self.populate(4)
        with self.deny(self.ext):
            self.assertEqual(self.collect()["state"], "partial")
        self.assertFalse((self.state / b.CHECKPOINT).exists())
        self.assertEqual(self.collect()["state"], "observed")
        self.assertFalse(self.changes())

    def test_failed_write_retries_without_duplicate_activity(self):
        self.collect()
        original = (self.state / b.CHECKPOINT).read_bytes()
        path, = self.populate(1)
        with patch.object(events, "save", side_effect=OSError("temporary storage error")) as save:
            for _ in range(2):
                self.assertEqual(self.collect()["state"], "partial")
            self.assertEqual(save.call_count, 2)
        self.assertEqual((self.state / b.CHECKPOINT).read_bytes(), original)
        self.assertEqual(self.collect()["state"], "observed")
        self.assertEqual(self.changes(), [path])
        self.assertEqual(len(self.scans), 1)
        self.assertEqual(len(json.loads((self.state / b.CHECKPOINT).read_bytes())), 1)

    def test_retry_interrupted_resubmission(self):
        path, = self.populate(1)
        self.collect()
        self.scans.clear()
        self.watch.reset()
        with patch.object(self.watch, "submit", side_effect=OSError("queue unavailable")):
            self.assertEqual(self.collect()["state"], "partial")
        self.assertEqual(self.collect()["state"], "observed")
        self.assertEqual([row[0] for row in self.scans], [path])
        self.assertFalse(self.changes())

    def test_failed_read_preserves_the_last_disk_reference(self):
        self.populate(2)
        self.collect()
        original = (self.state / b.CHECKPOINT).read_bytes()
        self.watch = self.observer()
        added = self.ext / "extra.js"
        added.write_text("// added while observer was stopped")
        with patch.object(preferences, "private_json", side_effect=PermissionError("fixture")):
            self.assertEqual(self.collect()["state"], "partial")
        self.assertEqual((self.state / b.CHECKPOINT).read_bytes(), original)
        self.assertEqual(self.collect()["state"], "observed")
        self.assertEqual(self.changes(), [added])


if __name__ == "__main__":
    unittest.main()
