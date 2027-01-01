#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic local extension trees, with no browser, network or browsing data."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401

import browser as b
import events
import preferences
from scanner import stamp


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

    def test_packaged_and_sandboxed_profile_layouts_and_scope(self):
        selected = set()
        for relative in b.CHROMIUM:
            base = self.home / relative
            selected.add(base / "NativeMessagingHosts" / "helper.json")
            for profile in ("Default", "Guest Profile", "Profile 1"):
                directory = base / profile
                directory.mkdir(parents=True, exist_ok=True)
                for name in ("History", "Cookies", "Login Data"):
                    (directory / name).write_text("excluded fixture")
                prefs = directory / "Preferences"
                prefs.write_text("{}")
                selected.add(prefs)
                extension = directory / "Extensions" / "sample" / "1"
                selected.update(extension / name for name in ("manifest.json", "sample.js", "example.mjs", "math.wasm"))
        for relative in b.FIREFOX:
            base = self.home / relative
            selected.add(base / "native-messaging-hosts" / "helper.json")
            profile = base / "firefox" / "fixture.default"
            profile.mkdir(parents=True)
            (profile / "places.sqlite").write_text("excluded fixture")
            (profile / "logins.json").write_text("excluded fixture")
            selected.add(profile / "extensions" / "example.xpi")
            selected.add(profile / "extensions" / "sample" / "manifest.json")
        for path in selected:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{}")
        with patch.object(b, "regular", wraps=b.regular) as read:
            report = self.collect()
        self.assertEqual((report["state"], report["files"]), ("observed", len(selected)))
        self.assertCountEqual([item.args[0] for item in read.call_args_list], selected)
        self.assertCountEqual([row[0] for row in self.scans], {p for p in selected if p.name != "Preferences"})
        self.assertFalse(self.messages)

    def test_exact_manifest_budget_and_oversize_do_not_expand_reads(self):
        path = self.ext / "manifest.json"
        path.write_bytes(b"{}".ljust(b.MAX_MANIFEST))
        with patch.object(b.os, "pread", wraps=b.os.pread) as read:
            self.assertEqual(self.collect()["state"], "observed")
            path.write_bytes(b"{}".ljust(b.MAX_MANIFEST + 1))
            self.assertEqual(self.collect()["state"], "partial")
            self.watch.reset()
            self.assertEqual(self.collect()["state"], "partial")
        self.assertEqual(read.call_count, 1)
        self.assertEqual(read.call_args.args[1], b.MAX_MANIFEST)
        self.assertEqual([row[2] for row in self.scans], [b.MAX_MANIFEST, b.MAX_MANIFEST + 1, b.MAX_MANIFEST + 1])

    def test_depth_limit_reports_only_in_scope_files(self):
        folder = self.ext.joinpath(*["level"] * 8)
        (folder / "extra").mkdir(parents=True)
        allowed = folder / "outer.js"
        allowed.write_text("// at depth ten")
        (folder / "extra" / "inner.js").write_text("// beyond depth ten")
        self.assertEqual(self.collect()["state"], "partial")
        self.assertEqual([row[0] for row in self.scans], [allowed])

    def test_count_one_unit_per_entry_for_ordinary_code_and_bridges(self):
        self.populate(48)
        bridge = self.home / ".config/chromium/NativeMessagingHosts"
        bridge.mkdir()
        for n in range(12):
            (bridge / f"example{n}.json").write_text("{}")
        with patch.object(b.time, "monotonic", return_value=0.):
            self.watch.step(True, 0, False)
        self.assertIsNone(self.watch.iterator)
        self.assertEqual(len(self.scans), 60)
        self.assertEqual(self.watch.status["state"], "observed")

    def test_entry_failures_respect_step_budget(self):
        class Entry:
            name = "gone.js"

            def stat(self, *, follow_symlinks):
                raise problem("fixture")

        for problem in (FileNotFoundError, PermissionError):
            with self.subTest(problem=problem.__name__):
                watch = self.observer()
                try:
                    with patch.object(b.os, "scandir") as listing, \
                         patch.object(b.time, "monotonic", return_value=0.):
                        listing.return_value.__enter__.return_value = [Entry()] * 120
                        watch.step(True, 0, True)
                        self.assertEqual(watch.entries, 32)
                        self.assertEqual(watch.gaps, 32 if problem is PermissionError else 0)
                        self.assertIsNotNone(watch.iterator)
                finally:
                    watch.reset()

    def test_time_guard_yields_between_work_units(self):
        self.populate(50)
        with patch.object(b.time, "monotonic", side_effect=[0., .006]):
            self.watch.step(True, 0, False)
        self.assertIsNotNone(self.watch.iterator)
        self.assertEqual(self.watch.entries, 1)
        self.watch.reset()

    def test_eligible_file_budget_counts_failed_reads(self):
        self.populate(7)
        original = b.regular
        attempted = []

        def read(path):
            attempted.append(path)
            if len(attempted) <= 3:
                raise PermissionError("fixture")
            return original(path)

        with patch.object(b, "MAX_FILES", 4), patch.object(b, "regular", new=read):
            report = self.collect()
        self.assertEqual(len(attempted), 4)
        self.assertEqual((report["files"], report["gaps"]), (1, 4))
        self.assertEqual(len(self.scans), 1)

    def test_eligible_limit_is_inclusive_and_retention_bounded(self):
        self.populate(4)
        with patch.object(b, "MAX_FILES", 4):
            self.assertEqual(self.collect()["state"], "observed")
            (self.ext / "extra.js").write_text("// extra")
            self.assertEqual(self.collect()["state"], "partial")
            self.assertEqual(len(self.watch.checkpoint), 4)
            self.assertLessEqual(len(self.watch.retry), 4)

    def test_special_file_with_code_name_is_a_gap_without_opening(self):
        os.mkfifo(self.ext / "empty.js")
        with patch.object(b, "regular", side_effect=AssertionError("must skip special files")):
            report = self.collect()
        self.assertEqual((report["state"], report["files"], report["gaps"]), ("partial", 0, 1))
        self.assertFalse(self.scans)

    def test_incomplete_permission_fields_report_gaps_without_losing_scans(self):
        path = self.ext / "manifest.json"
        for index, entry in enumerate(({"permissions": ["activeTab", None]},
                                       {"host_permissions": [None]}, {"content_scripts": [None]},
                                       {"content_scripts": [{"matches": [None]}]}), start=1):
            with self.subTest(entry=entry):
                path.write_text(json.dumps(entry))
                self.assertEqual(self.collect()["state"], "partial")
                self.assertEqual(self.collect()["gaps"], 1)
                self.assertEqual(len(self.scans), index)
        path.write_text('{"permissions":["activeTab"]}')
        self.assertEqual(self.collect()["state"], "observed")

    def test_supported_permission_forms_and_forced_rescan(self):
        path = self.ext / "manifest.json"
        for entry, broad in (({"permissions": ["activeTab"]}, False),
                             ({"permissions": ["cookies"]}, False),
                             ({"host_permissions": ["<all_urls>"]}, False),
                             ({"permissions": ["cookies", "<all_urls>"]}, True),
                             ({"permissions": ["cookies"], "host_permissions": ["https://*/*"]}, True),
                             ({"permissions": ["cookies"], "content_scripts": [{"matches": ["*://*/*"]}]}, True)):
            with self.subTest(entry=entry):
                text = json.dumps(entry)
                self.assertEqual(b.wide_permissions(text), broad)
                path.write_text(text)
                self.messages.clear()
                self.scans.clear()
                self.assertEqual(self.collect()["state"], "observed")
                self.watch.reset()
                self.assertEqual(self.collect()["state"], "observed")
                self.assertEqual(len(self.scans), 2)
                self.assertEqual([row[2] for row in self.messages if row[0] == "review"], [b.BROAD] if broad else [])
        with self.assertRaises(ValueError):
            b.wide_permissions('{"host_permissions":null}')

    def test_valid_permission_evidence_survives_an_unrelated_field_error(self):
        path = self.ext / "manifest.json"
        path.write_text(json.dumps({"permissions": ["cookies", "<all_urls>"], "content_scripts": None}))
        self.assertEqual(self.collect()["state"], "partial")
        self.assertEqual(self.collect()["state"], "partial")
        self.assertEqual([m[2] for m in self.messages if m[0] == "review"], [b.BROAD])
        self.assertEqual(len(self.scans), 1)

    def test_force_refresh_rechecks_legacy_manifest_without_false_change(self):
        path = self.ext / "manifest.json"
        path.write_text('{"permissions":["activeTab",null]}')
        key = hashlib.sha256(os.fsencode(path)).hexdigest()
        value = hashlib.sha256(repr(stamp(path.stat())).encode()).hexdigest()
        events.save(b.CHECKPOINT, {key: value})
        self.assertEqual(self.collect()["state"], "partial")
        self.assertFalse(self.changes())
        self.assertEqual(len(self.scans), 1)
        self.assertEqual(self.collect()["state"], "partial")
        self.assertEqual(len(self.scans), 1)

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

    def test_malformed_digests_invalidate_reference_without_false_changes(self):
        self.populate(4)
        self.collect()
        original = self.watch.checkpoint
        for broken in ({key: "?" * 64 for key in original}, {"?" * 64: "0" * 64},
                       {"a" * 64: "F" * 64}, {"a" * 64: " " * 64}, {"a" * 64: None}):
            with self.subTest(entries=len(broken), value=next(iter(broken.values()))):
                events.save(b.CHECKPOINT, broken)
                self.watch = self.observer()
                self.assertEqual(self.collect()["state"], "partial")
                self.assertFalse(self.changes())
                self.assertEqual(self.collect()["state"], "observed")
                self.assertEqual(self.watch.checkpoint, original)

    def test_large_reference_yields_before_publishing_any_comparison(self):
        events.save(b.CHECKPOINT, {f"{i:064x}": "0" * 64 for i in range(512)})
        with patch.object(b.time, "monotonic", side_effect=[0., .006]):
            self.watch.step(True, 0, False)
        self.assertIsNotNone(self.watch.iterator)
        self.assertIsNone(self.watch.checkpoint)
        self.assertEqual(self.watch.entries, 0)
        self.assertEqual(self.watch.status["state"], "pending")
        self.finish(1, economy=False)
        self.assertEqual(self.watch.checkpoint, {})
        self.assertEqual(self.watch.status["state"], "observed")

    def test_complete_empty_walk_recovers_after_bad_reference(self):
        events.save(b.CHECKPOINT, {"incomplete": "fixture"})
        self.assertEqual(self.collect()["state"], "partial")
        self.assertEqual(self.collect()["state"], "observed")
        self.assertEqual(json.loads((self.state / b.CHECKPOINT).read_bytes()), {})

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


def measure():
    """One optional local replay. Time excludes creating the synthetic files."""
    import statistics
    import time
    import web_reputation as web
    from test_web_reputation import SiteList

    def cycle(watch, economy, now):
        elapsed = []
        start = time.process_time_ns()
        while True:
            step = time.perf_counter_ns()
            watch.step(True, now, economy)
            elapsed.append((time.perf_counter_ns() - step) / 1e6)
            if watch.iterator is None:
                break
            if len(elapsed) > 50000:
                raise RuntimeError("Stalled fixture")
        cpu = (time.process_time_ns() - start) / 1e6
        return [round(cpu, 3), len(elapsed), round(max(elapsed), 3)]

    for size in (128, 1024, 4096):
        case = Coverage("test_reset_and_reenable_invalidate_previous_state")
        try:
            case.setUp()
            for i in range(size // 32):
                folder = case.ext.parents[1] / str(i) / "1"
                folder.mkdir(parents=True)
                (folder / "manifest.json").write_bytes(b'{"permissions":["activeTab"]}'.ljust(2048))
                for j in range(31):
                    (folder / f"{j}.js").write_text("// local fixture")
            initial = cycle(case.watch, False, 0)
            case.assertEqual(len(case.scans), size)
            case.scans.clear()
            trials = [cycle(case.watch, False, (i+1)*400) for i in range(3)]
            cached = [statistics.median(x) for x in zip(*trials)]
            eco = cycle(case.watch, True, 1600)
            case.assertFalse(case.scans)
            restart = cycle(case.observer(), False, 2000)
            case.assertEqual(len(case.scans), size)
            case.assertFalse(case.messages)
            print(json.dumps(dict(files=size, initial=initial, cached=cached, eco=eco, restart=restart,
                                  bytes=(case.state / b.CHECKPOINT).stat().st_size)), flush=True)
        finally:
            case.doCleanups()

    for size in (4, 1000, 12000):
        site = SiteList("test_age_and_cache_revalidation")
        try:
            site.setUp()
            web.install(site.sign(entries=[f"{j:064x}" for j in range(size)]), enroll=True)
            start = time.perf_counter_ns()
            site.assertEqual(web.status()["count"], size)
            elapsed = (time.perf_counter_ns() - start) / 1e6
            start = time.process_time_ns()
            for _ in range(250):
                web.summary()
            cached = (time.process_time_ns() - start) / 250 / 1000
            start = time.process_time_ns()
            for _ in range(20):
                raw = site.snapshot()
            packet = (time.process_time_ns() - start) / 20 / 1e6
            print(json.dumps(dict(entries=size, first_ms=round(elapsed, 3), cached_us=round(cached, 3),
                                  packet_ms=round(packet, 3), bytes=len(raw))), flush=True)
        finally:
            site.doCleanups()


if __name__ == "__main__":
    if sys.argv[1:] == ["--measure"]:
        measure()
    else:
        unittest.main()
