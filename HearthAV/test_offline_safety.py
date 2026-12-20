# SPDX-License-Identifier: GPL-2.0-only
"""Routine offline errors using disposable files and simulated device operations only."""
from contextlib import ExitStack, nullcontext
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import offline_report as reports
from offline_boot import premount
import recovery
import scanner

with patch.dict(sys.modules, premount=premount):
    from rescue import controller as rescue


NOW = 2_000_000_000
INFO = dict(engine="1.5.5", signatures=100, database=5, landlock=3, db_time=NOW)


class ScanModes(unittest.TestCase):
    MODES = ("recovery", "boot", "rescue")

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root = self.home / "root"
        self.root.mkdir()
        self.sample = self.root / "item"
        self.sample.write_bytes(b"inert")
        (self.home / "reference.json").write_text("{}")
        (self.home / "sources.json").write_text('{"desktop":{},"runtime":{}}')
        self.info = INFO.copy()
        self.now = NOW
        self.elapsed = 0
        self.findings = []
        self.terminal = Mock()
        self.live = rescue.Session(Mock(), None)
        self.live.inputs = {"fixture": ((1, 2, 3), "ext4", 0)}
        self.live.send = Mock()
        self.live.next_update = self.live.start = 0

        def substitute(module, attr, **options):
            return stack.enter_context(patch.object(module, attr, **options))

        substitute(recovery, "CANCELLED", new=False)
        substitute(recovery.time, "time", side_effect=lambda: self.now)
        self.mount = substitute(recovery, "mount", side_effect=self.open_fixture)
        substitute(recovery, "source", return_value=(1, 2, 3))
        substitute(recovery, "new_mapping", return_value=("fixture", 2))
        substitute(recovery, "isolated_lvm", return_value="fixture")
        for name in ("trusted", "tool", "notify"):
            substitute(recovery, name)
        substitute(premount, "prepare")
        substitute(premount, "verify_root", return_value=(Path("fixture"), 1))
        substitute(premount, "HERE", new=self.home)
        substitute(premount, "RUN", new=self.home)
        substitute(premount, "worker_count", return_value=1)
        substitute(premount, "start_workers", side_effect=lambda *_: (recovery.greeting(self.info), [Mock()]))
        substitute(rescue, "HERE", new=self.home)
        substitute(rescue, "probe", return_value="ext4")
        substitute(recovery, "analyzer", side_effect=lambda: nullcontext((recovery.greeting(self.info), None)))
        # Keep even the empty mount-point placeholder below the disposable directory.
        create = tempfile.mkdtemp
        substitute(tempfile, "mkdtemp", side_effect=lambda *_a, **_kw: create(dir=self.home))

        def inspect(_channel, fd, key):
            self.now += self.elapsed
            return "", self.findings

        def complete(walk, fd, key, st):
            walk.complete(fd, key, st, *inspect(None, fd, key))

        substitute(recovery, "inspect", side_effect=inspect)
        substitute(premount.OfflineWalk, "submit", new=complete)

    def open_fixture(self, scope, key, *_):
        fd = os.open(self.home / key, recovery.DIR)
        scope.callback(os.close, fd)
        return fd

    def run_mode(self, mode):
        if mode == "boot":
            return premount.inspect("fixture", self.terminal)
        if mode == "rescue":
            return self.live.inspect("fixture", "demo/example")
        return recovery.session(recovery.parse(["--device", "/dev/loop7"]))

    def test_definition_boundaries_match_live_scanner_before_and_after_work(self):
        self.findings = [("match", "Inert finding")]
        for mode in self.MODES:
            for age, elapsed in ((-3601, 0), (-3600, 0), (259199, 0), (259200, 0),
                                 (259201, 1), (259199, 2), (-3601, 2)):
                with self.subTest(mode=mode, age=age, elapsed=elapsed):
                    self.elapsed, self.now = elapsed, NOW
                    self.info["db_time"] = NOW - age
                    current = scanner.current_definitions(self.info["db_time"])
                    report = self.run_mode(mode)
                    stale = not (current and scanner.current_definitions(self.info["db_time"]))
                    self.assertEqual(report["submitted"], 1)
                    self.assertEqual(report["matches"], 1)
                    self.assertEqual(report["gaps"], int(stale))
                    self.assertEqual(report["incomplete"], stale)
                    if stale:
                        self.assertEqual(report["first_gaps"][0]["path"], "definitions")

    def test_missing_and_invalid_definition_metadata_cannot_start_a_walk(self):
        for mode in self.MODES:
            for stamp in (None, 0, -1, True, "unknown"):
                self.info = INFO.copy()
                if stamp is None:
                    del self.info["db_time"]
                else:
                    self.info["db_time"] = stamp
                with self.subTest(mode=mode, stamp=stamp), self.assertRaisesRegex(ValueError, "startup"):
                    self.run_mode(mode)
        self.mount.assert_not_called()

    def test_no_completed_nonempty_file_is_always_a_gap(self):
        self.sample.write_bytes(b"")
        for mode in self.MODES:
            with self.subTest(mode=mode):
                report = self.run_mode(mode)
                self.assertEqual((report["submitted"], report["empty"], report["gaps"]), (0, 1, 1))
                self.assertEqual(report["first_gaps"][0]["path"], "root")
                self.assertTrue(report["incomplete"])

    def test_warn_separately_for_an_empty_second_volume(self):
        (self.home / "boot").mkdir()
        (self.home / "boot" / "item").touch()
        args = recovery.parse(["--device", "/dev/loop7", "--boot", "/dev/loop8"])
        with patch.object(recovery, "source", side_effect=lambda path: (int(path[-1]), 0, 0)):
            report = recovery.session(args)
        self.assertEqual((report["submitted"], report["empty"], report["gaps"]), (1, 1, 1))
        self.assertEqual(report["first_gaps"][0]["path"], "boot")
        self.assertTrue(report["incomplete"])

    def test_incomplete_findings_are_visible_with_their_coverage_gap(self):
        for mode in self.MODES:
            for kind in ("match", "review", "limit", "error"):
                with self.subTest(mode=mode, kind=kind):
                    self.findings = [(kind, "Inert indicator / incomplete: read")]
                    report = self.run_mode(mode)
                    self.assertEqual(report["matches"], int(kind == "match"))
                    self.assertEqual(report["reviews"], int(kind == "review"))
                    self.assertEqual(report["gaps"], 1)
                    self.assertTrue(report["incomplete"])
