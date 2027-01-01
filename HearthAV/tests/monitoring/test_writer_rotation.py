#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the normal process rotation using synthetic procfs and inert file events."""
from collections import Counter
from contextlib import nullcontext
import io
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import behavior as b
import preferences


DOCS = tuple(f"/fixture/Documents/note-{n}.md" for n in range(8))
EXE = "/usr/bin/example"
ACTOR = "401"
PEER = "407"


class Session:
    """Simulate an installed monitor's mappings pass, including I/O deltas and FD limits."""

    def __init__(self, *, battery=True, count=120, outputs=DOCS):
        power = preferences.schedule(preferences.DEFAULTS, battery)
        self.processes = b.Processes(Mock(), ())
        self.processes.batch = power["mappings"]
        self.interval = power["interval"]
        self.current = {(str(401 + i), b"901", EXE) for i in range(count)}
        self.processes.seen = self.current.copy()
        self.files = {ACTOR: outputs}
        self.readers = set()
        self.missing_io = set()
        self.close_during_sample = set()
        self.written = Counter()
        self.burst = b.Changes(Mock())
        self.processes.bind_writer_activity(self.burst)
        self.processes.immune_context = lambda: (*self.burst.immune_activity(self.now), None, False)
        self.processes.immune_observer = self._receive
        self.processes._inspect_live_memory = Mock(return_value={})

    def _receive(self, identity, lineage, vector, dt, clean):
        self.samples[identity[0]] = vector

    def _open(self, name, mode):
        _, _, pid, item = name.split("/")
        if item == "stat":
            return io.BytesIO(b"(fixture) " + b"0 " * 17 + b"1 0 901")
        if item == "maps":
            self.inspected.append(pid)
            return io.BytesIO(b"7f000000-7f001000 r-xp 00000000 08:01 123 /usr/bin/example\n")
        if item == "io":
            if pid in self.missing_io:
                raise PermissionError
            return io.BytesIO(f"rchar: 0\nwchar: {self.written[pid]}\n".encode())
        raise AssertionError(name)

    def _readlink(self, name):
        if name.endswith("/exe"):
            return EXE
        _, _, pid, _, index = name.split("/")
        self.links[pid] += 1
        return self.files[pid][int(index)]

    def _lstat(self, name):
        _, _, pid, _, index = name.split("/")
        flag = stat.S_IRUSR if pid in self.readers else stat.S_IWUSR
        return SimpleNamespace(st_dev=4, st_ino=10 + int(index), st_mode=stat.S_IFLNK | flag)

    def _scandir(self, name):
        pid = name.split("/")[2]
        self.scans[pid] += 1
        if pid in self.close_during_sample and self.scans[pid] > 1:
            return nullcontext(iter(()))
        entries = []
        for i in range(len(self.files.get(pid, ()))):
            path = f"{name}/{i}"
            entries.append(SimpleNamespace(name=str(i), path=path, stat=Mock(return_value=self._lstat(path))))
        return nullcontext(iter(entries))

    def observe(self, now):
        self.now = now
        self.inspected, self.samples = [], {}
        self.links, self.scans = Counter(), Counter()
        with (
            patch("builtins.open", self._open),
            patch.object(b.os, "scandir", self._scandir),
            patch.object(b.os, "readlink", self._readlink),
            patch.object(b.os, "lstat", self._lstat),
            patch.object(b.os, "stat", return_value=SimpleNamespace(st_uid=os.getuid())),
            patch.object(b.time, "monotonic", return_value=now),
            patch.object(b.time, "clock_gettime", return_value=now),
            patch.object(b, "mapping_rules", return_value=set()),
        ):
            self.processes.inspect_mappings(self.current)

    def save(self, at, *, paths=DOCS, close=True):
        with patch.object(self.burst, "_read_entropy", return_value=0.0):
            for path in paths:
                self.burst.record(Path(path), at, b.CLOSE_WRITE)
        self.written[ACTOR] += 4096
        if close:
            self.files[ACTOR] = ()


class WriterRotation(unittest.TestCase):
    def test_matching_writer_gets_a_timely_second_observation_at_both_power_levels(self):
        for battery in (False, True):
            with self.subTest(battery=battery):
                session = Session(battery=battery)
                session.observe(10)
                self.assertEqual(session.samples[ACTOR][12:14], [0.0, 0.0])
                session.save(11)
                session.observe(10 + session.interval)
                self.assertEqual(session.samples[ACTOR][12:14], [0.5, 0.0])
                self.assertEqual(session.processes.stats["followups"], 1)
                self.assertEqual(len(set(session.inspected)), session.processes.batch)
                self.assertEqual(len(session.inspected), session.processes.batch)
                session.observe(10 + 2 * session.interval)
                self.assertNotIn(ACTOR, session.inspected)

    def test_stale_or_unrelated_changes_do_not_spend_priority_slots(self):
        extras = tuple(name + ".export" for name in DOCS)
        for targets, changes, at in ((DOCS, DOCS, 9), (DOCS, extras, 15), (extras, extras, 11)):
            with self.subTest(target=targets[0], change=changes[0], at=at):
                session = Session(outputs=targets)
                session.observe(10)
                session.save(at, paths=changes)
                session.observe(16)
                self.assertNotIn(ACTOR, session.inspected)
                self.assertEqual(session.processes.stats["followups"], 0)

    def test_busy_editor_keeps_ordinary_rotation_and_existing_cues_on_battery(self):
        session = Session(count=36)
        session.observe(10)
        seen = set(session.inspected)
        for tick in range(16, 83, 6):
            session.processes.cue_pid(436, now=tick)
            session.processes.correlate(("435", b"901", EXE), True, False, False, tick)
            session.save(tick - 1, close=False)
            session.observe(tick)
            self.assertTrue({"435", "436", ACTOR}.issubset(session.inspected))
            self.assertEqual(len(session.inspected), 6)
            self.assertEqual(len(set(session.inspected)), 6)
            seen.update(session.inspected)
        self.assertEqual(seen, {p[0] for p in session.current})

    def test_partial_peers_veto_only_shared_writable_targets_in_the_existing_fd_budget(self):
        for readonly in (False, True):
            with self.subTest(readonly=readonly):
                session = Session()
                session.observe(10)
                session.save(15)
                session.files[PEER] = DOCS + ("/dev/null",) * b.FD_LIMIT
                if readonly:
                    session.readers.add(PEER)
                session.observe(16)
                self.assertEqual(session.scans[PEER], 1)
                self.assertGreaterEqual(session.links[PEER], b.FD_LIMIT)
                self.assertEqual(session.samples[PEER][12:14], [0.0, 0.0])
                self.assertEqual(session.samples[ACTOR][12], 0.5 if readonly else 0.0)

    def test_new_peer_closing_between_samples_vetoes_only_overlapping_documents(self):
        session = Session()
        session.observe(10)
        session.save(15)
        session.files[PEER] = DOCS[:3]
        session.close_during_sample.add(PEER)
        session.observe(16)
        self.assertEqual(session.samples[PEER][12:14], [0.0, 0.0])
        self.assertEqual(session.samples[ACTOR][12:14], [0.25, 0.0])

    def test_previously_sampled_peer_vetoes_overlap_even_when_visited_after_writer(self):
        session = Session(count=7, battery=False)
        session.files[PEER] = ("/fixture/Documents/other.md",)
        session.observe(10)
        session.files[PEER] = DOCS[:3]
        session.close_during_sample.add(PEER)
        session.save(12)
        session.observe(13)
        self.assertLess(session.inspected.index(ACTOR), session.inspected.index(PEER))
        self.assertEqual(session.scans[PEER], 2)
        self.assertEqual(session.samples[PEER][12:14], [0.0, 0.0])
        self.assertEqual(session.samples[ACTOR][12:14], [0.25, 0.0])

    def test_first_post_gap_sample_cannot_establish_an_exclusive_writer(self):
        session = Session()
        session.missing_io.add("402")
        session.observe(10)
        session.missing_io.clear()
        session.files["402"] = DOCS
        session.processes.cue_pid(402, now=15)
        session.save(15)
        session.observe(16)
        self.assertEqual(session.scans["402"], 1)
        self.assertNotIn("402", session.samples)
        self.assertEqual(session.samples[ACTOR][12:14], [0.0, 0.0])
