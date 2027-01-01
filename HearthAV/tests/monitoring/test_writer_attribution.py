#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Replay inert document events and process observations without dispatching actions."""
import contextlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import behavior as bh
import hearth_immune_ml
import inspection
import monitor


DOCS = "/fixture/home/Documents"
OUTPUTS = tuple(f"{DOCS}/note{i}.txt.export" for i in range(6))
ACTOR = ("111", b"30001", "/fixture/bin/writer")


class Replay:
    """Simulate the monitor binding and capture the actual model's recommendations."""

    def __init__(self, *, baseline_ready=None, baseline_measure=None):
        self.alerts = []
        self.burst = bh.Changes(lambda *a: self.alerts.append(a[-1]))
        self.processes = bh.Processes(Mock(), downloads=())
        self.model = hearth_immune_ml.LiquidImmuneSentinel()
        self.trap = None
        self.startup = False
        self.sample = None
        self.monitor = SimpleNamespace(
            processes=self.processes,
            burst=self.burst,
            immune=SimpleNamespace(shadow=SimpleNamespace(baseline_matches_path=baseline_ready,
                                                            baseline_measure=baseline_measure)),
            _observe_immune_telemetry=self.receive,
            _immune_telemetry_context=self.context,
        )
        monitor._bind_immune_observer(self.monitor, True)

    def context(self):
        return (*self.burst.immune_activity(bh.time.monotonic()), self.trap, self.startup)

    def receive(self, identity, lineage, vector, dt, clean):
        result = self.model.observe(lineage, vector, dt, is_benign_hint=clean)
        self.sample = SimpleNamespace(level=result.recommended_level, x=vector, clean=clean)

    def burst_at(self, at=12.5, paths=OUTPUTS):
        for path in paths:
            self.burst.record(Path(path), at, bh.CLOSE_WRITE)

    def tick(self, at, identity=ACTOR, *, writable=(), readonly=(), wrote=0, dt=3.0,
             clean=True, credential=False, mem=None, missing=False, actual=None, partial=False):
        pid, _, exe = identity
        base = "/fixture/proc/" + pid
        links = {}
        metadata = {}
        entries = []
        for write, targets in ((True, writable), (False, readonly)):
            mode = stat.S_IFLNK | (stat.S_IWUSR if write else stat.S_IRUSR)
            for target in targets:
                name = base + "/fd/" + str(len(links))
                links[name] = target
                metadata[name] = SimpleNamespace(st_mode=mode, st_dev=4, st_ino=50 + len(links))
                entries.append(SimpleNamespace(path=name, stat=Mock(return_value=metadata[name])))
        if partial:
            entries.append(SimpleNamespace(path=base + "/fd/missing", stat=Mock(side_effect=FileNotFoundError)))

        def read_link(name):
            if name not in links:
                raise FileNotFoundError
            return links[name]

        self.sample = None
        if not missing:
            vec = [0.0] * 12
            vec[3], vec[7], vec[8], vec[10] = 0.25, 0.40, bh.adaptive.scale(wrote), 0.14
            self.processes._pending_immune_obs[identity] = (vec, dt, clean, credential, wrote)
        with (
            patch.object(bh.time, "monotonic", return_value=at),
            patch.object(bh.os, "scandir", return_value=contextlib.nullcontext(iter(entries))),
            patch.object(bh.os, "readlink", side_effect=read_link),
            patch.object(bh.os, "lstat", side_effect=metadata.__getitem__),
            patch.object(bh.os, "stat", return_value=SimpleNamespace(st_uid=os.getuid())),
            patch.object(bh, "process_identity", return_value=actual or identity),
        ):
            self.processes._dispatch_immune_observation(
                identity, base, exe, pid, bh.ExecutableAreas(b""), set(), mem or {}
            )
        return self.sample


def compare():
    """Run this same replay against both trees with --compare in an offline guest."""
    trial = Replay()
    unrelated = (
        ("editor", (f"{DOCS}/drawing.svg",), ()),
        ("browser", ("/fixture/profile/cache.sqlite",), ()),
        ("compiler", ("/fixture/build/unit.o",), ()),
        ("game", ("/fixture/game/save.db",), ()),
        ("backup", (), OUTPUTS),
    )
    identities = []
    for i, (role, writable, readonly) in enumerate(unrelated, 1):
        ident = (str(500 + i), b"8021", "/fixture/bin/" + role)
        trial.tick(10.0, ident, writable=writable, readonly=readonly)
        identities.append(ident)
    trial.tick(10.0, writable=OUTPUTS)
    trial.burst.record(Path(f"{DOCS}/drawing.svg"), 12.0, bh.CLOSE_WRITE)
    trial.burst_at()
    # Every process has a positive byte delta, and all handles are now closed.
    writers = [trial.tick(13.0, ident, wrote=65536) for ident in identities]
    actor = trial.tick(13.0, wrote=65536)
    return {
        "unrelated_writers": len(writers),
        "unrelated_burst_signals": sum(any(row.x[12:14]) for row in writers),
        "unrelated_intervention_recommendations": sum(row.level > 0 for row in writers),
        "learning_samples_during_burst": sum(row.clean for row in writers),
        "linked_writer_level": actor.level,
        "linked_writer_signals": actor.x[12:14],
        "burst_alerts": trial.alerts.count(inspection.EXTENSION_RUSH),
    }


class WriterAttribution(unittest.TestCase):
    def test_mixed_activity_closed_handles_and_ambient_warning(self):
        result = compare()
        self.assertEqual(result["unrelated_burst_signals"], 0)
        self.assertEqual(result["unrelated_intervention_recommendations"], 0)
        self.assertEqual(result["learning_samples_during_burst"], 0)
        self.assertEqual(result["linked_writer_signals"], [1.0, 0.0])
        self.assertEqual(result["linked_writer_level"], 0)
        self.assertEqual(result["burst_alerts"], 1)

    def test_earlier_or_unseen_writes_cannot_be_reassigned_to_a_later_handle(self):
        trial = Replay()
        trial.burst_at()
        trial.tick(12.6, writable=OUTPUTS)
        self.assertEqual(trial.tick(13.0, wrote=1).x[12:14], [0.0, 0.0])
        self.assertEqual(trial.tick(13.1, wrote=1, writable=OUTPUTS).x[12:14], [0.0, 0.0])
        self.assertIn(inspection.EXTENSION_RUSH, trial.alerts)

    def test_close_matching_is_one_interval_and_requires_positive_io(self):
        trial = Replay()
        trial.tick(10, writable=OUTPUTS)
        trial.burst_at()
        self.assertEqual(trial.tick(13).x[12:14], [0.0, 0.0])
        self.assertEqual(trial.tick(13.5, wrote=2048).x[12:14], [0.0, 0.0])

    def test_shared_handles_never_single_out_the_first_or_last_writer(self):
        others = (("222", *ACTOR[1:]), ("333", *ACTOR[1:]))
        for identities in ((ACTOR, others[0]), (ACTOR, *others)):
            with self.subTest(writers=len(identities)):
                trial = Replay()
                for ident in identities:
                    trial.tick(10, ident, writable=OUTPUTS)
                trial.burst_at()
                for ident in reversed(identities):
                    row = trial.tick(13, ident, wrote=65536)
                    self.assertEqual(row.x[12:14], [0.0, 0.0])
                    self.assertEqual(row.level, 0)
                    self.assertFalse(row.clean)
                self.assertEqual(trial.alerts.count(inspection.EXTENSION_RUSH), 1)
                self.assertFalse(trial.processes._writer_claims)
                # A later interval with a single observed writer stands on its own.
                trial.tick(14, writable=OUTPUTS)
                trial.burst_at(15.5)
                self.assertEqual(trial.tick(16, wrote=512).x[12:14], [1.0, 0.0])

    def test_shared_documents_do_not_hide_independent_targets(self):
        trial = Replay()
        other = ("222", *ACTOR[1:])
        trial.tick(10, writable=OUTPUTS)
        trial.tick(11, other, writable=OUTPUTS[:4])
        trial.burst_at()
        trial.processes.missing_observation(other)
        row = trial.tick(13, wrote=1024)
        self.assertEqual(row.x[12:14], [round(2 / 6, 5), 0.0])
        self.assertFalse(trial.processes._writer_claims)

    def test_partial_second_observation_can_only_remove_attribution(self):
        trial = Replay()
        other = ("222", *ACTOR[1:])
        trial.tick(10, writable=OUTPUTS)
        trial.tick(11, other, writable=OUTPUTS, partial=True)
        self.assertNotIn(other, trial.processes._write_windows)
        trial.burst_at()
        for ident in (ACTOR, other):
            self.assertEqual(trial.tick(13, ident, wrote=512).x[12:14], [0.0, 0.0])
        self.assertFalse(trial.processes._writer_claims)

    def test_recovery_selects_only_exact_private_document_changes(self):
        trial = Replay(baseline_ready=lambda path: True)
        private, shared, older, original, unrelated = (Path(DOCS) / f"draft{i}.md" for i in range(5))
        export = original.with_suffix(".md.export")
        trial.burst.record(older, 9, bh.CLOSE_WRITE)
        trial.tick(10, writable=tuple(map(str, (private, shared, older, export))))
        trial.tick(11, ("222", *ACTOR[1:]), writable=(str(shared),))
        trial.burst.record(private, 12, bh.DELETE)
        trial.burst.record(shared, 12, bh.CLOSE_WRITE)
        trial.burst.record(export, 12, bh.MOVED_TO)
        trial.burst.record(original, 12, bh.DELETE)
        trial.burst.record(unrelated, 12, bh.CLOSE_WRITE)
        recover = trial.processes.recovery_paths
        with patch.object(bh, "same_process", return_value=True):
            self.assertFalse(recover(trial.burst, 111, 30001, 13))
            trial.tick(13, wrote=640)
            self.assertEqual(recover(trial.burst, 111, 30001, 13), {private: None})
            self.assertEqual(recover(trial.burst, 222, 30001, 13), {})
            trial.processes.missing_observation(("222", *ACTOR[1:]))
            self.assertEqual(recover(trial.burst, 111, 30001, 13), {private: None})
            trial.burst.record(private, 14, bh.MOVED_TO)
            self.assertFalse(recover(trial.burst, 111, 30001, 14))

    def test_delete_then_recreate_keeps_the_new_save_and_drops_the_stale_close(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            doc = directory / "current.txt"
            doc.write_bytes(b"first")
            watches = bh.Watches()
            self.addCleanup(watches.close)
            watches.add(directory, directory)
            with doc.open("r+b") as old:
                old.write(b"prior")
                doc.unlink()
                doc.write_bytes(b"later")
                events = [(p, m) for p, m in watches.read() if m & (bh.DELETE | bh.CREATE | bh.CLOSE_WRITE)]
            # Read in two batches to prevent adjacent CLOSE_WRITE events from coalescing.
            self.assertEqual(list(watches.read()), [])
            self.assertEqual(events, [(doc, bh.DELETE), (doc, bh.CREATE), (doc, bh.CLOSE_WRITE)])
            self.assertTrue(watches.drained)
            trial = Replay(baseline_ready=lambda path: True)
            trial.tick(10, writable=(str(doc),))
            for path, mask in events:
                if mask & (bh.CLOSE_WRITE | bh.DELETE):
                    trial.burst.record(path, 12, mask)
            trial.tick(13, wrote=5)
            with patch.object(bh, "same_process", return_value=True):
                self.assertFalse(trial.processes.recovery_paths(trial.burst, 111, 30001, 13))
            self.assertEqual(doc.read_bytes(), b"later")

    def test_idle_open_or_ambiguous_changes_withhold_recovery(self):
        doc = Path(DOCS) / "draft.txt"
        for params, events in (
            ({}, (bh.DELETE,)),
            ({"wrote": 100, "partial": True}, (bh.DELETE,)),
            ({"wrote": 100, "writable": (str(doc),)}, (bh.DELETE,)),
            ({"wrote": 100}, (bh.MOVED_FROM,)),
            ({"wrote": 100}, (bh.CLOSE_WRITE,)),  # missing at observed close
            ({"wrote": 100}, (bh.DELETE, bh.DELETE)),
            ({"wrote": 100}, (bh.MOVED_TO, bh.DELETE)),
        ):
            trial = Replay(baseline_ready=lambda path: True)
            trial.tick(10, writable=(str(doc),))
            for mask in events:
                trial.burst.record(doc, 12, mask)
            trial.tick(13, **params)
            with self.subTest(params=params, events=events), patch.object(bh, "same_process", return_value=True):
                self.assertFalse(trial.processes.recovery_paths(trial.burst, 111, 30001, 13))
                trial.tick(14, wrote=100)
                self.assertFalse(trial.processes.recovery_paths(trial.burst, 111, 30001, 14))

    def test_completed_version_bound_to_one_live_observation(self):
        with tempfile.TemporaryDirectory() as root:
            doc = Path(root) / "draft.txt"
            doc.write_text("original")
            trial = Replay(baseline_ready=lambda path: True)
            trial.tick(10, writable=(str(doc),))
            doc.write_text("save")
            trial.burst.record(doc, 12, bh.CLOSE_WRITE)
            doc.write_text("newer than the event")
            trial.tick(13, wrote=100)
            with patch.object(bh, "same_process", return_value=True):
                recovery = trial.processes.recovery_paths
                self.assertEqual(recovery(trial.burst, 111, 30001, 14)[doc].st_size, 4)
                self.assertNotIn(str(doc), repr(trial.processes._completed_writes))
                trial.processes.missing_observation(ACTOR)
                self.assertFalse(recovery(trial.burst, 111, 30001, 14))

    def test_new_writer_permanently_invalidates_only_its_completed_targets(self):
        peer = ("112", b"30002", "/fixture/bin/another-editor")
        first, other = (Path(DOCS) / name for name in ("one.txt", "two.txt"))
        for partial in (False, True):
            for readonly in (False, True):
                with self.subTest(partial=partial, readonly=readonly):
                    trial = Replay(baseline_ready=lambda path: True)
                    trial.tick(10, writable=(str(first), str(other)))
                    for path in (first, other):
                        trial.burst.record(path, 12, bh.DELETE)
                    trial.tick(13, wrote=100)
                    self.assertFalse(trial.processes._writer_claims)
                    access = {"readonly" if readonly else "writable": (str(first),)}
                    trial.tick(14, peer, partial=partial, **access)
                    trial.tick(15, peer)
                    with patch.object(bh, "same_process", return_value=True):
                        eligible = trial.processes.recovery_paths(trial.burst, 111, 30001, 16)
                        self.assertEqual(set(eligible), {first, other} if readonly else {other})

    def test_recovery_requires_fresh_live_identity_and_unchanged_event_source(self):
        trial = Replay(baseline_ready=lambda path: True)
        doc = Path(DOCS) / "draft.txt"
        trial.tick(10, writable=(str(doc),))
        trial.burst.record(doc, 12, bh.DELETE)
        trial.tick(13, wrote=128)
        recover = trial.processes.recovery_paths
        with patch.object(bh, "same_process", return_value=False) as live:
            self.assertFalse(recover(trial.burst, 111, 30001, 13))
            live.return_value = True
            for pid, start, now in ((111, 0, 13), (111, 30002, 13), (111, 30001, 11), (111, 30001, 26)):
                self.assertFalse(recover(trial.burst, pid, start, now))
            other = bh.Changes(Mock())
            other.record(doc, 12, bh.CLOSE_WRITE)
            self.assertFalse(recover(other, 111, 30001, 13))
            self.assertEqual(recover(trial.burst, 111, 30001, 13), {doc: None})
            trial.burst.settle(14, reset=True)
            self.assertFalse(recover(trial.burst, 111, 30001, 15))

    def test_only_copies_matching_at_the_prior_sample_qualify_for_recovery(self):
        fresh, stale = (Path(DOCS) / name for name in ("approved.md", "changed.md"))
        approved = {fresh}
        ready = Mock(side_effect=approved.__contains__)
        trial = Replay(baseline_ready=ready)
        self.assertIsNone(trial.processes.immune_pre_write_observer)
        trial.tick(10, writable=(str(fresh), str(stale)))
        approved.add(stale)
        for path in (fresh, stale):
            trial.burst.record(path, 12, bh.DELETE)
        trial.tick(13, wrote=128)
        recover = trial.processes.recovery_paths
        with patch.object(bh, "same_process", return_value=True):
            self.assertEqual(recover(trial.burst, 111, 30001, 13), {fresh: None})
            # An idle follow-up sample of the same actor keeps the completed window
            # within WRITER_WINDOW; a failed identity check clears it immediately.
            trial.tick(13.5, writable=(), wrote=0)
            self.assertEqual(recover(trial.burst, 111, 30001, 14), {fresh: None})
            self.assertEqual(ready.call_count, 2)
            # A replacement shadow must establish its own pre-change evidence.
            trial.monitor.immune.shadow.baseline_matches_path = Mock(return_value=True)
            monitor._bind_immune_observer(trial.monitor, True)
            self.assertFalse(trial.processes._completed_writes)
            self.assertFalse(trial.processes._recovery_targets)
            self.assertFalse(recover(trial.burst, 111, 30001, 13))

    def test_unavailable_or_stale_copies_do_not_suppress_file_detection(self):
        doc = Path(DOCS) / "draft.txt"
        for predicate in (None, Mock(return_value=False), Mock(side_effect=PermissionError)):
            with self.subTest(predicate=predicate):
                trial = Replay(baseline_ready=predicate)
                trial.tick(10, writable=(*OUTPUTS, str(doc)))
                trial.burst_at(paths=(*OUTPUTS, doc))
                with patch.object(bh, "same_process", return_value=True):
                    self.assertFalse(trial.processes.recovery_paths(trial.burst, 111, 30001, 13))
                self.assertEqual(trial.tick(13, wrote=512).x[12:14], [1.0, 0.0])

    def test_calm_sweep_skips_only_open_and_recently_changed_documents(self):
        trial = Replay()
        opened, saved, untouched = (Path(DOCS) / name for name in ("open.md", "saved.md", "other.md"))
        trial.tick(10, writable=(str(opened),))
        trial.burst.record(saved, 12, bh.CLOSE_WRITE)
        self.assertEqual(trial.burst.immune_activity(13), (0.0, 0.0))
        mon = monitor.Monitor.__new__(monitor.Monitor)
        mon.processes, mon.burst = trial.processes, trial.burst
        sweep = Mock()
        mon.immune = SimpleNamespace(shadow=SimpleNamespace(preserve_clean_directory=sweep))

        def skipped(at):
            sweep.reset_mock()
            with patch.object(monitor.time, "monotonic", return_value=at):
                mon._preserve_bulk_dir_clean(Path(DOCS))
            sweep.assert_called_once()
            pending = sweep.call_args.kwargs["skip_path"]
            return {p for p in (opened, saved, untouched) if pending(p)}

        self.assertEqual(skipped(13), {opened, saved})
        trial.tick(14)
        self.assertEqual(skipped(12 + bh.WRITER_WINDOW), {saved})
        self.assertFalse(skipped(13 + bh.WRITER_WINDOW))

    def test_watch_reset_drops_previous_evidence_then_allows_new_observations(self):
        trial = Replay()
        trial.tick(10, writable=OUTPUTS)
        trial.burst.settle(11, reset=True)
        trial.burst_at()
        self.assertEqual(trial.tick(13, wrote=512, writable=OUTPUTS).x[12:14], [0.0, 0.0])
        trial.burst_at(15.5)
        self.assertEqual(trial.tick(16, wrote=512).x[12:14], [1.0, 0.0])

    def test_entropy_and_counts_stay_with_observed_files(self):
        trial = Replay(baseline_ready=lambda path: True, baseline_measure=lambda path, score: 0.2)
        docs = tuple(f"{DOCS}/note{i}.md" for i in range(8))
        trial.tick(10, writable=docs)
        with (
            patch.object(bh.self_identity, "suppress_self_read", return_value=contextlib.nullcontext()),
            patch.object(bh, "regular", return_value=contextlib.nullcontext(15)),
            patch.object(bh.os, "pread", return_value=bytes(range(256)) * 16),
        ):
            trial.burst_at(paths=(*docs[:2], f"{DOCS}/unrelated.zip", *docs[2:]))
        self.assertEqual(trial.burst.immune_activity(13)[1], 1.0)
        self.assertEqual(trial.tick(13, wrote=1).x[12:14], [0.5, 0.0])
        trial.tick(14, writable=docs)
        with (
            patch.object(bh.self_identity, "suppress_self_read", return_value=contextlib.nullcontext()),
            patch.object(bh, "regular", return_value=contextlib.nullcontext(16)),
            patch.object(bh.os, "pread", return_value=bytes(range(256)) * 16),
        ):
            trial.burst_at(15, docs)
        self.assertEqual(trial.tick(16, wrote=1).x[12:14], [0.5, 1.0])

    def test_unrelated_startup_activity_excludes_adaptation_only(self):
        trial = Replay()
        trial.startup = True
        row = trial.tick(10, wrote=1, clean=False)
        self.assertEqual(row.x[14], 0.0)
        self.assertFalse(trial.tick(11, wrote=1, clean=True).clean)
        row = trial.tick(12, writable=("/fixture/home/.profile",), wrote=1)
        self.assertEqual(row.x[14], 0.85)
        row = trial.tick(13, readonly=("/fixture/home/.profile",), wrote=1)
        self.assertEqual(row.x[14], 0.0)

    def test_entropy_needs_change_from_a_prior_baseline_or_matching_displacement(self):
        docs = tuple(f"{DOCS}/n{i}.md" for i in range(6))
        for baseline, expected in ((None, 0.0), (0.99, 0.0), (0.81, 0.0), (0.5, 1.0)):
            with self.subTest(baseline=baseline):
                trial = Replay(baseline_ready=lambda p: True, baseline_measure=lambda p, score: baseline)
                trial.tick(10, writable=docs)
                trial.burst_at(paths=docs)
                self._set_sample(trial, docs[-1])
                sample = trial.tick(13, wrote=65536)
                self.assertEqual(sample.x[13], expected)
                self.assertEqual(sample.level > 0, bool(expected))

        # High-entropy side files (for instance backups) alone are insufficient.
        for displaced in (0, 1, 2, 3, 6):
            trial = Replay()
            trial.tick(10, writable=OUTPUTS)
            for output in OUTPUTS[:displaced]:
                trial.burst.record(Path(output).with_suffix(""), 12.25, bh.DELETE)
            trial.burst_at()
            with patch.object(trial.burst, "_read_entropy", return_value=1.0) as read:
                sample = trial.tick(13, wrote=65536)
            self.assertEqual(read.call_count, 2 * int(displaced >= 3))
            self.assertEqual(sample.x[13], float(displaced >= 3))
            self.assertEqual(sample.level > 0, displaced >= 3)

    def test_both_halves_of_a_displacement_must_follow_the_writer_snapshot(self):
        for removed_at, expected in ((9.9, 0), (10.0, 0), (10.1, 1), (12.75, 1)):
            with self.subTest(removed_at=removed_at):
                trial = Replay()
                trial.tick(10, writable=OUTPUTS)
                def removals():
                    for output in OUTPUTS:
                        trial.burst.record(Path(output).with_suffix(""), removed_at, bh.DELETE)
                if removed_at < 12.5:
                    removals()
                trial.burst_at()
                if removed_at > 12.5:
                    removals()
                with patch.object(trial.burst, "_read_entropy", return_value=1.0) as read:
                    sample = trial.tick(13, wrote=65536)
                self.assertEqual(read.call_count, 2 * expected)
                self.assertEqual(sample.x[13], float(expected))

    def test_one_compressed_export_or_moving_originals_does_not_imply_a_group_shift(self):
        for removal, measures in ((bh.MOVED_FROM, []), (bh.DELETE, [1.0, 0.5]), (bh.DELETE, [0.4, 1.0])):
            trial = Replay()
            trial.tick(10, writable=OUTPUTS)
            for path in OUTPUTS:
                trial.burst.record(Path(path).with_suffix(""), 12.25, removal)
            trial.burst_at()
            with patch.object(trial.burst, "_read_entropy", side_effect=measures) as read:
                sample = trial.tick(13, wrote=65536)
            self.assertEqual(read.call_count, len(measures))
            if measures:
                self.assertNotEqual(*[call.args[0] for call in read.call_args_list])
            self.assertEqual(sample.x[13], 0.0)
            self.assertEqual(sample.level, 0)

    @staticmethod
    def _set_sample(trial, path):
        trial.burst._last_entropy_token = bh._target_token(path)
        trial.burst._last_entropy_at = 12.5
        trial.burst._last_entropy = 1.0
        trial.burst._last_entropy_ts = 12.5

    def test_partial_missing_and_memory_only_samples_never_bridge_a_gap(self):
        for gap in ({"partial": True}, {"missing": True}, {"missing": True, "mem": {"new_code": 1.0}}):
            with self.subTest(gap=gap):
                trial = Replay()
                trial.tick(10, writable=OUTPUTS)
                trial.tick(11, writable=OUTPUTS, **gap)
                trial.burst_at()
                self.assertEqual(trial.tick(13, wrote=1).x[12:14], [0.0, 0.0])
        trial = Replay()
        trial.tick(10, writable=OUTPUTS)
        trial.burst_at()
        row = trial.tick(13, wrote=1, partial=True, mem={"new_code": 1.0}, credential=True)
        self.assertFalse(row.clean)
        self.assertEqual(row.x[11:], [1.0, 0.0, 0.0, 0.0, 0.8])

    def test_reused_pid_changed_exe_and_suspend_do_not_inherit_events(self):
        reused = (ACTOR[0], b"30002", ACTOR[2])
        changed = (ACTOR[0], ACTOR[1], "/fixture/bin/other")
        for kwargs in ({"identity": reused}, {"identity": changed}, {"actual": reused},
                       {"actual": changed}, {"dt": 599.0}):
            with self.subTest(kwargs=kwargs):
                trial = Replay()
                trial.tick(10, writable=OUTPUTS)
                trial.burst_at()
                self.assertEqual(trial.tick(13, wrote=1, **kwargs).x[12:14], [0.0, 0.0])
        trial = Replay()
        trial.tick(10, writable=OUTPUTS)
        trial.burst_at(31)
        self.assertEqual(trial.tick(32, wrote=1).x[12:14], [0.0, 0.0])

    def test_mismatched_mapping_identity_ends_a_write_interval(self):
        trial = Replay()
        trial.tick(10, writable=OUTPUTS)
        self.assertIn(ACTOR, trial.processes._write_windows)
        stale = b"(fixture) " + b"0 " * 19 + b"30002"
        with (
            patch.object(bh.time, "monotonic", return_value=11),
            patch("builtins.open", side_effect=lambda *_: io.BytesIO(stale)),
        ):
            trial.processes.inspect_mappings({ACTOR})
        self.assertFalse(trial.processes._write_windows)
        self.assertEqual(trial.processes.stats["unavailable"], 1)

    def test_monitor_rechecks_live_actor_before_assessing_any_channel(self):
        mon = monitor.Monitor.__new__(monitor.Monitor)
        mon.settings = {"learn": False}
        mon._immune_ml_levels = {}
        mon.immune = Mock()
        mon.immune.assess_telemetry.return_value = (None, None)
        actor = ("99999999", *ACTOR[1:])
        owner = SimpleNamespace(st_uid=42)
        proc = SimpleNamespace(stat=Mock(return_value=owner), getuid=lambda: 42)

        def observe(identity):
            mon._observe_immune_telemetry(identity, "writer", [1.0] * 16, 3.0, False)

        with (
            patch.object(monitor.self_identity, "is_hearthav_process", return_value=False),
            patch.object(bh, "process_identity", return_value=actor) as kernel,
            patch.object(bh, "os", proc),
        ):
            for invalid in (b"0", b"30001x", b"1" * 22, b"30002"):
                observe((actor[0], invalid, actor[2]))
            observe((*actor[:2], "/fixture/bin/other"))
            owner.st_uid = 43
            observe(actor)
            owner.st_uid = 42
            kernel.side_effect = ProcessLookupError
            observe(actor)
            mon.immune.assess_telemetry.assert_not_called()
            kernel.side_effect = None
            observe(actor)
            mon.immune.assess_telemetry.assert_called_once()
            self.assertEqual(mon.immune.assess_telemetry.call_args.kwargs["pids"], (int(actor[0]),))
            self.assertEqual(mon.immune.assess_telemetry.call_args.kwargs["expected_start_ticks"], 30001)

    def test_cached_mesh_signal_vetoes_learning_but_cannot_authorize_a_response(self):
        import hearth_immune

        def respond(sig, **thresholds):
            level = 2 if sig.score >= thresholds["m2_threshold"] else 1
            return SimpleNamespace(incident_id=sig.incident_id, final_response=level)

        engine = SimpleNamespace(
            sync_external_control=Mock(), ml_sentinel=Mock(), _baseline_learning_frozen=False,
            _released=hearth_immune.ReleasedAssessments(lambda: 0),
            handle_signal=Mock(side_effect=respond),
        )
        engine.assess_telemetry = hearth_immune.ImmuneEngine.assess_telemetry.__get__(engine)
        engine.ml_sentinel.observe.side_effect = [
            SimpleNamespace(lineage_id="writer", recommended_level=level, top_factors=(),
                            score=(0.1, 0.45, 0.9)[level], threshold_m1=0.35, threshold_m2=0.7)
            for level in (0, 1, 1, 2, 2, 0, 1)
        ]
        mon = monitor.Monitor.__new__(monitor.Monitor)
        mon.settings = {"learn": True}
        mon.profile = SimpleNamespace(paused=False)
        mon._immune_ml_levels = {}
        mon.immune, mon.log = engine, Mock()
        mon.mesh = SimpleNamespace(learning_frozen=False, is_pid_corroborated=Mock(return_value=True))
        actor = ("99999999", *ACTOR[1:])
        with (
            patch.object(monitor.self_identity, "is_hearthav_process", return_value=False),
            patch.object(bh, "same_process", return_value=True),
        ):
            for expected_count in (0, 1, 1, 2, 2, 2):
                mon._observe_immune_telemetry(actor, "writer", [0.0] * 16, 3.0, True)
                self.assertEqual(engine.handle_signal.call_count, expected_count)
                hints = engine.ml_sentinel.observe.call_args.kwargs
                self.assertFalse(hints["allow_adapt"] or hints["is_benign_hint"])
            first, second = (c.args[0] for c in engine.handle_signal.call_args_list)
            self.assertEqual(first.incident_id, second.incident_id)
            for sig in (first, second):
                self.assertFalse(sig.corroborated or sig.canary_tripped)
                self.assertEqual(sig.expected_start_ticks, 30001)
            mon._on_immune_thawed(first.incident_id, "writer", True)
            mon.mesh.is_pid_corroborated.return_value = False
            mon._observe_immune_telemetry(actor, "writer", [0.0] * 16, 3.0, True)
            self.assertNotEqual(engine.handle_signal.call_args.args[0].incident_id, first.incident_id)
            hints = engine.ml_sentinel.observe.call_args.kwargs
            self.assertTrue(hints["allow_adapt"] and hints["is_benign_hint"])

    def test_traps_are_independent_of_ambient_file_writes(self):
        trial = Replay()
        trial.burst_at()
        for bad in (111, (111, True), (111, 0), (111, 30002), (112, 30001), None):
            trial.trap = bad
            self.assertEqual(trial.tick(13, wrote=512).x[12:], [0.0] * 4)
        trial.trap = (111, 30001)
        self.assertEqual(trial.tick(13).x[12:], [0.0, 0.0, 0.0, 0.90])

    def test_resampling_preserves_no_more_than_the_fixed_fd_and_identity_bounds(self):
        trial = Replay(baseline_ready=lambda path: True)
        with patch.object(bh, "FD_LIMIT", 4), patch.object(bh, "CONTEXT_LIMIT", 3):
            self.assertFalse(trial.tick(9, writable=OUTPUTS).clean)
            self.assertFalse(trial.processes._write_windows)
            for i in range(6):
                trial.tick(10, (str(300 + i), *ACTOR[1:]), writable=OUTPUTS[:4])
            windows = trial.processes._write_windows
            self.assertEqual(len(windows), 3)
            self.assertNotIn(DOCS, repr(windows))
            # Every remaining claim is shared. No copy can be assigned to one writer.
            self.assertFalse(trial.processes._recovery_targets)
            self.assertFalse(trial.burst._pending_versions)
            self.assertNotIn(DOCS, repr(trial.processes._recovery_targets))
            self.assertEqual(len(trial.processes._writer_claims), 4)
            self.assertEqual(set(trial.processes._writer_claims.values()), {(3, True)})
            trial.processes.inspect_mappings(set())
            self.assertFalse(windows)
            self.assertFalse(trial.processes._recovery_targets)
            self.assertFalse(trial.processes._writer_claims)
        trial.tick(11, writable=OUTPUTS)
        monitor._bind_immune_observer(trial.monitor, False)
        self.assertFalse(trial.processes._write_windows)
        self.assertFalse(trial.processes._recovery_targets)
        self.assertFalse(trial.processes._writer_claims)

    def test_capped_recovery_history_ends_when_the_binding_is_disabled(self):
        trial = Replay(baseline_ready=lambda path: True)
        with patch.object(bh, "CONTEXT_LIMIT", 3):
            for i in range(6):
                actor = (str(300 + i), *ACTOR[1:])
                doc = Path(DOCS) / f"document{i}.md"
                trial.tick(10, actor, writable=(str(doc),))
                trial.burst.record(doc, 11, bh.DELETE)
                trial.tick(12, actor, wrote=128)
            self.assertEqual(len(trial.processes._completed_writes), 3)
            self.assertFalse(trial.burst._pending_versions)
            trial.tick(13, writable=(str(doc),))
            self.assertEqual(len(trial.burst._pending_versions), 1)
            monitor._bind_immune_observer(trial.monitor, False)
            self.assertFalse(trial.processes._completed_writes)
            self.assertFalse(trial.burst._pending_versions)

    def test_events_in_a_backlog_cannot_attach_to_a_new_handle_sample(self):
        trial = Replay(baseline_ready=lambda path: True)
        trial.burst.settle(9, queued=True)
        doc = Path(DOCS) / "queued.md"
        trial.tick(10, writable=(*OUTPUTS, str(doc)))
        trial.burst_at()
        trial.burst.record(doc, 12.5, bh.DELETE)
        trial.burst.settle(12.6, queued=False)
        self.assertEqual(trial.tick(13, wrote=100).x[12:14], [0.0, 0.0])
        self.assertFalse(trial.processes._completed_writes)
        self.assertIn(inspection.EXTENSION_RUSH, trial.alerts)
        trial.tick(15, writable=OUTPUTS)
        trial.burst_at(at=16)
        self.assertEqual(trial.tick(17, wrote=100).x[12], 1.0)

    def test_skip_untracked_names_and_deduplicate_document_handles(self):
        trial = Replay()
        trial.tick(10, writable=("/dev/null", "/fixture/cache.log", "/fixture/file.txt.part", "/fixture/item.o"))
        self.assertFalse(trial.processes._write_windows)
        trial.tick(11, writable=OUTPUTS * 2)
        self.assertEqual(len(trial.processes._write_windows[ACTOR][1]), len(OUTPUTS))

    def test_changing_descriptor_is_incomplete_and_never_opened(self):
        before = SimpleNamespace(st_mode=0o120300, st_dev=4, st_ino=51)
        entry = SimpleNamespace(path="synthetic-fd", stat=Mock(return_value=before))
        replaced = SimpleNamespace(st_mode=before.st_mode, st_dev=4, st_ino=52)
        for after, names in ((before, OUTPUTS[:2]), (replaced, OUTPUTS[:1] * 2)):
            with (
                patch.object(bh.os, "scandir", return_value=contextlib.nullcontext([entry])),
                patch.object(bh.os, "readlink", side_effect=names),
                patch.object(bh.os, "lstat", return_value=after),
            ):
                self.assertEqual(bh._proc_write_snapshot("/fixture"), ((), False))
        with patch.object(bh.os, "scandir", side_effect=PermissionError):
            self.assertEqual(bh._proc_write_snapshot("/fixture"), ((), False))

    def test_linux_own_procfs_read_only_vs_writable_handles(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "doc.txt"
            with path.open("w") as writer, path.open("r") as reader:
                with os.scandir("/proc/self/fd") as entries:
                    by_number = {entry.name: entry for entry in entries}
                self.assertIsNone(bh._writable_target(by_number[str(reader.fileno())]))
                self.assertEqual(bh._writable_target(by_number[str(writer.fileno())]), str(path.resolve()))

    def test_linux_inotify_and_closed_descriptors_reach_the_model(self):
        """Only create fresh inert text files in the guest. Never signal a process."""
        trial = Replay()
        def sample(at, written):
            vector = [0.0] * 12
            vector[8] = bh.adaptive.scale(written)
            trial.processes._pending_immune_obs[identity] = (vector, 3.0, True, False, written)
            with patch.object(bh.time, "monotonic", return_value=at):
                trial.processes._dispatch_immune_observation(
                    identity, base, identity[2], identity[0], bh.ExecutableAreas(b""), set(), {}
                )

        with tempfile.TemporaryDirectory() as tmp, contextlib.closing(bh.Watches()) as watches:
            root = Path(tmp).resolve()
            watches.add(root, root)
            outputs = {root / Path(name).name for name in OUTPUTS}
            untracked = root / "save.opaque_save"
            preserved = []
            trial.processes.immune_protected_roots = (root,)
            trial.processes.immune_pre_write_observer = lambda path, *_: preserved.append(path)
            # Use a dedicated writer. The test runner can hold more than the
            # production descriptor limit by the time this test runs.
            code = """
import sys
from contextlib import ExitStack
with ExitStack() as stack:
    writers = [stack.enter_context(open(name, "xb")) for name in sys.argv[1:]]
    print("ready", flush=True)
    if sys.stdin.readline():
        for handle in writers:
            handle.write(b"An inert text export.")
print("done", flush=True)
sys.stdin.readline()
"""
            with subprocess.Popen([sys.executable, "-IB", "-c", code, *outputs, untracked],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
                self.assertEqual(child.stdout.readline(), b"ready\n")
                base = f"/proc/{child.pid}"
                identity = bh.process_identity(base, str(child.pid))
                sample(10, 0)
                self.assertIn(untracked, preserved)
                self.assertEqual(len(trial.processes._write_windows[identity][1]), len(outputs))
                before = bh.io_counters(base)[1]
                child.stdin.write(b"write\n")
                child.stdin.flush()
                self.assertEqual(child.stdout.readline(), b"done\n")
                written = bh.io_counters(base)[1] - before
                self.assertGreater(written, 0)
                closed = {path for path, mask in watches.read() if mask & bh.CLOSE_WRITE}
                self.assertEqual(closed, outputs | {untracked})
                for path in closed:
                    trial.burst.record(path, 12.5, bh.CLOSE_WRITE)
                sample(13, written)
                self.assertEqual(trial.sample.x[12:14], [1.0, 0.0])
                self.assertEqual(trial.sample.level, 0)


if __name__ == "__main__":
    if sys.argv[1:] == ["--compare"]:
        print(json.dumps(compare(), sort_keys=True))
    else:
        unittest.main()
