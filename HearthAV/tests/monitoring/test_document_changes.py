# SPDX-License-Identifier: GPL-2.0-only
"""Offline document name observations, including the real monitor callback."""
from contextlib import closing
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import alert_rules
import behavior as b
import decisions
from document_changes import DocumentReplacements
import inspection
import monitor


class Replacements(unittest.TestCase):
    def setUp(self):
        self.emit = Mock()
        self.watch = b.Changes(self.emit)
        # Do not sample files for simulated saves on synthetic paths.
        self.watch._sample_write_entropy = Mock()

    @staticmethod
    def paths(index):
        name = Path(f"/docs/set-{index % 2}/page{index}.txt")
        return name, name.with_name(name.name + f".{chr(97 + index % 26)}-part-{index}")

    def pair(self, index, at, *, first=b.MOVED_FROM, second=b.MOVED_TO):
        name, extra = self.paths(index)
        self.watch.record(name, at, first)
        self.watch.record(extra, at + 0.125, second)

    def test_both_orders_survive_interleaving_and_only_request_local_review(self):
        for n in range(5):
            name, extra = self.paths(n)
            if n % 2:
                self.watch.record(extra, n, b.CLOSE_WRITE)
                self.watch.record(name, n + 0.125, b.DELETE)
            else:
                self.pair(n, n)
            self.watch.settle(n + 0.125)
        self.watch.settle(6.12)
        self.emit.assert_not_called()
        self.watch.settle(6.125)
        self.watch.settle(9)
        self.emit.assert_called_once_with("review", self.paths(4)[0].parent,
                                          inspection.DOCUMENT_REPLACEMENTS)
        self.watch._sample_write_entropy.assert_not_called()
        kind, rule, text, pid = alert_rules.classify("review", inspection.DOCUMENT_REPLACEMENTS)
        self.assertEqual((kind, rule, pid), ("bulk_activity", "activity.document_replacements", None))
        self.assertNotIn("page", text)
        self.assertTrue(decisions.mcp_restricted("review", rule))
        self.assertIsNone(decisions.key("review", b"/docs/set-0", text, ""))

    def test_distinct_types_in_one_directory_and_non_utf8_names(self):
        for n in range(5):
            name = Path(f"/docs/\udcff{n}." + ("TXT" if n % 2 else "pdf"))
            self.watch.record(name, n, b.DELETE)
            self.watch.record(name.with_name(name.name + (".tag" if n % 2 else ".copy")), n, b.CLOSE_WRITE)
        self.watch.settle(6)
        self.emit.assert_called_once_with("review", Path("/docs"), inspection.DOCUMENT_REPLACEMENTS)

    def test_backups_saves_and_correspondence_controls(self):
        for case in ("copies", "different_dir", "repeat", "single_scope", "restored", "withdrawn",
                     "temp", "rotations", "expired_pair", "case_sensitive", "plain_delete", "single_suffix"):
            with self.subTest(case=case):
                watch = b.Changes(self.emit)
                watch._sample_write_entropy = Mock()
                for n in range(6):
                    at = n * 5
                    name, extra = self.paths(0 if case == "repeat" else n)
                    if case == "single_scope":
                        name, extra = Path(name.name), Path(extra.name)
                    if case == "different_dir":
                        extra = Path("/elsewhere") / extra.name
                    if case == "case_sensitive":
                        extra = extra.with_name(extra.name.upper())
                    if case in ("temp", "rotations", "single_suffix"):
                        suffix = {"temp": (".tmp", ".bak")[n % 2], "rotations": f".{n}",
                                  "single_suffix": ".archive"}[case]
                        extra = name.with_name(name.name + suffix)
                    if case != "copies":
                        watch.record(name, at, b.MOVED_FROM)
                    if case != "plain_delete":
                        watch.record(extra, at + (3.01 if case == "expired_pair" else 0), b.MOVED_TO)
                    if case == "restored":
                        watch.record(name, at + 0.8, b.MOVED_TO)
                    if case == "withdrawn":
                        watch.record(extra, at + 0.8, b.DELETE)
                    watch.settle(at + 4.5)
                self.emit.assert_not_called()

    def test_repeated_names_do_not_renew_pair_or_inflate_the_count(self):
        for n, at in enumerate((0, 3, 4, 5)):
            self.pair(n, at)
        name, extra = self.paths(0)
        for n in range(300):
            at = 6 + n / 20
            self.watch.record(name, at, b.MOVED_FROM)
            self.watch.record(extra, at, b.MOVED_TO)
        self.watch.settle(22)
        self.pair(4, 30.2)
        # Only the first pair has expired. A refreshed duplicate would
        # complete a five-document batch and trigger review by 32.325.
        self.assertNotIn(name, self.watch.replacements.pairs)
        self.watch.settle(32.5)
        self.assertEqual(len(self.watch.replacements.pairs), 4)
        self.emit.assert_not_called()

    def test_duplicates_cannot_move_a_pending_half_past_a_writer_sample(self):
        name, side = self.paths(0)
        for first, second in ((None, side.suffix), (side.suffix, None)):
            with self.subTest(first=first):
                window = DocumentReplacements()
                window.observe(name, first, 1)
                window.observe(name, first, 2)
                window.observe(name, second, 3)
                self.assertTrue(window.paired_after(side, 0.99, 3))
                self.assertFalse(window.paired_after(side, 1, 3))
                self.assertFalse(window.paired_after(side, 1.5, 3))
                self.assertFalse(window.paired_after(side, 0, 2.99))
                self.assertFalse(window.paired_after(side, 0, 33.01))
                window.clear()
                window.observe(name, first, 1)
                window.observe(name, first, 3.9)
                window.observe(name, second, 4.01)
                self.assertFalse(window.pairs)

    def test_exact_side_name_and_original_deletion_are_independent(self):
        name, side = self.paths(0)
        other = side.with_suffix(side.suffix.upper())
        window = DocumentReplacements()
        window.observe(name, side.suffix, 1, deleted_or_written=True)
        window.observe(name, other.suffix, 1.5)
        window.observe(name, None, 2)
        self.assertTrue(window.paired_after(side, 0, 2))
        self.assertFalse(window.paired_after(other, 0, 2))
        self.assertFalse(window.paired_after(side, 0, 2, require_deleted=True))
        # A later removal cannot upgrade a completed move or change its time.
        window.observe(name, None, 3, deleted=True)
        window.observe(name, side.suffix, 4)
        self.assertFalse(window.paired_after(side, 0, 4, require_deleted=True))
        self.assertFalse(window.paired_after(side, 2, 4))
        window.cancel(name, other.suffix)
        self.assertTrue(window.paired_after(side, 0, 4))
        window.cancel(name, side.suffix)
        self.assertFalse(window.paired_after(side, 0, 4))

    def test_original_delete_survives_a_duplicate_move_in_either_order(self):
        name, side = self.paths(0)
        for deleted_first in (False, True):
            with self.subTest(deleted_first=deleted_first):
                window = DocumentReplacements()
                window.observe(name, None, 1, deleted=deleted_first)
                window.observe(name, None, 2, deleted=not deleted_first)
                window.observe(name, side.suffix, 3)
                self.assertTrue(window.paired_after(side, 0, 3, require_deleted=True))
                self.assertFalse(window.paired_after(side, 1, 3, require_deleted=True))

    def test_monitor_distinguishes_delete_from_move_in_both_orders(self):
        for removed in (b.DELETE, b.MOVED_FROM):
            for side_first in (False, True):
                with self.subTest(removed=removed, side_first=side_first):
                    watch = b.Changes(self.emit)
                    name, side = self.paths(0)
                    events = [(name, removed), (side, b.CLOSE_WRITE)]
                    if side_first:
                        events.reverse()
                    for at, (path, mask) in enumerate(events, 1):
                        watch.record(path, at, mask)
                    paired = watch.replacements.paired_after
                    self.assertTrue(paired(side, 0, 2))
                    self.assertEqual(paired(side, 0, 2, require_deleted=True), removed == b.DELETE)

    def test_rename_labels_need_more_variety_than_delete_and_write_pairs(self):
        for n in range(6):
            stem, _ = self.paths(n)
            side = stem.with_name(stem.name + (".draft-1", ".editorial", ".final")[n % 3])
            self.watch.record(stem, n, b.MOVED_FROM)
            self.watch.record(side, n, b.MOVED_TO)
        self.watch.settle(7)
        self.emit.assert_not_called()
        for n, label in ((6, ".DRAFT-02"), (7, ".draft-3")):
            stem, _ = self.paths(n)
            self.watch.record(stem, n + 2, b.DELETE)
            self.watch.record(stem.with_name(stem.name + label), n + 2, b.CLOSE_WRITE)
        self.watch.settle(11)
        self.emit.assert_not_called()
        stem, _ = self.paths(8)
        self.watch.record(stem, 12, b.DELETE)
        self.watch.record(stem.with_name(stem.name + ".final"), 12, b.CLOSE_WRITE)
        self.watch.settle(13.99)
        self.emit.assert_not_called()
        self.watch.settle(14)
        self.emit.assert_called_once_with("review", stem.parent, inspection.DOCUMENT_REPLACEMENTS)

    def test_revision_counters_and_dates_are_one_naming_pattern(self):
        for fmt in (".part-{}", ".v{}-draft", ".2026-12-{}", ".revision-{}"):
            with self.subTest(fmt=fmt):
                watch = b.Changes(self.emit)
                for n in range(6):
                    original, _ = self.paths(n)
                    suffix = fmt.format(str(n + 8).zfill(2) if n % 2 else n + 8)
                    if n % 2:
                        suffix = suffix.upper()
                    watch.record(original, n, b.MOVED_FROM)
                    watch.record(original.with_name(original.name + suffix), n, b.MOVED_TO)
                watch.settle(7)
                self.emit.assert_not_called()

    def test_expiry_boundary_capacity_and_dropped_batches(self):
        window = DocumentReplacements()
        for n in range(500):
            window.observe(self.paths(n)[0], None, 1)
        self.assertEqual(len(window.pending), window.MAX_PENDING)
        window.observe(self.paths(0)[0], ".extra", 2)
        self.assertFalse(window.pairs)
        for n in range(500):
            path = self.paths(n)[0]
            window.observe(path, None, 3)
            window.observe(path, self.paths(n)[1].suffix, 3)
        self.assertEqual(len(window.pairs), window.MAX_PAIRS)
        latest = {self.paths(i)[0] for i in range(500 - window.MAX_PAIRS, 500)}
        self.assertIn(window.review_path(33), latest)
        self.assertFalse(window.pending or window.pairs)
        for n in range(5):
            self.pair(n, n)
        self.watch.settle(5, reset=True)
        self.watch.settle(7)
        self.assertFalse(self.watch.replacements.pairs)
        self.emit.assert_not_called()

    def test_queue_drain_precedes_review_and_create_cancels_before_close(self):
        for n in range(5):
            self.pair(n, n)
        self.watch.settle(7, queued=True)
        self.emit.assert_not_called()
        returning = self.paths(0)[0]
        previous = self.watch.recent.get(returning)
        self.watch.record(returning, 7.1, b.CREATE)
        self.watch.settle(7.2)
        self.emit.assert_not_called()
        self.assertNotIn(returning, self.watch.replacements.pairs)
        self.assertEqual(self.watch.recent.get(returning), previous)

    def test_completed_queue_still_raises_persistent_review(self):
        for n in range(5):
            self.pair(n, n)
        self.watch.settle(7, queued=True)
        self.emit.assert_not_called()
        self.watch.settle(7.2)
        self.emit.assert_called_once_with("review", self.paths(4)[0].parent,
                                         inspection.DOCUMENT_REPLACEMENTS)

    def test_scheduled_deadline_has_no_rounding_gap(self):
        at = 7.000000000000001
        for n in range(5):
            self.watch.record(self.paths(n)[0], at - 0.125, b.MOVED_FROM)
        for n in range(5):
            self.watch.record(self.paths(n)[1], at, b.MOVED_TO)
        deadline = self.watch.replacements.next_check
        self.assertLess(deadline - at, DocumentReplacements.SETTLE_SECONDS)
        self.watch.settle(deadline)
        self.emit.assert_called_once()

    def test_unfinished_evidence_expires_even_when_idle(self):
        self.pair(0, 1)
        self.watch.record(self.paths(1)[0], 1.5, b.MOVED_FROM)
        self.watch.settle(5)
        self.assertFalse(self.watch.replacements.pending)
        self.assertTrue(self.watch.replacements.pairs)
        self.watch.settle(32)
        self.assertFalse(self.watch.replacements.pairs)
        self.emit.assert_not_called()

    def test_linux_writable_close_does_not_promote_a_completed_rename(self):
        """Closing an unchanged writable file also generates CLOSE_WRITE."""
        with tempfile.TemporaryDirectory() as tmp, closing(b.Watches()) as watches:
            root = Path(tmp).resolve()
            pairs = []
            for n in range(6):
                original = root / f"note{n}.{'txt' if n % 2 else 'md'}"
                original.write_text("An unchanged note.")
                label = (".draft", ".editorial", ".final")[n % 3]
                pairs.append((original, root / (original.name + label)))
            watches.add(root, root)
            for original, side in pairs:
                with original.open("r+b"):
                    original.rename(side)
            closed = set()
            for path, mask in watches.read():
                self.assertIsNotNone(path)
                if mask & b.CLOSE_WRITE:
                    closed.add(path)
                if mask & (b.MOVED_FROM | b.MOVED_TO | b.CLOSE_WRITE):
                    self.watch.record(path, 1, mask)
            self.assertEqual(closed, {side for _, side in pairs})
            for side in closed:
                paired = self.watch.replacements.paired_after
                self.assertTrue(paired(side, 0, 1))
                self.assertFalse(paired(side, 0, 1, require_deleted=True))
            self.watch.settle(3)
            self.emit.assert_not_called()

    def test_linux_watches_report_real_moves_and_reverted_saves(self):
        with tempfile.TemporaryDirectory() as tmp, closing(b.Watches()) as watches:
            root = Path(tmp).resolve()
            pairs = []
            for n in range(6):
                name, extra = self.paths(n)
                folder = root / name.parent.name
                folder.mkdir(exist_ok=True)
                (folder / name.name).write_text("A harmless note.")
                pairs.append((folder / name.name, folder / extra.name))
            for folder in root.iterdir():
                watches.add(folder, folder)
            service = monitor.Monitor.__new__(monitor.Monitor)
            service.burst, service.watches = self.watch, watches
            service.roots, service.reset_at = [], None
            for original, side in pairs:
                original.rename(side)
                side.rename(original)
            service.handle()
            self.watch.settle(b.time.monotonic() + 2.5)
            self.emit.assert_not_called()
            for original, side in pairs:
                original.rename(side)
            service.handle()
            deadline = self.watch.replacements.next_check
            self.assertIsNotNone(deadline)
            self.emit.assert_not_called()
            self.watch.settle(deadline)
            self.assertEqual(self.emit.call_count, 1)
            self.assertEqual(self.emit.call_args.args[2], inspection.DOCUMENT_REPLACEMENTS)

    def test_monitor_idle_tick_and_lost_event(self):
        service = monitor.Monitor.__new__(monitor.Monitor)
        service.burst = self.watch
        service.watches = Mock()
        service.event_losses = 0
        service.problem = Mock()
        service.reset_at = None
        service.roots = []
        records = [(p, m) for n in range(5)
                   for p, m in zip(self.paths(n), (b.MOVED_FROM, b.MOVED_TO))]
        service.watches.read.side_effect = [records + [(None, b.OVERFLOW)], [], records, []]
        with patch.object(monitor.time, "monotonic", side_effect=[0, 0, 2, 2, 3, 3, 5, 5]):
            service.handle()
            service.reset_at = None
            service.handle()
            self.emit.assert_not_called()
            service.handle()
            self.emit.assert_not_called()
            service.handle()
        self.emit.assert_called_once()
        self.assertEqual(self.emit.call_args.args[2], inspection.DOCUMENT_REPLACEMENTS)

    def test_non_root_subdirectory_rename_does_not_blank_pending_observations(self):
        service = monitor.Monitor.__new__(monitor.Monitor)
        service.burst = self.watch
        service.watches = Mock()
        service.event_losses = 0
        service.problem = Mock()
        service.reset_at = None
        service.roots = []
        service.root_paths = {Path("/docs")}
        for n in range(5):
            for p, m in zip(self.paths(n), (b.MOVED_FROM, b.MOVED_TO)):
                self.watch.record(p, 0, m)
        service.watches.read.side_effect = [
            [(Path("/docs/subdir"), b.MOVE_SELF)],
            [],
            [],
        ]
        with patch.object(monitor.time, "monotonic", side_effect=[0.5, 0.5, 1.0, 1.0, 2.5, 2.5]):
            service.handle()
            self.assertIsNotNone(service.reset_at)
            self.assertGreater(service.reset_at, 40)
            service.handle()
            self.assertTrue(self.watch.replacements.pairs)
            service.handle()
        self.emit.assert_called_once()
        self.assertEqual(self.emit.call_args.args[2], inspection.DOCUMENT_REPLACEMENTS)

    def test_alert_cooldown_and_existing_rush_take_precedence(self):
        for at in (0, 12, 63):
            for n in range(5):
                self.pair(n, at + n / 4)
            self.watch.settle(at + 3.5)
        self.assertEqual(self.emit.call_count, 2)
        self.emit.reset_mock()
        for n in range(4):
            self.watch.record(Path(f"/docs/other{n}.txt.tag"), 150, b.CLOSE_WRITE)
        for n in range(5):
            self.pair(n, 151 + n)
        self.watch.settle(157)
        self.emit.assert_called_once_with("review", Path("/docs"), inspection.EXTENSION_RUSH)


if __name__ == "__main__":
    unittest.main()
