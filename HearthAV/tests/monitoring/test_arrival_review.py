#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Run the monitor loop in discrete steps. All external inputs are fixtures."""
from contextlib import ExitStack, contextmanager, redirect_stdout
import errno
import io
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import events
import guard
import ledger
import monitor
import scanner


class Clock:
    now = 10.

    def monotonic(self):
        return self.now

    def time(self):
        return 1_800_000_000 + self.now


class Watch:
    fd = None

    def __init__(self):
        self.paths = {}
        self.inbox = []
        self.closed = False

    def add(self, path, ref):
        for wd, watched in self.paths.items():
            if watched == path:
                return wd
        wd = len(self.paths) + 1
        self.paths[wd] = path
        return wd

    def read(self):
        batch, self.inbox = self.inbox, []
        return batch

    def close(self):
        self.closed = True


class Arrivals(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        enter = stack.enter_context
        self.clock = Clock()
        self.home = Path(enter(tempfile.TemporaryDirectory()))
        self.root = self.home / "Downloads"
        self.root.mkdir()
        state = self.home / "state"
        enter(patch.dict(os.environ, {"HOME": str(self.home)}, clear=True))
        enter(patch.multiple(scanner, HOME=self.home, STATE=state))
        enter(patch.object(scanner.mountpolicy, "quarantine", return_value=self.home / "unused"))
        enter(patch.multiple(events, STATE=state, time=self.clock))
        enter(patch.object(ledger, "time", self.clock))
        enter(patch.multiple(guard, local_anchor=Mock(return_value=None), heartbeat=Mock(return_value={}),
                             managed_generation=Mock(return_value=None)))
        enter(patch.multiple(monitor.bh, Watches=Watch, _startup_snapshot=Mock(return_value={})))
        enter(patch.multiple(monitor.preferences, STATE=state, private_json=Mock(side_effect=FileNotFoundError)))
        enter(patch.multiple(monitor, STATE=state, DESKTOP_INSTALL=False, time=self.clock, heartbeat=Mock(),
                             current_definitions=Mock(return_value=True), use_fast_background=Mock(return_value=False),
                             inspect_file=self.inspect, Engine=Mock(side_effect=AssertionError("real engine")),
                             database_stamp=Mock(side_effect=AssertionError("real database"))))
        enter(patch.object(monitor.response, "headroom", return_value=0))
        self.log = events.Log()
        stack.callback(self.log.close)
        self.returned = []
        self.replies = {}
        self.session = self.build()

    def engine(self, number=1):
        info = dict(engine="fixture", database=number, signatures=10, db_time=int(self.clock.time()), landlock=1)
        return SimpleNamespace(db=number, info=info, cancel=lambda: None)

    def build(self):
        service = monitor.Monitor(self.log, roots=[self.root], bulk=[], startup=(), processes=False)
        service.integrity = {"valid": True}
        self.addCleanup(service.sweeps.clear)
        service.refresh_preferences = Mock(return_value=False)
        service.refresh_shield = service.checkpoint_model = Mock()
        service.startup.check = service.sample_processes = service.browser.step = Mock()
        service.reviews.start = service.quick.start = service.worker.start = Mock()
        service.worker.is_alive = service.quick.is_alive = lambda: not service.tasks.stop
        service.worker.phase = "Monitoring"
        service.worker.info = self.engine().info
        service.worker.generation = 1
        return service

    def inspect(self, path, engine, *args, **kwargs):
        reply = self.replies.get(path, [])
        if isinstance(reply, Exception):
            raise reply
        self.returned.append((engine.db, path.name, path.read_text()))
        return reply, "", monitor.stamp(path.stat())

    def note(self, name, revision="draft"):
        path = self.root / name
        path.write_text(revision)
        return path

    def rows(self, action):
        page = ledger.page(self.log.db, 0, 50)
        self.assertTrue(page["integrity"]["valid"])
        self.assertFalse(page["has_more"])
        return [row["data"] for row in page["activity"] if row["action"] == action]

    def run_steps(self, schedule):
        service = self.session
        steps = schedule()

        def advance(*_):
            try:
                next(steps)
            except StopIteration:
                service.stop = True
            self.clock.now += 3

        service.reviews.wait = advance
        with redirect_stdout(io.StringIO()):
            service.run()
        self.assertTrue(self.log.integrity()["valid"])

    def run_worker(self):
        service = self.session
        take = service.tasks.next

        def next_path():
            if not service.tasks.stop and not service.tasks.load()[1]:
                raise AssertionError("No fixture work remains")
            return take()

        with patch.object(service.tasks, "next", next_path):
            service.worker.run()
        self.assertFalse(service.worker.fatal, service.worker.fatal)

    def drain_one(self):
        service = self.session
        self.assertTrue(service.tasks.load()[1])
        path = service.tasks.next()
        try:
            service.worker.check(path, self.engine(service.worker.generation))
        finally:
            service.tasks.release_main()
        return path

    def test_replacement_walk_reopens_the_new_root_and_checks_its_note(self):
        service = self.session
        original = service.watches

        def steps():
            self.assertTrue(service.watch_checked)
            self.root.rename(self.home / "Old")
            self.root.mkdir()
            path = self.note("schedule.txt")
            original.inbox.append((self.root, monitor.bh.MOVE_SELF))
            yield
            self.assertFalse(service.watch_checked)
            self.assertEqual(service.coverage_errors, 1)
            self.assertEqual(len(self.rows("queue_drained")), 1)
            yield
            self.assertTrue(original.closed)
            self.assertIn(self.root, service.watches.paths.values())
            self.assertTrue(service.watch_checked)
            self.assertEqual(service.tasks.load(), (1, 1))
            self.assertEqual(len(self.rows("queue_drained")), 1)
            self.assertEqual(self.drain_one(), path)
            yield
            self.assertEqual(self.rows("queue_drained")[-1]["checked"], 1)

        self.run_steps(steps)
        self.assertEqual(self.returned, [(1, "schedule.txt", "draft")])
        self.assertEqual(len(self.rows("queue_drained")), 2)
        self.assertEqual(self.log.db.execute("SELECT level FROM events").fetchall(), [("error",)])

    def test_watch_budget_gap_survives_retries_until_complete_walk(self):
        service = self.session
        service.power["sweep"] = 1
        service.watch_profile = True
        service.roots_watched = Mock(return_value=True)
        service.browser.status = dict(state="observed", gaps=0)
        service.unified.status = dict(file_policy=True, mode="lsm", partial=False, control=True,
                                      pending=False, profile="strict")
        for folder in ("a", "b"):
            (self.root / folder).mkdir()
            self.note(folder + "/meeting.txt")

        def assert_gap():
            self.assertEqual(events.load("status.json")["coverage_errors"], 1)
            self.assertEqual(service.scanner_state(service.worker.info), "watch")
            self.assertTrue(service.profile.paused)

        def steps():
            assert_gap()
            self.assertEqual(service.tasks.load(), (2, 2))
            self.drain_one()
            self.drain_one()
            # Reach the next pass after the initial cooldown has expired.
            self.clock.now += 61
            yield
            assert_gap()
            self.assertEqual(self.rows("queue_drained")[-1]["watch_errors"], 1)
            budget.return_value = 10
            service.power["batch"] = 1
            yield
            self.assertTrue(service.sweeps)
            assert_gap()
            yield
            assert_gap()
            yield
            self.assertFalse(service.sweeps)
            self.assertEqual(events.load("status.json")["coverage_errors"], 0)
            self.assertEqual(service.scanner_state(service.worker.info), "ready")
            self.assertEqual(self.rows("queue_drained")[-1]["watch_errors"], 0)
            self.assertEqual(set(service.watches.paths.values()), {self.root, self.root / "a", self.root / "b"})

        with patch.object(monitor, "_inotify_watch_budget", return_value=1) as budget, \
                patch.object(self.log, "emit", wraps=self.log.emit) as emit:
            self.run_steps(steps)
            emit.assert_called_once()
            self.assertEqual(budget.call_count, 3)
        self.assertEqual(len(self.returned), 2)

    def test_enospc_backoff_preserves_gap_without_repeating_alerts(self):
        service = self.session
        service.power["sweep"] = 1
        folder = self.root / "reports"
        folder.mkdir()
        add = service.watches.add
        attempts = []

        def watch(path, ref):
            if path == folder:
                attempts.append(self.clock.now)
                if len(attempts) < 3:
                    raise OSError(errno.ENOSPC, "Watch limit")
            return add(path, ref)

        def steps():
            # Attempts at 10 and 16 fail. Both backoffs span a full retry pass.
            for _ in range(6):
                self.assertFalse(service.watch_checked)
                self.assertEqual(events.load("status.json")["coverage_errors"], 1)
                yield
            self.assertEqual(attempts, [10, 16, 28])
            self.assertTrue(service.watch_checked)
            self.assertEqual(service.coverage_errors, 0)
            self.assertEqual(service._enospc_backoff, 0)
            self.assertIn(folder, service.watches.paths.values())

        with patch.object(service.watches, "add", watch), patch.object(self.log, "emit", wraps=self.log.emit) as emit:
            self.run_steps(steps)
            emit.assert_called_once()

    def test_watch_permission_errors_keep_scans_eligible(self):
        service = self.session
        service.power["sweep"] = 1
        (self.root / "drafts").mkdir()
        paths = {self.note("drafts/notes.txt"), self.note("final.txt")}
        add = service.watches.add
        service.watches.add = Mock(side_effect=PermissionError(errno.EACCES, "Cannot watch folder"))

        def steps():
            self.assertFalse(service.watch_checked)
            self.assertEqual(service.coverage_errors, 2)
            self.assertEqual(service.tasks.load(), (2, 2))
            self.assertEqual({self.drain_one(), self.drain_one()}, paths)
            service.watches.add = add
            yield
            self.assertTrue(service.watch_checked)
            self.assertEqual(service.coverage_errors, 0)
            self.assertEqual(service.tasks.load(), (0, 0))

        self.run_steps(steps)

    def test_queue_loss_discards_replacement_history_before_next_watch(self):
        service = self.session
        original = service.watches
        changes = []
        for index in range(5):
            path = self.home / "Documents" / str(index % 2) / f"notes{index}.txt"
            changes.append((path, monitor.bh.MOVED_FROM))
            changes.append((path.with_name(path.name + f".tag{chr(97 + index)}"), monitor.bh.MOVED_TO))
        original.inbox.extend(changes)

        def reviews():
            return self.log.db.execute("SELECT reason FROM events WHERE level='review'").fetchall()

        def steps():
            self.assertFalse(reviews())
            # A full queue rebuilds watches immediately, before reading another batch.
            service.tasks.dropped = 1
            yield
            self.assertTrue(original.closed)
            self.assertEqual(service.event_losses, 1)
            self.assertFalse(reviews())
            service.watches.inbox.extend(changes)
            yield
            self.assertFalse(reviews())
            yield
            self.assertEqual(reviews(), [(monitor.inspection.DOCUMENT_REPLACEMENTS,)])

        self.run_steps(steps)

    def test_rejected_startup_checks_retry_as_live_slots_open(self):
        # Login entries are outside the ordinary Downloads reconciliation walk.
        queue = self.session.tasks
        folder = self.home / "login"
        folder.mkdir()
        small, large = folder / "entry", folder / "catalog"
        small.write_text("Meeting notes")
        with large.open("wb") as stream:
            stream.truncate(4 * 1024**2 + 1)
        (folder / "shortcut").symlink_to(small)
        emit = Mock()
        startup = monitor.bh.Startup(emit, queue.submit, [folder])
        for index in range(25000):
            queue.submit(index, True)
        with patch.object(monitor.bh, "digest", wraps=monitor.bh.digest) as digest:
            startup.check()
            self.assertEqual(queue.take_drops(), 2)
            self.assertEqual(queue.next(), 0)
            startup.check()
            self.assertEqual(queue.take_drops(), 1)
            self.assertEqual(queue.next(), 1)
            startup.check()
            self.assertEqual(queue.take_drops(), 0)
            for index in range(2, 25000):
                self.assertEqual(queue.next(), index)
            queue.release_main()
            self.assertEqual(queue.load(), (0, 2))
            self.assertEqual({self.drain_one(), self.drain_one()}, {small, large})
            startup.check()
            self.assertEqual(queue.load(), (0, 0))
            digest.assert_called_once()
        self.assertEqual(emit.call_count, 3)

    def test_startup_retry_rechecks_edits_removals_and_links(self):
        folder = self.home / "login"
        folder.mkdir()
        changed, removed, linked, same = (folder / name for name in ("changed", "removed", "linked", "same"))
        for path in (changed, removed, linked, same):
            path.write_text("draft")
        submit = Mock(return_value=False)
        startup = monitor.bh.Startup(Mock(), submit, [folder])
        startup.check()
        changed.write_text("updated notes")
        removed.unlink()
        linked.unlink()
        linked.symlink_to(changed)
        submit.reset_mock()
        submit.return_value = None  # Existing callbacks may have no return value.
        startup.check()
        startup.check()
        self.assertCountEqual([call.args for call in submit.call_args_list], [(changed, True), (same, True)])
        self.assertNotIn(str(removed), startup.previous)
        self.assertEqual(startup.previous[str(linked)], ["link", str(changed)])

    def test_more_edits_during_a_check_preserve_final_revision(self):
        service = self.session
        path = self.note("minutes.txt")
        for revision in ("first draft", "revised", "for review"):
            path.write_text(revision)
            service.watches.inbox += [(path, flag) for flag in (monitor.bh.ATTRIB, monitor.bh.CLOSE_WRITE)]
            service.handle()
        self.assertEqual(service.tasks.load(), (0, 1))
        self.assertEqual(list(service.quick.pending), [path])
        self.assertEqual(service.tasks.next(), path)

        def editing(*args, **kwargs):
            result = self.inspect(*args, **kwargs)
            path.write_text("final version")
            service.watches.inbox.append((path, monitor.bh.MOVED_TO))
            service.handle()
            list(service.sweep(service.roots, []))
            return result

        with patch.object(monitor, "inspect_file", editing):
            service.worker.check(path, self.engine())
        service.tasks.release_main()
        self.assertEqual(service.tasks.load(), (0, 1))
        self.assertEqual(self.drain_one(), path)
        self.assertEqual(service.tasks.load(), (0, 0))
        self.assertTrue(service.worker.cached(path, monitor.stamp(path.stat())))
        self.assertEqual([row[2] for row in self.returned], ["for review", "final version"])

    def test_arrivals_during_reload_share_slots_and_use_the_new_engine(self):
        service = self.session
        worker = service.worker
        tasks = service.tasks
        worker.generation, worker.info = 0, {}
        original = self.note("letter.txt")
        tasks.submit(original)
        launches = []

        @contextmanager
        def engine(*, startup_check, live):
            startup_check()
            number = len(launches) + 1
            self.assertLessEqual(number, 2)
            launches.append(number)
            if number == 2:
                self.assertEqual(worker.phase, monitor.notify.LOADING)
                path = self.note("agenda.txt")
                for edit in ("first", "second"):
                    path.write_text(edit)
                    service.watches.inbox.append((path, monitor.bh.CLOSE_WRITE))
                    service.handle()
                self.assertEqual(tasks.load(), (0, 1))
            yield self.engine(number)

        def reply(path, current, *args, **kwargs):
            if current.db == 2 and len(self.returned) == 1:
                self.assertFalse(worker.cached(original, monitor.stamp(original.stat())))
                # The generation loop schedules a new pass across the same paths.
                list(service.sweep(service.roots, []))
            outcome = self.inspect(path, current)
            self.clock.now += monitor.DEFINITION_POLL_SECONDS
            return outcome

        def poll():
            if len(self.returned) >= 3:
                tasks.finish()
            return 2

        with patch.object(monitor, "Engine", engine), patch.object(monitor, "database_stamp", poll), \
                patch.object(monitor, "inspect_file", reply):
            self.run_worker()
        self.assertEqual(launches, [1, 2])
        self.assertEqual(self.returned, [(1, "letter.txt", "draft"), (2, "agenda.txt", "second"),
                                         (2, "letter.txt", "draft")])
        self.assertEqual(tasks.load(), (0, 0))
        self.assertEqual(worker.counts, {"checked": 3})

    def test_monitor_schedules_fresh_walk_when_definitions_change(self):
        service = self.session
        first = self.note("letter.txt")

        def steps():
            self.assertEqual(self.drain_one(), first)
            yield
            self.assertEqual(self.rows("queue_drained")[-1]["checked"], 1)
            service.worker.phase = monitor.notify.LOADING
            second = self.note("receipt.txt")
            service.watches.inbox.append((second, monitor.bh.CLOSE_WRITE))
            yield
            self.assertEqual(service.tasks.load(), (0, 1))
            service.worker.invalidate()
            service.worker.generation = 2
            service.worker.info = self.engine(2).info
            service.worker.phase = "Monitoring"
            yield
            self.assertEqual(service.tasks.load(), (1, 2))
            self.assertEqual(self.drain_one(), second)
            self.assertEqual(self.drain_one(), first)
            yield

        self.run_steps(steps)
        self.assertEqual([row["database"] for row in self.rows("engine_loaded")], [1, 2])
        self.assertEqual([row["checked"] for row in self.rows("queue_drained")], [1, 3])
        self.assertEqual([row[:2] for row in self.returned], [(1, "letter.txt"), (2, "receipt.txt"),
                                                              (2, "letter.txt")])

    def test_live_only_completion_does_not_create_another_scheduled_checkpoint(self):
        service = self.session

        def steps():
            checkpoint = events.load("status.json")["last_drained"]
            self.assertTrue(checkpoint)
            path = self.note("reminder.txt")
            service.watches.inbox.append((path, monitor.bh.CLOSE_WRITE))
            yield
            self.assertEqual(events.load("status.json")["pending"], 1)
            self.assertEqual(self.drain_one(), path)
            yield
            report = events.load("status.json")
            self.assertEqual(report["pending"], 0)
            self.assertEqual(report["counts"], {"checked": 1})
            self.assertEqual(report["last_drained"], checkpoint)

        self.run_steps(steps)
        self.assertEqual(len(self.rows("queue_drained")), 1)

    def test_unopened_notes_are_not_returned_inspections(self):
        self.note("clean.txt")
        self.replies[self.note("partial.txt")] = [("review", "Note to review"), ("limit", "Partial reply")]
        self.replies[self.note("denied.txt")] = PermissionError("Permission denied")
        self.replies[self.note("unavailable.txt")] = ValueError("Unavailable")
        self.replies[self.note("moved.txt")] = FileNotFoundError("Moved")
        expected = dict(checked=2, unchecked=2, vanished=1, unknown=3, error=2, review=1, limit=1)

        def steps():
            self.assertEqual(self.session.tasks.load(), (5, 5))
            for _ in range(5):
                self.drain_one()
            yield
            report = events.load("status.json")
            self.assertTrue(events._display_fields(report))
            self.assertEqual(report["counts"], expected)
            row, = self.rows("queue_drained")
            self.assertEqual({k: row.get(k) for k in expected}, expected)

        self.run_steps(steps)
        self.assertCountEqual([row[1] for row in self.returned], ["clean.txt", "partial.txt"])

    def test_orderly_cancel_retains_prior_observations_and_distinguishes_open_errors(self):
        service = self.session
        service.worker.generation, service.worker.info = 0, {}
        service.worker.phase = monitor.notify.LOADING
        paths = [self.note(name + ".txt") for name in ("clean", "partial", "denied", "stopping", "pending")]
        self.replies[paths[1]] = [("review", "Additional note"), ("limit", "Partial reply")]
        self.replies[paths[2]] = PermissionError("Read failed")
        self.replies[paths[3]] = monitor.ScanInterrupted("Stopped", [("review", "Previous note")])
        for path in paths:
            service.watches.inbox.append((path, monitor.bh.CLOSE_WRITE))

        def reply(path, *args, **kwargs):
            if path == paths[3]:
                service.stop = True
                service.tasks.finish()
            return self.inspect(path, *args, **kwargs)

        @contextmanager
        def engine(**kwargs):
            yield self.engine()

        def steps():
            self.assertEqual(service.tasks.load(), (0, 5))
            with patch.object(monitor, "Engine", engine), patch.object(monitor, "inspect_file", reply):
                self.run_worker()
            yield

        self.run_steps(steps)
        report = events.load("status.json")
        self.assertEqual((report["phase"], report["pending"]), ("Stopped", 1))
        self.assertFalse(self.rows("queue_drained"))
        self.assertEqual(report["counts"], dict(checked=2, unchecked=1, interrupted=1, unknown=3,
                                                review=2, limit=1, error=2))
        saved = self.log.db.execute("SELECT level,reason,sha FROM events ORDER BY id").fetchall()
        self.assertEqual(saved, [("review", "Additional note", ""), ("limit", "Partial reply", ""),
                                 ("error", "Read failed", ""), ("review", "Previous note", ""),
                                 ("error", "Scan incomplete. Monitor stopped during the check.", "")])

        stopped = self.assert_stop_snapshot(report)
        self.session = self.build()
        self.returned.clear()
        self.replies.clear()

        def restart():
            self.assertEqual(self.session.tasks.load(), (5, 5))
            for _ in range(5):
                self.drain_one()
            yield

        self.run_steps(restart)
        fresh = events.load("status.json")
        self.assertEqual(fresh["counts"], {"checked": 5})
        self.assertEqual(fresh["pending"], 0)
        self.assertCountEqual([row[1] for row in self.returned], [path.name for path in paths])
        self.assert_stop_snapshot(fresh)
        self.assertEqual(len(self.rows("monitor_stopped")), 2)
        self.assertEqual(self.rows("monitor_stopped")[0], stopped)

    def assert_stop_snapshot(self, report):
        expected = dict(checked=0, pending=report["pending"], enumerating=int(report["enumerating"]),
                        watch_errors=report["coverage_errors"])
        expected.update(report["counts"])
        stopped = self.rows("monitor_stopped")[-1]
        numeric = {k: v for k, v in stopped.items() if k != "policy"}
        self.assertTrue(all(type(n) is int for n in numeric.values()))
        self.assertEqual(numeric, expected)
        return stopped

    def test_stop_preserves_pending_work_and_unfinished_enumeration(self):
        prefs = dict(monitor.preferences.DEFAULTS, batch_size=50)
        self.session.power = monitor.preferences.schedule(prefs, False)
        for index in range(51):
            self.note(f"agenda-{index}.txt")
        self.run_steps(lambda: iter(()))
        report = events.load("status.json")
        self.assertTrue(report["enumerating"])
        self.assertEqual(report["pending"], 50)
        self.assertFalse(self.rows("queue_drained"))
        self.assert_stop_snapshot(report)

    def test_stop_preserves_a_watch_gap_even_with_an_empty_queue(self):
        def steps():
            self.root.rename(self.home / "Old")
            self.session.watches.inbox.append((self.root, monitor.bh.MOVE_SELF))
            yield

        self.run_steps(steps)
        report = events.load("status.json")
        self.assertEqual(report["coverage_errors"], 1)
        self.assertEqual(report["pending"], 0)
        self.assert_stop_snapshot(report)

    def test_stop_snapshot_includes_cancellation_observed_during_join(self):
        service = self.session
        path = self.note("open.txt")

        def steps():
            self.assertEqual(service.tasks.next(), path)
            yield

        def finish_scan(timeout):
            self.assertTrue(service.tasks.stop)
            service.worker.scan_failed(path, RuntimeError("Stopped"))
            service.tasks.release_main()

        # The production callback should run after the ordinary bounded join.
        with patch.object(monitor.Scans, "ident", 1), patch.object(service.worker, "join", finish_scan):
            self.run_steps(steps)
        report = events.load("status.json")
        self.assertEqual(report["counts"], dict(interrupted=1, unknown=1, error=1))
        self.assertEqual(report["pending"], 0)
        self.assert_stop_snapshot(report)


if __name__ == "__main__":
    unittest.main()
