#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Actual local file arrivals and SQLite commits. No desktop, process control or real engine."""
from contextlib import redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import pwd
import select
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import events
import guard
import monitor
import notify
import preferences
import scanner


LABELS = b"example labels key4.db requests.post(\n"
ACTIVE = dict(state="active", gaps=0, overflows=0, blocked=0, system_changes=0,
              directories=2, watches=10)


class LiveReview(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        # The shield reads pw_name and the scanner's directory walk reads
        # the home field by index from the same underlying passwd record.
        self.account = pwd.struct_passwd((
            "fixture", "x", os.getuid(), os.getgid(), "", str(self.home), "/usr/sbin/nologin",
        ))
        self.inbox = self.home / "inbox"
        self.inbox.mkdir()
        self.state = self.home / "state"
        for change in (
            patch.dict(os.environ, HEARTHAV_BOOT="0"),
            patch.multiple(scanner, HOME=self.home, STATE=self.state),
            patch.object(events, "STATE", self.state),
            patch.object(monitor, "STATE", self.state),
            patch.object(preferences, "STATE", self.state),
            patch.object(preferences, "battery", return_value=False),
            patch.object(guard, "local_anchor", return_value=None),
            patch.multiple(notify, STATE=self.state, CURSOR=self.state / "relay.json", job=None),
        ):
            change.start()
            self.addCleanup(change.stop)
        self.log = events.Log()
        self.addCleanup(self.log.close)
        self.monitor = monitor.Monitor(self.log, [self.inbox], [], [], processes=False)
        self.addCleanup(lambda: None if self.monitor.stop else self.monitor.watches.close())
        self.addCleanup(self.monitor.shield_wake.close)
        self.path = self.inbox / "example.py"

    def check_independent_alerts(self, first):
        self.log.desktop = True
        real_exists = Path.exists
        cursor = {"event_id": 0}
        with patch.object(Path, "exists", lambda p: str(p) == "/usr/bin/notify-send" or real_exists(p)), \
             patch.object(events.subprocess, "run") as direct, patch.object(notify.voices, "play"), \
             patch.object(notify, "send", return_value=True) as relay:
            for major in (first, first, not first, not first):
                self.log.emit("match", self.path, "Major trap" if major else "Test match",
                              rule_id="deception.major" if major else None)
            notify.findings(cursor)
            notify.findings(cursor)
        self.assertEqual(direct.call_count, 2)
        messages = [call.args[0] for call in direct.call_args_list]
        for argv in messages:
            self.assertIn("critical", argv)
            self.assertEqual(argv[argv.index("-t")+1], "0")
            self.assertNotIn(self.path.name, str(argv))
        self.assertIn("HearthAV — Possible threat", messages[int(first)])
        major = messages[int(not first)]
        self.assertIn("HearthAV — Major intrusion alert", major)
        relay.assert_called_once_with(True, "Major intrusion alert", major[-1])
        self.assertIn("major alert threshold", major[-1])
        for instruction in ("disconnect", "full scan", "offline scan", "activity", "flagged files",
                            "can trigger", "trusted recovery media"):
            self.assertIn(instruction, major[-1].lower())

    def test_match_then_major_trap(self):
        self.check_independent_alerts(False)

    def test_major_trap_then_match(self):
        self.check_independent_alerts(True)

    def large(self, path):
        with path.open("wb") as f:
            f.write(LABELS)
            f.truncate(monitor.EarlyReview.HASH_LIMIT + 1)

    def test_small_review_reuses_bytes_and_preserves_exact_suppression(self):
        self.path.write_bytes(LABELS)
        with patch.object(monitor, "digest", side_effect=AssertionError("unnecessary read")):
            self.monitor.quick.inspect(self.path)
            self.assertTrue(self.monitor.reviews.take(1))
            row, = self.log.recent(with_ids=True)
            self.assertEqual(row[4], hashlib.sha256(LABELS).hexdigest())
            self.log.decide(row[5], row[6]["review_token"], True)
            self.monitor.quick.inspect(self.path)
            self.assertFalse(self.monitor.reviews.take(2))
            self.assertFalse(self.log.recent())
            self.path.write_bytes(LABELS + b"changed")
            self.monitor.quick.inspect(self.path)
            self.assertTrue(self.monitor.reviews.take(3))
        self.assertTrue(self.log.integrity()["valid"])

    def test_large_preview_preserves_digest_and_approvals(self):
        self.large(self.path)
        self.monitor.worker.settings = dict(preferences.DEFAULTS, auto_quarantine=True)
        self.monitor.worker.responder = self.log
        with patch.object(monitor, "digest", side_effect=AssertionError("slow read")), \
             patch.object(monitor.response, "request") as request:
            self.monitor.quick.inspect(self.path)
            preview, = self.log.recent(with_ids=True)
            self.assertEqual((preview[1], preview[4], preview[6]["scope"]), ("review", "", "event"))
            self.monitor.worker.check(self.path, SimpleNamespace(scan=lambda fd: None))
            request.assert_not_called()
        records = [row for row in self.log.recent(with_ids=True) if row[1] == "review"]
        full, previous = records
        self.assertEqual(previous, preview)
        self.assertEqual(full[4], hashlib.sha256(self.path.read_bytes()).hexdigest())
        self.assertEqual(full[6]["scope"], "file")
        self.log.decide(full[5], full[6]["review_token"], True)
        self.monitor.reviews.take(1)
        self.monitor.quick.inspect(self.path)
        self.assertFalse(self.monitor.reviews.take(2))
        self.assertEqual(self.log.recent(include_limits=False, with_ids=True), [preview])
        self.assertTrue(self.log.integrity()["valid"])

    def test_lost_path_keeps_event_only_alert_without_response(self):
        self.path.write_bytes(LABELS)
        worker = self.monitor.worker
        worker.settings = dict(preferences.DEFAULTS, auto_quarantine=True, pause_process=True)
        worker.responder = self.log

        def verify(fd):
            self.inbox.rename(self.home / "moved")
            return "match", "ClamAV · Fixture"

        with patch.object(monitor.response, "request") as request:
            worker.check(self.path, SimpleNamespace(scan=verify, info={"db_time": time.time()}))
            request.assert_not_called()
        findings = self.log.recent(with_ids=True)
        self.assertCountEqual([row[1] for row in findings], ["match", "review", "error"])
        for row in findings:
            self.assertEqual(row[4], "")
            self.assertEqual(row[6]["scope"], None if row[1] == "error" else "event")
        self.assertNotIn(self.path, worker.cache)
        self.assertTrue(self.log.integrity()["valid"])

    def test_contended_log_cannot_wake_relay_before_commit(self):
        self.path.write_bytes(LABELS)
        thread = threading.Thread(target=self.monitor.quick.inspect, args=(self.path,))
        with self.log.lock:
            thread.start()
            self.assertTrue(self.monitor.quick.urgent.wait(2))
            self.assertFalse(self.monitor.reviews.pending)
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertTrue(self.monitor.reviews.pending)
        self.assertEqual(len(self.log.recent()), 1)
        self.assertTrue(self.log.integrity()["valid"])

    def test_early_review_drops_a_replaced_path(self):
        self.path.write_bytes(LABELS)

        def changed(*args):
            other = self.home / "other"
            other.write_bytes(b"ordinary")
            os.replace(other, self.path)
            return ["fixture"]

        with patch.object(monitor, "rules", side_effect=changed):
            self.monitor.quick.inspect(self.path)
        self.assertFalse(self.log.recent())
        self.assertFalse(self.monitor.reviews.pending)

    def test_early_queue_coalesces_and_bounds_distinct_paths(self):
        quick = self.monitor.quick
        for _ in range(10000):
            quick.submit(self.path)
        self.assertEqual(len(quick.pending), 1)
        for n in range(2050):
            quick.submit(self.inbox / str(n))
        self.assertEqual((len(quick.pending), quick.dropped), (2048, 3))

    def test_wake_coalesces_and_recovers_during_cooldown(self):
        wake = self.monitor.reviews
        wake.start()
        self.addCleanup(wake.close)
        self.assertFalse(os.get_inheritable(wake.fd))
        self.assertFalse(os.get_blocking(wake.fd))
        for _ in range(5000):
            wake.set()
        self.assertTrue(select.select([wake.fd], [], [], 0)[0])
        self.assertTrue(wake.take(1.0))
        self.assertFalse(select.select([wake.fd], [], [], 0)[0])
        wake.set()
        self.assertFalse(wake.take(1.01))
        with patch.object(monitor.time, "monotonic", return_value=1.01), \
             patch.object(monitor.select, "select") as wait:
            wake.wait(999, 1)
            self.assertEqual(wait.call_args.args[0], [999])
            self.assertAlmostEqual(wait.call_args.args[3], wake.INTERVAL - .01)
        self.assertTrue(wake.take(1.0 + wake.INTERVAL))
        self.assertFalse(wake.take(2.0))

    def test_wake_unavailable_uses_pending_flag(self):
        wake = self.monitor.reviews
        with patch.object(os, "eventfd", side_effect=OSError, create=True):
            wake.start()
        self.assertIsNone(wake.fd)
        wake.set()
        self.assertTrue(wake.take(1))
        wake.close()

    def test_inactive_shield_no_extra_checks_and_watch_failure_backs_off(self):
        with patch.dict(os.environ, HEARTHAV_BOOT="1"), \
             patch.object(monitor.pwd, "getpwuid", return_value=self.account), \
             patch.object(guard, "shield_status", return_value=dict(ACTIVE, state="off")) as read, \
             patch.object(notify, "directory_watch", return_value=None) as watch:
            self.monitor.refresh_shield(1, True)
            for _ in range(1000):
                self.monitor.refresh_shield(2, False)
            read.assert_called_once()
            watch.assert_not_called()
            read.return_value = ACTIVE
            for now in range(3, 13, 2):
                self.monitor.refresh_shield(now, True)
                self.monitor.refresh_shield(now + .1, False)
            watch.assert_called_once_with(Path("/run/hearthav-shield-fixture"))
            self.assertEqual(read.call_count, 6)
            self.monitor.refresh_shield(13, True)
            self.assertEqual(watch.call_count, 2)

    def test_watch_loss_and_overflow_retire_shield_descriptor(self):
        wake = self.monitor.shield_wake
        root = self.home / "runtime"
        root.mkdir()
        wake.fd = notify.directory_watch(root)
        self.assertIsNotNone(wake.fd)
        root.rename(self.home / "old")
        self.monitor.reviews.wait(self.monitor.watches.fd, 1, wake)
        self.assertTrue(wake.take(1))
        self.assertIsNone(wake.fd)
        overflow = notify.EVENT.pack(-1, 0x4000, 0, 0)
        self.assertEqual(notify.status_events(overflow), (True, True))

    def test_shield_counter_changed_during_registration(self):
        latest = dict(ACTIVE, blocked=3)
        fd = notify.directory_watch(self.home)
        self.assertIsNotNone(fd)
        with patch.dict(os.environ, HEARTHAV_BOOT="1"), \
             patch.object(monitor.pwd, "getpwuid", return_value=self.account), \
             patch.object(guard, "shield_status", side_effect=[ACTIVE, latest, latest, dict(ACTIVE, state="off")]), \
             patch.object(notify, "directory_watch", return_value=fd):
            self.monitor.refresh_shield(0, True)
            self.assertEqual(self.monitor.shield, latest)
            self.monitor.refresh_shield(2, True)
            self.assertEqual(len(self.log.recent()), 1)
            self.monitor.refresh_shield(4, True)
            self.assertIsNone(self.monitor.shield_wake.fd)

    def test_shield_hints_coalesce_and_cannot_accelerate_stale_alarm(self):
        wake = self.monitor.shield_wake
        root = self.home / "runtime"
        root.mkdir()
        wake.fd = notify.directory_watch(root)
        self.monitor.shield = ACTIVE

        def replace(name):
            pending = root / "pending"
            pending.write_text("ignored")
            pending.replace(root / name)
            self.monitor.reviews.wait(self.monitor.watches.fd, 1, wake)

        with patch.dict(os.environ, HEARTHAV_BOOT="1"), \
             patch.object(guard, "shield_status", return_value=dict(ACTIVE, state="stale")) as read:
            replace("other")
            self.monitor.refresh_shield(1, False)
            replace("status.json")
            for _ in range(100):
                self.monitor.refresh_shield(1.01, False)
            read.assert_not_called()
            self.monitor.refresh_shield(1.25, False)
            read.assert_called_once()
            self.assertEqual(self.monitor.shield_misses, 0)
            self.assertIsNone(wake.fd)
            self.assertFalse(self.log.recent())
            for now in (2, 4, 6):
                self.monitor.refresh_shield(now, True)
            self.assertEqual(self.log.recent()[0][1], "error")

    def test_live_shield_counter_to_commit_and_relay(self):
        runtime = self.home / "runtime"
        runtime.mkdir()
        staging = self.home / "staging"
        staging.write_text('{"blocked":9999,"path":"untrusted"}')
        real_watch = notify.directory_watch

        def attach(path):
            if path == self.state:
                return real_watch(path)
            self.assertEqual(path, Path("/run/hearthav-shield-fixture"))
            return real_watch(runtime)

        with patch.dict(os.environ, HEARTHAV_BOOT="1"), patch.object(monitor, "heartbeat"), \
             patch.object(monitor.pwd, "getpwuid", return_value=self.account), \
             patch.object(notify, "directory_watch", side_effect=attach), \
             patch.object(guard, "shield_status", return_value=ACTIVE) as read:
            def arrive():
                read.return_value = dict(ACTIVE, state="degraded", blocked=1, gaps=1)
                staging.replace(runtime / "status.json")

            self.measure_arrival(arrive, "change")
            self.assertEqual(self.monitor.shield["blocked"], 1)
            self.assertNotIn("untrusted", str(self.log.recent()))
            self.assertEqual([row[1] for row in self.log.recent()], ["error", "change"])
            self.assertEqual(notify.load(self.state / "status.json")["shield"], read.return_value)

    def test_live_arrival_to_commit_and_relay_during_blocked_scan(self):
        staging = self.home / "staging"
        self.large(staging)
        self.measure_arrival(lambda: os.replace(staging, self.path), "review")

    def test_verified_preference_change_publishes_on_next_idle_turn(self):
        # Use deterministic loop time. The ledger, atomic save and status
        # publication operate normally, without starting a real scanner.
        observed = []
        clock = SimpleNamespace(time=time.time, monotonic=lambda: len(observed) * .4)

        def wait(*args):
            status = events.load("status.json")
            observed.append(status["protections"]["auto_quarantine"])
            if len(observed) == 1:
                preferences.save({"auto_quarantine": True}, self.log)
            else:
                self.monitor.stop = True

        with patch.object(monitor, "time", clock), patch.object(monitor, "Engine") as engine, \
             patch.object(self.monitor.reviews, "wait", side_effect=wait), redirect_stdout(io.StringIO()):
            engine.return_value.__enter__.return_value = SimpleNamespace(
                db=(1,), cancel=lambda: None, info=dict(database=1, engine="test", signatures=1, db_time=time.time()))
            self.monitor.run()
        self.assertEqual(observed, [False, True])
        self.assertTrue(self.log.integrity()["valid"])

    def measure_arrival(self, arrive, level):
        # Let the normal worker enter a simulated slow scan before the fixture
        # appears. The monitor loop, early thread, ledger and relay watch are real.
        (self.inbox / "ordinary").write_bytes(b"ordinary")
        busy, release, ready = threading.Event(), threading.Event(), threading.Event()
        committed = []
        failures = []
        log_emit, publish = self.log.emit, self.monitor.publish

        def emit(*args, **kwargs):
            result = log_emit(*args, **kwargs)
            if args[0] == level:
                committed.append(time.monotonic())
            return result

        def published():
            publish()
            ready.set()

        def scan(fd):
            busy.set()
            if not release.wait(6):
                failures.append("scanner timeout")

        def run():
            try:
                self.monitor.run()
            except Exception as error:
                failures.append(error)

        info = dict(database=1, engine="test", signatures=1, db_time=time.time())
        health = dict(healthy=True, checked_at=time.time(), unit_checks_pending=False)
        with patch.object(monitor, "Engine") as engine, patch.object(self.log, "emit", emit), \
             patch.object(self.monitor, "publish", published), patch.object(guard, "health", return_value=health), \
             patch.object(notify, "send", return_value=True) as send, patch.object(notify, "FALLBACK", 2), \
             patch.object(notify.subprocess, "Popen", side_effect=AssertionError("unexpected response")), \
             redirect_stdout(io.StringIO()):
            engine.return_value.__enter__.return_value = SimpleNamespace(
                db=(1,), info=info, scan=scan, cancel=release.set)
            thread = threading.Thread(target=run)
            thread.start()
            try:
                self.assertTrue(ready.wait(2) and busy.wait(2), failures or "scanner did not become ready")
                fd = notify.status_watch()
                self.assertIsNotNone(fd)
                try:
                    start = time.monotonic()
                    arrive()
                    notify.wait_status(fd)
                    woke = time.monotonic()
                    notify.tick()
                    self.assertTrue(committed)
                    self.assertLessEqual(committed[0], woke)
                    self.assertLess(woke - start, 1.75)
                    send.assert_called_once()
                    self.assertEqual(send.call_args.args[:2], (False, "New security activity"))
                    self.assertNotIn(self.path.name, str(send.call_args))
                    self.assertIn(level, [row[1] for row in self.log.recent()])
                finally:
                    os.close(fd)
            finally:
                self.monitor.stop = True
                release.set()
                self.monitor.reviews.set()
                thread.join(5)
        self.assertFalse(thread.is_alive() or failures, failures)
        self.assertTrue(self.log.integrity()["valid"])
        print(f"Inert {level} arrival to commit {(committed[0]-start)*1000:.1f} ms, "
              f"to relay wake {(woke-start)*1000:.1f} ms")


if __name__ == "__main__":
    unittest.main()
