#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Local relay wakeups, without desktop notifications or real response jobs."""
from contextlib import closing
import json
import os
import sqlite3
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import notify


class Wakeup(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        paths = patch.multiple(notify, STATE=self.state, CURSOR=self.state / "relay.json", job=None, job_history=None)
        paths.start()
        self.addCleanup(paths.stop)

    def publish(self, **status):
        source = self.state / "pending"
        source.write_text(json.dumps(status))
        source.chmod(0o600)
        os.replace(source, self.state / "status.json")

    def watch(self):
        fd = notify.status_watch()
        self.assertIsNotNone(fd)
        self.addCleanup(os.close, fd)
        self.assertFalse(os.get_inheritable(fd))
        self.assertFalse(os.get_blocking(fd))
        return fd

    def test_atomic_replace_wakes_waiting_relay(self):
        self.publish(request_id=1)
        fd = self.watch()
        writer = threading.Timer(0.05, self.publish, kwargs={"request_id": 2})
        writer.start()
        self.addCleanup(writer.join)
        with patch.object(notify, "FALLBACK", 3):
            start = time.monotonic()
            notify.wait_status(fd)
            elapsed = time.monotonic() - start
        self.assertGreaterEqual(elapsed, notify.MIN_INTERVAL - 0.01)
        self.assertLess(elapsed, 2)
        self.assertEqual(notify.load(self.state / "status.json"), {"request_id": 2})

    def test_burst_coalesces_and_ignores_own_cursor(self):
        fd = self.watch()
        source = self.state / "tmp"
        source.touch()
        os.replace(source, notify.CURSOR)
        self.assertFalse(notify.status_changed(os.read(fd, 65536)))
        for request in range(100):
            self.publish(request_id=request)
        with patch.object(notify, "MIN_INTERVAL", 0.01), patch.object(notify, "FALLBACK", 1):
            notify.wait_status(fd)
        with self.assertRaises(BlockingIOError):
            os.read(fd, 65536)
        self.assertEqual(notify.load(self.state / "status.json")["request_id"], 99)

    def test_only_exact_name_or_watch_loss(self):
        def event(name, mask=notify.MOVED_TO):
            return notify.EVENT.pack(1, mask, 0, len(name)) + name

        other = event(b"not-status.json\0") + event(b"status.json.more\0")
        self.assertFalse(notify.status_changed(other))
        self.assertTrue(notify.status_changed(other + event(b"status.json\0\0")))
        for mask in (notify.MOVE_SELF, notify.DELETE_SELF, 0x4000, 0x8000):
            self.assertTrue(notify.status_changed(event(b"", mask)))

    def test_unrelated_rename_flood_cannot_delay_guard_or_spin(self):
        clock = [0.0]

        def sleep(delay):
            clock[0] += delay

        name = b"relay.json\0"
        event = notify.EVENT.pack(1, notify.MOVED_TO, 0, len(name)) + name
        with patch.object(notify.select, "poll"), patch.object(notify.os, "read", return_value=event) as read, \
             patch.object(notify.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(notify.time, "sleep", side_effect=sleep):
            notify.wait_status(7)
        self.assertEqual(clock[0], 10)
        self.assertLessEqual(read.call_count, 20)

    def test_watch_failures_fall_back_to_timer(self):
        with patch.object(notify.libc, "inotify_init1", return_value=-1), \
             patch.object(notify.time, "sleep") as sleep:
            notify.wait_status(notify.status_watch())
            sleep.assert_called_once_with(10)
        with patch.object(notify.libc, "inotify_add_watch", return_value=-1):
            self.assertIsNone(notify.status_watch())
        link = self.state / "link"
        link.symlink_to(self.state)
        with patch.object(notify, "STATE", link):
            self.assertIsNone(notify.status_watch())
        self.state.chmod(0o755)
        self.assertIsNone(notify.status_watch())

    def test_grace_then_rearm_before_each_tick(self):
        steps = []
        with patch.object(notify.time, "sleep", side_effect=lambda delay: steps.append(delay)), \
             patch.object(notify, "status_watch", side_effect=lambda: steps.append("watch")), \
             patch.object(notify, "tick", side_effect=[None, StopIteration]) as tick, \
             self.assertRaises(StopIteration):
            notify.relay()
        self.assertEqual(steps, [10, "watch", 10, "watch"])
        self.assertEqual(tick.call_count, 2)

    def test_watch_reused_until_loss(self):
        with patch.object(notify, "login_grace"), patch.object(notify, "status_watch", side_effect=[7,8]) as arm, \
             patch.object(notify, "tick", side_effect=[None, None, StopIteration]), \
             patch.object(notify, "wait_status", side_effect=[False, True]), \
             patch.object(os, "close") as close, self.assertRaises(StopIteration):
            notify.relay()
        self.assertEqual(arm.call_count, 2)
        self.assertEqual([call.args for call in close.call_args_list], [(7,), (8,)])

    def test_private_report_mode_owner_and_links(self):
        self.publish(request_id=12)
        path = self.state / "status.json"
        with patch.object(notify.os, "getuid", return_value=os.getuid()+1):
            self.assertEqual(notify.load(path), {})
        path.chmod(0o644)
        self.assertEqual(notify.load(path), {})
        path.chmod(0o600)
        os.link(path, self.state / "linked")
        self.assertEqual(notify.load(path), {})

    def test_status_hint_cannot_authorize_a_response(self):
        now = int(time.time())
        history = self.state / "history.sqlite"
        history.touch(mode=0o600)
        with closing(sqlite3.connect(history)) as db, db:
            db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY, level TEXT)")
            db.execute("CREATE TABLE responses(event_id INTEGER PRIMARY KEY, claimed INTEGER)")
            db.execute("INSERT INTO events VALUES(7, 'match')")
            db.execute("INSERT INTO responses VALUES(7, 0)")
        self.publish(request_id=7, audit={"valid": True}, pid=9, updated=now, started=now,
                     phase="Monitoring", engine="test", db_time=now, protections={"auto_quarantine": True})
        ready = dict(healthy=True, checked_at=now, unit_checks_pending=False)
        health = [dict(ready, unit_checks_pending=True), ready, ready, ready]
        with patch.object(notify.guard, "health", side_effect=health) as check, \
             patch.object(notify.guard, "verify", side_effect=[{"ok": False}, {"ok": True}]) as verify, \
             patch.object(notify, "findings"), patch.object(notify, "send"), \
             patch.object(notify.subprocess, "Popen") as spawn:
            spawn.return_value.poll.return_value = None
            notify.tick()
            verify.assert_not_called()
            notify.tick()
            spawn.assert_not_called()
            notify.tick()
            notify.tick()
            self.assertEqual(check.call_count, 4)
            self.assertEqual(verify.call_count, 2)
            spawn.assert_called_once()
            self.assertEqual(notify.load(notify.CURSOR)["response_id"], 7)


if __name__ == "__main__":
    unittest.main()
