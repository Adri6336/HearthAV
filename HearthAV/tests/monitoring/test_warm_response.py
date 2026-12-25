#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Warm response with private pipes, disposable downloads and simulated process control."""
from contextlib import contextmanager, nullcontext
import io
import os
from pathlib import Path
import runpy
import signal
import socket
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import events
import guard
import notify
import preferences
import response as r
import resume
import scanner
import test_response
import vault


def mock(test, obj, key, *args, **kwargs):
    stub = patch.object(obj, key, *args, **kwargs)
    test.addCleanup(stub.stop)
    return stub.start()


class Worker(unittest.TestCase):
    def setUp(self):
        test_response.Responses.setUp(self)
        now = int(time.time())
        self.health = dict(healthy=True, checked_at=now, unit_checks_pending=False)
        mock(self, guard, "health", return_value=self.health)
        self.verify = mock(self, guard, "verify", return_value={"ok": True, "manifest": "installed"})
        self.memory = mock(self, r, "headroom", return_value=r.START_BYTES)
        events.save("status.json", dict(pid=13, updated=now, phase="Monitoring", db_time=now, engine=True, database=42,
                                        audit={"valid": True}, protections=self.config))
        self.engine.info["database"] = 42
        self.engine.db = ("fixture",)
        self.engine.proc = Mock()
        self.engine.proc.poll.return_value = None
        self.engine.sock = Mock()
        self.engine.sock.fileno.return_value = 7
        self.engine_type = scanner.Engine
        self.stamp = mock(self, scanner, "database_stamp", return_value=self.engine.db)
        self.constructor = mock(self, scanner, "Engine")
        self.constructor.return_value.__enter__.return_value = self.engine
        self.reader, writer = os.pipe()
        self.ack, self.sender = os.pipe()
        os.set_blocking(self.ack, False)
        self.writer = os.fdopen(writer, "wb", buffering=0)
        self.addCleanup(self.writer.close)
        for fd in (self.reader, self.ack, self.sender):
            self.addCleanup(os.close, fd)

    def run_worker(self, *commands):
        # Each callback runs after a ready heartbeat. No sleeps or background jobs.
        pending = iter(commands)
        status = r.warm_status

        def heartbeat(ready):
            status(ready)
            if ready:
                command = next(pending, None)
                if command is None:
                    self.writer.close()
                else:
                    command()

        with patch.object(r, "warm_status", side_effect=heartbeat):
            return r.warm(self.reader, self.sender)

    def send(self):
        self.assertTrue(events.load("responder.json")["ready"])
        self.writer.write(b"R")

    def unclaimed(self):
        self.assertEqual(self.log.db.execute("SELECT claimed FROM responses").fetchone(), (0,))
        self.assertTrue(self.path.exists())
        self.assertFalse(events.load("responder.json")["ready"])

    def test_two_requests_reuse_one_engine(self):
        second = self.path.with_name("second")

        def another():
            self.assertFalse(self.path.exists())
            self.assertEqual(os.read(self.ack, 1), b"1")
            second.write_bytes(b"inert")
            second.chmod(0o600)
            self.log.emit("match", second, self.rule, self.sha)
            self.assertTrue(r.request(self.log, second, self.sha, self.rule, self.config))
            self.send()

        self.assertEqual(self.run_worker(self.send, another), 0)
        self.assertEqual(os.read(self.ack, 1), b"1")
        self.assertFalse(events.load("responder.json")["ready"])
        self.constructor.assert_called_once()
        self.constructor.return_value.__exit__.assert_called_once()
        self.assertFalse(second.exists())
        self.assertTrue(self.log.integrity()["valid"])
        self.assertEqual(len(list(vault.items())), 2)

    def test_status_hint_cannot_enable_worker(self):
        preferences.save({"auto_quarantine": False}, self.log)
        self.assertEqual(self.run_worker(), 2)
        self.constructor.assert_not_called()
        self.unclaimed()

    def test_memory_prevents_start(self):
        self.memory.return_value = r.START_BYTES - 1
        with self.assertRaises(ValueError):
            self.run_worker()
        self.constructor.assert_not_called()
        self.unclaimed()

    def test_memory_and_health_and_db_rechecked_before_claim(self):
        for condition in ("memory", "guard", "integrity", "definitions", "expiry"):
            with self.subTest(condition=condition):
                self.memory.return_value = r.START_BYTES
                self.health["healthy"] = True
                self.verify.return_value = {"ok": True, "manifest": "installed"}
                self.stamp.return_value = self.engine.db
                self.engine.info["db_time"] = time.time()

                def invalidate():
                    if condition == "memory":
                        self.memory.return_value = r.RESERVE_BYTES - 1
                    elif condition == "guard":
                        self.health["healthy"] = False
                    elif condition == "integrity":
                        self.verify.return_value = {"ok": False}
                    elif condition == "definitions":
                        self.stamp.return_value = ("new",)
                    else:
                        self.engine.info["db_time"] = 0
                    self.send()

                with self.assertRaises(ValueError):
                    self.run_worker(invalidate)
                self.unclaimed()

    def test_missing_verified_manifest_prevents_preload(self):
        self.verify.return_value = {"ok": True}
        with self.assertRaisesRegex(ValueError, "installation"):
            self.run_worker()
        self.constructor.assert_not_called()
        self.unclaimed()

    def test_monitor_drift_prevents_claim(self):
        status = events.load("status.json")
        for change in ({"phase": "Loading signatures"}, {"phase": "Scanner stopped"}, {"phase": None},
                       {"xdg_changed": True}, {"database": 43}, {"database": None},
                       {"protections": {}}, {"protections": {"auto_quarantine": False}}):
            with self.subTest(change=change):
                events.save("status.json", status)

                def invalidate():
                    events.save("status.json", status | change)
                    self.send()

                with self.assertRaises(ValueError):
                    self.run_worker(invalidate)
                self.unclaimed()

    def test_monitor_reload_after_scan_prevents_move(self):
        def scan(fd):
            events.save("status.json", events.load("status.json") | {"phase": "Loading signatures"})
            return "match", self.rule

        self.engine.scan = scan
        with self.assertRaisesRegex(ValueError, "Independent response unavailable"):
            self.run_worker(self.send)
        self.assertTrue(self.path.exists())
        self.assertFalse(list(vault.items()))
        self.assertTrue(self.log.integrity()["valid"])

    def test_monitor_version_change_after_scan_prevents_move(self):
        def scan(fd):
            events.save("status.json", events.load("status.json") | {"database": 43})
            return "match", self.rule

        self.engine.scan = scan
        with self.assertRaisesRegex(ValueError, "versions differ"):
            self.run_worker(self.send)
        self.assertTrue(self.path.exists())
        self.assertFalse(list(vault.items()))
        self.assertTrue(self.log.integrity()["valid"])

    def test_opt_out_during_rescan(self):
        def scan(fd):
            preferences.save({"auto_quarantine": False}, self.log)
            return "match", self.rule

        self.engine.scan = scan
        self.assertEqual(self.run_worker(self.send), 0)
        self.assertEqual(os.read(self.ack, 1), b"0")
        self.assertTrue(self.path.exists())
        self.assertTrue(self.log.integrity()["valid"])

    def test_definition_change_during_rescan(self):
        def scan(fd):
            self.stamp.return_value = ("new",)
            return "match", self.rule

        self.engine.scan = scan
        with self.assertRaises(ValueError):
            self.run_worker(self.send)
        self.assertTrue(self.path.exists())
        self.assertTrue(self.log.integrity()["valid"])

    def test_unrecognized_byte(self):
        self.assertEqual(self.run_worker(lambda: self.writer.write(b"/")), 2)
        self.unclaimed()

    def test_memory_falls_while_loading(self):
        def load(*, startup_check):
            self.memory.return_value = r.RESERVE_BYTES - 1
            startup_check()

        self.constructor.side_effect = load
        with self.assertRaisesRegex(ValueError, "memory"):
            self.run_worker(self.send)
        self.unclaimed()

    def test_opt_out_while_loading(self):
        def load(*, startup_check):
            preferences.save({"auto_quarantine": False}, self.log)
            startup_check()

        self.constructor.side_effect = load
        with self.assertRaisesRegex(ValueError, "disabled"):
            self.run_worker(self.send)
        self.unclaimed()

    def test_crashed_engine_loses_readiness(self):
        self.engine.proc.poll.return_value = 1
        with self.assertRaisesRegex(ValueError, "engine exited"):
            self.run_worker(self.send)
        self.unclaimed()

    def broken_channel(self, failure):
        engine = self.engine_type.__new__(self.engine_type)
        engine.info, engine.db, engine.proc = self.engine.info, self.engine.db, self.engine.proc
        engine.sock, peer = socket.socketpair(type=socket.SOCK_SEQPACKET)
        self.addCleanup(engine.sock.close)
        self.addCleanup(peer.close)
        engine.receive = Mock(side_effect=[failure, "HIT Test.Inert"])
        self.constructor.return_value.__enter__.return_value = engine
        return engine

    def test_cold_timeout_cannot_confirm_second_file_with_late_reply(self):
        second = self.path.with_name("second")
        second.write_bytes(b"inert")
        second.chmod(0o600)
        self.log.emit("match", second, self.rule, self.sha)
        self.assertTrue(r.request(self.log, second, self.sha, self.rule, self.config))
        engine = self.broken_channel(TimeoutError())
        with patch.object(socket, "send_fds") as send:
            self.assertEqual(r.run(), 2)
            send.assert_called_once()
        engine.receive.assert_called_once()
        self.assertEqual(engine.sock.fileno(), -1)
        self.assertTrue(self.path.exists() and second.exists())
        self.assertEqual(list(vault.items()), [])
        self.assertTrue(self.log.integrity()["valid"])

    def test_warm_invalid_reply_retires_engine(self):
        engine = self.broken_channel("unexpected")
        with patch.object(socket, "send_fds"), self.assertRaisesRegex(ValueError, "engine exited"):
            self.run_worker(self.send)
        engine.receive.assert_called_once()
        self.assertEqual(engine.sock.fileno(), -1)
        self.assertFalse(events.load("responder.json")["ready"])
        self.assertTrue(self.path.exists())
        self.assertTrue(self.log.integrity()["valid"])

    def test_parent_disconnect_and_lock(self):
        with r.exclusive(), self.assertRaises(BlockingIOError):
            self.run_worker()
        self.assertEqual(self.run_worker(), 0)
        self.unclaimed()

    def test_combined_move_during_pause(self):
        self.config.update(pause_process=True)
        preferences.save(self.config, self.log)
        with self.log.db:
            self.log.db.execute("UPDATE responses SET policy=?", (r.ledger.digest(self.config),))

        @contextmanager
        def pause(path, identity):
            self.assertTrue(path.exists())
            yield 1
            self.assertFalse(path.exists())
            self.assertEqual(len(list(vault.items())), 1)

        with patch.object(r, "binding", return_value=(self.path.stat(), True)), \
             patch.object(r, "pause_matching", side_effect=pause) as stopped:
            r.handle(self.log, self.engine, self.ident)
            stopped.assert_called_once()
        self.assertTrue(self.log.integrity()["valid"])

    def test_watchdog_starts_in_fresh_interpreter_and_exits_disarmed(self):
        fd = os.pidfd_open(os.getpid())
        self.addCleanup(os.close, fd)
        with r.watchdog((fd,)) as control:
            self.assertEqual(control.write(r.resume.DONE), 1)

    def test_rescue_only_resumes_armed_descriptors(self):
        send = mock(self, signal, "pidfd_send_signal")
        for outcome, expected in ((b"", []), (b"\x01" + r.resume.DONE, []),
                                  (b"\x00", [998]), (b"\x00\x01", [998, 999])):
            with self.subTest(outcome=outcome):
                read, write = os.pipe()
                try:
                    os.write(write, outcome)
                    os.close(write)
                    r.resume.watch(read, (998, 999))
                    self.assertEqual(sorted(call.args for call in send.call_args_list),
                                     [(fd, signal.SIGCONT) for fd in expected])
                    send.reset_mock()
                finally:
                    os.close(read)

    def test_rescue_deadline_with_open_control_pipe(self):
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        self.addCleanup(os.close, write)
        os.write(write, b"\x01")
        with patch.object(signal, "pidfd_send_signal") as send, \
             patch.object(time, "monotonic", side_effect=[0, 0, resume.RESCUE_SECONDS + 1]):
            resume.watch(read, (998, 999))
        send.assert_called_once_with(999, signal.SIGCONT)

    def test_resume_helper_rejects_empty_oversized_or_root_invocation(self):
        script = str(_paths.source_path("resume.py"))
        for argv, uid in (
            ([script], 1000),
            ([script] + ["3"] * (resume.MAX_IMAGES + 1), 1000),
            ([script, "3"], 0),
        ):
            with self.subTest(argc=len(argv) - 1, uid=uid), \
                 patch.object(sys, "argv", argv), \
                 patch.object(os, "getuid", return_value=uid), \
                 self.assertRaises(SystemExit) as exited:
                runpy.run_path(script, run_name="__main__")
            self.assertEqual(exited.exception.code, 2)
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        self.addCleanup(os.close, write)
        os.write(write, b"\x00\x05")
        with patch.object(signal, "pidfd_send_signal") as send:
            resume.watch(read, (998,))
        send.assert_called_once_with(998, signal.SIGCONT)

    def test_guest_rescue_control_waits_for_the_real_watchdog_interval(self):
        fixture = Path(__file__).resolve().parents[1] / "vm" / "race.py"
        pause = runpy.run_path(str(fixture))["pause_control"]
        pipe = io.BytesIO()
        clock = [0]

        def wait(timeout):
            self.assertEqual(pipe.getvalue(), b"\x00")
            self.assertGreater(timeout, r.resume.RESCUE_SECONDS)
            clock[0] += r.resume.RESCUE_SECONDS
            return 0

        child = Mock(pid=1234567, wait=wait, poll=Mock(return_value=0))
        with patch.object(r.subprocess, "Popen", return_value=nullcontext(child)), \
             patch.object(os, "pidfd_open", return_value=998) as opened, \
             patch.object(os, "close") as closed, \
             patch.object(Path, "read_bytes", return_value=b"1234567 (fixture) T"), \
             patch.object(time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(r, "watchdog", return_value=nullcontext(pipe)) as helper, \
             patch("builtins.print") as report:
            pause()
        opened.assert_called_once_with(child.pid)
        helper.assert_called_once_with((998,))
        closed.assert_called_once_with(998)
        child.kill.assert_not_called()
        report.assert_called_once_with("WATCHDOG_RESUMED seconds", r.resume.RESCUE_SECONDS, flush=True)

    def fake_images(self):
        mock(self, Path, "iterdir", return_value=[Path("/proc/1234567"), Path("/proc/1234568")])
        mock(self, os, "pidfd_open", side_effect=[998, 999])
        mock(self, os, "close")
        mock(self, r, "same_image", return_value=True)
        mock(self, r, "eligible_image", return_value=True)
        pipe = mock(self, r, "watchdog").return_value.__enter__.return_value
        pipe.write.return_value = 1
        return mock(self, signal, "pidfd_send_signal")

    def test_delayed_check_cannot_pause_after_rescue_deadline(self):
        send = self.fake_images()
        mock(self, time, "monotonic", side_effect=[10., 17., 17.])
        with r.pause_matching(self.path, object()) as count:
            self.assertEqual(count, 0)
        send.assert_not_called()

    def test_resume_all_even_if_callback_fails(self):
        send = self.fake_images()
        with self.assertRaises(ValueError):
            with r.pause_matching(self.path, object()) as count:
                self.assertEqual(count, 2)
                raise ValueError("failed authorization")
        self.assertEqual([call.args for call in send.call_args_list],
                         [(998, signal.SIGSTOP), (999, signal.SIGSTOP),
                          (998, signal.SIGCONT), (999, signal.SIGCONT)])


class Relay(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        state = Path(tmp.name)
        (state / "history.sqlite").touch(mode=0o600)
        mock(self, notify, "STATE", state)
        mock(self, notify, "CURSOR", state / "relay.json")
        self.now = int(time.time())
        self.health = dict(healthy=True, checked_at=self.now, unit_checks_pending=False)
        self.status = dict(pid=12, updated=self.now, phase="Monitoring", db_time=self.now, engine=True,
                           audit={"valid": True}, protections={"auto_quarantine": True})
        self.cursor = {}
        self.read_fd, writer = os.pipe()
        reader, self.ack_fd = os.pipe()
        os.set_blocking(self.read_fd, False)
        self.worker = SimpleNamespace(stdin=os.fdopen(writer, "wb", buffering=0),
                                      stdout=os.fdopen(reader, "rb", buffering=0),
                                      poll=Mock(return_value=None))
        self.addCleanup(self.worker.stdin.close)
        self.addCleanup(self.worker.stdout.close)
        self.addCleanup(os.close, self.read_fd)
        self.addCleanup(os.close, self.ack_fd)
        self.launch = mock(self, notify, "launch", return_value=self.worker)
        mock(self, notify, "MANAGED", True)
        mock(self, notify, "send")
        mock(self, notify, "job", None)
        mock(self, notify, "job_history", None)
        mock(self, notify, "warm_relay", notify.WarmRelay())
        self.verify = mock(self, guard, "verify", return_value={"ok": True})

    def step(self, request=0):
        # Model tick's history binding while testing only the worker protocol.
        cursor = dict(self.cursor, response_history=notify.history_identity())
        notify.respond(cursor, self.health, dict(self.status, request_id=request), self.now)
        cursor.pop("response_history")
        self.cursor.update(cursor)

    def grace(self, *statuses):
        start = time.monotonic()
        clock = [start]
        snapshots = iter(statuses)
        latest = statuses[-1]

        def read(path):
            return self.cursor if path == notify.CURSOR else next(snapshots, latest)

        def sleep(seconds):
            clock[0] += seconds

        with patch.object(notify, "load", side_effect=read), \
             patch.object(guard, "health", return_value=self.health), \
             patch.object(notify.time, "time", return_value=self.now), \
             patch.object(notify.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(notify.time, "sleep", side_effect=sleep), \
             patch.object(notify, "tick") as tick:
            notify.login_grace()
            tick.assert_not_called()
        self.assertAlmostEqual(clock[0] - start, 10.)
        self.assertEqual(self.cursor, {})
        with self.assertRaises(BlockingIOError):
            os.read(self.read_fd, 1)

    def test_grace_starts_idle_worker_after_verified_monitor_opt_in(self):
        self.grace({}, self.status | {"protections": {}}, self.status)
        self.verify.assert_called_once()
        self.launch.assert_called_once_with(warm=True)
        self.step(9)
        self.assertEqual(os.read(self.read_fd, 10), b"R")
        self.launch.assert_called_once()

    def test_pending_request_at_login_keeps_cold_path(self):
        self.grace(self.status | {"request_id": 7})
        self.launch.assert_not_called()
        self.step(7)
        self.launch.assert_called_once_with()
        self.assertEqual(self.cursor, {"response_id": 7})

    def test_grace_respects_mode_coverage_opt_in_health_and_package(self):
        with patch.object(notify, "ON_DEMAND", True):
            self.grace(self.status)
        self.grace(self.status | {"xdg_changed": True})
        self.grace(self.status | {"protections": {"auto_quarantine": False}})
        self.health["unit_checks_pending"] = True
        self.grace(self.status)
        self.verify.assert_not_called()
        self.health["unit_checks_pending"] = False
        self.verify.return_value = {"ok": False}
        self.grace(self.status)
        self.verify.assert_called_once()
        self.launch.assert_not_called()

    def test_one_wake_at_a_time_without_losing_followup(self):
        self.step()
        self.launch.assert_called_once_with(warm=True)
        self.step(4)
        self.step(9)
        self.assertEqual(os.read(self.read_fd, 10), b"R")
        self.assertEqual(self.cursor, {})
        os.write(self.ack_fd, b"1")
        self.step(9)
        self.assertEqual(self.cursor, {"response_id": 4})
        self.assertEqual(os.read(self.read_fd, 10), b"R")
        os.write(self.ack_fd, b"0")
        self.step(9)
        self.assertEqual(self.cursor, {"response_id": 9})
        with self.assertRaises(BlockingIOError):
            os.read(self.read_fd, 1)
        self.launch.assert_called_once()
        self.assertEqual(self.verify.call_count, 3)

    def test_hung_worker_escalates_and_falls_back_only_after_exit(self):
        self.worker.terminate, self.worker.kill = Mock(), Mock()
        with patch.object(time, "monotonic", return_value=100) as clock:
            self.step()
            self.step(7)
            clock.return_value += notify.ACK_TIMEOUT
            self.step(7)
            self.assertTrue(self.worker.stdin.closed)
            self.worker.terminate.assert_not_called()
            clock.return_value += notify.STOP_GRACE
            self.step(7)
            self.worker.terminate.assert_called_once()
            clock.return_value += notify.STOP_GRACE
            self.step(7)
            self.worker.kill.assert_called_once()
            self.launch.assert_called_once()
            self.assertFalse(self.cursor)
            self.worker.poll.return_value = -9
            self.step(7)
            self.launch.assert_called_with()
            self.assertEqual(self.cursor, {"response_id": 7})

    def test_worker_death_retries_unacknowledged_id_cold(self):
        self.step()
        self.step(4)
        self.worker.poll.return_value = 2
        self.step(4)
        self.assertEqual(self.launch.call_count, 2)
        self.launch.assert_called_with()
        self.assertEqual(self.cursor, {"response_id": 4})
        self.assertTrue(self.worker.stdin.closed)

    def test_no_prewarm_without_managed_opt_in_and_health(self):
        with patch.object(notify, "MANAGED", False):
            self.step()
        self.status["protections"]["auto_quarantine"] = False
        self.step()
        self.status["protections"]["auto_quarantine"] = True
        self.health["unit_checks_pending"] = True
        self.step()
        self.launch.assert_not_called()
        self.health["unit_checks_pending"] = False
        self.step()
        self.verify.return_value = {"ok": False}
        self.step(9)
        self.assertTrue(self.worker.stdin.closed)
        self.assertEqual(self.cursor, {})
        self.launch.assert_called_once()

    def test_stays_warm_and_backs_off_after_failure(self):
        self.step()
        self.worker.poll.return_value = 2
        self.launch.side_effect = OSError()
        self.step()
        self.now += 55
        self.health["checked_at"] = self.status["updated"] = self.now
        self.step()
        self.launch.assert_called_once()
        self.now += 10
        self.step()
        self.step()
        self.assertEqual(self.launch.call_count, 2)

    def test_prompt_reload_on_definition_change(self):
        self.step()
        self.worker.poll.return_value = notify.RELOAD
        self.launch.side_effect = OSError()
        self.step()
        self.assertEqual(self.launch.call_count, 2)

    def test_ack_wakes_without_a_new_monitor_publication(self):
        self.step()
        self.step(4)
        os.write(self.ack_fd, b"1")
        other, writer = os.pipe()
        self.addCleanup(os.close, other)
        self.addCleanup(os.close, writer)
        with patch.object(notify, "FALLBACK", 1), patch.object(notify, "MIN_INTERVAL", .02):
            start = time.monotonic()
            notify.wait_status(other)
            self.assertLess(time.monotonic() - start, .9)
        self.step(4)
        self.assertEqual(self.cursor, {"response_id": 4})


class Memory(unittest.TestCase):
    def test_physical_capacity_when_unified_cgroups_are_absent(self):
        files = {"/proc/meminfo": "MemAvailable: 524288 kB\n", "/proc/self/cgroup": ""}
        with patch.object(Path, "read_text", lambda path: files[str(path)]), \
                patch.object(Path, "is_file", lambda path: str(path) in files):
            for cgroup in ("", "2:memory:/user", "0::/"):
                with self.subTest(cgroup=cgroup):
                    files["/proc/self/cgroup"] = cgroup
                    self.assertEqual(r.manual_headroom(), 512 << 20)
                    self.assertEqual(r.headroom(), 512 << 20)
            files["/proc/meminfo"] = "MemAvailable: unknown kB"
            self.assertIsNone(r.manual_headroom())
            self.assertEqual(r.headroom(), 0)

    def test_manual_estimate_uses_hard_ancestors_and_allows_file_reclaim(self):
        mib = 1024**2
        top, group = "/sys/fs/cgroup", "/sys/fs/cgroup/u"
        files = {"/proc/meminfo": "MemAvailable: 3145728 kB", "/proc/self/cgroup": "0::/u/app",
                 top + "/cgroup.controllers": "memory"}
        for level in (group, group + "/app"):
            files.update({level + "/memory.current": str(1500 * mib), level + "/memory.max": "max",
                          level + "/memory.high": str(1501 * mib),
                          level + "/memory.stat": f"file {540*mib}\nshmem {40*mib}\nanon {900*mib}\n"})
        with patch.object(Path, "read_text", lambda path: files[str(path)]), \
             patch.object(Path, "is_file", lambda path: str(path) in files):
            self.assertEqual(r.headroom(), mib)
            self.assertEqual(r.manual_headroom(), 3072 * mib)
            files[group + "/memory.max"] = str(2048 * mib)
            self.assertEqual(r.manual_headroom(), 1048 * mib)
            files[group + "/app/memory.max"] = str(1536 * mib)
            self.assertEqual(r.manual_headroom(), 536 * mib)
            files[group + "/app/memory.stat"] = "anon 200\n"
            self.assertIsNone(r.manual_headroom())
            files[group + "/app/memory.max"] = "max"
            files["/proc/meminfo"] = "MemAvailable: 0 kB"
            self.assertEqual(r.manual_headroom(), 0)
            files["/proc/self/cgroup"] = "0::/../unavailable"
            self.assertIsNone(r.manual_headroom())
            self.assertEqual(r.headroom(), 0)

    def test_cgroup_ancestors_and_machine_cap(self):
        gib = 1024**3
        files = {"/proc/meminfo": "MemAvailable: 3145728 kB", "/proc/self/cgroup": "0::/u/app",
                 "/sys/fs/cgroup/cgroup.controllers": "memory"}
        for level in ("/sys/fs/cgroup/u", "/sys/fs/cgroup/u/app"):
            files.update({level + "/memory.current": str(gib), level + "/memory.max": "max",
                          level + "/memory.high": "max"})
        with patch.object(Path, "read_text", lambda path: files[str(path)]), \
             patch.object(Path, "is_file", lambda path: str(path) in files):
            self.assertEqual(r.headroom(), 3 * gib)
            files["/sys/fs/cgroup/u/memory.max"] = str(3 * gib)
            self.assertEqual(r.headroom(), 2 * gib)
            files["/sys/fs/cgroup/u/app/memory.high"] = str(gib + 1)
            self.assertEqual(r.headroom(), 1)
            files["/proc/self/cgroup"] = "0::/../../hidden"
            self.assertEqual(r.headroom(), 0)


if __name__ == "__main__":
    unittest.main()
