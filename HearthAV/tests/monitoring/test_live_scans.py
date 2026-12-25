# SPDX-License-Identifier: GPL-2.0-only
"""Private descriptor channels and synthetic background scheduling controls."""
from contextlib import ExitStack
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import scanner
import monitor


class Channels(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.peers = []
        self.proc = Mock()
        self.proc.poll.return_value = None
        self.reply = b"READY-LIVE"
        self.started = threading.Event()
        stamp = [(base + ".cvd", scanner.stamp(Path(__file__).stat())) for base in ("main", "daily", "bytecode")]
        self.database = stack.enter_context(patch.object(scanner, "database_stamp", return_value=stamp))
        stack.enter_context(patch.object(scanner, "_load_probe"))

        def launch(command, *, stdin, pass_fds, **kwargs):
            channels = [stdin.fileno(), *pass_fds]
            if pass_fds:
                self.assertEqual(len(pass_fds), 1)
                self.assertNotEqual(channels[0], channels[1])
                self.assertEqual(command[2:], ["--monitor", str(pass_fds[0])])
            else:
                self.assertEqual(len(command), 2)
            first = len(self.peers)
            for fd in channels:
                child = stack.enter_context(socket.socket(fileno=os.dup(fd)))
                child.settimeout(3)
                self.peers.append(child)
            self.peers[first].send(self.reply + b" 1.5.5 100 200 300 4")
            self.started.set()
            return self.proc

        self.launch = stack.enter_context(patch.object(scanner.subprocess, "Popen", side_effect=launch))
        self.note = Path(stack.enter_context(tempfile.TemporaryDirectory())) / "meeting"
        self.note.write_text("Synthetic meeting note")

    def test_separate_results_and_definitions(self):
        with scanner.Engine(live=True) as engine, self.note.open("rb") as src:
            self.assertEqual(len(self.peers), 2)
            self.assertIs(engine.db, engine.priority.db)
            self.assertIs(engine.info, engine.priority.info)
            self.assertTrue(engine.info["live_channel"])
            self.peers[0].send(b"OK")
            self.peers[1].send(b"HIT Inert")
            self.assertEqual(engine.priority.scan(src.fileno()), ("match", "ClamAV · Inert"))
            self.assertIsNone(engine.scan(src.fileno()))
            for peer in self.peers:
                packet, fds, *_ = socket.recv_fds(peer, 1, 1)
                self.assertEqual((packet, len(fds)), (b"S", 1))
                with os.fdopen(fds[0], "rb") as received:
                    self.assertEqual(os.pread(received.fileno(), 512, 0), self.note.read_bytes())
        self.assertEqual([p.recv(1) for p in self.peers], [b"", b""])
        self.proc.wait.assert_called_once_with(timeout=2)

    def test_transport_error_cannot_reuse_a_channel_or_consume_the_other_reply(self):
        with scanner.Engine(live=True) as engine, self.note.open("rb") as src:
            self.peers[0].send(b"HIT Inert")
            engine.priority.sock.settimeout(.01)
            with self.assertRaisesRegex(RuntimeError, "communication failure"):
                engine.priority.scan(src.fileno())
            self.assertEqual(engine.priority.sock.fileno(), -1)
            with self.assertRaisesRegex(RuntimeError, "connection closed"):
                engine.priority.scan(src.fileno())
            self.assertEqual(engine.scan(src.fileno())[0], "match")

    def test_manual_scanner_keeps_single_channel(self):
        self.reply = b"READY"
        with scanner.Engine() as engine:
            self.assertEqual(len(self.peers), 1)
            self.assertIsNone(engine.priority)
            self.assertNotIn("live_channel", engine.info)

    def test_thread_unavailable_before_start_uses_confirmed_serial_protocol(self):
        self.reply = b"READY"
        with scanner.Engine(live=True) as engine:
            self.assertFalse(engine.info["live_channel"])
            self.assertIsNone(engine.priority)
            self.assertEqual(self.peers[1].recv(1), b"")

    def test_second_socket_unavailable_before_start(self):
        self.reply = b"READY"
        pair = socket.socketpair(type=socket.SOCK_SEQPACKET)
        with patch.object(socket, "socketpair", side_effect=[pair, OSError("at limit")]), \
                scanner.Engine(live=True) as engine:
            self.assertEqual(len(self.peers), 1)
            self.assertIsNone(engine.priority)
            self.assertFalse(engine.info["live_channel"])

    def test_unrequested_live_protocol_is_not_accepted(self):
        with self.assertRaisesRegex(RuntimeError, "invalid ClamAV startup"):
            scanner.Engine()
        self.proc.terminate.assert_called_once()
        self.assertEqual(self.peers[0].recv(1), b"")

    def test_bad_startup_closes_both_without_downgrade_or_retry(self):
        self.reply = b"FAILED"
        with self.assertRaisesRegex(RuntimeError, "invalid ClamAV startup"):
            scanner.Engine(live=True)
        self.proc.terminate.assert_called_once()
        self.assertEqual(self.launch.call_count, 1)
        self.assertEqual([p.recv(1) for p in self.peers], [b"", b""])

    def test_stopping_waiting_monitor_releases_the_owned_worker(self):
        self.reply = b"READY"
        tasks = monitor.Queue()
        tasks.submit(self.note)
        emit = Mock()
        worker = monitor.Scans(tasks, emit)
        with patch.object(monitor, "use_fast_background", return_value=False), \
                patch.object(monitor.response, "headroom", return_value=0):
            worker.start()
            try:
                self.assertTrue(self.started.wait(2))
                packet, fds, *_ = socket.recv_fds(self.peers[0], 1, 1)
                for fd in fds:
                    os.close(fd)
                self.assertEqual(packet, b"S")
                tasks.finish()
                worker.join(timeout=3)
                self.assertFalse(worker.is_alive())
                self.proc.wait.assert_called_once_with(timeout=2)
                self.assertEqual(worker.counts["unknown"], 1)
                self.assertNotIn(self.note, worker.cache)
                self.assertFalse(worker.fatal)
                self.assertFalse(any("Reloading" in str(call) for call in emit.call_args_list))
            finally:
                tasks.finish()
                for peer in self.peers:
                    peer.close()
                worker.join(timeout=3)

    def test_stop_shuts_down_both_channels_before_their_owner_reaps(self):
        tasks = monitor.Queue()
        with scanner.Engine(live=True) as engine, tasks.serving(engine):
            tasks.finish()
            self.assertEqual([p.recv(1) for p in self.peers], [b"", b""])
            self.proc.wait.assert_not_called()
        self.proc.wait.assert_called_once_with(timeout=2)
        self.assertIsNone(tasks.cancel)

    def test_stop_observed_during_on_demand_fallback_load(self):
        tasks = monitor.Queue()

        def loading(*, startup_check):
            tasks.finish()
            startup_check()
            self.fail("missed cancellation")

        with patch.object(monitor, "database_stamp", return_value=()), \
                patch.object(monitor, "Engine", side_effect=loading), \
                monitor.OnDemand() as trial, tasks.serving(trial):
            with self.assertRaisesRegex(RuntimeError, "stopping"):
                trial.inspect(0, 32 << 20, [])
            self.assertIsNone(trial.heavy)

    def until(self, condition):
        deadline = time.monotonic() + 3
        while not condition():
            self.assertFalse(self.worker.fatal, self.worker.fatal)
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.005)

    def receive(self, index):
        packet, fds, *_ = socket.recv_fds(self.peers[index], 1, 1)
        try:
            self.assertEqual((packet, len(fds)), (b"S", 1))
            return os.fstat(fds[0]).st_ino
        finally:
            for fd in fds:
                os.close(fd)

    def blocked(self, free=lambda: 2 * monitor.LIVE_HEADROOM):
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(monitor, "use_fast_background", return_value=False))
        stack.enter_context(patch.object(monitor.response, "headroom", side_effect=free))
        stack.enter_context(patch.object(monitor, "database_stamp", self.database))
        self.q = monitor.Queue()
        self.worker = monitor.Scans(self.q, Mock())
        self.archive = self.note.with_name("long-read")
        self.archive.write_bytes(b"Meeting agenda")
        self.q.submit(self.archive)
        self.worker.start()

        def stop():
            self.q.finish()
            self.worker.join(4)
            self.assertFalse(self.worker.is_alive())
            self.assertIsNone(self.q.cancel)

        self.addCleanup(stop)
        self.assertTrue(self.started.wait(3))
        self.assertEqual(self.receive(0), self.archive.stat().st_ino)

    def test_live_result_and_new_version_during_a_blocked_primary(self):
        self.blocked()
        w = self.worker
        w.settings = dict(w.settings, auto_quarantine=True)
        w.responder = Mock()
        with patch.object(monitor, "current_definitions", return_value=True), \
                patch.object(monitor.response, "request", return_value=31) as request:
            self.q.submit(self.note, True, 22)
            self.assertEqual(self.receive(1), self.note.stat().st_ino)
            self.assertGreaterEqual(time.monotonic(), self.q.ready_at)
            self.note.write_text("Revised meeting notes")
            self.q.submit(self.note, True, 21)
            self.peers[1].send(b"HIT Earlier")
            self.assertEqual(self.receive(1), self.note.stat().st_ino)
            request.assert_not_called()
            self.assertNotIn(self.note, w.cache)
            self.peers[1].send(b"HIT Inert")
            self.until(lambda: w.request_id == 31)
            self.assertEqual(self.q.current, self.archive)
            self.assertEqual(request.call_args.kwargs["scan_db"], self.database.return_value)
            self.assertEqual(request.call_args.kwargs["scan_tag"], scanner.stamp(self.note.stat()))
            self.assertEqual(request.call_args.args[2], scanner.hashlib.sha256(self.note.read_bytes()).hexdigest())
            self.assertEqual(w.counts["match"], 2)
            self.assertEqual(w.counts["unknown"], 1)
        self.peers[0].send(b"OK")
        self.until(lambda: self.q.load() == (0, 0))
        self.assertEqual(w.counts["checked"], 3)

    def test_growth_after_hint_is_given_back_before_any_evidence(self):
        self.blocked()
        self.note.write_bytes(b"a" * (scanner.SAMPLE + 1))
        self.q.submit(self.note, True, 100)
        self.until(lambda: self.note in self.q.live and self.note not in self.q.small)
        self.assertFalse(self.worker.counts)
        self.worker.emit.assert_not_called()
        self.peers[0].send(b"OK")
        self.assertEqual(self.receive(0), self.note.stat().st_ino)
        self.peers[0].send(b"OK")
        self.until(lambda: self.q.load() == (0, 0))
        self.assertEqual(self.worker.counts["checked"], 2)

    def test_unknown_startup_headroom_leaves_work_serial(self):
        self.reply = b"READY"
        self.blocked(lambda: 0)
        self.assertEqual(len(self.peers), 1)
        self.assertNotIn("live_channel", self.worker.info)
        self.q.submit(self.note, True, 30)
        self.peers[0].send(b"OK")
        self.assertEqual(self.receive(0), self.note.stat().st_ino)
        self.peers[0].send(b"OK")
        self.until(lambda: self.q.load() == (0, 0))

    def test_pressure_during_admission_keeps_the_primary_eligible(self):
        pressure = threading.Event()

        def free():
            if self.started.is_set():
                pressure.set()
                return monitor.LIVE_HEADROOM - 1
            return monitor.LIVE_HEADROOM * 2

        self.blocked(free)
        self.assertFalse(pressure.is_set())
        self.q.submit(self.note, True, 10)
        self.assertTrue(pressure.wait(2))
        self.assertIn(self.note, self.q.live)
        self.peers[0].send(b"OK")
        self.assertEqual(self.receive(0), self.note.stat().st_ino)
        self.peers[0].send(b"OK")
        self.until(lambda: self.q.load() == (0, 0))
        self.assertEqual(self.worker.counts["checked"], 2)

    def test_definition_replacement_joins_old_helper_before_loading(self):
        with patch.object(monitor, "DEFINITION_POLL_SECONDS", 0):
            self.blocked()
            self.q.submit(self.note, True, 12)
            self.assertEqual(self.receive(1), self.note.stat().st_ino)
            self.database.return_value = [(name, scanner.stamp(self.note.stat())) for name, _ in self.database.return_value]
            self.peers[0].send(b"OK")
            self.until(lambda: self.q.current is None)
            self.assertEqual(self.launch.call_count, 1)
            self.peers[1].send(b"HIT Inert")
            self.until(lambda: self.worker.generation == 2)
            self.assertEqual(self.worker.counts["match"], 1)
            self.assertFalse(self.worker.cache)
            self.assertEqual([p.recv(1) for p in self.peers[:2]], [b"", b""])
            self.assertEqual(len(self.peers), 4)

    def test_bad_helper_response_keeps_prior_evidence_and_reloads(self):
        self.blocked()
        self.worker.cache[self.note] = ("old",)
        with patch.object(scanner, "_static", return_value=([("review", "inert")], b"")):
            self.q.submit(self.note, True, 8)
            self.assertEqual(self.receive(1), self.note.stat().st_ino)
            self.peers[1].send(b"unrecognized")
            self.until(lambda: self.worker.counts["error"] == 1 and self.q.assisting is None)
        self.worker.emit.assert_any_call("review", self.note, "inert", "")
        self.assertEqual(self.worker.counts["unknown"], 1)
        self.assertNotIn(self.note, self.worker.cache)
        self.peers[0].send(b"OK")
        self.until(lambda: len(self.peers) == 4)
        self.assertFalse(self.worker.fatal)
        self.assertEqual(self.worker.generation, 1)

    def test_helper_start_failure_keeps_primary_and_closes_extra_socket(self):
        worker = monitor.Scans(monitor.Queue(), Mock())
        with scanner.Engine(live=True) as engine, \
                patch.object(threading.Thread, "start", side_effect=RuntimeError("no threads")), \
                worker.live_checks(engine) as ending:
            self.assertFalse(ending.is_set())
            self.assertIsNone(engine.priority)
            self.assertFalse(engine.info["live_channel"])
            self.assertEqual(self.peers[1].recv(1), b"")
            self.peers[0].send(b"OK")
            with self.note.open("rb") as data:
                self.assertIsNone(engine.scan(data.fileno()))


class QueueOwnership(unittest.TestCase):
    def setUp(self):
        self.queue = q = monitor.Queue()
        self.done = threading.Event()
        q.submit("archive", size=32 << 20)
        self.assertEqual(q.next(), "archive")
        q.ready_at = 0.

    def test_deadline_and_eligibility_keep_the_primary_order(self):
        q = self.queue
        q.submit("scheduled", size=4)
        q.submit("download", True, scanner.SAMPLE + 1)
        q.submit("unknown", True)
        q.submit("new", True, scanner.SAMPLE)
        q.ready_at = 3
        with patch.object(monitor.time, "monotonic", return_value=2):
            self.assertIsNone(q.claim_live(self.done))
        with patch.object(monitor.time, "monotonic", return_value=3):
            self.assertEqual(q.claim_live(self.done), "new")
        self.assertEqual(q.load(), (1, 5))
        self.assertFalse(q.small)
        self.assertEqual([q.next() for _ in range(3)], ["download", "unknown", "scheduled"])
        q.release_live()
        self.assertEqual(q.load(), (0, 1))

    def test_same_path_never_runs_in_both_channels_and_change_is_rechecked(self):
        q = self.queue
        q.submit("archive", True, 90)
        self.assertIsNone(q.claim_live(self.done))
        q.submit("note", True, 40)
        self.assertEqual(q.claim_live(self.done), "note")
        q.submit("note", True, 46)
        q.complete_sweep("note", ("first",))
        self.assertEqual(q.next(), "archive")
        self.assertIsNone(q._next_queue())
        q.submit("another", True, 12)
        self.assertEqual(q.next(), "another")
        q.release_live()
        self.assertEqual(q.next(), "note")
        self.assertFalse(q.live or q.small)

    def test_two_sweeps_retire_only_the_matching_stamps(self):
        for changed in (False, True):
            q = monitor.Queue()
            q.submit("archive")
            self.assertEqual(q.next(), "archive")
            q.ready_at = 0.
            q.submit("note", True, 42)
            self.assertEqual(q.claim_live(self.done), "note")
            q.submit("archive", size=32 << 20, sweep_tag=(1,))
            q.submit("note", size=42, sweep_tag=(2,))
            q.complete_sweep("archive", (1,))
            q.complete_sweep("note", (3 if changed else 2,))
            self.assertNotIn("archive", q.large)
            self.assertEqual("note" in q.backlog, changed)
            q.release_live()
            self.assertEqual(q.load(), (int(changed), 1 + int(changed)))

    def test_earlier_retry_survives_sweep_and_later_live_arrival(self):
        q = self.queue
        q.submit("note", True, 32)
        self.assertEqual(q.claim_live(self.done), "note")
        q.submit("note")
        q.submit("note", sweep_tag=(1,))
        q.complete_sweep("note", (1,))
        self.assertIn("note", q.backlog)
        q.submit("note", True, 38)
        self.assertFalse(q.backlog)
        self.assertIn("note", q.live)
        q.release_live()
        self.assertEqual(q.next(), "note")

    def test_recheck_size_stop_and_generation_before_ownership(self):
        q = self.queue
        q.submit("note", True, 20)
        self.assertTrue(q.wait_live(self.done))
        q.submit("note", True, scanner.SAMPLE+1)
        self.assertIsNone(q.claim_live(self.done))
        q.submit("note", True, 25)
        self.done.set()
        self.assertIsNone(q.claim_live(self.done))
        self.assertFalse(q.wait_live(self.done))
        q.finish()
        self.done.clear()
        self.assertIsNone(q.claim_live(self.done))
        self.assertFalse(q.wait_live(self.done))
        self.assertEqual(list(q.live), ["note"])

    def test_overflow_never_turns_a_rejected_path_into_a_claim(self):
        q = self.queue
        for i in range(25000):
            q.submit(i, True, scanner.SAMPLE+1)
        q.submit("new", True, 6)
        self.assertEqual(q.take_drops(), 1)
        self.assertIsNone(q.claim_live(self.done))
        q.submit(0, True, 6)
        self.assertEqual(q.claim_live(self.done), 0)
        self.assertEqual(q.take_drops(), 0)
        q.submit("new", True, 6)
        self.assertEqual(q.take_drops(), 1)
        q.release_live(defer=True)
        self.assertEqual(len(q.live), 25000)
        self.assertEqual(q.next(), 0)

    def test_newer_live_edit_replaces_deferred_hint(self):
        q = self.queue
        q.submit("note", True, 10)
        self.assertEqual(q.claim_live(self.done), "note")
        q.submit("note", True, 12)
        q.release_live(defer=True)
        self.assertEqual(q.claim_live(self.done), "note")
