# SPDX-License-Identifier: GPL-2.0-only
"""Private descriptor channels and synthetic background scheduling controls."""
from contextlib import ExitStack
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import Mock, patch

import scanner


class Channels(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.peers = []
        self.proc = Mock()
        self.proc.poll.return_value = None
        self.reply = b"READY-LIVE"
        stamp = [(base + ".cvd", ()) for base in ("main", "daily", "bytecode")]
        stack.enter_context(patch.object(scanner, "database_stamp", return_value=stamp))
        stack.enter_context(patch.object(scanner, "_load_probe"))

        def launch(command, *, stdin, pass_fds, **kwargs):
            channels = [stdin.fileno(), *pass_fds]
            if pass_fds:
                self.assertEqual(len(pass_fds), 1)
                self.assertNotEqual(channels[0], channels[1])
                self.assertEqual(command[2:], ["--monitor", str(pass_fds[0])])
            else:
                self.assertEqual(len(command), 2)
            for fd in channels:
                child = stack.enter_context(socket.socket(fileno=os.dup(fd)))
                child.settimeout(1)
                self.peers.append(child)
            self.peers[0].send(self.reply + b" 1.5.5 100 200 300 4")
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
