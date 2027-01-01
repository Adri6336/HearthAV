#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Check PID hints separately from the detection that a watched file changed."""
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import deception as d
import deception_attribution as attribution


class TrapAttribution(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "inert.txt"
        self.path.write_bytes(b"sample")
        info = self.path.stat()
        self.meta = dict(path=self.path, dev=info.st_dev, ino=info.st_ino,
                         pillar=d.PILLAR_CANARY_MUTATION, target_id="t", dir_id="d")
        self.manager = d.DeceptionManager.__new__(d.DeceptionManager)
        self.manager.wd_map = {1: self.meta}
        self.manager.cold_candidates = {}
        self.manager.armed_cold = {}
        self.manager.attribution_timeouts = 0
        self.events = []
        self.manager.emit = self.log

    def log(self, level, subject, msg, *, rule_id):
        self.events.append((level, rule_id, self.manager.recent_attributed_proc(), msg))

    def mutation(self, mask, *, deadline=None):
        self.events.clear()
        self.manager.engine = d.EvidenceEngine(sensitivity="cautious")
        self.manager._handle_inotify_event(1, mask, 100, deadline)
        self.assertEqual([e[:2] for e in self.events],
                         [("review", "deception.canary_mutation"), ("match", "deception.major")])
        self.assertEqual(self.events[0][2], self.events[1][2])
        if self.events[0][2] is None:
            self.assertNotIn("PID", self.events[0][3])
        return self.events[0][2]

    @contextmanager
    def holder(self, mode):
        # Use a blocking pipe so the child holds the inherited handle but
        # never touches the file. EOF is sufficient to let it exit normally.
        with self.path.open(mode) as handle:
            child = subprocess.Popen(
                [sys.executable, "-IB", "-c", "import sys; sys.stdin.buffer.read()"],
                stdin=subprocess.PIPE, pass_fds=(handle.fileno(),),
            )
        with child:
            try:
                yield child.pid
            finally:
                child.stdin.close()
                child.wait(timeout=5)

    def test_idle_editor_is_not_blamed_for_an_unrelated_save(self):
        with self.holder("r+b") as idle:
            # The owner of the edit has already closed the file. The sole
            # remaining process with a writable handle never touched it.
            self.path.write_bytes(b"another editor saved this")
            self.assertEqual(attribution._attribute_open_path(self.path)[0], idle)
            self.assertIsNone(self.mutation(d.IN_MODIFY))
            self.assertIsNone(self.manager.last_attributed_pid)

    def test_reader_and_concurrent_openers_are_not_assigned_the_change(self):
        with self.holder("rb") as reader:
            self.assertEqual(attribution._attribute_open_path(self.path)[0], reader)
            self.assertIsNone(self.mutation(d.IN_MODIFY))
            with self.holder("r+b"):
                self.assertIsNone(self.mutation(d.IN_MODIFY))
                with self.holder("r+b"):
                    self.assertIsNone(self.mutation(d.IN_MODIFY))
                self.assertIsNone(self.mutation(d.IN_MODIFY))
            self.assertIsNone(self.mutation(d.IN_MODIFY))

    def test_mutations_still_warn_without_spending_the_reader_search_budget(self):
        with patch.object(d, "_attribute_open_path") as scan:
            for mask in (d.IN_MODIFY, d.IN_CLOSE_WRITE, d.IN_DELETE, d.IN_MOVED_FROM, d.IN_MOVE_SELF,
                         d.IN_DELETE_SELF, d.IN_MODIFY | d.IN_CLOSE_WRITE):
                with self.subTest(mask=mask):
                    self.assertIsNone(self.mutation(mask, deadline=time.monotonic() - 1))
            scan.assert_not_called()
        self.assertEqual(self.manager.attribution_timeouts, 0)

    def test_credential_mutations_do_not_borrow_previous_socket_identity(self):
        for role in ("ssh_cred", "config_cred"):
            with self.subTest(role=role), patch.dict(self.meta, pillar=d.PILLAR_CREDENTIAL, role=role):
                self.manager._attributed_proc = (34, 340, time.monotonic())
                self.manager.last_attributed_pid = 34
                self.assertEqual(self.manager.recent_attributed_proc(), (34, 340))
                self.assertIsNone(self.mutation(d.IN_MODIFY))
                self.assertIsNone(self.manager.last_attributed_pid)

    def test_only_matching_same_account_unix_peer_is_actionable(self):
        uid = os.getuid()
        for owner, ticks, actor in ((uid, [341, 341], (34, 341)),
                                    (uid, [341, 342], None), (uid, [0], None), (uid + 1, [], None)):
            with self.subTest(owner=owner, ticks=ticks):
                self.events.clear()
                self.manager.engine = d.EvidenceEngine(sensitivity="cautious")
                self.manager.tcp_sock = None
                self.manager.unix_sock = Mock()
                client = Mock()
                client.getsockopt.return_value = struct.pack("3i", 34, owner, 0)
                self.manager.unix_sock.accept.side_effect = [(client, None), BlockingIOError()]
                with patch.object(d, "_read_proc_start_ticks", side_effect=ticks):
                    self.manager._poll_active_sockets(100)
                client.getsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                client.close.assert_called_once()
                self.assertEqual([e[:2] for e in self.events],
                                 [("review", "deception.active_trap"), ("match", "deception.major")])
                self.assertEqual([e[2] for e in self.events], [actor, actor])
                self.assertEqual(self.manager.recent_attributed_proc(), actor)
                if actor is None:
                    self.assertNotIn("PID", self.events[0][3])

    def test_nested_reviews_cannot_swap_actor_before_major(self):
        def nested(level, subject, msg, *, rule_id):
            self.log(level, subject, msg, rule_id=rule_id)
            if subject == "outer":
                self.manager._emit_signal("deception.active_trap", "", "nested",
                                          {"emit_major": True}, 56, expected_start=560)
        self.manager.emit = nested
        with patch.object(d, "_read_proc_start_ticks", side_effect=lambda pid: pid * 10):
            self.manager._emit_signal("deception.active_trap", "", "outer",
                                      {"emit_major": True}, 34, expected_start=340)
        self.assertEqual([e[2] for e in self.events], [(34, 340), (56, 560), (56, 560), (34, 340)])
        self.assertEqual(self.manager.recent_attributed_proc(), (34, 340))
        self.assertFalse(self.manager.major_pending)

    def test_session_threshold_never_assigns_last_read_or_real_file_editor(self):
        self.manager.engine = d.EvidenceEngine()
        for pillar, mask in (
            (d.PILLAR_COLD_REAL, d.IN_MODIFY),
            (d.PILLAR_CREDENTIAL, d.IN_MODIFY),
            (d.PILLAR_CREDENTIAL, d.IN_OPEN),
            (d.PILLAR_META_RECON, d.IN_OPEN),
        ):
            with (
                self.subTest(pillar=pillar, mask=mask),
                patch.dict(self.meta, pillar=pillar),
                patch.object(self.manager.engine, "record", return_value={"emit_major": True, "major": True}),
                patch.object(d, "_attribute_open_path", return_value=(34, "viewer", False)),
                patch.object(d, "_read_proc_start_ticks", return_value=340),
            ):
                self.events.clear()
                self.manager._handle_inotify_event(1, mask, 100)
                self.assertEqual([ev[0] for ev in self.events], ["review", "match"])
                self.assertEqual([ev[2] for ev in self.events], [None, None])
                self.assertIsNone(self.manager.recent_attributed_proc())


if __name__ == "__main__":
    unittest.main()
