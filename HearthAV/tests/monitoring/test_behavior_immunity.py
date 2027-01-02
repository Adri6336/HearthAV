#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic process and descriptor records. No connections or process control."""
import contextlib
import io
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import audit
import behavior as b
import inspection


PYTHON = ("23", b"901", "/usr/bin/python3")
NATIVE = ("23", b"901", "/usr/bin/example")


class Correlation(unittest.TestCase):
    def setUp(self):
        # Synthetic PIDs can name readable host executables in a PID namespace.
        # Never attach their hashes to the synthetic observations.
        hashing = patch.object(b, "_process_exe_sha256", return_value="")
        self.exe_hash = hashing.start()
        self.addCleanup(hashing.stop)
        self.emit = Mock()
        self.p = b.Processes(self.emit, [])

    def probe(self, at, identity=PYTHON, *, secret=False, hits=False, socket=False,
              changed=False, uid=None, start=None, partial=False, fd_gap=False, tcp_gap=False):
        pid, started, exe = identity
        data = b"(fixture) " + b"0 " * 17 + b"1 0 " + (start or started)

        def reading(name, mode):
            return io.BytesIO(data if name.endswith("/stat") else b"rchar: 0\nwchar: 0\n")

        def link(name):
            if name.endswith("/exe"):
                return exe
            return "socket:[43]" if changed else "socket:[42]"

        fds = {"/proc/" + pid + "/fd/4": "42"} if socket else {}
        self.p.tcp = None

        def descriptors(base, stats, sample):
            stats["fd_partial"] += int(fd_gap)
            return fds, secret

        def snapshot(stats):
            stats["tcp_partial"] += int(tcp_gap)
            return {"42"}

        with patch("builtins.open", side_effect=reading), \
             patch.object(b, "fd_observations", side_effect=descriptors) as observe, \
             patch.object(b, "tcp_snapshot", side_effect=snapshot) as tcp, \
             patch.object(b.os, "readlink", side_effect=link), \
             patch.object(b.os, "stat", return_value=SimpleNamespace(st_uid=os.getuid() if uid is None else uid)), \
             patch.object(b.time, "clock_gettime", return_value=at):
            self.p.dynamic(identity, b"", {b.TEMP_MAPPING} if hits else set(), partial)
        return observe.call_args.args[2], tcp.call_count

    def test_credential_then_tcp_deduplicates_and_never_trains(self):
        self.p.baseline = Mock()
        self.p.baseline.score.return_value = False
        self.assertEqual(self.probe(10, secret=True), (0, 0))
        self.assertEqual(self.probe(11), (1, 0))
        self.emit.assert_not_called()
        self.assertEqual(self.probe(40, socket=True), (2, 1))
        self.assertFalse(self.p.pending)
        self.probe(50, secret=True)
        self.probe(51, socket=True)
        self.emit.assert_called_once_with("review", PYTHON[2], b.CREDENTIAL_THEN_TCP + " (PID 23)", rule_id="process.credential_then_tcp")
        self.assertEqual(self.p.stats["credential_then_tcp"], 1)
        self.assertTrue(all(not call.args[3] for call in self.p.baseline.score.call_args_list))
        self.assertEqual(audit.classify("review", self.emit.call_args.args[2]),
                         ("process", "process.credential_then_tcp", b.CREDENTIAL_THEN_TCP, 23))

    def test_known_executable_attaches_its_context_to_the_same_review(self):
        self.exe_hash.return_value = "ab" * 32
        self.probe(10, secret=True)
        self.probe(11, socket=True)
        self.exe_hash.assert_called_once_with("/proc/23", PYTHON[2])
        rule = "process.credential_then_tcp"
        self.emit.assert_called_once_with(
            "review", PYTHON[2], b.CREDENTIAL_THEN_TCP + " (PID 23)", rule_id=rule,
            context={
                "exe_sha256": self.exe_hash.return_value,
                "rule_id": rule,
                "args_digest": "6d18144ff4a81b513f9402839c755a02eec2d817cedddadd665df612aede08ab",
            },
        )

    def test_mapping_can_disappear_before_tcp(self):
        self.probe(1, NATIVE, hits=True)
        self.probe(3, NATIVE, socket=True)
        self.emit.assert_called_once_with("review", NATIVE[2], b.MAPPING_THEN_TCP + " (PID 23)", rule_id="process.mapping_then_tcp")
        self.assertEqual(self.p.stats["mapping_then_tcp"], 1)
        self.assertEqual(audit.classify("review", self.emit.call_args.args[2])[1], "process.mapping_then_tcp")

    def test_simultaneous_evidence_keeps_direct_rule(self):
        self.probe(1, secret=True)
        self.probe(2, secret=True, socket=True)
        self.probe(3, socket=True)
        self.emit.assert_called_once_with("review", PYTHON[2], inspection.CREDENTIAL_TCP + " (PID 23)", rule_id="process.remote_credentials")
        self.assertFalse(self.p.pending)

    def test_cues_expire_independently_including_suspend(self):
        self.probe(10, secret=True)
        self.probe(38, hits=True)
        self.probe(41, socket=True)
        self.emit.assert_called_once_with("review", PYTHON[2], b.MAPPING_THEN_TCP + " (PID 23)", rule_id="process.mapping_then_tcp")
        self.emit.reset_mock()
        self.probe(50, secret=True)
        self.probe(80.001, socket=True)
        self.probe(99, secret=True)
        self.probe(98, socket=True)
        self.emit.assert_not_called()

    def test_identity_changes_and_descriptor_reuse(self):
        self.probe(1, secret=True, uid=os.getuid() + 1)
        self.probe(2, secret=True, start=b"902")
        self.assertFalse(self.p.pending)
        self.probe(3, secret=True)
        for other in (NATIVE, ("23", b"902", PYTHON[2]), ("99", b"901", PYTHON[2])):
            self.probe(4, other, socket=True)
        self.probe(5, socket=True, changed=True)
        self.probe(6, socket=True, start=b"902")
        self.probe(7, socket=True, uid=os.getuid() + 1)
        self.emit.assert_not_called()
        self.assertIn(PYTHON, self.p.pending)
        self.p.inspect_mappings(set())
        self.assertFalse(self.p.pending)

    def test_routine_native_application_only_uses_existing_telemetry(self):
        self.assertEqual(self.probe(1, NATIVE, secret=True, socket=True), (0, 0))
        self.assertEqual(self.probe(2, NATIVE, socket=True), (1, 0))
        self.assertFalse(self.p.pending)
        self.emit.assert_not_called()

    def test_partial_maps_do_not_train(self):
        self.p.baseline = Mock()
        self.probe(1, partial=True)
        self.p.baseline.score.assert_not_called()

    def test_partial_descriptors_and_tcp_do_not_train_or_hide_reviews(self):
        self.p.baseline = Mock()
        self.probe(1, fd_gap=True)
        self.probe(2, socket=True, secret=True, tcp_gap=True)
        self.p.baseline.score.assert_not_called()
        self.emit.assert_called_once_with("review", PYTHON[2], inspection.CREDENTIAL_TCP + " (PID 23)", rule_id="process.remote_credentials")

    def test_pending_limit_and_disable(self):
        for n in range(b.CONTEXT_LIMIT + 1):
            self.p.correlate((str(n), *NATIVE[1:]), False, True, False, 100)
        self.assertEqual(len(self.p.pending), b.CONTEXT_LIMIT)
        self.assertNotIn(("0", *NATIVE[1:]), self.p.pending)
        self.p.batch = 0
        with patch.object(b.time, "clock_gettime", return_value=101):
            self.p.inspect_mappings(set(self.p.pending))
        self.assertFalse(self.p.pending)

    def test_priority_budget_and_fair_rotation(self):
        self.p.batch = 4
        current = {(str(n), *NATIVE[1:]) for n in range(1, 21)}
        for pid in ("18", "19", "20"):
            self.p.correlate((pid, *NATIVE[1:]), False, True, False, 100)
        with patch.object(b.time, "clock_gettime", return_value=101), \
             patch("builtins.open", side_effect=OSError("fixture")) as opening:
            self.p.inspect_mappings(current)
            self.p.inspect_mappings(current)
        self.assertEqual([call.args[0] for call in opening.call_args_list],
                         [f"/proc/{n}/maps" for n in (18, 1, 2, 3, 19, 4, 5, 6)])
        self.assertEqual(self.p.stats["followups"], 2)
        self.assertEqual(self.p.cursor, 6)
        with patch.object(b.time, "clock_gettime", return_value=131), \
             patch("builtins.open", side_effect=OSError("fixture")):
            self.p.inspect_mappings(current)
        self.assertFalse(self.p.pending)

    def test_short_tcp_observation_in_next_batch_of_180_processes(self):
        # Pure rotation would return to the first process only on pass eleven.
        current = {(str(n), b"901", PYTHON[2]) for n in range(1, 181)}

        def reading(name, mode):
            data = b"(fixture) " + b"0 " * 19 + b"901" if name.endswith("/stat") else b""
            return io.BytesIO(data)

        def descriptors(base, stats, sample):
            if base != "/proc/1":
                return {}, False
            return ({}, True) if sample == 0 else ({"fixture": "42"}, False)

        def link(name):
            return "socket:[42]" if name == "fixture" else PYTHON[2]

        with patch("builtins.open", side_effect=reading), \
             patch.object(b, "fd_observations", side_effect=descriptors), \
             patch.object(b, "tcp_snapshot", return_value={"42"}) as tcp, \
             patch.object(b.os, "readlink", side_effect=link), \
             patch.object(b.os, "stat", return_value=SimpleNamespace(st_uid=os.getuid())), \
             patch.object(b.time, "clock_gettime", return_value=100) as clock:
            self.p.inspect_mappings(current)
            self.emit.assert_not_called()
            self.assertEqual(self.p.cursor, 18)
            clock.return_value = 103
            self.p.inspect_mappings(current)
        self.assertEqual(tcp.call_count, 1)
        self.assertEqual(self.p.stats["inspected"], 36)
        self.assertEqual(self.p.stats["followups"], 1)
        self.assertEqual(self.p.cursor, 35)
        self.exe_hash.assert_called_once_with("/proc/1", PYTHON[2])
        self.emit.assert_called_once_with("review", PYTHON[2], b.CREDENTIAL_THEN_TCP + " (PID 1)", rule_id="process.credential_then_tcp")

    def test_descriptor_budget_and_rotation(self):
        seen = set()
        # Sparse descriptor numbers with a strict upper bound on enumeration.
        names = ["0", "1"] + [str(2*n) for n in range(2, b.FD_ENUM_LIMIT)]

        def entries():
            for name in names:
                yield SimpleNamespace(path=name, name=name)
            self.fail("descriptor enumeration exceeded its bound")

        def link(path):
            seen.add(path)
            return str(b.HOME / ".aws/credentials") if path == names[-1] else "socket:[41]"

        found = False
        for sample in range(1 + len(names) // (b.FD_LIMIT - 2)):
            with patch.object(b.os, "scandir", return_value=contextlib.nullcontext(entries())), \
                 patch.object(b.os, "readlink", side_effect=link) as readlink:
                sockets, credential = b.fd_observations("fixture", self.p.stats, sample)
            found |= credential
            self.assertIn("0", sockets)
            self.assertIn("1", sockets)
            self.assertEqual(readlink.call_count, b.FD_LIMIT)
        self.assertTrue(found)
        self.assertEqual(seen, set(names))
        self.assertEqual(self.p.stats["fd_partial"], sample + 1)

    def test_private_code_and_new_code_excluded_from_safe_training(self):
        self.p.baseline = Mock()
        self.p.baseline.score.return_value = False
        pid, started, exe = NATIVE
        stat_data = b"(fixture) " + b"0 " * 17 + b"1 0 " + started
        anon_map = b"7f000000-7f001000 r-xp 00000000 00:00 0\n"
        file_map = b"7f001000-7f002000 r-xp 00000000 08:01 123 /usr/bin/example\n"
        extra_map = file_map + b"7f002000-7f003000 r-xp 00000000 08:01 124 /usr/lib/libfoo.so\n"

        def reading(name, mode):
            return io.BytesIO(stat_data if name.endswith("/stat") else b"rchar: 0\nwchar: 0\n")

        with patch("builtins.open", side_effect=reading), \
             patch.object(b, "fd_observations", return_value=({}, False)), \
             patch.object(b.os, "readlink", return_value=exe), \
             patch.object(b.os, "stat", return_value=SimpleNamespace(st_uid=os.getuid())), \
             patch.object(b.time, "clock_gettime", return_value=10):
            # Clean file-backed map -> safe=True
            self.p.dynamic(NATIVE, file_map, set())
            self.assertTrue(self.p.baseline.score.call_args.args[3])
            # Adding a new executable mapping (new_code) -> safe=False
            self.p.dynamic(NATIVE, extra_map, set())
            self.assertFalse(self.p.baseline.score.call_args.args[3])
            # Anonymous private executable mapping (private_code) -> safe=False
            self.p.dynamic(NATIVE, anon_map, set())
            self.assertFalse(self.p.baseline.score.call_args.args[3])

    def test_piped_stdin_interpreter_with_tcp_flagged_and_not_trained(self):
        self.p.baseline = Mock()
        self.p.baseline.score.return_value = False
        pid, started, exe = PYTHON
        stat_data = b"(fixture) " + b"0 " * 17 + b"1 0 " + started

        def reading(name, mode):
            return io.BytesIO(stat_data if name.endswith("/stat") else b"rchar: 0\nwchar: 0\n")

        def link(name):
            if name.endswith("/exe"):
                return exe
            if name.endswith("/fd/0"):
                return "pipe:[99999]"
            return "socket:[42]"

        with patch("builtins.open", side_effect=reading), \
             patch.object(b, "fd_observations", return_value=({"/proc/23/fd/4": "42"}, False)), \
             patch.object(b, "tcp_snapshot", return_value={"42"}), \
             patch.object(b.os, "readlink", side_effect=link), \
             patch.object(b.os, "stat", return_value=SimpleNamespace(st_uid=os.getuid())), \
             patch.object(b.time, "clock_gettime", return_value=10):
            self.p.dynamic(PYTHON, b"", set())
        self.emit.assert_called_once_with("review", exe, inspection.PIPED_INTERPRETER + " (PID 23)", rule_id="process.piped_interpreter")
        self.assertFalse(self.p.baseline.score.call_args.args[3])


if __name__ == "__main__":
    unittest.main()
