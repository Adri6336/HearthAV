#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Replay process allocation and launch metadata in temporary directories."""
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
import behavior as b
import inspection
import monitor


class FastProcesses(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.proc = self.root / "proc"
        self.proc.mkdir()
        self.emit = Mock()
        self.processes = b.Processes(self.emit, [Path("/home/fixture/Downloads")])
        self.processes.batch = 0
        self.cursor = 100
        real_open = os.open

        def candidate(path, flags, mode=0o777):
            if str(path).endswith("hearth_mesh_v2.key"):
                return real_open(path, flags, mode)
            self.assertTrue(path.startswith("/proc/") and path[6:].isdecimal())
            self.assertTrue(flags & os.O_NOFOLLOW and flags & os.O_DIRECTORY)
            return real_open(self.proc / path[6:], flags)

        for swap in (patch.object(b, "allocation_cursor", side_effect=lambda: self.cursor),
                     patch.object(b.os, "open", side_effect=candidate),
                     patch.object(b.os, "getpid", return_value=90000),
                     patch.object(b.time, "monotonic", return_value=50)):
            swap.start()
            self.addCleanup(swap.stop)

    def fixture(self, pid=101, group=101, exe="/usr/bin/python3"):
        directory = self.proc / str(pid)
        directory.mkdir()
        (directory / "exe").symlink_to(exe)
        (directory / "status").write_text(f"Name:\tfixture\nTgid:\t{group}\n")
        (directory / "stat").write_bytes(b"(fixture) " + b"0 " * 19 + b"901")
        (directory / "cmdline").write_bytes(b"python3\0/home/fixture/Downloads/private_arg.py\0")
        self.cursor = pid
        return directory

    def scheduled(self):
        with os.scandir(self.proc) as fixtures, patch.object(b.os, "scandir", return_value=fixtures):
            return self.processes.check()

    def test_relative_script_uses_observed_cwd(self):
        directory = self.fixture()
        (directory / "cwd").symlink_to("/home/fixture/Downloads")
        (directory / "cmdline").write_bytes(b"python3\0./private_arg.py\0")
        self.scheduled()
        self.assertIn(inspection.DOWNLOAD_SCRIPT, str(self.emit.call_args_list))
        self.assertNotIn("private_arg", str(self.emit.call_args_list))
        for args in ([b"python3", b"../outside.py"], [b"python3", b"-m", b"module"]):
            self.assertNotIn(inspection.DOWNLOAD_SCRIPT, b.process_rules(
                "/usr/bin/python3", args, [Path("/home/fixture/Downloads")], cwd="/home/fixture/Downloads"))

    def test_short_lived_launch_seen_between_scheduled_passes(self):
        p = self.processes
        p.rapid(0, True)
        self.assertEqual(self.scheduled(), 0)
        directory = self.fixture()
        with patch.object(b.os, "scandir", side_effect=AssertionError("Unexpected enumeration")), \
             patch.object(p, "inspect_mappings", side_effect=AssertionError("Unexpected map scan")):
            p.rapid(0.1, True)
            self.emit.assert_not_called()
            p.rapid(0.4, True)
        self.emit.assert_called_once_with("review", "/usr/bin/python3",
                                          inspection.DOWNLOAD_SCRIPT + " (PID 101)", context="")
        self.assertNotIn("private_arg", repr(vars(p)))
        directory.rename(self.root / "gone")
        self.assertEqual(self.scheduled(), 0)
        self.assertEqual(p.stats["rapid_probed"], 1)
        self.assertEqual(p.stats["rapid_alerts"], 1)

    def test_full_pass_preserves_priority_without_duplicate(self):
        p = self.processes
        p.rapid(0, True)
        self.fixture()
        p.rapid(0.4, True)
        self.assertFalse(p.seen)
        self.assertEqual(self.scheduled(), 1)
        self.emit.assert_called_once()
        self.assertEqual(p.flagged_launches, {("101", b"901", "/usr/bin/python3")})
        self.assertFalse(p.rapid_reported)

    def test_wrong_uid_and_nonleader_skipped_before_arguments(self):
        self.processes.rapid(0, True)
        self.fixture(group=92)
        with patch.object(b, "launch_evidence", side_effect=AssertionError("Inspected a thread or another user")):
            self.processes.rapid(1, True)
            self.fixture(102, 102)
            with patch.object(b.os, "fstat", return_value=SimpleNamespace(st_uid=os.getuid() + 1)):
                self.processes.rapid(2, True)
        self.emit.assert_not_called()
        self.assertEqual(self.processes.stats["rapid_probed"], 0)

    def test_changed_or_exited_process_and_missing_ids(self):
        self.processes.rapid(0, True)
        self.fixture(104, 104)
        with patch.object(b, "process_identity", side_effect=[
                ("104", b"901", "/usr/bin/python3"), ("104", b"902", "/usr/bin/python3")]):
            self.processes.rapid(1, True)
        self.assertFalse(self.processes.rapid_reported)
        self.emit.assert_not_called()

    def test_launch_gap_wraparound_and_work_limits(self):
        p = self.processes
        p.rapid(0, True)
        self.cursor = 15000
        with patch.object(p, "rapid_launch", return_value=None) as probe:
            p.rapid(1, True)
            self.assertEqual(probe.call_count, b.RAPID_PIDS)
            self.assertEqual(probe.call_args_list[0].args, ("15000",))
            self.cursor = 6
            probe.reset_mock()
            p.rapid(2, True)
            self.assertEqual([int(c.args[0]) for c in probe.call_args_list], [6, 5, 4, 3, 2])
            self.cursor = 11
            with patch.object(b.time, "monotonic", side_effect=[0, 1]):
                p.rapid(3, True)
            self.assertEqual(probe.call_count, 5)
        self.assertEqual(p.stats["rapid_partial"], 3)

    def test_alert_budget_even_for_approved_matches(self):
        p = self.processes
        p.rapid(0, True)
        self.cursor = 124
        self.emit.return_value = False

        def launch(pid):
            return (pid, b"901", "/usr/bin/python3"), [inspection.DOWNLOAD_SCRIPT], "a" * 64

        with patch.object(p, "rapid_launch", side_effect=launch):
            p.rapid(0.5, True)
        self.assertEqual(self.emit.call_count, b.RAPID_REVIEWS)
        self.assertEqual(self.emit.call_args.kwargs["context"], "a" * 64)
        self.assertEqual(p.stats["rapid_alerts"], 0)
        self.assertEqual(p.stats["rapid_partial"], 1)
        p.rapid(1, False)
        self.assertFalse(p.rapid_reported)
        self.assertIsNone(p.rapid_pid)

    def test_unavailable_hint_backs_off_without_blocking_scheduled_check(self):
        p = self.processes
        self.fixture()
        with patch.object(b, "allocation_cursor", side_effect=OSError("unavailable")) as read:
            p.rapid(0, True)
            p.rapid(1, True)
            read.assert_called_once()
        self.assertEqual(self.scheduled(), 1)
        self.emit.assert_called_once()

    def test_monitor_controls_and_independent_full_schedule(self):
        with patch.object(monitor, "xdg_dirs", return_value=[]), patch.object(monitor.events, "STATE", self.root):
            obj = monitor.Monitor(Mock(), [], [], [])
        self.addCleanup(obj.watches.close)
        obj.processes.check = Mock(return_value=42)
        obj.sample_processes(0)
        obj.sample_processes(0.4)
        for key in ("watch_processes", "deep_review", "economy"):
            obj.settings = monitor.preferences.DEFAULTS.copy()
            obj.power["economy"] = key == "economy"
            if key != "economy":
                obj.settings[key] = False
            obj.sample_processes(1)
            self.assertIsNone(obj.processes.rapid_pid)
        self.assertEqual(obj.processes.stats["rapid_checks"], 2)
        obj.processes.check.assert_called_once()
        obj.sample_processes(3)
        self.assertEqual(obj.processes.check.call_count, 2)
        self.assertEqual(obj.process_count, 42)

    def test_only_unsuppressed_rapid_launch_wakes_monitor(self):
        with patch.object(monitor, "xdg_dirs", return_value=self.processes.downloads), \
             patch.object(monitor.events, "STATE", self.root):
            obj = monitor.Monitor(Mock(), [], [], [])
        self.addCleanup(obj.watches.close)
        obj.process_at = 3
        obj.reviews.start()
        self.addCleanup(obj.reviews.close)
        obj.sample_processes(0)
        obj.log.emit.return_value = True
        self.fixture()
        obj.sample_processes(0.4)
        self.assertTrue(obj.reviews.take(0.4))
        obj.log.emit.return_value = False
        self.fixture(102, 102)
        obj.sample_processes(0.8)
        self.assertFalse(obj.reviews.take(0.8))
        self.assertEqual(obj.log.emit.call_count, 2)
        self.assertEqual(obj.processes.stats["rapid_alerts"], 1)


class Cursor(unittest.TestCase):
    def test_pid_namespace_mismatch(self):
        with patch.object(b.os, "readlink", return_value=str(os.getpid() + 1)), \
             patch("builtins.open", side_effect=AssertionError("Unexpected cursor lookup")), \
             self.assertRaises(ValueError):
            b.allocation_cursor()

    @patch.object(b.os, "readlink", return_value=str(os.getpid()))
    def test_bounded_read_only_pid_hint(self, _):
        with patch("builtins.open", return_value=io.BytesIO(b"901\n")) as read:
            self.assertEqual(b.allocation_cursor(), 901)
            read.assert_called_once_with("/proc/sys/kernel/ns_last_pid", "rb")
        for data in (b"", b"0", b"-7", b"2/3", b"x", b"1" * 20, b"2147483648"):
            with patch("builtins.open", return_value=io.BytesIO(data)), self.assertRaises(ValueError):
                b.allocation_cursor()


if __name__ == "__main__":
    unittest.main()
