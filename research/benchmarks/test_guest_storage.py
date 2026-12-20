#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Pure guard controls. No mounts, system queries, Landlock calls or allocation."""
from contextlib import redirect_stderr
import errno
import io
import os
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guest_storage as bench

BASE = b"1 0 8:1 / / rw - ext4 root rw\n"
TMPFS = b"9 1 0:22 / /mnt/hearth-space rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n"


class Guards(unittest.TestCase):
    def test_only_the_pinned_unique_tmpfs_is_accepted(self):
        def check(row):
            bench.topology(BASE + row, b"9", b"0:22")

        check(TMPFS)
        for wrong in (b"", TMPFS * 2, TMPFS.replace(b"0:22", b"0:23"),
                      TMPFS.replace(b"tmpfs", b"ext4"), TMPFS.replace(b" / ", b" /slice "),
                      TMPFS.replace(b"noexec", b"exec"), TMPFS.replace(b"nosuid", b"suid"),
                      TMPFS.replace(b"nodev", b"dev"), TMPFS.replace(b"rw,", b"ro,"),
                      TMPFS + b"10 1 0:22 / /other rw - tmpfs tmpfs rw\n",
                      TMPFS + b"10 9 0:23 / /mnt/hearth-space/other rw - tmpfs tmpfs rw\n"):
            with self.subTest(wrong=wrong), self.assertRaises(bench.Invalid):
                check(wrong)

    def test_exact_capacity_and_required_flags(self):
        def capacity(mib, flags=bench.FLAGS, extra=0):
            blocks = mib * 256 + extra
            return bench.capacity(SimpleNamespace(f_blocks=blocks, f_frsize=4096, f_flag=flags,
                                                   f_bfree=blocks, f_bavail=blocks))

        for mib in (12, 16):
            self.assertEqual(capacity(mib), mib * 1024**2)
        for args in ((0,), (10,), (14,), (32,), (16, 0), (16, bench.FLAGS | os.ST_RDONLY),
                     (16, bench.FLAGS, 1), (12, bench.FLAGS, -1)):
            with self.subTest(args=args), self.assertRaises(bench.Invalid):
                capacity(*args)

    def test_reservations_are_single_use_and_ordered(self):
        for stage, prior in (("metadata", []), ("detection", [5]), ("metadata", [5, 6]), ("unexpected", [])):
            volume = SimpleNamespace(tree=lambda: None, used=prior)
            with self.subTest(stage=stage), patch.object(os, "open", side_effect=AssertionError), \
                    self.assertRaises(bench.Invalid):
                with bench.Volume.full(volume, stage):
                    self.fail("Unexpected reservation")

    def test_no_implicit_or_abbreviated_opt_in(self):
        for option in ([], ["--disposable"]):
            with patch.object(sys, "argv", ["control", "--source", "/example", *option]), \
                    patch.object(bench, "trial", side_effect=AssertionError), redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as error:
                bench.main()
            self.assertEqual(error.exception.code, 2)

    def test_account_vm_and_capability_checks_precede_any_source_lookup(self):
        flags = SimpleNamespace(isolated=True, no_site=True, dont_write_bytecode=True)
        kernel = b"CapEff:\t0\nCapAmb:\t0\nCapPrm:\t0\n"
        cases = ((0, "hearth-rescueqa", kernel, "ordinary_account_required"),
                 (1117, "other", kernel, "dedicated_guest_required"),
                 (1117, "hearth-rescueqa", kernel.replace(b"0", b"1"), "capabilities_present"),
                 (1117, "hearth-rescueqa", kernel, "kvm_required"))
        for uid, node, status, expected in cases:
            info = SimpleNamespace(nodename=node, machine="x86_64")
            vm = SimpleNamespace(returncode=0, stdout=b"qemu\n")
            with self.subTest(expected=expected), patch.object(bench, "sys", SimpleNamespace(flags=flags)), \
                    patch.object(bench, "bounded", return_value=status), \
                    patch.object(bench.subprocess, "run", return_value=vm) as detect, \
                    patch.multiple(bench.os, getuid=lambda: uid, getgid=lambda: 1010, getgroups=lambda: [1010],
                                   getresuid=lambda: (uid,) * 3, getresgid=lambda: (1010,) * 3,
                                   uname=lambda: info), self.assertRaisesRegex(bench.Invalid, expected):
                bench.guest(None)
            self.assertEqual(detect.call_count, int(expected == "kvm_required"))

    def test_no_external_actions_or_other_sqlite_paths(self):
        path = bench.STATE / "history.sqlite"
        for name in (path, str(path), os.fsencode(path)):
            bench.restrict_external("sqlite3.connect", (name,))
        for event in ("socket.connect", "subprocess.Popen", "os.kill", "os.exec", "sqlite3.connect"):
            with self.assertRaises(bench.Invalid):
                bench.restrict_external(event, ("/other",))

    def test_simulated_reservation_closes_on_an_inner_failure(self):
        root, anonymous = object(), object()
        free = SimpleNamespace(f_blocks=4096, f_frsize=4096, f_flag=bench.FLAGS, f_bfree=4000, f_bavail=4000)
        volume = SimpleNamespace(fd=root, limit=bench.CAPACITIES[1], used=[], tree=lambda: None,
                                 private=lambda fd, unnamed: SimpleNamespace(st_size=0))
        with patch.object(os, "open", return_value=anonymous), patch.object(os, "close") as close, \
                patch.object(os, "fstatvfs", side_effect=[free, SimpleNamespace(f_bfree=0), free]), \
                patch.object(os, "posix_fallocate") as reserve, \
                patch.object(os, "pwrite", side_effect=OSError(errno.ENOSPC, "simulated")) as probe, \
                self.assertRaisesRegex(RuntimeError, "fixture"):
            with bench.Volume.full(volume, "detection"):
                raise RuntimeError("fixture")
        reserve.assert_called_once_with(anonymous, 0, 4000 * 4096)
        probe.assert_called_once_with(anonymous, b"x", 4000 * 4096)
        close.assert_called_once_with(anonymous)
        self.assertEqual(volume.used, [4000 * 4096])


if __name__ == "__main__":
    unittest.main()
