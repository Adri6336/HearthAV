#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Pure guard controls. No mounts, system queries, Landlock calls or allocation."""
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


if __name__ == "__main__":
    unittest.main()
