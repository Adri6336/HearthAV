# SPDX-License-Identifier: GPL-2.0-only
"""Shared scan file and directory checks, compatibility names and distribution."""
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import guard
import hearthprobe
import inspection
import recovery
import scan_files
import scanner


class ScanFiles(unittest.TestCase):
    def test_scanner_exports_shared_checks(self):
        for name in ("pinned", "regular", "stamp", "documents_target", "_identity_error", "_user_dirs"):
            self.assertIs(getattr(scanner, name), getattr(scan_files, name.lstrip("_")))

    def test_probe_reports_replacement_without_reading_new_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample"
            path.write_bytes(b"original")
            read = os.read

            def replace(fd, size):
                path.rename(path.with_suffix(".old"))
                path.write_bytes(b"replaced")
                return read(fd, size)

            with patch.object(os, "read", side_effect=replace):
                result = hearthprobe._safe_read_file(path)
            self.assertEqual(result, (b"original", 8, ["file:unstable"], None))

    def test_recheck_missing_path_and_reject_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample"
            path.write_bytes(b"inert")
            with scanner.regular(path) as fd:
                before = scanner.stamp(os.fstat(fd))
                self.assertIsNone(scan_files.identity_error(path, fd, before))
                path.unlink()
                self.assertEqual(scan_files.identity_error(path, fd, before), inspection.IDENTITY_UNAVAILABLE)
            path.symlink_to(Path(tmp))
            self.assertEqual(hearthprobe._safe_read_file(path)[2], ["file:not_regular"])

    def test_helpers_remain_in_integrity_and_signing_inventories(self):
        inventory = runpy.run_path(str(Path(__file__).resolve().parents[2] / "packaging/release-sign.py"))["inventory"]()
        for name in ("scan_files.py", "scan_preflight.py"):
            self.assertEqual(guard.SOURCES[guard.LIB + "/" + name], name)
            self.assertIn("HearthAV/src/scanning/" + name, inventory)
        self.assertIn("scan_files.py", recovery.RUNTIME)
