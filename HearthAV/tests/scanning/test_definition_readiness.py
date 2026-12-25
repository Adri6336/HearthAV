# SPDX-License-Identifier: GPL-2.0-only
"""Threat list presence with ordinary local files and no live workers."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import _paths  # noqa: F401
import portable
import scanner


class DefinitionReadiness(unittest.TestCase):
    def test_missing_empty_and_directory_never_start_worker(self):
        with tempfile.TemporaryDirectory() as name, patch.object(scanner, "database_directory", return_value=Path(name)), \
                patch.object(scanner.subprocess, "Popen", side_effect=AssertionError("worker started")):
            folder = Path(name)
            (folder / "main.cvd").write_bytes(b"sample")
            (folder / "daily.cld").write_bytes(b"sample")
            item = folder / "bytecode.cvd"
            for state in ("absent", "empty", "directory"):
                if state == "empty":
                    item.touch()
                elif state == "directory":
                    item.unlink()
                    item.mkdir()
                with self.subTest(state=state):
                    with self.assertRaisesRegex(RuntimeError, "bytecode.*FreshClam"):
                        scanner.Engine()
                    with patch.object(scanner, "HERE", Path("/opt/hearthav")), \
                            patch.object(Path, "is_file", return_value=True), \
                            self.assertRaisesRegex(RuntimeError, "bytecode.*reopen HearthAV"):
                        scanner.Engine()
                    report = {"guidance": []}
                    portable.database_report(report)
                    self.assertIn("bytecode", " ".join(report["guidance"]))
                    self.assertEqual(item.name in report["databases"], state != "absent")
            before = scanner.database_stamp()
            (folder / "bytecode.cld").write_bytes(b"sample")
            after = scanner.database_stamp()
            self.assertNotEqual(before, after)
            self.assertEqual(scanner.missing_definitions(after), [])
