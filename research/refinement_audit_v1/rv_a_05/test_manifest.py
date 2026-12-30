#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Require the requested Rust name to reach both offline review tools."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import manuals
import replay


class ManifestTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.file = Path(work.name) / "reference.1"
        self.body = b".TH REF 1\n.SH NAME\nreference\n"
        self.file.write_bytes(self.body)
        fixtures = [(self.file.name, self.body, False)]
        cases = patch.object(replay, "cases", return_value=fixtures)
        cases.start()
        self.addCleanup(cases.stop)

    def invoke(self, *, sample, full_path, corrupt=None):
        hint = str(self.file) if full_path else self.file.name

        def reply(cmd, *, input, text, timeout):
            self.assertEqual(json.loads(input), {"path": str(self.file), "hint": hint})
            row = dict(path=str(self.file), hint_name=hint, size_bytes=len(self.body),
                       bytes_scanned=len(self.body), elapsed_ms=0.1, incomplete=False,
                       coverage_gaps=[], detected=False, top_signal="")
            if corrupt:
                row.update(corrupt)
            return json.dumps(row) + "\n"

        with patch("subprocess.check_output", side_effect=reply) as cli:
            if sample:
                rows = manuals.rust(self.file, [self.file], full_path=full_path)
            else:
                rows = replay.replay(self.file, self.file.parent, full_path=full_path)
            cli.assert_called_once()
            self.assertEqual(len(rows), 1)

    def test_both_forms_and_both_tools(self):
        for sample in (True, False):
            for full_path in (True, False):
                with self.subTest(sample=sample, full_path=full_path):
                    self.invoke(sample=sample, full_path=full_path)

    def test_wrong_echo_or_partial_read_rejected(self):
        for sample in (True, False):
            for change in ({"hint_name": str(self.file)}, {"bytes_scanned": 0},
                           {"size_bytes": 0}, {"path": "unrelated"}):
                with self.subTest(sample=sample, change=change), self.assertRaises(ValueError):
                    self.invoke(sample=sample, full_path=False, corrupt=change)


if __name__ == "__main__":
    unittest.main()
