#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the paired scanner timing harness without running either engine."""

from collections import Counter
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import timing


class TimingTests(unittest.TestCase):
    sides = {"A": ("old", "old-cli"), "B": ("new", "new-cli")}

    def run_pairs(self, change=None):
        sent = []

        def record(cmd, timeout):
            self.assertIn("--once", cmd)
            checkout, binary = cmd[-2:]
            self.assertEqual(binary, checkout + "-cli")
            sent.append(checkout)
            data = {"inputs": "sample", "outputs": "match", "ms": {"metric": len(sent)}}
            if len(sent) == 2 and change:
                data.update(change)
            return json.dumps(data)

        with (patch.object(timing, "identify", return_value={"revision": "test"}),
              patch("subprocess.check_output", side_effect=record)):
            result = timing.compare(self.sides)
        self.assertEqual(Counter(sent), {"old": 8, "new": 8})
        return result

    def test_order_and_medians(self):
        result = self.run_pairs()
        self.assertEqual(result["order"], "ABBABAABABBABAAB")
        self.assertEqual(result["observations_ms"]["metric"]["A"], [1, 4, 6, 7, 9, 12, 14, 15])
        self.assertEqual(result["median_ms"]["metric"], {"A": 8.0, "B": 9.0})

    def test_mismatched_inputs_outputs_or_measures(self):
        for field in ("inputs", "outputs", "ms"):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "difference"):
                self.run_pairs({field: {} if field == "ms" else "changed"})

    def test_change_during_replay(self):
        with (patch.object(timing, "identify", side_effect=["a", "b", "c", "b"]),
              patch("subprocess.check_output", return_value='{"ms": {"metric": 1}}'),
              self.assertRaisesRegex(ValueError, "changed during replay")):
            timing.compare(self.sides)


if __name__ == "__main__":
    unittest.main()
