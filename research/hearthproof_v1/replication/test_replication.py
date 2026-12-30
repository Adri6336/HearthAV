"""Independent arithmetic checks and fail-closed tests for the C0 H5a archive."""

import itertools
import math
import sys
import unittest
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import freeze
import oracle
import replay


class TestReplication(unittest.TestCase):
    def test_domain_and_reference(self):
        oracle.check_reference()
        self.assertEqual(list(oracle.inputs()), list(itertools.product((0, 2), repeat=8)))
        for row, floor, raw in oracle.references():
            self.assertEqual(floor >= 20, row.count(2) >= 5)
            self.assertEqual(raw >= 20, row.count(2) == 8)
        # Factor expectations directly under independence.
        for mean in (Fraction(1), Fraction(3, 2)):
            moment = (2 + 4 * mean + 24 * mean**2 + 70 * mean**8) / 100
            self.assertEqual(moment, 1 if mean == 1 else Fraction(237571, 12800))

    def test_source_and_archive(self):
        spec = freeze.verify()
        self.assertEqual(spec["fixture_sha256"], freeze.digest(freeze.canonical(freeze.fixture())))
        summary, columns = replay.archive()
        self.assertEqual(len(columns), 6)
        self.assertEqual({record["crossings"] for record in summary["columns"].values()}, {93})
        differences = [(a, b) for a, b in zip(columns["host_python"], columns["guest_python"])
                       if a != b]
        self.assertEqual(len(differences), 11)
        self.assertTrue(all(abs(a - b) == math.ulp(a) for a, b in differences))

    def test_invalid_measurements(self):
        _, columns = replay.archive()
        good = columns["host_python"]
        wrong = [float(raw) for _, _, raw in oracle.references()]
        for bad in (wrong, good[:-1], good + [1.0], list(reversed(good)),
                    *([v, *good[1:]] for v in [math.nan, math.inf, True, 1.0 + 2e-12])):
            with self.assertRaises(ValueError):
                replay.score(bad)

    def test_missing_probe_or_repeat(self):
        summary, _ = replay.archive()
        summary["guest"]["phase2"]["baseline"]["observed"]["Seccomp_filters"] = 0
        with self.assertRaises(RuntimeError):
            replay.environment(summary)
        with self.assertRaises(ValueError):
            replay.collect("guest", [{}])
        with self.assertRaises(ValueError):
            replay.collect("host", [{"pins": {}}, {"pins": {"baseline": None}}])


if __name__ == "__main__":
    unittest.main()
