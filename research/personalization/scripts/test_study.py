# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic unit cases for the paired analysis. These are never research observations."""
from io import StringIO
from math import log
import unittest

from study import FIELDS, PLANNED, analyze, paired, read_rows


def parsed(*lines):
    return read_rows(StringIO(",".join(FIELDS) + "\n" + "\n".join(lines)))


class Study(unittest.TestCase):
    def test_exact_orientation_and_penalty_for_constant_differences(self):
        bounds = paired([1] * 500, 6, .5)
        self.assertAlmostEqual(bounds["lower_bound"], 1 - 7 * 12 * log(80) / (3 * 499))
        self.assertTrue(bounds["met"])
        self.assertFalse(paired([1] * 3, 6, .5)["met"])
        self.assertFalse(paired([0] * 60, 1, -.05)["met"])

    def test_discordance_and_incomplete_pairs(self):
        result = analyze(parsed("0000TEST,classic,A,4,5,1,0", "0001TEST,chosen,B,2,6,0,1",
                                "0002TEST,classic,B,,,,"))
        self.assertEqual(result["incomplete"], 1)
        self.assertEqual(result["discordance_with_missing_penalty"],
                         {"correct_to_wrong": 2, "wrong_to_correct": 1})
        self.assertEqual(result["incomplete_by_first_condition"], {"classic": 1})
        self.assertEqual(result["complete_only"]["answer_pairs_classic_to_chosen"], {"1/0": 1, "0/1": 1})
        self.assertEqual(result["complete_only"]["rating_pairs_classic_to_chosen"], {"4/5": 1, "2/6": 1})
        self.assertEqual(result["complete_only"]["pairs"], 2)
        self.assertEqual(result["complete_only"]["appeal_change"], 2.5)
        self.assertEqual(result["complete_by_first_condition"]["chosen"]["accuracy_change"], 1)
        self.assertAlmostEqual(result["appeal_points"]["mean_change"], -1 / 3)
        self.assertAlmostEqual(result["critical_accuracy_fraction"]["mean_change"], -1 / 3)

    def test_both_gates_and_fixed_horizon(self):
        cases = [(s, c, 4, 5, 1, 1, False) for s in ("classic", "chosen") for c in ("A", "B")]
        full = cases * (PLANNED // len(cases))
        key = "numeric_gates_met_at_fixed_n"
        self.assertTrue(analyze(full)[key])
        self.assertFalse(analyze(full[:-1])[key])
        self.assertFalse(analyze([cases[0]] * PLANNED)[key])
        for a, b, x, y in ((1, 1, 1, 1), (4, 5, 1, 0)):
            self.assertFalse(analyze([(s, c, a, b, x, y, False) for s, c, *_ in full])[key])

    def test_reject_duplicates_and_bad_scores(self):
        row = "ZZZZ0123,chosen,B,3,6,0,1"
        for other in (row, "ABC,classic,B,2,4,1,0", "AAAAAAAA,chosen,A,1,8,1,0",
                      "BBBBBBBB,chosen,A,3,4,11,0", "CCCCCCCC,chosen,B,4,5,1,0,path"):
            with self.assertRaises(ValueError):
                parsed(row, other)


if __name__ == "__main__":
    unittest.main()
