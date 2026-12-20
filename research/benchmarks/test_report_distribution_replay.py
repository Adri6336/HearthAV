#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Small valid and inconsistent examples for the integrated replay."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import report_distribution_replay as replay
from test_report_distribution import rows


def prepare():
    original = list(rows())
    new = [dict(row, arm="integrated") for row in original if row["arm"] == "candidate"]
    for row in new:
        if row["kind"] == "start":
            row["software"] = replay.MANIFEST
    return original, new


def evaluate(before, after):
    return replay.compare(list(map(json.dumps, before)), list(map(json.dumps, after)), "mint")


class Replay(unittest.TestCase):
    def test_all_identities(self):
        outcome = evaluate(*prepare())
        self.assertEqual(outcome["finding_changes"], {"same": 8})
        self.assertEqual(outcome["unexpected"], 0)
        self.assertEqual(outcome["integrated"]["controls_passed"], 48)

    def test_pairing_is_by_identity_and_includes_new_observations(self):
        old, new = prepare()
        new[1]["subject"] = "00" + "c"*62
        same_count = evaluate(old, new)
        self.assertEqual(same_count["unexpected"], 2)
        self.assertEqual(same_count["finding_changes"],
                         {"same": 7, "new": 1, "unanticipated_change": 1})

    def test_no_normalization_of_other_missing_rules_or_changed_verdict(self):
        before = ("limit+review", ("coverage.probe", "file.rule"), True, 9)
        after = ("review", ("file.rule",), True, 9)
        self.assertEqual(replay.classify(before, after), "probe_limit_removed_other_evidence_retained")
        self.assertEqual(replay.classify(before, None), "unanticipated_removal")
        self.assertEqual(replay.classify(before, ("match", *after[1:])), "unanticipated_change")
        self.assertEqual(replay.classify(before, ("review", ("new",), True, 9)), "unanticipated_change")
        self.assertEqual(replay.classify(before, ("review", ("file.rule",), False, 9)),
                         "identity_fields_changed")
        self.assertEqual(replay.classify(("limit", ("coverage.probe",), False, 9), None),
                         "only_probe_limit_removed")

    def test_failures_cannot_look_like_a_successful_pass(self):
        for index, key, value in ((0, "manifest", "changed"), (0, "software", "wrong"),
                                  (1, "part", 4), (2, "controls_passed", 4), (3, "arm", "original")):
            before, after = prepare()
            after[index][key] = value
            with self.assertRaises(ValueError):
                evaluate(before, after)
        before, after = prepare()
        with self.assertRaises(ValueError):
            evaluate(before, after[:-3])
        with self.assertRaises(ValueError):
            evaluate(before, after + after[-3:])


if __name__ == "__main__":
    unittest.main()
