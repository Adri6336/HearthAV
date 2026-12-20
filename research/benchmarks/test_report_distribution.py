#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Synthetic consistency checks for the I63 report, without VM dependencies."""
import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import report_distribution as report


def rows():
    for part in range(8):
        arms = ("original", "candidate")
        for arm in reversed(arms) if part % 2 else arms:
            common = dict(distro="mint", arm=arm, part=part)
            yield dict(common, kind="start", software=arm, selected=4, manifest=str(part),
                       visible=dict(regular=32, bytes=48))
            levels = ["limit", "review"] if arm == "original" else ["review"]
            rules = ["coverage.probe", "file.launcher"] if arm == "original" else ["file.launcher"]
            yield dict(common, kind="finding", subject=f"{part:02x}" + "1"*62, size=4,
                       digest_present=True, levels=levels, rules=rules)
            totals = dict(checked=3, files=4, bytes=6, clean=1, empty=2, inaccessible=1, review=1,
                          match=0, error=0, limit=int("limit" in levels), incomplete=int("limit" in levels))
            yield dict(common, kind="end", controls_passed=6, totals=totals, rules=dict.fromkeys(rules, 1),
                       info=dict(database=28217, signatures=3628218, landlock=4),
                       parent=dict(cpu_s=2, peak_kib=16), children=dict(cpu_s=4, peak_kib=1024),
                       scan_s=10, startup_s=1, total_s=12)


class Report(unittest.TestCase):
    def summary(self, data):
        return report.summarize(map(json.dumps, data), "mint")

    def test_disjoint_counts_and_rule_movement(self):
        result = self.summary(rows())
        before = result["builds"]["original"]
        self.assertEqual(before["totals"]["checked"], 24)
        self.assertEqual(before["inaccessible_empty"], 8)
        self.assertEqual(before["exclusive"], dict({"limit+review": 8}, nonempty_no_finding=8,
                                                   empty_no_finding=8, inaccessible=8))
        self.assertEqual(before["controls_passed"], 48)
        self.assertEqual(result["paired_changes"]["removed_rules"], {"coverage.probe": 8})
        self.assertEqual(result["paired_changes"]["levels"], {"limit+review to review": 8})
        self.assertNotIn("subject", json.dumps(result))

    def test_missing_duplicate_reordered_or_inconsistent(self):
        data = list(rows())
        for mutation in (lambda d: d.pop(), lambda d: d.insert(1, d[1]), lambda d: d.pop(2),
                         lambda d: d[0].update(arm="candidate"), lambda d: d[0].update(software="x"),
                         lambda d: d[0].update(manifest="x"), lambda d: d[1].update(subject="09"+"1"*62),
                         lambda d: d[1].update(size=13), lambda d: d[1].update(kind="aborted"),
                         lambda d: d[2].update(controls_passed=5), lambda d: d[2]["totals"].update(limit=0),
                         lambda d: d[2]["info"].update(database=28218), lambda d: d[2]["rules"].clear()):
            bad = copy.deepcopy(data)
            mutation(bad)
            with self.subTest(change=mutation.__code__.co_firstlineno), self.assertRaises(ValueError):
                self.summary(bad)


if __name__ == "__main__":
    unittest.main()
