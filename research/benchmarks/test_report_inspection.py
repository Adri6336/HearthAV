#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Positive and deliberately inconsistent aggregate inspection records."""
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import report_inspection as report

BUILDS = {"A": "original", "B": "candidate"}
WORKER = "shared"


def trials(study="confirmation"):
    lines = []
    for part, plan in report.STUDIES[study]:
        for arm in plan:
            build = BUILDS[arm]
            lines.append(f"TEST choice {part} {build}")
            common = dict(build=build, part=part, panel=str(part), bytes=2048, engine_sha256=WORKER)
            lines.extend(json.dumps(item) for item in (
                dict(kind="begin", **common, engine=dict(database=123)),
                dict(kind="pass", **common, mode="forward", files=1200, decisions="same",
                     totals={"clear": 1200}, wall_s=20, python_s=10 if arm == "A" else 9,
                     worker_s=10, worker=dict(VmHWM=500), process_peak_kib=100),
                dict(kind="end", **common, controls_passed=6, passes=1)))
    return report.parse("\n".join(lines))


def accept(rows, study="confirmation"):
    return all(panel["passes"] for panel in report.summary(rows, study, BUILDS, WORKER))


class Panels(unittest.TestCase):
    def test_cpu_or_wall_goal_and_both_panels(self):
        rows = trials()
        self.assertTrue(accept(rows))
        for i in (1, 2):
            rows[i]["pass"]["python_s"] = 9.1
        self.assertFalse(accept(rows))
        for i in (1, 2):
            rows[i]["pass"]["wall_s"] = 19
        self.assertTrue(accept(rows))

    def test_memory_and_other_cost_regressions(self):
        for cost in ("wall_s", "process_peak_kib", "worker"):
            rows = trials()
            for i in (1, 2):
                if cost == "worker":
                    rows[i]["pass"]["worker"]["VmHWM"] *= 1.06
                else:
                    rows[i]["pass"][cost] *= 1.06
            self.assertFalse(accept(rows))

    def test_incomplete_trials_and_changed_evidence_fail(self):
        for index, phase, key, value in (
            (0, "pass", "files", 1199), (6, "pass", "mode", "text"),
            (1, "end", "passes", 2), (1, "end", "controls_passed", 5),
            (2, "begin", "engine", {}), (0, "end", "panel", "other"),
            (4, "begin", "engine_sha256", "other"), (3, "pass", "build", "other"),
            (4, "pass", "decisions", "changed"), (5, "pass", "totals", {}),
        ):
            rows = trials()
            rows[index][phase][key] = value
            with self.assertRaises(ValueError):
                accept(rows)
        with self.assertRaises(ValueError):
            accept(trials()[:-1])

    def test_needs_three_winning_pairs_on_each_repeat(self):
        rows = trials("replication")
        self.assertTrue(accept(rows, "replication"))
        # Two large savings and two ties still satisfy a median-only test.
        for i in (1, 2):
            rows[i]["pass"]["python_s"] = 7
        for i in (4, 7):
            rows[i]["pass"]["python_s"] = 10
        self.assertFalse(accept(rows, "replication"))


if __name__ == "__main__":
    unittest.main()
