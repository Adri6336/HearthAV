#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import rollout


def fixture():
    """Invented aggregates for arithmetic tests only."""
    doc = rollout.template()
    doc.update(opt_in_only=True, target="all", reviewed_cohorts=["internal", "1%", "5%", "25%"])
    doc["stops"] = dict.fromkeys(rollout.STOPS, 0)
    doc["evidence"] = dict.fromkeys(rollout.EVIDENCE, True)
    doc["minimum_cycles"] = dict.fromkeys(rollout.CYCLES, 100)
    doc["platform"].update(supported_combinations=2, tested_combinations=2, whole_system_cpu_basis_points=170)
    doc["pilot"].update(days=30, devices=400, households=350, device_days=10000, missing_device_days=0,
                        mistaken_automatic_containments=4, household_upper_95_per_million=999)
    doc["user_study"].update(participants=100, screen_reader_participants=10, unaided_both=95)
    return doc


class Rollout(unittest.TestCase):
    def test_exact_one_sided_bounds(self):
        # Gamma(count + 1, scale=1) 95th percentiles divided by ten.
        for count, upper in ((0, .299573227355399), (1, .474386451839058), (4, .915351902663757),
                             (5, 1.05130349087415), (10000, 1016.606013612707)):
            self.assertAlmostEqual(rollout.upper_95(count, 10000), upper, places=9)
        for count, exposure in ((1, 0), (True, 10), (0, False), (-1, 10), (1000001, 10)):
            with self.assertRaises(ValueError):
                rollout.upper_95(count, exposure)

    def test_thresholds(self):
        self.assertEqual(rollout.evaluate(fixture())["decision"], "review")
        for name, value, reason in (
            ("days", 29, "pilot_under_30_days"), ("device_days", 9999, "under_10000_device_days"),
            ("missing_device_days", 1, "missing_device_days"), ("households", 401, "inconsistent_exposure"),
            ("devices", 300, "inconsistent_exposure"), ("device_days", 0, "inconsistent_exposure"),
            ("mistaken_automatic_containments", 5, "independent_upper_limit"),
            ("household_upper_95_per_million", 1000, "household_upper_limit"),
            ("household_upper_95_per_million", 399, "household_upper_limit")):
            doc = fixture()
            doc["pilot"][name] = value
            result = rollout.evaluate(doc)
            self.assertEqual(result["decision"], "hold")
            self.assertIn(reason, result["reasons"])

    def test_stops_take_priority_over_invalid_or_missing_evidence(self):
        for stop in rollout.STOPS:
            for incomplete in ("pilot", "target", None):
                doc = fixture()
                doc["stops"][stop] = 1
                if incomplete:
                    del doc[incomplete]
                result = rollout.evaluate(doc)
                self.assertEqual(result["decision"], "halt")
                self.assertIn(stop, result["stops"])

    def test_no_unconsented_measures(self):
        for consent in (False, 1, "true", None):
            doc = fixture()
            doc["opt_in_only"] = consent
            self.assertEqual(rollout.evaluate(doc), {"decision": "hold", "reasons": ["opt_in_unconfirmed"]})

    def test_each_required_aggregate_is_checked(self):
        for group, fields in rollout.SECTIONS.items():
            for name in fields:
                doc = fixture()
                del doc[group][name]
                result = rollout.evaluate(doc)
                self.assertEqual(result["decision"], "hold")
                self.assertIn(group+"."+name, result["missing"])
                for bad in (1, "true") if group == "evidence" else (True, -1, "1", 1.0):
                    doc[group][name] = bad
                    self.assertEqual(rollout.evaluate(doc)["decision"], "hold")

    def test_validation_and_human_outcomes(self):
        for group, name, value in ([("minimum_cycles", name, 99) for name in rollout.CYCLES]
                                   + [("evidence", name, False) for name in rollout.EVIDENCE]
                                   + [("platform", "whole_system_cpu_basis_points", 171),
                                      ("platform", "tested_combinations", 1),
                                      ("user_study", "screen_reader_participants", 0),
                                      ("user_study", "unaided_both", 94),
                                      ("user_study", "unaided_both", 101)]):
            doc = fixture()
            doc[group][name] = value
            self.assertEqual(rollout.evaluate(doc)["decision"], "hold")

    def test_no_skipped_cohorts(self):
        for index, target in enumerate(rollout.COHORTS[1:], 1):
            doc = fixture()
            doc["target"] = target
            if target != "all":
                doc["pilot"].update(days=1, device_days=400, household_upper_95_per_million=None)
            doc["reviewed_cohorts"] = list(rollout.COHORTS[:index])
            self.assertEqual(rollout.evaluate(doc)["decision"], "review")
            doc["reviewed_cohorts"].pop(0)
            self.assertEqual(rollout.evaluate(doc)["decision"], "hold")

    def test_bounded_private_input_and_exit_status(self):
        def run(raw, status):
            result = subprocess.run([sys.executable, "-IBS", rollout.__file__], input=raw,
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, status)
            self.assertNotIn(b"private", result.stdout+result.stderr)
            return json.loads(result.stdout)

        doc = fixture()
        run(json.dumps(doc).encode(), 0)
        doc["pilot"]["private"] = "private"
        run(json.dumps(doc).encode(), 2)
        for invalid in [b"", b'{"opt_in_only":true,"opt_in_only":false}', b"{"*10000,
                        b" "*(rollout.MAX_BYTES+1), b"\xff"]:
            self.assertEqual(run(invalid, 2)["reasons"], ["invalid_aggregate_input"])
        doc = fixture()
        doc["stops"]["lost_recovery_routes"] = 1
        self.assertEqual(run(json.dumps(doc).encode(), 3)["decision"], "halt")


if __name__ == "__main__":
    unittest.main()
