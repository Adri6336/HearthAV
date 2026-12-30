"""Negative checks on copies of the actual solver records, independent of P-B scoring."""

import json
from pathlib import Path
import sys
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import judge
import run

HOST = run.HERE / "evidence" / "host"


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        jobs, cls.inventory, cls.cases = run.plan()
        cls.jobs = {j.id: j for j in jobs}
        with zipfile.ZipFile(HOST / "cbmc.zip") as z:
            cls.raw = {key: z.read(key + ".json") for key in ("literal", "PB-01")}

    def setUp(self):
        self.report = judge.read_json(self.raw["PB-01"])
        self.rows = judge.properties(self.report)
        self.failure = next(r for r in self.rows if r["status"] == "FAILURE")

    def check_grade(self, expected="INCONCLUSIVE", rc=10, errors=b""):
        verdict, trace = judge.grade(self.jobs["PB-01"], json.dumps(self.report), errors,
                                     rc, self.inventory, self.cases)
        self.assertEqual(verdict["status"], expected, verdict)
        self.assertEqual(bool(trace), expected == "PASS")

    def test_driver_and_denominators(self):
        meta = run.verify(HOST)
        summary = meta["summary"]
        self.assertEqual(summary["cbmc_gate"], "PASS")
        self.assertEqual(summary["passed_jobs"], 54)
        self.assertEqual(summary["detected_pairs"], 22)
        self.assertEqual(summary["attributed_arm_failures"], 37)
        self.assertEqual(summary["mutation_twin_checks_passed"], 44)
        self.assertEqual(sum(r["count"] for r in self.inventory.values()), 31838)

    def test_diagnostic_and_exit_handling(self):
        self.check_grade("PASS")
        for code in (None, 0, 1, 124):
            self.check_grade(rc=code)
        self.check_grade(errors=b"diagnostic")
        self.report.insert(-1, {"messageType": "WARNING"})
        self.check_grade()
        self.report[-2] = self.report[-1]
        self.check_grade()

    def test_incomplete_or_duplicate_properties(self):
        self.rows.append(self.rows[0])
        self.check_grade()
        self.rows.pop()
        self.rows.remove(next(row for row in self.rows if row["status"] == "SUCCESS"))
        self.check_grade()

    def test_trace_links_and_binary_values(self):
        steps = self.failure["trace"]
        original = steps[-1]["property"]
        steps[-1]["property"] = "unrelated"
        self.check_grade()
        steps[-1]["property"] = original
        event = next(s for s in steps if s["stepType"] == "output")
        event["values"][0]["binary"] = "0" * 32
        self.check_grade()
        event["values"][0]["data"] = "0"
        self.check_grade()
        steps.remove(event)
        self.check_grade()

    def test_wrong_failure_set_is_a_failure(self):
        next(r for r in self.rows if r["status"] == "SUCCESS")["status"] = "FAILURE"
        self.check_grade("FAIL")
        for row in self.rows:
            row["status"] = "SUCCESS"
        self.report[-1] = {"cProverStatus": "success"}
        self.check_grade("FAIL", rc=0)

    def test_unwinding_cannot_pass(self):
        report = judge.read_json(self.raw["literal"])
        rows = judge.properties(report)
        next(row for row in rows if ".unwind." in row["property"])["status"] = "FAILURE"
        report[-1] = {"cProverStatus": "failure"}
        verdict, trace = judge.grade(self.jobs["literal"], json.dumps(report), b"", 10,
                                     self.inventory, self.cases)
        self.assertEqual(verdict["status"], "INCONCLUSIVE")
        self.assertIn("loop exhaustion", verdict["reason"])
        self.assertIsNone(trace)

    def test_non_unique_and_non_finite_fields(self):
        for raw in ('{"a":1,"a":2}', '[NaN]', '[Infinity]'):
            with self.assertRaises(judge.Incomplete):
                judge.read_json(raw)

    def test_deadline_is_inclusive_and_applies_to_both_phases(self):
        meta = judge.read_json((HOST / "results.json").read_bytes())
        traces = judge.read_json((HOST / "traces.json").read_bytes())
        for seconds, grade in ((120, "PASS"), (120.000001, "FAIL")):
            result = run.overview(meta["jobs"], traces, seconds)
            self.assertEqual(result["cbmc_gate"], grade)


if __name__ == "__main__":
    unittest.main()
