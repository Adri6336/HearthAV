# SPDX-License-Identifier: GPL-2.0-only
"""Reject incomplete, reordered or incorrectly linked timing records."""

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import runpy
from statistics import median
import unittest

HERE = Path(__file__).resolve().parent
MEASURE = runpy.run_path(str(HERE / "measure.py"))


class TimingEvidence(unittest.TestCase):
    def test_integration_keeps_all_blocks_and_the_registered_runner(self):
        raw = (HERE / "integration.json").read_bytes()
        candidate = MEASURE["INTEGRATION"]
        data = json.loads(raw)
        self.assertIn(data["runner_sha256"], (HERE / "INTEGRATION_PLAN.md").read_text())
        with redirect_stdout(io.StringIO()):
            results = MEASURE["verify"](data, candidate)
        self.assertEqual(list(results), [MEASURE["INTEGRATION_BASE"], candidate])
        self.assertEqual([len(blocks) for blocks in results.values()], [6, 6])
        with self.assertRaisesRegex(ValueError, "runner drift"):
            MEASURE["verify"](data, MEASURE["INVENTORY"])
        data["blocks"].pop()
        with self.assertRaisesRegex(ValueError, "wrong block count"):
            MEASURE["verify"](data, candidate)

    def test_inventory_pair_has_its_own_runner_and_frozen_endpoints(self):
        raw = (HERE / "inventory.json").read_bytes()
        second = json.loads((HERE / "timings.json").read_bytes())
        candidate = MEASURE["INVENTORY"]
        with redirect_stdout(io.StringIO()):
            medians = MEASURE["verify"](json.loads(raw), candidate)
        self.assertEqual(list(medians), [MEASURE["INVENTORY_BASE"], candidate])
        self.assertEqual([len(m) for m in medians.values()], [6, 6])
        with self.assertRaisesRegex(ValueError, "runner drift"):
            MEASURE["verify"](second, candidate)
        with self.assertRaisesRegex(ValueError, "runner drift"):
            MEASURE["verify"](json.loads(raw))
        for issue, change in (
            ("unexpected revision set", lambda d: d["runs"].update(second["runs"])),
            ("wrong process order", lambda d: d["blocks"][0].reverse()),
            ("invalid warm times", lambda d: d["blocks"][1][1]["warm_cpu_ns"].pop()),
        ):
            trial = json.loads(raw)
            change(trial)
            with self.subTest(issue=issue), self.assertRaisesRegex(ValueError, issue):
                MEASURE["verify"](trial, candidate)

    def test_initial_record_stays_visible(self):
        with redirect_stdout(io.StringIO()):
            medians = MEASURE["verify_initial"]()
        for name, hits in (("BEFORE", 0), ("INITIAL", 3)):
            values = medians[MEASURE[name]]
            self.assertEqual(sum(t <= MEASURE["BUDGET_NS"] for t in values), hits)
            self.assertGreater(median(values), MEASURE["BUDGET_NS"])

    def test_process_order_and_provenance(self):
        raw = (HERE / "timings.json").read_bytes()
        with redirect_stdout(io.StringIO()):
            MEASURE["verify"](json.loads(raw))
        for issue, change in (
            ("runner drift", lambda d: d.update(runner_sha256="a" * 64)),
            ("wrong graph", lambda d: d["runs"][MEASURE["AFTER"]].update(graph_sha256="0" * 64)),
            ("wrong block count", lambda d: d["blocks"].pop()),
            ("wrong process order", lambda d: d["blocks"][1].reverse()),
            ("invalid warm times", lambda d: d["blocks"][0][0]["warm_ns"].pop()),
            ("invalid warm times", lambda d: d["blocks"][0][0].update(warm_ns=[1, True, 2])),
            ("invalid warm times", lambda d: d["blocks"][0][1].update(warm_cpu_ns=[1, 2, 0])),
        ):
            trial = json.loads(raw)
            change(trial)
            with self.subTest(issue=issue), self.assertRaisesRegex(ValueError, issue):
                MEASURE["verify"](trial)


if __name__ == "__main__":
    unittest.main()
