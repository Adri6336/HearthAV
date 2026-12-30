"""Stress bounds and checks that prevent unsupported transfer claims."""

import copy
import csv
import io
import json
import sys
import unittest

from sources import MONITORING
sys.path.insert(0, str(MONITORING))
from inputs import make_inputs
from inventory import FIELDS, GAPS, matrix
from public import PLANES, label
from score import compare_prefixes, first_missing, project, query_rows
from stress import SIZES, batch, exercise, metrics


class FieldTests(unittest.TestCase):
    def setUp(self):
        self.data = make_inputs()
        self.none = {"frames": dict.fromkeys(PLANES)}
        self.table, self.counts = matrix(self.data, self.none)

    def test_matrix_and_unsupported_fields(self):
        self.assertEqual(len(self.table.splitlines()), 1 + (len(FIELDS) + len(GAPS)) * 8)
        self.assertEqual(self.counts["py_struct"], self.counts["rust_struct"])
        self.assertEqual(self.counts["converted"]["unverified"], 8)
        self.assertEqual(project(self.data["transfer"][0], self.table), {})

    def test_changed_serializer_requires_review(self):
        self.data["frames"]["intent"] = "{}"
        with self.assertRaisesRegex(ValueError, "serializer"):
            matrix(self.data, self.none)

    def test_changed_parser_requires_review(self):
        self.none["frames"]["static"] = {"plane": "static"}
        with self.assertRaisesRegex(ValueError, "receiver mapping"):
            matrix(self.data, self.none)

    def test_first_loss_and_controls(self):
        self.assertEqual(first_missing(dict(C=1, P=1, L=1, A=0), {}), "C")
        self.assertEqual(first_missing(dict(C=1, P=1, L=1, A=1), {}), "A")
        self.assertIsNone(first_missing(dict(C=1, P=1), {}))
        self.assertIsNone(first_missing(dict(C=0), dict(C=0)))
        trace = self.data["transfer"][0]
        self.assertEqual(len(query_rows(trace, self.table)), 12)
        # Private control only. An actual supported negative would be decisive.
        reader = csv.DictReader(io.StringIO(self.table.decode()))
        stream = io.StringIO()
        writer = csv.DictWriter(stream, fieldnames=reader.fieldnames)
        writer.writeheader()
        for row in reader:
            if row["field"] == "completed_change":
                row["py_struct"] = row["rust_struct"] = "exact"
            writer.writerow(row)
        test_matrix = stream.getvalue().encode()
        modified = [dict(obs, completed_change=0) for obs in trace]
        self.assertEqual(label(project(modified, test_matrix)), "negative")
        with self.assertRaises(ValueError):
            query_rows(modified, test_matrix)

    def test_missed_prefix_fails(self):
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            compare_prefixes([{}], [], [], False)
        state = [{"final": {"log_e": 1, "level": 0}}]
        changed = copy.deepcopy(state)
        changed[0]["final"]["level"] = 1
        with self.assertRaisesRegex(ValueError, "Different prefix"):
            compare_prefixes([{"independent_physical": True}], state, changed, False)


class StressTests(unittest.TestCase):
    def test_exact_sizes_and_pairs(self):
        for kib in SIZES:
            for index in range(3):
                raw, depth = batch(kib, index, False)
                twin, _ = batch(kib, index, True)
                self.assertNotEqual(raw, twin)
                self.assertEqual(len(raw), len(twin))
                self.assertEqual(len(raw), kib * 1024)
                self.assertEqual(depth, 5 if index == 2 else 0)
                self.assertGreater(len(json.loads(raw)), 600)
        levels, stats = exercise(*batch(96, 2, False))
        self.assertEqual(len(levels), stats["total_events"])

    def test_nearest_rank_and_budget(self):
        values = metrics([250_000_000, *range(1, 100)])
        self.assertEqual([values[k] for k in ("p50", "p95", "p99", "at_or_above_budget")],
                         [50, 95, 99, 1])
