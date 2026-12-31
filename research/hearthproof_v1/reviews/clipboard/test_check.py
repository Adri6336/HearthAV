# SPDX-License-Identifier: GPL-2.0-only
"""Guard the assigned controls, provenance, order and individual timing misses."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check


class ClipboardEvidence(unittest.TestCase):
    def record(self):
        return check.schema.read_bounded_json(check.RECEIPT)

    def test_every_miss_is_retained(self):
        data = self.record()
        samples = check.verify(data)
        self.assertEqual(sum(r["count"] for r in data["outputs"]["after"].values()), 21_132)
        for side in check.SIDES:
            for case, rows in samples[side].items():
                self.assertEqual(len(rows), 6)
                expected = 2 if (side, case) == ("before", "paths") else 0
                self.assertEqual(sum(r["wall_ns"] >= check.LIMIT_NS for r in rows), expected)

    def test_unusable_evidence(self):
        for issue, change in (
            ("different inputs", lambda d: d["provenance"]["revisions"].update(before=check.CORRECTION)),
            ("outputs differ", lambda d: d["outputs"]["after"]["runs"].update(segments="1" * 64)),
            ("missing run", lambda d: d["runs"].pop()),
            ("wrong process order", lambda d: d["runs"].reverse()),
            ("timed decision changed", lambda d: d["runs"][0].update(gate="0" * 64)),
            ("wrong H2b cases", lambda d: d["runs"][0]["samples"].reverse()),
            ("duplicate run", lambda d: d["runs"][1].update(samples=d["runs"][0]["samples"])),
            ("invalid time", lambda d: d["runs"][1]["samples"][0].update(cpu_ns=True)),
            ("invalid time", lambda d: d["runs"][1]["samples"][0].update(wall_ns=0)),
        ):
            data = self.record()
            change(data)
            with self.subTest(issue=issue), self.assertRaisesRegex(ValueError, issue):
                check.verify(data)

    def test_cross_revision_agreement_alone_does_not_pass(self):
        for group, field, message in (
            ("budgets", "gate", "historical reference"),
            ("AM-23", "input", "historical reference"),
            ("H2b", "input", "different H2b"),
            ("triples", "count", "wrong control count"),
        ):
            data = self.record()
            for side in check.SIDES:
                data["outputs"][side][group][field] = 0 if field == "count" else "0" * 64
            with self.subTest(group=group), self.assertRaisesRegex(ValueError, message):
                check.verify(data)


if __name__ == "__main__":
    unittest.main()
