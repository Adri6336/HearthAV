"""Protect the historical static comparison from silent instrument or coverage changes."""

from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import static_reference as reference


class StaticReferenceTests(unittest.TestCase):
    def test_saved_reference_and_followup_use_the_same_historical_instrument(self):
        report = reference.replay("4932b1f8e9ffad7cda45b9d2334113c9a024d61e")
        self.assertNotEqual(report["before"]["inputs"], report["after"]["inputs"])
        self.assertEqual(report["changed_metrics"], {})
        for side in ("before", "after"):
            self.assertEqual(report[side]["positive_sample_size"],
                             ["AM-41", "AM-61", "AM-63", "AM-64", "AM-70"])
            self.assertEqual(report[side]["verdict"], "EPISTEMICALLY_INCONCLUSIVE")
        self.assertIn("changed rows [none]", reference.summary(report))

    def test_changed_saved_report_is_rejected_before_any_execution(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(reference, "ROOT", Path(tmp)):
            path = Path(tmp) / reference.REFERENCE
            path.parent.mkdir(parents=True)
            path.write_bytes(b"{}")
            with patch.object(reference, "invoke") as runner, self.assertRaisesRegex(ValueError, "changed original"):
                reference.replay()
            runner.assert_not_called()
            self.assertEqual(path.read_bytes(), b"{}")

    def test_original_checks_all_digests_and_comparison_shows_changed_denominators(self):
        saved = json.loads((reference.ROOT / reference.REFERENCE).read_bytes())
        candidate = deepcopy(saved)
        candidate["generated_at_utc"] = "2030-01-01T00:00:00Z"
        reference.confirm(saved, candidate)
        row = next(r for r in candidate["metrics"] if r["id"] == "AM-41")
        row["reproducibility_hash"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "did not reproduce"):
            reference.confirm(saved, candidate)
        row["sample_size"] -= 1
        report = reference.compare(saved, candidate, "test")
        self.assertEqual(list(report["changed_metrics"]), ["AM-41"])
        self.assertEqual(report["changed_metrics"]["AM-41"]["after"]["sample_size"], 478)
        candidate["metrics"].pop()
        with self.assertRaisesRegex(ValueError, "changed static catalogue"):
            reference.compare(saved, candidate, "test")


if __name__ == "__main__":
    unittest.main()
