"""Positive and negative controls for the joint historical archive, with no live replay."""

from copy import deepcopy
import gzip
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare
import grading
import snapshots

BASE = "68b4324a9787d6a86e5c2236fe0a1b555c6af09a"
H5A = "e9a1c8d0cb37de149923bb52f75cc49fc747bfbe"


class ComparisonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = compare.ARCHIVE / compare.name(BASE, H5A)
        cls.raw = (cls.folder / compare.RAW).read_bytes()
        cls.data = compare.unpack(cls.raw)

    def test_unchanged_product_still_records_the_known_scanner_failure(self):
        r = compare.verify(self.folder, BASE, H5A)
        self.assertEqual(r["rv_a_05"], {"before": "FAIL", "after": "FAIL"})
        self.assertIn("RV-A-05", r["review"])
        self.assertEqual(len(r["S0"]["metrics"]), 7)
        self.assertEqual(len(r["S1"]["metrics"]), 31)
        self.assertEqual(len(r["S1"]["unmeasured"]), 41)
        self.assertEqual(r["S1"]["runs_per_side"], 6)
        self.assertEqual(r["S1"]["metrics"]["AM-38"]["after"]["misses"], list(range(1, 7)))
        summary = compare.describe(r)
        for text in ("review flags [RV-A-05]", "measured 31/72", "AM-23 (6/6)", "AM-38 (6/6)",
                     "6 EPISTEMICALLY_INCONCLUSIVE"):
            self.assertIn(text, summary)
        self.assertFalse(any(v["changed_pairs"] for k, v in r["S1"]["metrics"].items()
                             if k not in grading.TIMINGS))

    def test_missing_reordered_duplicated_or_misattributed_samples(self):
        for change in (lambda d: d["observations"].pop(),
                       lambda d: d["observations"].reverse(),
                       lambda d: d["observations"][2].update(commit=H5A),
                       lambda d: d["observations"][2].update(bundle=d["observations"][5]["bundle"]),
                       lambda d: d["metadata"]["sources"]["after"].update(commit=BASE),
                       lambda d: d["metadata"]["instruments"].pop(snapshots.GUARD),
                       lambda d: d["metadata"]["method"].update(tail_samples=301),
                       lambda d: d["metadata"]["native_sha256"].pop("libhi_core.so"),
                       lambda d: d["rv_a_05"].update(before="ERROR")):
            data = deepcopy(self.data)
            change(data)
            with self.subTest(change=change), self.assertRaises(ValueError):
                grading.summarize(data, BASE, H5A)

    def test_missing_metrics_fake_coverage_selective_run_and_fake_verdict(self):
        for change in (lambda b: b["metrics"].pop(), lambda b: b.update(measured_count=72),
                       lambda b: b.update(routing={}), lambda b: b.update(tier="S0"),
                       lambda b: b["selected_domains"].pop(),
                       lambda b: b.update(global_72_verdict="VERIFIED"),
                       lambda b: b["metrics"][22]["details"].update(max_ms=0),
                       lambda b: b["metrics"][22].update(value=float("nan")),
                       lambda b: b["metrics"][22].update(sample_size=True),
                       lambda b: b["metrics"][12].update(sample_size=900)):
            row = deepcopy(self.data["observations"][2])
            change(row["bundle"])
            with self.subTest(change=change), self.assertRaises(ValueError):
                grading.validate_run(row, "S1", grading.schema.load_catalog())

    def test_a_single_failed_run_survives_a_passing_median(self):
        def trial(value):
            return (None, {"AM-23": {"value": value, "target_pass": value <= 100,
                                     "veto_pass": value <= 250, "sample_size": 5}})
        sides = {"before": [trial(100)] * 6, "after": [trial(90)] * 4 + [trial(250), trial(251)]}
        result = grading.metric_pair(sides, "AM-23")
        self.assertEqual(result["median_paired_delta"], -10)
        self.assertEqual(result["after"]["misses"], [5, 6])
        self.assertEqual(result["after"]["vetoes"], [6])

    def test_controls_must_run_to_completion(self):
        for status, stderr in ((0, b"OK"), (1, b"ImportError"), (2, b"FAILED (failures=1)"),
                               (0, b"Ran 1 test in 0.1s\nOK (skipped=1)")):
            with patch.object(snapshots, "invoke", return_value=subprocess.CompletedProcess(
                    [], status, b"", stderr)), self.assertRaises(ValueError):
                snapshots.scanner(Path("."))

    def test_no_short_revisions_options_reverse_or_same_snapshot(self):
        for argument in ("HEAD", "b68164fa", "--help", "../a", BASE + "\n"):
            with self.assertRaises(ValueError):
                snapshots.pin(argument)
        with self.assertRaises(ValueError):
            snapshots.identify(BASE, BASE)
        with self.assertRaises(subprocess.CalledProcessError):
            snapshots.identify(H5A, BASE)

    def test_bounded_decompression_and_duplicate_keys(self):
        for payload in (b"x" * (compare.MAX_BYTES + 1), b'{"n":1,"n":1}', b'[NaN]'):
            with self.assertRaises(ValueError):
                compare.unpack(gzip.compress(payload))

    def test_rewriting_both_the_recording_and_report_cannot_change_a_published_outcome(self):
        data = deepcopy(self.data)
        data["rv_a_05"]["after"] = "PASS"
        with tempfile.TemporaryDirectory() as tmp:
            replacement = Path(tmp) / self.folder.relative_to(compare.ROOT)
            local = compare.save(replacement.parent, data, BASE, H5A)
            self.assertEqual(local["rv_a_05"]["after"], "PASS")
            # The replacement is internally consistent. Compare it to the first Git publication.
            with patch.object(compare, "ROOT", Path(tmp)), self.assertRaisesRegex(
                    ValueError, "changed registered comparison"):
                compare.verify(replacement, BASE, H5A, registered=True)

    def test_reject_partial_tampered_linked_or_overwritten_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / self.folder.name
            dest.mkdir()
            raw = dest / compare.RAW
            raw.write_bytes(self.raw)
            with self.assertRaises(ValueError):
                compare.verify(dest, BASE, H5A)
            report = dest / compare.REPORT
            report.write_bytes((self.folder / compare.REPORT).read_bytes() + b" ")
            with self.assertRaisesRegex(ValueError, "checksum"):
                compare.verify(dest, BASE, H5A)
            with self.assertRaises(FileExistsError):
                compare.save(Path(tmp), self.data, BASE, H5A)
            report.rename(dest.parent / "extra")
            report.symlink_to(self.folder / compare.REPORT)
            with self.assertRaises(OSError):
                compare.verify(dest, BASE, H5A)


if __name__ == "__main__":
    unittest.main()
