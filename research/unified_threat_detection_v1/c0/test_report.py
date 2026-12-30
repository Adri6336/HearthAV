"""Require the recorded denominator, independent mode markers and matching digests."""

import copy
import unittest

from report import EVIDENCE, check_meta, read, unpack, verify
from score import diagnostics


class EvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs, cls.result, cls.manifest, cls.metadata = unpack(EVIDENCE)

    def test_published_reconstruction(self):
        verify(EVIDENCE)
        summary = read(EVIDENCE / "summary.json")
        self.assertEqual(summary["stress"]["timed_samples"], 3600)
        self.assertEqual(summary["transfer"]["prefix_comparisons"], 264)
        self.assertEqual(summary["transfer"]["first_missing"], {"C": 5, "A": 3})
        self.assertEqual(summary["diagnostics"]["prefix_comparisons"], 41)

    def test_missing_or_unconfined_guest_fails(self):
        metadata = copy.deepcopy(self.metadata)
        metadata["guest-phase2-2"]["phase2"]["landlock_active"] = 0
        with self.assertRaisesRegex(ValueError, "Confinement"):
            check_meta(metadata, self.result, self.manifest)
        metadata.pop("guest-phase2-2")
        with self.assertRaisesRegex(ValueError, "two runs"):
            check_meta(metadata, self.result, self.manifest)

    def test_modified_timing_or_result_fails(self):
        metadata = copy.deepcopy(self.metadata)
        metadata["host-1"]["stress"]["96_simple"]["max"] = 0
        with self.assertRaisesRegex(ValueError, "Timing"):
            check_meta(metadata, self.result, self.manifest)
        with self.assertRaisesRegex(ValueError, "Result mismatch"):
            check_meta(self.metadata, dict(self.result, changed=True), self.manifest)

    def test_missing_receiver_or_control_fails(self):
        results = copy.deepcopy(self.result)
        results["rust"]["receiver"]["deception"] = None
        with self.assertRaisesRegex(ValueError, "Unexpected parser"):
            diagnostics(self.inputs, results)
        results["rust"]["frames"].pop("static")
        with self.assertRaisesRegex(ValueError, "Missing frame"):
            diagnostics(self.inputs, results)
