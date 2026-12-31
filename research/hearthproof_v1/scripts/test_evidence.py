"""Negative controls for the offline evidence audit. No checked-in file is mutated."""

import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_evidence as evidence


class TamperTests(unittest.TestCase):
    def change(self, file, edit):
        original = evidence.read

        def altered(path):
            data = original(path)
            if path.name == file:
                edit(data)
            return data

        return patch.object(evidence, "read", side_effect=altered)

    def test_changed_reviews_stop_before_replay(self):
        original = evidence.schema._read_regular_bytes
        for filename in ("clipboard/check.py", "docs/integration.json", "gates/guests/receipt.json",
                         "packaging/guest/site.log.gz", "packaging/startup.json", "packaging/verify.py",
                         "packaging/host/worker.json", "packaging/policies/unavailable.log.gz", "activity/98822095.png"):
            def altered(path, limit):
                raw = original(path, limit)
                return raw + b" " if path == evidence.HP / "reviews" / filename else raw

            with (self.subTest(filename=filename),
                  patch.object(evidence.schema, "_read_regular_bytes", side_effect=altered),
                  self.assertRaisesRegex(ValueError, "changed review evidence")):
                evidence.review_archive()

    def test_review_pins_cover_the_integrated_product(self):
        folder = evidence.HP / "reviews"
        evidence.review_sources(folder)
        with (self.change("paired_results.json", lambda d: d.update(base="0" * 40)),
              self.assertRaisesRegex(ValueError, "different service or desktop baseline")):
            evidence.review_sources(folder)
        with (self.change("integration.json", lambda d: d["runs"].popitem()),
              self.assertRaisesRegex(ValueError, "different integrated documentation")):
            evidence.review_sources(folder)
        with (self.change("builds.json", lambda d: d["revisions"].reverse()),
              self.assertRaisesRegex(ValueError, "different package comparison")):
            evidence.review_sources(folder)

    def test_outage_does_not_count_as_a_rejection(self):
        with self.change("pa.json", lambda p: p["results"][0].update(verdict="inconclusive")):
            with self.assertRaises(ValueError):
                evidence.proof_cases()

    def test_duplicate_cases_do_not_inflate_a_denominator(self):
        with self.change("pa.json", lambda p: p["results"].append(copy.deepcopy(p["results"][0]))):
            with self.assertRaises(ValueError):
                evidence.proof_cases()

    def test_another_proof_cannot_substitute_for_the_reference(self):
        with self.change("pa.json", lambda p: p["reference"].update(export_sha256="0" * 64)):
            with self.assertRaises(ValueError):
                evidence.proof_cases()

    def test_guest_requires_both_repeats_and_identical_export(self):
        controls = evidence.proof_cases()
        for edit in (lambda p: p.update(boots=1),
                     lambda p: p["common_guest_result"]["outputs"]["reference"].update(sha256="0" * 64),
                     lambda p: p["common_guest_result"].update(interfaces=["lo", "eth0"])):
            with self.change("kvm.json", edit), self.assertRaises(ValueError):
                evidence.guest(controls)

    def test_cannot_relabel_audit_or_erase_latency(self):
        for edit in (lambda p: p.update(global_72_verdict="PASS"),
                     lambda p: p.update(tcb_loc=147462),
                     lambda p: p["nearest_rank_ms"].update({"99": 0}),
                     lambda p: p["wall_ns"].pop()):
            with self.change("after.json", edit), self.assertRaises(ValueError):
                evidence.audit_cost()


if __name__ == "__main__":
    unittest.main()
