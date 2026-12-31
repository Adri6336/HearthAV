"""Keep publication, card histories and shared comparison evidence aligned."""

from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paired_baselines as history
import snapshots
import study_tracker as tracker


class BaselineTests(unittest.TestCase):
    def setUp(self):
        self.hp, self.ut = [tracker.load(p, check_notebook=True) for p in tracker.PROGRAMS.values()]

    def test_three_pairs_cover_five_decisions(self):
        lines = history.verify([self.hp, self.ut])
        self.assertEqual(len(lines), 3)
        self.assertTrue(any(row.startswith("H2, H8, H9 ") and "FAIL -> PASS" in row for row in lines))
        for card, endpoint in (("H1", "683e7873"), ("H5a", "e9a1c8d0")):
            self.assertTrue(any(row.startswith(card + " ") and endpoint in row for row in lines))

    def test_integration_preserves_target_change_separately_from_scalar(self):
        products = dict(history.product_reports())
        self.assertEqual(list(products), ["Clipboard", "Quote runs", "Integration", "Optional build"])
        for title in ("Clipboard", "Quote runs"):
            self.assertEqual(products[title]["review"], ["S1 AM-23 lost target"])
        self.assertEqual(list(history.target_losses(products.items())), [
            "Clipboard missed AM-23 where the baseline passed (blocks 3, 6).",
            "Quote runs missed AM-23 where the baseline passed (block 5).",
        ])
        self.assertIn("6/6 → 6/6", history.hardening_summary(products["Clipboard"]))
        report = products["Integration"]
        self.assertEqual(report["review"], [])
        self.assertEqual(len(report["S1"]["metrics"]), 31)
        self.assertFalse(any(m["after"]["misses"] for m in report["S1"]["metrics"].values()))
        self.assertEqual(report["rv_a_05"], {"before": "PASS", "after": "PASS"})
        for tier in ("S0", "S1"):
            audit = report[tier]
            row = audit["metrics"]["AM-38"]
            self.assertEqual(row["before"]["misses"], list(range(1, audit["runs_per_side"] + 1)))
            self.assertEqual(row["after"]["misses"], [])
            for side in ("before", "after"):
                self.assertEqual(row[side]["range"], [1.0, 1.0])
                self.assertEqual(row[side]["vetoes"], [])
        self.assertIn("0/6 → 6/6", history.hardening_summary(report))
        followup = products["Optional build"]
        self.assertEqual(followup["review"], [])
        self.assertEqual(followup["rv_a_05"], report["rv_a_05"])
        self.assertIn("6/6 → 6/6", history.hardening_summary(followup))
        for tier in ("S0", "S1"):
            self.assertEqual(followup[tier]["metrics"].keys(), report[tier]["metrics"].keys())
            for metric in followup[tier]["metrics"].values():
                for side in ("before", "after"):
                    self.assertEqual(metric[side]["misses"], [])
                    self.assertEqual(metric[side]["vetoes"], [])
        with tempfile.TemporaryDirectory() as tmp, patch.object(history.compare, "ARCHIVE", Path(tmp)):
            with self.assertRaises((OSError, ValueError)):
                history.product_reports()

    def test_integrated_am38_counts_in_every_observation(self):
        for title, before, after in history.PRODUCT_PAIRS:
            if title in {"Integration", "Optional build"}:
                with self.subTest(comparison=title):
                    self.check_am38_counts(before, after, title == "Optional build")

    def check_am38_counts(self, before, after, already_strict):
        archive = history.compare.ARCHIVE / history.compare.name(before, after)
        raw = history.compare.unpack((archive / history.compare.RAW).read_bytes())
        observations = raw["observations"]
        self.assertEqual(len(observations), 14)
        for side in ("before", "after"):
            subset = [o for o in observations if o["side"] == side]
            self.assertEqual(len(subset), 7)
            for row in subset:
                metric, = [m for m in row["bundle"]["metrics"] if m["id"] == "AM-38"]
                improved = already_strict or side == "after"
                self.assertIs(metric["target_pass"], improved)
                self.assertEqual(metric["value"], 1.0)
                self.assertEqual(metric["details"], {
                    "apparmor_profiles": 2, "cap_holding_services": 12, "cap_nnp_yes": 12,
                    "cap_protect_system_strict": 12 if improved else 10,
                    "non_aligned_cap_units": [], "polkit_actions": 4, "service_nnp_yes": 21,
                    "service_protect_system_strict": 19 if improved else 17,
                    "service_units": 22, "total_units": 27,
                })

    def test_followup_is_bound_to_both_comparisons_and_original_stage_timings(self):
        base = self.hp[0]["git"]["baseline"]
        immediate, cumulative, control, profiles = history.verify_parser_followup(base)
        self.assertIn("PASS -> PASS", immediate)
        self.assertIn("FAIL -> PASS", cumulative)
        self.assertIn("Test only", control)
        self.assertIn("PASS -> PASS", control)
        self.assertIn("5000 parser controls and 12 stage pairs", profiles)
        with tempfile.TemporaryDirectory() as tmp, patch.object(history.compare, "ARCHIVE", Path(tmp)):
            with self.assertRaises(FileNotFoundError):
                history.verify_parser_followup(base)
        raw = (history.HERE / "parser_profile.json").read_bytes()
        with patch.object(history.schema, "_read_regular_bytes", return_value=raw + b" "):
            with self.assertRaisesRegex(ValueError, "changed parser profile"):
                history.verify_parser_followup(base)

    def test_relabeling_a_decision_or_phase_cannot_reuse_an_archive(self):
        for original in (self.hp, self.ut):
            for change in (lambda d: d[1]["hypotheses"][0].update(commit_sha=d[0]["git"]["baseline"]),
                           lambda d: d[1]["hypotheses"][0].update(status="PROPOSED"),
                           lambda d: d[0]["git"].update(c1_base=d[0]["git"]["baseline"]),
                           lambda d: d[1]["hypotheses"].pop(0)):
                data = deepcopy(original)
                change(data)
                with self.subTest(change=change), self.assertRaises(ValueError):
                    history.verify([data])

    def test_rejected_and_accepted_c2_cards_require_a_prior_phase_lock(self):
        for original in (self.hp, self.ut):
            for verdict in ("ACCEPTED", "REJECTED"):
                data = deepcopy(original)
                card = next(r for r in data[1]["hypotheses"] if r["cycle"] == "C2")
                candidate = data[0]["git"]["c1_evidence_commit"]
                card.update(status=verdict, commit_sha=candidate)
                with self.assertRaises(ValueError):
                    history.pairs(data)
                base = data[0]["git"]["c2_base"] = data[0]["git"]["baseline"]
                self.assertIn(card["id"], history.pairs(data)[base, candidate])
                with self.assertRaisesRegex(ValueError, "before evidence"):
                    history.check_registration(data)

    def test_registration_must_precede_product_changes_and_survive_the_evidence_commit(self):
        """Exercise Git history, including a registration first published too late."""
        with (tempfile.TemporaryDirectory() as tmp, patch.object(snapshots, "ROOT", Path(tmp)),
              patch.dict(os.environ, {"HOME": tmp, "PATH": os.environ["PATH"],
                                      "GIT_CONFIG_NOSYSTEM": "1"}, clear=True)):
            def git(*args):
                return subprocess.check_output(
                    ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                     "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgSign=false", *args],
                    cwd=tmp, timeout=10)

            def commit():
                git("add", "--", "HearthAV", "STATE.json")
                git("commit", "-qm", "fixture")
                return git("rev-parse", "HEAD").decode().strip()

            git("init", "-q", "--template=", "--object-format=sha1")
            product = Path(tmp, "HearthAV")
            product.mkdir()
            source = product / "module"
            source.write_text("before")
            record = Path(tmp, "STATE.json")
            record.write_text('{"git":{}}')
            base = commit()
            state = {"git": {"c2_base": base}}
            record.write_text(json.dumps(state))
            registration = commit()
            source.write_text("candidate")
            evidence = commit()
            history.check_phase(state, {"cycle": "C2", "commit_sha": evidence}, record.name)
            record.write_text(json.dumps({"git": {"c2_base": registration, "c3_base": base}}))
            swapped = commit()
            with self.assertRaisesRegex(ValueError, "changed phase baseline"):
                history.check_phase(state, {"cycle": "C2", "commit_sha": swapped}, record.name)
            source.write_text("later candidate")
            late = commit()
            with self.assertRaisesRegex(ValueError, "late phase baseline"):
                history.check_phase({"git": {"c3_base": base}},
                                    {"cycle": "C3", "commit_sha": late}, record.name)

    def test_missing_evidence_stops_publication_before_any_state_write(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(history.compare, "ARCHIVE", Path(tmp)):
            for data in (self.hp, self.ut):
                with self.assertRaises(FileNotFoundError) as missing:
                    tracker.publish(Path(tmp), data)
                expected = history.compare.name(*next(iter(history.pairs(data))))
                self.assertEqual(Path(missing.exception.filename), Path(tmp) / expected)
            self.assertFalse(list(Path(tmp).iterdir()))


if __name__ == "__main__":
    unittest.main()
