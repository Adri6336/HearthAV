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
