"""Negative controls for C1 denominators, replay budgets and claims in the two notebooks."""

from copy import deepcopy
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import study_tracker
import verify_c1 as checks


class ScopeTests(unittest.TestCase):
    def invalid(self, validator, original, *edits):
        validator(original)
        for edit in edits:
            row = deepcopy(original)
            edit(row)
            with self.subTest(edit=edit), self.assertRaises(ValueError):
                validator(row)

    def test_scanner_repeat_uses_measured_source_and_rejects_staged_edits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            staged = checks.stage_scanner_repeat(root)
            path = "HearthAV/src/hearthshell/hearthshell_parser.py"
            parser = root / path
            self.assertEqual(parser.read_bytes(), checks.git("show", f"{checks.INTEGRATED}:{path}"))
            checks.timings(checks.scanner_repeat(root, staged))
            parser.write_bytes(parser.read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "Source drift at .*hearthshell_parser.py"):
                checks.scanner_repeat(root, staged)

    def test_missing_function_and_unpaired_mutation(self):
        score = checks.read(checks.H2 / "evidence/host/results.json")["summary"]
        self.invalid(checks.solver_summary, score,
                     lambda row: row["targets"].pop("home_prefix_match"),
                     lambda row: row["targets"].update(classify_access=False),
                     lambda row: row.update(detected_pairs=21),
                     lambda row: row.update(mutation_twin_checks_passed=43),
                     lambda row: row.update(wall_limit_seconds=121))

    def test_reports_are_five_distinct_attempts_with_fixed_limits(self):
        runs = (checks.read(checks.H2 / "evidence/replays.json")["reports"]
                + checks.read(checks.H2 / "review/replay.json")["reports"])
        self.invalid(checks.repetitions, runs,
                     lambda data: data.pop(),
                     lambda data: data[2].update(data[1]),
                     lambda data: data[0].update(wall_seconds=120.000001),
                     lambda data: data[3].update(cpu_affinity=[1, 2, 3, 4, 5]),
                     lambda data: data[3].update(cpu_affinity=[1, 2, 3, 4, 4]),
                     lambda data: data[3].update(proof_seconds=data[3]["wall_seconds"]),
                     lambda data: data[4].update(mutation_seconds=0),
                     lambda data: data[4].update(semantic_sha256="0" * 64))

    def test_public_positive_control_and_observer_counts_are_mandatory(self):
        scores = checks.read(checks.C1 / "review/results/public.json")
        self.invalid(checks.public_score, scores,
                     lambda row: row["denominators"].pop("unsupported"),
                     lambda row: row["exact"].update(graph=1023),
                     lambda row: row["ordered_and_included"].update(hidden=2162),
                     lambda row: row["defects_by_plane_and_kind"].popitem())

    def test_excluded_warmups_and_ambiguous_cases(self):
        output = checks.read(checks.C1 / "postfix/summary.json")
        self.invalid(checks.timings, output,
                     lambda row: row.update(measured=7920),
                     lambda row: row.update(at_or_above_limit=1),
                     lambda row: row["outputs"].update(h9_null=0),
                     lambda row: row["outputs"]["h8_statuses_with_boundary"].update(unknown=0),
                     lambda row: row["outputs"]["static"].update(source_forms=885))

    def test_no_graduation_or_new_claims_from_repeats(self):
        for home in (checks.HP, checks.UT):
            data = study_tracker.load(home, check_notebook=True)
            def check(snapshot):
                checks.cards(home, snapshot)
            target = 1 if home == checks.HP else 0
            def card(snapshot):
                return snapshot[1]["hypotheses"][target]
            self.invalid(check, data,
                         lambda row: card(row).update(production_eligible=True),
                         lambda row: card(row).update(verification_tier="V3"),
                         lambda row: card(row).update(commit_sha=checks.PREVIOUS),
                         lambda row: card(row).update(acceptance_criteria="changed"),
                         lambda row: row[1]["hypotheses"][-1].update(status="ACCEPTED"),
                         lambda row: row[2]["cycles"][0].update(boots=0),
                         lambda row: row[2]["cycles"][-1].update(boots=4_000))
        self.invalid(lambda row: checks.cards(checks.UT, row), study_tracker.load(checks.UT),
                     lambda row: row[1]["hypotheses"][1].update(unseen_generalization="PASS"))

    def test_decision_and_trial_text_are_bound_to_the_published_records(self):
        for home, target in ((checks.HP, 1), (checks.UT, 0), (checks.UT, 1)):
            data = study_tracker.load(home, check_notebook=True)

            def card(snapshot):
                return snapshot[1]["hypotheses"][target]

            self.invalid(lambda row: checks.cards(home, row), data,
                         lambda row: card(row).update(conclusion="all deployments covered"),
                         lambda row: card(row).update(vm_evidence=[]),
                         lambda row: card(row).update(peer_review="ACCEPT without limitations"),
                         lambda row: row[2]["cycles"][-1].update(summary="unbounded"),
                         lambda row: row[0].update(scope="production approved"),
                         lambda row: row[3][-1].update(message="unseen examples verified"))


if __name__ == "__main__":
    unittest.main()
