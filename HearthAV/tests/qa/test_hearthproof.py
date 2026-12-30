# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic H1 gate tests. No Lean install, network or kernel features required."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("hearthproof", ROOT / "tools/hearthproof.py")
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)
LOCK = json.loads((gate.POLICY / "h1.json").read_text())
CONFIG = json.loads((gate.DEFAULT_ROOT / gate.CONFIG).read_text())


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name) / "proofs"
        shutil.copytree(gate.DEFAULT_ROOT, self.root)
        self.solution = self.root / gate.SOLUTION

    def take(self):
        return gate.snapshot(self.root, LOCK["package"])

    def test_reviewer_inputs_and_targets(self):
        self.assertEqual(gate.digest((gate.POLICY / "h1.json").read_bytes()), gate.LOCK_SHA256)
        self.assertEqual(gate.digest((gate.POLICY / "Policy.lean").read_bytes()), LOCK["policy_sha256"])
        self.assertEqual(len(self.take()), 6)
        self.assertEqual(set(CONFIG["permitted_axioms"]), {"Classical.choice", "Quot.sound", "propext"})
        self.assertEqual(len(CONFIG["theorem_names"]), 2)
        self.assertEqual(LOCK["challenge_commit"], "8ca5bca84dff69fcbda90e881576fd3b3b7d827f")

    def test_each_trusted_input_is_bound_byte_for_byte(self):
        for path in LOCK["package"]:
            f = self.root / path
            old = f.read_bytes()
            with self.subTest(path=path):
                f.write_bytes(old + b" ")
                with self.assertRaises(gate.Rejected):
                    self.take()
                f.write_bytes(old)

    def test_file_change_after_snapshot_is_ineffective(self):
        original = self.solution.read_bytes()
        files = self.take()
        self.solution.write_bytes(b"changed")
        self.assertEqual(files[gate.SOLUTION], original)

    def test_missing_empty_and_extra_inputs(self):
        self.solution.unlink()
        with self.assertRaises(gate.Rejected):
            self.take()
        self.solution.write_text("")
        (self.root / ".lake").mkdir()
        with self.assertRaises(gate.Rejected):
            self.take()

    def test_linked_input_is_not_read(self):
        old = self.solution.rename(self.root.parent / "other")
        self.solution.symlink_to(old)
        with self.assertRaises(gate.Rejected):
            self.take()
        self.solution.unlink()
        os.link(old, self.solution)
        with self.assertRaises(gate.Rejected):
            self.take()

    def test_symlinked_dir_is_rejected(self):
        d = self.root / "specs"
        old = d.rename(self.root.parent / "alternate")
        d.symlink_to(old, target_is_directory=True)
        with self.assertRaises(gate.Rejected):
            self.take()

    def test_special_file_rejected_before_open(self):
        self.solution.unlink()
        os.mkfifo(self.solution)
        with self.assertRaises(gate.Rejected):
            self.take()

    def test_byte_and_size_bounds(self):
        for raw in [b"\xff", b"a\x00b", b"x" * (gate.MAX_FILE + 1)]:
            self.solution.write_bytes(raw)
            with self.assertRaises(gate.Rejected):
                self.take()

    def test_missing_tools_are_not_proof_rejections(self):
        rc, result = gate.check(self.root, self.root / "missing")
        self.assertEqual((rc, result["verdict"]), (2, "inconclusive"))

    def test_timeout_does_not_score_a_rejection(self):
        with patch.object(gate, "verify", side_effect=subprocess.TimeoutExpired("lake", 1)):
            self.assertEqual(gate.check(self.root, self.root)[0], 2)


class VerdictTests(unittest.TestCase):
    def setUp(self):
        def success(name):
            if name in ("compare_statements", "check_axioms"):
                return {"judgement": "success", "output": {"str": {"string": ""}}}
            text = ""
            if name == "lean4lean":
                text = "checked 456 declarations\n"
            if name in ("con-ron", "con-leche"):
                text = f"{name}: accepted 459 declarations (--verified)\n"
            return {"judgement": "success", "output": {"proc": {"stdout": text, "stderr": ""}}}

        self.report = {k: success(k) for k in gate.STEPS}
        self.report["config"] = dict(CONFIG, definition_names=None)
        self.report["kernel_reports"] = {k: success(k) for k in gate.KERNELS}
        self.response = {"version": "0.1.0", "sandboxed": True, "judgement": "accepted", "report": self.report}

    def run_check(self, code=0):
        receipt = {}
        gate.validate_report(code, json.dumps(self.response), CONFIG, receipt)
        return receipt

    def test_complete_report(self):
        self.assertEqual(self.run_check()["lean4lean_declarations"], 456)

    def test_every_step_and_kernel_requires_its_output(self):
        for parent, names in [(self.report, gate.STEPS), (self.report["kernel_reports"], gate.KERNELS)]:
            for field in names:
                removed = parent[field].pop("output")
                with self.subTest(name=field), self.assertRaises(gate.Unavailable):
                    self.run_check()
                parent[field]["output"] = removed

    def test_unexpected_fields_at_every_level(self):
        step = self.report["build_solution"]
        for obj in (self.response, self.report, step, step["output"], step["output"]["proc"]):
            obj["extra"] = 1
            with self.assertRaises(gate.Unavailable):
                self.run_check()
            del obj["extra"]

    def test_process_and_message_output_types(self):
        for field, output in [
                ("compare_statements", {"str": {"string": "mismatch"}}),
                ("check_axioms", {"str": {"string": False}}),
                ("build_solution", {"proc": {"stdout": 0, "stderr": ""}}),
                ("build_challenge", {"proc": {"stdout": ""}}),
                ("resolve_dependencies", {"str": {"string": ""}})]:
            previous = self.report[field]["output"]
            self.report[field]["output"] = output
            with self.subTest(field=field), self.assertRaises(gate.Unavailable):
                self.run_check()
            self.report[field]["output"] = previous

    def test_independent_verification_messages(self):
        for kernel in ("con-ron", "con-leche"):
            proc = self.report["kernel_reports"][kernel]["output"]["proc"]
            orig = proc["stdout"]
            proc["stdout"] = orig.replace("(--verified)", "")
            with self.subTest(kernel=kernel), self.assertRaises(gate.Unavailable):
                self.run_check()
            proc["stdout"] = orig

    def test_version_sandbox_exit_and_verdict(self):
        for key, val in [("version", "0"), ("sandboxed", False), ("sandboxed", 1), ("judgement", "failure")]:
            old = self.response[key]
            self.response[key] = val
            with self.subTest(key=key), self.assertRaises(gate.Unavailable):
                self.run_check()
            self.response[key] = old
        with self.assertRaises(gate.Unavailable):
            self.run_check(1)

    def test_mismatch_with_frozen_statement(self):
        self.report["config"]["theorem_names"] = ["Other"]
        with self.assertRaises(gate.Unavailable):
            self.run_check()

    def test_no_skipped_stage_or_kernel(self):
        for field in gate.STEPS:
            with self.subTest(step=field), self.assertRaises(gate.Unavailable):
                self.report[field]["judgement"] = "skipped"
                self.run_check()
            self.report[field]["judgement"] = "success"
        kernels = self.report["kernel_reports"]
        for field in gate.KERNELS:
            with self.subTest(kernel=field), self.assertRaises(gate.Unavailable):
                kernels[field]["judgement"] = "failure"
                self.run_check()
            kernels[field]["judgement"] = "success"
        del kernels["lean4lean"]
        with self.assertRaises(gate.Unavailable):
            self.run_check()

    def test_empty_replay_is_inconclusive(self):
        self.report["kernel_reports"]["lean4lean"]["output"]["proc"]["stdout"] = "checked 0 declarations\n"
        with self.assertRaises(gate.Unavailable):
            self.run_check()

    def test_ambiguous_json(self):
        for text in ['{"accepted":true,"accepted":false}', '{"result":{"n":1,"n":2}}', '[NaN]', '[Infinity]']:
            with self.assertRaises(ValueError):
                gate.strict_json(text)

    def test_mismatch_requires_a_recognized_failure_and_consistent_sequence(self):
        self.response["judgement"] = "failure"
        skipped = {"judgement": "skipped", "output": {"str": {"string": ""}}}
        for key in gate.KERNELS:
            self.report["kernel_reports"][key] = skipped
        self.report["check_axioms"] = skipped
        self.report["compare_statements"] = {"judgement": "failure", "output": {
            "str": {"string": "Challenge and solution theorem statement do not match: 'test'"}}}
        with self.assertRaises(gate.Rejected):
            self.run_check(1)
        self.report["check_axioms"] = {"judgement": "skipped", "output": {"str": {"string": "error"}}}
        with self.assertRaises(gate.Unavailable):
            self.run_check(1)
        self.report["check_axioms"] = skipped
        self.report["build_challenge"] = skipped
        with self.assertRaises(gate.Unavailable):
            self.run_check(1)

    def test_build_environment_error_is_not_evidence(self):
        for msg in ("bwrap: permission denied", "error: solutions/H1/Main.lean:2:1: timeout"):
            with self.assertRaises(gate.Unavailable):
                gate.candidate_failure("build_solution", {"proc": {"stdout": msg}})

    def test_malformed_and_partial_reports_fail_closed(self):
        with (patch.object(gate, "verify_tools"), patch.object(gate, "parse_submission"),
              patch.object(gate, "run_limited") as run):
            for response in (b"null", b"[]", b"{}", b"invalid", b"\xff"):
                run.return_value = (0, response)
                self.assertEqual(gate.check(gate.DEFAULT_ROOT, ROOT)[0], 2)


if __name__ == "__main__":
    unittest.main()
