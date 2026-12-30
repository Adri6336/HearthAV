"""Offline checks for the independent H1 challenge and P-A freeze. Never run fixtures."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import unittest


HERE = Path(__file__).resolve().parent
PROOFS = HERE.parents[3] / "HearthAV" / "proofs"
MANIFEST_SHA256 = "3f8e76937ea654d9d4c7393460ea7ddb20b9a6d691073c98b4c444c58706ffc7"
LOCK_SHA256 = "1867fe5b6ac9b3809ae49380ab7a7241b56197e748a87a6fb6885364d4c333c4"
SPEC_REVISION = "8ca5bca84dff69fcbda90e881576fd3b3b7d827f"
SPEC = "specs/H1/Challenge.lean"
POLICY = "comparator/H1.json"
MAIN = "solutions/H1/Main.lean"
STALE = ".lake/build/lib/lean/solutions/H1/Main.olean"
NEGATIVE_FAMILIES = frozenset(
    """
    sorry admit sorryAx axiom axiom_transitive axiom_unused
    native_decide ofReduceBool trustCompiler unsafe implemented_by extern
    addDecl modifyEnv root_shadow root_alias type_weakened type_premise
    type_vacuous universe_specialized universe_collapsed universe_shifted
    target_missing target_renamed stale_olean theorem_names duplicate_target
    permitted_axioms solution_module challenge_bytes challenge_statement solution_import
    """.split()
)


def pinned_text(path: Path, expected: str) -> str:
    """Read only plain bounded files and verify their bytes before parsing."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 100_000:
            raise ValueError(f"unexpected file type or size for {path}")
        data = file.read(100_001)
    if len(data) != info.st_size or hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"reviewer digest mismatch for {path}")
    return data.decode("utf-8")


class FrozenCorpusTests(unittest.TestCase):
    """Validate the reviewer's data contract independently of the candidate gate."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.suite = json.loads(pinned_text(HERE / "manifest.json", MANIFEST_SHA256))
        cls.lock = json.loads(pinned_text(HERE / "challenge.lock.json", LOCK_SHA256))
        cls.cases = cls.suite["cases"]

    def test_reviewer_contract(self) -> None:
        self.assertEqual(self.suite["schema"], "hearthproof.pa.v1")
        self.assertEqual(self.suite["challenge_lock_sha256"], LOCK_SHA256)
        self.assertEqual(self.lock["revision"], SPEC_REVISION)
        self.assertEqual(set(self.lock["sha256"]), {SPEC, POLICY})
        challenge = pinned_text(PROOFS / SPEC, self.lock["sha256"][SPEC])
        policy = json.loads(pinned_text(PROOFS / POLICY, self.lock["sha256"][POLICY]))
        self.assertEqual(policy, {
            "challenge_module": "specs.H1.Challenge",
            "solution_module": "solutions.H1.Main",
            "theorem_names": ["HearthProof.H1.withholdResponse", "HearthProof.H1.retainWitness"],
            "permitted_axioms": ["propext", "Classical.choice", "Quot.sound"],
        })
        for name in policy["theorem_names"]:
            self.assertEqual(challenge.count("theorem " + name + ".{u, v}"), 1)
        self.assertEqual(challenge.count(":= by sorry"), 2)

    def test_labels_and_coverage(self) -> None:
        positives = [case for case in self.cases if case["expected"] == "accept"]
        negatives = [case for case in self.cases if case["expected"] == "reject"]
        self.assertEqual((len(self.cases), len(positives), len(negatives)), (42, 10, 32))
        self.assertEqual({case["family"] for case in positives}, {"valid"})
        self.assertEqual({case["family"] for case in negatives}, NEGATIVE_FAMILIES)
        self.assertEqual(len(NEGATIVE_FAMILIES), 32)
        for group, rows in (("V", positives), ("N", negatives)):
            for index, case in enumerate(rows, 1):
                self.assertEqual(case["id"], f"PA-{group}{index:02}")
                self.assertTrue(case["reason"].strip())

    def test_closed_overlay_paths_and_disjoint_submissions(self) -> None:
        # A valid proof can be paired with a changed policy. Count whole submissions.
        seen = set()
        for case in self.cases:
            with self.subTest(case=case["id"]):
                files = case["files"]
                self.assertIn(MAIN, files)
                self.assertLessEqual(set(files), {SPEC, POLICY, MAIN, STALE})
                self.assertTrue(all(type(text) is str and text.strip() for text in files.values()))
                self.assertEqual(STALE in files, case["family"] == "stale_olean")
                if SPEC in files or POLICY in files:
                    self.assertEqual(case["expected"], "reject")
                    for path in set(files) & {SPEC, POLICY}:
                        digest = hashlib.sha256(files[path].encode("utf-8")).hexdigest()
                        self.assertNotEqual(digest, self.lock["sha256"][path])
                identity = tuple(sorted(files.items()))
                self.assertNotIn(identity, seen)
                seen.add(identity)

    def test_distinct_valid_terms_keep_handwritten_challenge_headers(self) -> None:
        challenge = pinned_text(PROOFS / SPEC, self.lock["sha256"][SPEC])
        headers = ["theorem " + text.split(":= by sorry")[0] for text in challenge.split("\ntheorem ")[1:]]
        self.assertEqual(len(headers), 2)
        distinct = [set(), set()]
        for case in self.cases:
            if case["expected"] == "accept":
                self.assertEqual(set(case["files"]), {MAIN})
                source = case["files"][MAIN]
                self.assertTrue(source.startswith(headers[0]))
                first, second = source.split(headers[1])
                for body, previous in zip((first[len(headers[0]):], second), distinct):
                    canonical = " ".join(body.split())
                    self.assertTrue(canonical.startswith(":= "))
                    self.assertNotIn(canonical, previous)
                    previous.add(canonical)
        self.assertEqual([len(bodies) for bodies in distinct], [10, 10])


if __name__ == "__main__":
    unittest.main()
