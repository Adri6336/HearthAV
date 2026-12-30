"""H2 model, corpus and evidence integrity tests, without invoking the solver."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model
import mutations
import pins


class ModelTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = pins.load_inputs()
        cls.jobs = {job.id: job for job in model.proof_jobs(cls.data)}
        cls.pairs = list(mutations.jobs(cls.data))

    def test_hash_and_anchors_fail_closed(self):
        with self.assertRaises(ValueError):
            pins.check_bytes(b"unregistered", pins.CBMC_SHA256, "cbmc")
        for text in ("", "abcabc"):
            with self.assertRaises(ValueError):
                model.once(text, "abc", "ignored")

    def test_source_bindings(self):
        self.assertEqual(set(self.jobs), {"literal", "step", "home", "image", "quarantine",
                                         "version", "leaf", "secret", "front", "relative"})
        p = self.data["policy.h"]
        for job in self.jobs.values():
            self.assertEqual(job.arm, "both")
            self.assertEqual(job.files["gate.h"], self.data["gate.h"])
            self.assertIn("--unwind", job.options)
            self.assertEqual(job.files["dual.h"].count('#include "policy.h"'), 2)
        self.assertIn(self.jobs["relative"].files["relative.inc"], p)
        fragment = self.jobs["step"].files["transition.inc"]
        self.assertEqual(fragment.count("__builtin_memcpy"), 6)
        self.assertIn("diff |= a ^ b;", fragment)
        self.assertTrue(fragment.strip().endswith("return !diff;"))
        self.assertIn("return observe_leaf(leaf);", self.jobs["version"].files["policy.h"])
        self.assertIn("return route(rel,", self.jobs["front"].files["policy.h"])

    def test_all_changes_are_local_to_the_registered_function(self):
        self.assertEqual(len(self.pairs), 44)
        self.assertEqual(sum(len(job.failures) for job in self.pairs), 37)
        for case, clean, changed in zip(json.loads(self.data["cases.json"]),
                                        self.pairs[::2], self.pairs[1::2], strict=True):
            with self.subTest(case=case["id"]):
                self.assertEqual(changed.id, case["id"])
                self.assertEqual(changed.arm, case["branch"])
                self.assertEqual(clean.files["main.c"], changed.files["main.c"])
                self.assertEqual(len(clean.claims), 4)
                self.assertEqual(changed.claims, clean.claims)
                self.assertTrue(all(name.endswith(".witness") for name in changed.failures))
                pristine = clean.files["policy.h"]
                self.assertEqual(pristine, self.data["policy.h"])
                altered = changed.files["policy.h"]
                self.assertTrue(altered.startswith("#ifndef __CPROVER__"))
                before = model.function(pristine, case["fn"])
                after = model.function(altered, case["fn"])
                self.assertNotEqual(before, after)
                self.assertTrue(altered.replace(after, before).endswith(pristine))

    def test_neither_unsound_shortcut_nor_muted_unwinding(self):
        flags = set(model.SAFETY)
        self.assertLessEqual({"--bounds-check", "--pointer-check", "--unwinding-assertions",
                              "--unsigned-overflow-check", "--signed-overflow-check",
                              "--pointer-overflow-check", "--trace", "--json-ui"}, flags)
        for job in [*self.pairs, *self.jobs.values()]:
            self.assertFalse({"--no-standard-checks", "--partial-loops", "--no-assertions",
                              "--no-built-in-assertions", "--property"} & (flags | set(job.options)))


if __name__ == "__main__":
    unittest.main()
