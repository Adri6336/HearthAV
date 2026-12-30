"""Local H9 regressions for depth, order, choice and visibility boundaries."""

import unittest

import h9


def completed(effect):
    return {"phase": "completed", "effect": effect}


class GrammarTests(unittest.TestCase):
    def test_minimal_pair(self):
        program = ["branch", "skip", "write"]
        self.assertEqual(h9.summarize(program), ["write"])
        self.assertEqual(h9.realize(program, [0]), [])
        self.assertEqual(h9.realize(program, [1]), ["write"])
        self.assertEqual(h9.observe([]), [])
        self.assertEqual(h9.observe([completed("write")]), ["write"])

    def test_preserve_order_and_multiplicity(self):
        program = ["seq", ["seq", "write", "read"], ["seq", "read", "write"]]
        ordered = ["write", "read", "read", "write"]
        self.assertEqual(h9.summarize(program), ["read", "write"])
        self.assertEqual(h9.realize(program, []), ordered)
        self.assertEqual(h9.observe(list(map(completed, ordered))), ordered)
        masked = [completed(effect) for effect in ordered if effect != "write"]
        self.assertEqual(h9.observe(masked), ["read", "read"])

    def test_ordered_choices_including_equal_alternatives(self):
        branch = ["branch", "read", "write"]
        sequence = ["seq", branch, branch]
        self.assertEqual(h9.realize(sequence, [0, 1]), ["read", "write"])
        self.assertEqual(h9.realize(sequence, [1, 0]), ["write", "read"])
        nested = ["branch", ["branch", "skip", "skip"], "write"]
        self.assertEqual(h9.realize(nested, [0, 0]), [])
        self.assertEqual(h9.realize(nested, [0, 1]), [])
        self.assertEqual(h9.realize(nested, [1]), ["write"])
        for bad_path in ([1, 0], [0], [], [2], [True], [0.0], 1, None):
            self.assertIsNone(h9.realize(nested, bad_path))

    def test_reject_invalid_and_too_deep_even_in_unselected_arms(self):
        unsupported = ["unsupported", "skip"]
        deep = ["seq", ["seq", "skip", "write"], "read"]
        for bad in (None, {}, [], "other", ["branch", "read"], unsupported,
                    ["branch", "read", unsupported], ["branch", "read", deep]):
            self.assertIsNone(h9.summarize(bad))
            self.assertIsNone(h9.realize(bad, [0]))

    def test_no_inference_from_partial_or_non_completed_records(self):
        for bad in (
            None, ["write"], [completed("skip")], [completed("write") | {"phase": "attempted"}],
            [completed("read"), {"effect": "write"}], [completed("read") | {"choice": 1}],
        ):
            self.assertIsNone(h9.observe(bad))
        self.assertEqual(h9.summarize("skip"), [])
        self.assertEqual(h9.realize("skip", []), [])
        self.assertIsNone(h9.realize("skip", [0]))
