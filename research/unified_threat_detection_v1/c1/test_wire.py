"""Test input isolation and the fixed syntax lowering without executing fixtures."""

import ast
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[3] / "HearthAV/src"
sys.path[:0] = [str(SRC / "hearthshell"), str(SRC / "scanning")]

from static_views import _syntax, compare
from wire import answer, canonical, request


class WireTests(unittest.TestCase):
    def test_inputs_are_canonical_and_closed(self):
        row = {"api": "summarize", "args": ["write"]}
        data = canonical(row)
        self.assertEqual(answer(request(data)), ["write"])
        self.assertEqual(data, b'{"api":"summarize","args":["write"]}\n')
        for invalid in (
                canonical(row | {"truth": None}), canonical(row | {"args": ["skip", None]}),
                canonical(row | {"api": "other"}), data[:-1], b'{"api":"skip",' + data[1:]):
            with self.assertRaises(ValueError):
                request(invalid)

    def test_common_subset(self):
        for program, expected in (
            ("skip", []), ("read", ["read"]), ("write", ["write"]),
            (["branch", "skip", "write"], ["write"]),
            (["seq", ["branch", "read", "skip"], ["branch", "skip", "write"]], ["read", "write"]),
        ):
            with self.subTest(program=program):
                with patch.object(Path, "read_bytes", side_effect=AssertionError), \
                        patch.object(Path, "write_bytes", side_effect=AssertionError):
                    row = compare(0, program)
                self.assertEqual(row["shell"], expected)
                self.assertEqual(row["acg_predicates"], expected)
                self.assertIn("capabilities", row["acg_public"])

    def test_fresh_conditions_and_closed_lowering(self):
        cond = ["branch", "skip", "read"]
        tree = ast.parse(_syntax(["branch", cond, cond]))
        conditions = [n.test.id for n in ast.walk(tree) if isinstance(n, ast.If)]
        self.assertEqual(len(set(conditions)), 3)
        for bad in (["unsupported", cond], ["seq", "skip", ["seq", cond, cond]], "read()"):
            self.assertIsNone(compare(0, bad))
