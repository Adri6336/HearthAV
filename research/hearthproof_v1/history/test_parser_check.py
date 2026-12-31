"""Check the parser diagnostic against the frozen public reference and negative controls."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import parser_check as check
from snapshots import ROOT


class ParserCheckTests(unittest.TestCase):
    def test_all_fixed_inputs_reproduce_original_gate_ast_and_display(self):
        reference = check.schema.read_bounded_json(check.REFERENCE)
        self.assertEqual(sum(r["count"] for r in reference.values()), 5000)
        result = subprocess.check_output([sys.executable, "-IBS", check.__file__, "outputs"],
                                         cwd=ROOT, timeout=90)
        self.assertEqual(check.encode(json.loads(result)), check.encode(reference))

    @patch.object(check, "validate_metadata")
    def test_bounds_order_control_identity_and_timing_integrity(self, _):
        def spans(i):
            return {case: dict.fromkeys(check.STAGES, 1000000 + i) for case in check.CASES}

        data = {"metadata": {}, "fingerprints": {s: check.schema.read_bounded_json(check.REFERENCE)
                                                 for s in check.SIDES},
                "diagnostic_sha256": hashlib.sha256(Path(check.__file__).read_bytes()).hexdigest(),
                "profiles": [{"block": i, "side": s, "nanoseconds": spans(2*i+j)}
                             for i, sides in enumerate(check.PAIRS, 1) for j, s in enumerate(sides)]}
        self.assertEqual(check.regrade(data, "")["after"][check.CASES[0]]["gate"], 1.0)
        for change in (lambda d: d["fingerprints"]["before"].pop("AM-23"),
                       lambda d: d["fingerprints"]["after"]["syntax"].update(parse="0" * 64),
                       lambda d: d["profiles"].pop(),
                       lambda d: d["profiles"].reverse(),
                       lambda d: d["profiles"][2].update(nanoseconds=d["profiles"][1]["nanoseconds"]),
                       lambda d: d["profiles"][0]["nanoseconds"][check.CASES[-1]].update(parse=True)):
            bad = deepcopy(data)
            change(bad)
            with self.subTest(change=change), self.assertRaises(ValueError):
                check.regrade(bad, "")


if __name__ == "__main__":
    unittest.main()
