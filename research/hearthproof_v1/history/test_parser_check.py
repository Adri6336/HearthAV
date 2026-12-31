"""Check the parser diagnostic against the frozen public reference and negative controls."""

from copy import deepcopy
import hashlib
import itertools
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

    def test_short_command_outputs_match_both_timing_series(self):
        """Repeat the untimed pass only. Timing on a different host need not match."""
        from audit_lab.probes_langsec import _ensure_hearthav_src_paths

        with patch.object(sys, "path", list(sys.path)):
            _ensure_hearthav_src_paths(ROOT)
            from hearthshell_gate import classify_clipboard_text
            from hearthshell_parser import parse_bash
            from hearthprobe_deep_rules import sanitize_display_text

        study = check.schema.read_bounded_json(Path(__file__).with_name("short_commands.json"))
        self.assertEqual((len(study["commands"]), study["repeats"]), (16, 250))
        outputs = [[classify_clipboard_text(s).to_dict(), parse_bash(s).to_dict(), sanitize_display_text(s)]
                   for s in study["commands"]]
        digest = hashlib.sha256(check.encode(outputs)).hexdigest()
        self.assertEqual(digest, "cc7b8a3f560f19e707524a2594c724ab9ec248f6a087cdf4dfc37ee7ffa9b60b")
        self.assertEqual(set(study["observations"]), {"concurrent_package", "separate"})
        for rows in study["observations"].values():
            self.assertEqual([(r["pair"], r["side"]) for r in rows],
                             [(i, side) for i, sides in enumerate(check.ORDER, 1) for side in sides])
            for r in rows:
                self.assertEqual((r["sha256"], r["calls"]), (digest, 4000))
                self.assertGreater(min(r["cpu_ns"], r["elapsed_ns"]), 0)

    def test_three_line_documents_match_pre_change_paste_processing(self):
        """Supplementary check of line order, multiplicity, spoofing and formatting."""
        with patch.object(sys, "path", [str(ROOT / "HearthAV/src/hearthshell"), *sys.path]):
            import hearthshell_gate as gate

        lines = ("", "x = 1", "fn demo() {}", "import a", "  import a  ", "$ echo test",
                 "│ echo b │", "p/", "| y", "curl https://example.invalid/", "x\tx\tx", "y\ty\ty",
                 "[tool]", "name: red", "c\u0430t ./file", "echo —version", "a\u00a0b", "x=4", "\u200c")
        digest = hashlib.sha256()
        self.assertEqual(len(lines) ** 3, 6859)
        for parts in itertools.product(lines, repeat=3):
            text = "\n".join(parts)
            row = [text, gate.classify_clipboard_text(text).to_dict(),
                   gate.extract_cli_segments(text), gate.normalize_broken_paste(text)]
            digest.update(check.encode(row) + b"\n")
        # Calculated on the unmodified b68164fa product, separately from the frozen 5,000.
        self.assertEqual(digest.hexdigest(),
                         "b4eec42d384dd8c44931644f919e3e05a26c7a3512a101f05181ce34fd9ec80b")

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
