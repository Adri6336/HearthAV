# SPDX-License-Identifier: GPL-2.0-only
"""Check shell span boundaries and work performed, independently of host wall time."""

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src/hearthshell"))
import hearthshell_ast as model
import hearthshell_gate as gate
import hearthshell_gate_rules as rules
import hearthshell_parser as parser
import hearthshell_words as words


def tokenize(src):
    ctx = model._ParseContext()
    lexer = parser._BashLexer(src, ctx, 0)
    tokens = []
    for _ in range(20):
        token = lexer._read_next_token()
        if token.kind == "EOF":
            return tokens, ctx
        tokens.append(token)
    raise AssertionError("lexer did not finish")


class LiteralSpans(unittest.TestCase):
    def test_long_word_stops_at_all_separators_and_operators(self):
        prefix = "é#x" * 4096
        for sep in (" ", "\t", "\n", ";", "&&", "&", "||", "|", "(", ")", "<", ">", ">>", "<<<"):
            with self.subTest(sep=sep):
                tokens, ctx = tokenize(prefix + sep + "tail")
                self.assertEqual(tokens[0].value, prefix)
                self.assertEqual((tokens[-1].value, tokens[-1].offset), ("tail", len(prefix + sep)))
                self.assertEqual(tokens[-1].line, 2 if sep == "\n" else 1)
                self.assertFalse(ctx.comments)
                if sep not in (" ", "\t"):
                    self.assertEqual(tokens[1].value, sep)

    def test_redirection_numbers_comments_and_quote_offsets(self):
        tokens, ctx = tokenize("a#b\t10>out\n# note\nnext")
        self.assertEqual([(t.kind, t.value, t.offset) for t in tokens[:4]],
                         [("WORD", "a#b", 0), ("IO_NUMBER", "10", 4),
                          ("OP", ">", 6), ("WORD", "out", 7)])
        self.assertEqual(ctx.comments, [model.Comment(text="# note", line=2, offset=11)])
        self.assertEqual((tokens[-1].line, tokens[-1].offset), (3, 18))
        tokens, _ = tokenize("a'one\ntwo''three'\\ x\ny")
        self.assertEqual([(t.value, t.line) for t in tokens],
                         [("a'one\ntwo''three'\\ x", 1), ("\n", 2), ("y", 3)])

    def test_adjacent_single_quotes_retain_empty_segments_and_unfinished_last_part(self):
        for suffix, expected, issues in (("''", [""], []), ("'end'", ["end"], []),
                                         ("'", [""], ["UNCLOSED_SINGLE_QUOTE"]),
                                         ("'x", ["x"], ["UNCLOSED_SINGLE_QUOTE"])):
            src = "a'foo''b\\c'" + suffix
            result = parser.parse_bash(src)
            word = result.statements[0].words[0]
            self.assertEqual(word.raw, src)
            self.assertEqual(word.parts, [model.LiteralPart("a")] + [
                model.SingleQuotedPart(x) for x in ["foo", "b\\c", *expected]])
            self.assertEqual(result.parse_anomalies, issues)

    def test_brace_only_literal_does_not_allocate_a_candidate_stack(self):
        raw = "{" * 64_000 + "}" * 64_000
        with patch.object(words, "_precompute_valid_braces", side_effect=AssertionError):
            word = words._decompose_word(raw, 0, model._ParseContext())
            self.assertEqual(word.parts, [model.LiteralPart(raw)])
            word = words._decompose_word(raw + "$tail", 0, model._ParseContext())
            self.assertEqual(word.parts[0], model.LiteralPart(raw))
            self.assertEqual(word.parts[1].name, "tail")

    def test_real_expansions_globs_and_substitutions_survive_literal_spans(self):
        prefix = "α" * 4096
        for suffix, kind in (("{1..3}", model.BraceExpansionPart), ("{a,{b,c}}", model.BraceExpansionPart),
                             ("[ab]", model.GlobPart), ("*?", model.GlobPart), ("$v", model.VarExpansionPart),
                             ("\x24{v}", model.VarExpansionPart), ("$((1+2))", model.ArithSubstPart),
                             ("$(echo x)", model.CmdSubstPart), ("\x60echo x\x60", model.CmdSubstPart),
                             ('"x"', model.DoubleQuotedPart), ("$'x'", model.AnsiCQuotedPart),
                             ("<(echo x)", model.ProcSubstPart), (">(echo x)", model.ProcSubstPart)):
            with self.subTest(suffix=suffix):
                word = parser.parse_bash(prefix + suffix).statements[0].words[0]
                self.assertEqual(len(word.parts), 2)
                self.assertEqual(word.parts[0], model.LiteralPart(prefix))
                self.assertIsInstance(word.parts[1], kind)
        escaped = words._decompose_word(r"pre\{a,b}x\ y", 0, model._ParseContext())
        self.assertEqual(escaped.parts, [model.LiteralPart("pre{a,b}x y")])

    def test_byte_and_budget_boundaries(self):
        cap = model.MAX_INPUT_BYTES
        self.assertFalse(parser.parse_bash("é" * (cap // 2)).budget_exceeded)
        for raw in ("a" * cap + "é", b"a" * (cap - 1) + b"\xc3\xa9", b"\xff" * (cap + 1)):
            tree = parser.parse_bash(raw)
            self.assertTrue(tree.budget_exceeded)
            self.assertIn("TRUNCATED_OVER_256KIB", tree.parse_anomalies)
        ctx = model._ParseContext()
        ctx.add_anomaly("test", budget=True)
        self.assertEqual(words._decompose_word("plain", 0, ctx).parts, [])

    def test_normalization_keeps_configured_mappings_and_leaves_other_text_alone(self):
        for code, replacement in rules.SMART_QUOTE_TRANS.items():
            self.assertEqual(gate.normalize_broken_paste("abc" + chr(code) + "z"),
                             ("abc" + replacement + "z", ["normalized_smart_quotes"]))
        for char in rules.UNICODE_SPACES:
            self.assertEqual(gate.normalize_broken_paste("echo" + char + "x"),
                             ("echo x", ["normalized_unicode_space"]))
        text = "x" + "\u0301" * 64000
        self.assertEqual(gate.normalize_broken_paste(text), (text, []))


if __name__ == "__main__":
    unittest.main()
