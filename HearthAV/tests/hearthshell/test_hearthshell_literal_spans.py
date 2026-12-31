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
    def test_word_limit_records_the_last_item_then_stops(self):
        # Both parsing paths have always flagged the item that reaches the limit.
        self.assertEqual(model.MAX_CMD_WORDS, 2048)
        for count in (2047, 2048, 2049):
            words_text = " ".join(["tea"] * count)
            for array in (False, True):
                with self.subTest(count=count, array=array):
                    result = parser.parse_bash(f"a=({words_text})" if array else words_text)
                    command, = result.statements
                    items = command.assignments[0].array_elements if array else command.words
                    self.assertEqual(len(items), min(2048, count))
                    self.assertEqual(result.budget_exceeded, count >= 2048)
                    self.assertEqual(result.parse_anomalies, ["MAX_CMD_WORDS_EXCEEDED"] if count >= 2048 else [])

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

    def test_empty_quote_runs_preserve_parts_and_unmatched_tails(self):
        for count in (1, 2, 3, 31, 128, 1025):
            for suffix, last, closed in (("", [], True), ("'x\ny'", ["x\ny"], True),
                                         ("'", [""], False), ("'end", ["end"], False)):
                with self.subTest(count=count, suffix=suffix):
                    source = r"z\'" + "''" * count + suffix
                    result = parser.parse_bash(source)
                    word, = result.statements[0].words
                    self.assertEqual(word.raw, source)
                    self.assertEqual(word.parts, [model.LiteralPart("z'")] + [
                        model.SingleQuotedPart(part) for part in [""] * count + last])
                    self.assertEqual(len({id(node) for node in word.parts}), len(word.parts))
                    self.assertEqual(result.parse_anomalies, [] if closed else ["UNCLOSED_SINGLE_QUOTE"])

    def test_quote_run_stops_before_following_syntax_and_keeps_offsets(self):
        head = "'a'" + "''" * 23 + "'b\nc'" + "$tail"
        tokens, ctx = tokenize(head + "&&\nnext")
        self.assertEqual([(t.value, t.offset, t.line) for t in tokens],
                         [(head, 0, 1), ("&&", len(head), 2), ("\n", len(head) + 2, 2),
                          ("next", len(head) + 3, 3)])
        self.assertFalse(ctx.anomalies)
        parts = parser.parse_bash(head).statements[0].words[0].parts
        self.assertEqual([p.text for p in parts[:-1]], ["a"] + [""] * 23 + ["b\nc"])
        self.assertEqual(parts[-1].name, "tail")

    def test_lexer_and_decomposer_avoid_a_search_per_empty_quote(self):
        class CountingText(str):
            calls = 0

            def find(self, *args):
                self.calls += 1
                return super().find(*args)

        for parts in (None, []):
            raw = CountingText("''" * 4096 + "'last'next")
            end = words._scan_single_quotes(raw, 0, model._ParseContext(), parts)
            self.assertEqual(raw[end:], "next")
            self.assertLessEqual(raw.calls, 2)
            if parts is not None:
                self.assertEqual(len(parts), 4097)
                self.assertEqual(parts[-1], model.SingleQuotedPart("last"))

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


class RepeatedPasteLines(unittest.TestCase):
    def test_each_copy_sees_the_previous_join_state(self):
        base = "echo https://example.invalid/"
        self.assertEqual(gate.normalize_broken_paste(base + "\npiece\npiece"),
                         (base + "piece\npiece", ["rejoined_wrapped_path"]))
        self.assertEqual(gate.normalize_broken_paste("  | cat  \n  | cat  "),
                         ("  | cat | cat  ", ["rejoined_wrapped_operator"]))
        for tail in ("\n| ab | cd |\n| ab | cd |", "\n segment/\n segment/", "\n\n\npiece"):
            self.assertEqual(gate.normalize_broken_paste("echo" + tail), ("echo" + tail, []))
        source = "echo x\n| curl https://example.invalid/\npart/\npart/\na"
        self.assertEqual(gate.normalize_broken_paste(source),
                         ("echo x | curl https://example.invalid/part/part/a",
                          ["rejoined_wrapped_operator", "rejoined_wrapped_path"]))

    def test_unicode_chunks_preserve_late_format_characters(self):
        for offset in (4095, 4096, 4097, 8192):
            text = "é" * offset
            self.assertFalse(gate._has_invisible_char(text))
            for char in ("\u2060", "\u200b", "\u061c"):
                self.assertTrue(gate._has_invisible_char(text + char + text))

    def test_fence_and_fetch_checks_still_respect_line_boundaries(self):
        self.assertEqual(gate._filter_markdown_fences("a\n\na\n"),
                         ([("a", False), ("", False), ("a", False), ("", False)], False))
        for marker in ("```", "~~~"):
            text = f"one\n  {marker}bash\ntwo\n{marker}\nthree"
            self.assertEqual(gate._filter_markdown_fences(text),
                             ([("one", False), ("two", True), ("three", False)], False))
        source = "curl https://example.invalid/"
        self.assertFalse(gate._has_smuggled_fetch_linear(source + "\n-o file"))
        self.assertTrue(gate._has_smuggled_fetch_linear(source + " -o file"))
        self.assertTrue(gate._has_smuggled_fetch_linear(source + " --output\nmore"))
        doc = "field: |\n  value\n  $ command"
        self.assertFalse(gate._is_valid_yaml_document(doc, doc.split("\n")))

    def test_same_line_fetch_is_independent_of_position_and_indentation(self):
        for prefix in ("", " ", "\t", "heading\n", "heading\n  ", "heading\r\n\t", "\n\n"):
            for command in ("curl topic --output", "wget topic -O sheet"):
                with self.subTest(prefix=prefix, command=command):
                    self.assertTrue(gate._has_smuggled_fetch_linear(prefix + command))
                    self.assertFalse(gate._has_smuggled_fetch_linear(prefix + "# " + command))
                    self.assertFalse(gate._has_smuggled_fetch_linear(prefix + "prefix_" + command))
            self.assertFalse(gate._has_smuggled_fetch_linear(prefix + "curl topic\n-O sheet"))
            self.assertFalse(gate._has_smuggled_fetch_linear(prefix + "-o sheet\ncurl topic"))
        text = "heading\ncurl topic --output"
        self.assertEqual(gate.extract_cli_segments(text), ("curl topic --output", True))
        self.assertEqual(gate.classify_clipboard_text(text).dialect, "bash")

    def test_stateful_joins_keep_every_chunk_and_each_normalization_note(self):
        for src, expected, note in (
            ("$ echo a\n$ echo a", "echo a\necho a", "stripped_shell_prompt"),
            ("echo x\n| y\n| y\n| y", "echo x | y | y | y", "rejoined_wrapped_operator"),
            ("curl https://example.invalid/\na/\na/\nb", "curl https://example.invalid/a/a/b",
             "rejoined_wrapped_path"),
            ("│ echo b │\n│ echo b │", "echo b\necho b", "stripped_box_borders"),
        ):
            with self.subTest(note=note):
                self.assertEqual(gate.normalize_broken_paste(src), (expected, [note]))
                self.assertEqual(gate.classify_clipboard_text(src).extracted_cli, expected)

    def test_identical_lines_count_twice_for_source_hits(self):
        for line, veto in (("import os", "source_code_python"), ("fn hello() {}", "source_code_rust")):
            self.assertNotIn(veto, gate.classify_clipboard_text(line).vetoes)
            self.assertIn(veto, gate.classify_clipboard_text(line + "\n " + line).vetoes)
            self.assertNotIn(veto, gate.classify_clipboard_text("cat\n" + line + "\n" + line).vetoes)

    def test_necessary_punctuation_does_not_replace_full_document_checks(self):
        for document, label in (("[tool]\nx=1\ny=2", "ini_toml_document"),
                                ("first: red\nsecond: blue", "yaml_document"),
                                ("x\tx\tx\ny\ty\ty", "tsv_table"),
                                ("x = 4\ny = 3", "math_equations")):
            with self.subTest(label=label):
                self.assertIn(label, gate.classify_clipboard_text(document).vetoes)
                self.assertNotIn(label, gate.classify_clipboard_text(document + "\necho test").vetoes)

    def test_repeated_text_does_not_hide_a_later_mixed_script_prompt(self):
        harmless = "x\u0430 " * 5 + "\n"
        self.assertFalse(gate.classify_clipboard_text(harmless * 100).spoof_triggered)
        text = harmless * 100 + "c\u0430t ./file"
        decision = gate.classify_clipboard_text(text)
        self.assertTrue(decision.spoof_triggered)
        self.assertEqual(decision.extracted_cli, text.translate(rules.CONFUSABLE_TRANS))


if __name__ == "__main__":
    unittest.main()
