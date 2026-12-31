#!/usr/bin/env python3
"""Compare frozen quote scanners and real token streams on inert text."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve()
INPUT = HERE.with_name("cases.json").read_bytes()
CASES = json.loads(INPUT)
PREFIX = "printf "


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def fixtures():
    for count in CASES["pairs"]:
        for name, tail in CASES["tails"].items():
            yield f"{count}:{name}", count, {**tail, "raw": "''" * count + tail["raw"],
                                             "parts": [["single", ""]] * count + tail["parts"]}
    for name, sample in CASES["contexts"].items():
        yield name, None, sample


def detail(node):
    if isinstance(node, model.SingleQuotedPart):
        return ["single", node.text]
    if isinstance(node, model.LiteralPart):
        return ["literal", node.text]
    if isinstance(node, model.DoubleQuotedPart):
        literal, = node.parts
        assert isinstance(literal, model.LiteralPart)
        return ["double", literal.text]
    if isinstance(node, model.VarExpansionPart):
        assert node.raw == "$" + node.name
        return ["variable", node.name]
    assert isinstance(node, model.AnsiCQuotedPart)
    return ["ansi", node.decoded]


def source_and_tokens(case):
    specs = [("", "WORD", "printf"), (" ", "WORD", case["raw"])] + CASES["following_tokens"][case["after"]]
    source, tokens, comments = "", [], []
    for gap, kind, value in specs:
        source += gap
        start, line = len(source), source.count("\n") + 1
        source += value
        if kind == "COMMENT":
            comments.append(model.Comment(value, line, start))
        else:
            tokens.append([kind, value, start, len(source), line])
    return source, tokens, comments


def check_case(case, source, expected, comments):
    anomalies = [CASES["missing_delimiter"]] if case.get("open") else []
    ctx = model._ParseContext()
    lexer = parser._BashLexer(source, ctx, 0)
    spans = []
    for target in expected:
        tok = lexer.next_token()
        actual = [tok.kind, tok.value, tok.offset, lexer.pos, tok.line]
        assert actual == target, (actual, target)
        spans.append([tok.kind, tok.offset, lexer.pos, tok.line])
    eof = lexer.next_token()
    assert (eof.kind, eof.offset, eof.line) == ("EOF", len(source), source.count("\n") + 1)
    assert ctx.comments == comments and ctx.anomalies == anomalies and not ctx.budget_exceeded
    tree = parser.parse_bash(source)
    assert tree.parse_anomalies == anomalies and not tree.budget_exceeded and tree.comments == comments
    encoded = parser.parse_bash(source.encode())
    assert tree.to_dict() == encoded.to_dict()
    commands = parser._iter_simple_commands(tree)
    assert [word.raw for c in commands for word in c.words] == [r[1] for r in expected if r[0] == "WORD"]
    word = commands[0].words[1]
    parts_ctx = model._ParseContext()
    decomposed = words._decompose_word(case["raw"], 0, parts_ctx)
    assert word == decomposed and parts_ctx.anomalies == anomalies and not parts_ctx.budget_exceeded
    assert [detail(part) for part in word.parts] == case["parts"]
    nodes = [p for w in (word, decomposed) for p in w.parts if isinstance(p, model.SingleQuotedPart)]
    assert nodes and len(set(map(id, nodes))) == len(nodes)
    chosen = next((i for i, p in enumerate(nodes) if not p.text), 0)
    saved = [p.text for p in nodes]
    nodes[chosen].text = "changed in memory"
    changed = [p.text for p in nodes]
    assert changed[chosen] == "changed in memory"
    assert [i for i in range(len(nodes)) if saved[i] != changed[i]] == [chosen]
    nodes[chosen].text = saved[chosen]
    assert tree.to_dict() == encoded.to_dict()
    return {"input_sha256": sha(source.encode()), "tree": tree.to_dict(),
            "spans": spans, "single_parts": len(nodes) // 2, "anomalies": anomalies}


class CountingText(str):
    """Track quote searches in the shared scanner, without measuring elapsed time."""
    calls = 0

    def find(self, value, *args):
        if value == "'":
            self.calls += 1
        return super().find(value, *args)


def scan_case(count, case, source, after):
    expected = [text for kind, text in case["parts"] if kind == "single"]
    anomalies = [CASES["missing_delimiter"]] if case.get("open") else []
    end = len(PREFIX) + sum(2 + len(part) for part in expected) - bool(anomalies)
    calls = []
    for emit in (False, True):
        value = CountingText(source)
        ctx = model._ParseContext()
        prefix = model.LiteralPart("initial")
        parts = [prefix] if emit else None
        stop = words._scan_single_quotes(value, len(PREFIX), ctx, parts)
        assert stop == end and ctx.anomalies == anomalies and not ctx.budget_exceeded
        if emit:
            assert parts[0] is prefix and parts[1:] == [model.SingleQuotedPart(text) for text in expected]
            assert len({id(p) for p in parts}) == len(parts)
        assert value.calls == len(expected) - (count if after else 0)
        calls.append(value.calls)
    return end, calls


def worker(after):
    rows, searches = {}, {}
    for name, count, case in fixtures():
        source, expected, comments = source_and_tokens(case)
        row = check_case(case, source, expected, comments)
        if count is not None:
            row["scan_end"], searches[name] = scan_case(count, case, source, after)
        rows[name] = row
    return {"rows": rows, "searches": searches}


def compare():
    revisions, observations = {}, {}
    with tempfile.TemporaryDirectory() as temp:
        for side in ("before", "after"):
            directory = Path(temp) / side
            directory.mkdir()
            files = {}
            for module in ("parser", "words", "ast", "lex"):
                name = f"hearthshell_{module}.py"
                path = f"HearthAV/src/hearthshell/{name}"
                data = subprocess.check_output(["git", "--no-replace-objects", "show", CASES[side] + ":" + path])
                (directory / name).write_bytes(data)
                files[name] = sha(data)
            raw = subprocess.check_output([sys.executable, "-IBS", str(HERE), side, str(directory.resolve())],
                                          cwd=directory)
            result = json.loads(raw)
            observations[side] = result["rows"]
            revisions[side] = {"commit": CASES[side], "modules": files, "find_calls": result["searches"],
                               "complete_result_sha256": digest(result["rows"])}
    files_a, files_b = (r["modules"] for r in revisions.values())
    assert [k for k in files_a if files_a[k] != files_b[k]] == ["hearthshell_words.py"]
    assert observations["before"] == observations["after"]
    rows = observations["after"]
    for row in rows.values():
        row["tree_sha256"] = digest(row.pop("tree"))
    return {"review_sha256": sha(HERE.read_bytes()), "cases_sha256": sha(INPUT), "revisions": revisions, "shared": rows}


if __name__ == "__main__":
    if len(sys.argv) == 1:
        print(json.dumps(compare(), sort_keys=True, indent=2))
    else:
        assert sys.argv[1] in ("before", "after") and Path.cwd() == Path(sys.argv[2])
        sys.path.insert(0, str(Path.cwd()))
        import hearthshell_parser as parser
        import hearthshell_ast as model
        import hearthshell_words as words
        print(json.dumps(worker(sys.argv[1] == "after")))
