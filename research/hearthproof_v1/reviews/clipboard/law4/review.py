#!/usr/bin/env python3
"""Replay inert clipboard text inside isolated exports. Never run the sample text."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve()
INPUT = HERE.with_name("cases.json").read_bytes()
CASES = json.loads(INPUT)
MODULES = ("gate", "gate_rules", "parser", "ast", "words", "lex")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def spans(text, expected):
    """Compare actual offsets with ordered literal tokens separated only by spaces."""
    ctx = parser._ParseContext()
    lexer = parser._BashLexer(text, ctx, 0)
    cursor, records = 0, []
    for part in expected:
        while text[cursor:cursor + 1] == " ":
            cursor += 1
        end = cursor + len(part)
        assert text[cursor:end] == part
        tok = lexer.next_token()
        kind = "NEWLINE" if part == "\n" else "OP" if part in ("|", "&&", "||") else "WORD"
        line = 1 + text.count("\n", 0, cursor)
        assert (tok.kind, tok.offset, tok.line, tok.value) == (kind, cursor, line, part)
        assert lexer.pos == end
        records.append([kind, cursor, end, line])
        cursor = end
    assert cursor == len(text) and lexer.next_token().kind == "EOF" and not ctx.budget_exceeded
    tree = parser.parse_bash(text)
    assert not tree.budget_exceeded and not tree.parse_anomalies
    return {"spans": records, "ast_sha256": digest(tree.to_dict())}


def observe(text):
    decision = gate.classify_clipboard_text(text).to_dict()
    assert gate.looks_like_bash(text) == decision["is_cli"]
    normal, notes = gate.normalize_broken_paste(text)
    selected, found = gate.extract_cli_segments(text)
    return {"decision": decision, "normal": normal, "notes": notes, "selected": selected, "found": found}


def sample(label, case):
    text = case["text"]
    got = observe(text)
    normal, notes = case.get("normal", text), case.get("notes", [])
    assert got["normal"] == normal and got["notes"] == notes, (label, got)
    selected = "" if "veto" in case else case.get("selected", normal)
    assert (got["selected"], got["found"]) == (selected, bool(selected)), (label, got)
    dialect = case.get("dialect", "bash" if selected else "non_cli")
    reasons = []
    if dialect in ("powershell", "mixed"):
        reasons.append("powershell_cmdlet:get-date")
    if dialect in ("bash", "mixed"):
        reasons.append("cli_cmd:printf")
    wanted = {"is_cli": bool(selected), "confidence": 0.95 if selected else 0.0, "dialect": dialect,
              "spoof_triggered": False, "extracted_cli": selected, "reasons": reasons + notes,
              "vetoes": [case["veto"]] if "veto" in case else []}
    assert got["decision"] == wanted, (label, got)
    filtered, seen = gate._filter_markdown_fences(normal)
    want = case.get("fences", [[[line, False] for line in normal.split("\n")], False])
    assert [[list(pair) for pair in filtered], seen] == want
    if "yaml" in case:
        got["yaml"] = gate._is_valid_yaml_document(text, text.split("\n"))
        assert got["yaml"] == case["yaml"]
    if "tokens" in case:
        got.update(spans(selected, case["tokens"]))
    return got


def unicode_checks():
    data = CASES["unicode"]
    rows = []
    for pos in data["positions"]:
        fill = data["fill"] * (pos - len(data["prefix"]))
        for char in [data["ordinary"], *data["format"]]:
            text = data["prefix"] + fill + char + data["suffix"]
            marker = char in data["format"]
            clean = data["prefix"] + fill + data["suffix"] if marker else text
            assert text[pos] == char
            if hasattr(gate, "_has_invisible_char"):
                assert gate._has_invisible_char(text) == marker
            got = observe(text)
            assert got["normal"] == got["selected"] == text and got["found"] and not got["notes"]
            assert got["decision"] == {
                "is_cli": True, "confidence": 1.0 if marker else 0.95, "dialect": "spoof" if marker else "bash",
                "spoof_triggered": marker, "extracted_cli": clean, "vetoes": [],
                "reasons": ["invisible_char_cli_spoof" if marker else "cli_cmd:printf"],
            }
            raw_span = spans(text, ["printf", fill + char, "tea"])
            mid = fill if marker else fill + char
            clean_span = spans(clean, ["printf"] + ([mid] if mid else []) + ["tea"])
            rows.append({"position": pos, "codepoint": f"U+{ord(char):04X}", "dialect": got["decision"]["dialect"],
                         "input_sha256": sha(text.encode()), "output_sha256": digest(got),
                         "selected": raw_span, "decision": clean_span})
    return rows


def worker():
    rows = {name: sample(name, case) for name, case in CASES["samples"].items()}
    fetch = []
    for text, expected in CASES["fetch_labels"]:
        matched = gate._has_smuggled_fetch_linear(text)
        fetch.append({"expected": expected, "matched": matched, **observe(text)})
    # Report disagreement with the hand labels separately from revision equality.
    disagreements = [i for i, row in enumerate(fetch, 1) if row["expected"] != row["matched"]]
    return {"samples": rows, "fetch": fetch, "fetch_label_disagreements": disagreements,
            "unicode": unicode_checks()}


def compare():
    records, observations = {}, {}
    with tempfile.TemporaryDirectory() as tmp:
        for side in ("before", "after"):
            folder = Path(tmp) / side
            folder.mkdir()
            inputs = {}
            for module in MODULES:
                name = f"hearthshell_{module}.py"
                path = f"HearthAV/src/hearthshell/{name}"
                blob = subprocess.check_output(["git", "--no-replace-objects", "show", CASES[side] + ":" + path])
                (folder / name).write_bytes(blob)
                inputs[name] = sha(blob)
            out = subprocess.check_output([sys.executable, "-IBS", str(HERE), str(folder.resolve())], cwd=folder)
            observations[side] = json.loads(out)
            records[side] = {"commit": CASES[side], "inputs": inputs, "outputs_sha256": digest(observations[side])}
    assert observations["before"] == observations["after"]
    a, b = [value["inputs"] for value in records.values()]
    assert [name for name in a if a[name] != b[name]] == ["hearthshell_gate.py"]
    return {"cases_sha256": sha(INPUT), "review_sha256": sha(HERE.read_bytes()),
            "revisions": records, "shared": observations["after"]}


if __name__ == "__main__":
    if len(sys.argv) == 1:
        print(json.dumps(compare(), indent=2, sort_keys=True))
    else:
        assert Path.cwd() == Path(sys.argv[1])
        sys.path.insert(0, str(Path.cwd()))
        import hearthshell_gate as gate
        import hearthshell_parser as parser
        print(json.dumps(worker()))
