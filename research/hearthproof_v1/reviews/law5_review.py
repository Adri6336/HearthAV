"""Replay the frozen, offline Law 5 functional comparison from a repository root."""
from __future__ import annotations

import ast
from collections import Counter, defaultdict
from dataclasses import asdict
import io
import itertools
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import unicodedata

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from law5_cases import all_pairs, canonical, digest, manifest

BASE = "b68164fa9272130dcae3da68a985ad665012b973"
CANDIDATE = "6041cee670ec769768b95f9844b3054f9e5d0e89"
MANIFEST = "259047001d15611b5e473a28cc17a19dd344c442fc5dba3a4c7044d60b9312fe"
GENERATOR = "5cee5479287cd258040006ae45ec7c33522b3db8fffc4d8c698c8ddf31c571ee"
HISTORY = "research/hearthproof_v1/history"
IMPORTS = ("HearthAV/src/hearthshell", "HearthAV/tools/arch",
           "HearthAV/src/scanning/hearthprobe_deep_rules.py", "HearthAV/src/scanning/hearthprobe_explain.py",
           "HearthAV/src/scanning/inspection.py")
PUBLISHED = ("HearthAV/tools/audit_lab", "HearthAV/tests/hearthshell", "HearthAV/tests/docs",
             "HearthAV/core/crates", "HearthAV/core/bins", HISTORY)
RUST_PATH = "src/cloth.rs"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def export(revision, root):
    args = ["git", "--no-replace-objects", "archive", revision, "--", *IMPORTS]
    if revision == CANDIDATE:
        args.extend(PUBLISHED)
    data = subprocess.check_output(args, timeout=60)
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for entry in archive:
            path = Path(entry.name)
            require(not path.is_absolute() and ".." not in path.parts, "invalid path")
            if not entry.isfile() or path.suffix not in (".py", ".rs", ".json"):
                continue
            out = root / path
            out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with out.open("xb") as file:
                file.write(archive.extractfile(entry).read())


def shape(text):
    return re.sub(r"\w+", "W", unicodedata.normalize("NFKC", text.strip()))


def am23_strings(node):
    # Read only static strings and their literal repetition/concatenation.
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp):
        if isinstance(node.op, ast.Add):
            return am23_strings(node.left) + am23_strings(node.right)
        if isinstance(node.op, ast.Mult) and isinstance(node.right, ast.Constant):
            n = node.right.value
            require(type(n) is int and 0 <= n <= 262144, "unexpected length")
            return am23_strings(node.left) * n
    raise ValueError("unknown AM-23 construction")


def overlap(root):
    history = root / HISTORY
    sys.path.insert(0, str(history))
    from parser_check import controls
    values = defaultdict(list)
    for name, item in controls():
        values[name].append(item)
    probe = root / "HearthAV/tools/audit_lab/probes_langsec.py"
    fn, = (node for node in ast.parse(probe.read_bytes()).body
           if isinstance(node, ast.FunctionDef) and node.name == "_probe_am23_pbtc")
    items, = (n.value for n in fn.body if isinstance(n, ast.Assign) and n.targets[0].id == "bombs")
    values["AM-23"] = [am23_strings(node.elts[1]) for node in items.elts]
    reference = json.loads((history / "parser_reference.json").read_bytes())
    require(values.keys() == reference.keys(), "public groups")
    for name, rows in values.items():
        require(len(rows) == reference[name]["count"] and
                digest(b"".join(canonical(v) + b"\n" for v in rows)) == reference[name]["input"],
                f"public input mismatch {name}")
    published = {"historical_controls": list(itertools.chain.from_iterable(values.values())),
                 "short_commands": json.loads((history / "short_commands.json").read_bytes())["commands"]}
    counts = {}
    for group in ("docs", "hearthshell"):
        tests = list((root / "HearthAV/tests" / group).rglob("*.py"))
        counts[group] = len(tests)
        published[group + "_constants"] = [n.value for p in tests for n in ast.walk(ast.parse(p.read_bytes()))
                                          if isinstance(n, ast.Constant) and type(n.value) is str]
    published["workspace_rust"] = [p.read_bytes().decode() for d in ("crates", "bins")
                                   for p in (root / "HearthAV/core" / d).rglob("*.rs")]
    inputs = [s for pair in all_pairs() for s in (pair.left, pair.right)]
    distinct, shapes = set(inputs), [shape(s) for s in inputs]
    summary, known_shapes = {}, set()
    for group, strings in published.items():
        forms = {shape(s) for s in strings}
        known_shapes.update(forms)
        summary[group] = dict(entries=len(strings), unique=len(set(strings)),
                              exact=len(distinct.intersection(strings)),
                              shape_inputs=sum(s in forms for s in shapes),
                              shape_types=len(set(shapes) & forms))
    return dict(python_tests=counts, distinct_reviewer_shapes=len(set(shapes)), comparisons=summary,
                shared_shape_inputs=sum(s in known_shapes for s in shapes),
                shared_shape_types=len(set(shapes) & known_shapes))


def text_result(text):
    import hearthshell_ast as model
    import hearthshell_gate as gate
    import hearthshell_parser as parser
    from hearthprobe_deep_rules import sanitize_display_text

    tree = parser.parse_bash(text).to_dict()
    from_bytes = parser.parse_bash(text.encode()).to_dict()
    require(tree == from_bytes, "str/UTF-8 parse mismatch")
    decision = gate.classify_clipboard_text(text).to_dict()
    # Standalone lexer stream includes offsets and whitespace. Parser covers heredoc state.
    ctx = model._ParseContext()
    lexer = parser._BashLexer(text, ctx, 0)
    tokens = []
    for _ in range(model.MAX_TOKENS + 2):
        token = lexer.next_token()
        tokens.append(asdict(token))
        if token.kind == "EOF":
            break
    else:
        raise ValueError("incomplete token stream")
    return {"ast": tree, "gate": decision, "lex": [tokens, ctx.anomalies, [asdict(c) for c in ctx.comments]],
            "normalize": gate.normalize_broken_paste(text), "segments": gate.extract_cli_segments(text),
            "display": sanitize_display_text(text)}


def rust_result(src, threshold):
    from arch import extract_rust as rust
    raw = rust.strip_rust_comments_and_strings(src)
    scan = rust._scan_rust_long_functions
    spans = scan(raw, RUST_PATH, threshold)
    require(spans == scan(raw, RUST_PATH, threshold, rust._build_brace_map(raw)), "brace map mismatch")
    return {"metrics": rust.analyze_rust_source(src, RUST_PATH), "spans": spans}


def control(pair, a, b):
    check = pair.check
    if check.startswith("span:"):
        _, name, offset = check.split(":")
        for result, span in ((a, pair.threshold - 1), (b, pair.threshold)):
            row = dict(name=name, file=RUST_PATH, line=int(offset), end_line=int(offset) + span - 1, loc=span)
            if (result["spans"] != ([row] if span >= pair.threshold else []) or
                    result["metrics"]["long_functions"] != ([row] if span >= 300 else [])):
                return False
        return True
    if check == "extra_empty_quote":
        x, y = [r["ast"]["statements"][0]["words"][-1]["parts"] for r in (a, b)]
        return y == x[:-1] + [{"type": "SingleQuotedPart", "text": ""}, x[-1]]
    if check == "byte_limit":
        return (not a["ast"]["budget_exceeded"] and b["ast"]["budget_exceeded"] and
                "TRUNCATED_OVER_256KIB" in b["ast"]["parse_anomalies"] and b["gate"]["vetoes"] == ["unreviewable"])
    if check in ("python", "rust", "tsv", "math"):
        label = {"python": "source_code_python", "rust": "source_code_rust",
                 "tsv": "tsv_table", "math": "math_equations"}[check]
        actual = [label in v["gate"]["vetoes"] for v in (a, b)]
        return actual == ([False, True] if check in ("python", "rust") else [True, False])
    x, y = [r["normalize"][0] for r in (a, b)]
    if check == "reverse":
        return x.splitlines() == y.splitlines()[::-1]
    if check == "trim_normalized":
        return x.splitlines() == [s.rstrip() for s in y.splitlines()]
    require(check == "same_normalized", "unknown oracle")
    return x == y


def worker(reverse):
    root = Path.cwd() / "HearthAV"
    sys.path[:0] = [str(root / d) for d in ("src/hearthshell", "src/scanning", "tools")]
    cases = list(all_pairs())
    if reverse:
        cases.reverse()
    rows, checks, failures, effects = {}, Counter(), [], Counter()
    for pair in cases:
        items = [pair.left, pair.right]
        if reverse:
            items.reverse()
        sides = [rust_result(t, pair.threshold) if pair.threshold else text_result(t) for t in items]
        if reverse:
            sides.reverse()
        rows[pair.name] = [{name: digest(canonical(value)) for name, value in r.items()} for r in sides]
        for key, value in rows[pair.name][0].items():
            effects[key] += int(value != rows[pair.name][1][key])
        if pair.check != "parity":
            checks[pair.check.partition(":")[0]] += 1
            if not control(pair, *sides):
                failures.append(pair.name)
    for name, module in list(sys.modules.items()):
        if name.startswith(("arch.", "hearthshell_", "hearthprobe_", "inspection")):
            require(Path(module.__file__).resolve().is_relative_to(root), "non-snapshot module")
    print(json.dumps(dict(rows=rows, checks=checks, failures=sorted(failures), paired_changes=effects)))


def collect():
    results, mismatch, repeats = {}, [], []
    with tempfile.TemporaryDirectory(prefix="law5-") as scratch:
        for rev in (BASE, CANDIDATE):
            export(rev, Path(scratch) / rev)
        public = overlap(Path(scratch) / CANDIDATE)
        for revision, direction in [(BASE, "forward"), (CANDIDATE, "forward"),
                                    (CANDIDATE, "reverse"), (BASE, "reverse")]:
            path = Path(scratch) / revision
            raw = subprocess.check_output([sys.executable, "-IBS", str(Path(__file__).resolve()), direction],
                                          cwd=path, env={"HOME": scratch, "TMPDIR": scratch,
                                                        "PATH": os.defpath, "LC_ALL": "C"}, timeout=120)
            observed = json.loads(raw)
            if revision in results and results[revision] != observed:
                repeats.append(revision)
            else:
                results[revision] = observed
    x, y = (results[rev]["rows"] for rev in (BASE, CANDIDATE))
    require(x.keys() == y.keys() == {case.name for case in all_pairs()}, "missing cases")
    for name in x:
        for i in range(2):
            for key in x[name][i]:
                if x[name][i][key] != y[name][i][key]:
                    mismatch.append([name, i, key, x[name][i][key], y[name][i][key]])
    for result in results.values():
        rows = result.pop("rows")
        stages = sorted({key for values in rows.values() for key in values[0]})
        result["stages"] = {}
        for key in stages:
            pairs = {k: [side[key] for side in values] for k, values in rows.items() if key in values[0]}
            result["stages"][key] = dict(inputs=len(pairs) * 2, sha256=digest(canonical(pairs)))
    report = dict(base=BASE, candidate=CANDIDATE, generator_sha256=GENERATOR, inputs_sha256=MANIFEST,
                  harness_sha256=digest(Path(__file__).read_bytes()), python=sys.version.split()[0],
                  pairs=Counter(k.split("/")[0] for k in x), overlap=public, order="ABba (lowercase reverses inputs)",
                  results=results, mismatches=mismatch, unstable=repeats)
    if sys.argv[1:] == ["--verify"]:
        recorded = json.loads((HERE / "law5_results.json").read_bytes())
        # Different Python versions may encode different Unicode or parser behavior.
        runtime = recorded.pop("python")
        current = report.pop("python")
        require(recorded == report, "recorded result differs from replay")
        print(f"Reproduced all Law 5 results (recorded Python {runtime}, current {current})")
    else:
        print(json.dumps(report, indent=2, sort_keys=True))
    return int(bool(mismatch or repeats or any(result["failures"] for result in results.values())))


if __name__ == "__main__":
    require(digest((HERE / "law5_cases.py").read_bytes()) == GENERATOR, "generator drift")
    require(manifest() == (HERE / "law5_inputs.tsv").read_bytes() and digest(manifest()) == MANIFEST,
            "input set drift")
    if len(sys.argv) == 1 or sys.argv[1:] == ["--verify"]:
        sys.exit(collect())
    require(sys.argv[1:] in (["forward"], ["reverse"]), "run without arguments")
    worker(sys.argv[1] == "reverse")
