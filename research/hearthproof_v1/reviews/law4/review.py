"""Reproduce the independent functional comparison from the repository root."""

import ast
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from controls import canonical, digest, inventory, rust_cases, shell_cases

BASE = "b68164fa9272130dcae3da68a985ad665012b973"
HEAD = "6041cee670ec769768b95f9844b3054f9e5d0e89"
HISTORY = "research/hearthproof_v1/history"


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], timeout=45)


def stage(revision, dest):
    """Only stage Python dependencies and Rust text, using the named Git objects."""
    paths = ["HearthAV/src/hearthshell/hearthshell_" + x + ".py"
             for x in ("words", "ast", "parser", "lex", "gate", "gate_rules")]
    paths.extend("HearthAV/src/scanning/" + x + ".py"
                 for x in ("hearthprobe_deep_rules", "hearthprobe_explain", "inspection"))
    paths.extend("HearthAV/tools/arch/" + x + ".py"
                 for x in ("extract_rust", "__init__", "cache_store"))
    paths.extend(git("ls-tree", "-r", "--name-only", revision, "--", "HearthAV/core")
                 .decode().splitlines())
    paths = [x for x in paths if not x.startswith("HearthAV/core/") or x.endswith((".rs", "/Cargo.toml"))]
    inputs = {}
    references = [HISTORY + "/" + s for s in ("parser_check.py", "snapshots.py", "grading.py",
                                                  "test_parser_check.py", "short_commands.json", "parser_reference.json")]
    references.extend(x for x in git("ls-tree", "-r", "--name-only", HEAD, "--", "HearthAV/tools/audit_lab")
                      .decode().splitlines() if x.endswith(".py"))
    for name in sorted(paths + references):
        if Path(name).is_absolute() or ".." in Path(name).parts:
            raise ValueError(name)
        raw = git("show", (HEAD if name in references else revision) + ":" + name)
        target = dest / name
        target.parent.mkdir(exist_ok=True, parents=True)
        target.write_bytes(raw)
        inputs[name] = digest(raw)
    return {"paths": len(inputs), "paths_sha256": digest(canonical(inputs)),
            "reference_sha256": digest(canonical({p: inputs[p] for p in references})),
            "python_sha256": {p: v for p, v in inputs.items() if p.endswith(".py") and p not in references}}


def lex(text, parser):
    ctx = parser._ParseContext()
    reader = parser._BashLexer(text, ctx, 0)
    tokens = []
    for _ in range(65_538):
        tok = reader.next_token()
        tokens.append(vars(tok))
        if tok.kind == "EOF":
            break
    else:
        raise AssertionError("no EOF")
    return {"tokens": tokens, "anomalies": ctx.anomalies, "count": ctx.token_count,
            "comments": [x.to_dict() for x in ctx.comments], "budget": ctx.budget_exceeded}


def shell_observation(text, expected, parser, gate, display):
    lexical = lex(text, parser)
    tree = parser.parse_bash(text)
    decision = gate.classify_clipboard_text(text)
    normal = gate.normalize_broken_paste(text)
    observed = {"lexer": lexical, "script": tree.to_dict(), "gate": decision.to_dict(),
                "normalization": normal, "segments": gate.extract_cli_segments(text),
                "display": display(text), "bool": gate.looks_like_bash(text)}
    checks = {}
    if "token" in expected:
        first, *_, last, eof = lexical["tokens"]
        checks["token"] = (first["value"], last["value"], last["offset"], last["line"]) == expected["token"]
    if "quotes" in expected:
        prefix, tail = expected["quotes"]
        unclosed = len(tail) < 2 or not tail.endswith("'")
        checks["quotes"] = tree.statements[0].words[0].parts == [
            parser.LiteralPart(prefix), parser.SingleQuotedPart("meadow"),
            parser.SingleQuotedPart(tail[1:] if unclosed else tail[1:-1])
        ] and tree.parse_anomalies == (["UNCLOSED_SINGLE_QUOTE"] if unclosed else [])
    if "veto" in expected:
        label, present = expected["veto"]
        checks["veto"] = (label in decision.vetoes) == present
    if "joined" in expected:
        checks["joined"] = normal[0] == expected["joined"]
    if "lexer_budget" in expected:
        checks["lexer_budget"] = lexical["budget"] is expected["lexer_budget"]
    if "budget" in expected:
        checks["budget"] = tree.budget_exceeded is expected["budget"]
    return observed, checks, {"budget": tree.budget_exceeded, "anomalies": tree.parse_anomalies,
                              "vetoes": decision.vetoes}


def rust_observation(text, expected, rust):
    rel = "src/garden.rs"
    metrics = rust.analyze_rust_source(text, rel=rel)
    stripped, _ = rust._strip_rust_with_status(text)
    checks = {}
    spans = {}
    if expected:
        size, first = expected["size"], expected["first"]
        for cutoff in sorted({3, 299, 300, 301, size - 1, size, size + 1}):
            rows = rust._scan_rust_long_functions(stripped, rel, threshold=cutoff)
            spans[cutoff] = rows
            want = [{"name": "season", "file": rel, "loc": size, "line": first,
                     "end_line": first + size - 1}] if size >= cutoff else []
            checks[str(cutoff)] = rows == want
        checks["metrics"] = metrics["long_functions"] == spans[300]
    return {"metrics": metrics, "spans": spans}, checks, {"spans": spans}


def public_controls(parser, gate, display):
    """Compare against the registered public input sets, separately from the review controls."""
    directory = Path.cwd() / HISTORY
    sys.path.insert(0, str(directory))
    import parser_check
    reference = json.loads((directory / "parser_reference.json").read_bytes())
    cases = defaultdict(list)
    cases["AM-23"] = ["'" * 96000, "(" * 48000 + ")" * 48000, "a" + "\u0301" * 64000 + "b" + "\u0308" * 64000,
                      "curl " + "/" * 128000 + "x", "{" * 64000 + "}" * 64000]
    for label, text in parser_check.controls():
        cases[label].append(text)
    inputs = set()
    for label, values in cases.items():
        hashes = [sha256() for i in range(4)]
        for text in values:
            inputs.add(digest(text.encode()))
            record = (text, gate.classify_clipboard_text(text).to_dict(), parser.parse_bash(text).to_dict(), display(text))
            for h, value in zip(hashes, record, strict=True):
                h.update(canonical(value) + b"\n")
        calculated = dict(zip(("input", "gate", "parse", "display"), (h.hexdigest() for h in hashes)))
        if {"count": len(values), **calculated} != reference[label]:
            raise ValueError("public reference mismatch for " + label)
    sample = json.loads((directory / "short_commands.json").read_bytes())
    short = [[gate.classify_clipboard_text(t).to_dict(), parser.parse_bash(t).to_dict(), display(t)]
             for t in sample["commands"]]
    checksums = {row["sha256"] for records in sample["observations"].values() for row in records}
    if {digest(canonical(short))} != checksums:
        raise ValueError("short output checksum mismatch")
    source = ast.parse((directory / "test_parser_check.py").read_text(encoding="utf-8"))
    lines, = [ast.literal_eval(node.value) for node in ast.walk(source) if isinstance(node, ast.Assign)
              and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "lines"]
    docs = {"\n".join(t) for t in product(lines, repeat=3)}
    fresh = {digest(t.encode()) for _, t, _ in shell_cases()}
    comparison = {"registered": inputs, "document_triples": {digest(t.encode()) for t in docs},
                  "short": {digest(t.encode()) for t in sample["commands"]}}
    return {"registered_reproduced": sum(map(len, cases.values())), "short_reproduced": len(short),
            "registered_hash": digest(canonical(reference)), "short_hash": digest(canonical(short)),
            "by_cohort": {key: {"distinct": len(v), "overlap_with_fresh": sorted(fresh & v)}
                          for key, v in comparison.items()}}


def worker():
    root = Path.cwd() / "HearthAV"
    sys.path[:0] = [str(root / path) for path in ("src/hearthshell", "src/scanning", "tools")]
    import hearthshell_gate as gate
    import hearthshell_parser as parser
    import hearthprobe_deep_rules as display
    from arch import extract_rust as rust

    if display._hp_sanitize_display_text is None:
        raise RuntimeError("unexpected fallback")
    rows, errors = {}, []
    totals = Counter()
    for cohort, cases in (("shell", shell_cases), ("rust", rust_cases)):
        for idx, (group, value, expected) in enumerate(cases(), 1):
            if cohort == "shell":
                outputs, checks, details = shell_observation(value, expected, parser, gate, display.sanitize_display_text)
            else:
                outputs, checks, details = rust_observation(value, expected, rust)
            totals[cohort + "_checks"] += len(checks)
            bad = [k for k, passed in checks.items() if not passed]
            if bad:
                errors.append({"cohort": cohort, "group": group, "index": idx, "input_sha256": digest(value.encode()),
                               "failed_checks": bad, "expected": expected, "observed": details})
            hashes = {key: digest(canonical(obj)) for key, obj in outputs.items()}
            rows.setdefault(group, []).append([digest(value.encode()), hashes])
    files = {p.as_posix(): rust.analyze_rust_source(p.read_text(encoding="utf-8"), rel=p.as_posix())
             for p in sorted(Path("HearthAV/core").rglob("*.rs"))}
    crates, info = rust.extract_rust_workspace(root, root.parent, cache=None)
    public = public_controls(parser, gate, display.sanitize_display_text)
    return {"rows": rows, "check_totals": totals, "absolute_misses": errors, "public": public,
            "workspace": {"file_count": len(files), "long_count": sum(len(x["long_functions"]) for x in files.values()),
                          "file_metrics_sha256": digest(canonical(files)), "uncached_info": info,
                          "uncached_crates_sha256": digest(canonical(crates))}}


def compare(base=BASE, head=HEAD):
    results, raw = {}, {}
    git("merge-base", "--is-ancestor", base, head)
    cases = {"shell": inventory(shell_cases), "rust": inventory(rust_cases)}
    if cases != json.loads((HERE / "inventory.json").read_bytes()):
        raise ValueError("frozen cases changed")
    for rev in (base, head):
        with tempfile.TemporaryDirectory() as scratch:
            staged = stage(rev, Path(scratch))
            run = subprocess.check_output([sys.executable, "-IBS", str(Path(__file__).resolve()), "--worker"],
                                          cwd=scratch, timeout=150)
        observed = json.loads(run)
        raw[rev] = observed.pop("rows")
        groups = {}
        for label, rows in raw[rev].items():
            groups[label] = {"count": len(rows), "paired_outputs_sha256": digest(canonical(rows))}
        results[rev] = {**observed, "staged": staged, "groups": groups}
    diffs = []
    if raw[base].keys() != raw[head].keys():
        raise ValueError("different groups")
    for label, rows in raw[base].items():
        for i, (a, b) in enumerate(zip(rows, raw[head][label], strict=True), 1):
            if a[0] != b[0]:
                raise ValueError("input drift")
            if a[1] != b[1]:
                diffs.append({"group": label, "within_group": i, "before": a, "after": b})
    return {"python": platform.python_version(), "base": base, "candidate": head,
            "controls_sha256": digest((HERE / "controls.py").read_bytes()),
            "results": results, "differences": diffs,
            "workspace_match": results[base]["workspace"] == results[head]["workspace"]}


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        print(canonical(worker()).decode())
    else:
        receipt = compare()
        print(json.dumps(receipt, indent=2, sort_keys=True))
        sys.exit(int(bool(receipt["differences"]) or not receipt["workspace_match"]))
