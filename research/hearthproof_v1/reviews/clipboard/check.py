#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Compare frozen clipboard outputs and regrade alternating H2b observations."""

import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import random
from statistics import median
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1] / "history"), str(HERE.parent)]
from grading import encode, schema
from law5_cases import text_pairs
from parser_check import controls, REFERENCE
from snapshots import ORDER, ROOT, SIDES, git, invoke, objects, require

REVISIONS = dict(before="f930ee890e415bba4515bedb4c6c2a143cd19fdd",
                 after="4201d1f56537e45b7e04c76ade87e00f8cad7ef2")
CORRECTION = "b8de75e9e2499ec41856c4c77099b188c9fd58ab"
FILES = ("hearthshell_gate.py", "hearthshell_gate_rules.py")
SOURCE = "HearthAV/src/hearthshell/"
RECEIPT = HERE / "timings.json"
LIMIT_NS = 150_000_000
# Match test_hearthshell_gate.py exactly. Only the four classification calls are timed.
H2B = {
    "whitespace": "a" + " \t" * 25_000 + "!\n  color: blue;\n}",
    "operators": "echo x\n" + "| y\n" * 35_000,
    "paths": "curl https://drop.example/\n" + "p/\n" * 50_000,
    "mixed": ("x\u0430 " * 5 + "\n") * 8_000,
}
COUNTS = {"AM-23": 5, "short": 4681, "syntax": 252, "normalization": 48, "budgets": 14,
          "published": 504, "triples": 24 ** 3, "runs": 1800, "H2b": 4}
FIELDS = ("input", "gate", "normalize", "segments")


def inputs():
    """Reuse the five public audit strings, historical controls and published reviewer pairs."""
    for text in ("'" * 96_000, "(" * 48_000 + ")" * 48_000,
                 "a" + "\u0301" * 64_000 + "b" + "\u0308" * 64_000,
                 "curl " + "/" * 128_000 + "x", "{" * 64_000 + "}" * 64_000):
        yield "AM-23", text
    yield from controls()
    for pair in text_pairs():
        yield "published", pair.left
        yield "published", pair.right
    fragments = ("", "  ", "text", "p/", " p/ ", "\t p/", "| cat ", "&& x", "|| x/",
                 " | a | b |", "echo x", "echo https://example.invalid/", "-o name/", " -o name/",
                 "│ echo a │", "~~~", "~~~txt", "$ echo foo", "\u200b", "x\u0430", " -O /",
                 "\u200e", "x: |\n  $ test", "\x00")
    for rows in itertools.product(fragments, repeat=3):
        yield "triples", "\n".join(rows)
    rng = random.Random(295)
    for _ in range(COUNTS["runs"]):
        rows = rng.choices(fragments, k=rng.randint(1, 7))
        yield "runs", "\n".join(line for line in rows for _ in range(rng.randint(1, 9)))
    for text in H2B.values():
        yield "H2b", text


def fingerprints(gate):
    summary = {}
    for name, group in itertools.groupby(inputs(), key=lambda case: case[0]):
        hashes = {field: hashlib.sha256() for field in FIELDS}
        count = 0
        for _, text in group:
            outputs = (text, gate.classify_clipboard_text(text).to_dict(),
                       gate.normalize_broken_paste(text), gate.extract_cli_segments(text))
            for digest, value in zip(hashes.values(), outputs, strict=True):
                digest.update(encode(value) + b"\n")
            count += 1
        summary[name] = {"count": count, **{key: d.hexdigest() for key, d in hashes.items()}}
    return summary


def timed(gate):
    digest = hashlib.sha256()
    rows = []
    for name, text in H2B.items():
        start = time.perf_counter_ns()
        cpu = time.process_time_ns()
        decision = gate.classify_clipboard_text(text)
        cpu = time.process_time_ns() - cpu
        elapsed = time.perf_counter_ns() - start
        digest.update(encode(decision.to_dict()) + b"\n")
        rows.append({"case": name, "wall_ns": elapsed, "cpu_ns": cpu})
    return {"gate": digest.hexdigest(), "samples": rows}


def worker(action, side):
    """Only load the two pinned modules, inside a fresh isolated interpreter."""
    revision = CORRECTION if side == "corrected" else REVISIONS[side]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp).resolve()
        for filename in FILES:
            (path / filename).write_bytes(git("show", revision + ":" + SOURCE + filename))
        sys.path.insert(0, str(path))
        import hearthshell_gate
        import hearthshell_gate_rules
        for module in (hearthshell_gate, hearthshell_gate_rules):
            require(Path(module.__file__).resolve().parent == path, "unexpected product source")
        return (timed if action == "time" else fingerprints)(hearthshell_gate)


def run(action, side):
    result = invoke(ROOT, sys.executable, "-IBS", str(Path(__file__).resolve()), "--worker", action, side)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors="replace")[:1500])
    return json.loads(result.stdout)


def provenance():
    paths = [SOURCE + name for name in FILES] + ["HearthAV/tests/hearthshell/test_hearthshell_gate.py"]
    return {"revisions": REVISIONS,
            "sources": {s: objects(rev, paths) for s, rev in REVISIONS.items()},
            "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}


def compare():
    values = {s: run("outputs", s) for s in SIDES}
    check_outputs(values)
    return values


def check_outputs(values):
    require(set(values) == set(SIDES) and encode(values["before"]) == encode(values["after"]),
            "clipboard outputs differ")
    outputs = values["before"]
    require(set(outputs) == set(COUNTS), "missing controls")
    reference = schema.read_bounded_json(REFERENCE)
    for name, count in COUNTS.items():
        row = outputs[name]
        require(set(row) == {"count", *FIELDS} and type(row["count"]) is int and row["count"] == count,
                "wrong control count or fields")
        for field in FIELDS:
            value = row[field]
            require(len(value) == 64 and all(c in "0123456789abcdef" for c in value), "invalid digest")
    for name, expected in reference.items():
        require(all(outputs[name][k] == expected[k] for k in ("input", "gate", "count")),
                "historical reference changed")
    cases = b"".join(encode(text) + b"\n" for text in H2B.values())
    require(outputs["H2b"]["input"] == hashlib.sha256(cases).hexdigest(), "different H2b input")


def schedule():
    return [(block, s) for block, sides in enumerate(ORDER, 1) for s in sides]


def capture():
    record = {"provenance": provenance(), "python": platform.python_version(),
              "affinity": sorted(os.sched_getaffinity(0)), "outputs": compare(), "runs": []}
    for block, side in schedule():
        record["runs"].append({"block": block, "side": side, **run("time", side)})
    return record


def verify(record):
    require(record["provenance"] == provenance(), "different inputs or runner")
    check_outputs(record["outputs"])
    require(len(record["runs"]) == len(schedule()), "missing run")
    samples = {s: {case: [] for case in H2B} for s in SIDES}
    seen = set()
    for row, (block, side) in zip(record["runs"], schedule(), strict=True):
        require(type(row["block"]) is int and row["block"] == block and row["side"] == side,
                "wrong process order")
        require(row["gate"] == record["outputs"][side]["H2b"]["gate"], "timed decision changed")
        require([item["case"] for item in row["samples"]] == list(H2B), "wrong H2b cases")
        require(encode(row["samples"]) not in seen, "duplicate run")
        seen.add(encode(row["samples"]))
        for item in row["samples"]:
            require(all(type(item[key]) is int and item[key] > 0 for key in ("wall_ns", "cpu_ns")),
                    "invalid time")
            samples[side][item["case"]].append(item)
    return samples


def report(samples):
    print(f"{sum(COUNTS.values()):,} inputs agree across all three calls.")
    for side, cases in samples.items():
        for case, rows in cases.items():
            wall = [r["wall_ns"] for r in rows]
            cpu = [r["cpu_ns"] for r in rows]
            print(f"{side} {case} medians {median(wall)/1e6:.2f} ms elapsed, {median(cpu)/1e6:.2f} ms CPU, "
                  f"{sum(t >= LIMIT_NS for t in wall)}/{len(rows)} missed the elapsed limit")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--worker", nargs=2, help=argparse.SUPPRESS)
    actions.add_argument("--capture", type=Path, metavar="NEW_JSON")
    actions.add_argument("--replay", action="store_true", help="also recompute all untimed fingerprints")
    args = parser.parse_args()
    if args.worker:
        print(json.dumps(worker(*args.worker)))
        return
    if args.capture:
        require(not os.path.lexists(args.capture), "choose a new receipt")
        record = capture()
        with args.capture.open("x") as out:
            print(json.dumps(record, sort_keys=True, indent=2, allow_nan=False), file=out)
    else:
        record = schema.read_bounded_json(RECEIPT)
    samples = verify(record)
    if args.replay:
        require(encode(compare()) == encode(record["outputs"]), "recorded outputs differ from fresh run")
    report(samples)


if __name__ == "__main__":
    main()
