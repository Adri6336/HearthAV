#!/usr/bin/env python3
"""Independent AM-23 stage timings and whole-output comparison on fixed public inputs."""

from __future__ import annotations

from contextlib import ExitStack
import hashlib
import itertools
import json
from pathlib import Path
from statistics import median
import sys
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from snapshots import ANCHOR, ORDER, SIDES, invoke, pair, require
from grading import CASES, encode, schema, validate_metadata

STAGES = ("gate", "parse", "display")
PAIRS = ORDER * 2
REFERENCE = Path(__file__).with_name("parser_reference.json")


def controls():
    """Exercise scanner boundaries with inert text. No shell is ever invoked."""
    for size in range(5):
        for letters in itertools.product("a{},.'\\$", repeat=size):
            yield "short", "".join(letters)
    tails = (" ", "\t", "\n", ";", "&", "|", "(", ")", "<", ">", "\\ ", "\\\n", "\\",
             "'x'", "'x''y'", "'x''", '"x"', '"$v"', "$v", "$((2+3))", "$(echo x)",
             "\x24{x:-v}", "$'x'", "\x60echo x\x60", "<(echo x)", ">(echo x)", "#x", "2>log",
             "[ab]", "*?", "{a,b}", "{a..d}", r"\{a,b}", "{a,{b,c}}", "{", "}")
    for prefix in ("foo", "1", "μ", "{hello}", "''", "ab" * 1024, "{" * 1024 + "}" * 1024):
        for tail in tails:
            yield "syntax", "echo " + prefix + tail + "z\n# end"
    for char in ("\u00a0", "\u2005", "\u200b", "\u202f", "\u2060", "\ufeff", "\u00ad",
                 "\u2018", "\u2019", "\u201a", "\u201c", "\u201d", "\u201e", "\u3000", "\r", "\0"):
        for before in ("", "echo ", "echo a" + "\u0301" * 256):
            yield "normalization", before + char + "x"
    for length in (262143, 262144, 262145):
        yield "budgets", "a" * length
        yield "budgets", "x" * (length - 2) + "é"
    for text in ("echo " + "x " * 2049, "echo " + "$(echo x)" * 66, "a" * 65536 + "'x''y'$v",
                 "'" * 8191, "{a..z}" * 500, "x" * 8192 + "\\\nq\n# comment",
                 "echo <<'END'\n{a,b}\nEND\n", "echo " + "{" * 8192 + "}" * 8192 + "$v"):
        yield "budgets", text


def instrument(probe, modules):
    """Time the three calls in the actual probe. No timing patches enter an S1 process."""
    inputs, times = [], {s: [] for s in STAGES}

    def timer(fn, stage):
        def timed(text):
            if stage == "gate":
                inputs.append(text)
            start = time.perf_counter_ns()
            result = fn(text)
            times[stage].append(time.perf_counter_ns() - start)
            return result
        return timed

    with ExitStack() as stack:
        for stage, (module, name) in zip(STAGES, modules, strict=True):
            stack.enter_context(patch.object(module, name, timer(getattr(module, name), stage)))
        details = probe._probe_am23_pbtc(probe._catalog_index())["details"]
    require(not details["timeouts"] and not details["crashes"]
            and [c["bomb"] for c in details["cases"]] == list(CASES), "failed diagnostic probe")
    rows = list(zip(inputs, *times.values(), strict=True))
    require(len(rows) == len(CASES), "missing stage")
    return inputs, {name: dict(zip(STAGES, row[1:])) for name, row in zip(CASES, rows)}


def fingerprints(inputs, modules):
    """Hash JSON lines including the complete public AST, warnings and flags."""
    gate, parse, display = [getattr(m, name) for m, name in modules]
    result = {}
    cases = itertools.chain((("AM-23", value) for value in inputs), controls())
    for group, items in itertools.groupby(cases, key=lambda pair: pair[0]):
        digests = {key: hashlib.sha256() for key in ("input", *STAGES)}
        count = 0
        for _, text in items:
            values = (text, gate(text).to_dict(), parse(text).to_dict(), display(text))
            for digest, value in zip(digests.values(), values):
                digest.update(encode(value) + b"\n")
            count += 1
        result[group] = {"count": count, **{k: h.hexdigest() for k, h in digests.items()}}
    return result


def worker(action):
    from audit_lab import probes_langsec as probe
    probe._ensure_hearthav_src_paths(Path.cwd())
    import hearthshell_gate
    import hearthshell_parser
    import hearthprobe_deep_rules

    modules = [(hearthshell_gate, "classify_clipboard_text"), (hearthshell_parser, "parse_bash"),
               (hearthprobe_deep_rules, "sanitize_display_text")]
    for mod, _ in modules:
        require(Path(mod.__file__).resolve().is_relative_to(Path.cwd() / "HearthAV/src"),
                "wrong product import")
    inputs, times = instrument(probe, modules)
    return times if action == "time" else fingerprints(inputs, modules)


def collect(candidate):
    def run(root, action):
        result = invoke(root, sys.executable, "-IBS", str(Path(__file__).resolve()), action)
        result.check_returncode()
        return json.loads(result.stdout)

    with pair(ANCHOR, candidate) as (metadata, roots):
        outputs = {s: run(roots[s], "outputs") for s in SIDES}
        rows = [{"block": block, "side": s, "nanoseconds": run(roots[s], "time")}
                for block, sides in enumerate(PAIRS, 1) for s in sides]
        return {"metadata": metadata, "fingerprints": outputs, "profiles": rows,
                "diagnostic_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}


def regrade(data, candidate):
    validate_metadata(data["metadata"], ANCHOR, candidate)
    require(data["diagnostic_sha256"] == hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "different diagnostic")
    outputs = data["fingerprints"]
    require(encode(outputs["before"]) == encode(schema.read_bounded_json(REFERENCE)),
            "different pre-change controls")
    require(encode(outputs["before"]) == encode(outputs["after"]), "parser or gate output changed")
    schedule = [(block, s) for block, sides in enumerate(PAIRS, 1) for s in sides]
    samples = {s: [] for s in SIDES}
    seen = set()
    for row, (block, s) in zip(data["profiles"], schedule, strict=True):
        times = row["nanoseconds"]
        require(row["side"] == s and type(row["block"]) is int and row["block"] == block
                and set(times) == set(CASES) and encode(times) not in seen,
                "wrong order or input")
        seen.add(encode(times))
        for spans in times.values():
            require(set(spans) == set(STAGES) and all(type(t) is int and t > 0 for t in spans.values()),
                    "invalid timing")
        samples[s].append(times)
    return {s: {case: {stage: round(median(r[case][stage] for r in samples[s]) / 1e6, 3)
                       for stage in STAGES} for case in CASES} for s in SIDES}


def main(args):
    if args in (["outputs"], ["time"]):
        print(json.dumps(worker(args[0]), allow_nan=False))
        return
    if len(args) != 3 or args[0] not in ("capture", "verify"):
        raise SystemExit("usage: parser_check.py capture|verify CANDIDATE_SHA FILE")
    action, candidate, filename = args
    path = Path(filename)
    if action == "capture":
        require(not path.exists() and not path.is_symlink(), "choose a new receipt")
        data = collect(candidate)
        with path.open("x") as out:
            json.dump(data, out, indent=2, sort_keys=True, allow_nan=False)
            out.write("\n")
    print(json.dumps(regrade(schema.read_bounded_json(path), candidate), indent=2))


if __name__ == "__main__":
    main(sys.argv[1:])
