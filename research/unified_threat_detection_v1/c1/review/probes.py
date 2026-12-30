"""Post-freeze C1 regression pairs. No reserved family data or scoring features."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))
from challenge import digest, frozen, line
from h8_truth import PLANES, project
from score import read_replies

LOCK = "57e61fd8318c7ac8e0d8ac4ed7160233bb87a692"
BASE = "research/unified_threat_detection_v1/c1"
UNKNOWN = {"status": "unknown"}
INVALID = {"status": "invalid"}


def history(slot):
    """A diamond of operations and an independent diamond of report parents."""
    def handle(name):
        return sha256(f"c1-regressions-v1/{slot}/{name}".encode()).hexdigest()[:16]

    def ordered(names):
        return sorted(map(handle, names))

    plane = list(PLANES)[slot % len(PLANES)]
    phase, fact = PLANES[plane]
    nodes = []
    # Both t relays share a root. Only the final relay misses the deadline.
    for index, (label, op, parents, origins) in enumerate((
        ("a", "q", "", "A"), ("b", "r", "", "B"), ("c", "s", "", "C"),
        ("x", "t", "", "X"), ("y", "t", "", "Y"),
        ("m", "t", "xy", "XY"), ("n", "t", "mx", "XY"),
    )):
        event = {"q": 71, "r": 82, "s": 82, "t": 94}[op]
        nodes.append({
            "id": handle(label), "op": handle(op), "plane": plane,
            "subject": [handle("epoch"), 901, 14], "object": [handle(op + "-object"), 9],
            "event_ns": event, "arrival_ns": 60_050_000_001 if label == "n" else 110 + index,
            "phase": phase, "fact": fact, "value": True, "cue": handle("cue"),
            "origin": None if parents else handle(origins), "parents": ordered(parents),
            "coverage": [40, 120], "roots": ordered(origins), "bin": 0,
            "ready_bin": int(label == "n"),
        })
    graph = {
        "status": "ok", "nodes": sorted(nodes, key=lambda node: node["id"]),
        "edges": sorted([handle(a), "sequence", handle(b)] for a, b in ("qr", "qs", "rt", "st")),
        "reach": sorted([handle(a), handle(b)] for a, b in ("qr", "qs", "rt", "st", "qt")),
        "late": [handle("n")],
    }
    stream = deepcopy(project(0, graph))
    # Deliver repeated, identical evidence on every clean arm. Reverse the
    # last parent order to exercise canonicalization. Neither is a new fact.
    stream["events"][-1]["parents"].reverse()
    stream["events"].append(deepcopy(stream["events"][-1]))
    return stream, graph


def graph_pairs():
    for slot, defect in enumerate(("pid", "version", "interval", "parent", "attribution-cycle",
                                   "disagreement", "plane", "immutable", "endpoint", "order-cycle",
                                   "generation", "delivery-count")):
        stream, truth = history(slot)
        if defect == "delivery-count":
            stream["events"].extend([stream["events"][-1]] * (1024 - len(stream["events"])))
        pair = deepcopy(stream)
        a, b, c, x, y, m, n = pair["events"][:7]
        expected = UNKNOWN
        if defect == "pid":
            a["subject"][1] = 0
        elif defect == "version":
            c["object"][1] = 0
        elif defect == "interval":
            b["coverage"][1] = b["event_ns"]
        elif defect == "parent":
            m["parents"][0] = "missing"
        elif defect == "attribution-cycle":
            m["parents"][0] = n["id"]
            expected = INVALID
        elif defect == "disagreement":
            m["value"] = False
            expected = INVALID
        elif defect == "plane":
            c["plane"] = "unsupported"
        elif defect == "immutable":
            pair["events"][-1]["value"] = False
            expected = INVALID
        elif defect == "endpoint":
            b["deps"][0][0] = "missing"
        elif defect == "order-cycle":
            a["deps"].append([x["op"], "sequence"])
            expected = INVALID
        elif defect == "generation":
            y["subject"][2] = 0
        elif defect == "delivery-count":
            pair["events"].append(n)
        yield ("adapt", defect, "complete"), {"api": "adapt", "args": [stream]}, truth
        yield ("adapt", defect, "defect"), {"api": "adapt", "args": [pair]}, expected


def syntax_pairs():
    branch = ["branch", "read", "write"]
    double = ["seq", branch, branch]
    full = [{"phase": "completed", "effect": effect} for effect in ("write", "read", "read", "write")]
    for label, good, bad, truth in (
        ("operator", [branch], [["unknown", "read", "write"]], ["read", "write"]),
        ("arity", [["seq", "skip", "read"]], [["seq", "skip"]], ["read"]),
        ("depth", [double], [["seq", branch, double]], ["read", "write"]),
        ("leaf", ["skip"], ["idle"], []),
    ):
        yield ("summarize", label, "valid"), {"api": "summarize", "args": good}, truth
        yield ("summarize", label, "unknown"), {"api": "summarize", "args": bad}, None
    for label, good, bad, truth in (
        ("unused-arm", [branch, [0]], [["branch", "read", "unknown"], [0]], ["read"]),
        ("boolean", [branch, [1]], [branch, [True]], ["write"]),
        ("extra", [double, [0, 1]], [double, [0, 1, 0]], ["read", "write"]),
        ("missing", [double, [1, 0]], [double, [1]], ["write", "read"]),
    ):
        yield ("realize", label, "valid"), {"api": "realize", "args": good}, truth
        yield ("realize", label, "unknown"), {"api": "realize", "args": bad}, None
    for index, (field, value) in enumerate((
        ("effect", "unknown"), ("phase", "possible"), ("phase", "attempted"), ("effect", None),
    )):
        good = full[index:]
        bad = [dict(good[0], **{field: value}), *good[1:]]
        yield ("observe", index, "valid"), {"api": "observe", "args": [good]}, [r["effect"] for r in good]
        yield ("observe", index, "unknown"), {"api": "observe", "args": [bad]}, None


def ordered_pairs():
    rows = [*graph_pairs(), *syntax_pairs()]
    rows.sort(key=lambda row: sha256(b"post-freeze-v1/" + line(row[1])).digest())
    prior = {line(task) for _, task, _ in frozen()}
    overlap = [key for key, task, _ in rows if line(task) in prior]
    if len(rows) != 48 or len({line(task) for _, task, _ in rows}) != 48:
        raise ValueError("incorrect probe count or repetition")
    if len(overlap) != 12 or any(key[2] != "valid" for key in overlap):
        raise ValueError("unexpected overlap with the public enumeration")
    return rows


def replay(tasks):
    """Run only the pinned adapter code on data in a separate host process."""
    launch = """import sys
sys.path.insert(0, sys.argv[1])
from wire import answer, canonical, request
for row in sys.stdin.buffer:
    sys.stdout.buffer.write(canonical(answer(request(row))))
"""
    root = Path(__file__).resolve().parents[4]
    with TemporaryDirectory() as temp:
        path = Path(temp)
        for name in ("wire.py", "h8.py", "h9.py"):
            content = subprocess.check_output(
                ["git", "show", f"{LOCK}:{BASE}/{name}"], cwd=root, timeout=10)
            (path / name).write_bytes(content)
        return subprocess.check_output(
            [sys.executable, "-IBS", "-c", launch, str(path)],
            input=tasks, cwd=path, timeout=30)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    rows = ordered_pairs()
    report = {"candidate": LOCK, "inputs": digest(task for _, task, _ in rows),
              "truth": digest(rows), "rows": len(rows), "public_h9_control_reuse": 12}
    if not args.output:
        print(json.dumps(report, sort_keys=True, indent=2))
        return 0
    tasks = b"".join(line(task) for _, task, _ in rows)
    runs = [replay(tasks) for _ in range(2)]
    report["runs"] = []
    for raw in runs:
        commitment = sha256(raw).hexdigest()
        results = read_replies(rows, tasks, raw, commitment)
        errors = [{"key": key, "received": results[key], "expected": answer}
                  for key, _, answer in rows if line(results[key]) != line(answer)]
        report["runs"].append({"replies": commitment, "failed": errors,
                               "matched": len(rows) - len(errors)})
    report["deterministic"] = runs[0] == runs[1]
    with args.output.open("x", encoding="utf-8") as out:
        json.dump(report, out, sort_keys=True, indent=2)
        out.write("\n")
    return int(not report["deterministic"] or any(run["failed"] for run in report["runs"]))


if __name__ == "__main__":
    raise SystemExit(main())
