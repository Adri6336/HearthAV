#!/usr/bin/env python3
"""Public post-C1 checks for graph shape, attribution, choices and visibility."""

from __future__ import annotations

from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
CANDIDATE = HERE.parent / "c1"
PINS = {
    "h8.py": "57d7981666cdcb56e459e4d9851e6fa1c33c4fdc1ccdc14a6d2f742bbe4a6a28",
    "h9.py": "24adbe902b8662d57b8feb44bda83102357e6e31923ad504d8eb599ba99acf53",
    "review/h9_truth.py": "fb8e2daf4f241f246baa2cfb70392602e6443fcc2bcc2763d78b48ca68438d1d",
}
VERTICES = range(4)
PAIRS = tuple(product(VERTICES, repeat=2))
CHOICES = tuple(bits for n in range(4) for bits in product((0, 1), repeat=n))


def exact(key, actual, expected):
    """Preserve type distinctions such as null versus empty and Boolean versus integer."""
    left = json.dumps(actual, sort_keys=True, allow_nan=False)
    right = json.dumps(expected, sort_keys=True, allow_nan=False)
    if left != right:
        raise ValueError(f"{key}: expected {expected!r}, received {actual!r}")


def closure(edges):
    """Warshall closure without zero-length paths. A diagonal entry proves a cycle."""
    reachable = set(edges)
    for mid in VERTICES:
        incoming = [i for i in VERTICES if (i, mid) in reachable]
        outgoing = [j for j in VERTICES if (mid, j) in reachable]
        reachable.update(product(incoming, outgoing))
    return reachable


def graph(mask, attribution):
    """The bit at position 4*i+j encodes i → j. Generate values independent of H8."""
    edges = {pair for bit, pair in enumerate(PAIRS) if mask & (1 << bit)}
    reach = closure(edges)
    sources = set(VERTICES) - {j for _, j in edges}
    rows = []
    for i in VERTICES:
        prior = [p for p in reversed(VERTICES) if (p, i) in edges]
        rows.append({
            "id": f"r{i}", "op": "shared" if attribution else f"op{i}",
            "plane": "static", "phase": "possible", "fact": "may_write", "value": True,
            "subject": ["epoch", 17, 12], "object": ["object", 1], "cue": "common",
            "event_ns": 59_999_999_999, "arrival_ns": 60_050_000_000 + int(i < 2),
            "coverage": [0, 60_000_000_000],
            "origin": None if attribution and prior else f"source{i}",
            "parents": [f"r{p}" for p in prior] if attribution else [],
            "deps": [] if attribution else [[f"op{p}", "sequence"] for p in prior],
        })
    # Deliver in reverse identifier order and redeliver the second observation.
    request = {"utc_offset_ns": 0, "events": [rows[i] for i in (3, 2, 2, 1, 0)]}
    if any((i, i) in reach for i in VERTICES):
        return request, {"status": "invalid"}

    nodes = []
    for i, row in enumerate(rows):
        # Fresh mutable fields prevent candidate edits from changing the oracle.
        node = json.loads(json.dumps(row))
        del node["deps"]
        node["parents"].sort()
        ancestors = {i} | {p for p in VERTICES if (p, i) in reach}
        roots = ancestors & sources if attribution else {i}
        node.update(roots=sorted(f"source{p}" for p in roots), bin=0, ready_bin=int(i < 2))
        nodes.append(node)
    return request, {
        "status": "ok", "nodes": nodes, "late": ["r0", "r1"],
        "edges": [] if attribution else [[f"op{i}", "sequence", f"op{j}"] for i, j in sorted(edges)],
        "reach": [] if attribution else [[f"op{i}", f"op{j}"] for i, j in sorted(reach)],
    }


def check_graphs(adapt, attribution):
    counts = Counter()
    for mask in range(1 << len(PAIRS)):
        stream, wanted = graph(mask, attribution)
        key = f"H8 attribution={attribution} mask={mask:#06x}"
        exact(key, adapt(stream), wanted)
        counts[wanted["status"]] += 1
    exact("H8 totals", counts, {"ok": 543, "invalid": 64_993})
    return dict(counts)


def check_tree(index, program, runs, realize, observe):
    """Check each bit string once and every position mask of each valid path."""
    answers = {tuple(choices): effects for choices, effects in runs}
    if len(answers) != len(runs) or not answers or not answers.keys() <= set(CHOICES):
        raise ValueError(f"invalid reference paths for program {index}")
    counts = Counter()
    for bits in CHOICES:
        key = f"H9 tree={index} choices={bits}"
        expected = answers.get(bits)
        exact(key, realize(program, list(bits)), expected)
        if expected is None:
            counts["unknown"] += 1
            continue
        counts["executions"] += 1
        for mask in range(1 << len(expected)):
            visible = [effect for j, effect in enumerate(expected) if mask & (1 << j)]
            records = [{"phase": "completed", "effect": effect} for effect in visible]
            exact(f"{key} mask={mask}", observe(records), visible)
            counts["observations"] += 1
    return counts


def check_trees(reference, adapter):
    trees = reference.programs(2)
    exact("unique programs", len({json.dumps(t) for t in trees}), 885)
    counts = Counter()
    for index, tree in enumerate(trees):
        runs = list(reference.executions(tree))
        counts.update(check_tree(index, tree, runs, adapter.realize, adapter.observe))
    exact("H9 totals", counts, {"executions": 2163, "unknown": 11112, "observations": 6125})
    return dict(counts)


def run():
    for rel, digest in PINS.items():
        exact(rel, sha256((CANDIDATE / rel).read_bytes()).hexdigest(), digest)
    sys.path[:0] = [str(CANDIDATE), str(CANDIDATE / "review")]
    import h8
    import h9
    import h9_truth

    return {
        "scope": "Public development checks outside the scored C1 campaigns",
        "input_sha256": PINS,
        "checker_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
        "operation": check_graphs(h8.adapt, False),
        "attribution": check_graphs(h8.adapt, True),
        "choices_and_masks": check_trees(h9_truth, h9),
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True))
