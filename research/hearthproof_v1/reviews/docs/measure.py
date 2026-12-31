#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce the historical warm documentation check on two trusted, clean checkouts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
from statistics import median
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
BEFORE = "28cd3782734f23e70e15eb3b89225361bce961e1"
AFTER = "e96df52dd1240a208732aff0c70a81d0252e33e5"
ORDER = ((BEFORE, AFTER), (AFTER, BEFORE)) * 3
BUDGET_NS = 500_000_000
GRAPH = "HearthAV/docs/generated/codebase_graph.json"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def git(root, *args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=root, timeout=60)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def invoke(tree, cache, digest, cold=False):
    args = [sys.executable, "-IB", "HearthAV/tools/gen_docs.py", "--check", "--cache-path", cache]
    if cold:
        args.append("--no-cache")
    start = time.perf_counter_ns()
    result = subprocess.run(args, cwd=tree, capture_output=True, timeout=60 if cold or not cache.exists() else 30)
    elapsed = time.perf_counter_ns() - start
    require(result.returncode == 0, result.stderr.decode(errors="replace")[:1536])
    require(sha((tree / GRAPH).read_bytes()) == digest, "checked-in graph changed")
    return elapsed


def check_tree(tree, revision):
    require(git(tree, "rev-parse", "HEAD").decode().strip() == revision, "wrong source checkout")
    require(not git(tree, "status", "--porcelain", "--ignored"), "use a clean disposable clone")


def collect(trees):
    record = {"python": platform.python_version(), "cpu": platform.processor(),
              "affinity": sorted(os.sched_getaffinity(0)), "runner_sha256": sha(Path(__file__).read_bytes()),
              "runs": {}, "blocks": []}
    with tempfile.TemporaryDirectory() as tmp:
        caches = {rev: Path(tmp) / rev for rev in trees}
        for rev, tree in trees.items():
            check_tree(tree, rev)
            expected = sha(git(ROOT, "show", rev + ":" + GRAPH))
            cache = caches[rev]
            cold = invoke(tree, cache, expected, cold=True)
            require(not cache.exists(), "cold run created a cache")
            fill = invoke(tree, cache, expected)
            record["runs"][rev] = dict(graph_sha256=expected, cold_ns=cold, fill_ns=fill,
                                       cache_sha256=sha(cache.read_bytes()))
            print(rev[:12], "cold and fill passed", flush=True)
        for order in ORDER:
            block = []
            for rev in order:
                info = record["runs"][rev]
                samples = [invoke(trees[rev], caches[rev], info["graph_sha256"]) for _ in range(3)]
                require(sha(caches[rev].read_bytes()) == info["cache_sha256"], "unexpected warm cache change")
                block.append({"revision": rev, "warm_ns": samples})
            record["blocks"].append(block)
            print("block", len(record["blocks"]), [(r["revision"][:8], median(r["warm_ns"]) / 1e6)
                                                  for r in block], flush=True)
        for rev in trees:
            check_tree(trees[rev], rev)
    return record


def verify(record):
    require(record["runner_sha256"] == sha(Path(__file__).read_bytes()), "runner drift")
    require(set(record["runs"]) == {BEFORE, AFTER}, "unexpected revision set")
    require(len(record["blocks"]) == len(ORDER), "wrong block count")
    medians = {BEFORE: [], AFTER: []}
    for rev, item in record["runs"].items():
        require(item["graph_sha256"] == sha(git(ROOT, "show", rev + ":" + GRAPH)), "wrong graph")
        require(all(type(item[k]) is int and item[k] > 0 for k in ("cold_ns", "fill_ns")), "invalid time")
    for block, order in zip(record["blocks"], ORDER):
        require([r["revision"] for r in block] == list(order), "wrong process order")
        for row in block:
            values = row["warm_ns"]
            require(len(values) == 3 and all(type(v) is int and v > 0 for v in values), "invalid warm times")
            medians[row["revision"]].append(median(values))
    for rev, samples in medians.items():
        print(f"{rev[:12]} median of medians {median(samples)/1e6:.2f} ms, "
              f"{sum(t <= BUDGET_NS for t in samples)}/{len(samples)} blocks within budget")
    return medians


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, nargs=3, metavar=("BEFORE_TREE", "AFTER_TREE", "NEW_FILE"))
    args = parser.parse_args()
    if args.capture:
        first, second, output = args.capture
        data = collect({BEFORE: first.resolve(), AFTER: second.resolve()})
        with output.open("x") as stream:
            print(json.dumps(data, indent=2, sort_keys=True), file=stream)
    else:
        data = json.loads((HERE / "timings.json").read_bytes())
    verify(data)
