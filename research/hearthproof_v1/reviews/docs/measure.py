#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Reproduce the historical warm documentation check on two trusted, clean checkouts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
from statistics import median
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
BEFORE = "28cd3782734f23e70e15eb3b89225361bce961e1"
INITIAL = "e96df52dd1240a208732aff0c70a81d0252e33e5"
FIRST_RUN = "213813c0d146453c42ea7861a0fcb79968c0cf09"
AFTER = "f930ee890e415bba4515bedb4c6c2a143cd19fdd"
SECOND_RUN = "27e179c84ec93b35dfa0276c5ee931a7e495b3bd"
INVENTORY_BASE = "56085b3675fb73fa9a70339d38ff4d462c453e2f"
INVENTORY = "341baea93e7ba61e78e5afd62b03e93d4d65b911"
INVENTORY_RUN = "5328d0d870c4a61c08e138f5ae19b717e233307b"
INTEGRATION_BASE = "6041cee670ec769768b95f9844b3054f9e5d0e89"
INTEGRATION = "71fc4e45e758499505bcd88535f0d87059df44be"
BUDGET_NS = 500_000_000
GRAPH = "HearthAV/docs/generated/codebase_graph.json"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def git(root, *args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], cwd=root, timeout=60)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def order(before, candidate):
    return ((before, candidate), (candidate, before)) * 3


def child_ns():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return round((usage.ru_utime + usage.ru_stime) * 1e9)


def invoke(tree, cache, digest, cold=False):
    args = [sys.executable, "-IB", "HearthAV/tools/gen_docs.py", "--check", "--cache-path", cache]
    if cold:
        args.append("--no-cache")
    timeout = 60 if cold or not cache.exists() else 30
    cpu = child_ns()
    start = time.perf_counter_ns()
    result = subprocess.run(args, cwd=tree, capture_output=True, timeout=timeout)
    elapsed = time.perf_counter_ns() - start
    cpu = child_ns() - cpu
    require(result.returncode == 0, result.stderr.decode(errors="replace")[:1536])
    require(sha((tree / GRAPH).read_bytes()) == digest, "checked-in graph changed")
    return elapsed, cpu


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
            cold, _ = invoke(tree, cache, expected, cold=True)
            require(not cache.exists(), "cold run created a cache")
            fill, _ = invoke(tree, cache, expected)
            record["runs"][rev] = dict(graph_sha256=expected, cold_ns=cold, fill_ns=fill,
                                       cache_sha256=sha(cache.read_bytes()))
            print(rev[:12], "cold and fill passed", flush=True)
        for pair in order(*trees):
            block = []
            for rev in pair:
                info = record["runs"][rev]
                samples = [invoke(trees[rev], caches[rev], info["graph_sha256"]) for _ in range(3)]
                require(sha(caches[rev].read_bytes()) == info["cache_sha256"], "unexpected warm cache change")
                wall, cpu = zip(*samples)
                block.append({"revision": rev, "warm_ns": list(wall), "warm_cpu_ns": list(cpu)})
            record["blocks"].append(block)
            print("block", len(record["blocks"]), [(r["revision"][:8], median(r["warm_ns"]) / 1e6)
                                                  for r in block], flush=True)
        for rev in trees:
            check_tree(trees[rev], rev)
    return record


def verify(record, candidate=AFTER):
    baselines = {INITIAL: BEFORE, AFTER: BEFORE, INVENTORY: INVENTORY_BASE, INTEGRATION: INTEGRATION_BASE}
    require(candidate in baselines, "unknown candidate")
    before = baselines[candidate]
    source = Path(__file__).resolve()
    previous = {INITIAL: FIRST_RUN, AFTER: SECOND_RUN, INVENTORY: INVENTORY_RUN}.get(candidate)
    runner = (git(ROOT, "show", f"{previous}:{source.relative_to(ROOT)}")
              if previous else source.read_bytes())
    require(record["runner_sha256"] == sha(runner), "runner drift")
    require(set(record["runs"]) == {before, candidate}, "unexpected revision set")
    require(len(record["blocks"]) == len(order(before, candidate)), "wrong block count")
    medians = {before: [], candidate: []}
    for rev, item in record["runs"].items():
        require(item["graph_sha256"] == sha(git(ROOT, "show", rev + ":" + GRAPH)), "wrong graph")
        require(len(item["cache_sha256"]) == 64 and all(c in "0123456789abcdef" for c in item["cache_sha256"]),
                "invalid cache hash")
        require(all(type(item[k]) is int and item[k] > 0 for k in ("cold_ns", "fill_ns")), "invalid time")
    for block, pair in zip(record["blocks"], order(before, candidate)):
        require([r["revision"] for r in block] == list(pair), "wrong process order")
        for row in block:
            for key in (("warm_ns",) if candidate == INITIAL else ("warm_ns", "warm_cpu_ns")):
                values = row[key]
                require(len(values) == 3 and all(type(v) is int and v > 0 for v in values), "invalid warm times")
            medians[row["revision"]].append(median(row["warm_ns"]))
    for rev, samples in medians.items():
        print(f"{rev[:12]} median of medians {median(samples)/1e6:.2f} ms, "
              f"{sum(t <= BUDGET_NS for t in samples)}/{len(samples)} blocks within budget")
    return medians


def verify_initial():
    raw = (HERE / "initial.json").read_bytes()
    require(raw == git(ROOT, "show", f"{FIRST_RUN}:{HERE.relative_to(ROOT)}/timings.json"), "initial data drift")
    return verify(json.loads(raw), INITIAL)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, nargs=3, metavar=("BEFORE_TREE", "AFTER_TREE", "NEW_FILE"))
    args = parser.parse_args()
    if args.capture:
        first, second, output = args.capture
        require(not os.path.lexists(output), "choose a new receipt")
        data = collect({INTEGRATION_BASE: first.resolve(), INTEGRATION: second.resolve()})
        with output.open("x") as stream:
            print(json.dumps(data, indent=2, sort_keys=True), file=stream)
    else:
        verify_initial()
        raw = (HERE / "timings.json").read_bytes()
        require(raw == git(ROOT, "show", f"{SECOND_RUN}:{HERE.relative_to(ROOT)}/timings.json"),
                "second measurement drift")
        verify(json.loads(raw))
        raw = (HERE / "inventory.json").read_bytes()
        require(raw == git(ROOT, "show", f"{INVENTORY_RUN}:{HERE.relative_to(ROOT)}/inventory.json"),
                "inventory measurement drift")
        verify(json.loads(raw), INVENTORY)
        data = json.loads((HERE / "integration.json").read_bytes())
    verify(data, INTEGRATION)
