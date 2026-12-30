"""Recompute C1 timings and ungraded output counts from the sealed metadata."""

import argparse
from collections import Counter
import csv
from io import StringIO
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from campaign import COUNTS, save
from seal import RUNS, check
from sources import HERE, PUBLIC_ROWS
from stress import LIMIT_NS, SAMPLES, SIZES, WARMUPS
from wire import canonical

GROUPS = tuple(f"{card}-{kib}-{shape}" for card in ("H8", "H9")
               for kib in SIZES for shape in ("stress", "simple"))


def quantiles(values):
    """Nearest rank. Keep integer nanoseconds through publication."""
    if not values or not all(type(n) is int and n > 0 for n in values):
        raise ValueError("Missing or invalid timings")
    ordered = sorted(values)
    return {f"{key}_ns": ordered[(p * len(values) + 99) // 100 - 1]
            for key, p in (("p50", 50), ("p95", 95), ("p99", 99), ("max", 100))}


def validate_corpus(corpus):
    seen = set()
    if set(corpus) != set(GROUPS):
        raise ValueError("Unexpected fixture groups")
    for key, rows in corpus.items():
        if len(rows) != WARMUPS + SAMPLES:
            raise ValueError(f"{key}: incomplete corpus")
        for row in rows:
            if (row["input_sha256"] in seen or row["requests"] < 1 or not 0 <= row["pad_bytes"] < 512
                    or len(bytes.fromhex(row["input_sha256"])) != 32
                    or len(bytes.fromhex(row["output_sha256"])) != 32):
                raise ValueError(f"{key}: duplicate or malformed fixture metadata")
            seen.add(row["input_sha256"])
    return len(seen)


def measure(run, key, samples):
    if len(samples) != WARMUPS + SAMPLES:
        raise ValueError(f"{run}/{key}: wrong sample count")
    if not all(type(t) is int and t > 0 and type(rss) is int and rss > 0 for t, rss in samples):
        raise ValueError(f"{run}/{key}: invalid time or RSS")
    card, kib, shape = key.split("-")
    ns, rss = zip(*samples[WARMUPS:])
    return {
        "run": run, "card": card, "kib": int(kib), "shape": shape,
        "warmups": WARMUPS, "n": len(ns), **quantiles(ns), "peak_kib": max(rss),
        "at_or_above_limit": sum(t >= LIMIT_NS for t in ns),
    }


def csv_bytes(rows):
    out = StringIO()
    writer = csv.DictWriter(out, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue().encode("ascii")


def distribution(directory):
    """No labels are available here. Agreement is between views, not an oracle grade."""
    replies = [json.loads(line) for line in (directory / "replies.jsonl").read_bytes().splitlines()]
    static = [json.loads(line) for line in (directory / "static.jsonl").read_bytes().splitlines()]
    statuses = Counter(r["status"] for r in replies if type(r) is dict)
    indices = [r["index"] for r in static]
    if (len(replies) != PUBLIC_ROWS or sum(statuses.values()) != COUNTS["adapt"]
            or len(static) != COUNTS["static"] or indices != sorted(set(indices))
            or not all(0 <= i < len(replies) and type(replies[i]) is list for i in indices)):
        raise ValueError("Incomplete or misindexed public output")
    return {
        "h8_statuses_with_boundary": dict(statuses),
        "h9_null": replies.count(None), "h9_lists": sum(type(r) is list for r in replies),
        "static": {
            "rows": len(static), "programs": len({r["program_sha256"] for r in static}),
            "source_forms": len({r["source_sha256"] for r in static}),
            "shell_agrees": sum(replies[r["index"]] == r["shell"] for r in static),
            "predicate_agrees": sum(replies[r["index"]] == r["acg_predicates"] for r in static),
            "empty_public_capabilities": sum(not r["acg_public"]["capabilities"] for r in static),
            "empty_public_signals": sum(not r["acg_public"]["signals"] for r in static),
        },
    }


def metrics(directory):
    corpus = json.loads((directory / "corpus.json").read_bytes())
    summary = {"distinct_batches": validate_corpus(corpus), "outputs": distribution(directory),
               "limit_ns": LIMIT_NS, "processes": {}}
    stress_rows, api_rows = [], []
    for run in RUNS:
        meta = json.loads((directory / f"{run}.json").read_bytes())
        if set(meta["samples"]) != set(GROUPS):
            raise ValueError(f"{run}: wrong timing groups")
        rows = [measure(run, key, meta["samples"][key]) for key in GROUPS]
        stress_rows.extend(rows)
        summary["processes"][run] = {
            "max_stress_ns": max(r["max_ns"] for r in rows if r["shape"] == "stress"),
            "max_simple_ns": max(r["max_ns"] for r in rows if r["shape"] == "simple"),
            "peak_kib": meta["peak_kib"], "wall_ns": meta["worker_wall_ns"],
        }
        for api, values in meta["public_ns"].items():
            api_rows.append({"run": run, "api": api, "n": len(values), **quantiles(values),
                             "total_ns": sum(values)})
    summary.update({
        "measured": sum(r["n"] for r in stress_rows), "warmups": sum(r["warmups"] for r in stress_rows),
        "at_or_above_limit": sum(r["at_or_above_limit"] for r in stress_rows),
        "max_public_adapter_ns": max(r["max_ns"] for r in api_rows if r["api"] != "static"),
        "max_public_static_ns": max(r["max_ns"] for r in api_rows if r["api"] == "static"),
    })
    return {"latency.csv": csv_bytes(stress_rows), "public.csv": csv_bytes(api_rows),
            "summary.json": (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode("ascii")}


def verify(evidence, replay=None):
    check(evidence, replay)
    original = metrics(evidence)
    for name, contents in original.items():
        if (evidence / name).read_bytes() != contents:
            raise ValueError(f"Stale summary: {name}")
    runs = [original]
    if replay:
        runs.append(metrics(replay))
    for result in runs:
        summary = json.loads(result["summary.json"])
        if summary["at_or_above_limit"] or summary["max_public_adapter_ns"] >= LIMIT_NS:
            raise ValueError("At least one timed adapter replay reached 250 ms")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, default=HERE / "evidence")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--publish", action="store_true", help="write the first summary files")
    group.add_argument("--compare", type=Path, help="also check a new campaign against this evidence")
    args = parser.parse_args()
    if args.publish:
        check(args.evidence)
        for filename, payload in metrics(args.evidence).items():
            save(args.evidence / filename, payload)
    print(canonical(verify(args.evidence, args.compare)).decode("ascii"), end="")
