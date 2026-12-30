#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare RV-A-05 scan times on matching static inputs in trusted local checkouts."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

ORDER = "ABBA" "BAAB" "ABBA" "BAAB"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(values):
    return digest(json.dumps(values, sort_keys=True, allow_nan=False).encode())


def fixtures(bench):
    """Make gzip and ZIP metadata independent of wall clock and time zone."""
    epoch = 946684800
    with (patch("time.time", return_value=epoch),
          patch("time.localtime", return_value=time.gmtime(epoch))):
        benign, positives, stress = bench.build_static_fixtures()
    if (len(benign), len(positives), len(stress)) != (23, 17, 5):
        raise ValueError("changed refinement denominator")
    paths = sorted(p for p in Path("/usr/share/man").glob("man[1-9]/*.gz")
                   if p.is_file() and not p.is_symlink())
    manuals = [{"id": "manuals", "rel": p.name, "data": p.read_bytes()} for p in paths[::79]]
    if not manuals:
        raise ValueError("no system manuals")
    return benign + positives + stress + manuals


def rust_rows(cli, items, directory):
    requests = []
    for i, item in enumerate(items):
        path = directory / str(i)
        path.write_bytes(item["data"])
        requests.append(json.dumps({"path": str(path), "hint": item["rel"]}) + "\n")
    response = subprocess.check_output(
        [cli, "--mode", "hinted", "--manifest-jsonl", "-"],
        input="".join(requests), text=True, timeout=120,
    )
    for i, (item, raw) in enumerate(zip(items, response.splitlines(), strict=True)):
        row = json.loads(raw)
        if (row.pop("path") != str(directory / str(i)) or row["hint_name"] != item["rel"]
                or row["size_bytes"] != len(item["data"]) or row.get("error")
                or row["bytes_scanned"] != len(item["data"])):
            raise ValueError("unexpected manifest row")
        yield row


def run_once(checkout, cli):
    """Use separate interpreters per checkout. File I/O stays outside scan_bytes."""
    sys.path.insert(0, str(checkout / "research/refinement_audit_v1/scripts"))
    import benchmark_ra1 as bench

    source = Path(bench.hearthprobe.__file__).resolve()
    if not source.is_relative_to(checkout / "HearthAV/src/scanning"):
        raise ValueError("unexpected Python scanner")
    items = fixtures(bench)
    inputs = [(item["rel"], digest(item["data"])) for item in items]
    with tempfile.TemporaryDirectory() as work:
        rust = list(rust_rows(cli, items, Path(work)))
    outputs = []
    times = {}
    flags = {"python": [], "rust": []}
    for i, (item, rs) in enumerate(zip(items, rust, strict=True)):
        start = time.perf_counter_ns()
        py = bench.hearthprobe.scan_bytes(item["rel"], item["data"])
        py_ms = (time.perf_counter_ns() - start) / 1_000_000
        rs_ms = rs.pop("elapsed_ms")
        if not math.isfinite(rs_ms) or rs_ms < 0:
            raise ValueError("invalid scanner duration")
        outputs.append([py["detected"], py["score"], bench._py_codes(py), py.get("limits", []), rs])
        if i < 40:
            flags["python"].append(bench._py_flagged(py))
            flags["rust"].append(bench._rs_flagged(rs))
            continue
        for engine, value in (("python", py_ms), ("rust", rs_ms)):
            key = f"{engine}.{item['id']}"
            times[key] = times.get(key, 0) + value
    return {
        "inputs": fingerprint(inputs), "outputs": fingerprint(outputs), "manuals": len(items) - 45,
        "flags": {k: [sum(v[:23]), sum(v[23:])] for k, v in flags.items()},
        "ms": {k: round(v, 6) for k, v in times.items()},
    }


def identify(checkout, cli):
    sources = ("HearthAV/src", "HearthAV/core", "research/refinement_audit_v1/scripts")
    git = ["git", "-C", str(checkout)]
    if subprocess.check_output([*git, "status", "--porcelain", "--", *sources]):
        raise ValueError("use a clean source checkout")
    rev = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    return {"revision": rev, "binary_sha256": digest(cli.read_bytes())}


def compare(sides):
    metadata = {name: identify(*pair) for name, pair in sides.items()}
    observations = {}
    reference = None
    for role in ORDER:
        checkout, cli = sides[role]
        record = json.loads(subprocess.check_output(
            [sys.executable, "-IB", __file__, "--once", checkout, cli], timeout=180))
        row = record.pop("ms")
        if reference is None:
            reference = record
            observations = {key: {"A": [], "B": []} for key in row}
        if record != reference or row.keys() != observations.keys():
            raise ValueError("input or output difference, do not compare timings")
        for key, value in row.items():
            observations[key][role].append(value)
    if metadata != {name: identify(*pair) for name, pair in sides.items()}:
        raise ValueError("source or executable changed during replay")
    medians = {key: {role: round(statistics.median(v), 6) for role, v in row.items()}
               for key, row in observations.items()}
    return {"schema": "rv-a-05.timing.v1", "order": ORDER, "sources": metadata,
            "cpu_affinity": sorted(os.sched_getaffinity(0)), "matching_runs": reference,
            "median_ms": medians, "observations_ms": observations}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("paths", type=Path, nargs="+", metavar="PATH",
                        help="baseline checkout and probe_cli, then fixed checkout and probe_cli")
    args = parser.parse_args()
    if len(args.paths) != (2 if args.once else 4):
        parser.error("supply a checkout and binary for each scanner")
    paths = [p.resolve(strict=True) for p in args.paths]
    result = run_once(*paths) if args.once else compare({"A": paths[:2], "B": paths[2:]})
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
