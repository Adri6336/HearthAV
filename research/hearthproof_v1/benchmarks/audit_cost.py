#!/usr/bin/env python3
"""Measure warm audit wall time, governance totals and the shipping closure for H1."""

import argparse
import hashlib
import json
import math
import platform
from pathlib import Path
import subprocess
import sys
import time


def invoke(root, *argv):
    """Fail on any missing, partial or unsuccessful measurement."""
    return subprocess.run(argv, cwd=root, check=True, stdout=subprocess.PIPE,
                          text=True, timeout=60).stdout


def sample(root):
    """Time the whole CLI, including interpreter startup, before parsing its output."""
    args = (sys.executable, "-B", "HearthAV/tools/hearthaudit.py", "run", "--tier", "S0", "--json")
    start = time.monotonic_ns()
    output = invoke(root, *args)
    elapsed = time.monotonic_ns() - start
    data = json.loads(output)
    if (data["tier"], data["total_metrics"], data["global_72_verdict"]) != (
            "S0", 72, "EPISTEMICALLY_INCONCLUSIVE"):
        raise ValueError("unexpected S0 scope or global verdict")
    return elapsed, data["measured_count"]


def benchmark(root):
    """Keep the 100 raw timed samples. Report nearest-rank percentiles."""
    revision = invoke(root, "git", "rev-parse", "HEAD").strip()
    if invoke(root, "git", "status", "--porcelain", "--", "HearthAV"):
        raise ValueError("measure a committed, clean HearthAV tree")
    audit = json.loads(invoke(root, sys.executable, "-B", "HearthAV/tools/hearthscale.py",
                              "audit", "--json"))
    manifest = (root / "HearthAV/src/audit_policy/shipping_manifest.json").read_bytes()
    if any(t in manifest.lower() for t in (b"hearthproof", b"lean4lean", b"proofs/")):
        raise ValueError("proof code entered the shipped runtime")
    if not audit["veto_pass"] or not audit["tcb"]["within_freeze"]:
        raise ValueError("architecture audit failed")
    for _ in range(3):
        sample(root)
    rows = [sample(root) for _ in range(100)]
    if len(set(count for _, count in rows)) != 1:
        raise ValueError("inconsistent census")
    elapsed = [t for t, _ in rows]
    return {
        "revision": revision,
        "system": platform.system(),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "warmups": 3,
        "wall_ns": elapsed,
        "nearest_rank_ms": {str(q): sorted(elapsed)[math.ceil(q * len(rows) / 100) - 1] / 1e6
                            for q in (50, 95, 99, 100)},
        "tcb_loc": audit["tcb"]["privileged_kernel_total_loc"],
        "shipping_sha256": hashlib.sha256(manifest).hexdigest(),
        "measured_count": rows[0][1],
        "global_72_verdict": "EPISTEMICALLY_INCONCLUSIVE",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--before", type=Path)
    args = parser.parse_args()
    result = benchmark(args.root.resolve())
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(result["nearest_rank_ms"], result["tcb_loc"], result["shipping_sha256"])
    if args.before:
        before = json.loads(args.before.read_text())
        for key in ("kernel", "python", "tcb_loc", "shipping_sha256", "measured_count", "global_72_verdict"):
            if before[key] != result[key]:
                raise SystemExit(f"review baseline difference in {key}")
    if result["nearest_rank_ms"]["99"] > 1000 or result["tcb_loc"] > 147461:
        raise SystemExit("H1 resource budget exceeded")


if __name__ == "__main__":
    main()
