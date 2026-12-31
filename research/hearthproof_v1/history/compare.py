#!/usr/bin/env python3
"""Capture or independently regrade a pair of trusted, committed HearthAV revisions."""

from __future__ import annotations

import argparse
from collections import Counter
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
from snapshots import HERE, ROOT, git, measure, pin, require
from grading import encode, schema, summarize

ARCHIVE = HERE / "archive"
RAW = "runs.json.gz"
REPORT = "comparison.json"
MAX_BYTES = 4 << 20


def name(before, after):
    return f"{pin(before)[:12]}-{pin(after)[:12]}"


def report_bytes(data, before, after, raw):
    report = summarize(data, before, after)
    report["runs_sha256"] = hashlib.sha256(raw).hexdigest()
    return (json.dumps(report, indent=2, allow_nan=False, sort_keys=True) + "\n").encode()


def unpack(raw):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        payload = stream.read(MAX_BYTES + 1)
    require(len(payload) <= MAX_BYTES, "expanded evidence exceeds size limit")
    return schema.parse_bounded_json_text(payload.decode("utf-8"))


def verify(directory, before, after, *, registered=False):
    """Validate supplied endpoints, regrade individual runs and reproduce the entire report."""
    require(not directory.is_symlink() and {p.name for p in directory.iterdir()} == {RAW, REPORT},
            "expected one comparison and one raw recording")
    raw = schema._read_regular_bytes(directory / RAW, MAX_BYTES)
    report = schema._read_regular_bytes(directory / REPORT, 1 << 20)
    if registered:
        # A new pair must be committed before a card can cite it. Reject even a
        # coordinated replacement of the observations, local hash and report.
        relative = directory.relative_to(ROOT).as_posix()
        added = git("log", "--reverse", "--format=%H", "--diff-filter=A", "--", relative + "/" + RAW)
        require(added, "commit comparison evidence before publishing a decision")
        first = added.splitlines()[0].decode()
        git("merge-base", "--is-ancestor", pin(after), first)
        for filename, payload in ((RAW, raw), (REPORT, report)):
            require(git("show", f"{first}:{relative}/{filename}") == payload,
                    "changed registered comparison")
    require(report == report_bytes(unpack(raw), before, after, raw), "comparison or checksum changed")
    return json.loads(report)


def save(parent, data, before, after):
    raw = gzip.compress(encode(data), mtime=0)
    report = report_bytes(data, before, after, raw)
    dest = parent / name(before, after)
    dest.mkdir(parents=True, exist_ok=False)
    # The human-readable report is the last file published. Refuse partial directories.
    for filename, payload in ((RAW, raw), (REPORT, report)):
        with (dest / filename).open("xb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    return verify(dest, before, after)


def describe(report):
    src = report["metadata"]["sources"]
    guard = report["rv_a_05"]
    audit = report["S1"]
    metrics = audit["metrics"]
    row = metrics["AM-23"]
    misses = ", ".join(f"{mid} ({len(pair['after']['misses'])}/{audit['runs_per_side']})"
                       for mid, pair in metrics.items() if pair["after"]["misses"])
    counts = Counter(audit["verdicts"]["after"]["global_72_verdict"])
    verdicts = ", ".join(f"{count} {name}" for name, count in sorted(counts.items()))
    flags = ", ".join(report["review"])
    return (f"{src['before']['commit'][:12]} -> {src['after']['commit'][:12]}  "
            f"RV-A-05 {guard['before']} -> {guard['after']}  "
            f"AM-23 median {row['before']['median']:.2f} -> {row['after']['median']:.2f} ms  "
            f"review flags [{flags or 'none'}]\n"
            f"  Candidate S1 measured {len(metrics)}/72  missed targets [{misses or 'none'}]  "
            f"global verdicts [{verdicts}]")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("capture", "verify"))
    parser.add_argument("--base", required=True, help="full reviewed ancestor commit")
    parser.add_argument("--candidate", required=True, help="full reviewed candidate commit")
    parser.add_argument("--out", type=Path, required=True, help="parent directory of the pair")
    args = parser.parse_args(argv)
    before, after = args.base, args.candidate
    try:
        dest = args.out / name(before, after)
        if args.action == "capture":
            require(not dest.exists() and not dest.is_symlink(), "choose a fresh output directory")
            result = save(args.out, measure(before, after), before, after)
        else:
            result = verify(dest, before, after)
    except (AttributeError, EOFError, KeyError, TypeError, ValueError, OSError, zlib.error,
            subprocess.SubprocessError) as exc:
        print(f"Incomplete evidence — {exc}", file=sys.stderr)
        return 2
    print(describe(result))
    # Reproducible measurements can include a real regression.
    return int(args.action == "capture" and bool(result["review"]))


if __name__ == "__main__":
    sys.exit(main())
