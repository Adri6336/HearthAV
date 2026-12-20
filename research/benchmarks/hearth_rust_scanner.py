#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Compare two trusted release probe_cli builds on generated inert controls with GNU time."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "HearthAV/core/tests"))
from test_probe_reporting import tar, zipped


def samples():
    yield "text.py", (b"count = 42\n" * 50000)[:524288]
    rng = random.Random(991)
    part = rng.randbytes(524288)
    for count in (8, 9):
        yield f"copies-{count}.zip", zipped([(f"part-{i}.dat", part) for i in range(count)])
    entries = [(f"part-{i}.dat", rng.randbytes(12288)) for i in range(32)]
    yield "unique-stored.zip", zipped(entries)
    yield "unique-deflated.zip", zipped(entries, zipfile.ZIP_DEFLATED)
    data = random.Random(52).randbytes(8192) * 58
    repeated = gzip.compress(data, mtime=0)
    yield "same.zip", zipped([(f"part-{i}.gz", repeated) for i in range(12)])
    archive = tar([("notes.dat", data)])
    for count in (4, 5):
        members = [(f"day-{i}.tar.gz", gzip.compress(archive, mtime=i)) for i in range(count)]
        yield f"days-{count}.zip", zipped(members)


def measure(executable, path, count, incomplete):
    # GNU time as a separate parent avoids including fixture generation
    # and the Python generator's resident memory in the child high-water mark.
    command = ["/usr/bin/time", "-f", "%U %S %M", executable, "--content-only", *([path.name] * count)]
    proc = subprocess.run(command, cwd=path.parent, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
                          capture_output=True, check=True, timeout=120)
    user, system, rss = proc.stderr.split()
    rows = [json.loads(line) for line in proc.stdout.splitlines()]
    if len(rows) != count or any(row["path"] != path.name or row["detected"]
                                  or row["incomplete"] != incomplete for row in rows):
        raise RuntimeError(f"Unexpected result for {path.name}")
    return round(1000 * (float(user) + float(system))), int(rss)


def packages(binaries):
    """The same first 300 candidates per package group used by audit_controls."""
    sys.path[:0] = [str(ROOT / "research/benchmarks"), str(ROOT / "HearthAV")]
    import audit_controls
    import scanner

    corpus = list(audit_controls.packages(scanner, 300))
    fingerprint = hashlib.sha256()
    for _, path, _, digest in corpus:
        fingerprint.update(os.fsencode(path) + b"\0" + digest)
    report = dict(corpus_sha256=fingerprint.hexdigest(), groups={})
    outcomes = []
    for label, executable in binaries.items():
        command = [executable, "--content-only", *(path for _, path, _, _ in corpus)]
        rows = subprocess.check_output(command, timeout=400).splitlines()
        groups = {}
        reasons = Counter()
        results = []
        for raw, (group, path, stamp, _) in zip(rows, corpus, strict=True):
            row = json.loads(raw)
            if (row["path"] != str(path) or scanner.stamp(path.stat()) != stamp
                    or row.get("size_bytes") != stamp[2] or row.get("bytes_scanned", stamp[2]) != stamp[2]):
                raise RuntimeError("Unexpected target identity or read size")
            groups.setdefault(group, Counter()).update(files=1, bytes=stamp[2],
                incomplete=int(row["incomplete"]), review=int(row["detected"]))
            reasons.update(row["coverage_gaps"])
            results.append((row["incomplete"], row["detected"], row["top_signal"], row["coverage_gaps"]))
        report["groups"][label] = dict(results=groups, gaps=reasons)
        outcomes.append(results)
    report["changed_outcomes"] = sum(a != b for a, b in zip(*outcomes, strict=True))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--rounds", type=int, default=6)
    parser.add_argument("--count", type=int, default=16)
    parser.add_argument("--packages", action="store_true", help="Also compare the local dpkg discovery sample")
    args = parser.parse_args()
    if not os.getuid() or os.getuid() != os.geteuid() or min(args.rounds, args.count) < 1:
        parser.error("Use an ordinary account with a positive batch size and number of rounds.")
    binaries = {"baseline": args.baseline.resolve(strict=True), "candidate": args.candidate.resolve(strict=True)}
    builds = {key: hashlib.sha256(exe.read_bytes()).hexdigest() for key, exe in binaries.items()}
    report = dict(python=platform.python_version(), arch=platform.machine(), rounds=args.rounds,
                  count=args.count, binary_sha256=builds, measurements={})
    fingerprint = hashlib.sha256()
    with tempfile.TemporaryDirectory() as work:
        for name, data in samples():
            path = Path(work) / name
            path.write_bytes(data)
            fingerprint.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
            trials = {key: dict(cpu_ms=[], peak_rss_kib=[]) for key in binaries}
            for i in range(args.rounds):
                for key in reversed(binaries) if i % 2 else binaries:
                    gap = key == "candidate" and name in {"copies-9.zip", "days-5.zip"}
                    cpu, rss = measure(binaries[key], path, args.count, gap)
                    trials[key]["cpu_ms"].append(cpu)
                    trials[key]["peak_rss_kib"].append(rss)
            for result in trials.values():
                for metric in ("cpu_ms", "peak_rss_kib"):
                    result["median_" + metric] = statistics.median(result[metric])
            report["measurements"][name] = trials
    report["fixture_sha256"] = fingerprint.hexdigest()
    if args.packages:
        report["packages"] = packages(binaries)
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
