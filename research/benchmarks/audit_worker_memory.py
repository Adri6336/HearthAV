#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Measure one newly compiled full worker using only disposable text and EICAR."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time


def snapshot(child):
    if child.poll() is not None:
        raise RuntimeError("Worker stopped before measurement")
    proc = Path("/proc") / str(child.pid)
    parts = (proc / "stat").read_bytes().rsplit(b") ", 1)[1].split()
    cpu = (int(parts[11]) + int(parts[12])) / os.sysconf("SC_CLK_TCK")
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    data = {k: int(status[k].split()[0]) for k in ("RssAnon", "VmRSS", "VmHWM")}
    return dict(cpu_s=round(cpu, 3), **data)


def measure(source, home, repeats):
    os.environ.clear()
    os.environ.update(HOME=str(home), PATH="/usr/bin:/bin", LANG="C.UTF-8")
    sys.path[:0] = [str(Path(__file__).resolve().parent), str(source)]
    from audit_controls import controls, zipped
    import scanner
    if scanner.HERE != source or scanner.HOME != home:
        raise RuntimeError("Run with a separately built source tree in an isolated process")
    binary = hashlib.sha256((source / "hearth-engine").read_bytes()).hexdigest()
    db = scanner.database_stamp()
    # Repeat a moderate, low-compression block of ordinary text. Different
    # member names and bytes prevent a clean result from serving every trial.
    fixtures = []
    for i in range(8):
        entry = home / f"archive-{i}.zip"
        payload = b"".join(hashlib.sha256(f"{i}:{j}".encode()).hexdigest().encode() + b"\n"
                           for j in range(4096))
        entry.write_bytes(zipped(f"page-{i}.txt", payload))
        fixtures.append(entry)

    start = time.perf_counter()
    with scanner.Engine() as engine:
        startup = time.perf_counter() - start
        ready = snapshot(engine.proc)
        before = controls(scanner, engine)
        t = time.perf_counter()
        for _ in range(repeats):
            for entry in fixtures:
                with scanner.regular(entry) as fd:
                    if engine.scan(fd) is not None:
                        raise RuntimeError("Unexpected finding in clean archive control")
        scan = time.perf_counter() - t
        after = controls(scanner, engine)
        end = snapshot(engine.proc)
        if db != scanner.database_stamp() or before != after:
            raise RuntimeError("Database or control verdicts changed during measurement")
        return dict(worker_sha256=binary, engine=engine.info, ready=ready, after=end,
                    startup_s=round(startup, 4), archives=len(fixtures)*repeats,
                    archive_wall_s=round(scan, 4), controls=before)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=6)
    args = parser.parse_args()
    if not os.getuid() or os.getuid() != os.geteuid() or not 1 <= args.repeats <= 100:
        parser.error("Use an ordinary account and between 1 and 100 repetitions.")
    with tempfile.TemporaryDirectory(prefix="worker-audit-") as home:
        data = measure(args.source.resolve(strict=True), Path(home), args.repeats)
    print(json.dumps(data, sort_keys=True))


if __name__ == "__main__":
    main()
