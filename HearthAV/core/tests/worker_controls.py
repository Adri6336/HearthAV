#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Check a trusted local worker against inert controls and two package samples."""
import argparse
import array
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(Path(__file__).resolve().parent), str(ROOT / "HearthAV"),
                str(ROOT / "research/benchmarks")]
import audit_controls
import release
import scanner


def measure(client, corpus):
    fingerprint = hashlib.sha256()
    groups = {}
    flagged = {}
    for group, path, stamp, digest in corpus:
        fingerprint.update(os.fsencode(path) + b"\0" + digest)
        with scanner.regular(path) as fd:
            if scanner.stamp(os.fstat(fd)) != stamp:
                raise RuntimeError("Sample changed before scanning")
            client.sendmsg([b"scan"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))])
            verdict = client.recv(64)
            if verdict not in (b"no-match", b"review", b"incomplete"):
                raise RuntimeError("Invalid worker reply")
            if scanner.stamp(os.fstat(fd)) != stamp:
                raise RuntimeError("Sample changed during scanning")
        groups.setdefault(group, Counter())[verdict.decode()] += 1
        if verdict != b"no-match":
            flagged[str(path)] = verdict.decode()
    return dict(corpus_sha256=fingerprint.hexdigest(), groups=groups, outcomes=flagged)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("worker", type=Path, help="Freshly built hearth-scan-worker")
    parser.add_argument("--per-group", type=int, default=150)
    args = parser.parse_args()
    if not os.geteuid() or args.per_group < 1 or not __debug__:
        parser.error("Run unprivileged, with assertions enabled and a positive group size.")
    worker = args.worker.resolve(strict=True)
    with tempfile.TemporaryDirectory() as work:
        release.worker_test(worker, Path(work))
    first = list(audit_controls.packages(scanner, args.per_group))
    seen = {row[-1] for row in first}
    second = [row for row in audit_controls.packages(scanner, 2 * args.per_group) if row[-1] not in seen]
    if len(first) != len(second):
        raise RuntimeError("Unexpected duplication or package inventory drift")
    client, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with client, child, subprocess.Popen([worker], stdin=child, env={"RAYON_NUM_THREADS": "1"}) as process:
        child.close()
        client.settimeout(5)
        try:
            results = {"first": measure(client, first), "holdout": measure(client, second)}
        finally:
            process.kill()
            process.wait(timeout=5)
    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
