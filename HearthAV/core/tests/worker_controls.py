#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Check a trusted local worker against inert controls and two package samples."""
import argparse
import array
from collections import Counter
from contextlib import redirect_stdout
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[3]
sys.path[:0] = [str(Path(__file__).resolve().parent), str(ROOT / "HearthAV/tests"),
                str(ROOT / "research/old/core_hearthprobe/benchmarks")]
import _paths  # noqa: F401
import audit_controls
import release
import scanner


def timing(values):
    """Nearest-rank worker round trips, including IPC, on already opened samples."""
    us = sorted((v+999)//1000 for v in values)
    return dict(count=len(us), p50_us=us[(len(us)*50-1)//100], p95_us=us[(len(us)*95-1)//100],
                p99_us=us[(len(us)*99-1)//100], max_us=us[-1],
                over_5ms=sum(v > 5_000_000 for v in values), at_least_45ms=sum(v >= 45_000_000 for v in values))


def measure_gate(client, corpus, sequence):
    """Offline scanner evidence. No fanotify group, executable launch or live gate policy."""
    kinds = ("clear", "cached", "incomplete", "low", "review", "test", "high", "dual")
    fingerprint = hashlib.sha256()
    groups, first, second = {}, [], []

    def scan(fd, accept, durations):
        request = next(sequence)
        packet = struct.pack("<QQ", request, accept)
        rights = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [fd]))]
        start = time.monotonic_ns()
        assert client.sendmsg([packet], rights) == len(packet)
        reply = client.recv(128)
        durations.append(time.monotonic_ns()-start)
        if (len(reply) < 9 or reply[:8] != packet[:8] or reply[8] >= len(kinds)
                or len(reply) != (73 if reply[8] >= 6 else 9)):
            raise RuntimeError("Invalid Gate response")
        return request, reply[8:]

    for group, path, stamp, digest in corpus:
        fingerprint.update(os.fsencode(path) + b"\0" + digest)
        with scanner.regular(path) as fd:
            if scanner.stamp(os.fstat(fd)) != stamp:
                raise RuntimeError("Sample changed before scanning")
            seq, result = scan(fd, 0, first)
            if result == b"\x01":
                raise RuntimeError("Unseen content was cached")
            accept = seq if result == b"\x00" and first[-1] < 45_000_000 else 0
            _, repeat = scan(fd, accept, second)
            if scanner.stamp(os.fstat(fd)) != stamp or repeat != (b"\x01" if accept else result):
                raise RuntimeError("Changed Gate sample or unexpected cache decision")
        group_counts = groups.setdefault(group, {"first": Counter(), "repeat": Counter()})
        group_counts["first"][kinds[result[0]]] += 1
        group_counts["repeat"][kinds[repeat[0]]] += 1
    return dict(corpus_sha256=fingerprint.hexdigest(), groups=groups,
                first_ipc=timing(first), repeat_ipc=timing(second))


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
    parser.add_argument("--replication", action="store_true", help="Measure a third disjoint block too.")
    parser.add_argument("--gate", action="store_true", help="Measure the Gate worker and confirmed repeat checks.")
    args = parser.parse_args()
    if not os.geteuid() or args.per_group < 1 or not __debug__:
        parser.error("Run unprivileged, with assertions enabled and a positive group size.")
    worker = args.worker.resolve(strict=True)
    with tempfile.TemporaryDirectory() as work, redirect_stdout(sys.stderr):
        if args.gate:
            release.gate_worker(worker, Path(work))
        else:
            release.worker_test(worker, Path(work))
    names = ("first", "holdout", "replication") if args.replication else ("first", "holdout")
    samples = list(audit_controls.blocks(scanner, args.per_group, len(names)))
    client, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    command = [worker, "--gate"] if args.gate else [worker]
    with client, child, subprocess.Popen(command, stdin=child, env={"RAYON_NUM_THREADS": "1"}) as process:
        child.close()
        client.settimeout(5)
        try:
            if args.gate:
                assert client.recv(64) == b"gate-v2"
                sequence = iter(range(1, 1+2*sum(map(len, samples))))
                results = {name: measure_gate(client, sample, sequence)
                           for name, sample in zip(names, samples, strict=True)}
            else:
                results = {name: measure(client, sample) for name, sample in zip(names, samples, strict=True)}
        finally:
            process.kill()
            process.wait(timeout=5)
    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
