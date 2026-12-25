#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Observe an interrupted test connection and collect a separate guest-local trial.

In an isolated test VM, take over only after the first control producer
has exited. Never signal it. Save monitor samples and read-only Activity
evidence around the gap separately from the fresh measurements.
"""
import argparse
import collections
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import guest_endurance as study
from guest_endurance import require


def history(since):
    import ledger
    samples = [study.MARKER, study.controlled_zip("control.txt", study.MARKER)]
    samples.append(study.controlled_zip("inner.zip", samples[1]))
    expected = {hashlib.sha256(content).hexdigest(): kind
                for content, kind in zip(samples, ("plain", "zip", "nested"))}
    with contextlib.closing(sqlite3.connect(study.DB, uri=True, timeout=5)) as db:
        db.execute("BEGIN")
        chain = ledger.verify(db)
        rows = db.execute("SELECT path,level,sha,reason,rule_id FROM events WHERE at >= ? ORDER BY id",
                          (since,)).fetchall()
        groups = collections.defaultdict(list)
        for path, *record in rows:
            item = Path(os.fsdecode(path))
            if item.parent == study.INBOX and re.fullmatch(r"tmp[A-Za-z0-9_-]+[.](txt|zip)", item.name):
                groups[path].append(record)
        kinds = collections.Counter()
        order = collections.Counter()
        for records in groups.values():
            digest = records[0][1]
            kinds[expected.get(digest, "unknown")] += 1
            order[study.classify(records, digest)] += 1
        actions = collections.Counter(row[0] for row in db.execute(
            "SELECT action FROM activity WHERE at >= ? AND (action LIKE '%quarantin%' OR "
            "action LIKE '%paus%' OR action IN ('monitor_started','monitor_stopped'))", (since,)))
        return dict(valid=chain["valid"], actions=actions, groups=len(groups), kinds=kinds, order=order,
                    records=len(rows), other_rows=len(rows)-sum(map(len, groups.values())),
                    sequence=chain["sequence"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", required=True, action="store_true")
    parser.add_argument("--previous", type=int, required=True)
    parser.add_argument("--monitor", type=int, required=True)
    parser.add_argument("--rounds", type=int, default=36)
    parser.add_argument("--interval", type=int, default=1215)
    parser.add_argument("--initial-quiet", type=int, default=300)
    args = parser.parse_args()
    require(os.getuid() == os.geteuid() != 0 and study.run("systemd-detect-virt", "--vm") == "kvm" and
            os.uname().nodename in ("hearth-jammy", "hearth-resolute", "hearth-debian",
                                     "hearth-ubuntu", "hearth-fedora"), "Use a dedicated test guest")
    previous = Path("/proc") / str(args.previous)
    require(previous.stat().st_uid == os.getuid() and previous.joinpath("cmdline").read_bytes().split(b"\0")
            == [b"python3", b"-IB", b"guest_endurance.py", b"--disposable-guest", b"--rounds", b"55", b""],
            "Wrong prior actor")
    elapsed = int(study.run("ps", "-o", "etimes=", "-p", str(args.previous)))
    # Include only the initial quiet period and later, allowing clock rounding.
    since = int(time.time()) - elapsed + 120
    sys.path.insert(0, str(study.APP))
    first = study.status()
    require(first["pid"] == args.monitor, "Original monitor changed")
    study.check_live_decoys(first)
    watch = study.Heartbeats(first)
    start = time.monotonic()
    study.report(start=True, previous_age=elapsed, prior=history(since))
    while previous.exists():
        watch.until(time.monotonic()+15)
        study.report(at_s=round(time.monotonic()-start, 2), heartbeat=watch.summary(),
                     desktop=study.unit_stats(study.SERVICE, True), system=study.unit_stats("hearthd.service", False))
        require(time.monotonic()-start < 2*1215, "Previous process still active")
    study.report(exited=True, heartbeat=watch.summary(), prior=history(since))
    # The incomplete run never supplies a latency or an exact quiet-path
    # comparison for any controls that were not recorded before disconnection.
    sys.argv = [study.__file__, "--disposable-guest", "--rounds", str(args.rounds),
                "--interval", str(args.interval), "--initial-quiet", str(args.initial_quiet)]
    with open("continuation.jsonl", "x") as out, contextlib.redirect_stdout(out):
        rc = study.main()
    study.report(finished=True, full_ledger=history(since), result=rc)
    return rc


if __name__ == "__main__":
    sys.exit(main())
