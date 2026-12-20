#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Compare two private worker builds on the same pinned distribution files.

For the dedicated disconnected KVM guest only. Each invocation runs one arm.
Run baseline, trial, trial, baseline. No developer or user files are scanned.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_worker_memory import snapshot
from guest_distribution import controls, inventory, require, write
from guest_distribution_detail import MINT_0, ROOT


def small(scanner, engine, note):
    then = time.monotonic_ns()
    hits, _, tag = scanner.inspect_file(note, engine)
    elapsed = (time.monotonic_ns() - then) / 1e6
    require(not hits and tag == scanner.stamp(note.stat()), "Incorrect ordinary document result")
    return round(elapsed, 3)


def measure(scanner, home, records, fields):
    before = scanner.database_stamp()
    note = Path(home) / "ordinary.txt"
    note.write_bytes(b"Minutes of the meeting.\n" * 64)
    start = time.monotonic()
    dual = fields["arm"] in ("live-dual", "trim-idle")
    with (scanner.Engine(live=True) if dual else scanner.Engine()) as engine:
        ready = snapshot(engine.proc)
        info = dict(engine.info)
        require(scanner.current_definitions(info["db_time"]) and info["landlock"] >= 3
                and info["database"] == 28217, "Changed worker prerequisites")
        require(bool(info.get("live_channel")) == dual, "Unexpected channel configuration")
        write(**fields, kind="worker", ready=ready, seconds=round(time.monotonic()-start, 3), engine=info)
        controls(scanner, engine, home)
        base = snapshot(engine.proc)
        text_ms = [small(scanner, engine, note) for _ in range(256)]
        quiet = snapshot(engine.proc)
        write(**fields, kind="text", count=len(text_ms), cpu_s=round(quiet["cpu_s"]-base["cpu_s"], 3),
              wall_ms=round(sum(text_ms), 3), median_ms=sorted(text_ms)[127], p95_ms=sorted(text_ms)[243],
              max_ms=max(text_ms), after=quiet)
        previous = None
        for repeat in (1, 2):
            outcomes = hashlib.sha256()
            counters = Counter()
            followups = []
            at_start = snapshot(engine.proc)
            then = time.monotonic()
            for path, st, key in records:
                started = time.monotonic()
                try:
                    hits, sha, tag = scanner.inspect_file(path, engine)
                except PermissionError:
                    counters["inaccessible"] += 1
                    observation = None
                else:
                    elapsed = time.monotonic()-started
                    if elapsed >= .1:
                        followups.append(small(scanner, engine, note))
                    require(tag == scanner.stamp(st), "Changed input")
                    counters.update({level for level, _ in hits} or {"clear"})
                    observation = hits, sha
                outcomes.update(key)
                outcomes.update(hashlib.sha256(json.dumps(observation).encode()).digest())
            # Synchronize with a further benign response before measuring the child.
            last = small(scanner, engine, note)
            after = snapshot(engine.proc)
            current = outcomes.hexdigest()
            require(previous is None or current == previous, "Repeated observations changed")
            previous = current
            write(**fields, kind="pass", repeat=repeat, files=len(records), outcomes=counters,
                  fingerprint=current, wall_s=round(time.monotonic()-then, 3),
                  cpu_s=round(after["cpu_s"]-at_start["cpu_s"], 3), after=after,
                  followup_ms=followups, last_ms=last)
        controls(scanner, engine, home)
        immediate = snapshot(engine.proc)
        extra = {}
        if dual:
            time.sleep(2)
            then = time.monotonic_ns()
            if fields["arm"] == "trim-idle":
                require(engine.sock.send(b"I") == 1 and engine.sock.recv(1024) == b"IDLE",
                        "Unexpected idle response")
            extra["maintenance_ms"] = round((time.monotonic_ns()-then)/1e6, 3)
            time.sleep(58)
        else:
            time.sleep(60)
        idle = snapshot(engine.proc)
        if dual:
            extra["first_after_idle_ms"] = small(scanner, engine, note)
        controls(scanner, engine, home)
        require(scanner.database_stamp() == before == engine.db and engine.info == info, "Definition change")
        write(**fields, **extra, kind="end", immediate=immediate, idle=idle,
              retained_kib=idle["RssAnon"] - quiet["RssAnon"], controls_passed=9)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--disposable-guest", action="store_true", required=True)
    p.add_argument("arm", choices=("reload-bin", "trim-slow", "live-dual", "trim-idle"))
    args = p.parse_args()
    require(os.getuid() == os.geteuid() != 0 and os.uname().nodename == "hearth-rescueqa"
            and subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() == b"kvm",
            "Run only as the ordinary account in the dedicated guest")
    flags = os.ST_RDONLY | os.ST_NODEV | os.ST_NOEXEC | os.ST_NOSUID
    require(ROOT.resolve(strict=True) == ROOT and os.statvfs(ROOT).f_flag & flags == flags
            and subprocess.check_output(["findmnt", "-nro", "FSTYPE", ROOT]).strip() == b"squashfs",
            "Expected a protected mount")
    app = Path.home() / args.arm
    require(app.resolve(strict=True) == app and app.stat().st_uid == os.getuid(), "Wrong build location")
    subprocess.run(["sha256sum", "--check", "--quiet", "SHA256SUMS"], cwd=app, check=True)
    digest = hashlib.sha256((app / "SHA256SUMS").read_bytes()).hexdigest()
    entries, counts, manifest = inventory(ROOT, 0)
    require(manifest == MINT_0 and counts["regular"] == 248541, "Wrong Mint inventory")
    first, middle, last = [entries[end-50:end] for end in (5250, 6250, 10050)]
    largest = sorted(entries, key=lambda item: (-item[1].st_size, item[2]))[:48]
    with tempfile.TemporaryDirectory() as home:
        os.environ.clear()
        os.environ.update(HOME=home, PATH="/usr/bin:/bin", LANG="C.UTF-8")
        os.chdir(home)
        sys.path.insert(0, str(app))
        import scanner
        require(scanner.HOME == Path(home) and scanner.STATE.is_relative_to(home), "Unexpected home")
        for label, records in (("first", first), ("last", last), ("mixed", first+middle+last),
                               ("largest", largest)):
            measure(scanner, home, records, dict(arm=args.arm, software=digest, group=label, manifest=manifest))


if __name__ == "__main__":
    main()
