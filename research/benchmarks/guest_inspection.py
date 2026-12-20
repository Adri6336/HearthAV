#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Measure complete inspection on fixed readable slices of a Mint squashfs.

In the dedicated disposable VM, put the two companion benchmark scripts
beside this file. Supply a trusted digest covering all scanner Python files
and the worker. Keep outputs aggregate. The diagnostic profile is deliberately
separate from the uninstrumented whole-process CPU and wall-time measures.
"""
import argparse
import collections
import cProfile
import hashlib
import json
import os
from pathlib import Path
import pstats
import resource
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_worker_memory import snapshot
from guest_distribution import controls, inventory, require, write

ROOT = Path("/mnt/mint-root")
MANIFEST = {
    0: "a3ef6fabf879059605eb218357e3569057ff7c3e40b8d5dd430450b0b4fbd4c2",
    2: "28e98d882bfe6b1aff884cffe08600d29a26f125dd557d32fabc843abdd19a12",
    5: "dcecce5518f218c568ab130d28c2127bdb86006b24902961c1728ca659885b9e",
}
N = 1200


def verify(app, expected):
    require(os.getuid() == os.geteuid() != 0 and os.uname().nodename == "hearth-rescueqa"
            and subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() == b"kvm",
            "Use a dedicated unprivileged guest")
    flags = os.ST_RDONLY | os.ST_NODEV | os.ST_NOEXEC | os.ST_NOSUID
    require(ROOT.resolve(strict=True) == ROOT and os.statvfs(ROOT).f_flag & flags == flags and
            subprocess.check_output(["findmnt", "-nro", "FSTYPE", ROOT]).strip() == b"squashfs",
            "Expected the protected distribution mount")
    require(app.parent == Path.home() and app.resolve(strict=True) == app and
            app.stat().st_uid == os.getuid(), "Wrong build location")
    files = sorted(app.glob("*.py")) + [app / "hearth-engine"]
    digest = hashlib.sha256()
    for path in files:
        require(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.getuid(),
                "Wrong build member")
        sha = hashlib.sha256(path.read_bytes()).digest()
        digest.update(os.fsencode(path.name) + b"\0" + sha)
    require(digest.hexdigest() == expected, "Wrong scanner or worker build")
    return sha.hex()


def panel(part):
    entries, counts, manifest = inventory(ROOT, part)
    require(manifest == MANIFEST[part] and counts["regular"] == 248541, "Wrong Mint inventory")
    selected = []
    for path, st, key in entries:
        if not 0 < st.st_size <= 8 << 20:
            continue
        try:
            with path.open("rb"):
                pass
        except PermissionError:
            continue
        selected.append((path, st, key))
        if len(selected) == N:
            break
    require(len(selected) == len({key for _, _, key in selected}) == N, "Incomplete panel")
    return selected


def hotspots(profile):
    rows = []
    for (name, line, fn), (_, calls, own, inclusive, _) in pstats.Stats(profile).stats.items():
        rows.append(dict(module=Path(name).name, line=line, function=fn, calls=calls,
                         own_s=round(own, 6), inclusive_s=round(inclusive, 6)))
    return {field: sorted(rows, key=lambda r: -r[field])[:25] for field in ("own_s", "inclusive_s")}


def measure(scanner, engine, entries, mode):
    output = {}
    tally = collections.Counter()
    prof = cProfile.Profile(time.process_time) if mode == "profile" else None
    before = snapshot(engine.proc)
    start, cpu = time.monotonic(), time.process_time()
    if prof:
        prof.enable()
    for path, st, identity in reversed(entries) if mode == "reverse" else entries:
        hits, digest, tag = scanner.inspect_file(path, engine)
        require(tag == scanner.stamp(st), "Identity changed")
        levels = {k for k, _ in hits}
        require(levels <= {"match", "review", "limit", "error"}, "Unexpected decision")
        tally.update(levels or {"clear"})
        output[identity] = (hits, digest, scanner.incomplete(hits))
    if prof:
        prof.disable()
    seconds, elapsed = time.process_time() - cpu, time.monotonic() - start
    after = snapshot(engine.proc)
    evidence = hashlib.sha256()
    for key in sorted(output):
        evidence.update(key + json.dumps(output[key], separators=(",", ":")).encode() + b"\n")
    result = dict(mode=mode, decisions=evidence.hexdigest(), totals=tally, files=len(output),
                  wall_s=round(elapsed, 6), python_s=round(seconds, 6),
                  worker_s=round(after["cpu_s"] - before["cpu_s"], 3), worker=after,
                  process_peak_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    if prof:
        result["profile"] = hotspots(prof)
    return result, output


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--disposable-guest", action="store_true", required=True)
    p.add_argument("app", type=Path)
    p.add_argument("digest")
    p.add_argument("part", choices=tuple(MANIFEST), type=int)
    args = p.parse_args()
    worker = verify(args.app, args.digest)
    with tempfile.TemporaryDirectory() as home:
        os.environ.clear()
        os.environ.update(HOME=home, PATH="/usr/bin:/bin", LANG="C.UTF-8")
        os.chdir(home)
        sys.path.insert(0, str(args.app))
        import scanner
        entries = panel(args.part)
        key = hashlib.sha256(b"".join(k for _, _, k in entries)).hexdigest()
        fields = dict(part=args.part, build=args.digest, engine_sha256=worker, panel=key,
                      bytes=sum(st.st_size for _, st, _ in entries))
        modes = ("forward", "profile", "reverse") if args.part == 0 else ("forward",)
        start = time.monotonic()
        with scanner.Engine() as engine:
            elapsed = time.monotonic() - start
            info, database = dict(engine.info), engine.db
            require(info["database"] == 28217 and info["signatures"] == 3628218, "Wrong signatures")
            controls(scanner, engine, home)
            write(kind="begin", **fields, startup_s=round(elapsed, 6), engine=info,
                  ready=snapshot(engine.proc))
            reference = None
            for mode in modes:
                trial, decisions = measure(scanner, engine, entries, mode)
                require(reference is None or decisions == reference, "Inconsistent judgments")
                reference = decisions
                write(kind="pass", **fields, **trial)
            controls(scanner, engine, home)
            require(engine.info == info and engine.db == database == scanner.database_stamp(),
                    "Definitions changed")
        write(kind="end", **fields, passes=len(modes), controls_passed=6)


if __name__ == "__main__":
    main()
