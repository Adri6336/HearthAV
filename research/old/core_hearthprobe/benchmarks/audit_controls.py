#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Local, read-only package sample and inert end-to-end controls. No samples run."""
import argparse
from collections import Counter
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import zipfile


GROUPS = {
    "bin": re.compile(r"usr/bin/[^/]+"),
    "python": re.compile(r"usr/lib/python[0-9.]+/.*\.py"),
    "docs": re.compile(r"usr/share/doc/.*\.gz"),
}


def packages(scanner, count):
    # The dpkg inventory is a consistency filter, not an authenticity check.
    entries = {group: {} for group in GROUPS}
    for db in sorted(Path("/var/lib/dpkg/info").glob("*.md5sums")):
        for line in db.read_bytes().splitlines():
            checksum, _, relative = line.partition(b"  ")
            name = os.fsdecode(relative)
            if not name.startswith("usr/") or ".." in Path(name).parts:
                continue
            for group, pattern in GROUPS.items():
                if pattern.fullmatch(name):
                    entries[group][name] = checksum
                    break
    seen = set()
    for group, candidates in entries.items():
        taken = 0
        for name in sorted(candidates, key=lambda n: hashlib.sha256(os.fsencode(n)).digest()):
            path = Path("/") / name
            try:
                with scanner.regular(path) as fd:
                    st = os.fstat(fd)
                    if not 0 < st.st_size <= 512 * 1024:
                        continue
                    data = os.pread(fd, st.st_size, 0)
                    if (len(data) != st.st_size or
                            hashlib.md5(data, usedforsecurity=False).hexdigest().encode() != candidates[name]):
                        continue
            except (OSError, ValueError):
                continue
            digest = hashlib.sha256(data).digest()
            if digest in seen:
                continue
            seen.add(digest)
            yield group, path, scanner.stamp(st), digest
            taken += 1
            if taken == count:
                break
        if taken != count:
            raise RuntimeError(f"Only {taken} eligible files in {group}")


def blocks(scanner, per_group, count):
    """Extend the same sorted selection without repeating any previous file content."""
    seen = set()
    expected = Counter({group: per_group for group in GROUPS})
    for n in range(1, count + 1):
        block = [row for row in packages(scanner, n * per_group) if row[-1] not in seen]
        if Counter(row[0] for row in block) != expected:
            raise RuntimeError("Unexpected cross-group duplication or file drift")
        seen.update(row[-1] for row in block)
        yield block


def zipped(name, data):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(zipfile.ZipInfo(name), data, zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def controls(scanner, engine):
    marker = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
              b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    results = {}
    with tempfile.TemporaryDirectory() as folder:
        for name, original in (("text", b"Notes for the afternoon.\n"), ("eicar", marker)):
            for depth, data in enumerate((original, zipped("test.txt", original),
                                         zipped("test.zip", zipped("test.txt", original)))):
                path = Path(folder) / ("fixture.zip" if depth else "fixture.txt")
                path.write_bytes(data)
                hits, _, tag = scanner.inspect_file(path, engine)
                detected = any(k == "match" and "eicar" in msg.lower() for k, msg in hits)
                if not tag or scanner.incomplete(hits) or (not detected if name == "eicar" else hits):
                    raise RuntimeError(f"Control failed {name}/{depth}: {hits}")
                results[f"{name}/{depth}"] = "match" if detected else "no findings"
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[2] / "HearthAV")
    parser.add_argument("--per-group", type=int, default=150)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--holdout", action="store_true", help="Use the second disjoint block per group.")
    selection.add_argument("--replication", action="store_true", help="Use the third disjoint block per group.")
    args = parser.parse_args()
    if not os.geteuid() or args.per_group < 1:
        parser.error("Use an ordinary account and a positive group size.")
    sys.path.insert(0, str(args.source.resolve(strict=True)))
    import scanner
    index = 3 if args.replication else 2 if args.holdout else 1
    corpus = list(blocks(scanner, args.per_group, index))[-1]
    report = {"groups": {}, "reasons": Counter()}
    fingerprint = hashlib.sha256()
    times = []
    start = time.perf_counter()
    with scanner.Engine() as engine:
        report["startup_s"] = round(time.perf_counter() - start, 3)
        report["engine"] = engine.info
        report["controls"] = controls(scanner, engine)
        for group, path, stamp, digest in corpus:
            fingerprint.update(os.fsencode(path) + b"\0" + digest)
            start = time.perf_counter()
            hits, _, tag = scanner.inspect_file(path, engine)
            times.append((time.perf_counter() - start) * 1000)
            if tag != stamp:
                raise RuntimeError("Sample identity changed during measurement")
            row = report["groups"].setdefault(group, Counter())
            row.update(files=1, bytes=stamp[2], incomplete=int(scanner.incomplete(hits)))
            row.update({level for level, _ in hits})
            report["reasons"].update(msg for _, msg in hits)
        if scanner.database_stamp() != engine.db:
            raise RuntimeError("Database changed during measurement")
    times.sort()
    report.update(corpus_sha256=fingerprint.hexdigest(), scan_s=round(sum(times)/1000, 3),
                  latency_ms={str(p): round(times[math.ceil(len(times)*p/100)-1], 3)
                              for p in (50, 95, 99, 100)})
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
