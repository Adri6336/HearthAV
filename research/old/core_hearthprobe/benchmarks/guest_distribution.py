#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Compare two locally built scanners over a read-only distributor image.

For the dedicated KVM guest only. Mount verified Mint and Pop!_OS squashfs
images at /mnt/{mint,pop}-root read-only, nodev, nosuid and noexec. Use a
private account, frozen definitions and no external network. Never load
code or startup files from either distribution tree. Results are JSONL.
"""
import argparse
import collections
import hashlib
import io
import json
import os
from pathlib import Path
import resource
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

PARTS = 8
SOURCES = {"original": "corpus-base", "candidate": "corpus-test"}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def write(**data):
    print(json.dumps(data, sort_keys=True, separators=(",", ":")), flush=True)


def scope(root, app):
    require(os.getuid() == os.geteuid() != 0 and os.uname().nodename == "hearth-corpus"
            and subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() == b"kvm",
            "Use the dedicated guest account")
    required = os.ST_RDONLY | os.ST_NODEV | os.ST_NOEXEC | os.ST_NOSUID
    require(root.resolve(strict=True) == root and os.statvfs(root).f_flag & required == required and
            subprocess.check_output(["findmnt", "-nro", "FSTYPE", root]).strip() == b"squashfs",
            "Expected an independent read-only squashfs mount")
    require(app.is_absolute() and app.resolve(strict=True) == app and
            app.stat().st_uid == os.getuid(), "Incorrect scanner location")
    subprocess.run(["sha256sum", "--quiet", "--check", "SHA256SUMS"], cwd=app, check=True, timeout=120)


def inventory(root, part):
    dev = root.stat().st_dev
    stack = [root]
    counts = collections.Counter()
    stream = []
    manifest = hashlib.sha256()
    while stack:
        directory = stack.pop()
        try:
            with os.scandir(directory) as contents:
                entries = sorted(contents, key=lambda e: os.fsencode(e.name))
        except PermissionError:
            counts["directory_denied"] += 1
            continue
        counts["directories"] += 1
        for entry in entries:
            path = directory / entry.name
            try:
                st = entry.stat(follow_symlinks=False)
            except PermissionError:
                counts["metadata_denied"] += 1
                continue
            require(st.st_dev == dev, "Unexpected nested mount")
            if stat.S_ISLNK(st.st_mode):
                counts["symlinks"] += 1
            elif stat.S_ISDIR(st.st_mode):
                stack.append(path)
            elif not stat.S_ISREG(st.st_mode):
                counts["special"] += 1
            else:
                counts["regular"] += 1
                counts["bytes"] += st.st_size
                name = os.fsencode(path.relative_to(root))
                key = hashlib.sha256(name).digest()
                if key[0] % PARTS == part:
                    stream.append((path, st, key))
    stream.sort(key=lambda item: item[2])
    for _, st, key in stream:
        manifest.update(key)
        manifest.update(st.st_mode.to_bytes(4, "big"))
        manifest.update(st.st_size.to_bytes(8, "big"))
    return stream, counts, manifest.hexdigest()


def controls(scanner, engine, home):
    marker = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
              b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as z:
        z.writestr(zipfile.ZipInfo("sample.txt"), marker, compress_type=zipfile.ZIP_DEFLATED)
    for name, content, positive in (("meeting.txt", b"Minutes from Monday.\n", False),
                                    ("marker.txt", marker, True), ("control.zip", stream.getvalue(), True)):
        path = Path(home) / name
        path.write_bytes(content)
        hits, sha, stamp = scanner.inspect_file(path, engine)
        require(stamp == scanner.stamp(path.stat()) and path.read_bytes() == content, "Fixture changed")
        if positive:
            require(len(hits) == 1 and hits[0][0] == "match" and "eicar" in hits[0][1].lower()
                    and sha == hashlib.sha256(content).hexdigest(), "Missing control signature")
        else:
            require(not hits, "Ordinary fixture flagged")


def stats(subject):
    usage = resource.getrusage(subject)
    return dict(cpu_s=round(usage.ru_utime + usage.ru_stime, 6), peak_kib=usage.ru_maxrss)


def benchmark(scanner, rules, home, entries, key_fields):
    totals = collections.Counter(files=0, checked=0, bytes=0, empty=0, inaccessible=0, review=0,
                                 match=0, error=0, limit=0, incomplete=0, clean=0)
    by_rule = collections.Counter()
    start = time.monotonic()
    with scanner.Engine() as engine:
        ready = time.monotonic()
        info = dict(engine.info)
        controls(scanner, engine, home)
        scan = time.monotonic()
        for path, st, identity in entries:
            totals["files"] += 1
            totals["bytes"] += st.st_size
            if not st.st_size:
                totals["empty"] += 1
            try:
                hits, sha, tag = scanner.inspect_file(path, engine)
            except PermissionError:
                totals["inaccessible"] += 1
                continue
            except Exception as exc:
                write(kind="aborted", **key_fields, ordinal=totals["files"],
                      subject=identity.hex(), error=type(exc).__name__, totals=totals)
                raise
            require(tag == scanner.stamp(st), f"Identity changed for {identity.hex()}")
            totals["checked"] += 1
            levels = sorted({k for k, _ in hits})
            require(set(levels) <= {"match", "review", "error", "limit"}, "Unknown scanner verdict")
            totals.update(levels)
            totals["incomplete"] += int(scanner.incomplete(hits))
            if hits:
                ids = sorted({rules.classify(level, reason)[1] for level, reason in hits})
                by_rule.update(ids)
                write(kind="finding", **key_fields, subject=identity.hex(), levels=levels,
                      rules=ids, size=st.st_size, digest_present=bool(sha))
            elif st.st_size:
                totals["clean"] += 1
            if totals["checked"] % 2000 == 0:
                write(kind="progress", **key_fields, totals=totals,
                      scan_s=round(time.monotonic() - scan, 3))
        stop = time.monotonic()
        controls(scanner, engine, home)
        require(scanner.database_stamp() == engine.db and engine.info == info,
                "Definitions changed in the middle of a trial")
    require(totals["files"] == len(entries) == totals["checked"] + totals["inaccessible"],
            "Missing terminal outcomes")
    write(kind="end", **key_fields, totals=totals, rules=by_rule, info=info,
          startup_s=round(ready - start, 3), scan_s=round(stop - scan, 3),
          total_s=round(time.monotonic() - start, 3), controls_passed=6,
          parent=stats(resource.RUSAGE_SELF), children=stats(resource.RUSAGE_CHILDREN))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("distro", choices=("mint", "pop"))
    parser.add_argument("arm", choices=SOURCES)
    parser.add_argument("part", type=int, choices=range(PARTS))
    args = parser.parse_args()
    app = Path.home() / SOURCES[args.arm] / "local"
    root = Path("/mnt") / (args.distro + "-root")
    scope(root, app)
    with tempfile.TemporaryDirectory() as home:
        os.environ.clear()
        os.environ.update(HOME=home, LANG="C.UTF-8", PATH="/usr/bin:/bin")
        os.chdir(home)
        sys.path.insert(0, str(app))
        import scanner
        import alert_rules
        entries, counts, digest = inventory(root, args.part)
        key = dict(arm=args.arm, distro=args.distro, part=args.part)
        write(kind="start", **key, visible=counts, selected=len(entries), manifest=digest,
              software=hashlib.sha256((app / "SHA256SUMS").read_bytes()).hexdigest())
        benchmark(scanner, alert_rules, home, entries, key)


if __name__ == "__main__":
    main()
