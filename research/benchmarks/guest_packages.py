#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only installed-file controls in a disposable HearthAV desktop guest."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

GROUPS = {"bin": re.compile(r"usr/bin/[^/]+"), "python": re.compile(r"usr/lib/python[0-9.]+/.*\.py")}


def inventory():
    if Path("/var/lib/dpkg/info").is_dir():
        for entry in sorted(Path("/var/lib/dpkg/info").glob("*.md5sums")):
            for line in entry.read_bytes().splitlines():
                digest, _, name = line.partition(b"  ")
                yield os.fsdecode(name), "md5", digest
    else:
        records = subprocess.check_output(["rpm", "-qa", "--qf", r"[%{FILENAMES}\t%{FILEDIGESTS}\n]"])
        for record in records.splitlines():
            path, _, digest = record.partition(b"\t")
            if path.startswith(b"/") and len(digest) == 64:
                yield os.fsdecode(path[1:]), "sha256", digest


def main():
    if (not os.getuid() or os.getuid() != os.geteuid()
            or subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() not in (b"kvm", b"qemu")):
        raise SystemExit("Use an ordinary user in a disposable guest")
    sys.path.insert(0, str(Path.home()/".local/share/hearthav-desktop"))
    import scanner

    entries = {group: {} for group in GROUPS}
    for name, algorithm, digest in inventory():
        for group, pattern in GROUPS.items():
            if pattern.fullmatch(name) and ".." not in Path(name).parts:
                entries[group][name] = (algorithm, digest)
    report = {"groups": {}, "reasons": Counter(), "flagged_package_files": {}}
    seen = set()
    fingerprint = hashlib.sha256()
    with scanner.Engine() as engine:
        report["engine"] = engine.info
        for group, candidates in entries.items():
            totals = Counter(files=0, incomplete=0, review=0, error=0, match=0)
            for name in sorted(candidates, key=lambda n: hashlib.sha256(os.fsencode(n)).digest()):
                path = Path("/")/name
                try:
                    with scanner.regular(path) as fd:
                        st = os.fstat(fd)
                        if not 0 < st.st_size <= 512 * 1024:
                            continue
                        data = os.pread(fd, st.st_size, 0)
                except (OSError, ValueError):
                    continue
                algorithm, expected = candidates[name]
                if (len(data) != st.st_size or
                        hashlib.new(algorithm, data, usedforsecurity=False).hexdigest().encode() != expected):
                    continue
                digest = hashlib.sha256(data).digest()
                if digest in seen:
                    continue
                seen.add(digest)
                hits, _, stamp = scanner.inspect_file(path, engine)
                if stamp != scanner.stamp(st):
                    raise RuntimeError("Package sample changed during inspection")
                fingerprint.update(os.fsencode(path) + b"\0" + digest)
                totals.update(files=1, bytes=len(data), incomplete=int(scanner.incomplete(hits)))
                totals.update({level for level, _ in hits})
                report["reasons"].update(reason for _, reason in hits)
                if hits:
                    report["flagged_package_files"][name] = {
                        "sha256": digest.hex(), "levels": sorted({level for level, _ in hits})
                    }
                if totals["files"] == 150:
                    break
            if totals["files"] != 150:
                raise RuntimeError(f"Insufficient {group} sample: {totals['files']}")
            report["groups"][group] = totals
        if scanner.database_stamp() != engine.db:
            raise RuntimeError("Database changed during inspection")
    report["corpus_sha256"] = fingerprint.hexdigest()
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
