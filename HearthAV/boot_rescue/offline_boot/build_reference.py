#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild the offline indicator index from the pinned Pop!_OS installation disc."""
import argparse
from concurrent.futures import ProcessPoolExecutor
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
_HEARTH = HERE.parent.parent
sys.path.insert(0, str(_HEARTH))
if (_HEARTH / "src").is_dir():
    for _sub in sorted((_HEARTH / "src").iterdir()):
        if _sub.is_dir():
            sys.path.insert(0, str(_sub))
import scanner
from offline_report import REFERENCE_LIMIT

# System76, Pop!_OS 22.04 LTS NVIDIA, https://system76.com/download-pop/
ISO = "2b622525da3fd4deb913540810ffe68651a529acd57bcf44bb7f69df6161fec0"
IMAGE = "casper_pop-os_22.04_amd64_nvidia_debug_1348/filesystem.squashfs"
TREES = ("usr", "var/lib/apt/lists", "var/lib/dpkg/info")
# Include selected immutable installation inputs, never the machine's live
# package status, password databases, private keys or dynamic caches.
FILES = ("etc/init.d/udev", "etc/ssl/certs/ca-certificates.crt",
         "etc/lvm/profile/command_profile_template.profile",
         "etc/lvm/profile/metadata_profile_template.profile", "var/lib/fwupd/pki/client.pem")


def entry(root, relative):
    if relative not in FILES and not relative.startswith(tuple(tree + "/" for tree in TREES)):
        return None
    path = root / relative
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or not st.st_size or st.st_size > scanner.LIMIT
            or st.st_mode & 0o6022 or st.st_nlink != 1):
        return None
    key = "root/" + relative
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as source:
        fd = source.fileno()
        # Generate the same findings as the offline worker, including its
        # contiguous second pass on binaries and streamed ZIP directories.
        findings = scanner.inspect_static(Path(key), fd, st, offline=True)
        reasons = sorted(reason for kind, reason in findings if kind == "review")
        if reasons:
            return key, [scanner.digest(fd, st.st_size), stat.S_IMODE(st.st_mode), reasons]
    return None


def render(rows):
    data = dict(row for row in rows if row)
    if not 0 < sum(len(value[2]) for value in data.values()) <= REFERENCE_LIMIT:
        raise ValueError("Unexpected number of indicators")
    lines = [f"  {json.dumps(k)}: {json.dumps(v)}" for k, v in sorted(data.items())]
    return "{\n" + ",\n".join(lines) + "\n}\n"


def build(source, work):
    # Hash the same private copy that is extracted, before running either parser.
    digest = hashlib.sha256()
    disc = work / "disc.iso"
    with source.open("rb") as stream, disc.open("xb") as output:
        while chunk := stream.read(1024**2):
            digest.update(chunk)
            output.write(chunk)
    if digest.hexdigest() != ISO:
        raise ValueError("Wrong disc checksum")
    subprocess.run(["7z", "e", str(disc), IMAGE], cwd=work, check=True)
    root = work / "pop"
    subprocess.run(["unsquashfs", "-no-xattrs", "-no-progress", "-d", str(root),
                    "filesystem.squashfs", *TREES, *FILES], cwd=work, check=True)
    names = (str((Path(folder) / name).relative_to(root))
             for folder, _, files in os.walk(root) for name in files)
    with ProcessPoolExecutor(max_workers=min(4, len(os.sched_getaffinity(0)))) as pool:
        return render(pool.map(partial(entry, root), names, chunksize=64))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("disc", type=Path)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if not os.getuid() or os.geteuid() != os.getuid():
        parser.error("Build as an ordinary user")
    with tempfile.TemporaryDirectory() as folder:
        result = build(args.disc, Path(folder).resolve())
    target = HERE / "reference.json"
    if args.check:
        if result != target.read_text():
            raise SystemExit("Indicator index differs")
    else:
        target.write_text(result)
