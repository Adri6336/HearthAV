#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise dpkg unpack and downgrade in a fresh private root, with no service or maintainer scripts."""
import hashlib
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile


def packages(folder):
    desktop, = folder.glob("hearthav_*.deb")
    core, = folder.glob("hearthav-core_*.deb")
    for path, name in ((desktop, "hearthav"), (core, "hearthav-core")):
        assert subprocess.check_output(["dpkg-deb", "-f", path, "Package"], text=True).strip() == name
    return desktop, core


def inventory(root):
    result = {}
    for path in root.rglob("*"):
        item = path.lstat()
        if stat.S_ISDIR(item.st_mode):
            continue
        if stat.S_ISLNK(item.st_mode):
            data = os.readlink(path)
        else:
            assert stat.S_ISREG(item.st_mode)
            data = hashlib.sha256(path.read_bytes()).hexdigest()
        result[str(path.relative_to(root))] = item.st_mode, data
    return result


def check(scratch, baseline, previous, current):
    root = scratch/"root"
    db = root/"var/lib/dpkg"
    (db/"updates").mkdir(parents=True)
    (db/"status").touch()
    managed = [baseline, *previous, *current]
    # All inputs must be trusted local packages, without triggers or scripts.
    for path in managed:
        meta = subprocess.check_output(["dpkg-deb", "--ctrl-tarfile", path])
        with tarfile.open(fileobj=io.BytesIO(meta)) as archive:
            assert set(archive.getnames()) <= {".", "./control", "./md5sums"}
    args = ["dpkg", f"--root={root}", f"--admindir={db}", f"--log={scratch}/dpkg.log",
            "--force-not-root", "--no-triggers"]
    state = root/"var/lib/hearthd"
    state.mkdir()
    (state/"fixture").write_bytes(b"local state")
    for index, batch in enumerate([(baseline,), previous, current, previous, current, (baseline,)]):
        if index == 5:
            subprocess.run([*args, "--remove", "hearthav-core"], check=True)
        subprocess.run([*args, "--unpack", *batch], check=True)
        expected = scratch/f"reference-{index}"
        for archive in batch:
            subprocess.run(["dpkg-deb", "-x", archive, expected], check=True)
        # Compare paths, content, symlink targets and permission bits. Include
        # removed files so stale executable or unit files cannot pass.
        actual = {k: v for k, v in inventory(root).items() if not k.startswith("var/lib/dpkg/")}
        assert (state/"fixture").read_bytes() == b"local state"
        del actual["var/lib/hearthd/fixture"]
        clean = inventory(expected)
        assert actual == clean, [k for k in actual.keys() | clean.keys() if actual.get(k) != clean.get(k)]
    print("PASS offline dpkg unpack, upgrade, rollback, re-upgrade and desktop-only restore")


if __name__ == "__main__":
    if not __debug__ or not os.getuid() or len(sys.argv) != 4:
        raise SystemExit("Run unprivileged with assertions enabled. Supply a trusted 4.0 desktop .deb and previous and current package directories.")
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp), Path(sys.argv[1]).resolve(), packages(Path(sys.argv[2]).resolve()),
              packages(Path(sys.argv[3]).resolve()))
