#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Replay the integrated scanner on both immutable distribution images.

Copy this file beside guest_distribution.py. The earlier paired study uses
the original harness unchanged. The guest directories, images and inventory
are independent of the scanner's temporary profile.
"""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from guest_distribution import PARTS, benchmark, inventory, require, write

SOURCE = "03ee13130b8c871a803f2ba3ad3ceadaff2d3777"
MANIFEST = "f0d6ac92b28d7639ba80f15187281f456c38a71e318fdb57cfaf0b5e0e8f0cd7"
WORKER = "60ee449886368fe5f645ac84f3876874920a36851b71e4e8a95583ca1fe58df4"
GUEST = {"mint": "hearth-rescueqa", "pop": "hearth-corpus"}


def verify(distro, root, app):
    require(os.getuid() == os.geteuid() != 0 and os.uname().nodename == GUEST[distro]
            and subprocess.check_output(["systemd-detect-virt", "--vm"]).strip() == b"kvm",
            "Use the designated guest account")
    required = os.ST_RDONLY | os.ST_NODEV | os.ST_NOEXEC | os.ST_NOSUID
    require(root.resolve(strict=True) == root and os.statvfs(root).f_flag & required == required and
            subprocess.check_output(["findmnt", "-nro", "FSTYPE", root]).strip() == b"squashfs",
            "Require the protected distribution image")
    require(app.resolve(strict=True) == app and app.stat().st_uid == os.getuid(),
            "Incorrect scanner location")
    for name, sha in (("SHA256SUMS", MANIFEST), ("hearth-engine", WORKER)):
        path = app / name
        require(path.is_file() and not path.is_symlink() and
                hashlib.sha256(path.read_bytes()).hexdigest() == sha, "Incorrect scanner build")
    subprocess.run(["sha256sum", "--quiet", "--check", "SHA256SUMS"], cwd=app, check=True, timeout=120)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-guest", action="store_true", required=True)
    parser.add_argument("distro", choices=GUEST)
    parser.add_argument("part", type=int, choices=range(PARTS))
    args = parser.parse_args()
    root = Path("/mnt") / (args.distro + "-root")
    app = Path.home() / "distro-reeval"
    verify(args.distro, root, app)
    with tempfile.TemporaryDirectory() as home:
        os.environ.clear()
        os.environ.update(HOME=home, LANG="C.UTF-8", PATH="/usr/bin:/bin")
        os.chdir(home)
        sys.path.insert(0, str(app))
        import alert_rules
        import scanner
        entries, counts, digest = inventory(root, args.part)
        key = dict(arm="integrated", distro=args.distro, part=args.part)
        write(kind="start", **key, visible=counts, selected=len(entries), manifest=digest,
              software=MANIFEST)
        benchmark(scanner, alert_rules, home, entries, key)


if __name__ == "__main__":
    main()
