#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Check a trusted local companion and data ISO without mounting or installing them."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))
import _paths  # noqa: F401
from recovery import RUNTIME


def check(release, core, work):
    app = release / "HearthAV"
    package = release / "HearthAV-Offline-amd64.deb"
    iso = release / "HearthAV-offline-tools-x86_64.iso"
    payload = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", package])
    with tarfile.open(fileobj=io.BytesIO(payload)) as archive:
        root = archive.getmember(".")
        assert root.isdir() and (root.uid, root.gid, root.mode) == (0, 0, 0o755)

    disc = work / "disc"
    subprocess.run(["xorriso", "-no_rc", "-osirrox", "on", "-indev", iso,
                    "-extract", "/", disc], check=True)
    subprocess.run(["dpkg-deb", "-x", package, work / "deb"], check=True)
    runtime = work / "deb/usr/lib/hearthav-offline/runtime"
    files = {name: runtime / name for name in (*RUNTIME, "hearth-engine")}
    files.update({
        "offline.py": (app / "src/offline_rescue/offline.py"
                       if (app / "src/offline_rescue/offline.py").is_file() else app / "offline.py"),
        "hearthav-offline-reader": (app / "prebuilt/hearthav-offline-reader"
                                    if (app / "prebuilt/hearthav-offline-reader").is_file()
                                    else app / "hearthav-offline-reader"),
    })
    assert {p.name for p in disc.iterdir()} == set(files) | {"checksums"}
    sums = []
    for name, source in sorted(files.items()):
        entry = disc / name
        mode = entry.lstat().st_mode
        assert stat.S_ISREG(mode) and not mode & 0o222, name
        assert bool(mode & 0o111) == bool(source.stat().st_mode & 0o111), name
        body = entry.read_bytes()
        assert body == source.read_bytes(), name
        sums.append(f"{hashlib.sha256(body).hexdigest()}  {name}\n")
    assert (disc / "checksums").read_bytes() == "".join(sums).encode()
    print("PASS ISO contents, checksums, executable bits and package root mode")

    # The release builder uses 022. A developer's direct invocation may use 002.
    build_offline = app / "packaging/build-offline.py" if (app / "packaging/build-offline.py").is_file() else app / "build-offline.py"
    subprocess.run([sys.executable, "-IB", build_offline, "--core", core,
                    "--tools-iso", work / iso.name, work / package.name], check=True,
                   umask=0o002, env={**os.environ, "TZ": "Pacific/Honolulu"})
    for original in (package, iso):
        assert original.read_bytes() == (work / original.name).read_bytes(), original
    print("PASS byte-identical direct companion and ISO rebuild")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release", type=Path, help="Local output of build-release.sh")
    parser.add_argument("core", type=Path, help="Unified stage used for this build")
    args = parser.parse_args()
    if not __debug__ or not os.getuid():
        parser.error("Use a regular user with assertions enabled.")
    with tempfile.TemporaryDirectory() as directory:
        check(args.release.resolve(strict=True), args.core.resolve(strict=True), Path(directory))
