#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Measure five Debian editions in disposable exports, without installing or starting services."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = "71fc4e45e758499505bcd88535f0d87059df44be"
REV = "98822095612d5ed297bbb0d1c6c049d59547758b"
PATHS = "LICENSE HearthAV/LICENSE HearthAV/hearthav HearthAV/src HearthAV/native HearthAV/confinement HearthAV/system HearthAV/packaging HearthAV/prebuilt/hs_atlas.bin".split()
EDITIONS = ("lsm", "session", "site", "gate", "ordinary")
LIMIT = 12 * 1024**2


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def execute(*args, **kwargs):
    subprocess.run(args, check=True, timeout=150, **kwargs)


def measure(output, candidate):
    """Run in a fresh interpreter for each selector so import-time decisions cannot leak."""
    base = Path.cwd()
    sys.path[:0] = [str(base / "packaging"), str(base),
                    *(str(p) for p in sorted((base / "src").iterdir()) if p.is_dir())]
    import package
    guard = package.guard
    require(package.MAX_PACKAGE_BYTES == LIMIT and guard.MAX == 4 * 1024**2, "budget drift")
    tree = output / "tree"
    package.stage(tree)
    # Measure oversized historical trees without relaxing package.build's read cap.
    out = output / "measured.deb"
    execute("/usr/bin/dpkg-deb", "--root-owner-group", "-Zxz", "-z6", "--build", tree, out,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SOURCE_DATE_EPOCH": package.EPOCH})
    row = dict(size=out.stat().st_size, sha256=digest(out), files=len(guard.SOURCES) + 1,
               caches=len(guard.BYTECODE), verified=False)
    if row["size"] <= LIMIT:
        package.validate(guard.read_file(out, LIMIT))
        row["verified"] = True
    if candidate:
        require(row["verified"], f"oversize candidate {row}")
        repeat = output / "production.deb"
        package.build(repeat)
        row["repeat_sha256"] = digest(repeat)
        require(row["sha256"] == row["repeat_sha256"], "second build differs")
    (output / "size.json").write_text(json.dumps(row) + "\n")


def prepare(path, revision, headers, lsm):
    """Share the same x86-64 LSM build. Compile all other helpers at each revision."""
    path.mkdir()
    data = subprocess.check_output(["git", "--no-replace-objects", "archive", revision, *PATHS])
    execute("tar", "-xf", "-", cwd=path, input=data)
    source = path / "HearthAV"
    execute("./packaging/build.sh", headers, cwd=source)
    execute("./packaging/build-shield.sh", cwd=source)
    helpers = path / "helpers"
    helpers.mkdir()
    for name in ("hearth-desk", "hearth-gate", "hearth-lsm.enabled"):
        shutil.copy(lsm / name, helpers / name)
    for script, binary in (("exec-gate/build.sh", "hearth-exec-gate"),
                           ("python-policy/build-site.sh", "_hearthav_policy.so"),
                           ("python-policy/build.sh", "hearth-python3")):
        execute(source / "confinement" / script, helpers / binary)
    with (helpers / "hearthav-session.profile").open("xb") as profile:
        execute("/usr/bin/python3", "-IBS", source / "confinement/apparmor/profile.py", "alex", stdout=profile)
    return {p.name: digest(p) for p in sorted(helpers.iterdir())}


def build_edition(path, edition, candidate):
    folder = path / edition
    folder.mkdir()
    source = folder / "HearthAV"
    shutil.copytree(path / "HearthAV", source)
    extras = {"lsm": ("hearth-desk", "hearth-gate", "hearth-lsm.enabled"),
              "session": ("hearth-python3", "hearthav-session.profile"),
              "gate": ("hearth-exec-gate",), "site": ("hearth-exec-gate", "_hearthav_policy.so"),
              "ordinary": ()}
    for name in extras[edition]:
        shutil.copy(path / "helpers" / name, source / name)
    execute(sys.executable, "-IBS", Path(__file__).resolve(), "--measure", folder,
            *(["--candidate"] if candidate else []), cwd=source)
    row = json.loads((folder / "size.json").read_bytes())
    print(path.name, edition, row["size"], "room", LIMIT - row["size"], flush=True)
    return row


def validate(results):
    require(results["revisions"] == [BASE, REV] and results["runner"] == digest(Path(__file__)), "input drift")
    require(set(results["builds"]) == set(EDITIONS), "edition set")
    require(results["helpers"]["before"] == results["helpers"]["after"], "different helpers")
    for edition, counts in zip(EDITIONS, (215, 214, 215, 191, 189)):
        optional = edition in ("lsm", "session", "site")
        old, new = results["builds"][edition]
        for record in (old, new):
            n = record["size"]
            require(type(n) is int and 0 < n and record["verified"] is (n <= LIMIT), "budget mismatch")
            require(len(bytes.fromhex(record["sha256"])) == 32, "missing package hash")
        require(new["verified"] and new["repeat_sha256"] == new["sha256"], "repeat mismatch")
        require([old["files"], new["files"]] == [counts + (44 if optional else 0), counts], "file count")
        require([old["caches"], new["caches"]] == ([66, 22] if optional else [0, 0]), "cache count")
    print("Verified five inventory comparisons and five repeat builds")


def capture(output, headers, lsm):
    require(os.getuid() != 0 and sys.version_info[:2] == (3, 10), "use an unprivileged CPython 3.10 builder")
    execute("git", "--no-replace-objects", "merge-base", "--is-ancestor", REV, "HEAD")
    execute("git", "--no-replace-objects", "diff", "--exit-code", BASE, REV, "--",
            "HearthAV/confinement", "HearthAV/native", "HearthAV/packaging")
    output.mkdir(mode=0o700)
    report = dict(revisions=[BASE, REV], runner=digest(Path(__file__)), helpers={}, builds={})
    with tempfile.TemporaryDirectory() as temp:
        paths = [Path(temp) / side for side in ("before", "after")]
        for path, revision in zip(paths, (BASE, REV)):
            report["helpers"][path.name] = prepare(path, revision, headers, lsm)
        for edition in EDITIONS:
            report["builds"][edition] = [build_edition(path, edition, path == paths[1]) for path in paths]
            (output / "builds.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        validate(report)
        execute(sys.executable, "-IBS", HERE / "startup.py", "--capture", output / "startup.json",
                *(p / "site/tree" for p in paths))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, nargs=3, metavar=("NEW_DIRECTORY", "HEADER_ROOT", "LSM_DIRECTORY"))
    parser.add_argument("--measure", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--candidate", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.capture:
        capture(*(p.resolve() for p in args.capture))
    elif args.measure:
        measure(args.measure, args.candidate)
    else:
        validate(json.loads((HERE / "builds.json").read_bytes()))
