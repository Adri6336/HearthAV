#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Check the optional CPython 3.10 edition in the offline execution-gate guest."""

import argparse
import gzip
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "gates"))
import guest

H2, require, sha = guest.H2, guest.require, guest.sha
REV = "98822095612d5ed297bbb0d1c6c049d59547758b"
# These two destinations are the resolved targets of the pinned image's
# /usr/bin/python3 and /usr/bin/python3-config links. Bind only inside Docker.
PYTHON = {
    "/usr/bin/python3.10": "/usr/bin/python3.12",
    "/usr/bin/x86_64-linux-gnu-python3.10-config": "/usr/bin/x86_64-linux-gnu-python3.12-config",
    **{"/usr/" + item: "/usr/" + item for item in
       ("lib/python3.10", "include/python3.10", "include/x86_64-linux-gnu/python3.10")},
}
HEADERS = ("clamav.h", "clamav-version.h", "clamav-types.h", "openssl", "x86_64-linux-gnu/openssl")
LIMIT = 256 * 1024


def sources():
    git = ["git", "--no-replace-objects"]
    subprocess.run([*git, "merge-base", "--is-ancestor", REV, "HEAD"], cwd=guest.ROOT, check=True)
    return subprocess.check_output([*git, "archive", REV, "LICENSE",
                                    *("HearthAV/" + p for p in guest.FILES)], cwd=guest.ROOT)


def identity(archive):
    return dict(revision=REV, source_sha256=H2["source_digest"](archive), image=H2["IMAGE"],
                kernel_sha256=H2["KERNEL"], runner_sha256=sha(Path(__file__).read_bytes()),
                gate_sha256=sha(Path(guest.__file__).read_bytes()), sandbox_sha256=sha(Path(H2["__file__"]).read_bytes()))


def stage_inputs(stage, headers):
    inputs = {}
    for source in (*H2["SUPPORT"], *PYTHON):
        inputs[source] = (Path(source), stage / "support" / source[1:])
    for name in HEADERS:
        rel = "usr/include/" + name
        inputs[rel] = (headers / rel, stage / "headers" / rel)
    hashes = {}
    for key, (src, target) in inputs.items():
        target.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            # Exclude local customizations, generated files and development links.
            ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "dist-packages", "site-packages",
                                            "sitecustomize.py", "config-3.10-*", "numpy")
            shutil.copytree(src, target, ignore=ignore if key in PYTHON else None, symlinks=True)
            alias = target / "_sysconfigdata__linux_x86_64-linux-gnu.py"
            if key == "/usr/lib/python3.10" and alias.is_symlink():
                require(alias.resolve().parent == target.resolve(), "unexpected sysconfig path")
                content = alias.read_bytes()
                alias.unlink()
                alias.write_bytes(content)
            paths = sorted(target.rglob("*"))
            require(not any(p.is_symlink() for p in paths), "unexpected support link")
            rows = [(str(p.relative_to(target)), sha(p.read_bytes())) for p in paths if p.is_file()]
            hashes[key] = sha(json.dumps(rows).encode())
        else:
            shutil.copy(src, target)
            hashes[key] = sha(target.read_bytes())
    return hashes


def command(stage):
    args = guest.command(stage, "execution")
    for original, dest in PYTHON.items():
        pos = args.index("--entrypoint")
        args[pos:pos] = ["--mount", f"type=bind,src={stage}/support{original},dst={dest},readonly"]
    args[-1] = ("python3 -IBS -V\npython3-config --includes\n" + args[-1] + " --python-site")
    return args


def check_log(raw):
    guest.check_log("execution", raw)
    lines = raw.decode(errors="replace").splitlines()
    require(lines.count("Python 3.10.12") == 1, "wrong site interpreter")
    expected = [1000, 1001, 1000]
    require([s for s in lines if s.startswith("SYSTEM_PYTHON_SITE_BOUNDARY")] ==
            [f"SYSTEM_PYTHON_SITE_BOUNDARY {u}" for u in expected], "site boundary")
    results = [json.loads(s.split(" ", 1)[1]) for s in lines if s.startswith("SYSTEM_RESULT ")]
    require([(r["uid"], r["python_denied"], r["python_reads"]) for r in results] ==
            [(u, 22, 20) for u in expected], "site counts")


def verify(folder, archive):
    report = json.loads((folder / "receipt.json").read_bytes())
    require(report["identity"] == identity(archive), "source or harness drift")
    support = report["support"]
    require(set(support) == set(H2["SUPPORT"]) | set(PYTHON) | {"usr/include/" + h for h in HEADERS} and
            all(re.fullmatch("[0-9a-f]{64}", h) for h in support.values()), "support inventory")
    require(type(report["exit"]) is int and report["exit"] == 0, "wrong process exit")
    require(type(report["wall_ns"]) is int and report["wall_ns"] > 0, "bad duration")
    with gzip.open(folder / "site.log.gz") as stream:
        raw = stream.read(LIMIT)
    require(len(raw) < LIMIT and sha(raw) == report["log_sha256"], "site log drift")
    check_log(raw)
    print("Verified execution gate, 66 Python refusals, 60 Python reads and three site boundary checks")


def capture(folder, headers, archive):
    folder.mkdir(mode=0o700)
    record = {"identity": identity(archive)}
    with tempfile.TemporaryDirectory() as stage:
        stage = Path(stage)
        subprocess.run(["tar", "-xf", "-"], input=archive, cwd=stage, check=True)
        record["support"] = stage_inputs(stage, headers)
        start = time.monotonic_ns()
        proc = subprocess.run(command(stage), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=360)
        record.update(exit=proc.returncode, wall_ns=time.monotonic_ns() - start, log_sha256=sha(proc.stdout))
        (folder / "site.log.gz").write_bytes(gzip.compress(proc.stdout, mtime=0))
        (folder / "receipt.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    verify(folder, archive)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", nargs=2, type=Path, metavar=("NEW_DIRECTORY", "HEADER_ROOT"))
    args = parser.parse_args()
    if args.capture:
        capture(*args.capture, sources())
    else:
        verify(HERE / "guest", sources())
