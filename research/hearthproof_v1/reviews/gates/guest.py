#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Replay three historical controls and four current profiles on offline KVM guests."""

import argparse
import gzip
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
H2 = runpy.run_path(str(HERE.parents[1] / "h2/kernel/replay.py"))
require, sha = H2["require"], H2["digest"]
BASE = "6041cee670ec769768b95f9844b3054f9e5d0e89"
REV = "fb458a0c949c4ec86cd37b43b5eb0055101899b7"
CONTROLS = {"old-execution": "--system-gate", "old-input": "--inputs", "strict-only": "--inputs"}
KNOWN_MISSES = {"old-execution", "strict-only"}
MODES = {**CONTROLS, "shield": "", "execution": "--system-gate", "dedicated": "--inputs", "bind": "--inputs --bind"}
FILES = ("hearthav", "LICENSE", "src", "native", "confinement", "system", "tests/vm", "prebuilt/hs_atlas.bin",
         *("packaging/" + name for name in ("build.sh", "build-shield.sh", "build-hearthshell.sh",
                                            "build-immune.sh", "package.py")))


def sources():
    archives = {}
    for rev in (BASE, REV):
        subprocess.run(["git", "--no-replace-objects", "merge-base", "--is-ancestor", rev, "HEAD"],
                       cwd=ROOT, check=True)
        archives[rev] = subprocess.check_output(["git", "--no-replace-objects", "archive", rev, "LICENSE",
                                                *("HearthAV/" + x for x in FILES)], cwd=ROOT)
    return archives


def stage_source(stage, archives, mode):
    """Supply missing build inputs to the old harness. Alter one directive only in the labelled control."""
    revision = BASE if mode in CONTROLS else REV
    subprocess.run(["tar", "-xf", "-"], input=archives[revision], cwd=stage, check=True)
    if mode in CONTROLS:
        script = stage / "HearthAV/tests/vm/check-managed.py"
        body = script.read_text()
        before = '    for name in ("build.sh", "build-hearthshell.sh", "build-immune.sh", "package.py"):'
        require(body.count(before) == 1, "unknown staging code")
        script.write_text(body.replace(before,
            '    shutil.copy(ROOT / "src/audit_policy/shipping_manifest.json", work)\n'
            '    shutil.copy(ROOT / "prebuilt/hs_atlas.bin", work)\n' + before))
    if mode == "strict-only":
        unit = stage / "HearthAV/system/hearthav-input@.service"
        body = unit.read_text()
        before = "NoNewPrivileges=yes\n"
        require(body.count(before) == 1 and "ProtectSystem=" not in body, "unexpected historical unit")
        unit.write_text(body.replace(before, before + "ProtectSystem=strict\n"))


def command(stage, mode):
    """The pinned H2 sandbox binds only staged sources, headers and its named support files."""
    args = H2["command"](stage, "active")
    args[args.index("--memory=3g")] = "--memory=9g"
    args[args.index("/tmp:rw,exec,nosuid,nodev,size=1400m")] = "/tmp:rw,exec,nosuid,nodev,size=3500m"
    script = "check-shield.py" if mode == "shield" else "check-managed.py"
    options = "" if mode == "shield" else "--headers /lab/headers --race-only " + MODES[mode]
    args[-1] = ("mkdir /tmp/tester\ncd /lab/HearthAV\n"
                f"echo '{H2['KERNEL']}  /opt/vm-lab/vmlinuz' | sha256sum -c -\n"
                f"python3 -IB tests/vm/{script} --kvm --kernel /opt/vm-lab/vmlinuz {options}")
    return args


def check_status(lines, count):
    for key, value in (("CapInh", "0+"), ("CapEff", "0+"), ("CapPrm", "0+"), ("CapAmb", "0+"),
                       ("NoNewPrivs", "1"), ("Seccomp", "2")):
        fields = [line for line in lines if line.startswith(key + ":")]
        require(len(fields) == count and all(re.fullmatch(key + r":\s+" + value, f) for f in fields),
                f"missing or unexpected {key}")


def check_log(mode, raw):
    """Regrade the recorded log bytes without mounting anything or invoking a VM."""
    lines = raw.decode(errors="replace").splitlines()
    for item in ("/opt/vm-lab/vmlinuz: OK", "Detected virtualization kvm.", H2["RELEASE"]):
        require(lines.count(item) == 1, f"{mode}: guest identity")
    require(sum(s.startswith("systemd 255 (") for s in lines) == 1, f"{mode}: service manager")
    prefix = "HEARTH-VM-" if mode == "shield" else "MANAGED-VM-"
    if mode in KNOWN_MISSES:
        check_status(lines, 1)
        require([x for x in lines if x.startswith(prefix)] == [prefix + "EXIT 1"], "wrong failure")
        if mode == "old-execution":
            require(lines.count("AssertionError: First native launch succeeded") == 1, "execution control")
        else:
            require(sum(line.startswith("RuntimeError: Input was not denied CompletedProcess(args=['/usr/bin/bash'")
                        and "returncode=0" in line and "stdout=b'allowed\\n'" in line for line in lines) == 1,
                    "strict-only input control")
        return
    require([x for x in lines if x.startswith(prefix)] == [prefix + "PASS", prefix + "EXIT 0"],
            f"{mode}: unexpected guest exit")
    if mode == "shield":
        check_status(lines, 8)
        return
    direct = mode == "execution"
    unit = "hearthav-exec-gate.service" if direct else "hearthav-input@alex.service"
    isolated = "GATE_ISOLATED " + unit
    refused = [f"GATE_BAD_ROOT_REFUSED {unit} {bad}" for bad in ("null", "file:/etc")]
    if direct:
        markers = [isolated, "SYSTEM_GATE_PASS", "SYSTEM_BURST_PASS allowed=128 denied=128",
                   "SYSTEM_STOP_PASS", "SYSTEM_NESTED_REFUSED", *refused, isolated,
                   "SYSTEM_MOUNT_LOSS_REFUSED", isolated, "SYSTEM_RECOVERY_PASS"]
        results = [json.loads(line.split(" ", 1)[1]) for line in lines if line.startswith("SYSTEM_RESULT ")]
        require([(r["uid"], r["denied"], r["native_reads"]) for r in results] ==
                [(1000, 20, 20), (1001, 20, 20), (1000, 20, 20)], "execution or read counts")
        for expected in (40, 168):
            require(any(re.fullmatch(f"denied={expected} allowed=[1-9][0-9]* unknown=0 overflow=0", line)
                        for line in lines), "missing service counters")
    else:
        markers = ["PYTHON_LANDLOCK_PASS", "INPUT_MOUNT_LOSS_REFUSED"]
        if mode != "old-input":
            markers = [isolated, *markers, *refused, isolated, "INPUT_RECOVERY_PASS"]
            require("Interpreter gate denied=40 unknown=0 overflow=0" in lines, "input counters")
        require(lines.count("EXISTING_STORAGE") == int(mode == "bind"), "wrong storage profile")
        shells = [line.split()[1:3] for line in lines if line.startswith("INPUT_DENIED ")]
        require(shells == [["/usr/bin/bash", "20"], ["/usr/bin/dash", "20"]] * (1 if mode == "old-input" else 2),
                "input counts")
    require([line for line in lines if line in markers] == markers, f"{mode}: missing lifecycle markers")
    check_status(lines, 1 if mode == "old-input" else markers.count(isolated))


def identity(archive):
    return {"baseline": BASE, "revision": REV, "image": H2["IMAGE"], "kernel_sha256": H2["KERNEL"],
            "source_sha256": {rev: H2["source_digest"](data) for rev, data in archive.items()},
            "runner_sha256": sha(Path(__file__).read_bytes()),
            "sandbox_sha256": sha(Path(H2["__file__"]).read_bytes())}


def validate(folder, archive):
    record = json.loads((folder / "receipt.json").read_bytes())
    require(record["identity"] == identity(archive), "source, sandbox or image drift")
    require(set(record["boots"]) == set(MODES), "wrong profiles")
    require(set(record["support"]) == set(H2["SUPPORT"]) | {"headers"}, "missing support inputs")
    require(all(re.fullmatch("[0-9a-f]{64}", h) for h in record["support"].values()), "invalid input hash")
    for mode, row in record["boots"].items():
        with gzip.open(folder / f"{mode}.log.gz") as stream:
            raw = stream.read(256 * 1024)
        require(len(raw) < 256 * 1024 and sha(raw) == row["log_sha256"], "invalid guest log")
        require(type(row["exit"]) is int and row["exit"] == int(mode in KNOWN_MISSES), "wrong host exit")
        require(type(row["wall_ns"]) is int and row["wall_ns"] > 0, "invalid duration")
        check_log(mode, raw)
    print("Verified three historical controls (two expected misses) and four successful candidate boots")


def capture(output, headers, archive):
    output.mkdir(mode=0o700)
    record = {"identity": identity(archive), "support": {}, "boots": {}}
    with tempfile.TemporaryDirectory() as folder:
        stage = Path(folder)
        for path in H2["SUPPORT"]:
            target = stage / "support" / path[1:]
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(path, target)
            record["support"][path] = sha(target.read_bytes())
        include = stage / "headers/usr/include"
        for name in ("clamav.h", "clamav-version.h", "clamav-types.h", "openssl", "x86_64-linux-gnu/openssl"):
            source = headers / "usr/include" / name
            target = include / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if source.is_dir():
                shutil.copytree(source, target, symlinks=True)
            else:
                shutil.copy(source, target)
        files = sorted(include.rglob("*"))
        require(not any(p.is_symlink() for p in files), "use unpacked regular development headers")
        hashes = [(str(p.relative_to(include)), sha(p.read_bytes())) for p in files if p.is_file()]
        record["support"]["headers"] = sha(json.dumps(hashes).encode())
        for mode in MODES:
            with tempfile.TemporaryDirectory(dir=stage) as directory:
                source = Path(directory)
                stage_source(source, archive, mode)
                for name in ("support", "headers"):
                    shutil.copytree(stage / name, source / name)
                run_boot(source, mode, output, record)
    (output / "receipt.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    validate(output, archive)


def run_boot(stage, mode, output, record):
    start = time.monotonic_ns()
    p = subprocess.run(command(stage, mode), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, timeout=360)
    elapsed = time.monotonic_ns() - start
    (output / f"{mode}.log.gz").write_bytes(gzip.compress(p.stdout, mtime=0))
    require(p.returncode == int(mode in KNOWN_MISSES), f"{mode}: exit {p.returncode}")
    check_log(mode, p.stdout)
    record["boots"][mode] = dict(exit=p.returncode, wall_ns=elapsed, log_sha256=sha(p.stdout))
    print(mode, "reproduced miss" if mode in KNOWN_MISSES else "passed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, nargs=2, metavar=("NEW_DIRECTORY", "HEADER_ROOT"))
    args = parser.parse_args()
    if args.capture:
        capture(*args.capture, sources())
    else:
        validate(HERE / "guests", sources())
