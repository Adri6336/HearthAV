#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Check the core services on four fresh offline KVM guests, or verify existing receipts."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
REV = "ab51cb486cecc1aaf083043abade0f5e3e725bf1"
IMAGE = "sha256:1d6c71de523086974926946e13191b3357f28d698e29dfa48790f44f74adc0e0"
KERNEL = "fd1bce36d1f445baf7e5c93bf05c0eb33ae48889dddc099401f7c7f3a90ceb65"
RELEASE = "6.8.0-163-generic"
FILES = (
    "LICENSE", "hearthav", "confinement/lsm", "confinement/sensor", "confinement/sandbox",
    "packaging/build-bpf.sh", "packaging/build-shield.sh", "packaging/build-core.py",
    "native/shield/shield.c", "tests/vm/probe.c", "tests/vm/core_guest.py",
    "tests/vm/check-shield.py", "tests/vm/check-managed.py", "tests/vm/sensor_guest.py",
    "src/unified_core/core.py", "src/unified_core/correlation.py", "src/unified_core/firewall_adaptive.py",
    "src/audit_policy/guard.py", "src/audit_policy/shipping_manifest.json",
    "src/audit_policy/core_alerts.py", "src/monitoring/hearth_mesh_rules.py",
    "system/core-readme", *(f"system/hearthav-{unit}@.service" for unit in ("sensor", "protect", "shield", "job")),
)
SUPPORT = (
    "/usr/bin/xxd", "/usr/share/dbus-1/system.conf",
    "/usr/share/dbus-1/system.d/org.freedesktop.systemd1.conf",
    "/usr/lib/systemd/system/dbus.service", "/usr/lib/systemd/system/dbus.socket",
)
MODES = ("active", "unavailable", "active", "unavailable")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sources():
    subprocess.run(["git", "merge-base", "--is-ancestor", REV, "HEAD"], cwd=ROOT, check=True)
    return subprocess.check_output(
        ["git", "archive", "--format=tar", REV, "LICENSE", *("HearthAV/" + p for p in FILES)], cwd=ROOT)


def source_digest(archive):
    """Bind paths, file bytes, executable bits and the licence link, excluding tar metadata."""
    rows = []
    with tarfile.open(fileobj=io.BytesIO(archive)) as packed:
        for item in packed:
            if item.isfile():
                rows.append([item.name, bool(item.mode & 0o111), digest(packed.extractfile(item).read())])
            elif item.issym():
                require((item.name, item.linkname) == ("HearthAV/LICENSE", "../LICENSE"), "unexpected link")
                rows.append([item.name, "link", item.linkname])
            else:
                require(item.isdir(), "unexpected archive member")
    return digest(json.dumps(sorted(rows), separators=(",", ":")).encode())


def command(stage, mode):
    """Only bind a staged subset. The host checkout and Docker socket stay outside."""
    args = [
        "docker", "run", "--pull=never", "--rm", "--network", "none", "--read-only",
        "--user", f"{os.getuid()}:{os.getgid()}", "--cap-drop=ALL", "--security-opt", "no-new-privileges",
        "--device", "/dev/kvm", "--group-add", str(os.stat("/dev/kvm").st_gid),
        "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=1400m", "--pids-limit", "160",
        "--memory=3g", "-e", "HOME=/tmp/tester", "--mount", f"type=bind,src={stage},dst=/lab,readonly",
    ]
    for path in SUPPORT:
        args.extend(["--mount", f"type=bind,src={stage}/support{path},dst={path},readonly"])
    cmd = (
        "mkdir /tmp/tester\ncd /lab/HearthAV\n"
        f"echo '{KERNEL}  /opt/vm-lab/vmlinuz' | sha256sum -c -\n"
        "python3 -IB packaging/build-core.py /tmp/core\n"
        "python3 -IB tests/vm/check-shield.py --kvm --kernel /opt/vm-lab/vmlinuz --core /tmp/core"
    )
    if mode == "unavailable":
        cmd += " --no-bpf-lsm"
    return args + ["--entrypoint", "/bin/sh", IMAGE, "-ec", cmd]


def expected(mode):
    require(mode in MODES, "unknown mode")
    gate = ["CORE_LSM_PASS", "CORE_DENIALS_PASS"] if mode == "active" else ["CORE_INACTIVE_PASS"]
    return ["CORE_SENSOR_PASS", "CORE_EXTENDED_PASS", *gate, "CORE_JOB_PASS",
            "CORE_WATCHDOG_PASS", "HEARTH-VM-PASS", "HEARTH-VM-EXIT 0"]


def parse(raw, mode):
    lines = raw.decode("utf-8", errors="replace").splitlines()
    require("/opt/vm-lab/vmlinuz: OK" in lines and "Detected virtualization kvm." in lines,
            "missing kernel or accelerator evidence")
    identity, = [line for line in lines if line.startswith("CORE_GUEST ")]
    _, release, boot = identity.split()
    require(release == RELEASE and str(uuid.UUID(boot)) == boot, "wrong guest identity")
    markers = [line for line in lines if line.startswith(("CORE_", "HEARTH-VM-")) and line != identity]
    require(markers == expected(mode), "incomplete or unexpected guest status")
    return {"mode": mode, "kernel": release, "boot_id": boot, "markers": markers, "log_sha256": digest(raw)}


def validate(report, archive):
    require(report["revision"] == REV and report["image"] == IMAGE and
            report["kernel_sha256"] == KERNEL and report["source_sha256"] == source_digest(archive) and
            report["driver_sha256"] == digest(Path(__file__).read_bytes()), "source or image drift")
    require(set(report["support"]) == set(SUPPORT) and
            all(re.fullmatch("[0-9a-f]{64}", h) for h in report["support"].values()), "support inputs")
    ids = set()
    for name, row in zip(MODES, report["boots"], strict=True):
        boot = uuid.UUID(row["boot_id"])
        require(str(boot) == row["boot_id"] and boot.version == 4 and boot not in ids, "boot identity")
        require(row["mode"] == name and row["kernel"] == RELEASE and row["markers"] == expected(name)
                and type(row["wall_ns"]) is int and row["wall_ns"] > 0 and row["returncode"] == 0
                and re.fullmatch("[0-9a-f]{64}", row["log_sha256"]), "guest control failed")
        ids.add(boot)


def run(output, archive):
    require(os.getuid() == os.geteuid() != 0, "run as an ordinary account")
    output.mkdir(exist_ok=False, mode=0o700)
    report = {"revision": REV, "image": IMAGE, "kernel_sha256": KERNEL, "source_sha256": source_digest(archive),
              "driver_sha256": digest(Path(__file__).read_bytes()), "support": {}, "boots": []}
    with tempfile.TemporaryDirectory(prefix="hearth-h2-") as folder:
        stage = Path(folder)
        subprocess.run(["tar", "-xf", "-"], input=archive, cwd=stage, check=True)
        for path in SUPPORT:
            target = stage / "support" / path[1:]
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(path, target)
            report["support"][path] = digest(target.read_bytes())
        for index, mode in enumerate(MODES, start=1):
            log = output / f"boot-{index}.log"
            args = command(stage, mode)
            start = time.monotonic_ns()
            with log.open("xb") as stream:
                process = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=stream,
                                         stderr=subprocess.STDOUT, timeout=240)
            elapsed = time.monotonic_ns() - start
            process.check_returncode()
            row = parse(log.read_bytes(), mode)
            report["boots"].append(dict(row, wall_ns=elapsed, returncode=process.returncode))
            print(index, mode, row["boot_id"], "PASS", flush=True)
    validate(report, archive)
    (output / "receipt.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--run", type=Path, help="new private directory for local logs and receipt")
    group.add_argument("--verify", type=Path, help="validate an archived receipt without Docker")
    args = parser.parse_args()
    archive = sources()
    if args.run:
        run(args.run, archive)
    else:
        validate(json.loads(args.verify.read_bytes()), archive)
        print("Verified four archived kernel guest receipts")


if __name__ == "__main__":
    main()
