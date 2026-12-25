#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Unprivileged disposable vault tests across an abrupt guest shutdown.

Use a trusted compatible x86-64 guest kernel with ext4 and virtio built in.
The monitor sends quit only to our own no-NIC QEMU child. All disks are new
regular files. The guest system is read-only. Its single small writable
test image is passed to the second guest to observe and verify recovery.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
APP = HERE.parents[1] / "HearthAV"
FILES = ("core_alerts", "correlation", "decisions", "events", "guard", "inspection", "intake", "ledger",
         "mountpolicy", "preservation", "scanner", "test_vault_restart", "vault")
BOUNDARIES = tuple(runpy.run_path(str(APP / "test_vault_restart.py"))["CASES"])
INIT = """#!/bin/busybox sh
set -eu
B=/bin/busybox
test $$ = 1
test -c /dev/console || $B mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
trap 'echo VAULT_GUEST_ERROR; /bin/busybox sleep 10' EXIT
$B mount -t proc proc /proc
$B mount -t sysfs sysfs /sys
$B grep -qw hearth_vault_test /proc/cmdline
test "$($B cat /sys/class/block/vdb/size)" = 131072
$B mount -t ext4 -o nodev,noexec,nosuid /dev/vdb /fixture
/usr/bin/python3 -IBS /actor.py
trap - EXIT
$B sleep 15
"""


def build(guest):
    for name in ("dev", "sys", "proc", "usr/bin", "bin", "etc", "fixture", "qa"):
        (guest / name).mkdir(parents=True)
    (guest / "init").write_text(INIT)
    (guest / "init").chmod(0o755)
    (guest / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\ntester:x:1000:1000::/fixture:/bin/sh\n")
    (guest / "etc/group").write_text("root:x:0:\ntester:x:1000:\n")
    deps = runpy.run_path(str(APP / "vm/check-managed.py"))["copy_deps"]
    shutil.copy("/bin/busybox", guest / "bin")
    if subprocess.run(["ldd", "/bin/busybox"], capture_output=True).returncode == 0:
        deps("/bin/busybox", guest)
    shutil.copy("/usr/bin/python3", guest / "usr/bin")
    deps("/usr/bin/python3", guest)
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    stdlib = Path("/usr/lib") / version
    shutil.copytree(stdlib, guest / "usr/lib" / version, symlinks=True,
                    ignore=shutil.ignore_patterns("__pycache__", "site-packages", "dist-packages"))
    for module in (stdlib / "lib-dynload").glob("*.so"):
        deps(module, guest)
    for name in FILES:
        shutil.copyfile(APP / (name + ".py"), guest / "qa" / (name + ".py"))
    shutil.copyfile(HERE / "vault_cut_actor.py", guest / "actor.py")


def volume(path, content, size):
    with path.open("xb") as out:
        out.truncate(size * 1024**2)
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", content, "-E", "root_owner=0:0", path],
                   stdin=subprocess.DEVNULL, check=True, timeout=90)


def boot(base, system, disk, stage, policy, phase, config):
    serial = base / (phase + ".log")
    marker = "VAULT_STOP" if phase == "interrupt" else "VAULT_CHECK"
    args = [config.qemu, "-no-user-config", "-nodefaults", "-no-reboot", "-display", "none",
            "-nic", "none", "-serial", "file:" + str(serial), "-monitor", "stdio", "-m", "384M",
            "-accel", "kvm" if config.kvm else "tcg", "-cpu", "host" if config.kvm else "max",
            "-kernel", config.kernel, "-append", "console=ttyS0 root=/dev/vda ro init=/init panic=-1 "
            f"loglevel=3 hearth_vault_test boundary={stage} flush={policy} phase={phase}",
            "-drive", f"file={system},format=raw,if=virtio,readonly=on",
            "-drive", f"file={disk},format=raw,if=virtio,cache=writethrough"]
    if config.firmware:
        args.extend(["-L", config.firmware])
    if config.bios:
        args.extend(["-bios", config.bios])
    started = time.monotonic()
    sample = None
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE, cwd=base) as machine:
        try:
            while machine.poll() is None and time.monotonic() - started < 90:
                if serial.exists():
                    output = serial.read_bytes()
                    for line in output.splitlines(keepends=True):
                        if line.startswith((marker + " ").encode()) and line.endswith(b"\n"):
                            sample = json.loads(line.split(b" ", 1)[1])
                            break
                    if sample or b"VAULT_GUEST_ERROR" in output:
                        break
                time.sleep(0.005)
        finally:
            try:
                _, errors = machine.communicate(b"quit\n", timeout=12)
            except subprocess.TimeoutExpired:
                machine.kill()
                machine.wait()
                raise
    if machine.returncode or not sample or sample["stage"] != stage or sample["policy"] != policy:
        print(errors.decode(errors="replace")[-1200:], file=sys.stderr)
        if serial.exists():
            print(serial.read_text(errors="replace").split("Kernel panic")[0][:1600], file=sys.stderr)
        raise RuntimeError(f"Failed guest {stage} {policy} {phase}")
    return sample


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--bios")
    parser.add_argument("--firmware")
    parser.add_argument("--kvm", action="store_true")
    parser.add_argument("--stages", choices=BOUNDARIES, nargs="+", default=BOUNDARIES)
    args = parser.parse_args()
    if not 0 < os.getuid() == os.geteuid() or sys.executable != "/usr/bin/python3" or not __debug__:
        parser.error("Use /usr/bin/python3 -IBS with an ordinary test account")
    if len(set(args.stages)) != len(args.stages):
        parser.error("Repeated boundary")
    args.kernel = args.kernel.resolve(strict=True)
    os.umask(0o022)
    with tempfile.TemporaryDirectory(prefix="hearth-vault-guest-") as name:
        base = Path(name)
        guest, system = base / "root", base / "system.ext4"
        build(guest)
        volume(system, guest, 256)
        blank = base / "template"
        blank.mkdir()
        (blank / ".disposable").write_text("HearthAV file trial\n")
        print(json.dumps(dict(kind="start", kernel_sha256=sha(args.kernel), kvm=args.kvm,
                              stages=args.stages, actor=sha(guest / "actor.py"),
                              sources={p.name: sha(p) for p in sorted((guest / "qa").glob("*.py"))})),
              flush=True)
        count = 0
        for index, stage in enumerate(args.stages):
            cases = ("sync", "natural") if index % 2 else ("natural", "sync")
            for policy in cases:
                with tempfile.TemporaryDirectory(dir=base) as temporary:
                    trial = Path(temporary)
                    disk = trial / "note.ext4"
                    volume(disk, blank, 64)
                    stop = boot(trial, system, disk, stage, policy, "interrupt", args)
                    check = boot(trial, system, disk, stage, policy, "observe", args)
                    if stop["kernel"] != check["kernel"]:
                        raise RuntimeError("Kernel changed between phases")
                    count += 1
                    print(json.dumps(dict(kind="trial", trial=count, stop=stop, check=check)), flush=True)
        print(json.dumps(dict(kind="end", trials=count)), flush=True)


if __name__ == "__main__":
    main()
