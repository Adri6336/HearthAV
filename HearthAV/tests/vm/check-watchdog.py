#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Check managed scanner and timer lifecycles with PID 1 in a disposable offline guest."""
import argparse
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

CHECK = r'''#!/bin/sh
set -eu
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
finish() {
    rc=$?
    trap - EXIT
    if test "$rc" != 0; then
        journalctl -a --no-pager -u hearthav-monitor@alex -u hearthav-verify@alex -n 16 || :
        systemctl --no-pager status hearthav-monitor@alex hearthav-verify@alex.timer hearthav-verify@alex || :
        cat /home/alex/.local/state/hearthav/status.json || :
    fi
    poweroff -f
}
trap finish EXIT
mkdir -p /home/alex/.local/state/hearthav /home/alex/Documents /home/alex/Desktop
echo 'XDG_DOWNLOAD_DIR="$HOME/Downloads"' >/home/alex/.config/user-dirs.dirs
chown -R alex:alex /home/alex
mkdir -p /run/hearthav-guard
chown 980:980 /run/hearthav-guard
# Empty initial guard checkpoint. No health approval or lease exists.
(
    while true; do
        echo '{"healthy":false,"audit_anchor":null,"audit_anchors":{},"checked_at":'$(date +%s)'}' >/run/checkpoint
        chown 980:980 /run/checkpoint
        mv /run/checkpoint /run/hearthav-guard/health.json
        sleep 15
    done
) &
systemctl start dbus.socket dbus.service
systemctl enable hearthav-monitor@alex.service hearthav-verify@alex.timer
systemctl start hearthav-monitor@alex.service
/usr/bin/python3 -IBS /test.py
echo WATCHDOG_GUEST_PASS
'''

# Start the real monitor through the packaged reader. Substitute the signature
# engine and kernel status source, keeping the journal, watches and coverage checks.
FIXTURE = r'''
from pathlib import Path
import os, sys, time
assert "hearth_vm_fixture" in Path("/proc/cmdline").read_text().split() and os.getuid() == 1000
sys.path.insert(0, "/usr/lib/hearthav")
import guard
if sys.argv[1] == "verify":
    while Path("/run/hold").exists():
        time.sleep(.1)
    if Path("/run/fault").exists():
        sys.exit(1)
    os.execv(guard.UNIFIED_DESK, [guard.UNIFIED_DESK, "respond", "--managed"])
assert os.readlink("/proc/self/exe") == guard.UNIFIED_DESK
import monitor
class FixtureEngine:
    db = ()
    info = dict(engine="fixture", signatures=1, database=10, db_time=int(time.time()))
    def __init__(self, *, startup_check, live=False):
        startup_check()
    def __enter__(self):
        return self
    def __exit__(self, *args):
        pass
    def scan(self, fd):
        return None
    def cancel(self):
        pass
def snapshot(uid, cursor=(0, 0)):
    assert uid == 1000
    gap = Path("/run/loss").exists()
    return [1, "lsm", "strict", False, gap, True, [], 0, None, False, not gap]
monitor.Engine = FixtureEngine
monitor.core_alerts.unified_snapshot = snapshot
monitor.serve()
'''

PROBES = r'''
from pathlib import Path
import json, os, subprocess, sys, time
assert "hearth_vm_fixture" in Path("/proc/cmdline").read_text().split()
sys.path.insert(0, "/usr/lib/hearthav")
import guard
monitor = "hearthav-monitor@alex.service"
verify = "hearthav-verify@alex.service"
timer = "hearthav-verify@alex.timer"
accounts = {1000: "alex"}
def ctl(*args, ok=True):
    result = subprocess.run(["systemctl", *args], check=ok, timeout=30)
    assert (result.returncode == 0) == ok
def expect(issues, *, busy=False):
    until = time.monotonic()+65
    while True:
        result = guard.managed_service_issues(accounts, "d"*64)
        if result == issues and (not busy or guard._lifecycle_units({verify})[verify]["SubState"] == "start"):
            break
        if time.monotonic() > until:
            print(guard._lifecycle_units({monitor, verify, timer}), flush=True)
            raise AssertionError((result, issues))
        time.sleep(.4)
    print("LIFECYCLE", issues or "ready", "running" if busy else "", flush=True)
if len(sys.argv) == 2:
    assert os.getuid() == 980
    expect([])
    sys.exit()
unconfirmed = ["managed_verifier_unconfirmed"]
expect(unconfirmed)
ctl("start", timer)
expect([])
status = json.loads(Path("/home/alex/.local/state/hearthav/status.json").read_text())
assert not guard.READY.exists() and status["scanner_state"] == "ready" and status["learning_paused"]
assert status["watches"] >= 3 and status["browser"]["state"] == "observed" and status["audit"]["valid"]
print("UNLEASED_BOOT_MONITOR_PASS", flush=True)
# A separate non-root reader must see the same properties via the system bus.
subprocess.run(["/usr/bin/setpriv", "--reuid=980", "--regid=980", "--clear-groups",
                "/usr/bin/python3", "-IBS", "/test.py", "read-only"], check=True, timeout=80)
Path("/run/hold").touch()
ctl("start", "--no-block", verify)
expect([], busy=True)
Path("/run/hold").unlink()
ctl("start", verify)
expect([])
Path("/run/loss").touch()
expect(["monitor_kernel_incomplete"])
Path("/run/loss").unlink()
expect([])
Path("/run/fault").touch()
ctl("start", verify, ok=False)
expect(unconfirmed)
Path("/run/fault").unlink()
ctl("start", verify)
expect([])
ctl("stop", timer)
expect(unconfirmed)
ctl("stop", monitor)
expect(["managed_verifier_unconfirmed", "monitor_status_missing"])
'''


def stage_modules(lib):
    """Flatten the installed desktop modules, leaving the fixture launcher to stage()."""
    shipments = runpy.run_path(str(ROOT/"tools/shipments.py"))
    for source, editions in shipments["python_shipments"](ROOT).items():
        if "desktop" not in editions or source == "hearthav":
            continue
        name = Path(source).name
        if editions["desktop"] != f"/usr/lib/hearthav/{name}":
            raise ValueError(f"Unexpected desktop path for {source}")
        shutil.copyfile(ROOT/source, lib/name)
    shutil.copyfile(ROOT/shipments["MANIFEST_REL"], lib/"shipping_manifest.json")


def stage(base, guest):
    runpy.run_path(str(HERE/"check-shield.py"))["stage"](base, guest)
    deps = runpy.run_path(str(HERE/"check-managed.py"))["copy_deps"]
    lib = guest/"usr/lib/hearthav"
    reader = guest/"usr/lib/hearthav-core/hearth-desk"
    reader.parent.mkdir()
    subprocess.run([ROOT/"confinement/lsm/build-desk.sh", "--unified", reader], check=True)
    deps(reader, guest)
    stage_modules(lib)
    units = guest/"usr/lib/systemd/system"
    for role in ("monitor", "verify"):
        name = f"hearthav-{role}@.service"
        unit = re.sub("^ExecStartPre=.*\n", "", (ROOT/"system"/name).read_text(), flags=re.M)
        command = ("ExecStart=/usr/lib/hearthav-core/hearth-desk monitor" if role == "monitor" else
                   "ExecStart=/usr/bin/python3 -IBS /usr/lib/hearthav/hearthav verify")
        (units/name).write_text(re.sub("^ExecStart=.*", command, unit, flags=re.M))
    shutil.copyfile(ROOT/"system/hearthav-verify@.timer", units/"hearthav-verify@.timer")
    (units/"timers.target").write_text("[Unit]\nDefaultDependencies=no\n")
    check = units/"hearth-check.service"
    check.write_text(check.read_text()+"TimeoutStartSec=300\n")
    (guest/"etc/hearthd").mkdir()
    (guest/"etc/hearthd/managed").write_text("d"*64+"\n")
    with (guest/"etc/passwd").open("a") as file:
        print("messagebus:x:981:981::/:/bin/false", file=file)
    with (guest/"etc/group").open("a") as file:
        print("messagebus:x:981:", file=file)
    for name in ("passwd", "group"):
        file = guest/"etc"/name
        file.write_text(file.read_text().replace("hearthav-shield", "hearthav-verify"))
    for name in ("dbus.service", "dbus.socket"):
        shutil.copyfile(Path("/usr/lib/systemd/system")/name, units/name)
    for name in ("system.conf", "system.d/org.freedesktop.systemd1.conf"):
        dest = guest/"usr/share/dbus-1"/name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path("/usr/share/dbus-1")/name, dest)
    for binary in ("/usr/bin/python3", "/usr/bin/dbus-daemon"):
        shutil.copy(binary, guest/binary.lstrip("/"))
        deps(binary, guest)
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    stdlib = Path("/usr/lib")/version
    shutil.copytree(stdlib, guest/"usr/lib"/version, symlinks=True,
                    ignore=shutil.ignore_patterns("__pycache__", "site-packages", "dist-packages"))
    for module in (stdlib/"lib-dynload").glob("*.so"):
        deps(module, guest)
    (guest/"check").write_text(CHECK)
    (guest/"test.py").write_text(PROBES)
    (lib/"hearthav").write_text(FIXTURE)


def main():
    if not os.getuid() or os.getuid() != os.geteuid():
        raise SystemExit("Use an ordinary build account")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--kvm", action="store_true", help="Use existing /dev/kvm access with the host CPU")
    parser.add_argument("--bios")
    parser.add_argument("--firmware")
    args = parser.parse_args()
    os.umask(0o022)
    with tempfile.TemporaryDirectory(prefix="hearth-watchdog-") as folder:
        base = Path(folder)
        guest, disk = base/"root", base/"test.raw"
        stage(base, guest)
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", guest, "-F", "-E", "root_owner=0:0",
                        disk, "256M"], check=True)
        cmd = [args.qemu, "-no-user-config", "-nodefaults", "-display", "none", "-serial", "stdio",
               "-monitor", "none", "-nic", "none", "-accel", "kvm" if args.kvm else "tcg",
               "-cpu", "host" if args.kvm else "max", "-m", "512M",
               "-no-reboot", "-kernel", args.kernel, "-append",
               "console=ttyS0 root=/dev/vda rw init=/init panic=-1 loglevel=3 hearth_vm_fixture systemd.show_status=0",
               "-drive", f"file={disk},if=virtio,format=raw,snapshot=on"]
        if args.bios:
            cmd.extend(["-bios", args.bios])
        if args.firmware:
            cmd.extend(["-L", args.firmware])
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, env=dict(os.environ, TMPDIR=folder),
                                timeout=360, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        output = result.stdout.decode(errors="replace")
        print(output)
        if result.returncode or not {"UNLEASED_BOOT_MONITOR_PASS", "WATCHDOG_GUEST_PASS"} <= set(output.splitlines()):
            raise SystemExit("Managed watchdog guest checks failed")


if __name__ == "__main__":
    main()
