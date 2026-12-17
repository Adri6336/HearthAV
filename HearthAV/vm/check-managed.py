#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise an offline, disposable Linux desktop account with a dedicated Downloads volume."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import threading

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SHIELD = runpy.run_path(str(HERE / "check-shield.py"))
CHECK = r"""#!/bin/sh
set -eu
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
trap 'rc=$?; trap - EXIT; set +e
if test "$rc" != 0; then
    systemctl --no-pager status hearthav-guard hearthav-monitor@alex clamav-freshclam
    journalctl --no-pager -u hearthav-guard -u hearthav-monitor@alex -u clamav-freshclam -n 45
    cat /run/hearthav-guard/health.json /home/alex/.local/state/hearthav/status.json
fi
echo "MANAGED-VM-EXIT $rc"; poweroff -f' EXIT
export HOME=/home/alex
cd "$HOME"
as_user() { /usr/bin/setpriv --reuid=1000 --regid=1000 --clear-groups "$@"; }
umask 077
mkdir -p .local/state/hearthav
chown -R 1000:1000 .local
chmod 1777 /tmp /var/tmp
chmod 700 Downloads
install_root=/srv/hearthav/1000
mkdir -p "$install_root"
chmod 755 /srv /srv/hearthav
chmod 700 "$install_root"
test -b /dev/vdb
mount -t ext4 -o noexec,nosuid,nodev /dev/vdb "$install_root"
chmod 755 "$install_root"
mkdir -m 0700 "$install_root"/Downloads "$install_root"/Quarantine
chown 1000:1000 "$install_root"/Downloads "$install_root"/Quarantine
grep " $install_root " /proc/self/mountinfo | grep nosuid | grep nodev | grep noexec
echo 'XDG_DOWNLOAD_DIR="/srv/hearthav/1000/Downloads"' > .config/user-dirs.dirs
chown 1000:1000 .config/user-dirs.dirs
chmod 600 .config/user-dirs.dirs
as_user /usr/bin/python3 -IBS /usr/lib/hearthav/guard.py verify
as_user /usr/bin/python3 -IBS /race.py
"""
NEGATIVE = r"""
as_user /usr/bin/python3 -IBS /race.py --pause
# Changing mount topology must invalidate the profile, and the independent
# fanotify unit must not silently redirect to the literal in-home directory.
unit=hearthav-shield@alex.service
if systemctl start "$unit"; then exit 1; fi
systemctl stop "$unit"
journalctl --no-pager -u "$unit" | grep 'unsafe or unavailable download tree'
probe allow Downloads/control
mkdir -p /run/alias
mount --bind "$install_root" /run/alias
as_user /usr/bin/python3 -IBS /race.py --unsafe alias
umount /run/alias
mount -t tmpfs -o noexec,nodev,nosuid,size=1M tmpfs "$install_root/Quarantine"
as_user /usr/bin/python3 -IBS /race.py --unsafe nested
umount "$install_root/Quarantine"
umount "$install_root"
as_user /usr/bin/python3 -IBS /race.py --unsafe missing
"""
SERVICES = r"""
chown -R 982:982 /var/lib/clamav
systemctl start dbus.socket dbus.service
systemctl start clamav-freshclam.service hearthav-guard.service
for i in $(seq 1 25); do
    test ! -s /run/hearthav-guard/health.json || break
    sleep 1
done
test -s /run/hearthav-guard/health.json
systemctl start hearthav-monitor@alex.service
echo "Managed monitor started"
sleep 8
journalctl --no-pager -u hearthav-guard -u hearthav-monitor@alex -u clamav-freshclam -n 20
"""
READY = r"""
as_user /usr/bin/python3 -IBS /ready.py
"""
CHECK_READY = r'''import sys, time, json
from pathlib import Path
sys.path.insert(0, "/usr/lib/hearthav")
import guard
start = time.monotonic()
while time.monotonic()-start < 950:
    try:
        data = json.loads(Path("/home/alex/.local/state/hearthav/status.json").read_text())
    except FileNotFoundError:
        data = {}
    health = guard.health()
    print("BOOT", round(time.monotonic()-start), data.get("phase"), data.get("engine"),
          guard.readiness(health), health.get("problems"), flush=True)
    if guard.readiness(health) == "ready" and data.get("engine") and data.get("audit",{}).get("valid"):
        break
    if not health.get("unit_checks_pending", True) and health.get("problems") and time.monotonic()-start>65:
        sys.exit("Guard could not verify services")
    time.sleep(10)
else:
    sys.exit("Monitor failed to load")
'''


def copy_deps(binary, guest):
    deps = subprocess.check_output(["ldd", binary], text=True)
    if "not found" in deps:
        raise SystemExit(deps)
    for lib in re.findall(r"\s(/[^\s]+) \(0x", deps):
        dest = guest/lib.lstrip("/")
        if not dest.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(lib, dest)


def prepare(base, guest, args):
    SHIELD["stage"](base, guest)
    work = base/"src"
    work.mkdir()
    for pattern in ("*.py", "engine.c", "shield.c", "build.sh", "hearthav", "LICENSE"):
        for source in ROOT.glob(pattern):
            shutil.copy(source, work/source.name)
    shutil.copytree(ROOT/"system", work/"system")
    shutil.copy(base/"hearth-shield", work/"hearth-shield")
    if args.long_startup:
        # CPU emulation can take several minutes to load the real definitions.
        # Change only cold loading deadlines in this private test package.
        for name, before, after in (
            ("scanner.py", "self.sock.settimeout(120)", "self.sock.settimeout(900)"),
            ("monitor.py", "self.worker.last_progress > 180", "self.worker.last_progress > 960"),
        ):
            src = work/name
            text = src.read_text()
            if text.count(before) != 1:
                raise SystemExit("Unexpected timeout handling")
            src.write_text(text.replace(before, after))
        print("Test package extends engine loading and stall deadlines for TCG", flush=True)
    subprocess.run(["./build.sh", *([args.headers.resolve()] if args.headers else [])], cwd=work, check=True)
    subprocess.run([sys.executable, "-IB", "package.py"], cwd=work, check=True)
    package, = work.glob("hearthav_*.deb")
    subprocess.run(["dpkg-deb", "-x", package, guest], check=True)
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    stdlib = Path("/usr/lib") / version
    shutil.copytree(stdlib, guest/"usr/lib"/version, symlinks=True,
                    ignore=shutil.ignore_patterns("__pycache__", "site-packages", "dist-packages"))
    for binary in ("/usr/bin/python3", "/usr/bin/dbus-daemon", "/usr/bin/freshclam", "/usr/bin/sleep"):
        shutil.copy(binary, guest/binary.lstrip("/"))
        copy_deps(binary, guest)
    for lib in (stdlib/"lib-dynload").glob("*.so"):
        if lib.name.startswith(("_ctypes.", "_hashlib.", "_sqlite3.", "_ssl.", "_bz2.", "_lzma.")):
            copy_deps(lib, guest)
    copy_deps(work/"hearth-engine", guest)
    for name in ("system.conf", "system.d/org.freedesktop.systemd1.conf"):
        dest = guest/"usr/share/dbus-1"/name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(Path("/usr/share/dbus-1")/name, dest)
    units = guest/"usr/lib/systemd/system"
    for name in ("dbus.service", "dbus.socket", "clamav-freshclam.service"):
        shutil.copy(Path("/usr/lib/systemd/system")/name, units/name)
    wants = guest/"etc/systemd/system/multi-user.target.wants"
    wants.mkdir()
    for name in ("hearthav-guard.service", "hearthav-monitor@alex.service", "clamav-freshclam.service"):
        (wants/name).symlink_to("/usr/lib/systemd/system/"+name.replace("@alex", "@"))
    service = units/"hearth-check.service"
    service.write_text(service.read_text()+"TimeoutStartSec=2400\nMemoryAccounting=yes\n")
    for name, number in (("messagebus", 981), ("clamav", 982), ("hearthav-verify", 983)):
        with (guest/"etc/passwd").open("a") as f:
            print(f"{name}:x:{number}:{number}::/:/bin/false", file=f)
        with (guest/"etc/group").open("a") as f:
            print(f"{name}:x:{number}:", file=f)
    (guest/"etc/clamav/certs").mkdir(parents=True)
    shutil.copy("/etc/clamav/certs/clamav.crt", guest/"etc/clamav/certs")
    (guest/"etc/clamav/freshclam.conf").write_text(
        "DatabaseOwner clamav\nDatabaseDirectory /var/lib/clamav\n"
        "DatabaseMirror database.clamav.net\nChecks 1\nMaxAttempts 1\n")
    dest = guest/"var/lib/clamav"
    dest.mkdir(parents=True)
    if not args.race_only:
        for pattern in ("main.*", "daily.*", "bytecode.*", "*.cvd.sign"):
            for src in Path("/var/lib/clamav").glob(pattern):
                if src.is_file() and not src.is_symlink() and src.suffix in (".cvd",".cld",".sign"):
                    shutil.copy2(src, dest/src.name)
    # Headless display substitute. All policy, signature and ledger code is real.
    sender = guest/"usr/bin/notify-send"
    sender.write_text("#!/bin/sh\nexit 0\n")
    sender.chmod(0o755)
    shutil.copy(HERE/"race.py", guest/"race.py")
    check = CHECK
    if args.race_only:
        check += NEGATIVE
    else:
        check += SERVICES
        if args.calibrate:
            (guest/"ready.py").write_text(CHECK_READY)
            check += READY
        else:
            shutil.copy(HERE/"quarantine.py", guest/"quarantine.py")
            check += "as_user /usr/bin/python3 -IBS /quarantine.py\n"
    (guest/"check").write_text(check+"echo MANAGED-VM-PASS\n")
    init = guest/"init"
    init.write_text(init.read_text().replace("chown -R 0:0 /etc", "chown -R 0:0 /var /etc"))


def main():
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit("Run unprivileged.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--bios")
    parser.add_argument("--firmware")
    parser.add_argument("--lib-path")
    parser.add_argument("--headers", type=Path)
    parser.add_argument("--kvm", action="store_true", help="use the host's existing /dev/kvm access")
    parser.add_argument("--long-startup", action="store_true")
    parser.add_argument("--require-subsecond", action="store_true",
                        help="fail if any measured warm detection-to-commit upper bound reaches 1 s")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--race-only", action="store_true")
    mode.add_argument("--calibrate", action="store_true")
    args = parser.parse_args()
    if args.require_subsecond and (args.calibrate or args.race_only):
        parser.error("the latency goal requires the full managed run")
    os.umask(0o022)
    with tempfile.TemporaryDirectory(prefix="hearth-managed-") as folder:
        base = Path(folder)
        guest = base/"guest"
        prepare(base, guest, args)
        cmd = [args.qemu, "-no-user-config", "-nodefaults", "-display", "none", "-serial", "stdio",
               "-monitor", "none", "-nic", "none", "-accel", "kvm" if args.kvm else "tcg",
               "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
               "-cpu", "host" if args.kvm else "max", "-m", "6144M",
               "-smp", "2", "-no-reboot", "-kernel", args.kernel, "-append",
               "console=ttyS0 root=/dev/vda rw init=/init panic=-1 loglevel=3 hearth_vm_fixture "
               "systemd.show_status=0 systemd.log_target=console"]
        for name, size, stage in (("guest", "1200M", ["-d", guest]), ("inbox", "128M", [])):
            disk = base/(name+".raw")
            subprocess.run(["mke2fs", "-q", "-t", "ext4", *stage, "-F", "-E", "root_owner=0:0",
                            disk, size], check=True)
            cmd.extend(["-drive", f"file={disk},if=virtio,format=raw,snapshot=on"])
        if args.bios:
            cmd.extend(["-bios", args.bios])
        if args.firmware:
            cmd.extend(["-L", args.firmware])
        env = dict(os.environ, TMPDIR=folder)
        if args.lib_path:
            env["LD_LIBRARY_PATH"] = args.lib_path
            env["QEMU_MODULE_DIR"] = str(Path(args.lib_path)/"qemu")
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              stdin=subprocess.DEVNULL, env=env) as process:
            timer = threading.Timer(2500 if not args.race_only else 180, process.kill)
            timer.start()
            try:
                marks, timing = set(), None
                for line in process.stdout:
                    value = line.decode(errors="replace").rstrip()
                    print(value, flush=True)
                    if value in ("MANAGED-VM-EXIT 0", "MANAGED-VM-PASS"):
                        marks.add(value)
                    if value.startswith("HEARTHAV_QUARANTINE {"):
                        report = json.loads(value.split(" ", 1)[1])
                        if report.get("stage") == "pass":
                            timing = report["slowest_upper_ms"]
            finally:
                timer.cancel()
            if process.wait() or len(marks) != 2:
                raise SystemExit("Guest verification failed.")
            if args.require_subsecond and not (timing is not None and 0 < timing < 1000):
                raise SystemExit("Subsecond timing goal not met.")


if __name__ == "__main__":
    main()
