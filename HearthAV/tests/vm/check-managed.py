#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise a managed account with ordinary, restricted or session-scoped Downloads."""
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
ROOT = HERE.parents[1]
SHIELD = runpy.run_path(str(HERE / "check-shield.py"))
CHECK = r"""#!/bin/sh
set -eu
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
trap 'rc=$?; trap - EXIT; set +e
if test "$rc" != 0; then
    sleep 1
    systemctl --no-pager status hearthav-input@alex
    journalctl --no-pager -u hearthav-input@alex -n 15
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
mount_inbox() {
    test -b /dev/vdb
    mount -t ext4 -o noexec,nosuid,nodev /dev/vdb "$install_root"
}
mount_inbox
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
PLAIN = r"""
mv Downloads/control outside
echo 'XDG_DOWNLOAD_DIR="$HOME/Downloads"' > .config/user-dirs.dirs
cat /sys/kernel/security/lsm
echo
test -r /sys/kernel/btf/vmlinux
test ! -b /dev/vdb
as_user /usr/bin/python3 -IBS /usr/lib/hearthav/guard.py verify
unit=hearthav-lsm@alex.service
if ! systemctl start "$unit"; then
    journalctl --no-pager -u "$unit"
    exit 1
fi
pid=$(systemctl show "$unit" -p MainPID --value)
grep -E 'Uid:|Gid:|Cap|NoNewPrivs|Seccomp' "/proc/$pid/status"
for cap in CapInh CapPrm CapEff CapAmb; do
    test "$(grep "$cap" "/proc/$pid/status" | awk '{print $2}')" = 0000000000000000
done
as_user /usr/bin/hearth-fixture -IBS /plain.py
"""
GATE_CHECKS = r"""
verify_gate() {
    test "$(systemctl show "$unit" -p ProtectSystem --value)" = strict
    pid=$(systemctl show "$unit" -p MainPID --value)
    test "$pid" -gt 1
    test "$(readlink "/proc/$pid/ns/mnt")" != "$(readlink /proc/1/ns/mnt)"
    awk '$5=="/" && $6 ~ /^ro(,|$)/ {ro=1} END {exit !ro}' "/proc/$pid/mountinfo"
    grep -E 'Uid:|Gid:|Cap|NoNewPrivs|Seccomp' "/proc/$pid/status"
    for cap in CapInh CapPrm CapEff CapAmb; do
        grep -Eq "^$cap:[[:space:]]+0+$" "/proc/$pid/status"
    done
    grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$pid/status"
    grep -Eq '^Seccomp:[[:space:]]+2$' "/proc/$pid/status"
    /usr/bin/python3 -IBS - "$pid" "$unit" <<'PY'
from pathlib import Path
import os, sys
proc = Path("/proc") / sys.argv[1]
ancestor = "/" if sys.argv[2] == "hearthav-exec-gate.service" else "/srv/hearthav"
found = []
for fd in (proc / "fd").iterdir():
    link = os.readlink(fd)
    if link in {"/", "/home", "/srv", "/srv/hearthav", "/srv/hearthav/1000"}:
        info = dict(row.split(":", 1) for row in (proc / "fdinfo" / fd.name).read_text().splitlines())
        assert int(info["flags"], 8) & os.O_PATH, "readable setup directory survived"
        found.append(link)
assert found == [ancestor], found
PY
    echo "GATE_ISOLATED $unit"
}

reject_bad_root() {
    grep -qw hearth_vm_fixture /proc/cmdline || exit 1
    overrides="/run/systemd/system/$unit.d"
    mkdir -p "$overrides"
    for bad_input in null file:/etc; do
        printf '[Service]\nRestart=no\nStandardInput=%s\n' "$bad_input" > "$overrides/test.conf"
        chmod 0644 "$overrides/test.conf"
        systemctl daemon-reload
        if systemctl start "$unit"; then exit 1; fi
        test "$(systemctl show "$unit" -p ExecMainStatus --value)" = 2
        systemctl reset-failed "$unit"
        echo "GATE_BAD_ROOT_REFUSED $unit $bad_input"
    done
    rm "$overrides/test.conf"
    systemctl daemon-reload
}
"""
SYSTEM_GATE = r"""
test ! -b /dev/vdb
cat /sys/kernel/security/lsm
echo
if grep -qw bpf /sys/kernel/security/lsm; then exit 1; fi
mv Downloads/control outside
echo 'XDG_DOWNLOAD_DIR="$HOME/Downloads"' > .config/user-dirs.dirs
mkdir -m 700 /home/second /home/second/Downloads
cp outside /home/second/outside
chown -R 1001:1001 /home/second
as_user /usr/bin/python3 -IBS /usr/lib/hearthav/guard.py verify
unit=hearthav-exec-gate.service
if ! systemctl start "$unit"; then journalctl --no-pager -u "$unit"; exit 1; fi
verify_gate
as_user /usr/bin/python3 -IBS /system_gate.py
(cd /home/second && HOME=/home/second /usr/bin/setpriv --reuid=1001 --regid=1001 --clear-groups /usr/bin/python3 -IBS /system_gate.py)
sleep 1
test "$(systemctl show "$unit" -p MainPID --value)" = "$pid"
systemctl show "$unit" -p StatusText --value | grep -E '^denied=40 allowed=[1-9][0-9]* unknown=0 overflow=0$'
echo SYSTEM_GATE_PASS
"""
SYSTEM_BURST = r"""
as_user /usr/bin/python3 -IBS /system_gate.py --burst
sleep 1
systemctl show "$unit" -p StatusText --value | grep -E '^denied=168 allowed=[1-9][0-9]* unknown=0 overflow=0$'
"""
SYSTEM_END = r"""
test "$(systemctl show "$unit" -p MainPID --value)" = "$pid"
systemctl stop "$unit"
as_user cp outside Downloads/control
rc=0
as_user Downloads/control || rc=$?
test "$rc" = 73
echo SYSTEM_STOP_PASS
"""
SYSTEM_CHECK_FAILURES = r"""
# This negative test runs only in the disposable synthetic account image.
# A second mount in the protected tree must prevent a readiness claim.
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
test "$unit" = hearthav-exec-gate.service
mount -t tmpfs -o size=1M,nodev,nosuid tmpfs /home/second/Downloads
if systemctl start "$unit"; then exit 1; fi
systemctl stop "$unit"
journalctl --no-pager -u "$unit" | grep 'Execution gate refused: unsupported home mount'
umount /home/second/Downloads
echo SYSTEM_NESTED_REFUSED
reject_bad_root
systemctl start "$unit"
verify_gate
cd /
mount -t tmpfs -o size=1M,nodev,nosuid tmpfs /home
sleep 2
if systemctl is-active --quiet "$unit"; then exit 1; fi
systemctl stop "$unit"
umount /home
echo SYSTEM_MOUNT_LOSS_REFUSED
cd "$HOME"
as_user /usr/bin/unlink Downloads/control
systemctl start "$unit"
verify_gate
as_user /usr/bin/python3 -IBS /system_gate.py
echo SYSTEM_RECOVERY_PASS
"""
SESSION = r"""
mv Downloads/control outside
echo 'XDG_DOWNLOAD_DIR="$HOME/Downloads"' > .config/user-dirs.dirs
test ! -b /dev/vdb
cat /sys/kernel/security/lsm
echo
if grep -qw bpf /sys/kernel/security/lsm; then exit 1; fi
grep -qw apparmor /sys/kernel/security/lsm
test ! -e /usr/lib/hearthav-lsm/hearth-gate
as_user /usr/bin/python3 -IBS /usr/lib/hearthav/guard.py verify
profile=/usr/lib/hearthav/hearthav-session.profile
if as_user /usr/bin/hearthav-session /usr/bin/true; then exit 1; fi
echo SESSION_NO_PROFILE_REFUSED
/usr/sbin/apparmor_parser --config-file /dev/null -K -a "$profile"
as_user /usr/bin/hearthav-session python3 -IBS /session.py
as_user /bin/sh -c 'echo "print(73)" > Downloads/cli.py'
for python in /usr/bin/python3 /usr/bin/python3.10 /bin/python3; do
    if out=$(as_user /usr/bin/hearthav-session "$python" Downloads/cli.py 2>&1); then exit 1; fi
    echo "$out" | grep -q 'HearthAV: blocked Python execution from Downloads'
    test "$(as_user /usr/bin/hearthav-session "$python" -c 'print(open("Downloads/cli.py").read().strip())')" = 'print(73)'
done
as_user /usr/bin/unlink Downloads/cli.py
echo SESSION_ABSOLUTE_PASS
"""
SESSION_END = r"""
/usr/sbin/apparmor_parser --config-file /dev/null -K -R "$profile"
if as_user /usr/bin/hearthav-session /usr/bin/true; then exit 1; fi
echo SESSION_UNLOADED_REFUSED
"""
SESSION_NEGATIVE = r"""
# Deliberately invalid states only in the throwaway policy-only guest.
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
/usr/sbin/apparmor_parser --config-file /dev/null -K -a -C "$profile"
if out=$(as_user /usr/bin/hearthav-session /usr/bin/true 2>&1); then exit 1; fi
echo "$out" | grep -q 'session profile is not enforcing'
echo SESSION_COMPLAIN_REFUSED
/usr/sbin/apparmor_parser --config-file /dev/null -K -R "$profile"
/usr/sbin/apparmor_parser --config-file /dev/null -K -a "$profile"
printf '\n' >> "$profile"
if out=$(as_user /usr/bin/hearthav-session /usr/bin/true 2>&1); then exit 1; fi
echo "$out" | grep -q 'package integrity check failed'
echo SESSION_DRIFT_REFUSED
/usr/sbin/apparmor_parser --config-file /dev/null -K -R "$profile"
"""
DETACH = r"""
test "$(systemctl show hearthav-lsm@alex.service -p MainPID --value)" = "$pid"
# Simulate an atomic distribution interpreter update. The root-owned
# replacement has a different inode at the same canonical executable path.
python=$(readlink -f /usr/bin/python3)
cp "$python" /usr/bin/python3.next
mv /usr/bin/python3.next "$python"
as_user cp outside Downloads/control
as_user cp /usr/bin/probe Downloads/check.py
rc=0
as_user /usr/bin/python3 -c 'open("Downloads/check.py", "rb").close()' 2>/tmp/python-err || rc=$?
test "$rc" = 1
grep -q 'PermissionError' /tmp/python-err
sleep 2
systemctl show hearthav-lsm@alex.service -p StatusText --value | grep 'Interpreter changed'
test "$(systemctl show hearthav-lsm@alex.service -p MainPID --value)" = "$pid"
as_user /usr/bin/hearth-fixture -IBS -c 'import subprocess
try:
    subprocess.run(["Downloads/control"], check=True)
except PermissionError:
    print("PLAIN_UPGRADE_PASS")
else:
    raise SystemExit("Lost native barrier")'
systemctl stop hearthav-lsm@alex.service
rc=0
as_user Downloads/control || rc=$?
test "$rc" = 73
as_user /usr/bin/python3 -c 'open("Downloads/control", "rb").close()'
echo PLAIN_DETACH_PASS
"""
NO_BPF = r"""
if grep -qw bpf /sys/kernel/security/lsm; then exit 1; fi
if systemctl start "$unit"; then exit 1; fi
journalctl --no-pager -u "$unit" | grep -E 'Cannot attach LSM|Cannot load HearthAV LSM|Cannot confirm BPF LSM'
systemctl stop "$unit"
echo PLAIN_UNAVAILABLE_PASS
"""
BIND = r"""
source=/var/lib/hearthav-inbox
mkdir -m 0700 "$source"
mkdir -m 0755 "$source"/1000
mount_inbox() {
    mount --bind "$source"/1000 "$install_root"
    mount -o remount,bind,nodev,noexec,nosuid "$install_root"
    test "$(stat -c %d /)" = "$(stat -c %d "$install_root")"
    if as_user test -x "$source"; then exit 1; fi
}
mount_inbox
echo EXISTING_STORAGE
"""
INPUTS = r"""
unit=hearthav-input@alex.service
root="$install_root/Downloads"
if ! systemctl start "$unit"; then
    journalctl --no-pager -u "$unit"
    exit 1
fi
verify_gate
as_user /bin/sh -ec 'mkdir -p "$HOME/.local/share/hearthav/python"
    echo "import json; print(json.dumps(73))" > "$HOME/.local/share/hearthav/python/test.py"
    chmod 700 "$HOME/.local/share/hearthav/python"
    chmod 600 "$HOME/.local/share/hearthav/python/test.py"
    echo "echo allowed" > "$HOME/Downloads/outside"'
as_user /usr/bin/python3 -IBS /inputs.py
launcher=/usr/lib/hearthav/script_guest.py
out=$(as_user /usr/bin/python3 -IBS "$launcher" /home/alex/.local/share/hearthav/python/test.py 2>&1) || { echo "$out"; exit 1; }
test "$out" = 73
for target in /home/alex/Downloads/outside "$root/doc"; do
    if err=$(as_user /usr/bin/python3 -IBS "$launcher" -c 'import sys; open(sys.argv[1])' "$target" 2>&1); then exit 1; fi
    echo "$err" | grep PermissionError
done
echo PYTHON_LANDLOCK_PASS
as_user /usr/bin/unlink "$root/doc"
sleep 1
systemctl show "$unit" -p StatusText --value | grep -E '^Interpreter gate denied=[1-9]'
test "$(systemctl show "$unit" -p MainPID --value)" = "$pid"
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
# setpriv alone leaves the workload in the protected hearth-check.service
# cgroup. Give these benign workers their own unprivileged user service.
DESKTOP_UNIT = """[Unit]
DefaultDependencies=no
After=hearthav-monitor@alex.service
[Service]
Type=oneshot
User=alex
Group=alex
Slice=user-1000.slice
WorkingDirectory=/home/alex
Environment=HOME=/home/alex PATH=/usr/bin:/bin
ExecStart=/usr/bin/python3 -IBS /monitored_desktop.py
NoNewPrivileges=yes
CapabilityBoundingSet=
UMask=0077
TimeoutStartSec=200
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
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
    for pattern in ("hearthav", "LICENSE"):
        for source in ROOT.glob(pattern):
            shutil.copy(source, work/source.name)
    for source in (ROOT / "src").glob("*/*.py"):
        shutil.copy(source, work / source.name)
    shutil.copy(ROOT / "src/audit_policy/shipping_manifest.json", work)
    shutil.copy(ROOT / "prebuilt/hs_atlas.bin", work)
    for name in ("build.sh", "build-hearthshell.sh", "build-immune.sh", "package.py"):
        shutil.copy(ROOT / "packaging" / name, work / name)
    for sub in ("scanner", "shield", "hearthshell", "immune"):
        for source in (ROOT / "native" / sub).iterdir():
            if source.is_file():
                shutil.copy(source, work / source.name)
    shutil.copytree(ROOT/"system", work/"system")
    if args.system_gate:
        (work / "native/shield").mkdir(parents=True)
        shutil.copy(ROOT / "native/shield/manager_root.h", work / "native/shield")
        shutil.copytree(ROOT/"confinement/exec-gate", work/"confinement/exec-gate")
        subprocess.run([work/"confinement/exec-gate/build.sh", work/"hearth-exec-gate"], check=True)
        if args.python_site:
            shutil.copytree(ROOT/"confinement/python-policy", work/"confinement/python-policy")
            subprocess.run([work/"confinement/python-policy/build-site.sh", work/"_hearthav_policy.so"], check=True)
    if args.session:
        shutil.copytree(ROOT/"confinement/apparmor", work/"confinement/apparmor")
        subprocess.run([ROOT/"confinement/python-policy/build.sh", work/"hearth-python3"], check=True)
        copy_deps(work/"hearth-python3", guest)
        with (work/"hearthav-session.profile").open("xb") as output:
            subprocess.run(["/usr/bin/python3", "-IBS", work/"confinement/apparmor/profile.py", "alex"],
                           stdout=output, check=True)
    if args.plain:
        for name in ("hearth-gate", "hearth-desk", "hearth-lsm.enabled"):
            shutil.copy(args.plain/name, work/name)
        for name in ("hearth-gate", "hearth-desk"):
            copy_deps(work/name, guest)
    shutil.copy(base/"hearth-shield", work/"hearth-shield")
    if args.long_startup:
        # CPU emulation can take several minutes to load the real definitions.
        # Change only cold loading deadlines in this private test package.
        for name, before, after in (
            ("scanner.py", "startup_timeout=120", "startup_timeout=900"),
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
    if args.system_bytecode:
        # Distro installations normally compile the standard library. Generate
        # it from the guest sources, never import a host cache or alter the AV.
        subprocess.run(["/usr/bin/python3", "-I", "-m", "compileall", "-q", "--invalidation-mode",
                        "checked-hash", "-s", str(guest), "-p", "/", str(guest/"usr/lib"/version)], check=True)
        print("Guest standard library with checked-hash bytecode", flush=True)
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
    if args.bind:
        start, end = check.index("mount_inbox() {"), check.index('chmod 755 "$install_root"')
        check = check[:start] + BIND + check[end:]
    if args.inputs or args.plain or args.session:
        for binary in ("/usr/bin/dash", "/usr/bin/bash"):
            shutil.copy(binary, guest/binary.lstrip("/"))
            copy_deps(binary, guest)
    if args.session or args.plain or args.system_gate:
        # As on a distribution install, exercise the ordinary symlink and
        # its canonical versioned interpreter, including after an update.
        interpreter = guest/"usr/bin/python3"
        interpreter.rename(interpreter.with_name(version))
        interpreter.symlink_to(version)
    if args.system_gate:
        accounts = guest/"etc/passwd"
        accounts.write_text(accounts.read_text().replace("hearthav-shield:x:980:980::/:/bin/false",
                            "hearthav-shield:x:980:980::/nonexistent:/usr/sbin/nologin")
                            + "second:x:1001:1001::/home/second:/bin/sh\n")
        with (guest/"etc/group").open("a") as f:
            print("second:x:1001:", file=f)
        shutil.copy(HERE/"system_gate.py", guest/"system_gate.py")
        (wants/"hearthav-exec-gate.service").symlink_to("/usr/lib/systemd/system/hearthav-exec-gate.service")
        check = check[:check.index("install_root=")] + GATE_CHECKS + SYSTEM_GATE
    if args.session:
        for binary in ("/usr/sbin/apparmor_parser", "/usr/bin/aa-exec", "/usr/bin/env", "/usr/bin/true"):
            shutil.copy(binary, guest/binary.lstrip("/"))
            copy_deps(binary, guest)
        (guest/"etc/apparmor.d/abi").mkdir(parents=True)
        shutil.copy("/etc/apparmor.d/abi/3.0", guest/"etc/apparmor.d/abi/3.0")
        shutil.copy(HERE/"session.py", guest/"session.py")
        check = check[:check.index("install_root=")] + SESSION
    if args.plain:
        shutil.copy("/usr/bin/python3", guest/"usr/bin/hearth-fixture")
        shutil.copy(HERE/"plain.py", guest/"plain.py")
        (wants/"hearthav-lsm@alex.service").symlink_to("/usr/lib/systemd/system/hearthav-lsm@.service")
        check = check[:check.index("install_root=")] + PLAIN
    if args.inputs:
        shutil.copy(HERE/"inputs.py", guest/"inputs.py")
        (wants/"hearthav-input@alex.service").symlink_to("/usr/lib/systemd/system/hearthav-input@.service")
        check += GATE_CHECKS + INPUTS
    if args.race_only:
        if not (args.plain or args.session or args.system_gate):
            check += NEGATIVE
        if args.inputs:
            check += r"""
unit=hearthav-input@alex.service
sleep 2
if systemctl is-active --quiet "$unit"; then exit 1; fi
systemctl stop "$unit"
if systemctl start "$unit"; then exit 1; fi
systemctl stop "$unit"
echo INPUT_MOUNT_LOSS_REFUSED
reject_bad_root
mount_inbox
grep " $install_root " /proc/self/mountinfo | grep nosuid | grep nodev | grep noexec
systemctl start "$unit"
verify_gate
as_user /usr/bin/python3 -IBS /inputs.py
echo INPUT_RECOVERY_PASS
"""
    else:
        check += SERVICES
        if args.calibrate or args.desktop_workload:
            (guest/"ready.py").write_text(CHECK_READY)
            check += READY
            if args.desktop_workload:
                (guest/"home/alex/Documents").mkdir(mode=0o700)
                shutil.copy(ROOT.parent/"benchmarks/monitoring-evidence/desktop_load.py", guest/"desktop_load.py")
                shutil.copy(HERE/"monitored_desktop.py", guest/"monitored_desktop.py")
                (units/"desktop-fixture.service").write_text(DESKTOP_UNIT)
                check += "systemctl start desktop-fixture.service\n"
        else:
            shutil.copy(HERE/"quarantine.py", guest/"quarantine.py")
            if args.cold:
                shutil.copy(HERE/"cold.py", guest/"cold.py")
                if args.drop_cache:
                    (guest/"ready.py").write_text(CHECK_READY)
                    check += READY + r"""
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
sync
echo 3 > /proc/sys/vm/drop_caches
echo GUEST_CACHES_DROPPED
"""
                control = " --full-control" if args.full_control else ""
                if args.pattern:
                    control += " --pattern"
                check += "as_user /usr/bin/python3 -IBS /cold.py --samples 5" + control + "\n"
            else:
                if args.full_only:
                    shutil.copy(HERE/"cold.py", guest/"cold.py")
                    shutil.copy(ROOT/"tests/scanning/test_archive_stores.py", guest/"archive.py")
                check += "as_user /usr/bin/python3 -IBS /quarantine.py" + (" --full-only" if args.full_only else "") + "\n"
    if args.inputs and not args.race_only:
        check += r"""
systemctl is-active --quiet hearthav-input@alex.service
test "$(systemctl show hearthav-input@alex.service -p MainPID --value)" = "$pid"
as_user /usr/bin/python3 -IBS -c 'import sys
sys.path.insert(0,"/usr/lib/hearthav")
import guard
gate = guard.health().get("interpreter_gate")
print("VERIFIED_GATE", gate)
assert gate == dict(state="active", denied=40, unknown=0, overflow=0)'
"""
    if args.plain:
        for workload in ("cold", "quarantine"):
            check = check.replace(f"/usr/bin/python3 -IBS /{workload}.py",
                                  f"/usr/bin/hearth-fixture -IBS /{workload}.py")
        if args.no_bpf:
            check = check[:check.index('if ! systemctl start "$unit"')] + NO_BPF
        else:
            if not args.race_only:
                check += r"""
as_user /usr/bin/hearthav status | grep 'Downloads execution and script policy .* active'
"""
            check += DETACH
    if args.session:
        for workload in ("cold", "quarantine"):
            check = check.replace(f"/usr/bin/python3 -IBS /{workload}.py",
                                  f"/usr/bin/hearthav-session python3 -IBS /{workload}.py")
        check += SESSION_END
        if args.race_only:
            check += SESSION_NEGATIVE
    if args.system_gate:
        if args.race_only:
            check += SYSTEM_BURST
        else:
            check += "as_user /usr/bin/hearthav status | grep 'System Downloads execution gate .* active'\n"
        check += SYSTEM_END
        if args.race_only:
            check += SYSTEM_CHECK_FAILURES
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
                        help="fail if any measured detection-to-commit upper bound reaches 1 s")
    parser.add_argument("--bind", action="store_true", help="use only the existing root filesystem")
    parser.add_argument("--session", action="store_true", help="ordinary Downloads with AppArmor and no BPF LSM")
    parser.add_argument("--system-gate", action="store_true", help="mount-wide direct launches, no BPF LSM")
    parser.add_argument("--python-site", action="store_true", help="also test the optional system Python site build")
    parser.add_argument("--plain", type=Path, metavar="LSM_BUILD",
                        help="test a trusted lsm/build.sh output on unmounted ~/Downloads")
    parser.add_argument("--no-bpf", action="store_true", help="check the service refuses an unavailable hook")
    parser.add_argument("--inputs", action="store_true", help="test the optional interpreter opening policy")
    parser.add_argument("--drop-cache", action="store_true", help="drop guest caches once after monitor startup")
    parser.add_argument("--system-bytecode", action="store_true",
                        help="also compile the guest Python standard library as on an installed distribution")
    parser.add_argument("--require-close", action="store_true",
                        help="also require file close to observed quarantine below one second")
    parser.add_argument("--full-control", action="store_true", help="also measure a full independent load")
    parser.add_argument("--pattern", action="store_true", help="use distinct ClamAV body-pattern fixtures")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--race-only", action="store_true")
    mode.add_argument("--calibrate", action="store_true")
    mode.add_argument("--desktop-workload", action="store_true",
                      help="check real opt-in, concurrent saves and backups, verification and opt-out")
    mode.add_argument("--cold", action="store_true", help="start a new independent engine for each trial")
    mode.add_argument("--full-only", action="store_true", help="ready full workers with no narrow rule, plus archive controls")
    args = parser.parse_args()
    if args.desktop_workload and (args.system_gate or args.session or args.plain or args.inputs or args.require_subsecond):
        parser.error("--desktop-workload uses the standard managed services without quarantine timing")
    if args.python_site and not args.system_gate:
        parser.error("--python-site requires --system-gate")
    if args.system_gate and (args.session or args.plain or args.bind or args.inputs):
        parser.error("--system-gate uses its own policy on ordinary Downloads")
    if args.session and (args.plain or args.bind or args.inputs):
        parser.error("--session uses its own policy on unmounted Downloads")
    if args.plain and (args.bind or args.inputs):
        parser.error("--plain uses the unmounted home directory and a separate LSM policy")
    if args.no_bpf and not (args.race_only and args.plain):
        parser.error("--no-bpf requires --race-only and --plain")
    if args.require_close and not (args.cold or args.full_only):
        parser.error("--require-close requires --cold or --full-only")
    if (args.full_control or args.drop_cache or args.pattern) and not args.cold:
        parser.error("--full-control, --pattern and --drop-cache require --cold")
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
        if args.plain:
            cmd[-1] += " lsm=landlock,lockdown,yama,integrity,apparmor" + ("" if args.no_bpf else ",bpf")
        elif args.session or args.system_gate:
            cmd[-1] += " apparmor=1 lsm=landlock,lockdown,yama,integrity,apparmor"
        for name, size, stage in (("guest", "1200M", ["-d", guest]), ("inbox", "128M", [])):
            if (args.bind or args.plain or args.session or args.system_gate) and name == "inbox":
                continue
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
                marks, timing, closed = set(), None, None
                desktop_ok = False
                for line in process.stdout:
                    value = line.decode(errors="replace").rstrip()
                    print(value, flush=True)
                    if value in ("MANAGED-VM-EXIT 0", "MANAGED-VM-PASS"):
                        marks.add(value)
                    if value.startswith("DESKTOP PASS {"):
                        desktop_ok = True
                    if args.cold and value.startswith("COLD_RESULT {"):
                        result = json.loads(value.split(" ", 1)[1])
                        timing = result["upper_ms"]
                        closed = max(x["close_upper_ms"] for x in result["positive"])
                    elif not args.cold and value.startswith("HEARTHAV_QUARANTINE {"):
                        report = json.loads(value.split(" ", 1)[1])
                        if report.get("stage") == "pass":
                            timing = report["slowest_upper_ms"]
                            closed = report["slowest_close_ms"]
            finally:
                timer.cancel()
            if process.wait() or len(marks) != 2 or (args.desktop_workload and not desktop_ok):
                raise SystemExit("Guest verification failed.")
            if (args.require_subsecond or args.require_close) and not (timing is not None and 0 < timing < 1000):
                raise SystemExit("Subsecond timing goal not met.")
            if args.require_close and not (closed is not None and 0 < closed < 1000):
                raise SystemExit("Subsecond close-to-observation goal not met.")


if __name__ == "__main__":
    main()
