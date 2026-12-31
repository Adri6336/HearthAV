# SPDX-License-Identifier: GPL-2.0-only
"""Stage benign controls for both core services in check-shield's offline guest."""
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

CHECK = r"""#!/bin/sh
set -eu
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
echo "CORE_GUEST $(uname -r) $(cat /proc/sys/kernel/random/boot_id)"
sensor=hearthav-sensor@1000.service
gate=hearthav-protect@1000.service
job=hearthav-job@1000.service
finish() {
    rc=$?
    trap - EXIT
    journalctl -a --no-pager -u "$sensor" -u "$gate" -u "$job" -n 30 || :
    echo "HEARTH-VM-EXIT $rc"
    poweroff -f
}
trap finish EXIT
cd /home/alex
export HOME=/home/alex
as_user() { /usr/bin/setpriv --reuid=1000 --regid=1000 --clear-groups "$@"; }
identity() {
    proc="/proc/$1/status"
    grep -E '^(Uid|Gid|Cap|NoNewPrivs|Seccomp)' "$proc"
    for field in CapEff CapInh CapPrm CapAmb; do
        grep -Eq "^$field:[[:space:]]+0+$" "$proc"
    done
    grep -Eq '^NoNewPrivs:[[:space:]]+1$' "$proc"
    grep -Eq '^Seccomp:[[:space:]]+2$' "$proc"
    awk '/^Uid:/{exit ($2<61184 || $2>65519 || $2!=$3 || $2!=$4 || $2!=$5)}' "$proc"
}
# A private home hides the mount targets from the DynamicUser loader.
# Exercise a separate filesystem, a bind mount and the managed volume path.
mount -t tmpfs -o nodev,nosuid,mode=0700,uid=1000,gid=1000 tmpfs Documents
cp -a document-source/. Documents/
mount -o bind "$HOME/inbox-source" "$HOME/Downloads"
mkdir -p /srv/hearthav/1000
mount -t tmpfs -o nodev,nosuid,noexec,mode=0755 tmpfs /srv/hearthav/1000
mkdir -m 0700 /srv/hearthav/1000/Downloads
touch /srv/hearthav/1000/Downloads/empty
chown -R 1000:1000 /srv/hearthav/1000/Downloads
systemctl start "$sensor"
check_guard() {
    /usr/bin/python3 -IBS -c '
import sys
sys.path.insert(0, "/usr/lib/hearthav")
import guard
inventory = guard.verify_core()
if inventory["failures"] or not inventory["manifest"]:
    raise RuntimeError(inventory)
issues = [code for code in guard.units() if code.startswith(("sensor_", "protect_", "unit_", "runtime_"))]
if issues != sys.argv[1:]:
    raise RuntimeError(issues)
' "$@"
}
check_guard
pid=$(systemctl show --value -p MainPID "$sensor")
identity "$pid"
child=$(cat "/proc/$pid/task/$pid/children" | awk 'NF==1 {print $1}')
test -n "$child"
identity "$child"
as_user /usr/bin/npm -IBS /sensor_guest.py
# These invocations have no download or build-tool parent. All code stays
# in the trusted fixture and the only network operation is a payload-free
# connection attempt. The guest has no network adapter.
fixture='import runpy; runpy.run_path("/sensor_guest.py")'
as_user /usr/bin/python3 -IBS -c "$fixture" inline
printf '%s\n' "$fixture" | as_user /usr/bin/python3 -IBS - stdin
as_user /usr/bin/python3 -IBS /sensor_guest.py authorized
as_user /usr/bin/python3 -IBS /sensor_guest.py bind
as_user /usr/bin/python3 -IBS /sensor_guest.py dedicated
echo CORE_EXTENDED_PASS
umount "$HOME/Downloads"
umount "$HOME/Documents"
# A different local UID cannot obtain the desktop's snapshot.
/usr/bin/setpriv --reuid=980 --regid=980 --clear-groups /usr/bin/python3 -IBS -c '
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.settimeout(2)
try:
    s.connect("/run/hearthav-sensor-1000/alerts")
except PermissionError:
    pass
else:
    raise RuntimeError("Another account could enter the accept queue")
'
# Credential enforcement is separately optional. No launch gate is expected yet.
probe allow Downloads/control
if grep -qw hearth_vm_no_lsm /proc/cmdline; then
    if systemctl start "$gate"; then exit 1; fi
    journalctl --no-pager -u "$gate" | grep -q 'Cannot confirm BPF LSM hooks'
    echo CORE_INACTIVE_PASS
else
    systemctl start "$gate"
    identity "$(systemctl show --value -p MainPID "$gate")"
    check_guard
    as_user /usr/bin/python3 -IBS /lsm_guest.py
    sleep 2
    as_user /usr/bin/python3 -IBS -c '
import sys
sys.path.insert(0, "/usr/lib/hearthav")
import core_alerts
stream = core_alerts.Denials()
events = []
for _ in range(2):
    stream.poll(lambda *args, rule_id: events.append((*args, rule_id)))
expected = [("review", "Kernel policy", text, "protect." + name) for name, text in core_alerts.DENIALS.items()
            if name != "unresolved"]
# Two explicit attach-mode checks. Read-only metadata must add no denials.
if stream.state != "connected" or events != expected or stream.counts.get("ptrace") != 2:
    raise RuntimeError((events, stream.counts))
print("CORE_DENIALS_PASS", flush=True)
'
    /usr/bin/setpriv --reuid=980 --regid=980 --clear-groups /usr/bin/python3 -IBS -c '
try:
    open("/run/hearthav-protect-1000/denials").close()
except PermissionError:
    pass
else:
    raise RuntimeError("Another account could read denial counters")
'
    systemctl is-active "$sensor" "$gate"
    # A fresh inode at an approved filename must not inherit the grant.
    cp /usr/bin/cat /usr/bin/new-cat
    mv /usr/bin/new-cat /usr/bin/cat
    sleep 2
    systemctl show --value -p StatusText "$gate" | grep 'Policy identity changed'
    check_guard protect_unconfirmed
    if as_user /usr/bin/cat .ssh/core-fixture; then exit 1; fi
fi
systemctl stop "$gate"
probe allow Downloads/control
# Deliberately pre-scope two benign sleeping children in a separate offline job.
chown 0:0 /tmp
chmod 1777 /tmp
systemctl start dbus.socket dbus.service
scratch=/tmp/hearthav-job-1000
as_user mkdir -m 700 "$scratch"
as_user /bin/sh -c 'printf "sleep 60 &\nsleep 60 &\nwait\n" > /tmp/hearthav-job-1000/run.sh'
systemctl start "$job"
cg=/sys/fs/cgroup$(systemctl show --value -p ControlGroup "$job")
test "$cg" != /sys/fs/cgroup
i=0
while test "$(wc -l < "$cg/cgroup.procs")" -lt 3; do
    i=$((i+1))
    test "$i" -lt 50
    usleep 50000
done
systemctl freeze "$job"
grep -q '^frozen 1$' "$cg/cgroup.events"
systemctl is-active "$sensor"
systemctl thaw "$job"
grep -q '^frozen 0$' "$cg/cgroup.events"
systemctl stop "$job"
echo CORE_JOB_PASS
# Stop just the native event loop. The consumer must stop reporting health.
kill -STOP "$pid"
sleep 7
test ! -f "/proc/$child/status" || grep -Eq '^State:[[:space:]]+Z' "/proc/$child/status"
kill -CONT "$pid"
i=0
until systemctl is-active --quiet "$sensor" && test "$(systemctl show --value -p MainPID "$sensor")" != "$pid"; do
    i=$((i+1))
    test "$i" -lt 20
    sleep 1
done
echo CORE_WATCHDOG_PASS
systemctl stop "$sensor"
test ! -e /run/hearthav-sensor-1000/alerts
echo HEARTH-VM-PASS
"""


def prepare(stage, guest):
    copy_deps = runpy.run_path(str(HERE/"check-managed.py"))["copy_deps"]
    lib = guest/"usr/lib/hearthav-core"
    lib.mkdir()
    shutil.copytree(stage/"usr/share/doc/hearthav-core", guest/"usr/share/doc/hearthav-core")
    for name in ("hearth-gate", "hearth-sensor", "core.py", "correlation.py"):
        src = stage/"usr/lib/hearthav-core"/name
        shutil.copy(src, lib/name)
        if not name.endswith(".py"):
            copy_deps(src, guest)
    shutil.copy(stage/"usr/bin/hearth-sandbox", guest/"usr/bin/hearth-sandbox")
    copy_deps(stage/"usr/bin/hearth-sandbox", guest)
    for role in ("sensor", "protect", "job"):
        unit = "usr/lib/systemd/system/hearthav-"+role+"@.service"
        shutil.copy(stage/unit, guest/unit)
    override = guest/"etc/systemd/system/hearthav-protect@1000.service.d"
    override.mkdir()
    (guest/"etc/systemd/system/multi-user.target.wants").mkdir(exist_ok=True)
    # Test-only grant. Never trust a generic reader on a workstation.
    (override/"test.conf").write_text("[Service]\nExecStart=\nExecStart=/usr/lib/hearthav-core/"
                                     "hearth-gate --core 1000 --ssh /usr/bin/cat --ssh /usr/bin/lsm-probe "
                                     "--browser /usr/bin/browser-probe\n")
    subprocess.run(["cc", "-static", "-O2", "-Wall", "-Wextra", "-Werror", ROOT/"confinement/lsm/guest-probe.c",
                    "-o", guest/"usr/bin/lsm-probe"], check=True)
    shutil.copy(guest/"usr/bin/lsm-probe", guest/"usr/bin/browser-probe")
    for folder in (".ssh", ".aws", ".config/chromium", "Documents", ".gnupg", ".config/gh",
                   ".config/gcloud", ".azure", ".local/share/systemd/user", ".local/share/dbus-1/services"):
        dest = guest/"home/alex"/folder
        dest.mkdir(mode=0o700, parents=True)
        (dest/"core-fixture").write_bytes(b"fixture\n")
    for filename in (".git-credentials", ".netrc", ".npmrc", ".pypirc", ".docker/config.json",
                     ".claude/settings.json", ".ssh/authorized_keys"):
        path = guest/"home/alex"/filename
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        path.write_bytes(b"fixture\n")
    # Mount over the original guest folders only for the sensor tests.
    # Keep policy link controls on the same filesystem.
    (guest/"home/alex/inbox-source").mkdir(mode=0o700)
    (guest/"home/alex/inbox-source/empty").touch()
    (guest/"home/alex/.profile").touch()
    nested = guest/"home/alex/document-source/Downloads"/("/".join(["sub"] * 80))
    nested.mkdir(parents=True)
    # The guest checks this independent fixture count against the shipping rule.
    for number in range(20):
        (nested/str(number)).touch()
    # systemctl freeze uses the system bus even for root.
    for name in ("usr/share/dbus-1/system.conf", "usr/share/dbus-1/system.d/org.freedesktop.systemd1.conf",
                 "usr/lib/systemd/system/dbus.socket", "usr/lib/systemd/system/dbus.service"):
        (guest/name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy("/"+name, guest/name)
    with (guest/"etc/passwd").open("a") as f:
        print("messagebus:x:981:981::/:/bin/false", file=f)
    with (guest/"etc/group").open("a") as f:
        print("messagebus:x:981:", file=f)
    for path in ("usr/bin/python3", "usr/bin/cat", "usr/bin/dbus-daemon"):
        shutil.copy("/"+path, guest/path)
        copy_deps("/"+path, guest)
    # An inert process name drives the package-manager rule. No package install.
    shutil.copy(guest/"usr/bin/python3", guest/"usr/bin/npm")
    stdlib = f"usr/lib/python{sys.version_info.major}.{sys.version_info.minor}"
    shutil.copytree("/"+stdlib, guest/stdlib, symlinks=True,
                    ignore=shutil.ignore_patterns("__pycache__", "site-packages", "dist-packages"))
    copy_deps(next((guest/stdlib/"lib-dynload").glob("_ctypes.*.so")), guest)
    shutil.copy(ROOT/"confinement/lsm/guest.py", guest/"lsm_guest.py")
    shutil.copy(HERE/"sensor_guest.py", guest/"sensor_guest.py")
    desktop = guest/"usr/lib/hearthav"
    desktop.mkdir(exist_ok=True)
    # Preserve the flat installed import layout using the live source tree.
    for relative in ("audit_policy/core_alerts.py", "audit_policy/guard.py",
                     "audit_policy/shipping_manifest.json", "unified_core/correlation.py",
                     "unified_core/firewall_adaptive.py", "monitoring/hearth_mesh_rules.py"):
        shutil.copy(ROOT/"src"/relative, desktop)
    (guest/"check").write_text(CHECK)
