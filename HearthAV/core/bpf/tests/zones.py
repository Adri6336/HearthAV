# SPDX-License-Identifier: GPL-2.0-only
"""A failed external supervisor cannot prevent a protected restart."""
from pathlib import Path
import subprocess

SETUP = r"""
base=/sys/fs/cgroup/hearth.slice/hearth-agent.slice
fresh() {
    mkdir "$1"
    chown 980:980 "$1/cgroup.freeze"
}
spare=$base/hearth-agent-spare.scope
prior=$base/hearth-agent-prior.scope
locked=$base/hearth-agent-locked.scope
absent=$base/hearth-agent-absent.scope
for g in "$spare" "$prior" "$locked"; do fresh "$g"; done
echo '34 1000 spare allowed.example' >>/etc/hearthd/zones
echo '35 1000 prior allowed.example' >>/etc/hearthd/zones
echo '36 1000 locked allowed.example' >>/etc/hearthd/zones
echo '37 1000 absent allowed.example' >>/etc/hearthd/zones
mkdir /run/zone-results
chown 1000:1000 /run/zone-results
"""
TEST = r"""
/bin/zones identity
owner() { /bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups /bin/zones "$1"; }
inside() {
    /bin/sh -ec 'echo $$ >"$1/cgroup.procs"; exec /bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups /bin/zones "$2"' run "$1" "$2"
}
await_file() {
    for n in $(seq 1 80); do
        if test -d "$1"; then return 0; fi
        sleep .1
    done
    echo "missing $1"
    exit 1
}
owner paused
/bin/zones 33 "$scope" yes
/bin/zones 33 "$spare" no
/bin/zones 37 "$scope" no
/bin/zones refuse37
fresh "$absent"
/bin/zones refuse37
/bin/zones 37 "$absent" no
echo MISSING_UNPINNED_ZONE_REFUSED
inside "$scope" resident &
one=$!
inside "$prior" second &
two=$!
await_file /run/zone-results/one
await_file /run/zone-results/two
/bin/zones 33 "$scope" no
# The old pin must survive unlink without conferring admission on a
# replacement reusing the same leaf name.
/bin/busybox rmdir "$locked"
fresh "$locked"
echo 1 >"$locked/cgroup.freeze"
echo 1 >"$prior/cgroup.freeze"
# Linux does not permit renaming cgroup v2 directories. Reconfigure the
# zone to point to a new delegation while the prior directory is occupied.
retired=$prior
prior=$base/hearth-agent-replacement.scope
fresh "$prior"
/bin/busybox sed -i 's/35 1000 prior /35 1000 replacement /' /etc/hearthd/zones
echo RETAINED_OCCUPIED_SCOPE_REPLACED
if test -e /etc/hearthd/firewall; then
    # In the disconnected guest only, preserve vmlinux and make split
    # module BTF unavailable for the replacement generation.
    cp /sys/kernel/btf/vmlinux /run/saved-vmlinux
    /bin/busybox mount -t tmpfs tmpfs /sys/kernel/btf
    cp /run/saved-vmlinux /sys/kernel/btf/vmlinux
    touch /run/module-btf-hidden
fi
systemctl restart hearthd.service
new=$(systemctl show --value -p MainPID hearthd.service)
test "$new" -gt 1
test "$new" != "$pid"
test "$(systemctl show --value -p NRestarts hearthd.service)" = 0
test "$(systemctl show --value -p NFileDescriptorStore hearthd.service)" -gt 8
if test -e /etc/hearthd/firewall; then /bin/desktop --retained; fi
owner paused
/bin/zones 33 "$scope" no
/bin/zones 34 "$spare" yes
/bin/zones 35 "$prior" no
/bin/zones 35 "$retired" no
/bin/zones 36 "$locked" no
/bin/zones 37 "$absent" yes
inside "$spare" healthy
echo HOST_AND_OTHER_ZONE_RESTART_PASS
for g in "$scope" "$retired" "$locked"; do grep -q '^frozen 1$' "$g/cgroup.events"; done
/bin/zones refuse33
/bin/zones refuse35
/bin/zones refuse36
echo 0 >"$scope/cgroup.freeze"
echo 0 >"$retired/cgroup.freeze"
touch /run/check-survivors
await_file /run/zone-results/one/held
await_file /run/zone-results/two/held
/bin/zones refuse33
/bin/zones refuse35
echo EXISTING_SOCKETS_AND_RESOLVER_HELD
# Only the synthetic supervisor's verified group members are stopped.
for g in "$scope" "$retired"; do
    read worker <"$g/cgroup.procs"
    grep -Eq '^Uid:[[:space:]]+1000[[:space:]]' /proc/$worker/status
    kill -KILL "$worker"
done
wait "$one" || :
wait "$two" || :
echo 0 >"$locked/cgroup.freeze"
mkdir "$scope/nested"
/bin/zones refuse33
/bin/busybox rmdir "$scope/nested"
chown 0:0 "$scope/cgroup.freeze"
/bin/zones refuse33
chown 980:980 "$scope/cgroup.freeze"
/bin/desktop release
owner paused
/bin/zones 33 "$scope" yes
/bin/zones 35 "$prior" no
echo NO_EARLY_ACCOUNT_READY_PASS
/bin/zones restore
owner ready
/bin/zones 35 "$prior" yes
/bin/zones 35 "$retired" no
/bin/zones 36 "$locked" yes
echo SUPERVISOR_PREFLIGHT_PASS
inside "$scope" healthy
inside "$prior" healthy
inside "$locked" healthy
inside "$absent" healthy
echo EXTERNAL_RECOVERY_PASS
systemctl stop hearthd.service
"""

def stage(root):
    subprocess.run(["cc", "-static", "-O2", "-Wall", "-Wextra", "-Werror",
                    Path(__file__).with_name("zones.c"), "-o", root/"bin/zones"], check=True)
    path = root/"check"
    script = path.read_text()
    start = "systemctl start hearthd.service"
    stop = "systemctl stop hearthd.service"
    assert script.count(start)==script.count(stop)==1
    path.write_text(script.replace(start,SETUP+start).replace(stop,TEST))
    (root/"etc/systemd").mkdir(exist_ok=True)
    (root/"etc/systemd/journald.conf").write_text(
        "[Journal]\nForwardToConsole=yes\nTTYPath=/dev/ttyS0\n")
