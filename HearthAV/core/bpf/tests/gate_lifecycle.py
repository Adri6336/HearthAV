# SPDX-License-Identifier: GPL-2.0-only
"""Isolated HearthGate service, descriptor and recovery checks for guest.py."""

CHECK = r"""#!/bin/sh
set -eu
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
finish() {
    trap - EXIT
    journalctl -a --no-pager -u hearthd.service -u hearth-gate.service -n 60 || :
    poweroff -f
}
trap finish EXIT
ip link set lo up
cd /home/alex/Downloads
chmod 0700 .
cp marker system-owned
chown 0:0 system-owned

as_user() { /bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups "$@"; }
as_gate() { /bin/hearth-setpriv --reuid=982 --regid=982 --clear-groups "$@"; }
main_pid() { systemctl show --value -p MainPID "$1"; }
status() { /bin/hearth-ctl gate-status; }
expect_field() {
    for i in $(seq 1 30); do
        report=$(status)
        if echo "$report" | grep -Eq "$1"; then echo "$report"; return 0; fi
        sleep .1
    done
    echo "Missing $1 in $report"
    return 1
}
processes() {
    daemon=$(main_pid hearthd.service)
    helper=$(main_pid hearth-gate.service)
    test "$daemon" -gt 1
    test "$helper" -gt 1
    worker=$(awk 'NF==1 {print $1}' "/proc/$helper/task/$helper/children")
    test "$worker" -gt 1
}

systemctl start hearthd.service
systemctl start hearth-gate.service
expect_field '"active":true'
processes
# A scanner starts only with its private data socket and /dev/null. Check
# this as guest root, then verify same-UID peers cannot read either process.
test "$(ls "/proc/$worker/fd/" | wc -l)" -eq 3
readlink "/proc/$worker/fd/0" | grep -q '^socket:'
test "$(readlink "/proc/$worker/fd/1")" = /dev/null
test "$(readlink "/proc/$worker/fd/2")" = /dev/null
as_gate /bin/readlink /proc/self/exe >/dev/null
for member in "$helper" "$worker"; do
    for field in CapEff CapInh CapPrm CapAmb; do
        grep -Eq "^$field:[[:space:]]+0+$" "/proc/$member/status"
    done
    grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$member/status"
    grep -Eq '^Seccomp:[[:space:]]+2$' "/proc/$member/status"
    if as_gate /bin/readlink "/proc/$member/fd/0"; then exit 1; fi
done
echo HEARTH_GATE_DESCRIPTOR_PASS

# Verify both ways a cached pathname can change. Exercise the original
# bytes again in between so both the old and new inodes have been cached.
as_user ./guest-clean
as_user ./guest-clean
as_user ../outside
./marker
as_user ./system-owned
cp marker replacement
chown 1000:1000 replacement
mv replacement guest-clean
as_user /bin/defenses denied ./guest-clean
printf '#!/bin/sh\nexit 0\n' >guest-clean
as_user ./guest-clean
as_user ./guest-clean
cat marker >guest-clean
as_user /bin/defenses denied ./guest-clean
expect_field '"denied":2[,}]'
status | grep -Eq '"hits":2[,}]'
status | grep -Eq '"excluded":2[,}]'
echo HEARTH_GATE_VERSION_PASS

recover() {
    old_helper=$helper
    old_worker=$worker
    old_daemon=$daemon
    for i in $(seq 1 150); do
        if systemctl is-active --quiet hearth-gate.service &&
           test "$(main_pid hearth-gate.service)" != "$old_helper"; then break; fi
        sleep 1
    done
    expect_field '"active":true'
    processes
    test ! -e "/proc/$old_worker"
    test ! -e "/proc/$old_helper"
    if test "$1" = daemon; then
        test "$daemon" != "$old_daemon"
    else
        test "$daemon" = "$old_daemon"
    fi
    as_user /bin/defenses denied ./marker
    expect_field '"denied":1[,}]'
}
kill -KILL "$worker"
recover scanner
echo HEARTH_GATE_SCANNER_RESTART_PASS

# A stopped scanner cannot answer. The caller must be released, then
# the scanner watchdog must recover without a manual SIGCONT.
kill -STOP "$worker"
as_user ./marker
expect_field '"timeouts":[1-9]'
recover stalled
echo HEARTH_GATE_SCANNER_STALL_PASS

# Hold the listener so an exec remains queued in the kernel. Verify that
# the enrolled task reached execve or execveat on x86-64 before killing
# the listener. The kernel must release it even with the scanner stopped.
kill -STOP "$worker"
kill -STOP "$helper"
/bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups ./marker &
request=$!
queued=no
for i in $(seq 1 25); do
    if read -r call rest <"/proc/$request/syscall" &&
       { test "$call" = 59 || test "$call" = 322; } &&
       grep -Eq '^Uid:[[:space:]]+1000[[:space:]]' "/proc/$request/status"; then
        queued=yes
        break
    fi
    sleep .02
done
test "$queued" = yes
kill -KILL "$helper"
wait "$request"
recover helper
echo HEARTH_GATE_LISTENER_RESTART_PASS
kill -KILL "$daemon"
recover daemon
echo HEARTH_GATE_DAEMON_RESTART_PASS

# Moving a marked directory must withdraw coverage. A symlink at the old
# pathname must not enroll it again, even on an explicit service start.
mv ../Downloads ../Shifted
expect_field '"active":false'
as_user ./marker
systemctl stop hearth-gate.service
systemctl reset-failed hearth-gate.service
ln -s Shifted ../Downloads
if systemctl start hearth-gate.service; then exit 1; fi
expect_field '"active":false'
test "$daemon" = "$(main_pid hearthd.service)"
systemctl stop hearth-gate.service
mv ../Downloads ../Symlink
mv ../Shifted ../Downloads
systemctl reset-failed hearth-gate.service
systemctl start hearth-gate.service
expect_field '"active":true'
processes
as_user /bin/defenses denied ./marker
echo HEARTH_GATE_SCOPE_PASS

systemctl stop hearthd.service
if systemctl is-active --quiet hearth-gate.service; then exit 1; fi
test ! -e "/proc/$helper"
test ! -e "/proc/$worker"
echo HEARTH_GATE_LIFECYCLE_PASS
echo HEARTH_DAEMON_PASS
"""


def stage(root):
    """Reuse the installed binaries and identities from defenses.stage."""
    settings = root / "etc/hearthd"
    (settings / "gate").write_text("1000 enforce /home/alex/Downloads\n")
    (settings / "wall").write_text("off\n")
    (settings / "wall-neighbors").unlink(missing_ok=True)
    (root / "check").write_text(CHECK)
