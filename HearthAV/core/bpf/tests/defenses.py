# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the installed daemon, companion, worker and CLI in one disposable guest."""
from pathlib import Path
import shutil
import subprocess

PREPARE = r"""
chmod 0700 /home/alex/Downloads
/bin/hearth-ip addr add 10.77.0.1/32 dev lo
as_user() { /bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups "$@"; }
ctl() { /bin/hearth-ctl "$@"; }
expect_field() {
    i=0
    while test "$i" -lt 120; do
        doc=$(ctl "$1")
        if echo "$doc" | grep -Eq "$2"; then echo "$doc"; return; fi
        i=$((i+1))
        sleep .1
    done
    echo "Missing $2 in $doc"
    return 1
}
gate_ready() {
    systemctl start hearth-gate.service
    expect_field gate-status '"active":true'
    helper=$(systemctl show --value -p MainPID hearth-gate.service)
    worker=$(awk 'NF==1 {print $1}' "/proc/$helper/task/$helper/children")
    test -n "$worker"
    for member in "$helper" "$worker"; do
        for field in CapEff CapPrm CapAmb CapInh; do
            grep -Eq "^$field:[[:space:]]+0+$" "/proc/$member/status"
        done
        grep -Eq '^NoNewPrivs:[[:space:]]+1$' "/proc/$member/status"
    done
}
"""
CHECKS = r"""
echo HEARTH_DEFENSES_SHADOW_START
gate_ready
test -S /run/hearthd/uid-1000/alerts-v3
as_user /bin/hearth-ctl status | grep -F 'HearthGate observation only'
if as_user /bin/hearth-ctl gate-status; then exit 1; fi
if as_user /bin/hearth-ctl wall-rollout off; then exit 1; fi
if /bin/hearth-setpriv --reuid=1001 --regid=1001 --clear-groups /bin/hearth-ctl status; then exit 1; fi
if ctl gate-reverse 111; then exit 1; fi
if ctl wall-unsever 111; then exit 1; fi
if ctl wall-rollout strict; then exit 1; fi
marked=/home/alex/Downloads/guest-check
clean=/home/alex/Downloads/guest-clean
as_user "$clean"
as_user "$clean"
as_user "$marked" flow
as_user "$marked" flow
ctl gate-status
ctl wall-status
ctl wall-crossview
expect_field gate-status '"reviews":[1-9]'
as_user /bin/defenses status gate.review
if test "$plane" = lsm; then
    expect_field wall-status '"mode":"shadow"'
    expect_field wall-status '"ssh":[1-9]'
    expect_field wall-crossview '"matched":[1-9]'
    expect_field wall-crossview '"gate_reviews":[1-9]'
    as_user /bin/defenses status wall.gate_review
    as_user /bin/hearth-ctl status | grep -F 'HearthWall observation only'
    /bin/hearth-ip neigh replace 198.51.100.2 lladdr 02:00:00:00:00:02 nud permanent dev local0
    expect_field wall-neighbors '"matches":1'
    /bin/hearth-ip neigh replace 198.51.100.2 lladdr 02:00:00:00:00:03 nud permanent dev local0
    expect_field wall-neighbors '"conflicts":1'
    /bin/hearth-ip neigh del 198.51.100.2 dev local0
    test "$(ctl wall-rollout autonomous)" = autonomous
    as_user /bin/defenses flow
    expect_field wall-status '"mode":"autonomous"'
    pending=$(ctl profile shadow --confirm 30s)
    expect_field wall-status '"mode":"shadow"'
    if ctl wall-rollout autonomous; then exit 1; fi
    ctl rollback "${pending#pending }"
    expect_field wall-status '"mode":"autonomous"'
    test "$(ctl wall-rollout off)" = off
    expect_field wall-status '"active":false'
    test "$(ctl wall-rollout shadow)" = shadow
    echo HEARTH_WALL_ROLLOUT_PASS
else
    expect_field wall-status '"fault":"hooks"'
    if ctl wall-rollout autonomous; then exit 1; fi
    as_user /bin/hearth-ctl status | grep -F 'HearthWall unavailable'
    echo HEARTH_WALL_FALLBACK_PASS
fi
echo HEARTH_DEFENSES_ENFORCE_START
echo '1000 enforce /home/alex/Downloads' >/etc/hearthd/gate
systemctl restart hearthd.service
gate_ready
as_user /bin/hearth-ctl status | grep -F 'HearthGate check and block'
as_user "$clean"
as_user "$clean"
as_user "$clean"
as_user /bin/defenses denied /home/alex/Downloads/marker
as_user /bin/defenses denied /home/alex/Downloads/marker
as_user /home/alex/outside
if as_user /bin/defenses denied /home/alex/outside; then exit 1; fi
/home/alex/Downloads/marker
expect_field gate-status '"denied":[1-9]'
expect_field gate-status '"hits":[1-9]'
as_user /bin/defenses status gate.denied
# Replacing an allowed file under the same name must invalidate its cache.
cat /home/alex/Downloads/marker >"$clean"
as_user /bin/defenses denied "$clean"
as_user /bin/defenses denied /home/alex/Downloads/heuristic
expect_field gate-status '"rule":"probe"'
id=$(ctl gate-status | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
test -n "$id" && test "$(ctl gate-reverse "$id")" = queued
sleep .2
as_user /home/alex/Downloads/heuristic
if ctl gate-reverse "$id"; then exit 1; fi
as_user /bin/defenses denied /home/alex/Downloads/marker
echo HEARTH_GATE_REVERSE_PASS
# No process should be stranded on an unavailable worker.
kill -STOP "$worker"
as_user /home/alex/Downloads/marker
kill -CONT "$worker"
expect_field gate-status '"timeouts":[1-9]'
as_user /bin/defenses denied /home/alex/Downloads/marker
echo HEARTH_GATE_TIMEOUT_PASS
: >/etc/hearthd/gate
echo off >/etc/hearthd/wall
rm /etc/hearthd/wall-neighbors
systemctl restart hearthd.service
if systemctl is-active --quiet hearth-gate.service; then exit 1; fi
expect_field gate-status '"configured":false'
expect_field wall-status '"configured":false'
as_user /home/alex/Downloads/marker
as_user /bin/hearth-ctl status | grep -F 'HearthWall off. HearthGate off.'
echo HEARTH_DEFENSES_PASS
"""

ACTIVE = r"""
gate_ready
expect_field wall-status '"mode":"shadow"'
as_user /bin/defenses denied /home/alex/Downloads/marker
expect_field gate-status '"denied":[1-9]'
"""

SAFE = r"""
if systemctl is-active --quiet hearth-gate.service; then exit 1; fi
test ! -e /run/hearthd/gate
expect_field gate-status '"active":false'
expect_field wall-status '"active":false'
as_user /home/alex/Downloads/marker
"""

MANAGED = r"""
gate_ready
expect_field wall-status '"mode":"strict"'
expect_field wall-neighbors '"covered":1'
ctl managed-ready "$generation" 1000 1002 | grep -qx ready
if ctl wall-rollout off; then exit 1; fi
if ctl wall-rollout shadow; then exit 1; fi
if ctl wall-rollout autonomous; then exit 1; fi
# Retaining the index while changing the administrator-selected name
# must immediately invalidate managed admission, even before refresh.
/bin/hearth-ip link set local0 down
/bin/hearth-ip link set local0 name other0
if ctl managed-ready "$generation" 1000 1002; then exit 1; fi
/bin/hearth-ip link set other0 name local0
/bin/hearth-ip link set local0 up
expect_field wall-status '"mode":"strict"'
expect_field wall-neighbors '"covered":1'
ctl managed-ready "$generation" 1000 1002 | grep -qx ready
# Losing the configured companion must prevent new managed work.
systemctl stop hearth-gate.service
expect_field gate-status '"active":false'
if ctl managed-ready "$generation" 1000 1002; then exit 1; fi
gate_ready
ctl managed-ready "$generation" 1000 1002 | grep -qx ready
echo HEARTH_DEFENSES_RETAINED_PASS
"""


def stage(root, lsm, *, managed=False, handover=False, reboots=False, recovery=False, checks=CHECKS):
    here = Path(__file__).resolve().parent
    target = root/"usr/lib/systemd/system/hearth-gate.service"
    shutil.copy(here.parents[1]/"system/hearth-gate.service", target)
    target.chmod(0o644)
    (root/"bin/hearth-scan-worker").rename(root/"usr/lib/hearthav-core/hearth-scan-worker")
    with (root/"etc/passwd").open("a") as f:
        f.write("hearth-gate:x:982:982::/nonexistent:/usr/sbin/nologin\n")
    with (root/"etc/group").open("a") as f:
        f.write("hearth-gate:x:982:\n")
    mode = "enforce" if reboots or handover or recovery else "shadow"
    (root/"etc/hearthd/gate").write_text(f"1000 {mode} /home/alex/Downloads\n")
    (root/"etc/hearthd/wall").write_text("strict\n" if managed else "shadow\n")
    (root/"etc/hearthd/wall-neighbors").write_text("local0 198.51.100.2 02:00:00:00:00:02\n")
    tool = root/"bin/defenses"
    subprocess.run(["cc", "-O2", "-s", "-Wall", "-Wextra", "-Werror", here/"defenses.c", "-o", tool], check=True)
    downloads = root/"home/alex/Downloads"
    marker = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
    clean = b"#!/bin/sh\nexit 0\n"
    # The heuristic fixture is data following an unconditional exit.
    heuristic = clean+b": <<'END'\nHost *\n    ProxyCommand /bin/sh -c \"/tmp/.ssh_helper && nc %h %p\"\nEND\n"
    # The literal token is inert trailing data and matches an advisory rule.
    # Keep the separate deterministic test marker in a small script.
    for name, data in (("guest-check", tool.read_bytes()+b"/dev/tcp/"), ("marker", clean+b"# "+marker+b"\n"),
                       ("guest-clean", clean), ("heuristic", heuristic)):
        (downloads/name).write_bytes(data)
        (downloads/name).chmod(0o755)
    shutil.copy(downloads/"marker", downloads.parent/"outside")
    check = root/"check"
    script = check.read_text()
    start = "\nsystemctl start hearthd.service\n"
    stop = "systemctl stop hearthd.service"
    assert script.count(start) == 1
    script = script.replace("journalctl -a", "journalctl -u hearth-gate.service -a").replace(start, PREPARE+start)
    if reboots:
        for tag, probe in (("COLD_PENDING_PASS", ACTIVE), ("COLD_SAFE_PASS", SAFE), ("COLD_RESTORE_PASS", ACTIVE)):
            marker = "echo "+tag
            assert script.count(marker) == 1
            script = script.replace(marker, probe+marker)
    elif recovery:
        pending = "/bin/desktop --pending"
        failed = "echo CRASH_LIMIT_RECOVERY_PASS"
        rejected = "echo UNAVAILABLE_STORE_REJECTED"
        assert all(script.count(tag) == 1 for tag in (pending, failed, rejected))
        released = ("if systemctl is-active --quiet hearth-gate.service; then exit 1; fi\n"
                    "test ! -e /run/hearthd/gate\nas_user /home/alex/Downloads/marker\n")
        script = script.replace(pending, ACTIVE+pending).replace(failed, released+failed)
        script = script.replace(rejected, released+"echo HEARTH_DEFENSES_RELEASED_PASS\n"+rejected)
    elif handover:
        for tag in ("CRASH_HANDOVER_PASS", "CLEAN_HANDOVER_PASS"):
            marker = "echo "+tag
            assert script.count(marker) == 1
            script = script.replace(marker, ACTIVE+marker)
        script = script.replace("echo ADMIN_STOP_PASS",
                                "if systemctl is-active --quiet hearth-gate.service; then exit 1; fi\n"
                                "echo HEARTH_DEFENSES_RETAINED_PASS\necho ADMIN_STOP_PASS")
    elif managed:
        trial = '"$ctl" managed-trial 1000 1002 | grep -qx ready'
        ready = '"$ctl" managed-ready "$generation" 1000 1002 | grep -qx ready'
        assert script.count(trial) == script.count(ready) == 1
        script = script.replace(trial, "gate_ready\nexpect_field wall-status '\"mode\":\"shadow\"'\n"+trial)
        script = script.replace(ready, MANAGED+ready)
    else:
        assert script.count(stop) == 1
        script = script.replace(stop, checks.replace("$plane", "lsm" if lsm else "cgroup")+stop)
    check.write_text(script)
