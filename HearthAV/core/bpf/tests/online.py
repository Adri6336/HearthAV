# SPDX-License-Identifier: GPL-2.0-only
"""Stage one inert job in a disconnected guest using the packaged service template."""
from pathlib import Path
import shutil
import subprocess

TEST = r"""
unit=hearth-online@1200.service
ready=/run/hearth-online-1200/report
job_start() {
    systemctl start "$unit"
    monitor=$(systemctl show --value -p MainPID "$unit")
    test "$monitor" -gt 1
    for n in $(seq 1 150); do
        if test -s "$ready"; then break; fi
        kill -0 "$monitor"
        sleep .05
    done
    cat "$ready"
    read task descendant <"$ready"
    test "$task" -gt 1
    test "$descendant" -gt 1
    test "$task" != "$monitor"
    for id in "$monitor" "$task" "$descendant"; do
        grep -Eq '^CapEff:[[:space:]]+0+$' /proc/$id/status
        grep -Eq '^Uid:[[:space:]]+1200[[:space:]]' /proc/$id/status
        grep -Fq "/hearth.slice/hearth-agent.slice/$unit" /proc/$id/cgroup
    done
    echo JOB_BOUND_BEFORE_FIRST_SOCKET
}
job_stopped() {
    for n in $(seq 1 180); do
        if ! test -d "/proc/$task" && ! test -d "/proc/$descendant" && ! test -d "/proc/$monitor"; then
            return 0
        fi
        sleep .05
    done
    echo "job did not terminate"
    exit 1
}
if systemctl start hearth-online@0.service; then exit 1; fi
if systemctl start hearth-online@1201.service; then exit 1; fi
if /usr/bin/hearth-ctl job-bind 1200; then exit 1; fi
test ! -e /run/hearth-online-1200.admission
echo UNAUTHORIZED_JOBS_REFUSED
job_start
touch /run/request-monitor-stop
job_stopped
rm /run/request-monitor-stop
echo MONITOR_LOSS_CLEARED_JOB
job_start
# Freeze the entire group, including the monitor. Only PID 1 can handle
# the failure until this group is thawed or killed.
jobcg="/sys/fs/cgroup/hearth.slice/hearth-agent.slice/$unit"
echo 1 >"$jobcg/cgroup.freeze"
for n in $(seq 1 100); do
    if grep -q '^frozen 1$' "$jobcg/cgroup.events"; then break; fi
    sleep .05
done
grep -q '^frozen 1$' "$jobcg/cgroup.events"
echo ENTIRE_JOB_FROZEN
kill -KILL "$pid"
job_stopped
echo DAEMON_LOSS_CLEARED_JOB
# Avoid filling the sole emulated CPU with systemctl subprocesses while
# the guest verifies the replacement BPF object.
for n in $(seq 1 45); do
    sleep 3
    case "$(systemctl show --value -p ActiveState hearthd.service)" in
        active) break ;;
        failed) exit 1 ;;
    esac
done
test "$(systemctl show --value -p ActiveState hearthd.service)" = active
test "$(systemctl show --value -p NRestarts hearthd.service)" = 1
test "$(systemctl show --value -p MainPID hearthd.service)" != "$pid"
test "$(systemctl show --value -p MainPID "$unit")" = 0
job_start
systemctl stop hearthd.service
job_stopped
echo ONLINE_SERVICE_LIFECYCLE_PASS
"""


def stage(root):
    core = Path(__file__).resolve().parents[2]
    units = root/"usr/lib/systemd/system"
    for name in ("hearth-online@.service","hearth-agent.slice"):
        shutil.copyfile(core/"system"/name,units/name)
    for uid in [1200,1201]:
        with (root/"etc/passwd").open("a") as users:
            users.write(f"job{uid}:x:{uid}:{uid}::/nonexistent:/bin/false\n")
        with (root/"etc/group").open("a") as groups:
            groups.write(f"job{uid}:x:{uid}:\n")
    jobs=root/"usr/local/lib/hearthav/jobs"
    jobs.mkdir(parents=True)
    subprocess.run(["cc","-static","-O2","-Wall","-Wextra","-Werror",Path(__file__).with_name("online.c"),
                    "-o",jobs/"1200"],check=True)
    shutil.copy(jobs/"1200",jobs/"1201")
    (root/"etc/hearthd/enroll").write_text("1000 1200\n")
    (root/"etc/systemd").mkdir(exist_ok=True)
    (root/"etc/systemd/journald.conf").write_text("[Journal]\nForwardToConsole=yes\nTTYPath=/dev/ttyS0\n")
    target=root/"check"
    script=target.read_text()
    start="systemctl start hearthd.service"
    stop="systemctl stop hearthd.service"
    assert script.count(start)==script.count(stop)==1
    # Exercise a cold start before the slice even exists. The separate
    # desktop fixture exercises the external pre-created scope.
    pos=script.index("    scope=/sys/")
    script=script[:pos] + "    :\n" + script[script.index("\nfi",pos)+1:]
    script="\n".join("    :" if "unix-resolver" in line else line for line in script.split("\n"))
    target.write_text(script.replace(start,"echo '34 1200 service allowed.example' >>/etc/hearthd/zones\n"+start)
                      .replace(stop,TEST).replace("journalctl -a --no-pager -u hearthd.service",
                      "journalctl -a --no-pager -u hearth-online@1200.service -u hearthd.service"))
