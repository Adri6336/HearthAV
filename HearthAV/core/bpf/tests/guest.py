#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Run the compiled probe inside a fresh TCG guest without host or Internet networking."""
import argparse
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile

INIT = r"""#!/bin/sh
set -eu
export PATH=/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
exec >/dev/ttyS0 2>&1 </dev/null
trap 'poweroff -f' EXIT
mount -t sysfs sysfs /sys
mount -t cgroup2 cgroup2 /sys/fs/cgroup
ip link set lo up
chown -R 0:0 /etc /usr /bin
chown 0:0 /home
chown -R 1000:1000 /home/alex
mkdir /sys/fs/cgroup/fixture
mkdir -p /etc/hearthd
ip addr add 203.0.113.9/32 dev lo
mkdir /run
chmod 1777 /run
mkdir /home/alex/.ssh
touch /home/alex/.ssh/fixture
mkdir -p /srv/hearthav/1000/Downloads /home/alex/Documents /home/alex/Downloads
for dir in /home/alex/Documents /home/alex/Downloads /srv/hearthav/1000/Downloads; do
    chown 1000:1000 "$dir"
    touch "$dir/fixture"
done
echo "alex:x:1000:1000::/home/alex:/bin/sh" >/etc/passwd
uname -r
mkdir /home/alex/doc-view /home/alex/download-view
mount -o bind /home/alex/Documents /home/alex/doc-view
mount -o bind /home/alex/Downloads /home/alex/download-view
/bin/hearth-setpriv --reuid=980 --regid=980 --clear-groups --inh-caps=-all,+cap_39,+cap_38,+net_admin \
    --ambient-caps=-all,+cap_39,+cap_38,+net_admin --no-new-privs /bin/plane-probe $mode &
loader=$!
while ! test -e /run/ready; do kill -0 "$loader"; sleep .1; done
if test "$mode" != fallback; then /bin/desktop root-audit; fi
echo $$ >/sys/fs/cgroup/fixture/cgroup.procs
/bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups /bin/plane-probe $mode &
actor=$!
if test -d /run/loss-test; then
    while ! test -d /run/priority-full; do kill -0 "$actor"; kill -0 "$loader"; sleep .1; done
    /bin/desktop root-audit
    mkdir /run/audit-sent
fi
wait "$actor"
wait "$loader"
echo HEARTH_PLANE_PASS
"""
SCOPE = r"""
if grep -qx guarded /etc/hearthd/kernel; then
    echo fixture >/etc/hearthd/guard-fixture
    chmod 0644 /etc/hearthd/guard-fixture
    ln /etc/hearthd/guard-fixture /guard-alias
    disk_actor() {
        /bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups \
            --inh-caps=-all,+dac_override --ambient-caps=-all,+dac_override \
            --bounding-set=-all,+dac_override --no-new-privs /bin/desktop "$1"
    }
    disk_actor --disk-open
fi
if test "$plane" = lsm; then
    scope=/sys/fs/cgroup/hearth.slice/hearth-agent.slice/hearth-agent-check.scope
    mkdir -p "$scope"
    chown 980:980 "$scope/cgroup.freeze"
    echo '33 1000 check allowed.example' >/etc/hearthd/zones
fi
"""
DAEMON = r"""
echo "hearthd:x:980:980::/nonexistent:/usr/sbin/nologin" >>/etc/passwd
echo "passwd: files" >/etc/nsswitch.conf
mkdir -p /etc/hearthd /run/hearthd /var/lib/hearthd
chmod 0711 /run/hearthd
chmod 0700 /var/lib/hearthd
chown 980:980 /run/hearthd /var/lib/hearthd
echo 1000 >/etc/hearthd/enroll
echo $plane >/etc/hearthd/kernel
""" + SCOPE + r"""
/bin/hearth-setpriv --reuid=980 --regid=980 --clear-groups --inh-caps=-all,+cap_39,+cap_38,+net_admin \
    --ambient-caps=-all,+cap_39,+cap_38,+net_admin --bounding-set=-all,+cap_39,+cap_38,+net_admin \
    --no-new-privs /bin/hearthd serve &
pid=$!
while ! test -S /run/hearthd/control; do kill -0 "$pid"; sleep .1; done
for field in CapEff CapBnd CapAmb CapPrm; do
    grep -Eq "^$field:[[:space:]]+0*c000001000$" /proc/$pid/status
done
grep -Eq "^NoNewPrivs:[[:space:]]+1$" /proc/$pid/status
if grep -qx guarded /etc/hearthd/kernel; then
    /bin/desktop --disk-open
    disk_actor --guarded
fi
if test "$plane" = lsm; then /bin/desktop root-audit; fi
/bin/hearth-setpriv --reuid=1001 --regid=1001 --clear-groups /bin/desktop $plane
/bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups /bin/desktop $plane
test -s /var/lib/hearthd/activity.sqlite
if test "$plane" = lsm; then
    for n in $(seq 1 16); do ip addr add "192.31.196.$n/32" dev lo; done
    /bin/desktop upstream &
    resolver=$!
    while ! test -d /run/upstream; do kill -0 "$resolver"; sleep .05; done
    /bin/sh -ec 'echo $$ >"$1/cgroup.procs"; exec /bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups /bin/desktop agent' run "$scope" &
    actor=$!
    while ! grep -q 'frozen 1' "$scope/cgroup.events"; do kill -0 "$actor"; sleep .05; done
    wait "$resolver"
    test "$(wc -l <"$scope/cgroup.procs")" -eq 2
    stopped=$(wc -c </run/fixture-heartbeat)
    test "$stopped" -gt 0
    sleep .2
    test "$(wc -c </run/fixture-heartbeat)" -eq "$stopped"
    echo ISOLATED_SCOPE_FROZEN
    /bin/desktop release
    touch /run/released
    wait "$actor"
    test "$(wc -c </run/fixture-heartbeat)" -gt "$stopped"
    grep -q 'frozen 0' "$scope/cgroup.events"
    echo ISOLATED_SCOPE_RELEASED
fi
kill "$pid"
wait "$pid" || :
echo HEARTH_DAEMON_PASS
"""

UNIT = r"""#!/bin/sh
set -eu
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
finish() {
    trap - EXIT
    journalctl -a --no-pager -u hearthd.service -n 15 || :
    poweroff -f
}
trap finish EXIT
ip link set lo up
""" + SCOPE + r"""
systemctl start hearthd.service
pid=$(systemctl show --value -p MainPID hearthd.service)
while ! test -S /run/hearthd/control; do kill -0 "$pid"; sleep .1; done
grep -Eq '^Seccomp:[[:space:]]+2$' /proc/$pid/status
if test "$plane" = lsm; then
    /bin/sh -ec 'echo $$ >"$1/cgroup.procs"; exec /bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups /bin/desktop unix-resolver' run "$scope"
fi
"""

FIREWALL = r"""
for m in MODULES; do /bin/busybox insmod "/$m.ko"; done
/bin/hearth-ip link add local0 type veth peer name remote0
/bin/hearth-ip addr add 198.51.100.1/24 dev local0
/bin/hearth-ip link set local0 up
/bin/hearth-ip link set remote0 up
/bin/hearth-ip route add 203.0.113.42 via 198.51.100.2
echo enabled >/etc/hearthd/firewall
"""


HANDOVER = r"""
stored() { systemctl show -p NFileDescriptorStore --value hearthd.service; }
count=$(stored)
echo "FD_STORE_INITIAL=$count"
test "$count" -gt 8
/bin/desktop --monitor &
monitor=$!
while ! test -d /run/monitor-ready; do kill -0 "$monitor"; sleep .05; done
kill -KILL "$pid"
while test -e /proc/$pid; do sleep .05; done
/bin/desktop --retained
if grep -qx guarded /etc/hearthd/kernel; then disk_actor --guarded; fi
echo DENIAL_DURING_CRASH
until test "$(systemctl show --value -p ActiveState hearthd.service)" = active; do
    test "$(systemctl show --value -p ActiveState hearthd.service)" != failed
    sleep 3
done
new=$(systemctl show --value -p MainPID hearthd.service)
test "$(systemctl show --value -p NRestarts hearthd.service)" = 1
test "$new" -gt 1
test "$new" != "$pid"
test "$(stored)" = "$count"
/bin/desktop --retained
echo CRASH_HANDOVER_PASS
systemctl restart hearthd.service
test "$(systemctl show --value -p MainPID hearthd.service)" != "$new"
test "$(stored)" = "$count"
/bin/desktop --retained
touch /run/end-handover
wait "$monitor"
echo CLEAN_HANDOVER_PASS
systemctl stop hearthd.service
test "$(stored)" = 0
/bin/desktop --released
if grep -qx guarded /etc/hearthd/kernel; then disk_actor --disk-open; fi
echo ADMIN_STOP_PASS
"""

RECOVERY = r"""
stored() { systemctl show -p NFileDescriptorStore --value hearthd.service; }
test "$(stored)" -gt 8
/bin/desktop --pending
# Simulate a replacement which cannot start. A pending policy must be
# discarded when the start limit is reached. The last confirmed firewall
# stays active and the manager releases the failed service's BPF links.
echo bad-fixture >/etc/hearthd/kernel
kill -KILL "$pid"
until test "$(systemctl show --value -p ActiveState hearthd.service)" = failed; do sleep .3; done
test "$(stored)" = 0
for t in $(seq 1 100); do
    if test "$(systemctl show --value -p ExecMainStatus hearth-recovery.service)" = 0 &&
        test "$(systemctl show --value -p ExecMainPID hearth-recovery.service)" -gt 1 &&
        test "$(systemctl show --value -p ActiveState hearth-recovery.service)" = inactive; then
        break
    fi
    sleep .1
done
systemctl --no-pager show -p Result -p ExecMainStatus hearth-recovery.service
test "$(systemctl show --value -p Result hearth-recovery.service)" = success
/bin/desktop --released
echo CRASH_LIMIT_RECOVERY_PASS
# A manager refusing descriptor storage must not produce a false READY.
if test -f /etc/hearthd/zones; then mv /etc/hearthd/zones /run/fixture-zones; fi
echo cgroup >/etc/hearthd/kernel
mkdir -p /etc/systemd/system/hearthd.service.d
printf '[Service]\nFileDescriptorStoreMax=0\nRestart=no\n' >/etc/systemd/system/hearthd.service.d/test.conf
systemctl daemon-reload
systemctl reset-failed hearthd.service
if systemctl start hearthd.service; then exit 1; fi
test "$(stored)" = 0
journalctl -a --no-pager -u hearthd.service | grep 'systemd did not retain the kernel generation'
/bin/desktop --released
echo UNAVAILABLE_STORE_REJECTED
"""


def stage_handover(root, recovery):
    core = Path(__file__).resolve().parents[2]
    if recovery:
        shutil.copy(core/"system/hearth-recovery.service", root/"usr/lib/systemd/system")
        shutil.copy(recovery, root/"usr/lib/hearthav-core/hearth-recovery")
        (root/"usr/lib/systemd/system/hearth-recovery.service").chmod(0o644)
        (root/"usr/lib/hearthav-core/hearth-recovery").chmod(0o755)
    target = root/"check"
    script = target.read_text()
    stop = "systemctl stop hearthd.service"
    assert script.count(stop) == 1
    target.write_text(script.replace(stop, RECOVERY if recovery else HANDOVER))
    # Preserve verifier/startup errors in the disposable guest serial log.
    (root/"etc/systemd").mkdir(exist_ok=True)
    (root/"etc/systemd/journald.conf").write_text(
        "[Journal]\nForwardToConsole=yes\nTTYPath=/dev/ttyS0\n")


def stage_firewall(root, modules, systemd):
    core = Path(__file__).resolve().parents[2]
    guest = runpy.run_path(str(core/"crates/hearth-netlink/guest.py"))
    names = guest["stage_modules"](modules, root, guest["MODULES"])
    target = root/("check" if systemd else "init")
    launch = "systemctl start hearthd.service" if systemd else "/bin/hearth-setpriv --reuid=980"
    stop = "systemctl stop hearthd.service" if systemd else 'kill "$pid"'
    script = target.read_text()
    assert script.count(launch) == script.count(stop) == 1
    setup = FIREWALL.replace("MODULES"," ".join(names))
    target.write_text(script.replace(launch,setup+launch).replace(stop,"/bin/desktop policy\n"+stop))


def stage_unit(base, root, daemon, mode, guarded):
    core = Path(__file__).resolve().parents[2]
    runpy.run_path(str(core.parent/"tests/vm/check-shield.py"))["stage"](base, root)
    shutil.copy(core/"system/hearthd.service", root/"usr/lib/systemd/system")
    (root/"usr/lib/hearthav-core").mkdir()
    shutil.copy(daemon, root/"usr/lib/hearthav-core/hearthd")
    # Match build-core.py even when a local debug tree is group-writable.
    (root/"usr/lib/systemd/system/hearthd.service").chmod(0o644)
    (root/"usr/lib/hearthav-core/hearthd").chmod(0o755)
    for name in ("passwd", "group"):
        file = root/"etc"/name
        file.write_text(file.read_text().replace("hearthav-shield", "hearthd"))
    (root/"etc/hearthd").mkdir()
    (root/"etc/hearthd/enroll").write_text("1000\n")
    (root/"etc/hearthd/kernel").write_text(("guarded" if guarded else mode)+"\n")
    checks = DAEMON[DAEMON.index("for field in"):DAEMON.index("test -s /var/lib/hearthd/activity.sqlite")]
    (root/"check").write_text((UNIT + checks).replace("$plane",mode) +
                             "systemctl stop hearthd.service\necho HEARTH_DAEMON_PASS\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--probe")
    mode.add_argument("--daemon")
    parser.add_argument("--firewall", type=Path, metavar="MODULE_TREE",
                        help="test daemon policy changes with matching guest modules")
    parser.add_argument("--systemd", action="store_true", help="test the actual daemon unit in the dev3 guest")
    persistence = parser.add_mutually_exclusive_group()
    parser.add_argument("--defenses", type=Path, metavar="BINDIR",
                        help="test Wall and Gate alone or add them to --handover, --reboots or guarded --controls")
    persistence.add_argument("--wall-ethernet", action="store_true",
                             help="give wall-probe a virtio Ethernet interface without a network backend")
    parser.add_argument("--wall-ipv6", action="store_true",
                        help="exercise the same reversible flow checks over IPv6 with --wall-ethernet")
    persistence.add_argument("--feed-scale", action="store_true", help="exercise both 250,000-entry BPF publication slots")
    persistence.add_argument("--authorization", type=Path, metavar="CTL",
                             help="exercise desktop approval using real Polkit and a guest-only PAM account")
    persistence.add_argument("--resources", nargs="?", type=int, const=1, choices=range(1,65),
                             metavar="USERS", help="measure daemon CPU, wakeups and authenticated status latency")
    persistence.add_argument("--providers", type=Path, help="test journal and learning with expired_fixture output")
    persistence.add_argument("--zones", action="store_true", help="test occupied external scope recovery")
    persistence.add_argument("--reboots", action="store_true", help="pending policy, rollback, recovery boot, normal boot")
    persistence.add_argument("--setup-bundle", type=Path, metavar="RUN",
                             help="test the privileged part of a matching local desktop installer in the guest")
    parser.add_argument("--upgrade-from", type=Path, metavar="RUN", help="start the setup guest with a pre-Gate edition")
    parser.add_argument("--nft", type=Path, default=Path("/usr/sbin/nft"), help="trusted nft for the setup guest")
    persistence.add_argument("--defense-soak", type=int, metavar="MINUTES",
                             help="repeat local shadow launches and connections with hourly restarts (1 to 1440 minutes)")
    persistence.add_argument("--handover", action="store_true", help="test crash and clean restart, then admin stop")
    persistence.add_argument("--recovery", type=Path, metavar="BINARY", help="test start limit and recovery unit")
    parser.add_argument("--instruction-clock", action="store_true",
                        help="run TCG functional checks at one virtual ns per guest instruction, not a latency benchmark")
    parser.add_argument("--gate-lifecycle", action="store_true",
                        help="use --defenses to exercise companion restart, isolation and file replacement")
    parser.add_argument("--guarded", action="store_true", help="opt the daemon into the experimental object guard")
    parser.add_argument("--controls", help="path to hearth-ctl for the Strict app guest")
    parser.add_argument("--udp-load", action="store_true", help="stress bound UDP reports in the dual-stack controls guest")
    parser.add_argument("--barrier", help="path to hearth-recovery for managed local-only recovery")
    parser.add_argument("--jobs", help="path to hearth-ctl for the online service lifecycle guest")
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--kvm", action="store_true", help="Use existing /dev/kvm access with the host CPU")
    parser.add_argument("--bios")
    parser.add_argument("--firmware")
    parser.add_argument("--no-bpf-lsm", action="store_true")
    args = parser.parse_args()
    if args.instruction_clock and (args.kvm or not (args.defenses or args.setup_bundle)):
        parser.error("--instruction-clock is only for emulated --defenses or --setup-bundle guests")
    if args.setup_bundle and (not args.systemd or not args.firewall or args.guarded
                              or args.controls or args.jobs or args.defenses):
        parser.error("--setup-bundle needs a separate --systemd --firewall daemon guest")
    if args.upgrade_from and not args.setup_bundle:
        parser.error("--upgrade-from requires --setup-bundle")
    if args.defense_soak is not None and not 1 <= args.defense_soak <= 1440:
        parser.error("--defense-soak accepts 1 through 1440 minutes")
    if args.defense_soak and (not args.defenses or not args.firewall or args.no_bpf_lsm or args.controls):
        parser.error("--defense-soak needs --defenses and an LSM --systemd --firewall guest")
    if args.gate_lifecycle and (not args.defenses or args.firewall or args.no_bpf_lsm):
        parser.error("--gate-lifecycle needs --defenses and a separate LSM guest without --firewall")
    if args.defenses and (not args.systemd or not (args.firewall or args.gate_lifecycle)
                          or args.jobs or args.providers or args.resources or args.zones
                          or args.authorization or args.feed_scale or args.udp_load
                          or (args.controls and not args.guarded)
                          or (args.guarded and not (args.controls or args.handover))
                          or (args.no_bpf_lsm and (args.reboots or args.handover or args.recovery))):
        parser.error("--defenses needs --systemd with --firewall or the standalone --gate-lifecycle")
    if args.defenses and args.controls and (args.defenses/"hearth-ctl").resolve() != Path(args.controls).resolve():
        parser.error("use the same hearth-ctl for --controls and --defenses")
    if args.wall_ethernet and (not args.probe or args.no_bpf_lsm):
        parser.error("--wall-ethernet requires the standalone LSM wall-probe")
    if args.wall_ipv6 and not args.wall_ethernet:
        parser.error("--wall-ipv6 requires --wall-ethernet")
    if args.feed_scale and not args.probe:
        parser.error("--feed-scale requires a standalone probe")
    if args.authorization and (not args.systemd or not args.firewall or args.controls or args.jobs
                               or args.no_bpf_lsm or args.guarded):
        parser.error("--authorization requires its own LSM --systemd --firewall guest")
    if args.resources and (not args.systemd or args.controls or args.jobs or args.no_bpf_lsm):
        parser.error("--resources requires a separate LSM --systemd guest")
    if args.providers and (not args.systemd or args.controls or args.jobs or args.no_bpf_lsm
                           or args.guarded or args.firewall):
        parser.error("--providers requires a separate LSM --systemd guest")
    if args.zones and (not args.systemd or args.controls or args.jobs or args.no_bpf_lsm):
        parser.error("--zones requires its own LSM --systemd guest")
    if args.reboots and (not args.systemd or not args.firewall or args.controls or args.jobs or args.guarded):
        parser.error("--reboots requires a separate --systemd --firewall guest")
    if args.controls and (not args.firewall or args.no_bpf_lsm or args.handover or args.recovery):
        parser.error("--controls requires an ordinary LSM --firewall guest")
    if args.udp_load and not args.controls:
        parser.error("--udp-load requires --controls")
    if args.barrier and not (args.controls and args.systemd and args.guarded):
        parser.error("--barrier requires --systemd --guarded --controls")
    if args.jobs and (not args.systemd or args.no_bpf_lsm or args.controls or args.handover or args.recovery):
        parser.error("--jobs requires a separate LSM --systemd guest")
    if args.guarded and (args.no_bpf_lsm or not args.daemon):
        parser.error("--guarded requires --daemon and an LSM boot")
    if args.systemd and not args.daemon:
        parser.error("--systemd requires --daemon")
    if args.firewall and not args.daemon:
        parser.error("--firewall requires --daemon")
    if (args.handover or args.recovery) and not (args.systemd and args.firewall):
        parser.error("--handover and --recovery require --systemd with --firewall")
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit("Run unprivileged")
    os.umask(0o022)  # Do not populate guest configuration with group-write access.
    with tempfile.TemporaryDirectory(prefix="hearth-bpf-") as folder:
        root = Path(folder) / "root"
        if args.systemd:
            stage_unit(Path(folder), root, args.daemon, "cgroup" if args.no_bpf_lsm else "lsm", args.guarded)
        else:
            for name in ("bin", "usr", "etc", "dev", "proc", "sys", "home/alex"):
                (root / name).mkdir(parents=True)
        subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-static",
                        Path(__file__).with_name("desktop.c"), "-o", root/"bin/desktop"], check=True)
        test = (args.daemon,"hearthd") if args.daemon else (args.probe,"plane-probe")
        binaries = [test, ("/usr/bin/setpriv", "hearth-setpriv")]
        if args.firewall:
            binaries.append(("/usr/sbin/ip", "hearth-ip"))
        if args.setup_bundle:
            binaries.extend((("/usr/bin/python3", "python3"), ("/usr/bin/systemd-sysusers", "systemd-sysusers"),
                             (args.nft, "nft")))
        if args.defenses:
            binaries.append((args.defenses/"hearth-scan-worker", "hearth-scan-worker"))
            if not args.controls:
                binaries.append((args.defenses/"hearth-ctl", "hearth-ctl"))
        if args.barrier:
            binaries.append((args.barrier, "hearth-recovery"))
        if args.controls or args.jobs:
            binaries.append((args.controls or args.jobs,"hearth-ctl"))
            if args.controls and args.guarded:
                binaries.append(("/usr/bin/openssl","openssl"))
                if args.systemd:
                    binaries.append(("/usr/bin/bash","bash"))
        for src, dst in binaries:
            shutil.copy(src, root/"bin"/dst)
            (root/"bin"/dst).chmod(0o755)
            deps = subprocess.check_output(["ldd", src], text=True)
            if "not found" in deps:
                raise SystemExit(deps)
            for lib in re.findall(r"\s(/[^\s]+) \(0x", deps):
                path = root / lib.lstrip("/")
                path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(lib,path)
        if not args.systemd:
            shutil.copy("/usr/bin/busybox",root/"bin/busybox")
            (root/"bin/sh").symlink_to("busybox")
            if args.daemon:
                config = DAEMON.replace("echo $plane >", "echo guarded >") if args.guarded else DAEMON
                init = INIT.split("/bin/hearth-setpriv", 1)[0] + config.replace("$plane", "cgroup" if args.no_bpf_lsm else "lsm")
            else:
                init = INIT.replace("$mode", "fallback" if args.no_bpf_lsm else "")
                if args.wall_ethernet:
                    (root/"wall-ethernet").touch()
                    init = init.replace("mkdir /run", "ip link set eth0 up\nmkdir /run")
                if args.feed_scale:
                    (root/"feed-scale").touch()
                if args.wall_ipv6:
                    (root/"wall-ipv6").touch()
                if args.feed_scale or args.wall_ipv6:
                    init = init.replace("mkdir /run", "ip -6 addr add 2001:db8::9/128 dev lo\nmkdir /run")
            (root/"init").write_text(init)
            (root/"init").chmod(0o755)
        if args.firewall:
            stage_firewall(root, args.firewall, args.systemd)
        if args.resources:
            subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-static",
                            Path(__file__).with_name("resources.c"), "-o", root/"bin/resources"], check=True)
            with (root/"etc/hearthd/enroll").open("a") as users:
                for uid in range(1200,1199+args.resources):
                    users.write(f"{uid}\n")
            # Ordinary desktop service with no dedicated resolver workers.
            target = root/"check"
            script = target.read_text()
            for marker in ("    scope=/sys/", "    /bin/sh -ec 'echo $$"):
                start = script.index(marker)
                script = script[:start]+"    :"+script[script.index("\nfi",start):]
            audit = "/bin/desktop root-audit"
            assert script.count(audit) == 1
            if args.firewall:
                check = "/bin/desktop policy"
                assert script.count(check) == 1
                script = script.replace(check, check+f'\n/bin/resources "$pid" {args.resources} balanced')
            target.write_text(script.replace(audit, f'/bin/resources "$pid" {args.resources}; '+audit))
        if args.providers:
            runpy.run_path(str(Path(__file__).with_name("providers.py")))["stage"](root, args.providers)
        if args.authorization:
            runpy.run_path(str(Path(__file__).with_name("authorization.py")))["stage"](root, args.authorization)
        if args.zones:
            runpy.run_path(str(Path(__file__).with_name("zones.py")))["stage"](root)
        if args.handover or args.recovery:
            stage_handover(root, args.recovery)
        if args.controls:
            runpy.run_path(str(Path(__file__).with_name("controls.py")))["stage"](root,args.firewall,args.systemd,args.guarded)
            if args.udp_load:
                (root/"udp-load").touch()
        if args.jobs:
            runpy.run_path(str(Path(__file__).with_name("online.py")))["stage"](root)
        if args.reboots:
            boots = runpy.run_path(str(Path(__file__).with_name("reboots.py")))
            boots["stage"](root)
        if args.defenses:
            defenses = runpy.run_path(str(Path(__file__).with_name("defenses.py")))
            if args.defense_soak:
                soak = runpy.run_path(str(Path(__file__).with_name("defense_soak.py")))
                defenses["stage"](root, True, checks=soak["checks"](args.defense_soak))
            else:
                defenses["stage"](root, not args.no_bpf_lsm, managed=bool(args.controls),
                                  handover=args.handover, reboots=args.reboots, recovery=bool(args.recovery))
            if args.gate_lifecycle:
                runpy.run_path(str(Path(__file__).with_name("gate_lifecycle.py")))["stage"](root)
        if args.setup_bundle:
            runpy.run_path(str(Path(__file__).with_name("setup_guest.py")))["stage"](
                root, args.setup_bundle, args.daemon, args.upgrade_from)
        image = Path(folder)/"root.raw"
        size = "520M" if args.setup_bundle else "320M" if args.defenses else "180M"
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", root, "-F", "-E", "root_owner=0:0", image, size], check=True)
        lsm = "landlock,yama" if args.no_bpf_lsm else "landlock,yama,bpf"
        cmd = [args.qemu, "-no-user-config", "-nodefaults", "-display", "none", "-serial", "stdio",
               "-monitor", "none", "-nic", "none", "-accel", "kvm" if args.kvm else "tcg",
               "-cpu", "host" if args.kvm else "max", "-m", "1024M" if args.defenses or args.setup_bundle else "768M",
               "-no-reboot", "-kernel", args.kernel, "-append",
               f"console=ttyS0 root=/dev/vda rw init=/init panic=-1 loglevel=3 hearth_vm_fixture lsm={lsm}",
               "-drive", f"file={image},if=virtio,format=raw,snapshot=on"]
        if args.instruction_clock:
            # TCG may run slower than the 45 ms permission budget, particularly
            # for first-time code translation. Leave production deadlines intact.
            cmd.extend(["-icount", "shift=0,align=off,sleep=off"])
        if args.wall_ethernet:
            # Keep -nodefaults and -nic none. No netdev, bridge or host socket.
            cmd.extend(["-device", "virtio-net-pci,romfile=,mac=02:00:00:00:02:01"])
        if args.bios:
            cmd.extend(["-bios", args.bios])
        if args.firmware:
            cmd.extend(["-L", args.firmware])
        if args.reboots:
            boots["run"](cmd, folder)
            return
        extended = args.handover or args.zones or args.jobs or args.recovery or args.controls
        timeout = 510 if extended else 240
        if args.setup_bundle or args.defenses:
            timeout = 1200 if args.setup_bundle else 800
        if args.defense_soak:
            timeout += args.defense_soak * 65
        try:
            result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, env=dict(os.environ,TMPDIR=folder), timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            print((exc.stdout or b"").decode(errors="replace"))
            raise SystemExit("Guest timed out") from exc
        text = result.stdout.decode(errors="replace")
        print(text)
        marker = "HEARTH_DAEMON_PASS" if args.daemon else "HEARTH_PLANE_PASS"
        if args.firewall and "BPF_NFTABLES_APPLY_CONFIRM_ROLLBACK_PASS" not in text.splitlines():
            raise SystemExit("Combined policy verification failed")
        if args.setup_bundle:
            required = {"HEARTH_SETUP_ROLLBACK_PASS", "HEARTH_SETUP_SHADOW_PASS",
                        "HEARTH_SETUP_ENFORCE_PASS", "HEARTH_SETUP_REMOVAL_PASS",
                        "HEARTH_SETUP_OWNERSHIP_PASS"}
            if args.upgrade_from:
                required.add("HEARTH_SETUP_PREVIOUS_PASS")
            if args.no_bpf_lsm:
                required.add("HEARTH_SETUP_FALLBACK_PASS")
            if not required.issubset(text.splitlines()):
                raise SystemExit("Installer verification failed")
        if args.gate_lifecycle:
            if "HEARTH_GATE_LIFECYCLE_PASS" not in text.splitlines():
                raise SystemExit("Execution scanner lifecycle verification failed")
        elif args.defense_soak:
            soak["verify"](text, args.defense_soak)
        elif args.defenses and args.recovery:
            if "HEARTH_DEFENSES_RELEASED_PASS" not in text.splitlines():
                raise SystemExit("Recovery left a defense running")
        elif args.defenses and (args.controls or args.handover):
            if "HEARTH_DEFENSES_RETAINED_PASS" not in text.splitlines():
                raise SystemExit("Retained defenses verification failed")
        elif args.defenses:
            wall = "HEARTH_WALL_FALLBACK_PASS" if args.no_bpf_lsm else "HEARTH_WALL_ROLLOUT_PASS"
            if not {wall, "HEARTH_GATE_REVERSE_PASS", "HEARTH_GATE_TIMEOUT_PASS", "HEARTH_DEFENSES_PASS"}.issubset(text.splitlines()):
                raise SystemExit("Unified defenses verification failed")
        if args.wall_ethernet and not {"HEARTH_WALL_XDP_PASS", "HEARTH_WALL_ETHERNET_PASS"}.issubset(text.splitlines()):
            raise SystemExit("HearthWall device or packet checks failed")
        if args.wall_ethernet and not any(line.startswith("HEARTH_WALL_V2_XDP_PASS ") for line in text.splitlines()):
            raise SystemExit("HearthWall v2 XDP Mirage or quarantine checks failed")
        if args.wall_ethernet and "HEARTH_WALL_ACTOR_PASS" not in text.splitlines():
            raise SystemExit("HearthWall task verification failed")
        if args.wall_ethernet and "HEARTH_WALL_RESPONSE_PASS" not in text.splitlines():
            raise SystemExit("HearthWall decision or release verification failed")
        if args.wall_ipv6 and "HEARTH_WALL_IPV6_PASS" not in text.splitlines():
            raise SystemExit("HearthWall IPv6 checks failed")
        if args.feed_scale and "HEARTH_FEED_MAPS_PASS" not in text.splitlines():
            raise SystemExit("Feed map verification failed")
        if args.controls and "DEDICATED_APP_CONTROLS_PASS" not in text.splitlines():
            raise SystemExit("Application controls failed")
        if args.udp_load and "UDP_LOAD_PASS" not in text.splitlines():
            raise SystemExit("UDP report stress check failed")
        if args.controls and args.guarded and args.systemd and "MANAGED_ROSTER_PASS" not in text.splitlines():
            raise SystemExit("Managed readiness failed")
        if args.barrier and "LOCAL_ONLY_RECOVERY_PASS" not in text.splitlines():
            raise SystemExit("Local-only recovery failed")
        if args.jobs and "ONLINE_SERVICE_LIFECYCLE_PASS" not in text.splitlines():
            raise SystemExit("Online service lifecycle failed")
        if args.resources and ("HEARTH_RESOURCE_PASS" not in text.splitlines() or
                               "ROOT_AUDIT_REDACTED_PASS" not in text.splitlines()):
            raise SystemExit("Resource or post-idle audit verification failed")
        if args.resources and args.firewall and "HEARTH_BALANCED_IDLE_PASS" not in text.splitlines():
            raise SystemExit("Idle firewall verification failed")
        if args.providers and "PROVIDERS_PASS" not in text.splitlines():
            raise SystemExit("Journal and checkpoint recovery failed")
        if args.authorization and "POLKIT_APPROVAL_PASS" not in text.splitlines():
            raise SystemExit("Polkit approval verification failed")
        if args.zones and "EXTERNAL_RECOVERY_PASS" not in text.splitlines():
            raise SystemExit("External zone recovery failed")
        if args.handover and "ADMIN_STOP_PASS" not in text.splitlines():
            raise SystemExit("Handover verification failed")
        if args.recovery and ("CRASH_LIMIT_RECOVERY_PASS" not in text.splitlines() or
                              "UNAVAILABLE_STORE_REJECTED" not in text.splitlines()):
            raise SystemExit("Recovery verification failed")
        if result.returncode or marker not in text.splitlines():
            raise SystemExit("Plane verification failed")
if __name__ == "__main__":
    main()
