#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Run the compiled probe inside a fresh TCG guest with no network card."""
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
/bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups /bin/plane-probe $mode
wait "$loader"
echo HEARTH_PLANE_PASS
"""
SCOPE = r"""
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


def stage_firewall(root, modules, systemd):
    core = Path(__file__).resolve().parents[2]
    names = runpy.run_path(str(core/"crates/hearth-netlink/guest.py"))["MODULES"]
    for name in names:
        source = next(modules.rglob(name+".ko"), None)
        if source is None:
            raise SystemExit(f"Missing guest module {name}.ko")
        shutil.copy(source,root)
    target = root/("check" if systemd else "init")
    launch = "systemctl start hearthd.service" if systemd else "/bin/hearth-setpriv --reuid=980"
    stop = "systemctl stop hearthd.service" if systemd else 'kill "$pid"'
    script = target.read_text()
    assert script.count(launch) == script.count(stop) == 1
    setup = FIREWALL.replace("MODULES"," ".join(names))
    target.write_text(script.replace(launch,setup+launch).replace(stop,"/bin/desktop policy\n"+stop))


def stage_unit(base, root, daemon, mode, guarded):
    core = Path(__file__).resolve().parents[2]
    runpy.run_path(str(core.parent/"vm/check-shield.py"))["stage"](base, root)
    shutil.copy(core/"system/hearthd.service", root/"usr/lib/systemd/system")
    (root/"usr/lib/hearthav-core").mkdir()
    shutil.copy(daemon, root/"usr/lib/hearthav-core/hearthd")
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
                        help="test daemon policy changes with matching uncompressed guest modules")
    parser.add_argument("--systemd", action="store_true", help="test the actual daemon unit in the dev3 guest")
    parser.add_argument("--guarded", action="store_true", help="opt the daemon into the experimental object guard")
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--bios")
    parser.add_argument("--firmware")
    parser.add_argument("--no-bpf-lsm", action="store_true")
    args = parser.parse_args()
    if args.guarded and (args.no_bpf_lsm or not args.daemon):
        parser.error("--guarded requires --daemon and an LSM boot")
    if args.systemd and not args.daemon:
        parser.error("--systemd requires --daemon")
    if args.firewall and not args.daemon:
        parser.error("--firewall requires --daemon")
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
        for src, dst in binaries:
            shutil.copy(src, root/"bin"/dst)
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
            (root/"init").write_text(init)
            (root/"init").chmod(0o755)
        if args.firewall:
            stage_firewall(root, args.firewall, args.systemd)
        image = Path(folder)/"root.raw"
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", root, "-F", "-E", "root_owner=0:0", image, "180M"], check=True)
        lsm = "landlock,yama" if args.no_bpf_lsm else "landlock,yama,bpf"
        cmd = [args.qemu, "-no-user-config", "-nodefaults", "-display", "none", "-serial", "stdio",
               "-monitor", "none", "-nic", "none", "-accel", "tcg", "-cpu", "max", "-m", "768M",
               "-no-reboot", "-kernel", args.kernel, "-append",
               f"console=ttyS0 root=/dev/vda rw init=/init panic=-1 loglevel=3 hearth_vm_fixture lsm={lsm}",
               "-drive", f"file={image},if=virtio,format=raw,snapshot=on"]
        if args.bios:
            cmd.extend(["-bios", args.bios])
        if args.firmware:
            cmd.extend(["-L", args.firmware])
        try:
            result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, env=dict(os.environ,TMPDIR=folder), timeout=180)
        except subprocess.TimeoutExpired as exc:
            print((exc.stdout or b"").decode(errors="replace"))
            raise SystemExit("Guest timed out") from exc
        text = result.stdout.decode(errors="replace")
        print(text)
        marker = "HEARTH_DAEMON_PASS" if args.daemon else "HEARTH_PLANE_PASS"
        if args.firewall and "BPF_NFTABLES_APPLY_CONFIRM_ROLLBACK_PASS" not in text.splitlines():
            raise SystemExit("Combined policy verification failed")
        if result.returncode or marker not in text.splitlines():
            raise SystemExit("Plane verification failed")
if __name__ == "__main__":
    main()
