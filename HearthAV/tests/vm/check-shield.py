#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Boot a fresh x86-64 Linux guest and run the shipping systemd unit against a harmless fixture."""
import argparse
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
UNIT = "hearthav-shield@.service"
INIT = r"""#!/bin/sh
set -eu
export PATH=/usr/bin:/usr/sbin
/usr/bin/busybox --install -s /usr/bin
mount -t proc proc /proc
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
exec >/dev/ttyS0 2>&1 </dev/null
chown -R 0:0 /etc /usr /home /root /init /check
chmod 755 /home /usr /etc
chown -R 1000:1000 /home/alex
chmod 700 /home/alex /home/alex/.config /home/alex/Téléchargements
chmod 600 /home/alex/.config/user-dirs.dirs
uname -r
systemctl --version | head -1
exec /usr/lib/systemd/systemd --system --unit=hearth-check.service --log-target=console
"""
CHECK = r"""#!/bin/sh
set -eu
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
finish() {
    rc=$?
    journalctl --no-pager -u "$unit" -n 6 || :
    echo "HEARTH-VM-EXIT $rc"
    poweroff -f
}
trap finish EXIT
unit=hearthav-shield@alex.service
status=/run/hearthav-shield-alex/status.json
cd /home/alex
root="Téléchargements"
identity() {
    proc="/proc/$1/status"
    grep -E '^(Uid|Gid|Cap|NoNewPrivs|Seccomp)' "$proc"
    for field in CapEff CapInh CapPrm CapAmb; do
        grep -Eq "^$field:[[:space:]]+0+$" "$proc"
    done
    grep -Eq "^Uid:[[:space:]]+980[[:space:]]+$2[[:space:]]+980[[:space:]]+$2$" "$proc"
    grep -Eq "^CapBnd:[[:space:]]+0*200084$" "$proc"
    grep -Eq '^NoNewPrivs:[[:space:]]+1$' "$proc"
    grep -Eq '^Seccomp:[[:space:]]+2$' "$proc"
}
start() {
    if ! systemctl start "$unit"; then
        systemctl --no-pager status "$unit" || :
        exit 1
    fi
    pid=$(systemctl show --value -p MainPID "$unit")
    child=$(cat "/proc/$pid/task/$pid/children" | awk 'NF==1 {print $1}')
    test -n "$child"
    identity "$pid" 980
    identity "$child" 1000
    if as_user "kill -0 $child" 2>/dev/null; then exit 1; fi
    test "$(awk '/^Seccomp_filters:/{print $2}' /proc/$child/status)" -gt \
         "$(awk '/^Seccomp_filters:/{print $2}' /proc/$pid/status)"
    cat "$status"
    grep -q '"gaps":0,' "$status"
}
as_user() {
    /usr/bin/setpriv --reuid=1000 --regid=1000 --clear-groups /bin/sh -ec "$1"
}
begin() { read -r before rest < /proc/uptime; }
expect() {
    i=0
    while test "$i" -lt 80; do
        read -r line < "$status"
        case "$line" in
            *"$1"*)
                read -r after rest < /proc/uptime
                echo "$line"
                awk -v b="$before" -v a="$after" 'BEGIN{print "OBSERVED_MS", (a-b)*1000; exit (a-b>=1)}'
                return 0 ;;
        esac
        usleep 10000
        i=$((i+1))
    done
    echo "Missing $1 in $line"
    exit 1
}
probe allow "$root/fixture"
start
probe allow Downloads/control
probe bench "$root/fixture"
begin
probe deny "$root/private/fixture"
expect '"blocked":101,'
begin
as_user 'mkdir -m 0700 Téléchargements/new && cp /usr/bin/probe Téléchargements/new/fixture'
expect '"directories":3,'
probe deny "$root/new/fixture"
as_user 'umask 077; mkdir -p bundle/nested; cp /usr/bin/probe bundle/nested/fixture'
begin
as_user 'mv bundle Téléchargements/'
expect '"directories":5,'
probe deny "$root/bundle/nested/fixture"
begin
as_user 'mkdir -m 0777 shared; mv shared Téléchargements/'
expect '"gaps":1,'
grep -q '"directories":5,' "$status"
probe deny "$root/fixture"
as_user 'rmdir Téléchargements/shared'
systemctl stop "$unit"
probe allow "$root/fixture"
# Make an actual inotify queue overflow without filling the guest disk.
limit=/proc/sys/fs/inotify/max_queued_events
saved=$(cat "$limit")
echo 8 > "$limit"
start
echo "$saved" > "$limit"
echo TEST_QUEUE_OVERFLOW
kill -STOP "$child"
as_user 'i=0; while [ "$i" -lt 40 ]; do touch "Téléchargements/n$i"; i=$((i+1)); done'
probe deny "$root/fixture"
begin
kill -CONT "$child"
expect '"overflows":1,'
as_user 'mkdir -m 0700 Téléchargements/later; cp /usr/bin/probe Téléchargements/later/fixture'
probe deny "$root/fixture"
begin
expect '"blocked":2,'
grep -q '"directories":5,' "$status"
echo TEST_RESTART
systemctl restart "$unit"
start
probe deny "$root/later/fixture"
probe deny "$root/bundle/nested/fixture"
begin
as_user 'mv .config/user-dirs.dirs .config/saved'
expect '"gaps":1,'
probe deny "$root/fixture"
as_user 'mv .config/saved .config/user-dirs.dirs'
echo TEST_REGISTRAR_LOSS
systemctl restart "$unit"
start
begin
kill -KILL "$child"
expect '"gaps":1,'
probe deny "$root/fixture"
probe allow Downloads/control
systemctl stop "$unit"
probe allow "$root/fixture"
# Guest-only independent mount policy, with the service stopped.
echo TEST_NOEXEC
mount --bind "$root" "$root"
mount -o remount,bind,noexec,nosuid,nodev "$root" "$root"
grep " /home/alex/$root " /proc/self/mountinfo | grep nosuid | grep nodev | grep noexec
as_user 'umask 077; mkdir Téléchargements/fresh; cp /usr/bin/probe Téléchargements/fresh/fixture'
probe noexec "$root/fresh/fixture"
probe allow Downloads/control
echo HEARTH-VM-PASS
"""


def stage(base, guest):
    def path(name):
        result = guest/name.lstrip("/")
        result.parent.mkdir(parents=True, exist_ok=True)
        return result

    def put(name, contents, mode=0o644):
        dst = path(name)
        dst.write_text(contents, encoding="utf-8")
        dst.chmod(mode)

    for name in ("etc", "usr/bin", "usr/lib", "usr/sbin", "usr/lib64", "dev", "proc", "run",
                 "sys", "root", "var/tmp", "tmp", "home/alex/.config", "etc/systemd/system"):
        (guest/name).mkdir(parents=True, exist_ok=True)
    for name in ("bin", "sbin", "lib", "lib64"):
        (guest/name).symlink_to("usr/"+name)
    shutil.copy(ROOT / "native/shield/shield.c", base / "shield.c")
    shutil.copy(ROOT / "native/shield/manager_root.h", base / "manager_root.h")
    shutil.copy(ROOT / "packaging/build-shield.sh", base / "build-shield.sh")
    subprocess.run(["./build-shield.sh"], cwd=base, check=True)
    shutil.copy(base/"hearth-shield", path("/usr/lib/hearthav/hearth-shield"))
    shutil.copy(ROOT/"system"/UNIT, path("/usr/lib/systemd/system/"+UNIT))
    shutil.copy("/usr/bin/busybox", path("/usr/bin/busybox"))
    path("/usr/bin/sh").symlink_to("busybox")
    binaries = ["/usr/bin/systemctl", "/usr/lib/systemd/systemd", "/usr/lib/systemd/systemd-shutdown",
                "/usr/bin/journalctl", "/usr/bin/setpriv", "/usr/lib/systemd/systemd-journald"]
    # Newer systemd releases delegate service execution to a separate binary.
    executor = "/usr/lib/systemd/systemd-executor"
    if Path(executor).is_file():
        binaries.append(executor)
    for binary in binaries:
        shutil.copy(binary, path(binary))
        deps = subprocess.check_output(["ldd", binary], text=True)
        if "not found" in deps:
            raise SystemExit(deps)
        for lib in re.findall(r"\s(/[^\s]+) \(0x", deps):
            shutil.copy(lib, path(lib))
    probe = path("/usr/bin/probe")
    subprocess.run(["cc", "-O2", "-static", "-Wall", "-Wextra", "-Werror", HERE/"probe.c",
                    "-o", probe], check=True)
    for name in ("Téléchargements/fixture", "Téléchargements/private/fixture", "Downloads/control"):
        shutil.copy(probe, path("/home/alex/"+name))
    path("/home/alex/Téléchargements/private").chmod(0o700)
    put("/home/alex/.config/user-dirs.dirs", 'XDG_DOWNLOAD_DIR="$HOME/Téléchargements"\n')
    put("/etc/passwd", "root:x:0:0::/root:/bin/sh\nhearthav-shield:x:980:980::/:/bin/false\n"
        "alex:x:1000:1000::/home/alex:/bin/sh\nnobody:x:65534:65534::/:/bin/false\n")
    put("/etc/group", "root:x:0:\nhearthav-shield:x:980:\nalex:x:1000:\nnogroup:x:65534:\n")
    put("/etc/nsswitch.conf", "passwd: files\ngroup: files\n")
    put("/etc/machine-id", "76deedb99cce4dd7aef5be834cdf691d\n")
    put("/etc/os-release", "ID=hearth-test\nNAME=HearthAV\n")
    put("/etc/systemd/system.conf", "[Manager]\nDefaultStandardOutput=journal\nDefaultStandardError=inherit\n")
    shutil.copy("/usr/lib/systemd/system/systemd-journald.socket", path("/usr/lib/systemd/system/"))
    put("/usr/lib/systemd/system/systemd-journald.service",
        "[Unit]\nDefaultDependencies=no\nRequires=systemd-journald.socket\nAfter=systemd-journald.socket\n"
        "[Service]\nType=notify\nFileDescriptorStoreMax=64\nExecStart=/usr/lib/systemd/systemd-journald\nStandardOutput=null\n")
    for target in ("basic", "sysinit", "local-fs", "shutdown", "sockets", "multi-user"):
        put("/usr/lib/systemd/system/"+target+".target", "[Unit]\nDefaultDependencies=no\n")
    put("/usr/lib/systemd/system/hearth-check.service",
        "[Unit]\nDefaultDependencies=no\nRequires=systemd-journald.service\nAfter=systemd-journald.service\n"
        "[Service]\nType=oneshot\nExecStart=/bin/sh /check\n"
        "StandardOutput=tty\nStandardError=tty\nTTYPath=/dev/ttyS0\n")
    put("/init", INIT, 0o755)
    put("/check", CHECK)


def main():
    if os.getuid() == 0 or os.getuid() != os.geteuid():
        raise SystemExit("Run unprivileged.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--kvm", action="store_true", help="use the host's existing /dev/kvm access")
    parser.add_argument("--bios")
    parser.add_argument("--firmware")
    parser.add_argument("--lib-path")
    parser.add_argument("--core", type=Path, help="test a build-core.py staging tree instead of fanotify")
    parser.add_argument("--no-bpf-lsm", action="store_true", help="test sensor operation and gate refusal without BPF LSM")
    args = parser.parse_args()
    if args.no_bpf_lsm and not args.core:
        parser.error("--no-bpf-lsm requires --core")
    os.umask(0o022)  # Guest home and directories must not be group writable.
    with tempfile.TemporaryDirectory(prefix="hearth-shield-") as folder:
        base = Path(folder)
        guest = base/"guest"
        disk = base/"guest.raw"
        stage(base, guest)
        if args.core:
            runpy.run_path(str(HERE/"core_guest.py"))["prepare"](args.core, guest)
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", guest, "-F", "-E", "root_owner=0:0",
                        disk, "160M"], check=True)
        extra = ""
        if args.core:
            extra = " lsm=landlock,yama hearth_vm_no_lsm" if args.no_bpf_lsm else " lsm=landlock,yama,bpf"
        cmd = [args.qemu, "-no-user-config", "-nodefaults", "-display", "none", "-serial", "stdio",
               "-monitor", "none", "-nic", "none", "-accel", "kvm" if args.kvm else "tcg",
               "-cpu", "host" if args.kvm else "max", "-m", "512M",
               "-no-reboot", "-kernel", args.kernel, "-append",
               "console=ttyS0 root=/dev/vda rw init=/init panic=-1 loglevel=3 hearth_vm_fixture "
               "systemd.show_status=0 systemd.log_target=console" + extra,
               "-drive", f"file={disk},if=virtio,format=raw,snapshot=on"]
        if args.bios:
            cmd.extend(["-bios", args.bios])
        if args.firmware:
            cmd.extend(["-L", args.firmware])
        env = dict(os.environ, TMPDIR=folder)
        if args.lib_path:
            env["LD_LIBRARY_PATH"] = args.lib_path
            env["QEMU_MODULE_DIR"] = str(Path(args.lib_path)/"qemu")
        try:
            result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, env=env, timeout=100)
            out = result.stdout
        except subprocess.TimeoutExpired as error:
            print((error.stdout or b"").decode(errors="replace"))
            raise SystemExit("Guest timed out.")
        lines = out.decode(errors="replace").splitlines()
        print("\n".join(lines))
        policy = "CORE_INACTIVE_PASS" if args.no_bpf_lsm else "CORE_LSM_PASS"
        if args.core and not {"CORE_SENSOR_PASS", "CORE_EXTENDED_PASS", policy,
                              "CORE_JOB_PASS", "CORE_WATCHDOG_PASS"}.issubset(lines):
            raise SystemExit("Missing core guest checks.")
        if args.core and not args.no_bpf_lsm and "CORE_DENIALS_PASS" not in lines:
            raise SystemExit("Missing denial counter check.")
        if result.returncode or "HEARTH-VM-PASS" not in lines or "HEARTH-VM-EXIT 0" not in lines:
            raise SystemExit("Guest verification failed.")


if __name__ == "__main__":
    main()
