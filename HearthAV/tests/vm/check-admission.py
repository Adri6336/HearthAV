#!/usr/bin/python3 -IBS
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise unit admission, roster and live file probes in an offline temporary guest."""
import argparse
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CHECK = r"""#!/bin/sh
set -eu
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
finish() {
    trap - EXIT
    journalctl -a --no-pager -u hearthd.service -u hearth-managed-early.service -n 15 || :
    poweroff -f
}
trap finish EXIT
ip link set lo up
echo 'sam:x:1002:1002::/home/sam:/bin/sh' >>/etc/passwd
echo 'sam:x:1002:' >>/etc/group
for user in alex sam; do
    mkdir -p /home/$user/Downloads /home/$user/Documents /home/$user/Desktop
    chown -R "$user:$user" /home/$user
done
mkdir /backup-fixture
mount -t tmpfs -o size=8m,uid=1002,gid=1002,mode=0700 tmpfs /backup-fixture
/usr/bin/python3 -IBS /backup.py save
mount -o remount,ro /backup-fixture
/usr/bin/python3 -IBS /backup.py restore
umount /backup-fixture
echo 'XDG_DOWNLOAD_DIR="$HOME/Downloads"' >/home/alex/.config/user-dirs.dirs
mkdir -p /home/sam/.local/state/hearthav/quarantine /media/fixture /run/media/fixture
for folder in /home/sam/Downloads /home/sam/Desktop /home/sam/.local/state/hearthav/quarantine /media/fixture /run/media/fixture; do
    echo 'print(123)' >"$folder/example.py"
    cp /usr/bin/probe "$folder/example"
done
ln -s /home/sam/Downloads/example.py /home/sam/from-downloads
ln /usr/bin/python3 /usr/bin/python-alias
mkdir -p /tmp /var/tmp
cp /usr/bin/probe /tmp/root-owned
cp /usr/bin/probe /var/tmp/root-owned
cp /usr/bin/probe /usr/bin/writable-probe
chmod 0775 /usr/bin/writable-probe
chown -R sam:sam /home/sam
echo '1000 1002' >/etc/hearthd/enroll
echo '{"1000":"alex","1002":"sam"}' >/etc/hearthd/roster
printf '/usr/bin/bash\n/usr/bin/python3\n' >/etc/hearthd/readers
for uid in 1000 1002; do echo 'ssh /usr/bin/probe' >"/etc/hearthd/grants-$uid"; done
systemctl start hearthd.service
ctl=/usr/bin/hearth-ctl
if "$ctl" managed-trial 1000 1002; then exit 1; fi
try=$("$ctl" profile strict --confirm 30s)
"$ctl" confirm "$(printf %s "$try" | cut -d' ' -f2)"
"$ctl" managed-trial 1000 1002 | grep -qx ready
generation=$(sha256sum /check | cut -d' ' -f1)
echo "$generation" >/etc/hearthd/managed
chmod 0644 /etc/hearthd/*
systemctl stop hearthd.service
systemctl enable hearth-managed.service hearth-managed-early.service
systemctl start hearth-managed-early.service
echo EARLY_POLICY_INSTALLED
systemctl start hearthd
"$ctl" managed-ready "$generation" 1000 1002 | grep -qx ready
/usr/bin/setpriv --reuid=1002 --regid=1002 --clear-groups /usr/bin/python3 -IBS /launch.py
/usr/bin/python3 -IBS /test.py
# An interrupted enrollment has boot requirements but no activation marker.
# It still needs the early loopback policy and must not start as an ordinary host.
systemctl stop hearthd
mv /etc/hearthd/managed /etc/hearthd/managed.saved
systemctl restart hearth-managed-early.service
if systemctl start hearthd; then exit 1; fi
systemctl show hearthd -p Result --value | grep -qx exit-code
echo MISSING_MARKER_REFUSED
echo MANAGED_PROBES_PASS
"""

BACKUP = r'''
import os, sys
from pathlib import Path
os.setgroups([])
os.setgid(1002)
os.setuid(1002)
home = Path("/home/sam")
os.environ["HOME"] = str(home)
sys.path.insert(0, "/usr/lib/hearthav")
import preservation
doc = home/"Documents/fixture.txt"
record = home/"digest"
if sys.argv[1] == "save":
    doc.write_bytes(b"version one")
    info = preservation.create(Path("/backup-fixture"))
    assert info["complete"]
    record.write_text(info["snapshot"]+" "+info["manifest_sha256"])
    doc.write_bytes(b"version two")
else:
    source, digest = record.read_text().split()
    assert os.statvfs(source).f_flag & os.ST_RDONLY
    private = home/"Downloads/review"
    private.mkdir(mode=0o700)
    info = preservation.recover_copy(Path(source), digest, private)
    assert info["verified"] and info["complete"]
    assert (Path(info["review"])/"Documents/fixture.txt").read_bytes() == b"version one"
    assert doc.read_bytes() == b"version two"
    record.write_text(info["review"]+" "+digest)
    print("READ_ONLY_BACKUP_RECOVERY_PASS", flush=True)
'''

LAUNCH = r'''
import errno, json, mmap, os, subprocess
from pathlib import Path
assert os.getuid() == 1002
home = Path("/home/sam")
env = {"PATH": "/usr/bin:/bin", "HOME": str(home)}
def run(*args):
    return subprocess.run(args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=15)
def refused(action):
    try:
        action()
    except PermissionError as exc:
        assert exc.errno == errno.EPERM
    else:
        raise AssertionError("expected kernel refusal")
for folder in (home/"Downloads", home/"Desktop", home/".local/state/hearthav/quarantine",
               Path("/media/fixture"), Path("/run/media/fixture")):
    refused((folder/"example.py").read_bytes)
    refused(lambda: run(folder/"example"))
refused((home/"from-downloads").read_bytes)
assert run("/usr/bin/python-alias", "-IBS", "-c", "print(123)").stdout == b"123\n"
assert run("/usr/bin/python-alias", "-IBS", home/"Desktop/example.py").returncode == 2
assert run("/usr/bin/bash", "--noprofile", "--norc", "-c", "exit 0").returncode == 0
assert run("/usr/bin/bash", "--noprofile", "--norc", "-c", 'exec 3<"$1"', "test",
           home/"Desktop/example.py").returncode != 0
assert (home/"Documents/fixture.txt").read_bytes() == b"version two"
assert run("/usr/bin/probe").returncode == 74
print("INTERPRETER_AND_EXEC_PASS", flush=True)
# A new, single-link copy outside all intake paths must not launch either.
probe = Path("/usr/bin/probe")
copy = home/"local-copy"
copy.write_bytes(probe.read_bytes())
copy.chmod(0o700)
refused(lambda: run(copy))
def executable_page(fd):
    return mmap.mmap(fd, mmap.PAGESIZE, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ | mmap.PROT_EXEC)
with probe.open("rb") as f:
    executable_page(f.fileno()).close()
with copy.open("rb") as f:
    refused(lambda: executable_page(f.fileno()))
fd = os.memfd_create("page")
try:
    os.ftruncate(fd, mmap.PAGESIZE)
    refused(lambda: executable_page(fd))
finally:
    os.close(fd)
for name in ("/tmp/root-owned", "/var/tmp/root-owned", "/usr/bin/writable-probe"):
    assert Path(name).read_bytes() == probe.read_bytes()
    refused(lambda: run(name))
print("RELOCATED_EXEC_AND_MAPPINGS_PASS", flush=True)
# The real reader must be able to hash files where general Python is denied.
# It has no script selection, Python command or general interpreter route.
reader = "/usr/lib/hearthav-core/hearth-desk"
review, digest = (home/"digest").read_text().split()
refused((Path(review)/"Documents/fixture.txt").read_bytes)
assert run(reader, "-c", "print(123)").returncode == 2
result = run(reader, "cli", "preserve", "--verify", digest, review)
assert result.returncode == 0 and json.loads(result.stdout)["verified"], result.stdout
print("NATIVE_READER_PASS", flush=True)
'''

PROBES = r'''
import os, sys
sys.path.insert(0, "/usr/lib/hearthav")
import managed
import guard
accounts = guard.managed_roster()
assert accounts == {1000: "alex", 1002: "sam"}
managed.check_services(accounts)
print("BOOT_UNITS_PASS", flush=True)
for uid, name in accounts.items():
    managed.probe(uid, name, "prepare")
    managed.probe(uid, name, "probe")
    print("FILE_PROBES_PASS", uid, flush=True)
os.chmod("/home/alex/Documents", 0o500)
try:
    managed.probe(1000, "alex", "probe")
except ValueError:
    print("DAC_DENIAL_REJECTED", flush=True)
else:
    raise AssertionError("Ordinary file permissions must not count as a kernel policy test")
with open("/etc/passwd", "a") as f:
    f.write("later:x:1003:1003::/home/later:/bin/sh\n")
try:
    guard.managed_roster()
except ValueError:
    print("CHANGED_ROSTER_DETECTED", flush=True)
else:
    raise AssertionError("Unknown account admitted")
'''


def stage(base, root, args):
    fixtures = runpy.run_path(str(ROOT/"core/bpf/tests/guest.py"))
    fixtures["stage_unit"](base, root, args.daemon, "lsm", True)
    binary = root/"usr/lib/hearthav-core"
    if args.reader:
        shutil.copy(args.reader, binary/"hearth-desk")
    else:
        subprocess.run([ROOT/"confinement/lsm/build-desk.sh", "--unified", binary/"hearth-desk"], check=True)
    units = root/"usr/lib/systemd/system"
    for pattern in ("hearth-managed*", "hearthav-verify@.*"):
        for src in (ROOT/"system").glob(pattern):
            shutil.copyfile(src, units/src.name)
    # Keep the reader and backup imports in step with the packaged runtime.
    package = runpy.run_path(str(ROOT/"src/audit_policy/guard.py"))
    for dest, source in package["SOURCES"].items():
        path = Path(dest)
        if path.parent == Path(package["LIB"]) and (path.suffix == ".py" or path.name == "hearthav"):
            shutil.copyfile(ROOT/source, root/path)
    version = "python"+str(os.sys.version_info.major)+"."+str(os.sys.version_info.minor)
    shutil.copytree(Path("/usr/lib")/version, root/"usr/lib"/version,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "test", "tests", "dist-packages"))
    for src, dst in [(args.recovery, binary/"hearth-recovery"), (args.ctl, root/"bin/hearth-ctl"),
                     (Path("/usr/bin/python3"), root/"bin/python3"), (Path("/usr/bin/bash"), root/"bin/bash"),
                     (Path("/usr/sbin/ip"), root/"bin/hearth-ip")]:
        shutil.copyfile(src, dst)
        dst.chmod(0o755)
    for obj in [*binary.iterdir(), *(root/"bin"/name for name in ("hearth-ctl", "python3", "bash", "hearth-ip")),
                *(root/"usr/lib"/version/"lib-dynload").glob("*.so")]:
        deps = subprocess.check_output(["ldd", obj], text=True)
        for lib in re.findall(r"\s(/[^\s]+) \(0x", deps):
            path = root/lib.lstrip("/")
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                shutil.copy(lib, path)
    (root/"backup.py").write_text(BACKUP)
    (root/"launch.py").write_text(LAUNCH)
    (root/"test.py").write_text(PROBES)
    script = root/"check"
    script.write_text(CHECK)
    fixtures["stage_firewall"](root, args.firewall, True)
    script.write_text(script.read_text().replace("/bin/desktop policy\n", ""))


def main():
    if not os.getuid() or os.geteuid() != os.getuid():
        raise SystemExit("Run as an ordinary build account.")
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("daemon", "ctl", "recovery", "kernel", "firewall"):
        parser.add_argument("--"+key, required=True, type=Path)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--kvm", action="store_true", help="Use existing /dev/kvm access with the host CPU")
    parser.add_argument("--reader", type=Path, help="Use the unified package’s hearth-desk instead of building it")
    parser.add_argument("--bios")
    parser.add_argument("--firmware")
    args = parser.parse_args()
    os.umask(0o022)
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        disk = base/"test.raw"
        stage(base, base/"root", args)
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", base/"root", "-F", "-E", "root_owner=0:0",
                        disk, "320M"], check=True)
        cmd = [args.qemu, "-no-user-config", "-nodefaults", "-display", "none", "-serial", "stdio",
               "-monitor", "none", "-nic", "none", "-accel", "kvm" if args.kvm else "tcg",
               "-cpu", "host" if args.kvm else "max", "-m", "768M",
               "-no-reboot", "-kernel", args.kernel, "-append",
               "console=ttyS0 root=/dev/vda rw init=/init panic=-1 loglevel=3 hearth_vm_fixture lsm=landlock,yama,bpf",
               "-drive", f"file={disk},if=virtio,format=raw,snapshot=on"]
        if args.bios:
            cmd.extend(["-bios", args.bios])
        if args.firmware:
            cmd.extend(["-L", args.firmware])
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, env=dict(os.environ, TMPDIR=folder),
                                timeout=420, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        text = result.stdout.decode(errors="replace")
        print(text)
        if result.returncode or "MANAGED_PROBES_PASS" not in text.splitlines():
            raise SystemExit("Managed guest checks failed")


if __name__ == "__main__":
    main()
