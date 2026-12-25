#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-2.0-only
"""Isolated systemd socket activation with generated guest events only."""
import argparse
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile

CORE = Path(__file__).resolve().parents[3]
PROBE_UNIT = """[Unit]
Requires=hearth-journal.socket
After=hearth-journal.socket

[Service]
Type=exec
User=hearthd
Group=hearthd
RuntimeDirectory=hearthd
RuntimeDirectoryMode=0700
StateDirectory=hearthd
StateDirectoryMode=0700
LoadCredential=learning.key:/etc/hearthd/public.fixture
Environment=PROBE_PRIVATE_MARKER=fixture
ExecStart=/usr/bin/journal_guest
"""
CHECK = r"""#!/bin/sh
set -eu
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
finish() {
    rc=$?
    trap - EXIT
    if test "$rc" != 0; then
        systemctl --no-pager status 'hearth-journal*' hearthd.service || :
        journalctl --no-pager -n 20 || :
    fi
    poweroff -f
}
trap finish EXIT
systemctl start hearth-journal.socket
test ! -S /run/hearth-journal.sock
echo OPT_IN_ABSENT
# The minimal guest has no tmpfiles service. Reproduce the journal group's
# runtime access normally provisioned by the distribution.
chgrp -R 981 /run/log/journal
chmod -R g+rX /run/log/journal
echo metadata >/etc/hearthd/journal
systemctl start hearth-journal.socket
test -S /run/hearth-journal.sock
test "$(stat -c '%u:%g:%a' /run/hearth-journal.sock)" = '0:980:660'
systemctl start hearthd.service
for i in $(seq 1 100); do
    test ! -f /run/hearthd/probe-ready || break
    sleep .1
done
test -f /run/hearthd/probe-ready
echo PINNED_SYSTEMD_PEER
reader=
for i in $(seq 1 100); do
    for f in /proc/[0-9]*/comm; do
        if read -r reader_comm <"$f" && test "$reader_comm" = journalctl; then reader=${f%/comm}; break; fi
    done
    test -z "$reader" || break
    sleep .1
done
test -n "$reader"
grep -E '^(Groups|Uid|Gid|Cap|NoNewPrivs|Seccomp)' "$reader/status"
awk '/^Uid:/{ if ($2 != 980 && $2 != 0) ok=1 } END {exit !ok}' "$reader/status"
grep -Eq '^Groups:.*[[:space:]]981([[:space:]]|$)' "$reader/status"
if grep -Eq '^Groups:.*[[:space:]]980([[:space:]]|$)' "$reader/status"; then exit 1; fi
for field in CapEff CapPrm CapInh CapAmb CapBnd; do
    grep -Eq "^$field:[[:space:]]+0+$" "$reader/status"
done
grep -Eq '^NoNewPrivs:[[:space:]]+1$' "$reader/status"
tr '\000' '\n' <"$reader/environ" >/tmp/reader.env
if grep -Eq '^(CREDENTIALS_DIRECTORY|PROBE_PRIVATE_MARKER)=' /tmp/reader.env; then exit 1; fi
test ! -e "$reader/root/run/credentials/hearthd.service/learning.key"
echo JOURNAL_PRIVILEGES_SEPARATE
for i in $(seq 1 30); do
    echo '<2>HearthAV synthetic priority fixture' >/dev/kmsg
    sleep .3
    test ! -f /run/hearthd/notice || break
done
test -f /run/hearthd/notice
echo CRITICAL_METADATA_RECEIVED
systemctl stop hearthd.service
test ! -d "$reader"
echo HEARTH_JOURNAL_PASS
"""


def stage(tmp, probe):
    root = tmp / "root"
    runpy.run_path(str(CORE.parent / "tests/vm/check-shield.py"))["stage"](tmp, root)
    for filename in ("passwd", "group"):
        path = root / "etc" / filename
        path.write_text(path.read_text().replace("hearthav-shield", "hearthd"))
    with (root / "etc/group").open("a") as group:
        group.write("systemd-journal:x:981:\n")
    (root / "etc/hearthd").mkdir()
    (root / "etc/hearthd/public.fixture").write_bytes(bytes([7])*32)
    (root / "check").write_text(CHECK)
    (root / "etc/systemd/journald.conf").write_text(
        "[Journal]\nForwardToConsole=yes\nTTYPath=/dev/ttyS0\n")
    units = root / "usr/lib/systemd/system"
    (units / "hearthd.service").write_text(PROBE_UNIT)
    for unit in ("hearth-journal.socket", "hearth-journal@.service"):
        shutil.copy(CORE / "system" / unit, units / unit)
        (units / unit).chmod(0o644)
    shutil.copy(probe, root / "usr/bin/journal_guest")
    (root / "usr/bin/journal_guest").chmod(0o755)
    deps = subprocess.check_output(["ldd", probe], text=True)
    if "not found" in deps:
        raise SystemExit("missing local fixture library")
    for lib in re.findall(r"\s(/[^\s]+) \(0x", deps):
        path = root / lib.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(lib, path)
    return root


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel", required=True)
    p.add_argument("--probe", type=Path, required=True)
    p.add_argument("--qemu", default="qemu-system-x86_64")
    p.add_argument("--bios")
    p.add_argument("--firmware")
    args = p.parse_args()
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        raise SystemExit("Run unprivileged")
    os.umask(0o022)
    with tempfile.TemporaryDirectory(prefix="hearth-journal-") as folder:
        tmp = Path(folder)
        root = stage(tmp, args.probe)
        image = tmp / "guest.raw"
        subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", root, "-F", "-E",
                        "root_owner=0:0", image, "180M"], check=True)
        cmd = [args.qemu, "-no-user-config", "-nodefaults", "-display", "none", "-serial", "stdio",
               "-monitor", "none", "-nic", "none", "-accel", "tcg", "-cpu", "max", "-m", "512M",
               "-no-reboot", "-kernel", args.kernel, "-append",
               "console=ttyS0 root=/dev/vda rw init=/init panic=-1 loglevel=3 hearth_vm_fixture",
               "-drive", f"file={image},if=virtio,format=raw,snapshot=on"]
        if args.bios:
            cmd.extend(["-bios", args.bios])
        if args.firmware:
            cmd.extend(["-L", args.firmware])
        try:
            result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, timeout=120, env=dict(os.environ, TMPDIR=folder))
        except subprocess.TimeoutExpired as e:
            print((e.stdout or b"").decode(errors="replace"))
            raise SystemExit("Guest timed out") from e
        log = result.stdout.decode(errors="replace")
        print(log)
        if result.returncode or "HEARTH_JOURNAL_PASS" not in log.splitlines():
            raise SystemExit("Journal guest failed")


if __name__ == "__main__":
    main()
