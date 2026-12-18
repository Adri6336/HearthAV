# SPDX-License-Identifier: GPL-2.0-only
"""Cold-boot tests share only the temporary ext4 guest image."""
from pathlib import Path
import os
import subprocess

CHECK = r"""
stored() { systemctl show -p NFileDescriptorStore --value hearthd.service; }
if grep -qw hearth_boot=prepare /proc/cmdline; then
    test "$(stored)" -gt 8
    /bin/desktop policy
    /bin/desktop --pending
    echo COLD_PENDING_PASS
elif grep -qw hearth_boot=safe /proc/cmdline; then
    test "$(stored)" = 0
    /bin/desktop --safe
    echo COLD_SAFE_PASS
else
    test "$(stored)" -gt 8
    /bin/desktop --retained
    echo COLD_RESTORE_PASS
fi
/bin/busybox sync
"""


def stage(root):
    check = root/"check"
    script = check.read_text()
    # Deliberately power off with a running service. Reuse no runtime
    # sockets, descriptors, addresses or in-memory kernel objects.
    check.write_text(script[:script.index("grep -Eq '^Seccomp")] + CHECK)


def run(cmd, folder):
    drive = cmd.index("-drive")+1
    assert cmd[drive].startswith("file="+str(Path(folder)/"root.raw")+",")
    cmd[drive] = cmd[drive].replace("snapshot=on","snapshot=off")
    index = cmd.index("-append")+1
    original = cmd[index]
    for tag, marker in [("prepare","COLD_PENDING_PASS"), ("rollback","COLD_RESTORE_PASS"),
                        ("safe hearth.safemode=1","COLD_SAFE_PASS"), ("restore","COLD_RESTORE_PASS")]:
        print("Boot",tag,flush=True)
        cmd[index] = original+" hearth_boot="+tag
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, env=dict(os.environ,TMPDIR=folder), timeout=240)
        text = result.stdout.decode(errors="replace")
        print(text,flush=True)
        if result.returncode or marker not in text.splitlines():
            raise SystemExit("Boot verification failed for "+tag)
    print("COLD_REBOOTS_PASS")
