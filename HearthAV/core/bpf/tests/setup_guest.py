# SPDX-License-Identifier: GPL-2.0-only
"""Install the matching embedded core in a disposable, disconnected guest."""
from pathlib import Path
import shutil
import sys
import zipfile


CHECK = r"""
# This test starts in a fresh guest with no core accounts or occupied paths.
grep -qw hearth_vm_fixture /proc/cmdline
test ! -e /etc/hearthd
test ! -e /usr/lib/hearthav-core
test ! -e /run/hearthd
test ! -e /var/lib/hearthd
test ! -e /usr/bin/hearth-ctl
test -r /sys/kernel/security/lsm
chmod 0700 /home/alex/Downloads
as_user() { /bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups "$@"; }
install_core() {
    SUDO_UID=1000 /usr/bin/python3 -IBS /setup_core.py install 1000 "$1" "$2" </core.bin
}
check_active() {
    systemctl is-enabled --quiet hearthd.service
    systemctl is-active --quiet hearthd.service
    test "$(cat /etc/hearthd/enroll)" = 1000
    test -s /etc/hearthd/desktop.json
    test "$(stat -c '%u:%g:%a' /etc/hearthd/desktop.json)" = 0:0:644
    test "$(stat -c '%u:%g:%a' /usr/lib/hearthav-core/hearth-scan-worker)" = 0:0:755
    test "$(stat -c '%u:%g:%a' /usr/lib/systemd/system/hearth-gate.service)" = 0:0:644
    grep -q '^hearthd:' /etc/passwd
    grep -q '^hearth-gate:' /etc/passwd
    if grep -q '^hearth-feedd:' /etc/passwd; then exit 1; fi
}
check_off() {
    check_active
    if systemctl is-active --quiet hearth-gate.service; then exit 1; fi
    test ! -s /etc/hearthd/gate
    test "$(cat /etc/hearthd/wall)" = off
    as_user hearth-ctl status | grep -F 'HearthWall off. HearthGate off.'
}
echo HEARTH_SETUP_START
if test -f /previous_core.py; then
    SUDO_UID=1000 /usr/bin/python3 -IBS /previous_core.py install 1000 </previous.bin
    systemctl is-active --quiet hearthd.service
    test -s /etc/hearthd/desktop.json
    test ! -e /etc/hearthd/gate
    test ! -e /etc/hearthd/wall
    test ! -e /usr/lib/systemd/system/hearth-gate.service
    echo HEARTH_SETUP_PREVIOUS_PASS
fi
install_core off off
check_off
/bin/desktop policy
previous=$(sha256sum /etc/hearthd/desktop.json)
if grep -qw bpf /sys/kernel/security/lsm; then
    test "$(cat /etc/hearthd/kernel)" = lsm
    observe=shadow
    active=autonomous
    label='HearthWall observation only.'
else
    test "$(cat /etc/hearthd/kernel)" = cgroup
    # Even if the desktop preview was unavailable, the administrator
    # transaction must refuse unsupported modes without disturbing the core.
    before=$(systemctl show --value -p MainPID hearthd.service)
    if install_core shadow shadow; then exit 1; fi
    if install_core autonomous enforce; then exit 1; fi
    test "$(systemctl show --value -p MainPID hearthd.service)" = "$before"
    test "$(sha256sum /etc/hearthd/desktop.json)" = "$previous"
    check_off
    observe=off
    active=off
    label='HearthWall off.'
    echo HEARTH_SETUP_FALLBACK_PASS
fi
# Trigger a real companion startup failure. The prior edition must return.
mv /home/alex/Downloads /home/alex/Unenrolled
if install_core "$observe" shadow; then exit 1; fi
test "$(sha256sum /etc/hearthd/desktop.json)" = "$previous"
check_off
mv /home/alex/Unenrolled /home/alex/Downloads
echo HEARTH_SETUP_ROLLBACK_PASS
install_core "$observe" shadow
check_active
systemctl is-active --quiet hearth-gate.service
as_user hearth-ctl status | grep -F "$label HearthGate observation only."
as_user /home/alex/Downloads/marker
hearth-ctl wall-status | grep -F "\"mode\":\"$observe\""
hearth-ctl gate-status | grep -F '"healthy":true'
# Re-running the same plan should leave both processes running.
before=$(systemctl show --value -p MainPID hearthd.service hearth-gate.service)
install_core "$observe" shadow
test "$(systemctl show --value -p MainPID hearthd.service hearth-gate.service)" = "$before"
echo HEARTH_SETUP_SHADOW_PASS
install_core "$active" enforce
check_active
hearth-ctl wall-status | grep -F "\"mode\":\"$active\""
hearth-ctl gate-status | grep -F '"mode":"enforce"'
if as_user /home/alex/Downloads/marker; then exit 1; fi
sleep 1
hearth-ctl gate-status | grep -Eq '"denied":[1-9]'
echo HEARTH_SETUP_ENFORCE_PASS
if as_user hearth-ctl firewall-handle; then exit 1; fi
hearth-ctl firewall-handle | grep -Eq '^[1-9][0-9]*$'
cp /usr/bin/hearth-ctl /bin/query-fixture
SUDO_UID=1000 /usr/bin/python3 -IBS /setup_core.py remove 1000 </dev/null
for path in /etc/hearthd /var/lib/hearthd /run/hearthd /usr/lib/hearthav-core /usr/bin/hearth-ctl \
    /usr/lib/systemd/system/hearthd.service /usr/lib/systemd/system/hearth-gate.service \
    /usr/lib/systemd/system/hearth-recovery.service /usr/lib/sysusers.d/hearthd.conf; do
    test ! -e "$path"
done
if systemctl is-active --quiet hearth-gate.service hearthd.service; then exit 1; fi
if /usr/sbin/nft list tables | grep -F 'table inet avfw'; then exit 1; fi
test -s /var/lib/hearthav-removed-*/hearthd/activity.sqlite
as_user /home/alex/Downloads/marker
echo HEARTH_SETUP_REMOVAL_PASS
/bin/query-fixture firewall-handle | grep -qx absent
/usr/sbin/nft add table inet avfw
if /bin/query-fixture firewall-handle; then exit 1; fi
/usr/sbin/nft list tables | grep -F 'table inet avfw'
echo HEARTH_SETUP_OWNERSHIP_PASS
echo HEARTH_DAEMON_PASS
"""


def payload(root, bundle, script, data):
    """Restrict setup to the two fixed files used by the privileged helper."""
    with zipfile.ZipFile(bundle) as archive:
        for name, limit, target in (("core.bin", 100 << 20, data), ("setup_core.py", 256 << 10, script)):
            if archive.namelist().count(name) != 1 or not 0 < archive.getinfo(name).file_size <= limit:
                raise ValueError("Expected a locally built unified desktop installer")
            (root/target).write_bytes(archive.read(name))


def stage(root, bundle, daemon, previous=None):
    payload(root, bundle, "setup_core.py", "core.bin")
    if previous:
        payload(root, previous, "previous_core.py", "previous.bin")
    with (root/"core.bin").open("rb") as stream:
        if stream.read(Path(daemon).stat().st_size) != Path(daemon).read_bytes():
            raise ValueError("The installer and --daemon must be from the same build")
    # Remove the fake identity and staged service from the freshly created
    # VM tree only. The installer will provision system accounts and units.
    for name in ("passwd", "group"):
        path = root/"etc"/name
        path.write_text("".join(row for row in path.read_text().splitlines(True) if not row.startswith("hearthd:")))
    for name in ("usr/lib/hearthav/hearth-shield", "usr/lib/hearthav-core/hearthd", "usr/bin/hearthd",
                 "usr/lib/systemd/system/hearthd.service", "etc/hearthd/kernel", "etc/hearthd/enroll"):
        (root/name).unlink()
    for name in ("usr/lib/hearthav", "usr/lib/hearthav-core", "etc/hearthd"):
        (root/name).rmdir()
    (root/"usr/lib/sysusers.d").mkdir(exist_ok=True)
    (root/"usr/bin/nft").rename(root/"usr/sbin/nft")
    stdlib = Path("/usr/lib")/f"python{sys.version_info.major}.{sys.version_info.minor}"
    shutil.copytree(stdlib, root/stdlib.relative_to("/"), symlinks=True,
                    ignore=shutil.ignore_patterns("__pycache__", "dist-packages", "site-packages", "test", "idlelib"))
    marker = root/"home/alex/Downloads/marker"
    marker.write_bytes(b"#!/bin/sh\nexit 0\n# EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\n")
    marker.chmod(0o755)
    check = root/"check"
    script = check.read_text()
    # Retain the guest safety check, shutdown trap and matching firewall modules.
    initial = script[:script.index("if grep -qx guarded")]
    modules = script[script.index("for m in "):script.index("echo enabled >/etc/hearthd/firewall")]
    check.write_text(initial.replace("journalctl -a", "journalctl -u hearth-gate.service -a")+modules+CHECK)
