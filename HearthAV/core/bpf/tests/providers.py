# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the packaged daemon with a private systemd socket and synthetic signed history."""
from pathlib import Path
import re
import shutil

# Keep the real systemd listener, including PID and group checks. A fixed
# guest-only writer supplies metadata without needing real logins or auditd.
WRITER = r"""[Unit]
BindsTo=hearthd.service
After=hearthd.service

[Service]
DynamicUser=yes
ExecStart=/bin/sh /fixture-writer
StandardOutput=socket
NoNewPrivileges=yes
CapabilityBoundingSet=
"""
EVENTS = r"""grep -qw hearth_vm_fixture /proc/cmdline || exit 1
cat <<'END'
{"_TRANSPORT":"audit","_UID":"0","_AUDIT_TYPE":"1100","_AUDIT_LOGINUID":"1000","AUDIT_FIELD_RES":"failed","AUDIT_FIELD_COMM":"\u0073shd","USER_UNIT":[65,66,255]}
{"_TRANSPORT":"audit","_UID":"0","_AUDIT_TYPE":"1100","_AUDIT_LOGINUID":"4294967295","AUDIT_FIELD_RES":"failed","AUDIT_FIELD_COMM":"\u0073shd","_COMM":"fixture-private\\x"}
{"_TRANSPORT":"audit","_UID":"0","_AUDIT_TYPE":"1100","_AUDIT_LOGINUID":["1000","1001"],"AUDIT_FIELD_RES":"failed"}
END
exec sleep 180
"""
SETUP = r"""
store=/var/lib/hearthd
active="$store/learning-1000.signed"
archive="$store/learning-1000.expired-0.signed"
mkdir -p "$store"
cp /fixture-signed "$active"
chown 980:980 "$store" "$active"
chmod 0700 "$store"
chmod 0600 "$active" /fixture-key
systemctl start hearth-journal.socket
"""
CHECK = r"""
alerts() { /bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups /bin/desktop "$1"; }
alerts --expired
test ! -e "$active"
cmp /fixture-signed "$archive"
test "$(stat -c '%u:%a' "$archive")" = 980:600
systemctl stop hearthd.service
cp /fixture-damaged "$active"
chown 980:980 "$active"
chmod 0600 "$active"
systemctl start hearthd.service
alerts --integrity
cmp /fixture-damaged "$active"
cmp /fixture-signed "$archive"
test ! -e "$store/learning-1000.expired-1.signed"
echo PROVIDERS_PASS
"""


def stage(root, fixture):
    if fixture.stat().st_size > 1024 * 1024 + 128:
        raise ValueError("oversized test fixture")
    trust, encoded = fixture.read_text(encoding="ascii").splitlines()
    if not re.fullmatch(r"[0-9a-f]{64} 1", trust) or not re.fullmatch(r"[0-9a-f]{130,}", encoded):
        raise ValueError("expected synthetic expired_fixture output")
    data = bytes.fromhex(encoded)
    (root/"fixture-key").write_bytes(bytes([22])*32)  # public synthetic test key
    (root/"fixture-signed").write_bytes(data)
    (root/"fixture-damaged").write_bytes(bytes([data[0] ^ 1])+data[1:])
    (root/"fixture-writer").write_text(EVENTS)
    (root/"etc/hearthd/learning.pub").write_text(trust+"\n")
    (root/"etc/hearthd/journal").write_text("metadata\n")
    units = root/"usr/lib/systemd/system"
    shutil.copy(Path(__file__).resolve().parents[2]/"system/hearth-journal.socket", units)
    (units/"hearth-journal@.service").write_text(WRITER)
    extra = root/"etc/systemd/system/hearthd.service.d"
    extra.mkdir()
    (extra/"fixture.conf").write_text("[Service]\nLoadCredential=learning.key:/fixture-key\n")
    script = root/"check"
    original = script.read_text()
    start, stop = "systemctl start hearthd.service", "systemctl stop hearthd.service"
    assert original.count(start) == original.count(stop) == 1
    script.write_text(original.replace(start, SETUP+start).replace(stop, CHECK+stop))
