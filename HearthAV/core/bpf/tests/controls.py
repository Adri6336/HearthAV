# SPDX-License-Identifier: GPL-2.0-only
"""Stage a fixed, disconnected application permission and CLI fixture."""
from pathlib import Path
import shutil
import subprocess

SETUP = r"""
/bin/hearth-ip -6 addr add 2001:db8:7::1/64 dev local0 nodad
touch /run/udp6-fixture
app=/sys/fs/cgroup/hearth.slice/hearth-agent.slice/hearth-agent-editor.scope
mkdir -p "$app"
chown 980:980 "$app/cgroup.freeze"
echo 'editor 1000 198.51.100.2 4443 review' >/etc/hearthd/apps
for m in nf_socket_ipv4 nf_socket_ipv6 nft_socket; do /bin/busybox insmod "/$m.ko"; done
"""
TEST = r"""
set -e
/bin/hearth-ip netns add server
/bin/hearth-ip link set remote0 netns server
/bin/hearth-ip netns exec server /bin/hearth-ip addr add 198.51.100.2/24 dev remote0
/bin/hearth-ip netns exec server /bin/hearth-ip link set remote0 up
/bin/hearth-ip netns exec server /bin/hearth-ip -6 addr add 2001:db8:7::2/64 dev remote0 nodad
/bin/desktop udp-replies
/bin/hearth-ip netns exec server /bin/controls listen &
server=$!
while ! test -f /run/app-listener; do kill -0 "$server"; sleep .1; done
ctl=/bin/hearth-ctl
owner() { /bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups "$@"; }
in_group() {
    /bin/sh -ec 'echo $$ >"$1/cgroup.procs"; exec /bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups /bin/controls "$2"' run "$app" "$1"
}
draft=$($ctl settings)
revision=$(printf '%s\n' "$draft" | head -n1)
test "${#revision}" = 64
if owner "$ctl" settings; then exit 1; fi
try=$(printf "profile = 'strict'\n[[rules]]\naction='allow'\ndirection='out'\nprotocol='udp'\nport=53\n[[rules]]\naction='allow'\ndirection='out'\nprotocol='tcp'\nport=53\n" | "$ctl" edit "$revision" --confirm 30s)
"$ctl" confirm "${try#pending }"
if echo "profile = 'balanced'" | "$ctl" edit "$revision" --confirm 30s; then exit 1; fi
echo LIVE_EDITOR_STALE_REVISION_PASS
token=$(owner "$ctl" apps | cut -d '"' -f2)
test "${#token}" = 64
if owner "$ctl" app once "$token"; then exit 1; fi
in_group block
"$ctl" app once "$token"
owner /bin/controls block
in_group allow
in_group block
"$ctl" app always "$token"
/bin/packet-counts granted
in_group allow
in_group allow
owner /bin/controls block
"$ctl" app pause "$token"
grep -q 'frozen 1' "$app/cgroup.events"
"$ctl" app resume "$token"
in_group allow
"$ctl" app block "$token"
/bin/packet-counts revoked
in_group block
mkdir "$app/nested"
if "$ctl" app pause "$token"; then exit 1; fi
grep -q 'frozen 0' "$app/cgroup.events"
/bin/busybox rmdir "$app/nested"
echo NONLEAF_PAUSE_REFUSED
draft=$("$ctl" settings)
revision=$(printf '%s\n' "$draft" | head -n1)
deny=$( (printf '%s\n' "$draft" | /bin/busybox tail -n +2
         printf "\n[[rules]]\ndirection='out'\naction='deny'\nprotocol='tcp'\nport=4443\n") | "$ctl" edit "$revision" --confirm 30s)
"$ctl" confirm "${deny#pending }"
if "$ctl" app always "$token"; then exit 1; fi
in_group block
echo EXPLICIT_APP_DENY_PASS
kill "$server"
echo DEDICATED_APP_CONTROLS_PASS

"""

SIGNED_SETUP = r"""
# Disposable guest-only test keys. The build machine supplies no credentials.
export OPENSSL_CONF=/dev/null
mkdir -p /usr/share/doc/hearthav-core
manifest=/usr/share/doc/hearthav-core/SHA256SUMS
echo initial >"$manifest"
chmod 0644 "$manifest"
/bin/openssl genpkey -algorithm Ed25519 -out /run/sample-key
/bin/openssl pkey -in /run/sample-key -pubout -outform DER -out /run/sample-pub
tohex() { /bin/busybox od -An -v -tx1 | /bin/busybox tr -d ' \n'; }
tail -c 32 /run/sample-pub | tohex >/etc/hearthd/upgrade.pub
chmod 0644 /etc/hearthd/upgrade.pub
"""
SIGNED_TEST = r"""
echo replacement >/run/next
hash=$(sha256sum /run/next | cut -d' ' -f1)
"$ctl" transition-request --next "$hash" >/run/request
/bin/openssl pkeyutl -sign -rawin -inkey /run/sample-key -in /run/request -out /run/signature
if "$ctl" unlock --reason upgrade --signed - </run/request; then exit 1; fi
cat /run/request >/run/approval
tohex </run/signature >>/run/approval
echo >>/run/approval
"$ctl" unlock --reason upgrade --signed - </run/approval
disk_actor --disk-open
cp /run/next "$manifest"
if "$ctl" unlock --reason upgrade --signed - </run/approval; then exit 1; fi
echo SIGNED_UPGRADE_WINDOW_PASS
"""
PERSISTENCE = r"""
systemctl restart hearthd.service
if "$ctl" app block "$token"; then exit 1; fi
token=$(owner "$ctl" apps | cut -d '"' -f2)
test "${#token}" = 64
in_group allow
owner /bin/controls block
if grep -qx guarded /etc/hearthd/kernel; then disk_actor --guarded; fi
echo APP_PERMISSIONS_RESTART_PASS
"""


def stage(root, modules, systemd, guarded):
    for name in ("nf_socket_ipv4", "nf_socket_ipv6", "nft_socket"):
        shutil.copy(next(modules.rglob(name+".ko")),root)
    subprocess.run(["cc","-Wall","-Wextra","-Werror","-O2","-static",
                    Path(__file__).with_name("controls.c"),"-o",root/"bin/controls"],check=True)
    subprocess.run(["cc","-Wall","-Wextra","-Werror","-O2",
                    Path(__file__).with_name("packet_counts.c"),"-l:libnftables.so.1",
                    "-o",root/"bin/packet-counts"],check=True)
    script = root/("check" if systemd else "init")
    text = script.read_text()
    marker = "echo enabled >/etc/hearthd/firewall"
    assert text.count(marker)==text.count("/bin/desktop policy\n")==1
    setup = SETUP + (SIGNED_SETUP if guarded else "")
    checks = (SIGNED_TEST if guarded else "") + (PERSISTENCE if systemd else "")
    commands = TEST.replace('"$ctl" app pause',checks+'\n"$ctl" app pause', 1)
    script.write_text(text.replace(marker,marker+setup).replace("/bin/desktop policy\n","/bin/desktop policy\n"+commands))
