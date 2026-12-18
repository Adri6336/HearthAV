# SPDX-License-Identifier: GPL-2.0-only
"""Private system bus, stock Polkit exec policy and an ephemeral PAM login.

Only stage fixed test files. The VM performs all setup and authentication.
Never copy the host's accounts, secrets, D-Bus settings or local grant rules.
"""
from pathlib import Path
import re
import shutil
import subprocess


CHECK = r"""
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
umask 077
mkdir -p /run/dbus
chmod 755 /run/dbus
chmod 4755 /usr/bin/pkexec /usr/libexec/polkit-agent-helper-1
secret=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')
test "${#secret}" = 32
hash=$(printf '%s\n' "$secret" | busybox mkpasswd -m sha512 -P 0)
test -n "$hash"
echo "root:$hash:20000:0:99999:7:::" >/etc/shadow
umask 022
ln -s ../run /var/run
dbus-daemon --system --fork --nopidfile
dbus-send --system --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.ListNames >/dev/null
/usr/libexec/polkitd &
authority=$!
until dbus-send --system --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus \
    org.freedesktop.DBus.GetNameOwner string:org.freedesktop.PolicyKit1 >/dev/null 2>&1; do
    kill -0 "$authority"
    sleep .1
done
as_alex() { /bin/hearth-setpriv --reuid=1000 --regid=1000 --clear-groups "$@"; }
ctl=/usr/bin/hearth-ctl
before=$("$ctl" settings)
if as_alex "$ctl" settings; then exit 1; fi
if as_alex /usr/bin/pkexec --disable-internal-agent "$ctl" profile public --confirm 30s; then exit 1; fi
test "$before" = "$("$ctl" settings)"
echo POLKIT_NO_AGENT_REFUSED_PASS
# A private terminal supplies the fresh password to the stock authentication
# agent. Keep terminal output off the serial log even on a setup failure.
if ! printf '%s\n' "$secret" | as_alex /bin/approval; then
    echo "Guest administrator approval failed"
    exit 1
fi
unset secret hash
pending=$(cat /home/alex/revision)
test "${#pending}" = 72
test "${pending%% *}" = pending
"$ctl" rollback "${pending#pending }"
test "$before" = "$("$ctl" settings)"
echo POLKIT_APPROVAL_PASS
"""

AGENT = r"""#!/bin/sh
set -eu
grep -qw hearth_vm_fixture /proc/cmdline || exit 1
test "$(id -u)" = 1000
cd /home/alex
mkfifo ready
pkttyagent --process "$$" --notify-fd 3 3>ready &
agent=$!
cat ready
kill -0 "$agent"
/usr/bin/pkexec --disable-internal-agent /usr/bin/hearth-ctl profile public --confirm 30s >revision
kill "$agent"
"""


def stage(root, ctl):
    def destination(name):
        path = root / name.lstrip("/")
        path.parent.mkdir(exist_ok=True, parents=True)
        return path

    for program in ("/usr/bin/dbus-daemon", "/usr/bin/dbus-send", "/usr/libexec/polkitd",
                    "/usr/bin/pkexec", "/usr/bin/pkttyagent", "/usr/libexec/polkit-agent-helper-1",
                    "/lib/x86_64-linux-gnu/security/pam_unix.so", "/usr/bin/hearth-ctl"):
        source = ctl if program == "/usr/bin/hearth-ctl" else Path(program)
        target = destination(program)
        shutil.copyfile(source, target)
        target.chmod(0o755)
        libs = subprocess.check_output(["ldd", source], text=True)
        if "not found" in libs:
            raise ValueError("Missing guest authentication library")
        for lib in re.findall(r"\s(/[^\s]+) \(0x", libs):
            shutil.copyfile(lib, destination(lib))

    for config in ("/usr/share/dbus-1/system.conf",
                   "/usr/share/dbus-1/system.d/org.freedesktop.PolicyKit1.conf",
                   "/usr/share/polkit-1/actions/org.freedesktop.policykit.policy"):
        shutil.copyfile(config, destination(config))
    for name in ("etc/dbus-1/system.d", "var/lib/polkit-1/localauthority", "etc/polkit-1/localauthority"):
        (root/name).mkdir(parents=True, exist_ok=True)
    destination("etc/polkit-1/localauthority.conf.d/50-admin.conf").write_text(
        "[Configuration]\nAdminIdentities=unix-user:0\n")
    destination("etc/pam.d/polkit-1").write_text("auth required pam_unix.so\naccount required pam_unix.so\nsession required pam_unix.so\n")
    destination("etc/pam.d/other").write_text("auth required pam_deny.so\naccount required pam_deny.so\n")
    deny = "/lib/x86_64-linux-gnu/security/pam_deny.so"
    shutil.copyfile(deny, destination(deny))
    with (root/"etc/nsswitch.conf").open("a") as nss:
        nss.write("shadow: files\n")
    destination("etc/shells").write_text("/bin/sh\n")
    with (root/"etc/passwd").open("a") as users, (root/"etc/group").open("a") as groups:
        users.write("messagebus:x:102:102::/:/bin/false\n")
        groups.write("messagebus:x:102:\n")
    (root/"approval.sh").write_text(AGENT)
    subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-static",
                    Path(__file__).with_name("approval.c"), "-lutil", "-o", root/"bin/approval"], check=True)
    script = root/"check"
    stop = "systemctl stop hearthd.service"
    assert script.read_text().count(stop) == 1
    script.write_text(script.read_text().replace(stop, CHECK+stop))
