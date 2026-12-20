#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Run as sudo -n unshare --mount --propagation private /bin/bash -s
# from the ordinary test account on the dedicated offline Fedora test VM.
set -euo pipefail
umask 077
[[ $(id -u) == 0 && $(hostname) == hearth-storageqa && $(systemd-detect-virt --vm) == kvm ]]
[[ $(readlink /proc/self/ns/mnt) != "$(readlink /proc/1/ns/mnt)" ]]
[[ $(findmnt -nro PROPAGATION /) == private && $(getenforce) == Enforcing ]]
root=/var/lib/clamav
[[ ! -L $root && $(realpath "$root") == "$root" ]]
cd "$root"
for name in daily main bytecode; do
  [[ -s $name.cvd && -f $name.cvd && ! -L $name.cvd ]]
done
temp=$(mktemp -d /run/hearth-arrival.XXXXXXXX)
trap 'rmdir "$temp" 2>/dev/null || true' EXIT
mount -t tmpfs -o size=280M,nosuid,nodev,noexec,mode=0700 tmpfs "$temp"
for index in 0 1; do
    mkdir -m 0755 "$temp/db$index"
    cp -p ./{daily,main,bytecode}.cvd "$temp/db$index/"
done
sha256sum ./{daily,main,bytecode}.cvd > "$temp/digests"
cd /
overlay() {
    mount -o bind,ro,nodev,nosuid,noexec "$temp/db$1" "$root"
    [[ $(findmnt -nro OPTIONS -T "$root" | head -1 | cut -d, -f1) == ro ]]
    (cd "$root"; sha256sum --check --quiet "$temp/digests")
}
for run in burst settled settled burst; do
    echo "Trial $run"
    overlay 0
    runuser -u tester -- /usr/bin/python3 -IBS /home/tester/guest_arrivals.py --disposable-guest --style "$run" \
        > "$temp/run" 2>&1 &
    actor=$!
    mounts=1
    while kill -0 "$actor" 2>/dev/null; do
        if [[ $mounts == 1 ]] && grep -q '"stage":"swap_ready"' "$temp/run"; then
            overlay 1
            mounts=2
        fi
        sleep .15
    done
    result=0
    wait "$actor" || result=1
    cat "$temp/run"
    for (( i=0; i<mounts; i++ )); do umount "$root"; done
    (cd "$root"; sha256sum --check --quiet "$temp/digests")
    if (( result != 0 || mounts != 2 )); then
        umount "$temp"
        exit 1
    fi
    echo "Definitions unchanged"
done
umount "$temp"
