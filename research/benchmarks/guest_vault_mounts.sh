#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Disposable Fedora guest fixture. All volume tools target newly created
# regular files in a private directory. No input path selects a device.
set -euo pipefail
umask 077
[[ $# == 3 && $1 == --disposable-guest && $2 =~ ^restart-(original|revised)$ && $3 =~ ^[0-9a-f]{64}$ ]]
[[ $(id -u) == 1000 && $HOME == /home/tester && $(realpath "$HOME") == "$HOME" ]]
[[ $(systemd-detect-virt --vm) == kvm && $(hostname -s) == hearth-storageqa ]]
[[ $(getenforce) == Enforcing && $(findmnt -n -o FSTYPE -T "$HOME") == btrfs ]]
src="$HOME/$2"
options=()
if [[ $2 == restart-revised ]]; then options=(--notices); fi
[[ $(realpath "$src") == "$src" && -O $src ]]
cd "$src"
printf '%s  SHA256SUMS\n' "$3" | sha256sum --check
sha256sum --quiet --check SHA256SUMS
work=$(mktemp -d "$HOME/vault-fs.XXXXXXXX")
test -O "$work"
target="$work/fixtures"
mkdir "$target"
cleanup() {
    if mountpoint -q "$target"; then sudo -n umount -- "$target"; fi
}
trap cleanup EXIT
uname -r
python3 -V
for fs in btrfs tmpfs ext4 xfs; do
    echo "START $fs"
    ! mountpoint -q "$target" || exit 1
    [[ -z $(ls -A "$target") ]]
    if [[ $fs == tmpfs ]]; then
        sudo -n mount -t tmpfs -o size=32m,nodev,nosuid,noexec,mode=0700,uid=1000,gid=1000 tmpfs "$target"
    elif [[ $fs != btrfs ]]; then
        image="$work/$fs.img"
        [[ ! -e $image && ! -L $image ]]
        (set -C; : >"$image")
        [[ -f $image && ! -L $image && -O $image && $(stat -c %h "$image") == 1 ]]
        truncate -s 512M "$image"
        "mkfs.$fs" -q "$image"
        sudo -n mount -t "$fs" -o loop,nodev,nosuid,noexec "$image" "$target"
    fi
    [[ $(findmnt -n -o FSTYPE -T "$target") == "$fs" ]]
    if [[ $fs == xfs || $fs == ext4 ]]; then
        mountpoint -q "$target"
        sudo -n install -m700 -o 1000 -g 1000 -d "$target/home"
    else
        mkdir "$target/home"
    fi
    export TMPDIR="$target/home"
    [[ -O $TMPDIR && -w $TMPDIR && $(stat -c %a "$TMPDIR") == 700 ]]
    /usr/bin/python3 -IBS test_vault_restart.py --matrix "${options[@]}"
    /usr/bin/python3 -IBS test_vault_restart.py Restart.test_explicit_restore_with_a_prepared_or_final_proof -v
    [[ -z $(ls -A "$TMPDIR") ]]
    # The root of the new ext4 or XFS volume belongs to root. Leave its
    # verified-empty directory on the disposable image when unmounting it.
    if [[ $fs == btrfs || $fs == tmpfs ]]; then rmdir "$TMPDIR"; fi
    unset TMPDIR
    cleanup
    echo "PASS $fs"
done
[[ $(getenforce) == Enforcing ]]
sha256sum --quiet --check SHA256SUMS
echo PASS-vault
