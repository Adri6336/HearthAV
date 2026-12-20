#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Executed only while building the Debian container.
set -eu
test -f /build/medium
echo hearth-rescue >/etc/hostname
echo 'activation { auto_activation_volume_list = [ ] }' >/etc/lvm/lvmlocal.conf
echo 'RESUME=none' >/etc/initramfs-tools/conf.d/resume
: >/etc/machine-id
useradd --system --create-home --uid 900 --shell /usr/sbin/nologin hearth
for unit in getty@tty1.service autovt@.service lvm2-monitor.service lvm2-pvscan@.service \
    systemd-networkd.service systemd-gpt-auto-generator systemd-timesyncd.service \
    apt-daily.timer apt-daily-upgrade.timer; do
    ln -sf /dev/null "/etc/systemd/system/$unit"
done
mkdir -p /build/images
cat /build/medium >>/usr/share/initramfs-tools/scripts/live
kernel=$(basename /boot/vmlinuz-*)
cp "/boot/$kernel" /build/images/vmlinuz
mkinitramfs -o /build/images/initrd "${kernel#vmlinuz-}"
lsinitramfs /build/images/initrd | grep -x scripts/live
# Never include the packager, build tree, Docker configuration or pseudo-filesystems.
mksquashfs / /build/images/filesystem.squashfs -processors 4 -noappend -no-progress \
    -comp zstd -Xcompression-level 9 -b 256K -one-file-system -e \
    build boot dev proc run sys tmp .dockerenv etc/hosts etc/resolv.conf etc/hostname \
    var/lib/apt/lists var/log var/cache/apt
