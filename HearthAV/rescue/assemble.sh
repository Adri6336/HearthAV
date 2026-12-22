#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# No loop devices, privileged container, host boot mounts or raw disk access.
set -eu
test -f /build/images/initrd
cd /build
app=payload/usr/lib/hearthav-rescue
units=payload/etc/systemd/system
mkdir -p "$app/system" "$units/multi-user.target.wants" payload/var/lib/clamav hearth iso
mkdir -p payload/dev payload/proc payload/sys payload/run payload/boot payload/var/log
mkdir -m 1777 payload/tmp
echo hearth-rescue >payload/etc/hostname
echo '127.0.0.1 localhost hearth-rescue' >payload/etc/hosts
install -m 644 /input/app/*.* "$app/"
install -m 644 /input/assets/* "$app/system/"
install -m 755 /input/session "$app/"
install -m 644 /input/hearth-rescue.service "$units/"
ln -s ../hearth-rescue.service "$units/multi-user.target.wants/"
install -m 644 /input/db/* payload/var/lib/clamav/
install -d -o nobody -g nogroup compiler
cp /input/engine.c /input/build.sh compiler/
runuser -u nobody -- env HEARTH_OFFLINE_BUILD=1 sh compiler/build.sh
install -m 755 compiler/hearth-engine "$app/"
python3 -IB -c 'import pathlib; [compile(p.read_bytes(), str(p), "exec") for p in pathlib.Path("payload").rglob("*.py")]'
mksquashfs payload hearth/rescue.squashfs -noappend -no-progress -processors 4 -comp zstd -Xcompression-level 5
cp images/filesystem.squashfs hearth/
dest=package/usr/lib/hearthav-rescue-image
mkdir -p "$dest" package/DEBIAN
cp images/vmlinuz "$dest/"
cp images/initrd "$dest/initrd.img"
# The kernel accepts concatenated compressed and uncompressed newc archives.
truncate -s %512 "$dest/initrd.img"
printf 'hearth\nhearth/filesystem.squashfs\nhearth/rescue.squashfs\n' | cpio -o -H newc >>"$dest/initrd.img"
test "$(stat -c %s "$dest/initrd.img")" -lt 805306368
cat >package/DEBIAN/control <<EOF
Package: hearthav-rescue
Version: 4.1.0~preview2
Architecture: amd64
Maintainer: HearthAV contributors <hearthav@localhost>
Section: admin
Priority: optional
Depends: hearthav-offline (>= 4.1.0~preview7)
Description: HearthAV Rescue Debian Live image for one-time UEFI startup
 A private live kernel, graphical scanner, First Light cues and offline definitions.
EOF
dpkg-deb -Znone --build package /out/HearthAV-Rescue-amd64.deb
if [ "${3:-}" = "--deb-only" ]; then
    cd /out
    sha256sum HearthAV-Rescue-amd64.deb >RESCUE-SHA256SUMS
    chown "$1:$2" HearthAV-Rescue-amd64.deb RESCUE-SHA256SUMS
    exit 0
fi
marker=$(sha256sum "$dest/initrd.img" | cut -d' ' -f1)
touch "$marker"
cat >grub.cfg <<EOF
set timeout=5
set default=0
menuentry 'HearthAV Rescue  /  Debian Live' {
    echo 'Loading HearthAV Rescue into memory ...'
    search --no-floppy --file --set=root /live/$marker
    linux /live/vmlinuz $(cat /input/cmdline)
    initrd /live/initrd.img
}
menuentry 'Power off' { halt }
EOF
grub-mkstandalone -O x86_64-efi --locales="" --fonts="" --themes="" \
    --modules="part_gpt fat linux normal" -o BOOTX64.EFI boot/grub/grub.cfg=grub.cfg
truncate -s "$(( $(du -sm "$dest" | cut -f1) + 40 ))M" esp.img
mformat -i esp.img -F -v HEARTHAV ::
mmd -i esp.img ::/EFI ::/EFI/BOOT ::/live
mcopy -i esp.img BOOTX64.EFI ::/EFI/BOOT/
mcopy -i esp.img "$dest/"* "$marker" ::/live/
echo 'HearthAV Rescue | Debian Live | x86-64 UEFI | Write the whole image to a USB drive.' >iso/README.TXT
xorriso -as mkisofs -V HEARTH_RESCUE -iso-level 3 -r -J \
    -append_partition 2 0xef esp.img -appended_part_as_gpt \
    -e --interval:appended_partition_2:all:: -no-emul-boot \
    -o /out/HearthAV-Rescue-amd64.iso iso
cd /out
sha256sum HearthAV-Rescue-amd64.deb HearthAV-Rescue-amd64.iso >RESCUE-SHA256SUMS
chown "$1:$2" HearthAV-Rescue-amd64.* RESCUE-SHA256SUMS
