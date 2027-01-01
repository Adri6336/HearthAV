#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# No loop devices, privileged container, host boot mounts or raw disk access.
set -eu
umask 022
test -f /build/images/initrd
cd /build
app=payload/usr/lib/hearthav-rescue
units=payload/etc/systemd/system
mkdir -p "$app/system" "$units/multi-user.target.wants" payload/var/lib/clamav hearth iso
mkdir -p payload/dev payload/proc payload/sys payload/run payload/boot payload/var/log
mkdir -m 1777 payload/tmp
echo hearth-rescue >payload/etc/hostname
echo '127.0.0.1 localhost hearth-rescue' >payload/etc/hosts
install -m 644 images/ld.so.cache payload/etc/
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
for core_bin in hearthboot-guardian hearth-scan-worker; do
    if [ -f "/input/bin/$core_bin" ]; then
        install -m 755 "/input/bin/$core_bin" "$app/"
    fi
done
python3 -IB -c 'import pathlib; [compile(p.read_bytes(), str(p), "exec") for p in pathlib.Path("payload").rglob("*.py")]'
mksquashfs payload hearth/rescue.squashfs -noappend -no-progress -processors 4 -comp xz -b 1M
# Verify the exact staged offline databases after compression.
for db in /input/db/*; do
    unsquashfs -cat hearth/rescue.squashfs "var/lib/clamav/${db##*/}" | cmp - "$db"
done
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
Version: 4.1.0~preview2-2
Architecture: amd64
Maintainer: HearthAV contributors <hearthav@localhost>
Section: admin
Priority: optional
Depends: hearthav-offline (>= 4.1.0~preview7-5)
Description: HearthAV Rescue Debian Live image for one-time UEFI startup
 A private live kernel, graphical scanner, First Light cues and offline definitions.
EOF
# Always build the ISO so rescue_iso.py can pack iso-layout.gz and HearthAV-ISO-SHA256
# into HearthAV-Rescue-amd64.deb; under --deb-only keep the temporary ISO inside /build
# and discard it after packing so /out receives only HearthAV-Rescue-amd64.deb.
if [ "${3:-}" = "--deb-only" ]; then
    image=/build/HearthAV-Rescue-amd64.iso
else
    image=/out/HearthAV-Rescue-amd64.iso
fi
marker=$(sha256sum "$dest/initrd.img" | cut -d' ' -f1)
touch "$marker"
cmdline=$(tr -d '\r\n' </input/cmdline)
if [ "$(wc -l </input/cmdline)" -gt 1 ] || ! printf '%s' "$cmdline" | grep -Eq '^[A-Za-z0-9._:/=,+ -]+$'; then
    echo "Refusing unsafe kernel command line in /input/cmdline" >&2
    exit 1
fi
cat >grub.cfg <<EOF
set timeout=5
set default=0
menuentry 'HearthAV Rescue  /  Debian Live' {
    echo 'Loading HearthAV Rescue into memory ...'
    search --no-floppy --file --set=root /live/$marker
    linux /live/vmlinuz $cmdline
    initrd /live/initrd.img
}
menuentry 'Power off' { halt }
EOF
grub-mkstandalone -O x86_64-efi --locales="" --fonts="" --themes="" \
    --install-modules="part_gpt part_msdos fat iso9660 linux normal search search_fs_file echo halt" \
    --modules="part_gpt fat linux normal" -o BOOTX64.EFI boot/grub/grub.cfg=grub.cfg
# Four 512-byte sectors per cluster, two FAT32 tables of four bytes per
# cluster. Allow 128 KiB for reserved sectors, directories and rounding.
bytes=$(( $(stat -c %s "$dest/initrd.img") + $(stat -c %s "$dest/vmlinuz") + $(stat -c %s BOOTX64.EFI) ))
truncate -s "$(( (bytes + bytes / 256 + 131072 + 2047) / 2048 * 2048 ))" esp.img
mformat -i esp.img -F -c 4 -v HEARTHAV ::
mmd -i esp.img ::/EFI ::/EFI/BOOT ::/live
mcopy -i esp.img BOOTX64.EFI ::/EFI/BOOT/
mcopy -i esp.img "$dest/initrd.img" "$dest/vmlinuz" "$marker" ::/live/
for file in "$dest/"*; do
    mcopy -i esp.img "::/live/${file##*/}" - | cmp - "$file"
done
echo 'HearthAV Rescue | Debian Live | x86-64 UEFI | Write the whole image to a USB drive.' >iso/README.TXT
# Share one FAT image between the GPT EFI partition and the El Torito entry.
# For a large boot image, UEFI optical readers can infer its length from the
# ISO volume size only if the image lies inside that volume.
mv esp.img iso/esp.img
xorriso -as mkisofs -V HEARTH_RESCUE -iso-level 3 -r -J \
    -efi-boot-part --efi-boot-image -e esp.img -no-emul-boot \
    -o "$image" iso
# Let the regular user's installer reconstruct this exact ISO offline using
# the two files it already installs for systemd-boot.
python3 -IB /input/rescue_iso.py --pack "$dest" "$image"
echo "HearthAV-ISO-SHA256: $(sha256sum "$image" | cut -d' ' -f1)" >>package/DEBIAN/control
dpkg-deb -Znone --build package /out/HearthAV-Rescue-amd64.deb
cd /out
if [ "${3:-}" = "--deb-only" ]; then
    rm -f "$image"
    sha256sum HearthAV-Rescue-amd64.deb >RESCUE-SHA256SUMS
    chown "$1:$2" HearthAV-Rescue-amd64.deb RESCUE-SHA256SUMS
else
    sha256sum HearthAV-Rescue-amd64.deb HearthAV-Rescue-amd64.iso >RESCUE-SHA256SUMS
    chown "$1:$2" HearthAV-Rescue-amd64.* RESCUE-SHA256SUMS
fi
