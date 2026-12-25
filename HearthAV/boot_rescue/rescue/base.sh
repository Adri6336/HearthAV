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
# xinit owns the kiosk VT directly. There is no system D-Bus for logind,
# no installed-system housekeeping, and the linker cache is built below.
for unit in getty@tty1.service autovt@.service lvm2-monitor.service lvm2-pvscan@.service \
    dm-event.socket dm-event.service lvm2-lvmpolld.socket lvm2-lvmpolld.service \
    systemd-logind.service ldconfig.service e2scrub_reap.service e2scrub_all.timer \
    systemd-networkd.service systemd-timesyncd.service \
    apt-daily.timer apt-daily-upgrade.timer; do
    ln -sf /dev/null "/etc/systemd/system/$unit"
done
mkdir -p /etc/systemd/system-generators
for gen in systemd-gpt-auto-generator systemd-cryptsetup-generator; do
    ln -sf /dev/null "/etc/systemd/system-generators/$gen"
done
mkdir -p /build/images /etc/network
cat /build/medium >>/usr/share/initramfs-tools/scripts/live
kernel=$(basename /boot/vmlinuz-*)
cp "/boot/$kernel" /build/images/vmlinuz
version=${kernel#vmlinuz-}
grep -qx CONFIG_SQUASHFS_XZ=y "/boot/config-$version"
grep -qx CONFIG_XZ_DEC_X86=y "/boot/config-$version"

# Keep hardware support for local disks, encryption, display, input and sound.
# Drop unrelated subsystems, retaining every dependency of the remaining drivers.
cd "/usr/lib/modules/$version"
python3 -IB - <<'PY'
import lzma
from pathlib import Path

unused = tuple("kernel/" + name + "/" for name in (
    "drivers/net", "drivers/infiniband", "drivers/media", "drivers/isdn",
    "drivers/atm", "drivers/comedi", "drivers/target", "drivers/bluetooth",
    "drivers/iio", "drivers/accel", "drivers/usb/gadget", "drivers/usb/serial",
    "drivers/staging/media", "drivers/staging/rtl8723bs", "drivers/staging/rtl8192e",
    "drivers/staging/vt6656", "drivers/vhost", "drivers/vfio", "drivers/hwtracing",
    "net", "fs/nfs", "fs/nfsd", "fs/smb", "fs/ceph", "fs/ocfs2", "fs/gfs2",
    "fs/xfs", "fs/btrfs", "fs/bcachefs", "fs/f2fs", "fs/ntfs3",
))
deps = dict(line.split(":", 1) for line in Path("modules.dep").read_text().splitlines())
keep = {name for name in deps if not name.startswith(unused)}
pending = list(keep)
while pending:
    for dep in deps[pending.pop()].split():
        if dep not in keep:
            keep.add(dep)
            pending.append(dep)
for name in deps.keys() - keep:
    Path(name).unlink()
# Compress related modules together in SquashFS. The signed .ko bytes stay intact.
for name in keep:
    if name.endswith(".ko.xz"):
        path = Path(name)
        with path.with_suffix("").open("xb") as out:
            out.write(lzma.decompress(path.read_bytes()))
        path.unlink()
PY
cd /
depmod "$version"
for module in ext4 vfat dm_mod dm_crypt nvme virtio_blk sd_mod usb_storage usbhid; do
    modprobe -S "$version" --show-depends "$module" >/dev/null
done

# Both boot routes deliver the live root in RAM. Only live-boot needs drivers
# before switch_root. Let systemd-udev coldplug graphics and disks afterwards.
chmod -x /usr/share/initramfs-tools/hooks/kms /usr/share/initramfs-tools/hooks/lvm2
# The hardware database is needed by the live system, not the RAM boot.
mv /usr/lib/udev/hwdb.bin /build/
mkinitramfs -m list -c zstd -l 19 -o /build/images/initrd "$version"
mv /build/hwdb.bin /usr/lib/udev/
lsinitramfs /build/images/initrd >/build/early-files
grep -qx scripts/live /build/early-files
for module in loop squashfs overlay; do
    grep -Eq "/$module[.]ko([.]xz|[.]zst)?$" /build/early-files
done

# GTK draws with Cairo. Keep Xorg's modesetting and framebuffer drivers, the
# Cantarell and DejaVu fonts, SVG, ALSA playback and mixer tools. Omit Mesa 3D,
# PostScript fonts, unused Openbox image codecs and audio test utilities.
# Keep Debian copyright notices and licenses. Never package build or host files.
mksquashfs / /build/images/filesystem.squashfs -processors 4 -noappend -no-progress \
    -comp xz -Xbcj x86 -b 1M -one-file-system -wildcards -e \
    build boot dev proc run sys tmp .dockerenv etc/hosts etc/resolv.conf etc/hostname \
    var/lib/apt var/lib/dpkg var/log var/cache/apt usr/lib/apt usr/lib/initramfs-tools \
    usr/share/initramfs-tools usr/share/bug usr/share/bash-completion usr/share/man \
    usr/libexec/gcc 'usr/bin/*cpp*' 'usr/lib/*/libisl*' 'usr/lib/*/libmpfr*' 'usr/lib/*/libmpc.*' \
    'usr/bin/apt*' 'usr/lib/*/libapt-*' usr/bin/sqv 'usr/bin/dpkg*' 'usr/sbin/dpkg*' \
    'usr/bin/perl*' 'usr/lib/*/perl*' usr/share/perl5 usr/share/gtk-3.0/emoji \
    'usr/lib/*/libfreshclam*' usr/bin/mksquashfs usr/bin/unsquashfs usr/bin/pzstd \
    '... __pycache__' 'usr/lib/python3.*/test' 'usr/lib/python3.*/pydoc_data' \
    'usr/lib/*/libLLVM*' 'usr/lib/*/libz3.so*' 'usr/lib/*/libgallium*' 'usr/lib/*/dri' \
    'usr/lib/*/gbm/dri_gbm.so' 'usr/lib/*/libEGL_mesa*' 'usr/lib/*/libGLX_mesa*' \
    usr/lib/xorg/modules/libglamoregl.so usr/share/fonts/type1 usr/share/fonts/X11/Type1 \
    usr/share/fonts/opentype/urw-base35 usr/bin/alsabat 'usr/lib/*/libfftw3f*' \
    'usr/lib/*/imlib2/loaders/heif.so' 'usr/lib/*/libheif*' 'usr/lib/*/libde265*' \
    'usr/lib/*/imlib2/loaders/ps.so' 'usr/lib/*/libspectre*' 'usr/lib/*/libgs.so*' \
    usr/share/ghostscript usr/share/poppler 'usr/lib/*/imlib2/loaders/jxl.so' \
    'usr/lib/*/libjxl*' 'usr/lib/*/libhwy_contrib*'

# Validate the actual compressed filesystem before caching this Docker layer.
# Build a linker cache for the retained libraries, shipped in the upper image.
unsquashfs -no-progress -d /build/check /build/images/filesystem.squashfs
ldconfig -X -r /build/check
cp /build/check/etc/ld.so.cache /build/images/
chroot /build/check /usr/bin/python3 -IB - <<'PY'
import ctypes, shutil
import gi, cairo
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GdkPixbuf
for name in ("libclamav.so.12", "librsvg-2.so.2", "libasound.so.2"):
    ctypes.CDLL(name)
for tool in ("openssl", "cryptsetup", "lvm", "dmsetup", "mount", "umount", "blkid",
             "chvt", "openvt", "aplay", "amixer", "unshare", "setpriv", "mcookie",
             "xauth", "xinit", "openbox", "xkbcomp", "/usr/lib/xorg/Xorg", "systemctl"):
    if not shutil.which(tool):
        raise SystemExit("Missing Rescue tool: " + tool)
PY
rm -rf /build/check
