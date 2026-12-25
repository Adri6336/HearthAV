#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Disposable direct-kernel smoke test. No host mounts, EFI writes or real disks.
# Requires a matching kernel with built-in virtio-blk, DM, ext4, serial console and Landlock.
set -euo pipefail
if [[ $EUID == 0 || $# -lt 3 ]]; then
    echo "Run unprivileged with companion.deb /path/to/readable/vmlinuz kernel-version [--kvm] [--controls]" >&2
    exit 2
fi
controls=0
accel=(-accel tcg -cpu max)
for arg in "${@:4}"; do
    case "$arg" in
        --controls) controls=1 ;;
        --kvm) accel=(-accel kvm -cpu host) ;;
        *) echo "Unknown option: $arg" >&2; exit 2 ;;
    esac
done
package=$(realpath "$1")
kernel=$(realpath "$2")
version=$3
export version
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
umask 022
export DESTDIR=$work/guest CONFDIR=$work/config verbose=n
dpkg-deb -x "$package" unpacked
base=$work/unpacked/usr/lib/hearthav-offline
mkdir -p config guest/{usr/{lib,bin,sbin},dev,proc,sys,run,tmp,root,etc} sample
for dir in bin sbin lib lib64; do ln -s usr/$dir guest/$dir; done
cp /usr/bin/busybox guest/bin/
ln -s busybox guest/bin/sh
request=0123456789abcdef0123456789abcdef
echo "$request" > config/hearthav-request
echo '{}' > config/hearthav-sources
echo "Harmless test document" > sample/welcome.txt
if [[ $controls == 1 ]]; then
    # Only the disposable fixture volume contains these non-executable controls.
    python3 -IBS - <<'PY'
import gzip
from pathlib import Path
import zipfile

folder = Path("sample")
marker = (b"X5O!P%@AP[4" + bytes([92]) + b"PZX54(P^)7CC)7}$" +
          b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
(folder/"control.txt").write_bytes(marker)
with zipfile.ZipFile(folder/"wrapped.zip", "w", zipfile.ZIP_DEFLATED) as archive:
    archive.writestr("control.txt", marker)
(folder/"partial.gz").write_bytes(gzip.compress(b"ordinary content")[:-4])
PY
fi
truncate -s 32M root.ext4
mkfs.ext4 -q -F -d sample -U aabbccdd-1234-4567-babe-123456789abc root.ext4
truncate -s 36M disk
printf '2048,65536,L\n' | sfdisk --quiet disk
dd if=root.ext4 of=disk bs=1M seek=1 conv=notrunc status=none
sha256sum disk > before
sed "s|^base=.*|base=$base|" "$base/hook" > hook
sh hook
sh /usr/share/initramfs-tools/hooks/udev
sh /usr/share/initramfs-tools/hooks/dmsetup
mkdir -p guest/scripts
cp /usr/share/initramfs-tools/scripts/{local,functions} guest/scripts/
sh -e <<'END'
. /usr/share/initramfs-tools/hook-functions
copy_exec /usr/sbin/blkid
if [ -x /usr/lib/initramfs-tools/bin/wait-for-root ]; then
    copy_exec /usr/lib/initramfs-tools/bin/wait-for-root /sbin
fi
END
mkdir -p guest/boot/efi guest/usr/lib/hearthav-offline
cp "$base"/{host,offline_report}.py guest/usr/lib/hearthav-offline/
cp "$base/premount" guest/start
cat > guest/init <<'END'
#!/bin/sh
/bin/busybox --install -s
export PATH=/usr/sbin:/sbin:/usr/bin:/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs -o mode=0755,nodev,noexec,nosuid tmpfs /run
/lib/systemd/systemd-udevd --daemon --resolve-names=never
udevadm trigger --action=add
udevadm settle
export quiet=y DPKG_ARCH=amd64 starttime=1
export ROOT=UUID=aabbccdd-1234-4567-babe-123456789abc
sh /start
echo "REPORT"
cat /run/hearthav-offline/result.json
echo "END REPORT"
# Emulate the next OS boot using temporary guest-only directories and dummy EFI files.
mount -t tmpfs -o mode=0700 tmpfs /boot/efi
mkdir -p /boot/efi/EFI /boot/efi/loader/entries
/usr/bin/python3 -IBS - <<'PY'
import json, sys
sys.path.insert(0, "/usr/lib/hearthav-offline")
import host
host.directory(host.STATE, create=True)
host.directory(host.STATE/"1000", create=True)
host.CONF.write_bytes(b"test entry")
host.IMAGE.write_bytes(b"test image")
data = dict(request="0123456789abcdef0123456789abcdef", uid=1000, boot="previous",
            image=host.digest(host.IMAGE), config=host.digest(host.CONF))
host.store(host.PENDING, json.dumps(data).encode())
host.store(host.STATE/"1000/ready.json", b"{}", 1000)
PY
/usr/bin/python3 -IBS /usr/lib/hearthav-offline/host.py collect
/usr/bin/python3 -IBS - <<'PY'
import sys
sys.path.insert(0, "/usr/lib/hearthav-offline")
import host
path = host.STATE/"1000/latest.json"
assert path.read_bytes() == (host.RUNTIME/"result.json").read_bytes(), path.read_bytes()[:450]
assert path.stat().st_uid == 1000 and path.stat().st_mode & 0o777 == 0o400
assert not any(p.exists() for p in (host.CONF,host.IMAGE,host.PENDING,path.parent/"ready.json"))
print("PASS private report handoff and cleanup")
PY
poweroff -f
END
chmod +x guest/init
(cd guest; find . -print0 | cpio -o --null --owner=0:0 --format=newc --quiet > ../guest.cpio)
timeout 650 qemu-system-x86_64 -m 5000 "${accel[@]}" -smp 2 -nodefaults -no-reboot \
    -nographic -serial stdio -nic none -kernel "$kernel" -initrd guest.cpio \
    -append "console=ttyS0 panic=-1 quiet hearthav.scan=$request" \
    -drive file=disk,format=raw,if=virtio,readonly=on </dev/null | tee serial
sha256sum -c before
grep -q "PASS private report handoff and cleanup" serial
python3 -IBS - "$base" "$request" "$controls" <<'PY'
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from offline_report import decode
raw = Path("serial").read_bytes().split(b"REPORT\r\n", 1)[1].split(b"END REPORT", 1)[0]
result = decode(raw.strip(), sys.argv[2])
assert result["status"] == "complete" and result["reviews"] == 0, result
if sys.argv[3] == "1":
    assert result["submitted"] == 4 and result["matches"] == 2, result
    assert {m["path"] for m in result["first_matches"]} == {"root/control.txt", "root/wrapped.zip"}, result
    assert all("eicar" in m["reason"].lower() for m in result["first_matches"]), result
    assert result["gaps"] == 1 and result["incomplete"], result
    assert result["first_gaps"][0]["path"] == "root/partial.gz", result
    print("PASS plain and zipped EICAR, clean text and incomplete gzip")
else:
    assert result["submitted"] == 1 and result["matches"] == 0 and not result["incomplete"], result
print("PASS boot console, read-only virtual disk and report")
PY
