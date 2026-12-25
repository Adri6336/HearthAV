#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# HearthAV KVM Test VM — Ephemeral Air-Gapped Initramfs /init
#
# Security & isolation guarantees:
# - /dev/vda (guest rootfs) is mounted strictly read-only with RAM tmpfs overlayfs.
# - /dev/vdb (workspace repo/payload) is mounted strictly read-only with RAM tmpfs overlayfs.
# - /dev/vdc (/out results volume) is mounted nosuid,nodev,noexec writable by uid 1000.
# - Zero external network interfaces exist (-nic none); only loopback `lo` is enabled.
# - /workspace/.vm_job.sh executes inside chroot as unprivileged uid=1000 gid=1000
#   with supplementary groups cleared and PR_SET_NO_NEW_PRIVS enforced.

export PATH=/sbin:/bin:/usr/sbin:/usr/bin

poweroff_clean() {
    sync
    umount /mnt/newroot/out 2>/dev/null || umount -l /mnt/newroot/out 2>/dev/null || true
    sync
    poweroff -f
    sleep 1
    echo o > /proc/sysrq-trigger 2>/dev/null || true
    while true; do sleep 1; done
}

fatal_init() {
    echo "===VM_INIT_ERROR $*==="
    echo "===VM_JOB_START==="
    echo "VM init failure: $*"
    echo "===VM_JOB_END rc=125==="
    if [ -d /mnt/newroot/out ]; then
        printf '125\n' > /mnt/newroot/out/exit_code 2>/dev/null || true
    fi
    poweroff_clean
}

mkdir -p /proc /sys /dev /tmp /mnt/ro /mnt/rw /mnt/ws_rw /mnt/newroot
mount -t proc proc /proc || fatal_init "mount /proc failed"
mount -t sysfs sysfs /sys || fatal_init "mount /sys failed"
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm
mount -t devpts devpts /dev/pts 2>/dev/null || true
mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /dev/shm || fatal_init "mount /dev/shm failed"
mount -t tmpfs -o mode=1777,size=512M,nosuid,nodev tmpfs /tmp || fatal_init "mount /tmp failed"

# Load modular kernel drivers (decompressed plain .ko placed in /lib/modules by build_guest_artifacts.sh).
for mod in crc16 crc32c_generic libcrc32c mbcache jbd2 ext4 virtio_ring virtio_pci virtio_blk overlay virtio-rng; do
    if [ -f "/lib/modules/${mod}.ko" ]; then
        insmod "/lib/modules/${mod}.ko" 2>/dev/null || true
    fi
done

# Wait briefly for virtio block devices vda (rootfs), vdb (payload), vdc (out).
for dev in /dev/vda /dev/vdb /dev/vdc; do
    tries=0
    while [ ! -b "$dev" ] && [ "$tries" -lt 100 ]; do
        usleep 50000
        tries=$((tries + 1))
    done
    [ -b "$dev" ] || fatal_init "block device $dev did not appear"
done

# 1. Immutable read-only rootfs (/dev/vda) + ephemeral RAM tmpfs overlayfs -> /mnt/newroot.
mount -t ext4 -o ro,noload /dev/vda /mnt/ro || fatal_init "mount /dev/vda ro failed"
mount -t tmpfs -o size=1024M,mode=0755 tmpfs /mnt/rw || fatal_init "mount rootfs tmpfs overlay failed"
mkdir -p /mnt/rw/upper /mnt/rw/work
mount -t overlay overlay -o lowerdir=/mnt/ro,upperdir=/mnt/rw/upper,workdir=/mnt/rw/work /mnt/newroot \
    || fatal_init "mount rootfs overlayfs failed"

# 2. Bind virtual filesystems and mount ephemeral /tmp and /run inside chroot root.
mkdir -p /mnt/newroot/proc /mnt/newroot/sys /mnt/newroot/dev /mnt/newroot/dev/pts /mnt/newroot/dev/shm \
         /mnt/newroot/tmp /mnt/newroot/run /mnt/newroot/workspace_ro /mnt/newroot/workspace /mnt/newroot/out
mount --bind /proc /mnt/newroot/proc || fatal_init "bind /proc failed"
mount --bind /sys /mnt/newroot/sys || fatal_init "bind /sys failed"
mount --bind /dev /mnt/newroot/dev || fatal_init "bind /dev failed"
mount --bind /dev/pts /mnt/newroot/dev/pts 2>/dev/null || true
mount --bind /dev/shm /mnt/newroot/dev/shm 2>/dev/null || true
mount -t tmpfs -o mode=1777,size=512M,nosuid,nodev tmpfs /mnt/newroot/tmp || fatal_init "mount newroot /tmp failed"
mount -t tmpfs -o mode=0755,size=128M,nosuid,nodev tmpfs /mnt/newroot/run || fatal_init "mount newroot /run failed"

# 3. Immutable read-only payload (/dev/vdb) + ephemeral RAM tmpfs overlayfs -> /mnt/newroot/workspace.
mount -t ext4 -o ro,noload /dev/vdb /mnt/newroot/workspace_ro || fatal_init "mount /dev/vdb ro failed"
mount -t tmpfs -o size=1024M,mode=0755 tmpfs /mnt/ws_rw || fatal_init "mount workspace tmpfs failed"
mkdir -p /mnt/ws_rw/upper /mnt/ws_rw/work
chown 1000:1000 /mnt/ws_rw/upper
mount -t overlay overlay -o lowerdir=/mnt/newroot/workspace_ro,upperdir=/mnt/ws_rw/upper,workdir=/mnt/ws_rw/work /mnt/newroot/workspace \
    || fatal_init "mount workspace overlayfs failed"
chown 1000:1000 /mnt/newroot/workspace

# 4. Per-run results volume (/dev/vdc) -> /mnt/newroot/out (writable by uid 1000, noexec/nosuid/nodev).
mount -t ext4 -o rw,nosuid,nodev,noexec /dev/vdc /mnt/newroot/out || fatal_init "mount /dev/vdc rw failed"
chown 1000:1000 /mnt/newroot/out
chmod 0755 /mnt/newroot/out

# 5. Bring up ONLY loopback `lo` (air-gapped: -nic none).
hostname hearth-kvm-lab 2>/dev/null || true
ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up || fatal_init "failed bringing up lo"

# 6. Collect verified guest kernel release and Landlock ABI before running untrusted job.
GUEST_KERNEL="$(uname -r)"
LANDLOCK_ABI="$(chroot /mnt/newroot /usr/bin/python3 -c '
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.argtypes = [ctypes.c_long, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32]
libc.syscall.restype = ctypes.c_long
abi = libc.syscall(444, None, 0, 1)
print(int(abi) if abi >= 0 else -ctypes.get_errno())
' 2>/dev/null || echo 0)"
printf '\n===VM_META kernel=%s landlock_abi=%s===\n' "${GUEST_KERNEL}" "${LANDLOCK_ABI}"

# Verify job script exists before dropping privileges.
if [ ! -f /mnt/newroot/workspace/.vm_job.sh ]; then
    fatal_init "missing /workspace/.vm_job.sh"
fi

# 7. Run /workspace/.vm_job.sh strictly as unprivileged tester (uid=1000, gid=1000).
echo "===VM_JOB_START==="
chroot /mnt/newroot /usr/bin/setpriv \
    --reuid=1000 \
    --regid=1000 \
    --clear-groups \
    --no-new-privs \
    /usr/bin/env -i \
    HOME=/home/tester \
    USER=tester \
    LOGNAME=tester \
    TMPDIR=/tmp \
    PATH=/usr/local/bin:/usr/bin:/bin \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    TERM=dumb \
    /bin/bash -c 'umask 022; cd /workspace && exec /bin/bash /workspace/.vm_job.sh'
rc=$?

printf '%s\n' "$rc" > /mnt/newroot/out/exit_code
chown 1000:1000 /mnt/newroot/out/exit_code 2>/dev/null || true
echo "===VM_JOB_END rc=${rc}==="

poweroff_clean
