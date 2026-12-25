#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Build immutable QEMU/KVM guest artifacts inside Docker build stage 2:
#   /opt/vm-lab/vmlinuz
#   /opt/vm-lab/kernel_release.txt
#   /opt/vm-lab/initramfs.cpio.gz
#   /opt/vm-lab/rootfs.ext4

set -euo pipefail

OUT_DIR="/opt/vm-lab"
GUEST_TAR="/tmp/guest-rootfs.tar"
INIT_SCRIPT="/opt/vm-lab/guest_init.sh"

mkdir -p "${OUT_DIR}"

# 1. Locate installed KVM/virtual kernel image and modules.
VMLINUZ=""
for cand in /boot/vmlinuz-*-kvm /boot/vmlinuz-*-virtual /boot/vmlinuz-*-generic /boot/vmlinuz; do
    if [ -f "$cand" ]; then
        VMLINUZ="$(readlink -f "$cand")"
        break
    fi
done
if [ -z "${VMLINUZ}" ] || [ ! -f "${VMLINUZ}" ]; then
    echo "ERROR: No vmlinuz kernel image found under /boot/" >&2
    ls -la /boot/ >&2
    exit 1
fi

KVER="$(basename "${VMLINUZ}" | sed 's/^vmlinuz-//')"
if [ ! -d "/lib/modules/${KVER}" ]; then
    KVER="$(ls -1 /lib/modules | head -n 1)"
fi
echo "[build-guest] Kernel: ${VMLINUZ} (release: ${KVER})"

cp -f "${VMLINUZ}" "${OUT_DIR}/vmlinuz"
chmod 0644 "${OUT_DIR}/vmlinuz"
printf '%s\n' "${KVER}" > "${OUT_DIR}/kernel_release.txt"
chmod 0644 "${OUT_DIR}/kernel_release.txt"

# 2. Build minimal, self-contained busybox initramfs with decompressed modular drivers.
INITRD_DIR="$(mktemp -d /tmp/initramfs-build.XXXXXX)"
trap 'rm -rf "${INITRD_DIR}" /tmp/guest_rootfs_stage' EXIT

mkdir -p "${INITRD_DIR}"/{bin,sbin,etc,proc,sys,dev,tmp,mnt/ro,mnt/rw,mnt/ws_rw,mnt/newroot,lib/modules,usr/bin,usr/sbin}

BUSYBOX_BIN="$(command -v busybox)"
if ldd "${BUSYBOX_BIN}" >/dev/null 2>&1; then
    echo "ERROR: ${BUSYBOX_BIN} is dynamically linked; busybox-static is required" >&2
    exit 1
fi
cp -f "${BUSYBOX_BIN}" "${INITRD_DIR}/bin/busybox"
chmod 0755 "${INITRD_DIR}/bin/busybox"

# Create symlinks for required initramfs busybox applets.
for applet in sh ash mount umount mkdir rmdir chown chmod chroot insmod ip ifconfig \
              sync poweroff sleep usleep hostname uname cat echo printf ls cp mv rm \
              grep sed awk head tail cut tr wc test '['; do
    ln -sf /bin/busybox "${INITRD_DIR}/bin/${applet}"
done
for applet in insmod ip ifconfig poweroff chroot; do
    ln -sf /bin/busybox "${INITRD_DIR}/sbin/${applet}"
done

# Inspect kernel modules directory and extract + decompress any required modular drivers.
MOD_ROOT="/lib/modules/${KVER}"
REQUIRED_MODS=(
    crc16
    crc32c_generic
    libcrc32c
    mbcache
    jbd2
    ext4
    virtio
    virtio_ring
    virtio_pci
    virtio_pci_modern_dev
    virtio_pci_legacy_dev
    virtio_blk
    overlay
    virtio-rng
)

for mod in "${REQUIRED_MODS[@]}"; do
    found="$(find "${MOD_ROOT}" -type f \( -name "${mod}.ko" -o -name "${mod}.ko.zst" -o -name "${mod}.ko.xz" -o -name "${mod}.ko.gz" \) | head -n 1 || true)"
    if [ -n "${found}" ]; then
        dest="${INITRD_DIR}/lib/modules/${mod}.ko"
        case "${found}" in
            *.ko.zst) zstd -d -q -f "${found}" -o "${dest}" ;;
            *.ko.xz)  xz -d -c "${found}" > "${dest}" ;;
            *.ko.gz)  gzip -d -c "${found}" > "${dest}" ;;
            *.ko)     cp -f "${found}" "${dest}" ;;
        esac
        chmod 0644 "${dest}"
        echo "[build-guest] Included module: ${mod}.ko (from $(basename "${found}"))"
    fi
done

cp -f "${INIT_SCRIPT}" "${INITRD_DIR}/init"
chmod 0755 "${INITRD_DIR}/init"

(
    cd "${INITRD_DIR}"
    find . -print0 | cpio --null -o -H newc --quiet | gzip -9 > "${OUT_DIR}/initramfs.cpio.gz"
)
chmod 0644 "${OUT_DIR}/initramfs.cpio.gz"
echo "[build-guest] Initramfs built: $(du -h "${OUT_DIR}/initramfs.cpio.gz" | awk '{print $1}')"

# 3. Build immutable guest rootfs ext4 image from Stage 1 tarball.
if [ ! -f "${GUEST_TAR}" ]; then
    echo "ERROR: Missing Stage-1 guest rootfs archive ${GUEST_TAR}" >&2
    exit 1
fi

STAGE="/tmp/guest_rootfs_stage"
rm -rf "${STAGE}"
mkdir -p "${STAGE}"
tar -xf "${GUEST_TAR}" -C "${STAGE}"
rm -f "${GUEST_TAR}"

# Ensure mountpoints and strict permissions exist inside guest rootfs.
mkdir -p "${STAGE}"/{proc,sys,dev,dev/pts,dev/shm,tmp,run,var/tmp,workspace_ro,workspace,out,home/tester,opt}
chmod 1777 "${STAGE}/tmp" "${STAGE}/var/tmp"
chown -R 1000:1000 "${STAGE}/home/tester"
chmod 0755 "${STAGE}/home/tester"

# Write deterministic air-gapped guest network metadata (never inherit Docker build /etc/resolv.conf).
printf 'hearth-kvm-lab\n' > "${STAGE}/etc/hostname"
cat > "${STAGE}/etc/hosts" <<'EOF'
127.0.0.1 localhost hearth-kvm-lab valid.hearth.test other-domain.test org-a.hearth.test org-b.hearth.test
::1 localhost ip6-localhost ip6-loopback
EOF
printf '# Air-gapped KVM VM: external DNS intentionally disabled\n' > "${STAGE}/etc/resolv.conf"
ln -sf /proc/self/mounts "${STAGE}/etc/mtab"
chmod 0644 "${STAGE}/etc/hostname" "${STAGE}/etc/hosts" "${STAGE}/etc/resolv.conf"

# Strip any SUID/SGID bits inside the guest rootfs (defense-in-depth).
find "${STAGE}" -xdev -perm /6000 -exec chmod a-s {} + 2>/dev/null || true

# Compute rootfs ext4 size cleanly (content MiB + 96 MiB ext4 inode/journal headroom).
CONTENT_MB="$(du -sm "${STAGE}" | awk '{print $1}')"
ROOTFS_MB=$((CONTENT_MB + 96))
if [ "${ROOTFS_MB}" -lt 256 ]; then
    ROOTFS_MB=256
fi

echo "[build-guest] Creating ${OUT_DIR}/rootfs.ext4 (${ROOTFS_MB} MiB for ${CONTENT_MB} MiB guest rootfs)..."
mkfs.ext4 -q -F -m 0 -O ^has_journal -d "${STAGE}" -L hearthrootfs "${OUT_DIR}/rootfs.ext4" "${ROOTFS_MB}M"
chmod 0444 "${OUT_DIR}/rootfs.ext4"
rm -rf "${STAGE}"

ls -lh "${OUT_DIR}/vmlinuz" "${OUT_DIR}/initramfs.cpio.gz" "${OUT_DIR}/rootfs.ext4" "${OUT_DIR}/kernel_release.txt"
