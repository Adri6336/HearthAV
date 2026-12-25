#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Per-run container entrypoint for HearthAV KVM Test VM.
#
# Runs inside `docker run --rm --device /dev/kvm --network none -v <tmpdir>:/work ...`:
#   1. Converts /work/payload.tar -> /work/payload.ext4 (read-only virtio /dev/vdb)
#   2. Creates fresh /work/out.ext4 (read-write virtio /dev/vdc, uid 1000 owned)
#   3. Executes hardware-accelerated QEMU/KVM (-accel kvm -cpu host -nic none)
#   4. Extracts /work/out.ext4 -> /work/extracted_out/ in userspace via debugfs,
#      strips any non-regular/non-dir artifacts, and chowns to HOST_UID:HOST_GID.

set -euo pipefail

WORK_DIR="/work"
PAYLOAD_TAR="${WORK_DIR}/payload.tar"
PAYLOAD_IMG="${WORK_DIR}/payload.ext4"
OUT_IMG="${WORK_DIR}/out.ext4"
EXTRACTED_DIR="${WORK_DIR}/extracted_out"

VM_MEMORY_MB="${VM_MEMORY_MB:-2048}"
VM_CPUS="${VM_CPUS:-2}"
VM_OUT_MB="${VM_OUT_MB:-32}"
HOST_UID="${HOST_UID:-1000}"
HOST_GID="${HOST_GID:-1000}"

if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    echo "ERROR: /dev/kvm is not readable/writable inside container; refusing software fallback." >&2
    exit 90
fi

if [ ! -f "${PAYLOAD_TAR}" ]; then
    echo "ERROR: Missing ${PAYLOAD_TAR}" >&2
    exit 91
fi

STAGE_ROOT="$(mktemp -d /tmp/vm-stage.XXXXXX)"
cleanup() {
    rm -rf "${STAGE_ROOT}"
    rm -f "${PAYLOAD_IMG}" "${OUT_IMG}"
}
trap cleanup EXIT

# 1. Build per-run payload.ext4 strictly from payload.tar (owned by guest tester uid 1000).
PAYLOAD_STAGE="${STAGE_ROOT}/payload"
mkdir -p "${PAYLOAD_STAGE}"
tar -xf "${PAYLOAD_TAR}" -C "${PAYLOAD_STAGE}"
chown -R 1000:1000 "${PAYLOAD_STAGE}"

CONTENT_MB="$(du -sm "${PAYLOAD_STAGE}" | awk '{print $1}')"
PAYLOAD_MB=$((CONTENT_MB + 64))
if [ "${PAYLOAD_MB}" -lt 128 ]; then
    PAYLOAD_MB=128
fi

mkfs.ext4 -q -F -m 0 -O ^has_journal -d "${PAYLOAD_STAGE}" -L payload "${PAYLOAD_IMG}" "${PAYLOAD_MB}M" >/dev/null
rm -rf "${PAYLOAD_STAGE}"

# 2. Build fresh per-run out.ext4 (owned by guest tester uid 1000).
OUT_STAGE="${STAGE_ROOT}/out"
mkdir -p "${OUT_STAGE}"
chown 1000:1000 "${OUT_STAGE}"
chmod 0755 "${OUT_STAGE}"
mkfs.ext4 -q -F -m 0 -d "${OUT_STAGE}" -L vmout "${OUT_IMG}" "${VM_OUT_MB}M" >/dev/null
rm -rf "${OUT_STAGE}"

# 3. Launch hardware-isolated QEMU/KVM with zero external NICs and immutable read-only images.
set +e
qemu-system-x86_64 \
    -accel kvm \
    -cpu host \
    -m "${VM_MEMORY_MB}" \
    -smp "${VM_CPUS}" \
    -kernel /opt/vm-lab/vmlinuz \
    -initrd /opt/vm-lab/initramfs.cpio.gz \
    -append "console=ttyS0 quiet panic=-1 rdinit=/init" \
    -drive "file=/opt/vm-lab/rootfs.ext4,if=virtio,format=raw,readonly=on" \
    -drive "file=${PAYLOAD_IMG},if=virtio,format=raw,readonly=on" \
    -drive "file=${OUT_IMG},if=virtio,format=raw,cache=writeback" \
    -device virtio-rng-pci \
    -no-user-config \
    -nodefaults \
    -no-reboot \
    -nographic \
    -serial stdio \
    -monitor none \
    -nic none
QEMU_RC=$?
set -e

# 4. Extract /out results from out.ext4 in userspace (no mount/CAP_SYS_ADMIN needed).
mkdir -p "${EXTRACTED_DIR}"
debugfs -R "rdump / ${EXTRACTED_DIR}" "${OUT_IMG}" >/dev/null 2>&1 || true
rm -rf "${EXTRACTED_DIR}/lost+found"

# Security boundary: strip any symlinks, device nodes, FIFOs, or sockets created by untrusted guest code.
find "${EXTRACTED_DIR}" \( -type l -o -type b -o -type c -o -type p -o -type s \) -delete 2>/dev/null || true

chown -R "${HOST_UID}:${HOST_GID}" "${EXTRACTED_DIR}" 2>/dev/null || true
chmod -R u+rwX "${EXTRACTED_DIR}" 2>/dev/null || true

exit "${QEMU_RC}"
