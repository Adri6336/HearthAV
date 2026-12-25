# SPDX-License-Identifier: GPL-2.0-only
# HearthAV / HearthShell Hardware-Isolated KVM QEMU Test VM Image
# Tag: hearthav-kvm-testvm:v1
#
# Stage 1: Curated, minimal, self-contained Ubuntu 24.04 guest rootfs with Python 3.12,
#          gcc/libc headers, bash, dash, openssl, curl, wget, coreutils, busybox,
#          iproute2, ca-certificates, and unprivileged user `tester` (uid=1000, gid=1000).
# Stage 2: Runtime image derived from `hearthav-lab:phase3` with Ubuntu `linux-image-kvm`,
#          immutable `/opt/vm-lab/{vmlinuz,initramfs.cpio.gz,rootfs.ext4}`, and QEMU/KVM runner.

FROM ubuntu:24.04 AS guest-rootfs

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update -qq && \
    apt-get install -y -qq --no-install-recommends \
        bash \
        busybox-static \
        bzip2 \
        ca-certificates \
        coreutils \
        curl \
        dash \
        diffutils \
        file \
        findutils \
        gawk \
        gcc \
        grep \
        gzip \
        iproute2 \
        libcap2-bin \
        libc6-dev \
        openssl \
        procps \
        python3 \
        sed \
        tar \
        util-linux \
        wget \
        xz-utils && \
    update-ca-certificates && \
    ldconfig && \
    # Replace default Ubuntu 24.04 uid 1000 account with dedicated unprivileged `tester`
    (userdel -r ubuntu 2>/dev/null || true) && \
    (groupdel ubuntu 2>/dev/null || true) && \
    groupadd -g 1000 tester && \
    useradd -m -u 1000 -g 1000 -s /bin/bash -d /home/tester tester && \
    chmod 0755 /home/tester && \
    # Trim documentation/apt caches to keep immutable guest rootfs fast & compact
    rm -rf /var/lib/apt/lists/* /var/cache/apt/* /usr/share/doc/* /usr/share/man/* /usr/share/info/* && \
    tar -C / --numeric-owner \
        --exclude=etc/resolv.conf \
        --exclude=etc/hosts \
        --exclude=etc/hostname \
        --exclude=etc/mtab \
        -cf /guest-rootfs.tar \
        bin sbin lib lib64 usr etc home var root

# ---------------------------------------------------------------------------
# Stage 2: Runtime QEMU/KVM runner + guest kernel + initramfs + immutable rootfs.ext4
# ---------------------------------------------------------------------------
FROM hearthav-lab:phase3 AS runtime

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update -qq && \
    apt-get install -y -qq --no-install-recommends \
        linux-image-kvm \
        e2fsprogs \
        iproute2 \
        ca-certificates \
        openssl \
        curl \
        wget \
        bash \
        dash \
        coreutils \
        findutils \
        grep \
        sed \
        gawk \
        gcc \
        libc6-dev \
        python3 \
        busybox-static \
        squashfs-tools \
        cpio \
        kmod \
        util-linux \
        libcap2-bin \
        procps \
        zstd && \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/*

COPY --from=guest-rootfs /guest-rootfs.tar /tmp/guest-rootfs.tar
COPY guest_init.sh /opt/vm-lab/guest_init.sh
COPY build_guest_artifacts.sh /opt/vm-lab/build_guest_artifacts.sh
COPY container_entrypoint.sh /opt/vm-lab/container_entrypoint.sh

RUN chmod 0755 /opt/vm-lab/guest_init.sh /opt/vm-lab/build_guest_artifacts.sh /opt/vm-lab/container_entrypoint.sh && \
    /opt/vm-lab/build_guest_artifacts.sh && \
    rm -f /opt/vm-lab/build_guest_artifacts.sh

ENTRYPOINT ["/opt/vm-lab/container_entrypoint.sh"]
