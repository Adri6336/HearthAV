# SPDX-License-Identifier: GPL-2.0-only
FROM debian:trixie-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    linux-image-amd64 initramfs-tools busybox live-boot live-boot-initramfs-tools \
    systemd-sysv udev kmod cryptsetup-bin lvm2 dmsetup e2fsprogs dosfstools kbd openssl \
    python3-gi python3-gi-cairo gir1.2-gtk-3.0 librsvg2-common fonts-cantarell fonts-dejavu-core \
    xserver-xorg-core xserver-xorg-video-fbdev xserver-xorg-video-vesa xserver-xorg-input-libinput \
    x11-xserver-utils xauth xinit alsa-utils libclamav12 dbus-x11 openbox squashfs-tools zstd && apt-get clean
COPY medium base.sh /build/
RUN sh /build/base.sh
RUN apt-get install -y --no-install-recommends gcc libc6-dev libclamav-dev grub-efi-amd64-bin \
    grub-common xorriso mtools && apt-get clean
ENTRYPOINT ["sh","/input/assemble.sh"]
